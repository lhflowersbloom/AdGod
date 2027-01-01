use crate::engine::company_db::lookup_company_owned;
use crate::proxy::ca::CertificateAuthority;
use crate::proxy::handler::{full_body, handle_http_request, BoxBody, ProxyContext};
use crate::proxy::outbound::connect_tcp_for_host;
use crate::proxy::process_lookup::ProcessLookup;
use crate::telemetry::log_bus::{FilterLogEvent, LogStatus};
use crate::telemetry::sqlite::StatKind;
use bytes::Bytes;
#[cfg(test)]
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::convert::Infallible;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio_rustls::LazyConfigAcceptor;
use tokio_util::sync::CancellationToken;

struct RunningListener {
    addr: SocketAddr,
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

fn is_client_certificate_rejection(err: &std::io::Error) -> bool {
    let message = err.to_string().to_ascii_lowercase();
    [
        "unknownca",
        "badcertificate",
        "certificateunknown",
        "accessdenied",
    ]
    .iter()
    .any(|marker| message.contains(marker))
}

#[derive(Clone)]
pub struct ProxyServer {
    ctx: ProxyContext,
    ca: CertificateAuthority,
    proc_lookup: ProcessLookup,
    running: Arc<AsyncMutex<Option<RunningListener>>>,
    stop_token: Arc<RwLock<CancellationToken>>,
    conn_slots: Arc<tokio::sync::Semaphore>,
}

impl ProxyServer {
    pub fn new(ctx: ProxyContext, ca: CertificateAuthority) -> Self {
        Self {
            ctx,
            ca,
            proc_lookup: ProcessLookup::new(),
            running: Arc::new(AsyncMutex::new(None)),
            stop_token: Arc::new(RwLock::new(CancellationToken::new())),
            conn_slots: Arc::new(tokio::sync::Semaphore::new(512)),
        }
    }

    pub fn stop(&self) {
        if let Ok(guard) = self.stop_token.read() {
            guard.cancel();
        }
    }

    pub fn is_listening_at(&self, endpoint: &str) -> bool {
        self.running.try_lock().is_ok_and(|slot| {
            slot.as_ref().is_some_and(|listener| {
                !listener.handle.is_finished()
                    && !listener.cancel.is_cancelled()
                    && endpoint.parse::<SocketAddr>().ok() == Some(listener.addr)
            })
        })
    }

    pub async fn ensure_started(&self, host: String, port: u16) -> Result<(), String> {
        let addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|e| format!("Invalid proxy address {host}:{port}: {e}"))?;

        let mut slot = self.running.lock().await;
        if let Some(cur) = slot.as_ref() {
            if cur.addr == addr && !cur.handle.is_finished() && !cur.cancel.is_cancelled() {
                return Ok(());
            }
        }

        if slot.as_ref().is_some_and(|cur| cur.addr == addr) {
            let prev = slot.take().unwrap();
            prev.cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(2), prev.handle).await;
        }

        let mut last_err = None;
        let mut bound_listener = None;
        for attempt in 0..5 {
            match TcpListener::bind(addr).await {
                Ok(l) => {
                    bound_listener = Some(l);
                    break;
                }
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 4 {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
        let listener = bound_listener.ok_or_else(|| {
            format!(
                "Failed to bind proxy on {addr}: {}",
                last_err.map(|e| e.to_string()).unwrap_or_default()
            )
        })?;

        // Keep the live endpoint until the replacement has bound successfully.
        if let Some(prev) = slot.take() {
            prev.cancel.cancel();
        }
        let token = CancellationToken::new();
        if let Ok(mut guard) = self.stop_token.write() {
            *guard = token.clone();
        }

        let server = self.clone();
        let tok_loop = token.clone();
        let handle = tokio::spawn(async move {
            tracing::info!("AdGod HTTP/HTTPS proxy listening on {addr}");
            loop {
                tokio::select! {
                    _ = tok_loop.cancelled() => {
                        tracing::info!("AdGod proxy stopped on {addr}");
                        break;
                    }
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer_addr)) => {
                                let Ok(permit) = server.conn_slots.clone().try_acquire_owned()
                                else {
                                    tracing::debug!("Proxy connection limit reached; dropping socket");
                                    continue;
                                };
                                let srv = server.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    srv.handle_client(stream, peer_addr, port).await;
                                });
                            }
                            Err(e) => {
                                tracing::warn!("Proxy accept error: {e}");
                            }
                        }
                    }
                }
            }
        });

        *slot = Some(RunningListener {
            addr,
            cancel: token,
            handle,
        });
        Ok(())
    }

    pub async fn start(&self, host: String, port: u16) -> Result<(), String> {
        self.ensure_started(host, port).await
    }

    async fn handle_client(&self, stream: TcpStream, peer_addr: SocketAddr, proxy_port: u16) {
        let mut first = [0u8; 1];
        match tokio::time::timeout(std::time::Duration::from_secs(5), stream.peek(&mut first)).await {
            Ok(Ok(1)) if first[0] == 0x05 => {
                self.handle_socks5_client(stream, peer_addr, proxy_port).await;
                return;
            }
            Ok(Ok(1)) => {}
            // HTTP and SOCKS5 are client-first. A silent or closed socket must
            // not continue into HTTP parsing or consume a process-table lookup.
            _ => return,
        }

        let proc_info = self
            .proc_lookup
            .lookup(peer_addr, stream.local_addr().ok())
            .await;
        let io = TokioIo::new(stream);
        let srv = self.clone();

        let service = service_fn(move |req: Request<Incoming>| {
            let srv = srv.clone();
            let proc_info = proc_info.clone();
            async move {
                if req.method() == Method::CONNECT {
                    Ok::<_, Infallible>(srv.handle_connect(req, proc_info, proxy_port).await)
                } else if is_websocket_upgrade(&req) {
                    Ok::<_, Infallible>(
                        srv.handle_websocket_upgrade(req, false, None, proc_info, proxy_port)
                            .await,
                    )
                } else {
                    Ok::<_, Infallible>(
                        handle_http_request(srv.ctx.clone(), req, "http", None, proc_info).await,
                    )
                }
            }
        });

        let _ = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(30))
            .preserve_header_case(true)
            .title_case_headers(true)
            .serve_connection(io, service)
            .with_upgrades()
            .await;
    }

    async fn handle_socks5_client(
        &self,
        mut stream: TcpStream,
        peer_addr: SocketAddr,
        proxy_port: u16,
    ) {
        let start = Instant::now();
        let Some((target_host, target_port)) =
            Self::socks_target(&mut stream, Duration::from_secs(10)).await
        else {
            return;
        };
        let proc_info = self
            .proc_lookup
            .lookup(peer_addr, stream.local_addr().ok())
            .await;

        self.forward_socks(stream, proc_info, target_host, target_port, proxy_port, start)
            .await;
    }

    async fn socks_target(
        stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
        budget: Duration,
    ) -> Option<(String, u16)> {
        tokio::time::timeout(budget, Self::read_socks_target(stream)).await.ok()?
    }

    async fn read_socks_target(
        stream: &mut (impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin),
    ) -> Option<(String, u16)> {
        // RFC 1928 Greeting
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await.ok()?;
        if hdr[0] != 0x05 {
            return None;
        }
        let mut methods = vec![0u8; hdr[1] as usize];
        stream.read_exact(&mut methods).await.ok()?;
        if !methods.contains(&0) {
            let _ = stream.write_all(&[5, 255]).await;
            return None;
        }
        stream.write_all(&[5, 0]).await.ok()?;

        // Request header: VER, CMD, RSV, ATYP
        let mut req_hdr = [0u8; 4];
        stream.read_exact(&mut req_hdr).await.ok()?;
        if req_hdr[..3] != [5, 1, 0] {
            let _ = stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return None;
        }
        let target_host = match req_hdr[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                stream.read_exact(&mut ip).await.ok()?;
                Ipv4Addr::from(ip).to_string()
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await.ok()?;
                if len[0] == 0 { return None; }
                let mut dom = vec![0u8; len[0] as usize];
                stream.read_exact(&mut dom).await.ok()?;
                String::from_utf8_lossy(&dom).to_string()
            }
            0x04 => {
                let mut ip = [0u8; 16];
                stream.read_exact(&mut ip).await.ok()?;
                Ipv6Addr::from(ip).to_string()
            }
            _ => {
                let _ = stream
                    .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return None;
            }
        };
        let mut port_buf = [0u8; 2];
        stream.read_exact(&mut port_buf).await.ok()?;
        Some((target_host, u16::from_be_bytes(port_buf)))
    }

    async fn forward_socks(
        &self,
        mut stream: TcpStream,
        proc_info: crate::proxy::process_lookup::ProcessInfo,
        target_host: String,
        target_port: u16,
        proxy_port: u16,
        start: Instant,
    ) {

        // Self-loop guard
        if (target_host == "127.0.0.1" || target_host.eq_ignore_ascii_case("localhost"))
            && target_port == proxy_port
        {
            let _ = stream
                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }

        let (filter_traffic, _) = self.ctx.app_filtering_flags(&proc_info);
        let cfg = self.ctx.settings.load_full();
        let (company, category) = lookup_company_owned(&target_host);

        if self.ctx.is_app_outbound_blocked(&proc_info) {
            self.ctx.record_app_seen(&proc_info, true);
            self.ctx.log_bus.push(FilterLogEvent::new(
                "SOCKS5",
                "CONNECT",
                format!("socks5://{target_host}:{target_port}"),
                &target_host,
                "tunnel",
                LogStatus::Blocked,
                Some(403),
                &proc_info.exe_name,
                &company,
                &category,
                Some("App Outbound Firewall (WFP)".to_string()),
                Some("应用防火墙".to_string()),
                vec![],
                0,
                start.elapsed().as_millis() as u64,
            ));
            let _ = stream
                .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }

        if cfg.protection_enabled && filter_traffic {
            if let Some(rule) = self.ctx.dns.is_domain_blocked(&target_host) {
                self.ctx.record_app_seen(&proc_info, true);
                self.ctx.log_bus.push(FilterLogEvent::new(
                    "SOCKS5",
                    "CONNECT",
                    format!("socks5://{target_host}:{target_port}"),
                    &target_host,
                    "tunnel",
                    LogStatus::Blocked,
                    None,
                    &proc_info.exe_name,
                    &company,
                    &category,
                    Some(rule),
                    Some("DNS 过滤列表".into()),
                    vec![],
                    2_048,
                    start.elapsed().as_millis() as u64,
                ));
                self.ctx.stats_db.record(
                    StatKind::DnsBlocked,
                    &company,
                    &category,
                    &proc_info.exe_name,
                    &proc_info.exe_path,
                    &target_host,
                    2_048,
                );
                let _ = stream
                    .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return;
            }
        }

        let (mut upstream, used_proxy) =
            match connect_tcp_for_host(&target_host, target_port, &cfg).await {
                Ok(pair) => pair,
                Err(_) => {
                    let _ = stream
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                }
            };

        if stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .is_err()
        {
            return;
        }

        self.ctx.record_app_seen(&proc_info, false);
        self.ctx.log_bus.push(FilterLogEvent::new(
            "SOCKS5",
            "CONNECT",
            format!("socks5://{target_host}:{target_port}"),
            &target_host,
            "tunnel",
            LogStatus::Allowed,
            None,
            &proc_info.exe_name,
            &company,
            &category,
            None,
            Some(
                if used_proxy {
                    "链式上游代理"
                } else {
                    "直连隧道"
                }
                .into(),
            ),
            if used_proxy {
                vec!["Via Proxy".into()]
            } else {
                vec![]
            },
            0,
            start.elapsed().as_millis() as u64,
        ));
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    }

    async fn handle_websocket_upgrade(
        &self,
        req: Request<Incoming>,
        is_tls: bool,
        default_host: Option<&str>,
        proc_info: crate::proxy::process_lookup::ProcessInfo,
        proxy_port: u16,
    ) -> Response<BoxBody> {
        let start = Instant::now();
        let default_port = if is_tls { 443u16 } else { 80u16 };
        let uri = req.uri();
        let host_header = uri
            .authority()
            .map(|a| a.to_string())
            .or_else(|| default_host.map(str::to_string))
            .or_else(|| {
                req.headers()
                    .get(hyper::header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            })
            .unwrap_or_default();
        let (target_host, target_port) = split_host_port(&host_header, default_port);
        if target_host.is_empty() {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full_body(Bytes::from_static(b"Missing WebSocket Host")))
                .unwrap();
        }
        if (target_host == "127.0.0.1" || target_host.eq_ignore_ascii_case("localhost"))
            && target_port == proxy_port
        {
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(full_body(Bytes::from_static(b"Proxy loop prevented")))
                .unwrap();
        }

        let path_and_query = uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let proto_label = if is_tls { "WSS" } else { "WS" };
        let scheme = if is_tls { "wss" } else { "ws" };
        let full_url = format!("{scheme}://{host_header}{path_and_query}");

        let (filter_traffic, _) = self.ctx.app_filtering_flags(&proc_info);
        let cfg = self.ctx.settings.load_full();
        let protection_on = cfg.protection_enabled && filter_traffic;
        let (company, category) = lookup_company_owned(&target_host);

        if self.ctx.is_app_outbound_blocked(&proc_info) {
            self.ctx.record_app_seen(&proc_info, true);
            self.ctx.log_bus.push(FilterLogEvent::new(
                proto_label,
                "UPGRADE",
                &full_url,
                &target_host,
                "websocket",
                LogStatus::Blocked,
                Some(403),
                &proc_info.exe_name,
                &company,
                &category,
                Some("App Outbound Firewall (WFP)".to_string()),
                Some("应用防火墙".to_string()),
                vec![],
                0,
                start.elapsed().as_millis() as u64,
            ));
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(full_body(Bytes::from_static(b"Blocked by AdGod app firewall")))
                .unwrap();
        }

        if protection_on
            && cfg.browsing_security.enabled
            && self.ctx.browsing_security.is_threat(&target_host)
        {
            self.ctx.record_app_seen(&proc_info, true);
            self.ctx.log_bus.push(FilterLogEvent::new(
                proto_label,
                "UPGRADE",
                &full_url,
                &target_host,
                "websocket",
                LogStatus::Threat,
                Some(403),
                &proc_info.exe_name,
                &company,
                "Malware / Phishing",
                Some(format!("||{target_host}^ (Threat DB)")),
                Some("浏览安全威胁库".into()),
                vec![],
                0,
                start.elapsed().as_millis() as u64,
            ));
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(full_body(Bytes::from_static(b"Blocked by AdGod")))
                .unwrap();
        }

        if protection_on {
            if let Some(rule) = self.ctx.dns.is_domain_blocked(&target_host) {
                self.ctx.record_app_seen(&proc_info, true);
                self.ctx.log_bus.push(FilterLogEvent::new(
                    proto_label,
                    "UPGRADE",
                    &full_url,
                    &target_host,
                    "websocket",
                    LogStatus::Blocked,
                    Some(403),
                    &proc_info.exe_name,
                    &company,
                    &category,
                    Some(rule),
                    Some("DNS 过滤列表".into()),
                    vec![],
                    0,
                    start.elapsed().as_millis() as u64,
                ));
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(full_body(Bytes::from_static(b"Blocked by AdGod")))
                    .unwrap();
            }
        }

        let (tcp, used_proxy) = match connect_tcp_for_host(&target_host, target_port, &cfg).await {
            Ok(pair) => pair,
            Err(e) => {
                return Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(full_body(Bytes::from(format!(
                        "WebSocket upstream connect failed: {e}"
                    ))))
                    .unwrap();
            }
        };

        trait WsStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
        impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> WsStream for T {}

        let mut upstream: Box<dyn WsStream> = if is_tls {
            static WS_TLS: std::sync::OnceLock<tokio_rustls::TlsConnector> =
                std::sync::OnceLock::new();
            let connector = WS_TLS.get_or_init(|| {
                let mut root_store = tokio_rustls::rustls::RootCertStore::empty();
                root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let mut tls_cfg = tokio_rustls::rustls::ClientConfig::builder_with_provider(
                    rustls::crypto::CryptoProvider::get_default()
                        .cloned()
                        .expect("TLS provider not initialized"),
                )
                .with_safe_default_protocol_versions()
                .expect("valid TLS protocol versions")
                .with_root_certificates(root_store)
                .with_no_client_auth();
                tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
                tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
            });
            let Ok(server_name) =
                tokio_rustls::rustls::pki_types::ServerName::try_from(target_host.clone())
            else {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(full_body(Bytes::from_static(b"Invalid WebSocket server name")))
                    .unwrap();
            };
            match tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
                .await
            {
                Ok(Ok(tls)) => Box::new(tls),
                Ok(Err(e)) => {
                    return Response::builder()
                        .status(StatusCode::BAD_GATEWAY)
                        .body(full_body(Bytes::from(format!("WebSocket TLS error: {e}"))))
                        .unwrap();
                }
                Err(_) => {
                    return Response::builder()
                        .status(StatusCode::GATEWAY_TIMEOUT)
                        .body(full_body(Bytes::from_static(b"WebSocket TLS timeout")))
                        .unwrap();
                }
            }
        } else {
            Box::new(tcp)
        };

        let mut raw_req = format!("GET {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\n");
        for (name, val) in req.headers() {
            let lower = name.as_str();
            if lower.eq_ignore_ascii_case("host")
                || lower.eq_ignore_ascii_case("proxy-connection")
                || lower.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
            if let Ok(v) = val.to_str() {
                raw_req.push_str(name.as_str());
                raw_req.push_str(": ");
                raw_req.push_str(v);
                raw_req.push_str("\r\n");
            }
        }
        raw_req.push_str("\r\n");

        if tokio::time::timeout(Duration::from_secs(10), async {
            upstream.write_all(raw_req.as_bytes()).await?;
            upstream.flush().await
        })
        .await
        .map_err(|_| ())
        .and_then(|r| r.map_err(|_| ()))
        .is_err()
        {
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(full_body(Bytes::from_static(
                    b"WebSocket upstream write failed",
                )))
                .unwrap();
        }

        const MAX_WS_HEADER_BYTES: usize = 16 * 1024;
        let mut resp_buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let header_end = match tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Ok(pos);
                }
                if resp_buf.len() >= MAX_WS_HEADER_BYTES {
                    return Err("Response header too large");
                }
                let n = upstream
                    .read(&mut tmp)
                    .await
                    .map_err(|_| "Upstream read failed")?;
                if n == 0 {
                    return Err("Upstream closed before handshake completed");
                }
                resp_buf.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        {
            Ok(Ok(pos)) => pos,
            Ok(Err(msg)) => {
                return Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .body(full_body(Bytes::from(msg)))
                    .unwrap();
            }
            Err(_) => {
                return Response::builder()
                    .status(StatusCode::GATEWAY_TIMEOUT)
                    .body(full_body(Bytes::from_static(
                        b"WebSocket upstream handshake timed out",
                    )))
                    .unwrap();
            }
        };

        let header_text = String::from_utf8_lossy(&resp_buf[..header_end]);
        let leftover = resp_buf[header_end + 4..].to_vec();
        let mut lines = header_text.split("\r\n");
        let status_code = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .and_then(|code| StatusCode::from_u16(code).ok())
            .unwrap_or(StatusCode::BAD_GATEWAY);

        if status_code != StatusCode::SWITCHING_PROTOCOLS {
            return Response::builder()
                .status(status_code)
                .body(full_body(Bytes::from(format!(
                    "WebSocket upstream returned {status_code}"
                ))))
                .unwrap();
        }

        let mut builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim();
                let v = v.trim();
                if let (Ok(name), Ok(val)) = (
                    hyper::header::HeaderName::from_bytes(k.as_bytes()),
                    hyper::header::HeaderValue::from_str(v),
                ) {
                    builder = builder.header(name, val);
                }
            }
        }

        self.ctx.record_app_seen(&proc_info, false);
        self.ctx.log_bus.push(FilterLogEvent::new(
            proto_label,
            "UPGRADE",
            &full_url,
            &target_host,
            "websocket",
            LogStatus::Allowed,
            Some(101),
            &proc_info.exe_name,
            &company,
            &category,
            None,
            Some(
                if used_proxy {
                    "WebSocket → 链式代理"
                } else {
                    "WebSocket 隧道"
                }
                .into(),
            ),
            if used_proxy {
                vec!["Via Proxy".into()]
            } else {
                vec![]
            },
            0,
            start.elapsed().as_millis() as u64,
        ));

        tokio::spawn(async move {
            let Ok(upgraded) = hyper::upgrade::on(req).await else {
                return;
            };
            let mut client_io = TokioIo::new(upgraded);
            if !leftover.is_empty() && client_io.write_all(&leftover).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await;
        });

        builder.body(full_body(Bytes::new())).unwrap()
    }

    async fn handle_connect(
        &self,
        req: Request<Incoming>,
        proc_info: crate::proxy::process_lookup::ProcessInfo,
        proxy_port: u16,
    ) -> Response<BoxBody> {
        let start = Instant::now();
        let authority = req
            .uri()
            .authority()
            .map(|a| a.to_string())
            .unwrap_or_default();
        let (target_host, target_port) = split_host_port(&authority, 443);

        if target_host.is_empty() {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full_body(Bytes::from_static(b"Missing CONNECT authority")))
                .unwrap();
        }

        // Loop protection: refuse proxying back into AdGod itself
        if (target_host == "127.0.0.1" || target_host.eq_ignore_ascii_case("localhost"))
            && target_port == proxy_port
        {
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(full_body(Bytes::from_static(b"Proxy loop prevented")))
                .unwrap();
        }

        let (filter_traffic, filter_https) = self.ctx.app_filtering_flags(&proc_info);
        let cfg = self.ctx.settings.load_full();
        let protection_on = cfg.protection_enabled && filter_traffic;
        let (company, category) = lookup_company_owned(&target_host);

        if self.ctx.is_app_outbound_blocked(&proc_info) {
            self.ctx.record_app_seen(&proc_info, true);
            self.ctx.log_bus.push(FilterLogEvent::new(
                "HTTPS",
                "CONNECT",
                format!("https://{target_host}:{target_port}"),
                &target_host,
                "tunnel",
                LogStatus::Blocked,
                Some(403),
                &proc_info.exe_name,
                &company,
                &category,
                Some("App Outbound Firewall (WFP)".to_string()),
                Some("应用防火墙".to_string()),
                vec![],
                0,
                start.elapsed().as_millis() as u64,
            ));
            return Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(full_body(Bytes::from_static(b"Blocked by AdGod app firewall")))
                .unwrap();
        }

        // A non-elevated proxy may not be able to identify an elevated curl.
        // Only use the CONNECT hint for unknown clients, never to grant access
        // or to override an identified application's filtering policy.
        let unknown_curl = proc_info.exe_name == "Unknown App"
            && is_curl_agent(req.headers());
        let should_mitm = protection_on
            && !unknown_curl
            && filter_https
            && target_port == 443
            && self.ca.is_installed()
            && !self.ctx.should_exclude_https(&target_host)
            && !self
                .ctx
                .adblock
                .is_domain_allowlisted(&target_host, &target_host);

        // If not doing MITM, still allow domain-level blocking when protection is enabled
        if !should_mitm && protection_on {
            if let Some(rule) = self.ctx.dns.is_domain_blocked(&target_host) {
                self.ctx.record_app_seen(&proc_info, true);
                self.ctx.log_bus.push(FilterLogEvent::new(
                    "HTTPS",
                    "CONNECT",
                    format!("https://{authority}"),
                    &target_host,
                    "tunnel",
                    LogStatus::Blocked,
                    Some(403),
                    &proc_info.exe_name,
                    &company,
                    &category,
                    Some(rule),
                    Some("DNS 过滤列表".into()),
                    vec![],
                    2_048,
                    start.elapsed().as_millis() as u64,
                ));
                self.ctx.stats_db.record(
                    StatKind::DnsBlocked,
                    &company,
                    &category,
                    &proc_info.exe_name,
                    &proc_info.exe_path,
                    &target_host,
                    2_048,
                );
                return Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(full_body(Bytes::from_static(b"Blocked by AdGod")))
                    .unwrap();
            }
        }

        let ctx = self.ctx.clone();
        let host_clone = target_host.clone();
        let authority_clone = authority.clone();

        if !should_mitm {
            // Establish upstream tunnel BEFORE sending 200 Connection Established so failures return 502 cleanly
            let (mut upstream, used_proxy) =
                match connect_tcp_for_host(&host_clone, target_port, &cfg).await {
                    Ok(pair) => pair,
                    Err(e) => {
                        ctx.log_bus.push(FilterLogEvent::new(
                            "HTTPS",
                            "CONNECT",
                            format!("https://{authority_clone}"),
                            &host_clone,
                            "tunnel",
                            LogStatus::Bypassed,
                            Some(502),
                            &proc_info.exe_name,
                            &company,
                            &category,
                            Some(format!("CONNECT upstream failed: {e}")),
                            Some("连接上游失败".into()),
                            vec![],
                            0,
                            start.elapsed().as_millis() as u64,
                        ));
                        return Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .header("content-type", "text/plain; charset=utf-8")
                            .body(full_body(Bytes::from(format!("AdGod upstream error: {e}"))))
                            .unwrap();
                    }
                };

            ctx.record_app_seen(&proc_info, false);
            ctx.log_bus.push(FilterLogEvent::new(
                "HTTPS",
                "CONNECT",
                format!("https://{authority_clone}"),
                &host_clone,
                "tunnel",
                LogStatus::Bypassed,
                Some(200),
                &proc_info.exe_name,
                &company,
                &category,
                None,
                Some(
                    if used_proxy && !protection_on {
                        "独立代理隧道"
                    } else if used_proxy {
                        "HTTPS 透传 → 链式代理"
                    } else if protection_on {
                        "HTTPS 透传"
                    } else {
                        "保护已暂停"
                    }
                    .into(),
                ),
                if used_proxy {
                    vec!["Via Proxy".into()]
                } else {
                    vec![]
                },
                0,
                start.elapsed().as_millis() as u64,
            ));

            tokio::spawn(async move {
                let upgraded = match hyper::upgrade::on(req).await {
                    Ok(u) => u,
                    Err(e) => {
                        tracing::debug!("CONNECT upgrade err for {authority_clone}: {e}");
                        return;
                    }
                };
                let mut client_stream = TokioIo::new(upgraded);
                let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
            });

            return Response::builder()
                .status(StatusCode::OK)
                .body(full_body(Bytes::new()))
                .unwrap();
        }

        // HTTPS MITM decryption via SNI-aware LazyConfigAcceptor (only when Root CA is trusted)
        let ca = self.ca.clone();
        let srv_inner = self.clone();
        let bypass_pinned = cfg.network.bypass_pinned_certs;

        tokio::spawn(async move {
            let upgraded = match hyper::upgrade::on(req).await {
                Ok(u) => u,
                Err(e) => {
                    tracing::debug!("CONNECT upgrade err for {authority_clone}: {e}");
                    return;
                }
            };
            let client_io = TokioIo::new(upgraded);

            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let start_handshake = match tokio::time::timeout_at(deadline, LazyConfigAcceptor::new(
                rustls::server::Acceptor::default(),
                client_io,
            ))
            .await.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
            {
                Ok(s) => s,
                Err(e) => {
                    ctx.log_bus.push(FilterLogEvent::new(
                        "HTTPS",
                        "TLS",
                        format!("https://{authority_clone}"),
                        &host_clone,
                        "tunnel",
                        LogStatus::Bypassed,
                        None,
                        &proc_info.exe_name,
                        &company,
                        &category,
                        Some(format!("TLS ClientHello bypassed: {e}")),
                            Some("TLS ClientHello 无法解析；当前连接已终止，请将该主机加入 HTTPS 排除列表后重试".into()),
                        vec![],
                        0,
                        start.elapsed().as_millis() as u64,
                    ));
                    return;
                }
            };

            let sni_opt = start_handshake
                .client_hello()
                .server_name()
                .map(|s| s.to_string());
            let (primary_host, extra_san) = match sni_opt.as_deref() {
                Some(sni) if !sni.is_empty() && !sni.eq_ignore_ascii_case(&host_clone) => {
                    (sni, Some(host_clone.as_str()))
                }
                _ => (host_clone.as_str(), None),
            };

            let server_cfg = match tokio::time::timeout_at(
                deadline,
                ca.server_config_for_hosts_async(
                    primary_host.to_string(),
                    extra_san.map(str::to_string),
                ),
            )
            .await
            .unwrap_or_else(|_| Err("TLS certificate mint timed out".into()))
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!("Cert mint failed for {primary_host}: {e}");
                    return;
                }
            };
            let tls_stream = match tokio::time::timeout_at(deadline, start_handshake.into_stream(server_cfg))
                .await.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())) {
                Ok(s) => s,
                Err(e) => {
                    // Learn a host exception only when rustls reports an explicit
                    // client certificate rejection. Other handshake failures may
                    // be malformed traffic, timeouts or protocol incompatibility.
                    if bypass_pinned && is_client_certificate_rejection(&e) {
                        ctx.record_pinned_host(&host_clone);
                        if let Some(ref sni) = sni_opt {
                            ctx.record_pinned_host(sni);
                        }
                        let learned = ctx.record_app_tls_failure(&proc_info.exe_name);
                        if learned {
                            tracing::info!(
                                "Auto-bypassing HTTPS for app {} after repeated TLS rejections",
                                proc_info.exe_name
                            );
                        }
                    }
                    ctx.log_bus.push(FilterLogEvent::new(
                        "HTTPS",
                        "TLS",
                        format!("https://{authority_clone}"),
                        &host_clone,
                        "tunnel",
                        LogStatus::Bypassed,
                        None,
                        &proc_info.exe_name,
                        &company,
                        &category,
                        Some(format!("TLS handshake bypassed: {e}")),
                        Some("TLS 握手被客户端拒绝；当前连接已终止，请将该主机加入 HTTPS 排除列表后重试".into()),
                        vec![],
                        0,
                        start.elapsed().as_millis() as u64,
                    ));
                    return;
                }
            };

            let inner_io = TokioIo::new(tls_stream);
            let host_for_req = if target_port == 443 {
                host_clone.clone()
            } else {
                format!("{host_clone}:{target_port}")
            };

            let inner_service = service_fn(move |inner_req: Request<Incoming>| {
                let ctx = ctx.clone();
                let srv = srv_inner.clone();
                let proc_info = proc_info.clone();
                let host = host_for_req.clone();
                async move {
                    if is_websocket_upgrade(&inner_req) {
                        return Ok::<_, Infallible>(
                            srv.handle_websocket_upgrade(
                                inner_req,
                                true,
                                Some(&host),
                                proc_info,
                                proxy_port,
                            )
                            .await,
                        );
                    }
                    Ok::<_, Infallible>(
                        handle_http_request(ctx, inner_req, "https", Some(&host), proc_info).await,
                    )
                }
            });

            let mut builder = hyper_util::server::conn::auto::Builder::new(
                hyper_util::rt::TokioExecutor::new(),
            );
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(30))
                .preserve_header_case(true)
                .title_case_headers(true);
            builder.http2().timer(TokioTimer::new());
            let _ = builder
                .serve_connection_with_upgrades(inner_io, inner_service)
                .await;
        });

        Response::builder()
            .status(StatusCode::OK)
            .body(full_body(Bytes::new()))
            .unwrap()
    }
}

fn is_websocket_upgrade<B>(req: &Request<B>) -> bool {
    req.headers()
        .get(hyper::header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
        && req
            .headers()
            .get(hyper::header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .map(|v| {
                v.split(',')
                    .any(|x| x.trim().eq_ignore_ascii_case("upgrade"))
            })
            .unwrap_or(false)
}

fn is_curl_agent(headers: &hyper::HeaderMap) -> bool {
    headers.get(hyper::header::USER_AGENT)
        .and_then(|h| h.to_str().ok())
        .and_then(|ua| ua.strip_prefix("curl/"))
        .is_some_and(|version| {
            let parts: Vec<_> = version.split('.').collect();
            parts.len() == 3 && parts.iter().all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        })
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        if let Ok(port) = port_str.parse::<u16>() {
            return (host.to_string(), port);
        }
    }
    (authority.to_string(), default_port)
}

#[cfg(test)]
mod tests {
    #[test]
    fn curl_hint_only_matches_standard_version() {
        let mut headers = hyper::HeaderMap::new();
        assert!(!super::is_curl_agent(&headers));
        for (ua, expected) in [("curl/8.22.0", true), ("curl/", false), ("browser curl/8.22.0", false), ("curl/1..2", false)] {
            headers.insert(hyper::header::USER_AGENT, ua.parse().unwrap());
            assert_eq!(super::is_curl_agent(&headers), expected);
        }
    }
    use super::*;

    #[tokio::test]
    async fn socks_negotiation_bounds_partial_frames_and_rejects_unsupported_methods() {
        for partial in [&[5u8][..], &[5, 1, 0, 5, 1, 0, 3, 4, b'a']] {
            let (mut client, mut server) = tokio::io::duplex(64);
            client.write_all(partial).await.unwrap();
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                ProxyServer::socks_target(&mut server, Duration::from_millis(25)),
            ).await.expect("negotiation did not time out");
            assert!(result.is_none());
        }
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(&[5, 1, 2]).await.unwrap();
        assert!(ProxyServer::socks_target(&mut server, Duration::from_secs(1)).await.is_none());
        drop(server);
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 255]);
    }
    use crate::config::models::AppSettings;
    use crate::dns::server::DnsService;
    use crate::engine::adblock_engine::AdblockManager;
    use crate::engine::browsing_security::BrowsingSecurityEngine;
    use crate::engine::userscripts::parse_userscript;
    use crate::telemetry::log_bus::LogBus;
    use crate::telemetry::sqlite::StatsDb;
    use dashmap::{DashMap, DashSet};
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use http_body_util::BodyExt;
    use std::fs;
    use std::io::Write;
    use std::sync::Arc;
    use uuid::Uuid;

    #[test]
    fn only_explicit_certificate_rejection_alerts_are_learned() {
        assert!(is_client_certificate_rejection(&std::io::Error::other(
            "received fatal alert: UnknownCA"
        )));
        assert!(is_client_certificate_rejection(&std::io::Error::other(
            "received fatal alert: BadCertificate"
        )));
        assert!(!is_client_certificate_rejection(&std::io::Error::other(
            "invalid peer message"
        )));
        assert!(!is_client_certificate_rejection(&std::io::Error::other(
            "unexpected eof"
        )));
    }

    const MIB: usize = 1024 * 1024;

    async fn check_large_transfers(
        client: &reqwest::Client,
        port: u16,
        gate: &Arc<tokio::sync::Notify>,
    ) {
        let base = format!("http://127.0.0.1:{port}");
        // The origin cannot finish until the client sees data through the proxy.
        for (path, size) in [("download", 64 * MIB), ("overflow", 8 * MIB + 1)] {
            let mut response = client.get(format!("{base}/{path}")).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let mut received = 0;
            while let Some(chunk) = response.chunk().await.unwrap() {
                if received == 0 {
                    assert!(!chunk.is_empty());
                    gate.notify_one();
                }
                // The client may split or coalesce upstream frames.
                let mut rest = &chunk[..];
                while !rest.is_empty() {
                    let n = rest.len().min(65536 - received % 65536);
                    let expected = b'a' + ((received / 65536) % 26) as u8;
                    assert!(rest[..n].iter().all(|&b| b == expected));
                    received += n;
                    rest = &rest[n..];
                }
            }
            assert_eq!(received, size + 4);
        }

        let html = client
            .get(format!("{base}/exact-html"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html.contains("window.__mockExt=true;"));
        assert!(html.ends_with(&"x".repeat(8 * MIB)));

        let limit = 32 * MIB;
        let payload = Bytes::from(vec![42; limit + 1]);
        for size in [limit - 1, limit, limit + 1] {
            let response = client
                .post(format!("{base}/upload"))
                .body(payload.slice(..size))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.text().await.unwrap(), size.to_string());
        }
        // Unknown-length upload: release the tail only after the origin sees data.
        let chunks = futures_util::stream::unfold((0, gate.clone()), |(index, gate)| async move {
            if index == 2 {
                return None;
            }
            if index == 1 {
                gate.notified().await;
            }
            Some((
                Ok::<_, std::io::Error>(Bytes::from(vec![42; 65536])),
                (index + 1, gate),
            ))
        });
        let response = client
            .post(format!("{base}/upload-stream"))
            .body(reqwest::Body::wrap_stream(chunks))
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "131072");
    }

    #[tokio::test]
    async fn local_loopback_proxy_blocks_ads_injects_html_and_logs_stats() {
        run_loopback(false).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "offline HTTP or mixed proxy soak"]
    async fn perf_proxy_loopback() {
        run_loopback(true).await;
    }

    async fn start_mock_https_origin() -> (u16, String, tokio::task::JoinHandle<()>) {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
        };
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use time::{Duration as TimeDuration, OffsetDateTime};

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "AdGod Soak Mock Origin CA");
        ca_params.distinguished_name = ca_dn;
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = OffsetDateTime::now_utc();
        ca_params.not_before = now - TimeDuration::days(1);
        ca_params.not_after = now + TimeDuration::days(30);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();

        let mut leaf_params = CertificateParams::default();
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, "mitm.adgod.test");
        leaf_params.distinguished_name = leaf_dn;
        leaf_params.subject_alt_names =
            vec![SanType::DnsName("mitm.adgod.test".try_into().unwrap())];
        leaf_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.not_before = now - TimeDuration::days(1);
        leaf_params.not_after = now + TimeDuration::days(7);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let server_cfg = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .expect("TLS provider not initialized")
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(leaf_cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = tokio::spawn(async move {
            loop {
                if let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let io = TokioIo::new(tls);
                        let svc = service_fn(|req: Request<Incoming>| async move {
                            let uri = req.uri().to_string();
                            if uri.contains("adgod-ad-test.js") {
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .body(
                                            Full::new(Bytes::from_static(b"/* real ad */"))
                                                .boxed_unsync(),
                                        )
                                        .unwrap(),
                                )
                            } else {
                                let html = format!(
                                    "<html><head><title>Mock</title></head><body>OK:{uri}</body></html>"
                                );
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .header("content-type", "text/html; charset=utf-8")
                                        .body(Full::new(Bytes::from(html)).boxed_unsync())
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        });
        (port, ca_pem, handle)
    }

    async fn start_mock_dns_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use hickory_proto::op::{Message, MessageType, ResponseCode};
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{RData, Record};
        use std::net::Ipv4Addr;

        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let Some(query) = req.queries().first() else {
                    continue;
                };
                let mut resp = Message::new();
                resp.set_id(req.id());
                resp.set_message_type(MessageType::Response);
                resp.set_recursion_desired(true);
                resp.set_recursion_available(true);
                resp.set_response_code(ResponseCode::NoError);
                resp.add_query(query.clone());
                resp.add_answer(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                ));
                if let Ok(wire) = resp.to_vec() {
                    let _ = socket.send_to(&wire, peer).await;
                }
            }
        });
        (addr, handle)
    }

    #[allow(clippy::too_many_arguments)]
    async fn mixed_probes(
        client: &reqwest::Client,
        socks: &reqwest::Client,
        https_client: &reqwest::Client,
        dns: &DnsService,
        port: u16,
        round: usize,
    ) -> (u128, u128, u128, u128, u128) {
        use hickory_proto::op::{Message, ResponseCode};

        let sse = async {
            let start = Instant::now();
            let mut response = client.get(format!("http://127.0.0.1:{port}/slow-stream"))
                .timeout(Duration::from_secs(45)).send().await.unwrap().error_for_status().unwrap();
            assert_eq!(response.headers()["content-type"], "text/event-stream");
            let mut prefix = Vec::new();
            while prefix.len() < 5 {
                prefix.extend_from_slice(&response.chunk().await.unwrap().unwrap());
            }
            assert_eq!(prefix, b"first");
            let first = start.elapsed();
            assert_eq!(response.bytes().await.unwrap(), "second");
            let total = start.elapsed();
            assert!(total - first >= Duration::from_millis(100), "SSE flush delayed");
            (first.as_micros(), total.as_micros())
        };
        let tunnel = async {
            let start = Instant::now();
            let body = socks.get(format!("http://127.0.0.1:{port}/tunnel/{round}"))
                .send().await.unwrap().error_for_status().unwrap().text().await.unwrap();
            assert!(body.contains(&format!("OK:/tunnel/{round}</body>")));
            start.elapsed().as_micros()
        };
        let mitm = async {
            let start = Instant::now();
            for i in 0..7 {
                let path = format!("/mitm/{round}/{i}");
                let body = https_client
                    .get(format!("https://mitm.adgod.test{path}"))
                    .send()
                    .await
                    .unwrap()
                    .error_for_status()
                    .unwrap();
                assert_eq!(body.version(), reqwest::Version::HTTP_2, "MITM ALPN");
                let body = body.text().await.unwrap();
                assert!(body.contains("id=\"adgod-cosmetic\""));
                assert!(body.contains("window.__mockExt=true;"));
                assert!(body.contains(&format!("OK:{path}</body>")));
            }
            let ad_resp = https_client
                .get("https://mitm.adgod.test/adgod-ad-test.js")
                .send()
                .await
                .unwrap();
            assert_eq!(
                ad_resp
                    .headers()
                    .get("x-adgod-blocked")
                    .and_then(|v| v.to_str().ok()),
                Some("1")
            );
            start.elapsed().as_micros()
        };
        let dns_probe = async {
            let start = Instant::now();
            let mut queries = Vec::with_capacity(16);
            let miss_name = format!("soak-{round}.example");
            for id in 1u16..=12 {
                queries.push((miss_name.clone(), id, false));
            }
            for id in 101u16..=102 {
                queries.push(("soak-hot.example".to_string(), id, false));
            }
            for id in 201u16..=202 {
                queries.push(("doubleclick.net".to_string(), id, true));
            }
            let results = futures_util::future::join_all(queries.into_iter().map(
                |(name, id, expect_blocked)| async move {
                    let wire = crate::dns::upstream::build_a_query(&name, id).unwrap();
                    let resp_wire = dns.handle_wire_query(&wire, "DNS-UDP").await.unwrap();
                    let msg = Message::from_vec(&resp_wire).unwrap();
                    assert_eq!(msg.id(), id);
                    if expect_blocked {
                        assert!(
                            msg.response_code() == ResponseCode::NXDomain
                                || !msg.answers().is_empty()
                        );
                        if msg.response_code() == ResponseCode::NoError {
                            assert!(resp_wire.ends_with(&[0, 0, 0, 0]));
                        }
                    } else {
                        assert_eq!(msg.response_code(), ResponseCode::NoError);
                        assert!(!msg.answers().is_empty());
                    }
                },
            ))
            .await;
            assert_eq!(results.len(), 16);
            start.elapsed().as_micros()
        };
        let ((first, total), socks_us, mitm_us, dns_us) =
            tokio::join!(sse, tunnel, mitm, dns_probe);
        (first, total, socks_us, mitm_us, dns_us)
    }

    async fn run_loopback(benchmark: bool) {
        crate::install_crypto_provider();
        let tmp = std::env::temp_dir().join(format!("adgod_proxy_e2e_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        let scenario = if benchmark {
            std::env::var("ADGOD_SOAK_SCENARIO").unwrap_or_else(|_| "http".into())
        } else {
            "http".into()
        };
        if benchmark {
            assert!(matches!(scenario.as_str(), "http" | "mixed"));
        }
        let is_mixed = benchmark && scenario == "mixed";
        let mock_https = if is_mixed {
            Some(start_mock_https_origin().await)
        } else {
            None
        };
        let mock_dns = if is_mixed {
            Some(start_mock_dns_upstream().await)
        } else {
            None
        };

        // 1. Start mock upstream HTTP server
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_port = mock_listener.local_addr().unwrap().port();
        let gate = Arc::new(tokio::sync::Notify::new());
        let origin_gate = gate.clone();
        let origin = tokio::spawn(async move {
            loop {
                if let Ok((stream, _)) = mock_listener.accept().await {
                    let origin_gate = origin_gate.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let gate = origin_gate.clone();
                            async move {
                                let uri = req.uri().to_string();
                                if uri == "/upload" || uri == "/upload-stream" {
                                    let length = req.headers().get("content-length").cloned();
                                    let mut body = req.into_body();
                                    let mut size = 0;
                                    while let Some(frame) = body.frame().await {
                                        let data = frame.unwrap().into_data().unwrap();
                                        if uri == "/upload-stream" && size == 0 && !data.is_empty()
                                        {
                                            gate.notify_one();
                                        }
                                        assert!(data.iter().all(|&b| b == 42));
                                        size += data.len();
                                    }
                                    if uri == "/upload" {
                                        assert_eq!(length.unwrap(), size.to_string());
                                    }
                                    return Ok(Response::new(
                                        Full::new(Bytes::from(size.to_string())).boxed_unsync(),
                                    ));
                                }
                                if uri == "/exact-html" {
                                    return Ok(Response::builder()
                                        .header("content-type", "text/html")
                                        .body(
                                            Full::new(Bytes::from(vec![b'x'; 8 * MIB]))
                                                .boxed_unsync(),
                                        )
                                        .unwrap());
                                }
                                if uri == "/download" || uri == "/overflow" {
                                    let html = uri == "/overflow";
                                    let size = if html { 8 * MIB + 1 } else { 64 * MIB };
                                    let pause = if html { size } else { 65536 };
                                    let chunks = futures_util::stream::unfold(
                                        (0usize, gate),
                                        move |(pos, gate)| async move {
                                            if pos == size + 4 {
                                                return None;
                                            }
                                            if pos == pause {
                                                gate.notified().await;
                                            }
                                            let n = if pos == size {
                                                4
                                            } else {
                                                (size - pos).min(65536)
                                            };
                                            let data = Bytes::from(vec![
                                                b'a' + ((pos / 65536) % 26)
                                                    as u8;
                                                n
                                            ]);
                                            Some((
                                                Ok::<_, Infallible>(hyper::body::Frame::data(data)),
                                                (pos + n, gate),
                                            ))
                                        },
                                    );
                                    return Ok(Response::builder()
                                        .header(
                                            "content-type",
                                            if html {
                                                "text/html"
                                            } else {
                                                "application/octet-stream"
                                            },
                                        )
                                        .body(
                                            http_body_util::StreamBody::new(chunks).boxed_unsync(),
                                        )
                                        .unwrap());
                                }
                                if uri.contains("adgod-ad-test.js") {
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .body(
                                                Full::new(Bytes::from_static(b"/* real ad */"))
                                                    .boxed_unsync(),
                                            )
                                            .unwrap(),
                                    )
                                } else if uri.contains("/binary.gz") {
                                    let mut enc =
                                        GzEncoder::new(Vec::new(), Compression::default());
                                    enc.write_all(b"RAW_GZIP_PAYLOAD").unwrap();
                                    let gz = enc.finish().unwrap();
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("content-type", "application/json")
                                            .header("content-encoding", "gzip")
                                            .body(Full::new(Bytes::from(gz)).boxed_unsync())
                                            .unwrap(),
                                    )
                                } else if uri.contains("/slow-stream") {
                                    let chunks =
                                        futures_util::stream::unfold(0, |state| async move {
                                            match state {
                                                0 => Some((
                                                    Ok::<_, Infallible>(hyper::body::Frame::data(
                                                        Bytes::from_static(b"first"),
                                                    )),
                                                    1,
                                                )),
                                                1 => {
                                                    let delay =
                                                        if std::env::var_os("ADGOD_TEST_LONG_SSE")
                                                            .is_some()
                                                        {
                                                            Duration::from_secs(32)
                                                        } else {
                                                            Duration::from_millis(300)
                                                        };
                                                    tokio::time::sleep(delay).await;
                                                    Some((
                                                        Ok::<_, Infallible>(
                                                            hyper::body::Frame::data(
                                                                Bytes::from_static(b"second"),
                                                            ),
                                                        ),
                                                        2,
                                                    ))
                                                }
                                                _ => None,
                                            }
                                        });
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("content-type", "text/event-stream")
                                            .body(
                                                http_body_util::StreamBody::new(chunks)
                                                    .boxed_unsync(),
                                            )
                                            .unwrap(),
                                    )
                                } else {
                                    let html = format!(
                                    "<html><head><title>Mock</title></head><body>OK:{uri}</body></html>"
                                );
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("content-type", "text/html; charset=utf-8")
                                            .body(Full::new(Bytes::from(html)).boxed_unsync())
                                            .unwrap(),
                                    )
                                }
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        });

        // 2. Start AdGod proxy on ephemeral port
        let mut settings = AppSettings { protection_enabled: true, ..Default::default() };
        if let Some((dns_addr, _)) = &mock_dns {
            settings.dns.enabled = true;
            settings.dns.cache_enabled = true;
            settings.dns.servers.truncate(1);
            settings.dns.servers[0].protocol = crate::config::models::DnsProtocol::Udp;
            settings.dns.servers[0].endpoint = dns_addr.to_string();
            settings.dns.selected_server_id = settings.dns.servers[0].id.clone();
        } else {
            settings.dns.enabled = false;
        }
        settings.network.https_browsers_only = false;
        settings.extensions.push(parse_userscript(
            "t-ext".into(),
            "// ==UserScript==\n// @name MockExt\n// @match *://*/*\n// ==/UserScript==\nwindow.__mockExt=true;",
            None,
            true,
        ));
        let adblock = AdblockManager::new(&settings, &tmp);
        let bs = BrowsingSecurityEngine::new(&tmp);
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
        let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
        let dns_for_soak = dns.clone();
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        ca.set_installed_for_test(is_mixed);
        let upstream_direct = if let Some((https_port, origin_ca_pem, _)) = &mock_https {
            reqwest::Client::builder()
                .no_proxy()
                .no_gzip()
                .no_brotli()
                .no_deflate()
                .add_root_certificate(
                    reqwest::Certificate::from_pem(origin_ca_pem.as_bytes()).unwrap(),
                )
                .resolve(
                    "mitm.adgod.test",
                    SocketAddr::from(([127, 0, 0, 1], *https_port)),
                )
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(30))
                .danger_accept_invalid_certs(false)
                .build()
                .unwrap()
        } else {
            ProxyContext::build_direct_client(dns.clone())
        };
        let ctx = ProxyContext {
            data_dir: tmp.clone(),
            settings: Arc::new(arc_swap::ArcSwap::from_pointee(settings.clone())),
            adblock,
            browsing_security: bs,
            dns,
            log_bus: log_bus.clone(),
            stats_db: stats_db.clone(),
            upstream_direct,
            upstream_proxied: Arc::new(arc_swap::ArcSwap::from_pointee(
                ProxyContext::build_proxied_client(&settings),
            )),
            pinned_bypass_hosts: Arc::new(DashSet::new()),
            tls_fail_counts: Arc::new(DashMap::new()),
            auto_bypass_https_apps: Arc::new(DashSet::new()),
            discovered_apps: Arc::new(DashMap::new()),
        };

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = probe.local_addr().unwrap().port();
        drop(probe);

        let ca_for_test = ca.clone();
        let server = ProxyServer::new(ctx.clone(), ca);
        server
            .ensure_started("127.0.0.1".into(), proxy_port)
            .await
            .unwrap();
        // Regression test: calling ensure_started twice on the same port must NOT kill listener
        server
            .ensure_started("127.0.0.1".into(), proxy_port)
            .await
            .unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(server.ensure_started("127.0.0.1".into(), occupied.local_addr().unwrap().port()).await.is_err());
        // The following traffic still has to succeed on the original port.

        let client = reqwest::Client::builder()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{proxy_port}")).unwrap())
            .build()
            .unwrap();

        if benchmark {
            use futures_util::{stream, StreamExt};
            use std::time::Instant;
            let rounds = std::env::var("ADGOD_SOAK_ROUNDS")
                .map(|s| s.parse::<usize>().expect("invalid soak rounds")).unwrap_or(1);
            assert!((1..=5760).contains(&rounds)); // Up to eight hours at five seconds per round.
            let socks = is_mixed.then(|| {
                reqwest::Client::builder()
                    .proxy(reqwest::Proxy::all(format!("socks5://127.0.0.1:{proxy_port}")).unwrap())
                    .pool_max_idle_per_host(0) // One tunnel and one log per round.
                    .timeout(Duration::from_secs(10))
                    .build().unwrap()
            });
            let https_client = is_mixed.then(|| {
                reqwest::Client::builder()
                    .no_gzip()
                    .no_brotli()
                    .no_deflate()
                    .add_root_certificate(
                        reqwest::Certificate::from_pem(ca_for_test.cert_pem().as_bytes()).unwrap(),
                    )
                    .proxy(reqwest::Proxy::https(format!("http://127.0.0.1:{proxy_port}")).unwrap())
                    .pool_max_idle_per_host(0)
                    .timeout(Duration::from_secs(15))
                    .build()
                    .unwrap()
            });
            let mut cadence = tokio::time::interval(Duration::from_secs(5));
            cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut drained = 0;
            for round in 1..=rounds {
                cadence.tick().await;
                let start = Instant::now();
                let requests = stream::iter(0..512).map(|i| {
                    let client = client.clone();
                    async move {
                        let path = format!("/bench/{round}/{i}");
                        let sent = Instant::now();
                        let body = client.get(format!("http://127.0.0.1:{mock_port}{path}"))
                            .timeout(Duration::from_secs(10)).send().await.unwrap()
                            .error_for_status().unwrap().text().await.unwrap();
                        assert!(body.contains(&format!("OK:{path}</body>")));
                        sent.elapsed()
                    }
                }).buffer_unordered(16).collect::<Vec<_>>();
                let burst = async { (requests.await, start.elapsed()) };
                let ((mut times, elapsed), extra) = tokio::time::timeout(Duration::from_secs(60), async {
                    if let (Some(socks), Some(https_client)) = (&socks, &https_client) {
                        let probes = mixed_probes(
                            &client,
                            socks,
                            https_client,
                            &dns_for_soak,
                            mock_port,
                            round,
                        );
                        let (result, metrics) = tokio::join!(burst, probes);
                        (result, Some(metrics))
                    } else {
                        (burst.await, None)
                    }
                }).await.expect("soak round stalled");
                times.sort_unstable();
                assert_eq!(times.len(), 512);
                if round % 60 == 0 { stats_db.compact_history().unwrap(); }
                let total = stats_db.query_bundle("all").overview.total_requests;
                let expected_stats = if is_mixed { 523 * round } else { 512 * round };
                assert_eq!(total, expected_stats as u64);
                drained += log_bus.drain_pending().len();
                // Mixed adds SSE (1 stat, 1 log), SOCKS5 (0 stats, 1 log),
                // HTTPS MITM (8 stats, 8 logs), and DNS (2 blocked stats, 16 logs).
                let expected_logs = if is_mixed { 538 * round } else { 512 * round };
                assert_eq!(drained, expected_logs);
                let log_metrics = log_bus.metrics();
                let db_metrics = stats_db.metrics();
                for metrics in [&log_metrics, &db_metrics] {
                    assert_eq!(metrics["pendingLen"], 0);
                    assert_eq!(metrics["droppedPending"], 0);
                }
                assert_eq!(db_metrics["droppedRequeue"], 0);
                assert_eq!(db_metrics["flushFailures"], 0);
                let dns_cache = is_mixed.then(|| dns_for_soak.cache_stats());
                let size = |file| fs::metadata(tmp.join(file)).map_or(0, |m| m.len());
                eprintln!("sample {}", serde_json::json!({
                    "round": round, "requests": total, "logs": drained,
                    "log_bus": log_metrics, "stats_db": db_metrics, "shm": size("stats.db-shm"),
                    "db": size("stats.db"), "wal": size("stats.db-wal"),
                    "burst_rps": 512.0 / elapsed.as_secs_f64(),
                    "scenario": scenario, "sse_first_us": extra.map(|m| m.0),
                    "sse_total_us": extra.map(|m| m.1), "socks5_us": extra.map(|m| m.2),
                    "mitm_us": extra.map(|m| m.3), "dns_us": extra.map(|m| m.4),
                    "dns_cache_hits": dns_cache.as_ref().map(|s| s.hits),
                    "dns_cache_misses": dns_cache.as_ref().map(|s| s.misses),
                    "p50_us": times[255].as_micros(), "p95_us": times[486].as_micros(),
                    "p99_us": times[506].as_micros()
                }));
            }
            if rounds > 1 { cadence.tick().await; }
            server.stop();
            origin.abort();
            let _ = origin.await;
            if let Some((_, _, h)) = mock_https {
                h.abort();
                let _ = h.await;
            }
            if let Some((_, h)) = mock_dns {
                h.abort();
                let _ = h.await;
            }
            drop((client, https_client, socks, server, ctx, stats_db));
            let _ = fs::remove_dir_all(&tmp);
            return;
        }

        // Test A: Ad URL blocked
        let ad_resp = client
            .get(format!("http://127.0.0.1:{mock_port}/adgod-ad-test.js"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            ad_resp
                .headers()
                .get("x-adgod-blocked")
                .map(|v| v.to_str().unwrap()),
            Some("1")
        );

        // Test B: Normal HTML gets Cosmetic CSS + Userscript + WebRTC guard + tracking param stripped
        let html_resp = client
            .get(format!(
                "http://127.0.0.1:{mock_port}/hello?utm_source=ads&keep=1"
            ))
            .send()
            .await
            .unwrap();
        let body = html_resp.text().await.unwrap();
        assert!(body.contains("id=\"adgod-cosmetic\""));
        assert!(body.contains("window.__mockExt=true;"));
        assert!(body.contains("keep=1"));
        assert!(!body.contains("utm_source=ads"));

        let mut ws = TcpStream::connect(format!("127.0.0.1:{proxy_port}"))
            .await
            .unwrap();
        ws.write_all(format!("GET http://127.0.0.1:{mock_port}/ws HTTP/1.1\r\nHost: 127.0.0.1:{mock_port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").as_bytes()).await.unwrap();
        let mut ws_head = Vec::new();
        let mut one = [0u8; 1];
        while !ws_head.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut one).await.unwrap();
            ws_head.push(one[0]);
            assert!(ws_head.len() < 2048);
        }
        let ws_response = String::from_utf8_lossy(&ws_head);
        assert!(ws_response.starts_with("HTTP/1.1 200"), "ws_response={ws_response}");
        let mut ws_body = Vec::new();
        ws.read_to_end(&mut ws_body).await.unwrap();
        assert!(String::from_utf8_lossy(&ws_body).contains("WebSocket upstream returned 200"));

        // Test C: Regression test — non-HTML gzip bytes pass through untouched (no double decompression!)
        let gz_resp = client
            .get(format!("http://127.0.0.1:{mock_port}/binary.gz"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            gz_resp
                .headers()
                .get("content-encoding")
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        let gz_bytes = gz_resp.bytes().await.unwrap();
        assert!(
            gz_bytes.starts_with(&[0x1f, 0x8b]),
            "Expected raw gzip magic header"
        );

        // Event-stream bodies are passed through as streaming bodies.
        let request_started = Instant::now();
        let mut stream_resp = client
            .get(format!("http://127.0.0.1:{mock_port}/slow-stream"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            stream_resp.headers().get("content-type").unwrap(),
            "text/event-stream"
        );
        let first_frame = stream_resp.chunk().await.unwrap().unwrap();
        assert_eq!(first_frame, Bytes::from_static(b"first"));
        assert!(
            request_started.elapsed() < Duration::from_millis(250),
            "first SSE chunk was delayed until the second upstream chunk"
        );
        let second_frame = stream_resp.chunk().await.unwrap().unwrap();
        assert_eq!(second_frame, Bytes::from_static(b"second"));

        tokio::time::timeout(
            Duration::from_secs(30),
            check_large_transfers(&client, mock_port, &gate),
        )
        .await
        .expect("large transfer stalled before the origin could finish");

        // Test D: Regression test — CONNECT pass-through works cleanly when Root CA is NOT installed
        let mut s = TcpStream::connect(format!("127.0.0.1:{proxy_port}"))
            .await
            .unwrap();
        s.write_all(
            format!(
                "CONNECT 127.0.0.1:{mock_port} HTTP/1.1\r\nHost: 127.0.0.1:{mock_port}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut head_buf = vec![0u8; 512];
        let n = s.read(&mut head_buf).await.unwrap();
        let head = String::from_utf8_lossy(&head_buf[..n]);
        assert!(
            head.contains("200"),
            "Expected 200 Connection Established, got: {head}"
        );
        s.write_all(
            format!(
                "GET /hello HTTP/1.1\r\nHost: 127.0.0.1:{mock_port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut tunnel_out = Vec::new();
        s.read_to_end(&mut tunnel_out).await.unwrap();
        assert!(String::from_utf8_lossy(&tunnel_out).contains("OK:"));

        // Force MITM on a local CONNECT and reject AdGod's leaf certificate
        // with an empty trust store, exercising a real client-side TLS failure.
        ca_for_test.set_installed_for_test(true);
        let mut tls_probe = TcpStream::connect(format!("127.0.0.1:{proxy_port}"))
            .await
            .unwrap();
        tls_probe
            .write_all(
                b"CONNECT tls-reject.example:443 HTTP/1.1\r\nHost: tls-reject.example:443\r\n\r\n",
            )
            .await
            .unwrap();
        let mut connect_head = vec![0u8; 512];
        let head_len = tls_probe.read(&mut connect_head).await.unwrap();
        assert!(String::from_utf8_lossy(&connect_head[..head_len]).contains("200"));
        let client_tls = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default().unwrap().clone(),
        )
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls));
        let server_name = rustls::pki_types::ServerName::try_from("tls-reject.example")
            .unwrap()
            .to_owned();
        let handshake_result = tokio::time::timeout(
            Duration::from_secs(2),
            connector.connect(server_name, tls_probe),
        )
        .await
        .expect("TLS certificate rejection should complete promptly");
        assert!(
            handshake_result.is_err(),
            "empty trust store must reject AdGod CA"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(ctx.should_exclude_https("tls-reject.example"));

        // A later CONNECT to the same host must skip MITM and tunnel directly.
        let fallback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fallback_port = fallback_listener.local_addr().unwrap().port();
        ctx.settings.rcu(|cur| {
            let mut cfg = cur.as_ref().clone();
            cfg.outbound_proxy.auto_chain = true;
            cfg.outbound_proxy.bypass_lan = false;
            cfg.outbound_proxy.auto_detected_proxy =
                Some(format!("http://127.0.0.1:{fallback_port}"));
            cfg.outbound_proxy.fallback_to_direct = false;
            Arc::new(cfg)
        });
        let fallback_server = tokio::spawn(async move {
            let (mut stream, _) = fallback_listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 512];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let request_text = String::from_utf8_lossy(&request);
            assert!(request_text.starts_with("CONNECT tls-reject.example:443 "));
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut tunnel_data = [0u8; 8];
            let n = stream.read(&mut tunnel_data).await.unwrap();
            assert_eq!(&tunnel_data[..n], b"probe");
            stream.write_all(b"tunnel-ok").await.unwrap();
        });

        let mut retry = TcpStream::connect(format!("127.0.0.1:{proxy_port}"))
            .await
            .unwrap();
        retry
            .write_all(
                b"CONNECT tls-reject.example:443 HTTP/1.1\r\nHost: tls-reject.example:443\r\n\r\n",
            )
            .await
            .unwrap();
        let mut retry_head = vec![0u8; 512];
        let retry_head_len = retry.read(&mut retry_head).await.unwrap();
        assert!(String::from_utf8_lossy(&retry_head[..retry_head_len]).contains("200"));
        retry.write_all(b"probe").await.unwrap();
        let mut fallback_reply = [0u8; 9];
        retry.read_exact(&mut fallback_reply).await.unwrap();
        assert_eq!(&fallback_reply, b"tunnel-ok");
        fallback_server.await.unwrap();

        let recent_logs = log_bus.snapshot(20);
        let failure_log = recent_logs
            .iter()
            .into_iter()
            .find(|event| {
                event.protocol == "HTTPS"
                    && event.request_type == "tunnel"
                    && event
                        .rule
                        .as_deref()
                        .map(|v| v.contains("TLS handshake bypassed"))
                        .unwrap_or(false)
            })
            .unwrap_or_else(|| {
                panic!(
                    "failed TLS handshake should be logged; recent={:?}",
                    recent_logs
                        .iter()
                        .map(|e| (
                            &e.protocol,
                            &e.method,
                            &e.request_type,
                            &e.rule,
                            &e.filter_list
                        ))
                        .collect::<Vec<_>>()
                )
            });
        assert!(failure_log
            .filter_list
            .as_deref()
            .unwrap()
            .contains("当前连接已终止"));

        // Test E: Logs & SQLite stats updated
        let logs = log_bus.snapshot(20);
        assert!(logs.iter().any(|l| l.status == LogStatus::Blocked));
        assert!(logs.iter().any(|l| l.status == LogStatus::Modified));
        let bundle = stats_db.query_bundle("24h");
        assert!(bundle.overview.ads_blocked >= 1);
        assert!(bundle.overview.total_requests >= 2);

        server.stop();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn chains_through_upstream_proxy_and_accepts_socks5_inbound() {
        crate::install_crypto_provider();
        let tmp = std::env::temp_dir().join(format!("adgod_chain_e2e_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();

        // 1. Mock origin HTTP server
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_port = origin_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if let Ok((stream, _)) = origin_listener.accept().await {
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(|_req: Request<Incoming>| async move {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("content-type", "text/html; charset=utf-8")
                                    .body(Full::new(Bytes::from_static(
                                        b"<html><head><title>Origin</title></head><body>ORIGIN_OK</body></html>",
                                    )))
                                    .unwrap(),
                            )
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        });

        // 2. Mock upstream HTTP proxy that stamps X-Via-Upstream: 1
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_client = reqwest::Client::builder().no_proxy().build().unwrap();
        tokio::spawn(async move {
            loop {
                if let Ok((stream, _)) = up_listener.accept().await {
                    let c = up_client.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let c = c.clone();
                            async move {
                                if req.method() == Method::CONNECT {
                                    let auth = req
                                        .uri()
                                        .authority()
                                        .map(|a| a.to_string())
                                        .unwrap_or_default();
                                    tokio::spawn(async move {
                                        if let Ok(upgraded) = hyper::upgrade::on(req).await {
                                            if let Ok(mut up) = TcpStream::connect(&auth).await {
                                                let mut io = TokioIo::new(upgraded);
                                                let _ =
                                                    tokio::io::copy_bidirectional(&mut io, &mut up)
                                                        .await;
                                            }
                                        }
                                    });
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    );
                                }
                                let url = req.uri().to_string();
                                let resp = c.get(&url).send().await.unwrap();
                                let body = resp.bytes().await.unwrap();
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(200)
                                        .header("content-type", "text/html; charset=utf-8")
                                        .header("x-via-upstream", "1")
                                        .body(Full::new(body))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(io, svc)
                            .with_upgrades()
                            .await;
                    });
                }
            }
        });

        // 3. Configure AdGod to chain via mock upstream proxy (including loopback for test)
        let mut settings = AppSettings { protection_enabled: true, ..Default::default() };
        settings.dns.enabled = false;
        settings.outbound_proxy.auto_chain = true;
        settings.outbound_proxy.bypass_lan = false;
        settings.outbound_proxy.auto_detected_proxy = Some(format!("http://127.0.0.1:{up_port}"));

        let settings_arc = Arc::new(arc_swap::ArcSwap::from_pointee(settings.clone()));
        let adblock = AdblockManager::new(&settings, &tmp);
        let bs = BrowsingSecurityEngine::new(&tmp);
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
        let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        let ctx = ProxyContext {
            data_dir: tmp.clone(),
            settings: settings_arc.clone(),
            adblock,
            browsing_security: bs,
            dns: dns.clone(),
            log_bus: log_bus.clone(),
            stats_db,
            upstream_direct: ProxyContext::build_direct_client(dns),
            upstream_proxied: Arc::new(arc_swap::ArcSwap::from_pointee(
                ProxyContext::build_proxied_client(&settings),
            )),
            pinned_bypass_hosts: Arc::new(DashSet::new()),
            tls_fail_counts: Arc::new(DashMap::new()),
            auto_bypass_https_apps: Arc::new(DashSet::new()),
            discovered_apps: Arc::new(DashMap::new()),
        };

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = probe.local_addr().unwrap().port();
        drop(probe);

        let server = ProxyServer::new(ctx, ca);
        server.start("127.0.0.1".into(), proxy_port).await.unwrap();

        // A. HTTP request chains through upstream proxy AND still gets cosmetic CSS injection
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::http(format!("http://127.0.0.1:{proxy_port}")).unwrap())
            .build()
            .unwrap();
        let resp = client
            .get(format!("http://127.0.0.1:{origin_port}/page"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.headers()
                .get("x-via-upstream")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let body = resp.text().await.unwrap();
        assert!(body.contains("ORIGIN_OK"));
        assert!(body.contains("adgod-cosmetic"));

        // B. Standalone proxy mode: protection_enabled = false, outbound_proxy.enabled = true
        //    Traffic still chains via upstream proxy, WITHOUT ad-blocking / CSS injection
        settings_arc.rcu(|cur| {
            let mut next = cur.as_ref().clone();
            next.protection_enabled = false;
            Arc::new(next)
        });
        let resp_standalone = client
            .get(format!("http://127.0.0.1:{origin_port}/standalone"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp_standalone
                .headers()
                .get("x-via-upstream")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let body_standalone = resp_standalone.text().await.unwrap();
        assert!(body_standalone.contains("ORIGIN_OK"));
        assert!(!body_standalone.contains("adgod-cosmetic"));

        // Re-enable for SOCKS5 check
        settings_arc.rcu(|cur| {
            let mut next = cur.as_ref().clone();
            next.protection_enabled = true;
            Arc::new(next)
        });

        // B. Mixed SOCKS5 inbound handshake succeeds directly on the same port
        let mut s = TcpStream::connect(format!("127.0.0.1:{proxy_port}"))
            .await
            .unwrap();
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet, [0x05, 0x00]);
        let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        req.extend_from_slice(&origin_port.to_be_bytes());
        s.write_all(&req).await.unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        s.write_all(
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("ORIGIN_OK"));

        server.stop();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn forwards_plain_websocket_upgrade_bidirectionally() {
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_port = ws_listener.local_addr().unwrap().port();
        let ws_origin = tokio::spawn(async move {
            let (mut sock, _) = ws_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 2048];
            let mut got = Vec::new();
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    return;
                }
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req = String::from_utf8_lossy(&got);
            assert!(req.contains("Upgrade: websocket") || req.contains("upgrade: websocket"));
            sock.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\nREADY",
            )
            .await
            .unwrap();
            let mut ping = [0u8; 4];
            sock.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"PING");
            sock.write_all(b"PONG").await.unwrap();
        });

        let tmp = std::env::temp_dir().join(format!("adgod_ws_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        let settings = AppSettings::default();
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
        let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        let ctx = ProxyContext {
            data_dir: tmp.clone(),
            settings: Arc::new(arc_swap::ArcSwap::from_pointee(settings.clone())),
            adblock: AdblockManager::new_fast(&settings),
            browsing_security: BrowsingSecurityEngine::new(&tmp),
            dns: dns.clone(),
            log_bus: log_bus.clone(),
            stats_db,
            upstream_direct: ProxyContext::build_direct_client(dns),
            upstream_proxied: Arc::new(arc_swap::ArcSwap::from_pointee(None)),
            pinned_bypass_hosts: Arc::new(DashSet::new()),
            tls_fail_counts: Arc::new(DashMap::new()),
            auto_bypass_https_apps: Arc::new(DashSet::new()),
            discovered_apps: Arc::new(DashMap::new()),
        };
        let server = ProxyServer::new(ctx, ca);
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_port = probe.local_addr().unwrap().port();
        drop(probe);
        server.ensure_started("127.0.0.1".into(), proxy_port).await.unwrap();

        let mut client = TcpStream::connect(format!("127.0.0.1:{proxy_port}"))
            .await
            .unwrap();
        client
            .write_all(
                format!(
                    "GET http://127.0.0.1:{ws_port}/chat HTTP/1.1\r\nHost: 127.0.0.1:{ws_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        let mut resp = Vec::new();
        let mut tmp_buf = [0u8; 512];
        let header_end = loop {
            let n = client.read(&mut tmp_buf).await.unwrap();
            assert!(n > 0);
            resp.extend_from_slice(&tmp_buf[..n]);
            if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let header = String::from_utf8_lossy(&resp[..header_end]);
        assert!(header.contains("101 Switching Protocols"), "header={header}");
        let mut body_tail = resp[header_end + 4..].to_vec();
        while body_tail.len() < 5 {
            let n = client.read(&mut tmp_buf).await.unwrap();
            body_tail.extend_from_slice(&tmp_buf[..n]);
        }
        assert_eq!(&body_tail[..5], b"READY");

        client.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"PONG");

        ws_origin.await.unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&tmp);
    }
}
