use crate::config::models::{DnsProtocol, DnsServerPreset};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use lru::LruCache;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

const MAX_DNS_WIRE_BYTES: usize = u16::MAX as usize;
const DNS_IO_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_DOH_CLIENTS: usize = 16;
const MAX_DOT_IDLE_PER_HOST: usize = 4;
const MAX_DOT_POOL_KEYS: usize = 16;
const DOT_IDLE_TTL: Duration = Duration::from_secs(30);

type ClientKey = (String, Option<String>, Option<String>);
type ClientSlot = Arc<OnceLock<Result<reqwest::Client, String>>>;
static DOH_CLIENTS: OnceLock<Mutex<LruCache<ClientKey, ClientSlot>>> = OnceLock::new();

struct IdleDotConn {
    stream: TlsStream<TcpStream>,
    last_used: Instant,
}

type DotPoolKey = (SocketAddr, String);
static DOT_POOL: OnceLock<Mutex<HashMap<DotPoolKey, Vec<IdleDotConn>>>> = OnceLock::new();

fn reset_dot_pool() {
    if let Some(pool) = DOT_POOL.get() {
        pool.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

pub(crate) fn reset_doh_clients() {
    if let Some(clients) = DOH_CLIENTS.get() {
        clients.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
    reset_dot_pool();
}

fn take_pooled_dot(key: &DotPoolKey) -> Option<TlsStream<TcpStream>> {
    let pool = DOT_POOL.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = pool.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let list = map.get_mut(key)?;
    list.retain(|entry| now.saturating_duration_since(entry.last_used) <= DOT_IDLE_TTL);
    let conn = list.pop().map(|entry| entry.stream);
    if list.is_empty() {
        map.remove(key);
    }
    conn
}

fn put_pooled_dot(key: DotPoolKey, stream: TlsStream<TcpStream>) {
    let pool = DOT_POOL.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = pool.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if !map.contains_key(&key) && map.len() >= MAX_DOT_POOL_KEYS {
        map.retain(|_, list| {
            list.retain(|entry| now.saturating_duration_since(entry.last_used) <= DOT_IDLE_TTL);
            !list.is_empty()
        });
        if map.len() >= MAX_DOT_POOL_KEYS {
            if let Some(evict_key) = map.keys().next().cloned() {
                map.remove(&evict_key);
            }
        }
    }
    let list = map.entry(key).or_default();
    list.retain(|entry| now.saturating_duration_since(entry.last_used) <= DOT_IDLE_TTL);
    if list.len() >= MAX_DOT_IDLE_PER_HOST {
        list.remove(0);
    }
    list.push(IdleDotConn {
        stream,
        last_used: now,
    });
}

fn doh_client(
    server: &DnsServerPreset,
    proxy_url: Option<&str>,
) -> Result<reqwest::Client, String> {
    let key = (
        server.endpoint.clone(),
        server.bootstrap_ip.clone(),
        proxy_url.map(str::to_owned),
    );
    let clients =
        DOH_CLIENTS.get_or_init(|| Mutex::new(LruCache::new(MAX_DOH_CLIENTS.try_into().unwrap())));
    let slot = clients
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert(key.clone(), ClientSlot::default)
        .clone();
    let result = slot.get_or_init(|| build_doh_client(server, proxy_url));
    if result.is_err() {
        let mut cache = clients.lock().unwrap_or_else(|e| e.into_inner());
        if cache.peek(&key).is_some_and(|v| Arc::ptr_eq(v, &slot)) {
            cache.pop(&key);
        }
    }
    result.clone()
}

fn build_doh_client(
    server: &DnsServerPreset,
    proxy_url: Option<&str>,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .timeout(Duration::from_secs(5))
        .connect_timeout(Duration::from_secs(3))
        .pool_max_idle_per_host(8)
        .pool_idle_timeout(Duration::from_secs(90));
    if let Some(proxy_url) = proxy_url {
        let proxy = reqwest::Proxy::all(proxy_url)
            .map_err(|e| format!("DoH proxy configuration error: {e}"))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
        if let (Ok(parsed), Some(ip_str)) =
            (url::Url::parse(&server.endpoint), &server.bootstrap_ip)
        {
            if let (Some(host), Ok(ip)) = (parsed.host_str(), ip_str.parse::<IpAddr>()) {
                let port = parsed.port_or_known_default().unwrap_or(443);
                builder = builder.resolve(host, SocketAddr::new(ip, port));
            }
        }
    }
    builder.build().map_err(|e| format!("DoH client err: {e}"))
}

pub async fn forward_query(
    server: &DnsServerPreset,
    query_wire: &[u8],
    proxy_url: Option<&str>,
    fallback: bool,
) -> Result<Vec<u8>, String> {
    let request = Message::from_vec(query_wire).map_err(|e| e.to_string())?;
    let mut wire = match server.protocol {
        DnsProtocol::Doh => forward_doh(server, query_wire, proxy_url, fallback).await,
        DnsProtocol::Dot => {
            tokio::time::timeout(Duration::from_secs(10), forward_dot(server, query_wire))
                .await
                .map_err(|_| "DoT timeout".to_string())?
        }
        DnsProtocol::Udp => return forward_udp(server, query_wire, &request).await,
    }?;
    if server.protocol == DnsProtocol::Doh && wire.starts_with(&[0, 0]) {
        wire[..2].copy_from_slice(&request.id().to_be_bytes());
    }
    if !matches_response(&request, &wire) {
        return Err("Mismatched DNS response".into());
    }
    Ok(wire)
}

fn matches_response(req: &Message, wire: &[u8]) -> bool {
    Message::from_vec(wire).is_ok_and(|resp| {
        resp.message_type() == MessageType::Response
            && resp.id() == req.id()
            && resp.op_code() == req.op_code()
            && resp.queries() == req.queries()
    })
}

async fn read_doh(mut resp: reqwest::Response) -> Result<Vec<u8>, String> {
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_DNS_WIRE_BYTES as u64)
    {
        return Err("DoH response too large".into());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("DoH read error: {e}"))?
    {
        if chunk.len() > MAX_DNS_WIRE_BYTES - bytes.len() {
            return Err("DoH response too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() < 12 {
        return Err("Short DoH response".into());
    }
    Ok(bytes)
}

async fn forward_doh(
    server: &DnsServerPreset,
    query_wire: &[u8],
    proxy_url: Option<&str>,
    fallback: bool,
) -> Result<Vec<u8>, String> {
    if proxy_url.is_some() {
        if let Ok(client) = doh_client(server, proxy_url) {
            if let Ok(resp) = client
                .post(&server.endpoint)
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .body(query_wire.to_vec())
                .send()
                .await
            {
                if resp.status().is_success() {
                    return read_doh(resp).await;
                }
            }
        }
    }

    if proxy_url.is_some() && !fallback {
        return Err("DoH proxy unavailable; direct fallback disabled".into());
    }
    let client = doh_client(server, None)?;
    let resp = client
        .post(&server.endpoint)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query_wire.to_vec())
        .send()
        .await
        .map_err(|e| format!("DoH request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("DoH HTTP {}", resp.status()));
    }
    read_doh(resp).await
}

async fn exchange_dot_on_stream(
    tls: &mut TlsStream<TcpStream>,
    query_wire: &[u8],
) -> Result<Vec<u8>, String> {
    let len = (query_wire.len() as u16).to_be_bytes();
    tokio::time::timeout(DNS_IO_TIMEOUT, tls.write_all(&len))
        .await
        .map_err(|_| "DoT write length timeout".to_string())?
        .map_err(|e| e.to_string())?;
    tokio::time::timeout(DNS_IO_TIMEOUT, tls.write_all(query_wire))
        .await
        .map_err(|_| "DoT write body timeout".to_string())?
        .map_err(|e| e.to_string())?;
    tokio::time::timeout(DNS_IO_TIMEOUT, tls.flush())
        .await
        .map_err(|_| "DoT flush timeout".to_string())?
        .map_err(|e| e.to_string())?;

    let mut resp_len_buf = [0u8; 2];
    tokio::time::timeout(DNS_IO_TIMEOUT, tls.read_exact(&mut resp_len_buf))
        .await
        .map_err(|_| "DoT read length timeout".to_string())?
        .map_err(|e| format!("DoT read length err: {e}"))?;
    let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
    if resp_len < 12 {
        return Err("DoT response is shorter than a DNS header".to_string());
    }
    let mut buf = vec![0u8; resp_len];
    tokio::time::timeout(DNS_IO_TIMEOUT, tls.read_exact(&mut buf))
        .await
        .map_err(|_| "DoT read body timeout".to_string())?
        .map_err(|e| format!("DoT read body err: {e}"))?;
    Ok(buf)
}

async fn forward_dot_with_connector(
    connector: &TlsConnector,
    target_addr: SocketAddr,
    host: &str,
    query_wire: &[u8],
) -> Result<Vec<u8>, String> {
    let key = (target_addr, host.to_ascii_lowercase());
    if let Some(mut pooled) = take_pooled_dot(&key) {
        if let Ok(resp) = exchange_dot_on_stream(&mut pooled, query_wire).await {
            put_pooled_dot(key, pooled);
            return Ok(resp);
        }
    }

    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| "Invalid DoT server name".to_string())?;
    let tcp = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(target_addr))
        .await
        .map_err(|_| "DoT TCP connect timeout".to_string())?
        .map_err(|e| format!("DoT TCP connect error: {e}"))?;
    let mut tls = tokio::time::timeout(Duration::from_secs(4), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "DoT TLS timeout".to_string())?
        .map_err(|e| format!("DoT TLS error: {e}"))?;

    let resp = exchange_dot_on_stream(&mut tls, query_wire).await?;
    put_pooled_dot(key, tls);
    Ok(resp)
}

async fn forward_dot(server: &DnsServerPreset, query_wire: &[u8]) -> Result<Vec<u8>, String> {
    let host_raw = server
        .endpoint
        .trim()
        .trim_start_matches("tls://")
        .split('/')
        .next()
        .unwrap_or("");
    let (host, port) = if let Some((h, p)) = host_raw.rsplit_once(':') {
        (h, p.parse::<u16>().unwrap_or(853))
    } else {
        (host_raw, 853u16)
    };

    let target_addr: SocketAddr = if let Some(ip_str) = &server.bootstrap_ip {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            SocketAddr::new(ip, port)
        } else {
            tokio::net::lookup_host((host, port))
                .await
                .map_err(|e| format!("DoT lookup failed: {e}"))?
                .next()
                .ok_or_else(|| "DoT host has no addresses".to_string())?
        }
    } else {
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| format!("DoT lookup failed: {e}"))?
            .next()
            .ok_or_else(|| "DoT host has no addresses".to_string())?
    };

    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    let connector = CONNECTOR.get_or_init(|| {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .expect("TLS provider not initialized"),
        )
        .with_safe_default_protocol_versions()
        .expect("valid TLS protocol versions")
        .with_root_certificates(root_store)
        .with_no_client_auth();
        TlsConnector::from(Arc::new(tls_cfg))
    });
    forward_dot_with_connector(connector, target_addr, host, query_wire).await
}

async fn forward_udp(
    server: &DnsServerPreset,
    query_wire: &[u8],
    request: &Message,
) -> Result<Vec<u8>, String> {
    if query_wire.len() < 2 {
        return Err("DNS query is missing a transaction ID".to_string());
    }
    let endpoint = server.endpoint.trim().trim_start_matches("udp://");
    let addr: SocketAddr = if endpoint.contains(':') {
        endpoint
            .parse()
            .map_err(|e| format!("Invalid UDP DNS addr: {e}"))?
    } else {
        format!("{endpoint}:53")
            .parse()
            .map_err(|e| format!("Invalid UDP DNS addr: {e}"))?
    };

    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| e.to_string())?;
    let deadline = tokio::time::Instant::now() + DNS_IO_TIMEOUT;
    tokio::time::timeout_at(deadline, sock.send_to(query_wire, addr))
        .await
        .map_err(|_| "UDP DNS send timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; MAX_DNS_WIRE_BYTES];
    for _ in 0..16 {
        let (n, source) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf))
            .await
            .map_err(|_| "UDP DNS timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if source != addr
            || n < 12
            || buf[0..2] != query_wire[0..2]
            || !matches_response(request, &buf[..n])
        {
            continue;
        }
        return Ok(buf[..n].to_vec());
    }
    Err("Too many unrelated UDP replies".into())
}

pub fn build_dns_query(domain: &str, qtype: RecordType, tx_id: u16) -> Result<Vec<u8>, String> {
    let mut msg = Message::new();
    msg.set_id(tx_id);
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    let fqdn = if domain.ends_with('.') {
        domain.to_string()
    } else {
        format!("{domain}.")
    };
    let name = Name::from_str(&fqdn).map_err(|e| e.to_string())?;
    msg.add_query(Query::query(name, qtype));
    msg.to_vec().map_err(|e| e.to_string())
}

pub fn build_a_query(domain: &str, tx_id: u16) -> Result<Vec<u8>, String> {
    build_dns_query(domain, RecordType::A, tx_id)
}

pub async fn measure_server_latency(
    server: &DnsServerPreset,
    proxy_url: Option<&str>,
    fallback: bool,
) -> Result<u64, String> {
    let query = build_a_query("example.com", 0x1337)?;
    let start = Instant::now();
    let _ = forward_query(server, &query, proxy_url, fallback).await?;
    Ok(start.elapsed().as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::models::DnsSettings;
    use http_body_util::{BodyExt, Full};
    use hyper::{body::Incoming, service::service_fn, Request, Response};
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn doh_loopback_reuse_and_fallback_policy() {
        crate::install_crypto_provider();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut server = DnsSettings::default().servers.remove(0);
        server.protocol = DnsProtocol::Doh;
        server.endpoint = format!("http://{}/dns-query", listener.local_addr().unwrap());
        server.bootstrap_ip = None;
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let mock = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let service = service_fn(|req: Request<Incoming>| async move {
                        let mut wire = req.into_body().collect().await?.to_bytes().to_vec();
                        wire[2] |= 0x80;
                        Ok::<_, hyper::Error>(Response::new(Full::new(bytes::Bytes::from(wire))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        let query = build_a_query("test.example", 123).unwrap();
        let invalid_proxy = Some("http://[invalid");
        assert!(forward_query(&server, &query, invalid_proxy, false)
            .await
            .is_err());
        assert_eq!(accepted.load(Ordering::Relaxed), 0);
        forward_query(&server, &query, invalid_proxy, true)
            .await
            .unwrap();
        for id in 1..=32 {
            let q = build_a_query("test.example", id).unwrap();
            let wire = forward_query(&server, &q, None, false).await.unwrap();
            assert_eq!(Message::from_vec(&wire).unwrap().id(), id);
        }
        assert_eq!(accepted.load(Ordering::Relaxed), 1);
        reset_doh_clients();
        forward_query(&server, &query, None, false).await.unwrap();
        assert_eq!(accepted.load(Ordering::Relaxed), 2);
        mock.abort();
        let _ = mock.await;
    }

    #[tokio::test]
    async fn doh_rejects_oversize_before_eof() {
        crate::install_crypto_provider();
        for chunked in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            let mock = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                assert!(stream.read(&mut [0; 1024]).await.unwrap() > 0);
                if chunked {
                    stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10000\r\n",
                        )
                        .await
                        .unwrap();
                    stream.write_all(&vec![0; 65536]).await.unwrap();
                } else {
                    stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n")
                        .await
                        .unwrap();
                }
                std::future::pending::<()>().await;
                drop(stream);
            });
            let resp = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap()
                .get(url)
                .send()
                .await
                .unwrap();
            assert_eq!(read_doh(resp).await.unwrap_err(), "DoH response too large");
            mock.abort();
            let _ = mock.await;
        }
    }

    #[tokio::test]
    async fn dot_reuses_pooled_tls_connection() {
        use rcgen::generate_simple_self_signed;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::rustls::ServerConfig;
        use tokio_rustls::TlsAcceptor;

        crate::install_crypto_provider();
        let certified = generate_simple_self_signed(vec!["dot.local".to_string()]).unwrap();
        let cert_der = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.key_pair.serialize_der(),
        ));
        let provider = tokio_rustls::rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap();
        let server_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.to_vec())], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let mut root_store = RootCertStore::empty();
        root_store.add(CertificateDer::from(cert_der.to_vec())).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_srv = accepted.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { break };
                accepted_srv.fetch_add(1, Ordering::Relaxed);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else { return };
                    loop {
                        let mut len_buf = [0u8; 2];
                        if tls.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u16::from_be_bytes(len_buf) as usize;
                        let mut req_buf = vec![0u8; len];
                        if tls.read_exact(&mut req_buf).await.is_err() {
                            break;
                        }
                        let req = Message::from_vec(&req_buf).unwrap();
                        let mut resp = Message::new();
                        resp.set_id(req.id());
                        resp.set_message_type(MessageType::Response);
                        for q in req.queries() {
                            resp.add_query(q.clone());
                        }
                        let wire = resp.to_vec().unwrap();
                        let _ = tls.write_all(&(wire.len() as u16).to_be_bytes()).await;
                        let _ = tls.write_all(&wire).await;
                        let _ = tls.flush().await;
                        if req.id() == 0x1002 {
                            tls.shutdown().await.unwrap();
                            break;
                        }
                    }
                });
            }
        });

        let q1 = build_dns_query("pool.example", RecordType::A, 0x1001).unwrap();
        let q2 = build_dns_query("pool.example", RecordType::AAAA, 0x1002).unwrap();
        let r1 = forward_dot_with_connector(&connector, addr, "dot.local", &q1)
            .await
            .unwrap();
        let r2 = forward_dot_with_connector(&connector, addr, "dot.local", &q2)
            .await
            .unwrap();
        assert_eq!(Message::from_vec(&r1).unwrap().id(), 0x1001);
        assert_eq!(Message::from_vec(&r2).unwrap().id(), 0x1002);
        assert_eq!(accepted.load(Ordering::Relaxed), 1);

        // The upstream closed the idle TLS stream after answering q2.
        let r3 = forward_dot_with_connector(&connector, addr, "dot.local", &q1)
            .await
            .unwrap();
        assert_eq!(Message::from_vec(&r3).unwrap().id(), 0x1001);
        assert_eq!(accepted.load(Ordering::Relaxed), 2);

        reset_dot_pool();
        let r4 = forward_dot_with_connector(&connector, addr, "dot.local", &q1).await.unwrap();
        assert_eq!(Message::from_vec(&r4).unwrap().id(), 0x1001);
        assert_eq!(accepted.load(Ordering::Relaxed), 3);

        server.abort();
        let _ = server.await;
    }
}
