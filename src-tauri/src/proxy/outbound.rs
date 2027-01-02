use crate::config::models::{AppSettings, OutboundProtocol};
use base64::Engine as _;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;

pub trait Tunnel: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Tunnel for T {}
type TunnelStream = Box<dyn Tunnel>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundTarget {
    pub protocol: OutboundProtocol,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub label: String,
}

impl OutboundTarget {
    pub fn parse_uri(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("代理地址不能为空".into());
        }
        let normalized = if trimmed.contains("://") {
            trimmed.to_string()
        } else {
            format!("http://{trimmed}")
        };
        let parsed = Url::parse(&normalized).map_err(|e| format!("代理地址格式无效: {e}"))?;
        let protocol = match parsed.scheme().to_ascii_lowercase().as_str() {
            "http" => OutboundProtocol::Http,
            "https" => OutboundProtocol::Https,
            "socks5" | "socks5h" | "socks" => OutboundProtocol::Socks5,
            other => return Err(format!("不支持的代理协议: {other}")),
        };
        let host = parsed
            .host_str()
            .map(|h| h.trim_matches(['[', ']']).to_string())
            .filter(|h| !h.is_empty())
            .ok_or_else(|| "缺少代理主机名".to_string())?;
        let port = parsed.port().unwrap_or(match protocol {
            // url::Url normalizes an explicit :80 to None.
            OutboundProtocol::Http if trimmed.contains("://") || trimmed.ends_with(":80") => 80,
            OutboundProtocol::Http => 8080,
            OutboundProtocol::Https => 443,
            OutboundProtocol::Socks5 => 1080,
        });
        let username = if parsed.username().is_empty() {
            None
        } else {
            Some(parsed.username().to_string())
        };
        let password = parsed.password().map(String::from);
        let scheme = match protocol {
            OutboundProtocol::Http => "http",
            OutboundProtocol::Https => "https",
            OutboundProtocol::Socks5 => "socks5",
        };
        if port == 0 {
            return Err("代理端口不能为 0".into());
        }
        let label = if host.contains(':') {
            format!("{scheme}://[{host}]:{port}")
        } else {
            format!("{scheme}://{host}:{port}")
        };
        Ok(Self {
            protocol,
            host,
            port,
            username,
            password,
            label,
        })
    }

    pub fn to_reqwest_url(&self) -> String {
        let scheme = match self.protocol {
            OutboundProtocol::Http => "http",
            OutboundProtocol::Https => "https",
            // Use socks5h so DNS resolution happens remotely through the SOCKS5 proxy
            OutboundProtocol::Socks5 => "socks5h",
        };
        let host_fmt = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let (username, password) = match (&self.username, &self.password) {
            (Some(u), Some(p)) if !u.is_empty() => (
                Some(encode_userinfo(u)),
                Some(encode_userinfo(p)),
            ),
            (Some(u), None) if !u.is_empty() => (Some(encode_userinfo(u)), None),
            _ => (None, None),
        };
        match (&username, &password) {
            (Some(u), Some(p)) => {
                format!("{scheme}://{u}:{p}@{host_fmt}:{}", self.port)
            }
            (Some(u), None) => format!("{scheme}://{u}@{host_fmt}:{}", self.port),
            _ => format!("{scheme}://{host_fmt}:{}", self.port),
        }
    }

    pub fn is_self_loop(&self, self_host: &str, self_port: u16) -> bool {
        if self.port != self_port {
            return false;
        }
        let h = self.host.trim_end_matches('.');
        h.eq_ignore_ascii_case("localhost")
            || h.eq_ignore_ascii_case(self_host.trim_matches(['[', ']']))
            || h.parse::<IpAddr>().is_ok_and(|ip| {
                let ip = ip.to_canonical();
                ip.is_loopback() || ip.is_unspecified()
            })
    }
}

pub fn is_lan_or_loopback(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if clean == "localhost" || clean.ends_with(".local") || clean.ends_with(".lan") {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip.to_canonical() {
            IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
            }
        };
    }
    false
}

fn encode_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

pub fn resolve_active_target(settings: &AppSettings) -> Option<OutboundTarget> {
    let ob = &settings.outbound_proxy;
    let self_host = &settings.network.proxy_host;
    let self_port = settings.network.proxy_port;

    let mut candidate = if !ob.manual_proxy.trim().is_empty() {
        OutboundTarget::parse_uri(&ob.manual_proxy).ok()
    } else if ob.auto_chain {
        ob.auto_detected_proxy
            .as_deref()
            .and_then(|u| OutboundTarget::parse_uri(u).ok())
    } else {
        None
    }?;

    if candidate.is_self_loop(self_host, self_port) {
        return None;
    }
    // Attach DPAPI-stored credentials only when the URI itself carries none.
    crate::proxy::credentials::apply_to_target(&mut candidate);
    Some(candidate)
}

pub fn should_use_proxy(host: &str, settings: &AppSettings) -> bool {
    if resolve_active_target(settings).is_none() {
        return false;
    }
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();

    !(settings.outbound_proxy.bypass_lan && is_lan_or_loopback(&clean))
}

pub fn active_internal_proxy_url(settings: &AppSettings) -> Option<String> {
    if !settings.outbound_proxy.proxy_internal_traffic {
        return None;
    }
    resolve_active_target(settings).map(|t| t.to_reqwest_url())
}

pub async fn is_proxy_uri_listening(uri: &str) -> bool {
    let Ok(target) = OutboundTarget::parse_uri(uri) else {
        return false;
    };
    let addr = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]:{}", target.host, target.port)
    } else {
        format!("{}:{}", target.host, target.port)
    };
    tokio::time::timeout(Duration::from_millis(150), TcpStream::connect(&addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

pub async fn probe_common_local_ports(self_port: u16) -> Option<String> {
    const PORTS: &[u16] = &[7890, 7897, 7891, 10809, 10808, 1080, 1087, 2080, 1081];
    for &p in PORTS {
        if p == self_port {
            continue;
        }
        let addr = format!("127.0.0.1:{p}");
        if tokio::time::timeout(Duration::from_millis(120), TcpStream::connect(&addr))
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false)
        {
            let scheme = if matches!(p, 1080 | 10808 | 1081) {
                "socks5"
            } else {
                "http"
            };
            return Some(format!("{scheme}://127.0.0.1:{p}"));
        }
    }
    None
}

pub async fn detect_running_local_proxy(
    data_dir: &Path,
    self_host: &str,
    self_port: u16,
) -> Option<String> {
    let dd = data_dir.to_path_buf();
    let sh = self_host.to_string();
    let ext = tokio::task::spawn_blocking(move || {
        crate::system::win_proxy::detect_external_system_proxy(&dd, &sh, self_port)
    })
    .await
    .ok()
    .flatten();

    if let Some(found) = ext {
        if OutboundTarget::parse_uri(&found).is_ok_and(|t| !t.is_self_loop(self_host, self_port))
            && is_proxy_uri_listening(&found).await
        {
            return Some(found);
        }
    }
    probe_common_local_ports(self_port).await
}

pub async fn connect_tcp_for_host(
    host: &str,
    port: u16,
    settings: &AppSettings,
) -> Result<(TunnelStream, bool), String> {
    if should_use_proxy(host, settings) {
        if let Some(target) = resolve_active_target(settings) {
            let res = tokio::time::timeout(
                Duration::from_secs(10),
                connect_via_outbound(&target, host, port),
            )
            .await;
            match res {
                Ok(Ok(stream)) => return Ok((stream, true)),
                Ok(Err(e)) => {
                    tracing::warn!(
                        "Upstream proxy {} failed for {host}:{port}: {e}",
                        target.label
                    );
                    if !settings.outbound_proxy.fallback_to_direct {
                        return Err(e);
                    }
                }
                Err(_) => {
                    tracing::warn!(
                        "Upstream proxy {} timed out for {host}:{port}",
                        target.label
                    );
                    if !settings.outbound_proxy.fallback_to_direct {
                        return Err("上游代理连接超时".into());
                    }
                }
            }
        }
    }

    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| format!("直连超时: {host}:{port}"))?
        .map_err(|e| format!("直连失败 {host}:{port}: {e}"))?;
    Ok((Box::new(stream), false))
}

async fn connect_via_outbound(
    target: &OutboundTarget,
    host: &str,
    port: u16,
) -> Result<TunnelStream, String> {
    match target.protocol {
        OutboundProtocol::Http | OutboundProtocol::Https => {
            connect_via_http_proxy(target, host, port).await
        }
        OutboundProtocol::Socks5 => Ok(Box::new(
            connect_via_socks5_proxy(target, host, port).await?,
        )),
    }
}

async fn connect_via_http_proxy(
    target: &OutboundTarget,
    host: &str,
    port: u16,
) -> Result<TunnelStream, String> {
    let stream = TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(|e| format!("连接 HTTP 代理失败: {e}"))?;
    let stream: TunnelStream = if target.protocol == OutboundProtocol::Https {
        use rustls::{ClientConfig, RootCertStore};
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .cloned()
                .ok_or("TLS provider not initialized")?,
        )
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls_proxy_stream(stream, &target.host, config).await?
    } else {
        Box::new(stream)
    };
    send_connect(stream, target, host, port).await
}

async fn tls_proxy_stream(
    tcp: TcpStream,
    host: &str,
    config: rustls::ClientConfig,
) -> Result<TunnelStream, String> {
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| "HTTPS 代理主机名无效")?;
    let stream = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config))
        .connect(name, tcp)
        .await
        .map_err(|e| format!("HTTPS 代理 TLS 连接失败: {e}"))?;
    Ok(Box::new(stream))
}

async fn send_connect(
    mut stream: TunnelStream,
    target: &OutboundTarget,
    host: &str,
    port: u16,
) -> Result<TunnelStream, String> {
    let dest = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n");
    if let Some(user) = &target.username {
        let pass = target.password.as_deref().unwrap_or("");
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("发送 CONNECT 失败: {e}"))?;

    let mut resp_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while resp_buf.len() < 8192 {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| format!("读取代理响应失败: {e}"))?;
        if n == 0 {
            return Err("代理意外断开连接".into());
        }
        resp_buf.push(byte[0]);
        if resp_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !resp_buf.ends_with(b"\r\n\r\n") {
        return Err("CONNECT 响应头过长".into());
    }
    let header_str = String::from_utf8_lossy(&resp_buf);
    let first_line = header_str.lines().next().unwrap_or("");
    let status_ok = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .map(|code| (200..300).contains(&code))
        .unwrap_or(false);
    if !status_ok {
        return Err(format!("HTTP 代理拒绝 CONNECT: {first_line}"));
    }
    Ok(stream)
}

async fn connect_via_socks5_proxy(
    target: &OutboundTarget,
    host: &str,
    port: u16,
) -> Result<TcpStream, String> {
    let mut stream = TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(|e| format!("连接 SOCKS5 代理失败: {e}"))?;

    let has_auth = target.username.is_some();
    if has_auth {
        stream
            .write_all(&[0x05, 0x02, 0x00, 0x02])
            .await
            .map_err(|e| e.to_string())?;
    } else {
        stream
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| e.to_string())?;
    }

    let mut choice = [0u8; 2];
    stream
        .read_exact(&mut choice)
        .await
        .map_err(|e| format!("SOCKS5 握手读取失败: {e}"))?;
    if choice[0] != 0x05 {
        return Err("上游不是有效的 SOCKS5 服务器".into());
    }

    if choice[1] == 0x02 {
        let user = target.username.as_deref().unwrap_or("").as_bytes();
        let pass = target.password.as_deref().unwrap_or("").as_bytes();
        let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
        auth.push(0x01);
        auth.push(user.len().min(255) as u8);
        auth.extend_from_slice(&user[..user.len().min(255)]);
        auth.push(pass.len().min(255) as u8);
        auth.extend_from_slice(&pass[..pass.len().min(255)]);
        stream.write_all(&auth).await.map_err(|e| e.to_string())?;
        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .await
            .map_err(|e| format!("SOCKS5 认证失败: {e}"))?;
        if auth_resp[1] != 0x00 {
            return Err("SOCKS5 用户名或密码错误".into());
        }
    } else if choice[1] != 0x00 {
        return Err("SOCKS5 服务器拒绝认证方式".into());
    }

    let clean_host = host.trim_matches(['[', ']']).as_bytes();
    if clean_host.len() > 255 {
        return Err("目标域名过长".into());
    }
    let mut cmd = Vec::with_capacity(7 + clean_host.len());
    cmd.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, clean_host.len() as u8]);
    cmd.extend_from_slice(clean_host);
    cmd.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&cmd).await.map_err(|e| e.to_string())?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("SOCKS5 响应读取失败: {e}"))?;
    if head[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT 失败，错误码: {}", head[1]));
    }
    match head[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| e.to_string())?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| e.to_string())?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| e.to_string())?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| e.to_string())?;
        }
        _ => return Err("SOCKS5 返回未知地址类型".into()),
    }
    Ok(stream)
}

pub async fn test_outbound_target(target: &OutboundTarget) -> Result<u64, String> {
    let proxy =
        reqwest::Proxy::all(target.to_reqwest_url()).map_err(|e| format!("代理 URL 无效: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(6))
        .build()
        .map_err(|e| format!("创建测试客户端失败: {e}"))?;

    let start = Instant::now();
    if client
        .head("http://www.gstatic.com/generate_204")
        .send()
        .await
        .is_ok()
    {
        return Ok(start.elapsed().as_millis() as u64);
    }
    let start2 = Instant::now();
    client
        .head("http://captive.apple.com/hotspot-detect.html")
        .send()
        .await
        .map_err(|e| format!("代理连通性测试失败: {e}"))?;
    Ok(start2.elapsed().as_millis() as u64)
}

pub async fn test_upstream_uri(uri: &str, self_host: &str, self_port: u16) -> Result<u64, String> {
    let target = OutboundTarget::parse_uri(uri)?;
    if target.is_self_loop(self_host, self_port) {
        return Err("不能将 AdGod 自身监听端口设为上游代理（会造成回环）".into());
    }
    test_outbound_target(&target).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_uris_and_prevents_self_loop() {
        for host in ["localhost.", "127.0.0.2", "[::1]", "[::ffff:127.0.0.1]"] {
            let p = OutboundTarget::parse_uri(&format!("http://{host}:18080")).unwrap();
            assert!(p.is_self_loop("127.0.0.1", 18080));
            assert_eq!(OutboundTarget::parse_uri(&p.label).unwrap(), p);
        }
        assert_eq!(
            OutboundTarget::parse_uri("http://proxy.test:80")
                .unwrap()
                .port,
            80
        );
        assert!(OutboundTarget::parse_uri("http://localhost:0").is_err());
        let p1 = OutboundTarget::parse_uri("127.0.0.1:7890").unwrap();
        assert_eq!(p1.protocol, OutboundProtocol::Http);
        assert_eq!(p1.port, 7890);
        assert_eq!(p1.to_reqwest_url(), "http://127.0.0.1:7890");
        assert!(!p1.is_self_loop("127.0.0.1", 18080));
        assert!(p1.is_self_loop("127.0.0.1", 7890));

        let p2 = OutboundTarget::parse_uri("socks5://alice:secret@proxy.example.com:1080").unwrap();
        assert_eq!(p2.protocol, OutboundProtocol::Socks5);
        assert_eq!(p2.username.as_deref(), Some("alice"));
        assert_eq!(p2.password.as_deref(), Some("secret"));
        assert_eq!(
            p2.to_reqwest_url(),
            "socks5h://alice:secret@proxy.example.com:1080"
        );
    }

    #[test]
    fn resolves_auto_chain_and_manual_proxy_with_lan_bypass() {
        let mut settings = AppSettings::default();
        settings.outbound_proxy.auto_chain = true;
        settings.outbound_proxy.auto_detected_proxy = Some("http://127.0.0.1:7890".into());

        assert_eq!(
            resolve_active_target(&settings).unwrap().label,
            "http://127.0.0.1:7890"
        );
        assert!(!should_use_proxy("127.0.0.1", &settings));
        assert!(!should_use_proxy("192.168.1.5", &settings));
        assert!(should_use_proxy("example.com", &settings));

        // Manual proxy overrides auto-detected proxy
        settings.outbound_proxy.manual_proxy = "socks5://127.0.0.1:10808".into();
        assert_eq!(
            resolve_active_target(&settings).unwrap().label,
            "socks5://127.0.0.1:10808"
        );

        // Self-loop manual proxy is safely rejected
        settings.outbound_proxy.manual_proxy = "http://127.0.0.1:18080".into();
        assert!(resolve_active_target(&settings).is_none());

        // Auto-chain off + empty manual proxy -> direct
        settings.outbound_proxy.manual_proxy.clear();
        settings.outbound_proxy.auto_chain = false;
        assert!(resolve_active_target(&settings).is_none());
        assert!(!should_use_proxy("example.com", &settings));
    }

    #[tokio::test]
    async fn socks5_proxy_keeps_destination_resolution_remote() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut hello = [0; 3];
            tcp.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello, [5, 1, 0]);
            tcp.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 5];
            tcp.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..4], &[5, 1, 0, 3]);
            let mut name = vec![0; request[4] as usize];
            tcp.read_exact(&mut name).await.unwrap();
            assert_eq!(name, b"remote.invalid");
            assert_eq!(tcp.read_u16().await.unwrap(), 443);
            tcp.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 1, 2, 42]).await.unwrap();
        });
        let mut cfg = AppSettings::default();
        cfg.outbound_proxy.manual_proxy = format!("socks5h://{addr}");
        cfg.outbound_proxy.fallback_to_direct = false;
        let (mut tunnel, proxied) = connect_tcp_for_host("remote.invalid", 443, &cfg).await.unwrap();
        assert!(proxied);
        assert_eq!(tunnel.read_u8().await.unwrap(), 42);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn unavailable_upstream_respects_direct_fallback() {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = AppSettings::default();
        cfg.outbound_proxy.manual_proxy = format!("http://{}", proxy.local_addr().unwrap());
        cfg.outbound_proxy.bypass_lan = false;
        cfg.outbound_proxy.fallback_to_direct = false;
        drop(proxy);
        assert!(connect_tcp_for_host("127.0.0.1", port, &cfg).await.is_err());
        cfg.outbound_proxy.fallback_to_direct = true;
        let (_, proxied) = connect_tcp_for_host("127.0.0.1", port, &cfg).await.unwrap();
        assert!(!proxied);
    }

    #[tokio::test]
    async fn https_proxy_verifies_tls_before_connect() {
        use crate::proxy::ca::CertificateAuthority;
        use rustls::{ClientConfig, RootCertStore};
        use tokio::net::TcpListener;
        crate::install_crypto_provider();
        let tmp = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(ca.server_config_for_host("localhost").unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target =
            OutboundTarget::parse_uri(&format!("https://localhost:{}", addr.port())).unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            assert!(tls.accept(tcp).await.is_err());
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = tls.accept(tcp).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"CONNECT example.test:443 HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\nOK")
                .await
                .unwrap();
            stream.flush().await.unwrap();
        });
        assert!(connect_via_outbound(&target, "example.test", 443)
            .await
            .is_err());
        let mut roots = RootCertStore::empty();
        roots.add(ca.cert_der().into()).unwrap();
        let config = ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .unwrap()
                .clone(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls = tls_proxy_stream(tcp, "localhost", config).await.unwrap();
        let mut tunnel = send_connect(tls, &target, "example.test", 443)
            .await
            .unwrap();
        let mut reply = [0; 2];
        tunnel.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"OK");
        server.await.unwrap();
        std::fs::remove_dir_all(tmp).unwrap();
    }

    static CREDENTIAL_E2E_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn read_http_headers(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
            stream.read_exact(&mut byte).await.unwrap();
            buf.push(byte[0]);
        }
        String::from_utf8(buf).unwrap()
    }

    async fn socks5_auth_exchange(
        stream: &mut TcpStream,
        expected_user: &str,
        expected_pass: &str,
    ) -> bool {
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting[0], 0x05);
        let mut methods = vec![0u8; greeting[1] as usize];
        stream.read_exact(&mut methods).await.unwrap();
        assert!(methods.contains(&0x02), "client must offer username/password auth");
        stream.write_all(&[0x05, 0x02]).await.unwrap();

        let mut version = [0u8; 1];
        stream.read_exact(&mut version).await.unwrap();
        assert_eq!(version[0], 0x01);
        let mut user_len = [0u8; 1];
        stream.read_exact(&mut user_len).await.unwrap();
        let mut user = vec![0u8; user_len[0] as usize];
        stream.read_exact(&mut user).await.unwrap();
        let mut pass_len = [0u8; 1];
        stream.read_exact(&mut pass_len).await.unwrap();
        let mut pass = vec![0u8; pass_len[0] as usize];
        stream.read_exact(&mut pass).await.unwrap();
        let ok = user == expected_user.as_bytes() && pass == expected_pass.as_bytes();
        stream.write_all(&[0x01, if ok { 0x00 } else { 0x01 }]).await.unwrap();
        ok
    }

    #[test]
    fn reqwest_url_percent_encodes_special_credentials() {
        let target = OutboundTarget {
            protocol: OutboundProtocol::Http,
            host: "127.0.0.1".into(),
            port: 7890,
            username: Some("alice".into()),
            password: Some("p@ss:w/ord#?%".into()),
            label: "http://127.0.0.1:7890".into(),
        };
        let url = target.to_reqwest_url();
        assert_eq!(url, "http://alice:p%40ss%3Aw%2Ford%23%3F%25@127.0.0.1:7890");
        let parsed = Url::parse(&url).unwrap();
        assert_eq!(parsed.username(), "alice");
        assert_eq!(parsed.host_str(), Some("127.0.0.1"));
    }

    #[tokio::test]
    async fn http_connect_uses_dpapi_stored_credentials_end_to_end() {
        let _guard = CREDENTIAL_E2E_LOCK.lock().await;
        let tmp = std::env::temp_dir().join(format!("adgod-proxy-http-{}", uuid::Uuid::new_v4()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let password = "p@ss:w/ord#?%";
        let server = tokio::spawn(async move {
            // First connection: credentials supplied via DPAPI store.
            let (mut tcp, _) = listener.accept().await.unwrap();
            let headers = read_http_headers(&mut tcp).await;
            assert!(headers.starts_with("CONNECT 127.0.0.1:443 HTTP/1.1\r\n"));
            let auth_line = headers
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("proxy-authorization:"))
                .expect("HTTP CONNECT must send Proxy-Authorization");
            let token = auth_line.split_whitespace().nth(2).unwrap();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(token)
                .unwrap();
            assert_eq!(decoded, format!("alice:{password}").as_bytes());
            tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let mut payload = [0u8; 4];
            tcp.read_exact(&mut payload).await.unwrap();
            tcp.write_all(&payload).await.unwrap();

            // Second connection: after clearing stored credentials, no header is sent.
            let (mut tcp2, _) = listener.accept().await.unwrap();
            let headers2 = read_http_headers(&mut tcp2).await;
            assert!(
                !headers2.to_ascii_lowercase().contains("proxy-authorization:"),
                "cleared credentials must not be sent"
            );
            tcp2.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
        });

        let label = format!("http://{addr}");
        let mut cfg = AppSettings::default();
        cfg.outbound_proxy.manual_proxy = label.clone();
        cfg.outbound_proxy.bypass_lan = false;
        cfg.outbound_proxy.fallback_to_direct = false;

        crate::proxy::credentials::save(&tmp, &label, "alice", password).unwrap();
        let target = resolve_active_target(&cfg).unwrap();
        assert_eq!(target.username.as_deref(), Some("alice"));
        assert_eq!(target.password.as_deref(), Some(password));
        assert!(!target.to_reqwest_url().contains("p@ss"));

        let (mut tunnel, proxied) = connect_tcp_for_host("127.0.0.1", 443, &cfg)
            .await
            .unwrap();
        assert!(proxied, "connection must go through the authenticated proxy");
        tunnel.write_all(b"ping").await.unwrap();
        tunnel.flush().await.unwrap();
        let mut echo = [0u8; 4];
        tunnel.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        drop(tunnel);

        crate::proxy::credentials::clear(&tmp).unwrap();
        let rejected = match connect_tcp_for_host("127.0.0.1", 443, &cfg).await {
            Ok(_) => panic!("connection without credentials must be rejected"),
            Err(err) => err,
        };
        assert!(rejected.contains("407"), "unexpected error: {rejected}");

        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn reqwest_proxy_client_uses_dpapi_credentials_with_special_characters() {
        let _guard = CREDENTIAL_E2E_LOCK.lock().await;
        crate::install_crypto_provider();
        let tmp = std::env::temp_dir().join(format!("adgod-proxy-reqwest-{}", uuid::Uuid::new_v4()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let password = "p@ss:w/ord#?%";
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let headers = read_http_headers(&mut tcp).await;
            assert!(
                headers.starts_with("GET http://example.invalid/check HTTP/1.1\r\n"),
                "unexpected proxy request: {headers}"
            );
            let auth_line = headers
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("proxy-authorization:"))
                .expect("reqwest proxy must send Proxy-Authorization");
            let token = auth_line.split_whitespace().nth(2).unwrap();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(token)
                .unwrap();
            assert_eq!(decoded, format!("alice:{password}").as_bytes());
            tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await
                .unwrap();
        });

        let label = format!("http://{addr}");
        let mut cfg = AppSettings::default();
        cfg.outbound_proxy.manual_proxy = label.clone();
        crate::proxy::credentials::save(&tmp, &label, "alice", password).unwrap();
        let target = resolve_active_target(&cfg).unwrap();
        let proxy = reqwest::Proxy::all(target.to_reqwest_url()).unwrap();
        let client = reqwest::Client::builder().proxy(proxy).build().unwrap();
        let body = client
            .get("http://example.invalid/check")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "OK");
        crate::proxy::credentials::clear(&tmp).unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn socks5_uses_dpapi_stored_credentials_end_to_end() {
        let _guard = CREDENTIAL_E2E_LOCK.lock().await;
        let tmp = std::env::temp_dir().join(format!("adgod-proxy-socks-{}", uuid::Uuid::new_v4()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let good_password = "s3cr@t:p@ss";
        let server = tokio::spawn(async move {
            // Wrong stored password -> auth rejected.
            let (mut tcp_bad, _) = listener.accept().await.unwrap();
            assert!(!socks5_auth_exchange(&mut tcp_bad, "alice", good_password).await);

            // Correct stored password -> auth accepted, request tunnelled.
            let (mut tcp, _) = listener.accept().await.unwrap();
            assert!(socks5_auth_exchange(&mut tcp, "alice", good_password).await);
            let mut req = [0u8; 5];
            tcp.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x03]);
            let mut host = vec![0u8; req[4] as usize];
            tcp.read_exact(&mut host).await.unwrap();
            assert_eq!(host, b"127.0.0.1");
            assert_eq!(tcp.read_u16().await.unwrap(), 443);
            tcp.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut payload = [0u8; 4];
            tcp.read_exact(&mut payload).await.unwrap();
            tcp.write_all(&payload).await.unwrap();
        });

        let label = format!("socks5://{addr}");
        let mut cfg = AppSettings::default();
        cfg.outbound_proxy.manual_proxy = label.clone();
        cfg.outbound_proxy.bypass_lan = false;
        cfg.outbound_proxy.fallback_to_direct = false;

        crate::proxy::credentials::save(&tmp, &label, "alice", "wrong-pass").unwrap();
        let rejected = match connect_tcp_for_host("127.0.0.1", 443, &cfg).await {
            Ok(_) => panic!("wrong SOCKS5 password must be rejected"),
            Err(err) => err,
        };
        assert!(
            rejected.contains("用户名或密码错误") || rejected.contains("认证失败"),
            "unexpected error: {rejected}"
        );

        crate::proxy::credentials::save(&tmp, &label, "alice", good_password).unwrap();
        let (mut tunnel, proxied) = connect_tcp_for_host("127.0.0.1", 443, &cfg)
            .await
            .unwrap();
        assert!(proxied);
        tunnel.write_all(b"pong").await.unwrap();
        tunnel.flush().await.unwrap();
        let mut echo = [0u8; 4];
        tunnel.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"pong");
        drop(tunnel);

        crate::proxy::credentials::clear(&tmp).unwrap();
        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
