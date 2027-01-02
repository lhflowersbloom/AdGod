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
