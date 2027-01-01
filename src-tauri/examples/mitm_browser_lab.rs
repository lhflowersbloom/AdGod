use adgod_lib::config::models::{AppSettings, FilterCategory, FilterSubscription};
use adgod_lib::dns::server::DnsService;
use adgod_lib::engine::adblock_engine::AdblockManager;
use adgod_lib::engine::browsing_security::BrowsingSecurityEngine;
use adgod_lib::proxy::ca::CertificateAuthority;
use adgod_lib::proxy::handler::ProxyContext;
use adgod_lib::proxy::mitm::ProxyServer;
use adgod_lib::telemetry::log_bus::LogBus;
use adgod_lib::telemetry::sqlite::StatsDb;
use bytes::Bytes;
use dashmap::{DashMap, DashSet};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::convert::Infallible;
use std::fs;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::net::TcpListener;
use uuid::Uuid;

const PAGE_DOMAINS: &[&str] = &[
    "www.baidu.com",
    "www.bilibili.com",
    "news.163.com",
    "news.sina.com.cn",
    "pan.huang1111.cn",
    "clean.example.test",
];

const AD_DOMAINS: &[&str] = &[
    "pos.baidu.com",
    "cm.bilibili.com",
    "nex.163.com",
    "sax.sina.com.cn",
    "nap5k.com",
    "monetag.com",
];

fn fixture_html(host: &str) -> String {
    match host {
        "www.baidu.com" => r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Baidu Fixture</title></head>
<body>
  <div id="content_left">
    <div id="ad-baidu-promo-1" class="ec-pc-huanxin-grid"><span class="ec-tuiguang">广告</span></div>
    <div id="ad-baidu-promo-2" class="result">
      <div class="se_st_footer"><a class="m" data-landurl="https://ad.example" href="https://www.baidu.com/baidu.php?url=abc">推广</a></div>
    </div>
    <div id="organic-baidu-1" class="result c-container"><h3>自然搜索结果</h3></div>
  </div>
  <script>
    setTimeout(function () {
      var el = document.createElement('div');
      el.id = 'ad-baidu-spa';
      el.className = 'ec-pc-huanxin-grid';
      var badge = document.createElement('span');
      badge.className = 'ec-tuiguang';
      badge.textContent = 'SPA 广告';
      el.appendChild(badge);
      document.getElementById('content_left').appendChild(el);
    }, 120);
  </script>
  <script src="/app-main.js"></script>
</body></html>"#.to_string(),
        "www.bilibili.com" => r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Bilibili Fixture</title></head>
<body>
  <div id="ad-bili-card" class="adcard"><div class="palette-button-adcard"><img class="ad-img" alt="ad"></div></div>
  <div id="ad-bili-generic" class="ad-banner">Banner Ad</div>
  <div id="legit-bili-video" class="bili-video-card">正常视频卡片</div>
  <div id="legit-bili-player" class="bpx-player-container">播放器</div>
  <script src="/app-main.js"></script>
</body></html>"#.to_string(),
        "news.163.com" => r#"<!doctype html>
<html><head><meta charset="utf-8"><title>163 Fixture</title></head>
<body>
  <div id="ad-163-col" class="area_column_ad mod_js_ad">Column Ad</div>
  <div id="ad-163-top" class="mod_top_news_ad mod_js_ad">Top Ad</div>
  <div id="ad-163-toutu" class="mod_ad_toutu"><span class="channel_ad_text_2016">广告</span></div>
  <article id="legit-163-article" class="post_body">正常新闻正文</article>
  <script src="/app-main.js"></script>
</body></html>"#.to_string(),
        "news.sina.com.cn" => r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Sina Fixture</title></head>
<body>
  <div id="hot_list_ad">Sina Hot List Ad</div>
  <div id="ad-sina-generic" class="sponsored-ad">Sponsored</div>
  <article id="legit-sina-article" class="article">新浪新闻正文</article>
  <script>
    setTimeout(function () {
      var el = document.createElement('div');
      el.id = 'ad-sina-ext-spa';
      el.className = 'ext-sub-spa-ad';
      el.textContent = 'Ext SPA Ad';
      document.body.appendChild(el);
    }, 120);
  </script>
  <script src="/app-main.js"></script>
</body></html>"#.to_string(),
        "pan.huang1111.cn" => r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Cloudreve Fixture</title></head>
<body>
  <div id="ad-cloudreve-vignette" data-cloudreve-vignette-frame="1">Vignette</div>
  <div id="ad-cloudreve-region" class="cloudreve-ad-region-top">Region Ad</div>
  <iframe id="ad-cloudreve-popup-iframe" style="position:fixed;z-index:2147483647;width:100px;height:100px" src="about:blank"></iframe>
  <script id="ad-cloudreve-script" data-zone="999" src="https://nap5k.com/tag.min.js"></script>
  <main id="legit-cloudreve-files">网盘文件列表</main>
  <script src="/app-main.js"></script>
</body></html>"#.to_string(),
        _ => r#"<!doctype html>
<html><head><meta charset="utf-8"><title>Clean Fixture</title></head>
<body>
  <nav id="legit-nav">导航</nav>
  <section id="legit-hero">主视觉</section>
  <article id="legit-article">文章内容</article>
  <aside id="legit-sidebar">侧边栏</aside>
  <footer id="legit-footer">页脚</footer>
  <script src="/app-main.js"></script>
</body></html>"#.to_string(),
    }
}

async fn start_mock_https_origin() -> (u16, String, tokio::task::JoinHandle<()>) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "AdGod DOM Lab Mock Origin CA");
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
    leaf_dn.push(DnType::CommonName, "clean.example.test");
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.subject_alt_names = PAGE_DOMAINS
        .iter()
        .chain(AD_DOMAINS.iter())
        .map(|d| SanType::DnsName((*d).try_into().unwrap()))
        .collect();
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
                        let raw_host = req
                            .headers()
                            .get("host")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("clean.example.test");
                        let host = raw_host
                            .split(':')
                            .next()
                            .unwrap_or(raw_host)
                            .to_ascii_lowercase();
                        let path = req.uri().path();
                        if path == "/app-main.js" {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("content-type", "application/javascript; charset=utf-8")
                                    .header("access-control-allow-origin", "*")
                                    .body(
                                        Full::new(Bytes::from_static(
                                            b"window.__legitAppLoaded = true;",
                                        ))
                                        .boxed_unsync(),
                                    )
                                    .unwrap(),
                            );
                        }
                        if path.ends_with(".js") || path.starts_with("/q") || path.starts_with("/impress") {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(200)
                                    .header("content-type", "application/javascript; charset=utf-8")
                                    .header("access-control-allow-origin", "*")
                                    .body(
                                        Full::new(Bytes::from_static(
                                            b"window.__adScriptExecuted = true;",
                                        ))
                                        .boxed_unsync(),
                                    )
                                    .unwrap(),
                            );
                        }
                        let html = fixture_html(&host);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(200)
                                .header("content-type", "text/html; charset=utf-8")
                                .header("access-control-allow-origin", "*")
                                .body(Full::new(Bytes::from(html)).boxed_unsync())
                                .unwrap(),
                        )
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        }
    });
    (port, ca_pem, handle)
}

fn load_optional_external_filters(settings: &mut AppSettings, tmp: &Path) {
    let Ok(dir_env) = std::env::var("ADGOD_DOM_LAB_FILTERS_DIR") else {
        return;
    };
    let dir = Path::new(dir_env.trim());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<_> = entries
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("txt")))
        .collect();
    files.sort();
    for (idx, src) in files.into_iter().enumerate() {
        let id = format!("dom-lab-sub-{idx}");
        let dst = tmp.join("filters").join(format!("{id}.txt"));
        fs::copy(&src, &dst).unwrap();
        let file_name = src.file_name().and_then(|n| n.to_str()).unwrap_or("list.txt");
        let lower = file_name.to_ascii_lowercase();
        let category = if lower.contains("track") || lower.contains("privacy") {
            FilterCategory::Privacy
        } else if lower.contains("chinese") || lower.contains("cn") {
            FilterCategory::Regional
        } else {
            FilterCategory::Ads
        };
        settings.ad_blocker.subscriptions.push(FilterSubscription {
            id,
            name: file_name.to_string(),
            description: String::new(),
            category,
            url: format!("file:///{file_name}"),
            enabled: true,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        });
    }
}

#[tokio::main]
async fn main() {
    adgod_lib::install_crypto_provider();
    let tmp = std::env::temp_dir().join(format!("adgod_dom_lab_{}", Uuid::new_v4()));
    fs::create_dir_all(tmp.join("filters")).unwrap();

    let live = std::env::args().any(|arg| arg == "--live");
    let (origin_port, origin_ca_pem, origin_handle) = start_mock_https_origin().await;

    let mut settings = AppSettings {
        protection_enabled: true,
        ..Default::default()
    };
    settings.dns.enabled = false;
    settings.network.https_filtering = true;
    settings.network.https_browsers_only = false;
    // Always mount a synthetic external subscription exercising DOM Shield and +js(...) scriptlets.
    fs::write(
        tmp.join("filters").join("lab-ext-dom.txt"),
        "news.sina.com.cn##.ext-sub-spa-ad\nwww.baidu.com##+js(set-constant, __adgodScriptletFlag, true)\n",
    )
    .unwrap();
    if !live { settings.ad_blocker.subscriptions.push(FilterSubscription {
        id: "lab-ext-dom".into(),
        name: "Lab External DOM & Scriptlet".into(),
        description: String::new(),
        category: FilterCategory::Ads,
        url: "file:///lab-ext-dom.txt".into(),
        enabled: true,
        builtin: false,
        rule_count: 2,
        last_updated: None,
        last_error: None,
    }); }
    load_optional_external_filters(&mut settings, &tmp);

    let adblock = AdblockManager::new(&settings, &tmp);
    let rule_count = adblock.total_rules();
    let browsing_security = BrowsingSecurityEngine::new(&tmp);
    let log_bus = LogBus::new();
    let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
    let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
    let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
    ca.set_installed_for_test(true);

    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .danger_accept_invalid_certs(false);
    if !live {
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(origin_ca_pem.as_bytes()).unwrap());
        for domain in PAGE_DOMAINS.iter().chain(AD_DOMAINS.iter()) {
            builder = builder.resolve(domain, SocketAddr::from(([127, 0, 0, 1], origin_port)));
        }
    }
    let upstream_direct = builder.build().unwrap();

    let ctx = ProxyContext {
        data_dir: tmp.clone(),
        settings: Arc::new(arc_swap::ArcSwap::from_pointee(settings.clone())),
        adblock,
        browsing_security,
        dns,
        log_bus,
        stats_db,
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

    let server = ProxyServer::new(ctx, ca.clone());
    server
        .ensure_started("127.0.0.1".into(), proxy_port)
        .await
        .unwrap();

    let ready = serde_json::json!({
        "proxyPort": proxy_port,
        "caCertPath": ca.cert_path(),
        "ruleCount": rule_count,
    });
    println!("READY {ready}");
    io::stdout().flush().unwrap();

    // Wait until parent closes stdin (or Ctrl-C).
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut line = String::new();
        let _ = stdin.lock().read_line(&mut line);
        let _ = tx.send(());
    });
    tokio::select! {
        _ = rx => {}
        _ = tokio::signal::ctrl_c() => {}
    }

    server.stop();
    origin_handle.abort();
    let _ = origin_handle.await;
    let _ = fs::remove_dir_all(&tmp);
}
