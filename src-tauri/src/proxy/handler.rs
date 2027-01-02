use crate::config::models::{AppSettings, ManagedApp};
use crate::dns::server::DnsService;
use crate::engine::adblock_engine::AdblockManager;
use crate::engine::browsing_security::BrowsingSecurityEngine;
use crate::engine::company_db::lookup_company_owned;
use crate::engine::html_injector::{
    build_dom_shield_script, decode_body, inject_into_decoded_html_with_options, is_html_response,
};
use crate::engine::stealth::{
    apply_request_stealth, apply_response_stealth, webrtc_blocker_script,
};
use crate::engine::userscripts::matching_scripts;
use crate::proxy::outbound::{resolve_active_target, should_use_proxy};
use crate::proxy::process_lookup::ProcessInfo;
use crate::telemetry::log_bus::{FilterLogEvent, LogBus, LogStatus};
use crate::telemetry::sqlite::{StatKind, StatsDb};
use arc_swap::ArcSwap;
use bytes::{Bytes, BytesMut};
use chrono::Utc;
use futures_util::{StreamExt, TryStreamExt};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Body, Incoming};
use hyper::header::{HeaderMap, HeaderValue, CONTENT_TYPE, HOST, LOCATION, REFERER};
use hyper::{Method, Request, Response, StatusCode};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

pub type BoxBody =
    http_body_util::combinators::UnsyncBoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;
type ResponseBytesStream =
    Pin<Box<dyn futures_util::Stream<Item = Result<Bytes, reqwest::Error>> + Send>>;

pub fn full_body(bytes: Bytes) -> BoxBody {
    Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn stream_body<S, E>(stream: S) -> BoxBody
where
    S: futures_util::Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: std::error::Error + Send + Sync + 'static,
{
    let frames = stream
        .map_ok(hyper::body::Frame::data)
        .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>);
    StreamBody::new(frames).boxed_unsync()
}

pub const BUILTIN_HTTPS_EXCLUSIONS: &[&str] = &[
    // Financial & payment gateways
    "*.alipay.com",
    "*.tenpay.com",
    "*.unionpay.com",
    "*.icbc.com.cn",
    "*.ccb.com",
    "*.boc.cn",
    "*.abchina.com",
    "*.cmbchina.com",
    "*.bankcomm.com",
    "*.psbc.com",
    "*.paypal.com",
    "*.stripe.com",
    "*.chase.com",
    "*.bankofamerica.com",
    "*.wellsfargo.com",
    "*.hsbc.*",
    "*.citibank.*",
    "*.wise.com",
    // Auth, OS, CA revocation & pinned desktop services
    "*.apple.com",
    "*.icloud.com",
    "*.microsoft.com",
    "*.windows.com",
    "*.windowsupdate.com",
    "*.live.com",
    "*.office.com",
    "*.office365.com",
    "*.msftconnecttest.com",
    "accounts.google.com",
    "*.googleapis.com",
    "*.digicert.com",
    "*.letsencrypt.org",
    "*.globalsign.com",
    "*.sectigo.com",
    "*.verisign.com",
    "ocsp.*",
    "crl.*",
    "*.steampowered.com",
    "*.steamcommunity.com",
    "*.discord.com",
    "*.discordapp.com",
    "*.telegram.org",
    "*.wechat.com",
    "*.weixin.qq.com",
    "*.pay.qq.com",
    "*.ptlogin2.qq.com",
    "*.github.com",
    "*.githubusercontent.com",
    "*.docker.io",
    "*.npmjs.org",
    "*.pypi.org",
    "*.crates.io",
    "*.mozilla.org",
    "*.mozilla.com",
    "*.mozilla.net",
    // AI streaming / strict Cloudflare TLS & SSE sites (bypass MITM body buffering while still routing via proxy)
    "*.chatgpt.com",
    "*.openai.com",
    "*.oaistatic.com",
    "*.oaiusercontent.com",
    "*.claude.ai",
    "*.anthropic.com",
];

pub fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(src) = cur {
        let s = src.to_string();
        if !s.is_empty() && parts.last().map(|p| p != &s).unwrap_or(true) {
            parts.push(s);
        }
        cur = src.source();
    }
    parts.join(" -> ")
}

pub fn is_known_trusted_browser(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "chrome.exe"
            | "msedge.exe"
            | "brave.exe"
            | "opera.exe"
            | "vivaldi.exe"
            | "arc.exe"
            | "360chrome.exe"
            | "360se.exe"
            | "qqbrowser.exe"
            | "sogouexplorer.exe"
            | "quark.exe"
            | "centbrowser.exe"
            | "thorium.exe"
            | "yandex.exe"
            | "msedgewebview2.exe"
            | "chromium.exe"
    ) {
        return true;
    }
    if matches!(
        lower.as_str(),
        "firefox.exe" | "waterfox.exe" | "librewolf.exe" | "zen.exe" | "floorp.exe"
    ) {
        return crate::system::win_cert::is_firefox_enterprise_roots_enabled();
    }
    false
}

const TRANSPARENT_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

pub const MAX_PINNED_BYPASS_HOSTS: usize = 512;
const MAX_TLS_FAIL_ENTRIES: usize = 256;
const MAX_AUTO_BYPASS_APPS: usize = 256;
const MAX_DISCOVERED_APPS: usize = 512;
const TLS_FAIL_WINDOW: Duration = Duration::from_secs(300);

#[derive(Clone)]
pub struct ProxyContext {
    pub data_dir: PathBuf,
    pub settings: Arc<ArcSwap<AppSettings>>,
    pub adblock: AdblockManager,
    pub browsing_security: BrowsingSecurityEngine,
    pub dns: DnsService,
    pub log_bus: LogBus,
    pub stats_db: StatsDb,
    pub upstream_direct: reqwest::Client,
    pub upstream_proxied: Arc<ArcSwap<Option<(String, reqwest::Client)>>>,
    pub pinned_bypass_hosts: Arc<dashmap::DashSet<String>>,
    pub tls_fail_counts: Arc<dashmap::DashMap<String, (u32, std::time::Instant)>>,
    pub auto_bypass_https_apps: Arc<dashmap::DashSet<String>>,
    pub discovered_apps: Arc<dashmap::DashMap<String, ManagedApp>>,
}

impl ProxyContext {
    pub fn build_direct_client(dns: DnsService) -> reqwest::Client {
        // Library tests construct the proxy without going through desktop startup.
        #[cfg(test)]
        crate::install_crypto_provider();
        struct AdGodResolver(DnsService);
        impl reqwest::dns::Resolve for AdGodResolver {
            fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
                let dns = self.0.clone();
                let host = name.as_str().to_string();
                Box::pin(async move {
                    let ips = dns.resolve_ip(&host).await.map_err(|e| {
                        Box::new(std::io::Error::other(e))
                            as Box<dyn std::error::Error + Send + Sync>
                    })?;
                    let addrs: Vec<SocketAddr> =
                        ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
                    let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
                    Ok(iter)
                })
            }
        }

        // CRITICAL: .no_proxy() prevents routing direct requests back into system proxy,
        // and disabling automatic decompression keeps Content-Encoding consistent with raw bytes.
        reqwest::Client::builder()
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .dns_resolver(Arc::new(AdGodResolver(dns)))
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(UPSTREAM_READ_TIMEOUT)
            .danger_accept_invalid_certs(false)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    }

    pub fn build_proxied_client(settings: &AppSettings) -> Option<(String, reqwest::Client)> {
        let target = resolve_active_target(settings)?;
        let url = target.to_reqwest_url();
        let proxy = reqwest::Proxy::all(&url).ok()?;
        let client = reqwest::Client::builder()
            .proxy(proxy)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(UPSTREAM_READ_TIMEOUT)
            .danger_accept_invalid_certs(false)
            .build()
            .ok()?;
        Some((target.label, client))
    }

    pub fn rebuild_upstream_proxy(&self, settings: &AppSettings) {
        let next = Self::build_proxied_client(settings);
        self.upstream_proxied.store(Arc::new(next));
    }

    pub fn record_pinned_host(&self, host: &str) {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if lower.is_empty() {
            return;
        }
        if !self.pinned_bypass_hosts.contains(&lower)
            && self.pinned_bypass_hosts.len() >= MAX_PINNED_BYPASS_HOSTS
        {
            return;
        }
        if self.pinned_bypass_hosts.insert(lower) {
            let mut list: Vec<String> = self
                .pinned_bypass_hosts
                .iter()
                .map(|h| h.key().clone())
                .collect();
            list.sort();
            if let Ok(json) = serde_json::to_string_pretty(&list) {
                let _ = std::fs::write(self.data_dir.join("pinned_bypass.json"), json);
            }
        }
    }

    pub fn record_app_tls_failure(&self, exe_name: &str) -> bool {
        self.record_app_tls_failure_at(exe_name, std::time::Instant::now())
    }

    fn record_app_tls_failure_at(&self, exe_name: &str, now: std::time::Instant) -> bool {
        let lower = exe_name.trim().to_ascii_lowercase();
        if lower.is_empty() || lower == "unknown app" {
            return false;
        }
        if self.auto_bypass_https_apps.contains(&lower) {
            return false;
        }
        if !self.tls_fail_counts.contains_key(&lower)
            && self.tls_fail_counts.len() >= MAX_TLS_FAIL_ENTRIES
        {
            self.tls_fail_counts
                .retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= TLS_FAIL_WINDOW);
            if self.tls_fail_counts.len() >= MAX_TLS_FAIL_ENTRIES {
                return false;
            }
        }
        let should_bypass = {
            let mut entry = self.tls_fail_counts.entry(lower.clone()).or_insert((0, now));
            if now.saturating_duration_since(entry.1) > TLS_FAIL_WINDOW {
                *entry = (1, now);
            } else {
                entry.0 += 1;
                entry.1 = now;
            }
            entry.0 >= 2
        };
        if should_bypass {
            self.tls_fail_counts.remove(&lower);
            if self.auto_bypass_https_apps.len() < MAX_AUTO_BYPASS_APPS {
                return self.auto_bypass_https_apps.insert(lower);
            }
        }
        false
    }

    pub fn is_app_outbound_blocked(&self, proc_info: &ProcessInfo) -> bool {
        let cfg = self.settings.load();
        if !cfg.protection_enabled {
            return false;
        }
        let exe_name = proc_info.exe_name.trim();
        let exe_path = proc_info.exe_path.trim();
        cfg.apps.iter().any(|app| {
            app.block_outbound
                && ((!exe_name.is_empty() && app.exe_name.eq_ignore_ascii_case(exe_name))
                    || (!exe_path.is_empty()
                        && !app.exe_path.trim().is_empty()
                        && app.exe_path.trim().eq_ignore_ascii_case(exe_path)))
        })
    }

    pub fn app_filtering_flags(&self, proc_info: &ProcessInfo) -> (bool, bool) {
        let cfg = self.settings.load();
        if let Some(app) = cfg
            .apps
            .iter()
            .find(|a| a.exe_name.eq_ignore_ascii_case(&proc_info.exe_name))
        {
            return (app.filter_traffic, app.filter_https);
        }
        let lower = proc_info.exe_name.trim().to_ascii_lowercase();
        // Schannel curl requires revocation information unavailable for local
        // leaf certificates. Keep its end-to-end TLS and domain filtering.
        if lower == "curl.exe" || self.auto_bypass_https_apps.contains(&lower) {
            return (true, false);
        }
        if cfg.network.https_browsers_only {
            return (true, is_known_trusted_browser(&proc_info.exe_name));
        }
        (true, true)
    }

    pub fn record_app_seen(&self, proc_info: &ProcessInfo, blocked: bool) {
        if proc_info.exe_name.is_empty() || proc_info.exe_name == "Unknown App" {
            return;
        }
        let key = proc_info.exe_name.to_ascii_lowercase();
        let now = Utc::now().timestamp_millis();
        if let Some(mut a) = self.discovered_apps.get_mut(&key) {
            a.last_seen_ms = now;
            a.requests_count += 1;
            if blocked {
                a.blocked_count += 1;
            }
            return;
        }
        if self.discovered_apps.len() >= MAX_DISCOVERED_APPS {
            let oldest_key = self
                .discovered_apps
                .iter()
                .min_by_key(|e| e.value().last_seen_ms)
                .map(|e| e.key().clone());
            if let Some(oldest) = oldest_key {
                self.discovered_apps.remove(&oldest);
            }
        }
        self.discovered_apps.insert(
            key,
            ManagedApp {
                exe_name: proc_info.exe_name.clone(),
                exe_path: proc_info.exe_path.clone(),
                display_name: proc_info
                    .exe_name
                    .strip_suffix(".exe")
                    .or_else(|| proc_info.exe_name.strip_suffix(".EXE"))
                    .unwrap_or(&proc_info.exe_name)
                    .to_string(),
                filter_traffic: true,
                filter_https: !proc_info.exe_name.eq_ignore_ascii_case("curl.exe"),
                block_outbound: false,
                last_seen_ms: now,
                requests_count: 1,
                blocked_count: if blocked { 1 } else { 0 },
                filtering_mode: None,
            },
        );
    }

    pub fn should_exclude_https(&self, host: &str) -> bool {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if crate::proxy::outbound::is_lan_or_loopback(&lower) {
            return true;
        }
        if self.pinned_bypass_hosts.contains(&lower) {
            return true;
        }
        let cfg = self.settings.load();
        if !cfg.network.https_filtering {
            return true;
        }
        if cfg.network.use_builtin_https_exclusions {
            for pat in BUILTIN_HTTPS_EXCLUSIONS {
                if wildcard_match(pat, &lower) {
                    return true;
                }
            }
        }
        for pat in &cfg.network.https_exclusions {
            let p = pat.trim().to_ascii_lowercase();
            if p.is_empty() {
                continue;
            }
            if wildcard_match(&p, &lower) {
                return true;
            }
        }
        false
    }
}

pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return text == suffix
            || text
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('.'));
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return text
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.'));
    }
    text == pattern
}

fn infer_request_type(url: &str, headers: &HeaderMap, method: &Method) -> &'static str {
    if let Some(dest) = headers.get("sec-fetch-dest").and_then(|v| v.to_str().ok()) {
        return match dest {
            "document" => "document",
            "iframe" | "frame" => "subdocument",
            "script" => "script",
            "image" => "image",
            "style" => "stylesheet",
            "font" => "font",
            "media" | "audio" | "video" => "media",
            "empty" => "xmlhttprequest",
            _ => "other",
        };
    }
    let path = url.split('?').next().unwrap_or(url).to_ascii_lowercase();
    if path.ends_with(".js") || path.ends_with(".mjs") {
        return "script";
    }
    if path.ends_with(".css") {
        return "stylesheet";
    }
    if path.ends_with(".png")
        || path.ends_with(".jpg")
        || path.ends_with(".jpeg")
        || path.ends_with(".gif")
        || path.ends_with(".webp")
        || path.ends_with(".svg")
        || path.ends_with(".ico")
    {
        return "image";
    }
    if path.ends_with(".woff") || path.ends_with(".woff2") || path.ends_with(".ttf") {
        return "font";
    }
    if let Some(accept) = headers.get("accept").and_then(|v| v.to_str().ok()) {
        if accept.contains("text/html") && method == Method::GET {
            return "document";
        }
        if accept.contains("text/css") {
            return "stylesheet";
        }
        if accept.contains("image/") {
            return "image";
        }
    }
    "xmlhttprequest"
}

fn extract_source_info(headers: &HeaderMap) -> (String, String) {
    let source_url = headers
        .get(REFERER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let source_host = Url::parse(&source_url)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();
    (source_url, source_host)
}

fn build_blocked_response(request_type: &str, rule: &str) -> Response<BoxBody> {
    let (status, content_type, body): (StatusCode, &str, Vec<u8>) = match request_type {
        "image" => (StatusCode::OK, "image/gif", TRANSPARENT_GIF.to_vec()),
        "script" => (
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            b"/* Blocked by AdGod */".to_vec(),
        ),
        "stylesheet" => (
            StatusCode::OK,
            "text/css; charset=utf-8",
            b"/* Blocked by AdGod */".to_vec(),
        ),
        _ => (
            StatusCode::FORBIDDEN,
            "text/plain; charset=utf-8",
            format!("Blocked by AdGod ({rule})").into_bytes(),
        ),
    };
    let mut resp = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header("x-adgod-blocked", "1")
        .header("cache-control", "no-store")
        .body(full_body(Bytes::from(body)))
        .unwrap();
    let _ = resp.headers_mut();
    resp
}

fn build_redirect_response(data_url: &str, rule: &str) -> Option<Response<BoxBody>> {
    use base64::{engine::Engine as _, prelude::BASE64_STANDARD};
    let rest = data_url.strip_prefix("data:")?;
    let (mime_raw, b64) = rest.split_once(";base64,")?;
    let mime = mime_raw.trim();
    if mime.is_empty() || mime.contains(['\r', '\n']) {
        return None;
    }
    let decoded = BASE64_STANDARD.decode(b64.trim()).ok()?;
    let content_type = HeaderValue::from_str(mime).ok()?;
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header("x-adgod-blocked", "1")
        .header("x-adgod-redirect", "1")
        .header("cache-control", "no-store");
    if let Ok(rule_hdr) = HeaderValue::from_str(rule) {
        builder = builder.header("x-adgod-rule", rule_hdr);
    }
    builder
        .body(full_body(Bytes::from(decoded)))
        .ok()
}

fn estimate_saved_bytes(request_type: &str) -> u64 {
    match request_type {
        "script" => 38_000,
        "image" => 52_000,
        "media" => 180_000,
        "document" => 24_000,
        "stylesheet" => 12_000,
        _ => 4_500,
    }
}

const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(300);

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    const HOP_BY_HOP: &[&str] = &[
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];

    let mut custom_remove: Vec<String> = Vec::new();
    for conn_val in headers.get_all("connection") {
        if let Ok(conn) = conn_val.to_str() {
            for part in conn.split(',') {
                let name = part.trim();
                if !name.is_empty()
                    && !name.eq_ignore_ascii_case("close")
                    && !HOP_BY_HOP.iter().any(|h| h.eq_ignore_ascii_case(name))
                {
                    custom_remove.push(name.to_ascii_lowercase());
                }
            }
        }
    }
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
    for name in custom_remove {
        headers.remove(name.as_str());
    }
}

pub async fn handle_http_request(
    ctx: ProxyContext,
    req: Request<Incoming>,
    scheme: &str,
    default_host: Option<&str>,
    proc_info: ProcessInfo,
) -> Response<BoxBody> {
    let start = Instant::now();
    let method = req.method().clone();
    let mut headers = req.headers().clone();
    let uri = req.uri().clone();

    // Construct full URL
    let mut full_url = if uri.scheme().is_some() {
        uri.to_string()
    } else {
        let host = default_host
            .map(String::from)
            .or_else(|| {
                headers
                    .get(HOST)
                    .and_then(|v| v.to_str().ok())
                    .map(String::from)
            })
            .unwrap_or_default();
        let path_q = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        format!("{scheme}://{host}{path_q}")
    };

    // Handle Browsing Security temporary bypass redirect endpoint
    if let Ok(parsed) = Url::parse(&full_url) {
        if parsed.path() == crate::proxy::assistant::ASSISTANT_ENDPOINT_PATH {
            let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
            return crate::proxy::assistant::handle_assistant_request(
                ctx,
                method,
                headers,
                host,
                req.into_body(),
            )
            .await;
        }
        if parsed.path() == "/__adgod_bypass" {
            let mut token = None;
            let mut target = None;
            for (k, v) in parsed.query_pairs() {
                if k == "token" {
                    token = Some(v.into_owned());
                } else if k == "target" {
                    target = Some(v.into_owned());
                }
            }
            if let Some(tok) = token {
                if ctx.browsing_security.redeem_bypass_token(&tok).is_some() {
                    let loc = target.unwrap_or_else(|| "/".to_string());
                    return Response::builder()
                        .status(StatusCode::FOUND)
                        .header(LOCATION, loc)
                        .body(full_body(Bytes::from_static(b"Redirecting...")))
                        .unwrap();
                }
            }
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full_body(Bytes::from_static(
                    b"Invalid or expired bypass token",
                )))
                .unwrap();
        }
    }

    let req_host = Url::parse(&full_url)
        .ok()
        .and_then(|u| u.host_str().map(String::from))
        .unwrap_or_default();
    let (source_url, source_host) = extract_source_info(&headers);
    let request_type = infer_request_type(&full_url, &headers, &method);
    let (company, category) = lookup_company_owned(&req_host);
    let proto_label = scheme.to_ascii_uppercase();

    let (filter_traffic, _) = ctx.app_filtering_flags(&proc_info);
    let cfg_snapshot = ctx.settings.load_full();
    if ctx.is_app_outbound_blocked(&proc_info) {
        let dur = start.elapsed().as_millis() as u64;
        ctx.record_app_seen(&proc_info, true);
        ctx.log_bus.push(FilterLogEvent::new(
            &proto_label,
            method.as_str(),
            &full_url,
            &req_host,
            request_type,
            LogStatus::Blocked,
            Some(403),
            &proc_info.exe_name,
            &company,
            &category,
            Some("App Outbound Firewall (WFP)".to_string()),
            Some("应用防火墙".to_string()),
            vec![],
            0,
            dur,
        ));
        return Response::builder()
            .status(StatusCode::FORBIDDEN)
            .body(full_body(Bytes::from_static(b"Blocked by AdGod app firewall")))
            .unwrap();
    }
    let active = cfg_snapshot.protection_enabled && filter_traffic;

    // 1. Browsing Security check
    if active
        && cfg_snapshot.browsing_security.enabled
        && ctx.browsing_security.is_threat(&req_host)
    {
        let dur = start.elapsed().as_millis() as u64;
        ctx.record_app_seen(&proc_info, true);
        ctx.log_bus.push(FilterLogEvent::new(
            &proto_label,
            method.as_str(),
            &full_url,
            &req_host,
            request_type,
            LogStatus::Threat,
            Some(200),
            &proc_info.exe_name,
            &company,
            "Malware / Phishing",
            Some(format!("||{}^ (Threat DB)", req_host)),
            Some("浏览安全威胁库".to_string()),
            vec![],
            4_096,
            dur,
        ));
        ctx.stats_db.record(
            StatKind::ThreatBlocked,
            &company,
            "Malware / Phishing",
            &proc_info.exe_name,
            &proc_info.exe_path,
            &req_host,
            4_096,
        );
        let html = ctx
            .browsing_security
            .render_warning_html(&req_host, &full_url);
        return Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .header("x-adgod-threat-blocked", "1")
            .body(full_body(Bytes::from(html)))
            .unwrap();
    }

    // 2. Adblock & Stealth tracker check
    let mut stealth_actions = Vec::new();
    let allowlisted = ctx.adblock.is_domain_allowlisted(&source_host, &req_host);
    if active && (cfg_snapshot.ad_blocker.enabled || cfg_snapshot.stealth.block_trackers) {
        let decision = ctx.adblock.check_request(
            &full_url,
            &source_url,
            request_type,
            method.as_str(),
            &source_host,
            &req_host,
        );
        if decision.blocked {
            let should_block = if decision.is_tracker {
                cfg_snapshot.stealth.block_trackers || cfg_snapshot.ad_blocker.enabled
            } else {
                cfg_snapshot.ad_blocker.enabled
            };
            if should_block {
                let saved = estimate_saved_bytes(request_type);
                let rule_str = decision.rule.clone().unwrap_or_else(|| "matched".into());
                let dur = start.elapsed().as_millis() as u64;
                let (resp, actions) = if let Some(ref data_url) = decision.redirect {
                    if let Some(redir_resp) = build_redirect_response(data_url, &rule_str) {
                        (redir_resp, vec!["Adblock $redirect".to_string()])
                    } else {
                        (build_blocked_response(request_type, &rule_str), vec![])
                    }
                } else {
                    (build_blocked_response(request_type, &rule_str), vec![])
                };
                ctx.record_app_seen(&proc_info, true);
                ctx.log_bus.push(FilterLogEvent::new(
                    &proto_label,
                    method.as_str(),
                    &full_url,
                    &req_host,
                    request_type,
                    LogStatus::Blocked,
                    Some(resp.status().as_u16()),
                    &proc_info.exe_name,
                    &company,
                    &category,
                    decision.rule,
                    decision.filter_list,
                    actions,
                    saved,
                    dur,
                ));
                ctx.stats_db.record(
                    if decision.is_tracker {
                        StatKind::TrackerBlocked
                    } else {
                        StatKind::AdBlocked
                    },
                    &company,
                    &category,
                    &proc_info.exe_name,
                    &proc_info.exe_path,
                    &req_host,
                    saved,
                );
                return resp;
            }
        } else if cfg_snapshot.ad_blocker.enabled {
            if let Some(rewritten) = decision.rewritten_url {
                if rewritten != full_url {
                    full_url = rewritten;
                    stealth_actions.push("Adblock $removeparam".to_string());
                }
            }
        }
    }

    // 3. Apply Stealth Mode mutations to outgoing request
    if active && !allowlisted {
        let mut req_stealth = apply_request_stealth(
            &mut full_url,
            &mut headers,
            &req_host,
            &source_host,
            &cfg_snapshot.stealth,
        );
        stealth_actions.append(&mut req_stealth);
    }

    // Preserve Hyper's length hint and backpressure. A consumed stream cannot be retried.
    let incoming = req.into_body();
    let empty = incoming.is_end_stream();
    let retry_direct = empty && method.is_safe() && cfg_snapshot.outbound_proxy.fallback_to_direct;
    let body = if empty {
        reqwest::Body::default()
    } else {
        reqwest::Body::wrap(incoming)
    };

    strip_hop_by_hop(&mut headers);
    headers.remove(HOST);
    headers.remove(hyper::header::CONTENT_LENGTH);

    // Ensure HTML documents negotiate encodings supported by html_injector (avoid zstd)
    if matches!(request_type, "document" | "subdocument") {
        if let Some(ae) = headers
            .get(hyper::header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
        {
            if ae.to_ascii_lowercase().contains("zstd") {
                headers.insert(
                    hyper::header::ACCEPT_ENCODING,
                    HeaderValue::from_static("gzip, deflate, br"),
                );
            }
        }
    }

    // 4. Forward upstream via routed outbound proxy (if matched) or direct (.no_proxy() + DoH/DoT DNS)
    let use_proxy = should_use_proxy(&req_host, &cfg_snapshot);
    let proxied_entry = if use_proxy {
        ctx.upstream_proxied.load().as_ref().clone()
    } else {
        None
    };

    let send_once = |client: &reqwest::Client, body: reqwest::Body| {
        let mut r = client.request(method.clone(), &full_url).body(body);
        for (k, v) in headers.iter() {
            r = r.header(k, v);
        }
        r.send()
    };

    let up_resp = if let Some((proxy_label, proxied_client)) = proxied_entry {
        match send_once(&proxied_client, body).await {
            Ok(r) => {
                stealth_actions.push(format!("Via Proxy: {proxy_label}"));
                r
            }
            Err(e) if retry_direct => {
                let proxy_err = format_error_chain(&e);
                tracing::warn!("Upstream proxy {proxy_label} error for {req_host}: {proxy_err}; falling back to direct");
                match send_once(&ctx.upstream_direct, reqwest::Body::default()).await {
                    Ok(r) => {
                        stealth_actions.push("Proxy failed → Direct fallback".into());
                        r
                    }
                    Err(e2) => {
                        let direct_err = format_error_chain(&e2);
                        let msg = format!(
                            "AdGod upstream error (proxy {proxy_label}: {proxy_err}; direct: {direct_err})"
                        );
                        let dur = start.elapsed().as_millis() as u64;
                        ctx.log_bus.push(FilterLogEvent::new(
                            &proto_label,
                            method.as_str(),
                            &full_url,
                            &req_host,
                            request_type,
                            LogStatus::Bypassed,
                            Some(502),
                            &proc_info.exe_name,
                            &company,
                            &category,
                            Some(msg.clone()),
                            None,
                            stealth_actions,
                            0,
                            dur,
                        ));
                        return Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                            .body(full_body(Bytes::from(msg)))
                            .unwrap();
                    }
                }
            }
            Err(e) => {
                let proxy_err = format_error_chain(&e);
                let msg = format!("AdGod upstream proxy error ({proxy_label}): {proxy_err}");
                let dur = start.elapsed().as_millis() as u64;
                ctx.log_bus.push(FilterLogEvent::new(
                    &proto_label,
                    method.as_str(),
                    &full_url,
                    &req_host,
                    request_type,
                    LogStatus::Bypassed,
                    Some(502),
                    &proc_info.exe_name,
                    &company,
                    &category,
                    Some(msg.clone()),
                    None,
                    stealth_actions,
                    0,
                    dur,
                ));
                return Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(full_body(Bytes::from(msg)))
                    .unwrap();
            }
        }
    } else {
        match send_once(&ctx.upstream_direct, body).await {
            Ok(r) => r,
            Err(e) => {
                let direct_err = format_error_chain(&e);
                let msg = format!("AdGod upstream error: {direct_err}");
                let dur = start.elapsed().as_millis() as u64;
                ctx.log_bus.push(FilterLogEvent::new(
                    &proto_label,
                    method.as_str(),
                    &full_url,
                    &req_host,
                    request_type,
                    LogStatus::Bypassed,
                    Some(502),
                    &proc_info.exe_name,
                    &company,
                    &category,
                    Some(msg.clone()),
                    None,
                    stealth_actions,
                    0,
                    dur,
                ));
                return Response::builder()
                    .status(StatusCode::BAD_GATEWAY)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(full_body(Bytes::from(msg)))
                    .unwrap();
            }
        }
    };

    let status = up_resp.status();
    let mut resp_headers = HeaderMap::new();
    for (k, v) in up_resp.headers().iter() {
        resp_headers.append(k, v.clone());
    }
    let content_len = resp_headers
        .get(hyper::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    let is_html = resp_headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false);
    strip_hop_by_hop(&mut resp_headers);

    // 5a. Network-level `$csp` rules from adblock-rust (applied before HTML injection
    //     so `rewrite_csp_headers` attaches AdGod's nonce / connect-src 'self' to them too).
    if active
        && !allowlisted
        && cfg_snapshot.ad_blocker.enabled
        && matches!(request_type, "document" | "subdocument")
    {
        if let Some(csp_directives) = ctx.adblock.get_csp_directives(
            &full_url,
            &source_url,
            request_type,
            method.as_str(),
            &source_host,
            &req_host,
        ) {
            let mut applied_csp = false;
            for segment in csp_directives.split(',') {
                let policy = segment.trim();
                if policy.is_empty() {
                    continue;
                }
                if let Ok(val) = HeaderValue::from_str(policy) {
                    resp_headers.append(hyper::header::CONTENT_SECURITY_POLICY, val);
                    applied_csp = true;
                }
            }
            if applied_csp {
                stealth_actions.push("Adblock $csp".to_string());
            }
        }
    }

    // 5. Response stealth mode (3rd-party cookies)
    if active && !allowlisted {
        let mut resp_stealth = apply_response_stealth(
            &mut resp_headers,
            &req_host,
            &source_host,
            &cfg_snapshot.stealth,
        );
        stealth_actions.append(&mut resp_stealth);
    }

    // Collect HTML only up to the injection cap. If it exceeds the cap, replay
    // the collected prefix and continue with the live upstream stream.
    let upstream_stream = up_resp.bytes_stream();
    let (mut final_body, response_stream): (Option<Vec<u8>>, Option<ResponseBytesStream>) =
        if is_html {
            let mut stream = upstream_stream;
            let mut collected = BytesMut::with_capacity(64 * 1024);
            let mut overflow = false;
            while let Some(chunk) = stream.next().await {
                let chunk = match chunk {
                    Ok(chunk) => chunk,
                    Err(e) => {
                        return Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .body(full_body(Bytes::from(format!("Upstream read err: {e}"))))
                            .unwrap();
                    }
                };
                if collected.len().saturating_add(chunk.len()) > 8 * 1024 * 1024 {
                    collected.extend_from_slice(&chunk);
                    overflow = true;
                    break;
                }
                collected.extend_from_slice(&chunk);
            }
            if overflow {
                let prefix = collected.freeze();
                let replay =
                    futures_util::stream::once(async move { Ok::<Bytes, reqwest::Error>(prefix) })
                        .chain(stream);
                (None, Some(Box::pin(replay)))
            } else {
                (Some(collected.to_vec()), None)
            }
        } else {
            (None, Some(Box::pin(upstream_stream)))
        };

    // 6. HTML Cosmetic CSS + WebRTC blocker + Userscripts + Built-in Web Assistant injection
    if let Some(body) = final_body.as_mut() {
        let allow_assistant = cfg_snapshot.protection_enabled
            && cfg_snapshot.network.web_assistant_enabled
            && request_type == "document"
            && !req_host.is_empty()
            && !crate::proxy::outbound::is_lan_or_loopback(&req_host);
        if ((active && !allowlisted) || allow_assistant)
            && status == StatusCode::OK
            && is_html_response(&resp_headers)
        {
            if let Some(html) = decode_body(&resp_headers, body).and_then(|d| String::from_utf8(d).ok()) {
                let mut selectors = Vec::new();
                let mut scripts: Vec<(String, String)> = Vec::new();
                if active && !allowlisted {
                    let page_cosmetics = if cfg_snapshot.ad_blocker.enabled {
                        ctx.adblock
                            .get_page_cosmetics(&full_url, &req_host, &html)
                    } else {
                        Default::default()
                    };
                    selectors = page_cosmetics.css_selectors;
                    if cfg_snapshot.ad_blocker.enabled {
                        if !page_cosmetics.injected_script.is_empty() {
                            scripts.push((
                                "AdGod Scriptlets".into(),
                                page_cosmetics.injected_script,
                            ));
                        }
                        if !page_cosmetics.dom_shield_selectors.is_empty() {
                            scripts.push((
                                "AdGod DOM Shield".into(),
                                build_dom_shield_script(&page_cosmetics.dom_shield_selectors),
                            ));
                        }
                    }
                    if cfg_snapshot.stealth.enabled && cfg_snapshot.stealth.block_webrtc {
                        scripts.push(("AdGod WebRTC Guard".into(), webrtc_blocker_script().into()));
                    }
                    for s in matching_scripts(&cfg_snapshot.extensions, &full_url) {
                        scripts.push((s.name.clone(), s.code.clone()));
                    }
                }
                let mut need_connect_self = false;
                if allow_assistant && crate::proxy::assistant::is_full_html_document(&html) {
                    scripts.push((
                        "AdGod Web Assistant".into(),
                        crate::proxy::assistant::build_assistant_script(
                            &ctx,
                            &req_host,
                            allowlisted,
                            &cfg_snapshot.general.language,
                        ),
                    ));
                    need_connect_self = true;
                }
                if !selectors.is_empty() || !scripts.is_empty() {
                    let script_refs: Vec<(&str, &str)> = scripts
                        .iter()
                        .map(|(n, c)| (n.as_str(), c.as_str()))
                        .collect();
                    let (maybe_body, did_inject) = inject_into_decoded_html_with_options(
                        &mut resp_headers,
                        html,
                        &selectors,
                        "",
                        &script_refs,
                        need_connect_self,
                    );
                    if did_inject {
                        *body = maybe_body;
                        stealth_actions.push(format!(
                            "Injected {} CSS selector(s), {} script(s)",
                            selectors.len(),
                            script_refs.len()
                        ));
                    }
                }
            }
        }
    }

    let final_status = if !stealth_actions.is_empty() {
        LogStatus::Modified
    } else {
        LogStatus::Allowed
    };
    let dur = start.elapsed().as_millis() as u64;
    ctx.record_app_seen(&proc_info, false);
    ctx.log_bus.push(FilterLogEvent::new(
        &proto_label,
        method.as_str(),
        &full_url,
        &req_host,
        request_type,
        final_status,
        Some(status.as_u16()),
        &proc_info.exe_name,
        &company,
        &category,
        None,
        None,
        stealth_actions,
        0,
        dur,
    ));
    ctx.stats_db.record(
        StatKind::Allowed,
        &company,
        &category,
        &proc_info.exe_name,
        &proc_info.exe_path,
        &req_host,
        0,
    );

    let body_was_buffered = final_body.is_some();
    let body = match final_body {
        Some(body) => full_body(Bytes::from(body)),
        None => stream_body(response_stream.expect("stream response body retained")),
    };
    let mut out_resp = Response::new(body);
    *out_resp.status_mut() = status;
    // Remove stale Content-Length if injection didn't touch it? Match exact body length!
    if body_was_buffered {
        if let Some(exact) = out_resp.body().size_hint().exact() {
            resp_headers.insert(
                hyper::header::CONTENT_LENGTH,
                HeaderValue::from_str(&exact.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            );
        }
    } else if !is_html {
        if let Some(original_len) = content_len {
            resp_headers.insert(
                hyper::header::CONTENT_LENGTH,
                HeaderValue::from_str(&original_len.to_string())
                    .unwrap_or_else(|_| HeaderValue::from_static("0")),
            );
        } else {
            resp_headers.remove(hyper::header::CONTENT_LENGTH);
        }
    } else {
        resp_headers.remove(hyper::header::CONTENT_LENGTH);
    }
    *out_resp.headers_mut() = resp_headers;
    out_resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::telemetry::log_bus::LogBus;
    use crate::telemetry::sqlite::StatsDb;
    use uuid::Uuid;

    #[test]
    fn nested_frames_use_subdocument_rules() {
        let mut headers = HeaderMap::new();
        for dest in ["frame", "iframe", "document"] {
            headers.insert("sec-fetch-dest", HeaderValue::from_static(dest));
            let kind = infer_request_type("https://example.test/", &headers, &Method::GET);
            assert_eq!(kind, if dest == "document" { "document" } else { "subdocument" });
        }
    }

    #[tokio::test]
    async fn response_body_stream_yields_chunks_without_collecting_all_bytes() {
        use futures_util::stream;
        use http_body_util::BodyExt;
        let body = stream_body(stream::iter(vec![
            Ok::<_, std::io::Error>(Bytes::from_static(b"first")),
            Ok::<_, std::io::Error>(Bytes::from_static(b"second")),
        ]));
        let mut body = Box::pin(body);
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, "first");
        let second = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(second, "second");
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn build_redirect_response_decodes_valid_data_uris_and_rejects_malformed() {
        use base64::{engine::Engine as _, prelude::BASE64_STANDARD};
        use http_body_util::BodyExt;

        let js_payload = b"(function(){})();";
        let js_uri = format!(
            "data:application/javascript;base64,{}",
            BASE64_STANDARD.encode(js_payload)
        );
        let resp = build_redirect_response(&js_uri, "||stub.example/ad.js$redirect=noopjs")
            .expect("valid JS data URI should decode");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/javascript")
        );
        assert_eq!(
            resp.headers().get("x-adgod-redirect").and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], js_payload);

        let gif_bytes = [0x47u8, 0x49, 0x46, 0x38, 0x39, 0x61];
        let gif_uri = format!("data:image/gif;base64,{}", BASE64_STANDARD.encode(gif_bytes));
        let gif_resp = build_redirect_response(&gif_uri, "||px.example/t.gif$redirect=1x1.gif")
            .expect("valid GIF data URI should decode");
        assert_eq!(
            gif_resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("image/gif")
        );

        assert!(build_redirect_response("https://evil.example/a.js", "rule").is_none());
        assert!(build_redirect_response("data:text/plain;base64,!!!not-b64!!!", "rule").is_none());
        assert!(build_redirect_response("data:text/plain\r\nX-Inject:1;base64,YQ==", "rule").is_none());
    }

    #[test]
    fn browser_only_https_skips_desktop_apps_and_excludes_lan_and_banks() {
        let tmp = std::env::temp_dir().join(format!("adgod_https_policy_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let settings = AppSettings::default();
        let adblock = AdblockManager::new(&settings, &tmp);
        let bs = BrowsingSecurityEngine::new(&tmp);
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
        let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
        let ctx = ProxyContext {
            data_dir: tmp.clone(),
            settings: Arc::new(ArcSwap::from_pointee(settings.clone())),
            adblock,
            browsing_security: bs,
            dns: dns.clone(),
            log_bus,
            stats_db,
            upstream_direct: ProxyContext::build_direct_client(dns),
            upstream_proxied: Arc::new(ArcSwap::from_pointee(None)),
            pinned_bypass_hosts: Arc::new(dashmap::DashSet::new()),
            tls_fail_counts: Arc::new(dashmap::DashMap::new()),
            auto_bypass_https_apps: Arc::new(dashmap::DashSet::new()),
            discovered_apps: Arc::new(dashmap::DashMap::new()),
        };

        // Mainstream Windows-CA browsers are filtered
        assert_eq!(
            ctx.app_filtering_flags(&ProcessInfo {
                exe_name: "chrome.exe".into(),
                exe_path: String::new(),
            }),
            (true, true)
        );
        assert_eq!(
            ctx.app_filtering_flags(&ProcessInfo {
                exe_name: "msedge.exe".into(),
                exe_path: String::new(),
            }),
            (true, true)
        );
        // Desktop apps are passed through without HTTPS MITM
        assert_eq!(
            ctx.app_filtering_flags(&ProcessInfo {
                exe_name: "WeChat.exe".into(),
                exe_path: String::new(),
            }),
            (true, false)
        );
        assert_eq!(
            ctx.app_filtering_flags(&ProcessInfo {
                exe_name: "steam.exe".into(),
                exe_path: String::new(),
            }),
            (true, false)
        );
        assert_eq!(
            ctx.app_filtering_flags(&ProcessInfo {
                exe_name: "python.exe".into(),
                exe_path: String::new(),
            }),
            (true, false)
        );

        let curl = ProcessInfo { exe_name: "CURL.EXE".into(), exe_path: String::new() };
        assert_eq!(ctx.app_filtering_flags(&curl), (true, false));
        ctx.settings.rcu(|cur| {
            let mut next = cur.as_ref().clone();
            next.network.https_browsers_only = false;
            Arc::new(next)
        });
        assert_eq!(ctx.app_filtering_flags(&curl), (true, false));
        ctx.record_app_seen(&curl, false);
        let mut explicit = ctx.discovered_apps.get("curl.exe").unwrap().value().clone();
        assert!(!explicit.filter_https);
        explicit.filter_https = true;
        ctx.settings.rcu(|cur| {
            let mut next = cur.as_ref().clone();
            next.apps.push(explicit.clone());
            Arc::new(next)
        });
        assert_eq!(ctx.app_filtering_flags(&curl), (true, true));
        ctx.settings.rcu(|cur| {
            let mut next = cur.as_ref().clone();
            next.network.https_browsers_only = true;
            Arc::new(next)
        });

        // LAN, routers, banks, payment & system domains excluded
        assert!(ctx.should_exclude_https("192.168.1.1"));
        assert!(ctx.should_exclude_https("localhost"));
        assert!(ctx.should_exclude_https("nas.local"));
        assert!(ctx.should_exclude_https("render.alipay.com"));
        assert!(ctx.should_exclude_https("accounts.google.com"));
        assert!(ctx.should_exclude_https("api.github.com"));
        assert!(!ctx.should_exclude_https("news.example.com"));

        // Auto-learning app bypass triggers on 2nd failure
        assert!(!ctx.record_app_tls_failure("chrome.exe"));
        assert!(ctx.record_app_tls_failure("chrome.exe"));
        assert_eq!(
            ctx.app_filtering_flags(&ProcessInfo {
                exe_name: "chrome.exe".into(),
                exe_path: String::new(),
            }),
            (true, false)
        );

        // Persistent pinned host saves to pinned_bypass.json
        ctx.record_pinned_host("pinned.example.com");
        assert!(tmp.join("pinned_bypass.json").exists());
        assert!(ctx.should_exclude_https("pinned.example.com"));

        // AI streaming & Cloudflare-strict domains bypass MITM body buffering
        assert!(ctx.should_exclude_https("chatgpt.com"));
        assert!(ctx.should_exclude_https("ws.chatgpt.com"));
        assert!(ctx.should_exclude_https("api.openai.com"));
        assert!(ctx.should_exclude_https("claude.ai"));

        // build_proxied_client returns chained client for auto-detected & manual upstream
        let mut pcfg = AppSettings::default();
        pcfg.outbound_proxy.auto_chain = true;
        pcfg.outbound_proxy.auto_detected_proxy = Some("http://127.0.0.1:7890".into());
        let built = ProxyContext::build_proxied_client(&pcfg);
        assert!(built.is_some());
        assert_eq!(built.unwrap().0, "http://127.0.0.1:7890");

        pcfg.outbound_proxy.manual_proxy = "http://127.0.0.1:7897".into();
        let built2 = ProxyContext::build_proxied_client(&pcfg);
        assert_eq!(built2.unwrap().0, "http://127.0.0.1:7897");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn format_error_chain_includes_nested_sources() {
        #[derive(Debug)]
        struct Inner(&'static str);
        impl std::fmt::Display for Inner {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.0)
            }
        }
        impl std::error::Error for Inner {}

        #[derive(Debug)]
        struct Outer(Inner);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("outer failure")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let err = Outer(Inner("root cause refused"));
        let msg = format_error_chain(&err);
        assert!(msg.contains("outer failure"));
        assert!(msg.contains("root cause refused"));
    }

    #[tokio::test]
    #[ignore]
    async fn live_proxy_smoke_test_google_and_chatgpt() {
        let proxy_uri =
            std::env::var("ADGOD_SMOKE_PROXY").unwrap_or_else(|_| "http://127.0.0.1:7890".into());
        let mut cfg = AppSettings::default();
        cfg.outbound_proxy.auto_chain = true;
        cfg.outbound_proxy.manual_proxy = proxy_uri.clone();

        let (label, client) = ProxyContext::build_proxied_client(&cfg).expect("proxied client");
        println!("Testing chained upstream via {label}");

        let r1 = client
            .get("https://www.google.com/generate_204")
            .send()
            .await
            .map_err(|e| format_error_chain(&e))
            .expect("google generate_204");
        println!("google status: {}", r1.status());
        assert_eq!(r1.status(), StatusCode::NO_CONTENT);

        let r2 = client
            .get("https://chatgpt.com/")
            .header("User-Agent", "Mozilla/5.0")
            .send()
            .await
            .map_err(|e| format_error_chain(&e))
            .expect("chatgpt.com");
        println!("chatgpt status: {}", r2.status());
        assert!(r2.status().as_u16() < 500);

        let (_stream, used_proxy) =
            crate::proxy::outbound::connect_tcp_for_host("chatgpt.com", 443, &cfg)
                .await
                .expect("CONNECT tunnel to chatgpt.com:443");
        assert!(used_proxy, "Expected tunnel to use proxy");
        println!("CONNECT tunnel used_proxy={used_proxy} OK");
    }

    #[test]
    fn runtime_maps_enforce_bounds_and_tls_failure_ttl() {
        let tmp = std::env::temp_dir().join(format!("adgod_bounds_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).unwrap();
        let settings = AppSettings::default();
        let adblock = AdblockManager::new(&settings, &tmp);
        let bs = BrowsingSecurityEngine::new(&tmp);
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
        let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
        let ctx = ProxyContext {
            data_dir: tmp.clone(),
            settings: Arc::new(ArcSwap::from_pointee(settings)),
            adblock,
            browsing_security: bs,
            dns: dns.clone(),
            log_bus,
            stats_db,
            upstream_direct: ProxyContext::build_direct_client(dns),
            upstream_proxied: Arc::new(ArcSwap::from_pointee(None)),
            pinned_bypass_hosts: Arc::new(dashmap::DashSet::new()),
            tls_fail_counts: Arc::new(dashmap::DashMap::new()),
            auto_bypass_https_apps: Arc::new(dashmap::DashSet::new()),
            discovered_apps: Arc::new(dashmap::DashMap::new()),
        };

        // 1. TLS failure TTL decay: 1 failure + >5m + 1 failure does NOT bypass
        let t0 = std::time::Instant::now();
        assert!(!ctx.record_app_tls_failure_at("flaky.exe", t0));
        assert!(!ctx.record_app_tls_failure_at(
            "flaky.exe",
            t0 + TLS_FAIL_WINDOW + Duration::from_secs(1)
        ));
        assert!(!ctx.auto_bypass_https_apps.contains("flaky.exe"));
        // 2 failures within window DO bypass and remove from tls_fail_counts
        assert!(ctx.record_app_tls_failure_at(
            "flaky.exe",
            t0 + TLS_FAIL_WINDOW + Duration::from_secs(10)
        ));
        assert!(ctx.auto_bypass_https_apps.contains("flaky.exe"));
        assert!(!ctx.tls_fail_counts.contains_key("flaky.exe"));

        // 2. auto_bypass_https_apps cap
        for i in 0..(MAX_AUTO_BYPASS_APPS + 20) {
            let exe = format!("capapp{i}.exe");
            ctx.record_app_tls_failure_at(&exe, t0);
            ctx.record_app_tls_failure_at(&exe, t0);
        }
        assert_eq!(ctx.auto_bypass_https_apps.len(), MAX_AUTO_BYPASS_APPS);

        // 3. pinned_bypass_hosts cap
        for i in 0..(MAX_PINNED_BYPASS_HOSTS + 20) {
            ctx.record_pinned_host(&format!("pin{i}.example.test"));
        }
        assert_eq!(ctx.pinned_bypass_hosts.len(), MAX_PINNED_BYPASS_HOSTS);

        // 4. discovered_apps LRU eviction
        for i in 0..MAX_DISCOVERED_APPS {
            let exe = format!("seen{i}.exe");
            ctx.record_app_seen(
                &ProcessInfo {
                    exe_name: exe.clone(),
                    exe_path: String::new(),
                },
                false,
            );
            // Force distinct timestamps so eviction target is deterministic.
            if let Some(mut app) = ctx.discovered_apps.get_mut(&exe) {
                app.last_seen_ms = i as i64;
            }
        }
        assert_eq!(ctx.discovered_apps.len(), MAX_DISCOVERED_APPS);
        ctx.record_app_seen(
            &ProcessInfo {
                exe_name: "newest.exe".into(),
                exe_path: String::new(),
            },
            false,
        );
        assert_eq!(ctx.discovered_apps.len(), MAX_DISCOVERED_APPS);
        assert!(!ctx.discovered_apps.contains_key("seen0.exe"));
        assert!(ctx.discovered_apps.contains_key("newest.exe"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn wildcard_match_and_strip_hop_by_hop_handle_boundaries() {
        assert!(wildcard_match("*.example.com", "example.com"));
        assert!(wildcard_match("*.example.com", "a.b.example.com"));
        assert!(!wildcard_match("*.example.com", "notexample.com"));
        assert!(wildcard_match("ocsp.*", "ocsp.digicert.com"));
        assert!(!wildcard_match("ocsp.*", "ocspdigicert.com"));
        assert!(wildcard_match("exact.test", "exact.test"));
        assert!(!wildcard_match("exact.test", "sub.exact.test"));

        let mut headers = HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("keep-alive, X-Custom-Hop, close"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("x-custom-hop", HeaderValue::from_static("secret"));
        headers.insert("proxy-authorization", HeaderValue::from_static("basic abc"));
        headers.insert("content-type", HeaderValue::from_static("text/plain"));
        strip_hop_by_hop(&mut headers);
        assert!(headers.get("connection").is_none());
        assert!(headers.get("keep-alive").is_none());
        assert!(headers.get("x-custom-hop").is_none());
        assert!(headers.get("proxy-authorization").is_none());
        assert_eq!(
            headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("text/plain")
        );
    }
}
