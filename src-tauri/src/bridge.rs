use crate::config::models::{AppSettings, UserRuleEntry};
use crate::proxy::outbound::resolve_active_target;
use crate::state::AppState;
use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const CLIENT_TTL_MS: i64 = 5 * 60 * 1000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectedExtensionInfo {
    pub client_id: String,
    pub browser: String,
    pub version: String,
    pub mode: String,
    pub last_seen_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionIntegrationInfo {
    pub bridge_running: bool,
    pub bridge_port: u16,
    pub chrome_ext_path: String,
    pub chrome_ext_exists: bool,
    pub firefox_xpi_path: String,
    pub firefox_xpi_exists: bool,
    pub connected_clients: Vec<ConnectedExtensionInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeStats24h {
    pub total_blocked: u64,
    pub ads_blocked: u64,
    pub trackers_blocked: u64,
    pub threats_blocked: u64,
    pub dns_blocked: u64,
    pub bytes_saved: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeStatusResponse {
    pub online: bool,
    pub version: String,
    pub bridge_port: u16,
    pub protection_enabled: bool,
    #[serde(default)]
    pub managing_network: bool,
    pub chained_upstream: Option<String>,
    pub ad_blocker_enabled: bool,
    pub stealth_enabled: bool,
    pub browsing_security_enabled: bool,
    pub total_ad_rules: usize,
    pub total_dns_rules: usize,
    pub user_rules_count: usize,
    pub allowlist_count: usize,
    pub site_allowlisted: bool,
    pub stats_24h: BridgeStats24h,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToggleBody {
    enabled: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllowlistBody {
    domain: String,
    allowlisted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuleBody {
    rule: String,
    comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncRuleInput {
    #[serde(default)]
    id: String,
    rule: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    comment: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncBody {
    #[serde(default)]
    user_rules: Vec<SyncRuleInput>,
    #[serde(default)]
    allowlist: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OpenBody {
    page: Option<String>,
}

struct RunningBridge {
    port: u16,
    cancel: CancellationToken,
    handle: JoinHandle<()>,
}

#[derive(Clone)]
pub struct BridgeServer {
    running: Arc<AsyncMutex<Option<RunningBridge>>>,
    mutation_lock: Arc<AsyncMutex<()>>,
    active_port: Arc<AtomicU16>,
    active_flag: Arc<AtomicBool>,
    protocol_secret: Arc<String>,
}

impl Default for BridgeServer {
    fn default() -> Self {
        Self::new()
    }
}

impl BridgeServer {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AsyncMutex::new(None)),
            mutation_lock: Arc::new(AsyncMutex::new(())),
            active_port: Arc::new(AtomicU16::new(18081)),
            active_flag: Arc::new(AtomicBool::new(false)),
            protocol_secret: Arc::new(format!("{}", Uuid::new_v4())),
        }
    }

    pub fn protocol_secret(&self) -> &str {
        self.protocol_secret.as_str()
    }

    pub fn status(&self) -> (bool, u16) {
        (
            self.active_flag.load(Ordering::Relaxed),
            self.active_port.load(Ordering::Relaxed),
        )
    }

    pub fn stop(&self) {
        self.active_flag.store(false, Ordering::Relaxed);
        if let Ok(mut slot) = self.running.try_lock() {
            if let Some(prev) = slot.take() {
                prev.cancel.cancel();
            }
        }
    }

    pub async fn ensure_started(
        &self,
        port: u16,
        state: AppState,
        app: Option<AppHandle>,
    ) -> Result<u16, String> {
        let mut slot = self.running.lock().await;
        if port != 0 {
            if let Some(cur) = slot.as_ref() {
                if cur.port == port && !cur.handle.is_finished() && !cur.cancel.is_cancelled() {
                    self.active_port.store(cur.port, Ordering::Relaxed);
                    self.active_flag.store(true, Ordering::Relaxed);
                    return Ok(cur.port);
                }
            }
        }

        if let Some(prev) = slot.take() {
            prev.cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(2), prev.handle).await;
        }
        self.active_flag.store(false, Ordering::Relaxed);

        let addr: SocketAddr = format!("127.0.0.1:{port}")
            .parse()
            .map_err(|e| format!("Invalid bridge address 127.0.0.1:{port}: {e}"))?;

        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("Failed to bind desktop bridge on {addr}: {e}"))?;
        let bound_port = listener
            .local_addr()
            .map_err(|e| format!("Failed to read bridge local address: {e}"))?
            .port();

        let cancel = CancellationToken::new();
        let cancel_loop = cancel.clone();
        let active_flag = self.active_flag.clone();
        let active_port = self.active_port.clone();
        active_port.store(bound_port, Ordering::Relaxed);
        active_flag.store(true, Ordering::Relaxed);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_loop.cancelled() => {
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let st = state.clone();
                                let app_clone = app.clone();
                                let io = TokioIo::new(stream);
                                tokio::spawn(async move {
                                    let svc = service_fn(move |req: Request<Incoming>| {
                                        let st_req = st.clone();
                                        let app_req = app_clone.clone();
                                        async move {
                                            Ok::<_, Infallible>(
                                                handle_request(req, st_req, app_req, bound_port).await
                                            )
                                        }
                                    });
                                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                                });
                            }
                            Err(e) => {
                                tracing::warn!("Bridge accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
            active_flag.store(false, Ordering::Relaxed);
        });

        *slot = Some(RunningBridge {
            port: bound_port,
            cancel,
            handle,
        });
        tracing::info!("AdGod desktop bridge listening on http://127.0.0.1:{bound_port}");
        Ok(bound_port)
    }
}

fn normalize_domain(raw: &str) -> String {
    let mut cur = raw.trim();
    loop {
        let next = cur
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .trim_end_matches('.');
        if next.len() == cur.len() {
            let normalized = next.to_ascii_lowercase();
            return if normalized == "*" {
                String::new()
            } else {
                normalized
            };
        }
        cur = next;
    }
}

fn merge_sync_into_settings(
    cfg: &mut AppSettings,
    incoming_rules: Vec<SyncRuleInput>,
    incoming_allowlist: Vec<String>,
) -> (usize, usize) {
    let mut seen_rules: HashSet<String> = cfg
        .ad_blocker
        .user_rules
        .iter()
        .map(|r| r.rule.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect();
    let mut used_ids: HashSet<String> = cfg
        .ad_blocker
        .user_rules
        .iter()
        .map(|r| r.id.trim().to_string())
        .filter(|id| !id.is_empty())
        .collect();

    let mut added_rules = 0usize;
    for incoming in incoming_rules {
        let clean = incoming.rule.trim().to_string();
        if clean.is_empty() || !seen_rules.insert(clean.clone()) {
            continue;
        }
        let candidate_id = incoming.id.trim();
        let id = if candidate_id.is_empty() || used_ids.contains(candidate_id) {
            Uuid::new_v4().to_string()
        } else {
            candidate_id.to_string()
        };
        used_ids.insert(id.clone());
        cfg.ad_blocker.user_rules.push(UserRuleEntry {
            id,
            rule: clean,
            enabled: incoming.enabled,
            comment: incoming.comment,
        });
        added_rules += 1;
    }

    let mut seen_allowlist: HashSet<String> = cfg
        .ad_blocker
        .allowlist
        .iter()
        .map(|d| normalize_domain(d))
        .filter(|d| !d.is_empty())
        .collect();
    let mut added_allowlist = 0usize;
    for raw_dom in incoming_allowlist {
        let dom = normalize_domain(&raw_dom);
        if dom.is_empty() || !seen_allowlist.insert(dom.clone()) {
            continue;
        }
        cfg.ad_blocker.allowlist.push(dom);
        added_allowlist += 1;
    }

    (added_rules, added_allowlist)
}

pub fn is_domain_allowlisted(domain: &str, cfg: &AppSettings) -> bool {
    let clean = normalize_domain(domain);
    if clean.is_empty() {
        return false;
    }
    let list = &cfg.ad_blocker.allowlist;
    if list.is_empty() && !cfg.ad_blocker.allowlist_inverted {
        return false;
    }
    let matched = list.iter().any(|entry| {
        let e = normalize_domain(entry);
        !e.is_empty() && (clean == e || clean.ends_with(&format!(".{e}")))
    });
    if cfg.ad_blocker.allowlist_inverted {
        !matched
    } else {
        matched
    }
}

fn build_status_response(
    state: &AppState,
    bridge_port: u16,
    domain: Option<&str>,
) -> BridgeStatusResponse {
    let cfg = state.snapshot_settings();
    let bundle = state.stats_db.query_bundle("24h");
    let ov = bundle.overview;
    let total_blocked = ov.ads_blocked + ov.trackers_blocked + ov.threats_blocked + ov.dns_blocked;
    let site_allowlisted = domain.map(|d| is_domain_allowlisted(d, &cfg)).unwrap_or(false);
    let chained_upstream = resolve_active_target(&cfg).map(|t| t.label);

    BridgeStatusResponse {
        online: true,
        version: env!("CARGO_PKG_VERSION").to_string(),
        bridge_port,
        protection_enabled: cfg.protection_enabled,
        managing_network: cfg.protection_enabled
            && cfg.ad_blocker.enabled
            && crate::system::win_proxy::get_active_proxy_server()
                .is_some_and(|endpoint| state.proxy.is_listening_at(&endpoint)),
        chained_upstream,
        ad_blocker_enabled: cfg.ad_blocker.enabled,
        stealth_enabled: cfg.stealth.enabled,
        browsing_security_enabled: cfg.browsing_security.enabled,
        total_ad_rules: state.adblock.total_rules(),
        total_dns_rules: state.dns.rule_count(),
        user_rules_count: cfg.ad_blocker.user_rules.len(),
        allowlist_count: cfg.ad_blocker.allowlist.len(),
        site_allowlisted,
        stats_24h: BridgeStats24h {
            total_blocked,
            ads_blocked: ov.ads_blocked,
            trackers_blocked: ov.trackers_blocked,
            threats_blocked: ov.threats_blocked,
            dns_blocked: ov.dns_blocked,
            bytes_saved: ov.bytes_saved,
        },
    }
}

fn is_allowed_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let bare = h
        .split(':')
        .next()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']');
    bare == "127.0.0.1" || bare == "localhost"
}

fn is_extension_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    let Some((scheme, rest)) = lower.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "chrome-extension" | "moz-extension" | "edge-extension") {
        return false;
    }
    // An extension origin is an opaque ID. Reject userinfo, paths and ports;
    // this prevents a normal website origin from being smuggled through here.
    !rest.is_empty()
        && !rest.contains(['/', '?', '#', '@', ':'])
        && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn is_valid_client_header(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.starts_with("chrome:")
        || lower.starts_with("firefox:")
        || lower.starts_with("edge:")
        || lower.starts_with("adgod-test:")
}

fn validate_request_security(
    method: &Method,
    headers: &HeaderMap,
    state: &AppState,
) -> Result<Option<String>, &'static str> {
    if let Some(host) = headers.get(HOST).and_then(|v| v.to_str().ok()) {
        if !is_allowed_host(host) {
            return Err("Invalid Host header");
        }
    }

    let origin_header = headers
        .get(ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());

    let mut allowed_origin = None;
    if let Some(origin) = origin_header {
        if !is_extension_origin(&origin) {
            return Err("Forbidden origin");
        }
        allowed_origin = Some(origin);
    }

    if *method == Method::OPTIONS {
        return Ok(allowed_origin);
    }

    let protocol_secret = headers
        .get("x-adgod-bridge")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if protocol_secret != state.bridge.protocol_secret() {
        return Err("Invalid bridge protocol secret");
    }

    let valid_client = headers
        .get("x-adgod-client")
        .and_then(|v| v.to_str().ok())
        .map(is_valid_client_header)
        .unwrap_or(false);

    if allowed_origin.is_none() && !valid_client {
        return Err("Missing extension origin or X-AdGod-Client header");
    }

    Ok(allowed_origin)
}

fn record_client_heartbeat(state: &AppState, app: &Option<AppHandle>, headers: &HeaderMap) {
    let Some(raw) = headers.get("x-adgod-client").and_then(|v| v.to_str().ok()) else {
        return;
    };
    if !is_valid_client_header(raw) {
        return;
    }
    let parts: Vec<&str> = raw.splitn(3, ':').collect();
    let browser = parts.first().copied().unwrap_or("chrome").trim().to_string();
    let version = parts
        .get(1)
        .copied()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("unknown")
        .trim()
        .to_string();
    let client_id = parts
        .get(2)
        .copied()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&browser)
        .trim()
        .to_string();
    let mode = headers
        .get("x-adgod-mode")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "auto" || s == "standalone")
        .unwrap_or_else(|| "auto".to_string());

    let now_ms = Utc::now().timestamp_millis();
    let mut should_emit = false;
    if let Some(mut existing) = state.connected_extensions.get_mut(&client_id) {
        if existing.mode != mode || existing.version != version || existing.browser != browser {
            should_emit = true;
        }
        existing.browser = browser;
        existing.version = version;
        existing.mode = mode;
        existing.last_seen_ms = now_ms;
    } else {
        state.connected_extensions.insert(
            client_id.clone(),
            ConnectedExtensionInfo {
                client_id,
                browser,
                version,
                mode,
                last_seen_ms: now_ms,
            },
        );
        should_emit = true;
    }

    // Prune stale clients
    state
        .connected_extensions
        .retain(|_, info| now_ms - info.last_seen_ms <= CLIENT_TTL_MS);

    if should_emit {
        if let Some(handle) = app {
            let _ = handle.emit("extension-clients-changed", true);
        }
    }
}

fn attach_cors_headers(builder: hyper::http::response::Builder, origin: Option<&str>) -> hyper::http::response::Builder {
    let mut b = builder.header(CACHE_CONTROL, "no-store");
    if let Some(orig) = origin {
        b = b
            .header(ACCESS_CONTROL_ALLOW_ORIGIN, orig)
            .header(ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS")
            .header(
                ACCESS_CONTROL_ALLOW_HEADERS,
                "Content-Type, X-AdGod-Client, X-AdGod-Mode, X-AdGod-Bridge",
            )
            .header("Access-Control-Max-Age", "600");
    }
    b
}

fn json_response<T: Serialize>(
    status: StatusCode,
    payload: &T,
    origin: Option<&str>,
) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    attach_cors_headers(Response::builder().status(status), origin)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn error_response(status: StatusCode, message: &str, origin: Option<&str>) -> Response<Full<Bytes>> {
    let body = serde_json::json!({ "ok": false, "error": message });
    json_response(status, &body, origin)
}

async fn read_json_body<T: for<'de> Deserialize<'de>>(req: Request<Incoming>) -> Result<T, String> {
    if let Some(length) = req.headers().get(hyper::header::CONTENT_LENGTH) {
        let length = length
            .to_str()
            .map_err(|_| "Invalid Content-Length".to_string())?
            .parse::<usize>()
            .map_err(|_| "Invalid Content-Length".to_string())?;
        if length > MAX_BODY_BYTES {
            return Err("Request body too large".into());
        }
    }
    let collected = req
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("Failed to read request body: {e}"))?;
    let bytes = collected.to_bytes();
    if bytes.len() > MAX_BODY_BYTES {
        return Err("Request body too large".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("Invalid JSON body: {e}"))
}

fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        let mut it = pair.splitn(2, '=');
        let k = it.next()?;
        if k == key {
            let v = it.next().unwrap_or("");
            if let Ok(parsed) = url::form_urlencoded::parse(format!("{k}={v}").as_bytes()).next().ok_or(()) {
                let decoded = parsed.1.into_owned();
                if !decoded.trim().is_empty() {
                    return Some(decoded);
                }
            }
        }
    }
    None
}

async fn handle_request(
    req: Request<Incoming>,
    state: AppState,
    app: Option<AppHandle>,
    bridge_port: u16,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let origin = match validate_request_security(&method, req.headers(), &state) {
        Ok(orig) => orig,
        Err(msg) => return error_response(StatusCode::FORBIDDEN, msg, None),
    };
    let origin_ref = origin.as_deref();

    if method == Method::OPTIONS {
        return attach_cors_headers(Response::builder().status(StatusCode::NO_CONTENT), origin_ref)
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }

    record_client_heartbeat(&state, &app, req.headers());

    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|s| s.to_string());

    match (method, path.as_str()) {
        (Method::GET, "/api/v1/status") => {
            let domain = query_param(query.as_deref(), "domain");
            let resp = build_status_response(&state, bridge_port, domain.as_deref());
            json_response(StatusCode::OK, &resp, origin_ref)
        }
        (Method::POST, "/api/v1/protection") => {
            let body: ToggleBody = match read_json_body(req).await {
                Ok(b) => b,
                Err(e) => return error_response(StatusCode::BAD_REQUEST, &e, origin_ref),
            };
            let _guard = state.bridge.mutation_lock.lock().await;
            let res = if let Some(ref handle) = app {
                crate::commands::toggle_protection_shared(handle, &state, body.enabled)
                    .await
                    .map(|_| ())
            } else {
                let mut cfg = state.snapshot_settings();
                cfg.protection_enabled = body.enabled;
                let st_save = state.clone();
                tokio::task::spawn_blocking(move || st_save.save_light(cfg, false))
                    .await
                    .map_err(|e| format!("Save failed: {e}"))
                    .and_then(|r| r.map(|_| ()))
            };
            match res {
                Ok(()) => {
                    let resp = build_status_response(&state, bridge_port, None);
                    json_response(StatusCode::OK, &resp, origin_ref)
                }
                Err(e) => error_response(StatusCode::INTERNAL_SERVER_ERROR, &e, origin_ref),
            }
        }
        (Method::POST, "/api/v1/allowlist") => {
            let body: AllowlistBody = match read_json_body(req).await {
                Ok(b) => b,
                Err(e) => return error_response(StatusCode::BAD_REQUEST, &e, origin_ref),
            };
            let domain = normalize_domain(&body.domain);
            if domain.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "Domain cannot be empty", origin_ref);
            }
            let _guard = state.bridge.mutation_lock.lock().await;
            let mut cfg = state.snapshot_settings();
            let changed = if body.allowlisted {
                if !cfg
                    .ad_blocker
                    .allowlist
                    .iter()
                    .any(|d| normalize_domain(d) == domain)
                {
                    cfg.ad_blocker.allowlist.push(domain.clone());
                    true
                } else {
                    false
                }
            } else {
                let prev_len = cfg.ad_blocker.allowlist.len();
                cfg.ad_blocker
                    .allowlist
                    .retain(|d| normalize_domain(d) != domain);
                cfg.ad_blocker.allowlist.len() != prev_len
            };
            let saved = if changed {
                let st_save = state.clone();
                match tokio::task::spawn_blocking(move || st_save.save_and_sync(cfg)).await {
                    Ok(Ok(s)) => {
                        if let Some(ref handle) = app {
                            let _ = handle.emit("settings-synced", true);
                        }
                        s
                    }
                    Ok(Err(e)) => {
                        return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e, origin_ref)
                    }
                    Err(e) => {
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("Allowlist task failed: {e}"),
                            origin_ref,
                        )
                    }
                }
            } else {
                cfg
            };
            let site_allowlisted = is_domain_allowlisted(&domain, &saved);
            let resp = serde_json::json!({
                "ok": true,
                "allowlist": saved.ad_blocker.allowlist,
                "siteAllowlisted": site_allowlisted,
            });
            json_response(StatusCode::OK, &resp, origin_ref)
        }
        (Method::POST, "/api/v1/rules") => {
            let body: RuleBody = match read_json_body(req).await {
                Ok(b) => b,
                Err(e) => return error_response(StatusCode::BAD_REQUEST, &e, origin_ref),
            };
            let trimmed = body.rule.trim().to_string();
            if trimmed.is_empty() {
                return error_response(StatusCode::BAD_REQUEST, "Rule cannot be empty", origin_ref);
            }
            let _guard = state.bridge.mutation_lock.lock().await;
            let mut cfg = state.snapshot_settings();
            let exists = cfg
                .ad_blocker
                .user_rules
                .iter()
                .any(|r| r.rule.trim() == trimmed);
            let added = !exists;
            if added {
                cfg.ad_blocker.user_rules.insert(
                    0,
                    UserRuleEntry {
                        id: Uuid::new_v4().to_string(),
                        rule: trimmed,
                        enabled: true,
                        comment: body.comment,
                    },
                );
                let st_save = state.clone();
                let saved = match tokio::task::spawn_blocking(move || st_save.save_and_sync(cfg)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e, origin_ref)
                    }
                    Err(e) => {
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("Rule save task failed: {e}"),
                            origin_ref,
                        )
                    }
                };
                if let Some(ref handle) = app {
                    let _ = handle.emit("settings-synced", true);
                }
                let resp = serde_json::json!({
                    "ok": true,
                    "added": true,
                    "totalUserRules": saved.ad_blocker.user_rules.len(),
                });
                json_response(StatusCode::OK, &resp, origin_ref)
            } else {
                let resp = serde_json::json!({
                    "ok": true,
                    "added": false,
                    "totalUserRules": cfg.ad_blocker.user_rules.len(),
                });
                json_response(StatusCode::OK, &resp, origin_ref)
            }
        }
        (Method::POST, "/api/v1/sync") => {
            let body: SyncBody = match read_json_body(req).await {
                Ok(b) => b,
                Err(e) => return error_response(StatusCode::BAD_REQUEST, &e, origin_ref),
            };
            let _guard = state.bridge.mutation_lock.lock().await;
            let mut cfg = state.snapshot_settings();
            let (added_rules, added_allowlist) =
                merge_sync_into_settings(&mut cfg, body.user_rules, body.allowlist);
            let saved = if added_rules > 0 || added_allowlist > 0 {
                let st_save = state.clone();
                match tokio::task::spawn_blocking(move || st_save.save_and_sync(cfg)).await {
                    Ok(Ok(s)) => {
                        if let Some(ref handle) = app {
                            let _ = handle.emit("settings-synced", true);
                        }
                        s
                    }
                    Ok(Err(e)) => {
                        return error_response(StatusCode::INTERNAL_SERVER_ERROR, &e, origin_ref)
                    }
                    Err(e) => {
                        return error_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &format!("Sync task failed: {e}"),
                            origin_ref,
                        )
                    }
                }
            } else {
                cfg
            };
            let resp = serde_json::json!({
                "ok": true,
                "userRules": saved.ad_blocker.user_rules,
                "allowlist": saved.ad_blocker.allowlist,
                "addedToDesktopRules": added_rules,
                "addedToDesktopAllowlist": added_allowlist,
                "syncedAtMs": Utc::now().timestamp_millis(),
            });
            json_response(StatusCode::OK, &resp, origin_ref)
        }
        (Method::POST, "/api/v1/open") => {
            let body: OpenBody = read_json_body(req).await.unwrap_or(OpenBody { page: None });
            if let Some(ref handle) = app {
                crate::show_main_window(handle);
                if let Some(page) = body.page {
                    let trimmed = page.trim();
                    if !trimmed.is_empty() {
                        let _ = handle.emit("navigate", trimmed);
                    }
                }
            }
            json_response(StatusCode::OK, &serde_json::json!({ "ok": true }), origin_ref)
        }
        _ => error_response(StatusCode::NOT_FOUND, "Not found", origin_ref),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::server::DnsService;
    use crate::engine::adblock_engine::AdblockManager;
    use crate::engine::browsing_security::BrowsingSecurityEngine;
    use crate::proxy::ca::CertificateAuthority;
    use crate::proxy::handler::ProxyContext;
    use crate::proxy::mitm::ProxyServer;
    use crate::telemetry::log_bus::LogBus;
    use crate::telemetry::sqlite::StatsDb;
    use dashmap::{DashMap, DashSet};
    use std::sync::atomic::AtomicBool;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn make_test_state() -> (AppState, std::path::PathBuf) {
        let tmp = std::env::temp_dir().join(format!("adgod_bridge_test_{}", Uuid::new_v4()));
        std::fs::create_dir_all(tmp.join("filters")).unwrap();
        let settings = AppSettings::default();
        let adblock = AdblockManager::new_fast(&settings);
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
        let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        let upstream_direct = ProxyContext::build_direct_client(dns.clone());
        let settings_arc = Arc::new(arc_swap::ArcSwap::from_pointee(settings));
        let proxy_ctx = ProxyContext {
            data_dir: tmp.clone(),
            settings: settings_arc.clone(),
            adblock: adblock.clone(),
            browsing_security: BrowsingSecurityEngine::new(&tmp),
            dns: dns.clone(),
            log_bus: log_bus.clone(),
            stats_db: stats_db.clone(),
            upstream_direct,
            upstream_proxied: Arc::new(arc_swap::ArcSwap::from_pointee(None)),
            pinned_bypass_hosts: Arc::new(DashSet::new()),
            tls_fail_counts: Arc::new(DashMap::new()),
            auto_bypass_https_apps: Arc::new(DashSet::new()),
            discovered_apps: Arc::new(DashMap::new()),
        };
        let state = AppState {
            data_dir: tmp.clone(),
            settings: settings_arc,
            adblock,
            engine_loading: Arc::new(AtomicBool::new(false)),
            browsing_security: BrowsingSecurityEngine::new(&tmp),
            dns,
            ca: ca.clone(),
            proxy: ProxyServer::new(proxy_ctx.clone(), ca),
            proxy_ctx,
            bridge: BridgeServer::new(),
            connected_extensions: Arc::new(DashMap::new()),
            filter_update_lock: Arc::new(tokio::sync::Mutex::new(())),
            settings_write: Default::default(),
            wfp: crate::system::win_wfp::WfpController::new(),
            log_bus,
            stats_db,
        };
        (state, tmp)
    }

    async fn send_raw_http(
        state: &AppState,
        port: u16,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nX-AdGod-Bridge: {}\r\n", state.bridge.protocol_secret());
        for (k, v) in headers {
            raw.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            raw.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        raw.push_str("\r\n");
        raw.push_str(body);
        stream.write_all(raw.as_bytes()).await.unwrap();

        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        let (head, resp_body) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
        let status_code: u16 = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        (status_code, head.to_string(), resp_body.to_string())
    }

    #[tokio::test]
    async fn bridge_security_heartbeat_rules_allowlist_and_sync() {
        let (state, tmp) = make_test_state();
        // Seed one Desktop rule and one Desktop allowlist domain
        {
            let mut cfg = state.snapshot_settings();
            cfg.ad_blocker.user_rules.push(UserRuleEntry {
                id: "desk-1".into(),
                rule: "||desktop-only.example^".into(),
                enabled: true,
                comment: Some("desktop".into()),
            });
            cfg.ad_blocker.allowlist.push("desktop-allow.example".into());
            state.save_light(cfg, false).unwrap();
        }

        let port = state
            .bridge
            .ensure_started(0, state.clone(), None)
            .await
            .unwrap();

        // 1. Disallowed website Origin MUST be rejected with 403
        let (status, _, _) = send_raw_http(
            &state,
            port,
            "GET",
            "/api/v1/status",
            &[("Origin", "https://evil.example")],
            "",
        )
        .await;
        assert_eq!(status, 403);

        // 2. Valid extension Origin + client header -> 200, CORS echoed, heartbeat stored
        let (status, head, body) = send_raw_http(
            &state,
            port,
            "GET",
            "/api/v1/status?domain=example.com",
            &[
                ("Origin", "chrome-extension://abcdef"),
                ("X-AdGod-Client", "chrome:1.0.0:test-1"),
                ("X-AdGod-Mode", "auto"),
            ],
            "",
        )
        .await;
        assert_eq!(status, 200);
        assert!(head
            .to_ascii_lowercase()
            .contains("access-control-allow-origin: chrome-extension://abcdef"));
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["online"], true);
        assert_eq!(val["siteAllowlisted"], false);
        assert!(state.connected_extensions.contains_key("test-1"));

        // 3. POST /api/v1/allowlist -> subdomain reflects siteAllowlisted: true
        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/allowlist",
            &[("X-AdGod-Client", "chrome:1.0.0:test-1")],
            r#"{"domain":"example.com","allowlisted":true}"#,
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["siteAllowlisted"], true);

        let (status, _, body) = send_raw_http(
            &state,
            port,
            "GET",
            "/api/v1/status?domain=sub.example.com",
            &[("X-AdGod-Client", "chrome:1.0.0:test-1")],
            "",
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["siteAllowlisted"], true);

        // 4. POST /api/v1/rules adds once and deduplicates on second call
        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/rules",
            &[("X-AdGod-Client", "chrome:1.0.0:test-1")],
            r#"{"rule":"pan.huang1111.cn##.test-ad","comment":"picker"}"#,
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["added"], true);

        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/rules",
            &[("X-AdGod-Client", "chrome:1.0.0:test-1")],
            r#"{"rule":"pan.huang1111.cn##.test-ad","comment":"picker"}"#,
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["added"], false);

        // 5. POST /api/v1/sync performs union merge in both directions
        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/sync",
            &[("X-AdGod-Client", "firefox:1.0.0:ff-1")],
            r#"{"userRules":[{"rule":"||ext-only.example^","enabled":true,"comment":"ext"},{"rule":"||desktop-only.example^","enabled":true}],"allowlist":["ext-allow.example","example.com"]}"#,
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["addedToDesktopRules"], 1);
        assert_eq!(val["addedToDesktopAllowlist"], 1);
        let rules_arr = val["userRules"].as_array().unwrap();
        assert_eq!(rules_arr.len(), 3);
        let allow_arr = val["allowlist"].as_array().unwrap();
        assert_eq!(allow_arr.len(), 3);

        state.bridge.stop();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn normalize_domain_handles_wildcards_dots_case_and_invalid_entries() {
        assert_eq!(normalize_domain(""), "");
        assert_eq!(normalize_domain("   "), "");
        assert_eq!(normalize_domain("."), "");
        assert_eq!(normalize_domain(".."), "");
        assert_eq!(normalize_domain("*"), "");
        assert_eq!(normalize_domain("*."), "");
        assert_eq!(normalize_domain("*.*."), "");
        assert_eq!(normalize_domain(" .*. "), "");
        assert_eq!(normalize_domain("EXAMPLE.COM."), "example.com");
        assert_eq!(normalize_domain("  *.Example.COM.  "), "example.com");
        assert_eq!(normalize_domain(".example.com."), "example.com");
        assert_eq!(normalize_domain(".*.sub.Example.COM.."), "sub.example.com");
        assert_eq!(normalize_domain("*.*.sub.example.com"), "sub.example.com");

        let mut cfg = AppSettings::default();
        cfg.ad_blocker.allowlist = vec!["*.".into(), ".Example.COM.".into()];
        assert!(!is_domain_allowlisted("*.", &cfg));
        assert!(!is_domain_allowlisted("*", &cfg));
        assert!(is_domain_allowlisted("example.com", &cfg));
        assert!(is_domain_allowlisted("sub.EXAMPLE.com.", &cfg));
        assert!(!is_domain_allowlisted("notexample.com", &cfg));
    }

    #[test]
    fn sync_merge_is_incremental_deduplicates_and_prevents_id_collisions() {
        let mut cfg = AppSettings::default();
        cfg.ad_blocker.user_rules = vec![UserRuleEntry {
            id: "shared-id".into(),
            rule: "  ||desktop-only.example^  ".into(),
            enabled: false,
            comment: Some("desktop disabled".into()),
        }];
        cfg.ad_blocker.allowlist = vec![
            "Desktop-Allow.Example".into(),
            "*.Existing-Wild.Example.".into(),
        ];

        let incoming_rules = vec![
            // Matches existing desktop rule after trim; must preserve desktop disabled state.
            SyncRuleInput {
                id: "other-id".into(),
                rule: "||desktop-only.example^".into(),
                enabled: true,
                comment: Some("ext enabled".into()),
            },
            // Blank rule should be ignored.
            SyncRuleInput {
                id: "blank".into(),
                rule: "   ".into(),
                enabled: true,
                comment: None,
            },
            // Distinct rule whose ID collides with desktop's "shared-id".
            SyncRuleInput {
                id: "shared-id".into(),
                rule: "  ||ext-collide.example^  ".into(),
                enabled: true,
                comment: Some("collide".into()),
            },
            // Duplicate of the previous incoming rule in the same batch.
            SyncRuleInput {
                id: "dup-rule-id".into(),
                rule: "||ext-collide.example^".into(),
                enabled: false,
                comment: Some("duplicate".into()),
            },
            // Two distinct rules sharing the same incoming ID.
            SyncRuleInput {
                id: "batch-id".into(),
                rule: "||batch-one.example^".into(),
                enabled: true,
                comment: None,
            },
            SyncRuleInput {
                id: "batch-id".into(),
                rule: "||batch-two.example^".into(),
                enabled: true,
                comment: None,
            },
            // Empty/whitespace ID should get a generated UUID.
            SyncRuleInput {
                id: "   ".into(),
                rule: "||no-id.example^".into(),
                enabled: true,
                comment: None,
            },
        ];
        let incoming_allowlist = vec![
            "desktop-allow.example.".into(),
            "existing-wild.example".into(),
            "*.".into(),
            "*".into(),
            ".".into(),
            "   ".into(),
            ".Ext-Only.Example.".into(),
            "*.ext-only.example".into(),
            "EXT-ONLY.EXAMPLE.".into(),
        ];

        let (added_rules, added_allowlist) =
            merge_sync_into_settings(&mut cfg, incoming_rules.clone(), incoming_allowlist.clone());
        assert_eq!(added_rules, 4);
        assert_eq!(added_allowlist, 1);
        assert_eq!(cfg.ad_blocker.user_rules.len(), 5);
        assert_eq!(cfg.ad_blocker.allowlist.len(), 3);

        // Existing desktop rule remains intact and disabled.
        assert_eq!(cfg.ad_blocker.user_rules[0].id, "shared-id");
        assert!(!cfg.ad_blocker.user_rules[0].enabled);
        assert_eq!(
            cfg.ad_blocker.user_rules[0].comment.as_deref(),
            Some("desktop disabled")
        );

        // New rules are stored trimmed with unique, non-empty IDs.
        let ids: HashSet<&str> = cfg
            .ad_blocker
            .user_rules
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(ids.len(), cfg.ad_blocker.user_rules.len());
        assert!(ids.iter().all(|id| !id.trim().is_empty()));
        assert_eq!(cfg.ad_blocker.user_rules[1].rule, "||ext-collide.example^");
        assert_ne!(cfg.ad_blocker.user_rules[1].id, "shared-id");
        assert!(cfg.ad_blocker.user_rules[1].enabled);
        assert_eq!(cfg.ad_blocker.user_rules[2].id, "batch-id");
        assert_ne!(cfg.ad_blocker.user_rules[3].id, "batch-id");
        assert_eq!(cfg.ad_blocker.user_rules[4].rule, "||no-id.example^");

        // Pre-existing desktop allowlist entries kept; new one normalized and deduplicated.
        assert_eq!(
            cfg.ad_blocker.allowlist,
            vec![
                "Desktop-Allow.Example",
                "*.Existing-Wild.Example.",
                "ext-only.example",
            ]
        );

        // Repeating the exact same sync or syncing the merged set back is a strict no-op.
        let snapshot_rules = cfg.ad_blocker.user_rules.clone();
        let snapshot_allowlist = cfg.ad_blocker.allowlist.clone();
        assert_eq!(
            merge_sync_into_settings(&mut cfg, incoming_rules, incoming_allowlist),
            (0, 0)
        );
        let merged_back: Vec<SyncRuleInput> = cfg
            .ad_blocker
            .user_rules
            .iter()
            .map(|r| SyncRuleInput {
                id: r.id.clone(),
                rule: r.rule.clone(),
                enabled: r.enabled,
                comment: r.comment.clone(),
            })
            .collect();
        let merged_allow = cfg.ad_blocker.allowlist.clone();
        assert_eq!(
            merge_sync_into_settings(&mut cfg, merged_back, merged_allow),
            (0, 0)
        );
        assert_eq!(cfg.ad_blocker.user_rules.len(), snapshot_rules.len());
        assert_eq!(cfg.ad_blocker.allowlist, snapshot_allowlist);
    }

    #[tokio::test]
    async fn bridge_repeated_sync_and_allowlist_edge_cases_over_http() {
        let (state, tmp) = make_test_state();
        let port = state
            .bridge
            .ensure_started(0, state.clone(), None)
            .await
            .unwrap();

        // Invalid allowlist domains are rejected with 400.
        for bad in [
            r#"{"domain":"*.","allowlisted":true}"#,
            r#"{"domain":".","allowlisted":true}"#,
            r#"{"domain":"   ","allowlisted":true}"#,
        ] {
            let (status, _, _) = send_raw_http(
                &state,
                port,
                "POST",
                "/api/v1/allowlist",
                &[("X-AdGod-Client", "chrome:1.0.0:test-edge")],
                bad,
            )
            .await;
            assert_eq!(status, 400, "expected 400 for {bad}");
        }

        // Allowlist add/idempotent-add/remove normalize variants consistently.
        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/allowlist",
            &[("X-AdGod-Client", "chrome:1.0.0:test-edge")],
            r#"{"domain":".Example.COM.","allowlisted":true}"#,
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["allowlist"], serde_json::json!(["example.com"]));
        assert_eq!(val["siteAllowlisted"], true);

        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/allowlist",
            &[("X-AdGod-Client", "chrome:1.0.0:test-edge")],
            r#"{"domain":"*.EXAMPLE.COM.","allowlisted":true}"#,
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["allowlist"], serde_json::json!(["example.com"]));

        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/allowlist",
            &[("X-AdGod-Client", "chrome:1.0.0:test-edge")],
            r#"{"domain":"EXAMPLE.COM.","allowlisted":false}"#,
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["allowlist"], serde_json::json!([]));
        assert_eq!(val["siteAllowlisted"], false);

        // Quick rule add trims whitespace and deduplicates repeated adds.
        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/rules",
            &[("X-AdGod-Client", "chrome:1.0.0:test-edge")],
            r#"{"rule":"  ||trimmed.example^  ","comment":"first"}"#,
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["added"], true);
        assert_eq!(val["totalUserRules"], 1);

        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/rules",
            &[("X-AdGod-Client", "chrome:1.0.0:test-edge")],
            r#"{"rule":"||trimmed.example^","comment":"second"}"#,
        )
        .await;
        assert_eq!(status, 200);
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["added"], false);
        assert_eq!(val["totalUserRules"], 1);

        // First sync adds only valid unique rules/domains; repeated sync is a no-op.
        let sync_payload = r#"{"userRules":[{"id":"r1","rule":"||sync-one.example^","enabled":true},{"id":"r1","rule":"||sync-two.example^","enabled":true},{"id":"r2","rule":"  ||trimmed.example^  ","enabled":false}],"allowlist":["*.Sync.Example.","sync.example","*.","."]}"#;
        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/sync",
            &[("X-AdGod-Client", "firefox:1.0.0:ff-edge")],
            sync_payload,
        )
        .await;
        assert_eq!(status, 200);
        let first: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(first["addedToDesktopRules"], 2);
        assert_eq!(first["addedToDesktopAllowlist"], 1);
        assert_eq!(first["allowlist"], serde_json::json!(["sync.example"]));
        let rules = first["userRules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        let ids: HashSet<&str> = rules.iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(ids.len(), 3);

        // Repeat with original payload -> 0 added.
        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/sync",
            &[("X-AdGod-Client", "firefox:1.0.0:ff-edge")],
            sync_payload,
        )
        .await;
        assert_eq!(status, 200);
        let second: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(second["addedToDesktopRules"], 0);
        assert_eq!(second["addedToDesktopAllowlist"], 0);
        assert_eq!(second["userRules"].as_array().unwrap().len(), 3);
        assert_eq!(second["allowlist"].as_array().unwrap().len(), 1);

        // Repeat with previously returned merged payload -> still 0 added.
        let merged_payload = serde_json::json!({
            "userRules": second["userRules"],
            "allowlist": second["allowlist"],
        })
        .to_string();
        let (status, _, body) = send_raw_http(
            &state,
            port,
            "POST",
            "/api/v1/sync",
            &[("X-AdGod-Client", "firefox:1.0.0:ff-edge")],
            &merged_payload,
        )
        .await;
        assert_eq!(status, 200);
        let third: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(third["addedToDesktopRules"], 0);
        assert_eq!(third["addedToDesktopAllowlist"], 0);
        assert_eq!(third["userRules"].as_array().unwrap().len(), 3);
        assert_eq!(third["allowlist"].as_array().unwrap().len(), 1);

        state.bridge.stop();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn bridge_concurrent_mutations_do_not_lose_updates() {
        let (state, tmp) = make_test_state();
        let port = state
            .bridge
            .ensure_started(0, state.clone(), None)
            .await
            .unwrap();

        let (r1, r2, r_dup_a, r_dup_b, allow, sync) = tokio::join!(
            send_raw_http(
                &state,
                port,
                "POST",
                "/api/v1/rules",
                &[("X-AdGod-Client", "chrome:1.0.0:c1")],
                r#"{"rule":"||conc-1.example^"}"#,
            ),
            send_raw_http(
                &state,
                port,
                "POST",
                "/api/v1/rules",
                &[("X-AdGod-Client", "chrome:1.0.0:c2")],
                r#"{"rule":"||conc-2.example^"}"#,
            ),
            send_raw_http(
                &state,
                port,
                "POST",
                "/api/v1/rules",
                &[("X-AdGod-Client", "chrome:1.0.0:c3")],
                r#"{"rule":"||conc-dup.example^"}"#,
            ),
            send_raw_http(
                &state,
                port,
                "POST",
                "/api/v1/rules",
                &[("X-AdGod-Client", "chrome:1.0.0:c4")],
                r#"{"rule":"  ||conc-dup.example^  "}"#,
            ),
            send_raw_http(
                &state,
                port,
                "POST",
                "/api/v1/allowlist",
                &[("X-AdGod-Client", "chrome:1.0.0:c5")],
                r#"{"domain":"conc-allow.example","allowlisted":true}"#,
            ),
            send_raw_http(
                &state,
                port,
                "POST",
                "/api/v1/sync",
                &[("X-AdGod-Client", "firefox:1.0.0:c6")],
                r#"{"userRules":[{"id":"sync-c","rule":"||conc-sync.example^","enabled":true}],"allowlist":["conc-sync-allow.example"]}"#,
            ),
        );

        for resp in [&r1, &r2, &r_dup_a, &r_dup_b, &allow, &sync] {
            assert_eq!(resp.0, 200);
        }

        let dup_a: serde_json::Value = serde_json::from_str(&r_dup_a.2).unwrap();
        let dup_b: serde_json::Value = serde_json::from_str(&r_dup_b.2).unwrap();
        assert_ne!(dup_a["added"], dup_b["added"]);

        let cfg = state.snapshot_settings();
        let rules: HashSet<&str> = cfg
            .ad_blocker
            .user_rules
            .iter()
            .map(|r| r.rule.as_str())
            .collect();
        assert_eq!(rules.len(), 4);
        assert!(rules.contains("||conc-1.example^"));
        assert!(rules.contains("||conc-2.example^"));
        assert!(rules.contains("||conc-dup.example^"));
        assert!(rules.contains("||conc-sync.example^"));

        let ids: HashSet<&str> = cfg
            .ad_blocker
            .user_rules
            .iter()
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(ids.len(), 4);

        let allowlist: HashSet<String> = cfg
            .ad_blocker
            .allowlist
            .iter()
            .map(|d| normalize_domain(d))
            .collect();
        assert_eq!(allowlist.len(), 2);
        assert!(allowlist.contains("conc-allow.example"));
        assert!(allowlist.contains("conc-sync-allow.example"));

        state.bridge.stop();
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
