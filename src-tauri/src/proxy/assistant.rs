use crate::config::models::{AppSettings, UserRuleEntry};
use crate::config::store::save_settings;
use crate::proxy::handler::{BoxBody, ProxyContext};
use crate::telemetry::log_bus::{LogBus, LogStatus};
use bytes::Bytes;
use chrono::Utc;
use dashmap::DashMap;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use hyper::{HeaderMap, Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use tauri::{AppHandle, Emitter, Manager};
use uuid::Uuid;

pub const ASSISTANT_ENDPOINT_PATH: &str = "/__adgod_assistant";
const ASSISTANT_TOKEN_HEADER: &str = "x-adgod-assistant";
const MAX_ASSISTANT_BODY_BYTES: usize = 64 * 1024;
const MAX_TOKEN_CACHE_ENTRIES: usize = 4096;
const MAX_PENDING_ACTIONS: usize = 16;
const PENDING_ACTION_TTL_MS: i64 = 5 * 60 * 1000;
const REJECT_COOLDOWN_MS: i64 = 60 * 1000;
const ASSISTANT_JS_TEMPLATE: &str = include_str!("../../assets/web_assistant.js");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingAssistantAction {
    pub id: String,
    pub domain: String,
    pub kind: String,
    #[serde(default)]
    pub currently_allowlisted: Option<bool>,
    #[serde(default)]
    pub selector: Option<String>,
    #[serde(default)]
    pub block_domain: Option<String>,
    #[serde(default)]
    pub rules_preview: Vec<String>,
    pub created_at_ms: i64,
}

#[derive(Default)]
struct PendingStore {
    pending: VecDeque<PendingAssistantAction>,
    rejected_until: HashMap<String, i64>,
}

impl PendingStore {
    fn prune(&mut self, now_ms: i64) {
        self.pending
            .retain(|item| now_ms.saturating_sub(item.created_at_ms) < PENDING_ACTION_TTL_MS);
        self.rejected_until.retain(|_, until| *until > now_ms);
    }

    fn is_rejected_cooldown(&self, domain: &str, now_ms: i64) -> bool {
        self.rejected_until
            .get(domain)
            .is_some_and(|until| *until > now_ms)
    }
}

static APP_HANDLE: OnceLock<Mutex<Option<AppHandle>>> = OnceLock::new();
static HOST_TOKENS: OnceLock<DashMap<(PathBuf, String), String>> = OnceLock::new();
static PENDING_ACTIONS: OnceLock<Mutex<PendingStore>> = OnceLock::new();

fn app_handle_slot() -> &'static Mutex<Option<AppHandle>> {
    APP_HANDLE.get_or_init(|| Mutex::new(None))
}

fn token_map() -> &'static DashMap<(PathBuf, String), String> {
    HOST_TOKENS.get_or_init(DashMap::new)
}

fn pending_store() -> &'static Mutex<PendingStore> {
    PENDING_ACTIONS.get_or_init(|| Mutex::new(PendingStore::default()))
}

enum EnqueueOutcome {
    Queued {
        action: PendingAssistantAction,
        focus_window: bool,
    },
    AlreadyQueued {
        id: String,
    },
    Cooldown,
    Full,
}

fn enqueue_pending_action(
    domain: String,
    kind: String,
    currently_allowlisted: Option<bool>,
    selector: Option<String>,
    block_domain: Option<String>,
    rules_preview: Vec<String>,
) -> EnqueueOutcome {
    let now_ms = Utc::now().timestamp_millis();
    let mut store = pending_store().lock().unwrap_or_else(|e| e.into_inner());
    store.prune(now_ms);
    if store.is_rejected_cooldown(&domain, now_ms) {
        return EnqueueOutcome::Cooldown;
    }
    if let Some(existing) = store.pending.iter().find(|item| {
        item.domain == domain
            && item.kind == kind
            && item.selector == selector
            && item.block_domain == block_domain
    }) {
        return EnqueueOutcome::AlreadyQueued {
            id: existing.id.clone(),
        };
    }
    if store.pending.len() >= MAX_PENDING_ACTIONS {
        return EnqueueOutcome::Full;
    }
    let domain_already_pending = store.pending.iter().any(|item| item.domain == domain);
    let action = PendingAssistantAction {
        id: Uuid::new_v4().to_string(),
        domain,
        kind,
        currently_allowlisted,
        selector,
        block_domain,
        rules_preview,
        created_at_ms: now_ms,
    };
    store.pending.push_back(action.clone());
    EnqueueOutcome::Queued {
        action,
        focus_window: !domain_already_pending,
    }
}

pub fn list_pending_actions() -> Vec<PendingAssistantAction> {
    let now_ms = Utc::now().timestamp_millis();
    let mut store = pending_store().lock().unwrap_or_else(|e| e.into_inner());
    store.prune(now_ms);
    store.pending.iter().cloned().collect()
}

pub fn resolve_pending_action(
    ctx: &ProxyContext,
    id: &str,
    approve: bool,
) -> Result<serde_json::Value, String> {
    let now_ms = Utc::now().timestamp_millis();
    let action = {
        let mut store = pending_store().lock().unwrap_or_else(|e| e.into_inner());
        store.prune(now_ms);
        let Some(pos) = store.pending.iter().position(|item| item.id == id) else {
            return Err("Pending action not found or expired".to_string());
        };
        let removed = store.pending.remove(pos).expect("position validated");
        if !approve {
            store
                .rejected_until
                .insert(removed.domain.clone(), now_ms + REJECT_COOLDOWN_MS);
        }
        removed
    };

    if !approve {
        if let Some(handle) = get_app_handle() {
            let _ = handle.emit("assistant-actions-updated", true);
        }
        return Ok(serde_json::json!({
            "ok": true,
            "approved": false,
            "domain": action.domain,
        }));
    }

    let result = match action.kind.as_str() {
        "toggle_allowlist" => {
            let mut cfg = ctx.settings.load().as_ref().clone();
            let norm_host = action.domain.clone();
            let currently_present = cfg
                .ad_blocker
                .allowlist
                .iter()
                .any(|d| normalize_host(d) == norm_host);
            if currently_present {
                cfg.ad_blocker
                    .allowlist
                    .retain(|d| normalize_host(d) != norm_host);
            } else {
                cfg.ad_blocker.allowlist.push(norm_host.clone());
            }
            let saved = persist_settings_with_adblock(ctx, false, cfg)?;
            let allowlisted = is_domain_allowlisted(&norm_host, &saved);
            Ok(serde_json::json!({
                "ok": true,
                "approved": true,
                "kind": "toggle_allowlist",
                "domain": norm_host,
                "allowlisted": allowlisted,
            }))
        }
        "add_cosmetic_rule" => {
            let selector = action.selector.unwrap_or_default().trim().to_string();
            if !is_valid_selector(&selector) {
                return Err("Invalid CSS selector".to_string());
            }
            let norm_host = action.domain.clone();
            let block_domain = action
                .block_domain
                .map(|d| normalize_host(&d))
                .filter(|d| !d.is_empty());
            if let Some(ref dom) = block_domain {
                if !is_valid_block_domain(dom, &norm_host) {
                    return Err("Invalid blockDomain".to_string());
                }
            }

            let mut cfg = ctx.settings.load().as_ref().clone();
            let mut added = 0usize;
            let cosmetic_rule = format!("{norm_host}##{selector}");
            if !cfg
                .ad_blocker
                .user_rules
                .iter()
                .any(|r| r.rule.trim() == cosmetic_rule)
            {
                cfg.ad_blocker.user_rules.insert(
                    0,
                    UserRuleEntry {
                        id: Uuid::new_v4().to_string(),
                        rule: cosmetic_rule,
                        enabled: true,
                        comment: Some("Added via Web Assistant (Desktop confirmed)".into()),
                    },
                );
                added += 1;
            }
            if let Some(dom) = block_domain {
                let net_rule = format!("||{dom}^");
                if !cfg
                    .ad_blocker
                    .user_rules
                    .iter()
                    .any(|r| r.rule.trim() == net_rule)
                {
                    cfg.ad_blocker.user_rules.insert(
                        0,
                        UserRuleEntry {
                            id: Uuid::new_v4().to_string(),
                            rule: net_rule,
                            enabled: true,
                            comment: Some("Added via Web Assistant (Desktop confirmed)".into()),
                        },
                    );
                    added += 1;
                }
            }
            if added > 0 {
                persist_settings_with_adblock(ctx, true, cfg)?;
            }
            Ok(serde_json::json!({
                "ok": true,
                "approved": true,
                "kind": "add_cosmetic_rule",
                "domain": norm_host,
                "rulesAdded": added,
            }))
        }
        other => Err(format!("Unsupported pending action: {other}")),
    };

    if let Some(handle) = get_app_handle() {
        let _ = handle.emit("assistant-actions-updated", true);
    }
    result
}

pub fn register_app_handle(handle: AppHandle) {
    if let Ok(mut slot) = app_handle_slot().lock() {
        *slot = Some(handle);
    }
}

fn get_app_handle() -> Option<AppHandle> {
    app_handle_slot()
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
}

fn normalize_host(raw: &str) -> String {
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

pub fn is_domain_allowlisted(domain: &str, cfg: &AppSettings) -> bool {
    let clean = normalize_host(domain);
    if clean.is_empty() {
        return false;
    }
    let list = &cfg.ad_blocker.allowlist;
    if list.is_empty() && !cfg.ad_blocker.allowlist_inverted {
        return false;
    }
    let matched = list.iter().any(|entry| {
        let e = normalize_host(entry);
        !e.is_empty() && (clean == e || clean.ends_with(&format!(".{e}")))
    });
    if cfg.ad_blocker.allowlist_inverted {
        !matched
    } else {
        matched
    }
}

pub fn token_for_host(data_dir: &Path, host: &str) -> String {
    let norm = normalize_host(host);
    let key = (data_dir.to_path_buf(), norm);
    let map = token_map();
    if let Some(existing) = map.get(&key) {
        return existing.value().clone();
    }
    if map.len() >= MAX_TOKEN_CACHE_ENTRIES {
        map.clear();
    }
    let token = Uuid::new_v4().simple().to_string();
    map.insert(key, token.clone());
    token
}

pub fn verify_token(data_dir: &Path, host: &str, token: &str) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return false;
    }
    let key = (data_dir.to_path_buf(), normalize_host(host));
    token_map()
        .get(&key)
        .is_some_and(|expected| expected.value() == trimmed)
}

/// Returns `true` only when the payload looks like a complete HTML document
/// (avoiding injection into AJAX/HTMX HTML fragments).
pub fn is_full_html_document(html: &str) -> bool {
    let head = if html.len() > 4096 {
        let mut end = 4096;
        while !html.is_char_boundary(end) {
            end -= 1;
        }
        &html[..end]
    } else {
        html
    };
    let lower = head.to_ascii_lowercase();
    lower.contains("<!doctype html")
        || lower.contains("<html")
        || lower.contains("<head")
        || lower.contains("<body")
}

pub fn count_recent_blocked_for_host(log_bus: &LogBus, host: &str) -> usize {
    let norm = normalize_host(host);
    if norm.is_empty() {
        return 0;
    }
    let suffix = format!(".{norm}");
    log_bus
        .snapshot(500)
        .into_iter()
        .filter(|ev| matches!(ev.status, LogStatus::Blocked | LogStatus::Threat))
        .filter(|ev| {
            let d = normalize_host(&ev.domain);
            d == norm || d.ends_with(&suffix)
        })
        .count()
}

pub fn build_assistant_script(
    ctx: &ProxyContext,
    host: &str,
    allowlisted: bool,
    lang: &str,
) -> String {
    let norm = normalize_host(host);
    let token = token_for_host(&ctx.data_dir, &norm);
    let blocked_count = count_recent_blocked_for_host(&ctx.log_bus, &norm);
    let user_rules_count = ctx.settings.load().ad_blocker.user_rules.len();
    let cfg_json = serde_json::json!({
        "domain": norm,
        "token": token,
        "allowlisted": allowlisted,
        "lang": lang,
        "blockedCount": blocked_count,
        "userRulesCount": user_rules_count,
    })
    .to_string()
    .replace('<', "\\u003c");
    ASSISTANT_JS_TEMPLATE.replace("__ADGOD_ASSISTANT_CONFIG__", &cfg_json)
}

fn json_box_response(status: StatusCode, payload: &serde_json::Value) -> Response<BoxBody> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

fn is_valid_selector(selector: &str) -> bool {
    !selector.is_empty()
        && selector.len() <= 512
        && !selector.contains(['\r', '\n', '{', '}'])
}

fn is_valid_block_domain(domain: &str, current_host: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && domain != current_host
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AssistantPayload {
    action: String,
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    block_domain: Option<String>,
    #[serde(default)]
    page: Option<String>,
}

fn persist_settings_with_adblock(
    ctx: &ProxyContext,
    reload_rules: bool,
    next: crate::config::models::AppSettings,
) -> Result<crate::config::models::AppSettings, String> {
    if let Some(handle) = get_app_handle() {
        if let Some(state) = handle.try_state::<crate::state::AppState>() {
            let saved = state.save_and_sync(next)?;
            let _ = handle.emit("settings-synced", true);
            return Ok(saved);
        }
    }
    save_settings(&ctx.data_dir, &next).map_err(|e| format!("保存配置失败: {e}"))?;
    ctx.settings.store(Arc::new(next.clone()));
    if reload_rules {
        ctx.adblock.reload(&next, &ctx.data_dir);
    } else {
        ctx.adblock.update_allowlist(&next);
    }
    Ok(next)
}

async fn read_body_bounded(
    mut body: Incoming,
    limit: usize,
) -> Result<Vec<u8>, StatusCode> {
    let mut collected = Vec::with_capacity(4096);
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Some(chunk) = frame.data_ref() {
            if collected.len().saturating_add(chunk.len()) > limit {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            collected.extend_from_slice(chunk);
        }
    }
    Ok(collected)
}

pub async fn handle_assistant_request(
    ctx: ProxyContext,
    method: Method,
    headers: HeaderMap,
    host: String,
    body: Incoming,
) -> Response<BoxBody> {
    if method != Method::POST {
        return json_box_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &serde_json::json!({ "ok": false, "error": "Method not allowed" }),
        );
    }

    let norm_host = normalize_host(&host);
    let token = headers
        .get(ASSISTANT_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if norm_host.is_empty() || !verify_token(&ctx.data_dir, &norm_host, token) {
        return json_box_response(
            StatusCode::FORBIDDEN,
            &serde_json::json!({ "ok": false, "error": "Invalid assistant token" }),
        );
    }

    if let Some(declared_len) = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if declared_len > MAX_ASSISTANT_BODY_BYTES {
            return json_box_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &serde_json::json!({ "ok": false, "error": "Body too large" }),
            );
        }
    }

    let collected = match read_body_bounded(body, MAX_ASSISTANT_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(StatusCode::PAYLOAD_TOO_LARGE) => {
            return json_box_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                &serde_json::json!({ "ok": false, "error": "Body too large" }),
            );
        }
        Err(_) => {
            return json_box_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "ok": false, "error": "Failed to read request body" }),
            );
        }
    };

    let payload: AssistantPayload = match serde_json::from_slice(&collected) {
        Ok(p) => p,
        Err(e) => {
            return json_box_response(
                StatusCode::BAD_REQUEST,
                &serde_json::json!({ "ok": false, "error": format!("Invalid JSON: {e}") }),
            );
        }
    };

    match payload.action.as_str() {
        "status" => {
            let cfg = ctx.settings.load_full();
            let allowlisted = is_domain_allowlisted(&norm_host, &cfg);
            let blocked_count = count_recent_blocked_for_host(&ctx.log_bus, &norm_host);
            json_box_response(
                StatusCode::OK,
                &serde_json::json!({
                    "ok": true,
                    "domain": norm_host,
                    "allowlisted": allowlisted,
                    "protectionEnabled": cfg.protection_enabled,
                    "blockedCount": blocked_count,
                    "userRulesCount": cfg.ad_blocker.user_rules.len(),
                }),
            )
        }
        "toggle_allowlist" => {
            let cfg = ctx.settings.load_full();
            let currently_allowlisted = cfg
                .ad_blocker
                .allowlist
                .iter()
                .any(|d| normalize_host(d) == norm_host);
            match enqueue_pending_action(
                norm_host,
                "toggle_allowlist".to_string(),
                Some(currently_allowlisted),
                None,
                None,
                Vec::new(),
            ) {
                EnqueueOutcome::Queued {
                    action,
                    focus_window,
                } => {
                    let req_id = action.id.clone();
                    if let Some(handle) = get_app_handle() {
                        let _ = handle.emit("assistant-action-pending", &action);
                        if focus_window {
                            crate::show_main_window(&handle);
                        }
                    }
                    json_box_response(
                        StatusCode::ACCEPTED,
                        &serde_json::json!({
                            "ok": true,
                            "pending": true,
                            "requiresDesktopConfirm": true,
                            "requestId": req_id,
                        }),
                    )
                }
                EnqueueOutcome::AlreadyQueued { id } => json_box_response(
                    StatusCode::ACCEPTED,
                    &serde_json::json!({
                        "ok": true,
                        "pending": true,
                        "requiresDesktopConfirm": true,
                        "requestId": id,
                    }),
                ),
                EnqueueOutcome::Cooldown => json_box_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    &serde_json::json!({
                        "ok": false,
                        "error": "Recently rejected in desktop app",
                    }),
                ),
                EnqueueOutcome::Full => json_box_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    &serde_json::json!({
                        "ok": false,
                        "error": "Too many pending desktop confirmations",
                    }),
                ),
            }
        }
        "add_cosmetic_rule" => {
            let selector = payload.selector.unwrap_or_default().trim().to_string();
            if !is_valid_selector(&selector) {
                return json_box_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "ok": false, "error": "Invalid CSS selector" }),
                );
            }
            let block_domain = payload
                .block_domain
                .map(|d| normalize_host(&d))
                .filter(|d| !d.is_empty());
            if let Some(ref dom) = block_domain {
                if !is_valid_block_domain(dom, &norm_host) {
                    return json_box_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "ok": false, "error": "Invalid blockDomain" }),
                    );
                }
            }

            let mut rules_preview = vec![format!("{norm_host}##{selector}")];
            if let Some(ref dom) = block_domain {
                rules_preview.push(format!("||{dom}^"));
            }

            match enqueue_pending_action(
                norm_host,
                "add_cosmetic_rule".to_string(),
                None,
                Some(selector),
                block_domain,
                rules_preview,
            ) {
                EnqueueOutcome::Queued {
                    action,
                    focus_window,
                } => {
                    let req_id = action.id.clone();
                    if let Some(handle) = get_app_handle() {
                        let _ = handle.emit("assistant-action-pending", &action);
                        if focus_window {
                            crate::show_main_window(&handle);
                        }
                    }
                    json_box_response(
                        StatusCode::ACCEPTED,
                        &serde_json::json!({
                            "ok": true,
                            "pending": true,
                            "requiresDesktopConfirm": true,
                            "requestId": req_id,
                        }),
                    )
                }
                EnqueueOutcome::AlreadyQueued { id } => json_box_response(
                    StatusCode::ACCEPTED,
                    &serde_json::json!({
                        "ok": true,
                        "pending": true,
                        "requiresDesktopConfirm": true,
                        "requestId": id,
                    }),
                ),
                EnqueueOutcome::Cooldown => json_box_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    &serde_json::json!({
                        "ok": false,
                        "error": "Recently rejected in desktop app",
                    }),
                ),
                EnqueueOutcome::Full => json_box_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    &serde_json::json!({
                        "ok": false,
                        "error": "Too many pending desktop confirmations",
                    }),
                ),
            }
        }
        "open_app" => {
            let page = payload.page.as_deref().unwrap_or("home");
            let allowed_page = match page {
                "home" | "filtering-log" | "ad-blocker" | "protection" | "settings" => page,
                _ => "home",
            };
            if let Some(handle) = get_app_handle() {
                crate::show_main_window(&handle);
                let _ = handle.emit("navigate", allowed_page);
            }
            json_box_response(
                StatusCode::OK,
                &serde_json::json!({ "ok": true, "page": allowed_page }),
            )
        }
        _ => json_box_response(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({ "ok": false, "error": "Unknown assistant action" }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::models::AppSettings;
    use crate::dns::server::DnsService;
    use crate::engine::adblock_engine::AdblockManager;
    use crate::engine::browsing_security::BrowsingSecurityEngine;
    use crate::telemetry::log_bus::FilterLogEvent;
    use crate::telemetry::sqlite::StatsDb;
    use arc_swap::ArcSwap;
    use dashmap::DashSet;

    fn test_ctx(dir: &Path) -> ProxyContext {
        let settings = AppSettings::default();
        let adblock = AdblockManager::new_fast(&settings);
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&dir.join("stats.db")).unwrap();
        let dns = DnsService::new(&settings, dir, log_bus.clone(), stats_db.clone());
        ProxyContext {
            data_dir: dir.to_path_buf(),
            settings: Arc::new(ArcSwap::from_pointee(settings)),
            adblock,
            browsing_security: BrowsingSecurityEngine::new(dir),
            dns: dns.clone(),
            log_bus,
            stats_db,
            upstream_direct: ProxyContext::build_direct_client(dns),
            upstream_proxied: Arc::new(ArcSwap::from_pointee(None)),
            pinned_bypass_hosts: Arc::new(DashSet::new()),
            tls_fail_counts: Arc::new(DashMap::new()),
            auto_bypass_https_apps: Arc::new(DashSet::new()),
            discovered_apps: Arc::new(DashMap::new()),
        }
    }

    #[test]
    fn allowlist_matches_exact_subdomains_and_inverted_mode() {
        let mut cfg = AppSettings::default();
        cfg.ad_blocker.allowlist = vec!["*.example.com.".into(), "*.".into(), "*".into()];
        assert!(!is_domain_allowlisted("*.", &cfg));
        assert!(!is_domain_allowlisted("*", &cfg));
        assert!(is_domain_allowlisted("example.com", &cfg));
        assert!(is_domain_allowlisted("sub.EXAMPLE.com.", &cfg));
        assert!(!is_domain_allowlisted("notexample.com", &cfg));

        cfg.ad_blocker.allowlist_inverted = true;
        assert!(!is_domain_allowlisted("example.com", &cfg));
        assert!(is_domain_allowlisted("other.org", &cfg));
    }

    #[test]
    fn token_is_scoped_per_data_dir_and_host() {
        let dir = PathBuf::from(format!("test_assistant_{}", Uuid::new_v4()));
        let t1 = token_for_host(&dir, "Example.COM.");
        let t2 = token_for_host(&dir, "example.com");
        assert_eq!(t1, t2);
        assert!(verify_token(&dir, "example.com", &t1));
        assert!(!verify_token(&dir, "other.com", &t1));
        assert!(!verify_token(&dir, "example.com", "wrong-token"));
        assert!(!verify_token(&dir, "example.com", ""));
    }

    #[test]
    fn full_html_document_detection_filters_fragments() {
        assert!(is_full_html_document("<!DOCTYPE html><html><head></head><body></body></html>"));
        assert!(is_full_html_document("<html><body>Hi</body></html>"));
        assert!(is_full_html_document("<head><title>X</title></head>"));
        assert!(is_full_html_document("<body><p>ok</p></body>"));
        assert!(!is_full_html_document("<div>partial fragment</div>"));
        assert!(!is_full_html_document("{\"ok\":true}"));
    }

    #[test]
    fn build_assistant_script_escapes_script_breakout_and_uses_closed_shadow() {
        let dir = std::env::temp_dir().join(format!("adgod_asst_js_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = test_ctx(&dir);
        ctx.log_bus.push(FilterLogEvent::new(
            "HTTPS",
            "GET",
            "https://ads.example.com/a.js",
            "ads.example.com",
            "script",
            LogStatus::Blocked,
            Some(403),
            "chrome.exe",
            "Ads",
            "Ads",
            Some("||ads.example.com^".into()),
            None,
            vec![],
            1000,
            1,
        ));
        let js = build_assistant_script(&ctx, "example.com</script>", false, "zh-CN");
        assert!(js.contains("attachShadow({ mode: \"closed\" })"));
        assert!(js.contains("/__adgod_assistant"));
        assert!(!js.contains("example.com</script>"));
        assert!(js.contains("\\u003c/script>"));
        assert_eq!(count_recent_blocked_for_host(&ctx.log_bus, "example.com"), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn selector_and_block_domain_validators_enforce_safety() {
        assert!(is_valid_selector(".ad-banner"));
        assert!(is_valid_selector("html > iframe[src*=\"ads.example\"]"));
        assert!(!is_valid_selector(""));
        assert!(!is_valid_selector(".ad { display: none; }"));
        assert!(!is_valid_selector(".ad\n.other"));

        assert!(is_valid_block_domain("tracker.example.net", "example.com"));
        assert!(!is_valid_block_domain("example.com", "example.com"));
        assert!(!is_valid_block_domain("localhost", "example.com"));
        assert!(!is_valid_block_domain("bad domain.com", "example.com"));
    }

    #[tokio::test]
    async fn assistant_endpoint_requires_desktop_confirm_and_bounds_body() {
        use http_body_util::BodyExt;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let host = format!("news-{}.example.com", Uuid::new_v4().simple());
        let dir = std::env::temp_dir().join(format!("adgod_asst_http_{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("filters")).unwrap();
        let ctx = test_ctx(&dir);
        let token = token_for_host(&dir, &host);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ctx_srv = ctx.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else { break };
                let c = ctx_srv.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: hyper::Request<Incoming>| {
                        let c2 = c.clone();
                        let req_host = req
                            .headers()
                            .get("host")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle_assistant_request(
                                    c2,
                                    req.method().clone(),
                                    req.headers().clone(),
                                    req_host,
                                    req.into_body(),
                                )
                                .await,
                            )
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        async fn send(
            addr: std::net::SocketAddr,
            host: &str,
            method: &str,
            tok: Option<&str>,
            body: &str,
        ) -> (StatusCode, String) {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut builder = hyper::Request::builder()
                .method(method)
                .uri(ASSISTANT_ENDPOINT_PATH)
                .header("host", host)
                .header("content-type", "application/json");
            if let Some(t) = tok {
                builder = builder.header(ASSISTANT_TOKEN_HEADER, t);
            }
            let req = builder
                .body(Full::new(Bytes::from(body.to_string())))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            let st = resp.status();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            (st, String::from_utf8_lossy(&bytes).into_owned())
        }

        // Wrong method
        let (st, _) = send(addr, &host, "GET", Some(&token), "").await;
        assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);

        // Missing/wrong token
        let (st, _) = send(addr, &host, "POST", None, r#"{"action":"status"}"#).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = send(addr, &host, "POST", Some("bad"), r#"{"action":"status"}"#).await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // Oversized body with Content-Length header rejected immediately with 413
        let oversized = "x".repeat(MAX_ASSISTANT_BODY_BYTES + 128);
        let (st, _) = send(addr, &host, "POST", Some(&token), &oversized).await;
        assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

        // Oversized chunked body without Content-Length rejected with 413
        {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            let chunk_data = vec![b'a'; MAX_ASSISTANT_BODY_BYTES + 16];
            let req_head = format!(
                "POST {ASSISTANT_ENDPOINT_PATH} HTTP/1.1\r\nHost: {host}\r\n{ASSISTANT_TOKEN_HEADER}: {token}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                chunk_data.len()
            );
            tcp.write_all(req_head.as_bytes()).await.unwrap();
            tcp.write_all(&chunk_data).await.unwrap();
            tcp.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            let mut raw_resp = Vec::new();
            let _ = tcp.read_to_end(&mut raw_resp).await;
            let resp_text = String::from_utf8_lossy(&raw_resp);
            assert!(
                resp_text.starts_with("HTTP/1.1 413"),
                "expected 413 for chunked body, got: {resp_text}"
            );
        }

        // Toggle allowlist queues pending confirmation (202) and does NOT modify settings yet
        let (st, txt) = send(addr, &host, "POST", Some(&token), r#"{"action":"toggle_allowlist"}"#).await;
        assert_eq!(st, StatusCode::ACCEPTED, "txt={txt}");
        let v: serde_json::Value = serde_json::from_str(&txt).unwrap();
        assert_eq!(v.get("pending").and_then(|b| b.as_bool()), Some(true));
        let allow_req_id = v.get("requestId").and_then(|s| s.as_str()).unwrap().to_string();
        assert!(ctx.settings.load().ad_blocker.allowlist.is_empty());

        // Duplicate request returns same requestId
        let (st, txt_dup) = send(addr, &host, "POST", Some(&token), r#"{"action":"toggle_allowlist"}"#).await;
        assert_eq!(st, StatusCode::ACCEPTED, "txt={txt_dup}");
        let v_dup: serde_json::Value = serde_json::from_str(&txt_dup).unwrap();
        assert_eq!(
            v_dup.get("requestId").and_then(|s| s.as_str()),
            Some(allow_req_id.as_str())
        );

        // Approve allowlist toggle from trusted desktop side
        let approved = resolve_pending_action(&ctx, &allow_req_id, true).unwrap();
        assert_eq!(approved.get("allowlisted").and_then(|b| b.as_bool()), Some(true));
        assert!(ctx
            .settings
            .load()
            .ad_blocker
            .allowlist
            .iter()
            .any(|d| d == &host));

        // Invalid selector rejected immediately (400)
        let (st, _) = send(
            addr,
            &host,
            "POST",
            Some(&token),
            r#"{"action":"add_cosmetic_rule","selector":".bad{color:red}"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);

        // Valid cosmetic rule + third-party origin queues pending confirmation (202)
        let (st, txt) = send(
            addr,
            &host,
            "POST",
            Some(&token),
            r#"{"action":"add_cosmetic_rule","selector":".ad-slot","blockDomain":"ads.evil.net"}"#,
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "txt={txt}");
        let v2: serde_json::Value = serde_json::from_str(&txt).unwrap();
        let rule_req_id = v2.get("requestId").and_then(|s| s.as_str()).unwrap().to_string();
        assert!(ctx.settings.load().ad_blocker.user_rules.is_empty());

        // Approve rule addition from desktop side
        let approved2 = resolve_pending_action(&ctx, &rule_req_id, true).unwrap();
        assert_eq!(approved2.get("rulesAdded").and_then(|n| n.as_u64()), Some(2));
        let rules: Vec<String> = ctx
            .settings
            .load()
            .ad_blocker
            .user_rules
            .iter()
            .map(|r| r.rule.clone())
            .collect();
        assert!(rules.contains(&format!("{host}##.ad-slot")));
        assert!(rules.contains(&"||ads.evil.net^".to_string()));

        // Reject flow triggers per-domain cooldown (429) on a separate unique host
        let rej_host = format!("reject-{}.example.com", Uuid::new_v4().simple());
        let rej_token = token_for_host(&dir, &rej_host);
        let (st, txt_rej) =
            send(addr, &rej_host, "POST", Some(&rej_token), r#"{"action":"toggle_allowlist"}"#).await;
        assert_eq!(st, StatusCode::ACCEPTED, "txt={txt_rej}");
        let rej_id = serde_json::from_str::<serde_json::Value>(&txt_rej).unwrap()["requestId"]
            .as_str()
            .unwrap()
            .to_string();
        let rejected = resolve_pending_action(&ctx, &rej_id, false).unwrap();
        assert_eq!(rejected.get("approved").and_then(|b| b.as_bool()), Some(false));
        let (st, _) =
            send(addr, &rej_host, "POST", Some(&rej_token), r#"{"action":"toggle_allowlist"}"#).await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

        // Clean up cooldown entry from global test store
        pending_store()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rejected_until
            .remove(&rej_host);

        let _ = std::fs::remove_dir_all(dir);
    }
}
