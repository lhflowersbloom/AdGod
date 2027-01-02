use crate::config::models::{
    AppSettings, BrowsingSecuritySettings, DnsServerPreset, DnsSettings, FilterCategory,
    FilterSubscription, ManagedApp, NetworkSettings, OutboundProxySettings, StealthSettings,
    UserRuleEntry, UserScriptItem,
};
use crate::dns::cache::DnsCacheStats;
use crate::dns::upstream::measure_server_latency;
use crate::engine::browsing_security::TempBypassEntry;
use crate::engine::filter_updater::{
    download_subscription, download_subscriptions_concurrent, download_text_direct,
    is_timestamp_due, replace_subscription_file, write_file_atomically,
};
use crate::engine::userscripts::parse_userscript;
use crate::proxy::ca::CertStatus;
use crate::proxy::outbound::{
    active_internal_proxy_url, detect_running_local_proxy, test_outbound_target, OutboundTarget,
};
use crate::state::AppState;
use crate::system::{win_cert, win_dns, win_proxy, win_window};
use crate::telemetry::log_bus::FilterLogEvent;
use crate::telemetry::sqlite::StatisticsBundle;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSnapshot {
    pub settings: AppSettings,
    pub cert_status: CertStatus,
    pub active_system_proxy: Option<String>,
    pub chained_upstream: Option<String>,
    pub engine_loading: bool,
    pub total_ad_rules: usize,
    pub ad_rule_stats: crate::engine::adblock_engine::AdblockRuleStats,
    pub total_dns_rules: usize,
    pub dns_cache: DnsCacheStats,
    pub dns_listening_port: Option<u16>,
    pub dns_backup_present: bool,
    pub proxy_hijacked_by: Option<String>,
    pub stats_24h: StatisticsBundle,
    pub is_elevated: bool,
    pub data_dir: String,
    pub pinned_hosts: Vec<String>,
    pub wfp_status: crate::system::win_wfp::WfpStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsStatusSnapshot {
    pub rule_count: usize,
    pub cache: DnsCacheStats,
    pub is_elevated: bool,
}

async fn run_blocking<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("后台任务执行失败: {e}"))?
}

pub(crate) fn detect_proxy_hijack(
    cfg: &AppSettings,
    active_system_proxy: Option<&str>,
) -> Option<String> {
    if !cfg.protection_enabled || !cfg.network.manage_system_proxy {
        return None;
    }
    let expected = format!("{}:{}", cfg.network.proxy_host, cfg.network.proxy_port);
    let Some(raw) = active_system_proxy.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some("disabled".to_string());
    };
    let normalized = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("HTTP://"))
        .unwrap_or(raw);
    if normalized.eq_ignore_ascii_case(&expected) {
        None
    } else {
        Some(raw.to_string())
    }
}

fn build_dashboard_snapshot(state: &AppState) -> DashboardSnapshot {
    let settings = state.snapshot_settings();
    let pinned_hosts: Vec<String> = state
        .proxy_ctx
        .pinned_bypass_hosts
        .iter()
        .map(|h| h.key().clone())
        .collect();
    let chained_upstream =
        crate::proxy::outbound::resolve_active_target(&settings).map(|t| t.label);
    let active_system_proxy = win_proxy::get_active_proxy_server();
    let proxy_hijacked_by = detect_proxy_hijack(&settings, active_system_proxy.as_deref());
    DashboardSnapshot {
        cert_status: state.ca.status(),
        active_system_proxy,
        chained_upstream,
        engine_loading: state.is_engine_loading(),
        total_ad_rules: state.adblock.total_rules(),
        ad_rule_stats: state.adblock.rule_stats(),
        total_dns_rules: state.dns.rule_count(),
        dns_cache: state.dns.cache_stats(),
        dns_listening_port: state.dns.listening_port(),
        dns_backup_present: state.data_dir.join("dns_backup.json").exists(),
        proxy_hijacked_by,
        stats_24h: state.stats_db.query_bundle("24h"),
        is_elevated: win_dns::is_elevated(),
        data_dir: state.data_dir.to_string_lossy().to_string(),
        pinned_hosts,
        wfp_status: state.wfp.status(),
        settings,
    }
}

async fn build_dashboard_snapshot_async(state: &AppState) -> Result<DashboardSnapshot, String> {
    let st = state.clone();
    run_blocking(move || Ok(build_dashboard_snapshot(&st))).await
}

fn collect_managed_apps(state: &AppState) -> Vec<ManagedApp> {
    let cfg = state.snapshot_settings();
    let mut map: std::collections::HashMap<String, ManagedApp> = std::collections::HashMap::new();
    for app in &cfg.apps {
        map.insert(app.exe_name.to_ascii_lowercase(), app.clone());
    }
    for entry in state.proxy_ctx.discovered_apps.iter() {
        let k = entry.key().clone();
        let d = entry.value();
        map.entry(k)
            .and_modify(|existing| {
                if existing.exe_path.trim().is_empty() && !d.exe_path.trim().is_empty() {
                    existing.exe_path = d.exe_path.clone();
                }
                existing.last_seen_ms = existing.last_seen_ms.max(d.last_seen_ms);
                existing.requests_count = existing.requests_count.max(d.requests_count);
                existing.blocked_count = existing.blocked_count.max(d.blocked_count);
            })
            .or_insert_with(|| d.clone());
    }
    let mut out: Vec<ManagedApp> = map
        .into_values()
        .map(|mut app| {
            let proc_info = crate::proxy::process_lookup::ProcessInfo {
                exe_name: app.exe_name.clone(),
                exe_path: app.exe_path.clone(),
            };
            let (eff_traffic, eff_https) = state.proxy_ctx.app_filtering_flags(&proc_info);
            app.filtering_mode = Some(if app.block_outbound && cfg.protection_enabled {
                "wfp_blocked".to_string()
            } else if !eff_traffic {
                "paused".to_string()
            } else if eff_https && cfg.network.https_filtering {
                "https_mitm".to_string()
            } else {
                "https_passthrough".to_string()
            });
            app
        })
        .collect();
    out.sort_by_key(|app| std::cmp::Reverse(app.requests_count));
    out
}

#[tauri::command]
pub async fn get_dashboard_state(state: State<'_, AppState>) -> Result<DashboardSnapshot, String> {
    build_dashboard_snapshot_async(state.inner()).await
}

async fn sync_system_proxy_for_settings(st: &AppState, saved: &AppSettings) -> Result<(), String> {
    if !saved.network.manage_system_proxy {
        return Ok(());
    }
    let need_proxy = saved.protection_enabled;
    let data_dir = st.data_dir.clone();
    if need_proxy {
        let host = saved.network.proxy_host.clone();
        let port = saved.network.proxy_port;
        tokio::task::spawn_blocking(move || win_proxy::enable_system_proxy(&data_dir, &host, port))
            .await
            .map_err(|e| format!("设置系统代理任务失败: {e}"))?
    } else {
        tokio::task::spawn_blocking(move || win_proxy::restore_system_proxy(&data_dir))
            .await
            .map_err(|e| format!("恢复系统代理任务失败: {e}"))?
    }
}

pub async fn toggle_protection_shared(
    app: &AppHandle,
    st: &AppState,
    enabled: bool,
) -> Result<AppSettings, String> {
    let mut cfg = st.snapshot_settings();
    if enabled {
        // Detect any running local proxy (system proxy OR common ports) BEFORE taking over Windows proxy
        if cfg.outbound_proxy.auto_chain && cfg.outbound_proxy.manual_proxy.trim().is_empty() {
            let detected = detect_running_local_proxy(
                &st.data_dir,
                &cfg.network.proxy_host,
                cfg.network.proxy_port,
            )
            .await;
            cfg.outbound_proxy.auto_detected_proxy = detected;
        }
        // Ensure local proxy listener is actually alive BEFORE pointing Windows system proxy at it
        if let Err(err) = st
            .proxy
            .ensure_started(cfg.network.proxy_host.clone(), cfg.network.proxy_port)
            .await
        {
            return Err(format!(
                "代理端口启动失败，已阻止切换系统代理以免断网：{err}"
            ));
        }
    }

    cfg.protection_enabled = enabled;
    let st_save = st.clone();
    let saved = tokio::task::spawn_blocking(move || st_save.save_light(cfg, true))
        .await
        .map_err(|e| format!("保存任务失败: {e}"))??;

    if enabled && saved.dns.enabled {
        st.dns.start_listener(saved.dns.listen_port).await;
    }

    if let Err(err) = sync_system_proxy_for_settings(st, &saved).await {
        if enabled {
            let mut rollback = saved;
            rollback.protection_enabled = false;
            let st_rb = st.clone();
            let _ = tokio::task::spawn_blocking(move || st_rb.save_light(rollback, false)).await;
        }
        return Err(err);
    }

    let st_wfp = st.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if let Err(err) = st_wfp.sync_wfp() {
            tracing::warn!("WFP sync skipped on protection toggle: {err}");
        }
    })
    .await;

    crate::update_tray_visual(app, saved.protection_enabled);
    let _ = app.emit("protection-changed", saved.protection_enabled);
    Ok(saved)
}

#[tauri::command]
pub async fn toggle_protection(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<DashboardSnapshot, String> {
    toggle_protection_shared(&app, state.inner(), enabled).await?;
    build_dashboard_snapshot_async(state.inner()).await
}

#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let theme_str = match settings.general.theme {
        crate::config::models::ThemeMode::Dark => "dark",
        crate::config::models::ThemeMode::Light => "light",
        crate::config::models::ThemeMode::System => "system",
    };
    let st = state.inner().clone();
    let saved = run_blocking(move || st.save_and_sync(settings)).await?;
    if let Some(win) = app.get_webview_window("main") {
        win_window::update_window_theme(&win, theme_str);
    }
    Ok(saved)
}

#[tauri::command]
pub fn set_window_theme(app: AppHandle, theme: String) {
    if let Some(win) = app.get_webview_window("main") {
        win_window::update_window_theme(&win, &theme);
    }
}

#[tauri::command]
pub async fn emergency_reset_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    let (saved, snap) = run_blocking(move || {
        st.wfp.stop();
        win_proxy::force_reset_system_proxy(&st.data_dir)?;
        let mut cfg = st.snapshot_settings();
        cfg.protection_enabled = false;
        let saved = st.save_and_sync(cfg)?;
        let snap = build_dashboard_snapshot(&st);
        Ok((saved, snap))
    })
    .await?;
    crate::update_tray_visual(&app, saved.protection_enabled);
    Ok(snap)
}

#[tauri::command]
pub async fn toggle_subscription(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        if let Some(sub) = cfg.ad_blocker.subscriptions.iter_mut().find(|s| s.id == id) {
            sub.enabled = enabled;
        }
        st.save_and_sync(cfg)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub async fn add_subscription(
    state: State<'_, AppState>,
    name: String,
    url: String,
    category: FilterCategory,
) -> Result<DashboardSnapshot, String> {
    let id = format!("custom-{}", Uuid::new_v4().simple());
    let mut sub = FilterSubscription {
        id,
        name: name.trim().to_string(),
        description: "自定义订阅过滤器".into(),
        category,
        url: url.trim().to_string(),
        enabled: true,
        builtin: false,
        rule_count: 0,
        last_updated: None,
        last_error: None,
    };
    let cur_cfg = state.snapshot_settings();
    let proxy_url = active_internal_proxy_url(&cur_cfg);
    let stage = FilterStage::new(&state);
    let _ = download_subscription(&mut sub, &stage.dir, proxy_url.as_deref()).await;
    let st = state.inner().clone();
    run_blocking(move || {
        merge_filter_updates_and_reload(&st, vec![sub], stage, None, true)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub async fn remove_subscription(
    state: State<'_, AppState>,
    id: String,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        cfg.ad_blocker
            .subscriptions
            .retain(|s| s.id != id || s.builtin);
        st.save_and_sync(cfg)?;
        let _ = fs::remove_file(st.data_dir.join("filters").join(format!("{id}.txt")));
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[derive(Debug, Default, Clone, Copy)]
pub struct FilterUpdateSummary {
    pub attempted: usize,
    pub succeeded: usize,
    pub threat_updated: bool,
}

// Downloads stay isolated until the blocking commit. Drop also runs on cancellation
// and unwinding. Keep a backup on disk if the OS refuses a rollback.
#[derive(Serialize, Deserialize)]
struct FilterUndo {
    id: String,
    backup: Option<String>,
}

fn valid_filter_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_- .".contains(&b))
}

fn filter_commit_lock(root: &std::path::Path) -> Result<fs::File, String> {
    let file = fs::File::options().create(true).truncate(false).write(true)
        .open(root.join(".filter-commit.lock")).map_err(|e| e.to_string())?;
    file.lock().map_err(|e| e.to_string())?;
    Ok(file)
}

pub(crate) fn recover_filter_update(root: &std::path::Path) -> Result<(), String> {
    let _lock = filter_commit_lock(root)?;
    recover_locked(root).map_err(|e| format!("恢复订阅更新失败: {e}"))
}

fn recover_locked(root: &std::path::Path) -> std::io::Result<()> {
    let marker = root.join(".filter-commit.json");
    if !marker.try_exists()? { return Ok(()); }
    let (token, undo): (String, Vec<FilterUndo>) = serde_json::from_slice(&fs::read(&marker)?)?;
    let uuid = Uuid::parse_str(&token).map_err(std::io::Error::other)?;
    let dir = root.join(format!(".filter-update-{uuid}"));
    let settings = crate::config::store::settings_path(root);
    let committed = if settings.try_exists()? {
        let text = fs::read_to_string(settings)?;
        let value: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))?;
        value.get("filterCommit").and_then(serde_json::Value::as_str) == Some(token.as_str())
    } else { false };
    if !committed {
        for item in undo.iter().rev() {
            if !valid_filter_id(&item.id) { return Err(std::io::Error::other("Invalid filter ID")); }
            let target = root.join("filters").join(format!("{}.txt", item.id));
            if let Some(name) = &item.backup {
                let backup = Uuid::parse_str(name).map_err(std::io::Error::other)?;
                let temp = dir.join("restore.tmp");
                fs::copy(dir.join(format!("{backup}.bak")), &temp)?;
                replace_subscription_file(&temp, &target).map_err(std::io::Error::other)?;
            } else if target.try_exists()? {
                fs::remove_file(target)?;
            }
        }
    }
    fs::remove_file(marker)?;
    let _ = fs::remove_dir_all(dir);
    Ok(())
}

struct FilterStage {
    dir: std::path::PathBuf,
    token: String,
    undo: Vec<FilterUndo>,
    armed: bool,
}

impl FilterStage {
    fn new(st: &AppState) -> Self {
        Self::in_dir(&st.data_dir)
    }

    fn in_dir(root: &std::path::Path) -> Self {
        let token = Uuid::new_v4().to_string();
        Self {
            dir: root.join(format!(".filter-update-{token}")),
            token,
            undo: Vec::new(),
            armed: false,
        }
    }

    fn install(&mut self, root: &std::path::Path, id: &str) -> Result<(), String> {
        if !valid_filter_id(id) { return Err("Invalid filter ID".into()); }
        let name = format!("{id}.txt");
        let target = root.join("filters").join(&name);
        let incoming = self.dir.join("filters").join(name);
        let backup = if target.try_exists().map_err(|e| e.to_string())? {
            let key = Uuid::new_v4().to_string();
            let path = self.dir.join(format!("{key}.bak"));
            fs::copy(&target, &path).map_err(|e| e.to_string())?;
            Some(key)
        } else {
            None
        };
        self.undo.push(FilterUndo { id: id.into(), backup });
        let journal = serde_json::to_string(&(&self.token, &self.undo)).map_err(|e| e.to_string())?;
        write_file_atomically(&root.join(".filter-commit.json"), &journal)?;
        self.armed = true;
        replace_subscription_file(&incoming, &target)
    }
}

impl Drop for FilterStage {
    fn drop(&mut self) {
        if self.armed {
            if let Err(err) = recover_locked(self.dir.parent().unwrap()) {
                tracing::error!(stage=?self.dir, "Filter recovery pending: {err}");
            }
        } else {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

struct ThreatUpdate {
    url: String,
    domains: std::collections::HashSet<String>,
}

fn stage_threat(stage: &FilterStage, url: String, text: &str) -> Result<ThreatUpdate, String> {
    let domains = crate::engine::browsing_security::BrowsingSecurityEngine::prepare_feed(text)?;
    write_file_atomically(&stage.dir.join("filters/threats.txt"), text)?;
    Ok(ThreatUpdate { url, domains })
}

fn merge_filter_updates_and_reload(
    st: &AppState,
    updates: Vec<FilterSubscription>,
    stage: FilterStage,
    threat_update: Option<ThreatUpdate>,
    adding: bool,
) -> Result<(), String> {
    let _write = st.settings_write.lock().unwrap_or_else(|e| e.into_inner());
    let _file_lock = filter_commit_lock(&st.data_dir)?;
    recover_locked(&st.data_dir).map_err(|e| e.to_string())?;
    // Roll back before the writer lock is released.
    let mut stage = stage;
    let mut fresh_cfg = st.snapshot_settings();
    let mut reload = false;
    let mut diffs = Vec::new();
    for updated in updates {
        if adding {
            fresh_cfg.ad_blocker.subscriptions.push(updated.clone());
        }
        let sub = fresh_cfg
            .ad_blocker
            .subscriptions
            .iter_mut()
            .find(|s| s.id == updated.id && s.url == updated.url && s.builtin == updated.builtin)
            .ok_or("下载期间订阅已移除或源地址已改变，请重新更新")?;
        let is_external = !sub.builtin && !sub.url.starts_with("builtin://");
        let updated_at = updated
            .last_updated
            .clone()
            .unwrap_or_else(|| Utc::now().to_rfc3339());
        if updated.last_error.is_none() && is_external {
            let filter_path = st
                .data_dir
                .join("filters")
                .join(format!("{}.txt", sub.id));
            let old_text = fs::read_to_string(&filter_path).unwrap_or_default();
            stage.install(&st.data_dir, &sub.id)?;
            let new_text = fs::read_to_string(&filter_path).unwrap_or_default();
            diffs.push(crate::engine::filter_history::compute_filter_diff(
                &*sub,
                &old_text,
                &new_text,
                true,
                None,
                updated_at,
            ));
            reload |= sub.enabled;
        } else if let Some(err) = &updated.last_error {
            diffs.push(crate::engine::filter_history::compute_filter_diff(
                &*sub,
                "",
                "",
                false,
                Some(err.clone()),
                updated_at,
            ));
        }
        sub.rule_count = updated.rule_count;
        sub.last_updated = updated.last_updated;
        sub.last_error = updated.last_error;
    }
    if let Some(feed) = &threat_update {
        if fresh_cfg.browsing_security.threat_list_url != feed.url {
            return Err("下载期间威胁库地址已改变，请重新更新".into());
        }
        stage.install(&st.data_dir, "threats")?;
        fresh_cfg.browsing_security.threat_count = feed.domains.len();
        fresh_cfg.browsing_security.last_updated = Some(Utc::now().to_rfc3339());
    }
    let prepared = reload.then(|| crate::engine::adblock_engine::AdblockManager::new(&fresh_cfg, &st.data_dir));
    if stage.armed { fresh_cfg.filter_commit = Some(stage.token.clone()); }
    st.save_light_locked(fresh_cfg, false)?;
    if let Some(feed) = threat_update { st.browsing_security.publish_feed(feed.domains); }
    if let Some(engine) = prepared {
        st.adblock.publish_prepared(engine);
    }
    for diff in diffs {
        crate::engine::filter_history::append_history(&st.data_dir, diff);
    }
    Ok(())
}

pub async fn refresh_all_filters_shared(
    st: &AppState,
    only_due: bool,
    include_threats: bool,
) -> Result<FilterUpdateSummary, String> {
    let _guard = if only_due {
        match st.filter_update_lock.try_lock() {
            Ok(guard) => guard,
            Err(_) => return Ok(FilterUpdateSummary::default()),
        }
    } else {
        st.filter_update_lock.lock().await
    };

    let cfg = st.snapshot_settings();
    let proxy_url = active_internal_proxy_url(&cfg);
    let now = Utc::now();
    let interval = chrono::Duration::hours(cfg.general.auto_update_filters_hours.max(1) as i64);

    let targets: Vec<FilterSubscription> = cfg
        .ad_blocker
        .subscriptions
        .iter()
        .filter(|sub| {
            sub.enabled
                && !sub.builtin
                && !sub.url.starts_with("builtin://")
                && (!only_due || is_timestamp_due(sub.last_updated.as_deref(), interval, now))
        })
        .cloned()
        .collect();

    let mut summary = FilterUpdateSummary::default();
    summary.attempted += targets.len();
    let stage = FilterStage::new(st);
    let results =
        download_subscriptions_concurrent(targets, &stage.dir, proxy_url.as_deref(), 4).await;
    let mut updates = Vec::with_capacity(results.len());
    for (sub, ok) in results {
        if ok {
            summary.succeeded += 1;
        }
        updates.push(sub);
    }

    let mut threat_update = None;
    if include_threats
        && cfg.browsing_security.enabled
        && cfg.browsing_security.threat_list_url.starts_with("https://")
        && (!only_due
            || is_timestamp_due(cfg.browsing_security.last_updated.as_deref(), interval, now))
    {
        summary.attempted += 1;
        let url = cfg.browsing_security.threat_list_url.clone();
        match download_text_direct(&url, proxy_url.as_deref()).await {
            Ok(text) => {
                match stage_threat(&stage, url, &text) {
                    Ok(feed) => {
                        threat_update = Some(feed);
                        summary.threat_updated = true;
                        summary.succeeded += 1;
                    }
                    Err(err) => tracing::warn!("Threat feed rejected: {err}"),
                }
            }
            Err(err) => {
                tracing::warn!("Threat feed update failed: {err}");
            }
        }
    }

    if !updates.is_empty() || threat_update.is_some() {
        let st_work = st.clone();
        tokio::task::spawn_blocking(move || {
            merge_filter_updates_and_reload(&st_work, updates, stage, threat_update, false)
        })
        .await
        .map_err(|e| format!("重载规则失败: {e}"))??;
    }

    Ok(summary)
}

#[tauri::command]
pub async fn update_single_filter(
    state: State<'_, AppState>,
    id: String,
) -> Result<DashboardSnapshot, String> {
    let guard = state.filter_update_lock.lock().await;
    let cfg = state.snapshot_settings();
    let proxy_url = active_internal_proxy_url(&cfg);
    if let Some(mut sub) = cfg
        .ad_blocker
        .subscriptions
        .iter()
        .find(|s| s.id == id)
        .cloned()
    {
        let stage = FilterStage::new(&state);
        let _ = download_subscription(&mut sub, &stage.dir, proxy_url.as_deref()).await;
        let st = state.inner().clone();
        tokio::task::spawn_blocking(move || {
            merge_filter_updates_and_reload(&st, vec![sub], stage, None, false)
        })
        .await
        .map_err(|e| format!("重载规则失败: {e}"))??;
    }
    drop(guard);
    build_dashboard_snapshot_async(state.inner()).await
}

#[tauri::command]
pub async fn update_all_filters(state: State<'_, AppState>) -> Result<DashboardSnapshot, String> {
    refresh_all_filters_shared(state.inner(), false, false).await?;
    build_dashboard_snapshot_async(state.inner()).await
}

#[tauri::command]
pub async fn save_user_rules(
    state: State<'_, AppState>,
    rules: Vec<UserRuleEntry>,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        cfg.ad_blocker.user_rules = rules;
        st.save_and_sync(cfg)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub async fn add_quick_rule(
    state: State<'_, AppState>,
    rule: String,
    comment: Option<String>,
) -> Result<DashboardSnapshot, String> {
    let trimmed = rule.trim().to_string();
    if trimmed.is_empty() {
        return Err("规则不能为空".into());
    }
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        if !cfg.ad_blocker.user_rules.iter().any(|r| r.rule == trimmed) {
            cfg.ad_blocker.user_rules.insert(
                0,
                UserRuleEntry {
                    id: Uuid::new_v4().to_string(),
                    rule: trimmed,
                    enabled: true,
                    comment,
                },
            );
        }
        st.save_and_sync(cfg)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub async fn save_allowlist(
    state: State<'_, AppState>,
    allowlist: Vec<String>,
    inverted: bool,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        cfg.ad_blocker.allowlist = allowlist;
        cfg.ad_blocker.allowlist_inverted = inverted;
        st.save_and_sync(cfg)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub async fn set_ad_blocker_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        cfg.ad_blocker.enabled = enabled;
        st.save_and_sync(cfg)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub async fn update_stealth_settings(
    state: State<'_, AppState>,
    stealth: StealthSettings,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        cfg.stealth = stealth;
        st.save_and_sync(cfg)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub async fn update_browsing_security(
    state: State<'_, AppState>,
    browsing_security: BrowsingSecuritySettings,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        cfg.browsing_security = browsing_security;
        cfg.browsing_security.threat_count = st.browsing_security.threat_count();
        st.save_and_sync(cfg)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub async fn update_threat_list(state: State<'_, AppState>) -> Result<DashboardSnapshot, String> {
    let _guard = state.filter_update_lock.lock().await;
    let cfg = state.snapshot_settings();
    let url = cfg.browsing_security.threat_list_url.clone();
    let proxy_url = active_internal_proxy_url(&cfg);
    let text = download_text_direct(&url, proxy_url.as_deref()).await?;
    let st = state.inner().clone();
    run_blocking(move || {
        let stage = FilterStage::new(&st);
        let feed = stage_threat(&stage, url, &text)?;
        merge_filter_updates_and_reload(&st, vec![], stage, Some(feed), false)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub fn get_temp_bypasses(state: State<'_, AppState>) -> Vec<TempBypassEntry> {
    state.browsing_security.list_bypasses()
}

#[tauri::command]
pub fn remove_temp_bypass(state: State<'_, AppState>, domain: String) -> Vec<TempBypassEntry> {
    state.browsing_security.remove_bypass(&domain);
    state.browsing_security.list_bypasses()
}

#[tauri::command]
pub async fn update_dns_settings(
    state: State<'_, AppState>,
    dns: DnsSettings,
) -> Result<DashboardSnapshot, String> {
    let prev = state.snapshot_settings().dns;
    if prev.system_dns_port53 != dns.system_dns_port53
        || (prev.system_dns_port53 && (!dns.enabled || dns.listen_port != 53))
    {
        return Err("请先通过系统 DNS 接管或恢复按钮切换网卡设置。".into());
    }
    let mut cfg = state.snapshot_settings();
    if dns.enabled {
        state.dns.try_start_listener(dns.listen_port).await?;
    }
    let enabled = dns.enabled;
    cfg.dns = dns;
    let st = state.inner().clone();
    if let Err(err) = run_blocking(move || st.save_and_sync(cfg)).await {
        if prev.enabled {
            state.dns.start_listener(prev.listen_port).await;
        } else {
            state.dns.stop_listener();
        }
        return Err(err);
    }
    if !enabled {
        state.dns.stop_listener();
    }
    let st_wfp = state.inner().clone();
    let _ = run_blocking(move || {
        let _ = st_wfp.sync_wfp();
        Ok(())
    })
    .await;
    build_dashboard_snapshot_async(state.inner()).await
}

#[tauri::command]
pub async fn test_dns_latency(
    state: State<'_, AppState>,
    server_id: String,
) -> Result<u64, String> {
    let mut cfg = state.snapshot_settings();
    let server = cfg
        .dns
        .servers
        .iter()
        .find(|s| s.id == server_id)
        .cloned()
        .ok_or_else(|| "DNS server not found".to_string())?;
    let proxy_url = active_internal_proxy_url(&cfg);
    let latency = measure_server_latency(&server, proxy_url.as_deref(), cfg.outbound_proxy.fallback_to_direct).await?;
    if let Some(target) = cfg.dns.servers.iter_mut().find(|s| s.id == server_id) {
        target.last_latency_ms = Some(latency);
    }
    let st = state.inner().clone();
    run_blocking(move || {
        st.save_and_sync(cfg)?;
        Ok(())
    })
    .await?;
    Ok(latency)
}

#[tauri::command]
pub async fn add_custom_dns_server(
    state: State<'_, AppState>,
    server: DnsServerPreset,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        let mut item = server;
        if item.id.is_empty() {
            item.id = format!("custom-dns-{}", Uuid::new_v4().simple());
        }
        item.custom = true;
        cfg.dns.selected_server_id = item.id.clone();
        cfg.dns.servers.push(item);
        st.save_and_sync(cfg)?;
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub fn clear_dns_cache(state: State<'_, AppState>) -> DnsStatusSnapshot {
    state.dns.clear_cache();
    get_dns_status(state)
}

#[tauri::command]
pub fn get_dns_status(state: State<'_, AppState>) -> DnsStatusSnapshot {
    DnsStatusSnapshot {
        rule_count: state.dns.rule_count(),
        cache: state.dns.cache_stats(),
        is_elevated: win_dns::is_elevated(),
    }
}

#[tauri::command]
pub async fn apply_system_dns_port53(
    state: State<'_, AppState>,
) -> Result<DashboardSnapshot, String> {
    let st_check = state.inner().clone();
    let mut cfg = run_blocking(move || {
        if !win_dns::is_elevated() {
            return Err("接管系统 DNS 需要管理员权限。".into());
        }
        if st_check.data_dir.join("dns_backup.json").exists() {
            return Err("请先恢复已有的系统 DNS 备份。".into());
        }
        Ok(st_check.snapshot_settings())
    })
    .await?;
    state.dns.try_start_listener(53).await?;
    let data_dir = state.data_dir.clone();
    if let Err(e) = run_blocking(move || win_dns::set_system_dns_localhost(&data_dir)).await {
        if !state.data_dir.join("dns_backup.json").exists() {
            if cfg.dns.enabled {
                state.dns.start_listener(cfg.dns.listen_port).await;
            } else {
                state.dns.stop_listener();
            }
        }
        return Err(e);
    }
    let previous_port = cfg.dns.listen_port;
    let was_enabled = cfg.dns.enabled;
    cfg.dns.enabled = true;
    cfg.dns.listen_port = 53;
    cfg.dns.system_dns_port53 = true;
    let st_save = state.inner().clone();
    let save_res = run_blocking(move || {
        if let Err(err) = st_save.save_and_sync(cfg) {
            win_dns::restore_system_dns_dhcp(&st_save.data_dir)
                .map_err(|e| format!("{err}；恢复 DNS 失败：{e}"))?;
            return Err(err);
        }
        if let Err(err) = st_save.sync_wfp() {
            tracing::warn!("WFP sync skipped after applying system DNS: {err}");
        }
        Ok(build_dashboard_snapshot(&st_save))
    })
    .await;
    match save_res {
        Ok(snap) => Ok(snap),
        Err(err) => {
            if was_enabled {
                state.dns.start_listener(previous_port).await;
            } else {
                state.dns.stop_listener();
            }
            Err(err)
        }
    }
}

#[tauri::command]
pub async fn restore_system_dns(state: State<'_, AppState>) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    let saved = run_blocking(move || {
        win_dns::restore_system_dns_dhcp(&st.data_dir)?;
        let mut cfg = st.snapshot_settings();
        cfg.dns.listen_port = 5353;
        cfg.dns.system_dns_port53 = false;
        st.save_and_sync(cfg)
            .map_err(|e| format!("系统 DNS 已恢复，但配置保存失败：{e}"))
    })
    .await?;
    state.dns.start_listener(saved.dns.listen_port).await;
    let st_wfp = state.inner().clone();
    let _ = run_blocking(move || {
        let _ = st_wfp.sync_wfp();
        Ok(())
    })
    .await;
    build_dashboard_snapshot_async(state.inner()).await
}

#[tauri::command]
pub async fn get_cert_status(state: State<'_, AppState>) -> Result<CertStatus, String> {
    let ca = state.ca.clone();
    run_blocking(move || Ok(ca.status())).await
}

#[tauri::command]
pub async fn install_root_ca(state: State<'_, AppState>) -> Result<CertStatus, String> {
    let ca = state.ca.clone();
    run_blocking(move || {
        let der = ca.cert_der();
        win_cert::install_ca_cert(&der)?;
        Ok(ca.status())
    })
    .await
}

#[tauri::command]
pub async fn uninstall_root_ca(state: State<'_, AppState>) -> Result<CertStatus, String> {
    let ca = state.ca.clone();
    run_blocking(move || {
        let der = ca.cert_der();
        win_cert::uninstall_ca_cert(&der)?;
        Ok(ca.status())
    })
    .await
}

#[tauri::command]
pub async fn regenerate_root_ca(state: State<'_, AppState>) -> Result<CertStatus, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let old_der = st.ca.cert_der();
        win_cert::uninstall_ca_cert(&old_der)?;
        let _ = st.ca.regenerate()?;
        st.proxy_ctx.pinned_bypass_hosts.clear();
        Ok(st.ca.status())
    })
    .await
}

#[tauri::command]
pub async fn export_root_ca(
    state: State<'_, AppState>,
    target_path: String,
) -> Result<String, String> {
    let ca = state.ca.clone();
    run_blocking(move || {
        let pem = ca.cert_pem();
        fs::write(&target_path, pem).map_err(|e| format!("导出失败: {e}"))?;
        Ok(target_path)
    })
    .await
}

#[tauri::command]
pub async fn update_network_settings(
    state: State<'_, AppState>,
    network: NetworkSettings,
) -> Result<DashboardSnapshot, String> {
    let prev = state.snapshot_settings().network;
    let enabling_wfp = (!prev.wfp_block_quic && network.wfp_block_quic)
        || (!prev.wfp_block_dns_bypass && network.wfp_block_dns_bypass);
    if enabling_wfp && !win_dns::is_elevated() {
        return Err("启用 Windows WFP 内核级过滤需要管理员权限，请右键以管理员身份运行 AdGod。".into());
    }
    let mut cfg = state.snapshot_settings();
    let moved = prev.proxy_port != network.proxy_port || prev.proxy_host != network.proxy_host;
    if moved {
        if !cfg.outbound_proxy.manual_proxy.trim().is_empty()
            && OutboundTarget::parse_uri(&cfg.outbound_proxy.manual_proxy)?
                .is_self_loop(&network.proxy_host, network.proxy_port)
        {
            return Err("监听地址与手动上游代理冲突".into());
        }
        state
            .proxy
            .ensure_started(network.proxy_host.clone(), network.proxy_port)
            .await?;
    }
    let manage_changed = prev.manage_system_proxy != network.manage_system_proxy;
    cfg.network = network;
    let st_apply = state.inner().clone();
    let prev_apply = prev.clone();
    let apply_res = run_blocking(move || {
        if moved || manage_changed {
            if cfg.protection_enabled && cfg.network.manage_system_proxy {
                win_proxy::enable_system_proxy(
                    &st_apply.data_dir,
                    &cfg.network.proxy_host,
                    cfg.network.proxy_port,
                )?;
            } else if prev_apply.manage_system_proxy {
                win_proxy::restore_system_proxy(&st_apply.data_dir)?;
            }
        }
        st_apply.save_and_sync(cfg)
    })
    .await;
    let saved = match apply_res {
        Ok(saved) => saved,
        Err(err) => {
            if moved {
                state
                    .proxy
                    .ensure_started(prev.proxy_host.clone(), prev.proxy_port)
                    .await?;
            }
            if moved || manage_changed {
                let st_rb = state.inner().clone();
                let prev_rb = prev.clone();
                let _ = run_blocking(move || {
                    if prev_rb.manage_system_proxy && st_rb.snapshot_settings().protection_enabled {
                        win_proxy::enable_system_proxy(
                            &st_rb.data_dir,
                            &prev_rb.proxy_host,
                            prev_rb.proxy_port,
                        )?;
                    } else {
                        win_proxy::restore_system_proxy(&st_rb.data_dir)?;
                    }
                    Ok(())
                })
                .await;
            }
            return Err(err);
        }
    };
    let st_wfp = state.inner().clone();
    let prev_wfp_quic = prev.wfp_block_quic;
    let prev_wfp_dns = prev.wfp_block_dns_bypass;
    let next_wfp_quic = saved.network.wfp_block_quic;
    let next_wfp_dns = saved.network.wfp_block_dns_bypass;
    let wfp_res = run_blocking(move || {
        st_wfp.sync_wfp().map(|_| ())
    })
    .await;
    if let Err(err) = wfp_res {
        if (!prev_wfp_quic && next_wfp_quic) || (!prev_wfp_dns && next_wfp_dns) {
            let st_rb = state.inner().clone();
            let _ = run_blocking(move || {
                let mut rb = st_rb.snapshot_settings();
                rb.network.wfp_block_quic = prev_wfp_quic;
                rb.network.wfp_block_dns_bypass = prev_wfp_dns;
                let _ = st_rb.save_light(rb, false);
                let _ = st_rb.sync_wfp();
                Ok(())
            })
            .await;
            return Err(err);
        }
        tracing::warn!("WFP sync skipped after network settings update: {err}");
    }
    build_dashboard_snapshot_async(state.inner()).await
}

#[tauri::command]
pub async fn set_firefox_enterprise_roots(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<CertStatus, String> {
    let ca = state.ca.clone();
    run_blocking(move || {
        win_cert::set_firefox_enterprise_roots(enabled)?;
        Ok(ca.status())
    })
    .await
}

#[tauri::command]
pub async fn clear_pinned_bypass(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        st.proxy_ctx.pinned_bypass_hosts.clear();
        st.proxy_ctx.tls_fail_counts.clear();
        st.proxy_ctx.auto_bypass_https_apps.clear();
        let _ = fs::remove_file(st.data_dir.join("pinned_bypass.json"));
        Ok(vec![])
    })
    .await
}

#[tauri::command]
pub fn get_managed_apps(state: State<'_, AppState>) -> Vec<ManagedApp> {
    collect_managed_apps(state.inner())
}

#[tauri::command]
pub async fn update_app_filtering(
    state: State<'_, AppState>,
    exe_name: String,
    exe_path: String,
    filter_traffic: bool,
    filter_https: bool,
    block_outbound: Option<bool>,
) -> Result<Vec<ManagedApp>, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        let existing_idx = cfg
            .apps
            .iter()
            .position(|a| a.exe_name.eq_ignore_ascii_case(&exe_name));
        let prev_block = existing_idx
            .map(|i| cfg.apps[i].block_outbound)
            .unwrap_or(false);
        let next_block = block_outbound.unwrap_or(prev_block);

        let discovered_path = st
            .proxy_ctx
            .discovered_apps
            .get(&exe_name.to_ascii_lowercase())
            .map(|d| d.exe_path.trim().to_string())
            .unwrap_or_default();
        let existing_path = existing_idx
            .map(|i| cfg.apps[i].exe_path.trim().to_string())
            .unwrap_or_default();
        let incoming_path = exe_path.trim().to_string();
        let effective_path = if !incoming_path.is_empty() {
            incoming_path
        } else if !existing_path.is_empty() {
            existing_path
        } else {
            discovered_path
        };

        if !prev_block && next_block {
            if !win_dns::is_elevated() {
                return Err(
                    "禁止应用联网（WFP）需要管理员权限，请点击「以管理员身份重启」。".into(),
                );
            }
            if effective_path.is_empty() || !std::path::Path::new(&effective_path).exists() {
                return Err(
                    "未获取到该应用的有效可执行文件路径，请点击「添加应用」手动选择 .exe 文件。"
                        .into(),
                );
            }
            if std::env::current_exe().ok().is_some_and(|me| {
                me.to_string_lossy().eq_ignore_ascii_case(&effective_path)
            }) {
                return Err("不能禁止 AdGod 自身联网。".into());
            }
        }

        if let Some(idx) = existing_idx {
            let app = &mut cfg.apps[idx];
            if app.exe_path.trim().is_empty() && !effective_path.is_empty() {
                app.exe_path = effective_path.clone();
            }
            app.filter_traffic = filter_traffic;
            app.filter_https = filter_https;
            app.block_outbound = next_block;
        } else {
            cfg.apps.push(ManagedApp {
                display_name: exe_name
                    .strip_suffix(".exe")
                    .or_else(|| exe_name.strip_suffix(".EXE"))
                    .unwrap_or(&exe_name)
                    .to_string(),
                exe_name: exe_name.clone(),
                exe_path: effective_path.clone(),
                filter_traffic,
                filter_https,
                block_outbound: next_block,
                last_seen_ms: Utc::now().timestamp_millis(),
                requests_count: 0,
                blocked_count: 0,
                filtering_mode: None,
            });
        }
        st.save_and_sync(cfg)?;

        if prev_block != next_block {
            if let Err(err) = st.sync_wfp() {
                if !prev_block && next_block {
                    let mut rb = st.snapshot_settings();
                    if let Some(app) = rb
                        .apps
                        .iter_mut()
                        .find(|a| a.exe_name.eq_ignore_ascii_case(&exe_name))
                    {
                        app.block_outbound = prev_block;
                    }
                    let _ = st.save_light(rb, false);
                    let _ = st.sync_wfp();
                    return Err(err);
                }
                tracing::warn!("WFP sync skipped after app firewall change: {err}");
            }
        }
        Ok(collect_managed_apps(&st))
    })
    .await
}

#[tauri::command]
pub async fn remove_managed_app(
    state: State<'_, AppState>,
    exe_name: String,
) -> Result<Vec<ManagedApp>, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        cfg.apps
            .retain(|a| !a.exe_name.eq_ignore_ascii_case(&exe_name));
        st.proxy_ctx
            .discovered_apps
            .remove(&exe_name.to_ascii_lowercase());
        st.save_and_sync(cfg)?;
        let _ = st.sync_wfp();
        Ok(collect_managed_apps(&st))
    })
    .await
}

#[tauri::command]
pub fn get_extensions(state: State<'_, AppState>) -> Vec<UserScriptItem> {
    state.snapshot_settings().extensions
}

#[tauri::command]
pub async fn toggle_extension(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
) -> Result<Vec<UserScriptItem>, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        if let Some(ext) = cfg.extensions.iter_mut().find(|e| e.id == id) {
            ext.enabled = enabled;
        }
        let saved = st.save_and_sync(cfg)?;
        Ok(saved.extensions)
    })
    .await
}

#[tauri::command]
pub async fn save_extension(
    state: State<'_, AppState>,
    id: Option<String>,
    code: String,
    enabled: bool,
) -> Result<Vec<UserScriptItem>, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let script_id = id.unwrap_or_else(|| format!("ext-{}", Uuid::new_v4().simple()));
        let parsed = parse_userscript(script_id.clone(), &code, None, enabled);
        let mut cfg = st.snapshot_settings();
        if let Some(pos) = cfg.extensions.iter().position(|e| e.id == script_id) {
            let prev_url = cfg.extensions[pos].source_url.clone();
            let mut updated = parsed;
            updated.source_url = prev_url;
            cfg.extensions[pos] = updated;
        } else {
            cfg.extensions.push(parsed);
        }
        let saved = st.save_and_sync(cfg)?;
        Ok(saved.extensions)
    })
    .await
}

#[tauri::command]
pub async fn install_extension_url(
    state: State<'_, AppState>,
    url: String,
) -> Result<Vec<UserScriptItem>, String> {
    let cur_cfg = state.snapshot_settings();
    let proxy_url = active_internal_proxy_url(&cur_cfg);
    let code = download_text_direct(url.trim(), proxy_url.as_deref()).await?;
    let st = state.inner().clone();
    run_blocking(move || {
        let id = format!("ext-{}", Uuid::new_v4().simple());
        let parsed = parse_userscript(id, &code, Some(url.trim().to_string()), true);
        let mut cfg = st.snapshot_settings();
        cfg.extensions.push(parsed);
        let saved = st.save_and_sync(cfg)?;
        Ok(saved.extensions)
    })
    .await
}

#[tauri::command]
pub async fn delete_extension(
    state: State<'_, AppState>,
    id: String,
) -> Result<Vec<UserScriptItem>, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        cfg.extensions.retain(|e| e.id != id);
        let saved = st.save_and_sync(cfg)?;
        Ok(saved.extensions)
    })
    .await
}

#[tauri::command]
pub fn get_filtering_logs(state: State<'_, AppState>, limit: Option<usize>) -> Vec<FilterLogEvent> {
    state.log_bus.snapshot(limit.unwrap_or(500))
}

#[tauri::command]
pub fn clear_filtering_logs(state: State<'_, AppState>) {
    state.log_bus.clear();
}

#[tauri::command]
pub async fn get_statistics(
    state: State<'_, AppState>,
    range: String,
) -> Result<StatisticsBundle, String> {
    let db = state.stats_db.clone();
    run_blocking(move || Ok(db.query_bundle(&range))).await
}

#[tauri::command]
pub async fn clear_statistics(state: State<'_, AppState>) -> Result<(), String> {
    let db = state.stats_db.clone();
    run_blocking(move || {
        db.clear();
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn update_outbound_proxy(
    state: State<'_, AppState>,
    mut outbound_proxy: OutboundProxySettings,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        let trimmed = outbound_proxy.manual_proxy.trim().to_string();
        if !trimmed.is_empty() {
            let target = OutboundTarget::parse_uri(&trimmed)?;
            if target.username.is_some() || target.password.is_some() {
                return Err("请从代理地址中移除用户名/密码：保存不含凭据的地址后，在“上游代理认证”中单独填写用户名和密码，凭据会使用 Windows DPAPI 加密保存，不会写入 settings.json。".into());
            }
            if target.is_self_loop(&cfg.network.proxy_host, cfg.network.proxy_port) {
                return Err("不能将 AdGod 自身监听端口设为上游代理（会造成回环）".into());
            }
            outbound_proxy.manual_proxy = target.label;
        } else {
            outbound_proxy.manual_proxy.clear();
        }
        outbound_proxy.auto_detected_proxy = cfg.outbound_proxy.auto_detected_proxy.clone();
        cfg.outbound_proxy = outbound_proxy;
        st.save_and_sync(cfg)?;
        let _ = st.sync_wfp();
        Ok(build_dashboard_snapshot(&st))
    })
    .await
}

#[tauri::command]
pub async fn detect_local_proxy(state: State<'_, AppState>) -> Result<Option<String>, String> {
    let mut cfg = state.snapshot_settings();
    let resolved = detect_running_local_proxy(
        &state.data_dir,
        &cfg.network.proxy_host,
        cfg.network.proxy_port,
    )
    .await;
    cfg.outbound_proxy.auto_detected_proxy = resolved.clone();
    let st = state.inner().clone();
    run_blocking(move || {
        st.save_and_sync(cfg)?;
        let _ = st.sync_wfp();
        Ok(resolved)
    })
    .await
}

static RESTARTING_ADMIN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[tauri::command]
pub async fn restart_as_admin(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    if win_dns::is_elevated() {
        return Ok(());
    }
    if RESTARTING_ADMIN
        .compare_exchange(
            false,
            true,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
        .is_err()
    {
        return Err("正在请求管理员权限重启，请稍候。".into());
    }

    let current_pid = std::process::id();
    let spawn_res =
        run_blocking(move || crate::system::win_elevation::spawn_elevated_self(current_pid)).await;
    if let Err(err) = spawn_res {
        RESTARTING_ADMIN.store(false, std::sync::atomic::Ordering::Release);
        return Err(err);
    }

    let st = state.inner().clone();
    let _ = run_blocking(move || {
        st.wfp.stop();
        st.proxy.stop();
        let _ = win_proxy::restore_system_proxy(&st.data_dir);
        st.reconcile_system_dns();
        st.dns.stop_listener();
        st.stats_db.flush_pending_force();
        Ok(())
    })
    .await;

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        app_handle.exit(0);
    });
    Ok(())
}

#[tauri::command]
pub async fn test_upstream_proxy(state: State<'_, AppState>, uri: String) -> Result<u64, String> {
    let cfg = state.snapshot_settings();
    let mut target = OutboundTarget::parse_uri(&uri)?;
    if target.is_self_loop(&cfg.network.proxy_host, cfg.network.proxy_port) {
        return Err("不能将 AdGod 自身监听端口设为上游代理（会造成回环）".into());
    }
    crate::proxy::credentials::apply_to_target(&mut target);
    test_outbound_target(&target).await
}

#[tauri::command]
pub async fn check_app_update(
    state: State<'_, AppState>,
    force: bool,
) -> Result<crate::app_update::AppUpdateInfo, String> {
    let cfg = state.snapshot_settings();
    let data_dir = state.data_dir.clone();
    crate::app_update::check_update(&data_dir, &cfg, force).await
}

#[tauri::command]
pub async fn run_self_check(
    state: State<'_, AppState>,
) -> Result<crate::self_check::SelfCheckReport, String> {
    let st = state.inner().clone();
    run_blocking(move || Ok(crate::self_check::build_self_check(&st))).await
}

#[tauri::command]
pub async fn get_coexistence_guide(
    state: State<'_, AppState>,
) -> Result<crate::self_check::CoexistenceGuide, String> {
    let st = state.inner().clone();
    Ok(crate::self_check::build_coexistence_guide(&st).await)
}

#[tauri::command]
pub fn get_proxy_auth_status(state: State<'_, AppState>) -> crate::proxy::credentials::ProxyAuthStatus {
    let cfg = state.snapshot_settings();
    crate::proxy::credentials::status(&cfg.outbound_proxy.manual_proxy)
}

#[tauri::command]
pub async fn save_proxy_credentials(
    state: State<'_, AppState>,
    username: String,
    password: String,
) -> Result<crate::proxy::credentials::ProxyAuthStatus, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let cfg = st.snapshot_settings();
        let manual = cfg.outbound_proxy.manual_proxy.trim();
        if manual.is_empty() {
            return Err("请先在上方保存手动上游代理地址（例如 http://127.0.0.1:7890），再绑定认证凭据。".into());
        }
        let target = OutboundTarget::parse_uri(manual)?;
        if target.username.is_some() || target.password.is_some() {
            return Err("手动代理地址中不应包含用户名/密码，请改用“上游代理认证”保存凭据。".into());
        }
        if target.is_self_loop(&cfg.network.proxy_host, cfg.network.proxy_port) {
            return Err("不能将 AdGod 自身监听端口设为上游代理（会造成回环）".into());
        }
        crate::proxy::credentials::save(&st.data_dir, &target.label, &username, &password)?;
        st.save_light(cfg.clone(), true)?;
        let _ = st.sync_wfp();
        Ok(crate::proxy::credentials::status(&cfg.outbound_proxy.manual_proxy))
    })
    .await
}

#[tauri::command]
pub async fn clear_proxy_credentials(
    state: State<'_, AppState>,
) -> Result<crate::proxy::credentials::ProxyAuthStatus, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        crate::proxy::credentials::clear(&st.data_dir)?;
        let cfg = st.snapshot_settings();
        st.save_light(cfg.clone(), true)?;
        let _ = st.sync_wfp();
        Ok(crate::proxy::credentials::status(&cfg.outbound_proxy.manual_proxy))
    })
    .await
}

#[tauri::command]
pub fn get_rule_explain(
    state: State<'_, AppState>,
) -> crate::engine::adblock_engine::RuleExplainReport {
    state.adblock.rule_explain(&state.data_dir)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigImportResult {
    pub snapshot: DashboardSnapshot,
    pub backup_path: String,
    pub subscriptions_count: usize,
    pub user_rules_count: usize,
    pub allowlist_count: usize,
    pub dns_servers_count: usize,
    pub https_exclusions_count: usize,
    pub apps_count: usize,
    pub extensions_count: usize,
}

#[tauri::command]
pub async fn export_config_backup(
    state: State<'_, AppState>,
    target_path: String,
) -> Result<String, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let cfg = st.snapshot_settings();
        let bundle = crate::config::backup::build_backup_bundle(&cfg);
        let pretty = serde_json::to_string_pretty(&bundle)
            .map_err(|e| format!("序列化配置备份失败: {e}"))?;
        write_file_atomically(std::path::Path::new(&target_path), &pretty)
            .map_err(|e| format!("导出配置备份失败: {e}"))?;
        Ok(target_path)
    })
    .await
}

#[tauri::command]
pub async fn import_config_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    source_path: String,
) -> Result<ConfigImportResult, String> {
    let st = state.inner().clone();
    let (saved, backup_path, summary) = run_blocking(move || {
        let meta = fs::metadata(&source_path).map_err(|e| format!("读取配置备份失败: {e}"))?;
        if meta.len() > crate::config::backup::MAX_CONFIG_BACKUP_BYTES as u64 {
            return Err("配置文件过大（超过 8 MB 上限）。".into());
        }
        let raw = fs::read_to_string(&source_path)
            .map_err(|e| format!("读取配置备份内容失败: {e}"))?;
        let current = st.snapshot_settings();
        let bundle = crate::config::backup::parse_and_validate_backup(
            &raw,
            &current.network.proxy_host,
            current.network.proxy_port,
        )?;
        let backup_path =
            crate::config::backup::backup_existing_settings_before_import(&st.data_dir, &current)?;
        let (merged, summary) = crate::config::backup::merge_backup_into_settings(
            &current,
            &bundle,
            &st.data_dir,
            win_dns::is_elevated(),
        );
        let saved = st.save_and_sync(merged)?;
        if let Err(err) = st.sync_wfp() {
            tracing::warn!("WFP sync skipped after config import: {err}");
        }
        Ok((saved, backup_path.to_string_lossy().into_owned(), summary))
    })
    .await?;

    if saved.dns.enabled {
        state.dns.start_listener(saved.dns.listen_port).await;
    } else if !saved.dns.system_dns_port53 {
        state.dns.stop_listener();
    }

    let theme_str = match saved.general.theme {
        crate::config::models::ThemeMode::Dark => "dark",
        crate::config::models::ThemeMode::Light => "light",
        crate::config::models::ThemeMode::System => "system",
    };
    if let Some(win) = app.get_webview_window("main") {
        win_window::update_window_theme(&win, theme_str);
    }
    let _ = app.emit("settings-synced", true);

    let snapshot = build_dashboard_snapshot_async(state.inner()).await?;
    Ok(ConfigImportResult {
        snapshot,
        backup_path,
        subscriptions_count: summary.subscriptions_count,
        user_rules_count: summary.user_rules_count,
        allowlist_count: summary.allowlist_count,
        dns_servers_count: summary.dns_servers_count,
        https_exclusions_count: summary.https_exclusions_count,
        apps_count: summary.apps_count,
        extensions_count: summary.extensions_count,
    })
}

pub(crate) fn build_diagnostics_json(st: &AppState) -> serde_json::Value {
    let cfg = st.snapshot_settings();
    let dns_listening_port = st.dns.listening_port();
    let proxy_auth = crate::proxy::credentials::status(&cfg.outbound_proxy.manual_proxy);
    let proxy_auth_summary = serde_json::json!({
        "configured": proxy_auth.configured,
        "matchesCurrentProxy": proxy_auth.matches_current_proxy,
    });
    serde_json::json!({
        "generatedAt": Utc::now().to_rfc3339(),
        "version": env!("CARGO_PKG_VERSION"),
        "isElevated": win_dns::is_elevated(),
        "certStatus": st.ca.status(),
        "activeSystemProxy": win_proxy::get_active_proxy_server(),
        "chainedUpstream": crate::proxy::outbound::resolve_active_target(&cfg).map(|t| t.label),
        "proxyAuth": proxy_auth_summary,
        "dnsListeningPort": dns_listening_port,
        "dnsBackupPresent": st.data_dir.join("dns_backup.json").exists(),
        "wfpStatus": st.wfp.status(),
        "wfpDesired": crate::system::win_wfp::WfpDesiredState::from_settings(&cfg, dns_listening_port),
        "proxyHijackedBy": detect_proxy_hijack(&cfg, win_proxy::get_active_proxy_server().as_deref()),
        "totalAdRules": st.adblock.total_rules(),
        "adRuleStats": st.adblock.rule_stats(),
        "totalDnsRules": st.dns.rule_count(),
        "dnsCache": st.dns.cache_stats(),
        "logBus": st.log_bus.metrics(),
        "statsDb": st.stats_db.metrics(),
        "pinnedHosts": st.proxy_ctx.pinned_bypass_hosts.iter().map(|h| h.key().clone()).collect::<Vec<_>>(),
        "recentLogs": st.log_bus.snapshot(200),
        "stats24h": st.stats_db.query_bundle("24h"),
        "selfCheck": crate::self_check::build_self_check(st),
    })
}

#[tauri::command]
pub async fn reclaim_system_proxy(
    state: State<'_, AppState>,
    app: AppHandle,
) -> Result<DashboardSnapshot, String> {
    let st = state.inner().clone();
    let cfg = st.snapshot_settings();
    if cfg.outbound_proxy.auto_chain && cfg.outbound_proxy.manual_proxy.trim().is_empty() {
        let detected = detect_running_local_proxy(
            &st.data_dir,
            &cfg.network.proxy_host,
            cfg.network.proxy_port,
        )
        .await;
        st.update_detected_proxy_runtime(detected);
    }
    let cfg_now = st.snapshot_settings();
    st.proxy
        .ensure_started(cfg_now.network.proxy_host.clone(), cfg_now.network.proxy_port)
        .await?;
    let data_dir = st.data_dir.clone();
    let host = cfg_now.network.proxy_host.clone();
    let port = cfg_now.network.proxy_port;
    tokio::task::spawn_blocking(move || win_proxy::enable_system_proxy(&data_dir, &host, port))
        .await
        .map_err(|e| format!("接管系统代理任务失败: {e}"))??;
    let st_wfp = st.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if let Err(err) = st_wfp.sync_wfp() {
            tracing::warn!("WFP sync skipped after reclaim_system_proxy: {err}");
        }
    })
    .await;
    let _ = app.emit("settings-synced", true);
    build_dashboard_snapshot_async(&st).await
}

#[tauri::command]
pub async fn scan_bypassing_apps(
    state: State<'_, AppState>,
) -> Result<Vec<crate::proxy::process_lookup::BypassingAppInfo>, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let cfg = st.snapshot_settings();
        let mut exempted = st.wfp.status().exempted_proxy_paths;
        exempted.extend(crate::system::win_wfp::resolve_upstream_proxy_exe_paths(&cfg));
        Ok(crate::proxy::process_lookup::scan_bypassing_tcp_apps(&exempted))
    })
    .await
}

#[tauri::command]
pub fn get_pending_assistant_actions() -> Vec<crate::proxy::assistant::PendingAssistantAction> {
    crate::proxy::assistant::list_pending_actions()
}

#[tauri::command]
pub async fn resolve_assistant_action(
    state: State<'_, AppState>,
    id: String,
    approve: bool,
) -> Result<serde_json::Value, String> {
    let st = state.inner().clone();
    run_blocking(move || crate::proxy::assistant::resolve_pending_action(&st.proxy_ctx, &id, approve))
        .await
}

#[tauri::command]
pub async fn export_diagnostics(
    state: State<'_, AppState>,
    target_path: String,
) -> Result<String, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let snapshot = build_diagnostics_json(&st);
        let pretty = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
        fs::write(&target_path, pretty).map_err(|e| format!("导出诊断包失败: {e}"))?;
        Ok(target_path)
    })
    .await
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
    use std::sync::Arc;

    #[test]
    fn killed_filter_writer_recovers_files_and_commit_marker() {
        const CHILD: &str = "ADGOD_CRASH_TEST_UUID";
        if let Ok(id) = std::env::var(CHILD) {
            let root = std::env::temp_dir().join(format!("adgod_kill_{}", Uuid::parse_str(&id).unwrap()));
            let _lock = filter_commit_lock(&root).unwrap();
            let mut stage = FilterStage::in_dir(&root);
            for name in ["base", "threats"] {
                write_file_atomically(&stage.dir.join(format!("filters/{name}.txt")), "new.example").unwrap();
                stage.install(&root, name).unwrap();
                if root.join("first-only").exists() { break; }
            }
            if root.join("commit").exists() {
                crate::config::store::save_settings(&root, &AppSettings {
                    filter_commit: Some(stage.token.clone()), ..Default::default()
                }).unwrap();
            }
            fs::write(root.join("ready"), []).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(30));
            panic!("parent failed to stop child");
        }
        for point in ["first-only", "both", "commit"] {
            let id = Uuid::new_v4();
            let root = std::env::temp_dir().join(format!("adgod_kill_{id}"));
            fs::create_dir_all(root.join("filters")).unwrap();
            let base = root.join("filters/base.txt");
            let threats = root.join("filters/threats.txt");
            fs::write(&base, "old.example").unwrap();
            fs::write(root.join(point), []).unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "commands::tests::killed_filter_writer_recovers_files_and_commit_marker"])
                .env(CHILD, id.to_string()).stdout(std::process::Stdio::null()).spawn().unwrap();
            let start = std::time::Instant::now();
            while !root.join("ready").exists() && start.elapsed().as_secs() < 15 {
                assert!(child.try_wait().unwrap().is_none(), "fixture exited early");
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            child.kill().unwrap();
            assert!(!child.wait().unwrap().success());
            assert!(root.join("ready").exists());
            assert_eq!(fs::read_to_string(&base).unwrap(), "new.example");
            recover_filter_update(&root).unwrap();
            assert_eq!(fs::read_to_string(base).unwrap(), if point == "commit" { "new.example" } else { "old.example" });
            assert_eq!(threats.exists(), point == "commit");
            assert!(!root.join(".filter-commit.json").exists());
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn interrupted_filter_commit_recovers_idempotently_and_keeps_committed_files() {
        let root = std::env::temp_dir().join(format!("adgod_recover_{}", Uuid::new_v4()));
        let token = Uuid::new_v4().to_string();
        let dir = root.join(format!(".filter-update-{token}"));
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(root.join("filters")).unwrap();
        let target = root.join("filters/base.txt");
        let added = root.join("filters/new.txt");
        let marker = root.join(".filter-commit.json");
        let backup = Uuid::new_v4().to_string();
        let journal = serde_json::to_vec(&(&token, vec![
            FilterUndo { id: "base".into(), backup: Some(backup.clone()) },
            FilterUndo { id: "new".into(), backup: None },
        ])).unwrap();
        fs::write(&target, "updated").unwrap();
        fs::write(&added, "added").unwrap();
        fs::write(&marker, &journal).unwrap();
        assert!(recover_filter_update(&root).is_err());
        assert!(!added.exists() && marker.exists());
        fs::write(dir.join(format!("{backup}.bak")), "original").unwrap();
        recover_filter_update(&root).unwrap();
        recover_filter_update(&root).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");
        assert!(!marker.exists() && !dir.exists());
        fs::write(&target, "committed").unwrap();
        fs::write(&marker, journal).unwrap();
        crate::config::store::save_settings(&root, &AppSettings {
            filter_commit: Some(token), ..Default::default()
        }).unwrap();
        recover_filter_update(&root).unwrap();
        assert_eq!(fs::read_to_string(target).unwrap(), "committed");
        assert!(!marker.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn merge_filter_updates_reloads_engine_without_clobbering_allowlist() {
        let tmp = std::env::temp_dir().join(format!("adgod_cmd_merge_{}", Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();

        let mut settings = AppSettings::default();
        let sub_id = "ext-merge-test".to_string();
        settings.ad_blocker.subscriptions.push(FilterSubscription {
            id: sub_id.clone(),
            name: "Merge Test".into(),
            description: String::new(),
            category: FilterCategory::Ads,
            url: "https://example.com/list.txt".into(),
            enabled: true,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: Some("previous error".into()),
        });

        let adblock = AdblockManager::new_fast(&settings);
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
        let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        let upstream_direct = ProxyContext::build_direct_client(dns.clone());
        let settings_arc = Arc::new(arc_swap::ArcSwap::from_pointee(settings.clone()));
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
            filter_update_lock: Arc::new(tokio::sync::Mutex::new(())),
            settings_write: Default::default(),
            wfp: crate::system::win_wfp::WfpController::new(),
            log_bus,
            stats_db,
        };

        // Write updated subscription file & simulate a concurrent allowlist edit.
        let target = tmp.join("filters").join(format!("{sub_id}.txt"));
        fs::write(&target, "||old.example^\n").unwrap();
        state.force_reload_adblock();
        let stage_update = || {
            let stage = FilterStage::new(&state);
            write_file_atomically(&stage.dir.join("filters").join(format!("{sub_id}.txt")),
                "||newly-updated-ad.example^\n").unwrap();
            stage
        };
        let mut concurrent_cfg = state.snapshot_settings();
        concurrent_cfg.ad_blocker.allowlist.push("keep-me.example".into());
        state.save_light(concurrent_cfg, false).unwrap();

        let ts = Utc::now().to_rfc3339();
        let updated_sub = FilterSubscription {
            id: sub_id.clone(),
            name: "Merge Test".into(),
            description: String::new(),
            category: FilterCategory::Ads,
            url: "https://example.com/list.txt".into(),
            enabled: true,
            builtin: false,
            rule_count: 1,
            last_updated: Some(ts.clone()),
            last_error: None,
        };
        let stage = stage_update();
        let dir = stage.dir.clone();
        let feed_url = state.snapshot_settings().browsing_security.threat_list_url;
        let threat_path = tmp.join("filters/threats.txt");
        fs::write(&threat_path, "old-threat.example").unwrap();
        state.browsing_security.reload(&tmp);
        assert!(stage_threat(&stage, feed_url.clone(), "<html>error</html>").is_err());
        let feed = stage_threat(&stage, feed_url.clone(), "new-threat.example").unwrap();
        fs::create_dir(tmp.join("settings.json.tmp")).unwrap();
        assert!(merge_filter_updates_and_reload(&state, vec![updated_sub.clone()], stage, Some(feed), false).is_err());
        assert_eq!(fs::read_to_string(&threat_path).unwrap(), "old-threat.example");
        assert!(state.browsing_security.is_threat("old-threat.example"));
        assert!(!state.browsing_security.is_threat("new-threat.example"));
        assert!(!dir.exists());
        assert_eq!(fs::read_to_string(&target).unwrap(), "||old.example^\n");
        assert!(state.adblock.check_request("https://old.example/ad.js", "https://news.example/", "script", "GET", "news.example", "old.example").blocked);
        assert!(state.snapshot_settings().ad_blocker.subscriptions.last().unwrap().last_updated.is_none());
        fs::remove_dir(tmp.join("settings.json.tmp")).unwrap();
        let stage = stage_update();
        let feed = stage_threat(&stage, feed_url, "new-threat.example").unwrap();
        merge_filter_updates_and_reload(&state, vec![updated_sub], stage, Some(feed), false).unwrap();
        assert!(state.browsing_security.is_threat("new-threat.example"));
        assert!(!state.browsing_security.is_threat("old-threat.example"));

        let after = state.snapshot_settings();
        assert!(after.ad_blocker.allowlist.iter().any(|d| d == "keep-me.example"));
        let sub_after = after
            .ad_blocker
            .subscriptions
            .iter()
            .find(|s| s.id == sub_id)
            .unwrap();
        assert_eq!(sub_after.rule_count, 1);
        assert_eq!(sub_after.last_updated.as_deref(), Some(ts.as_str()));
        assert!(sub_after.last_error.is_none());

        let decision = state.adblock.check_request(
            "https://newly-updated-ad.example/banner.js",
            "https://news.example/",
            "script",
            "GET",
            "news.example",
            "newly-updated-ad.example",
        );
        assert!(decision.blocked);

        let diag = build_diagnostics_json(&state);
        assert!(diag.get("isElevated").and_then(|v| v.as_bool()).is_some());
        let wfp = diag.get("wfpStatus").expect("wfpStatus missing from diagnostics");
        assert!(wfp.get("active").and_then(|v| v.as_bool()).is_some());
        assert!(wfp.get("ruleCount").and_then(|v| v.as_u64()).is_some());
        assert!(wfp.get("blockQuicActive").and_then(|v| v.as_bool()).is_some());
        assert!(wfp.get("blockDnsBypassActive").and_then(|v| v.as_bool()).is_some());
        assert!(wfp.get("blockedAppCount").and_then(|v| v.as_u64()).is_some());
        assert!(wfp.get("exemptedProxyPaths").and_then(|v| v.as_array()).is_some());
        assert!(wfp.get("lastError").is_some());
        let wfp_desired = diag.get("wfpDesired").expect("wfpDesired missing from diagnostics");
        assert!(wfp_desired.get("blockQuic").and_then(|v| v.as_bool()).is_some());
        assert!(diag.get("dnsBackupPresent").and_then(|v| v.as_bool()).is_some());
        assert!(diag.get("adRuleStats").is_some());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn detect_proxy_hijack_handles_normal_overwritten_disabled_and_paused() {
        let mut cfg = AppSettings {
            protection_enabled: true,
            ..Default::default()
        };
        cfg.network.manage_system_proxy = true;
        cfg.network.proxy_host = "127.0.0.1".into();
        cfg.network.proxy_port = 18080;

        assert_eq!(detect_proxy_hijack(&cfg, Some("127.0.0.1:18080")), None);
        assert_eq!(detect_proxy_hijack(&cfg, Some("http://127.0.0.1:18080")), None);
        assert_eq!(
            detect_proxy_hijack(&cfg, Some("127.0.0.1:7890")).as_deref(),
            Some("127.0.0.1:7890")
        );
        assert_eq!(detect_proxy_hijack(&cfg, None).as_deref(), Some("disabled"));
        assert_eq!(detect_proxy_hijack(&cfg, Some("   ")).as_deref(), Some("disabled"));

        cfg.protection_enabled = false;
        assert_eq!(detect_proxy_hijack(&cfg, Some("127.0.0.1:7890")), None);
    }
}
