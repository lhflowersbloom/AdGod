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
    is_timestamp_due, write_file_atomically,
};
use crate::engine::userscripts::parse_userscript;
use crate::proxy::ca::CertStatus;
use crate::proxy::outbound::{
    active_internal_proxy_url, detect_running_local_proxy, test_upstream_uri, OutboundTarget,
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
    pub extension_integration: crate::bridge::ExtensionIntegrationInfo,
    pub engine_loading: bool,
    pub total_ad_rules: usize,
    pub total_dns_rules: usize,
    pub dns_cache: DnsCacheStats,
    pub dns_listening_port: Option<u16>,
    pub dns_backup_present: bool,
    pub stats_24h: StatisticsBundle,
    pub is_elevated: bool,
    pub data_dir: String,
    pub pinned_hosts: Vec<String>,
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
    DashboardSnapshot {
        cert_status: state.ca.status(),
        active_system_proxy: win_proxy::get_active_proxy_server(),
        chained_upstream,
        extension_integration: state.extension_integration_info(),
        engine_loading: state.is_engine_loading(),
        total_ad_rules: state.adblock.total_rules(),
        total_dns_rules: state.dns.rule_count(),
        dns_cache: state.dns.cache_stats(),
        dns_listening_port: state.dns.listening_port(),
        dns_backup_present: state.data_dir.join("dns_backup.json").exists(),
        stats_24h: state.stats_db.query_bundle("24h"),
        is_elevated: win_dns::is_elevated(),
        data_dir: state.data_dir.to_string_lossy().to_string(),
        pinned_hosts,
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
    for app in cfg.apps {
        map.insert(app.exe_name.to_ascii_lowercase(), app);
    }
    for entry in state.proxy_ctx.discovered_apps.iter() {
        let k = entry.key().clone();
        let d = entry.value();
        map.entry(k)
            .and_modify(|existing| {
                existing.last_seen_ms = existing.last_seen_ms.max(d.last_seen_ms);
                existing.requests_count = existing.requests_count.max(d.requests_count);
                existing.blocked_count = existing.blocked_count.max(d.blocked_count);
            })
            .or_insert_with(|| d.clone());
    }
    let mut out: Vec<ManagedApp> = map.into_values().collect();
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
    let _ = download_subscription(&mut sub, &state.data_dir, proxy_url.as_deref()).await;
    let mut cfg = state.snapshot_settings();
    cfg.ad_blocker.subscriptions.push(sub);
    let st = state.inner().clone();
    run_blocking(move || {
        let _ = st.save_light(cfg, false);
        st.force_reload_adblock();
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
        let _ = fs::remove_file(st.data_dir.join("filters").join(format!("{id}.txt")));
        st.save_and_sync(cfg)?;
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

fn merge_filter_updates_and_reload(
    st: &AppState,
    updates: Vec<FilterSubscription>,
    adblock_succeeded: usize,
    threat_update: Option<(usize, String)>,
) -> Result<(), String> {
    let mut fresh_cfg = st.snapshot_settings();
    for updated in updates {
        if let Some(sub) = fresh_cfg
            .ad_blocker
            .subscriptions
            .iter_mut()
            .find(|s| s.id == updated.id)
        {
            sub.rule_count = updated.rule_count;
            sub.last_updated = updated.last_updated;
            sub.last_error = updated.last_error;
        }
    }
    if let Some((count, ts)) = threat_update {
        fresh_cfg.browsing_security.threat_count = count;
        fresh_cfg.browsing_security.last_updated = Some(ts);
    }
    st.save_light(fresh_cfg, false)?;
    if adblock_succeeded > 0 {
        st.force_reload_adblock();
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
    let results =
        download_subscriptions_concurrent(targets, &st.data_dir, proxy_url.as_deref(), 4).await;
    let mut adblock_succeeded = 0usize;
    let mut updates = Vec::with_capacity(results.len());
    for (sub, ok) in results {
        if ok {
            adblock_succeeded += 1;
            summary.succeeded += 1;
        }
        updates.push(sub);
    }

    let mut threat_update: Option<(usize, String)> = None;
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
                let target = st.data_dir.join("filters").join("threats.txt");
                if let Err(err) = write_file_atomically(&target, &text) {
                    tracing::warn!("Failed to write threat feed atomically: {err}");
                } else {
                    let count = st.browsing_security.reload(&st.data_dir);
                    threat_update = Some((count, Utc::now().to_rfc3339()));
                    summary.threat_updated = true;
                    summary.succeeded += 1;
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
            merge_filter_updates_and_reload(&st_work, updates, adblock_succeeded, threat_update)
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
        let ok = download_subscription(&mut sub, &state.data_dir, proxy_url.as_deref())
            .await
            .is_ok();
        let st = state.inner().clone();
        tokio::task::spawn_blocking(move || {
            merge_filter_updates_and_reload(&st, vec![sub], usize::from(ok), None)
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
    let cfg = state.snapshot_settings();
    let url = cfg.browsing_security.threat_list_url.clone();
    if url.starts_with("http") {
        let proxy_url = active_internal_proxy_url(&cfg);
        let text = download_text_direct(&url, proxy_url.as_deref()).await?;
        let target = state.data_dir.join("filters").join("threats.txt");
        write_file_atomically(&target, &text)?;
    }
    let st = state.inner().clone();
    run_blocking(move || {
        let count = st.browsing_security.reload(&st.data_dir);
        let mut fresh_cfg = st.snapshot_settings();
        fresh_cfg.browsing_security.threat_count = count;
        fresh_cfg.browsing_security.last_updated = Some(Utc::now().to_rfc3339());
        st.save_light(fresh_cfg, false)?;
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
    app: AppHandle,
    state: State<'_, AppState>,
    network: NetworkSettings,
) -> Result<DashboardSnapshot, String> {
    let prev = state.snapshot_settings().network;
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
    if prev.bridge_port != saved.network.bridge_port {
        state
            .bridge
            .ensure_started(saved.network.bridge_port, state.inner().clone(), Some(app))
            .await?;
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
) -> Result<Vec<ManagedApp>, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let mut cfg = st.snapshot_settings();
        if let Some(app) = cfg
            .apps
            .iter_mut()
            .find(|a| a.exe_name.eq_ignore_ascii_case(&exe_name))
        {
            app.filter_traffic = filter_traffic;
            app.filter_https = filter_https;
        } else {
            cfg.apps.push(ManagedApp {
                display_name: exe_name
                    .strip_suffix(".exe")
                    .or_else(|| exe_name.strip_suffix(".EXE"))
                    .unwrap_or(&exe_name)
                    .to_string(),
                exe_name: exe_name.clone(),
                exe_path,
                filter_traffic,
                filter_https,
                last_seen_ms: Utc::now().timestamp_millis(),
                requests_count: 0,
                blocked_count: 0,
            });
        }
        st.save_and_sync(cfg)?;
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
                return Err("为避免将代理凭据明文保存到 settings.json，当前版本暂不支持带用户名/密码的手动代理。请使用本机无认证代理，或先在代理软件中配置认证。".into());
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
        Ok(resolved)
    })
    .await
}

#[tauri::command]
pub async fn test_upstream_proxy(state: State<'_, AppState>, uri: String) -> Result<u64, String> {
    let cfg = state.snapshot_settings();
    test_upstream_uri(&uri, &cfg.network.proxy_host, cfg.network.proxy_port).await
}

#[tauri::command]
pub fn open_local_path(path: String, select_file: bool) -> Result<(), String> {
    let target = std::path::Path::new(&path);
    if !target.exists() {
        return Err(format!("路径不存在：{path}"));
    }
    #[cfg(target_os = "windows")]
    {
        let mut cmd = std::process::Command::new("explorer.exe");
        if select_file {
            cmd.arg(format!("/select,{path}"));
        } else {
            cmd.arg(&path);
        }
        cmd.spawn()
            .map_err(|e| format!("无法打开资源管理器：{e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = select_file;
        Err("当前系统暂不支持直接打开路径".into())
    }
}

#[tauri::command]
pub async fn export_diagnostics(
    state: State<'_, AppState>,
    target_path: String,
) -> Result<String, String> {
    let st = state.inner().clone();
    run_blocking(move || {
        let snapshot = serde_json::json!({
            "generatedAt": Utc::now().to_rfc3339(),
            "version": env!("CARGO_PKG_VERSION"),
            "certStatus": st.ca.status(),
            "activeSystemProxy": win_proxy::get_active_proxy_server(),
            "totalAdRules": st.adblock.total_rules(),
            "totalDnsRules": st.dns.rule_count(),
            "dnsCache": st.dns.cache_stats(),
            "logBus": st.log_bus.metrics(),
            "statsDb": st.stats_db.metrics(),
            "pinnedHosts": st.proxy_ctx.pinned_bypass_hosts.iter().map(|h| h.key().clone()).collect::<Vec<_>>(),
            "recentLogs": st.log_bus.snapshot(200),
            "stats24h": st.stats_db.query_bundle("24h"),
        });
        let pretty = serde_json::to_string_pretty(&snapshot).map_err(|e| e.to_string())?;
        fs::write(&target_path, pretty).map_err(|e| format!("导出诊断包失败: {e}"))?;
        Ok(target_path)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::BridgeServer;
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
            bridge: BridgeServer::new(),
            connected_extensions: Arc::new(DashMap::new()),
            filter_update_lock: Arc::new(tokio::sync::Mutex::new(())),
            log_bus,
            stats_db,
        };

        // Write updated subscription file & simulate a concurrent allowlist edit.
        fs::write(
            tmp.join("filters").join(format!("{sub_id}.txt")),
            "||newly-updated-ad.example^\n",
        )
        .unwrap();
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
        merge_filter_updates_and_reload(&state, vec![updated_sub], 1, None).unwrap();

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
        let _ = fs::remove_dir_all(&tmp);
    }
}
