use crate::config::models::{
    AdBlockerSettings, AppSettings, BrowsingSecuritySettings, DnsSettings, GeneralSettings,
    ManagedApp, NetworkSettings, OutboundProxySettings, StealthSettings, UserScriptItem,
};
use crate::proxy::outbound::OutboundTarget;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const CONFIG_BACKUP_FORMAT: &str = "adgod-config-backup";
pub const CONFIG_BACKUP_SCHEMA_VERSION: u32 = 1;
pub const MAX_CONFIG_BACKUP_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedSettings {
    pub general: GeneralSettings,
    pub ad_blocker: AdBlockerSettings,
    pub stealth: StealthSettings,
    pub dns: DnsSettings,
    pub browsing_security: BrowsingSecuritySettings,
    pub network: NetworkSettings,
    pub outbound_proxy: OutboundProxySettings,
    pub apps: Vec<ManagedApp>,
    pub extensions: Vec<UserScriptItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfigBackupBundle {
    pub format: String,
    pub schema_version: u32,
    pub app_version: String,
    pub exported_at: String,
    pub settings: ExportedSettings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigImportSummary {
    pub subscriptions_count: usize,
    pub user_rules_count: usize,
    pub allowlist_count: usize,
    pub dns_servers_count: usize,
    pub https_exclusions_count: usize,
    pub apps_count: usize,
    pub extensions_count: usize,
}

fn is_safe_subscription_id(id: &str) -> bool {
    !id.is_empty()
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_- .".contains(&b))
}

fn is_http_or_https(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

/// Build a portable configuration backup bundle excluding CA keys/certs and machine-local runtime state.
pub fn build_backup_bundle(cfg: &AppSettings) -> ConfigBackupBundle {
    let mut general = cfg.general.clone();
    general.autostart = false;

    let mut ad_blocker = cfg.ad_blocker.clone();
    for sub in &mut ad_blocker.subscriptions {
        sub.last_error = None;
    }

    let mut dns = cfg.dns.clone();
    dns.system_dns_port53 = false;
    dns.listen_port = 5353;
    for srv in &mut dns.servers {
        srv.last_latency_ms = None;
    }

    let mut outbound_proxy = cfg.outbound_proxy.clone();
    outbound_proxy.auto_detected_proxy = None;

    let mut apps = cfg.apps.clone();
    for app in &mut apps {
        app.requests_count = 0;
        app.blocked_count = 0;
        app.last_seen_ms = 0;
    }

    ConfigBackupBundle {
        format: CONFIG_BACKUP_FORMAT.to_string(),
        schema_version: CONFIG_BACKUP_SCHEMA_VERSION,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        exported_at: Utc::now().to_rfc3339(),
        settings: ExportedSettings {
            general,
            ad_blocker,
            stealth: cfg.stealth.clone(),
            dns,
            browsing_security: cfg.browsing_security.clone(),
            network: cfg.network.clone(),
            outbound_proxy,
            apps,
            extensions: cfg.extensions.clone(),
        },
    }
}

/// Parse, normalize, and strictly validate a config backup JSON payload before import.
pub fn parse_and_validate_backup(
    raw: &str,
    current_proxy_host: &str,
    current_proxy_port: u16,
) -> Result<ConfigBackupBundle, String> {
    if raw.len() > MAX_CONFIG_BACKUP_BYTES {
        return Err("配置文件过大（超过 8 MB 上限）。".into());
    }
    let clean = raw.trim_start_matches('\u{feff}');
    let mut bundle: ConfigBackupBundle =
        serde_json::from_str(clean).map_err(|e| format!("配置备份 JSON 格式无效: {e}"))?;

    if bundle.format != CONFIG_BACKUP_FORMAT {
        return Err(format!(
            "不支持的备份格式（预期 {CONFIG_BACKUP_FORMAT}，实际 {}）。",
            bundle.format
        ));
    }
    if bundle.schema_version != CONFIG_BACKUP_SCHEMA_VERSION {
        return Err(format!(
            "不支持的备份版本（v{}，当前支持 v{CONFIG_BACKUP_SCHEMA_VERSION}）。",
            bundle.schema_version
        ));
    }

    // Subscriptions: validate safe IDs, uniqueness, and URL scheme.
    let mut sub_ids = HashSet::new();
    for sub in &mut bundle.settings.ad_blocker.subscriptions {
        sub.id = sub.id.trim().to_string();
        sub.url = sub.url.trim().to_string();
        sub.name = sub.name.trim().to_string();
        if !is_safe_subscription_id(&sub.id) {
            return Err(format!("订阅 ID 包含非法字符或路径片段: {}", sub.id));
        }
        if !sub_ids.insert(sub.id.to_ascii_lowercase()) {
            return Err(format!("存在重复的订阅 ID: {}", sub.id));
        }
        if !(sub.url.starts_with("builtin://") || is_http_or_https(&sub.url)) {
            return Err(format!("订阅 {} 的 URL 协议无效: {}", sub.id, sub.url));
        }
        sub.last_error = None;
    }

    // User rules & allowlist normalization.
    let mut user_rules = Vec::with_capacity(bundle.settings.ad_blocker.user_rules.len());
    for mut entry in bundle.settings.ad_blocker.user_rules.drain(..) {
        let trimmed = entry.rule.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        if entry.id.trim().is_empty() {
            entry.id = Uuid::new_v4().to_string();
        }
        entry.rule = trimmed;
        user_rules.push(entry);
    }
    bundle.settings.ad_blocker.user_rules = user_rules;

    bundle.settings.ad_blocker.allowlist = bundle
        .settings
        .ad_blocker
        .allowlist
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    // DNS servers validation.
    if bundle.settings.dns.servers.is_empty() {
        return Err("备份中的 DNS 服务器列表为空。".into());
    }
    let mut dns_ids = HashSet::new();
    for srv in &mut bundle.settings.dns.servers {
        srv.id = srv.id.trim().to_string();
        srv.name = srv.name.trim().to_string();
        srv.endpoint = srv.endpoint.trim().to_string();
        if srv.id.is_empty() || srv.name.is_empty() || srv.endpoint.is_empty() {
            return Err("备份中的 DNS 服务器条目缺少必填字段（id/name/endpoint）。".into());
        }
        if !dns_ids.insert(srv.id.clone()) {
            return Err(format!("存在重复的 DNS 服务器 ID: {}", srv.id));
        }
    }
    if !dns_ids.contains(&bundle.settings.dns.selected_server_id) {
        return Err(format!(
            "备份中选中的 DNS 服务器不存在: {}",
            bundle.settings.dns.selected_server_id
        ));
    }
    bundle.settings.dns.cache_size = bundle.settings.dns.cache_size.clamp(128, 65_536);

    // Threat feed URL validation.
    let threat_url = bundle.settings.browsing_security.threat_list_url.trim().to_string();
    if !threat_url.is_empty() && !is_http_or_https(&threat_url) {
        return Err(format!("威胁库 URL 协议无效: {threat_url}"));
    }
    bundle.settings.browsing_security.threat_list_url = threat_url;

    // Outbound manual proxy validation (matches update_outbound_proxy rules).
    let manual = bundle.settings.outbound_proxy.manual_proxy.trim().to_string();
    if !manual.is_empty() {
        let target = OutboundTarget::parse_uri(&manual)?;
        if target.username.is_some() || target.password.is_some() {
            return Err(
                "备份中的手动上游代理包含用户名或密码，出于安全考虑已拒绝导入。".into(),
            );
        }
        if target.is_self_loop(current_proxy_host, current_proxy_port) {
            return Err("备份中的手动上游代理指向 AdGod 自身监听端口（会造成回环）。".into());
        }
        bundle.settings.outbound_proxy.manual_proxy = target.label;
    } else {
        bundle.settings.outbound_proxy.manual_proxy.clear();
    }

    // Managed apps validation & deduplication.
    let self_exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let mut seen_apps = HashSet::new();
    let mut apps = Vec::with_capacity(bundle.settings.apps.len());
    for mut app in bundle.settings.apps.drain(..) {
        app.exe_name = app.exe_name.trim().to_string();
        app.exe_path = app.exe_path.trim().to_string();
        if app.exe_name.is_empty() {
            return Err("备份中的应用策略缺少 exeName。".into());
        }
        if !seen_apps.insert(app.exe_name.to_ascii_lowercase()) {
            continue;
        }
        if self_exe
            .as_deref()
            .is_some_and(|me| !app.exe_path.is_empty() && me.eq_ignore_ascii_case(&app.exe_path))
        {
            app.block_outbound = false;
        }
        apps.push(app);
    }
    bundle.settings.apps = apps;

    // Userscripts validation.
    for ext in &mut bundle.settings.extensions {
        ext.name = ext.name.trim().to_string();
        if ext.name.is_empty() {
            return Err("备份中的扩展脚本缺少名称（name）。".into());
        }
        if ext.id.trim().is_empty() {
            ext.id = format!("ext-{}", Uuid::new_v4().simple());
        }
    }

    Ok(bundle)
}

/// Merge a validated backup into the current live settings while preserving
/// machine-specific runtime bindings (active proxy/DNS ports, protection state, autostart).
pub fn merge_backup_into_settings(
    current: &AppSettings,
    bundle: &ConfigBackupBundle,
    data_dir: &Path,
    is_elevated: bool,
) -> (AppSettings, ConfigImportSummary) {
    let mut merged = current.clone();
    let src = &bundle.settings;

    // General: preserve autostart (machine-local registry entry).
    merged.general = src.general.clone();
    merged.general.autostart = current.general.autostart;

    // Ad blocker: preserve builtin counts and clear metadata for missing external files.
    let current_subs: HashMap<String, usize> = current
        .ad_blocker
        .subscriptions
        .iter()
        .map(|s| (s.id.to_ascii_lowercase(), s.rule_count))
        .collect();
    merged.ad_blocker = src.ad_blocker.clone();
    for sub in &mut merged.ad_blocker.subscriptions {
        sub.last_error = None;
        if sub.builtin || sub.url.starts_with("builtin://") {
            sub.rule_count = current_subs
                .get(&sub.id.to_ascii_lowercase())
                .copied()
                .unwrap_or(sub.rule_count);
        } else if !data_dir
            .join("filters")
            .join(format!("{}.txt", sub.id))
            .is_file()
        {
            sub.rule_count = 0;
            sub.last_updated = None;
        }
    }

    merged.stealth = src.stealth.clone();

    // DNS: preserve active port 53 / listener bindings.
    merged.dns = src.dns.clone();
    merged.dns.listen_port = current.dns.listen_port;
    merged.dns.system_dns_port53 = current.dns.system_dns_port53;
    if current.dns.system_dns_port53 {
        merged.dns.enabled = true;
    }

    // Browsing security: keep live threat count; clear last_updated if URL changed.
    let url_changed =
        current.browsing_security.threat_list_url != src.browsing_security.threat_list_url;
    merged.browsing_security = src.browsing_security.clone();
    merged.browsing_security.threat_count = current.browsing_security.threat_count;
    merged.browsing_security.last_updated = if url_changed {
        None
    } else {
        current.browsing_security.last_updated.clone()
    };

    // Network: preserve live proxy host/port and system proxy ownership.
    merged.network = src.network.clone();
    merged.network.proxy_host = current.network.proxy_host.clone();
    merged.network.proxy_port = current.network.proxy_port;
    merged.network.manage_system_proxy = current.network.manage_system_proxy;
    if !is_elevated {
        merged.network.wfp_block_quic = current.network.wfp_block_quic;
        merged.network.wfp_block_dns_bypass = current.network.wfp_block_dns_bypass;
    }

    // Outbound proxy: keep currently detected local upstream.
    merged.outbound_proxy = src.outbound_proxy.clone();
    merged.outbound_proxy.auto_detected_proxy = current.outbound_proxy.auto_detected_proxy.clone();

    // Managed apps: keep existing live counters & backfill exe_path if backup lacks it.
    let existing_apps: HashMap<String, &ManagedApp> = current
        .apps
        .iter()
        .map(|a| (a.exe_name.to_ascii_lowercase(), a))
        .collect();
    merged.apps = src
        .apps
        .iter()
        .cloned()
        .map(|mut app| {
            if let Some(prev) = existing_apps.get(&app.exe_name.to_ascii_lowercase()) {
                app.requests_count = prev.requests_count;
                app.blocked_count = prev.blocked_count;
                app.last_seen_ms = prev.last_seen_ms;
                if app.exe_path.is_empty() && !prev.exe_path.is_empty() {
                    app.exe_path = prev.exe_path.clone();
                }
            }
            app
        })
        .collect();

    merged.extensions = src.extensions.clone();

    let summary = ConfigImportSummary {
        subscriptions_count: merged.ad_blocker.subscriptions.len(),
        user_rules_count: merged.ad_blocker.user_rules.len(),
        allowlist_count: merged.ad_blocker.allowlist.len(),
        dns_servers_count: merged.dns.servers.len(),
        https_exclusions_count: merged.network.https_exclusions.len(),
        apps_count: merged.apps.len(),
        extensions_count: merged.extensions.len(),
    };
    (merged, summary)
}

/// Save a timestamped copy of the current settings under `data_dir/backups/` before overwriting on import.
pub fn backup_existing_settings_before_import(
    data_dir: &Path,
    current: &AppSettings,
) -> Result<PathBuf, String> {
    let backup_dir = data_dir.join("backups");
    fs::create_dir_all(&backup_dir).map_err(|e| format!("创建备份目录失败: {e}"))?;
    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let backup_path = backup_dir.join(format!("settings-pre-import-{stamp}-{short_id}.json"));
    let src_settings = crate::config::store::settings_path(data_dir);
    if src_settings.is_file() {
        fs::copy(&src_settings, &backup_path).map_err(|e| format!("备份旧配置失败: {e}"))?;
    } else {
        let json = serde_json::to_string_pretty(current)
            .map_err(|e| format!("序列化旧配置失败: {e}"))?;
        fs::write(&backup_path, json).map_err(|e| format!("写入旧配置备份失败: {e}"))?;
    }
    Ok(backup_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::models::{DnsProtocol, DnsServerPreset, UserRuleEntry};

    #[test]
    fn round_trip_export_validate_and_merge_preserves_portable_and_runtime_fields() {
        let dir = std::env::temp_dir().join(format!("adgod_backup_rt_{}", Uuid::new_v4()));
        fs::create_dir_all(dir.join("filters")).unwrap();

        let mut source = AppSettings {
            protection_enabled: true,
            ..Default::default()
        };
        source.general.autostart = true;
        source.general.language = "en-US".into();
        source.ad_blocker.user_rules.push(UserRuleEntry {
            id: "r1".into(),
            rule: "||ads.example.com^".into(),
            enabled: true,
            comment: Some("test".into()),
        });
        source.ad_blocker.allowlist.push("bank.example.com".into());
        source.dns.servers.push(DnsServerPreset {
            id: "custom-1".into(),
            name: "Custom DoH".into(),
            provider: "Custom".into(),
            description: String::new(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.example.org/dns-query".into(),
            bootstrap_ip: None,
            custom: true,
            last_latency_ms: Some(42),
        });
        source.dns.selected_server_id = "custom-1".into();
        source.dns.system_dns_port53 = true;
        source.dns.listen_port = 53;
        source.network.proxy_port = 19999;
        source.network.https_exclusions.push("*.corp.internal".into());
        source.network.wfp_block_quic = true;
        source.outbound_proxy.auto_detected_proxy = Some("http://127.0.0.1:7890".into());
        source.apps.push(ManagedApp {
            exe_name: "telemetry.exe".into(),
            exe_path: r"C:\Apps\telemetry.exe".into(),
            display_name: "Telemetry".into(),
            filter_traffic: true,
            filter_https: false,
            block_outbound: true,
            last_seen_ms: 999,
            requests_count: 100,
            blocked_count: 20,
            filtering_mode: None,
        });
        source.extensions.push(UserScriptItem {
            id: "ext-1".into(),
            name: "Demo Script".into(),
            namespace: "demo".into(),
            version: "1.0".into(),
            description: String::new(),
            enabled: true,
            matches: vec!["*://example.com/*".into()],
            excludes: vec![],
            run_at: "document-end".into(),
            source_url: None,
            code: "// test".into(),
        });

        let bundle = build_backup_bundle(&source);
        let json = serde_json::to_string_pretty(&bundle).unwrap();
        assert!(!json.contains("BEGIN PRIVATE KEY"));
        assert!(!json.contains("BEGIN CERTIFICATE"));
        assert!(!json.contains("protectionEnabled"));

        let parsed = parse_and_validate_backup(&json, "127.0.0.1", 18080).unwrap();
        assert!(parsed.settings.outbound_proxy.auto_detected_proxy.is_none());
        assert_eq!(parsed.settings.dns.listen_port, 5353);
        assert!(!parsed.settings.dns.system_dns_port53);
        assert!(!parsed.settings.general.autostart);

        // Current live target machine state
        let mut current = AppSettings {
            protection_enabled: false,
            ..Default::default()
        };
        current.general.autostart = false;
        current.dns.system_dns_port53 = true;
        current.dns.listen_port = 53;
        current.network.proxy_port = 18080;
        current.network.wfp_block_quic = false;
        current.outbound_proxy.auto_detected_proxy = Some("http://127.0.0.1:7897".into());
        current.apps.push(ManagedApp {
            exe_name: "telemetry.exe".into(),
            exe_path: String::new(),
            display_name: "Telemetry".into(),
            filter_traffic: true,
            filter_https: false,
            block_outbound: false,
            last_seen_ms: 555,
            requests_count: 12,
            blocked_count: 3,
            filtering_mode: None,
        });

        // Merge as non-elevated user: WFP flag stays false, live bindings preserved.
        let (merged, summary) = merge_backup_into_settings(&current, &parsed, &dir, false);
        assert!(!merged.protection_enabled);
        assert_eq!(merged.dns.listen_port, 53);
        assert!(merged.dns.system_dns_port53);
        assert_eq!(merged.network.proxy_port, 18080);
        assert!(!merged.network.wfp_block_quic);
        assert_eq!(
            merged.outbound_proxy.auto_detected_proxy.as_deref(),
            Some("http://127.0.0.1:7897")
        );
        assert_eq!(merged.general.language, "en-US");
        assert_eq!(summary.user_rules_count, 1);
        assert_eq!(summary.allowlist_count, 1);
        assert_eq!(summary.apps_count, 1);
        assert_eq!(summary.extensions_count, 1);
        assert!(merged.apps[0].block_outbound);
        assert_eq!(merged.apps[0].requests_count, 12);
        // External subscription file does not exist -> metadata reset.
        let base_sub = merged
            .ad_blocker
            .subscriptions
            .iter()
            .find(|s| s.id == "adguard-base")
            .unwrap();
        assert_eq!(base_sub.rule_count, 0);
        assert!(base_sub.last_updated.is_none());

        // Merge as elevated user: WFP flag imports cleanly.
        let (merged_admin, _) = merge_backup_into_settings(&current, &parsed, &dir, true);
        assert!(merged_admin.network.wfp_block_quic);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn validator_rejects_malformed_and_unsafe_backups() {
        let valid = build_backup_bundle(&AppSettings::default());

        // Wrong format
        let mut bad = valid.clone();
        bad.format = "other-app".into();
        let json = serde_json::to_string(&bad).unwrap();
        assert!(parse_and_validate_backup(&json, "127.0.0.1", 18080).is_err());

        // Unsupported schema version
        let mut bad = valid.clone();
        bad.schema_version = 99;
        let json = serde_json::to_string(&bad).unwrap();
        assert!(parse_and_validate_backup(&json, "127.0.0.1", 18080).is_err());

        // Path traversal subscription id
        let mut bad = valid.clone();
        bad.settings.ad_blocker.subscriptions[0].id = "../evil".into();
        let json = serde_json::to_string(&bad).unwrap();
        assert!(parse_and_validate_backup(&json, "127.0.0.1", 18080).is_err());

        // Unknown selected DNS server
        let mut bad = valid.clone();
        bad.settings.dns.selected_server_id = "missing-dns".into();
        let json = serde_json::to_string(&bad).unwrap();
        assert!(parse_and_validate_backup(&json, "127.0.0.1", 18080).is_err());

        // Manual proxy with credentials
        let mut bad = valid.clone();
        bad.settings.outbound_proxy.manual_proxy = "http://user:pass@127.0.0.1:7890".into();
        let json = serde_json::to_string(&bad).unwrap();
        assert!(parse_and_validate_backup(&json, "127.0.0.1", 18080).is_err());

        // Self-loop manual proxy
        let mut bad = valid.clone();
        bad.settings.outbound_proxy.manual_proxy = "http://127.0.0.1:18080".into();
        let json = serde_json::to_string(&bad).unwrap();
        assert!(parse_and_validate_backup(&json, "127.0.0.1", 18080).is_err());

        // Empty exeName
        let mut bad = valid;
        bad.settings.apps.push(ManagedApp {
            exe_name: "   ".into(),
            exe_path: String::new(),
            display_name: "Empty".into(),
            filter_traffic: true,
            filter_https: false,
            block_outbound: false,
            last_seen_ms: 0,
            requests_count: 0,
            blocked_count: 0,
            filtering_mode: None,
        });
        let json = serde_json::to_string(&bad).unwrap();
        assert!(parse_and_validate_backup(&json, "127.0.0.1", 18080).is_err());
    }

    #[test]
    fn pre_import_backup_preserves_original_settings_file() {
        let dir = std::env::temp_dir().join(format!("adgod_pre_imp_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let original = r#"{"protectionEnabled":true,"general":{"language":"zh-CN"}}"#;
        fs::write(crate::config::store::settings_path(&dir), original).unwrap();

        let backup_path =
            backup_existing_settings_before_import(&dir, &AppSettings::default()).unwrap();
        assert!(backup_path.is_file());
        assert_eq!(fs::read_to_string(&backup_path).unwrap(), original);

        let _ = fs::remove_dir_all(dir);
    }
}
