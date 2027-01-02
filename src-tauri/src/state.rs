use crate::config::models::AppSettings;
use crate::config::store::{load_settings, resolve_data_dir, save_settings};
use crate::dns::server::DnsService;
use crate::engine::adblock_engine::{AdblockManager, STARTER_FILTERS};
use crate::engine::browsing_security::BrowsingSecurityEngine;
use crate::dns::filter::STARTER_DNS_FILTERS;
use crate::proxy::ca::CertificateAuthority;
use crate::proxy::handler::ProxyContext;
use crate::proxy::mitm::ProxyServer;
use crate::telemetry::log_bus::LogBus;
use crate::telemetry::sqlite::StatsDb;
use arc_swap::ArcSwap;
use dashmap::{DashMap, DashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::Emitter;

#[derive(Clone)]
pub struct AppState {
    pub data_dir: PathBuf,
    pub settings: Arc<ArcSwap<AppSettings>>,
    pub adblock: AdblockManager,
    pub engine_loading: Arc<AtomicBool>,
    pub browsing_security: BrowsingSecurityEngine,
    pub dns: DnsService,
    pub ca: CertificateAuthority,
    pub proxy: ProxyServer,
    pub proxy_ctx: ProxyContext,
    pub filter_update_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) settings_write: Arc<std::sync::Mutex<()>>,
    pub wfp: crate::system::win_wfp::WfpController,
    pub log_bus: LogBus,
    pub stats_db: StatsDb,
}

fn startup_settings(data_dir: &std::path::Path) -> AppSettings {
    if let Err(err) = crate::commands::recover_filter_update(data_dir) {
        // Preserve the journal for retry, but still reach proxy/DNS recovery.
        tracing::error!("Filter recovery pending: {err}");
    }
    load_settings(data_dir)
}

impl AppState {
    pub fn init() -> Result<Self, String> {
        let data_dir = resolve_data_dir();
        let mut settings = startup_settings(&data_dir);

        // Populate starter rule counts
        let starter_ad_count = AdblockManager::count_rules(STARTER_FILTERS);
        for sub in &mut settings.ad_blocker.subscriptions {
            if sub.builtin || sub.url.starts_with("builtin://") {
                sub.rule_count = starter_ad_count;
            }
        }
        let starter_dns_count = STARTER_DNS_FILTERS
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('#'))
            .count();
        for list in &mut settings.dns.dns_filters {
            if list.builtin || list.url.starts_with("builtin://") {
                list.rule_count = starter_dns_count;
            }
        }

        let browsing_security = BrowsingSecurityEngine::new(&data_dir);
        settings.browsing_security.threat_count = browsing_security.threat_count();

        // Detect existing external Windows proxy (e.g. Clash/mihomo on 127.0.0.1:7890) for zero-conflict chaining
        settings.outbound_proxy.auto_detected_proxy = crate::system::win_proxy::detect_external_system_proxy(
            &data_dir,
            &settings.network.proxy_host,
            settings.network.proxy_port,
        );

        // Compile only fast built-in rules synchronously so window launches instantly;
        // downloaded third-party filter lists load asynchronously right after setup.
        let need_bg_adblock = AdblockManager::has_downloaded_external_filters(&settings, &data_dir);
        let adblock = AdblockManager::new_fast(&settings);
        let engine_loading = Arc::new(AtomicBool::new(need_bg_adblock));
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&data_dir.join("stats.db"))
            .map_err(|e| format!("Failed to open stats SQLite DB: {e}"))?;
        let dns = DnsService::new(&settings, &data_dir, log_bus.clone(), stats_db.clone());
        let ca = CertificateAuthority::load_or_create(&data_dir)?;
        crate::proxy::credentials::init(&data_dir);
        let upstream_direct = ProxyContext::build_direct_client(dns.clone());
        let upstream_proxied = Arc::new(arc_swap::ArcSwap::from_pointee(
            ProxyContext::build_proxied_client(&settings),
        ));

        let settings_arc = Arc::new(ArcSwap::from_pointee(settings));
        let discovered_apps = Arc::new(DashMap::new());
        for app in &settings_arc.load().apps {
            discovered_apps.insert(app.exe_name.to_ascii_lowercase(), app.clone());
        }

        let pinned_bypass_hosts = Arc::new(DashSet::new());
        if let Ok(raw) = std::fs::read_to_string(data_dir.join("pinned_bypass.json")) {
            if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw) {
                for host in list {
                    if pinned_bypass_hosts.len() >= crate::proxy::handler::MAX_PINNED_BYPASS_HOSTS {
                        break;
                    }
                    let h = host.trim().to_ascii_lowercase();
                    if !h.is_empty() {
                        pinned_bypass_hosts.insert(h);
                    }
                }
            }
        }

        let proxy_ctx = ProxyContext {
            data_dir: data_dir.clone(),
            settings: settings_arc.clone(),
            adblock: adblock.clone(),
            browsing_security: browsing_security.clone(),
            dns: dns.clone(),
            log_bus: log_bus.clone(),
            stats_db: stats_db.clone(),
            upstream_direct,
            upstream_proxied,
            pinned_bypass_hosts,
            tls_fail_counts: Arc::new(DashMap::new()),
            auto_bypass_https_apps: Arc::new(DashSet::new()),
            discovered_apps,
        };
        let proxy = ProxyServer::new(proxy_ctx.clone(), ca.clone());

        Ok(Self {
            data_dir,
            settings: settings_arc,
            adblock,
            engine_loading,
            browsing_security,
            dns,
            ca,
            proxy,
            proxy_ctx,
            filter_update_lock: Arc::new(tokio::sync::Mutex::new(())),
            settings_write: Default::default(),
            wfp: crate::system::win_wfp::WfpController::new(),
            log_bus,
            stats_db,
        })
    }

    /// Update the auto-detected upstream proxy in memory & rebuild HTTP client ONLY when it changes.
    pub fn update_detected_proxy_runtime(&self, next: Option<String>) -> bool {
        let mut changed = false;
        let updated_cfg = self.settings.rcu(|current| {
            changed = false;
            if !current.outbound_proxy.auto_chain
                || !current.outbound_proxy.manual_proxy.trim().is_empty()
                || current.outbound_proxy.auto_detected_proxy == next
            {
                return Arc::clone(current);
            }
            let mut next_cfg = current.as_ref().clone();
            next_cfg.outbound_proxy.auto_detected_proxy = next.clone();
            changed = true;
            Arc::new(next_cfg)
        });
        if changed {
            self.proxy_ctx.rebuild_upstream_proxy(&updated_cfg);
            self.dns.update_settings_only(&updated_cfg);
        }
        changed
    }

    pub fn snapshot_settings(&self) -> AppSettings {
        self.settings.load().as_ref().clone()
    }

    pub fn sync_wfp(&self) -> Result<crate::system::win_wfp::WfpStatus, String> {
        let cfg = self.snapshot_settings();
        let prev_blocked = self.wfp.applied_blocked_paths();
        let mut desired =
            crate::system::win_wfp::WfpDesiredState::from_settings(&cfg, self.dns.listening_port());
        if !desired.is_empty() {
            desired.permitted_app_paths =
                crate::system::win_wfp::resolve_upstream_proxy_exe_paths(&cfg);
        }
        let next_blocked = desired.blocked_app_paths.clone();
        let status = self.wfp.sync(desired)?;
        if status.active && !next_blocked.is_empty() {
            let newly_blocked: Vec<String> = next_blocked
                .into_iter()
                .filter(|path| !prev_blocked.iter().any(|p| p.eq_ignore_ascii_case(path)))
                .collect();
            if !newly_blocked.is_empty() {
                let closed = crate::proxy::process_lookup::terminate_tcp_connections_for_exe_paths(
                    &newly_blocked,
                );
                if closed > 0 {
                    tracing::info!(
                        "Closed {closed} existing IPv4 TCP connection(s) for newly blocked app(s): {:?}",
                        newly_blocked
                    );
                }
            }
        }
        Ok(status)
    }

    pub fn is_engine_loading(&self) -> bool {
        self.engine_loading.load(Ordering::Relaxed)
    }

    pub fn spawn_background_adblock_load(&self, app: Option<tauri::AppHandle>) {
        if !self.engine_loading.load(Ordering::Relaxed) {
            return;
        }
        let st = self.clone();
        tauri::async_runtime::spawn(async move {
            let st_work = st.clone();
            let _ = tokio::task::spawn_blocking(move || {
                st_work.force_reload_adblock();
            })
            .await;
            if let Some(handle) = app {
                let _ = handle.emit("engine-ready", true);
            }
        });
    }

    /// Run only in the primary instance. An unprivileged launch must keep the
    /// resolver running if a previous session left adapters pointing to it.
    pub fn reconcile_system_dns(&self) {
        let backup = self.data_dir.join("dns_backup.json");
        if backup.exists() {
            if let Err(err) = crate::system::win_dns::restore_system_dns_dhcp(&self.data_dir) {
                tracing::warn!("System DNS recovery pending: {err}");
            }
        }
        let mut cfg = self.snapshot_settings();
        let pending = backup.exists();
        if pending {
            cfg.dns.enabled = true;
            cfg.dns.listen_port = 53;
        } else if cfg.dns.system_dns_port53 {
            cfg.dns.listen_port = 5353;
        } else {
            return;
        }
        cfg.dns.system_dns_port53 = pending;
        if let Err(err) = self.save_light(cfg, false) {
            tracing::error!("Failed to synchronize DNS state: {err}");
        }
    }

    pub fn force_reload_adblock(&self) {
        let _write = self.settings_write.lock().unwrap_or_else(|e| e.into_inner());
        self.engine_loading.store(true, Ordering::Relaxed);
        let cfg = self.snapshot_settings();
        self.adblock.reload(&cfg, &self.data_dir);
        self.engine_loading.store(false, Ordering::Relaxed);
    }

    /// Persist settings & update live runtime flags WITHOUT recompiling Adblock or DNS rule lists.
    pub fn save_light(&self, next: AppSettings, rebuild_proxy: bool) -> Result<AppSettings, String> {
        let _write = self.settings_write.lock().unwrap_or_else(|e| e.into_inner());
        self.save_light_locked(next, rebuild_proxy)
    }

    pub(crate) fn save_light_locked(&self, next: AppSettings, rebuild_proxy: bool) -> Result<AppSettings, String> {
        save_settings(&self.data_dir, &next).map_err(|e| format!("保存配置失败: {e}"))?;
        self.settings.store(Arc::new(next.clone()));
        self.dns.update_settings_only(&next);
        if rebuild_proxy {
            self.proxy_ctx.rebuild_upstream_proxy(&next);
        }
        Ok(next)
    }

    pub fn save_and_sync(&self, next: AppSettings) -> Result<AppSettings, String> {
        let _write = self.settings_write.lock().unwrap_or_else(|e| e.into_inner());
        let prev = self.snapshot_settings();
        let adblock_rules_changed = prev.ad_blocker.low_memory_mode != next.ad_blocker.low_memory_mode
            || prev.ad_blocker.subscriptions.iter().map(|s| (
            &s.id, &s.name, &s.category, s.enabled, s.builtin, &s.url,
        )).collect::<Vec<_>>()
            != next.ad_blocker.subscriptions.iter().map(|s| (
                &s.id, &s.name, &s.category, s.enabled, s.builtin, &s.url,
            )).collect::<Vec<_>>()
            || prev.ad_blocker.user_rules.iter().filter(|r| r.enabled).map(|r| &r.rule).collect::<Vec<_>>()
                != next.ad_blocker.user_rules.iter().filter(|r| r.enabled).map(|r| &r.rule).collect::<Vec<_>>();
        let dns_rules_changed = serde_json::to_vec(&prev.dns.dns_filters).ok()
            != serde_json::to_vec(&next.dns.dns_filters).ok()
            || prev.dns.dns_user_rules != next.dns.dns_user_rules;

        save_settings(&self.data_dir, &next).map_err(|e| format!("保存配置失败: {e}"))?;
        self.settings.store(Arc::new(next.clone()));
        if adblock_rules_changed {
            self.adblock.reload(&next, &self.data_dir);
        } else if prev.ad_blocker.allowlist != next.ad_blocker.allowlist
            || prev.ad_blocker.allowlist_inverted != next.ad_blocker.allowlist_inverted
        {
            self.adblock.update_allowlist(&next);
        }
        if dns_rules_changed {
            self.dns.sync_settings(&next, &self.data_dir);
        } else {
            self.dns.update_settings_only(&next);
        }
        let proxy_changed = prev.outbound_proxy.auto_chain != next.outbound_proxy.auto_chain
            || prev.outbound_proxy.manual_proxy != next.outbound_proxy.manual_proxy
            || prev.outbound_proxy.auto_detected_proxy != next.outbound_proxy.auto_detected_proxy
            || prev.outbound_proxy.proxy_internal_traffic != next.outbound_proxy.proxy_internal_traffic
            || prev.network.proxy_host != next.network.proxy_host
            || prev.network.proxy_port != next.network.proxy_port;
        if proxy_changed {
            self.proxy_ctx.rebuild_upstream_proxy(&next);
        }
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn startup_keeps_settings_and_pending_journal_on_recovery_errors() {
        let root = std::env::temp_dir().join(format!("adgod_startup_{}", Uuid::new_v4()));
        let cfg = AppSettings { protection_enabled: true, ..Default::default() };
        save_settings(&root, &cfg).unwrap();
        let token = Uuid::new_v4().to_string();
        let dir = root.join(format!(".filter-update-{token}"));
        std::fs::create_dir(&dir).unwrap();
        let marker = root.join(".filter-commit.json");
        let target = root.join("filters/base.txt");
        std::fs::write(&target, "candidate").unwrap();
        let key = Uuid::new_v4().to_string();
        let pending = serde_json::json!([token, [{"id":"base","backup":key}]]).to_string();
        for journal in ["{truncated", pending.as_str()] {
            std::fs::write(&marker, journal).unwrap();
            assert!(startup_settings(&root).protection_enabled);
            assert_eq!(std::fs::read_to_string(&marker).unwrap(), journal);
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "candidate");
            assert!(crate::commands::recover_filter_update(&root).is_err());
        }
        std::fs::write(dir.join(format!("{key}.bak")), "original").unwrap();
        assert!(startup_settings(&root).protection_enabled);
        assert_eq!(std::fs::read_to_string(target).unwrap(), "original");
        assert!(!marker.exists() && !dir.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn save_light_persists_protection_flag_without_reloading_engine() {
        let tmp = std::env::temp_dir().join(format!("adgod_state_light_{}", Uuid::new_v4()));
        std::fs::create_dir_all(tmp.join("filters")).unwrap();
        let mut settings = AppSettings::default();
        let adblock = AdblockManager::new_fast(&settings);
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
        let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        let upstream_direct = ProxyContext::build_direct_client(dns.clone());
        let settings_arc = Arc::new(ArcSwap::from_pointee(settings.clone()));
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

        let rules_before = state.adblock.total_rules();
        settings.protection_enabled = true;
        let start = std::time::Instant::now();
        let saved = state.save_light(settings, true).unwrap();
        assert!(start.elapsed().as_millis() < 500);
        assert!(saved.protection_enabled);
        assert!(state.snapshot_settings().protection_enabled);
        assert_eq!(state.adblock.total_rules(), rules_before);
        let reloaded = load_settings(&tmp);
        assert!(reloaded.protection_enabled);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
