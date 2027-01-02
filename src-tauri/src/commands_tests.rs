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
