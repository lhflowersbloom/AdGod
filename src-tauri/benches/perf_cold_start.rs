use adgod_lib::config::models::{FilterCategory, FilterSubscription};
use adgod_lib::config::store::{ensure_subdirs, load_settings, save_settings};
use adgod_lib::dns::filter::STARTER_DNS_FILTERS;
use adgod_lib::dns::server::DnsService;
use adgod_lib::engine::adblock_engine::{AdblockManager, STARTER_FILTERS};
use adgod_lib::engine::browsing_security::BrowsingSecurityEngine;
use adgod_lib::proxy::ca::CertificateAuthority;
use adgod_lib::proxy::handler::ProxyContext;
use adgod_lib::proxy::mitm::ProxyServer;
use adgod_lib::telemetry::log_bus::LogBus;
use adgod_lib::telemetry::sqlite::StatsDb;
use dashmap::{DashMap, DashSet};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Default)]
struct MemSnapshot {
    working_set: u64,
    peak_working_set: u64,
    private_bytes: u64,
}

#[cfg(windows)]
fn sample_memory() -> MemSnapshot {
    #[repr(C)]
    #[derive(Default)]
    struct ProcessMemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut core::ffi::c_void,
            ppsmemcounters: *mut ProcessMemoryCountersEx,
            cb: u32,
        ) -> i32;
    }

    let mut counters = ProcessMemoryCountersEx {
        cb: std::mem::size_of::<ProcessMemoryCountersEx>() as u32,
        ..Default::default()
    };
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
    if ok != 0 {
        MemSnapshot {
            working_set: counters.working_set_size as u64,
            peak_working_set: counters.peak_working_set_size as u64,
            private_bytes: counters.private_usage as u64,
        }
    } else {
        MemSnapshot::default()
    }
}

#[cfg(not(windows))]
fn sample_memory() -> MemSnapshot {
    MemSnapshot::default()
}

fn percentile_f64(sorted: &[f64], p: usize) -> f64 {
    sorted[(sorted.len() * p).div_ceil(100) - 1]
}

fn stage_stats(samples_us: &[u128]) -> serde_json::Value {
    let mut ms: Vec<f64> = samples_us.iter().map(|&u| u as f64 / 1000.0).collect();
    ms.sort_by(|a, b| a.total_cmp(b));
    serde_json::json!({
        "min_ms": ms.first().copied().unwrap_or(0.0),
        "p50_ms": percentile_f64(&ms, 50),
        "p95_ms": percentile_f64(&ms, 95),
        "max_ms": ms.last().copied().unwrap_or(0.0),
    })
}

fn collect_filter_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read ADGOD_COLD_START_FILTERS_DIR {}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("txt")))
        .collect();
    files.sort();
    files
}

fn seed_external_filters(tmp: &Path, filter_files: &[PathBuf]) -> usize {
    let mut settings = load_settings(tmp);
    let filters_dir = tmp.join("filters");
    fs::create_dir_all(&filters_dir).unwrap();
    for (idx, src) in filter_files.iter().enumerate() {
        let id = format!("bench-sub-{idx}");
        let dst = filters_dir.join(format!("{id}.txt"));
        fs::copy(src, &dst).unwrap();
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
    save_settings(tmp, &settings).unwrap();
    filter_files.len()
}

fn main() {
    if !std::env::args().any(|arg| arg == "--bench") {
        return;
    }

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let runs = std::env::var("ADGOD_COLD_START_RUNS")
        .ok()
        .map(|v| v.parse::<usize>().expect("invalid ADGOD_COLD_START_RUNS"))
        .unwrap_or(5);
    assert!((1..=20).contains(&runs), "expected 1..=20 runs");

    let filter_files = std::env::var("ADGOD_COLD_START_FILTERS_DIR")
        .ok()
        .map(|d| collect_filter_files(Path::new(d.trim())))
        .unwrap_or_default();

    let mut stage_timings: BTreeMap<&'static str, Vec<u128>> = BTreeMap::new();
    let mut final_stage_mem = BTreeMap::new();
    let mut external_rule_count = 0usize;
    let mut starter_rule_count = 0usize;
    let mut dns_rule_count = 0usize;
    let mut threat_count = 0usize;

    for run_idx in 0..runs {
        let tmp = std::env::temp_dir().join(format!("adgod_cold_start_{}", Uuid::new_v4()));
        ensure_subdirs(&tmp).unwrap();
        if !filter_files.is_empty() {
            seed_external_filters(&tmp, &filter_files);
        }

        let mem_start = sample_memory();
        let sync_start = Instant::now();

        let t0 = Instant::now();
        let mut settings = load_settings(&tmp);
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
        let d_settings = t0.elapsed().as_micros();
        stage_timings.entry("1_load_settings_and_counts").or_default().push(d_settings);
        let m_settings = sample_memory();

        let t0 = Instant::now();
        let browsing_security = BrowsingSecurityEngine::new(&tmp);
        settings.browsing_security.threat_count = browsing_security.threat_count();
        threat_count = browsing_security.threat_count();
        let d_bs = t0.elapsed().as_micros();
        stage_timings.entry("2_browsing_security").or_default().push(d_bs);
        let m_bs = sample_memory();

        let t0 = Instant::now();
        #[cfg(windows)]
        {
            settings.outbound_proxy.auto_detected_proxy =
                adgod_lib::system::win_proxy::detect_external_system_proxy(
                    &tmp,
                    &settings.network.proxy_host,
                    settings.network.proxy_port,
                );
        }
        let d_proxy_detect = t0.elapsed().as_micros();
        stage_timings.entry("3_detect_external_proxy").or_default().push(d_proxy_detect);

        let t0 = Instant::now();
        let need_bg_adblock = AdblockManager::has_downloaded_external_filters(&settings, &tmp);
        let adblock = AdblockManager::new_fast(&settings);
        starter_rule_count = adblock.total_rules();
        let d_adblock_fast = t0.elapsed().as_micros();
        stage_timings.entry("4_adblock_new_fast").or_default().push(d_adblock_fast);
        let m_adblock_fast = sample_memory();

        let t0 = Instant::now();
        let log_bus = LogBus::new();
        let stats_db = StatsDb::open(&tmp.join("stats.db")).unwrap();
        let d_stats_db = t0.elapsed().as_micros();
        stage_timings.entry("5_stats_db_open").or_default().push(d_stats_db);

        let t0 = Instant::now();
        let dns = DnsService::new(&settings, &tmp, log_bus.clone(), stats_db.clone());
        dns_rule_count = dns.rule_count();
        let d_dns = t0.elapsed().as_micros();
        stage_timings.entry("6_dns_service_new").or_default().push(d_dns);
        let m_dns = sample_memory();

        let t0 = Instant::now();
        let ca = CertificateAuthority::load_or_create(&tmp).unwrap();
        let d_ca_create = t0.elapsed().as_micros();
        stage_timings.entry("7a_ca_create_first_launch").or_default().push(d_ca_create);

        let t0 = Instant::now();
        let ca_reloaded = CertificateAuthority::load_or_create(&tmp).unwrap();
        let d_ca_warm = t0.elapsed().as_micros();
        stage_timings.entry("7b_ca_load_existing").or_default().push(d_ca_warm);
        drop(ca_reloaded);
        let m_ca = sample_memory();

        let t0 = Instant::now();
        let upstream_direct = ProxyContext::build_direct_client(dns.clone());
        let upstream_proxied = Arc::new(arc_swap::ArcSwap::from_pointee(
            ProxyContext::build_proxied_client(&settings),
        ));
        let settings_arc = Arc::new(RwLock::new(settings.clone()));
        let proxy_ctx = ProxyContext {
            data_dir: tmp.clone(),
            settings: settings_arc,
            adblock: adblock.clone(),
            browsing_security,
            dns,
            log_bus,
            stats_db,
            upstream_direct,
            upstream_proxied,
            pinned_bypass_hosts: Arc::new(DashSet::new()),
            tls_fail_counts: Arc::new(DashMap::new()),
            auto_bypass_https_apps: Arc::new(DashSet::new()),
            discovered_apps: Arc::new(DashMap::new()),
        };
        let proxy = ProxyServer::new(proxy_ctx, ca);
        let d_proxy = t0.elapsed().as_micros();
        stage_timings.entry("8_proxy_clients_and_server").or_default().push(d_proxy);

        // Total synchronous startup excluding the extra warm CA probe.
        let sync_total = sync_start.elapsed().as_micros().saturating_sub(d_ca_warm);
        stage_timings.entry("9_sync_init_total").or_default().push(sync_total);
        let m_sync_done = sample_memory();

        let mut m_bg_done = m_sync_done;
        if need_bg_adblock {
            let t0 = Instant::now();
            external_rule_count = adblock.reload(&settings, &tmp);
            let d_bg = t0.elapsed().as_micros();
            stage_timings.entry("10_bg_adblock_reload").or_default().push(d_bg);
            m_bg_done = sample_memory();
        }

        if run_idx + 1 == runs {
            final_stage_mem.insert(
                "start",
                serde_json::json!({ "ws_bytes": mem_start.working_set, "private_bytes": mem_start.private_bytes }),
            );
            final_stage_mem.insert(
                "after_settings",
                serde_json::json!({ "ws_bytes": m_settings.working_set, "private_bytes": m_settings.private_bytes }),
            );
            final_stage_mem.insert(
                "after_browsing_security",
                serde_json::json!({ "ws_bytes": m_bs.working_set, "private_bytes": m_bs.private_bytes }),
            );
            final_stage_mem.insert(
                "after_adblock_fast",
                serde_json::json!({ "ws_bytes": m_adblock_fast.working_set, "private_bytes": m_adblock_fast.private_bytes }),
            );
            final_stage_mem.insert(
                "after_dns",
                serde_json::json!({ "ws_bytes": m_dns.working_set, "private_bytes": m_dns.private_bytes }),
            );
            final_stage_mem.insert(
                "after_ca",
                serde_json::json!({ "ws_bytes": m_ca.working_set, "private_bytes": m_ca.private_bytes }),
            );
            final_stage_mem.insert(
                "after_sync_init",
                serde_json::json!({ "ws_bytes": m_sync_done.working_set, "private_bytes": m_sync_done.private_bytes, "peak_ws_bytes": m_sync_done.peak_working_set }),
            );
            if need_bg_adblock {
                final_stage_mem.insert(
                    "after_bg_adblock_reload",
                    serde_json::json!({ "ws_bytes": m_bg_done.working_set, "private_bytes": m_bg_done.private_bytes, "peak_ws_bytes": m_bg_done.peak_working_set }),
                );
            }
        }

        drop(proxy);
        let _ = fs::remove_dir_all(&tmp);
    }

    let stages: BTreeMap<_, _> = stage_timings
        .iter()
        .map(|(&k, v)| (k, stage_stats(v)))
        .collect();

    let out = serde_json::json!({
        "mode": "cold_start_staged",
        "runs": runs,
        "external_filter_files": filter_files.len(),
        "starter_adblock_rules": starter_rule_count,
        "external_adblock_rules": external_rule_count,
        "dns_rules": dns_rule_count,
        "threat_count": threat_count,
        "stages": stages,
        "final_run_memory": final_stage_mem,
    });
    println!("{out}");
}
