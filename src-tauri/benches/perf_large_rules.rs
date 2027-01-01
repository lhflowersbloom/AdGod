use adblock::engine::Engine;
use adblock::lists::{FilterSet, ParseOptions};
use adgod_lib::config::models::{AppSettings, FilterCategory, FilterSubscription, UserRuleEntry};
use adgod_lib::engine::adblock_engine::AdblockManager;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

fn percentile(sorted: &[u128], p: usize) -> u128 {
    sorted[(sorted.len() * p).div_ceil(100) - 1]
}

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

fn collect_real_files() -> Option<Vec<PathBuf>> {
    if let Ok(files_env) = std::env::var("ADGOD_RULE_BENCH_FILES") {
        let files: Vec<PathBuf> = files_env
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect();
        if !files.is_empty() {
            return Some(files);
        }
    }
    if let Ok(dir_env) = std::env::var("ADGOD_RULE_BENCH_DIR") {
        let dir = PathBuf::from(dir_env.trim());
        let mut files: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("failed to read ADGOD_RULE_BENCH_DIR {}: {e}", dir.display()))
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("txt")))
            .collect();
        files.sort();
        assert!(
            !files.is_empty(),
            "no .txt filter files found in {}",
            dir.display()
        );
        return Some(files);
    }
    None
}

fn is_active_rule_line(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty() && !trimmed.starts_with('!') && !trimmed.starts_with('[')
}

fn extract_sample_domain(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.starts_with("@@") || trimmed.contains("##") || trimmed.contains("#@#") {
        return None;
    }
    let rest = trimmed.strip_prefix("||")?;
    let (domain, options) = match rest.split_once('^') {
        Some((d, tail)) => (d, tail),
        None => return None,
    };
    if !options.is_empty()
        && options != "$third-party"
        && options != "$3p"
        && options != "$all"
        && options != "$script"
    {
        return None;
    }
    if domain.len() >= 4
        && domain.contains('.')
        && !domain.contains('/')
        && !domain.contains('*')
        && !domain.contains(':')
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        Some(domain)
    } else {
        None
    }
}

struct RealDataset {
    tmp_dir: PathBuf,
    settings: AppSettings,
    sources: Vec<serde_json::Value>,
    loaded_texts: Vec<String>,
    expected_rules: usize,
    blocked_sample_domains: Vec<String>,
}

impl Drop for RealDataset {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.tmp_dir);
    }
}

fn prepare_real_dataset(files: &[PathBuf], limit: Option<usize>) -> RealDataset {
    let tmp_dir = std::env::temp_dir().join(format!("adgod_rule_bench_{}", Uuid::new_v4()));
    let filters_dir = tmp_dir.join("filters");
    fs::create_dir_all(&filters_dir).expect("create temp filters dir");

    let mut settings = AppSettings::default();
    settings.ad_blocker.subscriptions.clear();
    settings.ad_blocker.user_rules.clear();

    let mut remaining = limit.unwrap_or(usize::MAX);
    let mut sources = Vec::new();
    let mut loaded_texts = Vec::new();
    let mut expected_rules = 0usize;
    let mut blocked_sample_domains = Vec::new();

    for (idx, path) in files.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read filter file {}: {e}", path.display()));
        let mut sliced = String::new();
        let mut count_for_file = 0usize;
        for line in raw.lines() {
            if !is_active_rule_line(line) {
                continue;
            }
            if remaining == 0 {
                break;
            }
            if blocked_sample_domains.len() < 1024 {
                if let Some(domain) = extract_sample_domain(line) {
                    blocked_sample_domains.push(domain.to_ascii_lowercase());
                }
            }
            sliced.push_str(line);
            sliced.push('\n');
            count_for_file += 1;
            remaining -= 1;
        }
        if count_for_file == 0 {
            continue;
        }
        let sub_id = format!("real-sub-{idx}");
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown.txt")
            .to_string();
        let dest = filters_dir.join(format!("{sub_id}.txt"));
        fs::write(&dest, &sliced).expect("write temp subscription");
        let category = if file_name.contains("tracking") {
            FilterCategory::Privacy
        } else if file_name.contains("chinese") {
            FilterCategory::Regional
        } else {
            FilterCategory::Ads
        };
        settings.ad_blocker.subscriptions.push(FilterSubscription {
            id: sub_id,
            name: file_name.clone(),
            description: String::new(),
            category,
            url: format!("file:///{file_name}"),
            enabled: true,
            builtin: false,
            rule_count: count_for_file,
            last_updated: None,
            last_error: None,
        });
        sources.push(serde_json::json!({
            "file": file_name,
            "rules": count_for_file,
        }));
        loaded_texts.push(sliced);
        expected_rules += count_for_file;
    }

    assert!(expected_rules > 0, "no active rules loaded from real files");
    RealDataset {
        tmp_dir,
        settings,
        sources,
        loaded_texts,
        expected_rules,
        blocked_sample_domains,
    }
}

fn build_real_queries(sample_domains: &[String], requests: usize) -> Vec<(String, String, &'static str)> {
    const ALLOWED_HOSTS: &[&str] = &[
        "docs.rs",
        "www.rust-lang.org",
        "github.com",
        "www.wikipedia.org",
        "cdn.jsdelivr.net",
        "api.example.test",
        "static.example.test",
        "images.example.test",
    ];
    const RESOURCE_TYPES: &[(&str, &str)] = &[
        ("script", "/bundle.js"),
        ("image", "/hero.png"),
        ("xmlhttprequest", "/api/v1/feed"),
        ("stylesheet", "/theme.css"),
        ("subdocument", "/embed/frame"),
    ];
    let mut queries = Vec::with_capacity(requests);
    for i in 0..requests {
        let (rtype, suffix) = RESOURCE_TYPES[i % RESOURCE_TYPES.len()];
        let host = if i % 2 == 0 && !sample_domains.is_empty() {
            sample_domains[(i / 2) % sample_domains.len()].clone()
        } else {
            format!("s{}.{}", i % 256, ALLOWED_HOSTS[i % ALLOWED_HOSTS.len()])
        };
        let url = format!("https://{host}{suffix}?v={i}");
        queries.push((host, url, rtype));
    }
    queries
}

fn compare_no_debug_compile(texts: &[String]) -> (f64, i64, u64) {
    let before = sample_memory();
    let started = Instant::now();
    let mut filter_set = FilterSet::new(false);
    let opts = ParseOptions::default();
    for text in texts {
        filter_set.add_filter_list(text.clone(), opts);
    }
    let engine = Engine::new_with_filter_set(filter_set);
    let compile_ms = started.elapsed().as_secs_f64() * 1000.0;
    let after = sample_memory();
    black_box(&engine);
    let private_delta = after.private_bytes as i64 - before.private_bytes as i64;
    drop(engine);
    (compile_ms, private_delta, after.peak_working_set)
}

fn run_real_benchmark(files: &[PathBuf], requests: usize) {
    let limit = std::env::var("ADGOD_RULE_BENCH_COUNT")
        .ok()
        .map(|v| v.parse::<usize>().expect("invalid ADGOD_RULE_BENCH_COUNT"))
        .filter(|&n| n > 0);
    let dataset = prepare_real_dataset(files, limit);

    let mem_before = sample_memory();
    let started = Instant::now();
    let engine = AdblockManager::new(&dataset.settings, &dataset.tmp_dir);
    let compile = started.elapsed();
    let mem_after = sample_memory();

    eprintln!(
        "Compiled {} real rules from {} file(s) in {compile:?}",
        engine.total_rules(),
        dataset.sources.len()
    );
    assert_eq!(engine.total_rules(), dataset.expected_rules);

    let snapshot = dataset.tmp_dir.join("filters/.engine_snapshot.bin");
    assert!(snapshot.is_file(), "cold compile did not persist a snapshot");
    let queries = build_real_queries(&dataset.blocked_sample_domains, requests);
    let check = |host: &str, url: &str, rtype: &str| {
        engine.check_request(
            url,
            "https://news.example.test/article",
            rtype,
            "GET",
            "news.example.test",
            host,
        )
    };
    for (host, url, rtype) in queries.iter().take(1000) {
        black_box(check(host, url, rtype));
    }

    let mut blocked_count = 0usize;
    let started = Instant::now();
    for (host, url, rtype) in &queries {
        if check(host, url, rtype).blocked {
            blocked_count += 1;
        }
    }
    let elapsed = started.elapsed();

    let mut samples = Vec::with_capacity(requests);
    for (host, url, rtype) in &queries {
        let sample_started = Instant::now();
        let result = check(host, url, rtype);
        samples.push(sample_started.elapsed().as_nanos());
        black_box(result);
    }
    samples.sort_unstable();

    let reload_before = sample_memory();
    let reload_started = Instant::now();
    let reloaded_rules = engine.reload(&dataset.settings, &dataset.tmp_dir);
    let reload_ms = reload_started.elapsed().as_secs_f64() * 1000.0;
    let reload_after = sample_memory();
    assert_eq!(reloaded_rules, dataset.expected_rules);
    assert_eq!(engine.total_rules(), dataset.expected_rules);
    let cached_blocked = queries.iter().filter(|(host, url, ty)| check(host, url, ty).blocked).count();
    assert_eq!(cached_blocked, blocked_count, "cached engine changed decisions count");
    fs::remove_file(snapshot).expect("remove benchmark-only snapshot");
    let forced = Instant::now();
    let rebuilt = engine.reload(&dataset.settings, &dataset.tmp_dir);
    let forced_reload_ms = forced.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(rebuilt, dataset.expected_rules);

    let mut out = serde_json::json!({
        "mode": "real_subscriptions",
        "sources": dataset.sources,
        "rules": dataset.expected_rules,
        "requests_per_pass": requests,
        "blocked_requests": blocked_count,
        "allowed_requests": requests - blocked_count,
        "compile_ms": compile.as_secs_f64() * 1000.0,
        "match_ms": elapsed.as_secs_f64() * 1000.0,
        "qps": requests as f64 / elapsed.as_secs_f64(),
        "p50_ns": percentile(&samples, 50),
        "p95_ns": percentile(&samples, 95),
        "p99_ns": percentile(&samples, 99),
        "before_ws_bytes": mem_before.working_set,
        "after_ws_bytes": mem_after.working_set,
        "ws_delta_bytes": mem_after.working_set as i64 - mem_before.working_set as i64,
        "before_private_bytes": mem_before.private_bytes,
        "after_private_bytes": mem_after.private_bytes,
        "private_delta_bytes": mem_after.private_bytes as i64 - mem_before.private_bytes as i64,
        "peak_ws_bytes": mem_after.peak_working_set,
        "reload_ms": reload_ms,
        "forced_reload_ms": forced_reload_ms,
        "reload_before_ws_bytes": reload_before.working_set,
        "reload_after_ws_bytes": reload_after.working_set,
        "reload_after_private_bytes": reload_after.private_bytes,
        "reload_private_delta_bytes": reload_after.private_bytes as i64 - reload_before.private_bytes as i64,
        "reload_peak_ws_bytes": reload_after.peak_working_set,
    });

    drop(engine);

    {
        let mut filter_set = FilterSet::new(true);
        let opts = ParseOptions::default();
        let parse_start = Instant::now();
        for text in &dataset.loaded_texts {
            filter_set.add_filter_list(text.clone(), opts);
        }
        out["raw_list_add_ms"] = serde_json::json!(parse_start.elapsed().as_secs_f64() * 1000.0);
        let build_start = Instant::now();
        let raw_engine = Engine::new_with_filter_set(filter_set);
        out["raw_engine_build_ms"] = serde_json::json!(build_start.elapsed().as_secs_f64() * 1000.0);
        let ser_started = Instant::now();
        let snapshot_bytes = raw_engine.serialize();
        let snapshot_serialize_ms = ser_started.elapsed().as_secs_f64() * 1000.0;
        let snapshot_len = snapshot_bytes.len();
        drop(raw_engine);

        let deser_before = sample_memory();
        let deser_started = Instant::now();
        let mut restored = Engine::default();
        restored
            .deserialize(&snapshot_bytes)
            .expect("snapshot deserialize failed");
        let snapshot_deserialize_ms = deser_started.elapsed().as_secs_f64() * 1000.0;
        let deser_after = sample_memory();
        black_box(&restored);
        let deser_private_delta = deser_after.private_bytes as i64 - deser_before.private_bytes as i64;
        drop(restored);
        drop(snapshot_bytes);

        if let Some(obj) = out.as_object_mut() {
            obj.insert("snapshot_bytes".into(), serde_json::json!(snapshot_len));
            obj.insert(
                "snapshot_serialize_ms".into(),
                serde_json::json!(snapshot_serialize_ms),
            );
            obj.insert(
                "snapshot_deserialize_ms".into(),
                serde_json::json!(snapshot_deserialize_ms),
            );
            obj.insert(
                "snapshot_deserialize_private_delta_bytes".into(),
                serde_json::json!(deser_private_delta),
            );
            obj.insert(
                "snapshot_deserialize_peak_ws_bytes".into(),
                serde_json::json!(deser_after.peak_working_set),
            );
        }
    }

    if std::env::var("ADGOD_RULE_BENCH_COMPARE_DEBUG").as_deref() == Ok("1") {
        let (no_debug_compile_ms, no_debug_private_delta, no_debug_peak_ws) =
            compare_no_debug_compile(&dataset.loaded_texts);
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "no_debug_compile_ms".into(),
                serde_json::json!(no_debug_compile_ms),
            );
            obj.insert(
                "no_debug_private_delta_bytes".into(),
                serde_json::json!(no_debug_private_delta),
            );
            obj.insert(
                "no_debug_peak_ws_bytes".into(),
                serde_json::json!(no_debug_peak_ws),
            );
        }
    }

    let _ = fs::remove_dir_all(&dataset.tmp_dir);
    println!("{out}");
}

fn run_synthetic_benchmark(requests: usize) {
    let count = std::env::var("ADGOD_RULE_BENCH_COUNT")
        .unwrap_or_else(|_| "100000".into())
        .parse::<usize>()
        .expect("invalid ADGOD_RULE_BENCH_COUNT");
    assert!((2..=500_000).contains(&count), "expected 2..=500000 rules");
    let mut settings = AppSettings::default();
    settings.ad_blocker.subscriptions.clear();
    settings.ad_blocker.user_rules = (0..count)
        .map(|i| UserRuleEntry {
            id: i.to_string(),
            rule: format!("||ad{i}.example.test^"),
            enabled: true,
            comment: None,
        })
        .collect();

    let mem_before = sample_memory();
    let started = Instant::now();
    let engine = AdblockManager::new_fast(&settings);
    let compile = started.elapsed();
    let mem_after = sample_memory();

    eprintln!("Compiled {count} synthetic rules in {compile:?}");
    assert_eq!(engine.total_rules(), count);

    let queries: Vec<_> = (0..requests)
        .map(|i| {
            let blocked = i % 2 == 0;
            let prefix = if blocked { "ad" } else { "ok" };
            let host = format!("{prefix}{}.example.test", i * count / requests);
            let url = format!("https://{host}/script.js");
            (host, url, blocked)
        })
        .collect();
    let check = |host: &str, url: &str| {
        engine.check_request(
            url,
            "https://page.example.test/",
            "script",
            "GET",
            "page.example.test",
            host,
        )
    };
    for (host, url, _) in queries.iter().take(1000) {
        black_box(check(host, url));
    }
    let started = Instant::now();
    for (host, url, blocked) in &queries {
        assert_eq!(
            check(host, url).blocked,
            *blocked,
            "unexpected result for {host}"
        );
    }
    let elapsed = started.elapsed();
    let mut samples = Vec::with_capacity(requests);
    for (host, url, _) in &queries {
        let sample_started = Instant::now();
        let result = check(host, url);
        samples.push(sample_started.elapsed().as_nanos());
        black_box(result);
    }
    samples.sort_unstable();
    let _ = Path::new(".");
    println!(
        "{}",
        serde_json::json!({
            "mode": "synthetic",
            "rules": count,
            "requests_per_pass": requests,
            "compile_ms": compile.as_secs_f64() * 1000.0,
            "match_ms": elapsed.as_secs_f64() * 1000.0,
            "qps": requests as f64 / elapsed.as_secs_f64(),
            "p50_ns": percentile(&samples, 50),
            "p95_ns": percentile(&samples, 95),
            "p99_ns": percentile(&samples, 99),
            "before_ws_bytes": mem_before.working_set,
            "after_ws_bytes": mem_after.working_set,
            "ws_delta_bytes": mem_after.working_set as i64 - mem_before.working_set as i64,
            "before_private_bytes": mem_before.private_bytes,
            "after_private_bytes": mem_after.private_bytes,
            "private_delta_bytes": mem_after.private_bytes as i64 - mem_before.private_bytes as i64,
            "peak_ws_bytes": mem_after.peak_working_set,
        })
    );
}

fn main() {
    // `cargo test --all-targets` also executes harness-free targets.
    if !std::env::args().any(|arg| arg == "--bench") {
        return;
    }
    let requests = std::env::var("ADGOD_RULE_BENCH_REQUESTS")
        .ok()
        .map(|v| v.parse::<usize>().expect("invalid ADGOD_RULE_BENCH_REQUESTS"))
        .unwrap_or(100_000);
    assert!(requests >= 1000, "expected >= 1000 requests");

    if let Some(files) = collect_real_files() {
        run_real_benchmark(&files, requests);
    } else {
        run_synthetic_benchmark(requests);
    }
}
