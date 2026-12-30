use adgod_lib::config::models::{AppSettings, UserRuleEntry};
use adgod_lib::engine::adblock_engine::AdblockManager;
use std::hint::black_box;
use std::time::Instant;

fn percentile(sorted: &[u128], p: usize) -> u128 {
    sorted[(sorted.len() * p).div_ceil(100) - 1]
}

fn main() {
    // `cargo test --all-targets` also executes harness-free targets.
    if !std::env::args().any(|arg| arg == "--bench") {
        return;
    }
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

    let started = Instant::now();
    let engine = AdblockManager::new_fast(&settings);
    let compile = started.elapsed();
    eprintln!("Compiled {count} rules in {compile:?}");
    assert_eq!(engine.total_rules(), count);

    const REQUESTS: usize = 100_000;
    let queries: Vec<_> = (0..REQUESTS)
        .map(|i| {
            let blocked = i % 2 == 0;
            let prefix = if blocked { "ad" } else { "ok" };
            let host = format!("{prefix}{}.example.test", i * count / REQUESTS);
            let url = format!("https://{host}/script.js");
            (host, url, blocked)
        })
        .collect();
    let check = |host: &str, url: &str| {
        engine.check_request(url, "https://page.example.test/", "script", "GET", "page.example.test", host)
    };
    for (host, url, _) in queries.iter().take(1000) {
        black_box(check(host, url));
    }
    let started = Instant::now();
    for (host, url, blocked) in &queries {
        assert_eq!(check(host, url).blocked, *blocked, "unexpected result for {host}");
    }
    let elapsed = started.elapsed();
    let mut samples = Vec::with_capacity(REQUESTS);
    for (host, url, _) in &queries {
        let sample_started = Instant::now();
        let result = check(host, url);
        samples.push(sample_started.elapsed().as_nanos());
        black_box(result);
    }
    samples.sort_unstable();
    println!("{}", serde_json::json!({
        "rules": count, "requests_per_pass": REQUESTS,
        "compile_ms": compile.as_secs_f64() * 1000.0,
        "match_ms": elapsed.as_secs_f64() * 1000.0,
        "qps": REQUESTS as f64 / elapsed.as_secs_f64(),
        "p50_ns": percentile(&samples, 50), "p95_ns": percentile(&samples, 95),
        "p99_ns": percentile(&samples, 99),
    }));
}
