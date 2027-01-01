use adgod_lib::config::models::AppSettings;
use adgod_lib::system::win_elevation::is_elevated;
use adgod_lib::system::win_wfp::{
    resolve_upstream_proxy_exe_paths, WfpController, WfpDesiredState,
};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut mode = "--smoke".to_string();
    let mut permit_port: Option<u16> = None;
    let mut block_apps: Vec<String> = Vec::new();
    let mut block_quic = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--smoke" | "--hold" => {
                mode = args[i].clone();
            }
            "--no-quic" => {
                block_quic = false;
            }
            "--permit-port" => {
                i += 1;
                let raw = args.get(i).unwrap_or_else(|| {
                    eprintln!("Missing value for --permit-port");
                    std::process::exit(2);
                });
                let port = raw.parse::<u16>().unwrap_or_else(|_| {
                    eprintln!("Invalid port for --permit-port: {raw}");
                    std::process::exit(2);
                });
                permit_port = Some(port);
            }
            "--block-app" => {
                i += 1;
                let path = args.get(i).unwrap_or_else(|| {
                    eprintln!("Missing value for --block-app");
                    std::process::exit(2);
                });
                block_apps.push(path.clone());
            }
            other => {
                eprintln!(
                    "Usage: wfp_vm_test [--smoke | --hold] [--permit-port <port>] [--block-app <path>]... [--no-quic] (got: {other})"
                );
                std::process::exit(2);
            }
        }
        i += 1;
    }

    let permitted_app_paths = if let Some(port) = permit_port {
        let mut cfg = AppSettings::default();
        cfg.outbound_proxy.auto_chain = true;
        cfg.outbound_proxy.auto_detected_proxy = Some(format!("http://127.0.0.1:{port}"));
        resolve_upstream_proxy_exe_paths(&cfg)
    } else {
        Vec::new()
    };

    let elevated = is_elevated();
    let ctrl = WfpController::new();
    let desired = WfpDesiredState {
        block_quic,
        block_dns_bypass: false,
        blocked_app_paths: block_apps,
        permitted_app_paths,
    };

    match mode.as_str() {
        "--smoke" => {
            let status = ctrl.sync(desired).expect("WFP dynamic session sync failed");
            assert!(status.active, "WFP session did not become active");
            if block_quic {
                assert!(status.block_quic_active, "QUIC block flag not active");
            }
            assert!(
                status.rule_count >= 4,
                "Expected at least 4 WFP rules, got {}",
                status.rule_count
            );
            ctrl.stop();
            assert!(!ctrl.status().active, "WFP session still active after stop");
            println!(
                "PASS smoke elevated={elevated} rules={} exempted={} blocked={}",
                status.rule_count,
                status.exempted_proxy_paths.len(),
                status.blocked_app_count
            );
        }
        "--hold" => {
            let status = ctrl.sync(desired).expect("WFP dynamic session sync failed");
            assert!(status.active, "WFP session did not become active");
            println!(
                "READY elevated={elevated} rules={} exempted={} blocked={}",
                status.rule_count,
                status.exempted_proxy_paths.join(";"),
                status.blocked_app_count
            );
            let _ = std::io::stdout().flush();
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
        other => {
            eprintln!("Unknown mode: {other}");
            std::process::exit(2);
        }
    }
}
