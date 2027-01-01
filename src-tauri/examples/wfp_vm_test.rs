use adgod_lib::system::win_wfp::{WfpController, WfpDesiredState};
use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("--smoke");

    let ctrl = WfpController::new();
    let desired = WfpDesiredState {
        block_quic: true,
        block_dns_bypass: false,
        blocked_app_paths: Vec::new(),
    };

    match mode {
        "--smoke" => {
            let status = ctrl.sync(desired).expect("WFP dynamic session sync failed");
            assert!(status.active, "WFP session did not become active");
            assert!(status.block_quic_active, "QUIC block flag not active");
            assert!(
                status.rule_count >= 10,
                "Expected at least 10 WFP rules, got {}",
                status.rule_count
            );
            ctrl.stop();
            assert!(!ctrl.status().active, "WFP session still active after stop");
            println!("PASS smoke rules={}", status.rule_count);
        }
        "--hold" => {
            let status = ctrl.sync(desired).expect("WFP dynamic session sync failed");
            assert!(status.active, "WFP session did not become active");
            println!("READY rules={}", status.rule_count);
            let _ = std::io::stdout().flush();
            loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        }
        other => {
            eprintln!("Usage: wfp_vm_test [--smoke | --hold] (got: {other})");
            std::process::exit(2);
        }
    }
}
