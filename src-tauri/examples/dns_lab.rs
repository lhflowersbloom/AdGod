//! Destructive integration fixture: run only inside the disposable Hyper-V lab.
#[cfg(windows)]
#[tokio::main]
async fn main() {
    use adgod_lib::system::{win_dns, win_proxy};
    assert_eq!(std::env::var("COMPUTERNAME").as_deref(), Ok("ADGOD-TEST"));
    assert_eq!(std::env::var("USERNAME").as_deref(), Ok("AdGodLab"));
    let mode = std::env::args().nth(1).unwrap();
    if mode == "--proxy-guard" {
        win_proxy::run_guard();
        return;
    }
    assert!(matches!(
        mode.as_str(),
        "--lab-apply" | "--lab-recover" | "--lab-conflict"
    ));
    let state = adgod_lib::state::AppState::init().unwrap();
    if mode == "--lab-recover" {
        state.reconcile_system_dns();
        assert!(!state.snapshot_settings().dns.system_dns_port53);
        assert!(!state.data_dir.join("dns_backup.json").exists());
        return;
    }
    assert!(!state.data_dir.join("dns_backup.json").exists());
    if mode == "--lab-conflict" {
        let _occupied = std::net::TcpListener::bind("[::1]:53").unwrap();
        assert!(state.dns.try_start_listener(53).await.is_err());
        assert_eq!(state.dns.listening_port(), None);
        return;
    }
    state.dns.try_start_listener(53).await.unwrap();
    assert_eq!(state.dns.listening_port(), Some(53));
    win_dns::set_system_dns_localhost(&state.data_dir).unwrap();
    let mut cfg = state.snapshot_settings();
    cfg.dns.system_dns_port53 = true;
    cfg.dns.listen_port = 53;
    state.save_light(cfg, false).unwrap();
    std::fs::write(state.data_dir.join("lab.ready"), b"ready").unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    state.reconcile_system_dns();
}

#[cfg(not(windows))]
fn main() {}
