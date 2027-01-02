pub mod app_update;
pub mod commands;
pub mod config;
pub mod dns;
pub mod engine;
pub mod proxy;
pub mod self_check;
pub mod state;
pub mod system;
pub mod telemetry;

use state::AppState;
use std::time::Duration;
use system::{win_proxy, win_window};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};

const TRAY_ACTIVE_PNG: &[u8] = include_bytes!("../icons/tray_active.png");
const TRAY_PAUSED_PNG: &[u8] = include_bytes!("../icons/tray_paused.png");

pub fn update_tray_visual(app: &AppHandle, protection_on: bool) {
    if let Some(tray) = app.tray_by_id("adgod-tray") {
        let png = if protection_on {
            TRAY_ACTIVE_PNG
        } else {
            TRAY_PAUSED_PNG
        };
        if let Ok(img) = Image::from_bytes(png) {
            let _ = tray.set_icon(Some(img));
        }
        let tip = if protection_on {
            "AdGod — 保护已开启"
        } else {
            "AdGod — 已暂停"
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

#[expect(
    deprecated,
    reason = "rcgen 0.13 x509-parser requires ring; unify TLS on ring to avoid compiling both ring and aws-lc-rs"
)]
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--proxy-guard")) {
        win_proxy::run_guard();
        return;
    }
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--uninstall-cleanup")) {
        let purge = std::env::args_os().nth(2).is_some_and(|arg| arg == "--purge");
        if let Err(err) = system::uninstall::cleanup(purge) {
            eprintln!("AdGod uninstall: {err}");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(windows)]
    if let Some(pid) = system::win_elevation::parse_wait_pid_from_args() {
        system::win_elevation::wait_for_process_exit(pid, Duration::from_secs(10));
    }
    // Install the rustls ring provider before any TLS operation.
    install_crypto_provider();

    let _ = tracing_subscriber::fmt()
        .with_env_filter("adgod_lib=info,warn")
        .try_init();

    let app_state = match AppState::init() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("AdGod failed to initialize state: {e}");
            panic!("{e}");
        }
    };

    let state_for_setup = app_state.clone();
    let state_for_exit = app_state.clone();

    #[cfg(windows)]
    let _network_watcher = system::network_change::Watcher::register();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(app_state)
        .setup(move |app| {
            proxy::assistant::register_app_handle(app.handle().clone());
            // Only the primary instance may recover a previous session.
            win_proxy::recover_stale_proxy_on_startup(&state_for_setup.data_dir);
            state_for_setup.reconcile_system_dns();
            // 1. Setup Windows 11 Mica & DWM rounded corners
            if let Some(win) = app.get_webview_window("main") {
                let settings = state_for_setup.snapshot_settings();
                let dark_opt = match settings.general.theme {
                    config::models::ThemeMode::Dark => Some(true),
                    config::models::ThemeMode::Light => Some(false),
                    config::models::ThemeMode::System => None,
                };
                win_window::apply_window_effects(&win, dark_opt);
                if settings.general.start_minimized {
                    let _ = win.hide();
                }
            }

            // 2. Setup System Tray
            let open_item = MenuItem::with_id(app, "open", "打开 AdGod", true, None::<&str>)?;
            let toggle_item = MenuItem::with_id(app, "toggle", "切换全局保护", true, None::<&str>)?;
            let log_item = MenuItem::with_id(app, "log", "实时过滤日志", true, None::<&str>)?;
            let update_item = MenuItem::with_id(app, "update", "检查规则更新", true, None::<&str>)?;
            let sep = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "退出 AdGod", true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &open_item,
                    &toggle_item,
                    &log_item,
                    &update_item,
                    &sep,
                    &quit_item,
                ],
            )?;

            let init_cfg = state_for_setup.snapshot_settings();
            let initial_enabled = init_cfg.protection_enabled;
            let initial_png = if initial_enabled {
                TRAY_ACTIVE_PNG
            } else {
                TRAY_PAUSED_PNG
            };
            let tray_icon = Image::from_bytes(initial_png)?;

            let _tray = TrayIconBuilder::with_id("adgod-tray")
                .icon(tray_icon)
                .tooltip(if initial_enabled {
                    "AdGod — 保护已开启"
                } else {
                    "AdGod — 已暂停"
                })
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                })
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => show_main_window(app),
                    "log" => {
                        show_main_window(app);
                        let _ = app.emit("navigate", "filtering-log");
                    }
                    "toggle" => {
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let st = app_handle.state::<AppState>();
                            let next_on = !st.snapshot_settings().protection_enabled;
                            if let Err(err) =
                                commands::toggle_protection_shared(&app_handle, st.inner(), next_on)
                                    .await
                            {
                                tracing::error!("Tray toggle failed: {err}");
                            }
                        });
                    }
                    "update" => {
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let st = app_handle.state::<AppState>();
                            match commands::refresh_all_filters_shared(st.inner(), false, true)
                                .await
                            {
                                Ok(summary) => {
                                    tracing::info!(
                                        "Tray filter update finished: {}/{} succeeded (threats={})",
                                        summary.succeeded,
                                        summary.attempted,
                                        summary.threat_updated
                                    );
                                    let _ = app_handle.emit("filters-updated", true);
                                }
                                Err(err) => {
                                    tracing::warn!("Tray filter update failed: {err}");
                                }
                            }
                        });
                    }
                    "quit" => {
                        let st = app.state::<AppState>();
                        st.wfp.stop();
                        st.stats_db.flush_pending_force();
                        let _ = win_proxy::restore_system_proxy(&st.data_dir);
                        app.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            // 3. Compile downloaded external filter lists in background right after window opens
            state_for_setup.spawn_background_adblock_load(Some(app.handle().clone()));

            // 4. Start local HTTP/HTTPS proxy & local DNS server on startup
            let startup_state = state_for_setup.clone();
            tauri::async_runtime::spawn(async move {
                let cfg = startup_state.snapshot_settings();
                if cfg.dns.enabled {
                    startup_state.dns.start_listener(cfg.dns.listen_port).await;
                }
                match startup_state
                    .proxy
                    .ensure_started(cfg.network.proxy_host.clone(), cfg.network.proxy_port)
                    .await
                {
                    Ok(()) => {
                        if cfg.protection_enabled && cfg.network.manage_system_proxy {
                            if let Err(err) = win_proxy::enable_system_proxy(
                                &startup_state.data_dir,
                                &cfg.network.proxy_host,
                                cfg.network.proxy_port,
                            ) {
                                tracing::error!("System proxy takeover failed: {err}");
                            }
                        }
                    }
                    Err(err) => {
                        tracing::error!("Startup proxy bind failed: {err}");
                    }
                }
                // Initial anti-conflict local upstream proxy probe (detects Clash/FlClash/v2rayN even in non-system-proxy mode)
                // Run BEFORE initial WFP sync so the upstream proxy process is immediately exempted.
                if cfg.outbound_proxy.auto_chain
                    && cfg.outbound_proxy.manual_proxy.trim().is_empty()
                {
                    let detected = proxy::outbound::detect_running_local_proxy(
                        &startup_state.data_dir,
                        &cfg.network.proxy_host,
                        cfg.network.proxy_port,
                    )
                    .await;
                    startup_state.update_detected_proxy_runtime(detected);
                }
                let st_wfp = startup_state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = st_wfp.sync_wfp() {
                        tracing::warn!("Startup WFP sync skipped: {err}");
                    }
                })
                .await;
            });

            // 5. Anti-conflict upstream proxy watcher (every 5s, read-only against Windows registry)
            let watch_state = state_for_setup.clone();
            let app_watch = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let mut last_sys_proxy = system::win_proxy::get_active_proxy_server();
                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    #[cfg(windows)]
                    if system::network_change::take_change() {
                        dns::upstream::reset_doh_clients();
                        watch_state.dns.clear_cache();
                        watch_state.proxy_ctx.rebuild_upstream_proxy(&watch_state.snapshot_settings());
                        let _ = app_watch.emit("settings-synced", true);
                    }
                    let cur_sys_proxy = system::win_proxy::get_active_proxy_server();
                    let sys_proxy_changed = cur_sys_proxy != last_sys_proxy;
                    if sys_proxy_changed {
                        last_sys_proxy = cur_sys_proxy;
                    }
                    let cfg = watch_state.snapshot_settings();
                    let prev_exempted = watch_state.wfp.status().exempted_proxy_paths;
                    let proxy_changed = if cfg.outbound_proxy.auto_chain
                        && cfg.outbound_proxy.manual_proxy.trim().is_empty()
                    {
                        // Windows may select another proxy while the old one remains online.
                        let next = proxy::outbound::detect_running_local_proxy(
                            &watch_state.data_dir,
                            &cfg.network.proxy_host,
                            cfg.network.proxy_port,
                        )
                        .await;
                        watch_state.update_detected_proxy_runtime(next)
                    } else {
                        false
                    };
                    if proxy_changed || watch_state.wfp.status().active {
                        let st_wfp = watch_state.clone();
                        let wfp_changed = tokio::task::spawn_blocking(move || {
                            st_wfp
                                .sync_wfp()
                                .map(|st| st.exempted_proxy_paths != prev_exempted)
                                .unwrap_or(false)
                        })
                        .await
                        .unwrap_or(false);
                        if proxy_changed || wfp_changed || sys_proxy_changed {
                            let _ = app_watch.emit("settings-synced", true);
                        }
                    } else if sys_proxy_changed {
                        let _ = app_watch.emit("settings-synced", true);
                    }
                }
            });

            let maintenance = state_for_setup.stats_db.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    let db = maintenance.clone();
                    if let Err(err) = tokio::task::spawn_blocking(move || {
                        if let Err(err) = db.compact_history() {
                            tracing::warn!("Statistics maintenance failed: {err}");
                        }
                    }).await {
                        tracing::warn!("Statistics maintenance task failed: {err}");
                    }
                    tokio::time::sleep(Duration::from_secs(3600)).await;
                }
            });

            // Background auto-update scheduler for filter subscriptions & threat feed
            let auto_state = state_for_setup.clone();
            let app_auto = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                let mut retry_after: Option<std::time::Instant> = None;
                loop {
                    let should_check = retry_after.is_none_or(|at| at <= std::time::Instant::now());
                    if should_check {
                        let cfg = auto_state.snapshot_settings();
                        if engine::filter_updater::is_auto_update_due(&cfg, chrono::Utc::now()) {
                            match commands::refresh_all_filters_shared(&auto_state, true, true)
                                .await
                            {
                                Ok(summary) => {
                                    if summary.succeeded > 0 || summary.threat_updated {
                                        let _ = app_auto.emit("settings-synced", true);
                                    }
                                    if summary.attempted > summary.succeeded {
                                        retry_after = Some(
                                            std::time::Instant::now() + Duration::from_secs(3600),
                                        );
                                    } else {
                                        retry_after = None;
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!("Background filter auto-update failed: {err}");
                                    retry_after = Some(
                                        std::time::Instant::now() + Duration::from_secs(3600),
                                    );
                                }
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(15 * 60)).await;
                }
            });

            // 4. Batched filtering log & stats emitter (every 150ms)
            let app_emit = app.handle().clone();
            let log_bus = state_for_setup.log_bus.clone();
            let stats_db = state_for_setup.stats_db.clone();
            tauri::async_runtime::spawn(async move {
                let mut tick_count: u64 = 0;
                let mut last_stats_revision = 0;
                let mut last_stats_key: Option<(u64, i64)> = None;
                loop {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    let batch = log_bus.drain_pending();
                    if !batch.is_empty() {
                        let _ = app_emit.emit("filtering-log-batch", &batch);
                    }
                    // Schedule background flush for low-volume traffic without blocking Tokio workers.
                    stats_db.trigger_flush();
                    tick_count += 1;
                    let stats_revision = stats_db.revision();
                    let current_hour = chrono::Utc::now().timestamp() / 3600;
                    if tick_count.is_multiple_of(14) && (stats_revision != last_stats_revision || last_stats_key.is_none_or(|(_, hour)| hour != current_hour)) {
                        let db = stats_db.clone();
                        if let Ok(stats) = tokio::task::spawn_blocking(move || db.query_bundle("24h")).await {
                            let _ = app_emit.emit("stats-tick", &stats);
                        }
                        last_stats_revision = stats_revision;
                        last_stats_key = Some((stats_db.data_version(), current_hour));
                    }
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let st = window.app_handle().state::<AppState>();
                if st.snapshot_settings().general.close_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_dashboard_state,
            commands::toggle_protection,
            commands::update_settings,
            commands::set_window_theme,
            commands::emergency_reset_proxy,
            commands::toggle_subscription,
            commands::add_subscription,
            commands::remove_subscription,
            commands::update_single_filter,
            commands::update_all_filters,
            commands::save_user_rules,
            commands::add_quick_rule,
            commands::save_allowlist,
            commands::set_ad_blocker_enabled,
            commands::update_stealth_settings,
            commands::update_browsing_security,
            commands::update_threat_list,
            commands::get_temp_bypasses,
            commands::remove_temp_bypass,
            commands::update_dns_settings,
            commands::test_dns_latency,
            commands::add_custom_dns_server,
            commands::clear_dns_cache,
            commands::get_dns_status,
            commands::apply_system_dns_port53,
            commands::restore_system_dns,
            commands::get_cert_status,
            commands::install_root_ca,
            commands::uninstall_root_ca,
            commands::regenerate_root_ca,
            commands::export_root_ca,
            commands::update_network_settings,
            commands::set_firefox_enterprise_roots,
            commands::clear_pinned_bypass,
            commands::get_managed_apps,
            commands::update_app_filtering,
            commands::remove_managed_app,
            commands::get_extensions,
            commands::toggle_extension,
            commands::save_extension,
            commands::install_extension_url,
            commands::delete_extension,
            commands::get_filtering_logs,
            commands::clear_filtering_logs,
            commands::get_statistics,
            commands::clear_statistics,
            commands::update_outbound_proxy,
            commands::detect_local_proxy,
            commands::test_upstream_proxy,
            commands::get_proxy_auth_status,
            commands::save_proxy_credentials,
            commands::clear_proxy_credentials,
            commands::check_app_update,
            commands::run_self_check,
            commands::get_coexistence_guide,
            commands::get_rule_explain,
            commands::export_config_backup,
            commands::import_config_backup,
            commands::reclaim_system_proxy,
            commands::scan_bypassing_apps,
            commands::get_pending_assistant_actions,
            commands::resolve_assistant_action,
            commands::export_diagnostics,
            commands::restart_as_admin,
        ])
        .build(tauri::generate_context!())
        .expect("error while building AdGod application");

    app.run(move |_handle, event| {
        if let RunEvent::Exit = event {
            state_for_exit.wfp.stop();
            state_for_exit.proxy.stop();
            let _ = win_proxy::restore_system_proxy(&state_for_exit.data_dir);
            state_for_exit.reconcile_system_dns();
            state_for_exit.dns.stop_listener();
            state_for_exit.stats_db.flush_pending_force();
        }
    });
}
