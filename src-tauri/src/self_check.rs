//! One-click self check and application coexistence guidance.
//!
//! These reports are intentionally readable by end users and never include
//! secrets (proxy passwords, CA private keys, etc.).

use crate::commands::detect_proxy_hijack;
use crate::config::models::AppSettings;
use crate::proxy::outbound::{detect_running_local_proxy, resolve_active_target};
use crate::proxy::process_lookup::{scan_bypassing_tcp_apps, BypassingAppInfo};
use crate::state::AppState;
use crate::system::{win_dns, win_proxy};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfCheckItem {
    pub id: String,
    pub title: String,
    /// ok | warn | error | skipped
    pub status: String,
    pub detail: String,
    pub suggestion: Option<String>,
    /// Optional frontend action id: restartAdmin | installCa | reclaimProxy | openNetwork | scanApps | exportDiagnostics
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfCheckReport {
    pub generated_at: String,
    /// ok | warn | error
    pub overall: String,
    pub ok_count: usize,
    pub warn_count: usize,
    pub error_count: usize,
    pub skipped_count: usize,
    pub items: Vec<SelfCheckItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoexistenceBypassApp {
    pub exe_name: String,
    pub exe_path: String,
    pub connection_count: usize,
    pub uses_fake_ip_tun: bool,
    pub sample_remotes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoexistenceStep {
    pub id: String,
    /// ok | info | warn | action
    pub status: String,
    pub title: String,
    pub detail: String,
    /// Optional frontend action id: reclaimProxy | openNetwork | scanApps
    pub action: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoexistenceGuide {
    pub generated_at: String,
    pub detected_local_proxy: Option<String>,
    pub active_chain_label: Option<String>,
    pub manual_proxy: String,
    pub auto_chain: bool,
    pub system_proxy_hijacked_by: Option<String>,
    pub wfp_active: bool,
    pub bypass_apps: Vec<CoexistenceBypassApp>,
    pub steps: Vec<CoexistenceStep>,
}

fn tcp_reachable(host: &str, port: u16, timeout: Duration) -> bool {
    let host = host.trim();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let Ok(addrs) = (host.as_str(), port).to_socket_addrs() else {
        return false;
    };
    addrs
        .into_iter()
        .take(2)
        .any(|addr| TcpStream::connect_timeout(&addr, timeout).is_ok())
}

fn push_item(
    items: &mut Vec<SelfCheckItem>,
    id: &str,
    title: &str,
    status: &str,
    detail: impl Into<String>,
    suggestion: Option<&str>,
    action: Option<&str>,
) {
    items.push(SelfCheckItem {
        id: id.to_string(),
        title: title.to_string(),
        status: status.to_string(),
        detail: detail.into(),
        suggestion: suggestion.map(str::to_string),
        action: action.map(str::to_string),
    });
}

pub fn build_self_check(st: &AppState) -> SelfCheckReport {
    let cfg = st.snapshot_settings();
    let mut items = Vec::new();

    // 1. Administrator privileges
    let elevated = win_dns::is_elevated();
    if elevated {
        push_item(
            &mut items,
            "privilege",
            "管理员权限",
            "ok",
            "当前以管理员身份运行，WFP 与 53 端口 DNS 接管可用。",
            None,
            None,
        );
    } else {
        push_item(
            &mut items,
            "privilege",
            "管理员权限",
            "warn",
            "当前未以管理员身份运行，无法启用 WFP（QUIC/DNS 绕过拦截与按应用断网）及 53 端口系统 DNS 接管。",
            Some("如需完整防护，请以管理员身份重启 AdGod。"),
            Some("restartAdmin"),
        );
    }

    // 2. Data directory writable
    let probe = st.data_dir.join(format!(".selfcheck-{}.tmp", uuid::Uuid::new_v4()));
    match std::fs::write(&probe, b"ok").and_then(|_| std::fs::remove_file(&probe)) {
        Ok(()) => push_item(
            &mut items,
            "data_dir",
            "数据目录可写",
            "ok",
            format!("配置与统计可正常写入：{}", st.data_dir.display()),
            None,
            None,
        ),
        Err(err) => push_item(
            &mut items,
            "data_dir",
            "数据目录可写",
            "error",
            format!("无法写入数据目录：{err}"),
            Some("请检查磁盘空间、目录权限或安全软件是否拦截了 AdGod 写入。"),
            Some("openNetwork"),
        ),
    }

    // 3. Protection switch
    if !cfg.protection_enabled {
        push_item(
            &mut items,
            "protection",
            "全局防护开关",
            "skipped",
            "全局防护当前处于暂停状态；以下部分网络检查按暂停状态跳过。",
            Some("需要拦截广告或接管网络时，请在首页开启防护。"),
            None,
        );
    } else {
        push_item(
            &mut items,
            "protection",
            "全局防护开关",
            "ok",
            "全局防护已开启。",
            None,
            None,
        );
    }

    // 4. System proxy
    let active_system_proxy = win_proxy::get_active_proxy_server();
    let hijacked = detect_proxy_hijack(&cfg, active_system_proxy.as_deref());
    if !cfg.protection_enabled || !cfg.network.manage_system_proxy {
        push_item(
            &mut items,
            "system_proxy",
            "系统代理接管",
            "skipped",
            if !cfg.protection_enabled {
                "防护已暂停，不检查系统代理。".to_string()
            } else {
                "已关闭“自动管理系统代理”，由其他代理工具接管。".to_string()
            },
            None,
            None,
        );
    } else if let Some(other) = hijacked.as_deref() {
        if other == "disabled" {
            push_item(
                &mut items,
                "system_proxy",
                "系统代理接管",
                "error",
                "防护已开启，但 Windows 系统代理当前被关闭。",
                Some("点击“一键夺回”重新将系统代理指向 AdGod。"),
                Some("reclaimProxy"),
            );
        } else {
            push_item(
                &mut items,
                "system_proxy",
                "系统代理接管",
                "warn",
                format!("系统代理当前被其他程序接管：{other}"),
                Some("点击“一键夺回”把系统代理交回 AdGod，并自动串联该上游代理。"),
                Some("reclaimProxy"),
            );
        }
    } else {
        push_item(
            &mut items,
            "system_proxy",
            "系统代理接管",
            "ok",
            format!(
                "系统代理已指向 AdGod（{}:{}）。",
                cfg.network.proxy_host, cfg.network.proxy_port
            ),
            None,
            None,
        );
    }

    // 5. Local proxy listener
    if cfg.protection_enabled {
        if tcp_reachable(&cfg.network.proxy_host, cfg.network.proxy_port, Duration::from_millis(400)) {
            push_item(
                &mut items,
                "proxy_listener",
                "本地代理监听",
                "ok",
                format!(
                    "{}:{} 端口正在监听。",
                    cfg.network.proxy_host, cfg.network.proxy_port
                ),
                None,
                None,
            );
        } else {
            push_item(
                &mut items,
                "proxy_listener",
                "本地代理监听",
                "error",
                format!(
                    "无法连接本地代理 {}:{}。",
                    cfg.network.proxy_host, cfg.network.proxy_port
                ),
                Some("尝试重启 AdGod，或点击“一键夺回”重新拉起代理与系统代理。"),
                Some("reclaimProxy"),
            );
        }
    } else {
        push_item(
            &mut items,
            "proxy_listener",
            "本地代理监听",
            "skipped",
            "防护已暂停，不检查代理端口。",
            None,
            None,
        );
    }

    // 6. Root CA
    let cert = st.ca.status();
    if !cert.exists {
        push_item(
            &mut items,
            "certificate",
            "HTTPS 根证书",
            "error",
            "未找到 AdGod 根证书，HTTPS 解密功能无法使用。",
            Some("重新生成并安装根证书后，浏览器才能信任 HTTPS 过滤。"),
            Some("installCa"),
        );
    } else if !cert.installed {
        push_item(
            &mut items,
            "certificate",
            "HTTPS 根证书",
            "warn",
            format!(
                "根证书已生成（{}），但尚未安装到当前用户的受信任根证书存储。",
                cert.common_name
            ),
            Some("安装根证书后 HTTPS 拦截才能生效；Firefox 还需开启企业根证书支持。"),
            Some("installCa"),
        );
    } else {
        push_item(
            &mut items,
            "certificate",
            "HTTPS 根证书",
            "ok",
            format!("根证书已安装并被系统信任：{}", cert.common_name),
            None,
            None,
        );
    }

    // 7. DNS
    let dns_port = st.dns.listening_port();
    let dns_backup_present = st.data_dir.join("dns_backup.json").exists();
    if !cfg.dns.enabled {
        push_item(
            &mut items,
            "dns",
            "DNS 过滤",
            "skipped",
            "DNS 保护未启用，请求直接访问上游 DNS。",
            None,
            None,
        );
    } else if let Some(port) = dns_port {
        let mode = if cfg.dns.system_dns_port53 {
            "已接管系统 DNS（端口 53）"
        } else {
            "监听端口"
        };
        if cfg.dns.system_dns_port53 && port != 53 {
            push_item(
                &mut items,
                "dns",
                "DNS 过滤",
                "warn",
                format!("配置要求接管 53 端口，但实际监听端口为 {port}。"),
                Some("请以管理员身份重启，或在网络设置中重新应用系统 DNS 接管。"),
                Some("openNetwork"),
            );
        } else {
            push_item(
                &mut items,
                "dns",
                "DNS 过滤",
                "ok",
                format!(
                    "{mode} {port}，DNS 规则 {} 条，缓存命中/统计可正常读取。",
                    st.dns.rule_count()
                ),
                None,
                None,
            );
        }
    } else {
        push_item(
            &mut items,
            "dns",
            "DNS 过滤",
            "error",
            "DNS 保护已开启，但本地 DNS 监听没有运行。",
            Some("在“DNS 保护”页重新启用，或点击“一键夺回”恢复运行状态。"),
            Some("reclaimProxy"),
        );
    }
    if dns_backup_present && (!cfg.dns.system_dns_port53 || dns_port.is_none()) {
        push_item(
            &mut items,
            "dns_recovery",
            "DNS 恢复记录",
            "warn",
            "检测到遗留的 dns_backup.json，可能是上一次运行异常退出后尚未恢复系统 DNS。",
            Some("重启 AdGod 会自动恢复；如网络仍异常，请在网络设置中恢复系统 DNS。"),
            Some("openNetwork"),
        );
    }

    // 8. WFP
    let desired = crate::system::win_wfp::WfpDesiredState::from_settings(&cfg, dns_port);
    if desired.is_empty() {
        push_item(
            &mut items,
            "wfp",
            "WFP 网络过滤",
            "skipped",
            "未启用 WFP 拦截项（QUIC 阻断 / DNS 绕过拦截 / 按应用断网）或防护已暂停。",
            None,
            None,
        );
    } else {
        let wfp = st.wfp.status();
        if wfp.active {
            push_item(
                &mut items,
                "wfp",
                "WFP 网络过滤",
                "ok",
                format!(
                    "WFP 动态会话已激活：{} 条规则，QUIC 阻断 {}，DNS 绕过拦截 {}，按应用断网 {} 个。",
                    wfp.rule_count,
                    if wfp.block_quic_active { "开" } else { "关" },
                    if wfp.block_dns_bypass_active { "开" } else { "关" },
                    wfp.blocked_app_count
                ),
                None,
                None,
            );
        } else {
            push_item(
                &mut items,
                "wfp",
                "WFP 网络过滤",
                "error",
                match wfp.last_error.as_deref() {
                    Some(err) => format!("WFP 未激活：{err}"),
                    None => "WFP 过滤项已配置，但动态会话未激活。".to_string(),
                },
                Some("请确认以管理员身份运行，并检查是否有安全软件拦截 WFP 调用。"),
                Some("restartAdmin"),
            );
        }
    }

    // 9. Rule engine
    if st.is_engine_loading() {
        push_item(
            &mut items,
            "rules",
            "广告规则引擎",
            "warn",
            "规则引擎正在后台加载，过滤能力可能暂时不完整。",
            Some("稍等片刻后重新体检。"),
            None,
        );
    } else if st.adblock.total_rules() == 0 {
        push_item(
            &mut items,
            "rules",
            "广告规则引擎",
            "warn",
            "当前没有加载任何广告规则。",
            Some("在“广告拦截”页启用订阅或添加用户规则。"),
            Some("openNetwork"),
        );
    } else {
        let stats = st.adblock.rule_stats();
        push_item(
            &mut items,
            "rules",
            "广告规则引擎",
            "ok",
            format!(
                "已加载 {} 条规则（网络 {} / 元素隐藏 {} / 跳过或不支持 {}）。",
                st.adblock.total_rules(),
                stats.network_rules,
                stats.cosmetic_rules,
                stats.skipped_rules
            ),
            None,
            None,
        );
    }

    // 10. Upstream proxy
    match resolve_active_target(&cfg) {
        None => push_item(
            &mut items,
            "upstream",
            "上游代理串联",
            "ok",
            "当前未配置上游代理，直接连接目标服务器。",
            None,
            None,
        ),
        Some(target) => {
            let reachable = tcp_reachable(&target.host, target.port, Duration::from_millis(500));
            let auth_note = if target.username.is_some() {
                "（已应用保存的认证凭据）"
            } else {
                ""
            };
            if reachable {
                push_item(
                    &mut items,
                    "upstream",
                    "上游代理串联",
                    "ok",
                    format!("上游代理 {} 可连接{}。", target.label, auth_note),
                    None,
                    None,
                );
            } else {
                push_item(
                    &mut items,
                    "upstream",
                    "上游代理串联",
                    "warn",
                    format!("无法连接上游代理 {}。", target.label),
                    Some("请确认 Clash / Mihomo / v2rayN 等代理软件正在运行且端口正确；如在 AdGod 之后启动，可点击“重新检测”。"),
                    Some("openNetwork"),
                );
            }
        }
    }

    let ok_count = items.iter().filter(|i| i.status == "ok").count();
    let warn_count = items.iter().filter(|i| i.status == "warn").count();
    let error_count = items.iter().filter(|i| i.status == "error").count();
    let skipped_count = items.iter().filter(|i| i.status == "skipped").count();
    let overall = if error_count > 0 {
        "error"
    } else if warn_count > 0 {
        "warn"
    } else {
        "ok"
    };
    SelfCheckReport {
        generated_at: Utc::now().to_rfc3339(),
        overall: overall.to_string(),
        ok_count,
        warn_count,
        error_count,
        skipped_count,
        items,
    }
}

fn scan_bypassing(st: &AppState, cfg: &AppSettings) -> Vec<BypassingAppInfo> {
    let mut exempted = st.wfp.status().exempted_proxy_paths;
    exempted.extend(crate::system::win_wfp::resolve_upstream_proxy_exe_paths(cfg));
    scan_bypassing_tcp_apps(&exempted)
}

pub async fn build_coexistence_guide(st: &AppState) -> CoexistenceGuide {
    let cfg = st.snapshot_settings();
    let generated_at = Utc::now().to_rfc3339();
    let active_system_proxy = win_proxy::get_active_proxy_server();
    let hijacked = detect_proxy_hijack(&cfg, active_system_proxy.as_deref());
    let active_chain_label = resolve_active_target(&cfg).map(|t| t.label);
    let detected_local_proxy = detect_running_local_proxy(
        &st.data_dir,
        &cfg.network.proxy_host,
        cfg.network.proxy_port,
    )
    .await;
    let cfg_scan = cfg.clone();
    let st_scan = st.clone();
    let bypassing = tokio::task::spawn_blocking(move || scan_bypassing(&st_scan, &cfg_scan))
        .await
        .unwrap_or_default();
    let bypass_apps: Vec<CoexistenceBypassApp> = bypassing
        .into_iter()
        .map(|app| CoexistenceBypassApp {
            exe_name: app.exe_name,
            exe_path: app.exe_path,
            connection_count: app.active_connections,
            uses_fake_ip_tun: app.uses_fake_ip_tun,
            sample_remotes: app.sample_remotes,
        })
        .collect();

    let tun_apps: Vec<&CoexistenceBypassApp> = bypass_apps.iter().filter(|a| a.uses_fake_ip_tun).collect();
    let mut steps = Vec::new();
    let push_step = |steps: &mut Vec<CoexistenceStep>, id: &str, status: &str, title: &str, detail: String, action: Option<&str>| {
        steps.push(CoexistenceStep {
            id: id.to_string(),
            status: status.to_string(),
            title: title.to_string(),
            detail,
            action: action.map(str::to_string),
        });
    };

    if !cfg.protection_enabled {
        push_step(
            &mut steps,
            "system_proxy",
            "info",
            "全局防护已暂停",
            "开启全局防护后，AdGod 才能接管系统代理并与其它代理软件串联。".into(),
            None,
        );
    } else if let Some(other) = hijacked.as_deref() {
        let detail = if other == "disabled" {
            "系统代理当前被关闭，浏览器和其他应用可能绕过 AdGod。".to_string()
        } else {
            format!("系统代理当前指向 {other}。一键夺回后，AdGod 会把它识别为上游代理并自动串联，无需关闭其它代理软件。")
        };
        push_step(
            &mut steps,
            "system_proxy",
            "action",
            "系统代理被其他程序接管",
            detail,
            Some("reclaimProxy"),
        );
    } else {
        push_step(
            &mut steps,
            "system_proxy",
            "ok",
            "系统代理已由 AdGod 接管",
            format!("浏览器流量先进入 AdGod（{}:{}），再按规则转发。", cfg.network.proxy_host, cfg.network.proxy_port),
            None,
        );
    }

    if !cfg.outbound_proxy.manual_proxy.trim().is_empty() {
        push_step(
            &mut steps,
            "upstream",
            "ok",
            "已手动指定上游代理",
            format!("当前上游：{}。若该代理需要认证，可在“设置 → 网络”中保存用户名/密码（DPAPI 加密）。", cfg.outbound_proxy.manual_proxy),
            Some("openNetwork"),
        );
    } else if cfg.outbound_proxy.auto_chain {
        match detected_local_proxy.as_deref() {
            Some(url) => push_step(
                &mut steps,
                "upstream",
                "ok",
                "已自动串联本机代理",
                format!("检测到本机代理 {url}，AdGod 会把可代理流量转发给它，避免与 Clash / Mihomo / v2rayN 抢占代理。"),
                None,
            ),
            None => push_step(
                &mut steps,
                "upstream",
                "info",
                "未检测到本机代理",
                "自动串联已开启；当 Clash / Mihomo / v2rayN 等启动后，AdGod 会重新检测并自动接入。".into(),
                Some("openNetwork"),
            ),
        }
    } else if let Some(url) = detected_local_proxy.as_deref() {
        push_step(
            &mut steps,
            "upstream",
            "action",
            "检测到本机代理但未开启自动串联",
            format!("本机代理 {url} 正在运行，但“代理软件防冲突（自动串联）”处于关闭状态，可能与 AdGod 抢占系统代理或产生回环。"),
            Some("openNetwork"),
        );
    } else {
        push_step(
            &mut steps,
            "upstream",
            "info",
            "未启用上游串联",
            "当前直连目标服务器；如本机运行其它代理，建议在“设置 → 网络”开启自动串联。".into(),
            Some("openNetwork"),
        );
    }

    if !tun_apps.is_empty() {
        let names = tun_apps.iter().take(3).map(|a| a.exe_name.as_str()).collect::<Vec<_>>().join("、");
        push_step(
            &mut steps,
            "tun",
            "action",
            "发现 TUN / Fake-IP 直连应用",
            format!("{} 个应用正在通过 TUN/Fake-IP（198.18.0.0/15）直连，例如 {names}。这类流量通常不经过 Windows 系统代理，AdGod 无法直接过滤。可在下方扫描结果中查看详情并加入应用管理，或在这些应用内关闭 TUN 模式。", tun_apps.len()),
            Some("scanApps"),
        );
    } else if !bypass_apps.is_empty() {
        let names = bypass_apps.iter().take(3).map(|a| a.exe_name.as_str()).collect::<Vec<_>>().join("、");
        push_step(
            &mut steps,
            "bypass",
            "info",
            "发现绕过系统代理的连接",
            format!("扫描到 {} 个应用有未经过 AdGod 的外连（如 {names}）。这些应用可能使用 TUN、自建代理或硬编码网络；可查看扫描结果并决定是否纳管。", bypass_apps.len()),
            Some("scanApps"),
        );
    } else {
        push_step(
            &mut steps,
            "bypass",
            "ok",
            "未发现明显的 TUN 绕过",
            "当前没有扫描到经 TUN/Fake-IP 直连的应用。".into(),
            None,
        );
    }

    if cfg.apps.is_empty() {
        push_step(
            &mut steps,
            "managed_apps",
            "info",
            "尚未纳管应用",
            "如需按应用限流、断网或单独设置 HTTPS 过滤，可扫描本机联网应用并加入管理。".into(),
            Some("scanApps"),
        );
    } else {
        push_step(
            &mut steps,
            "managed_apps",
            "ok",
            "已纳管应用",
            format!("已管理 {} 个应用，可为每个应用配置 HTTPS 过滤、临时绕过或断网。", cfg.apps.len()),
            None,
        );
    }

    let wfp_active = st.wfp.status().active;
    if cfg.protection_enabled && !wfp_active && (cfg.network.wfp_block_quic || cfg.network.wfp_block_dns_bypass || !cfg.apps.iter().any(|a| a.block_outbound)) {
        push_step(
            &mut steps,
            "wfp",
            "info",
            "WFP 未激活",
            "QUIC 阻断、DNS 绕过拦截与按应用断网依赖 WFP；若需这些能力请以管理员身份重启。".into(),
            None,
        );
    }

    CoexistenceGuide {
        generated_at,
        detected_local_proxy,
        active_chain_label,
        manual_proxy: cfg.outbound_proxy.manual_proxy.clone(),
        auto_chain: cfg.outbound_proxy.auto_chain,
        system_proxy_hijacked_by: hijacked,
        wfp_active,
        bypass_apps,
        steps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_reachable_is_false_for_closed_port() {
        assert!(!tcp_reachable("127.0.0.1", 1, Duration::from_millis(50)));
    }
}
