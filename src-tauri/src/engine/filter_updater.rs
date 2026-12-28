use crate::config::models::FilterSubscription;
use crate::engine::adblock_engine::AdblockManager;
use chrono::Utc;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;
use url::Url;

fn build_client(proxy_url: Option<&str>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("AdGod/1.0 (+https://adgod.local)")
        .redirect(reqwest::redirect::Policy::none());
    if let Some(p_url) = proxy_url {
        let proxy = reqwest::Proxy::all(p_url).map_err(|e| format!("Invalid proxy URL: {e}"))?;
        builder = builder.proxy(proxy);
    } else {
        // CRITICAL: .no_proxy() avoids routing filter updates back through our own MITM proxy
        builder = builder.no_proxy();
    }
    builder
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))
}

fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback()
            || ip.is_private()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.octets()[0] == 169 && ip.octets()[1] == 254,
        IpAddr::V6(ip) => ip.is_loopback()
            || ip.is_unique_local()
            || ip.is_unicast_link_local()
            || ip.is_unspecified(),
    }
}

async fn validate_download_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("下载地址无效: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("远程规则和用户脚本只允许 HTTPS 地址".into());
    }
    let host = parsed.host_str().ok_or_else(|| "下载地址缺少主机名".to_string())?;
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        return Err("禁止访问本机地址".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_local(ip) {
            return Err("禁止访问回环、内网或链路本地地址".into());
        }
        return Ok(parsed);
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addresses = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("无法解析下载地址: {e}"))?;
    if addresses.into_iter().any(|addr| is_private_or_local(addr.ip())) {
        return Err("下载地址解析到了回环、内网或链路本地地址".into());
    }
    Ok(parsed)
}

async fn get_text_with_fallback(url: &str, proxy_url: Option<&str>) -> Result<String, String> {
    let url = validate_download_url(url).await?;
    if let Some(p) = proxy_url {
        if let Ok(client) = build_client(Some(p)) {
            if let Ok(resp) = client.get(url.clone()).send().await {
                if resp.status().is_success() {
                    if let Ok(text) = resp.text().await {
                        if text.len() > 16 * 1024 * 1024 {
                            return Err("远程内容超过 16 MB 限制".into());
                        }
                        return Ok(text);
                    }
                }
            }
        }
    }
    let client = build_client(None)?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("下载失败: {e}"))?;
    if resp.status().is_redirection() {
        return Err("禁止自动跟随远程下载重定向，请使用最终 HTTPS 地址".into());
    }
    if !resp.status().is_success() {
        return Err(format!("HTTP 状态异常: {}", resp.status()));
    }
    let text = resp.text().await.map_err(|e| format!("读取响应失败: {e}"))?;
    if text.len() > 16 * 1024 * 1024 {
        return Err("远程内容超过 16 MB 限制".into());
    }
    Ok(text)
}

pub async fn download_subscription(
    sub: &mut FilterSubscription,
    data_dir: &Path,
    proxy_url: Option<&str>,
) -> Result<usize, String> {
    if sub.builtin || sub.url.starts_with("builtin://") {
        let count = AdblockManager::count_rules(crate::engine::adblock_engine::STARTER_FILTERS);
        sub.rule_count = count;
        sub.last_updated = Some("内置".to_string());
        sub.last_error = None;
        return Ok(count);
    }

    let body = get_text_with_fallback(&sub.url, proxy_url)
        .await
        .map_err(|msg| {
            sub.last_error = Some(msg.clone());
            msg
        })?;
    let count = AdblockManager::count_rules(&body);
    let target_dir = data_dir.join("filters");
    fs::create_dir_all(&target_dir).map_err(|e| e.to_string())?;
    let path = target_dir.join(format!("{}.txt", sub.id));
    fs::write(path, &body).map_err(|e| e.to_string())?;

    sub.rule_count = count;
    sub.last_updated = Some(Utc::now().to_rfc3339());
    sub.last_error = None;
    Ok(count)
}

pub async fn download_text_direct(url: &str, proxy_url: Option<&str>) -> Result<String, String> {
    get_text_with_fallback(url, proxy_url).await
}
