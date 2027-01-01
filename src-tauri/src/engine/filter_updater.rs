use crate::config::models::{AppSettings, FilterSubscription};
use crate::engine::adblock_engine::AdblockManager;
use chrono::{DateTime, Utc};
use futures_util::stream::{self, StreamExt};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;
use url::Url;

pub const MAX_REMOTE_TEXT_BYTES: usize = 16 * 1024 * 1024;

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
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.octets()[0] == 169 && ip.octets()[1] == 254
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
        }
    }
}

pub(crate) fn replace_subscription_file(temp: &Path, target: &Path) -> Result<(), String> {
    #[cfg(windows)]
    if target.exists() {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::ReplaceFileW;
        let target_w: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        let temp_w: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            ReplaceFileW(
                PCWSTR(target_w.as_ptr()),
                PCWSTR(temp_w.as_ptr()),
                PCWSTR::null(),
                windows::Win32::Storage::FileSystem::REPLACE_FILE_FLAGS(0),
                None,
                None,
            )
            .map_err(|e| format!("原子替换规则文件失败: {e}"))?;
        }
        return Ok(());
    }
    fs::rename(temp, target).map_err(|e| format!("替换规则文件失败: {e}"))
}

async fn validate_download_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("下载地址无效: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("远程规则和用户脚本只允许 HTTPS 地址".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "下载地址缺少主机名".to_string())?;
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
    if addresses
        .into_iter()
        .any(|addr| is_private_or_local(addr.ip()))
    {
        return Err("下载地址解析到了回环、内网或链路本地地址".into());
    }
    Ok(parsed)
}

pub fn write_file_atomically(target: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let temp_path = target.with_file_name(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));
    if let Err(err) = fs::write(&temp_path, content) {
        let _ = fs::remove_file(&temp_path);
        return Err(err.to_string());
    }
    if let Err(e) = replace_subscription_file(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }
    Ok(())
}

async fn read_bounded_utf8(mut resp: reqwest::Response, max_bytes: usize) -> Result<String, String> {
    if resp.status() == reqwest::StatusCode::PARTIAL_CONTENT {
        return Err("远程服务器仅返回部分内容，已取消更新".into());
    }
    if resp
        .content_length()
        .is_some_and(|n| n > max_bytes as u64)
    {
        return Err("远程内容超过 16 MB 限制".into());
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取响应失败: {e}"))?
    {
        if chunk.len() > max_bytes - buf.len() {
            return Err("远程内容超过 16 MB 限制".into());
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|e| format!("规则内容不是有效 UTF-8: {e}"))
}

async fn get_text_with_fallback(url: &str, proxy_url: Option<&str>) -> Result<String, String> {
    let url = validate_download_url(url).await?;
    if let Some(p) = proxy_url {
        if let Ok(client) = build_client(Some(p)) {
            match client.get(url.clone()).send().await {
                Ok(resp) if resp.status().is_success() => {
                    return read_bounded_utf8(resp, MAX_REMOTE_TEXT_BYTES).await;
                }
                Ok(resp) if resp.status().is_redirection() => {
                    return Err("禁止自动跟随远程下载重定向，请使用最终 HTTPS 地址".into());
                }
                Ok(resp) if !resp.status().is_success() => {
                    return Err(format!("HTTP 状态异常: {}", resp.status()));
                }
                _ => {}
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
    read_bounded_utf8(resp, MAX_REMOTE_TEXT_BYTES).await
}

pub fn is_timestamp_due(
    last_updated: Option<&str>,
    interval: chrono::Duration,
    now: DateTime<Utc>,
) -> bool {
    let Some(raw) = last_updated else {
        return true;
    };
    let Ok(parsed) = DateTime::parse_from_rfc3339(raw.trim()) else {
        return true;
    };
    now.signed_duration_since(parsed.with_timezone(&Utc)) >= interval
}

pub fn is_auto_update_due(settings: &AppSettings, now: DateTime<Utc>) -> bool {
    if !settings.protection_enabled || settings.general.auto_update_filters_hours == 0 {
        return false;
    }
    let interval = chrono::Duration::hours(settings.general.auto_update_filters_hours as i64);
    let sub_due = settings.ad_blocker.subscriptions.iter().any(|sub| {
        sub.enabled
            && !sub.builtin
            && !sub.url.starts_with("builtin://")
            && is_timestamp_due(sub.last_updated.as_deref(), interval, now)
    });
    if sub_due {
        return true;
    }
    settings.browsing_security.enabled
        && settings
            .browsing_security
            .threat_list_url
            .starts_with("https://")
        && is_timestamp_due(settings.browsing_security.last_updated.as_deref(), interval, now)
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
        .inspect_err(|msg| {
            sub.last_error = Some(msg.clone());
        })?;
    install_subscription(sub, data_dir, &body).inspect_err(|msg| {
        sub.last_error = Some(msg.clone());
    })
}

fn install_subscription(
    sub: &mut FilterSubscription,
    data_dir: &Path,
    body: &str,
) -> Result<usize, String> {
    let body = body.trim_start_matches('\u{feff}').trim_start();
    let count = AdblockManager::count_rules(body);
    if count == 0 || body.starts_with(['<', '{']) || body.contains('\0')
        || !body.lines().any(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with(['!', '['])
                && adblock::lists::parse_filter(line, false, Default::default()).is_ok()
        })
    {
        return Err("订阅内容无效，未替换原有规则".into());
    }
    let path = data_dir.join("filters").join(format!("{}.txt", sub.id));
    write_file_atomically(&path, body)?;

    sub.rule_count = count;
    sub.last_updated = Some(Utc::now().to_rfc3339());
    sub.last_error = None;
    Ok(count)
}

pub async fn download_subscriptions_concurrent(
    subs: Vec<FilterSubscription>,
    data_dir: &Path,
    proxy_url: Option<&str>,
    max_concurrency: usize,
) -> Vec<(FilterSubscription, bool)> {
    let dir = data_dir.to_path_buf();
    let proxy = proxy_url.map(str::to_owned);
    stream::iter(subs)
        .map(move |mut sub| {
            let dir = dir.clone();
            let proxy = proxy.clone();
            async move {
                let ok = download_subscription(&mut sub, &dir, proxy.as_deref())
                    .await
                    .is_ok();
                (sub, ok)
            }
        })
        .buffer_unordered(max_concurrency.max(1))
        .collect()
        .await
}

pub async fn download_text_direct(url: &str, proxy_url: Option<&str>) -> Result<String, String> {
    get_text_with_fallback(url, proxy_url).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_subscription_keeps_last_good_rules_and_recovers() {
        let dir = std::env::temp_dir().join(format!("adgod_sub_{}", uuid::Uuid::new_v4()));
        let mut sub = AppSettings::default().ad_blocker.subscriptions.into_iter()
            .find(|s| !s.builtin).unwrap();
        let path = dir.join("filters").join(format!("{}.txt", sub.id));
        install_subscription(&mut sub, &dir, "||old.example^").unwrap();
        let stamp = sub.last_updated.clone();
        for bad in ["", "[Adblock Plus 2.0]\n! empty", "\u{feff} <html>error</html>", "{\"error\":1}", "||broken.example^\0"] {
            assert!(install_subscription(&mut sub, &dir, bad).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), "||old.example^");
            assert_eq!(sub.rule_count, 1);
            assert_eq!(sub.last_updated, stamp);
        }
        install_subscription(&mut sub, &dir, "! list\nexample.org##.ad").unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), "! list\nexample.org##.ad");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn subscription_file_replacement_uses_complete_new_contents() {
        let tmp = std::env::temp_dir().join(format!("adgod_update_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        let target = tmp.join("filters").join("sub.txt");
        fs::write(&target, "old rules").unwrap();
        let temp = tmp.join("filters").join(".sub.tmp");
        fs::write(&temp, "new rules").unwrap();
        let result = replace_subscription_file(&temp, &target);
        assert!(result.is_ok());
        assert_eq!(fs::read_to_string(target).unwrap(), "new rules");
        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn failed_replacement_keeps_previous_subscription_file() {
        let tmp = std::env::temp_dir().join(format!("adgod_update_fail_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(tmp.join("filters")).unwrap();
        let target = tmp.join("filters").join("sub.txt");
        fs::write(&target, "known-good rules").unwrap();
        let missing = tmp.join("filters").join("missing.tmp");
        assert!(replace_subscription_file(&missing, &target).is_err());
        assert_eq!(fs::read_to_string(target).unwrap(), "known-good rules");
        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn write_file_atomically_creates_parent_and_replaces() {
        let tmp = std::env::temp_dir().join(format!("adgod_atomic_{}", uuid::Uuid::new_v4()));
        let target = tmp.join("nested").join("filters").join("threats.txt");
        write_file_atomically(&target, "first.example\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "first.example\n");

        write_file_atomically(&target, "second.example\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "second.example\n");
        let leftovers: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        let _ = fs::remove_dir_all(tmp);
    }

    #[test]
    fn is_auto_update_due_respects_interval_and_protection_flags() {
        use crate::config::models::FilterCategory;
        let now = Utc::now();
        let mut settings = AppSettings {
            protection_enabled: false,
            ..Default::default()
        };
        settings.general.auto_update_filters_hours = 12;
        assert!(!is_auto_update_due(&settings, now));

        settings.protection_enabled = true;
        settings.general.auto_update_filters_hours = 0;
        assert!(!is_auto_update_due(&settings, now));

        settings.general.auto_update_filters_hours = 12;
        // Default has enabled external subs with last_updated = None.
        assert!(is_auto_update_due(&settings, now));

        let fresh = (now - chrono::Duration::hours(2)).to_rfc3339();
        let stale = (now - chrono::Duration::hours(13)).to_rfc3339();
        for sub in &mut settings.ad_blocker.subscriptions {
            if !sub.builtin {
                sub.last_updated = Some(fresh.clone());
            }
        }
        settings.browsing_security.last_updated = Some(fresh.clone());
        assert!(!is_auto_update_due(&settings, now));

        // Disabled stale sub does not trigger update.
        settings.ad_blocker.subscriptions.push(FilterSubscription {
            id: "disabled-ext".into(),
            name: "Disabled".into(),
            description: String::new(),
            category: FilterCategory::Ads,
            url: "https://example.com/list.txt".into(),
            enabled: false,
            builtin: false,
            rule_count: 0,
            last_updated: Some(stale.clone()),
            last_error: None,
        });
        assert!(!is_auto_update_due(&settings, now));

        // Stale threat feed triggers update when browsing security is enabled.
        settings.browsing_security.enabled = true;
        settings.browsing_security.threat_list_url = "https://example.com/threats.txt".into();
        settings.browsing_security.last_updated = Some(stale);
        assert!(is_auto_update_due(&settings, now));

        settings.browsing_security.enabled = false;
        assert!(!is_auto_update_due(&settings, now));
    }

    #[tokio::test]
    async fn read_bounded_utf8_rejects_oversized_content_length_and_chunked_stream() {
        crate::install_crypto_provider();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = [0u8; 1024];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                if req.contains("GET /partial ") {
                    sock.write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc").await.unwrap();
                } else if req.contains("GET /big-cl ") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\nConnection: close\r\n\r\nabc")
                        .await;
                } else if req.contains("GET /big-chunked ") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n20\r\n01234567890123456789012345678901\r\n20\r\n01234567890123456789012345678901\r\n",
                        )
                        .await;
                } else {
                    let body = "||ok.example^";
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(header.as_bytes()).await;
                }
            }
        });

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let r1 = client
            .get(format!("http://{addr}/big-cl"))
            .send()
            .await
            .unwrap();
        assert!(read_bounded_utf8(r1, 32).await.is_err());

        let r2 = client
            .get(format!("http://{addr}/big-chunked"))
            .send()
            .await
            .unwrap();
        assert!(read_bounded_utf8(r2, 40).await.is_err());

        let r3 = client
            .get(format!("http://{addr}/ok"))
            .send()
            .await
            .unwrap();
        assert_eq!(read_bounded_utf8(r3, 64).await.unwrap(), "||ok.example^");

        let partial = client.get(format!("http://{addr}/partial")).send().await.unwrap();
        assert!(read_bounded_utf8(partial, 64).await.is_err());

        server.await.unwrap();
    }
}
