//! In-app update check against the project's public GitHub Releases API.
//!
//! The check is intentionally non-invasive: it never downloads or installs
//! binaries, only points the user at the published release page. Results are
//! cached for 12 hours to stay well inside GitHub's unauthenticated rate limit.

use crate::config::models::AppSettings;
use crate::proxy::outbound::resolve_active_target;
use chrono::{TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/lhflowersbloom/AdGod-Desktop/releases/latest";
const CACHE_FILE: &str = "update_check.json";
const CACHE_TTL_SECS: i64 = 12 * 3600;
const NOTES_MAX_CHARS: usize = 4000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateInfo {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_name: Option<String>,
    pub release_url: Option<String>,
    pub published_at: Option<String>,
    pub notes: Option<String>,
    pub checked_at: String,
    pub from_cache: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateCache {
    checked_at_unix: i64,
    latest_version: String,
    release_name: Option<String>,
    release_url: Option<String>,
    published_at: Option<String>,
    notes: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: Option<String>,
    name: Option<String>,
    html_url: Option<String>,
    published_at: Option<String>,
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// Parse a dotted numeric version, tolerating a leading `v` and ignoring
/// prerelease/build metadata for ordering purposes.
pub fn parse_version(input: &str) -> Option<Vec<u64>> {
    let trimmed = input.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next().unwrap_or("").trim();
    if core.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for part in core.split('.') {
        if part.is_empty() {
            return None;
        }
        parts.push(part.parse::<u64>().ok()?);
    }
    Some(parts)
}

fn compare_versions(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    let len = a.len().max(b.len());
    for i in 0..len {
        let av = *a.get(i).unwrap_or(&0);
        let bv = *b.get(i).unwrap_or(&0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    std::cmp::Ordering::Equal
}

pub fn is_newer_version(latest: &str, current: &str) -> bool {
    if latest.contains('-') {
        return false;
    }
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => compare_versions(&l, &c) == std::cmp::Ordering::Greater,
        _ => false,
    }
}

fn rfc3339(unix_secs: i64) -> String {
    Utc.timestamp_opt(unix_secs, 0)
        .single()
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_else(|| Utc::now().to_rfc3339())
}

fn truncate_chars(text: &str, max: usize) -> String {
    let mut out: String = text.chars().take(max).collect();
    if text.chars().count() > max {
        out.push('…');
    }
    out
}

fn build_update_client(settings: &AppSettings) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .user_agent(format!("AdGod/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(8));
    let proxy = if settings.outbound_proxy.proxy_internal_traffic {
        resolve_active_target(settings)
            .map(|target| target.to_reqwest_url())
            .and_then(|url| reqwest::Proxy::all(&url).ok())
    } else {
        None
    };
    builder = match proxy {
        Some(proxy) => builder.proxy(proxy),
        None => builder.no_proxy(),
    };
    builder.build().map_err(|e| format!("创建更新检查客户端失败: {e}"))
}

async fn fetch_latest(settings: &AppSettings) -> Result<UpdateCache, String> {
    let client = build_update_client(settings)?;
    let resp = client
        .get(RELEASES_LATEST_URL)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .send()
        .await
        .map_err(|e| format!("无法连接 GitHub Releases: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GitHub Releases 返回 HTTP {}", resp.status().as_u16()));
    }
    let release: GithubRelease = resp
        .json()
        .await
        .map_err(|e| format!("解析 GitHub Release 数据失败: {e}"))?;
    if release.draft || release.prerelease {
        return Err("GitHub 最新发布为草稿或预发布版本".into());
    }
    let tag = release
        .tag_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "GitHub Release 缺少版本号".to_string())?;
    let latest_version = tag.trim_start_matches(['v', 'V']).to_string();
    if parse_version(&latest_version).is_none() {
        return Err(format!("无法识别的版本号: {tag}"));
    }
    Ok(UpdateCache {
        checked_at_unix: Utc::now().timestamp(),
        latest_version,
        release_name: release.name,
        release_url: release.html_url,
        published_at: release.published_at,
        notes: release.body.map(|body| truncate_chars(&body, NOTES_MAX_CHARS)),
    })
}

fn read_cache(data_dir: &Path) -> Option<UpdateCache> {
    let raw = fs::read_to_string(data_dir.join(CACHE_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn write_cache(data_dir: &Path, cache: &UpdateCache) {
    let Ok(bytes) = serde_json::to_vec_pretty(cache) else {
        return;
    };
    let target = data_dir.join(CACHE_FILE);
    let temp = data_dir.join(format!("{CACHE_FILE}.{}.tmp", uuid::Uuid::new_v4()));
    if fs::write(&temp, bytes).is_ok() {
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
        if fs::rename(&temp, &target).is_err() {
            let _ = fs::remove_file(&temp);
        }
    }
}

fn cache_is_fresh(cache: &UpdateCache, now_unix: i64) -> bool {
    now_unix.saturating_sub(cache.checked_at_unix) < CACHE_TTL_SECS
}

fn info_from_cache(cache: &UpdateCache, current: &str, from_cache: bool, error: Option<String>) -> AppUpdateInfo {
    AppUpdateInfo {
        current_version: current.to_string(),
        latest_version: Some(cache.latest_version.clone()),
        update_available: is_newer_version(&cache.latest_version, current),
        release_name: cache.release_name.clone(),
        release_url: cache.release_url.clone(),
        published_at: cache.published_at.clone(),
        notes: cache.notes.clone(),
        checked_at: rfc3339(cache.checked_at_unix),
        from_cache,
        error,
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(|_| Utc::now().timestamp())
}

pub async fn check_update(
    data_dir: &Path,
    settings: &AppSettings,
    force: bool,
) -> Result<AppUpdateInfo, String> {
    let current = env!("CARGO_PKG_VERSION");
    let cached = read_cache(data_dir);
    if !force {
        if let Some(cache) = &cached {
            if cache_is_fresh(cache, now_unix()) {
                return Ok(info_from_cache(cache, current, true, None));
            }
        }
    }
    match fetch_latest(settings).await {
        Ok(fresh) => {
            write_cache(data_dir, &fresh);
            Ok(info_from_cache(&fresh, current, false, None))
        }
        Err(err) => {
            if force {
                return Err(format!("检查更新失败: {err}"));
            }
            match cached {
                Some(old) => Ok(info_from_cache(
                    &old,
                    current,
                    true,
                    Some(err),
                )),
                None => Err(err),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_comparison_handles_prefix_and_multidigit_segments() {
        assert_eq!(parse_version("v1.4.0"), Some(vec![1, 4, 0]));
        assert!(is_newer_version("v1.5.0", "1.4.0"));
        assert!(is_newer_version("1.10.0", "1.9.9"));
        assert!(!is_newer_version("1.4.0", "1.4.0"));
        assert!(!is_newer_version("1.4.0", "1.4.0"));
        assert!(!is_newer_version("1.4.0-beta.1", "1.4.0"));
        assert!(!is_newer_version("not-a-version", "1.4.0"));
    }

    #[test]
    fn cache_marks_update_available_and_is_fresh_for_twelve_hours() {
        let cache = UpdateCache {
            checked_at_unix: 1_000,
            latest_version: "1.5.0".into(),
            release_name: Some("AdGod v1.5.0".into()),
            release_url: Some("https://example.invalid/release".into()),
            published_at: None,
            notes: Some("notes".into()),
        };
        assert!(cache_is_fresh(&cache, 1_000 + CACHE_TTL_SECS - 1));
        assert!(!cache_is_fresh(&cache, 1_000 + CACHE_TTL_SECS));
        let info = info_from_cache(&cache, "1.4.0", true, None);
        assert!(info.update_available);
        assert_eq!(info.latest_version.as_deref(), Some("1.5.0"));
        assert_eq!(info.checked_at, rfc3339(1_000));
    }
}
