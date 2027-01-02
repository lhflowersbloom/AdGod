//! Encrypted storage for upstream proxy credentials.
//!
//! Passwords never enter `settings.json`, config backups, diagnostics, or logs.
//! On Windows the payload is encrypted with DPAPI (`CryptProtectData`) and tied
//! to the current user account; the plaintext only lives in memory while the
//! process is running.

use crate::proxy::outbound::OutboundTarget;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::{OnceLock, RwLock};

const CREDENTIALS_FILE: &str = "proxy_credentials.bin";
const FILE_MAGIC: &[u8; 8] = b"ADGPRX01";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCredential {
    proxy_label: String,
    username: String,
    password: String,
}

static STORED: OnceLock<RwLock<Option<StoredCredential>>> = OnceLock::new();

fn store() -> &'static RwLock<Option<StoredCredential>> {
    STORED.get_or_init(|| RwLock::new(None))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyAuthStatus {
    pub configured: bool,
    pub proxy_label: Option<String>,
    pub username: Option<String>,
    pub matches_current_proxy: bool,
    pub current_proxy: Option<String>,
    pub storage: String,
}

fn status_from(stored: &Option<StoredCredential>, manual_proxy: &str) -> ProxyAuthStatus {
    let current_proxy = OutboundTarget::parse_uri(manual_proxy)
        .ok()
        .map(|t| t.label);
    let configured = stored.is_some();
    let matches_current_proxy = match (stored, current_proxy.as_deref()) {
        (Some(cred), Some(label)) => cred.proxy_label.eq_ignore_ascii_case(label),
        _ => false,
    };
    ProxyAuthStatus {
        configured,
        proxy_label: stored.as_ref().map(|c| c.proxy_label.clone()),
        username: stored.as_ref().map(|c| c.username.clone()),
        matches_current_proxy,
        current_proxy,
        storage: "windows-dpapi".to_string(),
    }
}

#[cfg(target_os = "windows")]
fn dpapi_protect(raw: &[u8]) -> Result<Vec<u8>, String> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{CryptProtectData, CRYPT_INTEGER_BLOB};
    let input = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptProtectData(
            &input,
            windows::core::PCWSTR::null(),
            None,
            None,
            None,
            1, // CRYPTPROTECT_UI_FORBIDDEN
            &mut output,
        )
        .map_err(|e| format!("加密代理凭据失败: {e}"))?;
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(result)
    }
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect(raw: &[u8]) -> Result<Vec<u8>, String> {
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{CryptUnprotectData, CRYPT_INTEGER_BLOB};
    let input = CRYPT_INTEGER_BLOB {
        cbData: raw.len() as u32,
        pbData: raw.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    unsafe {
        CryptUnprotectData(&input, None, None, None, None, 1, &mut output)
            .map_err(|e| format!("解密代理凭据失败: {e}"))?;
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        Ok(result)
    }
}

#[cfg(not(target_os = "windows"))]
fn dpapi_protect(_raw: &[u8]) -> Result<Vec<u8>, String> {
    Err("代理凭据加密仅支持 Windows DPAPI".into())
}

#[cfg(not(target_os = "windows"))]
fn dpapi_unprotect(_raw: &[u8]) -> Result<Vec<u8>, String> {
    Err("代理凭据解密仅支持 Windows DPAPI".into())
}

fn encode_file(cred: &StoredCredential) -> Result<Vec<u8>, String> {
    let plaintext = serde_json::to_vec(cred).map_err(|e| format!("序列化代理凭据失败: {e}"))?;
    let encrypted = dpapi_protect(&plaintext)?;
    let mut out = Vec::with_capacity(FILE_MAGIC.len() + encrypted.len());
    out.extend_from_slice(FILE_MAGIC);
    out.extend_from_slice(&encrypted);
    Ok(out)
}

fn decode_file(raw: &[u8]) -> Result<StoredCredential, String> {
    if raw.len() <= FILE_MAGIC.len() || &raw[..FILE_MAGIC.len()] != FILE_MAGIC {
        return Err("代理凭据文件格式无效".into());
    }
    let plaintext = dpapi_unprotect(&raw[FILE_MAGIC.len()..])?;
    serde_json::from_slice(&plaintext).map_err(|e| format!("代理凭据内容无效: {e}"))
}

fn credentials_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join(CREDENTIALS_FILE)
}

/// Load encrypted credentials from disk at startup. Failures degrade to
/// "no credentials" with a warning instead of blocking application startup.
pub fn init(data_dir: &Path) {
    let path = credentials_path(data_dir);
    let loaded = match fs::read(&path) {
        Ok(raw) => match decode_file(&raw) {
            Ok(cred) => Some(cred),
            Err(err) => {
                tracing::warn!("无法读取已保存的代理凭据: {err}");
                None
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => {
            tracing::warn!("无法读取代理凭据文件: {err}");
            None
        }
    };
    *store().write().unwrap_or_else(|e| e.into_inner()) = loaded;
}

/// Persist credentials encrypted with Windows DPAPI. Existing files are
/// replaced atomically via a temporary file.
pub fn save(data_dir: &Path, proxy_label: &str, username: &str, password: &str) -> Result<(), String> {
    let username = username.trim();
    if username.is_empty() || password.is_empty() {
        return Err("请同时填写代理用户名和密码".into());
    }
    if proxy_label.trim().is_empty() {
        return Err("缺少代理地址，无法绑定凭据".into());
    }
    let cred = StoredCredential {
        proxy_label: proxy_label.trim().to_string(),
        username: username.to_string(),
        password: password.to_string(),
    };
    let payload = encode_file(&cred)?;
    fs::create_dir_all(data_dir).map_err(|e| format!("创建数据目录失败: {e}"))?;
    let target = credentials_path(data_dir);
    let temp = data_dir.join(format!("{CREDENTIALS_FILE}.{}.tmp", uuid::Uuid::new_v4()));
    fs::write(&temp, payload).map_err(|e| format!("写入代理凭据失败: {e}"))?;
    if target.exists() {
        let _ = fs::remove_file(&target);
    }
    if let Err(err) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(format!("保存代理凭据失败: {err}"));
    }
    *store().write().unwrap_or_else(|e| e.into_inner()) = Some(cred);
    Ok(())
}

pub fn clear(data_dir: &Path) -> Result<(), String> {
    let target = credentials_path(data_dir);
    match fs::remove_file(&target) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("删除代理凭据失败: {err}")),
    }
    *store().write().unwrap_or_else(|e| e.into_inner()) = None;
    Ok(())
}

/// Attach saved credentials to a target parsed from a plain `manual_proxy`
/// URL. Inline credentials in the URI always win and are never persisted.
pub fn apply_to_target(target: &mut OutboundTarget) {
    if target.username.is_some() || target.password.is_some() {
        return;
    }
    let guard = store().read().unwrap_or_else(|e| e.into_inner());
    if let Some(cred) = guard.as_ref() {
        if cred.proxy_label.eq_ignore_ascii_case(&target.label) {
            target.username = Some(cred.username.clone());
            target.password = Some(cred.password.clone());
        }
    }
}

pub fn status(manual_proxy: &str) -> ProxyAuthStatus {
    let guard = store().read().unwrap_or_else(|e| e.into_inner());
    status_from(&guard, manual_proxy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_roundtrip_hides_plaintext_password() {
        let cred = StoredCredential {
            proxy_label: "http://127.0.0.1:7890".into(),
            username: "alice".into(),
            password: "super-secret-password".into(),
        };
        let encoded = encode_file(&cred).unwrap();
        assert!(&encoded[..FILE_MAGIC.len()] == FILE_MAGIC);
        assert!(!encoded
            .windows(b"super-secret-password".len())
            .any(|w| w == b"super-secret-password"));
        let decoded = decode_file(&encoded).unwrap();
        assert_eq!(decoded.username, "alice");
        assert_eq!(decoded.password, "super-secret-password");
        assert_eq!(decoded.proxy_label, "http://127.0.0.1:7890");
    }

    #[test]
    fn status_matches_only_the_bound_proxy_label() {
        let stored = Some(StoredCredential {
            proxy_label: "http://127.0.0.1:7890".into(),
            username: "alice".into(),
            password: "secret".into(),
        });
        let same = status_from(&stored, "127.0.0.1:7890");
        assert!(same.configured && same.matches_current_proxy);
        let other = status_from(&stored, "http://127.0.0.1:7897");
        assert!(other.configured && !other.matches_current_proxy);
    }
}
