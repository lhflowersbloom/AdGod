#[cfg(target_os = "windows")]
mod imp {
    use std::ffi::c_void;
    use std::fs;
    use std::path::{Path, PathBuf};
    use windows::core::w;
    use windows::Win32::Security::Cryptography::{
        CertAddEncodedCertificateToStore, CertCloseStore, CertDeleteCertificateFromStore,
        CertDuplicateCertificateContext, CertEnumCertificatesInStore, CertFreeCertificateContext,
        CertOpenStore, CERT_OPEN_STORE_FLAGS, CERT_STORE_ADD_REPLACE_EXISTING,
        CERT_STORE_PROV_SYSTEM_W, CERT_SYSTEM_STORE_CURRENT_USER_ID,
        CERT_SYSTEM_STORE_LOCATION_SHIFT, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    const STORE_FLAGS: u32 = CERT_SYSTEM_STORE_CURRENT_USER_ID << CERT_SYSTEM_STORE_LOCATION_SHIFT;
    const ENC_TYPE: u32 = X509_ASN_ENCODING.0 | PKCS_7_ASN_ENCODING.0;

    fn open_current_user_root() -> Result<windows::Win32::Security::Cryptography::HCERTSTORE, String>
    {
        unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                windows::Win32::Security::Cryptography::CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(STORE_FLAGS),
                Some(w!("ROOT").as_ptr() as *const c_void),
            )
            .map_err(|e| format!("无法打开 Windows 当前用户 ROOT 证书存储: {e}"))
        }
    }

    pub fn is_ca_installed(der: &[u8]) -> bool {
        let Ok(store) = open_current_user_root() else {
            return false;
        };
        let mut found = false;
        unsafe {
            let mut prev = std::ptr::null();
            loop {
                let ctx = CertEnumCertificatesInStore(store, Some(prev));
                if ctx.is_null() {
                    break;
                }
                let slice = std::slice::from_raw_parts(
                    (*ctx).pbCertEncoded,
                    (*ctx).cbCertEncoded as usize,
                );
                if slice == der {
                    found = true;
                    let _ = CertFreeCertificateContext(Some(ctx));
                    break;
                }
                prev = ctx;
            }
            let _ = CertCloseStore(Some(store), 0);
        }
        found
    }

    pub fn install_ca_cert(der: &[u8]) -> Result<(), String> {
        let store = open_current_user_root()?;
        let res = unsafe {
            CertAddEncodedCertificateToStore(
                Some(store),
                windows::Win32::Security::Cryptography::CERT_QUERY_ENCODING_TYPE(ENC_TYPE),
                der,
                CERT_STORE_ADD_REPLACE_EXISTING,
                None,
            )
        };
        unsafe {
            let _ = CertCloseStore(Some(store), 0);
        }
        res.map_err(|e| format!("安装根证书失败（可能被用户取消）: {e}"))
    }

    pub fn uninstall_ca_cert(der: &[u8]) -> Result<(), String> {
        let store = open_current_user_root()?;
        let mut removed = false;
        unsafe {
            let mut prev = std::ptr::null();
            loop {
                let ctx = CertEnumCertificatesInStore(store, Some(prev));
                if ctx.is_null() {
                    break;
                }
                let slice = std::slice::from_raw_parts(
                    (*ctx).pbCertEncoded,
                    (*ctx).cbCertEncoded as usize,
                );
                if slice == der {
                    let dup = CertDuplicateCertificateContext(Some(ctx));
                    if !dup.is_null() {
                        let _ = CertDeleteCertificateFromStore(dup);
                        removed = true;
                    }
                    prev = ctx;
                    continue;
                }
                prev = ctx;
            }
            let _ = CertCloseStore(Some(store), 0);
        }
        if removed {
            Ok(())
        } else {
            Ok(())
        }
    }
    const FIREFOX_POLICY_PATH: &str = r"Software\Policies\Mozilla\Firefox\Certificates";
    const FIREFOX_USER_JS_MARKER: &str = "// AdGod: security.enterprise_roots.enabled";

    fn firefox_profiles_dir() -> Option<PathBuf> {
        std::env::var_os("APPDATA").map(|appdata| {
            PathBuf::from(appdata)
                .join("Mozilla")
                .join("Firefox")
                .join("Profiles")
        })
    }

    fn firefox_profile_dirs() -> Vec<PathBuf> {
        let Some(root) = firefox_profiles_dir() else {
            return vec![];
        };
        let Ok(entries) = fs::read_dir(root) else {
            return vec![];
        };
        entries
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect()
    }

    fn update_firefox_user_js(profile: &Path, enabled: bool) -> Result<(), String> {
        let path = profile.join("user.js");
        let original = fs::read_to_string(&path).unwrap_or_default();
        let mut lines: Vec<&str> = original.lines().collect();
        lines.retain(|line| !line.contains(FIREFOX_USER_JS_MARKER));

        if enabled {
            lines.push(
                "user_pref(\"security.enterprise_roots.enabled\", true); // AdGod: security.enterprise_roots.enabled",
            );
        }

        let mut output = lines.join("\r\n");
        if !output.is_empty() {
            output.push_str("\r\n");
        }
        fs::write(&path, output)
            .map_err(|e| format!("无法写入 Firefox 配置文件 {}: {e}", path.display()))
    }

    fn set_firefox_user_js(enabled: bool) -> Result<bool, String> {
        let profiles = firefox_profile_dirs();
        if profiles.is_empty() {
            return Err("未找到当前用户的 Firefox 配置文件".to_string());
        }
        for profile in profiles {
            update_firefox_user_js(&profile, enabled)?;
        }
        Ok(enabled)
    }

    fn firefox_user_js_enabled() -> bool {
        firefox_profile_dirs().into_iter().any(|profile| {
            fs::read_to_string(profile.join("user.js"))
                .map(|text| {
                    text.lines().any(|line| {
                        line.contains(FIREFOX_USER_JS_MARKER)
                            && line.contains("security.enterprise_roots.enabled")
                    })
                })
                .unwrap_or(false)
        })
    }

    pub fn is_firefox_enterprise_roots_enabled() -> bool {
        use winreg::enums::*;
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let policy_enabled = hkcu
            .open_subkey_with_flags(FIREFOX_POLICY_PATH, KEY_READ)
            .ok()
            .and_then(|k| k.get_value::<u32, _>("ImportEnterpriseRoots").ok())
            .map(|v| v == 1)
            .unwrap_or(false);
        policy_enabled || firefox_user_js_enabled()
    }

    pub fn set_firefox_enterprise_roots(enabled: bool) -> Result<bool, String> {
        use winreg::enums::*;
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if enabled {
            match hkcu.create_subkey(FIREFOX_POLICY_PATH) {
                Ok((key, _)) => match key.set_value("ImportEnterpriseRoots", &1u32) {
                    Ok(()) => Ok(true),
                    Err(policy_error) => set_firefox_user_js(true).map_err(|fallback_error| {
                        format!(
                            "无法设置 Firefox 企业根策略: {policy_error}；备用配置也写入失败: {fallback_error}"
                        )
                    }),
                },
                Err(policy_error) => set_firefox_user_js(true).map_err(|fallback_error| {
                    format!(
                        "无法写入 Firefox 证书策略: {policy_error}；备用配置也写入失败: {fallback_error}"
                    )
                }),
            }
        } else {
            let mut policy_removed = false;
            if let Ok(key) = hkcu.open_subkey_with_flags(FIREFOX_POLICY_PATH, KEY_SET_VALUE) {
                policy_removed = key.delete_value("ImportEnterpriseRoots").is_ok();
            }
            if policy_removed {
                // Best-effort cleanup in case an earlier attempt used the file fallback.
                for profile in firefox_profile_dirs() {
                    let _ = update_firefox_user_js(&profile, false);
                }
                Ok(false)
            } else if firefox_user_js_enabled() {
                set_firefox_user_js(false)
            } else {
                Ok(false)
            }
        }
    }
}

pub fn is_ca_installed(der: &[u8]) -> bool {
    #[cfg(target_os = "windows")]
    {
        imp::is_ca_installed(der)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = der;
        false
    }
}

pub fn is_firefox_enterprise_roots_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        imp::is_firefox_enterprise_roots_enabled()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

pub fn set_firefox_enterprise_roots(enabled: bool) -> Result<bool, String> {
    #[cfg(target_os = "windows")]
    {
        imp::set_firefox_enterprise_roots(enabled)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = enabled;
        Ok(false)
    }
}

pub fn install_ca_cert(der: &[u8]) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        imp::install_ca_cert(der)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = der;
        Err("Unsupported OS".into())
    }
}

pub fn uninstall_ca_cert(der: &[u8]) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        imp::uninstall_ca_cert(der)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = der;
        Ok(())
    }
}
