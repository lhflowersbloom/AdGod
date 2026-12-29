use super::{win_cert, win_proxy};
use std::fs;
use std::io::{self, ErrorKind};
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use winreg::{enums::*, RegKey};

// Never traverse a redirected application directory (including junctions).
fn check_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_attributes() & 0x400 != 0 || !m.is_dir() => {
            Err(io::Error::other("unexpected application directory"))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn owns_manifest(path: &Path, exe: &Path) -> io::Result<bool> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(true),
        Err(e) => return Err(e),
    };
    let json: serde_json::Value = serde_json::from_slice(&bytes)?;
    let Some(target) = json["path"].as_str() else {
        return Ok(false);
    };
    Ok(json["name"] == "com.adgod.bridge"
        && [
            exe.to_path_buf(),
            exe.with_file_name("adgod-native-host.exe"),
        ]
        .iter()
        .any(|p| target.eq_ignore_ascii_case(&p.to_string_lossy())))
}

fn unregister(hkcu: &RegKey, key: &str, manifest: &Path) -> io::Result<()> {
    let sub = match hkcu.open_subkey_with_flags(key, KEY_READ | KEY_SET_VALUE) {
        Ok(sub) => sub,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    match sub.get_value::<String, _>("") {
        Ok(value) if value.eq_ignore_ascii_case(&manifest.to_string_lossy()) => {
            sub.delete_value("")?;
            if sub.enum_values().next().is_none() && sub.enum_keys().next().is_none() {
                hkcu.delete_subkey(key)?;
            }
        }
        Ok(_) => (),
        Err(e) if e.kind() == ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    Ok(())
}

fn remove_dir(path: &Path) -> io::Result<()> {
    check_dir(path)?;
    if path.try_exists()? {
        fs::remove_dir_all(path)?;
    }
    Ok(())
}

pub fn cleanup(purge: bool) -> io::Result<()> {
    let base = directories::BaseDirs::new().ok_or_else(|| io::Error::other("no profile"))?;
    let root = base.data_dir().join("AdGod");
    let nested = root.join("AdGod");
    let data = nested.join("data");
    for path in [&root, &nested, &data] {
        check_dir(path)?;
    }
    let exe = std::env::current_exe()?;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mut registrations = Vec::new();
    for (browser, file) in [
        (r"Google\Chrome", "chrome"),
        (r"Microsoft\Edge", "chrome"),
        ("Mozilla", "firefox"),
    ] {
        let key = format!(r"Software\{browser}\NativeMessagingHosts\com.adgod.bridge");
        for dir in [&data, &root] {
            let manifest = dir.join(format!("native-messaging-host-{file}.json"));
            if !owns_manifest(&manifest, &exe)? {
                // Another installation now owns this shared profile.
                return Ok(());
            }
            registrations.push((key.clone(), manifest));
        }
    }
    for dir in [&data, &root] {
        win_proxy::restore_system_proxy(dir).map_err(io::Error::other)?;
        if !purge {
            continue;
        }
        if dir.join("dns_backup.json").try_exists()?
            || dir.join("proxy_backup.json").try_exists()?
        {
            return Err(io::Error::other("restore network settings first"));
        }
        check_dir(&dir.join("certs"))?;
        let crt = dir.join("certs/adgod-ca.crt");
        if crt.try_exists()? {
            let pem = fs::read(crt)?;
            let der = rustls_pemfile::certs(&mut &pem[..])
                .next()
                .transpose()?
                .ok_or_else(|| io::Error::other("invalid CA"))?;
            if win_cert::is_ca_installed(&der) {
                return Err(io::Error::other("remove CA first"));
            }
        }
    }
    for (key, manifest) in registrations {
        unregister(&hkcu, &key, &manifest)?;
    }
    if purge {
        remove_dir(&data)?;
        let _ = fs::remove_dir(&nested);
        // Legacy fallback stores data directly under Roaming\AdGod. Keep unrelated files.
        if root.join("settings.json").try_exists()? {
            for name in ["filters", "certs", "userscripts"] {
                remove_dir(&root.join(name))?;
            }
            for name in [
                "settings.json",
                "settings.json.tmp",
                "stats.db",
                "stats.db-shm",
                "stats.db-wal",
                "bridge_pipe_name",
                "native-messaging-host-chrome.json",
                "native-messaging-host-firefox.json",
                "pinned_bypass.json",
            ] {
                let file = root.join(name);
                if file.try_exists()? {
                    fs::remove_file(file)?;
                }
            }
        }
        let _ = fs::remove_dir(&root);
        for dir in [base.data_dir(), base.data_local_dir()] {
            remove_dir(&dir.join("com.adgod.app"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_must_match_installation_and_host() {
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&dir).unwrap();
        let manifest = dir.join("host.json");
        let exe = dir.join("AdGod.exe");
        let write = |name: &str, path: &Path| {
            let json = serde_json::json!({"name": name, "path": path});
            fs::write(&manifest, json.to_string()).unwrap();
        };
        write("com.adgod.bridge", &dir.join("adgod.exe"));
        assert!(owns_manifest(&manifest, &exe).unwrap());
        write("com.adgod.bridge", &dir.join("other/adgod.exe"));
        assert!(!owns_manifest(&manifest, &exe).unwrap());
        write("another.host", &exe);
        assert!(!owns_manifest(&manifest, &exe).unwrap());
        remove_dir(&dir).unwrap();
    }
}
