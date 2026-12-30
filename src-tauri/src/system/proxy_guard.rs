use super::{imp, merge_overrides, ProxyBackup};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use uuid::Uuid;

// A private pipe lives exactly as long as the owning desktop process. The
// helper waits for EOF without polling, installing a service or reusing a PID.
static GUARD: Mutex<Option<(Uuid, Child)>> = Mutex::new(None);

pub(crate) fn ensure_guard() -> Result<Uuid, String> {
    let mut state = GUARD.lock().map_err(|e| e.to_string())?;
    if let Some((id, child)) = state.as_mut() {
        if child.try_wait().map_err(|e| e.to_string())?.is_none() {
            return Ok(*id);
        }
    }
    let id = Uuid::new_v4();
    let mut child = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
        .arg("--proxy-guard")
        .arg(id.to_string())
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("无法启动代理恢复进程: {e}"))?;
    let mut ready = [0];
    child
        .stdout
        .take()
        .unwrap()
        .read_exact(&mut ready)
        .map_err(|e| format!("代理恢复进程初始化失败: {e}"))?;
    if ready != [1] {
        return Err("代理恢复进程未就绪".into());
    }
    *state = Some((id, child));
    Ok(id)
}

pub fn run_guard() {
    let Some(id) = std::env::args().nth(2).and_then(|s| s.parse::<Uuid>().ok()) else {
        return;
    };
    let dir = crate::config::store::resolve_data_dir();
    if std::io::stdout()
        .write_all(&[1])
        .and_then(|_| std::io::stdout().flush())
        .is_err()
    {
        return;
    }
    if matches!(std::io::stdin().read(&mut [0]), Ok(0)) {
        let _ = restore(&dir, Some(id));
        crate::system::win_dns::recover_owned_dns(&dir, id);
    }
}

// Serialize recovery, startup, port changes and uninstall across processes.
pub(super) fn lock(dir: &Path) -> Result<File, String> {
    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("proxy.lock"))
        .map_err(|e| e.to_string())?;
    file.lock().map_err(|e| e.to_string())?;
    Ok(file)
}

fn load(path: &Path) -> Result<Option<ProxyBackup>, String> {
    match fs::read(path) {
        Ok(raw) => serde_json::from_slice(&raw)
            .map(Some)
            .map_err(|e| format!("代理备份损坏: {e}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

fn owned(current: &ProxyBackup, backup: &ProxyBackup) -> bool {
    current.proxy_enable == 1
        && backup.adgod_target.is_some()
        && current.proxy_server == backup.adgod_target
}

fn restore_locked(path: &Path, backup: &ProxyBackup) -> Result<(), String> {
    let current = imp::read_current()?;
    if owned(&current, backup) {
        let merged = merge_overrides(backup.proxy_override.as_deref());
        let original = if current.proxy_override.as_deref() == Some(&merged) {
            &backup.proxy_override
        } else {
            &current.proxy_override // User edited just the exclusions.
        };
        imp::write_proxy(
            backup.proxy_enable,
            backup.proxy_server.as_deref(),
            original.as_deref(),
        )?;
    }
    fs::remove_file(path).map_err(|e| e.to_string())
}

pub(super) fn restore(dir: &Path, owner: Option<Uuid>) -> Result<(), String> {
    let path = dir.join("proxy_backup.json");
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    let _lock = lock(dir)?;
    if let Some(backup) = load(&path)? {
        if owner.is_none() || backup.owner == owner {
            restore_locked(&path, &backup)?;
        }
    }
    Ok(())
}

pub(super) fn enable(dir: &Path, host: &str, port: u16) -> Result<(), String> {
    let owner = ensure_guard()?;
    let _lock = lock(dir)?;
    let path = dir.join("proxy_backup.json");
    if let Some(old) = load(&path)? {
        let current = imp::read_current()?;
        if old.owner == Some(owner)
            && owned(&current, &old)
            && imp::is_pointing_to_local(&current, host, port)
        {
            return Ok(());
        }
        restore_locked(&path, &old)?;
    }
    let mut backup = imp::read_current()?;
    if imp::is_pointing_to_local(&backup, host, port) {
        return Ok(()); // A pre-existing manually configured proxy is not ours.
    }
    let target = format!("{host}:{port}");
    let merged = merge_overrides(backup.proxy_override.as_deref());
    backup.adgod_target = Some(target.clone());
    backup.owner = Some(owner);
    let bytes = serde_json::to_vec_pretty(&backup).map_err(|e| e.to_string())?;
    let tmp = dir.join(format!("proxy-{owner}.tmp"));
    let mut file = File::create_new(&tmp).map_err(|e| e.to_string())?;
    let saved = file.write_all(&bytes).and_then(|_| file.sync_all());
    drop(file);
    if let Err(e) = saved.and_then(|_| fs::rename(&tmp, &path)) {
        let _ = fs::remove_file(tmp);
        return Err(e.to_string());
    }
    if let Err(e) = imp::write_proxy(1, Some(&target), Some(&merged)) {
        restore_locked(&path, &backup)?;
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_or_replaced_proxy_is_not_owned() {
        let old: ProxyBackup =
            serde_json::from_str(r#"{"proxyEnable":0,"adgodTarget":"127.0.0.1:18080"}"#).unwrap();
        assert_eq!(old.owner, None);
        let mut current = ProxyBackup {
            proxy_enable: 1,
            proxy_server: old.adgod_target.clone(),
            ..Default::default()
        };
        assert!(owned(&current, &old));
        current.proxy_enable = 0;
        assert!(!owned(&current, &old));
        current.proxy_enable = 1;
        current.proxy_server = Some("127.0.0.1:12345".into());
        assert!(!owned(&current, &old));
    }

    #[test]
    fn stale_guard_leaves_new_session_backup_untouched() {
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        fs::create_dir(&dir).unwrap();
        let backup = ProxyBackup {
            owner: Some(Uuid::new_v4()),
            ..Default::default()
        };
        let path = dir.join("proxy_backup.json");
        fs::write(&path, serde_json::to_vec(&backup).unwrap()).unwrap();
        restore(&dir, Some(Uuid::new_v4())).unwrap();
        assert_eq!(load(&path).unwrap().unwrap().owner, backup.owner);
        fs::write(&path, b"{invalid").unwrap();
        assert!(restore(&dir, None).is_err());
        assert!(path.exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
