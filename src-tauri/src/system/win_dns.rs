use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DnsAdapterBackup {
    #[serde(rename = "Owner", default)]
    owner: Option<uuid::Uuid>,
    #[serde(rename = "InterfaceIndex")]
    interface_index: u32,
    #[serde(rename = "Dhcp", default)]
    dhcp: bool,
    #[serde(rename = "ServerAddresses", default)]
    server_addresses: Vec<String>,
    #[serde(rename = "Dhcp6", default)]
    dhcp6: Option<bool>,
    #[serde(rename = "ServerAddresses6", default)]
    server_addresses6: Vec<String>,
}

pub fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Ok(o) = out {
            return String::from_utf8_lossy(&o.stdout)
                .trim()
                .eq_ignore_ascii_case("true");
        }
        false
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

#[cfg(windows)]
fn dns_lock(dir: &Path) -> Result<std::fs::File, String> {
    let file = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("dns.lock"))
        .map_err(|e| e.to_string())?;
    file.lock().map_err(|e| e.to_string())?;
    Ok(file)
}

pub fn set_system_dns_localhost(data_dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if !is_elevated() {
            return Err("绑定系统网卡 DNS (127.0.0.1:53) 需要管理员权限，请右键以管理员身份运行 AdGod，或继续使用免提权的代理内置 DoH/DoT 引擎。".into());
        }
        let owner = super::win_proxy::ensure_guard()?;
        let _lock = dns_lock(data_dir)?;
        let backup_path = data_dir.join("dns_backup.json");
        if backup_path.exists() {
            return Err("已有 DNS 备份，请先恢复原 DNS 再重新接管。".into());
        }
        let save_script = r#"
$ErrorActionPreference = 'Stop'
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
$result = foreach ($a in $adapters) {
  $dns4 = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4
  $dns6 = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6
  $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
  $reg = Get-ItemProperty -LiteralPath $regPath
  $reg6Path = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$($a.InterfaceGuid)"
  $reg6 = Get-ItemProperty -LiteralPath $reg6Path
  [PSCustomObject]@{ InterfaceIndex = $a.ifIndex; InterfaceGuid = [string]$a.InterfaceGuid; Dhcp = [string]::IsNullOrWhiteSpace([string]$reg.NameServer); ServerAddresses = @($dns4.ServerAddresses); Dhcp6 = [string]::IsNullOrWhiteSpace([string]$reg6.NameServer); ServerAddresses6 = @($dns6.ServerAddresses) }
}
$result | ConvertTo-Json -Compress
"#;
        let save = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", save_script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if !save.status.success() {
            return Err(String::from_utf8_lossy(&save.stderr).trim().to_string());
        }
        let raw = String::from_utf8_lossy(&save.stdout).trim().to_string();
        let adapters: Vec<DnsAdapterBackup> = if raw.is_empty() {
            Vec::new()
        } else if raw.starts_with('[') {
            serde_json::from_str(&raw).map_err(|e| format!("读取网卡 DNS 配置失败: {e}"))?
        } else {
            vec![serde_json::from_str(&raw).map_err(|e| format!("读取网卡 DNS 配置失败: {e}"))?]
        };
        if adapters.is_empty() {
            return Err("没有找到活动网卡，未修改 DNS。".into());
        }
        if adapters.iter().any(|a| {
            (!a.dhcp && a.server_addresses.is_empty())
                || a.dhcp6.is_none()
                || (a.dhcp6 == Some(false) && a.server_addresses6.is_empty())
        }) {
            return Err("DNS 备份不完整，已取消接管。".into());
        }
        use std::io::Write;
        // Preserve all adapter fields (including InterfaceGuid) for PowerShell.
        let mut records: serde_json::Value =
            serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let list = match &mut records {
            serde_json::Value::Array(list) => list.as_mut_slice(),
            single => std::slice::from_mut(single),
        };
        for record in list {
            record["Owner"] = owner.to_string().into();
        }
        let tmp = data_dir.join(format!("dns-{owner}.tmp"));
        let mut file = std::fs::File::create_new(&tmp).map_err(|e| e.to_string())?;
        let saved = file
            .write_all(records.to_string().as_bytes())
            .and_then(|_| file.sync_all());
        drop(file);
        if let Err(e) = saved.and_then(|_| std::fs::rename(&tmp, &backup_path)) {
            let _ = std::fs::remove_file(tmp);
            return Err(e.to_string());
        }
        if let Err(e) = run_dns_script(&backup_path, "apply", Some(owner)) {
            return match restore_locked(&backup_path, Some(owner)) {
                Ok(()) => Err(e),
                Err(rb) => Err(format!("{e}；回滚未完成，已保留备份：{rb}")),
            };
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Unsupported OS".into())
    }
}

#[cfg(windows)]
fn run_dns_script(path: &Path, mode: &str, owner: Option<uuid::Uuid>) -> Result<(), String> {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("dns_config.ps1"),
        ])
        .env("ADGOD_DNS_BACKUP", path)
        .env("ADGOD_DNS_MODE", mode)
        .env("ADGOD_DNS_SERIALIZE", "1")
        .env(
            "ADGOD_DNS_OWNER",
            owner.map(|v| v.to_string()).unwrap_or_default(),
        )
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(windows)]
fn restore_locked(path: &Path, owner: Option<uuid::Uuid>) -> Result<(), String> {
    run_dns_script(path, "restore", owner)?;
    std::fs::remove_file(path).map_err(|e| format!("清理 DNS 备份失败: {e}"))
}

#[cfg(windows)]
fn owned_by(raw: &str, id: uuid::Uuid) -> bool {
    let matches = |a: &DnsAdapterBackup| a.owner == Some(id);
    if raw.trim_start().starts_with('[') {
        serde_json::from_str::<Vec<DnsAdapterBackup>>(raw)
            .is_ok_and(|list| !list.is_empty() && list.iter().all(matches))
    } else {
        serde_json::from_str::<DnsAdapterBackup>(raw).is_ok_and(|a| matches(&a))
    }
}

#[cfg(windows)]
pub(super) fn recover_owned_dns(dir: &Path, id: uuid::Uuid) {
    let path = dir.join("dns_backup.json");
    if !path.exists() {
        return;
    }
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        let Ok(_lock) = dns_lock(dir) else { continue };
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return;
        };
        if !owned_by(&raw, id) || restore_locked(&path, Some(id)).is_ok() {
            return;
        }
    }
}

pub fn restore_system_dns_dhcp(data_dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if !is_elevated() {
            return Err("恢复系统网卡 DNS 需要管理员权限。".into());
        }
        let _lock = dns_lock(data_dir)?;
        let backup_path = data_dir.join("dns_backup.json");
        if !backup_path.exists() {
            return Err(
                "找不到 AdGod 保存的网卡 DNS 配置，已拒绝重置为 DHCP 以免丢失用户设置。".into(),
            );
        }
        restore_locked(&backup_path, None)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn guard_requires_its_own_complete_snapshot() {
        let id = uuid::Uuid::new_v4();
        let row = format!(r#"{{"InterfaceIndex":7,"Owner":"{id}"}}"#);
        assert!(owned_by(&row, id));
        assert!(owned_by(&format!("[{row},{row}]"), id));
        assert!(!owned_by(&row, uuid::Uuid::new_v4()));
        assert!(!owned_by(&format!(r#"[{row},{{"InterfaceIndex":8}}]"#), id));
        assert!(!owned_by("[]", id));
        assert!(!owned_by("{", id));
    }

    #[test]
    fn dns_backup_deserializes_ipv4_ipv6_and_legacy_records() {
        let current = r#"{"InterfaceIndex":7,"Dhcp":false,"ServerAddresses":["1.1.1.1"],"Dhcp6":false,"ServerAddresses6":["2606:4700:4700::1111"]}"#;
        let parsed: DnsAdapterBackup = serde_json::from_str(current).unwrap();
        assert_eq!(parsed.server_addresses6, ["2606:4700:4700::1111"]);
        assert_eq!(parsed.dhcp6, Some(false));

        let legacy = r#"{"InterfaceIndex":8,"Dhcp":true,"ServerAddresses":[]}"#;
        let parsed: DnsAdapterBackup = serde_json::from_str(legacy).unwrap();
        assert!(parsed.dhcp);
        assert_eq!(parsed.dhcp6, None);
        assert!(parsed.server_addresses6.is_empty());
    }
}
