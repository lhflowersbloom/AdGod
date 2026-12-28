use std::process::Command;
use std::path::Path;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DnsAdapterBackup {
    #[serde(rename = "InterfaceIndex")]
    interface_index: u32,
    #[serde(rename = "Dhcp", default)]
    dhcp: bool,
    #[serde(rename = "ServerAddresses", default)]
    server_addresses: Vec<String>,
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

pub fn set_system_dns_localhost(data_dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if !is_elevated() {
            return Err("绑定系统网卡 DNS (127.0.0.1:53) 需要管理员权限，请右键以管理员身份运行 AdGod，或继续使用免提权的代理内置 DoH/DoT 引擎。".into());
        }
        let backup_path = data_dir.join("dns_backup.json");
        let save_script = r#"
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
$result = foreach ($a in $adapters) {
  $dns = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4
  $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
  $reg = Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue
  [PSCustomObject]@{ InterfaceIndex = $a.ifIndex; Dhcp = [string]::IsNullOrWhiteSpace([string]$reg.NameServer); ServerAddresses = @($dns.ServerAddresses) }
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
        let _: Vec<DnsAdapterBackup> = if raw.is_empty() {
            Vec::new()
        } else if raw.starts_with('[') {
            serde_json::from_str(&raw).map_err(|e| format!("读取网卡 DNS 配置失败: {e}"))?
        } else {
            vec![serde_json::from_str(&raw).map_err(|e| format!("读取网卡 DNS 配置失败: {e}"))?]
        };
        std::fs::write(&backup_path, raw).map_err(|e| format!("保存网卡 DNS 配置失败: {e}"))?;
        let script = r#"
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }
foreach ($a in $adapters) {
  Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @('127.0.0.1')
}
Clear-DnsClientCache
"#;
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(script)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        Err("Unsupported OS".into())
    }
}

pub fn restore_system_dns_dhcp(data_dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        if !is_elevated() {
            return Err("恢复系统网卡 DNS 需要管理员权限。".into());
        }
        let backup_path = data_dir.join("dns_backup.json");
        if !backup_path.exists() {
            return Err("找不到 AdGod 保存的网卡 DNS 配置，已拒绝重置为 DHCP 以免丢失用户设置。".into());
        }
        let backup_path_ps = backup_path.to_string_lossy().replace('\'', "''");
        let script = format!(r#"
$saved = Get-Content -Raw -LiteralPath '{backup_path_ps}' | ConvertFrom-Json
foreach ($a in @($saved)) {{
  if ($a.Dhcp) {{
    Set-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -ResetServerAddresses
  }} elseif (@($a.ServerAddresses).Count -gt 0) {{
    Set-DnsClientServerAddress -InterfaceIndex $a.InterfaceIndex -ServerAddresses @($a.ServerAddresses)
  }}
}}
Clear-DnsClientCache
"#);
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(script)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if out.status.success() {
            let _ = std::fs::remove_file(backup_path);
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(())
    }
}
