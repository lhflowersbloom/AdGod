use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
struct NativeEnvelope {
    method: String,
    path: String,
    #[serde(default)]
    headers: std::collections::HashMap<String, String>,
    #[serde(default)]
    body: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct NativeResponse {
    status: u16,
    body: String,
}

const HOST_NAME: &str = "com.adgod.bridge";
const CHROME_EXTENSION_ID: &str = "cpgapfjlkijhhdilpgljlaieafilbefm";

pub fn is_native_host_invocation() -> bool {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows::Win32::Storage::FileSystem::{GetFileType, FILE_TYPE_PIPE};
        use windows::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
        let handle = GetStdHandle(STD_INPUT_HANDLE).ok();
        return handle
            .map(|h| GetFileType(h) == FILE_TYPE_PIPE)
            .unwrap_or(false);
    }
    #[cfg(not(target_os = "windows"))]
    false
}

pub fn register_native_host(data_dir: &Path) {
    #[cfg(target_os = "windows")]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};
        use winreg::RegKey;
        let Ok(current_exe) = std::env::current_exe() else {
            return;
        };
        let exe = current_exe
            .parent()
            .map(|dir| dir.join("adgod-native-host.exe"))
            .filter(|path| path.exists())
            .unwrap_or(current_exe);
        let chrome_manifest = data_dir.join("native-messaging-host-chrome.json");
        let firefox_manifest = data_dir.join("native-messaging-host-firefox.json");
        let chrome_json = serde_json::json!({
            "name": HOST_NAME,
            "description": "AdGod desktop bridge",
            "path": exe,
            "type": "stdio",
            "allowed_origins": [format!("chrome-extension://{CHROME_EXTENSION_ID}/")]
        });
        let firefox_json = serde_json::json!({
            "name": HOST_NAME,
            "description": "AdGod desktop bridge",
            "path": exe,
            "type": "stdio",
            "allowed_extensions": ["adgod-adblocker@adgod.app"]
        });
        if std::fs::create_dir_all(data_dir).is_ok()
            && std::fs::write(
                &chrome_manifest,
                serde_json::to_vec_pretty(&chrome_json).unwrap_or_default(),
            )
            .is_ok()
            && std::fs::write(
                &firefox_manifest,
                serde_json::to_vec_pretty(&firefox_json).unwrap_or_default(),
            )
            .is_ok()
        {
            let hkcu = RegKey::predef(HKEY_CURRENT_USER);
            for (key_path, manifest) in [
                (
                    "Software\\Google\\Chrome\\NativeMessagingHosts\\com.adgod.bridge",
                    &chrome_manifest,
                ),
                (
                    "Software\\Microsoft\\Edge\\NativeMessagingHosts\\com.adgod.bridge",
                    &chrome_manifest,
                ),
                (
                    "Software\\Mozilla\\NativeMessagingHosts\\com.adgod.bridge",
                    &firefox_manifest,
                ),
            ] {
                if let Ok((key, _)) = hkcu.create_subkey_with_flags(key_path, KEY_WRITE) {
                    let _ = key.set_value("", &manifest.to_string_lossy().to_string());
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = data_dir;
}

pub fn run_native_host() {
    #[cfg(target_os = "windows")]
    {
        let result = tauri::async_runtime::block_on(async { run_native_host_async().await });
        if let Err(error) = result {
            let _ = write_native_message(&serde_json::json!({ "error": error }));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = write_native_message(&serde_json::json!({ "error": "Windows only" }));
    }
}

#[cfg(target_os = "windows")]
async fn run_native_host_async() -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ClientOptions;

    let data_dir = directories::ProjectDirs::from("com", "AdGod", "AdGod")
        .map(|p| p.data_dir().to_path_buf())
        .ok_or_else(|| "无法定位 AdGod 数据目录".to_string())?;
    let pipe_file = data_dir.join("bridge_pipe_name");
    let pipe_name = tokio::fs::read_to_string(pipe_file)
        .await
        .map_err(|e| format!("无法读取桌面端管道: {e}"))?;
    let pipe_name = pipe_name.trim();
    let mut pipe = ClientOptions::new()
        .open(pipe_name)
        .map_err(|e| format!("无法连接 AdGod Named Pipe: {e}"))?;

    loop {
        let Some(message) = read_native_message().map_err(|e| e.to_string())? else {
            break;
        };
        let encoded = serde_json::to_vec(&message).map_err(|e| e.to_string())?;
        pipe.write_u32_le(encoded.len() as u32)
            .await
            .map_err(|e| e.to_string())?;
        pipe.write_all(&encoded).await.map_err(|e| e.to_string())?;
        pipe.flush().await.map_err(|e| e.to_string())?;
        let len = pipe.read_u32_le().await.map_err(|e| e.to_string())? as usize;
        if len > 4 * 1024 * 1024 {
            return Err("桌面端响应过大".into());
        }
        let mut response = vec![0u8; len];
        pipe.read_exact(&mut response)
            .await
            .map_err(|e| e.to_string())?;
        write_native_message_bytes(&response).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn read_native_message() -> std::io::Result<Option<NativeEnvelope>> {
    let mut stdin = std::io::stdin().lock();
    let mut len = [0u8; 4];
    if stdin.read_exact(&mut len).is_err() {
        return Ok(None);
    }
    let size = u32::from_le_bytes(len) as usize;
    if size == 0 || size > 4 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "native message too large",
        ));
    }
    let mut body = vec![0u8; size];
    stdin.read_exact(&mut body)?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

fn write_native_message(value: &serde_json::Value) -> std::io::Result<()> {
    write_native_message_bytes(&serde_json::to_vec(value).unwrap_or_default())
}

fn write_native_message_bytes(body: &[u8]) -> std::io::Result<()> {
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(&(body.len() as u32).to_le_bytes())?;
    stdout.write_all(body)?;
    stdout.flush()
}

#[cfg(target_os = "windows")]
pub async fn start_pipe_server(state: crate::state::AppState) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ServerOptions;
    let pipe_name = format!(r"\\.\pipe\AdGod-{}", Uuid::new_v4().simple());
    std::fs::write(state.data_dir.join("bridge_pipe_name"), &pipe_name)
        .map_err(|e| e.to_string())?;
    let mut first = true;
    loop {
        let mut options = ServerOptions::new();
        if first {
            options.first_pipe_instance(true);
        }
        first = false;
        let server = options.create(&pipe_name).map_err(|e| e.to_string())?;
        server.connect().await.map_err(|e| e.to_string())?;
        let port = state.bridge.status().1;
        let secret = state.bridge.protocol_secret().to_string();
        tokio::spawn(async move {
            let secret = secret;
            let mut pipe = server;
            loop {
                let len = match pipe.read_u32_le().await {
                    Ok(v) => v as usize,
                    Err(_) => break,
                };
                if len == 0 || len > 4 * 1024 * 1024 {
                    break;
                }
                let mut bytes = vec![0u8; len];
                if pipe.read_exact(&mut bytes).await.is_err() {
                    break;
                }
                let Ok(msg) = serde_json::from_slice::<NativeEnvelope>(&bytes) else {
                    break;
                };
                let client = reqwest::Client::builder().no_proxy().build();
                let Ok(client) = client else {
                    break;
                };
                let method = reqwest::Method::from_bytes(msg.method.as_bytes())
                    .unwrap_or(reqwest::Method::GET);
                let url = format!("http://127.0.0.1:{port}{}", msg.path);
                let mut request = client
                    .request(method, url)
                    .header("X-AdGod-Bridge", secret.clone())
                    .header(
                        "X-AdGod-Client",
                        msg.headers
                            .get("X-AdGod-Client")
                            .cloned()
                            .unwrap_or_else(|| format!("native:{}:browser", env!("CARGO_PKG_VERSION"))),
                    )
                    .header(
                        "X-AdGod-Mode",
                        msg.headers
                            .get("X-AdGod-Mode")
                            .cloned()
                            .unwrap_or_else(|| "auto".into()),
                    );
                if !msg.body.is_empty() {
                    request = request
                        .header("Content-Type", "application/json")
                        .body(msg.body);
                }
                let response = match request.send().await {
                    Ok(resp) => NativeResponse {
                        status: resp.status().as_u16(),
                        body: resp.text().await.unwrap_or_default(),
                    },
                    Err(error) => NativeResponse {
                        status: 502,
                        body: serde_json::json!({"ok": false, "error": error.to_string()})
                            .to_string(),
                    },
                };
                let encoded = serde_json::to_vec(&response).unwrap_or_default();
                let _ = pipe.write_u32_le(encoded.len() as u32).await;
                let _ = pipe.write_all(&encoded).await;
            }
        });
    }
}
