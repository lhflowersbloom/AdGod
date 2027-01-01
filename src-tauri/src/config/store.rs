use crate::config::models::AppSettings;
use crate::engine::userscripts::parse_userscript;
use std::fs;
use std::path::{Path, PathBuf};

pub const STARTER_COSMETIC_SCRIPT: &str =
    include_str!("../../assets/userscripts/cosmetic_helper.user.js");
pub const STARTER_CLEAN_READER_SCRIPT: &str =
    include_str!("../../assets/userscripts/clean_reader.user.js");

pub fn resolve_data_dir() -> PathBuf {
    if let Some(proj) = directories::ProjectDirs::from("com", "AdGod", "AdGod") {
        let dir = proj.data_dir().to_path_buf();
        let _ = ensure_subdirs(&dir);
        return dir;
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let dir = PathBuf::from(appdata).join("AdGod");
        let _ = ensure_subdirs(&dir);
        return dir;
    }
    let dir = PathBuf::from(".adgod_data");
    let _ = ensure_subdirs(&dir);
    dir
}

pub fn ensure_subdirs(data_dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(data_dir)?;
    fs::create_dir_all(data_dir.join("filters"))?;
    fs::create_dir_all(data_dir.join("certs"))?;
    fs::create_dir_all(data_dir.join("userscripts"))?;
    Ok(())
}

pub fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings.json")
}

pub fn load_settings(data_dir: &Path) -> AppSettings {
    let path = settings_path(data_dir);
    match fs::read_to_string(&path) {
        Ok(raw) => match serde_json::from_str::<AppSettings>(raw.trim_start_matches('\u{feff}')) {
            Ok(parsed) => return parsed,
            Err(err) => {
                tracing::error!("Invalid settings; leaving original file untouched: {err}");
                let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S-%f");
                let backup = data_dir.join(format!("settings.invalid-{stamp}.json"));
                if let Err(copy_err) = fs::copy(&path, &backup) {
                    tracing::error!("Could not preserve invalid settings: {copy_err}");
                }
                return AppSettings::default();
            }
        },
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            tracing::error!("Could not read settings: {err}");
            return AppSettings::default();
        }
        Err(_) => {}
    }
    // Pre-seed two clean example userscripts
    let extensions = vec![
        parse_userscript(
            "builtin-cosmetic-helper".into(),
            STARTER_COSMETIC_SCRIPT,
            None,
            true,
        ),
        parse_userscript(
            "builtin-clean-reader".into(),
            STARTER_CLEAN_READER_SCRIPT,
            None,
            false,
        ),
    ];
    let settings = AppSettings { extensions, ..Default::default() };
    let _ = save_settings(data_dir, &settings);
    settings
}

pub fn save_settings(data_dir: &Path, settings: &AppSettings) -> std::io::Result<()> {
    ensure_subdirs(data_dir)?;
    let path = settings_path(data_dir);
    let tmp = data_dir.join("settings.json.tmp");
    let content = serde_json::to_string_pretty(settings)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    fs::write(&tmp, content)?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_general_and_invalid_json_do_not_erase_settings() {
        let dir = std::env::temp_dir().join(format!("adgod_cfg_{}", uuid::Uuid::new_v4()));
        ensure_subdirs(&dir).unwrap();
        let path = settings_path(&dir);
        fs::write(&path, "\u{feff}{\"protectionEnabled\":true,\"general\":{\"autoUpdateFiltersHours\":0}}").unwrap();
        let cfg = load_settings(&dir);
        assert!(cfg.protection_enabled && cfg.general.close_to_tray);
        assert_eq!(cfg.general.auto_update_filters_hours, 0);
        fs::write(&path, "{bad").unwrap();
        assert!(!load_settings(&dir).protection_enabled);
        assert_eq!(fs::read_to_string(&path).unwrap(), "{bad");
        save_settings(&dir, &AppSettings::default()).unwrap();
        let preserved: Vec<_> = fs::read_dir(&dir).unwrap().filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("settings.invalid-"))
            .collect();
        assert_eq!(preserved.len(), 1);
        assert_eq!(fs::read_to_string(preserved[0].path()).unwrap(), "{bad");
        fs::remove_dir_all(dir).unwrap();
    }
}
