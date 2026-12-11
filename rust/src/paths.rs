//! Known Windows locations, ported from the Python reference.

use std::path::PathBuf;

pub fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).map(PathBuf::from).filter(|p| !p.as_os_str().is_empty())
}

pub fn home() -> PathBuf {
    env_path("USERPROFILE").unwrap_or_else(|| PathBuf::from("C:\\Users\\Public"))
}

pub fn appdata() -> PathBuf {
    env_path("APPDATA").unwrap_or_else(|| home().join("AppData\\Roaming"))
}

pub fn localappdata() -> PathBuf {
    env_path("LOCALAPPDATA").unwrap_or_else(|| home().join("AppData\\Local"))
}

pub fn programdata() -> PathBuf {
    env_path("PROGRAMDATA").unwrap_or_else(|| PathBuf::from("C:\\ProgramData"))
}

pub fn temp() -> PathBuf {
    std::env::temp_dir()
}

pub fn desktop() -> PathBuf {
    home().join("Desktop")
}

pub fn documents() -> PathBuf {
    home().join("Documents")
}

pub fn downloads() -> PathBuf {
    home().join("Downloads")
}
