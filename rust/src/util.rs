//! File helpers, logging, run guard.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn log(msg: &str) {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    println!("[{stamp}] {msg}");
}

/// Run a collector, turning a panic into an error string.
pub fn guard<T>(name: &str, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => {
            log(&format!("{name}: {err}"));
            Err(err)
        }
        Err(_) => {
            log(&format!("{name}: panic"));
            Err("panic".into())
        }
    }
}

pub fn mkdir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)
}

pub fn copy_file(src: &Path, dst: &Path, max_bytes: u64) -> Option<u64> {
    let meta = fs::metadata(src).ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    if let Some(parent) = dst.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::copy(src, dst).ok()?;
    Some(meta.len())
}

/// Recursive copy with glob-ish suffix filter, per-file and total caps.
pub fn copy_tree(
    src: &Path,
    dst: &Path,
    include: Option<&[&str]>,
    exclude: &[&str],
    max_bytes: u64,
    max_total: u64,
) -> u64 {
    let mut total = 0;
    let mut stack = vec![(src.to_path_buf(), PathBuf::new())];
    while let Some((dir, rel)) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if exclude.iter().any(|p| name.contains(&p.to_lowercase())) {
                continue;
            }
            let path = entry.path();
            let sub = rel.join(entry.file_name());
            if path.is_dir() {
                stack.push((path, sub));
                continue;
            }
            if let Some(patterns) = include {
                if !patterns.iter().any(|p| matches_pattern(&name, p)) {
                    continue;
                }
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if size > max_bytes || total + size > max_total {
                continue;
            }
            if let Some(parent) = (dst.join(&sub)).parent() {
                let _ = fs::create_dir_all(parent);
            }
            if fs::copy(&path, dst.join(&sub)).is_ok() {
                total += size;
            }
        }
    }
    total
}

fn matches_pattern(name: &str, pattern: &str) -> bool {
    let pattern = pattern.to_lowercase();
    match pattern.strip_prefix('*') {
        Some(suffix) => name.ends_with(suffix),
        None => name == pattern,
    }
}

/// Copy a live SQLite database plus its WAL/SHM siblings.
pub fn copy_sqlite(src: &Path, dst: &Path) -> bool {
    if copy_file(src, dst, u64::MAX / 2).is_none() {
        return false;
    }
    for suffix in ["-wal", "-shm"] {
        let side = PathBuf::from(format!("{}{}", src.display(), suffix));
        if side.is_file() {
            let _ = fs::copy(&side, PathBuf::from(format!("{}{}", dst.display(), suffix)));
        }
    }
    true
}

pub fn append_report(path: &Path, header: &str, rows: &[Vec<String>]) -> usize {
    if rows.is_empty() {
        return 0;
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    match fs::OpenOptions::new().create(true).append(true).open(path) {
        Ok(mut file) => {
            let _ = writeln!(file, "# {header}");
            for row in rows {
                let _ = writeln!(file, "{}", row.join("\t"));
            }
            rows.len()
        }
        Err(_) => 0,
    }
}

pub fn random_tag() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    format!("{:08x}", nanos)
}
