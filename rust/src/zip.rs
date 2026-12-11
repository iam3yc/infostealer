//! Minimal ZIP writer (stored entries) with part splitting.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

/// Fixed 1980-01-01 DOS date (month 1, day 1).
const DOS_DATE: u16 = 0x0021;

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

struct Entry {
    name: Vec<u8>,
    crc: u32,
    size: u32,
    offset: u32,
}

struct Part {
    path: PathBuf,
    writer: BufWriter<File>,
    entries: Vec<Entry>,
    offset: u32,
}

impl Part {
    fn open(path: &Path) -> std::io::Result<Self> {
        Ok(Self { path: path.to_path_buf(), writer: BufWriter::new(File::create(path)?), entries: vec![], offset: 0 })
    }

    fn add(&mut self, name: &str, data: &[u8]) -> std::io::Result<()> {
        let name = name.replace('\\', "/").into_bytes();
        let crc = crc32(data);
        let offset = self.offset;
        self.writer.write_all(&0x0403_4b50u32.to_le_bytes())?;
        self.writer.write_all(&20u16.to_le_bytes())?;
        self.writer.write_all(&[0x00, 0x08])?; // UTF-8 name flag
        self.writer.write_all(&0u16.to_le_bytes())?; // stored
        self.writer.write_all(&0u16.to_le_bytes())?; // time
        self.writer.write_all(&DOS_DATE.to_le_bytes())?;
        self.writer.write_all(&crc.to_le_bytes())?;
        self.writer.write_all(&(data.len() as u32).to_le_bytes())?;
        self.writer.write_all(&(data.len() as u32).to_le_bytes())?;
        self.writer.write_all(&(name.len() as u16).to_le_bytes())?;
        self.writer.write_all(&0u16.to_le_bytes())?;
        self.writer.write_all(&name)?;
        self.writer.write_all(data)?;
        let entry_len = name.len() as u32;
        self.entries.push(Entry { name, crc, size: data.len() as u32, offset });
        self.offset += 30 + entry_len + data.len() as u32;
        Ok(())
    }

    fn finish(mut self) -> Option<PathBuf> {
        let dir_offset = self.offset;
        let dir_size: u32 = self.entries.iter().map(|e| 46 + e.name.len() as u32).sum();
        for entry in &self.entries {
            self.writer.write_all(&0x0201_4b50u32.to_le_bytes()).ok()?; // central header
            self.writer.write_all(&20u16.to_le_bytes()).ok()?; // version made by
            self.writer.write_all(&20u16.to_le_bytes()).ok()?; // version needed
            self.writer.write_all(&[0x00, 0x08]).ok()?; // flags
            self.writer.write_all(&0u16.to_le_bytes()).ok()?; // stored
            self.writer.write_all(&0u16.to_le_bytes()).ok()?; // time
            self.writer.write_all(&DOS_DATE.to_le_bytes()).ok()?;
            self.writer.write_all(&entry.crc.to_le_bytes()).ok()?;
            self.writer.write_all(&entry.size.to_le_bytes()).ok()?;
            self.writer.write_all(&entry.size.to_le_bytes()).ok()?;
            self.writer.write_all(&(entry.name.len() as u16).to_le_bytes()).ok()?;
            self.writer.write_all(&0u16.to_le_bytes()).ok()?; // extra
            self.writer.write_all(&0u16.to_le_bytes()).ok()?; // comment
            self.writer.write_all(&0u16.to_le_bytes()).ok()?; // disk
            self.writer.write_all(&0u16.to_le_bytes()).ok()?; // internal attrs
            self.writer.write_all(&0u32.to_le_bytes()).ok()?; // external attrs
            self.writer.write_all(&entry.offset.to_le_bytes()).ok()?;
            self.writer.write_all(&entry.name).ok()?;
        }
        let count = self.entries.len() as u16;
        self.writer.write_all(&0x0605_4b50u32.to_le_bytes()).ok()?;
        self.writer.write_all(&0u16.to_le_bytes()).ok()?;
        self.writer.write_all(&0u16.to_le_bytes()).ok()?;
        self.writer.write_all(&count.to_le_bytes()).ok()?;
        self.writer.write_all(&count.to_le_bytes()).ok()?;
        self.writer.write_all(&dir_size.to_le_bytes()).ok()?;
        self.writer.write_all(&dir_offset.to_le_bytes()).ok()?;
        self.writer.write_all(&0u16.to_le_bytes()).ok()?;
        self.writer.flush().ok()?;
        Some(self.path.clone())
    }
}
/// Zip `src` into `stem.partNNN.zip` pieces of at most `part_bytes` raw data.
pub fn zip_dir(src: &Path, stem: &Path, part_bytes: u64) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect(src, src, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut parts = Vec::new();
    let mut current: Option<Part> = None;
    let mut size = 0u64;
    let mut index = 0;

    for (rel, path) in files {
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(_) => continue,
        };
        if current.is_none() || (size + data.len() as u64 > part_bytes && size > 0) {
            if let Some(part) = current.take() {
                if let Some(done) = part.finish() {
                    parts.push(done);
                }
            }
            index += 1;
            let name = format!("{}.part{index:03}.zip", stem.display());
            match Part::open(Path::new(&name)) {
                Ok(part) => {
                    current = Some(part);
                    size = 0;
                }
                Err(_) => return parts,
            }
        }
        if let Some(part) = current.as_mut() {
            if part.add(&rel, &data).is_ok() {
                size += data.len() as u64;
            }
        }
    }

    if let Some(part) = current.take() {
        if let Some(done) = part.finish() {
            parts.push(done);
        }
    }
    if parts.is_empty() {
        let name = format!("{}.zip", stem.display());
        if let Ok(mut part) = Part::open(Path::new(&name)) {
            let _ = part.add("empty.txt", b"no data collected\n");
            if let Some(done) = part.finish() {
                parts.push(done);
            }
        }
    }
    parts
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "desktop.ini" || name == "Thumbs.db" {
            continue;
        }
        if path.is_dir() {
            collect(root, &path, out);
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push((rel.to_string_lossy().to_string(), path.clone()));
            }
        }
    }
}
