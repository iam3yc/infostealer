//! Offline crypto/filter parity tests (no DPAPI needed: keys are injected).

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rusqlite::Connection;
use svcnotify::browser::chromium::Keyring;
use svcnotify::zip::zip_dir;

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("svctest_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn gcm_value(key: &[u8], text: &str) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    let mut nonce = [0u8; 12];
    for (i, byte) in nonce.iter_mut().enumerate() {
        *byte = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    let body = cipher.encrypt(Nonce::from_slice(&nonce), text.as_bytes()).unwrap();
    let mut out = b"v10".to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out
}

#[test]
fn gcm_round_trip() {
    let key = [7u8; 32];
    let keyring = Keyring::with_keys(vec![(*b"v10", key.to_vec()), (*b"v11", key.to_vec())]);
    assert_eq!(keyring.decrypt(&gcm_value(&key, "hunter2")).unwrap(), "hunter2");
}

#[test]
fn unknown_prefix_is_empty() {
    let keyring = Keyring::with_keys(vec![(*b"v10", vec![1u8; 32])]);
    assert!(keyring.decrypt(&[b'v', b'2', b'0', 0, 1, 2, 3, 4]).is_none());
}

#[test]
fn tampered_tag_fails() {
    let key = [9u8; 32];
    let keyring = Keyring::with_keys(vec![(*b"v10", key.to_vec())]);
    let mut value = gcm_value(&key, "x");
    let last = value.len() - 1;
    value[last] ^= 0xff;
    assert!(keyring.decrypt(&value).is_none());
}

#[test]
fn zip_parts_are_readable() {
    let dir = temp("zip");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let mut content = Vec::new();
    for index in 0..5 {
        let data = vec![index as u8; 2000];
        std::fs::write(src.join(format!("f{index}.bin")), &data).unwrap();
        content.push(data);
    }
    let parts = zip_dir(&src, &dir.join("arc"), 3000);
    assert!(parts.len() > 1);

    let mut names = 0;
    for part in &parts {
        let bytes = std::fs::read(part).unwrap();
        let mut offset = 0usize;
        while offset + 4 <= bytes.len() {
            if bytes[offset..offset + 4] == [0x50, 0x4b, 0x03, 0x04] {
                let name_len = u16::from_le_bytes([bytes[offset + 26], bytes[offset + 27]]) as usize;
                let extra = u16::from_le_bytes([bytes[offset + 28], bytes[offset + 29]]) as usize;
                let stored = u32::from_le_bytes(bytes[offset + 18..offset + 22].try_into().unwrap()) as usize;
                let crc = u32::from_le_bytes(bytes[offset + 14..offset + 18].try_into().unwrap());
                let data_start = offset + 30 + name_len + extra;
                let data = &bytes[data_start..data_start + stored];
                // verify CRC matches the source contents
                assert!(content.iter().any(|c| c == data), "unknown entry payload");
                assert_eq!(crc, crc32(data));
                names += 1;
                offset = data_start + stored;
            } else {
                offset += 1;
            }
        }
    }
    assert_eq!(names, 5);
}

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

#[test]
fn empty_dir_still_produces_archive() {
    let dir = temp("zip_empty");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    let parts = zip_dir(&src, &dir.join("arc"), 1000);
    assert_eq!(parts.len(), 1);
    assert!(std::fs::metadata(&parts[0]).unwrap().len() > 0);
}

#[test]
fn docs_filter_and_dedupe() {
    use svcnotify::docs;
    let dir = temp("docs");
    let src = dir.join("docs");
    std::fs::create_dir_all(src.join("nested")).unwrap();
    for name in ["a.pdf", "b.pdf", "dup.pdf", "c.exe"] {
        std::fs::write(src.join(name), b"0123456789").unwrap();
    }
    std::fs::write(src.join("nested").join("deep.docx"), b"0123456789").unwrap();

    let out = dir.join("out");
    let roots = [(src.clone(), "Documents")];
    assert_eq!(docs::extract_from(&out, &roots, 1024, 100), 4);
    assert!(!out.join("Documents").join("c.exe").exists());
    assert_eq!(docs::extract_from(&out, &roots, 1024, 100), 0);
    assert!(out.join("Documents").join("nested").join("deep.docx").is_file());
}

#[test]
fn cookie_export_is_netscape() {
    use svcnotify::browser::chromium;
    let key = [3u8; 32];
    let dir = temp("cookies");
    let db = dir.join("Cookies.db");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TABLE cookies (host_key, name, value, encrypted_value, path, expires_utc, is_secure, is_httponly);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO cookies VALUES ('.github.com','sid','',?,'/', 13300000000000000, 1, 1)",
        [gcm_value(&key, "cookie-value")],
    )
    .unwrap();
    drop(conn);

    let keyring = Keyring::with_keys(vec![(*b"v10", key.to_vec())]);
    let out = dir.join("cookies.txt");
    assert_eq!(chromium::dump_cookies(&db, &keyring, &out), 1);
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.starts_with("# Netscape HTTP Cookie File"));
    assert!(text.contains("#HttpOnly_.github.com"));
    assert!(text.contains("cookie-value"));
}

#[test]
fn login_export() {
    use svcnotify::browser::chromium;
    let key = [5u8; 32];
    let dir = temp("logins");
    let db = dir.join("Login Data");
    let conn = Connection::open(&db).unwrap();
    conn.execute_batch("CREATE TABLE logins (origin_url, username_value, password_value);").unwrap();
    conn.execute("INSERT INTO logins VALUES ('https://a.test','bob',?)", [gcm_value(&key, "pw")]).unwrap();
    drop(conn);

    let keyring = Keyring::with_keys(vec![(*b"v10", key.to_vec())]);
    let out = dir.join("pw.txt");
    assert_eq!(chromium::dump_logins(&db, &keyring, &out), 1);
    assert!(std::fs::read_to_string(&out).unwrap().contains("bob\tpw"));
}
