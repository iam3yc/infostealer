//! Firefox logins: key4.db (3DES and PBES2/AES) + logins.json, own DER reader.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OpenFlags};
use sha1::Sha1;
use std::path::{Path, PathBuf};

use crate::paths;
use crate::util::append_report;

const CKA_ID: [u8; 16] = [
    0xf8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];

type TripleDes = cbc::Decryptor<des::TdesEde3>;
type AesCbc = cbc::Decryptor<aes::Aes256>;

mod oid {
    pub const PBE_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03];
    pub const PBE_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
    pub const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
    pub const AES_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
}

#[derive(Debug)]
enum Node {
    Constructed(Vec<Node>),
    Value(Vec<u8>),
}

fn tlv(data: &[u8], mut pos: usize) -> Option<(u8, usize, usize)> {
    let tag = *data.get(pos)?;
    pos += 1;
    let first = *data.get(pos)? as usize;
    pos += 1;
    let length = if first & 0x80 != 0 {
        let count = first & 0x7f;
        let mut value = 0usize;
        for _ in 0..count {
            value = (value << 8) | *data.get(pos)? as usize;
            pos += 1;
        }
        value
    } else {
        first
    };
    Some((tag, pos, pos + length))
}

fn parse_at(data: &[u8], pos: usize) -> Option<(Node, usize)> {
    let (tag, start, end) = tlv(data, pos)?;
    let body = data.get(start..end)?;
    if tag & 0x20 != 0 {
        let mut children = Vec::new();
        let mut inner = 0;
        while inner < body.len() {
            let (child, next) = parse_at(body, inner)?;
            children.push(child);
            inner = next;
        }
        return Some((Node::Constructed(children), end));
    }
    Some((Node::Value(body.to_vec()), end))
}

fn parse(data: &[u8]) -> Option<Node> {
    parse_at(data, 0).map(|(node, _)| node)
}

fn children(node: &Node) -> Option<&[Node]> {
    match node {
        Node::Constructed(list) => Some(list),
        _ => None,
    }
}

fn value(node: &Node) -> Option<&[u8]> {
    match node {
        Node::Value(v) => Some(v),
        _ => None,
    }
}

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = <Hmac<Sha1>>::new_from_slice(key).expect("hmac key");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().to_vec()
}

fn sha1(parts: &[&[u8]]) -> Vec<u8> {
    use sha1::Digest;
    let mut hasher = Sha1::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().to_vec()
}

fn moz3des(global_salt: &[u8], salt: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let hp = sha1(&[global_salt]);
    let mut padded = salt.to_vec();
    padded.resize(20, 0);
    let chp = sha1(&[&hp, salt]);
    let k1 = hmac_sha1(&chp, &[&padded, salt]);
    let tk = hmac_sha1(&chp, &[&padded]);
    let k2 = hmac_sha1(&chp, &[&tk, salt]);
    let material = [k1, k2].concat();
    let key: [u8; 24] = material.get(..24)?.try_into().ok()?;
    let iv: [u8; 8] = material.get(material.len() - 8..)?.try_into().ok()?;
    let mut buffer = data.to_vec();
    let plain = TripleDes::new(&key.into(), &iv.into()).decrypt_padded_mut::<Pkcs7>(&mut buffer).ok()?;
    Some(plain.to_vec())
}

pub fn pbe(blob: &[u8], global_salt: &[u8]) -> Option<(Vec<u8>, bool)> {
    let root = parse(blob)?;
    let outer = children(&root)?;
    let algorithm = children(outer.first()?)?;
    let algo = value(algorithm.first()?)?;
    let params = children(algorithm.get(1)?)?;
    let encrypted = value(outer.get(1)?)?;

    if algo == oid::PBE_3DES {
        let salt = value(params.first()?)?;
        return Some((moz3des(global_salt, salt, encrypted)?, false));
    }
    if algo == oid::PBE_PBES2 {
        let scheme = children(params.first()?)?;
        let cipher = children(params.get(1)?)?;
        if value(scheme.first()?)? != oid::PBKDF2 || value(cipher.first()?)? != oid::AES_CBC {
            return None;
        }
        let kdf = children(scheme.get(1)?)?;
        let salt = value(kdf.first()?)?;
        let rounds = value(kdf.get(1)?)?;
        let rounds = rounds.iter().fold(0u32, |acc, b| (acc << 8) | *b as u32);
        let mut derived = vec![0u8; 32];
        let hp = sha1(&[global_salt]);
        pbkdf2::pbkdf2::<Hmac<Sha1>>(&hp, salt, rounds, &mut derived).ok()?;
        let mut iv = vec![0x04, 0x0e];
        iv.extend_from_slice(value(cipher.get(1)?)?);
        let mut buffer = encrypted.to_vec();
        let plain = AesCbc::new_from_slices(&derived, &iv)
            .ok()?
            .decrypt_padded_mut::<Pkcs7>(&mut buffer)
            .ok()?;
        return Some((plain.to_vec(), true));
    }
    None
}

pub struct MasterKey {
    pub material: Vec<u8>,
    pub aes: bool,
}

pub fn master_key(profile: &Path) -> Option<MasterKey> {
    let db = profile.join("key4.db");
    if !db.is_file() {
        return None;
    }
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let (global_salt, item2): (Vec<u8>, Vec<u8>) = conn
        .query_row("SELECT item1, item2 FROM metadata WHERE id='password'", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .ok()?;
    let (check, _) = pbe(&item2, &global_salt)?;
    if !check.starts_with(b"password-check") {
        return None;
    }
    let mut statement = conn.prepare("SELECT a11, a102 FROM nssPrivate").ok()?;
    let rows = statement
        .query_map([], |row| Ok((row.get::<_, Option<Vec<u8>>>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)))
        .ok()?;
    for row in rows.flatten() {
        let (Some(a11), Some(a102)) = row else { continue };
        if a102 != CKA_ID {
            continue;
        }
        let (key, aes) = pbe(&a11, &global_salt)?;
        return Some(MasterKey { material: key, aes });
    }
    None
}

fn decode_field(encoded: &str) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD.decode(encoded).ok()?;
    let root = parse(&raw)?;
    let nodes = children(&root)?;
    let key_id = value(nodes.first()?)?.to_vec();
    let cipher = children(nodes.get(1)?)?;
    let iv = value(cipher.get(1)?)?.to_vec();
    let ciphertext = value(nodes.get(2)?)?.to_vec();
    Some((key_id, iv, ciphertext))
}

pub fn decrypt_field(key: &MasterKey, encoded: &str) -> Option<String> {
    let (key_id, iv, ciphertext) = decode_field(encoded)?;
    if key_id != CKA_ID {
        return None;
    }
    let mut buffer = ciphertext;
    let plain = if key.aes {
        let material: [u8; 32] = key.material.get(..32)?.try_into().ok()?;
        let iv: [u8; 16] = iv.get(..16)?.try_into().ok()?;
        let mut buffer = buffer;
        let plain = AesCbc::new(&material.into(), &iv.into())
            .decrypt_padded_mut::<Pkcs7>(&mut buffer)
            .ok()?;
        return Some(String::from_utf8_lossy(plain).into_owned());
    } else {
        let material: [u8; 24] = key.material.get(..24)?.try_into().ok()?;
        let iv: [u8; 8] = iv.get(..8)?.try_into().ok()?;
        let plain = TripleDes::new(&material.into(), &iv.into())
            .decrypt_padded_mut::<Pkcs7>(&mut buffer)
            .ok()?;
        return Some(String::from_utf8_lossy(plain).into_owned());
    };
    #[allow(unreachable_code)]
    Some(String::from_utf8_lossy(plain).into_owned())
}

fn roots() -> Vec<PathBuf> {
    let roaming = paths::appdata();
    [
        "Mozilla\\Firefox\\Profiles",
        "Waterfox\\Profiles",
        "librewolf\\Profiles",
        "Moonchild Productions\\Pale Moon\\Profiles",
        "Thunderbird\\Profiles",
    ]
    .iter()
    .map(|rel| roaming.join(rel))
    .filter(|p| p.is_dir())
    .collect()
}

pub fn extract(out_root: &Path) -> usize {
    let mut total = 0;
    for root in roots() {
        let Ok(entries) = std::fs::read_dir(&root) else { continue };
        for entry in entries.flatten() {
            let profile = entry.path();
            if !profile.is_dir() {
                continue;
            }
            let Some(key) = master_key(&profile) else { continue };
            let Ok(logins) = std::fs::read_to_string(profile.join("logins.json")) else { continue };
            let Ok(json) = serde_json::from_str::<serde_json::Value>(&logins) else { continue };
            let Some(list) = json.get("logins").and_then(|v| v.as_array()) else { continue };

            let mut rows = Vec::new();
            for item in list {
                let Some(user_field) = item.get("encryptedUsername").and_then(|v| v.as_str()) else { continue };
                let Some(pass_field) = item.get("encryptedPassword").and_then(|v| v.as_str()) else { continue };
                let (Some(user), Some(password)) = (decrypt_field(&key, user_field), decrypt_field(&key, pass_field))
                else {
                    continue;
                };
                let host = item
                    .get("hostname")
                    .or_else(|| item.get("formSubmitURL"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                rows.push(vec![host.to_string(), user, password]);
            }
            if rows.is_empty() {
                continue;
            }
            let dest = out_root.join(format!("{}_{}", root.parent().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), profile.file_name().map(|n| n.to_string_lossy()).unwrap_or_default()));
            total += append_report(&dest.join("passwords.txt"), "url\tusername\tpassword", &rows);

            for db in ["cookies.sqlite", "places.sqlite", "formhistory.sqlite"] {
                crate::util::copy_sqlite(&profile.join(db), &dest.join(db));
            }
        }
    }
    total
}
