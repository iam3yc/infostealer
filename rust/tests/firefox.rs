//! Firefox key4.db parity: 3DES and PBES2/AES vectors built like real NSS data.

use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rusqlite::Connection;
use sha1::Sha1;
use svcnotify::firefox::{decrypt_field, master_key, MasterKey};

type TripleDesEnc = cbc::Encryptor<des::TdesEde3>;
type AesEnc = cbc::Encryptor<aes::Aes256>;

const CKA_ID: [u8; 16] = [0xf8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const PBE_3DES: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03];
const PBE_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const AES_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let bytes = (content.len() as u64).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (8 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = <Hmac<Sha1>>::new_from_slice(key).unwrap();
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

fn moz3des_encrypt(global_salt: &[u8], salt: &[u8], data: &[u8]) -> Vec<u8> {
    let hp = sha1(&[global_salt]);
    let mut padded = salt.to_vec();
    padded.resize(20, 0);
    let chp = sha1(&[&hp, salt]);
    let k1 = hmac_sha1(&chp, &[&padded, salt]);
    let tk = hmac_sha1(&chp, &[&padded]);
    let k2 = hmac_sha1(&chp, &[&tk, salt]);
    let material = [k1, k2].concat();
    let key: [u8; 24] = material[..24].try_into().unwrap();
    let iv: [u8; 8] = material[material.len() - 8..].try_into().unwrap();
    TripleDesEnc::new(&key.into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(data)
}

fn pbe_blob(global_salt: &[u8], salt: &[u8], clear: &[u8]) -> Vec<u8> {
    let inner = seq(&[&der(0x06, PBE_3DES), &seq(&[&der(0x04, salt), &der(0x02, &[1])])]);
    seq(&[&inner, &der(0x04, &moz3des_encrypt(global_salt, salt, clear))])
}

fn pbes2_blob(global_salt: &[u8], salt: &[u8], iv14: &[u8], clear: &[u8]) -> Vec<u8> {
    let mut derived = vec![0u8; 32];
    let hp = sha1(&[global_salt]);
    pbkdf2::pbkdf2::<Hmac<Sha1>>(&hp, salt, 1000, &mut derived).unwrap();
    let mut iv = vec![0x04, 0x0e];
    iv.extend_from_slice(iv14);
    let encrypted = AesEnc::new_from_slices(&derived, &iv).unwrap()
        .encrypt_padded_vec_mut::<Pkcs7>(clear);
    let kdf = seq(&[
        &der(0x04, salt),
        &der(0x02, &1000u16.to_be_bytes()),
        &der(0x02, &[0x20]),
        &seq(&[&der(0x06, HMAC_SHA256)]),
    ]);
    let scheme = seq(&[&der(0x06, PBKDF2), &kdf]);
    let cipher = seq(&[&der(0x06, AES_CBC), &der(0x04, iv14)]);
    seq(&[&seq(&[&der(0x06, PBE_PBES2), &seq(&[&scheme, &cipher])]), &der(0x04, &encrypted)])
}

fn field_blob(cipher_oid: &[u8], iv: &[u8], ciphertext: &[u8]) -> String {
    use base64::Engine;
    let body = seq(&[
        &der(0x04, &CKA_ID),
        &seq(&[&der(0x06, cipher_oid), &der(0x04, iv)]),
        &der(0x04, ciphertext),
    ]);
    base64::engine::general_purpose::STANDARD.encode(body)
}

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("svcff_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_profile(name: &str, aes: bool) -> std::path::PathBuf {
    let profile = temp(name);
    let global_salt = [0x11u8; 20];
    let key_material = if aes { vec![0x42u8; 48] } else { vec![0x42u8; 32] };

    let (check, key_entry) = if aes {
        (
            pbes2_blob(&global_salt, &[0x21u8; 32], &[0x31u8; 14], b"password-check\x02\x02"),
            pbes2_blob(&global_salt, &[0x22u8; 32], &[0x32u8; 14], &key_material),
        )
    } else {
        (
            pbe_blob(&global_salt, &[0x21u8; 20], b"password-check\x02\x02"),
            pbe_blob(&global_salt, &[0x22u8; 20], &key_material),
        )
    };

    let conn = Connection::open(profile.join("key4.db")).unwrap();
    conn.execute_batch(
        "CREATE TABLE metadata (id TEXT, item1 BLOB, item2 BLOB);
         CREATE TABLE nssPrivate (a11 BLOB, a102 BLOB);",
    )
    .unwrap();
    conn.execute("INSERT INTO metadata VALUES ('password', ?, ?)", rusqlite::params![global_salt, check]).unwrap();
    conn.execute("INSERT INTO nssPrivate VALUES (?, ?)", rusqlite::params![key_entry, &CKA_ID[..]]).unwrap();
    drop(conn);

    let iv_len = if aes { 16 } else { 8 };
    let iv = vec![0x55u8; iv_len];
    let user = if aes {
        AesEnc::new_from_slices(&key_material[..32], &iv).unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(b"alice")
    } else {
        TripleDesEnc::new_from_slices(&key_material[..24], &iv).unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(b"alice")
    };
    let pass = if aes {
        AesEnc::new_from_slices(&key_material[..32], &iv).unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(b"s3cr3t")
    } else {
        TripleDesEnc::new_from_slices(&key_material[..24], &iv).unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(b"s3cr3t")
    };
    let oid: &[u8] = if aes { AES_CBC } else { &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07] };
    let logins = format!(
        "{{\"logins\":[{{\"hostname\":\"https://bank.test\",\"encryptedUsername\":\"{}\",\"encryptedPassword\":\"{}\"}}]}}",
        field_blob(oid, &iv, &user),
        field_blob(oid, &iv, &pass)
    );
    std::fs::write(profile.join("logins.json"), logins).unwrap();
    profile
}

fn round_trip(aes: bool) {
    let profile = build_profile(if aes { "aes" } else { "3des" }, aes);
    let key: MasterKey = master_key(&profile).expect("master key");
    assert_eq!(key.aes, aes);
    let logins: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(profile.join("logins.json")).unwrap()).unwrap();
    let entry = &logins["logins"][0];
    let user = decrypt_field(&key, entry["encryptedUsername"].as_str().unwrap()).unwrap();
    let pass = decrypt_field(&key, entry["encryptedPassword"].as_str().unwrap()).unwrap();
    assert_eq!((user.as_str(), pass.as_str()), ("alice", "s3cr3t"));
}

#[test]
fn three_des_profile_decrypts() {
    round_trip(false);
}

#[test]
fn aes_profile_decrypts() {
    round_trip(true);
}

#[test]
fn broken_db_is_none() {
    let dir = temp("broken");
    std::fs::write(dir.join("key4.db"), b"nope").unwrap();
    assert!(master_key(&dir).is_none());
}

#[test]
fn password_check_marker_decrypts() {
    let profile = build_profile("dbg", false);
    let conn = Connection::open(profile.join("key4.db")).unwrap();
    let (salt, item2): (Vec<u8>, Vec<u8>) = conn
        .query_row("SELECT item1, item2 FROM metadata WHERE id='password'", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    let (plain, aes) = svcnotify::firefox::pbe(&item2, &salt).expect("check blob");
    assert!(!aes);
    assert_eq!(plain, b"password-check\x02\x02");
}
