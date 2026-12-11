//! DPAPI wrapper (CryptUnprotectData), no external dependency.

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

pub fn unprotect(data: &[u8], machine_scope: bool) -> Option<Vec<u8>> {
    if data.is_empty() {
        return Some(Vec::new());
    }
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let flags = CRYPTPROTECT_UI_FORBIDDEN | if machine_scope { CRYPTPROTECT_LOCAL_MACHINE } else { 0 };
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
            &mut output,
        )
    };
    if ok == 0 {
        return None;
    }
    let plain = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    let _ = unsafe { LocalFree(output.pbData as *mut core::ffi::c_void) };
    Some(plain)
}

pub fn unprotect_prefixed_b64(value: &str, prefix: &[u8], machine_scope: bool) -> Option<Vec<u8>> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD.decode(value).ok()?;
    let body = raw.strip_prefix(prefix).unwrap_or(&raw);
    unprotect(body, machine_scope)
}
