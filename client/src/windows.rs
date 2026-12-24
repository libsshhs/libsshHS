//! Windows-only ABI additions. All host buffers are borrowed for one call.
use sshhs_core::session::{Error, Result, Session};

unsafe fn bytes<'a>(ptr: *const u8, len: usize, limit: usize) -> Result<&'a [u8]> {
    if len == 0 || ptr.is_null() {
        return Err(Error::Invalid);
    }
    if len > limit {
        return Err(Error::KeyLimit);
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// # Safety
/// Pass a live client and a readable SSH host public key blob.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_set_rsa_host_key(
    ctx: *mut Session,
    key: *const u8,
    len: usize,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return Error::Invalid as i32;
    };
    unsafe { bytes(key, len, 1100) }
        .and_then(|b| ctx.set_rsa_host_key(b))
        .map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass a live client and a readable SSH public key blob for an external signer.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_set_public_key_blob(
    ctx: *mut Session,
    key: *const u8,
    len: usize,
    require_uv: u32,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return Error::Invalid as i32;
    };
    unsafe { bytes(key, len, 1100) }
        .and_then(|b| ctx.set_public_key_blob(b, require_uv))
        .map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass a live client, a readable armored file and the indicated passphrase bytes.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_set_rsa_key_file(
    ctx: *mut Session,
    file: *const u8,
    len: usize,
    pass: *const u8,
    pass_len: usize,
    max_rounds: u32,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return Error::Invalid as i32;
    };
    let pass = if pass_len == 0 {
        Ok(&[][..])
    } else {
        unsafe { bytes(pass, pass_len, 16384) }
    };
    pass.and_then(|password| {
        unsafe { bytes(file, len, 16384) }
            .and_then(|data| ctx.set_rsa_key_file(data, password, max_rounds))
    })
    .map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass a live client context before start.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_set_socks5(ctx: *mut Session) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return Error::Invalid as i32;
    };
    ctx.set_socks5().map_or_else(|e| e as i32, |_| 0)
}
