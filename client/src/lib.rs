use std::ffi::{c_char, c_void};

#[cfg(windows)]
mod windows;

sshhs_core::endpoint_api!(libsshHS_client_set_forward_endpoint);

/// # Safety
/// Pass null or a live client context before either start function.
#[cfg(windows)]
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_set_auth_method(
    ctx: *mut sshhs_core::session::Session,
    method: u32,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    ctx.set_auth_method(method).map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass a live client and a writable length. Borrow the result only until
/// the next poll or free of the client.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_auth_banner(
    ctx: *const sshhs_core::session::Session,
    length: *mut usize,
) -> *const u8 {
    let Some(length) = (unsafe { length.as_mut() }) else {
        return std::ptr::null();
    };
    let (data, size) =
        unsafe { ctx.as_ref() }.map_or((std::ptr::null(), 0), |session| session.auth_banner());
    *length = size;
    data
}

/// # Safety
/// Pass a live client context.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_cancel_forward(
    ctx: *const sshhs_core::session::Session,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_ref() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    ctx.cancel_endpoint().map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass a live client and length readable bytes, or NULL for an empty payload.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_request_ping(
    ctx: *const sshhs_core::session::Session,
    payload: *const u8,
    length: usize,
    timeout_ms: u32,
) -> i32 {
    use sshhs_core::session::Error;
    let Some(ctx) = (unsafe { ctx.as_ref() }) else {
        return Error::Invalid as i32;
    };
    if length > 256 || (length != 0 && payload.is_null()) {
        return Error::Invalid as i32;
    }
    let data = if length == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(payload, length) }
    };
    ctx.request_ping(data, timeout_ms)
        .map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass null or a live client context.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_set_sftp_pipeline(
    ctx: *mut sshhs_core::session::Session,
    depth: u32,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    ctx.set_sftp_pipeline(depth)
        .map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass null or a live client context.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_add_directory_channel(
    ctx: *mut sshhs_core::session::Session,
    depth: u32,
    window: u32,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    ctx.add_directory_channel(depth, window)
        .map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// If capacity is nonzero, out must point to capacity writable records.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_sftp_pending(
    ctx: *const sshhs_core::session::Session,
    out: *mut sshhs_core::sftp::PendingInfo,
    capacity: usize,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_ref() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    unsafe { ctx.sftp_pending(out, capacity) }.unwrap_or_else(|e| e as i32)
}

/// # Safety
/// Pass a live client and a readable request with the pointer lifetimes specified in libsshHS.h.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_add_session(
    ctx: *mut sshhs_core::session::Session,
    request: *const sshhs_core::SessionRequest,
    window: u32,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    unsafe { ctx.add_session(request, window) }.map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass a live client context, a readable configuration, a NUL-terminated
/// hostname and a readable 32-byte Ed25519 CA key.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_start_host_certificate(
    ctx: *mut sshhs_core::session::Session,
    config: *const sshhs_core::session::Config,
    hostname: *const c_char,
    ca: *const [u8; 32],
) -> i32 {
    let (Some(ctx), Some(ca)) = (unsafe { ctx.as_mut() }, unsafe { ca.as_ref() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    if hostname.is_null() {
        return sshhs_core::session::Error::Invalid as i32;
    }
    let hostname = unsafe { std::ffi::CStr::from_ptr(hostname) }.to_bytes();
    unsafe { ctx.start_host_certificate(config, hostname, *ca) }.map_or_else(|e| e as i32, |_| 0)
}

sshhs_core::key_api!(
    libsshHS_client_key_import,
    libsshHS_client_key_sign,
    libsshHS_client_key_free
);

sshhs_core::role_api!(
    false,
    libsshHS_client_start,
    libsshHS_client_next,
    libsshHS_client_reply,
    libsshHS_client_stop,
    libsshHS_client_configure,
    libsshHS_client_transport_info,
    libsshHS_client_transport_info_v2,
    libsshHS_client_set_revoked_certificates,
    libsshHS_client_set_revocation_selectors,
    libsshHS_client_set_security_key,
    libsshHS_client_set_exec_channels,
    libsshHS_client_request_rekey,
    libsshHS_client_set_sftp
);

#[no_mangle]
pub extern "C" fn libsshHS_client_version() -> *const c_char {
    sshhs_core::VERSION.as_ptr().cast()
}

#[no_mangle]
pub extern "C" fn libsshHS_client_abi_version() -> u32 {
    sshhs_core::ABI_VERSION
}

#[no_mangle]
pub extern "C" fn libsshHS_client_new() -> *mut c_void {
    sshhs_core::new_context()
}

/// # Safety
/// Pass null or a live client handle created by this library exactly once.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_free(context: *mut c_void) {
    unsafe { sshhs_core::free_context(context) }
}
/// # Safety
/// Pass null or a live client handle.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_client_set_agent_forward(
    ctx: *mut sshhs_core::session::Session,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    ctx.set_agent_forward().map_or_else(|e| e as i32, |_| 0)
}
