use std::ffi::{c_char, c_void};

/// # Safety
/// Pass a live context, a NUL-terminated account name and a readable 32-byte public key.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_server_add_session_account(
    ctx: *mut sshhs_core::session::Session,
    user: *const c_char,
    key: *const [u8; 32],
) -> i32 {
    let (Some(ctx), Some(key)) = (unsafe { ctx.as_mut() }, unsafe { key.as_ref() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    if user.is_null() {
        return sshhs_core::session::Error::Invalid as i32;
    }
    let name = unsafe { std::ffi::CStr::from_ptr(user) }.to_bytes();
    ctx.add_account(name, *key).map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass null or a live server context.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_server_set_session_handler(
    ctx: *mut sshhs_core::session::Session,
    window: u32,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    ctx.set_session_handler(window)
        .map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass a live server context, a readable configuration and a 32-byte Ed25519 CA key.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_server_start_user_certificate(
    ctx: *mut sshhs_core::session::Session,
    config: *const sshhs_core::session::Config,
    ca: *const [u8; 32],
) -> i32 {
    let (Some(ctx), Some(ca)) = (unsafe { ctx.as_mut() }, unsafe { ca.as_ref() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    unsafe { ctx.start_user_certificate(config, *ca) }.map_or_else(|e| e as i32, |_| 0)
}

/// # Safety
/// Pass the same live context, configuration and CA buffers as for certificate start.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_server_start_user_certificate_with_policy(
    ctx: *mut sshhs_core::session::Session,
    config: *const sshhs_core::session::Config,
    ca: *const [u8; 32],
    account_permissions: u32,
) -> i32 {
    let (Some(ctx), Some(ca)) = (unsafe { ctx.as_mut() }, unsafe { ca.as_ref() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    unsafe { ctx.start_certificate_policy(config, *ca, Some(account_permissions)) }
        .map_or_else(|e| e as i32, |_| 0)
}

sshhs_core::key_api!(
    libsshHS_server_key_import,
    libsshHS_server_key_sign,
    libsshHS_server_key_free
);

sshhs_core::role_api!(
    true,
    libsshHS_server_start,
    libsshHS_server_next,
    libsshHS_server_reply,
    libsshHS_server_stop,
    libsshHS_server_configure,
    libsshHS_server_transport_info,
    libsshHS_server_transport_info_v2,
    libsshHS_server_set_revoked_certificates,
    libsshHS_server_set_revocation_selectors,
    libsshHS_server_set_security_key,
    libsshHS_server_set_exec_channels,
    libsshHS_server_request_rekey,
    libsshHS_server_set_sftp
);

#[no_mangle]
pub extern "C" fn libsshHS_server_version() -> *const c_char {
    sshhs_core::VERSION.as_ptr().cast()
}

#[no_mangle]
pub extern "C" fn libsshHS_server_abi_version() -> u32 {
    sshhs_core::ABI_VERSION
}

#[no_mangle]
pub extern "C" fn libsshHS_server_new() -> *mut c_void {
    sshhs_core::new_context()
}

/// # Safety
/// Pass null or a live server handle created by this library exactly once.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_server_free(context: *mut c_void) {
    unsafe { sshhs_core::free_context(context) }
}
/// # Safety
/// Pass a live server handle and zero or one readable numeric IP address.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_server_set_remote_forward(
    ctx: *mut sshhs_core::session::Session,
    extra: *const u8,
    len: usize,
) -> i32 {
    use sshhs_core::session::Error;
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return Error::Invalid as i32;
    };
    let address = if len == 0 {
        None
    } else {
        if extra.is_null() || len > 45 {
            return Error::Invalid as i32;
        }
        let bytes = unsafe { std::slice::from_raw_parts(extra, len) };
        let Some(address) = std::str::from_utf8(bytes).ok().and_then(|s| s.parse().ok()) else {
            return Error::Invalid as i32;
        };
        Some(address)
    };
    ctx.set_remote_forward(address)
        .map_or_else(|e| e as i32, |_| 0)
}
/// # Safety
/// Pass null or a live server handle.
#[no_mangle]
pub unsafe extern "C" fn libsshHS_server_set_agent_forward(
    ctx: *mut sshhs_core::session::Session,
) -> i32 {
    let Some(ctx) = (unsafe { ctx.as_mut() }) else {
        return sshhs_core::session::Error::Invalid as i32;
    };
    ctx.set_agent_forward().map_or_else(|e| e as i32, |_| 0)
}
sshhs_core::endpoint_api!(libsshHS_server_set_forward_endpoint);
