#[cfg(test)]
mod abi_tests;
mod certificate;
mod connection;
mod directory;
mod extensions;
mod forwarding;
pub mod identity;
mod interactive;
pub use interactive::SessionRequest;
mod kex;
#[cfg(test)]
mod m2_tests;
mod multiplex;
pub mod packet;
pub mod profile;
mod security_key;
pub mod session;
pub mod sftp;
mod subsystem;
mod traffic;
mod transport;
#[cfg(all(windows, feature = "windows-client-auth"))]
mod windows_auth;
#[cfg(all(windows, feature = "windows-client-auth"))]
mod windows_keys;
#[cfg(all(windows, feature = "windows-client-auth"))]
mod windows_socks;
mod wire;

use session::Session;
use std::alloc::{alloc, Layout};
use std::ffi::c_void;

pub const ABI_VERSION: u32 = 1;

#[macro_export]
macro_rules! endpoint_api {
    ($set:ident) => {
        /// # Safety
        /// Pass a live role context and length readable endpoint bytes.
        #[no_mangle]
        pub unsafe extern "C" fn $set(
            ctx: *mut $crate::session::Session,
            kind: u32,
            name: *const u8,
            length: usize,
            port: u32,
        ) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return $crate::session::Error::Invalid as i32;
            };
            if name.is_null() || !(1..=1024).contains(&length) {
                return $crate::session::Error::Invalid as i32;
            }
            let name = unsafe { std::slice::from_raw_parts(name, length) };
            ctx.set_endpoint(kind, name, port)
                .map_or_else(|e| e as i32, |_| 0)
        }
    };
}

/// Exports the common polling contract with distinct role symbols.
#[macro_export]
macro_rules! role_api {
    ($server:expr, $start:ident, $next:ident, $reply:ident, $stop:ident, $configure:ident, $info:ident, $info_v2:ident, $revoked:ident, $selectors:ident, $security_key:ident, $channels:ident, $rekey:ident, $sftp:ident) => {
        use $crate::session::{Config, Error, Event, Session};
        /// # Safety
        /// Pass null or a live role context.
        #[no_mangle]
        pub unsafe extern "C" fn $sftp(ctx: *mut Session) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return Error::Invalid as i32;
            };
            ctx.set_sftp().map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass null or a live role context.
        #[no_mangle]
        pub unsafe extern "C" fn $rekey(ctx: *mut Session) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_ref() }) else {
                return Error::Invalid as i32;
            };
            ctx.request_rekey().map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass a live role context and count readable NUL-terminated command strings.
        #[no_mangle]
        pub unsafe extern "C" fn $channels(
            ctx: *mut Session,
            commands: *const *const std::ffi::c_char,
            count: usize,
            window: u32,
        ) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return Error::Invalid as i32;
            };
            unsafe { ctx.set_exec_channels(commands, count, window) }
                .map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass a live role context and a readable application buffer of length bytes.
        #[no_mangle]
        pub unsafe extern "C" fn $security_key(
            ctx: *mut Session,
            application: *const u8,
            length: usize,
            require_uv: u32,
        ) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return Error::Invalid as i32;
            };
            if application.is_null() || !(4..=255).contains(&length) || require_uv > 1 {
                return Error::Invalid as i32;
            }
            let application = unsafe { std::slice::from_raw_parts(application, length) };
            ctx.set_security_key(application, require_uv == 1)
                .map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass a live role context and count consecutive readable 32-byte digests.
        #[no_mangle]
        pub unsafe extern "C" fn $revoked(
            ctx: *mut Session,
            fingerprints: *const u8,
            count: usize,
        ) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return Error::Invalid as i32;
            };
            unsafe { ctx.set_revoked_certificates(fingerprints.cast(), count) }
                .map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass the same buffers as for the certificate digest setter.
        #[no_mangle]
        pub unsafe extern "C" fn $selectors(
            ctx: *mut Session,
            digests: *const u8,
            count: usize,
        ) -> i32 {
            unsafe { $revoked(ctx, digests, count) }
        }
        /// # Safety
        /// Pass a live role context and a readable policy with an initialized size field.
        #[no_mangle]
        pub unsafe extern "C" fn $configure(
            ctx: *mut Session,
            p: *const $crate::profile::Policy,
        ) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return Error::Invalid as i32;
            };
            unsafe { ctx.configure_from(p) }.map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass a live context and writable space for the five ABI 1 output fields.
        #[no_mangle]
        pub unsafe extern "C" fn $info(
            ctx: *const Session,
            out: *mut $crate::profile::LegacyInfo,
        ) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_ref() }) else {
                return Error::Invalid as i32;
            };
            if out.is_null() {
                return Error::Invalid as i32;
            }
            let info = ctx.info();
            unsafe {
                out.write($crate::profile::LegacyInfo {
                    exchanges: info.exchanges,
                    kex: info.kex,
                    c2s: info.c2s,
                    s2c: info.s2c,
                    strict: info.strict,
                })
            };
            0
        }
        /// # Safety
        /// Pass a live role context and writable output with an initialized size field.
        #[no_mangle]
        pub unsafe extern "C" fn $info_v2(
            ctx: *const Session,
            out: *mut $crate::profile::Info,
        ) -> i32 {
            // The remaining output may be uninitialized, so never form a reference to it.
            let Some(ctx) = (unsafe { ctx.as_ref() }) else {
                return Error::Invalid as i32;
            };
            if out.is_null() {
                return Error::Invalid as i32;
            }
            unsafe { ctx.info().write_to(out) }.map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass a live role context and a readable configuration with an initialized size field.
        #[no_mangle]
        pub unsafe extern "C" fn $start(ctx: *mut Session, config: *const Config) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return Error::Invalid as i32;
            };
            let server: bool = $server;
            unsafe { ctx.start(config, server) }.map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass a live role context and writable storage for an event, initialized or not.
        #[no_mangle]
        pub unsafe extern "C" fn $next(ctx: *mut Session, event: *mut Event) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return Error::Invalid as i32;
            };
            if event.is_null() {
                return Error::Invalid as i32;
            }
            let (kind, value) = ctx.poll_event();
            unsafe { event.write(value) };
            kind
        }
        /// # Safety
        /// Pass a live role context and len readable bytes.
        #[no_mangle]
        pub unsafe extern "C" fn $reply(ctx: *mut Session, data: *const u8, len: usize) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return Error::Invalid as i32;
            };
            unsafe { ctx.reply(data, len) }.map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass null or a live role context.
        #[no_mangle]
        pub unsafe extern "C" fn $stop(ctx: *mut Session, reason: i32) -> i32 {
            let Some(ctx) = (unsafe { ctx.as_mut() }) else {
                return Error::Invalid as i32;
            };
            ctx.stop(reason).map_or_else(|e| e as i32, |_| 0)
        }
    };
}
pub const VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

pub fn new_context() -> *mut c_void {
    // Box::new uses the process OOM handler. The C interface promises NULL.
    unsafe {
        let context = alloc(Layout::new::<Session>()).cast::<Session>();
        if !context.is_null() {
            context.write(Session::default());
        }
        context.cast()
    }
}

/// # Safety
/// The handle must be null or a live, exclusively owned handle from this library.
pub unsafe fn free_context(context: *mut c_void) {
    if !context.is_null() {
        // new_context initialized this allocation using the global allocator.
        unsafe { drop(Box::from_raw(context.cast::<Session>())) };
    }
}
