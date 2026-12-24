//! Application-side signer for the single-key Ed25519 OpenSSH file profile.
use crate::session::{Error, Result};
use crate::wire::Fields;
use base64ct::{Base64, Encoding};
use openssl::pkey::{Id, PKey, Private};
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};
use std::{alloc, ptr, slice};
use zeroize::Zeroizing;

const FILE_LIMIT: usize = 16 * 1024;
const DEFAULT_ROUNDS: u32 = 64;
const MAX_ROUNDS: u32 = 256;
const ED25519: &[u8] = b"ssh-ed25519";

pub(crate) fn unarmor(file: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    // Editors and shells add blank lines around the armor. Inside it nothing is ignored.
    let mut lines = std::str::from_utf8(file)
        .map_err(|_| Error::KeyFormat)?
        .trim_ascii()
        .lines();
    if lines.next() != Some("-----BEGIN OPENSSH PRIVATE KEY-----")
        || lines.next_back() != Some("-----END OPENSSH PRIVATE KEY-----")
    {
        return Err(Error::KeyFormat);
    }
    let mut encoded = Zeroizing::new(Vec::with_capacity(file.len()));
    for line in lines {
        encoded.extend_from_slice(line.as_bytes());
    }
    let mut data = Zeroizing::new(vec![0; encoded.len()]);
    let len = Base64::decode(&*encoded, &mut data)
        .map_err(|_| Error::KeyFormat)?
        .len();
    data.truncate(len);
    Ok(data)
}

pub(crate) fn public_key(blob: &[u8]) -> Result<&[u8]> {
    let mut fields = Fields(blob);
    fields.expect(ED25519)?;
    let public = fields.string()?;
    if public.len() != 32 {
        return Err(Error::KeyFormat);
    }
    fields.end()?;
    Ok(public)
}

fn private_key(data: &[u8], public: &[u8], block: usize) -> Result<PKey<Private>> {
    let mut fields = Fields(data);
    if fields.number()? != fields.number()? {
        return Err(Error::KeyFormat);
    }
    fields.expect(ED25519)?;
    fields.expect(public)?;
    let secret = fields.string()?;
    if secret.len() != 64 || &secret[32..] != public {
        return Err(Error::KeyFormat);
    }
    fields.string()?; // comment
    let pad = fields.0;
    if pad.len() >= block || !pad.iter().copied().eq(1..=pad.len() as u8) {
        return Err(Error::KeyFormat);
    }
    let key =
        PKey::private_key_from_raw_bytes(&secret[..32], Id::ED25519).map_err(|_| Error::Crypto)?;
    if key.raw_public_key().map_err(|_| Error::Crypto)? != public {
        return Err(Error::KeyFormat);
    }
    Ok(key)
}

fn parse(blob: &[u8], pass: &[u8], limit: u32) -> Result<PKey<Private>> {
    parse_as(blob, pass, limit, public_key, private_key)
}

// Reuse the same bounded OpenSSH envelope and protected decryption buffers
// for every supported key type. The original signer accepts Ed25519 only.
pub(crate) fn parse_as<T>(
    blob: &[u8],
    pass: &[u8],
    limit: u32,
    public: fn(&[u8]) -> Result<&[u8]>,
    decode: fn(&[u8], &[u8], usize) -> Result<T>,
) -> Result<T> {
    let mut fields = Fields(
        blob.strip_prefix(b"openssh-key-v1\0")
            .ok_or(Error::KeyFormat)?,
    );
    let cipher = fields.string()?;
    let kdf = fields.string()?;
    let options = fields.string()?;
    if fields.number()? != 1 {
        return Err(Error::KeyFormat);
    }
    let public = public(fields.string()?)?;
    let payload = fields.string()?;
    fields.end()?;
    match (cipher, kdf) {
        (b"none", b"none") if options.is_empty() => {
            if !pass.is_empty() {
                return Err(Error::KeyUnlock);
            }
            if payload.len() % 8 != 0 {
                return Err(Error::KeyFormat);
            }
            decode(payload, public, 8)
        }
        (b"aes256-ctr", b"bcrypt") => {
            let mut opts = Fields(options);
            let salt = opts.string()?;
            let rounds = opts.number()?;
            opts.end()?;
            if rounds == 0 || salt.is_empty() || payload.is_empty() || payload.len() % 16 != 0 {
                return Err(Error::KeyFormat);
            }
            if rounds > limit || salt.len() > 64 {
                return Err(Error::KeyLimit);
            }
            if pass.is_empty() {
                return Err(Error::KeyUnlock);
            }
            let mut material = Zeroizing::new([0u8; 48]);
            let mut scratch = Zeroizing::new([0u8; 64]);
            bcrypt_pbkdf::bcrypt_pbkdf_with_memory(
                pass,
                salt,
                rounds,
                &mut *material,
                &mut *scratch,
            )
            .map_err(|_| Error::Crypto)?;
            let aes = Cipher::aes_256_ctr();
            let mut ctx = Crypter::new(aes, Mode::Decrypt, &material[..32], Some(&material[32..]))
                .map_err(|_| Error::Crypto)?;
            ctx.pad(false);
            let mut plain = Zeroizing::new(vec![0u8; payload.len() + aes.block_size()]);
            let n = ctx.update(payload, &mut plain).map_err(|_| Error::Crypto)?;
            let tail = ctx.finalize(&mut plain[n..]).map_err(|_| Error::Crypto)?;
            decode(&plain[..n + tail], public, 16).map_err(|e| {
                if e == Error::Crypto {
                    e
                } else {
                    Error::KeyUnlock
                }
            })
        }
        _ => Err(Error::KeyFormat),
    }
}

/// # Safety
/// Nonempty input buffers must be readable for their given length.
unsafe fn input<'a>(data: *const u8, len: usize) -> Result<&'a [u8]> {
    if len == 0 {
        return Ok(&[]);
    }
    if data.is_null() || len > isize::MAX as usize {
        return Err(Error::Invalid);
    }
    Ok(unsafe { slice::from_raw_parts(data, len) })
}

/// # Safety
/// Follow the buffer and ownership contract in libsshHS.h.
pub unsafe fn import(
    file: *const u8,
    len: usize,
    password: *const u8,
    pass_len: usize,
    max_rounds: u32,
    out: *mut *mut PKey<Private>,
    public: *mut u8,
) -> Result<()> {
    if out.is_null() {
        return Err(Error::Invalid);
    }
    unsafe {
        out.write(ptr::null_mut());
    }
    if public.is_null() {
        return Err(Error::Invalid);
    }
    if len > FILE_LIMIT || pass_len > FILE_LIMIT || max_rounds > MAX_ROUNDS {
        return Err(Error::KeyLimit);
    }
    let blob = unarmor(unsafe { input(file, len)? })?;
    let pass = unsafe { input(password, pass_len)? };
    let key = parse(
        &blob,
        pass,
        if max_rounds == 0 {
            DEFAULT_ROUNDS
        } else {
            max_rounds
        },
    )
    .map_err(|e| {
        if e == Error::Protocol {
            Error::KeyFormat
        } else {
            e
        }
    })?;
    let bytes = key.raw_public_key().map_err(|_| Error::Crypto)?;
    if bytes.len() != 32 {
        return Err(Error::Crypto);
    }
    let handle =
        unsafe { alloc::alloc(alloc::Layout::new::<PKey<Private>>()).cast::<PKey<Private>>() };
    if handle.is_null() {
        return Err(Error::Crypto);
    }
    unsafe {
        handle.write(key);
        ptr::copy_nonoverlapping(bytes.as_ptr(), public, 32);
        out.write(handle);
    }
    Ok(())
}

/// # Safety
/// key must be a live imported key and signature must hold 64 writable bytes.
pub unsafe fn sign(
    key: *const PKey<Private>,
    message: *const u8,
    len: usize,
    signature: *mut u8,
) -> Result<()> {
    let key = unsafe { key.as_ref() }.ok_or(Error::Invalid)?;
    if signature.is_null() {
        return Err(Error::Invalid);
    }
    let mut bytes = [0; 64];
    let mut signer = Signer::new_without_digest(key).map_err(|_| Error::Crypto)?;
    if signer
        .sign_oneshot(&mut bytes, unsafe { input(message, len)? })
        .map_err(|_| Error::Crypto)?
        != 64
    {
        return Err(Error::Crypto);
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), signature, 64);
    }
    Ok(())
}

pub type Key = PKey<Private>;

#[macro_export]
macro_rules! key_api {
    ($import:ident, $sign:ident, $free:ident) => {
        /// # Safety
        /// Follow the buffer and ownership contract in libsshHS.h.
        #[no_mangle]
        pub unsafe extern "C" fn $import(
            file: *const u8,
            len: usize,
            pass: *const u8,
            pass_len: usize,
            rounds: u32,
            out: *mut *mut $crate::identity::Key,
            public: *mut u8,
        ) -> i32 {
            unsafe { $crate::identity::import(file, len, pass, pass_len, rounds, out, public) }
                .map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass a live imported key, len readable bytes and 64 writable bytes.
        #[no_mangle]
        pub unsafe extern "C" fn $sign(
            key: *const $crate::identity::Key,
            msg: *const u8,
            len: usize,
            sig: *mut u8,
        ) -> i32 {
            unsafe { $crate::identity::sign(key, msg, len, sig) }.map_or_else(|e| e as i32, |_| 0)
        }
        /// # Safety
        /// Pass null or a live imported key exactly once.
        #[no_mangle]
        pub unsafe extern "C" fn $free(key: *mut $crate::identity::Key) {
            if !key.is_null() {
                unsafe {
                    drop(Box::from_raw(key));
                }
            }
        }
    };
}
