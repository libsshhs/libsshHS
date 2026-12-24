use crate::session::{Error, Result};
use crate::wire::{string, Fields};
use openssl::rand::rand_bytes;

pub const HOST: &[u8] = b"ssh-ed25519";
const STRICT_C: [&[u8]; 2] = [b"kex-strict-c", b"kex-strict-c-v00@openssh.com"];
const STRICT_S: [&[u8]; 2] = [b"kex-strict-s", b"kex-strict-s-v00@openssh.com"];
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Kex {
    Ml = 1,
    Ntru = 2,
    NtruAlias = 4,
    Curve = 8,
}
impl Kex {
    pub fn name(self) -> &'static [u8] {
        match self {
            Self::Ml => b"mlkem768x25519-sha256",
            Self::Ntru => b"sntrup761x25519-sha512",
            Self::NtruAlias => b"sntrup761x25519-sha512@openssh.com",
            Self::Curve => b"curve25519-sha256",
        }
    }
    pub fn sha512(self) -> bool {
        matches!(self, Self::Ntru | Self::NtruAlias)
    }
}
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum Aead {
    Chacha = 1,
    Aes = 2,
}
impl Aead {
    fn name(self) -> &'static [u8] {
        match self {
            Self::Chacha => b"chacha20-poly1305@openssh.com",
            Self::Aes => b"aes256-gcm@openssh.com",
        }
    }
    pub fn block(self) -> usize {
        match self {
            Self::Chacha => 8,
            Self::Aes => 16,
        }
    }
}
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Policy {
    pub size: usize,
    pub kex_mask: u32,
    pub cipher_mask: u32,
    pub flags: u32,
    pub auth_attempts: u32,
    pub rekey_bytes: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            size: std::mem::size_of::<Self>(),
            kex_mask: 15,
            cipher_mask: 3,
            flags: 0,
            auth_attempts: 12,
            rekey_bytes: 1 << 30,
        }
    }
}
impl Policy {
    /// Bytes of the first ABI 1 layout. Later fields start at or after this offset.
    pub const V1_SIZE: usize = std::mem::size_of::<usize>() + 4 * 4 + 8;
    pub fn normalized(mut self) -> Result<Self> {
        if self.flags & !3 != 0
            || self.kex_mask & !15 != 0
            || self.cipher_mask & !3 != 0
            || self.auth_attempts > 128
            || self.rekey_bytes > 1 << 30
        {
            return Err(Error::Invalid);
        }
        if self.kex_mask == 0 {
            self.kex_mask = 15
        }
        if self.cipher_mask == 0 {
            self.cipher_mask = 3
        }
        if self.flags & 2 != 0 {
            self.kex_mask &= !8
        }
        if self.kex_mask == 0 {
            return Err(Error::Invalid);
        }
        if self.auth_attempts == 0 {
            self.auth_attempts = 12
        }
        if self.rekey_bytes == 0 {
            self.rekey_bytes = 1 << 30
        }
        Ok(self)
    }
}
/// Original ABI 1 output layout, used by already compiled C callers.
#[repr(C)]
pub struct LegacyInfo {
    pub exchanges: u32,
    pub kex: u32,
    pub c2s: u32,
    pub s2c: u32,
    pub strict: u32,
}

#[derive(Default, Copy, Clone)]
#[repr(C)]
pub struct Info {
    /// Set by the caller to the bytes it provides. Unchanged on return.
    pub size: usize,
    pub exchanges: u32,
    pub kex: u32,
    pub c2s: u32,
    pub s2c: u32,
    pub strict: u32,
}
impl Info {
    /// Bytes of the first ABI 1 layout, including its trailing alignment.
    pub const V1_SIZE: usize =
        (std::mem::size_of::<usize>() + 5 * 4).next_multiple_of(std::mem::align_of::<usize>());

    /// # Safety
    /// out must be writable for the number of bytes in its leading size field. Only that
    /// field has to be initialized.
    pub unsafe fn write_to(mut self, out: *mut Self) -> Result<()> {
        let size = unsafe { out.cast::<usize>().read() };
        if size < Self::V1_SIZE {
            return Err(Error::Invalid);
        }
        self.size = size;
        unsafe {
            std::ptr::copy_nonoverlapping(
                std::ptr::from_ref(&self).cast::<u8>(),
                out.cast::<u8>(),
                size.min(std::mem::size_of::<Self>()),
            );
        }
        Ok(())
    }
}

/// Copy the shared prefix of a caller's versioned struct over defaults. A longer,
/// unknown tail is ignored. A missing tail keeps its default.
///
/// # Safety
/// T must be a C struct whose first field is its usize byte count, and valid for any
/// bytes in its remaining fields. source must be readable for that byte count.
pub(crate) unsafe fn read_versioned<T: Copy>(source: *const T, default: T, v1: usize) -> Result<T> {
    let size = unsafe { source.cast::<usize>().read() };
    if size < v1 {
        return Err(Error::Invalid);
    }
    let mut value = std::mem::MaybeUninit::new(default);
    unsafe {
        std::ptr::copy_nonoverlapping(
            source.cast::<u8>(),
            value.as_mut_ptr().cast::<u8>(),
            size.min(std::mem::size_of::<T>()),
        );
        Ok(value.assume_init())
    }
}

pub struct Suite {
    pub ext_info_client: bool,
    pub kex: Kex,
    pub c2s: Aead,
    pub s2c: Aead,
    pub strict: bool,
    pub discard: bool,
}
fn methods(p: Policy) -> impl Iterator<Item = Kex> {
    [Kex::Ml, Kex::Ntru, Kex::NtruAlias, Kex::Curve]
        .into_iter()
        .filter(move |k| p.kex_mask & *k as u32 != 0)
}
fn ciphers(p: Policy) -> impl Iterator<Item = Aead> {
    // With compatibility enabled, advertise only AES when available. Both peers
    // must compute the same first mutual cipher from the transmitted lists.
    let mask = if p.flags & 1 != 0 && p.cipher_mask & 2 != 0 {
        2
    } else {
        p.cipher_mask
    };
    [Aead::Chacha, Aead::Aes]
        .into_iter()
        .filter(move |c| mask & *c as u32 != 0)
}
pub fn offer(p: Policy, server: bool, initial: bool) -> Result<Vec<u8>> {
    offer_for_host(p, server, initial, HOST)
}
pub(crate) fn offer_for_host(
    p: Policy,
    server: bool,
    initial: bool,
    host_algorithm: &[u8],
) -> Result<Vec<u8>> {
    let mut out = vec![20; 17];
    rand_bytes(&mut out[1..])?;
    let mut k = methods(p).map(Kex::name).collect::<Vec<_>>();
    if initial {
        k.extend(if server { STRICT_S } else { STRICT_C });
        if !server {
            k.push(b"ext-info-c");
        }
    }
    let cipher = ciphers(p).map(Aead::name).collect::<Vec<_>>().join(&b',');
    for field in [
        k.join(&b',').as_slice(),
        host_algorithm,
        &cipher,
        &cipher,
        // Both supported ciphers provide their own authentication. Retain a
        // nonempty MAC list for peers that parse it before selecting AEAD.
        b"hmac-sha2-256-etm@openssh.com",
        b"hmac-sha2-256-etm@openssh.com",
        b"none",
        b"none",
        b"",
        b"",
    ] {
        string(&mut out, field);
    }
    out.extend([0; 5]);
    Ok(out)
}
fn choose<T: Copy>(
    local: impl Iterator<Item = T>,
    peer: &[u8],
    name: fn(T) -> &'static [u8],
    server: bool,
) -> Result<T> {
    let mut local = local.collect::<Vec<_>>().into_iter();
    let mut remote = peer.split(|v| *v == b',');
    let choice = if server {
        remote.find_map(|n| local.clone().find(|t| name(*t) == n))
    } else {
        local.find(|t| remote.clone().any(|n| name(*t) == n))
    };
    choice.ok_or(Error::Algorithms)
}
pub fn match_strict(local: &[&[u8]], peer: &[u8], server: bool) -> bool {
    let (own, other) = if server {
        (STRICT_S, STRICT_C)
    } else {
        (STRICT_C, STRICT_S)
    };
    own.into_iter()
        .zip(other)
        .any(|(a, b)| local.contains(&a) && peer.split(|v| *v == b',').any(|n| n == b))
}
pub fn select(p: Policy, msg: &[u8], server: bool, initial: bool) -> Result<Suite> {
    select_for_host(p, msg, server, initial, HOST)
}
pub(crate) fn select_for_host(
    p: Policy,
    msg: &[u8],
    server: bool,
    initial: bool,
    host_algorithm: &[u8],
) -> Result<Suite> {
    let mut f = Fields(msg);
    if f.byte()? != 20 {
        return Err(Error::Protocol);
    }
    f.take(16)?;
    let names = f.string()?;
    let kex = choose(methods(p), names, Kex::name, server)?;
    let host = f.string()?;
    if !host.split(|v| *v == b',').any(|n| n == host_algorithm) {
        return Err(Error::Algorithms);
    }
    let c2s = choose(ciphers(p), f.string()?, Aead::name, server)?;
    let s2c = choose(ciphers(p), f.string()?, Aead::name, server)?;
    f.string()?;
    f.string()?; // Both AEADs use an implicit MAC.
    for _ in 0..2 {
        if !f.string()?.split(|v| *v == b',').any(|n| n == b"none") {
            return Err(Error::Algorithms);
        }
    }
    f.string()?;
    f.string()?;
    let guessed = f.byte()? != 0;
    f.number()?;
    f.end()?;
    let strict = initial && match_strict(if server { &STRICT_S } else { &STRICT_C }, names, server);
    if initial && !strict && (p.flags & 1 == 0 || c2s == Aead::Chacha || s2c == Aead::Chacha) {
        return Err(Error::Algorithms);
    }
    // RFC 4253 section 7 compares *both first choices*. A peer can guess a
    // mutually supported method and still need to resend its first packet.
    let discard = guessed
        && (names.split(|v| *v == b',').next() != methods(p).next().map(Kex::name)
            || host.split(|v| *v == b',').next() != Some(host_algorithm));
    Ok(Suite {
        ext_info_client: initial
            && server
            && names.split(|v| *v == b',').any(|n| n == b"ext-info-c"),
        kex,
        c2s,
        s2c,
        strict,
        discard,
    })
}
