use crate::kex::{expand, Secret};
use crate::profile::{Aead, Kex};
use crate::session::{Error, Result};
use openssl::memcmp;
use openssl::pkey::{Id, PKey};
use openssl::sign::Signer;
use openssl::symm::{decrypt_aead, encrypt, encrypt_aead, Cipher};

pub const TAG: usize = 16;
pub struct Traffic {
    pub cipher: Aead,
    key: Secret,
    iv: [u8; 12],
}
impl Traffic {
    pub fn derive(cipher: Aead, kex: Kex, k: &[u8], h: &[u8], id: &[u8], c2s: bool) -> Self {
        let mut iv = [0; 12];
        let offset = u8::from(!c2s);
        if cipher == Aead::Aes {
            iv.copy_from_slice(&expand(kex, k, h, id, b'A' + offset, 12))
        }
        let key = expand(
            kex,
            k,
            h,
            id,
            b'C' + offset,
            if cipher == Aead::Aes { 32 } else { 64 },
        );
        Self { cipher, key, iv }
    }
    fn advance(&mut self) -> Result<()> {
        let n = u64::from_be_bytes(self.iv[4..].try_into().unwrap());
        self.iv[4..].copy_from_slice(&n.checked_add(1).ok_or(Error::Crypto)?.to_be_bytes());
        Ok(())
    }
    pub fn header(&self, seq: u32, h: [u8; 4]) -> Result<[u8; 4]> {
        if self.cipher == Aead::Aes {
            return Ok(h);
        }
        stream(&self.key[32..], seq, 0, &h)?
            .try_into()
            .map_err(|_| Error::Crypto)
    }
    fn tag(&self, seq: u32, header: &[u8], encrypted: &[u8]) -> Result<Vec<u8>> {
        let one_time = Secret::new(stream(&self.key[..32], seq, 0, &[0; 32])?);
        let key = PKey::private_key_from_raw_bytes(&one_time, Id::POLY1305)?;
        let mut signer = Signer::new_without_digest(&key)?;
        signer.update(header)?;
        signer.update(encrypted)?;
        Ok(signer.sign_to_vec()?)
    }
    pub fn seal(&mut self, seq: u32, body: &[u8]) -> Result<Vec<u8>> {
        let mut h = self
            .header(seq, (body.len() as u32).to_be_bytes())?
            .to_vec();
        let (ct, tag) = if self.cipher == Aead::Aes {
            let mut tag = [0; TAG];
            let encrypted = encrypt_aead(
                Cipher::aes_256_gcm(),
                &self.key,
                Some(&self.iv),
                &h,
                body,
                &mut tag,
            )?;
            self.advance()?;
            (encrypted, tag.to_vec())
        } else {
            let ct = stream(&self.key[..32], seq, 1, body)?;
            let tag = self.tag(seq, &h, &ct)?;
            (ct, tag)
        };
        h.extend(ct);
        h.extend(tag);
        Ok(h)
    }
    pub fn open(&mut self, seq: u32, h: &[u8], ct: &[u8], tag: &[u8]) -> Result<Vec<u8>> {
        if tag.len() != TAG {
            return Err(Error::Crypto);
        }
        if self.cipher == Aead::Aes {
            let clear = decrypt_aead(Cipher::aes_256_gcm(), &self.key, Some(&self.iv), h, ct, tag)?;
            self.advance()?;
            Ok(clear)
        } else {
            if !memcmp::eq(&self.tag(seq, h, ct)?, tag) {
                return Err(Error::Crypto);
            }
            stream(&self.key[..32], seq, 1, ct)
        }
    }
}
fn stream(key: &[u8], seq: u32, counter: u64, data: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0; 16];
    nonce[..8].copy_from_slice(&counter.to_le_bytes());
    nonce[8..].copy_from_slice(&u64::from(seq).to_be_bytes());
    Ok(encrypt(Cipher::chacha20(), key, Some(&nonce), data)?)
}
