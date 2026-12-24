//! Windows client key types with variable-length encodings. The ABI 1 Ed25519
//! config and its fixed-size signing contract are unchanged.
use crate::connection::{next_auth_reply, tagged};
use crate::session::{Error, Kind, Result};
use crate::transport::Transport;
use crate::wire::{string, Fields};
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::ec::{EcGroup, EcKey, EcPoint};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private, Public};
use openssl::rsa::{Padding, Rsa, RsaPrivateKeyBuilder};
use openssl::sha::sha256;
use openssl::sign::{Signer, Verifier};
use std::cell::RefCell;

const RSA: &[u8] = b"ssh-rsa"; // Key encoding only. Signatures always use SHA-2.
const SHA512: &[u8] = b"rsa-sha2-512";
const SHA256: &[u8] = b"rsa-sha2-256";
pub(crate) const HOST_OFFER: &[u8] = b"rsa-sha2-512,rsa-sha2-256";
const SK: &[u8] = b"sk-ecdsa-sha2-nistp256@openssh.com";

#[derive(Default)]
pub(crate) struct Keys {
    pub(crate) host: Option<Host>,
    login: RefCell<Option<Login>>,
}

pub(crate) struct Host {
    blob: Vec<u8>,
    key: PKey<Public>,
}

pub(crate) struct Login {
    blob: Vec<u8>,
    kind: Credential,
}

enum Credential {
    Rsa(PKey<Public>, Option<PKey<Private>>),
    SecurityKey(EcKey<Public>, Vec<u8>, bool),
}

fn positive<'a>(f: &mut Fields<'a>, max: usize) -> Result<&'a [u8]> {
    let n = f.string()?;
    let bytes = match n {
        [0, second, ..] if *second >= 128 => &n[1..],
        [1..=127, ..] => n,
        _ => return Err(Error::KeyFormat),
    };
    if bytes.len() > max {
        return Err(Error::KeyLimit);
    }
    Ok(bytes)
}

fn rsa_public(blob: &[u8]) -> Result<PKey<Public>> {
    let mut f = Fields(blob);
    f.expect(RSA)?;
    let e = BigNum::from_slice(positive(&mut f, 4)?)?;
    let n = BigNum::from_slice(positive(&mut f, 1024)?)?;
    f.end()?;
    if !(2048..=8192).contains(&n.num_bits())
        || !n.is_odd()
        || !e.is_odd()
        || !(2..=31).contains(&e.num_bits())
    {
        return Err(Error::KeyFormat);
    }
    Ok(PKey::from_rsa(Rsa::from_public_components(n, e)?)?)
}

fn digest(alg: &[u8]) -> Result<MessageDigest> {
    match alg {
        SHA512 => Ok(MessageDigest::sha512()),
        SHA256 => Ok(MessageDigest::sha256()),
        _ => Err(Error::Algorithms),
    }
}

fn verify_rsa(key: &PKey<Public>, alg: &[u8], data: &[u8], signature: &[u8]) -> Result<()> {
    let mut f = Fields(signature);
    f.expect(alg)?;
    let sig = f.string()?;
    f.end()?;
    if sig.len() != key.size() {
        return Err(Error::Auth);
    }
    let mut verifier = Verifier::new(digest(alg)?, key)?;
    verifier.set_rsa_padding(Padding::PKCS1)?;
    if !verifier.verify_oneshot(sig, data)? {
        return Err(Error::Auth);
    }
    Ok(())
}

impl Host {
    pub(crate) fn select(&self, kexinit: &[u8]) -> Result<&'static [u8]> {
        let mut f = Fields(kexinit);
        f.take(17)?;
        f.string()?;
        let offered = f.string()?;
        [SHA512, SHA256]
            .into_iter()
            .find(|&alg| offered.split(|&v| v == b',').any(|name| name == alg))
            .ok_or(Error::Algorithms)
    }

    pub(crate) fn verify(&self, alg: &[u8], host: &[u8], data: &[u8], sig: &[u8]) -> Result<()> {
        if self.blob != host {
            return Err(Error::ChangedHost);
        }
        verify_rsa(&self.key, alg, data, sig).map_err(|_| Error::Crypto)
    }
}

fn secret_number(f: &mut Fields<'_>, limit: usize) -> Result<BigNum> {
    let mut n = BigNum::new_secure()?;
    n.copy_from_slice(positive(f, limit)?)?;
    Ok(n)
}

fn exponent(d: &BigNumRef, prime: &BigNumRef) -> Result<BigNum> {
    let mut modulus = BigNum::new_secure()?;
    let one = BigNum::from_u32(1)?;
    modulus.checked_sub(prime, &one)?;
    let mut result = BigNum::new_secure()?;
    let mut ctx = BigNumContext::new_secure()?;
    result.checked_rem(d, &modulus, &mut ctx)?;
    Ok(result)
}

// OpenSSH stores n, e, d, iqmp, p, q. OpenSSL also needs the CRT exponents.
fn decode_rsa(data: &[u8], blob: &[u8], block: usize) -> Result<Login> {
    let mut f = Fields(data);
    if f.number()? != f.number()? {
        return Err(Error::KeyFormat);
    }
    f.expect(RSA)?;
    let public = rsa_public(blob)?;
    let rsa = public.rsa()?;
    if positive(&mut f, 1024)? != rsa.n().to_vec() || positive(&mut f, 4)? != rsa.e().to_vec() {
        return Err(Error::KeyFormat);
    }
    let d = secret_number(&mut f, public.size())?;
    let iqmp = secret_number(&mut f, public.size())?;
    let p = secret_number(&mut f, public.size())?;
    let q = secret_number(&mut f, public.size())?;
    f.string()?;
    if f.0.len() >= block
        || !f.0.iter().copied().eq(1..=f.0.len() as u8)
        || p.num_bits() < 2
        || q.num_bits() < 2
    {
        return Err(Error::KeyFormat);
    }
    let dp = exponent(&d, &p)?;
    let dq = exponent(&d, &q)?;
    let key = RsaPrivateKeyBuilder::new(rsa.n().to_owned()?, rsa.e().to_owned()?, d)?
        .set_factors(p, q)?
        .set_crt_params(dp, dq, iqmp)?
        .build();
    if !key.check_key().unwrap_or(false) {
        return Err(Error::KeyFormat);
    }
    Ok(Login {
        blob: blob.to_vec(),
        kind: Credential::Rsa(public, Some(PKey::from_rsa(key)?)),
    })
}

fn local_error(e: Error) -> Error {
    if e == Error::Protocol {
        Error::KeyFormat
    } else {
        e
    }
}

impl Keys {
    pub(crate) fn has_login(&self) -> bool {
        self.login.borrow().is_some()
    }

    pub(crate) fn take_login(&self) -> Option<Login> {
        self.login.take()
    }

    pub(crate) fn set_host(&mut self, blob: &[u8]) -> Result<()> {
        self.host = Some(Host {
            key: rsa_public(blob).map_err(local_error)?,
            blob: blob.to_vec(),
        });
        Ok(())
    }

    pub(crate) fn set_file(&mut self, file: &[u8], pass: &[u8], limit: u32) -> Result<()> {
        if file.len() > 16384 || pass.len() > 16384 || limit > 256 {
            return Err(Error::KeyLimit);
        }
        let blob = crate::identity::unarmor(file)?;
        let key = crate::identity::parse_as(
            &blob,
            pass,
            if limit == 0 { 64 } else { limit },
            |blob| {
                rsa_public(blob)?;
                Ok(blob)
            },
            decode_rsa,
        )
        .map_err(local_error)?;
        *self.login.get_mut() = Some(key);
        Ok(())
    }

    pub(crate) fn set_public(&mut self, blob: &[u8], require_uv: u32) -> Result<()> {
        let mut f = Fields(blob);
        let kind = match f.string().map_err(local_error)? {
            RSA if require_uv == 0 => Credential::Rsa(rsa_public(blob).map_err(local_error)?, None),
            SK if require_uv <= 1 => {
                f.expect(b"nistp256").map_err(local_error)?;
                let point = f.string().map_err(local_error)?;
                let app = f.string().map_err(local_error)?;
                f.end().map_err(local_error)?;
                if point.len() != 65
                    || point[0] != 4
                    || app.len() > 255
                    || !app.starts_with(b"ssh:")
                    || !app.iter().all(u8::is_ascii_graphic)
                {
                    return Err(Error::KeyFormat);
                }
                let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
                let mut ctx = BigNumContext::new()?;
                let q =
                    EcPoint::from_bytes(&group, point, &mut ctx).map_err(|_| Error::KeyFormat)?;
                let key = EcKey::from_public_key(&group, &q).map_err(|_| Error::KeyFormat)?;
                key.check_key().map_err(|_| Error::KeyFormat)?;
                Credential::SecurityKey(key, app.to_vec(), require_uv != 0)
            }
            _ => return Err(Error::KeyFormat),
        };
        *self.login.get_mut() = Some(Login {
            blob: blob.to_vec(),
            kind,
        });
        Ok(())
    }
}

fn verify_sk(key: &EcKey<Public>, app: &[u8], uv: bool, data: &[u8], sig: &[u8]) -> Result<()> {
    let mut f = Fields(sig);
    f.expect(SK)?;
    let mut rs = Fields(f.string()?);
    let r = BigNum::from_slice(positive(&mut rs, 32)?)?;
    let s = BigNum::from_slice(positive(&mut rs, 32)?)?;
    rs.end()?;
    let flags = f.byte()?;
    let counter = f.number()?;
    f.end()?;
    let required = if uv { 5 } else { 1 };
    if flags & required != required || flags & 0xc0 != 0 {
        return Err(Error::Auth);
    }
    let mut assertion = sha256(app).to_vec();
    assertion.push(flags);
    assertion.extend(counter.to_be_bytes());
    assertion.extend(sha256(data));
    if !EcdsaSig::from_private_components(r, s)?.verify(&sha256(&assertion), key)? {
        return Err(Error::Auth);
    }
    Ok(())
}

impl Login {
    async fn sign(&self, wire: &Transport<'_>, alg: &[u8], data: Vec<u8>) -> Result<Vec<u8>> {
        let mut signature = Vec::new();
        if let Credential::Rsa(_, Some(private)) = &self.kind {
            let mut signer = Signer::new(digest(alg)?, private)?;
            signer.set_rsa_padding(Padding::PKCS1)?;
            string(&mut signature, alg);
            string(&mut signature, &signer.sign_oneshot_to_vec(&data)?);
        } else {
            let value = match alg {
                SHA512 => 512,
                SHA256 => 256,
                _ => 1,
            };
            signature = wire
                .port
                .channel(Kind::PublicKeySign, value, data.clone(), 1100)
                .await;
        }
        match &self.kind {
            Credential::Rsa(public, _) => verify_rsa(public, alg, &data, &signature),
            Credential::SecurityKey(key, app, uv) => verify_sk(key, app, *uv, &data, &signature),
        }
        .map_err(|_| Error::Auth)?;
        Ok(signature)
    }

    pub(crate) async fn authenticate(
        self,
        wire: &mut Transport<'_>,
        user: &[u8],
        id: &[u8],
    ) -> Result<()> {
        let algorithms: &[&[u8]] = match self.kind {
            Credential::Rsa(..) => &[SHA512, SHA256],
            Credential::SecurityKey(..) => &[SK],
        };
        for &alg in algorithms {
            let mut msg = tagged(50, user);
            string(&mut msg, b"ssh-connection");
            string(&mut msg, b"publickey");
            let signed = msg.len();
            msg.push(0);
            string(&mut msg, alg);
            string(&mut msg, &self.blob);
            wire.send(&msg).await?;
            let reply = next_auth_reply(wire).await?;
            if reply.first() == Some(&51) {
                if crate::windows_auth::failure(&reply, b"publickey")? {
                    continue;
                }
                return Err(Error::Auth);
            }
            let mut fields = Fields(&reply);
            if fields.byte()? != 60 {
                return Err(Error::Protocol);
            }
            fields.expect(alg)?;
            fields.expect(&self.blob)?;
            fields.end()?;
            msg[signed] = 1;
            let mut payload = Vec::new();
            string(&mut payload, id);
            payload.extend_from_slice(&msg);
            let signature = self.sign(wire, alg, payload).await?;
            string(&mut msg, &signature);
            drop(self);
            wire.send(&msg).await?;
            return match next_auth_reply(wire).await?.as_slice() {
                [52] => Ok(()),
                [51, ..] => Err(Error::Auth),
                _ => Err(Error::Protocol),
            };
        }
        Err(Error::Auth)
    }
}
