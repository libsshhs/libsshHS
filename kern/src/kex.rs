use crate::profile::Kex;
use crate::session::{Error, Result};
use crate::wire::string;
use ml_kem::{ml_kem_768 as ml, Decapsulate, KeyExport};
use openssl::derive::Deriver;
use openssl::pkey::{Id, PKey, Private};
use openssl::rand::rand_priv_bytes;
use openssl::sha::{sha256, sha512};
use chacha20::ChaCha20Rng;
use rand_core::SeedableRng;
use sntrup::sntrup761 as ntru;
use zeroize::Zeroizing;
pub type Secret = Zeroizing<Vec<u8>>;

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut b = Zeroizing::new([0; N]);
    rand_priv_bytes(&mut b[..])?;
    Ok(b)
}
fn rng() -> Result<ChaCha20Rng> {
    Ok(ChaCha20Rng::from_seed(*random::<32>()?))
}
pub fn digest(kex: Kex, input: &[u8]) -> Vec<u8> {
    if kex.sha512() {
        sha512(input).to_vec()
    } else {
        sha256(input).to_vec()
    }
}
pub fn exchange_hash(kex: Kex, fields: [&[u8]; 7], encoded_secret: &[u8]) -> Vec<u8> {
    let size = fields.iter().map(|f| 4 + f.len()).sum::<usize>() + encoded_secret.len();
    let mut transcript = Secret::new(Vec::with_capacity(size));
    for field in fields {
        string(&mut transcript, field)
    }
    transcript.extend_from_slice(encoded_secret);
    debug_assert_eq!(transcript.len(), size);
    digest(kex, &transcript)
}
enum KemKey {
    Ml(Box<ml::DecapsulationKey>),
    Ntru(ntru::DecapsulationKey),
    Classic,
}
pub struct ClientKey {
    x: PKey<Private>,
    kem: KemKey,
}
impl ClientKey {
    pub fn generate(kex: Kex) -> Result<(Self, Vec<u8>)> {
        let (kem, mut public) = match kex {
            Kex::Ml => {
                let sk = Box::new(ml::DecapsulationKey::from_seed((*random::<64>()?).into()));
                let pk = sk.encapsulation_key().to_bytes().to_vec();
                (KemKey::Ml(sk), pk)
            }
            Kex::Ntru | Kex::NtruAlias => {
                let (pk, sk) = ntru::generate_key(&mut rng()?);
                (KemKey::Ntru(sk), pk.as_ref().to_vec())
            }
            Kex::Curve => (KemKey::Classic, Vec::new()),
        };
        let x = PKey::generate_x25519()?;
        public.extend(x.raw_public_key()?);
        Ok((Self { x, kem }, public))
    }
    pub fn finish(self, kex: Kex, reply: &[u8]) -> Result<Secret> {
        let (kem, x) = split(kex, reply, false)?;
        let pq = match self.kem {
            KemKey::Ml(sk) => Secret::new(
                sk.decapsulate(
                    ml::Ciphertext::try_from(kem)
                        .map_err(|_| Error::Protocol)?
                        .as_ref(),
                )
                .to_vec(),
            ),
            KemKey::Ntru(sk) => Secret::new(
                sk.decapsulate(&ntru::Ciphertext::try_from(kem).map_err(|_| Error::Protocol)?)
                    .as_ref()
                    .to_vec(),
            ),
            KemKey::Classic => Secret::new(Vec::new()),
        };
        combine(kex, pq, &self.x, x)
    }
}
fn split(kex: Kex, bytes: &[u8], client_public: bool) -> Result<(&[u8], &[u8])> {
    let n = match kex {
        Kex::Ml => {
            if client_public {
                1184
            } else {
                1088
            }
        }
        Kex::Ntru | Kex::NtruAlias => {
            if client_public {
                ntru::PUBLIC_KEY_SIZE
            } else {
                ntru::CIPHERTEXT_SIZE
            }
        }
        Kex::Curve => 0,
    };
    if bytes.len() != n + 32 {
        return Err(Error::Protocol);
    }
    Ok(bytes.split_at(n))
}
pub fn server_reply(kex: Kex, init: &[u8]) -> Result<(Vec<u8>, Secret)> {
    let (kem, x) = split(kex, init, true)?;
    let (mut reply, pq) = match kex {
        Kex::Ml => {
            let pk = ml::EncapsulationKey::new(kem.try_into().map_err(|_| Error::Protocol)?)
                .map_err(|_| Error::Crypto)?;
            let (ct, ss) = pk.encapsulate_deterministic((&*random::<32>()?).into());
            (ct.to_vec(), Secret::new(ss.to_vec()))
        }
        Kex::Ntru | Kex::NtruAlias => {
            let pk = ntru::EncapsulationKey::try_from(kem).map_err(|_| Error::Protocol)?;
            let (ct, ss) = pk.encapsulate(&mut rng()?);
            (ct.as_ref().to_vec(), Secret::new(ss.as_ref().to_vec()))
        }
        Kex::Curve => (Vec::new(), Secret::new(Vec::new())),
    };
    let secret = PKey::generate_x25519()?;
    reply.extend(secret.raw_public_key()?);
    Ok((reply, combine(kex, pq, &secret, x)?))
}
fn combine(kex: Kex, pq: Secret, local: &PKey<Private>, remote: &[u8]) -> Result<Secret> {
    let peer = PKey::public_key_from_raw_bytes(remote, Id::X25519)?;
    let mut d = Deriver::new(local)?;
    d.set_peer(&peer)?;
    let shared = Secret::new(d.derive_to_vec()?);
    encode_secret(kex, &pq, &shared)
}
pub(crate) fn encode_secret(kex: Kex, pq: &[u8], shared: &[u8]) -> Result<Secret> {
    // Secrets are assembled in buffers of final capacity: growing a Vec would leave
    // an unzeroized copy of its content in the freed allocation.
    let mut joined = Secret::new(Vec::with_capacity(pq.len() + 1 + shared.len()));
    joined.extend_from_slice(pq);
    let value = if kex == Kex::Curve {
        let first = shared.iter().position(|v| *v != 0).ok_or(Error::Crypto)?;
        if shared[first] & 128 != 0 {
            joined.push(0)
        }
        joined.extend_from_slice(&shared[first..]);
        joined
    } else {
        joined.extend_from_slice(shared);
        Secret::new(digest(kex, &joined))
    };
    let mut out = Secret::new(Vec::with_capacity(4 + value.len()));
    let capacity = out.capacity();
    string(&mut out, &value);
    debug_assert_eq!(out.capacity(), capacity);
    Ok(out)
}
pub fn expand(kex: Kex, k: &[u8], h: &[u8], id: &[u8], letter: u8, len: usize) -> Secret {
    let block = if kex.sha512() { 64 } else { 32 };
    let mut input = Secret::new(Vec::with_capacity(
        k.len() + h.len() + (1 + id.len()).max(len + block),
    ));
    let mut output = Secret::new(Vec::with_capacity(len + block));
    let capacity = (input.capacity(), output.capacity());
    input.extend_from_slice(k);
    input.extend_from_slice(h);
    let prefix = input.len();
    input.push(letter);
    input.extend_from_slice(id);
    output.extend_from_slice(&Secret::new(digest(kex, &input)));
    while output.len() < len {
        input.truncate(prefix);
        input.extend_from_slice(&output);
        output.extend_from_slice(&Secret::new(digest(kex, &input)));
    }
    debug_assert_eq!((input.capacity(), output.capacity()), capacity);
    output.truncate(len);
    output
}
