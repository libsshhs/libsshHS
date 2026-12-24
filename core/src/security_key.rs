use crate::session::{Error, Result};
use crate::transport::verify;
use crate::wire::{string, Fields};
use openssl::sha::sha256;

pub(crate) const ALGORITHM: &[u8] = b"sk-ssh-ed25519@openssh.com";
pub(crate) const SIGNATURE_LEN: usize = 4 + ALGORITHM.len() + 4 + 64 + 1 + 4;

pub(crate) struct SecurityKey {
    application: Vec<u8>,
    require_uv: bool,
}

impl SecurityKey {
    pub fn new(application: &[u8], require_uv: bool) -> Result<Self> {
        if !application.starts_with(b"ssh:")
            || application.len() > 255
            || !application.iter().all(u8::is_ascii_graphic)
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            application: application.to_vec(),
            require_uv,
        })
    }

    pub fn public_blob(&self, public_key: &[u8; 32]) -> Vec<u8> {
        let mut blob = Vec::new();
        string(&mut blob, ALGORITHM);
        string(&mut blob, public_key);
        string(&mut blob, &self.application);
        blob
    }

    // Expose the counter to account policy only after the signed assertion is verified.
    pub fn verify(&self, public_key: &[u8; 32], message: &[u8], signature: &[u8]) -> Result<u32> {
        let mut fields = Fields(signature);
        fields.expect(ALGORITHM)?;
        let ed25519 = fields.string()?;
        let flags = fields.byte()?;
        let counter = fields.number()?;
        fields.end()?;
        let required = if self.require_uv { 0x05 } else { 0x01 };
        if ed25519.len() != 64 || flags & required != required || flags & 0xc0 != 0 {
            return Err(Error::Auth);
        }
        let mut assertion = Vec::with_capacity(69);
        assertion.extend_from_slice(&sha256(&self.application));
        assertion.push(flags);
        assertion.extend_from_slice(&counter.to_be_bytes());
        assertion.extend_from_slice(&sha256(message));
        verify(public_key, &assertion, ed25519)?;
        Ok(counter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{pkey::PKey, sign::Signer};

    #[test]
    fn verified_counter_and_required_flags_are_bound_to_this_application_and_message() {
        let pair = PKey::generate_ed25519().unwrap();
        let public = pair.raw_public_key().unwrap().try_into().unwrap();
        let app = b"ssh:p52";
        let message = b"local P52 verification fixture";
        let presence = SecurityKey::new(app, false).unwrap();
        let verification = SecurityKey::new(app, true).unwrap();
        let sign = |application: &[u8], flags: u8, counter: u32| {
            let mut assertion = sha256(application).to_vec();
            assertion.push(flags);
            assertion.extend(counter.to_be_bytes());
            assertion.extend(sha256(message));
            let mut signer = Signer::new_without_digest(&pair).unwrap();
            let signature = signer.sign_oneshot_to_vec(&assertion).unwrap();
            let mut blob = Vec::new();
            string(&mut blob, ALGORITHM);
            string(&mut blob, &signature);
            blob.push(flags);
            blob.extend(counter.to_be_bytes());
            blob
        };
        assert_eq!(presence.verify(&public, message, &sign(app, 1, 0)), Ok(0));
        assert_eq!(
            verification.verify(&public, message, &sign(app, 5, 0x01020304)),
            Ok(0x01020304)
        );
        assert!(presence
            .verify(&public, message, &sign(b"ssh:other", 5, 0))
            .is_err());
        assert!(presence
            .verify(&public, b"different fixture", &sign(app, 5, 0))
            .is_err());
        assert!(presence.verify(&public, message, &sign(app, 4, 0)).is_err());
        assert!(verification
            .verify(&public, message, &sign(app, 1, 0))
            .is_err());
        let mut changed_counter = sign(app, 5, 1);
        *changed_counter.last_mut().unwrap() = 2;
        assert!(verification
            .verify(&public, message, &changed_counter)
            .is_err());
    }
}
