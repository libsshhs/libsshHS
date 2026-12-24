use crate::profile::HOST;
use crate::session::{Error, Result};
use crate::transport::verify;
use crate::wire::Fields;
use std::time::{SystemTime, UNIX_EPOCH};

pub const ED25519_CERT: &[u8] = b"ssh-ed25519-cert-v01@openssh.com";
pub(crate) const PORT_FORWARDING: u32 = 1;
pub(crate) const PERMIT_PTY: u32 = 2;

pub(crate) struct UserAuthority {
    pub key: [u8; 32],
    pub account_permissions: Option<u32>,
}

pub(crate) struct Certificate<'a> {
    pub key: &'a [u8],
    pub forced_command: Option<&'a [u8]>,
    pub permissions: u32,
}

#[derive(Clone, Copy)]
pub(crate) enum Principal<'a> {
    Host(&'a [u8]),
    User(&'a [u8]),
}

pub struct HostAuthority {
    hostname: Vec<u8>,
    public_key: [u8; 32],
}

impl HostAuthority {
    pub fn new(hostname: &[u8], public_key: [u8; 32]) -> Result<Self> {
        if !crate::transport::valid_ed25519_key(&public_key)
            || hostname.is_empty()
            || hostname.len() > 255
            || !hostname
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_' | b':'))
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            hostname: hostname.to_vec(),
            public_key,
        })
    }

    pub fn verify_host<'a>(&self, blob: &'a [u8], revoked: &[[u8; 32]]) -> Result<&'a [u8]> {
        verify_certificate(
            blob,
            &self.public_key,
            Principal::Host(&self.hostname),
            revoked,
        )
        .map(|certificate| certificate.key)
    }
}

pub(crate) fn verify_certificate<'a>(
    blob: &'a [u8],
    ca: &[u8; 32],
    principal: Principal<'_>,
    revoked: &[[u8; 32]],
) -> Result<Certificate<'a>> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Certificate)?
        .as_secs();
    verify_at(blob, ca, principal, now, revoked).map_err(|_| Error::Certificate)
}

fn verify_at<'a>(
    blob: &'a [u8],
    trusted_ca: &[u8; 32],
    expected: Principal<'_>,
    now: u64,
    revoked: &[[u8; 32]],
) -> Result<Certificate<'a>> {
    let mut f = Fields(blob);
    f.expect(ED25519_CERT)?;
    let nonce = f.string()?;
    let leaf = f.string()?;
    let serial = f.take(8)?;
    if !revoked.is_empty() {
        let subject = openssl::sha::sha256(&[b"libsshHS revoked key\0".as_slice(), leaf].concat());
        let issuer_serial = openssl::sha::sha256(
            &[b"libsshHS revoked serial\0".as_slice(), trusted_ca, serial].concat(),
        );
        if [openssl::sha::sha256(blob), subject, issuer_serial]
            .iter()
            .any(|digest| revoked.binary_search(digest).is_ok())
        {
            return Err(Error::Certificate);
        }
    }
    let role = match expected {
        Principal::Host(_) => 2,
        Principal::User(_) => 1,
    };
    if nonce.len() < 16 || !crate::transport::valid_ed25519_key(leaf) || f.number()? != role {
        return Err(Error::Certificate);
    }
    f.string()?; // Key identifier.
    let mut principals = Fields(f.string()?);
    let mut matched = false;
    while !principals.0.is_empty() {
        let name = principals.string()?;
        matched |= match expected {
            Principal::Host(host) => name.eq_ignore_ascii_case(host),
            Principal::User(user) => name == user,
        };
    }
    let start = f.uint64()?;
    let end = f.uint64()?;
    if !matched || now < start || now >= end {
        return Err(Error::Certificate);
    }
    let forced_command = critical_options(f.string()?, expected)?;
    // Unknown noncritical extensions are ignorable. Check their framing and order.
    let mut extensions = Fields(f.string()?);
    let mut previous: &[u8] = b"";
    let mut permissions = 0;
    while !extensions.0.is_empty() {
        let name = extensions.string()?;
        if name <= previous {
            return Err(Error::Certificate);
        }
        let data = extensions.string()?;
        if matches!(expected, Principal::User(_)) {
            let permission = match name {
                b"permit-port-forwarding" => PORT_FORWARDING,
                b"permit-pty" => PERMIT_PTY,
                _ => 0,
            };
            if permission != 0 && !data.is_empty() {
                return Err(Error::Certificate);
            }
            permissions |= permission;
        }
        previous = name;
    }
    f.string()?; // Reserved field.
    let mut ca = Fields(f.string()?);
    ca.expect(HOST)?;
    ca.expect(trusted_ca)?;
    ca.end()?;
    let signed = &blob[..blob.len() - f.0.len()];
    let mut signature = Fields(f.string()?);
    f.end()?;
    signature.expect(HOST)?;
    let bytes = signature.string()?;
    signature.end()?;
    verify(trusted_ca, signed, bytes)?;
    Ok(Certificate {
        key: leaf,
        forced_command,
        permissions,
    })
}

// This profile recognizes exactly one critical user option. Both its nested
// string and the entire option list must end here, including on duplicates.
fn critical_options<'a>(options: &'a [u8], principal: Principal<'_>) -> Result<Option<&'a [u8]>> {
    if options.is_empty() {
        return Ok(None);
    }
    if matches!(principal, Principal::Host(_)) {
        return Err(Error::Certificate);
    }
    let mut fields = Fields(options);
    fields.expect(b"force-command")?;
    let mut data = Fields(fields.string()?);
    fields.end()?;
    let command = data.string()?;
    data.end()?;
    if command.is_empty() || command.len() > 1024 || command.contains(&0) {
        return Err(Error::Certificate);
    }
    Ok(Some(command))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding};

    #[test]
    fn forced_command_requires_one_complete_user_option() {
        use crate::wire::string;
        let host = Principal::Host(b"host");
        let user = Principal::User(b"user");
        let mut data = Vec::new();
        string(&mut data, b"hotstone-test");
        let mut option = Vec::new();
        string(&mut option, b"force-command");
        string(&mut option, &data);
        assert_eq!(
            critical_options(&option, user).unwrap(),
            Some(b"hotstone-test".as_slice())
        );
        assert!(critical_options(&option, host).is_err());
        assert!(critical_options(&option.repeat(2), user).is_err());
        for invalid in [vec![], vec![0, 0, 0, 0], [data.as_slice(), &[0]].concat()] {
            let mut field = Vec::new();
            string(&mut field, b"force-command");
            string(&mut field, &invalid);
            assert!(critical_options(&field, user).is_err());
        }
    }

    #[test]
    fn openssh_signatures_roles_and_validity_boundaries() {
        // ssh-keygen public fixtures: Ed25519 CA, then host and user certificates.
        let fixtures: Vec<_> = include_str!("../tests/p47_public_certificates.txt")
            .lines()
            .map(|line| {
                let mut buf = vec![0; line.len()];
                let size = Base64::decode(line, &mut buf).unwrap().len();
                buf.truncate(size);
                buf
            })
            .collect();
        let mut ca = Fields(&fixtures[0]);
        ca.expect(HOST).unwrap();
        let authority = ca.string().unwrap().try_into().unwrap();
        let host = Principal::Host(b"p47.test");
        let user = Principal::User(b"p47.test");
        let start = 1_767_225_600; // 2026-01-01 00:00:00 UTC
        let end = 1_798_761_600; // 2027-01-01 00:00:00 UTC
        for now in [start, end - 1] {
            assert!(verify_at(&fixtures[1], authority, host, now, &[]).is_ok());
            assert!(verify_at(&fixtures[2], authority, user, now, &[]).is_ok());
        }
        for now in [start - 1, end] {
            assert!(verify_at(&fixtures[1], authority, host, now, &[]).is_err());
            assert!(verify_at(&fixtures[2], authority, user, now, &[]).is_err());
        }
        assert!(verify_at(&fixtures[2], authority, host, start, &[]).is_err());
        assert!(verify_at(&fixtures[1], authority, user, start, &[]).is_err());
        let mut fields = Fields(&fixtures[2]);
        fields.expect(ED25519_CERT).unwrap();
        fields.string().unwrap();
        let leaf = fields.string().unwrap();
        let serial = fields.take(8).unwrap();
        for digest in [
            openssl::sha::sha256(&fixtures[2]),
            openssl::sha::sha256(&[b"libsshHS revoked key\0".as_slice(), leaf].concat()),
            openssl::sha::sha256(
                &[b"libsshHS revoked serial\0".as_slice(), authority, serial].concat(),
            ),
        ] {
            assert!(verify_at(&fixtures[2], authority, user, start, &[digest]).is_err());
        }
        let mut altered = fixtures[1].clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(verify_at(&altered, authority, host, start, &[]).is_err());
    }
}
