use crate::certificate::{
    verify_certificate, Principal, ED25519_CERT, PERMIT_PTY, PORT_FORWARDING,
};
use crate::profile::HOST;
use crate::session::{Error, Kind, Port, Result, Settings};
use crate::transport::{verify, Transport};
use crate::wire::{key_blob, number, string, Fields};

const SERVICE: &[u8] = b"ssh-connection";
const WINDOW: u32 = 1 << 20;
const PACKET: u32 = 32768;

pub(crate) fn tagged(tag: u8, name: &[u8]) -> Vec<u8> {
    let mut msg = vec![tag];
    string(&mut msg, name);
    msg
}
pub(crate) fn channel(tag: u8, id: u32) -> Vec<u8> {
    let mut msg = vec![tag];
    number(&mut msg, id);
    msg
}
fn signed_data(session: &[u8], request: &[u8]) -> Vec<u8> {
    let mut data = Vec::new();
    string(&mut data, session);
    data.extend_from_slice(request);
    data
}

pub(crate) async fn refuse_open(wire: &mut Transport<'_>, peer: u32, reason: u32) -> Result<()> {
    let mut reply = channel(92, peer);
    number(&mut reply, reason);
    string(&mut reply, b"Channel unavailable");
    string(&mut reply, b"");
    wire.send(&reply).await
}

/// The exit value of an exit-status or exit-signal request, or None for other requests.
/// A signal yields 128 plus its customary number and an unknown signal name 255.
pub(crate) fn exit_value(request: &[u8], f: &mut Fields<'_>) -> Result<Option<u32>> {
    let value = match request {
        b"exit-status" => f.number()?,
        b"exit-signal" => {
            let signal = match f.string()? {
                b"HUP" => Some(1),
                b"INT" => Some(2),
                b"QUIT" => Some(3),
                b"ILL" => Some(4),
                b"ABRT" => Some(6),
                b"FPE" => Some(8),
                b"KILL" => Some(9),
                b"USR1" => Some(10),
                b"SEGV" => Some(11),
                b"USR2" => Some(12),
                b"PIPE" => Some(13),
                b"ALRM" => Some(14),
                b"TERM" => Some(15),
                _ => None,
            };
            f.byte()?; // Core dumped.
            f.string()?; // Message and language.
            f.string()?;
            signal.map_or(255, |n| 128 + n)
        }
        _ => return Ok(None),
    };
    f.end()?;
    Ok(Some(value))
}

pub async fn run(port: Port, cfg: Settings, server: bool) -> Result<u32> {
    let mut wire = Transport::new(port, &cfg, server);
    let result = drive(&mut wire, &cfg, server).await;
    if let Err(error) = result {
        wire.close_for(error).await;
    }
    result
}

async fn drive(wire: &mut Transport<'_>, cfg: &Settings, server: bool) -> Result<u32> {
    let id = wire.handshake().await?;
    if server {
        let services = server_auth(wire, cfg, &id).await?;
        wire.authenticated_port_forwarding = Some(services.port_forwarding);
        if let Some(route) = &cfg.route {
            let allowed =
                !services.forced_command && (cfg.user_ca.is_none() || services.port_forwarding);
            return crate::forwarding::routed(
                wire,
                route,
                true,
                allowed,
                cfg.channels.as_ref(),
                services.forced_command.then_some(cfg.command.as_slice()),
                cfg.user_ca.is_none() || services.pty,
            )
            .await;
        }
        if let Some(forward) = cfg.remote_forward {
            let allowed =
                !services.forced_command && (cfg.user_ca.is_none() || services.port_forwarding);
            return crate::forwarding::server(wire, forward, allowed).await;
        }
        if cfg.sftp {
            return crate::subsystem::server(wire, !services.forced_command).await;
        }
        if let Some(channels) = &cfg.channels {
            return crate::multiplex::server(
                wire,
                channels,
                &cfg.command,
                services.forced_command,
                cfg.user_ca.is_none() || services.pty,
                cfg.agent_forward && !services.forced_command && cfg.user_ca.is_none(),
            )
            .await;
        }
        let agent = cfg.agent_forward && !services.forced_command && cfg.user_ca.is_none();
        server_channel(wire, cfg, services.forced_command, agent).await
    } else {
        client_auth(wire, cfg, &id).await?;
        wire.authenticated_client();
        wire.refuse_channels = true;
        if let Some(route) = &cfg.route {
            return crate::forwarding::routed(wire, route, false, true, None, None, false).await;
        }
        if cfg.sftp {
            return crate::subsystem::client(wire, cfg.sftp_pipeline.as_ref()).await;
        }
        if let Some(channels) = &cfg.channels {
            return crate::multiplex::client(wire, channels, cfg.agent_forward).await;
        }
        client_channel(wire, cfg).await
    }
}

// KEX has its own strict message order. These ancillary messages apply after NEWKEYS.
pub(crate) async fn next(wire: &mut Transport<'_>) -> Result<Vec<u8>> {
    loop {
        let msg = wire.receive().await?;
        if let Some(msg) = application_message(wire, msg).await? {
            return Ok(msg);
        }
    }
}
pub(crate) async fn application_message(
    wire: &mut Transport<'_>,
    msg: Vec<u8>,
) -> Result<Option<Vec<u8>>> {
    match msg[0] {
        192 | 193 => {
            wire.ping_message(&msg).await?;
            Ok(None)
        }
        1 => Err(Error::Closed),
        2 | 4 => Ok(None),
        90 if wire.refuse_channels => {
            let mut f = Fields(&msg[1..]);
            f.string()?; // Type-specific data may follow the three numbers.
            let peer = f.number()?;
            f.number()?;
            f.number()?;
            refuse_open(wire, peer, 1).await?;
            Ok(None)
        }
        90 if wire.authenticated_port_forwarding.is_some() => {
            let mut f = Fields(&msg[1..]);
            if f.string()? != b"direct-tcpip" {
                return Ok(Some(msg));
            }
            let peer = f.number()?;
            f.number()?; // Initial window.
            f.number()?; // Maximum packet size.
            f.string()?; // Target host and port.
            f.number()?;
            f.string()?; // Originator address and port.
            f.number()?;
            f.end()?;
            let mut failure = channel(92, peer);
            if wire.authenticated_port_forwarding == Some(true) {
                number(&mut failure, 3); // SSH_OPEN_UNKNOWN_CHANNEL_TYPE in the exec-only profile.
                string(&mut failure, b"TCP forwarding service unavailable");
            } else {
                number(&mut failure, 1); // SSH_OPEN_ADMINISTRATIVELY_PROHIBITED.
                string(&mut failure, b"TCP forwarding denied by policy");
            }
            string(&mut failure, b"");
            wire.send(&failure).await?;
            Ok(None)
        }
        80 => {
            let mut f = Fields(&msg[1..]);
            f.string()?;
            if f.byte()? != 0 {
                wire.send(&[82]).await?
            }
            Ok(None)
        }
        _ => Ok(Some(msg)),
    }
}
// RFC 4252 section 5.4 allows multiple banners during user authentication.
pub(crate) async fn next_auth_reply(wire: &mut Transport<'_>) -> Result<Vec<u8>> {
    loop {
        let msg = next(wire).await?;
        if msg[0] != 53 {
            return Ok(msg);
        }
        let mut fields = Fields(&msg[1..]);
        let message = fields.string()?;
        fields.string()?; // Language tag.
        fields.end()?;
        wire.port.append_auth_banner(message);
    }
}

async fn client_auth(wire: &mut Transport<'_>, cfg: &Settings, id: &[u8]) -> Result<()> {
    wire.send(&tagged(5, b"ssh-userauth")).await?;
    let msg = next(wire).await?;
    if msg != tagged(6, b"ssh-userauth") {
        return Err(Error::Protocol);
    }
    #[cfg(all(windows, feature = "windows-client-auth"))]
    if cfg.client_auth != crate::windows_auth::Method::PublicKey {
        return crate::windows_auth::authenticate(wire, &cfg.user, cfg.client_auth).await;
    }
    #[cfg(all(windows, feature = "windows-client-auth"))]
    if let Some(login) = cfg.win_keys.take_login() {
        return login.authenticate(wire, &cfg.user, id).await;
    }
    let mut auth = tagged(50, &cfg.user);
    string(&mut auth, SERVICE);
    string(&mut auth, b"publickey");
    let sk = cfg.security_key.as_ref();
    let algorithm = if sk.is_some() {
        crate::security_key::ALGORITHM
    } else {
        HOST
    };
    let public = sk.map_or_else(
        || key_blob(&cfg.user_key),
        |key| key.public_blob(&cfg.user_key),
    );
    if sk.is_some() {
        let mut probe = auth.clone();
        probe.push(0);
        string(&mut probe, algorithm);
        string(&mut probe, &public);
        wire.send(&probe).await?;
        let msg = next_auth_reply(wire).await?;
        let mut fields = Fields(&msg);
        match fields.byte()? {
            60 => {
                fields.expect(algorithm)?;
                fields.expect(&public)?;
                fields.end()?;
            }
            51 => return Err(Error::Auth),
            _ => return Err(Error::Protocol),
        }
    }
    auth.push(1);
    string(&mut auth, algorithm);
    string(&mut auth, &public);
    let payload = signed_data(id, &auth);
    let signature = if let Some(key) = sk {
        let signature = wire
            .port
            .ask(
                Kind::SecurityKeySign,
                payload.clone(),
                crate::security_key::SIGNATURE_LEN,
            )
            .await;
        key.verify(&cfg.user_key, &payload, &signature)?;
        signature
    } else {
        let signature = wire.port.ask(Kind::Sign, payload.clone(), 64).await;
        verify(&cfg.user_key, &payload, &signature)?;
        key_blob(&signature)
    };
    string(&mut auth, &signature);
    wire.send(&auth).await?;
    let msg = next_auth_reply(wire).await?;
    match msg[0] {
        52 if msg.len() == 1 => Ok(()),
        51 => Err(Error::Auth),
        _ => Err(Error::Protocol),
    }
}

#[derive(Default)]
struct SessionServices {
    forced_command: bool,
    port_forwarding: bool,
    pty: bool,
}

fn authorized_key<'a>(
    cfg: &'a Settings,
    algorithm: &[u8],
    blob: &'a [u8],
) -> Option<(&'a [u8], SessionServices)> {
    if let Some(sk) = &cfg.security_key {
        return (algorithm == crate::security_key::ALGORITHM
            && blob == sk.public_blob(&cfg.user_key))
        .then(|| (cfg.user_key.as_slice(), SessionServices::default()));
    }
    match (cfg.user_ca.as_ref(), algorithm) {
        (Some(ca), ED25519_CERT) => {
            let cert = verify_certificate(
                blob,
                &ca.key,
                Principal::User(&cfg.user),
                &cfg.revoked_certificates,
            )
            .ok()?;
            if let Some(command) = cert.forced_command {
                if ca.account_permissions.is_none() || command != cfg.command {
                    return None;
                }
            }
            Some((
                cert.key,
                SessionServices {
                    forced_command: cert.forced_command.is_some(),
                    pty: cert.permissions & ca.account_permissions.unwrap_or(0) & PERMIT_PTY != 0,
                    port_forwarding: cert.permissions
                        & ca.account_permissions.unwrap_or(0)
                        & PORT_FORWARDING
                        != 0,
                },
            ))
        }
        (None, HOST) if blob == key_blob(&cfg.user_key) => {
            Some((&cfg.user_key, SessionServices::default()))
        }
        _ => None,
    }
}

fn user_proof_matches(key: &[u8], session: &[u8], request: &[u8], encoded: &[u8]) -> Result<bool> {
    let mut signature = Fields(encoded);
    signature.expect(HOST)?;
    let bytes = signature.string()?;
    signature.end()?;
    Ok(verify(key, &signed_data(session, request), bytes).is_ok())
}

// Include the length to distinguish trailing NULs. Every configured account
// has the same comparison width, including when a peer offers a longer name.
pub(crate) fn account_id(name: &[u8]) -> Option<[u8; 256]> {
    let length = u8::try_from(name.len()).ok()?;
    let mut id = [0; 256];
    id[0] = length;
    id[1..1 + name.len()].copy_from_slice(name);
    Some(id)
}

fn matches_account(name: &[u8], configured: &[u8; 256]) -> bool {
    openssl::memcmp::eq(&account_id(name).unwrap_or([0; 256]), configured)
}

fn signed_key_allowed(
    key: &[u8],
    session: &[u8],
    request: &[u8],
    signature: &[u8],
    account_ok: bool,
) -> bool {
    user_proof_matches(key, session, request, signature).unwrap_or(false) & account_ok
}

async fn server_auth(
    wire: &mut Transport<'_>,
    cfg: &Settings,
    id: &[u8],
) -> Result<SessionServices> {
    if next(wire).await? != tagged(5, b"ssh-userauth") {
        return Err(Error::Protocol);
    }
    wire.send(&tagged(6, b"ssh-userauth")).await?;
    let account = account_id(&cfg.user).ok_or(Error::Invalid)?;
    for _ in 0..cfg.policy.auth_attempts {
        let msg = next(wire).await?;
        let mut f = Fields(&msg);
        if f.byte()? != 50 {
            return Err(Error::Protocol);
        }
        let username = f.string()?;
        f.expect(SERVICE)?;
        let method = f.string()?;
        if method == b"publickey" {
            let signed = f.byte()? != 0;
            let algorithm = f.string()?;
            let blob = f.string()?;
            let end = msg.len() - f.0.len();
            let signature = if signed { Some(f.string()?) } else { None };
            f.end()?;
            // Select by registered public key even on an unsigned probe. Check the
            // account name and notify the application only with signed authentication.
            let extra = if !cfg.accounts.is_empty() && algorithm == HOST {
                crate::identity::public_key(blob)
                    .ok()
                    .and_then(|key| cfg.accounts.iter().find(|entry| entry.key == key))
            } else {
                None
            };
            let offered = match extra {
                Some(entry) => Some((entry.key.as_slice(), SessionServices::default())),
                None => authorized_key(cfg, algorithm, blob),
            };
            if let Some((key, services)) = offered {
                let Some(signature) = signature else {
                    // This only invites a signature. No account-dependent event
                    // or authorization decision is exposed before proof of possession.
                    let mut ok = tagged(60, algorithm);
                    string(&mut ok, blob);
                    wire.send(&ok).await?;
                    continue;
                };
                let expected_name = extra.map_or(&account, |entry| &entry.name);
                let allowed_user = matches_account(username, expected_name);
                let approved = if let Some(sk) = &cfg.security_key {
                    match sk.verify(&cfg.user_key, &signed_data(id, &msg[..end]), signature) {
                        Ok(counter) if allowed_user => {
                            wire.port
                                .ask(Kind::SecurityKeyCounter, counter.to_be_bytes().to_vec(), 1)
                                .await
                                == [1]
                        }
                        _ => false,
                    }
                } else {
                    signed_key_allowed(key, id, &msg[..end], signature, allowed_user)
                        && (cfg.user_ca.is_none()
                            || wire.port.ask(Kind::UserCertificate, blob.to_vec(), 1).await == [1])
                };
                if approved
                    && (cfg.accounts.is_empty()
                        || wire
                            .port
                            .ask(Kind::AuthenticatedAccount, username.to_vec(), 1)
                            .await
                            == [1])
                {
                    wire.send(&[52]).await?;
                    return Ok(services);
                }
            }
        }
        let mut failure = tagged(51, b"publickey");
        failure.push(0);
        wire.send(&failure).await?;
    }
    Err(Error::Auth)
}

async fn client_channel(wire: &mut Transport<'_>, cfg: &Settings) -> Result<u32> {
    let mut open = tagged(90, b"session");
    for n in [0, WINDOW, PACKET] {
        number(&mut open, n);
    }
    wire.grant(WINDOW as usize);
    wire.send(&open).await?;
    let msg = next(wire).await?;
    let mut f = Fields(&msg);
    if f.byte()? != 91 || f.number()? != 0 {
        return Err(Error::Service);
    }
    let peer = f.number()?;
    f.number()?;
    f.number()?;
    f.end()?;
    let mut agent = None;
    if cfg.agent_forward && wire.port.ask(Kind::AgentConsent, Vec::new(), 1).await == [1] {
        let connection_agent = crate::forwarding::ClientAgent::default();
        connection_agent.request(wire, peer).await?;
        wire.grant(WINDOW as usize + crate::subsystem::WINDOW as usize);
        agent = Some(connection_agent);
    }
    let mut exec = channel(98, peer);
    string(&mut exec, b"exec");
    exec.push(1);
    string(&mut exec, &cfg.command);
    wire.send(&exec).await?;
    let mut accepted = false;
    let mut eof = false;
    let mut status = None;
    let mut remaining = WINDOW;
    let mut consumed = 0u32;
    loop {
        let msg = if let Some(agent) = &mut agent {
            agent.next(wire, &[peer]).await?
        } else {
            next(wire).await?
        };
        let mut f = Fields(&msg);
        let tag = f.byte()?;
        if f.number()? != 0 {
            return Err(Error::Protocol);
        }
        match tag {
            99 if !accepted => {
                f.end()?;
                accepted = true;
                wire.send(&channel(96, peer)).await?;
            }
            100 => return Err(Error::Service),
            93 => {
                f.number()?;
                f.end()?;
            }
            94 | 95 if accepted && !eof => {
                let kind = if tag == 94 {
                    Kind::Stdout
                } else {
                    if f.number()? != 1 {
                        return Err(Error::Protocol);
                    }
                    Kind::Stderr
                };
                let bytes = f.string()?;
                f.end()?;
                if bytes.len() > PACKET as usize {
                    return Err(Error::Protocol);
                }
                remaining = remaining
                    .checked_sub(bytes.len() as u32)
                    .ok_or(Error::Protocol)?;
                let size = bytes.len() as u32;
                wire.port.ask(kind, bytes.to_vec(), 0).await;
                // The application has taken the bytes. Return credit in larger steps.
                consumed = consumed.checked_add(size).ok_or(Error::Protocol)?;
                if remaining < WINDOW / 2 {
                    remaining = remaining
                        .checked_add(consumed)
                        .filter(|total| *total <= WINDOW)
                        .ok_or(Error::Protocol)?;
                    let mut adjust = channel(93, peer);
                    number(&mut adjust, consumed);
                    consumed = 0;
                    wire.send(&adjust).await?;
                }
            }
            98 if accepted => {
                let name = f.string()?;
                let reply = f.byte()? != 0;
                let value = if status.is_none() {
                    exit_value(name, &mut f)?
                } else {
                    None
                };
                let handled = value.is_some();
                status = status.or(value);
                if reply {
                    wire.send(&channel(if handled { 99 } else { 100 }, peer))
                        .await?;
                }
            }
            96 if !eof => {
                f.end()?;
                eof = true;
            }
            97 => {
                f.end()?;
                wire.send(&channel(97, peer)).await?;
                return status.ok_or(Error::Service);
            }
            _ => return Err(Error::Protocol),
        }
    }
}

async fn server_channel(
    wire: &mut Transport<'_>,
    cfg: &Settings,
    forced_command: bool,
    agent_allowed: bool,
) -> Result<u32> {
    let msg = next(wire).await?;
    let mut f = Fields(&msg);
    if f.byte()? != 90 {
        return Err(Error::Service);
    }
    f.expect(b"session")?;
    let peer = f.number()?;
    let mut window = f.number()?;
    let packet = f.number()?.min(PACKET);
    f.end()?;
    if packet == 0 {
        return Err(Error::Protocol);
    }
    // This server reads no input. Without credit a client keeps its standard input.
    let mut confirm = channel(91, peer);
    for n in [0, 0, PACKET] {
        number(&mut confirm, n);
    }
    wire.send(&confirm).await?;
    let mut agent = None;
    loop {
        let msg = next(wire).await?;
        let mut f = Fields(&msg);
        let tag = f.byte()?;
        if f.number()? != 0 {
            return Err(Error::Protocol);
        }
        match tag {
            93 => {
                window = window.checked_add(f.number()?).ok_or(Error::Protocol)?;
                f.end()?;
            }
            96 => {
                f.end()?;
            }
            97 => {
                wire.send(&channel(97, peer)).await?;
                return Err(Error::Service);
            }
            98 => {
                let name = f.string()?;
                let want = f.byte()? != 0;
                if matches!(name, b"agent-req" | b"auth-agent-req@openssh.com") {
                    f.end()?;
                    let accepted = agent_allowed
                        && agent.is_none()
                        && wire.port.ask(Kind::AgentPermit, Vec::new(), 1).await == [1];
                    if accepted {
                        agent = Some(if name == b"agent-req" {
                            b"agent-connect".as_slice()
                        } else {
                            b"auth-agent@openssh.com".as_slice()
                        });
                    }
                    if want {
                        wire.send(&channel(if accepted { 99 } else { 100 }, peer))
                            .await?;
                    }
                    continue;
                }
                let allowed = if name == b"exec" {
                    let requested = f.string()?;
                    f.end()?;
                    forced_command || requested == cfg.command
                } else if forced_command && (name == b"shell" || name == b"subsystem") {
                    if name == b"subsystem" {
                        f.string()?;
                    }
                    f.end()?;
                    true
                } else {
                    false
                };
                if want {
                    wire.send(&channel(if allowed { 99 } else { 100 }, peer))
                        .await?;
                }
                if allowed {
                    break;
                }
            }
            _ => return Err(Error::Protocol),
        }
    }
    if let Some(name) = agent {
        crate::forwarding::serve_agent(wire, name, peer, &mut window, &cfg.command).await?;
    }
    let answer = wire.port.ask(Kind::Exec, cfg.command.clone(), 65_548).await;
    let mut f = Fields(&answer);
    let status = f.number()?;
    let stdout = f.string()?;
    let stderr = f.string()?;
    f.end()?;
    for (tag, mut bytes) in [(94, stdout), (95, stderr)] {
        while !bytes.is_empty() {
            poll_channel(wire, peer, &mut window).await?;
            while window == 0 {
                let msg = next(wire).await?;
                channel_control(wire, peer, &mut window, &msg).await?;
            }
            let size = bytes.len().min(packet.min(window) as usize);
            let mut data = channel(tag, peer);
            if tag == 95 {
                number(&mut data, 1);
            }
            string(&mut data, &bytes[..size]);
            wire.send(&data).await?;
            bytes = &bytes[size..];
            window -= size as u32;
        }
    }
    poll_channel(wire, peer, &mut window).await?;
    let mut exit = channel(98, peer);
    string(&mut exit, b"exit-status");
    exit.push(0);
    number(&mut exit, status);
    wire.send(&exit).await?;
    wire.send(&channel(96, peer)).await?;
    wire.send(&channel(97, peer)).await?;
    loop {
        let msg = next(wire).await?;
        let mut f = Fields(&msg);
        let tag = f.byte()?;
        if f.number()? != 0 {
            return Err(Error::Protocol);
        }
        match tag {
            97 => {
                f.end()?;
                return Ok(status);
            }
            96 => {
                f.end()?;
            }
            93 => {
                f.number()?;
                f.end()?;
            }
            _ => return Err(Error::Protocol),
        }
    }
}

async fn poll_channel(wire: &mut Transport<'_>, peer: u32, window: &mut u32) -> Result<()> {
    wire.poll_input().await?;
    while let Some(msg) = wire.buffered() {
        if let Some(msg) = application_message(wire, msg).await? {
            channel_control(wire, peer, window, &msg).await?
        }
    }
    Ok(())
}
pub(crate) async fn channel_control(
    wire: &mut Transport<'_>,
    peer: u32,
    window: &mut u32,
    msg: &[u8],
) -> Result<()> {
    let mut f = Fields(msg);
    let tag = f.byte()?;
    if f.number()? != 0 {
        return Err(Error::Protocol);
    }
    match tag {
        93 => {
            *window = window.checked_add(f.number()?).ok_or(Error::Protocol)?;
        }
        96 => (),
        97 => {
            f.end()?;
            wire.send(&channel(97, peer)).await?;
            return Err(Error::Closed);
        }
        _ => return Err(Error::Protocol),
    }
    f.end()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{pkey::PKey, sign::Signer};

    #[test]
    fn account_comparison_covers_the_entire_configured_width() {
        let account = account_id(b"test").unwrap();
        assert_eq!(account.len(), 256);
        for candidate in [
            b"tes".as_slice(),
            b"test\0",
            b"tent",
            &[b'x'; 255],
            &[b'x'; 256],
        ] {
            let other = account_id(candidate).unwrap_or([0; 256]);
            assert!(!openssl::memcmp::eq(&account, &other));
        }
        assert!(openssl::memcmp::eq(&account, &account_id(b"test").unwrap()));
        assert!(account_id(&[b'x'; 255]).is_some());
        assert!(account_id(&[b'x'; 256]).is_none());
    }

    #[test]
    fn denied_proof_work_for_two_local_fixtures() {
        use std::{hint::black_box, time::Instant};
        let public = PKey::generate_ed25519().unwrap().raw_public_key().unwrap();
        let other = PKey::generate_ed25519().unwrap();
        let account = account_id(b"test-one").unwrap();
        let mut elapsed = [Vec::new(), Vec::new()];
        for pair in 0..256 {
            for position in 0..2 {
                let which = (position + pair) % 2;
                let name = [b"test-one", b"test-two"][which];
                let data = signed_data(b"fixture", name);
                let proof = key_blob(
                    &Signer::new_without_digest(&other)
                        .unwrap()
                        .sign_oneshot_to_vec(&data)
                        .unwrap(),
                );
                let start = Instant::now();
                let accepted = signed_key_allowed(
                    &public,
                    b"fixture",
                    name,
                    &proof,
                    matches_account(black_box(name), &account),
                );
                elapsed[which].push(start.elapsed().as_nanos());
                assert!(!accepted);
            }
        }
        for times in &mut elapsed {
            times.sort_unstable();
        }
        eprintln!(
            "TXT-AUTH 256 paired local Ed25519 denials per fixture, median {} / {} ns",
            elapsed[0][128], elapsed[1][128]
        );
    }

    #[test]
    fn possession_proof_binds_the_signer_session_and_request() {
        let signer = PKey::generate_ed25519().unwrap();
        let other = PKey::generate_ed25519().unwrap();
        let public = signer.raw_public_key().unwrap();
        let data = signed_data(b"first session", b"account and certificate");
        let bytes = Signer::new_without_digest(&signer)
            .unwrap()
            .sign_oneshot_to_vec(&data)
            .unwrap();
        let signature = key_blob(&bytes);
        assert!(user_proof_matches(
            &public,
            b"first session",
            b"account and certificate",
            &signature
        )
        .unwrap());
        assert!(!user_proof_matches(
            &other.raw_public_key().unwrap(),
            b"first session",
            b"account and certificate",
            &signature
        )
        .unwrap());
        assert!(!user_proof_matches(
            &public,
            b"second session",
            b"account and certificate",
            &signature
        )
        .unwrap());
        assert!(
            !user_proof_matches(&public, b"first session", b"another account", &signature).unwrap()
        );
    }
}
