//! Scripted peers on both ends of one in-memory transport.
use super::*;
use crate::profile::Policy;
use crate::session::Session;
use openssl::pkey::Private;
use openssl::sign::Signer;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;

fn key(server: bool) -> PKey<Private> {
    let seed = if server { [41; 32] } else { [42; 32] };
    PKey::private_key_from_raw_bytes(&seed, Id::ED25519).unwrap()
}

fn settings() -> Settings {
    let raw = |server| key(server).raw_public_key().unwrap().try_into().unwrap();
    Settings {
        #[cfg(all(windows, feature = "windows-client-auth"))]
        client_auth: Default::default(),
        #[cfg(all(windows, feature = "windows-client-auth"))]
        win_keys: Default::default(),
        route: None,
        ping: Rc::default(),
        sftp_pipeline: None,
        accounts: Vec::new(),
        agent_forward: false,
        remote_forward: None,
        sftp: false,
        rekey_requested: Rc::new(Cell::new(false)),
        channels: None,
        security_key: None,
        revoked_certificates: Vec::new(),
        host_authority: None,
        user_ca: None,
        poll_input: true,
        policy: Policy::default(),
        info: Rc::default(),
        user: b"user".to_vec(),
        command: b"test".to_vec(),
        host_key: raw(true),
        user_key: raw(false),
        host_known: true,
    }
}

struct End {
    session: Session,
    server: bool,
    inbox: VecDeque<u8>,
    result: Option<i32>,
}

fn end<F>(server: bool, script: impl FnOnce(Port) -> F) -> End
where
    F: Future<Output = Result<u32>> + 'static,
{
    let port = Port::default();
    End {
        session: Session::for_test(port.clone(), Box::pin(script(port))),
        server,
        inbox: VecDeque::new(),
        result: None,
    }
}

impl End {
    fn step(&mut self, peer: &mut End) -> bool {
        if self.result.is_some() {
            return false;
        }
        let (kind, event) = self.session.poll_event();
        if kind <= 0 {
            self.result = Some(kind);
            return true;
        }
        let mut reply = Vec::new();
        if kind == Kind::Read as i32 {
            let n = self.inbox.len().min(event.length);
            if n == 0 {
                return false;
            }
            reply.extend(self.inbox.drain(..n));
        } else {
            let data = unsafe { std::slice::from_raw_parts(event.data, event.length) };
            if kind == Kind::Write as i32 {
                peer.inbox.extend(data);
            } else if kind == Kind::Sign as i32 {
                let key = key(self.server);
                let mut signer = Signer::new_without_digest(&key).unwrap();
                reply = signer.sign_oneshot_to_vec(data).unwrap();
            }
        }
        unsafe { self.session.reply(reply.as_ptr(), reply.len()).unwrap() };
        true
    }
}

fn run(a: &mut End, b: &mut End) -> (Option<i32>, Option<i32>) {
    while a.step(b) | b.step(a) {}
    (a.result, b.result)
}

#[test]
fn negotiated_ping_survives_rekey_and_keeps_channel_data_in_order() {
    let mut client = end(false, |port| async move {
        let cfg = settings();
        let mut wire = Transport::new(port, &cfg, false);
        wire.handshake().await?;
        assert_eq!(
            cfg.ping.borrow_mut().request(b"probe", 1000),
            Err(Error::Service)
        );
        assert_eq!(wire.receive().await?, [52]);
        wire.authenticated_client();
        assert!(wire.extensions.agent && wire.extensions.ping);
        cfg.ping.borrow_mut().request(b"probe", 30000)?;
        assert_eq!(
            cfg.ping.borrow_mut().request(b"other", 1000),
            Err(Error::Invalid)
        );
        cfg.rekey_requested.set(true);
        wire.send(&[94, 1]).await?;
        assert_eq!(crate::connection::next(&mut wire).await?, [94, 2]);
        assert_eq!(cfg.info.get().exchanges, 2);
        cfg.ping.borrow_mut().request(b"", 1000)?;
        Ok(0)
    });
    let mut server = end(true, |port| async move {
        let mut cfg = settings();
        cfg.agent_forward = true;
        let mut wire = Transport::new(port, &cfg, true);
        wire.handshake().await?;
        wire.authenticated_port_forwarding = Some(false);
        wire.send(&[52]).await?;
        assert_eq!(crate::connection::next(&mut wire).await?, [94, 1]);
        wire.send(&[94, 2]).await?;
        Ok(0)
    });
    assert_eq!(run(&mut client, &mut server), (Some(0), Some(0)));
}

#[test]
fn active_public_keys_require_canonical_prime_order_points() {
    use curve25519_dalek::constants::{ED25519_BASEPOINT_COMPRESSED, EIGHT_TORSION};
    assert!(valid_ed25519_key(ED25519_BASEPOINT_COMPRESSED.as_bytes()));
    for point in EIGHT_TORSION {
        assert!(!valid_ed25519_key(point.compress().as_bytes()));
    }
    assert!(!valid_ed25519_key(&[255; 32]));
}

#[test]
fn idle_keys_become_due_in_both_roles() {
    for server in [false, true] {
        let cfg = settings();
        let mut wire = Transport::new(Port::default(), &cfg, server);
        wire.keys_installed = Some(Instant::now());
        assert!(!wire.due());
        wire.keys_installed = Instant::now().checked_sub(MAX_KEY_AGE);
        assert!(wire.due());
    }
}

#[test]
fn aged_keys_rotate_before_sending_on_a_quiet_connection() {
    for sender_role in [false, true] {
        let mut sender = end(sender_role, move |port| async move {
            let cfg = settings();
            let mut wire = Transport::new(port, &cfg, sender_role);
            wire.handshake().await?;
            wire.keys_installed = Instant::now().checked_sub(MAX_KEY_AGE);
            // SSH_MSG_IGNORE with an empty string is valid under the established transport.
            wire.send(&[2, 0, 0, 0, 0]).await?;
            assert_eq!(cfg.info.get().exchanges, 2);
            assert!(!wire.due());
            Ok(0)
        });
        let mut receiver = end(!sender_role, move |port| async move {
            let cfg = settings();
            let mut wire = Transport::new(port, &cfg, !sender_role);
            wire.handshake().await?;
            assert_eq!(wire.receive().await?, [2, 0, 0, 0, 0]);
            assert_eq!(cfg.info.get().exchanges, 2);
            Ok(0)
        });
        assert_eq!(run(&mut sender, &mut receiver), (Some(0), Some(0)));
    }
}

#[test]
fn ident_is_valid_for_rfc4253() {
    let software = IDENT.strip_prefix(b"SSH-2.0-".as_slice()).unwrap();
    assert!(!software.is_empty() && IDENT.len() + 2 <= 255);
    assert!(software.iter().all(|c| c.is_ascii_graphic() && *c != b'-'));
    assert!(software.starts_with(b"HotStone_"));
}

#[test]
fn only_a_client_accepts_the_compatibility_ident() {
    for (server, accepted) in [(false, true), (true, false)] {
        let mut peer = end(!server, |_| std::future::ready(Ok(0)));
        let mut side = end(server, move |port| async move {
            let cfg = settings();
            let wire = Transport::new(port, &cfg, server);
            assert_eq!(wire.identification(server).await?, b"SSH-1.99-x");
            Ok(0)
        });
        side.inbox.extend(b"SSH-1.99-x\r\n");
        let expected = if accepted { 0 } else { Error::Protocol as i32 };
        assert_eq!(run(&mut side, &mut peer).0, Some(expected));
    }
}

// Inject one ancillary message before the client's message with this tag, in the initial
// exchange or in the rekey that follows it.
fn interleave(extra: u8, tag: u8, rekey: bool) -> (Option<i32>, Option<i32>) {
    let mut client = end(false, move |port| async move {
        let cfg = settings();
        let mut wire = Transport::new(port, &cfg, false);
        let ancillary = Some((tag, vec![extra, 0, 0, 0, 0]));
        if !rekey {
            wire.inject = ancillary.clone();
        }
        wire.handshake().await?;
        if rekey {
            wire.inject = ancillary;
        }
        let msg = wire.receive().await?;
        if msg[0] == 1 {
            return Err(Error::Closed);
        }
        assert_eq!(msg, [50]);
        assert!(wire.inject.is_none());
        Ok(0)
    });
    let mut server = end(true, |port| async move {
        let cfg = settings();
        let mut wire = Transport::new(port, &cfg, true);
        wire.handshake().await?;
        wire.exchange(None).await?;
        wire.send(&[50]).await?;
        Ok(0)
    });
    run(&mut client, &mut server)
}

#[test]
fn ancillary_messages_are_skipped_only_while_rekeying() {
    for extra in [2, 3] {
        for tag in [20, 30, 21] {
            let case = format!("{extra} before {tag}");
            assert_eq!(interleave(extra, tag, true), (Some(0), Some(0)), "{case}");
            let refused = Some(Error::Protocol as i32);
            assert_eq!(interleave(extra, tag, false).1, refused, "{case}");
        }
    }
}

fn flood(credit: usize, messages: usize) -> (Option<i32>, usize) {
    let seen = Rc::new(RefCell::new(0));
    let counter = seen.clone();
    let mut server = end(true, move |port| async move {
        let cfg = settings();
        let mut wire = Transport::new(port, &cfg, true);
        wire.handshake().await?;
        let mut data = vec![95];
        for n in [0, 1, 1] {
            number(&mut data, n);
        }
        data.push(b'x');
        assert_eq!(data.len(), 14);
        for _ in 0..messages {
            wire.write_packet(&data).await?;
        }
        wire.receive().await?;
        Ok(0)
    });
    let mut client = end(false, move |port| async move {
        let cfg = settings();
        let mut wire = Transport::new(port, &cfg, false);
        wire.handshake().await?;
        wire.grant(credit);
        wire.exchange(None).await?;
        while let Some(msg) = wire.buffered() {
            assert_eq!(msg.len(), 14);
            *counter.borrow_mut() += 1;
        }
        wire.send(&[50]).await?;
        Ok(0)
    });
    let result = run(&mut client, &mut server).0;
    let seen = *seen.borrow();
    (result, seen)
}

#[test]
fn rekey_holds_all_granted_credit_in_one_byte_messages() {
    assert_eq!(flood(65536, 65536), (Some(0), 65536));
    let beyond = QUEUE_BASE / 18 + 1;
    assert_eq!(flood(0, beyond), (Some(Error::Protocol as i32), 0));
}

#[test]
fn queue_keeps_order_and_boundaries() {
    let mut queue = Queue::default();
    for msg in [&b"a"[..], b"", b"longer"] {
        queue.push(msg).unwrap();
    }
    assert_eq!(queue.pop().unwrap(), b"a");
    queue.push(b"last").unwrap();
    assert_eq!(queue.pop().unwrap(), b"");
    assert_eq!(queue.pop().unwrap(), b"longer");
    assert_eq!(queue.pop().unwrap(), b"last");
    assert!(queue.pop().is_none());
    assert_eq!(queue.push(&vec![0; QUEUE_BASE]), Err(Error::Protocol));
}

/// A client session whose scripted server sends `banners` and then refuses publickey.
fn banner_then_refusal(banners: &'static [&'static [u8]]) -> (End, End) {
    let port = Port::default();
    let task_port = port.clone();
    let client = End {
        session: Session::for_test(
            port,
            Box::pin(async move { crate::connection::run(task_port, settings(), false).await }),
        ),
        server: false,
        inbox: VecDeque::new(),
        result: None,
    };
    let server = end(true, move |port| async move {
        let cfg = settings();
        let mut wire = Transport::new(port, &cfg, true);
        wire.handshake().await?;
        assert_eq!(
            wire.receive().await?,
            crate::connection::tagged(5, b"ssh-userauth")
        );
        wire.send(&crate::connection::tagged(6, b"ssh-userauth"))
            .await?;
        assert_eq!(wire.receive().await?[0], 50);
        for text in banners {
            let mut banner = vec![53];
            crate::wire::string(&mut banner, text);
            crate::wire::string(&mut banner, b"");
            wire.send(&banner).await?;
        }
        let mut failure = crate::connection::tagged(51, b"publickey");
        failure.push(0);
        wire.send(&failure).await?;
        Ok(0)
    });
    (client, server)
}

fn banner_of(session: &Session) -> Option<Vec<u8>> {
    let (data, length) = session.auth_banner();
    (!data.is_null()).then(|| unsafe { std::slice::from_raw_parts(data, length) }.to_vec())
}

#[test]
fn auth_banner_remains_available_after_refusal() {
    let (mut client, mut server) =
        banner_then_refusal(&[b"Authorized use only\n", b"Second notice\n"]);
    assert_eq!(
        run(&mut client, &mut server),
        (Some(Error::Auth as i32), Some(0))
    );
    assert_eq!(
        banner_of(&client.session).as_deref(),
        Some(&b"Authorized use only\nSecond notice\n"[..])
    );
    // Further polls report the outcome and keep the text.
    assert_eq!(client.session.poll_event().0, Error::Auth as i32);
    assert_eq!(
        banner_of(&client.session).as_deref(),
        Some(&b"Authorized use only\nSecond notice\n"[..])
    );
}

#[test]
fn auth_banner_is_empty_without_server_text() {
    let (mut client, mut server) = banner_then_refusal(&[]);
    assert_eq!(
        run(&mut client, &mut server),
        (Some(Error::Auth as i32), Some(0))
    );
    assert_eq!(client.session.auth_banner(), (std::ptr::null(), 0));
}

#[test]
fn auth_banner_pointer_survives_stop() {
    let (mut client, mut server) = banner_then_refusal(&[b"Notice before stop\n"]);
    while client.session.auth_banner().1 == 0 {
        assert!(client.step(&mut server) | server.step(&mut client));
    }
    let (data, length) = client.session.auth_banner();
    client.session.stop(Error::Cancelled as i32).unwrap();
    // stop keeps the buffer that the borrowed pointer refers to.
    assert_eq!(client.session.auth_banner(), (data, length));
    assert_eq!(
        unsafe { std::slice::from_raw_parts(data, length) },
        b"Notice before stop\n"
    );
    assert_eq!(client.session.poll_event().0, Error::Cancelled as i32);
}

#[test]
fn software_version_and_buffer_state_are_consistent() {
    let name = std::str::from_utf8(IDENT).unwrap();
    assert!(name.starts_with("SSH-2.0-HotStone_"));
    assert!(!name["SSH-2.0-".len()..].contains('-'));
    assert_eq!(ident(), IDENT);
    for server in [false, true] {
        let cfg = settings();
        let mut wire = Transport::new(Port::default(), &cfg, server);
        assert!(!wire.has_buffered());
        wire.pending.bytes.push_back(1);
        assert!(wire.has_buffered());
        assert_eq!(wire.pending.bytes.pop_front(), Some(1));
        assert!(!wire.has_buffered());
    }
}

#[cfg(all(windows, feature = "windows-client-auth"))]
#[path = "windows_auth_tests.rs"]
mod windows_auth_tests;
