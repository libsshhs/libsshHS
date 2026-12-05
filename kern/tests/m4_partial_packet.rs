//! An incomplete inbound packet must not stall channels that can send.
use openssl::pkey::{Id, PKey, Private};
use openssl::sign::Signer;
use sshhs_core::profile::Policy;
use sshhs_core::session::{Config, Kind, Session};
use std::collections::VecDeque;

const OUTPUT: usize = 64 * 1024;
const WINDOW: u32 = 8192;

struct Side {
    session: Session,
    key: PKey<Private>,
    inbox: VecDeque<u8>,
    /// Bytes the transport may still deliver. Set by the test to cut a packet.
    available: usize,
    sent: [usize; 2],
    received: [usize; 2],
    outputs: usize,
    starved_reads: usize,
    done: bool,
}

fn side(server: bool) -> Side {
    let key = |v| PKey::private_key_from_raw_bytes(&[v; 32], Id::ED25519).unwrap();
    let (host, user) = (key(41), key(42));
    let cfg = Config {
        size: Config::V1_SIZE,
        user: c"tester".as_ptr(),
        command: c"first".as_ptr(),
        host_key: host.raw_public_key().unwrap().try_into().unwrap(),
        user_key: user.raw_public_key().unwrap().try_into().unwrap(),
        host_known: 1,
    };
    let mut session = Session::default();
    session.configure(Policy::default()).unwrap();
    let commands = [c"first".as_ptr(), c"second".as_ptr()];
    let window = if server { 512 } else { WINDOW };
    unsafe {
        session
            .set_exec_channels(commands.as_ptr(), 2, window)
            .unwrap();
        session.start(&cfg, server).unwrap();
    }
    Side {
        session,
        key: if server { host } else { user },
        inbox: VecDeque::new(),
        available: usize::MAX,
        sent: [0; 2],
        received: [0; 2],
        outputs: 0,
        starved_reads: 0,
        done: false,
    }
}

impl Side {
    fn ready(&self) -> usize {
        self.inbox.len().min(self.available)
    }
    fn step(&mut self, peer: &mut Side) -> bool {
        if self.done {
            return false;
        }
        let (kind, event) = self.session.poll_event();
        if kind == 0 {
            self.done = true;
            return true;
        }
        assert!(kind > 0, "{kind}");
        let mut reply = Vec::new();
        if kind == Kind::Read as i32 {
            let n = self.ready().min(event.length);
            if n == 0 {
                self.starved_reads += 1;
                return false;
            }
            reply.extend(self.inbox.drain(..n));
            if self.available != usize::MAX {
                self.available -= n;
            }
        } else {
            let data = unsafe { std::slice::from_raw_parts(event.data, event.length) };
            let id = event.value as usize;
            match kind {
                k if k == Kind::Write as i32 => peer.inbox.extend(data),
                k if k == Kind::Sign as i32 => {
                    reply = Signer::new_without_digest(&self.key)
                        .unwrap()
                        .sign_oneshot_to_vec(data)
                        .unwrap()
                }
                k if k == Kind::ChannelOutput as i32 => {
                    let cap = u32::from_be_bytes(data.try_into().unwrap()) as usize;
                    let n = cap.min(OUTPUT - self.sent[id]);
                    if self.sent[id] == OUTPUT {
                        reply = vec![0; 5];
                    } else if n > 0 {
                        self.sent[id] += n;
                        self.outputs += 1;
                        reply = vec![b'x'; n + 1];
                        reply[0] = 1;
                    }
                }
                k if k == Kind::ChannelStdout as i32 => {
                    self.received[id] += data.len();
                    reply.extend((data.len() as u32).to_be_bytes());
                }
                k if k == Kind::ChannelWait as i32 => {
                    if self.ready() > 0 {
                        reply.push(1);
                    } else if event.value == 1 {
                        return false;
                    }
                }
                _ => (),
            }
        }
        unsafe { self.session.reply(reply.as_ptr(), reply.len()).unwrap() };
        true
    }
}

#[test]
fn output_continues_while_an_input_packet_is_incomplete() {
    // Cut inside the length field, right behind it and inside the body.
    for cut in [1, 3, 4, 5, 20] {
        let mut client = side(false);
        let mut server = side(true);
        while server.outputs < 4 {
            assert!(client.step(&mut server) | server.step(&mut client));
        }
        // Let one credit message arrive up to the cut and hold back the remainder.
        let pending = server.inbox.len();
        while server.inbox.len() < pending + 36 {
            assert!(client.step(&mut server) | server.step(&mut client));
        }
        while server.inbox.len() > 36 {
            server.step(&mut client);
        }
        server.available = server.inbox.len() - 36 + cut;
        let (before, reads) = (server.outputs, server.starved_reads);
        for _ in 0..200 {
            server.step(&mut client);
        }
        assert_eq!(server.available, 0, "cut {cut}");
        assert_eq!(server.starved_reads, reads, "blocked in READ, cut {cut}");
        assert!(server.outputs >= before + 3, "stalled, cut {cut}");
        server.available = usize::MAX;
        while !client.done {
            assert!(client.step(&mut server) | server.step(&mut client));
        }
        assert_eq!(client.received, [OUTPUT; 2]);
    }
}
