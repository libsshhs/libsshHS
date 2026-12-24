use openssl::pkey::{Id, PKey, Private};
use openssl::sign::Signer;
use sshhs_core::profile::Policy;
use sshhs_core::session::{Config, Error, Kind, Session};
use std::collections::{BTreeSet, VecDeque};

struct Endpoint {
    session: Session,
    key: PKey<Private>,
    inbox: VecDeque<u8>,
    kinds: BTreeSet<i32>,
    output: Vec<u8>,
    done: bool,
}
fn endpoint(server: bool, kex: u32, cipher: u32) -> Endpoint {
    let key = |v| PKey::private_key_from_raw_bytes(&[v; 32], Id::ED25519).unwrap();
    let host = key(41);
    let user = key(42);
    let cfg = Config {
        size: std::mem::size_of::<Config>(),
        user: c"tester".as_ptr(),
        command: c"test".as_ptr(),
        host_key: host.raw_public_key().unwrap().try_into().unwrap(),
        user_key: user.raw_public_key().unwrap().try_into().unwrap(),
        host_known: 1,
    };
    let mut session = Session::default();
    session
        .configure(Policy {
            flags: 0,
            kex_mask: kex,
            cipher_mask: cipher,
            rekey_bytes: 768,
            ..Policy::default()
        })
        .unwrap();
    unsafe { session.start(&cfg, server).unwrap() }
    Endpoint {
        session,
        key: if server { host } else { user },
        inbox: VecDeque::new(),
        kinds: BTreeSet::new(),
        output: Vec::new(),
        done: false,
    }
}
impl Endpoint {
    fn step(&mut self, recipient: &mut Endpoint, fragment: usize) -> bool {
        if self.done {
            return false;
        }
        let (kind, event) = self.session.poll_event();
        self.kinds.insert(kind);
        if kind == 0 {
            assert_eq!(event.value, 23);
            self.done = true;
            return true;
        }
        assert!(kind > 0, "{kind}");
        let mut reply = Vec::new();
        if kind == Kind::Read as i32 {
            let n = self.inbox.len().min(event.length).min(fragment);
            if n == 0 {
                return false;
            }
            reply.extend(self.inbox.drain(..n));
        } else {
            let data = unsafe { std::slice::from_raw_parts(event.data, event.length) };
            match kind {
                x if x == Kind::PollInput as i32 => {
                    if !self.inbox.is_empty() {
                        reply.push(1)
                    }
                }
                x if x == Kind::Write as i32 => recipient.inbox.extend(data),
                x if x == Kind::Sign as i32 => {
                    reply = Signer::new_without_digest(&self.key)
                        .unwrap()
                        .sign_oneshot_to_vec(data)
                        .unwrap()
                }
                x if x == Kind::Trust as i32 => assert_eq!(data.len(), 32),
                x if x == Kind::Exec as i32 => {
                    reply.extend(23u32.to_be_bytes());
                    reply.extend(2048u32.to_be_bytes());
                    reply.extend([b'X'; 2048]);
                    reply.extend([0; 4]);
                }
                x if x == Kind::Stdout as i32 => self.output.extend(data),
                _ => panic!("unexpected event {kind}"),
            }
        }
        unsafe { self.session.reply(reply.as_ptr(), reply.len()).unwrap() };
        true
    }
}
fn drive(c: &mut Endpoint, s: &mut Endpoint, seed: u32, stop_at: Option<usize>) {
    let mut schedule = seed + 1;
    for turn in 0..30000 {
        schedule = schedule.wrapping_mul(1664525).wrapping_add(1013904223);
        let fragment = 1 + ((schedule >> 8) % 193) as usize;
        let (first, second) = if schedule & 1 == 0 {
            (&mut *c, &mut *s)
        } else {
            (&mut *s, &mut *c)
        };
        let progress = first.step(second, fragment) | second.step(first, fragment);
        if Some(turn) == stop_at {
            for role in [c, s] {
                role.session.stop(Error::Cancelled as i32).unwrap();
                let expected = if role.done {
                    0
                } else {
                    Error::Cancelled as i32
                };
                assert_eq!(role.session.poll_event().0, expected);
            }
            return;
        }
        if c.done && s.done {
            assert_eq!(c.output, vec![b'X'; 2048]);
            assert_eq!(c.session.info().exchanges, s.session.info().exchanges);
            assert!(s.session.info().exchanges >= 2);
            return;
        }
        assert!(progress, "stalled at turn {turn}");
    }
    panic!("session step budget exhausted");
}
pub fn schedule(seed: u32) -> (BTreeSet<i32>, BTreeSet<i32>) {
    let kex = [1, 2, 4, 8][seed as usize % 4];
    let cipher = 1 + (seed / 4) % 2;
    let mut c = endpoint(false, kex, cipher);
    let mut s = endpoint(true, kex, cipher);
    let stop = seed.is_multiple_of(3).then_some((seed as usize * 7) % 180);
    drive(&mut c, &mut s, seed, stop);
    (c.kinds, s.kinds)
}

#[test]
fn bounded_schedules_for_both_roles() {
    let mut client = BTreeSet::new();
    let mut server = BTreeSet::new();
    for seed in 0..64 {
        let (c, s) = schedule(seed);
        client.extend(c);
        server.extend(s);
    }
    assert!(client.is_superset(&[0, 1, 2, 3, 4, 6].into_iter().collect()));
    assert!(server.is_superset(&[0, 1, 2, 3, 5].into_iter().collect()));
    println!("P64 64 paired schedules, 30000 steps per pair, client {client:?}, server {server:?}");
}
#[test]
fn two_slot_host_reclaims_expired_server() {
    use std::time::{Duration, Instant};
    let capacity = 2;
    let mut active = Vec::new();
    let admit = |active: &mut Vec<Endpoint>| {
        if active.len() >= capacity {
            return false;
        }
        active.push(endpoint(true, 8, 2));
        true
    };
    assert!(admit(&mut active));
    assert!(admit(&mut active));
    assert!(!admit(&mut active));
    let idle_deadline = Instant::now() + Duration::from_millis(1);
    let mut client = endpoint(false, 8, 2);
    drive(&mut client, &mut active[1], 1, None);
    std::thread::sleep(idle_deadline.saturating_duration_since(Instant::now()));
    active[0].session.stop(Error::Timeout as i32).unwrap();
    assert_eq!(active[0].session.poll_event().0, Error::Timeout as i32);
    active.remove(0);
    assert!(admit(&mut active));
    let mut client = endpoint(false, 8, 2);
    drive(&mut client, &mut active[1], 2, None);
}
