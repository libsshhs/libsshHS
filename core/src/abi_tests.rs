//! The versioned C structs and the output parameters of the exported polling contract.
use crate::profile::{read_versioned, Info, Policy};
use crate::session::Kind;
use std::mem::{size_of, MaybeUninit};

crate::role_api!(
    false,
    t_start,
    t_next,
    t_reply,
    t_stop,
    t_configure,
    t_legacy_info,
    t_info,
    t_revoked,
    t_selectors,
    t_security_key,
    t_channels,
    t_rekey,
    t_sftp
);

fn config(size: usize) -> Config {
    Config {
        size,
        user: c"user".as_ptr(),
        command: c"test".as_ptr(),
        host_key: curve25519_dalek::constants::ED25519_BASEPOINT_COMPRESSED.to_bytes(),
        user_key: curve25519_dalek::constants::ED25519_BASEPOINT_COMPRESSED.to_bytes(),
        host_known: 1,
    }
}

/// A struct as a later header version would declare it.
#[repr(C)]
struct Longer<T> {
    known: T,
    added: [u64; 5],
}

#[test]
fn first_version_sizes_match_the_c_layout() {
    assert_eq!(Policy::V1_SIZE, size_of::<Policy>());
    assert_eq!(Config::V1_SIZE, size_of::<Config>());
    assert_eq!(Info::V1_SIZE, size_of::<Info>());
}

#[test]
fn inputs_accept_the_first_version_and_later_ones() {
    unsafe {
        for size in [Config::V1_SIZE, size_of::<Longer<Config>>()] {
            let cfg = Longer {
                known: config(size),
                added: [u64::MAX; 5],
            };
            let mut ctx = Session::default();
            assert_eq!(t_start(&mut ctx, (&raw const cfg).cast()), 0);
        }
        for size in [0, Config::V1_SIZE - 1] {
            let mut ctx = Session::default();
            assert_eq!(t_start(&mut ctx, &config(size)), Error::Invalid as i32);
        }
        for size in [Policy::V1_SIZE, size_of::<Longer<Policy>>()] {
            let policy = Longer {
                known: Policy {
                    size,
                    ..Policy::default()
                },
                added: [u64::MAX; 5],
            };
            let mut ctx = Session::default();
            assert_eq!(t_configure(&mut ctx, (&raw const policy).cast()), 0);
        }
        let policy = Policy {
            size: Policy::V1_SIZE - 1,
            ..Policy::default()
        };
        let mut ctx = Session::default();
        assert_eq!(t_configure(&mut ctx, &policy), Error::Invalid as i32);
        assert_eq!(
            t_configure(&mut ctx, std::ptr::null()),
            Error::Invalid as i32
        );
    }
}

#[test]
fn a_missing_tail_keeps_its_default() {
    #[derive(Clone, Copy)]
    #[repr(C)]
    struct Current {
        size: usize,
        old: usize,
        new: usize,
    }
    let source = Current {
        size: 2 * size_of::<usize>(),
        old: 7,
        new: 8,
    };
    let default = Current {
        size: 0,
        old: 1,
        new: 2,
    };
    let read = unsafe { read_versioned(&source, default, source.size) }.unwrap();
    assert_eq!((read.old, read.new), (7, 2));
}

#[test]
fn transport_info_honors_the_callers_size() {
    let ctx = Session::default();
    let added = [0x5555_5555_5555_5555; 5];
    unsafe {
        for size in [Info::V1_SIZE, size_of::<Longer<Info>>()] {
            let mut out = Longer {
                known: Info {
                    size,
                    exchanges: 9,
                    strict: 9,
                    ..Info::default()
                },
                added,
            };
            assert_eq!(t_info(&ctx, (&raw mut out).cast()), 0);
            let info = out.known;
            assert_eq!((info.size, info.exchanges, info.strict), (size, 0, 0));
            assert_eq!(out.added, added);
        }
        let mut short = Info {
            size: Info::V1_SIZE - 1,
            exchanges: 9,
            ..Info::default()
        };
        assert_eq!(t_info(&ctx, &mut short), Error::Invalid as i32);
        assert_eq!(short.exchanges, 9);
        assert_eq!(t_info(&ctx, std::ptr::null_mut()), Error::Invalid as i32);
    }
}

#[test]
fn outputs_may_be_uninitialized() {
    let mut ctx = Session::default();
    unsafe {
        let mut event = MaybeUninit::uninit();
        assert_eq!(t_next(&mut ctx, event.as_mut_ptr()), Error::Invalid as i32);
        assert_eq!(t_start(&mut ctx, &config(size_of::<Config>())), 0);
        let mut event = MaybeUninit::uninit();
        assert_eq!(t_next(&mut ctx, event.as_mut_ptr()), Kind::Write as i32);
        let event = event.assume_init();
        let ident = std::slice::from_raw_parts(event.data, event.length);
        assert!(ident.starts_with(b"SSH-2.0-HotStone_"));
        let mut legacy = MaybeUninit::<crate::profile::LegacyInfo>::uninit();
        assert_eq!(size_of::<crate::profile::LegacyInfo>(), 20);
        assert_eq!(t_legacy_info(&ctx, legacy.as_mut_ptr()), 0);
        assert_eq!(legacy.assume_init().exchanges, 0);
        let mut info = MaybeUninit::<Info>::uninit();
        info.as_mut_ptr().cast::<usize>().write(size_of::<Info>());
        assert_eq!(t_info(&ctx, info.as_mut_ptr()), 0);
        assert_eq!(info.assume_init().exchanges, 0);
        assert_eq!(
            t_next(&mut ctx, std::ptr::null_mut()),
            Error::Invalid as i32
        );
    }
}

#[test]
fn fresh_context_options_and_stop_contract() {
    let mut ctx = Session::default();
    let command = c"test".as_ptr();
    unsafe {
        assert_eq!(t_revoked(&mut ctx, std::ptr::null(), 0), 0);
        assert_eq!(t_selectors(&mut ctx, std::ptr::null(), 0), 0);
        assert_eq!(t_security_key(&mut ctx, b"ssh:test".as_ptr(), 8, 1), 0);
        assert_eq!(t_channels(&mut ctx, &command, 1, 32768), 0);
        assert_eq!(t_rekey(&mut ctx), Error::Invalid as i32);
        assert_eq!(
            t_reply(&mut ctx, std::ptr::null(), 0),
            Error::Invalid as i32
        );
        assert_eq!(t_stop(&mut ctx, -1), Error::Invalid as i32);
        assert_eq!(t_stop(&mut ctx, -11), 0);
        assert_eq!(t_stop(&mut ctx, -11), 0);
        assert_eq!(t_sftp(&mut Session::default()), 0);
    }
}
