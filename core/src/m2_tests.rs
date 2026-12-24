use crate::kex::{encode_secret, exchange_hash};
use crate::profile::{match_strict, offer, select, Aead, Kex, Policy};
use crate::traffic::Traffic;

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn rfc9941_appendix_a_hybrid_secret() {
    let pq = hex("2c0c5a36e67770b4d8ab389a92963acd1082383640be2d660802b817cfebb9be");
    let x = hex("9b737d41d6cfbb1256c58cad0a6ae2c9bf84a90a7291eb52e4c181c8d2447b56");
    let expected=hex("00000040425458446f22756304ded75a1f23fef9b18b36ebe0e6e260c3001263b0183f424907e6d822b3b76c6c3837b5b41fb0d07635c757e65efbefcb5bc38a1a15a96d");
    for algo in [Kex::Ntru, Kex::NtruAlias] {
        assert_eq!(&*encode_secret(algo, &pq, &x).unwrap(), &expected)
    }
}

#[test]
fn independent_transcripts_kdf_and_authenticated_records() {
    let mut keys = None;
    for line in include_str!("../tests/m2_vectors.txt").lines() {
        let f: Vec<_> = line.split_whitespace().collect();
        let kex = match f[0] {
            "curve" => Kex::Curve,
            "ml" => Kex::Ml,
            "ntru" => Kex::Ntru,
            _ => unreachable!(),
        };
        let epoch: u8 = f[1].parse().unwrap();
        let c2s = f[2] == "c2s";
        let aead = if f[3] == "aes" {
            Aead::Aes
        } else {
            Aead::Chacha
        };
        let seq: u32 = f[4].parse().unwrap();
        let mut x = vec![0, 128 + epoch];
        x.extend(0..30);
        let pq = if kex == Kex::Curve {
            Vec::new()
        } else {
            (0..32).collect()
        };
        let k = encode_secret(kex, &pq, &x).unwrap();
        assert_eq!(*k, hex(f[5]));
        let h = exchange_hash(
            kex,
            [
                b"SSH-2.0-client",
                b"SSH-2.0-server",
                &[20, epoch],
                &[20, 7],
                b"host",
                b"client-key",
                b"server-key",
            ],
            &k,
        );
        assert_eq!(h, hex(f[6]));
        let mk = || Traffic::derive(aead, kex, &k, &h, &hex(f[7]), c2s);
        if seq == 0 {
            keys = Some((mk(), mk()))
        }
        let (tx, rx) = keys.as_mut().unwrap();
        let body = hex(f[8]);
        let packet = tx.seal(seq, &body).unwrap();
        assert_eq!(packet, hex(f[9]));
        let (header, protected) = packet.split_at(4);
        let (ct, tag) = protected.split_at(body.len());
        assert_eq!(
            rx.header(seq, header.try_into().unwrap()).unwrap(),
            (body.len() as u32).to_be_bytes()
        );
        let mut mismatch = tag.to_vec();
        mismatch[0] ^= 1;
        assert!(rx.open(seq, header, ct, &mismatch).is_err());
        assert_eq!(rx.open(seq, header, ct, tag).unwrap(), body);
    }
}
#[test]
fn early_kex_packet_requires_matching_first_preferences() {
    let local = Policy::default();
    let curve = Policy {
        kex_mask: Kex::Curve as u32,
        ..local
    };
    for server in [false, true] {
        let mut proposal = offer(curve, !server, true).unwrap();
        let flag = proposal.len() - 5;
        assert!(!select(local, &proposal, server, true).unwrap().discard);
        proposal[flag] = 1;
        let chosen = select(local, &proposal, server, true).unwrap();
        assert_eq!(chosen.kex, Kex::Curve);
        assert!(chosen.discard);
        assert!(!select(curve, &proposal, server, true).unwrap().discard);
    }
}

#[test]
fn strict_markers_and_policy_for_both_roles() {
    let optional = Policy {
        flags: 1,
        ..Policy::default()
    };
    let mandatory = Policy {
        flags: 0,
        ..optional
    };
    for server in [false, true] {
        let chacha = Policy {
            cipher_mask: 1,
            ..optional
        };
        assert!(select(
            chacha,
            &offer(chacha, !server, false).unwrap(),
            server,
            true
        )
        .is_err());
        assert!(select(chacha, &offer(chacha, !server, true).unwrap(), server, true).is_ok());
        let bare = offer(optional, !server, false).unwrap();
        assert!(select(mandatory, &bare, server, true).is_err());
        assert!(!select(optional, &bare, server, true).unwrap().strict);
        let full = offer(optional, !server, true).unwrap();
        assert!(select(mandatory, &full, server, true).unwrap().strict);
        assert!(!select(mandatory, &full, server, false).unwrap().strict);
        let (c, s): (&[u8], &[u8]) = if server {
            (b"kex-strict-s", b"kex-strict-c")
        } else {
            (b"kex-strict-c", b"kex-strict-s")
        };
        let suffix = b"-v00@openssh.com".as_slice();
        let old_c = [c, suffix].concat();
        let old_s = [s, suffix].concat();
        assert!(match_strict(&[c], s, server));
        assert!(match_strict(&[&old_c], &old_s, server));
        assert!(!match_strict(&[c], &old_s, server));
        assert!(!match_strict(&[&old_c], s, server));
        assert!(!match_strict(&[c], c, server));
    }
}
