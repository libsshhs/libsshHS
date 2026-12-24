//! Encrypted, in-memory peers for method-specific cases not configurable in sshd.
//! All credentials are synthetic test values.
use super::*;
use crate::windows_auth::{authenticate, Method};

enum Frame {
    Receive(Vec<u8>),
    Send(Vec<u8>),
    Rekey,
}
use Frame::{Receive, Rekey, Send};

type Answer = (Kind, u32, Vec<u8>, Vec<u8>);

fn exchange(method: Method, frames: Vec<Frame>, answers: Vec<Answer>, expected: Result<()>) {
    let mut client = end(false, |port| async move {
        let cfg = settings();
        let mut wire = Transport::new(port, &cfg, false);
        wire.handshake().await?;
        authenticate(&mut wire, b"user", method).await?;
        Ok(0)
    });
    let mut peer = end(true, |port| async move {
        let cfg = settings();
        let mut wire = Transport::new(port, &cfg, true);
        wire.handshake().await?;
        for frame in frames {
            match frame {
                Receive(msg) => assert_eq!(wire.receive().await?, msg),
                Send(msg) => wire.send(&msg).await?,
                Rekey => wire.exchange(None).await?,
            }
        }
        Ok(0)
    });
    let mut expected_events = answers.into_iter();
    let mut trusted = false;
    loop {
        let (kind, event) = client.session.poll_event();
        if kind >= Kind::Password as i32 {
            assert!(trusted);
            let (which, value, prompt, answer) = expected_events.next().expect("unexpected prompt");
            assert_eq!(kind, which as i32);
            assert_eq!(event.value, value);
            let data = unsafe { std::slice::from_raw_parts(event.data, event.length) };
            assert_eq!(data, prompt);
            unsafe { client.session.reply(answer.as_ptr(), answer.len()).unwrap() };
            continue;
        }
        if kind == Kind::Trust as i32 {
            trusted = true;
        }
        assert!(kind <= 2 || kind == Kind::Trust as i32);
        if !(client.step(&mut peer) | peer.step(&mut client)) {
            break;
        }
    }
    assert!(expected_events.next().is_none());
    assert_eq!(peer.result, Some(0));
    assert_eq!(
        client.result,
        Some(expected.map_or_else(|e| e as i32, |_| 0))
    );
}

fn fields(kind: u8, values: &[&[u8]]) -> Vec<u8> {
    let mut msg = vec![kind];
    for value in values {
        string(&mut msg, value);
    }
    msg
}

fn request(name: &[u8]) -> Vec<u8> {
    fields(50, &[b"user", b"ssh-connection", name])
}

fn offer(names: &[u8], partial: u8) -> Vec<u8> {
    let mut msg = fields(51, &[names]);
    msg.push(partial);
    msg
}

fn change(new: Option<&[u8]>) -> Vec<u8> {
    let mut msg = request(b"password");
    msg.push(u8::from(new.is_some()));
    string(&mut msg, "old-\u{00fc}".as_bytes());
    if let Some(new) = new {
        string(&mut msg, new);
    }
    msg
}

fn password_exchange() -> Vec<Frame> {
    vec![
        Receive(request(b"none")),
        Send(offer(b"publickey,password,keyboard-interactive", 0)),
        Receive(change(None)),
    ]
}

fn current() -> Answer {
    (
        Kind::Password,
        0,
        vec![],
        "old-\u{00fc}".as_bytes().to_vec(),
    )
}

#[test]
fn password_change_replaces_only_the_new_value_and_survives_rekey() {
    let mut frames = password_exchange();
    frames.extend([
        Send(fields(53, &[b"banner", b""])),
        Send(fields(60, &[b"expired", b"en"])),
        Receive(change(Some(b"first"))),
        Rekey,
        Send(fields(60, &[b"too short", b""])),
        Receive(change(Some(&[b'x'; 4096]))),
        Send(vec![52]),
    ]);
    exchange(
        Method::Password,
        frames,
        vec![
            current(),
            (Kind::NewPassword, 0, b"expired".to_vec(), b"first".to_vec()),
            (
                Kind::NewPassword,
                0,
                b"too short".to_vec(),
                vec![b'x'; 4096],
            ),
        ],
        Ok(()),
    );
}

#[test]
fn excessive_password_changes_do_not_prompt_again() {
    let mut frames = password_exchange();
    let mut answers = vec![current()];
    for _ in 0..3 {
        frames.push(Send(fields(60, &[b"", b""])));
        frames.push(Receive(change(Some(b"x"))));
        answers.push((Kind::NewPassword, 0, vec![], vec![b'x']));
    }
    frames.push(Send(fields(60, &[b"", b""])));
    exchange(Method::Password, frames, answers, Err(Error::Auth));
}

#[test]
fn method_probe_rejects_malformed_missing_partial_and_none_success_without_prompt() {
    for (response, err) in [
        (vec![52], Error::Auth),
        (vec![52, 0], Error::Protocol),
        (vec![60], Error::Protocol),
        (vec![51, 0, 0, 0, 9], Error::Protocol),
        (offer(b"password", 1), Error::Auth),
        (offer(b"", 0), Error::Auth),
        (offer(b"password-extra,publickey", 0), Error::Auth),
        (offer(b"password,", 0), Error::Protocol),
        (offer(b"password,\0", 0), Error::Protocol),
    ] {
        exchange(
            Method::Password,
            vec![Receive(request(b"none")), Send(response)],
            vec![],
            Err(err),
        );
    }
}

fn keyboard() -> Vec<Frame> {
    let mut msg = request(b"keyboard-interactive");
    string(&mut msg, b"");
    string(&mut msg, b"");
    vec![
        Receive(request(b"none")),
        Send(offer(b"keyboard-interactive", 0)),
        Receive(msg),
    ]
}

fn challenge(name: &[u8], instruction: &[u8], prompts: &[(&[u8], u8)]) -> Vec<u8> {
    let mut msg = fields(60, &[name, instruction, b""]);
    number(&mut msg, prompts.len() as u32);
    for &(prompt, echo) in prompts {
        string(&mut msg, prompt);
        msg.push(echo);
    }
    msg
}

fn response(answers: &[&[u8]]) -> Vec<u8> {
    let mut msg = vec![61];
    number(&mut msg, answers.len() as u32);
    for a in answers {
        string(&mut msg, a);
    }
    msg
}

fn info(count: u32) -> [Answer; 2] {
    [
        (Kind::KbdintName, count, vec![], vec![]),
        (Kind::KbdintInstruction, count, vec![], vec![]),
    ]
}

#[test]
fn zero_prompts_multi_response_echo_unicode_empty_answer_and_second_factor() {
    let mut frames = keyboard();
    frames.extend([
        Send(challenge(b"\x1bnotice", b"one\ntwo", &[])),
        Receive(response(&[])),
        Send(challenge(
            b"",
            b"",
            &[(b"Name", 1), (b"Password", 0), (b"Optional", 0)],
        )),
        Receive(response(&[b"user", "p\u{00e4}ss".as_bytes(), b""])),
        Send(fields(53, &[b"another banner", b"en"])),
        Send(challenge(b"", b"", &[(b"OTP", 0)])),
        Receive(response(&[b"654321"])),
        Send(vec![52]),
    ]);
    let mut answers = vec![
        (
            Kind::KbdintName,
            0,
            "\u{fffd}notice".as_bytes().to_vec(),
            vec![],
        ),
        (Kind::KbdintInstruction, 0, b"one\ntwo".to_vec(), vec![]),
    ];
    answers.extend(info(3));
    answers.extend([
        (Kind::KbdintPrompt, 1, b"Name".to_vec(), b"user".to_vec()),
        (
            Kind::KbdintPrompt,
            0,
            b"Password".to_vec(),
            "p\u{00e4}ss".as_bytes().to_vec(),
        ),
        (Kind::KbdintPrompt, 0, b"Optional".to_vec(), vec![]),
    ]);
    answers.extend(info(1));
    answers.push((Kind::KbdintPrompt, 0, b"OTP".to_vec(), b"654321".to_vec()));
    exchange(Method::KeyboardInteractive, frames, answers, Ok(()));
}

#[test]
fn malformed_prompts_never_expose_a_partial_round() {
    let mut truncated = challenge(b"", b"", &[(b"valid", 0), (b"no echo", 1)]);
    truncated.pop();
    let mut trailing = challenge(b"", b"", &[]);
    trailing.push(0);
    let mut huge = fields(60, &[b"", b"", b""]);
    number(&mut huge, u32::MAX);
    for msg in [
        truncated,
        trailing,
        huge,
        challenge(b"", b"", &[(b"", 0)]),
        challenge(b"", b"", &[(b"first", 0), (b"\xff", 0)]),
        challenge(b"", b"", &[(b"x".as_slice(), 0); 17]),
        fields(60, &[b"change", b""]),
        vec![52, 1],
        vec![61],
    ] {
        let mut frames = keyboard();
        frames.push(Send(msg));
        exchange(
            Method::KeyboardInteractive,
            frames,
            vec![],
            Err(Error::Protocol),
        );
    }
    let mut frames = password_exchange();
    frames.push(Send(challenge(b"", b"", &[])));
    exchange(
        Method::Password,
        frames,
        vec![current()],
        Err(Error::Protocol),
    );
}

#[test]
fn keyboard_round_and_total_prompt_limits_and_largest_response() {
    for (rounds, count) in [(16, 0), (4, 16)] {
        let mut frames = keyboard();
        let mut answers = vec![];
        let prompts = vec![(b"code".as_slice(), 0); count];
        let response_bytes = [b'a'; 2048];
        for _ in 0..rounds {
            frames.push(Send(challenge(b"", b"", &prompts)));
            answers.extend(info(count as u32));
            for _ in 0..count {
                answers.push((
                    Kind::KbdintPrompt,
                    0,
                    b"code".to_vec(),
                    response_bytes.to_vec(),
                ));
            }
            frames.push(Receive(response(&vec![response_bytes.as_slice(); count])));
        }
        frames.push(Send(challenge(b"", b"", &[(b"more", 0)])));
        exchange(
            Method::KeyboardInteractive,
            frames,
            answers,
            Err(Error::Auth),
        );
    }
}
