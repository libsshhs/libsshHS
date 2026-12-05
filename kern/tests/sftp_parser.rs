//! Fixed negative regression cases for the public SFTP v3 body parsers.
use sshhs_core::session::Error;
use sshhs_core::sftp::{reply, request, version, MAX_FRAME};

const ID: u32 = 7;

fn message(kind: u8, id: u32) -> Vec<u8> {
    let mut body = vec![kind];
    body.extend(id.to_be_bytes());
    body
}

fn put_string(body: &mut Vec<u8>, value: &[u8]) {
    body.extend((value.len() as u32).to_be_bytes());
    body.extend_from_slice(value);
}

fn read_request(limit: u32) -> Vec<u8> {
    let mut body = message(5, ID);
    put_string(&mut body, b"h");
    body.extend(0u64.to_be_bytes());
    body.extend(limit.to_be_bytes());
    body
}

#[test]
fn negative_read_request_truncation_and_trailing_bytes() {
    let mut body = read_request(2);
    let parsed = request(&body).unwrap();
    assert_eq!((parsed.operation, parsed.id), (5, ID));
    for end in 0..body.len() {
        assert!(
            matches!(request(&body[..end]), Err(Error::Protocol)),
            "prefix {end}"
        );
    }
    body.push(0);
    assert!(matches!(request(&body), Err(Error::Protocol)));
}

#[test]
fn negative_data_reply_truncation_and_trailing_bytes() {
    let read = request(&read_request(2)).unwrap();
    let mut data = message(103, ID);
    put_string(&mut data, b"ab");
    assert_eq!(reply(&data, &read), Ok(()));
    for end in 0..data.len() {
        assert_eq!(
            reply(&data[..end], &read),
            Err(Error::Protocol),
            "prefix {end}"
        );
    }
    data.push(0);
    assert_eq!(reply(&data, &read), Err(Error::Protocol));
}

#[test]
fn negative_read_reply_id_kind_and_data_limit() {
    let read = request(&read_request(2)).unwrap();
    for (kind, id, value, expected) in [
        (103, ID, &b"ab"[..], Ok(())),
        (103, ID + 1, &b"ab"[..], Err(Error::Protocol)),
        (102, ID, &b"ab"[..], Err(Error::Protocol)), // HANDLE in reply to READ
        (103, ID, &b"abc"[..], Err(Error::Protocol)),
    ] {
        let mut body = message(kind, id);
        put_string(&mut body, value);
        assert_eq!(
            reply(&body, &read),
            expected,
            "kind={kind} id={id} bytes={}",
            value.len()
        );
    }
}

#[test]
fn negative_setstat_path_and_attribute_fields() {
    let setstat = |path: &[u8], flags: u32| {
        let mut body = message(9, ID);
        put_string(&mut body, path);
        body.extend(flags.to_be_bytes());
        body
    };
    assert!(request(&setstat(b".", 0)).is_ok());
    assert!(matches!(request(&setstat(b".\0", 0)), Err(Error::Protocol)));
    assert!(matches!(
        request(&setstat(b".", 0x10)),
        Err(Error::Protocol)
    ));
    let mut permissions = setstat(b".", 4);
    assert!(matches!(request(&permissions), Err(Error::Protocol)));
    permissions.extend(0o600u32.to_be_bytes());
    assert!(request(&permissions).is_ok());
}

#[test]
fn negative_request_and_reply_frame_size_boundary() {
    // Extension data is opaque, so the sole change is the outer size.
    let mut extended = message(200, ID);
    put_string(&mut extended, b"x");
    extended.resize(MAX_FRAME, 0);
    let parsed = request(&extended).unwrap();
    extended.push(0);
    assert!(matches!(request(&extended), Err(Error::Protocol)));

    let mut response = message(201, ID);
    response.resize(MAX_FRAME, 0);
    assert_eq!(reply(&response, &parsed), Ok(()));
    response.push(0);
    assert_eq!(reply(&response, &parsed), Err(Error::Protocol));
}

#[test]
fn negative_version_role_and_incomplete_extension_pair() {
    for (kind, server) in [(1, true), (2, false)] {
        let mut body = message(kind, 3); // INIT and VERSION carry the version in the second field.
        assert_eq!(version(&body, server), Ok(()));
        assert_eq!(version(&body, !server), Err(Error::Protocol));
        assert_eq!(version(&message(kind, 2), server), Err(Error::Service));
        put_string(&mut body, b"x");
        assert_eq!(version(&body, server), Err(Error::Protocol));
        put_string(&mut body, b"v");
        assert_eq!(version(&body, server), Ok(()));
    }
}
