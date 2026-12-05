//! Test-only interface. The input selects ordinary delivery schedules and payload sizes.
use sshhs_core::packet::PacketReader;

#[path = "../../kern/tests/m2_sessions.rs"]
mod sessions;

#[no_mangle]
pub extern "C" fn check_delivery(size: u16, fragment: u8, fill: u8) {
    let length = usize::from(size).min(32_763);
    let mut payload = vec![2];
    payload.extend_from_slice(&(length as u32).to_be_bytes());
    payload.resize(5 + length, fill);
    let padding = 4 + (8 - (5 + payload.len() + 4) % 8) % 8;
    let mut frame = ((payload.len() + 1 + padding) as u32)
        .to_be_bytes()
        .to_vec();
    frame.push(padding as u8);
    frame.extend_from_slice(&payload);
    frame.resize(frame.len() + padding, 0);

    let mut reader = PacketReader::default();
    let mut delivered = 0;
    for part in frame.chunks(usize::from(fragment) + 1) {
        let (used, packet) = reader.read(part).expect("well-formed SSH_MSG_IGNORE");
        assert_eq!(used, part.len());
        if let Some(packet) = packet {
            assert_eq!(packet, payload);
            delivered += 1;
        }
    }
    assert_eq!(delivered, 1);
}

#[no_mangle]
pub extern "C" fn check_session(seed: u16) {
    sessions::schedule(u32::from(seed));
}

#[no_mangle]
pub extern "C" fn check_sftp(size: u16, selector: u8, fill: u8) {
    let id = u32::from(size);
    let length = usize::from(size);
    let op = if selector & 1 == 0 { 5 } else { 6 };
    let mut request = vec![op];
    request.extend(id.to_be_bytes());
    request.extend(1u32.to_be_bytes());
    request.push(selector);
    request.extend((u64::from(id) << 28).to_be_bytes());
    request.extend(id.to_be_bytes());
    let mut response = vec![if op == 5 { 103 } else { 101 }];
    response.extend(id.to_be_bytes());
    if op == 5 {
        response.extend(id.to_be_bytes());
        response.resize(response.len() + length, fill);
    } else {
        request.resize(request.len() + length, fill);
        response.extend([0; 12]); // OK, empty message and language.
    }
    let observed = sshhs_core::sftp::request(&request).unwrap();
    assert_eq!((observed.operation, observed.id), (op, id));
    sshhs_core::sftp::reply(&response, &observed).unwrap();
}
