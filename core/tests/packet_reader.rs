use sshhs_core::packet::{PacketReader, ReadError, MAX_WIRE_SIZE};

// SSH_MSG_IGNORE contains a single SSH string. Padding is fixed for this corpus.
const EMPTY_IGNORE: [u8; 16] = [0, 0, 0, 12, 6, 2, 0, 0, 0, 0, 10, 11, 12, 13, 14, 15];
const EMPTY_PAYLOAD: &[u8] = &[2, 0, 0, 0, 0];

fn ignore_packet(data_length: usize, padding: u8) -> (Vec<u8>, Vec<u8>) {
    let mut payload = vec![2];
    payload.extend_from_slice(&(data_length as u32).to_be_bytes());
    payload.resize(5 + data_length, 0x61);
    let length = 1 + payload.len() + usize::from(padding);
    assert_eq!((4 + length) % 8, 0);
    let mut wire = (length as u32).to_be_bytes().to_vec();
    wire.push(padding);
    wire.extend_from_slice(&payload);
    wire.resize(4 + length, 0xaa);
    (wire, payload)
}

#[test]
fn each_split_including_the_four_byte_length() {
    for split in 0..EMPTY_IGNORE.len() {
        let mut reader = PacketReader::default();
        assert_eq!(reader.read(&EMPTY_IGNORE[..split]), Ok((split, None)));
        assert_eq!(reader.read(&[]), Ok((0, None)));
        assert_eq!(
            reader.read(&EMPTY_IGNORE[split..]),
            Ok((EMPTY_IGNORE.len() - split, Some(EMPTY_PAYLOAD)))
        );
    }
}

#[test]
fn consecutive_frames_leave_the_next_header_for_the_caller() {
    let (second, payload) = ignore_packet(3, 11);
    let input = [EMPTY_IGNORE.as_slice(), second.as_slice()].concat();
    let mut reader = PacketReader::default();
    let (used, first) = reader.read(&input).unwrap();
    assert_eq!((used, first), (EMPTY_IGNORE.len(), Some(EMPTY_PAYLOAD)));
    assert_eq!(
        reader.read(&input[used..]),
        Ok((second.len(), Some(payload.as_slice())))
    );
}

#[test]
fn maximum_wire_size_and_mandatory_payload_size() {
    for (wire, payload) in [
        ignore_packet(32_768 - 5, 11),
        ignore_packet(MAX_WIRE_SIZE - 14, 4),
    ] {
        let mut reader = PacketReader::default();
        for byte in &wire[..wire.len() - 1] {
            assert_eq!(reader.read(std::slice::from_ref(byte)), Ok((1, None)));
        }
        assert_eq!(
            reader.read(&wire[wire.len() - 1..]),
            Ok((1, Some(payload.as_slice())))
        );
    }
}

#[test]
fn supports_full_one_byte_padding_range() {
    let (wire, payload) = ignore_packet(7, 255);
    assert_eq!(
        PacketReader::default().read(&wire),
        Ok((wire.len(), Some(payload.as_slice())))
    );
}

#[test]
fn length_errors_are_terminal() {
    for length in [0u32, 4, 13, MAX_WIRE_SIZE as u32, u32::MAX] {
        let mut reader = PacketReader::default();
        assert_eq!(
            reader.read(&length.to_be_bytes()),
            Err(ReadError::InvalidLength)
        );
        assert_eq!(reader.read(&EMPTY_IGNORE), Err(ReadError::InvalidLength));
    }
}

#[test]
fn padding_must_leave_at_least_one_message_byte() {
    for padding in [0, 3, 11, 12, 255] {
        let mut wire = EMPTY_IGNORE;
        wire[4] = padding;
        assert_eq!(
            PacketReader::default().read(&wire),
            Err(ReadError::InvalidPadding)
        );
    }
}

#[test]
fn negative_fragmented_length_after_a_valid_packet() {
    // Too short, misaligned, and the first aligned frame above the wire-size limit.
    for length in [4u32, 13, MAX_WIRE_SIZE as u32 + 4] {
        let header = length.to_be_bytes();
        let input = [EMPTY_IGNORE.as_slice(), &header].concat();
        for split in 1..header.len() {
            let mut reader = PacketReader::default();
            let (used, packet) = reader.read(&input).unwrap();
            assert_eq!((used, packet), (EMPTY_IGNORE.len(), Some(EMPTY_PAYLOAD)));
            assert_eq!(reader.read(&input[used..used + split]), Ok((split, None)));
            assert_eq!(
                reader.read(&input[used + split..]),
                Err(ReadError::InvalidLength)
            );
            assert_eq!(reader.read(&EMPTY_IGNORE), Err(ReadError::InvalidLength));
        }
    }
}

#[test]
fn negative_fragmented_padding_keeps_the_reader_in_error() {
    for padding in [3, 11] {
        let mut wire = EMPTY_IGNORE;
        wire[4] = padding; // Too little padding, or no payload left.
        let last = wire.len() - 1;
        let tail = [&wire[last..], &EMPTY_IGNORE].concat();
        let mut reader = PacketReader::default();
        assert_eq!(reader.read(&wire[..last]), Ok((last, None)));
        assert_eq!(reader.read(&[]), Ok((0, None)));
        assert_eq!(reader.read(&tail), Err(ReadError::InvalidPadding));
        assert_eq!(reader.read(&[]), Err(ReadError::InvalidPadding));
        assert_eq!(reader.read(&EMPTY_IGNORE), Err(ReadError::InvalidPadding));
    }
}
