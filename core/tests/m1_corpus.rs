//! Fixed-seed, bounded generation of regular SSH_MSG_IGNORE frames for P63.
use sshhs_core::packet::{PacketReader, MAX_WIRE_SIZE};

struct Generator(u32);
impl Generator {
    fn next(&mut self) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0 as usize
    }
}

#[test]
fn regular_frames_in_fragmented_stream() {
    let mut random = Generator(0x4853_4d31);
    let mut reader = PacketReader::default();
    let mut total_bytes = 0;
    for index in 0..4096 {
        let data_len = if index % 64 == 0 {
            32763
        } else {
            random.next() % 1024
        };
        let mut payload = vec![2];
        payload.extend_from_slice(&(data_len as u32).to_be_bytes());
        payload.extend((0..data_len).map(|_| random.next() as u8));
        let base = 4 + 1 + payload.len();
        let mut pad = 8 - base % 8;
        if pad < 4 {
            pad += 8;
        }
        pad += 8 * (random.next() % 30);
        let mut frame = ((1 + payload.len() + pad) as u32).to_be_bytes().to_vec();
        frame.push(pad as u8);
        frame.extend(&payload);
        frame.extend((0..pad).map(|_| random.next() as u8));
        assert!(frame.len() <= MAX_WIRE_SIZE);
        total_bytes += frame.len();
        let mut offset = 0;
        while offset < frame.len() {
            let end = (offset + 1 + random.next() % 127).min(frame.len());
            let (used, packet) = reader.read(&frame[offset..end]).unwrap();
            assert_eq!(used, end - offset);
            if end == frame.len() {
                assert_eq!(packet, Some(payload.as_slice()));
            } else {
                assert!(packet.is_none());
            }
            offset = end;
        }
    }
    println!("P63 seed=0x48534d31 frames=4096 wire_bytes={total_bytes} max_wire={MAX_WIRE_SIZE}");
}
