//! Incremental RFC 4253 framing before the first NEWKEYS (no cipher or MAC).

const HEADER_SIZE: usize = 4;
pub const MAX_WIRE_SIZE: usize = 35_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError {
    InvalidLength,
    InvalidPadding,
    OutOfMemory,
}

#[derive(Default)]
pub struct PacketReader {
    header: [u8; HEADER_SIZE],
    header_used: usize,
    body_length: usize,
    body: Vec<u8>,
    error: Option<ReadError>,
}

impl PacketReader {
    /// Reads at most one frame. Advance the input by the returned byte count.
    /// A complete payload borrows this reader until the next mutable access.
    /// A framing error is terminal for this transport.
    pub fn read<'a>(&'a mut self, input: &[u8]) -> Result<(usize, Option<&'a [u8]>), ReadError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        let mut consumed = 0;
        if self.header_used < HEADER_SIZE {
            let count = (HEADER_SIZE - self.header_used).min(input.len());
            self.header[self.header_used..self.header_used + count]
                .copy_from_slice(&input[..count]);
            self.header_used += count;
            consumed = count;
            if self.header_used < HEADER_SIZE {
                return Ok((consumed, None));
            }

            let length = u32::from_be_bytes(self.header);
            if !(12..=(MAX_WIRE_SIZE - HEADER_SIZE) as u32).contains(&length)
                || !(length + HEADER_SIZE as u32).is_multiple_of(8)
            {
                return self.fail(ReadError::InvalidLength);
            }
            self.body_length = length as usize;
            self.body.clear();
            if self.body.try_reserve_exact(self.body_length).is_err() {
                return self.fail(ReadError::OutOfMemory);
            }
        }

        let count = (self.body_length - self.body.len()).min(input.len() - consumed);
        self.body
            .extend_from_slice(&input[consumed..consumed + count]);
        consumed += count;
        if self.body.len() < self.body_length {
            return Ok((consumed, None));
        }

        let padding = usize::from(self.body[0]);
        if padding < 4 || padding + 1 >= self.body_length {
            return self.fail(ReadError::InvalidPadding);
        }
        self.header_used = 0;
        let payload_end = self.body_length - padding;
        Ok((consumed, Some(&self.body[1..payload_end])))
    }

    fn fail<T>(&mut self, error: ReadError) -> Result<T, ReadError> {
        self.error = Some(error);
        Err(error)
    }
}
