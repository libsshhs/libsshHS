//! One bounded, cancellable SFTP v3 directory operation on an SSH session channel.
use crate::session::{Error, Kind, Result};
use crate::sftp::{self, MAX_FRAME};
use crate::wire::{number, string, Fields};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Complete,
    Cancelled,
    Status(u32),
    Lost,
}

pub(crate) struct Directory {
    depth: usize,
    ready: bool,
    active: bool,
    last_id: u32,
    handle: Option<Vec<u8>>,
    pending: BTreeMap<u32, sftp::Request>,
    end: Option<End>,
    incoming: Vec<u8>,
    outgoing: Vec<u8>,
}

impl Directory {
    pub fn new(depth: usize) -> Self {
        let mut init = Vec::new();
        string(&mut init, &[1, 0, 0, 0, 3]);
        Self {
            depth,
            ready: false,
            active: false,
            last_id: 0,
            handle: None,
            pending: BTreeMap::new(),
            end: None,
            incoming: Vec::new(),
            outgoing: init,
        }
    }

    pub fn active(&self) -> bool {
        self.active
    }

    fn request(&mut self, op: u8, value: &[u8]) -> Result<()> {
        debug_assert!(self.outgoing.is_empty());
        loop {
            self.last_id = self.last_id.wrapping_add(1);
            if !self.pending.contains_key(&self.last_id) {
                break;
            }
        }
        let mut body = vec![op];
        number(&mut body, self.last_id);
        string(&mut body, value);
        self.pending.insert(self.last_id, sftp::request(&body)?);
        string(&mut self.outgoing, &body);
        Ok(())
    }

    pub fn start(&mut self, path: &[u8]) -> Result<()> {
        if !self.ready || self.active || path.len() > 4096 || path.contains(&0) {
            return Err(Error::Invalid);
        }
        self.request(11, path)?;
        self.active = true;
        Ok(())
    }

    pub fn cancel(&mut self) -> Result<()> {
        if !self.active {
            return Err(Error::Invalid);
        }
        if !matches!(self.end, Some(End::Status(_))) {
            self.end = Some(End::Cancelled);
        }
        Ok(())
    }

    // Generate READDIR only when there is SSH send credit. A partially transmitted
    // request must finish even after cancellation, to preserve SFTP framing.
    pub fn chunk(&mut self, capacity: usize) -> Result<Option<Vec<u8>>> {
        if capacity == 0 {
            return Ok(None);
        }
        if self.outgoing.is_empty() {
            let Some(handle) = self.handle.as_ref() else {
                return Ok(None);
            };
            if self.end.is_some() && self.pending.is_empty() {
                let handle = self.handle.take().unwrap();
                self.request(4, &handle)?;
            } else if self.end.is_none() && self.pending.len() < self.depth {
                self.request(12, &handle.clone())?;
            } else {
                return Ok(None);
            }
        }
        let count = self.outgoing.len().min(capacity);
        Ok(Some(self.outgoing.drain(..count).collect()))
    }

    // Consume only one frame. SSH may split its length prefix or combine many frames.
    pub fn frame(&mut self, data: &mut &[u8]) -> Result<Option<Vec<u8>>> {
        if self.incoming.len() < 4 {
            let n = (4 - self.incoming.len()).min(data.len());
            self.incoming.extend_from_slice(&data[..n]);
            *data = &data[n..];
            if self.incoming.len() < 4 {
                return Ok(None);
            }
        }
        let size = Fields(&self.incoming).number()? as usize;
        if !(5..=MAX_FRAME).contains(&size) {
            return Err(Error::Protocol);
        }
        let need = size + 4 - self.incoming.len();
        let n = need.min(data.len());
        self.incoming.extend_from_slice(&data[..n]);
        *data = &data[n..];
        Ok((n == need).then(|| std::mem::take(&mut self.incoming)))
    }

    pub fn response(&mut self, frame: Vec<u8>) -> Result<Option<(Kind, Vec<u8>)>> {
        let body = &frame[4..];
        if !self.ready {
            if !self.outgoing.is_empty() {
                return Err(Error::Protocol);
            }
            sftp::version(body, false)?;
            self.ready = true;
            return Ok(Some((Kind::SftpDirectoryReady, Vec::new())));
        }
        let mut fields = Fields(body);
        let tag = fields.byte()?;
        let id = fields.number()?;
        let request = self.pending.remove(&id).ok_or(Error::Protocol)?;
        if id == self.last_id && !self.outgoing.is_empty() {
            return Err(Error::Protocol);
        }
        sftp::reply(body, &request)?;
        match (request.operation, tag) {
            (11, 102) => self.handle = Some(fields.string()?.to_vec()),
            (12, 104) if matches!(self.end, None | Some(End::Complete)) => {
                // Strip the frame length; deliver the validated NAME body.
                let mut entries = frame;
                entries.drain(..4);
                return Ok(Some((Kind::SftpDirectoryEntries, entries)));
            }
            (12, 104) => {}
            (op, 101) => {
                let status = fields.number()?;
                match (op, status) {
                    (4, 0) => return Ok(self.finish(self.end.ok_or(Error::Protocol)?)),
                    (4, _) => return Ok(self.finish(End::Status(status))),
                    (_, 0) => return Err(Error::Protocol),
                    (11, _) => return Ok(self.finish(End::Status(status))),
                    (12, 1) => {
                        self.end.get_or_insert(End::Complete);
                    }
                    (12, _) if matches!(self.end, None | Some(End::Complete)) => {
                        self.end = Some(End::Status(status));
                    }
                    (12, _) => {}
                    _ => return Err(Error::Protocol),
                }
            }
            _ => return Err(Error::Protocol),
        }
        Ok(None)
    }

    fn finish(&mut self, outcome: End) -> Option<(Kind, Vec<u8>)> {
        if !std::mem::take(&mut self.active) {
            return None;
        }
        self.pending.clear();
        self.handle = None;
        self.end = None;
        self.outgoing = Vec::new();
        let (reason, status) = match outcome {
            End::Complete => (0, 0),
            End::Cancelled => (1, 0),
            End::Status(code) => (2, code),
            End::Lost => (3, 0),
        };
        let mut result = Vec::with_capacity(8);
        number(&mut result, reason);
        number(&mut result, status);
        Some((Kind::SftpDirectoryFinished, result))
    }

    pub fn closed(&mut self) -> Option<(Kind, Vec<u8>)> {
        self.ready = false;
        self.incoming = Vec::new();
        self.outgoing = Vec::new();
        self.finish(End::Lost)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receive(dir: &mut Directory, body: &[u8]) -> Option<(Kind, Vec<u8>)> {
        let mut frame = Vec::new();
        string(&mut frame, body);
        for byte in &frame[..frame.len() - 1] {
            assert!(dir
                .frame(&mut std::slice::from_ref(byte))
                .unwrap()
                .is_none());
        }
        let complete = dir.frame(&mut &frame[frame.len() - 1..]).unwrap().unwrap();
        dir.response(complete).unwrap()
    }

    fn initialized() -> Directory {
        let mut dir = Directory::new(4);
        assert_eq!(
            dir.chunk(100).unwrap().unwrap(),
            [0, 0, 0, 5, 1, 0, 0, 0, 3]
        );
        assert!(receive(&mut dir, &[2, 0, 0, 0, 3]).unwrap().0 == Kind::SftpDirectoryReady);
        dir
    }

    fn status(dir: &mut Directory, id: u32, code: u32) -> Option<(Kind, Vec<u8>)> {
        let mut body = vec![101];
        number(&mut body, id);
        number(&mut body, code);
        string(&mut body, b"");
        string(&mut body, b"");
        receive(dir, &body)
    }

    #[test]
    fn cancelled_directory_drains_partial_requests_and_releases_storage() {
        let mut dir = initialized();
        for cycle in 0..32 {
            dir.start(b".").unwrap();
            let open = dir.chunk(128).unwrap().unwrap();
            assert_eq!(open[4], 11);
            let mut handle = vec![102];
            handle.extend_from_slice(&open[5..9]);
            string(&mut handle, b"owned directory");
            if cycle % 2 == 0 {
                dir.cancel().unwrap(); // Before the OPENDIR reply.
            }
            assert!(receive(&mut dir, &handle).is_none());
            if cycle % 2 != 0 {
                let mut read = dir.chunk(2).unwrap().unwrap();
                dir.cancel().unwrap(); // The first two bytes of READDIR are already on the wire.
                read.extend(dir.chunk(128).unwrap().unwrap());
                assert_eq!(read[4], 12);
                assert!(dir.chunk(128).unwrap().is_none());
                let id = Fields(&read[5..]).number().unwrap();
                assert!(status(&mut dir, id, 1).is_none());
            }
            dir.cancel().unwrap();
            let close = dir.chunk(128).unwrap().unwrap();
            assert_eq!(close[4], 4);
            assert!(dir.chunk(128).unwrap().is_none());
            let (kind, result) =
                status(&mut dir, Fields(&close[5..]).number().unwrap(), 0).unwrap();
            assert!(kind == Kind::SftpDirectoryFinished);
            assert_eq!(result, [0, 0, 0, 1, 0, 0, 0, 0]);
            assert!(!dir.active() && dir.handle.is_none() && dir.pending.is_empty());
            assert_eq!((dir.incoming.capacity(), dir.outgoing.capacity()), (0, 0));
            assert!(dir.chunk(128).unwrap().is_none());
        }
    }

    #[test]
    fn close_failure_is_reported_even_after_cancellation() {
        let mut dir = initialized();
        dir.start(b".").unwrap();
        let open = dir.chunk(128).unwrap().unwrap();
        let mut handle = vec![102];
        handle.extend_from_slice(&open[5..9]);
        string(&mut handle, b"dir");
        assert!(receive(&mut dir, &handle).is_none());
        dir.cancel().unwrap();
        let close = dir.chunk(128).unwrap().unwrap();
        let (kind, result) = status(&mut dir, Fields(&close[5..]).number().unwrap(), 4).unwrap();
        assert!(kind == Kind::SftpDirectoryFinished);
        assert_eq!(result, [0, 0, 0, 2, 0, 0, 0, 4]);
        assert!(dir.closed().is_none());
    }

    #[test]
    fn directory_channel_loss_discards_partial_input_and_finishes_once() {
        let mut dir = initialized();
        dir.start(b"dir").unwrap();
        dir.chunk(128).unwrap();
        assert!(dir.frame(&mut &[0, 0, 1][..]).unwrap().is_none());
        let (kind, result) = dir.closed().unwrap();
        assert!(kind == Kind::SftpDirectoryFinished);
        assert_eq!(result, [0, 0, 0, 3, 0, 0, 0, 0]);
        assert!(dir.closed().is_none() && dir.pending.is_empty());
        assert_eq!((dir.incoming.capacity(), dir.outgoing.capacity()), (0, 0));
    }
}
