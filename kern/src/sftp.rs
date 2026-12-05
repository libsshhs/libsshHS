//! SSH File Transfer Protocol v3 packet bodies (draft-ietf-secsh-filexfer-02).
use crate::session::{Error, Result};
use crate::wire::Fields;
use std::collections::BTreeMap;

pub const MAX_FRAME: usize = 256 * 1024;
pub struct Request {
    pub operation: u8,
    pub id: u32,
    read_limit: u32,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct PendingInfo {
    pub id: u32,
    pub transfer: u32,
    pub operation: u32,
    pub cancelled: u32,
}

pub(crate) struct Pending {
    pub request: Request,
    pub transfer: u32,
    pub cancelled: bool,
    pub sent: bool,
}

pub(crate) struct Pipeline {
    pub limit: usize,
    pub pending: BTreeMap<u32, Pending>,
}

impl Pipeline {
    pub fn new(limit: u32) -> Result<Self> {
        if !(1..=16).contains(&limit) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            limit: limit as usize,
            pending: BTreeMap::new(),
        })
    }

    pub fn can_submit(&self, transfer: u32, id: u32) -> bool {
        self.pending.len() < self.limit
            && !self.pending.contains_key(&id)
            && !self
                .pending
                .values()
                .any(|p| p.transfer == transfer && p.cancelled)
    }

    pub fn can_cancel(&self, transfer: u32) -> bool {
        self.pending
            .values()
            .any(|p| p.transfer == transfer && !p.cancelled)
    }

    pub fn snapshot(&self) -> impl Iterator<Item = PendingInfo> + '_ {
        self.pending.values().map(|p| PendingInfo {
            id: p.request.id,
            transfer: p.transfer,
            operation: u32::from(p.request.operation),
            cancelled: u32::from(p.cancelled),
        })
    }

    pub fn accept_action(&mut self, action: &[u8]) -> Result<()> {
        match action {
            [] if !self.pending.is_empty() => Ok(()),
            [0] => Ok(()),
            [1, rest @ ..] => {
                let mut fields = Fields(rest);
                let transfer = fields.number().map_err(|_| Error::Invalid)?;
                let request = request(fields.0).map_err(|_| Error::Invalid)?;
                if !self.can_submit(transfer, request.id) {
                    return Err(Error::Invalid);
                }
                self.pending.insert(
                    request.id,
                    Pending {
                        request,
                        transfer,
                        cancelled: false,
                        sent: false,
                    },
                );
                Ok(())
            }
            [2, tag @ ..] if tag.len() == 4 => {
                let transfer = Fields(tag).number()?;
                if !self.can_cancel(transfer) {
                    return Err(Error::Invalid);
                }
                for entry in self.pending.values_mut().filter(|p| p.transfer == transfer) {
                    entry.cancelled = true;
                }
                Ok(())
            }
            _ => Err(Error::Invalid),
        }
    }
}

fn path(f: &mut Fields<'_>) -> Result<()> {
    let path = f.string()?;
    if path.len() > 4096 || path.contains(&0) {
        return Err(Error::Protocol);
    }
    Ok(())
}

fn handle(f: &mut Fields<'_>) -> Result<()> {
    if f.string()?.len() > 256 {
        return Err(Error::Protocol);
    }
    Ok(())
}

fn attrs(f: &mut Fields<'_>) -> Result<()> {
    let flags = f.number()?;
    if flags & !0x8000_000f != 0 {
        return Err(Error::Protocol);
    }
    for (flag, size) in [(1, 8), (2, 8), (4, 4), (8, 8)] {
        if flags & flag != 0 {
            f.take(size)?;
        }
    }
    if flags >> 31 != 0 {
        let count = f.number()?;
        if count > 64 {
            return Err(Error::Protocol);
        }
        for _ in 0..count {
            f.string()?;
            f.string()?;
        }
    }
    Ok(())
}

pub fn version(body: &[u8], server: bool) -> Result<()> {
    let mut f = Fields(body);
    if f.byte()? != if server { 1 } else { 2 } {
        return Err(Error::Protocol);
    }
    let version = f.number()?;
    if version < 3 || (!server && version != 3) {
        return Err(Error::Service);
    }
    while !f.0.is_empty() {
        f.string()?;
        f.string()?;
    }
    Ok(())
}

pub fn request(body: &[u8]) -> Result<Request> {
    if body.len() > MAX_FRAME {
        return Err(Error::Protocol);
    }
    let mut f = Fields(body);
    let op = f.byte()?;
    let id = f.number()?;
    let mut request = Request {
        operation: op,
        id,
        read_limit: 0,
    };
    match op {
        3 => {
            path(&mut f)?;
            f.number()?;
            attrs(&mut f)?;
        }
        4 | 8 | 12 => handle(&mut f)?,
        5 => {
            handle(&mut f)?;
            f.uint64()?;
            request.read_limit = f.number()?;
        }
        6 => {
            handle(&mut f)?;
            f.uint64()?;
            f.string()?;
        }
        7 | 11 | 13 | 15 | 16 | 17 | 19 => path(&mut f)?,
        9 | 14 => {
            path(&mut f)?;
            attrs(&mut f)?;
        }
        10 => {
            handle(&mut f)?;
            attrs(&mut f)?;
        }
        18 | 20 => {
            path(&mut f)?;
            path(&mut f)?;
        }
        200 => {
            f.string()?;
            return Ok(request);
        }
        21..=100 | 201..=255 => return Ok(request),
        _ => return Err(Error::Protocol),
    }
    f.end()?;
    Ok(request)
}

pub fn reply(body: &[u8], request: &Request) -> Result<()> {
    if body.len() > MAX_FRAME {
        return Err(Error::Protocol);
    }
    let mut f = Fields(body);
    let kind = f.byte()?;
    if f.number()? != request.id {
        return Err(Error::Protocol);
    }
    match (kind, request.operation) {
        (101, _) => {
            f.number()?;
            f.string()?;
            f.string()?;
        }
        (102, 3 | 11) => handle(&mut f)?,
        (103, 5) => {
            if f.string()?.len() > request.read_limit as usize {
                return Err(Error::Protocol);
            }
        }
        (104, 12 | 16 | 19) => {
            let count = f.number()?;
            if count > 1024 {
                return Err(Error::Protocol);
            }
            for _ in 0..count {
                path(&mut f)?;
                f.string()?;
                attrs(&mut f)?;
            }
        }
        (105, 7 | 8 | 17) => attrs(&mut f)?,
        (201, 200) => return Ok(()),
        _ => return Err(Error::Protocol),
    }
    f.end()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stat_action(transfer: u32, id: u32) -> Vec<u8> {
        let mut action = vec![1];
        crate::wire::number(&mut action, transfer);
        action.push(17);
        crate::wire::number(&mut action, id);
        crate::wire::string(&mut action, b".");
        action
    }

    #[test]
    fn pipeline_rejects_duplicate_ids_and_tracks_cancelled_transfers() {
        let mut queue = Pipeline::new(2).unwrap();
        assert_eq!(queue.accept_action(&[]), Err(Error::Invalid));
        queue.accept_action(&stat_action(7, 42)).unwrap();
        assert_eq!(
            queue.accept_action(&stat_action(8, 42)),
            Err(Error::Invalid)
        );
        queue.accept_action(&[2, 0, 0, 0, 7]).unwrap();
        assert_eq!(
            queue.accept_action(&stat_action(7, 43)),
            Err(Error::Invalid)
        );
        queue.accept_action(&stat_action(8, 43)).unwrap();
        assert_eq!(
            queue.accept_action(&stat_action(9, 44)),
            Err(Error::Invalid)
        );
        let snapshot: Vec<_> = queue
            .snapshot()
            .map(|p| (p.id, p.transfer, p.cancelled))
            .collect();
        assert_eq!(snapshot, [(42, 7, 1), (43, 8, 0)]);
    }
}
