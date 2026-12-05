use crate::connection::{channel, exit_value, next, refuse_open, tagged};
use crate::session::{Error, Kind, Result};
use crate::sftp::{self, MAX_FRAME};
use crate::transport::Transport;
use crate::wire::{number, string, Fields};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

pub(crate) const WINDOW: u32 = 65_536;
pub(crate) const PACKET: u32 = 32_768;

pub(crate) struct Stream {
    pub(crate) local: u32,
    pub(crate) peer: u32,
    pub(crate) send_credit: u32,
    pub(crate) packet: u32,
    receive_credit: u32,
    pub(crate) incoming: VecDeque<u8>,
    pub(crate) eof: bool,
    pub(crate) closed: bool,
    status: Option<u32>,
}

impl Stream {
    pub(crate) fn new(f: &mut Fields<'_>) -> Result<Self> {
        let peer = f.number()?;
        let send_credit = f.number()?;
        let packet = f.number()?.min(PACKET);
        f.end()?;
        if packet == 0 {
            return Err(Error::Protocol);
        }
        Ok(Self {
            local: 0,
            peer,
            send_credit,
            packet,
            receive_credit: WINDOW,
            incoming: VecDeque::new(),
            eof: false,
            closed: false,
            status: None,
        })
    }

    pub(crate) async fn dispatch(&mut self, wire: &mut Transport<'_>, msg: &[u8]) -> Result<()> {
        let mut f = Fields(msg);
        let tag = f.byte()?;
        if tag == 90 {
            f.string()?;
            let peer = f.number()?;
            return refuse_open(wire, peer, 4).await;
        }
        if f.number()? != self.local {
            return Err(Error::Protocol);
        }
        match tag {
            93 => {
                self.send_credit = self
                    .send_credit
                    .checked_add(f.number()?)
                    .ok_or(Error::Protocol)?;
            }
            94 if !self.eof => self.queue(f.string()?)?,
            96 if !self.eof => self.eof = true,
            97 => {
                self.closed = true;
                self.eof = true;
            }
            98 => {
                let name = f.string()?;
                let want = f.byte()? != 0;
                let status = exit_value(name, &mut f)?;
                if let Some(value) = status {
                    if self.status.replace(value).is_some() {
                        return Err(Error::Protocol);
                    }
                }
                if want {
                    wire.send(&channel(if status.is_some() { 99 } else { 100 }, self.peer))
                        .await?;
                }
                return Ok(());
            }
            _ => return Err(Error::Protocol),
        }
        f.end()
    }

    async fn pump(&mut self, wire: &mut Transport<'_>) -> Result<()> {
        let msg = next(wire).await?;
        self.dispatch(wire, &msg).await
    }

    fn queue(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > PACKET as usize {
            return Err(Error::Protocol);
        }
        self.receive_credit = self
            .receive_credit
            .checked_sub(bytes.len() as u32)
            .ok_or(Error::Protocol)?;
        self.incoming.extend(bytes);
        Ok(())
    }

    pub(crate) async fn replenish(&mut self, wire: &mut Transport<'_>) -> Result<()> {
        let consumed = WINDOW - self.receive_credit - self.incoming.len() as u32;
        if consumed >= WINDOW / 2 && !self.eof {
            let mut adjust = channel(93, self.peer);
            number(&mut adjust, consumed);
            self.receive_credit += consumed;
            wire.send(&adjust).await?;
        }
        Ok(())
    }

    async fn fill(
        &mut self,
        wire: &mut Transport<'_>,
        out: &mut Vec<u8>,
        size: usize,
    ) -> Result<bool> {
        while out.len() < size {
            if self.incoming.is_empty() {
                if self.eof {
                    return Ok(false);
                }
                self.pump(wire).await?;
                continue;
            }
            let count = (size - out.len()).min(self.incoming.len());
            out.extend(self.incoming.drain(..count));
            self.replenish(wire).await?;
        }
        Ok(true)
    }

    async fn frame(&mut self, wire: &mut Transport<'_>) -> Result<Option<Vec<u8>>> {
        let mut header = Vec::with_capacity(4);
        if !self.fill(wire, &mut header, 4).await? {
            return if header.is_empty() {
                Ok(None)
            } else {
                Err(Error::Protocol)
            };
        }
        let length = Fields(&header).number()? as usize;
        if !(5..=MAX_FRAME).contains(&length) {
            return Err(Error::Protocol);
        }
        let mut body = Vec::with_capacity(length);
        if !self.fill(wire, &mut body, length).await? {
            return Err(Error::Protocol);
        }
        Ok(Some(body))
    }

    async fn send(&mut self, wire: &mut Transport<'_>, body: &[u8]) -> Result<()> {
        let mut frame = Vec::with_capacity(4 + body.len());
        string(&mut frame, body);
        let mut left = frame.as_slice();
        while !left.is_empty() {
            if self.closed {
                return Err(Error::Closed);
            }
            let count = left.len().min(self.send_credit.min(self.packet) as usize);
            if count == 0 {
                self.pump(wire).await?;
            } else {
                let mut data = channel(94, self.peer);
                string(&mut data, &left[..count]);
                self.send_credit -= count as u32;
                wire.send(&data).await?;
                left = &left[count..];
            }
        }
        Ok(())
    }
}

pub(crate) async fn server(wire: &mut Transport<'_>, allowed: bool) -> Result<u32> {
    let mut stream = loop {
        let msg = next(wire).await?;
        let mut f = Fields(&msg);
        if f.byte()? != 90 {
            return Err(Error::Protocol);
        }
        if f.string()? == b"session" {
            break Stream::new(&mut f)?;
        }
        refuse_open(wire, f.number()?, 1).await?;
    };
    let mut ok = channel(91, stream.peer);
    for n in [0, WINDOW, PACKET] {
        number(&mut ok, n);
    }
    wire.grant(WINDOW as usize);
    wire.refuse_channels = true;
    wire.send(&ok).await?;
    loop {
        let msg = next(wire).await?;
        let mut f = Fields(&msg);
        if f.byte()? != 98 || f.number()? != 0 {
            return Err(Error::Service);
        }
        let name = f.string()?;
        let want = f.byte()? != 0;
        let accept = name == b"subsystem" && f.string()? == b"sftp" && allowed;
        if accept {
            f.end()?;
        }
        if want {
            wire.send(&channel(if accept { 99 } else { 100 }, stream.peer))
                .await?;
        }
        if accept {
            break;
        }
        if matches!(name, b"shell" | b"exec" | b"subsystem") {
            return Err(Error::Service);
        }
    }
    let first = stream.frame(wire).await?.ok_or(Error::Closed)?;
    sftp::version(&first, true)?;
    stream.send(wire, &[2, 0, 0, 0, 3]).await?;
    while let Some(body) = stream.frame(wire).await? {
        let request = sftp::request(&body)?;
        let response = wire.port.ask(Kind::SftpRequest, body, MAX_FRAME).await;
        sftp::reply(&response, &request)?;
        stream.send(wire, &response).await?;
    }
    if !stream.closed {
        wire.send(&channel(96, stream.peer)).await?;
        let mut status = channel(98, stream.peer);
        string(&mut status, b"exit-status");
        status.push(0);
        number(&mut status, 0);
        wire.send(&status).await?;
    }
    wire.send(&channel(97, stream.peer)).await?;
    while !stream.closed {
        stream.pump(wire).await?;
    }
    Ok(0)
}

async fn pipeline_reply(
    wire: &mut Transport<'_>,
    stream: &mut Stream,
    pipeline: &RefCell<sftp::Pipeline>,
) -> Result<()> {
    let response = stream.frame(wire).await?.ok_or(Error::Closed)?;
    let mut fields = Fields(&response);
    fields.byte()?;
    let id = fields.number()?;
    let (transfer, cancelled, last_cancelled) = {
        let mut state = pipeline.borrow_mut();
        let entry = state.pending.get(&id).ok_or(Error::Protocol)?;
        if !entry.sent {
            return Err(Error::Protocol);
        }
        sftp::reply(&response, &entry.request)?;
        let (transfer, cancelled) = (entry.transfer, entry.cancelled);
        state.pending.remove(&id);
        let last = cancelled && !state.pending.values().any(|e| e.transfer == transfer);
        (transfer, cancelled, last)
    };
    let kind = if cancelled {
        Kind::SftpCancelledReply
    } else {
        Kind::SftpReply
    };
    wire.port.channel(kind, transfer, response, 0).await;
    if last_cancelled {
        wire.port
            .channel(Kind::SftpTransferCancelled, transfer, Vec::new(), 0)
            .await;
    }
    Ok(())
}

async fn pipeline_client(
    wire: &mut Transport<'_>,
    stream: &mut Stream,
    pipeline: &RefCell<sftp::Pipeline>,
) -> Result<()> {
    loop {
        let free = {
            let state = pipeline.borrow();
            state.limit - state.pending.len()
        };
        let action = wire
            .port
            .channel(Kind::SftpSchedule, free as u32, Vec::new(), MAX_FRAME + 5)
            .await;
        // Session::reply has validated the action and updated the connection's ledger.
        match action.as_slice() {
            [] => pipeline_reply(wire, stream, pipeline).await?,
            [0] => {
                while !pipeline.borrow().pending.is_empty() {
                    pipeline_reply(wire, stream, pipeline).await?;
                }
                return Ok(());
            }
            [1, _, _, _, _, body @ ..] => {
                // A peer may be blocked on our receive window while we need more
                // send credit. Consume earlier responses before sending a frame
                // that would otherwise block in the middle of its payload.
                while pipeline.borrow().pending.len() > 1
                    && (stream.send_credit as usize) < body.len() + 4
                {
                    if stream.incoming.is_empty() {
                        if stream.eof {
                            return Err(Error::Closed);
                        }
                        stream.pump(wire).await?;
                    } else {
                        pipeline_reply(wire, stream, pipeline).await?;
                    }
                }
                stream.send(wire, body).await?;
                let id = Fields(&body[1..]).number()?;
                pipeline
                    .borrow_mut()
                    .pending
                    .get_mut(&id)
                    .ok_or(Error::Invalid)?
                    .sent = true;
            }
            [2, ..] => {}
            _ => return Err(Error::Invalid),
        }
    }
}

pub(crate) async fn client(
    wire: &mut Transport<'_>,
    pipeline: Option<&Rc<RefCell<sftp::Pipeline>>>,
) -> Result<u32> {
    let mut open = tagged(90, b"session");
    for n in [0, WINDOW, PACKET] {
        number(&mut open, n);
    }
    wire.grant(WINDOW as usize);
    wire.send(&open).await?;
    let msg = next(wire).await?;
    let mut f = Fields(&msg);
    if f.byte()? != 91 || f.number()? != 0 {
        return Err(Error::Service);
    }
    let mut stream = Stream::new(&mut f)?;
    let mut req = channel(98, stream.peer);
    string(&mut req, b"subsystem");
    req.push(1);
    string(&mut req, b"sftp");
    wire.send(&req).await?;
    loop {
        let msg = next(wire).await?;
        if msg == channel(99, 0) {
            break;
        }
        if msg == channel(100, 0) {
            return Err(Error::Service);
        }
        stream.dispatch(wire, &msg).await?;
        if stream.eof {
            return Err(Error::Closed);
        }
    }
    stream.send(wire, &[1, 0, 0, 0, 3]).await?;
    let version = stream.frame(wire).await?.ok_or(Error::Closed)?;
    sftp::version(&version, false)?;
    if let Some(pipeline) = pipeline {
        pipeline_client(wire, &mut stream, pipeline).await?;
    } else {
        loop {
            let req = wire.port.ask(Kind::SftpNext, Vec::new(), MAX_FRAME).await;
            if req.is_empty() {
                break;
            }
            let request = sftp::request(&req)?;
            stream.send(wire, &req).await?;
            let reply = stream.frame(wire).await?.ok_or(Error::Closed)?;
            sftp::reply(&reply, &request)?;
            wire.port.ask(Kind::SftpReply, reply, 0).await;
        }
    }
    wire.send(&channel(96, stream.peer)).await?;
    while !stream.closed {
        stream.pump(wire).await?;
    }
    wire.send(&channel(97, stream.peer)).await?;
    Ok(stream.status.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stalled_channel_buffers_exactly_its_advertised_window() {
        let mut open = Vec::new();
        for n in [7, u32::MAX, PACKET] {
            number(&mut open, n);
        }
        let mut stream = Stream::new(&mut Fields(&open)).unwrap();
        let block = vec![0; PACKET as usize];
        stream.queue(&block).unwrap();
        stream.queue(&block).unwrap();
        assert_eq!(stream.receive_credit, 0);
        assert_eq!(stream.queue(&[0]), Err(Error::Protocol));
        assert_eq!(stream.incoming.len(), WINDOW as usize);
    }
}
