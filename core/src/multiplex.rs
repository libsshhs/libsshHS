//! Bounded session channels on a single authenticated SSH transport.
use crate::connection::{application_message, channel, exit_value, refuse_open, tagged};
use crate::directory::Directory;
use crate::interactive::{pty_event, Request, Service, MAX_DETAIL};
use crate::session::{Error, Kind, Result};
use crate::transport::Transport;
use crate::wire::{number, string, Fields};

pub(crate) const MAX_CHANNELS: usize = 16;
const PACKET: u32 = 32768;

pub(crate) struct Config {
    pub requests: Vec<Request>,
    pub window: u32,
    pub interactive: bool,
}

impl Config {
    pub(crate) fn interactive(window: u32) -> Self {
        Self {
            requests: Vec::new(),
            window,
            interactive: true,
        }
    }

    fn server_output_packet(&self, peer_limit: u32) -> u32 {
        let packet = peer_limit.min(PACKET);
        // The output-only exec API uses window as the application's maximum output chunk.
        if self.interactive {
            packet
        } else {
            packet.min(self.window)
        }
    }
}

fn request_packet(peer: u32, name: &[u8], reply: bool) -> Vec<u8> {
    let mut packet = channel(98, peer);
    string(&mut packet, name);
    packet.push(u8::from(reply));
    packet
}

async fn request_service(wire: &mut Transport<'_>, peer: u32, request: &Request) -> Result<()> {
    let mut packet = request_packet(peer, request.service.name(), true);
    if request.service != Service::Shell {
        string(&mut packet, &request.argument);
    }
    wire.send(&packet).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClientPhase {
    Opening,
    PtyRequested,
    Requested,
    Active,
    Closing,
    Done,
}

struct Receiving {
    phase: ClientPhase,
    peer: u32,
    available: u32,
    send_window: u32,
    send_packet: u32,
    sent_eof: bool,
    eof: bool,
    status: Option<u32>,
    directory: Option<Directory>,
}

// Each active channel advertises its writable capacity and withheld receive credit.
// The host can wait on transport and terminal handles together without blocking the other channels.
async fn session_wait(
    wire: &mut Transport<'_>,
    channels: &mut [Receiving],
    cfg: &Config,
) -> Result<bool> {
    let mut ready = Vec::new();
    for (id, c) in channels
        .iter()
        .enumerate()
        .filter(|(_, c)| c.phase == ClientPhase::Active)
    {
        number(&mut ready, id as u32);
        number(
            &mut ready,
            if c.sent_eof || c.directory.is_some() {
                0
            } else {
                c.send_window.min(c.send_packet)
            },
        );
        number(&mut ready, cfg.window - c.available);
    }
    if ready.is_empty() {
        return Ok(true);
    }
    let reply = wire
        .port
        .channel(Kind::SessionWait, 0, ready, PACKET as usize + 5)
        .await;
    if reply == [1] {
        return Ok(true);
    }
    if reply.is_empty() && wire.due() {
        return Ok(false);
    }
    let mut f = Fields(&reply);
    let action = f.byte().map_err(|_| Error::Invalid)?;
    let id = f.number().map_err(|_| Error::Invalid)? as usize;
    let c = channels
        .get_mut(id)
        .filter(|c| c.phase == ClientPhase::Active)
        .ok_or(Error::Invalid)?;
    match action {
        2 if c.directory.is_none()
            && !c.sent_eof
            && !f.0.is_empty()
            && f.0.len() <= c.send_window.min(c.send_packet) as usize =>
        {
            let mut packet = channel(94, c.peer);
            string(&mut packet, f.0);
            wire.send(&packet).await?;
            c.send_window -= f.0.len() as u32;
        }
        3 if !c.sent_eof && !c.listing() && f.0.is_empty() => {
            wire.send(&channel(96, c.peer)).await?;
            c.sent_eof = true;
        }
        4 if cfg.requests[id].pty.is_some() && f.0.len() == 16 => {
            let mut resize = request_packet(c.peer, b"window-change", false);
            resize.extend(f.0);
            wire.send(&resize).await?;
        }
        5 if f.0.len() == 4 => c.release(wire, f.number()?, cfg.window).await?,
        6 if !c.listing() && f.0.is_empty() => {
            c.phase = ClientPhase::Closing;
            wire.send(&channel(97, c.peer)).await?;
        }
        7 if !c.eof && !c.sent_eof => {
            c.directory.as_mut().ok_or(Error::Invalid)?.start(f.0)?;
        }
        8 if f.0.is_empty() => c.directory.as_mut().ok_or(Error::Invalid)?.cancel()?,
        _ => return Err(Error::Invalid),
    }
    Ok(false)
}

impl Receiving {
    fn listing(&self) -> bool {
        self.directory.as_ref().is_some_and(Directory::active)
    }

    async fn send_directory(&mut self, wire: &mut Transport<'_>) -> Result<()> {
        let Some(dir) = self.directory.as_mut() else {
            return Ok(());
        };
        while let Some(bytes) = dir.chunk(self.send_window.min(self.send_packet) as usize)? {
            let mut packet = channel(94, self.peer);
            string(&mut packet, &bytes);
            wire.send(&packet).await?;
            self.send_window -= bytes.len() as u32;
        }
        Ok(())
    }

    async fn end_directory(&mut self, wire: &mut Transport<'_>, id: u32) {
        if let Some((kind, data)) = self.directory.as_mut().and_then(Directory::closed) {
            wire.port.channel(kind, id, data, 0).await;
        }
    }

    async fn release(&mut self, wire: &mut Transport<'_>, amount: u32, window: u32) -> Result<()> {
        if self.phase != ClientPhase::Active || amount == 0 || amount > window - self.available {
            return Err(Error::Invalid);
        }
        let mut adjust = channel(93, self.peer);
        number(&mut adjust, amount);
        self.available += amount;
        wire.send(&adjust).await
    }

    async fn finish(&mut self, wire: &mut Transport<'_>, id: u32) {
        self.end_directory(wire, id).await;
        self.directory = None;
        self.phase = ClientPhase::Done;
        let status = self
            .status
            .map_or_else(Vec::new, |s| s.to_be_bytes().to_vec());
        wire.port
            .channel(Kind::ChannelFinished, id, status, 0)
            .await;
    }
}

pub(crate) async fn client(
    wire: &mut Transport<'_>,
    cfg: &Config,
    allow_agent: bool,
) -> Result<u32> {
    let mut channels = Vec::with_capacity(cfg.requests.len());
    let mut agent = if allow_agent && wire.port.ask(Kind::AgentConsent, Vec::new(), 1).await == [1]
    {
        Some(crate::forwarding::ClientAgent::default())
    } else {
        None
    };
    wire.grant(
        cfg.requests.len() * cfg.window as usize
            + usize::from(agent.is_some()) * crate::subsystem::WINDOW as usize,
    );
    for id in 0..cfg.requests.len() {
        let mut open = tagged(90, b"session");
        for n in [id as u32, cfg.window, PACKET] {
            number(&mut open, n);
        }
        wire.send(&open).await?;
        channels.push(Receiving {
            phase: ClientPhase::Opening,
            peer: 0,
            available: cfg.window,
            send_window: 0,
            send_packet: 0,
            sent_eof: false,
            eof: false,
            status: None,
            directory: cfg.requests[id].directory_depth.map(Directory::new),
        });
    }
    while channels.iter().any(|c| c.phase != ClientPhase::Done) {
        for c in channels.iter_mut().filter(|c| {
            c.directory.is_some() && c.phase == ClientPhase::Active && !c.eof && !c.sent_eof
        }) {
            c.send_directory(wire).await?;
        }
        let owes_credit = channels
            .iter()
            .any(|c| c.phase == ClientPhase::Active && c.available < cfg.window);
        if agent.is_some() && owes_credit && !wire.due() {
            // Give the host a chance to release a paused exec channel while
            // the forwarding adapter is also servicing its local endpoint.
            let reply = wire.port.channel(Kind::ChannelWait, 0, Vec::new(), 8).await;
            if !reply.is_empty() && reply != [1] {
                let mut f = Fields(&reply);
                let id = f.number()? as usize;
                let amount = f.number()?;
                f.end()?;
                channels
                    .get_mut(id)
                    .ok_or(Error::Invalid)?
                    .release(wire, amount, cfg.window)
                    .await?;
                continue;
            }
        }
        let msg = if let Some(a) = &mut agent {
            let peers: Vec<_> = channels
                .iter()
                .filter(|c| !matches!(c.phase, ClientPhase::Opening | ClientPhase::Done))
                .map(|c| c.peer)
                .collect();
            a.next(wire, &peers).await?
        } else if let Some(msg) = wire.buffered() {
            msg
        } else {
            if cfg.interactive && !wire.due() {
                if !session_wait(wire, &mut channels, cfg).await? {
                    continue;
                }
            } else if !wire.due() && owes_credit {
                let reply = wire.port.channel(Kind::ChannelWait, 1, Vec::new(), 8).await;
                if reply.is_empty() && wire.due() {
                    continue;
                }
                if reply != [1] {
                    let mut f = Fields(&reply);
                    let id = f.number()? as usize;
                    let bytes = f.number()?;
                    f.end()?;
                    channels
                        .get_mut(id)
                        .ok_or(Error::Invalid)?
                        .release(wire, bytes, cfg.window)
                        .await?;
                    continue;
                }
            }
            let Some(msg) = wire.receive_step().await? else {
                continue;
            };
            msg
        };
        let Some(msg) = application_message(wire, msg).await? else {
            continue;
        };
        let mut f = Fields(&msg);
        let tag = f.byte()?;
        let id = f.number()?;
        let index = id as usize;
        if tag == 91 {
            let peer = f.number()?;
            let send_window = f.number()?;
            let send_packet = f.number()?.min(PACKET);
            if send_packet == 0
                || agent.as_ref().is_some_and(|a| a.peer_in_use(peer))
                || channels.iter().any(|c| {
                    !matches!(c.phase, ClientPhase::Opening | ClientPhase::Done) && c.peer == peer
                })
            {
                return Err(Error::Protocol);
            }
            f.end()?;
            let c = channels.get_mut(index).ok_or(Error::Protocol)?;
            if c.phase != ClientPhase::Opening {
                return Err(Error::Protocol);
            }
            c.peer = peer;
            if let Some(a) = &agent {
                a.request(wire, peer).await?;
            }
            c.send_window = send_window;
            c.send_packet = send_packet;
            let request = &cfg.requests[index];
            if let Some(pty) = &request.pty {
                c.phase = ClientPhase::PtyRequested;
                let mut packet = request_packet(peer, b"pty-req", true);
                packet.extend(pty);
                wire.send(&packet).await?;
            } else {
                c.phase = ClientPhase::Requested;
                request_service(wire, peer, request).await?;
            }
            continue;
        }
        let c = channels.get_mut(index).ok_or(Error::Protocol)?;
        match tag {
            92 if c.phase == ClientPhase::Opening => {
                f.number()?;
                f.string()?;
                f.string()?;
                f.end()?;
                if cfg.interactive {
                    wire.port
                        .channel(Kind::ChannelDenied, id, b"open".to_vec(), 0)
                        .await;
                }
                c.finish(wire, id).await;
            }
            99 if c.phase == ClientPhase::PtyRequested => {
                f.end()?;
                c.phase = ClientPhase::Requested;
                request_service(wire, c.peer, &cfg.requests[index]).await?;
            }
            99 if c.phase == ClientPhase::Requested => {
                f.end()?;
                c.phase = ClientPhase::Active;
                if cfg.interactive {
                    wire.port
                        .channel(Kind::ChannelStarted, id, Vec::new(), 0)
                        .await;
                } else {
                    wire.send(&channel(96, c.peer)).await?;
                }
            }
            100 if matches!(c.phase, ClientPhase::PtyRequested | ClientPhase::Requested) => {
                f.end()?;
                if cfg.interactive {
                    let name = if c.phase == ClientPhase::PtyRequested {
                        b"pty-req"
                    } else {
                        cfg.requests[index].service.name()
                    };
                    wire.port
                        .channel(Kind::ChannelDenied, id, name.to_vec(), 0)
                        .await;
                }
                c.phase = ClientPhase::Closing;
                wire.send(&channel(97, c.peer)).await?;
            }
            93 if matches!(
                c.phase,
                ClientPhase::Active
                    | ClientPhase::PtyRequested
                    | ClientPhase::Requested
                    | ClientPhase::Closing
            ) =>
            {
                let amount = f.number()?;
                f.end()?;
                if cfg.interactive {
                    c.send_window = c.send_window.checked_add(amount).ok_or(Error::Protocol)?;
                }
            }
            94 | 95 if c.phase == ClientPhase::Active && !c.eof => {
                let kind = if tag == 94 {
                    Kind::ChannelStdout
                } else {
                    if f.number()? != 1 {
                        return Err(Error::Protocol);
                    }
                    Kind::ChannelStderr
                };
                let bytes = f.string()?;
                f.end()?;
                if bytes.len() > PACKET as usize {
                    return Err(Error::Protocol);
                }
                c.available = c
                    .available
                    .checked_sub(bytes.len() as u32)
                    .ok_or(Error::Protocol)?;
                if let (94, Some(dir)) = (tag, &mut c.directory) {
                    let mut rest = bytes;
                    while !rest.is_empty() {
                        if let Some(frame) = dir.frame(&mut rest)? {
                            if let Some((event, body)) = dir.response(frame)? {
                                let limit = usize::from(event == Kind::SftpDirectoryEntries);
                                let answer = wire.port.channel(event, id, body, limit).await;
                                match answer.as_slice() {
                                    [] => {}
                                    [1] if limit == 1 => dir.cancel()?,
                                    _ => return Err(Error::Invalid),
                                }
                            }
                        }
                    }
                    if !bytes.is_empty() {
                        c.release(wire, bytes.len() as u32, cfg.window).await?;
                    }
                } else {
                    let reply = wire.port.channel(kind, id, bytes.to_vec(), 4).await;
                    if !reply.is_empty() {
                        let bytes = Fields(&reply).number()?;
                        c.release(wire, bytes, cfg.window).await?;
                    }
                }
            }
            98 if c.phase == ClientPhase::Active => {
                let request = f.string()?;
                let want = f.byte()? != 0;
                let detail = f.0;
                let value = if c.status.is_none() {
                    exit_value(request, &mut f)?
                } else {
                    None
                };
                let handled = value.is_some();
                if handled && cfg.interactive {
                    let kind = if request == b"exit-status" {
                        Kind::ChannelExitStatus
                    } else {
                        Kind::ChannelExitSignal
                    };
                    wire.port.channel(kind, id, detail.to_vec(), 0).await;
                }
                c.status = c.status.or(value);
                if want {
                    wire.send(&channel(if handled { 99 } else { 100 }, c.peer))
                        .await?;
                }
            }
            96 if c.phase == ClientPhase::Active && !c.eof => {
                f.end()?;
                c.eof = true;
                c.end_directory(wire, id).await;
                if cfg.interactive {
                    wire.port.channel(Kind::ChannelEof, id, Vec::new(), 0).await;
                }
            }
            97 if !matches!(c.phase, ClientPhase::Opening | ClientPhase::Done) => {
                f.end()?;
                if c.phase != ClientPhase::Closing {
                    wire.send(&channel(97, c.peer)).await?;
                }
                c.finish(wire, id).await;
            }
            // The peer may already have sent these packets when the application closed the channel.
            94..=100 if cfg.interactive && c.phase == ClientPhase::Closing => {}
            _ => return Err(Error::Protocol),
        }
    }
    if cfg.interactive {
        wire.shutdown(b"Client sessions completed").await;
    }
    Ok(0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerPhase {
    Open,
    Producing,
    Paused,
    Closing,
}

struct Sending {
    agent_permitted: bool,
    id: u32,
    peer: u32,
    window: u32,
    packet: u32,
    available: u32,
    pty: bool,
    eof: bool,
    sent_eof: bool,
    phase: ServerPhase,
}

impl Sending {
    async fn request(
        &mut self,
        wire: &mut Transport<'_>,
        cfg: &Config,
        forced: Option<&[u8]>,
        permit_pty: bool,
        mut f: Fields<'_>,
    ) -> Result<()> {
        let name = f.string()?;
        let want_reply = f.byte()? != 0;
        let service = match Service::from_name(name) {
            Some(kind) => {
                let argument = if kind == Service::Shell {
                    &[][..]
                } else {
                    f.string()?
                };
                f.end()?;
                Some(forced.map_or((kind, argument), |command| (Service::Exec, command)))
            }
            None => None,
        };
        let accepted = match name {
            b"pty-req"
                if cfg.interactive
                    && permit_pty
                    && !self.pty
                    && self.phase == ServerPhase::Open =>
            {
                self.pty = match pty_event(f.0)? {
                    Some(body) => {
                        wire.port.channel(Kind::ChannelPty, self.id, body, 1).await == [1]
                    }
                    None => false,
                };
                self.pty
            }
            b"window-change" if self.pty && self.phase != ServerPhase::Closing => {
                let dimensions = f.take(16)?;
                f.end()?;
                wire.port
                    .channel(Kind::ChannelResize, self.id, dimensions.to_vec(), 0)
                    .await;
                self.wake();
                true
            }
            _ => match service.filter(|_| self.phase == ServerPhase::Open) {
                Some((kind, argument)) if cfg.interactive && kind.accepts(argument) => {
                    let mut body = vec![kind as u8];
                    body.extend(argument);
                    wire.port
                        .channel(Kind::ChannelService, self.id, body, 1)
                        .await
                        == [1]
                }
                Some((Service::Exec, command)) if !cfg.interactive => {
                    cfg.requests.iter().any(|r| r.argument == command)
                }
                _ => false,
            },
        };
        if want_reply {
            wire.send(&channel(if accepted { 99 } else { 100 }, self.peer))
                .await?;
        }
        if let Some((_, command)) = service.filter(|_| accepted) {
            self.phase = ServerPhase::Producing;
            if !cfg.interactive {
                wire.port
                    .channel(Kind::ChannelExec, self.id, command.to_vec(), 0)
                    .await;
            } else if self.eof {
                wire.port
                    .channel(Kind::ChannelEof, self.id, Vec::new(), 0)
                    .await;
            } else {
                self.release(wire, cfg.window).await?;
            }
        }
        Ok(())
    }

    async fn release(&mut self, wire: &mut Transport<'_>, amount: u32) -> Result<()> {
        let mut adjust = channel(93, self.peer);
        number(&mut adjust, amount);
        wire.send(&adjust).await?;
        self.available += amount;
        Ok(())
    }

    fn wake(&mut self) {
        if self.phase == ServerPhase::Paused {
            self.phase = ServerPhase::Producing;
        }
    }

    async fn end_output(&mut self, wire: &mut Transport<'_>) -> Result<()> {
        if !self.sent_eof {
            wire.send(&channel(96, self.peer)).await?;
            self.sent_eof = true;
        }
        Ok(())
    }

    async fn produce(&mut self, wire: &mut Transport<'_>, interactive: bool) -> Result<()> {
        let cap = if self.sent_eof {
            0
        } else {
            self.window.min(self.packet)
        };
        let limit = if interactive {
            (cap as usize).max(MAX_DETAIL)
        } else {
            cap as usize
        };
        let reply = wire
            .port
            .channel(
                Kind::ChannelOutput,
                self.id,
                cap.to_be_bytes().to_vec(),
                limit + 1,
            )
            .await;
        match reply.split_first() {
            None => self.phase = ServerPhase::Paused,
            Some((0 | 3 | 4, _)) => {
                let (tag, data) = (reply[0], &reply[1..]);
                let name: &[u8] = match tag {
                    0 if data.len() == 4 => b"exit-status",
                    3 if interactive && data.len() <= MAX_DETAIL => {
                        exit_value(b"exit-signal", &mut Fields(data))
                            .map_err(|_| Error::Invalid)?;
                        b"exit-signal"
                    }
                    4 if interactive && data.is_empty() => b"",
                    _ => return Err(Error::Invalid),
                };
                if !name.is_empty() {
                    let mut exit = request_packet(self.peer, name, false);
                    exit.extend(data);
                    wire.send(&exit).await?;
                }
                self.end_output(wire).await?;
                wire.send(&channel(97, self.peer)).await?;
                self.phase = ServerPhase::Closing;
            }
            Some((5, [])) if interactive && !self.sent_eof => self.end_output(wire).await?,
            Some((stream @ (1 | 2), bytes)) if !bytes.is_empty() && bytes.len() <= cap as usize => {
                let mut data = channel(if *stream == 1 { 94 } else { 95 }, self.peer);
                if *stream == 2 {
                    number(&mut data, 1);
                }
                string(&mut data, bytes);
                wire.send(&data).await?;
                self.window -= bytes.len() as u32;
            }
            _ => return Err(Error::Invalid),
        }
        Ok(())
    }
}

pub(super) struct Server<'a> {
    cfg: &'a Config,
    forced: Option<&'a [u8]>,
    permit_pty: bool,
    channels: Vec<Sending>,
    next_id: u32,
    draining: bool,
}

impl<'a> Server<'a> {
    pub(super) fn with_config(cfg: &'a Config, forced: Option<&'a [u8]>, permit_pty: bool) -> Self {
        Self {
            cfg,
            forced,
            permit_pty,
            channels: Vec::new(),
            next_id: 0,
            draining: false,
        }
    }

    pub(super) fn peer_in_use(&self, peer: u32) -> bool {
        self.channels.iter().any(|c| c.peer == peer)
    }

    pub(super) async fn produce_one(
        &mut self,
        wire: &mut Transport<'_>,
        cursor: &mut usize,
    ) -> Result<bool> {
        let n = self.channels.len();
        if let Some(i) = (0..n)
            .map(|i| (*cursor + i) % n)
            .find(|&i| self.channels[i].phase == ServerPhase::Producing)
        {
            self.channels[i].produce(wire, self.cfg.interactive).await?;
            *cursor = i + 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(super) async fn dispatch(&mut self, wire: &mut Transport<'_>, msg: Vec<u8>) -> Result<()> {
        let Some(msg) = application_message(wire, msg).await? else {
            return Ok(());
        };
        let mut f = Fields(&msg);
        let tag = f.byte()?;
        if tag == 90 {
            let name = f.string()?;
            let peer = f.number()?;
            let window = f.number()?;
            let packet = self.cfg.server_output_packet(f.number()?);
            if self.draining {
                return refuse_open(wire, peer, 4).await;
            }
            if name != b"session" {
                return refuse_open(wire, peer, 3).await;
            }
            f.end()?;
            if packet == 0 || self.channels.iter().any(|c| c.peer == peer) {
                return Err(Error::Protocol);
            }
            if self.channels.len() == MAX_CHANNELS {
                return refuse_open(wire, peer, 4).await;
            }
            let id = self.next_id;
            self.next_id = id.checked_add(1).ok_or(Error::Service)?;
            let mut confirm = channel(91, peer);
            for n in [id, 0, PACKET] {
                number(&mut confirm, n);
            }
            wire.send(&confirm).await?;
            self.channels.push(Sending {
                agent_permitted: false,
                id,
                peer,
                window,
                packet,
                available: 0,
                pty: false,
                eof: false,
                sent_eof: false,
                phase: ServerPhase::Open,
            });
            return Ok(());
        }
        let id = f.number()?;
        let index = self
            .channels
            .iter()
            .position(|c| c.id == id)
            .ok_or(Error::Protocol)?;
        let c = &mut self.channels[index];
        match tag {
            93 => {
                let adjust = f.number()?;
                f.end()?;
                c.window = c.window.checked_add(adjust).ok_or(Error::Protocol)?;
                if adjust != 0 && c.phase == ServerPhase::Paused {
                    c.phase = ServerPhase::Producing;
                }
            }
            94 if !c.eof => {
                let data = f.string()?;
                f.end()?;
                if data.len() > PACKET as usize {
                    return Err(Error::Protocol);
                }
                c.available = c
                    .available
                    .checked_sub(data.len() as u32)
                    .ok_or(Error::Protocol)?;
                if !data.is_empty() && c.phase != ServerPhase::Closing {
                    let reply = wire
                        .port
                        .channel(Kind::ChannelStdin, id, data.to_vec(), 4)
                        .await;
                    if !reply.is_empty() {
                        let n = Fields(&reply).number()?;
                        if n == 0 || n > self.cfg.window - c.available {
                            return Err(Error::Invalid);
                        }
                        c.release(wire, n).await?;
                    }
                    c.wake();
                }
            }
            96 if !c.eof => {
                f.end()?;
                c.eof = true;
                if self.cfg.interactive
                    && matches!(c.phase, ServerPhase::Producing | ServerPhase::Paused)
                {
                    wire.port.channel(Kind::ChannelEof, id, Vec::new(), 0).await;
                    c.wake();
                }
            }
            97 => {
                f.end()?;
                if c.phase != ServerPhase::Closing {
                    wire.send(&channel(97, c.peer)).await?;
                }
                self.channels.remove(index);
                wire.port
                    .channel(Kind::ChannelFinished, id, Vec::new(), 0)
                    .await;
            }
            98 => {
                c.request(wire, self.cfg, self.forced, self.permit_pty, f)
                    .await?
            }
            _ => return Err(Error::Protocol),
        }
        Ok(())
    }
}

pub(crate) async fn server(
    wire: &mut Transport<'_>,
    cfg: &Config,
    command: &[u8],
    forced: bool,
    permit_pty: bool,
    allow_agent: bool,
) -> Result<u32> {
    if cfg.interactive {
        wire.grant(MAX_CHANNELS * cfg.window as usize);
    }
    let mut server = Server::with_config(cfg, forced.then_some(command), permit_pty);
    let mut agent = allow_agent.then(crate::forwarding::ServerAgent::new);
    if allow_agent {
        wire.grant(crate::subsystem::WINDOW as usize + MAX_CHANNELS * cfg.window as usize);
    }
    let mut cursor = 0;
    loop {
        if server.draining && server.channels.is_empty() {
            wire.shutdown(b"Server shutting down").await;
            return Ok(0);
        }
        let msg = if let Some(msg) = wire.buffered() {
            Some(msg)
        } else if wire.due() {
            wire.receive_step().await?
        } else {
            let must_wait = !server
                .channels
                .iter()
                .any(|c| c.phase == ServerPhase::Producing);
            if must_wait && agent.as_ref().is_some_and(|a| a.active()) {
                agent.as_mut().unwrap().poll(wire).await?
            } else {
                let reply = wire
                    .port
                    .channel(Kind::ChannelWait, u32::from(must_wait), Vec::new(), 8)
                    .await;
                match reply.as_slice() {
                    [1] => wire.receive_step().await?,
                    [2] if cfg.interactive && !server.draining => {
                        server.draining = true;
                        for c in &mut server.channels {
                            if c.phase != ServerPhase::Closing {
                                c.end_output(wire).await?;
                                wire.send(&channel(97, c.peer)).await?;
                                c.phase = ServerPhase::Closing;
                            }
                        }
                        None
                    }
                    [] if wire.due() => wire.receive_step().await?,
                    [] if !must_wait => None,
                    bytes if cfg.interactive && bytes.len() == 8 => {
                        let mut f = Fields(bytes);
                        let id = f.number()?;
                        let amount = f.number()?;
                        let c = server
                            .channels
                            .iter_mut()
                            .find(|c| c.id == id)
                            .ok_or(Error::Invalid)?;
                        if !matches!(c.phase, ServerPhase::Producing | ServerPhase::Paused)
                            || amount == 0
                            || amount > cfg.window - c.available
                        {
                            return Err(Error::Invalid);
                        }
                        c.release(wire, amount).await?;
                        None
                    }
                    bytes if bytes.len() == 4 => {
                        let id = Fields(bytes).number()?;
                        let c = server
                            .channels
                            .iter_mut()
                            .find(|c| c.id == id)
                            .ok_or(Error::Invalid)?;
                        if c.phase != ServerPhase::Paused {
                            return Err(Error::Invalid);
                        }
                        c.phase = ServerPhase::Producing;
                        None
                    }
                    _ => return Err(Error::Invalid),
                }
            }
        };
        if let Some(msg) = msg {
            if msg[0] == 1 && server.channels.is_empty() {
                // Without any session there is no result to report.
                return if server.next_id == 0 {
                    Err(Error::Closed)
                } else {
                    Ok(0)
                };
            }
            if let Some(a) = &mut agent {
                if (91..=100).contains(&msg[0]) && Fields(&msg[1..]).number()? == u32::MAX {
                    if msg[0] == 91 && server.peer_in_use(Fields(&msg[5..]).number()?) {
                        return Err(Error::Protocol);
                    }
                    let closed = matches!(msg[0], 92 | 97);
                    a.dispatch(wire, msg).await?;
                    if closed {
                        for c in &mut server.channels {
                            c.wake();
                        }
                    }
                    continue;
                }
                if msg[0] == 90 {
                    let mut f = Fields(&msg[1..]);
                    f.string()?;
                    let peer = f.number()?;
                    if a.peer_in_use(peer) {
                        refuse_open(wire, peer, 1).await?;
                        continue;
                    }
                }
                if msg[0] == 98 {
                    let mut f = Fields(&msg[1..]);
                    let id = f.number()?;
                    let name = f.string()?;
                    if matches!(name, b"agent-req" | b"auth-agent-req@openssh.com") {
                        let want = f.byte()? != 0;
                        f.end()?;
                        let c = server
                            .channels
                            .iter_mut()
                            .find(|c| c.id == id)
                            .ok_or(Error::Protocol)?;
                        let accepted = c.phase == ServerPhase::Open
                            && !c.agent_permitted
                            && a.permit(wire, id, name).await;
                        c.agent_permitted |= accepted;
                        if want {
                            wire.send(&channel(if accepted { 99 } else { 100 }, c.peer))
                                .await?;
                        }
                        continue;
                    }
                }
            }
            server.dispatch(wire, msg).await?;
        }
        server.produce_one(wire, &mut cursor).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_packet_limits_follow_the_server_api() {
        let session = Config::interactive(1024);
        assert_eq!(session.server_output_packet(512), 512);
        assert_eq!(session.server_output_packet(8192), 8192);
        assert_eq!(session.server_output_packet(65536), PACKET);

        let exec = Config {
            interactive: false,
            ..session
        };
        assert_eq!(exec.server_output_packet(512), 512);
        assert_eq!(exec.server_output_packet(8192), 1024);
    }
}
