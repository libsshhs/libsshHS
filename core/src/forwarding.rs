//! One authenticated remote TCP listener and one bounded duplex channel per connection.
use crate::connection::{application_message, channel, refuse_open, tagged};
use crate::session::{Error, Kind, Result};
use crate::subsystem::{Stream, PACKET, WINDOW};
use crate::transport::Transport;
use crate::wire::{number, string, Fields};
use std::net::IpAddr;

#[path = "tunnel.rs"]
mod tunnel;
pub(crate) use tunnel::{run as routed, Route};

#[derive(Clone, Copy)]
pub(crate) struct Config {
    pub extra: Option<IpAddr>,
}

impl Config {
    fn allows(self, name: &[u8]) -> bool {
        if name == b"localhost" {
            return true;
        }
        std::str::from_utf8(name)
            .ok()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback() || Some(ip) == self.extra)
    }
}

struct Binding {
    name: Vec<u8>,
    port: u32,
}
#[derive(Default)]
struct Relay {
    routed: bool,
    route_open: Option<(Vec<u8>, bool)>,
    #[cfg(all(windows, feature = "windows-client-auth"))]
    socks5: Option<Route>,
    agent: Option<&'static [u8]>,
    binding: Option<Binding>,
    opening: bool,
    stream: Option<Stream>,
    sent_eof: bool,
    sent_close: bool,
    completed: bool,
}

pub(crate) struct ClientAgent(Relay);

impl Default for ClientAgent {
    fn default() -> Self {
        Self(Relay {
            routed: true,
            ..Default::default()
        })
    }
}

impl ClientAgent {
    pub(crate) async fn request(&self, wire: &mut Transport<'_>, peer: u32) -> Result<()> {
        let mut req = channel(98, peer);
        string(
            &mut req,
            if wire.extensions.agent {
                b"agent-req"
            } else {
                b"auth-agent-req@openssh.com"
            },
        );
        req.push(0);
        wire.send(&req).await
    }

    pub(crate) fn peer_in_use(&self, peer: u32) -> bool {
        self.0.stream.as_ref().is_some_and(|s| s.peer == peer)
    }

    pub(crate) async fn next(
        &mut self,
        wire: &mut Transport<'_>,
        session_peers: &[u32],
    ) -> Result<Vec<u8>> {
        loop {
            let Some(msg) = self.0.poll(wire).await? else {
                continue;
            };
            if msg[0] == 90 {
                let mut f = Fields(&msg[1..]);
                let name = f.string()?;
                let args = f.0;
                let peer = f.number()?;
                let expected = if wire.extensions.agent {
                    b"agent-connect".as_slice()
                } else {
                    b"auth-agent@openssh.com"
                };
                if session_peers.is_empty()
                    || name != expected
                    || self.0.stream.is_some()
                    || session_peers.contains(&peer)
                {
                    refuse_open(wire, peer, 1).await?;
                    continue;
                }
                let mut stream = Stream::new(&mut Fields(args))?;
                stream.local = self.0.local();
                if wire.agent_binding.is_empty()
                    || wire
                        .port
                        .ask(Kind::AgentPermit, wire.agent_binding.clone(), 1)
                        .await
                        != [1]
                {
                    refuse_open(wire, peer, 1).await?;
                    continue;
                }
                let mut ok = channel(91, peer);
                for n in [stream.local, WINDOW, PACKET] {
                    number(&mut ok, n);
                }
                wire.send(&ok).await?;
                self.0.stream = Some(stream);
                continue;
            }
            if (93..=100).contains(&msg[0]) && Fields(&msg[1..]).number()? == self.0.local() {
                self.0.message(wire, msg).await?;
                continue;
            }
            if let Some(msg) = application_message(wire, msg).await? {
                return Ok(msg);
            }
        }
    }
}

pub(super) struct ServerAgent(Relay);

impl ServerAgent {
    pub(super) fn new() -> Self {
        Self(Relay {
            routed: true,
            ..Default::default()
        })
    }
    pub(super) fn active(&self) -> bool {
        self.0.agent.is_some()
    }
    pub(super) fn peer_in_use(&self, peer: u32) -> bool {
        self.0.stream.as_ref().is_some_and(|s| s.peer == peer)
    }
    pub(super) async fn poll(&mut self, wire: &mut Transport<'_>) -> Result<Option<Vec<u8>>> {
        self.0.poll(wire).await
    }
    pub(super) async fn permit(&mut self, wire: &mut Transport<'_>, id: u32, name: &[u8]) -> bool {
        let channel = if name == b"agent-req" {
            b"agent-connect".as_slice()
        } else {
            b"auth-agent@openssh.com"
        };
        if self.0.agent.is_some_and(|prior| prior != channel) {
            return false;
        }
        if wire
            .port
            .channel(Kind::AgentPermit, id, name.to_vec(), 1)
            .await
            != [1]
        {
            return false;
        }
        self.0.agent = Some(channel);
        true
    }
    pub(super) async fn dispatch(&mut self, wire: &mut Transport<'_>, msg: Vec<u8>) -> Result<()> {
        self.0.message(wire, msg).await
    }
}

impl Relay {
    fn local(&self) -> u32 {
        if self.routed {
            u32::MAX
        } else {
            u32::from(self.agent.is_some())
        }
    }

    async fn global(
        &mut self,
        wire: &mut Transport<'_>,
        cfg: Config,
        allowed: bool,
        msg: &[u8],
    ) -> Result<()> {
        let mut f = Fields(&msg[1..]);
        let request = f.string()?;
        let want = f.byte()? != 0;
        let mut result = vec![82];
        if matches!(request, b"tcpip-forward" | b"cancel-tcpip-forward") {
            let args = f.0;
            let name = f.string()?;
            let port = f.number()?;
            f.end()?;
            if request == b"tcpip-forward"
                && allowed
                && self.binding.is_none()
                && cfg.allows(name)
                && port <= 65535
                && (want || port != 0)
            {
                let reply = wire.port.ask(Kind::ForwardListen, args.to_vec(), 4).await;
                if !reply.is_empty() {
                    let bound = Fields(&reply).number()?;
                    if !(1..=65535).contains(&bound) || (port != 0 && bound != port) {
                        return Err(Error::Invalid);
                    }
                    self.binding = Some(Binding {
                        name: name.to_vec(),
                        port: bound,
                    });
                    result[0] = 81;
                    if port == 0 {
                        number(&mut result, bound);
                    }
                }
            } else if request == b"cancel-tcpip-forward"
                && self
                    .binding
                    .as_ref()
                    .is_some_and(|b| b.name == name && b.port == port)
            {
                self.binding = None;
                wire.port.ask(Kind::ForwardCancel, Vec::new(), 0).await;
                result[0] = 81;
            }
        }
        if want {
            wire.send(&result).await?;
        }
        Ok(())
    }

    async fn poll(&mut self, wire: &mut Transport<'_>) -> Result<Option<Vec<u8>>> {
        if let Some(msg) = wire.buffered() {
            return Ok(Some(msg));
        }
        if wire.due() {
            return wire.receive_step().await;
        }
        let cap = self
            .stream
            .as_ref()
            .filter(|_| !self.sent_eof)
            .map_or(0, |s| s.send_credit.min(s.packet).min(PACKET));
        let accept = self.stream.is_none()
            && !self.opening
            && (self.binding.is_some() || self.agent.is_some() || self.route_open.is_some());
        if cap == 0 && !accept {
            return wire.receive_step().await;
        }
        let phase = if accept { 1 } else { 2 };
        let answer = wire
            .port
            .channel(
                Kind::ForwardWait,
                phase,
                cap.to_be_bytes().to_vec(),
                if accept { 64 } else { cap as usize + 1 },
            )
            .await;
        let mut f = Fields(&answer);
        match f.byte()? {
            1 => {
                f.end()?;
                return wire.receive_step().await;
            }
            2 if accept => {
                let mut open = if let Some((packet, _)) = &self.route_open {
                    packet.clone()
                } else {
                    let mut packet = tagged(90, self.agent.unwrap_or(b"forwarded-tcpip"));
                    for n in [self.local(), WINDOW, PACKET] {
                        number(&mut packet, n);
                    }
                    packet
                };
                let tcp_origin = self
                    .route_open
                    .as_ref()
                    .map_or(self.agent.is_none(), |(_, tcp)| *tcp);
                if tcp_origin {
                    let origin = f.string()?;
                    let port = f.number()?;
                    if std::str::from_utf8(origin)
                        .ok()
                        .and_then(|s| s.parse::<IpAddr>().ok())
                        .is_none()
                        || !(1..=65535).contains(&port)
                    {
                        return Err(Error::Invalid);
                    }
                    if self.route_open.is_none() {
                        let binding = self.binding.as_ref().ok_or(Error::Invalid)?;
                        string(&mut open, &binding.name);
                        number(&mut open, binding.port);
                    }
                    #[cfg(all(windows, feature = "windows-client-auth"))]
                    if let Some(route) = &self.socks5 {
                        f.end()?;
                        let ip = std::str::from_utf8(origin)
                            .ok()
                            .and_then(|s| s.parse::<IpAddr>().ok());
                        if !route.accepting() || !ip.is_some_and(|ip| ip.is_loopback()) {
                            self.finish(wire).await;
                            return Ok(None);
                        }
                        let Some(endpoint) = crate::windows_socks::negotiate(&wire.port).await
                        else {
                            self.finish(wire).await;
                            return Ok(None);
                        };
                        if !route.accepting() {
                            crate::windows_socks::result(&wire.port, 2).await;
                            self.finish(wire).await;
                            return Ok(None);
                        }
                        open.extend(endpoint);
                    }
                    string(&mut open, origin);
                    number(&mut open, port);
                }
                f.end()?;
                self.opening = true;
                wire.send(&open).await?;
            }
            3 if cap > 0 && !f.0.is_empty() && f.0.len() <= cap as usize => {
                let stream = self.stream.as_mut().ok_or(Error::Invalid)?;
                let mut data = channel(94, stream.peer);
                string(&mut data, f.0);
                stream.send_credit -= f.0.len() as u32;
                wire.send(&data).await?;
            }
            4 if cap > 0 => {
                f.end()?;
                self.sent_eof = true;
                let stream = self.stream.as_ref().ok_or(Error::Invalid)?;
                wire.send(&channel(96, stream.peer)).await?;
                if stream.eof {
                    wire.send(&channel(97, stream.peer)).await?;
                    self.sent_close = true;
                }
            }
            _ => return Err(Error::Invalid),
        }
        Ok(None)
    }

    async fn finish(&mut self, wire: &mut Transport<'_>) {
        wire.port.ask(Kind::ForwardClose, Vec::new(), 0).await;
        self.stream = None;
        self.opening = false;
        self.sent_close = false;
        self.sent_eof = false;
    }

    async fn message(&mut self, wire: &mut Transport<'_>, msg: Vec<u8>) -> Result<()> {
        if msg[0] == 90 {
            let mut f = Fields(&msg[1..]);
            f.string()?;
            return refuse_open(wire, f.number()?, 1).await;
        }
        let Some(msg) = application_message(wire, msg).await? else {
            return Ok(());
        };
        if self.opening {
            let mut f = Fields(&msg);
            let kind = f.byte()?;
            let local = self.local();
            if f.number()? != local {
                return Err(Error::Protocol);
            }
            if kind == 92 {
                let _reason = f.number()?;
                f.string()?;
                f.string()?;
                f.end()?;
                #[cfg(all(windows, feature = "windows-client-auth"))]
                if self.socks5.is_some() {
                    let code = match _reason {
                        1 => 2,
                        2 => 5,
                        _ => 1,
                    };
                    crate::windows_socks::result(&wire.port, code).await;
                }
                self.finish(wire).await;
                return Ok(());
            }
            if kind != 91 {
                return Err(Error::Protocol);
            }
            let mut stream = Stream::new(&mut f)?;
            #[cfg(all(windows, feature = "windows-client-auth"))]
            if self.socks5.is_some() {
                f.end()?;
                crate::windows_socks::result(&wire.port, 0).await;
            }
            stream.local = local;
            self.stream = Some(stream);
            self.opening = false;
            self.completed = true;
            return Ok(());
        }
        let stream = self.stream.as_mut().ok_or(Error::Protocol)?;
        let had_eof = stream.eof;
        stream.dispatch(wire, &msg).await?;
        if !stream.incoming.is_empty() {
            let bytes = stream.incoming.drain(..).collect();
            wire.port.ask(Kind::ForwardData, bytes, 0).await;
            stream.replenish(wire).await?;
        }
        if stream.closed {
            if !self.sent_close {
                wire.send(&channel(97, stream.peer)).await?;
            }
            self.finish(wire).await;
        } else if stream.eof && !had_eof {
            wire.port.ask(Kind::ForwardEof, Vec::new(), 0).await;
            if self.sent_eof && !self.sent_close {
                wire.send(&channel(97, stream.peer)).await?;
                self.sent_close = true;
            }
        }
        Ok(())
    }
}

pub(crate) async fn serve_agent(
    wire: &mut Transport<'_>,
    name: &'static [u8],
    peer: u32,
    window: &mut u32,
    command: &[u8],
) -> Result<()> {
    let mut relay = Relay {
        agent: Some(name),
        ..Relay::default()
    };
    wire.grant(WINDOW as usize);
    wire.port.ask(Kind::AgentStart, command.to_vec(), 0).await;
    loop {
        let Some(msg) = relay.poll(wire).await? else {
            continue;
        };
        if matches!(msg[0], 93 | 96 | 97) && Fields(&msg[1..]).number()? == 0 {
            crate::connection::channel_control(wire, peer, window, &msg).await?;
            continue;
        }
        let closing = matches!(msg[0], 92 | 97);
        relay.message(wire, msg).await?;
        if closing {
            return if relay.completed {
                Ok(())
            } else {
                Err(Error::Service)
            };
        }
    }
}

pub(crate) async fn server(wire: &mut Transport<'_>, cfg: Config, allowed: bool) -> Result<u32> {
    let mut relay = Relay::default();
    wire.grant(WINDOW as usize);
    loop {
        let Some(msg) = relay.poll(wire).await? else {
            continue;
        };
        if msg[0] == 80 {
            relay.global(wire, cfg, allowed, &msg).await?;
        } else if msg[0] == 1 && relay.completed && !relay.opening && relay.stream.is_none() {
            return Ok(0);
        } else {
            relay.message(wire, msg).await?;
        }
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn bind_addresses_require_an_explicit_numeric_exception() {
        let default = Config { extra: None };
        for address in [b"127.0.0.1".as_slice(), b"::1", b"localhost"] {
            assert!(default.allows(address));
        }
        for address in [b"0.0.0.0".as_slice(), b"::", b"", b"192.0.2.1"] {
            assert!(!default.allows(address));
        }
        let custom = Config {
            extra: Some("192.0.2.1".parse().unwrap()),
        };
        assert!(custom.allows(b"192.0.2.1"));
        assert!(!custom.allows(b"192.0.2.2"));
    }
}
