use super::*;
use crate::multiplex;
use std::cell::Cell;
use std::rc::Rc;

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Idle,
    Active,
    Cancel,
    Cancelling,
    Done,
}

/// One application-selected destination or listening endpoint per authenticated transport.
#[derive(Clone)]
pub(crate) struct Route {
    kind: u32,
    name: Vec<u8>,
    port: u32,
    phase: Rc<Cell<Phase>>,
}

impl Route {
    pub(crate) fn new(kind: u32, name: &[u8], port: u32) -> Result<Self> {
        let valid = match kind {
            1 | 2 => {
                (port != 0 || kind == 2)
                    && port <= 65535
                    && (name == b"localhost"
                        || std::str::from_utf8(name)
                            .ok()
                            .and_then(|n| n.parse::<IpAddr>().ok())
                            .is_some())
            }
            3 | 4 => {
                port == 0
                    && name.starts_with(b"/")
                    && name.len() <= 1024
                    && !name.contains(&0)
                    && !name[1..]
                        .split(|c| *c == b'/')
                        .any(|p| p.is_empty() || p == b"." || p == b"..")
            }
            _ => false,
        };
        if !valid {
            return Err(Error::Invalid);
        }
        Ok(Self {
            kind,
            name: name.to_vec(),
            port,
            phase: Rc::new(Cell::new(Phase::Idle)),
        })
    }

    #[cfg(all(windows, feature = "windows-client-auth"))]
    pub(crate) fn socks5() -> Self {
        Self {
            kind: 5,
            name: Vec::new(),
            port: 0,
            phase: Rc::new(Cell::new(Phase::Idle)),
        }
    }

    #[cfg(all(windows, feature = "windows-client-auth"))]
    pub(super) fn accepting(&self) -> bool {
        self.phase.get() == Phase::Active
    }

    pub(crate) fn cancel(&self) -> Result<()> {
        if self.phase.get() != Phase::Active {
            return Err(Error::Invalid);
        }
        self.phase.set(Phase::Cancel);
        Ok(())
    }

    fn tcp(&self) -> bool {
        self.kind <= 2 || self.kind == 5
    }
    fn remote(&self) -> bool {
        matches!(self.kind, 2 | 4)
    }
    fn channel_name(&self) -> &'static [u8] {
        match self.kind {
            1 | 5 => b"direct-tcpip",
            2 => b"forwarded-tcpip",
            3 => b"direct-streamlocal@openssh.com",
            _ => b"forwarded-streamlocal@openssh.com",
        }
    }
    fn global_name(&self, cancel: bool) -> &'static [u8] {
        match (self.tcp(), cancel) {
            (true, false) => b"tcpip-forward",
            (true, true) => b"cancel-tcpip-forward",
            (false, false) => b"streamlocal-forward@openssh.com",
            (false, true) => b"cancel-streamlocal-forward@openssh.com",
        }
    }
    fn endpoint(&self, port: u32) -> Vec<u8> {
        let mut data = Vec::new();
        if self.kind == 5 {
            return data;
        }
        string(&mut data, &self.name);
        if self.tcp() {
            number(&mut data, port);
        }
        data
    }
    fn global(&self, port: u32, cancel: bool) -> Vec<u8> {
        let mut msg = tagged(80, self.global_name(cancel));
        msg.push(1);
        msg.extend(self.endpoint(port));
        msg
    }
    fn open(&self, port: u32) -> (Vec<u8>, bool) {
        let mut msg = tagged(90, self.channel_name());
        for n in [u32::MAX, WINDOW, PACKET] {
            number(&mut msg, n);
        }
        msg.extend(self.endpoint(port));
        if !self.tcp() {
            string(&mut msg, b"");
            if !self.remote() {
                number(&mut msg, 0);
            }
        }
        (msg, self.tcp())
    }

    async fn accept(
        &self,
        wire: &mut Transport<'_>,
        relay: &mut Relay,
        mut f: Fields<'_>,
        bound: u32,
        permitted: bool,
        occupied: bool,
    ) -> Result<()> {
        let name = f.string()?;
        let header = f.take(12)?;
        let mut stream = Stream::new(&mut Fields(header))?;
        if !permitted
            || occupied
            || name != self.channel_name()
            || relay.opening
            || relay.stream.is_some()
        {
            return refuse_open(wire, stream.peer, 1).await;
        }
        let endpoint = f.string()?;
        let port = if self.tcp() {
            let port = f.number()?;
            if f.string()?.len() > 255 || f.number()? > 65535 {
                return Err(Error::Protocol);
            }
            port
        } else {
            f.string()?;
            if !self.remote() {
                f.number()?;
            }
            0
        };
        f.end()?;
        if endpoint != self.name
            || port != bound
            || wire
                .port
                .channel(Kind::ForwardConnect, self.kind, self.endpoint(bound), 1)
                .await
                != [1]
        {
            return refuse_open(wire, stream.peer, 1).await;
        }
        let mut msg = channel(91, stream.peer);
        for n in [relay.local(), WINDOW, PACKET] {
            number(&mut msg, n);
        }
        wire.send(&msg).await?;
        stream.local = relay.local();
        relay.stream = Some(stream);
        relay.completed = true;
        Ok(())
    }

    async fn server_global(
        &self,
        wire: &mut Transport<'_>,
        relay: &mut Relay,
        msg: &[u8],
        bound: &mut u32,
        allowed: bool,
    ) -> Result<()> {
        let mut f = Fields(&msg[1..]);
        let request = f.string()?;
        let want = f.byte()? != 0;
        let cancel = request == self.global_name(true);
        let mut reply = vec![82];
        if self.remote() && (cancel || request == self.global_name(false)) {
            let name = f.string()?;
            let port = if self.tcp() { f.number()? } else { 0 };
            f.end()?;
            if name == self.name && cancel && relay.route_open.is_some() && port == *bound {
                relay.route_open = None;
                wire.port.ask(Kind::ForwardCancel, Vec::new(), 0).await;
                reply[0] = 81;
            } else if allowed
                && !cancel
                && relay.route_open.is_none()
                && name == self.name
                && port == self.port
                && (want || !self.tcp() || port != 0)
            {
                let result = wire
                    .port
                    .channel(
                        Kind::ForwardBindEndpoint,
                        self.kind,
                        self.endpoint(port),
                        if self.tcp() { 4 } else { 1 },
                    )
                    .await;
                if !result.is_empty() {
                    if self.tcp() {
                        *bound = Fields(&result).number()?;
                        if !(1..=65535).contains(bound) || (port != 0 && port != *bound) {
                            return Err(Error::Invalid);
                        }
                    } else if result != [1] {
                        return Err(Error::Invalid);
                    }
                    relay.route_open = Some(self.open(*bound));
                    reply[0] = 81;
                    if self.tcp() && port == 0 {
                        number(&mut reply, *bound);
                    }
                }
            }
        }
        if want {
            wire.send(&reply).await?;
        }
        Ok(())
    }
}

pub(crate) async fn run(
    wire: &mut Transport<'_>,
    route: &Route,
    server: bool,
    allowed: bool,
    cfg: Option<&multiplex::Config>,
    forced: Option<&[u8]>,
    permit_pty: bool,
) -> Result<u32> {
    let mut relay = Relay {
        routed: true,
        #[cfg(all(windows, feature = "windows-client-auth"))]
        socks5: (!server && route.kind == 5).then(|| route.clone()),
        ..Default::default()
    };
    let mut sessions = cfg.map(|c| multiplex::Server::with_config(c, forced, permit_pty));
    let mut cursor = 0;
    wire.grant(WINDOW as usize + cfg.map_or(0, |c| multiplex::MAX_CHANNELS * c.window as usize));
    let mut bound = route.port;
    if !server {
        if route.remote() {
            wire.send(&route.global(bound, false)).await?;
            let reply = crate::connection::next(wire).await?;
            let mut f = Fields(&reply);
            if f.byte()? != 81 {
                return Err(Error::Service);
            }
            if route.tcp() && bound == 0 {
                bound = f.number()?;
                if !(1..=65535).contains(&bound) {
                    return Err(Error::Protocol);
                }
            }
            f.end()?;
        } else {
            relay.route_open = Some(route.open(bound));
        }
        route.phase.set(Phase::Active);
        wire.port
            .channel(Kind::ForwardBound, route.kind, route.endpoint(bound), 0)
            .await;
    }
    loop {
        if !server && route.phase.get() == Phase::Cancel {
            if route.remote() {
                wire.send(&route.global(bound, true)).await?;
                route.phase.set(Phase::Cancelling);
            } else {
                relay.route_open = None;
                wire.port.ask(Kind::ForwardCancel, Vec::new(), 0).await;
                route.phase.set(Phase::Done);
            }
        }
        if !server && route.phase.get() == Phase::Done && !relay.opening && relay.stream.is_none() {
            wire.shutdown(b"Forwarding complete").await;
            return Ok(0);
        }
        if let Some(s) = &mut sessions {
            if s.produce_one(wire, &mut cursor).await? {
                wire.poll_input().await?;
                if !wire.has_buffered() {
                    continue;
                }
            }
        }
        let Some(msg) = relay.poll(wire).await? else {
            continue;
        };
        if msg[0] == 1 {
            return Ok(0);
        }
        if server && msg[0] == 80 {
            route
                .server_global(wire, &mut relay, &msg, &mut bound, allowed)
                .await?;
        } else if !server && route.phase.get() == Phase::Cancelling && matches!(msg[0], 81 | 82) {
            if msg != [81] {
                return Err(Error::Service);
            }
            route.phase.set(Phase::Done);
        } else if msg[0] == 90 {
            let mut f = Fields(&msg[1..]);
            let name = f.string()?;
            let peer = f.number()?;
            let occupied = sessions.as_ref().is_some_and(|s| s.peer_in_use(peer))
                || relay.stream.as_ref().is_some_and(|s| s.peer == peer);
            if let Some(handler) = sessions
                .as_mut()
                .filter(|_| server && name == b"session" && !occupied)
            {
                handler.dispatch(wire, msg).await?;
            } else {
                let permitted = allowed
                    && (server != route.remote())
                    && (server || route.phase.get() == Phase::Active);
                route
                    .accept(
                        wire,
                        &mut relay,
                        Fields(&msg[1..]),
                        bound,
                        permitted,
                        occupied,
                    )
                    .await?;
            }
        } else if server
            && (93..=100).contains(&msg[0])
            && Fields(&msg[1..]).number()? != relay.local()
        {
            sessions
                .as_mut()
                .ok_or(Error::Protocol)?
                .dispatch(wire, msg)
                .await?;
        } else {
            relay.message(wire, msg).await?;
        }
    }
}
