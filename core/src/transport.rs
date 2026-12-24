use crate::certificate::ED25519_CERT;
use crate::kex::{exchange_hash, server_reply, ClientKey};
use crate::packet::{PacketReader, MAX_WIRE_SIZE};
use crate::profile::{offer_for_host, select_for_host, Info, HOST};
use crate::session::{Error, Kind, Port, Result, Settings};
use crate::traffic::{Traffic, TAG};
use crate::wire::{key_blob, number, string, Fields};
use openssl::pkey::{Id, PKey};
use openssl::rand::rand_bytes;
use openssl::sign::Verifier;
use std::collections::VecDeque;
use std::time::{Duration, Instant};
const MAX_KEY_AGE: Duration = Duration::from_secs(3600);
const IDENT_TEXT: &[u8] = concat!("SSH-2.0-HotStone_", env!("CARGO_PKG_VERSION")).as_bytes();
const IDENT: &[u8] = &ident();
// RFC 4253 section 4.2 reserves the minus sign inside softwareversion.
const fn ident() -> [u8; IDENT_TEXT.len()] {
    let mut out = [0; IDENT_TEXT.len()];
    let mut i = 0;
    while i < out.len() {
        out[i] = if i >= "SSH-2.0-".len() && IDENT_TEXT[i] == b'-' {
            b'_'
        } else {
            IDENT_TEXT[i]
        };
        i += 1;
    }
    out
}
// A data message of one byte on the wire format used here takes at most 14 bytes
// (extended data), plus the queue's length prefix. A peer that fills all credit with
// one-byte messages during a key exchange therefore fits into QUEUE_PER_CREDIT bytes
// per granted byte. The base covers control messages and a peer without any credit.
const QUEUE_BASE: usize = 1 << 20;
const QUEUE_PER_CREDIT: usize = 18;
// Below this level the writing server keeps polling for input. Above it, the bytes
// stay in the host's transport and exert backpressure.
const POLL_BACKLOG: usize = 64 * 1024;

/// Messages in wire order, stored contiguously so that tiny ones need no heap block each.
#[derive(Default)]
struct Queue {
    bytes: VecDeque<u8>,
    limit: usize,
}
impl Drop for Queue {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        let (a, b) = self.bytes.as_mut_slices();
        a.zeroize();
        b.zeroize();
    }
}
impl Queue {
    fn push(&mut self, msg: &[u8]) -> Result<()> {
        let limit = self.limit.max(QUEUE_BASE);
        if self.bytes.len() + 4 + msg.len() > limit {
            return Err(Error::Protocol);
        }
        self.bytes.extend((msg.len() as u32).to_be_bytes());
        self.bytes.extend(msg);
        Ok(())
    }
    fn pop(&mut self) -> Option<Vec<u8>> {
        if self.bytes.is_empty() {
            return None;
        }
        let mut size = [0; 4];
        for b in &mut size {
            *b = self.bytes.pop_front()?;
        }
        let n = u32::from_be_bytes(size) as usize;
        let message = self.bytes.iter().take(n).copied().collect();
        for byte in self.bytes.iter_mut().take(n) {
            zeroize::Zeroize::zeroize(byte);
        }
        self.bytes.drain(..n);
        Some(message)
    }
}

/// The inbound packet under assembly. It survives returns to the channel scheduler.
#[derive(Default)]
struct Partial {
    bytes: zeroize::Zeroizing<Vec<u8>>,
    total: usize,
}
pub struct Transport<'a> {
    pub port: Port,
    pub(crate) authenticated_port_forwarding: Option<bool>,
    cfg: &'a Settings,
    server: bool,
    peer_id: Vec<u8>,
    id: Vec<u8>,
    strict: bool,
    tx: Option<Traffic>,
    rx: Option<Traffic>,
    tx_seq: u32,
    rx_seq: u32,
    tx_bytes: u64,
    rx_bytes: u64,
    keys_installed: Option<Instant>,
    pending: Queue,
    partial: Partial,
    host_pin: Option<Vec<u8>>,
    pub(crate) agent_binding: Vec<u8>,
    pub(crate) extensions: crate::extensions::Extensions,
    first_after_keys: bool,
    before_success: bool,
    client_authenticated: bool,
    advertised_ping: bool,
    /// The client is authenticated: refuse channels the server tries to open.
    pub(crate) refuse_channels: bool,
    /// Both NEWKEYS of the initial exchange are done. The session id exists earlier.
    established: bool,
    mac_failed: bool,
    preauth_rekeys: u8,
    preauth_auxiliary: u8,
    disconnected: bool,
    /// Sent before the next own packet with this tag.
    #[cfg(test)]
    inject: Option<(u8, Vec<u8>)>,
}
impl<'a> Transport<'a> {
    pub fn new(port: Port, cfg: &'a Settings, server: bool) -> Self {
        Self {
            port,
            authenticated_port_forwarding: None,
            cfg,
            server,
            peer_id: Vec::new(),
            id: Vec::new(),
            strict: false,
            tx: None,
            rx: None,
            tx_seq: 0,
            rx_seq: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            keys_installed: None,
            pending: Queue::default(),
            partial: Partial::default(),
            host_pin: None,
            agent_binding: Vec::new(),
            extensions: Default::default(),
            first_after_keys: false,
            before_success: false,
            client_authenticated: false,
            advertised_ping: false,
            refuse_channels: false,
            established: false,
            mac_failed: false,
            preauth_rekeys: 2,
            preauth_auxiliary: 64,
            disconnected: false,
            #[cfg(test)]
            inject: None,
        }
    }
    async fn write_packet(&mut self, payload: &[u8]) -> Result<()> {
        #[cfg(test)]
        if self.inject.as_ref().is_some_and(|i| i.0 == payload[0]) {
            let (_, extra) = self.inject.take().unwrap();
            Box::pin(self.write_packet(&extra)).await?;
        }
        if payload.is_empty() || payload.len() > MAX_WIRE_SIZE - 40 {
            return Err(Error::Protocol);
        }
        let (block, prefix) = self.tx.as_ref().map_or((8, 4), |t| (t.cipher.block(), 0));
        let mut pad = block - (prefix + 1 + payload.len()) % block;
        if pad < 4 {
            pad += block
        }
        let mut body = zeroize::Zeroizing::new(Vec::with_capacity(1 + payload.len() + pad));
        body.push(pad as u8);
        body.extend_from_slice(payload);
        body.resize(1 + payload.len() + pad, 0);
        rand_bytes(&mut body[1 + payload.len()..])?;
        let packet = match self.tx.as_mut() {
            Some(t) => t.seal(self.tx_seq, &body)?,
            None => {
                let mut buf = (body.len() as u32).to_be_bytes().to_vec();
                buf.extend_from_slice(&body);
                buf
            }
        };
        self.tx_bytes += packet.len() as u64;
        self.tx_seq = self.tx_seq.wrapping_add(1);
        self.port.write(packet).await;
        Ok(())
    }
    /// Bytes of receive credit this side grants in total. Bounds the message queue.
    pub(crate) fn grant(&mut self, credit: usize) {
        self.pending.limit = QUEUE_BASE + QUEUE_PER_CREDIT * credit;
    }
    async fn read_packet(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(msg) = self.read_step().await? {
                return Ok(msg);
            }
        }
    }
    // Ask for transport bytes at most once. An incomplete packet returns None, so that
    // a scheduler can serve other channels until the host reports more input.
    async fn read_step(&mut self) -> Result<Option<Vec<u8>>> {
        let wanted = match self.partial.total {
            0 => 4,
            total => total,
        };
        let more = self
            .port
            .ask(Kind::Read, Vec::new(), wanted - self.partial.bytes.len())
            .await;
        self.partial.bytes.extend_from_slice(&more);
        if self.partial.bytes.len() < wanted {
            return Ok(None);
        }
        if self.partial.total == 0 {
            let h: [u8; 4] = self.partial.bytes[..]
                .try_into()
                .map_err(|_| Error::Protocol)?;
            self.partial.total = if let Some(t) = self.rx.as_ref() {
                let size = u32::from_be_bytes(t.header(self.rx_seq, h)?) as usize;
                let block = t.cipher.block();
                if !(block..=MAX_WIRE_SIZE - 4 - TAG).contains(&size) || !size.is_multiple_of(block)
                {
                    self.mac_failed = true;
                    return Err(Error::Crypto);
                }
                4 + size + TAG
            } else {
                PacketReader::default()
                    .read(&h)
                    .map_err(|_| Error::Protocol)?;
                4 + u32::from_be_bytes(h) as usize
            };
            return Ok(None);
        }
        let packet = std::mem::take(&mut self.partial).bytes;
        let payload = if let Some(t) = self.rx.as_mut() {
            let size = packet.len() - 4 - TAG;
            let (header, data) = packet.split_at(4);
            let (ct, tag) = data.split_at(size);
            let clear = match t.open(self.rx_seq, header, ct, tag) {
                Ok(clear) => zeroize::Zeroizing::new(clear),
                Err(error) => {
                    self.mac_failed = true;
                    return Err(error);
                }
            };
            let pad = usize::from(clear[0]);
            if pad < 4 || pad + 1 >= size {
                return Err(Error::Protocol);
            }
            self.rx_bytes += (size + 4 + TAG) as u64;
            clear[1..size - pad].to_vec()
        } else {
            let mut reader = PacketReader::default();
            let (_, data) = reader.read(&packet).map_err(|_| Error::Protocol)?;
            data.ok_or(Error::Protocol)?.to_vec()
        };
        self.rx_seq = self.rx_seq.wrapping_add(1);
        let first = std::mem::take(&mut self.first_after_keys);
        if std::mem::take(&mut self.before_success) && payload[0] != 52 {
            return Err(Error::Protocol);
        }
        if payload[0] == 7 {
            if self.server || !self.established || self.client_authenticated {
                return Err(Error::Protocol);
            }
            self.extensions = crate::extensions::Extensions::parse(&payload[1..])?;
            self.before_success = !first;
            return Ok(None);
        }
        if self.server && self.authenticated_port_forwarding.is_none() {
            let budget = match payload[0] {
                192 if self.advertised_ping && self.preauth_auxiliary > 0 => {
                    self.preauth_auxiliary -= 1;
                    return Ok(None);
                }
                80..=255 => return Err(Error::Protocol),
                20 if self.established => Some(&mut self.preauth_rekeys),
                2..=4 => Some(&mut self.preauth_auxiliary),
                _ => None,
            };
            if let Some(left) = budget {
                *left = left.checked_sub(1).ok_or(Error::Protocol)?;
            }
        }
        Ok(Some(payload))
    }
    pub(crate) fn authenticated_client(&mut self) {
        self.client_authenticated = true;
        self.cfg.ping.borrow_mut().available = self.extensions.ping;
    }

    async fn transmit_ping(&mut self) -> Result<()> {
        let msg = self.cfg.ping.borrow_mut().outbound();
        if let Some(msg) = msg {
            self.write_packet(&msg).await?;
        }
        Ok(())
    }

    pub(crate) async fn ping_message(&mut self, msg: &[u8]) -> Result<()> {
        let mut f = Fields(&msg[1..]);
        let data = f.string()?;
        f.end()?;
        if data.len() > crate::extensions::MAX_PING {
            return Err(Error::Protocol);
        }
        match msg[0] {
            192 if self.advertised_ping && self.authenticated_port_forwarding.is_some() => {
                let mut reply = msg.to_vec();
                reply[0] = 193;
                self.send(&reply).await
            }
            193 if self.client_authenticated => {
                self.cfg.ping.borrow_mut().complete(data)?;
                self.port.ask(Kind::TransportPong, data.to_vec(), 0).await;
                Ok(())
            }
            _ => Err(Error::Protocol),
        }
    }
    pub(crate) fn due(&self) -> bool {
        self.cfg.rekey_requested.get()
            || self.tx_bytes.max(self.rx_bytes) >= self.cfg.policy.rekey_bytes
            || self
                .keys_installed
                .is_some_and(|start| start.elapsed() >= MAX_KEY_AGE)
    }
    pub async fn send(&mut self, msg: &[u8]) -> Result<()> {
        if self.due() {
            self.exchange(None).await?
        }
        self.transmit_ping().await?;
        self.write_packet(msg).await
    }
    pub async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(msg) = self.receive_step().await? {
                return Ok(msg);
            }
        }
    }
    // Return to the channel scheduler after a rekey, even if no user data followed it.
    pub(crate) async fn receive_step(&mut self) -> Result<Option<Vec<u8>>> {
        if let Some(msg) = self.pending.pop() {
            return Ok(Some(msg));
        }
        if self.due() {
            self.exchange(None).await?;
            return Ok(None);
        }
        self.transmit_ping().await?;
        let Some(msg) = self.read_step().await? else {
            return Ok(None);
        };
        if msg[0] == 20 {
            self.exchange(Some(msg)).await?;
        } else if self
            .keys_installed
            .is_some_and(|start| start.elapsed() >= MAX_KEY_AGE)
        {
            // A host read can have been pending for an hour. Rekey before delivery.
            self.pending.push(&msg)?;
            self.exchange(None).await?;
        } else {
            return Ok(Some(msg));
        }
        Ok(None)
    }
    // Let a writing server service inbound KEXINIT while channel data is flowing.
    // Application messages retain their wire order until the channel consumes them.
    pub fn buffered(&mut self) -> Option<Vec<u8>> {
        self.pending.pop()
    }
    pub(crate) fn has_buffered(&self) -> bool {
        !self.pending.bytes.is_empty()
    }
    pub async fn poll_input(&mut self) -> Result<()> {
        if !self.cfg.poll_input {
            return Ok(());
        }
        for _ in 0..64 {
            if self.pending.bytes.len() >= POLL_BACKLOG
                || self
                    .port
                    .ask(Kind::PollInput, Vec::new(), 1)
                    .await
                    .is_empty()
            {
                break;
            }
            let Some(msg) = self.read_step().await? else {
                continue;
            };
            match msg[0] {
                1 => return Err(Error::Closed),
                2 | 4 => (),
                20 => self.exchange(Some(msg)).await?,
                _ => self.pending.push(&msg)?,
            }
        }
        Ok(())
    }
    async fn identification(&self, server: bool) -> Result<Vec<u8>> {
        self.port.write([IDENT, b"\r\n"].concat()).await;
        for _ in 0..16 {
            let mut line = Vec::new();
            for _ in 0..255 {
                let b = self.port.read_byte().await;
                if b == b'\n' {
                    break;
                }
                if b == 0 {
                    return Err(Error::Protocol);
                }
                line.push(b);
            }
            if line.len() == 255 {
                return Err(Error::Protocol);
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if line.starts_with(b"SSH-2.0-") && line.len() > 8 {
                return Ok(line);
            }
            // RFC 4253 section 5.1: such a server also speaks SSH 2.
            if !server && line.starts_with(b"SSH-1.99-") && line.len() > 9 {
                return Ok(line);
            }
            if server || line.starts_with(b"SSH-") {
                return Err(Error::Protocol);
            }
        }
        Err(Error::Protocol)
    }

    pub async fn handshake(&mut self) -> Result<Vec<u8>> {
        self.peer_id = self.identification(self.server).await?;
        self.exchange(None).await?;
        Ok(self.id.clone())
    }
    // Outside the initial exchange a peer may interleave ancillary messages.
    fn ancillary(&self, tag: u8) -> bool {
        match tag {
            2 | 4 => self.established || !self.strict,
            3 => self.established,
            _ => false,
        }
    }
    async fn expect(&mut self, tag: u8) -> Result<Vec<u8>> {
        let mut skipped = 0;
        loop {
            let msg = self.read_packet().await?;
            if msg[0] == tag {
                return Ok(msg);
            }
            if msg[0] == 1 {
                return Err(Error::Closed);
            }
            if !self.ancillary(msg[0]) || skipped == 64 {
                return Err(Error::Protocol);
            }
            skipped += 1;
        }
    }
    async fn exchange(&mut self, received: Option<Vec<u8>>) -> Result<()> {
        let result = self.exchange_inner(received).await;
        if let Err(reason @ (Error::Protocol | Error::Algorithms | Error::Crypto)) = result {
            self.disconnect(reason, 3, b"Key exchange failed").await;
        }
        result
    }
    // Best effort: the host may already have lost its transport. Stopping the session
    // while this message is pending still reports the original reason.
    async fn disconnect(&mut self, error: Error, code: u32, text: &[u8]) {
        if std::mem::replace(&mut self.disconnected, true) {
            return;
        }
        self.port.closing(error);
        let mut msg = vec![1];
        number(&mut msg, code);
        string(&mut msg, text);
        string(&mut msg, b"");
        let _ = self.write_packet(&msg).await;
    }
    pub(crate) async fn shutdown(&mut self, message: &[u8]) {
        self.disconnect(Error::Closed, 11, message).await;
    }

    /// Tell the peer why this side ends an established transport.
    pub(crate) async fn close_for(&mut self, error: Error) {
        if !self.established {
            return;
        }
        let (code, text): (u32, &[u8]) = match error {
            Error::Protocol => (2, b"Protocol error"),
            Error::Crypto if self.mac_failed => (5, b"Corrupted packet"),
            Error::UnknownHost | Error::ChangedHost | Error::Certificate => {
                (9, b"Host key not verifiable")
            }
            Error::Auth if self.server => (14, b"No more authentication methods available"),
            _ => return,
        };
        self.disconnect(error, code, text).await;
    }
    async fn verify_host(
        &mut self,
        initial: bool,
        _algorithm: &[u8],
        host: Vec<u8>,
        signature: Vec<u8>,
        h: &[u8],
    ) -> Result<()> {
        #[cfg(all(windows, feature = "windows-client-auth"))]
        if let Some(rsa) = &self.cfg.win_keys.host {
            rsa.verify(_algorithm, &host, h, &signature)?;
            if initial {
                self.port.ask(Kind::Trust, host, 0).await;
            }
            return Ok(());
        }
        let public = if let Some(authority) = &self.cfg.host_authority {
            authority.verify_host(&host, &self.cfg.revoked_certificates)?
        } else {
            let mut hk = Fields(&host);
            hk.expect(HOST)?;
            let key = hk.string()?;
            hk.end()?;
            key
        };
        let mut f = Fields(&signature);
        f.expect(HOST)?;
        let sig = f.string()?;
        f.end()?;
        verify(public, h, sig)?;
        if initial && self.cfg.agent_forward {
            let mut binding = vec![27]; // SSH_AGENTC_EXTENSION, PROTOCOL.agent.
            string(&mut binding, b"session-bind@openssh.com");
            string(&mut binding, &host);
            string(&mut binding, h);
            string(&mut binding, &signature);
            binding.push(1); // Forwarded connection.
            self.agent_binding = binding;
        }
        if self.cfg.host_authority.is_some() && !initial {
            // The application approved this certificate. A rekey may not replace it.
            if self.host_pin.as_deref() != Some(&host) {
                return Err(Error::ChangedHost);
            }
        } else if self.cfg.host_authority.is_some() {
            self.host_pin = Some(host.clone());
            if self.port.ask(Kind::HostCertificate, host, 1).await != [1] {
                return Err(Error::Certificate);
            }
        } else if !self.cfg.host_known {
            return Err(Error::UnknownHost);
        } else if public != self.cfg.host_key {
            return Err(Error::ChangedHost);
        } else if initial {
            self.port.ask(Kind::Trust, public.to_vec(), 0).await;
        }
        Ok(())
    }

    async fn exchange_inner(&mut self, received: Option<Vec<u8>>) -> Result<()> {
        let initial = self.id.is_empty();
        let host_algorithm = if self.cfg.host_authority.is_some() {
            ED25519_CERT
        } else {
            HOST
        };
        #[cfg(all(windows, feature = "windows-client-auth"))]
        let host_algorithm = if self.cfg.win_keys.host.is_some() {
            crate::windows_keys::HOST_OFFER
        } else {
            host_algorithm
        };
        let mut policy = self.cfg.policy;
        if !initial && !self.strict {
            // Strict KEX is fixed by the initial exchange. Only AES-GCM is safe here.
            policy.cipher_mask &= crate::profile::Aead::Aes as u32;
        }
        let local = offer_for_host(policy, self.server, initial, host_algorithm)?;
        self.write_packet(&local).await?;
        let mut skipped = 0;
        let peer = if let Some(p) = received {
            p
        } else {
            loop {
                let msg = self.read_packet().await?;
                match msg[0] {
                    20 => break msg,
                    1 => return Err(Error::Closed),
                    tag @ 2..=4 if skipped < 64 && (tag != 3 || !initial) => {
                        skipped += 1;
                        continue;
                    }
                    5..=7 | 50..=255 if !initial => self.pending.push(&msg)?,
                    _ => return Err(Error::Protocol),
                }
            }
        };
        #[cfg(all(windows, feature = "windows-client-auth"))]
        let host_algorithm = match &self.cfg.win_keys.host {
            Some(rsa) => rsa.select(&peer)?,
            None => host_algorithm,
        };
        let suite = select_for_host(policy, &peer, self.server, initial, host_algorithm)?;
        if initial {
            self.strict = suite.strict;
            if self.strict && self.rx_seq != 1 {
                return Err(Error::Protocol);
            }
        }
        if suite.discard {
            let ignored = self.read_packet().await?;
            if !(30..=49).contains(&ignored[0]) {
                return Err(Error::Protocol);
            }
        }
        let (qc, qs, k, host, signature) = if self.server {
            let msg = self.expect(30).await?;
            let mut f = Fields(&msg[1..]);
            let qc = f.string()?.to_vec();
            f.end()?;
            let (qs, k) = server_reply(suite.kex, &qc)?;
            (qc, qs, k, key_blob(&self.cfg.host_key), Vec::new())
        } else {
            let (state, qc) = ClientKey::generate(suite.kex)?;
            let mut msg = vec![30];
            string(&mut msg, &qc);
            self.write_packet(&msg).await?;
            let msg = self.expect(31).await?;
            let mut f = Fields(&msg[1..]);
            let host = f.string()?.to_vec();
            let qs = f.string()?.to_vec();
            let sig = f.string()?.to_vec();
            f.end()?;
            let k = state.finish(suite.kex, &qs)?;
            (qc, qs, k, host, sig)
        };
        let (vc, vs, ic, is) = if self.server {
            (self.peer_id.as_slice(), IDENT, &peer, &local)
        } else {
            (IDENT, self.peer_id.as_slice(), &local, &peer)
        };
        let h = exchange_hash(suite.kex, [vc, vs, ic, is, &host, &qc, &qs], &k);
        if self.server {
            let sig = self.port.ask(Kind::Sign, h.clone(), 64).await;
            verify(&self.cfg.host_key, &h, &sig)?;
            let mut msg = vec![31];
            string(&mut msg, &host);
            string(&mut msg, &qs);
            string(&mut msg, &key_blob(&sig));
            self.write_packet(&msg).await?;
        } else {
            self.verify_host(initial, host_algorithm, host, signature, &h)
                .await?;
        }
        if initial {
            self.id = h.clone()
        }
        let c2s = Traffic::derive(suite.c2s, suite.kex, &k, &h, &self.id, true);
        let s2c = Traffic::derive(suite.s2c, suite.kex, &k, &h, &self.id, false);
        let (tx, rx) = if self.server { (s2c, c2s) } else { (c2s, s2c) };
        self.write_packet(&[21]).await?;
        self.tx = Some(tx);
        self.tx_bytes = 0;
        if self.strict {
            self.tx_seq = 0
        }
        if self.expect(21).await?.len() != 1 {
            return Err(Error::Protocol);
        }
        self.rx = Some(rx);
        self.rx_bytes = 0;
        self.established = true;
        if initial {
            self.first_after_keys = !self.server;
            if suite.ext_info_client {
                self.advertised_ping = true;
                self.write_packet(&crate::extensions::Extensions::packet(
                    self.cfg.agent_forward,
                ))
                .await?;
            }
        }
        self.keys_installed = Some(Instant::now());
        self.cfg.rekey_requested.set(false);
        if self.strict {
            self.rx_seq = 0
        }
        let count = self
            .cfg
            .info
            .get()
            .exchanges
            .checked_add(1)
            .ok_or(Error::Protocol)?;
        self.cfg.info.set(Info {
            size: std::mem::size_of::<Info>(),
            exchanges: count,
            kex: suite.kex as u32,
            c2s: suite.c2s as u32,
            s2c: suite.s2c as u32,
            strict: u32::from(self.strict),
        });
        Ok(())
    }
}
pub(crate) fn valid_ed25519_key(raw: &[u8]) -> bool {
    use curve25519_dalek::edwards::CompressedEdwardsY;
    let Ok(bytes) = <[u8; 32]>::try_from(raw) else {
        return false;
    };
    let encoded = CompressedEdwardsY(bytes);
    encoded.decompress().is_some_and(|point| {
        point.compress() == encoded && !point.is_small_order() && point.is_torsion_free()
    })
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    if !valid_ed25519_key(pk) {
        return Err(Error::Crypto);
    }
    let key = PKey::public_key_from_raw_bytes(pk, Id::ED25519)?;
    if Verifier::new_without_digest(&key)?.verify_oneshot(sig, msg)? {
        Ok(())
    } else {
        Err(Error::Crypto)
    }
}

#[cfg(test)]
#[path = "transport_tests.rs"]
mod tests;
