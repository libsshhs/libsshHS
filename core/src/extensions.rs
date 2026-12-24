use crate::session::{Error, Result};
use crate::wire::{number, string, Fields};
use std::time::{Duration, Instant};

#[derive(Default, Debug, PartialEq)]
pub(crate) struct Extensions {
    pub agent: bool,
    pub ping: bool,
}

impl Extensions {
    pub fn packet(agent: bool) -> Vec<u8> {
        let mut msg = vec![7];
        number(&mut msg, 1 + u32::from(agent));
        string(&mut msg, b"ping@openssh.com");
        string(&mut msg, b"0");
        if agent {
            string(&mut msg, b"agent-forward");
            string(&mut msg, b"0");
        }
        msg
    }

    pub fn parse(body: &[u8]) -> Result<Self> {
        let mut info = Self::default();
        let mut f = Fields(body);
        let count = f.number()?;
        if count > 128 {
            return Err(Error::Protocol);
        }
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..count {
            let name = f.string()?;
            let value = f.string()?;
            if name.is_empty() || !seen.insert(name) {
                return Err(Error::Protocol);
            }
            match name {
                b"agent-forward" => info.agent = value == b"0",
                b"ping@openssh.com" => info.ping = value == b"0",
                _ => {}
            }
        }
        f.end()?;
        Ok(info)
    }
}

pub(crate) const MAX_PING: usize = 256;

struct Probe {
    data: Vec<u8>,
    deadline: Instant,
    sent: bool,
}

#[derive(Default)]
pub(crate) struct Ping {
    pub available: bool,
    pending: Option<Probe>,
}

impl Ping {
    pub fn request(&mut self, data: &[u8], timeout_ms: u32) -> Result<()> {
        if data.len() > MAX_PING || !(1..=30_000).contains(&timeout_ms) || self.pending.is_some() {
            return Err(Error::Invalid);
        }
        if !self.available {
            return Err(Error::Service);
        }
        self.pending = Some(Probe {
            data: data.to_vec(),
            sent: false,
            deadline: Instant::now() + Duration::from_millis(timeout_ms.into()),
        });
        Ok(())
    }

    pub fn expired(&self) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| Instant::now() >= p.deadline)
    }

    pub fn outbound(&mut self) -> Option<Vec<u8>> {
        let probe = self.pending.as_mut().filter(|p| !p.sent)?;
        probe.sent = true;
        let mut packet = vec![192];
        string(&mut packet, &probe.data);
        Some(packet)
    }

    pub fn complete(&mut self, data: &[u8]) -> Result<()> {
        if !self
            .pending
            .as_ref()
            .is_some_and(|p| p.sent && p.data == data)
        {
            return Err(Error::Protocol);
        }
        self.pending = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probes_require_advertised_version_and_match_their_reply() {
        let mut unsupported = vec![0, 0, 0, 1];
        string(&mut unsupported, b"ping@openssh.com");
        string(&mut unsupported, b"1");
        assert!(!Extensions::parse(&unsupported).unwrap().ping);
        let mut state = Ping::default();
        assert_eq!(state.request(b"", 25), Err(Error::Service));
        assert!(state.outbound().is_none());
        state.available = true;
        assert_eq!(state.request(&[0; 257], 1), Err(Error::Invalid));
        assert_eq!(state.request(b"", 30001), Err(Error::Invalid));
        state.request(b"one", 250).unwrap();
        assert!(state.outbound().is_some() && state.outbound().is_none());
        assert_eq!(state.complete(b"two"), Err(Error::Protocol));
        state.pending.as_mut().unwrap().deadline = Instant::now();
        assert!(state.expired());
    }
}
