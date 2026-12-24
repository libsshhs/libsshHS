//! RFC 1928 CONNECT for a host-owned loopback listener. The host supplies
//! *only* requested handshake bytes, so pipelined application data stays queued.
use crate::session::{Kind, Port};
use crate::wire::{number, string};
use std::net::{Ipv4Addr, Ipv6Addr};

async fn read(port: &Port, n: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(n);
    while bytes.len() < n {
        let left = n - bytes.len();
        let data = port
            .channel(Kind::SocksRead, left as u32, vec![], left)
            .await;
        if data.is_empty() {
            return None;
        }
        bytes.extend(data);
    }
    Some(bytes)
}

pub(crate) async fn result(port: &Port, code: u8) {
    // direct-tcpip provides no bound address to return to the local peer.
    port.ask(Kind::SocksWrite, vec![5, code, 0, 1, 0, 0, 0, 0, 0, 0], 0)
        .await;
}

fn dns(name: &[u8]) -> bool {
    let labels = name.strip_suffix(b".").unwrap_or(name);
    !labels.is_empty()
        && labels.len() <= 253
        && labels.split(|&v| v == b'.').all(|label| {
            (1..=63).contains(&label.len())
                && label[0].is_ascii_alphanumeric()
                && label[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        })
}

pub(crate) async fn negotiate(port: &Port) -> Option<Vec<u8>> {
    let hello = read(port, 2).await?;
    if hello[0] != 5 {
        return None;
    }
    let methods = read(port, hello[1] as usize).await?;
    if !methods.contains(&0) {
        port.ask(Kind::SocksWrite, vec![5, 255], 0).await;
        return None;
    }
    port.ask(Kind::SocksWrite, vec![5, 0], 0).await;
    let header = read(port, 4).await?;
    if header[0] != 5 || header[2] != 0 {
        result(port, 1).await;
        return None;
    }
    if header[1] != 1 {
        result(port, 7).await;
        return None;
    }
    let address = match header[3] {
        1 => Ipv4Addr::from(<[u8; 4]>::try_from(read(port, 4).await?).ok()?)
            .to_string()
            .into_bytes(),
        4 => Ipv6Addr::from(<[u8; 16]>::try_from(read(port, 16).await?).ok()?)
            .to_string()
            .into_bytes(),
        3 => {
            let n = read(port, 1).await?[0] as usize;
            let name = read(port, n).await?;
            if !dns(&name) {
                result(port, 8).await;
                return None;
            }
            name
        }
        _ => {
            result(port, 8).await;
            return None;
        }
    };
    let target = u16::from_be_bytes(read(port, 2).await?.try_into().ok()?);
    let mut endpoint = Vec::new();
    string(&mut endpoint, &address);
    number(&mut endpoint, target.into());
    if target == 0 || port.ask(Kind::SocksAuthorize, endpoint.clone(), 1).await != [1] {
        result(port, 2).await;
        return None;
    }
    Some(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_dns_labels_are_accepted() {
        for name in [
            b"localhost".as_slice(),
            b"a-b.example.",
            b"xn--bcher-kva.example",
        ] {
            assert!(dns(name));
        }
        for name in [
            b"".as_slice(),
            b"a..b",
            b"host:123",
            b"\x1bhost",
            b"bad\0name",
            b"-leading",
            b"trailing-",
            b"host/path",
            &[b'a'; 64],
        ] {
            assert!(!dns(name));
        }
    }
}
