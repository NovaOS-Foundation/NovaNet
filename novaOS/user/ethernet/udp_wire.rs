//! UDP sur le profil unicast sans fragmentation. Un seul pair est admis par cette autorité.
use super::ipv4::{self, Direction};
use super::net_wire::{self, Address, Interface, Mac};

pub const LOCAL_PORTS: [u16; 2] = [42001, 42002];
pub const PEER_PORT: u16 = 43000;

pub const fn peer(v6: bool) -> Address {
    if v6 {
        Address::V6([0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
    } else {
        Address::V4([192, 0, 2, 2])
    }
}

fn sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|w| u32::from(w[0]) * 256 + u32::from(*w.get(1).unwrap_or(&0)))
        .sum()
}

fn checksum(source: Address, target: Address, payload: &[u8]) -> Option<u16> {
    let addresses = match (source, target) {
        (Address::V4(a), Address::V4(b)) => sum(&a) + sum(&b),
        (Address::V6(a), Address::V6(b)) => sum(&a) + sum(&b),
        _ => return None,
    };
    let mut n = addresses + 17 + payload.len() as u32 + sum(payload);
    while n > 0xffff {
        n = (n & 0xffff) + (n >> 16);
    }
    Some(!(n as u16))
}

pub struct Datagram<'a> {
    pub remote: Address,
    pub mac: Mac,
    pub local_port: u16,
    pub remote_port: u16,
    pub bytes: &'a [u8],
}

pub fn decode<'a>(cfg: &Interface, frame: &'a [u8], direction: Direction) -> Option<Datagram<'a>> {
    if !(60..=1514).contains(&frame.len()) {
        return None;
    }
    let tx = matches!(direction, Direction::Tx);
    let (local_mac, mac) = if tx {
        (&frame[6..12], &frame[..6])
    } else {
        (&frame[..6], &frame[6..12])
    };
    if local_mac != cfg.mac || mac != ipv4::PEER_MAC || !cfg.links.contains(&ipv4::PEER_MAC) {
        return None;
    }
    let (source, target, body) = match &frame[12..14] {
        [8, 0] => {
            let src = frame[26..30].try_into().ok()?;
            let dst = frame[30..34].try_into().ok()?;
            let (17, body) = ipv4::datagram(frame, src, dst)? else {
                return None;
            };
            (Address::V4(src), Address::V4(dst), body)
        }
        [0x86, 0xdd] => {
            let (src, dst, 17, body) = net_wire::datagram6(frame)? else {
                return None;
            };
            (Address::V6(src), Address::V6(dst), body)
        }
        _ => return None,
    };
    let (local, remote) = if tx {
        (source, target)
    } else {
        (target, source)
    };
    let ipv6 = matches!(local, Address::V6(_));
    let expected = if ipv6 {
        Address::V6(cfg.v6)
    } else {
        Address::V4(cfg.v4)
    };
    if local != expected || remote != peer(ipv6) || !cfg.on_link(remote) || body.len() < 8 {
        return None;
    }
    let word = |n: usize| u16::from_be_bytes([body[n], body[n + 1]]);
    let (local_port, remote_port) = if tx {
        (word(0), word(2))
    } else {
        (word(2), word(0))
    };
    if !LOCAL_PORTS.contains(&local_port)
        || remote_port != PEER_PORT
        || usize::from(word(4)) != body.len()
    {
        return None;
    }
    if word(6) == 0 {
        if ipv6 {
            return None;
        }
    } else if checksum(source, target, body)? != 0 {
        return None;
    }
    Some(Datagram {
        remote,
        mac: ipv4::PEER_MAC,
        local_port,
        remote_port,
        bytes: &body[8..],
    })
}

pub fn encode(
    cfg: &Interface,
    remote: Address,
    mac: Mac,
    local_port: u16,
    remote_port: u16,
    bytes: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let ipv6 = matches!(remote, Address::V6(_));
    if remote != peer(ipv6)
        || !cfg.on_link(remote)
        || mac != ipv4::PEER_MAC
        || !cfg.links.contains(&mac)
        || !LOCAL_PORTS.contains(&local_port)
        || remote_port != PEER_PORT
        || bytes.len() > if ipv6 { 1452 } else { 1472 }
    {
        return None;
    }
    let offset = if ipv6 { 54 } else { 34 };
    let size = 8 + bytes.len();
    let end = offset + size;
    let ethertype = if ipv6 { 0x86dd } else { 0x0800 };
    let f = net_wire::eth(out, end, cfg.mac, mac, ethertype)?;
    let source = match remote {
        Address::V4(ip) => {
            ipv4::header(&mut f[14..end], cfg.v4, ip, 0, 17)?;
            Address::V4(cfg.v4)
        }
        Address::V6(ip) => {
            net_wire::header6(f, cfg.v6, ip, 64, 17);
            Address::V6(cfg.v6)
        }
    };
    let body = &mut f[offset..end];
    body[..2].copy_from_slice(&local_port.to_be_bytes());
    body[2..4].copy_from_slice(&remote_port.to_be_bytes());
    body[4..6].copy_from_slice(&(size as u16).to_be_bytes());
    body[8..].copy_from_slice(bytes);
    let check = checksum(source, remote, body)?;
    body[6..8].copy_from_slice(&(if check == 0 { 0xffff } else { check }).to_be_bytes());
    Some(f.len())
}
