//! TCP sur les enveloppes IP existantes. La politique de liaison appartient au service.
use super::ipv4::{self, Direction};
use super::net_wire::{self, Address, Interface, Mac};

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const PSH: u8 = 8;
pub const ACK: u8 = 16;

#[derive(Clone, Copy, Debug)]
pub struct Segment<'a> {
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub mss: Option<u16>,
    pub data: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Route {
    pub local: Address,
    pub remote: Address,
    pub local_port: u16,
    pub remote_port: u16,
}

fn sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|w| (u32::from(w[0]) << 8) + u32::from(*w.get(1).unwrap_or(&0)))
        .sum()
}

fn checksum(a: Address, b: Address, segment: &[u8]) -> Option<u16> {
    let ips = match (a, b) {
        (Address::V4(a), Address::V4(b)) => sum(&a) + sum(&b),
        (Address::V6(a), Address::V6(b)) => sum(&a) + sum(&b),
        _ => return None,
    };
    let mut n = ips + 6 + u32::try_from(segment.len()).ok()? + sum(segment);
    while n > 65535 {
        n = (n >> 16) + (n & 65535);
    }
    Some(!(n as u16))
}

fn supported(flags: u8, payload: usize) -> bool {
    flags != 0
        && flags & !(SYN | FIN | ACK | PSH | RST) == 0
        && (flags & SYN == 0 || (flags & !(SYN | ACK) == 0 && payload == 0))
        && (flags & RST == 0 || (flags & !(RST | ACK) == 0 && payload == 0))
        && (flags & (SYN | RST | ACK) != 0)
}

// Les offres SACK, timestamps et agrandissement de fenêtre sont validées sur SYN.
// Seul MSS est négocié. Les autres options ne sont jamais renvoyées.
fn options(mut bytes: &[u8], syn: bool) -> Option<Option<u16>> {
    let mut mss = None;
    let mut seen = 0u16;
    while let Some((&kind, tail)) = bytes.split_first() {
        match kind {
            0 => return tail.iter().all(|b| *b == 0).then_some(mss),
            1 => bytes = tail,
            2 if syn && mss.is_none() && tail.len() >= 3 && tail[0] == 4 => {
                let n = u16::from_be_bytes([tail[1], tail[2]]);
                if n == 0 {
                    return None;
                }
                mss = Some(n);
                bytes = &tail[3..];
            }
            3 | 4 | 8 if syn && seen & (1 << kind) == 0 => {
                let expected = match kind {
                    3 => 3,
                    4 => 2,
                    _ => 10,
                };
                if bytes.len() < expected
                    || bytes[1] as usize != expected
                    || (kind == 3 && bytes[2] > 14)
                {
                    return None;
                }
                seen |= 1 << kind;
                bytes = &bytes[expected..];
            }
            _ => return None,
        }
    }
    Some(mss)
}

pub fn decode<'a>(
    cfg: &Interface,
    f: &'a [u8],
    dir: Direction,
) -> Option<(Route, Mac, Segment<'a>)> {
    decode_via(cfg,f,dir,|r,_|cfg.on_link(r.remote))
}
pub fn decode_via<'a>(
    cfg: &Interface,
    f: &'a [u8],
    dir: Direction,
    permitted: impl FnOnce(Route,Mac)->bool,
) -> Option<(Route, Mac, Segment<'a>)> {
    if !(60..=1514).contains(&f.len()) {
        return None;
    }
    let tx = matches!(dir, Direction::Tx);
    let (own, other) = if tx {
        (&f[6..12], &f[..6])
    } else {
        (&f[..6], &f[6..12])
    };
    let mac: Mac = other.try_into().ok()?;
    if own != cfg.mac || !cfg.links.contains(&mac) {
        return None;
    }
    let (src, dst, body) = match &f[12..14] {
        [8, 0] => {
            let a = f[26..30].try_into().ok()?;
            let b = f[30..34].try_into().ok()?;
            let (6, body) = ipv4::datagram(f, a, b)? else {
                return None;
            };
            (Address::V4(a), Address::V4(b), body)
        }
        [0x86, 0xdd] => {
            let (a, b, 6, body) = net_wire::datagram6(f)? else {
                return None;
            };
            (Address::V6(a), Address::V6(b), body)
        }
        _ => return None,
    };
    if body.len() < 20 || checksum(src, dst, body)? != 0 {
        return None;
    }
    let word = |i| u16::from_be_bytes([body[i], body[i + 1]]);
    let (local, remote, local_port, remote_port) = if tx {
        (src, dst, word(0), word(2))
    } else {
        (dst, src, word(2), word(0))
    };
    let local_ip = match local {
        Address::V4(_) => Address::V4(cfg.v4),
        Address::V6(_) => Address::V6(cfg.v6),
    };
    let route=Route{local,remote,local_port,remote_port};
    if local != local_ip || local_port == 0 || remote_port == 0 || !permitted(route,mac) {
        return None;
    }
    let header = usize::from(body[12] >> 4) * 4;
    let flags = body[13];
    if body[12] & 15 != 0 || header < 20 || word(18) != 0 {
        return None;
    }
    let data = body.get(header..)?;
    if !supported(flags, data.len()) {
        return None;
    }
    let mss = options(&body[20..header], flags & SYN != 0)?;
    Some((
        Route {
            local,
            remote,
            local_port,
            remote_port,
        },
        mac,
        Segment {
            seq: u32::from_be_bytes(body[4..8].try_into().ok()?),
            ack: u32::from_be_bytes(body[8..12].try_into().ok()?),
            flags,
            window: word(14),
            mss,
            data,
        },
    ))
}

pub fn encode(
    cfg: &Interface,
    route: Route,
    mac: Mac,
    s: Segment,
    out: &mut [u8],
) -> Option<usize> {
    encode_via(cfg,route,mac,s,out,|r,_|cfg.on_link(r.remote))
}
pub fn encode_via(
    cfg: &Interface,
    route: Route,
    mac: Mac,
    s: Segment,
    out: &mut [u8],
    permitted: impl FnOnce(Route,Mac)->bool,
) -> Option<usize> {
    let v6 = matches!(route.remote, Address::V6(_));
    if !permitted(route,mac)
        || !cfg.links.contains(&mac)
        || route.local_port == 0
        || route.remote_port == 0
        || !supported(s.flags, s.data.len())
        || s.mss.is_some_and(|m| m == 0 || s.flags & SYN == 0)
    {
        return None;
    }
    let offset = if v6 { 54 } else { 34 };
    let header = if s.mss.is_some() { 24 } else { 20 };
    let end = (offset + header as usize).checked_add(s.data.len())?;
    if end > 1514 {
        return None;
    }
    let f = net_wire::eth(out, end, cfg.mac, mac, if v6 { 0x86dd } else { 0x0800 })?;
    match (route.local, route.remote) {
        (Address::V4(a), Address::V4(b)) if a == cfg.v4 => {
            ipv4::header(&mut f[14..end], a, b, 0, 6)?;
        }
        (Address::V6(a), Address::V6(b)) if a == cfg.v6 => net_wire::header6(f, a, b, 64, 6),
        _ => return None,
    }
    let b = &mut f[offset..end];
    b[..2].copy_from_slice(&route.local_port.to_be_bytes());
    b[2..4].copy_from_slice(&route.remote_port.to_be_bytes());
    b[4..8].copy_from_slice(&s.seq.to_be_bytes());
    b[8..12].copy_from_slice(&s.ack.to_be_bytes());
    b[12] = (header as u8 / 4) << 4;
    b[13] = s.flags;
    b[14..16].copy_from_slice(&s.window.to_be_bytes());
    if let Some(m) = s.mss {
        b[20..22].copy_from_slice(&[2, 4]);
        b[22..24].copy_from_slice(&m.to_be_bytes());
    }
    b[header..].copy_from_slice(s.data);
    let c = checksum(route.local, route.remote, b)?;
    b[16..18].copy_from_slice(&c.to_be_bytes());
    Some(f.len())
}

// Autorisations du seul profil de qualification. Le moteur de transport en est indépendant.
pub const LAB_PORTS: [u16; 2] = [42101, 42102];
pub const LAB_PEER_PORT: u16 = 43100;
pub const fn lab_routes(port: u16) -> [Route; 2] {
    [
        Route {
            local: Address::V4(net_wire::LAB.v4),
            remote: super::udp_wire::peer(false),
            local_port: port,
            remote_port: LAB_PEER_PORT,
        },
        Route {
            local: Address::V6(net_wire::LAB.v6),
            remote: super::udp_wire::peer(true),
            local_port: port,
            remote_port: LAB_PEER_PORT,
        },
    ]
}
pub fn lab_route(r: Route) -> bool {
    LAB_PORTS.contains(&r.local_port) && lab_routes(r.local_port).contains(&r)
}

pub fn permitted(frame: &[u8], dir: Direction) -> bool {
    decode(&net_wire::LAB, frame, dir).is_some_and(|(r, m, _)| m == ipv4::PEER_MAC && lab_route(r))
}
