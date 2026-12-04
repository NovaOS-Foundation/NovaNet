//! Profil de liaison d'une interface statique et enveloppes réseau permises.
use super::ipv4::{self, Direction, Kind, Message};

pub type Mac = [u8; 6];
pub type V6 = [u8; 16];
pub const BROADCAST: Mac = [255; 6];

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum Address {
    V4([u8; 4]),
    V6(V6),
}
#[derive(Copy, Clone)]
pub struct Interface<'a> {
    pub mac: Mac,
    pub v4: [u8; 4],
    pub prefix4: u8,
    pub v6: V6,
    pub prefix6: u8,
    pub links: &'a [Mac],
}

// Configuration de l'autorité du lien privé. La table IP -> MAC démarre vide.
pub const LAB: Interface<'static> = Interface {
    mac: ipv4::LOCAL_MAC,
    v4: [192, 0, 2, 1],
    prefix4: 29,
    v6: [0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
    prefix6: 125,
    links: &[ipv4::PEER_MAC, [2, 0x4e, 0x56, 0, 0, 2]],
};

fn unicast_mac(mac: Mac) -> bool {
    mac != [0; 6] && mac[0] & 1 == 0
}
fn v4_link(ip: [u8; 4], local: [u8; 4], prefix: u8) -> bool {
    if prefix > 32 || ip[0] == 0 || ip[0] == 127 || ip[0] >= 224 {
        return false;
    }
    let mask = u32::MAX.checked_shl((32 - prefix).into()).unwrap_or(0);
    let n = u32::from_be_bytes(ip);
    (n & mask) == (u32::from_be_bytes(local) & mask)
        && (prefix >= 31 || (n & !mask != 0 && n & !mask != !mask))
}
impl Interface<'_> {
    pub fn valid(&self) -> bool {
        unicast_mac(self.mac)
            && v4_link(self.v4, self.v4, self.prefix4)
            && self.v6 != [0; 16]
            && self.v6 != 1u128.to_be_bytes()
            && self.v6[0] != 255
            && self.prefix6 <= 128
            && !self.links.is_empty()
            && self
                .links
                .iter()
                .enumerate()
                .all(|(i, m)| unicast_mac(*m) && *m != self.mac && !self.links[..i].contains(m))
    }
    pub fn on_link(&self, a: Address) -> bool {
        match a {
            Address::V4(v) => v != self.v4 && v4_link(v, self.v4, self.prefix4),
            Address::V6(v) => {
                v != self.v6
                    && v != [0; 16]
                    && v != 1u128.to_be_bytes()
                    && v[0] != 255
                    && self.prefix6 <= 128
                    && (u128::from_be_bytes(v) ^ u128::from_be_bytes(self.v6)).leading_zeros()
                        >= self.prefix6 as u32
            }
        }
    }
}

pub fn solicited(ip: V6) -> (V6, Mac) {
    let mut addr = [0; 16];
    addr[0] = 0xff;
    addr[1] = 0x02;
    addr[11] = 1;
    addr[12] = 0xff;
    addr[13..].copy_from_slice(&ip[13..]);
    (addr, [0x33, 0x33, 0xff, ip[13], ip[14], ip[15]])
}
#[derive(Debug)]
pub enum Packet<'a> {
    Ask,
    Advert,
    Echo(Message<'a>),
}
#[derive(Debug)]
pub struct Frame<'a> {
    pub remote: Address,
    pub mac: Mac,
    pub packet: Packet<'a>,
}

pub(super) fn eth(out: &mut [u8], len: usize, src: Mac, dst: Mac, ty: u16) -> Option<&mut [u8]> {
    let f = out.get_mut(..len.max(60))?;
    f.fill(0);
    f[..6].copy_from_slice(&dst);
    f[6..12].copy_from_slice(&src);
    f[12..14].copy_from_slice(&ty.to_be_bytes());
    Some(f)
}
fn slice<const N: usize>(f: &[u8], i: usize) -> [u8; N] {
    f[i..i + N].try_into().unwrap()
}

// IPv6 + pseudo-en-tête ICMPv6. Les appelants bornent la charge à la MTU.
pub(super) fn checksum6(s: V6, d: V6, body: &[u8]) -> u16 {
    fn add(b: &[u8]) -> u32 {
        let mut words = b.chunks_exact(2);
        let sum: u32 = words
            .by_ref()
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum();
        sum + words.remainder().first().map_or(0, |x| u32::from(*x) << 8)
    }
    let mut n = add(&s) + add(&d) + body.len() as u32 + 58 + add(body);
    while n >> 16 != 0 {
        n = (n & 65535) + (n >> 16);
    }
    !(n as u16)
}

pub fn link_rx(cfg: &Interface, frame: &[u8]) -> bool {
    if !(60..=1514).contains(&frame.len()) || !cfg.links.contains(&slice(frame, 6)) {
        return false;
    }
    let dst = slice::<6>(frame, 0);
    match u16::from_be_bytes(slice(frame, 12)) {
        0x806 => dst == cfg.mac || dst == BROADCAST,
        0x800 => dst == cfg.mac,
        0x86dd => dst == cfg.mac || dst == solicited(cfg.v6).1,
        _ => false,
    }
}

pub fn decode<'a>(cfg: &Interface, f: &'a [u8], dir: Direction) -> Option<Frame<'a>> {
    if !(60..=1514).contains(&f.len()) {
        return None;
    }
    let tx = matches!(dir, Direction::Tx);
    let dst: Mac = slice(f, 0);
    let src: Mac = slice(f, 6);
    if (tx && src != cfg.mac) || (!tx && !link_rx(cfg, f)) {
        return None;
    }
    let l2 = |discovery: Mac| {
        if tx {
            dst == discovery
        } else {
            dst == cfg.mac || dst == discovery
        }
    };
    let unicast = if tx {
        cfg.links.contains(&dst)
    } else {
        dst == cfg.mac
    };
    let mac = if tx { dst } else { src };
    let ty = u16::from_be_bytes(slice(f, 12));
    if ty == 0x806 {
        if f.len() != 60
            || f[14..20] != [0, 1, 8, 0, 6, 4]
            || f[22..28] != src
            || f[42..].iter().any(|x| *x != 0)
        {
            return None;
        }
        let spa = slice(f, 28);
        let tpa = slice(f, 38);
        let (own, peer) = if tx { (spa, tpa) } else { (tpa, spa) };
        let remote = Address::V4(peer);
        if own != cfg.v4 || !cfg.on_link(remote) {
            return None;
        }
        let packet = match u16::from_be_bytes(slice(f, 20)) {
            1 if f[32..38] == [0; 6] && (l2(BROADCAST) || unicast) => Packet::Ask,
            2 if unicast && f[32..38] == dst => Packet::Advert,
            _ => return None,
        };
        return Some(Frame {
            remote,
            mac,
            packet,
        });
    }
    if ty == 0x800 && unicast {
        let sip = slice(f, 26);
        let dip = slice(f, 30);
        let (own, peer) = if tx { (sip, dip) } else { (dip, sip) };
        let remote = Address::V4(peer);
        if own != cfg.v4 || !cfg.on_link(remote) {
            return None;
        }
        return Some(Frame {
            remote,
            mac,
            packet: Packet::Echo(ipv4::decode_between(f, src, dst, sip, dip)?),
        });
    }
    let (sip,dip,58,body)=datagram6(f)? else {return None};
    if body.len()<8 {return None;}
    let len=body.len();
    if body[1] != 0 || checksum6(sip, dip, body) != 0 {
        return None;
    }
    let (remote, packet) = match body[0] {
        128 | 129 if unicast => {
            let (own, peer) = if tx { (sip, dip) } else { (dip, sip) };
            if own != cfg.v6 {
                return None;
            }
            (
                peer,
                Packet::Echo(Message {
                    kind: if body[0] == 128 {
                        Kind::Request
                    } else {
                        Kind::Reply
                    },
                    id: u16::from_be_bytes(slice(body, 4)),
                    seq: u16::from_be_bytes(slice(body, 6)),
                    data: &body[8..],
                }),
            )
        }
        135 | 136 if f[21] == 255 && len == 32 && body[25] == 1 && body[26..32] == src => {
            let target = slice(body, 8);
            if body[0] == 135 {
                let peer = if tx { target } else { sip };
                let (multi, group) = solicited(target);
                if (if tx { sip != cfg.v6 } else { target != cfg.v6 })
                    || body[4..8] != [0; 4]
                    || body[24] != 1
                    || !((dip == multi && dst == group) || (dip == target && unicast))
                {
                    return None;
                }
                (peer, Packet::Ask)
            } else {
                let (own, peer) = if tx { (sip, dip) } else { (dip, sip) };
                if !unicast
                    || own != cfg.v6
                    || target != sip
                    || body[24] != 2
                    || !matches!(body[4], 0x40 | 0x60)
                    || body[5..8] != [0; 3]
                {
                    return None;
                }
                (peer, Packet::Advert)
            }
        }
        _ => return None,
    };
    let remote = Address::V6(remote);
    cfg.on_link(remote).then_some(Frame {
        remote,
        mac,
        packet,
    })
}

/// Enveloppe IPv6 directe du profil MTU 1500. Les extensions sont refusées par le transport.
pub(super) fn datagram6(f:&[u8])->Option<(V6,V6,u8,&[u8])> {
    if !(60..=1514).contains(&f.len()) || f[12..14]!=[0x86,0xdd] || f[14]>>4!=6 || f[21]==0 {return None;}
    let n=usize::from(u16::from_be_bytes(slice(f,18)));
    if f.len()!=54+n{return None;}
    Some((slice(f,22),slice(f,38),f[20],&f[54..]))
}
pub(super) fn header6(f: &mut [u8], s: V6, d: V6, hop: u8, protocol:u8) {
    f[14] = 0x60;
    let len = (f.len() - 54) as u16;
    f[18..20].copy_from_slice(&len.to_be_bytes());
    f[20] = protocol;
    f[21] = hop;
    f[22..38].copy_from_slice(&s);
    f[38..54].copy_from_slice(&d);
}
pub(super) fn finish6(f: &mut [u8], s: V6, d: V6) {
    let c = checksum6(s, d, &f[54..]);
    f[56..58].copy_from_slice(&c.to_be_bytes());
}
pub fn neighbor(
    cfg: &Interface,
    remote: Address,
    answer: Option<Mac>,
    out: &mut [u8],
) -> Option<usize> {
    if !cfg.on_link(remote) || answer.is_some_and(|m| !cfg.links.contains(&m)) {
        return None;
    }
    match remote {
        Address::V4(peer) => {
            let dst = answer.unwrap_or(BROADCAST);
            let f = eth(out, 60, cfg.mac, dst, 0x806)?;
            f[14..20].copy_from_slice(&[0, 1, 8, 0, 6, 4]);
            f[21] = if answer.is_some() { 2 } else { 1 };
            f[22..28].copy_from_slice(&cfg.mac);
            f[28..32].copy_from_slice(&cfg.v4);
            f[32..38].copy_from_slice(&answer.unwrap_or([0; 6]));
            f[38..42].copy_from_slice(&peer);
            Some(60)
        }
        Address::V6(peer) => {
            let (dip, dst) = answer.map_or_else(|| solicited(peer), |m| (peer, m));
            let f = eth(out, 86, cfg.mac, dst, 0x86dd)?;
            header6(f, cfg.v6, dip, 255, 58);
            f[54] = if answer.is_some() { 136 } else { 135 };
            f[58] = if answer.is_some() { 0x60 } else { 0 };
            f[62..78].copy_from_slice(&if answer.is_some() { cfg.v6 } else { peer });
            f[78] = if answer.is_some() { 2 } else { 1 };
            f[79] = 1;
            f[80..86].copy_from_slice(&cfg.mac);
            finish6(f, cfg.v6, dip);
            Some(f.len())
        }
    }
}
pub fn echo(
    cfg: &Interface,
    remote: Address,
    mac: Mac,
    msg: &Message,
    out: &mut [u8],
) -> Option<usize> {
    if !cfg.on_link(remote) || !cfg.links.contains(&mac) {
        return None;
    }
    match remote {
        Address::V4(ip) => ipv4::encode_between(msg, out, cfg.mac, mac, cfg.v4, ip),
        Address::V6(ip) => {
            if msg.data.len() > 1452 {
                return None;
            }
            let f = eth(out, 62 + msg.data.len(), cfg.mac, mac, 0x86dd)?;
            header6(f, cfg.v6, ip, 64, 58);
            f[54] = if msg.kind == Kind::Request { 128 } else { 129 };
            f[58..60].copy_from_slice(&msg.id.to_be_bytes());
            f[60..62].copy_from_slice(&msg.seq.to_be_bytes());
            f[62..].copy_from_slice(msg.data);
            finish6(f, cfg.v6, ip);
            Some(f.len())
        }
    }
}
