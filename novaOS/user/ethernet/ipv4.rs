//! Profil unicast IPv4/ICMP du lien Ethernet v1 de laboratoire. Aucun accès matériel.
pub const LOCAL_MAC: [u8; 6] = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
pub const PEER_MAC: [u8; 6] = [2, 0x4e, 0x56, 0, 0, 1];
pub const LOCAL_IP: [u8; 4] = [192, 0, 2, 1];
pub const PEER_IP: [u8; 4] = [192, 0, 2, 2];
const ETHER: usize = 14;
const IPV4: usize = 20;
const ECHO: usize = 8;
const MTU: usize = 1500;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Kind {
    Request,
    Reply,
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub struct Message<'a> {
    pub kind: Kind,
    pub id: u16,
    pub seq: u16,
    pub data: &'a [u8],
}

#[derive(Clone, Copy)]
pub enum Direction {
    Tx,
    Rx,
}

fn word(bytes: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([bytes[off], bytes[off + 1]])
}

fn checksum(bytes: &[u8]) -> u16 {
    // Les appelants bornent le datagramme à la MTU avant cette somme.
    let mut words = bytes.chunks_exact(2);
    let mut sum: u32 = words.by_ref().map(|w| u32::from(word(w, 0))).sum();
    if let [last] = words.remainder() {
        sum += u32::from(*last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn decode(frame: &[u8], direction: Direction) -> Option<Message<'_>> {
    let (src, dst, src_ip, dst_ip) = match direction {
        Direction::Tx => (LOCAL_MAC, PEER_MAC, LOCAL_IP, PEER_IP),
        Direction::Rx => (PEER_MAC, LOCAL_MAC, PEER_IP, LOCAL_IP),
    };
    decode_between(frame, src, dst, src_ip, dst_ip)
}

pub fn decode_between(
    frame: &[u8],
    src: [u8; 6],
    dst: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
) -> Option<Message<'_>> {
    if !(60..=ETHER + MTU).contains(&frame.len()) {
        return None;
    }
    if frame[..6] != dst || frame[6..12] != src || frame[12..14] != [8, 0] {
        return None;
    }
    let (proto, icmp) = datagram(frame, src_ip, dst_ip)?;
    if proto != 1 || icmp.len() < ECHO {
        return None;
    }
    let kind = match (icmp[0], icmp[1]) {
        (8, 0) => Kind::Request,
        (0, 0) => Kind::Reply,
        _ => return None,
    };
    if checksum(icmp) != 0 {
        return None;
    }
    Some(Message {
        kind,
        id: word(icmp, 4),
        seq: word(icmp, 6),
        data: &icmp[ECHO..],
    })
}

/// Valide le datagramme unicast à en-tête fixe avant la répartition par protocole.
pub fn datagram(frame: &[u8], src_ip: [u8; 4], dst_ip: [u8; 4]) -> Option<(u8, &[u8])> {
    if !(60..=ETHER + MTU).contains(&frame.len()) || frame[12..14] != [8, 0] {
        return None;
    }
    let ip = &frame[ETHER..];
    let len = usize::from(word(ip, 2));
    if ip[0] != 0x45
        || !(IPV4..=ip.len()).contains(&len)
        || frame.len() != (ETHER + len).max(60)
        || ip[len..].iter().any(|&b| b != 0)
        || word(ip, 6) & !0x4000 != 0
        || ip[8] == 0
        || ip[12..16] != src_ip
        || ip[16..20] != dst_ip
        || checksum(&ip[..IPV4]) != 0
    {
        return None;
    }
    Some((ip[9], &ip[IPV4..len]))
}

/// Fills a fixed IPv4 header and returns its exact transport payload (no Ethernet padding).
pub(super) fn header(ip:&mut [u8],src_ip:[u8;4],dst_ip:[u8;4],ident:u16,protocol:u8)->Option<&mut [u8]> {
    let len=ip.len();
    if !(IPV4..=MTU).contains(&len){return None;}
    ip[..IPV4].fill(0);
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&ident.to_be_bytes());
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = protocol;
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    let check = checksum(&ip[..IPV4]);
    ip[10..12].copy_from_slice(&check.to_be_bytes());
    Some(&mut ip[IPV4..])
}

pub fn encode(msg: &Message<'_>, out: &mut [u8]) -> Option<usize> {
    encode_between(msg, out, LOCAL_MAC, PEER_MAC, LOCAL_IP, PEER_IP)
}

pub fn encode_between(
    msg: &Message<'_>,
    out: &mut [u8],
    src: [u8; 6],
    dst: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
) -> Option<usize> {
    if msg.data.len() > MTU - IPV4 - ECHO {
        return None;
    }
    let len = IPV4 + ECHO + msg.data.len();
    let frame_len = (ETHER + len).max(60);
    let frame = out.get_mut(..frame_len)?;
    frame.fill(0);
    frame[..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&[8, 0]);
    let icmp = header(&mut frame[ETHER..ETHER+len],src_ip,dst_ip,msg.seq,1)?;
    icmp[0] = if msg.kind == Kind::Request { 8 } else { 0 };
    icmp[4..6].copy_from_slice(&msg.id.to_be_bytes());
    icmp[6..8].copy_from_slice(&msg.seq.to_be_bytes());
    icmp[ECHO..].copy_from_slice(msg.data);
    let check = checksum(icmp);
    icmp[2..4].copy_from_slice(&check.to_be_bytes());
    Some(frame_len)
}
