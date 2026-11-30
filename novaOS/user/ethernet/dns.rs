//! DNS stub UDP. Les noms sont comparés en forme filaire canonique (labels ASCII).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Name {
    wire: [u8; 255],
    len: u8,
}
impl Name {
    fn empty() -> Self {
        Self {
            wire: [0; 255],
            len: 0,
        }
    }
    fn label(&mut self, label: &[u8]) -> Option<()> {
        let start = usize::from(self.len);
        if label.is_empty() || label.len() > 63 || start + label.len() + 2 > 255 {
            return None;
        }
        self.wire[start] = label.len() as u8;
        for (i, c) in label.iter().enumerate() {
            if !c.is_ascii_alphanumeric() && !matches!(*c, b'-' | b'_') {
                return None;
            }
            self.wire[start + 1 + i] = c.to_ascii_lowercase();
        }
        self.len += 1 + label.len() as u8;
        Some(())
    }
    pub fn parse(text: &[u8]) -> Option<Self> {
        let mut name = Self::empty();
        for label in text
            .strip_suffix(b".")
            .unwrap_or(text)
            .split(|c| *c == b'.')
        {
            name.label(label)?;
        }
        Some(name)
    }
    fn bytes(&self) -> &[u8] {
        &self.wire[..=usize::from(self.len)]
    }
}

fn word(b: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(p..p + 2)?.try_into().ok()?))
}
fn name_at(packet: &[u8], cursor: &mut usize) -> Option<Name> {
    let mut result = Name::empty();
    let mut pos = *cursor;
    let mut end = None;
    // Un pointeur doit désigner un suffixe antérieur entier.
    let mut ceiling = packet.len();
    loop {
        let len = *packet.get(pos)?;
        if pos >= ceiling {
            return None;
        }
        if len & 0xc0 == 0xc0 {
            let next = usize::from(word(packet, pos)? & 0x3fff);
            if pos + 2 > ceiling || next < 12 || next >= pos {
                return None;
            }
            end.get_or_insert(pos + 2);
            ceiling = pos;
            pos = next;
            continue;
        }
        pos += 1;
        if len == 0 {
            *cursor = end.unwrap_or(pos);
            return Some(result);
        }
        let next = pos + usize::from(len);
        if len > 63 || next > ceiling {
            return None;
        }
        result.label(packet.get(pos..next)?)?;
        pos = next;
    }
}
pub fn query(id: u16, name: &Name, kind: u16, out: &mut [u8]) -> Option<usize> {
    if !matches!(kind, 1 | 28) {
        return None;
    }
    let p = 12 + name.bytes().len();
    let b = out.get_mut(..p + 4)?;
    b.fill(0);
    b[..2].copy_from_slice(&id.to_be_bytes());
    b[2] = 1;
    b[5] = 1;
    b[12..p].copy_from_slice(name.bytes());
    b[p..p + 2].copy_from_slice(&kind.to_be_bytes());
    b[p + 3] = 1;
    Some(b.len())
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Answer {
    pub address: core::net::IpAddr,
    pub ttl: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    Answer(Answer),
    Alias(Name, u32),
    Missing,
    Truncated,
    Server(u8),
}
pub fn response(b: &[u8], id: u16, expected: &Name, kind: u16) -> Option<Reply> {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let flags = word(b, 2)?;
    if word(b, 0)? != id || flags & 0xf840 != 0x8000 || word(b, 4)? != 1 || !matches!(kind, 1 | 28)
    {
        return None;
    }
    let mut p = 12;
    if name_at(b, &mut p)? != *expected || word(b, p)? != kind || word(b, p + 2)? != 1 {
        return None;
    }
    p += 4;
    if flags & 0x0200 != 0 {
        return Some(Reply::Truncated);
    }
    let counts = [word(b, 6)?, word(b, 8)?, word(b, 10)?];
    let mut found: Option<Answer> = None;
    let mut alias = None;
    for (section, count) in counts.iter().enumerate() {
        for _ in 0..*count {
            let owner = name_at(b, &mut p)?;
            let typ = word(b, p)?;
            let class = word(b, p + 2)?;
            let ttl = u32::from_be_bytes(b.get(p + 4..p + 8)?.try_into().ok()?);
            let len = usize::from(word(b, p + 8)?);
            p += 10;
            let data = b.get(p..p + len)?;
            let ttl = if ttl & 0x8000_0000 != 0 { 0 } else { ttl };
            if section == 0 && class == 1 && owner == *expected && typ == 5 {
                let mut pos = p;
                let target = name_at(b, &mut pos)?;
                if pos != p + len || target == owner || alias.is_some() {
                    return None;
                }
                alias = Some(Reply::Alias(target, ttl));
            }
            if section == 0 && class == 1 && owner == *expected && typ == kind {
                let address = match kind {
                    1 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?)),
                    28 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?)),
                    _ => return None,
                };
                if let Some(first) = &mut found {
                    first.ttl = first.ttl.min(ttl);
                } else {
                    found = Some(Answer { address, ttl });
                }
            }
            p += len;
        }
    }
    if p != b.len() || (found.is_some() && alias.is_some()) {
        return None;
    }
    Some(match flags & 15 {
        0 => found.map(Reply::Answer).or(alias).unwrap_or(Reply::Missing),
        3 => Reply::Missing,
        code => Reply::Server(code as u8),
    })
}
