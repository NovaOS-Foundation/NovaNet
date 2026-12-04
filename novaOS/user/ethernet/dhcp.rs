//! DHCP sur le lien de laboratoire. L'appelant authentifie le canal et vérifie le tuple UDP.
use super::auto_link::{SERVER4, local_address, permitted_dns};
use super::{ipv4, net_wire::Address};
const IAID: u32 = 1; // Interface 1 du service.
const COOKIE: [u8; 4] = [99, 130, 83, 99];
fn duid(mac: [u8; 6]) -> [u8; 10] {
    let mut b = [0, 3, 0, 1, 0, 0, 0, 0, 0, 0];
    b[4..].copy_from_slice(&mac);
    b
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Discover,
    Request,
    Bound,
    Renew,
    Rebind,
    Release,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerId {
    bytes: [u8; 128],
    len: u8,
}
impl ServerId {
    fn new(raw: &[u8]) -> Option<Self> {
        if !(2..=128).contains(&raw.len()) {
            return None;
        }
        let mut bytes = [0; 128];
        bytes[..raw.len()].copy_from_slice(raw);
        Some(Self {
            bytes,
            len: raw.len() as u8,
        })
    }
    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prefix6 {
    pub network: [u8; 16],
    pub length: u8,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    pub address: Address,
    pub server: ServerId,
    pub prefix: Option<Prefix6>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    pub t1: u32,
    pub t2: u32,
    pub valid: u32,
    pub preferred: u32,
    pub selected: Selection,
    pub route: bool,
    pub dns: [Option<Address>; 2],
}
fn timers(life: u32, t1: Option<u32>, t2: Option<u32>, preferred: u32) -> Option<(u32, u32)> {
    let a = t1.filter(|v| *v != 0).unwrap_or(preferred / 2);
    let b = t2
        .filter(|v| *v != 0)
        .unwrap_or(((u64::from(preferred) * 7) / 8) as u32);
    (a > 0 && a < b && b < life && preferred <= life).then_some((a, b))
}
struct Writer<'a> {
    out: &'a mut [u8],
    used: usize,
}
impl Writer<'_> {
    fn append(&mut self, data: &[u8]) -> Option<()> {
        self.out
            .get_mut(self.used..self.used.checked_add(data.len())?)?
            .copy_from_slice(data);
        self.used += data.len();
        Some(())
    }
    fn v4(&mut self, code: u8, data: &[u8]) -> Option<()> {
        self.append(&[code, u8::try_from(data.len()).ok()?])?;
        self.append(data)
    }
    fn v6(&mut self, code: u16, data: &[u8]) -> Option<()> {
        self.append(&code.to_be_bytes())?;
        self.append(&u16::try_from(data.len()).ok()?.to_be_bytes())?;
        self.append(data)
    }
}
pub fn request4(
    p: Phase,
    xid: u32,
    chosen: Option<Selection>,
    elapsed: u16,
    out: &mut [u8],
) -> Option<usize> {
    let b = out.get_mut(..300)?;
    b.fill(0);
    b[..3].copy_from_slice(&[1, 1, 6]);
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[8..10].copy_from_slice(&elapsed.to_be_bytes());
    let addr = match chosen.map(|s| s.address) {
        Some(Address::V4(v)) => v,
        None if p == Phase::Discover => [0; 4],
        _ => return None,
    };
    if matches!(p, Phase::Discover | Phase::Request) {
        b[10] = 0x80;
    } else {
        b[12..16].copy_from_slice(&addr);
    }
    b[28..34].copy_from_slice(&ipv4::LOCAL_MAC);
    b[236..240].copy_from_slice(&COOKIE);
    let mut w = Writer { out: b, used: 240 };
    let op = match p {
        Phase::Discover => 1,
        Phase::Release => 7,
        Phase::Bound => return None,
        _ => 3,
    };
    w.v4(53, &[op])?;
    let mut client = [1; 7];
    client[1..].copy_from_slice(&ipv4::LOCAL_MAC);
    w.v4(61, &client)?;
    if p == Phase::Request {
        w.v4(50, &addr)?;
    }
    if matches!(p, Phase::Request | Phase::Release) {
        w.v4(54, &SERVER4)?;
    }
    if p != Phase::Release {
        w.v4(55, &[1, 3, 6, 51, 58, 59, 121])?;
    }
    w.append(&[255])?;
    Some(300)
}
fn number(b: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(b.try_into().ok()?))
}
// Une seule passe vérifie les bornes, la terminaison et l’unicité des options.
struct Options4<'a>(&'a [u8]);
impl<'a> Options4<'a> {
    fn parse(b: &'a [u8], xid: u32, serveur:[u8;4]) -> Option<Self> {
        if b.len() < 241
            || b[..4] != [2, 1, 6, 0]
            || number(&b[4..8])? != xid
            || b[24..28] != [0; 4]
            || b[28..34] != ipv4::LOCAL_MAC
            || b[236..240] != COOKIE
        {
            return None;
        }
        let mut seen = [0u8; 32];
        let mut p = 240;
        loop {
            let code = *b.get(p)?;
            p += 1;
            if code == 255 {
                if b[p..].iter().any(|v| *v != 0) {
                    return None;
                }
                break;
            }
            if code == 0 {
                continue;
            }
            let byte = &mut seen[usize::from(code / 8)];
            let mask = 1u8 << (code % 8);
            if *byte & mask != 0 {
                return None;
            }
            *byte |= mask;
            let n = usize::from(*b.get(p)?);
            p += 1;
            b.get(p..p + n)?;
            p += n;
        }
        let opts = Self(&b[240..p - 1]);
        if opts.get(54)? != serveur || opts.get(52).is_some() {
            return None;
        }
        if let Some(client) = opts.get(61) {
            if client.len() != 7 || client[0] != 1 || client[1..] != ipv4::LOCAL_MAC {
                return None;
            }
        }
        Some(opts)
    }
    fn get(&self, which: u8) -> Option<&'a [u8]> {
        let mut b = self.0;
        while let Some((&code, rest)) = b.split_first() {
            if code == 0 {
                b = rest;
                continue;
            }
            let (&n, rest) = rest.split_first()?;
            let (value, more) = rest.split_at_checked(usize::from(n))?;
            if code == which {
                return Some(value);
            }
            b = more;
        }
        None
    }
}
pub fn nak4(b: &[u8], xid: u32) -> bool {
    Options4::parse(b, xid,SERVER4).is_some_and(|o| o.get(53) == Some(&[6]) && b[16..20] == [0; 4])
}
pub fn reply4(b: &[u8], xid: u32, offer: bool) -> Option<Grant> {
    reponse4(b,xid,offer,SERVER4)
}
pub(super) fn reponse4(b:&[u8],xid:u32,offer:bool,serveur:[u8;4])->Option<Grant>{
    let opts = Options4::parse(b, xid,serveur)?;
    let address = Address::V4(b[16..20].try_into().ok()?);
    if !local_address(address) {
        return None;
    }
    if opts.get(53)? != [if offer { 2 } else { 5 }]
        || opts.get(1)? != [255, 255, 255, 248]
        || opts.get(33).is_some()
    {
        return None;
    }
    let route = if let Some(routes) = opts.get(121) {
        // Seule la route déléguée 198.51.100.0/24 via 192.0.2.3 est admissible.
        if routes != [24, 198, 51, 100, 192, 0, 2, 3] {
            return None;
        }
        true
    } else if let Some(router) = opts.get(3) {
        if router != [192, 0, 2, 3] {
            return None;
        }
        true
    } else {
        false
    };
    let mut dns = [None; 2];
    let entries = opts.get(6).unwrap_or(&[]);
    if entries.len() % 4 != 0 || entries.len() > 8 || opts.get(6) == Some(&[]) {
        return None;
    }
    for (i, s) in entries.chunks_exact(4).enumerate() {
        let a = Address::V4(s.try_into().ok()?);
        if !permitted_dns(a) || dns.contains(&Some(a)) {
            return None;
        }
        dns[i] = Some(a);
    }
    let life = number(opts.get(51)?)?;
    let optional = |n: u8| match opts.get(n) {
        None => Some(None),
        Some(b) => Some(Some(number(b)?)),
    };
    let (t1, t2) = timers(life, optional(58)?, optional(59)?, life)?;
    Some(Grant {
        selected: Selection {
            address,
            server: ServerId::new(opts.get(54)?)?,
            prefix: None,
        },
        t1,
        t2,
        valid: life,
        preferred: life,
        route,
        dns,
    })
}
pub fn request6(
    p: Phase,
    xid: u32,
    chosen: Option<Selection>,
    elapsed: u16,
    out: &mut [u8],
) -> Option<usize> {
    let kind = match p {
        Phase::Discover => 1,
        Phase::Request => 3,
        Phase::Renew => 5,
        Phase::Rebind => 6,
        Phase::Release => 8,
        Phase::Bound => return None,
    };
    let mut w = Writer { out, used: 0 };
    w.append(&[kind])?;
    w.append(&xid.to_be_bytes()[1..])?;
    w.v6(1, &duid(ipv4::LOCAL_MAC))?;
    if matches!(p, Phase::Request | Phase::Renew | Phase::Release) {
        w.v6(2, chosen?.server.bytes())?;
    }
    w.v6(8, &elapsed.to_be_bytes())?;
    let mut ia = [0u8; 40];
    ia[..4].copy_from_slice(&IAID.to_be_bytes());
    if p == Phase::Discover {
        w.v6(3, &ia[..12])?;
    } else {
        ia[12..16].copy_from_slice(&[0, 5, 0, 24]);
        let Address::V6(addr) = chosen?.address else {
            return None;
        };
        ia[16..32].copy_from_slice(&addr);
        w.v6(3, &ia)?;
    }
    let mut pd = [0u8; 41];
    pd[..4].copy_from_slice(&2u32.to_be_bytes());
    if let Some(prefix) = chosen.and_then(|s| s.prefix) {
        pd[12..16].copy_from_slice(&[0, 26, 0, 25]);
        pd[24] = prefix.length;
        pd[25..41].copy_from_slice(&prefix.network);
        w.v6(25, &pd)?;
    } else if p == Phase::Discover {
        w.v6(25, &pd[..12])?;
    }
    if p != Phase::Release {
        w.v6(6, &[0, 23])?;
    }
    Some(w.used)
}
fn tlvs<'a>(mut b: &'a [u8], mut f: impl FnMut(u16, &'a [u8]) -> Option<()>) -> Option<()> {
    while !b.is_empty() {
        let h = b.get(..4)?;
        let code = u16::from_be_bytes([h[0], h[1]]);
        let n = usize::from(u16::from_be_bytes([h[2], h[3]]));
        f(code, b.get(4..4 + n)?)?;
        b = &b[4 + n..];
    }
    Some(())
}
fn ok_status(b: &[u8]) -> Option<()> {
    (b.get(..2)? == [0, 0]).then_some(())
}
pub fn released6(b: &[u8], xid: u32, chosen: Selection) -> bool {
    fn accepted(b: &[u8], xid: u32, chosen: Selection) -> Option<()> {
        if b.get(..1)? != [7] || b.get(1..4)? != &xid.to_be_bytes()[1..] {
            return None;
        }
        let mut client = None;
        let mut server = None;
        let mut status = None;
        tlvs(b.get(4..)?, |code, v| match code {
            1 => client.replace(v).is_none().then_some(()),
            2 => server.replace(v).is_none().then_some(()),
            13 if status.replace(v).is_none() => ok_status(v),
            // Une réponse avec résultat par IA ne confirme pas la libération de tout le lot.
            3 | 4 | 13 | 25 => None,
            _ => Some(()),
        })?;
        (client? == duid(ipv4::LOCAL_MAC) && server? == chosen.server.bytes()).then_some(())
    }
    accepted(b, xid, chosen).is_some()
}
pub fn reply6(b: &[u8], xid: u32, offer: bool) -> Option<Grant> {
    if b.get(..1)? != [if offer { 2 } else { 7 }] || b.get(1..4)? != &xid.to_be_bytes()[1..] {
        return None;
    }
    let (mut client, mut server, mut ia, mut servers, mut pd) = (None, None, None, None, None);
    tlvs(&b[4..], |code, v| {
        let slot = match code {
            1 => &mut client,
            2 => &mut server,
            3 => &mut ia,
            23 => &mut servers,
            25 => &mut pd,
            13 => return ok_status(v),
            14 | 4 => return None,
            _ => return Some(()),
        };
        slot.replace(v).is_none().then_some(())
    })?;
    if client? != duid(ipv4::LOCAL_MAC) {
        return None;
    }
    let server = ServerId::new(server?)?;
    let ia = ia?;
    if number(ia.get(..4)?)? != IAID {
        return None;
    }
    let a = number(ia.get(4..8)?)?;
    let b2 = number(ia.get(8..12)?)?;
    let mut address = None;
    tlvs(ia.get(12..)?, |code, v| match code {
        5 => address.replace(v).is_none().then_some(()),
        13 => ok_status(v),
        _ => Some(()),
    })?;
    let addr = address?;
    let address = Address::V6(addr.get(..16)?.try_into().ok()?);
    if !local_address(address) {
        return None;
    }
    let pref = number(addr.get(16..20)?)?;
    let life = number(addr.get(20..24)?)?;
    tlvs(addr.get(24..)?, |code, v| {
        if code == 13 { ok_status(v) } else { Some(()) }
    })?;
    let (mut t1, mut t2) = timers(life, Some(a), Some(b2), pref)?;
    let (mut valid, mut preferred) = (life, pref);
    let mut prefix = None;
    if let Some(delegation) = pd {
        if number(delegation.get(..4)?)? != 2 {
            return None;
        }
        let mut assigned = None;
        let mut unavailable = false;
        tlvs(delegation.get(12..)?, |code, data| match code {
            26 => assigned.replace(data).is_none().then_some(()),
            13 if data.get(..2)? == [0, 6] => {
                unavailable = true;
                Some(())
            } // NoPrefixAvail
            13 => ok_status(data),
            _ => Some(()),
        })?;
        if unavailable && assigned.is_some() {
            return None;
        }
        if !unavailable {
            let value = assigned?;
            let configured = Prefix6 {
                length: *value.get(8)?,
                network: value.get(9..25)?.try_into().ok()?,
            };
            if configured.length != super::auto_link::PD_LENGTH
                || configured.network != super::auto_link::PD_NETWORK
            {
                return None;
            }
            // IAPREFIX à sous-options inconnues (p. ex. exclusion RFC 6603) : refus du lot.
            if value.len() != 25 {
                return None;
            }
            let pd_pref = number(value.get(..4)?)?;
            let pd_valid = number(value.get(4..8)?)?;
            let (p1, p2) = timers(
                pd_valid,
                Some(number(delegation.get(4..8)?)?),
                Some(number(delegation.get(8..12)?)?),
                pd_pref,
            )?;
            t1 = t1.min(p1);
            t2 = t2.min(p2);
            valid = valid.min(pd_valid);
            preferred = preferred.min(pd_pref);
            prefix = Some(configured);
        }
    }
    let mut dns = [None; 2];
    let entries = servers.unwrap_or(&[]);
    if entries.len() % 16 != 0 || entries.len() > 32 || servers == Some(&[]) {
        return None;
    }
    for (i, s) in entries.chunks_exact(16).enumerate() {
        let a = Address::V6(s.try_into().ok()?);
        if !permitted_dns(a) || dns.contains(&Some(a)) {
            return None;
        }
        dns[i] = Some(a);
    }
    Some(Grant {
        selected: Selection {
            address,
            server,
            prefix,
        },
        t1,
        t2,
        valid,
        preferred,
        route: false,
        dns,
    })
}
