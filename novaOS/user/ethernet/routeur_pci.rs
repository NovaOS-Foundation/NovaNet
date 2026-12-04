// SPDX-License-Identifier: MIT
//! Lien privé à deux extrémités du banc 82574L. Une seule délégation /64.
//! Aucune route publique. La sonde ne certifie pas DAD sur un LAN multicast.
use super::{
    auto_link::{LL, SERVER_LL},
    ipv4::{LOCAL_MAC, PEER_MAC},
    net_wire as n,
};
type Ip = [u8; 16];
const ROUTEURS: Ip = [255, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const PREFIXE: [u8; 8] = [32, 1, 13, 184, 0, 48, 0, 0];
const DISTANT: Ip = [32, 1, 13, 184, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
fn adresse() -> Ip {
    let mut a = LL;
    a[..8].copy_from_slice(&PREFIXE);
    a
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Annonce {
    source: Ip,
    passerelle: Ip,
    mac: n::Mac,
    debut: u64,
    route: u64,
    prefere: u64,
    valide: u64,
}
impl Annonce {
    pub fn chemin(&self, t: u64) -> Option<(Ip, Ip, n::Mac)> {
        (self.debut <= t
            && t < self.route.min(self.prefere).min(self.valide)
            && self.passerelle == SERVER_LL
            && self.source[..8] != DISTANT[..8])
            .then_some((self.source, DISTANT, self.mac))
    }
}
fn icmp(f: &[u8]) -> Option<(Ip, Ip, &[u8])> {
    let (s, d, proto, b) = n::datagram6(f)?;
    (proto == 58 && b.len() >= 8 && b[1] == 0 && n::checksum6(s, d, b) == 0).then_some((s, d, b))
}
pub fn annonce(f: &[u8], t: u64) -> Option<Annonce> {
    let (s, d, b) = icmp(f)?;
    if f[..6] != LOCAL_MAC
        || f[6..12] != PEER_MAC
        || s != SERVER_LL
        || d != LL
        || f[21] != 255
        || b.len() < 16
        || b[0] != 134
        || b[5] != 0
        || b[8..16] != [0; 8]
    {
        return None;
    }
    let mut mac = None;
    let mut prefixe = None;
    let mut reste = &b[16..];
    while !reste.is_empty() {
        let n = usize::from(*reste.get(1)?) * 8;
        if n == 0 {
            return None;
        }
        let (o, r) = reste.split_at_checked(n)?;
        reste = r;
        match (o[0], n) {
            (1, 8) if mac.is_none() && o[2..] == PEER_MAC => mac = Some(PEER_MAC),
            (3, 32)
                if prefixe.is_none()
                    && o[2..4] == [64, 0xc0]
                    && o[12..16] == [0; 4]
                    && o[16..24] == PREFIXE
                    && o[24..] == [0; 8] =>
            {
                let v = u32::from_be_bytes(o[4..8].try_into().ok()?);
                let p = u32::from_be_bytes(o[8..12].try_into().ok()?);
                if p > v {
                    return None;
                }
                let mut a = LL;
                a[..8].copy_from_slice(&o[16..24]);
                prefixe = Some((a, p, v));
            }
            _ => return None,
        }
    }
    let (source, p, v) = prefixe?;
    Some(Annonce {
        source,
        passerelle: s,
        mac: mac?,
        debut: t,
        route: t.checked_add(u64::from(u16::from_be_bytes([b[6], b[7]])))?,
        prefere: t.checked_add(u64::from(p))?,
        valide: t.checked_add(u64::from(v))?,
    })
}
fn ecrire(out: &mut [u8], s: Ip, d: Ip, mac: n::Mac, hop: u8, b: &[u8]) -> Option<usize> {
    let f = n::eth(out, 54 + b.len(), LOCAL_MAC, mac, 0x86dd)?;
    n::header6(f, s, d, hop, 58);
    f[54..].copy_from_slice(b);
    n::finish6(f, s, d);
    Some(f.len())
}
pub fn solliciter(out: &mut [u8]) -> Option<usize> {
    let mut b = [0; 16];
    b[0] = 133;
    b[8..10].copy_from_slice(&[1, 1]);
    b[10..].copy_from_slice(&LOCAL_MAC);
    ecrire(out, LL, ROUTEURS, [51, 51, 0, 0, 0, 2], 255, &b)
}
pub fn sonder(out: &mut [u8]) -> Option<usize> {
    let mut b = [0; 24];
    b[0] = 135;
    b[8..].copy_from_slice(&adresse());
    let (d, m) = n::solicited(adresse());
    ecrire(out, [0; 16], d, m, 255, &b)
}
pub fn emettre(a: Annonce, t: u64, defi: u32, out: &mut [u8]) -> Option<usize> {
    let (s, d, m) = a.chemin(t)?;
    let mut b = [0; 12];
    b[0] = 128;
    b[4..8].copy_from_slice(&defi.to_be_bytes());
    b[8..].copy_from_slice(b"Nova");
    ecrire(out, s, d, m, 64, &b)
}
pub fn retour(a: Annonce, t: u64, defi: u32, f: &[u8]) -> bool {
    a.chemin(t).is_some() && admis(f, false) && f[54] == 129 && f[58..62] == defi.to_be_bytes()
}
pub fn admis(f: &[u8], tx: bool) -> bool {
    let Some((s, d, b)) = icmp(f) else {
        return false;
    };
    match (tx, b[0]) {
        (false, 134) => annonce(f, 0).is_some(),
        (true, 133 | 135) => {
            let mut copie = [0; 78];
            let n = if b[0] == 133 {
                solliciter(&mut copie)
            } else {
                sonder(&mut copie)
            };
            n.is_some_and(|n| f == &copie[..n])
        }
        (true, 128) | (false, 129) => {
            b.len() == 12
                && b[8..] == *b"Nova"
                && if tx {
                    s == adresse() && d == DISTANT && f[..6] == PEER_MAC && f[6..12] == LOCAL_MAC
                } else {
                    s == DISTANT && d == adresse() && f[..6] == LOCAL_MAC && f[6..12] == PEER_MAC
                }
        }
        _ => false,
    }
}
