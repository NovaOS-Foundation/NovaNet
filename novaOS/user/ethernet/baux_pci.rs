// SPDX-License-Identifier: MIT
//! Configuration du port privé sur liaison directe. Pas de route implicite.
use super::{
    dhcp::Grant,
    net_wire::{Address, LAB},
    udp_wire,
};

#[derive(Default)]
pub struct Baux {
    dernier: u64,
    actifs: [Option<(Grant, u64)>; 2],
}
impl Baux {
    pub fn actualiser(&mut self, t: u64) -> bool {
        if t < self.dernier {
            self.actifs = [None; 2];
            return false;
        }
        self.dernier = t;
        for slot in &mut self.actifs {
            if slot.is_some_and(|(g, s)| t - s >= u64::from(g.valid.min(g.preferred))) {
                *slot = None
            }
        }
        true
    }
    pub fn installer(&mut self, v6: bool, g: Grant, t: u64, renouveler: bool) -> bool {
        self.appliquer(v6, g, t, renouveler, false)
    }
    pub fn relier(&mut self, v6: bool, g: Grant, t: u64) -> bool {
        self.appliquer(v6, g, t, true, true)
    }
    pub fn t2(&self, v6: bool) -> Option<u64> {
        let (g, s) = self.actifs[usize::from(v6)]?;
        s.checked_add(u64::from(g.t2))
    }
    fn appliquer(&mut self, v6: bool, g: Grant, t: u64, renouveler: bool, rebind: bool) -> bool {
        if !self.actualiser(t) || t.checked_add(u64::from(g.valid)).is_none() {
            return false;
        }
        let local = if v6 {
            Address::V6(LAB.v6)
        } else {
            Address::V4(LAB.v4)
        };
        if g.selected.address != local
            || g.route
            || g.dns != [Some(udp_wire::peer(v6)), None]
            || !(0 < g.t1 && g.t1 < g.t2 && g.t2 < g.preferred && g.preferred <= g.valid)
        {
            return false;
        }
        let slot = &mut self.actifs[usize::from(v6)];
        if slot.is_some() != renouveler
            || slot.is_some_and(|(a, s)| {
                (a.selected != g.selected
                    && !(rebind
                        && a.selected.address == g.selected.address
                        && a.selected.prefix == g.selected.prefix
                        && serveur_pci(v6, g.selected.server.bytes()).is_some()))
                    || t - s < u64::from(a.t1)
                    || (t - s >= u64::from(a.t2)) != rebind
            })
        {
            return false;
        }
        *slot = Some((g, t));
        true
    }
    pub fn actif(&self, v6: bool) -> Option<Grant> {
        Some(self.actifs[usize::from(v6)]?.0)
    }
    pub fn echeance(&self, v6: bool, fin: bool) -> Option<u64> {
        let (g, s) = self.actifs[usize::from(v6)]?;
        s.checked_add(u64::from(if fin { g.preferred.min(g.valid) } else { g.t1 }))
    }
}

// Les deux serveurs du segment virtuel ont des adresses et identités
// distinctes derrière le même port du pair. Aucun apprentissage implicite.
pub fn serveur_pci(v6: bool, id: &[u8]) -> Option<Address> {
    use super::suite_82574 as s;
    match (v6, id) {
        (false, a) if a == s::auto_link::SERVER4 => Some(Address::V4(s::auto_link::SERVER4)),
        (false, a) if a == s::SECOURS4 => Some(Address::V4(s::SECOURS4)),
        (true, b"\x00\x02\x00\x00\x00\x09NovaOS-lab") => Some(Address::V6(s::auto_link::SERVER_LL)),
        (true, b"\x00\x02\x00\x00\x00\x09NovaOS-lab-B") => Some(Address::V6(s::SECOURS6)),
        _ => None,
    }
}

use super::{
    dhcp::{self, Phase, Selection},
    ipv4::PEER_MAC,
    suite_82574::{self, auto_link::*},
};

pub fn requete(
    v6: bool,
    phase: Phase,
    xid: u32,
    choix: Option<Selection>,
    tx: &mut [u8],
) -> Option<usize> {
    let relier = phase == Phase::Rebind;
    let ancien = if relier || phase == Phase::Renew {
        Some(choix?)
    } else {
        None
    };
    let chemin = if v6 {
        Path {
            local: Address::V6(LL),
            remote: Address::V6(MULTI6),
            mac: MCAST,
            port: 546,
            server: 547,
        }
    } else if let Some(a) = ancien {
        Path {
            local: a.address,
            remote: if relier {
                Address::V4([255; 4])
            } else {
                serveur_pci(false, a.server.bytes())?
            },
            mac: if relier { [255; 6] } else { PEER_MAC },
            port: 68,
            server: 67,
        }
    } else {
        Path {
            local: Address::V4([0; 4]),
            remote: Address::V4([255; 4]),
            mac: [255; 6],
            port: 68,
            server: 67,
        }
    };
    let mut b = [0; 1024];
    let n = if v6 {
        dhcp::request6(phase, xid, choix, 0, &mut b)?
    } else {
        let n = dhcp::request4(phase, xid, choix, 0, &mut b)?;
        // Réponse unicast admise avant configuration.
        b[10] = 0;
        n
    };
    suite_82574::encoder_bail(chemin, &b[..n], tx)
}

pub fn reponse(
    v6: bool,
    phase: Phase,
    xid: u32,
    choix: Option<Selection>,
    rep: &[u8],
) -> Option<Grant> {
    let offre = phase == Phase::Discover;
    let (p, b) = suite_82574::decode_bail(rep, false)?;
    let (local, primaire, port, service) = if v6 {
        (Address::V6(LL), Address::V6(SERVER_LL), 546, 547)
    } else {
        (Address::V4(LAB.v4), Address::V4(SERVER4), 68, 67)
    };
    if (p.local, p.port, p.server, p.mac) != (local, port, service, PEER_MAC) {
        return None;
    }
    let g = if v6 {
        dhcp::reply6(b, xid, offre)?
    } else {
        let Address::V4(src) = p.remote else {
            return None;
        };
        dhcp::reponse4(b, xid, offre, src)?
    };
    if g.selected.address
        != if v6 {
            Address::V6(LAB.v6)
        } else {
            Address::V4(LAB.v4)
        }
        || !g.dns.contains(&Some(udp_wire::peer(v6)))
        || serveur_pci(v6, g.selected.server.bytes()) != Some(p.remote)
    {
        return None;
    }
    match (phase, choix) {
        (Phase::Discover, None) if p.remote == primaire => Some(g),
        (Phase::Request, Some(c)) if p.remote == primaire && c == g.selected => Some(g),
        (Phase::Renew, Some(c)) if c == g.selected => Some(g),
        (Phase::Rebind, Some(c))
            if (c.address, c.prefix) == (g.selected.address, g.selected.prefix) =>
        {
            Some(g)
        }
        _ => None,
    }
}
