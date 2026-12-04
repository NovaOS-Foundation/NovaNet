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
                a.selected != g.selected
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
