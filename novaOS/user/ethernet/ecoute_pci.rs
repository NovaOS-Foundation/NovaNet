// SPDX-License-Identifier: MIT
//! Un écouteur par canal IPC. Chaque tuple délégué conserve son propre
//! moteur de flux, sa minuterie et son silence après fermeture.
use super::*;

pub struct Ecoute<'a, const N: usize, const R: usize> {
    pub voies: [Lane<'a, N>; R],
    quota: usize,
    suivant: usize,
    ticket: u64,
    attente: Option<Pending>,
    pub satures: u64,
}
impl<'a, const N: usize, const R: usize> Ecoute<'a, N, R> {
    pub fn new(routes: &'a [Route; R], quota: usize) -> Result<Self> {
        if quota == 0 || quota > R || R >= usize::from(u16::MAX) {
            return Err(LIMIT);
        }
        for (i, r) in routes.iter().enumerate() {
            if r.local != routes[0].local
                || r.local_port != routes[0].local_port
                || r.remote_port == 0
                || routes[..i].contains(r)
            {
                return Err(DENIED);
            }
        }
        // Le titulaire actif du banc utilise le préfixe zéro. Les préfixes
        // restants sont privés à ce canal. Aucun handle n'est une autorité IPC.
        Ok(Self {
            voies: core::array::from_fn(|i| {
                Lane::new(
                    (i + 1) as u16,
                    Grant {
                        routes: core::slice::from_ref(&routes[i]),
                        rights: w::RX | w::TX,
                    },
                )
            }),
            quota,
            suivant: 0,
            ticket: 0,
            attente: None,
            satures: 0,
        })
    }
    pub fn input(&mut self, r: Route, s: Segment, t: u64, alea: &mut impl FnMut() -> Option<u32>) {
        for v in &mut self.voies {
            v.reap(t)
        }
        let Some(i) = self
            .voies
            .iter()
            .position(|v| v.authorized_routes().contains(&r))
        else {
            return;
        };
        if self.voies[i].route.is_none()
            && self.voies.iter().filter(|v| v.route.is_some()).count() >= self.quota
        {
            if s.flags == SYN {
                self.satures = self.satures.saturating_add(1);
            }
            return;
        }
        self.voies[i].input(r, s, t, alea)
    }
    fn voie(&self, h: u64) -> Result<usize> {
        self.voies
            .iter()
            .position(|v| v.child == Some(h) && v.accepted)
            .ok_or(REVOKED)
    }
    fn choisi(&self) -> Option<usize> {
        (0..R).map(|j| (self.suivant + j) % R).find(|&i| {
            let v = &self.voies[i];
            v.root.is_some_and(|h| v.ready(h, w::ACCEPTABLE).is_ok())
        })
    }
    fn pret(&self, h: u64, events: u16) -> Result<u16> {
        if self.voies[0].root == Some(h) {
            let i = self.choisi().unwrap_or(0);
            self.voies[i].ready(h, events)
        } else {
            self.voies[self.voie(h)?].ready(h, events)
        }
    }
    fn operation(&mut self, m: &Message, t: u64) -> Result<Message> {
        if !w::valid(m) {
            return Err(BAD_ARGUMENT);
        }
        let v = &mut self.voies[0];
        if v.departed {
            return Err(REVOKED);
        }
        if m.op == w::SOCKET {
            let r = v.operate(m, t, &mut || None)?;
            for autre in &mut self.voies[1..] {
                autre.root = Some(r.handle);
                autre.rights = m.value;
            }
            return Ok(r);
        }
        let racine = v.root == Some(m.handle);
        if m.op == w::WAIT {
            let mut rep = Message::new(m.op, m.handle);
            rep.value = self.pret(m.handle, m.value)?;
            return Ok(rep);
        }
        if !racine {
            let i = self.voie(m.handle)?;
            if m.op == w::REVOKE {
                return Err(DENIED);
            }
            return self.voies[i].operate(m, t, &mut || None);
        }
        match m.op {
            w::BIND | w::LISTEN => {
                if self.voies.iter().any(|v| v.route.is_some()) {
                    return Err(DENIED);
                }
                let r = self.voies[0].operate(m, t, &mut || None)?;
                let (b, l) = (self.voies[0].bound, self.voies[0].listen);
                for autre in &mut self.voies[1..] {
                    autre.bound = b;
                    autre.listen = l;
                }
                Ok(r)
            }
            w::ACCEPT => {
                if !self.voies[0].listen {
                    return Err(BAD_ARGUMENT);
                }
                let i = self.choisi().ok_or(WOULD_BLOCK)?;
                let r = self.voies[i].operate(m, t, &mut || None)?;
                self.suivant = (i + 1) % R;
                Ok(r)
            }
            w::REVOKE => {
                for v in &mut self.voies {
                    v.revoke(t);
                }
                Ok(Message::new(m.op, m.handle))
            }
            w::CLOSE => {
                if self.voies.iter().any(|v| v.route.is_some()) {
                    return Err(WOULD_BLOCK);
                }
                for v in &mut self.voies {
                    v.operate(m, t, &mut || None)?;
                }
                Ok(Message::new(m.op, m.handle))
            }
            w::STATUS => self.voies[0].operate(m, t, &mut || None),
            _ => Err(DENIED),
        }
    }
    // Une attente par canal synchrone du SDK. Un nouveau ticket annule
    // uniquement l'observation, jamais le flux d'un autre enfant.
    pub fn dispatch(&mut self, tag: u64, m: &Message, t: u64) -> Result<Option<Message>> {
        if tag <= self.ticket {
            return Err(DENIED);
        }
        self.ticket = tag;
        self.attente = None;
        match self.operation(m, t) {
            Ok(r) => Ok(Some(r)),
            Err(WOULD_BLOCK) if m.op == w::WAIT && m.offset != 0 => {
                self.attente = Some(Pending {
                    tag,
                    handle: m.handle,
                    events: m.value,
                    expiry: t.saturating_add(u64::from(m.offset).div_ceil(250) + 1),
                });
                Ok(None)
            }
            Err(e) => {
                let mut r = Message::new(m.op, m.handle);
                r.status = e as u8;
                Ok(Some(r))
            }
        }
    }
    pub fn wake(&mut self, t: u64) -> Option<(u64, Message)> {
        let a = self.attente?;
        let mut r = Message::new(w::WAIT, a.handle);
        match self.pret(a.handle, a.events) {
            Ok(v) => r.value = v,
            Err(WOULD_BLOCK) if t < a.expiry => return None,
            Err(WOULD_BLOCK) => r.status = TIMED_OUT as u8,
            Err(e) => r.status = e as u8,
        }
        self.attente = None;
        Some((a.tag, r))
    }
}
