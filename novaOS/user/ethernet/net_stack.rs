//! État détenu par une seule session Ethernet et son époque.
use super::ipv4::{Direction, Kind, Message};
use super::net_wire::{self as wire, Address, Interface, Mac, Packet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    Empty,
    Pending(Address, u64),
    Known(Address, Mac, u64),
}
impl Slot {
    fn address(self) -> Option<Address> {
        match self {
            Self::Empty => None,
            Self::Pending(a, _) | Self::Known(a, _, _) => Some(a),
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Send(usize),
    Answer(usize),
    Resolved(Address),
    Neighbor(Mac, u64),
    Matched(Address, u16, u16),
    Invalid,
    Unmatched,
    Waiting,
    Full,
    Closed,
}

/// Le corps reste emprunté tant que la requête est en vol.
#[derive(Clone, Copy)]
pub struct Request<'p> {
    addr: Address,
    mac: Mac,
    msg: Message<'p>,
    until: u64,
}

pub struct Stack<'a, 'p> {
    cfg: Interface<'a>,
    slots: &'a mut [Slot],
    last: u64,
    open: bool,
    requests: &'a mut [Option<Request<'p>>],
}
impl<'a, 'p> Stack<'a, 'p> {
    pub fn open(
        cfg: Interface<'a>,
        slots: &'a mut [Slot],
        requests: &'a mut [Option<Request<'p>>],
    ) -> Option<Self> {
        if !cfg.valid() || slots.is_empty() || requests.is_empty() {
            return None;
        }
        slots.fill(Slot::Empty);
        requests.fill(None);
        Some(Self {
            cfg,
            slots,
            last: 0,
            open: true,
            requests,
        })
    }
    /// Le service détient le seul écrivain. Les liaisons et requêtes de l'ancienne génération expirent.
    pub fn reconfigure(&mut self, cfg: Interface<'a>) -> bool {
        if !self.open || !cfg.valid() { return false; }
        self.cfg=cfg;
        self.slots.fill(Slot::Empty);
        self.requests.fill(None);
        true
    }
    fn tick(&mut self, now: u64) -> bool {
        if !self.open {
            return false;
        }
        if now < self.last {
            self.slots.fill(Slot::Empty);
            self.requests.fill(None);
        }
        self.last = now;
        for slot in self.slots.iter_mut() {
            if matches!(slot, Slot::Known(_,_,end)|Slot::Pending(_,end) if now>=*end) {
                *slot = Slot::Empty
            }
        }
        for entry in self.requests.iter_mut() {
            if entry.is_some_and(|request| now >= request.until) {
                *entry = None;
            }
        }
        true
    }
    fn binding(&self, addr: Address) -> Option<(Mac, u64)> {
        self.slots.iter().find_map(|s| match *s {
            Slot::Known(a, m, until) if a == addr => Some((m, until)),
            _ => None,
        })
    }
    pub fn resolving(&mut self, now: u64) -> bool { self.tick(now) && self.slots.iter().any(|s|matches!(s,Slot::Pending(..))) }
    pub fn verified_neighbor(&mut self, addr: Address, mac: Mac, now: u64) -> bool {
        self.tick(now) && self.binding(addr).is_some_and(|(m, _)| m == mac)
    }
    pub fn close(&mut self) {
        self.slots.fill(Slot::Empty);
        self.requests.fill(None);
        self.open = false;
    }
    /// Une demande sans voisin émet uniquement ARP/NS. Relancer après Resolved.
    pub fn request(
        &mut self,
        addr: Address,
        id: u16,
        seq: u16,
        data: &'p [u8],
        now: u64,
        out: &mut [u8],
    ) -> Action {
        if !self.open {
            return Action::Closed;
        }
        if data.len()
            > match addr {
                Address::V4(_) => 1472,
                Address::V6(_) => 1452,
            }
        {
            return Action::Invalid;
        }
        let resolution = self.resolve(addr, now, out);
        let Action::Neighbor(mac, expiry) = resolution else {
            return resolution;
        };
        if self
            .requests
            .iter()
            .flatten()
            .any(|r| r.addr == addr && r.msg.id == id && r.msg.seq == seq)
        {
            return Action::Waiting;
        }
        let Some(entry) = self.requests.iter_mut().find(|r| r.is_none()) else {
            return Action::Full;
        };
        let msg = Message {
            kind: Kind::Request,
            id,
            seq,
            data,
        };
        let Some(n) = wire::echo(&self.cfg, addr, mac, &msg, out) else {
            return Action::Invalid;
        };
        *entry = Some(Request {
            addr,
            mac,
            msg,
            until: expiry.min(now.saturating_add(5)),
        });
        Action::Send(n)
    }
    /// Résolution sur le lien. Neighbor contient la MAC et la date d'expiration.
    pub fn resolve(&mut self, addr: Address, now: u64, out: &mut [u8]) -> Action {
        if !self.tick(now) {
            return Action::Closed;
        }
        if !self.cfg.on_link(addr) {
            return Action::Invalid;
        }
        if let Some((mac, until)) = self.binding(addr) {
            return Action::Neighbor(mac, until);
        }
        if self.slots.iter().any(|s| s.address() == Some(addr)) {
            return Action::Waiting;
        }
        let Some(slot) = self.slots.iter_mut().find(|s| **s == Slot::Empty) else {
            return Action::Full;
        };
        let Some(n) = wire::neighbor(&self.cfg, addr, None, out) else {
            return Action::Invalid;
        };
        let Some(end) = now.checked_add(5) else {
            return Action::Invalid;
        };
        *slot = Slot::Pending(addr, end);
        Action::Send(n)
    }
    pub fn receive(&mut self, frame: &[u8], now: u64, out: &mut [u8]) -> Action {
        if !self.tick(now) {
            return Action::Closed;
        }
        let Some(f) = wire::decode(&self.cfg, frame, Direction::Rx) else {
            return Action::Invalid;
        };
        let bound = self.binding(f.remote);
        if bound.is_some_and(|(m, _)| m != f.mac) {
            return Action::Unmatched;
        }
        match f.packet {
            Packet::Advert => {
                let Some(slot) = self
                    .slots
                    .iter_mut()
                    .find(|s| matches!(s,Slot::Pending(a,_) if *a==f.remote))
                else {
                    return Action::Unmatched;
                };
                let Some(end) = now.checked_add(60) else {
                    return Action::Invalid;
                };
                *slot = Slot::Known(f.remote, f.mac, end);
                Action::Resolved(f.remote)
            }
            Packet::Ask => wire::neighbor(&self.cfg, f.remote, Some(f.mac), out)
                .map_or(Action::Invalid, Action::Send),
            Packet::Echo(msg) if msg.kind == Kind::Request => {
                // Réponse directe à cette trame admise. Aucun apprentissage implicite.
                let reply = Message {
                    kind: Kind::Reply,
                    ..msg
                };
                wire::echo(&self.cfg, f.remote, f.mac, &reply, out)
                    .map_or(Action::Invalid, Action::Answer)
            }
            Packet::Echo(msg) => {
                if let Some(entry) = self.requests.iter_mut().find(|entry| {
                    entry.is_some_and(|q| {
                        q.addr == f.remote
                            && q.mac == f.mac
                            && q.msg.id == msg.id
                            && q.msg.seq == msg.seq
                            && q.msg.data == msg.data
                    })
                }) {
                    *entry = None;
                    Action::Matched(f.remote, msg.id, msg.seq)
                } else {
                    Action::Unmatched
                }
            }
        }
    }
}
