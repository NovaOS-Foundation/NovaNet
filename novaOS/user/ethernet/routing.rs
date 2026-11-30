//! Table de routage appartenant au service IP. Les voisins sont indexés par prochain saut.
use super::net_wire::{Address, Interface};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prefix {
    pub network: Address,
    pub bits: u8,
}

impl Prefix {
    fn parts(a: Address) -> (u128, u8) {
        match a {
            Address::V4(v) => (u32::from_be_bytes(v) as u128, 32),
            Address::V6(v) => (u128::from_be_bytes(v), 128),
        }
    }

    pub fn containing(a: Address, bits: u8) -> Option<Self> {
        let (value, width) = Self::parts(a);
        let shift = u32::from(width.checked_sub(bits)?);
        let network = value & u128::MAX.checked_shl(shift).unwrap_or(0);
        let address = match a {
            Address::V4(_) => Address::V4((network as u32).to_be_bytes()),
            Address::V6(_) => Address::V6(network.to_be_bytes()),
        };
        Some(Self {
            network: address,
            bits,
        })
    }

    pub fn canonical(self) -> bool {
        Self::containing(self.network, self.bits) == Some(self)
    }

    pub fn covers(self, a: Address) -> bool {
        Self::containing(a, self.bits) == Some(self)
    }

    pub fn includes(self, p: Prefix) -> bool {
        self.bits <= p.bits && self.covers(p.network) && p.canonical()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    pub prefix: Prefix,
    pub gateway: Address,
}

/// Les bornes sont des quotas du lanceur. Les deux banques rendent la publication atomique.
#[derive(Clone, Copy)]
pub struct Config<'a, const N: usize> {
    pub interface: Interface<'a>,
    entries: [Option<Route>; N],
}
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub locals4: &'a [[u8; 4]],
    pub locals6: &'a [[u8; 16]],
    pub direct4: Prefix,
    pub direct6: Prefix,
    pub gateways: &'a [Address],
    pub routes: &'a [Route],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    Denied,
    Full,
    Stale,
}

pub fn unicast(addr: Address) -> bool {
    match addr {
        Address::V4(a) => a[0] != 0 && a[0] != 127 && a[0] < 224,
        Address::V6(a) => {
            a != [0; 16]
                && a != 1u128.to_be_bytes()
                && a[0] != 255
                && !(a[..10] == [0; 10] && a[10..12] == [255, 255])
        }
    }
}

impl<'a, const N: usize> Config<'a, N> {
    pub fn new(interface: Interface<'a>) -> Self {
        Self {
            interface,
            entries: [None; N],
        }
    }
    pub fn routes(&self) -> impl Iterator<Item = Route> + '_ {
        self.entries.iter().flatten().copied()
    }
    pub fn set_route(&mut self, route: Route) -> Result<(), Error> {
        if !route.prefix.canonical()
            || !unicast(route.gateway)
            || core::mem::discriminant(&route.prefix.network)
                != core::mem::discriminant(&route.gateway)
        {
            return Err(Error::Invalid);
        }
        if let Some(existing) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|r| r.prefix == route.prefix)
        {
            *existing = route;
            return Ok(());
        }
        *self
            .entries
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Error::Full)? = Some(route);
        Ok(())
    }
    pub fn remove_route(&mut self, prefix: Prefix) -> Result<(), Error> {
        let slot = self
            .entries
            .iter_mut()
            .find(|s| s.is_some_and(|r| r.prefix == prefix))
            .ok_or(Error::Invalid)?;
        *slot = None;
        Ok(())
    }
    pub fn validate(&self, policy: &Policy) -> Result<(), Error> {
        let i = &self.interface;
        if !i.valid() {
            return Err(Error::Invalid);
        }
        let connected4 = Prefix::containing(Address::V4(i.v4), i.prefix4).ok_or(Error::Invalid)?;
        let connected6 = Prefix::containing(Address::V6(i.v6), i.prefix6).ok_or(Error::Invalid)?;
        if !policy.locals4.contains(&i.v4)
            || !policy.locals6.contains(&i.v6)
            || !policy.direct4.includes(connected4)
            || !policy.direct6.includes(connected6)
        {
            return Err(Error::Denied);
        }
        for r in self.routes() {
            if !i.on_link(r.gateway)
                || !policy.gateways.contains(&r.gateway)
                || !policy
                    .routes
                    .iter()
                    .any(|p| p.gateway == r.gateway && p.prefix.includes(r.prefix))
            {
                return Err(Error::Denied);
            }
            if r.prefix == connected4 || r.prefix == connected6 {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
    pub fn next_hop(&self, dest: Address) -> Option<Address> {
        let i = &self.interface;
        if !unicast(dest)
            || matches!(dest,Address::V4(v) if v == i.v4)
            || matches!(dest,Address::V6(v) if v == i.v6)
        {
            return None;
        }
        let (local, bits) = match dest {
            Address::V4(_) => (Address::V4(i.v4), i.prefix4),
            Address::V6(_) => (Address::V6(i.v6), i.prefix6),
        };
        let connected = Prefix::containing(local, bits)?.covers(dest);
        if connected && !i.on_link(dest) {
            return None;
        }
        match self
            .routes()
            .filter(|r| r.prefix.covers(dest) && (!connected || r.prefix.bits > bits))
            .max_by_key(|r| r.prefix.bits)
        {
            Some(r) => Some(r.gateway),
            None if connected => Some(dest),
            None => None,
        }
    }
}

pub struct Table<'a, const N: usize> {
    pub current: Config<'a, N>,
    generation: u64,
    policy: Policy<'a>,
}

impl<'a, const N: usize> Table<'a, N> {
    pub fn new(current: Config<'a, N>, policy: Policy<'a>) -> Result<Self, Error> {
        current.validate(&policy)?;
        Ok(Self {
            current,
            generation: 1,
            policy,
        })
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn publish(&mut self, expected: u64, candidate: Config<'a, N>) -> Result<u64, Error> {
        if expected != self.generation {
            return Err(Error::Stale);
        }
        candidate.validate(&self.policy)?;
        // Le bail Ethernet et les MAC admises appartiennent au lanceur.
        if candidate.interface.mac != self.current.interface.mac
            || candidate.interface.links != self.current.interface.links
        {
            return Err(Error::Denied);
        }
        let next = self.generation.checked_add(1).ok_or(Error::Full)?;
        self.current = candidate;
        self.generation = next;
        Ok(next)
    }
}
