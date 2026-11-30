//! Réservations de ports par interface, famille et transport. Une entrée appartient à une incarnation.
use super::net_wire::Address;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub transport: Transport,
    pub local: Address,
    pub port: u16,
}

#[derive(Clone, Copy)]
struct Lease {
    key: Binding,
    owner: Option<u64>,
    until: u64,
}

pub struct Ports<const N: usize> {
    entries: [Option<Lease>; N],
    first: u16,
    last: u16,
    cursor: u16,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    Busy,
    Full,
}

impl<const N: usize> Ports<N> {
    /// La plage est la délégation locale du profil et N son budget de réservations.
    pub fn new(first: u16, last: u16) -> Option<Self> {
        (first >= 1024 && first <= last).then_some(Self {
            entries: [None; N],
            first,
            last,
            cursor: first,
        })
    }
    pub fn bind(
        &mut self,
        owner: u64,
        mut key: Binding,
        explicit: &[u16],
        privileged: bool,
        now: u64,
    ) -> Result<Binding, Error> {
        if owner == 0 {
            return Err(Error::Denied);
        }
        for entry in &mut self.entries {
            if entry.is_some_and(|v| v.owner.is_none() && now >= v.until) {
                *entry = None;
            }
        }
        if !self.entries.iter().any(Option::is_none) {
            return Err(Error::Full);
        }
        let ephemeral = key.port == 0;
        if ephemeral {
            let attempts = u32::from(self.last) - u32::from(self.first) + 1;
            for _ in 0..attempts {
                key.port = self.cursor;
                self.cursor = if self.cursor == self.last {
                    self.first
                } else {
                    self.cursor + 1
                };
                if !self.entries.iter().flatten().any(|s| s.key == key) {
                    break;
                }
            }
        } else if !explicit.contains(&key.port) || (key.port < 1024 && !privileged) {
            return Err(Error::Denied);
        }
        if self.entries.iter().flatten().any(|s| s.key == key) {
            return Err(if ephemeral { Error::Full } else { Error::Busy });
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(Error::Full)?;
        *slot = Some(Lease {
            key,
            owner: Some(owner),
            until: 0,
        });
        Ok(key)
    }
    pub fn release(&mut self, owner: u64, key: Binding, now: u64, hold: u64) -> bool {
        let Some(entry) = self
            .entries
            .iter_mut()
            .find(|s| s.is_some_and(|v| v.key == key && v.owner == Some(owner)))
        else {
            return false;
        };
        if hold == 0 {
            *entry = None;
        } else {
            *entry = Some(Lease {
                key,
                owner: None,
                until: now.saturating_add(hold),
            });
        }
        true
    }
}
