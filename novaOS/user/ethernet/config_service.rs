//! Autorité par canal attribué par le lanceur. Les brouillons ne contiennent aucune capacité matérielle.
use super::config_ipc::{self as ipc, Frame, Op};
use super::net_wire::Address;
use super::routing::{Config, Error, Prefix, Route, Table};
use super::runtime::{BAD_ARGUMENT, DENIED, LIMIT, REFUSED, REVOKED};
use core::net::IpAddr;
pub fn address(ip: IpAddr) -> Address {
    match ip {
        IpAddr::V4(v) => Address::V4(v.octets()),
        IpAddr::V6(v) => Address::V6(v.octets()),
    }
}
pub fn public(a: Address) -> IpAddr {
    match a {
        Address::V4(a) => a.into(),
        Address::V6(a) => a.into(),
    }
}
fn status(e: Error) -> u64 {
    match e {
        Error::Invalid => BAD_ARGUMENT,
        Error::Denied => DENIED,
        Error::Full => LIMIT,
        Error::Stale => REVOKED,
    }
}
pub struct Authority<'a, const N: usize> {
    rights: u16,
    draft: Option<(u64, Config<'a, N>)>,
    last_tag: u64,
}
impl<'a, const N: usize> Authority<'a, N> {
    pub fn new(rights: u16) -> Self {
        Self {
            rights,
            draft: None,
            last_tag: 0,
        }
    }
    pub fn revoke(&mut self) {
        self.rights = 0;
        self.draft = None;
    }
    pub fn ticket(&mut self, tag: u64) -> bool {
        if tag <= self.last_tag {
            return false;
        }
        self.last_tag = tag;
        true
    }
    pub fn apply(&mut self, table: &mut Table<'a, N>, q: &Frame) -> Result<Frame, u64> {
        if self.rights == 0 {
            return Err(REVOKED);
        }
        if !q.valid_request() {
            return Err(BAD_ARGUMENT);
        }
        let mut r = Frame::new(q.op);
        r.generation = table.generation();
        let iface = table.current.interface;
        match q.op {
            Op::PortStatus => return Err(if self.rights & ipc::OBSERVE==0 {DENIED} else {REFUSED}),
            Op::Close => {
                self.revoke();
                return Ok(r);
            }
            Op::Discover => {
                r.value = self.rights;
                return Ok(r);
            }
            Op::Interface4 | Op::Interface6 | Op::Route => {
                if self.rights & ipc::OBSERVE == 0 {
                    return Err(DENIED);
                }
                match q.op {
                    Op::Interface4 => {
                        r.address = Some(iface.v4.into());
                        r.prefix = iface.prefix4;
                    }
                    Op::Interface6 => {
                        r.address = Some(iface.v6.into());
                        r.prefix = iface.prefix6;
                    }
                    _ => {
                        if q.generation != table.generation() {
                            return Err(REVOKED);
                        }
                        if let Some(route) = table.current.routes().nth(usize::from(q.value)) {
                            r.address = Some(public(route.prefix.network));
                            r.prefix = route.prefix.bits;
                            r.gateway = Some(public(route.gateway));
                        }
                    }
                }
                return Ok(r);
            }
            _ => {}
        }
        if self.rights & ipc::CONFIGURE == 0 {
            return Err(DENIED);
        }
        if q.generation != table.generation() {
            self.draft = None;
            return Err(REVOKED);
        }
        if q.op == Op::Begin {
            if self.draft.is_some() {
                return Err(REFUSED);
            }
            self.draft = Some((q.generation, table.current));
            return Ok(r);
        }
        let (base, candidate) = self.draft.as_mut().ok_or(REFUSED)?;
        if *base != q.generation {
            self.draft = None;
            return Err(REVOKED);
        }
        match q.op {
            Op::Abort => self.draft = None,
            Op::Address => match q.address.ok_or(BAD_ARGUMENT)? {
                IpAddr::V4(a) => {
                    candidate.interface.v4 = a.octets();
                    candidate.interface.prefix4 = q.prefix;
                }
                IpAddr::V6(a) => {
                    candidate.interface.v6 = a.octets();
                    candidate.interface.prefix6 = q.prefix;
                }
            },
            Op::Install | Op::Remove => {
                let prefix = Prefix {
                    network: address(q.address.ok_or(BAD_ARGUMENT)?),
                    bits: q.prefix,
                };
                if q.op == Op::Remove {
                    candidate.remove_route(prefix).map_err(status)?;
                } else {
                    candidate
                        .set_route(Route {
                            prefix,
                            gateway: address(q.gateway.ok_or(BAD_ARGUMENT)?),
                        })
                        .map_err(status)?;
                }
            }
            Op::Commit => {
                r.generation = table.publish(*base, *candidate).map_err(status)?;
                self.draft = None;
            }
            _ => return Err(BAD_ARGUMENT),
        }
        Ok(r)
    }
}
