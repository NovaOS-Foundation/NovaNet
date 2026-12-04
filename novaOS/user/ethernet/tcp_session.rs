//! Une autorité IPC dispose d'un port local et d'un pair explicitement délégué.
//! Un enfant en cours par titulaire dans cette fixture. Aucun état alloué sur SYN hors bail.
use super::net_wire::Address;
use super::runtime::{BAD_ARGUMENT, DENIED, LIMIT, REFUSED, REVOKED, TIMED_OUT, WOULD_BLOCK};
use super::tcp_ipc::{self as w, Endpoint, Ip, Message};
use super::tcp_stream::{State, Stream};
use super::tcp_wire::{Route, SYN, Segment};

fn addr(ip: Ip) -> Address {
    match ip {
        Ip::V4(a) => Address::V4(a),
        Ip::V6(a) => Address::V6(a),
    }
}
fn endpoint(addr: Address, port: u16) -> Endpoint {
    Endpoint {
        ip: match addr {
            Address::V4(a) => Ip::V4(a),
            Address::V6(a) => Ip::V6(a),
        },
        port,
    }
}
type Result<T> = core::result::Result<T, u64>;
#[derive(Clone, Copy)]
struct Pending {
    tag: u64,
    handle: u64,
    events: u16,
    expiry: u64,
}
pub struct Grant<'a> {
    pub routes: &'a [Route],
    pub rights: u16,
}
pub struct Lane<'a, const N: usize> {
    owner: u16,
    grant: Grant<'a>,
    #[cfg(ethernet_config)]
    configured_routes: Option<[Route; 2]>,
    rights: u16,
    serial: u32,
    root: Option<u64>,
    child: Option<u64>,
    bound: Option<Endpoint>,
    listen: bool,
    accepted: bool,
    pub route: Option<Route>,
    pub stream: Stream<N>,
    pub departed: bool,
    tag: u64,
    wait: Option<Pending>,
    quiet: [u64; 2],
    pub last_error: u8,
    pub rejected: u64,
}
impl<'a, const N: usize> Lane<'a, N> {
    pub fn new(owner: u16, grant: Grant<'a>) -> Self {
        Self {
            owner,
            grant,
            #[cfg(ethernet_config)]
            configured_routes: None,
            rights: 0,
            serial: 0,
            root: None,
            child: None,
            bound: None,
            listen: false,
            accepted: false,
            route: None,
            stream: Stream::empty(),
            departed: false,
            tag: 0,
            wait: None,
            quiet: [0; 2],
            last_error: 0,
            rejected: 0,
        }
    }
    /// Routes déléguées au port réservé, figées tant que la socket est ouverte.
    #[cfg(ethernet_config)]
    pub fn install_binding(&mut self, routes: [Route; 2]) -> Result<()> {
        if self.bound.is_some() || self.route.is_some() { return Err(DENIED); }
        // Le courtier garde l'ancien tuple en quarantaine. Un autre port a une séquence indépendante.
        if self.configured_routes.is_some_and(|old| old[0].local != routes[0].local || old[0].local_port != routes[0].local_port) {
            self.quiet[Self::family(routes[0].local)] = 0;
        }
        self.configured_routes=Some(routes);
        Ok(())
    }
    fn authorized_routes(&self) -> &[Route] {
        #[cfg(ethernet_config)]
        if let Some(routes) = &self.configured_routes {
            return routes;
        }
        self.grant.routes
    }
    pub fn listening(&self)->bool {self.listen}
    pub fn has_socket(&self) -> bool { self.root.is_some() || self.route.is_some() }
    fn handle(&mut self) -> Result<u64> {
        self.serial = self.serial.checked_add(1).ok_or(LIMIT)?;
        Ok((u64::from(self.owner) + 1) << 32 | u64::from(self.serial))
    }
    pub fn ticket(&mut self, n: u64) -> bool {
        if n <= self.tag {
            return false;
        }
        self.wait = None;
        self.tag = n;
        true
    }
    fn family(a: Address) -> usize {
        usize::from(matches!(a, Address::V6(_)))
    }
    pub fn peer(&self) -> Option<Address> {
        if self.departed {
            return None;
        }
        if self.route.is_some() && !self.stream.needs_link() {
            return None;
        }
        self.route.map(|r| r.remote).or_else(|| {
            self.bound.filter(|_| self.listen).and_then(|e| {
                self.authorized_routes()
                    .iter()
                    .find(|r| r.local == addr(e.ip) && r.local_port == e.port)
                    .map(|r| r.remote)
            })
        })
    }
    fn forget(&mut self, now: u64) {
        if let Some(r) = self.route.take() {
            self.quiet[Self::family(r.local)] = now.saturating_add(120)
        }
        self.stream = Stream::empty();
        self.child = None;
        self.accepted = false;
    }
    pub fn revoke(&mut self, now: u64) {
        self.forget(now);
        self.bound = None;
        self.listen = false;
        self.root = None;
        self.rights = 0;
        self.wait = None;
        self.departed = true;
    }
    pub fn reap(&mut self, now: u64) {
        self.stream.expire(now);
        if self.stream.reset_pending {
            return;
        }
        if self.route.is_some()
            && self.child.is_none()
            && matches!(
                self.stream.state,
                State::Reset | State::TimedOut | State::Closed
            )
        {
            self.forget(now);
        } else if self.route.is_some()
            && self.listen
            && !self.accepted
            && matches!(
                self.stream.state,
                State::TimedOut | State::Reset | State::Closed
            )
        {
            self.forget(now);
        }
    }
    pub fn input(
        &mut self,
        r: Route,
        s: Segment,
        now: u64,
        random: &mut impl FnMut() -> Option<u32>,
    ) {
        if self.departed || !self.authorized_routes().contains(&r) {
            return;
        }
        if self.route == Some(r) {
            self.stream.receive(s, now);
            return;
        }
        if self.route.is_some()
            || self.bound != Some(endpoint(r.local, r.local_port))
            || !self.listen
            || s.flags != SYN
            || now < self.quiet[Self::family(r.local)]
        {
            self.rejected = self.rejected.saturating_add(1);
            return;
        }
        let Some(isn) = random() else {
            self.last_error = REFUSED as u8;
            return;
        };
        let Ok(h) = self.handle() else {
            self.last_error = LIMIT as u8;
            return;
        };
        self.child = Some(h);
        self.route = Some(r);
        self.accepted = false;
        self.stream.open(isn, Self::family(r.local) != 0, Some(s));
    }
    fn ready(&self, handle: u64, events: u16) -> Result<u16> {
        if self.departed {
            return Err(REVOKED);
        }
        let connected = self.child == Some(handle) && self.accepted;
        let listener = self.root == Some(handle) && self.listen;
        if !connected && !listener {
            return Err(if self.root == Some(handle) {
                BAD_ARGUMENT
            } else {
                REVOKED
            });
        }
        if (events & (w::READABLE | w::ACCEPTABLE) != 0 && self.rights & w::RX == 0)
            || (events & w::WRITABLE != 0 && self.rights & w::TX == 0)
        {
            return Err(DENIED);
        }
        if (events & w::ACCEPTABLE != 0 && !listener)
            || (listener && events & (w::WRITABLE | w::READABLE) != 0)
        {
            return Err(BAD_ARGUMENT);
        }
        let mut ready = 0;
        if connected {
            if self.stream.readable() {
                ready |= w::READABLE
            }
            if self.stream.writable() {
                ready |= w::WRITABLE
            }
            if matches!(
                self.stream.state,
                State::Reset | State::Closed | State::TimedOut | State::TimeWait
            ) {
                ready |= w::TERMINAL
            }
        }
        if listener
            && !self.accepted
            && matches!(self.stream.state, State::Established | State::CloseWait)
        {
            ready |= w::ACCEPTABLE
        }
        let got = ready & (events | w::TERMINAL);
        if got == 0 { Err(WOULD_BLOCK) } else { Ok(got) }
    }
    /// L'attente est une observation. Une expiration IPC ou un nouveau ticket ne consomme aucun octet.
    pub fn dispatch(
        &mut self,
        m: &Message,
        now: u64,
        random: &mut impl FnMut() -> Option<u32>,
    ) -> Option<Message> {
        match self.operate(m, now, random) {
            Ok(r) => Some(r),
            Err(WOULD_BLOCK) if m.op == w::WAIT && m.offset != 0 => {
                self.wait = Some(Pending {
                    tag: self.tag,
                    handle: m.handle,
                    events: m.value,
                    expiry: now.saturating_add(u64::from(m.offset).div_ceil(250) + 1),
                });
                None
            }
            Err(e) => {
                self.last_error = e as u8;
                let mut r = Message::new(m.op, m.handle);
                r.status = e as u8;
                Some(r)
            }
        }
    }
    pub fn wake(&mut self, now: u64) -> Option<(u64, Message)> {
        let wait = self.wait?;
        let mut r = Message::new(w::WAIT, wait.handle);
        match self.ready(wait.handle, wait.events) {
            Ok(events) => r.value = events,
            Err(WOULD_BLOCK) if now < wait.expiry => return None,
            Err(WOULD_BLOCK) => r.status = TIMED_OUT as u8,
            Err(e) => r.status = e as u8,
        }
        self.wait = None;
        Some((wait.tag, r))
    }
    pub fn operate(
        &mut self,
        m: &Message,
        now: u64,
        random: &mut impl FnMut() -> Option<u32>,
    ) -> Result<Message> {
        if self.departed {
            return Err(REVOKED);
        }
        if !w::valid(m) {
            return Err(BAD_ARGUMENT);
        }
        let mut reply = Message::new(m.op, m.handle);
        if m.op == w::SOCKET {
            if self.root.is_some() || self.route.is_some() {
                return Err(LIMIT);
            }
            if m.value & !self.grant.rights != 0 {
                return Err(DENIED);
            }
            let h = self.handle()?;
            self.root = Some(h);
            self.rights = m.value;
            reply.handle = h;
            return Ok(reply);
        }
        let root = self.root == Some(m.handle);
        let connected = self.child == Some(m.handle) && self.accepted;
        if !root && !connected {
            return Err(REVOKED);
        }
        match m.op {
            w::BIND if root && self.bound.is_none() => {
                let e = m.endpoint.ok_or(BAD_ARGUMENT)?;
                let ip = addr(e.ip);
                if !self.authorized_routes()
                    .iter()
                    .any(|r| r.local == ip && r.local_port == e.port)
                {
                    return Err(DENIED);
                }
                self.bound = Some(e);
            }
            w::LISTEN if root && self.bound.is_some() && self.route.is_none() => {
                if self.rights & w::RX == 0 {
                    return Err(DENIED);
                }
                self.listen = true;
            }
            w::ACCEPT if root && self.listen => {
                if self.accepted
                    || !matches!(self.stream.state, State::Established | State::CloseWait)
                {
                    return Err(WOULD_BLOCK);
                }
                let r = self.route.ok_or(WOULD_BLOCK)?;
                reply.endpoint = Some(endpoint(r.remote, r.remote_port));
                reply.handle = self.child.ok_or(REVOKED)?;
                self.accepted = true;
            }
            w::CONNECT if root && !self.listen && self.route.is_none() => {
                if self.rights & w::TX == 0 {
                    return Err(DENIED);
                }
                let e = m.endpoint.ok_or(BAD_ARGUMENT)?;
                let local = self.bound.ok_or(BAD_ARGUMENT)?;
                let r = Route {
                    local: addr(local.ip),
                    remote: addr(e.ip),
                    local_port: local.port,
                    remote_port: e.port,
                };
                if !self.authorized_routes().contains(&r)
                    || Self::family(r.local) != Self::family(r.remote)
                {
                    return Err(DENIED);
                }
                if now < self.quiet[Self::family(r.local)] {
                    return Err(WOULD_BLOCK);
                }
                self.stream
                    .open(random().ok_or(REFUSED)?, Self::family(r.local) != 0, None);
                self.route = Some(r);
                self.child = self.root;
                self.accepted = true;
            }
            w::SEND if connected => {
                if self.rights & w::TX == 0 {
                    return Err(DENIED);
                }
                if self.stream.write_closed() {
                    return Err(REFUSED);
                }
                let n = self.stream.send(&m.data[..m.len]).ok_or(self.io_error())?;
                if n == 0 {
                    return Err(WOULD_BLOCK);
                }
                reply.value = n as u16;
            }
            w::RECV if connected => {
                if self.rights & w::RX == 0 {
                    return Err(DENIED);
                }
                reply.len = self
                    .stream
                    .recv(&mut reply.data[..usize::from(m.value)])
                    .ok_or(self.io_error())?;
            }
            w::SHUTDOWN if connected => {
                if self.rights & w::TX == 0 {
                    return Err(DENIED);
                }
                if !self.stream.shutdown() {
                    return Err(self.io_error());
                }
            }
            w::WAIT => reply.value = self.ready(m.handle, m.value)?,
            w::STATUS => {
                reply.value = if connected {
                    self.stream.state as u16
                } else if self.listen {
                    0x101
                } else if self.bound.is_some() {
                    0x100
                } else {
                    0
                };
                reply.offset = self.rights;
                reply.data[0] = self.last_error;
                reply.data[1..3].copy_from_slice(&self.stream.rto().to_le_bytes());
                reply.data[3..11].copy_from_slice(&self.stream.retransmissions.to_le_bytes());
                reply.len = 11;
            }
            w::CLOSE => {
                if connected {
                    if matches!(self.stream.state, State::Established | State::CloseWait) {
                        self.stream.close();
                    }
                    if matches!(self.stream.state, State::SynSent | State::SynReceived) {
                        self.forget(now);
                    }
                    self.child = None;
                }
                if root {
                    if self.listen && !self.accepted {
                        self.forget(now)
                    }
                    self.root = None;
                    self.bound = None;
                    self.listen = false;
                }
                self.reap(now);
            }
            w::REVOKE => self.revoke(now),
            _ => return Err(BAD_ARGUMENT),
        }
        Ok(reply)
    }
    fn io_error(&self) -> u64 {
        match self.stream.state {
            State::TimedOut => TIMED_OUT,
            State::Reset | State::Closed | State::TimeWait | State::LastAck | State::Closing => {
                REFUSED
            }
            _ => WOULD_BLOCK,
        }
    }
}

#[path = "ecoute_pci.rs"]
pub mod ecoute;
