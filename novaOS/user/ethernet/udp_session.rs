//! État privé d'un titulaire. Les canaux IPC, attribués par le lanceur, identifient le titulaire.
use super::udp_ipc::{self as w, Endpoint, Ip, Message};
use super::{
    net_wire::{Address, LAB},
    runtime::*,
    udp_wire,
};

pub(super) fn address(ip: Ip) -> Address {
    match ip {
        Ip::V4(a) => Address::V4(a),
        Ip::V6(a) => Address::V6(a),
    }
}
pub(super) fn ip(addr: Address) -> Ip {
    match addr {
        Address::V4(a) => Ip::V4(a),
        Address::V6(a) => Ip::V6(a),
    }
}

struct Packet {
    source: Option<Endpoint>,
    len: usize,
    data: [u8; w::MAX],
}
impl Packet {
    const EMPTY: Self = Self {
        source: None,
        len: 0,
        data: [0; w::MAX],
    };
}

/// Le profil attribue un seul tuple par famille à chaque canal authentifié.
pub(super) struct Grant {
    pub principal: u16,
    pub port: u16,
    pub rights: u16,
}
pub(super) struct Wait {
    pub tag: u64,
    pub handle: u64,
    pub start: u64,
    pub expires: u64,
}
impl Wait {
    pub fn new(tag: u64, handle: u64, now: u64, ticks: u16) -> Self {
        Self {
            tag,
            handle,
            start: now,
            expires: now.saturating_add(u64::from(ticks).div_ceil(250) + 1),
        }
    }
    pub fn expired(&self, now: u64) -> bool {
        now < self.start || now >= self.expires
    }
}
pub(super) struct Session<const QUEUE: usize> {
    grant: Grant,
    #[cfg(ethernet_config)]
    configured: Option<(Endpoint, [Endpoint; 2])>,
    sequence: u64,
    generation: u64,
    handle: Option<u64>,
    rights: u16,
    pub retired: bool,
    pub departed: bool,
    used: u8,
    local: Option<Endpoint>,
    dest: Option<Endpoint>,
    expected: usize,
    filled: usize,
    staging: [u8; w::MAX],
    queue: [Packet; QUEUE],
    head: usize,
    count: usize,
    peeked: bool,
    pub waiter: Option<Wait>,
    pub last_error: u8,
    pub drops: u64,
    pub denied_rx: u64,
}
impl<const QUEUE: usize> Session<QUEUE> {
    pub fn new(grant: Grant) -> Self {
        Self {
            grant,
            #[cfg(ethernet_config)]
            configured: None,
            sequence: 0,
            generation: 0,
            handle: None,
            rights: 0,
            retired: false,
            departed: false,
            used: 0,
            local: None,
            dest: None,
            expected: 0,
            filled: 0,
            staging: [0; w::MAX],
            queue: [const { Packet::EMPTY }; QUEUE],
            head: 0,
            count: 0,
            peeked: false,
            waiter: None,
            last_error: 0,
            drops: 0,
            denied_rx: 0,
        }
    }
    #[cfg(ethernet_config)]
    pub fn install_binding(&mut self, local: Endpoint, peers: [Endpoint; 2]) -> Result<()> {
        if self.local.is_some() {return Err(DENIED);}
        self.configured=Some((local,peers));
        Ok(())
    }
    pub fn has_socket(&self) -> bool { self.handle.is_some() }
    #[cfg(ethernet_config)]
    fn binding(&self) -> Option<(Endpoint, [Endpoint; 2])> { self.configured }
    #[cfg(not(ethernet_config))]
    fn binding(&self) -> Option<(Endpoint, [Endpoint; 2])> { None }
    pub fn owns_port(&self, port: u16) -> bool {
        self.binding().map_or(self.grant.port, |(l,_)|l.port) == port
    }
    pub fn receive_peer(&self) -> Option<Address> {
        let local = self.local?;
        (self.rights & w::RX != 0).then(|| udp_wire::peer(matches!(local.ip, Ip::V6(_))))
    }
    pub fn ticket(&mut self, seq: u64) -> bool {
        if seq <= self.sequence {
            return false;
        }
        self.sequence = seq;
        self.waiter = None;
        true
    }
    fn clear(&mut self) {
        self.handle = None;
        self.rights = 0;
        self.local = None;
        self.dest = None;
        self.expected = 0;
        self.filled = 0;
        self.staging.fill(0);
        self.queue.fill_with(|| Packet::EMPTY);
        self.head = 0;
        self.count = 0;
        self.peeked = false;
        self.waiter = None;
    }
    pub fn disconnect(&mut self) {
        self.clear();
        self.retired = true;
        self.departed = true;
    }
    pub fn push(&mut self, d: &udp_wire::Datagram) -> bool {
        let family = ip(d.remote);
        let local_ip = if let Some((local,peers)) = self.binding() {
            if !peers.contains(&Endpoint{ip:family,port:d.remote_port}) { return false; }
            local.ip
        } else {match family {
            Ip::V4(_) => Ip::V4(LAB.v4),
            Ip::V6(_) => Ip::V6(LAB.v6),
        }};
        if self.local
            != Some(Endpoint {
                ip: local_ip,
                port: d.local_port,
            })
            || self.rights & w::RX == 0
        {
            self.denied_rx = self.denied_rx.saturating_add(1);
            return false;
        }
        if self.count == self.queue.len() {
            self.drops = self.drops.saturating_add(1);
            return false;
        }
        let next = (self.head + self.count) % self.queue.len();
        self.queue[next].source = Some(Endpoint {
            ip: family,
            port: d.remote_port,
        });
        self.queue[next].len = d.bytes.len();
        self.queue[next].data[..d.bytes.len()].copy_from_slice(d.bytes);
        self.count += 1;
        true
    }
    pub fn operation(
        &mut self,
        m: &Message,
        mut transmit: impl FnMut(Endpoint, u16, &[u8]) -> Result<()>,
    ) -> Result<Message> {
        if self.retired {
            return Err(REVOKED);
        }
        if !m.valid_request() {
            return Err(BAD_ARGUMENT);
        }
        let mut r = Message::new(m.op, m.handle);
        if m.op == w::CREATE {
            if m.handle != 0
                || m.value == 0
                || m.value & !self.grant.rights != 0
                || m.value & !(w::RX | w::TX) != 0
            {
                return Err(DENIED);
            }
            if self.handle.is_some() {
                return Err(LIMIT);
            }
            self.generation = self
                .generation
                .checked_add(1)
                .filter(|g| *g <= u64::MAX >> 16)
                .ok_or(LIMIT)?;
            r.handle = (self.generation << 16) | u64::from(self.grant.principal);
            self.handle = Some(r.handle);
            self.rights = m.value;
            return Ok(r);
        }
        if self.handle != Some(m.handle) {
            return Err(REVOKED);
        }
        match m.op {
            w::BIND => {
                let dest = m.endpoint.ok_or(BAD_ARGUMENT)?;
                if self.local.is_some() {return Err(DENIED);}
                if let Some((delegated,_))=self.binding() {
                    if delegated!=dest {return Err(DENIED);}
                } else {
                    let bit = match dest.ip {
                        Ip::V4(a) if a == LAB.v4 => 1,
                        Ip::V6(a) if a == LAB.v6 => 2,
                        _ => return Err(DENIED),
                    };
                    if dest.port != self.grant.port || self.used & bit != 0 {return Err(DENIED);}
                    self.used |= bit;
                }
                self.local = Some(dest);
            }
            w::DISARM if self.rights & w::RX != 0 => {
                self.peeked = false;
            }
            w::DISARM => return Err(DENIED),
            w::CAPS => {
                r.value = self.rights;
                r.offset = match self.local.map(|l| l.ip) {
                    Some(Ip::V6(_)) => 1452,
                    _ => 1472,
                };
                r.len = 13;
                r.data[..2]
                    .copy_from_slice(&u16::try_from(QUEUE).map_err(|_| LIMIT)?.to_le_bytes());
                r.data[2..4]
                    .copy_from_slice(&u16::try_from(self.count).map_err(|_| LIMIT)?.to_le_bytes());
                r.data[4..12].copy_from_slice(&self.drops.to_le_bytes());
                r.data[12] = self.last_error;
            }
            w::START_TX => {
                self.dest = None;
                self.filled = 0;
                let local = self.local.ok_or(DENIED)?;
                let dest = m.endpoint.ok_or(BAD_ARGUMENT)?;
                let v6 = matches!(local.ip, Ip::V6(_));
                if self.rights & w::TX == 0
                    || !self.binding().map_or_else(|| address(dest.ip) == udp_wire::peer(v6) && dest.port == udp_wire::PEER_PORT, |(_,peers)| peers.contains(&dest))
                {
                    return Err(DENIED);
                }
                if m.value > if v6 { 1452 } else { 1472 } {
                    return Err(LIMIT);
                }
                self.dest = Some(dest);
                self.expected = m.value.into();
            }
            w::APPEND => {
                if self.rights & w::TX == 0 || self.dest.is_none() {
                    return Err(DENIED);
                }
                let end = self
                    .filled
                    .checked_add(m.len)
                    .filter(|n| *n <= self.expected)
                    .ok_or(LIMIT)?;
                if usize::from(m.offset) != self.filled || m.len == 0 {
                    return Err(BAD_ARGUMENT);
                }
                self.staging[self.filled..end].copy_from_slice(&m.data[..m.len]);
                self.filled = end;
            }
            w::TRANSMIT => {
                if self.rights & w::TX == 0 || self.filled != self.expected {
                    return Err(DENIED);
                }
                let dest = self.dest.take().ok_or(BAD_ARGUMENT)?;
                transmit(
                    dest,
                    self.local.ok_or(DENIED)?.port,
                    &self.staging[..self.filled],
                )?;
            }
            w::READ | w::SLICE | w::CONSUME => {
                if self.rights & w::RX == 0 || self.local.is_none() {
                    return Err(DENIED);
                }
                if self.count == 0 {
                    return Err(WOULD_BLOCK);
                }
                let p = &mut self.queue[self.head];
                if m.op == w::READ {
                    self.peeked = true;
                    r.endpoint = p.source;
                    r.value = p.len as u16;
                } else if !self.peeked {
                    return Err(BAD_ARGUMENT);
                } else if m.op == w::SLICE {
                    let start = usize::from(m.offset);
                    let data = p.data.get(start..p.len).ok_or(BAD_ARGUMENT)?;
                    r.len = data.len().min(w::CHUNK);
                    r.data[..r.len].copy_from_slice(&data[..r.len]);
                } else {
                    *p = Packet::EMPTY;
                    self.head = (self.head + 1) % self.queue.len();
                    self.count -= 1;
                    self.peeked = false;
                }
            }
            w::CLOSE => self.clear(),
            w::REVOKE => {
                self.clear();
                self.retired = true;
            }
            _ => return Err(BAD_ARGUMENT),
        }
        Ok(r)
    }
}
