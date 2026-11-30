//! Politique, temporisations et publication dans le service existant, un seul écrivain.
use super::{
    auto_ipc as ipc, auto_link as link, cfg,
    config_hub::Hub,
    config_ipc, config_link,
    config_service::{address, public},
    dhcp::{self, Grant, Phase},
    dns, ipv4,
    net_wire::{self, Address},
    routing::{Prefix, Route},
    runtime::*,
};
use ipc::ResultRow as Row;
type Random = fn() -> Option<u32>;
#[derive(Clone, Copy)]
struct Binding {
    grant: Grant,
    start: u64,
    previous: Address,
    route: Option<Route>,
}
#[derive(Clone, Copy)]
struct Lease {
    phase: Option<Phase>,
    xid: u32,
    since: u64,
    next: u64,
    interval: u64,
    selected: Option<dhcp::Selection>,
    sent: bool,
    bound: Option<Binding>,
}
impl Lease {
    const NEW: Self = Self {
        phase: None,
        xid: 0,
        since: 0,
        next: 0,
        interval: 1,
        selected: None,
        sent: false,
        bound: None,
    };
    fn start(&mut self, phase: Phase, now: u64, random: Random) -> Result<()> {
        self.xid = random().ok_or(REFUSED)?;
        self.sent = false;
        self.selected = self.bound.map(|b| b.grant.selected);
        self.phase = Some(phase);
        self.since = now;
        self.next = now;
        self.interval = 1;
        Ok(())
    }
}
#[derive(Clone, Copy)]
struct Cached {
    name: dns::Name,
    kind: u8,
    addr: core::net::IpAddr,
    expires: u64,
}
#[derive(Clone, Copy)]
struct Query {
    tag: u64,
    op: u8,
    name: dns::Name,
    kind: u8,
    original: dns::Name,
    hops: u8,
    alias_until: u64,
    index: usize,
    server: Address,
    id: u16,
    port: u16,
    deadline: u64,
    sent: bool,
}
#[derive(Clone, Copy)]
struct PartialName {
    data: [u8; 253],
    size: usize,
    kind: u8,
    tag: u64,
}
pub struct Service {
    lease: [Lease; 2],
    dns_generation: u64,
    static_dns: Option<[Option<Address>; 4]>,
    queries: [Option<Query>; 2],
    parts: [Option<PartialName>; 2],
    // Deux réponses conservées par titulaire dans ce profil à deux applications.
    cache: [[Option<Cached>; 2]; 2],
    next_slot: [usize; 2],
    rights: [u16; 2],
}
fn route4() -> Route {
    Route {
        prefix: Prefix {
            network: Address::V4([198, 51, 100, 0]),
            bits: 24,
        },
        gateway: config_link::GW4,
    }
}
fn ip(hub: &Hub, i: usize) -> Address {
    if i == 0 {
        Address::V4(hub.table.current.interface.v4)
    } else {
        Address::V6(hub.table.current.interface.v6)
    }
}
fn answer(i: usize, tag: u64, op: u8, res: Result<Row>) -> Result<()> {
    let (row, e) = match res {
        Ok(v) => (v, 0),
        Err(e) => (Row::EMPTY, e as u8),
    };
    send_frame(cfg(81 + 2 * i), tag, &row.encode(op, e), 0, false)
}
impl Service {
    pub fn new(rights: [u16; 2], now: u64, random: Random) -> Result<Self> {
        let mut s = Self {
            lease: [Lease::NEW; 2],
            dns_generation: 1,
            static_dns: None,
            queries: [None; 2],
            parts: [None; 2],
            cache: [[None; 2]; 2],
            next_slot: [0; 2],
            rights,
        };
        for l in &mut s.lease {
            l.start(Phase::Discover, now, random)?
        }
        Ok(s)
    }
    pub fn manages(&self) -> bool {
        self.lease.iter().any(|l| l.phase.is_some())
    }
    /// NCFG publie l’origine et l’adresse sous la même génération et le seul droit OBSERVE.
    pub fn interface_origin(&self, mut reply: config_ipc::Frame) -> config_ipc::Frame {
        if reply.status == 0 {
            let family = match reply.op {
                config_ipc::Op::Interface4 => 0,
                config_ipc::Op::Interface6 => 1,
                _ => return reply,
            };
            reply.value = u16::from(self.lease[family].bound.is_some());
        }
        reply
    }
    pub fn disconnect(&mut self, i: usize) {
        self.parts[i] = None;
        self.rights[i] = 0;
        self.queries[i] = None;
        self.cache[i] = [None; 2];
    }
    pub fn invalidate(&mut self) -> Result<()> {
        self.dns_generation = self.dns_generation.checked_add(1).ok_or(LIMIT)?;
        self.cache = [[None; 2]; 2];
        self.parts = [None; 2];
        for i in 0..2 {
            if let Some(q) = self.queries[i].take() {
                let _ = answer(i, q.tag, q.op, Err(REVOKED));
            }
        }
        Ok(())
    }
    fn servers(&self) -> [Option<Address>; 4] {
        if let Some(list) = self.static_dns {
            return list;
        }
        let mut list = [None; 4];
        let mut count = 0;
        for binding in self.lease.iter().filter_map(|l| l.bound) {
            for a in binding.grant.dns.into_iter().flatten() {
                if !list.contains(&Some(a)) {
                    list[count] = Some(a);
                    count += 1;
                }
            }
        }
        list
    }
    fn apply(&mut self, i: usize, grant: Option<Grant>, now: u64, hub: &mut Hub) -> Result<()> {
        let old = self.lease[i].bound;
        let mut next = hub.table.current;
        let previous = old.map(|v| v.previous).unwrap_or_else(|| ip(hub, i));
        let previous_route = if let Some(b) = old {
            b.route
        } else {
            next.routes().find(|r| r.prefix == route4().prefix)
        };
        let selected = grant.map(|g| g.selected.address).unwrap_or(previous);
        match selected {
            Address::V4(v) => next.interface.v4 = v,
            Address::V6(v) => next.interface.v6 = v,
        }
        if i == 0 {
            let _ = next.remove_route(route4().prefix);
            if let Some(r) = if grant.is_some_and(|g| g.route) {
                Some(route4())
            } else {
                previous_route
            } {
                next.set_route(r).map_err(|_| LIMIT)?;
            }
        }
        // Le préfixe IPv6 et ses routes restent administrés indépendamment de IA_NA.
        let changed = selected != ip(hub, i)
            || (i == 0
                && next.routes().find(|r| r.prefix == route4().prefix)
                    != hub
                        .table
                        .current
                        .routes()
                        .find(|r| r.prefix == route4().prefix))
            || old.map(|b| b.grant.dns) != grant.map(|g| g.dns)
            || old.and_then(|b| b.grant.selected.prefix) != grant.and_then(|g| g.selected.prefix);
        if changed {
            hub.table
                .publish(hub.table.generation(), next)
                .map_err(|_| REFUSED)?;
        }
        self.lease[i].bound = grant.map(|g| Binding {
            grant: g,
            start: now,
            previous,
            route: previous_route,
        });
        self.lease[i].selected = grant.map(|g| g.selected);
        self.lease[i].phase = grant.map(|_| Phase::Bound);
        if changed {
            self.invalidate()?;
        }
        Ok(())
    }
    fn lookup(
        &mut self,
        i: usize,
        tag: u64,
        op: u8,
        kind: u8,
        body: &[u8],
        now: u64,
        random: Random,
    ) -> Result<Option<Row>> {
        let name = dns::Name::parse(body).ok_or(BAD_ARGUMENT)?;
        for entry in self.cache[i].iter().flatten() {
            if entry.name == name && entry.kind == kind && now < entry.expires {
                return Ok(Some(Row {
                    state: 1,
                    value: (entry.expires - now) as u32,
                    address: Some(entry.addr),
                    ..Row::EMPTY
                }));
            }
        }
        if self.queries[i].is_some() {
            return Err(WOULD_BLOCK);
        }
        let server = self.servers()[0].ok_or(u64::from(ipc::NO_SERVER))?;
        let (id, port) = self.tuple(random)?;
        self.queries[i] = Some(Query {
            tag,
            op,
            name,
            kind,
            original: name,
            hops: 0,
            alias_until: u64::MAX,
            index: 0,
            server,
            id,
            port,
            deadline: now,
            sent: false,
        });
        Ok(None)
    }
    fn tuple(&self, random: Random) -> Result<(u16, u16)> {
        for _ in 0..8 {
            let n = random().ok_or(REFUSED)?;
            let id = n as u16;
            let low = *link::DNS_PORTS.start();
            let port = low + ((n >> 16) % (65536 - u32::from(low))) as u16;
            if !self.queries.iter().flatten().any(|q| q.port == port) {
                return Ok((id, port));
            }
        }
        Err(LIMIT)
    }
    fn command(
        &mut self,
        i: usize,
        tag: u64,
        bytes: &[u8],
        now: u64,
        hub: &Hub,
        random: Random,
    ) -> Result<Option<Row>> {
        let (op, arg, data) = ipc::parse(bytes).ok_or(BAD_ARGUMENT)?;
        let required = match op {
            ipc::LEASE | ipc::SERVERS | ipc::PREFIX => config_ipc::OBSERVE,
            ipc::LOOKUP | ipc::NAME_START | ipc::NAME_MORE | ipc::NAME_END => ipc::RESOLVE_RIGHT,
            _ => config_ipc::CONFIGURE,
        };
        if self.rights[i] & required == 0 {
            return Err(DENIED);
        }
        let f = usize::from(arg == 6);
        let mut row = Row {
            generation: self.dns_generation,
            ..Row::EMPTY
        };
        match op {
            ipc::PREFIX => {
                if let Some(b) = self.lease[1].bound
                    && let Some(prefix) = b.grant.selected.prefix
                {
                    row.address = Some(prefix.network.into());
                    row.state = prefix.length;
                    row.value = b
                        .start
                        .saturating_add(b.grant.preferred.min(b.grant.valid).into())
                        .saturating_sub(now) as u32;
                }
            }
            ipc::LEASE => {
                let l = self.lease[f];
                row.address = Some(public(ip(hub, f)));
                row.state = match l.phase {
                    None => 0,
                    Some(Phase::Discover) => 1,
                    Some(Phase::Request) => 2,
                    Some(Phase::Bound) => 3,
                    Some(Phase::Renew) => 4,
                    Some(Phase::Rebind) => 5,
                    Some(Phase::Release) => 6,
                };
                if let Some(b) = l.bound {
                    let left = |d: u32| b.start.saturating_add(d.into()).saturating_sub(now) as u32;
                    row.value = left(b.grant.valid.min(b.grant.preferred));
                    row.renew_in = left(b.grant.t1);
                    row.rebind_in = left(b.grant.t2);
                }
            }
            ipc::RENEW => {
                let l = &mut self.lease[f];
                l.start(
                    if l.bound.is_some() {
                        Phase::Renew
                    } else {
                        Phase::Discover
                    },
                    now,
                    random,
                )?;
            }
            ipc::RELEASE => {
                let l = &mut self.lease[f];
                if l.bound.is_some() {
                    l.start(Phase::Release, now, random)?
                } else {
                    l.phase = None
                }
            }
            ipc::SERVERS => {
                row.address = self.servers()[usize::from(arg)].map(public);
                row.state = u8::from(self.static_dns.is_some());
            }
            ipc::SET => {
                let mut servers = [None; 4];
                for (j, b) in data.chunks_exact(17).enumerate() {
                    let a = address(ipc::unpack(b).ok_or(BAD_ARGUMENT)?);
                    if !link::permitted_dns(a) || servers.contains(&Some(a)) {
                        return Err(DENIED);
                    }
                    servers[j] = Some(a);
                }
                self.static_dns = (!data.is_empty()).then_some(servers);
                self.invalidate()?;
            }
            ipc::LOOKUP => {
                self.parts[i] = None;
                return self.lookup(i, tag, op, arg, data, now, random);
            }
            ipc::NAME_START | ipc::NAME_MORE | ipc::NAME_END => {
                let mut part = if op == ipc::NAME_START {
                    PartialName {
                        data: [0; 253],
                        size: 0,
                        kind: arg,
                        tag,
                    }
                } else {
                    let p = self.parts[i].take().ok_or(BAD_ARGUMENT)?;
                    if p.tag.checked_add(1) != Some(tag) || p.kind != arg {
                        return Err(REVOKED);
                    }
                    p
                };
                let end = part.size + data.len();
                part.data
                    .get_mut(part.size..end)
                    .ok_or(BAD_ARGUMENT)?
                    .copy_from_slice(data);
                part.tag = tag;
                part.size = end;
                if op == ipc::NAME_END {
                    return self.lookup(i, tag, op, arg, &part.data[..end], now, random);
                }
                self.parts[i] = Some(part);
            }
            _ => return Err(BAD_ARGUMENT),
        }
        Ok(Some(row))
    }
    pub fn dispatch(
        &mut self,
        i: usize,
        tag: u64,
        bytes: &[u8],
        now: u64,
        hub: &mut Hub,
        random: Random,
    ) -> Result<()> {
        if tag >> 56 != 0x4e || !hub.control[i].ticket(tag) {
            return Ok(());
        }
        let op = bytes.get(5).copied().unwrap_or(0);
        match self.command(i, tag, bytes, now, hub, random) {
            Ok(None) => Ok(()),
            r => answer(i, tag, op, r.map(|row| row.unwrap_or(Row::EMPTY))),
        }
    }
    pub fn tick(
        &mut self,
        now: u64,
        hub: &mut Hub,
        random: Random,
        mut tx: impl FnMut(link::Path, &[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut payload = [0; 512];
        for i in 0..2 {
            if let Some(b) = self.lease[i].bound {
                let age = now.saturating_sub(b.start);
                if age >= u64::from(b.grant.valid.min(b.grant.preferred)) {
                    self.apply(i, None, now, hub)?;
                    self.lease[i].start(Phase::Discover, now, random)?;
                } else if age >= b.grant.t2.into()
                    && matches!(self.lease[i].phase, Some(Phase::Bound | Phase::Renew))
                {
                    self.lease[i].start(Phase::Rebind, now, random)?;
                } else if age >= b.grant.t1.into() && self.lease[i].phase == Some(Phase::Bound) {
                    self.lease[i].start(Phase::Renew, now, random)?;
                }
            }
            if self.lease[i].phase == Some(Phase::Release)
                && self.lease[i].bound.is_none()
                && now.saturating_sub(self.lease[i].since) >= 8
            {
                self.lease[i] = Lease::NEW;
                continue;
            }
            if self.lease[i].phase == Some(Phase::Request)
                && now.saturating_sub(self.lease[i].since) >= 30
            {
                self.lease[i].start(Phase::Discover, now, random)?;
            }
            let l = self.lease[i];
            let Some(p) = l.phase else { continue };
            if p == Phase::Bound || now < l.next {
                continue;
            }
            let (path, n) = if i == 0 {
                let direct = matches!(p, Phase::Renew | Phase::Release);
                let initial = matches!(p, Phase::Discover | Phase::Request);
                let local = if initial {
                    Address::V4([0; 4])
                } else {
                    l.selected.ok_or(REFUSED)?.address
                };
                (
                    link::Path {
                        local,
                        remote: Address::V4(if direct { link::SERVER4 } else { [255; 4] }),
                        mac: if direct {
                            ipv4::PEER_MAC
                        } else {
                            net_wire::BROADCAST
                        },
                        port: 68,
                        server: 67,
                    },
                    dhcp::request4(
                        p,
                        l.xid,
                        l.selected,
                        now.saturating_sub(l.since).min(65535) as u16,
                        &mut payload,
                    ),
                )
            } else {
                let secs = now
                    .saturating_sub(l.since)
                    .saturating_mul(100)
                    .min(u64::from(u16::MAX)) as u16;
                (
                    link::Path {
                        local: Address::V6(link::LL),
                        remote: Address::V6(link::MULTI6),
                        mac: link::MCAST,
                        port: 546,
                        server: 547,
                    },
                    dhcp::request6(p, l.xid, l.selected, secs, &mut payload),
                )
            };
            tx(path, &payload[..n.ok_or(BAD_ARGUMENT)?])?;
            self.lease[i].sent = true;
            if p == Phase::Release && l.bound.is_some() {
                self.apply(i, None, now, hub)?;
                if i == 1 {
                    self.lease[i].phase = Some(p);
                    self.lease[i].selected = l.selected;
                }
            }
            if self.lease[i].phase.is_some() {
                self.lease[i].next = now.saturating_add(l.interval);
                self.lease[i].interval = (l.interval * 2).min(64);
            }
        }
        for i in 0..2 {
            let Some(mut q) = self.queries[i] else {
                continue;
            };
            if q.sent && now < q.deadline {
                continue;
            }
            if q.sent {
                q.index += 1;
                let Some(server) = self.servers().get(q.index).copied().flatten() else {
                    self.queries[i] = None;
                    let _ = answer(i, q.tag, q.op, Err(TIMED_OUT));
                    continue;
                };
                q.server = server;
                (q.id, q.port) = self.tuple(random)?;
            }
            let n = dns::query(q.id, &q.name, q.kind.into(), &mut payload).ok_or(BAD_ARGUMENT)?;
            let local = ip(hub, usize::from(matches!(q.server, Address::V6(_))));
            let mac = config_link::mac_for(q.server).ok_or(DENIED)?;
            if hub.table.current.next_hop(q.server) != Some(q.server) {
                return Err(DENIED);
            }
            tx(
                link::Path {
                    local,
                    remote: q.server,
                    mac,
                    port: q.port,
                    server: 53,
                },
                &payload[..n],
            )?;
            q.deadline = now.saturating_add(2);
            q.sent = true;
            self.queries[i] = Some(q);
        }
        Ok(())
    }
    pub fn receive(
        &mut self,
        path: link::Path,
        bytes: &[u8],
        now: u64,
        hub: &mut Hub,
        random: Random,
    ) -> Result<bool> {
        if path.server == 53 {
            for i in 0..2 {
                let Some(mut q) = self.queries[i] else {
                    continue;
                };
                if !q.sent
                    || q.server != path.remote
                    || q.port != path.port
                    || now >= q.deadline
                    || ip(hub, usize::from(matches!(path.local, Address::V6(_)))) != path.local
                {
                    continue;
                }
                let Some(reply) = dns::response(bytes, q.id, &q.name, q.kind.into()) else {
                    return Ok(false);
                };
                let result = match reply {
                    dns::Reply::Alias(target, ttl) if target != q.original && q.hops < 8 => {
                        q.alias_until = q.alias_until.min(now.saturating_add(ttl.into()));
                        q.hops += 1;
                        q.name = target;
                        q.sent = false;
                        (q.id, q.port) = self.tuple(random)?;
                        self.queries[i] = Some(q);
                        return Ok(true);
                    }
                    dns::Reply::Alias(_, _) => Err(ipc::DNS_SERVER_ERROR.into()),
                    dns::Reply::Answer(a) => {
                        let ttl = u64::from(a.ttl).min(q.alias_until.saturating_sub(now)) as u32;
                        if ttl > 0 {
                            let slot = self.next_slot[i];
                            self.next_slot[i] = (slot + 1) % self.cache[i].len();
                            self.cache[i][slot] = Some(Cached {
                                name: q.original,
                                kind: q.kind,
                                addr: a.address,
                                expires: now.saturating_add(ttl.into()),
                            });
                        }
                        Ok(Row {
                            state: 0,
                            value: ttl,
                            address: Some(a.address),
                            ..Row::EMPTY
                        })
                    }
                    dns::Reply::Missing => Err(ipc::NO_DATA.into()),
                    dns::Reply::Truncated => Err(ipc::DNS_TRUNCATED.into()),
                    dns::Reply::Server(_)
                        if self.servers().get(q.index + 1).is_some_and(Option::is_some) =>
                    {
                        q.deadline = now;
                        self.queries[i] = Some(q);
                        return Ok(true);
                    }
                    dns::Reply::Server(_) => Err(ipc::DNS_SERVER_ERROR.into()),
                };
                self.queries[i] = None;
                let _ = answer(i, q.tag, q.op, result);
                return Ok(true);
            }
            return Ok(false);
        }
        let i = usize::from(path.server == 547);
        let l = self.lease[i];
        let offer = l.phase == Some(Phase::Discover);
        if i == 1
            && l.sent
            && l.phase == Some(Phase::Release)
            && l.selected.is_some_and(|s| dhcp::released6(bytes, l.xid, s))
        {
            self.lease[i] = Lease::NEW;
            return Ok(true);
        }
        if !l.sent
            || !matches!(
                l.phase,
                Some(Phase::Discover | Phase::Request | Phase::Renew | Phase::Rebind)
            )
        {
            return Ok(false);
        }
        if i == 0 && !offer && path.local == Address::V4([255; 4]) && dhcp::nak4(bytes, l.xid) {
            self.apply(0, None, now, hub)?;
            self.lease[0].start(Phase::Discover, now, random)?;
            self.lease[0].next = now.saturating_add(1);
            return Ok(true);
        }
        let grant = if i == 0 {
            dhcp::reply4(bytes, l.xid, offer)
        } else {
            dhcp::reply6(bytes, l.xid, offer)
        };
        let Some(g) = grant else { return Ok(false) };
        if i == 0 && path.local != Address::V4([255; 4]) && path.local != g.selected.address {
            return Ok(false);
        }
        if !offer && l.selected != Some(g.selected) {
            return Ok(false);
        }
        if offer {
            self.lease[i].start(Phase::Request, now, random)?;
            self.lease[i].selected = Some(g.selected);
            if i == 0 {
                self.lease[i].xid = l.xid
            }
        } else {
            self.apply(i, Some(g), now, hub)?;
        }
        Ok(true)
    }
}
