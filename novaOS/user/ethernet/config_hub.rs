//! Multiplexage des canaux applicatifs du service IP. Le lanceur fournit les droits de chaque canal.
use super::{
    config_ipc as c,
    config_service::Authority,
    ipv4,
    net_wire::{self, Address, Mac},
    port_pool::{self, Binding, Ports, Transport},
    routing::{Config, Policy, Prefix, Route, Table},
    runtime::*,
    tcp_ipc as t,
    tcp_session::Lane,
    tcp_wire, udp_ipc as u,
    udp_session::{self, Session},
    udp_wire,
};

const ROUTES: usize = 8; // Budget de routes privées du profil QEMU.
use super::config_link::{self as lab, GW4, GW6, REMOTE4, REMOTE6, v6};
const POLICY: Policy<'static> = Policy {
    locals4: &[[192, 0, 2, 1], [192, 0, 2, 4]],
    locals6: &[v6(1, 1), v6(1, 4)],
    direct4: Prefix {
        network: Address::V4([192, 0, 2, 0]),
        bits: 29,
    },
    direct6: Prefix {
        network: Address::V6(v6(1, 0)),
        bits: 125,
    },
    gateways: &[GW4, GW6],
    routes: &[
        Route {
            prefix: Prefix {
                network: Address::V4([198, 51, 100, 0]),
                bits: 24,
            },
            gateway: GW4,
        },
        Route {
            prefix: Prefix {
                network: Address::V6(v6(2, 0)),
                bits: 64,
            },
            gateway: GW6,
        },
    ],
};
fn peers(v6: bool) -> [Address; 2] {
    [udp_wire::peer(v6), if v6 { REMOTE6 } else { REMOTE4 }]
}
pub struct Hub {
    pub table: Table<'static, ROUTES>,
    pub control: [Authority<'static, ROUTES>; 2],
    pub udp: [Session<1>; 2],
    rights: [u16; 2],
    ports: Ports<32>,
    udp_keys: [Option<Binding>; 2],
    tcp_keys: [Option<Binding>; 2],
    tcp_exposed: [bool; 2],
}
impl Hub {
    pub fn new(rights: [u16; 2]) -> Result<Self> {
        let table = Table::new(Config::new(net_wire::LAB), POLICY).map_err(|_| REFUSED)?;
        Ok(Self {
            table,
            control: rights.map(Authority::new),
            udp: core::array::from_fn(|i| {
                Session::new(udp_session::Grant {
                    principal: i as u16,
                    port: udp_wire::LOCAL_PORTS[i],
                    rights: (if rights[i] & c::LISTEN != 0 { u::RX } else { 0 })
                        | (if rights[i] & c::TRANSMIT != 0 {
                            u::TX
                        } else {
                            0
                        }),
                })
            }),
            rights,
            ports: Ports::new(lab::EPHEMERAL.0, lab::EPHEMERAL.1).ok_or(REFUSED)?,
            udp_keys: [None; 2],
            tcp_keys: [None; 2],
            tcp_exposed: [false; 2],
        })
    }
    fn reserve(&mut self, i: usize, e: u::Endpoint, proto: Transport, now: u64) -> Result<Binding> {
        let local = udp_session::address(e.ip);
        let iface = self.table.current.interface;
        if !matches!(local,Address::V4(a) if a==iface.v4)
            && !matches!(local,Address::V6(a) if a==iface.v6)
        {
            return Err(DENIED);
        }
        let allowed = match proto {
            Transport::Tcp => tcp_wire::LAB_PORTS[i],
            Transport::Udp => udp_wire::LOCAL_PORTS[i],
        };
        self.ports
            .bind(
                i as u64 + 1,
                Binding {
                    transport: proto,
                    local,
                    port: e.port,
                },
                &[allowed],
                false,
                now,
            )
            .map_err(|e| match e {
                port_pool::Error::Denied => DENIED,
                port_pool::Error::Busy => REFUSED,
                port_pool::Error::Full => LIMIT,
            })
    }
    fn drop_binding(&mut self, i: usize, p: Transport, now: u64, hold: u64) {
        let slot = match p {
            Transport::Tcp => &mut self.tcp_keys[i],
            Transport::Udp => &mut self.udp_keys[i],
        };
        if let Some(k) = slot.take() {
            self.ports.release(i as u64 + 1, k, now, hold);
        }
    }
    pub fn reap<const N: usize>(&mut self, i: usize, lane: &Lane<N>, now: u64) {
        if lane.has_socket() {
            self.tcp_exposed[i] |= lane.route.is_some() || lane.listening();
        } else {
            self.drop_binding(
                i,
                Transport::Tcp,
                now,
                if self.tcp_exposed[i] { 120 } else { 0 },
            );
            self.tcp_exposed[i] = false;
        }
    }
    pub fn disconnect(&mut self, i: usize, now: u64) {
        self.control[i].revoke();
        self.udp[i].disconnect();
        self.rights[i] = 0;
        self.drop_binding(i, Transport::Tcp, now, 120);
        self.drop_binding(i, Transport::Udp, now, 120);
    }
    pub fn tcp_bind<const N: usize>(
        &mut self,
        i: usize,
        lane: &mut Lane<N>,
        m: &t::Message,
        now: u64,
        random: &mut impl FnMut() -> Option<u32>,
    ) -> Result<t::Message> {
        if !t::valid(m) || self.tcp_keys[i].is_some() {
            return Err(DENIED);
        }
        let key = self.reserve(i, m.endpoint.ok_or(BAD_ARGUMENT)?, Transport::Tcp, now)?;
        let routes = peers(matches!(key.local, Address::V6(_))).map(|remote| tcp_wire::Route {
            local: key.local,
            remote,
            local_port: key.port,
            remote_port: tcp_wire::LAB_PEER_PORT,
        });
        let mut req = m.clone();
        req.endpoint.as_mut().unwrap().port = key.port;
        let result = lane
            .install_binding(routes)
            .and_then(|()| lane.operate(&req, now, random));
        match result {
            Ok(mut r) => {
                self.tcp_keys[i] = Some(key);
                r.endpoint = req.endpoint;
                Ok(r)
            }
            Err(e) => {
                self.ports.release(i as u64 + 1, key, now, 0);
                Err(e)
            }
        }
    }
    pub fn udp_op(
        &mut self,
        i: usize,
        m: &u::Message,
        now: u64,
        transmit: impl FnMut(u::Endpoint, u16, &[u8]) -> Result<()>,
    ) -> Result<u::Message> {
        if m.op == u::BIND {
            if !m.valid_request() || self.udp_keys[i].is_some() {
                return Err(DENIED);
            }
            let key = self.reserve(i, m.endpoint.ok_or(BAD_ARGUMENT)?, Transport::Udp, now)?;
            let local = u::Endpoint {
                ip: udp_session::ip(key.local),
                port: key.port,
            };
            let remote = peers(matches!(key.local, Address::V6(_))).map(|a| u::Endpoint {
                ip: udp_session::ip(a),
                port: udp_wire::PEER_PORT,
            });
            let mut req = m.clone();
            req.endpoint = Some(local);
            let result = self.udp[i]
                .install_binding(local, remote)
                .and_then(|()| self.udp[i].operation(&req, transmit));
            return match result {
                Ok(mut r) => {
                    self.udp_keys[i] = Some(key);
                    r.endpoint = Some(local);
                    Ok(r)
                }
                Err(e) => {
                    self.ports.release(i as u64 + 1, key, now, 0);
                    Err(e)
                }
            };
        }
        let r = self.udp[i].operation(m, transmit)?;
        if matches!(m.op, u::CLOSE | u::REVOKE) {
            self.drop_binding(i, Transport::Udp, now, 120);
        }
        Ok(r)
    }
    pub fn configure<const N: usize>(
        &mut self,
        i: usize,
        lanes: &[Lane<N>],
        tag: u64,
        frame: &[u8],
        dynamic: bool,
    ) -> Option<c::Frame> {
        if tag >> 56 != 0x4e || !self.control[i].ticket(tag) {
            return None;
        }
        let request = c::Frame::decode(frame);
        let mut error = c::Frame::new(request.map_or(c::Op::Discover, |q| q.op));
        let Some(q) = request else {
            error.status = BAD_ARGUMENT as u8;
            return Some(error);
        };
        let result = if q.op == c::Op::BoundPort && q.valid_request() {
            if self.rights[i] & (c::LISTEN | c::TRANSMIT) == 0 {
                Err(DENIED)
            } else {
                self.active_port(i, q.value == 6)
                    .ok_or(REFUSED)
                    .map(|port| {
                        let mut r = c::Frame::new(q.op);
                        r.value = port;
                        r.generation = self.table.generation();
                        r
                    })
            }
        } else if dynamic && q.op == c::Op::Commit && q.valid_request() {
            Err(DENIED)
        } else if q.op == c::Op::Commit
            && self.rights[i] & c::CONFIGURE != 0
            && (lanes.iter().any(|l| l.has_socket()) || self.udp.iter().any(|s| s.has_socket()))
        {
            Err(WOULD_BLOCK)
        } else {
            self.control[i].apply(&mut self.table, &q)
        };
        Some(result.unwrap_or_else(|e| {
            error.status = e as u8;
            error.generation = self.table.generation();
            error
        }))
    }
    #[cfg(ethernet_auto)]
    pub fn retire_stale<const N: usize>(
        &mut self,
        old: &Config<ROUTES>,
        lanes: &mut [Lane<N>],
        automatic: &mut super::auto_service::Service,
        now: u64,
    ) {
        for (i, lane) in lanes.iter_mut().enumerate() {
            let stale = [self.udp_keys[i], self.tcp_keys[i]]
                .into_iter()
                .flatten()
                .any(|binding| {
                    let v6 = matches!(binding.local, Address::V6(_));
                    let interface = self.table.current.interface;
                    let local = if v6 {
                        Address::V6(interface.v6)
                    } else {
                        Address::V4(interface.v4)
                    };
                    binding.local != local
                        || peers(v6)
                            .iter()
                            .any(|peer| old.next_hop(*peer) != self.table.current.next_hop(*peer))
                });
            if stale {
                lane.revoke(now);
                self.disconnect(i, now);
                automatic.disconnect(i);
            }
        }
    }
    pub fn udp_input(&mut self, packet: &udp_wire::Datagram) -> bool {
        let Some(i) = self.udp_keys.iter().position(|k| {
            k.is_some_and(|b| {
                b.port == packet.local_port
                    && core::mem::discriminant(&b.local) == core::mem::discriminant(&packet.remote)
            })
        }) else {
            return false;
        };
        self.udp[i].push(packet)
    }
    pub fn tcp_owner(&self, r: tcp_wire::Route) -> Option<usize> {
        self.tcp_keys
            .iter()
            .position(|k| k.is_some_and(|b| b.port == r.local_port && b.local == r.local))
    }
    pub fn active_port(&self, i: usize, tcp: bool) -> Option<u16> {
        (if tcp {
            self.tcp_keys[i]
        } else {
            self.udp_keys[i]
        })
        .map(|b| b.port)
    }
    pub fn resolution(&self, remote: Address) -> Option<(Address, Mac)> {
        next(&self.table.current, remote)
    }
}
pub fn next<const N: usize>(config: &Config<N>, remote: Address) -> Option<(Address, Mac)> {
    let hop = config.next_hop(remote)?;
    if !peers(matches!(remote, Address::V6(_))).contains(&remote) {
        return None;
    }
    let mac = if hop == GW4 || hop == GW6 {
        net_wire::LAB.links[1]
    } else {
        ipv4::PEER_MAC
    };
    Some((hop, mac))
}
