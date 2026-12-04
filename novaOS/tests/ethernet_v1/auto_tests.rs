//! Les mêmes codecs, filtres et services qu'en invité. Seules horloge, entropie et IPC sont pilotées.
#![allow(dead_code)]
#[path = "../../abi/net_auto.rs"]
mod auto_ipc;
#[path = "../../abi/net_config.rs"]
mod config_ipc;
#[path = "../../abi/native.rs"]
mod native;
#[path = "../../abi/udp.rs"]
mod udp_ipc;
use udp_ipc as socket_ipc;
#[path = "../../user/ethernet/auto_link.rs"]
mod auto_link;
#[path = "../../user/ethernet/auto_service.rs"]
mod auto_service;
#[path = "../../user/ethernet/config_filter.rs"]
mod config_filter;
#[path = "../../user/ethernet/config_hub.rs"]
mod config_hub;
#[path = "../../user/ethernet/config_link.rs"]
mod config_link;
#[path = "../../user/ethernet/config_service.rs"]
mod config_service;
#[path = "../../user/ethernet/dhcp.rs"]
mod dhcp;
#[path = "../../user/ethernet/dns.rs"]
mod dns;
#[path = "../../user/ethernet/ipv4.rs"]
mod ipv4;
#[path = "../../user/ethernet/net_wire.rs"]
mod net_wire;
#[path = "../../user/ethernet/port_pool.rs"]
mod port_pool;
#[path = "../../user/ethernet/routing.rs"]
mod routing;
#[path = "../../abi/tcp.rs"]
mod tcp_ipc;
#[path = "../../user/ethernet/tcp_session.rs"]
mod tcp_session;
#[path = "../../user/ethernet/tcp_stream.rs"]
mod tcp_stream;
#[path = "../../user/ethernet/tcp_wire.rs"]
mod tcp_wire;
#[path = "../../user/ethernet/udp_session.rs"]
mod udp_session;
#[path = "../../user/ethernet/udp_wire.rs"]
mod udp_wire;
mod runtime {
    pub use super::native::*;
    pub type Result<T> = core::result::Result<T, u64>;
    thread_local! {pub static MAIL:std::cell::RefCell<Vec<(u64,u64,Vec<u8>)>>=const{std::cell::RefCell::new(Vec::new())};}
    pub fn send_frame(key: u64, tag: u64, bytes: &[u8], _: u64, _: bool) -> Result<()> {
        MAIL.with_borrow_mut(|m| m.push((key, tag, bytes.to_vec())));
        Ok(())
    }
}
fn cfg(i: usize) -> u64 {
    i as u64
}
fn random() -> Option<u32> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    Some(N.fetch_add(65537, Ordering::Relaxed))
}
use net_wire::Address;
fn opt4(b: &mut Vec<u8>, n: u8, v: &[u8]) {
    b.extend([n, v.len() as u8]);
    b.extend(v)
}
fn opt6(b: &mut Vec<u8>, n: u16, v: &[u8]) {
    b.extend(n.to_be_bytes());
    b.extend((v.len() as u16).to_be_bytes());
    b.extend(v)
}
fn v4(xid: u32, kind: u8, host: u8, router: u8, server_dns: u8) -> Vec<u8> {
    let mut b = vec![0; 240];
    b[..4].copy_from_slice(&[2, 1, 6, 0]);
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[28..34].copy_from_slice(&ipv4::LOCAL_MAC);
    b[236..].copy_from_slice(&[99, 130, 83, 99]);
    b[16..20].copy_from_slice(&[192, 0, 2, host]);
    opt4(&mut b, 53, &[kind]);
    opt4(&mut b, 54, &[192, 0, 2, 2]);
    opt4(&mut b, 1, &[255, 255, 255, 248]);
    opt4(&mut b, 51, &20u32.to_be_bytes());
    opt4(&mut b, 3, &[192, 0, 2, router]);
    opt4(&mut b, 6, &[192, 0, 2, server_dns]);
    b.push(255);
    b
}
fn v6() -> Vec<u8> {
    let mut b = vec![7, 1, 2, 3];
    let mut duid = vec![0, 3, 0, 1];
    duid.extend(ipv4::LOCAL_MAC);
    opt6(&mut b, 1, &duid);
    opt6(&mut b, 2, &[0, 2, 0, 0, 0, 42, 1]);
    let mut ia = vec![0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 8];
    let mut addr = config_link::v6(1, 4).to_vec();
    addr.extend(10u32.to_be_bytes());
    addr.extend(20u32.to_be_bytes());
    opt6(&mut ia, 5, &addr);
    opt6(&mut b, 3, &ia);
    opt6(&mut b, 23, &config_link::v6(1, 2));
    b
}
#[test]
fn dhcp4_exact_fields_and_bounds() {
    let b = v4(123, 5, 4, 3, 2);
    assert!(dhcp::reply4(&b, 123, false).is_some());
    for end in 0..b.len() {
        assert!(dhcp::reply4(&b[..end], 123, false).is_none())
    }
    for (i, v) in [
        (0, 1),
        (1, 9),
        (2, 5),
        (3, 1),
        (5, 5),
        (24, 1),
        (28, 0),
        (236, 0),
        (239, 0),
    ] {
        let mut bad = b.clone();
        bad[i] = v;
        assert!(dhcp::reply4(&bad, 123, false).is_none());
    }
    for (addr, router, dns) in [(9, 3, 2), (4, 9, 2), (4, 3, 9)] {
        assert!(dhcp::reply4(&v4(123, 5, addr, router, dns), 123, false).is_none());
    }
    let mut bad = b.clone();
    bad.pop();
    opt4(&mut bad, 3, &[192, 0, 2, 3]);
    bad.push(255);
    assert!(dhcp::reply4(&bad, 123, false).is_none());
    let mut nak = vec![0; 240];
    nak.copy_from_slice(&b[..240]);
    nak[16..20].fill(0);
    opt4(&mut nak, 53, &[6]);
    opt4(&mut nak, 54, &[192, 0, 2, 2]);
    nak.push(255);
    assert!(dhcp::nak4(&nak, 123));
    assert!(!dhcp::nak4(&nak, 0));
}
#[test]
fn dhcp6_nested_identity_and_nonrouting() {
    let b = v6();
    let g = dhcp::reply6(&b, 0x010203, false).unwrap();
    assert!(!g.route);
    assert_eq!((g.valid, g.preferred, g.t1, g.t2), (20, 10, 5, 8));
    for end in 0..b.len() {
        // L'option DNS est facultative. Une coupure exactement à sa frontière reste valide.
        assert_eq!(
            dhcp::reply6(&b[..end], 0x010203, false).is_some(),
            end == b.len() - 20
        );
    }
    let mut invalid = b.clone();
    invalid[8] ^= 1;
    assert!(dhcp::reply6(&invalid, 0x010203, false).is_none());
    let mut duplicate = b.clone();
    opt6(&mut duplicate, 2, &[0, 1, 0]);
    assert!(dhcp::reply6(&duplicate, 0x010203, false).is_none());
    let mut denied = b.clone();
    *denied.last_mut().unwrap() = 9;
    assert!(dhcp::reply6(&denied, 0x010203, false).is_none());
    let mut bad = b.clone();
    opt6(&mut bad, 13, &[0, 2]);
    assert!(dhcp::reply6(&bad, 0x010203, false).is_none());
    let mut confirmation = vec![7, 1, 2, 3];
    let mut client = vec![0, 3, 0, 1];
    client.extend(ipv4::LOCAL_MAC);
    opt6(&mut confirmation, 1, &client);
    opt6(&mut confirmation, 2, &[0, 2, 0, 0, 0, 42, 1]);
    opt6(&mut confirmation, 13, &[0, 0]);
    assert!(dhcp::released6(&confirmation, 0x010203, g.selected));
    let mut duplicate_status = confirmation.clone();
    opt6(&mut duplicate_status, 13, &[0, 0]);
    assert!(!dhcp::released6(&duplicate_status, 0x010203, g.selected));
    let mut rejected_ia = vec![0; 12];
    opt6(&mut rejected_ia, 13, &[0, 3]); // NoBinding
    opt6(&mut confirmation, 3, &rejected_ia);
    assert!(!dhcp::released6(&confirmation, 0x010203, g.selected));
}
fn question(id: u16, name: &dns::Name) -> Vec<u8> {
    let mut b = [0; 512];
    let n = dns::query(id, name, 1, &mut b).unwrap();
    b[..n].to_vec()
}
#[test]
fn dns_compression_matching_records_and_ttl() {
    use dns::{Answer, Name, Reply};
    let name = Name::parse(b"A.Test.").unwrap();
    assert_eq!(Some(name), Name::parse(b"a.TEST"));
    let mut b = question(42, &name);
    b[2] = 0x81;
    b[3] = 0x80;
    b[7] = 1;
    let owner = b.len();
    b.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 192, 0, 2, 7]);
    assert_eq!(
        dns::response(&b, 42, &name, 1),
        Some(Reply::Answer(Answer {
            ttl: 5,
            address: [192, 0, 2, 7].into()
        }))
    );
    for end in 0..b.len() {
        assert!(dns::response(&b[..end], 42, &name, 1).is_none())
    }
    for p in [0, owner, owner + 1, 255] {
        let mut bad = b.clone();
        bad[owner + 1] = p as u8;
        assert!(dns::response(&bad, 42, &name, 1).is_none());
    }
    assert!(dns::response(&b, 41, &name, 1).is_none());
    assert!(dns::response(&b, 42, &name, 28).is_none());
    assert!(dns::response(&b, 42, &Name::parse(b"b.test").unwrap(), 1).is_none());
    b[owner + 6] = 0x80;
    assert!(matches!(
        dns::response(&b, 42, &name, 1),
        Some(Reply::Answer(Answer { ttl: 0, .. }))
    ));
    b[owner + 2..owner + 4].copy_from_slice(&5u16.to_be_bytes());
    b[owner + 10..owner + 12].copy_from_slice(&2u16.to_be_bytes());
    b.truncate(owner + 12);
    b.extend([0xc0, 14]);
    assert!(matches!(
        dns::response(&b, 42, &name, 1),
        Some(Reply::Alias(_, 0))
    ));
}
#[test]
fn names_and_ipc_have_validated_bounds() {
    for s in [&b""[..], b"bad..test", b".", b"a\0b", &[b'x'; 64]] {
        assert!(dns::Name::parse(s).is_none())
    }
    let max = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    assert!(dns::Name::parse(max.as_bytes()).is_some());
    assert!(dns::Name::parse((max + "e").as_bytes()).is_none());
    let mut b = [0; 128];
    let n = auto_ipc::request(auto_ipc::LOOKUP, 1, b"x.test", &mut b).unwrap();
    for end in 0..8 {
        assert!(auto_ipc::parse(&b[..end]).is_none());
    }
    assert!(auto_ipc::parse(&b[..n]).is_some());
    b[7] = 1;
    assert!(auto_ipc::parse(&b[..n]).is_none());
}
struct Harness {
    service: auto_service::Service,
    hub: config_hub::Hub,
    tag: u64,
}
impl Harness {
    fn new() -> Self {
        let rights = [19, 17];
        Self {
            service: auto_service::Service::new(rights, 100, random).unwrap(),
            hub: config_hub::Hub::new(rights).unwrap(),
            tag: 0x4e00_0000_0000_0000,
        }
    }
    fn tick(&mut self, now: u64) -> Vec<(auto_link::Path, Vec<u8>)> {
        let mut v = vec![];
        self.service
            .tick(now, &mut self.hub, random, |p, b| {
                v.push((p, b.to_vec()));
                Ok(())
            })
            .unwrap();
        v
    }
    fn cmd(&mut self, i: usize, op: u8, arg: u8, data: &[u8]) -> Option<(u8, auto_ipc::ResultRow)> {
        let mut b = [0; 128];
        let n = auto_ipc::request(op, arg, data, &mut b).unwrap();
        self.tag += 1;
        self.service
            .dispatch(i, self.tag, &b[..n], 101, &mut self.hub, random)
            .unwrap();
        runtime::MAIL.with_borrow_mut(|m| {
            m.iter()
                .position(|(key, tag, _)| *key == cfg(81 + i * 2) && *tag == self.tag)
                .and_then(|j| auto_ipc::ResultRow::decode(&m.remove(j).2, op))
        })
    }
    fn r4(&mut self, body: &[u8], now: u64) -> bool {
        let p = auto_link::Path {
            local: Address::V4([255; 4]),
            remote: Address::V4(auto_link::SERVER4),
            mac: ipv4::PEER_MAC,
            port: 68,
            server: 67,
        };
        self.service
            .receive(p, body, now, &mut self.hub, random)
            .unwrap()
    }
}
#[test]
fn invalid_renewal_retains_last_valid_atomic_generation() {
    let mut h = Harness::new();
    let interface = config_ipc::Frame::new(config_ipc::Op::Interface4);
    assert_eq!(h.service.interface_origin(interface).value, 0);
    let packets = h.tick(100);
    let discover = &packets.iter().find(|p| p.0.server == 67).unwrap().1;
    let xid = u32::from_be_bytes(discover[4..8].try_into().unwrap());
    assert!(h.r4(&v4(xid, 2, 4, 3, 2), 100));
    assert!(!h.r4(&v4(xid, 5, 4, 3, 2), 100));
    h.tick(100);
    assert!(!h.r4(&v4(xid, 5, 1, 3, 2), 100));
    assert!(h.r4(&v4(xid, 5, 4, 3, 2), 100));
    assert_eq!(h.hub.table.current.interface.v4, [192, 0, 2, 4]);
    assert_eq!(h.service.interface_origin(interface).value, 1);
    let mut denied = interface;
    denied.status = 5;
    assert_eq!(h.service.interface_origin(denied).value, 0);
    let generation = h.hub.table.generation();
    assert_eq!(h.cmd(0, auto_ipc::RENEW, 4, &[]).unwrap().0, 0);
    let packets = h.tick(101);
    let bytes = &packets.iter().find(|p| p.0.server == 67).unwrap().1;
    let xid = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
    assert!(!h.r4(&v4(xid, 5, 4, 3, 99), 101));
    assert_eq!(h.hub.table.generation(), generation);
    assert_eq!(
        h.cmd(0, auto_ipc::SERVERS, 0, &[]).unwrap().1.address,
        Some([192, 0, 2, 2].into())
    );
    assert_eq!(h.hub.table.current.routes().count(), 1);
    h.tick(121);
    assert_eq!(h.service.interface_origin(interface).value, 0);
    assert_eq!(h.hub.table.current.interface.v4, [192, 0, 2, 1]);
    assert_eq!(h.hub.table.current.routes().count(), 0);
    assert_eq!(h.cmd(0, auto_ipc::SERVERS, 0, &[]).unwrap().1.address, None);
}
#[test]
fn rights_departure_and_long_names_stay_with_owner() {
    let mut h = Harness::new();
    let server = auto_ipc::pack([192, 0, 2, 2].into());
    assert_eq!(h.cmd(1, auto_ipc::SET, 0, &server).unwrap().0, 5);
    assert_eq!(h.cmd(0, auto_ipc::SET, 0, &server).unwrap().0, 0);
    assert_eq!(h.cmd(1, auto_ipc::NAME_START, 1, b"first").unwrap().0, 0);
    assert_eq!(h.cmd(0, auto_ipc::NAME_END, 1, b".test").unwrap().0, 3);
    assert_eq!(h.cmd(1, auto_ipc::NAME_END, 1, b".test").unwrap().0, 10);
    assert!(h.cmd(1, auto_ipc::LOOKUP, 1, b"one.test").is_none());
    h.service.disconnect(1);
    assert_eq!(h.cmd(1, auto_ipc::LOOKUP, 1, b"two.test").unwrap().0, 5);
    assert!(!h.tick(101).iter().any(|(p, _)| p.server == 53));
    assert!(h.cmd(0, auto_ipc::LOOKUP, 1, b"three.test").is_none());
    assert!(h.tick(102).iter().any(|(p, _)| p.server == 53));
}
#[test]
fn filter_limits_sources_destinations_and_ports() {
    let mut wire = [0; 1514];
    let path = auto_link::Path {
        local: Address::V4([0; 4]),
        remote: Address::V4([255; 4]),
        mac: [255; 6],
        port: 68,
        server: 67,
    };
    let mut d = [0; 300];
    dhcp::request4(dhcp::Phase::Discover, 42, None, 0, &mut d).unwrap();
    let n = path.encode(&d, &mut wire).unwrap();
    assert!(config_filter::tx(&wire[..n]));
    assert!(auto_link::decode(&wire[..n], false).is_none());
    for (j, val) in [
        (0, 0),
        (11, 0),
        (23, 6),
        (26, 1),
        (30, 1),
        (35, 69),
        (37, 68),
    ] {
        let mut bad = wire;
        bad[j] = val;
        assert!(auto_link::decode(&bad[..n], true).is_none());
    }
}

#[test]
fn delegated_prefix_scope_and_lifetimes() {
    let mut prefix = vec![];
    prefix.extend(7u32.to_be_bytes());
    prefix.extend(12u32.to_be_bytes());
    prefix.push(56);
    prefix.extend(auto_link::PD_NETWORK);
    fn with_pd(value: &[u8]) -> Vec<u8> {
        let mut pd = vec![0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 6];
        opt6(&mut pd, 26, value);
        let mut b = v6();
        opt6(&mut b, 25, &pd);
        b
    }
    let g = dhcp::reply6(&with_pd(&prefix), 0x010203, false).unwrap();
    assert_eq!((g.valid, g.preferred, g.t1, g.t2), (12, 7, 3, 6));
    let p = g.selected.prefix.unwrap();
    assert_eq!((p.length, p.network), (56, auto_link::PD_NETWORK));
    prefix[8] = 48;
    assert!(dhcp::reply6(&with_pd(&prefix), 0x010203, false).is_none());
    prefix[8] = 56;
    prefix[11] ^= 1;
    assert!(dhcp::reply6(&with_pd(&prefix), 0x010203, false).is_none());
}
#[test]
fn packet_truncation_and_udp_direction() {
    let mut d = [0u8; 360];
    let n = dhcp::request6(dhcp::Phase::Discover, 42, None, 0, &mut d).unwrap();
    let path = auto_link::Path {
        local: Address::V6(auto_link::LL),
        remote: Address::V6(auto_link::MULTI6),
        mac: auto_link::MCAST,
        port: 546,
        server: 547,
    };
    let mut f = [0; 1514];
    let len = path.encode(&d[..n], &mut f).unwrap();
    assert!(config_filter::tx(&f[..len]));
    for end in 0..len {
        assert!(auto_link::decode(&f[..end], true).is_none())
    }
    f[len - 1] ^= 1;
    assert!(auto_link::decode(&f[..len], true).is_none());
}
#[test]
fn unreachable_or_duplicate_dns_update_preserves_every_server() {
    let mut h = Harness::new();
    let a = auto_ipc::pack([192, 0, 2, 2].into());
    let b = auto_ipc::pack(config_link::v6(1, 2).into());
    let mut servers = a.to_vec();
    servers.extend(b);
    assert_eq!(h.cmd(0, auto_ipc::SET, 0, &servers).unwrap().0, 0);
    let initial = h.cmd(0, auto_ipc::SERVERS, 0, &[]).unwrap().1;
    servers[17..].copy_from_slice(&a);
    assert_eq!(h.cmd(0, auto_ipc::SET, 0, &servers).unwrap().0, 5);
    servers[18] = 9;
    assert_eq!(h.cmd(0, auto_ipc::SET, 0, &servers).unwrap().0, 5);
    assert_eq!(h.cmd(0, auto_ipc::SERVERS, 0, &[]).unwrap().1, initial);
    assert_eq!(
        h.cmd(0, auto_ipc::SERVERS, 1, &[]).unwrap().1.address,
        Some(config_link::v6(1, 2).into())
    );
}

#[test]
fn address_change_retires_only_affected_transport_owner() {
    let rights = [31, 31];
    let mut hub = config_hub::Hub::new(rights).unwrap();
    let mut automatic = auto_service::Service::new(rights, 100, random).unwrap();
    let mut lanes: [tcp_session::Lane<16>; 2] = core::array::from_fn(|i| {
        tcp_session::Lane::new(
            i as u16,
            tcp_session::Grant {
                routes: &[],
                rights: 3,
            },
        )
    });
    for i in 0..2 {
        let mut create = udp_ipc::Message::new(udp_ipc::CREATE, 0);
        create.value = udp_ipc::RX;
        let handle = hub
            .udp_op(i, &create, 100, |_, _, _| Ok(()))
            .unwrap()
            .handle;
        let mut bind = udp_ipc::Message::new(udp_ipc::BIND, handle);
        bind.endpoint = Some(udp_ipc::Endpoint {
            ip: if i == 0 {
                udp_ipc::Ip::V4(net_wire::LAB.v4)
            } else {
                udp_ipc::Ip::V6(net_wire::LAB.v6)
            },
            port: 0,
        });
        hub.udp_op(i, &bind, 100, |_, _, _| Ok(())).unwrap();
    }
    let old = hub.table.current;
    let mut next = old;
    next.interface.v4 = [192, 0, 2, 4];
    hub.table.publish(hub.table.generation(), next).unwrap();
    hub.retire_stale(&old, &mut lanes, &mut automatic, 101);
    assert!(lanes[0].departed);
    assert!(!lanes[1].departed);
    assert!(hub.active_port(0, false).is_none());
    assert!(hub.active_port(1, false).is_some());
}

#[path="../../user/ethernet/baux_pci.rs"]
mod baux_pci;
#[test]
fn attribution_renouvellement_expiration_et_recul_horloge_pci() {
    let mut b=baux_pci::Baux::default();
    let mut g=dhcp::reply6(&v6(),0x010203,false).unwrap();
    g.selected.address=net_wire::Address::V6(net_wire::LAB.v6);
    g.dns=[Some(udp_wire::peer(true)),None];
    assert!(!b.installer(true,g,0,true));
    assert!(b.installer(true,g,0,false));
    assert!(!b.installer(true,g,4,true));
    let mut faux=g;
    faux.dns=[None;2];
    assert!(!b.installer(true,faux,5,true));
    assert_eq!(b.actif(true),Some(g));
    assert!(b.installer(true,g,5,true));
    assert_eq!(b.echeance(true,true),Some(15));
    assert!(b.actualiser(14) && b.actif(true).is_some());
    assert!(b.actualiser(15) && b.actif(true).is_none());
    assert!(b.installer(true,g,16,false));
    assert!(!b.actualiser(15));
    assert!(b.actif(true).is_none());
}

#[test]
fn t2_sans_elargir_le_serveur_ni_prolonger_un_bail_expire() {
    let mut g = dhcp::reply6(&v6(), 0x010203, false).unwrap();
    g.selected.address = net_wire::Address::V6(net_wire::LAB.v6);
    g.dns = [Some(udp_wire::peer(true)), None];
    let mut b = baux_pci::Baux::default();
    assert!(b.installer(true, g, 0, false));
    let t = b.t2(true).unwrap();
    assert!(!b.relier(true, g, t - 1));
    assert!(!b.installer(true, g, t, true));
    let mut autre = g;
    autre.dns = [None; 2];
    assert!(!b.relier(true, autre, t));
    assert!(b.relier(true, g, t));
    assert!(!b.relier(true, g, t + u64::from(g.preferred)));
    assert!(b.actif(true).is_none());
    assert!(!b.installer(true, g, u64::MAX, false));
}

#[path = "../../user/ethernet/suite_82574.rs"]
mod suite_82574;

#[test]
fn diffusion_t2_pci_uniquement_avec_ciaddr_et_options_du_bail() {
    use net_wire::{Address::V4, LAB};
    let mut g = dhcp::reply4(&v4(42, 5, 1, 3, 2), 42, false).unwrap();
    g.selected.address = V4(LAB.v4);
    let chemin = auto_link::Path {
        local: g.selected.address,
        remote: V4([255; 4]),
        mac: [255; 6],
        port: 68,
        server: 67,
    };
    let accepte = |b: &[u8]| {
        let mut trame = [0; 1514];
        let n = chemin.encode(b, &mut trame).unwrap();
        suite_82574::admis(&trame[..n], true)
    };
    let mut b = [0; 300];
    assert_eq!(
        dhcp::request4(dhcp::Phase::Rebind, 42, Some(g.selected), 0, &mut b),
        Some(300)
    );
    assert!(accepte(&b));
    // Le codec recalcule à chaque fois les checksums IP et UDP.
    for i in (0..300).filter(|i| !(4..10).contains(i)) {
        let mut autre = b;
        autre[i] ^= 1;
        assert!(!accepte(&autre), "octet {i}");
    }
    assert!(!accepte(&b[..299]));
}

#[test]
fn relais_t2_uniquement_et_identite_serveur() {
    let mut b = v4(123, 5, 1, 3, 2);
    let i = b
        .windows(6)
        .position(|v| v == [54, 4, 192, 0, 2, 2])
        .unwrap();
    let mut a = dhcp::reply4(&b, 123, false).unwrap();
    a.route = false;
    b[i + 5] = 5;
    assert!(dhcp::reply4(&b, 123, false).is_none());
    let mut g = dhcp::reponse4(&b, 123, false, suite_82574::SECOURS4).unwrap();
    g.route = false;
    let mut l = baux_pci::Baux::default();
    assert!(l.installer(false, a, 0, false));
    assert!(!l.installer(false, g, u64::from(a.t1), true));
    let t = l.t2(false).unwrap();
    b[i + 5] = 7;
    let mut etranger = dhcp::reponse4(&b, 123, false, [192, 0, 2, 7]).unwrap();
    etranger.route = false;
    assert!(!l.relier(false, etranger, t));
    assert!(l.relier(false, g, t));
    assert_eq!(l.actif(false), Some(g));
    assert!(baux_pci::serveur_pci(true, b"autre").is_none());
    assert_eq!(
        baux_pci::serveur_pci(true, b"\x00\x02\x00\x00\x00\x09NovaOS-lab-B"),
        Some(net_wire::Address::V6(suite_82574::SECOURS6))
    );
}

#[test]
fn annonce_routeur_bornee_et_expiration() {
    use suite_82574::{
        auto_link::{LL, SERVER_LL},
        routeur as r,
    };
    let mut f = [0u8; 110];
    f[..6].copy_from_slice(&ipv4::LOCAL_MAC);
    f[6..12].copy_from_slice(&ipv4::PEER_MAC);
    f[12..14].copy_from_slice(&[0x86, 0xdd]);
    net_wire::header6(&mut f, SERVER_LL, LL, 255, 58);
    f[54] = 134;
    f[61] = 30;
    f[70..72].copy_from_slice(&[1, 1]);
    f[72..78].copy_from_slice(&ipv4::PEER_MAC);
    f[78..82].copy_from_slice(&[3, 4, 64, 192]);
    f[85] = 60;
    f[89] = 20;
    f[94..100].copy_from_slice(&[32, 1, 13, 184, 0, 48]);
    let signer = |p: &mut [u8; 110]| {
        p[56..58].fill(0);
        net_wire::finish6(p, SERVER_LL, LL);
    };
    signer(&mut f);
    let a = r::annonce(&f, 10).unwrap();
    let mut tx = [0u8; 128];
    assert!(a.chemin(9).is_none());
    let n = r::emettre(a, 29, 42, &mut tx).unwrap();
    assert!(suite_82574::admis(&tx[..n], true));
    assert!(r::emettre(a, 30, 42, &mut tx).is_none());
    for i in 0..f.len() {
        assert!(r::annonce(&f[..i], 10).is_none());
    }
    for (i, v) in [
        (21, 254),
        (54, 135),
        (71, 0),
        (72, 0),
        (79, 5),
        (80, 63),
        (81, 128),
        (89, 61),
        (99, 49),
    ] {
        let mut faux = f;
        faux[i] = v;
        signer(&mut faux);
        assert!(r::annonce(&faux, 10).is_none(), "octet {i}");
    }
    f[61] = 0;
    signer(&mut f);
    assert!(r::annonce(&f, 10).unwrap().chemin(10).is_none());
    f[57] ^= 1;
    assert!(r::annonce(&f, 10).is_none());
    let n = r::sonder(&mut tx).unwrap();
    assert!(suite_82574::admis(&tx[..n], true));
    let n = r::solliciter(&mut tx).unwrap();
    assert!(suite_82574::admis(&tx[..n], true));
}
