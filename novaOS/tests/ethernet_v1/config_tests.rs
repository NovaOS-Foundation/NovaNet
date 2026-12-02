//! Exerce les modules du service et les deux copies du filtre de transmission.
#![allow(dead_code)]
#[path = "../../user/ethernet/config_filter.rs"]
mod config_filter;
#[path = "../../abi/net_config.rs"]
mod config_ipc;
#[path = "../../user/ethernet/config_link.rs"]
mod config_link;
#[path = "../../user/ethernet/config_service.rs"]
mod config_service;
#[path = "../../user/ethernet/ipv4.rs"]
mod ipv4;
#[path = "../../user/ethernet/net_wire.rs"]
mod net_wire;
#[path = "../../user/ethernet/port_pool.rs"]
mod port_pool;
#[path = "../../user/ethernet/routing.rs"]
mod routing;
#[path = "../../abi/native.rs"]
mod runtime;
#[path = "../../user/ethernet/tcp_wire.rs"]
mod tcp_wire;
#[path = "../../user/ethernet/udp_wire.rs"]
mod udp_wire;
use config_ipc::{Frame, Op};
use config_link::{GW4, GW6, REMOTE4, REMOTE6, v6};
use config_service::Authority;
use net_wire::{Address, LAB};
use port_pool::{Binding, Ports, Transport};
use routing::{Config, Policy, Prefix, Route, Table};
const NETWORK: Prefix = Prefix {
    network: Address::V4([198, 51, 100, 0]),
    bits: 24,
};
const ROUTE: Route = Route {
    prefix: NETWORK,
    gateway: GW4,
};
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
    routes: &[ROUTE],
};
fn req(op: Op, g: u64) -> Frame {
    let mut f = Frame::new(op);
    f.generation = g;
    f
}
#[test]
fn port_materiel_format_et_service_sans_telemetrie() {
    use config_ipc::PortStatus;
    let status = PortStatus { mbps: 1000, full_duplex: true, received: u64::MAX, completed_tx: 3 };
    let bytes = status.encode();
    assert_eq!(PortStatus::decode(&bytes), Some(status));
    assert_eq!(PortStatus::decode(&bytes[..23]), None);
    for (offset, value) in [(2, 2), (7, 1)] {
        let mut bad = bytes;
        bad[offset] = value;
        assert_eq!(PortStatus::decode(&bad), None);
    }
    let mut zero = bytes;
    zero[..2].fill(0);
    assert_eq!(PortStatus::decode(&zero), None);
    let mut authority = Authority::new(config_ipc::OBSERVE);
    let mut table = Table::<1>::new(Config::new(LAB), POLICY).unwrap();
    assert!(authority.apply(&mut table, &req(Op::PortStatus, 1)).is_err());
}
fn install(g: u64) -> Frame {
    let mut f = req(Op::Install, g);
    f.address = Some([198, 51, 100, 0].into());
    f.prefix = 24;
    f.gateway = Some([192, 0, 2, 3].into());
    f
}
#[test]
fn publication_atomique_et_generation_concurrente() {
    let mut table = Table::<2>::new(Config::new(LAB), POLICY).unwrap();
    let mut a = Authority::new(15);
    let mut b = Authority::new(15);
    for c in [&mut a, &mut b] {
        c.apply(&mut table, &req(Op::Begin, 1)).unwrap();
    }
    a.apply(&mut table, &install(1)).unwrap();
    assert_eq!(table.current.next_hop(REMOTE4), None);
    assert_eq!(
        a.apply(&mut table, &req(Op::Commit, 1)).unwrap().generation,
        2
    );
    assert_eq!(
        b.apply(&mut table, &req(Op::Commit, 1)),
        Err(runtime::REVOKED)
    );
    assert_eq!(table.current.next_hop(REMOTE4), Some(GW4));
    assert_eq!(
        a.apply(&mut table, &req(Op::Route, 1)),
        Err(runtime::REVOKED)
    );
    assert_eq!(a.apply(&mut table, &req(Op::Route, 2)).unwrap().prefix, 24);
}
#[test]
fn abandon_et_fermeture_effacent_le_brouillon() {
    let mut table = Table::<1>::new(Config::new(LAB), POLICY).unwrap();
    let mut a = Authority::new(config_ipc::CONFIGURE);
    for end in [Op::Abort, Op::Close] {
        a.apply(&mut table, &req(Op::Begin, 1)).unwrap();
        a.apply(&mut table, &install(1)).unwrap();
        a.apply(&mut table, &req(end, if end == Op::Abort { 1 } else { 0 }))
            .unwrap();
        assert_eq!(table.generation(), 1);
        assert_eq!(table.current.routes().count(), 0);
    }
    assert_eq!(
        a.apply(&mut table, &req(Op::Discover, 0)),
        Err(runtime::REVOKED)
    );
    assert!(a.ticket(81));
    assert!(!a.ticket(81));
    assert!(!a.ticket(80));
}
#[test]
fn droits_distincts_et_interface_inconnue() {
    let mut table = Table::<1>::new(Config::new(LAB), POLICY).unwrap();
    for rights in [0, 1, 2, 4, 8, 12, 13, 15] {
        let mut a = Authority::new(rights);
        assert_eq!(
            a.apply(&mut table, &Frame::new(Op::Discover))
                .map(|r| r.value),
            if rights == 0 {
                Err(runtime::REVOKED)
            } else {
                Ok(rights)
            }
        );
        assert_eq!(
            a.apply(&mut table, &Frame::new(Op::Interface4)).is_ok(),
            rights & 1 != 0
        );
        assert_eq!(
            a.apply(&mut table, &req(Op::Begin, 1)).is_ok(),
            rights & 2 != 0
        );
        let mut q = Frame::new(Op::Interface6);
        q.interface = 2;
        assert!(a.apply(&mut table, &q).is_err());
    }
}
#[test]
fn profils_invalides_jamais_partiellement_appliques() {
    let mut table = Table::<2>::new(Config::new(LAB), POLICY).unwrap();
    let mut a = Authority::new(15);
    let mut q = install(1);
    q.gateway = Some([192, 0, 2, 1].into());
    for gw in [[192, 0, 2, 1], [192, 0, 2, 6], [198, 51, 100, 1]] {
        q.gateway = Some(gw.into());
        a.apply(&mut table, &req(Op::Begin, 1)).unwrap();
        a.apply(&mut table, &q).unwrap();
        assert!(a.apply(&mut table, &req(Op::Commit, 1)).is_err());
        a.apply(&mut table, &req(Op::Abort, 1)).unwrap();
        assert_eq!(table.current.routes().count(), 0);
    }
    for (last, prefix) in [(7, 29), (5, 29), (4, 24)] {
        a.apply(&mut table, &req(Op::Begin, 1)).unwrap();
        let mut q = req(Op::Address, 1);
        q.address = Some([192, 0, 2, last].into());
        q.prefix = prefix;
        a.apply(&mut table, &q).unwrap();
        assert!(a.apply(&mut table, &req(Op::Commit, 1)).is_err());
        a.apply(&mut table, &req(Op::Abort, 1)).unwrap();
        assert_eq!(table.current.interface.v4, LAB.v4);
    }
}
#[test]
fn prefixe_le_plus_long_et_adresses_non_admissibles() {
    let mut c = Config::<3>::new(LAB);
    for (bits, gw) in [(0, 1), (24, 2), (32, 3)] {
        c.set_route(Route {
            prefix: Prefix::containing(REMOTE4, bits).unwrap(),
            gateway: Address::V4([192, 0, 2, gw]),
        })
        .unwrap();
    }
    assert_eq!(c.next_hop(REMOTE4), Some(GW4));
    assert_eq!(
        c.next_hop(Address::V4([198, 51, 100, 55])),
        Some(Address::V4([192, 0, 2, 2]))
    );
    assert_eq!(
        c.next_hop(Address::V4([203, 0, 113, 9])),
        Some(Address::V4([192, 0, 2, 1]))
    );
    for dest in [
        Address::V4([224, 0, 0, 1]),
        Address::V4([192, 0, 2, 7]),
        Address::V4(LAB.v4),
        Address::V6([0; 16]),
        REMOTE6,
    ] {
        assert_eq!(c.next_hop(dest), None);
    }
    for (addr, bits) in [(REMOTE4, 33), (REMOTE6, 129)] {
        assert!(Prefix::containing(addr, bits).is_none());
    }
    assert_eq!(
        Prefix::containing(REMOTE6, 0).unwrap().network,
        Address::V6([0; 16])
    );
    assert_eq!(
        c.set_route(Route {
            prefix: NETWORK,
            gateway: GW6
        }),
        Err(routing::Error::Invalid)
    );
    assert_eq!(
        c.set_route(Route {
            prefix: Prefix {
                network: REMOTE4,
                bits: 24
            },
            gateway: GW4
        }),
        Err(routing::Error::Invalid)
    );
}
#[test]
fn plage_de_ports_configurable_et_quarantaine() {
    assert!(Ports::<4>::new(30000, 30010).is_some());
    assert!(Ports::<4>::new(22, 80).is_none());
    let mut p = Ports::<8>::new(65534, 65535).unwrap();
    let k = Binding {
        transport: Transport::Udp,
        local: Address::V4(LAB.v4),
        port: 0,
    };
    let a = p.bind(1, k, &[], false, 10).unwrap();
    let b = p.bind(2, k, &[], false, 10).unwrap();
    assert_eq!((a.port, b.port), (65534, 65535));
    assert_eq!(p.bind(3, k, &[], false, 10), Err(port_pool::Error::Full));
    assert!(!p.release(2, a, 10, 120));
    assert!(p.release(1, a, 10, 120));
    assert!(!p.release(1, a, 10, 0));
    assert_eq!(p.bind(3, k, &[], false, 129), Err(port_pool::Error::Full));
    assert_eq!(p.bind(3, k, &[], false, 130), Ok(a));
    assert!(
        p.bind(
            1,
            Binding {
                transport: Transport::Tcp,
                ..k
            },
            &[],
            false,
            40
        )
        .is_ok()
    );
    let priv_key = Binding { port: 22, ..k };
    assert_eq!(
        p.bind(1, priv_key, &[22], false, 130),
        Err(port_pool::Error::Denied)
    );
    assert_eq!(
        p.bind(1, priv_key, &[], true, 130),
        Err(port_pool::Error::Denied)
    );
    assert_eq!(p.bind(1, priv_key, &[22], true, 130), Ok(priv_key));
}
#[test]
fn codage_canonique_et_taille_du_message() {
    let q = install(3);
    let raw = q.encode();
    assert_eq!(Frame::decode(&raw), Some(q));
    for pos in [0, 4, 5, 12, 15, 29, 58, 63] {
        let mut bad = raw;
        bad[pos] = 255;
        assert!(Frame::decode(&bad).is_none());
    }
    for n in 0..64 {
        assert!(Frame::decode(&raw[..n]).is_none());
    }
    let mut q = Frame::new(Op::BoundPort);
    q.value = 17;
    assert!(q.valid_request());
    q.value = 1;
    assert!(!q.valid_request());
    let mut q = install(1);
    q.gateway = Some(v6(1, 3).into());
    assert!(!q.valid_request());
}
#[test]
fn filtrage_double_copie_adresses_ports_mac_et_integrite() {
    for remote in [REMOTE4, REMOTE6] {
        for (mac, port, wanted) in [
            (config_link::GATEWAY_MAC, 49167, true),
            (ipv4::PEER_MAC, 49167, false),
            (config_link::GATEWAY_MAC, 49168, false),
        ] {
            let mut frame = [0; 1514];
            let n = udp_wire::encode_via(
                &LAB,
                remote,
                mac,
                port,
                43000,
                b"test",
                &mut frame,
                |_, _, _, _| true,
            )
            .unwrap();
            assert_eq!(config_filter::tx(&frame[..n]), wanted);
            frame[6] ^= 2;
            assert!(!config_filter::tx(&frame[..n]));
            frame[6] ^= 2;
            let checksum_octet = if matches!(remote, Address::V4(_)) {
                40
            } else {
                60
            };
            frame[checksum_octet] ^= 1;
            assert!(!config_filter::tx(&frame[..n]));
        }
    }
}
