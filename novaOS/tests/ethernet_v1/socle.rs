//! Contrôles isolés de l'interface, de la durée des baux et de la corrélation.
#![allow(dead_code)]
#[path = "../../user/ethernet/ipv4.rs"]
mod ipv4;
#[path = "../../user/ethernet/net_stack.rs"]
mod net_stack;
#[path = "../../user/ethernet/net_wire.rs"]
mod net_wire;
use ipv4::{Direction, Kind, Message};
use net_stack::{Action, Slot, Stack};
use net_wire::{Address, Interface, LAB, Mac};

const GUEST: [Mac; 1] = [LAB.mac];
fn peer(station: usize, host: u8) -> Interface<'static> {
    let mut v6 = LAB.v6;
    v6[15] = host;
    Interface {
        mac: LAB.links[station],
        links: &GUEST,
        v4: [192, 0, 2, host],
        v6,
        ..LAB
    }
}
fn addresses(p: Interface, v6: bool) -> (Address, Address) {
    if v6 {
        (Address::V6(p.v6), Address::V6(LAB.v6))
    } else {
        (Address::V4(p.v4), Address::V4(LAB.v4))
    }
}
fn binding(p: &Interface, local: Address) -> Vec<u8> {
    let mut out = [0; 1514];
    let n = net_wire::neighbor(p, local, Some(LAB.mac), &mut out).unwrap();
    out[..n].to_vec()
}
fn remote_echo(p: &Interface, local: Address, msg: Message) -> Vec<u8> {
    let mut out = [0; 1514];
    let n = net_wire::echo(p, local, LAB.mac, &msg, &mut out).unwrap();
    out[..n].to_vec()
}
#[test]
fn prefixes_and_policy_are_per_interface() {
    let p = Interface {
        mac: [2, 0, 0, 0, 0, 1],
        v4: [198, 51, 100, 4],
        prefix4: 31,
        v6: "fd00:1234::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
        prefix6: 64,
        ..LAB
    };
    assert!(p.valid());
    assert!(p.on_link(Address::V4([198, 51, 100, 5])));
    assert!(!p.on_link(Address::V4([198, 51, 100, 3])));
    assert!(!LAB.on_link(Address::V4([192, 0, 2, 7])));
    assert!(!LAB.on_link(Address::V4([192, 0, 2, 0])));
    assert!(
        p.on_link(Address::V6(
            "fd00:1234::ffff"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        ))
    );
    for bad in [
        Interface { prefix6: 129, ..p },
        Interface { prefix4: 33, ..p },
        Interface { v6: [0; 16], ..p },
        Interface { v4: [255; 4], ..p },
        Interface {
            links: &[LAB.links[0], LAB.links[0]],
            ..p
        },
    ] {
        assert!(!bad.valid());
    }
}
#[test]
fn concurrent_resolution_and_out_of_order_echo() {
    let mut slots = [Slot::Empty; 2];
    let mut requests = [None; 2];
    let mut stack = Stack::open(LAB, &mut slots, &mut requests).unwrap();
    let mut out = [0; 1514];
    let peers = [peer(1, 5), peer(0, 6)]; // adresses absentes du scénario QEMU
    for (i, p) in peers.into_iter().enumerate() {
        let (a, l) = addresses(p, i == 1);
        assert!(matches!(stack.resolve(a, 12, &mut out), Action::Send(_)));
        assert_eq!(stack.resolve(a, 12, &mut out), Action::Waiting);
        assert_eq!(
            stack.receive(&binding(&p, l), 12, &mut out),
            Action::Resolved(a)
        );
        assert_eq!(stack.resolve(a, 12, &mut out), Action::Neighbor(p.mac, 72));
        assert!(matches!(
            stack.request(a, 0, 5, b"test", 12, &mut out),
            Action::Send(_)
        ));
        assert_eq!(
            stack.request(a, 0, 5, b"other", 12, &mut out),
            Action::Waiting
        );
    }
    for (i, p) in peers.into_iter().enumerate().rev() {
        let (a, l) = addresses(p, i == 1);
        let mut msg = Message {
            kind: Kind::Reply,
            id: 0,
            seq: 5,
            data: b"wrong",
        };
        assert_eq!(
            stack.receive(&remote_echo(&p, l, msg), 14, &mut out),
            Action::Unmatched
        );
        msg.data = b"test";
        let correct = remote_echo(&p, l, msg);
        assert_eq!(
            stack.receive(&correct, 14, &mut out),
            Action::Matched(a, 0, 5)
        );
        assert_eq!(stack.receive(&correct, 14, &mut out), Action::Unmatched);
    }
}
#[test]
fn quotas_time_and_revocation() {
    let mut slots = [Slot::Empty];
    let mut requests = [None];
    let mut out = [0; 1514];
    let mut stack = Stack::open(LAB, &mut slots, &mut requests).unwrap();
    let p = peer(0, 2);
    let (a, l) = addresses(p, false);
    let (b, _) = addresses(p, true);
    assert_eq!(
        stack.receive(&binding(&p, l), 1, &mut out),
        Action::Unmatched
    );
    assert!(matches!(stack.resolve(a, 2, &mut out), Action::Send(_)));
    assert_eq!(stack.resolve(b, 3, &mut out), Action::Full);
    assert_eq!(
        stack.receive(&binding(&p, l), 7, &mut out),
        Action::Unmatched
    );
    assert!(matches!(stack.resolve(a, 7, &mut out), Action::Send(_)));
    assert_eq!(
        stack.receive(&binding(&p, l), 8, &mut out),
        Action::Resolved(a)
    );
    assert!(matches!(
        stack.request(a, 2, 3, b"", 9, &mut out),
        Action::Send(_)
    ));
    assert_eq!(stack.request(a, 2, 4, b"", 9, &mut out), Action::Full);
    let r = remote_echo(
        &p,
        l,
        Message {
            kind: Kind::Reply,
            id: 2,
            seq: 3,
            data: b"",
        },
    );
    assert_eq!(stack.receive(&r, 14, &mut out), Action::Unmatched);
    let other = peer(1, 2);
    assert_eq!(
        stack.receive(&binding(&other, l), 15, &mut out),
        Action::Unmatched
    );
    assert_eq!(stack.resolve(a, 67, &mut out), Action::Neighbor(p.mac, 68));
    assert!(matches!(stack.resolve(a, 68, &mut out), Action::Send(_)));
    assert_eq!(
        stack.receive(&binding(&p, l), 66, &mut out),
        Action::Unmatched
    );
    stack.close();
    assert_eq!(stack.resolve(a, 69, &mut out), Action::Closed);
    assert_eq!(stack.receive(&r, 69, &mut out), Action::Closed);
    assert_eq!(slots, [Slot::Empty]);
    assert!(requests[0].is_none());
}
#[test]
fn unsolicited_echo_respects_ingress_without_learning() {
    let mut slots = [Slot::Empty];
    let mut requests = [None];
    let mut out = [0; 1514];
    let mut stack = Stack::open(LAB, &mut slots, &mut requests).unwrap();
    for v6 in [false, true] {
        let p = peer(1, 4);
        let (a, l) = addresses(p, v6);
        let req = remote_echo(
            &p,
            l,
            Message {
                kind: Kind::Request,
                id: 4,
                seq: 7,
                data: b"hello",
            },
        );
        let Action::Answer(n) = stack.receive(&req, 100, &mut out) else {
            panic!()
        };
        assert_eq!(out[..6], p.mac);
        assert!(net_wire::decode(&LAB, &out[..n], Direction::Tx).is_some());
        assert!(matches!(stack.resolve(a, 105, &mut out), Action::Send(_)));
    }
}
fn csum(bytes: &[u8]) -> u16 {
    let mut n = 0u64;
    for (i, b) in bytes.iter().enumerate() {
        n += u64::from(*b) << if i % 2 == 0 { 8 } else { 0 };
    }
    !(if n == 0 { 0 } else { 1 + (n - 1) % 65535 } as u16)
}
fn resign6(f: &mut [u8]) {
    let mut pseudo = f[22..54].to_vec();
    pseudo.extend_from_slice(&((f.len() - 54) as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    f[56..58].fill(0);
    pseudo.extend_from_slice(&f[54..]);
    f[56..58].copy_from_slice(&csum(&pseudo).to_be_bytes());
}
#[test]
fn ndp_rejects_contradictions_even_with_valid_checksum() {
    let mut f = [0; 1514];
    let p = peer(1, 3);
    let (_, l) = addresses(p, true);
    for reply in [None, Some(LAB.mac)] {
        let n = net_wire::neighbor(&p, l, reply, &mut f).unwrap();
        assert!(net_wire::decode(&LAB, &f[..n], Direction::Rx).is_some());
        for (at, mask) in [
            (0, 1),
            (21, 1),
            (55, 1),
            (60, 1),
            (62, 1),
            (78, 1),
            (79, 1),
            (81, 1),
        ] {
            let mut invalid = f[..n].to_vec();
            invalid[at] ^= mask;
            resign6(&mut invalid);
            assert!(
                net_wire::decode(&LAB, &invalid, Direction::Rx).is_none(),
                "champ {at}"
            );
        }
        for end in 0..n {
            assert!(net_wire::decode(&LAB, &f[..end], Direction::Rx).is_none());
        }
        let mut bad = f[..n].to_vec();
        bad[20] = 44;
        assert!(net_wire::decode(&LAB, &bad, Direction::Rx).is_none());
    }
}
#[test]
fn mtu_and_output_bounds() {
    let p = peer(1, 4);
    let data = vec![0x75; 1473];
    for (v6, last) in [(false, 1472), (true, 1452)] {
        let (_, local) = addresses(p, v6);
        let mut out = [0; 1514];
        let mut msg = Message {
            kind: Kind::Request,
            id: 3,
            seq: 9,
            data: &data[..last],
        };
        assert_eq!(
            net_wire::echo(&p, local, LAB.mac, &msg, &mut out),
            Some(1514)
        );
        assert!(net_wire::decode(&LAB, &out, Direction::Rx).is_some());
        assert!(net_wire::echo(&p, local, LAB.mac, &msg, &mut out[..1513]).is_none());
        msg.data = &data[..last + 1];
        assert!(net_wire::echo(&p, local, LAB.mac, &msg, &mut out).is_none());
    }
}
#[test]
fn ipv4_demultiplex_after_header_validation() {
    let p = peer(1, 3);
    let mut f = remote_echo(
        &p,
        Address::V4(LAB.v4),
        Message {
            kind: Kind::Request,
            id: 2,
            seq: 1,
            data: b"x",
        },
    );
    f[23] = 253;
    f[24..26].fill(0);
    let sum = csum(&f[14..34]);
    f[24..26].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(ipv4::datagram(&f, p.v4, LAB.v4).unwrap().0, 253);
    assert!(net_wire::decode(&LAB, &f, Direction::Rx).is_none());
}
