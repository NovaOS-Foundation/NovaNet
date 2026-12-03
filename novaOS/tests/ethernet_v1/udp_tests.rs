//! Tests du transport, du décodeur IPC et de l'autorité réellement utilisée par le service.
#![allow(dead_code)]
#[path = "../../abi/native.rs"]
mod abi;
#[path = "../../user/ethernet/ipv4.rs"]
mod ipv4;
#[path = "../../user/ethernet/net_wire.rs"]
mod net_wire;
#[path = "../../abi/udp.rs"]
mod udp_ipc;
#[path = "../../user/ethernet/udp_session.rs"]
mod udp_session;
#[path = "../../user/ethernet/udp_wire.rs"]
mod udp_wire;
mod runtime {
    pub use super::abi::*;
    pub type Result<T> = core::result::Result<T, u64>;
}
use net_wire::LAB;
use udp_ipc::{self as w, Endpoint, Ip, Message};
use udp_session::{Grant, Session};
use udp_wire::{Datagram, LOCAL_PORTS, PEER_PORT};
const FIRST_PORT: u16 = LOCAL_PORTS[0];

fn session<const N: usize>(index: u16, rights: u16) -> Session<N> {
    Session::new(Grant {
        principal: index,
        port: FIRST_PORT + index,
        rights,
    })
}
fn run<const N: usize>(s: &mut Session<N>, m: Message) -> runtime::Result<Message> {
    s.operation(&m, |_, _, _| panic!("aucune émission attendue"))
}
fn create<const N: usize>(s: &mut Session<N>, rights: u16) -> u64 {
    let mut m = Message::new(w::CREATE, 0);
    m.value = rights;
    run(s, m).unwrap().handle
}
fn bind(handle: u64, port: u16) -> Message {
    let mut m = Message::new(w::BIND, handle);
    m.endpoint = Some(Endpoint {
        ip: Ip::V4(LAB.v4),
        port,
    });
    m
}
fn incoming(data: &[u8], port: u16) -> Datagram<'_> {
    Datagram {
        remote: udp_wire::peer(false),
        mac: ipv4::PEER_MAC,
        local_port: port,
        remote_port: PEER_PORT,
        bytes: data,
    }
}

#[test]
fn rights_and_handles_are_scoped_to_session() {
    let mut a = session::<2>(0, w::RX);
    let mut b = session::<2>(1, w::TX);
    let mut bad = Message::new(w::CREATE, 0);
    bad.value = w::TX;
    assert_eq!(run(&mut a, bad).err(), Some(abi::DENIED));
    let ha = create(&mut a, w::RX);
    let hb = create(&mut b, w::TX);
    assert_eq!(run(&mut b, bind(ha, FIRST_PORT)).err(), Some(abi::REVOKED));
    assert_eq!(
        run(&mut a, bind(ha, FIRST_PORT + 1)).err(),
        Some(abi::DENIED)
    );
    run(&mut a, bind(ha, FIRST_PORT)).unwrap();
    run(&mut b, bind(hb, FIRST_PORT + 1)).unwrap();
    assert!(!b.push(&incoming(b"x", FIRST_PORT + 1)));
    let mut out = Message::new(w::START_TX, ha);
    out.endpoint = Some(Endpoint {
        ip: Ip::V4(ipv4::PEER_IP),
        port: PEER_PORT,
    });
    assert_eq!(run(&mut a, out).err(), Some(abi::DENIED));
    let other = bind(hb, FIRST_PORT + 1);
    assert_eq!(run(&mut a, other).err(), Some(abi::REVOKED));
}

#[test]
fn bounded_fifo_preserves_boundaries_order_and_peek() {
    let mut a = session::<2>(0, w::RX);
    let h = create(&mut a, w::RX);
    run(&mut a, bind(h, FIRST_PORT)).unwrap();
    assert!(a.push(&incoming(b"first", FIRST_PORT)));
    assert!(a.push(&incoming(&[], FIRST_PORT)));
    assert!(!a.push(&incoming(b"dropped", FIRST_PORT)));
    assert_eq!(a.drops, 1);
    assert_eq!(
        run(&mut a, Message::new(w::CONSUME, h)).err(),
        Some(abi::BAD_ARGUMENT)
    );
    let first = run(&mut a, Message::new(w::READ, h)).unwrap();
    assert_eq!(first.value, 5);
    assert_eq!(first.endpoint.unwrap().port, PEER_PORT);
    let data = run(&mut a, Message::new(w::SLICE, h)).unwrap();
    assert_eq!(&data.data[..data.len], b"first");
    assert_eq!(run(&mut a, Message::new(w::READ, h)).unwrap().value, 5);
    run(&mut a, Message::new(w::CONSUME, h)).unwrap();
    assert_eq!(run(&mut a, Message::new(w::READ, h)).unwrap().value, 0);
    run(&mut a, Message::new(w::CONSUME, h)).unwrap();
    assert_eq!(
        run(&mut a, Message::new(w::READ, h)).err(),
        Some(abi::WOULD_BLOCK)
    );
}

#[test]
fn stale_rpc_late_packet_and_revocation() {
    let mut a = session::<2>(0, w::RX);
    let first = create(&mut a, w::RX);
    run(&mut a, bind(first, FIRST_PORT)).unwrap();
    assert!(a.ticket(42));
    assert!(!a.ticket(42));
    assert!(!a.ticket(1));
    a.waiter = Some(udp_session::Wait::new(42, first, 10, 250));
    assert!(a.ticket(44));
    assert!(a.waiter.is_none());
    assert!(a.push(&incoming(b"secret", FIRST_PORT)));
    run(&mut a, Message::new(w::CLOSE, first)).unwrap();
    assert!(!a.push(&incoming(b"late", FIRST_PORT)));
    let next = create(&mut a, w::RX);
    assert_ne!(first, next);
    assert_eq!(run(&mut a, bind(next, FIRST_PORT)).err(), Some(abi::DENIED));
    assert_eq!(
        run(&mut a, Message::new(w::CAPS, first)).err(),
        Some(abi::REVOKED)
    );
    run(&mut a, Message::new(w::REVOKE, next)).unwrap();
    assert_eq!(
        run(&mut a, Message::new(w::CREATE, 0)).err(),
        Some(abi::REVOKED)
    );
}

#[test]
fn segmented_send_never_publishes_an_incomplete_or_repeated_datagram() {
    let mut a = session::<1>(0, w::TX);
    let h = create(&mut a, w::TX);
    run(&mut a, bind(h, FIRST_PORT)).unwrap();
    let mut m = Message::new(w::START_TX, h);
    m.value = 4;
    m.endpoint = Some(Endpoint {
        ip: Ip::V4(ipv4::PEER_IP),
        port: PEER_PORT,
    });
    run(&mut a, m).unwrap();
    let send = Message::new(w::TRANSMIT, h);
    assert_eq!(run(&mut a, send.clone()).err(), Some(abi::DENIED));
    let mut part = Message::new(w::APPEND, h);
    part.len = 2;
    part.data[..2].copy_from_slice(b"ab");
    run(&mut a, part.clone()).unwrap();
    assert_eq!(run(&mut a, part.clone()).err(), Some(abi::BAD_ARGUMENT));
    part.offset = 2;
    part.len = 3;
    assert_eq!(run(&mut a, part.clone()).err(), Some(abi::LIMIT));
    part.len = 2;
    run(&mut a, part).unwrap();
    a.operation(&send, |dest, src, data| {
        assert_eq!(
            (dest.port, src, data),
            (PEER_PORT, FIRST_PORT, &b"abab"[..])
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(run(&mut a, send).err(), Some(abi::BAD_ARGUMENT));
}

#[test]
fn malformed_ipc_and_unknown_flags_fail_closed() {
    let mut a = session::<1>(0, w::RX);
    let mut m = Message::new(w::CREATE, 0);
    m.value = w::RX;
    m.offset = 1;
    assert_eq!(run(&mut a, m.clone()).err(), Some(abi::BAD_ARGUMENT));
    let mut b = [0; 128];
    let n = m.encode(&mut b);
    for end in 0..w::HEADER {
        assert!(Message::decode(&b[..end]).is_none());
    }
    for (i, v) in [(0, 0), (2, 2), (5, 5), (36, 1), (6, 1), (16, 1)] {
        let mut invalid = b;
        invalid[i] = v;
        assert!(Message::decode(&invalid[..n]).is_none());
    }
    m.op = 250;
    assert!(!m.valid_request());
}

fn outgoing(v6: bool, data: &[u8]) -> Vec<u8> {
    let mut b = [0; 1514];
    let n = udp_wire::encode(
        &LAB,
        udp_wire::peer(v6),
        ipv4::PEER_MAC,
        FIRST_PORT,
        PEER_PORT,
        data,
        &mut b,
    )
    .unwrap();
    b[..n].to_vec()
}
#[test]
fn udp_mtu_checksums_ports_and_truncations() {
    for v6 in [false, true] {
        let max = if v6 { 1452 } else { 1472 };
        let mut buf = [0; 1514];
        assert!(
            udp_wire::encode(
                &LAB,
                udp_wire::peer(v6),
                ipv4::PEER_MAC,
                FIRST_PORT,
                PEER_PORT,
                &vec![0; max + 1],
                &mut buf
            )
            .is_none()
        );
        for n in [0, 1, 3, 87, 88, max] {
            let data = vec![42; n];
            let f = outgoing(v6, &data);
            let decode = |b: &[u8]| udp_wire::decode(&LAB, b, ipv4::Direction::Tx).is_some();
            assert_eq!(
                udp_wire::decode(&LAB, &f, ipv4::Direction::Tx)
                    .unwrap()
                    .bytes,
                data
            );
            for end in 0..f.len() {
                assert!(!decode(&f[..end]));
            }
            let off = if v6 { 54 } else { 34 };
            for at in [0, 6, 12, off, off + 2, off + 5, off + 6] {
                let mut bad = f.clone();
                bad[at] ^= 1;
                assert!(!decode(&bad));
            }
            let mut zero = f.clone();
            zero[off + 6..off + 8].fill(0);
            assert_eq!(decode(&zero), !v6);
        }
    }
}

#[test]
fn arithmetic_zero_is_transmitted_as_all_ones() {
    for v6 in [false, true] {
        let initial = outgoing(v6, &[0, 0]);
        let off = if v6 { 54 } else { 34 };
        let complement = [initial[off + 6], initial[off + 7]];
        let f = outgoing(v6, &complement);
        assert_eq!(&f[off + 6..off + 8], &[255, 255]);
        assert!(udp_wire::decode(&LAB, &f, ipv4::Direction::Tx).is_some());
    }
}

#[test]
fn bounded_wait_and_cancellation_preserve_unread_payload() {
    let w = udp_session::Wait::new(10, 2, 100, 250);
    assert!(!w.expired(101) && w.expired(102) && w.expired(99));
    let mut s = session::<1>(0, udp_ipc::RX);
    let h = create(&mut s, udp_ipc::RX);
    run(&mut s, bind(h, FIRST_PORT)).unwrap();
    assert!(s.push(&incoming(b"late", FIRST_PORT)));
    run(&mut s, Message::new(udp_ipc::READ, h)).unwrap();
    run(&mut s, Message::new(udp_ipc::DISARM, h)).unwrap();
    assert_eq!(
        run(&mut s, Message::new(udp_ipc::CONSUME, h)).err(),
        Some(abi::BAD_ARGUMENT)
    );
    assert_eq!(
        run(&mut s, Message::new(udp_ipc::READ, h)).unwrap().value,
        4
    );
    let mut m = Message::new(udp_ipc::READ, h);
    m.value = 15_001;
    assert!(!m.valid_request());
}

#[test]
fn receive_only_starts_discovery_without_a_transmit_right() {
    let mut s = session::<2>(0, w::RX);
    for (v6, local) in [(false, Ip::V4(LAB.v4)), (true, Ip::V6(LAB.v6))] {
        let handle = create(&mut s, w::RX);
        assert!(s.receive_peer().is_none());
        let mut binding = bind(handle, FIRST_PORT);
        binding.endpoint.as_mut().unwrap().ip = local;
        run(&mut s, binding).unwrap();
        assert_eq!(s.receive_peer(), Some(udp_wire::peer(v6)));
        let mut send = Message::new(w::START_TX, handle);
        send.endpoint = Some(Endpoint {
            ip: udp_session::ip(udp_wire::peer(v6)),
            port: PEER_PORT,
        });
        assert_eq!(run(&mut s, send).err(), Some(abi::DENIED));
        run(&mut s, Message::new(w::CLOSE, handle)).unwrap();
        assert!(s.receive_peer().is_none());
    }
    let mut writer = session::<2>(1, w::TX);
    let handle = create(&mut writer, w::TX);
    run(&mut writer, bind(handle, FIRST_PORT + 1)).unwrap();
    assert!(writer.receive_peer().is_none());
}

#[path = "../../user/ethernet/udp_82574.rs"]
mod udp_82574;

#[test]
fn pci_82574_lie_les_deux_sens_au_defi_et_a_la_paire_de_ports() {
    let defi=[0xa5;16];
    let mut tx=[0u8;60];
    assert_eq!(udp_82574::demande(&defi,&mut tx),Some(60));
    assert!(udp_82574::admis(&tx,ipv4::Direction::Tx,&defi));
    assert!(!udp_82574::admis(&tx,ipv4::Direction::Rx,&defi));
    assert!(!udp_82574::admis(&tx,ipv4::Direction::Tx,&[0x5a;16]));
    let mut rx=tx;
    rx[..6].copy_from_slice(&tx[6..12]);
    rx[6..12].copy_from_slice(&tx[..6]);
    rx[26..30].copy_from_slice(&tx[30..34]);
    rx[30..34].copy_from_slice(&tx[26..30]);
    rx[34..36].copy_from_slice(&tx[36..38]);
    rx[36..38].copy_from_slice(&tx[34..36]);
    assert!(udp_82574::admis(&rx,ipv4::Direction::Rx,&defi));
    for n in [0,6,12,22,26,34,36,38,40,42,58] {
        let mut f=rx; f[n]^=1;
        assert!(!udp_82574::admis(&f,ipv4::Direction::Rx,&defi));
    }
    rx[40..42].fill(0);
    assert!(!udp_82574::admis(&rx,ipv4::Direction::Rx,&defi));
}
