//! Teste les blocs réellement utilisés par l'acteur, sans horloge ni réseau externes.
#![allow(dead_code)]
#[path = "../../user/ethernet/ipv4.rs"]
mod ipv4;
#[path = "../../user/ethernet/net_wire.rs"]
mod net_wire;
#[path = "../../abi/native.rs"]
mod runtime;
#[path = "../../abi/udp.rs"]
mod socket_ipc;
#[path = "../../abi/tcp.rs"]
mod tcp_ipc;
#[path = "../../user/ethernet/tcp_session.rs"]
mod tcp_session;
#[path = "../../user/ethernet/tcp_stream.rs"]
mod tcp_stream;
#[path = "../../user/ethernet/tcp_wire.rs"]
mod tcp_wire;
#[path = "../../user/ethernet/udp_wire.rs"]
mod udp_wire;
use net_wire::{Address, LAB};
use tcp_ipc::{self as w, Endpoint, Ip, Message};
use tcp_stream::{State, Stream};
use tcp_wire::{ACK, FIN, RST, Route, SYN, Segment};
fn seg(seq: u32, ack: u32, flags: u8, data: &[u8]) -> Segment<'_> {
    Segment {
        seq,
        ack,
        flags,
        mss: None,
        data,
        window: 4096,
    }
}
fn connected<const N: usize>(isn: u32, peer: u32) -> Stream<N> {
    let mut c = Stream::empty();
    c.open(isn, false, None);
    let syn = c.poll(0).unwrap();
    assert_eq!((syn.seq, syn.flags), (isn, SYN));
    c.receive(seg(peer, isn.wrapping_add(1), SYN | ACK, &[]), 1);
    let ack = c.poll(1).unwrap();
    assert_eq!(
        (ack.seq, ack.ack, ack.flags),
        (isn.wrapping_add(1), peer.wrapping_add(1), ACK)
    );
    assert_eq!(c.state, State::Established);
    c
}
#[test]
fn handshake_retransmit_and_timeout() {
    let mut c = Stream::<128>::empty();
    c.open(512, true, None);
    assert_eq!(c.poll(0).unwrap().seq, 512);
    c.receive(seg(12, 512, SYN | ACK, &[]), 0);
    assert_eq!(c.state, State::SynSent);
    for t in [1, 3, 7, 15, 31, 63] {
        let s = c.poll(t).unwrap();
        assert_eq!((s.seq, s.flags), (512, SYN));
    }
    assert!(c.poll(123).is_none());
    assert_eq!(c.state, State::TimedOut);
    c.open(400, false, None);
    c.poll(0);
    c.receive(seg(3, 400, RST | ACK, &[]), 0);
    assert_eq!(c.state, State::SynSent);
    c.receive(seg(3, 401, RST | ACK, &[]), 0);
    assert_eq!(c.state, State::Reset);
}
#[test]
fn reassemble_duplicates_and_wrap() {
    let mut c = connected::<32>(u32::MAX, u32::MAX - 3);
    let base = u32::MAX - 2;
    c.receive(seg(base.wrapping_add(4), 0, ACK, b"efgh"), 1);
    c.receive(seg(base.wrapping_add(4), 0, ACK, b"efgh"), 1);
    let mut out = [0; 8];
    assert_eq!(c.recv(&mut out), None);
    c.receive(seg(base, 0, ACK, b"abcdef"), 1);
    assert_eq!(c.recv(&mut out[..3]), Some(3));
    assert_eq!(c.recv(&mut out[3..]), Some(5));
    assert_eq!(&out, b"abcdefgh");
    assert_eq!(c.poll(1).unwrap().ack, base.wrapping_add(8));
}
#[test]
fn bounded_windows_partial_ack_loss_and_fin() {
    let mut c = connected::<8>(100, 200);
    assert_eq!(c.send(b"123456789"), Some(8));
    let mut adv = seg(201, 101, ACK, &[]);
    adv.window = 4;
    c.receive(adv, 2);
    {
        let s = c.poll(2).unwrap();
        assert_eq!((s.seq, s.data), (101, b"1234".as_ref()));
    }
    assert!(c.poll(3).is_none());
    assert_eq!(c.poll(5).unwrap().data, b"1234");
    adv.ack = 103;
    c.receive(adv, 6);
    assert_eq!(c.poll(12).unwrap().data, b"34");
    adv.ack = 105;
    adv.window = 0;
    c.receive(adv, 12);
    let probe = c.poll(12).unwrap();
    assert_eq!(probe.data, b"5");
    adv.ack = 106;
    adv.window = 4;
    c.receive(adv, 13);
    assert_eq!(c.poll(13).unwrap().data, b"678");
    c.shutdown();
    adv.ack = 109;
    c.receive(adv, 14);
    assert_eq!(c.poll(14).unwrap().flags, FIN | ACK);
    c.receive(seg(201, 110, FIN | ACK, b"xyz"), 15);
    assert_eq!(c.state, State::TimeWait);
    let mut b = [0; 8];
    assert_eq!(c.recv(&mut b), Some(3));
    assert_eq!(c.recv(&mut b), Some(0));
    assert_eq!(c.poll(15).unwrap().ack, 205);
    c.poll(135);
    assert_eq!(c.state, State::Closed);
}
#[test]
fn rst_is_sequence_checked_and_fin_can_arrive_first() {
    let mut c = connected::<16>(50, 500);
    c.receive(seg(504, 51, RST, &[]), 3);
    assert_eq!(c.state, State::Established);
    assert_eq!(c.poll(3).unwrap().flags, ACK);
    c.receive(seg(504, 51, FIN | ACK, &[]), 3);
    c.receive(seg(501, 51, ACK, b"abc"), 4);
    assert_eq!(c.state, State::CloseWait);
    let mut out = [0; 16];
    assert_eq!(c.recv(&mut out), Some(3));
    assert_eq!(&out[..3], b"abc");
    assert_eq!(c.recv(&mut out), Some(0));
    c.receive(seg(505, 51, RST, &[]), 5);
    assert_eq!(c.state, State::Reset);
}
#[test]
fn receive_window_full_accepts_no_new_bytes() {
    let mut c = connected::<4>(10, 20);
    c.receive(seg(21, 11, ACK, b"abcdefgh"), 1);
    assert_eq!(c.poll(1).unwrap().window, 0);
    c.receive(seg(25, 11, ACK, b"e"), 2);
    assert_eq!(c.poll(2).unwrap().ack, 25);
    let mut b = [0; 4];
    assert_eq!(c.recv(&mut b), Some(4));
    assert_eq!(&b, b"abcd");
    c.receive(seg(25, 11, ACK, b"efgh"), 3);
    assert_eq!(c.recv(&mut b), Some(4));
    assert_eq!(&b, b"efgh");
}
fn route(v6: bool, port: u16) -> Route {
    Route {
        local: if v6 {
            Address::V6(LAB.v6)
        } else {
            Address::V4(LAB.v4)
        },
        remote: udp_wire::peer(v6),
        local_port: port,
        remote_port: tcp_wire::LAB_PEER_PORT,
    }
}
#[test]
fn strict_wire_v4v6() {
    for v6 in [false, true] {
        let mut out = [0; 1514];
        let r = route(v6, 42101);
        let mut s = seg(77, 0, SYN, &[]);
        s.mss = Some(536);
        let n = tcp_wire::encode(&LAB, r, ipv4::PEER_MAC, s, &mut out).unwrap();
        let direction = ipv4::Direction::Tx;
        let (found, _, parsed) = tcp_wire::decode(&LAB, &out[..n], direction).unwrap();
        assert_eq!(found, r);
        assert_eq!(parsed.mss, Some(536));
        for end in 0..n {
            assert!(tcp_wire::decode(&LAB, &out[..end], direction).is_none())
        }
        out[if v6 { 70 } else { 50 }] ^= 1;
        assert!(tcp_wire::decode(&LAB, &out[..n], direction).is_none());
        let s = seg(77, 1, ACK, b"odd");
        let n = tcp_wire::encode(&LAB, r, ipv4::PEER_MAC, s, &mut out).unwrap();
        assert_eq!(
            tcp_wire::decode(&LAB, &out[..n], direction).unwrap().2.data,
            b"odd"
        );
        assert!(!tcp_wire::lab_route(route(v6, 123)));
        assert!(tcp_wire::lab_route(r));
    }
}
fn msg(op: u8, h: u64) -> Message {
    Message::new(op, h)
}
fn session() -> (tcp_session::Lane<'static, 64>, u64) {
    const ROUTES: [Route; 2] = tcp_wire::lab_routes(42101);
    let mut l = tcp_session::Lane::new(
        0,
        tcp_session::Grant {
            routes: &ROUTES,
            rights: w::TX | w::RX,
        },
    );
    let mut m = msg(w::SOCKET, 0);
    m.value = w::TX | w::RX;
    let h = l.operate(&m, 0, &mut || None).unwrap().handle;
    let mut b = msg(w::BIND, h);
    b.endpoint = Some(Endpoint {
        ip: Ip::V4(LAB.v4),
        port: 42101,
    });
    l.operate(&b, 0, &mut || None).unwrap();
    (l, h)
}
#[test]
fn passive_backlog_isolation_revocation_and_entropy() {
    let (mut l, h) = session();
    l.operate(&msg(w::LISTEN, h), 0, &mut || None).unwrap();
    let r = route(false, 42101);
    let s = seg(99, 0, SYN, &[]);
    l.input(r, s, 0, &mut || None);
    assert_eq!(l.route, None);
    l.input(r, s, 1, &mut || Some(500));
    l.input(r, s, 1, &mut || panic!("double allocation"));
    let syn = l.stream.poll(1).unwrap();
    assert_eq!((syn.seq, syn.ack, syn.flags), (500, 100, SYN | ACK));
    assert_eq!(
        l.operate(&msg(w::ACCEPT, h), 1, &mut || None).err(),
        Some(runtime::WOULD_BLOCK)
    );
    l.input(r, seg(100, 501, ACK, b"a"), 2, &mut || None);
    let c = l
        .operate(&msg(w::ACCEPT, h), 2, &mut || None)
        .unwrap()
        .handle;
    assert_ne!(h, c);
    let mut read = msg(w::RECV, c);
    read.value = 64;
    assert_eq!(l.operate(&read, 2, &mut || None).unwrap().data[0], b'a');
    assert_eq!(
        l.operate(&msg(w::STATUS, c ^ (1 << 32)), 2, &mut || None)
            .err(),
        Some(runtime::REVOKED)
    );
    l.revoke(3);
    assert!(l.peer().is_none());
    assert_eq!(
        l.operate(&read, 3, &mut || None).err(),
        Some(runtime::REVOKED)
    );
}
#[test]
fn deny_wrong_port_and_missing_entropy() {
    let (mut l, h) = session();
    let mut m = msg(w::CONNECT, h);
    m.endpoint = Some(Endpoint {
        ip: Ip::V4(ipv4::PEER_IP),
        port: 43101,
    });
    assert_eq!(
        l.operate(&m, 0, &mut || panic!()).err(),
        Some(runtime::DENIED)
    );
    m.endpoint.as_mut().unwrap().port = 43100;
    assert_eq!(l.operate(&m, 0, &mut || None).err(), Some(runtime::REFUSED));
    assert!(l.route.is_none());
}
#[test]
fn ipc_types_cannot_be_confused() {
    let mut b = [0; 128];
    let m = msg(w::STATUS, 3);
    let n = m.encode_for(&mut b, w::MAGIC);
    assert!(Message::decode(&b[..n]).is_none());
    let n = m.encode(&mut b);
    assert!(Message::decode_for(&b[..n], w::MAGIC).is_none());
}

#[test]
fn close_with_unconsumed_input_sends_one_reset() {
    let mut c = connected::<16>(70, 90);
    c.receive(seg(93, 71, ACK, b"out"), 3);
    c.close();
    let reset = c.poll(3).unwrap();
    assert_eq!(
        (reset.seq, reset.ack, reset.flags, reset.data.len()),
        (71, 91, RST | ACK, 0)
    );
    assert!(c.poll(4).is_none());
}

#[test]
fn lost_neighbor_times_out_only_its_connection_before_syn() {
    let mut absent = Stream::<64>::empty();
    absent.open(55, true, None);
    let mut other = connected::<64>(70, 80);
    absent.observe_link(5, false);
    absent.observe_link(34, false);
    assert_eq!(absent.state, State::SynSent);
    absent.observe_link(35, false);
    assert_eq!(absent.state, State::TimedOut);
    assert!(!absent.needs_link());
    assert!(absent.poll(35).is_none());
    other.observe_link(5, false);
    other.observe_link(34, true);
    other.observe_link(35, false);
    assert_eq!(other.send(b"still live"), Some(10));
    assert_eq!(other.poll(36).unwrap().data, b"still live");
}

#[test]
fn fin_under_zero_window_probes_or_times_out() {
    for reopen in [false, true] {
        let mut c = connected::<16>(70, 90);
        let mut s = seg(91, 71, ACK, &[]);
        s.window = 0;
        c.receive(s, 2);
        assert!(c.shutdown());
        let probe = c.poll(2).unwrap();
        assert_eq!((probe.seq, probe.flags), (70, ACK));
        if reopen {
            s.window = 8;
            c.receive(s, 5);
            assert_eq!(c.poll(5).unwrap().flags, FIN | ACK);
        } else {
            assert!(c.poll(122).is_none());
            assert_eq!(c.state, State::TimedOut);
        }
    }
}

#[test]
fn pending_wait_cannot_consume_an_accept_or_steal_a_later_reply() {
    let (mut lane, h) = session();
    lane.operate(&msg(w::LISTEN, h), 0, &mut || None).unwrap();
    let mut wait = msg(w::WAIT, h);
    wait.value = w::ACCEPTABLE;
    wait.offset = 250;
    assert!(lane.ticket(11));
    assert!(lane.dispatch(&wait, 0, &mut || None).is_none());
    assert!(lane.wake(1).is_none());
    let (tag, expired) = lane.wake(3).unwrap();
    assert_eq!((tag, expired.status as u64), (11, runtime::TIMED_OUT));
    assert!(lane.ticket(12));
    assert!(lane.dispatch(&wait, 3, &mut || None).is_none());
    assert!(lane.ticket(13));
    assert!(!lane.ticket(12));
    let r = route(false, 42101);
    lane.input(r, seg(99, 0, SYN, &[]), 3, &mut || Some(50));
    lane.stream.poll(3).unwrap();
    lane.input(r, seg(100, 51, ACK, &[]), 4, &mut || None);
    assert!(lane.wake(4).is_none());
    assert_eq!(
        lane.dispatch(&wait, 4, &mut || None).unwrap().value,
        w::ACCEPTABLE
    );
    assert!(lane.operate(&msg(w::ACCEPT, h), 4, &mut || None).is_ok());
}

#[test]
fn filter_limits_each_delegated_tuple_and_rejects_invalid_options() {
    for v6 in [false, true] {
        let mut frame = [0u8; 1514];
        let mut syn = seg(55, 0, SYN, &[]);
        syn.mss = Some(480);
        for (local, remote, allowed) in [
            (42101, 43100, true),
            (42102, 43100, true),
            (42103, 43100, false),
            (42101, 43099, false),
        ] {
            let r = Route {
                remote_port: remote,
                ..route(v6, local)
            };
            let n = tcp_wire::encode(&LAB, r, ipv4::PEER_MAC, syn, &mut frame).unwrap();
            assert_eq!(
                tcp_wire::permitted(&frame[..n], ipv4::Direction::Tx),
                allowed
            );
        }
        let n = tcp_wire::encode(&LAB, route(v6, 42101), ipv4::PEER_MAC, syn, &mut frame).unwrap();
        let start = if v6 { 54 } else { 34 };
        // Changer une option MSS en option inconnue tout en conservant une somme TCP valide.
        frame[start + 20] = 99;
        let old = u16::from_be_bytes(frame[start + 16..start + 18].try_into().unwrap());
        let sum = u32::from(!old) + u32::from(!0x0204u16) + 0x6304;
        let folded = (sum & 65535) + (sum >> 16);
        let updated = !(((folded & 65535) + (folded >> 16)) as u16);
        frame[start + 16..start + 18].copy_from_slice(&updated.to_be_bytes());
        assert!(!tcp_wire::permitted(&frame[..n], ipv4::Direction::Tx));
    }
}

#[test]
fn ecoute_partagee_quota_expiration_reprise_et_revocation() {
    use tcp_session::ecoute::Ecoute;
    let routes = [43100, 43101, 43102].map(|remote_port| Route {
        remote_port,
        ..route(true, 42102)
    });
    assert!(Ecoute::<64, 3>::new(&routes, 0).is_err());
    let mut l = Ecoute::<64, 3>::new(&routes, 2).unwrap();
    let mut m = msg(w::SOCKET, 0);
    m.value = w::TX | w::RX;
    let h = l.dispatch(1, &m, 0).unwrap().unwrap().handle;
    assert!(l.dispatch(1, &m, 0).is_err());
    let mut m = msg(w::BIND, h);
    m.endpoint = Some(Endpoint {
        ip: Ip::V6(LAB.v6),
        port: 42102,
    });
    assert_eq!(l.dispatch(2, &m, 0).unwrap().unwrap().status, 0);
    assert_eq!(
        l.dispatch(3, &msg(w::LISTEN, h), 0)
            .unwrap()
            .unwrap()
            .status,
        0
    );
    let mut m = msg(w::WAIT, h);
    m.value = w::ACCEPTABLE;
    m.offset = 250;
    assert!(l.dispatch(4, &m, 0).unwrap().is_none());
    assert_eq!(l.wake(2).unwrap().1.status, runtime::TIMED_OUT as u8);
    assert!(l.dispatch(5, &m, 2).unwrap().is_none());
    for i in 0..2 {
        l.input(routes[i], seg(99, 0, SYN, &[]), 2, &mut || Some(500));
        assert_eq!(l.voies[i].stream.poll(2).unwrap().flags, SYN | ACK);
        l.input(
            routes[i],
            seg(100, 501, ACK, &[65 + i as u8]),
            2,
            &mut || None,
        );
    }
    assert_eq!(l.wake(2).unwrap().1.value, w::ACCEPTABLE);
    l.input(routes[2], seg(99, 0, SYN, &[]), 2, &mut || panic!());
    assert_eq!(l.satures, 1);
    let a = l.dispatch(6, &msg(w::ACCEPT, h), 2).unwrap().unwrap();
    let b = l.dispatch(7, &msg(w::ACCEPT, h), 2).unwrap().unwrap();
    assert_ne!(a.handle, b.handle);
    assert_eq!(
        (a.endpoint.unwrap().port, b.endpoint.unwrap().port),
        (43100, 43101)
    );
    for (i, c) in [a.handle, b.handle].into_iter().enumerate() {
        let mut m = msg(w::RECV, c);
        m.value = 32;
        let r = l.dispatch(8 + i as u64, &m, 2).unwrap().unwrap();
        assert_eq!((r.len, r.data[0]), (1, 65 + i as u8));
    }
    l.input(routes[0], seg(101, 501, RST, &[]), 3, &mut || None);
    assert_eq!(
        l.dispatch(10, &msg(w::CLOSE, a.handle), 3)
            .unwrap()
            .unwrap()
            .status,
        0
    );
    l.input(routes[0], seg(99, 0, SYN, &[]), 4, &mut || {
        panic!("silence")
    });
    l.input(routes[2], seg(99, 0, SYN, &[]), 4, &mut || Some(1000));
    assert_eq!(l.voies[2].stream.poll(4).unwrap().flags, SYN | ACK);
    assert_eq!(
        l.dispatch(11, &msg(w::STATUS, a.handle), 4)
            .unwrap()
            .unwrap()
            .status,
        runtime::REVOKED as u8
    );
    assert_eq!(
        l.dispatch(12, &msg(w::STATUS, b.handle), 4)
            .unwrap()
            .unwrap()
            .status,
        0
    );
    assert_eq!(
        l.dispatch(13, &msg(w::REVOKE, h), 4)
            .unwrap()
            .unwrap()
            .status,
        0
    );
    assert!(l.voies.iter().all(|v| v.departed && !v.has_socket()));
    assert_eq!(
        l.dispatch(14, &msg(w::STATUS, b.handle), 4)
            .unwrap()
            .unwrap()
            .status,
        runtime::REVOKED as u8
    );
}
