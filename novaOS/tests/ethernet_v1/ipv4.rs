//! Oracles hôtes du profil. Le vecteur indépendant contient un corps de longueur impaire.
#[path = "../../user/ethernet/ipv4.rs"]
mod ipv4;
#[path = "../../user/ethernet/echo_state.rs"]
mod state;
use ipv4::{Direction, Kind, Message};
use state::{Received, Session};

const VECTOR: &str = "525400123456024e5600000108004500001f002a40004001b6b0c0000202c00002010800123d1234002a6f6464000000000000000000000000000000";

fn vector() -> Vec<u8> {
    VECTOR
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn sum(bytes: &[u8]) -> u16 {
    let mut value = 0u32;
    for (i, b) in bytes.iter().enumerate() {
        value += u32::from(*b) << (8 * (1 - i % 2));
        value = (value & 65535) + (value >> 16);
    }
    !(value as u16)
}

fn ip_sum(f: &mut [u8]) {
    f[24..26].fill(0);
    let v = sum(&f[14..34]);
    f[24..26].copy_from_slice(&v.to_be_bytes());
}

fn icmp_sum(f: &mut [u8]) {
    f[36..38].fill(0);
    let end = 14 + usize::from(u16::from_be_bytes([f[16], f[17]]));
    let v = sum(&f[34..end]);
    f[36..38].copy_from_slice(&v.to_be_bytes());
}

#[test]
fn vecteur_et_direction() {
    let f = vector();
    assert_eq!(
        ipv4::decode(&f, Direction::Rx),
        Some(Message {
            kind: Kind::Request,
            id: 0x1234,
            seq: 42,
            data: b"odd"
        })
    );
    assert_eq!(ipv4::decode(&f, Direction::Tx), None);
    let mut session = Session::Ready;
    let mut answer = [0xcd; 1514];
    assert_eq!(session.receive(&f, &mut answer), Received::Answer(60));
    assert_eq!(
        ipv4::decode(&answer[..60], Direction::Tx),
        Some(Message {
            kind: Kind::Reply,
            id: 0x1234,
            seq: 42,
            data: b"odd"
        })
    );
    assert_eq!(sum(&answer[14..34]), 0);
    assert_eq!(sum(&answer[34..45]), 0);
    assert!(answer[45..60].iter().all(|b| *b == 0));
    assert!(answer[60..].iter().all(|b| *b == 0xcd));
}

#[test]
fn formes_interdites_avec_checksums_valides() {
    for (offset, value) in [
        (0, 0xff),
        (6, 0x03),
        (12, 0x86),
        (13, 0xb5),
        (14, 0x65),
        (14, 0x46),
        (14, 0x44),
        (17, 27),
        (17, 47),
        (17, 0xff),
        (20, 0x20),
        (20, 0x80),
        (21, 1),
        (22, 0),
        (23, 17),
        (26, 10),
        (30, 127),
    ] {
        let mut f = vector();
        f[offset] = value;
        ip_sum(&mut f);
        assert!(
            ipv4::decode(&f, Direction::Rx).is_none(),
            "offset={offset}, valeur={value}"
        );
    }
    for (pos, byte) in [(34, 3), (34, 11), (35, 1)] {
        let mut f = vector();
        f[pos] = byte;
        icmp_sum(&mut f);
        assert!(ipv4::decode(&f, Direction::Rx).is_none());
    }
    for at in [24, 36, 42, 45, 59] {
        let mut f = vector();
        f[at] ^= 1;
        assert!(ipv4::decode(&f, Direction::Rx).is_none());
    }
    let mut f = vector();
    f[20] = 0;
    f[22] = 1;
    ip_sum(&mut f);
    assert!(ipv4::decode(&f, Direction::Rx).is_some());
}

#[test]
fn longueurs_sortie_mtu_et_tampon_court() {
    let f = vector();
    for n in 0..60 {
        assert!(ipv4::decode(&f[..n], Direction::Rx).is_none());
    }
    assert!(ipv4::decode(&[0; 1515], Direction::Rx).is_none());
    let payload = [7; 1473];
    for n in [0, 1, 2, 17, 18, 19, 1471, 1472, 1473] {
        let mut out = [0xac; 1514];
        let msg = Message {
            kind: Kind::Request,
            id: 5,
            seq: 0xffff,
            data: &payload[..n],
        };
        let len = ipv4::encode(&msg, &mut out);
        if n > 1472 {
            assert_eq!(len, None);
            assert_eq!(out, [0xac; 1514]);
            continue;
        }
        let written = len.unwrap();
        assert_eq!(written, (42 + n).max(60));
        assert_eq!(ipv4::decode(&out[..written], Direction::Tx), Some(msg));
        let mut short = vec![0xac; written - 1];
        assert!(
            ipv4::encode(
                &Message {
                    kind: Kind::Reply,
                    id: 1,
                    seq: 2,
                    data: &payload[..n]
                },
                &mut short
            )
            .is_none()
        );
        assert!(short.iter().all(|&b| b == 0xac));
    }
}

#[test]
fn correlation_rejeu_et_retrait() {
    let mut s = Session::Ready;
    let mut buf = [0; 1514];
    let request = vector();
    let mut reply = request.clone();
    reply[34] = 0;
    icmp_sum(&mut reply);
    assert_eq!(s.receive(&reply, &mut buf), Received::Unmatched);
    assert!(s.request(0x1234, 42, b"odd", &mut buf).is_some());
    assert!(s.request(1, 1, b"autre", &mut buf).is_none());
    assert_eq!(s.receive(&request, &mut buf), Received::Answer(60));
    for i in [38, 40, 42] {
        let mut other = reply.clone();
        other[i] ^= 1;
        icmp_sum(&mut other);
        assert_eq!(s.receive(&other, &mut buf), Received::Unmatched);
    }
    assert_eq!(s.receive(&reply, &mut buf), Received::Matched);
    assert_eq!(s.receive(&reply, &mut buf), Received::Unmatched);
    assert!(s.request(2, 2, b"pending", &mut buf).is_some());
    s.close();
    s.close();
    assert!(s.request(3, 3, b"late", &mut buf).is_none());
    assert_eq!(s.receive(&request, &mut buf), Received::Closed);
    assert_eq!(s.receive(&reply, &mut buf), Received::Closed);
}
