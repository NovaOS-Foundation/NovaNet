//! Interopérabilité du transport portable avec libslirp en mode restreint, sans socket IP hôte.
#![allow(dead_code)]
#[path = "../../user/ethernet/ipv4.rs"]
mod ipv4;
#[path = "../../user/ethernet/net_wire.rs"]
mod net_wire;
#[path = "../../user/ethernet/tcp_stream.rs"]
mod tcp_stream;
#[path = "../../user/ethernet/tcp_wire.rs"]
mod tcp_wire;
#[path = "../../user/ethernet/udp_wire.rs"]
mod udp_wire;
use net_wire::{Address, LAB};
use std::io::{Read, Write};
use tcp_stream::{State, Stream};
unsafe extern "C" {
    fn fixture_open() -> i32;
    fn fixture_advance();
    fn fixture_input(p: *const u8, n: usize);
    fn fixture_take(p: *mut u8) -> usize;
    fn fixture_close() -> usize;
}
fn main() {
    let mac = [0x52, 0x55, 192, 0, 2, 2];
    let links = [mac, [0x52, 0x55, 192, 0, 2, 3]]; // MAC du front ARP et MAC de la passerelle libslirp.
    let cfg = net_wire::Interface {
        links: &links,
        ..LAB
    };
    let r = tcp_wire::lab_routes(42101)[0];
    let mut isn = [0; 4];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut isn)
        .unwrap();
    let mut c = Stream::<768>::empty();
    c.open(u32::from_ne_bytes(isn), false, None);
    assert_eq!(unsafe { fixture_open() }, 0);
    let path = std::env::args().nth(1).unwrap();
    let mut capture = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    capture
        .write_all(&[
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0,
        ])
        .unwrap();
    let pattern: Vec<u8> = (0..4099).map(|i| (i * 91 + 7) as u8).collect();
    let mut tx = 0;
    let mut rx = Vec::new();
    let mut f = [0; 1514];
    let mut drops = 0;
    let mut packets = 0;
    let now = std::time::Instant::now();
    for tick in 0..10_000 {
        let mut record = |f: &[u8]| {
            for v in [
                1 + tick / 100,
                (tick % 100) * 10000,
                f.len() as u32,
                f.len() as u32,
            ] {
                capture.write_all(&v.to_le_bytes()).unwrap()
            }
            capture.write_all(f).unwrap();
            packets += 1;
        };
        if tick == 0 {
            let n = net_wire::neighbor(&cfg, r.remote, None, &mut f).unwrap();
            record(&f[..n]);
            unsafe { fixture_input(f.as_ptr(), n) }
        }
        if c.state == State::Established && tx < pattern.len() {
            tx += c.send(&pattern[tx..]).unwrap();
        }
        if let Some(s) = c.poll(u64::from(tick / 100)) {
            let drop = !s.data.is_empty() && drops == 0;
            let n = tcp_wire::encode(&cfg, r, mac, s, &mut f).unwrap();
            record(&f[..n]);
            if drop {
                drops += 1
            } else {
                unsafe { fixture_input(f.as_ptr(), n) }
            }
        }
        unsafe { fixture_advance() }
        loop {
            f.fill(0);
            let n = unsafe { fixture_take(f.as_mut_ptr()) };
            if n == 0 {
                break;
            }
            let frame = &f[..n.max(60)];
            record(frame);
            if let Some((route, _, s)) = tcp_wire::decode(&cfg, frame, ipv4::Direction::Rx) {
                assert_eq!(route, r);
                c.receive(s, u64::from(tick / 100));
            } else if frame[12..14] == [8, 6] && frame[21] == 1 {
                let Address::V4(_) = r.remote else {
                    unreachable!()
                };
                let n = net_wire::neighbor(&cfg, r.remote, Some(mac), &mut f).unwrap();
                record(&f[..n]);
                unsafe { fixture_input(f.as_ptr(), n) }
            }
        }
        let mut data = [0; 131];
        if let Some(n) = c.recv(&mut data) {
            rx.extend_from_slice(&data[..n]);
        }
        if rx.len() == pattern.len() {
            break;
        }
    }
    assert_eq!(
        unsafe { fixture_close() },
        pattern.len(),
        "lecture du serveur libslirp"
    );
    assert_eq!(rx, pattern.iter().map(|v| v ^ 0x9b).collect::<Vec<_>>());
    assert!(c.retransmissions >= 1);
    println!(
        "libslirp restricted IPv4 tx={tx} rx={} retransmissions={} packets={packets} tcb_bytes={} elapsed_us={} virtual_tick_ms=10",
        rx.len(),
        c.retransmissions,
        std::mem::size_of_val(&c),
        now.elapsed().as_micros()
    );
}
