//! Banc hôte multiprocessus. Les socketpair privées remplacent uniquement le transport des trames.
//! Le code de l'API, de l'autorité, du voisinage et de TCP est celui des images invitées.
#![allow(dead_code)]
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

#[path = "../../abi/native.rs"]
mod abi;
#[path = "../../abi/udp.rs"]
pub(crate) mod socket_ipc;
mod udp {
    pub(crate) use super::socket_ipc as wire;
}
#[path = "../../user/ethernet/ipv4.rs"]
mod ipv4;
#[path = "../../user/ethernet/net_stack.rs"]
mod net_stack;
#[path = "../../user/ethernet/net_wire.rs"]
mod net_wire;
#[path = "../../libs/nova-system/src/tcp.rs"]
mod tcp;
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

fn send(s: &mut UnixStream, p: &[u8]) -> io::Result<()> {
    s.write_all(&(p.len() as u32).to_be_bytes())?;
    s.write_all(p)
}
fn receive(s: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut h = [0; 4];
    s.read_exact(&mut h)?;
    let n = u32::from_be_bytes(h) as usize;
    if n > 1514 {
        return Err(io::Error::other("length"));
    }
    let mut p = vec![0; n];
    s.read_exact(&mut p)?;
    Ok(p)
}
fn fd(s: &str) -> UnixStream {
    unsafe { UnixStream::from_raw_fd(s.parse().unwrap()) }
}
static LANE: OnceLock<Mutex<UnixStream>> = OnceLock::new();
mod runtime {
    pub use super::abi::*;
    use super::*;
    pub const TIMEOUT: u64 = 250;
    pub struct Reply {
        pub kind: u8,
        pub tag: u64,
        pub len: u64,
        pub payload: [u8; 128],
    }
    pub fn send_for(key: u64, tag: u64, data: &[u8], _: u64) -> Result<(), u64> {
        if key != 1 {
            return Err(DENIED);
        }
        let mut p = tag.to_be_bytes().to_vec();
        p.extend_from_slice(data);
        super::send(&mut LANE.get().unwrap().lock().unwrap(), &p).map_err(|_| REVOKED)
    }
    pub fn receive_for(key: u64, _: u64) -> Result<Reply, u64> {
        if key != 2 {
            return Err(DENIED);
        }
        let p = super::receive(&mut LANE.get().unwrap().lock().unwrap()).map_err(|_| REVOKED)?;
        if !(8..=136).contains(&p.len()) {
            return Err(BAD_ARGUMENT);
        }
        let mut buf = [0; 128];
        buf[..p.len() - 8].copy_from_slice(&p[8..]);
        Ok(Reply {
            kind: 1,
            tag: u64::from_be_bytes(p[..8].try_into().unwrap()),
            len: (p.len() - 8) as u64,
            payload: buf,
        })
    }
}
enum Event {
    Data(usize, Vec<u8>),
    Gone(usize),
}
fn reader(i: usize, mut stream: UnixStream, tx: mpsc::SyncSender<Event>) {
    std::thread::spawn(move || {
        while let Ok(p) = receive(&mut stream) {
            if tx.send(Event::Data(i, p)).is_err() {
                return;
            }
        }
        let _ = tx.send(Event::Gone(i));
    });
}
fn server(fds: &[String]) {
    use net_stack::{Action, Slot, Stack};
    use net_wire::LAB;
    let mut ports: Vec<_> = fds.iter().map(|s| fd(s)).collect();
    assert_eq!(ports.len(), 3);
    let (tx, rx) = mpsc::sync_channel(32);
    for (i, p) in ports.iter().enumerate() {
        reader(i, p.try_clone().unwrap(), tx.clone())
    }
    let grant = tcp_wire::LAB_PORTS.map(tcp_wire::lab_routes);
    let mut lanes: [tcp_session::Lane<768>; 2] = std::array::from_fn(|i| {
        tcp_session::Lane::new(
            i as u16,
            tcp_session::Grant {
                rights: 3,
                routes: &grant[i],
            },
        )
    });
    let mut storage = [Slot::Empty; 8];
    let mut req = [None; 1];
    let mut net = Stack::open(LAB, &mut storage, &mut req).unwrap();
    let mut entropy = std::fs::File::open("/dev/urandom").unwrap();
    let mut rand = || {
        let mut n = [0; 4];
        entropy.read_exact(&mut n).ok()?;
        Some(u32::from_ne_bytes(n))
    };
    let start = Instant::now();
    let mut ipc = [0u64; 2];
    let mut out = [0; 1514];
    let mut gone = [false; 2];
    while !gone.iter().all(|b| *b) {
        let now = start.elapsed().as_secs();
        assert!(now < 30, "délai du banc hôte dépassé");
        match rx.recv_timeout(Duration::from_millis(2)) {
            Ok(Event::Gone(i)) if i < 2 => {
                lanes[i].revoke(now);
                gone[i] = true;
            }
            Ok(Event::Gone(_)) => panic!("pair disparu"),
            Ok(Event::Data(i, p)) if i < 2 => {
                let l = &mut lanes[i];
                assert!((8..=136).contains(&p.len()));
                let tag = u64::from_be_bytes(p[..8].try_into().unwrap());
                assert!(l.ticket(tag));
                let req = tcp_ipc::Message::decode_for(&p[8..], tcp_ipc::MAGIC).unwrap();
                let reply = l.operate(&req, now, &mut rand).unwrap_or_else(|e| {
                    l.last_error = e as u8;
                    let mut r = tcp_ipc::Message::new(req.op, req.handle);
                    r.status = e as u8;
                    r
                });
                let mut b = [0; 128];
                let n = reply.encode_for(&mut b, tcp_ipc::MAGIC);
                let mut p = tag.to_be_bytes().to_vec();
                p.extend_from_slice(&b[..n]);
                send(&mut ports[i], &p).unwrap();
                ipc[i] += 1;
            }
            Ok(Event::Data(_, f)) => {
                if let Some((r, mac, s)) = tcp_wire::decode(&LAB, &f, ipv4::Direction::Rx) {
                    if mac == ipv4::PEER_MAC && net.verified_neighbor(r.remote, mac, now) {
                        if let Some(i) = tcp_wire::LAB_PORTS.iter().position(|p| *p == r.local_port)
                        {
                            lanes[i].input(r, s, now, &mut rand);
                        }
                    }
                } else if let Action::Send(n) | Action::Answer(n) = net.receive(&f, now, &mut out) {
                    send(&mut ports[2], &out[..n]).unwrap();
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(e) => panic!("{e}"),
        }
        for l in &mut lanes {
            l.reap(now);
            let Some(a) = l.peer() else { continue };
            let resolution = net.resolve(a, now, &mut out);
            l.stream.observe_link(
                now,
                matches!(resolution, Action::Neighbor(mac, _) if mac == ipv4::PEER_MAC),
            );
            match resolution {
                Action::Send(n) => send(&mut ports[2], &out[..n]).unwrap(),
                Action::Neighbor(mac, _) if mac == ipv4::PEER_MAC => {
                    if let Some(r) = l.route
                        && let Some(s) = l.stream.poll(now)
                    {
                        let n = tcp_wire::encode(&LAB, r, mac, s, &mut out).unwrap();
                        assert!(tcp_wire::permitted(&out[..n], ipv4::Direction::Tx));
                        send(&mut ports[2], &out[..n]).unwrap();
                    }
                }
                _ => {}
            }
        }
    }
    println!(
        "host_rpc={ipc:?} lane_bytes={} both_lanes={} elapsed_us={}",
        size_of_val(&lanes[0]),
        size_of_val(&lanes),
        start.elapsed().as_micros()
    );
}
fn wait<T>(mut f: impl FnMut() -> Result<T, u64>) -> T {
    let t = Instant::now();
    loop {
        match f() {
            Ok(v) => return v,
            Err(abi::WOULD_BLOCK) => {
                assert!(t.elapsed() < Duration::from_secs(20));
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("socket: {e}"),
        }
    }
}
fn client(active: bool, v6: bool) {
    use tcp::{Endpoint, Ip, Session};
    let ip = |n: u8| {
        if v6 {
            let mut a = net_wire::LAB.v6;
            a[15] = n;
            Ip::V6(a)
        } else {
            Ip::V4([192, 0, 2, n])
        }
    };
    let mut s = Session::new(1, 2);
    let h = s.socket(3).unwrap();
    s.bind(
        h,
        Endpoint {
            ip: ip(1),
            port: if active { 42101 } else { 42102 },
        },
    )
    .unwrap();
    let remote = Endpoint {
        ip: ip(2),
        port: 43100,
    };
    let h = if active {
        s.connect(h, remote).unwrap();
        wait(|| match s.status(h)?.state {
            3 => Ok(()),
            1 => Err(abi::WOULD_BLOCK),
            value => panic!("état {value}"),
        });
        h
    } else {
        s.listen(h).unwrap();
        let (child, peer) = wait(|| s.accept(h));
        assert_eq!(peer, remote);
        child
    };
    let write = |s: &mut Session, mut b: &[u8]| {
        while !b.is_empty() {
            let n = wait(|| s.send(h, b));
            b = &b[n..];
        }
    };
    if active {
        let d: Vec<_> = (0..2053).map(|i| (i * 73 + 11) as u8).collect();
        write(&mut s, &d)
    }
    let size = if active { 1847 } else { 1691 };
    let mut data = Vec::new();
    let mut b = [0; 87];
    while data.len() < size {
        let n = wait(|| s.recv(h, &mut b));
        assert_ne!(n, 0);
        data.extend_from_slice(&b[..n]);
        if !active {
            for x in &mut b[..n] {
                *x ^= 0x5a
            }
            write(&mut s, &b[..n]);
        }
    }
    if active {
        let digest = data.iter().fold(0xcbf29ce484222325u64, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
        });
        write(&mut s, &digest.to_be_bytes());
        s.shutdown(h).unwrap();
        assert_eq!(wait(|| s.recv(h, &mut b)), 0);
        assert!(s.status(h).unwrap().retransmissions >= 1);
        s.close(h).unwrap();
    } else {
        wait(|| {
            if s.status(h)?.state == 10 {
                Ok(())
            } else {
                Err(abi::WOULD_BLOCK)
            }
        });
        s.revoke(h).unwrap();
        assert_eq!(s.status(h).err(), Some(abi::REVOKED));
    }
}
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args[0].as_str() {
        "service" => server(&args[1..]),
        "active" | "passive" => {
            LANE.set(Mutex::new(fd(&args[1]))).unwrap();
            client(args[0] == "active", args[2] == "6")
        }
        _ => panic!("rôle"),
    }
}
