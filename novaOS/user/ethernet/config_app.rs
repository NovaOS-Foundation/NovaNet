//! Client natif de la campagne. Les adresses sont installées par IPC après le démarrage.
use super::{runtime, wait};
use nova_system::{
    network::{self, Frame, Op},
    udp::{self, Endpoint, Ip},
};
use runtime::{DENIED, REFUSED, Result};
#[path = "../../../components/shell/netctl_command.rs"]
mod netctl;

fn require(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(REFUSED) }
}
// Le profil config-shell vérifie la sortie du véritable terminal.
struct Quiet;
impl core::fmt::Write for Quiet {
    fn write_str(&mut self, _: &str) -> core::fmt::Result {
        Ok(())
    }
}
fn note(s: &str) {
    let _ = runtime::call(runtime::DEBUG_WRITE, s.as_ptr() as u64, s.len() as u64, 0);
}
fn endpoint(v6: bool, last: u8, far: bool, port: u16) -> Endpoint {
    Endpoint {
        ip: if v6 {
            Ip::V6([
                32,
                1,
                13,
                184,
                0,
                if far { 2 } else { 1 },
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                last,
            ])
        } else if far {
            Ip::V4([198, 51, 100, last])
        } else {
            Ip::V4([192, 0, 2, last])
        },
        port,
    }
}
fn exchange(s: &mut udp::Session, h: udp::Socket, dest: Endpoint, text: &[u8]) -> Result<()> {
    wait(|| s.send_to(h, dest, text))?;
    let mut b = [0u8; 80];
    let (from, n) = s.recv_from(h, &mut b, 2500)?;
    require(from == dest && n == text.len() + 1 && b[0] == 0xa7 && &b[1..n] == text)
}
fn bound(config: &mut network::Session, protocol: u16) -> Result<u16> {
    let mut f = Frame::new(Op::BoundPort);
    f.value = protocol;
    let port = config.request(f)?.value;
    require((49152..=49167).contains(&port))?;
    Ok(port)
}
fn probe(
    s: &mut udp::Session,
    admin: &mut network::Session,
    v6: bool,
    last: u8,
    far: bool,
) -> Result<()> {
    let h = s.create(udp::RX | udp::TX)?;
    if s.bind(h, endpoint(v6, last, false, 22)) != Err(DENIED) {
        return Err(REFUSED);
    }
    s.bind(h, endpoint(v6, last, false, 0))?;
    bound(admin, 17)?;
    exchange(
        s,
        h,
        endpoint(v6, 2, far, 43000),
        if far { b"routed" } else { b"direct" },
    )?;
    if s.send_to(h, endpoint(v6, 5, false, 43000), b"denied") != Err(DENIED) {
        return Err(REFUSED);
    }
    s.close(h)
}
fn routed_stream(admin: &mut network::Session, v6: bool) -> Result<()> {
    use nova_system::tcp;
    let (tx, rx) = admin.channels();
    let mut streams = tcp::Session::new(tx, rx);
    let h = streams.socket(tcp::RX | tcp::TX)?;
    streams.bind(h, endpoint(v6, 4, false, 0))?;
    bound(admin, 6)?;
    streams.connect(h, endpoint(v6, 2, true, 43100))?;
    streams.wait(h, tcp::WRITABLE, 2500)?;
    super::write(&mut streams, h, b"via-gateway")?;
    let mut reply = [0; 11];
    let mut filled = 0;
    while filled < reply.len() {
        streams.wait(h, tcp::READABLE, 2500)?;
        let n = streams.recv(h, &mut reply[filled..])?;
        require(n > 0)?;
        filled += n;
    }
    require(&reply == b"via-gateway")?;
    super::write(&mut streams, h, b"done")?;
    streams.wait(h, tcp::TERMINAL, 2500)?;
    streams.close(h)
}
fn reuse_unexposed_ports(admin: &mut network::Session) -> Result<()> {
    let (tx, rx) = admin.channels();
    let mut tcp = nova_system::tcp::Session::new(tx, rx);
    let mut seen = [false; 16];
    for turn in 0..=seen.len() {
        let h = tcp.socket(nova_system::tcp::TX)?;
        tcp.bind(h, endpoint(false, 1, false, 0))?;
        let allocated = bound(admin, 6)?;
        let index = usize::from(allocated - 49152);
        require(seen[index] == (turn == seen.len()))?;
        seen[index] = true;
        tcp.close(h)?;
    }
    require(seen.into_iter().all(|v| v))?;
    note("NC ephemeral port released and reused");
    Ok(())
}

pub fn prepare() -> Result<(network::Session, udp::Session)> {
    let (mut admin, info) = network::Session::from_launch()?;
    require(info.value == 15)?;
    let (tx, rx) = admin.channels();
    let mut sockets = udp::Session::new(tx, rx);
    let out = &mut Quiet;
    note("NC A discovery");
    let (_, again) = network::Session::from_launch()?;
    require(again == info)?;
    reuse_unexposed_ports(&mut admin)?;
    netctl::run(&mut admin, &["show"], out, true)?;
    for v6 in [false, true] {
        probe(&mut sockets, &mut admin, v6, 1, false)?;
    }
    if netctl::run(&mut admin, &["address", "set", "192.0.2.7/29"], out, true).is_ok() {
        return Err(REFUSED);
    }
    if netctl::run(
        &mut admin,
        &["route", "add", "0.0.0.0/0", "via", "192.0.2.3"],
        out,
        true,
    ) != Err(DENIED)
    {
        return Err(REFUSED);
    }
    netctl::run(&mut admin, &["address", "set", "192.0.2.4/29"], out, true)?;
    netctl::run(
        &mut admin,
        &["address", "set", "2001:db8:1::4/125"],
        out,
        false,
    )?;
    netctl::run(
        &mut admin,
        &["route", "add", "198.51.100.0/24", "via", "192.0.2.3"],
        out,
        true,
    )?;
    netctl::run(
        &mut admin,
        &["route", "add", "2001:db8:2::/64", "via", "2001:db8:1::3"],
        out,
        false,
    )?;
    netctl::run(&mut admin, &["route", "show"], out, false)?;
    for v6 in [false, true] {
        probe(&mut sockets, &mut admin, v6, 4, true)?;
        routed_stream(&mut admin, v6)?;
    }
    netctl::run(&mut admin, &["route", "del", "198.51.100.0/24"], out, true)?;
    let h = sockets.create(udp::TX)?;
    sockets.bind(h, endpoint(false, 4, false, 0))?;
    if sockets.send_to(h, endpoint(false, 2, true, 43000), b"no-route") != Err(DENIED) {
        return Err(REFUSED);
    }
    sockets.close(h)?;
    netctl::run(
        &mut admin,
        &["route", "add", "198.51.100.0/24", "via", "192.0.2.3"],
        out,
        true,
    )?;
    netctl::run(&mut admin, &["address", "set", "192.0.2.1/29"], out, true)?;
    netctl::run(
        &mut admin,
        &["address", "set", "2001:db8:1::1/125"],
        out,
        true,
    )?;
    note("NC A routes verified");
    use core::sync::atomic::{AtomicU64, Ordering};
    unsafe {
        (&*(0x401000 as *const AtomicU64).add(15)).store(4, Ordering::Release);
    }
    Ok((admin, sockets))
}
pub fn concurrent(admin: &mut network::Session, s: &mut udp::Session, v6: bool) -> Result<()> {
    let h = s.create(udp::RX | udp::TX)?;
    s.bind(h, endpoint(v6, 1, false, 0))?;
    bound(admin, 17)?;
    if netctl::run(admin, &["address", "set", "192.0.2.4/29"], &mut Quiet, true)
        != Err(runtime::WOULD_BLOCK)
    {
        return Err(REFUSED);
    }
    exchange(s, h, endpoint(v6, 2, true, 43000), b"live-tcp-A")?;
    s.close(h)?;
    note("NC A simultaneous UDP/TCP");
    Ok(())
}
