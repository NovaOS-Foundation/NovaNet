//! Service de flux sur les canaux applicatifs existants et le port Ethernet v1.
use super::*;
use net_stack::{Action, Slot, Stack};
use net_wire::LAB;
use tcp_ipc as w;
use tcp_session::Lane;

fn isn() -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    fn sample() -> Option<u64> {
        use core::arch::x86_64::{__cpuid, _rdrand64_step};
        if __cpuid(1).ecx & (1 << 30) == 0 {
            return None;
        }
        let mut n = 0;
        // Le bit RDRAND est vérifié à chaque admission.
        (unsafe { _rdrand64_step(&mut n) } == 1).then_some(n)
    }
    #[cfg(all(target_arch = "aarch64", not(tcp_rndr_admitted)))]
    fn sample() -> Option<u64> {
        None
    }
    #[cfg(all(target_arch = "aarch64", tcp_rndr_admitted))]
    fn sample() -> Option<u64> {
        // Ce profil de laboratoire est lancé avec le CPU QEMU max et FEAT_RNG.
        // Le constructeur doit refuser un profil Arm qui n'a pas cette propriété.
        let n: u64;
        let ok: u64;
        unsafe {
            core::arch::asm!("mrs {n}, S3_3_C2_C4_0","cset {ok}, ne",n=out(reg)n,ok=out(reg)ok,options(nomem,nostack));
        }
        (ok != 0).then_some(n)
    }
    let a = (0..10).find_map(|_| sample())?;
    let b = (0..10).find_map(|_| sample())?;
    (a != b).then_some((a ^ (b >> 32)) as u32)
}

impl Client {
    pub(super) fn tcp_service(&mut self) -> Result<()> {
        let mut cache = [Slot::Empty; 1024 / core::mem::size_of::<Slot>()];
        let mut inflight = [None; 1];
        let mut net = Stack::open(LAB, &mut cache, &mut inflight).ok_or(REFUSED)?;
        // Budget du banc par titulaire. La taille du flux n'est pas bornée par cette fenêtre.
        let routes = tcp_wire::LAB_PORTS.map(tcp_wire::lab_routes);
        let mut lanes: [Lane<768>; 2] = core::array::from_fn(|i| {
            Lane::new(
                i as u16,
                tcp_session::Grant {
                    routes: &routes[i],
                    rights: w::TX | w::RX,
                },
            )
        });
        let mut out = [0; FRAME];
        let mut ticket = 0;
        let mut ipc = 0;
        let mut inbound = 0;
        let mut invalid = 0;
        let mut prefetched = None;
        let mut next_lane = 0;
        let mut last = value(call(CLOCK_UTC, 0, 0, 0))?;
        mark(73, core::mem::size_of_val(&lanes) as u64);
        while !lanes.iter().all(|l| l.departed) {
            let now = value(call(CLOCK_UTC, 0, 0, 0))?;
            if now < last {
                return Err(REFUSED);
            }
            last = now;
            let mut work = false;
            for (i, l) in lanes.iter_mut().enumerate() {
                if l.departed {
                    continue;
                }
                l.reap(now);
                let incoming = if prefetched.as_ref().is_some_and(|(lane, _)| *lane == i) {
                    prefetched.take().unwrap().1
                } else {
                    receive_for(cfg(80 + 2 * i), 0)
                };
                let reply = match incoming {
                    Ok(r) if r.kind == 1 && l.ticket(r.tag) => {
                        work = true;
                        ipc += 1;
                        let result =
                            match w::Message::decode_for(&r.payload[..r.len as usize], w::MAGIC) {
                                Some(m) => l.dispatch(&m, now, &mut isn),
                                None => {
                                    let mut m = w::Message::new(0, 0);
                                    m.status = BAD_ARGUMENT as u8;
                                    Some(m)
                                }
                            };
                        result.map(|m| (r.tag, m))
                    }
                    Ok(r) if r.kind == 1 => None,
                    Ok(_) | Err(DENIED | REVOKED) => {
                        l.revoke(now);
                        None
                    }
                    Err(WOULD_BLOCK | TIMED_OUT) => l.wake(now),
                    Err(e) => return Err(e),
                };
                if let Some((tag, msg)) = reply {
                    work = true;
                    let mut buf = [0; 128];
                    let n = msg.encode_for(&mut buf, w::MAGIC);
                    if runtime::send_frame(cfg(81 + 2 * i), tag, &buf[..n], 0, false).is_err() {
                        l.revoke(now)
                    }
                }
                let Some(addr) = l.peer() else { continue };
                let resolution = net.resolve(addr, now, &mut out);
                l.stream.observe_link(
                    now,
                    matches!(resolution, Action::Neighbor(mac, _) if mac == ipv4::PEER_MAC),
                );
                match resolution {
                    Action::Send(n) => {
                        work = true;
                        self.publier_reseau(&mut ticket, &out[..n])?
                    }
                    Action::Neighbor(mac, _) if mac == ipv4::PEER_MAC => {
                        if let Some(r) = l.route
                            && let Some(s) = l.stream.poll(now)
                        {
                            work = true;
                            let n = tcp_wire::encode(&LAB, r, mac, s, &mut out).ok_or(REFUSED)?;
                            self.publier_reseau(&mut ticket, &out[..n])?;
                        }
                    }
                    Action::Invalid | Action::Closed => {
                        return Err(REFUSED);
                    }
                    _ => {}
                }
            }
            if lanes.iter().all(|l| l.departed) {
                break;
            }
            let list = self.ctrl(wire::RX, 0, &[])?;
            require(list.payload[6] == 1)?;
            let entries = &list.payload[32..list.len as usize];
            if entries.is_empty() {
                if !work {
                    // Au plus un tick sans sonder le lien. Le canal prêt reste lié à son titulaire.
                    next_lane = (next_lane + 1) % lanes.len();
                    if lanes[next_lane].departed {
                        next_lane = (next_lane + 1) % lanes.len();
                    }
                    match receive_for(cfg(80 + 2 * next_lane), 1) {
                        Err(TIMED_OUT | WOULD_BLOCK) => {}
                        r => prefetched = Some((next_lane, r)),
                    }
                }
                continue;
            }
            let mut lot = Trames::vide();
            lot.recevoir(&self.c, entries, self.groupes, false)?;
            for (i, _) in entries.chunks_exact(12).enumerate() {
                let f = lot.trame(i);
                if let Some((r, mac, s)) = tcp_wire::decode(&LAB, f, ipv4::Direction::Rx) {
                    if mac == ipv4::PEER_MAC
                        && tcp_wire::lab_route(r)
                        && net.verified_neighbor(r.remote, mac, now)
                    {
                        if let Some(index) =
                            tcp_wire::LAB_PORTS.iter().position(|p| *p == r.local_port)
                        {
                            lanes[index].input(r, s, now, &mut isn);
                            inbound += 1;
                        }
                    } else {
                        invalid += 1
                    }
                } else {
                    match net.receive(f, now, &mut out) {
                        Action::Answer(n) | Action::Send(n) => {
                            self.publier_reseau(&mut ticket, &out[..n])?
                        }
                        Action::Invalid | Action::Unmatched => invalid += 1,
                        _ => {}
                    }
                }
            }
            let mut release = [0; 96];
            release[..entries.len()].copy_from_slice(entries);
            for d in release[..entries.len()].chunks_exact_mut(12) {
                d[2..4].fill(0)
            }
            require(
                self.ctrl(
                    wire::RELEASE,
                    (entries.len() / 12) as u16,
                    &release[..entries.len()],
                )?
                .len == 32,
            )?;
        }
        mark(65, invalid);
        mark(66, ipc);
        mark(67, inbound);
        net.close();
        self.fermer_port()
    }
}
