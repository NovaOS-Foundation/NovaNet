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
                    rights: {
                        #[cfg(ethernet_config)]
                        {
                            let mask = cfg(84 + i) as u16;
                            u16::from(mask & config_ipc::LISTEN != 0) * w::RX
                                | u16::from(mask & config_ipc::TRANSMIT != 0) * w::TX
                        }
                        #[cfg(not(ethernet_config))]
                        {
                            w::TX | w::RX
                        }
                    },
                },
            )
        });
        #[cfg(ethernet_config)]
        let mut hub = config_hub::Hub::new([cfg(84) as u16, cfg(85) as u16])?;
        let mut out = [0; FRAME];
        let mut ticket = 0;
        let mut ipc = 0;
        let mut inbound = 0;
        let mut invalid = 0;
        let mut prefetched = None;
        let mut next_lane = 0;
        let mut last = value(call(CLOCK_UTC, 0, 0, 0))?;
        let sessions = core::mem::size_of_val(&lanes);
        #[cfg(ethernet_config)]
        let sessions = sessions + core::mem::size_of_val(&hub);
        #[cfg(ethernet_auto)]
        let mut automatic =
            auto_service::Service::new([cfg(84) as u16, cfg(85) as u16], last, isn)?;
        #[cfg(ethernet_auto)]
        let sessions = sessions + core::mem::size_of_val(&automatic);
        mark(73, sessions as u64);
        while !lanes.iter().all(|l| l.departed) {
            let now = value(call(CLOCK_UTC, 0, 0, 0))?;
            if now < last {
                return Err(REFUSED);
            }
            last = now;
            #[cfg(ethernet_auto)]
            {
                for (i, lane) in lanes.iter().enumerate() {
                    if lane.departed {
                        automatic.disconnect(i);
                    }
                }
                let before = hub.table.generation();
                let old_config = hub.table.current;
                automatic.tick(now, &mut hub, isn, |path, data| {
                    let n = path.encode(data, &mut out).ok_or(DENIED)?;
                    self.publier_reseau(&mut ticket, &out[..n])
                })?;
                if before != hub.table.generation() {
                    hub.retire_stale(&old_config, &mut lanes, &mut automatic, now);
                    require(net.reconfigure(hub.table.current.interface))?;
                }
            }
            let mut work = false;
            for i in 0..lanes.len() {
                let l = &mut lanes[i];
                if l.departed {
                    continue;
                }
                l.reap(now);
                let incoming = if prefetched.as_ref().is_some_and(|(lane, _)| *lane == i) {
                    prefetched.take().unwrap().1
                } else {
                    receive_for(cfg(80 + 2 * i), 0)
                };
                #[cfg(ethernet_config)]
                {
                    hub.reap(i, l, now);
                    if let Ok(ref r) = incoming
                        && r.kind == 1
                    {
                        let bytes = &r.payload[..r.len as usize];
                        #[cfg(ethernet_auto)]
                        if bytes.starts_with(auto_ipc::MAGIC) {
                            work = true;
                            ipc += 1;
                            if automatic
                                .dispatch(i, r.tag, bytes, now, &mut hub, isn)
                                .is_err()
                            {
                                automatic.disconnect(i);
                                l.revoke(now);
                                hub.disconnect(i, now);
                            }
                            continue;
                        }
                        if bytes.starts_with(config_ipc::MAGIC) {
                            work = true;
                            ipc += 1;
                            let old = hub.table.generation();
                            #[cfg(ethernet_auto)]
                            let dynamic = automatic.manages();
                            #[cfg(not(ethernet_auto))]
                            let dynamic = false;
                            if let Some(reply) = hub.configure(i, &lanes, r.tag, bytes, dynamic) {
                                #[cfg(ethernet_auto)]
                                let reply = automatic.interface_origin(reply);
                                if old != hub.table.generation() {
                                    #[cfg(ethernet_auto)]
                                    automatic.invalidate()?;
                                    require(net.reconfigure(hub.table.current.interface))?;
                                }
                                if runtime::send_frame(
                                    cfg(81 + 2 * i),
                                    r.tag,
                                    &reply.encode(),
                                    0,
                                    false,
                                )
                                .is_err()
                                    || (reply.op == config_ipc::Op::Close && reply.status == 0)
                                {
                                    #[cfg(ethernet_auto)]
                                    automatic.disconnect(i);
                                    lanes[i].revoke(now);
                                    hub.disconnect(i, now);
                                }
                            }
                            continue;
                        }
                        if bytes.starts_with(b"UD") {
                            work = true;
                            ipc += 1;
                            if self
                                .config_datagram(
                                    &mut hub,
                                    &mut net,
                                    i,
                                    Some((r.tag, bytes)),
                                    now,
                                    &mut ticket,
                                    &mut out,
                                )
                                .is_err()
                            {
                                l.revoke(now);
                                hub.disconnect(i, now);
                            }
                            continue;
                        }
                    }
                    if hub.udp[i].waiter.is_some() {
                        if self
                            .config_datagram(
                                &mut hub,
                                &mut net,
                                i,
                                None,
                                now,
                                &mut ticket,
                                &mut out,
                            )
                            .is_err()
                        {
                            l.revoke(now);
                            hub.disconnect(i, now);
                        }
                    }
                }
                let reply = match incoming {
                    Ok(r) if r.kind == 1 && l.ticket(r.tag) => {
                        work = true;
                        ipc += 1;
                        let result =
                            match w::Message::decode_for(&r.payload[..r.len as usize], w::MAGIC) {
                                #[cfg(ethernet_config)]
                                Some(m) if m.op == w::BIND => Some(
                                    hub.tcp_bind(i, l, &m, now, &mut isn).unwrap_or_else(|e| {
                                        let mut r = w::Message::new(m.op, m.handle);
                                        r.status = e as u8;
                                        r
                                    }),
                                ),
                                #[cfg(ethernet_config)]
                                Some(m)
                                    if m.op == w::CONNECT
                                        && m.endpoint.is_some_and(|e| {
                                            hub.resolution(udp_session::address(e.ip)).is_none()
                                        }) =>
                                {
                                    let mut r = w::Message::new(m.op, m.handle);
                                    r.status = DENIED as u8;
                                    Some(r)
                                }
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
                #[cfg(ethernet_config)]
                if l.departed {
                    #[cfg(ethernet_auto)]
                    automatic.disconnect(i);
                    hub.disconnect(i, now);
                    continue;
                }
                let Some(addr) = l.peer() else { continue };
                #[cfg(not(ethernet_config))]
                let expected_mac = ipv4::PEER_MAC;
                #[cfg(ethernet_config)]
                let Some((addr, expected_mac)) = hub.resolution(addr) else {
                    l.stream.observe_link(now, false);
                    continue;
                };
                let resolution = net.resolve(addr, now, &mut out);
                l.stream.observe_link(
                    now,
                    matches!(resolution, Action::Neighbor(mac, _) if mac == expected_mac),
                );
                match resolution {
                    Action::Send(n) => {
                        work = true;
                        self.publier_reseau(&mut ticket, &out[..n])?
                    }
                    Action::Neighbor(mac, _) if mac == expected_mac => {
                        if let Some(r) = l.route
                            && let Some(s) = l.stream.poll(now)
                        {
                            work = true;
                            #[cfg(ethernet_config)]
                            let n = tcp_wire::encode_via(
                                &hub.table.current.interface,
                                r,
                                mac,
                                s,
                                &mut out,
                                |r, m| hub.resolution(r.remote) == Some((addr, m)),
                            )
                            .ok_or(REFUSED)?;
                            #[cfg(not(ethernet_config))]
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
                #[cfg(ethernet_auto)]
                if let Some((path, data)) = auto_link::decode(f, false) {
                    let before = hub.table.generation();
                    let old_config = hub.table.current;
                    if !automatic.receive(path, data, now, &mut hub, isn)? {
                        invalid += 1;
                    }
                    if before != hub.table.generation() {
                        hub.retire_stale(&old_config, &mut lanes, &mut automatic, now);
                        require(net.reconfigure(hub.table.current.interface))?;
                    }
                    continue;
                }
                #[cfg(ethernet_config)]
                if let Some(d) = udp_wire::decode_via(
                    &hub.table.current.interface,
                    f,
                    ipv4::Direction::Rx,
                    |a, m, _, r| {
                        r == udp_wire::PEER_PORT
                            && hub.resolution(a).is_some_and(|(_, mac)| mac == m)
                    },
                ) {
                    if hub
                        .resolution(d.remote)
                        .is_none_or(|(hop, m)| !net.verified_neighbor(hop, m, now))
                        || !hub.udp_input(&d)
                    {
                        invalid += 1;
                    }
                    continue;
                }
                #[cfg(ethernet_config)]
                let decoded = tcp_wire::decode_via(
                    &hub.table.current.interface,
                    f,
                    ipv4::Direction::Rx,
                    |r, m| hub.resolution(r.remote).is_some_and(|(_, mac)| mac == m),
                );
                #[cfg(not(ethernet_config))]
                let decoded = tcp_wire::decode(&LAB, f, ipv4::Direction::Rx);
                if let Some((r, mac, s)) = decoded {
                    #[cfg(ethernet_config)]
                    let (allowed, owner) = (
                        hub.resolution(r.remote)
                            .is_some_and(|(hop, m)| net.verified_neighbor(hop, m, now)),
                        hub.tcp_owner(r),
                    );
                    #[cfg(not(ethernet_config))]
                    let (allowed, owner) = (
                        mac == ipv4::PEER_MAC
                            && tcp_wire::lab_route(r)
                            && net.verified_neighbor(r.remote, mac, now),
                        tcp_wire::LAB_PORTS.iter().position(|p| *p == r.local_port),
                    );
                    #[cfg(ethernet_config)]
                    if !allowed
                        && owner.is_some_and(|i| lanes[i].listening())
                        && s.flags == tcp_wire::SYN
                        && let Some((hop, expected)) = hub.resolution(r.remote)
                        && expected == mac
                        && let Action::Send(n) = net.resolve(hop, now, &mut out)
                    {
                        self.publier_reseau(&mut ticket, &out[..n])?;
                    }
                    if allowed {
                        if let Some(index) = owner {
                            lanes[index].input(r, s, now, &mut isn);
                            inbound += 1;
                        } else {
                            invalid += 1;
                        }
                    } else {
                        invalid += 1
                    }
                } else {
                    #[cfg(ethernet_config)]
                    if !net_wire::decode(&hub.table.current.interface, f, ipv4::Direction::Rx)
                        .is_some_and(|frame| config_link::mac_for(frame.remote) == Some(frame.mac))
                    {
                        invalid += 1;
                        continue;
                    }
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
