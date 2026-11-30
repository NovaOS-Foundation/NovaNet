//! Boucle du service utilisateur IP, multiplexant les titulaires sans attente sur une application.
use super::*;
use net_stack::{Action, Slot, Stack};
use udp_ipc as w;
use udp_session::{Session, address};

fn respond(key: u64, tag: u64, r: w::Message) -> Result<()> {
    let mut bytes = [0; 128];
    let n = r.encode(&mut bytes);
    runtime::send_frame(key, tag, &bytes[..n], 0, false)
}
impl Client {
    pub(super) fn udp_service(&mut self) -> Result<()> {
        let mut slots = [Slot::Empty; 1024 / core::mem::size_of::<Slot>()];
        let mut requests = [None; 1];
        let mut net = Stack::open(net_wire::LAB, &mut slots, &mut requests).ok_or(REFUSED)?;
        // Budget de la fixture pour chaque titulaire admis : deux datagrammes en attente.
        let mut states: [Session<2>; 2] = core::array::from_fn(|i| {
            Session::new(udp_session::Grant {
                principal: i as u16,
                port: udp_wire::LOCAL_PORTS[i],
                rights: w::RX | w::TX,
            })
        });
        let mut ticket = 0;
        let mut out = [0; FRAME];
        let mut invalid = 0;
        let mut delivered = 0;
        mark(73, core::mem::size_of_val(&states) as u64);
        while !states.iter().all(|s| s.departed) {
            let mut poll_requested = false;
            let now = value(call(CLOCK_UTC, 0, 0, 0))?;
            for (i, s) in states.iter_mut().enumerate() {
                if s.departed {
                    continue;
                }
                let rx = cfg(80 + i * 2);
                let tx = cfg(81 + i * 2);
                let incoming = match receive_for(rx, 0) {
                    Ok(r) if r.kind == 1 => Some(r),
                    Ok(_) | Err(DENIED | REVOKED) => {
                        s.disconnect();
                        continue;
                    }
                    Err(WOULD_BLOCK | TIMED_OUT) => None,
                    Err(e) => return Err(e),
                };
                let (tag, msg) = if let Some(r) = incoming {
                    if !s.ticket(r.tag) {
                        continue;
                    }
                    let Some(m) = w::Message::decode(&r.payload[..r.len as usize]) else {
                        let mut err = w::Message::new(0, 0);
                        err.status = BAD_ARGUMENT as u8;
                        if respond(tx, r.tag, err).is_err() {
                            s.disconnect();
                        }
                        continue;
                    };
                    (r.tag, m)
                } else if let Some(wait) = &s.waiter {
                    let mut read = w::Message::new(w::READ, wait.handle);
                    if wait.expired(now) {
                        read.status = TIMED_OUT as u8;
                        if respond(tx, wait.tag, read).is_err() {
                            s.disconnect();
                        }
                        s.waiter = None;
                        continue;
                    }
                    (wait.tag, read)
                } else {
                    continue;
                };
                let response = s.operation(&msg, |dest, local_port, payload| {
                    let remote = address(dest.ip);
                    match net.resolve(remote, now, &mut out) {
                        Action::Neighbor(mac, _) => {
                            let len = udp_wire::encode(
                                &net_wire::LAB,
                                remote,
                                mac,
                                local_port,
                                dest.port,
                                payload,
                                &mut out,
                            )
                            .ok_or(DENIED)?;
                            self.publier_reseau(&mut ticket, &out[..len])
                        }
                        Action::Send(n) => {
                            self.publier_reseau(&mut ticket, &out[..n])?;
                            Err(WOULD_BLOCK)
                        }
                        Action::Waiting => Err(WOULD_BLOCK),
                        Action::Full => Err(LIMIT),
                        _ => Err(DENIED),
                    }
                });
                let waiting_for_data = matches!(response, Err(WOULD_BLOCK)) && msg.op == w::READ;
                // Une socket RX seule doit pouvoir accueillir le premier datagramme.
                // Seul le service émet la sonde ARP/NDP pour le pair autorisé.
                if waiting_for_data
                    && let Some(peer) = s.receive_peer()
                    && let Action::Send(n) = net.resolve(peer, now, &mut out)
                {
                    self.publier_reseau(&mut ticket, &out[..n])?;
                }
                poll_requested |= waiting_for_data && msg.value == 0 && s.waiter.is_none();
                if waiting_for_data && (msg.value != 0 || s.waiter.is_some()) {
                    s.waiter.get_or_insert_with(|| {
                        udp_session::Wait::new(tag, msg.handle, now, msg.value)
                    });
                    continue;
                }
                s.waiter = None;
                let r = response.unwrap_or_else(|e| {
                    s.last_error = e as u8;
                    let mut r = w::Message::new(msg.op, msg.handle);
                    r.status = e as u8;
                    r
                });
                if respond(tx, tag, r).is_err() {
                    s.disconnect();
                }
            }
            // Un READ non bloquant sonde aussi la file Ethernet. En l’absence de
            // demande, les datagrammes restent en amont dans la file bornée du NIC.
            if !poll_requested && !net.resolving(now) && !states.iter().any(|s| s.waiter.is_some())
            {
                value(call(THREAD_YIELD, 0, 0, 0))?;
                continue;
            }
            let list = self.ctrl(wire::RX, 0, &[])?;
            require(list.payload[6] == 1)?;
            let entries = &list.payload[32..list.len as usize];
            if entries.is_empty() {
                continue;
            }
            let mut lot = Trames::vide();
            lot.recevoir(&self.c, entries, self.groupes, false)?;
            let mut release = [0; 96];
            for (i, d) in entries.chunks_exact(12).enumerate() {
                let frame = lot.trame(i);
                if let Some(p) = udp_wire::decode(&net_wire::LAB, frame, ipv4::Direction::Rx) {
                    if net.verified_neighbor(p.remote, p.mac, now)
                        && let Some(session) = states.iter_mut().find(|s| s.owns_port(p.local_port))
                    {
                        delivered += u64::from(session.push(&p));
                    } else {
                        invalid += 1;
                    }
                } else {
                    match net.receive(frame, now, &mut out) {
                        Action::Answer(n) | Action::Send(n) => {
                            self.publier_reseau(&mut ticket, &out[..n])?
                        }
                        Action::Invalid | Action::Unmatched => invalid += 1,
                        _ => {}
                    }
                }
                release[i * 12..i * 12 + 12].copy_from_slice(d);
                release[i * 12 + 2..i * 12 + 4].fill(0);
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
        mark(66, states.iter().map(|s| s.drops).sum());
        mark(67, delivered);
        mark(68, states.iter().map(|s| s.denied_rx).sum());
        net.close();
        self.fermer_port()
    }
}
