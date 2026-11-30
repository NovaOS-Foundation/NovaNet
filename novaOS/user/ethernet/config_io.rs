//! Adaptation datagramme du service multiplexé. Même transport, files et contrats que UDP v1.
use super::*;
use net_stack::{Action, Stack};
use udp_ipc as u;

impl Client {
    pub(super) fn config_datagram(
        &mut self,
        hub: &mut config_hub::Hub,
        net: &mut Stack,
        i: usize,
        incoming: Option<(u64, &[u8])>,
        now: u64,
        ticket: &mut u64,
        out: &mut [u8],
    ) -> Result<()> {
        let (tag, request) = if let Some((tag, b)) = incoming {
            if !hub.udp[i].ticket(tag) {
                return Ok(());
            }
            (
                tag,
                u::Message::decode(b).unwrap_or_else(|| u::Message::new(0, 0)),
            )
        } else {
            let w = hub.udp[i].waiter.as_ref().ok_or(REFUSED)?;
            let mut m = u::Message::new(u::READ, w.handle);
            if w.expired(now) {
                m.status = TIMED_OUT as u8;
            }
            (w.tag, m)
        };
        let cfg_now = hub.table.current;
        let result = if request.status != 0 && incoming.is_none() {
            Err(TIMED_OUT)
        } else {
            hub.udp_op(i, &request, now, |dest, local_port, bytes| {
                let remote = udp_session::address(dest.ip);
                let (hop, expected) = config_hub::next(&cfg_now, remote).ok_or(DENIED)?;
                match net.resolve(hop, now, out) {
                    Action::Neighbor(mac, _) if mac == expected => {
                        let n = udp_wire::encode_via(
                            &cfg_now.interface,
                            remote,
                            mac,
                            local_port,
                            dest.port,
                            bytes,
                            out,
                            |a, m, l, p| {
                                a == remote
                                    && m == expected
                                    && l == local_port
                                    && p == udp_wire::PEER_PORT
                            },
                        )
                        .ok_or(DENIED)?;
                        self.publier_reseau(ticket, &out[..n])
                    }
                    Action::Send(n) => {
                        self.publier_reseau(ticket, &out[..n])?;
                        Err(WOULD_BLOCK)
                    }
                    Action::Waiting => Err(WOULD_BLOCK),
                    Action::Full => Err(LIMIT),
                    _ => Err(DENIED),
                }
            })
        };
        if matches!(result, Err(WOULD_BLOCK)) && request.op == u::READ {
            if let Some(direct) = hub.udp[i].receive_peer() {
                let distant = if matches!(direct, net_wire::Address::V6(_)) {
                    config_link::REMOTE6
                } else {
                    config_link::REMOTE4
                };
                for remote in [direct, distant] {
                    if let Some((hop, _)) = hub.resolution(remote)
                        && let Action::Send(n) = net.resolve(hop, now, out)
                    {
                        self.publier_reseau(ticket, &out[..n])?;
                    }
                }
            }
            if request.value != 0 || incoming.is_none() {
                hub.udp[i].waiter.get_or_insert_with(|| {
                    udp_session::Wait::new(tag, request.handle, now, request.value)
                });
                return Ok(());
            }
        }
        hub.udp[i].waiter = None;
        let reply = result.unwrap_or_else(|e| {
            let mut m = u::Message::new(request.op, request.handle);
            m.status = e as u8;
            m
        });
        let mut bytes = [0; 128];
        let n = reply.encode(&mut bytes);
        runtime::send_frame(cfg(81 + 2 * i), tag, &bytes[..n], 0, false)
    }
}
