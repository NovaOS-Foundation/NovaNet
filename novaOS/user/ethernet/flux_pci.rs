// SPDX-License-Identifier: MIT
//! Deux titulaires du SDK. Le canal désigne le titulaire, le tuple désigne
//! le flux. Aucune hypothèse sur l'ordre des appels ou des segments.
use super::*;
use tcp_ipc as w;
use tcp_session::{Grant, Lane};

const CANAUX: [usize; 2] = [86, 82];
fn repondre(cle: usize, tag: u64, rep: w::Message) -> Result<()> {
    let mut bytes = [0; 128];
    let n = rep.encode_for(&mut bytes, w::MAGIC);
    runtime::send_frame(cfg(cle + 1), tag, &bytes[..n], 0, false)
}
impl Lien<'_> {
    pub(super) fn flux(&mut self) -> Result<()> {
        let routes = tcp_wire::lab_routes(42102);
        let mut l: [Lane<768>; 2] = core::array::from_fn(|i| {
            Lane::new(
                i as u16,
                Grant {
                    routes: core::slice::from_ref(&routes[i]),
                    rights: w::RX | w::TX,
                },
            )
        });
        for cle in CANAUX {
            runtime::send_frame(cfg(cle + 1), 1, b"TCP", 0, false)?;
        }
        let mut fini = [false; 2];
        let mut premier = 0;
        // Budget de veille du seul banc, y compris en cas d'horloge figée.
        for _ in 0..75000 {
            let interface = self.interface()?;
            let veille = l.iter().all(|x| x.route.is_none());
            for i in [premier, 1 - premier] {
                if fini[i] {
                    continue;
                }
                let cle = CANAUX[i];
                match receive_for(cfg(cle), if veille { 8 } else { 1 }) {
                    Ok(r) => {
                        self.actif(i == 1)?;
                        require(r.kind == 1 && l[i].ticket(r.tag))?;
                        let m = w::Message::decode_for(&r.payload[..r.len as usize], w::MAGIC)
                            .ok_or(BAD_ARGUMENT)?;
                        if let Some(rep) = l[i].dispatch(&m, heure()?, &mut alea::isn) {
                            fini[i] = rep.status == 0
                                && matches!(m.op, w::CLOSE | w::REVOKE)
                                && !l[i].has_socket();
                            repondre(cle, r.tag, rep)?;
                        }
                    }
                    Err(TIMED_OUT) => (),
                    Err(e) => return Err(e),
                }
                if let Some(route) = l[i].route {
                    require(
                        !fini[i]
                            && route == routes[i]
                            && route.local == self.actif(i == 1)?.selected.address,
                    )?;
                    if let Some(s) = l[i].stream.poll(heure()?) {
                        let mut tx = [0; FRAME];
                        let n = tcp_wire::encode(&interface, route, PEER_MAC, s, &mut tx)
                            .ok_or(DENIED)?;
                        self.emettre(&tx[..n])?;
                    }
                }
            }
            premier = 1 - premier;
            if fini == [true; 2] {
                return Ok(());
            }
            if let Some(n) = self.disponible()? {
                let (r, mac, _) =
                    tcp_wire::decode(&interface, &self.rx[..n], Direction::Rx).ok_or(REFUSED)?;
                let j = usize::from(matches!(r.local, Address::V6(_)));
                require(
                    !fini[j]
                        && mac == PEER_MAC
                        && r == routes[j]
                        && r.local == self.actif(j == 1)?.selected.address,
                )?;
                let (_, _, s) =
                    tcp_wire::decode(&interface, &self.rx[..n], Direction::Rx).ok_or(REFUSED)?;
                l[j].input(r, s, heure()?, &mut alea::isn);
            }
            for i in 0..2 {
                if let Some((tag, rep)) = l[i].wake(heure()?) {
                    self.actif(i == 1)?;
                    repondre(CANAUX[i], tag, rep)?;
                }
            }
        }
        Err(TIMED_OUT)
    }
}
