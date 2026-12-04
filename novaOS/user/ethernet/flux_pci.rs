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
    pub(super) fn flux(&mut self, etendu: bool) -> Result<()> {
        let routes = tcp_wire::lab_routes(42102);
        let entrantes = suite_82574::entrants();
        let mut client = Lane::<768>::new(
            0,
            Grant {
                routes: &routes[..1],
                rights: w::RX | w::TX,
            },
        );
        // Quota du banc. Trois tuples permettent d'observer le refus du
        // troisième pendant que deux connexions indépendantes progressent.
        let mut serveur =
            tcp_session::ecoute::Ecoute::<768, 3>::new(&entrantes, if etendu { 2 } else { 1 })?;
        for cle in CANAUX {
            runtime::send_frame(
                cfg(cle + 1),
                1,
                if etendu && cle == CANAUX[1] {
                    b"TCP+"
                } else {
                    b"TCP"
                },
                0,
                false,
            )?;
        }
        let mut fini = [false; 2];
        let mut premier = 0;
        for _ in 0..75000 {
            let interface = self.interface()?;
            let veille = client.route.is_none() && serveur.voies.iter().all(|v| v.route.is_none());
            for i in [premier, 1 - premier] {
                if fini[i] {
                    continue;
                }
                let cle = CANAUX[i];
                match receive_for(cfg(cle), if veille { 8 } else { 1 }) {
                    Ok(r) => {
                        self.actif(i == 1)?;
                        require(r.kind == 1)?;
                        let m = w::Message::decode_for(&r.payload[..r.len as usize], w::MAGIC)
                            .ok_or(BAD_ARGUMENT)?;
                        let rep = if i == 0 {
                            require(client.ticket(r.tag))?;
                            client.dispatch(&m, heure()?, &mut alea::isn)
                        } else {
                            serveur.dispatch(r.tag, &m, heure()?)?
                        };
                        if let Some(rep) = rep {
                            fini[i] = rep.status == 0
                                && matches!(m.op, w::CLOSE | w::REVOKE)
                                && if i == 0 {
                                    !client.has_socket()
                                } else {
                                    serveur.voies.iter().all(|v| !v.has_socket())
                                };
                            repondre(cle, r.tag, rep)?;
                        }
                    }
                    Err(TIMED_OUT) => (),
                    Err(e) => return Err(e),
                }
            }
            premier = 1 - premier;
            for (i, v) in
                core::iter::once((0, &mut client)).chain(serveur.voies.iter_mut().map(|v| (1, v)))
            {
                v.reap(heure()?);
                if let Some(route) = v.route {
                    require(
                        !fini[i]
                            && (route == routes[i]
                                || (etendu && i == 1 && entrantes.contains(&route)))
                            && route.local == self.actif(i == 1)?.selected.address,
                    )?;
                    if let Some(s) = v.stream.poll(heure()?) {
                        let mut tx = [0; FRAME];
                        let n = tcp_wire::encode(&interface, route, PEER_MAC, s, &mut tx)
                            .ok_or(DENIED)?;
                        self.emettre(&tx[..n])?;
                    }
                }
            }
            if fini == [true; 2] {
                require(!etendu || serveur.satures > 0)?;
                return Ok(());
            }
            if let Some(n) = self.disponible()? {
                let (r, mac, _) =
                    tcp_wire::decode(&interface, &self.rx[..n], Direction::Rx).ok_or(REFUSED)?;
                let j = usize::from(matches!(r.local, Address::V6(_)));
                require(
                    !fini[j]
                        && mac == PEER_MAC
                        && (r == routes[j] || (etendu && j == 1 && entrantes.contains(&r)))
                        && r.local == self.actif(j == 1)?.selected.address,
                )?;
                let (_, _, s) =
                    tcp_wire::decode(&interface, &self.rx[..n], Direction::Rx).ok_or(REFUSED)?;
                if j == 0 {
                    client.input(r, s, heure()?, &mut alea::isn);
                } else {
                    serveur.input(r, s, heure()?, &mut alea::isn);
                }
            }
            for (i, reveil) in [client.wake(heure()?), serveur.wake(heure()?)]
                .into_iter()
                .enumerate()
            {
                if let Some((tag, rep)) = reveil {
                    self.actif(i == 1)?;
                    repondre(CANAUX[i], tag, rep)?;
                }
            }
        }
        Err(TIMED_OUT)
    }
}
