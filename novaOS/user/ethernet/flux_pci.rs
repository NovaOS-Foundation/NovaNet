// SPDX-License-Identifier: MIT
//! Ordonnancement du banc à un crédit TX/RX. Les deux processus utilisent
//! des canaux distincts. Le démultiplexage suit le tuple reçu, y compris
//! quand le pair répond sur la connexion opposée. Aucun contenu fabriqué ici.
use super::*;
use tcp_ipc as w;
use tcp_session::{Grant, Lane};
use tcp_stream::State;

const CANAUX: [usize; 2] = [86, 82];

fn requete(i: usize, l: &mut Lane<768>, op: u8) -> Result<()> {
    let cle = CANAUX[i];
    let r = receive_for(cfg(cle), 5000)?;
    require(r.kind == 1 && l.ticket(r.tag))?;
    let m = w::Message::decode_for(&r.payload[..r.len as usize], w::MAGIC).ok_or(BAD_ARGUMENT)?;
    require(m.op == op)?;
    match l.dispatch(&m, heure()?, &mut alea::isn) {
        None if op == w::WAIT => Ok(()),
        Some(rep) if rep.status == 0 => repondre(cle, r.tag, rep),
        _ => Err(REFUSED),
    }
}

fn repondre(cle: usize, tag: u64, rep: w::Message) -> Result<()> {
    let mut bytes = [0; 128];
    let n = rep.encode_for(&mut bytes, w::MAGIC);
    runtime::send_frame(cfg(cle + 1), tag, &bytes[..n], 0, false)
}

impl Lien<'_> {
    fn paquet(&mut self, lanes: &mut [Lane<768>; 2], i: usize) -> Result<()> {
        let interface = self.interface()?;
        let route = lanes[i].route.ok_or(REFUSED)?;
        require(route.local == self.actif(i == 1)?.selected.address)?;
        let mut tx = [0; FRAME];
        let s = lanes[i].stream.poll(heure()?).ok_or(WOULD_BLOCK)?;
        let n = tcp_wire::encode(&interface, route, PEER_MAC, s, &mut tx).ok_or(DENIED)?;
        let n = self.aller_retour(&tx[..n])?.len();
        let (r, mac, _) =
            tcp_wire::decode(&interface, &self.rx[..n], Direction::Rx).ok_or(REFUSED)?;
        let j = usize::from(matches!(r.local, Address::V6(_)));
        require(
            mac == PEER_MAC
                && r == tcp_wire::lab_routes(42102)[j]
                && r.local == self.actif(j == 1)?.selected.address,
        )?;
        let (_, _, rep) =
            tcp_wire::decode(&interface, &self.rx[..n], Direction::Rx).ok_or(REFUSED)?;
        lanes[j].input(r, rep, heure()?, &mut alea::isn);
        Ok(())
    }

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
        for i in [1, 0] {
            self.actif(i == 1)?;
            runtime::send_frame(cfg(CANAUX[i] + 1), 1, b"TCP", 0, false)?;
            for op in [
                w::SOCKET,
                w::BIND,
                if i == 1 { w::LISTEN } else { w::CONNECT },
            ] {
                requete(i, &mut l[i], op)?;
            }
        }
        for i in [0, 1, 0] {
            self.paquet(&mut l, i)?;
        }
        require(l.iter().all(|x| x.stream.state == State::Established))?;
        for i in [0, 1] {
            requete(i, &mut l[i], w::WAIT)?;
        }
        requete(1, &mut l[1], w::ACCEPT)?;
        for tour in 0..32 {
            requete(0, &mut l[0], w::SEND)?;
            requete(1, &mut l[1], w::RECV)?;
            requete(1, &mut l[1], w::SEND)?;
            // Prendre les deux WAIT avant le RTO. Le rendez-vous d'envoi
            // du SDK a un délai distinct de l'attente de disponibilité.
            for i in [0, 1] {
                requete(i, &mut l[i], w::WAIT)?;
            }
            self.paquet(&mut l, 0)?;
            if tour == 0 {
                // Le pair n'a pas livré le premier segment. Seul poll du
                // transport, après son vrai délai, peut le retransmettre.
                let t = heure()?
                    .checked_add(u64::from(l[0].stream.rto()))
                    .ok_or(LIMIT)?;
                attendre(t)?;
                self.paquet(&mut l, 0)?;
                require(l[0].stream.retransmissions == 1)?;
            }
            self.paquet(&mut l, 1)?;
            for i in [0, 1] {
                self.actif(i == 1)?;
                let (tag, rep) = l[i].wake(heure()?).ok_or(WOULD_BLOCK)?;
                require(rep.status == 0)?;
                repondre(CANAUX[i], tag, rep)?;
            }
            requete(0, &mut l[0], w::RECV)?;
        }
        for i in [0, 1] {
            requete(i, &mut l[i], w::RECV)?;
            requete(i, &mut l[i], w::SHUTDOWN)?;
            self.paquet(&mut l, i)?;
            require(l[i].stream.state == State::Closed)?;
            requete(i, &mut l[i], w::CLOSE)?;
        }
        requete(1, &mut l[1], w::CLOSE)
    }
}
