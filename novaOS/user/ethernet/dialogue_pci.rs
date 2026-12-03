// SPDX-License-Identifier: MIT
//! Qualification sur un port Ethernet v1. Une seule requête en vol, délai
//! borné, copie de la réponse avant restitution du crédit RX. Aucun accès PCI.
use super::*;
use ipv4::{Direction, PEER_MAC};
use net_wire::{Address, LAB};
use suite_82574::{auto_link, tcp_wire};
#[path = "alea_transport.rs"]
mod alea;
#[path = "dhcp.rs"]
mod dhcp;
#[path = "dns.rs"]
mod dns;
#[path = "tcp_stream.rs"]
mod tcp_stream;
#[path = "net_stack.rs"]
mod voisins;

struct Lien<'a> {
    client: &'a mut Client,
    ticket: u64,
    rx: [u8; FRAME],
}
impl Lien<'_> {
    fn aller_retour(&mut self, tx: &[u8]) -> Result<&[u8]> {
        require(suite_82574::admis(tx, true))?;
        self.ticket = self.ticket.checked_add(1).ok_or(LIMIT)?;
        let c = &mut self.client;
        require(c.soumettre_trame(self.ticket, tx)?.payload[6] == 1)?;
        c.confirmer_tx(self.ticket)?;
        for _ in 0..10000 {
            let r = c.ctrl(wire::RX, 0, &[])?;
            require(r.payload[6] == 1)?;
            if r.len == 32 {
                continue;
            }
            require(r.len == 44)?;
            let mut desc: [u8; 12] = r.payload[32..44].try_into().unwrap();
            let mut lot = Trames::vide();
            lot.recevoir(&c.c, &desc, c.groupes, false)?;
            let f = lot.trame(0);
            let n = f.len();
            self.rx[..n].copy_from_slice(f);
            desc[2..4].fill(0);
            require(c.ctrl(wire::RELEASE, 1, &desc)?.len == 32)?;
            require(suite_82574::admis(&self.rx[..n], false))?;
            return Ok(&self.rx[..n]);
        }
        Err(TIMED_OUT)
    }
    fn voisin(&mut self, v6: bool) -> Result<()> {
        let mut cache = [voisins::Slot::Empty; 1];
        let mut demandes = [None; 1];
        let mut pile = voisins::Stack::open(LAB, &mut cache, &mut demandes).ok_or(REFUSED)?;
        let peer = udp_wire::peer(v6);
        let mut tx = [0; FRAME];
        let voisins::Action::Send(n) = pile.resolve(peer, 0, &mut tx) else {
            return Err(REFUSED);
        };
        pile.receive(self.aller_retour(&tx[..n])?, 0, &mut tx);
        require(pile.verified_neighbor(peer, PEER_MAC, 0))?;
        if v6 {
            let defi = alea::isn().ok_or(REFUSED)?.to_be_bytes();
            let mut m = ipv4::Message {
                kind: ipv4::Kind::Request,
                id: 0x4e56,
                seq: 1,
                data: &defi,
            };
            let n = net_wire::echo(&LAB, peer, PEER_MAC, &m, &mut tx).ok_or(REFUSED)?;
            let f = net_wire::decode(&LAB, self.aller_retour(&tx[..n])?, Direction::Rx)
                .ok_or(REFUSED)?;
            m.kind = ipv4::Kind::Reply;
            require(f.remote == peer && matches!(f.packet,net_wire::Packet::Echo(x) if x==m))?;
        }
        Ok(())
    }

    // Le SDK est dans un processus distinct. Le canal authentifié est
    // attribué au lancement. Le seul titulaire peut révoquer sa session.
    fn application(&mut self) -> Result<()> {
        use udp_ipc as w;
        let mut sockets = udp_session::Session::<1>::new(udp_session::Grant {
            principal: 1,
            port: udp_wire::LOCAL_PORTS[0],
            rights: w::RX | w::TX,
        });
        loop {
            let r = receive_for(cfg(80), 10000)?;
            require(r.kind == 1 && sockets.ticket(r.tag))?;
            let m = w::Message::decode(&r.payload[..r.len as usize]).ok_or(BAD_ARGUMENT)?;
            let mut envoye = None;
            let reponse = sockets.operation(&m, |dest, port, data| {
                let mut tx = [0; FRAME];
                let n = udp_wire::encode(
                    &LAB,
                    udp_session::address(dest.ip),
                    PEER_MAC,
                    port,
                    dest.port,
                    data,
                    &mut tx,
                )
                .ok_or(DENIED)?;
                let len = self.aller_retour(&tx[..n])?.len();
                envoye = Some(len);
                Ok(())
            });
            if let Some(n) = envoye {
                let d = udp_wire::decode(&LAB, &self.rx[..n], Direction::Rx).ok_or(REFUSED)?;
                require(sockets.push(&d))?;
            }
            let termine = m.op == w::REVOKE && reponse.is_ok();
            let rep = reponse.unwrap_or_else(|e| {
                let mut rep = w::Message::new(m.op, m.handle);
                rep.status = e as u8;
                rep
            });
            let mut bytes = [0; 128];
            let n = rep.encode(&mut bytes);
            runtime::send_frame(cfg(81), r.tag, &bytes[..n], 0, false)?;
            if termine {
                return Ok(());
            }
        }
    }

    fn bail(&mut self, v6: bool) -> Result<()> {
        use auto_link::*;
        let xid = alea::isn().ok_or(REFUSED)? & if v6 { 0xffffff } else { u32::MAX };
        let chemin = if v6 {
            Path {
                local: Address::V6(LL),
                remote: Address::V6(MULTI6),
                mac: MCAST,
                port: 546,
                server: 547,
            }
        } else {
            Path {
                local: Address::V4([0; 4]),
                remote: Address::V4([255; 4]),
                mac: [255; 6],
                port: 68,
                server: 67,
            }
        };
        let mut choix = None;
        for offre in [true, false] {
            let phase = if offre {
                dhcp::Phase::Discover
            } else {
                dhcp::Phase::Request
            };
            let mut b = [0; 1024];
            let mut tx = [0; FRAME];
            let n = if v6 {
                dhcp::request6(phase, xid, choix, 0, &mut b)
            } else {
                dhcp::request4(phase, xid, choix, 0, &mut b)
            }
            .ok_or(REFUSED)?;
            // Le bail du port admet la réponse unicast avant configuration.
            // Demander ce mode au serveur (drapeau BOOTP BROADCAST à zéro).
            if !v6 {
                b[10] = 0;
            }
            let n = chemin.encode(&b[..n], &mut tx).ok_or(REFUSED)?;
            let (p, b) = auto_link::decode(self.aller_retour(&tx[..n])?, false).ok_or(REFUSED)?;
            require(p.server == chemin.server)?;
            let g = if v6 {
                dhcp::reply6(b, xid, offre)
            } else {
                dhcp::reply4(b, xid, offre)
            }
            .ok_or(REFUSED)?;
            require(
                g.selected.address
                    == if v6 {
                        Address::V6(LAB.v6)
                    } else {
                        Address::V4(LAB.v4)
                    }
                    && g.dns.contains(&Some(udp_wire::peer(v6)))
                    && choix.is_none_or(|c| c == g.selected),
            )?;
            choix = Some(g.selected);
        }
        Ok(())
    }

    fn resoudre(&mut self, v6: bool) -> Result<()> {
        let nom = dns::Name::parse(b"peer.test").ok_or(REFUSED)?;
        let id = alea::isn().ok_or(REFUSED)? as u16;
        let ty = if v6 { 28 } else { 1 };
        let p = auto_link::Path {
            local: if v6 {
                Address::V6(LAB.v6)
            } else {
                Address::V4(LAB.v4)
            },
            remote: udp_wire::peer(v6),
            mac: PEER_MAC,
            port: 49168,
            server: 53,
        };
        let mut b = [0; 256];
        let n = dns::query(id, &nom, ty, &mut b).ok_or(REFUSED)?;
        let mut tx = [0; FRAME];
        let n = p.encode(&b[..n], &mut tx).ok_or(REFUSED)?;
        let (r, b) = auto_link::decode(self.aller_retour(&tx[..n])?, false).ok_or(REFUSED)?;
        require(r == p)?;
        let Some(dns::Reply::Answer(a)) = dns::response(b, id, &nom, ty) else {
            return Err(REFUSED);
        };
        let adresse = match a.address {
            core::net::IpAddr::V4(ip) => Address::V4(ip.octets()),
            core::net::IpAddr::V6(ip) => Address::V6(ip.octets()),
        };
        require(adresse == p.remote && a.ttl > 0)
    }

    fn tcp(&mut self, v6: bool) -> Result<()> {
        use tcp_stream::{State, Stream};
        let route = tcp_wire::lab_routes(tcp_wire::LAB_PORTS[0])[usize::from(v6)];
        let mut s = Stream::<256>::empty();
        s.open(alea::isn().ok_or(REFUSED)?, v6, None);
        let donnees = alea::isn().ok_or(REFUSED)?.to_be_bytes();
        // Le pair ferme son sens avec la réponse. Le dernier ACK acquitte
        // notre FIN. Les trois échanges utilisent le moteur de flux commun.
        for etape in 0..3 {
            let mut tx = [0; FRAME];
            let paquet = s.poll(0).ok_or(REFUSED)?;
            let n = tcp_wire::encode(&LAB, route, PEER_MAC, paquet, &mut tx).ok_or(REFUSED)?;
            let (r, mac, rep) = tcp_wire::decode(&LAB, self.aller_retour(&tx[..n])?, Direction::Rx)
                .ok_or(REFUSED)?;
            require(r == route && mac == PEER_MAC)?;
            s.receive(rep, 0);
            match etape {
                0 => require(
                    s.state == State::Established && s.send(&donnees) == Some(donnees.len()),
                )?,
                1 => {
                    let mut b = [0; 16];
                    require(
                        s.state == State::CloseWait
                            && s.recv(&mut b) == Some(4)
                            && b[..4] == donnees
                            && s.shutdown(),
                    )?;
                }
                _ => require(s.state == State::Closed)?,
            }
        }
        Ok(())
    }
}

impl Client {
    pub(super) fn dialogue_pci(&mut self) -> Result<()> {
        let mut lien = Lien {
            client: self,
            ticket: 0,
            rx: [0; FRAME],
        };
        for v6 in [false, true] {
            lien.voisin(v6)?;
        }
        lien.application()?;
        for v6 in [false, true] {
            lien.bail(v6)?;
            lien.resoudre(v6)?;
            lien.tcp(v6)?;
        }
        Ok(())
    }
}
