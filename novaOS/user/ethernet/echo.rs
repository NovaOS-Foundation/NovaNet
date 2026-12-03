//! Acteur utilisateur du lien privé. Le service Ethernet détient les crédits et le pilote son bail.
use super::*;
#[path = "echo_state.rs"]
mod state;
use state::{Received, Session};

#[cfg(ethernet_82574)]
fn observer_port() -> Result<()> {
    use nova_system::network::{self, Frame, Op};
    let (mut s,info)=network::Session::from_launch()?;
    require(info.value==network::OBSERVE)?;
    let mut tentative=Frame::new(Op::Begin);
    tentative.generation=info.generation;
    require(s.request(tentative)==Err(DENIED))?;
    require(s.port_status(info.generation.checked_add(1).ok_or(REFUSED)?)==Err(REVOKED))?;
    let p=s.port_status(info.generation)?;
    require(p.received==1 && p.completed_tx==1 && p.mbps!=0)?;
    // Le banc conserve la ligne réellement formatée par la commande de nsh.
    struct Ligne { mots:[u8;128], n:usize }
    impl core::fmt::Write for Ligne {
        fn write_str(&mut self,s:&str)->core::fmt::Result {
            let fin=self.n.checked_add(s.len()).ok_or(core::fmt::Error)?;
            self.mots.get_mut(self.n..fin).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
            self.n=fin;
            Ok(())
        }
    }
    for fr in [true,false] {
        let mut ligne=Ligne{mots:[0;128],n:0};
        super::netctl::run(&mut s,&["port"],&mut ligne,fr)?;
        require(ligne.mots[..ligne.n].ends_with(b"RX 1 TX 1\n"))?;
        // DEBUG_WRITE accepte uniquement l'ASCII imprimable. Conserver les
        // octets UTF-8 exacts, y compris le LF, sur la sortie de preuve.
        let mut hex=[0u8;256];
        let chiffres=b"0123456789abcdef";
        for (i,&v) in ligne.mots[..ligne.n].iter().enumerate() {
            hex[2*i]=chiffres[usize::from(v>>4)];
            hex[2*i+1]=chiffres[usize::from(v&15)];
        }
        let n=2*ligne.n;
        require(value(call(DEBUG_WRITE,hex.as_ptr() as u64,n as u64,0))?==n as u64)?;
    }
    Ok(())
}

impl Client {
    pub(super) fn soumettre_trame(&self, ticket: u64, trame: &[u8]) -> Result<ReceiveV1> {
        let desc = wire::descriptor(0, trame.len() as u16, self.generations[0]);
        self.envoyer(wire::TX, ticket, 1, &desc)?;
        if self.groupes {
            self.c
                .envoyer_lot(trame, || self.c.envoyer(BYTES, &ticket.to_le_bytes()))?;
        } else {
            self.c.offrir(1, trame)?;
        }
        self.recu(wire::TX, ticket)
    }

    pub(super) fn confirmer_tx(&mut self, ticket: u64) -> Result<()> {
        for _ in 0..10000 {
            let q = self.ctrl(wire::QUERY, 0, &ticket.to_le_bytes())?;
            require(q.payload[6] == 1 && q.len == 44)?;
            if q.payload[34] == 3 {
                require(self.ctrl(wire::ACK, 0, &ticket.to_le_bytes())?.len == 32)?;
                self.generations[0] = self.generations[0].checked_add(1).ok_or(LIMIT)?;
                return Ok(());
            }
            require(q.payload[34] < 3)?;
        }
        Err(TIMED_OUT)
    }

    fn fermer_echo(&mut self, session: &mut Session<'_>) -> Result<()> {
        session.close();
        self.fermer_port()
    }

    pub(super) fn fermer_port(&mut self) -> Result<()> {
        let close = self.ctrl(wire::CLOSE, 0, &[])?;
        require(close.len == 32 && close.payload[6] == 1)?;
        let id = self.corr;
        // Le port clos conserve son reçu mais ne peut plus consommer de descripteur.
        let desc = wire::descriptor(0, 60, self.generations[0]);
        for (op, n, body) in [(wire::RX, 0, &[][..]), (wire::TX, 1, &desc[..])] {
            let denied = self.ctrl(op, n, body)?;
            require(denied.payload[6] == 3 && denied.payload[32] == 8)?;
        }
        self.c.envoyer(EVENT, &id.to_le_bytes())
    }

    pub(super) fn echo_service(&mut self) -> Result<()> {
        #[cfg(ethernet_82574)]
        if cfg(20)==0x82574 {
            self.dialogue_pci()?;
            return self.fermer_port()
        }
        let mut session = Session::Ready;
        let mut tx = [0; FRAME];
        #[cfg(ethernet_82574)]
        let donnees = {
            let mut id = [0; 16];
            id[..8].copy_from_slice(&cfg(7).to_le_bytes());
            id[8..].copy_from_slice(&(cfg(8) ^ cfg(19)).to_le_bytes());
            id
        };
        #[cfg(not(ethernet_82574))]
        let donnees = b"NovaOS ICMP Echo!";
        #[cfg(ethernet_82574)]
        let udp=cfg(20)==17;
        #[cfg(ethernet_82574)]
        let len=if udp { udp_82574::demande(&donnees,&mut tx).ok_or(REFUSED)? }
            else { session.request(0x4e56,1,&donnees,&mut tx).ok_or(REFUSED)? };
        #[cfg(not(ethernet_82574))]
        let len = session
            .request(0x4e56, 1, &donnees[..], &mut tx)
            .ok_or(REFUSED)?;
        // Tests de l'autorité sortante. Chaque refus précède la première publication.
        for at in [0, 6, 12, 14, 22, 26, 34] {
            tx[at] ^= 1;
            let r = self.soumettre_trame(1, &tx[..len])?;
            require(r.payload[6] == 3 && r.payload[32] == 1)?;
            tx[at] ^= 1;
        }
        mark(58, 1);
        let admission = self.soumettre_trame(1, &tx[..len])?;
        mark(58, 0);
        require(admission.payload[6] == 1)?;
        if cfg(11) == 6 {
            // Le superviseur a révoqué le handle matériel à la publication.
            let q = self.ctrl(wire::QUERY, 0, &1u64.to_le_bytes())?;
            require(q.len == 44 && q.payload[34] == 5)?;
            let rx = self.ctrl(wire::RX, 0, &[])?;
            require(rx.payload[6] == 3 && rx.payload[32] == 8)?;
            let r = self.soumettre_trame(2, &tx[..len])?;
            require(r.payload[6] == 3 && r.payload[32] == 8)?;
            return self.fermer_echo(&mut session);
        }
        self.confirmer_tx(1)?;
        let mut matched = 0u64;
        let mut answered = 0u64;
        let mut invalid = 0u64;
        let mut unmatched = 0u64;
        let mut ticket = 1u64;
        for _ in 0..10000 {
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
                #[cfg(ethernet_82574)]
                let recu=if udp {
                    if udp_82574::admis(lot.trame(i),ipv4::Direction::Rx,&donnees) { Received::Matched }
                    else { Received::Invalid }
                } else { session.receive(lot.trame(i), &mut tx) };
                #[cfg(not(ethernet_82574))]
                let recu=session.receive(lot.trame(i), &mut tx);
                match recu {
                    Received::Matched => matched += 1,
                    Received::Answer(n) => {
                        ticket = ticket.checked_add(1).ok_or(LIMIT)?;
                        mark(58, 1);
                        let r = self.soumettre_trame(ticket, &tx[..n])?;
                        mark(58, 0);
                        require(r.payload[6] == 1)?;
                        self.confirmer_tx(ticket)?;
                        answered += 1;
                    }
                    Received::Invalid => invalid += 1,
                    Received::Unmatched => unmatched += 1,
                    Received::Closed => return Err(REVOKED),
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
            if matched != 0 && (cfg!(ethernet_82574) || answered != 0) {
                #[cfg(ethernet_82574)]
                {
                    observer_port()?;
                    if cfg(84) != 0 {
                        // Délai du client de qualification. Fermer le port même
                        // si le terminal disparaît ou si l'opérateur ne répond pas.
                        let fin = receive_for(self.c.rx, 10_000);
                        if !matches!(fin, Ok(m) if m.kind == 1 && m.tag == EVENT &&
                            m.len == 7 && &m.payload[..7] == b"NSHDONE") {
                            self.fermer_echo(&mut session)?;
                            return Err(TIMED_OUT);
                        }
                    }
                }
                for (i, n) in [invalid, unmatched, matched, answered]
                    .into_iter()
                    .enumerate()
                {
                    mark(65 + i, n);
                }
                return self.fermer_echo(&mut session);
            }
        }
        Err(TIMED_OUT)
    }
}
