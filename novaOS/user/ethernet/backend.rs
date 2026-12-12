//! Messages privés entre service et adaptateur. Les identifiants de crédit
//! appartiennent au service et sont opaques pour le matériel.
pub const OUVRIR: u64 = 1;
pub const PREPARER: u64 = 2;
pub const PUBLIER: u64 = 3;
pub const FERMER: u64 = 4;
pub const COMPLETION: u64 = 5;
pub const RECEPTION: u64 = 6;
pub const ECOUTER: u64 = 7;
pub const CREDITS: usize = 8;
pub const PREPARER_LOT: u64 = 8;
pub const COMPLETIONS: u64 = 9;
pub const RECEPTION_LOT: u64 = 10;

// Chaque entrée associe un coupon logiciel et une longueur Ethernet.
pub fn entree(word: u32) -> (usize, usize) {
    ((word >> 16) as usize, (word & 0xffff) as usize)
}
pub fn liste(op: u64, entries: &[u32], msg: &mut [u8; 48]) -> usize {
    msg[..8].copy_from_slice(&op.to_le_bytes());
    msg[8..16].copy_from_slice(&(entries.len() as u64).to_le_bytes());
    for (dst, v) in msg[16..].chunks_exact_mut(4).zip(entries) {
        dst.copy_from_slice(&v.to_le_bytes());
    }
    16 + 4 * entries.len()
}

/// PortStatus de NovaSDK conserve sa vitesse en Mbit/s sur seize bits.
/// Une absence ou un dépassement ne donne jamais un statut favorable.
#[cfg(any(ethernet_82574, renegociation_ram))]
pub(crate) fn statut_etroit(echantillon: u64) -> Option<(u16, bool)> {
    let mbps = u16::try_from(echantillon >> 1).ok()?;
    (mbps != 0).then_some((mbps, echantillon & 1 != 0))
}

#[cfg(renegociation_ram)]
#[allow(dead_code)]
#[path = "../../abi/net_config.rs"]
mod ncfg;

#[cfg(all(test, renegociation_ram))]
#[allow(dead_code)]
#[path = "../../abi/native.rs"]
mod abi;

/// Service du banc NET4 privé. Le pilote (32) héberge le même Endpoint que
/// service.rs. Le client (31) utilise ses canaux directionnels déjà installés.
/// Les octets de chaque slot suivent les fragments NET4 et le PORTAL existants.
#[cfg(renegociation_ram)]
pub(crate) mod renegociation {
    use super::{ncfg, statut_etroit};
    #[cfg(not(test))]
    use crate::runtime as rt;
    use ethernet_v1::{
        ADMIN, Binding, OBSERVE, RX_RIGHT, Stage, TX_RIGHT, Ticket,
        protocol::Endpoint,
        wire::{self, Header},
    };

    const CLIENT: u8 = TX_RIGHT | RX_RIGHT | OBSERVE;
    const CONTROL: u64 = 0x45544831; // Ethernet v1
    const SESSION: u64 = u64::from_le_bytes(*b"NET4SVC1");
    const STATUT: u64 = 0x4e00_0000_0000_0000; // NCFG
    const FIN: u64 = 16; // Quatre groupes de quatre échanges du dialogue invité.

    fn mot(b: &[u8], i: usize) -> u64 {
        u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
    }

    fn envoyer(tag: u64, message: &[u8]) {
        rt::send_for(rt::config(3), tag, message, 2500).unwrap();
    }
    fn recevoir(tag: u64) -> rt::ReceiveV1 {
        let m = rt::receive_for(rt::config(4), 2500).unwrap();
        assert!(m.kind == 1 && m.handle == 0 && m.tag == tag && m.len <= 128);
        m
    }
    fn contenu(m: &rt::ReceiveV1) -> &[u8] {
        &m.payload[..m.len as usize]
    }
    fn demande(s: u64, op: u16, corps: &[u8], dst: &mut [u8; 128]) -> usize {
        Header {
            epoch: rt::config(2),
            request: s,
            op,
            count: u16::from(matches!(op, wire::TX | wire::RELEASE)),
            reply: false,
        }
        .encode(dst, corps)
        .unwrap()
    }
    fn decoder(s: u64, op: u16, reponse: bool, m: &rt::ReceiveV1) -> &[u8] {
        let (h, b) = Header::decode(contenu(m)).unwrap();
        assert!(h.op == op && h.request == s && h.epoch == rt::config(2) && h.reply == reponse);
        assert!(h.count <= 1);
        b
    }

    // Le format privé ne remplace ni LINK (bit/s) ni la requête NCFG.
    // Préfixe de session puis, après LINK, rang, configuration et mode
    // OUVRIR courant (Mbit/s × 2 + bit de duplex), en u64 LE.
    fn session(port: u64) -> [u8; 24] {
        let mut msg = [0; 24];
        msg[..8].copy_from_slice(b"NET4SVC1");
        msg[8] = CLIENT;
        msg[9] = u8::try_from(port).unwrap();
        msg[16..].copy_from_slice(&rt::config(2).to_le_bytes());
        msg
    }
    fn etat(mode: u64) -> Option<[u8; 16]> {
        let mbps = mode >> 1;
        if mbps == 0 {
            return None;
        }
        let mut etat = [0; 16];
        etat[0] = 2;
        etat[1] = if mode & 1 != 0 { 2 } else { 1 };
        etat[8..].copy_from_slice(&mbps.checked_mul(1_000_000)?.to_le_bytes());
        Some(etat)
    }

    // Un changement de génération est requis même si le mode final ne change
    // pas. À génération constante, aucune modification du mot n'est permise.
    fn mise_a_jour(avant: u64, precedent: u64, generation: u64, mode: u64) -> Option<bool> {
        if generation == 0 || mode & 1 == 0 || etat(mode).is_none() {
            return None;
        }
        if generation == avant {
            (precedent == mode).then_some(false)
        } else {
            (avant.checked_add(1) == Some(generation)).then_some(true)
        }
    }

    pub(crate) struct Service {
        api: Endpoint,
        bail: Binding,
        s: u64,
        configuration: u64,
        mode: u64,
        tx: [u8; wire::HEADER + wire::ENTRY],
        recu: [u8; wire::HEADER + wire::ENTRY],
    }

    impl Service {
        pub(crate) fn neuf(bail: Binding, station: [u8; 6]) -> Self {
            Self {
                api: Endpoint::new(bail, CLIENT | ADMIN, 0, station),
                bail,
                s: 0,
                configuration: 0,
                mode: 0,
                tx: [0; wire::HEADER + wire::ENTRY],
                recu: [0; wire::HEADER + wire::ENTRY],
            }
        }

        // L'Endpoint de gestion est celui du service. Son OPEN et SET_LINK
        // prennent uniquement des messages construits localement. Le client
        // n'obtient aucun titre ADMIN ni accès au configurateur.
        fn interne(&mut self, op: u16, corps: &[u8]) -> [u8; 128] {
            let mut requete = [0; 128];
            let n = demande(self.s, op, corps, &mut requete);
            let mut reponse = [0; 128];
            let m = self
                .api
                .exchange(self.bail, &requete[..n], &[], &mut reponse)
                .unwrap();
            let (h, _) = Header::decode(&reponse[..m]).unwrap();
            assert!(h.reply && h.op == op && h.epoch == self.bail.epoch && h.request == self.s);
            reponse
        }
        fn configurer(&mut self, configuration: u64, mode: u64) {
            let actualiser =
                mise_a_jour(self.configuration, self.mode, configuration, mode).unwrap();
            let etat = etat(mode).unwrap();
            if actualiser {
                self.interne(wire::SET_LINK, &etat);
                self.configuration = configuration;
                self.mode = mode;
            }
            assert_eq!(self.interne(wire::LINK, &[])[32..48], etat);
        }
        pub(crate) fn avant(&mut self, s: u64, configuration: u64, mode: u64) {
            assert!(rt::config(0) == 32 && (1..=FIN).contains(&s) && s == self.s + 1);
            assert!(self.bail.epoch == rt::config(2) && self.bail.incarnation == self.bail.epoch);
            assert!(self.bail.channel == rt::config(7) && self.bail.owner == rt::config(9));
            self.s = s;
            if s == 1 {
                let annonce = session(self.bail.port);
                assert_eq!(contenu(&recevoir(SESSION)), annonce);
                self.interne(wire::NEGOTIATE, &[0; 16]);
                let profil = self.interne(wire::OPEN, &[CLIENT | ADMIN, 0, 0, 0, 0, 0, 0, 0]);
                assert_eq!(profil[32], CLIENT | ADMIN);
                self.configurer(configuration, mode);
                envoyer(SESSION, &annonce);
            } else {
                self.configurer(configuration, mode);
            }
            // Le client attend la relecture avant de proposer sa trame au
            // courtier. Une requête de configuration du client est refusée
            // sans jamais être transmise au port de gestion.
            let relu = self.traiter(wire::LINK);
            assert_eq!(relu[32..48], etat(mode).unwrap());
            let message = recevoir(CONTROL);
            decoder(s, wire::TX, false, &message);
            self.tx.copy_from_slice(contenu(&message));
        }

        fn ticket(&self) -> Ticket {
            Ticket {
                binding: self.bail,
                request: self.s,
                index: 0,
            }
        }
        fn transition(&mut self, de: Stage, vers: Stage) {
            let ticket = self.ticket();
            self.api
                .port()
                .unwrap()
                .backend()
                .transition(ticket, de, vers)
                .unwrap();
        }
        pub(crate) fn deposer(&mut self, f: &mut [u8]) {
            assert!((60..=wire::FRAME).contains(&f.len()));
            let mut rep = [0; 128];
            let n = self
                .api
                .exchange(self.bail, &self.tx, &[f], &mut rep)
                .unwrap();
            self.recu.copy_from_slice(&rep[..n]);
            self.transition(Stage::Admitted, Stage::Publishing);
            let ticket = self.ticket();
            let backend = self.api.port().unwrap().backend();
            f.copy_from_slice(backend.image(ticket).unwrap());
        }
        pub(crate) fn publier(&mut self) {
            self.transition(Stage::Publishing, Stage::Published);
        }
        pub(crate) fn solder_tx(&mut self) {
            self.transition(Stage::Published, Stage::Complete);
        }
        pub(crate) fn recevoir(&mut self, f: &mut [u8]) {
            let p = self.api.port().unwrap();
            let slot = p.backend().receive(f).unwrap();
            f.copy_from_slice(p.read_rx(self.bail, slot).unwrap());
        }
        fn traiter(&mut self, op: u16) -> [u8; 128] {
            // Les seuls opcodes acceptés sont fixés par le serveur à l'étape
            // courante. Un ancien rang ou bail échoue avant exchange.
            let mut requete = recevoir(CONTROL);
            let (h, _) = Header::decode(contenu(&requete)).unwrap();
            if h.op == wire::SET_LINK {
                decoder(self.s, wire::SET_LINK, false, &requete);
                envoyer(
                    CONTROL,
                    &ethernet_v1::protocol::failure(h, ethernet_v1::Error::Denied),
                );
                requete = recevoir(CONTROL);
            }
            let corps = decoder(self.s, op, false, &requete);
            if matches!(op, wire::ACK | wire::QUERY) {
                assert_eq!(corps, self.s.to_le_bytes());
            }
            let mut rep = [0; 128];
            let n = self
                .api
                .exchange(self.bail, contenu(&requete), &[], &mut rep)
                .unwrap();
            envoyer(CONTROL, &rep[..n]);
            rep
        }
        fn diagnostic(&mut self) {
            let tag = STATUT | self.s;
            let demande = recevoir(tag);
            let q = ncfg::Frame::decode(contenu(&demande)).unwrap();
            assert!(
                q.op == ncfg::Op::PortStatus
                    && q.valid_request()
                    && q.generation == self.bail.epoch
            );
            let (_, stats) = self.api.port().unwrap().observe(self.bail).unwrap();
            let mut rep = [0; ncfg::SIZE + ncfg::PortStatus::SIZE];
            let mut entete = q;
            let n = if let Some((mbps, full_duplex)) = statut_etroit(self.mode) {
                let etat = ncfg::PortStatus {
                    mbps,
                    full_duplex,
                    received: stats.rx,
                    completed_tx: stats.complete,
                };
                rep[ncfg::SIZE..].copy_from_slice(&etat.encode());
                rep.len()
            } else {
                entete.status = u8::try_from(rt::REFUSED).unwrap();
                ncfg::SIZE
            };
            rep[..ncfg::SIZE].copy_from_slice(&entete.encode());
            envoyer(tag, &rep[..n]);
        }
        pub(crate) fn apres(&mut self) {
            envoyer(CONTROL, &self.recu);
            self.traiter(wire::QUERY);
            self.traiter(wire::ACK);
            let rep = self.traiter(wire::RX);
            if wire::word(&rep, 10) == 1 {
                self.traiter(wire::RELEASE);
            }
            let p = self.api.port().unwrap();
            assert_eq!(p.rx_occupes(self.bail), Ok(0));
            assert_eq!(p.credits(self.bail), Ok(wire::LIMIT));
            let (lien, stats) = p.observe(self.bail).unwrap();
            assert!(stats.complete == self.s && stats.rx == stats.returned);
            self.traiter(wire::STATS);
            let relu = self.traiter(wire::LINK);
            assert_eq!(relu[32..48], etat(self.mode).unwrap());
            assert_eq!(lien.bps, Some(mot(&relu, 40)));
            let mut meta = [0; 48];
            meta[..24].copy_from_slice(&session(self.bail.port));
            meta[24..32].copy_from_slice(&self.s.to_le_bytes());
            meta[32..40].copy_from_slice(&self.configuration.to_le_bytes());
            meta[40..48].copy_from_slice(&self.mode.to_le_bytes());
            envoyer(SESSION, &meta);
            self.diagnostic();
            if self.s == FIN {
                self.traiter(wire::CLOSE);
            }
        }
    }

    fn port_client() -> u64 {
        match rt::config(1) {
            1 => 1,
            0 => 2,
            _ => panic!(),
        }
    }
    fn requete(s: u64, op: u16, corps: &[u8]) {
        let mut b = [0; 128];
        let n = demande(s, op, corps, &mut b);
        envoyer(CONTROL, &b[..n]);
    }
    fn reponse(s: u64, op: u16) -> rt::ReceiveV1 {
        let rep = recevoir(CONTROL);
        decoder(s, op, true, &rep);
        rep
    }
    fn consulter(s: u64, op: u16, corps: &[u8]) -> rt::ReceiveV1 {
        requete(s, op, corps);
        reponse(s, op)
    }

    pub(crate) fn client_avant(s: u64, longueur: usize) {
        assert!(rt::config(0) == 31 && (1..=FIN).contains(&s));
        if s == 1 {
            let annonce = session(port_client());
            envoyer(SESSION, &annonce);
            assert_eq!(contenu(&recevoir(SESSION)), annonce);
            // Changer le lien depuis le client ne fait pas partie des droits
            // d'observation. Proposer explicitement un passage à Down.
            let mut coupe = [0; 16];
            coupe[0] = 1;
            requete(s, wire::SET_LINK, &coupe);
            let refus = recevoir(CONTROL);
            let (h, e) = ethernet_v1::protocol::read_failure(contenu(&refus)).unwrap();
            assert!(h.op == wire::SET_LINK && h.request == s && h.epoch == rt::config(2));
            assert_eq!(e, ethernet_v1::Error::Denied);
        }
        let lien = consulter(s, wire::LINK, &[]).payload;
        assert!(lien[32..34] == [2, 2] && mot(&lien, 40) != 0);
        assert!((60..=wire::FRAME).contains(&longueur));
        let d = wire::descriptor(
            0,
            u16::try_from(longueur).unwrap(),
            u32::try_from(s).unwrap(),
        );
        requete(s, wire::TX, &d);
    }
    fn etroit(s: u64, mbits: u64, tx: u64, rx: u64) -> u64 {
        let mut q = ncfg::Frame::new(ncfg::Op::PortStatus);
        q.generation = rt::config(2);
        let tag = STATUT | s;
        envoyer(tag, &q.encode());
        let rep = recevoir(tag);
        let b = contenu(&rep);
        let r = ncfg::Frame::decode(&b[..ncfg::SIZE]).unwrap();
        q.status = r.status;
        assert_eq!(r, q);
        let code = u64::from(r.status);
        if mbits > u64::from(u16::MAX) {
            assert_eq!(code, rt::REFUSED);
            assert_eq!(b.len(), ncfg::SIZE);
        } else {
            assert_eq!(code, rt::OK);
            let d = ncfg::PortStatus::decode(&b[ncfg::SIZE..]).unwrap();
            assert!(d.full_duplex && u64::from(d.mbps) == mbits);
            assert_eq!([d.completed_tx, d.received], [tx, rx]);
        }
        code
    }
    /// Reçu produit dans le seul client, après aller-retour sur le canal.
    /// Les statistiques portent sur la fenêtre traversant le service.
    pub(crate) fn client_apres(s: u64, longueur: usize) -> [u64; 7] {
        let id = s.to_le_bytes();
        let recu = reponse(s, wire::TX);
        assert!(recu.len == 44 && wire::word(&recu.payload, 34) == 0);
        let fin = consulter(s, wire::QUERY, &id);
        assert!(fin.len == 44 && wire::word(&fin.payload, 34) == 3 && mot(&fin.payload, 36) == s);
        consulter(s, wire::ACK, &id);
        let rx = consulter(s, wire::RX, &[]);
        if longueur == 0 {
            assert_eq!(rx.len, 32);
        } else {
            assert!(rx.len == 44 && usize::from(wire::word(&rx.payload, 34)) == longueur);
            let mut slot: [u8; wire::ENTRY] = rx.payload[32..44].try_into().unwrap();
            slot[2..4].fill(0);
            consulter(s, wire::RELEASE, &slot);
        }
        let stats = consulter(s, wire::STATS, &[]).payload;
        let [admis, publies, tx, rx, perdus, rendus, pleins, annules] =
            core::array::from_fn(|i| mot(&stats, 32 + 8 * i));
        assert_eq!([admis, publies, tx], [s; 3]);
        assert_eq!([perdus, pleins, annules], [0; 3]);
        assert_eq!(rendus, rx);

        let link = consulter(s, wire::LINK, &[]).payload;
        assert_eq!(link[32..40], [2, 2, 0, 0, 0, 0, 0, 0]);
        let bps = mot(&link, 40);
        let meta = recevoir(SESSION);
        assert_eq!(meta.len, 48);
        assert_eq!(meta.payload[..24], session(port_client()));
        assert_eq!(mot(&meta.payload, 24), s);
        let configuration = mot(&meta.payload, 32);
        let mode = mot(&meta.payload, 40);
        let mbits = mode >> 1;
        assert!(configuration != 0 && mode & 1 == 1 && mbits != 0);
        assert_eq!(mbits.checked_mul(1_000_000), Some(bps));
        let code = etroit(s, mbits, tx, rx);
        if s == FIN {
            consulter(s, wire::CLOSE, &[]);
        }
        [configuration, mbits, bps, code, tx, rx, rendus]
    }

    #[cfg(test)]
    mod rt {
        // Les deux threads hôtes vérifient l'ordre du dialogue uniquement.
        // Dans l'invité, les IPC et les processus proviennent du noyau.
        pub use super::super::abi::{OK, REFUSED, ReceiveV1};
        use std::{
            cell::OnceCell,
            sync::mpsc::{Receiver, SyncSender},
            time::Duration,
        };
        struct Liaison {
            role: u64,
            g: u64,
            tx: SyncSender<ReceiveV1>,
            rx: Receiver<ReceiveV1>,
        }
        thread_local! { static FIL: OnceCell<Liaison> = const { OnceCell::new() }; }
        pub fn installer(role: u64, g: u64, tx: SyncSender<ReceiveV1>, rx: Receiver<ReceiveV1>) {
            FIL.with(|f| assert!(f.set(Liaison { role, g, tx, rx }).is_ok()));
        }
        pub fn config(i: usize) -> u64 {
            FIL.with(|f| {
                let x = f.get().unwrap();
                match i {
                    0 => x.role,
                    1 => u64::from(x.g == 10),
                    2 => x.g,
                    3 => 3,
                    4 => 4,
                    7 => 11,
                    9 => 32,
                    _ => panic!(),
                }
            })
        }
        pub fn send_for(k: u64, tag: u64, b: &[u8], _: u64) -> Result<(), ()> {
            assert_eq!(k, 3);
            let mut payload = [0; 128];
            payload[..b.len()].copy_from_slice(b);
            FIL.with(|f| {
                f.get()
                    .unwrap()
                    .tx
                    .send(ReceiveV1 {
                        version: 1,
                        size: 184,
                        timeout: 0,
                        options: 0,
                        reserved: 0,
                        kind: 1,
                        len: b.len().try_into().unwrap(),
                        tag,
                        handle: 0,
                        aux: 0,
                        payload,
                    })
                    .map_err(|_| ())
            })
        }
        pub fn receive_for(k: u64, _: u64) -> Result<ReceiveV1, ()> {
            assert_eq!(k, 4);
            FIL.with(|f| {
                f.get()
                    .unwrap()
                    .rx
                    .recv_timeout(Duration::from_secs(3))
                    .map_err(|_| ())
            })
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::{sync::mpsc::sync_channel, thread};

        #[test]
        fn bornes_conversion() {
            assert_eq!(etat(0), None);
            assert_eq!(etat(1), None);
            let max = u64::MAX / 1_000_000;
            assert_eq!(mot(&etat(max * 2 + 1).unwrap(), 8), max * 1_000_000);
            assert_eq!(etat((max + 1) * 2), None);
            assert_eq!(statut_etroit(1), None);
            assert_eq!(statut_etroit(131070), Some((65535, false)));
            assert_eq!(statut_etroit(131073), None);
        }

        #[test]
        fn generations_et_duplex() {
            assert_eq!(mise_a_jour(0, 0, 0, 200001), None);
            assert_eq!(mise_a_jour(1, 200001, 1, 5001), None);
            assert_eq!(mise_a_jour(1, 200001, 2, 5000), None);
            assert_eq!(mise_a_jour(2, 5001, 1, 200001), None);
            assert_eq!(mise_a_jour(2, 5001, 4, 200001), None);
            assert_eq!(mise_a_jour(u64::MAX, 5001, 1, 200001), None);
            assert_eq!(mise_a_jour(2, 5001, 2, 5001), Some(false));
            assert_eq!(mise_a_jour(2, 5001, 3, 200001), Some(true));
            assert_eq!(mise_a_jour(3, 200001, 4, 200001), Some(true));
        }

        #[test]
        fn deux_ports_quatre_configurations() {
            for g in [10, 11] {
                let (tx, rx) = sync_channel(0);
                let (reponse, question) = sync_channel(0);
                let pilote = thread::spawn(move || {
                    rt::installer(32, g, reponse, rx);
                    let a = [2, 2, 3, 4, 5, 6];
                    let b = Binding {
                        boot: [1; 16],
                        port: g - 9,
                        owner: 32,
                        incarnation: g,
                        channel: 11,
                        epoch: g,
                    };
                    let mut service = Service::neuf(b, a);
                    for s in 1..=16 {
                        let phase = (s - 1) / 4;
                        let mode = [200_001, 5_001, 200_001, 200_001][phase as usize];
                        service.avant(s, phase + 1, mode);
                        let mut f = [s as u8; 65];
                        f[6..12].copy_from_slice(&a);
                        let tx = f;
                        service.deposer(&mut f);
                        assert_eq!(tx, f);
                        service.publier();
                        service.solder_tx();
                        if s != 6 {
                            f[..6].copy_from_slice(&a);
                            let rx = f;
                            service.recevoir(&mut f);
                            assert_eq!(rx, f);
                        }
                        service.apres();
                    }
                    assert_eq!(
                        service.api.port().unwrap().credits(b),
                        Err(ethernet_v1::Error::Closed)
                    );
                });
                let client = thread::spawn(move || {
                    rt::installer(31, g, tx, question);
                    for s in 1..=16 {
                        client_avant(s, 65);
                        let bilan = client_apres(s, if s == 6 { 0 } else { 65 });
                        let rx = s - u64::from(s >= 6);
                        let [m, b, code] = if (5..=8).contains(&s) {
                            [2500, 2_500_000_000, 0]
                        } else {
                            [100_000, 100_000_000_000, 12]
                        };
                        assert_eq!(bilan, [(s - 1) / 4 + 1, m, b, code, s, rx, rx]);
                    }
                });
                pilote.join().unwrap();
                client.join().unwrap();
            }
        }
    }
}
