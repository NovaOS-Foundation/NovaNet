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

#[cfg(all(test, any(renegociation_ram, oem_novanet_ram)))]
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

/// Variante privée OEM RAM. Le pilote héberge le service Ethernet v1. Le client
/// de la pile ne reçoit que les deux canaux. Le titre PORTAL reste au pilote.
#[cfg(oem_novanet_ram)]
pub(crate) mod oem {
    #[cfg(not(test))]
    use crate::canal::mark;
    use crate::canal::{CONTROL, Canal, require};
    #[cfg(test)]
    use crate::runtime::mark;
    use crate::runtime::{self as rt, ReceiveV1, Result, config};
    use crate::station_oem::A;
    use ethernet_v1::{
        ADMIN, Binding, Error, OBSERVE, RX_RIGHT, Stage, TX_RIGHT, Ticket,
        protocol::{self, Endpoint},
        wire::{self, Header},
    };

    const CLIENT: u8 = TX_RIGHT | RX_RIGHT | OBSERVE;
    #[cfg(not(oem_autonome_ram))]
    const SESSION: u64 = u64::from_le_bytes(*b"OEMSVC01");
    #[cfg(oem_autonome_ram)]
    const SESSION: u64 = u64::from_le_bytes(*b"OEMSVC02");
    type Trame = [u8; wire::FRAME];

    fn voie(role: u64) -> Result<Canal> {
        require(config(0) == role && config(16) != 0 && config(17) != 0)?;
        // Fragments rendez-vous existants. Aucune page de slot DMA partagée.
        Ok(Canal {
            tx: config(16),
            rx: config(17),
            page: 0,
            boite: false,
        })
    }

    fn session() -> Result<[u8; 64]> {
        let mut s = [0; 64];
        s[..8].copy_from_slice(&SESSION.to_le_bytes());
        #[cfg(oem_autonome_ram)]
        {
            s[10] = u8::try_from(config(18)).map_err(|_| rt::REFUSED)?;
        }
        s[8] = CLIENT;
        s[9] = 71;
        for (i, index) in (2..=7).enumerate() {
            s[16 + i * 8..24 + i * 8].copy_from_slice(&config(index).to_le_bytes());
        }
        Ok(s)
    }

    fn lien(mbits: u64, duplex: bool) -> Result<[u8; 16]> {
        require(matches!(mbits, 10 | 100 | 1000) && duplex)?;
        let bps = mbits.checked_mul(1_000_000).ok_or(rt::REFUSED)?;
        let mut etat = [0; 16];
        etat[..2].copy_from_slice(&[2, 2]);
        etat[8..].copy_from_slice(&bps.to_le_bytes());
        Ok(etat)
    }

    fn mot(b: &[u8], i: usize) -> u64 {
        u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
    }

    fn contenu(m: &ReceiveV1) -> Result<&[u8]> {
        require(m.handle == 0 && m.len <= 128)?;
        Ok(&m.payload[..m.len as usize])
    }

    fn entete(s: u64, op: u16) -> Header {
        Header {
            epoch: config(4),
            request: s,
            op,
            count: u16::from(matches!(op, wire::TX | wire::RELEASE)),
            reply: false,
        }
    }

    fn decoder(m: &ReceiveV1, s: u64, op: u16, reply: bool) -> Result<&[u8]> {
        let (h, b) = Header::decode(contenu(m)?).map_err(|_| rt::REFUSED)?;
        require(
            h.epoch == config(4)
                && h.request == s
                && h.op == op
                && h.reply == reply
                && h.count <= 1,
        )?;
        Ok(b)
    }

    fn coder(s: u64, op: u16, corps: &[u8], dst: &mut [u8; 128]) -> Result<usize> {
        entete(s, op).encode(dst, corps).map_err(|_| rt::REFUSED)
    }

    // Les empreintes servent uniquement au lecteur hors ligne. Les deux
    // extrémités cumulent indépendamment les octets qu'elles ont manipulés.
    struct Bilan {
        bps: u64,
        compte: [u64; 4],
        empreintes: [u64; 2],
        #[cfg(oem_autonome_ram)]
        flux: Flux,
    }

    impl Bilan {
        fn ouvrir(etat: &[u8]) -> Result<Self> {
            let bps = mot(etat, 8);
            require(etat == lien(bps / 1_000_000, true)?)?;
            let b = Self {
                bps,
                compte: [0; 4],
                empreintes: [0xcbf29ce484222325; 2],
                #[cfg(oem_autonome_ram)]
                flux: Flux::default(),
            };
            b.tracer(1);
            Ok(b)
        }

        fn compter(&mut self, tx: &[u8], rx: &[u8]) {
            #[cfg(oem_autonome_ram)]
            {
                self.flux.operations += 1;
            }
            for (i, f) in [tx, rx].into_iter().enumerate() {
                if f.is_empty() {
                    continue;
                }
                // Taille <= FRAME, rang borné par la génération u32 du slot.
                self.compte[i] += 1;
                self.compte[i + 2] += f.len() as u64;
                for o in (f.len() as u16).to_le_bytes().iter().chain(f) {
                    self.empreintes[i] =
                        (self.empreintes[i] ^ u64::from(*o)).wrapping_mul(0x100000001b3);
                }
            }
        }

        fn tracer(&self, etat: u64) {
            mark(20, self.bps);
            for (i, &v) in self.compte.iter().chain(&self.empreintes).enumerate() {
                mark(21 + i, v);
            }
            mark(27, etat);
        }

        fn statistiques(&self, corps: &[u8]) -> Result<()> {
            let [tx, rx, _, _] = self.compte;
            require(core::array::from_fn(|i| mot(corps, 8 * i)) == [tx, tx, tx, rx, 0, rx, 0, 0])
        }
    }

    struct Service {
        api: Endpoint,
        bail: Binding,
        canal: Canal,
    }

    impl Service {
        fn interne(&mut self, op: u16, corps: &[u8]) -> Result<[u8; 128]> {
            let mut demande = [0; 128];
            let n = coder(1, op, corps, &mut demande)?;
            let mut reponse = [0; 128];
            let m = self
                .api
                .exchange(self.bail, &demande[..n], &[], &mut reponse)
                .map_err(|_| rt::REFUSED)?;
            let (h, _) = Header::decode(&reponse[..m]).map_err(|_| rt::REFUSED)?;
            require(h.reply && h.epoch == self.bail.epoch && h.op == op && h.request == 1)?;
            Ok(reponse)
        }

        // L'opération attendue et son contenu sont imposés par l'étape du
        // service. Les demandes clientes ne sont jamais traitées comme ADMIN.
        fn traiter(&mut self, s: u64, op: u16, corps: &[u8]) -> Result<[u8; 128]> {
            let m = self.canal.recevoir(CONTROL)?;
            self.commande(m, s, op, corps)
        }

        fn commande(&mut self, m: ReceiveV1, s: u64, op: u16, corps: &[u8]) -> Result<[u8; 128]> {
            require(decoder(&m, s, op, false)? == corps)?;
            let mut reponse = [0; 128];
            let n = self
                .api
                .exchange(self.bail, contenu(&m)?, &[], &mut reponse)
                .map_err(|_| rt::REFUSED)?;
            self.canal.envoyer(CONTROL, &reponse[..n])?;
            Ok(reponse)
        }

        fn transition(&mut self, t: Ticket, de: Stage, vers: Stage) -> Result<()> {
            self.api
                .port()
                .map_err(|_| rt::REFUSED)?
                .backend()
                .transition(t, de, vers)
                .map_err(|_| rt::REFUSED)
        }

        fn livrer(
            &mut self,
            s: u64,
            demande: Option<ReceiveV1>,
            slot: Option<ethernet_v1::Slot>,
            rx: &[u8],
            _bilan: &mut Bilan,
        ) -> Result<()> {
            let k = rx.len();
            let reponse = match demande {
                Some(m) => self.commande(m, s, wire::RX, &[])?,
                None => self.traiter(s, wire::RX, &[])?,
            };
            require(wire::word(&reponse, 10) == u16::from(slot.is_some()))?;
            if let Some(slot) = slot {
                require(
                    reponse[32..44] == wire::descriptor(slot.index, k as u16, slot.generation),
                )?;
                let relu = self
                    .api
                    .port()
                    .map_err(|_| rt::REFUSED)?
                    .read_rx(self.bail, slot)
                    .map_err(|_| rt::REFUSED)?;
                require(relu == rx)?;
                #[cfg(not(oem_autonome_ram))]
                self.canal.offrir(s, relu)?;
                #[cfg(oem_autonome_ram)]
                _bilan.flux.offrir(self.canal, 1, relu)?;
                self.traiter(
                    s,
                    wire::RELEASE,
                    &wire::descriptor(slot.index, 0, slot.generation),
                )?;
            }
            Ok(())
        }

        fn transferer(
            &mut self,
            bilan: &mut Bilan,
            m: ReceiveV1,
            echange: &mut impl FnMut(u64, &[u8], &mut Trame) -> Result<usize>,
        ) -> Result<()> {
            let s = bilan.compte[0] + 1;
            let corps = decoder(&m, s, wire::TX, false)?;
            let n = wire::word(corps, 2);
            let generation = u32::try_from(s).map_err(|_| rt::REFUSED)?;
            require(n >= 60 && corps == wire::descriptor(0, n, generation))?;
            let mut emission = [0; wire::FRAME];
            let tx = &mut emission[..usize::from(n)];
            #[cfg(not(oem_autonome_ram))]
            self.canal.prendre(s, tx)?;
            #[cfg(oem_autonome_ram)]
            bilan.flux.prendre(self.canal, 0, tx)?;
            let mut recu = [0; 128];
            let len = self
                .api
                .exchange(self.bail, contenu(&m)?, &[tx], &mut recu)
                .map_err(|_| rt::REFUSED)?;
            let ticket = Ticket {
                binding: self.bail,
                request: s,
                index: 0,
            };
            self.transition(ticket, Stage::Admitted, Stage::Publishing)?;
            let mut reception = [0; wire::FRAME];
            let suite = {
                let backend = self.api.port().map_err(|_| rt::REFUSED)?.backend();
                let image = backend.image(ticket).map_err(|_| rt::REFUSED)?;
                require(image == tx)?;
                echange(s, image, &mut reception)
            };
            // Aucune fin tirée d'un avis. Le retour nominal du pilote suit la
            // récolte TX et celle de toute RX effectivement déposée.
            let k = match suite {
                Ok(k) if k == 0 || (60..=wire::FRAME).contains(&k) => k,
                autre => {
                    let p = self.api.port().map_err(|_| rt::REFUSED)?;
                    p.backend().incertain(ticket).map_err(|_| rt::REFUSED)?;
                    require(
                        p.status(self.bail, ticket) == Ok(Stage::Unknown)
                            && p.credits(self.bail) == Ok(wire::LIMIT - 1)
                            && p.observe(self.bail).map(|(_, stats)| stats.complete) == Ok(s - 1),
                    )?;
                    let erreur = autre.err().unwrap_or(rt::REFUSED);
                    let cause = if erreur == rt::CANCELLED {
                        Error::Closed
                    } else {
                        Error::State
                    };
                    bilan.tracer(3);
                    self.canal
                        .envoyer(CONTROL, &protocol::failure(entete(s, wire::TX), cause))?;
                    return Err(erreur);
                }
            };
            self.transition(ticket, Stage::Publishing, Stage::Published)?;
            self.transition(ticket, Stage::Published, Stage::Complete)?;
            let rx = &reception[..k];
            let slot = if k == 0 {
                None
            } else {
                Some(
                    self.api
                        .port()
                        .map_err(|_| rt::REFUSED)?
                        .backend()
                        .receive(rx)
                        .map_err(|_| rt::REFUSED)?,
                )
            };
            self.canal.envoyer(CONTROL, &recu[..len])?;
            self.traiter(s, wire::QUERY, &s.to_le_bytes())?;
            self.traiter(s, wire::ACK, &s.to_le_bytes())?;
            self.livrer(s, None, slot, rx, bilan)?;
            let p = self.api.port().map_err(|_| rt::REFUSED)?;
            require(p.credits(self.bail) == Ok(wire::LIMIT) && p.rx_occupes(self.bail) == Ok(0))?;
            bilan.compter(tx, rx);
            bilan.statistiques(&self.traiter(s, wire::STATS, &[])?[32..96])
        }
    }

    fn demarrer(
        bail: Binding,
        mbits: u64,
        duplex: bool,
        action: impl FnOnce(&mut Service, Bilan, [u8; 16]) -> Result<[u64; 4]>,
    ) -> Result<[u64; 4]> {
        let c = voie(91)?;
        require(
            bail.port == 71
                && bail.channel == config(1)
                && bail.owner == config(2)
                && bail.incarnation == config(3)
                && bail.epoch == config(4)
                && mot(&bail.boot, 0) == config(5)
                && mot(&bail.boot, 8) == config(6),
        )?;
        let etat = lien(mbits, duplex)?;
        let annonce = session()?;
        require(contenu(&c.recevoir(SESSION)?)? == annonce)?;
        let mut service = Service {
            api: Endpoint::new(bail, CLIENT | ADMIN, 0, A),
            bail,
            canal: c,
        };
        service.interne(wire::NEGOTIATE, &[0; 16])?;
        let ouvert = service.interne(wire::OPEN, &[CLIENT | ADMIN, 0, 0, 0, 0, 0, 0, 0])?;
        require(ouvert[32] == CLIENT | ADMIN && ouvert[38..44] == A)?;
        service.interne(wire::SET_LINK, &etat)?;
        require(service.interne(wire::LINK, &[])?[32..48] == etat)?;
        c.envoyer(SESSION, &annonce)?;
        require(service.traiter(1, wire::LINK, &[])?[32..48] == etat)?;
        action(&mut service, Bilan::ouvrir(&etat)?, etat)
    }

    pub(crate) fn servir(
        bail: Binding,
        mbits: u64,
        duplex: bool,
        mut echange: impl FnMut(u64, &[u8], &mut Trame) -> Result<usize>,
    ) -> Result<[u64; 4]> {
        demarrer(bail, mbits, duplex, |service, mut bilan, etat| {
            let c = service.canal;
            loop {
                let m = c.recevoir(CONTROL)?;
                let (h, _) = Header::decode(contenu(&m)?).map_err(|_| rt::REFUSED)?;
                if h.op == wire::LINK {
                    let s = bilan.compte[0];
                    require(s != 0 && service.commande(m, s, wire::LINK, &[])?[32..48] == etat)?;
                    service.traiter(s, wire::CLOSE, &[])?;
                    bilan.tracer(2);
                    return Ok(bilan.compte);
                }
                service.transferer(&mut bilan, m, &mut echange)?;
            }
        })
    }

    fn envoyer(c: Canal, s: u64, op: u16, corps: &[u8]) -> Result<()> {
        let mut demande = [0; 128];
        let n = coder(s, op, corps, &mut demande)?;
        c.envoyer(CONTROL, &demande[..n])
    }

    fn consulter(c: Canal, s: u64, op: u16, corps: &[u8]) -> Result<ReceiveV1> {
        envoyer(c, s, op, corps)?;
        let m = c.recevoir(CONTROL)?;
        decoder(&m, s, op, true)?;
        Ok(m)
    }

    struct Client {
        canal: Canal,
        bilan: Bilan,
    }

    impl Client {
        fn ouvrir() -> Result<Self> {
            let canal = voie(92)?;
            require(config(1) == 0)?;
            let annonce = session()?;
            canal.envoyer(SESSION, &annonce)?;
            require(contenu(&canal.recevoir(SESSION)?)? == annonce)?;
            let etat = consulter(canal, 1, wire::LINK, &[])?;
            let bilan = Bilan::ouvrir(&etat.payload[32..48])?;
            Ok(Self { canal, bilan })
        }

        fn transferer(&mut self, tx: &[u8], rx: &mut Trame) -> Result<usize> {
            let c = self.canal;
            require((60..=wire::FRAME).contains(&tx.len()) && tx[6..12] == A)?;
            let s = self.bilan.compte[0] + 1;
            let g = u32::try_from(s).map_err(|_| rt::REFUSED)?;
            envoyer(c, s, wire::TX, &wire::descriptor(0, tx.len() as u16, g))?;
            #[cfg(not(oem_autonome_ram))]
            c.offrir(s, tx)?;
            #[cfg(oem_autonome_ram)]
            self.bilan.flux.offrir(c, 0, tx)?;
            let m = c.recevoir(CONTROL)?;
            if let Ok((h, Error::Closed)) = protocol::read_failure(contenu(&m)?) {
                require(h.op == wire::TX && h.request == s && h.epoch == config(4))?;
                self.bilan.tracer(3);
                return Err(rt::CANCELLED);
            }
            let recu = decoder(&m, s, wire::TX, true)?;
            require(wire::word(recu, 2) == 0 && mot(recu, 4) == s)?;
            let q = consulter(c, s, wire::QUERY, &s.to_le_bytes())?;
            require(wire::word(&q.payload, 34) == 3 && mot(&q.payload, 36) == s)?;
            consulter(c, s, wire::ACK, &s.to_le_bytes())?;
            let rep = consulter(c, s, wire::RX, &[])?;
            let k = self.copier(s, &rep, rx)?;
            self.bilan.compter(tx, &rx[..k]);
            let stats = consulter(c, s, wire::STATS, &[])?;
            self.bilan.statistiques(&stats.payload[32..96])?;
            Ok(k)
        }

        fn copier(&mut self, s: u64, rep: &ReceiveV1, rx: &mut Trame) -> Result<usize> {
            let c = self.canal;
            let mut k = 0;
            if wire::word(&rep.payload, 10) == 1 {
                let g = u32::try_from(self.bilan.compte[1] + 1).map_err(|_| rt::REFUSED)?;
                let longueur = wire::word(&rep.payload, 34);
                require(rep.payload[32..44] == wire::descriptor(0, longueur, g))?;
                k = usize::from(longueur);
                let dst = rx.get_mut(..k).ok_or(rt::REFUSED)?;
                #[cfg(not(oem_autonome_ram))]
                c.prendre(s, dst)?;
                #[cfg(oem_autonome_ram)]
                self.bilan.flux.prendre(c, 1, dst)?;
                consulter(c, s, wire::RELEASE, &wire::descriptor(0, 0, g))?;
            }
            Ok(k)
        }

        fn fermer(self) -> Result<[u64; 4]> {
            let s = self.bilan.compte[0];
            let fin = consulter(self.canal, s, wire::LINK, &[])?;
            require(fin.payload[32..48] == lien(self.bilan.bps / 1_000_000, true)?)?;
            consulter(self.canal, s, wire::CLOSE, &[])?;
            self.bilan.tracer(2);
            Ok(self.bilan.compte)
        }
    }

    pub(crate) fn client() -> Result<[u64; 4]> {
        let mut client = Client::ouvrir()?;
        if config(8) == 25 {
            // Le processus s'arrête sur le refus de la première découverte.
            // Ne pas offrir de réponse vide à la machine DHCP de la station.
            let mut tx = [0; wire::FRAME];
            let n = crate::station_oem::decouverte(&mut tx);
            client.transferer(&tx[..n], &mut [0; wire::FRAME])?;
            return Err(rt::REFUSED);
        }
        crate::station_oem::station(|tx, rx| client.transferer(tx, rx).unwrap());
        client.fermer()
    }

    /// Version 2 privée, un seul échange à la fois. Le numéro de dialogue
    /// avance même pour une arrivée sans TX. Il ne remplace ni le numéro TX
    /// contigu demandé par Ethernet v1, ni la génération de la case RX.
    #[cfg(oem_autonome_ram)]
    #[derive(Default)]
    struct Flux {
        operations: u64,
        fragments: [u64; 2],
        interruption: u64,
        annonce: u64,
        partiels: u64,
    }

    #[cfg(oem_autonome_ram)]
    impl Flux {
        fn cle(&self, sens: usize) -> u64 {
            // Les deux générations de slots sont des u32 sans bouclage.
            0x4f00_0000_0000_0000 | ((self.operations + 1) << 1) | sens as u64
        }

        fn progression(&mut self, sens: usize, len: usize, etape: (u64, bool)) -> Result<()> {
            let (n, coupee) = etape;
            self.fragments[sens] = self.fragments[sens].checked_add(n).ok_or(rt::REFUSED)?;
            if coupee {
                require(n == 1 && self.interruption == 0)?;
                self.interruption = sens as u64 + 1;
                self.annonce = len as u64;
                self.partiels = n;
                return Err(rt::CANCELLED);
            }
            Ok(())
        }
        fn prendre(&mut self, c: Canal, sens: usize, dst: &mut [u8]) -> Result<()> {
            let etape = c.prendre_suivi(self.cle(sens), dst)?;
            self.progression(sens, dst.len(), etape)
        }
        fn offrir(&mut self, c: Canal, sens: usize, source: &[u8]) -> Result<()> {
            // Injection de l'émetteur après le premier dialogue complet.
            // Le destinataire ne déduit pas la coupure du choix du scénario.
            let couper = self.operations == 27 && matches!((config(18), sens), (2, 0) | (3, 1));
            let etape = c.offrir_suivi(self.cle(sens), source, couper)?;
            self.progression(sens, source.len(), etape)
        }
    }

    #[cfg(oem_autonome_ram)]
    impl Bilan {
        fn fin_id(&self) -> u64 {
            0x5000_0000_0000_0000 | (self.flux.operations + 1)
        }

        fn verifier_fin(&self, stats: &[u8], credits: usize) -> Result<()> {
            let [tx, rx, _, _] = self.compte;
            let f = &self.flux;
            let recu = rx + u64::from(f.interruption == 2);
            // Un slot RX reçu mais interrompu est occupé jusqu'à la
            // révocation locale. Ni livraison ni RELEASE à son sujet.
            require(
                core::array::from_fn(|i| mot(stats, i * 8)) == [tx, tx, tx, recu, 0, rx, 0, 0]
                    && credits == wire::LIMIT
                    && (f.operations != 0 || f.interruption == 3),
            )
        }

        fn fin(&self, stats: &[u8], credits: usize) -> Result<[u64; 4]> {
            let f = &self.flux;
            let annule = f.interruption != 0;
            self.tracer(if annule { 3 } else { 2 });
            let valeurs = [
                config(18),
                f.fragments[0],
                f.fragments[1],
                f.interruption,
                f.annonce,
                f.partiels,
                mot(stats, 24),
                mot(stats, 40),
                credits as u64,
                1,
            ];
            for (i, v) in valeurs.into_iter().enumerate() {
                mark(30 + i, v);
            }
            if annule {
                Err(rt::CANCELLED)
            } else {
                Ok(self.compte)
            }
        }
    }

    #[cfg(oem_autonome_ram)]
    impl Service {
        fn reception_seule(
            &mut self,
            b: &mut Bilan,
            m: ReceiveV1,
            echange: &mut impl FnMut(u64, Option<&[u8]>, &mut Trame) -> Result<usize>,
        ) -> Result<()> {
            let id = b.flux.cle(1);
            let rang = b.compte[1] + 1;
            let g = u32::try_from(rang).map_err(|_| rt::REFUSED)?;
            require(decoder(&m, id, wire::RX, false)?.is_empty())?;
            let mut tampon = [0; wire::FRAME];
            let n = match echange(rang, None, &mut tampon) {
                Ok(n) => n,
                Err(rt::CANCELLED) => {
                    b.flux.interruption = 3;
                    self.canal.envoyer(
                        CONTROL,
                        &protocol::failure(entete(id, wire::RX), Error::Closed),
                    )?;
                    return Err(rt::CANCELLED);
                }
                Err(e) => return Err(e),
            };
            require((60..=wire::FRAME).contains(&n))?;
            let image = &tampon[..n];
            let p = self.api.port().map_err(|_| rt::REFUSED)?;
            let slot = p.backend().receive(image).map_err(|_| rt::REFUSED)?;
            require(slot.generation == g && slot.index == 0)?;
            self.livrer(id, Some(m), Some(slot), image, b)?;
            b.compter(&[], image);
            b.statistiques(&self.traiter(id, wire::STATS, &[])?[32..96])
        }

        fn terminer(&mut self, b: Bilan, m: ReceiveV1, etat: [u8; 16]) -> Result<[u64; 4]> {
            let id = b.fin_id();
            let p = self.api.port().map_err(|_| rt::REFUSED)?;
            let credits = p.credits(self.bail).map_err(|_| rt::REFUSED)?;
            let occupes = p.rx_occupes(self.bail).map_err(|_| rt::REFUSED)?;
            require(credits == wire::LIMIT && occupes == usize::from(b.flux.interruption == 2))?;
            let stats = self.commande(m, id, wire::STATS, &[])?;
            b.verifier_fin(&stats[32..96], credits)?;
            if b.flux.interruption == 0 {
                require(self.traiter(id, wire::LINK, &[])?[32..48] == etat)?;
            }
            self.traiter(id, wire::CLOSE, &[])?;
            require(
                self.api.port().map_err(|_| rt::REFUSED)?.credits(self.bail) == Err(Error::Closed),
            )?;
            b.fin(&stats[32..96], credits)
        }
    }

    #[cfg(oem_autonome_ram)]
    pub(crate) fn servir_autonome(
        bail: Binding,
        mbits: u64,
        duplex: bool,
        mut echange: impl FnMut(u64, Option<&[u8]>, &mut Trame) -> Result<usize>,
    ) -> Result<[u64; 4]> {
        require((1..=5).contains(&config(18)))?;
        demarrer(bail, mbits, duplex, |service, mut b, etat| {
            let p = service.api.port().map_err(|_| rt::REFUSED)?;
            require(p.backend().receive(&[0; wire::FRAME + 1]) == Err(Error::Invalid))?;
            loop {
                let m = service.canal.recevoir(CONTROL)?;
                let (h, _) = Header::decode(contenu(&m)?).map_err(|_| rt::REFUSED)?;
                if h.op == wire::STATS {
                    return service.terminer(b, m, etat);
                }
                require(b.flux.interruption == 0)?;
                let progression = match h.op {
                    wire::TX => {
                        service.transferer(&mut b, m, &mut |s, t, r| echange(s, Some(t), r))
                    }
                    wire::RX => service.reception_seule(&mut b, m, &mut echange),
                    _ => Err(rt::REFUSED),
                };
                if progression != Err(rt::CANCELLED) || b.flux.interruption == 0 {
                    progression?;
                }
            }
        })
    }

    #[cfg(oem_autonome_ram)]
    impl Client {
        fn reception_seule(&mut self, dst: &mut Trame) -> Result<usize> {
            let c = self.canal;
            let id = self.bilan.flux.cle(1);
            envoyer(c, id, wire::RX, &[])?;
            let m = c.recevoir(CONTROL)?;
            if let Ok((h, Error::Closed)) = protocol::read_failure(contenu(&m)?) {
                require(h.op == wire::RX && h.request == id && h.epoch == config(4))?;
                self.bilan.flux.interruption = 3;
                return Err(rt::CANCELLED);
            }
            require(decoder(&m, id, wire::RX, true)?.len() == wire::ENTRY)?;
            let k = self.copier(id, &m, dst)?;
            self.bilan.compter(&[], &dst[..k]);
            let stats = consulter(c, id, wire::STATS, &[])?;
            self.bilan.statistiques(&stats.payload[32..96])?;
            Ok(k)
        }

        fn terminer(self) -> Result<[u64; 4]> {
            let c = self.canal;
            let id = self.bilan.fin_id();
            let stats = consulter(c, id, wire::STATS, &[])?;
            let chiffres = &stats.payload[32..96];
            let du = mot(chiffres, 0)
                .checked_sub(mot(chiffres, 16))
                .ok_or(rt::REFUSED)?;
            let credits = wire::LIMIT
                .checked_sub(usize::try_from(du).map_err(|_| rt::REFUSED)?)
                .ok_or(rt::REFUSED)?;
            self.bilan.verifier_fin(chiffres, credits)?;
            if self.bilan.flux.interruption == 0 {
                let fin = consulter(c, id, wire::LINK, &[])?;
                require(fin.payload[32..48] == lien(self.bilan.bps / 1_000_000, true)?)?;
            }
            consulter(c, id, wire::CLOSE, &[])?;
            self.bilan.fin(chiffres, credits)
        }
    }

    #[cfg(oem_autonome_ram)]
    pub(crate) fn client_autonome() -> Result<[u64; 4]> {
        let cas = config(18);
        require((1..=5).contains(&cas))?;
        let mut client = Client::ouvrir()?;
        let mut temoin = [0x5a; wire::FRAME];
        let mut hors_profil = [0; wire::FRAME + 1];
        hors_profil[6..12].copy_from_slice(&A);
        require(client.transferer(&hors_profil, &mut temoin) == Err(rt::BAD_ARGUMENT))?;
        #[cfg(oem_mixte_ram)]
        if config(19) != 0 {
            // Le client attend un refus explicite du service. Le tampon
            // ne doit contenir aucun octet de la réponse interrompue.
            let n = client.reception_seule(&mut temoin)?;
            require(crate::station_oem::verifier_autonome(1, &temoin[..n]))?;
            temoin.fill(0x5a);
            let mut demande = [0; wire::FRAME];
            let n = crate::station_oem::decouverte(&mut demande);
            require(client.transferer(&demande[..n], &mut temoin) == Err(rt::CANCELLED)
                    && temoin == [0x5a; wire::FRAME])?;
            return Err(rt::CANCELLED);
        }
        #[cfg(oem_observe_ram)]
        if cas != 4 {
            // Le volume est une consigne du seul générateur client. Ni le
            // pilote ni le service n'en ont besoin pour terminer leur session.
            let dernier = config(14);
            let offres = u8::try_from(config(15)).map_err(|_| rt::BAD_ARGUMENT)?;
            require(cas == 1 && crate::station_oem::programme_admis(dernier, offres))?;
            crate::station_oem::station_variable(dernier, offres, |tx, rx| match tx {
                Some(t) => client.transferer(t, rx).unwrap(),
                None => client.reception_seule(rx).unwrap(),
            });
        }
        #[cfg(not(oem_observe_ram))]
        if cas != 4 {
            crate::station_oem::station_autonome(cas == 1, |tx, rx| match tx {
                Some(t) => client.transferer(t, rx).unwrap(),
                None => client.reception_seule(rx).unwrap(),
            });
        }
        match cas {
            2 => {
                let mut tx = [0; wire::FRAME];
                let n = crate::station_oem::decouverte(&mut tx);
                require(
                    client.transferer(&tx[..n], &mut temoin) == Err(rt::CANCELLED)
                        && client.bilan.flux.interruption == 1,
                )?;
            }
            3 | 4 => {
                require(
                    client.reception_seule(&mut temoin) == Err(rt::CANCELLED)
                        && client.bilan.flux.interruption == cas - 1,
                )?;
            }
            _ => (),
        }
        require(temoin == [0x5a; wire::FRAME])?;
        client.terminer()
    }
    #[cfg(test)]
    mod essais {
        use super::*;
        use std::{sync::mpsc::sync_channel, thread};

        fn bail() -> Binding {
            Binding {
                boot: [7; 16],
                port: 71,
                owner: 91,
                incarnation: 8,
                epoch: 9,
                channel: 93,
            }
        }

        #[cfg(oem_autonome_ram)]
        #[test]
        fn longueurs_et_capacites_aux_frontieres() {
            let (tx, rx) = sync_channel(16);
            rt::installer(91, tx, rx);
            let c = voie(91).unwrap();
            let source = core::array::from_fn::<_, 1515, _>(|i| i as u8);
            for n in
                (60usize..=1514).filter(|n| matches!(n % 96, 95 | 0 | 1) || matches!(n, 60 | 1514))
            {
                let k = n as u64;
                let progression = Ok((n.div_ceil(96) as u64, false));
                assert_eq!(c.offrir_suivi(k, &source[..n], false), progression);
                let mut dst = [0x55; 1516];
                assert_eq!(c.prendre_suivi(k, &mut dst[1..=n]), progression);
                assert_eq!(dst[0], 0x55);
                assert_eq!(source[..n], dst[1..=n]);
                assert!(dst[n + 1..].iter().all(|v| *v == 0x55));
            }
            for (envoye, capacite) in [(95, 96), (96, 95)] {
                let mut dst = [0x55; 96];
                c.offrir_suivi(1, &source[..envoye], false).unwrap();
                assert!(c.prendre_suivi(1, &mut dst[..capacite]).is_err());
                assert_eq!(dst, [0x55; 96]);
            }
            for n in [0, 59, 1515] {
                let mut dst = [0x55; 1515];
                assert!(c.offrir_suivi(1, &source[..n], false).is_err());
                assert!(c.prendre_suivi(1, &mut dst[..n]).is_err());
                assert_eq!(dst, [0x55; 1515]);
            }
        }

        #[cfg(oem_autonome_ram)]
        #[test]
        fn fragment_repete_manquant_ou_etranger_sans_livraison_partielle() {
            // Vrai consommateur de Canal. Deux fils hôtes et fermeture du
            // canal pour mimer l'absence de tout message après le premier.
            for faute in 0..9 {
                let (tx, rx) = sync_channel(2);
                let (retour, inutile) = sync_channel(0);
                let emetteur = thread::spawn(move || {
                    rt::installer(91, tx, inutile);
                    let c = voie(91).unwrap();
                    let mut msg = [0u8; 128];
                    msg[..8].copy_from_slice(&7u64.to_le_bytes());
                    msg[10..12].copy_from_slice(&193u16.to_le_bytes());
                    msg[12..20].copy_from_slice(&config(3).to_le_bytes());
                    msg[20..28].copy_from_slice(&config(4).to_le_bytes());
                    msg[32..].fill(0x71);
                    c.envoyer(crate::canal::BYTES, &msg).unwrap();
                    let n = match faute {
                        0 => 128, // répétition du premier
                        1 => {
                            msg[8] = 192;
                            33
                        } // manque le deuxième
                        2 => return,
                        3 => {
                            msg[8] = 96;
                            msg[0] = 6;
                            128
                        } // ancienne opération
                        4 => {
                            msg[8] = 96;
                            msg[10] = 192;
                            128
                        } // total incohérent
                        5 => {
                            msg[8] = 96;
                            msg[28..32].copy_from_slice(b"CUT0");
                            32
                        }
                        6 => {
                            msg[8] = 96;
                            msg[12] ^= 1;
                            128
                        } // ancienne incarnation
                        7 => {
                            msg[8] = 96;
                            msg[20] ^= 1;
                            128
                        } // autre époque
                        _ => {
                            msg[8] = 96;
                            msg[28..32].copy_from_slice(b"CUT1");
                            msg[0] = 6;
                            32
                        }
                    };
                    c.envoyer(crate::canal::BYTES, &msg[..n]).unwrap();
                });
                let destinataire = thread::spawn(move || {
                    rt::installer(92, retour, rx);
                    let mut dst = [0x4c; 193];
                    assert!(voie(92).unwrap().prendre_suivi(7, &mut dst).is_err());
                    assert_eq!(dst, [0x4c; 193]);
                });
                emetteur.join().unwrap();
                destinataire.join().unwrap();
            }
        }

        #[cfg(oem_mixte_ram)]
        #[test]
        fn capture_interrompue_sans_livraison_du_second_paquet() {
            let (tx, rx) = sync_channel(0);
            let (retour, reponses) = sync_channel(0);
            let service = thread::spawn(move || {
                rt::installer(91, retour, rx);
                rt::scenario(1);
                let r = servir_autonome(bail(), 1000, true, |rang, trame, sortie| {
                    assert_eq!(rang, 1);
                    match trame {
                        None => Ok(crate::station_oem::datagramme_autonome(1, sortie).unwrap()),
                        Some(_) => Err(rt::CANCELLED),
                    }
                });
                (r, rt::bilan())
            });
            let client = thread::spawn(move || {
                rt::installer(92, tx, reponses);
                rt::scenario(1);
                rt::interrompre();
                (client_autonome(), rt::bilan())
            });
            let observe = service.join().unwrap();
            assert_eq!(observe, client.join().unwrap());
            assert_eq!(observe.0, Err(rt::CANCELLED));
            assert_eq!(observe.1[1..5], [0, 1, 0, 1514]);
            assert_eq!(observe.1[7], 3);
        }

        #[cfg(oem_observe_ram)]
        #[test]
        fn charge_du_seul_client_et_statistiques_effectives() {
            for (fin, offres, compte) in [
                (0, 1, [0, 1, 0, 1514]),
                (26, 1, [26, 21, 2698, 3844]),
                (31, 2, [31, 27, 3155, 4398]),
                (257, 7, [257, 258, 23228, 25238]),
                (513, 7, [513, 514, 45948, 47958]),
            ] {
                let (tx, rx) = sync_channel(0);
                let (retour, reponses) = sync_channel(0);
                let service = thread::spawn(move || {
                    rt::installer(91, retour, rx);
                    rt::scenario(1);
                    let mut pair = crate::station_oem::Serveur::neuf();
                    let mut arrivees = 0;
                    let res = servir_autonome(bail(), 1000, true, |_, trame, sortie| {
                        if let Some(trame) = trame {
                            Ok(pair.reponse_verifiee(trame, sortie).unwrap())
                        } else {
                            arrivees += 1;
                            Ok(crate::station_oem::datagramme_autonome(arrivees, sortie).unwrap())
                        }
                    });
                    (res, rt::bilan(), rt::transferts())
                });
                let client = thread::spawn(move || {
                    rt::installer(92, tx, reponses);
                    rt::scenario(1);
                    rt::charge(fin, offres);
                    (client_autonome(), rt::bilan(), rt::transferts())
                });
                let observe = service.join().unwrap();
                assert_eq!(observe, client.join().unwrap());
                assert_eq!(observe.0, Ok(compte));
                assert_eq!(observe.1[1..5], compte);
                assert_eq!(observe.1[7], 2);
            }
        }

        #[cfg(all(oem_autonome_ram, not(oem_observe_ram)))]
        #[test]
        fn station_sans_tx_et_deux_tours_avec_interruption_bornee() {
            for cas in 1..=5 {
                let (tx, rx) = sync_channel(0);
                let (retour, reponses) = sync_channel(0);
                let pilote = thread::spawn(move || {
                    rt::installer(91, retour, rx);
                    rt::scenario(cas);
                    let mut pair = crate::station_oem::Serveur::neuf();
                    let (mut t, mut r, mut autonomes) = (0, 0, 0);
                    let res = servir_autonome(bail(), 1000, true, |rang, trame, sortie| {
                        if let Some(trame) = trame {
                            t += 1;
                            assert_eq!(rang, t);
                            let n = pair.reponse_verifiee(trame, sortie).unwrap();
                            r += u64::from(n != 0);
                            Ok(n)
                        } else {
                            assert_eq!(rang, r + 1);
                            if cas == 4 {
                                assert_eq!((t, r), (0, 0));
                                return Err(rt::CANCELLED);
                            }
                            assert_eq!(rang, [1, 22, 23, 24, 26, 27, 28][autonomes]);
                            r += 1;
                            autonomes += 1;
                            Ok(
                                crate::station_oem::datagramme_autonome(autonomes as u64, sortie)
                                    .unwrap(),
                            )
                        }
                    });
                    if cas != 4 {
                        pair.verifier();
                    }
                    assert_eq!(
                        (t, r),
                        match cas {
                            1 => (513, 514),
                            3 => (26, 22),
                            4 => (0, 0),
                            _ => (26, 21),
                        }
                    );
                    (res, rt::bilan(), rt::transferts())
                });
                let station = thread::spawn(move || {
                    rt::installer(92, tx, reponses);
                    rt::scenario(cas);
                    (client_autonome(), rt::bilan(), rt::transferts())
                });
                let resultat = pilote.join().unwrap();
                assert_eq!(resultat, station.join().unwrap());
                let (sortie, bilan, transferts) = resultat;
                let (compte, empreintes) = match cas {
                    1 => (
                        [513, 514, 45948, 47958],
                        [0xb58cc45a31ec806b, 0x2c0404a0d0b7eb6c],
                    ),
                    4 => ([0; 4], [0xcbf29ce484222325; 2]),
                    _ => (
                        [26, 21, 2698, 3844],
                        [0x947150a358daf691, 0x1c030b71433c3e76],
                    ),
                };
                let annule = matches!(cas, 2..=4);
                assert_eq!(
                    sortie,
                    if annule {
                        Err(rt::CANCELLED)
                    } else {
                        Ok(compte)
                    }
                );
                assert_eq!(bilan[1..5], compte);
                assert_eq!(bilan[5..7], empreintes);
                assert_eq!(bilan[7], if annule { 3 } else { 2 });
                assert_eq!(
                    transferts,
                    match cas {
                        1 => [1, 707, 729, 0, 0, 0, 514, 514, 8, 1],
                        2 => [2, 38, 48, 1, 342, 1, 21, 21, 8, 1],
                        3 => [3, 37, 49, 2, 97, 1, 22, 21, 8, 1],
                        4 => [4, 0, 0, 3, 0, 0, 0, 0, 8, 1],
                        _ => [5, 37, 48, 0, 0, 0, 21, 21, 8, 1],
                    }
                );
            }
        }
        // Un transport de morceaux hôte, deux fils synchrones, aucun PORTAL.
        fn paire(mode: u64, perte: bool) {
            let (tx, rx) = sync_channel(0);
            let (retour, reponses) = sync_channel(0);
            let longueurs = [60, 97, 128, 255, 1514];
            let pilote = thread::spawn(move || {
                rt::installer(91, retour, rx);
                let r = servir(bail(), mode, true, |s, t, r| {
                    let i = (s - 1) as usize;
                    assert_eq!(t.len(), longueurs[i]);
                    assert_eq!(&t[6..12], &A);
                    assert!(t[12..].iter().all(|&x| x == i as u8));
                    if perte {
                        return Err(rt::CANCELLED);
                    }
                    if i == 1 {
                        return Ok(0);
                    }
                    r[..6].copy_from_slice(&A);
                    r[6..t.len()].fill(100 + i as u8);
                    Ok(t.len())
                });
                (r, rt::bilan())
            });
            let client = thread::spawn(move || {
                rt::installer(92, tx, reponses);
                let mut c = Client::ouvrir().unwrap();
                for (i, n) in longueurs.into_iter().enumerate() {
                    let mut t = [i as u8; wire::FRAME];
                    t[6..12].copy_from_slice(&A);
                    let mut r = [0x55; wire::FRAME];
                    let recu = c.transferer(&t[..n], &mut r);
                    if perte {
                        assert_eq!(i, 0);
                        assert_eq!(recu, Err(rt::CANCELLED));
                        return (Err(rt::CANCELLED), rt::bilan());
                    }
                    let k = recu.unwrap();
                    assert_eq!(k, if i == 1 { 0 } else { n });
                    if k != 0 {
                        assert_eq!(&r[..6], &A);
                        assert!(r[6..k].iter().all(|&x| x == 100 + i as u8));
                    }
                    assert!(r[k..].iter().all(|&x| x == 0x55));
                }
                (c.fermer(), rt::bilan())
            });
            let sortie = pilote.join().unwrap();
            assert_eq!(sortie, client.join().unwrap());
            assert_eq!(sortie.1[0], mode * 1_000_000);
            if perte {
                assert_eq!(sortie.0, Err(rt::CANCELLED));
                assert_eq!(sortie.1[1..5], [0; 4]);
                assert_eq!(sortie.1[7], 3);
            } else {
                assert_eq!(sortie.0, Ok([5, 4, 2054, 1957]));
                assert_eq!(sortie.1[7], 2);
            }
        }

        #[test]
        fn fragments_credits_absence_de_reponse_et_fermeture() {
            for mode in [10, 100, 1000] {
                paire(mode, false)
            }
        }

        #[test]
        fn interruption_avant_confirmation_sans_credit() {
            paire(1000, true)
        }

        #[test]
        fn station_novanet_par_endpoint_et_fragments() {
            for cas in [10, 25] {
                let (tx, rx) = sync_channel(0);
                let (retour, reponses) = sync_channel(0);
                let pilote = thread::spawn(move || {
                    rt::installer_cas(91, retour, rx, cas);
                    let mut pair = crate::station_oem::Serveur::neuf();
                    let r = servir(bail(), 1000, true, |s, t, r| {
                        let n = pair.reponse_verifiee(t, r).ok_or(rt::REFUSED)?;
                        if cas == 25 {
                            assert!(s == 1 && n != 0);
                            return Err(rt::CANCELLED);
                        }
                        Ok(n)
                    });
                    if cas != 25 {
                        pair.verifier();
                    }
                    (r, rt::bilan())
                });
                let station = thread::spawn(move || {
                    rt::installer_cas(92, tx, reponses, cas);
                    (client(), rt::bilan())
                });
                let resultat = pilote.join().unwrap();
                assert_eq!(resultat, station.join().unwrap());
                if cas == 25 {
                    assert_eq!(resultat.0, Err(rt::CANCELLED));
                    assert_eq!(resultat.1[7], 3);
                } else {
                    // Oracle du fil indépendant (fil_net2), aucun retour injecté.
                    assert_eq!(resultat.0, Ok([26, 20, 2698, 2330]));
                    assert_eq!(
                        resultat.1,
                        [
                            1_000_000_000,
                            26,
                            20,
                            2698,
                            2330,
                            0x947150a358daf691,
                            0x29f3f28d011b47e2,
                            2
                        ]
                    );
                }
            }
        }

        #[test]
        fn session_et_demandes_hors_profil() {
            for (m, d) in [
                (0, true),
                (10, false),
                (1000, false),
                (2500, true),
                (u64::MAX, true),
            ] {
                assert!(lien(m, d).is_err());
            }
            let (tx, rx) = sync_channel(1);
            rt::installer(91, tx, rx);
            let mut ancienne = bail();
            ancienne.incarnation -= 1;
            assert!(servir(ancienne, 10, true, |_, _, _| panic!()).is_err());
            let c = voie(91).unwrap();
            // Créneau à une seule trame. Rejet avant toute lecture de fragments.
            let mut s = Service {
                api: Endpoint::new(bail(), CLIENT | ADMIN, 0, A),
                bail: bail(),
                canal: c,
            };
            let mut bilan = Bilan::ouvrir(&lien(100, true).unwrap()).unwrap();
            envoyer(c, 1, wire::TX, &wire::descriptor(0, 59, 1)).unwrap();
            let m = c.recevoir(CONTROL).unwrap();
            assert!(
                s.transferer(&mut bilan, m, &mut |_, _, _| panic!())
                    .is_err()
            );
            assert!(envoyer(c, 1, wire::TX, &wire::descriptor(0, 1515, 1)).is_err());
            envoyer(c, 1, wire::SET_LINK, &lien(100, true).unwrap()).unwrap();
            let m = c.recevoir(CONTROL).unwrap();
            assert!(decoder(&m, 1, wire::LINK, false).is_err());
            envoyer(c, 1, wire::TX, &wire::descriptor(0, 60, 1)).unwrap();
            let mut m = c.recevoir(CONTROL).unwrap();
            assert!(decoder(&m, 2, wire::TX, false).is_err());
            m.payload[16] ^= 1;
            assert!(decoder(&m, 1, wire::TX, false).is_err());
        }
    }
}

#[cfg(all(test, oem_novanet_ram))]
#[allow(dead_code)]
#[path = "canal.rs"]
mod canal;

#[cfg(all(test, oem_novanet_ram))]
#[path = "../../tests/ethernet_pci/net2/station_oem.rs"]
mod station_oem;

#[cfg(all(test, oem_novanet_ram))]
mod runtime {
    pub use super::abi::*;
    use std::{
        cell::{Cell, OnceCell},
        sync::mpsc::{Receiver, SyncSender},
        time::Duration,
    };

    pub type Result<T> = core::result::Result<T, u64>;
    struct Liaison {
        role: u64,
        cas: u64,
        tx: SyncSender<ReceiveV1>,
        rx: Receiver<ReceiveV1>,
    }
    thread_local! {
        static FIL:OnceCell<Liaison> = const { OnceCell::new() };
        static ETAT:Cell<[u64;20]> = const { Cell::new([0;20]) };
        static SCENARIO:Cell<u64> = const { Cell::new(0) };
        #[cfg(oem_mixte_ram)]
        static INTERRUPTION:Cell<u64> = const { Cell::new(0) };
        #[cfg(oem_observe_ram)]
        static CHARGE:OnceCell<[u64;2]> = const { OnceCell::new() };
    }
    pub fn installer(role: u64, tx: SyncSender<ReceiveV1>, rx: Receiver<ReceiveV1>) {
        installer_cas(role, tx, rx, 10)
    }
    pub fn installer_cas(role: u64, tx: SyncSender<ReceiveV1>, rx: Receiver<ReceiveV1>, cas: u64) {
        FIL.with(|f| assert!(f.set(Liaison { role, tx, rx, cas }).is_ok()));
    }
    #[cfg(oem_observe_ram)]
    pub fn charge(fin: u64, offres: u64) {
        CHARGE.with(|c| assert!(c.set([fin, offres]).is_ok()));
    }
    pub fn config(i: usize) -> u64 {
        FIL.with(|f| {
            let role = f.get().unwrap().role;
            match i {
                0 => role,
                1 => {
                    if role == 91 {
                        93
                    } else {
                        0
                    }
                }
                2 => 91,
                3 => 8,
                4 => 9,
                5 | 6 => u64::from_le_bytes([7; 8]),
                7 => 0,
                8 => f.get().unwrap().cas,
                #[cfg(oem_observe_ram)]
                14 | 15 if role == 92 => CHARGE.with(|c| c.get().unwrap()[i - 14]),
                16 => 16,
                17 => 17,
                18 => SCENARIO.get(),
                #[cfg(oem_mixte_ram)]
                19 => INTERRUPTION.get(),
                _ => panic!(),
            }
        })
    }
    pub fn mark(i: usize, v: u64) {
        let mut b = ETAT.get();
        b[i - 20] = v;
        ETAT.set(b);
    }
    pub fn bilan() -> [u64; 8] {
        ETAT.get()[..8].try_into().unwrap()
    }
    #[cfg(oem_autonome_ram)]
    pub fn scenario(cas: u64) {
        SCENARIO.set(cas);
    }
    #[cfg(oem_mixte_ram)]
    pub fn interrompre() { INTERRUPTION.set(1); }
    #[cfg(oem_autonome_ram)]
    pub fn transferts() -> [u64; 10] {
        ETAT.get()[10..].try_into().unwrap()
    }
    pub fn call(_: u64, _: u64, _: u64, _: u64) -> Reply {
        panic!()
    }
    pub fn value(_: Reply) -> Result<u64> {
        panic!()
    }

    pub fn send_for(k: u64, tag: u64, b: &[u8], _: u64) -> Result<()> {
        assert_eq!(k, 16);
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
                .map_err(|_| REFUSED)
        })
    }
    pub fn receive_for(k: u64, _: u64) -> Result<ReceiveV1> {
        assert_eq!(k, 17);
        FIL.with(|f| {
            f.get()
                .unwrap()
                .rx
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| REFUSED)
        })
    }
}
