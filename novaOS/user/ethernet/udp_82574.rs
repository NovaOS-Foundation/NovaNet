// SPDX-License-Identifier: MIT
//! Enveloppe du banc PCI Q35 : un datagramme de chaque sens lié au bail.
use super::{ipv4, net_wire, udp_wire};

pub fn demande(defi: &[u8; 16], sortie: &mut [u8]) -> Option<usize> {
    udp_wire::encode(&net_wire::LAB, udp_wire::peer(false), ipv4::PEER_MAC,
        udp_wire::LOCAL_PORTS[0], udp_wire::PEER_PORT, defi, sortie)
}

pub fn admis(trame: &[u8], sens: ipv4::Direction, defi: &[u8; 16]) -> bool {
    trame.len() == 60 && trame[12..14] == [8, 0] && trame[40..42] != [0, 0] &&
        udp_wire::decode(&net_wire::LAB, trame, sens).is_some_and(|d|
            d.local_port == udp_wire::LOCAL_PORTS[0] && d.bytes == defi)
}
