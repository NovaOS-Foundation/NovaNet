// SPDX-License-Identifier: MIT
//! Garde commune au service Ethernet et au courtier du banc Q35 isolé.
//! Les codecs sont ceux des services IP. Aucune délégation vers le réseau hôte.
use super::{ipv4, net_wire, udp_wire};
#[path = "auto_link.rs"]
pub mod auto_link;
#[path = "config_link.rs"]
mod config_link;
#[path = "tcp_wire.rs"]
pub mod tcp_wire;

#[path = "routeur_pci.rs"]
pub mod routeur;
pub const SECOURS4: [u8; 4] = [192, 0, 2, 5];
pub const SECOURS6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];

pub fn decode_bail(f: &[u8], tx: bool) -> Option<(auto_link::Path, &[u8])> {
    auto_link::decode(f, tx).or_else(|| auto_link::decoder_serveur(f, tx, SECOURS4, SECOURS6))
}
pub fn encoder_bail(p: auto_link::Path, b: &[u8], tx: &mut [u8]) -> Option<usize> {
    p.encode(b, tx)
        .or_else(|| p.encoder_serveur(b, tx, SECOURS4))
}
pub fn entrants() -> [tcp_wire::Route; 3] {
    let r = tcp_wire::lab_routes(42102)[1];
    [43100, 43101, 43102].map(|remote_port| tcp_wire::Route { remote_port, ..r })
}

pub fn admis(f: &[u8], tx: bool) -> bool {
    use net_wire::{Address::V4, LAB, Packet};
    if !(60..=1514).contains(&f.len()) {
        return false;
    }
    let sens = if tx {
        ipv4::Direction::Tx
    } else {
        ipv4::Direction::Rx
    };
    if routeur::admis(f, tx) {
        return true;
    }
    if let Some(v) = net_wire::decode(&LAB, f, sens) {
        return v.remote == udp_wire::peer(matches!(v.remote, net_wire::Address::V6(_)))
            && (tx || v.mac == ipv4::PEER_MAC)
            && match v.packet {
                Packet::Ask => tx,
                Packet::Advert => !tx,
                Packet::Echo(m) => {
                    m.kind
                        == if tx {
                            ipv4::Kind::Request
                        } else {
                            ipv4::Kind::Reply
                        }
                }
            };
    }
    if let Some(d) = udp_wire::decode(&LAB, f, sens) {
        return d.local_port == udp_wire::LOCAL_PORTS[0];
    }
    if let Some((r, mac, _)) = tcp_wire::decode(&LAB, f, sens) {
        return mac == ipv4::PEER_MAC
            && (tcp_wire::lab_routes(tcp_wire::LAB_PORTS[0]).contains(&r)
                || tcp_wire::lab_routes(tcp_wire::LAB_PORTS[1]).contains(&r)
                || entrants().contains(&r));
    }
    let Some((p, data)) = decode_bail(f, tx) else {
        return false;
    };
    match p.server {
        67 => {
            if tx {
                (p.local == V4([0; 4]) && p.remote == V4([255; 4]))
                    || (p.local == V4(LAB.v4) && [V4(auto_link::SERVER4),V4(SECOURS4)].contains(&p.remote))
                    // Seule extension TX du banc : DHCPREQUEST en rediffusion
                    // avec ciaddr local, sans adresse demandée ni identifiant serveur.
                    || (p.local==V4(LAB.v4) && p.remote==V4([255;4])
                        && data.len()==300 && data[..4]==[1,1,6,0]
                        && data[10..12]==[0;2] && data[12..16]==LAB.v4
                        && data[16..28]==[0;12] && data[28..34]==ipv4::LOCAL_MAC
                        && data[34..236].iter().all(|x|*x==0)
                        && data[236..246]==[99,130,83,99,53,1,3,61,7,1]
                        && data[246..252]==ipv4::LOCAL_MAC
                        && data[252..262]==[55,7,1,3,6,51,58,59,121,255]
                        && data[262..].iter().all(|x|*x==0))
            } else {
                p.local == V4(LAB.v4) && [V4(auto_link::SERVER4), V4(SECOURS4)].contains(&p.remote)
            }
        }
        547 => true, // auto_link vérifie déjà les deux adresses lien-local et le groupe DHCP.
        53 => {
            p.port == 49168
                && (p.local, p.remote)
                    == if p.local == V4(LAB.v4) {
                        (V4(LAB.v4), udp_wire::peer(false))
                    } else {
                        (net_wire::Address::V6(LAB.v6), udp_wire::peer(true))
                    }
        }
        _ => false,
    }
}
