//! Validation sur la copie Ethernet et de nouveau sur la copie destinée au NIC.
use super::{
    config_link as lab,
    ipv4::Direction,
    net_wire::{self, Address, Mac, Packet},
    tcp_wire, udp_wire,
};
fn transport(remote: Address, mac: Mac, local: u16, peer: u16, tcp: bool) -> bool {
    let fixed = if tcp {
        tcp_wire::LAB_PORTS
    } else {
        udp_wire::LOCAL_PORTS
    };
    let service = if tcp {
        tcp_wire::LAB_PEER_PORT
    } else {
        udp_wire::PEER_PORT
    };
    let (first, last) = lab::EPHEMERAL;
    (fixed.contains(&local) || (first..=last).contains(&local))
        && peer == service
        && ![lab::GW4, lab::GW6].contains(&remote)
        && lab::mac_for(remote) == Some(mac)
}
pub fn tx(frame: &[u8]) -> bool {
    #[cfg(any(ethernet_auto,feature="net-auto-lab"))]
    if super::auto_link::decode(frame,true).is_some(){return true}
    lab::ALIASES.iter().any(|v| {
        let i = lab::interface(*v);
        if let Some(f) = net_wire::decode(&i, frame, Direction::Tx) {
            let Some(mac) = lab::mac_for(f.remote) else {
                return false;
            };
            return match f.packet {
                Packet::Ask => {
                    f.mac == mac
                        || f.mac == net_wire::BROADCAST
                        || matches!(f.remote,Address::V6(a) if f.mac==net_wire::solicited(a).1)
                }
                Packet::Advert | Packet::Echo(_) => f.mac == mac,
            };
        }
        udp_wire::decode_via(&i, frame, Direction::Tx, |a, m, l, p| {
            transport(a, m, l, p, false)
        })
        .is_some()
            || tcp_wire::decode_via(&i, frame, Direction::Tx, |r, m| {
                transport(r.remote, m, r.local_port, r.remote_port, true)
            })
            .is_some()
    })
}
