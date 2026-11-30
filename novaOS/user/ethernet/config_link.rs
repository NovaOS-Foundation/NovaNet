//! Enveloppe immuable du banc privé. La table du service en sélectionne un sous-ensemble.
use super::{
    ipv4,
    net_wire::{self, Address, Interface, Mac},
};
pub const EPHEMERAL: (u16, u16) = (49152, 49167);
pub const fn v6(net: u8, last: u8) -> [u8; 16] {
    [32, 1, 13, 184, 0, net, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
}
pub const GW4: Address = Address::V4([192, 0, 2, 3]);
pub const GW6: Address = Address::V6(v6(1, 3));
pub const REMOTE4: Address = Address::V4([198, 51, 100, 2]);
pub const REMOTE6: Address = Address::V6(v6(2, 2));
pub const GATEWAY_MAC: Mac = [2, 0x4e, 0x56, 0, 0, 2];
pub const ALIASES: [u8; 2] = [1, 4];
pub const fn interface(last: u8) -> Interface<'static> {
    Interface {
        v4: [192, 0, 2, last],
        v6: v6(1, last),
        ..net_wire::LAB
    }
}
pub fn mac_for(a: Address) -> Option<Mac> {
    if a == Address::V4([192, 0, 2, 2]) || a == Address::V6(v6(1, 2)) {
        Some(ipv4::PEER_MAC)
    } else if [GW4, GW6, REMOTE4, REMOTE6].contains(&a) {
        Some(GATEWAY_MAC)
    } else {
        None
    }
}
pub fn link_rx(frame: &[u8]) -> bool {
    #[cfg(ethernet_auto)]
    if super::auto_link::decode(frame,false).is_some(){return true}
    ALIASES
        .iter()
        .any(|last| net_wire::link_rx(&interface(*last), frame))
}
