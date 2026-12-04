//! Délégations de liaison du seul profil DHCP/DNS privé, vérifiées aux frontières Ethernet.
use super::{
    config_link as lab,
    ipv4::{self, Direction},
    net_wire::{self, Address, Interface, Mac},
    udp_wire,
};
pub const SERVER4: [u8; 4] = [192, 0, 2, 2];
pub const LL: [u8; 16] = [
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x56,
];
pub const SERVER_LL: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
pub const MULTI6: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2];
pub const MCAST: Mac = [0x33, 0x33, 0, 1, 0, 2];
pub const DNS_PORTS: core::ops::RangeInclusive<u16> = 49168..=65535;
/// Préfixe de délégation privé, extérieur aux réseaux des deux pairs. Aucun droit de transmission associé.
pub const PD_NETWORK: [u8; 16] = [0x20, 1, 0x0d, 0xb8, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
pub const PD_LENGTH: u8 = 56;
pub fn local_address(a: Address) -> bool {
    lab::ALIASES.iter().any(|v| {
        let i = lab::interface(*v);
        a == Address::V4(i.v4) || a == Address::V6(i.v6)
    })
}
pub fn permitted_dns(a: Address) -> bool {
    a == Address::V4(SERVER4) || a == lab::GW4 || a == Address::V6(lab::v6(1, 2)) || a == lab::GW6
}
const LINKS: &[Mac] = &[ipv4::PEER_MAC, lab::GATEWAY_MAC, net_wire::BROADCAST, MCAST];
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Path {
    pub local: Address,
    pub remote: Address,
    pub mac: Mac,
    pub port: u16,
    pub server: u16,
}
impl Path {
    fn permis(self, tx: bool, local_mac: Mac, serveur4: [u8; 4], serveur6: [u8; 16]) -> bool {
        use Address::{V4, V6};
        let station = local_mac == ipv4::LOCAL_MAC;
        match (self.local, self.remote, self.port, self.server) {
            (V4(l), V4(r), 68, 67) if tx => {
                station
                    && ((r == [255; 4]
                        && self.mac == net_wire::BROADCAST
                        && (l == [0; 4] || local_address(V4(l))))
                        || (r == serveur4 && self.mac == ipv4::PEER_MAC && local_address(V4(l))))
            }
            (V4(l), V4(r), 68, 67) => {
                r == serveur4
                    && self.mac == ipv4::PEER_MAC
                    && ((l == [255; 4] && local_mac == net_wire::BROADCAST)
                        || (local_address(V4(l)) && station))
            }
            (V6(l), V6(r), 546, 547) => {
                station
                    && l == LL
                    && if tx {
                        r == MULTI6 && self.mac == MCAST
                    } else {
                        r == serveur6 && self.mac == ipv4::PEER_MAC
                    }
            }
            (l, r, p, 53) => {
                station
                    && DNS_PORTS.contains(&p)
                    && permitted_dns(r)
                    && lab::mac_for(r) == Some(self.mac)
                    && local_address(l)
            }
            _ => false,
        }
    }
    fn interface(self, mac: Mac) -> Interface<'static> {
        let mut i = Interface {
            mac,
            links: LINKS,
            ..net_wire::LAB
        };
        match self.local {
            Address::V4(a) => i.v4 = a,
            Address::V6(a) => i.v6 = a,
        }
        i
    }
    pub fn encode(self, data: &[u8], out: &mut [u8]) -> Option<usize> {
        self.encoder_serveur(data, out, SERVER4)
    }
    pub(super) fn encoder_serveur(
        self,
        data: &[u8],
        out: &mut [u8],
        serveur4: [u8; 4],
    ) -> Option<usize> {
        if !self.permis(true, ipv4::LOCAL_MAC, serveur4, SERVER_LL) {
            return None;
        }
        udp_wire::encode_via(
            &self.interface(ipv4::LOCAL_MAC),
            self.remote,
            self.mac,
            self.port,
            self.server,
            data,
            out,
            |_, _, _, _| true,
        )
    }
}
pub fn decode(frame: &[u8], tx: bool) -> Option<(Path, &[u8])> {
    decoder_serveur(frame, tx, SERVER4, SERVER_LL)
}
pub(super) fn decoder_serveur(
    frame: &[u8],
    tx: bool,
    serveur4: [u8; 4],
    serveur6: [u8; 16],
) -> Option<(Path, &[u8])> {
    if !(60..=1514).contains(&frame.len()) {
        return None;
    }
    let mac: Mac = frame[if tx { 6..12 } else { 0..6 }].try_into().ok()?;
    let local = match &frame[12..14] {
        [8, 0] => Address::V4(frame[if tx { 26..30 } else { 30..34 }].try_into().ok()?),
        [0x86, 0xdd] => Address::V6(frame[if tx { 22..38 } else { 38..54 }].try_into().ok()?),
        _ => return None,
    };
    let template = Path {
        local,
        remote: local,
        mac,
        port: 0,
        server: 0,
    };
    let d = udp_wire::decode_via(
        &template.interface(mac),
        frame,
        if tx { Direction::Tx } else { Direction::Rx },
        |remote, other, port, server| {
            Path {
                local,
                remote,
                mac: other,
                port,
                server,
            }
            .permis(tx, mac, serveur4, serveur6)
        },
    )?;
    Some((
        Path {
            local,
            remote: d.remote,
            mac: d.mac,
            port: d.local_port,
            server: d.remote_port,
        },
        d.bytes,
    ))
}
