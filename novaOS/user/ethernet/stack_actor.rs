//! Parcours utilisateur du banc à deux voisins. L'autorité du port conserve les crédits.
use super::*;
use net_stack::{Action, Slot, Stack};
use net_wire::{Address, LAB};

const CACHE_BUDGET: usize = 1024;
const REQUEST_BUDGET: usize = 512;
const PAYLOAD: &[u8] = b"NovaOS dual stack";
fn destination(index: usize) -> Address {
    let host = 2 + (index / 2) as u8;
    if index % 2 == 0 {
        Address::V4([192, 0, 2, host])
    } else {
        let mut v6 = LAB.v6;
        v6[15] = host;
        Address::V6(v6)
    }
}
fn time() -> Result<u64> {
    value(call(CLOCK_UTC, 0, 0, 0))
}

impl Client {
    pub(super) fn publier_reseau(&mut self, ticket: &mut u64, trame: &[u8]) -> Result<()> {
        *ticket = ticket.checked_add(1).ok_or(LIMIT)?;
        mark(58, 1);
        let ack = self.soumettre_trame(*ticket, trame)?;
        mark(58, 0);
        require(ack.payload[6] == 1)?;
        if cfg(11) != 6 || *ticket != cfg(19) {
            self.confirmer_tx(*ticket)?;
        }
        Ok(())
    }
    pub(super) fn dual_stack(&mut self) -> Result<()> {
        let mut slots = [Slot::Empty; CACHE_BUDGET / core::mem::size_of::<Slot>()];
        let mut requests =
            [None; REQUEST_BUDGET / core::mem::size_of::<Option<net_stack::Request>>()];
        for (i, n) in [
            slots.len(),
            core::mem::size_of_val(&slots),
            requests.len(),
            core::mem::size_of_val(&requests),
            core::mem::size_of::<Stack>(),
        ]
        .into_iter()
        .enumerate()
        {
            mark(73 + i, n as u64);
        }
        let mut net = Stack::open(LAB, &mut slots, &mut requests).ok_or(REFUSED)?;
        let mut out = [0; FRAME];
        let mut ticket = 0;
        let mut target = 0;
        let mut seq = 1u16;
        let mut invalid = 0;
        let mut unmatched = 0;
        let mut matched = 0;
        let mut answered = 0;
        let mut issue = true;
        for _ in 0..10000 {
            if issue {
                let action =
                    net.request(destination(target), 0x4e56, seq, PAYLOAD, time()?, &mut out);
                let Action::Send(n) = action else {
                    return Err(REFUSED);
                };
                if ticket == 0 {
                    // Même un acteur admis ne peut ni élargir le profil ni changer la source.
                    for at in [6, 12] {
                        out[at] ^= 1;
                        let denied = self.soumettre_trame(1, &out[..n])?;
                        require(denied.payload[6] == 3 && denied.payload[32] == 1)?;
                        out[at] ^= 1;
                    }
                }
                self.publier_reseau(&mut ticket, &out[..n])?;
                issue = false;
                if cfg(11) == 6 && ticket == cfg(19) {
                    net.close();
                    let q = self.ctrl(wire::QUERY, 0, &ticket.to_le_bytes())?;
                    require(q.len == 44 && q.payload[34] == 5)?;
                    let denied = self.ctrl(wire::RX, 0, &[])?;
                    require(denied.payload[6] == 3 && denied.payload[32] == 8)?;
                    let denied = self.soumettre_trame(ticket + 1, &out[..n])?;
                    require(denied.payload[6] == 3 && denied.payload[32] == 8)?;
                    require(
                        net.request(destination(0), 0, 1, PAYLOAD, time()?, &mut out)
                            == Action::Closed,
                    )?;
                    return self.fermer_port();
                }
            }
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
                match net.receive(lot.trame(i), time()?, &mut out) {
                    Action::Invalid => invalid += 1,
                    Action::Unmatched => unmatched += 1,
                    Action::Send(n) => self.publier_reseau(&mut ticket, &out[..n])?,
                    Action::Answer(n) => {
                        self.publier_reseau(&mut ticket, &out[..n])?;
                        answered += 1;
                    }
                    Action::Resolved(a) => {
                        require(a == destination(target))?;
                        issue = true;
                    }
                    Action::Matched(addr, id, reply_seq) => {
                        require(addr == destination(target) && id == 0x4e56 && reply_seq == seq)?;
                        matched += 1;
                        seq += 1;
                        if matched % 2 == 0 {
                            target += 1;
                        }
                        issue = true;
                    }
                    _ => return Err(REFUSED),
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
            if target == 4 {
                net.close();
                for (i, count) in [invalid, unmatched, matched, answered]
                    .into_iter()
                    .enumerate()
                {
                    mark(65 + i, count);
                }
                return self.fermer_port();
            }
        }
        net.close();
        Err(TIMED_OUT)
    }
}
