// SPDX-License-Identifier: MIT
//! Application témoin sans canal Ethernet ni bail matériel.
#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../storage/runtime.rs"]
mod runtime;
use nova_system::udp::{self, Endpoint, Ip, Session};

fn signal(i: usize, attendu: &[u8]) -> runtime::Result<bool> {
    // Limite d'un appel IPC. Borner aussi l'attente totale du banc.
    let mut budget = 5;
    let m = loop {
        match runtime::receive_for(runtime::config(i), 15000) {
            Err(runtime::TIMED_OUT) if budget > 1 => budget -= 1,
            r => break r?,
        }
    };
    let etendu = attendu == b"TCP" && &m.payload[..m.len as usize] == b"TCP+";
    if m.kind != 1 || m.tag != 1 || (!etendu && &m.payload[..m.len as usize] != attendu) {
        return Err(runtime::REFUSED);
    }
    Ok(etendu)
}

// Le banc attend quatre fins de flux. Les longueurs, le contenu et le
// découpage des octets entrants sont inconnus de cette application Ring 3.
fn servir(
    api: &mut nova_system::tcp::Session,
    racine: nova_system::tcp::Socket,
    pair: nova_system::tcp::Ip,
) -> runtime::Result<()> {
    use nova_system::tcp::*;
    struct Enfant {
        socket: Socket,
        b: [u8; 64],
        debut: usize,
        fin: usize,
        ferme: bool,
    }
    let mut enfants: [Option<Enfant>; 2] = [None, None];
    let mut termines = 0;
    let mut simultanes = false;
    for _ in 0..30000 {
        if enfants.iter().all(Option::is_none) {
            if termines == 4 {
                return if simultanes { Ok(()) } else { Err(REFUSED) };
            }
            match api.wait(racine, ACCEPTABLE, 5000) {
                Ok(ACCEPTABLE) => (),
                Err(TIMED_OUT) => continue,
                _ => return Err(REFUSED),
            }
        }
        if let Some(place) = enfants.iter_mut().find(|v| v.is_none()) {
            match api.accept(racine) {
                Ok((socket, e)) if e.ip == pair && (43100..=43102).contains(&e.port) => {
                    *place = Some(Enfant {
                        socket,
                        b: [0; 64],
                        debut: 0,
                        fin: 0,
                        ferme: false,
                    });
                }
                Err(WOULD_BLOCK) => (),
                _ => return Err(DENIED),
            }
        }
        simultanes |= enfants.iter().all(Option::is_some);
        for place in &mut enfants {
            let Some(c) = place else { continue };
            if c.ferme {
                match api.wait(c.socket, TERMINAL, 0) {
                    Ok(TERMINAL) => {
                        api.close(c.socket)?;
                        *place = None;
                        termines += 1;
                    }
                    Err(WOULD_BLOCK) => (),
                    _ => return Err(REFUSED),
                }
                continue;
            }
            if c.debut == c.fin {
                match api.recv(c.socket, &mut c.b) {
                    Ok(0) => {
                        api.shutdown(c.socket)?;
                        c.ferme = true;
                        continue;
                    }
                    Ok(n) => {
                        c.debut = 0;
                        c.fin = n;
                    }
                    Err(WOULD_BLOCK) => continue,
                    Err(e) => return Err(e),
                }
            }
            match api.send(c.socket, &c.b[c.debut..c.fin]) {
                Ok(n) => c.debut += n,
                Err(WOULD_BLOCK) => (),
                Err(e) => return Err(e),
            }
        }
    }
    Err(TIMED_OUT)
}

fn flux(serveur: bool) -> runtime::Result<()> {
    use nova_system::tcp::{self, Endpoint, Ip};
    let etendu = signal(5, b"TCP")?;
    let mut api = tcp::Session::new(runtime::config(4), runtime::config(5));
    let ip = |n| {
        if serveur {
            Ip::V6([32, 1, 13, 184, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, n])
        } else {
            Ip::V4([192, 0, 2, n])
        }
    };
    let racine = api.socket(tcp::RX | tcp::TX)?;
    api.bind(
        racine,
        Endpoint {
            ip: ip(1),
            port: 42102,
        },
    )?;
    let pair = Endpoint {
        ip: ip(2),
        port: 43100,
    };
    // Vérifier le quota sans écraser le premier handle.
    if api.socket(tcp::RX | tcp::TX) != Err(tcp::LIMIT) {
        return Err(runtime::REFUSED);
    }
    if serveur {
        api.listen(racine)?;
        if etendu {
            servir(&mut api, racine, pair.ip)?;
            api.close(racine)?;
            return signal(5, b"EXPIRED").map(|_| ());
        }
    }
    for session in 0..if serveur { 2 } else { 1 } {
        let s = if serveur {
            // Après la première fermeture le tuple reste indisponible
            // pendant 120 s. Le même écouteur doit survivre aux délais.
            let mut delais = 0;
            loop {
                match api.wait(racine, tcp::ACCEPTABLE, 5000) {
                    Ok(tcp::ACCEPTABLE) => break,
                    Err(tcp::TIMED_OUT) if delais < 12 => delais += 1,
                    _ => return Err(runtime::REFUSED),
                }
            }
            if session == 1 && delais == 0 {
                return Err(runtime::REFUSED);
            }
            let (s, p) = api.accept(racine)?;
            if p != pair {
                return Err(runtime::DENIED);
            }
            s
        } else {
            api.connect(racine, pair)?;
            api.wait(racine, tcp::WRITABLE, 5000)?;
            racine
        };
        for i in 0..96u8 {
            let attendu = [if serveur {
                i.wrapping_add(96 + session * 32)
            } else {
                i
            }; 48];
            let mut b = [0; 48];
            if !serveur && api.send(s, &attendu)? != 48 {
                return Err(runtime::REFUSED);
            }
            let mut n = 0;
            while n < b.len() {
                api.wait(s, tcp::READABLE, 5000)?;
                let k = api.recv(s, &mut b[n..])?;
                if k == 0 {
                    return Err(runtime::REFUSED);
                }
                n += k;
            }
            if b != attendu {
                return Err(runtime::REFUSED);
            }
            if serveur && api.send(s, &b)? != 48 {
                return Err(runtime::REFUSED);
            }
        }
        api.wait(s, tcp::READABLE, 5000)?;
        if api.recv(s, &mut [0; 1])? != 0 {
            return Err(runtime::REFUSED);
        }
        if !serveur && api.status(s)?.retransmissions == 0 {
            return Err(runtime::REFUSED);
        }
        api.shutdown(s)?;
        if api.wait(s, tcp::TERMINAL, 5000)? != tcp::TERMINAL {
            return Err(runtime::REFUSED);
        }
        api.close(s)?;
    }
    if serveur {
        api.close(racine)?;
    }
    signal(5, b"EXPIRED").map(|_| ())
}

fn verifier() -> runtime::Result<()> {
    if runtime::config(3) == 1 {
        return flux(true);
    }
    signal(2, b"BOUND")?;
    let mut api = Session::new(runtime::config(1), runtime::config(2));
    for v6 in [false, true] {
        let ip = |n| {
            if v6 {
                Ip::V6([32, 1, 13, 184, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, n])
            } else {
                Ip::V4([192, 0, 2, n])
            }
        };
        let s = api.create(udp::RX | udp::TX)?;
        api.bind(
            s,
            Endpoint {
                ip: ip(1),
                port: 42001,
            },
        )?;
        let pair = Endpoint {
            ip: ip(2),
            port: 43000,
        };
        let data = if v6 {
            b"NovaOS socket IPv6"
        } else {
            b"NovaOS socket IPv4"
        };
        if api.send_to(
            s,
            Endpoint {
                port: 43001,
                ..pair
            },
            data,
        ) != Err(udp::DENIED)
        {
            return Err(runtime::REFUSED);
        }
        api.send_to(s, pair, data)?;
        let mut b = [0; 64];
        let (src, n) = api.recv_from(s, &mut b, 0)?;
        if src != pair || &b[..n] != data {
            return Err(runtime::REFUSED);
        }
        if v6 { api.revoke(s)? } else { api.close(s)? }
    }
    flux(false)
}
#[unsafe(no_mangle)]
extern "C" fn run() -> ! {
    runtime::exit(verifier().err().unwrap_or(0))
}
