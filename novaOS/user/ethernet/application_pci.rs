// SPDX-License-Identifier: MIT
//! Application témoin sans canal Ethernet ni bail matériel.
#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../storage/runtime.rs"]
mod runtime;
use nova_system::udp::{self, Endpoint, Ip, Session};

fn signal(i: usize, attendu: &[u8]) -> runtime::Result<()> {
    // Limite d'un appel IPC. Borner aussi l'attente totale du banc.
    let mut budget = 5;
    let m = loop {
        match runtime::receive_for(runtime::config(i), 15000) {
            Err(runtime::TIMED_OUT) if budget > 1 => budget -= 1,
            r => break r?,
        }
    };
    if m.kind != 1 || m.tag != 1 || &m.payload[..m.len as usize] != attendu {
        return Err(runtime::REFUSED);
    }
    Ok(())
}

fn flux(serveur: bool) -> runtime::Result<()> {
    use nova_system::tcp::{self, Endpoint, Ip};
    signal(5, b"TCP")?;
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
    signal(5, b"EXPIRED")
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
