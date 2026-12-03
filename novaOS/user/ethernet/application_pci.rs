// SPDX-License-Identifier: MIT
//! Application témoin sans canal Ethernet ni bail matériel.
#![no_std]
#![no_main]
#[allow(dead_code)]
#[path = "../storage/runtime.rs"]
mod runtime;
use nova_system::udp::{self, Endpoint, Ip, Session};

fn verifier() -> runtime::Result<()> {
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
    Ok(())
}
#[unsafe(no_mangle)]
extern "C" fn run() -> ! {
    runtime::exit(verifier().err().unwrap_or(0))
}
