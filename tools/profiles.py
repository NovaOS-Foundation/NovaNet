#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compile selected consumers offline. No guest is launched."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assemble as a

TARGETS = {"arm": "aarch64-unknown-none-softfloat", "q35": "x86_64-unknown-none"}


def gate(root, reference):
    a.require(root.resolve(strict=True) == root, "linked assembly")
    a.require(shutil.disk_usage(root).free >= 40 << 30, "disk reserve and build margin")
    lock = a.read(a.META / "source.lock.json", a.LOCK_SHA256)
    if reference:
        a.require(not os.path.lexists(root / a.RECEIPT), "not a reference")
        a.require(a.source_identity(root) == lock["assembled_inputs"], "reference inputs")
        a.require(a.digest(a.safe(root, a.SYSTEM)[0]) == lock["receipt_sha256"], "reference receipt")
        a.load_exporters(root).verify(root / "components")
    else:
        # The full source Git graph was checked at assembly. Recheck all installed
        # bytes, the exact system receipt and the separate projection attestation.
        a.require(a.source_identity(root) == lock["assembled_inputs"], "installed inputs")
        inv = a.read(a.META / "inventory.json", lock["inventory_sha256"])
        tree = a.listing(a.ROOT, lock["projection"], lock["tree"])
        a.require(tree == {n: (v["mode"], v["blob"]) for n, v in inv.items()}, "projection metadata")
        data = {n: a.git(a.ROOT, "cat-file", "blob", v["blob"]) for n, v in inv.items() if a.owned(n)}
        a.require(all(a.digest(b) == inv[n]["sha256"] for n, b in data.items()), "projection bytes")
        a.verify(root, (lock, inv, data, {}, set()))


def build(root, profile, reference):
    gate(root, reference)
    isa = "q35" if profile == "pci" else profile
    target = TARGETS[isa]
    features = "vtd-natif-q35" if profile == "pci" else "net-" + isa + "-lab,net-auto-lab"
    work = root / "novaOS"
    out = work / "build" / "net-proof" / profile
    out.mkdir(parents=True, exist_ok=False)
    env = dict(a.ENV, RUSTUP_TOOLCHAIN="stable", RUSTUP_AUTO_INSTALL="0",
               CARGO_TARGET_DIR=str(out), PATH=os.environ["PATH"])
    for key in ("NOVAOS_ETH3_CASE", "NOVAOS_TCP_ENTROPY", "NOVAOS_ETH3B_DETAIL"):
        env.pop(key, None)
    if profile != "pci":
        env["NOVAOS_ETH3_CASE"] = "auto-shell"
    if isa == "arm":
        env["NOVAOS_TCP_ENTROPY"] = "qemu-max-rndr"
    env["RUSTC"] = sp.check_output(["rustup", "which", "--toolchain", "stable", "rustc"],
                                   env=env, text=True).strip()
    cmd = ["rustup", "run", "stable", "cargo", "build", "--release", "--locked", "--offline",
           "--features", features, "--target", target]
    sp.run(cmd, cwd=work, env=env, check=True)
    return measure(work, out, target, profile, cmd, env, isa)


def measure(work, out, target, profile, cmd, env, isa):
    release = out / target / "release"
    folders = list((release / "build").glob("novaos-*/out"))
    a.require(len(folders) == 1, "unique kernel build directory")
    folder = folders[0]
    products = [release / "novaos"] + sorted(p for p in folder.iterdir()
                                            if p.suffix in (".elf", ".bin", ".rlib", ".o"))
    required = ({"82574-natif.elf", "82574-client.elf", "82574-service.elf", "82574-application_pci.elf"}
                if profile == "pci" else {"ethernet_client.bin", "ethernet_port.bin", "net_preparation.bin", "udp_app_a.bin", "udp_app_b.bin"})
    a.require(required <= {p.name for p in products}, "missing consumers")
    machine = 183 if isa == "arm" else 62
    for p in products:
        if p.suffix == ".elf" or p.name in required | {"novaos"}:
            b = p.read_bytes()[:20]
            a.require(b[:6] == b"\x7fELF\x02\x01" and int.from_bytes(b[18:20], "little") == machine, p.name)
    # Cargo records the Rust sources linked into the privileged image here.
    dep = (release / "novaos.d").read_text().split(":", 1)[1].split()
    linked = sorted({Path(os.path.normpath(work / p)).relative_to(work).as_posix()
                     for p in dep if "/user/ethernet/" in p})
    a.require(linked, "missing kernel network dependencies")
    return dict(target=target, command=cmd, kernel_network_inputs=linked,
                tools={k: sp.check_output(v, env=env, text=True).strip() for k, v in {
                    "rustc": [env["RUSTC"], "-vV"], "cargo": ["rustup", "run", "stable", "cargo", "-V"],
                    "clang": ["clang", "-dumpversion"]}.items()},
                products={p.name: a.digest(p.read_bytes()) for p in products})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("assembly", type=Path)
    cli.add_argument("profile", choices=["arm", "q35", "pci"])
    cli.add_argument("--reference", action="store_true")
    args = cli.parse_args()
    print(json.dumps(build(args.assembly.absolute(), args.profile, args.reference), sort_keys=True, indent=2))
