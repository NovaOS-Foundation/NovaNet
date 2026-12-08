#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run the existing Darwin protocol tests. The TCP peers use socketpair only."""
import argparse
import json
from pathlib import Path
import re
import shlex
import subprocess as sp
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import profiles
from assemble import ENV, digest, require


def check(root, arch, reference):
    profiles.gate(root, reference)
    src = root / "novaOS/tests/ethernet_v1"
    out = root / "novaOS/build/net-host" / arch
    out.mkdir(parents=True, exist_ok=False)

    def run(*cmd):
        return sp.check_output(list(map(str, cmd)), cwd=src, env=ENV, text=True, timeout=150)

    target = arch + "-apple-darwin"
    cpu = "arm64" if arch == "aarch64" else arch
    rustc = run("rustup", "which", "--toolchain", "stable", "rustc").strip()
    rust = [rustc, "--edition=2024", "-Copt-level=2", "--target", target]
    run(sys.executable, "-B", "vecteurs.py")
    products, tests = {}, {}

    def record(*names):
        for name in names:
            products[name] = digest((out / name).read_bytes())

    for name in ("lib", "ipv4", "socle", "udp_tests", "tcp_tests", "config_tests", "auto_tests"):
        cfg = ["--cfg", "ethernet_config", "--cfg", "ethernet_auto"] if name == "auto_tests" else []
        run(*rust, "--test", *cfg, src / (name + ".rs"), "-o", out / name)
        record(name)
        log = run(out / name, "--test-threads=1")
        passed = re.findall(r"^test (.+?) \.\.\. ok$", log, re.M)
        require(passed and f"test result: ok. {len(passed)} passed; 0 failed; 0 ignored" in log,
                "unexpected suite result " + name)
        tests[name] = sorted(passed)

    # Build the benchmark to verify the Rust/C boundary, without timing it.
    lib = out / "libethernet_v1.rlib"
    run(*rust, "--crate-name", "ethernet_v1", "--crate-type=rlib", src / "lib.rs", "-o", lib)
    run("xcrun", "clang", "-arch", cpu, "-O2", "-Wall", "-Wextra", "-Werror",
        "-c", src / "usage_darwin.c", "-o", out / "usage.o")
    run(*rust, src / "bench.rs", "--extern", f"ethernet_v1={lib}",
        "-C", "link-arg=" + str(out / "usage.o"), "-o", out / "transport")
    run(*rust, src / "tcp_host.rs", "-o", out / "rpc")
    rpc = run(sys.executable, "-B", "tcp_host.py", out / "rpc", out / "pcap")
    require("IPv4 active" in rpc and "IPv6 active" in rpc, "missing TCP peer")
    record(lib.name, "usage.o", "transport", "rpc")
    extra = {}
    if arch == "aarch64":
        def pkg(option):
            return run("pkg-config", option, "slirp").strip()
        run("clang", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I" + pkg("--variable=includedir"),
            *shlex.split(pkg("--cflags")), "-c", src / "tcp_slirp.c", "-o", out / "slirp.o")
        run(*rust, src / "tcp_interop.rs", "-C", "link-arg=" + str(out / "slirp.o"),
            *shlex.split(pkg("--libs")), "-o", out / "interop")
        log = run(out / "interop", out / "slirp.pcap")
        require("libslirp restricted IPv4" in log, "missing interoperability result")
        record("slirp.o", "interop")
        extra = dict(slirp=pkg("--modversion"), restricted_ipv4_retransmission=True)
    return dict(target=target, rustc=run(rustc, "-vV").strip(), clang=run("clang", "-dumpversion").strip(),
                corpus=digest((src / "vecteurs.bin").read_bytes()), tests=tests, products=products,
                socketpair_tcp=["IPv4", "IPv6"], benchmark="compiled only", **extra)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("assembly", type=Path)
    cli.add_argument("arch", choices=["aarch64", "x86_64"])
    cli.add_argument("--reference", action="store_true")
    args = cli.parse_args()
    print(json.dumps(check(args.assembly.absolute(), args.arch, args.reference), sort_keys=True, indent=2))
