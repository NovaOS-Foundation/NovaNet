#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare two sequential builds, then check the applicability of ordinary evidence."""
import argparse
import filecmp
import json
from pathlib import Path
import subprocess as sp
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assemble as a
import cache
import profiles
from assemble import require

SHELL = "b9e283e801f67ebc536d7ae235f768375cd03da3"
PREFIX = "components/raccordement/novashell/"


def product_files(root, profile, row):
    build = root / "novaOS/build"
    if profile in ("aarch64", "x86_64"):
        return {name: build / "net-host" / profile / name for name in row["products"]}
    release = build / "net-proof" / profile / row["target"] / "release"
    folder, = (release / "build").glob("novaos-*/out")
    files = {f.name: f for f in folder.iterdir() if f.suffix in (".elf", ".bin", ".rlib", ".o")}
    files["novaos"] = release / "novaos"
    require(set(files) == row["products"].keys(), profile)
    return files


def ordinary(args, tree, lock):
    evidence = {}

    def record(repo, rev, path):
        data = a.git(repo, "show", rev + ":" + path)
        evidence[rev + ":" + path] = a.digest(data)
        return json.loads(data, object_pairs_hook=a.unique)

    base = lock["revision"]
    first = record(args.shell, SHELL, "migration/evidence/comparison.json")
    second = record(args.os, base, PREFIX + "evidence/comparison.json")
    third = record(args.os, base, PREFIX + "retrait/evidence/comparison.json")
    crates = record(args.shell, SHELL, "migration/evidence/cache.json")
    require(crates == cache.inventory(args.assembly), "offline crates")
    versions = {name: sp.check_output(cmd, env=a.ENV, text=True).strip() for name, cmd in (
        ("rustc", ["rustup", "run", "stable", "rustc", "-Vv"]),
        ("cargo", ["rustup", "run", "stable", "cargo", "-V"]),
        ("git", ["git", "--version"]), ("make", ["make", "--version"]),
        ("clang_registry", ["/usr/bin/clang", "--version"]))}
    versions["clang_registry"] = versions["clang_registry"].splitlines()[0]
    # Ordinary products are reused only after a second export with the historical Git.
    # Require the actual assembly and both receipts under that tool too.
    a.verify(args.reexport, a.inputs(args))
    require(a.inputs_tree(args.reexport) == tree, "historical Git export")
    require(versions == first["versions"] == second["versions"] == third["tools"], "toolchain")
    targets = {}
    for isa, row in first["targets"].items():
        middle, last = second["targets"][isa], third["targets"][isa]
        deps = row["direct_and_transitive"]
        for path, pair in deps.items():
            require(tree[path] == pair, path)
        require(len(deps) == last["closure"], isa)
        require(row["products"] == middle["products"], isa)
        require(row["nova_cli_rlib"] == middle["nova_cli_rlib"], isa)
        require(row["vi_memoire_darwin"] == middle["vi_memoire_compile_only"] == last["vi_compile_only"], isa)
        require(row["products"]["novaos"] == last["kernel"], isa)
        require(len(row["products"]) + 2 == middle["matches"] == last["reused"], isa)
        targets[isa] = dict(reused=last["reused"], closure=deps, products=row["products"],
                            nova_cli_rlib=row["nova_cli_rlib"], vi_compile_only=last["vi_compile_only"])
    require(sum(v["reused"] for v in targets.values()) == 116, "ordinary comparison")
    readers = record(args.os, base, PREFIX + "evidence/network.json")
    require(readers == a.read(args.logs / "readers.log") and len(readers) == 4, "network witnesses")
    for key, row in readers.items():
        name = key.split("/")[1]
        folder = args.assembly / "novaOS/build/shell-readers" / key
        for label, fn in (("elf", name + ".elf"), ("sdk", "libnova_system.rlib")):
            require(a.digest((folder / fn).read_bytes()) == row[label], key)
        for path, h in row["inputs"].items():
            require(tree[path][1] == h, path)
        require("components/shell/netctl_command.rs" in row["inputs"], key)
        require("novaOS/user/ethernet/" + name + ".rs" in row["inputs"], key)
        if name == "config_app":
            require("novaOS/user/ethernet/tcp_app.rs" in row["inputs"], key)
    return dict(records=evidence, tools=versions, ordinary_reused_only=targets,
                readers_rebuilt_against_previous=readers)


def compare(args):
    old, new = args.reference, args.assembly
    require(old != new, "distinct builds")
    profiles.gate(old, True)
    state = a.inputs(args)
    a.verify(new, state)
    lock = state[0]
    tree = a.inputs_tree(new)
    require(a.inputs_tree(old) == tree, "different assembly")
    require((old / a.SYSTEM).read_bytes() == (new / a.SYSTEM).read_bytes(), "system receipt")
    results = {}
    for profile in ("arm", "q35", "pci", "aarch64", "x86_64"):
        ref = a.read(args.logs / ("ref-" + profile + ".log"))
        row = a.read(args.logs / ("new-" + profile + ".log"))
        require(ref == row, profile)
        before, after = (product_files(root, profile, row) for root in (old, new))
        for name, digest in row["products"].items():
            require(filecmp.cmp(before[name], after[name], shallow=False), name)
            require(a.digest(after[name].read_bytes()) == digest, name)
        results[profile] = row
    return dict(base=lock["revision"], projection=lock["projection"], inputs=a.source_identity(new),
                system=a.digest((new / a.SYSTEM).read_bytes()), overlay=a.read(new / a.RECEIPT),
                fresh_byte_pairs=results, **ordinary(args, tree, lock))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("os", "shell", "reference", "assembly", "logs", "reexport"):
        cli.add_argument(name, type=lambda s: Path(s).resolve(strict=True))
    args = cli.parse_args()
    args.net = a.ROOT
    print(json.dumps(compare(args), sort_keys=True, indent=2))
