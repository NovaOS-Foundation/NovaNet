#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Adapted from NovaDrivers e362d17a tools/test_assembly.py, MIT, NaviStorm.
"""Offline fault injection in disposable directories. Never mutate the supplied repositories."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
META = ROOT / "migration"
NAME = "novaOS/user/ethernet/config_app.rs"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
ENV.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
           GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0")


def git(repo, *args, data=None):
    return sp.check_output(["git", "-C", repo, *args], env=ENV, input=data, stderr=sp.PIPE)


def test(args, tmp):
    lock = json.loads((META / "source.lock.json").read_bytes())
    oid = json.loads((META / "inventory.json").read_bytes())[NAME]["blob"]
    seen = []
    out = tmp / "system"
    mark = tmp / "invoked"
    fake = tmp / "make"
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$WITNESS"\n')
    fake.chmod(0o700)
    env = dict(ENV, PATH=str(tmp) + os.pathsep + ENV["PATH"], WITNESS=str(mark))

    def case(name, reason=None, action="build", repo=ROOT, dest=out):
        mark.unlink(missing_ok=True)
        cmd = [sys.executable, "-IB", ROOT / "tools/assemble.py", action, dest, "--os", args.os,
               "--net", repo, "--shell", args.shell, "--drivers", args.drivers, "--kernel", args.kernel, "--arch", "x86_64", "--fs", args.fs, "--sdk", args.sdk, "--utils", args.utils]
        result = sp.run(cmd, env=env, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        if reason is None:
            ok = result.returncode == 0 and mark.exists() == (action == "build")
            if ok and mark.exists():
                ok = mark.read_text().splitlines() == ["-j8", "-C", str(dest / "novaOS"), "ARCH=x86_64", "kernel"]
        else:
            ok = result.returncode != 0 and reason in result.stdout and not mark.exists()
        if not ok:
            raise RuntimeError(name + "\n" + result.stdout[-1600:])
        if reason and action == "assemble" and dest != out:
            if any((dest / "components" / n).exists() for n in (".novanet.json", ".novacoreutils.json")):
                raise RuntimeError("failed assembly published a receipt")
        seen.append(dict(case=name, expected=reason or "accept", invoked_make=mark.exists()))

    # Fresh object database, no alternate or shared writable pack. Copy the exact tree
    # and commit but deliberately omit one blob even though NovaOS still contains it.
    partial = tmp / "partial"
    git(tmp, "init", "--quiet", "--template=", "-b", "main", partial)
    case("empty repository", "missing locked revision", "assemble", partial, tmp / "absent")
    rev = lock["projection"]
    names = {rev, lock["tree"]}
    for row in git(ROOT, "ls-tree", "-rt", rev).decode().splitlines():
        names.add(row.split()[2])
    names.remove(oid)
    pack = git(ROOT, "pack-objects", "--stdout", "--window=0", "--no-reuse-delta",
               data=("\n".join(sorted(names)) + "\n").encode())
    git(partial, "index-pack", "--stdin", data=pack)
    case("missing blob despite historical copy", oid, "assemble", partial, tmp / "missing")
    path = partial / ".git/objects" / oid[:2] / oid[2:]
    path.parent.mkdir(exist_ok=True)
    with path.open("xb") as stream:
        stream.write(zlib.compress(b"blob 3\0bad"))
    case("false loose blob", "net object", "assemble", partial, tmp / "corrupt")
    path.unlink()
    real = git(ROOT, "cat-file", "blob", oid)
    if git(partial, "hash-object", "-w", "--stdin", data=real).decode().strip() != oid:
        raise ValueError("fixture blob")
    # A Git object under the right name but with altered bytes must fail
    # before a checkout, receipt or compiler can be used.
    for ref, label in ((rev, "commit"), (lock["tree"], "tree")):
        bad = tmp / ("wrong-" + label)
        git(tmp, "init", "-q", "--template=", bad)
        # Rebuild a loose object store in isolation, replacing only this object.
        for key in sorted(names | {oid}):
            kind = git(ROOT, "cat-file", "-t", key).strip()
            raw = git(ROOT, "cat-file", kind.decode(), key)
            if key == ref:
                if label == "tree":
                    raw = raw.replace(b"novaOS\0", b"novaOX\0", 1)
                else:
                    raw += b"\n"
            encoded = kind + b" " + str(len(raw)).encode() + b"\0" + raw
            if (hashlib.sha1(encoded).hexdigest() != key) != (key == ref):
                raise ValueError("fixture must corrupt exactly one object")
            loose = bad / ".git/objects" / key[:2] / key[2:]
            loose.parent.mkdir(exist_ok=True)
            loose.write_bytes(zlib.compress(encoded))
        # Git may reject the corrupt commit during peeling, before our own rehash.
        reason = "graph hash"
        if label == "commit":
            probe = sp.run(["git", "-C", bad, "cat-file", "-e", rev + "^{commit}"],
                           env=ENV, capture_output=True)
            if probe.returncode:
                if ("hash mismatch " + rev).encode() not in probe.stderr:
                    raise ValueError("unexpected Git commit diagnostic")
                reason = "missing locked revision " + rev
        else:
            probe = sp.run(["git", "-C", bad, "ls-tree", "-rdz", ref], env=ENV, capture_output=True)
            if probe.returncode:
                reason = "hash mismatch " + ref
        case("false " + label, reason, "assemble", bad, tmp / ("reject-" + label))
    dirty = partial / NAME
    dirty.parent.mkdir(parents=True)
    dirty.write_bytes(b"not the Git object")
    case("dirty checkout ignored", action="assemble", repo=partial)
    if (out / NAME).read_bytes() != real:
        raise ValueError("checkout leak")
    case("occupied output", "occupied destination", "assemble")
    case("valid gate")
    case("missing repository", "No such file", repo=tmp / "missing-repo")
    case("wrong repository", "missing locked revision", repo=args.sdk)
    p = out / NAME
    p.write_bytes(real + b"\n")
    case("edited input", "net input")
    p.write_bytes(real)
    p.chmod(0o755)
    case("changed mode", "net input")
    p.chmod(0o644)
    copy = tmp / "copy"
    p.rename(copy)
    case("missing assembled file", NAME)
    p.symlink_to(copy)
    case("symlink", "linked path")
    p.unlink()
    p.hardlink_to(copy)
    case("hardlink", "unsafe type")
    p.unlink()
    copy.rename(p)
    extra = p.with_name("unexpected.rs")
    extra.touch()
    case("extra source", "mixed inventory")
    extra.unlink()
    shared = out / "components/shell/netctl_command.rs"
    old = shared.read_bytes()
    shared.write_bytes(b"")
    case("shared network parser modified", "system source inventory")
    shared.write_bytes(old)
    receipt = out / "components/.novanet.json"
    old = receipt.read_bytes()
    receipt.write_text("{}")
    case("wrong receipt", "invalid receipt")
    receipt.unlink()
    case("missing receipt", ".novanet.json")
    receipt.write_bytes(old)
    shadow = out / "components/vi/unexpected.rs"
    shadow.touch()
    case("extra system input", "system source inventory")
    shadow.unlink()
    for dependency in ("novaOS/kernel/build.rs", "novaOS/user/storage/runtime.rs",
                       "novaOS/user/ethernet/backend.rs", "components/novakernel.lock.json",
                       "components/.novacoreutils.sha256"):
        item = out / dependency
        raw = item.read_bytes()
        item.write_bytes(raw + b"X")
        reason = {"novaOS/user/ethernet/backend.rs": "net input",
                  "components/novakernel.lock.json": "NovaOS input"}.get(dependency, "system source inventory")
        case("altered " + dependency, reason)
        item.write_bytes(raw)
    old = (out / "components/.novacoreutils.json").read_bytes()
    (out / "components/.novacoreutils.json").unlink()
    case("missing system receipt", ".novacoreutils.json")
    (out / "components/.novacoreutils.json").write_bytes(old)
    folder = out / "novaOS/tests/ethernet_v1/extra"
    folder.mkdir()
    case("extra directory", "mixed inventory")
    folder.rmdir()
    backup = receipt.read_bytes()
    receipt.write_bytes(b'{"tree":"forged",' + backup[1:])
    case("duplicate JSON key", "duplicate JSON key")
    receipt.write_bytes(backup)
    for name, reason in (
        ("novaOS/LICENSE", "shared MIT notice"),
        ("novaOS/user/ethernet/tcp_app.rs", "mixed inventory"),
        ("novaOS/user/ethernet/adaptateur.rs", "mixed inventory"),
        ("novaOS/tests/ethernet_v1/retrait_dma.rs", "mixed inventory"),
        ("novaOS/tests/ethernet_v1/vecteurs.bin", "net input"),
        ("novaOS/tests/ethernet_v1/phase2b/acteur.rs", "mixed inventory"),
        ("components/.novacoreutils.json", "invalid receipt"),
    ):
        item = out / name
        raw = item.read_bytes()
        item.write_bytes(b"{}" if name.endswith(".json") else raw + b"X")
        case("altered " + name, reason)
        item.write_bytes(raw)
    renamed = p.with_name("Config_App.rs")
    p.rename(renamed)
    case("case mismatch", "mixed inventory" if p.exists() else NAME)
    renamed.rename(p)
    # Exercise the very same owner check used by inputs(), including ancestor
    # collisions on case-insensitive hosts. No alternate lock is trusted.
    import runpy
    check = runpy.run_path(str(ROOT / "tools/assemble.py"))["disjoint"]
    for path in (NAME, NAME.upper(), "novaOS/user", NAME + "/alias"):
        try:
            check({NAME}, {path})
        except ValueError as exc:
            if "overlapping authority" not in str(exc):
                raise
            seen.append(dict(case="ownership " + path, expected="overlapping authority", unit=True))
        else:
            raise AssertionError(path)
    case("restored gate")
    print(json.dumps(seen, indent=2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "os", "shell", "drivers", "kernel", "sdk", "fs", "utils"):
        cli.add_argument("--" + name, type=lambda s: Path(s).resolve(strict=True), required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(dir=args.work) as directory:
        test(args, Path(directory))
