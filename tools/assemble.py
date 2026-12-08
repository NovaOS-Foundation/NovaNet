#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Adapted from NovaShell b9e283e8 tools/assemble.py, MIT, NaviStorm.
"""Offline qualification overlay. The reviewed tool and lock are the trust anchor."""
import argparse
import hashlib
import types
import io
import json
import os
from pathlib import Path
import stat
import subprocess as sp
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
META = ROOT / "migration"
LOCK_SHA256 = "3d91f8f0a7a76ddf5752416ac3c8736c31d62b8ae3d093a827da2d8d358d25ca"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
ENV.update(GIT_ALLOW_PROTOCOL="", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
           GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0",
           GIT_TERMINAL_PROMPT="0", CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0",
           PYTHONDONTWRITEBYTECODE="1")
RECEIPT = "components/.novanet.json"
SYSTEM = "components/.novacoreutils.json"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique(items):
    result = dict(items)
    require(len(result) == len(items), "duplicate JSON key")
    return result


def read(path, expected=None):
    require(path.resolve(strict=True) == path and path.is_file(), f"unsafe file {path}")
    raw = path.read_bytes()
    require(expected is None or digest(raw) == expected, f"digest mismatch {path.name}")
    return json.loads(raw, object_pairs_hook=unique)


def git(repo, *args):
    return sp.check_output(["git", "-C", repo, *args], env=ENV)


def verify_graph(repo, commit, tree):
    # Rehash the commit and every directory object, including intermediate trees.
    names = [commit, tree]
    for entry in git(repo, "ls-tree", "-rdz", tree).split(b"\0"):
        if entry:
            names.append(entry.split(b"\t", 1)[0].split()[2].decode())
    data = io.BytesIO(sp.check_output(["git", "-C", repo, "cat-file", "--batch"],
                                     input=("\n".join(names) + "\n").encode(), env=ENV))
    for index, name in enumerate(names):
        oid, kind, size = data.readline().split()
        require(kind == (b"tree" if index else b"commit") and oid.decode() == name, "graph type")
        raw = data.read(int(size))
        require(len(raw) == int(size) and data.read(1) == b"\n", "short Git object")
        require(hashlib.sha1(kind + b" " + size + b"\0" + raw).hexdigest() == name, "graph hash")
        if not index:
            require(raw.startswith(b"tree " + tree.encode() + b"\n"), "commit root")
    require(not data.read(), "trailing Git data")


def listing(repo, commit, tree):
    require(git(repo, "rev-parse", "--show-prefix") == b"\n", "use repository root")
    require(sp.run(["git", "-C", repo, "cat-file", "-e", commit + "^{commit}"],
                   env=ENV, stderr=sp.DEVNULL).returncode == 0,
            f"missing locked revision {commit}")
    verify_graph(repo, commit, tree)
    require(git(repo, "cat-file", "-t", commit) == b"commit\n", "expected commit")
    require(git(repo, "rev-parse", commit + "^{tree}").decode().strip() == tree, "wrong tree")
    rows = {}
    for entry in git(repo, "ls-tree", "-rz", commit).split(b"\0"):
        if not entry:
            continue
        spec, name = entry.decode().split("\t", 1)
        mode, kind, oid = spec.split()
        require(kind == "blob" and mode in ("100644", "100755"), name)
        require(all(p not in ("", ".", "..", ".git") for p in name.split("/")), name)
        require(name not in rows, "duplicate Git path")
        rows[name] = (mode, oid)
    return rows


def owned(name):
    # Applied only to members of the exact reviewed projection.
    return name != "novaOS/LICENSE"


def safe(root, name):
    p = root / name
    require(p.resolve() == p, f"linked path {name}")
    st = p.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, f"unsafe type {name}")
    require(not st.st_mode & 0o7000, f"special bits {name}")
    execute = st.st_mode & 0o111
    require(execute in (0, 0o111), f"partial executable mode {name}")
    return p.read_bytes(), "100755" if execute else "100644"


def check_os(root, expected):
    for name, spec in expected.items():
        data, mode = safe(root, name)
        oid = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        require((mode, oid) == spec, f"NovaOS input {name}")


def load_exporters(root):
    # Do not let a neighbouring package, extension or bytecode cache shadow a checked exporter.
    for name in ("projection_source", "integrator_source", "novashell_source", "novadrivers_source", "novafs_source", "novasdk_source", "novakernel_source", "novacoreutils"):
        path = root / "components" / (name + ".py")
        module = types.ModuleType(name)
        module.__file__ = str(path)
        sys.modules[name] = module
        exec(compile(path.read_bytes(), str(path), "exec"), vars(module))
    return sys.modules["novacoreutils"]


def disjoint(objects, external):
    names = [name.casefold() for name in (*objects, *external)]
    taken = set(names)
    require(len(names) == len(taken) and
            not any(str(parent) in taken for name in names for parent in Path(name).parents),
            "overlapping authority")


def inputs(args):
    lock = read(META / "source.lock.json", LOCK_SHA256)
    inventory = read(META / "inventory.json", lock["inventory_sha256"])
    approved = read(META / "approved.json", lock["approved_sha256"])
    require(set(approved["imports"]) == {n for n in inventory if owned(n)}, "approved imports")
    require(set(approved["notice"]) == {"novaOS/LICENSE"}, "approved notice")
    for name, row in (approved["imports"] | approved["notice"]).items():
        require(all(inventory[name][k] == row[k] for k in ("blob", "bytes", "mode", "sha256")),
                "approved metadata " + name)
    source = listing(args.os, lock["revision"], lock["source_tree"])
    projection = listing(args.net, lock["projection"], lock["tree"])
    require(not any(n.startswith(("novaOS/build/", "novaOS/target/")) for n in source),
            "tracked build output")
    require(projection.keys() == inventory.keys(), "unexpected projection paths")
    require(read(META / "scope.json", lock["scope_sha256"]) == sorted(projection), "scope")
    require("novaOS/LICENSE" in projection, "missing notice")
    objects = {}
    for name, row in inventory.items():
        require(source[name] == projection[name] == (row["mode"], row["blob"]), name)
        require(row["role"] == ("net" if owned(name) else "notice"), name)
        data = git(args.net, "cat-file", "blob", row["blob"])
        require(len(data) == row["bytes"] and digest(data) == row["sha256"], f"net object {name}")
        if owned(name):
            objects[name] = data
    external = set()
    for component in ("novasdk", "novakernel", "novadrivers", "novashell"):
        name = "components/" + component + ".lock.json"
        raw = git(args.os, "show", lock["revision"] + ":" + name)
        require(digest(raw) == lock["locks"][name], name)
        paths = json.loads(raw)["files"].keys()
        require(not external.intersection(paths), "overlapping imports")
        external.update(paths)
    disjoint(objects, external | {"components/coreutils", "components/cut", "novaFS"})
    require("novaOS/LICENSE" in external, "missing shared notice")
    require(not any(n.startswith(("components/coreutils/", "components/cut/", "novaFS/"))
                    for n in source), "unexpected legacy source")
    excluded = set(objects) | external
    retained = {n: v for n, v in source.items() if n not in excluded}
    return lock, inventory, objects, retained, excluded


def check_net(root, inventory, objects):
    for name, expected in objects.items():
        data, mode = safe(root, name)
        require(mode == inventory[name]["mode"] and data == expected, f"net input {name}")
    notice = inventory["novaOS/LICENSE"]
    data, mode = safe(root, "novaOS/LICENSE")
    require(mode == notice["mode"] and digest(data) == notice["sha256"], "shared MIT notice")
    lock = read(META / "source.lock.json", LOCK_SHA256)
    mixed = read(META / "mixed.json", lock["mixed_sha256"])
    require(set(mixed) == {"novaOS/user/ethernet", "novaOS/tests/ethernet_v1"}, "mixed scope")
    for folder, expected in mixed.items():
        here = root
        for part in Path(folder).parts:
            require(part in {p.name for p in here.iterdir()}, "mixed path spelling")
            here = here / part
        parent = root / folder
        actual = {}
        for path in parent.rglob("*"):
            rel = path.relative_to(parent).as_posix()
            require(not path.is_symlink(), "linked mixed path")
            if path.is_dir():
                actual[rel] = {"directory": True}
            else:
                data, mode = safe(root, folder + "/" + rel)
                actual[rel] = dict(mode=mode, sha256=digest(data))
        require(actual == expected, "mixed inventory " + folder)


def inputs_tree(root):
    def fail(error):
        raise error

    rows = {}
    for here, dirs, files in os.walk(root, onerror=fail):
        directory = Path(here)
        for name in list(dirs):
            path = directory / name
            require(not path.is_symlink(), f"linked directory {path}")
            if path.relative_to(root).as_posix() in ("novaOS/target", "novaOS/build"):
                dirs.remove(name)
        for name in files:
            path = directory / name
            rel = path.relative_to(root).as_posix()
            if rel in ("components/.novanet.json", "components/.novacoreutils.json"):
                continue
            data, mode = safe(root, rel)
            rows[rel] = [mode, digest(data)]
    return rows


def source_identity(root):
    rows = inputs_tree(root)
    encoded = json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
    return dict(files=len(rows), sha256=digest(encoded))


def receipts(lock):
    return (lock["assembly"], dict(projection=lock["projection"], tree=lock["tree"],
                                   lock_sha256=LOCK_SHA256, inventory_sha256=lock["inventory_sha256"],
                                   assembled_inputs=lock["assembled_inputs"],
                                   system_sha256=lock["receipt_sha256"],
                                   mixed_sha256=lock["mixed_sha256"]))


def verify(root, state, pending=None):
    lock, inventory, objects, retained, _ = state
    proof = pending if pending is not None else root / RECEIPT
    for path in (root / SYSTEM, proof):
        require(safe(path.parent, path.name)[1] == "100644", "receipt mode")
    require((read(root / SYSTEM), read(proof)) == receipts(lock), "invalid receipt")
    require(safe(proof.parent, proof.name)[0] == (json.dumps(receipts(lock)[1], sort_keys=True) + "\n").encode(), "receipt bytes")
    check_net(root, inventory, objects)
    check_os(root, retained)
    for name, expected in lock["locks"].items():
        require(digest(safe(root, name)[0]) == expected, name)
    require(digest(safe(root, SYSTEM)[0]) == lock["receipt_sha256"], "system receipt bytes")
    require(source_identity(root) == lock["assembled_inputs"], "system source inventory")
    nc = load_exporters(root)
    nc.verify(root / "components")
    return nc


def write_new(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.write("\n")


def export_system(repo, stage, lock, retained, excluded):
    # Load only the pinned exporter before NovaOS is materialised. Its object
    # list and attribute checks exclude all projected files at the outset.
    name = "components/integrator_source.py"
    source = git(repo, "show", lock["revision"] + ":" + name)
    oid = hashlib.sha1(b"blob " + str(len(source)).encode() + b"\0" + source).hexdigest()
    require(retained[name] == ("100644", oid), "integrator exporter")
    module = types.ModuleType("integrator_source")
    exec(compile(source, name, "exec"), vars(module))
    def reader(repo, *args, **kwargs):
        return sp.check_output(["git", "-C", repo, *args], env=ENV, **kwargs)
    module.export(repo, lock["revision"], stage, excluded, reader, ENV)


def assemble(args, state):
    lock, inventory, objects, retained, _ = state
    out = args.output
    require(not out.exists() and not out.is_symlink(), "occupied destination")
    require(out.parent.resolve(strict=True) == out.parent, "linked destination parent")
    require(all(not out.is_relative_to(p) for p in (args.os, args.net, args.shell, args.drivers, args.kernel, args.sdk, args.fs, args.utils)),
            "use a fresh directory outside repositories")
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp) / "tree"
        stage.mkdir()
        export_system(args.os, stage, lock, retained, state[4])
        check_os(stage, retained)
        nc = load_exporters(stage)
        nc.sdk.export(args.sdk, stage, nc.sdk.pin(), nc.git)
        nc.kernel.export(args.kernel, stage, nc.kernel.pin(), nc.git)
        nc.fs.export(args.fs, stage, nc.fs.pin(), nc.git)
        nc.export(args.utils, stage / "components", "coreutils", nc.pins()["coreutils"])
        for name, data in objects.items():
            dest = stage / name
            require(dest.resolve() == dest, name)
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as stream:
                stream.write(data)
            dest.chmod(int(inventory[name]["mode"], 8) & 0o777)
        require(len(objects) == 71, "import count")
        nc.shell.export(args.shell, stage, nc.shell.pin(), nc.git)
        nc.drivers.export(args.drivers, stage, nc.drivers.pin(), nc.git)
        system, net = receipts(lock)
        original = META / "system-receipt.json"
        require(read(original, lock["receipt_sha256"]) == system, "reference receipt")
        raw = original.read_bytes()
        with (stage / SYSTEM).open("xb") as f:
            f.write(raw)
        with (stage / SYSTEM).with_suffix(".sha256").open("xb") as f:
            f.write(nc.receipt_digest(raw))
        write_new(stage / RECEIPT, net)
        verify(stage, state)
        # Keep both receipts private until the complete tree is installed.
        for name in (SYSTEM, RECEIPT):
            (stage / name).rename(Path(tmp) / Path(name).name)
        for child in list(stage.iterdir()):
            require(not os.path.lexists(out / child.name), "occupied output entry")
            child.rename(out / child.name)
        system = out / SYSTEM
        pending = Path(tmp) / Path(RECEIPT).name
        staged_system = Path(tmp) / system.name
        os.link(staged_system, system)
        staged_system.unlink()
        try:
            require(not os.path.lexists(out / RECEIPT), "occupied attestation")
            verify(out, state, pending)
            os.link(pending, out / RECEIPT)
        except BaseException:
            system.unlink()
            raise


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("action", choices=("assemble", "check", "build"))
    cli.add_argument("output", type=lambda p: Path(p).absolute())
    for name in ("os", "net", "shell", "drivers", "kernel", "sdk", "fs", "utils"):
        cli.add_argument("--" + name, type=lambda p: Path(p).resolve(strict=True),
                         required=name == "os", default=ROOT if name == "net" else None)
    cli.add_argument("--arch", choices=("aarch64", "x86_64"))
    args = cli.parse_args()
    try:
        require(not any(ENV.get(k) for k in ("MAKEFILES", "MAKEFLAGS", "GNUMAKEFLAGS")),
                "unset inherited make overrides")
        require(args.output.resolve() == args.output, "linked output")
        state = inputs(args)
        if args.action == "assemble":
            require(all((args.shell, args.drivers, args.kernel, args.sdk, args.fs, args.utils)), "supply Shell, Drivers, Kernel, SDK, FS and utilities repositories")
            assemble(args, state)
        else:
            verify(args.output, state)
            if args.action == "build":
                require(args.arch, "supply --arch")
                sp.run(["make", "-j8", "-C", args.output / "novaOS", "ARCH=" + args.arch, "kernel"],
                       env=ENV, check=True)
        print(args.action, state[0]["projection"], len(state[2]))
    except (OSError, KeyError, ValueError, sp.CalledProcessError) as error:
        cli.error(str(error))


if __name__ == "__main__":
    main()
