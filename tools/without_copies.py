#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build a disposable base object store without any of the forty shell blobs."""
import argparse
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import assemble as a


def prove(source, fixture, output, providers):
    lock = a.read(a.META / "source.lock.json", a.LOCK_SHA256)
    inventory = a.read(a.META / "inventory.json", lock["inventory_sha256"])
    omitted = {v["blob"] for n, v in inventory.items() if a.owned(n)}
    rev = lock["revision"]
    rows = a.listing(source, rev, lock["source_tree"])
    keep = {rev, lock["source_tree"]}
    for raw in a.git(source, "ls-tree", "-rtz", rev).split(b"\0"):
        if raw:
            spec, path = raw.split(b"\t", 1)
            if path.decode() not in inventory or not a.owned(path.decode()):
                keep.add(spec.split()[2].decode())
    a.require(len(omitted) == 71 and not omitted & keep, "aliased blob")
    fixture.mkdir(mode=0o700)
    a.git(fixture, "init", "-q", "--template=", "-b", "main")
    with tempfile.TemporaryFile(dir=fixture.parent) as stream:
        sp.run(["git", "-C", source, "pack-objects", "--stdout", "--window=0", "--no-reuse-delta"],
               input=("\n".join(sorted(keep)) + "\n").encode(), stdout=stream, env=a.ENV, check=True)
        stream.seek(0)
        sp.run(["git", "-C", fixture, "index-pack", "--stdin"], stdin=stream, stdout=sp.DEVNULL,
               env=a.ENV, check=True)
    a.require(not (fixture / ".git/objects/info/alternates").exists(), "unexpected alternate")
    a.require(a.listing(fixture, rev, lock["source_tree"]) == rows, "tree metadata")
    response = sp.check_output(["git", "-C", fixture, "cat-file", "--batch-check"],
                               input=("\n".join(sorted(omitted)) + "\n").encode(), env=a.ENV)
    a.require(response.decode().splitlines() == [oid + " missing" for oid in sorted(omitted)], "fallback")
    sp.run([sys.executable, "-IB", a.ROOT / "tools/assemble.py", "assemble", output,
            "--os", fixture, *providers], env=a.ENV, stdout=sp.DEVNULL, check=True)
    print(json.dumps(dict(base=rev, missing=sorted(omitted), projection=lock["projection"],
                          inputs=a.source_identity(output)), indent=2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "fixture", "output"):
        cli.add_argument(name, type=Path)
    flags = ("shell", "drivers", "kernel", "sdk", "fs", "utils")
    for flag in flags:
        cli.add_argument("--" + flag, type=Path, required=True)
    args = cli.parse_args()
    prove(args.source, args.fixture, args.output, [v for k in flags for v in ("--" + k, getattr(args, k))])
