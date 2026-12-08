#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read-only checks of a clean delivery, its projection and the historical SHA map."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
sys.path.insert(0, str(HERE))
import assemble as a
import verify_history
from assemble import require

E = HERE / "evidence"


def verify(args):
    root = a.ROOT
    manifest = HERE / "SHA256SUMS"
    paths = {}
    for line in manifest.read_text().splitlines():
        h, n = line.split("  ", 1)
        require(re.fullmatch("[0-9a-f]{64}", h) and n not in paths, "manifest entry")
        paths[n] = h
    names = set(a.git(root, "ls-tree", "-r", "--name-only", "-z", "HEAD").decode().split("\0")[:-1])
    require(all(line.startswith(b"100644 blob ") for line in
                a.git(root, "ls-tree", "-r", "HEAD").splitlines()), "tracked modes")
    require(names == set(paths) | {"migration/SHA256SUMS"}, "manifest coverage")
    for n in names:
        data, mode = a.safe(root, n)
        require(mode == "100644" and a.git(root, "show", "HEAD:" + n) == data, n)
        if n in paths:
            require(a.digest(data) == paths[n], n)
    args.net = root
    lock, inv, objects, _, _ = a.inputs(args)
    require(a.digest((HERE / "history.json").read_bytes()) == lock["mapping_sha256"], "history")
    require(a.read(HERE / "system-receipt.json", lock["receipt_sha256"]) == lock["assembly"], "system")
    require(a.read(E / "overlay.json") == a.receipts(lock)[1], "overlay")
    require(len(objects) == 71 and sum(map(len, objects.values())) == 588815, "approved size")
    for n, row in inv.items():
        data, mode = a.safe(root, n)
        require(mode == row["mode"] and a.digest(data) == row["sha256"], n)
        require(a.git(args.os, "show", lock["revision"] + ":" + n) == data, "source " + n)
    verify_history.verify(args.os)
    mixed = a.read(HERE / "mixed.json", lock["mixed_sha256"])
    owners = a.read(E / "boundary.json")["mixed_owners"]
    require({d + "/" + n for d, group in mixed.items() for n, r in group.items()
             if not r.get("directory")} == owners.keys(), "mixed closure")
    require({n for n, owner in owners.items() if owner == "NovaNet"} == objects.keys(), "authority")
    missing = a.read(E / "origin.json")
    require(missing["inputs"] == lock["assembled_inputs"] and missing["base"] == lock["revision"]
            and missing["projection"] == lock["projection"]
            and sorted(inv[n]["blob"] for n in objects) == missing["missing"], "excluded objects")
    cases = a.read(E / "negative.json")
    require(len(set(c["case"] for c in cases)) == len(cases) == 41, "case coverage")
    require(sum(c["expected"] == "accept" for c in cases) == 3, "positive gates")
    require(sum(c.get("unit", False) for c in cases) == 4, "overlap checks")
    require(all(not c.get("invoked_make") for c in cases if c["expected"] != "accept"), "early refusal")
    data = a.read(E / "comparison.json")
    require(data["inputs"] == lock["assembled_inputs"] and data["system"] == lock["receipt_sha256"]
            and data["overlay"] == a.receipts(lock)[1] and data["base"] == lock["revision"]
            and data["projection"] == lock["projection"], "comparison scope")
    fresh = data["fresh_byte_pairs"]
    require({k: len(v["products"]) for k, v in fresh.items()} ==
            dict(arm=49, q35=51, pci=49, aarch64=13, x86_64=11), "product counts")
    for arch in ("aarch64", "x86_64"):
        require(sum(map(len, fresh[arch]["tests"].values())) == 82, "Darwin tests")
    require(sum(v["reused"] for v in data["ordinary_reused_only"].values()) == 116, "reuse count")
    require(len(data["readers_rebuilt_against_previous"]) == 4, "network readers")
    print(json.dumps(dict(manifest=a.digest(manifest.read_bytes()), entries=len(paths),
                          owners=Counter(owners.values()), projection=lock["projection"]), sort_keys=True))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("os", type=lambda p: Path(p).resolve(strict=True))
    verify(cli.parse_args())
