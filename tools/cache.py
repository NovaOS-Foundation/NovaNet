#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Inventory both Cargo locks and locally available crates for an offline replay."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import tomllib


def inventory(root):
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    crates, locks = {}, {}
    for name in ("components/Cargo.lock", "novaOS/Cargo.lock"):
        data = (root / name).read_bytes()
        locks[name] = hashlib.sha256(data).hexdigest()
        for row in tomllib.loads(data.decode())["package"]:
            if "source" not in row:
                continue
            archive = row["name"] + "-" + row["version"] + ".crate"
            checksum = row["checksum"]
            if (row["source"] != "registry+https://github.com/rust-lang/crates.io-index"
                    or crates.setdefault(archive, checksum) != checksum
                    or not any(hashlib.sha256(p.read_bytes()).hexdigest() == checksum
                               for p in cache.glob("*/" + archive))):
                raise ValueError(archive)
    return dict(locks=locks, crates=crates)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("assembly", type=Path)
    print(json.dumps(inventory(cli.parse_args().assembly), indent=2, sort_keys=True))
