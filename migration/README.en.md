# NovaNet · Extraction 07A

**Decision for review.** Accept the source projection and its history within the differential scope below. System builds still require NovaOS and six providers. The integrator retains its copies and pins throughout 07A. No physical exchange was qualified.

[Français](README.md) · [Offline replay](replay.md) · [Checksums](SHA256SUMS)

## Ownership and provenance

The [NovaOS baseline](https://github.com/NaviStorm/NovaOS/commit/18148241348f8cff5bb464efe467b39a5eb64349) has tree `7c72a0944730d5439e28d39ea763243e3f61475c`. Projection `ca9b8dbff198fa36f43909d765cb23721d60a3f6` has tree `66937db89e8987caac97486e5c9c59c7c471bd73`. Delivery commits add tooling, reports and evidence. Private GitHub links require repository access.

The [71 imports](inventory.json) occupy 588,815 bytes at their original paths with Git mode 100644. The [approved proposal](approved.json) retains its audit status label. Its SHA-256 is `5f4b4f2f476a404d0d06a88caa0a9b559252af694e750a0914c18e622c0e5b37`. Serialize as UTF-8 of `json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"`. The [MIT notice](../novaOS/LICENSE) is distribution entry 72. NovaSDK already supplies identical bytes in the system.

The [graph](evidence/boundary.json) assigns all 128 files in the two mixed directories and lists 247 static indications, including 42 sibling candidates. These span multiple configurations. Observed compiler dependencies appear separately in the [comparison](evidence/comparison.json).

| Owner | Scope and dependencies |
|---|---|
| NovaNet | 41 files under `novaOS/user/ethernet` cover services, credit-based port, channels, protocols, configuration, clients and private PCI exchanges. 30 under `novaOS/tests/ethernet_v1` cover the internal contract, corpus, host tests and eleven specialised peers or trace readers. |
| NovaSDK and NovaShell | SDK retains public contracts, runtime, seven test files and four user entries. Under `ethernet_config`, SDK `tcp_app` loads `config_app`, which uses the Shell parser and SDK client. The 82574 profile of `client` also uses `netctl_command` on the echo path. SDK retains `config_observer`, `udp_app` and `udp_app_b`. |
| NovaDrivers and NovaKernel | Drivers retains `adaptateur.rs`, preparation, VirtIO and PCI drivers. These consume backend, channel and filter modules. Privileged `net_trames/v1` and `port_82574` include network sources. The broker, DMA, IRQ, enforcement and builder remain in Kernel. |
| NovaOS | 45 harness files remain in the integrator. Under `cfg(test)`, `lib.rs` loads `retrait_dma.rs`, which reads Kernel. `pair_tcp.expected_retained` needs `cycle_vie.pages_retenues`. NovaOS retains `pair_auto`, `config_console`, policies, captures and campaigns. No transfer of authentication or storage. |

These cross-references require composition before compilation. No provider must be built to discover the next revision. The [33 architecture pages](https://github.com/NaviStorm/NovaOS/tree/18148241348f8cff5bb464efe467b39a5eb64349/novaOS/docs/architecture-ethernet) remain split between eight SDK projections and 25 NovaOS pages. The graph records their distinct objects. Public status, representations, capabilities and P9 are unchanged.

## History and recovery

The [SHA map](history.json) covers all 653 commits reachable from the baseline. For the selected paths, 24 commits retain relevant parents, authors, committers, dates, declared encodings and messages. Another 597 retain an already represented state and 32 predate the scope. Original signatures remain attached to historical objects. The [checker](verify_history.py) compares every selected tree and ancestry.

The [T6 merge](https://github.com/NaviStorm/NovaOS/commit/b9ed8b2a646170c4ba0fe87ce963ebf12e2d37b4) retains the second projected parent `8f61b64ca2e6b7bab6d17e9bd62c1ba30866259b`, already a descendant of the first projected parent `1d0debfd29da165911ad27976148364e157afef7`. Its retained tree is `dce5e0bb43750f02d579107d11caf1a78d9d96ec`. No artificial parent or unrelated transaction changes were imported.

The [independent restore before projection](evidence/conservation.json) recovered the encrypted chain including ten additional commits and 109 additional objects into a separate store without alternates. Checks covered 126 recorded refs, ten recovery states, 1,141 commits including 86 private ones, 27,892 objects, the index and 72 exact paths. Strict Git checks passed. Automatic session refs and build caches are outside the inventory. Private states remain unpublished. The final bundle restore receipt and delivery SHA are recorded separately after commit to avoid self-reference.

For rollback, rebuild the pinned historical baseline. There is no NovaOS removal to undo. To recover the provider, decrypt the verified bundle outside any checkout, check its hash, restore into a fresh directory and follow the [replay checks](replay.md). Never overwrite a personal tree.

## Differential evidence

Both passes used the same absolute build path, compilers, options and source bytes. Additional builds covered network modules missing from ordinary builds or selected by configuration. See the [named comparisons](evidence/comparison.json), [registry](evidence/registry.txt), [negative controls](evidence/negative.json) and [export without historical objects](evidence/origin.json).

| Check | Result and scope |
|---|---|
| Assembly | All 8,180 compared entries agree including modes and hashes. The fixture lacks all 71 historical blobs. The projection supplies the imports. The binary corpus is preserved. |
| Provenance | 34 end-to-end refusals, four overlap unit refusals and three positive controls. A Make stand-in checks forwarding of `-j8` and rejection before invocation. Cases include missing or forged objects, revision, tree, paths, modes, links, neighbours, missing or extra entries, occupied output and receipts. |
| Fresh builds | 173 byte-identical pairs. ARM auto-shell 49, x86 Q35 auto-shell 51, x86 PCI 49, Darwin ARM 13 and Darwin x86 11. Counts are per-profile outputs, including kernels, libraries, objects and data. Recorded kernel dependencies cover 7, 7 and 9 network modules respectively. No guest boot. |
| Reader witnesses | Four ELF and SDK library pairs rebuilt on the projection match eight 06B hashes. Dependency lists confirm 51 client and 29 configuration entries per ISA. Compile only. |
| Host | Seven suites and 82 passing tests per tree and Darwin ISA, 328 passes total. Native ARM64 and x86_64 under Rosetta. Corpus checked, IPv4 and IPv6 TCP over local socket pairs with trace replay. Restricted IPv4 libslirp 4.9.8 interoperability on ARM only. Rust/C benchmark compiled without timing. |
| ABI | Nine registry and five record checks passed. Private index with 862 paths, 48 selectors, 257 functions, 17 domains and 12 FR/EN pairs. |
| Reused | 57 ordinary ARM products and 59 x86 products including witnesses. Dependency maps, unchanged profile options, pinned caches, tools, hashes and reference path support reuse. None of these 116 results represents a fresh execution. |

Two measurement issues were resolved. The first ARM collector expected the wrong ELF suffix. The outputs use `.bin`. The collector now checks the actual names, ELF magic, class, byte order and machine for these witnesses. It reread the same outputs after the failed collection. The initial reuse check rejected Apple Git 2.54.0 versus Git 2.56.1. A separate export under the historical version yielded the same inputs and receipts. The strict version check still applies to that second verification.

## Limits and proposed next step

The [external tool](../tools/assemble.py) pins the baseline and [six locks](source.lock.json). It excludes the copies at export, inserts NovaNet after Kernel and before Shell then Drivers, checks [both complete directories](mixed.json) and binds the [attestation](evidence/overlay.json) to the [system receipt](system-receipt.json). Only the verified pair applies here. Local checksums are unsigned. Trust requires a reviewed revision, trusted local tools and a single writer in private storage. Discard incomplete destinations after interruption. Raw invocations and historical recipes require their own context.

Hashes depend on build paths. Two SDK 0.2.0 ELFs remain unreproduced. Historical 5U rustfmt, Homebrew libc++ and out-of-profile SIGTRAP reservations remain. `documentation_catalogue` historically fails compilation with E0061, tests unexecuted. `vi_memoire` is compile-only. Seven probes and `stream_display` remain outside ordinary coverage. Campaign peers, unexercised variants, throughput, actual isolation and hardware have no new qualification. No QEMU, physical traffic, A8 activation or work on R2, utilities, `33bfa7c6` or EXEC_TICKET.

**07B for review.** Add a seventh integrator lock pinning the delivery commit, its tree and this projection. Extend mixed directory, shared receipt, private index and pre-tool checks. Preserve paths, SDK notice and neighbouring owners. Inventory raw and suspended recipes before any separate removal. Keep the 07A tool for historical proof to avoid a cycle with its fixed baseline.
