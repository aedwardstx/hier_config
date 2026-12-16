# `hier_config` v4 vs. Batfish - Performance & Memory Benchmarks

This document records the empirical latency, throughput, CPU instruction retirement, and OS kernel memory footprint comparing the **current iteration of `hier_config` v4** against **Batfish (`v2026.08.27` JVM)** on identical hardware.

*Generated procedurally via `uv run --no-sync python scripts/refresh_benchmarks.py`.*

---

## 1. Executive Summary

| Benchmark Dimension | `hier_config` v4 (Current) | Batfish (`v2026.08.27` JVM) | Advantage |
| :--- | :--- | :--- | :--- |
| **45-Scenario Common Suite (Wall Time, p50)** | **`83.51 ms`** Rust / **`71.36 ms`** PyO3 | `32,616 - 38,721 ms` | **`311x - 543x` faster** |
| **45-Scenario Common Suite (Memory)** | **`20.84 MiB`** XNU peak / **`25.17 MiB`** RSS | `850 - 4,849 MiB` RSS | **`33.8x - 192.6x` smaller** |
| **500-Device Dual-Stack Suite (Warm p50)** | **`0.357 s`** Rust (`21/21` pass) / **`0.589 s`** PyO3 | `37.49 s` (`73.20 s` all 19) | **`105.0x - 205.1x` faster** |
| **500-Device Unconstrained `* -> *` Reachability** | **`6.4 ms`** Rust / **`20.2 ms`** PyO3 | `850.0 ms` | **`42.1x - 132.8x` faster** |
| **500-Device Peak Memory (Max RSS)** | **`131.7 MiB`** (`6` iters) | `11.38 GiB` (`16.80 GiB` XNU peak) | **`88.5x - 138.2x` smaller** |
| **Heavy Enterprise Policy (`32k` ACL Lines)** | **`25.2 ms`** total / **`8.5 ms`** (`3.76M lines/s`) | `4,583.6 ms` total / `274.0 ms` | **`181.9x` total / `32.2x` FLR** |
| **100% Safe Rust Core Analysis** | `#![forbid(unsafe_code)]` across `ir`, `codecs`, `topology`, `dataplane`, `questions` | JVM (managed heap + JNI Z3) | PASS |

---

## 2. Testbed & Common Capability Suite Scope

### Hardware & Toolchain

- **Host OS**: macOS (Apple Silicon, Darwin `arm64`, 32 GiB RAM; OS kernel accounting via `/usr/bin/time -l`)
- **Rust Toolchain**: `rustc` / `cargo --release --locked` (MSRV `1.98`, workspace release profile)
- **Python Toolchain**: CPython 3.12 (`uv` locked environment, `maturin develop --release --locked`)
- **Batfish Baseline**: Official `allinone-bundle.jar` (`v2026.08.27`) and matching `pybatfish` executed natively on macOS `arm64` OpenJDK (no Docker Linux VM overhead)
- **Memory Accounting & Production Exercise**: OS kernel `maximum resident set size` (`ru_maxrss`, bytes on Darwin) and XNU `peak memory footprint` (`phys_footprint` high-water mark, bytes) collected out-of-process with zero `unsafe` allocator hooks. Every scale benchmark runs eager `Dataplane::from_snapshot()` (converging all IPv4 + IPv6 RIBs and compiling all per-VRF IPv4 + IPv6 FIB tries up front), eagerly BDD-compiles and evaluates all ACLs (`filterLineReachability` + `testFilters`), exercises both IPv4 and IPv6 forwarding (`traceroute`, `traceroute_v6`, `reachability`, `reachability_v6`, `detectLoops`, `multipathConsistency`), and actively materializes rows from `RoutesQuestion`'s zero-unpack `TableStorage::LazySegmented` backing (`routes_spine01` full row iteration + sampled segment row decodes across `routes_all`). Only legacy unpacked compatibility maps (`dp.ribs()`, `dp.bgp_ribs()`) remain lazy `OnceLock` views because all native queries operate directly on `PackedVrfRib` / `PackedBgpTable` / `VrfFib`.

### Common Capability Suite (45 Upstream Batfish Scenarios)

`crates/hier_config_batfish_compat/examples/bench_common_suite.rs` executes every scenario in the common Batfish parity suite against `BATFISH_CORPUS_DIR`:

- **45** verified parity scenarios (**11** `tests/basic/commands/*` scripts, **17** Tier 1 testrigs, **17** Tier 2 testrigs)
- **42** unique multi-device network snapshots
- **169** vendor & Linux device configurations + **13** host JSON definitions (**197** total snapshot files)
- **201** network analysis queries per pass in Rust (`2,425` materialized answer rows) / **168** core queries per pass (`routes`, `layer3Edges`, `filterLineReachability`, `reachability`) in Python `PyO3` and `pybatfish`.

---

## 3. Common 45-Scenario Suite: `hier_config` v4 vs. Batfish

| Metric (`/usr/bin/time -l`) | `hier_config` v4 (Rust `--release`, 201 q) | `hier_config` v4 (Python `PyO3`, 168 q) | Batfish JVM (`-Xmx512m` tight floor) | Batfish JVM (Official `wrapper.sh` flags) | Batfish JVM (Default Ergonomics) | Ratio (`hier_config` Rust / PyO3 vs. Batfish) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| **Wall Time (Warm p50 / JIT)** | **`83.51 ms`** | **`71.36 ms`** | `36,665.0 ms` *(cold)* | `36,292.3 ms` *(cold)* | `32,616.4 ms` *(warm JIT)* | **`390x - 439x` faster** (PyO3: **`457x - 514x`**) |
| **Wall Time (Cold Pass)** | **`119.69 ms`** | **`78.84 ms`** | `36,665.0 ms` | `36,292.3 ms` | `38,720.6 ms` | **`303x - 323x` faster** |
| **Total CPU (`user + sys`)** | **`0.11 s`** | **`0.40 s`** | `56.84 s` | `54.81 s` | `66.78 s` *(2 passes)* | **`498x - 517x` less CPU** |
| **Instructions Retired** | **`1.10B`** | **`3.05B`** | `550.2B` | `558.6B` | `589.4B` *(2 passes)* | **`500x - 508x` fewer** |
| **Max RSS (`ru_maxrss`)** | **`25.17 MiB`** | **`57.08 MiB`** | `850.00 MiB` *(+`91 MiB` client)* | `1,779.62 MiB` *(+`91 MiB` client)* | `4,849.02 MiB` *(+`91 MiB` client)* | **`33.8x - 192.6x` less** |
| **XNU Peak Footprint** | **`20.84 MiB`** | **`42.13 MiB`** | `826.39 MiB` | `1,756.49 MiB` | `4,827.69 MiB` | **`39.7x - 231.7x` smaller** |

*Per-stage `hier_config` v4 Rust warm p50 breakdown (20 iterations, 169 devices):* `parse_and_lower = 26.98 ms`, `topology_synthesis = 0.32 ms`, `dataplane_control_plane_rib_fib = 8.15 ms`, `questions_traceroute_symbolic_bdd = 20.98 ms`, `end_to_end_cached = 83.51 ms` (`502.9 snapshots/s`, `2,406.9 queries/s`), `end_to_end_uncached = 121.67 ms`.

---

## 4. Multi-Scale Apples-to-Apples Benchmarks (`50 -> 5,000` Devices & Heavy Policy)

All multi-scale benchmarks were executed on identical Apple Silicon hardware (32 GiB RAM) under `/usr/bin/time -l`. `hier_config` runs the dual-stack IPv4 + IPv6 topology (`571,137` installed IPv4 + IPv6 RIB routes and `6,057` IPv6 FIB entries at 500 devices, exercising both IPv4 and IPv6 `traceroute`/`reachability` and lazy `RoutesQuestion` row materialization) alongside Batfish's IPv4 baseline (`567,636` routes at 500 devices). Batfish runs were capped at `-Xmx16g` and `500` devices to protect the 32 GiB host (at 500 devices, Batfish's XNU peak footprint reached `16.80 GiB`).

### 4.1 Multi-Scale Curve (`50 -> 200 -> 500 -> 1,000 -> 2,500 -> 5,000` Devices, 21 Dual-Stack Stages)

| Scale (Devices / Routes) | Engine | Cold Wall (all 21 stages) | Warm p50 Wall | Pure Convergence (`dataplane`) | `* -> *` (`reachability_any_dst`) | `differentialReachability` (Fork) | Instructions Retired | Max RSS / XNU Peak |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 dev / 6.7k routes** | **`hier_config` Rust** | **`0.0190 s`** | - | **`6.9 ms`** | **`0.8 ms`** | **`1.4 ms`** *(CoW)* | **`0.35B`** | **`25.0 MiB / 19.0 MiB`** |
| **50 dev / 6.4k routes** | **Batfish JVM** *(3 iters)* | `7.99 s` | `3.92 s` | `268.9 ms` *(warm)* | `210.0 ms` | `579.1 ms` *(fork, warm)* | `298.1B` *(3 iters)* | `5.14 / 5.12 GiB` |
| **200 dev / 93.9k routes** | **`hier_config` Rust** | **`0.0801 s`** | - | **`37.6 ms`** | **`2.2 ms`** | **`2.1 ms`** *(CoW)* | **`1.53B`** | **`40.7 MiB / 34.7 MiB`** |
| **200 dev / 92.7k routes** | **Batfish JVM** *(2 iters)* | `17.49 s` | `14.21 s` | `839.7 ms` *(warm)* | `420.0 ms` | `2.38 s` *(fork, warm)* | `967.2B` *(2 iters)* | `10.05 / 13.56 GiB` |
| **500 dev / 571.1k routes** | **`hier_config` Rust** *(6 iters)* | **`0.3621 s`** | **`0.3569 s`** | **`176.6 ms`** *(warm)* | **`6.4 ms`** | **`4.4 ms`** *(CoW, warm)* | **`40.0B`** *(6 iters)* | **`131.7 / 124.5 MiB`** |
| **500 dev / 571.1k routes** | **`hier_config` PyO3** *(6 iters)* | **`0.6025 s`** | **`0.5891 s`** | **`161.9 ms`** *(warm)* | **`20.2 ms`** | **`164.1 ms`** *(CoW, warm)* | - | **`281.0 MiB`** |
| **500 dev / 567.6k routes** | **Batfish JVM** *(2 iters)* | `63.38 s` | `73.20 s` | `4.14 - 5.21 s` | `850.0 ms` | `9.61 - 11.72 s` *(fork)* | `2,917.7B` *(2 iters)* | `11.38 / 16.80 GiB` |
| **500 dev (Native Single-JVM)** | **Batfish `-snapshotdir`** *(6 core q, 0 Python/pandas)* | `14.32 s` *(zip = `0.58 s`)* | - | - | - | - | `450.5B` | `9.98 / 13.45 GiB` |
| **1,000 dev / 2.26M routes** | **`hier_config` Rust** | **`1.2774 s`** | - | **`615.5 ms`** | **`16.2 ms`** | **`8.4 ms`** *(CoW)* | **`24.43B`** | **`155.8 MiB / 129.6 MiB`** |
| **2,500 dev / 14.09M routes** | **`hier_config` Rust** | **`7.4916 s`** | - | **`3.912 s`** | **`47.1 ms`** | **`21.0 ms`** *(CoW)* | **`143.28B`** | **`335.4 MiB / 308.1 MiB`** |
| **5,000 dev / 56.27M routes** | **`hier_config` Rust** | **`29.1056 s`** | - | **`15.802 s`** | **`136.2 ms`** | **`39.6 ms`** *(CoW)* | **`548.14B`** | **`569.3 MiB / 562.8 MiB`** |

### 4.2 Heavy Enterprise Policy Workload (20 Devices, 32,000 ACL Lines, Nested Object-Groups, 17-Clause BGP Route-Maps, 6 Iterations)

| Metric (6 iters: 1 cold + 5 warm p50) | `hier_config` v4 (Rust) | `hier_config` v4 (`PyO3`) | Batfish `v2026.08.27` (JVM) | Warm Ratio (Rust vs. Batfish) |
| :--- | ---: | ---: | ---: | :--- |
| **Cold Total** | **`0.0282 s`** | **`0.0571 s`** | `8.4068 s` | **`298.1x` faster** |
| **Warm p50 Total** | **`0.0252 s`** | **`0.0534 s`** | `4.5836 s` | **`181.9x` faster** |
| `load` / `init_snapshot` *(warm)* | **`0.0054 s`** | **`0.0331 s`** *(serial Py)* | `3.1776 s` | **`588.4x` faster** |
| `dataplane_converge` *(warm)* | **`0.0019 s`** | **`0.0000 s`** | `0.1152 s` | **`60.6x` faster** |
| `filterLineReachability` *(32k ACL lines, warm)* | **`0.0085 s`** | **`0.0088 s`** | `0.2740 s` | **`32.2x` faster** |
| `testFilters` *(32k ACL lines, warm)* | **`0.0007 s`** | **`0.0007 s`** | `0.0980 s` | **`140.0x` faster** |
| `reachability` *(warm)* | **`0.0000 s`** | **`0.0000 s`** | `0.1840 s` | **`>1,000x` faster** |
| `searchRoutePolicies` *(Minesweeper, warm)* | **`0.0000 s`** | **`0.0000 s`** | `0.1124 s` | **`>1,000x` faster** |
| `compareRoutePolicies` *(Minesweeper, warm)* | **`0.0000 s`** | **`0.0000 s`** | `0.1206 s` | **`>1,000x` faster** |
| `multipathConsistency` *(warm)* | **`0.0001 s`** | **`0.0003 s`** | `0.2678 s` | **`2,678x` faster** |
| **Max RSS / XNU Peak (6 iters)** | **`75.2 / 69.9 MiB`** | **`85.6 MiB`** | `1,779.6 / 1,756.5 MiB` *(+`90 MiB` client)* | **`23.7x` less RSS** |

### 4.3 Large-Scale Network Archetypes (`hier_config` v4 Rust)

| Network Archetype | Installed RIB Routes | Security / Policy Scale | Cold Total | Convergence (`dataplane`) | `filterLineReachability` | Steady Route RAM | Max RSS / XNU Peak |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| **Enterprise WAN + Firewalls** (`500` dev: `8` EOS cores, `246` FortiOS FWs, `246` IOS-XE branches; `30%` unique per-site policies, DNAT VIPs, HSRP, mixed IPv4/IPv6 prefixes) | `131,984` | `98,400` ACL lines + `9,840` FW rules + `246` DNATs | **`0.344 s`** | **`0.028 s`** | **`247.8 ms`** | `0.4 MiB` (`2.9 B`) | **`69.0 / 63.7 MiB`** |
| **Service Provider Backbone** (`500` dev: `8` EOS iBGP RRs, `32` IOS-XR P cores, `460` EOS EVPN PEs; `1,840` VRFs; IS-IS + iBGP + EVPN) | `3,708` | `1,840` EVPN L3VNIs + 8-RR BGP route-maps | **`0.411 s`** | **`0.375 s`** | **`0.0 ms`** | `0.4 MiB` (`116.2 B`) | **`393.4 / 388.5 MiB`** |
| **Hyperscaler Clos** (`5,000` dev: `32` EOS spines, `1,232` NX-OS leaves, `2,463` IOS branches, `1,273` Junos edges) | `56,270,305` | `88,844` ACL lines | **`29.11 s`** | **`15.80 s`** | **`6.0 ms`** | `17.1 MiB` (`0.3 B`) | **`569.3 / 562.8 MiB`** |

---

## 5. Route, FIB, ACL & Extreme-Scale Memory / Throughput Tracking vs. Batfish

### 5.1 Per-Route Memory & Convergence Scaling (RIB + BGP Loc-RIB/Multipath + LPM FIB + Snapshot)

| Scale Point | Installed RIB Routes | `hier_config` Max RSS | `hier_config` Bytes / Route (All-In RSS) | `hier_config` Steady-State Route RAM (`B/route`) | Batfish JVM Max RSS | Batfish Bytes / Route (All-In RSS) | `hier_config` Convergence Throughput | Batfish Convergence Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 devices** | `6,665` | `25.03 MiB` | **`3,938 B`** *(base-dominated)* | `0.1 MiB` (`21.7 B`) | `5,263 MiB` | `883,053 B` | **`0.97M routes/s`** (`6.9 ms`) | `23.8k routes/s` (`268.9 ms`) |
| **200 devices** | `93,929` | `40.72 MiB` | **`455 B`** | `0.6 MiB` (`6.8 B`) | `10,291 MiB` | `116,445 B` | **`2.50M routes/s`** (`37.6 ms`) | `110.4k routes/s` (`839.7 ms`) |
| **500 devices** | `571,137` | `131.70 MiB` *(6 iters)* | `242 B` | `1.7 MiB` (`3.2 B`) | `11,653 MiB` | `21,532 B` | **`3.23M routes/s`** (`176.6 ms`) | `137.1k routes/s` (`4.14 s`) |
| **1,000 devices** | `2,263,297` | `155.81 MiB` | **`72 B`** | `4.3 MiB` (`2.0 B`) | OOM (`>16 GiB`) | - | **`3.68M routes/s`** (`615.5 ms`) | - |
| **2,500 devices** | `14,085,925` | `335.38 MiB` | **`25 B`** | `11.7 MiB` (`0.9 B`) | OOM (`>16 GiB`) | - | **`3.60M routes/s`** (`3.912 s`) | - |
| **5,000 devices** | `56,270,305` | `569.28 MiB` | **`11 B`** | `17.1 MiB` (`0.3 B`) | OOM (`>16 GiB`) | - | **`3.56M routes/s`** (`15.802 s`) | - |

### 5.2 Per-ACL-Line Memory & Verification Throughput

| ACL Workload | Total ACL Lines | Unique ACL Templates | `hier_config` Max RSS | `hier_config` All-In Bytes / Line | Batfish JVM Max RSS | Batfish All-In Bytes / Line | `hier_config` `filterLineReachability` | Batfish `filterLineReachability` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Heavy Enterprise Policy (20 dev)** | `32,000` (+ nested object-groups) | `2` (`1,600` lines/ACL) | **`75.22 MiB`** *(6 iters)* | **`2,465 B`** *(incl. AST/IR + 6 iters)* | `1,779.6 MiB` | `58,314 B` | **`8.5 ms` (`3.76M lines/s`)** | `274.0 ms` (`116.8k lines/s`, **32.2x slower**) |
| **1,000-Device Heavy Fabric** | `49,000` (`50k` routes) | `980` leaf ACLs | **`219.66 MiB`** *(PyO3)* | **`4,700 B`** *(incl. 50k routes + Py)* | `1,337.8 MiB` | `28,630 B` | **`< 15 ms`** | `> 400 ms` |

### 5.3 Extreme-Scale BMP Route & Fleet ACL Benchmarks (`hier_config` v4)

Measured via `./target/release/examples/bench_diverse_scale --bmp-scale` and `--acl-scale` under `/usr/bin/time -l`:

| Scale Workload | Volume | Wall Time | Peak Max RSS / XNU Footprint | Core Memory Density | Instructions Retired |
| :--- | :--- | ---: | ---: | :--- | ---: |
| **In-Memory BMP `Adj-RIB-In` + `Loc-RIB` + Oracle Diff** (`50` peers x `200k` mixed IPv4/IPv6 prefixes, `25,000` unique `BgpPathAttrs`, `0` disk I/O) | **`10,000,000` BMP routes** | **`2.499 s`** (`4.00M routes/s`) | **`293.30 / 290.66 MiB`** | **`30.75 B/route` RSS** (`114.4 MiB` in-memory `SoA` `Adj-RIB-In` + `1k` lookups + oracle diff) | `17.33B` |
| **Fleet-Wide Content-Addressed ACLs** (`50,000` bindings x `5,000` lines, `100` templates) | **`250,000,000` deployed lines** | `14.06 s` | **`108.02 / 106.83 MiB`** | **`15.27 MiB` interned** (`0.064 B/deployed line`, `unique_acls = 100`) | `95.64B` |
| **Non-Expanding 3D Object-Group FDD Compile** (`1,000 x 1,000 x 100`) | **`100,000,000` virtual combos** | **`0.0001 s`** (`0.1 ms`) | *(included above)* | **Linear $O(\|S\|+\|D\|+\|P\|)$** - zero Cartesian expansion | - |

### 5.4 Core In-Memory Data Structure Sizes (`hier_config` v4)

| Component | Rust Representation | Exact / Effective Size |
| :--- | :--- | ---: |
| **Packed RIB / BGP Entry** | `PackedRibEntry` / `PackedBgpEntry` (`route_arena.rs`, `RouteArena` `u32` IDs) | **`<= 12 B/route`** (static assert) |
| **FIB LPM Trie Node** | `TrieNode { children: [u32; 2], value: u32 }` in `Arc<RelativeVrfFib>` (`fib.rs`) | **`12 B/node`**, shared across identical leaves |
| **Packed ACL Line (IPv4 / IPv6)** | `PackedIpv4AclLine` / `PackedIpv6AclLine` in `Arc<CanonicalAcl>` (`canonical_acl.rs`) | **`<= 32 B` (V4) / `<= 56 B` (V6)**, shared `O(unique ACLs)` |
| **Symbolic Nodes** | `BddNode` (`bdd.rs`, SwissTable) / `FddNode` (`fdd.rs`) + `HybridBitSet` (`bitset.rs`) | **`12 B` (`BddNode`)**, `< 256 B` sparse DFZ bitset |

---

## 6. Reproducing & Procedurally Refreshing Benchmarks

```bash
# Procedural one-command refresh of this file (standard core suite):
uv run --no-sync python scripts/refresh_benchmarks.py

# Full scaling-curve refresh (adds 50, 200, 1,000, 2,500, and 5,000 device runs):
uv run --no-sync python scripts/refresh_benchmarks.py --full

# Compare against a live Batfish JVM (pybatfish):
/usr/bin/time -l .cache/batfish-jvm/venv/bin/python scripts/bench_diverse_scale.py batfish --dir /tmp/scale_500 --iterations 2
```
