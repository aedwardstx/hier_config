# `hier_config` v4 vs. Batfish - Performance & Memory Benchmarks

This document records the empirical latency, throughput, CPU instruction retirement, and OS kernel memory footprint comparing the **current iteration of `hier_config` v4** against **Batfish (`v2026.08.27` JVM, recorded `2026-12-16`)** on identical hardware and identical snapshots.

*Generated procedurally via `uv run --no-sync python scripts/refresh_benchmarks.py` with strict `extra="forbid"` Pydantic schema validation (zero silent defaults).*

---

## 1. Executive Summary

| Benchmark Dimension | `hier_config` v4 (Current) | Batfish (`v2026.08.27` JVM) | Advantage |
| :--- | :--- | :--- | :--- |
| **45-Scenario Common Suite (Wall Time, p50)** | **`83.51 ms`** Rust / **`71.36 ms`** PyO3 | `32,616 - 38,721 ms` | **`311x - 543x` faster** |
| **45-Scenario Common Suite (Memory)** | **`20.84 MiB`** XNU peak / **`25.17 MiB`** RSS | `850 - 4,849 MiB` RSS | **`33.8x - 192.6x` smaller** |
| **500-Device Shared 23-Stage Suite (Warm p50)** | **`364.11 ms`** Rust / **`602.44 ms`** PyO3 | `68.403 s` (`68.405 s` total) | **`187.9x`** Rust / **`113.5x`** PyO3 |
| **500-Device Unconstrained `* -> *` Reachability** | **`5.81 ms`** Rust / **`19.60 ms`** PyO3 | `835.10 ms` | **`143.8x`** Rust / **`42.6x`** PyO3 |
| **500-Device Peak Memory (Max RSS)** | **`115.0 MiB`** (`6` iters) | `10.47 GiB` (`16.78 GiB` XNU peak) | **`93.3x` less RSS** |
| **Heavy Enterprise Policy (`32k` ACL Lines, `8` Unique Templates)** | **`232.68 ms`** total / **`64.14 ms`** FLR (`0.50M lines/s`) | `6.606 s` total / `272.91 ms` FLR | **`28.4x` total / `4.3x` FLR** |
| **Enterprise WAN + FortiOS Firewalls (`100` dev, `30%` Unique Policy)** | **`176.74 ms`** / **`66.7 MiB`** RSS | `5.729 s` / `8.17 GiB` RSS | **`32.4x` faster / `125.5x` less RSS** |
| **100% Safe Rust Core Analysis** | `#![forbid(unsafe_code)]` across `ir`, `codecs`, `topology`, `dataplane`, `questions` | JVM (managed heap + JNI Z3) | PASS |

---

## 2. Testbed & Common Capability Suite Scope

### Hardware & Toolchain

- **Host OS**: macOS (Apple Silicon, Darwin `arm64`, 32 GiB RAM; OS kernel accounting via `/usr/bin/time -l`)
- **Rust Toolchain**: `rustc` / `cargo --release --locked` (MSRV `1.98`, workspace release profile)
- **Python Toolchain**: CPython 3.12 (`uv` locked environment, `maturin develop --release --locked`)
- **Batfish Baseline**: Official `allinone-bundle.jar` (`v2026.08.27`) and matching `pybatfish` executed natively on macOS `arm64` OpenJDK (no Docker Linux VM overhead) on the exact same generated snapshots
- **Memory Accounting & Production Exercise**: OS kernel `maximum resident set size` (`ru_maxrss`, bytes on Darwin) and XNU `peak memory footprint` (`phys_footprint` high-water mark, bytes) collected out-of-process with zero `unsafe` allocator hooks. Every scale benchmark runs eager `Dataplane::from_snapshot()`, BDD-compiles and evaluates all ACLs (`filterLineReachability`, `testFilters`, `searchFilters`, `compareFilters_fork`), exercises hygiene audits (`unusedStructures`, `undefinedReferences`), runs full-table route materialization (`routes_all_materialized` for `<= 500` devices) alongside lazy `TableStorage::LazySegmented` queries, and exercises dual-stack IPv4 + IPv6 forwarding (`traceroute`, `traceroute_v6`, `reachability`, `reachability_v6`, `detectLoops`, `multipathConsistency`).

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

All multi-scale benchmarks were executed on identical Apple Silicon hardware (32 GiB RAM) under `/usr/bin/time -l` against identical mixed-prefix-length snapshots. `hier_config` models the full dual-stack IPv4 + IPv6 topology (`571,137` installed IPv4 + IPv6 RIB routes and `6,057` IPv6 FIB entries at 500 devices) alongside Batfish (`567,636` IPv4 routes at 500 devices). Headline **Shared 23-Stage** wall times sum the exact 23 IPv4/core stages executed by all three engines (including 10-device `differentialReachability_fork` + `compareFilters_fork`, `searchFilters`, `unusedStructures`, and `undefinedReferences`); `hier_config`'s extra IPv6, full-table materialization, and concurrent throughput stages are reported separately below.

### 4.1 Multi-Scale Curve (`50 -> 200 -> 500 -> 1,000 -> 2,500 -> 5,000` Devices, 23 Shared Core Stages)

| Scale (Devices / Routes) | Engine | Cold Shared Wall | Warm p50 Shared Wall | Pure Convergence (`dataplane`) | `* -> *` (`reachability_any_dst`) | 10-Device Fork (`diffReach` / `compareFilters`) | Instructions Retired | Max RSS / XNU Peak |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 dev / 6.7k routes** | **`hier_config` Rust** | **`21.05 ms`** (`22.35 ms` +v6) | - | **`7.19 ms`** | **`793.0 us`** | **`1.34 ms`** (CF: `344.0 us`) | **`0.37B`** | **`25.7 MiB / 19.6 MiB`** |
| **50 dev / 6.4k routes** | **Batfish JVM** *(3 iters)* | `9.538 s` | `5.396 s` | `266.00 ms` *(warm)* | `193.94 ms` | `1.048 s` (CF: `115.76 ms`) | `562.7B` *(3 iters)* | `5.27 GiB / 5.77 GiB` |
| **200 dev / 93.9k routes** | **`hier_config` Rust** | **`83.40 ms`** (`97.81 ms` +v6) | - | **`38.29 ms`** | **`2.25 ms`** | **`2.46 ms`** (CF: `384.0 us`) | **`1.78B`** | **`46.8 MiB / 40.7 MiB`** |
| **200 dev / 92.7k routes** | **Batfish JVM** *(2 iters)* | `20.876 s` | `16.781 s` | `841.72 ms` *(warm)* | `270.13 ms` | `2.891 s` (CF: `270.14 ms`) | `992.6B` *(2 iters)* | `7.61 GiB / 10.95 GiB` |
| **500 dev / 571.1k routes** | **`hier_config` Rust** *(6 iters)* | **`368.45 ms`** (`473.65 ms` +v6/mat/qps) | **`364.11 ms`** | **`176.24 ms`** *(warm)* | **`5.81 ms`** | **`4.71 ms`** (CF: `425.0 us`) | **`55.2B`** *(6 iters)* | **`115.0 MiB / 102.5 MiB`** |
| **500 dev / 571.1k routes** | **`hier_config` PyO3** *(6 iters)* | **`618.53 ms`** | **`602.44 ms`** | **`160.21 ms`** *(warm)* | **`19.60 ms`** | **`168.40 ms`** (CF: `416.0 us`) | - | **`280.2 MiB`** |
| **500 dev / 567.6k routes** | **Batfish JVM** *(2 iters)* | `74.994 s` | `68.405 s` | `4.367 s` *(warm)* | `835.10 ms` | `8.597 s` (CF: `843.01 ms`) | `2626.9B` *(2 iters)* | `10.47 GiB / 16.78 GiB` |
| **1,000 dev / 2.26M routes** | **`hier_config` Rust** | **`1.290 s`** (`1.292 s` +v6) | - | **`621.15 ms`** | **`14.40 ms`** | **`8.55 ms`** (CF: `421.0 us`) | **`24.54B`** | **`163.5 MiB / 130.6 MiB`** |
| **2,500 dev / 14.09M routes** | **`hier_config` Rust** | **`7.639 s`** (`7.644 s` +v6) | - | **`3.896 s`** | **`49.71 ms`** | **`22.07 ms`** (CF: `454.0 us`) | **`143.42B`** | **`328.7 MiB / 317.1 MiB`** |
| **5,000 dev / 56.27M routes** | **`hier_config` Rust** | **`29.586 s`** (`29.596 s` +v6) | - | **`15.902 s`** | **`140.82 ms`** | **`39.32 ms`** (CF: `539.0 us`) | **`548.58B`** | **`540.8 MiB / 531.8 MiB`** |

**500-Device Parity & Load-Exercise Breakdown (Warm p50):**
- **`routes_all` vs. Full Row Materialization**: `hier_config` lazy `TableStorage::LazySegmented` = **`81.23 ms`**; full `571,137`-row materialization (`routes_all_materialized`) = **`93.27 ms`** vs. Batfish `routes().answer().frame()` = `34.012 s` (**`364.7x`** faster even when fully materialized).
- **IPv6 Dual-Stack Forwarding (`hier_config` extra stages)**: `traceroute_v6` = **`51.0 us`**, `reachability_v6` = **`110.0 us`**.
- **Warm Concurrent Read Throughput (`1,000` mixed `traceroute` + `testFilters` + `routes` queries across `8` threads)**: **`98,204 QPS`**, **`250 us` p99** latency.

### 4.2 Heavy Enterprise Policy Workload (20 Devices, 32,000 ACL Lines, 8 Unique ACL Templates, Nested Object-Groups, 17-Clause BGP Route-Maps, 6 Iterations)

| Metric (6 iters: 1 cold + 5 warm p50) | `hier_config` v4 (Rust) | `hier_config` v4 (`PyO3`) | Batfish `v2026.08.27` (JVM) | Warm Ratio (Rust vs. Batfish) |
| :--- | ---: | ---: | ---: | :--- |
| **Cold Total** | **`225.28 ms`** | **`243.62 ms`** | `9.681 s` | **`43.0x` faster** |
| **Warm p50 Total** | **`232.68 ms`** | **`259.12 ms`** | `6.606 s` | **`28.4x` faster** |
| `load` / `init_snapshot` *(warm)* | **`5.28 ms`** | **`33.12 ms`** | `4.172 s` | **`789.6x` faster** |
| `dataplane_converge` *(warm)* | **`1.79 ms`** | **`1.58 ms`** | `111.29 ms` | **`62.1x` faster** |
| `routes` *(warm)* | **`106.0 us`** | **`113.0 us`** | `124.49 ms` | **`1,174x` faster** |
| `filterLineReachability` *(32k ACL lines, warm)* | **`64.14 ms`** | **`61.69 ms`** | `272.91 ms` | **`4.3x` faster** |
| `testFilters` *(32k ACL lines, warm)* | **`762.0 us`** | **`767.0 us`** | `118.88 ms` | **`156.0x` faster** |
| `searchFilters` *(symbolic BDD, warm)* | **`151.42 ms`** | **`150.62 ms`** | `497.69 ms` | **`3.3x` faster** |
| `reachability` *(warm)* | **`8.82 ms`** | **`9.48 ms`** | `271.59 ms` | **`30.8x` faster** |
| `searchRoutePolicies` *(Minesweeper, warm)* | **`36.0 us`** | **`29.0 us`** | `117.39 ms` | **`3,261x` faster** |
| `compareRoutePolicies` *(Minesweeper, warm)* | **`141.0 us`** | **`144.0 us`** | `115.06 ms` | **`816.0x` faster** |
| `multipathConsistency` *(warm)* | **`106.0 us`** | **`333.0 us`** | `272.25 ms` | **`2,568x` faster** |
| `unusedStructures` *(warm)* | **`49.0 us`** | **`49.0 us`** | `115.09 ms` | **`2,349x` faster** |
| `undefinedReferences` *(warm)* | **`3.0 us`** | **`3.0 us`** | `116.69 ms` | **`38,896x` faster** |
| **Max RSS / XNU Peak (6 iters)** | **`136.0 MiB / 124.5 MiB`** | **`123.9 MiB`** | `8.44 GiB / 8.42 GiB` | **`63.5x` less RSS** |

### 4.3 Large-Scale Network Archetypes (`hier_config` v4 Rust vs. Batfish)

| Network Archetype | Installed RIB Routes | Security / Policy Scale | Cold / Warm Total | Convergence (`dataplane`) | `filterLineReachability` | Steady Route RAM | Max RSS / XNU Peak |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| **Enterprise WAN + Firewalls (`100` dev, `hier_config` Rust)** (`30%` unique FortiOS policies, DNAT VIPs, HSRP, stateful `bidirTraceroute`, `searchFilters`, hygiene) | `6,384` | `19,200` ACL lines + `1,920` FW rules + `46` DNATs | **`176.74 ms`** | **`4.89 ms`** | **`66.62 ms`** | `0.1 MiB` (`14.9 B`) | **`66.7 MiB / 61.4 MiB`** |
| **Enterprise WAN + Firewalls (`100` dev, Batfish JVM)** *(same snapshot, 2 iters)* | `6,300` | `19,200` ACL lines + `1,920` FW rules + DNATs | `9.247 s` / `5.729 s` | `266.54 ms` | `118.91 ms` | - | `8.17 GiB / 8.16 GiB` |
| **Enterprise WAN + Firewalls (`500` dev, `hier_config` Rust)** (`8` EOS cores, `246` FortiOS FWs, `246` IOS-XE branches; `30%` unique policies, DNAT VIPs, HSRP) | `131,984` | `98,400` ACL lines + `9,840` FW rules + `246` DNATs | **`715.39 ms`** | **`28.48 ms`** | **`254.19 ms`** | `0.4 MiB` (`2.9 B`) | **`153.2 MiB / 148.0 MiB`** |
| **Service Provider Backbone (`500` dev, `hier_config` Rust)** (`8` EOS iBGP RRs, `32` IOS-XR P cores, `460` EOS EVPN PEs; `1,840` VRFs; IS-IS + iBGP + EVPN) | `3,708` | `1,840` EVPN L3VNIs + 8-RR BGP route-maps | **`389.69 ms`** | **`362.02 ms`** | **`13.0 us`** | `0.4 MiB` (`116.2 B`) | **`398.7 MiB / 393.9 MiB`** |
| **Hyperscaler Clos** (`5,000` dev: `32` EOS spines, `1,232` NX-OS leaves, `2,463` IOS branches, `1,273` Junos edges) | `56,270,305` | `88,844` ACL lines | **`29.596 s`** | **`15.902 s`** | **`4.64 ms`** | `17.1 MiB` (`0.3 B`) | **`540.8 MiB / 531.8 MiB`** |

---

## 5. Route, FIB, ACL & Extreme-Scale Memory / Throughput Tracking vs. Batfish

### 5.1 Per-Route Memory & Convergence Scaling (RIB + BGP Loc-RIB/Multipath + LPM FIB + Snapshot)

| Scale Point | Installed RIB Routes | `hier_config` Max RSS | `hier_config` Bytes / Route (All-In RSS) | `hier_config` Steady-State Route RAM (`B/route`) | Batfish JVM Max RSS | Batfish Bytes / Route (All-In RSS) | `hier_config` Convergence Throughput | Batfish Convergence Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 devices** | `6,665` | `25.69 MiB` | **`4,041 B`** *(base-dominated)* | `0.1 MiB` (`21.7 B`) | `5,398 MiB` | `890,333 B` | **`0.93M routes/s`** (`7.19 ms`) | `23.9k routes/s` (`266.00 ms`) |
| **200 devices** | `93,929` | `46.77 MiB` | **`522 B`** | `0.6 MiB` (`6.8 B`) | `7,792 MiB` | `88,175 B` | **`2.45M routes/s`** (`38.29 ms`) | `110.1k routes/s` (`841.72 ms`) |
| **500 devices** | `571,137` | `114.95 MiB` | **`211 B`** | `1.7 MiB` (`3.2 B`) | `10,725 MiB` | `19,812 B` | **`3.24M routes/s`** (`176.24 ms`) | `130.0k routes/s` (`4.367 s`) |
| **1,000 devices** | `2,263,297` | `163.45 MiB` | **`76 B`** | `4.3 MiB` (`2.0 B`) | OOM (`>16 GiB`) | - | **`3.64M routes/s`** (`621.15 ms`) | - |
| **2,500 devices** | `14,085,925` | `328.70 MiB` | **`24 B`** | `11.7 MiB` (`0.9 B`) | OOM (`>16 GiB`) | - | **`3.62M routes/s`** (`3.896 s`) | - |
| **5,000 devices** | `56,270,305` | `540.83 MiB` | **`10 B`** | `17.1 MiB` (`0.3 B`) | OOM (`>16 GiB`) | - | **`3.54M routes/s`** (`15.902 s`) | - |

### 5.2 Per-ACL-Line Memory & Verification Throughput

| ACL Workload | Total ACL Lines | Unique ACL Templates | `hier_config` Max RSS | `hier_config` All-In Bytes / Line | Batfish JVM Max RSS | Batfish All-In Bytes / Line | `hier_config` `filterLineReachability` | Batfish `filterLineReachability` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Heavy Enterprise Policy (20 dev)** | `32,000` (+ nested object-groups) | `8` (`2,000` lines/ACL) | **`135.98 MiB`** *(6 iters)* | **`4,456 B`** *(incl. AST/IR + 6 iters)* | `8,641.0 MiB` | `283,148 B` | **`64.14 ms` (`0.50M lines/s`)** | `272.91 ms` (`117.3k lines/s`, **4.3x slower**) |
| **1,000-Device Heavy Fabric** | `49,000` (`50k` routes) | `980` leaf ACLs | **`219.66 MiB`** *(PyO3)* | **`4,700 B`** *(incl. 50k routes + Py)* | `1,337.8 MiB` | `28,630 B` | **`< 15 ms`** | `> 400 ms` |

### 5.3 Extreme-Scale BMP Route & Fleet ACL Benchmarks (`hier_config` v4)

Measured via `./target/release/examples/bench_diverse_scale --bmp-scale` and `--acl-scale` under `/usr/bin/time -l`:

| Scale Workload | Volume | Wall Time | Peak Max RSS / XNU Footprint | Core Memory Density | Instructions Retired |
| :--- | :--- | ---: | ---: | :--- | ---: |
| **In-Memory BMP `Adj-RIB-In` + `Loc-RIB` + Oracle Diff** (`50` peers x `200k` mixed IPv4/IPv6 prefixes, `25,000` unique `BgpPathAttrs`, `0` disk I/O) | **`10,000,000` BMP routes** | **`2.130 s`** (`4.69M routes/s`) | **`293.28 / 290.03 MiB`** | **`30.75 B/route` RSS** (`114.4 MiB` in-memory `SoA` `Adj-RIB-In` + `1k` lookups + oracle diff) | `17.29B` |
| **Fleet-Wide Content-Addressed ACLs** (`50,000` bindings x `5,000` lines, `100` templates) | **`250,000,000` deployed lines** | `14.358 s` | **`108.03 / 106.80 MiB`** | **`15.27 MiB` interned** (`0.064 B/deployed line`, `unique_acls = 100`) | `95.04B` |
| **Non-Expanding 3D Object-Group FDD Compile** (`1,000 x 1,000 x 100`) | **`100,000,000` virtual combos** | **`102.0 us`** | *(included above)* | **Linear $O(\|S\|+\|D\|+\|P\|)$** - zero Cartesian expansion | - |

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
# Procedural one-command refresh using recorded Batfish baselines:
uv run --no-sync python scripts/refresh_benchmarks.py

# Full scaling-curve refresh (adds 50, 200, 1,000, 2,500, and 5,000 device runs):
uv run --no-sync python scripts/refresh_benchmarks.py --full

# Re-run live Batfish JVM baselines AND full hier_config suite:
uv run --no-sync python scripts/refresh_benchmarks.py --full --with-batfish
```
