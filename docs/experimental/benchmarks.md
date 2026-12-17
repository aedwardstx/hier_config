# `hier_config` v4 vs. Batfish - Performance & Memory Benchmarks

This document records the empirical latency, throughput, CPU instruction retirement, and OS kernel memory footprint comparing the **current iteration of `hier_config` v4** against **Batfish (`v2026.08.27` JVM, recorded `2026-12-16`)** on identical hardware and identical snapshots.

*Generated procedurally via `uv run --no-sync python scripts/refresh_benchmarks.py` with strict `extra="forbid"` Pydantic schema validation (zero silent defaults).*

---

## 1. Executive Summary

| Benchmark Dimension | `hier_config` v4 (Current) | Batfish (`v2026.08.27` JVM) | Advantage |
| :--- | :--- | :--- | :--- |
| **45-Scenario Common Suite (Wall Time, p50)** | **`83.51 ms`** Rust / **`71.36 ms`** PyO3 | `32,616 - 38,721 ms` | **`311x - 543x` faster** |
| **45-Scenario Common Suite (Memory)** | **`20.84 MiB`** XNU peak / **`25.17 MiB`** RSS | `850 - 4,849 MiB` RSS | **`33.8x - 192.6x` smaller** |
| **500-Device Shared 23-Stage Suite (Warm p50)** | **`135.27 ms`** Rust / **`228.22 ms`** PyO3 | `68.403 s` (`68.405 s` total) | **`505.7x`** Rust / **`299.7x`** PyO3 |
| **500-Device Unconstrained `* -> *` Reachability** | **`5.33 ms`** Rust / **`5.87 ms`** PyO3 | `835.10 ms` | **`156.5x`** Rust / **`142.4x`** PyO3 |
| **500-Device Peak Memory (Max RSS)** | **`106.9 MiB`** (`6` iters) | `10.47 GiB` (`16.78 GiB` XNU peak) | **`100.3x` less RSS** |
| **Heavy Enterprise Policy (`32k` ACL Lines, `8` Unique Templates)** | **`10.43 ms`** total / **`1.28 ms`** FLR (`25.06M lines/s`) | `6.606 s` total / `272.91 ms` FLR | **`633.7x` total / `213.7x` FLR** |
| **Enterprise WAN + FortiOS Firewalls (`100` dev, `30%` Unique Policy)** | **`22.75 ms`** / **`68.1 MiB`** RSS | `5.729 s` / `8.17 GiB` RSS | **`251.9x` faster / `122.9x` less RSS** |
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

*Note on Section 3 Rust vs. PyO3 wall time:* In this historical 45-scenario Batfish-corpus run, Rust executed **201 queries single-threaded** (`0.11 s` total CPU, `1.10B` instructions) whereas PyO3 executed **168 queries across multiple threads** (`0.40 s` total CPU, `3.05B` instructions — 3.6x more CPU and 2.8x more instructions). For strict single-workload apples-to-apples Rust vs. PyO3 comparisons with identical queries and eager FIB convergence, see Section 4 below.

---

## 4. Multi-Scale Apples-to-Apples Benchmarks (`50 -> 5,000` Devices & Heavy Policy)

All multi-scale benchmarks were executed on identical Apple Silicon hardware (32 GiB RAM) under `/usr/bin/time -l` against identical mixed-prefix-length snapshots. `hier_config` models the full dual-stack IPv4 + IPv6 topology (`571,137` installed IPv4 + IPv6 RIB routes and `6,057` IPv6 FIB entries at 500 devices) alongside Batfish (`567,636` IPv4 routes at 500 devices). Headline **Shared 23-Stage** wall times sum the exact 23 IPv4/core stages executed by all three engines (including 10-device `differentialReachability_fork` + `compareFilters_fork`, `searchFilters`, `unusedStructures`, and `undefinedReferences`); `hier_config`'s extra IPv6, full-table materialization, and concurrent throughput stages are reported separately below.

### 4.1 Multi-Scale Curve (`50 -> 200 -> 500 -> 1,000 -> 2,500 -> 5,000` Devices, 23 Shared Core Stages)

| Scale (Devices / Routes) | Engine | Cold Shared Wall | Warm p50 Shared Wall | Pure Convergence (`dataplane`) | `* -> *` (`reachability_any_dst`) | 10-Device Fork (`diffReach` / `compareFilters`) | Instructions Retired | Max RSS / XNU Peak |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 dev / 6.7k routes** | **`hier_config` Rust** | **`16.37 ms`** (`17.78 ms` +v6) | - | **`4.01 ms`** | **`602.0 us`** | **`1.46 ms`** (CF: `349.0 us`) | **`0.28B`** | **`21.7 MiB / 14.8 MiB`** |
| **50 dev / 6.4k routes** | **Batfish JVM** *(3 iters)* | `9.538 s` | `5.396 s` | `266.00 ms` *(warm)* | `193.94 ms` | `1.048 s` (CF: `115.76 ms`) | `562.7B` *(3 iters)* | `5.27 GiB / 5.77 GiB` |
| **200 dev / 93.9k routes** | **`hier_config` Rust** | **`47.80 ms`** (`64.23 ms` +v6) | - | **`11.55 ms`** | **`1.74 ms`** | **`2.51 ms`** (CF: `395.0 us`) | **`1.22B`** | **`40.0 MiB / 33.1 MiB`** |
| **200 dev / 92.7k routes** | **Batfish JVM** *(2 iters)* | `20.876 s` | `16.781 s` | `841.72 ms` *(warm)* | `270.13 ms` | `2.891 s` (CF: `270.14 ms`) | `992.6B` *(2 iters)* | `7.61 GiB / 10.95 GiB` |
| **500 dev / 571.1k routes** | **`hier_config` Rust** *(6 iters)* | **`139.26 ms`** (`254.07 ms` +v6/mat/qps) | **`135.27 ms`** | **`37.06 ms`** *(warm)* | **`5.33 ms`** | **`3.93 ms`** (CF: `337.0 us`) | **`33.7B`** *(6 iters)* | **`106.9 MiB / 98.9 MiB`** |
| **500 dev / 571.1k routes** | **`hier_config` PyO3** *(6 iters)* | **`238.07 ms`** | **`228.22 ms`** | **`35.67 ms`** *(warm)* | **`5.87 ms`** | **`39.96 ms`** (CF: `418.0 us`) | - | **`199.2 MiB`** |
| **500 dev / 567.6k routes** | **Batfish JVM** *(2 iters)* | `74.994 s` | `68.405 s` | `4.367 s` *(warm)* | `835.10 ms` | `8.597 s` (CF: `843.01 ms`) | `2626.9B` *(2 iters)* | `10.47 GiB / 16.78 GiB` |
| **1,000 dev / 2.26M routes** | **`hier_config` Rust** | **`320.78 ms`** (`322.82 ms` +v6) | - | **`103.90 ms`** | **`15.82 ms`** | **`6.91 ms`** (CF: `351.0 us`) | **`8.21B`** | **`152.6 MiB / 145.7 MiB`** |
| **2,500 dev / 14.09M routes** | **`hier_config` Rust** | **`979.14 ms`** (`983.86 ms` +v6) | - | **`366.22 ms`** | **`52.41 ms`** | **`17.25 ms`** (CF: `402.0 us`) | **`29.73B`** | **`334.5 MiB / 327.8 MiB`** |
| **5,000 dev / 56.27M routes** | **`hier_config` Rust** | **`1.866 s`** (`1.876 s` +v6) | - | **`501.74 ms`** | **`138.86 ms`** | **`33.69 ms`** (CF: `591.0 us`) | **`38.42B`** | **`534.4 MiB / 527.5 MiB`** |

**500-Device Parity & Load-Exercise Breakdown (Warm p50):**
- **`routes_all` vs. Full Row Materialization**: `hier_config` lazy `TableStorage::LazySegmented` = **`45.62 ms`**; full `571,137`-row materialization (`routes_all_materialized`) = **`102.93 ms`** vs. Batfish `routes().answer().frame()` = `34.012 s` (**`330.4x`** faster even when fully materialized).
- **IPv6 Dual-Stack Forwarding (`hier_config` extra stages)**: `traceroute_v6` = **`29.0 us`**, `reachability_v6` = **`148.0 us`**.
- **Warm Concurrent Read Throughput (`1,000` mixed `traceroute` + `testFilters` + `routes` queries across `8` threads)**: **`97,618 QPS`**, **`292 us` p99** latency.

### 4.2 Heavy Enterprise Policy Workload (20 Devices, 32,000 ACL Lines, 8 Unique ACL Templates, Nested Object-Groups, 17-Clause BGP Route-Maps, 6 Iterations)

| Metric (6 iters: 1 cold + 5 warm p50) | `hier_config` v4 (Rust) | `hier_config` v4 (`PyO3`) | Batfish `v2026.08.27` (JVM) | Warm Ratio (Rust vs. Batfish) |
| :--- | ---: | ---: | ---: | :--- |
| **Cold Total** | **`11.01 ms`** | **`44.18 ms`** | `9.681 s` | **`879.4x` faster** |
| **Warm p50 Total** | **`10.43 ms`** | **`37.12 ms`** | `6.606 s` | **`633.7x` faster** |
| `load` / `init_snapshot` *(warm)* | **`5.94 ms`** | **`32.54 ms`** | `4.172 s` | **`701.8x` faster** |
| `dataplane_converge` *(warm)* | **`574.0 us`** | **`467.0 us`** | `111.29 ms` | **`193.9x` faster** |
| `routes` *(warm)* | **`106.0 us`** | **`94.0 us`** | `124.49 ms` | **`1,174x` faster** |
| `filterLineReachability` *(32k ACL lines, warm)* | **`1.28 ms`** | **`1.41 ms`** | `272.91 ms` | **`213.7x` faster** |
| `testFilters` *(32k ACL lines, warm)* | **`743.0 us`** | **`775.0 us`** | `118.88 ms` | **`160.0x` faster** |
| `searchFilters` *(symbolic BDD, warm)* | **`1.01 ms`** | **`1.05 ms`** | `497.69 ms` | **`490.8x` faster** |
| `reachability` *(warm)* | **`240.0 us`** | **`275.0 us`** | `271.59 ms` | **`1,132x` faster** |
| `searchRoutePolicies` *(Minesweeper, warm)* | **`33.0 us`** | **`31.0 us`** | `117.39 ms` | **`3,557x` faster** |
| `compareRoutePolicies` *(Minesweeper, warm)* | **`154.0 us`** | **`147.0 us`** | `115.06 ms` | **`747.2x` faster** |
| `multipathConsistency` *(warm)* | **`93.0 us`** | **`81.0 us`** | `272.25 ms` | **`2,927x` faster** |
| `unusedStructures` *(warm)* | **`83.0 us`** | **`69.0 us`** | `115.09 ms` | **`1,387x` faster** |
| `undefinedReferences` *(warm)* | **`22.0 us`** | **`21.0 us`** | `116.69 ms` | **`5,304x` faster** |
| **Max RSS / XNU Peak (6 iters)** | **`68.5 MiB / 62.8 MiB`** | **`81.5 MiB`** | `8.44 GiB / 8.42 GiB` | **`126.1x` less RSS** |

### 4.3 Large-Scale Network Archetypes (`hier_config` v4 Rust vs. Batfish)

| Network Archetype | Installed RIB Routes | Security / Policy Scale | Cold / Warm Total | Convergence (`dataplane`) | `filterLineReachability` | Steady Route RAM | Max RSS / XNU Peak |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| **Enterprise WAN + Firewalls (`100` dev, `hier_config` Rust)** (`30%` unique FortiOS policies, DNAT VIPs, HSRP, stateful `bidirTraceroute`, `searchFilters`, hygiene) | `6,384` | `19,200` ACL lines + `1,920` FW rules + `46` DNATs | **`22.75 ms`** | **`2.12 ms`** | **`8.72 ms`** | `0.1 MiB` (`14.8 B`) | **`68.1 MiB / 62.5 MiB`** |
| **Enterprise WAN + Firewalls (`100` dev, Batfish JVM)** *(same snapshot, 2 iters)* | `6,300` | `19,200` ACL lines + `1,920` FW rules + DNATs | `9.247 s` / `5.729 s` | `266.54 ms` | `118.91 ms` | - | `8.17 GiB / 8.16 GiB` |
| **Enterprise WAN + Firewalls (`500` dev, `hier_config` Rust)** (`8` EOS cores, `246` FortiOS FWs, `246` IOS-XE branches; `30%` unique policies, DNAT VIPs, HSRP) | `131,984` | `98,400` ACL lines + `9,840` FW rules + `246` DNATs | **`82.24 ms`** | **`9.57 ms`** | **`26.31 ms`** | `0.4 MiB` (`2.8 B`) | **`114.2 MiB / 108.6 MiB`** |
| **Service Provider Backbone (`500` dev, `hier_config` Rust)** (`8` EOS iBGP RRs, `32` IOS-XR P cores, `460` EOS EVPN PEs; `1,840` VRFs; IS-IS + iBGP + EVPN) | `1,347,392` | `1,840` EVPN L3VNIs + 8-RR BGP route-maps | **`2.448 s`** | **`2.318 s`** | **`29.0 us`** | `16.0 MiB` (`12.5 B`) | **`814.6 MiB / 789.8 MiB`** |
| **Hyperscaler Clos** (`5,000` dev: `32` EOS spines, `1,232` NX-OS leaves, `2,463` IOS branches, `1,273` Junos edges) | `56,270,305` | `88,844` ACL lines | **`1.876 s`** | **`501.74 ms`** | **`4.83 ms`** | `17.0 MiB` (`0.3 B`) | **`534.4 MiB / 527.5 MiB`** |

---

## 5. Route, FIB, ACL & Extreme-Scale Memory / Throughput Tracking vs. Batfish

### 5.1 Per-Route Memory & Convergence Scaling (RIB + BGP Loc-RIB/Multipath + LPM FIB + Snapshot)

| Scale Point | Installed RIB Routes | `hier_config` Max RSS | `hier_config` Bytes / Route (All-In RSS) | `hier_config` Steady-State Route RAM (`B/route`) | Batfish JVM Max RSS | Batfish Bytes / Route (All-In RSS) | `hier_config` Convergence Throughput | Batfish Convergence Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 devices** | `6,665` | `21.72 MiB` | **`3,417 B`** *(base-dominated)* | `0.2 MiB` (`28.8 B`) | `5,398 MiB` | `890,333 B` | **`1.66M routes/s`** (`4.01 ms`) | `23.9k routes/s` (`266.00 ms`) |
| **200 devices** | `93,929` | `40.02 MiB` | **`447 B`** | `0.5 MiB` (`5.9 B`) | `7,792 MiB` | `88,175 B` | **`8.13M routes/s`** (`11.55 ms`) | `110.1k routes/s` (`841.72 ms`) |
| **500 devices** | `571,137` | `106.91 MiB` | **`196 B`** | `1.6 MiB` (`2.9 B`) | `10,725 MiB` | `19,812 B` | **`15.41M routes/s`** (`37.06 ms`) | `130.0k routes/s` (`4.367 s`) |
| **1,000 devices** | `2,263,297` | `152.59 MiB` | **`71 B`** | `4.0 MiB` (`1.8 B`) | OOM (`>16 GiB`) | - | **`21.78M routes/s`** (`103.90 ms`) | - |
| **2,500 devices** | `14,085,925` | `334.55 MiB` | **`25 B`** | `9.6 MiB` (`0.7 B`) | OOM (`>16 GiB`) | - | **`38.46M routes/s`** (`366.22 ms`) | - |
| **5,000 devices** | `56,270,305` | `534.44 MiB` | **`10 B`** | `17.0 MiB` (`0.3 B`) | OOM (`>16 GiB`) | - | **`112.15M routes/s`** (`501.74 ms`) | - |

### 5.2 Per-ACL-Line Memory & Verification Throughput

| ACL Workload | Total ACL Lines | Unique ACL Templates | `hier_config` Max RSS | `hier_config` All-In Bytes / Line | Batfish JVM Max RSS | Batfish All-In Bytes / Line | `hier_config` `filterLineReachability` | Batfish `filterLineReachability` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Heavy Enterprise Policy (20 dev)** | `32,000` (+ nested object-groups) | `8` (`2,000` lines/ACL) | **`68.50 MiB`** *(6 iters)* | **`2,245 B`** *(incl. AST/IR + 6 iters)* | `8,641.0 MiB` | `283,148 B` | **`1.28 ms` (`25.06M lines/s`)** | `272.91 ms` (`117.3k lines/s`, **213.7x slower**) |
| **1,000-Device Heavy Fabric** | `49,000` (`50k` routes) | `980` leaf ACLs | **`219.66 MiB`** *(PyO3)* | **`4,700 B`** *(incl. 50k routes + Py)* | `1,337.8 MiB` | `28,630 B` | **`< 15 ms`** | `> 400 ms` |

### 5.3 Extreme-Scale BMP Route & Fleet ACL Benchmarks (`hier_config` v4)

Measured via `./target/release/examples/bench_diverse_scale --bmp-scale` and `--acl-scale` under `/usr/bin/time -l`:

| Scale Workload | Volume | Wall Time | Peak Max RSS / XNU Footprint | Core Memory Density | Instructions Retired |
| :--- | :--- | ---: | ---: | :--- | ---: |
| **In-Memory BMP `Adj-RIB-In` + `Loc-RIB` + Oracle Diff** (`50` peers x `200k` mixed IPv4/IPv6 prefixes, `25,000` unique `BgpPathAttrs`, `0` disk I/O) | **`10,000,000` BMP routes** | **`2.304 s`** (`4.34M routes/s`) | **`293.36 / 290.67 MiB`** | **`30.76 B/route` RSS** (`114.4 MiB` in-memory `SoA` `Adj-RIB-In` + `1k` lookups + oracle diff) | `17.31B` |
| **Fleet-Wide Content-Addressed ACLs** (`50,000` bindings x `5,000` lines, `100` templates) | **`250,000,000` deployed lines** | `4.175 s` | **`108.06 / 106.83 MiB`** | **`15.27 MiB` interned** (`0.064 B/deployed line`, `unique_acls = 100`) | `60.24B` |
| **Non-Expanding 3D Object-Group FDD Compile** (`1,000 x 1,000 x 100`) | **`100,000,000` virtual combos** | **`114.0 us`** | *(included above)* | **Linear $O(\|S\|+\|D\|+\|P\|)$** - zero Cartesian expansion | - |

### 5.4 Core In-Memory Data Structure Sizes (`hier_config` v4)

| Component | Rust Representation | Exact / Effective Size |
| :--- | :--- | ---: |
| **Packed RIB / BGP Entry (IPv4 & IPv6)** | `PackedRibEntry` / `PackedBgpEntry` (`route_arena.rs`, `RouteArena` `u32` IDs) | **`<= 12 B/route`** (static assert) |
| **Packed VPNv4 / VPNv6 / EVPN Type-5 Entry** | `PackedVpnBgpEntry` (`vpn_route.rs`, wire-native `8 B` `RouteDistinguisher` / `RouteTarget` + 20-bit MPLS label) | **`16 B/route`** (static assert) |
| **Compact OSPF Route Entry** | `CompactOspfEntry` (`ospf_advanced.rs`; `OspfDeltaRoute <= 20 B`, `OspfNextHop <= 16 B`) | **`8 B/route`** (static assert) |
| **BMP `Adj-RIB-In` `SoA` Record** | `SoaPage { prefixes, attrs, peers: Vec<u32> }` (`bmp_store.rs`, SIMD-scannable columns) | **`12 B/record`** |
| **Interned `RouteArena` Handles** | `PrefixId(u32)`, `PathAttrId(u32)`, `NextHopGroupId(u32)` (`route_arena.rs`, packed `Box<[u32]>` AS-path & `Box<[u64]>` communities) | **`4 B/handle`** |
| **FIB LPM Trie Node** | `TrieNode { children: [u32; 2], value: u32 }` in `Arc<RelativeVrfFib>` (`fib.rs`) | **`12 B/node`**, shared across identical leaves |
| **Packed ACL Line (IPv4 / IPv6)** | `PackedIpv4AclLine` / `PackedIpv6AclLine` in `Arc<CanonicalAcl>` (`canonical_acl.rs`) | **`<= 32 B` (V4) / `<= 56 B` (V6)**, shared `O(unique ACLs)` |
| **Fleet Policy Interning** | `FleetPolicyStore` (`Arc<NetworkObjectGroup>`, `Arc<ServiceObjectGroup>`, `Arc<ZonePolicy>`) | **`8 B` `Arc` pointer/binding**, shared `O(unique templates)` |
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
