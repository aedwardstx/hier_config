# `hier_config` v4 vs. Batfish - Performance & Memory Benchmarks

This document records the empirical latency, throughput, CPU instruction retirement, and OS kernel memory footprint comparing the **current iteration of `hier_config` v4** against **Batfish (`v2026.08.27` JVM, recorded `2026-12-16`)** on identical hardware and identical snapshots.

*Generated procedurally via `uv run --no-sync python scripts/refresh_benchmarks.py` with strict `extra="forbid"` Pydantic schema validation (zero silent defaults).*

---

## 1. Executive Summary

| Benchmark Dimension | `hier_config` v4 (Current) | Batfish (`v2026.08.27` JVM) | Advantage |
| :--- | :--- | :--- | :--- |
| **45-Scenario Common Suite (Wall Time, p50)** | **`83.51 ms`** Rust / **`71.36 ms`** PyO3 | `32,616 - 38,721 ms` | **`311x - 543x` faster** |
| **45-Scenario Common Suite (Memory)** | **`20.84 MiB`** XNU peak / **`25.17 MiB`** RSS | `850 - 4,849 MiB` RSS | **`33.8x - 192.6x` smaller** |
| **500-Device Shared 23-Stage Suite (Warm p50)** | **`139.36 ms`** Rust / **`230.68 ms`** PyO3 | `68.403 s` (`68.405 s` total) | **`490.9x`** Rust / **`296.5x`** PyO3 |
| **500-Device Unconstrained `* -> *` Reachability** | **`6.24 ms`** Rust / **`5.92 ms`** PyO3 | `835.10 ms` | **`133.8x`** Rust / **`141.1x`** PyO3 |
| **500-Device Peak Memory (Max RSS)** | **`116.9 MiB`** (`6` iters) | `10.47 GiB` (`16.78 GiB` XNU peak) | **`91.7x` less RSS** |
| **Heavy Enterprise Policy (`32k` ACL Lines, `8` Unique Templates)** | **`9.40 ms`** total / **`1.24 ms`** FLR (`25.89M lines/s`) | `6.606 s` total / `272.91 ms` FLR | **`702.9x` total / `220.8x` FLR** |
| **Enterprise WAN + FortiOS Firewalls (`100` dev, `30%` Unique Policy)** | **`20.65 ms`** / **`68.9 MiB`** RSS | `5.729 s` / `8.17 GiB` RSS | **`277.4x` faster / `121.5x` less RSS** |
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
| **50 dev / 6.7k routes** | **`hier_config` Rust** | **`14.87 ms`** (`16.35 ms` +v6) | - | **`4.18 ms`** | **`531.0 us`** | **`1.25 ms`** (CF: `349.0 us`) | **`0.27B`** | **`21.6 MiB / 14.8 MiB`** |
| **50 dev / 6.4k routes** | **Batfish JVM** *(3 iters)* | `9.538 s` | `5.396 s` | `266.00 ms` *(warm)* | `193.94 ms` | `1.048 s` (CF: `115.76 ms`) | `562.7B` *(3 iters)* | `5.27 GiB / 5.77 GiB` |
| **200 dev / 93.9k routes** | **`hier_config` Rust** | **`47.46 ms`** (`65.73 ms` +v6) | - | **`11.82 ms`** | **`1.96 ms`** | **`1.96 ms`** (CF: `361.0 us`) | **`1.24B`** | **`40.1 MiB / 33.1 MiB`** |
| **200 dev / 92.7k routes** | **Batfish JVM** *(2 iters)* | `20.876 s` | `16.781 s` | `841.72 ms` *(warm)* | `270.13 ms` | `2.891 s` (CF: `270.14 ms`) | `992.6B` *(2 iters)* | `7.61 GiB / 10.95 GiB` |
| **500 dev / 571.1k routes** | **`hier_config` Rust** *(6 iters)* | **`141.18 ms`** (`261.42 ms` +v6/mat/qps) | **`139.36 ms`** | **`37.52 ms`** *(warm)* | **`6.24 ms`** | **`3.90 ms`** (CF: `371.0 us`) | **`34.0B`** *(6 iters)* | **`116.9 MiB / 105.2 MiB`** |
| **500 dev / 571.1k routes** | **`hier_config` PyO3** *(6 iters)* | **`238.61 ms`** | **`230.68 ms`** | **`36.06 ms`** *(warm)* | **`5.92 ms`** | **`40.05 ms`** (CF: `350.0 us`) | - | **`202.9 MiB`** |
| **500 dev / 567.6k routes** | **Batfish JVM** *(2 iters)* | `74.994 s` | `68.405 s` | `4.367 s` *(warm)* | `835.10 ms` | `8.597 s` (CF: `843.01 ms`) | `2626.9B` *(2 iters)* | `10.47 GiB / 16.78 GiB` |
| **1,000 dev / 2.26M routes** | **`hier_config` Rust** | **`336.11 ms`** (`338.16 ms` +v6) | - | **`111.37 ms`** | **`16.30 ms`** | **`8.41 ms`** (CF: `379.0 us`) | **`8.30B`** | **`152.5 MiB / 145.6 MiB`** |
| **2,500 dev / 14.09M routes** | **`hier_config` Rust** | **`963.50 ms`** (`968.47 ms` +v6) | - | **`366.31 ms`** | **`52.39 ms`** | **`19.12 ms`** (CF: `465.0 us`) | **`29.99B`** | **`345.4 MiB / 338.7 MiB`** |
| **5,000 dev / 56.27M routes** | **`hier_config` Rust** | **`1.792 s`** (`1.801 s` +v6) | - | **`501.09 ms`** | **`126.56 ms`** | **`36.20 ms`** (CF: `509.0 us`) | **`38.85B`** | **`536.1 MiB / 529.4 MiB`** |

**500-Device Parity & Load-Exercise Breakdown (Warm p50):**
- **`routes_all` vs. Full Row Materialization**: `hier_config` lazy `TableStorage::LazySegmented` = **`48.11 ms`**; full `571,137`-row materialization (`routes_all_materialized`) = **`108.61 ms`** vs. Batfish `routes().answer().frame()` = `34.012 s` (**`313.2x`** faster even when fully materialized).
- **IPv6 Dual-Stack Forwarding (`hier_config` extra stages)**: `traceroute_v6` = **`33.0 us`**, `reachability_v6` = **`172.0 us`**.
- **Warm Concurrent Read Throughput (`1,000` mixed `traceroute` + `testFilters` + `routes` queries across `8` threads)**: **`98,077 QPS`**, **`308 us` p99** latency.

### 4.2 Heavy Enterprise Policy Workload (20 Devices, 32,000 ACL Lines, 8 Unique ACL Templates, Nested Object-Groups, 17-Clause BGP Route-Maps, 6 Iterations)

| Metric (6 iters: 1 cold + 5 warm p50) | `hier_config` v4 (Rust) | `hier_config` v4 (`PyO3`) | Batfish `v2026.08.27` (JVM) | Warm Ratio (Rust vs. Batfish) |
| :--- | ---: | ---: | ---: | :--- |
| **Cold Total** | **`11.98 ms`** | **`43.61 ms`** | `9.681 s` | **`807.8x` faster** |
| **Warm p50 Total** | **`9.40 ms`** | **`36.98 ms`** | `6.606 s` | **`702.9x` faster** |
| `load` / `init_snapshot` *(warm)* | **`5.05 ms`** | **`32.57 ms`** | `4.172 s` | **`825.2x` faster** |
| `dataplane_converge` *(warm)* | **`533.0 us`** | **`540.0 us`** | `111.29 ms` | **`208.8x` faster** |
| `routes` *(warm)* | **`102.0 us`** | **`114.0 us`** | `124.49 ms` | **`1,221x` faster** |
| `filterLineReachability` *(32k ACL lines, warm)* | **`1.24 ms`** | **`1.34 ms`** | `272.91 ms` | **`220.8x` faster** |
| `testFilters` *(32k ACL lines, warm)* | **`744.0 us`** | **`727.0 us`** | `118.88 ms` | **`159.8x` faster** |
| `searchFilters` *(symbolic BDD, warm)* | **`976.0 us`** | **`1.03 ms`** | `497.69 ms` | **`509.9x` faster** |
| `reachability` *(warm)* | **`223.0 us`** | **`275.0 us`** | `271.59 ms` | **`1,218x` faster** |
| `searchRoutePolicies` *(Minesweeper, warm)* | **`30.0 us`** | **`26.0 us`** | `117.39 ms` | **`3,913x` faster** |
| `compareRoutePolicies` *(Minesweeper, warm)* | **`151.0 us`** | **`159.0 us`** | `115.06 ms` | **`762.0x` faster** |
| `multipathConsistency` *(warm)* | **`87.0 us`** | **`86.0 us`** | `272.25 ms` | **`3,129x` faster** |
| `unusedStructures` *(warm)* | **`86.0 us`** | **`75.0 us`** | `115.09 ms` | **`1,338x` faster** |
| `undefinedReferences` *(warm)* | **`22.0 us`** | **`22.0 us`** | `116.69 ms` | **`5,304x` faster** |
| **Max RSS / XNU Peak (6 iters)** | **`63.7 MiB / 58.0 MiB`** | **`79.0 MiB`** | `8.44 GiB / 8.42 GiB` | **`135.7x` less RSS** |

### 4.3 Large-Scale Network Archetypes (`hier_config` v4 Rust vs. Batfish)

| Network Archetype | Installed RIB Routes | Security / Policy Scale | Cold / Warm Total | Convergence (`dataplane`) | `filterLineReachability` | Steady Route RAM | Max RSS / XNU Peak |
| :--- | ---: | :--- | ---: | ---: | ---: | ---: | ---: |
| **Enterprise WAN + Firewalls (`100` dev, `hier_config` Rust)** (`30%` unique FortiOS policies, DNAT VIPs, HSRP, stateful `bidirTraceroute`, `searchFilters`, hygiene) | `6,384` | `19,200` ACL lines + `1,920` FW rules + `46` DNATs | **`20.65 ms`** | **`1.85 ms`** | **`7.21 ms`** | `0.1 MiB` (`14.8 B`) | **`68.9 MiB / 63.4 MiB`** |
| **Enterprise WAN + Firewalls (`100` dev, Batfish JVM)** *(same snapshot, 2 iters)* | `6,300` | `19,200` ACL lines + `1,920` FW rules + DNATs | `9.247 s` / `5.729 s` | `266.54 ms` | `118.91 ms` | - | `8.17 GiB / 8.16 GiB` |
| **Enterprise WAN + Firewalls (`500` dev, `hier_config` Rust)** (`8` EOS cores, `246` FortiOS FWs, `246` IOS-XE branches; `30%` unique policies, DNAT VIPs, HSRP) | `131,984` | `98,400` ACL lines + `9,840` FW rules + `246` DNATs | **`76.43 ms`** | **`8.83 ms`** | **`23.48 ms`** | `0.4 MiB` (`2.8 B`) | **`118.5 MiB / 112.9 MiB`** |
| **Service Provider Backbone (`500` dev, `hier_config` Rust)** (`8` EOS iBGP RRs, `32` IOS-XR P cores, `460` EOS EVPN PEs; `1,840` VRFs; IS-IS + iBGP + EVPN) | `1,347,392` | `1,840` EVPN L3VNIs + 8-RR BGP route-maps | **`2.295 s`** | **`2.218 s`** | **`22.0 us`** | `16.0 MiB` (`12.5 B`) | **`815.3 MiB / 791.3 MiB`** |
| **Hyperscaler Clos** (`5,000` dev: `32` EOS spines, `1,232` NX-OS leaves, `2,463` IOS branches, `1,273` Junos edges) | `56,270,305` | `88,844` ACL lines | **`1.801 s`** | **`501.09 ms`** | **`4.98 ms`** | `16.9 MiB` (`0.3 B`) | **`536.1 MiB / 529.4 MiB`** |

---

## 5. Route, FIB, ACL & Extreme-Scale Memory / Throughput Tracking vs. Batfish

### 5.1 Per-Route Memory & Convergence Scaling (RIB + BGP Loc-RIB/Multipath + LPM FIB + Snapshot)

| Scale Point | Installed RIB Routes | `hier_config` Max RSS | `hier_config` Bytes / Route (All-In RSS) | `hier_config` Steady-State Route RAM (`B/route`) | Batfish JVM Max RSS | Batfish Bytes / Route (All-In RSS) | `hier_config` Convergence Throughput | Batfish Convergence Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 devices** | `6,665` | `21.64 MiB` | **`3,405 B`** *(base-dominated)* | `0.2 MiB` (`28.8 B`) | `5,398 MiB` | `890,333 B` | **`1.60M routes/s`** (`4.18 ms`) | `23.9k routes/s` (`266.00 ms`) |
| **200 devices** | `93,929` | `40.09 MiB` | **`448 B`** | `0.5 MiB` (`5.9 B`) | `7,792 MiB` | `88,175 B` | **`7.95M routes/s`** (`11.82 ms`) | `110.1k routes/s` (`841.72 ms`) |
| **500 devices** | `571,137` | `116.91 MiB` | **`215 B`** | `1.6 MiB` (`2.9 B`) | `10,725 MiB` | `19,812 B` | **`15.22M routes/s`** (`37.52 ms`) | `130.0k routes/s` (`4.367 s`) |
| **1,000 devices** | `2,263,297` | `152.50 MiB` | **`71 B`** | `4.0 MiB` (`1.8 B`) | OOM (`>16 GiB`) | - | **`20.32M routes/s`** (`111.37 ms`) | - |
| **2,500 devices** | `14,085,925` | `345.44 MiB` | **`26 B`** | `9.6 MiB` (`0.7 B`) | OOM (`>16 GiB`) | - | **`38.45M routes/s`** (`366.31 ms`) | - |
| **5,000 devices** | `56,270,305` | `536.11 MiB` | **`10 B`** | `16.9 MiB` (`0.3 B`) | OOM (`>16 GiB`) | - | **`112.30M routes/s`** (`501.09 ms`) | - |

### 5.2 Per-ACL-Line Memory & Verification Throughput

| ACL Workload | Total ACL Lines | Unique ACL Templates | `hier_config` Max RSS | `hier_config` All-In Bytes / Line | Batfish JVM Max RSS | Batfish All-In Bytes / Line | `hier_config` `filterLineReachability` | Batfish `filterLineReachability` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Heavy Enterprise Policy (20 dev)** | `32,000` (+ nested object-groups) | `8` (`2,000` lines/ACL) | **`63.67 MiB`** *(6 iters)* | **`2,086 B`** *(incl. AST/IR + 6 iters)* | `8,641.0 MiB` | `283,148 B` | **`1.24 ms` (`25.89M lines/s`)** | `272.91 ms` (`117.3k lines/s`, **220.8x slower**) |
| **1,000-Device Heavy Fabric** | `49,000` (`50k` routes) | `980` leaf ACLs | **`219.66 MiB`** *(PyO3)* | **`4,700 B`** *(incl. 50k routes + Py)* | `1,337.8 MiB` | `28,630 B` | **`< 15 ms`** | `> 400 ms` |

### 5.3 Extreme-Scale BMP Route & Fleet ACL Benchmarks (`hier_config` v4)

Measured via `./target/release/examples/bench_diverse_scale --bmp-scale` and `--acl-scale` under `/usr/bin/time -l`:

| Scale Workload | Volume | Wall Time | Peak Max RSS / XNU Footprint | Core Memory Density | Instructions Retired |
| :--- | :--- | ---: | ---: | :--- | ---: |
| **In-Memory BMP `Adj-RIB-In` + `Loc-RIB` + Oracle Diff** (`50` peers x `200k` mixed IPv4/IPv6 prefixes, `25,000` unique `BgpPathAttrs`, `0` disk I/O) | **`10,000,000` BMP routes** | **`2.233 s`** (`4.48M routes/s`) | **`293.34 / 290.67 MiB`** | **`30.76 B/route` RSS** (`114.4 MiB` in-memory `SoA` `Adj-RIB-In` + `1k` lookups + oracle diff) | `17.37B` |
| **Fleet-Wide Content-Addressed ACLs** (`50,000` bindings x `5,000` lines, `100` templates) | **`250,000,000` deployed lines** | `4.335 s` | **`108.11 / 106.83 MiB`** | **`15.27 MiB` interned** (`0.064 B/deployed line`, `unique_acls = 100`) | `60.49B` |
| **Non-Expanding 3D Object-Group FDD Compile** (`1,000 x 1,000 x 100`) | **`100,000,000` virtual combos** | **`141.0 us`** | *(included above)* | **Linear $O(\|S\|+\|D\|+\|P\|)$** - zero Cartesian expansion | - |

### 5.4 Demand-Driven `LazySnapshot` vs. Eager Load (Tier 0 Scoped Queries)

Measured via `./target/release/examples/bench_diverse_scale --lazy-tier0 <dir> --iterations 1` under `/usr/bin/time -l` against the same 500-device and 5,000-device snapshots from Section 4.1 (`from_dir` + `filter_line_reachability(nodes=["branch-0001"])` + `defined_structures(nodes=["branch-0001"])`):

| Snapshot Directory | Mode | Devices Hydrated | Cold Wall Time | Peak Max RSS | Instructions Retired | Speedup / RSS Advantage |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **500 Devices** | **`LazySnapshot` (Tier 0)** | **`1 / 500`** (`0` dataplane) | **`3.86 ms`** (`2.35 ms` `read_dir` + `1.49 ms` FLR) | **`6.9 MiB`** | - | **`36.6x` faster / `11.1x` less RSS** vs. eager |
| **500 Devices** | **Eager `NetworkSnapshot`** *(1 iter)* | `500 / 500` | `141.18 ms` *(shared)* / `255.7 ms` *(full)* | `76.6 MiB` | - | Baseline |
| **5,000 Devices** | **`LazySnapshot` (Tier 0)** | **`1 / 5,000`** (`0` dataplane) | **`26.96 ms`** (`25.22 ms` `read_dir` + `1.64 ms` FLR) | **`7.61 MiB`** (`4.02 MiB` XNU) | **`0.27B`** | **`66.5x` faster / `70.4x` less RSS / `144x` fewer instrs** |
| **5,000 Devices** | **Eager `NetworkSnapshot`** *(1 iter)* | `5,000 / 5,000` | `1.792 s` | `536.11 MiB` | `38.85B` | Baseline |

### 5.5 Core In-Memory Data Structure Sizes (`hier_config` v4)

| Component | Rust Representation | Exact / Effective Size |
| :--- | :--- | ---: |
| **Compact Switchport VLAN Set** | `VlanSet` (`vlan_set.rs`, inline 4-VLAN array / 4,096-bit bitmap) | **`<= 16 B`** inline (`0` heap allocs) / `512 B` wide trunk |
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
