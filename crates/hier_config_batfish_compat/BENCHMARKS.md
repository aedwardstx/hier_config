# `hier_config` v4 vs. Batfish — Performance & Memory Benchmarks

This document records the empirical latency, throughput, CPU instruction retirement, and OS kernel memory footprint comparing the **current iteration of `hier_config` v4** against **Batfish (`v2026.08.27` JVM)** on identical hardware.

---

## 1. Executive Summary & Verification Gates

| Benchmark Dimension | Target | `hier_config` v4 (Current) | Batfish (`v2026.08.27` JVM) | Advantage |
| :--- | :--- | :--- | :--- | :--- |
| **45-Scenario Common Suite (Wall Time, p50)** | $\ge 10\times$ faster | **`83.51 ms`** Rust / **`71.36 ms`** PyO3 | `32,616 – 38,721 ms` | **`311x – 543x` faster** |
| **45-Scenario Common Suite (Memory)** | $\le \frac{1}{4}$ (`25.0%`) | **`20.84 MiB`** XNU peak / **`25.17 MiB`** RSS | `850 – 4,849 MiB` RSS | **`33.8x – 192.6x` smaller** |
| **500-Device 19-Stage Suite (Warm p50)** | Apples-to-apples scale | **`0.387 s`** Rust (`19/19` pass) / **`0.432 s`** PyO3 | `37.49 s` (`73.20 s` all 19) | **`96.9x – 189.1x` faster** |
| **500-Device Unconstrained `* -> *` Reachability** | All-destinations symbolic | **`17.8 ms`** Rust / **`17.4 ms`** PyO3 | `850.0 ms` | **`47.8x – 48.9x` faster** |
| **500-Device Peak Memory (Max RSS)** | Apples-to-apples scale | **`702.3 MiB`** (`6` iters) | `11.38 GiB` (`16.80 GiB` XNU peak) | **`16.6x – 24.9x` smaller** |
| **Heavy Enterprise Policy (`32k` ACL Lines)** | `filterLineReachability` | **`8.6 ms`** (`3.72M lines/s`) | `274.0 ms` (`116.8k lines/s`) | **`31.9x` faster** |
| **Zero Edits to `crates/hier_config_core/`** | `0` files modified | `git diff --stat 56dd2ef0..HEAD -- crates/hier_config_core` is **empty** | N/A | PASS |
| **100% Safe Rust** | `#![forbid(unsafe_code)]` | Enforced across all pure-Rust analysis crates | JVM (managed heap + JNI Z3) | PASS |

---

## 2. Testbed & Common Capability Suite Scope

### Hardware & Toolchain

- **Host OS**: macOS (Apple Silicon, Darwin `arm64`, 32 GiB RAM; OS kernel accounting via `/usr/bin/time -l`)
- **Rust Toolchain**: `rustc` / `cargo --release --locked` (MSRV `1.98`, workspace release profile)
- **Python Toolchain**: CPython 3.12 (`uv` locked environment, `maturin develop --release --locked`)
- **Batfish Baseline**: Official `allinone-bundle.jar` (`v2026.08.27`) and matching `pybatfish` executed natively on macOS `arm64` OpenJDK (no Docker Linux VM overhead)
- **Memory Accounting**: OS kernel `maximum resident set size` (`ru_maxrss`, bytes on Darwin) and XNU `peak memory footprint` (`phys_footprint` high-water mark, bytes) collected out-of-process with zero `unsafe` allocator hooks.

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
| **Wall Time (Warm p50 / JIT)** | **`83.51 ms`** | **`71.36 ms`** | `36,665.0 ms` *(cold)* | `36,292.3 ms` *(cold)* | `32,616.4 ms` *(warm JIT)* | **`390x – 439x` faster** (PyO3: **`457x – 514x`**) |
| **Wall Time (Cold Pass)** | **`119.69 ms`** | **`78.84 ms`** | `36,665.0 ms` | `36,292.3 ms` | `38,720.6 ms` | **`303x – 323x` faster** |
| **Total CPU (`user + sys`)** | **`0.11 s`** | **`0.40 s`** | `56.84 s` | `54.81 s` | `66.78 s` *(2 passes)* | **`498x – 517x` less CPU** |
| **Instructions Retired** | **`1.10B`** | **`3.05B`** | `550.2B` | `558.6B` | `589.4B` *(2 passes)* | **`500x – 508x` fewer** |
| **Max RSS (`ru_maxrss`)** | **`25.17 MiB`** | **`57.08 MiB`** | `850.00 MiB` *(+`91 MiB` client)* | `1,779.62 MiB` *(+`91 MiB` client)* | `4,849.02 MiB` *(+`91 MiB` client)* | **`33.8x – 192.6x` less** |
| **XNU Peak Footprint** | **`20.84 MiB`** | **`42.13 MiB`** | `826.39 MiB` | `1,756.49 MiB` | `4,827.69 MiB` | **`39.7x – 231.7x` smaller** |

*Per-stage `hier_config` v4 Rust warm p50 breakdown (20 iterations, 169 devices):* `parse_and_lower = 26.98 ms`, `topology_synthesis = 0.32 ms`, `dataplane_control_plane_rib_fib = 8.15 ms`, `questions_traceroute_symbolic_bdd = 20.98 ms`, `end_to_end_cached = 83.51 ms` (`502.9 snapshots/s`, `2,406.9 queries/s`), `end_to_end_uncached = 121.67 ms`.

---

## 4. Multi-Scale Apples-to-Apples Benchmarks (`50 -> 2,500` Devices & Heavy Policy)

All multi-scale benchmarks were executed on identical Apple Silicon hardware (32 GiB RAM) under `/usr/bin/time -l` with full route parity (`566,548` vs. `567,636` routes at 500 devices = **99.81% match**; `1,188` vs. `1,188` on `spine-01` = **100% exact**). Batfish runs were capped at `-Xmx16g` and `500` devices to protect the 32 GiB host (at 500 devices, Batfish's XNU peak footprint reached `16.80 GiB`).

### 4.1 Multi-Scale Curve (`50 -> 200 -> 500 -> 1,000 -> 2,500` Devices, 19 Stages)

| Scale (Devices / Routes) | Engine | Cold Wall (all 19 stages) | Warm p50 Wall | Pure Convergence (`dataplane`) | `* -> *` (`reachability_any_dst`) | `differentialReachability` (Fork) | Instructions Retired | Max RSS / XNU Peak |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 dev / 6.3k routes** | **`hier_config` Rust** | **`0.0197 s`** | — | **`4.2 ms`** | **`0.8 ms`** | **`5.3 ms`** *(CoW)* | **`0.43B`** | **`31.8 / 27.2 MiB`** |
| **50 dev / 6.4k routes** | **Batfish JVM** *(3 iters)* | `7.99 s` | `3.92 s` | `268.9 ms` *(warm)* | `210.0 ms` | `579.1 ms` *(fork, warm)* | `298.1B` *(3 iters)* | `5.14 / 5.12 GiB` |
| **200 dev / 92.2k routes** | **`hier_config` Rust** | **`0.0924 s`** | — | **`21.2 ms`** | **`4.2 ms`** | **`22.8 ms`** *(CoW)* | **`2.58B`** | **`152.0 / 147.3 MiB`** |
| **200 dev / 92.7k routes** | **Batfish JVM** *(2 iters)* | `17.49 s` | `14.21 s` | `839.7 ms` *(warm)* | `420.0 ms` | `2.38 s` *(fork, warm)* | `967.2B` *(2 iters)* | `10.05 / 13.56 GiB` |
| **500 dev / 566.5k routes** | **`hier_config` Rust** *(6 iters)* | **`0.4223 s`** | **`0.3873 s`** | **`92.2 ms`** *(warm)* | **`17.8 ms`** | **`97.7 ms`** *(CoW, warm)* | **`75.7B`** *(6 iters)* | **`702.3 / 690.1 MiB`** |
| **500 dev / 566.5k routes** | **`hier_config` PyO3** *(6 iters)* | **`0.4661 s`** | **`0.4323 s`** | **`87.0 ms`** *(warm)* | **`17.4 ms`** | **`86.8 ms`** *(CoW, warm)* | **`79.9B`** *(6 iters)* | **`737.9 / 710.8 MiB`** |
| **500 dev / 567.6k routes** | **Batfish JVM** *(2 iters)* | `63.38 s` | `73.20 s` | `4.14–5.21 s` | `850.0 ms` | `9.61–11.72 s` *(fork)* | `2,917.7B` *(2 iters)* | `11.38 / 16.80 GiB` |
| **500 dev (Native Single-JVM)** | **Batfish `-snapshotdir`** *(6 core q, 0 Python/pandas)* | `14.32 s` *(zip = `0.58 s`)* | — | — | — | — | `450.5B` | `9.98 / 13.45 GiB` |
| **1,000 dev / 2.25M routes** | **`hier_config` Rust** | **`1.3605 s`** | — | **`362.9 ms`** | **`67.0 ms`** | **`349.8 ms`** *(CoW)* | **`48.0B`** | **`2.03 / 2.02 GiB`** |
| **2,500 dev / 14.06M routes** | **`hier_config` Rust** | **`11.9449 s`** | — | **`3.775 s`** | **`371.3 ms`** | **`4.353 s`** *(CoW)* | **`318.4B`** | **`9.46 / 11.37 GiB`** |

### 4.2 Heavy Enterprise Policy Workload (20 Devices, 32,000 ACL Lines, Nested Object-Groups, 17-Clause BGP Route-Maps, 6 Iterations)

| Metric (6 iters: 1 cold + 5 warm p50) | `hier_config` v4 (Rust) | `hier_config` v4 (`PyO3`) | Batfish `v2026.08.27` (JVM) | Warm Ratio (Rust vs. Batfish) |
| :--- | ---: | ---: | ---: | :--- |
| **Cold Total** | **`0.2607 s`** | `1.8950 s` | `8.4068 s` | **`32.2x` faster** |
| **Warm p50 Total** | **`0.2662 s`** | `1.8800 s` | `4.5836 s` | **`17.2x` faster** |
| `load` / `init_snapshot` *(warm)* | **`0.2466 s`** | `1.8584 s` *(serial Py)* | `3.1776 s` | **`12.9x` faster** |
| `dataplane_converge` *(warm)* | **`0.0022 s`** | `0.0022 s` | `0.1152 s` | **`52.4x` faster** |
| `filterLineReachability` *(32k ACL lines, warm)* | **`0.0086 s`** | `0.0091 s` | `0.2740 s` | **`31.9x` faster** |
| `testFilters` *(32k ACL lines, warm)* | **`0.0006 s`** | `0.0006 s` | `0.0980 s` | **`163.3x` faster** |
| `reachability` *(warm)* | **`0.0077 s`** | `0.0080 s` | `0.1840 s` | **`23.9x` faster** |
| `searchRoutePolicies` *(Minesweeper, warm)* | **`0.0000 s`** | `0.0000 s` | `0.1124 s` | **`>1,000x` faster** |
| `compareRoutePolicies` *(Minesweeper, warm)* | **`0.0001 s`** | `0.0001 s` | `0.1206 s` | **`>1,000x` faster** |
| `multipathConsistency` *(warm)* | **`0.0001 s`** | `0.0001 s` | `0.2678 s` | **`>2,600x` faster** |
| **Max RSS / XNU Peak (6 iters)** | **`80.1 / 72.0 MiB`** | `109.2 / 92.4 MiB` | `1,779.6 / 1,756.5 MiB` *(+`90 MiB` client)* | **`22.2x` less RSS** |

---

## 5. Route, FIB, ACL & Extreme-Scale Memory / Throughput Tracking vs. Batfish

### 5.1 Per-Route Memory & Convergence Scaling (RIB + BGP Loc-RIB/Multipath + LPM FIB + Snapshot)

| Scale Point | Installed RIB Routes | `hier_config` Max RSS | `hier_config` Bytes / Route (All-In RSS) | Batfish JVM Max RSS | Batfish Bytes / Route (All-In RSS) | `hier_config` Convergence Throughput | Batfish Convergence Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 devices** | `6,250` | `31.84 MiB` | `5,342 B` *(base-dominated)* | `5,263 MiB` | `883,053 B` | `1.49M routes/s` (`4.2 ms`) | `23.8k routes/s` (`268.9 ms`) |
| **200 devices** | `92,224` | `151.95 MiB` | `1,728 B` | `10,291 MiB` | `116,445 B` | `4.35M routes/s` (`21.2 ms`) | `110.4k routes/s` (`839.7 ms`) |
| **500 devices** | `566,548` | `702.34 MiB` *(6 iters)* | `1,300 B` | `11,653 MiB` | `21,532 B` | **`6.14M routes/s`** (`92.2 ms`) | `137.1k routes/s` (`4.14 s`) |
| **1,000 devices** | `2,253,096` | `2,029.78 MiB` | **`945 B`** | OOM (`>16 GiB`) | — | **`6.21M routes/s`** (`362.9 ms`) | — |
| **2,500 devices** | `14,063,340` | `9,682.81 MiB` | **`722 B`** | OOM (`>16 GiB`) | — | **`3.73M routes/s`** (`3.775 s`) | — |

### 5.2 Per-ACL-Line Memory & Verification Throughput

| ACL Workload | Total ACL Lines | Unique ACL Templates | `hier_config` Max RSS | `hier_config` All-In Bytes / Line | Batfish JVM Max RSS | Batfish All-In Bytes / Line | `hier_config` `filterLineReachability` | Batfish `filterLineReachability` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Heavy Enterprise Policy (20 dev)** | `32,000` (+ nested object-groups) | `2` (`1,600` lines/ACL) | **`80.11 MiB`** *(6 iters)* | **`2,625 B`** *(incl. AST/IR + 6 iters)* | `1,779.6 MiB` | `58,314 B` | **`8.6 ms` (`3.72M lines/s`)** | `274.0 ms` (`116.8k lines/s`, **31.9x slower**) |
| **1,000-Device Heavy Fabric** | `49,000` (`50k` routes) | `980` leaf ACLs | **`219.66 MiB`** *(PyO3)* | **`4,700 B`** *(incl. 50k routes + Py)* | `1,337.8 MiB` | `28,630 B` | **`< 15 ms`** | `> 400 ms` |

### 5.3 Extreme-Scale BMP Route & Fleet ACL Benchmarks (`hier_config` v4)

Measured via `./target/release/examples/bench_diverse_scale --bmp-scale` and `--acl-scale` under `/usr/bin/time -l`:

| Scale Workload | Volume | Wall Time | Peak Max RSS / XNU Footprint | Core Memory Density | Instructions Retired |
| :--- | :--- | ---: | ---: | :--- | ---: |
| **Streaming BMP `Adj-RIB-In` + Hot `Loc-RIB`** (`50` peers × `200k` prefixes) | **`10,000,000` BMP routes** | **`1.473 s`** (`6.79M routes/s`) | **`39.88 / 37.97 MiB`** | **`4.18 B/route` RSS** (`6.0 MB` hot `Loc-RIB` + `10.0 MB` arena + `12.0 B/route` cold SoA) | `11.09B` |
| **Fleet-Wide Content-Addressed ACLs** (`50,000` bindings × `5,000` lines, `100` templates) | **`250,000,000` deployed lines** | `14.39 s` | **`107.92 / 106.81 MiB`** | **`15.27 MiB` interned** (`0.064 B/deployed line`, `unique_acls = 100`) | `95.10B` |
| **Non-Expanding 3D Object-Group FDD Compile** (`1,000 × 1,000 × 100`) | **`100,000,000` virtual combos** | **`0.0001 s`** (`0.1 ms`) | *(included above)* | **Linear $O(\|S\|+\|D\|+\|P\|)$** — zero Cartesian expansion | — |

### 5.4 Core In-Memory Data Structure Sizes (`hier_config` v4)

| Component | Rust Representation | Exact / Effective Size |
| :--- | :--- | ---: |
| **Packed RIB / BGP Entry** | `PackedRibEntry` / `PackedBgpEntry` (`route_arena.rs`, `RouteArena` `u32` IDs) | **`<= 12 B/route`** (static assert) |
| **FIB LPM Trie Node** | `TrieNode { children: [u32; 2], value: u32 }` in `Arc<RelativeVrfFib>` (`fib.rs`) | **`12 B/node`**, shared across identical leaves |
| **Packed ACL Line (IPv4 / IPv6)** | `PackedIpv4AclLine` / `PackedIpv6AclLine` in `Arc<CanonicalAcl>` (`canonical_acl.rs`) | **`<= 32 B` (V4) / `<= 56 B` (V6)**, shared `O(unique ACLs)` |
| **Symbolic Nodes** | `BddNode` (`bdd.rs`) / `FddNode` (`fdd.rs`) + `HybridBitSet` (`bitset.rs`) | **`16 B` (`BddNode`)**, `< 256 B` sparse DFZ bitset |

---

## 6. Reproducing the Benchmarks

```bash
# 1. Generate and run the 500-device 4-vendor apples-to-apples benchmark
uv run --no-sync python scripts/bench_diverse_scale.py generate --dir /tmp/scale_500 --devices 500
cargo build --locked --release --package hier_config_batfish_compat --example bench_diverse_scale
/usr/bin/time -l ./target/release/examples/bench_diverse_scale /tmp/scale_500 --iterations 6
/usr/bin/time -l uv run --no-sync python scripts/bench_diverse_scale.py hier --dir /tmp/scale_500 --iterations 6

# 2. Run against a live Batfish JVM (pybatfish)
/usr/bin/time -l .cache/batfish-jvm/venv/bin/python scripts/bench_diverse_scale.py batfish --dir /tmp/scale_500 --iterations 2

# 3. Run 10M-route BMP streaming & 250M-line ACL / 100M object-group scale benchmarks
/usr/bin/time -l ./target/release/examples/bench_diverse_scale --bmp-scale --bmp-peers 50 --bmp-prefixes 200000
/usr/bin/time -l ./target/release/examples/bench_diverse_scale --acl-scale

# 4. Run the 45-scenario common Batfish capability suite
cargo build --locked --release --package hier_config_batfish_compat --example bench_common_suite
BATFISH_CORPUS_DIR=/path/to/batfish-corpus /usr/bin/time -l ./target/release/examples/bench_common_suite --iterations 20
```
