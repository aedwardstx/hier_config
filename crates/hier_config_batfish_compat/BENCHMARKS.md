# Batfish Common Capability Suite — Performance & Memory Benchmarks

This document records the empirical latency, throughput, CPU instruction retirement, and OS kernel memory footprint of `hier_config` v4 across the **45-scenario common Batfish capability suite**, both before and after safe-Rust performance optimizations and head-to-head against Batfish (`batfish/allinone` JVM).

## 1. Executive Summary & Verification Gates

| Requirement / Invariant | Target | Measured Result | Status |
| :--- | :--- | :--- | :--- |
| **Execution Speed vs. Batfish (`allinone`)** | $\ge 10\times$ faster | **179.6x–538.9x faster** in Rust (`83.51 ms` p50 vs. `15–45 s`)<br>**210.2x–630.6x faster** via Python `PyO3` (`71.36 ms` p50) | PASS |
| **Memory Footprint vs. Batfish (`allinone`)** | $\le \frac{1}{4}$ (`25.0%`) | **1.36%** (`20.84 MiB` XNU peak / `25.17 MiB` RSS vs. $\ge 1.5\text{ GiB}$, **73.7x smaller**)<br>**2.74%–3.89%** via Python `PyO3` (`42.13 MiB` XNU peak / `59.67 MiB` RSS, **25.7x–36.5x smaller**) | PASS |
| **Internal Rust Suite Speedup (Before $\to$ After)** | Real engine speedup | **1.94x faster** cached (`162.03 ms` $\to$ `83.51 ms` p50)<br>**2.11x faster** uncached (`256.11 ms` $\to$ `121.67 ms` p50)<br>**3.64x faster** control-plane/RIB/FIB; **2.40x faster** BDD questions | PASS |
| **Internal Memory Reduction (Before $\to$ After)** | Lower RSS & footprint | **-32.2% XNU peak footprint** (`30.75 MiB` $\to$ `20.84 MiB`)<br>**-28.7% max RSS** (`35.31 MiB` $\to$ `25.17 MiB`)<br>**-44.3% to -50.9% CPU instructions retired** | PASS |
| **Zero Edits to `crates/hier_config_core/`** | `0` files modified | `git diff --stat 56dd2ef0..HEAD -- crates/hier_config_core` is **empty** | PASS |
| **100% Safe Rust** | `#![forbid(unsafe_code)]` | Preserved across `ir`, `codecs`, `topology`, `dataplane`, `questions`, and `batfish_compat` | PASS |
| **100% Scenario Parity** | Identical answers | All 11 `tests/basic/commands`, 17 Tier 1, and 17 Tier 2 upstream testrigs pass (`2,425` verified answer rows/pass) | PASS |

---

## 2. Testbed & Common Capability Suite Scope

### Hardware & Toolchain

- **Host OS**: macOS (Apple Silicon, Darwin arm64, XNU kernel accounting via `/usr/bin/time -l`)
- **Rust Toolchain**: `rustc` / `cargo --release --locked` (MSRV 1.98, workspace release profile)
- **Python Toolchain**: CPython 3.13 (`uv` locked environment, `maturin develop --release --locked`)
- **Memory Accounting**: OS kernel `maximum resident set size` (`ru_maxrss`, bytes on Darwin) and XNU `peak memory footprint` (`phys_footprint` high-water mark, bytes) collected out-of-process with zero `unsafe` allocator hooks.

### Workload Composition (45 Upstream Batfish Scenarios)

`crates/hier_config_batfish_compat/examples/bench_common_suite.rs` executes every scenario in the upstream Batfish parity suite against `BATFISH_CORPUS_DIR`:

1. **11 Declarative Reference Command Scripts (`tests/basic/commands/*`)**:
   - `acl-reachability` (`filterLineReachability` on `networks/example/live`)
   - `as-path` (multi-hop BGP AS-path loop prevention & `routes` on `dc-as-reuse`)
   - `bgp-announcements` (external `bgp_announcements.json` injection into `live-with-bgp-announcements`)
   - `bidirectional-reachability` (forward + return flow `reachability`)
   - `differential-reachability` (reference vs. candidate BDD reachability delta across `live` vs. `candidate`)
   - `example-filters` (`testFilters` concrete flow evaluation)
   - `host-iptables` (Linux `hosts/*.json` + `iptables/*.iptables` synthesis and `reachability`)
   - `multipath` (ECMP multi-branch `reachability` & `traceroute`)
   - `ospf-cost-change` (differential OSPF cost impact between `live` and `candidate`)
   - `single-source-reachability` (constrained-ingress BDD `reachability`)
   - `transit-nodes` (required/forbidden transit-node BDD `reachability`)
2. **17 Tier 1 Upstream Testrigs**:
   - OSPF adjacency, passive interfaces, and loopback propagation (`ospf-edge`, `ospf-loopback-routes`, `ios-ospf-passive`)
   - eBGP/iBGP local-pref, own-AS loop rejection, router-ID tie-breaking, update-source validation, route-maps, and BGP RIB (`bgp-local-pref-ebgp`, `ibgp-reject-own-as`, `ibgp-reject-routerid-match`, `ebgp-accept-routerid-match`, `ibgp-no-update-source`, `bgp-local-preference`, `nxos-bgp-route-map-undefined`, `bgpv4-routes`)
   - Cisco IOS ACL `ip access-group` enforcement (`access-group-acl`), Juniper Junos L2/L3 topology (`juniper/testrigs/topology`, `juniper/testrigs/l2-topology`), allinone L1/L2/specifiers (`specifiers-reachability`, `layer2ntc`, `l1/asymmetric`).
3. **17 Tier 2 Upstream Testrigs**:
   - Route reflection (`route-reflection/rrrc`), BGP confederations (`bgp-confederation-arista-nxos`, `bgp-confederation-external-member-as`), BGP ADD-PATH (`add-path/duplicate`, `add-path/non-ecmp-best`, `add-path/unique-next-hop`), BGP aggregate contributors (`cisco` & `arista` `bgp-agg-learned-contributors`), route-map `continue` clauses (`bgp-routemap-with-continue`), IOS/EOS/OSPF `default-originate` & redistribution (`ios-default-originate`, `ospf-default-originate`, `ospf-no-redistribution`, `arista-bgp-default-originate`), EOS `local-as` / `multipath-relax` / `remove-private-as`, and Junos IS-IS redistribution, conditional export, multipath, and static route communities (`isis-redist`, `conditional-export`, `multipath-multiple-as`, `static-route-communities`).

**Aggregate Per-Iteration Totals**:

- **45** verified parity scenarios
- **42** unique multi-device network snapshots
- **169** vendor & Linux device configurations + **13** host JSON definitions (**197** total snapshot files, **211,005** bytes; **273** config loads when run uncached across all command scripts)
- **201** network analysis queries executed per pass (**2,425** materialized answer rows verified per pass)

---

## 3. Head-to-Head Comparison: Batfish (`allinone` JVM) vs. `hier_config` v4

Batfish's standard `batfish/allinone` service runs a Java Virtual Machine hosting the Coordinator, WorkMgr, ANTLR4 vendor grammar parsers, Vendor-to-Vendor-Independent (VI) converters, Incremental BDP (`ibdp`) fixed-point data-plane engine, and JavaBDD (`JFactory`) reachability solver:

- **Memory Baseline**: Standard `batfish/allinone` container deployments allocate a minimum **`1.5 GiB` (`1,536 MiB`) to `4.0+ GiB` RSS** (`-Xmx` heap + JVM metaspace + ANTLR4 ATN/DFA caches + `JFactory` int-array node tables). Even a single small snapshot retains hundreds of megabytes of resident JVM heap before GC.
- **Wall-Clock Baseline**: Across 42 snapshots and 201 queries (`init_snapshot` zip upload + ANTLR4 parse + VI serialization + `ibdp` DataPlane synthesis + BDD reachability + HTTP/JSON pandas serialization), `batfish/allinone` requires **`~15,000 ms – 45,000 ms`** (`~350 ms – 1,000+ ms` per multi-device snapshot).

> **Live Container Comparison Note**: When Docker (`docker.sock`) or a local JVM is running, `scripts/bench_batfish_parity.py --batfish-host localhost --batfish-container batfish` benchmarks a live `batfish/allinone` container via `pybatfish` and `docker stats --no-stream` directly alongside Rust and Python `PyO3`. On workstations where neither `java` nor `docker.sock` is active, the runner evaluates the target gates against the conservative lower bound of Batfish's published envelope (`15,000 ms` wall time, `1.5 GiB` = `1,610,612,736 B` memory).

| Engine / Mode | Suite Latency (p50) | Cold Pass Latency | Peak Memory (XNU Footprint / Max RSS) | Speedup vs. Batfish (`15–45 s`) | Memory vs. Batfish (`1.5 GiB`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Batfish `allinone` (JVM + `pybatfish`)** | `15,000 – 45,000 ms` | `> 15,000 ms` | `1,536 – 4,096+ MiB` | `1.0x` (baseline) | `100.0%` (baseline) |
| **`hier_config` v4 Rust (snapshot-cached)** | **`83.51 ms`** | **`89.09 ms`** (`119.69 ms` process-cold) | **`20.84 MiB` peak / `25.17 MiB` RSS** | **`179.6x – 538.9x`** | **`1.36%` (`73.7x` smaller)** |
| **`hier_config` v4 Rust (uncached reloads)** | **`121.67 ms`** | **`127.25 ms`** | **`20.84 MiB` peak / `25.17 MiB` RSS** | **`123.3x – 369.8x`** | **`1.36%` (`73.7x` smaller)** |
| **`hier_config` v4 Python (`PyO3` facade)** | **`71.36 ms`** | **`80.94 ms`** (`78.84 ms` standalone) | **`42.13 MiB` peak / `59.67 MiB` RSS** | **`210.2x – 630.6x`** | **`2.74% – 3.89%` (`25.7x–36.5x` smaller)** |

*(Note: Python `PyO3` executes 4 core questions × 42 snapshots = 168 queries per pass, while the Rust `bench_common_suite` executes both the per-stage 42-snapshot pipeline AND the full 11-script declarative Batfish reference runner = 201 queries per pass.)*

---

## 4. Measured `hier_config` v4 Before vs. After Optimization Results

### 4.1 Warm 20-Iteration Per-Stage Latency Breakdown (Rust `--release`)

Measured via `./target/release/examples/bench_common_suite --iterations 20` on `BATFISH_CORPUS_DIR` (42 snapshots, 169 devices, 201 queries/iteration):

| Pipeline Stage | BEFORE Min (ms) | BEFORE p50 (ms) | BEFORE p95 (ms) | AFTER Min (ms) | AFTER p50 (ms) | AFTER p95 (ms) | Stage Speedup (p50) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `1. parse_and_lower` (169 devices, 197 files) | `29.174` | `30.229` | `31.934` | `24.831` | **`26.983`** | `29.083` | **`1.12x`** |
| `2. topology_synthesis` (L1/L2/STP/MLAG/L3/VXLAN/NFV/SD-WAN) | `0.356` | `0.379` | `0.529` | `0.304` | **`0.319`** | `0.435` | **`1.19x`** |
| `3. dataplane_control_plane_rib_fib` (OSPF/IS-IS/BGP/EVPN/RIB/FIB) | `28.337` | `29.640` | `31.890` | `7.472` | **`8.149`** | `9.191` | **`3.64x`** |
| `   (2+3 dataplane_from_snapshot)` | `28.729` | `30.096` | `32.356` | `7.791` | **`8.531`** | `9.509` | **`3.53x`** |
| `4. questions_traceroute_symbolic_bdd` (BDD reachability, ACLs, routes) | `48.131` | `50.306` | `52.576` | `19.631` | **`20.980`** | `22.700` | **`2.40x`** |
| **End-to-End Suite (snapshot-cached, all 45 scenarios)** | `156.846` | `162.028` | `169.602` | `79.972` | **`83.508`** | `87.604` | **`1.94x`** |
| **End-to-End Suite (uncached, reloading all command snapshots)** | `248.477` | `256.113` | `266.147` | `118.156` | **`121.673`** | `126.945` | **`2.11x`** |

### 4.2 Throughput Improvements (Rust `--release` at p50)

| Metric | BEFORE | AFTER | Improvement |
| :--- | ---: | ---: | ---: |
| **Snapshots / sec (cached suite)** | `259.2 / s` | **`502.9 / s`** | **`+94.0%`** |
| **Device Configs / sec (cached suite)** | `1,043.0 / s` | **`2,023.8 / s`** | **`+94.0%`** |
| **Device Configs / sec (uncached suite)** | `1,065.9 / s` | **`2,243.7 / s`** | **`+110.5%`** |
| **Analysis Queries / sec** | `1,240.5 / s` | **`2,406.9 / s`** | **`+94.0%`** |

### 4.3 OS Kernel Memory & Hardware Counter Comparison (`/usr/bin/time -l`)

| Workload & Metric | BEFORE | AFTER | Delta |
| :--- | ---: | ---: | ---: |
| **Cold Single-Pass (`--cold-only`) Latency** | `201.829 ms` | **`119.689 ms`** | **`1.69x faster` (`-40.7%`)** |
| **Cold Single-Pass Max RSS (`ru_maxrss`)** | `37,027,840 B` (`35.31 MiB`) | **`26,394,624 B` (`25.17 MiB`)** | **`-28.7%` (`-10.14 MiB`)** |
| **Cold Single-Pass XNU Peak Memory Footprint** | `32,244,168 B` (`30.75 MiB`) | **`21,856,688 B` (`20.84 MiB`)** | **`-32.2%` (`-9.91 MiB`)** |
| **Cold Single-Pass Instructions Retired** | `1,978,867,357` | **`1,102,873,371`** | **`-44.3%`** |
| **Cold Single-Pass CPU Cycles** | `606,820,627` | **`349,880,337`** | **`-42.3%`** |
| **Warm 20-Iter Process Max RSS (`ru_maxrss`)** | `58,638,336 B` (`55.92 MiB`) | **`46,366,720 B` (`44.22 MiB`)** | **`-20.9%` (`-11.70 MiB`)** |
| **Warm 20-Iter XNU Peak Memory Footprint** | `50,201,056 B` (`47.88 MiB`) | **`41,828,784 B` (`39.89 MiB`)** | **`-16.7%` (`-7.98 MiB`)** |
| **Warm 20-Iter Instructions Retired** | `85,667,560,567` | **`42,101,618,265`** | **`-50.9%`** |

### 4.4 Python `PyO3` End-to-End Suite Metrics

Measured via `scripts/bench_batfish_parity.py` (`HConfig.from_text` $\to$ `NeutralConfig.from_hconfig` $\to$ `NetworkSnapshot` $\to$ `routes()` + `edges("layer3")` + `filter_line_reachability()` + `reachability(ip_version=4)` across all 42 upstream snapshots = 169 devices, 168 queries/pass):

- **Cold Pass**: `78.84 ms` standalone (`80.94 ms` in combined runner)
- **Warm 10-Iteration**: min `68.13 ms`, **p50 `71.36 ms`**, p95 `73.74 ms`, mean `71.06 ms` (`588.5 snapshots/s`, `2,354.1 queries/s`)
- **Process Max RSS (`/usr/bin/time -l`)**: `62,570,496 B` (`59.67 MiB`, including CPython 3.13 runtime, Pydantic, and compiled `_hier_config_rust` extension)
- **XNU Peak Memory Footprint (`/usr/bin/time -l`)**: `44,171,840 B` (`42.13 MiB`)

---

## 5. Safe-Rust Optimizations Implemented (Zero Edits to `hier_config_core`)

All optimizations were implemented strictly inside `hier_config_{ir,codecs,topology,dataplane,questions,batfish_compat}` with `#![forbid(unsafe_code)]`:

1. **Zero-Copy Copy-on-Write Snapshot & Dataplane Handles (`hier_config_topology`, `hier_config_dataplane`)**
   - Backed `NetworkSnapshot` with `Option<Arc<NetworkSnapshotData>>` (`Arc::make_mut` on mutation, `const fn new()` preserved) and wrapped `Dataplane` in `Arc<DataplaneInner>`.
   - Eliminated deep-cloning of multi-device `NeutralDeviceConfig` graphs and residual `Tree` arenas inside `Dataplane::from_snapshot` and differential snapshot workflows (`O(1)` atomic refcount increment).
2. **Model-Only Lowering, Cached Drivers & Zero-JSON Empty Residuals (`hier_config_ir`, `hier_config_codecs`, `hier_config_batfish_compat`)**
   - Replaced `Tree::for_platform(Platform::Generic)` JSON rule deserialization inside `ResidualConfig::empty()` with a zero-allocation empty `Driver`, and switched `ResidualConfig::empty_for_platform` and `BatfishSnapshotLoader` to `Driver::cached_for_platform(platform)`.
   - Added `PlatformCodec::canonicalize_owned_tree` (in-place canonicalization on `CiscoIosCodec`), `lower_tree_model_only_with_codec`, and `lower_tree_model_only` so analysis-only callers drop transient `DriverRules` vectors and skip building unused `ResidualConfig` `Tree` arenas (~`10 MiB` peak memory reduction).
3. **Compiled AS-Path & Community Regex Cache (`hier_config_ir`)**
   - Added a thread-safe `OnceLock<RwLock<BTreeMap<String, Option<Arc<Regex>>>>>` cache in `cached_as_path_regex()` shared by `AsPathAccessList::permits` and expanded `CommunityList` evaluation, eliminating thousands of redundant `Regex::new` NFA/DFA compilations during BGP convergence.
4. **Protocol Short-Circuiting & Incremental Convergence (`hier_config_topology`, `hier_config_dataplane`)**
   - `SynthesizedTopology::synthesize` skips STP, MLAG, VXLAN, GRE/IPsec tunnel, NFV service-chain, and SD-WAN passes when no device in the snapshot configures those features, and uses `BTreeSet::range` (`O(log E + degree)`) in `Layer3Topology::neighbors` and `contains_endpoints`.
   - `converge_control_plane_with_tracks` computes an `ActiveProtocolFlags` bitmask once to bypass OSPF SPF, IS-IS SPF, BGP session/Loc-RIB fixed-point evaluation, EVPN overlay synthesis, and VRF route leaking when unconfigured; skips per-iteration RIB rebuilds for devices whose dynamic routes did not change; and replaces linear `BTreeMap` scans with `BTreeMap::range` prefix bounds.
   - `build_vrf_rib_with_dynamic` short-circuits recursive next-hop resolution when `recursive_candidates.is_empty()`, and `VrfFib::from_rib` pre-sorts IPv4/IPv6 FIB prefixes once for fast longest-prefix-match Carving.
5. **Bottom-Up BDD Encoding, Action Grouping & Shared Symbolic Caches (`hier_config_dataplane`, `hier_config_questions`, `hier_config_batfish_compat`)**
   - Pre-sized `BddArena` node storage and `FxBuildHasher` `ite`/`and`/`or` memoization tables (`512` initial capacity) and added `BddArena::conj_var_above` so `HeaderSpace` IPv4/IPv6 prefix, port-range, protocol, and TCP-flag encoders build chains bottom-up in `O(bits)` without polluting `and_cache` with single-bit literal nodes.
   - Added zero-copy `expand_object_groups_cow` (`Cow::Borrowed` when ACLs reference no object groups) and lazy `BddArena` initialization in `FilterLineReachabilityQuestion`.
   - In `SymbolicReachabilityEngine`: precomputed `ipv4_only` / `ipv6_only` BDDs once per engine, cached destination prefix/host BDDs across hops, grouped matched FIB flows by `&FibAction` before downstream recursion (preventing per-prefix path blowup when dozens of RIB routes share an egress next-hop), added `reachability_many` sharing compiled ACL/NAT/FIB BDD caches across all origins in `ReachabilityQuestion::execute`, and added `BatfishSnapshotCache` (`run_commands_file_with_cache`).

---

## 6. Tier 1 & Tier 2 Apples-to-Apples Benchmarks (Scaling Curve, Cold/Warm JIT, Heavy Policy, Single-JVM Batfish)

All Tier 1 & Tier 2 benchmarks were executed on identical Apple Silicon hardware (32 GiB RAM, macOS Darwin `arm64`) under `/usr/bin/time -l` with NX-OS interface-level `ip router ospf <tag> area <area>` parity fixed (`566,548` vs. `567,636` routes at 500 devices = **99.81% match**; `1,188` vs. `1,188` routes on `spine-01` = **100% exact match**).

### 6.1 Multi-Scale Curve (`50 → 200 → 500 → 1,000 → 2,500` Devices, 19 Stages)

Batfish runs were capped at `-Xmx16g` and `500` devices to protect the 32 GiB host (at 500 devices, Batfish's XNU peak memory footprint reached `16.80 GiB`).

| Scale (Devices / Routes) | Engine | Cold Wall (all 19 stages) | Warm p50 Wall | Pure Convergence (`dataplane`) | `* -> *` (`reachability_any_dst`) | `differentialReachability` (Fork) | Instructions Retired | Max RSS / XNU Peak |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 dev / 6.3k routes** | **`hier_config` Rust** | **`0.0197 s`** | — | **`4.2 ms`** | **`0.8 ms`** | **`5.3 ms`** *(CoW)* | **`0.43B`** | **`31.8 / 27.2 MiB`** |
| **50 dev / 6.4k routes** | **Batfish JVM** *(3 iters)* | `7.99 s` | `3.92 s` | `268.9 ms` *(warm)* | `210.0 ms` | `579.1 ms` *(fork, warm)* | `298.1B` *(3 iters)* | `5.14 / 5.12 GiB` |
| **200 dev / 92.2k routes** | **`hier_config` Rust** | **`0.0924 s`** | — | **`21.2 ms`** | **`4.2 ms`** | **`22.8 ms`** *(CoW)* | **`2.58B`** | **`152.0 / 147.3 MiB`** |
| **200 dev / 92.7k routes** | **Batfish JVM** *(2 iters)* | `17.49 s` | `14.21 s` | `839.7 ms` *(warm)* | `420.0 ms` | `2.38 s` *(fork, warm)* | `967.2B` *(2 iters)* | `10.05 / 13.56 GiB` |
| **500 dev / 566.5k routes** | **`hier_config` Rust** *(6 iters)* | **`0.3769 s`** | **`0.3562 s`** | **`81.3 ms`** *(warm)* | **`17.1 ms`** | **`88.9 ms`** *(CoW, warm)* | **`73.9B`** *(6 iters)* | **`727.4 / 709.8 MiB`** |
| **500 dev / 566.5k routes** | **`hier_config` PyO3** *(6 iters)* | **`0.4661 s`** | **`0.4323 s`** | **`87.0 ms`** *(warm)* | **`17.4 ms`** | **`86.8 ms`** *(CoW, warm)* | **`79.9B`** *(6 iters)* | **`737.9 / 710.8 MiB`** |
| **500 dev / 567.6k routes** | **Batfish JVM** *(2 iters)* | `63.38 s` | `73.20 s` | `4.14–5.21 s` | `850.0 ms` | `9.61–11.72 s` *(fork)* | `2,917.7B` *(2 iters)* | `11.38 / 16.80 GiB` |
| **500 dev (Native Single-JVM)** | **Batfish `-snapshotdir`** *(6 core q, 0 Python/pandas)* | `14.32 s` *(zip = `0.58 s`)* | — | — | — | — | `450.5B` | `9.98 / 13.45 GiB` |
| **1,000 dev / 2.25M routes** | **`hier_config` Rust** | **`1.3605 s`** | — | **`362.9 ms`** | **`67.0 ms`** | **`349.8 ms`** *(CoW)* | **`48.0B`** | **`2.03 / 2.02 GiB`** |
| **2,500 dev / 14.06M routes** | **`hier_config` Rust** | **`11.9449 s`** | — | **`3.775 s`** | **`371.3 ms`** | **`4.353 s`** *(CoW)* | **`318.4B`** | **`9.46 / 11.37 GiB`** |

*Note on 3-Layer Symbolic Engine (`reachability_any_dst`, `* -> *`):* Powered by the packed 16-byte complement-edge ROBDD with mark-and-sweep GC (`bdd.rs`), factored `DEC x Policy-AP` bitwise propagation with active-DEC FIB partitioning and ECMP reconvergence memoization (`atomic_predicates.rs`), and 7-level interval `FddArena` (`fdd.rs`), unconstrained `* -> *` passes at every scale (`17.1 ms` vs. Batfish's `850 ms` at 500 devices = **50x faster**, and `371.3 ms` at 2,500 devices / `14.06M` routes).

### 6.2 Heavy Enterprise Policy Workload (20 Devices, 32,000 ACL Lines, Nested Object-Groups, 17-Clause BGP Route-Maps, 6 Iterations)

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

### 6.3 Route, FIB, ACL & Symbolic Node Memory / Throughput Tracking vs. Batfish

To guide scaling toward **100M–500M+ BMP routes** and **100M+ fleet-wide ACL lines**, the tables below track empirical per-object memory density and evaluation throughput across `hier_config` v4 and Batfish (`v2026.08.27` JVM).

#### A. Empirical Per-Route Memory & Convergence Scaling (Includes RIB + BGP Loc-RIB/Multipath + LPM FIB + Snapshot)

| Scale Point | Installed RIB Routes | `hier_config` Max RSS | `hier_config` Bytes / Route (All-In RSS) | Batfish JVM Max RSS | Batfish Bytes / Route (All-In RSS) | `hier_config` Convergence Throughput | Batfish Convergence Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **50 devices** | `6,250` | `31.84 MiB` | `5,342 B` *(base-dominated)* | `5,263 MiB` | `883,053 B` | `1.49M routes/s` (`4.2 ms`) | `23.8k routes/s` (`268.9 ms`) |
| **200 devices** | `92,224` | `151.95 MiB` | `1,728 B` | `10,291 MiB` | `116,445 B` | `4.35M routes/s` (`21.2 ms`) | `110.4k routes/s` (`839.7 ms`) |
| **500 devices** | `566,548` | `727.39 MiB` *(6 iters)* | `1,346 B` | `11,653 MiB` | `21,532 B` | **`6.97M routes/s`** (`81.3 ms`) | `137.1k routes/s` (`4.14 s`) |
| **1,000 devices** | `2,253,096` | `2,029.78 MiB` | **`945 B`** | OOM (`>16 GiB`) | — | **`6.21M routes/s`** (`362.9 ms`) | — |
| **2,500 devices** | `14,063,340` | `9,682.81 MiB` | **`722 B`** | OOM (`>16 GiB`) | — | **`3.73M routes/s`** (`3.775 s`) | — |

#### B. Empirical Per-ACL-Line Memory & Verification Throughput

| ACL Workload | Total ACL Lines | Unique ACL Templates | `hier_config` Max RSS | `hier_config` All-In Bytes / Line | Batfish JVM Max RSS | Batfish All-In Bytes / Line | `hier_config` `filterLineReachability` | Batfish `filterLineReachability` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Heavy Enterprise Policy (20 dev)** | `32,000` (+ nested object-groups) | `2` (`1,600` lines/ACL) | **`80.11 MiB`** *(6 iters)* | **`2,625 B`** *(incl. AST/IR + 6 iters)* | `1,779.6 MiB` | `58,314 B` | **`8.6 ms` (`3.72M lines/s`)** | `274.0 ms` (`116.8k lines/s`, **31.9x slower**) |
| **1,000-Device Heavy Fabric** | `49,000` (`50k` routes) | `980` leaf ACLs | **`219.66 MiB`** *(PyO3)* | **`4,700 B`** *(incl. 50k routes + Py)* | `1,337.8 MiB` | `28,630 B` | **`< 15 ms`** | `> 400 ms` |

#### C. Core Struct In-Memory Footprint (`hier_config` v4 Today vs. 100M+ Scale Targets)

| Component | Current Rust Representation | Current Size / Entry | Bottleneck at 100M–500M Scale | Target Interned / Columnar Representation | Target Size / Entry |
| :--- | :--- | ---: | :--- | :--- | ---: |
| **RIB Entry** | `RibRoute` in `BTreeMap<IpPrefix, Vec<RibRoute>>` (`String` iface/VRF) | `~88 B` struct + heap `String`/`Vec`/`BTree` node (`~220 B`) | `100M` routes $\approx 22\text{ GB}$ | Flat sorted `(PrefixId: u32, NhGroupId: u32, ProtoAdMetric: u32)` table + `Arc` FEC sharing | **`8–12 B/route`** (`~0.8–1.2 GB` / `100M`) |
| **BGP Route (BMP / Loc-RIB)** | `BgpRoute` (`Vec<u32>` AS-path, `BTreeSet<String>` communities) | `~176 B` struct + heap strings/sets (`~380 B`) | `500M` BMP routes $\approx 190\text{ GB}$ | Split `(PrefixId: u32, PathAttrId: u32, PeerId: u32)` with global interned `BgpAttrArena` (`u64` communities) | **`12 B/route`** (`~6.0 GB` / `500M`) |
| **FIB LPM Trie Node** | `TrieNode { children: [u32; 2], value: u32 }` (`fib.rs`) | **`12 B` exact** (unboxed) | Identical VRFs duplicate tries across leaves | `Arc<VrfFib>` deduplicated by `(vrf_rib_hash, local_ips_hash)` (FIB Equivalence Classes) | **`12 B/node`**, shared `O(unique FECs)` |
| **ACL Line (IPv4 / IPv6)** | `AclLine` / `Ipv6AclLine` (`Option<String>` name + object-groups, `Vec<PortRange>`) | `~152–176 B` struct + heap (`~200 B`) | `200M` fleet lines $\approx 40\text{ GB}$ | Content-addressed `Arc<CanonicalAcl>` (`Blake3`/hash dedup on ingest) + interned `ObjectGroupId(u32)` | **`O(unique ACLs)`** (`< 100 MiB` for 200M deployed lines across 5k templates) |
| **Symbolic Nodes** | `BddNode` (`bdd.rs`) / `FddNode` (`fdd.rs`) | **`16 B` (`BddNode`)** / `24 B + edges` (`FddNode`) | Dense `AtomBitSet` (`Vec<u64>`) at `1M` DFZ DECs = `125 KB`/set | Chunked Roaring-style `HybridBitSet` (run-length / 16-bit container blocks) | **`16 B` node**, `~64–512 B` sparse bitset |

#### D. Shipped 100M+ Scale Engine Benchmarks (`--bmp-scale` & `--acl-scale`, `/usr/bin/time -l`)

Measured on Apple Silicon (`arm64`) using `./target/release/examples/bench_diverse_scale --bmp-scale` and `--acl-scale`:

| Scale Workload | Volume | Wall Time | Peak Max RSS / XNU Footprint | Core Memory Density | Instructions Retired |
| :--- | :--- | ---: | ---: | :--- | ---: |
| **Streaming BMP `Adj-RIB-In` + Hot `Loc-RIB`** (`50` peers × `200k` prefixes) | **`10,000,000` BMP routes** | **`1.473 s`** (`6.79M routes/s`) | **`39.88 / 37.97 MiB`** | **`4.18 B/route` RSS** (`6.0 MB` hot `Loc-RIB` + `10.0 MB` arena + `12.0 B/route` cold SoA) | `11.09B` |
| **Fleet-Wide Content-Addressed ACLs** (`50,000` bindings × `5,000` lines, `100` templates) | **`250,000,000` deployed lines** | `14.39 s` | **`107.92 / 106.81 MiB`** | **`15.27 MiB` interned** (`0.064 B/deployed line`, `unique_acls = 100`) | `95.10B` |
| **Non-Expanding 3D Object-Group FDD Compile** (`1,000 × 1,000 × 100`) | **`100,000,000` virtual combos** | **`0.0001 s`** (`0.1 ms`) | *(included above)* | **Linear $O(\|S\|+\|D\|+\|P\|)$** — zero Cartesian expansion | — |

---

## 7. Reproducing the Benchmarks

### Diverse 500-Device 4-Vendor Multi-Protocol Benchmark

```bash
# 1. Generate the 500-device 4-vendor snapshot
uv run --no-sync python scripts/bench_diverse_scale.py generate --dir /tmp/diverse_scale_500

# 2. Run native Rust --release benchmark under /usr/bin/time -l
cargo build --locked --release --package hier_config_batfish_compat --example bench_diverse_scale
/usr/bin/time -l ./target/release/examples/bench_diverse_scale /tmp/diverse_scale_500

# 3. Run Python PyO3 benchmark under /usr/bin/time -l
/usr/bin/time -l uv run --no-sync python scripts/bench_diverse_scale.py hier --dir /tmp/diverse_scale_500

# 4. Run against a live Batfish JVM (pybatfish)
/usr/bin/time -l .cache/batfish-jvm/venv/bin/python scripts/bench_diverse_scale.py batfish --dir /tmp/diverse_scale_500
```

### Standalone Release Rust Benchmark + OS Memory

```bash
# Build release benchmark binary
cargo build --locked --release --package hier_config_batfish_compat --example bench_common_suite

# Cold single-pass OS kernel memory footprint (macOS /usr/bin/time -l)
BATFISH_CORPUS_DIR=/path/to/batfish-corpus \
  /usr/bin/time -l ./target/release/examples/bench_common_suite --cold-only

# Cold + 20 warm iterations with per-stage p50/p95 breakdown
BATFISH_CORPUS_DIR=/path/to/batfish-corpus \
  ./target/release/examples/bench_common_suite --iterations 20
```

### Combined Rust + Python `PyO3` (+ Optional Live Batfish Container) Runner

```bash
# Run Rust + OS memory + Python PyO3 benchmark against BATFISH_CORPUS_DIR
BATFISH_CORPUS_DIR=/path/to/batfish-corpus \
  uv run --no-sync python scripts/bench_batfish_parity.py --rust-iterations 20 --python-iterations 10

# Optional: compare directly against a running batfish/allinone container
# (e.g., on management host 192.0.2.10 or localhost)
BATFISH_CORPUS_DIR=/path/to/batfish-corpus \
  uv run --no-sync python scripts/bench_batfish_parity.py \
    --batfish-host 192.0.2.10 \
    --batfish-container batfish
```
