# Comparing `hier_config` v4 to Batfish

This document provides an objective technical comparison between **`hier_config` v4** (its layered Rust vendor-neutral IR, topology, dataplane, and verification crates) and **Batfish** (`v2026.08.27`), covering both **functional capabilities** and **empirical CPU, latency, and memory benchmarks** measured head-to-head on identical hardware.

---

## 1. Architectural Philosophy at a Glance

| Dimension | `hier_config` v4 | Batfish (`allinone`) |
|---|---|---|
| **Runtime & Deployment** | Embedded native Rust library exposed directly in-process to Python via thin `PyO3` FFI (`pip install hier-config`, `pydantic` sole runtime dep); zero external daemon or JVM required | Client-server Java (`allinone-bundle.jar` on OpenJDK) fronted by HTTP REST API and `pybatfish` (`pandas` + `numpy`) |
| **Memory & Safety Model** | `#![forbid(unsafe_code)]` across all pure-Rust analysis crates; contiguous flat structs/arenas, deterministic `Drop`, `Arc` COW snapshots | Managed JVM heap (G1GC), Java object headers, ANTLR4 ATN/DFA parser caches, Caffeine caches, disk-backed LZ4/Java-serialized workitems |
| **Parsing Strategy** | Lightweight indentation-tree parsing via `hier_config_core` (untouched) + lossless lowering into `NeutralDeviceConfig = NeutralConfig + ResidualConfig` | Full ANTLR4 `LL(*)` grammars producing rich Vendor-Specific (VS) ASTs with exhaustive line-level `ParseWarning`s and structure tracking |
| **Forwarding Analysis** | Lazy, demand-driven hop evaluation + ROBDD `SymbolicReachabilityEngine` + `ActiveProtocolFlags` short-circuiting unconfigured protocols | Eager all-interface `ForwardingAnalysisImpl` `IpSpace`/BDD precomputation per snapshot + multi-threaded IBDP engine |
| **Remediation & Rollback** | **Closed-loop native:** `NeutralDeviceConfig` renders back to vendor CLI (`RenderMode::Strict`/`Audit`), feeding `WorkflowRemediation` for minimal, idempotent CLI fixes, NETCONF XML/JSON, and exact rollback commands | Read-only analysis (no native vendor CLI remediation or rollback generation) |
| **Symbolic Route-Policy Solver** | Pure-Rust `minesweeper` solver (`#![forbid(unsafe_code)]`, zero native SMT dependencies), double-checked against `evaluate_route_policy_full` | `projects/minesweeper` backed by external **Z3 SMT solver** via JNI |

---

## 2. Side-by-Side Capability Comparison

### A. Routing & Control-Plane Protocols

| Capability | `hier_config` v4 | Batfish | Notes |
|---|---|---|---|
| **Static Routes & Recursive Next-Hops** | Yes (IPv4/IPv6, AD, tags, `Null0`, `next-vrf`, `track`) | Yes | Full parity |
| **OSPFv2** | Yes (multi-area, intra/inter-area, E1/E2, stub/NSSA, passive, default-originate, redistribution) | Yes (plus virtual links, granular LSA 1/2/3/4/5/7 corner cases) | Core parity; Batfish covers rarer OSPF corner cases |
| **BGP (IPv4 Unicast)** | Yes (eBGP/iBGP, peer-groups, dynamic peers, RR, confederations, add-path, multipath-relax, communities, AS-path regex, `continue`/`call` policies, aggregates, VRF leaking) | Yes | Full parity on core IBDP BGP suites |
| **IS-IS** | Yes (L1/L2 adjacencies, NETs, metrics, redistribution) | Yes | Core parity |
| **EVPN / VXLAN / MLAG / FHRP** | Yes (L2/L3 VNI, EVPN Type-2/3/5, vPC/MLAG, VRRP/HSRP, GRE/IPsec) | Yes | Core parity |
| **EIGRP & RIP** | Yes (EIGRP AS/K-values, DUAL composite metric, AD `90`/`170`, `eigrpEdges`; RIP hop-count `1..=15`, `16`=infinity, split horizon, AD `120`) | Yes | Gated behind `ActiveProtocolFlags` in `hier_config` (zero cost when unused) |
| **Dynamic IPv6 (BGPv6 / OSPFv3) & RFC 5549 BGP Unnumbered** | Static IPv6 FIB/ACL/BDD only; dynamic IPv6 exchange deferred | Yes | Tracked in [Remaining Batfish Parity Backlog](../ideation/batfish-remaining-parity-backlog.md) |
| **Dataplane-Coupled `TrackReachability` & `GeneratedRouteHelper`** | Static `TrackEvaluator`; dynamic outer convergence loop & conditional contributor policies deferred | Yes | Tracked in backlog |
| **ISP Auto-Modeling (`isp_configuration.json`)** | Deferred | Yes | Tracked in backlog |

*(Note: MPLS/LDP/RSVP-TE, BFD dataplane liveness, and IP Multicast PIM/IGMP are not simulated in Batfish's own dataplane either.)*

### B. Security, L2, Appliance & Host Modeling

| Capability | `hier_config` v4 | Batfish | Notes |
|---|---|---|---|
| **IPv4 / IPv6 ACLs & Object Groups** | Yes (concrete + ROBDD + shadowed-line + `compareFilters` + `findMatchingFilterLines`) | Yes | Full parity |
| **NAT (SNAT/DNAT) & Policy-Based Routing (PBR)** | Yes (concrete + symbolic preimage/pullback) | Yes | Full parity |
| **Security Zones & Stateful Firewall Sessions** | Yes (FortiOS, Cisco IOS ZBFW, Junos SRX; automatic return-flow session matching in `bidirectionalTraceroute` / `bidirectionalReachability`) | Yes (PAN-OS, ASA, SRX, Check Point, FortiOS) | Batfish has broader NGFW vendor grammars |
| **STP / RSTP / MSTP Blocked-Port Pruning** | Yes (root election, port roles, L2 ring failover, `stp_topology`) | Partial (L2/VLAN topology; limited STP loop pruning) | `hier_config` models explicit STP pruning |
| **VIP / Pool Load Balancing** | Yes (F5/A10/HAProxy codecs, health tracking, DNAT + SNAT, `virtual_servers`, `f5BigipVipConfiguration`, `a10VirtualServerConfiguration`) | Yes (deep F5 BIG-IP TMSH/IMISH & A10 ACOS grammars) | Batfish has deeper F5/A10 syntax coverage |
| **Transparent L2/SFC NFV & SD-WAN Overlays** | Yes (bump-in-the-wire inline L2 bridges + SD-WAN SLA path selection) | Not natively modeled | Unique to `hier_config` v4 |
| **Linux Network Stack (`ip rule`, `nftables`/`iptables`, `tc` QoS)** | Yes (`ip addr/route/rule/netns`, `mangle`/`nat`/`filter`, `tc` HTB/TBF/fq_codel/flower drop/redirect/NAT/DSCP/QoS) | Host JSON + `iptables` filter only | `hier_config` adds policy routing and `tc` packet-fate/QoS modeling |

### C. Verification Questions, Specifiers & Upstream Corpus Parity

- **Batfish Question Catalog (`75/75` templates validated):** `hier_config_questions` implements all **27 stable** and **48 experimental** upstream Batfish question families, including `detectLoops`, `*MultipathConsistency`, `compareFilters`, `findMatchingFilterLines`, `bidirectionalReachability`, `prefixTracer`, `filterTable`, `searchRoutePolicies`, `compareRoutePolicies`, `comparePeerGroupPolicies`, all `6` `resolve*Specifier` questions (recursive-descent specifier parser), all parse/conversion diagnostics (`fileParseStatus`, `initIssues`, `parseWarning`, `viConversion*`), all protocol/property tables, `outliers`, and `compareSameName`.
- **Upstream Batfish Corpus Test Results (`crates/hier_config_batfish_compat`):**
  - `tests/basic/commands`: **`11/11`** passing
  - Upstream IBDP / Grammar Testrigs: **`17/17` Tier 1**, **`17/17` Tier 2**, **`24/24` Tier 3** passing
  - Upstream Question Templates: **`75/75`** templates valid, **`72/72`** `validate-template` commands passing
  - Upstream Grammar & Error Corpus: **`291`** `tests/parsing-tests/` + **`23`** `tests/parsing-errors-tests/` files parsed with **`0` panics** and **`0` nondeterminism**

### D. Vendor Grammar & Cloud Coverage Differences

| Area | `hier_config` v4 | Batfish |
|---|---|---|
| **Built-In Network OS Codecs** | 14 platforms (7 deep: Cisco IOS/IOS-XE, NX-OS, IOS-XR, Arista EOS, Juniper Junos, FortiOS, VyOS; 7 baseline: Aruba AOS-CX, HP Comware5, HP ProCurve, Huawei VRP, Nokia SR Linux, Ruckus FastIron, Generic) + Linux/F5/A10/HAProxy helpers | ~25+ deep ANTLR4 vendor grammars, additionally including **Palo Alto PAN-OS/Panorama**, **Cisco ASA**, **Check Point**, **Cumulus/FRR/SONiC**, **Nokia SR OS**, **Broadcom FASTPATH**, and **MRV** |
| **Public Cloud Models** | Not yet implemented (planned `hier_config_cloud` crate) | **AWS** (67 classes: VPC, TGW, SG, NACL, ALB/NLB, etc.) and **Azure** (21 classes: VNet, NSG, UDR, etc.); neither models GCP |
| **Lossless Bidirectional Config Round-Trip** | **Yes:** preserves every unmodeled command in `ResidualConfig` for exact same-vendor round-tripping and `WorkflowRemediation` CLI generation | No (one-way parse into Vendor-Independent model) |

---

## 3. Empirical CPU, Latency & Memory Benchmarks

### Methodology

All measurements were collected on the **same Apple Silicon macOS (`aarch64`) machine** using OS kernel accounting (`/usr/bin/time -l` for `real`, `user`, `sys` CPU seconds, `maximum resident set size`, XNU physical `peak memory footprint`, and hardware `instructions retired`):

- **`hier_config` v4 (`5a56e4d`):** `--release` standalone Rust benchmark binary (`crates/hier_config_batfish_compat/examples/bench_common_suite.rs`) and `--release` Python 3.12 `PyO3` wheel (`scripts/bench_batfish_parity.py` + 1,000-device fabric harness).
- **Batfish (`v2026.08.27`):** Official `allinone-bundle.jar` and matching `pybatfish==2026.8.27.3685` extracted from `batfish/allinone:latest` and executed **natively on macOS `aarch64` OpenJDK** (no Docker Linux VM overhead) across three JVM heap regimes:
  1. **Tight heap floor (`-Xmx512m`)** *(note: `-Xmx256m` GC-thrashed past 180 seconds)*,
  2. **Official container flags** (`-XX:-UseCompressedOops -XX:MaxRAMPercentage=80`), and
  3. **Default JVM ergonomics** (compressed oops, Cold Pass 1 + Warm C2-JIT Pass 2).

### Workload A: Common 42-Snapshot Batfish Capability Suite (`169` Devices, `197` Configs)

Executes `init_snapshot` + `routes()`, `layer3Edges()`, `filterLineReachability()`, and `reachability()` across all 42 snapshots (`168` queries in Python/Batfish; `201` queries across 45 scenarios in the Rust binary).

| Metric (`/usr/bin/time -l`) | `hier_config` v4 (Rust `--release`, 201 q) | `hier_config` v4 (Python `PyO3`, 168 q) | Batfish JVM (`-Xmx512m` tight floor) | Batfish JVM (Official `wrapper.sh` flags) | Batfish JVM (Default Ergonomics) | Ratio (`hier_config` Rust / PyO3 vs. Batfish) |
|---|---:|---:|---:|---:|---:|---|
| **Wall Time (Warm p50 / JIT)** | **`104.99 ms`** | **`82.66 ms`** | `36,665.0 ms` *(cold)* | `36,292.3 ms` *(cold)* | `32,616.4 ms` *(warm JIT)* | **`311x–349x` faster** (PyO3: **`395x–444x`**) |
| **Wall Time (Cold Pass)** | **`112.89–133.86 ms`** | **`117.67–128.16 ms`** | `36,665.0 ms` | `36,292.3 ms` | `38,720.6 ms` | **`271x–343x` faster** |
| **Total CPU (`user + sys`)** | **`0.11 s`** (`0.06u + 0.05s`) | **`0.40 s`** (`0.28u + 0.12s`) | `56.84 s` (`52.62u + 4.22s`) | `54.81 s` (`50.70u + 4.11s`) | `66.78 s` *(2 passes)* | **`498x–517x` less CPU** (PyO3: **`137x–142x`**) |
| **Instructions Retired** | **`1.34B`** | **`3.05B`** | `550.2B` | `558.6B` | `589.4B` *(2 passes)* | **`411x–417x` fewer** (PyO3: **`180x–183x`**) |
| **Max RSS** | **`25.17 MiB`** | **`57.08 MiB`** | `850.00 MiB` *(+`91 MiB` client)* | `1,779.62 MiB` *(+`91 MiB` client)* | `4,849.02 MiB` *(+`91 MiB` client)* | **`33.8x–192.6x` less** (PyO3: **`14.9x–85.0x`**) |
| **XNU Peak Footprint** | **`20.80 MiB`** | **`43.19 MiB`** | `826.39 MiB` | `1,756.49 MiB` | `4,827.69 MiB` | **`39.7x–232.1x` smaller** (PyO3: **`19.1x–111.8x`**) |

*Per-stage Rust warm p50 breakdown (20 iterations):* `parse_and_lower = 40.41 ms`, `topology_synthesis = 0.40 ms`, `dataplane_control_plane_rib_fib = 8.76 ms`, `questions_traceroute_symbolic_bdd = 22.47 ms`, `end_to_end_uncached = 151.27 ms`.

### Workload B: Single-Snapshot 1,000-Device Multi-Vendor Fabrics (`20` Arista EOS Spines + `980` Cisco IOS / Juniper Junos Leaves)

Amortizes Batfish's HTTP/zip client-server IPC down to 3 requests (`init_snapshot`, `traceroute`, `reachability`), isolating pure parsing, control-plane convergence, and BDD execution:

| 1,000-Device Workload | Engine | Wall Time (Load + DP + Trace + BDD) | CPU (`user + sys`) | Instructions Retired | Max RSS | XNU Peak Footprint | Ratio (`hier_config` vs. Batfish) |
|---|---|---:|---:|---:|---:|---:|---|
| **Standard (`~33k` lines, `9.8k` ACLs)** | **`hier_config` PyO3** | **`201.6–217.5 ms`** | **`0.39 s`** (`0.31u + 0.08s`) | **`3.81B`** | **`84.25 MiB`** | **`71.19 MiB`** (`48.61 MiB` net) | **`25.1x–27.1x` faster**, **`56.3x` less CPU**, **`40.0x` smaller footprint** |
| **Standard (`~35k` lines, `9.8k` ACLs)** | **Batfish JVM** | `5,468.5 ms` *(excl. `988 ms` boot)* | `21.96 s` (`19.38u + 2.58s`) | `147.0B` | `2,868.22 MiB` | `2,845.72 MiB` | Baseline |
| **Heavy (`~202k` lines, `49k` ACLs, `50k` routes)** | **`hier_config` PyO3** | **`704.0–711.8 ms`** | **`0.84 s`** (`0.79u + 0.05s`) | **`10.54B`** | **`219.66 MiB`** | **`206.86 MiB`** (`184.25 MiB` net) | **`6.1x–6.2x` faster**, **`23.8x` less CPU**, **`6.4x` smaller footprint** |
| **Heavy (`~202k` lines, `49k` ACLs, `50k` routes)** | **Batfish JVM** | `4,350.4 ms` *(excl. `685 ms` boot)* | `20.02 s` (`18.03u + 1.99s`) | `128.4B` | `1,337.78 MiB` | `1,314.74 MiB` | Baseline |

### Workload C: Diverse 500-Device 4-Vendor Multi-Protocol Enterprise Fabric (14 Stages / 11 Query Families)

Exercises the majority of common features simultaneously at scale (`scripts/bench_diverse_scale.py` + `crates/hier_config_batfish_compat/examples/bench_diverse_scale.rs`) on identical Apple Silicon hardware under `/usr/bin/time -l`:

- **Topology:** `500` devices (`29,040` CLI lines, `8,656` ACL/firewall lines with intentionally shadowed rules, `4,840` static routes, `1,000` L3 edges) plus a 500-device candidate snapshot (`branch-240` HTTPS permit removed):
  - `16` Arista EOS core spines (OSPF Area 0 + 16-spine ring + eBGP + prefix-lists + route-maps)
  - `120` Cisco NX-OS DC leaves (VRFs + eBGP + OSPF + 20-line ACLs + static routes)
  - `240` Cisco IOS branches (OSPF + eBGP + EIGRP AS 100 + 24-line ACLs + static NAT + `Null0` routes)
  - `124` Juniper Junos WAN edges (`set` format OSPF + eBGP + `firewall family inet filter` + static routes)
- **14 Apples-to-Apples Stages Executed:** `load`/`init_snapshot` (content-based vendor detection), `layer3Edges`, explicit `dataplane_converge`, filtered `routes(nodes="spine-01")` (separating convergence from full-table serialization), full `routes()`, `bgpSessionCompatibility`, `ospfSessionCompatibility`, `filterLineReachability`, `testFilters`, live 4-hop multi-vendor `traceroute` (`edge-001` Junos → `spine-01` → `spine-16` → `branch-240` IOS, `DELIVERED_TO_SUBNET`), `bidirectionalTraceroute`, multi-hop single-source `reachability`, unconstrained all-500-sources `reachability`, `detectLoops`, and `differentialReachability`.

#### Per-Stage Wall-Time Breakdown (Workload C)

| Stage / Query | `hier_config` v4 (Rust `--release`) | `hier_config` v4 (Python `PyO3`) | Batfish `v2026.08.27` (`pybatfish`) | Answer Counts (`hier_config` vs. Batfish) |
|---|---:|---:|---:|---|
| `load` / `init_snapshot` | **`0.0178 s`** | `0.1154 s` | `5.7118 s` | `500` devices |
| `layer3Edges` | `0.0025 s` | `0.0025 s` | `7.3872 s` | `1,000` vs. `1,000` edges |
| `dataplane_converge` | `0.0640 s` | `0.0619 s` *(+spine-01)* | `5.1517 s` | pure convergence (no full dump) |
| `routes(nodes="spine-01")` | **`0.0001 s`** | *(above)* | `0.3021 s` | `943` vs. `1,191` routes\* |
| `routes()` *(all 500 devices)* | **`0.0084 s`** | `0.0085 s` | `30.5209 s` | `346,708` vs. `567,636` routes\* |
| `bgpSessionCompatibility` | `0.0026 s` | **`0.0022 s`** | `0.2982 s` | `968` vs. `968` sessions |
| `ospfSessionCompatibility` | `0.0015 s` | **`0.0014 s`** | `1.2391 s` | `1,260` vs. `1,000`\* |
| `filterLineReachability` | `0.0050 s` | **`0.0043 s`** | `0.2787 s` | `484` per-device vs. `3` deduped |
| `testFilters` | `0.0003 s` | **`0.0002 s`** | `4.1671 s` | `484` vs. `484` filters |
| `traceroute` *(4-hop multi-vendor)* | `0.0001 s` | **`0.0000 s`** | `0.2863 s` | `DeliveredToSubnet` (`4` hops) |
| `bidirectionalTraceroute` | **`0.0000 s`** | `0.0001 s` | `0.1185 s` | `1` vs. `1` flow |
| `reachability` *(single-src 4-hop)* | `0.0010 s` | **`0.0009 s`** | `0.8540 s` | `2` vs. `1` (`SUCCESS`) |
| `reachability` *(all 500 sources)* | **`0.0605 s`** | `0.0611 s` | `2.0545 s` | `760` vs. `1,984`\* |
| `detectLoops` | **`0.0068 s`** | `0.0071 s` | `1.3616 s` | `0` vs. `0` loops |
| `differentialReachability` *(+500-dev candidate)* | **`0.0708 s`** | `0.1724 s` | `10.8925 s` | `1` vs. `1` flow diff |
| **Total (excl. `routes_all` pandas dump)** | **`0.2472 s`** | `0.4295 s` | `40.1065 s` | **`162.2x` faster** (`93.4x` PyO3) |
| **Total (all 14 stages incl. `routes_all`)** | **`0.2556 s`** | `0.4380 s` | `70.6274 s` | **`276.3x` faster** (`161.2x` PyO3) |

- **Hardware Counters (`/usr/bin/time -l`, holding both 500-device reference & candidate snapshots):** Rust `0.98 s` CPU (`8.76B` instructions, `423.5 MiB` RSS / `419.4 MiB` peak footprint); Python `PyO3` `1.17 s` CPU (`11.30B` instructions, `441.2 MiB` RSS / `427.3 MiB` peak footprint); Batfish `pybatfish` client alone `10.01 s` CPU (`87.83B` instructions, `1,143.5 MiB` RSS) excluding the `~10+ GiB` Batfish JVM server.
- *\*Parity Note:* Interface-level NX-OS `ip router ospf 1 area 0.0.0.0` is parsed by Batfish (joining all 120 `dc-leaf-*` devices to OSPF Area 0: `1,191` routes on `spine-01`, `567,636` total routes) but is not yet lowered by `hier_config`'s NX-OS codec (`943` routes on `spine-01`, `346,708` total routes).

---

## 4. What Accounts for the Performance & Memory Differences?

An honest attribution separates **three distinct factors**:

1. **Client-Server IPC & Disk Serialization Overhead (Explains ~50% of Workload A's `~350x–440x` gap):**
   - Across 42 snapshots (`210` async workitems), `pybatfish` zips each directory, uploads over HTTP, unzips to disk, Java/LZ4-serializes every `VendorConfiguration`, `Configuration`, `Topology`, and `Answer` to disk, and polls workitem status. That consumes `~20–25 s` of Batfish's `32.6–38.7 s` wall time. Workload B (1,000 devices in 1 snapshot) removes this amplification and shows the true **`6.1x–27.1x` wall-time** and **`23.8x–56.3x` CPU-time** gap.
2. **Structural Rust vs. JVM Runtime Advantages (Explains Most of the `6x–232x` Memory Gap):**
   - Batfish's JVM consumes **`173–215 MiB` RSS idle** before loading a single config (plus `~91 MiB` for `pybatfish`/`pandas`), allocates hundreds of megabytes in ANTLR4 ATN/DFA parser caches, carries per-object Java headers, and keeps `2x–3x` G1GC headroom. Rust uses flat unboxed `Copy` primitives (`Ipv4Prefix`, `BddId(u32)`), zero GC headroom, and deterministic `Drop`.
3. **Real Extra Work Batfish Performs Today:**
   - **Full ANTLR4 ASTs:** Batfish parses nearly every vendor CLI clause into complete ASTs with exhaustive `ParseWarning`s across ~25+ vendors; `hier_config` parses lightweight indentation trees and preserves unmodeled lines verbatim in `ResidualConfig`.
   - **Eager All-Interface `ForwardingAnalysis`:** Batfish precomputes exact `deliveredToSubnet` / `exitsNetwork` / `neighborUnreachable` / `arpReplies` BDDs for every interface on every device upfront; `hier_config` evaluates forwarding dispositions lazily along traversed hops (narrowing the gap on unconstrained `* -> *` all-pairs queries).
   - **On-Disk Snapshot Persistence:** Batfish persists compiled snapshots to disk for multi-user serving; `hier_config` currently operates in-memory (see [Topology Branching & Storage](../ideation/branching-and-storage.md) for the planned `BLAKE3` Merkle store).

---

## 5. When to Choose Which

- **Choose `hier_config` v4** when you want **sub-second in-process CI/CD & AI-agent verification loops**, **closed-loop vendor CLI remediation and rollback generation**, tight memory footprints (`~20–200 MiB` instead of `1–5 GiB`), **STP / NFV / SD-WAN / Linux `tc` QoS** modeling, or embeddable Rust/Python/WASM tooling with zero JVM or container runtime.
- **Choose Batfish (or pair it as a differential oracle)** when you immediately require out-of-the-box **AWS / Azure cloud models**, **Palo Alto PAN-OS / Cisco ASA / Check Point / Cumulus / FRR / SONiC** deep grammars, or **dynamic BGPv6 / OSPFv3 / RFC 5549** before those adapters land in `hier_config`.
