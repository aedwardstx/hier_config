# Comparing `hier_config` v4 to Batfish

This document provides an objective technical comparison between **`hier_config` v4** (its layered Rust vendor-neutral IR, topology, dataplane, cloud, and verification crates) and **Batfish** (`v2026.08.27`), covering **functional capabilities**, **upstream parity coverage**, and **how to inspect empirical CPU, latency, and memory benchmarks**.

---

## 1. Architectural Philosophy at a Glance

| Dimension | `hier_config` v4 | Batfish (`allinone`) |
|---|---|---|
| **Runtime & Deployment** | Embedded native Rust library exposed directly in-process to Python via thin `PyO3` FFI (`pip install hier-config`, `pydantic` sole runtime dep); zero external daemon or JVM required | Client-server Java (`allinone-bundle.jar` on OpenJDK) fronted by HTTP REST API and `pybatfish` (`pandas` + `numpy`) |
| **Memory & Safety Model** | `#![forbid(unsafe_code)]` across all pure-Rust analysis crates; arena-packed flat structs (`RouteArena`, `AclStore`, `FleetPolicyStore`, `CompactEvpnTables`), deterministic `Drop`, `O(1)` `Arc` CoW snapshot forking | Managed JVM heap (G1GC), Java object headers, ANTLR4 ATN/DFA parser caches, Caffeine caches, disk-backed LZ4/Java-serialized workitems |
| **Parsing Strategy** | Lightweight indentation-tree parsing via `hier_config_core` + lossless lowering into `NeutralDeviceConfig = NeutralConfig + ResidualConfig` (with `LoweringMode::ActiveOnly` demand-driven pruning) | Full ANTLR4 `LL(*)` grammars producing rich Vendor-Specific (VS) ASTs with exhaustive line-level `ParseWarning`s and structure tracking |
| **Forwarding Analysis** | 3-layer symbolic engine (16 B complement-edge ROBDD `BddArena` with mark-and-sweep GC, factored `DEC × Policy-AP` propagation with `BranchPredicateOverlay`, and 7-level interval `FddArena`) + `ActiveProtocolFlags` short-circuiting | Eager all-interface `ForwardingAnalysisImpl` `IpSpace`/BDD precomputation per snapshot + multi-threaded IBDP engine |
| **Remediation & Rollback** | **Closed-loop native:** `NeutralDeviceConfig` renders back to vendor CLI (`RenderMode::Strict`/`AuditDropResidual`), feeding `WorkflowRemediation` for minimal, idempotent CLI fixes, NETCONF XML/JSON, and exact rollback commands | Read-only analysis (no native vendor CLI remediation or rollback generation) |
| **Symbolic Route-Policy Solver** | Pure-Rust `minesweeper` solver (`#![forbid(unsafe_code)]`, zero native SMT dependencies), double-checked against `evaluate_route_policy_full` | `projects/minesweeper` backed by external **Z3 SMT solver** via JNI |

---

## 2. Side-by-Side Capability Comparison

### A. Routing & Control-Plane Protocols

| Capability | `hier_config` v4 | Batfish | Notes |
|---|---|---|---|
| **Static Routes, Recursive Next-Hops & ARP Dispositions** | Yes (IPv4/IPv6, AD, tags, `Null0`, `next-vrf`, `track`, and ARP-failure internal-owned IP `dstInSubnet_dstOwned` -> `NeighborUnreachable` disposition) | Yes | Full parity |
| **OSPFv2** | Yes (multi-area, intra/inter-area, E1/E2, stub/totally-stubby/NSSA, passive, default-originate, redistribution, virtual links, multi-ABR RFC 3101 NSSA Type-7→Type-5 translator election, ABR Type-3 `area_ranges` summary/suppression) | Yes | Full parity |
| **BGP (IPv4 Unicast)** | Yes (eBGP/iBGP, peer-groups, dynamic listen ranges, RR, confederations, add-path, multipath-relax, communities, AS-path regex, `continue`/`call` policies, aggregates, VRF leaking, self-loop rejection, `advertise-external`, and cross-VRF `forwarding-context` / `session_vrf` sessions) | Yes | Full parity |
| **Dynamic IPv6 (BGPv6 / OSPFv3) & RFC 5549** | Yes (MP-BGP `ipv6 unicast`, OSPFv3, RFC 5549 IPv4-over-IPv6 unnumbered next-hops, dual-stack IPv6 `FactoredReachabilityEngine` & `BddArena`) | Yes | Full dual-stack control-plane and symbolic parity |
| **IS-IS** | Yes (L1/L2 adjacencies, NETs, metrics, redistribution) | Yes | Core parity |
| **EVPN / VXLAN / MLAG / FHRP** | Yes (L2/L3 VNI, EVPN Type-2/3/5, EVPN Type-5 VTEP VXLAN underlay encapsulation, Route-Target-indexed cross-VNI Type-5 import, vPC/MLAG, VRRP/HSRP, GRE/IPsec) | Yes | Full control-plane and VTEP underlay encapsulation parity |
| **EIGRP & RIP** | Yes (EIGRP AS/K-values, DUAL composite metric, AD `90`/`170`, `eigrpEdges`; RIP hop-count `1..=15`, `16`=infinity, split horizon, AD `120`) | Yes | Gated behind `ActiveProtocolFlags` (zero cost when unused) |
| **Dataplane-Coupled `TrackReachability` & `GeneratedRouteHelper`** | Yes (outer convergence loop with dataplane-coupled `TrackEvaluator` + conditional contributor routes) | Yes | Full parity |
| **ISP Auto-Modeling (`isp_configuration.json`)** | Yes (`load_isp_configuration_json` automatic ISP & Internet border synthesis) | Yes | Full parity |

*(Note: `hier_config` v4 additionally models MPLS/LDP/SR-MPLS/RSVP-TE + TI-LFA, SRv6 uSID, BFD liveness coupling, and full IP/MPLS/BGP Multicast `PIM`/`NG-MVPN`/`mLDP`/`BIER`/`EVPN SMET`, none of which are simulated in Batfish's dataplane.)*

### B. Security, L2, Appliance & Host Modeling

| Capability | `hier_config` v4 | Batfish | Notes |
|---|---|---|---|
| **IPv4 / IPv6 ACLs & Object Groups** | Yes (content-addressed `AclStore`, non-expanding 3D object-group FDD/BDD compilation, shadowed-line, `compareFilters`, `findMatchingFilterLines`) | Yes | Full parity |
| **NAT (SNAT/DNAT) & Policy-Based Routing (PBR)** | Yes (concrete + symbolic preimage/pullback, Cisco ASA Twice-NAT 3-section manual/auto ordering, Junos SRX multi-pool NAT rulesets, FortiOS `vip` port-forwarding & `ippool` SNAT) | Yes | Full parity |
| **Security Zones & Stateful Firewall Sessions** | Yes (FortiOS, Cisco IOS ZBFW, Junos SRX, Palo Alto PAN-OS, Cisco ASA, Check Point; `ApplicationGroup` recursive L4 signature matching; Panorama `DeviceGroup` pre/local/post-rulebase + object override and FortiManager ADOM header/package/footer + per-device dynamic mapping inheritance flattening; automatic return-flow session matching in `bidirectionalTraceroute` / `bidirectionalReachability`) | Yes | Full zone, application-group, stateful session, and central firewall manager inheritance parity |
| **STP / RSTP / MSTP & L2 Broadcast-Domain Boundaries** | Yes (root election, port roles, L2 ring failover, `stp_topology`, explicit L3-bounded `BroadcastDomainBoundary` introspection) | Partial (L2/VLAN topology; limited STP loop pruning) | `hier_config` models explicit STP pruning and L2/L3 boundary isolation |
| **VIP / Pool Load Balancing** | Yes (F5 BIG-IP TMSH/IMISH including `ltm snatpool`/`monitor`/`rule` iRules/`net self`/`net route`, A10 ACOS including `ip nat pool`/`slb server`/`service-group` weights/health-check/`source-nat pool`, HAProxy, AWS ALB/NLB, Azure Application Gateway, GCP Forwarding Rules; health tracking, DNAT + SNAT, `virtual_servers`, `f5BigipVipConfiguration`, `a10VirtualServerConfiguration`) | Yes | Full parity across core & deep F5/A10/cloud LB stanzas |
| **Transparent L2/SFC NFV & SD-WAN Overlays** | Yes (bump-in-the-wire inline L2 bridges + SD-WAN SLA path selection) | Not natively modeled | Unique to `hier_config` v4 |
| **Linux Network Stack (`ip rule`, `nftables`/`iptables`, `tc` QoS)** | Yes (`ip addr/route/rule/netns`, `mangle`/`nat`/`filter`, `tc` HTB/TBF/fq_codel/flower drop/redirect/NAT/DSCP/QoS) | Host JSON + `iptables` filter only | `hier_config` adds policy routing and `tc` packet-fate/QoS modeling |

### C. Verification Questions, Specifiers & Upstream Corpus Parity

- **Batfish Question Catalog (`75/75` templates validated):** `hier_config_questions` implements all **27 stable** and **48 experimental** upstream Batfish question families, including `detectLoops`, `*MultipathConsistency`, `compareFilters`, `findMatchingFilterLines`, `bidirectionalReachability`, `prefixTracer`, `filterTable`, `searchRoutePolicies`, `compareRoutePolicies`, `comparePeerGroupPolicies`, all `6` `resolve*Specifier` questions (recursive-descent specifier parser), all parse/conversion diagnostics (`fileParseStatus`, `initIssues`, `parseWarning`, `viConversion*`), all protocol/property tables, `outliers` (`sameDefinition` & `sameName`), and `compareSameName`.
- **Two-Snapshot Differential Analysis, What-If Forks & Assertions:** Full generic table diff (`diff_tables` with key/value/info roles, `key_presence`, inner-join, unchanged rows, and exclusions) across every question, specialized cross-snapshot `reachability` / `differential_traceroute` / `compare_filters` / `search_filters` / `compare_route_policies` / `compare_peer_group_policies`, composable copy-on-write `SnapshotFork` what-if specs (CLI `--reference`/`--fork`, HTTP/MCP `fork_snapshot`/`delete_snapshot`), soft warning-only assertions, `pybatfish` assertion parity (`no_duplicate_router_ids`, `filter_has_no_unreachable_lines`, `has_route`, `has_no_route`), plus 7 beyond-Batfish audit assertions (`zone_segmentation`, `no_new_exposure`, `route_stability`, `fhrp_consistency`, `management_baseline`, `mtu_consistency`, `n_minus_one_resilience`).
- **Upstream Batfish Corpus Test Results (`crates/hier_config_batfish_compat` & `crates/hier_config_dataplane`):**
  - `tests/basic/commands`: **`11/11`** passing
  - Upstream Golden `.ref` Files: **`103/103`** (`tests/questions/{stable,experimental}/*.ref`, `tests/basic/*.ref`, `tests/parsing-tests/*.ref`) verified
  - Upstream IBDP / Dataplane Testrigs: **`17/17` Tier 1**, **`17/17` Tier 2**, **`24/24` Tier 3**, and **`25/25`** `dataplane/testrigs/*` active passing (`0` ignored)
  - Behavioral Control-Plane, BDD Reachability & Minesweeper Suites: **`26/26`** behavioral dataplane tests across 14 upstream Java suites (`0` ignored) + **`21/21`** BDD reachability & Minesweeper parity tests (`0` ignored)
  - Real Vendor Config Corpus Sweep: **`1,560`** upstream `testconfigs/` files across 14 vendor directories swept with **`0` panics** (`819/819` core configs passing `100%` strict bidirectional reversibility and idempotence)
  - Upstream Question Templates: **`75/75`** templates valid, **`72/72`** `validate-template` commands passing

### D. Vendor Grammar & Cloud Coverage Differences

| Area | `hier_config` v4 | Batfish |
|---|---|---|
| **Built-In Network OS Codecs** | **14 core `Platform` codecs** (deep codecs for Cisco IOS/IOS-XE, NX-OS, IOS-XR, Arista EOS, Juniper Junos, Fortinet FortiOS, Aruba AOS-CX, HP ProCurve, VyOS; baseline codecs for HP Comware5, Huawei VRP, Nokia SR Linux, Ruckus FastIron, Generic) **plus extended codecs** for **Palo Alto PAN-OS (flat `set` + SCM Terraform JSON + Panorama `DeviceGroup` inheritance flattening + `application-group`)**, **FortiManager ADOM inheritance flattening**, **Cisco ASA (incl. Twice-NAT 3-section ordering)**, **Check Point Gaia / Management JSON**, **FRR / Cumulus NCLU / SONiC `config_db.json`**, **F5 BIG-IP TMSH/IMISH (incl. `snatpool`/`monitor`/`rule` iRules/`net self`/`net route`)**, **A10 ACOS (incl. `ip nat pool`/`slb server`/weights)**, **HAProxy**, **Linux (`ip`/`nftables`/`tc`)**, **Nokia SR OS**, **Broadcom FASTPATH**, and **MRV** | ~25+ full ANTLR4 `LL(*)` vendor grammars with exhaustive line-level ANTLR `ParseWarning` diagnostics |
| **Public Cloud Models** | `hier_config_cloud` crate: **AWS** (VPC, Subnets, Route Tables, IGW, NAT, TGW with per-attachment route tables, VPC Peering, VPC Endpoints / PrivateLink, AWS Network Firewall, Direct Connect Gateway, Client VPN, NACLs, Security Groups, ALB/NLB, EC2), **Azure** (VNet, Subnets, VNet Peering, NSG, UDR, Azure Firewall, Application Gateway, ExpressRoute, VMs), and **GCP** (VPC Networks, Subnetworks + secondary ranges, Priority/Tag Firewalls + implied rules, Custom Routes, VPC Peering, Cloud Router eBGP & Cloud NAT, Cloud VPN, Forwarding Rules, Instances) | **AWS** (67 resource classes) and **Azure** (21 resource classes); **no native GCP model** |
| **Lossless Bidirectional Config Round-Trip** | **Yes:** preserves every unmodeled command in `ResidualConfig` for exact same-vendor round-tripping and `WorkflowRemediation` CLI generation | No (one-way parse into Vendor-Independent model) |

---

## 3. Empirical CPU, Latency & Memory Benchmarks

Rather than duplicating static numbers here that drift as optimizations land, all live head-to-head benchmark tables (**45-scenario common suite**, **`50 → 5,000`-device scaling curves** up to `56.2M` routes, **Heavy Enterprise Policy**, **unconstrained `* → *` symbolic reachability**, **bytes/route**, **retired CPU instructions**, and **OS kernel Max RSS / XNU peak footprint** against Batfish `v2026.08.27` JVM) are maintained procedurally in:

- **[Performance & Scale Benchmarks](benchmarks.md)** — canonical head-to-head `hier_config` v4 vs. Batfish report, regenerated directly from hardware runs via:
  ```bash
  uv run --no-sync python scripts/refresh_benchmarks.py
  ```
- **[Performance & Benchmarks (3.x → 4.0)](../dev/benchmarks.md)** — core tree parser and remediation speedups (`hier_config_core`).

### What Accounts for the Performance & Memory Differences?

An honest attribution separates **three distinct factors**:

1. **Client-Server IPC & Disk Serialization Overhead:**
   - Across multi-snapshot suites, `pybatfish` zips each snapshot, uploads over HTTP, unzips to disk, Java/LZ4-serializes every `VendorConfiguration`, `Configuration`, `Topology`, and `Answer`, and polls async workitems. Single-snapshot and native `-snapshotdir` single-JVM benchmarks remove this amplification and still show an order-of-magnitude wall-time, CPU-instruction, and memory advantage for Rust.
2. **Structural Rust vs. JVM Runtime Advantages:**
   - Batfish's JVM allocates `173–215 MiB` idle RSS (plus `~91 MiB` for `pybatfish`/`pandas`), retains large ANTLR4 ATN/DFA parser caches, carries per-object Java headers, and requires `2x–3x` G1GC headroom. `hier_config` uses flat unboxed `Copy` primitives (`PackedRibEntry`, `BddId(u32)`), `Arc`-deduplicated `RouteArena` / `AclStore` / `FleetPolicyStore` storage, zero GC headroom, and deterministic `Drop`.
3. **Real Extra Work Batfish Performs Today:**
   - **Full ANTLR4 ASTs:** Batfish parses nearly every vendor CLI clause into complete ASTs with exhaustive line-level `ParseWarning`s; `hier_config` parses lightweight indentation trees and preserves unmodeled lines verbatim in `ResidualConfig` (surfaced through `UnknownsLedger`).
   - **Eager All-Interface `ForwardingAnalysis`:** Batfish precomputes exact `deliveredToSubnet` / `exitsNetwork` / `neighborUnreachable` / `arpReplies` BDDs for every interface upfront; `hier_config` evaluates forwarding dispositions lazily along traversed hops and compiles destination-constrained / `RelativeVrfFib` BDDs on demand.
   - **On-Disk Snapshot Persistence:** Batfish persists compiled snapshots to disk for multi-user serving; `hier_config` currently operates in-memory (see [Topology Branching & Storage](roadmap/branching-and-storage.md) for the planned `BLAKE3` Merkle store).

---

## 4. When to Choose Which

- **Choose `hier_config` v4** when you want **sub-second in-process CI/CD & AI-agent verification loops**, **closed-loop vendor CLI remediation and rollback generation**, tight memory footprints (`346.9 MiB` at 2,500 devices / `14M` routes; `524.7 MiB` at 5,000 devices / `56M` routes), **MPLS/SRv6/TI-LFA & NG-MVPN/BIER/EVPN-SMET multicast**, **GCP + deep AWS + deep Azure** hybrid modeling, **Panorama, FortiManager & Prisma SD-WAN ION** support, **EVPN Type-5 VTEP underlay encapsulation**, **STP / L2 boundary / NFV / multi-vendor PBR / Linux `tc` QoS** modeling, or the zero-JVM Rust/Python library, REST/MCP server (`hier_config_server`), and Reachability Studio UI (`hier_config_ui`).
- **Choose Batfish (or pair it as a differential oracle)** when you require **exhaustive ANTLR4 line-level `ParseWarning`s** across obscure vendor clauses, **Junos conditional `routing-options generate` contributor-policy inheritance**, or an **on-disk persistent multi-snapshot database** today (`hier_config_server` currently serves snapshots in-memory + demand-driven `FleetRoutingSkeleton`; persistent SQLite/PostgreSQL `BLAKE3` Merkle storage is tracked as roadmap **#8** in [Topology Branching & Storage](roadmap/branching-and-storage.md)).

See [Remaining Batfish Parity Backlog](roadmap/batfish-remaining-parity-backlog.md) for the ranked list of remaining parity items and their current status.
