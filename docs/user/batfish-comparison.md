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
| **Static Routes & Recursive Next-Hops** | Yes (IPv4/IPv6, AD, tags, `Null0`, `next-vrf`, `track`) | Yes | Full parity |
| **OSPFv2** | Yes (multi-area, intra/inter-area, E1/E2, stub/totally-stubby/NSSA, passive, default-originate, redistribution) | Yes (plus virtual links, granular LSA 1/2/3/4/5/7 ABR/ASBR corner cases) | Core parity; Batfish covers rarer OSPF corner cases |
| **BGP (IPv4 Unicast)** | Yes (eBGP/iBGP, peer-groups, dynamic listen ranges, RR, confederations, add-path, multipath-relax, communities, AS-path regex, `continue`/`call` policies, aggregates, VRF leaking, self-loop rejection) | Yes (plus Junos `forwarding-context master` cross-VRF sessions & `advertise-external`) | Full parity on core IBDP suites; 2 corner cases tracked in backlog |
| **Dynamic IPv6 (BGPv6 / OSPFv3) & RFC 5549** | Yes (MP-BGP `ipv6 unicast`, OSPFv3, RFC 5549 IPv4-over-IPv6 unnumbered next-hops, dual-stack IPv6 `FactoredReachabilityEngine` & `BddArena`) | Yes | Full dual-stack control-plane and symbolic parity |
| **IS-IS** | Yes (L1/L2 adjacencies, NETs, metrics, redistribution) | Yes | Core parity |
| **EVPN / VXLAN / MLAG / FHRP** | Yes (L2/L3 VNI, EVPN Type-2/3/5, vPC/MLAG, VRRP/HSRP, GRE/IPsec) | Yes (plus data-plane VXLAN underlay encapsulation in traceroute & cross-VNI RT Type-5 import) | Control-plane parity; VTEP data-plane encap tracked in backlog |
| **EIGRP & RIP** | Yes (EIGRP AS/K-values, DUAL composite metric, AD `90`/`170`, `eigrpEdges`; RIP hop-count `1..=15`, `16`=infinity, split horizon, AD `120`) | Yes | Gated behind `ActiveProtocolFlags` (zero cost when unused) |
| **Dataplane-Coupled `TrackReachability` & `GeneratedRouteHelper`** | Yes (outer convergence loop with dataplane-coupled `TrackEvaluator` + conditional contributor routes) | Yes | Full parity |
| **ISP Auto-Modeling (`isp_configuration.json`)** | Yes (`load_isp_configuration_json` automatic ISP & Internet border synthesis) | Yes | Full parity |

*(Note: MPLS/LDP/RSVP-TE, BFD dataplane liveness, and IP Multicast PIM/IGMP are not simulated in Batfish's own dataplane either.)*

### B. Security, L2, Appliance & Host Modeling

| Capability | `hier_config` v4 | Batfish | Notes |
|---|---|---|---|
| **IPv4 / IPv6 ACLs & Object Groups** | Yes (content-addressed `AclStore`, non-expanding 3D object-group FDD/BDD compilation, shadowed-line, `compareFilters`, `findMatchingFilterLines`) | Yes | Full parity |
| **NAT (SNAT/DNAT) & Policy-Based Routing (PBR)** | Yes (concrete + symbolic preimage/pullback) | Yes (plus Cisco ASA Twice-NAT ordering & Junos SRX multi-pool NAT rulesets) | Core parity; deep NGFW NAT permutations tracked in backlog |
| **Security Zones & Stateful Firewall Sessions** | Yes (FortiOS, Cisco IOS ZBFW, Junos SRX, Palo Alto PAN-OS, Cisco ASA, Check Point; automatic return-flow session matching in `bidirectionalTraceroute` / `bidirectionalReachability`) | Yes (plus Panorama / FortiManager pre/post-rulebase inheritance hierarchies & application-ID groups) | Core parity; central manager inheritance tracked in backlog |
| **STP / RSTP / MSTP & L2 Broadcast-Domain Boundaries** | Yes (root election, port roles, L2 ring failover, `stp_topology`, explicit L3-bounded `BroadcastDomainBoundary` introspection) | Partial (L2/VLAN topology; limited STP loop pruning) | `hier_config` models explicit STP pruning and L2/L3 boundary isolation |
| **VIP / Pool Load Balancing** | Yes (F5 BIG-IP TMSH/IMISH, A10 ACOS, HAProxy, AWS ALB/NLB, GCP Forwarding Rules; health tracking, DNAT + SNAT, `virtual_servers`, `f5BigipVipConfiguration`, `a10VirtualServerConfiguration`) | Yes (deeper F5 TMSH/iRule & A10 ACOS grammar coverage) | Core parity; deeper F5/A10 edge stanzas tracked in backlog |
| **Transparent L2/SFC NFV & SD-WAN Overlays** | Yes (bump-in-the-wire inline L2 bridges + SD-WAN SLA path selection) | Not natively modeled | Unique to `hier_config` v4 |
| **Linux Network Stack (`ip rule`, `nftables`/`iptables`, `tc` QoS)** | Yes (`ip addr/route/rule/netns`, `mangle`/`nat`/`filter`, `tc` HTB/TBF/fq_codel/flower drop/redirect/NAT/DSCP/QoS) | Host JSON + `iptables` filter only | `hier_config` adds policy routing and `tc` packet-fate/QoS modeling |

### C. Verification Questions, Specifiers & Upstream Corpus Parity

- **Batfish Question Catalog (`75/75` templates validated):** `hier_config_questions` implements all **27 stable** and **48 experimental** upstream Batfish question families, including `detectLoops`, `*MultipathConsistency`, `compareFilters`, `findMatchingFilterLines`, `bidirectionalReachability`, `prefixTracer`, `filterTable`, `searchRoutePolicies`, `compareRoutePolicies`, `comparePeerGroupPolicies`, all `6` `resolve*Specifier` questions (recursive-descent specifier parser), all parse/conversion diagnostics (`fileParseStatus`, `initIssues`, `parseWarning`, `viConversion*`), all protocol/property tables, `outliers` (`sameDefinition` & `sameName`), and `compareSameName`.
- **Upstream Batfish Corpus Test Results (`crates/hier_config_batfish_compat` & `crates/hier_config_dataplane`):**
  - `tests/basic/commands`: **`11/11`** passing
  - Upstream Golden `.ref` Files: **`103/103`** (`tests/questions/{stable,experimental}/*.ref`, `tests/basic/*.ref`, `tests/parsing-tests/*.ref`) verified
  - Upstream IBDP / Dataplane Testrigs: **`17/17` Tier 1**, **`17/17` Tier 2**, **`24/24` Tier 3**, and **`25/25`** `dataplane/testrigs/*` active passing (`0` ignored)
  - Behavioral Control-Plane, BDD Reachability & Minesweeper Suites: **`21/26`** behavioral dataplane tests across 14 upstream Java suites + **`20/21`** BDD reachability & Minesweeper parity tests (with the 6 real corner-case gaps explicitly tracked via `#[ignore = "KNOWN GAP"]`)
  - Real Vendor Config Corpus Sweep: **`1,560`** upstream `testconfigs/` files across 14 vendor directories swept with **`0` panics** (`819/819` core configs passing `100%` strict bidirectional reversibility and idempotence)
  - Upstream Question Templates: **`75/75`** templates valid, **`72/72`** `validate-template` commands passing

### D. Vendor Grammar & Cloud Coverage Differences

| Area | `hier_config` v4 | Batfish |
|---|---|---|
| **Built-In Network OS Codecs** | **14 core `Platform` codecs** (deep codecs for Cisco IOS/IOS-XE, NX-OS, IOS-XR, Arista EOS, Juniper Junos, Fortinet FortiOS, Aruba AOS-CX, HP ProCurve, VyOS; baseline codecs for HP Comware5, Huawei VRP, Nokia SR Linux, Ruckus FastIron, Generic) **plus extended codecs** for **Palo Alto PAN-OS (flat `set` + SCM Terraform JSON)**, **Cisco ASA**, **Check Point Gaia / Management JSON**, **FRR / Cumulus NCLU / SONiC `config_db.json`**, **F5 BIG-IP TMSH/IMISH**, **A10 ACOS**, **HAProxy**, **Linux (`ip`/`nftables`/`tc`)**, **Nokia SR OS**, **Broadcom FASTPATH**, and **MRV** | ~25+ full ANTLR4 `LL(*)` vendor grammars with deeper long-tail stanza coverage (e.g., PAN-OS/Panorama & FortiManager multi-layer inheritance, ASA Twice-NAT, SRX multi-pool NAT, deep F5 TMSH/iRules, and line-level ANTLR `ParseWarning` diagnostics) |
| **Public Cloud Models** | `hier_config_cloud` crate: **AWS** (VPC, Subnets, Route Tables, IGW, NAT, TGW, Peering, NACLs, Security Groups, ALB/NLB, EC2), **Azure** (VNet, Subnets, NSG, UDR, VMs), and **GCP** (VPC Networks, Subnetworks + secondary ranges, Priority/Tag Firewalls + implied rules, Custom Routes, VPC Peering, Cloud Router eBGP & Cloud NAT, Cloud VPN, Forwarding Rules, Instances) | **AWS** (67 resource classes: deeper TGW route-table propagation, VPC Endpoints/PrivateLink, Network Firewall, Direct Connect, Client VPN) and **Azure** (21 resource classes: deeper Azure Firewall, Application Gateway, VNet Peering/ExpressRoute); **no native GCP model** |
| **Lossless Bidirectional Config Round-Trip** | **Yes:** preserves every unmodeled command in `ResidualConfig` for exact same-vendor round-tripping and `WorkflowRemediation` CLI generation | No (one-way parse into Vendor-Independent model) |

---

## 3. Empirical CPU, Latency & Memory Benchmarks

Rather than duplicating static numbers here that drift as optimizations land, all live head-to-head benchmark tables (**45-scenario common suite**, **`50 → 5,000`-device scaling curves** up to `56.2M` routes, **Heavy Enterprise Policy**, **unconstrained `* → *` symbolic reachability**, **bytes/route**, **retired CPU instructions**, and **OS kernel Max RSS / XNU peak footprint** against Batfish `v2026.08.27` JVM) are maintained procedurally in:

- **[`crates/hier_config_batfish_compat/BENCHMARKS.md`](https://github.com/netdevops/hier_config/blob/next/crates/hier_config_batfish_compat/BENCHMARKS.md)** — canonical head-to-head `hier_config` v4 vs. Batfish report, regenerated directly from hardware runs via:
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
   - **On-Disk Snapshot Persistence:** Batfish persists compiled snapshots to disk for multi-user serving; `hier_config` currently operates in-memory (see [Topology Branching & Storage](../architecture/branching-and-storage.md) for the planned `BLAKE3` Merkle store).

---

## 4. When to Choose Which

- **Choose `hier_config` v4** when you want **sub-second in-process CI/CD & AI-agent verification loops**, **closed-loop vendor CLI remediation and rollback generation**, tight memory footprints (`1.76 GiB` at 2,500 devices / `14M` routes; `4.94 GiB` at 5,000 devices / `56M` routes), **GCP + AWS + Azure** hybrid modeling, **STP / L2 boundary / NFV / SD-WAN / Linux `tc` QoS** modeling, or embeddable Rust/Python tooling with zero JVM or container runtime.
- **Choose Batfish (or pair it as a differential oracle)** when you require **exhaustive ANTLR4 line-level `ParseWarning`s**, deep **Panorama / FortiManager inheritance flattening**, **Cisco ASA Twice-NAT / Junos SRX multi-pool NAT** edge cases, deeper **AWS 67-class / Azure 21-class** cloud resource coverage (e.g., AWS Network Firewall, PrivateLink, Direct Connect), or a **built-in multi-user persistent snapshot server** today.

See [Remaining Batfish Parity Backlog](../roadmap/batfish-remaining-parity-backlog.md) for the ranked list of remaining parity items and their current status.
