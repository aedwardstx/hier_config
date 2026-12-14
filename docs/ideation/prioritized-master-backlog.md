# Master Prioritized Ideation Backlog

This document provides a **single, unified, prioritized view of every architectural idea** across the `docs/ideation/` collection, calibrated against **what is already implemented and verified today** in `hier_config` v4 (`hier_config.experimental`).

---

## 1. Current Project Baseline (Already Shipped Today)

Many capabilities originally conceived in early ideation waves are **now shipped, tested, and benchmarked** in the workspace (`crates/hier_config_{ir,codecs,topology,dataplane,questions,cloud,batfish_compat,py}`):

| Pillar | Shipped Capabilities |
|---|---|
| **Bidirectional Vendor & Cloud Codecs** | Lossless `NeutralConfig + ResidualConfig` round-tripping across all **14 built-in `Platform`s** (including deep IOS/IOS-XE, NX-OS, IOS-XR, EOS, Junos, FortiOS, VyOS, Aruba AOS-CX, HP ProCurve) **plus** Palo Alto PAN-OS & SCM Terraform Plan JSON, Cisco ASA, Check Point, FRR/Cumulus/SONiC, F5 BIG-IP TMSH/IMISH, A10 ACOS, HAProxy, Linux (`ip`/`nftables`/`tc`), Nokia SR OS, Broadcom FASTPATH, MRV, and **`hier_config_cloud` (AWS & Azure VPC/VNet/SG/NSG/TGW)**. |
| **Topology & Operational Grounding** | L1/L2/L3 adjacency synthesis, **explicit L2 broadcast-domain boundary detection** (`BroadcastDomainBoundary`), per-VLAN RSTP/MSTP pruning, LAG/MLAG/vPC/VSX, HSRP/VRRP, VXLAN/EVPN L2/L3 VNIs, GRE/IPsec, SD-WAN overlays, inline bump-in-the-wire NFV, `isp_configuration.json`, and **`OperationalFactBundle` (`LLDP`, `ARP`/`ND`, `MAC`, interface oper-state)**. |
| **Converged Control Plane & Scale** | Static, OSPF (`16 B` `CompactOspfEntry` with 4-way inline ECMP + dirty-prefix bitsets/CSR deltas), OSPFv3, IS-IS, EIGRP, RIP, BGP (iBGP/eBGP/RR/confed/add-path/RFC 5549 unnumbered/BGPv6 + lazy on-demand `bgp_backup_rib`), VRF route-leaking, EVPN Type-2/3/5, dataplane-coupled `TrackEvaluator`, **dirty-set + zero-unpack multi-protocol convergence**, **per-device `DirectVrfRib`** (including iteration-0 Connected/Static pass), **packed `RouteArena` + `Weak` `SharedRibCache`** (100M+ route architecture), **`CompactEvpnTables`**, and **cold SoA `BmpStore`**. |
| **3-Layer Symbolic Dataplane** | **Dual-stack IPv4/IPv6 Complement-Edge ROBDD (`BddArena`)** with mark-and-sweep GC, **Factored `DEC × Policy-AP` engine (`FactoredReachabilityEngine` + `BranchPredicateOverlay`)** completing unconstrained `* -> *` reachability on 2,500 devices in `~370 ms`, **7-level Interval `FddArena`**, and content-addressed **`AclStore` (`CanonicalIpv4Acl` + non-expanding 3D object-group product)**. |
| **Demand-Driven Policy & Fleet Interning** | **`LoweringMode::ActiveOnly`** transitive active-root closure pruning orphaned/disabled policies into `dormant_structures`, cold **`DeviceSource` + transparent auto-hydration** on targeted ACL/route-policy queries, `bind_and_hydrate()` for `O(1)` `fork()` branches, and **`FleetPolicyStore` in-place `Arc` deduplication** of `NetworkObjectGroup`, `ServiceObjectGroup`, and `ZonePolicyRule`. |
| **Verification, Trust & Hygiene** | **74+ Batfish-parity questions**, pure-Rust **Minesweeper** symbolic BGP policy search/equivalence, **113+ Batfish Tier 1–5 reference testrigs**, **Unknowns Ledger** (`Proven` / `Conditional` / `Unverifiable`, dormant-aware) + `fleet_unknowns_summary()`, `SecretValue` redaction baseline, 14-platform `reversibility_invariants`, metamorphic & parser-fuzz suites, `.claude/skills/hier-config-codec-gap-audit`, and procedural `scripts/refresh_benchmarks.py`. |

---

## 2. Prioritized Roadmap Across All Ideation Themes

Ideas are grouped into **five execution tiers** ordered by **engineering leverage, prerequisite dependencies, and confidence**:

```mermaid
flowchart TD
    T0["Tier 0: Immediate Foundation & Sub-2 GiB Fleet Memory\n(Confidence: 90-95% | In-Memory Polish, Secret HMAC, Git Fact Loop)"]
    T1["Tier 1: Operational Truth, Resiliency & Safe Change Gating\n(Confidence: 85-95% | BMP Oracle, Resiliency/Timers/BW, Sec Assertions, MOP Verifier)"]
    T2["Tier 2: Real-NOS Fidelity Loop, Policy Tightening & Service APIs\n(Confidence: 80-90% | Containerlab Learning, Excess Reachability, MCP/gRPC/Receipts, Symmetry)"]
    T3["Tier 3: Identity/Micro-Seg, QoS Contention & Snapshot Merkle DAG\n(Confidence: 75-85% | SGT/NAC BDDs, DFW/eBPF, QoS Solver, SQLite/PG Branching + IaC Compositor)"]
    T4["Tier 4: Hyperscale Sharding, Active Intent Compiler & Ecosystem\n(Confidence: 65-80% | 1M-Node Shards/CoI, Arrow/DataFusion, Compiler, Migration, WASM/LSP, RL/ZK)"]
    T0 --> T1 --> T2 --> T3 --> T4
```

---

### Tier 0 — Immediate Foundation & Sub-2 GiB Fleet Memory (Next Up)

Highest ROI items that harden single-node fleet scale (`< 2.0 GiB` RSS for ~5,000 enterprise devices), eliminate noisy classifier false positives, and lock in safe Git-backed operational workflows.

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **0.1** | **Streaming Bounded-Channel Ingest + Single-Scope Worker Pool + Allocator Purge (`R1`)** | **95%** | S | Eliminates `~800–1,100 MiB` of abandoned thread-heap and concurrent AST spike during `load_files_parallel`. | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md) |
| **0.2** | **CSR `CompactEndpoint` `Layer2Topology` + Lazy L2 Edge Synthesis + Deduplicated `StpTopology` (`R2`)** | **95%** | M | Cuts `SynthesizedTopology` RAM from `~1.34 GiB` to `< 120 MiB` on switch-heavy fleets. | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md) |
| **0.3** | **Lazy `Option<Tree>` Empty `ResidualConfig` + `CatalogMap` Cohort Sharing + Interned `ZonePolicyRule` Slices + Slim `NeutralInterface` (`R3–R6`)** | **85–90%** | M | Crosses **`< 1.5 GiB` post-ingest / `< 2.0 GiB` full-pipeline peak RSS** across `5,000` devices (`7M` object bindings). | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md) |
| **0.4** | **Unknowns Classifier Precision Polish & Default Verdict Propagation** | **95%** | S | Suppress false-positive `critical` hits on hardware TCAM profile stanzas (`hardware tcam ... mpls`) and attach path-scoped `EpistemicVerdict` directly onto every `reachability()` and `NetworkAuditSuite` result; add automatic symbolic-vs.-concrete witness replay self-checks. | [Trust, Fidelity & Oracles](fidelity-and-oracles.md) |
| **0.5** | **Vendor-Aware Secret Scanner & Equality-Preserving `$HC_HMAC$` Redactor (`P1.1`)** | **95%** | M | Keyed `BLAKE3` tokenization normalizes Type-7/`$9$` salts so Git/AI snapshots contain zero plaintext secrets while BGP/OSPF/IPsec/FHRP auth-match checks remain 100% accurate. | [Priority 1 Roadmap](priority-one-roadmap.md), [Dev Loop & Secrets](dev-loop-facts-secrets-and-gitops.md) |
| **0.6** | **Canonical Git Fact Bundle CLI/SDK Sync & `verify_bidirectional_roundtrip()` (`P1.2`)** | **90%** | M | Deterministic sorted Git bundle (`configs/` + `lldp` + `arp/mac` + `interface_state` + `.hier-manifest.json`) plus combined syntactic (`remediation == ∅`) and semantic (`differential_reachability == ∅`) round-trip gate. | [Priority 1 Roadmap](priority-one-roadmap.md), [Dev Loop & Secrets](dev-loop-facts-secrets-and-gitops.md) |
| **0.7** | **Zero-Clone BGP Route-Policy Evaluation & `PathAttrId` Policy Memoization (Convergence `#4`)** | **88%** | S–M | Follows the landed zero-unpack multi-protocol convergence, per-device `DirectVrfRib`, and `16 B` `CompactOspfEntry` (`#1–#3`): borrows `&[u32]` AS-paths and `&[u64]` communities copy-on-write in `RoutePolicyContext` (allocating only on `set` mutation) and memoizes prefix-independent policy outcomes by `PathAttrId` — saving `-50 MiB` (`1,000` dev) / `-200 to -400 MiB` (`2,500` dev transient slab pressure) and speeding up BGP convergence `+25–45%` on route-map-heavy fabrics. | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md) |
| **0.8** | **Atomic Work-Stealing `num_workers` Streaming Batches + Reusable Thread-Local Scratch Buffers (Convergence `#5`)** | **85%** | S | Replaces 64-device chunk barriers with `N` persistent worker threads pulling from an `AtomicUsize` work index in a single `thread::scope` per iteration and reusing pre-cleared scratch maps (`12` live maps instead of `64`) — saving `-40 MiB` (`1,000` dev) / `-200 to -400 MiB` (`2,500` dev) and accelerating convergence `+5–15%` by eliminating `40` barrier syncs per iteration and map re-allocations. | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md) |
| **0.9** | **`"Base Table ∖ Local Connected"` Pod/Role Sharing in `SharedRibCache` & `SharedFibCache` (Convergence `#6`)** | **85%** | S–M | Keeps locally shadowed remote routes inside `shared_remote` (shadowed at lookup/FIB time by higher-precedence `local_entries` / Connected AD `0`) so all leaves on the same spine group share 100% identical `shared_remote` slices instead of missing on each leaf's own `/24` — saving `-20 MiB` (`1,000` dev) / `-130 to -150 MiB` steady-state (`166 MiB → ~15–25 MiB` for `14M` routes) with `+5%` query/FIB cache locality. | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md) |
| **0.10** | **Post-Convergence `RouteArena` Compaction + `Dataplane::from_snapshot_lazy()` Default (Convergence `#7`)** | **75%** | S–M | Defers LPM `PrefixTrie` compilation until `(node, vrf)` query (`+10–15%` faster `from_snapshot`, `~0.1–1 ms` first-query compile) and sweeps orphaned `NextHopGroupId` / `PathAttrId` arena entries (`~20–40 ms` one-time arena sweep), saving `-25 MiB` (`1,000` dev) / `-100 to -300 MiB` (`2,500` dev; significantly more on non-symmetric enterprise fleets). | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md) |

---

### Tier 1 — Operational Truth, Automated Resiliency & Safe Change Gating

Turns the fast in-memory model into an operationally grounded daily engineering and change-review gate (completing `P1.3–P1.6`).

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **1.1** | **BMP Live `Adj-RIB-In` Grounding & `Loc-RIB` Oracle Diff (`P1.3`)** | **90%** | M | Grounds external ISP/carrier/cloud peers from live BMP feeds and continuously diffs modeled vs. live `Loc-RIB` into *Model Bug*, *Operational Drift*, or *Provider Behavior*. | [Priority 1 Roadmap](priority-one-roadmap.md), [Trust, Fidelity & Oracles](fidelity-and-oracles.md) |
| **1.2** | **Zero-Config Resiliency Scanner (`find_resiliency_issues()`), Timer Chains & `min_bandwidth_bps` (`P1.4`)** | **90%** | M–L | Automatically surfaces `min_cut == 1` SPOFs, MLAG/vPC orphans, untracked static routes, FHRP/STP tromboning, post-failure asymmetric stateful firewall drops, `RecoverySloPolicy` timer violations, and post-failover capacity bottlenecks. | [Priority 1 Roadmap](priority-one-roadmap.md), [Resilience & Timing](resilience-and-recovery-timing.md) |
| **1.3** | **Control-Plane Security Assertions & Accidental Route-Advertisement Fault Injection (`P1.5`)** | **90%** | M | Audits `max-prefix`, `$HC_HMAC$` peer auth, bogon/default filters, and CoPP; simulates one-call "fat-finger" redistribution, RFC 1918 leaks, and branch `/24` hijacks to prove hub/edge filters contain blast radius. | [Priority 1 Roadmap](priority-one-roadmap.md), [Identity & Security](identity-policy-and-security.md) |
| **1.4** | **Multi-Step MOP / NOS-Upgrade Sequence Verifier with Live Interface-State Overlay (`P1.6`)** | **85%** | M–L | Verifies every intermediate state `[S_0..S_k]` and rollback `[R_k..R_1]` (including EOS/NX-OS/OSPF/IS-IS/BGP graceful drains), blocking execution when backup links are `oper-down`, taking loss/CRC errors, or recently flapped. | [Priority 1 Roadmap](priority-one-roadmap.md), [Safe Changes & Gating](safe-changes-and-agent-gating.md) |
| **1.5** | **Human-Verifiable Explainability ("Show Your Work" Citations)** | **90%** | S–M | Attach exact `(file, line_range, vendor_stanza)` provenance to every winning route, ACL drop, NAT rewrite, and `AuditFinding` so engineers can verify verdicts in seconds. | [Trust, Fidelity & Oracles](fidelity-and-oracles.md) |

---

### Tier 2 — Real-NOS Fidelity Loop, Policy Tightening & Programmatic Service Layer

Scales model trust via real virtualized network OS testing, exposes building blocks for telemetry-driven firewall tightening, and wraps the engine for CI/CD and AI agent enforcement.

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **2.1** | **Containerlab Automated Vendor Behavior Learning Loop** | **85%** | L | Ranks top Unknowns Ledger stanzas, synthesizes minimal A/B probe topologies, executes them against real NOS images (`cEOS`, `FRR`, `SR Linux`, `vJunos`), and codifies verified behavior as permanent regression tests. | [Trust, Fidelity & Oracles](fidelity-and-oracles.md) |
| **2.2** | **Least-Privilege Policy Synthesis Building Blocks (`excess = actual - utilized`)** | **85%** | L | Exposes `FlowSet`, metered vantage-cone partitioning (`observed_cone` vs. `blind_cone`), NAT/VIP symbolic pullback, header coarsening, prime-implicant ACL/zone-rule synthesis, branch non-detriment proof, and `WorkflowRemediation` CLI output. | [Excess Reachability & Synthesis](excess-reachability-and-policy-synthesis.md) |
| **2.3** | **`hier-config-mcp` + REST/gRPC/Arrow Flight Service + Signed Verification Receipts** | **85%** | M–L | Exposes multi-branch verification to CI/CD (SARIF), analytics notebooks (zero-copy Arrow Flight), and AI agents (`hier-config-mcp`), enforcing cryptographic **Ed25519 Verification Receipts** and Snowcap safe step ordering before push. | [Service Exposure](service-exposure.md), [Safe Changes & Gating](safe-changes-and-agent-gating.md) |
| **2.4** | **Bonsai-Style Site Symmetry Compression & Automated Snowflake Detection** | **85%** | M | Clusters hundreds/thousands of retail/branch sites by normalized `NeutralConfig` fingerprint—verifying the canonical site template once, verifying per-site deltas in milliseconds, and flagging drifted "snowflake" sites. | [Query Engine & Symmetry](query-engine-and-symmetry.md) |
| **2.5** | **Shared-Fate Risk Groups (SRLGs), BGP Wedgie Detection & Live Redundancy Budgets** | **85%** | M | Models shared line-card/conduit/carrier/controller fate in `min_cut`, detects RFC 4264 BGP wedgies, and combines optics/link telemetry with circuit MTBF for availability-economics prioritization. | [Resilience & Timing](resilience-and-recovery-timing.md) |
| **2.6** | **OSPF/BGP Role-Symmetry Compression (Bonsai-Style Template Convergence)** | **65%** | L | Detects structurally symmetric sites/leaves (up to local Connected prefixes), converges one representative per equivalence class, and fans out per-device local deltas — saving `-50% to -90%` memory and accelerating convergence `3×–10×` on symmetric branch/pod fleets (`~50–200 ms` upfront clustering cost; requires strict equivalence proofs to preserve exactness). | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md), [Query Engine & Symmetry](query-engine-and-symmetry.md) |

---

### Tier 3 — Identity / Micro-Segmentation, QoS Contention & Persistent Snapshot DAG

Extends verification into endpoint/identity security layers, traffic-matrix congestion under failure, and persistent multi-repo Git-like database state.

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **3.1** | **SQLite / PostgreSQL `BLAKE3` Merkle Snapshot DAG + Federated IaC Ownership Manifests** | **85%** | L | Persistent Git-like branching (`production`, `iac/<domain>`, `intended/composite`, `pr/*`) composed via `HConfig.future()` with fail-closed `MatchRule` ownership collision checks, `routing_inputs_hash` early-cutoff, **Routing Time Machine**, and **`Network Bisect`**. | [Branching & Storage](branching-and-storage.md), [Query Engine & Symmetry](query-engine-and-symmetry.md) |
| **3.2** | **Identity/SGT/NAC BDD Dimensions, Effective Policy Stack & RADIUS Fail-Open Modeling** | **80%** | L | Adds SGT, User-ID, posture, and 802.1X/MAB/critical-auth outcomes as first-class BDD variables; computes reverse identity queries, surfaces multi-layer policy disagreements, models RADIUS-down blast radius, and builds multi-hop lateral-movement graphs. | [Identity & Security](identity-policy-and-security.md) |
| **3.3** | **Intra-Subnet, Hypervisor DFW & Host/eBPF Micro-Segmentation Modeling** | **80%** | L | Closes east-west L2 blindness across PVLANs/SGACLs, VMware NSX / Nutanix DFW, and Linux `nftables` / Cilium / K8s `NetworkPolicy`, including `visibility_only -> enforced` ring-fencing proofs. | [Identity & Security](identity-policy-and-security.md) |
| **3.4** | **QoS-Aware Multi-Commodity Contention Solver Under Load & $k$-Failure** | **80%** | L | Combines NetFlow/IPFIX traffic demand matrices with modeled LLQ/CBWFQ/shaper hierarchies across all single-link/SRLG failures to catch priority-policer clipping, DSCP bleaching, and post-failover queue starvation. | [Resilience & Timing](resilience-and-recovery-timing.md) |
| **3.5** | **Deep Long-Tail Codec & Cloud Extensions (`CloudFabric`, Panorama Stacks, Junos `generate`)** | **80%** | M–L | Higher-level vendor-neutral `CloudFabric` IR across AWS/Azure/GCP + Terraform Plan ingestion, Panorama template/device-group inheritance stacks, and Junos conditional aggregate contributor policies. | [Dev Loop & Cloud](dev-loop-facts-secrets-and-gitops.md), [Batfish Parity Backlog](batfish-remaining-parity-backlog.md) |

---

### Tier 4 — Hyperscale (`1M`-Device) Sharding, Active Intent Compiler & Ecosystem

Long-horizon capabilities that scale beyond single-server memory or turn the verification engine into an active compiler, IDE companion, and AI training environment.

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **4.1** | **1,000,000-Device Hot/Cold Split (`rkyv`), Two-Phase Cone-of-Influence & Distributed Shards** | **75%** | XL | `4–8 KB/device` hot RAM + summary-graph vectored NVMe/DB CoI hydration + routing-domain border `Adj-RIB-Out` sharding + **Lightyear** modular domain contracts + **Arrow/Parquet + DataFusion** SQL FIBs. | [Million-Device Scale](million-device-scale.md), [Query Engine & Symmetry](query-engine-and-symmetry.md) |
| **4.2** | **Intent-to-Config Network Compiler with Symbolic Translation Validation** | **80%** | L–XL | Compiles high-level connectivity/segmentation/SLO intent to vendor CLI, re-parses and proves BDD equivalence automatically, and emits minimal `WorkflowRemediation` diffs. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) |
| **4.3** | **Equivalence-Proven Hardware/Vendor Migration & Firewall Rule Consolidation** | **80%** | L | Swaps legacy IOS/ASA/PAN-OS/FortiOS configs to target platforms inside an ephemeral branch, proving `differential_reachability == ∅` and minimizing fragmented rulesets via BDD prime implicants. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) |
| **4.4** | **Ubiquitous Developer Ecosystem: `wasm32` Browser Build, `hier-config-lsp` & Shared Invariants** | **85%** | M–L | Pure-Rust WASM build for zero-server browser sandboxes, real-time VS Code/Neovim LSP diagnostics for shadowed ACLs and broken refs, and an open `NetworkAuditSuite` invariant library. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) |
| **4.5** | **Failure-Robust TE Optimizer, Generative Site Design & Full-Stack Business Impact** | **70%** | XL | Synthesizes failure-resilient OSPF/BGP/SD-WAN weights, generates complete verified branch configs + BOMs from requirements, and joins L1–L4 with K8s/app dependency graphs. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) |
| **4.6** | **Verifiable RL Training Gym & Zero-Knowledge Compliance Attestations** | **65–75%** | L–XL | Sub-100ms deterministic RL `step()` environment with mathematically grounded rewards for post-training network agents; `in-toto`/SLSA signed compliance proofs and zkVM private segmentation attestations. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md), [Identity & Security](identity-policy-and-security.md) |
