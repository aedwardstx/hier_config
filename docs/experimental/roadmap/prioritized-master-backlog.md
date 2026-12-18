# Master Prioritized Ideation Backlog

This document provides a **single, unified, prioritized view of remaining architectural roadmap items** across `docs/experimental/roadmap/`, `docs/experimental/architecture/`, and `docs/experimental/verification/`, calibrated against what is already shipped in `hier_config` v4 (`hier_config.experimental`).

---

## 1. Current Project Baseline (Shipped Today)

See [System Architecture](../architecture/index.md), [Memory & Data Structures](../architecture/memory-and-data-structures.md), and [Network Analysis](../network-analysis.md) for full details of the shipped stack across `crates/hier_config_{ir,codecs,topology,dataplane,questions,cloud,batfish_compat,simd,py}`:

| Pillar | Shipped Capabilities |
|---|---|
| **Bidirectional Vendor & Cloud Codecs** | Lossless `NeutralConfig + ResidualConfig` round-tripping across all **14 built-in `Platform`s**, extended NGFW/Linux/ADC codecs (PAN-OS, ASA, Check Point, FRR/SONiC, F5, A10, HAProxy, Linux `ip`/`nftables`/`tc`, SR OS, FASTPATH, MRV), and **`hier_config_cloud` (AWS, Azure & GCP)**. |
| **Compact Ingest, IR & Topology** | Single-scope heaviest-first bounded-channel streaming ingest + post-ingest `mimalloc` purge, `LoweringMode::ActiveOnly` + dormant auto-hydration, `FleetPolicyStore` (`CatalogMap` cohort overlays + `SharedStrSet`), compact `VlanSet`, zero-rules `ResidualConfig::empty_for_platform`, `StructureRef` `line_text` stripping, CSR `Layer2Topology` + `Arc<StpTopology>`, L1/L2/L3/VXLAN/MLAG/IPsec/SD-WAN/NFV synthesis, `BroadcastDomainBoundary`, and `OperationalFactBundle`. |
| **Converged Control Plane & SIMD** | Dirty-set zero-unpack Static/OSPF/OSPFv3/IS-IS/EIGRP/RIP/BGP/EVPN/VRF-leak convergence, `RouteArena` + `DirectVrfRib` + `SharedRibCache` + `SharedFibCache` + lazy per-VRF FIB defaults (`from_snapshot_lazy`), single-scope `AtomicUsize` RIB streaming, prefix-independent `(PathAttrId)` BGP policy memoization, multi-tenant VRF/VTEP underlay memoization, `CompactEvpnTables`, cold SoA `BmpStore`, 3-layer symbolic engine (`BddArena` with 16-slot SIMD GC/rehash, `FactoredReachabilityEngine`, `FddArena`), and `hier_config_simd`. |
| **Verification, Resiliency & Symmetry** | 75+ Batfish-parity questions, segmented `ColumnarTable` (`Constant`/`RLE`), `PolicyPathQuestion` (`policy_path()`), `ResiliencyScannerQuestion` (`find_resiliency_issues()`), `ControlPlaneSecurityQuestion` (`control_plane_security()`), `RouteLeakSimulationQuestion` (`simulate_route_leak()`), `SiteSymmetryQuestion` (`site_symmetry()`), pure-Rust `minesweeper`, `UnknownsLedger`, `NetworkAuditSuite`, and CI-enforced declarative JSON (`>= 88%`) & combined (`>= 92%`) Rust coverage gates. |

---

## 2. Prioritized Roadmap Across All Remaining Themes

Ideas are grouped into **five execution tiers** ordered by **engineering leverage, prerequisite dependencies, and confidence**:

```mermaid
flowchart TD
    T0["Tier 0: Immediate Foundation & Remaining Memory Polish\n(Confidence: 85-95% | Cold Interface Boxing, Unknowns Polish, Secret HMAC, Git Fact Loop)"]
    T1["Tier 1: Operational Truth, Safe Change Gating & Explainability\n(Confidence: 85-90% | BMP Oracle, MOP Verifier, Citations, Seam Oracles)"]
    T2["Tier 2: Real-NOS Fidelity Loop, Policy Tightening & Service APIs\n(Confidence: 75-90% | Containerlab, Excess Reachability, MCP/gRPC/Receipts, Working in Reverse)"]
    T3["Tier 3: Identity/Micro-Seg, QoS Contention & Snapshot Merkle DAG\n(Confidence: 75-85% | SGT/NAC BDDs, DFW/eBPF, QoS Solver, SQLite/PG Branching + IaC Compositor)"]
    T4["Tier 4: Hyperscale Sharding, Active Intent Compiler & Ecosystem\n(Confidence: 65-80% | 1M-Node Shards/CoI, Arrow/DataFusion, Compiler, Migration, WASM/LSP, RL/ZK)"]
    T0 --> T1 --> T2 --> T3 --> T4
```

---

### Tier 0 — Immediate Foundation & Remaining Memory Polish

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **0.1** | **Cold `NeutralInterface` Boxing (`Option<Box<InterfaceRoutingAndServices>>`)** | **85%** | M | Moves rare L3/overlay/NAC/FHRP/STP sub-fields behind a single `Option<Box<...>>` so pure L2 access switchports shrink to `~96 B` (`-150 to -250 MiB` on switch-heavy 5,000-device fleets). | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md) |
| **0.2** | **Unknowns Classifier Precision Polish & Default Verdict Propagation** | **95%** | S | Suppress false-positive `critical` hits on hardware TCAM profile stanzas (`hardware tcam ... mpls`), attach path-scoped `EpistemicVerdict` uniformly onto `reachability()` and `NetworkAuditSuite`, and add automatic symbolic-vs.-concrete witness replay self-checks. | [Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md) |
| **0.3** | **Vendor-Aware Secret Scanner & Equality-Preserving `$HC_HMAC$` Redactor (`P1.1`)** | **95%** | M | Keyed `BLAKE3` tokenization normalizes Type-7/`$9$` salts so Git/AI snapshots contain zero plaintext secrets while BGP/OSPF/IPsec/FHRP auth-match checks remain 100% accurate. | [Priority 1 Roadmap](priority-one-roadmap.md), [Dev Loop & Secrets](../verification/dev-loop-facts-secrets-and-gitops.md) |
| **0.4** | **Canonical Git Fact Bundle CLI/SDK Sync & `verify_bidirectional_roundtrip()` (`P1.2`)** | **90%** | M | Deterministic sorted Git bundle (`configs/` + `lldp` + `arp/mac` + `interface_state` + `.hier-manifest.json`) plus combined syntactic (`remediation == ∅`) and semantic (`differential_reachability == ∅`) round-trip gate. | [Priority 1 Roadmap](priority-one-roadmap.md), [Dev Loop & Secrets](../verification/dev-loop-facts-secrets-and-gitops.md) |

---

### Tier 1 — Operational Truth, Safe Change Gating & Explainability

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **1.1** | **BMP Live `Adj-RIB-In` Grounding & `Loc-RIB` Oracle Diff (`P1.3`)** | **90%** | M | Grounds external ISP/carrier/cloud peers from live BMP feeds and continuously diffs modeled vs. live `Loc-RIB` into *Model Bug*, *Operational Drift*, or *Provider Behavior*. | [Priority 1 Roadmap](priority-one-roadmap.md), [Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md) |
| **1.2** | **Multi-Step MOP / NOS-Upgrade Sequence Verifier with Live Interface-State Overlay (`P1.6`)** | **85%** | M–L | Verifies every intermediate state `[S_0..S_k]` and rollback `[R_k..R_1]` (including EOS/NX-OS/OSPF/IS-IS/BGP graceful drains), blocking execution when backup links are `oper-down`, taking loss/CRC errors, or recently flapped. | [Priority 1 Roadmap](priority-one-roadmap.md), [Safe Changes & Gating](../verification/safe-changes-and-agent-gating.md) |
| **1.3** | **Human-Verifiable Explainability ("Show Your Work" Citations)** | **90%** | S–M | Attach exact `(file, line_range, vendor_stanza)` provenance to every winning route, ACL drop, NAT rewrite, `PolicyPathHop`, and `AuditFinding` so engineers can verify verdicts in seconds. | [Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md) |
| **1.4** | **Integrated Cross-Layer Seam Oracles, Question Algebraic Laws & Seam-Mutation Gates** | **90%** | M | Closes cross-crate blind spots via `Answer(Q, Raw) == Answer(Q, Emit(Lower(Raw)))` semantic round-trip checks, universal concrete ↔ symbolic witness replay (`BidirectionalReachability`, `SearchFilters`, `Minesweeper`), cross-question `proptest` identities, PyO3 scenario parity, reason-code assertions, and `cargo-mutants` seam gates. | [Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md), [MC/DC Testing Plan](../verification/mcdc-scenario-testing-plan.md) |

---

### Tier 2 — Real-NOS Fidelity Loop, Policy Tightening & Programmatic Service Layer

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **2.1** | **Containerlab Automated Vendor Behavior Learning Loop** | **85%** | L | Ranks top Unknowns Ledger stanzas, synthesizes minimal A/B probe topologies, executes them against real NOS images (`cEOS`, `FRR`, `SR Linux`, `vJunos`), and codifies verified behavior as permanent regression tests. | [Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md) |
| **2.2** | **Least-Privilege Policy Synthesis Building Blocks (`excess = actual - utilized`)** | **85%** | L | Exposes `FlowSet`, metered vantage-cone partitioning (`observed_cone` vs. `blind_cone`), NAT/VIP symbolic pullback, header coarsening, prime-implicant ACL/zone-rule synthesis, branch non-detriment proof, and `WorkflowRemediation` CLI output. | [Excess Reachability & Synthesis](../verification/excess-reachability-and-policy-synthesis.md) |
| **2.3** | **`hier-config-mcp` + REST/gRPC/Arrow Flight Service + Signed Verification Receipts** | **85%** | M–L | Exposes multi-branch verification (including `POST /v1/branches/{branch}/policy-path`, `analyze_firewall_policy_placement`, and interactive path/zone UI) to CI/CD (SARIF), analytics notebooks (zero-copy Arrow Flight), and AI agents (`hier-config-mcp`), enforcing cryptographic **Ed25519 Verification Receipts** and Snowcap safe step ordering before push. | [Service Exposure](service-exposure.md), [Topology Visualization](topology-visualization.md), [Safe Changes & Gating](../verification/safe-changes-and-agent-gating.md) |
| **2.4** | **Bonsai-Style Template-Level Verification Compression** | **75%** | M | Extends `SiteSymmetryQuestion` cohorts to prove reachability, segmentation, and failover invariants once on the canonical site template and verify only per-site structural deltas. | [Query Engine & Symmetry](query-engine-and-symmetry.md) |
| **2.5** | **Shared-Fate Risk Groups (SRLGs), BGP Wedgie Detection & Live Redundancy Budgets** | **85%** | M | Models shared line-card/conduit/carrier/controller fate in `min_cut`, detects RFC 4264 BGP wedgies, and combines optics/link telemetry with circuit MTBF for availability-economics prioritization. | [Resilience & Timing](../verification/resilience-and-recovery-timing.md) |
| **2.6** | **Spine/Pod Equivalence-Class OSPF & BGP Convergence (Stub/Leaf Template Fan-Out)** | **75%** | L | Groups structurally equivalent stub/leaf routers sharing identical spine/pod upstream attachments and policies, converges one canonical representative per class, and fans out per-device local deltas (`-180 MiB` at `2,500` dev / `-750 to -850 MiB` at `5,000` dev; `4×–8×` faster convergence under strict stub-equivalence preconditions). | [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md), [Query Engine & Symmetry](query-engine-and-symmetry.md) |
| **2.7** | **Demand-Driven `(Branch, Commit)` Artifact Pull Service ("Working in Reverse")** | **88%** | M–L | Answers questions directly on any `(configs@commit, inventory@commit, facts@snapshot)` coordinate without `init_snapshot`: maintains an `O(k)` incremental `CommitIndex` (`git diff-tree`), classifies questions into **4 pull tiers** (`5–25 ms` node-local policy up to CoI wavefront hydration), and shares `BLAKE3` memoized IR/BDD/RIB blobs across all branches and commits. | [Service Exposure](service-exposure.md), [Branching & Storage](branching-and-storage.md), [Query Engine & Symmetry](query-engine-and-symmetry.md) |

---

### Tier 3 — Identity / Micro-Segmentation, QoS Contention & Persistent Snapshot DAG

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **3.1** | **SQLite / PostgreSQL `BLAKE3` Merkle Snapshot DAG + Federated IaC Ownership Manifests** | **85%** | L | Persistent Git-like branching (`production`, `iac/<domain>`, `intended/composite`, `pr/*`) composed via `HConfig.future()` with fail-closed `MatchRule` ownership collision checks, `routing_inputs_hash` early-cutoff, **Routing Time Machine**, and **`Network Bisect`**. | [Branching & Storage](branching-and-storage.md), [Query Engine & Symmetry](query-engine-and-symmetry.md) |
| **3.2** | **Identity/SGT/NAC BDD Dimensions, Effective Policy Stack & RADIUS Fail-Open Modeling** | **80%** | L | Adds SGT, User-ID, posture, and 802.1X/MAB/critical-auth outcomes as first-class BDD variables; computes reverse identity queries, surfaces multi-layer policy disagreements, models RADIUS-down blast radius, and builds multi-hop lateral-movement graphs. | [Identity & Security](../verification/identity-policy-and-security.md) |
| **3.3** | **Intra-Subnet, Hypervisor DFW & Host/eBPF Micro-Segmentation Modeling** | **80%** | L | Closes east-west L2 blindness across PVLANs/SGACLs, VMware NSX / Nutanix DFW, and Linux `nftables` / Cilium / K8s `NetworkPolicy`, including `visibility_only -> enforced` ring-fencing proofs. | [Identity & Security](../verification/identity-policy-and-security.md) |
| **3.4** | **QoS-Aware Multi-Commodity Contention Solver Under Load & $k$-Failure** | **80%** | L | Combines NetFlow/IPFIX traffic demand matrices with modeled LLQ/CBWFQ/shaper hierarchies across all single-link/SRLG failures to catch priority-policer clipping, DSCP bleaching, and post-failover queue starvation. | [Resilience & Timing](../verification/resilience-and-recovery-timing.md) |
| **3.5** | **Deep Long-Tail Codec & Cloud Extensions (`CloudFabric`, Panorama Stacks, Junos `generate`)** | **80%** | M–L | Higher-level vendor-neutral `CloudFabric` IR across AWS/Azure/GCP + Terraform Plan ingestion, Panorama template/device-group inheritance stacks, and Junos conditional aggregate contributor policies. | [Dev Loop & Cloud](../verification/dev-loop-facts-secrets-and-gitops.md), [Batfish Parity Backlog](batfish-remaining-parity-backlog.md) |

---

### Tier 4 — Hyperscale (`1M`-Device) Sharding, Active Intent Compiler & Ecosystem

| Priority | Idea / Enhancement | Confidence | Effort | Primary Impact | Source Doc |
|---:|---|---|---:|---|---|
| **4.1** | **1,000,000-Device Hot/Cold Split (`rkyv`), Two-Phase Cone-of-Influence & Distributed Shards** | **75%** | XL | `4–8 KB/device` hot RAM + summary-graph vectored NVMe/DB CoI hydration + routing-domain border `Adj-RIB-Out` sharding + **Lightyear** modular domain contracts + **Arrow/Parquet + DataFusion** SQL FIBs. | [Million-Device Scale](million-device-scale.md), [Query Engine & Symmetry](query-engine-and-symmetry.md) |
| **4.2** | **Intent-to-Config Network Compiler with Symbolic Translation Validation** | **80%** | L–XL | Compiles high-level connectivity/segmentation/SLO intent to vendor CLI, re-parses and proves BDD equivalence automatically, and emits minimal `WorkflowRemediation` diffs. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) |
| **4.3** | **Equivalence-Proven Hardware/Vendor Migration & Firewall Rule Consolidation** | **80%** | L | Swaps legacy IOS/ASA/PAN-OS/FortiOS configs to target platforms inside an ephemeral branch, proving `differential_reachability == ∅` and minimizing fragmented rulesets via BDD prime implicants. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) |
| **4.4** | **Ubiquitous Developer Ecosystem: `wasm32` Browser Build, `hier-config-lsp` & Shared Invariants** | **85%** | M–L | Pure-Rust WASM build for zero-server browser sandboxes, real-time VS Code/Neovim LSP diagnostics for shadowed ACLs and broken refs, and an open `NetworkAuditSuite` invariant library. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) |
| **4.5** | **Failure-Robust TE Optimizer, Generative Site Design & Full-Stack Business Impact** | **70%** | XL | Synthesizes failure-resilient OSPF/BGP/SD-WAN weights, generates complete verified branch configs + BOMs from requirements, and joins L1–L4 with K8s/app dependency graphs. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) |
| **4.6** | **Verifiable RL Training Gym & Zero-Knowledge Compliance Attestations** | **65–75%** | L–XL | Sub-100ms deterministic RL `step()` environment with mathematically grounded rewards for post-training network agents; `in-toto`/SLSA signed compliance proofs and zkVM private segmentation attestations. | [Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md), [Identity & Security](../verification/identity-policy-and-security.md) |
