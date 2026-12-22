# Roadmap, Architecture & Verification Overview

This section documents the engineering roadmap, system architecture, and verification designs layered on top of `hier_config`'s pure-Rust workspace. Every design in this collection treats `hier_config_core` (the arena-backed configuration tree, parser, driver rule evaluator, and remediation engine) as an **immutable, zero-dependency foundation** and composes higher-order capabilities strictly through downstream workspace crates (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_cloud`, and proposed service/storage crates).

---

## Architectural Layering Principle

`hier_config` v4 already separates configuration syntax manipulation from semantic network modeling across clean crate boundaries:

```text
+-----------------------------------------------------------------------------------+
|                        Enterprise Control & Service Plane                         |
|  - Snapshot DAG & Federated IaC Compositor      (branching-and-storage.md)        |
|  - Sharded Control/Dataplane Workers & CoI      (million-device-scale.md)         |
|  - Studio UI (SafeHtml+TS) / REST / gRPC / MCP  (service-ui-and-mcp.md)           |
|  - Telemetry-Driven Policy Synthesis Loop       (excess-reachability-*.md)        |
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|                     Semantic Verification & Modeling Workspace                    |
|  hier_config_cli        | Pure-Rust `hier-config`/`hcfg` CLI (remediate, IR, verify, audit)|
|  hier_config_ui / viz   | Reachability Studio, VisualGraph 6 Lenses, Path Overlay, RIB/FIB|
|  hier_config_server     | Uncapped Cone Hydrator, REST/OpenAPI 3.1, SARIF, MCP    |
|  hier_config_questions  | 120+ Questions, Assertions, NetworkAuditSuite, Unknowns |
|  hier_config_dataplane  | RouteArena, Multicast/MPLS/SRv6, 336-bit ROBDD / FDD    |
|  hier_config_topology   | L1/L2/L3, VXLAN/EVPN, MLAG, FactBundle, FleetPolicyStore|
|  hier_config_cloud      | AWS (VPC/SG/TGW), Azure (VNet/NSG/UDR) & GCP (VPC/BGP)  |
|  hier_config_codecs     | 27+ vendor dialects, ActiveOnly closure, strict render  |
|  hier_config_ir         | NeutralDeviceConfig = NeutralConfig + ResidualConfig    |
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|                      Immutable Syntax & Remediation Foundation                    |
|  hier_config_core       | Arena Tree, Driver MatchRules, future(), remediation()  |
+-----------------------------------------------------------------------------------+
```

By preserving `hier_config_core` untouched:

1. **Single-device CLI and library users pay zero overhead**: `pip install hier-config` stays fast, compact, and dependency-minimal (`pydantic` only).
2. **Lossless vendor fidelity is guaranteed at the boundary**: `NeutralDeviceConfig` pairs typed neutral structures (`NeutralConfig`) with an unmodeled `ResidualConfig` (`hier_config_core::Tree`), allowing semantic transformations to round-trip back through `hier_config_core`'s battle-tested `remediation()` and `future()` passes.
3. **Mathematical verification gates syntax generation**: proposed changes are proven safe in symbolic ROBDD header space before emitting a single line of vendor CLI remediation.

---

## Capability Pillars & Deep-Dive Documents

| Document | Focus Area | Key Architectural Primitives |
|----------|------------|------------------------------|
| [Master Prioritized Backlog](prioritized-master-backlog.md) | **Single prioritized view of all remaining roadmap items** | **Wave 1 → Wave 5** ranked execution matrix, dependency chains, parallelization lanes, and graduated shipped baseline |
| [Pure-Rust CLI (`hier-config` / `hcfg`)](rust-cli.md) | **Core M1–M4 shipped** in `crates/hier_config_cli`; remaining `completions`, `scenario`, `serve`/`mcp` & M5 packaging | `crates/hier_config_cli`, `LazySnapshot`-by-default execution, `remediate`/`redact`/`model`/`residuals`/`trace`/`reach`/`multicast`/`query`/`audit`/`topology`, `table`/`json`/`sarif`/`junit` outputs & deterministic exit codes |
| [Commercial Parity & Enterprise Gaps](forward-parity-and-enterprise-gaps.md) | Commercial twin gap analysis (`NQE-Lite`, `OperationalStateBundle`, CVE exposure, K8s/CNI, ACI/NSX, SD-WAN) + Enterprise, Service-Provider & Hyperscaler capabilities *(DHCP/service reachability, residual bundles & Crypto Hygiene auditor shipped)* | `Safe Prune`, IPAM/SoT, TCAM/optics, extranet NAT, `Explain Incident`, `ChangeEnvelopePolicy`, cutover pre-flight, ECMP/RoCEv2, DNS/GSLB, **PCI/NERC-CIP/Purdue evidence**, **metered LTE/CAPWAP/A-B feeds**, **SP MANRS/RPKI/RTBH/FlowSpec**, **VPN RT/Flex-Algo/PTP/CGNAT**, and **Clos valley-free + GPU rail/PFC deadlock + DPU offload** |
| [Sub-2 GiB Fleet Memory Architecture](sub-2gb-fleet-memory.md) | Remaining in-memory optimizations for `5,000–10,000`-device enterprise snapshots below `2.0 GiB` RSS | `SymbolId` / `Arc<str>` identifier interning across `NeutralConfig` maps and Multi-VRF EVPN / Multi-Tier Pod equivalence-class convergence (building on shipped `InterfaceConfig` thin-boxing & single-tier `StubRemoteTemplate`) |
| [Priority 1 Implementation Roadmap](priority-one-roadmap.md) | Remaining P1 operational deliverables for `hier_config.experimental` v4 *(P1.1 core/REST/MCP/CLI shipped)* | P1.1 PyO3 credential bindings, Git fact bundles & round-trip verifier (`P1.2`), live BMP oracle diff (`P1.3`), and multi-step MOP / drain verifier (`P1.6`) |
| [Trust, Fidelity & Real-Device Oracles](../verification/fidelity-and-oracles.md) | Model truthfulness, cross-layer seam testing, real-NOS verification, explainability, and ingestion adapters | **Unknowns Ledger** (`Proven` / `Conditional` / `Unverifiable`), **6-pillar integrated cross-layer testing & seam-mutation gates**, symbolic-vs.-concrete witness replay, BMP `Adj-RIB-In` / `Loc-RIB` oracle & Routing Time Machine, Containerlab automated vendor learning, human-verifiable explainability |
| [Dev Loop, Secret Redaction, Facts, GitOps & Cloud](../verification/dev-loop-facts-secrets-and-gitops.md) | Engineering workflow loop, credential scrubbing, operational fact sync, and hybrid cloud IR | **Development-loop-as-product**, equality-preserving **`$HC_HMAC$` secret redaction**, pluggable inventory & backup-pipeline integration, `LLDP`/`ARP`/`MAC`/`BMP`/health fact bundles, **Git push/pull fact sync**, and **`CloudFabric`** hybrid cloud abstractions |
| [Scaling to 1,000,000 Devices](million-device-scale.md) | Memory layout, on-demand hydration, and distributed fixed-point convergence | Compact ID interning (`NodeId: u32`), hot/cold split (~4–8 KB/device hot RAM), FIB Equivalence Classes (FECs), two-phase **Cone-of-Influence (CoI)** hydration, border `Adj-RIB-Out` sharding, and **Atomic Predicates** |
| [Multi-Branch Symbolic Engine](../architecture/symbolic-engine-architecture.md) | 3-layer symbolic packet-space architecture for sub-second `* -> *` reachability and multi-branch services | Packed 16-byte Complement-Edge ROBDD + mark-and-sweep GC (`BddArena`), Factored `DEC × Policy-AP` + `BranchPredicateOverlay` (`FactoredReachabilityEngine`), and 7-Level Interval FDD (`FddArena`) |
| [Query Engine, Atomic Predicates & Fleet Symmetry](query-engine-and-symmetry.md) | Incremental memoization, columnar FIB analytics, and site template compression | **Salsa**-style hash-keyed memoized queries, **Arrow/Parquet + DataFusion** SQL FIBs, **APKeep**-style Roaring Bitmap Atomic Predicates, **DNA**-style incremental RIB recompute, **Bonsai**-style site symmetry & snowflake detection, **Lightyear** domain contracts |
| [Topology Branching, Federated IaC & Database Selection](branching-and-storage.md) | Git-like multi-source configuration state, partial IaC overlays, and storage engine trade-offs | Content-addressed `BLAKE3` snapshot DAG, Explicit Ownership Manifests composed via `HConfig.future()`, `routing_inputs_hash` incremental invalidation, and **Dolt vs. PostgreSQL / SQLite** storage analysis |
| [Unified API, Studio UI & MCP Roadmap](service-ui-and-mcp.md) | Remaining service & SDK horizon building on the shipped [Service, Studio UI & MCP](../service-ui-and-mcp.md) stack | Shipped zero-Leptos `SafeHtml` + Preact/TS Studio UI, REST/OpenAPI 3.1, SARIF & `/mcp`; remaining gRPC + Arrow Flight, Dual-Mode Python `RemoteSnapshot`, `wasm32` bundle, `ArtifactBundleRef` Git pull, and Ed25519 receipts |
| [Identity-Aware Policy, NAC & Compliance Proofs](../verification/identity-policy-and-security.md) | Multi-layer identity policy, switch-fabric micro-segmentation, NAC failure modes, and audit evidence | `SGT`/`GBP`/`MSS` BDD variables, wire vs. switch-local tag-loss rules, **Arista `MSS-G`/`MSS-FW`**, **Juniper `EVPN-VXLAN GBP` & standalone `micro-segmentation` filters**, **Cisco `TrustSec SGACL`**, **Aruba `UBT`**, RADIUS fail-open & ZK attestations |
| [PCI DSS v4.0.1 & Purdue / `IEC 62443` Segmentation](../verification/pci-and-purdue-segmentation.md) | Payment-card CDE scoping and industrial OT zone-and-conduit assurance | 3-tier `CDE`/`Connected-to`/`OOS` scope graph & optimizer, dual-stack/$N-1$ `Req 11.4.5` proofs, stateless-`ACK` masquerade & rule-TTL gates, Purdue `L0–L5` / non-transit `L3.5 IDMZ` / `cell_id` / `SIS` conduits, dual-homed host bypasses, `PROFINET`/`Modbus` DPI, `MRP`/`PRP` rings & QSA evidence packs |
| [Least-Privilege Policy Synthesis (`excess = actual - utilized`)](../verification/excess-reachability-and-policy-synthesis.md) | Combining modeled ROBDD reachability with observed flow telemetry to synthesize verified vendor CLI tightening | Exact `BddArena::diff` algebra, vantage-aware observability partitioning (`actual_observed_cone(M)` vs. `actual_blind_cone(M)`), NAT/VIP symbolic pullback, header coarsening, prime-implicant cube extraction, differential non-detriment proof, and `WorkflowRemediation` rendering |
| [Resilience, Min-Cuts & Recovery-Time Chains](../verification/resilience-and-recovery-timing.md) | Fault tolerance, hidden shared fate, failover timing SLOs, and availability economics | **ARC**-style min-cut (`failures-to-outage`), SRLG shared-fate graphs, post-failure asymmetric firewall & untracked static-route hazards, BGP wedgies (RFC 4264), Detection + Propagation + FIB Recovery-Time SLOs, predictive optics & live redundancy budgets |
| [Safe Changes, Receipts & Agent Gating](../verification/safe-changes-and-agent-gating.md) | Cryptographic change gating, safe transition ordering, and bounded AI autonomy | Signed Verification Receipts, **Snowcap**-style multi-step ordering, MOP impact contracts, model-predicted post-checks with auto-rollback, MCP + hooks enforcement, counterexample-guided synthesis loop, earned autonomy, and **Network Bisect** |
| [Network Compiler, Optimizer & Ecosystem](compiler-optimizer-and-ecosystem.md) | Active intent compilation, migrations, optimization, and developer ergonomics | Intent-to-config compiler with BDD translation validation, equivalence-proven vendor migration & firewall consolidation, failure-robust TE & generative site design, verifiable RL gym, full-stack business impact, WASM build, LSP & open IR |
| [Phased Adoption Roadmap & Comparable Systems](roadmap-and-landscape.md) | Gated adoption rollout, **Operator Vertical Challenge Matrix**, KPIs, risk register, and competitive landscape | 5-phase gated roadmap (*Trust → Gate → Resilience → Segmentation → Autonomy*), vertical playbooks (**Regulated/Retail Enterprise**, **OT/Trading**, **Service Provider/5G**, **Hyperscaler/AI-GPU**), and commercial/hyperscaler twin comparison |
| [Topology Visualization from `NeutralConfig`](topology-visualization.md) | Semantic, multi-layer, zoomable, and diffable network diagrams derived directly from neutral IR | `VisualGraph` scene IR, 6 semantic lenses (L1/L2 domains, L3 routing, VRF/EVPN, Security/NAT, Cloud, Unknowns/Drift), symmetry folding (`×N` + snowflake pop-out), Cone-of-Influence flow/PR diff subgraphs, Mermaid/DOT/Draw.io/WASM targets |
| [Semantic Compliance Workflows with `NeutralConfig`](neutral-compliance-workflows.md) | Modeling intermediate states, future convergence, and rollback fidelity across the remediation lifecycle | Compliance State Diamond (`running` / `future` / `intended` / `post_rollback`), stepwise `S_0..S_k` transient hazard detection, tag-filter domain confinement, vendor-agnostic `SemanticRemediationReporter`, and `ResidualConfig` epistemic gating |
| [Semantic Config Tagging & Explorer](semantic-tag-explorer-and-remediation.md) | Codec-driven `SemanticTag`ging, zero-regex vendor-neutral remediation tagging & interactive Web UI tag filtering | Closed `SemanticTag` `u64` bitmask taxonomy in `hier_config_ir`, `ConsumedNodes::enter_tag` RAII stack, 14-platform sync oracle, zero-spurious-diff `WorkflowRemediation` tag propagation, and tri-state `OR`/`AND` Studio Tag Explorer |
| [Remaining Batfish Parity Backlog](batfish-remaining-parity-backlog.md) | Remaining parity items and deep long-tail grammar & cloud extensions | Persistent multi-user snapshot store (`#8`), live operational RIB/session reconciliation (`#9`), `CloudFabric` IR, and Junos conditional `generate` contributor policies |
| [Batfish Open Issues Catalog](batfish-open-issues.md) | Complete triage of all 296 open `batfish/batfish` issues against `hier_config` v4 | Categorized catalog scored by Relevance (`Direct` / `Partial` / `Already Addressed` / `Not Relevant`), Priority (`P0–P2`), and Ease-of-Addressing confidence |

---

## End-to-End Enterprise Workflow

The architecture and verification pillars reinforce one another as a single closed-loop platform:

1. **Ingest & Compose ([Branching & Storage](branching-and-storage.md))**: Live device configurations land on the `production` branch while partial Ansible, Terraform, and controller snippets land on domain branches. Explicit Ownership Manifests project those snippets onto `production` via `HConfig.future()` to form `intended/composite`, backed by a 4-table `BLAKE3` Merkle store on SQLite (local/CI) or PostgreSQL + S3 (enterprise).
2. **Scale & Converge ([Million-Device Scale](million-device-scale.md))**: Routing-domain shards converge 1,000,000 devices in seconds by holding only interned integer graphs and `Arc`-shared FIB Equivalence Classes in hot RAM (~4–8 GB cluster-wide), offloading cold ASTs and `ResidualConfig` blobs, and hydrating 50–500 Cone-of-Influence transit devices on demand.
3. **Explore, Query, Gate CI, & Empower Agents ([Service, Studio UI & MCP](../service-ui-and-mcp.md), [API & MCP Roadmap](service-ui-and-mcp.md))**: Engineers explore topologies, trace bidirectional flows, and stage what-if edits in the Studio UI; CI pipelines open O(1) ephemeral branches (`pr/<repo>#<id>`) over REST/gRPC to emit SARIF blast-radius reports; analytics notebooks stream `BgpRib` and `Reachability` tables via Apache Arrow Flight; AI copilots test hypotheses safely inside disposable branches via MCP—all behind a pluggable OSS `tower` auth boundary.
4. **Synthesize Least-Privilege Policy ([Excess Reachability & Policy Synthesis](../verification/excess-reachability-and-policy-synthesis.md))**: External telemetry pipelines feed observed flow aggregates into `hier_config`'s symbolic ROBDD engine, which subtracts `utilized` from `actual` within metered vantage cones, synthesizes tightened `NeutralConfig` ACLs or `ZonePolicyRule`s on an ephemeral branch, proves zero regression against observed and critical audit flows, and renders minimal, idempotent vendor CLI + rollback scripts via `WorkflowRemediation`.

---

## Relationship to Shipped Capabilities

For documentation on features already shipped in this repository today, see:

- [Service, Studio UI & MCP](../service-ui-and-mcp.md) — `hier_config_viz`, `hier_config_server`, and `hier_config_ui`: Reachability Studio, 6-lens topology canvas, uncapped transit-cone hydration, OpenAPI 3.1, SARIF v2.1.0, and MCP tools.
- [Vendor-Neutral Configs](../vendor-neutral-configs.md) — `NeutralConfig`, `ResidualConfig`, lossless same-vendor round-tripping, and strict/audit cross-vendor rendering across all 14 `Platform` variants + standalone dialects.
- [Network Analysis](../network-analysis.md) — `NetworkSnapshot`, L1/L2/L3/VXLAN/EVPN topology synthesis, OSPF/IS-IS/BGP control-plane convergence, concrete `traceroute()`, symbolic ROBDD `reachability()`, `NetworkAuditSuite`, and `WorkflowRemediation.differential_reachability()`.
- [Architecture](../../dev/architecture.md) — Internal design of `hier_config_core`, driver rules, PyO3 bindings, and `.pyi` stub generation.
