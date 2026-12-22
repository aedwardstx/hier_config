# System Architecture

`hier_config` v4 is organized as a layered Rust workspace exposed to Python through thin `PyO3` bindings (`pydantic` remains the sole Python runtime dependency). Every semantic analysis crate enforces `#![forbid(unsafe_code)]`, while `hier_config_core` remains the minimal, self-contained configuration tree and remediation engine.

---

## 1. Crate Layering

```text
+-----------------------------------------------------------------------------------+
|  Python, HTTP/MCP Service & Studio UI Facades                                     |
|  - hier_config_py             | Thin PyO3 handles & `.pyi` stubs (`experimental`) |
|  - hier_config_server         | Axum REST + OpenAPI 3.1, SSE, SARIF, `/mcp`/stdio |
|  - hier_config_ui             | SafeHtml SSR + Preact/TS + flatbush Studio UI     |
|  - hier_config_viz            | Deterministic VisualGraph IR, 6 lenses, SVG/DOT   |
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|  Verification & Compatibility Crates                                              |
|  - hier_config_questions      | 120+ Batfish-analogous & native questions,        |
|                               | NeutralQuery, PolicyPath, Resiliency/Security,    |
|                               | Bonsai SiteSymmetry, NetworkAuditSuite, Unknowns  |
|  - hier_config_batfish_compat | Batfish snapshot loader, .ref & testrig runner    |
|  - hier_config_cloud          | AWS, Azure & GCP VPC lowering into NetworkSnapshot|
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|  Dataplane & Topology Synthesis Crates                                            |
|  - hier_config_dataplane      | OSPF/IS-IS/EIGRP/RIP/BGP/EVPN, MPLS/SRv6/TI-LFA,  |
|                               | PIM/NG-MVPN/BIER/EVPN-SMET multicast, RouteArena, |
|                               | ROBDD/DECxAP/FDD symbolic engine, Minesweeper     |
|  - hier_config_topology       | NetworkSnapshot, L1/L2/L3/STP/VXLAN/MLAG/IPsec/   |
|                               | SD-WAN, FleetRoutingSkeleton, OperationalFactBundle|
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|  Vendor-Neutral IR & Bidirectional Codecs                                         |
|  - hier_config_codecs         | 14 core Platform codecs + extended NGFW/Linux/ADC/|
|                               | SD-WAN codecs (PAN-OS, Prisma ION, ASA, Check     |
|                               | Point, FRR/SONiC, F5, A10, HAProxy, SR OS, etc.)  |
|  - hier_config_ir             | Three-Ring DeviceConfig = NeutralConfig + Vendor  |
|                               | + Residual (SecretValue, CanonicalAcl, Structure) |
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|  Core Syntax & SIMD Leaf Crates                                                   |
|  - hier_config_core           | Arena-backed Tree, parser, Driver MatchRules,     |
|                               | future(), remediation(), unified_diff()           |
|  - hier_config_simd           | Runtime-dispatched SIMD kernels (fearless_simd)   |
+-----------------------------------------------------------------------------------+
```

---

## 2. End-to-End Data Flow

1. **Parse (`hier_config_core`):** Raw vendor CLI text is parsed into an arena-backed `Tree` using platform-specific `Driver` rules.
2. **Lower (`hier_config_codecs` → `hier_config_ir`):** A `PlatformCodec` canonicalizes the tree and lowers modeled constructs (interfaces, VRFs, VLANs, STP, ACLs, object-groups, NAT, PBR, static/dynamic routing, EVPN/VXLAN, security zones, load balancers, AAA/SNMP) into `NeutralConfig`, while preserving every unmodeled command verbatim in `ResidualConfig`.
   - Under `LoweringMode::ActiveOnly`, unreferenced or disabled policies/objects stay out of hot RAM in `dormant_structures` and hydrate lazily on targeted queries or `bind_and_hydrate()`.
3. **Assemble & Synthesize (`hier_config_topology`, `hier_config_cloud`):** Devices, cloud snapshots (AWS/Azure/GCP), host endpoints, and optional `OperationalFactBundle` facts (`LLDP`, `ARP`/`ND`, `MAC`, `oper_up`) are inserted into an `Arc`-backed `NetworkSnapshot` (supporting `O(1)` copy-on-write `fork()`). Topology synthesis computes L1, L2 (with STP pruning and L3-bounded `BroadcastDomainBoundary` isolation), L3, VXLAN, MLAG, and IPsec graphs.
4. **Converge & Verify (`hier_config_dataplane`, `hier_config_questions`):** `Dataplane::from_snapshot_lazy()` (or `from_snapshot()`) runs dirty-set multi-protocol fixed-point convergence (Static, OSPF, OSPFv3, IS-IS, EIGRP, RIP, eBGP/iBGP, BGPv6, RFC 5549, EVPN Type-2/3/5, VRF route-leaking, and dataplane-coupled `TrackEvaluator`). Queries execute concrete `TracerouteEngine` flows, policy-placement tracing (`PolicyPathQuestion`), zero-config resiliency & control-plane security/route-leak verification (`ResiliencyScannerQuestion`, `ControlPlaneSecurityQuestion`, `RouteLeakSimulationQuestion`), Bonsai-style site symmetry & snowflake detection (`SiteSymmetryQuestion`), 3-layer symbolic reachability (`BddArena` / `FactoredReachabilityEngine` / `FddArena`), pure-Rust `minesweeper` route-policy checks, and `NetworkAuditSuite` assertions.
5. **Closed-Loop Render & Remediate (`hier_config_codecs` → `hier_config_core`):** Mutated `NeutralDeviceConfig` models render back to vendor CLI (`RenderMode::Strict` fails closed on unmodeled cross-vendor residuals; `RenderMode::AuditDropResidual` reports dropped residuals explicitly) and feed `WorkflowRemediation` to produce minimal, idempotent remediation and rollback commands.

---

## 3. Deep-Dive Architecture Documents

- [Memory & Data Structures](memory-and-data-structures.md) — `RouteArena`, `DirectVrfRib`, `SharedFibCache`, `AclStore`, `FleetPolicyStore`, `CompactEvpnTables`, `LoweringMode::ActiveOnly`, in-memory SoA `BmpStore`, and `hier_config_simd`.
- [3-Layer Symbolic Dataplane Engine](symbolic-engine-architecture.md) — packed complement-edge `BddArena` with mark-and-sweep GC & immutable `BddSeed`, dual-stack factored `DEC × Policy-AP` propagation with `HybridBitSet` and `BranchPredicateOverlay`, packed complement-edge `FddArena`, `SymbolicHeaderSchema`, NAT64/DSCP, ECMP-safe bidirectional return, and pure-Rust `minesweeper` with `PolicyTransferCache`.
- [Unified Traceroute Engine](traceroute-engine-architecture.md) — single-pass `PacketEnvelope` state machine across native IP, MPLS (`Pipe`/`Uniform`), SRv6, VXLAN, GRE/IPsec, `TraceDag`, `SessionCheckpoint`, cached `ZonePolicyIndex`, and `PackedVrfRib` LPM attribution.
- [Question Engine & Multi-Assertion Batch Planner](question-engine-and-batch-planner.md) — schema-backed `AnswerTable`, compiled zero-alloc `NeutralPathPlan`, `CitationIndex`, `SnapshotQueryIndex`, `AssertionExecutionPlan` DAG batching, and bounded lazy cone orchestration.
- [Core Tree Engine (`hier_config_core`)](../../dev/architecture.md) — arena tree internals, driver rule evaluation, PyO3 handle lifecycle, and `.pyi` stub generation.
