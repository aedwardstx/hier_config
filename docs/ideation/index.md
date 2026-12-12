# Architecture Ideation Overview

This section documents next-generation enterprise architectural designs layered on top of `hier_config`'s pure-Rust workspace. Every design in this collection treats `hier_config_core` (the arena-backed configuration tree, parser, driver rule evaluator, and remediation engine) as an **immutable, zero-dependency foundation** and composes higher-order capabilities strictly through downstream workspace crates (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, and proposed service/storage crates).

---

## Architectural Layering Principle

`hier_config` v4 already separates configuration syntax manipulation from semantic network modeling across clean crate boundaries:

```text
+-----------------------------------------------------------------------------------+
|                        Enterprise Control & Service Plane                         |
|  - Snapshot DAG & Federated IaC Compositor      (branching-and-storage.md)        |
|  - Sharded Control/Dataplane Workers & CoI      (million-device-scale.md)         |
|  - gRPC / Arrow Flight / REST / Dual SDK / MCP  (service-exposure.md)             |
|  - Telemetry-Driven Policy Synthesis Loop       (excess-reachability-*.md)        |
+-----------------------------------------------------------------------------------+
                                         |
                                         v
+-----------------------------------------------------------------------------------+
|                     Semantic Verification & Modeling Workspace                    |
|  hier_config_questions  | AnswerTable, Assertions, NetworkAuditSuite              |
|  hier_config_dataplane  | RIB/FIB convergence, Traceroute, ROBDD symbolic engine  |
|  hier_config_topology   | L1/L2/L3, VXLAN/EVPN, MLAG, FHRP, IPsec graph synthesis |
|  hier_config_codecs     | Bidirectional lowering & strict/audit vendor rendering  |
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
| [Scaling to 1,000,000 Devices](million-device-scale.md) | Memory layout, on-demand hydration, and distributed fixed-point convergence | Compact ID interning (`NodeId: u32`), hot/cold split (~4–8 KB/device hot RAM), FIB Equivalence Classes (FECs), two-phase **Cone-of-Influence (CoI)** hydration, border `Adj-RIB-Out` sharding, and **Atomic Predicates** |
| [Topology Branching, Federated IaC & Database Selection](branching-and-storage.md) | Git-like multi-source configuration state, partial IaC overlays, and storage engine trade-offs | Content-addressed `BLAKE3` snapshot DAG, Explicit Ownership Manifests composed via `HConfig.future()`, `routing_inputs_hash` incremental invalidation, and **Dolt vs. PostgreSQL / SQLite** storage analysis |
| [Programmatic Service Exposure](service-exposure.md) | Multi-persona network digital-twin APIs for data science, CI/CD, Python automation, and AI agents | `hier_config_server` fronting the snapshot DAG via **gRPC + Apache Arrow Flight**, **REST / OpenAPI 3.1 (Axum)** with SARIF output, a **Dual-Mode Python SDK**, and an **MCP Server (`hier-config-mcp`)** |
| [Least-Privilege Policy Synthesis (`excess = actual - utilized`)](excess-reachability-and-policy-synthesis.md) | Combining modeled ROBDD reachability with observed flow telemetry to synthesize verified vendor CLI tightening | Exact `BddArena::diff` algebra, vantage-aware observability partitioning (`actual_observed_cone(M)` vs. `actual_blind_cone(M)`), NAT/VIP symbolic pullback, header coarsening, prime-implicant cube extraction, differential non-detriment proof, and `WorkflowRemediation` rendering |

---

## End-to-End Enterprise Workflow

The four ideation pillars reinforce one another as a single closed-loop platform:

1. **Ingest & Compose ([Branching & Storage](branching-and-storage.md))**: Live device configurations land on the `production` branch while partial Ansible, Terraform, and controller snippets land on domain branches. Explicit Ownership Manifests project those snippets onto `production` via `HConfig.future()` to form `intended/composite`, backed by a 4-table `BLAKE3` Merkle store on SQLite (local/CI) or PostgreSQL + S3 (enterprise).
2. **Scale & Converge ([Million-Device Scale](million-device-scale.md))**: Routing-domain shards converge 1,000,000 devices in seconds by holding only interned integer graphs and `Arc`-shared FIB Equivalence Classes in hot RAM (~4–8 GB cluster-wide), offloading cold ASTs and `ResidualConfig` blobs, and hydrating 50–500 Cone-of-Influence transit devices on demand.
3. **Query, Gate CI, & Empower Agents ([Service Exposure](service-exposure.md))**: CI pipelines open O(1) ephemeral branches (`pr/<repo>#<id>`) over REST/gRPC to emit SARIF blast-radius reports; analytics notebooks stream `BgpRib` and `Reachability` tables at multi-GB/s via Apache Arrow Flight; AI copilots test hypotheses safely inside disposable branches via `hier-config-mcp`.
4. **Synthesize Least-Privilege Policy ([Excess Reachability & Policy Synthesis](excess-reachability-and-policy-synthesis.md))**: External telemetry pipelines feed observed flow aggregates into `hier_config`'s symbolic ROBDD engine, which subtracts `utilized` from `actual` within metered vantage cones, synthesizes tightened `NeutralConfig` ACLs or `ZonePolicyRule`s on an ephemeral branch, proves zero regression against observed and critical audit flows, and renders minimal, idempotent vendor CLI + rollback scripts via `WorkflowRemediation`.

---

## Relationship to Shipped Capabilities

For documentation on features already shipped in this repository today, see:

- [Vendor-Neutral Configs](../user/vendor-neutral-configs.md) — `NeutralConfig`, `ResidualConfig`, lossless same-vendor round-tripping, and strict/audit cross-vendor rendering across all 14 `Platform` variants.
- [Network Analysis](../user/network-analysis.md) — `NetworkSnapshot`, L1/L2/L3/VXLAN/EVPN topology synthesis, OSPF/IS-IS/BGP control-plane convergence, concrete `traceroute()`, symbolic ROBDD `reachability()`, `NetworkAuditSuite`, and `WorkflowRemediation.differential_reachability()`.
- [Architecture](../dev/architecture.md) — Internal design of `hier_config_core`, driver rules, PyO3 bindings, and `.pyi` stub generation.
