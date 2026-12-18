# Remaining Batfish Parity Backlog & Long-Tail Extensions

This document tracks the remaining upstream Batfish parity gaps and long-tail extensions for `hier_config` v4. For capabilities already shipped today, see [System Architecture](../architecture/index.md) and [Network Analysis](../network-analysis.md). Every item layers cleanly onto downstream crates (`hier_config_{ir,codecs,topology,dataplane,questions,cloud,batfish_compat}`) with `crates/hier_config_core` kept focused on syntax and remediation.

---

## 1. Remaining Ranked Roadmap Items

Two ranked parity items remain — the persistent multi-user server storage tier and live operational state reconciliation requiring live/lab device interaction:

| Rank | Roadmap Item | Scope | Confidence | Target Crate(s) | Notes |
|---:|---|---|---:|---|---|
| **#8** | **Persistent Multi-User Snapshot Store** | Content-addressed `BLAKE3` Merkle snapshot store backed by SQLite / PostgreSQL for multi-user serving, Git-like topology branching, and incremental diffing. | **85%** | `hier_config_topology`, `hier_config_dataplane` | Currently in-memory; see [Topology Branching & Storage](branching-and-storage.md) for the full design. |
| **#9** | **Live Operational RIB/Session Reconciliation (`reconcile_live_state()`)** | Extend `OperationalFactBundle` with live `rib_entries` and `bgp_sessions` snapshots collected from production or lab devices, diff them against simulated `Dataplane` state, and classify every discrepancy into **Missing Codec Syntax**, **Vendor Default Mismatch**, or **Operational Drift / External Peer**. | **85%** | `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions` | **Requires live/lab device interaction** (e.g. Containerlab real-NOS topologies or read-only NETCONF/SSH/gNMI state collectors); complements static config analysis with empirical grounding. |

### Live Operational RIB/Session Reconciliation (`reconcile_live_state()`)

Static configuration simulation can only verify what is present in configuration text and known vendor defaults. To catch silent modeling drift against real network operating systems, **`reconcile_live_state()`** (requires live or lab device interaction) closes the loop between simulated and observed control-plane state:

1. **Extend `OperationalFactBundle` with live control-plane snapshots:**
   - `rib_entries`: normalized live RIB/FIB tables captured from devices (`show ip route` / `show bgp` / gNMI / NETCONF operational datastores) keyed by node, VRF, prefix, protocol, next-hop, and admin distance/metric.
   - `bgp_sessions`: live BGP neighbor session states (`Established`, `Active`, `Idle`, received/advertised prefix counts, negotiated address families, remote AS, and local/peer IPs).
2. **Reconcile simulated `Dataplane` vs. live snapshots via `reconcile_live_state()`:**
   - Compare simulated `Dataplane` RIB entries and BGP session compatibility results against the captured `OperationalFactBundle` snapshots.
3. **Classify every discrepancy into one of three actionable root-cause buckets:**
   - **Missing Codec Syntax**: the device's raw config contains unmodeled or residual CLI lines (cross-referenced with `UnknownsLedger`) that explain the missing or altered route/session.
   - **Vendor Default Mismatch**: the config was fully lowered with zero relevant residuals, yet the live NOS exhibits a different default behavior (e.g., default admin distance, tie-breaker, timer, or route-import default) than `hier_config` modeled.
   - **Operational Drift / External Peer**: the config and defaults match, but runtime state diverges due to external peer behavior, link/hardware failure, transient flap, or out-of-band operational state not present in static configs.

---

## 2. Long-Tail & Out-of-Scope Extensions

Lower-priority vendor-specific sub-features or legacy Batfish test harnesses outside the ranked parity roadmap:

| Category | Remaining Gap | Confidence | Target Crate(s) | Notes |
|---|---|---:|---|---|
| **Unified Cross-Cloud `CloudFabric` IR & Terraform Plan Ingestion** | Higher-level vendor-neutral `CloudFabric` abstractions and direct Terraform Plan JSON ingestion across AWS, Azure, and GCP *(not modeled in upstream Batfish either)*. | **80%** | `hier_config_cloud`, `hier_config_ir` | See [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md). |
| **Junos Conditional / Generated Route Contributor Policies** | Full Junos `routing-options generate` / `aggregate` per-contributor policy evaluation and attribute inheritance (`GeneratedRouteHelper`) during fixed-point convergence. | **80%** | `hier_config_ir`, `hier_config_dataplane` | Standard BGP aggregate summary/suppress semantics already work today. |
| **IP Multicast (`PIM-SM` / `IGMP Snooping`)** | Modeling `ip pim sparse-mode` / `ip pim-sparse enable`, RP discovery, and L2 IGMP snooping trees *(note: upstream Batfish does not simulate multicast dataplanes either)*. | **75%** | `hier_config_ir`, `hier_config_dataplane` | Surfaced on campus/DC configs during Unknowns Ledger audits; only needed if verifying multicast distribution trees. |
| **Legacy Role-Inference `.ref` Schema (`node_roles.json`)** | Exact Batfish legacy JSON regex-role schema for `tests/roles/*.ref` and parse-log string formatting (`tests/logging/*.ref`). | **90%** | `hier_config_batfish_compat` | `OutliersQuestion` and `FileParseStatusQuestion` already provide the underlying mechanics. |
| **1,863 Internal Java Unit Tests (`*Test.java`)** | Upstream Batfish internal JUnit classes testing Java-specific AST visitors and helper internals. | **95% (Strategy)** | `scripts/diff_batfish_oracle.py` | Do **not** translate Java unit tests 1-for-1; run automated **A/B differential oracle checks** against `.cache/batfish-jvm/` and **Containerlab** real-NOS images ([Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md)). |

---

## 3. Recommended Next Follow-Up Order

See the [Master Prioritized Ideation Backlog](prioritized-master-backlog.md) for how these items rank alongside memory optimization, operational grounding, and resiliency verification:

1. **#8 — Persistent Multi-User Snapshot Store** (`BLAKE3` Merkle / SQLite / PostgreSQL per [Topology Branching & Storage](branching-and-storage.md)).
2. **#9 — Live Operational RIB/Session Reconciliation (`reconcile_live_state()`)** (requires live/lab device interaction to extend `OperationalFactBundle` with live `rib_entries` & `bgp_sessions` snapshots and classify diffs).
3. **Automated Batfish-JVM + Containerlab differential CI gate** on complex multi-feature snapshots.
