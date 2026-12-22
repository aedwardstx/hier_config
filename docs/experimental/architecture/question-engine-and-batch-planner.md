# Question Execution Engine, `neutral_query`, and Multi-Assertion DAG Batch Planner

This document describes the architecture of `crates/hier_config_questions` and `crates/hier_config_server` for executing 120+ tabular/reachability questions, zero-full-IR-allocation `neutral_query` introspection, indexed source-config provenance citations, and the deterministic Multi-Assertion DAG Batch Planner.

## High-Level Architecture

```mermaid
flowchart TD
    REQ["REST / MCP / PyO3 / CLI Entrypoints — 120+ Questions, neutral_query & 200+ Assertion Suites"]

    REQ --> DISPATCH["Strict Schema & Param Dispatcher — Validated Enums, Multi-Start Batching & Secret Redaction"]
    REQ --> NQ["Compiled NeutralPathPlan — TopLevelDomainJump + KeyedMapJump + Zero-Alloc serde::Serializer PathProjector"]
    REQ --> DAG["Multi-Assertion DAG Batch Planner (AssertionExecutionPlan) — Deterministic original_idx Tracking"]

    DAG --> CONE["Lazy Cone & Component Scheduler — Bounded Connected-Component Batches (<= 64 Devices / <= 512 MiB)"]
    CONE --> IDX["SnapshotQueryIndex — CSR Prefix Trie, Memoized UnknownsDigest & Shared CitationCache"]

    IDX --> STAGE1["Stage 1: Shared Tabular & Hygiene Cache — 1x BGP/OSPF/ISIS, AdjacencyObstructions, ACLs, Loops"]
    IDX --> STAGE2["Stage 2: Coalesced Symbolic Reachability — FactoredReachabilityEngine & Arc SymbolicBddSeed"]

    NQ --> AT["Schema-Backed AnswerTable & Zero-Materialization Iterators — iter_cow() / slice_iter()"]
    DISPATCH --> AT
    STAGE1 --> AT
    STAGE2 --> REPORT["Deterministic AuditReport & AssertionsResponse — FlowWitness Replay + Cone EpistemicVerdict"]
    AT --> REPORT
```

## 1. Sound Audit Semantics (`audit.rs`)

`NetworkAuditSuite` enforces four soundness invariants across all declarative intent assertions:

1. **Full `FlowWitness` (`Flow + PacketMeta`) Replay:** All symbolic witness extractions use `HeaderSpace::sat_witness` paired with `TracerouteEngine::trace_witness` / `trace_bidirectional_witness`, preserving `dscp`, `ttl`, and `tracked` packet metadata so QoS, GTSM, and stateful-established policies never diverge between symbolic BDDs and concrete traces.
2. **Symbolic Multi-Start `BidirectionalReachability`:** Evaluates **every** resolved `StartLocation` via `SymbolicReachabilityEngine::reachability_bidirectional`, detecting `PotentialAsymmetricFirewallDrop` and `ReturnDropped` across all matching flows and ECMP branches before validating concrete bidirectional traces.
3. **Symbolic Inline-NFV-Aware `WaypointRequired`:** Never disables symbolic bypass detection on topologies containing `inline_nfv_chain` hops. Instead, all Layer 3 edges carrying a required inline-NFV waypoint are collected into `nfv_waypoint_edges` and masked via `bypass_engine.with_failure_mask(&empty_fail_nodes, &nfv_waypoint_edges)` alongside `PathConstraints::with_forbidden_transit_node`.
4. **Transitive Forwarding-Cone `EpistemicVerdict`:** For `NetworkCannotReach` and unreachable `NetworkCanReach` findings, `SnapshotQueryIndex::forwarding_cone_devices` computes the hop-bounded `(src -> dst)` transitive forwarding cone across L3, tunnel, and inline-NFV adjacencies so an `Unverifiable` transit router cannot be masked by clean endpoints.

## 2. `SnapshotQueryIndex` (`batch_planner.rs`)

Built once per snapshot or lazy cone batch in `O(|Devices| + |Interfaces|)`:

- **CSR-Backed IPv4/IPv6 Prefix Tries (`CsrPrefixTrie<32>` / `CsrPrefixTrie<128>`):** Flattens interface and host IPs/subnets into contiguous `Box<[CsrTrieNode]>` and `Box<[StartLocation]>` arrays with zero per-node `Vec` allocations, resolving `EndpointSelector::Network(cidr)` in `O(prefix_len)`.
- **Single-Pass `UnknownsDigest` Memoization:** Computes `UnknownsLedger::summarize_device` once per device into `HashMap<String, UnknownsDigest, FastBuildHasher>`, enabling `O(1)` per-device and `O(|cone|)` forwarding-cone epistemic verdicts.
- **Shared `CitationCache` & Device Adjacency Graph:** Reuses per-device newline/stanza indices and memoized citations across all assertions in the batch, and precomputes device-level neighbors for forwarding-cone BFS.

## 3. Multi-Assertion DAG Batch Planner (`AssertionExecutionPlan`)

`AssertionExecutionPlan::compile` tags every assertion with its immutable `original_idx` and partitions execution into two stages:

### Stage 1 — Deduplicated Fleet/Batch Tables (`SharedTableCache`)

`SharedTableCache` uses thread-safe `OnceLock` cells plus `HashMap<(String, String), Vec<usize>, FastBuildHasher>` device-pair indices so each fleet-wide question executes **at most once** across `NetworkAuditSuite`, `HygieneAccumulator`, `scenario_checks`, and `custom_suite`:

- `BgpSessionCompatibilityQuestion`, `OspfSessionCompatibilityQuestion`, `IsisEdgesQuestion`, `IsisSessionCompatibilityQuestion`
- `AdjacencyObstructionsQuestion`
- `FilterLineReachabilityQuestion`, `UndefinedReferencesQuestion`
- `ResiliencyScannerQuestion` (and shared default asymmetric stateful failover scan)
- `ControlPlaneSecurityQuestion`, `ManagementPostureQuestion`
- `DetectLoopsQuestion`, `MultipathConsistencyQuestion`

### Stage 2 — Coalesced Symbolic Reachability & Parallel Differential Evaluation

- Standard reachability assertions (`NetworkCanReach`, `NetworkCannotReach`, `MultipathConsistency`) are bucketed by canonical `(Vec<StartLocation>, max_hops)`.
- **Layer 2 Fast Path:** When `FactoredReachabilityEngine::is_eligible(dataplane)` holds for an FDD-encodable IPv4/IPv6 query, the bucket executes via `FactoredReachabilityEngine::reachability_many`.
- **Layer 1 Coalesced ROBDD Path:** Compiles a single shared immutable `Arc<SymbolicBddSeed>` across worker threads, unions the bucket's per-assertion query BDDs into one `envelope_bdd`, executes **one** `SymbolicReachabilityEngine::reachability_many(&mut arena, &starts, envelope_bdd)` propagation per bucket, and slices each member's exact per-disposition BDD via `arena.and(res.bdd_for(d), query_bdd_i)`.
- **Parallel Scoped-Thread Execution & Deterministic Ordering:** Both `execute` and `execute_differential` dispatch independent Stage 1 items and Stage 2 buckets across `std::thread::scope` workers writing into `original_idx`-indexed `Vec<Mutex<Option<AuditFinding>>>` slots, guaranteeing byte-for-byte deterministic output regardless of thread scheduling.

## 4. Server Multi-Assertion Orchestrator & Bounded Lazy Cone Batching (`server/src/assertions.rs`)

- **Zero `.rows()` Columnar Materialization:** `HygieneAccumulator`, `evaluate_scenario_expect`, `extract_table_sample_rows`, `extract_first_row_blame`, and `diagnose_table_assertion_failure` use `AnswerTable::len()`, `is_empty()`, `iter_cow()`, and `slice_iter(offset, limit)` exclusively.
- **Bounded Lazy Connected-Component Batches:** On large lazy fleets, `run_assertions_on_lazy_fleet_with_metrics` partitions devices into connected-component batches strictly bounded by `MAX_LAZY_BATCH_DEVICES = 64` and `MAX_LAZY_BATCH_MEMORY_BYTES = 512 MiB`. Each batch hydrates an ephemeral snapshot + dataplane, runs Stage 1 + Stage 2 with a batch-scoped `SnapshotQueryIndex` and `SharedTableCache`, aggregates `AssertionBatchMetrics`, and drops the ephemeral dataplane before proceeding.
- **Deterministic Response Ordering:** `finalize_assertions_response` sorts `AssertionItem`s by `(passed, severity_rank(&severity), original_idx)`, ensuring failures sort first and ties preserve exact input order across repeated runs and thread counts.
- **Stage 2 Zero-Row Blame Attribution:** When an adjacency-dependent question yields zero rows, `diagnose_table_assertion_failure` queries unified `adjacency_obstructions` and attaches `AssertionBlameLocation` (`blame_device`, `blame_interface`, `vrf`, `blame_rule`, `matched_line`, `reason`).
