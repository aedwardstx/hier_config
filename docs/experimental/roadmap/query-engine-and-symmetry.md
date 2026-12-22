# Query Engine, Incremental Recomputation, Atomic Predicates & Fleet Symmetry

While [Sub-2 GiB Fleet Memory](sub-2gb-fleet-memory.md) optimizes single-process enterprise snapshots (`~5,000` devices), [Scaling to 1,000,000 Devices](million-device-scale.md) establishes the out-of-core hot/cold memory budget, and [Branching & Storage](branching-and-storage.md) defines the `BLAKE3` Merkle DAG on SQLite/PostgreSQL, achieving interactive latency across branches and hyperscale fleets benefits from deeper query-engine and symmetry enhancements.

---

## 1. Salsa-Style Demand-Driven Memoized Queries

Modeled after `rustc` / `rust-analyzer`'s **Salsa** incremental computation framework, every analysis stage becomes a pure, memoized query function keyed by the `BLAKE3` hash of its exact inputs:

```text
parsed_neutral(device_blob_hash)          -> NeutralDeviceConfig
compiled_acl(acl_hash, obj_groups_hash)   -> AtomicPredicateFilter
vrf_rib(domain_hash, routing_inputs_hash) -> VrfRib
l3_topology(active_ifaces_hash, l1_hash)  -> Layer3Topology
```

- **Database as Persistent Cache, RAM as Working Set:** Query outputs are persisted in the SQLite/PostgreSQL blob store keyed by `(query_kind, input_blake3_hash)`. Active worker RAM holds only an LRU working set of hot results.
- **Early-Cutoff Invalidation:** If a PR edits a device's banner, SNMP community, or interface description, `parsed_neutral` recomputes for that single device, produces an **identical** `routing_inputs_hash`, and cuts off invalidation immediately—zero topology, RIB, FIB, or BDD work runs.
- **Cross-Branch Cache Reuse:** Two unrelated PR branches touching different pods automatically share 99.9% of their memoized query results through content addressing.
- **Goal-Directed Backward Pull (Working in Reverse from the Question):** Rather than pushing an entire commit forward through parsing, topology synthesis, and convergence, every `Question` declares its **demand descriptor** (`NodeScope::Explicit(k)`, `NodeScope::OneHopNeighborhood(k)`, `NodeScope::FlowCone(src, dst)`, or `NodeScope::FleetDiff(base, target)`). Evaluating `answer(question, commit_ref)` pulls only the upstream Salsa queries required by that descriptor—fetching raw configs, `LLDP`/`ARP` fact slices, and inventory records from Git/S3 lazily on cache miss (see [Unified API, UI & MCP Section 9](service-ui-and-mcp.md#9-demand-driven-branch-commit-query-service-working-in-reverse)).
- **Transparent Dormant-Structure Auto-Hydration:** Fast forwarding queries evaluate `parsed_neutral(blob_hash, LoweringMode::ActiveOnly)` by default; if an introspection or policy-comparison question (`UnusedStructuresQuestion`, `CompareFiltersQuestion`, `TestRoutePoliciesQuestion`) asks about an unbound ACL or route-map recorded in `dormant_structures`, Salsa transparently upgrades **only that single device** to `LoweringMode::Full` without invalidating its `routing_inputs_hash` or FIB.

---

## 2. Columnar FIBs in Apache Arrow / Parquet + Embedded DataFusion

At `100,000+` devices, storing millions of converged FIB and BGP RIB rows as heap-allocated Rust `BTreeMap<IpPrefix, Vec<RibRoute>>` structs inflates memory and slows cross-device analytics.

- **Columnar Persistence:** Materialize converged RIBs, FIBs, L3 adjacencies, and audit findings as **Apache Arrow RecordBatches** backed by memory-mapped **Parquet** files (dictionary-encoded strings for device names, VRFs, next-hop interfaces, and community sets).
- **Embedded SQL via Apache DataFusion:** Embed Rust-native `datafusion` directly inside the analytics engine so operators, notebooks, and CI checks can execute arbitrary SQL queries over memory-mapped snapshots without standing up a separate warehouse:

```sql
-- Find all sites whose default route resolves through a single exit router
SELECT device, vrf, COUNT(DISTINCT next_hop_node) AS exit_diversity
FROM fib
WHERE prefix = '0.0.0.0/0'
GROUP BY device, vrf
HAVING COUNT(DISTINCT next_hop_node) < 2;
```

- **Zero-Copy Arrow Flight Integration:** Because FIBs and answers are already stored in Arrow format, [Unified API, UI & MCP](service-ui-and-mcp.md) streams results over Arrow Flight into Polars, DuckDB, or Pandas with zero serialization overhead.

---

## 3. Atomic Predicates in Persistent `mmap` Bitmaps (APKeep-Style)

*(Baseline shipped for single-node unconstrained `* -> *` ACL reachability via `FactoredReachabilityEngine`, `PolicyApBasis`, `HybridBitSet`, and `BranchPredicateOverlay` in `crates/hier_config_dataplane/src/atomic_predicates.rs`.)*

Global ROBDD arenas are extraordinarily fast for single-snapshot queries on hundreds or thousands of devices, but at `100,000+` devices—or across stateful zone policies and NAT/VIP transforms—a single global BDD unique table suffers from pointer chasing and poor memory-paging locality across branches.

- **Full-Pipeline Atomic Predicate Decomposition:** Extend `PolicyApBasis` beyond stateless ACLs to partition the packet header space across zone firewall rules, PBR policies, and NAT/VIP transformer relations ($P = \{p_1, p_2, \dots, p_k\}$). Even large enterprise networks with `50,000+` policy lines typically collapse into **`500–5,000` disjoint integer predicate IDs**.
- **Persistent `HybridBitSet` / Roaring Serialization:** Serialize every filter's permit set, zone policy, NAT transformer relation, and hop reachability vector as compact `HybridBitSet` / Roaring containers so bitmaps page cleanly from `mmap` storage and shard trivially across distributed workers.
- **Persistent Incremental Updates (APKeep-style):** Generalize `BranchPredicateOverlay` from ephemeral in-memory forks to persistent multi-commit DAG updates where editing one firewall rule splits or merges only affected atoms.

---

## 4. Incremental Control-Plane Recomputation (DNA-Style)

For large multi-pod and WAN snapshots, re-running full BGP/OSPF fixed-point convergence on every small config edit wastes CPU:

- **Differential / Provenance-Tracked RIBs:** Track lightweight route provenance edges (which neighbor advertisements and route-policy statements produced each `Loc-RIB` entry, inspired by the **DNA** incremental dataplane verification paper).
- **Localized Delta Propagation:** On a PR modifying a single BGP export policy or shutting down one link, inject only the withdrawn/updated route deltas into affected peers and iterate to fixed-point—typically touching `<1%` of routers in the topology.

---

## 5. Fleet / Site Symmetry Proof Compression (Bonsai-Style)

*(Cohort discovery and structural snowflake auditing are shipped today via `SiteSymmetryQuestion` in `crates/hier_config_questions/src/site_symmetry.rs` and `CatalogMap::Overlay` in `FleetPolicyStore`.)*

Enterprise networks with hundreds or thousands of standardized branches, campuses, or remote sites exhibit massive structural symmetry—unlocking **verification proof compression** on top of shipped cohort detection:

1. **Template-Level Reachability & Failover Proof:** Compress structurally isomorphic sites into a **canonical abstract site template** (inspired by **Bonsai**) and prove reachability, segmentation, and single-link failover invariants **once** on the canonical template.
2. **Per-Site Delta Verification:** For each concrete site $i$, verify only its **structural delta** relative to the canonical template (e.g., site-specific IP prefixes, ASNs, local WAN circuits, and any non-standard ACL exceptions reported as snowflakes).

---

## 6. Modular Domain Contracts (Lightyear-Style)

Scaling to `1,000,000` devices is as much an **organizational scaling problem** as a compute problem: different teams own Campus, WAN, Data Center, Cloud, and Perimeter Security.

- **Assume-Guarantee Boundary Contracts:** Inspired by Microsoft's **Lightyear**, define explicit **Domain Contracts** at routing and security boundaries (e.g., *"Every Campus site advertises only its assigned `/20` with community `65000:100` and never re-advertises transit prefixes"*).
- **Local Verification, Global Soundness:**
  - Each domain team verifies its own configs locally against its incoming assumptions and outgoing guarantees in milliseconds.
  - Composing verified domain contracts proves global network-wide invariants (loop freedom, valley-free routing, isolation) without requiring every team's CI job to load all `1,000,000` devices simultaneously.

---

## 7. `LazySnapshot` Next-Wave Enhancements (Building on Embedded 4-Tier Reverse Pull)

Building directly on the shipped filesystem/in-memory `LazySnapshot` (`from_dir`, `from_files`, `from_configs` / `from_map`), the following embedded Rust + Python capabilities unlock tighter pruning, bounded-RAM sweeps, and sub-50ms local change & incident workflows:

- **Zero-Copy Candidate Overlays & Auto-Tiered Pre-Commit Gates (`with_overrides`):** Layer unmerged/edited config strings in memory over a directory-backed `LazySnapshot` and automatically pick the cheapest sound verification tier from the structural diff (0 ms for comment/banner edits, Tier 0 for ACL/NAT/hygiene edits, Tier 1–2 Cone-of-Influence `differential_reachability` for routing/IP edits).
- **Scoped Multi-Device `WorkflowRemediation` Verification:** Combine `WorkflowRemediation` with `LazySnapshot` overlays to render minimal CLI + rollback diffs for 1–5 target devices while proving zero collateral blast radius across their Tier 1/2 neighborhood.
- **Stub-Leaf Cutoff & `VrfCone` Pruning:** Tag non-transit stub/leaf routers and index `vrf definition` / `route-target` tokens during the fast zero-AST scan so Tier 2 path queries stop expanding into unrelated hub-and-spoke branches (`O(path_diameter)` instead of `O(all_branches)`) and tenant-scoped queries hydrate only devices carrying the target VRF / route-targets.
- **Persistent `.hier_index` Sidecar Cache & LRU Memory-Capped Sweeps (`with_max_hydrated_devices`):** Persist the lightweight IP/subnet/VRF/neighbor index keyed by `(path, mtime, size)` for instant cross-process CLI reuse, and add an optional LRU eviction cap so site-by-site sweeps over `100,000`-device directories stay under a hard `~256 MiB` RAM ceiling on a laptop.
- **Localized Failure/Drain "What-If" (`with_link_down` / `with_node_drained`), "Symptom-to-Suspects" Triage (`diagnose_flow`), & Instant `k`-Hop / Flow Subgraphs (`to_mermaid`):** Run sub-50ms localized link-failure reconvergence, rank the top suspect `(device, file, line_range)` stanzas blocking a failing 5-tuple (combining `policy_path`, session compat, and `UnknownsLedger`), and export readable `k`-hop or flow-scoped diagrams directly from large snapshot directories without materializing full-fleet graphs.
- **Git-Free Backup-Folder Diffing (`diff_dirs`), Compressed-Archive Querying (`from_zip` / `from_tar_zst`), & Live File-Watcher Refresh (`refresh_changed`):** Diff two nightly RANCID/Oxidized backup folders in `< 5 ms` by `(size, BLAKE3)` without Git, seek and hydrate target files directly out of `.zip` / indexed `.tar.zst` archives with zero disk extraction, and invalidate only modified files in long-lived REPL/notebook sessions.
- **Fail-Fast Streaming CI Audits (`audit_fail_fast`), Cohort-Sampled Canary Checks, Lazy Panorama/FortiManager Slice Hydration, & Path-Scoped `UnknownsLedger`:** Stream Tier 0 checks newest-`mtime`-first to abort CI in `< 10 ms` on the first violation, sample 1 canary per cohort before full sweeps, lazily flatten only the referenced Panorama `device-group` / FortiManager `ADOM` for target firewalls, and run `UnknownsLedger` strictly on the `k` hops traversed by a flow.

---

## 8. Additional Enhancements in the Same Spirit

- **Zero-Copy `mmap` Snapshot Bundles:** Package a branch's hot CSR topology, Arrow FIBs, and Roaring Atomic Predicates into a single read-only `.hcsnap` memory-mapped file so ephemeral CI runners can attach a 50,000-device snapshot in `<10 ms` with near-zero startup parsing.
