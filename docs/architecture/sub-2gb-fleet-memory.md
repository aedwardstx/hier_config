# Sub-2 GiB Enterprise Fleet Memory Architecture

While [Scaling to 1,000,000 Devices](million-device-scale.md) designs an out-of-core hot/cold storage engine for hyperscale deployments, most enterprise networks (`2,000–10,000` routers, campus/branch switches, and templated next-generation firewalls) benefit enormously from fitting **100% in RAM inside a single `< 2.0 GiB` process**—small enough for a developer laptop, a standard CI runner, or a lightweight container without standing up an external database.

This document analyzes the memory profile of `hier_config` after shipping **Demand-Driven Policy Lowering (`LoweringMode::ActiveOnly`)**, **`RouteArena`**, **`AclStore`**, **`CompactEvpnTables`**, and **Per-Entry `FleetPolicyStore` `Arc` Interning**, and details six ranked optimizations to keep multi-thousand-device, policy-heavy enterprise topologies well below **`2.0 GiB` peak RSS**.

---

## 1. Memory Bottleneck Anatomy

On large multi-thousand-device enterprise topologies (combining high-port-density access/distribution/core switches, routers, and centrally templated next-generation firewalls with millions of address-object bindings, hundreds of thousands of active zone-policy rules, and dense Layer-2 switchport/VLAN graphs):

- **Shipped wins already realized:**
  - `LoweringMode::ActiveOnly` prunes unreferenced/disabled firewall objects and ACLs out of `NeutralConfig` into `dormant_structures` (hydrating lazily from `ResidualConfig` or cold `DeviceSource` paths on targeted queries).
  - `FleetPolicyStore` deduplicates identical `NetworkObjectGroup` values and shared `ZonePolicyRule` structs via `Arc`, achieving order-of-magnitude compression on templated policy payloads.
  - `RouteArena` + `CompactEvpnTables` keep converged RIB routes and EVPN tables compact via packed integer indices and `Arc`-shared slices.

Heap profiling on heavy policy-and-switching topologies isolates six remaining memory consumers:

| Rank | Subsystem | Root Cause of Remaining Footprint | Typical Share |
|---:|---|---|---|
| **1** | **Parallel Ingest Thread Arenas & In-Flight Batch Buffers** | Spawning fresh OS worker threads per chunk abandons thread-local allocator (`mimalloc`) segments, while holding large batches of un-interned multi-megabyte ASTs/models in flight simultaneously spikes arena high-water marks. | **High** |
| **2** | **Materialized `Layer2Topology` String Graphs** | `SynthesizedTopology` eagerly materializes symmetrized `Layer2Edge` structs (4 heap `String`s each) plus `broadcast_domains` (`BTreeSet<NodeInterface>`) and stores `StpTopology` twice (`layer2.stp` and `SynthesizedTopology.stp`). | **High** |
| **3** | **Per-Device `BTreeMap<String, Arc<...>>` Key & Node Duplication** | Even when `Arc<NetworkObjectGroup>` *values* share a single allocation across templated firewalls, each device still owns its own per-device `BTreeMap<String, Arc<...>>` (duplicate `String` keys + B-tree node allocations) and `dormant_structures: BTreeSet<StructureId>`. | **Medium-High** |
| **4** | **Unshared `BTreeSet<String>` Sets Inside Partially Distinct `ZonePolicyRule`s** | Firewall rules that differ only by a local rule ID or one local branch subnet fail whole-rule equality and each own separate `BTreeSet<String>` copies of shared global address/service names. | **Medium** |
| **5** | **Wide Inline `NeutralInterface` Structs + `BTreeSet<u16>` Trunk VLANs + Empty `Driver` Copies** | High-density switchports inline-allocate rare L3/overlay/NAC/STP sub-fields, store allowed trunk VLANs in pointer-heavy `BTreeSet<u16>` trees, and deserialize a fresh `~28.5 KiB` `Driver` inside every `ResidualConfig::empty_for_platform()`. | **Medium** |
| **6** | **Always-Resident Hygiene Provenance (`structure_references`)** | Every device retains `Vec<StructureRef>` (with raw `context` and `line_text` `String`s) in hot RAM even though hygiene questions (`undefined_references`, `unused_structures`) are cold audit queries. | **Low-Medium** |

---

## 2. Ranked Recommendations to Reach `< 2.0 GiB`

### R1 — Single-Scope Bounded-Channel Streaming Ingest + Allocator Purge
- **Confidence:** **95% (High)**
- **Expected Savings:** **`-800 to -1,100 MiB`** (reduces both post-ingest and peak RSS)
- **Target Crates:** `crates/hier_config_py`, `crates/hier_config_topology`
- **Design:**
  1. Replace per-chunk `std::thread::scope` respawning in `run_batch_load` with **one persistent worker scope** for the entire batch call. Worker threads pull file indices from a shared `AtomicUsize` so `mimalloc` reuses the exact same `N` thread-local heaps from start to finish (zero abandoned thread segments).
  2. Replace chunk-wide `Vec<(String, NeutralDeviceConfig)>` accumulation with a **bounded `std::sync::mpsc::sync_channel(2 * N)`** streaming parsed models directly to the snapshot consumer thread, which calls `FleetPolicyStore::intern_device_in_place` immediately as each device finishes. At most `2 * N` (`~16–24`) un-interned devices ever exist in memory at once, and sorting heaviest config files first prevents tail stragglers while keeping concurrent AST memory bounded.
  3. Trigger an explicit allocator purge (`libmimalloc_sys::mi_collect(true)` or safe wrapper) after batch ingest completes so transient `Tree` parser pages are returned to the OS immediately.

### R2 — Compact Integer `Layer2Topology` (CSR Broadcast Domains + Lazy Port-Mesh Edges + Single `StpTopology`)
- **Confidence:** **95% (High)**
- **Expected Savings:** **`-900 to -1,150 MiB`** on `SynthesizedTopology` (`edges()` / `dataplane()`)
- **Target Crates:** `crates/hier_config_topology`, `crates/hier_config_questions`
- **Design:**
  1. Introduce a snapshot-local **`TopologyInterner`** mapping `(device_name, interface_name)` ↔ `CompactEndpoint { node: u32, iface: u16 }` (**8 bytes `Copy`**, zero heap allocations vs. `88+` bytes for two `String`s).
  2. Store `Layer2Topology::broadcast_domains` as contiguous **Compressed Sparse Row (CSR)** slices (`offsets: Vec<u32>`, `members: Vec<CompactEndpoint>`) and `endpoint_to_domains` over `CompactEndpoint`.
  3. **Do not eagerly materialize intra-domain `BTreeSet<Layer2Edge>` (`1.4M` string-heavy structs) during `synthesize()`**: L3 SVI/routed adjacency synthesis and `Dataplane` forwarding only need `broadcast_domains` and `endpoint_to_domains`! Generate `Layer2Edge` rows on the fly from the CSR broadcast domains and L1 trunk links only when a caller explicitly runs `EdgesQuestion(edge_type=Layer2)` (streaming directly up to `limit` or `summary=True`).
  4. Remove the duplicate `StpTopology` copy on `SynthesizedTopology` (reference `&self.layer2.stp` or `Arc<StpTopology>`).

### R3 — Cohort Template Catalogs (`SharedMap`) & Global `SymbolId` / `Arc<str>` Key Interning
- **Confidence:** **90% (High)**
- **Expected Savings:** **`-450 to -650 MiB`** post-ingest RSS
- **Target Crates:** `crates/hier_config_ir`, `crates/hier_config_topology`
- **Design:**
  1. **Identifier Interning (`Symbol` / `Arc<str>`):** Replace owned `String` keys in `network_object_groups`, `service_object_groups`, `StructureId.name`, and interface ACL references with an interned `Arc<str>` (transparent `Serialize`/`Deserialize` via `serde(rc)`), eliminating `8M+` duplicate heap string allocations across templated devices.
  2. **Bonsai-Style Base + Overlay Map (`CatalogMap<K, V>`):** Centrally managed firewalls share 90–99% of their object dictionary keys. In `FleetPolicyStore`, elect the largest/canonical cohort map as `base: Arc<BTreeMap<Arc<str>, Arc<NetworkObjectGroup>>>` and store per-device `CatalogMap::Overlay { base, added, removed }` whenever Jaccard overlap exceeds `70%`. Lookups remain $O(\log N)$ with zero behavioral change, `Arc::make_mut`-style mutation materializes or updates only `added`/`removed`, and millions of redundant B-tree entries collapse to a tiny per-device delta.

### R4 — Interned Name-Set Slices Inside `ZonePolicyRule`
- **Confidence:** **90% (High)**
- **Expected Savings:** **`-200 to -350 MiB`** post-ingest RSS
- **Target Crates:** `crates/hier_config_ir`, `crates/hier_config_topology`, `crates/hier_config_codecs`
- **Design:**
  - Replace the five `BTreeSet<String>` fields on `ZonePolicyRule` (`src_zones`, `dst_zones`, `applications`, `src_object_groups`, `dst_object_groups`) with canonical sorted **`Arc<[Arc<str>]>`** slices interned in `FleetPolicyStore` (`intern_symbol_slice`).
  - Even when two branch firewalls have distinct rule IDs or differ in one local source subnet, their 40-element global destination object-group and service lists share a **single 16-byte fat pointer** instead of cloning 40 `BTreeSet` nodes and 40 `String`s per rule.

### R5 — Slim `NeutralInterface` (`Option<Box<InterfaceExtras>>` + `VlanBitSet`) & Zero-Allocation Empty `ResidualConfig`
- **Confidence:** **85% (High)**
- **Expected Savings:** **`-150 to -250 MiB`** post-ingest RSS
- **Target Crates:** `crates/hier_config_ir`, `crates/hier_config_core` *(read-only use of `Driver::cached_for_platform`)*
- **Design:**
  1. **Zero-Allocation Empty `ResidualConfig`:** `ResidualConfig::empty_for_platform(platform)` currently calls `Tree::for_platform(platform)` → `Driver::for_platform(platform)`, deserializing `~28.5 KiB` of embedded JSON rules per device (`~135 MiB` across 5,000 devices) even when `retain_residual=False`! Store `platform: Platform` alongside `tree: Option<Tree>` on `ResidualConfig` (materializing `Tree::for_platform` lazily only if mutated/rendered), dropping empty residual overhead from `28.5 KiB` to **`1 byte`**.
  2. **Compact `VlanSet`:** Replace `allowed_vlans: BTreeSet<u16>` on `NeutralInterface` with a compact `VlanSet` enum (`Inline([u16; 4], u8)` for access/small trunks; `Bitmap(Box<[u64; 64]>)` = `512 bytes` fixed for 4,096 VLANs vs. `4+ KiB` of B-tree nodes on wide trunks).
  3. **Cold Interface Boxing:** Move rare L3/overlay/NAC/FHRP/STP sub-fields on `NeutralInterface` behind `Option<Box<InterfaceRoutingAndServices>>` so pure L2 access switchports (`80%+` of enterprise ports) shrink from several hundred bytes to **`~96 bytes`**.

### R6 — Interned & Compact Hygiene Provenance (`StructureRef`)
- **Confidence:** **80% (Medium-High)**
- **Expected Savings:** **`-100 to -200 MiB`** post-ingest RSS
- **Target Crates:** `crates/hier_config_ir`, `crates/hier_config_questions`
- **Design:**
  - Intern `StructureRef.context` and `StructureId.name` through the snapshot symbol table (`Arc<str>`), and omit `StructureRef.line_text` when `retain_residual=False` (reconstructing or hydrating `line_text` from `DeviceSource` only if `UndefinedReferencesQuestion` finds an actual broken reference).

---

## 3. Target Memory Profile (Multi-Thousand-Device Enterprise Fleet)

| Stage | Target After R1–R6 | Key Drivers |
|---|---|---|
| **Post-Ingest (`load_files_parallel`, `retain_residual=False`, `active_only=True`)** | **`< 1.4 GiB`** | Streaming bounded channel + `CatalogMap` + interned `ZonePolicyRule` slices + slim `NeutralInterface` + lazy empty `ResidualConfig` |
| **After `OperationalFactBundle` + `SynthesizedTopology` (`L1/L2/L3`)** | **`< 1.65 GiB`** | CSR `CompactEndpoint` `Layer2Topology` + lazy L2 edge emission + single `StpTopology` |
| **After `Dataplane` Convergence (`OSPF/IS-IS/BGP/EVPN` + `RouteArena`)** | **`< 1.8 GiB`** | Fits comfortably inside a **2 GiB** memory budget with room for `O(1)` `fork()` branches |

---

## 4. Recommended Implementation Sequence

1. **Wave 1 (Fastest ROI, Zero Public IR Breakage — R1 + R2 + R5a):** Streaming bounded-channel ingest + allocator purge (**R1**), lazy `Option<Tree>` in `ResidualConfig::empty_for_platform` (**R5a**), and CSR `CompactEndpoint` `Layer2Topology` (**R2**). Together these eliminate the largest transient arena and L2 string-graph spikes without touching `NeutralConfig` field types.
2. **Wave 2 (Crosses `< 2.0 GiB` Comfortably — R3 + R4 + R5b/c + R6):** `Arc<str>` symbol interning + `CatalogMap` cohort sharing for `network_object_groups` (**R3**), `Arc<[Arc<str>]>` slices in `ZonePolicyRule` (**R4**), compact `VlanSet` + boxed cold `NeutralInterface` extras (**R5b/c**), and compact `StructureRef` (**R6**).

---

## 5. Remaining Post-5,000-Device Convergence & Dataplane Recommendations (`#4–#6`)

For large-scale routed fabrics (`2,500–5,000+` devices / tens of millions of routes), three waves of convergence-memory, symbolic-FIB, and query-encoding optimizations are **now implemented on the current branch**:

- **Wave 1 (Core RIB & OSPF/BGP Foundations):** `Weak`-interned `SharedRibCache` with dead-slice pruning, per-node OSPF dirty-prefix bitsets + flat CSR delta buffer, lazy on-demand `bgp_backup_rib` computation (skipping `bgp_all_overrides` when Add-Path is inactive), and the initial `DirectVrfRib` fast path.
- **Wave 2 (Multi-Protocol Convergence):** Zero-unpack EIGRP/IS-IS/RIP/EVPN/v6 convergence, per-device multi-protocol `DirectVrfRib` (including iteration-0 Connected/Static routes), and `16 B` `CompactOspfEntry` (`inline_nhs: [u16; 4]`) with seamless overflow spill.
- **Wave 3 (Post-5,000-Device `#1–#3`, now landed on branch):**
  1. **Destination-constrained & shared-`RelativeVrfFib` symbolic FIB BDD compilation + `BddArena` cache/GC bounding (`#1`)** — compiles symbolic FIB BDDs relative to constrained destination predicates, shares `RelativeVrfFib` compilations across equivalent VRFs, and bounds `BddArena` operation caches and GC watermarks.
  2. **`"Base Table ∖ Local Connected"` pod/role sharing in `SharedFibCache` (`#2`)** — retains locally shadowed remote routes inside shared FIB slices (shadowed at lookup/compilation time by higher-precedence local Connected entries) so leaves sharing an upstream spine/pod role deduplicate to a bit-identical `SharedFibCache` entry.
  3. **Segmented zero-copy `ColumnarTable` + `Constant`/`RLE` column encoding in `RoutesQuestion` (`#3`)** — replaces row-oriented materialization with segmented zero-copy columnar chunks and `Constant`/`RLE` compression for repetitive route-table columns (node, VRF, protocol, next-hop).

Three high-leverage follow-up optimizations (**`#4–#6`**) remain in the backlog:

| ID | Recommendation | Est. Savings (`2,500` / `5,000` dev) | Performance Impact | Confidence |
|---:|---|---|---|---:|
| **#4** | **Default Selective Workflows to `Dataplane::from_snapshot_lazy()`** | **`-710 MiB` / `-2.8 GiB`** *(on asymmetric fleets when `<100%` VRFs are queried)* | **`+10–15%` faster `from_snapshot`**; `~0.1–0.5 ms` first-query VRF compile | **High (88%)** |
| **#5** | **Zero-Clone BGP Route-Policy Evaluation + `AtomicUsize` Worker-Sized (`12` vs `64`) Reusable Scratch Buffers + Per-Batch `bgp_tables` Updates** | **`-250 MiB` / `-0.8 to -1.3 GiB`** | **`+20–35%` faster BGP convergence** | **High (85%)** |
| **#6** | **Spine/Pod Equivalence-Class OSPF & BGP Convergence (Stub/Leaf Template Fan-Out)** | **`-180 MiB` / `-750 to -850 MiB`** | **`4×–8×` faster convergence** at `5,000+` devices *(with strict stub-equivalence preconditions)* | **Medium-High (75%)** |

### #4 — Default Selective Workflows to `Dataplane::from_snapshot_lazy()`
- **Confidence:** **88% (High)**
- **Expected Savings:** **`-710 MiB`** (`2,500` devices) / **`-2.8 GiB`** (`5,000` devices) on asymmetric fleets when `<100%` of VRFs are queried
- **Performance Impact:** **`+10–15%` faster `from_snapshot`** with a **`~0.1–0.5 ms`** one-time first-query VRF compile cost.
- **Mechanism:** Default selective verification and question workflows (targeted reachability, traceroute, single-site/VRF audits) to `Dataplane::from_snapshot_lazy()`, deferring LPM `PrefixTrie` and per-VRF forwarding compilation until a `(node, vrf)` is actually touched instead of eagerly materializing every VRF across asymmetric multi-tenant or branch fleets.

### #5 — Zero-Clone BGP Route-Policy Evaluation + `AtomicUsize` Worker-Sized (`12` vs `64`) Reusable Scratch Buffers + Per-Batch `bgp_tables` Updates
- **Confidence:** **85% (High)**
- **Expected Savings:** **`-250 MiB`** (`2,500` devices) / **`-0.8 to -1.3 GiB`** (`5,000` devices)
- **Performance Impact:** **`+20–35%` faster BGP convergence** by eliminating per-route attribute cloning, chunk barrier stalls, and repeated hash-map re-allocations.
- **Mechanism:**
  1. Borrow `&[u32]` AS-paths and `&[u64]` community slices copy-on-write inside `RoutePolicyContext`—allocating owned vectors only when a policy `set` clause mutates them—and memoize prefix-independent route-policy outcomes by `(policy_id, PathAttrId)`.
  2. Replace 64-device chunk barriers (`RIB_CHUNK_SIZE` / `BGP_CHUNK_SIZE`) with a single `std::thread::scope` per iteration of `N` persistent workers pulling device indices from an `AtomicUsize` counter and reusing pre-cleared thread-local scratch buffers (bounding concurrent live scratch sets to worker count—e.g., `12` instead of `64`).
  3. Apply `bgp_tables` updates per batch rather than retaining full-iteration delta maps across all devices simultaneously.

### #6 — Spine/Pod Equivalence-Class OSPF & BGP Convergence (Stub/Leaf Template Fan-Out)
- **Confidence:** **75% (Medium-High)**
- **Expected Savings:** **`-180 MiB`** (`2,500` devices) / **`-750 to -850 MiB`** (`5,000` devices)
- **Performance Impact:** **`4×–8×` faster convergence** at `5,000+` devices on stub/leaf-heavy fabrics.
- **Mechanism:** Partition structurally equivalent stub/leaf routers sharing an identical spine/pod upstream attachment and routing policy profile into equivalence classes, converge one canonical template representative per class, and fan out per-device local Connected/static deltas. Guarded by **strict stub-equivalence preconditions** (no transit forwarding through the leaf, identical upstream policy/metric/tie-break attributes, and no asymmetric link failures) to guarantee 100% bit-exact routing parity with full per-device convergence.
