# Sub-2 GiB Enterprise Fleet Memory Architecture

While [Scaling to 1,000,000 Devices](million-device-scale.md) designs an out-of-core hot/cold storage engine for hyperscale deployments, most enterprise networks (`2,000–10,000` routers, campus/branch switches, and templated next-generation firewalls) benefit enormously from fitting **100% in RAM inside a single `< 2.0 GiB` process**—small enough for a developer laptop, a standard CI runner, or a lightweight container without standing up an external database.

This document records the memory profile of `hier_config` after shipping **Demand-Driven Policy Lowering (`LoweringMode::ActiveOnly`)**, **`RouteArena`**, **`AclStore`**, **`CompactEvpnTables`**, and **Per-Entry `FleetPolicyStore` `Arc` Interning**, and details six concrete, ranked optimizations to drive a ~5,000-device multi-vendor fleet (including `1,000+` policy-heavy firewalls and `3,500+` high-port-density switches) from **`~3.0 GiB` post-ingest / `~4.6 GiB` full-pipeline peak down to `< 1.5 GiB` post-ingest and `< 2.0 GiB` peak RSS**.

---

## 1. Current Memory Baseline & Bottleneck Anatomy

On a representative ~5,000-device enterprise fleet (`~3,500` access/distribution/core switches and routers + `~1,000` centrally templated firewalls carrying `~7M` address-object bindings, `~750K` active zone-policy rules, `~1M` dormant objects, and `~700K` Layer-2 switchport/VLAN edges):

- **Shipped wins already realized:**
  - `LoweringMode::ActiveOnly` prunes `1,000,000+` unreferenced/disabled firewall objects and ACLs out of `NeutralConfig` into `dormant_structures` (hydrating lazily from `ResidualConfig` or cold `DeviceSource` paths on targeted queries).
  - `FleetPolicyStore` deduplicates `~7M` `NetworkObjectGroup` values (`~60x` compression) and shared `ZonePolicyRule` structs via `Arc`, holding all unique policy payloads in **`~153 MB`**.
  - `RouteArena` + `CompactEvpnTables` converge `220,000+` RIB routes and EVPN tables in **`< 35 MiB`** of additional RSS.

Yet process RSS still reaches **`~3.0 GiB` post-ingest** and **`~4.6 GiB` after full L1/L2/L3 topology synthesis**. Empirical heap profiling isolates six specific remaining memory consumers:

| Rank | Subsystem | Root Cause of Remaining Footprint | Typical Share (`~4.6 GiB` Peak) |
|---:|---|---|---:|
| **1** | **Parallel Ingest Thread Arenas & In-Flight Batch Buffers** | Spawning fresh OS worker threads per chunk abandons thread-local allocator (`mimalloc`) segments (`~400+ MiB`), while holding `128` un-interned multi-megabyte firewall ASTs/models in flight simultaneously spikes arena high-water marks by another `~500–700 MiB`. | **`~900–1,100 MiB`** |
| **2** | **Materialized `Layer2Topology` String Graphs** | `SynthesizedTopology` materializes `700K+` symmetrized `Layer2Edge` structs (`1.4M` entries × 4 heap `String`s) plus `broadcast_domains` (`BTreeSet<NodeInterface>`) and stores `StpTopology` twice (`layer2.stp` and `SynthesizedTopology.stp`). | **`~1,200–1,350 MiB`** |
| **3** | **Per-Device `BTreeMap<String, Arc<...>>` Key & Node Duplication** | Even when `Arc<NetworkObjectGroup>` *values* share a single allocation across `1,000` firewalls, every firewall still owns its own 7,000-entry `BTreeMap<String, Arc<...>>` (`7M` owned `String` keys + B-tree node allocations) and `dormant_structures: BTreeSet<StructureId>`. | **`~650–800 MiB`** |
| **4** | **Unshared `BTreeSet<String>` Sets Inside Partially Distinct `ZonePolicyRule`s** | Firewall rules that differ only by numeric rule ID (`edit 1042`) or one local branch subnet fail whole-rule equality and each own separate `BTreeSet<String>` copies of 20–50 shared global address/service names (`250K` unique rules). | **`~250–350 MiB`** |
| **5** | **Wide Inline `NeutralInterface` Structs + `BTreeSet<u16>` Trunk VLANs + Empty `Driver` Copies** | `~750,000` switchports inline-allocate rare L3/overlay/NAC/STP sub-fields, store allowed trunk VLANs in pointer-heavy `BTreeSet<u16>` trees, and deserialize a fresh `28.5 KiB` `Driver` inside every `ResidualConfig::empty_for_platform()`. | **`~250–350 MiB`** |
| **6** | **Always-Resident Hygiene Provenance (`structure_references`)** | Every device retains `Vec<StructureRef>` (with raw `context` and `line_text` `String`s) in hot RAM even though hygiene questions (`undefined_references`, `unused_structures`) are cold audit queries. | **`~100–200 MiB`** |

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
  2. **Bonsai-Style Base + Overlay Map (`CatalogMap<K, V>`):** Centrally managed firewalls (FortiManager, Panorama, Meraki) share 90–99% of their object dictionary keys. In `FleetPolicyStore`, elect the largest/canonical cohort map as `base: Arc<BTreeMap<Arc<str>, Arc<NetworkObjectGroup>>>` and store per-device `CatalogMap::Overlay { base, added, removed }` whenever Jaccard overlap exceeds `70%`. Lookups remain $O(\log N)$ with zero behavioral change, `Arc::make_mut`-style mutation materializes or updates only `added`/`removed`, and `7,000,000` B-tree entries collapse to `< 250,000`.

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

## 3. Cumulative Memory Projection (`~5,000`-Device Enterprise Fleet)

| Stage | Current RSS | Projected After R1–R6 | Notes |
|---|---:|---:|---|
| **Post-Ingest (`load_files_parallel`, `retain_residual=False`, `active_only=True`)** | `~3.03 GiB` | **`~1.05 – 1.40 GiB`** | Streaming bounded channel + `CatalogMap` + interned `ZonePolicyRule` slices + slim `NeutralInterface` + lazy empty `ResidualConfig` |
| **After `OperationalFactBundle` + `SynthesizedTopology` (`L1/L2/L3`)** | `~4.55 GiB` | **`~1.25 – 1.65 GiB`** | CSR `CompactEndpoint` `Layer2Topology` + lazy L2 edge emission + single `StpTopology` |
| **After `Dataplane` Convergence (`OSPF/IS-IS/BGP/EVPN` + `RouteArena`)** | `~4.58 GiB` | **`~1.30 – 1.75 GiB`** | Fits comfortably inside a **2 GiB** memory budget with room for `O(1)` `fork()` branches |

---

## 4. Recommended Implementation Sequence

1. **Wave 1 (Fastest ROI, Zero Public IR Breakage — R1 + R2 + R5a):** Streaming bounded-channel ingest + allocator purge (**R1**), lazy `Option<Tree>` in `ResidualConfig::empty_for_platform` (**R5a**), and CSR `CompactEndpoint` `Layer2Topology` (**R2**). Together these cut peak RSS from `~4.6 GiB` right down to **`~2.3–2.5 GiB`** without touching `NeutralConfig` field types.
2. **Wave 2 (Crosses `< 2.0 GiB` Comfortably — R3 + R4 + R5b/c + R6):** `Arc<str>` symbol interning + `CatalogMap` cohort sharing for `network_object_groups` (**R3**), `Arc<[Arc<str>]>` slices in `ZonePolicyRule` (**R4**), compact `VlanSet` + boxed cold `NeutralInterface` extras (**R5b/c**), and compact `StructureRef` (**R6**), bringing full-pipeline peak RSS down to **`~1.3–1.75 GiB`**.

---

## 5. Deferred Convergence-Memory Optimizations (`#5–#7`)

For large-scale routed fabrics (`2,500` devices / `14M` routes), convergence-memory optimizations **`#1–#4`** are implemented in the current branch. Three additional convergence- and dataplane-memory recommendations (**`#5`**, **`#6`**, **`#7`**) are deferred for follow-up waves:

| ID | Recommendation | Est. Savings (`2,500` dev / `14M` routes) | Performance Impact | Confidence |
|---:|---|---|---|---:|
| **#5** | **Streaming / Worker-Sized Convergence Batches** (`RIB_CHUNK_SIZE` / `BGP_CHUNK_SIZE`: `64 → num_workers`) | **`-0.2 to -0.5 GiB`** | Neutral to slightly slower (`0–5%` from more `thread::scope` barriers unless paired with a persistent worker pool/channel) | **High (80%)** |
| **#6** | **Default Large-Scale Selective Workflows to `Dataplane::from_snapshot_lazy()` + Post-Convergence `RouteArena` GC** | **`-0.1 to -0.3 GiB`** on symmetric fabrics (significantly larger on non-symmetric enterprise fleets) | Faster initial `from_snapshot` (`+10–20%`); `~0.1–1 ms` one-time compile on first query to an uncompiled VRF; `~20–50 ms` one-time arena GC at end of convergence | **Medium-High (75%)** |
| **#7** | **OSPF/BGP Role-Symmetry Compression (Bonsai-Style Template Convergence)** | **`-50% to -90%`** on highly symmetric branch/pod fleets | `3×–10×` faster convergence on symmetric fleets; adds `~50–200 ms` upfront symmetry-clustering cost and requires strict equivalence proofs to preserve exactness | **Medium (65%)** |

### #5 — Streaming / Worker-Sized Convergence Batches (`RIB_CHUNK_SIZE` / `BGP_CHUNK_SIZE`: `64 → num_workers`)
- **Confidence:** **80% (High)**
- **Expected Savings:** **`-0.2 to -0.5 GiB`** (`2,500` devices / `14M` routes)
- **Performance Impact:** Neutral to slightly slower (`0–5%` due to additional `thread::scope` barriers unless paired with a persistent worker pool/channel).
- **Mechanism:** Stream 1–2 devices per worker thread instead of 64-device batches to bound the transient unpacked `candidates` / `VrfRib` working set by **`5.3×`**.

### #6 — Default Large-Scale Selective Workflows to `Dataplane::from_snapshot_lazy()` + Post-Convergence `RouteArena` GC
- **Confidence:** **75% (Medium-High)**
- **Expected Savings:** **`-0.1 to -0.3 GiB`** on symmetric fabrics (significantly larger on non-symmetric enterprise fleets).
- **Performance Impact:** Faster initial `from_snapshot` (`+10–20%`); `~0.1–1 ms` one-time compile on first query to an uncompiled VRF; `~20–50 ms` one-time arena GC at end of convergence.
- **Mechanism:** Defer LPM `PrefixTrie` compilation until a `(node, vrf)` is actually queried, and sweep orphaned `NextHopGroupId` / `PathAttrId` entries interned during non-converged intermediate iterations.

### #7 — OSPF/BGP Role-Symmetry Compression (Bonsai-Style Template Convergence)
- **Confidence:** **65% (Medium)**
- **Expected Savings:** **`-50% to -90%`** on highly symmetric branch/pod fleets.
- **Performance Impact:** `3×–10×` faster convergence on symmetric fleets; adds `~50–200 ms` upfront symmetry-clustering cost and requires strict equivalence proofs to preserve exactness.
- **Mechanism:** Detect structurally symmetric sites/leaves (up to local Connected prefixes), converge one representative per equivalence class, and fan out per-device local deltas.
