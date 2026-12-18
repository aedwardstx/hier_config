# Memory & Data-Structure Architecture

This document describes the **shipped memory layout, interning arenas, convergence pipelines, and deduplication structures** across `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_simd`, and `hier_config_py`. All semantic crates enforce `#![forbid(unsafe_code)]` with deterministic `Drop` and zero garbage-collector headroom.

---

## 1. Streaming Ingest, Demand-Driven Lowering & Fleet Interning (`hier_config_ir`, `hier_config_topology`, `hier_config_py`)

- **Single-Scope Heaviest-First Streaming Ingest & Allocator Purge (`load_batch_parallel_inner`):** Batch loaders (`load_files_parallel`, `load_devices_parallel`) sort inputs by descending payload size, dispatch across one persistent `std::thread::scope` pulling from an `AtomicUsize` cursor, stream lowered models through a bounded `sync_channel(2 * workers)` directly into `FleetPolicyStore`, and invoke an audited `mimalloc` collection pass (`mi_collect(true)`) once ingestion completes to return transient parser `Tree` arenas to the OS immediately.
- **`LoweringMode::ActiveOnly` & `dormant_structures`:** By default on batch snapshot loaders (`active_only=True`), codecs trace active attachment roots (interfaces, active routing policies, enabled firewall rules) and keep unreferenced or disabled definitions out of `NeutralConfig`. Provenance records remain in `dormant_structures` (so `unused_structures()` and `defined_structures()` execute in `< 1 ms` without false-positive `UnknownsLedger` noise), and cold `DeviceSource` handles hydrate individual devices transparently on demand (`hydrate_device()`, `bind_and_hydrate()`).
- **`FleetPolicyStore` (`CatalogMap` + `SharedStrSet`):** On `NetworkSnapshot` insertion, identical `NetworkObjectGroup`, `ServiceObjectGroup`, and `ZonePolicyRule` entries are content-addressed and deduplicated in place via `Arc`; templated object dictionaries collapse to Bonsai-style `CatalogMap::Overlay { base, overrides }` cohort sharing, and zone-policy name sets share canonical `SharedStrSet` (`Arc<[Arc<str>]>`) slices while preserving `O(1)` copy-on-write `fork()`.
- **Compact `VlanSet`, Zero-Rules Empty `ResidualConfig` & `StructureRef` Compaction:**
  - `NeutralInterface.allowed_vlans` and `EffectiveSwitchportSettings.allowed_vlans` use `VlanSet`, storing up to 4 sorted VLAN IDs inline with zero heap allocation and promoting to a fixed `512 B` 4,096-bit bitmap for wide trunks (`1..=4094`).
  - `ResidualConfig::empty_for_platform(platform)` attaches a lightweight `DriverRules::default()` driver instead of cloning `~28.5 KiB` of stock platform rules when `retain_residual=False`.
  - `NeutralConfig::strip_structure_ref_line_text()` drops raw CLI `line_text` strings from `structure_references` when `retain_residual=False` while keeping `target` and `context` intact for hygiene queries, and recursive `NeutralConfig::shrink_to_fit()` reclaims excess `Vec` capacity.
- **Compact CSR `Layer2Topology`:** Unique `(node, interface)` endpoints are interned once into a canonically sorted table; broadcast domains and endpoint-to-domain indices live in flat Compressed Sparse Row (`Vec<u32>`) arrays; inter-device L2 edges are stored as compact integer tuples materialized lazily on demand; and `StpTopology` is shared via `Arc<StpTopology>`.
- **`AclStore` (`CanonicalIpv4Acl` / `CanonicalIpv6Acl`):** Identical ACLs across interfaces and devices are interned into content-addressed `Arc<CanonicalAcl>` structures (`32 B` IPv4 / `56 B` IPv6 hot lines + co-located cold metadata for lossless round-tripping). Object-group references compile directly in FDD/BDD space without Cartesian expansion.

---

## 2. Packed Routing, Convergence & FIB Storage (`hier_config_dataplane`)

- **`RouteArena` (`route_arena.rs`):** Snapshot-wide append-only interning arenas (`PrefixArena` with `lookup_canonical` / `lookup_v4_batch8`, `BgpPathAttrArena` packing standard/large communities into contiguous `u64` slices and AS-paths into `u32` slices, and `NextHopGroupArena` interning device-local ECMP sets). Converged RIB and BGP tables store flat sorted `Arc<[PackedRibEntry]>` and `Arc<[PackedBgpEntry]>` slices (`<= 12 B/route`).
- **Zero-Unpack Multi-Protocol Convergence & Streaming Worker Pools:**
  - OSPF (`16 B` `CompactOspfEntry` with 4-way inline ECMP + dirty-prefix bitsets/CSR delta buffers), IS-IS, EIGRP, RIP, BGP (with lazy on-demand `bgp_backup_rib`), and EVPN converge directly into packed per-device `DirectVrfRib` tables without intermediate heap-allocated `RibRoute` maps.
  - `compute_initial_ribs` streams device RIBs through a single-scope `AtomicUsize` worker pool and bounded `sync_channel(2 * workers)`; `evaluate_bgp_batch` / `converge_bgp_iteration` use worker-sized dynamic `AtomicUsize` work-stealing batches (`(2 * workers).clamp(16, 64)`) to bound live unpacked scratch tables.
  - `RoutePolicy::is_prefix_independent()` enables `(PathAttrId)` export-policy memoization in `compute_peer_export_entries`, and `import_cached_bgp_route` avoids cloning `communities` when no inbound route-map is attached.
- **Multi-Tenant VRF & VXLAN Underlay Memoization (`evpn.rs`):** `append_evpn_type5_rib_routes` caches per-device remote VTEP underlay egress resolution across all tenant VRFs sharing the same underlay RIB, and `verify_vxlan_underlay_reachability_with_inner_mtu` memoizes concrete + symbolic underlay verification results across shared VTEP pairs.
- **`Weak`-Interned `SharedRibCache` & `"Base Table ∖ Local Connected"` `SharedFibCache`:** Structurally equivalent VRFs share bit-identical `Arc<[PackedRibEntry]>` and `Arc<VrfFib>` tries. Retaining locally shadowed remote routes inside the shared base slice (overlaid by higher-precedence local Connected routes at lookup/compilation time) allows peer leaf/branch routers to share a single compiled FIB trie.
- **Lazy Per-VRF FIB Compilation:** `Dataplane::from_snapshot_lazy()` wraps per-VRF FIB slots in `OnceLock<Arc<VrfFib>>` (used by default in `PyNetworkSnapshot`, `DifferentialReachabilityQuestion::execute_snapshots`, compat/audit helpers, and the Batfish runner), compiling LPM prefix tries only for VRFs actually queried.
- **`CompactEvpnTables`:** Pool-deduplicates EVPN Type-2/3/5 tables across VTEPs.

---

## 3. Cold Columnar Stores & Zero-Copy Query Results

- **Cold SoA `BmpStore` (`bmp_store.rs`):** Ingests streaming BGP Monitoring Protocol (BMP) `Adj-RIB-In` feeds by keeping winning/multipath `Loc-RIB` entries in hot `RouteArena` slices while paging raw per-peer `Adj-RIB-In` Structure-of-Arrays (SoA) blocks to checksummed binary segments inside `0700`-permissioned directories via safe `BufReader` / LRU page caches (zero `unsafe`, no `mmap`).
- **Segmented `ColumnarTable` (`RoutesQuestion`):** Materializes large route query responses into segmented zero-copy columnar chunks using `Constant` and `RLE` encoding for repetitive columns (node, VRF, protocol, next-hop).

---

## 4. Portable Runtime-Dispatched SIMD (`hier_config_simd`)

A dedicated leaf crate (`crates/hier_config_simd`) isolates `fearless_simd` runtime CPU-feature dispatch (`AVX2`/`SSE4.2` on `x86_64`, `NEON` on `aarch64`, scalar fallback) behind safe APIs so every semantic crate retains `#![forbid(unsafe_code)]`:

- Vectorized whitespace normalization and quote-escape scanning during config preprocessing.
- 8-lane `u32x8` SoA checksumming and filtered scans in `BmpStore`.
- 16-slot `probe_empty_group16_simd` empty-group skipping in `BddArena::mark_reachable_slots` and `rehash_unique_table`.
- 8-lane `mask_ipv4_prefix_lengths_simd` + `PrefixArena::lookup_v4_batch8` in `longest_prefix_match_packed`.
- SIMD-accelerated `HybridBitSet` bitmap operations, 8-wide IPv4/IPv6 ACL evaluation, branchless 8-ary RIB/FDD interval searches, and BGP AS-path/community scans.
