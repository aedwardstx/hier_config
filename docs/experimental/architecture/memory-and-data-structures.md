# Memory & Data-Structure Architecture

This document describes the **shipped memory layout, interning arenas, convergence pipelines, and deduplication structures** across `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, `hier_config_simd`, and `hier_config_py`. All semantic crates enforce `#![forbid(unsafe_code)]` with deterministic `Drop` and zero garbage-collector headroom.

---

## 1. Streaming Ingest, Demand-Driven Lowering & Fleet Interning (`hier_config_ir`, `hier_config_topology`, `hier_config_py`)

- **Single-Scope Heaviest-First Streaming Ingest & Allocator Purge (`load_batch_parallel_inner`):** Batch loaders (`load_files_parallel`, `load_devices_parallel`) sort inputs by descending payload size, dispatch across one persistent `std::thread::scope` pulling from an `AtomicUsize` cursor, stream lowered models through a bounded `sync_channel(2 * workers)` directly into `FleetPolicyStore`, and invoke an audited `mimalloc` collection pass (`mi_collect(true)`) once ingestion completes to return transient parser `Tree` arenas to the OS immediately.
- **`LoweringMode::ActiveOnly` & `dormant_structures`:** By default on batch snapshot loaders (`active_only=True`), codecs trace active attachment roots (interfaces, active routing policies, enabled firewall rules) and keep unreferenced or disabled definitions out of `NeutralConfig`. Provenance records remain in `dormant_structures` (so `unused_structures()` and `defined_structures()` execute in `< 1 ms` without false-positive `UnknownsLedger` noise), and cold `DeviceSource` handles hydrate individual devices transparently on demand (`hydrate_device()`, `bind_and_hydrate()`).
- **`FleetPolicyStore` (`CatalogMap` + `SharedStrSet`):** On `NetworkSnapshot` insertion, identical `NetworkObjectGroup`, `ServiceObjectGroup`, and `ZonePolicyRule` entries are content-addressed and deduplicated in place via `Arc`; templated object dictionaries collapse to Bonsai-style `CatalogMap::Overlay { base, overrides }` cohort sharing, and zone-policy name sets share canonical `SharedStrSet` (`Arc<[Arc<str>]>`) slices while preserving `O(1)` copy-on-write `fork()`.
- **Compact `VlanSet`, Zero-Rules Empty `ResidualConfig` & `StructureRef` Compaction:**
  - `NeutralInterface` (`InterfaceConfig` in `interface.rs`) thin-boxes cold sub-structs (`description`, `bundle_id`, `l2`, `l3`, `security`, `protocols`, `tunnel`, `services` as `Option<Box<...>>`), keeping unconfigured capabilities to a single 8-byte null pointer, while `NeutralInterface.allowed_vlans` and `EffectiveSwitchportSettings.allowed_vlans` use `VlanSet` (storing up to 4 sorted VLAN IDs inline with zero heap allocation and promoting to a fixed `512 B` 4,096-bit bitmap for wide trunks `1..=4094`).
  - `ResidualConfig::empty_for_platform(platform)` attaches a lightweight `DriverRules::default()` driver instead of cloning `~28.5 KiB` of stock platform rules when `retain_residual=False`.
  - `NeutralConfig::strip_structure_ref_line_text()` drops raw CLI `line_text` strings from `structure_references` when `retain_residual=False` while keeping `target` and `context` intact for hygiene queries, and recursive `NeutralConfig::shrink_to_fit()` reclaims excess `Vec` capacity.
- **Compact CSR `Layer2Topology`:** Unique `(node, interface)` endpoints are interned once into a canonically sorted table; broadcast domains and endpoint-to-domain indices live in flat Compressed Sparse Row (`Vec<u32>`) arrays; inter-device L2 edges are stored as compact integer tuples materialized lazily on demand; and `StpTopology` is shared via `Arc<StpTopology>`.
- **`AclStore` (`CanonicalIpv4Acl` / `CanonicalIpv6Acl`):** Identical ACLs across interfaces and devices are interned into content-addressed `Arc<CanonicalAcl>` structures (`32 B` IPv4 / `56 B` IPv6 hot lines + co-located cold metadata for lossless round-tripping). Object-group references compile directly in FDD/BDD space without Cartesian expansion.

---

## 2. Packed Routing, Convergence & FIB Storage (`hier_config_dataplane`)

- **SwissTable `RouteArena` & `O(1)` ID-Stable `fork_from_arc()` (`route_arena.rs`, `lib.rs`):** Snapshot-wide append-only interning arenas (`PrefixArena` with `Arc`-layered `LayeredU64Map` IPv4 index + `lookup_canonical` / `lookup_v4_batch8`, `BgpPathAttrArena` packing standard/large communities into contiguous `u64` slices and AS-paths into `u32` slices, and `NextHopGroupArena` interning device-local ECMP sets) backed by 1-copy safe `SwissTable` probing (`ctrl: Vec<u64>`, `slots: Vec<u32>`) and bounded by `RouteArenaLimits` (`ArenaLimitError`). Converged RIB and BGP tables store flat sorted `Arc<[PackedRibEntry]>` and `Arc<[PackedBgpEntry]>` slices (`<= 12 B/route`). What-if fork APIs (`fork_with_link_down_lazy`, `fork_with_snapshot_link_down_lazy`, `fork_with_snapshot_unicast_lazy`) fork the frozen parent `RouteArena` in `O(1)` via `RouteArena::fork_from_arc` (preserving all parent `PrefixId`/`PathAttrId`/`NextHopGroupId` ordinals immutably), compute the affected dirty routing cone, and reuse outside-cone `PackedVrfRib` (`Arc::ptr_eq`) and `PackedBgpTable` entries verbatim with zero recomputation.
- **Zero-Unpack Multi-Protocol Convergence & Streaming Worker Pools:**
  - OSPF (`8 B` `CompactOspfEntry` with 1-way inline next-hop + 26-bit overflow ECMP index + dirty-prefix bitsets/CSR delta buffers), IS-IS, EIGRP, RIP, unified dual-stack MP-BGP (with `CompiledPolicyStore` zero-unpack `u64` community/AS-path matching and lazy on-demand `bgp_backup_rib`), and `16 B` indexed `PackedVpnTable` EVPN Type-5 converge directly into packed per-device `DirectVrfRib` tables without intermediate heap-allocated `RibRoute` maps.
  - `compute_initial_ribs` streams device RIBs through a single-scope `AtomicUsize` worker pool and bounded `sync_channel(2 * workers)`; `evaluate_bgp_batch` / `converge_bgp_iteration` use worker-sized dynamic `AtomicUsize` work-stealing batches (`(2 * workers).clamp(16, 64)`) to bound live unpacked scratch tables.
  - `EpochConvergenceWorkspace` persists `RouteArena` and `SharedRibCache` across multi-epoch control-plane stages; `RoutePolicy::is_prefix_independent()` enables `(PathAttrId)` export-policy memoization in `compute_peer_export_entries`.
- **Multi-Tenant VRF & VXLAN Underlay Memoization (`evpn.rs`):** `append_evpn_type5_rib_routes` caches per-device remote VTEP underlay egress resolution across all tenant VRFs sharing the same underlay RIB, and `verify_vxlan_underlay_reachability_with_inner_mtu` memoizes concrete + symbolic underlay verification results across shared VTEP pairs.
- **Pod-Normalized `RelativeVrfFib` (`K <= 64` Canonical Slots), CSR `VrfFib` & Zero-Clone Overlay BDD (`fib.rs`):**
  - `SharedRibCache` and `SharedFibCache` share bit-identical `Arc<[PackedRibEntry]>` and `Arc<RelativeVrfFib>` tries across symmetric multi-VRF EVPN Clos pods (`MAX_CANONICAL_DYNAMIC_ACTIONS = 64` canonical forwarding equivalence slots per family, strict fail-closed preconditions on any uplink/session/overlay asymmetry).
  - `VrfFib` stores bound forwarding sets in flat zero-string CSR arrays (`bound_actions: Box<[CompactBoundAction]>`, `bound_offsets: Box<[(u32, u16)]>`) served directly to internal hot paths (`lookup_bound`, `has_ecmp`, symbolic partition compilation) while preserving all public `&[FibAction]` borrowing signatures via lazy `OnceLock` materialization.
  - `compile_trie_bdd_partition_with_overlay` traverses local connected subnets and `/32`/`/128` accept IPs alongside the shared `PrefixTrie` in one recursive walk with zero `PrefixTrie::clone()`.
- **Lazy Per-VRF FIB Compilation & Observability (`lib.rs`, `bmp_store.rs`):** `Dataplane::from_snapshot_lazy()` wraps per-VRF FIB slots in `OnceLock<VrfFib>` (compiling LPM tries only for VRFs actually queried). `DataplaneMemoryStats` exposes `interner_bytes`, `compiled_policy_bytes`, `fork_inherited_prefixes`, `epoch_dirty_recomputations`, `pod_template_fib_hits`, `bdd_seed_bytes`, `fdd_arena_bytes`, and `factored_index_bytes`.
- **`CompactEvpnTables`:** Pool-deduplicates EVPN Type-2/3/5 tables across VTEPs.

---

## 3. Columnar Stores, Server Memory Guards & Zero-Copy Query Results

- **In-Memory SoA `BmpStore` (`bmp_store.rs`):** Ingests streaming BGP Monitoring Protocol (BMP) `Adj-RIB-In` feeds (`BmpFeedIngestor`) purely in safe in-memory Rust (`0` disk writes), keeping winning/multipath `Loc-RIB` entries in `12 B` `PackedBgpEntry` `RouteArena` slices while packing per-peer `Adj-RIB-In` records into sorted in-memory Structure-of-Arrays (`SoA`) segment pages (`12 B/record`) scanned via SIMD (`filter_eq_u32_indices_simd`). Optional cold on-disk `Adj-RIB-In` segment spilling for 100M+ DFZ feeds is tracked in [Scaling to 1,000,000 Devices](../roadmap/million-device-scale.md).
- **Demand-Driven `FleetRoutingSkeleton` & Server Cache Bounds (`hier_config_server`):** Large-fleet HTTP/MCP sessions index lightweight L2/L3/BGP/VXLAN/tunnel routing skeletons (`FleetRoutingSkeleton`) to hydrate only the connected transit cone on reachability queries, stream fleet assertions in 128-device batches, cap derived caches via `BoundedLru` + `Weak<Dataplane>` retention, and expose live memory telemetry and reclamation via `/api/v1/diagnostics/{memory,trim-caches}`.
- **Segmented `ColumnarTable` (`RoutesQuestion`):** Materializes large route query responses into segmented zero-copy columnar chunks using `Constant` and `RLE` encoding for repetitive columns (node, VRF, protocol, next-hop).

---

## 4. Portable Runtime-Dispatched SIMD (`hier_config_simd`)

A dedicated leaf crate (`crates/hier_config_simd`) isolates `fearless_simd` runtime CPU-feature dispatch (`AVX2`/`SSE4.2` on `x86_64`, `NEON` on `aarch64`, scalar fallback) behind safe APIs so every semantic crate retains `#![forbid(unsafe_code)]`:

- Vectorized whitespace normalization and quote-escape scanning during config preprocessing.
- 8-lane `u32x8` SoA checksumming and filtered scans in `BmpStore`.
- 16-slot `probe_empty_group16_simd` empty-group skipping in `BddArena::mark_reachable_slots` and `rehash_unique_table`.
- 8-lane `mask_ipv4_prefix_lengths_simd` + `PrefixArena::lookup_v4_batch8` in `longest_prefix_match_packed`.
- SIMD-accelerated `HybridBitSet` bitmap operations, 8-wide IPv4/IPv6 ACL evaluation, branchless 8-ary RIB/FDD interval searches, and BGP AS-path/community scans.
