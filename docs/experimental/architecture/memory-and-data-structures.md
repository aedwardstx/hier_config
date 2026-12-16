# Memory & Data-Structure Architecture

This document describes the **shipped memory layout, interning arenas, and deduplication structures** across `hier_config_ir`, `hier_config_topology`, `hier_config_dataplane`, `hier_config_questions`, and `hier_config_simd`. All semantic crates enforce `#![forbid(unsafe_code)]` with deterministic `Drop` and zero garbage-collector headroom.

---

## 1. Demand-Driven Policy Lowering & Fleet Interning (`hier_config_ir`, `hier_config_topology`)

- **`LoweringMode::ActiveOnly` & `dormant_structures`:** By default on batch snapshot loaders (`active_only=True`), codecs trace active attachment roots (interfaces, active routing policies, enabled firewall rules) and keep unreferenced or disabled definitions out of `NeutralConfig`. Provenance records remain in `dormant_structures` (so `unused_structures()` and `defined_structures()` execute in `< 1 ms` without false-positive `UnknownsLedger` noise), and cold `DeviceSource` handles hydrate individual devices transparently on demand (`hydrate_device()`, `bind_and_hydrate()`).
- **`FleetPolicyStore`:** On `NetworkSnapshot` insertion, identical `NetworkObjectGroup`, `ServiceObjectGroup`, and `ZonePolicyRule` entries are content-addressed and deduplicated in place via `Arc`, preserving `O(1)` copy-on-write `fork()` semantics while collapsing redundant templated firewall definitions across devices.
- **`AclStore` (`CanonicalIpv4Acl` / `CanonicalIpv6Acl`):** Identical ACLs across interfaces and devices are interned into content-addressed `Arc<CanonicalAcl>` structures (`32 B` IPv4 / `56 B` IPv6 hot lines + co-located cold metadata for lossless round-tripping). Object-group references compile directly in FDD/BDD space without Cartesian expansion.
- **Recursive `NeutralConfig::shrink_to_fit()`:** Reclaims excess `Vec` capacity across interfaces, ACLs, policies, and routing tables immediately after lowering.

---

## 2. Packed Routing, RIB & FIB Storage (`hier_config_dataplane`)

- **`RouteArena` (`route_arena.rs`):** Snapshot-wide append-only interning arenas (`PrefixArena`, `BgpPathAttrArena` packing standard/large communities into contiguous `u64` slices and AS-paths into `u32` slices, and `NextHopGroupArena` interning device-local ECMP sets). Converged RIB and BGP tables store flat sorted `Arc<[PackedRibEntry]>` and `Arc<[PackedBgpEntry]>` slices (`<= 12 B/route`).
- **Zero-Unpack Multi-Protocol Convergence & `DirectVrfRib`:** OSPF (`16 B` `CompactOspfEntry` with 4-way inline ECMP + dirty-prefix bitsets/CSR delta buffers), IS-IS, EIGRP, RIP, BGP (with lazy on-demand `bgp_backup_rib`), and EVPN converge directly into packed per-device `DirectVrfRib` tables without intermediate heap-allocated `RibRoute` maps.
- **`Weak`-Interned `SharedRibCache` & `"Base Table ∖ Local Connected"` `SharedFibCache`:** Structurally equivalent VRFs share bit-identical `Arc<[PackedRibEntry]>` and `Arc<VrfFib>` tries. Retaining locally shadowed remote routes inside the shared base slice (overlaid by higher-precedence local Connected routes at lookup/compilation time) allows peer leaf/branch routers to share a single compiled FIB trie.
- **Lazy Per-VRF FIB Compilation:** `Dataplane::from_snapshot_lazy()` wraps per-VRF FIB slots in `OnceLock<Arc<VrfFib>>`, compiling LPM prefix tries only for VRFs actually queried.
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
- SIMD-accelerated `HybridBitSet` bitmap operations, 8-wide IPv4/IPv6 ACL evaluation, branchless 8-ary RIB/FDD interval searches, and BGP AS-path/community scans.
