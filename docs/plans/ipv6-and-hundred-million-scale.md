# Dual-Stack IPv6 Symbolic Parity & 100M+ Route / ACL Scale Architecture — Planning Doc

> Drafted from the bundled `create-plan/references/plan-template.md` template (neither `docs/plans/template.md` nor `docs/planning/TEMPLATE.md` exists in this repository).

## Status

- **State:** ✅ Shipped
- **Owner:** hier_config maintainers
- **Last updated:** 2026-12-13
- **Workflow:** proactive
- **Jira:** skipped (open-source GitHub repository)
- **Related:** Branch `feat/vendor-neutral-topology` ([PR](https://github.com/aedwardstx/hier_config/pull/new/feat/vendor-neutral-topology)), [symbolic-engine-architecture.md](../ideation/symbolic-engine-architecture.md), `crates/hier_config_batfish_compat/BENCHMARKS.md`

On ship, route durable architecture details to `docs/dev/` and `docs/user/batfish-comparison.md`, register any new user/developer pages in `mkdocs.yml`, and archive this plan to `docs/plans/archived/`.

## Problem Statement

The 3-layer symbolic engine shipped in commit `c4b63e7` (`BddArena` with mark-and-sweep GC, factored `DEC × Policy-AP` propagation, and 7-level `FddArena`) solved unconstrained IPv4 `* -> *` reachability up to 2,500 devices (`371.3 ms` over `14.06M` routes), outperforming Batfish by 50x at 500 devices. Three concrete scaling and parity limits remain before `hier_config` can back an enterprise verification service ingesting live dual-stack BGP Monitoring Protocol (BMP) feeds and fleet-wide firewall/router policies:

1. **IPv4-only fast path in Layer 2 (`DEC × Policy-AP`):** While `BddArena`, `FddArena` (`u128` intervals + `compile_ipv6_acl`), and `VrfFib` (`PrefixTrie::insert_v6`) already support 128-bit IPv6, `DecTable` in `crates/hier_config_dataplane/src/atomic_predicates.rs` computes interval cut points using `u32` (`u64` `hi + 1`), `FactoredReachabilityEngine` compiles only `ipv4_acls`, and `ReachabilityQuestion::execute` routes unconstrained IPv6 (`::/0`) queries through the slower bit-level ROBDD path. Dynamic MP-BGP IPv6 (`ipv6 unicast`) and OSPFv3 route exchange are also unmodeled.
2. **Per-route memory density at 100M–500M+ BMP routes:** At 2,500 devices (`14,063,340` installed routes), `hier_config` consumes `9.46 GiB` RSS (`~722 B/route` all-in). Although 30x smaller than Batfish (`21.5 KiB/route`), `722 B/route` projects to **`~72 GB` at 100M routes** and **`~360 GB` at 500M BMP routes** because `BgpRoute` (`~380 B` with heap `Vec<u32>` AS-paths and `BTreeSet<String>` communities) and `RibRoute` (`~220 B` with `String` interface/VRF names inside `BTreeMap` nodes) duplicate identical prefixes, path attributes, and VRF FIBs across routers, and `AtomBitSet` uses dense `Vec<u64>` words (`188 KB` per bitset at 1.5M full-table DFZ DECs).
3. **Per-device ACL duplication and object-group Cartesian expansion at 100M+ ACL lines:** Every `DeviceSnapshot` owns an unshared `BTreeMap<String, IpAccessList>` (`~152–200 B` per `AclLine`), projecting to **`~35–40 GB` RAM for 200M deployed ACL lines** even when 99% of devices share standardized ACL templates. Furthermore, `expand_object_groups_cow` flattens `src_object_group × dst_object_group × service_object_group` into `Vec<AclLine>`, risking $O(|S| \cdot |D| \cdot |P|)$ memory blowup on large firewall object groups.

All changes must preserve **zero edits to `crates/hier_config_core`**, `#![forbid(unsafe_code)]`, deterministic outputs, and `pydantic` as the sole Python runtime dependency.

## Goals & Non-Goals

- **Goals:**
  - **Dual-stack IPv6 symbolic parity:** Unconstrained IPv6 (`::/0 -> ::/0`) and dual-stack reachability run through `FactoredReachabilityEngine` with zero `u128::MAX` overflow, matching `SymbolicReachabilityEngine` and concrete `TracerouteEngine` dispositions 100%, with 500-device IPv6 `* -> *` completing in `< 35 ms`.
  - **Dynamic IPv6 control-plane parity:** Model MP-BGP IPv6 (`address-family ipv6 unicast`) and OSPFv3 route convergence gated behind `ActiveProtocolFlags` (zero overhead on IPv4-only snapshots).
  - **10x–30x route memory compression (`<= 12 B/route` core table):** Intern prefixes (`PrefixId(u32)`), BGP path attributes (`PathAttrId(u32)` with packed `u64` standard/large communities), and ECMP next-hop groups (`NextHopGroupId(u32)`), and share identical VRF FIBs (`Arc<VrfFib>`) so **100M routes fit in `<= 2.5 GiB` hot RAM** and **500M BMP routes fit in `<= 8 GiB` hot RAM** (with raw per-peer `Adj-RIB-In` paged from cold columnar segments).
  - **Sparse DFZ bitset scaling:** Replace dense `Vec<u64>` in `AtomBitSet` with chunked 16-bit Roaring-style containers (`HybridBitSet`) so sparse leaf DEC sets over 1.5M Internet DFZ intervals occupy `< 256 B` instead of `188 KB`.
  - **`O(unique ACLs)` memory and linear object-group compilation at 100M+ ACL lines:** Intern identical ACLs into `Arc<CanonicalAcl>` on ingest, move cold line remarks/names to a side-table, and compile object-groups directly as `FddId`/`BddId` intersections without Cartesian expansion, holding **200M deployed lines across 5,000 unique templates in `< 250 MiB` RSS**.
  - **Continuous benchmark & memory tracking:** Track bytes/route, bytes/ACL-line, retired instructions, and wall time vs. Batfish in `crates/hier_config_batfish_compat/BENCHMARKS.md`.
- **Non-Goals:**
  - Modifying any file in `crates/hier_config_core/`.
  - Introducing `unsafe` memory-mapped pointer casts (`memmap2` raw slices) or C/C++ compression libraries that violate `#![forbid(unsafe_code)]` or `deny.toml`.
  - Replacing `NeutralConfig`'s public serde JSON schema in breaking ways (interned storage backs `NetworkSnapshot` and `Dataplane` transparently while preserving lossless `NeutralConfig -> Vendor` rendering).

## Options Considered

### Option A — Arena-Interned Columnar Tables + `Arc` Content Deduplication + Safe Paged Cold Segments

- **Sketch:** Keep `hier_config_core` untouched and evolve `hier_config_{ir,topology,dataplane,questions}` internally: (1) extend `DecTable` and `FactoredReachabilityEngine` to dual-stack `u32` + `u128` intervals backed by a pure-Rust Roaring-style `HybridBitSet`; (2) introduce a snapshot-wide `RouteArena` (`PrefixId`, `PathAttrId`, `NextHopGroupId`), flat sorted `PackedRibEntry` / `PackedBgpEntry` slices (`8–12 B/route`), `Arc<VrfFib>` FEC sharing, and safe segmented binary files (`BufReader` / `File::read_exact_at` block cache) for raw per-peer BMP `Adj-RIB-In` history; (3) content-address ACLs into `Arc<CanonicalAcl>` on snapshot insertion and compile object-groups directly into `FddId`/`BddId` without Cartesian flattening.
- **Pros/cons:** Achieves `~12 B/route` (`~6 GB` for 500M routes) and `< 250 MiB` for 200M templated ACL lines in 100% safe Rust (`#![forbid(unsafe_code)]`) with zero new runtime dependencies; preserves `O(1)` `Arc` copy-on-write snapshot forking for multi-branch services. Trade-off: requires maintaining bijective ID lookup tables (`PrefixArena`, `BgpPathAttrArena`) when materializing human-readable `AnswerTable` rows in `RoutesQuestion`.
- **Cost/risk:** Medium effort across 9 bounded S/M phases; low risk because every phase can be differential-tested against existing `SymbolicReachabilityEngine`, `TracerouteEngine`, and `RoutesQuestion` outputs.

### Option B — External Embedded Analytical Database (DuckDB / Arrow-Parquet / RocksDB) for All Route & ACL Tables

- **Sketch:** Offload all RIBs, BGP `Loc-RIB` / `Adj-RIB-In` tables, and ACL lines into an embedded analytical engine (`arrow` + `parquet` + `datafusion` or `duckdb`) and execute LPM lookups, BGP best-path selection, and ACL deduplication as SQL/columnar scans.
- **Pros/cons:** Mature columnar compression and out-of-core spill-to-disk for multi-terabyte historical BMP archives, but pulls in heavy C++ (`duckdb`) or 150+ crate (`datafusion`) dependency trees, balloons Python wheel size (`currently ~4–6 MiB`) by 20–50 MiB, complicates cross-compilation across the 5 release wheel targets, and adds millisecond query-planner overhead to sub-millisecond `traceroute` / `reachability` inner loops.
- **Cost/risk:** High packaging, compile-time, and wheel-size risk; violates minimal-dependency discipline for embedded library callers.

### Option C — Do nothing

- **Sketch:** Retain the current IPv4-only `FactoredReachabilityEngine`, per-device `BTreeMap<IpPrefix, Vec<RibRoute>>` / `BgpRoute` structs (`~722 B/route`), dense `AtomBitSet`, and per-device `IpAccessList` clones with eager object-group expansion.
- **Pros/cons:** Zero engineering cost today, and sufficient for topologies up to ~2,500 devices / ~14M routes on 32 GiB hosts. Fails at 100M–500M BMP routes (`72–360 GB` RAM), hits `8M` BDD limits on unconstrained IPv6 `* -> *` at 500+ devices, and risks OOM on fleet-wide 100M-line ACL corpora or nested 3D object-groups.
- **Cost/risk:** Zero short-term cost; blocks enterprise BMP ingestion and dual-stack parity at scale.

### Recommendation

Adopt **Option A**. BGP routes and enterprise ACLs exhibit massive structural redundancy (millions of route instances share ~1M prefixes and ~500k unique path-attribute vectors; hundreds of millions of ACL lines share a few thousand canonical templates and object-groups). Interning into flat `u32`-indexed Rust arenas with `Arc` FEC/ACL deduplication and Roaring-style `HybridBitSet`s delivers 20x–50x memory compression while keeping `#![forbid(unsafe_code)]`, zero external C/JVM dependencies, compact wheels, and microsecond inner loops.

## Proposed Solution

1. **Dual-Stack `DecTable` & `FactoredReachabilityEngine` (`crates/hier_config_dataplane`):**
   - Replace `DecTable`'s `u32`-only interval vector with dual address-family tables: `DecTableV4` (`Vec<DecIntervalV4 { lo: u32, hi: u32 }>`) and `DecTableV6` (`Vec<DecIntervalV6 { lo: u128, hi: u128 }>`). Build `DecTableV6` from sorted endpoint events `(addr: u128, Kind::{Start, End})` using `checked_add(1)` / `checked_sub(1)` so prefixes ending at `ffff:ffff:...:ffff/128` (`u128::MAX`) never overflow.
   - Extend `FactoredReachabilityEngine` with address-family parameterized execution (`run_v4`, `run_v6`) compiling `ipv6_acls` via `FddArena::compile_ipv6_acl` and resolving `IpAddr::V6` next-hop neighbors.
2. **Dynamic IPv6 Control Plane (`crates/hier_config_ir`, `codecs`, `dataplane`):**
   - Add `ipv6_unicast_enabled` / per-AF neighbor policy bindings on `BgpProcess` and `Ospfv3Process` IR models, lower/emit Cisco IOS/NX-OS, Arista EOS, and Juniper Junos stanzas, and gate IPv6 convergence behind `ActiveProtocolFlags::{BGP_V6, OSPFV3}`.
3. **Roaring-Style `HybridBitSet` (`crates/hier_config_dataplane/src/bitset.rs`):**
   - Partition bit indices into `2^16`-bit chunks (`high_key: u16`), storing each chunk as `Chunk::Array(Vec<u16>)` (`<= 512` entries), `Chunk::Runs(Vec<(u16, u16)>)` (contiguous prefix ranges), or `Chunk::Bitmap(Box<[u64; 1024]>)` (`> 512` scattered bits). Drop-in replacement for `AtomBitSet`.
4. **Inheritable Multi-Branch Route, Path-Attribute & Next-Hop Arenas (`crates/hier_config_dataplane/src/route_arena.rs`):**
   - `RouteArena` is wrapped in `Arc` as an **append-only, copy-on-write inheritable interner pool** so forked branches (`NetworkSnapshot::fork()`) share identical `PrefixId` / `PathAttrId` / `NextHopGroupId` numbering with their parent snapshot without ID remapping during `differentialReachability`.
   - `PrefixArena`: bidirectional `IpPrefix <-> PrefixId(u32)` (`16 B` entry, paid once per unique prefix).
   - `BgpPathAttrArena`: deduplicates `BgpPathAttrs { weight, local_pref, med, origin, as_path: Box<[u32]>, communities: Box<[u64]>, ext_communities: Box<[String]> } -> PathAttrId(u32)`. Standard (`AA:NN`) and 32-bit/large communities pack into `u64` (`0` heap strings for 99.9% of routes).
   - `NextHopGroupArena`: deduplicates sorted ECMP `Box<[CompactNextHop]> -> NextHopGroupId(u32)` using device-local `IfaceOrdinal(u16)` and `NeighborSlot(u16)` + `VrfId(u16)`.
   - `PackedRibEntry` (`12 B`: `prefix: PrefixId`, `nh_group: NextHopGroupId`, `proto_ad_flags: u16`, `metric_or_idx: u16/u32`) and `PackedBgpEntry` (`12 B`: `prefix: PrefixId`, `attr: PathAttrId`, `peer_nh: u32`) stored in sorted `Arc<[PackedRibEntry]>` slices per VRF.
   - `Arc<VrfFib>` Equivalence Caching: encode FIB forwarding actions relative to **device-local `(IfaceOrdinal(u16), NeighborSlot(u16))`** resolved through a compact per-device neighbor table (`Vec<Option<IpAddr>>`), then hash `(relative_rib_hash, local_ips_shape_hash)` so structurally identical leaf/branch routers share one `Arc<VrfFib>` even with distinct `/30` next-hop IPs. Compile FIB tries lazily on first dataplane query for non-transit BMP monitors.
   - Safe Cold BMP `Adj-RIB-In` Store (`bmp_store.rs`): stream per-peer BMP updates, retain winning/multipath `Loc-RIB` in hot RAM, and write compressed/segmented `PackedBgpEntry` pages to disk read on demand via safe `std::fs::File` block reads.
5. **Self-Contained `Arc<CanonicalAcl>` & Non-Expanding Object-Groups (`crates/hier_config_ir`, `dataplane`):**
   - Intern `IpAccessList` / `Ipv6AccessList` into a content-addressed `AclStore` returning **`Arc<CanonicalAcl>`** (`Arc::make_mut` on mutation), keeping `hot_lines: Box<[PackedAclLine]>` (`32 B` V4 / `56 B` V6) and `cold_meta: Box<[AclLineMeta]>` (`name`, `sequence`, object-group refs) **together inside `CanonicalAcl`** so standalone `NeutralDeviceConfig` stays 100% self-contained and lossless for `Vendor -> Neutral -> Vendor` rendering.
   - Replace `expand_object_groups_cow` inside `fdd.rs` and `acl.rs` BDD/FDD compilers with per-device memoized object-group diagrams (`og_net_fdd: FxHashMap<String, FddId>`, `og_svc_fdd: FxHashMap<String, FddId>`), intersecting `src_fdd & dst_fdd & svc_fdd` in $O(|S| + |D| + |P|)$.

## Visual Overview

```mermaid
flowchart LR
    subgraph Before["Before (~722 B/route, ~200 B/ACL line per device)"]
        B_DEV["Per-Device Snapshot<br/>Cloned IpAccessList + String names"] --> B_OG["Cartesian Object-Group<br/>Expansion O(S x D x P)"]
        B_RIB["Per-VRF BTreeMap&lt;IpPrefix, Vec&lt;RibRoute&gt;&gt;<br/>+ Heap String Iface/Communities"] --> B_FIB["Duplicated VrfFib<br/>per Device/VRF"]
        B_FIB --> B_DEC["IPv4-Only DecTable (u32)<br/>+ Dense Vec&lt;u64&gt; BitSet"]
    end

    subgraph After["After (8-12 B/route, O(unique ACLs), Dual-Stack IPv4/IPv6)"]
        A_ACL["Snapshot AclStore<br/>Arc&lt;CanonicalAcl&gt; + Cold Metadata"] --> A_OG["Memoized Object-Group FDD/BDD<br/>Linear O(S + D + P) Intersection"]
        A_BMP["BMP / Control Plane"] --> A_ARENA["Global PrefixArena + BgpPathAttrArena<br/>+ NextHopGroupArena (u32 IDs)"]
        A_ARENA --> A_RIB["Flat Sorted PackedRibEntry (12 B)<br/>+ Cold Segmented Adj-RIB-In"]
        A_RIB --> A_FEC["Content-Shared Arc&lt;VrfFib&gt;<br/>(Lazy Cone-of-Influence)"]
        A_FEC --> A_DEC["Dual-Stack V4/V6 DecTable<br/>+ Roaring HybridBitSet"]
        A_OG --> A_DEC
    end
```

## Phased Implementation Plan

### Milestone A — Dual-Stack IPv6 Symbolic & Control-Plane Parity

- **Exit check:** `cargo test --locked --package hier_config_dataplane --package hier_config_questions`

#### Phase 1 — Overflow-Safe 128-Bit `DecTable` & Dual-Stack `FactoredReachabilityEngine` (M)

- **Scope:** Extend Layer 2 (`DEC × Policy-AP`) to IPv6 (`u128`) without overflow at `u128::MAX`, including IPv6 ACL compilation and IPv6 L3 neighbor resolution.
- **Target files:** `crates/hier_config_dataplane/src/atomic_predicates.rs`, `crates/hier_config_dataplane/tests/fdd_and_atomic_predicates.rs`
- **Actions:** Split `DecTable` into `DecTableV4` (`u32`) and `DecTableV6` (`u128` inclusive `[lo..=hi]` built from sorted boundary events using `checked_add(1)`). Add `reachability_v6` on `FactoredReachabilityEngine` compiling `dev.model.ipv6_acls` via `FddArena::compile_ipv6_acl`, evaluating `ingress_ipv6_acl` / `egress_ipv6_acl`, and matching `IpAddr::V6` peer interface addresses.
- **Acceptance criteria:** New `proptest` and topology tests including `::/0`, `ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128`, and `/64` subnets prove 100% disposition and witness agreement between `FactoredReachabilityEngine`, `SymbolicReachabilityEngine`, and `TracerouteEngine` via `cargo test --locked --package hier_config_dataplane --test fdd_and_atomic_predicates`.
- **Feature flag:** none
- **Risks & mitigations:** Off-by-one split at `u128::MAX` -> test explicit `/0`, `/127`, and `/128` prefixes at both `::` and `ffff:...`.

#### Phase 2 — Dual-Stack `HeaderConstraint` FDD Encoding & `ReachabilityQuestion` Dispatch (S)

- **Scope:** Route unconstrained IPv6 (`IpVersion::V6`) and unconstrained dual-stack (`IpVersion == None`) reachability queries through `FactoredReachabilityEngine`.
- **Target files:** `crates/hier_config_questions/src/questions.rs`, `crates/hier_config_questions/tests/questions_and_assertions.rs`
- **Actions:** Add `HeaderConstraint::encode_ipv6_fdd(&self, arena: &mut FddArena) -> Option<FddId>`, dispatch `IpVersion::V6` directly to `reachability_v6`, and for unconstrained `ip_version: None` run `reachability_v4` + `reachability_v6` and merge witness rows deterministically.
- **Acceptance criteria:** `ReachabilityQuestion` on a 500-device dual-stack topology completes unconstrained IPv6 `* -> *` in `< 35 ms` with zero `BddLimitError`; `cargo test --locked --package hier_config_questions` passes.
- **Feature flag:** none
- **Risks & mitigations:** Duplicate disposition rows when merging V4 and V6 passes -> deduplicate witness map per `(start_location, disposition)` preferring deterministic V4-then-V6 ordering matching `HeaderSpace::sat_flow`.

#### Phase 3 — Dynamic MP-BGP IPv6 (`ipv6 unicast`) & OSPFv3 Control-Plane Convergence (M)

- **Scope:** Model dynamic IPv6 route exchange for MP-BGP (`address-family ipv6 unicast`) and OSPFv3 across Tier-1 codecs (`CISCO_IOS`, `CISCO_NXOS`, `ARISTA_EOS`, `JUNIPER_JUNOS`).
- **Target files:** `crates/hier_config_ir/src/schema.rs`, `crates/hier_config_codecs/src/platforms/{cisco_ios,cisco_nxos,arista_eos,juniper_junos}.rs`, `crates/hier_config_dataplane/src/control_plane.rs`
- **Actions:** Add IPv6 BGP peer activation/route-policy bindings and OSPFv3 interface/area structures in IR, lower/render vendor syntax losslessly, and add `ActiveProtocolFlags::{BGP_V6, OSPFV3}` passes in `converge_control_plane` installing `IpPrefix::V6` routes into `VrfRib`.
- **Acceptance criteria:** Multi-router OSPFv3 + MP-BGPv6 integration tests converge and pass end-to-end `ReachabilityQuestion` and lossless round-trip checks; IPv4-only convergence latency on `/tmp/scale_500` stays within 2% of baseline (`cargo test --locked --package hier_config_codecs --package hier_config_dataplane`).
- **Feature flag:** none
- **Risks & mitigations:** Link-local (`fe80::/10`) next-hop resolution ambiguity -> bind OSPFv3/MP-BGP link-local next-hops to `RibNextHop::InterfaceAndIp { interface, address }`.

### Milestone B — Compact Bitsets & 100M–500M+ Route / BMP Storage Engine

- **Exit check:** `cargo test --locked --package hier_config_dataplane --all-targets`

#### Phase 4 — Chunked Roaring-Style `HybridBitSet` for Million-Prefix DFZ DECs (S/M)

- **Scope:** Replace dense `Vec<u64>` bitsets in `atomic_predicates.rs` with 16-bit chunked containers (`Array` / `Runs` / `Bitmap`).
- **Target files:** `crates/hier_config_dataplane/src/bitset.rs`, `crates/hier_config_dataplane/src/atomic_predicates.rs`, `crates/hier_config_dataplane/src/lib.rs`
- **Actions:** Implement `HybridBitSet` supporting `and`, `or`, `diff`, `union_with`, `is_empty`, `count_ones`, and `iter_ones` over sorted `(chunk_id: u16, Container)` blocks with automatic container promotion/demotion; alias or replace `AtomBitSet`.
- **Acceptance criteria:** `proptest` equivalence against dense `Vec<u64>` passes 100%, and a sparse 12-bit set over a `1,500,000`-DEC space allocates `< 256 bytes` (`cargo test --locked --package hier_config_dataplane`).
- **Feature flag:** none
- **Risks & mitigations:** Small-fabric overhead when `num_decs < 4,096` -> single-chunk fast path keeps 50–500 device fabrics at or below current `17.1 ms` latency.

#### Phase 5 — Inheritable Multi-Branch `PrefixArena`, `BgpPathAttrArena` & `NextHopGroupArena` (`8–12 B/route`) (M)

- **Scope:** Compress converged RIBs and BGP `Loc-RIB` / multipath tables from `~220–380 B/route` to `8–12 B/route` via append-only `Arc`-inheritable interned `u32` IDs and flat sorted slices.
- **Target files:** `crates/hier_config_dataplane/src/route_arena.rs`, `crates/hier_config_dataplane/src/rib.rs`, `crates/hier_config_dataplane/src/control_plane.rs`
- **Actions:** Implement an append-only `Arc`-shared `RouteArena` (`PrefixArena`, `BgpPathAttrArena` packing standard `AA:NN` and 32-bit communities into `u64`, and `NextHopGroupArena` interning device-local `(IfaceOrdinal(u16), NeighborSlot(u16))` ECMP sets) inheritable across `fork()`. Back `VrfRib` and `Dataplane` BGP tables with sorted `Arc<[PackedRibEntry]>` (`12 B`) and `Arc<[PackedBgpEntry]>` (`12 B`), reconstructing `RibRoute` / `BgpRoute` views on demand for callers.
- **Acceptance criteria:** `std::mem::size_of::<PackedRibEntry>() <= 12` and `std::mem::size_of::<PackedBgpEntry>() <= 12` static assertions pass; forked branches preserve parent `PrefixId`/`PathAttrId` identity; `/tmp/scale_2500` (`14.06M` routes) Max RSS drops by `>= 3x` (from `9.46 GiB` to `<= 3.0 GiB`) with identical route counts (`cargo test --locked --package hier_config_dataplane --package hier_config_questions`).
- **Feature flag:** none
- **Risks & mitigations:** Non-standard string extended communities (`rt:65000:100`) -> intern rare extended/large string communities into a secondary `ExtCommunityId(u32)` table so common standard communities remain zero-heap `u64`s.

#### Phase 6 — Relative-Slot Forwarding Equivalence Class (`Arc<VrfFib>`) Sharing & Lazy FIB Compilation (M)

- **Scope:** Deduplicate structurally identical VRF FIB tries across leaf/branch devices (even when concrete `/30` next-hop IPs differ) and avoid eager FIB construction for non-transit BMP route-reflector VRFs.
- **Target files:** `crates/hier_config_dataplane/src/fib.rs`, `crates/hier_config_dataplane/src/lib.rs`
- **Actions:** Encode `VrfFib` forwarding actions using device-local `(IfaceOrdinal(u16), NeighborSlot(u16))` resolved via a compact per-device neighbor table, compute a deterministic 128-bit hash over the relative FIB structure to share `Arc<VrfFib>` across equivalent leaf/branch VRFs, and wrap per-VRF FIB slots in `OnceLock<Arc<VrfFib>>` for lazy compilation on non-transit monitors.
- **Acceptance criteria:** Structurally identical leaf/branch routers with distinct `/30` uplink IPs share a single `Arc<VrfFib>` trie (`Arc::strong_count > 1`), and `cargo test --locked --package hier_config_dataplane` passes with zero regressions.
- **Feature flag:** none
- **Risks & mitigations:** Connected local `/30` / `/32` interface routes differing per leaf -> overlay per-device local `/32` accepted IPs and connected subnets cleanly on top of the shared `Arc<VrfFib>` base trie (or hash the non-local base trie separately), keeping lookup $O(\text{bits})$.

#### Phase 7 — Streaming BMP `Adj-RIB-In` Ingestion & Safe Segmented Cold Store (M)

- **Scope:** Support ingesting 100M–500M+ BMP `Adj-RIB-In` routes by keeping only winning/multipath `Loc-RIB` entries in hot RAM and paging raw per-peer `Adj-RIB-In` blocks from safe disk segments.
- **Target files:** `crates/hier_config_dataplane/src/bmp_store.rs`, `crates/hier_config_questions/src/questions.rs`
- **Actions:** Build a streaming `BmpFeedIngestor` that interns prefixes/attributes into `RouteArena`, computes incremental per-prefix best-path into hot `PackedBgpEntry` slices, and writes raw per-peer `Adj-RIB-In` chunks tochecksummed binary segment files read via safe `BufReader` / bounded LRU page cache (zero `unsafe`, no `mmap`).
- **Acceptance criteria:** Ingesting a synthetic 100M-route BMP stream (`100` peers × `1M` DFZ prefixes) completes within `< 2.5 GiB` hot RSS while supporting exact per-peer `Adj-RIB-In` lookups and BMP-vs-modeled `Loc-RIB` oracle diffs (`cargo test --locked --package hier_config_dataplane --test bmp_scale_store`).
- **Feature flag:** none
- **Risks & mitigations:** Temp disk cleanup on drop -> bind cold segment files to an RAII temporary directory/handle cleaned deterministically on `Drop`.

### Milestone C — Content-Addressed & Non-Expanding ACL Engine (100M+ Lines)

- **Exit check:** `cargo test --locked --package hier_config_ir --package hier_config_dataplane --package hier_config_questions`

#### Phase 8 — Self-Contained `Arc<CanonicalAcl>` Dedup & Linear Object-Group Compilation (M)

- **Scope:** Compress 100M+ fleet-wide ACL lines to `O(unique ACL templates)` in RAM while keeping `NeutralDeviceConfig` 100% self-contained for lossless round-tripping, and eliminate Cartesian `Src × Dst × Service` object-group flattening.
- **Target files:** `crates/hier_config_ir/src/schema.rs`, `crates/hier_config_topology/src/lib.rs`, `crates/hier_config_dataplane/src/{acl,fdd,atomic_predicates}.rs`
- **Actions:**
  1. Intern ACLs on `NetworkSnapshot` insertion into a content-addressed `AclStore` returning `Arc<CanonicalAcl>` (`Arc::make_mut` on edit), keeping `hot_lines: Box<[PackedAclLine]>` (`32 B` IPv4 / `56 B` IPv6) and `cold_meta: Box<[AclLineMeta]>` (`Option<Box<str>>` term name, sequence, object-group refs) **together inside `CanonicalAcl`** so standalone `NeutralDeviceConfig` rendering stays 100% lossless.
  2. In `FddArena` and `BddArena` ACL compilers, precompile each referenced `NetworkObjectGroup` and `ServiceObjectGroup` once per device/hash into a cached `FddId` / `BddId` and intersect `src_og & dst_og & svc_og` directly in $O(|S| + |D| + |P|)$ without calling `expand_object_groups_cow`.
- **Acceptance criteria:** Loading 50,000 device interfaces referencing 5,000-line templated ACLs (**250M deployed ACL lines** across 100 templates) consumes `< 150 MiB` RSS, standalone `NeutralDeviceConfig` round-trip preserves exact term names/sequences, and an ACL rule referencing `1,000 × 1,000 × 100` object-group entries (`100M` virtual combinations) compiles in `< 10 ms` with 100% concrete `test_filter` equivalence.
- **Feature flag:** none
- **Risks & mitigations:** Preserving exact line index reporting in `FilterLineReachabilityQuestion` when object-groups are not flattened -> unexpanded `AclLine`s already map 1:1 to source config ACL line indices, making line-shadowing reporting *more* accurate than expanded lines!

### Milestone D — Scale Benchmarks, PyO3 Bindings & Cleanup

- **Exit check:** `uv run --no-sync ./scripts/build.py lint-and-test && uv run --no-sync mkdocs build --strict`

#### Phase 9 — 100M-Scale Benchmark Modes, Thin PyO3 Veneer & Documentation Cleanup (S/M)

- **Scope:** Expose BMP/scale memory diagnostics through `hier_config.experimental`, add reproducible 100M-route and 100M-ACL-line benchmark modes, and update `BENCHMARKS.md`, `batfish-comparison.md`, and `CHANGELOG.md`.
- **Target files:** `crates/hier_config_batfish_compat/examples/bench_diverse_scale.rs`, `crates/hier_config_batfish_compat/BENCHMARKS.md`, `crates/hier_config_py/src/`, `docs/user/batfish-comparison.md`, `CHANGELOG.md`
- **Actions:** Add `--bmp-scale` and `--acl-scale` subcommands to `bench_diverse_scale`, expose `Dataplane.memory_stats()` and streaming BMP ingestion in `hier_config.experimental`, regenerate `hier_config/_hier_config_rust.pyi` via `uv run --no-sync ./scripts/build.py generate-stubs`, record before/after RSS and instruction counts in `BENCHMARKS.md`, and remove dead legacy helpers superseded by `RouteArena` / `HybridBitSet`.
- **Acceptance criteria:** `cargo fmt --check`, `cargo clippy --locked --all-targets --all-features -- -D warnings`, `uv run --no-sync ./scripts/build.py lint-and-test`, `uv run --no-sync mkdocs build --strict`, and empty `git diff --stat 56dd2ef0..HEAD -- crates/hier_config_core`.
- **Feature flag:** none
- **Risks & mitigations:** CI runner RAM limits (7 GiB on standard GitHub Actions runners) -> keep default `cargo test` synthetic scale assertions at `5M` routes / `50M` templated ACL lines (`< 250 MiB`), with `100M–500M` stress modes gated behind `#[ignore]` / `bench_diverse_scale` CLI flags.

## Testing Strategy

- **Differential & property-based tests (`proptest`):**
  - `HybridBitSet` vs. dense `Vec<u64>` boolean laws (`and`, `or`, `diff`, `iter_ones`).
  - Dual-stack IPv6 `FactoredReachabilityEngine` vs. `SymbolicReachabilityEngine` vs. concrete `TracerouteEngine` across edge-case `::/0`, `fe80::/10`, and `ffff:.../128` prefixes.
  - Non-expanding object-group FDD/BDD compilation vs. concrete `test_filter_with_config` over nested and cyclic object-groups.
  - `RouteArena` packed RIB/BGP round-trip equivalence against `RoutesQuestion` output across all 45 upstream Batfish parity scenarios.
- **Scale & memory density regression gates:**
  - Static compile-time `size_of` assertions on `PackedRibEntry` (`<= 12 B`), `PackedBgpEntry` (`<= 12 B`), `TrieNode` (`12 B`), `BddNode` (`16 B`), and `PackedAclLine` (`<= 32 B` V4 / `<= 56 B` V6).
  - `/usr/bin/time -l` benchmark verification recorded in `crates/hier_config_batfish_compat/BENCHMARKS.md`.
- **Workspace quality commands:**
  - `cargo fmt --check`
  - `cargo clippy --locked --all-targets --all-features -- -D warnings`
  - `cargo test --locked --workspace --all-features`
  - `uv run --no-sync ./scripts/build.py lint-and-test`
  - `uv run --no-sync mkdocs build --strict`
  - `git diff --stat 56dd2ef0..HEAD -- crates/hier_config_core` (must be empty)
- **UI / browser E2E checks:** `n/a — hier_config is an embedded Rust/Python library with no web UI.`

## Observability

`n/a for live daemon telemetry/alerts — hier_config executes as an in-process Rust and Python library.` Instead, Phase 9 exposes deterministic `DataplaneMemoryStats` (`unique_prefixes`, `unique_path_attrs`, `total_rib_routes`, `total_bmp_routes`, `unique_vrf_fibs`, `unique_canonical_acls`, `total_deployed_acl_lines`, `arena_bytes`, `cold_bmp_bytes`) serializable to JSON and `AnswerTable` so CI pipelines and future `hier_config_server` wrappers can log and alert on deduplication ratios and memory budgets.

## Security Considerations

Per the shared baseline `security.instructions.md` (installed in `.github/instructions/` by `standardize-repo`).

- **PCI scope:** **adjacent** (flagged) for the cardholder data environment (CDE) — `hier_config` processes no cardholder data, but enterprise operators feed CDE router/firewall configurations, ACLs, and BMP feeds into `hier_config` to prove segmentation invariants.
- **Security implications:**
  - **Algorithmic complexity & OOM DoS on untrusted inputs:** Adversarial or misconfigured BMP feeds (hundreds of millions of churned attributes), deeply nested/cyclic object-groups, or `u128::MAX` boundary prefixes could trigger integer overflow, hash-flooding, or memory exhaustion.
  - **Cold segment file safety:** Paging raw BMP `Adj-RIB-In` blocks to temporary disk files could expose routing table metadata to other local users if created with permissive file modes or predictable `/tmp` paths.
- **Controls/review:**
  - Enforce `#![forbid(unsafe_code)]` across all pure-Rust crates (no `unsafe` `mmap`); use checked 128-bit boundary arithmetic (`checked_add` / endpoint tags) in `DecTableV6`.
  - Detect and break cyclic object-group references via visited-set recursion guards during direct FDD/BDD object-group compilation, and enforce configurable `max_bmp_routes` / `max_cold_segment_bytes` budgets.
  - Create cold BMP segment files exclusively inside `0700`-permissioned private temporary directories (or caller-supplied confined directories rejecting `..` and symlinks) with deterministic RAII cleanup on `Drop`.
  - Keep all unit/integration fixtures on RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`) documentation prefixes with zero company-sensitive identifiers or real credentials.

## Open Questions

Resolve each into a decision or follow-up issue before ✅ Shipped.

- [ ] Should Phase 3 include RFC 5549 (IPv4 NLRI with IPv6 BGP next-hops / BGP unnumbered) alongside standard MP-BGP `ipv6 unicast`, or defer RFC 5549 to a follow-up wave?
- [ ] For Phase 7's cold BMP `Adj-RIB-In` store, is the zero-dependency safe segmented binary reader sufficient for initial deployment, or should an optional `parquet` Cargo feature be added for direct external analytics access?

## Cross-references

- [Multi-Branch Symbolic Engine Architecture](../ideation/symbolic-engine-architecture.md) — shipped 3-layer `BddArena` + `DEC × Policy-AP` + `FddArena` design
- [Scaling to 1,000,000 Devices](../ideation/million-device-scale.md) — Cone-of-Influence hydration and distributed shard ideation
- [Query Engine, Atomic Predicates & Fleet Symmetry](../ideation/query-engine-and-symmetry.md) — Roaring bitmap atomic predicates and template symmetry notes
- [Comparing `hier_config` v4 to Batfish](../user/batfish-comparison.md) — capability and scaling comparison
- Benchmarks & target modules: `crates/hier_config_batfish_compat/BENCHMARKS.md`, `crates/hier_config_dataplane/src/atomic_predicates.rs`, `crates/hier_config_dataplane/src/fdd.rs`, `crates/hier_config_dataplane/src/rib.rs`, `crates/hier_config_dataplane/src/fib.rs`, `crates/hier_config_dataplane/src/control_plane.rs`, `crates/hier_config_ir/src/schema.rs`
