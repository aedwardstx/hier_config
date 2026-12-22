# 3-Layer Symbolic Dataplane Engine

This document describes the three-layer symbolic packet-space architecture implemented in `crates/hier_config_dataplane` for unconstrained all-pairs reachability (`* -> *`), ACL shadowing analysis, differential reachability, ECMP-safe bidirectional stateful return verification, and symbolic BGP route-policy verification (`minesweeper`).

---

## 1. Architecture Overview

A bit-level Reduced Ordered Binary Decision Diagram (ROBDD) over a 336+ bit IPv4/IPv6 header works well for single-ACL analysis, NAT/firewall transforms, and destination-constrained queries, while evaluating unconstrained `* -> *` FIB unions across hundreds or thousands of devices benefits from factoring routing (`dst_ip`) from policy predicates. `hier_config_dataplane` unifies all three layers under a shared **`SymbolicHeaderSchema`**:

```mermaid
flowchart TD
    SCHEMA["SymbolicHeaderSchema<br/>Fixed Core 5-Tuple (0..321) + Built-in (Dscp, Ttl, Tracked)<br/>+ Dynamic Extension Slots (SgtGbpTag, EtherType, MssSegment, OtFuncCode)"]
    Q["ReachabilityQuestion / DifferentialReachabilityQuestion / Studio UI & MCP"]
    SCHEMA --> P1
    SCHEMA --> P3
    Q -->|"Translation-Free Multi-Origin / Diff (* -> *)"| P2["Layer 2: Cached FactoredSnapshotIndex (DEC x Policy-AP)<br/>FIB-Only DecTable + atom_dst_mask + 16k Atom Cap + Inline64 HybridBitSet"]
    Q -->|"NAT44/66/64 / PBR / Zones / Bidir Return / ApLimitError Fallback"| P1["Layer 1: 12-Byte Complement-Edge ROBDD + Immutable Arc&lt;BddSeed&gt;<br/>(bdd.rs + header_space.rs + symbolic.rs)"]
    P2 --> DEC["DecTableV4 / DecTableV6<br/>(Purely FIB-driven elementary intervals)"]
    P2 --> AP["PolicyApBasis + BranchPredicateOverlay<br/>(Disjoint policy atoms, O(delta) fork splits)"]
    AP --> P3["Layer 3: Packed Complement-Edge FddArena<br/>(12B FddNode + Edge32/Edge128 Pools + SwissTable + 11+ Levels)"]
```

---

## 2. Unified `SymbolicHeaderSchema` (`header_space.rs`, `fdd.rs`)

Both Layer 1 (`HeaderSpace` / `BddArena`) and Layer 3 (`FddArena`) share a single `FieldDescriptor` registry (`SymbolicHeaderSchema`):

- **Fixed Core 5-Tuple (`0..321`):** `ip_version (0)` → `dst_ip (1..=128)` → `ip_protocol (129..=136)` → `dst_port (137..=152)` → `src_ip (153..=280)` → `src_port (281..=296)` → `icmp_type (297..=304)` → `icmp_code (305..=312)` → `tcp_flags (313..=320)`. Placing `dst_ip` contiguously right below `ip_version` ensures FIB LPM partitioning and SNAT existential quantification over `src_ip` never split destination prefix sub-DAGs.
- **Built-in Metadata Extensions (`321..336`, FDD levels `8..=10`):** `dscp (321..=326, 6b)` → `ttl (327..=334, 8b)` → `tracked (335, 1b)`.
- **Dynamic Extension Slots (`register_extension_field(name, bit_width)`):** Registers additional protocol/micro-segmentation dimensions (such as 16-bit `SgtGbpTag`, `MssSegment`, `EtherType`, or 8-bit `OtFuncCode`) with automatic contiguous BDD variable allocation (`336+`) and FDD level assignment (`11+`), preserving exact `FddArena::to_bdd` and `eval_with_extensions` parity.

---

## 3. Layer 1: 12-Byte Complement-Edge ROBDD & `Arc<BddSeed>` (`bdd.rs`, `header_space.rs`, `nat_pbr.rs`, `symbolic.rs`)

- **12-byte packed `BddNode`:** `{ var: u16, mark_gen: u16, low: BddId, high: BddId }` backed by a SIMD-probed `SwissTable` unique table (`ctrl: Vec<u64>`, `slots: Vec<u32>`) — fitting 5+ nodes per 64-byte cache line with zero pointer chasing.
- **1-bit complement edges & `ite` standard-triple normalization:** Bit 0 of `BddId` encodes logical negation (`id ^ 1`), making `not()` $O(1)$ with zero allocation and canonicalizing `ite` complement triples for higher apply-cache hit rates.
- **Persistent bounded `quant_cache` & single-pass `replace_contiguous_prefix`:** Eliminates per-call `FxHashMap` allocations in `restrict` / `exists_range` / `exists`, and fuses SNAT/DNAT/LB/DSCP prefix rewrites into a single memoized pass.
- **Immutable `Arc<BddSeed>` across worker threads:** Precompiles shared `RelativeVrfFib` partitions, interface ACLs, and `ZonePolicy` BDDs once into a read-only `BddSeed` (`nodes: Box<[BddNode]>`). Worker `BddArena::with_seed` stores mutable worker nodes in a separate `local_nodes` slice (`slot >= seed_len`), guaranteeing at compile time that worker GC (`collect_garbage_since`) never mutates shared seed metadata.
- **Zero-allocation `DataplaneInterner` ordinals:** Hot propagation loops use `Copy` `(NodeId, GlobalVrfId, GlobalIfaceId)` `u32` keys, `O(1)` indexed `tunnel_edges` / `fail_edges`, and memoized EVPN underlay probes.
- **Symbolic NAT44/NAT66/NAT64/NAT46, DSCP Remarking & Post-Transform `VrfSummary` Memoization:**
  - `symbolic_rewrite_nat64` / `symbolic_preimage_nat64` (and `nat46`) shift the embedded 32-bit IPv4 suffix (`97..=128` ↔ `1..=32`) in $O(|\text{BDD}|)$ while preserving variable order, flipping `VAR_IP_VERSION`, and translating `ICMPv6 (58)` ↔ `ICMPv4 (1)`.
  - `symbolic_remark_dscp` / `symbolic_preimage_dscp` perform fused DSCP rewrites on `VAR_DSCP_BASE`.
  - Post-transform `VrfSummary` entries are keyed on `(GlobalVrfId, ingress_scope, post_transform_flows)` so subgraphs at and downstream of NAT/firewall hops remain memoizable.
- **Disjoint Header-Cube Summarization (`summarize_header_space`) & `FlowWitness`:** Extracts up to `max_cubes` disjoint IPv4/IPv6 CIDR + protocol + port-range + DSCP/TTL header cubes and `FlowWitness { flow, meta }` witnesses replayed via `TracerouteEngine::trace_with_meta`.

---

## 4. Layer 2: Cached `FactoredSnapshotIndex` (`atomic_predicates.rs`, `bitset.rs`)

Routing tables depend only on `dst_ip`, while stateless ACLs depend on header predicates. `Dataplane` lazily caches a `OnceLock<Result<Arc<FactoredSnapshotIndex>, ApLimitError>>` separating the two dimensions with `Inline64` / `Single` / `Multi` **`HybridBitSet`** containers (zero heap allocations for $\le 64$ atoms or single-chunk bitsets):

1. **FIB-Only `DecTableV4` / `DecTableV6`:** Splits IPv4/IPv6 destination space strictly at FIB prefix boundaries (never fragmented by ACL blacklists), constructing range bitsets in $O(1)$ via `HybridBitSet::from_range`.
2. **Precomputed `atom_dst_mask` & `MAX_POLICY_ATOMS = 16_384` Cap:** `PolicyApBasis::try_build` deduplicates ACLs by structural hash, compiles non-Cartesian object-group ACLs via `FddArena`, and precomputes `atom_dst_mask: Vec<HybridBitSet>` so compatible-DEC witness extraction and empty cross-product pruning run in $O(1)$ with zero `FddArena::clone()`. Snapshots exceeding `16_384` policy atoms or containing active NAT/PBR/zone policies automatically fall back to Layer 1 (`SymbolicReachabilityEngine`).
3. **Immutable-Base `BranchPredicateOverlay`:** Wraps an immutable `Arc<PolicyApBasis>` on forked snapshots and splits only base atoms intersected by modified ACLs in $O(\Delta)$ time and memory.
4. **Multi-Origin & Symbolic Cube Dispatch:** `FactoredReachabilityEngine::reachability_many` preserves `(DecBitSet, AtomBitSet)` cubes across multi-origin `ReachabilityQuestion`, `DifferentialReachabilityQuestion`, and Reachability Studio matrix queries.

---

## 5. Layer 3: Packed Complement-Edge `FddArena` (`fdd.rs`)

- **12-byte `FddNode` over flat `IntervalEdge32` (12B) / `IntervalEdge128` (36B, `align(4)`) pools:** Indexed by a `SwissTable` unique table storing only `u32` node indices (single copy per edge slice, zero recursive `.edges.clone()` allocations).
- **1-bit complement `FddId` & gap-free total-partition builder:** `not(id)` is $O(1)$ (`id.0 ^ 1`), `or(a, b) = !and(!a, !b)`, and `mk_from_positive_intervals` guarantees gap-free total partitions (`[0..=max_val]`) by construction across all 11 standard levels (`IpVersion..=Tracked`) plus any dynamic `SymbolicHeaderSchema` extension levels.
- **Bounded Budgets & Non-Cartesian Object Groups:** Enforces `DEFAULT_MAX_FDD_NODES` (`FddLimitError`), bounded direct-mapped `and_cache`, iterative mark-and-sweep `collect_garbage`, and $O(|S| + |D| + |P|)$ IPv4/IPv6 + FQDN object-group compilation (`compile_{ipv4,ipv6}_acl*_with_config`).

---

## 6. Pure-Rust Symbolic Route-Policy Verification (`minesweeper/`)

`crates/hier_config_dataplane/src/minesweeper/` implements exact, deterministic symbolic BGP route-policy verification (`search_route_policy*`, `search_route_policy_all`, `compare_route_policies*`, `compare_peer_group_policies*`, `compare_neighbor_policies*`) in 100% safe Rust (`#![forbid(unsafe_code)]`) with zero external Z3/SMT dependencies:

- **Single Concrete Evaluator (`hier_config_ir::routing`):** Both concrete simulation (`control_plane.rs`, `TestRoutePoliciesQuestion`, `TransferBddValidationQuestion`) and Minesweeper witness verification share `evaluate_route_policy_with_env` / `evaluate_policy_chain_with_env`, covering IPv4 + IPv6 ACLs, negated policy references (`!callee`), Junos boolean subroutine expressions (`expr:...` with `&&`, `||`, `!`, `(...)`), non-terminating `Deny` / `TermFlow::NextPolicy`, all metadata/metric/RIB-condition predicates, RFC 1997 well-known community aliases, extended communities (`rt:`/`soo:`/`target:`/`origin:`), and RFC 8092 Large Communities.
- **2D `(AddrInterval × LenMask)` Prefix & Next-Hop Basis (`prefix_basis.rs`):** Extracts cut points from IPv4/IPv6 prefix-lists, IPv4/IPv6 ACLs, and constraints; iterates only realized prefix-length intervals instead of all 129 IPv6 lengths; deduplicates equivalence classes via zero-alloc `HybridBitSet` signatures; auto-detects dual-stack IPv4/IPv6 scope; and encodes `PrefixClassId` and `NextHopAtom` logarithmically in `BddArena`.
- **Unlimited `BddArena` Community Register File (`communities.rs`):** Partitions standard, extended, well-known, and 3-tuple RFC 8092 Large Communities (plus bounded NFA/DFA community-regex witnesses, `MAX_COMM_DFA_STATES = 1_024`) into minimal disjoint `CommunityAtom`s (`MAX_COMMUNITY_ATOMS = 1_024`) tracked as `SymbolicCommState { slots: Box<[BddId]> }` with $O(K)$ `add`/`delete`/`clear`/`set`, `CommunityList` BDD compilation, and `BddArena::ite` reconvergent branch merging — completely removing the legacy 12-atom truncation cap.
- **Bounded Pure-Rust AS-Path Product-DFA Solver (`as_path_dfa.rs`):** Parses Cisco/EOS/Junos BGP AS-path regexes into Thompson NFAs (`MAX_NFA_STATES = 512`), compiles deterministic ASN-step `AsPathDfa`s over a finite symbolic ASN equivalence alphabet (`MAX_ASN_ALPHABET = 64`, `MAX_DFA_STATES_PER_REGEX = 2_048`), reduces transducer ops (`Prepend`, `ReplaceAll`, `LastAs`, `remove_private_as`, `as_override`), and synthesizes shortest concrete witnesses via bounded product-DFA BFS (`MAX_PRODUCT_DFA_STATES = 16_384`).
- **Affine `i128` Scalars & Environment Predicates (`scalars.rs`):** Solves exact clamped affine LP/MED transforms (`mul * x + delta`), joint `med_plus_igp` (`med + igp_metric`) bounds, `weight`/`color`/`color2`/`next_hop_self`, protocol/source-protocol/VRF/interface guards, and symbolic or RIB-bound `RouteExistenceCondition` (`rib-has-route`) predicates.
- **DAG-Merged `TransferSummary`, Complete `EffectivePeerPolicy` & `PolicyTransferCache` (`transfer_bdd.rs`):** Compiles each policy or full BGP peer pipeline (`distribute_list`, `filter_list`, `send_community`, `remove_private_as`, `as_override`, `allowas_in`, `maxas_limit`, `ipv6_unicast`) once over `BddArena` with immediate `BddId::FALSE` pruning and `SymbolicTransformKey` frontier merging (`MAX_ACTIVE_FRONTIER_STATES = 4_096`, `DEFAULT_MAX_MINESWEEPER_BDD_NODES = 250_000`), collapsing $2^N$ `continue`/`next term` diamonds into $O(N)$ states. Across multi-device fleets sharing `Arc<PolicyCatalog>`, thread-safe `PolicyTransferCache` memoizes compiled results by `(Arc::as_ptr(&config.policy), acl_digest, effective_policy, options, constraints)`.
- **100% Concrete Witness Replay Gate & Exhaustive Validation:** Every synthesized witness is replayed through `evaluate_route_policy_with_env` / `evaluate_policy_chain_with_env`, surfacing any divergence as `MinesweeperError::WitnessReplayMismatch` (`MinesweeperStats::witness_mismatch_count == 0`). `TransferBddValidationQuestion` validates all reachable IPv4 + IPv6 equivalence classes via multi-witness replay (`try_search_route_policy_all_with_cache`).

---

## 7. ECMP-Safe Bidirectional Stateful Return & Concrete Equivalence Guarantees

- **Symbolic Universal vs. Existential Stateful Sessions (`SymbolicReachabilityEngine::reachability_bidirectional`):**
  - Forward ECMP propagation records both **universal** (`forall_ecmp_session_bdd`: installed by *every* forward ECMP branch reaching the destination) and **existential** (`exists_ecmp_session_bdd`: installed by *at least one* forward ECMP branch) stateful firewall session BDDs per `(FirewallHaKey, src_zone, dst_zone)` (where firewalls sharing an `ha_group` share one `FirewallHaKey::HaGroup`).
  - Reverse symbolic propagation swaps 5-tuples (`swap_5tuple_for_return`) and evaluates return ECMP branches against those session BDDs:
    - Flows matching `forall_ecmp_session_bdd` (or stateless rules) across *every* return ECMP branch are proven **`BidirectionalDisposition::BidirectionalAccepted`**.
    - Flows matching `exists_ecmp_session_bdd \ forall_ecmp_session_bdd` or hitting an unsynchronized stateful return firewall on at least one ECMP branch are classified explicitly as **`BidirectionalDisposition::PotentialAsymmetricFirewallDrop`**, and verified via concrete `TracerouteEngine::trace_bidirectional` witness replay.
- **Concrete Stateful Session & Reverse-NAT Synthesis:** `TracerouteEngine::trace_bidirectional` records per-branch `FirewallSessionEntry`, `NatSessionEntry`, `CbacSessionEntry`, and `Nat64SessionEntry` state in `FirewallSessionTable` and replays reversed flows (`build_return_flow`) to distinguish `StatefulSessionPermitted` vs. `AsymmetricFirewallDrop`.
- **1-to-1 Concrete ↔ Symbolic Soundness Gate:** Every `FlowWitness { flow, meta }` synthesized by Layer 1 (`SymbolicReachabilityEngine`) and Layer 2 (`FactoredReachabilityEngine`) is verified against `TracerouteEngine::trace_with_meta` across the full declarative scenario and invariant suites.

For current empirical wall-time, instruction-count, and memory benchmarks of this engine vs. Batfish, see [Performance & Scale Benchmarks](../benchmarks.md).
