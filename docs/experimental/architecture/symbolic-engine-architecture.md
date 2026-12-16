# 3-Layer Symbolic Dataplane Engine

This document describes the three-layer symbolic packet-space architecture implemented in `crates/hier_config_dataplane` for unconstrained all-pairs reachability (`* -> *`), ACL shadowing analysis, differential reachability, and symbolic BGP route-policy verification (`minesweeper`).

---

## 1. Architecture Overview

A bit-level Reduced Ordered Binary Decision Diagram (ROBDD) over a 321-bit IPv4/IPv6 header works well for single-ACL analysis and destination-constrained queries, but evaluating unconstrained `* -> *` FIB unions across hundreds or thousands of devices builds millions of transient intermediate nodes. `hier_config_dataplane` composes three specialized layers to avoid that blowup:

```mermaid
flowchart TD
    Q["ReachabilityQuestion / FilterLineReachabilityQuestion"]
    Q -->|"Unconstrained IPv4/IPv6 (* -> *)"| P2["Layer 2: Dual-Stack Factored DEC x Policy-AP Engine<br/>(atomic_predicates.rs + bitset.rs)"]
    Q -->|"General / Stateful / NAT / Destination-Constrained"| P1["Layer 1: Packed Complement-Edge ROBDD<br/>(bdd.rs + header_space.rs)"]
    P2 --> DEC["DecTableV4 / DecTableV6<br/>(Elementary IPv4/IPv6 FIB intervals)"]
    P2 --> AP["PolicyApBasis + BranchPredicateOverlay<br/>(Disjoint policy atoms, O(delta) branch splits)"]
    AP --> P3["Layer 3: 7-Level Interval FDD<br/>(fdd.rs)"]
```

---

## 2. Layer 1: Packed 16-Byte Complement-Edge ROBDD (`bdd.rs`, `header_space.rs`)

- **16-byte packed `BddNode`:** `{ var: u16, mark_gen: u16, low: BddId, high: BddId, next_hash: u32 }` — fits four nodes per 64-byte CPU cache line.
- **Intrusive hash-consing table:** Power-of-two bucket array (`Vec<u32>`) chained through `next_hash`, eliminating external `HashMap` bucket overhead.
- **1-bit complement edges:** Bit 0 of `BddId` encodes logical negation (`id ^ 1`), making `not()` $O(1)$ without allocating nodes and delegating `or()` directly to `and()` via De Morgan's law.
- **Bounded direct-mapped lossy apply caches:** Fixed-capacity apply caches prevent unbounded memory growth.
- **Iterative mark-and-sweep GC:** `BddArena::collect_garbage(&mut self, roots: &[BddId]) -> usize` reclaims dead intermediate nodes onto an intrusive free list and rebuilds the hash table in linear time without recursion.
- **Destination-constrained & shared `RelativeVrfFib` compilation:** Symbolic FIB BDDs are compiled relative to constrained destination predicates and shared across equivalent VRFs.
- **Field-contiguous variable ordering:** `ip_version (0)` → `dst_ip (1..=128)` → `ip_protocol (129..=136)` → `dst_port (137..=152)` → `src_ip (153..=280)` → `src_port (281..=296)` → `icmp_type (297..=304)` → `icmp_code (305..=312)` → `tcp_flags (313..=320)`.

---

## 3. Layer 2: Dual-Stack Factored `DEC × Policy-AP` Engine (`atomic_predicates.rs`, `bitset.rs`)

Routing tables depend only on `dst_ip`, while ACLs depend on the 5-tuple header space. Factoring packet sets into `(DecBitSet, AtomBitSet)` pairs backed by a 16-bit Roaring-style **`HybridBitSet`** (`Array` / `Runs` / `Bitmap` containers) separates the two dimensions:

1. **Destination Equivalence Classes (`DecTableV4` / `DecTableV6`):** Splits the 32-bit IPv4 or 128-bit IPv6 space at every FIB prefix boundary across the snapshot into maximal elementary intervals `[lo..=hi]`.
2. **Policy Atomic Predicates (`PolicyApBasis`):** Deduplicates ACLs across the fleet by canonical content, compiles each unique ACL once into `FddArena`, and partitions the query header space into mutually disjoint atomic predicates (`Vec<FddId>`). Each ACL becomes a compact `HybridBitSet`.
3. **Active-DEC Partitioning & ECMP Reconvergence Memoization:** Each hop probes only arriving `active_decs` against its local VRF FIB and memoizes explored DECs per `(node, vrf, ingress_iface, atoms)` after loop checking so symmetric ECMP paths explore downstream devices at most once.
4. **Immutable-Base `BranchPredicateOverlay`:** Wraps an immutable `Arc<PolicyApBasis>` and splits only base atoms intersected by modified ACLs on forked branches — zero copy and $O(\Delta)$ memory per branch.

---

## 4. Layer 3: 7-Level Interval Decision Diagram (`fdd.rs`)

- Represents packet header sets as a canonical DAG of depth ≤ 8 over `(IpVersion, DstIp, IpProtocol, DstPort, SrcIp, SrcPort, IcmpTypeCode, TcpFlags)` with sorted, disjoint, coalesced `[lo..=hi]` interval edges.
- Boolean algebra (`and`, `or`, `not`, `diff`) runs as a linear two-pointer interval sweep with bounded apply caches, avoiding bit-level explosion on arbitrary non-CIDR port ranges (e.g., `1024..=65535`).
- Supports non-expanding object-group compilation (`src_og & dst_og & svc_og`), 1-level existential projection (`exists_field`), and IPv4 NAT rewrite (`rewrite_ipv4_field`).

---

## 5. Pure-Rust Symbolic Route-Policy Verification (`minesweeper.rs`)

- Explores `RoutePolicy` statement paths symbolically over `(prefix/len, local_preference, med, tag, origin, communities, as_path)` — supporting `match_prefix_lists`, `match_acls`, `match_communities`, `match_as_path_*`, negated matches, `continue_seq`, `call_policy`, and attribute mutations — with zero external Z3/SMT dependencies.
- Every synthesized witness route is double-checked against `evaluate_route_policy_full` to guarantee concrete soundness.

For current empirical wall-time, instruction-count, and memory benchmarks of this engine vs. Batfish, see [`crates/hier_config_batfish_compat/BENCHMARKS.md`](https://github.com/netdevops/hier_config/blob/next/crates/hier_config_batfish_compat/BENCHMARKS.md).
