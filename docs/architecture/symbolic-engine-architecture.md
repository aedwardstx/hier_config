# Multi-Branch Symbolic Dataplane Engine Architecture

This document records the three-layer symbolic packet-space architecture implemented in `crates/hier_config_dataplane` to support sub-second unconstrained reachability (`* -> *`) across thousands of devices and long-lived, multi-branch mutable verification services (`production`, `intended/composite`, and ephemeral `pr/*` forks) without editing `hier_config_core`.

---

## Why Naive Global ROBDDs Hit a Wall at Scale

A standard bit-level Reduced Ordered Binary Decision Diagram (ROBDD) over a 321-bit IPv4/IPv6 packet header works well for single-ACL analysis and destination-constrained queries, but hits two structural bottlenecks on large multi-branch topologies:

1. **Unconstrained `* -> *` FIB Union Blowup**: Evaluating all destinations (`0.0.0.0/0`) across 500–2,500 devices builds millions of temporary intermediate BDD nodes during hop-by-hop FIB prefix unions and ACL intersections. Without mark-and-sweep garbage collection, dead intermediate nodes exhaust memory and hit node budgets.
2. **Global Arena Contention Across Branches**: In a multi-branch verification service where `production` mutates on every backup and dozens of `pr/*` branches test proposed policy changes concurrently, a single global mutable BDD arena either forces stop-the-world GC pauses across all branches or requires cloning gigabytes of node tables per branch.

---

## Three-Layer Symbolic Architecture

`hier_config_dataplane` solves both bottlenecks with three composable layers:

```mermaid
flowchart TD
    Q["ReachabilityQuestion / FilterLineReachabilityQuestion"]
    Q -->|"Unconstrained IPv4/IPv6 (* -> *)"| P2["Layer 2: Dual-Stack Factored DEC x Policy-AP Engine<br/>(atomic_predicates.rs)"]
    Q -->|"General / Stateful / NAT"| P1["Layer 1: Packed Complement-Edge ROBDD<br/>(bdd.rs + header_space.rs)"]
    P2 --> DEC["DecTable<br/>(Elementary IPv4 FIB intervals)"]
    P2 --> AP["PolicyApBasis + BranchPredicateOverlay<br/>(Disjoint policy atoms, O(delta) branch splits)"]
    AP --> P3["Layer 3: 7-Level Interval FDD<br/>(fdd.rs)"]
```

### Layer 1: Packed 16-Byte Complement-Edge ROBDD with Mark-and-Sweep GC

Implemented in `crates/hier_config_dataplane/src/bdd.rs` and `crates/hier_config_dataplane/src/header_space.rs`:

- **16-byte packed `BddNode`**: `{ var: u16, mark_gen: u16, low: BddId, high: BddId, next_hash: u32 }` — fits four nodes per 64-byte CPU cache line.
- **Intrusive hash-consing table**: Power-of-two bucket array (`Vec<u32>`) chained through `next_hash`, eliminating external `HashMap` bucket overhead.
- **1-bit complement edges**: Bit 0 of `BddId` encodes logical negation (`id ^ 1`), making `not()` $O(1)$ without allocating nodes and allowing `or()` to delegate directly to `and()` via De Morgan's law.
- **Bounded direct-mapped lossy apply caches**: Fixed-capacity cache (`MAX_APPLY_CAP = 1 << 19`, ~6 MiB cap) prevents unbounded cache growth in long-lived servers.
- **Iterative mark-and-sweep GC**: `BddArena::collect_garbage(&mut self, roots: &[BddId]) -> usize` reclaims dead intermediate nodes onto an intrusive free list and rebuilds the intrusive hash table in linear time without recursion.
- **Field-contiguous variable ordering**: `ip_version (0)` → `dst_ip (1..=128)` → `ip_protocol (129..=136)` → `dst_port (137..=152)` → `src_ip (153..=280)` → `src_port (281..=296)` → `icmp_type (297..=304)` → `icmp_code (305..=312)` → `tcp_flags (313..=320)`. Placing `dst_ip` immediately after `ip_version` keeps FIB prefix checks near the root.

### Layer 2: Factored `DEC × Policy-AP` Engine with Branch Overlays

Implemented in `crates/hier_config_dataplane/src/atomic_predicates.rs`:

Routing tables depend only on `dst_ip`, while ACLs depend on the 5-tuple header space. Factoring packet sets into `(DecBitSet, AtomBitSet)` pairs separates the two dimensions:

1. **Destination Equivalence Classes (`DecTable`)**: Splits the 32-bit IPv4 space at every FIB prefix boundary across the snapshot into maximal elementary intervals `[lo..=hi]`. A 500-device fabric with 566,548 RIB entries collapses to ~6,000 intervals (< 1 KB per `AtomBitSet`).
2. **Policy Atomic Predicates (`PolicyApBasis`)**: Deduplicates ACLs across the fleet by expanded line content, compiles each unique ACL once into `FddArena`, and partitions the query header space into mutually disjoint atomic predicates (`Vec<FddId>`). Each ACL becomes a compact `AtomBitSet`.
3. **Active-DEC Partitioning & ECMP Reconvergence Memoization**: During forwarding traversal, each hop probes only the arriving `active_decs` against its local VRF FIB (reducing 2,500-device FIB probes from 75M to ~180k) and memoizes explored DECs per `(node, vrf, ingress_iface, atoms)` after loop checking so symmetric ECMP paths explore downstream devices at most once.
4. **Immutable-Base `BranchPredicateOverlay`**: For multi-branch services, base branches (`production`, `intended/composite`) own an immutable `Arc<PolicyApBasis>`. Ephemeral feature branches (`pr/*`) wrap the base basis in a `BranchPredicateOverlay` that splits only the handful of base atoms intersected by modified ACLs—zero copy, zero lock contention, and $O(\Delta)$ memory per branch.

### Layer 3: 7-Level Field / Interval Decision Diagram (`FddArena`)

Implemented in `crates/hier_config_dataplane/src/fdd.rs`:

- Represents packet header sets as a canonical DAG of depth ≤ 8 over `(IpVersion, DstIp, IpProtocol, DstPort, SrcIp, SrcPort, IcmpTypeCode, TcpFlags)` with sorted, disjoint, coalesced `[lo..=hi]` interval edges.
- Boolean algebra (`and`, `or`, `not`, `diff`) runs as a linear two-pointer interval sweep with bounded apply caches, avoiding bit-level explosion on arbitrary non-CIDR port ranges (e.g. `1024..=65535`).
- Supports 1-level existential projection (`exists_field`) and IPv4 NAT rewrite (`rewrite_ipv4_field`) directly on the `SrcIp`/`DstIp` level.

---

## Verified Benchmark Impact

Measured on macOS Apple Silicon (`arm64`, 32 GiB RAM) with `/usr/bin/time -l` against the same 18-question scale suite and 20-device Heavy Enterprise Policy suite (32,000 ACL lines):

| Scenario | Metric | Before (Unbounded ROBDD) | After (3-Layer Engine) | Batfish JVM Reference |
|----------|--------|--------------------------|------------------------|-----------------------|
| **50 devices** (6,250 routes) | `reachability_any_dst` (`* -> *`) | `0.0029 s` | **`0.0008 s`** (`0.8 ms`) | `0.21 s` |
| **200 devices** (92,224 routes) | `reachability_any_dst` (`* -> *`) | `0.219 s` | **`0.0042 s`** (`4.2 ms`) | `0.42 s` |
| **500 devices** (566,548 routes) | `reachability_any_dst` (`* -> *`) | `bdd_limit_8M` (failed) | **`0.0171 s`** (`17.1 ms`) | `0.85 s` |
| **500 devices** (566,548 routes) | Full 18-question suite (warm p50) | `0.41 s` (without `* -> *`) | **`0.3562 s`** (all 18 pass) | `6.99 s` |
| **1,000 devices** (2.25M routes) | `reachability_any_dst` (`* -> *`) | `bdd_limit_8M` (failed) | **`0.0670 s`** (`67.0 ms`) | OOM / >8 GiB |
| **2,500 devices** (14.06M routes) | `reachability_any_dst` (`* -> *`) | `bdd_limit_8M` (failed) | **`0.3713 s`** (`371 ms`) | OOM / >16 GiB |
| **Heavy Policy** (32,000 ACL lines) | `filterLineReachability` (warm p50) | `0.0186 s` | **`0.0086 s`** (`8.6 ms`) | `1.14 s` |

At 500 devices, unconstrained `* -> *` reachability is **50× faster than Batfish** (`17.1 ms` vs. `0.85 s`). Even at **2,500 devices** (`14.06M` converged routes), `* -> *` completes in **`371 ms`**—still **2.3× faster** than Batfish at 500 devices.

---

## Multi-Branch Service Integration Roadmap

1. **Snapshot-Scoped `Arc<DecTable>` + `Arc<PolicyApBasis>`**: Cache the base `DecTable` and `PolicyApBasis` on `Dataplane` so repeated queries across concurrent clients reuse compiled atoms with zero recompilation.
2. **Delta DEC Recomputation**: When a branch mutates a small subset of routes, splice only changed prefix intervals into a branch-local `DecOverlay` rather than rebuilding the full `DecTable`.
3. **Destination NAT & Stateful Zone Support in Factored Propagation**: Extend `FactoredReachabilityEngine` to lift `NatDirection::Destination` rewrites onto `DecBitSet` remapping tables and zone transitions onto `AtomBitSet` guards.
4. **Cross-Branch Differential Reachability**: Run `DifferentialReachabilityQuestion` directly over `BranchPredicateOverlay` bitsets to prove policy equivalence or surface witness regressions in milliseconds.
