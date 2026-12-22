# Scaling to 1,000,000 Devices

In-process verification in `hier_config` (`NetworkSnapshot` + `Dataplane`) already scales comfortably to mid-sized enterprise fleets (`~5,000` devices in a single process via `RouteArena`, `AclStore`, `CompactEvpnTables`, `LoweringMode::ActiveOnly`, and `FleetPolicyStore`—see [Sub-2 GiB Enterprise Fleet Memory Architecture](sub-2gb-fleet-memory.md) for the single-node `< 2.0 GiB` architecture). Scaling that exact same deterministic semantics two more orders of magnitude to **1,000,000 network devices** (hyperscale cloud fabrics, global service-provider backbones, distributed SD-WAN branch fleets, plus containerized Linux/CNI endpoints) requires out-of-core memory residency, summary-graph database hydration, and distributed fixed-point computation—without altering `hier_config_core`.

---

## 1. Memory Budget Math: Why Naive In-Memory Modeling Fails

In a straightforward single-node object graph (`BTreeMap<String, NeutralInterface>`, heap-allocated `String` names on every route and adjacency edge, per-device FIB tries, and retained `ResidualConfig` syntax trees), a typical enterprise device consumes roughly **250 KB** of heap memory:

| Per-Device Component (Naive Representation) | Typical Heap Footprint | At 1,000,000 Devices |
|---------------------------------------------|-----------------------:|---------------------:|
| Parsed `hier_config_core::Tree` + `ResidualConfig` | ~85 KB | 85 GB |
| `NeutralConfig` (`String`-keyed maps, ACL lines, route policies) | ~65 KB | 65 GB |
| Converged RIB + per-VRF LPM FIB tries (unshared) | ~60 KB | 60 GB |
| Compiled ACL / Zone-Policy ROBDD caches + adjacency strings | ~40 KB | 40 GB |
| **Naive Total** | **~250 KB / device** | **~250 GB RAM** |

Even before transient allocations during BGP path propagation or symbolic BDD products, 250 GB per snapshot precludes holding `production` alongside concurrent CI/CD `pr/*` branches on commodity servers, and pointer-chasing across millions of `String` allocations destroys CPU L2/L3 cache locality.

### The Target Hot/Cold Split: ~4–8 KB / Device (~4–8 GB Total)

Most verification and routing steps touch only compact integer topology indices, interned interface/VRF handles, and deduplicated forwarding equivalence classes. Splitting device state into a **resident hot working set** and **content-addressed cold blobs** reduces steady-state RAM by ~35–60x:

| Tier | Resident State | Per-Device Budget | 1,000,000 Devices |
|------|----------------|------------------:|------------------:|
| **Hot Tier (Always Resident in Shard RAM)** | Interned `NodeId` / `IfaceId` / `VrfId` descriptors, CSR L1/L2/L3 adjacency arrays, routing-domain membership, `Arc`-shared FIB Equivalence Class (`FecId`) handles, Atomic Predicate port vectors | **4–8 KB** | **4–8 GB** |
| **Warm Tier (Bounded LRU Mmap / Arena Cache)** | Active Cone-of-Influence `NeutralConfig` routing policies, compiled `BddArena` subgraphs, per-VRF RIB deltas | Bounded (e.g., 8 GB cap) | **8 GB (fixed)** |
| **Cold Tier (Disk / NVMe / Object Store via `rkyv` + `zstd`)** | Full `hier_config_core::Tree` ASTs, `ResidualConfig` stanzas, raw vendor CLI text, unreferenced ACLs, audit witness logs | 0 B resident until hydrated | Offloaded (content-addressed) |

At **4–8 GB of hot RAM**, an entire 1,000,000-device topology graph and its converged forwarding pointers fit comfortably inside the memory of a single modern server—or a handful of lightweight Rust containers—with room for dozens of copy-on-write branches.

---

## 2. Compact In-Memory Representations

### Global String & Identifier Interning

String keys (`"GigabitEthernet0/0/0/1"`, `"VRF_CORP_PROD"`, `"RM_EBGP_IN"`) repeat hundreds of thousands of times across homogeneous device fleets. A lock-free global (or shard-local) append-only symbol table interns every identifier once into fixed-width integer newtypes:

```rust
/// Globally unique device index within a snapshot (up to 4.29B devices).
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct NodeId(pub u32);

/// Device-local canonical interface ordinal (up to 65,535 interfaces per device).
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct IfaceId(pub u16);

/// Device-local VRF ordinal (`0` reserved for `DEFAULT_VRF`).
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct VrfId(pub u16);

/// Interned identifier for policies, communities, zones, and ACL names.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct SymbolId(pub u32);
```

A `NodeInterface` shrinks from two 24-byte heap `String` headers plus ~40 bytes of UTF-8 allocations (~88 bytes, two pointer dereferences) to a single **8-byte `Copy` struct** (`NodeId(u32)` + `IfaceId(u16)` + `VrfId(u16)`) that fits in one 64-bit CPU register.

### Compressed Sparse Row (CSR) Adjacency Graphs

Instead of `BTreeMap<NodeInterface, Vec<Layer3Edge>>`, immutable snapshot topologies pack edges into contiguous **Compressed Sparse Row (CSR)** buffers:

```text
offsets: [u32; N + 1]   --> offsets[node_id]..offsets[node_id + 1] slices into `edges`
edges:   [CompactL3Edge; E]

struct CompactL3Edge {
    peer_node: NodeId,      // 4 bytes
    local_iface: IfaceId,   // 2 bytes
    peer_iface: IfaceId,    // 2 bytes
    local_vrf: VrfId,       // 2 bytes
    peer_vrf: VrfId,        // 2 bytes
    subnet_id: PrefixId,    // 4 bytes (interned e.g. 192.0.2.0/30)
}                           // = 16 bytes/edge, zero heap pointers
```

For 1,000,000 devices averaging 8 Layer-3 links each ($E = 8 \times 10^6$ directed half-edges), the entire L3 adjacency structure occupies `4 MB (offsets) + 128 MB (edges) = 132 MB` of contiguous, prefetcher-friendly memory.

### `Arc`-Shared FIB Equivalence Classes (FECs) & Structural Sharing

In real enterprise networks—Clos leaf-spine pods, branch SD-WAN hubs, access switches, and Kubernetes worker nodes—thousands of devices share **identical or near-identical routing tables** modulo local connected `/30` or `/31` uplinks:

1. **FIB Equivalence Classes (FECs)**: Next-hop sets are normalized into canonical forwarding actions (`ForwardViaUplinkGroup(u16)`, `DropNull`, `NextVrf(VrfId)`). Devices in the same pod/role whose non-local routes resolve identically reference the same `Arc<RadixFib>` via a 32-bit `FecId`.
2. **Persistent Copy-on-Write (CoW) LPM Tries**: Per-VRF IPv4/IPv6 Longest-Prefix-Match tries use path-copied 4-bit/8-bit stride nodes (`Arc<TrieNode>`). When a device overrides 12 local connected prefixes (e.g., `192.0.2.0/30` through `192.0.2.44/30`) atop a 250,000-route Internet/backbone table, 99.9% of interior trie nodes are structurally shared across devices *and* across parent/child snapshot branches.

### Zero-Copy `rkyv` Cold Blobs

Artifacts untouched during steady-state packet tracing—`ResidualConfig` subtrees, full `hier_config_core::Tree` dumps, interface descriptions, and unreferenced ACL definitions—are serialized with **`rkyv`** (zero-copy deserialization) into content-addressed `BLAKE3`-keyed blobs compressed with dictionary-trained `zstd` (achieving 8–15x compression on repetitive network schemas). When a remediation render or residual audit needs a specific device's cold state, `mmap` + `rkyv::access` exposes typed Rust views in microseconds without parsing CLI text again.

---

## 3. Database Offloading & Two-Phase Cone-of-Influence (CoI) Hydration

At 1,000,000 devices, most interactive queries—concrete `traceroute()`, targeted `reachability(start_node="branch-rtr-0421", dst_ips=["198.51.100.10/32"])`, or validating a 5-device firewall PR—only traverse **50 to 500 devices**.

However, **naive lazy loading ("SQL query per hop") fails catastrophically**: issuing sequential network round-trips to PostgreSQL or S3 at every hop of a symbolic BDD search turns a 15-millisecond in-memory traversal into tens of seconds of tail latency.

### Two-Phase Cone-of-Influence (CoI) Hydration

Instead of per-hop database lookups, each worker maintains a tiny, always-resident **Region / Pod / AS / Area Summary Graph** (~50–150 MB for 1M devices):

```text
Phase 1: Summary Graph Pruning (In-Memory, < 1 ms)
+-----------------------------------------------------------------------+
| Query: src = branch-0421 (192.0.2.0/24) -> dst = dc1-vip (198.51.100.10)|
|                                                                       |
|  [Branch Site 0421] ---> [SD-WAN Hub East] ---> [Core AS 65000]       |
|                                                       |               |
|  (999,600 unrelated branch sites &                    v               |
|   leaf switches pruned immediately)          [DC1 Pod-3 Leaf/FW/LB]   |
+-----------------------------------------------------------------------+
                                   |
                                   | Candidate CoI = 142 NodeIds
                                   v
Phase 2: Single Batched Vectored Fetch (1 RPC / NVMe `io_uring` Read, ~3-8 ms)
+-----------------------------------------------------------------------+
|  SELECT blob_hash, data FROM blobs WHERE blob_hash = ANY($1)          |
|  -> Decompress & hydrate all 142 devices into ephemeral Dataplane     |
|  -> Run exact hop-by-hop Traceroute / Symbolic BDD engine at RAM speed|
+-----------------------------------------------------------------------+
```

1. **Summary Graph Construction**: At snapshot ingest, devices are grouped into topological summaries (`SummaryNodeId`) by `(ASN, OSPF Area / IS-IS Level, Fabric Pod, VRF Route-Target Set)`, recording inter-summary reachability summaries (advertised prefix aggregates, route-target imports/exports, and transit capability bits).
2. **Conservative Over-Approximation**: Given a query's source/destination constraints (`src_ips` in `192.0.2.0/24`, `dst_ips` in `198.51.100.0/24`, or modified `NodeId`s in a PR), Phase 1 computes the forward/backward reachable slice on the summary graph plus any NAT/VIP translation summaries whose rewritten ranges overlap `198.51.100.0/24` or `203.0.113.0/24`. Because the summary graph over-approximates forwarding, **false negatives are impossible**: every path possible in the full 1M-device graph is contained within the CoI set.
3. **Single Vectored Hydration**: Phase 2 resolves the 50–500 unique `BLAKE3` blob digests for the CoI devices, fetches any cache misses in **one batched query** (or parallel S3 byte-range / local NVMe `io_uring` batch), and runs the unmodified `hier_config_dataplane` algorithms entirely in RAM.

---

## 4. Horizontal Scale-Out Architecture

When running **global** verification—such as full-snapshot control-plane convergence after a core route-policy change or all-pairs `NetworkAuditSuite` compliance across all 1,000,000 devices—computation scales horizontally across two orthogonal sharding axes.

### Axis A: Distributed Control-Plane Sharding (Routing-Domain Partitioning)

Enterprise networks exhibit strong natural modularity (eBGP autonomous systems, data-center Clos pods, OSPF areas, regional SD-WAN hubs) connected by comparatively narrow border routers:

```text
+---------------------------+          gRPC Border           +---------------------------+
|   Worker Shard 1 (DC-1)   |       Adj-RIB-Out Deltas       |  Worker Shard 2 (Core/WAN)|
|  ~125,000 Nodes           | <============================> |  ~125,000 Nodes           |
|  Intra-shard OSPF/iBGP/   |   (e.g. 198.51.100.0/24,       |  Intra-shard IS-IS/iBGP   |
|  EVPN fixed-point in RAM  |    203.0.113.0/24 + attrs)     |  fixed-point in RAM       |
+---------------------------+                                +---------------------------+
              ^                                                            ^
              |                  Coordinator Epoch Barrier                 |
              +----------------------------+-------------------------------+
                                           |
                           Global Convergence: Quiescent when
                           all inter-shard delta queues == 0
```

1. **Balanced Graph Partitioning**: Devices are assigned to $K$ shards (e.g., $K = 8$ or $16$ workers, ~60k–125k devices/shard) by minimizing inter-shard eBGP/WAN cut edges while keeping tightly coupled L2/MLAG/OSPF-area clusters co-located on the same shard.
2. **Local Fixed-Point + Border `Adj-RIB-Out` Exchange**:
   - Each shard runs `hier_config_dataplane`'s deterministic OSPF, IS-IS, iBGP, and EVPN convergence loop across all local threads (`rayon`) until intra-shard RIBs quiesce.
   - Border nodes evaluate egress `RoutePolicy` chains (`evaluate_route_policy_full`) and stream compact `Adj-RIB-Out` route delta batches (prefix, next-hop, `as_path`, `communities`, `med`, `origin`) over gRPC to neighboring shards.
   - An epoch coordinator tracks outstanding inter-shard route deltas (Chandy–Lamport / BSP supersteps). Because route selection in `hier_config_dataplane` is deterministic, the distributed fixed point produces **bit-for-bit identical RIBs and FIBs** to single-node convergence regardless of message arrival order.

### Axis B: Symbolic Dataplane Sharding via Atomic Predicates

Even with converged FIBs, running symbolic ROBDD reachability across 1,000,000 devices with tens of thousands of distinct ACLs and firewall policies risks redundant BDD boolean operations if each worker re-evaluates 336-variable `BddArena` intersections independently.

Building directly on the single-node `FactoredReachabilityEngine` already shipped in `crates/hier_config_dataplane/src/atomic_predicates.rs` (`DecTableV4`/`DecTableV6` + `PolicyApBasis` + `HybridBitSet` + `BranchPredicateOverlay`), we extend the **Atomic Predicates (Yang & Lam)** reduction across distributed shards:

1. **Predicate Extraction**: Every unique ACL, `ZonePolicyRule` chain, NAT match rule, and PBR entry in the snapshot (already deduplicated by content hash across homogeneous devices!) is compiled once into `FddArena` / `BddArena` over `HEADER_VAR_COUNT = 336` header bits (`hier_config_dataplane::acl`, `firewall`).
2. **Disjoint Equivalence Partitioning**: Given a set of port predicates $\{P_1, \dots, P_m\}$, their coarsest partition into mutually disjoint, non-empty **Atomic Predicates** $\{A_1, \dots, A_k\}$ satisfies:
   - $A_i \wedge A_j = \bot$ for all $i \neq j$,
   - $\bigvee_{i=1}^{k} A_i = \top$, and
   - Every ACL, firewall filter, or routing prefix match is an **exact subset of integer indices** $S \subseteq \{1, \dots, k\}$.
3. **Empirics & Parallelism**:
   - Across large real-world enterprise networks, tens of thousands of ACL rules typically collapse into **$10^2$ to $10^4$ Atomic Predicates** (for example, `A_17` = TCP from `192.0.2.0/24` to `198.51.100.0/24` dst-port `443`; `A_18` = all other TCP to `198.51.100.0/24`; `A_19` = management SSH to `203.0.113.0/24`).
   - Once headers are projected onto `AtomicPredicateId(u32)` sets (represented as SIMD-accelerated `RoaringBitmap`s), hop-by-hop packet filtering reduces from recursive ROBDD `and`/`or` graph allocations to **single CPU instructions (bitwise `AND` over integer bitmaps)**.
   - Furthermore, symbolic reachability becomes **embarrassingly parallel across predicate ranges**: $W$ stateless dataplane workers each verify a disjoint slice of Atomic Predicate IDs (or destination FECs) against read-only shared FIB shards, then map surviving predicate IDs back to their canonical `BddId` in `BddArena` to extract concrete `Flow` witnesses via `HeaderSpace::sat_flow`.

---

## 5. Opt-In Cold On-Disk BMP `Adj-RIB-In` Spilling (Future Roadmap)

`BmpFeedIngestor` currently operates **100% in memory** (interning unique prefixes and `BgpPathAttrs` in `RouteArena` and retaining sorted `12 B/route` `SoA` `Adj-RIB-In` segment pages in RAM with zero filesystem side effects). When live BMP ingestion scales beyond host RAM (e.g., 100M+ raw multi-peer DFZ `Adj-RIB-In` updates via a future BMP collector API), we plan to re-introduce **explicitly opt-in** cold on-disk segment spilling:

- **Opt-In Configuration Only:** Callers must explicitly enable disk spilling (e.g., `ColdSpillConfig::new(dir, max_bytes)`); default library usage remains strictly in-memory with zero disk writes.
- **Checksummed `SoA` Segment Files:** Flush `65,536`-record sorted `SoA` pages (`prefixes`, `attrs`, `peers` = `12 B/record`) with SIMD checksum verification and a bounded LRU page cache for on-demand `lookup_peer_adj_rib_in` and `peer_adj_rib_in` queries.
- **Confined Storage & Lifecycle:** Enforce directory confinement (rejecting traversal/symlinks) and deterministic cleanup on drop or explicit compaction.

---

## 6. Summary of Scale Targets

| Metric | Naive Single-Process | Proposed Sharded + CoI Architecture |
|--------|----------------------|-------------------------------------|
| **Hot RAM (1,000,000 devices)** | ~250 GB | **4–8 GB** cluster-wide |
| **Point Query (`traceroute` / scoped `reachability`)** | Full snapshot load required | **< 25 ms p99** (1 ms summary CoI + 5 ms batch fetch + in-RAM trace) |
| **Incremental PR Verification (ACL / Leaf BGP change)** | Minutes (full recompute) | **< 500 ms** (localized shard delta + Atomic Predicate bitmap diff) |
| **Full 1M-Device Cold Convergence (8 x 16-core shards)** | Out-of-memory | **~8–20 s** via parallel intra-shard Rayon + border gRPC epochs |
| **Changes to `hier_config_core`** | N/A | **Zero** |
