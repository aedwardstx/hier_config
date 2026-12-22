# Unified Concrete Traceroute Engine Architecture

This document describes the architecture of `hier_config_dataplane`'s unified concrete multi-protocol packet forwarding oracle (`TracerouteEngine`) and its zero-unpack Studio enrichment seam in `hier_config_server`.

## 1. High-Level Pipeline

All unicast, overlay, tunnel, and stateful-return forwarding executes through a single hop-by-hop `PacketEnvelope` state machine inside `crates/hier_config_dataplane/src/traceroute.rs`, eliminating separate native/MPLS/SRv6/server loops and preserving `PacketMeta` (`dscp`, `ttl`, `fwmark`, `tracked`), `FirewallSessionTable`, `CompiledFailureMask`, `packet_size_bytes`, `df_bit`, and BGP `color` end-to-end.

```mermaid
flowchart TD
    IN["FlowWitness (Flow + PacketMeta) + StartLocation + Engine Options"]
    INTERN["Shared Dataplane Indices — DataplaneInterner (NodeId, GlobalVrfId, GlobalIfaceId) + Cached ZonePolicyIndex + CompiledFailureMask"]
    ENV["Unified PacketEnvelope — inner Flow + PacketMeta + OverlayStack (None / One / Many: MPLS, SRv6)"]

    IN --> ENV
    INTERN --> PIPE

    subgraph PIPE["Single-Pass Hop Pipeline (TracerouteEngine)"]
        ING["1. Ingress Stage — TC Ingress, Mangle, uRPF, Ingress ACL / CBAC, DNAT / NAT64"]
        LOOKUP["2. Forwarding / Overlay Lookup — Transit LFIB / MySID or VRF PBR / VIP LB / FIB / FTN / SRv6 Headend"]
        EGR["3. Egress & Encap Stage — Cached ZonePolicyIndex, SNAT / NAT64, Egress ACL (or MplsBypassedL3Acl), Pipe/Uniform TTL, Encap MTU, TC Egress"]
        ING --> LOOKUP --> EGR
    end

    ENV --> PIPE
    PIPE --> SESS["Branch-Scoped FirewallSessionTable — O(1) SessionCheckpoint Rollback + HA Sync (firewall_nodes_share_state)"]
    PIPE --> DAG["Bounded Arena TraceDag (DEFAULT_MAX_TRACE_BRANCHES = 256) — Shared Prefix Hops + Exact PackedVrfRib LPM Provenance"]
    SESS --> BIDIR["Bidirectional Return Verifier — Per-Branch Post-NAT Reverse Flow + Symmetric HA vs AsymmetricFirewallDrop + IPv6 PMTUD"]
    DAG --> OUT["Outputs — Vec<Trace> / TraceDag / RichTraceBranchDto / PolicyPathReport"]
    BIDIR --> OUT
```

## 2. Unified `PacketEnvelope` & Overlay Semantics

`PacketEnvelope` carries:
- `inner_flow: Flow` — canonical 5-tuple / ICMP / TCP-flags header
- `meta: PacketMeta` — DSCP, TTL, Linux `fwmark`, `tracked` bit, and `pre_dnat_flow`
- `bgp_color: Option<u32>` — optional SR-TE / SRv6 color steering
- `overlay_stack: OverlayStack` — zero-dependency inline enum (`None | One(OverlayFrame) | Many(Vec<OverlayFrame>)`) with zero heap allocation for depth 0 or 1

### MPLS `Pipe` vs. `Uniform` TTL (RFC 3443)
- **`MplsTtlMode::Pipe` (default):** Imposition pushes `MplsLabelEntry { ttl: 255, .. }` while decrementing inner IP TTL once at the ingress LER. Transit LSRs decrement top label TTL (dropping with `FlowDisposition::TtlExceeded` when `<= 1`), fan out across all ECMP `lfib_entry.primary` actions (applying TI-LFA backups under `FailureMask`), bypass inner L3 ACLs while recording `TraceHopStep::MplsBypassedL3Acl`, and enforce MPLS wire MTU (`4 * stack.len()`).
- **`MplsTtlMode::Uniform`:** Copies inner IP TTL into pushed label TTL on imposition and copies popped label TTL back to inner IP TTL on PHP/ultimate pop.
- **Penultimate Hop Popping (PHP):** When `PopForward` exposes an empty label stack, the exiting wire frame is native unlabeled IP (`mpls_stack_depth = 0`), so native egress L3 ACLs and IPv4 `DF=0` fragmentation apply.

### SRv6 `H.Encaps.Red`, `uSID` & Transit Underlay
- Transit SRv6 nodes construct the outer IPv6 `Flow` (`outer_src -> cur_da`, protocol `43` when `srh_present`, else `4`/`41`), evaluate underlay IPv6 ACLs, `CompiledFailureMask`, outer Hop-Limit, and exact RFC 8754/8986 MTU (`40` bytes for single-carrier `H.Encaps.Red`; `40 + 8 + 16 * N` bytes when SRH is present).
- Local MySID execution supports `End` / `uN`, `End.X` / `uA`, `End.DT4` / `uDT4` / `End.DT6` / `uDT6` / `End.DT46` / `uDT46` (routing local IPs through `accept_fib_hop` so Junos `lo0` `protect-RE`, CoPP, and `SELF` zone policies always run), `End.DX4` / `End.DX6`, and `End.B6.Encaps` / `uB6.Encaps`.

## 3. Branch-Isolated Stateful Sessions (`SessionCheckpoint`)

`FirewallSessionTable` supports `O(1)` `checkpoint()` / `rollback(cp)` (`Vec::truncate`). During forward ECMP DFS:
1. Entering each branch checkpoints `working_sessions`.
2. Reaching a terminal leaf snapshots that branch's exact `FirewallSessionTable` into `branch_sessions` (and optionally merges into `union_sessions`).
3. Backtracking rolls `working_sessions` back to the checkpoint so parallel unsynced firewalls (`ha_group = None`) never leak sessions across branches.

Bidirectional return verification (`trace_bidirectional` / `trace_bidirectional_witness`) evaluates each forward branch's return traces strictly against that branch's own session snapshot, using `firewall_nodes_share_state` across NAT44, NAT64, VIP load balancers, CBAC, and security-zone policies.

## 4. Memory-Bounded Arena `TraceDag`

`TraceDag` stores common prefix hops once in an append-only parent-indexed arena (`TraceDagNode { parent: Option<u32>, hop: TraceHop }`) and records leaves in `Vec<TraceDagLeaf>`, eliminating `O(B * H)` prefix `Vec<TraceHop>` cloning during DFS. `DEFAULT_MAX_TRACE_BRANCHES = 256` (configurable via `.with_max_branches(n)`) bounds memory and latency on wide $W^D$ ECMP fabrics while `TraceDag::materialize_traces()` produces backwards-compatible `Vec<Trace>` results.

## 5. Zero-Allocation `DataplaneInterner` Ordinals & Cached `ZonePolicyIndex`

- **`CompactVisitKey` (16 bytes, `Copy`):** Replaces heap-allocated `(String, String, Option<String>)` and MPLS `(String, Vec<u32>)` loop-detection keys with `DataplaneInterner` ordinals (`NodeId`, `GlobalVrfId`, `GlobalIfaceId`), stored in a reusable `Vec<CompactVisitKey>` LIFO stack with a `u64` bloom filter fast-reject.
- **`CompiledFailureMask` & `CompiledUrpf`:** Compiled once per trace invocation into `FxHashSet<NodeId>` / `FxHashSet<GlobalIfaceId>` and `FxHashMap<GlobalIfaceId, UrpfMode>` for `O(1)` zero-allocation hot-path lookups.
- **Pre-indexed `O(1)` Topology Maps on `Dataplane`:** `tunnel_edges_by_src`, `link_local_neighbors`, and `l3_peer_by_src_node` eliminate linear scans over `topology.tunnel_edges` and `topology.layer3.edges()`, populating `next_hop_iface` on every `TraceHopStep::Transmitted`.
- **Cached `ZonePolicyIndex`:** Lazily indexed per device in `DataplaneInner::zone_policy_indices` (`OnceLock<FxHashMap<NodeId, Arc<ZonePolicyIndex>>>`), accounted in `DataplaneMemoryStats::zone_policy_index_bytes`, and queried by `check_zone_policy`, `check_accept_zone_policy`, and `evaluate_zone_pair_full_with_index` in `O(1)` zone resolution + `O(|applicable|)` rule evaluation.

## 6. Single-Pass Server Enrichment & Zero-Unpack `PackedVrfRib` LPM Attribution

- `hier_config_server::reachability::engine::execute_trace_mode` configures `TracerouteEngine` once with all request flags (`packet_size_bytes`, `df_bit`, `dscp`, `ttl`, `mpls_label_stack`, `fail_nodes`, `fail_edges`, `stateful_firewall`, `check_ipv6_pmtud`) and executes a single `trace_witness` / `trace_bidirectional_witness` pass.
- Symbolic and cohort-matrix witness replays call `HeaderSpace::sat_witness` + `TracerouteEngine::trace_witness` directly so `dscp` and `ttl` constraints match the concrete oracle 1-to-1.
- `enrich_trace_hops` matches typed `TraceHopStep` enum variants directly (zero JSON string-tag re-parsing) and resolves exact `(matched_prefix, route_protocol)` via `Dataplane::lookup_lpm_route_provenance`, querying `PackedVrfRib` + `RouteArena` by longest-prefix match without unpacking `VrfRib`.
