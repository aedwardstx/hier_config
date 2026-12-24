# Network Analysis

!!! warning "Experimental Preview API (`hier_config.experimental`)"
    The vendor-neutral IR, topology, dataplane, and verification APIs live under `hier_config.experimental` and emit a one-time `HierConfigExperimentalWarning` (`FutureWarning` subclass) on first import. Signatures and schemas may change across minor `4.x` releases while this subsystem matures. Silence the warning in scripts/CI via `warnings.filterwarnings("ignore", category=HierConfigExperimentalWarning)` or `HIER_CONFIG_SILENCE_EXPERIMENTAL=1`.

`hier_config` includes an in-process, multi-device network verification engine implemented in pure Rust (`hier_config_topology`, `hier_config_dataplane`, and `hier_config_questions`) and exposed to Python with zero external runtime dependencies beyond `pydantic`.

You can assemble device configurations from multiple vendors into a `NetworkSnapshot`, synthesize Layer 1/2/3, VXLAN, MLAG/vPC, VRRP/HSRP, and IPsec/GRE overlay topology graphs, converge static, OSPF (including stub/NSSA areas and E1/E2 external redistribution), IS-IS, EIGRP, RIP, BGP (including confederations, dynamic peers, and VRF route-target leaking), and EVPN/VXLAN routing tables, trace concrete packets (with ACL object-groups, NAT, PBR, and object trackers), run symbolic BDD all-packets reachability, loop detection, multipath consistency, and ACL equivalence/shadowing checks, verify BGP route policies symbolically with the pure-Rust Minesweeper engine, declare reusable intent checks with `NetworkAuditSuite`, and preview the blast radius of a `WorkflowRemediation` before pushing a change.

## Quickstart: The Unified `Network` API

For the cleanest day-to-day developer experience, use `Network` + `Packet` (concrete packets) + `Traffic` (symbolic flow spaces). It opens directories lazily by default, supports Python container operations (`len(net)`, `"fw-01" in net`, `iter(net)`), per-device handles (`net["fw-01"]`), positional glob selectors (`"fw-*"`), four domain namespaces (`routing`, `security`, `topology`, `hygiene`), strongly-typed `QueryResult[T]` collections, and true Copy-on-Write staging (`stage()` / `stage_cli()`) paired with `WorkflowRemediation`:

```python
from hier_config.experimental import Network, NetworkAuditSuite, Packet, Traffic, Verdict

net = Network.open("./snapshot_dir")  # Lazy by default; supports len(net), "fw-01" in net, iter(net)

# Positional glob selectors, safe TraceResult/PolicyPathResult with Verdict enum & VRF support
pkt = Packet.tcp("10.10.1.1", "10.10.2.10", dport=443, flags="S")
trace = net.trace("r1", pkt, vrf="default")
trace.assert_accepted()
assert trace.verdict == Verdict.PROVEN
path = net.policy_path("r1", pkt, vrf="default")
print(path.forward_path_count, path.asymmetric_return_risk, path.minimal_cut_set)

# Strongly-typed QueryResult[T] collections & lazy NetworkAuditSuite
net.routing.bgp_sessions("r*").assert_all(lambda s: s.is_established)
net.security.shadowed_rules("fw-*").assert_empty()
audit = net.audit(NetworkAuditSuite().assert_bgp_adjacency("r1-r2", "r1", "r2"))
assert audit.all_passed

# First-class StagedNetwork: query directly on staged, scoped diff_reachability + concrete broken flows
staged = net.stage_cli({"fw-01": "no ip access-list extended UNUSED_ACL\n"})
staged.security.shadowed_rules("fw-01").assert_empty()
staged.diff_reachability(Traffic.tcp(dst="10.10.2.0/24", dport=443)).assert_no_regressions()
for host, workflow in staged.remediations().items():
    print(host, workflow.remediation_text())
```

## Low-Level Engine: Building a `NetworkSnapshot`

Add vendor `HConfig` trees directly with `add_hconfig()` (which lowers each device via `NeutralConfig`), or insert pre-built `NeutralConfig` objects with `add_device()`. Optionally register explicit Layer 1 physical cables with `add_layer1_edge()` and end-hosts with `add_host()`:

```python
from hier_config import HConfig, Platform
from hier_config.experimental import Flow, NetworkSnapshot

r1 = HConfig.from_text(
    Platform.CISCO_IOS,
    """\
hostname r1
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.252
 no shutdown
!
ip route 198.51.100.0 255.255.255.0 192.0.2.2
""",
)

r2 = HConfig.from_text(
    Platform.ARISTA_EOS,
    """\
hostname r2
interface Ethernet1
 no switchport
 ip address 192.0.2.2/30
 no shutdown
!
interface Loopback0
 ip address 198.51.100.1/32
""",
)

snapshot = NetworkSnapshot()
snapshot.add_hconfig("r1", r1)
snapshot.add_hconfig("r2", r2)
snapshot.add_layer1_edge("r1", "GigabitEthernet0/0", "r2", "Ethernet1")
```

Inspect registered devices and hosts with `snapshot.device_names()` and `snapshot.host_names()`.

## L1, L2, and L3 Topology Synthesis

`NetworkSnapshot` synthesizes active topology edges at all three layers:

- `snapshot.layer1_edges()` — returns `(node1, interface1, node2, interface2)` tuples for active physical links.
- `snapshot.layer2_edges()` — returns `(node1, interface1, vlan1, node2, interface2, vlan2)` tuples derived from VLANs, trunks, and LAGs.
- `snapshot.layer3_edges()` — returns `(node1, interface1, ip1, node2, interface2, ip2, prefix, vrf)` tuples derived from shared subnets and point-to-point links.
- `snapshot.edges(edge_type="layer3", nodes=None)` — returns `"layer1"`, `"layer2"`, or `"layer3"` edges as a sorted `AnswerTable`.

```python
l3_edges = snapshot.layer3_edges()
assert len(l3_edges) > 0

edges_table = snapshot.edges("layer3")
for row in edges_table.rows():
    print(row)
```

## Demand-Driven `LazySnapshot` ("Working in Reverse")

When querying a large local snapshot directory for scoped checks (e.g. auditing one firewall's ACLs, checking one router's BGP peers, or tracing a path through one site), `LazySnapshot` defers reading and parsing configs until a question actually requires them:

```python
import json
from hier_config.experimental import Flow, LazySnapshot

# Scans directory entries only (< 1 ms); reads & parses zero config files upfront
lazy = LazySnapshot.from_dir("./snapshot_dir")

# Tier 0 (Node-Local): reads & parses ONLY fw-01; skips topology and dataplane
flr = lazy.filter_line_reachability(nodes=["fw-01"])

# Tier 1 (1-Hop Peers): hydrates edge-01 + immediate L1/subnet peers only
bgp = lazy.bgp_session_compatibility(nodes=["edge-01"])

# Tier 2 (Scoped Path): hydrates only the connected Cone of Influence
trace = lazy.traceroute("edge-01", Flow("10.10.1.1", "10.10.2.10", dst_port=443))

# Inspect hydration & pull-tier telemetry, or materialize into an eager NetworkSnapshot
print(json.loads(lazy.stats_json()))
full_snapshot = lazy.materialize()
```

Both `NetworkSnapshot` (eager bulk load) and `LazySnapshot` (on-demand 4-tier pull) execute against the exact same Rust core engine and produce identical `AnswerTable` results.

## The 10 Core Reachability & Session Verification Workflows

The dataplane and verification stack unifies ten day-to-day network engineering workflows across Python, Rust, REST, Studio UI, and MCP:

| # | Workflow | Primary Entrypoints | Key Capabilities |
|---:|---|---|---|
| **1** | **Concrete Bidirectional Traceroute** | `net.trace()`, `snapshot.bidirectional_traceroute()`, `POST /reachability/analyze` (`mode="trace"`) | Full 5-tuple + DSCP/TCP-flags + optional L7 (`http_host`, `tls_sni`, `http_url`), forward ECMP DAG + reverse stateful session/NAT return DAG, `ignore_filters` routing-vs-ACL isolation. |
| **2** | **Symbolic All-Packets BDD Proof** | `snapshot.reachability()`, `POST /reachability/analyze` (`mode="symbolic"`) | Simultaneous proof over the IPv4/IPv6 header space, emitting concrete witness packets and compact disjoint header cubes (`summarize_header_space`). |
| **3** | **Stateful Return vs. Asymmetric Drop** | `net.policy_path()`, `snapshot.bidirectional_reachability()` | Distinguishes `StatefulSessionPermitted` return paths from `AsymmetricFirewallDrop` when ECMP or unsynchronized HA firewalls strand reverse traffic without session state. |
| **4** | **Multi-Hop & Inside-Tunnel BGP / Session Bring-Up** | `snapshot.bgp_session_status()`, `verify_bgp_session_reachability` | Hardware-faithful `TCP/179` SYN + SYN-ACK verification across non-passive initiators, `ebgp-multihop` & GTSM `ttl-security` hop budgets across all ECMP branches, zero-NAT 5-tuple check, CoPP/`lo0` filters, BFD fate-sharing, and parent tunnel gating. |
| **5** | **IPv6 Dual-Stack, Link-Local & PMTUD Auditing** | `net.trace()`, `test_filters()`, `reachability()` | Scoped `fe80::%iface` link-local endpoints, RFC 8950 IPv4-over-IPv6 next-hops, automatic IPv4 vs. IPv6 policy-drift detection, stateful NAT64 (`64:ff9b::/96`), SRv6 `uSID`, and `ICMPv6 Type 2 (Packet Too Big)` + `Type 135/136 (ND)` ACL checks. |
| **6** | **MPLS Label-Stack, Transit ACL & Encap MTU** | `TracerouteEngine::trace_mpls`, `mpls_lfib()`, `vxlan_underlay_reachability()` | Explicit `MplsLspBroken` on incomplete LDP/SR-MPLS LSPs, `MplsBypassedL3Acl` hop annotations on label-switched P-routers, and encapsulation-aware MTU checks (`packet_size + 4 * labels`, `+50B` VXLAN, SRv6, IPsec) with `MtuExceeded`. |
| **7** | **Policy-Based Routing (PBR) & FBF Failover** | `pbr_policies()`, `net.policy_path()`, `snapshot.reachability()` | `deny` `bypass` terms (immediate FIB fallback), ordered `PbrNextHop` lists with live `TrackEvaluator` + non-default L3 reachability failover, `default_next_hop` (fires only when explicit FIB lookup misses), `set_interface`, and cross-VRF Junos FBF. |
| **8** | **Mandatory / Forbidden Waypoint & NFV Chaining** | `PathConstraints`, `nfv_chains()`, `assert_traffic_traverses_nfv` | Proves all ECMP paths traverse required firewall/IPS waypoints (`required_transit_nodes`), avoid `forbidden_nodes`, and pass inline transparent L2 bump-in-the-wire NFV ACLs. |
| **9** | **Failure What-If & Change Blast Radius** | `net.stage()`, `net.stage_cli()`, `diff_reachability()`, `fail_nodes` / `fail_edges` | Zero-mutation CoW config staging and ephemeral link/node failure simulation quantifying `NewlyPermitted`, `NewlyDropped`, and `DispositionChanged` cohorts. |
| **10** | **Root-Cause-Attributed Intent Auditing** | `NetworkAuditSuite`, `AssertionFailureDiagnosis` | Pinpoints exact blame (`device`, `interface`, `vrf`, `rule_name`, `rule_seq`), witness 5-tuple + hop summary, and `AdjacencyObstructionReport` control-plane stage disambiguation. |

## Concrete Traceroute (`Flow` and `Trace`)

Construct a concrete packet header with `Flow` and trace it hop-by-hop across the converged FIBs and ACLs using `traceroute()` (returns `list[Trace]` covering ECMP branches) or `traceroute_table()` (returns an `AnswerTable` suitable for assertions):

```python
flow = Flow(
    "192.0.2.1",
    "198.51.100.1",
    ip_protocol=6,
    src_port=49152,
    dst_port=443,
)

traces = snapshot.traceroute("r1", flow)
for trace in traces:
    print(trace.disposition, trace.hops, trace.is_accepted)
```

Each `Trace` exposes `disposition` (e.g. `"accepted"`, `"denied_in"`, `"denied_out"`, `"no_route"`, `"loop"`), `hops` (`["<node>(<vrf>)", ...]`), `hop_count`, `is_accepted`, `is_successful`, and `to_json()`.

## Symbolic BDD Reachability

Instead of probing one packet at a time, `snapshot.reachability()` uses a pure-Rust Binary Decision Diagram (BDD) engine to reason over the entire IPv4/IPv6 header space simultaneously, returning an `AnswerTable` with concrete witness flows for each reachable or dropped equivalence class:

```python
table = snapshot.reachability(
    start_node="r1",
    dst_ips=["198.51.100.0/24"],
    ip_protocols=[6],
    dst_ports=[443],
)
print(table.columns())
print(table.rows())
```

Optional filters include `start_node`, `start_vrf`, `start_interface`, `src_ips`, `dst_ips`, `ip_protocols`, `src_ports`, `dst_ports`, `ip_version`, `actions`, `max_hops`, and `max_bdd_nodes`.

## Differential Reachability & `WorkflowRemediation`

To compare two snapshots directly, call `reference_snapshot.differential_reachability(candidate_snapshot, ...)`.

For single-device or multi-device change validation, `WorkflowRemediation.differential_reachability()` automatically compares `running_config` against `running_config.future(remediation_config)`:

```python
from hier_config import HConfig, Platform, WorkflowRemediation

running = HConfig.from_text(
    Platform.CISCO_IOS,
    """\
hostname edge1
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.252
 no shutdown
!
ip route 198.51.100.0 255.255.255.0 192.0.2.2
""",
)

intended = HConfig.from_text(
    Platform.CISCO_IOS,
    """\
hostname edge1
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.252
 no shutdown
""",
)

workflow = WorkflowRemediation(running, intended)
diff_table = workflow.differential_reachability(
    "edge1",
    dst_ips=["198.51.100.0/24"],
)
for row in diff_table.rows():
    print(row)
```

Pass `context_snapshot=snapshot` to clone peer devices, hosts, and Layer 1 wiring into both the before and after snapshots while replacing `device_name` with the running and future configurations.

### Two-Snapshot Differential Analysis & What-If Forks

Every question in the catalog can be executed differentially across a **reference** (baseline) and **candidate** (proposed) snapshot via `dispatch_question_differential`, `hcfg query --reference <REF> -s <CAND>`, `POST /api/v1/snapshots/{id}/questions` (with `"reference": "<ref_id>"`), or the MCP `query_topology_and_ribs` tool:

- **Generic Table Diff (`diff_tables`):** Classifies columns into `key`, `value`, and `info` roles (`AnswerColumn.role`), joins on keys with `key_presence` (`both`, `only_in_candidate`, `only_in_reference`), emits `candidate_*` / `reference_*` value columns, flags duplicate keys (`ambiguous_key`), and supports `include_unchanged`, `include_one_table_keys`, and post-diff `exclusions`.
- **Specialized Cross-Snapshot Questions:** `reachability` (with `ignore_filters`, transit-node path constraints, `invert_search`, `max_traces`, and per-snapshot trace counts), `differential_traceroute` (side-by-side flow trace reporting the first divergent hop), `compare_filters`, `search_filters` (`increased`/`decreased` permitted header space), `compare_route_policies`, and `compare_peer_group_policies`.
- **Copy-on-Write What-If Forks (`SnapshotFork`):** Deactivate or restore nodes/interfaces, drop Layer 1 links, and merge added/overwritten device configs in memory (`LoadedDataset::fork`, `hcfg query --fork`, `POST /api/v1/snapshots/{id}/fork`, MCP `fork_snapshot` / `delete_snapshot`). Forks compose cleanly when restoring deactivations on a fork-of-a-fork.

## ACL Evaluation, Shadowing, and Config Hygiene

Evaluate ACLs against a specific packet or scan for shadowed / unreachable filter lines across the snapshot:

- `snapshot.test_filters(flow, nodes=None, filters=None)` — evaluates matching IPv4/IPv6 ACLs (including expanded object-groups) against `flow` and reports the matching line and action.
- `snapshot.filter_line_reachability(nodes=None, filters=None, max_bdd_nodes=None)` — uses BDD analysis to detect ACL lines shadowed by earlier entries or independently unmatchable.
- `snapshot.undefined_references(nodes=None)` — reports references to undefined ACLs, prefix lists, route-maps, or VRFs.
- `snapshot.unused_structures(nodes=None)` — reports defined structures that are never referenced.

During concrete traceroute and symbolic reachability analysis, the dataplane also evaluates configured static/pool source and destination NAT rules, Policy-Based Routing (PBR) next-hop overrides, and IP SLA / object trackers.

```python
shadowed = snapshot.filter_line_reachability()
undef = snapshot.undefined_references()
unused = snapshot.unused_structures()
```

## Multi-Epoch 4-Stage Control-Plane, Tunnel & Overlay Convergence

When building the dataplane for a `NetworkSnapshot`, `hier_config_dataplane` executes a deterministic **Multi-Epoch 4-Stage Convergence Loop** (`Stages 0..=3`, bounded by `Epoch 1..=8` and `MAX_CONTROL_PLANE_ITERATIONS`) so underlay routing, dynamic tunnels, and inside-tunnel overlays converge in hardware-faithful order:

1. **Stage 0 — L1/L2, MLAG, STP & FHRP Gateways:** Synthesizes physical L1 wiring, VLAN trunks/LAGs, STP port states, MLAG peer-links, and VRRP (`proto 112`) / HSRP (`UDP/1985, 2029`) active gateway elections (flagging ACL-blocked FHRP dual-Active split-brain risks and tracked-object priority decrements).
2. **Stage 1 — Underlay IGP & Transport Label Convergence:** Converges connected routes, tracked static routes, OSPFv2/v3 (`proto 89`, stub/totally-stubby/NSSA areas, MTU, area-flags, auth, virtual-links, and L3VPN sham-links), IS-IS Level 1/2 (including padded-IIH MTU and BFD fate-sharing), EIGRP (`proto 88`), RIP/RIPng (`UDP/520`), LDP (`UDP/646` discovery + `TCP/646` transport IP), SR-MPLS Prefix-SIDs / Flex-Algo / TI-LFA, SRv6 `uSID` locators, and RSVP-TE (`proto 46`).
3. **Stage 2 — Underlay-Verified Tunnel Synthesis (`fvrf` GRE, IPsec/VTI/DMVPN, SD-WAN & VXLAN):** Brings up `TunnelEdge`s in front-door VRFs (`fvrf`) over **both IGP and BGP FIBs** only when underlay packets (`GRE proto 47`, `IKE UDP/500, 4500`, `ESP proto 50`, `VXLAN UDP/4789`) pass transit ACLs, zone firewalls, and NAT-T checks. Enforces **Recursive-Tunnel Loop Rejection (`TunnelRecursiveRoutingLoop`)** when a tunnel's destination resolves back through the tunnel itself, and holds dependent overlay sessions `DOWN` with `BlockedByParentTunnelDown` whenever the parent tunnel is obstructed.
4. **Stage 3 — BGP / MP-BGP / EVPN Convergence & Multi-Epoch Re-Entry:** Verifies single-hop, multi-hop, and inside-tunnel BGP (`TCP/179` SYN + SYN-ACK from non-passive initiators, `ebgp-multihop` & GTSM `ttl-security` hop budgets across all ECMP paths, zero-NAT 5-tuple invariant, inbound interface/NACL filters, CoPP/`lo0` filters, and BFD `UDP/3784`/`4784` fate-sharing), converges IPv4/IPv6 unicast, `vpnv4`/`vpnv6` 3-label L3VPN, and EVPN Type-2/3/5 routes (gated on `UDP/4789` VTEP reachability), and re-enters Stages 1–3 whenever newly learned BGP underlay routes unlock additional `fvrf` tunnels and inside-tunnel OSPF/EIGRP/BGP/PIM/BFD sessions.

### Control-Plane Packet Verification Semantics, MPLS Transit ACLs & PBR

- **Control-Plane Packet Path:** Locally originated routing/tunnel packets bypass the originator's outbound user data ACL, traverse all intermediate transit hops' ingress and egress ACLs, zone firewalls, and NAT rules, and are evaluated against the receiver's inbound physical/tunnel interface ACL plus Control Plane Policing (`CoPP` / Junos `lo0.0`) filters.
- **MPLS Label-Switched Core Semantics:** Label-switched packets (`label_stack.len() > 0`) traversing intermediate P-routers bypass transit IPv4/IPv6 L3 interface ACLs (recording `MplsBypassedL3Acl` on the hop), enforce `packet_size + 4 * label_stack.len()` link MTU (`FlowDisposition::MtuExceeded`), and surface `FlowDisposition::MplsLspBroken` if an LDP or SR-MPLS LSP has a missing label binding mid-core.
- **Policy-Based Routing (`pbr_policies`):** Both concrete `TracerouteEngine` and symbolic `SymbolicReachabilityEngine` evaluate IPv4 and IPv6 PBR/FBF policies with `deny` `bypass` sequences, multi-ACL / prefix-list / DSCP / packet-length matchers, ordered `PbrNextHop` targets gated by object trackers and non-default FIB reachability, `default_next_hop` fallback, `set_interface` point-to-point/GRE steering, and `snapshot.pbr_policies()` status reporting.

Query the converged per-VRF RIBs with `snapshot.routes()` (filtering by protocols such as `"connected"`, `"static"`, `"ospf"`, `"ospf_inter_area"`, `"ospf_e1"`, `"ospf_e2"`, `"isis_l1"`, `"isis_l2"`, `"eigrp"`, `"eigrp_external"`, `"rip"`, `"ebgp"`, `"ibgp"`, `"evpn_type5"`), or use the specialized Batfish-analogous inspection methods:

```python
bgp_routes = snapshot.routes(
    nodes=["r1"],
    vrfs=["default"],
    protocols=["ebgp"],
)
for row in bgp_routes.rows():
    print(row)

lpm = snapshot.lpm_routes("198.51.100.1", node="r1", vrf="default")
bgp_rib = snapshot.bgp_rib(node="r1", vrf="default")
owners = snapshot.ip_owners()
```

Inspect routing protocol adjacencies, RIBs, IP ownership, and fabric overlays directly from Python:

- `snapshot.ip_owners()` — reports active IP-to-`(node, vrf, interface)` ownership across interfaces, hosts, and elected VRRP/HSRP virtual IPs.
- `snapshot.lpm_routes(ip, *, node=None, vrf=None)` — performs longest-prefix-match lookup for `ip` across `(node, vrf)` main RIBs.
- `snapshot.bgp_rib(*, node=None, vrf=None)` — returns converged BGP Loc-RIB `BEST` and `BACKUP` routes with AS-path, MED, local preference, communities, and peer metadata.
- `snapshot.bgp_session_compatibility(nodes=None)` — checks AS alignment, reciprocal neighbor configuration, TCP MD5 password match, administrative status, and L3/RIB peer reachability (`UNIQUE_MATCH`, `NO_REMOTE_AS`, `INCOMPATIBLE`).
- `snapshot.ospf_session_compatibility(nodes=None)` — checks Layer 3 adjacency, OSPF area agreement, and passive-interface status (`UNIQUE_MATCH`, `PASSIVE`, `AREA_MISMATCH`, `INCOMPATIBLE`).
- `snapshot.isis_edges(nodes=None)` — returns established Level 1 / Level 2 IS-IS neighbor adjacencies with area IDs, system IDs, levels, and circuit network types.
- `snapshot.isis_session_compatibility(nodes=None)` — diagnoses IS-IS interface adjacency compatibility (`UNIQUE_MATCH`, `PASSIVE`, `AREA_MISMATCH`, `LEVEL_MISMATCH`, `NETWORK_TYPE_MISMATCH`, `AUTH_MISMATCH`, `INCOMPATIBLE`).
- `snapshot.eigrp_edges()` — returns established directed EIGRP neighbor adjacencies with ASN, VRF, and endpoint interfaces/IPs.
- `snapshot.vxlan_edges()` — returns directed VXLAN L2/L3 VNI overlay edges between VTEPs.
- `snapshot.evpn_rib(*, node=None)` — returns converged EVPN Type-2, Type-3, and Type-5 routes per VTEP.
- `snapshot.vxlan_vni_properties()` — returns configured L2/L3 VXLAN VNI properties (VLAN/VRF bindings, VTEP IPs, flood lists, RDs, and route targets).
- `snapshot.mlag_properties()` — returns MLAG/vPC domain properties and synthesized peer pairings.
- `snapshot.vrrp_hsrp_properties()` — returns VRRP/HSRP group configuration and active gateway election state.
- `snapshot.ipsec_edges()` — returns directed IPsec tunnel overlay edges.

## Device-Class Capabilities (STP, Firewall Zones, Load Balancers, NFV/SD-WAN, and Linux `tc` QoS)

Beyond routers and L3 fabrics, `NetworkSnapshot` exposes five additional device-class verification modules implemented in pure Rust:

- `snapshot.stp_topology(*, vlans=None, nodes=None)` — synthesizes per-VLAN Spanning Tree Protocol (STP/RSTP/MSTP) root bridge elections and switchport roles (`root`, `designated`, `blocked`), forwarding states, and path costs.
- `snapshot.zone_policies(*, nodes=None, src_zones=None, dst_zones=None)` — lists modeled security-zone firewall policy rules (Fortinet FortiOS, Juniper SRX, Cisco IOS ZBF) alongside stateful bidirectional session evaluation via `snapshot.bidirectional_traceroute(start_node, flow)`.
- `snapshot.virtual_servers(*, nodes=None, vips=None)` — reports load-balancer virtual servers (VIPs), backend pools (F5 BIG-IP, A10 ACOS, HAProxy), SNAT modes, and live healthy backend members gated by object trackers.
- `snapshot.nfv_chains(*, nodes=None)` — lists synthesized transparent L2/SFC bump-in-the-wire inline NFV hops (with inline ACLs and DSCP rewrites) attached to L3 adjacencies.
- `snapshot.sdwan_paths(*, src_nodes=None, dst_nodes=None, dst_ip=None, dscp=None)` — evaluates SD-WAN overlay path selections across site pairs under SLA classes and preferred/backup transport colors.
- `snapshot.linux_tc_qos(node, egress_iface, src_ip, dst_ip, protocol="tcp", src_port=None, dst_port=None, dscp=0, fwmark=0)` — classifies a concrete packet flow through a Linux device interface's egress `tc` qdisc/class/filter hierarchy (`htb`, `tbf`, `fq_codel`, `prio`, `flower`/`u32`/`fw`). Parse Linux `ip`/`iptables-save`/`nftables`/`tc` snippets directly into a `NeutralConfig` with `NeutralConfig.from_linux_text(text)`, or deserialize modeled `NeutralConfig` JSON envelopes via `NeutralConfig.from_json(json_str)`.

## Policy-Path Awareness, Resiliency, Control-Plane Security & Site Symmetry

`NetworkSnapshot` also exposes five high-level operational verification queries built directly on the converged dataplane and vendor-neutral IR:

- `snapshot.policy_path(start_node, flow, *, start_vrf="default", start_interface=None, bidirectional=True, max_hops=None)` — traces forward and stateful reverse ECMP paths with per-hop VRF, ingress/egress interfaces and security zones, pre-/post-NAT 5-tuples, matched ACL/zone-policy rules and actions, asymmetric stateful return-path risk, exact minimal enforcement cut-set, and epistemic verdict.
- `snapshot.find_resiliency_issues(*, nodes=None, min_bandwidth_bps=None, max_detection_ms=None, max_recovery_ms=None)` — zero-config resiliency scanner detecting single-link/single-device SPOFs (Tarjan bridges), MLAG orphan ports, untracked static routes, FHRP/STP tromboning, post-failure asymmetric stateful firewall failover, OSPF/BGP/IS-IS + BFD recovery-timer SLO violations, and post-failover LAG/path bandwidth degradation.
- `snapshot.control_plane_security(*, nodes=None, require_max_prefix_on_ibgp=True, require_auth_on_ibgp=True, check_copp=True)` — audits BGP `maximum-prefix` limits, MD5/TCP-AO session authentication presence and reciprocal mismatches, eBGP inbound/outbound policy guards, and Control Plane Policing (`CoPP`) / protect-RE filters.
- `snapshot.simulate_route_leak(target_node, *, scenario="rfc1918", prefix=None, vrf="default", origin_as=65500, quarantine_nodes=None)` — injects simulated RFC 1918 (`"rfc1918"`), default-route (`"default"`), or more-specific hijack (`"hijack"`) BGP leaks and quantifies affected devices/VRFs with optional quarantine simulation.
- `snapshot.site_symmetry(*, nodes=None, site_map=None, site_delimiter="-", snowflake_max_size=1)` — computes IP/ASN/hostname-agnostic structural fingerprints, clusters isomorphic sites into canonical cohorts, and flags drifted "snowflake" sites with nearest-cohort Jaccard similarity and missing/extra feature diffs.

Five self-contained executable scenarios under `examples/` (each with its own `configs/`, `intended/`, `layer1_topology.json`, and colored `run.py` entrypoint) demonstrate multi-vendor OSPF change-impact analysis, STP ring failover with stateful firewalling and VIP load balancing, Linux `tc`/SD-WAN/NFV service chaining, lazy-scale ACL hygiene with policy-path cut-sets, and site-symmetry snowflake detection with BGP route-leak simulation:

```bash
uv run --no-sync python examples/01_multivendor_change_impact/run.py
uv run --no-sync python examples/02_l2_stp_firewall_and_vip_lb/run.py
uv run --no-sync python examples/03_linux_qos_nfv_and_sdwan/run.py
uv run --no-sync python examples/04_lazy_scale_acl_audit_and_policy_path/run.py
uv run --no-sync python examples/05_site_symmetry_resiliency_and_bgp_security/run.py
```

```python
from hier_config.experimental import NetworkSnapshot, NeutralConfig

linux_cfg = NeutralConfig.from_linux_text(
    """\
ip addr add 192.0.2.1/24 dev eth0
tc qdisc add dev eth0 root handle 1: htb default 20
tc class add dev eth0 parent 1: classid 1:10 htb rate 100mbit ceil 200mbit prio 1
tc class add dev eth0 parent 1: classid 1:20 htb rate 10mbit prio 2
tc filter add dev eth0 protocol ip parent 1: prio 1 flower ip_tos 0xb8 classid 1:10
"""
)

snapshot = NetworkSnapshot()
snapshot.add_device("linux1", linux_cfg)

qos_table = snapshot.linux_tc_qos(
    "linux1",
    "eth0",
    "192.0.2.10",
    "198.51.100.10",
    protocol="tcp",
    dst_port=443,
    dscp=46,
)
print(qos_table.rows())
```

## Declarative Network Audit DSL (`NetworkAuditSuite`)

For CI gates and pre-change verification, `NetworkAuditSuite` provides a composable assertion DSL that resolves CIDR prefixes (`"192.0.2.0/24"`), devices (`"device:r1"`), VRFs (`"vrf:r1:default"`), and interfaces (`"iface:r1:Ethernet1"`) directly against a `NetworkSnapshot` and returns a deterministic `AuditReport` of `AuditFinding` entries (complete with concrete witness `Flow` and `Trace` proofs or counterexamples):

```python
from hier_config.experimental import NetworkAuditSuite

report = (
    NetworkAuditSuite()
    .assert_network_can_reach(
        "net_a_reaches_net_z",
        "192.0.2.0/25",
        "198.51.100.0/24",
        ip_protocols=[6],
        dst_ports=[443],
        require_all_headers=True,
    )
    .assert_network_cannot_reach(
        "net_a_isolated_from_net_x",
        "192.0.2.0/25",
        "203.0.113.0/24",
    )
    .assert_isis_adjacency("r1_r2_isis", "r1", "r2", expected_level="level_1_2")
    .assert_bgp_adjacency("r1_r2_bgp", "r1", "r2", expected_as_pair=(65001, 65002))
    .assert_ospf_adjacency("r1_r2_ospf", "r1", "r2", expected_area=0)
    .assert_l3_adjacency("r1_r2_l3", "r1", "r2")
    .assert_no_protocol_adjacency("no_edge_bgp", "bgp", "r1", "r3")
    .assert_no_forwarding_loops("no_loops")
    .assert_multipath_consistency("ecmp_consistent", "device:r1", "198.51.100.0/24")
    .assert_no_shadowed_acls("no_shadowed_acls")
    .assert_zero_undefined_references("no_undef_refs")
    .evaluate(snapshot)
)

report.raise_for_failure()
print(report.to_json())
```

To verify that a candidate configuration change does not break protected flows, register `assert_no_connectivity_regression()` and call `evaluate_differential(reference_snapshot, candidate_snapshot)`:

```python
diff_report = (
    NetworkAuditSuite()
    .assert_no_connectivity_regression(
        "protect_a_to_z",
        [("192.0.2.0/25", "198.51.100.0/24")],
    )
    .evaluate_differential(reference_snapshot, candidate_snapshot)
)
diff_report.raise_for_failure()
```

#### Soft Assertions, `pybatfish` Parity & Beyond-Batfish Assertions

Any assertion in a `NetworkAuditSuite` can be marked `"severity": "soft"` (warning-only: tracked in `AuditReport.soft_failed_count`, rendered as `[WARN]` in text, `"level": "warning"` in SARIF, and `<system-out>` in JUnit without failing CI).

| Assertion (`NetworkAssertion`) | Scope | Parity / Capability |
|---|---|---|
| `no_duplicate_router_ids` | Single snapshot | `pybatfish` `assert_no_duplicate_router_ids` (BGP/OSPF/IS-IS) |
| `filter_has_no_unreachable_lines` | Single snapshot | `pybatfish` `assert_filter_has_no_unreachable_lines` (scoped by node/filter) |
| `has_route` / `has_no_route` | Single snapshot | `pybatfish` `assert_has_route` / `assert_has_no_route` |
| `zone_segmentation` | Single snapshot | **Beyond Batfish** — symbolic inter-zone isolation matrix |
| `no_new_exposure` | Differential | **Beyond Batfish** — fails on any newly permitted flow in candidate vs reference |
| `route_stability` | Differential | **Beyond Batfish** — bounds FIB churn (`max_changes`) across snapshots |
| `fhrp_consistency` | Single snapshot | **Beyond Batfish** — VRRP/HSRP VIP agreement and single-active gateway check |
| `management_baseline` | Single snapshot | **Beyond Batfish** — SSHv2, VTY ACLs, no Telnet/HTTP hardening |
| `mtu_consistency` | Single snapshot | **Beyond Batfish** — L3 link endpoint MTU agreement and optional `min_mtu` floor |
| `n_minus_one_resilience` | Single snapshot | **Beyond Batfish** — N-1 link/node single-point-of-failure check |

## Assertions for CI and Pre-Change Gates

Every question returns an `AnswerTable` (`question`, `columns()`, `rows()`, `to_json()`, `len()`, `bool()`). Pass an `AnswerTable` to the built-in assertion helpers to get an `AssertionResult` (`passed`, `assertion`, `message`, `failing_rows()`, `raise_for_failure()`). Failing `AuditFinding` and server `AssertionItem` entries also carry structured `AssertionFailureDiagnosis` root-cause metadata (`failure_kind`, blamed `device` / `interface` / `vrf` / `rule_name` / `rule_seq`, concrete witness 5-tuple + hop summary, and `AdjacencyObstructionReport` control-plane stage disambiguation) so operators immediately see *which* ACL line, firewall zone rule, MTU bottleneck, or obstructed tunnel caused an intent check to fail:

```python
from hier_config.experimental import (
    assert_all_flows_accepted,
    assert_no_flows_accepted,
    assert_no_shadowed_filter_lines,
    assert_zero_undefined_references,
)

# Assert critical traffic is accepted
trace_table = snapshot.traceroute_table("r1", flow)
assert_all_flows_accepted(trace_table).raise_for_failure()

# Assert blocked traffic is never accepted
blocked = snapshot.reachability(
    start_node="r1",
    dst_ips=["203.0.113.0/24"],
    actions=["accepted"],
)
assert_no_flows_accepted(blocked).raise_for_failure()

# Assert ACL hygiene and referential integrity
assert_no_shadowed_filter_lines(
    snapshot.filter_line_reachability()
).raise_for_failure()
assert_zero_undefined_references(
    snapshot.undefined_references()
).raise_for_failure()
```

## Minesweeper Symbolic Route-Policy Verification, Analysis & Introspection

`NetworkSnapshot` also exposes the pure-Rust Minesweeper symbolic BGP route-policy verifier (zero external SMT solver dependencies), dataplane loop/multipath/filter analysis questions, fleet introspection/outlier diagnostics, and Batfish specifier resolution:

- `snapshot.search_route_policies(policy_name, action="permit", prefix=None, min_prefix_len=None, max_prefix_len=None, node=None)` — symbolically searches all feasible paths through a BGP route policy to synthesize a concrete witness route producing `action` (`"permit"` or `"deny"`).
- `snapshot.compare_route_policies(node, policy_a, policy_b, prefix=None)` — proves semantic equivalence of two route policies on `node` (empty `AnswerTable`) or returns a concrete diverging BGP route witness.
- `snapshot.detect_loops()` — detects Layer 3 forwarding loops across all snapshot VRFs via symbolic BDD reachability.
- `snapshot.multipath_consistency()` — detects ECMP multipath forwarding inconsistencies where parallel paths yield divergent dispositions.
- `snapshot.compare_filters(node, filter_a, filter_b)` — proves BDD equivalence of two IPv4 ACLs on `node` or emits concrete packet-header counterexamples.
- `snapshot.find_matching_filter_lines(node=None, filter_name=None, dst_ips=None, ip_protocols=None, dst_ports=None, action=None)` — finds every ACL line reachable by packets matching the supplied header and action constraints.
- `snapshot.prefix_tracer(prefix)` — traces RIB installation and BGP propagation decisions for a target prefix across all nodes.
- `snapshot.file_parse_status()` — reports per-device parse status, detected format, and residual unmodeled line counts.
- `snapshot.node_properties()` — reports per-node configuration properties (DNS/NTP/logging servers, VRFs, interface/ACL/policy counts).
- `snapshot.defined_structures()` / `snapshot.referenced_structures()` — lists all defined named structures and every structure reference with resolution status.
- `snapshot.outliers()` / `snapshot.compare_same_name()` — detects fleet configuration outliers and inconsistent definitions of same-named structures across devices.
- `snapshot.resolve_node_specifier(specifier)` / `snapshot.resolve_interface_specifier(specifier)` — evaluates Batfish specifier expressions (exact names, `/regex/`, brackets, `@vrf(...)`, `@role(...)`, and `&`/`\`/`,`).

```python
# Prove two route policies are equivalent or inspect a concrete counterexample
diff = snapshot.compare_route_policies("r1", "POL_A", "POL_B", prefix="198.51.100.0/24")
assert len(diff) == 0

# Resolve nodes with Batfish specifier algebra
edge_nodes = snapshot.resolve_node_specifier(r"/r.*/ \ r3")
print(edge_nodes.rows())
```

## Batfish Parity Testing

The `hier_config_batfish_compat` crate loads Batfish-format `testrigs/` snapshots (`configs/`, `hosts/`, `batfish/layer1_topology.json`, and `questions/*.json` + `.ref` expected answers) directly in Rust with no JVM or `pybatfish` dependency, covering the full 75-template Batfish question catalog (core routing/RIB/IP ownership, overlays/sessions, Minesweeper route-policy verification, loop/multipath/filter analysis, diagnostics/introspection/outliers, and specifier resolution) plus a 314-file Batfish grammar corpus harness across Cisco IOS/NX-OS/XR, Arista EOS, Juniper Junos, Fortinet FortiOS, and other supported vendors.

Run the offline smoke suite committed in `testdata/batfish/` using `scripts/run_batfish_parity.py`:

```bash
uv run --no-sync python scripts/run_batfish_parity.py
```

Common options:

- `--testrigs-root PATH` — point at a local `.cache/batfish-corpus/` checkout instead of the default `testdata/batfish/`.
- `--baseline PATH` — enforce `min_passed` and `max_failed` regression thresholds from a JSON baseline file.
- `--extract-specs-output PATH` — export canonical JSON question specs via `scripts/extract_batfish_specs.py`.
- `--output PATH` — write the deterministic JSON parity report to a file instead of stdout.
- `--skip-cargo-test` — inventory testrigs and extract specs without invoking `cargo test`.

## IP, BGP & MPLS Multicast Verification (`PIM`, `NG-MVPN`, `mLDP`, `P2MP-TE`, `Tree-SID`, `BIER`, `EVPN SMET`/`OISM`)

`Network.multicast` exposes five multicast verification questions backed by the native Rust `MulticastDataplane` (zero overhead on unicast-only snapshots and demand-driven connected-component `LazySnapshot` hydration):

```python
# 1. Deterministic 1-to-N multicast replication DAG (`phase="rpt" | "spt" | "both"`),
#    including PIM-Register encap/decap, hop-by-hop MPLS MLFIB (`mLDP`/`MoFRR`,
#    `RSVP-TE P2MP`, `SR Tree-SID`), stateless `BIER` BIFT F-BM bitmask clearing,
#    and EVPN SMET / OISM SBD VXLAN stitching
tree = net.multicast.tree(
    "R1", "192.168.1.10", "239.1.1.1", vrf="default", phase="both"
)

# 2. Audit RPF failures, passive/missing PIM on RPF interfaces, missing/conflicting RPs,
#    MSDP Peer-RPF rejections, MVPN RR `retain route-target all` drops, RSVP-TE P2MP CSPF
#    failures, BIER BFR-ID/BSL anomalies, and multicast interface ACL drops
rpf_audit = net.multicast.rpf_audit()

# 3. Audit RP election winners (Static / BSR / Auto-RP / IPv6 Embedded-RP) & MSDP SA caches
rp_status = net.multicast.rp_status()

# 4. Audit BGP NG-MVPN (RFC 6513/6514 Types 1-7) UMH, I-PMSI / S-PMSI bindings & leaf PEs
mvpn_status = net.multicast.mvpn_pmsi_status()

# 5. Compare EVPN Type-3 IMET BUM flood VTEPs against Type-6 SMET & OISM SBD selective VTEPs
smet_status = net.multicast.evpn_smet()
```
