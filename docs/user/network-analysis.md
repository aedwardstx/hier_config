# Network Analysis

`hier_config` includes an in-process, multi-device network verification engine implemented in pure Rust (`hier_config_topology`, `hier_config_dataplane`, and `hier_config_questions`) and exposed to Python with zero external runtime dependencies beyond `pydantic`.

You can assemble device configurations from multiple vendors into a `NetworkSnapshot`, synthesize Layer 1/2/3 topology graphs, converge static, OSPF, and BGP routing tables, trace concrete packets, run symbolic BDD all-packets reachability and ACL shadowing checks, and preview the blast radius of a `WorkflowRemediation` before pushing a change.

## Building a `NetworkSnapshot`

Add vendor `HConfig` trees directly with `add_hconfig()` (which lowers each device via `NeutralConfig`), or insert pre-built `NeutralConfig` objects with `add_device()`. Optionally register explicit Layer 1 physical cables with `add_layer1_edge()` and end-hosts with `add_host()`:

```python
from hier_config import Flow, HConfig, NetworkSnapshot, Platform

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

## ACL Evaluation, Shadowing, and Config Hygiene

Evaluate ACLs against a specific packet or scan for shadowed / unreachable filter lines across the snapshot:

- `snapshot.test_filters(flow, nodes=None, filters=None)` — evaluates matching IPv4/IPv6 ACLs against `flow` and reports the matching line and action.
- `snapshot.filter_line_reachability(nodes=None, filters=None, max_bdd_nodes=None)` — uses BDD analysis to detect ACL lines shadowed by earlier entries or independently unmatchable.
- `snapshot.undefined_references(nodes=None)` — reports references to undefined ACLs, prefix lists, route-maps, or VRFs.
- `snapshot.unused_structures(nodes=None)` — reports defined structures that are never referenced.

```python
shadowed = snapshot.filter_line_reachability()
undef = snapshot.undefined_references()
unused = snapshot.unused_structures()
```

## OSPF, BGP Convergence, and Route Queries

When building the dataplane for a `NetworkSnapshot`, `hier_config_dataplane` runs deterministic fixed-point control-plane convergence across connected routes, static routes, OSPF areas, and eBGP/iBGP sessions with prefix-list, AS-path, community, and `RoutePolicy` evaluation (bounded by `MAX_CONTROL_PLANE_ITERATIONS` to guard against non-convergent policy cycles).

Query the converged per-VRF RIBs with `snapshot.routes()`:

```python
bgp_routes = snapshot.routes(
    nodes=["r1"],
    vrfs=["default"],
    protocols=["bgp"],
)
for row in bgp_routes.rows():
    print(row)
```

In Rust (`hier_config_questions`), `bgp_session_compatibility` and `ospf_session_compatibility` questions are also available to inspect session establishment status across the snapshot.

## Assertions for CI and Pre-Change Gates

Every question returns an `AnswerTable` (`question`, `columns()`, `rows()`, `to_json()`, `len()`, `bool()`). Pass an `AnswerTable` to the built-in assertion helpers to get an `AssertionResult` (`passed`, `assertion`, `message`, `failing_rows()`, `raise_for_failure()`):

```python
from hier_config import (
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

## Batfish Parity Testing

The `hier_config_batfish_compat` crate loads Batfish-format `testrigs/` snapshots (`configs/`, `hosts/`, `batfish/layer1_topology.json`, and `questions/*.json` + `.ref` expected answers) directly in Rust with no JVM or `pybatfish` dependency.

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
