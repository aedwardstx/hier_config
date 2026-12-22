# Least-Privilege Policy Synthesis from Observed Telemetry (`excess = actual - utilized`)

Over years of organic growth, enterprise ACLs and zone-based firewalls accumulate broad `/16` or `any`-service permit rules whose original workloads have shrunk or migrated. Manually tightening legacy rules is notoriously risky: removing a single line can silently sever production traffic, asymmetric failover paths, or low-frequency disaster-recovery flows.

This document specifies an end-to-end architecture for **Telemetry-Driven Least-Privilege Policy Synthesis** built on `hier_config`'s symbolic ROBDD dataplane (`hier_config_dataplane`), vendor-neutral IR (`hier_config_ir`), bidirectional codecs (`hier_config_codecs`), and deterministic CLI remediation engine (`hier_config_core` via `WorkflowRemediation`).

---

## 1. Scope Boundary & End-to-End Pipeline

`hier_config` deliberately **does not** become a telemetry collector, packet broker, or time-series database. High-volume NetFlow/IPFIX/sFlow, firewall syslog, VPC Flow Logs, and eBPF/Cilium Hubble aggregation belong to external streaming pipelines (ClickHouse, DuckDB, Kafka/Flink, Parquet/Arrow).

`hier_config` owns the deterministic downstream loop: **symbolic set algebra, partial-observability & NAT alignment, neutral policy synthesis, mathematical non-detriment verification, and vendor-specific CLI remediation**:

```text
  [External Telemetry Pipeline]                  [Snapshot DAG (`intended/composite`)]
  NetFlow / IPFIX / FW Logs / eBPF                         |
  (Aggregated Arrow / Parquet / JSON)                      v
                |                         +---------------------------------+
                |                         | 1. Vantage-Scoped Reachability  |
                |                         |    - `actual_observed_cone(M)`  |
                |                         |    - `actual_blind_cone(M)`     |
                |                         +----------------+----------------+
                v                                          |
  +---------------------------------+                      |
  | 2. Telemetry Ingestion &        |                      |
  |    Header-Space Alignment       |                      |
  |    - Stateful reverse folding   |                      |
  |    - `exists(ephemeral_ports)`  |                      |
  |    - NAT/VIP pullback/pushfwd   |                      |
  |    - `HeaderCoarseningPolicy`   |                      |
  +----------------+----------------+                      |
                   \                                      /
                    v                                    v
             +--------------------------------------------------+
             | 3. Exact ROBDD Set Algebra (`BddArena::diff`)    |
             |    excess = actual_observed_cone(M) \ utilized   |
             +------------------------+-------------------------+
                                      |
                                      v
             +--------------------------------------------------+
             | 4. Neutral IR Policy Synthesis (`bdd_to_cubes`)  |
             |    Mutate `NeutralDeviceConfig.model` on         |
             |    ephemeral branch (preserve `ResidualConfig`)  |
             +------------------------+-------------------------+
                                      |
                                      v
             +--------------------------------------------------+
             | 5. Mathematical Non-Detriment Proof              |
             |    - `decreased_reachability & utilized == FALSE`|
             |    - `NetworkAuditSuite` (control-plane / DR)    |
             |    - `assert_no_shadowed_filter_lines`           |
             +------------------------+-------------------------+
                                      |
                                      v
             +--------------------------------------------------+
             | 6. Vendor Rendering & Minimal CLI Remediation    |
             |    `render_tree(Strict)` -> `WorkflowRemediation`|
             |    (FortiOS, Junos SRX, Cisco IOS, Arista EOS)   |
             +--------------------------------------------------+
```

---

## 2. Exact ROBDD Set Algebra (`excess = actual - utilized`)

In `hier_config_dataplane`, packet headers are encoded over `HEADER_VAR_COUNT = 336` field-contiguous boolean variables (`0..=335`) in a hash-consed `BddArena` (`VAR_IP_VERSION`, `VAR_DST_IP_BASE`, `VAR_IP_PROTOCOL_BASE`, `VAR_DST_PORT_BASE`, `VAR_SRC_IP_BASE`, `VAR_SRC_PORT_BASE`, `VAR_ICMP_TYPE_BASE`, `VAR_ICMP_CODE_BASE`, `VAR_TCP_FLAGS_BASE`, `VAR_DSCP_BASE`, `VAR_TTL_BASE`, `VAR_TRACKED`).

Unlike sampling or heuristic log comparison, Reduced Ordered Binary Decision Diagrams represent arbitrary boolean combinations of prefixes, port ranges, and protocols **canonically and exactly**:

- **`actual_bdd: BddId`** — The exact set of packet headers permitted by the converged network model (`SymbolicReachabilityEngine::reachability` unioned over `FlowDisposition::Accepted` / `DeliveredToSubnet` / `ExitsNetwork`).
- **`utilized_bdd: BddId`** — The normalized, aligned, and coarsened set of packet headers observed in telemetry over the observation window (e.g., 30–90 days).
- **`excess_bdd: BddId`** — Computed in a single exact boolean operation in the shared `BddArena`:

```rust
let excess_bdd: BddId = arena.diff(actual_observed_bdd, utilized_bdd)?;
```

Because `BddArena` maintains canonical reduction, `excess_bdd == BddId::FALSE` is an $O(1)$ proof of strict least privilege, while any non-false `excess_bdd` yields exact concrete witnesses via `HeaderSpace::sat_flow(&arena, excess_bdd)` and exact disjoint header cubes for policy tightening.

---

## 3. Solving Partial Observability ("Utilized Reachability Measured Only at Certain Points")

In real enterprise networks, **telemetry is never ubiquitous**. Flow export or session logging might be enabled only on core routers, DC border firewalls, or load balancers—defined as a **metered vantage set** $M = \{(n_1, i_1), (n_2, i_2), \dots\}$ of `(NodeId, Option<IfaceId>)` sensors—while east-west leaf switches or remote branch routers forward traffic silently.

If we naively subtracted `utilized_bdd` (measured only at $M$) from global `actual_bdd`, **any legitimate traffic whose forwarding path bypasses $M$ would appear to have zero utilization and would be catastrophically blocked as "excess"!**

### 3.1 Observability Cone Partitioning (`actual_observed_cone(M)` vs. `actual_blind_cone(M)`)

During symbolic propagation (`SymbolicReachabilityEngine`), we tag each symbolic traversal state with a boolean `seen_metered_vantage: bool` bit that transitions from `false -> true` whenever the path enters or exits a node/interface in the metered vantage set $M$:

```text
                   +---> [Core FW m1 in M] --->+
                   |   (metered: flow logged)  |
  [Src: 192.0.2.0/24]                          +---> [Dst: 198.51.100.0/24]
                   |                           |
                   +---> [Leaf Bypass Switch] ->+
                       (unmetered: BLIND PATH!)
```

For any `(start_location, target_enforcement_point)` pair, `actual_reachability` partitions into two header-space BDDs:

1. **`actual_observed_cone(M)`**: Packet headers for which **every** active ECMP/forwarding path in the snapshot traverses at least one sensor $m \in M$. Only this cone (specifically `arena.diff(paths_via_M, paths_bypassing_M)` when ECMP splits across metered and unmetered links!) is guaranteed observable and eligible for automatic `excess = actual_observed_cone(M) - utilized` subtraction.
2. **`actual_blind_cone(M)`**: Packet headers with **at least one** active forwarding path that reaches its destination without touching any $m \in M$.
   - **Safety Invariant**: `actual_blind_cone(M)` is **never** subtracted or auto-denied. Instead, `hier_config` surfaces it in an **Unobservable Coverage Gap Report** recommending either where to enable IPFIX/logging next or which explicit `NetworkAuditSuite` assertions are required before touching those prefixes.

### 3.2 NAT & VIP Header-Space Alignment (Pullback & Pushforward)

A flow observed at sensor $m \in M$ may have already undergone Source NAT, Destination NAT, or Load-Balancer VIP translation (`VirtualServer` / `PoolMember`) upstream of $m$—or may undergo NAT *between* $m$ and the candidate firewall $E$ where we want to synthesize a tighter policy!

`hier_config_dataplane` already implements exact symbolic forward transforms and backward preimages:

- **NAT Forward / Preimage (`crates/hier_config_dataplane/src/nat_pbr.rs`)**:
  - `symbolic_rewrite_ipv4(arena, flows, direction, target_prefix, rewrite_prefix_len)`
  - `symbolic_preimage_ipv4(arena, matched, post_bdd, direction, target_prefix, rewrite_prefix_len)`
- **Load-Balancer VIP Forward / Pullback (`crates/hier_config_dataplane/src/load_balancer.rs`)**:
  - `partition_symbolic_lb(...)`
  - `symbolic_lb_pullback(arena, &branch, post_bdd)`

Using these exact relational operators, telemetry recorded at any vantage $m \in M$ is aligned into the **local header space of target enforcement point $E$**:

- **Example (Post-VIP Telemetry -> Pre-VIP Edge Firewall)**: Suppose telemetry is collected on backend leaf switch `m` seeing `192.0.2.44 -> 203.0.113.21:8443` behind load-balancer VIP `198.51.100.10:443`. Applying `symbolic_lb_pullback` lifts `utilized_at_m` back across the `SymbolicLbBranch` to `192.0.2.44 -> 198.51.100.10:443`—matching the exact destination IP/port evaluated by upstream `edge-fw-01`!
- **Example (Pre-SNAT Telemetry -> Post-SNAT Core ACL)**: Conversely, if telemetry is collected ingress on an access switch (`192.0.2.44 -> 198.51.100.10:443`) before an egress SNAT pool (`203.0.113.128/25`), `symbolic_rewrite_ipv4` pushes the utilized BDD forward so downstream ACL synthesis preserves the translated `203.0.113.128/25` source range.

### 3.3 Telemetry Normalization & `HeaderCoarseningPolicy`

Raw flow records contain bidirectional packets and ephemeral client ports that must be normalized before set subtraction, otherwise synthesized policies would overfit to yesterday's TCP source port `51924` or single `/32` DHCP lease `192.0.2.44`:

1. **Stateful Return-Flow Folding**: Bidirectional telemetry tuples `(server 198.51.100.10:443 -> client 192.0.2.44:51924, ACK)` matching an active stateful session (`FirewallSessionConfig`) or well-known service response are folded into their canonical forward session initiation `(192.0.2.44 -> 198.51.100.10:443)` before encoding.
2. **Existential Quantification of Ephemeral Fields**: Ephemeral client source ports (`VAR_SRC_PORT_BASE`, bits `281..=296`) and transient TCP flag / TTL bits (`VAR_TCP_FLAGS_BASE`, `VAR_TTL_BASE`) are projected out via `arena.exists(raw_utilized_bdd, &ephemeral_vars)?`, generalizing `(192.0.2.44:51924 -> 198.51.100.10:443)` cleanly to `(192.0.2.44:* -> 198.51.100.10:443)`.
3. **Configurable `HeaderCoarseningPolicy`**: Operators control how aggressively individual host observations generalize to organizational boundaries:
   - **Existing Object-Group / Subnet Snapping**: If `192.0.2.44` and `192.0.2.87` belong to an existing `NetworkObjectGroup` (`CORP_WORKSTATIONS = 192.0.2.0/24`) or connected interface subnet, utilized host bits below `/24` are existentially quantified out when traffic density exceeds a configurable threshold (e.g., $\ge 3$ active hosts or explicit subnet-level coarsening `/24` for sources, `/32` for VIP destinations).
   - **Port Contiguity Merging**: Dense high-port service clusters (e.g., RPC dynamic ranges) coalesce into bounded `PortRange { start, end }` intervals rather than hundreds of point rules.

---

## 4. Synthesizing Vendor-Neutral Policy (`bdd_to_cubes` -> `NeutralConfig`)

Once `utilized_at_E` and `excess_at_E` are computed in enforcement point $E$'s local header space, `hier_config` converts symbolic BDDs back into compact, human-readable `NeutralConfig` policy rules (`IpAccessList` / `AclLine` or `ZonePolicyRule`) subject to hardware TCAM / rule-count budgets.

### Prime-Implicant & Disjoint Cube Extraction (`summarize_header_space` → Budgeted Rule Synthesis)

`crates/hier_config_dataplane/src/header_space.rs` already ships **`summarize_header_space`**, which extracts mutually disjoint IPv4/IPv6 CIDR + protocol + port-range + DSCP header cubes directly from any `BddId`. Because `VAR_DST_IP_BASE` (`1..=128`) and `VAR_SRC_IP_BASE` (`153..=280`) are each field-contiguous MSB-first, CIDR prefixes map directly to contiguous top-down decision chains, while L4 port ranges decompose into minimal prefix/range covers. Policy synthesis layers two rule-generation passes on top of `summarize_header_space`:

1. **Exact Disjoint Path Enumeration + Prefix/Port Merging**: Extract prime implicants / minimal prefix-and-port cubes covering the target BDD, coalescing sibling subtrees that differ only in a single CIDR bit (`192.0.2.0/25` $\cup$ `192.0.2.128/25` $\rightarrow$ `192.0.2.0/24`).
2. **TCAM Budget-Bounded Over-Approximation**: If a firewall interface enforces `max_rules = 64` and exact `utilized_bdd` requires 190 cubes, a cost-guided hierarchical merge widens adjacent `/28` source prefixes to `/24` ( strictly **monotone**: $U_{\text{approx}} \supseteq U_{\text{exact}}$, **never** intersecting high-risk deny invariants in `NetworkAuditSuite`) until rule count $\le 64$.

### Two Operational Synthesis Modes

| Mode | Target IR Mutation | Best When |
|------|--------------------|-----------|
| **Mode A: Allowlist Replacement (Zero-Trust Tightening)** | Replaces an over-broad `Permit` `ZonePolicyRule` or `IpAccessList` (e.g., `192.0.2.0/24 -> 198.51.100.0/24 any`) with minimal `Permit` rules covering `coarsened(utilized_at_E) ∪ audit_required_flows` + `actual_blind_cone(M)` preservation, followed by explicit logged `Deny`. | Decommissioning legacy `permit ip any any` or broad zone-to-zone migrations after a full 30/90-day telemetry window. |
| **Mode B: Surgical High-Risk Excess Deny** | Prepends targeted `AclAction::Deny` rules (`log: true`) blocking specific high-risk slices of `excess_at_E` (e.g., unused SMB/RDP/SSH management ports `22, 445, 3389` from `192.0.2.0/24` toward `198.51.100.0/24` or `203.0.113.0/24`) ahead of legacy rules. | Immediate risk reduction with minimal rule churn when full allowlist replacement awaits application-owner sign-off. |

---

## 5. Closed-Loop Branch Experimentation, Mathematical Proof & Vendor CLI Remediation

Synthesizing neutral policy is only half the story: enterprise teams need **mathematical certainty** that the tightened policy breaks zero utilized or critical flows, plus **exact, idempotent vendor CLI deltas** that leave unmodeled device commands untouched.

### Step 1: Ephemeral Branch Mutation Preserving `ResidualConfig`

1. Fork an O(1) ephemeral branch `synth/edge-fw-01-q4` from `intended/composite` (see [Topology Branching & Storage](../roadmap/branching-and-storage.md)).
2. Load `edge-fw-01`'s `NeutralDeviceConfig { model, residual }` via `lower_tree`.
3. Mutate **only** `device.model.zone_policies` (or `device.model.ipv4_acls.get_mut("EDGE_IN")`) with the synthesized `ZonePolicyRule` / `AclLine` entries. Every unmodeled vendor command on `edge-fw-01` (SNMP traps, HA heartbeat timers, logging host `203.0.113.50`, vendor-specific IPS profiles) remains completely untouched inside `device.residual` (`ResidualConfig`).

### Step 2: Three-Gate Mathematical Non-Detriment Proof

Before any human reviews a CLI diff, `hier_config` executes three automated formal checks comparing `intended/composite` (`reference`) against `synth/edge-fw-01-q4` (`candidate`) in a shared `BddArena`:

1. **Zero Utilized Regression Proof (`DifferentialReachabilityEngine` / `SymbolicReachabilityEngine::differential_reachability`)**:
   Compute `diff = SymbolicReachabilityEngine::differential_reachability(&mut arena, &ref_dp, &cand_dp, &start, BddId::TRUE, &[FlowDisposition::Accepted, FlowDisposition::DeliveredToSubnet, FlowDisposition::ExitsNetwork])?`.
   - Assert **`arena.and(diff.decreased_reachability, utilized_bdd)? == BddId::FALSE`** (mathematically proving that **zero** observed flows lost reachability across all ECMP, NAT, PBR, and stateful zone paths).
   - Assert **`diff.increased_reachability == BddId::FALSE`** (tightening never accidentally opened new holes!).
2. **Low-Frequency Critical & DR Invariant Gate (`NetworkAuditSuite`)**:
   Telemetry over 30 days might miss BGP/OSPF control-plane packets, quarterly DR replication (`198.51.100.0/24 -> 203.0.113.0/24`), or break-glass jump-host SSH (`203.0.113.10/32 -> 198.51.100.0/24:22`). Running the organization's declarative `NetworkAuditSuite` against `synth/edge-fw-01-q4` guarantees every mandated control-plane and emergency flow remains accepted.
3. **Zero Shadowed or Redundant Filter Lines (`FilterLineReachabilityQuestion`)**:
   Run `assert_no_shadowed_filter_lines` on every modified ACL and zone policy to guarantee the synthesized rule order is minimal, canonical, and shadow-free.

### Step 3: Vendor Rendering & `WorkflowRemediation` CLI Generation

Once all three gates pass, `hier_config` bridges seamlessly back from vendor-neutral IR to exact vendor CLI syntax across any of the 14 supported platforms:

```text
  Updated NeutralDeviceConfig (model + intact ResidualConfig)
       |
       |  hier_config_codecs::render_tree(&device, platform, RenderMode::Strict)
       |  (or Python: candidate_neutral.to_hconfig(platform, strict=True))
       v
  Intended Vendor HConfig Tree
       |
       |  WorkflowRemediation(running_hconfig, intended_hconfig)
       v
  Minimal Idempotent Vendor CLI Remediation + Rollback Script!
```

For the **exact same synthesized `ZonePolicyRule` / `AclLine` tightening** (restricting `192.0.2.0/24 -> 198.51.100.10/32` to `TCP/443`), `render_tree(..., RenderMode::Strict)` + `WorkflowRemediation` automatically emits platform-native, driver-ordered CLI deltas:

- **Fortinet FortiOS (`Platform.FORTINET_FORTIOS`)**: Emits `config firewall policy` / `edit <id>` / `set dstaddr` / `set service` / `end` respecting FortiOS sectional rules while preserving unmodeled UTM/IPS profile lines inside `ResidualConfig`.
- **Juniper Junos SRX (`Platform.JUNIPER_JUNOS`)**: Emits `delete security policies from-zone untrust to-zone dmz policy LEGACY_ANY` and `set security policies from-zone untrust to-zone dmz policy ALLOW_HTTPS match ...` via `hier_config`'s set-style remediation rules.
- **Cisco IOS / Arista EOS (`Platform.CISCO_IOS`, `Platform.ARISTA_EOS`)**: Emits sequence-numbered `no <seq>` and `<seq> permit tcp 192.0.2.0 0.0.0.255 host 198.51.100.10 eq 443` under `ip access-list extended EDGE_IN`, plus a ready-to-execute `rollback_config` if post-change operational KPIs dip.

---

## 6. Six Concrete Rust + PyO3 Building Blocks to Expose

To deliver this capability cleanly without bloating `hier_config_core` or adding runtime dependencies to the base wheel, `hier_config` should expose **six composable primitives** in `hier_config_dataplane`, `hier_config_ir`, and `hier_config_py`:

| # | Building Block | Rust / Python Surface | Responsibility |
|---|----------------|-----------------------|----------------|
| **1** | **`FlowSet` Symbolic Handle** | `hier_config_dataplane::FlowSet` / `hier_config.FlowSet` | Safe wrapper around a shared `Arc<Mutex<BddArena>>` + `BddId` exposing exact set algebra (`union`, `intersect`, `diff` / `-`, `is_empty`, `is_subset_of`, `sample_witnesses(k)`). |
| **2** | **Bulk Flow Ingestion & `HeaderCoarseningPolicy`** | `FlowSet.from_flows(...)`, `FlowSet.from_arrow_ipc(...)`, `.coarsen(policy)` | High-throughput batch encoder folding stateful return tuples, running `arena.exists` over ephemeral `src_port` / TCP flags, and snapping prefixes to configured CIDR masks or `NetworkObjectGroup` boundaries. |
| **3** | **Vantage-Scoped & NAT-Aligned Reachability** | `snapshot.reachability_cones(vantages=[...], target_node="edge-fw-01")` | Returns `(observed_cone: FlowSet, blind_cone: FlowSet)` projected into `target_node`'s local header space using `symbolic_preimage_ipv4`, `symbolic_rewrite_ipv4`, and `symbolic_lb_pullback`. |
| **4** | **Budget-Aware Cube & Rule Synthesizer** | `flow_set.synthesize_ipv4_acl(name, max_lines)` / `.synthesize_zone_rules(...)` | Runs prime-implicant / disjoint header-cube extraction (`bdd_to_cubes`) with monotone CIDR/port coalescing to respect hardware TCAM line budgets. |
| **5** | **`NeutralConfig` Policy Mutators** | `neutral.set_ipv4_acl(...)`, `neutral.replace_zone_policies(...)` | Mutates `NeutralDeviceConfig.model`'s ACL, object-group, or `ZonePolicyRule` tables in place while guaranteeing `neutral.residual_config` (`ResidualConfig`) stays untouched. |
| **6** | **Verified Remediation Helper** | `snapshot.verify_and_render_remediation(candidate_snapshot, utilized=..., audit_suite=...)` | Executes the three-gate proof (`decreased ∩ utilized == ∅`, `NetworkAuditSuite`, `assert_no_shadowed_filter_lines`), renders each modified device via `to_hconfig(strict=True)`, and returns per-device `WorkflowRemediation` + rollback bundles. |

### Illustrative End-to-End Python API Sketch

```python
from hier_config import (
    Flow,
    FlowSet,
    HeaderCoarseningPolicy,
    NetworkAuditSuite,
    NetworkSnapshot,
    Platform,
    WorkflowRemediation,
)

# 1. Partition modeled reachability wrt metered IPFIX/firewall sensors `M`
observed_cone, blind_cone = prod_snapshot.reachability_cones(
    start_node="wan-edge-01",
    target_node="dc1-fw-01",
    vantages=[("wan-edge-01", "GigabitEthernet0/0"), ("dc1-lb-01", None)],
    dst_ips=["198.51.100.0/24"],
)

# Never auto-block blind paths: surface coverage gaps to operators
if not blind_cone.is_empty():
    print("Unobservable paths preserved:", blind_cone.sample_witnesses(limit=5))

# 2. Ingest external flow aggregates & generalize ephemeral ports / /24 client subnets
utilized = FlowSet.from_flows(
    [
        Flow("192.0.2.44", "198.51.100.10", ip_protocol=6, src_port=51924, dst_port=443),
        Flow("192.0.2.87", "198.51.100.10", ip_protocol=6, src_port=58102, dst_port=443),
    ]
).coarsen(
    HeaderCoarseningPolicy(
        drop_ephemeral_src_ports=True,
        min_src_prefix_len_v4=24,
        min_dst_prefix_len_v4=32,
    )
)

# 3. Exact ROBDD set difference: excess = actual_observed_cone(M) - utilized
excess = observed_cone - utilized
assert not excess.is_empty()

# 4. Synthesize tightened policy on a candidate NeutralConfig (preserving ResidualConfig!)
tightened_acl = (utilized | blind_cone).synthesize_ipv4_acl("EDGE_IN", max_lines=32)
cand_fw = running_fw_neutral.with_ipv4_acl(tightened_acl)

cand_snapshot = prod_snapshot.with_device("dc1-fw-01", cand_fw)

# 5. Prove zero observed flows broken + audit suite intact + zero shadowed lines
diff = prod_snapshot.differential_reachability_flowset(cand_snapshot, start_node="wan-edge-01")
assert (diff.decreased & utilized).is_empty()
assert audit_suite.evaluate(cand_snapshot).passed

# 6. Render back to vendor HConfig & compute minimal CLI remediation + rollback
intended_hconfig = cand_fw.to_hconfig(Platform.CISCO_IOS, strict=True)
workflow = WorkflowRemediation(running_fw_hconfig, intended_hconfig)
print("\n".join(workflow.remediation_config.to_lines()))
print("\n".join(workflow.rollback_config.to_lines()))
```
