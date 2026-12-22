# Use Cases & Cookbook (`hier_config` v4)

!!! warning "Experimental API"
    Sections covering `NeutralConfig`, `DeviceConfig`, `Network`, `StagedNetwork`,
    `NetworkAuditSuite`, and cross-vendor translation use the
    `hier_config.experimental` namespace and its backing Rust crates
    (`hier_config_ir`, `hier_config_codecs`, `hier_config_topology`,
    `hier_config_dataplane`, `hier_config_questions`). Core remediation
    (`HConfig`, `WorkflowRemediation`, platform drivers, config views) is
    stable and documented in the [User Guide](../user/getting-started.md).

`hier_config` v4 unifies **minimal CLI remediation**, **vendor-neutral
configuration modeling (3-Ring IR)**, **lossless cross-vendor translation**, and
**offline symbolic network verification** in one Rust-backed library usable from
both Python and Rust.

This cookbook maps the seven primary workflows to runnable examples in this
repository.

---

## Workflow Map

| Use Case | Primary APIs | Runnable Example |
| :--- | :--- | :--- |
| **1. Pure CLI Remediation & Rollback** | `HConfig`, `WorkflowRemediation`, `future()`, `unified_diff()` | [User Guide: Remediation Workflows](../user/remediation-workflows.md) & `examples/09_load_modify_render_remediate/run.py` |
| **2. Model-Driven Multi-Vendor Config Generation** | `NeutralConfig`, `SecretValue`, `to_text()`, `Network` | `examples/06_multi_vendor_intent_fabric/run.py` & `examples/07_model_to_config_generation/run.py` |
| **3. Hybrid Model + Template Pipeline** | `NeutralConfig.merge()`, `schemas/neutral_config.v1.schema.json`, `string.Template`, `Network` | `examples/10_model_template_hybrid/run.py` |
| **4. Brownfield Load → Modify → Strict Render → Minimal Patch** | `DeviceConfig`, `merge()`, `to_dict()`/`from_dict()`, `RenderMode::Strict`, `WorkflowRemediation` | `examples/09_load_modify_render_remediate/run.py` & `crates/hier_config_codecs/examples/ir_builder_and_mutate.rs` |
| **5. Cross-Vendor Config Conversion + Equivalence Proof** | `DeviceConfig.translate_to()`, `MigrationSpec`, `semantic_diff()`, `Network.audit()` | `examples/08_cross_vendor_conversion/run.py` |
| **6. Policy-as-JSON Fleet Auditing (Rust)** | `NetworkAuditSuite::from_json()`, `ManagementPostureQuestion`, `evaluate_differential()` | `crates/hier_config_questions/examples/policy_json_audit.rs` + `fleet_policy.json` |
| **7. Pre-Change CI/CD Verification & Lazy Scale** | `Network.open()`, `stage()`, `stage_cli()`, `diff_reachability()`, `policy_path()`, `site_symmetry()` | `examples/01_*` through `examples/05_*` |
| **8. Multi-Hop / Overlay BGP Diagnosis & Dual-Stack Zero-Trust Isolation** | `NetworkAuditSuite`, `bgp_session_status()`, `policy_path()`, `hier-config-ui` | `testdata/scenarios/behavioral/tri_domain_reference_network.json` |

---

## 1. Pure CLI Remediation & Rollback

When you already have a running configuration and an intended vendor CLI
configuration (from Jinja2, NetBox, Ansible, or a golden template), core
`hier_config` computes the minimal vendor-aware remediation and rollback
patches:

```python
from hier_config import HConfig, Platform, WorkflowRemediation

running = HConfig.from_text(Platform.CISCO_IOS, running_text)
intended = HConfig.from_text(Platform.CISCO_IOS, intended_text)

workflow = WorkflowRemediation(running, intended)
print(workflow.remediation_config_filtered_text((), ()))
print(workflow.rollback_config_filtered_text((), ()))

# Closed-loop verification: applying remediation then rollback yields zero diff
future = running.future(workflow.remediation_config)
rolled_back = future.future(workflow.rollback_config)
assert not list(running.unified_diff(rolled_back))
```

See [Remediation Workflows](../user/remediation-workflows.md) for tags,
idempotency rules, and `RemediationReporter`.

---

## 2. Model-Driven Multi-Vendor Config Generation

Construct a device purely from vendor-neutral `NeutralConfig` intent — with
zero vendor CLI input and zero Pydantic overhead — covering L2/L3 interfaces,
VRFs, OSPF/BGP, ACLs, route-maps, and `ManagementConfig`. Modeled secrets are
wrapped in `SecretValue` and automatically scrubbed to `<REDACTED>` in default
`to_dict()` / `to_json()` exports:

```python
from hier_config import Platform
from hier_config.experimental import NeutralConfig

leaf = NeutralConfig(
    hostname="dc1-leaf-01",
    vrfs={"CORP": {"name": "CORP", "route_distinguisher": "65001:100"}},
    interfaces={
        "Ethernet1": {
            "name": "Ethernet1",
            "mtu": 9214,
            "l3": {"ipv4_addresses": ["10.0.12.1/30"]},
        },
    },
    management={
        "time_and_naming": {
            "ntp_servers": [{"address": "192.0.2.123", "prefer": True, "key_id": 1}],
            "ntp_keys": {"1": "super-secret-ntp-auth"},
        },
    },
)

assert "<REDACTED>" in leaf.to_json()
assert not leaf.undefined_references()

eos_cli = leaf.to_text(Platform.ARISTA_EOS)
junos_cli = leaf.to_text(Platform.JUNIPER_JUNOS)
nxos_cli = leaf.to_text(Platform.CISCO_NXOS)
```

**Runnable examples:**

```bash
uv run --no-sync python examples/06_multi_vendor_intent_fabric/run.py
uv run --no-sync python examples/07_model_to_config_generation/run.py
```

---

## 3. Hybrid Model + Template Workflow

Real-world networks often model 95% of forwarding and management intent in
structured JSON/YAML layers while retaining small platform-specific snippets
(such as hardware TCAM profiles, queue-monitor settings, or event-handlers).

`hier_config` supports this cleanly with zero extra runtime dependencies:

1. Compose layered JSON/YAML intent (`fabric_base.json` → `rack01_override.yaml`)
   using `NeutralConfig.merge()`, storing template metadata under the open
   `custom` namespace.
2. Validate against the checked-in Draft 2020-12 JSON Schema
   (`schemas/neutral_config.v1.schema.json`) and Rust `serde` (`NeutralConfig.from_dict()`).
3. Render the modeled core via `to_text(Platform.ARISTA_EOS)` and append
   hardware-specific vendor boilerplate using Python's stdlib `string.Template`.
4. Verify the combined hybrid configuration through `Network` (OSPF/BGP
   adjacencies, zero undefined references, packet reachability, and Ring 3
   residual accounting).

**Runnable example:**

```bash
uv run --no-sync python examples/10_model_template_hybrid/run.py
```

---

## 4. Brownfield Load → Modify → Strict Render → Minimal Patch

In brownfield environments, devices contain vendor-specific commands you do not
want to overwrite or lose. The 3-Ring `DeviceConfig` envelope preserves:

- **Ring 1 (`neutral`)**: Vendor-neutral forwarding & management IR.
- **Ring 2 (`vendor_ext`)**: Typed platform/hardware extensions.
- **Ring 3 (`residual`)**: Lossless unmodeled vendor CLI lines.

You can load an existing config with `retain_residual=True`, apply structured
IR mutations (`NeutralConfig.merge()`, `to_dict()`→`from_dict()` in Python, or
in-place `_mut()` domain helpers in Rust), render back losslessly with
`strict=True` / `RenderMode::Strict`, and diff against the running config to
produce a minimal remediation + rollback patch.

**Runnable examples (Python & Rust):**

```bash
uv run --no-sync python examples/09_load_modify_render_remediate/run.py
cargo run --locked -p hier_config_codecs --example ir_builder_and_mutate
```

---

## 5. Cross-Vendor Config Conversion with Equivalence Proofs

When migrating hardware across vendors (e.g., Cisco IOS → Arista EOS or Juniper
Junos), `DeviceConfig.translate_to()` (backed by Rust `MigrationSpec` +
`translate_device()`) provides deterministic interface/VRF rewriting and
fail-closed safety:

- **Strict mode (`audit=False` / `RenderMode::Strict`)** refuses to silently
  drop unmodeled source-platform residual commands or `ManualHardwareReview`
  hardware directives.
- **Audited mode (`audit=True` / `RenderMode::AuditDropResidual`)** emits the
  translated target CLI alongside a structured `TranslationReport` detailing
  every interface rename, VRF rename, mapped equivalent, safe drop, manual
  review item, and dropped residual line.
- **Closed-loop equivalence proof:** Re-ingest the translated config, inspect
  `semantic_diff()`, and evaluate identical concrete traces and symbolic
  `NetworkAuditSuite` assertions against both pre- and post-migration `Network`
  snapshots.

**Runnable example:**

```bash
uv run --no-sync python examples/08_cross_vendor_conversion/run.py
```

---

## 6. Policy-as-JSON Fleet Auditing (Rust)

`NetworkAuditSuite`, `NetworkAssertion`, `EndpointSelector`, and
`HeaderConstraint` in `hier_config_questions` implement full `serde`
`Serialize` / `Deserialize` support, enabling version-controlled **Policy-as-JSON**
compliance suites:

```json
{
  "max_hops": 32,
  "assertions": [
    {
      "name": "corp_to_app_https",
      "type": "network_can_reach",
      "src": { "type": "network", "value": "10.10.1.0/24" },
      "dst": { "type": "network", "value": "10.20.1.0/24" },
      "headers": { "ip_version": "v4", "ip_protocols": [6], "dst_ports": [443] },
      "require_all_headers": true
    },
    {
      "name": "dmz_isolated_from_db",
      "type": "network_cannot_reach",
      "src": { "type": "network", "value": "172.16.10.0/24" },
      "dst": { "type": "network", "value": "10.30.1.0/24" }
    },
    { "name": "fabric_loop_free", "type": "no_forwarding_loops" }
  ]
}
```

Load directly with `NetworkAuditSuite::from_json(policy_json)?` and combine
with `ManagementPostureQuestion` and `evaluate_differential()` for complete
fleet compliance and pre-change regression gating.

**Runnable Rust example (26-rule multi-vendor policy):**

```bash
cargo run --locked -p hier_config_questions --example policy_json_audit
```

See `crates/hier_config_questions/examples/fleet_policy.json` for the complete
26-rule policy covering reachability, isolation, ECMP multipath consistency,
BGP/OSPF/IS-IS/L3 session hygiene, loop freedom, ACL line reachability,
undefined references, management posture, and differential change impact.

---

## 7. Pre-Change CI/CD Verification & Lazy Fleet Scale

For large GitOps repositories, `Network.open()` opens a directory lazily
(hydrating 0 devices upfront) and pulls only the devices in the Cone of
Influence for each query. Copy-on-Write `stage()` and `stage_cli()` evaluate
candidate changes symbolically via `diff_reachability()` without mutating the
baseline snapshot:

```bash
# Multi-vendor OSPF fabric, lazy loading, CoW stage_cli(), symbolic diff_reachability()
uv run --no-sync python examples/01_multivendor_change_impact/run.py

# L2 RSTP ring + stateful zone firewall + IP-SLA VIP load balancer
uv run --no-sync python examples/02_l2_stp_firewall_and_vip_lb/run.py

# Linux ip rule + tc HTB QoS + SD-WAN SLA steering + transparent inline L2 NFV IPS
uv run --no-sync python examples/03_linux_qos_nfv_and_sdwan/run.py

# Tiered lazy hydration gauges, shadowed ACL cleanup & firewall policy_path() cut-sets
uv run --no-sync python examples/04_lazy_scale_acl_audit_and_policy_path/run.py

# Bonsai site_symmetry() snowflake detection, SPOF resiliency() & BGP route-leak simulation
uv run --no-sync python examples/05_site_symmetry_resiliency_and_bgp_security/run.py
```

---

## 8. Multi-Hop / Inside-Tunnel BGP Diagnosis & Dual-Stack Zero-Trust Isolation

When troubleshooting why an overlay BGP session over DMVPN/IPsec or Cloud VTI
tunnels refuses to establish—or verifying that dual-stack IPv4 and IPv6 ACLs
and firewall zones enforce identical zero-trust isolation without IPv6 policy
drift—combine `Network` session diagnostics, `policy_path()`, and
`NetworkAuditSuite`:

```python
from hier_config.experimental import Network, NetworkAuditSuite, Packet

net = Network.open("./snapshot_dir")

# 1. Verify multi-epoch underlay -> IPsec/GRE Tunnel0 -> inside eBGP/iBGP + BFD bring-up,
#    surfacing exact root-cause codes (BlockedByAcl, TtlExceeded, BlockedByParentTunnelDown,
#    TunnelRecursiveRoutingLoop, NatCorruptedFiveTuple) when obstructed:
sessions = net.routing.bgp_sessions("ent-wan-*")
for s in sessions:
    if not s.is_established:
        print(s.node, s.peer_ip, s.status, s.diagnostic)

# 2. Prove symmetric stateful return & catch dual-stack IPv4 vs. IPv6 policy drift
#    (e.g., Guest SVI ACL blocking CORP in IPv4 while omitting CORP in IPv6):
v4_path = net.policy_path("ent-guest-host-1", Packet.tcp("10.10.40.25", "10.10.10.25", dport=443))
v6_path = net.policy_path(
    "ent-guest-host-1",
    Packet.tcp("2001:db8:10:40::25", "2001:db8:10:10::25", dport=443),
)
assert not v4_path.is_accepted and not v6_path.is_accepted

# 3. Lock in dual-stack Zero-Trust PCI-CDE isolation in CI:
audit = net.audit(
    NetworkAuditSuite()
    .assert_network_cannot_reach("guest_v4_no_pci", "10.10.40.0/24", "10.10.50.0/24")
    .assert_network_cannot_reach("guest_v6_no_pci", "2001:db8:10:40::/64", "2001:db8:10:50::/64")
)
assert audit.all_passed
```

To explore all three deployment archetypes (Enterprise Campus + Zero-Trust +
2-Epoch DMVPN/SD-WAN, Service Provider MPLS/SR-MPLS/SRv6/NAT64 Core, and
Hyperscaler RFC 7938 Clos + EVPN/VXLAN + AWS/Azure/GCP Multi-Cloud) interactively
in the **Reachability Studio UI** with 300+ pre-wired assertions:

```bash
cargo run --profile dev-release --locked -p hier_config_ui --bin hier-config-ui -- \
  --scenarios-dir testdata/scenarios --enable-mcp
# Open http://127.0.0.1:8080/ and select scenario:behavioral/tri_domain_reference_network
```

See [Network Analysis](network-analysis.md),
[Service, Studio UI & MCP](service-ui-and-mcp.md), and
[Vendor-Neutral Configs](vendor-neutral-configs.md) for deep API references.
