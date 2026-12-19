# Vendor-Neutral Configs

!!! warning "Experimental Preview API (`hier_config.experimental`)"
    `NeutralConfig` and `UnmodeledResidualError` live under `hier_config.experimental` and emit a one-time `HierConfigExperimentalWarning` (`FutureWarning` subclass) on first import. Silence via `HIER_CONFIG_SILENCE_EXPERIMENTAL=1` or `warnings.filterwarnings("ignore", category=HierConfigExperimentalWarning)`.

`NeutralConfig` is a bidirectional, vendor-neutral intermediate representation (IR) of a network device configuration, backed by the pure-data `hier_config_ir` schema crate and the vendor lowering/rendering codecs in `hier_config_codecs`. Unlike [Config Views](../user/config-views.md) — which provide a read-only facade over an `HConfig` tree — `NeutralConfig` lowers vendor CLI syntax into typed neutral structures *and* renders back into a target vendor `HConfig`.

Commands that are not yet modeled in the neutral IR are never silently discarded. Instead, they are preserved in an attached `residual_config` (`HConfig`) tree under their canonical parent stanzas.

## Lowering a Vendor Configuration

Use `NeutralConfig.from_hconfig()` to lower any parsed `HConfig`:

```python
from hier_config import HConfig, Platform
from hier_config.experimental import NeutralConfig

ios_text = """\
hostname edge-rtr1
interface GigabitEthernet0/1
 description Uplink to Core
 ip address 192.0.2.1 255.255.255.252
 no shutdown
!
ip route 198.51.100.0 255.255.255.0 192.0.2.2
"""

running = HConfig.from_text(Platform.CISCO_IOS, ios_text)
neutral = NeutralConfig.from_hconfig(running)

assert neutral.hostname == "edge-rtr1"
assert neutral.source_platform == Platform.CISCO_IOS
assert not neutral.has_residuals
```

Before lowering, the platform codec in `hier_config_codecs` canonicalizes abbreviations and parent section headers (for example, `interface Gi0/1` becomes `interface GigabitEthernet0/1`). Every command consumed by the codec populates the typed neutral model (hostname, VRFs, VLANs, interfaces, IPv4/IPv6 ACLs, static routes, OSPF, IS-IS, BGP, prefix lists, and route policies). Any unconsumed leaf is projected into `neutral.residual_config` along with its minimal canonical ancestor path.

## Same-Vendor Lossless Round-Trip

When rendering back to the **same** `source_platform`, `to_hconfig()` emits the modeled neutral constructs and merges `residual_config` back under the matching canonical parent headers:

```python
from hier_config import HConfig, Platform
from hier_config.experimental import NeutralConfig

ios_with_residual = """\
hostname edge-rtr1
interface GigabitEthernet0/1
 description Uplink
 ip address 192.0.2.1 255.255.255.252
 storm-control broadcast level 10.00
 no shutdown
"""

source = HConfig.from_text(Platform.CISCO_IOS, ios_with_residual)
neutral = NeutralConfig.from_hconfig(source)

assert neutral.has_residuals
assert "storm-control broadcast level 10.00" in "\n".join(
    neutral.residual_config.to_lines()
)

round_tripped = neutral.to_hconfig(Platform.CISCO_IOS)
assert round_tripped.remediation(source).to_lines() == ()
```

Because `residual_config` is itself a full `HConfig` tree, you can inspect, diff, or filter unmodeled vendor commands using the standard `HConfig` API.

## Cross-Vendor Rendering: Strict vs. Audit Mode

When translating to a **different** platform (`target != source_platform`), `hier_config` fails closed by default so unmodeled security or routing commands are never silently dropped:

- **`to_hconfig(platform, strict=True)` (default):** succeeds when `has_residuals` is `False`, or raises `UnmodeledResidualError` listing the unmodeled command lineages when residuals are present.
- **`to_hconfig(platform, strict=False)`:** drops cross-vendor residuals and returns the rendered target `HConfig` containing all modeled neutral constructs.
- **`to_hconfig_with_audit(platform)`:** returns `(target_hconfig, dropped_residual_hconfig)` so migration pipelines can emit the translated config while logging or reviewing the exact `HConfig` subtree of unmodeled source commands.

```python
from hier_config import HConfig, Platform
from hier_config.experimental import NeutralConfig, UnmodeledResidualError

ios_cfg = HConfig.from_text(
    Platform.CISCO_IOS,
    """\
hostname leaf1
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.252
 storm-control broadcast level 10.00
""",
)
neutral = NeutralConfig.from_hconfig(ios_cfg)

# Fail closed by default when translating across vendors with residuals
try:
    neutral.to_hconfig(Platform.ARISTA_EOS)
except UnmodeledResidualError as err:
    print("Blocked cross-vendor translation:", err)

# Explicit opt-in with audit trail
eos_cfg, dropped = neutral.to_hconfig_with_audit(Platform.ARISTA_EOS)
assert dropped is not None
print("Translated EOS config:\n", "\n".join(eos_cfg.to_lines()))
print("Unmodeled IOS lines requiring manual review:\n", "\n".join(dropped.to_lines()))

# Or opt out of strict mode directly when you do not need the dropped tree
eos_cfg_only = neutral.to_hconfig(Platform.ARISTA_EOS, strict=False)
```

When `neutral.has_residuals` is `False` (or when rendering back to `source_platform`), `to_hconfig_with_audit()` returns `(target_hconfig, None)`.

## JSON Serialization and `SecretValue` Redaction

Modeled credentials (such as BGP MD5 neighbor passwords) are stored in Rust's `SecretValue` wrapper. By default, secrets are redacted in `Debug`/`Display` output, in `UnmodeledResidualError` residual summaries, and in `to_json()`:

```python
import json
from hier_config import HConfig, Platform
from hier_config.experimental import NeutralConfig

cfg = HConfig.from_text(
    Platform.CISCO_IOS,
    """\
hostname r1
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 password synthetic-example-key
""",
)
neutral = NeutralConfig.from_hconfig(cfg)

# Redacted by default (safe for logs, tickets, and CI artifacts)
safe_json = neutral.to_json()
assert "synthetic-example-key" not in safe_json

# Opt in explicitly when persisting or exporting full secrets
full_json = neutral.to_json(include_secrets=True)
assert "synthetic-example-key" in full_json

# Rendering back to a vendor HConfig emits the credential so device configs stay intact
rendered = neutral.to_hconfig(Platform.CISCO_IOS)
assert "synthetic-example-key" in "\n".join(rendered.to_lines())
```

## Supported Platforms (All 14 `Platform` Variants)

Every `Platform` enum variant in `hier_config` has a registered codec in `hier_config_codecs` (targeting the `hier_config_ir` schema) and supports lossless same-vendor round-tripping:

| Platform | Enum Value | Neutral Modeling Depth |
|----------|------------|------------------------|
| Cisco IOS / IOS-XE | `Platform.CISCO_IOS` | Tier-1 full codec: hostname, VRFs, VLANs, L2/L3 interfaces, LAGs, IPv4/IPv6 ACLs, static routes, OSPF, IS-IS, BGP, prefix lists, route-maps |
| Arista EOS | `Platform.ARISTA_EOS` | Tier-1 full codec: hostname, VRFs, VLANs, L2/L3 interfaces, port-channels, IPv4/IPv6 ACLs, static routes, OSPF, IS-IS, BGP, prefix lists, route-maps |
| Juniper Junos | `Platform.JUNIPER_JUNOS` | Tier-1 full codec (set-style syntax): hostname, routing-instances, VLANs, interfaces, firewall filters, static routes, OSPF, IS-IS, BGP, prefix lists, policy-options |
| Cisco NX-OS | `Platform.CISCO_NXOS` | Expanded codec: hostname, VRFs, VLANs, L2/L3 interfaces, ACLs, static routes, OSPF, IS-IS, BGP |
| Cisco IOS XR | `Platform.CISCO_XR` | Expanded codec: hostname, VRFs, interfaces, ACLs, static routes, OSPF, IS-IS, BGP |
| VyOS | `Platform.VYOS` | Expanded codec (set-style syntax): hostname, interfaces, firewall rules, static routes, OSPF, BGP |
| Fortinet FortiOS | `Platform.FORTINET_FORTIOS` | Expanded codec: hostname, interfaces, firewall policies, static routes, BGP/OSPF |
| Nokia SR Linux | `Platform.NOKIA_SRL` | Baseline codec: hostname, interfaces, lossless residual round-trip |
| Aruba AOS-CX | `Platform.ARUBA_AOSCX` | Baseline codec: hostname, VLANs, interfaces, lossless residual round-trip |
| HP ProCurve | `Platform.HP_PROCURVE` | Baseline codec: hostname, VLANs, interfaces, lossless residual round-trip |
| HP Comware 5 | `Platform.HP_COMWARE5` | Baseline codec: hostname, interfaces, lossless residual round-trip |
| Huawei VRP | `Platform.HUAWEI_VRP` | Baseline codec: hostname, interfaces, lossless residual round-trip |
| Ruckus FastIron | `Platform.RUCKUS_FASTIRON` | Baseline codec: hostname, interfaces, lossless residual round-trip |
| Generic | `Platform.GENERIC` | Baseline codec: hostname, lossless residual round-trip |

## API Summary

| Member | Kind | Description |
|--------|------|-------------|
| `NeutralConfig.from_hconfig(hconfig)` | Classmethod | Lowers an `HConfig` into a `NeutralConfig` with canonicalized residuals |
| `neutral.to_hconfig(platform, *, strict=True)` | Method | Renders to a target `Platform` (or name string); raises `UnmodeledResidualError` on cross-vendor residuals when `strict=True` |
| `neutral.to_hconfig_with_audit(platform)` | Method | Renders to a target `Platform` and returns `(target_hconfig, dropped_residual_hconfig \| None)` |
| `neutral.to_json(*, include_secrets=False)` | Method | Serializes the neutral envelope to JSON, redacting `SecretValue` fields by default |
| `neutral.residual_config` | Property | Copy of the unmodeled vendor commands as an `HConfig` |
| `neutral.has_residuals` | Property | `True` if any unmodeled residual commands remain |
| `neutral.source_platform` | Property | Originating `Platform`, or `None` if constructed programmatically |
| `neutral.hostname` | Property | Modeled device hostname, or `None` |
| `neutral.translate_to(target, *, interface_map=None, vrf_map=None, audit=False)` | Method | Translate `Platform A -> Platform B` with deterministic interface/VRF rewriting, Ring 2 disposition auditing, and fail-closed strict checks |

## Three-Ring Full-Box IR & Cross-Vendor Translation

`NeutralConfig` uses a **Three-Ring** memory-tiered representation across all 14 built-in `Platform` variants:

- **Ring 1a (Forwarding Plane):** Interfaces, VRFs, VLANs, routing protocols, ACLs, NAT, MPLS, and SRv6.
- **Ring 1b (Management Plane — `Option<Arc<ManagementConfig>>`):** Portable identity/banners, `NTP`, `DNS`, `AAA` (`TACACS+`/`RADIUS`/local users), `SSH`/`VTY`, programmatic APIs (`gNMI`/`NETCONF`/`RESTCONF`/`HTTP`/`HTTPS`), `syslog`, `SNMPv2c`/`SNMPv3` USM, `NetFlow`/`IPFIX`/`sFlow`, streaming telemetry, and `CoPP`. All credentials are wrapped in `SecretValue` and redacted by default. `LoweringMode::ForwardingOnly` skips Ring 1b and Ring 2 entirely with zero allocation overhead.
- **Ring 2 (Typed Vendor Extensions — `Option<Box<VendorExtension>>`):** Recurring hardware/ASIC/daemon stanzas (`TCAM` profiles, `system jumbomtu`, port breakouts, feature flags, `TerminAttr` daemons, event scripts) classified as `MappedEquivalent`, `SafeTargetDefaultDrop`, or `ManualHardwareReview`.
- **Ring 3 (Lossless Residual — `ResidualConfig`):** `< 5%` rare vendor-specific commands preserved verbatim for same-vendor zero-diff round-trips.

Query management posture, telemetry/flow inventory, and Ring 2 vendor extensions via `Network.hygiene.management_posture()`, `Network.hygiene.telemetry_and_flow()`, and `Network.hygiene.vendor_extensions()`.


## v1 Architecture: 10-Domain `NeutralConfig` & 3-Ring `DeviceConfig`

`NeutralConfig` organizes Ring 1 vendor-neutral intent into 10 cohesive domains (`system`, `vrfs`, `interfaces`, `routing`, `policy`, `switching`, `security`, `overlays`, `services`, `management`, plus the open `custom` extension map) with cold-boxed sub-structs (`InterfaceConfig <= 128 B`, `NeutralConfig <= 256 B`, `DeviceConfig <= 336 B`) and `Arc`-interned `PolicyCatalog` and `ManagementConfig` for fleet-wide deduplication.

`DeviceConfig` wraps the full 3-Ring device box state:

- **Ring 1 (`device.neutral`)**: pure vendor-neutral `NeutralConfig` intent.
- **Ring 2 (`device.vendor_ext`)**: typed vendor-specific directives (e.g. VTP mode, VARP virtual router MAC, CBAC, RIB groups).
- **Ring 3 (`device.residual_config`)**: lossless unmodeled vendor CLI lines.

### Zero-Pydantic Construction, Hierarchical `merge()`, & `semantic_diff()`

Construct `NeutralConfig` directly from keyword arguments or plain Python dicts (validated natively in Rust via `serde` with zero Pydantic runtime dependency, with IDE autocomplete via stdlib `TypedDict`s in `hier_config.experimental.neutral`):

```python
from hier_config import Platform
from hier_config.experimental import DeviceConfig, NeutralConfig

fabric = NeutralConfig(
    hostname="fabric-template",
    vrfs={"CORP": {"name": "CORP", "route_distinguisher": "65000:10"}},
    custom={"avd": {"fabric": "dc1"}},
)
leaf = NeutralConfig(
    hostname="leaf-01",
    interfaces={
        "Ethernet1": {
            "name": "Ethernet1",
            "mtu": 9214,
            "l3": {"vrf": "CORP", "ipv4_addresses": ["10.0.12.1/30"]},
        },
    },
)

composed = fabric.merge(leaf)
eos_text = composed.to_text(Platform.ARISTA_EOS)
reingested = DeviceConfig.from_text(Platform.ARISTA_EOS, eos_text)
diff = composed.semantic_diff(reingested.neutral)
```

### Derived `StructureGraph`, Open `CodecRegistry`, & Auto-Generated JSON Schema v1

- **Structure hygiene without dual maintenance:** `composed.undefined_references()` and `composed.unused_structures()` derive definitions and references directly from `NeutralConfig` via `StructureGraph`.
- **Open `CodecRegistry`:** `DeviceConfig.from_text(platform, text)` and `NeutralConfig.registered_codecs()` dispatch uniformly across all 14 built-in `Platform`s, 12 extended codecs (`palo_alto`, `cisco_asa`, `linux`, `frr`, `sonic`, `cumulus`, `checkpoint`, `nokia_sros`, `fastpath`, `mrv`, `f5_tmsh`, `openconfig`), and custom registered codecs.
- **Zero-Drift AST Schema & `TypedDict` Codegen:** `scripts/generate_neutral_schema.py` parses `crates/hier_config_ir/src/*.rs` directly (stdlib-only, zero new dependencies) to generate both `schemas/neutral_config.v1.schema.json` (embedded via `include_str!` in `NeutralConfig.json_schema()`, enforcing `"additionalProperties": false` on every Ring 1 `$def` while keeping `NeutralConfig.custom` open) and `hier_config/experimental/_neutral_typed_dicts.py`. Drift is enforced in CI via `./scripts/build.py check-neutral-schema`.

## v3 Stabilization: Strict Deserialization, Semantic Validation, Deep Merge, & 10/10 Lazy Views

- **Strict `#[serde(deny_unknown_fields)]`:** Every Ring 1 `NeutralConfig` struct rejects unknown keys during JSON/dict authoring (`NeutralConfig.from_dict`, `NeutralConfig.from_json`, `NeutralConfig.with_patch`), catching typos such as `"mtuu"` immediately while keeping `"custom"` open for user extensions.
- **Cross-Field Semantic Validator (`cfg.validate()`):** Runs a single deterministic pass over all 10 Ring 1 domains (VLAN IDs `1..=4094`, DSCP `0..=63`, L2/L3 switchport conflicts, self/missing `bundle_id`, circular `unnumbered_donor` chains, overlapping interface subnets per VRF, BGP neighbors missing `remote_as`, OSPF `stub`+`nssa` conflicts, and `StructureGraph` undefined references), returning structured `IrDiagnostic` dicts (`severity`, `code`, `path`, `message`).
- **Second-Order Deep `merge()`, Tombstones & Overrides:** `NeutralConfig::merge_with_opts` deep-merges nested sub-entities (`BgpNeighbor`, `BgpPeerGroup`, `BgpInterfaceNeighbor`, `BgpIpv6UnicastConfig`, `OspfArea`), supports subtractive tombstones (`remove_interfaces`, `remove_vrfs`, `remove_vlans`, `remove_bgp_neighbors`) and explicit path-keyed `bool_overrides` (`true -> false`) without breaking identity or associativity.
- **MP-BGP Per-AF Symmetry (`BgpAfPeerSettings`):** Unifies IPv4 and IPv6 unicast per-AF peer settings (`allowas-in`, `as-override`, `maximum-prefix`, policies, communities, add-path) via `.af_settings()` across Cisco IOS, Arista EOS, Cisco NX-OS, Cisco IOS-XR, and Juniper Junos codecs plus eBGP dataplane `as-override` rewriting.
- **10/10 O(1) Lazy Frozen PyO3 Domain Views & Ergonomic Patching:** All 10 domains (`system`, `vrfs`, `interfaces`, `routing`, `policy`, `switching`, `security`, `overlays`, `services`, `management`) return `Arc<NeutralConfig>`-backed `#[pyclass(frozen)]` views with zero `serde_json` serialization on property access. Use `cfg.with_patch(overlay_dict)` for strict dict-based deep patching and `device.with_neutral(updated_neutral)` to swap Ring 1 intent while preserving Ring 2 `vendor_ext` and Ring 3 `residual_config`.

## v4 Graduation: Key Hydration, Tri-State BGP, `QosPolicyMap`, Deep Views, & `DeviceConfig` Parity

- **Auto-Hydrated Map Keys (`KeyedEntity<K>`):** Dict/JSON/YAML authoring no longer requires repeating inner `name`/`id` fields inside keyed maps (`NeutralConfig.from_dict({"interfaces": {"Ethernet1": {"mtu": 9216}}})`), while mismatched explicit inner keys (e.g. `"Ethernet1": {"name": "Ethernet2"}`) fail fast with a descriptive `ValueError` / `serde` error.
- **Tri-State BGP Peer `enabled` & Canonical `import_policy`/`export_policy`:** `BgpNeighbor.enabled`, `BgpPeerGroup.enabled`, and `BgpInterfaceNeighbor.enabled` are `Option<bool>` (`None` = inherit/enabled, `Some(false)` = `shutdown`, `Some(true)` = explicitly re-enabled in a child overlay). IPv4/IPv6/MBGP/MVPN BGP peer structs standardize on `import_policy` / `export_policy` with backward-compatible `serde` aliases for `route_policy_in` / `route_policy_out`.
- **Ring 1 `QosPolicyMap` & Bidirectional Codecs:** Models `policy-map` classes (`priority`, `bandwidth`, `shape average`, `police cir`, `set dscp`, `set cos`, `queue-limit`, nested `service-policy`) across Cisco IOS, Arista EOS, Cisco NX-OS, and Cisco IOS-XR, wired into `StructureGraph` (`StructureKind::QosPolicyMap`) and `validate()`.
- **Production `validate()` Refinements:** Downgrades overlapping subnets involving a `shutdown` interface to `Warning` (`overlapping_subnet_shutdown`), warns on suspended VLAN assignments (`suspended_vlan_assigned`) and LAG member MTU mismatches (`lag_member_mtu_mismatch`), and errors on LAG members with direct L3 IPs (`lag_member_has_l3_address`) or invalid/overlapping MPLS SRGB/SRLB label blocks (`invalid_mpls_label_block`, `overlapping_srgb_srlb`).
- **Deep O(1) Sub-Entity Views, Python Tombstones, & `DeviceConfig` Parity:** Sub-collections (`cfg.switching.vlans[100]`, `cfg.security.ipv4_acls["EDGE_IN"]`, `cfg.policy.route_policies["RM_OUT"]`, `cfg.policy.prefix_lists["PL_IN"]`, `cfg.services.qos_policy_maps["WAN_OUT"]`) return O(1) frozen views (`VlanView`, `AclView`, `RoutePolicyView`, `PrefixListView`, `QosPolicyMapView`). Both `NeutralConfig.merge()`/`with_patch()` and `DeviceConfig.with_patch()` accept `remove_interfaces`, `remove_vrfs`, `remove_vlans`, `remove_bgp_neighbors`, and `bool_overrides`, and `DeviceConfig` exposes `.validate()`, `.with_patch()`, and all 10 lazy domain getters directly.
