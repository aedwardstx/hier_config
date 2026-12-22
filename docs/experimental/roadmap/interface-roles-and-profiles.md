# Interface Roles & Profiles: Config-Native, External Intent/SoT & Structural Inference

> **Status:** Experimental Roadmap & Architectural Design (`Wave 2.14`)
> **Scope:** `hier_config_ir`, `hier_config_codecs`, `hier_config_topology`, `hier_config_questions`, `hier_config_viz`, `hier_config_server`, `hier_config_ui`, `hier_config_cli` (`crates/hier_config_core` remains strictly untouched; zero new external runtime dependencies; `#![forbid(unsafe_code)]`; pure in-memory).
> **Companion Synergy:** Composes directly with [Canonical Git Fact Bundles (`2.1`)](priority-one-roadmap.md#p12-canonical-git-fact-bundle-loaderexporter-lldp-arpmac-interface-health-bidirectional-round-trip-verifier) (`LLDP` neighbor grounding), [NetBox / Nautobot SoT Reconciliation (`2.6`)](forward-parity-and-enterprise-gaps.md#53-ipam-and-asn-overlap-auditor-with-source-of-truth-reconciliation), [PCI DSS v4.0 & Purdue Segmentation (`2.11`)](../verification/pci-and-purdue-segmentation.md) (`@role:pos-terminal` / `@role:plc-cell` assertions), [Semantic Config Tagging (`1.9`)](semantic-tag-explorer-and-remediation.md), and [Fleet Site Symmetry (`SiteSymmetryQuestion`)](query-engine-and-symmetry.md).

---

## 1. Problem Statement & Motivation

In heterogeneous enterprise, campus, retail, and data-center fleets, engineers and compliance auditors rarely think in terms of raw switchport knobs (`switchport access vlan 60`, `spanning-tree bpduguard enable`, `dot1x pae authenticator`, `power inline auto`). They think in terms of **interface roles**—*what a port is for*:

- `pos-terminal`, `access-point`, `camera-poe`, `voice-workstation`, `printer-iot`
- `server-trunk`, `esxi-host`, `gpu-rail-0`, `oob-mgmt`
- `wan-uplink`, `core-p2p`, `distribution-lag`, `unused-shutdown`

Today, `hier_config_ir` models every underlying switchport attribute (`SwitchportConfig`, `Layer3InterfaceConfig`, `SwitchportNacPolicy`, `StpInterfaceConfig`, `InterfaceSecurityConfig`, `InterfaceServicesConfig`), and `DeviceRole` classifies whole devices (`router`, `l2_switch`, `firewall`). However, the **semantic intent of individual interfaces** is missing as a first-class concept.

Modeling interface roles cleanly across real-world multi-vendor fleets is non-trivial because role truth arrives from **three fundamentally different provenance tiers**—and the highest-value operational insight comes from **comparing declared intent against actual configured reality**:

```mermaid
flowchart TD
    T1["Tier 1: Config-Native Profiles & Templates\n(Junos apply-groups / interface-range, Cisco template / Smartports,\nEOS interface profile, AOS-CX port-access role, structured comments)"]
    T2["Tier 2: External Intent / SoT Sidecar Overlay\n(Juniper Mist port_usages, NetBox / Nautobot custom_fields & tags,\nInternal Intent CMS / CMDB via .hier-roles.yaml or FactBundle)"]
    T3["Tier 3: Structural Fingerprinting & Role Inference\n(Zero-config fallback over Ring 1 InterfaceConfig + LLDP facts:\nFNV-1a Port Cohorts + Signature Classifier)"]

    RESOLVER["Interface Role Resolver & Precedence Engine\n(Reconciles Tier 1, Tier 2, Tier 3 -> InterfaceRoleBinding)"]
    DRIFT["Intent vs. Reality Drift Verifier\n(Compares actual InterfaceConfig against canonical InterfaceProfile\n-> RoleDriftFinding + ConfigCitation + WorkflowRemediation)"]

    IR["First-Class IR (hier_config_ir)\nNeutralConfig.interface_profiles + InterfaceConfig.role: Option<Box<...>>"]
    SPEC["Specifiers, Questions & Assertions (hier_config_questions)\n@role:pos-terminal, @iface-role(...), interface_role_drift_free"]
    UI["Studio UI & Topology Canvas (hier_config_ui / hier_config_viz)\nProvenance-coded Badges, Profile Drill-Down Modal, Role Lens"]

    T1 --> RESOLVER
    T2 --> RESOLVER
    T3 --> RESOLVER
    RESOLVER --> IR
    IR --> DRIFT
    DRIFT --> IR
    IR --> SPEC
    IR --> UI
    DRIFT --> SPEC
    DRIFT --> UI
```

---

## 2. Pillar 1 — Config-Native Profiles, Templates & Macros (Tier 1)

Many modern network operating systems already embed named interface templates or role macros directly inside device configurations. Tier 1 extracts both the **profile catalog** (`InterfaceProfile`) and the **per-interface binding** (`InterfaceRoleBinding`) during existing `PlatformCodec::lower()` passes—with zero external dependencies.

### 2.1 Vendor-Specific Extraction Matrix

| Platform / Dialect | Native CLI Construct | Profile Definition Source | Interface Binding Source | Provenance Tag |
|---|---|---|---|---|
| **Juniper Junos** (incl. Mist-managed EX/QFX) | `groups { <name> { interfaces { ... } } }`, `interfaces { interface-range <name> { member ...; member-range ...; ... } }` | Expanded `groups.<name>` or `interface-range <name>` stanza attributes | `apply-groups [<name>]` on interface, or `member` / `member-range` inclusion in `interface-range` | `ConfigNativeTemplate` / `ConfigNativeRange` |
| **Cisco IOS / IOS-XE / NX-OS** | `template <name>`, `source template <name>`, Smartports (`macro description <role>`, `macro auto`), NX-OS `port-profile type ethernet <name>` / `inherit port-policy <name>` | `template <name>` / `port-profile <name>` body lowered through standard interface parser | `source template <name>`, `inherit port-policy <name>`, or `macro description <role>` on interface | `ConfigNativeTemplate` / `ConfigNativeMacro` |
| **Arista EOS** (incl. CloudVision Studios) | `interface profile <name>` (`command ...`), `profile <name>` under `interface EthernetX` | `interface profile <name>` command list re-parsed as an `InterfaceConfig` fragment | `profile <name>` binding under interface stanza | `ConfigNativeTemplate` |
| **Aruba AOS-CX** (incl. ClearPass DUR) | `port-access role <name>`, `port-access device-profile <name>`, `port-access lldp-group` | `port-access role <name>` (VLAN, PoE priority, trust mode, STP, client-limit, ACL) | `port-access device-profile <name>` / `associate role <name>` / `port-access fallback-role <name>` | `ConfigNativeRole` |
| **All 14+ Platforms (Convention Fallback)** | Structured comments & interface descriptions (`! role: pos-terminal`, `description AP-04 [role=access-point]`, `/* profile: wan-uplink */`) | Optional named profile in catalog (or tag-only binding if no profile template exists) | Configurable regex extractor (default patterns: `\[role=([a-z0-9_-]+)\]`, `^!\s*role:\s*([a-z0-9_-]+)$`) | `StructuredDescription` |

### 2.2 Effective Configuration vs. Declared Template Semantics

A subtle but critical distinction in Junos `apply-groups` / `interface-range` and Cisco `source template` is **local override shadowing**:

- An interface may inherit `template POS_TERMINAL` (`access_vlan: 60`, `bpduguard: true`, `dot1x_enabled: true`), yet also contain a manual line `switchport access vlan 40` directly under `interface GigabitEthernet1/0/12`.
- Codecs MUST preserve **both**:
  1. The **effective** Ring 1 `InterfaceConfig` (so L2/L3/dataplane/ROBDD verification always models what the ASIC actually forwards—here, VLAN `40`), and
  2. The **declared** `InterfaceRoleBinding { profile_ref: Some("POS_TERMINAL"), source: ConfigNativeTemplate, ... }`.
- This separation immediately feeds Pillar 3's **Drift Verifier**, which detects that `GigabitEthernet1/0/12` locally shadowed its inherited template's `access_vlan` (`40 != 60`).

---

## 3. Pillar 2 — External Intent, Management & SoT Overlays (Tier 2)

Across real enterprise fleets, **config-native templates are often absent**:

1. **Cloud-managed switches** (e.g., Juniper Mist) define rich `port_usages` (`ap`, `pos`, `camera`, `uplink`) inside Switch Templates and Site Variable overrides, but sometimes render flat per-port stanzas or opaque group names onto the switch.
2. **Internal Intent-Based Config Generators / CMDBs / NetBox / Nautobot** store authoritative port roles (`interface_role`, `port_profile`, `custom_fields.port_role`, `tags`) upstream and stamp flat CLI onto devices.
3. **Legacy or template-free NOS dialects** (HP ProCurve, older Cisco IOS, Fortinet FortiOS, VyOS) have *no* native interface-profile construct in their CLI grammar at all—the role exists *exclusively* in the upstream intent system.

Tier 2 ingests external role intent cleanly as a **Git-friendly, optional sidecar / overlay** without adding runtime network calls or vendor SDK dependencies to `hier_config`.

### 3.1 Git-Friendly Sidecar Schema (`.hier-roles.yaml`)

Operators (or CI/GitOps exporters from Mist, NetBox, Nautobot, or internal intent systems) commit an optional `.hier-roles.yaml` alongside device configs or inside an `OperationalFactBundle` (`2.1`):

```yaml
schema_version: 1
source: "intent-cms" # or "mist", "netbox", "nautobot", "manual"
generated_at: "2026-12-22T00:00:00Z"

# Optional canonical profile definitions (used for Intent vs. Reality Drift checks)
profiles:
  pos-terminal:
    description: "PCI-scoped retail point-of-sale terminal access port"
    severity: high
    match:
      switchport_mode: access
      access_vlan: { one_of: [60, 160] } # supports site-variable ranges/lists
      stp:
        portfast: true
        bpduguard: true
      nac:
        dot1x_enabled: true
        mab_enabled: true
        port_control: auto
      mac_limit: { max: 2 }
      storm_control_broadcast_pct: { max: 5 }
      poe_enabled: false

  access-point:
    description: "Enterprise Wi-Fi 6E/7 AP trunk with native mgmt VLAN & PoE+"
    severity: medium
    match:
      switchport_mode: trunk
      native_vlan: { one_of: [10, 110] }
      allowed_vlans_contains: [10, 20, 30]
      stp:
        portfast: true
        bpduguard: true
      poe_enabled: true
      lldp_neighbor_capability: "wlan_access_point"

  wan-uplink:
    description: "Routed WAN edge uplink to carrier CE/PE"
    severity: critical
    match:
      switchport_mode: routed
      mtu: { min: 1500 }
      urpf_mode: strict
      ingress_ipv4_acl_present: true

# Ordered assignment rules (most specific match wins; explicit port overrides glob/regex)
assignments:
  - device: "store-*-sw01"
    interface: "ge-0/0/[0-9]"
    role: "pos-terminal"
    profile: "pos-terminal"
    source: "mist"
    metadata:
      site_template: "retail-us-v4"
      mist_port_usage: "pos_port"

  - device: "store-*-sw01"
    interface: "ge-0/0/4[0-3]"
    role: "access-point"
    profile: "access-point"
    source: "mist"

  - device: "branch-*-procurve-01"
    interface: "1-12"
    role: "pos-terminal"
    profile: "pos-terminal"
    source: "netbox"
    metadata:
      netbox_tag: "pci-cde-pos"
```

### 3.2 External System Adapter Patterns

Rather than hardcoding HTTP clients inside the Rust core, `hier_config` provides **pure-function ingestion adapters** (CLI `hcfg roles import`, REST `POST /api/v1/snapshots/{id}/role-overlays`, and MCP `apply_role_overlay`) for common JSON/YAML exports:

| Upstream System | Export Artifact | Mapping into `.hier-roles.yaml` / `RoleOverlay` |
|---|---|---|
| **Juniper Mist** | Switch Template JSON (`port_usages`, `switch_matching.rules[].port_config`) + Site Vars | Each `port_usages.<key>` lowers to an `InterfaceProfile` (`mode`, `port_network` → VLAN, `all_networks`/`networks` → trunk VLANs, `poe_disabled`, `stp_edge`, `port_auth` → NAC, `storm_control`); each `port_config` port range (`ge-0/0/0-11` → `usage`) lowers to an `assignments` entry with `source: Mist`. |
| **NetBox / Nautobot** | REST/GraphQL JSON export of `/api/dcim/interfaces/` (`device.name`, `name`, `custom_fields.interface_role`, `tags`, `untagged_vlan`, `tagged_vlans`) | Maps `custom_fields.interface_role` or `role:<name>` tags to `assignments` with `source: NetBox` / `Nautobot`, optionally cross-checking VLAN assignments against `2.6` SoT Reconciliation. |
| **Internal Intent CMS / CMDB** | Native `.hier-roles.yaml` or `OperationalFactBundle` (`roles.json` inside `.hier-manifest.json` bundle) | Direct schema load with `source: ExternalIntent` and arbitrary `metadata` key/value pairs preserved for audit citations. |
| **Ad-Hoc Studio / MCP Overlay** | `POST /api/v1/snapshots/{id}/role-overlays` | Ephemeral session overlay allowing engineers or AI agents to label inferred cohorts interactively and export them back to `.hier-roles.yaml`. |

### 3.3 Precedence & Conflict Resolution

When multiple tiers assign a role to the same `(device, interface)`, the resolver applies a deterministic, auditable precedence order (configurable per snapshot):

1. **Tier 2 External Intent (`ExternalIntent` / `Mist` / `NetBox` / `Nautobot`)** — *authoritative intent* when present, because external SoT/intent systems remain the source of truth even if someone edited the switch CLI by hand.
2. **Tier 1 Config-Native (`ConfigNativeTemplate` / `ConfigNativeRange` / `ConfigNativeRole`)** — *authoritative on-box template* when no external overlay overrides it.
3. **Tier 1 Structured Description (`StructuredDescription`)** — explicit operator annotation in interface description/comment.
4. **Tier 3 Structural Inference (`InferredCohort` / `InferredSignature`)** — zero-config fallback when no explicit role is declared.

**Cross-Tier Disagreement Recording:** If Tier 2 says `pos-terminal` while Tier 1's on-box template says `guest-port`, the resolver does **not** silently discard Tier 1—it binds the authoritative Tier 2 role *and* emits a high-severity `RoleDriftFinding::TemplateMismatch { declared: "pos-terminal", observed_template: "guest-port" }`!

---

## 4. Pillar 3 — Behavioral / Structural Role Inference & Drift Detection (Tier 3)

Even on brownfield fleets with **zero** CLI templates and **zero** external SoT overlays, `hier_config` already has the complete Ring 1 `NeutralConfig` for every interface—plus optional live `LLDP` neighbor facts from `OperationalFactBundle` (`2.1`).

### 4.1 Canonical Structural Interface Fingerprint (`InterfaceCohort`)

Directly mirroring `crates/hier_config_questions/src/site_symmetry.rs` (`DeviceStructuralSignature`, `SiteCohort`, `SnowflakeReport`), we extract a **port-name-agnostic structural feature vector** from each `InterfaceConfig` and hash it with deterministic 128-bit FNV-1a:

- **Normalized Features Included:**
  - Administrative state (`enabled`: up vs. shutdown)
  - L2 switchport mode (`access`, `trunk`, `routed`, `dot1q_tunnel`), normalized VLAN cardinality (`access_vlan_present`, exact VLAN ID in intra-site mode vs. VLAN-role bucket in cross-site mode, `allowed_vlan_count_bucket`)
  - LAG membership (`is_lag_member`, `is_lag_bundle`)
  - STP posture (`portfast`, `bpduguard`, `bpdufilter`, `root_guard`, `loop_guard`)
  - NAC posture (`dot1x_enabled`, `mab_enabled`, `port_control`, `host_mode`, `critical_auth_action`)
  - L2 security (`mac_limit` bucket, `storm_control`, `dhcp_snooping_trust`, `arp_inspection_trust`)
  - L3 posture (`vrf`, `has_ipv4`, `has_ipv6`, `ipv4_prefix_len_bucket` e.g. `/30` or `/31` P2P vs. `/24` LAN, `urpf_mode`, `fhrp_member`)
  - Routing / MPLS / BFD participation (`ospf`, `isis`, `eigrp`, `bfd`, `mpls`)
  - Security & QoS (`has_ingress_acl`, `has_egress_acl`, `has_pbr`, `qos_trust`, `poe_enabled`, `mtu_bucket`)
  - Optional `LLDP` neighbor capability (`switch`, `router`, `wlan_access_point`, `telephone`, `station`)
- **Explicitly Excluded (Noise Stripped):** Interface name (`ge-0/0/12`), free-form description, specific IP host bits, MAC addresses.

**Result:** Across a 500-switch campus or 1,000-store retail fleet, `24,000` individual switchports collapse into **`6–15` unnamed structural `InterfaceCohort`s** (`cohort-1` = 11,400 ports, `cohort-2` = 4,200 ports, ..., plus `17` **Port Snowflakes** with weighted Jaccard similarity `< 1.0` against their nearest cohort!). Operators can immediately spot single-port configuration snowflakes and promote any cohort into a named `InterfaceProfile` with one click.

### 4.2 Signature-Based Role Classifier (Zero-Config Auto-Labeling)

Each `InterfaceConfig` (or `InterfaceCohort` centroid) is evaluated against a transparent, deterministic weighted rule table to infer a human-readable role and `confidence: f32` (`0.0..=1.0`), alongside the exact matched signals (so inference is 100% explainable, never a black-box ML guess):

| Inferred Role | Primary Structural Signals (Positive Weight) | Disqualifiers / Negative Signals | Typical Confidence |
|---|---|---|---|
| `unused-shutdown` | `enabled == Some(false)` AND (no L3 IP OR blackhole/parking VLAN) | Active LAG member or routing peer | `0.95` |
| `access-point` | `mode == Trunk` + `native_vlan` set + `poe_enabled == true` + `stp.portfast` + (`lldp == wlan_access_point` OR NAC bypass/MAB) | `lldp == switch/router` or `allowed_vlans` > 16 | `0.80–0.96` |
| `pos-terminal` | `mode == Access` + `nac.dot1x_enabled` / `mab_enabled` + `stp.bpduguard` + `mac_limit <= 2` + strict `storm_control` + `poe_enabled == false` | `mode == Trunk` or `dhcp_snooping_trust` | `0.75–0.92` |
| `voice-workstation` | `mode == Access` + `voice_vlan` set + `poe_enabled == true` + `lldp == telephone` + `nac.host_mode == multi-domain` | `mode == Routed` | `0.85–0.96` |
| `camera-poe` | `mode == Access` + `poe_enabled == true` + `mac_limit == 1` + (`mab_enabled` without `dot1x`) + `stp.bpduguard` | `voice_vlan` set | `0.72–0.88` |
| `server-trunk` | `mode == Trunk` + (`bundle_id` / LACP OR EVPN ESI) + `stp.portfast` (edge trunk) + `mtu >= 9000` + `poe_enabled == false` | `lldp == switch/router` | `0.78–0.92` |
| `uplink` / `distribution-lag` | `mode == Trunk` + (`bundle_id` / LACP) + `stp.portfast == false` + `dhcp_snooping_trust == true` + (`lldp == switch` OR `root_guard`) | `poe_enabled == true` or `dot1x_enabled` | `0.82–0.96` |
| `core-p2p` | `mode == Routed` + (`/30` or `/31` IPv4 or `/126`/`/127` IPv6) + (`ospf`/`isis`/`bfd`/`mpls` active) + `mtu >= 9000` | Default VRF absent + external eBGP only | `0.88–0.97` |
| `wan-uplink` | `mode == Routed` + (eBGP neighbor OR default static next-hop OR IPsec/GRE underlay) + `ingress_ipv4_acl` / `urpf_mode` | Pure internal IGP P2P | `0.80–0.94` |
| `oob-mgmt` | `vrf` matches `mgmt`/`oob`/`MGMT` OR interface name matches `Management*`/`fxp0`/`me0`/`mgmt0` | Transit forwarding enabled | `0.95–0.99` |

### 4.3 Intent vs. Reality Drift Verification & Remediation Synthesis (The Killer Feature)

When an interface carries an authoritative role (`Tier 1` template or `Tier 2` Mist/NetBox/Intent-CMS assignment) that references a canonical `InterfaceProfile`, the **Role Drift Verifier** evaluates every constraint in `InterfaceProfile` against the interface's actual Ring 1 `NeutralConfig`:

1. **Exact Field-Level Findings:**
   - `ge-0/0/12` (`role: pos-terminal`, `source: mist`):
     - `[HIGH]` `MissingBpduGuard`: profile requires `stp.bpduguard == true`, actual is `false` (`sw-store-042.cfg:L182-L190`)
     - `[CRITICAL]` `AccessVlanMismatch`: profile requires `access_vlan in [60, 160]`, actual is `40` (`sw-store-042.cfg:L184`)
     - `[HIGH]` `MissingNacPolicy`: profile requires `dot1x_enabled == true`, actual is `false`
2. **Closed-Loop `WorkflowRemediation` Synthesis:**
   - For every drift finding whose canonical `InterfaceProfile` specifies a deterministic target value (e.g., `access_vlan: 60`, `stp.bpduguard: true`, `nac.dot1x_enabled: true`), `SynthesizeRoleRemediationQuestion` mutates a cloned `NeutralConfig`, renders target vendor CLI via `PlatformCodec::emit()`, runs `hier_config_core::WorkflowRemediation::new(running, intended)`, and optionally proves bounded impact via `differential_reachability()` (`1.3` Compliance Diamond).
   - Output: minimal, idempotent, platform-native remediation + rollback snippets (Junos, IOS, EOS, AOS-CX, ProCurve, etc.) directly from a single vendor-neutral `InterfaceProfile`!

---

## 5. Pillar 4 — First-Class IR, Specifiers, Assertions & Studio UI

### 5.1 IR Data Model (`crates/hier_config_ir/src/roles.rs`)

`InterfaceConfig` (`crates/hier_config_ir/src/interface.rs`) enforces a strict **`<= 128 B` stack footprint** via cold-boxed `Option<Box<...>>` sub-structs. Interface role bindings MUST preserve this invariant: adding `pub role: Option<Box<InterfaceRoleBinding>>` costs only **`8 B`** when absent (`None`).

```rust
//! Vendor-neutral interface role bindings, canonical profiles, and drift findings.

use crate::device::ConfigCitation;
use crate::interface::{SwitchportMode, UrpfMode};
use crate::nac::NacPortControl;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Provenance tier that produced an [`InterfaceRoleBinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleProvenance {
    /// Tier 1: On-device vendor template (`source template`, `apply-groups`, `interface profile`).
    ConfigNativeTemplate,
    /// Tier 1: On-device interface range (`interface-range <role>`).
    ConfigNativeRange,
    /// Tier 1: On-device port-access / device-profile role (Aruba AOS-CX, Smartports macro).
    ConfigNativeRole,
    /// Tier 1: Structured comment or interface description (`[role=pos-terminal]`).
    StructuredDescription,
    /// Tier 2: Juniper Mist `port_usages` / Switch Template overlay.
    Mist,
    /// Tier 2: NetBox / Nautobot interface role or tag overlay.
    NetBox,
    /// Tier 2: Generic external intent CMS / CMDB sidecar (`.hier-roles.yaml`).
    ExternalIntent,
    /// Tier 3: Zero-config structural cohort + signature classifier inference.
    Inferred,
}

/// Severity of an intent-vs.-reality role drift finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleDriftSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Concrete mismatch between an interface's actual Ring 1 `InterfaceConfig`
/// and its bound canonical [`InterfaceProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleDriftFinding {
    /// Stable rule/field identifier (e.g. `"l2.access_vlan"`, `"stp.bpduguard"`, `"nac.dot1x"`).
    pub field: String,
    /// Severity inherited from the profile rule or profile default.
    pub severity: RoleDriftSeverity,
    /// Expected canonical value (human-readable & deterministic).
    pub expected: String,
    /// Observed actual value in `InterfaceConfig`.
    pub actual: String,
    /// Optional exact source CLI citation pointing to the offending stanza.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub citation: Option<ConfigCitation>,
    /// Whether `SynthesizeRoleRemediationQuestion` can auto-remediate this finding.
    #[serde(default)]
    pub auto_remediable: bool,
}

/// Thin-boxed (`Option<Box<InterfaceRoleBinding>>`) role attachment on [`InterfaceConfig`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceRoleBinding {
    /// Canonical kebab-case role name (e.g. `"pos-terminal"`, `"access-point"`, `"wan-uplink"`).
    pub name: String,
    /// Provenance tier that authored this binding.
    pub source: RoleProvenance,
    /// Classification confidence (`1.0` for Tier 1/Tier 2; `0.0..=1.0` for Tier 3 `Inferred`).
    pub confidence: f32,
    /// Optional key into `NeutralConfig.interface_profiles` (or fleet profile catalog).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_ref: Option<String>,
    /// Optional structural cohort ID from `InterfaceSymmetryCohortsQuestion` (`"iface-cohort-3"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cohort_id: Option<String>,
    /// Explainable signals that triggered `Inferred` classification (empty for Tier 1/2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inferred_signals: Vec<String>,
    /// Intent-vs.-reality drift findings populated by the Role Drift Verifier.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drift_findings: Vec<RoleDriftFinding>,
}

/// Canonical expected specification for a named interface role/profile.
/// Stored in `NeutralConfig.interface_profiles: BTreeMap<String, InterfaceProfile>`
/// (and/or fleet-level `RoleOverlayCatalog`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceProfile {
    /// Canonical profile name (e.g. `"pos-terminal"`).
    pub name: String,
    /// Human-readable intent description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Provenance of the profile definition (`ConfigNativeTemplate`, `Mist`, `ExternalIntent`, etc.).
    pub source: RoleProvenance,
    /// Default drift severity for violations of this profile.
    #[serde(default = "default_medium_severity")]
    pub default_severity: RoleDriftSeverity,
    /// Expected L2/L3 switchport mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_mode: Option<SwitchportMode>,
    /// Allowed access VLAN IDs (empty = unconstrained).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_access_vlans: Vec<u16>,
    /// Allowed native VLAN IDs for trunks (empty = unconstrained).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_native_vlans: Vec<u16>,
    /// VLAN IDs that MUST be present in `allowed_vlans` on trunk ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_allowed_vlans: Vec<u16>,
    /// Expected STP PortFast / edge state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_portfast: Option<bool>,
    /// Expected STP BPDU Guard state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_bpduguard: Option<bool>,
    /// Expected IEEE 802.1X authenticator state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_dot1x: Option<bool>,
    /// Expected MAB state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_mab: Option<bool>,
    /// Expected NAC port control mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_port_control: Option<NacPortControl>,
    /// Maximum allowed port-security MAC limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_mac_limit: Option<u32>,
    /// Expected PoE administrative state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_poe_enabled: Option<bool>,
    /// Minimum required MTU in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_mtu: Option<u32>,
    /// Expected uRPF mode on routed interfaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_urpf: Option<UrpfMode>,
    /// Whether an ingress IPv4 ACL must be bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_ingress_ipv4_acl: Option<bool>,
    /// Optional vendor-specific metadata (e.g., Mist `port_usage` key, NetBox tag).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}
```

### 5.2 Role-Based Specifiers, Questions & Policy-as-Code Assertions

`crates/hier_config_questions/src/specifiers.rs` already implements `@role(inner)` for **device-level** `DeviceRole` (`router`, `l2_switch`, `firewall`). To preserve 100% backwards compatibility while giving engineers ergonomic interface-role queries:

- **Interface Role Specifier Grammar (`SpecifierExpr::InterfaceRole`):**
  - Canonical function form: `@iface-role(pos-terminal)` or `@iface-role(/pos-.*/)`
  - Ergonomic shorthand (unambiguous due to `:` delimiter): **`@role:pos-terminal`**, **`@role:access-point`**, **`@role:wan-uplink`**
  - Composes with all existing Batfish specifier operators:
    - Bracketed device scoping: `/store-.*/[@role:pos-terminal]`
    - Entering-interface location resolution: `@enter(@role:pos-terminal)` (resolves to the exact `(device, interface)` entry points and their attached VLAN/SVI subnets for `ReachabilityQuestion` & `TracerouteEngine`!)
    - Set algebra: `@role:pos-terminal \ @vrf(lab)` or `@role:access-point , @role:camera-poe`
  - Optional provenance qualifier: `@role:pos-terminal[source!=inferred]` or `min_confidence: 0.85` in assertion parameters so compliance gates can choose whether inferred roles participate or trigger an `UnknownsLedger` `Conditional` warning.

- **Vendor-Agnostic Policy-as-Code Assertions (`NetworkAuditSuite`):**
  ```yaml
  assertions:
    - id: pci-pos-no-guest-wifi-reachability
      type: no_reachability
      src_locations: "@enter(@role:pos-terminal)"
      dst_locations: "@enter(@role:guest-wifi)"
      severity: critical

    - id: ap-ports-poe-and-bpduguard
      type: interface_role_compliance
      interface_role: "access-point"
      require:
        poe_enabled: true
        stp_bpduguard: true
      min_confidence: 0.80

    - id: zero-high-role-drift
      type: interface_role_drift_free
      max_severity: medium
      roles: ["pos-terminal", "wan-uplink", "oob-mgmt"]
  ```

- **New Questions, CLI & MCP Surface:**
  - `InterfaceRolesQuestion` — fleet-wide inventory of `(device, interface, role, source, confidence, profile_ref, drift_count)`.
  - `InterfaceRoleDriftQuestion` — detailed intent-vs.-reality drift table with `ConfigCitation`s and `auto_remediable` flags.
  - `InterfaceSymmetryCohortsQuestion` — Bonsai-style `InterfaceCohort` clustering + per-port snowflake detection.
  - `SynthesizeRoleRemediationQuestion` — emits per-device `WorkflowRemediation` + rollback CLI to eliminate drift findings.
  - **CLI (`hier_config_cli`):** `hcfg roles list`, `hcfg roles drift --roles-file .hier-roles.yaml`, `hcfg roles cohorts`, `hcfg roles import --from mist|netbox`, `hcfg roles remediate`.
  - **MCP (`hier_config_server`):** `list_interface_roles`, `check_interface_role_drift`, `synthesize_role_remediation`.

### 5.3 Studio Web UI & Topology Canvas UX (`hier_config_ui` + `hier_config_viz`)

1. **Interfaces Table & Device Inspector:**
   - Adds a prominent **`Role`** badge column right next to Interface Name / Status:
     - **Solid pill** (blue/teal/slate) — Authoritative Tier 1 (`Config-Native`) or Tier 2 (`Mist` / `NetBox` / `Intent-CMS`), with source icon tooltip (`mist`, `template`, `netbox`).
     - **Dashed pill + `%` badge** (e.g., `access-point 88%`) — Tier 3 `Inferred`, with hover tooltip showing the exact matched signals (`trunk + native-vlan + poe+ + lldp:ap`).
     - **Amber / Red drift badge** (e.g., `pos-terminal ⚠ 2`) — Role Drift detected; clicking opens the Role Drill-Down Modal directly on the drifted port.
   - Instant client-side search & multi-select filter chips (`role:pos-terminal`, `source:inferred`, `drift:any`).

2. **Role / Profile Drill-Down Modal:**
   - Clicking any role badge (or selecting a profile from the Fleet Roles summary bar) opens a structured 3-tab modal:
     - **Profile Spec:** Canonical `InterfaceProfile` constraints (VLANs, STP, NAC, PoE, MTU, ACLs) + provenance source.
     - **Assigned Interfaces (`N` devices / `M` ports):** Filterable fleet table showing compliant vs. drifted ports, with 1-click jump to the exact CLI line (`ConfigCitation`) in the 3-Pane Explorer.
     - **Drift & Remediation:** Side-by-side `Expected vs. Actual` diff table + 1-click **"Preview Remediation"** calling `SynthesizeRoleRemediationQuestion` to render vendor CLI + rollback scripts.

3. **Topology Canvas Role Lens / Overlay (`hier_config_viz` + Canvas2D):**
   - Optional toolbar toggle **"Role Overlay"** on the interactive topology canvas:
     - Highlights edges and endpoint stubs colored by canonical role (`wan-uplink` = crimson, `core-p2p` = indigo, `pos-terminal` = emerald, `access-point` = sky, drifted ports = pulsing amber halo).
     - Adds a role filter dropdown so operators can isolate all `wan-uplink` circuits or all `pos-terminal` access edges across a multi-site topology in `< 5 ms`.

---

## 6. Phased TDD Implementation Plan

```mermaid
flowchart LR
    P1["Phase 1: IR & Role Overlay Schema\n(hier_config_ir, .hier-roles.yaml)"]
    P2["Phase 2: Tier 1 Config-Native Extractors\n(Junos, IOS/NX-OS, EOS, AOS-CX, Desc)"]
    P3["Phase 3: Tier 3 Fingerprinting, Classifier & Drift Verifier\n(InterfaceCohort + RoleDrift + Remediation)"]
    P4["Phase 4: Specifiers, Assertions & Adapters\n(@role:<name>, Mist/NetBox import, CLI/MCP)"]
    P5["Phase 5: Studio UI & Canvas Role Overlay\n(Role Badges, Drill-Down Modal, Lens)"]

    P1 --> P2
    P1 --> P3
    P2 --> P3
    P3 --> P4
    P4 --> P5
```

| Phase | Target Crates | Key Deliverables | Confidence | Effort |
|---|---|---|---:|---:|
| **Phase 1: IR & Sidecar Schema** | `hier_config_ir`, `hier_config_topology` | `roles.rs` (`InterfaceProfile`, `InterfaceRoleBinding`, `RoleProvenance`, `RoleDriftFinding`), `Option<Box<InterfaceRoleBinding>>` on `InterfaceConfig` (verifying `size_of::<InterfaceConfig>() <= 128`), `.hier-roles.yaml` parser & `OperationalFactBundle` integration. | **95%** | S |
| **Phase 2: Tier 1 Config-Native Codecs** | `hier_config_codecs` | Extract `groups`/`interface-range` (Junos), `template`/`source template`/`port-profile` (IOS/NX-OS), `interface profile` (EOS), `port-access role`/`device-profile` (AOS-CX), and configurable structured description/comment extractors while preserving effective vs. declared semantics. | **90%** | M |
| **Phase 3: Tier 3 Inference, Cohorts & Drift** | `hier_config_questions` | 128-bit FNV-1a `InterfaceCohort` clustering + snowflake detection, transparent signature-based classifier, Intent-vs.-Reality `InterfaceRoleDriftQuestion` with `ConfigCitation`s, and `SynthesizeRoleRemediationQuestion` (`WorkflowRemediation` + rollback). | **92%** | M |
| **Phase 4: Specifiers, Assertions, Adapters & CLI/MCP** | `hier_config_questions`, `hier_config_cli`, `hier_config_server` | `@role:<name>` / `@iface-role(...)` in `specifiers.rs`, `interface_role_compliance` & `interface_role_drift_free` assertions, Mist & NetBox/Nautobot JSON-to-overlay importers, `hcfg roles ...` subcommands, REST & MCP endpoints. | **91%** | M |
| **Phase 5: Studio UI & Canvas Lens** | `hier_config_viz`, `hier_config_ui` | Provenance-coded `Role` badge column + filters in Interfaces Table, Role/Profile Drill-Down Modal with 1-click Remediation preview, and Topology Canvas Role Overlay (`ui-check` Biome + strict TS gates). | **90%** | S–M |

**Overall Feature Estimate:** Confidence **91%**, Effort **M–L** (deliverable incrementally: Phases 1 + 3 alone unlock zero-config port cohorts, role inference, and `.hier-roles.yaml` drift detection across all 14+ platforms before touching a single vendor codec).

---

## 7. Guardrails & Verification Strategy

1. **Stack & Memory Invariant:** Static `const_assert!(size_of::<InterfaceConfig>() <= 128)` enforced in `hier_config_ir` tests; snapshots with zero role data pay `0` extra heap allocations.
2. **Epistemic Honesty (`UnknownsLedger`):** Tier 3 `Inferred` roles always carry `confidence < 1.0` and explicit `inferred_signals`. Assertions using `@role:<name>` surface a `Conditional` epistemic note whenever matched ports rely solely on `Inferred` provenance below the configured confidence threshold.
3. **Zero Core Coupling:** `crates/hier_config_core` remains untouched; remediation synthesis delegates cleanly to `hier_config_core::WorkflowRemediation` via `PlatformCodec::emit()`.
4. **Declarative Scenario Coverage:** Every Tier 1 vendor template extractor, Tier 2 Mist/NetBox overlay, Tier 3 classifier rule, and drift-to-remediation loop ships with non-confidential synthetic scenarios under `testdata/scenarios/native/` verified by `cargo test --locked -p hier_config_questions --test declarative_scenarios`.
