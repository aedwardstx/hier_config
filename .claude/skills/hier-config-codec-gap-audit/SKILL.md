---
name: hier-config-codec-gap-audit
description: Use when auditing a vendor configuration for unmodeled residual commands in NeutralConfig, triaging Unknowns Ledger findings into forwarding-critical vs. management/cosmetic gaps, and closing codec coverage gaps with TDD and bidirectional reversibility verification.
---

# Audit Codec Coverage Gaps

Systematically find unmodeled vendor commands in a sample configuration, separate forwarding-critical gaps from benign management/cosmetic lines, produce a structured gap report, and implement missing bidirectional codec support under TDD.

In v4, vendor codecs live in `crates/hier_config_codecs/src/platforms/` and shared helpers live in `crates/hier_config_codecs/src/`. Rebuild the Python extension with `uv run --no-sync maturin develop --release --locked` after Rust edits before running Python checks.

## Step 1: Load and Lower the Vendor Config

Run the full detection, preprocessing, parsing, and lowering pipeline with `retain_residual=True` so every unmodeled command is preserved under its canonical parent header:

```python
from pathlib import Path
from hier_config import HConfig, NeutralConfig, Platform

raw_text = Path("sample.conf").read_text(encoding="utf-8")
platform = NeutralConfig.detect_platform(Platform.CISCO_IOS, raw_text)
cleaned = NeutralConfig.preprocess_text(platform, raw_text)
hc = HConfig.from_text(platform, cleaned)
nc = NeutralConfig.from_hconfig(hc, retain_residual=True)
```

- `NeutralConfig.detect_platform()` upgrades misclassified inputs (for example `CISCO_IOS` → `CISCO_XR` when RPL markers such as `end-set` or `end-policy` appear).
- `NeutralConfig.preprocess_text()` normalizes benign repeated sections, redaction placeholders, and unterminated banners before parsing.

## Step 2: Inspect Residuals and the Unknowns Ledger

Dump every unmodeled lineage directly from `residual_config`, then cross-check against `NetworkSnapshot.unknowns_ledger()` to see the engine's epistemic verdict and severity ranking:

```python
from hier_config import NetworkSnapshot

print("\n".join(nc.residual_config.to_lines()))

snap = NetworkSnapshot()
snap.add_device("sample-1", nc)
ledger = snap.unknowns_ledger()
for row in ledger.rows():
    print(row)
```

Also check `snap.unknowns_verdict()` (`"proven"`, `"conditional"`, or `"unverifiable"`) and `snap.fleet_unknowns_summary()` when auditing multiple devices at once.

## Step 3: Classify Residual Lineages

Triage each residual lineage into one of two buckets before writing any code:

| Bucket | Categories | Examples | Action |
|--------|-----------|----------|--------|
| **Forwarding-Critical** | L2 switching | VLANs, trunks, access ports, LAGs / port-channels, MLAG / vPC / VSX, STP / RSTP / MSTP | Must model in `NeutralConfig` + codec `lower()` / `emit()` |
| **Forwarding-Critical** | L3 interfaces & VRFs | IPv4/IPv6 addresses, secondary IPs, VRFs, SVIs, subinterfaces, MTU, admin state | Must model |
| **Forwarding-Critical** | Static & dynamic routing | Static routes, OSPF, OSPFv3, BGP, IS-IS, EIGRP, RIP, EVPN, VRF leaking / RIB groups | Must model |
| **Forwarding-Critical** | Policy & filtering | IPv4/IPv6 ACLs, object-groups, security zones & zone policies, NAT, PBR, route-maps / RPL, prefix-lists, community/AS-path lists | Must model |
| **Forwarding-Critical** | Redundancy, overlays & access | FHRP (HSRP/VRRP/GLBP), BFD, tunnels (GRE/IPsec/VXLAN), SD-WAN overlays, NAC / 802.1X | Must model |
| **Management / Cosmetic** | Telemetry & services | `logging`, `snmp-server`, `ntp` / `sntp`, `clock`, NetFlow / sFlow | Leave in `ResidualConfig` (preserved losslessly on same-vendor `RenderMode::Strict`) |
| **Management / Cosmetic** | Device access & UI | `banner`, `aaa`, `username`, `alias`, `line con` / `line vty`, `service timestamps`, comments | Leave in `ResidualConfig` |

## Step 4: Produce a Structured Gap Report

Document every **Forwarding-Critical** residual before editing code so scope and IR mapping are clear:

| Residual Lineage | Forwarding Impact | Target `NeutralConfig` IR Field | Target Codec File |
|------------------|-------------------|---------------------------------|-------------------|
| `router ospf <id> / area <n> nssa` | Changes OSPF area LSA type & default-route injection | `model.ospf_processes[*].areas` (`OspfAreaType::Nssa`) | `crates/hier_config_codecs/src/platforms/<platform>.rs` |
| `interface <if> / ip policy route-map <rm>` | Redirects ingress traffic before FIB lookup | `model.interfaces[*].pbr_policy`, `model.pbr_policies` | `crates/hier_config_codecs/src/platforms/<platform>.rs` |

Platform codec mapping:
- Dedicated codecs: `arista_eos.rs`, `aruba_aoscx.rs`, `cisco_ios.rs`, `cisco_nxos.rs`, `cisco_xr.rs`, `fortinet_fortios.rs`, `hp_procurve.rs`, `juniper_junos.rs`, `vyos.rs`.
- Baseline codecs: `baseline.rs` (`NokiaSrl`, `HpComware5`, `HuaweiVrp`, `RuckusFastiron`, `Generic`).
- Shared protocol helpers: `ospf_vrf_codecs.rs`, `ipv6_routing_codecs.rs`, `eigrp_rip_codecs.rs`, `stp_codecs.rs`, `policy_fwd.rs`, `firewall_codecs.rs`, `evpn_topo_codecs.rs`, `nac_codecs.rs`.

## Step 5: Implement via TDD and Verify Reversibility

1. **Write a failing test first**: add the unmodeled command(s) to the platform's representative config in `crates/hier_config_codecs/tests/reversibility_invariants.rs` (and a targeted unit/round-trip test in the platform's test file) asserting that the target `NeutralConfig` field is populated and the command leaves `residual_config`.
2. **Implement both directions together**: update `canonicalize_tree()`, `lower()` (marking consumed nodes via `consumed.mark(node_id)`), and `emit()` in the target codec. Never add a `lower()` path without the matching `emit()` path — any field entering `NeutralConfig` must survive `lower(emit(model)) == model`.
3. **Verify all three reversibility invariants and native gates**:

```bash
cargo fmt --check
cargo clippy --locked --package hier_config_codecs --lib -- -D warnings
cargo test --locked --package hier_config_codecs --test reversibility_invariants
```

Confirm:
- `lower(emit(model)) == model` (model-only reversibility — zero silent emit drops)
- `render_tree(..., RenderMode::Strict)` round-trips both `model` and `residual` identically
- `emit(lower(emit(model)))` produces the exact same lines as `emit(model)` (idempotent second emit)
