---
name: hier-config-codec-gap-audit
description: Use when auditing a single vendor config or a multi-device fleet corpus for unmodeled residual lines in ResidualConfig, ranking the highest-impact gaps by Pareto line count, routing each command into the Three-Ring IR (Ring 1a forwarding, Ring 1b management, Ring 2 vendor extensions) to minimize Ring 3 residuals, and closing gaps with TDD and bidirectional reversibility verification.
---

# Audit Codec Coverage Gaps & Minimize Residual Config

Systematically measure what remains in `ResidualConfig` (Ring 3) across a single configuration or an entire fleet corpus, rank gaps by total strict-residual line impact, route every legitimate command into the right ring of the Three-Ring IR, and implement lossless bidirectional codec support under TDD.

In v4, vendor codecs live in `crates/hier_config_codecs/src/platforms/` and shared helpers live in `crates/hier_config_codecs/src/`. Never modify `crates/hier_config_core/`. Rebuild the Python extension with `uv run --no-sync maturin develop --release --locked` after Rust edits before running Python checks.

## Step 1: Audit Residuals at Single-Config or Corpus Scale

Always run the full detection, preprocessing, parsing, and lowering pipeline with `retain_residual=True` (and `LoweringMode::Full` — the default) so every unmodeled command is preserved under its canonical parent header.

### Single-config quick inspect

```python
from pathlib import Path
from hier_config import HConfig, Network, NeutralConfig, Platform

raw_text = Path("sample.conf").read_text(encoding="utf-8")
platform = NeutralConfig.detect_platform(Platform.CISCO_IOS, raw_text)
cleaned = NeutralConfig.preprocess_text(platform, raw_text)
hc = HConfig.from_text(platform, cleaned)
nc = NeutralConfig.from_hconfig(hc, retain_residual=True)

strict_residual = nc.residual_config.to_lines()
total_lines = len(hc.to_lines())
print(f"Strict residual: {len(strict_residual)}/{total_lines} ({100 * len(strict_residual) / max(total_lines, 1):.2f}%)")
print("\n".join(strict_residual))

net = Network.from_neutral_configs({"sample-1": nc})
print("Verdict:", net.unknowns_verdict())
for row in net.unknowns_ledger().rows():
    print(row)
```

### Fleet / corpus Pareto audit (recommended for maximum reduction)

When reducing residuals across a corpus of configs, **always measure both metrics** and rank by strict-residual impact:

1. **Strict residual lines**: `len(nc.residual_config.to_lines())` — counts every unmodeled leaf **plus** every ancestor header (`interface ...`, `router bgp ...`, `vlan ...`) kept alive solely to anchor that leaf.
2. **Leaf residual lines**: lines in `residual_config` that have no children.
3. **Parent-header cascade amplification**: a single unmodeled leaf appearing on 500 interfaces forces 500 `interface ...` parent headers into strict residual (a 2× multiplier). Prioritize high-frequency child commands inside `interface`, `vlan`, `router`, and `line` blocks first — eliminating the last unmodeled child in a section deletes both the child and its parent header from `ResidualConfig`.

Group residual leaves by `(platform, top_level_prefix)` and `(platform, parent_section_prefix, child_prefix)` (normalizing numbers/IPs/names to `<N>`/`<ID>`), then sort descending by `(leaf_count + parent_headers_freed)`. Work strictly from the top of the Pareto table downward.

Also inspect `net.fleet_unknowns_summary()` and `ModelingCoverageQuestion` to surface forwarding-affecting residuals (`Conditional` / `Unverifiable`) alongside raw line-count heavy hitters.

## Step 2: Route Every Residual Into the Three-Ring IR

**Do NOT default to leaving management, telemetry, or hardware lines in `ResidualConfig`.** `ResidualConfig` (Ring 3) is a last resort for genuinely unknown/future vendor syntax or unmodeled secret-bearing lines. Route every audited command family into the highest appropriate ring:

| Ring | Target IR | What Belongs Here | Codec Location |
|------|-----------|-------------------|----------------|
| **Ring 1a — Forwarding & Control Plane** | `NeutralConfig` core domains (`interfaces`, `vrfs`, `routing`, `switching`, `security`, `overlays`, `services`, `multicast`, plus boxed `InterfaceServicesConfig`) | L2/L3 interfaces, VLANs, LAG/MLAG, STP/RSTP/MSTP, static & dynamic routing (OSPF/OSPFv3/BGP/IS-IS/EIGRP/RIP/EVPN/VRF leak), MPLS/SR/SRv6, multicast/PIM/IGMP/MSDP/MVPN/BIER, ACLs/zones/NAT/PBR/route-maps/RPL, FHRP/BFD/tunnels/SD-WAN, QoS/NAC/802.1X, per-interface services (DHCP helpers, voice VLAN, PoE, speed/duplex, redirects, loop-protect, UDLD, storm-control, LACP fallback, service-policy, flow monitors) | `platforms/<platform>.rs` + shared helpers (`ospf_vrf_codecs.rs`, `ipv6_routing_codecs.rs`, `eigrp_rip_codecs.rs`, `stp_codecs.rs`, `multicast_codecs.rs`, `mpls_codecs.rs`, `srv6_codecs.rs`, `policy_fwd.rs`, `firewall_codecs.rs`, `evpn_topo_codecs.rs`, `nac_codecs.rs`, `qos_codecs.rs`, `lb_codecs.rs`) |
| **Ring 1b — Vendor-Neutral Management Plane** | `ManagementConfig` (`management.rs`) | AAA, TACACS+/RADIUS, local users & privilege levels (`SecretValue`), SSH/VTY/console lines, SNMP, syslog/logging, NTP/SNTP/clock/timezone, banners, DNS/domain/name-servers, NetFlow/IPFIX/sFlow/gNMI telemetry, CoPP, HTTP/HTTPS/eAPI/RESTCONF services, LLDP/CDP global knobs, aliases | `management_codecs.rs` + `aaa_snmp_codecs.rs` |
| **Ring 2 — Typed Vendor Extensions** | `VendorExtension` / `PlatformExtensionData` (`vendor_ext.rs`, including structured `stanzas`) | Vendor-specific hardware/ASIC/OS knobs with no cross-vendor neutral meaning: TCAM/SDM profiles, VDC/VSAN/fabric profiles, chassis/module/stack/boot stanzas, platform-specific queueing/hardware policies, vendor-unique diagnostic or licensing stanzas | `vendor_ext_codecs.rs` |
| **Ring 3 — `ResidualConfig` (Last Resort)** | `ResidualConfig` | Genuinely novel/unrecognized syntax, syntax whose semantics are ambiguous, or **any unmodeled secret-bearing line** (passwords, keys, community strings, crypto hashes) that does not yet have a `SecretValue`-backed Ring 1 field | Preserved losslessly on same-vendor `RenderMode::Strict` |

### Hard Guardrails When Modeling Residuals

1. **Never leak secrets into plain strings or Ring 2**: Every credential, password, pre-shared key, SNMP community, TACACS/RADIUS secret, or crypto hash must use `SecretValue` in Ring 1. `VendorExtension` / `PlatformExtensionData::stanzas` MUST enforce a secret-token guard so secret-bearing lines are never absorbed into Ring 2.
2. **Preserve struct-size & RSS budgets**: Never bloat hot structs (`NeutralInterface` / `InterfaceConfig`, `NeutralConfig`, `BgpPeer`, etc.) with unboxed optional fields. Put new optional per-interface or per-device sub-models behind `Option<Box<...>>` (for example `InterfaceServicesConfig` or domain sub-configs) and verify `scale_regression::compact_ir_and_dataplane_struct_size_budgets`.
3. **Never silently drop syntax**: Only call `consumed.mark(node_id)` (or mark child nodes consumed) when `emit()` faithfully reproduces the exact semantics on round-trip. If a command has an unrecognized option/variant, leave that specific line unconsumed so Ring 3 preserves it losslessly instead of silently losing it.
4. **Canonicalize before lowering**: If residual noise comes from vendor abbreviations, default-value noise, or port-range formatting (for example `ProCurve` port ranges or `EOS` aliases), normalize in `canonicalize_tree()` rather than duplicating parser branches.

## Step 3: Produce a Structured Pareto Gap Report

Before editing code, write a concise gap table ordered by strict-residual line savings:

| Rank | Platform(s) | Residual Pattern | Leaf Lines | Est. Strict Lines Freed | Target Ring & IR Field | Target Codec File |
|------|-------------|------------------|-----------:|------------------------:|------------------------|-------------------|
| 1 | `HP_PROCURVE` | `vlan <id> / tagged <ports>` | 42,100 | 55,000 | Ring 1a `interfaces[*].l2` | `platforms/hp_procurve.rs` |
| 2 | `CISCO_IOS`, `ARISTA_EOS` | `interface <if> / ip helper-address <ip>` | 18,400 | 31,200 | Ring 1a `InterfaceServicesConfig.dhcp_helpers` | `platforms/cisco_ios.rs`, `platforms/arista_eos.rs` |
| 3 | `CISCO_IOS` | `logging host <ip>` | 6,200 | 6,200 | Ring 1b `ManagementConfig.syslog` | `management_codecs.rs` |
| 4 | `ARISTA_EOS` | `hardware tcam / ...` | 3,900 | 4,400 | Ring 2 `VendorExtension` (`PlatformExtensionData::stanzas`) | `vendor_ext_codecs.rs` |

### Cross-Platform Generalization Check

Whenever you add a Ring 1a or Ring 1b IR field for one vendor, check sibling platforms (`CISCO_IOS`, `ARISTA_EOS`, `CISCO_NXOS`, `CISCO_XR`, `ARUBA_AOSCX`, `HP_PROCURVE`, `JUNIPER_JUNOS`, `VYOS`, `FORTINET_FORTIOS`, `baseline.rs`) for the equivalent syntax and wire them in the same pass so one IR field pays off across the entire fleet.

## Step 4: Implement via TDD and Verify Reversibility & Fleet Impact

1. **Write a failing test first**: Add representative synthetic commands (never copy real customer secrets/IPs) to `crates/hier_config_codecs/tests/integration/residual_reduction_roundtrip.rs` (or the platform's round-trip test file) and `crates/hier_config_codecs/tests/integration/reversibility_invariants.rs`, asserting:
   - The target Ring 1 / Ring 2 IR field is populated,
   - `residual_config` is empty for those lines,
   - Secret-bearing lines are redacted via `SecretValue` (and never appear in `VendorExtension`).
2. **Implement both directions together**: Update `canonicalize_tree()`, `lower()` (marking consumed nodes), and `emit()` together. Never add a `lower()` path without the matching `emit()` path — every field entering Ring 1 or Ring 2 must survive `lower(emit(model)) == model`.
3. **Check epistemic / unknowns test fixtures**: Moving a previously unmodeled command (such as `service-policy output ...` or `ip pim sparse-mode`) out of `ResidualConfig` can flip epistemic tests that used it as an intentional unknown from `Conditional`/`Unverifiable` to `Proven`. Always run `hier_config_questions` tests and update any affected epistemic test fixtures (`crates/hier_config_questions/src/unknowns.rs`, `crates/hier_config_questions/tests/integration/epistemic_and_coverage.rs`, `testdata/scenarios/native/specifier_grammar_and_epistemic_mcdc.json`, `tests/integration/test_unknowns_and_oracle.py`) to use a genuinely unmodeled command (e.g. `shape average ...`).
4. **Verify all reversibility, struct-size, golden-corpus, and native gates**:

```bash
git diff --exit-code crates/hier_config_core
cargo fmt --check
cargo clippy --locked --workspace --lib --bins -- -D warnings
cargo test --locked -p hier_config_ir -p hier_config_codecs
cargo test --locked -p hier_config_codecs --test integration reversibility_invariants
cargo test --locked -p hier_config_codecs --test integration golden_full_box_coverage
cargo test --locked -p hier_config_questions --lib --test integration --test declarative_scenarios
cargo test --locked -p hier_config_questions --test integration scale_regression::compact_ir_and_dataplane_struct_size_budgets
```

Confirm all three reversibility invariants:
- `lower(emit(model)) == model` (model-only reversibility — zero silent emit drops)
- `render_tree(..., RenderMode::Strict)` round-trips both modeled IR and `residual` with zero remediation diff
- `emit(lower(emit(model)))` produces the exact same lines as `emit(model)` (idempotent second emit)

5. **Re-run the Pareto corpus audit** and report exact before/after per-platform strict residual lines, leaf residual lines, % reduction, and the new top remaining residual families for the next wave.
