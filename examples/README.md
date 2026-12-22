# `hier_config` Showcase Examples (Python & Rust)

Ten self-contained, executable Python scenarios plus two pure-Rust Cargo
examples demonstrating the full breadth of `hier_config` v4: lazy multi-vendor
network verification, model-driven config generation, cross-vendor translation
with equivalence proofs, brownfield load-modify-render patching, hybrid
model + template workflows, and Policy-as-JSON fleet auditing.

Each Python scenario lives in its own directory with its own configs/data and a
runnable `run.py` script powered by `_ui.py` (ANSI-colored banners, ASCII
topology maps, Unicode tables, syntax-highlighted CLI diffs, and millisecond
timings; honors `NO_COLOR=1`).

## Quick Run (Python)

After building the Rust extension (`uv run --no-sync maturin develop --release --locked`):

```bash
uv run --no-sync python examples/01_multivendor_change_impact/run.py
uv run --no-sync python examples/02_l2_stp_firewall_and_vip_lb/run.py
uv run --no-sync python examples/03_linux_qos_nfv_and_sdwan/run.py
uv run --no-sync python examples/04_lazy_scale_acl_audit_and_policy_path/run.py
uv run --no-sync python examples/05_site_symmetry_resiliency_and_bgp_security/run.py
uv run --no-sync python examples/06_multi_vendor_intent_fabric/run.py
uv run --no-sync python examples/07_model_to_config_generation/run.py
uv run --no-sync python examples/08_cross_vendor_conversion/run.py
uv run --no-sync python examples/09_load_modify_render_remediate/run.py
uv run --no-sync python examples/10_model_template_hybrid/run.py
```

## Quick Run (Rust)

```bash
cargo run --locked -p hier_config_codecs --example ir_builder_and_mutate
cargo run --locked -p hier_config_questions --example policy_json_audit
```

## Python Scenarios

1. **`01_multivendor_change_impact/`** — Multi-vendor OSPF fabric
   (Cisco IOS `leaf-a` → Arista EOS `core-spine` → Juniper Junos `edge-z`, plus
   an unread remote branch `branch-lon`). Demonstrates `Network.open()` lazy
   loading, lossless residual round-trip & cross-vendor audit (`IOS -> EOS`),
   Copy-on-Write `stage()` & incremental `stage_cli()`, symbolic
   `diff_reachability()` with `FlowChangeRecord` diagnostics, `NetworkAuditSuite`,
   and minimal vendor remediation + rollback CLI.
2. **`02_l2_stp_firewall_and_vip_lb/`** — 3-switch Cisco IOS RSTP ring
   (`sw1`, `sw2`, `sw3`) → zone-based stateful firewall (`fw1`) → IP-SLA tracked
   VIP load balancer (`lb1`) → dual backends (`host-z1`, `host-z2`). Demonstrates
   root election & loop blocking, bidirectional stateful traces vs. unsolicited
   `DMZ -> TRUST` denial, L2 trunk failover, firewall lockdown, and backend
   health-check fail-closed verification.
3. **`03_linux_qos_nfv_and_sdwan/`** — Linux host (`linux-a` parsed via
   `NeutralConfig.from_linux_text()` with `ip rule` + `tc` HTB QoS) → SD-WAN
   edges (`sdwan1`, `sdwan2`) → transparent bump-in-the-wire L2 NFV IPS
   (`nfv-ips1`) → `host-z`. Demonstrates EF vs. best-effort `tc` HTB
   classification, SD-WAN SLA color steering, zero-router-edit inline IPS
   blocking, and local Linux `ip rule blackhole` quarantine.
4. **`04_lazy_scale_acl_audit_and_policy_path/`** — 6-device multi-site
   repository (`dc-east` + 3 unrelated remote sites kept 100% unread on disk).
   Demonstrates tiered lazy hydration gauges (`0/6 -> 1/6 -> 3/6`), positional
   glob queries (`"fw-*"`), symbolic BDD shadowed-rule & SSH exposure checks,
   firewall `policy_path()` minimal cut-set analysis, and Copy-on-Write ACL
   cleanup with zero reachability regressions.
5. **`05_site_symmetry_resiliency_and_bgp_security/`** — 7-device multi-site
   BGP WAN (`sitea` & `siteb` isomorphic twins, drifted snowflake `sitec`,
   Arista EOS cores `isp-core1`/`isp-core2`). Demonstrates Bonsai
   `site_symmetry()` snowflake detection, zero-config `resiliency()` SPOF
   scanning, `control_plane_security()` BGP hygiene auditing, and
   `simulate_route_leak()` RFC 1918 blast-radius quantification.
6. **`06_multi_vendor_intent_fabric/`** — AVD-style 3-layer hierarchical intent
   composition (`global_fabric -> pod_1 -> leaf_01`) via `NeutralConfig.merge()`,
   simultaneous compilation to Arista EOS, Juniper Junos, and Cisco NX-OS,
   cross-vendor `semantic_diff()`, and reachability verification.
7. **`07_model_to_config_generation/`** — Pure model-to-config generation from
   `NeutralConfig` (L2/L3 interfaces, VRF `CORP`, OSPF + eBGP, prefix-list &
   route-map, IPv4 ACL, and `ManagementConfig` with `SecretValue`-redacted
   credentials), zero-undefined-reference validation via `Network`, and
   multi-vendor compilation to Arista EOS, Juniper Junos, and Cisco NX-OS.
8. **`08_cross_vendor_conversion/`** — Cross-vendor config conversion
   (Cisco IOS → Arista EOS & Juniper Junos) via `DeviceConfig.translate_to()`
   demonstrating fail-closed strict checks, audited `TranslationReport` output,
   `semantic_diff()`, and closed-loop dataplane reachability & ACL equivalence
   proofs before vs. after migration.
9. **`09_load_modify_render_remediate/`** — Brownfield workflow: load an
   existing Cisco IOS config into 3-Ring `DeviceConfig` retaining Ring 3
   residuals, apply structured IR edits via both `NeutralConfig.merge()` and
   `to_dict()` → `from_dict()`, render back losslessly with `strict=True`, and
   generate minimal Cisco IOS remediation + rollback patches via
   `WorkflowRemediation` / `HConfig.remediation()`.
10. **`10_model_template_hybrid/`** — Hybrid model + template workflow combining
    layered JSON + YAML intent (`fabric_base.json` + `rack01_override.yaml`),
    Draft 2020-12 schema validation against `schemas/neutral_config.v1.schema.json`,
    stdlib `string.Template` hardware boilerplate rendering, and end-to-end
    `Network` verification.

## Rust Examples

1. **`crates/hier_config_codecs/examples/ir_builder_and_mutate.rs`** — Pure-Rust
   `NeutralConfig` construction, `SecretValue` serde redaction & JSON round-trip,
   brownfield Cisco IOS loading into `DeviceConfig`, in-place mutation via
   `_mut()` domain helpers (interfaces, BGP, ACLs, management), and lossless
   `RenderMode::Strict` rendering.
2. **`crates/hier_config_questions/examples/policy_json_audit.rs`** (with
   `fleet_policy.json`) — 26-rule Policy-as-JSON compliance audit deserialized
   directly into `NetworkAuditSuite` via `serde_json`, covering reachability,
   isolation, ECMP multipath consistency, BGP/OSPF/IS-IS/L3 session hygiene,
   loop freedom, ACL line reachability, undefined references, management
   posture (`ManagementPostureQuestion`), and differential change impact
   (`evaluate_differential()`), emitting both a terminal summary table and a
   JSON report.
