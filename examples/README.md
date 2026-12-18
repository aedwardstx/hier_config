# `hier_config` Network Verification Examples

Five self-contained, executable scenarios demonstrating the full capabilities of
`hier_config`'s Rust-backed multi-vendor network verification engine and unified
`Network` API. Each scenario lives in its own directory with real device
configurations (`configs/`), candidate/intended configs (`intended/`), physical
wiring (`layer1_topology.json`), and a runnable `run.py` script that prints
ANSI-colored ASCII topology maps, lazy-hydration gauges, Unicode tables,
syntax-highlighted CLI remediation diffs, and millisecond timings (honoring
`NO_COLOR=1`).

## Quick Run

After building the Rust extension (`uv run --no-sync maturin develop --release --locked`):

```bash
uv run --no-sync python examples/01_multivendor_change_impact/run.py
uv run --no-sync python examples/02_l2_stp_firewall_and_vip_lb/run.py
uv run --no-sync python examples/03_linux_qos_nfv_and_sdwan/run.py
uv run --no-sync python examples/04_lazy_scale_acl_audit_and_policy_path/run.py
uv run --no-sync python examples/05_site_symmetry_resiliency_and_bgp_security/run.py
```

## Scenarios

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
