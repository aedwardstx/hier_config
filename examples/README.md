# `hier_config` Network Analysis Examples

Standalone, executable Python demonstrations showcasing multi-device topology
synthesis, control-plane convergence, pre-change remediation impact analysis,
and device-class verification using RFC 5737 documentation IP ranges.

Run any script directly from the repository root using `uv run --no-sync` (each
script prints incremental stage-by-stage loading, topology synthesis,
control-plane/policy tables, Unknowns Ledger verdicts, and per-stage timings):

```bash
uv run --no-sync python examples/demo_01_multivendor_reachability_and_change_impact.py
uv run --no-sync python examples/demo_02_l2_stp_firewall_and_vip_load_balancer.py
uv run --no-sync python examples/demo_03_linux_tc_nfv_service_chain_and_sdwan.py
```

## Scripts

1. **`demo_01_multivendor_reachability_and_change_impact.py`** — Multi-vendor
   Cisco IOS + Arista EOS + Juniper Junos OSPF fabric with lossless vendor
   residual preservation, `hier_config` `remediation()` / `future()` ACL
   lockdown, `differential_reachability()`, and uplink-withdrawal impact checks.
2. **`demo_02_l2_stp_firewall_and_vip_load_balancer.py`** — 3-switch RSTP/STP
   Layer 2 ring failover, FortiOS zone-based stateful firewall with
   `bidirectional_traceroute()`, and VIP/pool load balancer health-tracker
   verification.
3. **`demo_03_linux_tc_nfv_service_chain_and_sdwan.py`** — Linux host policy
   routing (`ip rule`) and `tc` HTB QoS classification via
   `NeutralConfig.from_linux_text()`, SD-WAN SLA overlay path selection, and
   transparent bump-in-the-wire L2 NFV IPS inline ACL enforcement.
