# Remaining Batfish Parity Backlog & Long-Tail Extensions

This document tracks the status of upstream Batfish parity in `hier_config` v4, distinguishing **waves that have now shipped** on the branch from the **genuine remaining long-tail edge cases** deferred for future follow-up. Every item layers cleanly onto downstream crates (`hier_config_{ir,codecs,topology,dataplane,questions,cloud,batfish_compat}`) with `crates/hier_config_core` kept focused on syntax and remediation.

---

## 1. Parity Waves Completed Since Initial Audit

All four major parity waves identified in the initial Batfish capability audit are **now implemented and tested**:

| Capability Area | Current Status | Crate / Module |
|---|---|---|
| **Cloud Infrastructure (`AWS` & `Azure`)** | **Shipped** — VPCs/VNets, Subnets, Route Tables/UDRs, IGW/NATGW, Transit Gateways, VPC Peering, Security Groups, NACLs/NSGs, ALB/NLB, and endpoints lower into `NeutralConfig` + `NetworkSnapshot`. | `crates/hier_config_cloud` (`aws.rs`, `azure.rs`) |
| **Deep Built-In Vendor Codecs (14 Platforms)** | **Shipped** — Cisco IOS/IOS-XE, NX-OS, IOS-XR, Arista EOS, Juniper Junos, Fortinet FortiOS, Aruba AOS-CX, HP ProCurve, VyOS, plus baseline Comware5, Huawei VRP, Nokia SR Linux, Ruckus FastIron, Generic; verified by `reversibility_invariants.rs` and `active_only_lowering.rs`. | `crates/hier_config_codecs/src/platforms/` |
| **Extended Security, Linux, ADC & Carrier Codecs** | **Shipped** — Palo Alto PAN-OS (flat `set` + SCM Terraform Plan JSON), Cisco ASA, Check Point Gaia & Management JSON, FRR / Cumulus NCLU / SONiC `config_db.json`, F5 BIG-IP TMSH/IMISH, A10 ACOS, HAProxy, Linux (`ip`/`nftables`/`tc`), Nokia SR OS, Broadcom FASTPATH, and MRV. | `crates/hier_config_codecs/src/{palo_alto_codecs,cisco_asa_codecs,checkpoint_codecs,frr_cumulus_codecs,f5_tmsh_codecs,lb_codecs,linux_codecs,sros_and_legacy_codecs}.rs` |
| **Dynamic IPv6, RFC 5549, Tracking & ISP Auto-Modeling** | **Shipped** — Dynamic BGPv6 & OSPFv3 route exchange, RFC 5549 IPv4-over-IPv6 link-local next-hops, dataplane-coupled `TrackReachability`/`TrackRoute` evaluation, `isp_configuration.json` synthesis, and **113+ Batfish Tier 1–5 reference testrigs**. | `crates/hier_config_dataplane`, `crates/hier_config_batfish_compat` |

---

## 2. Genuine Remaining Long-Tail Capability Gaps

The items below represent deeper vendor-specific sub-features or legacy Batfish test harnesses that remain intentionally scoped as future enhancements:

| Category | Remaining Gap | Confidence | Target Crate(s) | Notes |
|---|---|---:|---|---|
| **Multi-Cloud High-Level IR (`GCP` + `CloudFabric`)** | Native GCP VPC/Firewall/Cloud-Router ingestion *(not modeled in upstream Batfish either)* plus unified cross-cloud `CloudFabric` / Terraform Plan abstractions. | **80%** | `hier_config_cloud`, `hier_config_ir` | Builds on shipped AWS & Azure models; see [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md). |
| **Panorama / FortiManager Multi-Layer Inheritance** | Multi-tier Panorama `Device Group` / `Template Stack` and FortiManager `ADOM` pre-rulebase + post-rulebase inheritance hierarchies prior to device flattening. | **85%** | `hier_config_codecs` | Flattened device exports and SCM Terraform Plan JSON already work today. |
| **Deep Firewall NAT & ALG Edge Stanzas** | Full Cisco ASA Twice-NAT manual ordering corner cases, Juniper SRX multi-pool source/destination NAT ruleset chaining, and FortiOS `vip` / `ippool` port-forwarding permutations. | **85%** | `hier_config_codecs`, `hier_config_dataplane` | Core static/dynamic SNAT/DNAT and VIP load balancing are already modeled. |
| **Junos Conditional / Generated Route Contributor Policies** | Full Junos `routing-options generate` / `aggregate` per-contributor policy evaluation and attribute inheritance (`GeneratedRouteHelper`) during fixed-point convergence. | **80%** | `hier_config_ir`, `hier_config_dataplane` | Standard BGP aggregate summary/suppress semantics already work today. |
| **IP Multicast (`PIM-SM` / `IGMP Snooping`)** | Modeling `ip pim sparse-mode` / `ip pim-sparse enable`, RP discovery, and L2 IGMP snooping trees *(note: upstream Batfish does not simulate multicast dataplanes either)*. | **75%** | `hier_config_ir`, `hier_config_dataplane` | Surfaced on campus/DC configs during Unknowns Ledger audits; only needed if verifying multicast distribution trees. |
| **Legacy Role-Inference `.ref` Schema (`node_roles.json`)** | Exact Batfish legacy JSON regex-role schema for `tests/roles/*.ref` and parse-log string formatting (`tests/logging/*.ref`). | **90%** | `hier_config_batfish_compat` | `OutliersQuestion` and `FileParseStatusQuestion` already provide the underlying mechanics. |
| **1,863 Internal Java Unit Tests (`*Test.java`)** | Upstream Batfish internal JUnit classes testing Java-specific AST visitors and helper internals. | **95% (Strategy)** | `scripts/diff_batfish_oracle.py` | Do **not** translate Java unit tests 1-for-1; run automated **A/B differential oracle checks** against `.cache/batfish-jvm/` and **Containerlab** real-NOS images ([Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md)). |

---

## 3. Recommended Next Follow-Up Order

See the [Master Prioritized Ideation Backlog](prioritized-master-backlog.md) for how these items rank alongside memory optimization, operational grounding, and resiliency verification:

1. **FortiOS `vip` / `ippool` + Panorama / FortiManager inheritance flattening** (highest enterprise firewall fidelity return).
2. **Automated Batfish-JVM + Containerlab differential CI gate** on complex multi-feature snapshots.
3. **`CloudFabric` + GCP VPC/Firewall Terraform Plan ingestion** for unified hybrid-cloud verification.
4. **Optional IP Multicast (`PIM-SM` / `IGMP`)** only if multicast reachability enters scope.
