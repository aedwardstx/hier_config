# Remaining Batfish Parity Backlog & Long-Tail Extensions

This document tracks the status of upstream Batfish parity in `hier_config` v4, distinguishing **shipped parity waves** on the branch from the **remaining ranked roadmap items (#6–#8)** and long-tail extensions deferred for future follow-up. Every item layers cleanly onto downstream crates (`hier_config_{ir,codecs,topology,dataplane,questions,cloud,batfish_compat}`) with `crates/hier_config_core` kept focused on syntax and remediation.

---

## 1. Shipped Batfish Parity Capabilities

All initial parity waves plus parity items **#1–#5** are **now shipped and tested**:

| Capability Area | Current Status | Crate / Module |
|---|---|---|
| **Cloud Infrastructure (`AWS`, `Azure` & `GCP`)** | **Shipped** — **AWS** (VPCs, Subnets, Route Tables, IGW/NATGW, Transit Gateways with per-attachment route tables, VPC Peering, VPC Endpoints / PrivateLink, AWS Network Firewall, Direct Connect Gateway, Security Groups, NACLs, ALB/NLB, EC2), **Azure** (VNets, Subnets, VNet Peering, UDRs, NSGs, Azure Firewall, Application Gateway, VMs), and **GCP** (VPC Networks, Subnetworks + secondary ranges, Priority/Tag Firewalls + implied rules, Custom Routes, VPC Peering, Cloud Router eBGP & Cloud NAT, Cloud VPN, Forwarding Rules, Instances) lower into `NeutralConfig` + `NetworkSnapshot`. | `crates/hier_config_cloud` (`aws.rs`, `azure.rs`, `gcp.rs`) |
| **Deep Built-In Vendor Codecs (14 Platforms)** | **Shipped** — Cisco IOS/IOS-XE, NX-OS, IOS-XR, Arista EOS, Juniper Junos, Fortinet FortiOS, Aruba AOS-CX, HP ProCurve, VyOS, plus baseline Comware5, Huawei VRP, Nokia SR Linux, Ruckus FastIron, Generic; verified by `reversibility_invariants.rs` and `active_only_lowering.rs`. | `crates/hier_config_codecs/src/platforms/` |
| **Extended Security, Linux, ADC & Carrier Codecs** | **Shipped** — Palo Alto PAN-OS (flat `set` + SCM Terraform Plan JSON), Cisco ASA, Check Point Gaia & Management JSON, FRR / Cumulus NCLU / SONiC `config_db.json`, F5 BIG-IP TMSH/IMISH, A10 ACOS, HAProxy, Linux (`ip`/`nftables`/`tc`), Nokia SR OS, Broadcom FASTPATH, and MRV. | `crates/hier_config_codecs/src/{palo_alto_codecs,cisco_asa_codecs,checkpoint_codecs,frr_cumulus_codecs,f5_tmsh_codecs,lb_codecs,linux_codecs,sros_and_legacy_codecs}.rs` |
| **Central Firewall Manager Inheritance Flattening** | **Shipped** — Panorama `DeviceGroup` pre/local/post-rulebase inheritance with object overrides and FortiManager ADOM header/package/footer inheritance with per-device dynamic mappings. | `crates/hier_config_codecs` |
| **Dynamic IPv6, RFC 5549, Tracking & ISP Auto-Modeling** | **Shipped** — Dynamic BGPv6 & OSPFv3 route exchange, RFC 5549 IPv4-over-IPv6 link-local next-hops, dataplane-coupled `TrackReachability`/`TrackRoute` evaluation, `isp_configuration.json` synthesis, and **113+ Batfish Tier 1–5 reference testrigs**. | `crates/hier_config_dataplane`, `crates/hier_config_batfish_compat` |
| **EVPN Type-5 VTEP Underlay Encapsulation & Cross-VNI RT Import** | **Shipped** — EVPN Type-5 VTEP VXLAN underlay encapsulation in dataplane traceroute/forwarding and Route-Target-indexed cross-VNI Type-5 route import. | `crates/hier_config_dataplane` |
| **ARP-Failure Internal-Owned IP Disposition** | **Shipped** — Exact Batfish `dstInSubnet_dstOwned` -> `NeighborUnreachable` disposition when ARP resolution fails for an internally owned destination IP on a connected subnet. | `crates/hier_config_dataplane` |
| **BGP `advertise-external` & Cross-VRF `forwarding-context`** | **Shipped** — BGP `advertise-external` best-external route advertisement and cross-VRF `forwarding-context` (`session_vrf`) session establishment and route exchange. | `crates/hier_config_ir`, `crates/hier_config_dataplane` |

---

## 2. Remaining Ranked Roadmap Items (#6–#8)

With items #1–#5 shipped, three ranked parity roadmap items remain:

| Rank | Roadmap Item | Scope | Confidence | Target Crate(s) | Notes |
|---:|---|---|---:|---|---|
| **#6** | **Deep NGFW NAT Permutations** | Cisco ASA Twice-NAT manual ordering corner cases, Junos SRX multi-pool source/destination NAT ruleset chaining, and FortiOS `vip` / `ippool` port-forwarding permutations. | **85%** | `hier_config_codecs`, `hier_config_dataplane` | Core static/dynamic SNAT/DNAT and VIP load balancing are already modeled. |
| **#7** | **OSPF Virtual Links & Multi-ABR LSA Type-3/4/5/7 Corner Cases** | Full OSPF virtual-link transit-area adjacency synthesis and granular multi-ABR LSA Type-3/4/5/7 translation, forwarding-address, and NSSA P-bit tie-breaking corner cases. | **85%** | `hier_config_ir`, `hier_config_dataplane` | Core multi-area OSPFv2/OSPFv3, stub, totally-stubby, NSSA, and E1/E2 redistribution already have parity. |
| **#8** | **Persistent Multi-User Snapshot Store** | Content-addressed `BLAKE3` Merkle snapshot store backed by SQLite / PostgreSQL for multi-user serving, Git-like topology branching, and incremental diffing. | **85%** | `hier_config_topology`, `hier_config_dataplane` | Currently in-memory; see [Topology Branching & Storage](branching-and-storage.md) for the full design. |

---

## 3. Long-Tail & Out-of-Scope Extensions

Lower-priority vendor-specific sub-features or legacy Batfish test harnesses outside the ranked #6–#8 parity roadmap:

| Category | Remaining Gap | Confidence | Target Crate(s) | Notes |
|---|---|---:|---|---|
| **Unified Cross-Cloud `CloudFabric` IR & Terraform Plan Ingestion** | Higher-level vendor-neutral `CloudFabric` abstractions and direct Terraform Plan JSON ingestion across AWS, Azure, and GCP *(not modeled in upstream Batfish either)*. | **80%** | `hier_config_cloud`, `hier_config_ir` | Builds on shipped AWS, Azure, and GCP models; see [Dev Loop, Secrets, Facts & GitOps](../verification/dev-loop-facts-secrets-and-gitops.md). |
| **Junos Conditional / Generated Route Contributor Policies** | Full Junos `routing-options generate` / `aggregate` per-contributor policy evaluation and attribute inheritance (`GeneratedRouteHelper`) during fixed-point convergence. | **80%** | `hier_config_ir`, `hier_config_dataplane` | Standard BGP aggregate summary/suppress semantics already work today. |
| **IP Multicast (`PIM-SM` / `IGMP Snooping`)** | Modeling `ip pim sparse-mode` / `ip pim-sparse enable`, RP discovery, and L2 IGMP snooping trees *(note: upstream Batfish does not simulate multicast dataplanes either)*. | **75%** | `hier_config_ir`, `hier_config_dataplane` | Surfaced on campus/DC configs during Unknowns Ledger audits; only needed if verifying multicast distribution trees. |
| **Legacy Role-Inference `.ref` Schema (`node_roles.json`)** | Exact Batfish legacy JSON regex-role schema for `tests/roles/*.ref` and parse-log string formatting (`tests/logging/*.ref`). | **90%** | `hier_config_batfish_compat` | `OutliersQuestion` and `FileParseStatusQuestion` already provide the underlying mechanics. |
| **1,863 Internal Java Unit Tests (`*Test.java`)** | Upstream Batfish internal JUnit classes testing Java-specific AST visitors and helper internals. | **95% (Strategy)** | `scripts/diff_batfish_oracle.py` | Do **not** translate Java unit tests 1-for-1; run automated **A/B differential oracle checks** against `.cache/batfish-jvm/` and **Containerlab** real-NOS images ([Trust, Fidelity & Oracles](../verification/fidelity-and-oracles.md)). |

---

## 4. Recommended Next Follow-Up Order

See the [Master Prioritized Ideation Backlog](prioritized-master-backlog.md) for how these items rank alongside memory optimization, operational grounding, and resiliency verification:

1. **#6 — Deep NGFW NAT Permutations** (Cisco ASA Twice-NAT manual ordering, Junos SRX multi-pool NAT rulesets, FortiOS `vip`/`ippool` port-forwarding — highest enterprise firewall fidelity return).
2. **#7 — OSPF Virtual Links & Multi-ABR LSA Type-3/4/5/7 Corner Cases** (closes the remaining OSPF control-plane edge cases).
3. **#8 — Persistent Multi-User Snapshot Store** (`BLAKE3` Merkle / SQLite / PostgreSQL per [Topology Branching & Storage](branching-and-storage.md)).
4. **Automated Batfish-JVM + Containerlab differential CI gate** on complex multi-feature snapshots.
