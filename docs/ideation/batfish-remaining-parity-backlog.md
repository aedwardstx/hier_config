# Remaining Batfish Parity Backlog & Unreplicated Test Suites

This document catalogs the **remaining upstream Batfish capabilities, vendor grammars, cloud models, and test suites** intentionally deferred beyond the core 74-question, Minesweeper, EIGRP/RIP, and grammar-corpus parity wave. Every follow-up item below layers cleanly onto downstream crates (`hier_config_{ir,codecs,topology,dataplane,questions,batfish_compat}` or a new `hier_config_cloud` crate) with **zero edits to `crates/hier_config_core`**.

---

## 1. Cloud Infrastructure Models (AWS & Azure)

Batfish models public-cloud networking by lowering JSON snapshots exported from cloud APIs into its vendor-independent graph. Neither AWS nor Azure is implemented yet in `hier_config` *(note: upstream Batfish does not model GCP either)*.

| Cloud Platform | Scope & Missing Model Elements | Proposed Crate & Architecture | Upstream Batfish Tests |
|---|---|---|---|
| **AWS** | 67 representation classes: VPCs, Subnets, Route Tables, Internet Gateways, NAT Gateways, Transit Gateways (attachments, peering, route-table propagations), VPC Peering, VPC Endpoints, Direct Connect, VPN Gateways, Security Groups (stateful), NACLs (stateless), ALB/NLB, EC2/RDS/ES endpoints | New `crates/hier_config_cloud` crate lowering AWS JSON (or Terraform Plan JSON) into `NeutralConfig` (`security_zones`, `zone_policies`, `ipv4_acls`, `nat_rules`, `virtual_servers`, `static_routes`) and attaching directly into `NetworkSnapshot` | `tests/aws/`<br>`projects/batfish/src/test/java/org/batfish/representation/aws/*Test.java` |
| **Azure** | 21 representation classes: VNets, Subnets, Network Security Groups (NSGs / SecurityRules), User-Defined Routes (UDRs), NAT Gateways, Public IPs, NICs, VMs, Container Groups, Postgres endpoints | Same `crates/hier_config_cloud` crate lowering Azure ARM/JSON (or Terraform Plan JSON) into `NeutralConfig` + `NetworkSnapshot` | `projects/batfish/src/test/java/org/batfish/representation/azure/*Test.java` |

---

## 2. Additional Vendor Grammars Outside `hier_config`'s 14 Platforms

`hier_config` ships 14 built-in platform drivers (7 deep codecs: Cisco IOS/IOS-XE, NX-OS, IOS-XR, Arista EOS, Juniper Junos, FortiOS, VyOS; plus 7 baseline codecs: Aruba AOS-CX, HP Comware5, HP ProCurve, Huawei VRP, Nokia SR Linux, Ruckus FastIron, Generic) plus dedicated Linux/F5/A10/HAProxy/STP/Firewall helpers. The following upstream Batfish vendor grammars currently parse panic-free into `ResidualConfig` but lack full semantic lowering:

| Category | Vendor / Format | Missing Semantic Lowering | Upstream Batfish Tests |
|---|---|---|---|
| **Next-Gen Firewalls** | **Palo Alto PAN-OS / Panorama** (`palo_alto`, `palo_alto_nested`, SCM Terraform Plan JSON) | Virtual Routers, Security Zones, Address/Service Groups, Pre/Post Security Rules, App-ID/Service matching, NAT policies | `projects/batfish/src/test/java/org/batfish/grammar/palo_alto/*Test.java`<br>`tests/parsing-tests/` *(PAN-OS fixtures)* |
| **Firewalls** | **Cisco ASA** (`cisco_asa`) | `nameif`, `security-level`, `object`/`object-group`, extended ACLs, Twice NAT / Object NAT, failover | `projects/batfish/src/test/java/org/batfish/grammar/cisco_asa/*Test.java` |
| **Firewalls** | **Check Point** (`check_point_gateway`, `check_point_management` JSON) | Management package JSON, layered access policies, NAT rulebases, gateway interfaces | `projects/batfish/src/test/java/org/batfish/vendor/check_point_management/*Test.java` |
| **Firewalls** | **Juniper SRX Deep Security Extensions** | Full NAT pools/rulesets (`source`/`destination`/`static`), address-book sets, application-sets, chassis cluster HA | `tests/parsing-tests/srx-testbed/`<br>`projects/batfish/src/test/java/org/batfish/grammar/flatjuniper/*Srx*Test.java` |
| **Linux / Open NOS** | **Cumulus Linux** (`cumulus_concatenated`, `nclu`, `interfaces`, `ports`), **FRR** (`frr`), **SONiC** (`sonic`) | Full `frr.conf` BGP/OSPF/EVPN/route-maps, `/etc/network/interfaces` bridges/bonds/VRFs, SONiC `config_db.json` | `projects/batfish/src/test/java/org/batfish/grammar/frr/*Test.java`<br>`projects/batfish/src/test/java/org/batfish/grammar/cumulus_concatenated/*Test.java`<br>`projects/batfish/src/test/java/org/batfish/vendor/sonic/*Test.java` |
| **ADCs / Load Balancers** | **F5 BIG-IP Structured / IMISH** & **A10 ACOS** | Full TMSH structured stanza lowering (iRules stubs, route domains, SNAT pools, self-IPs, BGP/OSPF IMISH), full A10 SLB/CGNAT | `projects/batfish/src/test/java/org/batfish/grammar/f5_bigip_structured/*Test.java`<br>`projects/batfish/src/test/java/org/batfish/vendor/a10/*Test.java` |
| **Carrier / Legacy NOS** | **Nokia SR OS** (`vendor/sros`), **Broadcom FASTPATH**, **MRV**, **Routing/BGP Table Snapshots** (`BgpTableFormatDetector`) | Distinct from Nokia SR Linux; plus raw `show ip bgp` / `show route` table-snapshot ingestion | `projects/batfish/src/test/java/org/batfish/vendor/sros/*Test.java`<br>`projects/batfish/src/test/java/org/batfish/grammar/routing_table/*Test.java` |

---

## 3. Specialized Control-Plane & Convergence Corner Cases

While static, OSPF, IS-IS, BGP (iBGP/eBGP/RR/confederations/add-path/communities/AS-path/VRF-leak/EVPN), EIGRP, and RIP are modeled, four niche `ibdp` behaviors remain for future follow-up:

| Capability | Gap Description | Proposed Crate(s) | Upstream Batfish Tests |
|---|---|---|---|
| **Dynamic IPv6 Routing (BGPv6 / OSPFv3) & RFC 5549 BGP Unnumbered** | Static IPv6 routes, IPv6 FIBs, IPv6 ACLs, and IPv6 symbolic BDDs work today; dynamic BGPv6/OSPFv3 route exchange and IPv4-over-IPv6 link-local next-hops (RFC 5549) are not yet exchanged in `control_plane.rs`. | `hier_config_ir`, `hier_config_codecs`, `hier_config_dataplane` | `projects/batfish/src/test/java/org/batfish/dataplane/ibdp/BgpUnnumberedTest.java`<br>`projects/batfish/src/test/java/org/batfish/dataplane/ibdp/Ospf*Test.java` |
| **Dataplane-Coupled Object Tracking (`TrackReachability` / `TrackRoute`)** | Static `TrackEvaluator` supports explicit track states; dynamically re-evaluating `TrackReachability` / `TrackRoute` against the converged FIB in an outer fixed-point loop (flipping gated static routes, HSRP/VRRP priorities, and VIP pools) is deferred. | `hier_config_dataplane` | `projects/batfish/src/test/java/org/batfish/dataplane/ibdp/Track*Test.java` |
| **Conditional / Generated Aggregate Contributor Policies** | Basic BGP aggregate routes are modeled; full Junos `aggregate` / `generate` contributor-policy evaluation and attribute inheritance (`GeneratedRouteHelper`) during fixed-point convergence is deferred. | `hier_config_ir`, `hier_config_dataplane` | `projects/batfish/src/test/java/org/batfish/dataplane/ibdp/GeneratedRoute*Test.java` |
| **ISP Auto-Modeling (`isp_configuration.json`)** | Synthesizing virtual ISP border routers, Internet node, and external BGP sessions from `batfish/isp_configuration.json`. | `hier_config_topology`, `hier_config_dataplane`, `hier_config_batfish_compat` | `projects/batfish/src/test/java/org/batfish/common/util/isp/IspModelingUtilsTest.java` |

*(Note: MPLS/LDP/RSVP-TE, BFD dataplane liveness, and IP Multicast PIM/IGMP are not simulated in upstream Batfish's own dataplane either; recovery-time BFD modeling is tracked separately in [Resilience & Recovery Timing](resilience-and-recovery-timing.md).)*

---

## 4. Remaining Upstream Batfish Test Suites & Long-Tail Java Unit Tests

| Upstream Test Suite | Scale | Current Status | Recommended Follow-Up Strategy |
|---|---|---|---|
| **Specialized `projects/{batfish,allinone}/src/test/resources/` Testrigs** | ~70–80 remaining of 133 total testrigs | Tier 1 (17), Tier 2 (17), and Tier 3 core testrigs wired; remaining testrigs depend on AWS, PAN-OS, ASA, Check Point, Cumulus, BGP unnumbered, or ISP modeling. | Wire incrementally in Tier 4 / Tier 5 as each corresponding adapter (Section 1–3) lands. |
| **`tests/roles/` & `tests/logging/` Ref Suites** | 8 role/outlier `.ref` files + parse/error logging `.ref` files | `OutliersQuestion` and `FileParseStatusQuestion` provide the core mechanics; Batfish's exact legacy JSON ref schema for role-inference regexes and log formatting is not replicated verbatim. | Add role-inference JSON loader (`node_roles.json`) in `hier_config_batfish_compat` if exact ref-file parity is needed. |
| **Java Unit / Grammar / Question / Minesweeper Tests (`*Test.java`)** | 1,863 Java files (`batfish`: 827, `common`: 878, `question`: 97, `minesweeper`: 61) | Core semantics are covered by native Rust unit/integration suites and corpus tests rather than 1-for-1 Java translation. | Use **live A/B differential testing** against `.cache/batfish-jvm/` on prioritized testrigs + Containerlab real-NOS oracles ([Trust, Fidelity & Oracles](fidelity-and-oracles.md)) instead of porting internal Java implementation tests. |

---

## 5. Recommended Execution Order for Follow-Up Waves

1. **Wave A (Highest Enterprise Security Impact):** Palo Alto PAN-OS / Panorama (plus SCM Terraform Plan JSON) + Cisco ASA codecs + Tier-4 firewall testrigs.
2. **Wave B (Modern Fabric & Cloud):** FRR / Cumulus / SONiC codecs + RFC 5549 BGP unnumbered + `hier_config_cloud` (AWS & Azure VPC/SG/TGW/NSG) + `tests/aws/`.
3. **Wave C (Control-Plane Completeness):** Dynamic BGPv6 / OSPFv3, dataplane-coupled `TrackReachability`/`TrackRoute` outer convergence, `GeneratedRouteHelper` conditional aggregates, and `isp_configuration.json`.
4. **Wave D (Remaining Long-Tail Codecs & Differential Oracle CI):** Check Point, Nokia SR OS, full F5/A10 structured stanzas, and automated A/B differential regression runs comparing `hier_config` answers against live Batfish JVM and Containerlab virtual routers.
