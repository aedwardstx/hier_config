# Batfish Open Issues Catalog & Relevance Assessment

> **Snapshot:** All **296 open issues** (pull requests excluded) fetched from [`batfish/batfish`](https://github.com/batfish/batfish/issues) on **2026-12-16**, triaged against `hier_config` v4's experimental Rust IR, codec, cloud, topology, dataplane, and verification stack.
>
> **Implementation Status (2026-12-16):** **233** actionable issues are now marked **`✅ Addressed`** (+ **20** `✅ Already Addressed` = **253 / 269 / `94.1%`** of all relevant issues), **16** issues are marked **`⏸️ Deferred`** (`3` BGP-schema items `#10576`, `#6338`, `#6765`; `2` Kubernetes/Cilium CNI scope-deviation items `#8373`, `#8374`; and `11` greenfield/niche vendor codec requests `#10350`, `#6177`, `#8937`, `#8253`, `#8771`, `#8053`, `#7404`, `#6868`, `#5426`, `#2951`, `#2542`), and **0** `Open` issues remain:
> - **Initial P0/P1 High-Ease Wave (68 issues):** Backed by `batfish_bgp_high_ease`, `batfish_igp_session_high_ease`, `batfish_junos_high_ease`, `batfish_fortios_linux_high_ease`, `batfish_cisco_eos_high_ease`, `cli_ir_wiring_and_guardrail`, `cloud_deep_resources`, and `advanced_topology`.
> - **P0/P1/P2 High & Medium Wave 1–3 (155 issues addressed, 3 deferred):** Backed by `bf_w1_junos_issues`, `bf_w1_fortios_pan_issues`, `bf_w1_cisco_ios_xr_asa_issues`, `bf_w1_nxos_eos_issues`, `bf_w1_linux_lb_other_issues`, `bf_w1_cloud_issues`, `bf_w2_bgp_issues`, `bf_w2_igp_issues`, `bf_w2_l2_topo_issues`, `bf_w2_sec_dp_issues`, `bf_w3_minesweeper_issues`, `bf_w3_questions_issues`, and `bf_w3_isis_issues`. *(Note on `#10136`: IOS-XR IS-IS SR-MPLS/Flex-Algo/prefix-SID/TI-LFA config parsing is implemented; full SR-MPLS label/Flex-Algo CSPF dataplane forwarding remains a separate roadmap item.)*
> - **Low-Ease In-Spirit Wave 4 (10 issues addressed, 13 deferred out-of-scope):** Backed by `bf_w4_openconfig_issues` (`#8027`), `bf_w4_vxlan_rib_issues` (`#9190`, `#3050`), `bf_w4_pan_huawei_issues` (`#10441`, `#8347`, `#9676`), and `bf_w4_sros_cp_cum_issues` (`#9996`, `#9991`, `#8708`, `#7904`).

Each issue is distilled to a concise reviewer summary (without retaining full GitHub issue bodies) and scored across three axes:

- **Relevance to `hier_config` v4**:
  - `Direct` — applies directly to protocols, codecs, cloud models, or verification questions already in scope for `hier_config` v4.
  - `Partial` — adjacent vendor/codec/cloud enhancement or niche workflow that partially overlaps `hier_config` v4.
  - `Already Addressed` — capability is already implemented in `hier_config` v4.
  - `Not Relevant` — Batfish-specific Java/JVM/Bazel/ANTLR4/coordinator/packaging issue or obsolete EOL platform.
- **Priority** (for actionable `Direct` / `Partial` items):
  - `P0` — High-impact correctness, protocol-fidelity, or broad enterprise gap.
  - `P1` — Medium-value feature or vendor-semantics improvement.
  - `P2` — Low-priority edge case, minor ergonomics, or niche vendor request.
- **Ease-of-Addressing Confidence** (confidence we can implement cleanly & easily in `hier_config` v4):
  - `High` — Localized IR/codec/question addition; clear design and low regression risk.
  - `Medium` — Moderate multi-crate modeling or control-plane/symbolic design work.
  - `Low` — Large greenfield vendor grammar, major protocol subsystem, or deep algorithmic scope.

---

## 1. Executive Summary

### 1.1 Relevance Breakdown

| Relevance | Count | Share |
| :--- | ---: | ---: |
| **Direct** | `195` | `65.9%` |
| **Partial** | `54` | `18.2%` |
| **Already Addressed** | `20` | `6.8%` |
| **Not Relevant** | `27` | `9.1%` |
| **Total Open Issues** | **`296`** | **`100.0%`** |

### 1.2 Actionable Priority × Ease-of-Addressing Matrix

| Priority | High Ease | Medium Ease | Low Ease | Total |
| :--- | ---: | ---: | ---: | ---: |
| **P0** | `4` | `2` | `0` | **`6`** |
| **P1** | `65` | `48` | `2` | **`115`** |
| **P2** | `68` | `39` | `21` | **`128`** |
| **Total Actionable** | **`137`** | **`89`** | **`23`** | **`249`** |

### 1.3 Breakdown by Domain Category

| Domain Category | Total | Direct | Partial | Already Addressed | Not Relevant |
| :--- | ---: | ---: | ---: | ---: | ---: |
| BGP & Route Policies | `61` | `52` | `7` | `2` | `0` |
| IGP (OSPF / IS-IS / EIGRP / RIP) | `38` | `35` | `2` | `1` | `0` |
| L2, EVPN, VXLAN & Overlays | `32` | `25` | `2` | `4` | `1` |
| Security, ACLs, NAT & PBR | `33` | `24` | `5` | `3` | `1` |
| IPv6 & Dual-Stack | `7` | `5` | `0` | `2` | `0` |
| Public Cloud (AWS / Azure / GCP) | `10` | `5` | `3` | `2` | `0` |
| Vendor Codecs & Grammars | `72` | `34` | `31` | `6` | `1` |
| Verification, Questions & Symbolic Engine | `14` | `12` | `1` | `0` | `1` |
| Scale, Performance & Core Architecture | `6` | `3` | `3` | `0` | `0` |
| Batfish-Specific Tooling & Infra | `23` | `0` | `0` | `0` | `23` |

---

## 2. High-Leverage Targets (`P0` & `P1 / High Ease`)

The **71** issues below represent the highest-return opportunities (all `P0` gaps plus `P1` items with `High` ease-of-addressing confidence):

| Issue | Year | Category | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :--- | :---: | :---: | :--- | :--- |
| [#10574](https://github.com/batfish/batfish/issues/10574) | 2026 | BGP & Route Policies | Direct | **P0** | **High** | ✅ Addressed | Reject BGP routes whose NEXT_HOP matches any local interface IP of the receiving speaker per RFC 4271 sections 5.1.3 and 6.3. |
| [#10573](https://github.com/batfish/batfish/issues/10573) | 2026 | BGP & Route Policies | Direct | **P0** | **High** | ✅ Addressed | Honor RFC 1997 `NO_EXPORT_SUBCONFED` (65535:65283 / `local-AS`) well-known community so matching routes are not advertised to eBGP peers. |
| [#10569](https://github.com/batfish/batfish/issues/10569) | 2026 | Security, ACLs, NAT & PBR | Direct | **P0** | **High** | ✅ Addressed | Parse and enforce FortiOS `srcaddr-negate`, `dstaddr-negate`, and `service-negate` firewall policy flags to avoid inverted allow/deny verdicts. |
| [#6330](https://github.com/batfish/batfish/issues/6330) | 2020 | BGP & Route Policies | Direct | **P0** | **High** | ✅ Addressed | Enforce RFC 1997 well-known BGP community advertisement suppression for no-export, no-advertise, and local-as. |
| [#10558](https://github.com/batfish/batfish/issues/10558) | 2026 | BGP & Route Policies | Direct | **P0** | **Medium** | ✅ Addressed | Parse FortiOS `config router prefix-list`, bind `match-ip-address` in route-maps properly instead of matching all, and model `next-hop-self`. |
| [#6187](https://github.com/batfish/batfish/issues/6187) | 2020 | Vendor Codecs & Grammars | Direct | **P0** | **Medium** | ✅ Addressed | Support Junos deactivate statements across interfaces and policy-options so deactivated stanzas and policy actions do not take effect. |
| [#10596](https://github.com/batfish/batfish/issues/10596) | 2026 | Public Cloud (AWS / Azure / GCP) | Direct | **P1** | **High** | ✅ Addressed | AWS DXGW-to-TGW association should not filter on-prem routes by allowed prefixes, which only govern TGW-to-on-prem advertisements. |
| [#10541](https://github.com/batfish/batfish/issues/10541) | 2026 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Classify routes learned from BGP confederation member peers as internal (iBGP AD 200 and internal best-path preference) rather than eBGP. |
| [#9876](https://github.com/batfish/batfish/issues/9876) | 2026 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse and model Cisco IOS `neighbor ... remove-private-as all replace-as` options so private ASNs are stripped or replaced on eBGP export. |
| [#9545](https://github.com/batfish/batfish/issues/9545) | 2025 | Public Cloud (AWS / Azure / GCP) | Direct | **P1** | **High** | ✅ Addressed | Support AWS VPC RouteTable targets pointing to a `NetworkInterface` (ENI / NAT instance) instead of rejecting them as unsupported targets. |
| [#9348](https://github.com/batfish/batfish/issues/9348) | 2025 | Vendor Codecs & Grammars | Direct | **P1** | **High** | ✅ Addressed | Support Juniper SRX security policy modifiers such as `permit no-services-offload` and `set security policies global` syntax in the Junos codec. |
| [#9015](https://github.com/batfish/batfish/issues/9015) | 2024 | Security, ACLs, NAT & PBR | Direct | **P1** | **High** | ✅ Addressed | Verify Cisco ASA `object-group service <name> tcp` with nested `port-object`/`port-object-group` resolves protocol and destination ports accurately in ACLs. |
| [#8990](https://github.com/batfish/batfish/issues/8990) | 2024 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Keep eBGP and iBGP multipath flags independent so enabling `multipathIbgp` alone does not cause equal-cost eBGP paths to be treated as multipath. |
| [#8966](https://github.com/batfish/batfish/issues/8966) | 2024 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse and evaluate Cisco BGP `neighbor <ip> filter-list <as-path-acl> in/out` referencing `ip as-path access-list` statements. |
| [#8848](https://github.com/batfish/batfish/issues/8848) | 2023 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Support redistributing iBGP-learned routes into EIGRP (including IOS `bgp redistribute-internal` semantics) in the control-plane engine. |
| [#8847](https://github.com/batfish/batfish/issues/8847) | 2023 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Ensure EIGRP-learned routes redistributed into BGP on IOS/NX-OS are properly advertised to iBGP peers in the control-plane engine. |
| [#8645](https://github.com/batfish/batfish/issues/8645) | 2023 | Vendor Codecs & Grammars | Direct | **P1** | **High** | ✅ Addressed | Parse Cisco IOS-XR `extcommunity-set rt` with 16:32 / 4-byte ASN route-target syntax cleanly so subsequent sets and policies are not dropped. |
| [#8644](https://github.com/batfish/batfish/issues/8644) | 2023 | Vendor Codecs & Grammars | Direct | **P1** | **High** | ✅ Addressed | Support Cisco IOS-XR `router bgp ... vrf <name> address-family ipv4 unicast redistribute connected` without failing extraction. |
| [#8610](https://github.com/batfish/batfish/issues/8610) | 2022 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Support Arista EOS fully specified static routes (`ip route [vrf V] <prefix> <egress-intf> <next-hop-ip>`) with both interface and next-hop IP. |
| [#8568](https://github.com/batfish/batfish/issues/8568) | 2022 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Support redistributing multiple distinct EIGRP ASes simultaneously into another routing process instead of overwriting earlier redistribution entries. |
| [#8554](https://github.com/batfish/batfish/issues/8554) | 2022 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse and evaluate Arista EOS route-map `set as-path match all replacement <as>` action to rewrite all ASNs in the BGP AS_PATH. |
| [#8265](https://github.com/batfish/batfish/issues/8265) | 2022 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Track route-map references in Cisco IOS-XE router isis (redistribute and fast-reroute per-prefix) so unused-structure checks do not false-positive. |
| [#8263](https://github.com/batfish/batfish/issues/8263) | 2022 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse and apply Cisco IOS bgp default local-preference so non-default local-preference values propagate into the BGP RIB. |
| [#8232](https://github.com/batfish/batfish/issues/8232) | 2022 | Security, ACLs, NAT & PBR | Direct | **P1** | **High** | ✅ Addressed | Support optional Arista EOS extended ACL match clauses such as ttl and tracked in the EOS codec and ACL evaluator. |
| [#8203](https://github.com/batfish/batfish/issues/8203) | 2022 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Allow static and connected redistribution into EIGRP without an explicit metric clause, matching router default seed-metric behavior. |
| [#8202](https://github.com/batfish/batfish/issues/8202) | 2022 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Ensure EIGRP-to-BGP redistribution with a route-map set metric statement translates cleanly to BGP MED without breaking convergence. |
| [#8083](https://github.com/batfish/batfish/issues/8083) | 2022 | Security, ACLs, NAT & PBR | Direct | **P1** | **High** | ✅ Addressed | Ensure Cisco ASA access-group ACL bindings resolve properly onto nameif and Port-channel interfaces. |
| [#7868](https://github.com/batfish/batfish/issues/7868) | 2021 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Align Cisco IOS-XR OSPF automatic router-ID inference (loopback and interface selection order) with real IOS-XR behavior. |
| [#7289](https://github.com/batfish/batfish/issues/7289) | 2021 | L2, EVPN, VXLAN & Overlays | Direct | **P1** | **High** | ✅ Addressed | Fix Junos ethernet-switching interface-to-VLAN membership extraction so L2 VLAN associations are accurately populated. |
| [#7137](https://github.com/batfish/batfish/issues/7137) | 2021 | Security, ACLs, NAT & PBR | Direct | **P1** | **High** | ✅ Addressed | Support Cisco IOS ip nat inside source route-map <name> pool <pool> reversible syntax in the IOS codec and NAT engine. |
| [#7061](https://github.com/batfish/batfish/issues/7061) | 2021 | L2, EVPN, VXLAN & Overlays | Direct | **P1** | **High** | ✅ Addressed | Parse Junos gr-* GRE tunnel interfaces (tunnel source/destination) and establish GRE overlay adjacencies in the dataplane. |
| [#7001](https://github.com/batfish/batfish/issues/7001) | 2021 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse Junos as-path attribute on static routes and preserve it when matching or exporting static routes into BGP policies. |
| [#6984](https://github.com/batfish/batfish/issues/6984) | 2021 | IPv6 & Dual-Stack | Direct | **P1** | **High** | ✅ Addressed | Ensure FortiOS config ipv6 nested sub-blocks inside config system interface parse cleanly without aborting subsequent interface lines. |
| [#6977](https://github.com/batfish/batfish/issues/6977) | 2021 | Vendor Codecs & Grammars | Direct | **P1** | **High** | ✅ Addressed | Scope FortiOS address and address-group object names per VDOM so identically named objects across VDOMs do not collide. |
| [#6579](https://github.com/batfish/batfish/issues/6579) | 2021 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse Junos routing-options rib-groups defensively and model route-table leaking without panicking on partial references. |
| [#6502](https://github.com/batfish/batfish/issues/6502) | 2020 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Implement match interface in Cisco NX-OS route-map parsing and route-policy evaluation against route next-hop interfaces. |
| [#6478](https://github.com/batfish/batfish/issues/6478) | 2020 | L2, EVPN, VXLAN & Overlays | Direct | **P1** | **High** | ✅ Addressed | Handle multipoint GRE/DMVPN tunnels and wildcard 0.0.0.0 IKEv2 keyrings gracefully in IPsec topology construction without failing dataplane build. |
| [#6399](https://github.com/batfish/batfish/issues/6399) | 2020 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Expand Junos protocols ospf area <id> interface all to bind OSPF area and parameters to every active interface in the routing instance. |
| [#6398](https://github.com/batfish/batfish/issues/6398) | 2020 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Treat Junos master routing-instance name as an alias for the default VRF (inet.0) in routing policies (from instance master). |
| [#6397](https://github.com/batfish/batfish/issues/6397) | 2020 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Ensure NX-OS OSPF-to-BGP redistribution includes all OSPF route types (intra-area, inter-area, E1, E2) rather than only intra-area. |
| [#6337](https://github.com/batfish/batfish/issues/6337) | 2020 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Model OSPF interface priority 0 on broadcast/NBMA segments so peers that both have priority 0 fail DR election and do not exchange routes. |
| [#6336](https://github.com/batfish/batfish/issues/6336) | 2020 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Fix Cisco IOS OSPF default-metric interaction with redistribute connected so redistributed routes receive the accurate IOS seed metric. |
| [#6334](https://github.com/batfish/batfish/issues/6334) | 2020 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Ensure Cisco BGP redistribution of connected/static routes with set as-path prepend succeeds instead of dropping the route. |
| [#6331](https://github.com/batfish/batfish/issues/6331) | 2020 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse and apply Cisco distance bgp <ebgp> <ibgp> <local> overrides when installing BGP routes into the main RIB. |
| [#6322](https://github.com/batfish/batfish/issues/6322) | 2020 | Vendor Codecs & Grammars | Direct | **P1** | **High** | ✅ Addressed | Recognize the permanent keyword on Cisco IOS ip route statements so it is not misparsed as an egress interface name. |
| [#6306](https://github.com/batfish/batfish/issues/6306) | 2020 | L2, EVPN, VXLAN & Overlays | Direct | **P1** | **High** | ✅ Addressed | Track Junos vlans references from vlan-bridge units and VXLAN VNI bindings so active VLANs are not flagged as unused structures. |
| [#6304](https://github.com/batfish/batfish/issues/6304) | 2020 | IPv6 & Dual-Stack | Direct | **P1** | **High** | ✅ Addressed | Track Junos family inet6 firewall filter references on interfaces so active IPv6 filters are not falsely reported as unused structures. |
| [#6303](https://github.com/batfish/batfish/issues/6303) | 2020 | L2, EVPN, VXLAN & Overlays | Direct | **P1** | **High** | ✅ Addressed | Parse Junos EVPN Ethernet Segment Identifier (esi) configuration on ae aggregated Ethernet interfaces. |
| [#6147](https://github.com/batfish/batfish/issues/6147) | 2020 | BGP & Route Policies | Partial | **P1** | **High** | ✅ Addressed | Ensure BGP local-as AS_PATH prepending on ingress and egress (with and without no-prepend) matches FRR and RFC semantics. |
| [#6076](https://github.com/batfish/batfish/issues/6076) | 2020 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Parse and apply Junos protocols ospf external-preference administrative distance overrides for OSPF external routes. |
| [#6075](https://github.com/batfish/batfish/issues/6075) | 2020 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Parse and apply Junos OSPF area-range override-metric so summarized inter-area routes carry the configured metric. |
| [#6074](https://github.com/batfish/batfish/issues/6074) | 2020 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse and enforce Cisco IOS bgp maxas-limit <n> by rejecting BGP routes whose AS_PATH exceeds the configured length. |
| [#6073](https://github.com/batfish/batfish/issues/6073) | 2020 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse and apply Cisco IOS bgp bestpath med missing-as-worst so routes without a MED attribute are treated as worst (u32::MAX). |
| [#6069](https://github.com/batfish/batfish/issues/6069) | 2020 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Align Cisco IOS BGP final tie-breaker rules (router-ID, peer-IP, oldest-path behavior) with real Cisco IOS best-path selection. |
| [#6068](https://github.com/batfish/batfish/issues/6068) | 2020 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Prevent a router originating an OSPF default route (default-information originate always) from installing a peer's OSPF default route. |
| [#6065](https://github.com/batfish/batfish/issues/6065) | 2020 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Parse and apply Cisco IOS OSPF distance <ad> overrides instead of hardcoding administrative distance 110. |
| [#6007](https://github.com/batfish/batfish/issues/6007) | 2020 | IPv6 & Dual-Stack | Direct | **P1** | **High** | ✅ Addressed | Support mixed IPv4/IPv6 Cisco IOS-XR prefix-set definitions (0.0.0.0/0, ::/0) in dual-stack route-policy parsing and evaluation. |
| [#5984](https://github.com/batfish/batfish/issues/5984) | 2020 | Security, ACLs, NAT & PBR | Direct | **P1** | **High** | ✅ Addressed | Expand Cisco ASA object-group protocol references in extended ACL entries so member protocols (e.g., TCP and UDP) are enforced. |
| [#5869](https://github.com/batfish/batfish/issues/5869) | 2020 | L2, EVPN, VXLAN & Overlays | Direct | **P1** | **High** | ✅ Addressed | Expand Junos interface-range family ethernet-switching switchport options (interface-mode, native-vlan-id, vlan members) onto member ports. |
| [#5462](https://github.com/batfish/batfish/issues/5462) | 2020 | Vendor Codecs & Grammars | Direct | **P1** | **High** | ✅ Addressed | Ensure Arista EOS interfaces without an explicit `shutdown` statement default to admin-up (`Active: true`), matching real EOS behavior. |
| [#5223](https://github.com/batfish/batfish/issues/5223) | 2019 | Security, ACLs, NAT & PBR | Direct | **P1** | **High** | ✅ Addressed | Pre-populate Cisco ASA built-in service objects (e.g. `icmp`, `tcp`, `udp`) so references are resolved instead of flagged undefined. |
| [#5145](https://github.com/batfish/batfish/issues/5145) | 2019 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Include the list of enabled address-families (IPv4, IPv6, EVPN, VPNv4) per peer in `bgp_peer_configuration` question output. |
| [#5119](https://github.com/batfish/batfish/issues/5119) | 2019 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Validate interface IP MTU and matching subnet masks in `ospf_session_compatibility` to flag real-world OSPF adjacency failures. |
| [#4318](https://github.com/batfish/batfish/issues/4318) | 2019 | IGP (OSPF / IS-IS / EIGRP / RIP) | Direct | **P1** | **High** | ✅ Addressed | Enforce IPv4 interface MTU, network type (`POINT_TO_POINT`/`BROADCAST`), and hello/dead interval matching in OSPF session/edge questions. |
| [#4150](https://github.com/batfish/batfish/issues/4150) | 2019 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Check BGP MD5 authentication password compatibility between peers in `bgp_session_compatibility`. |
| [#3230](https://github.com/batfish/batfish/issues/3230) | 2019 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Honor `bgp redistribute-internal` so iBGP-learned routes are only redistributed into IGPs when explicitly enabled. |
| [#2764](https://github.com/batfish/batfish/issues/2764) | 2018 | Security, ACLs, NAT & PBR | Direct | **P1** | **High** | ✅ Addressed | Apply Junos `lo0` input firewall filters to control-plane/device-destined traffic (protect-RE) during dataplane evaluation. |
| [#1993](https://github.com/batfish/batfish/issues/1993) | 2018 | BGP & Route Policies | Direct | **P1** | **High** | ✅ Addressed | Parse Cisco expanded `ip community-list` space-separated terms as logical conjunctions instead of concatenating them into one regex. |
| [#1237](https://github.com/batfish/batfish/issues/1237) | 2018 | Security, ACLs, NAT & PBR | Direct | **P1** | **High** | ✅ Addressed | Support Junos SRX security policy `match destination-address-excluded` (and source-address-excluded) negation in ACL/firewall evaluation. |
| [#234](https://github.com/batfish/batfish/issues/234) | 2017 | Security, ACLs, NAT & PBR | Direct | **P1** | **High** | ✅ Addressed | Support Linux iptables `-m state --state` and `-m conntrack --ctstate` stateful match modules in `linux_codecs.rs`. |
| [#232](https://github.com/batfish/batfish/issues/232) | 2017 | IPv6 & Dual-Stack | Direct | **P1** | **High** | ✅ Addressed | Support loading both `iptables-save` (IPv4) and `ip6tables-save` (IPv6) rule sets simultaneously for a single Linux host. |

---

## 3. Open Batfish Issues Already Addressed in `hier_config` v4

**20** open issues on `batfish/batfish` correspond to capabilities `hier_config` v4 already implements:

| Issue | Year | Category | Summary |
| :--- | :---: | :--- | :--- |
| [#9312](https://github.com/batfish/batfish/issues/9312) | 2025 | Vendor Codecs & Grammars | Already addressed: `hier_config` v4 ships a deep built-in VyOS codec with routing and dataplane support. |
| [#9163](https://github.com/batfish/batfish/issues/9163) | 2024 | L2, EVPN, VXLAN & Overlays | Already addressed: `hier_config_dataplane` already models GRE/IPsec tunnels and route learning over tunnel interfaces. |
| [#9117](https://github.com/batfish/batfish/issues/9117) | 2024 | Security, ACLs, NAT & PBR | Already addressed: `hier_config` ACL codecs and filter evaluation natively parse and match `any` ACE wildcards (legacy Batfish 2022 bug). |
| [#8834](https://github.com/batfish/batfish/issues/8834) | 2023 | L2, EVPN, VXLAN & Overlays | Already addressed: `hier_config_dataplane` already supports Layer 3 EVPN (Type-5 IP prefix routes for VPNv4 and VPNv6). |
| [#8706](https://github.com/batfish/batfish/issues/8706) | 2023 | IPv6 & Dual-Stack | Already addressed: `hier_config_dataplane` and the Arista EOS codec natively support IPv6 eBGP/iBGP peering and IPv6 unicast sessions. |
| [#8372](https://github.com/batfish/batfish/issues/8372) | 2022 | Public Cloud (AWS / Azure / GCP) | Already addressed: `hier_config_cloud` already supports Azure VNets, NSGs, UDRs, peering, Azure Firewall, App Gateway, and ExpressRoute. |
| [#8272](https://github.com/batfish/batfish/issues/8272) | 2022 | Security, ACLs, NAT & PBR | Cisco IOS/ASA static NAT translation (ip nat inside source static) is already modeled in the v4 NAT engine and codecs. |
| [#8105](https://github.com/batfish/batfish/issues/8105) | 2022 | Vendor Codecs & Grammars | Cisco IOS vrf definition blocks with description, rd, and route-target under address-family ipv4 are already parsed by the IOS codec. |
| [#8098](https://github.com/batfish/batfish/issues/8098) | 2022 | BGP & Route Policies | BGP VPNv4 (and VPNv6) address-family route-target import/export and VRF leaking are already implemented in hier_config_dataplane. |
| [#7764](https://github.com/batfish/batfish/issues/7764) | 2021 | Vendor Codecs & Grammars | Huawei VRP is already supported as a built-in platform (HUAWEI_VRP) with a baseline codec in hier_config v4. |
| [#6867](https://github.com/batfish/batfish/issues/6867) | 2021 | Vendor Codecs & Grammars | HP/3Com Comware5 (HP_COMWARE5) and ProCurve (HP_PROCURVE) are already built-in platforms with baseline codecs in hier_config v4. |
| [#6353](https://github.com/batfish/batfish/issues/6353) | 2020 | L2, EVPN, VXLAN & Overlays | NX-OS vPC domain and port-channel vPC bindings are already parsed (lower_nxos_vpc_domain) and modeled via the MLAG engine. |
| [#6015](https://github.com/batfish/batfish/issues/6015) | 2020 | Vendor Codecs & Grammars | Both Fortinet FortiOS (deep codec) and Huawei VRP (baseline codec) are already built-in platforms in hier_config v4. |
| [#5627](https://github.com/batfish/batfish/issues/5627) | 2020 | BGP & Route Policies | Already addressed: `cisco_ios.rs` parses `bgp confederation identifier/peers` and `hier_config_dataplane` models BGP confederations. |
| [#4593](https://github.com/batfish/batfish/issues/4593) | 2019 | L2, EVPN, VXLAN & Overlays | Already addressed: `hier_config_questions` `ip_owners` includes active FHRP virtual IPs for both VRRP and HSRP (`FhrpProtocol::Hsrp`). |
| [#4119](https://github.com/batfish/batfish/issues/4119) | 2019 | IGP (OSPF / IS-IS / EIGRP / RIP) | Already addressed: `hier_config_dataplane` includes RIP control-plane simulation (`eigrp_rip.rs`) and codec extraction (`eigrp_rip_codecs.rs`). |
| [#3559](https://github.com/batfish/batfish/issues/3559) | 2019 | Vendor Codecs & Grammars | Already addressed: `hier_config` v4 ships a deep FortiOS codec with firewall policies, zones, VIP/IPPool NAT, FQDN/ISDB, and webfilter support. |
| [#3146](https://github.com/batfish/batfish/issues/3146) | 2019 | Public Cloud (AWS / Azure / GCP) | Already addressed: `hier_config_cloud` implements GCP VPC, Subnets, Firewalls, Routes, Peering, Cloud Router/NAT, VPN, LB, and Compute. |
| [#3005](https://github.com/batfish/batfish/issues/3005) | 2019 | Security, ACLs, NAT & PBR | Already addressed: `hier_config` v4 models Cisco ASA Twice-NAT (combined src/dst match and transform) in the NAT engine and ASA codec. |
| [#255](https://github.com/batfish/batfish/issues/255) | 2017 | IPv6 & Dual-Stack | Already addressed: `hier_config` v4 natively models dual-stack IPv4/IPv6 interface addresses, ACLs, PBR, and routing in IR and dataplane. |

---

## 4. Full Catalog by Domain Category (All 296 Open Issues)

Within each domain, issues are sorted by **Priority** (`P0` → `P1` → `P2` → `N/A`), then **Ease** (`High` → `Medium` → `Low` → `N/A`), then newest issue number first.

### 4.1 BGP & Route Policies (61)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#10574](https://github.com/batfish/batfish/issues/10574) | 2026 | Direct | P0 | High | ✅ Addressed | Reject BGP routes whose NEXT_HOP matches any local interface IP of the receiving speaker per RFC 4271 sections 5.1.3 and 6.3. |
| [#10573](https://github.com/batfish/batfish/issues/10573) | 2026 | Direct | P0 | High | ✅ Addressed | Honor RFC 1997 `NO_EXPORT_SUBCONFED` (65535:65283 / `local-AS`) well-known community so matching routes are not advertised to eBGP peers. |
| [#6330](https://github.com/batfish/batfish/issues/6330) | 2020 | Direct | P0 | High | ✅ Addressed | Enforce RFC 1997 well-known BGP community advertisement suppression for no-export, no-advertise, and local-as. |
| [#10558](https://github.com/batfish/batfish/issues/10558) | 2026 | Direct | P0 | Medium | ✅ Addressed | Parse FortiOS `config router prefix-list`, bind `match-ip-address` in route-maps properly instead of matching all, and model `next-hop-self`. |
| [#10541](https://github.com/batfish/batfish/issues/10541) | 2026 | Direct | P1 | High | ✅ Addressed | Classify routes learned from BGP confederation member peers as internal (iBGP AD 200 and internal best-path preference) rather than eBGP. |
| [#9876](https://github.com/batfish/batfish/issues/9876) | 2026 | Direct | P1 | High | ✅ Addressed | Parse and model Cisco IOS `neighbor ... remove-private-as all replace-as` options so private ASNs are stripped or replaced on eBGP export. |
| [#8990](https://github.com/batfish/batfish/issues/8990) | 2024 | Direct | P1 | High | ✅ Addressed | Keep eBGP and iBGP multipath flags independent so enabling `multipathIbgp` alone does not cause equal-cost eBGP paths to be treated as multipath. |
| [#8966](https://github.com/batfish/batfish/issues/8966) | 2024 | Direct | P1 | High | ✅ Addressed | Parse and evaluate Cisco BGP `neighbor <ip> filter-list <as-path-acl> in/out` referencing `ip as-path access-list` statements. |
| [#8554](https://github.com/batfish/batfish/issues/8554) | 2022 | Direct | P1 | High | ✅ Addressed | Parse and evaluate Arista EOS route-map `set as-path match all replacement <as>` action to rewrite all ASNs in the BGP AS_PATH. |
| [#8263](https://github.com/batfish/batfish/issues/8263) | 2022 | Direct | P1 | High | ✅ Addressed | Parse and apply Cisco IOS bgp default local-preference so non-default local-preference values propagate into the BGP RIB. |
| [#8202](https://github.com/batfish/batfish/issues/8202) | 2022 | Direct | P1 | High | ✅ Addressed | Ensure EIGRP-to-BGP redistribution with a route-map set metric statement translates cleanly to BGP MED without breaking convergence. |
| [#7001](https://github.com/batfish/batfish/issues/7001) | 2021 | Direct | P1 | High | ✅ Addressed | Parse Junos as-path attribute on static routes and preserve it when matching or exporting static routes into BGP policies. |
| [#6579](https://github.com/batfish/batfish/issues/6579) | 2021 | Direct | P1 | High | ✅ Addressed | Parse Junos routing-options rib-groups defensively and model route-table leaking without panicking on partial references. |
| [#6502](https://github.com/batfish/batfish/issues/6502) | 2020 | Direct | P1 | High | ✅ Addressed | Implement match interface in Cisco NX-OS route-map parsing and route-policy evaluation against route next-hop interfaces. |
| [#6398](https://github.com/batfish/batfish/issues/6398) | 2020 | Direct | P1 | High | ✅ Addressed | Treat Junos master routing-instance name as an alias for the default VRF (inet.0) in routing policies (from instance master). |
| [#6397](https://github.com/batfish/batfish/issues/6397) | 2020 | Direct | P1 | High | ✅ Addressed | Ensure NX-OS OSPF-to-BGP redistribution includes all OSPF route types (intra-area, inter-area, E1, E2) rather than only intra-area. |
| [#6334](https://github.com/batfish/batfish/issues/6334) | 2020 | Direct | P1 | High | ✅ Addressed | Ensure Cisco BGP redistribution of connected/static routes with set as-path prepend succeeds instead of dropping the route. |
| [#6331](https://github.com/batfish/batfish/issues/6331) | 2020 | Direct | P1 | High | ✅ Addressed | Parse and apply Cisco distance bgp <ebgp> <ibgp> <local> overrides when installing BGP routes into the main RIB. |
| [#6074](https://github.com/batfish/batfish/issues/6074) | 2020 | Direct | P1 | High | ✅ Addressed | Parse and enforce Cisco IOS bgp maxas-limit <n> by rejecting BGP routes whose AS_PATH exceeds the configured length. |
| [#6073](https://github.com/batfish/batfish/issues/6073) | 2020 | Direct | P1 | High | ✅ Addressed | Parse and apply Cisco IOS bgp bestpath med missing-as-worst so routes without a MED attribute are treated as worst (u32::MAX). |
| [#6069](https://github.com/batfish/batfish/issues/6069) | 2020 | Direct | P1 | High | ✅ Addressed | Align Cisco IOS BGP final tie-breaker rules (router-ID, peer-IP, oldest-path behavior) with real Cisco IOS best-path selection. |
| [#5145](https://github.com/batfish/batfish/issues/5145) | 2019 | Direct | P1 | High | ✅ Addressed | Include the list of enabled address-families (IPv4, IPv6, EVPN, VPNv4) per peer in `bgp_peer_configuration` question output. |
| [#4150](https://github.com/batfish/batfish/issues/4150) | 2019 | Direct | P1 | High | ✅ Addressed | Check BGP MD5 authentication password compatibility between peers in `bgp_session_compatibility`. |
| [#3230](https://github.com/batfish/batfish/issues/3230) | 2019 | Direct | P1 | High | ✅ Addressed | Honor `bgp redistribute-internal` so iBGP-learned routes are only redistributed into IGPs when explicitly enabled. |
| [#1993](https://github.com/batfish/batfish/issues/1993) | 2018 | Direct | P1 | High | ✅ Addressed | Parse Cisco expanded `ip community-list` space-separated terms as logical conjunctions instead of concatenating them into one regex. |
| [#6147](https://github.com/batfish/batfish/issues/6147) | 2020 | Partial | P1 | High | ✅ Addressed | Ensure BGP local-as AS_PATH prepending on ingress and egress (with and without no-prepend) matches FRR and RFC semantics. |
| [#10576](https://github.com/batfish/batfish/issues/10576) | 2026 | Direct | P1 | Medium | ⏸️ Deferred | Support Junos `then default-action accept/reject` across policy chains and evaluate `from policy` independently of sibling `from` failures. |
| [#10544](https://github.com/batfish/batfish/issues/10544) | 2026 | Direct | P1 | Medium | ✅ Addressed | Ensure BGP best-path selection handles non-transitive MED across backup paths accurately (or detects RFC 3345 oscillation) on route updates. |
| [#10536](https://github.com/batfish/batfish/issues/10536) | 2026 | Direct | P1 | Medium | ✅ Addressed | Ensure BGP multipath RIB tie-breaking stays deterministic and does not depend on path arrival order when AS paths are not multipath-equivalent. |
| [#10535](https://github.com/batfish/batfish/issues/10535) | 2026 | Direct | P1 | Medium | ✅ Addressed | Implement BGP `deterministic-med` (default on Junos, configurable on IOS/NX-OS/EOS) grouping paths by neighbor AS before cross-AS comparison. |
| [#10482](https://github.com/batfish/batfish/issues/10482) | 2026 | Direct | P1 | Medium | ✅ Addressed | On Junos eBGP export without `advertise-peer-as`, evaluate peer-AS suppression against the post-`remove-private` AS path rather than pre-export. |
| [#10422](https://github.com/batfish/batfish/issues/10422) | 2026 | Direct | P1 | Medium | ✅ Addressed | On Junos BGP sessions with `local-as`, prepend the configured local-AS when re-advertising routes received from that peer to other peers. |
| [#10421](https://github.com/batfish/batfish/issues/10421) | 2026 | Direct | P1 | Medium | ✅ Addressed | Strip BGP confederation AS_PATH segments when advertising out of a Junos confederation via a group whose `local-as` is outside the confederation. |
| [#10420](https://github.com/batfish/batfish/issues/10420) | 2026 | Direct | P1 | Medium | ✅ Addressed | Include both the global AS and confederation identifier in inbound BGP AS-path loop detection when `local-as` is configured on a session. |
| [#7611](https://github.com/batfish/batfish/issues/7611) | 2021 | Direct | P1 | Medium | ✅ Addressed | Model Junos BGP export semantics accurately (exporting active main-RIB routes matching export policy rather than Cisco-style BGP-RIB-only export). |
| [#5631](https://github.com/batfish/batfish/issues/5631) | 2020 | Direct | P1 | Medium | ✅ Addressed | Support negated Junos policy expressions (`from policy ( ! P1 )`) in the Junos codec and route-policy evaluator. |
| [#5375](https://github.com/batfish/batfish/issues/5375) | 2020 | Direct | P1 | Medium | ✅ Addressed | Unify BGP `default-originate` (including conditional route-map gating) across IOS, EOS, and FRR into a clean dataplane pipeline. |
| [#4228](https://github.com/batfish/batfish/issues/4228) | 2019 | Direct | P1 | Medium | ✅ Addressed | Support IOS-XR parameterized RPL `route-policy NAME($PARAM)` definitions and argument substitution at call sites without undefined-ref errors. |
| [#2972](https://github.com/batfish/batfish/issues/2972) | 2019 | Direct | P1 | Medium | ✅ Addressed | Accurately model Junos `route-filter`/`prefix-list-filter` per-line actions and longest-match semantics instead of flattening into a single disjunction. |
| [#1792](https://github.com/batfish/batfish/issues/1792) | 2018 | Direct | P1 | Medium | ✅ Addressed | Properly translate full Junos community regex semantics (wildcards, `_` delimiters, character classes) into Rust regexes with thorough tests. |
| [#8719](https://github.com/batfish/batfish/issues/8719) | 2023 | Direct | P2 | High | ✅ Addressed | Support both space and Cisco underscore (`_`) delimiter semantics in expanded BGP community-list regex evaluation. |
| [#6338](https://github.com/batfish/batfish/issues/6338) | 2020 | Direct | P2 | High | ⏸️ Deferred | Handle signed/negative set metric values in Cisco IOS BGP redistribution route-maps accurately to match IOS behavior. |
| [#6333](https://github.com/batfish/batfish/issues/6333) | 2020 | Direct | P2 | High | ✅ Addressed | Match Cisco IOS semantics when a BGP redistribution route-map references BGP-only match clauses (community, as-path) on static/connected routes. |
| [#6072](https://github.com/batfish/batfish/issues/6072) | 2020 | Direct | P2 | High | ✅ Addressed | Support Cisco IOS BGP auto-summary classful route origination for network statements matching a more-specific RIB route. |
| [#4187](https://github.com/batfish/batfish/issues/4187) | 2019 | Direct | P2 | High | ✅ Addressed | Expose the single BGP best-path indicator alongside ECMP multipath routes in BGP RIB query output. |
| [#2646](https://github.com/batfish/batfish/issues/2646) | 2018 | Direct | P2 | High | ✅ Addressed | Populate an explicit `local_interface` field in `bgp_peer_configuration` only when configured (e.g. `update-source`), distinct from inferred interfaces. |
| [#1238](https://github.com/batfish/batfish/issues/1238) | 2018 | Direct | P2 | High | ✅ Addressed | Parse and propagate Junos `routing-options aggregate route <pfx> as-path aggregator <asn> <ip>` into BGP aggregator attributes. |
| [#504](https://github.com/batfish/batfish/issues/504) | 2017 | Direct | P2 | High | ✅ Addressed | Support Arista EOS `neighbor <x> import-localpref <y>` to set default local-preference on all routes received from a BGP peer. |
| [#10557](https://github.com/batfish/batfish/issues/10557) | 2026 | Partial | P2 | High | ✅ Addressed | Model RFC 8326 `GRACEFUL_SHUTDOWN` (65535:0) lowering local-preference to 0 post-inbound-policy on FRR/VyOS eBGP sessions. |
| [#10543](https://github.com/batfish/batfish/issues/10543) | 2026 | Partial | P2 | High | ✅ Addressed | Enable deterministic MED implicitly when parsing FRR `frr defaults datacenter` profile once FRR codec and deterministic MED are implemented. |
| [#7567](https://github.com/batfish/batfish/issues/7567) | 2021 | Partial | P2 | High | ✅ Addressed | Verify and configure A10 ACOS default BGP best-path tie-breaker and AS-path regex match mode in the A10 codec. |
| [#3367](https://github.com/batfish/batfish/issues/3367) | 2019 | Partial | P2 | High | ✅ Addressed | Track all structure types referenced by routing policies (prefix-lists, AS-path lists, community-lists, ACLs) for complete dependency/unused analysis. |
| [#10488](https://github.com/batfish/batfish/issues/10488) | 2026 | Direct | P2 | Medium | ✅ Addressed | Model Junos route `color` and `color2` attributes in static routes and routing policy `from`/`then` terms without failing dataplane computation. |
| [#6765](https://github.com/batfish/batfish/issues/6765) | 2021 | Direct | P2 | Medium | ⏸️ Deferred | Model Junos policy-options condition (if-route-exists) evaluation semantics in from condition policy-statement terms. |
| [#6301](https://github.com/batfish/batfish/issues/6301) | 2020 | Direct | P2 | Medium | ✅ Addressed | Parse and model Cisco IOS BGP conditional route injection (bgp inject-map ... exist-map ... copy-attributes). |
| [#4297](https://github.com/batfish/batfish/issues/4297) | 2019 | Direct | P2 | Medium | ✅ Addressed | Support Junos `routing-options resolution rib <rib> import <policy>` to constrain recursive next-hop resolution during RIB computation. |
| [#1836](https://github.com/batfish/batfish/issues/1836) | 2018 | Direct | P2 | Medium | ✅ Addressed | Implement Cisco IOS conditional BGP advertisement (`neighbor <ip> advertise-map <AM> exist-map / non-exist-map <EM>`). |
| [#7612](https://github.com/batfish/batfish/issues/7612) | 2021 | Partial | P2 | Medium | ✅ Addressed | Ensure F5 BIG-IP BGP route export, aggregate origination, and redistribution follow BGP-RIB export semantics rather than main-RIB leaks. |
| [#3050](https://github.com/batfish/batfish/issues/3050) | 2019 | Partial | P2 | Low | ✅ Addressed | Support arbitrary Junos non-default RIB tables (e.g. `VRF.inet.123`) and `rib-groups` cross-table route leaking beyond `inet.0`/`inet6.0`. |
| [#8098](https://github.com/batfish/batfish/issues/8098) | 2022 | Already Addressed | N/A | N/A | ✅ Already Addressed | BGP VPNv4 (and VPNv6) address-family route-target import/export and VRF leaking are already implemented in hier_config_dataplane. |
| [#5627](https://github.com/batfish/batfish/issues/5627) | 2020 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `cisco_ios.rs` parses `bgp confederation identifier/peers` and `hier_config_dataplane` models BGP confederations. |

### 4.2 IGP (OSPF / IS-IS / EIGRP / RIP) (38)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#8848](https://github.com/batfish/batfish/issues/8848) | 2023 | Direct | P1 | High | ✅ Addressed | Support redistributing iBGP-learned routes into EIGRP (including IOS `bgp redistribute-internal` semantics) in the control-plane engine. |
| [#8847](https://github.com/batfish/batfish/issues/8847) | 2023 | Direct | P1 | High | ✅ Addressed | Ensure EIGRP-learned routes redistributed into BGP on IOS/NX-OS are properly advertised to iBGP peers in the control-plane engine. |
| [#8610](https://github.com/batfish/batfish/issues/8610) | 2022 | Direct | P1 | High | ✅ Addressed | Support Arista EOS fully specified static routes (`ip route [vrf V] <prefix> <egress-intf> <next-hop-ip>`) with both interface and next-hop IP. |
| [#8568](https://github.com/batfish/batfish/issues/8568) | 2022 | Direct | P1 | High | ✅ Addressed | Support redistributing multiple distinct EIGRP ASes simultaneously into another routing process instead of overwriting earlier redistribution entries. |
| [#8265](https://github.com/batfish/batfish/issues/8265) | 2022 | Direct | P1 | High | ✅ Addressed | Track route-map references in Cisco IOS-XE router isis (redistribute and fast-reroute per-prefix) so unused-structure checks do not false-positive. |
| [#8203](https://github.com/batfish/batfish/issues/8203) | 2022 | Direct | P1 | High | ✅ Addressed | Allow static and connected redistribution into EIGRP without an explicit metric clause, matching router default seed-metric behavior. |
| [#7868](https://github.com/batfish/batfish/issues/7868) | 2021 | Direct | P1 | High | ✅ Addressed | Align Cisco IOS-XR OSPF automatic router-ID inference (loopback and interface selection order) with real IOS-XR behavior. |
| [#6399](https://github.com/batfish/batfish/issues/6399) | 2020 | Direct | P1 | High | ✅ Addressed | Expand Junos protocols ospf area <id> interface all to bind OSPF area and parameters to every active interface in the routing instance. |
| [#6337](https://github.com/batfish/batfish/issues/6337) | 2020 | Direct | P1 | High | ✅ Addressed | Model OSPF interface priority 0 on broadcast/NBMA segments so peers that both have priority 0 fail DR election and do not exchange routes. |
| [#6336](https://github.com/batfish/batfish/issues/6336) | 2020 | Direct | P1 | High | ✅ Addressed | Fix Cisco IOS OSPF default-metric interaction with redistribute connected so redistributed routes receive the accurate IOS seed metric. |
| [#6076](https://github.com/batfish/batfish/issues/6076) | 2020 | Direct | P1 | High | ✅ Addressed | Parse and apply Junos protocols ospf external-preference administrative distance overrides for OSPF external routes. |
| [#6075](https://github.com/batfish/batfish/issues/6075) | 2020 | Direct | P1 | High | ✅ Addressed | Parse and apply Junos OSPF area-range override-metric so summarized inter-area routes carry the configured metric. |
| [#6068](https://github.com/batfish/batfish/issues/6068) | 2020 | Direct | P1 | High | ✅ Addressed | Prevent a router originating an OSPF default route (default-information originate always) from installing a peer's OSPF default route. |
| [#6065](https://github.com/batfish/batfish/issues/6065) | 2020 | Direct | P1 | High | ✅ Addressed | Parse and apply Cisco IOS OSPF distance <ad> overrides instead of hardcoding administrative distance 110. |
| [#5119](https://github.com/batfish/batfish/issues/5119) | 2019 | Direct | P1 | High | ✅ Addressed | Validate interface IP MTU and matching subnet masks in `ospf_session_compatibility` to flag real-world OSPF adjacency failures. |
| [#4318](https://github.com/batfish/batfish/issues/4318) | 2019 | Direct | P1 | High | ✅ Addressed | Enforce IPv4 interface MTU, network type (`POINT_TO_POINT`/`BROADCAST`), and hello/dead interval matching in OSPF session/edge questions. |
| [#10136](https://github.com/batfish/batfish/issues/10136) | 2026 | Direct | P1 | Medium | ✅ Addressed | Parse and model IOS-XR IS-IS SR-MPLS, Flex-Algo, prefix-SID, and TI-LFA configuration lines instead of leaving them unmodeled. |
| [#8567](https://github.com/batfish/batfish/issues/8567) | 2022 | Direct | P1 | Medium | ✅ Addressed | Ensure redistribution between separate EIGRP AS processes advertises both connected/network-statement and learned routes from the source AS. |
| [#8313](https://github.com/batfish/batfish/issues/8313) | 2022 | Direct | P1 | Medium | ✅ Addressed | Fix bidirectional EIGRP-to-BGP and iBGP-to-EIGRP route redistribution on Cisco IOS and NX-OS so redistributed routes propagate properly. |
| [#6071](https://github.com/batfish/batfish/issues/6071) | 2020 | Direct | P1 | Medium | ✅ Addressed | Support max-metric router-lsa summary-lsa <cost> and verify multi-router OSPF max-metric path selection does not drop valid routes. |
| [#6070](https://github.com/batfish/batfish/issues/6070) | 2020 | Direct | P1 | Medium | ✅ Addressed | Align Cisco IOS OSPF max-metric router-lsa cost inflation with hardware behavior on directly attached and backbone stub networks. |
| [#1703](https://github.com/batfish/batfish/issues/1703) | 2018 | Direct | P1 | Medium | ✅ Addressed | Implement IS-IS L2-to-L1 route leaking, external route redistribution, wide vs narrow metric semantics, and route summarization. |
| [#8321](https://github.com/batfish/batfish/issues/8321) | 2022 | Direct | P2 | High | ✅ Addressed | Parse and model Junos `protocols ospf3 realm ipv4-unicast/ipv6-multicast` multi-address-family OSPFv3 configuration. |
| [#8315](https://github.com/batfish/batfish/issues/8315) | 2022 | Direct | P2 | High | ✅ Addressed | Apply Cisco NX-OS EIGRP `metric rib-scale <scale>` divisor when computing EIGRP composite metrics installed into the RIB. |
| [#8314](https://github.com/batfish/batfish/issues/8314) | 2022 | Direct | P2 | High | ✅ Addressed | Apply configured Cisco NX-OS EIGRP `metric weights <tos> <k1> <k2> <k3> <k4> <k5> [k6]` K-values in EIGRP composite metric calculation. |
| [#8312](https://github.com/batfish/batfish/issues/8312) | 2022 | Direct | P2 | High | ✅ Addressed | Model EIGRP auto-summary classful route aggregation in the Cisco NX-OS codec and EIGRP solver. |
| [#7280](https://github.com/batfish/batfish/issues/7280) | 2021 | Direct | P2 | High | ✅ Addressed | Verify RIP network statement-to-interface matching so interfaces and neighbors are reliably attached to the RIP process. |
| [#1607](https://github.com/batfish/batfish/issues/1607) | 2018 | Direct | P2 | High | ✅ Addressed | Model Junos IS-IS `bfd-liveness-detection` default multiplier (3) and `minimum-interval` propagation to tx/rx timers. |
| [#1606](https://github.com/batfish/batfish/issues/1606) | 2018 | Direct | P2 | High | ✅ Addressed | Compute Junos IS-IS default hold times (27s for P2P/non-DIS LAN, 9s for DIS LAN) and DIS election priority accurately. |
| [#936](https://github.com/batfish/batfish/issues/936) | 2018 | Direct | P2 | High | ✅ Addressed | Propagate Cisco RIP `default-metric` from codec parsing into the RIP IR and dataplane redistribution metric calculation. |
| [#5841](https://github.com/batfish/batfish/issues/5841) | 2020 | Partial | P2 | High | ✅ Addressed | Deduplicate FRR/Cumulus static routes by (prefix, next_hop_ip, next_hop_if) so a later line overwrites admin distance instead of duplicating. |
| [#9736](https://github.com/batfish/batfish/issues/9736) | 2026 | Direct | P2 | Medium | ✅ Addressed | Add vendor-independent BFD configuration modeling (timers, profiles, protocol bindings) across codecs and IR for control-plane validation. |
| [#8759](https://github.com/batfish/batfish/issues/8759) | 2023 | Direct | P2 | Medium | ✅ Addressed | Support Cisco IOS multi-process IS-IS (`router isis <tag> vrf <vrf>`) with `address-family ipv6` and inter-process/inter-level redistribution. |
| [#4090](https://github.com/batfish/batfish/issues/4090) | 2019 | Direct | P2 | Medium | ✅ Addressed | Allow EIGRP neighbor adjacency formation over GRE/IPsec tunnel interfaces once tunnel L3 edges are established. |
| [#2070](https://github.com/batfish/batfish/issues/2070) | 2018 | Direct | P2 | Medium | ✅ Addressed | Support EIGRP route-map `match metric [external] <val> [+- dev]` and source-protocol matching for external EIGRP routes. |
| [#1946](https://github.com/batfish/batfish/issues/1946) | 2018 | Direct | P2 | Medium | ✅ Addressed | Parse and apply EIGRP `metric weights` (K1-K6) in composite metric computation and validate matching K-values between neighbors. |
| [#8962](https://github.com/batfish/batfish/issues/8962) | 2024 | Partial | P2 | Medium | ✅ Addressed | Ensure Cisco ASA EIGRP routing configuration extracts cleanly into the EIGRP engine (ignoring the Batfish-specific REQUEUEFAILURE crash). |
| [#4119](https://github.com/batfish/batfish/issues/4119) | 2019 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config_dataplane` includes RIP control-plane simulation (`eigrp_rip.rs`) and codec extraction (`eigrp_rip_codecs.rs`). |

### 4.3 L2, EVPN, VXLAN & Overlays (32)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#7289](https://github.com/batfish/batfish/issues/7289) | 2021 | Direct | P1 | High | ✅ Addressed | Fix Junos ethernet-switching interface-to-VLAN membership extraction so L2 VLAN associations are accurately populated. |
| [#7061](https://github.com/batfish/batfish/issues/7061) | 2021 | Direct | P1 | High | ✅ Addressed | Parse Junos gr-* GRE tunnel interfaces (tunnel source/destination) and establish GRE overlay adjacencies in the dataplane. |
| [#6478](https://github.com/batfish/batfish/issues/6478) | 2020 | Direct | P1 | High | ✅ Addressed | Handle multipoint GRE/DMVPN tunnels and wildcard 0.0.0.0 IKEv2 keyrings gracefully in IPsec topology construction without failing dataplane build. |
| [#6306](https://github.com/batfish/batfish/issues/6306) | 2020 | Direct | P1 | High | ✅ Addressed | Track Junos vlans references from vlan-bridge units and VXLAN VNI bindings so active VLANs are not flagged as unused structures. |
| [#6303](https://github.com/batfish/batfish/issues/6303) | 2020 | Direct | P1 | High | ✅ Addressed | Parse Junos EVPN Ethernet Segment Identifier (esi) configuration on ae aggregated Ethernet interfaces. |
| [#5869](https://github.com/batfish/batfish/issues/5869) | 2020 | Direct | P1 | High | ✅ Addressed | Expand Junos interface-range family ethernet-switching switchport options (interface-mode, native-vlan-id, vlan members) onto member ports. |
| [#9510](https://github.com/batfish/batfish/issues/9510) | 2025 | Direct | P1 | Medium | ✅ Addressed | Verify Arista EOS AVD-style eBGP sessions inside EVPN-enabled VRFs properly import routes from peers and redistribute into EVPN/VRF RIBs. |
| [#8832](https://github.com/batfish/batfish/issues/8832) | 2023 | Direct | P1 | Medium | ✅ Addressed | Ensure Arista EOS EVPN RIB routes (including Type-5 routes learned from external/non-EVPN peers) install into the VRF main RIB for forwarding. |
| [#8606](https://github.com/batfish/batfish/issues/8606) | 2022 | Direct | P1 | Medium | ✅ Addressed | Scope HSRP/VRRP group IDs per L2 broadcast domain/interface so reusing the same group ID on separate subnets does not break reachability. |
| [#7863](https://github.com/batfish/batfish/issues/7863) | 2021 | Direct | P1 | Medium | ✅ Addressed | Parse and model Arista EOS VARP (ip virtual-router mac-address and ip address virtual) for anycast gateway forwarding. |
| [#5036](https://github.com/batfish/batfish/issues/5036) | 2019 | Direct | P1 | Medium | ✅ Addressed | Expand Junos EVPN/VXLAN codec coverage (`vtep-source-interface`, `vni`, `encapsulate-inner-vlan`) for leaf-spine fabric validation. |
| [#3582](https://github.com/batfish/batfish/issues/3582) | 2019 | Direct | P1 | Medium | ✅ Addressed | Verify NX-OS standalone EVPN/VXLAN fabric configs populate `vxlan_vni_properties` and EVPN Type-2/3/5 tables accurately. |
| [#9190](https://github.com/batfish/batfish/issues/9190) | 2024 | Direct | P1 | Low | ✅ Addressed | Model underlay reachability verification for encapsulated VXLAN packets (outer VTEP-to-VTEP forwarding, ACLs, and MTU) in dataplane traceroute/BDD. |
| [#9045](https://github.com/batfish/batfish/issues/9045) | 2024 | Direct | P2 | High | ✅ Addressed | Ensure port-channel member interfaces inherit switchport mode (trunk/access) and VLAN settings from their parent Port-Channel in EOS/IOS/NX-OS. |
| [#8569](https://github.com/batfish/batfish/issues/8569) | 2022 | Direct | P2 | High | ✅ Addressed | Compute SVI operational up/down status consistently for both standard (1-1005) and extended (1006-4094) VLANs when all member ports are down. |
| [#8104](https://github.com/batfish/batfish/issues/8104) | 2022 | Direct | P2 | High | ✅ Addressed | Resolve VRF-scoped crypto keyring references from Cisco IOS-XE isakmp profile stanzas in IPsec VPN parsing and structure hygiene. |
| [#6185](https://github.com/batfish/batfish/issues/6185) | 2020 | Direct | P2 | High | ✅ Addressed | Parse Junos static ARP entries with l2-interface bindings on IRB interfaces for L2/L3 forwarding resolution. |
| [#6128](https://github.com/batfish/batfish/issues/6128) | 2020 | Direct | P2 | High | ✅ Addressed | Parse and model ip local-proxy-arp on interfaces for ARP resolution and intra-subnet forwarding behavior. |
| [#5986](https://github.com/batfish/batfish/issues/5986) | 2020 | Direct | P2 | High | ✅ Addressed | Parse Junos protocols rstp interface <if> edge into STP portfast/edge-port properties in the Junos codec. |
| [#5867](https://github.com/batfish/batfish/issues/5867) | 2020 | Direct | P2 | High | ✅ Addressed | Restrict L2 forwarding on Junos and Cisco vtp mode transparent switches to explicitly defined VLANs rather than allowing implicit VLANs. |
| [#5632](https://github.com/batfish/batfish/issues/5632) | 2020 | Direct | P2 | High | ✅ Addressed | Model and parse NX-OS STP port types (`edge`, `edge trunk`, `normal`, `network`) alongside BPDU guard/filter and loop guard settings. |
| [#2954](https://github.com/batfish/batfish/issues/2954) | 2019 | Direct | P2 | High | ✅ Addressed | Mark IPsec-backed tunnel interfaces operationally down when their IPsec session fails to establish, rather than only pruning L3 edges. |
| [#8816](https://github.com/batfish/batfish/issues/8816) | 2023 | Direct | P2 | Medium | ✅ Addressed | Support Cisco IOS-XE EVPN VRF `route-target import/export ... stitching` syntax in the IOS/IOS-XE codec and EVPN engine. |
| [#6576](https://github.com/batfish/batfish/issues/6576) | 2021 | Direct | P2 | Medium | ✅ Addressed | Support L2 VLAN tag translation (e.g., Junos vlan-rewrite translate) in switchport IR and L2 forwarding topology. |
| [#4850](https://github.com/batfish/batfish/issues/4850) | 2019 | Direct | P2 | Medium | ✅ Addressed | Parse and model Junos logical tunnel (`lt-*`) interfaces and L2 cross-connects (`protocols connections`) in topology and dataplane. |
| [#9991](https://github.com/batfish/batfish/issues/9991) | 2026 | Partial | P2 | Low | ✅ Addressed | Model Nokia SR OS VPRN MPLS L3VPN (`vpn-ipv4`) inter-PE route import over OSPF+LDP underlay when adding SR OS / MPLS L3VPN support. |
| [#7904](https://github.com/batfish/batfish/issues/7904) | 2022 | Partial | P2 | Low | ✅ Addressed | Parse Cumulus EVPN multihoming (evpn mh es-sys-mac) and multicast syntax as Cumulus/FRR codec depth expands. |
| [#9163](https://github.com/batfish/batfish/issues/9163) | 2024 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config_dataplane` already models GRE/IPsec tunnels and route learning over tunnel interfaces. |
| [#8834](https://github.com/batfish/batfish/issues/8834) | 2023 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config_dataplane` already supports Layer 3 EVPN (Type-5 IP prefix routes for VPNv4 and VPNv6). |
| [#6353](https://github.com/batfish/batfish/issues/6353) | 2020 | Already Addressed | N/A | N/A | ✅ Already Addressed | NX-OS vPC domain and port-channel vPC bindings are already parsed (lower_nxos_vpc_domain) and modeled via the MLAG engine. |
| [#4593](https://github.com/batfish/batfish/issues/4593) | 2019 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config_questions` `ip_owners` includes active FHRP virtual IPs for both VRRP and HSRP (`FhrpProtocol::Hsrp`). |
| [#8819](https://github.com/batfish/batfish/issues/8819) | 2023 | Not Relevant | N/A | N/A | — N/A | Not relevant: bug specific to a Java stream predicate in Batfish's `CiscoNxosControlPlaneExtractor` NVE ingress-replication warning. |

### 4.4 Security, ACLs, NAT & PBR (33)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#10569](https://github.com/batfish/batfish/issues/10569) | 2026 | Direct | P0 | High | ✅ Addressed | Parse and enforce FortiOS `srcaddr-negate`, `dstaddr-negate`, and `service-negate` firewall policy flags to avoid inverted allow/deny verdicts. |
| [#9015](https://github.com/batfish/batfish/issues/9015) | 2024 | Direct | P1 | High | ✅ Addressed | Verify Cisco ASA `object-group service <name> tcp` with nested `port-object`/`port-object-group` resolves protocol and destination ports accurately in ACLs. |
| [#8232](https://github.com/batfish/batfish/issues/8232) | 2022 | Direct | P1 | High | ✅ Addressed | Support optional Arista EOS extended ACL match clauses such as ttl and tracked in the EOS codec and ACL evaluator. |
| [#8083](https://github.com/batfish/batfish/issues/8083) | 2022 | Direct | P1 | High | ✅ Addressed | Ensure Cisco ASA access-group ACL bindings resolve properly onto nameif and Port-channel interfaces. |
| [#7137](https://github.com/batfish/batfish/issues/7137) | 2021 | Direct | P1 | High | ✅ Addressed | Support Cisco IOS ip nat inside source route-map <name> pool <pool> reversible syntax in the IOS codec and NAT engine. |
| [#5984](https://github.com/batfish/batfish/issues/5984) | 2020 | Direct | P1 | High | ✅ Addressed | Expand Cisco ASA object-group protocol references in extended ACL entries so member protocols (e.g., TCP and UDP) are enforced. |
| [#5223](https://github.com/batfish/batfish/issues/5223) | 2019 | Direct | P1 | High | ✅ Addressed | Pre-populate Cisco ASA built-in service objects (e.g. `icmp`, `tcp`, `udp`) so references are resolved instead of flagged undefined. |
| [#2764](https://github.com/batfish/batfish/issues/2764) | 2018 | Direct | P1 | High | ✅ Addressed | Apply Junos `lo0` input firewall filters to control-plane/device-destined traffic (protect-RE) during dataplane evaluation. |
| [#1237](https://github.com/batfish/batfish/issues/1237) | 2018 | Direct | P1 | High | ✅ Addressed | Support Junos SRX security policy `match destination-address-excluded` (and source-address-excluded) negation in ACL/firewall evaluation. |
| [#234](https://github.com/batfish/batfish/issues/234) | 2017 | Direct | P1 | High | ✅ Addressed | Support Linux iptables `-m state --state` and `-m conntrack --ctstate` stateful match modules in `linux_codecs.rs`. |
| [#9352](https://github.com/batfish/batfish/issues/9352) | 2025 | Direct | P1 | Medium | ✅ Addressed | Parse `ipset` definitions and the iptables `-m set --match-set` module in the Linux codec so ipset-backed firewall rules are evaluated accurately. |
| [#8965](https://github.com/batfish/batfish/issues/8965) | 2024 | Direct | P1 | Medium | ✅ Addressed | Add Linux `nftables` (including JSON ruleset output) parsing and ACL/NAT dataplane modeling alongside the existing `iptables` codec. |
| [#8859](https://github.com/batfish/batfish/issues/8859) | 2023 | Direct | P1 | Medium | ✅ Addressed | Ensure bidirectional reachability handles post-NAT destination IPs and reverse NAT translation cleanly without panicking on Cisco IOS NAT configs. |
| [#8078](https://github.com/batfish/batfish/issues/8078) | 2022 | Direct | P1 | Medium | ✅ Addressed | Parse and model Unicast Reverse Path Forwarding (Cisco ip verify unicast, Junos rpf-check) in interface IR and dataplane forwarding. |
| [#6186](https://github.com/batfish/batfish/issues/6186) | 2020 | Direct | P1 | Medium | ✅ Addressed | Support Junos stateless firewall filter from interface and from interface-group match conditions and interface filter-group membership. |
| [#3086](https://github.com/batfish/batfish/issues/3086) | 2019 | Direct | P1 | Medium | ✅ Addressed | Support Cisco ASA Object NAT (auto-NAT) rules and proper pre/post-NAT ingress ACL ordering in the ASA codec and NAT pipeline. |
| [#7047](https://github.com/batfish/batfish/issues/7047) | 2021 | Direct | P2 | High | ✅ Addressed | Validate Arista EOS source NAT ACL constraints (such as any source restriction) and match EOS behavior on misconfiguration. |
| [#5814](https://github.com/batfish/batfish/issues/5814) | 2020 | Direct | P2 | High | ✅ Addressed | Track Cisco `ip local policy route-map` references so local-PBR route-maps are not false-positived as unused structures. |
| [#5339](https://github.com/batfish/batfish/issues/5339) | 2020 | Direct | P2 | High | ✅ Addressed | Accept the `per-user-override` trailing keyword on Cisco ASA `access-group` statements without parse warnings. |
| [#1835](https://github.com/batfish/batfish/issues/1835) | 2018 | Direct | P2 | High | ✅ Addressed | Support negated match criteria (`match not dscp ...`, etc.) in IOS-XR `class-map` definitions. |
| [#3243](https://github.com/batfish/batfish/issues/3243) | 2019 | Direct | P2 | Medium | ✅ Addressed | Model F5 BIG-IP SNAT (automap and SNAT pools) alongside virtual-server DNAT transformations in the dataplane. |
| [#1296](https://github.com/batfish/batfish/issues/1296) | 2018 | Direct | P2 | Medium | ✅ Addressed | Allow Cisco IOS-XE stateful ZBFW/CBAC inspection policies to permit return traffic entering an interface for established sessions. |
| [#1260](https://github.com/batfish/batfish/issues/1260) | 2018 | Direct | P2 | Medium | ✅ Addressed | Model Cisco IOS `class-map type inspect` stateful inspection semantics (protocol + ACL matching and dynamic return-flow permitting). |
| [#8943](https://github.com/batfish/batfish/issues/8943) | 2024 | Partial | P2 | Medium | ✅ Addressed | Verify FortiOS interface/subnet/ARP modeling in dataplane traceroute does not yield false `NEIGHBOR_UNREACHABLE` on valid FortiGate topologies. |
| [#7950](https://github.com/batfish/batfish/issues/7950) | 2022 | Partial | P2 | Medium | ✅ Addressed | Verify and align Junos firewall filter from dscp match semantics against real Junos hardware behavior. |
| [#5371](https://github.com/batfish/batfish/issues/5371) | 2020 | Partial | P2 | Medium | ✅ Addressed | Model Palo Alto virtual-wire (L1/L2 transparent firewall) interfaces and attach security zone policies to transit traffic across them. |
| [#4921](https://github.com/batfish/batfish/issues/4921) | 2019 | Partial | P2 | Medium | ✅ Addressed | Support Palo Alto hybrid `address-group` resolution combining vsys-local addresses with `shared` or Panorama-inherited objects. |
| [#2837](https://github.com/batfish/batfish/issues/2837) | 2018 | Partial | P2 | Medium | ✅ Addressed | Represent Junos `applications` / `application-sets` as first-class named objects in IR instead of only inlining them into security policies. |
| [#8374](https://github.com/batfish/batfish/issues/8374) | 2022 | Direct | P2 | Low | ⏸️ Deferred | Feature request to model Cilium eBPF CNI network policies and load-balancing rules, not currently supported in `hier_config`. |
| [#9117](https://github.com/batfish/batfish/issues/9117) | 2024 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config` ACL codecs and filter evaluation natively parse and match `any` ACE wildcards (legacy Batfish 2022 bug). |
| [#8272](https://github.com/batfish/batfish/issues/8272) | 2022 | Already Addressed | N/A | N/A | ✅ Already Addressed | Cisco IOS/ASA static NAT translation (ip nat inside source static) is already modeled in the v4 NAT engine and codecs. |
| [#3005](https://github.com/batfish/batfish/issues/3005) | 2019 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config` v4 models Cisco ASA Twice-NAT (combined src/dst match and transform) in the NAT engine and ASA codec. |
| [#8766](https://github.com/batfish/batfish/issues/8766) | 2023 | Not Relevant | N/A | N/A | — N/A | Not relevant: user-specific PAN-OS GUI vs Batfish flow discrepancy without an actionable vendor-independent or codec-level root cause. |

### 4.5 IPv6 & Dual-Stack (7)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#6984](https://github.com/batfish/batfish/issues/6984) | 2021 | Direct | P1 | High | ✅ Addressed | Ensure FortiOS config ipv6 nested sub-blocks inside config system interface parse cleanly without aborting subsequent interface lines. |
| [#6304](https://github.com/batfish/batfish/issues/6304) | 2020 | Direct | P1 | High | ✅ Addressed | Track Junos family inet6 firewall filter references on interfaces so active IPv6 filters are not falsely reported as unused structures. |
| [#6007](https://github.com/batfish/batfish/issues/6007) | 2020 | Direct | P1 | High | ✅ Addressed | Support mixed IPv4/IPv6 Cisco IOS-XR prefix-set definitions (0.0.0.0/0, ::/0) in dual-stack route-policy parsing and evaluation. |
| [#232](https://github.com/batfish/batfish/issues/232) | 2017 | Direct | P1 | High | ✅ Addressed | Support loading both `iptables-save` (IPv4) and `ip6tables-save` (IPv6) rule sets simultaneously for a single Linux host. |
| [#2926](https://github.com/batfish/batfish/issues/2926) | 2019 | Direct | P1 | Medium | ✅ Addressed | Implement BGP RFC 5549 (IPv4 NLRI advertised with IPv6 next-hops, plus NX-OS/IOS/EOS `ip forward` / extended-nexthop) for IPv6-only underlays. |
| [#8706](https://github.com/batfish/batfish/issues/8706) | 2023 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config_dataplane` and the Arista EOS codec natively support IPv6 eBGP/iBGP peering and IPv6 unicast sessions. |
| [#255](https://github.com/batfish/batfish/issues/255) | 2017 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config` v4 natively models dual-stack IPv4/IPv6 interface addresses, ACLs, PBR, and routing in IR and dataplane. |

### 4.6 Public Cloud (AWS / Azure / GCP) (10)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#10596](https://github.com/batfish/batfish/issues/10596) | 2026 | Direct | P1 | High | ✅ Addressed | AWS DXGW-to-TGW association should not filter on-prem routes by allowed prefixes, which only govern TGW-to-on-prem advertisements. |
| [#9545](https://github.com/batfish/batfish/issues/9545) | 2025 | Direct | P1 | High | ✅ Addressed | Support AWS VPC RouteTable targets pointing to a `NetworkInterface` (ENI / NAT instance) instead of rejecting them as unsupported targets. |
| [#5673](https://github.com/batfish/batfish/issues/5673) | 2020 | Partial | P2 | High | ✅ Addressed | Add unit test coverage in `hier_config_cloud` verifying AWS VPC handling when a subnet CIDR matches the full VPC CIDR size. |
| [#2719](https://github.com/batfish/batfish/issues/2719) | 2018 | Partial | P2 | High | ✅ Addressed | Include cloud snapshot JSON files (AWS/Azure/GCP) in parse-status reporting alongside traditional device config files. |
| [#725](https://github.com/batfish/batfish/issues/725) | 2017 | Partial | P2 | High | ✅ Addressed | Verify AWS TGW/VGW BGP ECMP path matching mode (`EXACT_PATH` vs `PATH_LENGTH`) matches AWS multipath behavior. |
| [#10593](https://github.com/batfish/batfish/issues/10593) | 2026 | Direct | P2 | Medium | ✅ Addressed | Model AWS Direct Connect SiteLink so VIFs on the same DXGW can exchange routes and forward traffic between on-premises sites over AWS backbone. |
| [#761](https://github.com/batfish/batfish/issues/761) | 2017 | Direct | P2 | Medium | ✅ Addressed | Model AWS multi-ENI EC2 instances across subnets with deterministic primary-ENI default route selection and source-based routing. |
| [#8373](https://github.com/batfish/batfish/issues/8373) | 2022 | Direct | P2 | Low | ⏸️ Deferred | Feature request to model Kubernetes Services, NetworkPolicies, and CNI policies (Calico/Cilium) in the dataplane/verification stack. |
| [#8372](https://github.com/batfish/batfish/issues/8372) | 2022 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config_cloud` already supports Azure VNets, NSGs, UDRs, peering, Azure Firewall, App Gateway, and ExpressRoute. |
| [#3146](https://github.com/batfish/batfish/issues/3146) | 2019 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config_cloud` implements GCP VPC, Subnets, Firewalls, Routes, Peering, Cloud Router/NAT, VPN, LB, and Compute. |

### 4.7 Vendor Codecs & Grammars (72)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#6187](https://github.com/batfish/batfish/issues/6187) | 2020 | Direct | P0 | Medium | ✅ Addressed | Support Junos deactivate statements across interfaces and policy-options so deactivated stanzas and policy actions do not take effect. |
| [#9348](https://github.com/batfish/batfish/issues/9348) | 2025 | Direct | P1 | High | ✅ Addressed | Support Juniper SRX security policy modifiers such as `permit no-services-offload` and `set security policies global` syntax in the Junos codec. |
| [#8645](https://github.com/batfish/batfish/issues/8645) | 2023 | Direct | P1 | High | ✅ Addressed | Parse Cisco IOS-XR `extcommunity-set rt` with 16:32 / 4-byte ASN route-target syntax cleanly so subsequent sets and policies are not dropped. |
| [#8644](https://github.com/batfish/batfish/issues/8644) | 2023 | Direct | P1 | High | ✅ Addressed | Support Cisco IOS-XR `router bgp ... vrf <name> address-family ipv4 unicast redistribute connected` without failing extraction. |
| [#6977](https://github.com/batfish/batfish/issues/6977) | 2021 | Direct | P1 | High | ✅ Addressed | Scope FortiOS address and address-group object names per VDOM so identically named objects across VDOMs do not collide. |
| [#6322](https://github.com/batfish/batfish/issues/6322) | 2020 | Direct | P1 | High | ✅ Addressed | Recognize the permanent keyword on Cisco IOS ip route statements so it is not misparsed as an egress interface name. |
| [#5462](https://github.com/batfish/batfish/issues/5462) | 2020 | Direct | P1 | High | ✅ Addressed | Ensure Arista EOS interfaces without an explicit `shutdown` statement default to admin-up (`Active: true`), matching real EOS behavior. |
| [#8817](https://github.com/batfish/batfish/issues/8817) | 2023 | Direct | P1 | Medium | ✅ Addressed | Ensure FortiOS IPsec VPN phase1/phase2 clauses (`dst-subnet`, `localid-type`, etc.) are parsed and modeled cleanly in the FortiOS codec. |
| [#8577](https://github.com/batfish/batfish/issues/8577) | 2022 | Direct | P1 | Medium | ✅ Addressed | Expand Junos `prefix-list ... apply-path` wildcard expressions (e.g., `protocols bgp group <*> neighbor <*>`) against the active config tree. |
| [#6993](https://github.com/batfish/batfish/issues/6993) | 2021 | Direct | P1 | Medium | ✅ Addressed | Support Cisco ASA multiple-context mode (context and allocate-interface) in the ASA codec. |
| [#5858](https://github.com/batfish/batfish/issues/5858) | 2020 | Direct | P1 | Medium | ✅ Addressed | Parse and inherit Cisco IOS-XE interface template / source template configurations onto target interfaces. |
| [#4849](https://github.com/batfish/batfish/issues/4849) | 2019 | Direct | P1 | Medium | ✅ Addressed | Expand Junos `interface-range` member wildcards and character classes (e.g. `xe-*/0/*`, `ge-0/0/[0-47]`) when projecting configs to IR. |
| [#3437](https://github.com/batfish/batfish/issues/3437) | 2019 | Direct | P1 | Medium | ✅ Addressed | Ensure Junos `apply-groups` inheritance correctly propagates `mtu` and `disable` to both physical and logical interfaces. |
| [#7874](https://github.com/batfish/batfish/issues/7874) | 2021 | Partial | P1 | Medium | ✅ Addressed | Extend FortiOS codec beyond interface set vdom mapping to full multi-VDOM (config vdom / edit) scoping of policies, objects, and routing. |
| [#8027](https://github.com/batfish/batfish/issues/8027) | 2022 | Direct | P1 | Low | ✅ Addressed | Add an OpenConfig JSON/YANG codec to ingest vendor-neutral OpenConfig models into hier_config IR. |
| [#10400](https://github.com/batfish/batfish/issues/10400) | 2026 | Direct | P2 | High | ✅ Addressed | Parse Junos `chassis fabric redundancy-mode` (`increased-bandwidth` vs `redundant`) and factor it into `reth` interface bandwidth calculation. |
| [#10089](https://github.com/batfish/batfish/issues/10089) | 2026 | Direct | P2 | High | ✅ Addressed | Support Arista EOS `reload-delay mode lacp standby` under MLAG and NX-OS OSPFv3 `summary-address` in the respective platform codecs. |
| [#9385](https://github.com/batfish/batfish/issues/9385) | 2025 | Direct | P2 | High | ✅ Addressed | Handle Cisco IOS-XE SSO redundancy/WLC config headers so duplicate or standby node configs do not corrupt hostname extraction or node identity. |
| [#8761](https://github.com/batfish/batfish/issues/8761) | 2023 | Direct | P2 | High | ✅ Addressed | Parse Cisco IOS `ip policy-list` and its `match ip address prefix-list` clauses so referenced prefix-lists are not flagged as unused. |
| [#8654](https://github.com/batfish/batfish/issues/8654) | 2023 | Direct | P2 | High | ✅ Addressed | Handle NX-OS `no route-map <name>` negation directives so deleted route-maps are removed from the extracted IR. |
| [#8156](https://github.com/batfish/batfish/issues/8156) | 2022 | Direct | P2 | High | ✅ Addressed | Parse Arista EOS aaa group server tacacs+ and server <ip> vrf <vrf> sub-stanzas into device AAA/TACACS properties. |
| [#6421](https://github.com/batfish/batfish/issues/6421) | 2020 | Direct | P2 | High | ✅ Addressed | Parse Cisco ASA aaa-server TACACS+/RADIUS stanzas to extract server addresses and source interfaces. |
| [#6411](https://github.com/batfish/batfish/issues/6411) | 2020 | Direct | P2 | High | ✅ Addressed | Respect Junos apply-groups inheritance precedence (global first, then group order) when resolving system host-name and inherited stanzas. |
| [#6350](https://github.com/batfish/batfish/issues/6350) | 2020 | Direct | P2 | High | ✅ Addressed | Support newer Cisco IOS-XE interface prefixes (e.g., AppGigabitEthernet) and EIGRP stub or inbound distribute-list syntax. |
| [#3636](https://github.com/batfish/batfish/issues/3636) | 2019 | Direct | P2 | High | ✅ Addressed | Gracefully parse Junos interface descriptions containing unquoted strings, pipes, or smart/curly quotes without parser crashes. |
| [#10592](https://github.com/batfish/batfish/issues/10592) | 2026 | Partial | P2 | High | ✅ Addressed | PAN-OS BGP import/export rules with `enable no` must be ignored; relevant design requirement when building a full PAN-OS codec. |
| [#10591](https://github.com/batfish/batfish/issues/10591) | 2026 | Partial | P2 | High | ✅ Addressed | PAN-OS BGP import/export rules must evaluate top-to-bottom first-match rather than alphabetically; relevant when adding a full PAN-OS codec. |
| [#10219](https://github.com/batfish/batfish/issues/10219) | 2026 | Partial | P2 | High | ✅ Addressed | Handle PAN-OS 9+ UUID tokens on security and NAT rule headers in braces-format configs when implementing a PAN-OS parser. |
| [#9670](https://github.com/batfish/batfish/issues/9670) | 2025 | Partial | P2 | High | ✅ Addressed | Ensure PAN-OS set-style `static-route ... nexthop ip-address` converts cleanly to static routes when implementing a full PAN-OS codec. |
| [#8326](https://github.com/batfish/batfish/issues/8326) | 2022 | Partial | P2 | High | ✅ Addressed | Tokenize adjacent `[ ... ]` list values properly in PAN-OS `set` commands (e.g. `url-category`, `pre-rulebase`) when adding a PAN-OS parser. |
| [#7819](https://github.com/batfish/batfish/issues/7819) | 2021 | Partial | P2 | High | ✅ Addressed | Handle two interfaces in the same VRF sharing addresses in the same prefix cleanly in Cumulus/FRR and dataplane interface modeling. |
| [#6351](https://github.com/batfish/batfish/issues/6351) | 2020 | Partial | P2 | High | ✅ Addressed | Recognize FRR BGP neighbor peer-group, remote-as, and member assignment lines cleanly without spurious parse warnings. |
| [#5686](https://github.com/batfish/batfish/issues/5686) | 2020 | Partial | P2 | High | ✅ Addressed | Extract per-interface SNMP link-status trap disable settings (Cisco `no snmp trap link-status`, Junos `no-traps`) into interface properties. |
| [#5348](https://github.com/batfish/batfish/issues/5348) | 2020 | Partial | P2 | High | ✅ Addressed | Propagate Cumulus/FRR interface MTU, description/alias, and BGP `network` statements into the vendor-independent IR. |
| [#5166](https://github.com/batfish/batfish/issues/5166) | 2019 | Partial | P2 | High | ✅ Addressed | Recognize Cumulus `clagd-backup-ip <ip> vrf <vrf>` MLAG peer-link configuration in the Cumulus/FRR codec. |
| [#3199](https://github.com/batfish/batfish/issues/3199) | 2019 | Partial | P2 | High | ✅ Addressed | Record references to F5 BIG-IP built-in monitors/profiles/persistence so user overrides aren't marked unused while defaults aren't marked undefined. |
| [#1610](https://github.com/batfish/batfish/issues/1610) | 2018 | Partial | P2 | High | ✅ Addressed | Preserve configured ordering of DNS/NTP/AAA servers as ordered lists (`Vec`) rather than unordered sets in device IR. |
| [#9021](https://github.com/batfish/batfish/issues/9021) | 2024 | Direct | P2 | Medium | ✅ Addressed | Audit and expand FortiOS codec coverage for newer FortiOS 7.4+ syntax blocks so modern FortiGate configs parse cleanly without residual lines. |
| [#9474](https://github.com/batfish/batfish/issues/9474) | 2025 | Partial | P2 | Medium | ✅ Addressed | Expand baseline Aruba AOS-CX codec to full dataplane modeling and optionally add legacy ArubaOS-Switch (ArubaSW) support. |
| [#9406](https://github.com/batfish/batfish/issues/9406) | 2025 | Partial | P2 | Medium | ✅ Addressed | Deepen baseline Huawei VRP codec for L2/L3 switching (VLANs, STP, host connectivity) and verify pure L2 switch-only topology analysis. |
| [#9341](https://github.com/batfish/batfish/issues/9341) | 2025 | Partial | P2 | Medium | ✅ Addressed | Deepen the existing baseline Huawei VRP codec with full routing, ACL, and dataplane extraction support. |
| [#8927](https://github.com/batfish/batfish/issues/8927) | 2024 | Partial | P2 | Medium | ✅ Addressed | Extend the baseline HP Comware5 codec to full H3C Comware (v5/v7) interface, VLAN, routing, and ACL dataplane modeling. |
| [#8707](https://github.com/batfish/batfish/issues/8707) | 2023 | Partial | P2 | Medium | ✅ Addressed | Request for Huawei device support; `hier_config` has a baseline Huawei VRP codec that can be extended with deeper dataplane coverage. |
| [#8620](https://github.com/batfish/batfish/issues/8620) | 2022 | Partial | P2 | Medium | ✅ Addressed | Handle active/passive HA Panorama config pairs gracefully in Panorama helpers without failing on duplicate managed-device or object definitions. |
| [#7698](https://github.com/batfish/batfish/issues/7698) | 2021 | Partial | P2 | Medium | ✅ Addressed | Support Palo Alto Panorama application and application-group definitions split across shared and device-group namespaces. |
| [#7062](https://github.com/batfish/batfish/issues/7062) | 2021 | Partial | P2 | Medium | ✅ Addressed | Ensure FortiOS show full-configuration and PAN-OS merged/pushed-shared-policy outputs parse cleanly without failing snapshot load. |
| [#5910](https://github.com/batfish/batfish/issues/5910) | 2020 | Partial | P2 | Medium | ✅ Addressed | Support per-vsys Panorama device-group assignments when multiple device-groups target different vsys on the same firewall. |
| [#4386](https://github.com/batfish/batfish/issues/4386) | 2019 | Partial | P2 | Medium | ✅ Addressed | Handle ambiguous dash-prefixed Cumulus NCLU interface globs (e.g. `a01-1-3` vs `c01-3,5`) if full NCLU glob expansion is added. |
| [#4199](https://github.com/batfish/batfish/issues/4199) | 2019 | Partial | P2 | Medium | ✅ Addressed | Ensure Cumulus/FRR subinterfaces like `peerlink.4096` are materialized before BGP peer-group attachment to avoid missing-interface errors. |
| [#10350](https://github.com/batfish/batfish/issues/10350) | 2026 | Direct | P2 | Low | ⏸️ Deferred | Feature request for SonicWall firewall configuration parsing and dataplane modeling, not currently supported in `hier_config`. |
| [#9676](https://github.com/batfish/batfish/issues/9676) | 2025 | Direct | P2 | Low | ✅ Addressed | Feature request for Huawei firewall (USG/VRP security policy and NAT) configuration parsing and dataplane modeling. |
| [#8937](https://github.com/batfish/batfish/issues/8937) | 2024 | Direct | P2 | Low | ⏸️ Deferred | Feature request for OPNsense (BSD/pf XML) firewall/router configuration parsing and dataplane modeling, not currently supported. |
| [#8771](https://github.com/batfish/batfish/issues/8771) | 2023 | Direct | P2 | Low | ⏸️ Deferred | Feature request for Sophos firewall configuration parsing and dataplane modeling, not currently supported in `hier_config`. |
| [#8253](https://github.com/batfish/batfish/issues/8253) | 2022 | Direct | P2 | Low | ⏸️ Deferred | Add a new vendor codec for pfSense firewall/router XML configurations. |
| [#8053](https://github.com/batfish/batfish/issues/8053) | 2022 | Direct | P2 | Low | ⏸️ Deferred | Add vendor codec support for HPE Virtual Connect blade interconnect configurations. |
| [#7404](https://github.com/batfish/batfish/issues/7404) | 2021 | Direct | P2 | Low | ⏸️ Deferred | Add a new vendor codec for MikroTik RouterOS configurations. |
| [#6868](https://github.com/batfish/batfish/issues/6868) | 2021 | Direct | P2 | Low | ⏸️ Deferred | Add a codec to ingest Cisco Meraki Dashboard API JSON exports into hier_config IR. |
| [#6177](https://github.com/batfish/batfish/issues/6177) | 2020 | Direct | P2 | Low | ⏸️ Deferred | Add a new vendor codec for SonicWall firewall configurations. |
| [#10441](https://github.com/batfish/batfish/issues/10441) | 2026 | Partial | P2 | Low | ✅ Addressed | Support PAN-OS 10.2+ Advanced Routing Engine (`logical-router` / VRF) when implementing a full PAN-OS codec so L3 interfaces and BGP are not lost. |
| [#9996](https://github.com/batfish/batfish/issues/9996) | 2026 | Partial | P2 | Low | ✅ Addressed | Model Nokia SR OS IES service interfaces, routed-VPLS (IRB), and tunnel-next-hop static routes when adding a Nokia SR OS codec. |
| [#8708](https://github.com/batfish/batfish/issues/8708) | 2023 | Partial | P2 | Low | ✅ Addressed | Include Check Point GAiA dynamic routing (`set route-redistribution`, BGP/OSPF) if/when a Check Point codec is added. |
| [#8347](https://github.com/batfish/batfish/issues/8347) | 2022 | Partial | P2 | Low | ✅ Addressed | Cover PAN-OS BGP redistribution profiles, NAT, IPsec, and LAG (`ae`) set-command syntax when building a full PAN-OS codec. |
| [#5426](https://github.com/batfish/batfish/issues/5426) | 2020 | Partial | P2 | Low | ⏸️ Deferred | Add a vendor codec for legacy Brocade MLX (NetIron) routers covering LAGs, VLANs, and VE interfaces. |
| [#2951](https://github.com/batfish/batfish/issues/2951) | 2019 | Partial | P2 | Low | ⏸️ Deferred | Add a vendor codec for Allied Telesis AlliedWare Plus (Cisco-like CLI) if user demand warrants it. |
| [#2542](https://github.com/batfish/batfish/issues/2542) | 2018 | Partial | P2 | Low | ⏸️ Deferred | Feature request for Yamaha network routers (popular in Japan); low priority unless regional demand arises. |
| [#9312](https://github.com/batfish/batfish/issues/9312) | 2025 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config` v4 ships a deep built-in VyOS codec with routing and dataplane support. |
| [#8105](https://github.com/batfish/batfish/issues/8105) | 2022 | Already Addressed | N/A | N/A | ✅ Already Addressed | Cisco IOS vrf definition blocks with description, rd, and route-target under address-family ipv4 are already parsed by the IOS codec. |
| [#7764](https://github.com/batfish/batfish/issues/7764) | 2021 | Already Addressed | N/A | N/A | ✅ Already Addressed | Huawei VRP is already supported as a built-in platform (HUAWEI_VRP) with a baseline codec in hier_config v4. |
| [#6867](https://github.com/batfish/batfish/issues/6867) | 2021 | Already Addressed | N/A | N/A | ✅ Already Addressed | HP/3Com Comware5 (HP_COMWARE5) and ProCurve (HP_PROCURVE) are already built-in platforms with baseline codecs in hier_config v4. |
| [#6015](https://github.com/batfish/batfish/issues/6015) | 2020 | Already Addressed | N/A | N/A | ✅ Already Addressed | Both Fortinet FortiOS (deep codec) and Huawei VRP (baseline codec) are already built-in platforms in hier_config v4. |
| [#3559](https://github.com/batfish/batfish/issues/3559) | 2019 | Already Addressed | N/A | N/A | ✅ Already Addressed | Already addressed: `hier_config` v4 ships a deep FortiOS codec with firewall policies, zones, VIP/IPPool NAT, FQDN/ISDB, and webfilter support. |
| [#417](https://github.com/batfish/batfish/issues/417) | 2017 | Not Relevant | N/A | N/A | — N/A | Legacy EOL Juniper NetScreen (ScreenOS) firewall support; obsolete hardware outside `hier_config`'s modern platform scope. |

### 4.8 Verification, Questions & Symbolic Engine (14)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#10108](https://github.com/batfish/batfish/issues/10108) | 2026 | Direct | P1 | Medium | ✅ Addressed | Ensure symbolic Minesweeper route-policy analysis handles `AutoAs` (local/remote peer AS placeholders) without failing on NX-OS EVPN/BGP policies. |
| [#8904](https://github.com/batfish/batfish/issues/8904) | 2023 | Direct | P1 | Medium | ✅ Addressed | Ensure bidirectional reachability properly transforms forward TCP SYN flows into reverse SYN-ACK/ACK return flows when evaluating `established` ACLs. |
| [#8853](https://github.com/batfish/batfish/issues/8853) | 2023 | Direct | P1 | Medium | ✅ Addressed | Model per-vendor semantics for read-modify-write BGP attributes (e.g., additive communities referencing original vs mutated values) in Minesweeper. |
| [#8173](https://github.com/batfish/batfish/issues/8173) | 2022 | Direct | P1 | Medium | ✅ Addressed | Support as-path-prepend actions in symbolic BGP route-policy search and verification (Minesweeper). |
| [#8172](https://github.com/batfish/batfish/issues/8172) | 2022 | Direct | P1 | Medium | ✅ Addressed | Support relative integer arithmetic updates (local-preference subtract/add) in symbolic BGP route-policy analysis. |
| [#5233](https://github.com/batfish/batfish/issues/5233) | 2019 | Direct | P1 | Medium | ✅ Addressed | Verify and support `required_transit_nodes` path constraints in symbolic BDD reachability analysis without skipping instrumentation. |
| [#5147](https://github.com/batfish/batfish/issues/5147) | 2019 | Direct | P1 | Medium | ✅ Addressed | Provide a destination-focused reachability assurance check verifying that only explicitly allowed flows can reach a protected zone/subnet. |
| [#8926](https://github.com/batfish/batfish/issues/8926) | 2024 | Direct | P2 | High | ✅ Addressed | Track F5 BIG-IP trunk definitions and references accurately in the unused/undefined structure hygiene analyzer. |
| [#8653](https://github.com/batfish/batfish/issues/8653) | 2023 | Direct | P2 | High | ✅ Addressed | Recognize Cisco Catalyst system-predefined CoPP ACLs so `undefined_references` does not emit false positives when they are referenced. |
| [#7884](https://github.com/batfish/batfish/issues/7884) | 2022 | Direct | P2 | High | ✅ Addressed | Report skipped ACL/filter steps distinctly (not as PERMITTED) in traceroute output when ignore_filters is enabled. |
| [#5829](https://github.com/batfish/batfish/issues/5829) | 2020 | Direct | P2 | High | ✅ Addressed | Expose an interface type column (physical, LAG, virtual/loopback/SVI) in interface properties question output. |
| [#2292](https://github.com/batfish/batfish/issues/2292) | 2018 | Direct | P2 | High | ✅ Addressed | When traceroute omits `src_ip`, select the egress interface IP of the matching route (or loopback) rather than arbitrary non-loopback IPs. |
| [#5053](https://github.com/batfish/batfish/issues/5053) | 2019 | Partial | P2 | High | ✅ Addressed | Emit clear, actionable diagnostics in `test_filters` when port constraints are given without narrowing IP protocol to TCP or UDP. |
| [#8981](https://github.com/batfish/batfish/issues/8981) | 2024 | Not Relevant | N/A | N/A | — N/A | Not relevant: user-specific Batfish snapshot troubleshooting thread without a generalizable protocol or engine specification bug. |

### 4.9 Scale, Performance & Core Architecture (6)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#8764](https://github.com/batfish/batfish/issues/8764) | 2023 | Direct | P1 | Medium | ✅ Addressed | Avoid O(Z^2) zone-pair explosion in stateful firewall zone modeling so configs with hundreds or thousands of zones scale efficiently. |
| [#7511](https://github.com/batfish/batfish/issues/7511) | 2021 | Direct | P2 | High | ✅ Addressed | Add early short-circuiting when applying ordered preference constraints during symbolic BDD representative packet selection. |
| [#4128](https://github.com/batfish/batfish/issues/4128) | 2019 | Direct | P2 | High | ✅ Addressed | Record interface parent-child dependencies even when parent is omitted (e.g. `Port-Channel1.1` without `Port-Channel1`) and flag or synthesize parent. |
| [#5586](https://github.com/batfish/batfish/issues/5586) | 2020 | Partial | P2 | High | ✅ Addressed | Allow configuring a tie-break/determinism seed to test whether BGP/control-plane convergence is sensitive to non-deterministic ordering. |
| [#3543](https://github.com/batfish/batfish/issues/3543) | 2019 | Partial | P2 | Medium | ✅ Addressed | Use a fast coarse-grained reachability check (accepted vs not) during control-plane session/tunnel convergence instead of full traceroute. |
| [#1810](https://github.com/batfish/batfish/issues/1810) | 2018 | Partial | P2 | Medium | ✅ Addressed | Ensure dataplane logic (aggregate route suppression, default admin distances) is driven by explicit IR fields rather than platform enum checks. |

### 4.10 Batfish-Specific Tooling & Infra (23)

| Issue | Year | Relevance | Priority | Ease | Status | Summary |
| :--- | :---: | :--- | :---: | :---: | :--- | :--- |
| [#8703](https://github.com/batfish/batfish/issues/8703) | 2023 | Not Relevant | N/A | N/A | — N/A | Not relevant: bug specific to Batfish's Check Point management snapshot folder path lookup. |
| [#8601](https://github.com/batfish/batfish/issues/8601) | 2022 | Not Relevant | N/A | N/A | — N/A | Not relevant: internal Batfish Java class-hierarchy discrepancy between Cisco and Junos community-list representations. |
| [#8547](https://github.com/batfish/batfish/issues/8547) | 2022 | Not Relevant | N/A | N/A | — N/A | Not relevant: Java `jettison` XML/JSON library CVE specific to Batfish's JVM dependency tree. |
| [#8216](https://github.com/batfish/batfish/issues/8216) | 2022 | Not Relevant | N/A | N/A | — N/A | Batfish Java coordinator/workservice CLI flag crash; irrelevant to hier_config's embedded Rust library architecture. |
| [#7515](https://github.com/batfish/batfish/issues/7515) | 2021 | Not Relevant | N/A | N/A | — N/A | Batfish server S3 backend storage for EKS deployments; irrelevant to hier_config's stateless in-memory library design. |
| [#7274](https://github.com/batfish/batfish/issues/7274) | 2021 | Not Relevant | N/A | N/A | — N/A | Batfish work-queue/coordinator error when parsing fails on an NX-OS snapshot; specific to Batfish's client-server architecture. |
| [#6929](https://github.com/batfish/batfish/issues/6929) | 2021 | Not Relevant | N/A | N/A | — N/A | User-specific lab troubleshooting issue with Batfish host JSON files and an unarchived zip attachment; no actionable general specification. |
| [#6928](https://github.com/batfish/batfish/issues/6928) | 2021 | Not Relevant | N/A | N/A | — N/A | Support question about Batfish's hosts/*.json and iptables-save format for Windows hosts; Batfish-specific snapshot format Q&A. |
| [#6327](https://github.com/batfish/batfish/issues/6327) | 2020 | Not Relevant | N/A | N/A | — N/A | Batfish snapshot loader crash when renaming duplicate hostnames from RANCID backup filenames; specific to Batfish's filename normalization logic. |
| [#5679](https://github.com/batfish/batfish/issues/5679) | 2020 | Not Relevant | N/A | N/A | — N/A | Batfish ANTLR4 grammar refactoring to reduce adaptive prediction in Cumulus FRR; hier_config uses native Rust parsers without ANTLR. |
| [#4290](https://github.com/batfish/batfish/issues/4290) | 2019 | Not Relevant | N/A | N/A | — N/A | Batfish user documentation request for its external BGP announcements JSON format; specific to Batfish snapshot conventions. |
| [#4127](https://github.com/batfish/batfish/issues/4127) | 2019 | Not Relevant | N/A | N/A | — N/A | Internal Batfish Java refactoring to deduplicate `removeSourceConstraint`/`removeLastHopConstraint` calls in `BDDReachabilityAnalysis`. |
| [#3829](https://github.com/batfish/batfish/issues/3829) | 2019 | Not Relevant | N/A | N/A | — N/A | Request for an example L2 switch snapshot in Batfish's tutorial repository; not applicable to `hier_config`. |
| [#2633](https://github.com/batfish/batfish/issues/2633) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish Java question-table schema enhancement for nested row objects; specific to Batfish's table serialization framework. |
| [#2289](https://github.com/batfish/batfish/issues/2289) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish Java launcher scripts ignoring `JAVA_HOME`; `hier_config` is Rust/Python with no JVM runtime. |
| [#1671](https://github.com/batfish/batfish/issues/1671) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish Java codebase cleanup removing `ComparableStructure<KeyT>` `equals`/`hashCode` inheritance; Rust structs derive `PartialEq`/`Hash` explicitly. |
| [#1234](https://github.com/batfish/batfish/issues/1234) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish Java `HeaderSpace` internal API refactoring to distinguish unconstrained vs `UniverseIpSpace`; Rust uses `Option<IpSet>`. |
| [#1233](https://github.com/batfish/batfish/issues/1233) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish Java cleanup removing legacy `notDstIps`/`notSrcIps` fields from `HeaderSpace` after `IpSpace` negation was added. |
| [#1196](https://github.com/batfish/batfish/issues/1196) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish Java internal migration cleanup removing `HeaderSpaceConverter` after transitioning to `AclLineMatchExpr`. |
| [#1094](https://github.com/batfish/batfish/issues/1094) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish Java Jackson JSON serialization configuration cleanup; `hier_config` uses Rust `serde` with explicit struct fields. |
| [#1062](https://github.com/batfish/batfish/issues/1062) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish Java mutability cleanup on `HeaderSpace`; `hier_config` uses immutable Rust structs and frozen Pydantic models by default. |
| [#997](https://github.com/batfish/batfish/issues/997) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish server upload `UnzipUtility` zip-bomb guard; `hier_config` is a local library without a snapshot-upload HTTP service. |
| [#952](https://github.com/batfish/batfish/issues/952) | 2018 | Not Relevant | N/A | N/A | — N/A | Batfish coordinator/worker distributed service logging bug; `hier_config` runs in-process without a coordinator/worker daemon. |
