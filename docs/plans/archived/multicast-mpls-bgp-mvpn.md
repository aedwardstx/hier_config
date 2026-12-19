# Rich IP, MPLS & BGP Multicast (`PIM`, `NG-MVPN`, `mLDP`, `P2MP-TE`, `Tree-SID`, `BIER`, `EVPN SMET`) — Planning Doc

## Status

- **State:** Implemented
- **Owner:** Network Automation / `hier_config` maintainers
- **Last updated:** 2026-12-18
- **Workflow:** proactive
- **Jira:** skipped (design & architecture plan; link issue on execution kickoff)
- **Related:** `crates/hier_config_ir/src/mpls.rs`, `crates/hier_config_dataplane/src/vpn_route.rs`, `crates/hier_config_dataplane/src/mpls/`, `crates/hier_config_dataplane/src/evpn.rs`, [Commercial Twin Parity & Gaps](../../experimental/roadmap/forward-parity-and-enterprise-gaps.md)

On ship, route durable architecture and user guides into `docs/experimental/architecture/` and `docs/experimental/network-analysis.md`, then archive this plan to `docs/plans/archived/`.

## Problem Statement

`hier_config` models unicast routing (`OSPF`, `IS-IS`, `BGP`, `EIGRP`, `RIP`), `MPLS` (`LDP`, `RSVP-TE`, `SR-MPLS`, `CSPF`, `Flex-Algo`, `TI-LFA`), `SRv6 uSID`, `MP-BGP L3VPN`, and `EVPN/VXLAN` with high fidelity—yet has **zero multicast control-plane or `1-to-N` replication-tree modeling**. Across enterprise trading fabrics, broadcast/media cores, federal/defense networks, industrial OT, and service-provider MPLS backbones, multicast outages represent some of the hardest-to-diagnose failures in networking:

1. **Inverted Forwarding Semantics (`RPF`):** Unicast forwards based on *where a packet is going*; multicast forwards based on *where a packet came from* (`Reverse Path Forwarding` against Unicast RIB, `MBGP SAFI 2`, Static Mroutes, or MPLS `rpf-vector`s). Any asymmetry between unicast routing, firewall state, and PIM-enabled interfaces silently drops traffic (`RPF Failure`).
2. **Complex Multi-Layer Overlay Coupling (`BGP NG-MVPN` + `MPLS P2MP` / `BIER` / `EVPN`):** Modern cores do not run customer PIM in the provider core (`P` routers). Instead, customer `(C-S, C-G)` / `(C-*, C-G)` trees are signaled via **BGP Next-Generation MVPN (`RFC 6513` / `RFC 6514` Route Types 1–7, `SAFI 5`)** and mapped onto provider **PMSI tunnels**—Ingress Replication (`IR`), **mLDP (`RFC 6388` / `RFC 6512`)**, **RSVP-TE P2MP (`RFC 4875`)**, **SR Tree-SID (`RFC 9524`)**, **BIER (`RFC 8279` / `RFC 8556`)**, or legacy **Draft-Rosen GRE MDTs**—while data-center fabrics prune VXLAN BUM flooding via **EVPN Type-6 `SMET` (`RFC 9251`)** and **OISM (`RFC 9572`)**.
3. **High-Value Competitive Differentiator:** Upstream open-source Batfish does **not** simulate multicast dataplanes or NG-MVPN/MPLS P2MP trees, whereas commercial digital twins (e.g., Forward Networks) highlight multicast path and RPF verification as a premier enterprise capability.

All additions must keep `crates/hier_config_core` completely untouched (`git diff --exit-code crates/hier_config_core`), preserve `scale_regression::compact_ir_and_dataplane_struct_size_budgets` (`0 B` added to `NeutralInterface` or `PackedBgpEntry`), incur zero overhead on unicast-only snapshots and `LoweringMode::ForwardingOnly` queries, and verify both eager `NetworkSnapshot` and demand-driven `LazySnapshot` parity.

## Goals & Non-Goals

- **Goals:**
  - **Complete Native IPv4 & IPv6 Multicast Control Plane:** Model `IGMPv1/v2/v3` (`RFC 3376`), `MLDv1/v2` (`RFC 3810`), L2 `IGMP/MLD Snooping` + querier/mrouter ports, `PIM-SM` (`(*,G)` RPT, PIM Register encap/decap, `(S,G)` SPT switchover), `PIM-SSM`, `PIM-Bidir` (DF election), `PIM-DM`, Static/`Auto-RP`/`BSR` (`RFC 5059`)/`Embedded-RP` (`RFC 3956`)/`Anycast-RP` (`RFC 4610`), **MSDP (`RFC 3618`)** SA propagation & peer-RPF, **MBGP (`AFI 1/2, SAFI 2`)**, Static Mroutes, and multicast boundary/scope ACLs.
  - **First-Class BGP Multicast (`NG-MVPN` & `EVPN Multicast`):** Converge **RFC 6513 / RFC 6514 BGP `SAFI 5` (`mvpn`) Route Types 1–7**, Single Forwarder / Upstream Multicast Hop (`UMH`) election, `VRF Route-Import` & `Source-AS` extended communities, `RPT-SPT` vs. `SPT-Only` modes, automatic **`I-PMSI -> S-PMSI` switchover** policies, legacy **Draft-Rosen GRE Default/Data-MDT**, and **EVPN Type-6 (`SMET`), Type-7/8 (IGMP Join/Leave Synch), & OISM (`RFC 9251` / `RFC 9572`)**.
  - **Full MPLS Multicast Replication Dataplane (`MLFIB` & `BIFT`):** Support `1-to-N` MPLS label replication across **mLDP (`RFC 6388` P2MP/MP2MP + `RFC 6512` recursive BGP opaque FECs)**, **RSVP-TE P2MP (`RFC 4875` CSPF sub-LSP trees + `RFC 4090` / `TI-LFA` branch protection)**, **SR-MPLS / SRv6 Tree-SID (`RFC 9524`)**, Ingress Replication (`IR`), and stateless **BIER (`RFC 8279` / `RFC 8556` `256`-bit `BIFT` bitmask forwarding)**.
  - **Multi-Vendor Bidirectional Codecs:** Lower and losslessly emit multicast + MVPN + MPLS P2MP configurations across **Cisco IOS/IOS-XE**, **Cisco IOS-XR**, **Cisco NX-OS**, **Arista EOS**, **Juniper Junos**, **Nokia SR-OS & SR Linux**, and **FRR** (plus baseline PIM/IGMP support across remaining built-in `Platform` codecs).
  - **Deterministic `ReplicationDag` Verification & Questions:** Expose `trace_multicast()` (`1-to-N` directed replication tree/DAG with per-hop RPF, MPLS/BIER/VXLAN stack transitions, pruned branches, and receiver dispositions) plus 5 first-class verification questions across Rust, PyO3, Python, and `schema_version: 1` declarative JSON scenarios.
- **Non-Goals:**
  - Modifying `crates/hier_config_core`.
  - Packet-by-packet discrete-event timer simulation (e.g., millisecond join/prune expiry jitter); `hier_config` computes exact steady-state fixed points for both **Pre-Switchover (`RPT` / `I-PMSI`)** and **Post-Switchover (`SPT` / `S-PMSI`)** trees so operators can verify both forwarding phases deterministically!
  - Pragmatic General Multicast (`PGM`) or reliable transport-layer retransmission state machines.

## Empirical Corpus & Engine Baseline

An audit of the workspace (`1,161` files across `testdata/`, `tests/`, `examples/`, `.cache/`) and shipped Rust crates shows strong reusable infrastructure paired with a clean-slate corpus need for multicast fixtures:

| Layer | Existing Reusable Foundation in `hier_config` | Gap to Close |
|---|---|---|
| **MPLS Unicast & TE** | `crates/hier_config_ir/src/mpls.rs` (`LabelBlock`, `SRGB`/`SRLB`, `TeMetricType`) & `crates/hier_config_dataplane/src/mpls/{lfib,ldp,cspf,flex_algo,sr_mpls,ti_lfa}.rs` | Add `1-to-N` `Mlfib` replication entries, receiver-driven `mLDP` P2MP/MP2MP tree builder, multi-leaf `P2MP CSPF` Steiner/SPT builder, `Tree-SID`, and `BIER BIFT`. |
| **MP-BGP & VPN Primitives** | `crates/hier_config_dataplane/src/vpn_route.rs` (`8 B` `RouteDistinguisher`, `8 B` `RouteTarget`, `16 B` `PackedVpnBgpEntry`, `RouteArena`) | Add `SAFI 2` (`MbgpRib`) RPF table and `SAFI 5` (`MvpnRib`) Types 1–7 NLRI + `PmsiTunnelAttribute` fixed-point convergence. |
| **EVPN / VXLAN** | `crates/hier_config_ir/src/evpn.rs` (`VxlanVniConfig`, `EvpnType3Route` IMET BUM flood lists) & `crates/hier_config_dataplane/src/evpn.rs` | Extend with `EvpnType6SmetRoute` (`(S,G)`/`(*,G)` selective VTEP lists), `Type-7/8` ES synch, and `OISM` L3/L2 VNI multicast stitching. |
| **Config Corpus** | `62` BGP VPN/EVPN files, `5` MPLS SR/LDP/RSVP scenarios, `9` incidental multicast mentions (`0` full PIM/MVPN scenarios) | Author multi-vendor golden scenarios (`testdata/scenarios/native/multicast_*.json`) grounded in `RFC` specs and validated against Containerlab (`FRR pimd`, `cEOS`, `SR Linux`). |

## Options Considered

### Option A — Integrated Arena-Backed `MulticastEngine` Composing Directly onto `Dataplane`, `RouteArena`, `MplsEngine` & `EvpnEngine`

- **Sketch:** Store all device-level multicast config behind a single `pub multicast: Option<Box<MulticastConfig>>` (`8 B` when `None`) on `NeutralConfig`. Converge `SAFI 2` (`MBGP`), `RP`/`BSR`/`MSDP`, `SAFI 5` (`NG-MVPN` Types 1–7), and `MPLS P2MP` (`mLDP`, `RSVP-TE P2MP`, `Tree-SID`, `BIER`) inside `hier_config_dataplane` right after unicast RIB/LFIB convergence, producing compact `Mrib`, `Mfib`, `Mlfib`, and `BierBift` tables queried by `TracerouteEngine::trace_multicast` and ROBDD group/source header-space filters.
- **Pros/cons:** Zero memory overhead on unicast snapshots; exact RPF coupling with converged unicast `Loc-RIB`, `MBGP`, `CSPF`, `TI-LFA`, and `EVPN`; unified ACL/firewall/NAT/TTL pipeline per hop.
- **Cost/risk:** Medium-large implementation scope across 4 crates, mitigated by clean 4-milestone phasing.

### Option B — Standalone External Crate (`hier_config_multicast`) Running Post-Hoc Over Public Question Outputs

- **Sketch:** Keep `hier_config_dataplane` untouched and build multicast trees outside `Dataplane` by scraping `RoutesQuestion` and `MplsLfibQuestion` answer tables.
- **Pros/cons:** Avoids touching `hier_config_dataplane`, **but** breaks fixed-point coupling (e.g., BGP `VRF Route-Import` extended communities carried on unicast `VPNv4`/`VPNv6` routes are required to target NG-MVPN Type-6/7 C-multicast joins; `mLDP` recursive opaque FECs `RFC 6512` resolve through BGP next-hops; ACL/firewall ROBDD arenas live inside `hier_config_dataplane`), causing massive serialization overhead and architectural duplication.
- **Cost/risk:** High maintenance and severe performance/fidelity penalties.

### Option C — Native PIM-Only Without BGP NG-MVPN or MPLS P2MP/BIER

- **Sketch:** Model only campus/enterprise `PIM-SM`/`SSM` and `IGMP` over native L3 links, treating MPLS L3VPNs as opaque clouds.
- **Pros/cons:** Smaller scope, **but** fails directly on the core requirement (rich multicast *with MPLS and BGP*) and leaves service-provider / financial / multi-VRF WAN cores unverifiable.

### Recommendation

Adopt **Option A**. BGP NG-MVPN (`RFC 6513`/`6514`) and MPLS multicast (`mLDP`, `P2MP-TE`, `BIER`) are intrinsically coupled to `VPNv4`/`VPNv6` route targets, BGP next-hop recursion, IGP TED/CSPF, and MPLS label blocks already resident in `hier_config_dataplane`.

## Proposed Solution

### 1. Zero-Overhead Vendor-Neutral IR (`crates/hier_config_ir/src/multicast.rs`)

Add `pub multicast: Option<Box<MulticastConfig>>` (`8 B` on `NeutralConfig`; `0 B` added to `NeutralInterface` by storing per-interface PIM/IGMP/BIER settings in `BTreeMap<String, InterfaceMulticastConfig>` inside `MulticastConfig`):

1. **Per-VRF Native Multicast (`VrfMulticastConfig`):**
   - `enabled: bool`, `ipv6_enabled: bool`, `rpf_lookup_mode: RpfLookupMode` (`UnicastOnly`, `MbgpFirst`, `StaticMrouteFirst`, `LongestPrefixAcrossAll`), `multipath_mode: MulticastEcmpMode` (`Disabled`, `SourceHash`, `SourceGroupHash`), `spt_switchover: SptThreshold` (`Immediate` / `InfinityAcl(String)` / `RateKbps(u64)`).
   - `ssm_ranges_v4: Vec<Ipv4Prefix>` (default `232.0.0.0/8` when SSM enabled), `ssm_ranges_v6: Vec<Ipv6Prefix>`, `ssm_policy_acl: Option<String>`.
   - `static_mroutes: Vec<StaticMroute>` (`source_prefix: IpPrefix`, `rpf_neighbor: Option<IpAddr>`, `rpf_iface: Option<String>`, `admin_distance: u8`).
   - `rp_config: RpDiscoveryConfig`:
     - `static_rps: Vec<StaticRpEntry>` (`rp_addr: IpAddr`, `group_acl: Option<String>`, `group_prefixes: Vec<IpPrefix>`, `bidir: bool`, `override_dynamic: bool`).
     - `bsr_candidate: Option<BsrCandidate>` (`source_iface`, `hash_mask_len: u8`, `priority: u8`), `rp_candidates: Vec<RpCandidate>` (`source_iface`, `group_prefixes`, `priority: u8`, `bidir: bool`).
     - `auto_rp_candidates: Vec<RpCandidate>`, `auto_rp_mapping_agent: Option<String>`, `auto_rp_listener: bool`.
     - `embedded_rp_v6: bool` (`RFC 3956` deterministic RP extraction from IPv6 group address!).
     - `anycast_rp_peers: BTreeMap<IpAddr, BTreeSet<IpAddr>>` (`RFC 4610` PIM Anycast-RP peer-set).
   - `msdp: Option<MsdpVrfConfig>` (`originator_id: Option<String>`, `peers: Vec<MsdpPeer>` with `peer_ip`, `connect_source`, `mesh_group`, `sa_filter_in`, `sa_filter_out`, `default_peer: bool`, `password: Option<SecretValue>`).
2. **Per-Interface & L2 Snooping (`InterfaceMulticastConfig` & `IgmpSnoopingVlanConfig`):**
   - `pim_mode: Option<PimMode>` (`Sparse`, `SparseDense`, `Dense`, `SsmOnly`, `Bidir`, `Passive`), `dr_priority: u32` (default `1`), `hello_interval_secs: u16`, `bfd_enabled: bool`, `boundary_acl: Option<String>`, `ttl_threshold: u8`.
   - `igmp_version: Option<u8>` (`1 | 2 | 3`), `mld_version: Option<u8>` (`1 | 2`), `static_joins: Vec<MulticastGroupJoin>` (`group: IpAddr`, `source: Option<IpAddr>`), `igmp_join_groups: Vec<MulticastGroupJoin>`, `ssm_maps: Vec<IgmpSsmMap>` (`group_acl`, `source_ip`).
   - `igmp_snooping_vlans: BTreeMap<u16, IgmpSnoopingVlanConfig>` (`enabled: bool`, `querier_enabled: bool`, `querier_ip: Option<Ipv4Addr>`, `static_mrouter_ifaces: BTreeSet<String>`, `immediate_leave: bool`, `flood_unknown_multicast: bool`).
3. **BGP MVPN & Draft-Rosen (`MvpnVrfConfig`):**
   - `mode: MvpnSignalingMode` (`DraftRosenGre`, `BgpNgMvpnRfc6514`, `BgpNgMvpnSptOnly`), `umh_selection: UmhSelection` (`HighestPeIp`, `HashSourceGroup`, `BgpSingleForwarder`).
   - `auto_discovery_only: bool`, `rpt_spt_mode: bool`, `vrf_import_rt_override: Option<String>`.
   - `default_mdt_or_ipmsi: Option<PmsiTunnelSpec>`, `data_mdt_or_spmsi: Vec<SPmsiPolicySpec>`:
     - `PmsiTunnelSpec` variants:
       - `GreDefaultMdt { group: IpAddr }` (Draft-Rosen)
       - `PimSsmProvider { group_pool: IpPrefix }`
       - `IngressReplication { label_mode: IrLabelMode }`
       - `MldpP2mp { in_band_signaling: bool, recursive_fec: bool }`
       - `RsvpTeP2mp { template_name: String }`
       - `SrTreeSid { tree_id: u32 }`
       - `Bier { sub_domain_id: u8, bsl: BitStringLength }`
     - `SPmsiPolicySpec`: `name`, `c_source_prefix: Option<IpPrefix>`, `c_group_prefix: Option<IpPrefix>`, `acl_match: Option<String>`, `threshold_kbps: Option<u64>`, `tunnel: PmsiTunnelSpec`, `max_tunnels: Option<u32>`.
4. **MPLS Multicast & BIER Underlay (`MplsMulticastConfig`):**
   - `mldp_enabled: bool`, `mldp_in_band: bool`, `mldp_recursive_fec: bool`, `mldp_mofrr: bool` (`RFC 7431` Multicast-only Fast Reroute live-live stream selection!).
   - `rsvp_p2mp_tunnels: Vec<RsvpP2mpTunnel>` (`name`, `tunnel_id: u16`, `source: Option<IpAddr>`, `leaves: Vec<Ipv4Addr>`, `metric_type: TeMetricType`, `affinity_include: u32`, `affinity_exclude: u32`, `fast_reroute_link_node: bool`).
   - `sr_p2mp_policies: Vec<SrTreePolicy>` (`tree_id: u32`, `root: IpAddr`, `leaves: BTreeSet<IpAddr>`, `replication_segments: BTreeMap<String, SrReplicationNode>`).
   - `bier_domains: BTreeMap<u8, BierSubDomainConfig>` (`sub_domain_id: u8`, `bfr_id: u16`, `bfr_prefix: IpPrefix`, `bsl: BitStringLength`, `encap: BierEncap::{Mpls { label_block: LabelBlock }, Ipv6}`, `underlay_igp: BierUnderlay::{Isis, Ospf, Bgp}`).
5. **EVPN Multicast (`EvpnMulticastConfig`):**
   - `igmp_snooping_proxy: bool`, `mld_snooping_proxy: bool`, `smet_enabled: bool` (`RFC 9251` Type-6), `oism_enabled: bool` (`RFC 9572` Supplemental Bridge Domain `SBD` VNI), `underlay_tunnel: Option<PmsiTunnelSpec>`.

### 2. Control-Plane Convergence Pipeline (`crates/hier_config_dataplane/src/multicast/`)

Executed deterministically after unicast IGP/BGP/MPLS/EVPN convergence (and **completely skipped** when no device in the hydrated scope has `multicast.is_some()`):

1. **Step 1 — `SAFI 2` (`MbgpRib`) Convergence:** Converge `address-family ipv4/ipv6 multicast` BGP sessions in `RouteArena` using existing BGP route policies (`route-map` / `route-policy`) so RPF lookups in `MbgpFirst` or `LongestPrefix` modes honour dedicated multicast BGP topologies.
2. **Step 2 — RP Discovery & `MSDP` Fixed-Point:**
   - Per `(VRF, PIM domain)`, resolve group-to-RP mappings in strict precedence: `Embedded-RP (v6)` / `Static RP (override)` > `BSR (RFC 5059 deterministic hash)` / `Auto-RP Mapping Agent` > `Static RP (fallback)`.
   - Converge **Anycast-RP (`RFC 4610`)** + **MSDP (`RFC 3618`)** `Source-Active (SA)` state across peers with strict MSDP Peer-RPF validation (`RFC 3618 §10.1.2`) and `sa-filter` ACL evaluation.
3. **Step 3 — BGP `NG-MVPN` (`SAFI 5`, `RFC 6513`/`6514`) Convergence (`mvpn.rs`):**
   - Auto-attach `VRF Route-Import` (`<PE_loopback>:<local_vrf_id>`) and `Source-AS` extended communities onto `VPNv4`/`VPNv6` customer source routes exported by MVPN-enabled VRFs.
   - Originate **Type-1 (Intra-AS I-PMSI A-D)** and **Type-2 (Inter-AS I-PMSI A-D)** routes per `(PE, VRF)` carrying configured `I-PMSI` `PmsiTunnelAttribute`.
   - For every receiver `(PE_rx, VRF, (C-*, C-G) | (C-S, C-G))`:
     - Resolve **Upstream Multicast Hop (`UMH`)** from imported `VPNv4`/`VPNv6` routes toward `C-RP` (for `(*,G)`) or `C-S` (for `(S,G)`) using configured `UmhSelection` (`SingleForwarder` / `HighestPeIp` / `C-Multicast Hash`).
     - Originate **Type-6 (Shared Tree Join)** or **Type-7 (Source Tree Join)** targeted via `RouteTarget = VRF Route-Import` of the selected `UMH` PE!
     - In `RPT-SPT` mode, originate **Type-5 (Source-Active A-D)** from source PE when active `(C-S, C-G)` sources exist, triggering receiver PEs to originate Type-7 `(C-S, C-G)` joins and prune off the shared tree.
     - Evaluate `SPmsiPolicySpec` rules on ingress PEs: emit **Type-3 (S-PMSI A-D)** (`+ Leaf-Info-Required` when RSVP-TE P2MP or IR) and collect **Type-4 (Leaf A-D)** responses from interested egress PEs to bind selective high-rate provider tunnels!
4. **Step 4 — MPLS Multicast Underlay (`MLFIB` & `BIER BIFT`) Construction (`mpls/multicast.rs`):**
   - **mLDP (`RFC 6388` / `RFC 6512`):** For each `mLDP` P2MP/MP2MP FEC `(root_ip, opaque_vpn_id)`, each leaf PE walks hop-by-hop RPF toward `root_ip` (resolving BGP next-hops via `RFC 6512` recursive opaque values across inter-area/inter-AS ABRs/ASBRs), installing downstream-allocated labels into each transit LSR's `Mlfib` (`1 in_label -> N (out_iface, out_label, next_hop)` branches) plus optional `MoFRR` (`RFC 7431`) primary/backup upstream accept interfaces.
   - **RSVP-TE P2MP (`RFC 4875`):** Compute constrained P2MP sub-LSP trees from headend to all `Type-4` / configured leaf PEs via `mpls::cspf`, merging common upstream links into single `Mlfib` branch nodes so packets never duplicate on shared core links, and attach `TI-LFA` / `RFC 4090` bypass paths per branch.
   - **SR Tree-SID (`RFC 9524`):** Install static/controller Replication-SID entries into `Mlfib` (SR-MPLS) or `Srv6LocalSidTable` (`End.Replicate` uSID behavior).
   - **BIER (`RFC 8279`):** For each `(sub_domain, bsl)` and `set_identifier`, walk the underlay IGP (`IS-IS` / `OSPF`) SPT from every `BFR` to every `BFER`'s `bfr_id`, populating `BierBiftEntry { nbr_node, out_iface, out_bift_label, f_bm: [u64; 4] }`!
5. **Step 5 — Customer `MRIB` / `MFIB` & `EVPN SMET` Synthesis:**
   - Compute per-device, per-VRF `(*,G)` and `(S,G)` `MfibEntry { iif: IncomingSource, oifs: SmallVec<[OutgoingTarget; 4]> }` combining L2 `IGMP/MLD Snooping` pruned ports, local `IGMPv3`/`MLDv2` joins, downstream `PIM` joins, `MVPN` PMSI tunnel endpoints, and `EVPN Type-6 SMET` selective VTEP lists.

### 3. Visual Architecture Overview

```mermaid
flowchart TD
    subgraph CLI["Multi-Vendor Configs (IOS/XE, XR, NX-OS, EOS, Junos, SR-OS/SRL, FRR)"]
        C_PIM["Native IPv4/IPv6 PIM-SM/SSM/Bidir\nIGMPv3 / MLDv2 / Snooping / MSDP"]
        C_MVPN["BGP SAFI 2 (MBGP) & SAFI 5 (NG-MVPN)\nTypes 1-7 + Draft-Rosen + EVPN SMET"]
        C_MPLS["MPLS Multicast Underlay\nmLDP | RSVP-TE P2MP | SR Tree-SID | BIER"]
    end

    CLI -->|"multicast_codecs.rs"| IR["Option&lt;Box&lt;MulticastConfig&gt;&gt;\n(8 B on NeutralConfig, 0 B on NeutralInterface)"]

    IR --> S1["1. SAFI 2 MBGP + Unicast RIB + Static Mroute\nMulti-Table RPF Resolver"]
    S1 --> S2["2. RP Discovery (Static / BSR / Auto-RP / Embedded-RP)\n+ Anycast-RP & MSDP SA Fixed-Point"]
    S2 --> S3["3. BGP NG-MVPN (RFC 6513/6514 Types 1-7)\nUMH Election + I-PMSI / S-PMSI Binding + EVPN SMET"]
    S3 --> S4["4. MPLS Underlay Builder\nMLFIB (1-to-N Labels) + P2MP CSPF + BIER BIFT ([u64; 4])"]
    S4 --> S5["5. Per-VRF MFIB (IIF + OIF Replication DAG)\nPre-Switchover (RPT) & Post-Switchover (SPT)"]

    S5 --> Q["Verification & Questions\ntrace_multicast() | RPF Audit | RP Consistency | MVPN PMSI | EVPN SMET"]
```

## Phased Implementation Plan

### Milestone A — Multicast IR, Multi-Vendor Native `PIM`/`IGMP`/`RP`/`MSDP` Codecs & Native `MFIB` Engine

- **Exit check:** `cargo test --locked -p hier_config_ir -p hier_config_codecs -p hier_config_dataplane && cargo clippy --locked --workspace --lib -- -D warnings`

#### Phase 1 — `MulticastConfig` IR & Struct Size Budget Preservation (M)

- **Scope:** Define `crates/hier_config_ir/src/multicast.rs` covering native IPv4/IPv6 `PIM`, `IGMP`/`MLD` + snooping, `RP`/`BSR`/`Auto-RP`/`Embedded-RP`/`Anycast-RP`, `MSDP` (`SecretValue` MD5), `NG-MVPN`, `mLDP`/`RSVP-TE P2MP`/`Tree-SID`/`BIER`, and `EVPN SMET`; attach `pub multicast: Option<Box<MulticastConfig>>` to `NeutralConfig`.
- **Target files:** `crates/hier_config_ir/src/multicast.rs`, `crates/hier_config_ir/src/schema.rs`, `crates/hier_config_ir/src/lib.rs`
- **Actions:** Implement immutable serde-friendly structs, `StructureRef` tracking for all RP/SSM/boundary/S-PMSI ACLs and VRFs, `SecretValue` redaction on MSDP keys, and unit tests confirming `scale_regression::compact_ir_and_dataplane_struct_size_budgets` stays green.
- **Acceptance criteria:** `cargo test --locked -p hier_config_ir` and `scale_regression` pass with `0` warnings.
- **Feature flag:** none
- **Risks & mitigations:** Bloating `NeutralConfig` or `NeutralInterface` — box the entire `MulticastConfig` (`+8 B` on `NeutralConfig`, `+0 B` on `NeutralInterface`).

#### Phase 2 — Multi-Vendor Native `PIM`, `IGMP`/`MLD`, `RP`/`BSR`/`MSDP` & `SAFI 2 MBGP` Codecs (L)

- **Scope:** Lower and losslessly emit native multicast + `MBGP` configurations across `CISCO_IOS`, `CISCO_XR`, `CISCO_NXOS`, `ARISTA_EOS`, `JUNIPER_JUNOS`, `NOKIA_SRL` + `SR-OS`, and `FRR` (plus baseline PIM/IGMP on remaining built-in `Platform` codecs).
- **Target files:** `crates/hier_config_codecs/src/multicast_codecs.rs`, `crates/hier_config_codecs/src/platforms/*.rs`, `crates/hier_config_codecs/src/{sros_and_legacy_codecs.rs,frr_cumulus_codecs.rs}`
- **Actions:** Parse/emit `ip multicast-routing`, `ip pim sparse-mode`/`ssm`/`bidir`, `ip pim rp-address`/`bsr-candidate`/`rp-candidate`/`send-rp-announce`, `ip msdp peer`, `ip mroute`, `ip igmp version`/`join-group`/`static-group`/`snooping`, `router bgp -> address-family ipv4/ipv6 multicast`, Junos `protocols pim`/`igmp`/`msdp`/`rib-groups`, XR `multicast-routing` + `router pim`/`igmp`/`mld`/`msdp`, EOS `router pim sparse-mode`, and SR-OS/SRL/FRR equivalents. Skip when `LoweringMode::ForwardingOnly` is requested unless multicast tables are queried.
- **Acceptance criteria:** Zero-residual lossless round-trip integration tests across built-in platforms in `crates/hier_config_codecs/tests/integration/multicast_roundtrip.rs`.
- **Feature flag:** none
- **Risks & mitigations:** Junos `rib-groups` RPF interaction — reuse existing `rib-groups` IR (`multi_vendor_nat_eigrp_rip_rib_groups` baseline) when resolving Junos RPF tables (`inet.2` / `inet.0`).

#### Phase 3 — Native `RPF`, `RP`/`BSR`/`MSDP` Convergence, `MFIB` & `trace_multicast()` Replication DAG (L)

- **Scope:** Build the native IPv4/IPv6 multicast control plane and `1-to-N` replication tree traceroute in `hier_config_dataplane`.
- **Target files:** `crates/hier_config_dataplane/src/multicast/{mod.rs,rpf.rs,rp_msdp.rs,mfib.rs,trace.rs}`, `crates/hier_config_dataplane/src/traceroute.rs`
- **Actions:** Implement `SAFI 2` `MbgpRib`, multi-table RPF resolution (`Unicast`, `MBGP`, `StaticMroute`), RFC 5059 BSR hash & Auto-RP election, Anycast-RP + MSDP SA propagation with peer-RPF, L2 IGMP/MLD snooping port pruning, `(*,G)` RPT + PIM Register tunnel (`DR -> RP`) + `(S,G)` SPT switchover `Mfib`, and `TracerouteEngine::trace_multicast(src, group, vrf, phase: Rpt | Spt)`.
- **Acceptance criteria:** Unit and integration tests covering RPF failures, PIM blackholes, Anycast-RP MSDP split-horizon/peer-RPF, SSM `232/8` source-specific joins, IPv6 Embedded-RP, and L2 IGMP snooping pruning.
- **Feature flag:** none
- **Risks & mitigations:** Multicast routing loops on misconfigured static mroutes — enforce per-branch visited `(node, vrf, iface, tunnel_layer)` cycle detection in `ReplicationDag` classifying loops explicitly as `MulticastDisposition::LoopDetected`.

### Milestone B — BGP Next-Generation MVPN (`RFC 6513`/`6514`), Draft-Rosen & `EVPN SMET`

- **Exit check:** `cargo test --locked -p hier_config_codecs -p hier_config_dataplane -- mvpn`

#### Phase 4 — BGP `NG-MVPN` (`SAFI 5`), Draft-Rosen `MDT` & `EVPN SMET`/`OISM` Codecs (M)

- **Scope:** Lower and emit `address-family ipv4/ipv6 mvpn`, VRF `mdt default` / `mdt data` / `mvpn` / `provider-tunnel` stanzas across Cisco IOS/XE, IOS-XR, NX-OS, Arista EOS, Juniper Junos (`protocols mvpn`, `provider-tunnel`), and Nokia SR-OS (`mvpn` / `inclusive` / `selective`).
- **Target files:** `crates/hier_config_codecs/src/multicast_codecs.rs`, `crates/hier_config_codecs/src/evpn_topo_codecs.rs`
- **Actions:** Parse/emit Draft-Rosen GRE `mdt default`/`mdt data`, BGP `mvpn` neighbor activation, `I-PMSI` and `S-PMSI` tunnel specifications (`ingress-replication`, `ldp`/`mldp`, `rsvp-te p2mp`, `sr-p2mp`, `bier`), `umh` selection knobs, `spt-only` vs. `rpt-spt`, and EVPN `igmp-snooping proxy` / `smet` / `oism`.
- **Acceptance criteria:** Multi-vendor MVPN & EVPN-SMET codec round-trip tests passing with zero residuals on supported platforms.
- **Feature flag:** none
- **Risks & mitigations:** Divergent vendor syntax between IOS-XR (`multicast-routing vrf X -> mdt ...`), Junos (`routing-instances X protocols mvpn`), and SR-OS (`vprn -> mvpn`) — normalize all three into `MvpnVrfConfig` with per-vendor golden round-trip fixtures.

#### Phase 5 — `MvpnRib` (`Route Types 1–7`), `UMH` Election, `S-PMSI` Switchover & `EVPN SMET` Engine (L)

- **Scope:** Implement full RFC 6513 / RFC 6514 BGP `SAFI 5` control-plane convergence and `EVPN` selective multicast pruning.
- **Target files:** `crates/hier_config_dataplane/src/multicast/mvpn.rs`, `crates/hier_config_dataplane/src/evpn.rs`
- **Actions:** Converge NG-MVPN Route Types 1–7 with `VRF Route-Import` and `Source-AS` extended-community targeting, Single-Forwarder/Highest-IP/Hash `UMH` election, inter-AS Type-2 segmented PMSI stitching, `I-PMSI -> S-PMSI` policy promotion (with Type-3/Type-4 Leaf A-D handshakes), Draft-Rosen GRE Default/Data-MDT encapsulation, and `EVPN Type-6 SMET` + `OISM` VXLAN/MPLS selective flood-list pruning.
- **Acceptance criteria:** Deterministic convergence tests proving `(CE-src -> PE-in -> P-core -> PE-out1, PE-out2 -> CE-rcv1, CE-rcv2)` replication across both `I-PMSI` and `S-PMSI` switchover, plus negative tests catching missing `VRF Route-Import`, asymmetric RTs, and `UMH` split-brain.
- **Feature flag:** none
- **Risks & mitigations:** Route-reflector path-hiding breaking Single Forwarder Election — preserve all candidate `VPNv4`/`VPNv6` paths (`Add-Path` / distinct-RD `PackedVpnTable` already retains per-RD entries in `vpn_route.rs`!).

### Milestone C — MPLS Multicast Transport (`mLDP`, `RSVP-TE P2MP`, `SR Tree-SID`, `BIER`)

- **Exit check:** `cargo test --locked -p hier_config_dataplane -- mpls_multicast`

#### Phase 6 — `MLFIB` `1-to-N` Replication, `mLDP` (`RFC 6388`/`6512`), `RSVP-TE P2MP` (`RFC 4875`) & `SR Tree-SID` (`RFC 9524`) (L)

- **Scope:** Build MPLS `1-to-N` label-switching replication and P2MP tree signaling/computation in `hier_config_dataplane::mpls`.
- **Target files:** `crates/hier_config_dataplane/src/mpls/multicast.rs`, `crates/hier_config_dataplane/src/mpls/mod.rs`
- **Actions:**
  1. Implement `Mlfib` (`in_label -> SmallVec<[MplsReplicationBranch; 4]>`) with per-branch `Swap(u32)` / `Pop` / `Push` label stack actions and `TI-LFA` / `RFC 4090` link/node protection backups.
  2. Implement `mLDP` (`P2MP` & `MP2MP`) receiver-driven tree builder with `RFC 6512` BGP next-hop recursive opaque FEC resolution and `RFC 7431` `MoFRR` dual-plane upstream selection.
  3. Extend `mpls::cspf` to compute `RSVP-TE P2MP` minimum-branching/shortest-path sub-LSP trees honoring bandwidth, `TeMetricType`, affinities, and `SRLG` exclusions.
  4. Implement `SR-MPLS` and `SRv6` (`End.Replicate`) `Tree-SID` (`RFC 9524`) replication segments.
- **Acceptance criteria:** End-to-end NG-MVPN-over-`mLDP`, NG-MVPN-over-`RSVP-TE P2MP`, and NG-MVPN-over-`SR Tree-SID` tests verifying zero duplicate packets on shared core links, exact label stacks per hop, and zero-loss failover under single core-link failure (`TI-LFA` / `MoFRR`).
- **Feature flag:** none
- **Risks & mitigations:** Label collision between unicast `LFIB` and multicast `MLFIB` — allocate dynamic `mLDP`/`P2MP` labels from the device's unified local dynamic label pool (`LabelBlock::default_dynamic()`).

#### Phase 7 — Stateless `BIER` (`RFC 8279` / `RFC 8556` MVPN-over-BIER) `256`-Bit `BIFT` Engine (M)

- **Scope:** Implement Bit Index Explicit Replication (`BIER`) underlay routing and bitmask packet replication.
- **Target files:** `crates/hier_config_dataplane/src/mpls/bier.rs`, `crates/hier_config_codecs/src/multicast_codecs.rs`
- **Actions:** Parse IS-IS/OSPF BIER sub-domain configs (`bfr-id`, `bit-string-length 64|128|256`, MPLS BIER `LabelBlock`), compute per-node `BierBiftTable` (`[u64; 4]` `F-BM` bitmasks per IGP next-hop), bind NG-MVPN `PmsiTunnelSpec::Bier` to set target egress `BFER` bits on `BFIR` encap, and execute exact bitwise `& f_bm` / `& !f_bm` clearing at every transit `BFR` inside `trace_multicast()`.
- **Acceptance criteria:** Tests proving zero per-flow state on transit `P` routers, detection of duplicate `bfr-id` collisions, detection of `BitStringLength` mismatches, and exact `MVPN-over-BIER` leaf delivery.
- **Feature flag:** none
- **Risks & mitigations:** ECMP load-splitting in BIER — implement deterministic RFC 8279 §6.6 BIER ECMP hash selection across equal-cost `F-BM` next-hops.

### Milestone D — Verification Questions, `LazySnapshot` Pruning, Python API, Declarative Scenarios & Real-NOS Oracles

- **Exit check:** `uv run --no-sync ./scripts/build.py lint-and-test && cargo test --locked --workspace && uv run --no-sync mkdocs build --strict`

#### Phase 8 — Five Multicast & MVPN Questions, `LazySnapshot` CoI, PyO3 Stubs & Declarative v1 MC/DC Scenarios (M)

- **Scope:** Expose full multicast analysis across Rust `hier_config_questions`, `LazySnapshot`, PyO3/Python `hier_config.experimental`, and `schema_version: 1` scenarios.
- **Target files:** `crates/hier_config_questions/src/multicast_questions.rs`, `crates/hier_config_questions/src/lazy_snapshot.rs`, `crates/hier_config_py/src/{lazy_snapshot.rs,network.rs}`, `hier_config/experimental/`, `testdata/scenarios/native/multicast_pim_mvpn_mldp_bier_mcdc.json`
- **Actions:**
  1. Implement 5 questions:
     - `MulticastTreeQuestion` (`multicastTree`): full `1-to-N` replication DAG rows (`source`, `group`, `vrf`, `phase`, `node`, `in_iface`, `rpf_status`, `out_ifaces`, `encap_stack`, `leaf_disposition`).
     - `MulticastRpfAuditQuestion` (`multicastRpfAudit`): surfaces RPF failures, unicast-vs-PIM interface blackholes, and asymmetric firewall drops along multicast trees.
     - `MulticastRpStatusQuestion` (`multicastRpStatus`): audits RP election winners, BSR/Auto-RP/Static conflicts, and Anycast-RP + MSDP mesh completeness.
     - `MvpnPmsiStatusQuestion` (`mvpnPmsiStatus`): audits BGP NG-MVPN Type 1–7 state, UMH election, I-PMSI/S-PMSI bindings, and leaf membership.
     - `EvpnMulticastSmetQuestion` (`evpnMulticastSmet`): compares flooded BUM VTEPs (`Type-3 IMET`) vs. pruned selective multicast VTEPs (`Type-6 SMET`).
  2. Extend `LazySnapshot` fast pre-scanner to index `pim` / `mvpn` / `mldp` / `bier` tokens so multicast queries hydrate only multicast-participating VRFs/cores, and assert `eager == lazy` equivalence across all scenarios.
  3. Regenerate `hier_config/_hier_config_rust.pyi` (`uv run --no-sync ./scripts/build.py generate-stubs`), add Python tests, author `multicast_pim_mvpn_mldp_bier_mcdc.json` (`schema_version: 1`) with single-condition MC/DC perturbations (flipping RPF metric, PIM interface enable, RP ACL, MVPN RT, mLDP root reachability, and BIER `bfr-id`), and update docs + `CHANGELOG.md`.
- **Acceptance criteria:** All Rust, Python (`95%+` coverage, mypy/pyright/stubtest strict), `mkdocs build --strict`, and `git diff --exit-code crates/hier_config_core` gates exit `0`.
- **Feature flag:** none
- **Risks & mitigations:** Optional follow-on Containerlab validation (`FRR pimd` + `cEOS` + `SR Linux`) to empirically cross-check `mshow ip mroute` / `show bgp mvpn` outputs against simulated `Mfib` / `MvpnRib` tables.

## Testing Strategy

- **Unit tests (`hier_config_ir`, `hier_config_dataplane`):** RFC 5059 BSR hash vectors, RFC 3956 IPv6 Embedded-RP extraction, MSDP Peer-RPF rules, BIER `[u64; 4]` bitmask clearing invariants, `Mlfib` label-swap/pop/PHP branch isolation, and struct size-budget regression checks.
- **Codec round-trip integration tests (`hier_config_codecs`):** Lossless `lower_tree -> render_tree -> config_to_get_to == empty` across IOS, IOS-XR, NX-OS, EOS, Junos, SR-OS/SRL, and FRR multicast/MVPN stanzas.
- **Declarative `schema_version: 1` MC/DC Scenarios (`testdata/scenarios/native/`):** Multi-vendor SP + DC fabric scenarios testing native `PIM-SM`/`SSM`/`Anycast-RP+MSDP`, `NG-MVPN` over `mLDP`, `RSVP-TE P2MP`, `SR Tree-SID`, and `BIER`, plus `EVPN SMET` VXLAN fabrics—automatically verified identically under both eager `NetworkSnapshot` and demand-driven `LazySnapshot`.
- **Quality Gates:** `uv run --no-sync ./scripts/build.py lint-and-test`, `cargo fmt --check`, `cargo clippy --locked --workspace --lib --bins -- -D warnings`, `cargo test --locked --workspace --all-features`, and `uv run --no-sync mkdocs build --strict`.

## Observability

- **Metrics & Diagnostics:** Expose `mfib_entries`, `mvpn_routes`, `mlfib_branches`, and `bier_bift_entries` counters on `DataplaneStats` / `LazySnapshotStats`, and integrate unmodeled vendor multicast sub-knobs into `UnknownsLedger` so path-scoped `EpistemicVerdict` downgrades cleanly from `Proven` to `Conditional` if an unrecognized vendor multicast knob appears along a tree.

## Security Considerations

- **PCI / Enterprise Security Scope:** **Adjacent** — multicast scoping errors (`ip multicast boundary` omissions, overly broad `Auto-RP` / `MSDP` SA propagation, or misconfigured `MVPN` Route Targets) can leak sensitive market-data, voice/video, or telemetry streams across tenant/enclave boundaries, while unauthenticated `MSDP` / `PIM` / `IGMP` control planes enable spoofed RP or join-flooding DoS attacks.
- **Controls/Review:**
  1. Wrap all `MSDP` MD5 passwords and `PIM`/`BGP` auth keys in `SecretValue` (`<REDACTED>` by default).
  2. Include `MulticastRpfAuditQuestion` and multicast boundary/RP-spoofing checks in `NetworkAuditSuite` so cross-zone multicast leaks are caught automatically in CI.
  3. Maintain `#![forbid(unsafe_code)]` and zero new runtime dependencies (`AGENTS.md` Rule 11).

## Open Questions

- [x] Should `hier_config` simulate transient join/prune timer races or model deterministic pre-switchover (`RPT` / `I-PMSI`) and post-switchover (`SPT` / `S-PMSI`) steady states? — resolved: Model **both** `RPT`/`I-PMSI` and `SPT`/`S-PMSI` steady-state trees deterministically (`MulticastPhase::SharedTree | ShortestPathTree | Both`) so engineers can verify initial join delivery *and* post-switchover cutover without nondeterministic timer flakiness.
- [x] How do we validate vendor edge cases given `0` committed MVPN configs in `testdata/` today? — resolved: Build golden scenarios directly from `RFC 4601`/`6513`/`6514`/`6388`/`4875`/`8279`/`9251` and vendor CLI reference guides first, then run differential oracle checks against Containerlab (`FRR pimd`, `Arista cEOS`, `Nokia SR Linux`) when lab images are available.

## Cross-references

- [Commercial Digital-Twin Parity & Artifact Sufficiency](../../experimental/roadmap/forward-parity-and-enterprise-gaps.md)
- [Master Prioritized Backlog](../../experimental/roadmap/prioritized-master-backlog.md)
- [Memory & Data Structures Architecture](../../experimental/architecture/memory-and-data-structures.md)
- `crates/hier_config_ir/src/mpls.rs`
- `crates/hier_config_dataplane/src/vpn_route.rs`
- `crates/hier_config_dataplane/src/evpn.rs`
