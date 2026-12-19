#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::collapsible_if,
    clippy::cast_possible_truncation,
    clippy::items_after_statements,
    clippy::if_not_else
)]
//! BGP Next-Generation MVPN (`RFC 6513` / `RFC 6514` `SAFI 5` Route Types 1–7),
//! Draft-Rosen GRE MDT, Upstream Multicast Hop (`UMH`) election, `I-PMSI -> S-PMSI`
//! switchover, and EVPN Type-6 `SMET` (`RFC 9251`) / `OISM` (`RFC 9572` / `RFC 9625`) engine.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{
    DEFAULT_VRF, MvpnSignalingMode, PmsiTunnelSpec, SPmsiPolicySpec, UmhSelection,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use super::{
    acl_eval_sg, bsr_slice, collect_ip_to_node, find_iface_for_ip_in_vrf, fnv1a_ips,
    iface_owns_subnet, ip_in_prefix, parse_svi_vlan_id, prefix_len,
};
use crate::multicast::mfib::{IncomingSource, MfibEntry, MulticastPhase, OutgoingTarget};
use crate::multicast::rp_msdp::resolve_rp_for_group;
use crate::rib::VrfRib;
use crate::route_arena::{PackedVrfRib, RouteArena};

/// RFC 6514 BGP `SAFI 5` (`MCAST-VPN`) NLRI Route Type (`1..=7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MvpnRouteType {
    /// Type 1 — Intra-AS I-PMSI Auto-Discovery.
    Type1IntraAsIpmsi,
    /// Type 2 — Inter-AS I-PMSI Auto-Discovery.
    Type2InterAsIpmsi,
    /// Type 3 — Selective PMSI (`S-PMSI`) Auto-Discovery.
    Type3SpmsiAd,
    /// Type 4 — Leaf Auto-Discovery (in response to `LIR` bit on Type 1/3).
    Type4LeafAd,
    /// Type 5 — Source-Active Auto-Discovery (`(C-S, C-G)`).
    Type5SourceActive,
    /// Type 6 — Shared Tree Join (`(C-*, C-G)`).
    Type6SharedTreeJoin,
    /// Type 7 — Source Tree Join (`(C-S, C-G)`).
    Type7SourceTreeJoin,
}

impl MvpnRouteType {
    /// Numeric RFC 6514 type code (`1..=7`).
    #[must_use]
    pub const fn type_code(self) -> u8 {
        match self {
            Self::Type1IntraAsIpmsi => 1,
            Self::Type2InterAsIpmsi => 2,
            Self::Type3SpmsiAd => 3,
            Self::Type4LeafAd => 4,
            Self::Type5SourceActive => 5,
            Self::Type6SharedTreeJoin => 6,
            Self::Type7SourceTreeJoin => 7,
        }
    }

    /// Canonical snake-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Type1IntraAsIpmsi => "type1_intra_as_ipmsi",
            Self::Type2InterAsIpmsi => "type2_inter_as_ipmsi",
            Self::Type3SpmsiAd => "type3_spmsi_ad",
            Self::Type4LeafAd => "type4_leaf_ad",
            Self::Type5SourceActive => "type5_source_active",
            Self::Type6SharedTreeJoin => "type6_shared_tree_join",
            Self::Type7SourceTreeJoin => "type7_source_tree_join",
        }
    }
}

/// RFC 6514 §5 PMSI Tunnel Attribute (`PTA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PmsiTunnelAttribute {
    /// Numeric RFC 6514 tunnel type (`1`=RSVP-P2MP, `2`=mLDP, `3`=PIM-SSM, `4`=GRE, `6`=IR, `10`=Tree-SID, `11`=BIER).
    pub tunnel_type: u8,
    /// Leaf Information Required (`LIR`) flag requesting Type-4 Leaf A-D responses.
    pub leaf_info_required: bool,
    /// Optional MPLS upstream/downstream-assigned label.
    pub mpls_label: Option<u32>,
    /// Human-readable tunnel identifier.
    pub tunnel_id: String,
    /// Structured tunnel specification.
    pub spec: PmsiTunnelSpec,
}

/// Converged BGP `SAFI 5` (`MCAST-VPN`) route entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MvpnRoute {
    /// RFC 6514 route type (`1..=7`).
    pub route_type: MvpnRouteType,
    /// Route Distinguisher (`<asn>:<id>` or `<ip>:<id>`).
    pub rd: String,
    /// Originating PE device name.
    pub originating_pe: String,
    /// Originating PE loopback / router-ID IP.
    pub originating_pe_ip: IpAddr,
    /// Customer VRF name.
    pub vrf: String,
    /// Customer source IP (`C-S`), if applicable (Types 3, 4, 5, 7).
    pub source: Option<IpAddr>,
    /// Customer group IP (`C-G`), if applicable (Types 3, 4, 5, 6, 7).
    pub group: Option<IpAddr>,
    /// Customer RP IP (`C-RP`), if applicable (Type 6).
    pub rp_addr: Option<IpAddr>,
    /// Route Targets carried on this MVPN route.
    pub route_targets: BTreeSet<String>,
    /// `VRF Route-Import` extended community (`<pe_ip>:<local_vrf_id>`).
    pub vrf_route_import: Option<String>,
    /// `Source-AS` extended community (`RFC 6514 §4`).
    pub source_as: Option<u32>,
    /// Optional PMSI Tunnel Attribute (Types 1, 2, 3, 4).
    pub pmsi: Option<PmsiTunnelAttribute>,
}

/// Audit record of Upstream Multicast Hop (`UMH`) election (`RFC 6513 §5.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UmhElectionRecord {
    /// Receiver (egress) PE device name.
    pub egress_pe: String,
    /// Customer VRF name.
    pub vrf: String,
    /// Target `C-S` or `C-RP` IP address.
    pub target_ip: IpAddr,
    /// Candidate upstream PEs (`(pe_name, pe_ip)`).
    pub candidates: Vec<(String, IpAddr)>,
    /// Elected upstream PE name (`None` if no matching RT / unreachable).
    pub selected_umh_pe: Option<String>,
    /// Elected upstream PE IP.
    pub selected_umh_ip: Option<IpAddr>,
    /// Election algorithm applied.
    pub algorithm: UmhSelection,
    /// Target `VRF Route-Import` RT used for Type-6/7 joins.
    pub vrf_route_import: Option<String>,
}

/// Active provider PMSI tunnel binding (`I-PMSI` or `S-PMSI` or Draft-Rosen `MDT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PmsiBinding {
    /// Ingress (root) PE device name.
    pub ingress_pe: String,
    /// Customer VRF name.
    pub vrf: String,
    /// `false` for Inclusive PMSI (`I-PMSI`) / Default-MDT, `true` for Selective PMSI (`S-PMSI`) / Data-MDT.
    pub is_selective: bool,
    /// Customer source IP (for `S-PMSI`).
    pub source: Option<IpAddr>,
    /// Customer group IP (for `S-PMSI`).
    pub group: Option<IpAddr>,
    /// Provider tunnel specification.
    pub tunnel: PmsiTunnelSpec,
    /// Egress (leaf) PE device names bound to this tunnel.
    pub leaf_pes: Vec<String>,
    /// Human-readable encapsulation stack description.
    pub encap_stack: String,
}

/// EVPN Type-3 (`IMET`) BUM flood list vs. EVPN Type-6 (`SMET`, `RFC 9251`)
/// selective multicast VTEP pruning comparison (with optional `OISM` `RFC 9572` / `RFC 9625`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvpnSmetComparison {
    /// Source / ingress VTEP node name.
    pub node: String,
    /// VXLAN VNI.
    pub vni: u32,
    /// Multicast group IP.
    pub group: IpAddr,
    /// Optional multicast source IP (for SSM).
    pub source: Option<IpAddr>,
    /// All peer VTEPs in the Type-3 `IMET` BUM flood list.
    pub imet_flood_vteps: Vec<String>,
    /// Selective peer VTEPs advertising a Type-6 `SMET` join for `(S,G)` / `(*,G)`.
    pub smet_pruned_vteps: Vec<String>,
    /// Optional OISM Supplemental Bridge Domain (`SBD`) VNI (`RFC 9572`).
    pub oism_sbd_vni: Option<u32>,
    /// Number of VTEPs pruned by SMET (`imet.len() - smet.len()`).
    pub pruned_count: usize,
}

/// Converged BGP `NG-MVPN` (`SAFI 5`) + Draft-Rosen + `EVPN SMET` dataplane state.
#[derive(Debug, Clone, Default)]
pub struct MvpnDataplane {
    /// All converged RFC 6514 MVPN routes (Types 1–7).
    pub routes: Vec<MvpnRoute>,
    /// Per-receiver UMH election audit records.
    pub umh_elections: Vec<UmhElectionRecord>,
    /// Active provider PMSI tunnel bindings (`I-PMSI` and `S-PMSI`).
    pub pmsi_bindings: Vec<PmsiBinding>,
    /// EVPN Type-3 IMET vs. Type-6 SMET pruning audit records.
    pub evpn_smet: Vec<EvpnSmetComparison>,
    /// Control-plane MVPN anomalies `(node, vrf, issue_kind, detail)` (e.g. RR missing `retain route-target all`).
    pub anomalies: Vec<(String, String, String, String)>,
}

impl MvpnDataplane {
    /// Returns `true` if no MVPN or EVPN SMET state was converged.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.routes.is_empty()
            && self.umh_elections.is_empty()
            && self.pmsi_bindings.is_empty()
            && self.evpn_smet.is_empty()
            && self.anomalies.is_empty()
    }
}

fn device_loopback_ip(dev_cfg: &hier_config_ir::NeutralDeviceConfig) -> IpAddr {
    if let Some(rid) = dev_cfg
        .neutral
        .routing
        .bgp_processes
        .first()
        .and_then(|b| b.router_id)
    {
        return IpAddr::V4(rid);
    }
    dev_cfg
        .neutral
        .interfaces
        .iter()
        .filter(|(name, _)| name.to_ascii_lowercase().starts_with("lo"))
        .chain(dev_cfg.neutral.interfaces.iter())
        .find_map(|(_, iface)| iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())))
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn format_pmsi_stack(spec: &PmsiTunnelSpec, label: u32) -> String {
    match spec {
        PmsiTunnelSpec::MldpP2mp { .. } => format!("MPLS[mLDP:{label}]"),
        PmsiTunnelSpec::RsvpTeP2mp { template_name } => {
            format!("MPLS[RSVP-P2MP:{template_name}:{label}]")
        }
        PmsiTunnelSpec::SrTreeSid { tree_id } => format!("MPLS[Tree-SID:{tree_id}:{label}]"),
        PmsiTunnelSpec::Bier { sub_domain_id, bsl } => {
            format!("BIER[sd={sub_domain_id},bsl={}]", bsl.bits())
        }
        PmsiTunnelSpec::IngressReplication { .. } => format!("MPLS[IR:{label}]"),
        PmsiTunnelSpec::GreDefaultMdt { group } => format!("GRE[MDT:{group}]"),
        PmsiTunnelSpec::PimSsmProvider { group_pool } => format!("IP[PIM-SSM:{group_pool}]"),
    }
}

fn spmsi_policy_matches(
    model: &hier_config_ir::NeutralConfig,
    policy: &SPmsiPolicySpec,
    source: IpAddr,
    group: IpAddr,
    rate_kbps: Option<u64>,
) -> bool {
    policy
        .c_source_prefix
        .is_none_or(|sp| ip_in_prefix(source, sp))
        && policy
            .c_group_prefix
            .is_none_or(|gp| ip_in_prefix(group, gp))
        && policy
            .acl_match
            .as_deref()
            .is_none_or(|acl| acl_eval_sg(model, acl, source, group))
        && policy
            .threshold_kbps
            .is_none_or(|thresh| rate_kbps.unwrap_or(u64::MAX) >= thresh)
}

/// Candidate UMH entry carrying `(pe_name, pe_ip, best_path_rank)`.
fn select_umh(
    candidates: &[(String, IpAddr, (u8, u32))],
    algorithm: UmhSelection,
    source: IpAddr,
    group: IpAddr,
) -> Option<(String, IpAddr)> {
    if candidates.is_empty() {
        return None;
    }
    match algorithm {
        UmhSelection::HighestPeIp => candidates
            .iter()
            .max_by_key(|(_, ip, _)| *ip)
            .map(|(n, ip, _)| (n.clone(), *ip)),
        UmhSelection::BgpSingleForwarder => candidates
            .iter()
            .min_by_key(|(_, ip, rank)| (*rank, *ip))
            .map(|(n, ip, _)| (n.clone(), *ip)),
        UmhSelection::HashSourceGroup => {
            let idx = (fnv1a_ips(&[source, group]) as usize) % candidates.len();
            candidates.get(idx).map(|(n, ip, _)| (n.clone(), *ip))
        }
    }
}

fn pe_originates_vrf_subnet(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    pe: &str,
    vrf: &str,
    target_ip: IpAddr,
) -> Option<(u8, u32)> {
    let dev_cfg = snapshot.devices().get(pe)?;
    if find_iface_for_ip_in_vrf(dev_cfg, vrf, target_ip).is_some() {
        return Some((0, 0));
    }
    let rib: VrfRib = packed_ribs.get(pe)?.get(vrf)?.to_vrf_rib(route_arena);
    let best = rib
        .routes()
        .iter()
        .filter(|(pfx, routes)| {
            ip_in_prefix(target_ip, **pfx) && routes.iter().any(|r| r.admin_distance < 200)
        })
        .max_by_key(|(pfx, _)| prefix_len(**pfx))?;
    let r = best.1.first()?;
    Some((r.admin_distance, r.metric))
}

/// Checks whether `SAFI 5` (`mvpn_bgp`) Route-Reflector `retain route-target all`
/// blocks RT-constrained MVPN routes between `pe_a` and `pe_b` (`RFC 6514 §11.2`).
fn detect_mvpn_rr_rt_drop(
    snapshot: &NetworkSnapshot,
    ip_to_node: &BTreeMap<IpAddr, String>,
    pe_a: &str,
    pe_b: &str,
    target_rt: &str,
) -> Option<String> {
    let a_mvpn = snapshot
        .devices()
        .get(pe_a)
        .and_then(|d| d.neutral.multicast())
        .and_then(|m| m.mvpn_bgp.as_ref())?;
    if a_mvpn.neighbors.is_empty() {
        return None;
    }
    // Direct SAFI 5 peering between pe_a and pe_b succeeds without RR.
    if a_mvpn
        .neighbors
        .iter()
        .any(|n| ip_to_node.get(&n.peer_ip).map(String::as_str) == Some(pe_b))
    {
        return None;
    }
    let mut blocking_rr = None;
    for nbr in &a_mvpn.neighbors {
        let Some(rr_node) = ip_to_node.get(&nbr.peer_ip) else {
            continue;
        };
        let Some(rr_cfg) = snapshot.devices().get(rr_node) else {
            continue;
        };
        let Some(rr_mvpn) = rr_cfg.neutral.multicast().and_then(|m| m.mvpn_bgp.as_ref()) else {
            continue;
        };
        let peers_with_b = rr_mvpn
            .neighbors
            .iter()
            .any(|rn| ip_to_node.get(&rn.peer_ip).map(String::as_str) == Some(pe_b));
        if !peers_with_b {
            continue;
        }
        let rr_imports_rt = rr_cfg
            .neutral
            .vrfs
            .values()
            .any(|v| v.import_route_targets.contains(target_rt));
        if rr_mvpn.retain_route_target_all || rr_imports_rt {
            return None; // Valid RR path exists!
        }
        blocking_rr = Some(rr_node.clone());
    }
    blocking_rr
}

/// Converges BGP `NG-MVPN` (`SAFI 5` Types 1–7), Draft-Rosen GRE MDT, and
/// `EVPN Type-6 SMET` / `OISM`, stitching active provider PMSI and VXLAN SMET
/// targets into `mfibs`.
#[must_use]
pub fn converge_mvpn_and_evpn_smet(
    snapshot: &NetworkSnapshot,
    mfibs: &mut BTreeMap<(String, String), Vec<MfibEntry>>,
) -> MvpnDataplane {
    converge_mvpn_and_evpn_smet_with_ribs(
        snapshot,
        &BTreeMap::new(),
        &RouteArena::default(),
        &BTreeMap::new(),
        mfibs,
    )
}

/// Converges BGP `NG-MVPN`, Draft-Rosen, and `EVPN SMET`/`OISM` with full VRF RIB
/// and RP-discovery context for `UMH` election and `Type-6` `C-RP` population.
#[must_use]
pub fn converge_mvpn_and_evpn_smet_with_ribs(
    snapshot: &NetworkSnapshot,
    packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    route_arena: &RouteArena,
    bsr_by_vrf: &BTreeMap<String, (Vec<(IpAddr, u8, bool)>, u8)>,
    mfibs: &mut BTreeMap<(String, String), Vec<MfibEntry>>,
) -> MvpnDataplane {
    let mut out = MvpnDataplane::default();
    let mut next_label: u32 = 24_100;
    let ip_to_node = collect_ip_to_node(snapshot);

    struct PeVrfInfo {
        pe: String,
        pe_ip: IpAddr,
        local_as: u32,
        vrf: String,
        rd: String,
        import_rts: BTreeSet<String>,
        export_rts: BTreeSet<String>,
        vrf_route_import: String,
        mvpn: hier_config_ir::MvpnVrfConfig,
        active_sources: Vec<hier_config_ir::MulticastActiveSource>,
        receiver_joins: Vec<(String, hier_config_ir::MulticastGroupJoin)>,
    }

    impl PeVrfInfo {
        fn own_route(
            &self,
            route_type: MvpnRouteType,
            source: Option<IpAddr>,
            group: Option<IpAddr>,
            pmsi: Option<PmsiTunnelAttribute>,
        ) -> MvpnRoute {
            self.make_route(
                route_type,
                source,
                group,
                None,
                self.export_rts.clone(),
                self.vrf_route_import.clone(),
                self.local_as,
                pmsi,
            )
        }

        #[allow(clippy::too_many_arguments)]
        fn make_route(
            &self,
            route_type: MvpnRouteType,
            source: Option<IpAddr>,
            group: Option<IpAddr>,
            rp_addr: Option<IpAddr>,
            route_targets: BTreeSet<String>,
            vrf_route_import: String,
            source_as: u32,
            pmsi: Option<PmsiTunnelAttribute>,
        ) -> MvpnRoute {
            MvpnRoute {
                route_type,
                rd: self.rd.clone(),
                originating_pe: self.pe.clone(),
                originating_pe_ip: self.pe_ip,
                vrf: self.vrf.clone(),
                source,
                group,
                rp_addr,
                route_targets,
                vrf_route_import: Some(vrf_route_import),
                source_as: Some(source_as),
                pmsi,
            }
        }
    }

    let rts_match = |a: &BTreeSet<String>, b: &BTreeSet<String>, va: &str, vb: &str| -> bool {
        if a.is_empty() && b.is_empty() {
            va == vb
        } else {
            !a.is_disjoint(b)
        }
    };

    let mut pe_vrfs: Vec<PeVrfInfo> = Vec::new();
    let mut distinct_asns: BTreeSet<u32> = BTreeSet::new();

    for (dev_name, dev_cfg) in snapshot.devices() {
        let Some(mcast) = dev_cfg.neutral.multicast() else {
            continue;
        };
        let pe_ip = device_loopback_ip(dev_cfg);
        let local_as = dev_cfg
            .neutral
            .routing
            .bgp_processes
            .first()
            .map_or(65000, |b| b.local_as);

        for (vrf_idx, (vrf_name, vcfg)) in mcast.vrfs.iter().enumerate() {
            let Some(mvpn) = &vcfg.mvpn else {
                continue;
            };
            distinct_asns.insert(local_as);
            let neutral_vrf = dev_cfg.neutral.vrfs.get(vrf_name);
            let rd = neutral_vrf
                .and_then(|v| v.route_distinguisher.clone())
                .unwrap_or_else(|| format!("{local_as}:{}", vrf_idx + 1));
            let import_rts = neutral_vrf.map_or_default(|v| v.import_route_targets.clone());
            let export_rts = neutral_vrf.map_or_default(|v| v.export_route_targets.clone());
            let vrf_route_import = mvpn
                .vrf_import_rt_override
                .clone()
                .unwrap_or_else(|| format!("{pe_ip}:{}", vrf_idx + 1));

            let mut receiver_joins = Vec::new();
            for (if_name, icfg) in &mcast.interfaces {
                let if_vrf = dev_cfg
                    .neutral
                    .interfaces
                    .get(if_name)
                    .and_then(|i| i.vrf())
                    .unwrap_or(DEFAULT_VRF);
                if if_vrf == vrf_name {
                    for j in icfg.static_joins.iter().chain(icfg.igmp_join_groups.iter()) {
                        receiver_joins.push((if_name.clone(), *j));
                    }
                }
            }

            pe_vrfs.push(PeVrfInfo {
                pe: dev_name.clone(),
                pe_ip,
                local_as,
                vrf: vrf_name.clone(),
                rd,
                import_rts,
                export_rts,
                vrf_route_import,
                mvpn: mvpn.clone(),
                active_sources: vcfg.active_sources.clone(),
                receiver_joins,
            });
        }
    }

    let is_inter_as = distinct_asns.len() > 1;

    // 1. Originate Type-1 (Intra-AS I-PMSI A-D) & Type-2 (Inter-AS I-PMSI A-D) + Type-5 (Source-Active A-D).
    let mut ipmsi_ptas: BTreeMap<(String, String), PmsiTunnelAttribute> = BTreeMap::new();
    for info in &pe_vrfs {
        let pmsi = info.mvpn.default_mdt_or_ipmsi.as_ref().map(|spec| {
            let lbl = next_label;
            next_label += 1;
            let pta = PmsiTunnelAttribute {
                tunnel_type: spec.rfc6514_tunnel_type(),
                leaf_info_required: spec.requires_leaf_info(),
                mpls_label: Some(lbl),
                tunnel_id: format!("{}:{}:ipmsi", info.pe, info.vrf),
                spec: spec.clone(),
            };
            ipmsi_ptas.insert((info.pe.clone(), info.vrf.clone()), pta.clone());
            pta
        });
        if info.mvpn.mode != MvpnSignalingMode::DraftRosenGre {
            let ipmsi_types: &[MvpnRouteType] = if is_inter_as {
                &[
                    MvpnRouteType::Type1IntraAsIpmsi,
                    MvpnRouteType::Type2InterAsIpmsi,
                ]
            } else {
                &[MvpnRouteType::Type1IntraAsIpmsi]
            };
            for &rt in ipmsi_types {
                out.routes
                    .push(info.own_route(rt, None, None, pmsi.clone()));
            }
            if !info.mvpn.auto_discovery_only {
                for src in &info.active_sources {
                    out.routes.push(info.own_route(
                        MvpnRouteType::Type5SourceActive,
                        Some(src.source),
                        Some(src.group),
                        None,
                    ));
                }
            }
        }
    }

    // 2. For every receiver PE join, run UMH election across RT-matching source/RP PEs and originate Type-6/7 joins.
    let mut joined_leaves: BTreeMap<(String, String, Option<IpAddr>, IpAddr), BTreeSet<String>> =
        BTreeMap::new();

    for rx in &pe_vrfs {
        let (bsr_cands, bsr_mask) = bsr_slice(bsr_by_vrf, &rx.vrf);

        for (_rx_if, join) in &rx.receiver_joins {
            let c_rp = if join.source.is_none() {
                resolve_rp_for_group(snapshot, &rx.pe, &rx.vrf, join.group, bsr_cands, bsr_mask)
                    .map(|(ip, _, _)| ip)
            } else {
                None
            };
            let target_ip = join.source.or(c_rp).unwrap_or(join.group);

            let mut candidates: Vec<(&PeVrfInfo, (u8, u32))> = Vec::new();
            for cand in &pe_vrfs {
                if cand.pe == rx.pe
                    || !rts_match(&rx.import_rts, &cand.export_rts, &rx.vrf, &cand.vrf)
                {
                    continue;
                }
                let has_source = cand
                    .active_sources
                    .iter()
                    .any(|s| s.group == join.group && join.source.is_none_or(|js| js == s.source));
                let vrf_rib_rank = pe_originates_vrf_subnet(
                    snapshot,
                    packed_ribs,
                    route_arena,
                    &cand.pe,
                    &cand.vrf,
                    target_ip,
                );
                if has_source || vrf_rib_rank.is_some() || !cand.active_sources.is_empty() {
                    candidates.push((cand, vrf_rib_rank.unwrap_or((20, 0))));
                }
            }

            let ranked_tuples: Vec<(String, IpAddr, (u8, u32))> = candidates
                .iter()
                .map(|(c, rank)| (c.pe.clone(), c.pe_ip, *rank))
                .collect();
            let cand_pairs: Vec<(String, IpAddr)> = candidates
                .iter()
                .map(|(c, _)| (c.pe.clone(), c.pe_ip))
                .collect();

            let selected = select_umh(&ranked_tuples, rx.mvpn.umh_selection, target_ip, join.group);
            let selected_info = selected.as_ref().and_then(|(pe, _)| {
                candidates
                    .iter()
                    .find(|(c, _)| &c.pe == pe)
                    .map(|(c, _)| *c)
            });

            out.umh_elections.push(UmhElectionRecord {
                egress_pe: rx.pe.clone(),
                vrf: rx.vrf.clone(),
                target_ip,
                candidates: cand_pairs,
                selected_umh_pe: selected.as_ref().map(|(pe, _)| pe.clone()),
                selected_umh_ip: selected.as_ref().map(|(_, ip)| *ip),
                algorithm: rx.mvpn.umh_selection,
                vrf_route_import: selected_info.map(|s| s.vrf_route_import.clone()),
            });

            if let Some(umh) = selected_info {
                if let Some(rr_drop) = detect_mvpn_rr_rt_drop(
                    snapshot,
                    &ip_to_node,
                    &rx.pe,
                    &umh.pe,
                    &umh.vrf_route_import,
                ) {
                    let rec = (
                        rr_drop.clone(),
                        rx.vrf.clone(),
                        "mvpn_rr_missing_retain_rt_all".to_string(),
                        format!(
                            "MVPN RR {rr_drop} lacks 'retain route-target all' for C-multicast RT {}",
                            umh.vrf_route_import
                        ),
                    );
                    if !out.anomalies.contains(&rec) {
                        out.anomalies.push(rec);
                    }
                    continue;
                }

                let mut target_rts = BTreeSet::new();
                target_rts.insert(umh.vrf_route_import.clone());
                let emit_bgp_joins = rx.mvpn.mode != MvpnSignalingMode::DraftRosenGre
                    && !rx.mvpn.auto_discovery_only;

                if emit_bgp_joins
                    && rx.mvpn.rpt_spt_mode
                    && rx.mvpn.mode == MvpnSignalingMode::BgpNgMvpnRfc6514
                    && join.source.is_none()
                {
                    out.routes.push(rx.make_route(
                        MvpnRouteType::Type6SharedTreeJoin,
                        None,
                        Some(join.group),
                        c_rp,
                        target_rts.clone(),
                        umh.vrf_route_import.clone(),
                        umh.local_as,
                        None,
                    ));
                    joined_leaves
                        .entry((umh.pe.clone(), umh.vrf.clone(), None, join.group))
                        .or_default()
                        .insert(rx.pe.clone());
                }

                let mut src_ips: BTreeSet<IpAddr> = join.source.into_iter().collect();
                src_ips.extend(
                    umh.active_sources
                        .iter()
                        .filter(|s| s.group == join.group)
                        .map(|s| s.source),
                );
                for src_ip in src_ips {
                    if emit_bgp_joins {
                        out.routes.push(rx.make_route(
                            MvpnRouteType::Type7SourceTreeJoin,
                            Some(src_ip),
                            Some(join.group),
                            None,
                            target_rts.clone(),
                            umh.vrf_route_import.clone(),
                            umh.local_as,
                            None,
                        ));
                    }
                    joined_leaves
                        .entry((umh.pe.clone(), umh.vrf.clone(), Some(src_ip), join.group))
                        .or_default()
                        .insert(rx.pe.clone());
                }
            }
        }
    }

    let emit_leaf_ads = |routes: &mut Vec<MvpnRoute>,
                         info: &PeVrfInfo,
                         leaves: &[String],
                         source: Option<IpAddr>,
                         group: Option<IpAddr>,
                         pta: Option<PmsiTunnelAttribute>| {
        for leaf_pe in leaves {
            if let Some(leaf_info) = pe_vrfs
                .iter()
                .find(|p| &p.pe == leaf_pe && p.vrf == info.vrf)
            {
                let mut leaf_rts = BTreeSet::new();
                leaf_rts.insert(info.vrf_route_import.clone());
                routes.push(leaf_info.make_route(
                    MvpnRouteType::Type4LeafAd,
                    source,
                    group,
                    None,
                    leaf_rts,
                    info.vrf_route_import.clone(),
                    leaf_info.local_as,
                    pta.clone(),
                ));
            }
        }
    };

    // 3. Build I-PMSI and S-PMSI bindings (with Type-3 S-PMSI A-D and Type-4 Leaf A-D handshakes)
    //    and stitch OutgoingTarget::MvpnPmsi / IncomingSource::MvpnPmsi into ingress & egress PE MFIBs!
    for info in &pe_vrfs {
        let Some(ingress_dev_cfg) = snapshot.devices().get(&info.pe) else {
            continue;
        };
        let mut effective_sources: Vec<hier_config_ir::MulticastActiveSource> =
            info.active_sources.clone();
        for (j_pe, j_vrf, j_src_opt, j_grp) in joined_leaves.keys() {
            let Some(j_src) = *j_src_opt else {
                continue;
            };
            if j_pe == &info.pe
                && j_vrf == &info.vrf
                && !effective_sources
                    .iter()
                    .any(|s| s.source == j_src && s.group == *j_grp)
            {
                let ingress_iface = ingress_dev_cfg
                    .neutral
                    .interfaces
                    .iter()
                    .find(|(_, iface)| {
                        iface.vrf().unwrap_or(DEFAULT_VRF) == info.vrf
                            && iface_owns_subnet(iface, j_src)
                    })
                    .map(|(if_name, _)| if_name.clone());
                effective_sources.push(hier_config_ir::MulticastActiveSource {
                    source: j_src,
                    group: *j_grp,
                    ingress_iface,
                    rate_kbps: None,
                });
            }
        }
        if let Some(ipmsi_spec) = &info.mvpn.default_mdt_or_ipmsi {
            let mut ipmsi_leaves: Vec<String> = pe_vrfs
                .iter()
                .filter(|other| {
                    other.pe != info.pe
                        && rts_match(&info.export_rts, &other.import_rts, &info.vrf, &other.vrf)
                })
                .map(|o| o.pe.clone())
                .collect();
            ipmsi_leaves.sort();
            ipmsi_leaves.dedup();
            if !ipmsi_leaves.is_empty() {
                let pta_opt = ipmsi_ptas
                    .get(&(info.pe.clone(), info.vrf.clone()))
                    .cloned();
                let lbl = pta_opt
                    .as_ref()
                    .and_then(|p| p.mpls_label)
                    .unwrap_or_else(|| {
                        let l = next_label;
                        next_label += 1;
                        l
                    });
                let stack = format_pmsi_stack(ipmsi_spec, lbl);

                if info.mvpn.mode != MvpnSignalingMode::DraftRosenGre
                    && ipmsi_spec.requires_leaf_info()
                {
                    emit_leaf_ads(&mut out.routes, info, &ipmsi_leaves, None, None, pta_opt);
                }

                out.pmsi_bindings.push(PmsiBinding {
                    ingress_pe: info.pe.clone(),
                    vrf: info.vrf.clone(),
                    is_selective: false,
                    source: None,
                    group: None,
                    tunnel: ipmsi_spec.clone(),
                    leaf_pes: ipmsi_leaves.clone(),
                    encap_stack: stack.clone(),
                });

                for src in &effective_sources {
                    let target = OutgoingTarget::MvpnPmsi {
                        tunnel_kind: ipmsi_spec.kind_name().to_string(),
                        egress_pes: ipmsi_leaves.clone(),
                        encap_stack: stack.clone(),
                    };
                    upsert_ingress_pmsi_mfib(
                        mfibs,
                        &info.pe,
                        &info.vrf,
                        src,
                        MulticastPhase::SharedTree,
                        target,
                    );
                }

                for leaf_pe in &ipmsi_leaves {
                    mark_egress_pe_mfib_pmsi(
                        mfibs,
                        leaf_pe,
                        &info.vrf,
                        &info.pe,
                        ipmsi_spec.kind_name(),
                        None,
                        MulticastPhase::SharedTree,
                    );
                }
            }
        }

        // Evaluate S-PMSI / Data-MDT switchover policies (honoring ACLs and `max_tunnels`!).
        let mut policy_tunnel_counts: BTreeMap<usize, u32> = BTreeMap::new();
        for src in &effective_sources {
            let Some(leaves_set) = joined_leaves.get(&(
                info.pe.clone(),
                info.vrf.clone(),
                Some(src.source),
                src.group,
            )) else {
                continue;
            };
            let leaves: Vec<String> = leaves_set.iter().cloned().collect();
            let matched_spmsi =
                info.mvpn
                    .data_mdt_or_spmsi
                    .iter()
                    .enumerate()
                    .find(|(idx, pol)| {
                        pol.max_tunnels.is_none_or(|cap| {
                            policy_tunnel_counts.get(idx).copied().unwrap_or(0) < cap
                        }) && spmsi_policy_matches(
                            &ingress_dev_cfg.neutral,
                            pol,
                            src.source,
                            src.group,
                            src.rate_kbps,
                        )
                    });

            let (chosen_spec, is_selective) = if let Some((idx, pol)) = matched_spmsi {
                *policy_tunnel_counts.entry(idx).or_insert(0) += 1;
                (&pol.tunnel, true)
            } else if let Some(def_spec) = &info.mvpn.default_mdt_or_ipmsi {
                (def_spec, false)
            } else {
                continue;
            };

            let lbl = next_label;
            next_label += 1;
            let stack = format_pmsi_stack(chosen_spec, lbl);

            if is_selective {
                if info.mvpn.mode != MvpnSignalingMode::DraftRosenGre {
                    let pta = PmsiTunnelAttribute {
                        tunnel_type: chosen_spec.rfc6514_tunnel_type(),
                        leaf_info_required: chosen_spec.requires_leaf_info(),
                        mpls_label: Some(lbl),
                        tunnel_id: format!(
                            "{}:{}:spmsi:{}:{}",
                            info.pe, info.vrf, src.source, src.group
                        ),
                        spec: chosen_spec.clone(),
                    };
                    out.routes.push(info.own_route(
                        MvpnRouteType::Type3SpmsiAd,
                        Some(src.source),
                        Some(src.group),
                        Some(pta.clone()),
                    ));
                    if chosen_spec.requires_leaf_info() {
                        emit_leaf_ads(
                            &mut out.routes,
                            info,
                            &leaves,
                            Some(src.source),
                            Some(src.group),
                            Some(pta),
                        );
                    }
                }
                out.pmsi_bindings.push(PmsiBinding {
                    ingress_pe: info.pe.clone(),
                    vrf: info.vrf.clone(),
                    is_selective: true,
                    source: Some(src.source),
                    group: Some(src.group),
                    tunnel: chosen_spec.clone(),
                    leaf_pes: leaves.clone(),
                    encap_stack: stack.clone(),
                });
            }

            for leaf_pe in &leaves {
                mark_egress_pe_mfib_pmsi(
                    mfibs,
                    leaf_pe,
                    &info.vrf,
                    &info.pe,
                    chosen_spec.kind_name(),
                    Some((src.source, src.group)),
                    MulticastPhase::ShortestPathTree,
                );
            }

            let target = OutgoingTarget::MvpnPmsi {
                tunnel_kind: chosen_spec.kind_name().to_string(),
                egress_pes: leaves,
                encap_stack: stack,
            };
            upsert_ingress_pmsi_mfib(
                mfibs,
                &info.pe,
                &info.vrf,
                src,
                MulticastPhase::ShortestPathTree,
                target,
            );
        }
    }

    // 4. EVPN Type-6 SMET (RFC 9251) vs. Type-3 IMET BUM flood-list pruning & OISM (RFC 9572 / RFC 9625).
    converge_evpn_smet(snapshot, mfibs, &mut out.evpn_smet);

    out
}

fn peers_except(set: &BTreeSet<String>, exclude: &str) -> Vec<String> {
    set.iter()
        .filter(|v| v.as_str() != exclude)
        .cloned()
        .collect()
}

fn upsert_mfib_oif(
    mfibs: &mut BTreeMap<(String, String), Vec<MfibEntry>>,
    entry: MfibEntry,
    match_any: impl Fn(&MfibEntry) -> bool,
    overwrite_failed_iif: bool,
) {
    let target = entry.oifs.first().cloned();
    let list = mfibs
        .entry((entry.node.clone(), entry.vrf.clone()))
        .or_default();
    if let Some(existing) = list.iter_mut().find(|e| match_any(e)) {
        if overwrite_failed_iif && !existing.rpf_ok {
            existing.iif = entry.iif;
            existing.rpf_ok = true;
        }
        if let Some(t) = target {
            if !existing.oifs.contains(&t) {
                existing.oifs.push(t);
            }
        }
    } else {
        list.push(entry);
    }
}

fn upsert_ingress_pmsi_mfib(
    mfibs: &mut BTreeMap<(String, String), Vec<MfibEntry>>,
    pe: &str,
    vrf: &str,
    src: &hier_config_ir::MulticastActiveSource,
    phase: MulticastPhase,
    target: OutgoingTarget,
) {
    upsert_mfib_oif(
        mfibs,
        MfibEntry {
            node: pe.to_string(),
            vrf: vrf.to_string(),
            source: Some(src.source),
            group: src.group,
            phase,
            iif: IncomingSource::LocalSource {
                iface: src
                    .ingress_iface
                    .clone()
                    .unwrap_or_else(|| "local_source".to_string()),
            },
            oifs: vec![target],
            rp_addr: None,
            is_ssm: false,
            rpf_ok: true,
        },
        |e| e.group == src.group && e.source == Some(src.source) && e.phase == phase,
        false,
    );
}

fn mark_egress_pe_mfib_pmsi(
    mfibs: &mut BTreeMap<(String, String), Vec<MfibEntry>>,
    egress_pe: &str,
    vrf: &str,
    ingress_pe: &str,
    tunnel_kind: &str,
    sg_filter: Option<(IpAddr, IpAddr)>,
    phase: MulticastPhase,
) {
    let Some(entries) = mfibs.get_mut(&(egress_pe.to_string(), vrf.to_string())) else {
        return;
    };
    for e in entries.iter_mut() {
        let matches_sg = sg_filter
            .is_none_or(|(s, g)| e.group == g && (e.source == Some(s) || e.source.is_none()));
        if e.phase == phase && matches_sg && !e.rpf_ok {
            e.iif = IncomingSource::MvpnPmsi {
                tunnel_kind: tunnel_kind.to_string(),
                ingress_pe: ingress_pe.to_string(),
            };
            e.rpf_ok = true;
        }
    }
}

fn iface_vlan_id(dev_cfg: &hier_config_ir::NeutralDeviceConfig, if_name: &str) -> Option<u16> {
    parse_svi_vlan_id(if_name).or_else(|| {
        dev_cfg
            .neutral
            .interfaces
            .get(if_name)
            .and_then(|i| i.l2.as_ref())
            .and_then(|l2| l2.access_vlan)
    })
}

fn matching_vnis_for_iface(
    dev_cfg: &hier_config_ir::NeutralDeviceConfig,
    if_name: &str,
) -> Vec<u32> {
    let Some(vnis) = dev_cfg.neutral.vxlan_vnis() else {
        return Vec::new();
    };
    if let Some(vid) = iface_vlan_id(dev_cfg, if_name) {
        let matched: Vec<u32> = vnis
            .iter()
            .filter(|(_, cfg)| cfg.vlan == Some(vid))
            .map(|(&id, _)| id)
            .collect();
        if !matched.is_empty() {
            return matched;
        }
    }
    vnis.keys().copied().collect()
}

#[allow(clippy::too_many_arguments)]
fn push_smet_comparison(
    out_smet: &mut Vec<EvpnSmetComparison>,
    node: &str,
    vni: u32,
    group: IpAddr,
    source: Option<IpAddr>,
    imet_flood_vteps: Vec<String>,
    smet_pruned_vteps: Vec<String>,
    oism_sbd_vni: Option<u32>,
) {
    let pruned_count = imet_flood_vteps
        .len()
        .saturating_sub(smet_pruned_vteps.len());
    out_smet.push(EvpnSmetComparison {
        node: node.to_string(),
        vni,
        group,
        source,
        imet_flood_vteps,
        smet_pruned_vteps,
        oism_sbd_vni,
        pruned_count,
    });
}

fn converge_evpn_smet(
    snapshot: &NetworkSnapshot,
    mfibs: &mut BTreeMap<(String, String), Vec<MfibEntry>>,
    out_smet: &mut Vec<EvpnSmetComparison>,
) {
    let mut vni_vteps: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    let mut sbd_vteps: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    let mut smet_joins: BTreeMap<(u32, IpAddr, Option<IpAddr>), BTreeSet<String>> = BTreeMap::new();
    let mut oism_joins: BTreeMap<(u32, IpAddr, Option<IpAddr>), Vec<(String, String, String)>> =
        BTreeMap::new();

    for (dev_name, dev_cfg) in snapshot.devices() {
        for &vni_id in dev_cfg
            .neutral
            .vxlan_vnis()
            .into_iter()
            .flat_map(BTreeMap::keys)
        {
            vni_vteps
                .entry(vni_id)
                .or_default()
                .insert(dev_name.clone());
        }
        let Some(mcast) = dev_cfg.neutral.multicast() else {
            continue;
        };
        let Some(evpn) = &mcast.evpn else {
            continue;
        };
        if evpn.oism_enabled {
            if let Some(sbd) = evpn.sbd_vni {
                sbd_vteps.entry(sbd).or_default().insert(dev_name.clone());
            }
        }
        if evpn.smet_enabled || evpn.igmp_snooping_proxy || evpn.mld_snooping_proxy {
            for (if_name, icfg) in &mcast.interfaces {
                let target_vnis = matching_vnis_for_iface(dev_cfg, if_name);
                let rx_vrf = dev_cfg
                    .neutral
                    .interfaces
                    .get(if_name)
                    .and_then(|i| i.vrf())
                    .unwrap_or(DEFAULT_VRF)
                    .to_string();
                for join in icfg.static_joins.iter().chain(icfg.igmp_join_groups.iter()) {
                    for &vni_id in &target_vnis {
                        smet_joins
                            .entry((vni_id, join.group, join.source))
                            .or_default()
                            .insert(dev_name.clone());
                    }
                    if evpn.oism_enabled {
                        if let Some(sbd) = evpn.sbd_vni {
                            oism_joins
                                .entry((sbd, join.group, join.source))
                                .or_default()
                                .push((dev_name.clone(), if_name.clone(), rx_vrf.clone()));
                        }
                    }
                }
            }
        }
        if evpn.smet_enabled || evpn.igmp_snooping_proxy {
            for src in mcast.vrfs.values().flat_map(|v| &v.active_sources) {
                let vnis = src.ingress_iface.as_deref().map_or_else(
                    || {
                        dev_cfg
                            .neutral
                            .vxlan_vnis()
                            .into_iter()
                            .flat_map(|m| m.keys().copied())
                            .collect()
                    },
                    |ifn| matching_vnis_for_iface(dev_cfg, ifn),
                );
                for vni_id in vnis {
                    smet_joins.entry((vni_id, src.group, None)).or_default();
                }
            }
        }
    }

    // 4a. Intra-VNI Type-6 SMET pruning vs Type-3 IMET BUM flood list.
    for (&(vni, group, source), joined_vteps) in &smet_joins {
        let Some(all_vteps) = vni_vteps.get(&vni) else {
            continue;
        };
        for src_vtep in all_vteps {
            let imet_peers = peers_except(all_vteps, src_vtep);
            if imet_peers.is_empty() {
                continue;
            }
            let src_mcast = snapshot
                .devices()
                .get(src_vtep)
                .and_then(|d| d.neutral.multicast());
            let src_evpn = src_mcast.and_then(|m| m.evpn.as_ref());
            let smet_active = src_evpn
                .is_some_and(|e| e.smet_enabled || e.igmp_snooping_proxy || e.mld_snooping_proxy);
            let smet_peers = if smet_active {
                peers_except(joined_vteps, src_vtep)
            } else {
                imet_peers.clone()
            };
            let has_local_active_src = src_mcast.is_some_and(|m| {
                m.vrfs
                    .values()
                    .flat_map(|v| &v.active_sources)
                    .any(|s| s.group == group)
            });
            if smet_peers.is_empty() && !has_local_active_src {
                continue;
            }
            let oism_sbd_vni = src_evpn.filter(|e| e.oism_enabled).and_then(|e| e.sbd_vni);
            push_smet_comparison(
                out_smet,
                src_vtep,
                vni,
                group,
                source,
                imet_peers,
                smet_peers.clone(),
                oism_sbd_vni,
            );
            if !smet_peers.is_empty() {
                stitch_evpn_vtep_mfib(snapshot, mfibs, src_vtep, vni, source, group, &smet_peers);
            }
        }
    }

    // 4b. RFC 9572 / RFC 9625 OISM Supplemental Bridge Domain (SBD) inter-subnet multicast routing!
    for (&(sbd_vni, group, source), rx_records) in &oism_joins {
        let Some(all_sbd_vteps) = sbd_vteps.get(&sbd_vni) else {
            continue;
        };
        for src_vtep in all_sbd_vteps {
            let remote_sbd_rxs: Vec<_> = rx_records
                .iter()
                .filter(|(vtep, _, _)| vtep != src_vtep)
                .collect();
            if remote_sbd_rxs.is_empty() {
                continue;
            }
            let mut smet_peers: Vec<String> =
                remote_sbd_rxs.iter().map(|(v, _, _)| v.clone()).collect();
            smet_peers.sort();
            smet_peers.dedup();

            if !out_smet
                .iter()
                .any(|c| &c.node == src_vtep && c.group == group && c.source == source)
            {
                push_smet_comparison(
                    out_smet,
                    src_vtep,
                    sbd_vni,
                    group,
                    source,
                    peers_except(all_sbd_vteps, src_vtep),
                    smet_peers.clone(),
                    Some(sbd_vni),
                );
            }

            stitch_evpn_vtep_mfib(
                snapshot,
                mfibs,
                src_vtep,
                sbd_vni,
                source,
                group,
                &smet_peers,
            );

            for (rx_vtep, rx_iface, rx_vrf) in remote_sbd_rxs {
                upsert_mfib_oif(
                    mfibs,
                    MfibEntry {
                        node: rx_vtep.clone(),
                        vrf: rx_vrf.clone(),
                        source,
                        group,
                        phase: MulticastPhase::ShortestPathTree,
                        iif: IncomingSource::EvpnVxlan {
                            vni: sbd_vni,
                            ingress_vtep: src_vtep.clone(),
                        },
                        oifs: vec![OutgoingTarget::LocalReceiver {
                            iface: rx_iface.clone(),
                        }],
                        rp_addr: None,
                        is_ssm: source.is_some(),
                        rpf_ok: true,
                    },
                    |e| e.group == group && e.source == source,
                    true,
                );
            }
        }
    }
}

fn resolve_vni_vrf(snapshot: &NetworkSnapshot, vtep_name: &str, vni: u32) -> String {
    let Some(dev_cfg) = snapshot.devices().get(vtep_name) else {
        return DEFAULT_VRF.to_string();
    };
    if let Some(vni_cfg) = dev_cfg.neutral.vxlan_vnis().and_then(|v| v.get(&vni)) {
        if let Some(vrf) = &vni_cfg.vrf {
            return vrf.clone();
        }
        if let Some(vid) = vni_cfg.vlan {
            for cand in [
                format!("Vlan{vid}"),
                format!("vlan{vid}"),
                format!("irb.{vid}"),
            ] {
                if let Some(vrf) = dev_cfg.neutral.interfaces.get(&cand).and_then(|i| i.vrf()) {
                    return vrf.to_string();
                }
            }
        }
    }
    DEFAULT_VRF.to_string()
}

fn stitch_evpn_vtep_mfib(
    snapshot: &NetworkSnapshot,
    mfibs: &mut BTreeMap<(String, String), Vec<MfibEntry>>,
    src_vtep: &str,
    vni: u32,
    source: Option<IpAddr>,
    group: IpAddr,
    smet_peers: &[String],
) {
    let src_vrf = resolve_vni_vrf(snapshot, src_vtep, vni);
    let target = snapshot
        .devices()
        .get(src_vtep)
        .and_then(|d| d.neutral.multicast())
        .and_then(|m| m.evpn.as_ref())
        .and_then(|e| e.underlay_tunnel.as_ref())
        .map_or_else(
            || OutgoingTarget::EvpnSmetVteps {
                vni,
                vteps: smet_peers.to_vec(),
            },
            |spec| OutgoingTarget::MvpnPmsi {
                tunnel_kind: spec.kind_name().to_string(),
                egress_pes: smet_peers.to_vec(),
                encap_stack: format_pmsi_stack(spec, vni),
            },
        );
    upsert_mfib_oif(
        mfibs,
        MfibEntry {
            node: src_vtep.to_string(),
            vrf: src_vrf,
            source,
            group,
            phase: MulticastPhase::ShortestPathTree,
            iif: IncomingSource::LocalSource {
                iface: format!("vxlan:vni{vni}"),
            },
            oifs: vec![target],
            rp_addr: None,
            is_ssm: source.is_some(),
            rpf_ok: true,
        },
        |e| e.group == group && (e.source == source || source.is_none()),
        false,
    );

    for rx_vtep in smet_peers {
        let rx_vrf = resolve_vni_vrf(snapshot, rx_vtep, vni);
        if let Some(rx_entries) = mfibs.get_mut(&(rx_vtep.clone(), rx_vrf)) {
            for e in rx_entries.iter_mut() {
                if e.group == group && !e.rpf_ok {
                    e.iif = IncomingSource::EvpnVxlan {
                        vni,
                        ingress_vtep: src_vtep.to_string(),
                    };
                    e.rpf_ok = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Dataplane;
    use crate::multicast::test_helpers::{
        acl_v4, active_src, join, node, p4, snap, v4, vrf, vrf_iface,
    };
    use hier_config_ir::{
        AclAction, BgpProcess, EvpnMulticastConfig, IrLabelMode, MvpnBgpConfig, MvpnBgpNeighbor,
        MvpnVrfConfig, VxlanVniConfig,
    };

    fn oism_cfg() -> EvpnMulticastConfig {
        EvpnMulticastConfig {
            igmp_snooping_proxy: true,
            mld_snooping_proxy: false,
            smet_enabled: true,
            oism_enabled: true,
            sbd_vni: Some(50000),
            underlay_tunnel: None,
        }
    }

    fn mvpn_nbr(peer_ip: IpAddr, rr_client: bool) -> MvpnBgpNeighbor {
        MvpnBgpNeighbor {
            peer_ip,
            activate_v4: true,
            activate_v6: false,
            route_reflector_client: rr_client,
            route_policy_in: None,
            route_policy_out: None,
        }
    }

    #[test]
    fn evpn_oism_sbd_inter_subnet_routing_and_per_vlan_smet_isolation() {
        let mut vtep1 = node("vtep1", &[("Vlan10", p4(10, 10, 0, 1, 24))]);
        vtep1
            .overlays_mut()
            .vxlan_vnis
            .insert(10010, VxlanVniConfig::l2(10010, 10));
        let m1 = vtep1.multicast_mut();
        m1.default_vrf_mut().enabled = true;
        m1.default_vrf_mut().active_sources.push(active_src(
            v4(10, 10, 0, 50),
            v4(239, 77, 1, 1),
            Some("Vlan10"),
            Some(200),
        ));
        m1.evpn = Some(oism_cfg());

        let mut vtep2 = node("vtep2", &[("Vlan20", p4(10, 20, 0, 1, 24))]);
        vtep2
            .overlays_mut()
            .vxlan_vnis
            .insert(10020, VxlanVniConfig::l2(10020, 20));
        let m2 = vtep2.multicast_mut();
        m2.default_vrf_mut().enabled = true;
        m2.interface_mut("Vlan20")
            .static_joins
            .push(join(v4(239, 77, 1, 1)));
        m2.evpn = Some(oism_cfg());

        let mut vtep3 = node("vtep3", &[]);
        vtep3
            .overlays_mut()
            .vxlan_vnis
            .insert(10010, VxlanVniConfig::l2(10010, 10));
        vtep3
            .overlays_mut()
            .vxlan_vnis
            .insert(10020, VxlanVniConfig::l2(10020, 20));
        vtep3.multicast_mut().evpn = Some(oism_cfg());

        let dp = Dataplane::from_snapshot(&snap([
            ("vtep1", vtep1),
            ("vtep2", vtep2),
            ("vtep3", vtep3),
        ]));
        let l2_smet = dp
            .multicast()
            .mvpn
            .evpn_smet
            .iter()
            .find(|c| c.node == "vtep1" && c.vni == 10010)
            .expect("vtep1 VNI 10010 SMET");
        assert!(l2_smet.smet_pruned_vteps.is_empty());
        assert_eq!(l2_smet.pruned_count, 1);

        let dag = dp.trace_multicast(
            "vtep1",
            DEFAULT_VRF,
            v4(10, 10, 0, 50),
            v4(239, 77, 1, 1),
            MulticastPhase::ShortestPathTree,
        );
        assert!(
            dag.delivered_receivers
                .contains(&("vtep2".into(), "Vlan20".into()))
        );
    }

    #[test]
    fn spmsi_acl_max_tunnels_egress_pmsi_iif_and_rr_retain_rt_audit() {
        let make_pe = |name: &str, lo: u8, rr_ip: IpAddr| {
            let mut pe = node(name, &[("Loopback0", p4(10, 0, 0, lo, 32))]);
            pe.routing.bgp_processes.push(BgpProcess::new(65001));
            pe.vrfs.insert(
                "V1".into(),
                vrf("V1", Some(&format!("65001:{lo}")), Some("65001:100")),
            );
            pe.interfaces.insert(
                "Ethernet0".into(),
                vrf_iface("Ethernet0", p4(10, 10, lo, 1, 24), "V1"),
            );
            pe.multicast_mut().mvpn_bgp = Some(MvpnBgpConfig {
                neighbors: vec![mvpn_nbr(rr_ip, false)],
                retain_route_target_all: false,
            });
            pe
        };

        let mut pe1 = make_pe("pe1", 1, v4(10, 0, 0, 99));
        pe1.security_mut().ipv4_acls.insert(
            "SPMSI_G1".into(),
            acl_v4(
                "SPMSI_G1",
                &[(AclAction::Permit, Some(p4(239, 1, 1, 1, 32)))],
            ),
        );
        let mv1 = pe1.multicast_mut().vrf_mut("V1");
        mv1.enabled = true;
        mv1.mvpn = Some(MvpnVrfConfig {
            mode: MvpnSignalingMode::BgpNgMvpnRfc6514,
            umh_selection: UmhSelection::BgpSingleForwarder,
            auto_discovery_only: false,
            rpt_spt_mode: true,
            vrf_import_rt_override: None,
            default_mdt_or_ipmsi: Some(PmsiTunnelSpec::IngressReplication {
                label_mode: IrLabelMode::PerVrf,
            }),
            data_mdt_or_spmsi: vec![SPmsiPolicySpec {
                name: "ONLY_ONE".into(),
                c_source_prefix: None,
                c_group_prefix: None,
                acl_match: Some("SPMSI_G1".into()),
                threshold_kbps: Some(100),
                tunnel: PmsiTunnelSpec::IngressReplication {
                    label_mode: IrLabelMode::PerTunnel,
                },
                max_tunnels: Some(1),
            }],
        });
        mv1.active_sources.extend([
            active_src(
                v4(10, 10, 1, 10),
                v4(239, 1, 1, 1),
                Some("Ethernet0"),
                Some(500),
            ),
            active_src(
                v4(10, 10, 1, 11),
                v4(239, 1, 1, 1),
                Some("Ethernet0"),
                Some(500),
            ),
        ]);

        let mut pe2 = make_pe("pe2", 2, v4(10, 0, 0, 99));
        pe2.multicast_mut().vrf_mut("V1").mvpn = Some(MvpnVrfConfig::default());
        pe2.multicast_mut()
            .interface_mut("Ethernet0")
            .static_joins
            .push(join(v4(239, 1, 1, 1)));

        let mut rr = node("rr", &[("Loopback0", p4(10, 0, 0, 99, 32))]);
        rr.multicast_mut().mvpn_bgp = Some(MvpnBgpConfig {
            neighbors: vec![
                mvpn_nbr(v4(10, 0, 0, 1), true),
                mvpn_nbr(v4(10, 0, 0, 2), true),
            ],
            retain_route_target_all: false,
        });

        let dp_bad = Dataplane::from_snapshot(&snap([
            ("pe1", pe1.clone()),
            ("pe2", pe2.clone()),
            ("rr", rr.clone()),
        ]));
        assert!(
            dp_bad
                .multicast()
                .mvpn
                .anomalies
                .iter()
                .any(|(_, _, k, _)| k == "mvpn_rr_missing_retain_rt_all")
        );

        rr.multicast_mut().mvpn_bgp_mut().retain_route_target_all = true;
        let dp_ok = Dataplane::from_snapshot(&snap([("pe1", pe1), ("pe2", pe2), ("rr", rr)]));
        assert!(dp_ok.multicast().mvpn.anomalies.is_empty());
        let spmsi_count = dp_ok
            .multicast()
            .mvpn
            .pmsi_bindings
            .iter()
            .filter(|b| b.is_selective)
            .count();
        assert_eq!(spmsi_count, 1, "max_tunnels=1 must cap S-PMSI bindings");
        let pe2_mfib = dp_ok
            .multicast()
            .mfibs
            .get(&("pe2".into(), "V1".into()))
            .expect("pe2 V1 mfib");
        assert!(pe2_mfib.iter().all(|e| e.rpf_ok));
    }
}
