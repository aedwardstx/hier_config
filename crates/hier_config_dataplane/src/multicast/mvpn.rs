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
//! switchover, and EVPN Type-6 `SMET` (`RFC 9251`) / `OISM` (`RFC 9572`) engine.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, MvpnSignalingMode, PmsiTunnelSpec, SPmsiPolicySpec, UmhSelection,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use crate::multicast::mfib::{IncomingSource, MfibEntry, MulticastPhase, OutgoingTarget};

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
/// selective multicast VTEP pruning comparison (with optional `OISM` `RFC 9572`).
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
}

impl MvpnDataplane {
    /// Returns `true` if no MVPN or EVPN SMET state was converged.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.routes.is_empty()
            && self.umh_elections.is_empty()
            && self.pmsi_bindings.is_empty()
            && self.evpn_smet.is_empty()
    }
}

fn device_loopback_ip(dev_cfg: &hier_config_ir::NeutralDeviceConfig) -> IpAddr {
    if let Some(bgp) = dev_cfg.neutral.routing.bgp_processes.first() {
        if let Some(rid) = bgp.router_id {
            return IpAddr::V4(rid);
        }
    }
    for (name, iface) in &dev_cfg.neutral.interfaces {
        if name.to_ascii_lowercase().starts_with("lo") {
            if let Some(p4) = iface.ipv4_addresses().first() {
                return IpAddr::V4(p4.addr());
            }
        }
    }
    for iface in dev_cfg.neutral.interfaces.values() {
        if let Some(p4) = iface.ipv4_addresses().first() {
            return IpAddr::V4(p4.addr());
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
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

fn ip_in_prefix(ip: IpAddr, prefix: IpPrefix) -> bool {
    match (ip, prefix) {
        (IpAddr::V4(v4), IpPrefix::V4(p4)) => {
            let plen = p4.prefix_len();
            if plen == 0 {
                true
            } else {
                let mask = u32::MAX << (32 - u32::from(plen));
                (u32::from(v4) & mask) == (u32::from(p4.addr()) & mask)
            }
        }
        (IpAddr::V6(v6), IpPrefix::V6(p6)) => {
            let plen = p6.prefix_len();
            if plen == 0 {
                true
            } else {
                let mask = u128::MAX << (128 - u32::from(plen));
                (u128::from(v6) & mask) == (u128::from(p6.addr()) & mask)
            }
        }
        _ => false,
    }
}

fn spmsi_policy_matches(
    policy: &SPmsiPolicySpec,
    source: IpAddr,
    group: IpAddr,
    rate_kbps: Option<u64>,
) -> bool {
    if let Some(sp) = policy.c_source_prefix {
        if !ip_in_prefix(source, sp) {
            return false;
        }
    }
    if let Some(gp) = policy.c_group_prefix {
        if !ip_in_prefix(group, gp) {
            return false;
        }
    }
    if let Some(thresh) = policy.threshold_kbps {
        if rate_kbps.unwrap_or(u64::MAX) < thresh {
            return false;
        }
    }
    true
}

fn select_umh(
    candidates: &[(String, IpAddr)],
    algorithm: UmhSelection,
    source: IpAddr,
    group: IpAddr,
) -> Option<(String, IpAddr)> {
    if candidates.is_empty() {
        return None;
    }
    match algorithm {
        UmhSelection::HighestPeIp => candidates.iter().max_by_key(|(_, ip)| *ip).cloned(),
        UmhSelection::BgpSingleForwarder => {
            // Deterministic BGP Single Forwarder: lowest PE name / router-ID order after best-path.
            candidates.iter().min_by_key(|(_, ip)| *ip).cloned()
        }
        UmhSelection::HashSourceGroup => {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for ip in [source, group] {
                match ip {
                    IpAddr::V4(v4) => {
                        for b in v4.octets() {
                            h ^= u64::from(b);
                            h = h.wrapping_mul(0x0100_0000_01b3);
                        }
                    }
                    IpAddr::V6(v6) => {
                        for b in v6.octets() {
                            h ^= u64::from(b);
                            h = h.wrapping_mul(0x0100_0000_01b3);
                        }
                    }
                }
            }
            let idx = (h as usize) % candidates.len();
            candidates.get(idx).cloned()
        }
    }
}

/// Converges BGP `NG-MVPN` (`SAFI 5` Types 1–7), Draft-Rosen GRE MDT, and
/// `EVPN Type-6 SMET` / `OISM`, stitching active provider PMSI and VXLAN SMET
/// targets into `mfibs`.
#[must_use]
pub fn converge_mvpn_and_evpn_smet(
    snapshot: &NetworkSnapshot,
    mfibs: &mut BTreeMap<(String, String), Vec<MfibEntry>>,
) -> MvpnDataplane {
    let mut out = MvpnDataplane::default();
    let mut next_label: u32 = 24_100;

    // Collect metadata for all MVPN-enabled (PE, VRF) pairs.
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
    for info in &pe_vrfs {
        let pmsi = info.mvpn.default_mdt_or_ipmsi.as_ref().map(|spec| {
            let lbl = next_label;
            next_label += 1;
            PmsiTunnelAttribute {
                tunnel_type: spec.rfc6514_tunnel_type(),
                leaf_info_required: spec.requires_leaf_info(),
                mpls_label: Some(lbl),
                tunnel_id: format!("{}:{}:ipmsi", info.pe, info.vrf),
                spec: spec.clone(),
            }
        });
        if info.mvpn.mode != MvpnSignalingMode::DraftRosenGre {
            out.routes.push(MvpnRoute {
                route_type: MvpnRouteType::Type1IntraAsIpmsi,
                rd: info.rd.clone(),
                originating_pe: info.pe.clone(),
                originating_pe_ip: info.pe_ip,
                vrf: info.vrf.clone(),
                source: None,
                group: None,
                rp_addr: None,
                route_targets: info.export_rts.clone(),
                vrf_route_import: Some(info.vrf_route_import.clone()),
                source_as: Some(info.local_as),
                pmsi: pmsi.clone(),
            });
            if is_inter_as {
                out.routes.push(MvpnRoute {
                    route_type: MvpnRouteType::Type2InterAsIpmsi,
                    rd: info.rd.clone(),
                    originating_pe: info.pe.clone(),
                    originating_pe_ip: info.pe_ip,
                    vrf: info.vrf.clone(),
                    source: None,
                    group: None,
                    rp_addr: None,
                    route_targets: info.export_rts.clone(),
                    vrf_route_import: Some(info.vrf_route_import.clone()),
                    source_as: Some(info.local_as),
                    pmsi,
                });
            }
            // Originate Type-5 Source-Active A-D for active (C-S, C-G) sources.
            for src in &info.active_sources {
                out.routes.push(MvpnRoute {
                    route_type: MvpnRouteType::Type5SourceActive,
                    rd: info.rd.clone(),
                    originating_pe: info.pe.clone(),
                    originating_pe_ip: info.pe_ip,
                    vrf: info.vrf.clone(),
                    source: Some(src.source),
                    group: Some(src.group),
                    rp_addr: None,
                    route_targets: info.export_rts.clone(),
                    vrf_route_import: Some(info.vrf_route_import.clone()),
                    source_as: Some(info.local_as),
                    pmsi: None,
                });
            }
        }
    }

    // 2. For every receiver PE join, run UMH election across RT-matching source PEs and originate Type-6/7 joins.
    // Track per-(ingress_pe, vrf, source, group) interested egress PEs.
    let mut joined_leaves: BTreeMap<(String, String, Option<IpAddr>, IpAddr), BTreeSet<String>> =
        BTreeMap::new();

    for rx in &pe_vrfs {
        for (_rx_if, join) in &rx.receiver_joins {
            // Find candidate upstream PEs that export an RT matching rx.import_rts (or same VRF if both RT sets empty).
            let mut candidates: Vec<&PeVrfInfo> = Vec::new();
            for cand in &pe_vrfs {
                if cand.pe == rx.pe {
                    continue;
                }
                let rt_match = if rx.import_rts.is_empty() && cand.export_rts.is_empty() {
                    cand.vrf == rx.vrf
                } else {
                    !rx.import_rts.is_disjoint(&cand.export_rts)
                };
                if !rt_match {
                    continue;
                }
                let has_source = cand
                    .active_sources
                    .iter()
                    .any(|s| s.group == join.group && join.source.is_none_or(|js| js == s.source));
                if has_source || !cand.active_sources.is_empty() {
                    candidates.push(cand);
                }
            }

            let cand_pairs: Vec<(String, IpAddr)> =
                candidates.iter().map(|c| (c.pe.clone(), c.pe_ip)).collect();
            let target_ip = join.source.unwrap_or(join.group);
            let selected = select_umh(&cand_pairs, rx.mvpn.umh_selection, target_ip, join.group);
            let selected_info = selected
                .as_ref()
                .and_then(|(pe, _)| candidates.iter().find(|c| &c.pe == pe).copied());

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
                let mut target_rts = BTreeSet::new();
                target_rts.insert(umh.vrf_route_import.clone());

                if rx.mvpn.mode != MvpnSignalingMode::DraftRosenGre {
                    // Type-6 Shared Tree Join (only in RPT-SPT mode when source is None).
                    if rx.mvpn.rpt_spt_mode
                        && rx.mvpn.mode == MvpnSignalingMode::BgpNgMvpnRfc6514
                        && join.source.is_none()
                    {
                        out.routes.push(MvpnRoute {
                            route_type: MvpnRouteType::Type6SharedTreeJoin,
                            rd: rx.rd.clone(),
                            originating_pe: rx.pe.clone(),
                            originating_pe_ip: rx.pe_ip,
                            vrf: rx.vrf.clone(),
                            source: None,
                            group: Some(join.group),
                            rp_addr: None,
                            route_targets: target_rts.clone(),
                            vrf_route_import: Some(umh.vrf_route_import.clone()),
                            source_as: Some(umh.local_as),
                            pmsi: None,
                        });
                    }

                    // Type-7 Source Tree Join for explicit SSM source or Type-5 active sources on UMH.
                    let mut src_ips: BTreeSet<IpAddr> = BTreeSet::new();
                    if let Some(s) = join.source {
                        src_ips.insert(s);
                    }
                    for s in &umh.active_sources {
                        if s.group == join.group {
                            src_ips.insert(s.source);
                        }
                    }
                    for src_ip in src_ips {
                        out.routes.push(MvpnRoute {
                            route_type: MvpnRouteType::Type7SourceTreeJoin,
                            rd: rx.rd.clone(),
                            originating_pe: rx.pe.clone(),
                            originating_pe_ip: rx.pe_ip,
                            vrf: rx.vrf.clone(),
                            source: Some(src_ip),
                            group: Some(join.group),
                            rp_addr: None,
                            route_targets: target_rts.clone(),
                            vrf_route_import: Some(umh.vrf_route_import.clone()),
                            source_as: Some(umh.local_as),
                            pmsi: None,
                        });
                        joined_leaves
                            .entry((umh.pe.clone(), umh.vrf.clone(), Some(src_ip), join.group))
                            .or_default()
                            .insert(rx.pe.clone());
                    }
                } else {
                    // Draft-Rosen GRE MDT: bind egress PE to ingress PE's Default/Data MDT.
                    for s in &umh.active_sources {
                        if s.group == join.group {
                            joined_leaves
                                .entry((
                                    umh.pe.clone(),
                                    umh.vrf.clone(),
                                    Some(s.source),
                                    join.group,
                                ))
                                .or_default()
                                .insert(rx.pe.clone());
                        }
                    }
                }
            }
        }
    }

    // 3. Build I-PMSI and S-PMSI bindings (with Type-3 S-PMSI A-D and Type-4 Leaf A-D handshakes)
    //    and stitch OutgoingTarget::MvpnPmsi into ingress PE MFIBs!
    for info in &pe_vrfs {
        // I-PMSI binding (all RT-matching remote PEs in this VRF).
        if let Some(ipmsi_spec) = &info.mvpn.default_mdt_or_ipmsi {
            let mut ipmsi_leaves: Vec<String> = pe_vrfs
                .iter()
                .filter(|other| {
                    other.pe != info.pe
                        && if info.export_rts.is_empty() && other.import_rts.is_empty() {
                            other.vrf == info.vrf
                        } else {
                            !info.export_rts.is_disjoint(&other.import_rts)
                        }
                })
                .map(|o| o.pe.clone())
                .collect();
            ipmsi_leaves.sort();
            ipmsi_leaves.dedup();
            if !ipmsi_leaves.is_empty() {
                let lbl = next_label;
                next_label += 1;
                let stack = format_pmsi_stack(ipmsi_spec, lbl);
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

                // Stitch I-PMSI into SharedTree MFIB entries for active sources.
                for src in &info.active_sources {
                    let entry_list = mfibs
                        .entry((info.pe.clone(), info.vrf.clone()))
                        .or_default();
                    let target = OutgoingTarget::MvpnPmsi {
                        tunnel_kind: ipmsi_spec.kind_name().to_string(),
                        egress_pes: ipmsi_leaves.clone(),
                        encap_stack: stack.clone(),
                    };
                    if let Some(existing) = entry_list.iter_mut().find(|e| {
                        e.group == src.group
                            && e.source == Some(src.source)
                            && e.phase == MulticastPhase::SharedTree
                    }) {
                        if !existing.oifs.contains(&target) {
                            existing.oifs.push(target);
                        }
                    } else {
                        entry_list.push(MfibEntry {
                            node: info.pe.clone(),
                            vrf: info.vrf.clone(),
                            source: Some(src.source),
                            group: src.group,
                            phase: MulticastPhase::SharedTree,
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
                        });
                    }
                }
            }
        }

        // Evaluate S-PMSI switchover policies for each active (C-S, C-G) with joined leaves.
        for src in &info.active_sources {
            let Some(leaves_set) = joined_leaves.get(&(
                info.pe.clone(),
                info.vrf.clone(),
                Some(src.source),
                src.group,
            )) else {
                continue;
            };
            let leaves: Vec<String> = leaves_set.iter().cloned().collect();
            let matched_spmsi = info
                .mvpn
                .data_mdt_or_spmsi
                .iter()
                .find(|pol| spmsi_policy_matches(pol, src.source, src.group, src.rate_kbps));

            let (chosen_spec, is_selective) = if let Some(pol) = matched_spmsi {
                (&pol.tunnel, true)
            } else if let Some(def_spec) = &info.mvpn.default_mdt_or_ipmsi {
                (def_spec, false)
            } else {
                continue;
            };

            let lbl = next_label;
            next_label += 1;
            let stack = format_pmsi_stack(chosen_spec, lbl);

            if is_selective && info.mvpn.mode != MvpnSignalingMode::DraftRosenGre {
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
                out.routes.push(MvpnRoute {
                    route_type: MvpnRouteType::Type3SpmsiAd,
                    rd: info.rd.clone(),
                    originating_pe: info.pe.clone(),
                    originating_pe_ip: info.pe_ip,
                    vrf: info.vrf.clone(),
                    source: Some(src.source),
                    group: Some(src.group),
                    rp_addr: None,
                    route_targets: info.export_rts.clone(),
                    vrf_route_import: Some(info.vrf_route_import.clone()),
                    source_as: Some(info.local_as),
                    pmsi: Some(pta.clone()),
                });
                // Emit Type-4 Leaf A-D responses from every interested egress PE when LIR is set.
                if chosen_spec.requires_leaf_info() {
                    for leaf_pe in &leaves {
                        if let Some(leaf_info) = pe_vrfs
                            .iter()
                            .find(|p| &p.pe == leaf_pe && p.vrf == info.vrf)
                        {
                            let mut leaf_rts = BTreeSet::new();
                            leaf_rts.insert(info.vrf_route_import.clone());
                            out.routes.push(MvpnRoute {
                                route_type: MvpnRouteType::Type4LeafAd,
                                rd: leaf_info.rd.clone(),
                                originating_pe: leaf_info.pe.clone(),
                                originating_pe_ip: leaf_info.pe_ip,
                                vrf: leaf_info.vrf.clone(),
                                source: Some(src.source),
                                group: Some(src.group),
                                rp_addr: None,
                                route_targets: leaf_rts,
                                vrf_route_import: Some(info.vrf_route_import.clone()),
                                source_as: Some(leaf_info.local_as),
                                pmsi: Some(pta.clone()),
                            });
                        }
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

            // Stitch SPT MFIB entry on ingress PE toward joined leaf PEs.
            let target = OutgoingTarget::MvpnPmsi {
                tunnel_kind: chosen_spec.kind_name().to_string(),
                egress_pes: leaves,
                encap_stack: stack,
            };
            let entry_list = mfibs
                .entry((info.pe.clone(), info.vrf.clone()))
                .or_default();
            if let Some(existing) = entry_list.iter_mut().find(|e| {
                e.group == src.group
                    && e.source == Some(src.source)
                    && e.phase == MulticastPhase::ShortestPathTree
            }) {
                if !existing.oifs.contains(&target) {
                    existing.oifs.push(target);
                }
            } else {
                entry_list.push(MfibEntry {
                    node: info.pe.clone(),
                    vrf: info.vrf.clone(),
                    source: Some(src.source),
                    group: src.group,
                    phase: MulticastPhase::ShortestPathTree,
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
                });
            }
        }
    }

    // 4. EVPN Type-6 SMET (RFC 9251) vs. Type-3 IMET BUM flood-list pruning & OISM (RFC 9572).
    converge_evpn_smet(snapshot, mfibs, &mut out.evpn_smet);

    out
}

fn converge_evpn_smet(
    snapshot: &NetworkSnapshot,
    mfibs: &mut BTreeMap<(String, String), Vec<MfibEntry>>,
    out_smet: &mut Vec<EvpnSmetComparison>,
) {
    // Map VNI -> all VTEPs participating in that VNI (Type-3 IMET flood set).
    let mut vni_vteps: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    // Map (VNI, group, source) -> VTEPs with local IGMP/MLD joins (Type-6 SMET set).
    let mut smet_joins: BTreeMap<(u32, IpAddr, Option<IpAddr>), BTreeSet<String>> = BTreeMap::new();

    for (dev_name, dev_cfg) in snapshot.devices() {
        for &vni_id in dev_cfg
            .neutral
            .vxlan_vnis()
            .into_iter()
            .flat_map(|m| m.keys())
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
        if !evpn.smet_enabled && !evpn.igmp_snooping_proxy {
            continue;
        }
        for icfg in mcast.interfaces.values() {
            for join in icfg.static_joins.iter().chain(icfg.igmp_join_groups.iter()) {
                for &vni_id in dev_cfg
                    .neutral
                    .vxlan_vnis()
                    .into_iter()
                    .flat_map(|m| m.keys())
                {
                    smet_joins
                        .entry((vni_id, join.group, join.source))
                        .or_default()
                        .insert(dev_name.clone());
                }
            }
        }
    }

    for ((vni, group, source), joined_vteps) in &smet_joins {
        let Some(all_vteps) = vni_vteps.get(vni) else {
            continue;
        };
        for src_vtep in all_vteps {
            let imet_peers: Vec<String> = all_vteps
                .iter()
                .filter(|v| *v != src_vtep)
                .cloned()
                .collect();
            let smet_peers: Vec<String> = joined_vteps
                .iter()
                .filter(|v| *v != src_vtep)
                .cloned()
                .collect();
            if smet_peers.is_empty() {
                continue;
            }
            let oism_sbd_vni = snapshot
                .devices()
                .get(src_vtep)
                .and_then(|d| d.neutral.multicast())
                .and_then(|m| m.evpn.as_ref())
                .filter(|e| e.oism_enabled)
                .and_then(|e| e.sbd_vni);
            let pruned_count = imet_peers.len().saturating_sub(smet_peers.len());
            out_smet.push(EvpnSmetComparison {
                node: src_vtep.clone(),
                vni: *vni,
                group: *group,
                source: *source,
                imet_flood_vteps: imet_peers,
                smet_pruned_vteps: smet_peers.clone(),
                oism_sbd_vni,
                pruned_count,
            });

            // Stitch selective SMET VTEPs into ingress VTEP MFIB.
            let target = OutgoingTarget::EvpnSmetVteps {
                vni: *vni,
                vteps: smet_peers,
            };
            let list = mfibs
                .entry((src_vtep.clone(), DEFAULT_VRF.to_string()))
                .or_default();
            if let Some(existing) = list
                .iter_mut()
                .find(|e| e.group == *group && e.source == *source)
            {
                if !existing.oifs.contains(&target) {
                    existing.oifs.push(target);
                }
            } else {
                list.push(MfibEntry {
                    node: src_vtep.clone(),
                    vrf: DEFAULT_VRF.to_string(),
                    source: *source,
                    group: *group,
                    phase: MulticastPhase::ShortestPathTree,
                    iif: IncomingSource::LocalSource {
                        iface: format!("vxlan:vni{vni}"),
                    },
                    oifs: vec![target],
                    rp_addr: None,
                    is_ssm: source.is_some(),
                    rpf_ok: true,
                });
            }
        }
    }
}
