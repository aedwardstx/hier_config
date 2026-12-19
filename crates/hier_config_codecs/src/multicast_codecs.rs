#![allow(
    clippy::doc_markdown,
    clippy::cognitive_complexity,
    clippy::too_many_lines,
    clippy::format_push_string,
    clippy::collapsible_if,
    clippy::needless_continue,
    clippy::match_same_arms
)]
//! Multi-vendor bidirectional IP, BGP (`MBGP` / `NG-MVPN` / `EVPN SMET`), and
//! MPLS (`mLDP` / `RSVP-TE P2MP` / `SR Tree-SID` / `BIER`) multicast codecs.
//!
//! Covers Cisco IOS/IOS-XE, Cisco IOS-XR, Cisco NX-OS, Arista EOS, Juniper Junos,
//! Nokia SR Linux, Nokia SR-OS, FRR/Cumulus, Aruba AOS-CX, Huawei VRP, HP Comware5,
//! VyOS, and baseline PIM/IGMP on remaining built-in [`Platform`] variants with
//! strict `lower(emit(m)) == m` reversibility and [`SecretValue`] redaction.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::{
    BierEncap, BierSubDomainConfig, BierUnderlay, BitStringLength, BsrCandidate, ConsumedNodes,
    DEFAULT_BSR_HASH_MASK_LEN_V4, DEFAULT_BSR_PRIORITY, DEFAULT_MULTICAST_TTL_THRESHOLD,
    DEFAULT_PIM_DR_PRIORITY, DEFAULT_PIM_HELLO_INTERVAL_SECS, DEFAULT_RP_CANDIDATE_PRIORITY,
    DEFAULT_VRF, IgmpSnoopingVlanConfig, IgmpSsmMap, IrLabelMode, LabelBlock, MbgpNeighbor,
    MsdpPeer, MulticastConfig, MulticastEcmpMode, MulticastGroupJoin, MvpnBgpNeighbor,
    MvpnSignalingMode, NeutralConfig, PimMode, PmsiTunnelSpec, RenderError, RpCandidate,
    RpfLookupMode, RsvpP2mpTunnel, SPmsiPolicySpec, SecretValue, SptThreshold, SrReplicationBranch,
    SrReplicationNode, SrTreePolicy, StaticMroute, StaticRpEntry, TeMetricType, UmhSelection,
    VrfMulticastConfig,
};

fn ensure_child(tree: &mut Tree, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
    if let Some(existing) = tree.get_child_by_text(parent, text) {
        Ok(existing)
    } else {
        Ok(tree.add_child(parent, text, false, false)?)
    }
}

fn parse_ip_prefix(s: &str) -> Option<hier_config_ir::IpPrefix> {
    if let Ok(p) = s.parse::<hier_config_ir::IpPrefix>() {
        return Some(p);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => hier_config_ir::Ipv4Prefix::new(v4, 32)
                .ok()
                .map(hier_config_ir::IpPrefix::V4),
            IpAddr::V6(v6) => hier_config_ir::Ipv6Prefix::new(v6, 128)
                .ok()
                .map(hier_config_ir::IpPrefix::V6),
        };
    }
    None
}

fn parse_v4_prefix_from_mask(net_s: &str, mask_s: &str) -> Option<hier_config_ir::Ipv4Prefix> {
    let net: Ipv4Addr = net_s.parse().ok()?;
    let mask: Ipv4Addr = mask_s.parse().ok()?;
    let bits = u32::from(mask);
    let plen = u8::try_from(bits.leading_ones()).ok()?;
    let expected = if plen == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(plen))
    };
    if bits != expected {
        return None;
    }
    hier_config_ir::Ipv4Prefix::new(net, plen).ok()
}

fn find_kw_value<'a>(tokens: &'a [&'a str], kw: &str) -> Option<&'a str> {
    tokens
        .iter()
        .position(|t| t.eq_ignore_ascii_case(kw))
        .and_then(|idx| tokens.get(idx + 1).copied())
}

fn has_kw(tokens: &[&str], kw: &str) -> bool {
    tokens.iter().any(|t| t.eq_ignore_ascii_case(kw))
}

fn parse_pim_mode(tok: &str) -> Option<PimMode> {
    match tok.to_ascii_lowercase().as_str() {
        "sparse-mode" | "sparse" | "sm" => Some(PimMode::Sparse),
        "sparse-dense-mode" | "sparse-dense" => Some(PimMode::SparseDense),
        "dense-mode" | "dense" | "dm" => Some(PimMode::Dense),
        "ssm" | "ssm-only" => Some(PimMode::SsmOnly),
        "bidir" | "bidir-mode" => Some(PimMode::Bidir),
        "passive" | "silent" => Some(PimMode::Passive),
        _ => None,
    }
}

const fn cisco_pim_mode_str(mode: PimMode) -> &'static str {
    match mode {
        PimMode::Sparse => "sparse-mode",
        PimMode::SparseDense => "sparse-dense-mode",
        PimMode::Dense => "dense-mode",
        PimMode::SsmOnly => "ssm",
        PimMode::Bidir => "bidir-mode",
        PimMode::Passive => "passive",
    }
}

fn parse_rpf_mode(tok: &str) -> Option<RpfLookupMode> {
    match tok.to_ascii_lowercase().as_str() {
        "unicast-only" | "unicast" => Some(RpfLookupMode::UnicastOnly),
        "mbgp" | "mbgp-first" => Some(RpfLookupMode::MbgpFirst),
        "static-mroute" | "static-mroute-first" => Some(RpfLookupMode::StaticMrouteFirst),
        "longest-prefix" | "all" => Some(RpfLookupMode::LongestPrefixAcrossAll),
        _ => None,
    }
}

const fn rpf_mode_str(mode: RpfLookupMode) -> &'static str {
    match mode {
        RpfLookupMode::UnicastOnly => "unicast-only",
        RpfLookupMode::MbgpFirst => "mbgp",
        RpfLookupMode::StaticMrouteFirst => "static-mroute",
        RpfLookupMode::LongestPrefixAcrossAll => "longest-prefix",
    }
}

fn parse_umh_mode(tok: &str) -> Option<UmhSelection> {
    match tok.to_ascii_lowercase().as_str() {
        "highest-pe-ip" | "highest-ip" => Some(UmhSelection::HighestPeIp),
        "hash-source-group" | "c-multicast-routing" | "hash" => Some(UmhSelection::HashSourceGroup),
        "bgp-single-forwarder" | "single-forwarder" | "unicast-umh-election" => {
            Some(UmhSelection::BgpSingleForwarder)
        }
        _ => None,
    }
}

const fn umh_mode_str(mode: UmhSelection) -> &'static str {
    match mode {
        UmhSelection::HighestPeIp => "highest-pe-ip",
        UmhSelection::HashSourceGroup => "hash-source-group",
        UmhSelection::BgpSingleForwarder => "bgp-single-forwarder",
    }
}

fn parse_te_metric_type(tok: &str) -> TeMetricType {
    match tok.to_ascii_lowercase().as_str() {
        "igp" => TeMetricType::Igp,
        "delay" => TeMetricType::Delay,
        "hopcount" | "hop-count" => TeMetricType::HopCount,
        _ => TeMetricType::Te,
    }
}

const fn te_metric_type_str(mt: TeMetricType) -> &'static str {
    match mt {
        TeMetricType::Igp => "igp",
        TeMetricType::Te => "te",
        TeMetricType::Delay => "delay",
        TeMetricType::HopCount => "hop-count",
    }
}

fn parse_bier_underlay(tok: &str) -> BierUnderlay {
    match tok.to_ascii_lowercase().as_str() {
        "ospf" => BierUnderlay::Ospf,
        "bgp" => BierUnderlay::Bgp,
        _ => BierUnderlay::Isis,
    }
}

const fn bier_underlay_str(u: BierUnderlay) -> &'static str {
    match u {
        BierUnderlay::Isis => "isis",
        BierUnderlay::Ospf => "ospf",
        BierUnderlay::Bgp => "bgp",
    }
}

fn append_structure_refs(model: &mut NeutralConfig) {
    let Some(mcast) = model.multicast() else {
        return;
    };
    let refs = mcast.collect_structure_refs();
    for r in refs {
        if !model
            .structure_references_mut()
            .iter()
            .any(|existing| existing.target == r.target && existing.context == r.context)
        {
            model.structure_references_mut().push(r);
        }
    }
}

/// Lowers platform-specific multicast, MBGP (`SAFI 2`), NG-MVPN (`SAFI 5`),
/// MPLS P2MP/BIER, and EVPN SMET/OISM stanzas from `tree` into `model.multicast`.
pub fn lower_platform_multicast(
    platform: Platform,
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    match platform {
        Platform::CiscoXr => lower_xr_multicast(tree, model, consumed),
        Platform::JuniperJunos => lower_junos_multicast(tree, model, consumed),
        Platform::AristaEos => lower_eos_multicast(tree, model, consumed),
        Platform::CiscoNxos => lower_nxos_multicast(tree, model, consumed),
        Platform::NokiaSrl => lower_srl_multicast(tree, model, consumed),
        Platform::ArubaAoscx => lower_aoscx_multicast(tree, model, consumed),
        Platform::HuaweiVrp | Platform::HpComware5 => lower_vrp_multicast(tree, model, consumed),
        Platform::Vyos => lower_vyos_multicast(tree, model, consumed),
        Platform::CiscoIos
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::FortinetFortios
        | Platform::Generic => lower_cisco_ios_multicast(tree, model, consumed),
    }
    if model.multicast().is_some_and(MulticastConfig::is_empty) {
        model.routing.multicast = None;
    } else {
        append_structure_refs(model);
    }
}

/// Emits vendor-specific multicast, MBGP, NG-MVPN, MPLS P2MP/BIER, and EVPN SMET
/// stanzas from `model.multicast` into `tree`.
///
/// # Errors
/// Propagates tree insertion errors as [`RenderError`].
pub fn emit_platform_multicast(
    platform: Platform,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    let Some(mcast) = model.multicast() else {
        return Ok(());
    };
    if mcast.is_empty() {
        return Ok(());
    }
    match platform {
        Platform::CiscoXr => emit_xr_multicast(mcast, model, tree),
        Platform::JuniperJunos => emit_junos_multicast(mcast, model, tree),
        Platform::AristaEos => emit_eos_multicast(mcast, model, tree),
        Platform::CiscoNxos => emit_nxos_multicast(mcast, model, tree),
        Platform::NokiaSrl => emit_srl_multicast(mcast, tree),
        Platform::ArubaAoscx => emit_aoscx_multicast(mcast, model, tree),
        Platform::HuaweiVrp | Platform::HpComware5 => emit_vrp_multicast(mcast, model, tree),
        Platform::Vyos => emit_vyos_multicast(mcast, tree),
        Platform::CiscoIos
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::FortinetFortios
        | Platform::Generic => emit_cisco_ios_multicast(mcast, model, tree),
    }
}

// ---------------------------------------------------------------------------
// Cisco IOS / IOS-XE (and Cisco-like baseline platforms)
// ---------------------------------------------------------------------------

fn lower_cisco_ios_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        match toks.as_slice() {
            ["ip", "multicast-routing", ..] => {
                let vrf_name = find_kw_value(&toks, "vrf").unwrap_or(DEFAULT_VRF);
                model.multicast_mut().vrf_mut(vrf_name).enabled = true;
                consumed.mark(nid);
            }
            ["ipv6", "multicast-routing", ..] => {
                let vrf_name = find_kw_value(&toks, "vrf").unwrap_or(DEFAULT_VRF);
                model.multicast_mut().vrf_mut(vrf_name).ipv6_enabled = true;
                consumed.mark(nid);
            }
            ["ip", "multicast", ..] => {
                let (vrf_name, rest) = if toks.len() >= 4 && toks[2].eq_ignore_ascii_case("vrf") {
                    (toks[3], &toks[4..])
                } else {
                    (DEFAULT_VRF, &toks[2..])
                };
                match rest {
                    ["multipath", ..] => {
                        let mode = if has_kw(rest, "s-g-hash") {
                            MulticastEcmpMode::SourceGroupHash
                        } else {
                            MulticastEcmpMode::SourceHash
                        };
                        model.multicast_mut().vrf_mut(vrf_name).multipath_mode = mode;
                        consumed.mark(nid);
                    }
                    ["rpf", "select", mode_s, ..] => {
                        if let Some(rm) = parse_rpf_mode(mode_s) {
                            model.multicast_mut().vrf_mut(vrf_name).rpf_lookup_mode = rm;
                            consumed.mark(nid);
                        }
                    }
                    _ => {}
                }
            }
            ["ip", "pim", ..] => {
                if lower_cisco_pim_global_line(&toks, model, false) {
                    consumed.mark(nid);
                }
            }
            ["ipv6", "pim", ..] => {
                if lower_cisco_pim_global_line(&toks, model, true) {
                    consumed.mark(nid);
                }
            }
            ["ip", "mroute", ..] => {
                if lower_cisco_mroute_line(&toks, model, false) {
                    consumed.mark(nid);
                }
            }
            ["ipv6", "mroute", ..] => {
                if lower_cisco_mroute_line(&toks, model, true) {
                    consumed.mark(nid);
                }
            }
            ["ip", "msdp", ..] => {
                if lower_cisco_msdp_line(&toks, model) {
                    consumed.mark(nid);
                }
            }
            ["no", "ip", "igmp", "snooping", ..] | ["ip", "igmp", "snooping", ..] => {
                if lower_cisco_igmp_snooping_line(&toks, model) {
                    consumed.mark(nid);
                }
            }
            ["mpls", "mldp", ..] => {
                let mpls = model.multicast_mut().mpls_mut();
                if has_kw(&toks, "mofrr") {
                    mpls.mldp_mofrr = true;
                } else if has_kw(&toks, "recursive-fec") {
                    mpls.mldp_recursive_fec = true;
                } else if has_kw(&toks, "in-band") {
                    mpls.mldp_in_band = true;
                } else {
                    mpls.mldp_enabled = true;
                }
                consumed.mark(nid);
            }
            ["mpls", "traffic-eng", "p2mp-tunnel", ..] => {
                if lower_flat_rsvp_p2mp_line(&toks[3..], model) {
                    consumed.mark(nid);
                }
            }
            ["segment-routing", "traffic-eng", "p2mp-policy", ..] => {
                if lower_flat_sr_tree_policy_line(tree, nid, &toks[3..], model, consumed) {
                    consumed.mark(nid);
                }
            }
            ["bier"] => {
                lower_xr_bier_block(tree, nid, model, consumed);
            }
            ["evpn"] => {
                lower_evpn_multicast_block(tree, nid, model, consumed);
            }
            ["interface", iface_name, ..] => {
                lower_cisco_interface_multicast(tree, nid, iface_name, model, consumed);
            }
            ["vrf", "definition", vrf_name] | ["ip", "vrf", vrf_name] => {
                lower_cisco_vrf_mdt(tree, nid, vrf_name, model, consumed);
            }
            ["router", "bgp", _asn] => {
                lower_cisco_bgp_multicast(tree, nid, model, consumed);
            }
            _ => {}
        }
    }
}

fn lower_evpn_multicast_block(
    tree: &Tree,
    evpn_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut all_ok = true;
    let mut touched = false;
    for cid in tree.arena[evpn_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let ctoks: Vec<&str> = child.text.split_whitespace().collect();
        match ctoks.as_slice() {
            ["igmp-snooping", "proxy", "smet"] => {
                let evpn = model.multicast_mut().evpn_mut();
                evpn.igmp_snooping_proxy = true;
                evpn.smet_enabled = true;
                touched = true;
                consumed.mark(cid);
            }
            ["igmp-snooping", "proxy"] => {
                model.multicast_mut().evpn_mut().igmp_snooping_proxy = true;
                touched = true;
                consumed.mark(cid);
            }
            ["mld-snooping", "proxy"] => {
                model.multicast_mut().evpn_mut().mld_snooping_proxy = true;
                touched = true;
                consumed.mark(cid);
            }
            ["smet"] => {
                model.multicast_mut().evpn_mut().smet_enabled = true;
                touched = true;
                consumed.mark(cid);
            }
            ["oism", tail @ ..] => {
                let evpn = model.multicast_mut().evpn_mut();
                evpn.oism_enabled = true;
                if let Some(vni_s) = find_kw_value(tail, "sbd-vni") {
                    evpn.sbd_vni = vni_s.parse().ok();
                }
                touched = true;
                consumed.mark(cid);
            }
            ["underlay-tunnel", tail @ ..] => {
                if let Some(spec) = parse_pmsi_spec_tokens(tail) {
                    model.multicast_mut().evpn_mut().underlay_tunnel = Some(spec);
                    touched = true;
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            }
            _ => all_ok = false,
        }
    }
    if touched && all_ok {
        consumed.mark(evpn_id);
    }
}

fn lower_flat_rsvp_p2mp_line(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let Some(name) = toks.first().copied() else {
        return false;
    };
    let tunnel_id = find_kw_value(toks, "id")
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(1);
    let source = find_kw_value(toks, "source").and_then(|s| s.parse::<IpAddr>().ok());
    let metric_type = find_kw_value(toks, "metric").map_or(TeMetricType::Te, parse_te_metric_type);
    let affinity_include = find_kw_value(toks, "affinity-include")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let affinity_exclude = find_kw_value(toks, "affinity-exclude")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let bandwidth_kbps = find_kw_value(toks, "bandwidth").and_then(|s| s.parse::<u64>().ok());
    let fast_reroute_link_node = has_kw(toks, "fast-reroute");
    let leaves = find_kw_value(toks, "leaves").map_or_default(|csv| {
        csv.split(',')
            .filter_map(|x| x.parse::<Ipv4Addr>().ok())
            .collect()
    });

    model
        .multicast_mut()
        .mpls_mut()
        .rsvp_p2mp_tunnels
        .push(RsvpP2mpTunnel {
            name: name.to_string(),
            tunnel_id,
            source,
            leaves,
            metric_type,
            affinity_include,
            affinity_exclude,
            bandwidth_kbps,
            fast_reroute_link_node,
        });
    true
}

fn lower_flat_sr_tree_policy_line(
    tree: &Tree,
    pol_id: NodeId,
    toks: &[&str],
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let Some(id_s) = toks.first().copied() else {
        return false;
    };
    let Ok(tree_id) = id_s.parse::<u32>() else {
        return false;
    };
    let Some(root_ip) = find_kw_value(toks, "root").and_then(|s| s.parse::<IpAddr>().ok()) else {
        return false;
    };
    let leaves: BTreeSet<IpAddr> = find_kw_value(toks, "leaves")
        .map_or_default(|csv| csv.split(',').filter_map(|x| x.parse().ok()).collect());

    let mut replication_segments = std::collections::BTreeMap::new();
    for cid in tree.arena[pol_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let ct: Vec<&str> = child.text.split_whitespace().collect();
        if let ["node", node_name, tail @ ..] = ct.as_slice() {
            let incoming_label = find_kw_value(tail, "in-label").and_then(|s| s.parse().ok());
            let incoming_srv6_sid = find_kw_value(tail, "in-sid").and_then(|s| s.parse().ok());
            let is_leaf = has_kw(tail, "leaf");
            let mut downstream_branches = Vec::new();
            for gcid in tree.arena[cid].children.iter() {
                if let Some(gc) = tree.get(gcid) {
                    let gt: Vec<&str> = gc.text.split_whitespace().collect();
                    if let ["branch", nh_s, btail @ ..] = gt.as_slice() {
                        if let Ok(next_hop) = nh_s.parse::<IpAddr>() {
                            downstream_branches.push(SrReplicationBranch {
                                next_hop,
                                out_iface: find_kw_value(btail, "iface").map(str::to_string),
                                out_label: find_kw_value(btail, "out-label")
                                    .and_then(|s| s.parse().ok()),
                                out_srv6_sid: find_kw_value(btail, "out-sid")
                                    .and_then(|s| s.parse().ok()),
                            });
                            consumed.mark(gcid);
                        }
                    }
                }
            }
            replication_segments.insert(
                (*node_name).to_string(),
                SrReplicationNode {
                    incoming_label,
                    incoming_srv6_sid,
                    downstream_branches,
                    is_leaf,
                },
            );
            consumed.mark(cid);
        }
    }

    model
        .multicast_mut()
        .mpls_mut()
        .sr_p2mp_policies
        .push(SrTreePolicy {
            tree_id,
            root: root_ip,
            leaves,
            replication_segments,
        });
    true
}

fn lower_cisco_pim_global_line(toks: &[&str], model: &mut NeutralConfig, is_v6: bool) -> bool {
    let (vrf_name, rest) = if toks.len() >= 4 && toks[2].eq_ignore_ascii_case("vrf") {
        (toks[3], &toks[4..])
    } else {
        (DEFAULT_VRF, &toks[2..])
    };
    if rest.is_empty() {
        return false;
    }
    let vrf = model.multicast_mut().vrf_mut(vrf_name);
    match rest {
        ["rp-address", ip_s, tail @ ..] => {
            let Ok(rp_addr) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let bidir = has_kw(tail, "bidir");
            let override_dynamic = has_kw(tail, "override");
            let mut group_prefixes = Vec::new();
            let mut group_acl = None;
            let mut idx = 0usize;
            while idx < tail.len() {
                let tok = tail[idx];
                if tok.eq_ignore_ascii_case("bidir") || tok.eq_ignore_ascii_case("override") {
                    idx += 1;
                } else if tok.eq_ignore_ascii_case("group-prefix") {
                    if let Some(ps) = tail.get(idx + 1).and_then(|s| parse_ip_prefix(s)) {
                        group_prefixes.push(ps);
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                } else {
                    if group_acl.is_none() {
                        group_acl = Some(tok.to_string());
                    }
                    idx += 1;
                }
            }
            vrf.rp_config.static_rps.push(StaticRpEntry {
                rp_addr,
                group_acl,
                group_prefixes,
                bidir,
                override_dynamic,
            });
            true
        }
        ["ssm", "default"] => {
            vrf.ssm_enabled = true;
            true
        }
        ["ssm", "range", acl] => {
            vrf.ssm_enabled = true;
            vrf.ssm_policy_acl = Some((*acl).to_string());
            true
        }
        ["ssm", "range-prefix", pfx_s] => {
            if let Some(p) = parse_ip_prefix(pfx_s) {
                vrf.ssm_enabled = true;
                match p {
                    hier_config_ir::IpPrefix::V4(v4) => vrf.ssm_ranges_v4.push(v4),
                    hier_config_ir::IpPrefix::V6(v6) => vrf.ssm_ranges_v6.push(v6),
                }
                return true;
            }
            false
        }
        ["spt-threshold", "infinity", tail @ ..] => {
            if let Some(acl) = find_kw_value(tail, "group-list") {
                vrf.spt_switchover = SptThreshold::InfinityAcl(acl.to_string());
            } else {
                vrf.spt_switchover = SptThreshold::Infinity;
            }
            true
        }
        ["spt-threshold", kbps_s, ..] => {
            if let Ok(kbps) = kbps_s.parse::<u64>() {
                vrf.spt_switchover = if kbps == 0 {
                    SptThreshold::Immediate
                } else {
                    SptThreshold::RateKbps(kbps)
                };
                return true;
            }
            false
        }
        ["bsr-candidate", iface, tail @ ..] => {
            let hash_mask_len = tail
                .first()
                .and_then(|t| t.parse::<u8>().ok())
                .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4);
            let priority = tail
                .get(1)
                .and_then(|t| t.parse::<u8>().ok())
                .unwrap_or(DEFAULT_BSR_PRIORITY);
            let scope_prefix = find_kw_value(tail, "scope-prefix").and_then(parse_ip_prefix);
            vrf.rp_config.bsr_candidate = Some(BsrCandidate {
                source_iface: (*iface).to_string(),
                hash_mask_len,
                priority,
                scope_prefix,
            });
            true
        }
        ["rp-candidate", iface, tail @ ..] => {
            let group_acl = find_kw_value(tail, "group-list").map(str::to_string);
            let priority = find_kw_value(tail, "priority")
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY);
            let holdtime_secs = find_kw_value(tail, "interval")
                .or_else(|| find_kw_value(tail, "holdtime"))
                .and_then(|s| s.parse::<u16>().ok());
            let mut group_prefixes = Vec::new();
            for (i, t) in tail.iter().enumerate() {
                if t.eq_ignore_ascii_case("group-prefix") {
                    if let Some(p) = tail.get(i + 1).and_then(|s| parse_ip_prefix(s)) {
                        group_prefixes.push(p);
                    }
                }
            }
            let bidir = has_kw(tail, "bidir");
            vrf.rp_config.rp_candidates.push(RpCandidate {
                source_iface: (*iface).to_string(),
                group_acl,
                group_prefixes,
                priority,
                bidir,
                holdtime_secs,
            });
            true
        }
        ["send-rp-announce", iface, tail @ ..] => {
            let group_acl = find_kw_value(tail, "group-list").map(str::to_string);
            let priority = find_kw_value(tail, "priority")
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY);
            let holdtime_secs = find_kw_value(tail, "interval")
                .or_else(|| find_kw_value(tail, "holdtime"))
                .and_then(|s| s.parse::<u16>().ok());
            let bidir = has_kw(tail, "bidir");
            let mut group_prefixes = Vec::new();
            for (i, t) in tail.iter().enumerate() {
                if t.eq_ignore_ascii_case("group-prefix") {
                    if let Some(p) = tail.get(i + 1).and_then(|s| parse_ip_prefix(s)) {
                        group_prefixes.push(p);
                    }
                }
            }
            vrf.rp_config.auto_rp_candidates.push(RpCandidate {
                source_iface: (*iface).to_string(),
                group_acl,
                group_prefixes,
                priority,
                bidir,
                holdtime_secs,
            });
            true
        }
        ["send-rp-discovery", iface, ..] => {
            vrf.rp_config.auto_rp_mapping_agent = Some((*iface).to_string());
            true
        }
        ["autorp", "listener"] => {
            vrf.rp_config.auto_rp_listener = true;
            true
        }
        ["embedded-rp"] => {
            vrf.rp_config.embedded_rp_v6 = true;
            true
        }
        ["anycast-rp", rp_s, peer_s] => {
            if let (Ok(rp_ip), Ok(peer_ip)) = (rp_s.parse::<IpAddr>(), peer_s.parse::<IpAddr>()) {
                vrf.rp_config
                    .anycast_rp_peers
                    .entry(rp_ip)
                    .or_default()
                    .insert(peer_ip);
                return true;
            }
            false
        }
        _ => {
            let _ = is_v6;
            false
        }
    }
}

fn lower_cisco_mroute_line(toks: &[&str], model: &mut NeutralConfig, is_v6: bool) -> bool {
    let (vrf_name, rest) = if toks.len() >= 4 && toks[2].eq_ignore_ascii_case("vrf") {
        (toks[3], &toks[4..])
    } else {
        (DEFAULT_VRF, &toks[2..])
    };
    let (source_prefix, tail) = if !is_v6 && rest.len() >= 3 {
        if let Some(p4) = parse_v4_prefix_from_mask(rest[0], rest[1]) {
            (hier_config_ir::IpPrefix::V4(p4), &rest[2..])
        } else if let Some(p) = parse_ip_prefix(rest[0]) {
            (p, &rest[1..])
        } else {
            return false;
        }
    } else if rest.len() >= 2 {
        let Some(p) = parse_ip_prefix(rest[0]) else {
            return false;
        };
        (p, &rest[1..])
    } else {
        return false;
    };
    let mut rpf_neighbor = None;
    let mut rpf_iface = None;
    let mut admin_distance = 0u8;
    for tok in tail {
        if let Ok(ip) = tok.parse::<IpAddr>() {
            rpf_neighbor = Some(ip);
        } else if let Ok(ad) = tok.parse::<u8>() {
            admin_distance = ad;
        } else if rpf_iface.is_none() {
            rpf_iface = Some((*tok).to_string());
        }
    }
    model
        .multicast_mut()
        .vrf_mut(vrf_name)
        .static_mroutes
        .push(StaticMroute {
            source_prefix,
            rpf_neighbor,
            rpf_iface,
            admin_distance,
        });
    true
}

fn ensure_msdp_peer(peers: &mut Vec<MsdpPeer>, peer_ip: IpAddr) -> &mut MsdpPeer {
    if let Some(idx) = peers.iter().position(|p| p.peer_ip == peer_ip) {
        &mut peers[idx]
    } else {
        peers.push(MsdpPeer {
            peer_ip,
            connect_source: None,
            mesh_group: None,
            sa_filter_in: None,
            sa_filter_out: None,
            default_peer: false,
            password: None,
        });
        peers.last_mut().expect("just pushed")
    }
}

fn lower_cisco_msdp_line(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let (vrf_name, rest) = if toks.len() >= 4 && toks[2].eq_ignore_ascii_case("vrf") {
        (toks[3], &toks[4..])
    } else {
        (DEFAULT_VRF, &toks[2..])
    };
    let vrf = model.multicast_mut().vrf_mut(vrf_name);
    let msdp = vrf.msdp.get_or_insert_with(Default::default);
    match rest {
        ["originator-id", iface] => {
            msdp.originator_id = Some((*iface).to_string());
            true
        }
        ["peer", ip_s, tail @ ..] => {
            let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let connect_source = find_kw_value(tail, "connect-source").map(str::to_string);
            let p = ensure_msdp_peer(&mut msdp.peers, peer_ip);
            if connect_source.is_some() {
                p.connect_source = connect_source;
            }
            true
        }
        ["mesh-group", grp, ip_s] => {
            let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            ensure_msdp_peer(&mut msdp.peers, peer_ip).mesh_group = Some((*grp).to_string());
            true
        }
        ["password", "peer", ip_s, tail @ ..] => {
            let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let Some(secret) = tail.last() else {
                return false;
            };
            ensure_msdp_peer(&mut msdp.peers, peer_ip).password = Some(SecretValue::new(*secret));
            true
        }
        ["sa-filter", dir, ip_s, "list", acl] => {
            let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let peer = ensure_msdp_peer(&mut msdp.peers, peer_ip);
            if dir.eq_ignore_ascii_case("in") {
                peer.sa_filter_in = Some((*acl).to_string());
                true
            } else if dir.eq_ignore_ascii_case("out") {
                peer.sa_filter_out = Some((*acl).to_string());
                true
            } else {
                false
            }
        }
        ["default-peer", ip_s, ..] => {
            let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            ensure_msdp_peer(&mut msdp.peers, peer_ip).default_peer = true;
            true
        }
        _ => false,
    }
}

fn lower_cisco_igmp_snooping_line(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let is_negated = toks.first().is_some_and(|t| t.eq_ignore_ascii_case("no"));
    if let Some(vlan_s) = find_kw_value(toks, "vlan") {
        let Ok(vlan_id) = vlan_s.parse::<u16>() else {
            return false;
        };
        let entry = model
            .multicast_mut()
            .igmp_snooping_vlans
            .entry(vlan_id)
            .or_default();
        if is_negated {
            if has_kw(toks, "flood-unknown") {
                entry.flood_unknown_multicast = false;
                return true;
            }
            entry.enabled = false;
            return true;
        }
        if has_kw(toks, "querier") {
            entry.querier_enabled = true;
            if let Some(addr_s) = find_kw_value(toks, "address") {
                entry.querier_ip = addr_s.parse().ok();
            }
            return true;
        }
        if has_kw(toks, "immediate-leave") {
            entry.immediate_leave = true;
            return true;
        }
        if let Some(iface) = find_kw_value(toks, "interface") {
            if has_kw(toks, "mrouter") {
                entry.static_mrouter_ifaces.insert(iface.to_string());
                return true;
            }
            if let Some(grp_s) = find_kw_value(toks, "static") {
                if let Ok(grp) = grp_s.parse::<IpAddr>() {
                    entry
                        .static_member_ports
                        .entry(grp)
                        .or_default()
                        .insert(iface.to_string());
                    return true;
                }
            }
        }
        return true;
    }
    false
}

fn lower_cisco_interface_multicast(
    tree: &Tree,
    iface_id: NodeId,
    iface_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[iface_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["ip", "pim", "bfd"] => {
                model.multicast_mut().interface_mut(iface_name).bfd_enabled = true;
                consumed.mark(cid);
            }
            ["ip", "pim", "query-interval" | "hello-interval", secs_s] => {
                if let Ok(secs) = secs_s.parse::<u16>() {
                    model
                        .multicast_mut()
                        .interface_mut(iface_name)
                        .hello_interval_secs = secs;
                    consumed.mark(cid);
                }
            }
            ["ip", "pim", "authentication-key", sec_s, ..] => {
                model.multicast_mut().interface_mut(iface_name).pim_auth_key =
                    Some(SecretValue::new(*sec_s));
                consumed.mark(cid);
            }
            ["ip", "pim", mode_s] => {
                if let Some(mode) = parse_pim_mode(mode_s) {
                    model.multicast_mut().interface_mut(iface_name).pim_mode = Some(mode);
                    consumed.mark(cid);
                }
            }
            ["ipv6", "pim", mode_s] => {
                if let Some(mode) = parse_pim_mode(mode_s) {
                    model.multicast_mut().interface_mut(iface_name).pim_v6_mode = Some(mode);
                    consumed.mark(cid);
                }
            }
            ["ip", "pim", "dr-priority", prio_s] => {
                if let Ok(prio) = prio_s.parse::<u32>() {
                    model.multicast_mut().interface_mut(iface_name).dr_priority = prio;
                    consumed.mark(cid);
                }
            }
            ["ip", "multicast", "boundary", acl, ..] => {
                model.multicast_mut().interface_mut(iface_name).boundary_acl =
                    Some((*acl).to_string());
                consumed.mark(cid);
            }
            ["ip", "multicast", "ttl-threshold", ttl_s] => {
                if let Ok(ttl) = ttl_s.parse::<u8>() {
                    model
                        .multicast_mut()
                        .interface_mut(iface_name)
                        .ttl_threshold = ttl;
                    consumed.mark(cid);
                }
            }
            ["ip", "igmp", "version", ver_s] => {
                if let Ok(v) = ver_s.parse::<u8>() {
                    model.multicast_mut().interface_mut(iface_name).igmp_version = Some(v);
                    consumed.mark(cid);
                }
            }
            ["ipv6", "mld", "version", ver_s] => {
                if let Ok(v) = ver_s.parse::<u8>() {
                    model.multicast_mut().interface_mut(iface_name).mld_version = Some(v);
                    consumed.mark(cid);
                }
            }
            ["ip", "igmp", "static-group", grp_s, tail @ ..]
            | ["ipv6", "mld", "static-group", grp_s, tail @ ..] => {
                if let Ok(group) = grp_s.parse::<IpAddr>() {
                    let source = find_kw_value(tail, "source").and_then(|s| s.parse().ok());
                    model
                        .multicast_mut()
                        .interface_mut(iface_name)
                        .static_joins
                        .push(MulticastGroupJoin { group, source });
                    consumed.mark(cid);
                }
            }
            ["ip", "igmp", "join-group", grp_s, tail @ ..]
            | ["ipv6", "mld", "join-group", grp_s, tail @ ..] => {
                if let Ok(group) = grp_s.parse::<IpAddr>() {
                    let source = find_kw_value(tail, "source").and_then(|s| s.parse().ok());
                    model
                        .multicast_mut()
                        .interface_mut(iface_name)
                        .igmp_join_groups
                        .push(MulticastGroupJoin { group, source });
                    consumed.mark(cid);
                }
            }
            ["ip", "igmp", "ssm-map", "static", acl, src_s] => {
                if let Ok(source_ip) = src_s.parse::<IpAddr>() {
                    model
                        .multicast_mut()
                        .interface_mut(iface_name)
                        .ssm_maps
                        .push(IgmpSsmMap {
                            group_acl: (*acl).to_string(),
                            source_ip,
                        });
                    consumed.mark(cid);
                }
            }
            _ => {}
        }
    }
}

fn parse_pmsi_spec_tokens(toks: &[&str]) -> Option<PmsiTunnelSpec> {
    match toks {
        ["mpls", "mldp", tail @ ..] => Some(PmsiTunnelSpec::MldpP2mp {
            in_band_signaling: has_kw(tail, "in-band"),
            recursive_fec: has_kw(tail, "recursive-fec"),
        }),
        ["mpls", "rsvp-te", tmpl, ..] => Some(PmsiTunnelSpec::RsvpTeP2mp {
            template_name: (*tmpl).to_string(),
        }),
        ["sr-p2mp", id_s, ..] => id_s
            .parse::<u32>()
            .ok()
            .map(|tree_id| PmsiTunnelSpec::SrTreeSid { tree_id }),
        ["bier", "sub-domain", sd_s, tail @ ..] => {
            let sub_domain_id = sd_s.parse::<u8>().ok()?;
            let bsl = find_kw_value(tail, "bsl")
                .and_then(|s| s.parse::<u16>().ok())
                .and_then(BitStringLength::from_bits)
                .unwrap_or(BitStringLength::Bsl256);
            Some(PmsiTunnelSpec::Bier { sub_domain_id, bsl })
        }
        ["ingress-replication", tail @ ..] => {
            let label_mode = if has_kw(tail, "per-tunnel") {
                IrLabelMode::PerTunnel
            } else {
                IrLabelMode::PerVrf
            };
            Some(PmsiTunnelSpec::IngressReplication { label_mode })
        }
        ["pim-ssm", pool_s, ..] => {
            parse_ip_prefix(pool_s).map(|group_pool| PmsiTunnelSpec::PimSsmProvider { group_pool })
        }
        [grp_s, ..] => {
            if let Ok(group) = grp_s.parse::<IpAddr>() {
                Some(PmsiTunnelSpec::GreDefaultMdt { group })
            } else if grp_s.contains('/') {
                parse_ip_prefix(grp_s)
                    .map(|group_pool| PmsiTunnelSpec::PimSsmProvider { group_pool })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn format_pmsi_spec_tokens(spec: &PmsiTunnelSpec, is_data: bool) -> String {
    match spec {
        PmsiTunnelSpec::GreDefaultMdt { group } => group.to_string(),
        PmsiTunnelSpec::PimSsmProvider { group_pool } => format!("pim-ssm {group_pool}"),
        PmsiTunnelSpec::MldpP2mp {
            in_band_signaling,
            recursive_fec,
        } => {
            let mut s = "mpls mldp".to_string();
            if *in_band_signaling {
                s.push_str(" in-band");
            }
            if *recursive_fec {
                s.push_str(" recursive-fec");
            }
            s
        }
        PmsiTunnelSpec::IngressReplication { label_mode } => match (is_data, label_mode) {
            (false, IrLabelMode::PerTunnel) => "ingress-replication per-tunnel".to_string(),
            (true, IrLabelMode::PerVrf) => "ingress-replication per-vrf".to_string(),
            _ => "ingress-replication".to_string(),
        },
        PmsiTunnelSpec::Bier { sub_domain_id, bsl } => {
            format!("bier sub-domain {sub_domain_id} bsl {}", bsl.bits())
        }
        PmsiTunnelSpec::RsvpTeP2mp { template_name } => format!("mpls rsvp-te {template_name}"),
        PmsiTunnelSpec::SrTreeSid { tree_id } => format!("sr-p2mp {tree_id}"),
    }
}

fn lower_cisco_vrf_mdt(
    tree: &Tree,
    vrf_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[vrf_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["mdt", "default", rest @ ..] => {
                if let Some(spec) = parse_pmsi_spec_tokens(rest) {
                    let mvpn = model
                        .multicast_mut()
                        .vrf_mut(vrf_name)
                        .mvpn
                        .get_or_insert_with(Default::default);
                    if matches!(spec, PmsiTunnelSpec::GreDefaultMdt { .. }) {
                        mvpn.mode = MvpnSignalingMode::DraftRosenGre;
                    }
                    mvpn.default_mdt_or_ipmsi = Some(spec);
                    consumed.mark(cid);
                }
            }
            ["mdt", "overlay", "use-bgp", ..] => {
                let mvpn = model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .mvpn
                    .get_or_insert_with(Default::default);
                if has_kw(&toks, "spt-only") {
                    mvpn.mode = MvpnSignalingMode::BgpNgMvpnSptOnly;
                    mvpn.rpt_spt_mode = false;
                } else {
                    mvpn.mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
                    mvpn.rpt_spt_mode = true;
                }
                consumed.mark(cid);
            }
            ["mdt", "umh-selection", mode_s] => {
                if let Some(um) = parse_umh_mode(mode_s) {
                    model
                        .multicast_mut()
                        .vrf_mut(vrf_name)
                        .mvpn
                        .get_or_insert_with(Default::default)
                        .umh_selection = um;
                    consumed.mark(cid);
                }
            }
            ["mdt", "auto-discovery-only"] => {
                model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .mvpn
                    .get_or_insert_with(Default::default)
                    .auto_discovery_only = true;
                consumed.mark(cid);
            }
            ["mdt", "vrf-route-import", rt] => {
                model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .mvpn
                    .get_or_insert_with(Default::default)
                    .vrf_import_rt_override = Some((*rt).to_string());
                consumed.mark(cid);
            }
            ["mdt", "data", rest @ ..] => {
                let acl_match = find_kw_value(rest, "list").map(str::to_string);
                let threshold_kbps = find_kw_value(rest, "threshold").and_then(|s| s.parse().ok());
                let c_source_prefix =
                    find_kw_value(rest, "source-prefix").and_then(parse_ip_prefix);
                let c_group_prefix = find_kw_value(rest, "group-prefix").and_then(parse_ip_prefix);
                let max_tunnels = find_kw_value(rest, "max-tunnels").and_then(|s| s.parse().ok());
                let explicit_name = find_kw_value(rest, "name").map(str::to_string);

                let tunnel = if let Some(spec) = parse_pmsi_spec_tokens(rest) {
                    if let PmsiTunnelSpec::IngressReplication { label_mode } = spec {
                        let lm = if has_kw(rest, "per-vrf") {
                            IrLabelMode::PerVrf
                        } else {
                            let _ = label_mode;
                            IrLabelMode::PerTunnel
                        };
                        PmsiTunnelSpec::IngressReplication { label_mode: lm }
                    } else {
                        spec
                    }
                } else {
                    PmsiTunnelSpec::IngressReplication {
                        label_mode: IrLabelMode::PerTunnel,
                    }
                };
                let mvpn = model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .mvpn
                    .get_or_insert_with(Default::default);
                let name = explicit_name
                    .or_else(|| acl_match.clone())
                    .unwrap_or_else(|| "data-mdt".to_string());
                mvpn.data_mdt_or_spmsi.push(SPmsiPolicySpec {
                    name,
                    c_source_prefix,
                    c_group_prefix,
                    acl_match,
                    threshold_kbps,
                    tunnel,
                    max_tunnels,
                });
                consumed.mark(cid);
            }
            _ => {}
        }
    }
}

fn ensure_mbgp_nbr(
    neighbors: &mut Vec<MbgpNeighbor>,
    peer_ip: IpAddr,
    is_v6: bool,
) -> &mut MbgpNeighbor {
    if let Some(idx) = neighbors.iter().position(|n| n.peer_ip == peer_ip) {
        &mut neighbors[idx]
    } else {
        neighbors.push(MbgpNeighbor {
            peer_ip,
            remote_as: None,
            activate_v4: !is_v6,
            activate_v6: is_v6,
            route_policy_in: None,
            route_policy_out: None,
            password: None,
        });
        neighbors.last_mut().expect("just pushed")
    }
}

fn ensure_mvpn_nbr(
    neighbors: &mut Vec<MvpnBgpNeighbor>,
    peer_ip: IpAddr,
    is_v6: bool,
) -> &mut MvpnBgpNeighbor {
    if let Some(idx) = neighbors.iter().position(|n| n.peer_ip == peer_ip) {
        &mut neighbors[idx]
    } else {
        neighbors.push(MvpnBgpNeighbor {
            peer_ip,
            activate_v4: !is_v6,
            activate_v6: is_v6,
            route_reflector_client: false,
            route_policy_in: None,
            route_policy_out: None,
        });
        neighbors.last_mut().expect("just pushed")
    }
}

fn lower_cisco_bgp_multicast(
    tree: &Tree,
    bgp_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[bgp_id].children.iter() {
        let Some(af_node) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = af_node.text.split_whitespace().collect();
        match toks.as_slice() {
            ["address-family", af @ ("ipv4" | "ipv6"), "multicast"] => {
                let is_v6 = *af == "ipv6";
                let mut all_ok = true;
                for gcid in tree.arena[cid].children.iter() {
                    let Some(child) = tree.get(gcid) else {
                        continue;
                    };
                    let ctoks: Vec<&str> = child.text.split_whitespace().collect();
                    match ctoks.as_slice() {
                        ["network", net_s, "mask", mask_s, ..] => {
                            if let Some(v4) = parse_v4_prefix_from_mask(net_s, mask_s) {
                                model.multicast_mut().mbgp_mut().networks_v4.push(v4);
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["network", pfx_s, ..] => {
                            let parsed =
                                pfx_s.parse::<hier_config_ir::IpPrefix>().ok().or_else(|| {
                                    if let Ok(v4) = pfx_s.parse::<Ipv4Addr>() {
                                        let plen = match v4.octets()[0] {
                                            0 => 0,
                                            1..=127 => 8,
                                            128..=191 => 16,
                                            192..=223 => 24,
                                            _ => 32,
                                        };
                                        hier_config_ir::Ipv4Prefix::new(v4, plen)
                                            .ok()
                                            .map(hier_config_ir::IpPrefix::V4)
                                    } else {
                                        parse_ip_prefix(pfx_s)
                                    }
                                });
                            if let Some(p) = parsed {
                                let mbgp = model.multicast_mut().mbgp_mut();
                                match p {
                                    hier_config_ir::IpPrefix::V4(v4) => mbgp.networks_v4.push(v4),
                                    hier_config_ir::IpPrefix::V6(v6) => mbgp.networks_v6.push(v6),
                                }
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["neighbor", ip_s, "activate"] => {
                            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                let mbgp = model.multicast_mut().mbgp_mut();
                                let n = ensure_mbgp_nbr(&mut mbgp.neighbors, peer_ip, is_v6);
                                if is_v6 {
                                    n.activate_v6 = true;
                                } else {
                                    n.activate_v4 = true;
                                }
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["neighbor", ip_s, "remote-as", asn_s] => {
                            if let (Ok(peer_ip), Ok(asn)) =
                                (ip_s.parse::<IpAddr>(), asn_s.parse::<u32>())
                            {
                                let mbgp = model.multicast_mut().mbgp_mut();
                                ensure_mbgp_nbr(&mut mbgp.neighbors, peer_ip, is_v6).remote_as =
                                    Some(asn);
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["neighbor", ip_s, "password", sec_s, ..] => {
                            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                let mbgp = model.multicast_mut().mbgp_mut();
                                ensure_mbgp_nbr(&mut mbgp.neighbors, peer_ip, is_v6).password =
                                    Some(SecretValue::new(*sec_s));
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["neighbor", ip_s, "route-map", rm, dir @ ("in" | "out")] => {
                            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                let mbgp = model.multicast_mut().mbgp_mut();
                                let n = ensure_mbgp_nbr(&mut mbgp.neighbors, peer_ip, is_v6);
                                if *dir == "in" {
                                    n.route_policy_in = Some((*rm).to_string());
                                } else {
                                    n.route_policy_out = Some((*rm).to_string());
                                }
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["exit-address-family"] => {
                            consumed.mark(gcid);
                        }
                        _ => all_ok = false,
                    }
                }
                if all_ok {
                    consumed.mark(cid);
                }
            }
            ["address-family", af @ ("ipv4" | "ipv6"), "mvpn"] => {
                let is_v6 = *af == "ipv6";
                let mut all_ok = true;
                for gcid in tree.arena[cid].children.iter() {
                    let Some(child) = tree.get(gcid) else {
                        continue;
                    };
                    let ctoks: Vec<&str> = child.text.split_whitespace().collect();
                    match ctoks.as_slice() {
                        ["neighbor", ip_s, "activate"] => {
                            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                let mvpn_bgp = model.multicast_mut().mvpn_bgp_mut();
                                let n = ensure_mvpn_nbr(&mut mvpn_bgp.neighbors, peer_ip, is_v6);
                                if is_v6 {
                                    n.activate_v6 = true;
                                } else {
                                    n.activate_v4 = true;
                                }
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["neighbor", ip_s, "route-reflector-client"] => {
                            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                let mvpn_bgp = model.multicast_mut().mvpn_bgp_mut();
                                ensure_mvpn_nbr(&mut mvpn_bgp.neighbors, peer_ip, is_v6)
                                    .route_reflector_client = true;
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["neighbor", ip_s, "route-map", rm, dir @ ("in" | "out")] => {
                            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                let mvpn_bgp = model.multicast_mut().mvpn_bgp_mut();
                                let n = ensure_mvpn_nbr(&mut mvpn_bgp.neighbors, peer_ip, is_v6);
                                if *dir == "in" {
                                    n.route_policy_in = Some((*rm).to_string());
                                } else {
                                    n.route_policy_out = Some((*rm).to_string());
                                }
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["retain", "route-target", "all"] => {
                            model.multicast_mut().mvpn_bgp_mut().retain_route_target_all = true;
                            consumed.mark(gcid);
                        }
                        ["exit-address-family"] => {
                            consumed.mark(gcid);
                        }
                        _ => all_ok = false,
                    }
                }
                if all_ok {
                    consumed.mark(cid);
                }
            }
            _ => {}
        }
    }
}

fn emit_cisco_ios_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    emit_cisco_ios_multicast_inner(mcast, model, tree, false)
}

fn emit_cisco_ios_multicast_inner(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    tree: &mut Tree,
    skip_model_vlan_snoop: bool,
) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let vrf_tok = if vrf_name == DEFAULT_VRF {
            String::new()
        } else {
            format!(" vrf {vrf_name}")
        };
        if vrf.enabled {
            ensure_child(tree, tree.root, &format!("ip multicast-routing{vrf_tok}"))?;
        }
        if vrf.ipv6_enabled {
            ensure_child(tree, tree.root, &format!("ipv6 multicast-routing{vrf_tok}"))?;
        }
        if vrf.rpf_lookup_mode != RpfLookupMode::LongestPrefixAcrossAll {
            ensure_child(
                tree,
                tree.root,
                &format!(
                    "ip multicast{vrf_tok} rpf select {}",
                    rpf_mode_str(vrf.rpf_lookup_mode)
                ),
            )?;
        }
        if vrf.multipath_mode != MulticastEcmpMode::Disabled {
            let suffix = match vrf.multipath_mode {
                MulticastEcmpMode::SourceGroupHash => " s-g-hash",
                MulticastEcmpMode::SourceHash | MulticastEcmpMode::Disabled => "",
            };
            ensure_child(
                tree,
                tree.root,
                &format!("ip multicast{vrf_tok} multipath{suffix}"),
            )?;
        }
        emit_cisco_vrf_pim_and_msdp(vrf_name, vrf, tree)?;
        if let Some(mvpn) = &vrf.mvpn {
            if vrf_name != DEFAULT_VRF {
                let vrf_node =
                    ensure_child(tree, tree.root, &format!("vrf definition {vrf_name}"))?;
                emit_cisco_vrf_mdt(vrf_node, mvpn, tree)?;
            }
        }
    }
    emit_cisco_interfaces_multicast(&mcast.interfaces, tree)?;
    emit_cisco_igmp_snooping(
        &mcast.igmp_snooping_vlans,
        model,
        tree,
        skip_model_vlan_snoop,
    )?;
    if let Some(mpls) = &mcast.mpls {
        emit_cisco_mpls_multicast(mpls, tree)?;
    }
    if let Some(evpn) = &mcast.evpn {
        emit_evpn_multicast_block(evpn, tree)?;
    }
    emit_cisco_bgp_multicast(mcast, model, tree)?;
    Ok(())
}

fn emit_cisco_interfaces_multicast(
    interfaces: &std::collections::BTreeMap<String, hier_config_ir::InterfaceMulticastConfig>,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    for (iface_name, icfg) in interfaces {
        let iface_node = ensure_child(tree, tree.root, &format!("interface {iface_name}"))?;
        if let Some(mode) = icfg.pim_mode {
            ensure_child(
                tree,
                iface_node,
                &format!("ip pim {}", cisco_pim_mode_str(mode)),
            )?;
        }
        if let Some(mode) = icfg.pim_v6_mode {
            ensure_child(
                tree,
                iface_node,
                &format!("ipv6 pim {}", cisco_pim_mode_str(mode)),
            )?;
        }
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            ensure_child(
                tree,
                iface_node,
                &format!("ip pim dr-priority {}", icfg.dr_priority),
            )?;
        }
        if icfg.hello_interval_secs != DEFAULT_PIM_HELLO_INTERVAL_SECS {
            ensure_child(
                tree,
                iface_node,
                &format!("ip pim query-interval {}", icfg.hello_interval_secs),
            )?;
        }
        if icfg.bfd_enabled {
            ensure_child(tree, iface_node, "ip pim bfd")?;
        }
        if let Some(sec) = &icfg.pim_auth_key {
            ensure_child(
                tree,
                iface_node,
                &format!("ip pim authentication-key {}", sec.reveal()),
            )?;
        }
        if let Some(acl) = &icfg.boundary_acl {
            ensure_child(tree, iface_node, &format!("ip multicast boundary {acl}"))?;
        }
        if icfg.ttl_threshold != DEFAULT_MULTICAST_TTL_THRESHOLD {
            ensure_child(
                tree,
                iface_node,
                &format!("ip multicast ttl-threshold {}", icfg.ttl_threshold),
            )?;
        }
        if let Some(v) = icfg.igmp_version {
            ensure_child(tree, iface_node, &format!("ip igmp version {v}"))?;
        }
        if let Some(v) = icfg.mld_version {
            ensure_child(tree, iface_node, &format!("ipv6 mld version {v}"))?;
        }
        for join in &icfg.static_joins {
            let cmd = if join.group.is_ipv6() {
                "ipv6 mld static-group"
            } else {
                "ip igmp static-group"
            };
            let line = match join.source {
                Some(src) => format!("{cmd} {} source {src}", join.group),
                None => format!("{cmd} {}", join.group),
            };
            ensure_child(tree, iface_node, &line)?;
        }
        for join in &icfg.igmp_join_groups {
            let cmd = if join.group.is_ipv6() {
                "ipv6 mld join-group"
            } else {
                "ip igmp join-group"
            };
            let line = match join.source {
                Some(src) => format!("{cmd} {} source {src}", join.group),
                None => format!("{cmd} {}", join.group),
            };
            ensure_child(tree, iface_node, &line)?;
        }
        for ssm_map in &icfg.ssm_maps {
            ensure_child(
                tree,
                iface_node,
                &format!(
                    "ip igmp ssm-map static {} {}",
                    ssm_map.group_acl, ssm_map.source_ip
                ),
            )?;
        }
    }
    Ok(())
}

fn emit_cisco_igmp_snooping(
    vlans: &std::collections::BTreeMap<u16, IgmpSnoopingVlanConfig>,
    model: &NeutralConfig,
    tree: &mut Tree,
    skip_model_vlan_snoop: bool,
) -> Result<(), RenderError> {
    for (vlan_id, snoop) in vlans {
        let mut emitted_any = false;
        if !snoop.enabled {
            ensure_child(
                tree,
                tree.root,
                &format!("no ip igmp snooping vlan {vlan_id}"),
            )?;
            emitted_any = true;
        }
        if snoop.querier_enabled {
            let line = match snoop.querier_ip {
                Some(ip) => format!("ip igmp snooping vlan {vlan_id} querier address {ip}"),
                None => format!("ip igmp snooping vlan {vlan_id} querier"),
            };
            ensure_child(tree, tree.root, &line)?;
            emitted_any = true;
        }
        if snoop.immediate_leave {
            ensure_child(
                tree,
                tree.root,
                &format!("ip igmp snooping vlan {vlan_id} immediate-leave"),
            )?;
            emitted_any = true;
        }
        if !snoop.flood_unknown_multicast {
            ensure_child(
                tree,
                tree.root,
                &format!("no ip igmp snooping vlan {vlan_id} flood-unknown"),
            )?;
            emitted_any = true;
        }
        for mrouter in &snoop.static_mrouter_ifaces {
            ensure_child(
                tree,
                tree.root,
                &format!("ip igmp snooping vlan {vlan_id} mrouter interface {mrouter}"),
            )?;
            emitted_any = true;
        }
        for (grp, ports) in &snoop.static_member_ports {
            for port in ports {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("ip igmp snooping vlan {vlan_id} static {grp} interface {port}"),
                )?;
                emitted_any = true;
            }
        }
        let already_in_vlan_stanza =
            skip_model_vlan_snoop && model.vlans().is_some_and(|m| m.contains_key(vlan_id));
        if !emitted_any && snoop.enabled && !already_in_vlan_stanza {
            ensure_child(tree, tree.root, &format!("ip igmp snooping vlan {vlan_id}"))?;
        }
    }
    Ok(())
}

fn emit_cisco_mpls_multicast(
    mpls: &hier_config_ir::MplsMulticastConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    if mpls.mldp_enabled {
        ensure_child(tree, tree.root, "mpls mldp")?;
    }
    if mpls.mldp_in_band {
        ensure_child(tree, tree.root, "mpls mldp in-band")?;
    }
    if mpls.mldp_recursive_fec {
        ensure_child(tree, tree.root, "mpls mldp recursive-fec")?;
    }
    if mpls.mldp_mofrr {
        ensure_child(tree, tree.root, "mpls mldp mofrr")?;
    }
    for tun in &mpls.rsvp_p2mp_tunnels {
        let mut line = format!(
            "mpls traffic-eng p2mp-tunnel {} id {} metric {}",
            tun.name,
            tun.tunnel_id,
            te_metric_type_str(tun.metric_type)
        );
        if let Some(src) = tun.source {
            line.push_str(&format!(" source {src}"));
        }
        if !tun.leaves.is_empty() {
            let csv: Vec<String> = tun.leaves.iter().map(ToString::to_string).collect();
            line.push_str(&format!(" leaves {}", csv.join(",")));
        }
        if tun.affinity_include != 0 {
            line.push_str(&format!(" affinity-include {}", tun.affinity_include));
        }
        if tun.affinity_exclude != 0 {
            line.push_str(&format!(" affinity-exclude {}", tun.affinity_exclude));
        }
        if let Some(bw) = tun.bandwidth_kbps {
            line.push_str(&format!(" bandwidth {bw}"));
        }
        if tun.fast_reroute_link_node {
            line.push_str(" fast-reroute");
        }
        ensure_child(tree, tree.root, &line)?;
    }
    for pol in &mpls.sr_p2mp_policies {
        let mut hdr = format!(
            "segment-routing traffic-eng p2mp-policy {} root {}",
            pol.tree_id, pol.root
        );
        if !pol.leaves.is_empty() {
            let csv: Vec<String> = pol.leaves.iter().map(ToString::to_string).collect();
            hdr.push_str(&format!(" leaves {}", csv.join(",")));
        }
        let pol_node = ensure_child(tree, tree.root, &hdr)?;
        for (node_name, seg) in &pol.replication_segments {
            let mut nline = format!("node {node_name}");
            if let Some(lbl) = seg.incoming_label {
                nline.push_str(&format!(" in-label {lbl}"));
            }
            if let Some(sid) = seg.incoming_srv6_sid {
                nline.push_str(&format!(" in-sid {sid}"));
            }
            if seg.is_leaf {
                nline.push_str(" leaf");
            }
            let seg_node = ensure_child(tree, pol_node, &nline)?;
            for br in &seg.downstream_branches {
                let mut bline = format!("branch {}", br.next_hop);
                if let Some(ifn) = &br.out_iface {
                    bline.push_str(&format!(" iface {ifn}"));
                }
                if let Some(lbl) = br.out_label {
                    bline.push_str(&format!(" out-label {lbl}"));
                }
                if let Some(sid) = br.out_srv6_sid {
                    bline.push_str(&format!(" out-sid {sid}"));
                }
                ensure_child(tree, seg_node, &bline)?;
            }
        }
    }
    if !mpls.bier_domains.is_empty() {
        emit_bier_block(&mpls.bier_domains, tree)?;
    }
    Ok(())
}

fn emit_bier_block(
    domains: &std::collections::BTreeMap<u8, BierSubDomainConfig>,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    let bier_node = ensure_child(tree, tree.root, "bier")?;
    for (sd_id, sd) in domains {
        let sd_node = ensure_child(tree, bier_node, &format!("sub-domain {sd_id}"))?;
        ensure_child(tree, sd_node, &format!("bfr-id {}", sd.bfr_id))?;
        ensure_child(tree, sd_node, &format!("bfr-prefix {}", sd.bfr_prefix))?;
        ensure_child(
            tree,
            sd_node,
            &format!("bit-string-length {}", sd.bsl.bits()),
        )?;
        match sd.encap {
            BierEncap::Mpls { label_block } => {
                ensure_child(
                    tree,
                    sd_node,
                    &format!(
                        "encapsulation mpls {} {}",
                        label_block.start, label_block.end
                    ),
                )?;
            }
            BierEncap::Ipv6 => {
                ensure_child(tree, sd_node, "encapsulation ipv6")?;
            }
        }
        if sd.underlay_igp != BierUnderlay::Isis {
            ensure_child(
                tree,
                sd_node,
                &format!("underlay {}", bier_underlay_str(sd.underlay_igp)),
            )?;
        }
    }
    Ok(())
}

fn emit_evpn_multicast_block(
    evpn: &hier_config_ir::EvpnMulticastConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    if evpn.is_empty() {
        return Ok(());
    }
    let evpn_node = ensure_child(tree, tree.root, "evpn")?;
    if evpn.igmp_snooping_proxy && evpn.smet_enabled {
        ensure_child(tree, evpn_node, "igmp-snooping proxy smet")?;
    } else {
        if evpn.igmp_snooping_proxy {
            ensure_child(tree, evpn_node, "igmp-snooping proxy")?;
        }
        if evpn.smet_enabled {
            ensure_child(tree, evpn_node, "smet")?;
        }
    }
    if evpn.mld_snooping_proxy {
        ensure_child(tree, evpn_node, "mld-snooping proxy")?;
    }
    if evpn.oism_enabled {
        let line = match evpn.sbd_vni {
            Some(vni) => format!("oism sbd-vni {vni}"),
            None => "oism".to_string(),
        };
        ensure_child(tree, evpn_node, &line)?;
    }
    if let Some(ut) = &evpn.underlay_tunnel {
        ensure_child(
            tree,
            evpn_node,
            &format!("underlay-tunnel {}", format_pmsi_spec_tokens(ut, false)),
        )?;
    }
    Ok(())
}

fn emit_cisco_vrf_pim_and_msdp(
    vrf_name: &str,
    vrf: &VrfMulticastConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    let vrf_tok = if vrf_name == DEFAULT_VRF {
        String::new()
    } else {
        format!(" vrf {vrf_name}")
    };
    if vrf.ssm_enabled {
        if let Some(acl) = &vrf.ssm_policy_acl {
            ensure_child(tree, tree.root, &format!("ip pim{vrf_tok} ssm range {acl}"))?;
        } else if vrf.ssm_ranges_v4.is_empty() && vrf.ssm_ranges_v6.is_empty() {
            ensure_child(tree, tree.root, &format!("ip pim{vrf_tok} ssm default"))?;
        }
        for p4 in &vrf.ssm_ranges_v4 {
            ensure_child(
                tree,
                tree.root,
                &format!("ip pim{vrf_tok} ssm range-prefix {p4}"),
            )?;
        }
        for p6 in &vrf.ssm_ranges_v6 {
            ensure_child(
                tree,
                tree.root,
                &format!("ipv6 pim{vrf_tok} ssm range-prefix {p6}"),
            )?;
        }
    }
    match &vrf.spt_switchover {
        SptThreshold::Immediate => {}
        SptThreshold::Infinity => {
            ensure_child(
                tree,
                tree.root,
                &format!("ip pim{vrf_tok} spt-threshold infinity"),
            )?;
        }
        SptThreshold::InfinityAcl(acl) => {
            ensure_child(
                tree,
                tree.root,
                &format!("ip pim{vrf_tok} spt-threshold infinity group-list {acl}"),
            )?;
        }
        SptThreshold::RateKbps(kbps) => {
            ensure_child(
                tree,
                tree.root,
                &format!("ip pim{vrf_tok} spt-threshold {kbps}"),
            )?;
        }
    }
    for rp in &vrf.rp_config.static_rps {
        let proto = if rp.rp_addr.is_ipv6() { "ipv6" } else { "ip" };
        let mut line = format!("{proto} pim{vrf_tok} rp-address {}", rp.rp_addr);
        if let Some(acl) = &rp.group_acl {
            line.push_str(&format!(" {acl}"));
        }
        for gp in &rp.group_prefixes {
            line.push_str(&format!(" group-prefix {gp}"));
        }
        if rp.bidir {
            line.push_str(" bidir");
        }
        if rp.override_dynamic {
            line.push_str(" override");
        }
        ensure_child(tree, tree.root, &line)?;
    }
    if let Some(bsr) = &vrf.rp_config.bsr_candidate {
        let mut line = format!(
            "ip pim{vrf_tok} bsr-candidate {} {} {}",
            bsr.source_iface, bsr.hash_mask_len, bsr.priority
        );
        if let Some(sp) = bsr.scope_prefix {
            line.push_str(&format!(" scope-prefix {sp}"));
        }
        ensure_child(tree, tree.root, &line)?;
    }
    for cand in &vrf.rp_config.rp_candidates {
        let mut line = format!("ip pim{vrf_tok} rp-candidate {}", cand.source_iface);
        if let Some(acl) = &cand.group_acl {
            line.push_str(&format!(" group-list {acl}"));
        }
        for gp in &cand.group_prefixes {
            line.push_str(&format!(" group-prefix {gp}"));
        }
        if cand.priority != DEFAULT_RP_CANDIDATE_PRIORITY {
            line.push_str(&format!(" priority {}", cand.priority));
        }
        if let Some(ht) = cand.holdtime_secs {
            line.push_str(&format!(" holdtime {ht}"));
        }
        if cand.bidir {
            line.push_str(" bidir");
        }
        ensure_child(tree, tree.root, &line)?;
    }
    for cand in &vrf.rp_config.auto_rp_candidates {
        let mut line = format!("ip pim{vrf_tok} send-rp-announce {}", cand.source_iface);
        if let Some(acl) = &cand.group_acl {
            line.push_str(&format!(" group-list {acl}"));
        }
        for gp in &cand.group_prefixes {
            line.push_str(&format!(" group-prefix {gp}"));
        }
        if cand.priority != DEFAULT_RP_CANDIDATE_PRIORITY {
            line.push_str(&format!(" priority {}", cand.priority));
        }
        if let Some(ht) = cand.holdtime_secs {
            line.push_str(&format!(" holdtime {ht}"));
        }
        if cand.bidir {
            line.push_str(" bidir");
        }
        ensure_child(tree, tree.root, &line)?;
    }
    if let Some(ma) = &vrf.rp_config.auto_rp_mapping_agent {
        ensure_child(
            tree,
            tree.root,
            &format!("ip pim{vrf_tok} send-rp-discovery {ma}"),
        )?;
    }
    if vrf.rp_config.auto_rp_listener {
        ensure_child(tree, tree.root, &format!("ip pim{vrf_tok} autorp listener"))?;
    }
    if vrf.rp_config.embedded_rp_v6 {
        ensure_child(tree, tree.root, &format!("ipv6 pim{vrf_tok} embedded-rp"))?;
    }
    for (rp_ip, peers) in &vrf.rp_config.anycast_rp_peers {
        for peer_ip in peers {
            ensure_child(
                tree,
                tree.root,
                &format!("ip pim{vrf_tok} anycast-rp {rp_ip} {peer_ip}"),
            )?;
        }
    }
    for mr in &vrf.static_mroutes {
        let proto = match mr.source_prefix {
            hier_config_ir::IpPrefix::V4(_) => "ip",
            hier_config_ir::IpPrefix::V6(_) => "ipv6",
        };
        let mut line = format!("{proto} mroute{vrf_tok} {}", mr.source_prefix);
        if let Some(nh) = mr.rpf_neighbor {
            line.push_str(&format!(" {nh}"));
        }
        if let Some(iface) = &mr.rpf_iface {
            line.push_str(&format!(" {iface}"));
        }
        if mr.admin_distance > 0 {
            line.push_str(&format!(" {}", mr.admin_distance));
        }
        ensure_child(tree, tree.root, &line)?;
    }
    if let Some(msdp) = &vrf.msdp {
        if let Some(orig) = &msdp.originator_id {
            ensure_child(
                tree,
                tree.root,
                &format!("ip msdp{vrf_tok} originator-id {orig}"),
            )?;
        }
        for peer in &msdp.peers {
            let mut line = format!("ip msdp{vrf_tok} peer {}", peer.peer_ip);
            if let Some(cs) = &peer.connect_source {
                line.push_str(&format!(" connect-source {cs}"));
            }
            ensure_child(tree, tree.root, &line)?;
            if let Some(mg) = &peer.mesh_group {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("ip msdp{vrf_tok} mesh-group {mg} {}", peer.peer_ip),
                )?;
            }
            if let Some(acl) = &peer.sa_filter_in {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("ip msdp{vrf_tok} sa-filter in {} list {acl}", peer.peer_ip),
                )?;
            }
            if let Some(acl) = &peer.sa_filter_out {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("ip msdp{vrf_tok} sa-filter out {} list {acl}", peer.peer_ip),
                )?;
            }
            if peer.default_peer {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("ip msdp{vrf_tok} default-peer {}", peer.peer_ip),
                )?;
            }
            if let Some(pwd) = &peer.password {
                ensure_child(
                    tree,
                    tree.root,
                    &format!(
                        "ip msdp{vrf_tok} password peer {} {}",
                        peer.peer_ip,
                        pwd.reveal()
                    ),
                )?;
            }
        }
    }
    Ok(())
}

fn emit_cisco_vrf_mdt(
    vrf_node: NodeId,
    mvpn: &hier_config_ir::MvpnVrfConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    if let Some(tunnel) = &mvpn.default_mdt_or_ipmsi {
        ensure_child(
            tree,
            vrf_node,
            &format!("mdt default {}", format_pmsi_spec_tokens(tunnel, false)),
        )?;
    }
    match mvpn.mode {
        MvpnSignalingMode::BgpNgMvpnRfc6514 => {
            ensure_child(tree, vrf_node, "mdt overlay use-bgp")?;
        }
        MvpnSignalingMode::BgpNgMvpnSptOnly => {
            ensure_child(tree, vrf_node, "mdt overlay use-bgp spt-only")?;
        }
        MvpnSignalingMode::DraftRosenGre => {}
    }
    if mvpn.umh_selection != UmhSelection::HighestPeIp {
        ensure_child(
            tree,
            vrf_node,
            &format!("mdt umh-selection {}", umh_mode_str(mvpn.umh_selection)),
        )?;
    }
    if mvpn.auto_discovery_only {
        ensure_child(tree, vrf_node, "mdt auto-discovery-only")?;
    }
    if let Some(rt) = &mvpn.vrf_import_rt_override {
        ensure_child(tree, vrf_node, &format!("mdt vrf-route-import {rt}"))?;
    }
    for spmsi in &mvpn.data_mdt_or_spmsi {
        let mut line = format!("mdt data {}", format_pmsi_spec_tokens(&spmsi.tunnel, true));
        if let Some(sp) = spmsi.c_source_prefix {
            line.push_str(&format!(" source-prefix {sp}"));
        }
        if let Some(gp) = spmsi.c_group_prefix {
            line.push_str(&format!(" group-prefix {gp}"));
        }
        if let Some(thresh) = spmsi.threshold_kbps {
            line.push_str(&format!(" threshold {thresh}"));
        }
        if let Some(acl) = &spmsi.acl_match {
            line.push_str(&format!(" list {acl}"));
        }
        if let Some(mt) = spmsi.max_tunnels {
            line.push_str(&format!(" max-tunnels {mt}"));
        }
        let default_name = spmsi.acl_match.as_deref().unwrap_or("data-mdt");
        if spmsi.name != default_name {
            line.push_str(&format!(" name {}", spmsi.name));
        }
        ensure_child(tree, vrf_node, &line)?;
    }
    Ok(())
}

fn emit_cisco_bgp_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    let has_mbgp = mcast.mbgp.as_ref().is_some_and(|m| !m.is_empty());
    let has_mvpn = mcast.mvpn_bgp.as_ref().is_some_and(|m| !m.is_empty());
    if !has_mbgp && !has_mvpn {
        return Ok(());
    }
    let asn = model
        .routing
        .bgp_processes
        .first()
        .map_or(65000, |b| b.local_as);
    let bgp_node = ensure_child(tree, tree.root, &format!("router bgp {asn}"))?;
    if let Some(mbgp) = &mcast.mbgp {
        if !mbgp.networks_v4.is_empty() || mbgp.neighbors.iter().any(|n| n.activate_v4) {
            let af4 = ensure_child(tree, bgp_node, "address-family ipv4 multicast")?;
            for net in &mbgp.networks_v4 {
                ensure_child(tree, af4, &format!("network {net}"))?;
            }
            for nbr in mbgp.neighbors.iter().filter(|n| n.activate_v4) {
                emit_mbgp_nbr_lines(tree, af4, nbr)?;
            }
        }
        if !mbgp.networks_v6.is_empty() || mbgp.neighbors.iter().any(|n| n.activate_v6) {
            let af6 = ensure_child(tree, bgp_node, "address-family ipv6 multicast")?;
            for net in &mbgp.networks_v6 {
                ensure_child(tree, af6, &format!("network {net}"))?;
            }
            for nbr in mbgp.neighbors.iter().filter(|n| n.activate_v6) {
                emit_mbgp_nbr_lines(tree, af6, nbr)?;
            }
        }
    }
    if let Some(mvpn) = &mcast.mvpn_bgp {
        if mvpn.retain_route_target_all || mvpn.neighbors.iter().any(|n| n.activate_v4) {
            let af4 = ensure_child(tree, bgp_node, "address-family ipv4 mvpn")?;
            if mvpn.retain_route_target_all {
                ensure_child(tree, af4, "retain route-target all")?;
            }
            for nbr in mvpn.neighbors.iter().filter(|n| n.activate_v4) {
                emit_mvpn_nbr_lines(tree, af4, nbr)?;
            }
        }
        if mvpn.neighbors.iter().any(|n| n.activate_v6) {
            let af6 = ensure_child(tree, bgp_node, "address-family ipv6 mvpn")?;
            for nbr in mvpn.neighbors.iter().filter(|n| n.activate_v6) {
                emit_mvpn_nbr_lines(tree, af6, nbr)?;
            }
        }
    }
    Ok(())
}

fn emit_mbgp_nbr_lines(
    tree: &mut Tree,
    af_node: NodeId,
    nbr: &MbgpNeighbor,
) -> Result<(), RenderError> {
    if let Some(asn) = nbr.remote_as {
        ensure_child(
            tree,
            af_node,
            &format!("neighbor {} remote-as {asn}", nbr.peer_ip),
        )?;
    }
    if let Some(pwd) = &nbr.password {
        ensure_child(
            tree,
            af_node,
            &format!("neighbor {} password {}", nbr.peer_ip, pwd.reveal()),
        )?;
    }
    ensure_child(tree, af_node, &format!("neighbor {} activate", nbr.peer_ip))?;
    if let Some(pol) = &nbr.route_policy_in {
        ensure_child(
            tree,
            af_node,
            &format!("neighbor {} route-map {pol} in", nbr.peer_ip),
        )?;
    }
    if let Some(pol) = &nbr.route_policy_out {
        ensure_child(
            tree,
            af_node,
            &format!("neighbor {} route-map {pol} out", nbr.peer_ip),
        )?;
    }
    Ok(())
}

fn emit_mvpn_nbr_lines(
    tree: &mut Tree,
    af_node: NodeId,
    nbr: &MvpnBgpNeighbor,
) -> Result<(), RenderError> {
    ensure_child(tree, af_node, &format!("neighbor {} activate", nbr.peer_ip))?;
    if nbr.route_reflector_client {
        ensure_child(
            tree,
            af_node,
            &format!("neighbor {} route-reflector-client", nbr.peer_ip),
        )?;
    }
    if let Some(pol) = &nbr.route_policy_in {
        ensure_child(
            tree,
            af_node,
            &format!("neighbor {} route-map {pol} in", nbr.peer_ip),
        )?;
    }
    if let Some(pol) = &nbr.route_policy_out {
        ensure_child(
            tree,
            af_node,
            &format!("neighbor {} route-map {pol} out", nbr.peer_ip),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cisco IOS-XR
// ---------------------------------------------------------------------------

fn lower_xr_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        match toks.as_slice() {
            ["multicast-routing"] => {
                lower_xr_multicast_routing_block(tree, nid, model, consumed);
            }
            ["router", "pim"] => {
                lower_xr_router_pim_block(tree, nid, model, consumed);
            }
            ["router", "igmp"] => {
                lower_xr_router_igmp_or_mld_block(tree, nid, false, model, consumed);
            }
            ["router", "mld"] => {
                lower_xr_router_igmp_or_mld_block(tree, nid, true, model, consumed);
            }
            ["router", "msdp"] => {
                lower_xr_router_msdp_block(tree, nid, model, consumed);
            }
            ["mpls", "ldp"] => {
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ctoks: Vec<&str> = child.text.split_whitespace().collect();
                        if ctoks.first().copied() == Some("mldp") {
                            let mpls = model.multicast_mut().mpls_mut();
                            mpls.mldp_enabled = true;
                            for gcid in tree.arena[cid].children.iter() {
                                if let Some(gc) = tree.get(gcid) {
                                    let gt: Vec<&str> = gc.text.split_whitespace().collect();
                                    if has_kw(&gt, "mofrr") {
                                        mpls.mldp_mofrr = true;
                                        consumed.mark(gcid);
                                    } else if has_kw(&gt, "recursive-forwarding") {
                                        mpls.mldp_recursive_fec = true;
                                        consumed.mark(gcid);
                                    } else if has_kw(&gt, "in-band-signaling") {
                                        mpls.mldp_in_band = true;
                                        consumed.mark(gcid);
                                    }
                                }
                            }
                            consumed.mark(cid);
                        }
                    }
                }
            }
            ["mpls", "traffic-eng", "p2mp-tunnel", ..] => {
                if lower_flat_rsvp_p2mp_line(&toks[3..], model) {
                    consumed.mark(nid);
                }
            }
            ["segment-routing", "traffic-eng", "p2mp-policy", ..] => {
                if lower_flat_sr_tree_policy_line(tree, nid, &toks[3..], model, consumed) {
                    consumed.mark(nid);
                }
            }
            ["bier"] => {
                lower_xr_bier_block(tree, nid, model, consumed);
            }
            ["evpn"] => {
                lower_evpn_multicast_block(tree, nid, model, consumed);
            }
            ["router", "bgp", _asn] => {
                lower_cisco_bgp_multicast(tree, nid, model, consumed);
            }
            _ => {}
        }
    }
}

fn lower_xr_multicast_routing_block(
    tree: &Tree,
    mr_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut all_ok = true;
    for cid in tree.arena[mr_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["address-family", af @ ("ipv4" | "ipv6")] => {
                let vrf = model.multicast_mut().default_vrf_mut();
                if *af == "ipv6" {
                    vrf.ipv6_enabled = true;
                } else {
                    vrf.enabled = true;
                }
                for gcid in tree.arena[cid].children.iter() {
                    if let Some(gc) = tree.get(gcid) {
                        let gt: Vec<&str> = gc.text.split_whitespace().collect();
                        if gt.as_slice() == ["interface", "all", "enable"] {
                            consumed.mark(gcid);
                        } else if gt.first().copied() == Some("mdt") {
                            lower_cisco_vrf_mdt(tree, cid, DEFAULT_VRF, model, consumed);
                            consumed.mark(gcid);
                        }
                    }
                }
                consumed.mark(cid);
            }
            ["vrf", vrf_name] => {
                for gcid in tree.arena[cid].children.iter() {
                    if let Some(gc) = tree.get(gcid) {
                        let gt: Vec<&str> = gc.text.split_whitespace().collect();
                        if let ["address-family", af @ ("ipv4" | "ipv6")] = gt.as_slice() {
                            let vrf = model.multicast_mut().vrf_mut(vrf_name);
                            if *af == "ipv6" {
                                vrf.ipv6_enabled = true;
                            } else {
                                vrf.enabled = true;
                            }
                            lower_cisco_vrf_mdt(tree, gcid, vrf_name, model, consumed);
                            consumed.mark(gcid);
                        }
                    }
                }
                consumed.mark(cid);
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(mr_id);
    }
}

fn lower_xr_router_pim_block(
    tree: &Tree,
    pim_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut all_ok = true;
    for cid in tree.arena[pim_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["address-family", af @ ("ipv4" | "ipv6")] => {
                lower_xr_pim_af_children(tree, cid, DEFAULT_VRF, *af == "ipv6", model, consumed);
                consumed.mark(cid);
            }
            ["vrf", vrf_name] => {
                for gcid in tree.arena[cid].children.iter() {
                    if let Some(gc) = tree.get(gcid) {
                        let gt: Vec<&str> = gc.text.split_whitespace().collect();
                        if let ["address-family", af @ ("ipv4" | "ipv6")] = gt.as_slice() {
                            lower_xr_pim_af_children(
                                tree,
                                gcid,
                                vrf_name,
                                *af == "ipv6",
                                model,
                                consumed,
                            );
                            consumed.mark(gcid);
                        }
                    }
                }
                consumed.mark(cid);
            }
            _ => all_ok = false,
        }
    }
    if all_ok {
        consumed.mark(pim_id);
    }
}

fn lower_xr_pim_af_children(
    tree: &Tree,
    af_id: NodeId,
    vrf_name: &str,
    is_v6: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[af_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["rp-address", ip_s, tail @ ..] => {
                if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                    let group_acl = tail
                        .first()
                        .copied()
                        .filter(|t| {
                            !t.eq_ignore_ascii_case("bidir") && !t.eq_ignore_ascii_case("override")
                        })
                        .map(str::to_string);
                    model
                        .multicast_mut()
                        .vrf_mut(vrf_name)
                        .rp_config
                        .static_rps
                        .push(StaticRpEntry {
                            rp_addr,
                            group_acl,
                            group_prefixes: Vec::new(),
                            bidir: has_kw(tail, "bidir"),
                            override_dynamic: has_kw(tail, "override"),
                        });
                    consumed.mark(cid);
                }
            }
            ["embedded-rp"] => {
                model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .rp_config
                    .embedded_rp_v6 = true;
                consumed.mark(cid);
            }
            ["ssm", "range", acl] => {
                let vrf = model.multicast_mut().vrf_mut(vrf_name);
                vrf.ssm_enabled = true;
                vrf.ssm_policy_acl = Some((*acl).to_string());
                consumed.mark(cid);
            }
            ["ssm", "allow-override" | "default"] => {
                model.multicast_mut().vrf_mut(vrf_name).ssm_enabled = true;
                consumed.mark(cid);
            }
            ["bsr", "candidate-bsr", iface, tail @ ..] => {
                let hash_mask_len = tail
                    .first()
                    .and_then(|t| t.parse::<u8>().ok())
                    .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4);
                let priority = tail
                    .get(1)
                    .and_then(|t| t.parse::<u8>().ok())
                    .unwrap_or(DEFAULT_BSR_PRIORITY);
                model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .rp_config
                    .bsr_candidate = Some(BsrCandidate {
                    source_iface: (*iface).to_string(),
                    hash_mask_len,
                    priority,
                    scope_prefix: None,
                });
                consumed.mark(cid);
            }
            ["bsr", "candidate-rp", iface, tail @ ..] => {
                let group_acl = find_kw_value(tail, "group-list").map(str::to_string);
                let priority = find_kw_value(tail, "priority")
                    .and_then(|s| s.parse::<u8>().ok())
                    .unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY);
                model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .rp_config
                    .rp_candidates
                    .push(RpCandidate {
                        source_iface: (*iface).to_string(),
                        group_acl,
                        group_prefixes: Vec::new(),
                        priority,
                        bidir: has_kw(tail, "bidir"),
                        holdtime_secs: None,
                    });
                consumed.mark(cid);
            }
            ["interface", iface_name] => {
                let icfg = model.multicast_mut().interface_mut(iface_name);
                if is_v6 {
                    icfg.pim_v6_mode = Some(PimMode::Sparse);
                } else {
                    icfg.pim_mode = Some(PimMode::Sparse);
                }
                for gcid in tree.arena[cid].children.iter() {
                    if let Some(gc) = tree.get(gcid) {
                        let gt: Vec<&str> = gc.text.split_whitespace().collect();
                        match gt.as_slice() {
                            ["dr-priority", p_s] => {
                                if let Ok(p) = p_s.parse::<u32>() {
                                    icfg.dr_priority = p;
                                    consumed.mark(gcid);
                                }
                            }
                            ["hello-interval", s_s] => {
                                if let Ok(s) = s_s.parse::<u16>() {
                                    icfg.hello_interval_secs = s;
                                    consumed.mark(gcid);
                                }
                            }
                            ["bfd", "fast-detect"] => {
                                icfg.bfd_enabled = true;
                                consumed.mark(gcid);
                            }
                            ["enable" | "sparse-mode"] => {
                                consumed.mark(gcid);
                            }
                            ["mode", m_s] => {
                                if let Some(m) = parse_pim_mode(m_s) {
                                    if is_v6 {
                                        icfg.pim_v6_mode = Some(m);
                                    } else {
                                        icfg.pim_mode = Some(m);
                                    }
                                    consumed.mark(gcid);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                consumed.mark(cid);
            }
            _ => {}
        }
    }
}

fn lower_xr_router_igmp_or_mld_block(
    tree: &Tree,
    blk_id: NodeId,
    is_mld: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[blk_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        if let ["interface", iface_name] = toks.as_slice() {
            for gcid in tree.arena[cid].children.iter() {
                if let Some(gc) = tree.get(gcid) {
                    let gt: Vec<&str> = gc.text.split_whitespace().collect();
                    match gt.as_slice() {
                        ["version", v_s] => {
                            if let Ok(v) = v_s.parse::<u8>() {
                                let icfg = model.multicast_mut().interface_mut(iface_name);
                                if is_mld {
                                    icfg.mld_version = Some(v);
                                } else {
                                    icfg.igmp_version = Some(v);
                                }
                                consumed.mark(gcid);
                            }
                        }
                        ["static-group", grp_s, tail @ ..] => {
                            if let Ok(group) = grp_s.parse::<IpAddr>() {
                                let source =
                                    find_kw_value(tail, "source").and_then(|s| s.parse().ok());
                                model
                                    .multicast_mut()
                                    .interface_mut(iface_name)
                                    .static_joins
                                    .push(MulticastGroupJoin { group, source });
                                consumed.mark(gcid);
                            }
                        }
                        ["join-group", grp_s, tail @ ..] => {
                            if let Ok(group) = grp_s.parse::<IpAddr>() {
                                let source =
                                    find_kw_value(tail, "source").and_then(|s| s.parse().ok());
                                model
                                    .multicast_mut()
                                    .interface_mut(iface_name)
                                    .igmp_join_groups
                                    .push(MulticastGroupJoin { group, source });
                                consumed.mark(gcid);
                            }
                        }
                        _ => {}
                    }
                }
            }
            consumed.mark(cid);
        }
    }
    consumed.mark(blk_id);
}

fn lower_xr_router_msdp_block(
    tree: &Tree,
    msdp_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_xr_msdp_vrf_children(tree, msdp_id, DEFAULT_VRF, model, consumed);
    consumed.mark(msdp_id);
}

fn lower_xr_msdp_vrf_children(
    tree: &Tree,
    parent_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[parent_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["vrf", sub_vrf] => {
                lower_xr_msdp_vrf_children(tree, cid, sub_vrf, model, consumed);
                consumed.mark(cid);
            }
            ["originator-id", iface] => {
                model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .msdp
                    .get_or_insert_with(Default::default)
                    .originator_id = Some((*iface).to_string());
                consumed.mark(cid);
            }
            ["default-peer", ip_s] => {
                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                    let msdp = model
                        .multicast_mut()
                        .vrf_mut(vrf_name)
                        .msdp
                        .get_or_insert_with(Default::default);
                    ensure_msdp_peer(&mut msdp.peers, peer_ip).default_peer = true;
                    consumed.mark(cid);
                }
            }
            ["peer", ip_s] => {
                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                    let msdp = model
                        .multicast_mut()
                        .vrf_mut(vrf_name)
                        .msdp
                        .get_or_insert_with(Default::default);
                    let peer = ensure_msdp_peer(&mut msdp.peers, peer_ip);
                    for gcid in tree.arena[cid].children.iter() {
                        if let Some(gc) = tree.get(gcid) {
                            let gt: Vec<&str> = gc.text.split_whitespace().collect();
                            match gt.as_slice() {
                                ["connect-source", iface] => {
                                    peer.connect_source = Some((*iface).to_string());
                                    consumed.mark(gcid);
                                }
                                ["mesh-group", grp] => {
                                    peer.mesh_group = Some((*grp).to_string());
                                    consumed.mark(gcid);
                                }
                                ["sa-filter", "in", acl] => {
                                    peer.sa_filter_in = Some((*acl).to_string());
                                    consumed.mark(gcid);
                                }
                                ["sa-filter", "out", acl] => {
                                    peer.sa_filter_out = Some((*acl).to_string());
                                    consumed.mark(gcid);
                                }
                                ["password", ..] => {
                                    if let Some(sec) = gt.last() {
                                        peer.password = Some(SecretValue::new(*sec));
                                        consumed.mark(gcid);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    consumed.mark(cid);
                }
            }
            _ => {}
        }
    }
}

fn lower_xr_bier_block(
    tree: &Tree,
    bier_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[bier_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        if let ["sub-domain", sd_s] = toks.as_slice() {
            if let Ok(sub_domain_id) = sd_s.parse::<u8>() {
                let mut bfr_id = 0u16;
                let mut bfr_prefix = hier_config_ir::IpPrefix::V4(
                    hier_config_ir::Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 32).expect("valid"),
                );
                let mut bsl = BitStringLength::Bsl256;
                let mut encap = BierEncap::Mpls {
                    label_block: LabelBlock::new(16_000, 16_015),
                };
                let mut underlay_igp = BierUnderlay::Isis;
                for gcid in tree.arena[cid].children.iter() {
                    if let Some(gc) = tree.get(gcid) {
                        let gt: Vec<&str> = gc.text.split_whitespace().collect();
                        match gt.as_slice() {
                            ["bfr-id", id_s] => {
                                if let Ok(v) = id_s.parse::<u16>() {
                                    bfr_id = v;
                                    consumed.mark(gcid);
                                }
                            }
                            ["bfr-prefix", pfx_s] => {
                                if let Some(p) = parse_ip_prefix(pfx_s) {
                                    bfr_prefix = p;
                                    consumed.mark(gcid);
                                }
                            }
                            ["bit-string-length", bits_s] => {
                                if let Some(b) = bits_s
                                    .parse::<u16>()
                                    .ok()
                                    .and_then(BitStringLength::from_bits)
                                {
                                    bsl = b;
                                    consumed.mark(gcid);
                                }
                            }
                            ["encapsulation", "mpls", start_s, end_s] => {
                                if let (Ok(s), Ok(e)) =
                                    (start_s.parse::<u32>(), end_s.parse::<u32>())
                                {
                                    encap = BierEncap::Mpls {
                                        label_block: LabelBlock::new(s, e),
                                    };
                                    consumed.mark(gcid);
                                }
                            }
                            ["encapsulation", "ipv6"] => {
                                encap = BierEncap::Ipv6;
                                consumed.mark(gcid);
                            }
                            ["underlay", u_s] => {
                                underlay_igp = parse_bier_underlay(u_s);
                                consumed.mark(gcid);
                            }
                            _ => {}
                        }
                    }
                }
                model.multicast_mut().mpls_mut().bier_domains.insert(
                    sub_domain_id,
                    BierSubDomainConfig {
                        sub_domain_id,
                        bfr_id,
                        bfr_prefix,
                        bsl,
                        encap,
                        underlay_igp,
                    },
                );
                consumed.mark(cid);
            }
        }
    }
    consumed.mark(bier_id);
}

fn emit_xr_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    if mcast
        .vrfs
        .values()
        .any(|v| v.enabled || v.ipv6_enabled || v.mvpn.is_some())
    {
        let mr_node = ensure_child(tree, tree.root, "multicast-routing")?;
        for (vrf_name, vrf) in &mcast.vrfs {
            if !vrf.enabled && !vrf.ipv6_enabled && vrf.mvpn.is_none() {
                continue;
            }
            let parent = if vrf_name == DEFAULT_VRF {
                mr_node
            } else {
                ensure_child(tree, mr_node, &format!("vrf {vrf_name}"))?
            };
            if vrf.enabled || vrf.mvpn.is_some() {
                let af4 = ensure_child(tree, parent, "address-family ipv4")?;
                if let Some(mvpn) = &vrf.mvpn {
                    emit_cisco_vrf_mdt(af4, mvpn, tree)?;
                }
            }
            if vrf.ipv6_enabled {
                ensure_child(tree, parent, "address-family ipv6")?;
            }
        }
    }

    let has_pim_vrfs = mcast
        .vrfs
        .values()
        .any(|v| !v.rp_config.is_empty() || v.ssm_enabled || v.ssm_policy_acl.is_some());
    let has_pim_ifaces = mcast
        .interfaces
        .values()
        .any(|i| i.pim_mode.is_some() || i.pim_v6_mode.is_some());
    if has_pim_vrfs || has_pim_ifaces {
        let pim_node = ensure_child(tree, tree.root, "router pim")?;
        let mut vrf_keys: BTreeSet<&str> = mcast.vrfs.keys().map(String::as_str).collect();
        if has_pim_ifaces {
            vrf_keys.insert(DEFAULT_VRF);
        }
        for vrf_name in vrf_keys {
            let vrf_opt = mcast.vrfs.get(vrf_name);
            let parent = if vrf_name == DEFAULT_VRF {
                pim_node
            } else {
                ensure_child(tree, pim_node, &format!("vrf {vrf_name}"))?
            };

            // IPv4 address-family
            let has_v4_rp = vrf_opt.is_some_and(|v| {
                v.rp_config.static_rps.iter().any(|r| r.rp_addr.is_ipv4())
                    || v.rp_config.bsr_candidate.is_some()
                    || !v.rp_config.rp_candidates.is_empty()
                    || v.ssm_enabled
                    || v.ssm_policy_acl.is_some()
            });
            let has_v4_if =
                vrf_name == DEFAULT_VRF && mcast.interfaces.values().any(|i| i.pim_mode.is_some());
            if has_v4_rp || has_v4_if {
                let af4 = ensure_child(tree, parent, "address-family ipv4")?;
                if let Some(vrf) = vrf_opt {
                    for rp in vrf
                        .rp_config
                        .static_rps
                        .iter()
                        .filter(|r| r.rp_addr.is_ipv4())
                    {
                        let mut line = format!("rp-address {}", rp.rp_addr);
                        if let Some(acl) = &rp.group_acl {
                            line.push_str(&format!(" {acl}"));
                        }
                        if rp.bidir {
                            line.push_str(" bidir");
                        }
                        if rp.override_dynamic {
                            line.push_str(" override");
                        }
                        ensure_child(tree, af4, &line)?;
                    }
                    if let Some(acl) = &vrf.ssm_policy_acl {
                        ensure_child(tree, af4, &format!("ssm range {acl}"))?;
                    } else if vrf.ssm_enabled {
                        ensure_child(tree, af4, "ssm default")?;
                    }
                    if let Some(bsr) = &vrf.rp_config.bsr_candidate {
                        ensure_child(
                            tree,
                            af4,
                            &format!(
                                "bsr candidate-bsr {} {} {}",
                                bsr.source_iface, bsr.hash_mask_len, bsr.priority
                            ),
                        )?;
                    }
                    for cand in &vrf.rp_config.rp_candidates {
                        let mut line = format!("bsr candidate-rp {}", cand.source_iface);
                        if let Some(acl) = &cand.group_acl {
                            line.push_str(&format!(" group-list {acl}"));
                        }
                        if cand.priority != DEFAULT_RP_CANDIDATE_PRIORITY {
                            line.push_str(&format!(" priority {}", cand.priority));
                        }
                        if cand.bidir {
                            line.push_str(" bidir");
                        }
                        ensure_child(tree, af4, &line)?;
                    }
                }
                if vrf_name == DEFAULT_VRF {
                    for (iface_name, icfg) in &mcast.interfaces {
                        if let Some(mode) = icfg.pim_mode {
                            let in_node =
                                ensure_child(tree, af4, &format!("interface {iface_name}"))?;
                            ensure_child(tree, in_node, "enable")?;
                            if mode != PimMode::Sparse {
                                ensure_child(
                                    tree,
                                    in_node,
                                    &format!("mode {}", cisco_pim_mode_str(mode)),
                                )?;
                            }
                            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                                ensure_child(
                                    tree,
                                    in_node,
                                    &format!("dr-priority {}", icfg.dr_priority),
                                )?;
                            }
                            if icfg.hello_interval_secs != DEFAULT_PIM_HELLO_INTERVAL_SECS {
                                ensure_child(
                                    tree,
                                    in_node,
                                    &format!("hello-interval {}", icfg.hello_interval_secs),
                                )?;
                            }
                            if icfg.bfd_enabled {
                                ensure_child(tree, in_node, "bfd fast-detect")?;
                            }
                        }
                    }
                }
            }

            // IPv6 address-family
            let has_v6_rp = vrf_opt.is_some_and(|v| {
                v.rp_config.static_rps.iter().any(|r| r.rp_addr.is_ipv6())
                    || v.rp_config.embedded_rp_v6
            });
            let has_v6_if = vrf_name == DEFAULT_VRF
                && mcast.interfaces.values().any(|i| i.pim_v6_mode.is_some());
            if has_v6_rp || has_v6_if {
                let af6 = ensure_child(tree, parent, "address-family ipv6")?;
                if let Some(vrf) = vrf_opt {
                    for rp in vrf
                        .rp_config
                        .static_rps
                        .iter()
                        .filter(|r| r.rp_addr.is_ipv6())
                    {
                        let mut line = format!("rp-address {}", rp.rp_addr);
                        if let Some(acl) = &rp.group_acl {
                            line.push_str(&format!(" {acl}"));
                        }
                        if rp.bidir {
                            line.push_str(" bidir");
                        }
                        if rp.override_dynamic {
                            line.push_str(" override");
                        }
                        ensure_child(tree, af6, &line)?;
                    }
                    if vrf.rp_config.embedded_rp_v6 {
                        ensure_child(tree, af6, "embedded-rp")?;
                    }
                }
                if vrf_name == DEFAULT_VRF {
                    for (iface_name, icfg) in &mcast.interfaces {
                        if let Some(mode) = icfg.pim_v6_mode {
                            let in_node =
                                ensure_child(tree, af6, &format!("interface {iface_name}"))?;
                            ensure_child(tree, in_node, "enable")?;
                            if mode != PimMode::Sparse {
                                ensure_child(
                                    tree,
                                    in_node,
                                    &format!("mode {}", cisco_pim_mode_str(mode)),
                                )?;
                            }
                        }
                    }
                }
            }
        }
    }

    // router igmp (IPv4) & router mld (IPv6)
    emit_xr_igmp_or_mld(mcast, false, tree)?;
    emit_xr_igmp_or_mld(mcast, true, tree)?;

    // router msdp (default + named VRFs)
    if mcast
        .vrfs
        .values()
        .any(|v| v.msdp.as_ref().is_some_and(|m| !m.is_empty()))
    {
        let msdp_node = ensure_child(tree, tree.root, "router msdp")?;
        for (vrf_name, vrf) in &mcast.vrfs {
            let Some(msdp) = vrf.msdp.as_ref().filter(|m| !m.is_empty()) else {
                continue;
            };
            let parent = if vrf_name == DEFAULT_VRF {
                msdp_node
            } else {
                ensure_child(tree, msdp_node, &format!("vrf {vrf_name}"))?
            };
            if let Some(orig) = &msdp.originator_id {
                ensure_child(tree, parent, &format!("originator-id {orig}"))?;
            }
            for peer in &msdp.peers {
                if peer.default_peer {
                    ensure_child(tree, parent, &format!("default-peer {}", peer.peer_ip))?;
                }
                let pnode = ensure_child(tree, parent, &format!("peer {}", peer.peer_ip))?;
                if let Some(cs) = &peer.connect_source {
                    ensure_child(tree, pnode, &format!("connect-source {cs}"))?;
                }
                if let Some(mg) = &peer.mesh_group {
                    ensure_child(tree, pnode, &format!("mesh-group {mg}"))?;
                }
                if let Some(acl) = &peer.sa_filter_in {
                    ensure_child(tree, pnode, &format!("sa-filter in {acl}"))?;
                }
                if let Some(acl) = &peer.sa_filter_out {
                    ensure_child(tree, pnode, &format!("sa-filter out {acl}"))?;
                }
                if let Some(pwd) = &peer.password {
                    ensure_child(tree, pnode, &format!("password {}", pwd.reveal()))?;
                }
            }
        }
    }

    if let Some(mpls) = &mcast.mpls {
        if mpls.mldp_enabled || mpls.mldp_mofrr || mpls.mldp_recursive_fec || mpls.mldp_in_band {
            let ldp_node = ensure_child(tree, tree.root, "mpls ldp")?;
            let mldp_node = ensure_child(tree, ldp_node, "mldp")?;
            if mpls.mldp_in_band {
                ensure_child(tree, mldp_node, "in-band-signaling")?;
            }
            if mpls.mldp_mofrr {
                ensure_child(tree, mldp_node, "mofrr")?;
            }
            if mpls.mldp_recursive_fec {
                ensure_child(tree, mldp_node, "recursive-forwarding")?;
            }
        }
        let mut rest_mpls = mpls.clone();
        rest_mpls.mldp_enabled = false;
        rest_mpls.mldp_in_band = false;
        rest_mpls.mldp_recursive_fec = false;
        rest_mpls.mldp_mofrr = false;
        emit_cisco_mpls_multicast(&rest_mpls, tree)?;
    }
    if let Some(evpn) = &mcast.evpn {
        emit_evpn_multicast_block(evpn, tree)?;
    }
    emit_cisco_bgp_multicast(mcast, model, tree)?;
    Ok(())
}

fn emit_xr_igmp_or_mld(
    mcast: &MulticastConfig,
    is_mld: bool,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    let any_match = mcast.interfaces.values().any(|i| {
        if is_mld {
            i.mld_version.is_some()
                || i.static_joins.iter().any(|j| j.group.is_ipv6())
                || i.igmp_join_groups.iter().any(|j| j.group.is_ipv6())
        } else {
            i.igmp_version.is_some()
                || i.static_joins.iter().any(|j| j.group.is_ipv4())
                || i.igmp_join_groups.iter().any(|j| j.group.is_ipv4())
        }
    });
    if !any_match {
        return Ok(());
    }
    let hdr = if is_mld { "router mld" } else { "router igmp" };
    let blk_node = ensure_child(tree, tree.root, hdr)?;
    for (iface_name, icfg) in &mcast.interfaces {
        let ver = if is_mld {
            icfg.mld_version
        } else {
            icfg.igmp_version
        };
        let sjoins: Vec<&MulticastGroupJoin> = icfg
            .static_joins
            .iter()
            .filter(|j| j.group.is_ipv6() == is_mld)
            .collect();
        let jjoins: Vec<&MulticastGroupJoin> = icfg
            .igmp_join_groups
            .iter()
            .filter(|j| j.group.is_ipv6() == is_mld)
            .collect();
        if ver.is_none() && sjoins.is_empty() && jjoins.is_empty() {
            continue;
        }
        let in_node = ensure_child(tree, blk_node, &format!("interface {iface_name}"))?;
        if let Some(v) = ver {
            ensure_child(tree, in_node, &format!("version {v}"))?;
        }
        for join in sjoins {
            let line = match join.source {
                Some(src) => format!("static-group {} source {src}", join.group),
                None => format!("static-group {}", join.group),
            };
            ensure_child(tree, in_node, &line)?;
        }
        for join in jjoins {
            let line = match join.source {
                Some(src) => format!("join-group {} source {src}", join.group),
                None => format!("join-group {}", join.group),
            };
            ensure_child(tree, in_node, &line)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cisco NX-OS & Arista EOS
// ---------------------------------------------------------------------------

fn lower_nxos_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    lower_cisco_ios_multicast(tree, model, consumed);
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        match toks.as_slice() {
            ["feature", "pim"] => {
                model.multicast_mut().default_vrf_mut().enabled = true;
                consumed.mark(nid);
            }
            ["feature", "msdp"] => {
                model
                    .multicast_mut()
                    .default_vrf_mut()
                    .msdp
                    .get_or_insert_with(Default::default);
                consumed.mark(nid);
            }
            ["feature", "ngmvpn"] => {
                model
                    .multicast_mut()
                    .default_vrf_mut()
                    .mvpn
                    .get_or_insert_with(Default::default)
                    .mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
                consumed.mark(nid);
            }
            _ => {}
        }
    }
}

fn emit_nxos_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    if mcast.vrfs.values().any(|v| v.enabled) {
        ensure_child(tree, tree.root, "feature pim")?;
    }
    if mcast
        .vrfs
        .values()
        .any(|v| v.msdp.as_ref().is_some_and(|m| !m.is_empty()))
    {
        ensure_child(tree, tree.root, "feature msdp")?;
    }
    if mcast.vrfs.values().any(|v| v.mvpn.is_some()) {
        ensure_child(tree, tree.root, "feature ngmvpn")?;
    }
    emit_cisco_ios_multicast(mcast, model, tree)?;
    Ok(())
}

fn lower_eos_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    lower_cisco_ios_multicast(tree, model, consumed);
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        match toks.as_slice() {
            ["router", "multicast"] => {
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        match ct.as_slice() {
                            ["ipv4" | "routing"] => {
                                model.multicast_mut().default_vrf_mut().enabled = true;
                                consumed.mark(cid);
                                for gcid in tree.arena[cid].children.iter() {
                                    if tree.get(gcid).is_some_and(|gc| gc.text.trim() == "routing")
                                    {
                                        consumed.mark(gcid);
                                    }
                                }
                            }
                            ["ipv6"] => {
                                model.multicast_mut().default_vrf_mut().ipv6_enabled = true;
                                consumed.mark(cid);
                                for gcid in tree.arena[cid].children.iter() {
                                    if tree.get(gcid).is_some_and(|gc| gc.text.trim() == "routing")
                                    {
                                        consumed.mark(gcid);
                                    }
                                }
                            }
                            ["vrf", vrf_name] => {
                                consumed.mark(cid);
                                for gcid in tree.arena[cid].children.iter() {
                                    if let Some(gc) = tree.get(gcid) {
                                        let gt: Vec<&str> = gc.text.split_whitespace().collect();
                                        if gt.as_slice() == ["ipv4"] {
                                            model.multicast_mut().vrf_mut(vrf_name).enabled = true;
                                            consumed.mark(gcid);
                                            for gg in tree.arena[gcid].children.iter() {
                                                consumed.mark(gg);
                                            }
                                        } else if gt.as_slice() == ["ipv6"] {
                                            model.multicast_mut().vrf_mut(vrf_name).ipv6_enabled =
                                                true;
                                            consumed.mark(gcid);
                                            for gg in tree.arena[gcid].children.iter() {
                                                consumed.mark(gg);
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                consumed.mark(nid);
            }
            ["router", "pim", "sparse-mode"] => {
                lower_eos_pim_children(tree, nid, DEFAULT_VRF, model, consumed);
                consumed.mark(nid);
            }
            ["interface", iface_name, ..] => {
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        match ct.as_slice() {
                            ["pim", "ipv4", "bfd"] => {
                                model.multicast_mut().interface_mut(iface_name).bfd_enabled = true;
                                consumed.mark(cid);
                            }
                            ["pim", "ipv4", mode_s] => {
                                if let Some(mode) = parse_pim_mode(mode_s) {
                                    model.multicast_mut().interface_mut(iface_name).pim_mode =
                                        Some(mode);
                                    consumed.mark(cid);
                                }
                            }
                            ["pim", "ipv6", mode_s] => {
                                if let Some(mode) = parse_pim_mode(mode_s) {
                                    model.multicast_mut().interface_mut(iface_name).pim_v6_mode =
                                        Some(mode);
                                    consumed.mark(cid);
                                }
                            }
                            ["pim", "ipv4", "dr-priority", p_s] => {
                                if let Ok(p) = p_s.parse::<u32>() {
                                    model.multicast_mut().interface_mut(iface_name).dr_priority = p;
                                    consumed.mark(cid);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn lower_eos_pim_children(
    tree: &Tree,
    parent_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[parent_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let ct: Vec<&str> = child.text.split_whitespace().collect();
        match ct.as_slice() {
            ["vrf", sub_vrf] => {
                lower_eos_pim_children(tree, cid, sub_vrf, model, consumed);
                consumed.mark(cid);
            }
            ["ipv4" | "ipv6"] => {
                for gcid in tree.arena[cid].children.iter() {
                    if let Some(gc) = tree.get(gcid) {
                        let gt: Vec<&str> = gc.text.split_whitespace().collect();
                        match gt.as_slice() {
                            ["rp", "address", ip_s, tail @ ..] => {
                                if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                                    let acl =
                                        find_kw_value(tail, "access-list").map(str::to_string);
                                    let group_prefixes =
                                        tail.iter().filter_map(|t| parse_ip_prefix(t)).collect();
                                    model
                                        .multicast_mut()
                                        .vrf_mut(vrf_name)
                                        .rp_config
                                        .static_rps
                                        .push(StaticRpEntry {
                                            rp_addr,
                                            group_acl: acl,
                                            group_prefixes,
                                            bidir: has_kw(tail, "bidir"),
                                            override_dynamic: has_kw(tail, "override"),
                                        });
                                    consumed.mark(gcid);
                                }
                            }
                            ["ssm", "range", "standard"] => {
                                model.multicast_mut().vrf_mut(vrf_name).ssm_enabled = true;
                                consumed.mark(gcid);
                            }
                            ["ssm", "range", acl] => {
                                let v = model.multicast_mut().vrf_mut(vrf_name);
                                v.ssm_enabled = true;
                                v.ssm_policy_acl = Some((*acl).to_string());
                                consumed.mark(gcid);
                            }
                            _ => {}
                        }
                    }
                }
                consumed.mark(cid);
            }
            _ => {}
        }
    }
}

fn emit_eos_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    if mcast.vrfs.values().any(|v| v.enabled || v.ipv6_enabled) {
        let rm = ensure_child(tree, tree.root, "router multicast")?;
        for (vrf_name, vrf) in &mcast.vrfs {
            if !vrf.enabled && !vrf.ipv6_enabled {
                continue;
            }
            let parent = if vrf_name == DEFAULT_VRF {
                rm
            } else {
                ensure_child(tree, rm, &format!("vrf {vrf_name}"))?
            };
            if vrf.enabled {
                let ipv4 = ensure_child(tree, parent, "ipv4")?;
                ensure_child(tree, ipv4, "routing")?;
            }
            if vrf.ipv6_enabled {
                let ipv6 = ensure_child(tree, parent, "ipv6")?;
                ensure_child(tree, ipv6, "routing")?;
            }
        }
    }
    for (vrf_name, vrf) in &mcast.vrfs {
        let has_eos_rp = !vrf.rp_config.static_rps.is_empty()
            || (vrf.ssm_enabled && vrf.ssm_ranges_v4.is_empty() && vrf.ssm_ranges_v6.is_empty());
        if has_eos_rp {
            let rpim = ensure_child(tree, tree.root, "router pim sparse-mode")?;
            let parent = if vrf_name == DEFAULT_VRF {
                rpim
            } else {
                ensure_child(tree, rpim, &format!("vrf {vrf_name}"))?
            };
            let v4_rps: Vec<&StaticRpEntry> = vrf
                .rp_config
                .static_rps
                .iter()
                .filter(|r| r.rp_addr.is_ipv4())
                .collect();
            if !v4_rps.is_empty() || vrf.ssm_enabled {
                let ipv4 = ensure_child(tree, parent, "ipv4")?;
                for rp in v4_rps {
                    let mut line = format!("rp address {}", rp.rp_addr);
                    if let Some(acl) = &rp.group_acl {
                        line.push_str(&format!(" access-list {acl}"));
                    }
                    for p in &rp.group_prefixes {
                        line.push_str(&format!(" {p}"));
                    }
                    if rp.bidir {
                        line.push_str(" bidir");
                    }
                    if rp.override_dynamic {
                        line.push_str(" override");
                    }
                    ensure_child(tree, ipv4, &line)?;
                }
                if vrf.ssm_enabled && vrf.ssm_ranges_v4.is_empty() {
                    if let Some(acl) = &vrf.ssm_policy_acl {
                        ensure_child(tree, ipv4, &format!("ssm range {acl}"))?;
                    } else {
                        ensure_child(tree, ipv4, "ssm range standard")?;
                    }
                }
            }
            let v6_rps: Vec<&StaticRpEntry> = vrf
                .rp_config
                .static_rps
                .iter()
                .filter(|r| r.rp_addr.is_ipv6())
                .collect();
            if !v6_rps.is_empty() {
                let ipv6 = ensure_child(tree, parent, "ipv6")?;
                for rp in v6_rps {
                    let mut line = format!("rp address {}", rp.rp_addr);
                    if let Some(acl) = &rp.group_acl {
                        line.push_str(&format!(" access-list {acl}"));
                    }
                    for p in &rp.group_prefixes {
                        line.push_str(&format!(" {p}"));
                    }
                    if rp.bidir {
                        line.push_str(" bidir");
                    }
                    if rp.override_dynamic {
                        line.push_str(" override");
                    }
                    ensure_child(tree, ipv6, &line)?;
                }
            }
        }
        // Emit remaining VRF fields (BSR, Auto-RP, Anycast-RP, MSDP, static mroutes, MVPN) using IOS-compatible syntax
        let mut rem_vrf = vrf.clone();
        rem_vrf.enabled = false;
        rem_vrf.ipv6_enabled = false;
        rem_vrf.rp_config.static_rps.clear();
        if rem_vrf.ssm_ranges_v4.is_empty() && rem_vrf.ssm_ranges_v6.is_empty() {
            rem_vrf.ssm_enabled = false;
            rem_vrf.ssm_policy_acl = None;
        }
        emit_cisco_vrf_pim_and_msdp(vrf_name, &rem_vrf, tree)?;
        if let Some(mvpn) = &vrf.mvpn {
            if vrf_name != DEFAULT_VRF {
                let vrf_node =
                    ensure_child(tree, tree.root, &format!("vrf definition {vrf_name}"))?;
                emit_cisco_vrf_mdt(vrf_node, mvpn, tree)?;
            }
        }
    }
    for (iface_name, icfg) in &mcast.interfaces {
        let in_node = ensure_child(tree, tree.root, &format!("interface {iface_name}"))?;
        if let Some(mode) = icfg.pim_mode {
            ensure_child(
                tree,
                in_node,
                &format!("pim ipv4 {}", cisco_pim_mode_str(mode)),
            )?;
        }
        if let Some(mode) = icfg.pim_v6_mode {
            ensure_child(
                tree,
                in_node,
                &format!("pim ipv6 {}", cisco_pim_mode_str(mode)),
            )?;
        }
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            ensure_child(
                tree,
                in_node,
                &format!("pim ipv4 dr-priority {}", icfg.dr_priority),
            )?;
        }
        if icfg.bfd_enabled {
            ensure_child(tree, in_node, "pim ipv4 bfd")?;
        }
        let mut rem_if = icfg.clone();
        rem_if.pim_mode = None;
        rem_if.pim_v6_mode = None;
        rem_if.dr_priority = DEFAULT_PIM_DR_PRIORITY;
        rem_if.bfd_enabled = false;
        if rem_if != hier_config_ir::InterfaceMulticastConfig::default() {
            let mut single = std::collections::BTreeMap::new();
            single.insert(iface_name.clone(), rem_if);
            emit_cisco_interfaces_multicast(&single, tree)?;
        }
    }
    emit_cisco_igmp_snooping(&mcast.igmp_snooping_vlans, model, tree, false)?;
    if let Some(mpls) = &mcast.mpls {
        emit_cisco_mpls_multicast(mpls, tree)?;
    }
    if let Some(evpn) = &mcast.evpn {
        emit_evpn_multicast_block(evpn, tree)?;
    }
    emit_cisco_bgp_multicast(mcast, model, tree)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Juniper Junos
// ---------------------------------------------------------------------------

fn lower_junos_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        let rest = if toks.first().copied() == Some("set") {
            &toks[1..]
        } else {
            toks.as_slice()
        };
        if lower_junos_set_tokens(rest, model) {
            consumed.mark(nid);
        }
    }
}

fn lower_junos_set_tokens(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let (vrf_name, rest) = if toks.len() >= 3 && toks[0] == "routing-instances" {
        (toks[1], &toks[2..])
    } else {
        (DEFAULT_VRF, toks)
    };
    match rest {
        [
            "protocols",
            "pim",
            "rp",
            "static",
            "address",
            ip_s,
            tail @ ..,
        ] => {
            if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                let vrf = model.multicast_mut().vrf_mut(vrf_name);
                if rp_addr.is_ipv6() {
                    vrf.ipv6_enabled = true;
                } else {
                    vrf.enabled = true;
                }
                let group_prefixes: Vec<hier_config_ir::IpPrefix> =
                    find_kw_value(tail, "group-ranges")
                        .and_then(parse_ip_prefix)
                        .into_iter()
                        .collect();
                let override_dynamic = has_kw(tail, "override");
                let bidir = has_kw(tail, "bidirectional");
                if let Some(existing) = vrf.rp_config.static_rps.iter_mut().find(|r| {
                    r.rp_addr == rp_addr
                        && r.bidir == bidir
                        && r.override_dynamic == override_dynamic
                }) {
                    for p in group_prefixes {
                        if !existing.group_prefixes.contains(&p) {
                            existing.group_prefixes.push(p);
                        }
                    }
                } else {
                    vrf.rp_config.static_rps.push(StaticRpEntry {
                        rp_addr,
                        group_acl: None,
                        group_prefixes,
                        bidir,
                        override_dynamic,
                    });
                }
                return true;
            }
            false
        }
        [
            "protocols",
            "pim",
            "rp",
            "bootstrap-priority",
            prio_s,
            "source-interface",
            iface,
        ] => {
            if let Ok(priority) = prio_s.parse::<u8>() {
                let vrf = model.multicast_mut().vrf_mut(vrf_name);
                vrf.enabled = true;
                vrf.rp_config.bsr_candidate = Some(BsrCandidate {
                    source_iface: (*iface).to_string(),
                    hash_mask_len: DEFAULT_BSR_HASH_MASK_LEN_V4,
                    priority,
                    scope_prefix: None,
                });
                return true;
            }
            false
        }
        [
            "protocols",
            "pim",
            "rp",
            "local",
            "interface",
            iface,
            tail @ ..,
        ] => {
            let priority = find_kw_value(tail, "priority")
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY);
            let vrf = model.multicast_mut().vrf_mut(vrf_name);
            vrf.enabled = true;
            vrf.rp_config.rp_candidates.push(RpCandidate {
                source_iface: (*iface).to_string(),
                group_acl: None,
                group_prefixes: Vec::new(),
                priority,
                bidir: has_kw(tail, "bidirectional"),
                holdtime_secs: None,
            });
            true
        }
        ["protocols", "pim", "interface", iface_name, tail @ ..] => {
            model.multicast_mut().vrf_mut(vrf_name).enabled = true;
            let icfg = model.multicast_mut().interface_mut(iface_name);
            match tail {
                ["mode", mode_s] => {
                    if let Some(m) = parse_pim_mode(mode_s) {
                        icfg.pim_mode = Some(m);
                    }
                }
                ["family", "inet6", "mode", mode_s] => {
                    if let Some(m) = parse_pim_mode(mode_s) {
                        icfg.pim_v6_mode = Some(m);
                    }
                }
                ["priority", p_s] => {
                    if icfg.pim_mode.is_none() {
                        icfg.pim_mode = Some(PimMode::Sparse);
                    }
                    if let Ok(p) = p_s.parse::<u32>() {
                        icfg.dr_priority = p;
                    }
                }
                ["bfd-liveness-detection", ..] => {
                    if icfg.pim_mode.is_none() {
                        icfg.pim_mode = Some(PimMode::Sparse);
                    }
                    icfg.bfd_enabled = true;
                }
                _ => {
                    if icfg.pim_mode.is_none() {
                        icfg.pim_mode = Some(PimMode::Sparse);
                    }
                }
            }
            true
        }
        [
            "protocols",
            proto @ ("igmp" | "mld"),
            "interface",
            iface_name,
            tail @ ..,
        ] => {
            let is_mld = *proto == "mld";
            let icfg = model.multicast_mut().interface_mut(iface_name);
            match tail {
                ["version", v_s] => {
                    if let Ok(v) = v_s.parse::<u8>() {
                        if is_mld {
                            icfg.mld_version = Some(v);
                        } else {
                            icfg.igmp_version = Some(v);
                        }
                        return true;
                    }
                }
                ["static", "group", grp_s, gtail @ ..] => {
                    if let Ok(group) = grp_s.parse::<IpAddr>() {
                        let source = find_kw_value(gtail, "source").and_then(|s| s.parse().ok());
                        icfg.static_joins.push(MulticastGroupJoin { group, source });
                        return true;
                    }
                }
                _ => {}
            }
            false
        }
        ["protocols", "msdp", tail @ ..] => {
            let msdp = model
                .multicast_mut()
                .vrf_mut(vrf_name)
                .msdp
                .get_or_insert_with(Default::default);
            match tail {
                ["local-address", iface] => {
                    msdp.originator_id = Some((*iface).to_string());
                    true
                }
                ["peer", ip_s, ptail @ ..] => {
                    let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
                        return false;
                    };
                    let peer = ensure_msdp_peer(&mut msdp.peers, peer_ip);
                    if let Some(mg) = find_kw_value(ptail, "group") {
                        peer.mesh_group = Some(mg.to_string());
                    }
                    if let Some(sec) = find_kw_value(ptail, "authentication-key") {
                        peer.password = Some(SecretValue::new(sec));
                    }
                    if has_kw(ptail, "default-peer") {
                        peer.default_peer = true;
                    }
                    true
                }
                _ => false,
            }
        }
        ["protocols", "mvpn", tail @ ..] => {
            let mvpn = model
                .multicast_mut()
                .vrf_mut(vrf_name)
                .mvpn
                .get_or_insert_with(Default::default);
            mvpn.mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
            if has_kw(tail, "spt-only") {
                mvpn.mode = MvpnSignalingMode::BgpNgMvpnSptOnly;
                mvpn.rpt_spt_mode = false;
            }
            if has_kw(tail, "unicast-umh-election") {
                mvpn.umh_selection = UmhSelection::BgpSingleForwarder;
            }
            true
        }
        ["provider-tunnel", tail @ ..] => {
            let mvpn = model
                .multicast_mut()
                .vrf_mut(vrf_name)
                .mvpn
                .get_or_insert_with(Default::default);
            match tail {
                ["ldp-p2mp", ..] => {
                    mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::MldpP2mp {
                        in_band_signaling: false,
                        recursive_fec: false,
                    });
                    true
                }
                ["rsvp-te", "label-switched-path-template", tmpl] => {
                    mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::RsvpTeP2mp {
                        template_name: (*tmpl).to_string(),
                    });
                    true
                }
                ["ingress-replication", ..] => {
                    mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::IngressReplication {
                        label_mode: IrLabelMode::PerVrf,
                    });
                    true
                }
                ["bier", "sub-domain", sd_s, btail @ ..] => {
                    if let Ok(sub_domain_id) = sd_s.parse::<u8>() {
                        let bsl = find_kw_value(btail, "bsl")
                            .and_then(|s| s.parse::<u16>().ok())
                            .and_then(BitStringLength::from_bits)
                            .unwrap_or(BitStringLength::Bsl256);
                        mvpn.default_mdt_or_ipmsi =
                            Some(PmsiTunnelSpec::Bier { sub_domain_id, bsl });
                        return true;
                    }
                    false
                }
                ["sr-p2mp", id_s] => {
                    if let Ok(tree_id) = id_s.parse::<u32>() {
                        mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::SrTreeSid { tree_id });
                        return true;
                    }
                    false
                }
                _ => false,
            }
        }
        ["protocols", "evpn", tail @ ..]
            if has_kw(tail, "igmp-snooping") || has_kw(tail, "smet") || has_kw(tail, "oism") =>
        {
            let evpn = model.multicast_mut().evpn_mut();
            if has_kw(tail, "oism") {
                evpn.oism_enabled = true;
                if let Some(vni_s) = find_kw_value(tail, "sbd-vni") {
                    evpn.sbd_vni = vni_s.parse().ok();
                }
            } else {
                evpn.igmp_snooping_proxy = true;
                evpn.smet_enabled = true;
            }
            true
        }
        _ => false,
    }
}

fn emit_junos_multicast(
    mcast: &MulticastConfig,
    _model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let pfx = if vrf_name == DEFAULT_VRF {
            "set".to_string()
        } else {
            format!("set routing-instances {vrf_name}")
        };
        for rp in &vrf.rp_config.static_rps {
            let mut base = format!("{pfx} protocols pim rp static address {}", rp.rp_addr);
            if rp.bidir {
                base.push_str(" bidirectional");
            }
            if rp.override_dynamic {
                base.push_str(" override");
            }
            if rp.group_prefixes.is_empty() {
                ensure_child(tree, tree.root, &base)?;
            } else {
                for gp in &rp.group_prefixes {
                    ensure_child(tree, tree.root, &format!("{base} group-ranges {gp}"))?;
                }
            }
        }
        if let Some(bsr) = &vrf.rp_config.bsr_candidate {
            ensure_child(
                tree,
                tree.root,
                &format!(
                    "{pfx} protocols pim rp bootstrap-priority {} source-interface {}",
                    bsr.priority, bsr.source_iface
                ),
            )?;
        }
        for cand in &vrf.rp_config.rp_candidates {
            let mut line = format!(
                "{pfx} protocols pim rp local interface {} priority {}",
                cand.source_iface, cand.priority
            );
            if cand.bidir {
                line.push_str(" bidirectional");
            }
            ensure_child(tree, tree.root, &line)?;
        }
        if let Some(msdp) = &vrf.msdp {
            if let Some(orig) = &msdp.originator_id {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("{pfx} protocols msdp local-address {orig}"),
                )?;
            }
            for peer in &msdp.peers {
                let mut pline = format!("{pfx} protocols msdp peer {}", peer.peer_ip);
                if let Some(mg) = &peer.mesh_group {
                    pline.push_str(&format!(" group {mg}"));
                }
                if peer.default_peer {
                    pline.push_str(" default-peer");
                }
                if let Some(pwd) = &peer.password {
                    pline.push_str(&format!(" authentication-key {}", pwd.reveal()));
                }
                ensure_child(tree, tree.root, &pline)?;
            }
        }
        if vrf_name != DEFAULT_VRF {
            if let Some(mvpn) = &vrf.mvpn {
                if mvpn.rpt_spt_mode {
                    ensure_child(tree, tree.root, &format!("{pfx} protocols mvpn"))?;
                } else {
                    ensure_child(
                        tree,
                        tree.root,
                        &format!("{pfx} protocols mvpn mvpn-mode spt-only"),
                    )?;
                }
                if mvpn.umh_selection == UmhSelection::BgpSingleForwarder {
                    ensure_child(
                        tree,
                        tree.root,
                        &format!("{pfx} protocols mvpn unicast-umh-election"),
                    )?;
                }
                if let Some(tunnel) = &mvpn.default_mdt_or_ipmsi {
                    let pt_line = match tunnel {
                        PmsiTunnelSpec::MldpP2mp { .. } => {
                            format!("{pfx} provider-tunnel ldp-p2mp")
                        }
                        PmsiTunnelSpec::RsvpTeP2mp { template_name } => format!(
                            "{pfx} provider-tunnel rsvp-te label-switched-path-template {template_name}"
                        ),
                        PmsiTunnelSpec::IngressReplication { .. } => {
                            format!("{pfx} provider-tunnel ingress-replication")
                        }
                        PmsiTunnelSpec::Bier { sub_domain_id, bsl } => {
                            if *bsl == BitStringLength::Bsl256 {
                                format!("{pfx} provider-tunnel bier sub-domain {sub_domain_id}")
                            } else {
                                format!(
                                    "{pfx} provider-tunnel bier sub-domain {sub_domain_id} bsl {}",
                                    bsl.bits()
                                )
                            }
                        }
                        PmsiTunnelSpec::SrTreeSid { tree_id } => {
                            format!("{pfx} provider-tunnel sr-p2mp {tree_id}")
                        }
                        _ => String::new(),
                    };
                    if !pt_line.is_empty() {
                        ensure_child(tree, tree.root, &pt_line)?;
                    }
                }
            }
        }
    }

    // Emit interface PIM/IGMP/MLD unconditionally (even when `mcast.vrfs` had no explicit `"default"` entry!)
    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            ensure_child(
                tree,
                tree.root,
                &format!(
                    "set protocols pim interface {iface_name} mode {}",
                    cisco_pim_mode_str(mode)
                ),
            )?;
            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                ensure_child(
                    tree,
                    tree.root,
                    &format!(
                        "set protocols pim interface {iface_name} priority {}",
                        icfg.dr_priority
                    ),
                )?;
            }
            if icfg.bfd_enabled {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("set protocols pim interface {iface_name} bfd-liveness-detection"),
                )?;
            }
        }
        if let Some(mode) = icfg.pim_v6_mode {
            ensure_child(
                tree,
                tree.root,
                &format!(
                    "set protocols pim interface {iface_name} family inet6 mode {}",
                    cisco_pim_mode_str(mode)
                ),
            )?;
        }
        if let Some(v) = icfg.igmp_version {
            ensure_child(
                tree,
                tree.root,
                &format!("set protocols igmp interface {iface_name} version {v}"),
            )?;
        }
        if let Some(v) = icfg.mld_version {
            ensure_child(
                tree,
                tree.root,
                &format!("set protocols mld interface {iface_name} version {v}"),
            )?;
        }
        for join in &icfg.static_joins {
            let proto = if join.group.is_ipv6() { "mld" } else { "igmp" };
            let line = match join.source {
                Some(src) => format!(
                    "set protocols {proto} interface {iface_name} static group {} source {src}",
                    join.group
                ),
                None => format!(
                    "set protocols {proto} interface {iface_name} static group {}",
                    join.group
                ),
            };
            ensure_child(tree, tree.root, &line)?;
        }
    }

    if let Some(evpn) = &mcast.evpn {
        if evpn.smet_enabled || evpn.igmp_snooping_proxy {
            ensure_child(tree, tree.root, "set protocols evpn igmp-snooping proxy")?;
        }
        if evpn.oism_enabled {
            let line = match evpn.sbd_vni {
                Some(vni) => format!("set protocols evpn oism sbd-vni {vni}"),
                None => "set protocols evpn oism".to_string(),
            };
            ensure_child(tree, tree.root, &line)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Nokia SR Linux (SRL — flat `set [/] network-instance ...` + block fallback)
// ---------------------------------------------------------------------------

fn lower_srl_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        // Flat set-style SRL lines: `set [/] network-instance <vrf> protocols ...`
        let rest = match toks.as_slice() {
            ["set", "/", tail @ ..] | ["set", tail @ ..] => tail,
            other => other,
        };
        if lower_srl_set_tokens(rest, model) {
            consumed.mark(nid);
            continue;
        }
        // Hierarchical block fallback: `network-instance <vrf> -> protocols pim`
        if toks.len() >= 2 && toks[0] == "network-instance" {
            let vrf_name = toks[1];
            for cid in tree.arena[nid].children.iter() {
                if let Some(child) = tree.get(cid) {
                    let ct: Vec<&str> = child.text.split_whitespace().collect();
                    if ct.as_slice() == ["protocols", "pim"] {
                        model.multicast_mut().vrf_mut(vrf_name).enabled = true;
                        consumed.mark(cid);
                    }
                }
            }
        }
    }
}

fn lower_srl_set_tokens(toks: &[&str], model: &mut NeutralConfig) -> bool {
    match toks {
        ["network-instance", vrf_name, "protocols", "pim", tail @ ..] => {
            model.multicast_mut().vrf_mut(vrf_name).enabled = true;
            match tail {
                [] | ["admin-state", "enable"] => true,
                ["ssm", "range", acl] => {
                    let v = model.multicast_mut().vrf_mut(vrf_name);
                    v.ssm_enabled = true;
                    if *acl != "default" {
                        v.ssm_policy_acl = Some((*acl).to_string());
                    }
                    true
                }
                ["rp", "static-rp", ip_s, rtail @ ..] => {
                    if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                        let group_prefixes =
                            rtail.iter().filter_map(|s| parse_ip_prefix(s)).collect();
                        model
                            .multicast_mut()
                            .vrf_mut(vrf_name)
                            .rp_config
                            .static_rps
                            .push(StaticRpEntry {
                                rp_addr,
                                group_acl: None,
                                group_prefixes,
                                bidir: has_kw(rtail, "bidir"),
                                override_dynamic: has_kw(rtail, "override"),
                            });
                        return true;
                    }
                    false
                }
                ["interface", iface_name, itail @ ..] => {
                    let icfg = model.multicast_mut().interface_mut(iface_name);
                    if icfg.pim_mode.is_none() {
                        icfg.pim_mode = Some(PimMode::Sparse);
                    }
                    match itail {
                        ["mode", m_s] => {
                            if let Some(m) = parse_pim_mode(m_s) {
                                icfg.pim_mode = Some(m);
                            }
                        }
                        ["dr-priority", p_s] => {
                            if let Ok(p) = p_s.parse::<u32>() {
                                icfg.dr_priority = p;
                            }
                        }
                        _ => {}
                    }
                    true
                }
                _ => false,
            }
        }
        [
            "network-instance",
            _vrf_name,
            "protocols",
            proto @ ("igmp" | "mld"),
            "interface",
            iface_name,
            tail @ ..,
        ] => {
            let is_mld = *proto == "mld";
            let icfg = model.multicast_mut().interface_mut(iface_name);
            match tail {
                ["version", v_s] => {
                    if let Ok(v) = v_s.parse::<u8>() {
                        if is_mld {
                            icfg.mld_version = Some(v);
                        } else {
                            icfg.igmp_version = Some(v);
                        }
                        return true;
                    }
                    false
                }
                ["static-group", grp_s, gtail @ ..] => {
                    if let Ok(group) = grp_s.parse::<IpAddr>() {
                        let source = find_kw_value(gtail, "source").and_then(|s| s.parse().ok());
                        icfg.static_joins.push(MulticastGroupJoin { group, source });
                        return true;
                    }
                    false
                }
                _ => false,
            }
        }
        [
            "network-instance",
            vrf_name,
            "protocols",
            "bgp-vpn",
            "mvpn",
            tail @ ..,
        ] => {
            let mvpn = model
                .multicast_mut()
                .vrf_mut(vrf_name)
                .mvpn
                .get_or_insert_with(Default::default);
            if has_kw(tail, "spt-only") {
                mvpn.mode = MvpnSignalingMode::BgpNgMvpnSptOnly;
                mvpn.rpt_spt_mode = false;
            } else {
                mvpn.mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
            }
            if let Some(spec) = parse_pmsi_spec_tokens(tail) {
                mvpn.default_mdt_or_ipmsi = Some(spec);
            }
            true
        }
        [
            "network-instance",
            _vrf,
            "protocols",
            "bgp-evpn",
            "igmp-snooping-proxy",
        ] => {
            let evpn = model.multicast_mut().evpn_mut();
            evpn.igmp_snooping_proxy = true;
            evpn.smet_enabled = true;
            true
        }
        _ => false,
    }
}

fn emit_srl_multicast(mcast: &MulticastConfig, tree: &mut Tree) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        if vrf.enabled {
            ensure_child(
                tree,
                tree.root,
                &format!("set network-instance {vrf_name} protocols pim admin-state enable"),
            )?;
        }
        if vrf.ssm_enabled {
            let rng = vrf.ssm_policy_acl.as_deref().unwrap_or("default");
            ensure_child(
                tree,
                tree.root,
                &format!("set network-instance {vrf_name} protocols pim ssm range {rng}"),
            )?;
        }
        for rp in &vrf.rp_config.static_rps {
            let mut line = format!(
                "set network-instance {vrf_name} protocols pim rp static-rp {}",
                rp.rp_addr
            );
            for gp in &rp.group_prefixes {
                line.push_str(&format!(" {gp}"));
            }
            if rp.bidir {
                line.push_str(" bidir");
            }
            if rp.override_dynamic {
                line.push_str(" override");
            }
            ensure_child(tree, tree.root, &line)?;
        }
        if let Some(mvpn) = &vrf.mvpn {
            let mut line = format!("set network-instance {vrf_name} protocols bgp-vpn mvpn");
            if let Some(spec) = &mvpn.default_mdt_or_ipmsi {
                line.push_str(&format!(" {}", format_pmsi_spec_tokens(spec, false)));
            }
            if !mvpn.rpt_spt_mode {
                line.push_str(" spt-only");
            }
            ensure_child(tree, tree.root, &line)?;
        }
    }
    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            ensure_child(
                tree,
                tree.root,
                &format!(
                    "set network-instance default protocols pim interface {iface_name} mode {}",
                    cisco_pim_mode_str(mode)
                ),
            )?;
            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                ensure_child(
                    tree,
                    tree.root,
                    &format!(
                        "set network-instance default protocols pim interface {iface_name} dr-priority {}",
                        icfg.dr_priority
                    ),
                )?;
            }
        }
        if let Some(v) = icfg.igmp_version {
            ensure_child(
                tree,
                tree.root,
                &format!(
                    "set network-instance default protocols igmp interface {iface_name} version {v}"
                ),
            )?;
        }
        if let Some(v) = icfg.mld_version {
            ensure_child(
                tree,
                tree.root,
                &format!(
                    "set network-instance default protocols mld interface {iface_name} version {v}"
                ),
            )?;
        }
        for join in &icfg.static_joins {
            let proto = if join.group.is_ipv6() { "mld" } else { "igmp" };
            let line = match join.source {
                Some(src) => format!(
                    "set network-instance default protocols {proto} interface {iface_name} static-group {} source {src}",
                    join.group
                ),
                None => format!(
                    "set network-instance default protocols {proto} interface {iface_name} static-group {}",
                    join.group
                ),
            };
            ensure_child(tree, tree.root, &line)?;
        }
    }
    if let Some(evpn) = &mcast.evpn {
        if evpn.smet_enabled || evpn.igmp_snooping_proxy {
            ensure_child(
                tree,
                tree.root,
                "set network-instance default protocols bgp-evpn igmp-snooping-proxy",
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Aruba AOS-CX (`router pim [vrf <vrf>]` + interface `ip pim-sparse` + IOS fallback)
// ---------------------------------------------------------------------------

fn lower_aoscx_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    lower_cisco_ios_multicast(tree, model, consumed);
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        match toks.as_slice() {
            ["router", "pim", tail @ ..] => {
                let vrf_name = find_kw_value(tail, "vrf").unwrap_or(DEFAULT_VRF);
                model.multicast_mut().vrf_mut(vrf_name).enabled = true;
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        match ct.as_slice() {
                            ["enable"] => {
                                consumed.mark(cid);
                            }
                            ["rp-address", ip_s, rtail @ ..] => {
                                if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                                    let group_prefixes =
                                        rtail.iter().filter_map(|s| parse_ip_prefix(s)).collect();
                                    model
                                        .multicast_mut()
                                        .vrf_mut(vrf_name)
                                        .rp_config
                                        .static_rps
                                        .push(StaticRpEntry {
                                            rp_addr,
                                            group_acl: None,
                                            group_prefixes,
                                            bidir: has_kw(rtail, "bidir"),
                                            override_dynamic: has_kw(rtail, "override"),
                                        });
                                    consumed.mark(cid);
                                }
                            }
                            ["bsr-candidate", "source-ip-interface", iface, btail @ ..] => {
                                let hash_mask_len = find_kw_value(btail, "hash-mask-length")
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4);
                                let priority = find_kw_value(btail, "priority")
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(DEFAULT_BSR_PRIORITY);
                                model
                                    .multicast_mut()
                                    .vrf_mut(vrf_name)
                                    .rp_config
                                    .bsr_candidate = Some(BsrCandidate {
                                    source_iface: (*iface).to_string(),
                                    hash_mask_len,
                                    priority,
                                    scope_prefix: None,
                                });
                                consumed.mark(cid);
                            }
                            ["rp-candidate", "source-ip-interface", iface, rtail @ ..] => {
                                let priority = find_kw_value(rtail, "priority")
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY);
                                let group_prefixes = find_kw_value(rtail, "group-prefix")
                                    .and_then(parse_ip_prefix)
                                    .into_iter()
                                    .collect();
                                model
                                    .multicast_mut()
                                    .vrf_mut(vrf_name)
                                    .rp_config
                                    .rp_candidates
                                    .push(RpCandidate {
                                        source_iface: (*iface).to_string(),
                                        group_acl: None,
                                        group_prefixes,
                                        priority,
                                        bidir: false,
                                        holdtime_secs: None,
                                    });
                                consumed.mark(cid);
                            }
                            ["ssm", "range", rng] => {
                                let v = model.multicast_mut().vrf_mut(vrf_name);
                                v.ssm_enabled = true;
                                if *rng != "default" {
                                    v.ssm_policy_acl = Some((*rng).to_string());
                                }
                                consumed.mark(cid);
                            }
                            _ => {}
                        }
                    }
                }
                consumed.mark(nid);
            }
            ["interface", iface_name, ..] => {
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        match ct.as_slice() {
                            ["ip", "pim-sparse", "dr-priority", p_s] => {
                                if let Ok(p) = p_s.parse::<u32>() {
                                    let icfg = model.multicast_mut().interface_mut(iface_name);
                                    if icfg.pim_mode.is_none() {
                                        icfg.pim_mode = Some(PimMode::Sparse);
                                    }
                                    icfg.dr_priority = p;
                                    consumed.mark(cid);
                                }
                            }
                            ["ip", "pim-sparse", "hello-interval", s_s] => {
                                if let Ok(s) = s_s.parse::<u16>() {
                                    let icfg = model.multicast_mut().interface_mut(iface_name);
                                    if icfg.pim_mode.is_none() {
                                        icfg.pim_mode = Some(PimMode::Sparse);
                                    }
                                    icfg.hello_interval_secs = s;
                                    consumed.mark(cid);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn emit_aoscx_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    emit_cisco_ios_multicast_inner(mcast, model, tree, true)
}

// ---------------------------------------------------------------------------
// Huawei VRP & HP Comware5 (`multicast routing-enable`, `pim`, `msdp`, `igmp`)
// ---------------------------------------------------------------------------

fn lower_vrp_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    lower_cisco_ios_multicast(tree, model, consumed);
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        match toks.as_slice() {
            ["multicast", "routing-enable"] => {
                model.multicast_mut().default_vrf_mut().enabled = true;
                consumed.mark(nid);
            }
            ["multicast", "ipv6", "routing-enable"] => {
                model.multicast_mut().default_vrf_mut().ipv6_enabled = true;
                consumed.mark(nid);
            }
            ["pim", tail @ ..] => {
                let vrf_name = find_kw_value(tail, "vpn-instance").unwrap_or(DEFAULT_VRF);
                model.multicast_mut().vrf_mut(vrf_name).enabled = true;
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        match ct.as_slice() {
                            ["static-rp", ip_s, rtail @ ..] => {
                                if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                                    let override_dynamic = has_kw(rtail, "preferred");
                                    let group_acl = rtail
                                        .first()
                                        .copied()
                                        .filter(|t| !t.eq_ignore_ascii_case("preferred"))
                                        .map(str::to_string);
                                    model
                                        .multicast_mut()
                                        .vrf_mut(vrf_name)
                                        .rp_config
                                        .static_rps
                                        .push(StaticRpEntry {
                                            rp_addr,
                                            group_acl,
                                            group_prefixes: Vec::new(),
                                            bidir: false,
                                            override_dynamic,
                                        });
                                    consumed.mark(cid);
                                }
                            }
                            ["c-bsr", iface, btail @ ..] => {
                                let hash_mask_len = btail
                                    .first()
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4);
                                let priority = btail
                                    .get(1)
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(DEFAULT_BSR_PRIORITY);
                                model
                                    .multicast_mut()
                                    .vrf_mut(vrf_name)
                                    .rp_config
                                    .bsr_candidate = Some(BsrCandidate {
                                    source_iface: (*iface).to_string(),
                                    hash_mask_len,
                                    priority,
                                    scope_prefix: None,
                                });
                                consumed.mark(cid);
                            }
                            ["c-rp", iface, rtail @ ..] => {
                                let priority = find_kw_value(rtail, "priority")
                                    .and_then(|s| s.parse().ok())
                                    .unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY);
                                let group_acl =
                                    find_kw_value(rtail, "group-policy").map(str::to_string);
                                model
                                    .multicast_mut()
                                    .vrf_mut(vrf_name)
                                    .rp_config
                                    .rp_candidates
                                    .push(RpCandidate {
                                        source_iface: (*iface).to_string(),
                                        group_acl,
                                        group_prefixes: Vec::new(),
                                        priority,
                                        bidir: false,
                                        holdtime_secs: None,
                                    });
                                consumed.mark(cid);
                            }
                            ["ssm-policy", acl] => {
                                let v = model.multicast_mut().vrf_mut(vrf_name);
                                v.ssm_enabled = true;
                                if *acl != "default" {
                                    v.ssm_policy_acl = Some((*acl).to_string());
                                }
                                consumed.mark(cid);
                            }
                            _ => {}
                        }
                    }
                }
                consumed.mark(nid);
            }
            ["msdp", tail @ ..] => {
                let vrf_name = find_kw_value(tail, "vpn-instance").unwrap_or(DEFAULT_VRF);
                let msdp = model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .msdp
                    .get_or_insert_with(Default::default);
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        match ct.as_slice() {
                            ["originating-rp", iface] => {
                                msdp.originator_id = Some((*iface).to_string());
                                consumed.mark(cid);
                            }
                            ["peer", ip_s, "connect-interface", iface] => {
                                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                    ensure_msdp_peer(&mut msdp.peers, peer_ip).connect_source =
                                        Some((*iface).to_string());
                                    consumed.mark(cid);
                                }
                            }
                            ["peer", ip_s, "mesh-group", mg] => {
                                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                    ensure_msdp_peer(&mut msdp.peers, peer_ip).mesh_group =
                                        Some((*mg).to_string());
                                    consumed.mark(cid);
                                }
                            }
                            ["peer", ip_s, "cipher", sec_s] => {
                                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                    ensure_msdp_peer(&mut msdp.peers, peer_ip).password =
                                        Some(SecretValue::new(*sec_s));
                                    consumed.mark(cid);
                                }
                            }
                            ["static-rpf-peer", ip_s] => {
                                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                    ensure_msdp_peer(&mut msdp.peers, peer_ip).default_peer = true;
                                    consumed.mark(cid);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                consumed.mark(nid);
            }
            ["interface", iface_name, ..] => {
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        match ct.as_slice() {
                            ["pim", mode_s] => {
                                if let Some(m) = parse_pim_mode(mode_s) {
                                    model.multicast_mut().interface_mut(iface_name).pim_mode =
                                        Some(m);
                                    consumed.mark(cid);
                                }
                            }
                            ["pim", "ipv6", mode_s] => {
                                if let Some(m) = parse_pim_mode(mode_s) {
                                    model.multicast_mut().interface_mut(iface_name).pim_v6_mode =
                                        Some(m);
                                    consumed.mark(cid);
                                }
                            }
                            ["pim", "hello-option", "dr-priority", p_s] => {
                                if let Ok(p) = p_s.parse::<u32>() {
                                    model.multicast_mut().interface_mut(iface_name).dr_priority = p;
                                    consumed.mark(cid);
                                }
                            }
                            ["igmp", "enable"] => {
                                let icfg = model.multicast_mut().interface_mut(iface_name);
                                if icfg.igmp_version.is_none() {
                                    icfg.igmp_version = Some(2);
                                }
                                consumed.mark(cid);
                            }
                            ["igmp", "version", v_s] => {
                                if let Ok(v) = v_s.parse::<u8>() {
                                    model.multicast_mut().interface_mut(iface_name).igmp_version =
                                        Some(v);
                                    consumed.mark(cid);
                                }
                            }
                            ["igmp", "static-group", grp_s, gtail @ ..] => {
                                if let Ok(group) = grp_s.parse::<IpAddr>() {
                                    let source =
                                        find_kw_value(gtail, "source").and_then(|s| s.parse().ok());
                                    model
                                        .multicast_mut()
                                        .interface_mut(iface_name)
                                        .static_joins
                                        .push(MulticastGroupJoin { group, source });
                                    consumed.mark(cid);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

const fn vrp_pim_mode_str(mode: PimMode) -> &'static str {
    match mode {
        PimMode::Sparse | PimMode::SparseDense => "sm",
        PimMode::Dense => "dm",
        PimMode::SsmOnly => "ssm",
        PimMode::Bidir => "bidir",
        PimMode::Passive => "silent",
    }
}

fn emit_vrp_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    tree: &mut Tree,
) -> Result<(), RenderError> {
    if let Some(def) = mcast.vrfs.get(DEFAULT_VRF) {
        if def.enabled {
            ensure_child(tree, tree.root, "multicast routing-enable")?;
        }
        if def.ipv6_enabled {
            ensure_child(tree, tree.root, "multicast ipv6 routing-enable")?;
        }
    }
    for (vrf_name, vrf) in &mcast.vrfs {
        let pim_hdr = if vrf_name == DEFAULT_VRF {
            "pim".to_string()
        } else {
            format!("pim vpn-instance {vrf_name}")
        };
        if !vrf.rp_config.static_rps.is_empty()
            || vrf.rp_config.bsr_candidate.is_some()
            || !vrf.rp_config.rp_candidates.is_empty()
            || vrf.ssm_enabled
            || (vrf_name != DEFAULT_VRF && vrf.enabled)
        {
            let pim_node = ensure_child(tree, tree.root, &pim_hdr)?;
            for rp in &vrf.rp_config.static_rps {
                let mut line = format!("static-rp {}", rp.rp_addr);
                if let Some(acl) = &rp.group_acl {
                    line.push_str(&format!(" {acl}"));
                }
                if rp.override_dynamic {
                    line.push_str(" preferred");
                }
                ensure_child(tree, pim_node, &line)?;
            }
            if let Some(bsr) = &vrf.rp_config.bsr_candidate {
                ensure_child(
                    tree,
                    pim_node,
                    &format!(
                        "c-bsr {} {} {}",
                        bsr.source_iface, bsr.hash_mask_len, bsr.priority
                    ),
                )?;
            }
            for cand in &vrf.rp_config.rp_candidates {
                let mut line = format!("c-rp {} priority {}", cand.source_iface, cand.priority);
                if let Some(acl) = &cand.group_acl {
                    line.push_str(&format!(" group-policy {acl}"));
                }
                ensure_child(tree, pim_node, &line)?;
            }
            if vrf.ssm_enabled {
                let pol = vrf.ssm_policy_acl.as_deref().unwrap_or("default");
                ensure_child(tree, pim_node, &format!("ssm-policy {pol}"))?;
            }
        }
        if let Some(msdp) = vrf.msdp.as_ref().filter(|m| !m.is_empty()) {
            let msdp_hdr = if vrf_name == DEFAULT_VRF {
                "msdp".to_string()
            } else {
                format!("msdp vpn-instance {vrf_name}")
            };
            let mnode = ensure_child(tree, tree.root, &msdp_hdr)?;
            if let Some(orig) = &msdp.originator_id {
                ensure_child(tree, mnode, &format!("originating-rp {orig}"))?;
            }
            for peer in &msdp.peers {
                if let Some(cs) = &peer.connect_source {
                    ensure_child(
                        tree,
                        mnode,
                        &format!("peer {} connect-interface {cs}", peer.peer_ip),
                    )?;
                }
                if let Some(mg) = &peer.mesh_group {
                    ensure_child(
                        tree,
                        mnode,
                        &format!("peer {} mesh-group {mg}", peer.peer_ip),
                    )?;
                }
                if let Some(pwd) = &peer.password {
                    ensure_child(
                        tree,
                        mnode,
                        &format!("peer {} cipher {}", peer.peer_ip, pwd.reveal()),
                    )?;
                }
                if peer.default_peer {
                    ensure_child(tree, mnode, &format!("static-rpf-peer {}", peer.peer_ip))?;
                }
            }
        }
        if let Some(mvpn) = &vrf.mvpn {
            if vrf_name != DEFAULT_VRF {
                let vrf_node =
                    ensure_child(tree, tree.root, &format!("vrf definition {vrf_name}"))?;
                emit_cisco_vrf_mdt(vrf_node, mvpn, tree)?;
            }
        }
    }
    for (iface_name, icfg) in &mcast.interfaces {
        let in_node = ensure_child(tree, tree.root, &format!("interface {iface_name}"))?;
        if let Some(mode) = icfg.pim_mode {
            ensure_child(tree, in_node, &format!("pim {}", vrp_pim_mode_str(mode)))?;
        }
        if let Some(mode) = icfg.pim_v6_mode {
            ensure_child(
                tree,
                in_node,
                &format!("pim ipv6 {}", vrp_pim_mode_str(mode)),
            )?;
        }
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            ensure_child(
                tree,
                in_node,
                &format!("pim hello-option dr-priority {}", icfg.dr_priority),
            )?;
        }
        if let Some(v) = icfg.igmp_version {
            ensure_child(tree, in_node, &format!("igmp version {v}"))?;
        }
        for join in &icfg.static_joins {
            let line = match join.source {
                Some(src) => format!("igmp static-group {} source {src}", join.group),
                None => format!("igmp static-group {}", join.group),
            };
            ensure_child(tree, in_node, &line)?;
        }
    }
    if let Some(mpls) = &mcast.mpls {
        emit_cisco_mpls_multicast(mpls, tree)?;
    }
    if let Some(evpn) = &mcast.evpn {
        emit_evpn_multicast_block(evpn, tree)?;
    }
    emit_cisco_bgp_multicast(mcast, model, tree)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// VyOS (`set protocols pim / pim6 / igmp ...`)
// ---------------------------------------------------------------------------

fn lower_vyos_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
        let rest = if toks.first().copied() == Some("set") {
            &toks[1..]
        } else {
            toks.as_slice()
        };
        if lower_vyos_set_tokens(rest, model) {
            consumed.mark(nid);
        }
    }
}

fn lower_vyos_set_tokens(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let (vrf_name, rest) = if toks.len() >= 3 && toks[0] == "vrf" && toks[1] == "name" {
        (toks[2], &toks[3..])
    } else {
        (DEFAULT_VRF, toks)
    };
    match rest {
        [
            "protocols",
            proto @ ("pim" | "pim6"),
            "rp",
            "address",
            ip_s,
            "group",
            pfx_s,
        ] => {
            if let (Ok(rp_addr), Some(gp)) = (ip_s.parse::<IpAddr>(), parse_ip_prefix(pfx_s)) {
                let vrf = model.multicast_mut().vrf_mut(vrf_name);
                if *proto == "pim6" {
                    vrf.ipv6_enabled = true;
                } else {
                    vrf.enabled = true;
                }
                if let Some(existing) = vrf
                    .rp_config
                    .static_rps
                    .iter_mut()
                    .find(|r| r.rp_addr == rp_addr)
                {
                    if !existing.group_prefixes.contains(&gp) {
                        existing.group_prefixes.push(gp);
                    }
                } else {
                    vrf.rp_config.static_rps.push(StaticRpEntry {
                        rp_addr,
                        group_acl: None,
                        group_prefixes: vec![gp],
                        bidir: false,
                        override_dynamic: false,
                    });
                }
                return true;
            }
            false
        }
        ["protocols", proto @ ("pim" | "pim6"), "rp", "address", ip_s] => {
            if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                let vrf = model.multicast_mut().vrf_mut(vrf_name);
                if *proto == "pim6" {
                    vrf.ipv6_enabled = true;
                } else {
                    vrf.enabled = true;
                }
                vrf.rp_config.static_rps.push(StaticRpEntry {
                    rp_addr,
                    group_acl: None,
                    group_prefixes: Vec::new(),
                    bidir: false,
                    override_dynamic: false,
                });
                return true;
            }
            false
        }
        [
            "protocols",
            "pim",
            "spt-switchover",
            "infinity-and-beyond",
            tail @ ..,
        ] => {
            let vrf = model.multicast_mut().vrf_mut(vrf_name);
            vrf.enabled = true;
            if let Some(pl) = find_kw_value(tail, "prefix-list") {
                vrf.spt_switchover = SptThreshold::InfinityAcl(pl.to_string());
            } else {
                vrf.spt_switchover = SptThreshold::Infinity;
            }
            true
        }
        [
            "protocols",
            proto @ ("pim" | "pim6"),
            "interface",
            iface_name,
            tail @ ..,
        ] => {
            let is_v6 = *proto == "pim6";
            let vrf = model.multicast_mut().vrf_mut(vrf_name);
            if is_v6 {
                vrf.ipv6_enabled = true;
            } else {
                vrf.enabled = true;
            }
            let icfg = model.multicast_mut().interface_mut(iface_name);
            if is_v6 && icfg.pim_v6_mode.is_none() {
                icfg.pim_v6_mode = Some(PimMode::Sparse);
            } else if !is_v6 && icfg.pim_mode.is_none() {
                icfg.pim_mode = Some(PimMode::Sparse);
            }
            match tail {
                [] => true,
                ["passive"] => {
                    if is_v6 {
                        icfg.pim_v6_mode = Some(PimMode::Passive);
                    } else {
                        icfg.pim_mode = Some(PimMode::Passive);
                    }
                    true
                }
                ["dr-priority", p_s] => {
                    if let Ok(p) = p_s.parse::<u32>() {
                        icfg.dr_priority = p;
                        return true;
                    }
                    false
                }
                ["hello", s_s] => {
                    if let Ok(s) = s_s.parse::<u16>() {
                        icfg.hello_interval_secs = s;
                        return true;
                    }
                    false
                }
                ["bfd"] => {
                    icfg.bfd_enabled = true;
                    true
                }
                ["igmp", "version", v_s] => {
                    if let Ok(v) = v_s.parse::<u8>() {
                        icfg.igmp_version = Some(v);
                        return true;
                    }
                    false
                }
                ["igmp" | "mld", "join", grp_s, gtail @ ..] => {
                    if let Ok(group) = grp_s.parse::<IpAddr>() {
                        let source = find_kw_value(gtail, "source").and_then(|s| s.parse().ok());
                        icfg.static_joins.push(MulticastGroupJoin { group, source });
                        return true;
                    }
                    false
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn emit_vyos_multicast(mcast: &MulticastConfig, tree: &mut Tree) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let pfx = if vrf_name == DEFAULT_VRF {
            "set".to_string()
        } else {
            format!("set vrf name {vrf_name}")
        };
        for rp in &vrf.rp_config.static_rps {
            let proto = if rp.rp_addr.is_ipv6() { "pim6" } else { "pim" };
            if rp.group_prefixes.is_empty() {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("{pfx} protocols {proto} rp address {}", rp.rp_addr),
                )?;
            } else {
                for gp in &rp.group_prefixes {
                    ensure_child(
                        tree,
                        tree.root,
                        &format!(
                            "{pfx} protocols {proto} rp address {} group {gp}",
                            rp.rp_addr
                        ),
                    )?;
                }
            }
        }
        match &vrf.spt_switchover {
            SptThreshold::Infinity => {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("{pfx} protocols pim spt-switchover infinity-and-beyond"),
                )?;
            }
            SptThreshold::InfinityAcl(acl) => {
                ensure_child(
                    tree,
                    tree.root,
                    &format!(
                        "{pfx} protocols pim spt-switchover infinity-and-beyond prefix-list {acl}"
                    ),
                )?;
            }
            _ => {}
        }
    }
    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            if mode == PimMode::Passive {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("set protocols pim interface {iface_name} passive"),
                )?;
            } else {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("set protocols pim interface {iface_name}"),
                )?;
            }
            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                ensure_child(
                    tree,
                    tree.root,
                    &format!(
                        "set protocols pim interface {iface_name} dr-priority {}",
                        icfg.dr_priority
                    ),
                )?;
            }
            if icfg.hello_interval_secs != DEFAULT_PIM_HELLO_INTERVAL_SECS {
                ensure_child(
                    tree,
                    tree.root,
                    &format!(
                        "set protocols pim interface {iface_name} hello {}",
                        icfg.hello_interval_secs
                    ),
                )?;
            }
            if icfg.bfd_enabled {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("set protocols pim interface {iface_name} bfd"),
                )?;
            }
        }
        if let Some(mode) = icfg.pim_v6_mode {
            if mode == PimMode::Passive {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("set protocols pim6 interface {iface_name} passive"),
                )?;
            } else {
                ensure_child(
                    tree,
                    tree.root,
                    &format!("set protocols pim6 interface {iface_name}"),
                )?;
            }
        }
        if let Some(v) = icfg.igmp_version {
            ensure_child(
                tree,
                tree.root,
                &format!("set protocols pim interface {iface_name} igmp version {v}"),
            )?;
        }
        for join in &icfg.static_joins {
            let (p_cmd, m_cmd) = if join.group.is_ipv6() {
                ("pim6", "mld")
            } else {
                ("pim", "igmp")
            };
            let line = match join.source {
                Some(src) => format!(
                    "set protocols {p_cmd} interface {iface_name} {m_cmd} join {} source {src}",
                    join.group
                ),
                None => format!(
                    "set protocols {p_cmd} interface {iface_name} {m_cmd} join {}",
                    join.group
                ),
            };
            ensure_child(tree, tree.root, &line)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Standalone text helpers for FRR, Cumulus NCLU & Nokia SR-OS
// ---------------------------------------------------------------------------

/// Parses Cumulus NCLU (`net add ... pim / igmp`) multicast lines into `model.multicast`.
pub fn lower_nclu_multicast_lines(text: &str, model: &mut NeutralConfig) {
    for raw in text.lines() {
        let toks: Vec<&str> = raw.split_whitespace().collect();
        match toks.as_slice() {
            ["net", "add", "pim", "rp", ip_s, tail @ ..] => {
                if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                    let vrf = model.multicast_mut().default_vrf_mut();
                    vrf.enabled = true;
                    let group_prefixes = tail.iter().filter_map(|s| parse_ip_prefix(s)).collect();
                    vrf.rp_config.static_rps.push(StaticRpEntry {
                        rp_addr,
                        group_acl: None,
                        group_prefixes,
                        bidir: false,
                        override_dynamic: false,
                    });
                }
            }
            ["net", "add", "interface", iface, "pim", ..] => {
                model.multicast_mut().default_vrf_mut().enabled = true;
                model.multicast_mut().interface_mut(iface).pim_mode = Some(PimMode::Sparse);
            }
            [
                "net",
                "add",
                "interface",
                iface,
                "igmp",
                "join",
                grp_s,
                tail @ ..,
            ] => {
                if let Ok(group) = grp_s.parse::<IpAddr>() {
                    let source = tail.first().and_then(|s| s.parse().ok());
                    model
                        .multicast_mut()
                        .interface_mut(iface)
                        .igmp_join_groups
                        .push(MulticastGroupJoin { group, source });
                }
            }
            _ => {}
        }
    }
    if model.multicast().is_some_and(MulticastConfig::is_empty) {
        model.routing.multicast = None;
    } else {
        append_structure_refs(model);
    }
}

/// Parses FRR `pimd` / `bgpd` multicast lines directly into `model.multicast`.
pub fn lower_frr_multicast_lines(text: &str, model: &mut NeutralConfig) {
    let mut cur_iface: Option<String> = None;
    let mut in_mbgp_v4 = false;
    let mut in_mvpn_v4 = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            cur_iface = None;
            in_mbgp_v4 = false;
            in_mvpn_v4 = false;
        }
        match toks.as_slice() {
            ["interface", name, ..] => {
                cur_iface = Some((*name).to_string());
            }
            ["ip", "pim", "rp", ip_s, tail @ ..] if cur_iface.is_none() => {
                if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                    let vrf = model.multicast_mut().default_vrf_mut();
                    vrf.enabled = true;
                    let group_prefixes = tail.iter().filter_map(|s| parse_ip_prefix(s)).collect();
                    vrf.rp_config.static_rps.push(StaticRpEntry {
                        rp_addr,
                        group_acl: None,
                        group_prefixes,
                        bidir: false,
                        override_dynamic: false,
                    });
                }
            }
            ["ip", "pim", "ssm", "prefix-list", pl] if cur_iface.is_none() => {
                let vrf = model.multicast_mut().default_vrf_mut();
                vrf.enabled = true;
                vrf.ssm_enabled = true;
                vrf.ssm_policy_acl = Some((*pl).to_string());
            }
            ["ip", "pim", ..] if cur_iface.is_none() => {
                let _ = lower_cisco_pim_global_line(&toks, model, false);
                model.multicast_mut().default_vrf_mut().enabled = true;
            }
            ["ipv6", "pim", ..] if cur_iface.is_none() => {
                let _ = lower_cisco_pim_global_line(&toks, model, true);
                model.multicast_mut().default_vrf_mut().ipv6_enabled = true;
            }
            ["ip", "pim"] | ["ip", "pim", "sm" | "ssm" | "passive"] if cur_iface.is_some() => {
                if let Some(iface) = &cur_iface {
                    let m = toks
                        .get(2)
                        .and_then(|s| parse_pim_mode(s))
                        .unwrap_or(PimMode::Sparse);
                    model.multicast_mut().interface_mut(iface).pim_mode = Some(m);
                    model.multicast_mut().default_vrf_mut().enabled = true;
                }
            }
            ["ipv6", "pim"] | ["ipv6", "pim", "sm" | "ssm" | "passive"] if cur_iface.is_some() => {
                if let Some(iface) = &cur_iface {
                    let m = toks
                        .get(2)
                        .and_then(|s| parse_pim_mode(s))
                        .unwrap_or(PimMode::Sparse);
                    model.multicast_mut().interface_mut(iface).pim_v6_mode = Some(m);
                    model.multicast_mut().default_vrf_mut().ipv6_enabled = true;
                }
            }
            ["ip", "igmp"] if cur_iface.is_some() => {
                if let Some(iface) = &cur_iface {
                    model.multicast_mut().interface_mut(iface).igmp_version = Some(3);
                }
            }
            ["ip", "igmp", "version", v_s] if cur_iface.is_some() => {
                if let (Some(iface), Ok(v)) = (&cur_iface, v_s.parse::<u8>()) {
                    model.multicast_mut().interface_mut(iface).igmp_version = Some(v);
                }
            }
            ["ip", "igmp", "join", grp_s, ..] if cur_iface.is_some() => {
                if let (Some(iface), Ok(group)) = (&cur_iface, grp_s.parse::<IpAddr>()) {
                    let source = toks.get(4).and_then(|s| s.parse().ok());
                    model
                        .multicast_mut()
                        .interface_mut(iface)
                        .igmp_join_groups
                        .push(MulticastGroupJoin { group, source });
                }
            }
            ["ip", "mroute", ..] => {
                let _ = lower_cisco_mroute_line(&toks, model, false);
            }
            ["ip", "msdp", ..] => {
                let _ = lower_cisco_msdp_line(&toks, model);
            }
            ["address-family", "ipv4", "multicast"] => {
                in_mbgp_v4 = true;
                in_mvpn_v4 = false;
            }
            ["address-family", "l2vpn", "evpn"] | ["exit-address-family"] => {
                in_mbgp_v4 = false;
                in_mvpn_v4 = false;
            }
            ["address-family", "ipv4", "mvpn"] => {
                in_mvpn_v4 = true;
                in_mbgp_v4 = false;
            }
            ["neighbor", ip_s, "activate"] if in_mbgp_v4 => {
                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                    let mbgp = model.multicast_mut().mbgp_mut();
                    ensure_mbgp_nbr(&mut mbgp.neighbors, peer_ip, false).activate_v4 = true;
                }
            }
            ["neighbor", ip_s, "activate"] if in_mvpn_v4 => {
                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                    let mvpn = model.multicast_mut().mvpn_bgp_mut();
                    ensure_mvpn_nbr(&mut mvpn.neighbors, peer_ip, false).activate_v4 = true;
                }
            }
            _ => {}
        }
    }
    if model.multicast().is_some_and(MulticastConfig::is_empty) {
        model.routing.multicast = None;
    } else {
        append_structure_refs(model);
    }
}

/// Emits FRR `pimd` / `bgpd` multicast configuration lines from `model`.
#[must_use]
pub fn emit_frr_multicast_lines(model: &NeutralConfig) -> String {
    let Some(mcast) = model.multicast() else {
        return String::new();
    };
    let mut lines = Vec::new();
    if let Some(def) = mcast.vrfs.get(DEFAULT_VRF) {
        for rp in &def.rp_config.static_rps {
            let mut l = format!("ip pim rp {}", rp.rp_addr);
            for gp in &rp.group_prefixes {
                l.push_str(&format!(" {gp}"));
            }
            lines.push(l);
        }
        if let Some(acl) = &def.ssm_policy_acl {
            lines.push(format!("ip pim ssm prefix-list {acl}"));
        }
        for mr in &def.static_mroutes {
            if let Some(nh) = mr.rpf_neighbor {
                lines.push(format!("ip mroute {} {nh}", mr.source_prefix));
            }
        }
        if let Some(msdp) = &def.msdp {
            for peer in &msdp.peers {
                let mut l = format!("ip msdp peer {}", peer.peer_ip);
                if let Some(cs) = &peer.connect_source {
                    l.push_str(&format!(" connect-source {cs}"));
                }
                lines.push(l);
            }
        }
    }
    for (ifn, icfg) in &mcast.interfaces {
        lines.push(format!("interface {ifn}"));
        if let Some(m) = icfg.pim_mode {
            lines.push(format!(" ip pim {}", vrp_pim_mode_str(m)));
        }
        if let Some(v) = icfg.igmp_version {
            lines.push(format!(" ip igmp version {v}"));
        }
        for j in &icfg.igmp_join_groups {
            match j.source {
                Some(s) => lines.push(format!(" ip igmp join {} {s}", j.group)),
                None => lines.push(format!(" ip igmp join {}", j.group)),
            }
        }
    }
    lines.join("\n")
}

/// Parses Nokia SR-OS `pim` / `igmp` / `mvpn` / `mldp` / `p2mp` / `bier` lines into `model.multicast`.
pub fn lower_sros_multicast_lines(text: &str, model: &mut NeutralConfig) {
    let mut in_pim = false;
    let mut in_igmp = false;
    let mut in_mvpn = false;
    let mut cur_iface: Option<String> = None;
    let mut cur_vrf = DEFAULT_VRF.to_string();
    for raw in text.lines() {
        let line = raw.trim();
        let cleaned = line.trim_end_matches('{').trim();
        let toks: Vec<&str> = cleaned.split_whitespace().collect();
        match toks.as_slice() {
            ["router"] | ["configure", "router"] => {
                cur_vrf = DEFAULT_VRF.to_string();
                in_pim = false;
                in_igmp = false;
                in_mvpn = false;
                cur_iface = None;
            }
            ["vprn", id, tail @ ..] => {
                let explicit_name = find_kw_value(tail, "name").map(|s| s.trim_matches('"'));
                cur_vrf = explicit_name.map_or_else(
                    || {
                        let candidate = format!("vprn-{id}");
                        if model.vrfs.contains_key(*id) {
                            (*id).to_string()
                        } else {
                            candidate
                        }
                    },
                    str::to_string,
                );
                in_pim = false;
                in_igmp = false;
                in_mvpn = false;
                cur_iface = None;
            }
            ["pim"] => {
                in_pim = true;
                in_igmp = false;
                in_mvpn = false;
                model.multicast_mut().vrf_mut(&cur_vrf).enabled = true;
            }
            ["igmp"] => {
                in_igmp = true;
                in_pim = false;
            }
            ["mvpn"] => {
                in_mvpn = true;
                in_pim = false;
                in_igmp = false;
                model
                    .multicast_mut()
                    .vrf_mut(&cur_vrf)
                    .mvpn
                    .get_or_insert_with(Default::default)
                    .mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
            }
            ["interface", if_raw, ..] if in_pim || in_igmp => {
                let ifn = if_raw.trim_matches('"').to_string();
                if in_pim {
                    model.multicast_mut().interface_mut(&ifn).pim_mode = Some(PimMode::Sparse);
                }
                cur_iface = Some(ifn);
            }
            ["priority", p_s] if in_pim && cur_iface.is_some() => {
                if let (Some(ifn), Ok(p)) = (&cur_iface, p_s.parse::<u32>()) {
                    model.multicast_mut().interface_mut(ifn).dr_priority = p;
                }
            }
            ["version", v_s] if in_igmp && cur_iface.is_some() => {
                if let (Some(ifn), Ok(v)) = (&cur_iface, v_s.parse::<u8>()) {
                    model.multicast_mut().interface_mut(ifn).igmp_version = Some(v);
                }
            }
            ["address", ip_s] if in_pim => {
                if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                    model
                        .multicast_mut()
                        .vrf_mut(&cur_vrf)
                        .rp_config
                        .static_rps
                        .push(StaticRpEntry {
                            rp_addr,
                            group_acl: None,
                            group_prefixes: Vec::new(),
                            bidir: false,
                            override_dynamic: false,
                        });
                }
            }
            ["mldp"] if in_mvpn => {
                let mvpn = model
                    .multicast_mut()
                    .vrf_mut(&cur_vrf)
                    .mvpn
                    .get_or_insert_with(Default::default);
                mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::MldpP2mp {
                    in_band_signaling: false,
                    recursive_fec: false,
                });
                model.multicast_mut().mpls_mut().mldp_enabled = true;
            }
            ["rsvp-p2mp", tmpl] | ["rsvp", "lsp-template", tmpl] if in_mvpn => {
                let name = tmpl.trim_matches('"').to_string();
                let mvpn = model
                    .multicast_mut()
                    .vrf_mut(&cur_vrf)
                    .mvpn
                    .get_or_insert_with(Default::default);
                mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::RsvpTeP2mp {
                    template_name: name.clone(),
                });
                model
                    .multicast_mut()
                    .mpls_mut()
                    .rsvp_p2mp_tunnels
                    .push(RsvpP2mpTunnel {
                        name,
                        tunnel_id: 1,
                        source: None,
                        leaves: Vec::new(),
                        metric_type: TeMetricType::Te,
                        affinity_include: 0,
                        affinity_exclude: 0,
                        bandwidth_kbps: None,
                        fast_reroute_link_node: true,
                    });
            }
            ["umh-selection", mode_s] if in_mvpn => {
                if let Some(um) = parse_umh_mode(mode_s) {
                    model
                        .multicast_mut()
                        .vrf_mut(&cur_vrf)
                        .mvpn
                        .get_or_insert_with(Default::default)
                        .umh_selection = um;
                }
            }
            ["exit" | "}"] => {
                if cur_iface.is_some() {
                    cur_iface = None;
                } else if in_mvpn {
                    in_mvpn = false;
                } else if in_pim {
                    in_pim = false;
                } else if in_igmp {
                    in_igmp = false;
                }
            }
            _ => {}
        }
    }
    if model.multicast().is_some_and(MulticastConfig::is_empty) {
        model.routing.multicast = None;
    } else {
        append_structure_refs(model);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lower_tree, render_tree};
    use hier_config_ir::{
        EvpnMulticastConfig, Ipv4Prefix, MbgpConfig, MplsMulticastConfig, MsdpVrfConfig,
        MvpnBgpConfig, MvpnVrfConfig, RenderMode,
    };

    fn assert_strict_roundtrip(platform: Platform, model: &NeutralConfig) {
        let ndc = hier_config_ir::NeutralDeviceConfig::from_model(model.clone());
        let rendered = render_tree(&ndc, platform, RenderMode::Strict).expect("render");
        let text = rendered.tree.lines(rendered.tree.root, false).join("\n");
        let reparsed = Tree::from_str(platform, &text).expect("reparse");
        let re_lowered = lower_tree(&reparsed).expect("relower");
        assert!(
            re_lowered.residual.is_empty(),
            "unexpected residual on {platform:?}:\n{}",
            re_lowered
                .residual
                .tree
                .lines(re_lowered.residual.tree.root, false)
                .join("\n")
        );
        assert_eq!(
            re_lowered.neutral.multicast(),
            model.multicast(),
            "lower(emit(m)) != m on {platform:?}\nemitted:\n{text}"
        );
    }

    #[test]
    fn exhaustive_multicast_ir_fields_roundtrip_with_zero_silent_drops_on_ios() {
        let mut model = NeutralConfig::new();
        let mc = model.multicast_mut();

        let def = mc.default_vrf_mut();
        def.enabled = true;
        def.ipv6_enabled = true;
        def.rpf_lookup_mode = RpfLookupMode::MbgpFirst;
        def.multipath_mode = MulticastEcmpMode::SourceGroupHash;
        def.spt_switchover = SptThreshold::RateKbps(250);
        def.ssm_enabled = true;
        def.ssm_ranges_v4
            .push(Ipv4Prefix::new(Ipv4Addr::new(232, 10, 0, 0), 16).unwrap());
        def.rp_config.static_rps.push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
            group_acl: Some("RP_ACL".into()),
            group_prefixes: vec![hier_config_ir::IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(239, 1, 0, 0), 16).unwrap(),
            )],
            bidir: true,
            override_dynamic: true,
        });
        def.rp_config.bsr_candidate = Some(BsrCandidate {
            source_iface: "Loopback0".into(),
            hash_mask_len: 30,
            priority: 120,
            scope_prefix: Some(hier_config_ir::IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(239, 0, 0, 0), 8).unwrap(),
            )),
        });
        def.rp_config.rp_candidates.push(RpCandidate {
            source_iface: "Loopback0".into(),
            group_acl: Some("RP_ACL".into()),
            group_prefixes: vec![],
            priority: 80,
            bidir: true,
            holdtime_secs: Some(150),
        });
        def.rp_config.embedded_rp_v6 = true;
        def.msdp = Some(MsdpVrfConfig {
            originator_id: Some("Loopback0".into()),
            peers: vec![MsdpPeer {
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                connect_source: Some("Loopback0".into()),
                mesh_group: Some("MG1".into()),
                sa_filter_in: Some("SA_IN".into()),
                sa_filter_out: Some("SA_OUT".into()),
                default_peer: true,
                password: Some(SecretValue::new("msdp-key-99")),
            }],
        });

        let cust = mc.vrf_mut("CUST_FULL");
        cust.enabled = true;
        cust.mvpn = Some(MvpnVrfConfig {
            mode: MvpnSignalingMode::BgpNgMvpnRfc6514,
            umh_selection: UmhSelection::BgpSingleForwarder,
            auto_discovery_only: true,
            rpt_spt_mode: true,
            vrf_import_rt_override: Some("10.0.0.1:500".into()),
            default_mdt_or_ipmsi: Some(PmsiTunnelSpec::RsvpTeP2mp {
                template_name: "TMPL_CORE".into(),
            }),
            data_mdt_or_spmsi: vec![SPmsiPolicySpec {
                name: "CUSTOM_SPMSI".into(),
                c_source_prefix: Some(hier_config_ir::IpPrefix::V4(
                    Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap(),
                )),
                c_group_prefix: Some(hier_config_ir::IpPrefix::V4(
                    Ipv4Prefix::new(Ipv4Addr::new(239, 5, 0, 0), 16).unwrap(),
                )),
                acl_match: Some("HIGH_ACL".into()),
                threshold_kbps: Some(1000),
                tunnel: PmsiTunnelSpec::SrTreeSid { tree_id: 42 },
                max_tunnels: Some(16),
            }],
        });

        let icfg = mc.interface_mut("GigabitEthernet0/1");
        icfg.pim_mode = Some(PimMode::Sparse);
        icfg.pim_v6_mode = Some(PimMode::Bidir);
        icfg.dr_priority = 200;
        icfg.hello_interval_secs = 15;
        icfg.bfd_enabled = true;
        icfg.pim_auth_key = Some(SecretValue::new("pim-auth-77"));
        icfg.boundary_acl = Some("BND_ACL".into());
        icfg.ttl_threshold = 8;
        icfg.igmp_version = Some(3);
        icfg.mld_version = Some(2);
        icfg.static_joins.push(MulticastGroupJoin {
            group: IpAddr::V4(Ipv4Addr::new(232, 10, 1, 1)),
            source: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        });
        icfg.ssm_maps.push(IgmpSsmMap {
            group_acl: "SSM_MAP".into(),
            source_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        });

        let mut snoop = IgmpSnoopingVlanConfig::default();
        snoop.querier_enabled = true;
        snoop.querier_ip = Some(Ipv4Addr::new(10, 100, 0, 1));
        snoop.immediate_leave = true;
        snoop.flood_unknown_multicast = false;
        snoop
            .static_mrouter_ifaces
            .insert("GigabitEthernet0/1".into());
        snoop
            .static_member_ports
            .entry(IpAddr::V4(Ipv4Addr::new(239, 1, 1, 1)))
            .or_default()
            .insert("GigabitEthernet0/2".into());
        mc.igmp_snooping_vlans.insert(100, snoop);

        let mut tree_segs = std::collections::BTreeMap::new();
        tree_segs.insert(
            "p1".into(),
            SrReplicationNode {
                incoming_label: Some(16_900),
                incoming_srv6_sid: None,
                downstream_branches: vec![SrReplicationBranch {
                    next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                    out_iface: Some("Ethernet2".into()),
                    out_label: Some(16_901),
                    out_srv6_sid: None,
                }],
                is_leaf: false,
            },
        );
        mc.mpls = Some(MplsMulticastConfig {
            mldp_enabled: true,
            mldp_in_band: true,
            mldp_recursive_fec: true,
            mldp_mofrr: true,
            rsvp_p2mp_tunnels: vec![RsvpP2mpTunnel {
                name: "TMPL_CORE".into(),
                tunnel_id: 5,
                source: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                leaves: vec![Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)],
                metric_type: TeMetricType::Igp,
                affinity_include: 3,
                affinity_exclude: 4,
                bandwidth_kbps: Some(5000),
                fast_reroute_link_node: true,
            }],
            sr_p2mp_policies: vec![SrTreePolicy {
                tree_id: 42,
                root: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                leaves: [IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]
                    .into_iter()
                    .collect(),
                replication_segments: tree_segs,
            }],
            bier_domains: [(
                0,
                BierSubDomainConfig {
                    sub_domain_id: 0,
                    bfr_id: 1,
                    bfr_prefix: hier_config_ir::IpPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 32).unwrap(),
                    ),
                    bsl: BitStringLength::Bsl128,
                    encap: BierEncap::Mpls {
                        label_block: LabelBlock::new(16_000, 16_015),
                    },
                    underlay_igp: BierUnderlay::Ospf,
                },
            )]
            .into_iter()
            .collect(),
        });

        mc.evpn = Some(EvpnMulticastConfig {
            igmp_snooping_proxy: true,
            mld_snooping_proxy: true,
            smet_enabled: true,
            oism_enabled: true,
            sbd_vni: Some(50000),
            underlay_tunnel: Some(PmsiTunnelSpec::Bier {
                sub_domain_id: 0,
                bsl: BitStringLength::Bsl128,
            }),
        });

        mc.mbgp = Some(MbgpConfig {
            networks_v4: vec![Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap()],
            networks_v6: vec![],
            neighbors: vec![MbgpNeighbor {
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                remote_as: Some(65002),
                activate_v4: true,
                activate_v6: false,
                route_policy_in: Some("IN_POL".into()),
                route_policy_out: Some("OUT_POL".into()),
                password: Some(SecretValue::new("bgp-mcast-pwd")),
            }],
        });
        mc.mvpn_bgp = Some(MvpnBgpConfig {
            neighbors: vec![MvpnBgpNeighbor {
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                activate_v4: true,
                activate_v6: false,
                route_reflector_client: true,
                route_policy_in: Some("MVPN_IN".into()),
                route_policy_out: None,
            }],
            retain_route_target_all: true,
        });

        assert_strict_roundtrip(Platform::CiscoIos, &model);
    }

    #[test]
    fn nokia_srl_huawei_vrp_aruba_aoscx_and_vyos_dialects_roundtrip_losslessly() {
        // 1. Nokia SR Linux (flat set-style)
        let mut srl = NeutralConfig::new();
        srl.multicast_mut().default_vrf_mut().enabled = true;
        srl.multicast_mut().default_vrf_mut().ssm_enabled = true;
        srl.multicast_mut()
            .default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
                group_acl: None,
                group_prefixes: vec![],
                bidir: false,
                override_dynamic: false,
            });
        srl.multicast_mut().interface_mut("ethernet-1/1.0").pim_mode = Some(PimMode::Sparse);
        srl.multicast_mut()
            .interface_mut("ethernet-1/1.0")
            .dr_priority = 150;
        srl.multicast_mut()
            .interface_mut("ethernet-1/1.0")
            .static_joins
            .push(MulticastGroupJoin {
                group: IpAddr::V4(Ipv4Addr::new(232, 1, 1, 1)),
                source: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
            });
        assert_strict_roundtrip(Platform::NokiaSrl, &srl);

        // 2. Huawei VRP & HP Comware5
        let mut vrp = NeutralConfig::new();
        vrp.multicast_mut().default_vrf_mut().enabled = true;
        vrp.multicast_mut().default_vrf_mut().ssm_enabled = true;
        vrp.multicast_mut()
            .default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
                group_acl: Some("2001".into()),
                group_prefixes: vec![],
                bidir: false,
                override_dynamic: true,
            });
        vrp.multicast_mut().default_vrf_mut().msdp = Some(MsdpVrfConfig {
            originator_id: Some("LoopBack0".into()),
            peers: vec![MsdpPeer {
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                connect_source: Some("LoopBack0".into()),
                mesh_group: Some("ANYCAST".into()),
                sa_filter_in: None,
                sa_filter_out: None,
                default_peer: true,
                password: Some(SecretValue::new("vrp-cipher-key")),
            }],
        });
        vrp.multicast_mut()
            .interface_mut("GigabitEthernet0/0/1")
            .pim_mode = Some(PimMode::Sparse);
        vrp.multicast_mut()
            .interface_mut("GigabitEthernet0/0/1")
            .igmp_version = Some(3);
        assert_strict_roundtrip(Platform::HuaweiVrp, &vrp);
        assert_strict_roundtrip(Platform::HpComware5, &vrp);

        // 3. VyOS
        let mut vyos = NeutralConfig::new();
        vyos.multicast_mut().default_vrf_mut().enabled = true;
        vyos.multicast_mut().default_vrf_mut().spt_switchover = SptThreshold::Infinity;
        vyos.multicast_mut()
            .default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
                group_acl: None,
                group_prefixes: vec![hier_config_ir::IpPrefix::V4(
                    Ipv4Prefix::new(Ipv4Addr::new(239, 0, 0, 0), 8).unwrap(),
                )],
                bidir: false,
                override_dynamic: false,
            });
        vyos.multicast_mut().interface_mut("eth0").pim_mode = Some(PimMode::Sparse);
        vyos.multicast_mut().interface_mut("eth0").dr_priority = 100;
        vyos.multicast_mut()
            .interface_mut("eth0")
            .static_joins
            .push(MulticastGroupJoin {
                group: IpAddr::V4(Ipv4Addr::new(239, 1, 1, 1)),
                source: None,
            });
        assert_strict_roundtrip(Platform::Vyos, &vyos);

        // 4. Aruba AOS-CX native `router pim` lowering -> round-trip
        let aoscx_cfg = "\
router pim
 enable
 rp-address 10.255.0.1 239.0.0.0/8 override
 ssm range default
interface 1/1/1
 ip pim-sparse dr-priority 120
 ip igmp version 3
 ip igmp static-group 239.1.1.1
";
        let tree = Tree::from_str(Platform::ArubaAoscx, aoscx_cfg).expect("parse aoscx");
        let lowered = lower_tree(&tree).expect("lower aoscx");
        assert!(lowered.residual.is_empty());
        assert_strict_roundtrip(Platform::ArubaAoscx, &lowered.neutral);
    }
}
