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
//! Nokia SR Linux, Nokia SR-OS, FRR, and baseline PIM/IGMP on remaining built-in
//! [`Platform`] variants.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::{
    BierEncap, BierSubDomainConfig, BierUnderlay, BitStringLength, BsrCandidate, ConsumedNodes,
    DEFAULT_BSR_HASH_MASK_LEN_V4, DEFAULT_BSR_PRIORITY, DEFAULT_PIM_DR_PRIORITY,
    DEFAULT_RP_CANDIDATE_PRIORITY, DEFAULT_VRF, IgmpSsmMap, IrLabelMode, LabelBlock, MbgpNeighbor,
    MsdpPeer, MulticastConfig, MulticastEcmpMode, MulticastGroupJoin, MvpnBgpNeighbor,
    MvpnSignalingMode, NeutralConfig, PimMode, PmsiTunnelSpec, RenderError, RpCandidate,
    RpfLookupMode, RsvpP2mpTunnel, SPmsiPolicySpec, SecretValue, SptThreshold, StaticMroute,
    StaticRpEntry, TeMetricType, UmhSelection, VrfMulticastConfig,
};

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
        "sparse-mode" | "sparse" => Some(PimMode::Sparse),
        "sparse-dense-mode" | "sparse-dense" => Some(PimMode::SparseDense),
        "dense-mode" | "dense" => Some(PimMode::Dense),
        "ssm" | "ssm-only" => Some(PimMode::SsmOnly),
        "bidir" | "bidir-mode" => Some(PimMode::Bidir),
        "passive" => Some(PimMode::Passive),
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

fn append_structure_refs(model: &mut NeutralConfig) {
    let Some(mcast) = model.multicast.as_deref() else {
        return;
    };
    let refs = mcast.collect_structure_refs();
    for r in refs {
        if !model
            .structure_references
            .iter()
            .any(|existing| existing.target == r.target && existing.context == r.context)
        {
            model.structure_references.push(r);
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
        Platform::CiscoIos
        | Platform::ArubaAoscx
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::HuaweiVrp
        | Platform::HpComware5
        | Platform::FortinetFortios
        | Platform::Vyos
        | Platform::Generic => lower_cisco_ios_multicast(tree, model, consumed),
    }
    if model
        .multicast
        .as_deref()
        .is_some_and(MulticastConfig::is_empty)
    {
        model.multicast = None;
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
    let Some(mcast) = model.multicast.as_deref() else {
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
        Platform::CiscoIos
        | Platform::ArubaAoscx
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::HuaweiVrp
        | Platform::HpComware5
        | Platform::FortinetFortios
        | Platform::Vyos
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
            ["ip", "multicast", "multipath", ..] => {
                let mode = if has_kw(&toks, "s-g-hash") {
                    MulticastEcmpMode::SourceGroupHash
                } else {
                    MulticastEcmpMode::SourceHash
                };
                model.multicast_mut().default_vrf_mut().multipath_mode = mode;
                consumed.mark(nid);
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
            ["ip", "igmp", "snooping", ..] => {
                if lower_cisco_igmp_snooping_line(&toks, model) {
                    consumed.mark(nid);
                }
            }
            ["mpls", "mldp", ..] => {
                let mpls = model.multicast_mut().mpls_mut();
                mpls.mldp_enabled = true;
                if has_kw(&toks, "mofrr") {
                    mpls.mldp_mofrr = true;
                }
                if has_kw(&toks, "recursive-fec") {
                    mpls.mldp_recursive_fec = true;
                }
                consumed.mark(nid);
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
    if is_v6 {
        vrf.ipv6_enabled = true;
    }
    match rest {
        ["rp-address", ip_s, tail @ ..] => {
            let Ok(rp_addr) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let bidir = has_kw(tail, "bidir");
            let override_dynamic = has_kw(tail, "override");
            let group_acl = tail
                .first()
                .copied()
                .filter(|t| !t.eq_ignore_ascii_case("bidir") && !t.eq_ignore_ascii_case("override"))
                .map(str::to_string);
            vrf.rp_config.static_rps.push(StaticRpEntry {
                rp_addr,
                group_acl,
                group_prefixes: Vec::new(),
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
            vrf.rp_config.bsr_candidate = Some(BsrCandidate {
                source_iface: (*iface).to_string(),
                hash_mask_len,
                priority,
                scope_prefix: None,
            });
            true
        }
        ["rp-candidate", iface, tail @ ..] => {
            let group_acl = find_kw_value(tail, "group-list").map(str::to_string);
            let priority = find_kw_value(tail, "priority")
                .and_then(|s| s.parse::<u8>().ok())
                .unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY);
            let bidir = has_kw(tail, "bidir");
            vrf.rp_config.rp_candidates.push(RpCandidate {
                source_iface: (*iface).to_string(),
                group_acl,
                group_prefixes: Vec::new(),
                priority,
                bidir,
                holdtime_secs: None,
            });
            true
        }
        ["send-rp-announce", iface, tail @ ..] => {
            let group_acl = find_kw_value(tail, "group-list").map(str::to_string);
            let bidir = has_kw(tail, "bidir");
            vrf.rp_config.auto_rp_candidates.push(RpCandidate {
                source_iface: (*iface).to_string(),
                group_acl,
                group_prefixes: Vec::new(),
                priority: DEFAULT_RP_CANDIDATE_PRIORITY,
                bidir,
                holdtime_secs: None,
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
        _ => false,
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
            if let Some(existing) = msdp.peers.iter_mut().find(|p| p.peer_ip == peer_ip) {
                if connect_source.is_some() {
                    existing.connect_source = connect_source;
                }
            } else {
                msdp.peers.push(MsdpPeer {
                    peer_ip,
                    connect_source,
                    mesh_group: None,
                    sa_filter_in: None,
                    sa_filter_out: None,
                    default_peer: false,
                    password: None,
                });
            }
            true
        }
        ["mesh-group", grp, ip_s] => {
            let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            if let Some(p) = msdp.peers.iter_mut().find(|p| p.peer_ip == peer_ip) {
                p.mesh_group = Some((*grp).to_string());
            } else {
                msdp.peers.push(MsdpPeer {
                    peer_ip,
                    connect_source: None,
                    mesh_group: Some((*grp).to_string()),
                    sa_filter_in: None,
                    sa_filter_out: None,
                    default_peer: false,
                    password: None,
                });
            }
            true
        }
        ["password", "peer", ip_s, tail @ ..] => {
            let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let Some(secret) = tail.last() else {
                return false;
            };
            if let Some(p) = msdp.peers.iter_mut().find(|p| p.peer_ip == peer_ip) {
                p.password = Some(SecretValue::new(*secret));
            } else {
                msdp.peers.push(MsdpPeer {
                    peer_ip,
                    connect_source: None,
                    mesh_group: None,
                    sa_filter_in: None,
                    sa_filter_out: None,
                    default_peer: false,
                    password: Some(SecretValue::new(*secret)),
                });
            }
            true
        }
        ["sa-filter", dir, ip_s, "list", acl] => {
            let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let peer = if let Some(p) = msdp.peers.iter_mut().find(|p| p.peer_ip == peer_ip) {
                p
            } else {
                msdp.peers.push(MsdpPeer {
                    peer_ip,
                    connect_source: None,
                    mesh_group: None,
                    sa_filter_in: None,
                    sa_filter_out: None,
                    default_peer: false,
                    password: None,
                });
                msdp.peers.last_mut().expect("just pushed")
            };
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
            if let Some(p) = msdp.peers.iter_mut().find(|p| p.peer_ip == peer_ip) {
                p.default_peer = true;
            } else {
                msdp.peers.push(MsdpPeer {
                    peer_ip,
                    connect_source: None,
                    mesh_group: None,
                    sa_filter_in: None,
                    sa_filter_out: None,
                    default_peer: true,
                    password: None,
                });
            }
            true
        }
        _ => false,
    }
}

fn lower_cisco_igmp_snooping_line(toks: &[&str], model: &mut NeutralConfig) -> bool {
    if let Some(vlan_s) = find_kw_value(toks, "vlan") {
        let Ok(vlan_id) = vlan_s.parse::<u16>() else {
            return false;
        };
        let entry = model
            .multicast_mut()
            .igmp_snooping_vlans
            .entry(vlan_id)
            .or_default();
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
            ["mdt", "default", "mpls", "mldp", ..] => {
                let mvpn = model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .mvpn
                    .get_or_insert_with(Default::default);
                mvpn.mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
                mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::MldpP2mp {
                    in_band_signaling: has_kw(&toks, "in-band"),
                    recursive_fec: has_kw(&toks, "recursive-fec"),
                });
                consumed.mark(cid);
            }
            ["mdt", "default", "ingress-replication", ..] => {
                let mvpn = model
                    .multicast_mut()
                    .vrf_mut(vrf_name)
                    .mvpn
                    .get_or_insert_with(Default::default);
                mvpn.mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
                mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::IngressReplication {
                    label_mode: IrLabelMode::PerVrf,
                });
                consumed.mark(cid);
            }
            ["mdt", "default", "bier", "sub-domain", sd_s, ..] => {
                if let Ok(sub_domain_id) = sd_s.parse::<u8>() {
                    let bsl = find_kw_value(&toks, "bsl")
                        .and_then(|s| s.parse::<u16>().ok())
                        .and_then(BitStringLength::from_bits)
                        .unwrap_or(BitStringLength::Bsl256);
                    let mvpn = model
                        .multicast_mut()
                        .vrf_mut(vrf_name)
                        .mvpn
                        .get_or_insert_with(Default::default);
                    mvpn.mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
                    mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::Bier { sub_domain_id, bsl });
                    consumed.mark(cid);
                }
            }
            ["mdt", "default", grp_s] => {
                if let Ok(group) = grp_s.parse::<IpAddr>() {
                    let mvpn = model
                        .multicast_mut()
                        .vrf_mut(vrf_name)
                        .mvpn
                        .get_or_insert_with(Default::default);
                    mvpn.mode = MvpnSignalingMode::DraftRosenGre;
                    mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::GreDefaultMdt { group });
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
            ["mdt", "data", ..] => {
                let acl_match = find_kw_value(&toks, "list").map(str::to_string);
                let threshold_kbps = find_kw_value(&toks, "threshold").and_then(|s| s.parse().ok());
                let tunnel = if has_kw(&toks, "mldp") {
                    PmsiTunnelSpec::MldpP2mp {
                        in_band_signaling: false,
                        recursive_fec: false,
                    }
                } else if has_kw(&toks, "ingress-replication") {
                    PmsiTunnelSpec::IngressReplication {
                        label_mode: IrLabelMode::PerTunnel,
                    }
                } else if let Some(grp_s) = toks.get(2).and_then(|s| s.parse::<IpAddr>().ok()) {
                    PmsiTunnelSpec::GreDefaultMdt { group: grp_s }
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
                mvpn.data_mdt_or_spmsi.push(SPmsiPolicySpec {
                    name: acl_match.clone().unwrap_or_else(|| "data-mdt".to_string()),
                    c_source_prefix: None,
                    c_group_prefix: None,
                    acl_match,
                    threshold_kbps,
                    tunnel,
                    max_tunnels: None,
                });
                consumed.mark(cid);
            }
            _ => {}
        }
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
                        ["network", pfx_s, ..] => {
                            if let Some(p) = parse_ip_prefix(pfx_s) {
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
                                if let Some(n) =
                                    mbgp.neighbors.iter_mut().find(|n| n.peer_ip == peer_ip)
                                {
                                    if is_v6 {
                                        n.activate_v6 = true;
                                    } else {
                                        n.activate_v4 = true;
                                    }
                                } else {
                                    mbgp.neighbors.push(MbgpNeighbor {
                                        peer_ip,
                                        remote_as: None,
                                        activate_v4: !is_v6,
                                        activate_v6: is_v6,
                                        route_policy_in: None,
                                        route_policy_out: None,
                                        password: None,
                                    });
                                }
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["neighbor", ip_s, "route-map", rm, dir @ ("in" | "out")] => {
                            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                let mbgp = model.multicast_mut().mbgp_mut();
                                let n = if let Some(n) =
                                    mbgp.neighbors.iter_mut().find(|n| n.peer_ip == peer_ip)
                                {
                                    n
                                } else {
                                    mbgp.neighbors.push(MbgpNeighbor {
                                        peer_ip,
                                        remote_as: None,
                                        activate_v4: !is_v6,
                                        activate_v6: is_v6,
                                        route_policy_in: None,
                                        route_policy_out: None,
                                        password: None,
                                    });
                                    mbgp.neighbors.last_mut().expect("just pushed")
                                };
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
                                if let Some(n) =
                                    mvpn_bgp.neighbors.iter_mut().find(|n| n.peer_ip == peer_ip)
                                {
                                    if is_v6 {
                                        n.activate_v6 = true;
                                    } else {
                                        n.activate_v4 = true;
                                    }
                                } else {
                                    mvpn_bgp.neighbors.push(MvpnBgpNeighbor {
                                        peer_ip,
                                        activate_v4: !is_v6,
                                        activate_v6: is_v6,
                                        route_reflector_client: false,
                                        route_policy_in: None,
                                        route_policy_out: None,
                                    });
                                }
                                consumed.mark(gcid);
                            } else {
                                all_ok = false;
                            }
                        }
                        ["neighbor", ip_s, "route-reflector-client"] => {
                            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                                let mvpn_bgp = model.multicast_mut().mvpn_bgp_mut();
                                if let Some(n) =
                                    mvpn_bgp.neighbors.iter_mut().find(|n| n.peer_ip == peer_ip)
                                {
                                    n.route_reflector_client = true;
                                } else {
                                    mvpn_bgp.neighbors.push(MvpnBgpNeighbor {
                                        peer_ip,
                                        activate_v4: !is_v6,
                                        activate_v6: is_v6,
                                        route_reflector_client: true,
                                        route_policy_in: None,
                                        route_policy_out: None,
                                    });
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
    for (vrf_name, vrf) in &mcast.vrfs {
        let vrf_tok = if vrf_name == DEFAULT_VRF {
            String::new()
        } else {
            format!(" vrf {vrf_name}")
        };
        if vrf.enabled {
            tree.add_child(
                tree.root,
                &format!("ip multicast-routing{vrf_tok}"),
                false,
                false,
            )?;
        }
        if vrf.ipv6_enabled {
            tree.add_child(
                tree.root,
                &format!("ipv6 multicast-routing{vrf_tok}"),
                false,
                false,
            )?;
        }
        if vrf_name == DEFAULT_VRF && vrf.multipath_mode != MulticastEcmpMode::Disabled {
            let suffix = match vrf.multipath_mode {
                MulticastEcmpMode::SourceGroupHash => " s-g-hash",
                MulticastEcmpMode::SourceHash | MulticastEcmpMode::Disabled => "",
            };
            tree.add_child(
                tree.root,
                &format!("ip multicast multipath{suffix}"),
                false,
                false,
            )?;
        }
        emit_cisco_vrf_pim_and_msdp(vrf_name, vrf, tree)?;
        if let Some(mvpn) = &vrf.mvpn {
            if vrf_name != DEFAULT_VRF {
                let vrf_node = tree.add_child(
                    tree.root,
                    &format!("vrf definition {vrf_name}"),
                    false,
                    false,
                )?;
                emit_cisco_vrf_mdt(vrf_node, mvpn, tree)?;
            }
        }
    }
    for (iface_name, icfg) in &mcast.interfaces {
        let hdr = format!("interface {iface_name}");
        let iface_node = if let Some(existing) = tree.get_child_by_text(tree.root, &hdr) {
            existing
        } else {
            tree.add_child(tree.root, &hdr, false, false)?
        };
        if let Some(mode) = icfg.pim_mode {
            tree.add_child(
                iface_node,
                &format!("ip pim {}", cisco_pim_mode_str(mode)),
                false,
                false,
            )?;
        }
        if let Some(mode) = icfg.pim_v6_mode {
            tree.add_child(
                iface_node,
                &format!("ipv6 pim {}", cisco_pim_mode_str(mode)),
                false,
                false,
            )?;
        }
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            tree.add_child(
                iface_node,
                &format!("ip pim dr-priority {}", icfg.dr_priority),
                false,
                false,
            )?;
        }
        if icfg.bfd_enabled {
            tree.add_child(iface_node, "ip pim bfd", false, false)?;
        }
        if let Some(acl) = &icfg.boundary_acl {
            tree.add_child(
                iface_node,
                &format!("ip multicast boundary {acl}"),
                false,
                false,
            )?;
        }
        if icfg.ttl_threshold != hier_config_ir::DEFAULT_MULTICAST_TTL_THRESHOLD {
            tree.add_child(
                iface_node,
                &format!("ip multicast ttl-threshold {}", icfg.ttl_threshold),
                false,
                false,
            )?;
        }
        if let Some(v) = icfg.igmp_version {
            tree.add_child(iface_node, &format!("ip igmp version {v}"), false, false)?;
        }
        if let Some(v) = icfg.mld_version {
            tree.add_child(iface_node, &format!("ipv6 mld version {v}"), false, false)?;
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
            tree.add_child(iface_node, &line, false, false)?;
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
            tree.add_child(iface_node, &line, false, false)?;
        }
        for ssm_map in &icfg.ssm_maps {
            tree.add_child(
                iface_node,
                &format!(
                    "ip igmp ssm-map static {} {}",
                    ssm_map.group_acl, ssm_map.source_ip
                ),
                false,
                false,
            )?;
        }
    }
    for (vlan_id, snoop) in &mcast.igmp_snooping_vlans {
        if snoop.querier_enabled {
            let line = match snoop.querier_ip {
                Some(ip) => format!("ip igmp snooping vlan {vlan_id} querier address {ip}"),
                None => format!("ip igmp snooping vlan {vlan_id} querier"),
            };
            tree.add_child(tree.root, &line, false, false)?;
        }
        if snoop.immediate_leave {
            tree.add_child(
                tree.root,
                &format!("ip igmp snooping vlan {vlan_id} immediate-leave"),
                false,
                false,
            )?;
        }
        for mrouter in &snoop.static_mrouter_ifaces {
            tree.add_child(
                tree.root,
                &format!("ip igmp snooping vlan {vlan_id} mrouter interface {mrouter}"),
                false,
                false,
            )?;
        }
    }
    if let Some(mpls) = &mcast.mpls {
        if mpls.mldp_enabled {
            tree.add_child(tree.root, "mpls mldp", false, false)?;
        }
        if mpls.mldp_mofrr {
            tree.add_child(tree.root, "mpls mldp mofrr", false, false)?;
        }
    }
    emit_cisco_bgp_multicast(mcast, model, tree)?;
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
            tree.add_child(
                tree.root,
                &format!("ip pim{vrf_tok} ssm range {acl}"),
                false,
                false,
            )?;
        } else {
            tree.add_child(
                tree.root,
                &format!("ip pim{vrf_tok} ssm default"),
                false,
                false,
            )?;
        }
    }
    match &vrf.spt_switchover {
        SptThreshold::Immediate => {}
        SptThreshold::Infinity => {
            tree.add_child(
                tree.root,
                &format!("ip pim{vrf_tok} spt-threshold infinity"),
                false,
                false,
            )?;
        }
        SptThreshold::InfinityAcl(acl) => {
            tree.add_child(
                tree.root,
                &format!("ip pim{vrf_tok} spt-threshold infinity group-list {acl}"),
                false,
                false,
            )?;
        }
        SptThreshold::RateKbps(kbps) => {
            tree.add_child(
                tree.root,
                &format!("ip pim{vrf_tok} spt-threshold {kbps}"),
                false,
                false,
            )?;
        }
    }
    for rp in &vrf.rp_config.static_rps {
        let proto = if rp.rp_addr.is_ipv6() { "ipv6" } else { "ip" };
        let mut line = format!("{proto} pim{vrf_tok} rp-address {}", rp.rp_addr);
        if let Some(acl) = &rp.group_acl {
            line.push_str(&format!(" {acl}"));
        }
        if rp.bidir {
            line.push_str(" bidir");
        }
        if rp.override_dynamic {
            line.push_str(" override");
        }
        tree.add_child(tree.root, &line, false, false)?;
    }
    if let Some(bsr) = &vrf.rp_config.bsr_candidate {
        tree.add_child(
            tree.root,
            &format!(
                "ip pim{vrf_tok} bsr-candidate {} {} {}",
                bsr.source_iface, bsr.hash_mask_len, bsr.priority
            ),
            false,
            false,
        )?;
    }
    for cand in &vrf.rp_config.rp_candidates {
        let mut line = format!("ip pim{vrf_tok} rp-candidate {}", cand.source_iface);
        if let Some(acl) = &cand.group_acl {
            line.push_str(&format!(" group-list {acl}"));
        }
        if cand.priority != DEFAULT_RP_CANDIDATE_PRIORITY {
            line.push_str(&format!(" priority {}", cand.priority));
        }
        if cand.bidir {
            line.push_str(" bidir");
        }
        tree.add_child(tree.root, &line, false, false)?;
    }
    for cand in &vrf.rp_config.auto_rp_candidates {
        let mut line = format!("ip pim{vrf_tok} send-rp-announce {}", cand.source_iface);
        if let Some(acl) = &cand.group_acl {
            line.push_str(&format!(" group-list {acl}"));
        }
        if cand.bidir {
            line.push_str(" bidir");
        }
        tree.add_child(tree.root, &line, false, false)?;
    }
    if let Some(ma) = &vrf.rp_config.auto_rp_mapping_agent {
        tree.add_child(
            tree.root,
            &format!("ip pim{vrf_tok} send-rp-discovery {ma}"),
            false,
            false,
        )?;
    }
    if vrf.rp_config.auto_rp_listener {
        tree.add_child(
            tree.root,
            &format!("ip pim{vrf_tok} autorp listener"),
            false,
            false,
        )?;
    }
    if vrf.rp_config.embedded_rp_v6 {
        tree.add_child(
            tree.root,
            &format!("ipv6 pim{vrf_tok} embedded-rp"),
            false,
            false,
        )?;
    }
    for (rp_ip, peers) in &vrf.rp_config.anycast_rp_peers {
        for peer_ip in peers {
            tree.add_child(
                tree.root,
                &format!("ip pim{vrf_tok} anycast-rp {rp_ip} {peer_ip}"),
                false,
                false,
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
        tree.add_child(tree.root, &line, false, false)?;
    }
    if let Some(msdp) = &vrf.msdp {
        if let Some(orig) = &msdp.originator_id {
            tree.add_child(
                tree.root,
                &format!("ip msdp{vrf_tok} originator-id {orig}"),
                false,
                false,
            )?;
        }
        for peer in &msdp.peers {
            let mut line = format!("ip msdp{vrf_tok} peer {}", peer.peer_ip);
            if let Some(cs) = &peer.connect_source {
                line.push_str(&format!(" connect-source {cs}"));
            }
            tree.add_child(tree.root, &line, false, false)?;
            if let Some(mg) = &peer.mesh_group {
                tree.add_child(
                    tree.root,
                    &format!("ip msdp{vrf_tok} mesh-group {mg} {}", peer.peer_ip),
                    false,
                    false,
                )?;
            }
            if let Some(acl) = &peer.sa_filter_in {
                tree.add_child(
                    tree.root,
                    &format!("ip msdp{vrf_tok} sa-filter in {} list {acl}", peer.peer_ip),
                    false,
                    false,
                )?;
            }
            if let Some(acl) = &peer.sa_filter_out {
                tree.add_child(
                    tree.root,
                    &format!("ip msdp{vrf_tok} sa-filter out {} list {acl}", peer.peer_ip),
                    false,
                    false,
                )?;
            }
            if peer.default_peer {
                tree.add_child(
                    tree.root,
                    &format!("ip msdp{vrf_tok} default-peer {}", peer.peer_ip),
                    false,
                    false,
                )?;
            }
            if let Some(pwd) = &peer.password {
                tree.add_child(
                    tree.root,
                    &format!(
                        "ip msdp{vrf_tok} password peer {} {}",
                        peer.peer_ip,
                        pwd.reveal()
                    ),
                    false,
                    false,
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
        let line = match tunnel {
            PmsiTunnelSpec::GreDefaultMdt { group } => format!("mdt default {group}"),
            PmsiTunnelSpec::MldpP2mp { .. } => "mdt default mpls mldp".to_string(),
            PmsiTunnelSpec::IngressReplication { .. } => {
                "mdt default ingress-replication".to_string()
            }
            PmsiTunnelSpec::Bier { sub_domain_id, bsl } => {
                format!(
                    "mdt default bier sub-domain {sub_domain_id} bsl {}",
                    bsl.bits()
                )
            }
            PmsiTunnelSpec::RsvpTeP2mp { template_name } => {
                format!("mdt default mpls rsvp-te {template_name}")
            }
            PmsiTunnelSpec::SrTreeSid { tree_id } => format!("mdt default sr-p2mp {tree_id}"),
            PmsiTunnelSpec::PimSsmProvider { group_pool } => format!("mdt default {group_pool}"),
        };
        tree.add_child(vrf_node, &line, false, false)?;
    }
    match mvpn.mode {
        MvpnSignalingMode::BgpNgMvpnRfc6514 => {
            tree.add_child(vrf_node, "mdt overlay use-bgp", false, false)?;
        }
        MvpnSignalingMode::BgpNgMvpnSptOnly => {
            tree.add_child(vrf_node, "mdt overlay use-bgp spt-only", false, false)?;
        }
        MvpnSignalingMode::DraftRosenGre => {}
    }
    for spmsi in &mvpn.data_mdt_or_spmsi {
        let mut line = match &spmsi.tunnel {
            PmsiTunnelSpec::GreDefaultMdt { group } => format!("mdt data {group}"),
            PmsiTunnelSpec::MldpP2mp { .. } => "mdt data mpls mldp".to_string(),
            _ => "mdt data ingress-replication".to_string(),
        };
        if let Some(thresh) = spmsi.threshold_kbps {
            line.push_str(&format!(" threshold {thresh}"));
        }
        if let Some(acl) = &spmsi.acl_match {
            line.push_str(&format!(" list {acl}"));
        }
        tree.add_child(vrf_node, &line, false, false)?;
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
    let asn = model.bgp_processes.first().map_or(65000, |b| b.local_as);
    let bgp_node = tree.add_child(tree.root, &format!("router bgp {asn}"), false, false)?;
    if let Some(mbgp) = &mcast.mbgp {
        if !mbgp.networks_v4.is_empty() || mbgp.neighbors.iter().any(|n| n.activate_v4) {
            let af4 = tree.add_child(bgp_node, "address-family ipv4 multicast", false, false)?;
            for net in &mbgp.networks_v4 {
                tree.add_child(af4, &format!("network {net}"), false, false)?;
            }
            for nbr in mbgp.neighbors.iter().filter(|n| n.activate_v4) {
                tree.add_child(
                    af4,
                    &format!("neighbor {} activate", nbr.peer_ip),
                    false,
                    false,
                )?;
                if let Some(pol) = &nbr.route_policy_in {
                    tree.add_child(
                        af4,
                        &format!("neighbor {} route-map {pol} in", nbr.peer_ip),
                        false,
                        false,
                    )?;
                }
                if let Some(pol) = &nbr.route_policy_out {
                    tree.add_child(
                        af4,
                        &format!("neighbor {} route-map {pol} out", nbr.peer_ip),
                        false,
                        false,
                    )?;
                }
            }
        }
        if !mbgp.networks_v6.is_empty() || mbgp.neighbors.iter().any(|n| n.activate_v6) {
            let af6 = tree.add_child(bgp_node, "address-family ipv6 multicast", false, false)?;
            for net in &mbgp.networks_v6 {
                tree.add_child(af6, &format!("network {net}"), false, false)?;
            }
            for nbr in mbgp.neighbors.iter().filter(|n| n.activate_v6) {
                tree.add_child(
                    af6,
                    &format!("neighbor {} activate", nbr.peer_ip),
                    false,
                    false,
                )?;
            }
        }
    }
    if let Some(mvpn) = &mcast.mvpn_bgp {
        if mvpn.retain_route_target_all || mvpn.neighbors.iter().any(|n| n.activate_v4) {
            let af4 = tree.add_child(bgp_node, "address-family ipv4 mvpn", false, false)?;
            if mvpn.retain_route_target_all {
                tree.add_child(af4, "retain route-target all", false, false)?;
            }
            for nbr in mvpn.neighbors.iter().filter(|n| n.activate_v4) {
                tree.add_child(
                    af4,
                    &format!("neighbor {} activate", nbr.peer_ip),
                    false,
                    false,
                )?;
                if nbr.route_reflector_client {
                    tree.add_child(
                        af4,
                        &format!("neighbor {} route-reflector-client", nbr.peer_ip),
                        false,
                        false,
                    )?;
                }
            }
        }
        if mvpn.neighbors.iter().any(|n| n.activate_v6) {
            let af6 = tree.add_child(bgp_node, "address-family ipv6 mvpn", false, false)?;
            for nbr in mvpn.neighbors.iter().filter(|n| n.activate_v6) {
                tree.add_child(
                    af6,
                    &format!("neighbor {} activate", nbr.peer_ip),
                    false,
                    false,
                )?;
            }
        }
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
                lower_xr_router_igmp_block(tree, nid, model, consumed);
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
                                    }
                                }
                            }
                            consumed.mark(cid);
                        }
                    }
                }
            }
            ["bier"] => {
                lower_xr_bier_block(tree, nid, model, consumed);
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
                let vrf = model.multicast_mut().vrf_mut(vrf_name);
                vrf.enabled = true;
                for gcid in tree.arena[cid].children.iter() {
                    if let Some(gc) = tree.get(gcid) {
                        let gt: Vec<&str> = gc.text.split_whitespace().collect();
                        if gt.first().copied() == Some("address-family") {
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
            ["ssm", "range", acl] => {
                let vrf = model.multicast_mut().vrf_mut(vrf_name);
                vrf.ssm_enabled = true;
                vrf.ssm_policy_acl = Some((*acl).to_string());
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
                        if let ["dr-priority", p_s] = gt.as_slice() {
                            if let Ok(p) = p_s.parse::<u32>() {
                                icfg.dr_priority = p;
                                consumed.mark(gcid);
                            }
                        } else if gt.as_slice() == ["enable"] {
                            consumed.mark(gcid);
                        }
                    }
                }
                consumed.mark(cid);
            }
            _ => {}
        }
    }
}

fn lower_xr_router_igmp_block(
    tree: &Tree,
    igmp_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for cid in tree.arena[igmp_id].children.iter() {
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
                                model.multicast_mut().interface_mut(iface_name).igmp_version =
                                    Some(v);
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
                        _ => {}
                    }
                }
            }
            consumed.mark(cid);
        }
    }
    consumed.mark(igmp_id);
}

fn lower_xr_router_msdp_block(
    tree: &Tree,
    msdp_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let msdp = model
        .multicast_mut()
        .default_vrf_mut()
        .msdp
        .get_or_insert_with(Default::default);
    for cid in tree.arena[msdp_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        match toks.as_slice() {
            ["originator-id", iface] => {
                msdp.originator_id = Some((*iface).to_string());
                consumed.mark(cid);
            }
            ["peer", ip_s] => {
                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                    let mut peer = MsdpPeer {
                        peer_ip,
                        connect_source: None,
                        mesh_group: None,
                        sa_filter_in: None,
                        sa_filter_out: None,
                        default_peer: false,
                        password: None,
                    };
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
                    msdp.peers.push(peer);
                    consumed.mark(cid);
                }
            }
            _ => {}
        }
    }
    consumed.mark(msdp_id);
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
                let mut label_block = LabelBlock::new(16_000, 16_015);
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
                                    label_block = LabelBlock::new(s, e);
                                    consumed.mark(gcid);
                                }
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
                        encap: BierEncap::Mpls { label_block },
                        underlay_igp: BierUnderlay::Isis,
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
    if !mcast.vrfs.is_empty() {
        let mr_node = tree.add_child(tree.root, "multicast-routing", false, false)?;
        for (vrf_name, vrf) in &mcast.vrfs {
            let parent = if vrf_name == DEFAULT_VRF {
                mr_node
            } else {
                tree.add_child(mr_node, &format!("vrf {vrf_name}"), false, false)?
            };
            if vrf.enabled {
                let af4 = tree.add_child(parent, "address-family ipv4", false, false)?;
                if let Some(mvpn) = &vrf.mvpn {
                    emit_cisco_vrf_mdt(af4, mvpn, tree)?;
                }
            }
            if vrf.ipv6_enabled {
                tree.add_child(parent, "address-family ipv6", false, false)?;
            }
        }
        let pim_node = tree.add_child(tree.root, "router pim", false, false)?;
        for (vrf_name, vrf) in &mcast.vrfs {
            let parent = if vrf_name == DEFAULT_VRF {
                pim_node
            } else {
                tree.add_child(pim_node, &format!("vrf {vrf_name}"), false, false)?
            };
            if !vrf.rp_config.static_rps.is_empty()
                || vrf.ssm_policy_acl.is_some()
                || (vrf_name == DEFAULT_VRF && !mcast.interfaces.is_empty())
            {
                let af4 = tree.add_child(parent, "address-family ipv4", false, false)?;
                for rp in &vrf.rp_config.static_rps {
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
                    tree.add_child(af4, &line, false, false)?;
                }
                if let Some(acl) = &vrf.ssm_policy_acl {
                    tree.add_child(af4, &format!("ssm range {acl}"), false, false)?;
                }
                if vrf_name == DEFAULT_VRF {
                    for (iface_name, icfg) in &mcast.interfaces {
                        if icfg.pim_mode.is_some() {
                            let in_node = tree.add_child(
                                af4,
                                &format!("interface {iface_name}"),
                                false,
                                false,
                            )?;
                            tree.add_child(in_node, "enable", false, false)?;
                            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                                tree.add_child(
                                    in_node,
                                    &format!("dr-priority {}", icfg.dr_priority),
                                    false,
                                    false,
                                )?;
                            }
                        }
                    }
                }
            }
        }
    }
    if mcast
        .interfaces
        .values()
        .any(|i| i.igmp_version.is_some() || !i.static_joins.is_empty())
    {
        let igmp_node = tree.add_child(tree.root, "router igmp", false, false)?;
        for (iface_name, icfg) in &mcast.interfaces {
            if icfg.igmp_version.is_some() || !icfg.static_joins.is_empty() {
                let in_node =
                    tree.add_child(igmp_node, &format!("interface {iface_name}"), false, false)?;
                if let Some(v) = icfg.igmp_version {
                    tree.add_child(in_node, &format!("version {v}"), false, false)?;
                }
                for join in &icfg.static_joins {
                    let line = match join.source {
                        Some(src) => format!("static-group {} source {src}", join.group),
                        None => format!("static-group {}", join.group),
                    };
                    tree.add_child(in_node, &line, false, false)?;
                }
            }
        }
    }
    if let Some(msdp) = mcast
        .vrfs
        .get(DEFAULT_VRF)
        .and_then(|v| v.msdp.as_ref())
        .filter(|m| !m.is_empty())
    {
        let msdp_node = tree.add_child(tree.root, "router msdp", false, false)?;
        if let Some(orig) = &msdp.originator_id {
            tree.add_child(msdp_node, &format!("originator-id {orig}"), false, false)?;
        }
        for peer in &msdp.peers {
            let pnode =
                tree.add_child(msdp_node, &format!("peer {}", peer.peer_ip), false, false)?;
            if let Some(cs) = &peer.connect_source {
                tree.add_child(pnode, &format!("connect-source {cs}"), false, false)?;
            }
            if let Some(mg) = &peer.mesh_group {
                tree.add_child(pnode, &format!("mesh-group {mg}"), false, false)?;
            }
            if let Some(pwd) = &peer.password {
                tree.add_child(pnode, &format!("password {}", pwd.reveal()), false, false)?;
            }
        }
    }
    if let Some(mpls) = &mcast.mpls {
        if mpls.mldp_enabled {
            let ldp_node = tree.add_child(tree.root, "mpls ldp", false, false)?;
            let mldp_node = tree.add_child(ldp_node, "mldp", false, false)?;
            if mpls.mldp_mofrr {
                tree.add_child(mldp_node, "mofrr", false, false)?;
            }
            if mpls.mldp_recursive_fec {
                tree.add_child(mldp_node, "recursive-forwarding", false, false)?;
            }
        }
        if !mpls.bier_domains.is_empty() {
            let bier_node = tree.add_child(tree.root, "bier", false, false)?;
            for (sd_id, sd) in &mpls.bier_domains {
                let sd_node =
                    tree.add_child(bier_node, &format!("sub-domain {sd_id}"), false, false)?;
                tree.add_child(sd_node, &format!("bfr-id {}", sd.bfr_id), false, false)?;
                tree.add_child(
                    sd_node,
                    &format!("bfr-prefix {}", sd.bfr_prefix),
                    false,
                    false,
                )?;
                tree.add_child(
                    sd_node,
                    &format!("bit-string-length {}", sd.bsl.bits()),
                    false,
                    false,
                )?;
                if let BierEncap::Mpls { label_block } = sd.encap {
                    tree.add_child(
                        sd_node,
                        &format!(
                            "encapsulation mpls {} {}",
                            label_block.start, label_block.end
                        ),
                        false,
                        false,
                    )?;
                }
            }
        }
    }
    emit_cisco_bgp_multicast(mcast, model, tree)?;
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
            ["feature", "ngmvpn"] => {
                model
                    .multicast_mut()
                    .default_vrf_mut()
                    .mvpn
                    .get_or_insert_with(Default::default)
                    .mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
                consumed.mark(nid);
            }
            ["evpn"] => {
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ctoks: Vec<&str> = child.text.split_whitespace().collect();
                        if has_kw(&ctoks, "smet") || has_kw(&ctoks, "igmp-snooping") {
                            let evpn = model.multicast_mut().evpn_mut();
                            evpn.igmp_snooping_proxy = true;
                            evpn.smet_enabled = true;
                            consumed.mark(cid);
                        } else if has_kw(&ctoks, "oism") {
                            model.multicast_mut().evpn_mut().oism_enabled = true;
                            consumed.mark(cid);
                        }
                    }
                }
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
        tree.add_child(tree.root, "feature pim", false, false)?;
    }
    if mcast.vrfs.values().any(|v| v.mvpn.is_some()) {
        tree.add_child(tree.root, "feature ngmvpn", false, false)?;
    }
    emit_cisco_ios_multicast(mcast, model, tree)?;
    if let Some(evpn) = &mcast.evpn {
        if !evpn.is_empty() {
            let evpn_node = tree.add_child(tree.root, "evpn", false, false)?;
            if evpn.smet_enabled || evpn.igmp_snooping_proxy {
                tree.add_child(evpn_node, "igmp-snooping proxy smet", false, false)?;
            }
            if evpn.oism_enabled {
                tree.add_child(evpn_node, "oism", false, false)?;
            }
        }
    }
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
                model.multicast_mut().default_vrf_mut().enabled = true;
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        if ct.as_slice() == ["ipv4"] || ct.as_slice() == ["routing"] {
                            consumed.mark(cid);
                            for gcid in tree.arena[cid].children.iter() {
                                if let Some(gc) = tree.get(gcid) {
                                    if gc.text.trim() == "routing" {
                                        consumed.mark(gcid);
                                    }
                                }
                            }
                        }
                    }
                }
                consumed.mark(nid);
            }
            ["router", "pim", "sparse-mode"] => {
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        if ct.as_slice() == ["ipv4"] {
                            for gcid in tree.arena[cid].children.iter() {
                                if let Some(gc) = tree.get(gcid) {
                                    let gt: Vec<&str> = gc.text.split_whitespace().collect();
                                    if let ["rp", "address", ip_s, tail @ ..] = gt.as_slice() {
                                        if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                                            let group_prefixes = tail
                                                .iter()
                                                .filter_map(|t| parse_ip_prefix(t))
                                                .collect();
                                            model
                                                .multicast_mut()
                                                .default_vrf_mut()
                                                .rp_config
                                                .static_rps
                                                .push(StaticRpEntry {
                                                    rp_addr,
                                                    group_acl: None,
                                                    group_prefixes,
                                                    bidir: false,
                                                    override_dynamic: has_kw(tail, "override"),
                                                });
                                            consumed.mark(gcid);
                                        }
                                    } else if gt.as_slice() == ["ssm", "range", "standard"] {
                                        model.multicast_mut().default_vrf_mut().ssm_enabled = true;
                                        consumed.mark(gcid);
                                    }
                                }
                            }
                            consumed.mark(cid);
                        }
                    }
                }
                consumed.mark(nid);
            }
            ["interface", iface_name, ..] => {
                for cid in tree.arena[nid].children.iter() {
                    if let Some(child) = tree.get(cid) {
                        let ct: Vec<&str> = child.text.split_whitespace().collect();
                        if let ["pim", "ipv4", mode_s] = ct.as_slice() {
                            if let Some(mode) = parse_pim_mode(mode_s) {
                                model.multicast_mut().interface_mut(iface_name).pim_mode =
                                    Some(mode);
                                consumed.mark(cid);
                            }
                        }
                    }
                }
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
    if mcast.vrfs.get(DEFAULT_VRF).is_some_and(|v| v.enabled) {
        let rm = tree.add_child(tree.root, "router multicast", false, false)?;
        let ipv4 = tree.add_child(rm, "ipv4", false, false)?;
        tree.add_child(ipv4, "routing", false, false)?;
    }
    if let Some(vrf) = mcast.vrfs.get(DEFAULT_VRF) {
        if !vrf.rp_config.static_rps.is_empty() || vrf.ssm_enabled {
            let rpim = tree.add_child(tree.root, "router pim sparse-mode", false, false)?;
            let ipv4 = tree.add_child(rpim, "ipv4", false, false)?;
            for rp in &vrf.rp_config.static_rps {
                let mut line = format!("rp address {}", rp.rp_addr);
                for p in &rp.group_prefixes {
                    line.push_str(&format!(" {p}"));
                }
                if rp.override_dynamic {
                    line.push_str(" override");
                }
                tree.add_child(ipv4, &line, false, false)?;
            }
            if vrf.ssm_enabled {
                tree.add_child(ipv4, "ssm range standard", false, false)?;
            }
        }
    }
    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            let hdr = format!("interface {iface_name}");
            let in_node = if let Some(existing) = tree.get_child_by_text(tree.root, &hdr) {
                existing
            } else {
                tree.add_child(tree.root, &hdr, false, false)?
            };
            tree.add_child(
                in_node,
                &format!("pim ipv4 {}", cisco_pim_mode_str(mode)),
                false,
                false,
            )?;
        }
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
        ["protocols", "pim", "rp", "static", "address", ip_s, ..] => {
            if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                let vrf = model.multicast_mut().vrf_mut(vrf_name);
                vrf.enabled = true;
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
        ["protocols", "pim", "interface", iface_name, tail @ ..] => {
            model.multicast_mut().vrf_mut(vrf_name).enabled = true;
            let icfg = model.multicast_mut().interface_mut(iface_name);
            if icfg.pim_mode.is_none() {
                icfg.pim_mode = Some(PimMode::Sparse);
            }
            match tail {
                ["mode", mode_s] => {
                    if let Some(m) = parse_pim_mode(mode_s) {
                        icfg.pim_mode = Some(m);
                    }
                }
                ["priority", p_s] => {
                    if let Ok(p) = p_s.parse::<u32>() {
                        icfg.dr_priority = p;
                    }
                }
                _ => {}
            }
            true
        }
        ["protocols", "igmp", "interface", iface_name, tail @ ..] => {
            let icfg = model.multicast_mut().interface_mut(iface_name);
            match tail {
                ["version", v_s] => {
                    if let Ok(v) = v_s.parse::<u8>() {
                        icfg.igmp_version = Some(v);
                        return true;
                    }
                }
                ["static", "group", grp_s, ..] => {
                    if let Ok(group) = grp_s.parse::<IpAddr>() {
                        icfg.static_joins.push(MulticastGroupJoin {
                            group,
                            source: None,
                        });
                        return true;
                    }
                }
                _ => {}
            }
            false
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
                ["bier", "sub-domain", sd_s] => {
                    if let Ok(sub_domain_id) = sd_s.parse::<u8>() {
                        mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::Bier {
                            sub_domain_id,
                            bsl: BitStringLength::Bsl256,
                        });
                        return true;
                    }
                    false
                }
                _ => false,
            }
        }
        ["protocols", "evpn", tail @ ..]
            if has_kw(tail, "igmp-snooping") || has_kw(tail, "smet") =>
        {
            let evpn = model.multicast_mut().evpn_mut();
            evpn.igmp_snooping_proxy = true;
            evpn.smet_enabled = true;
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
    if let Some(def) = mcast.vrfs.get(DEFAULT_VRF) {
        for rp in &def.rp_config.static_rps {
            tree.add_child(
                tree.root,
                &format!("set protocols pim rp static address {}", rp.rp_addr),
                false,
                false,
            )?;
        }
        for (iface_name, icfg) in &mcast.interfaces {
            if let Some(mode) = icfg.pim_mode {
                tree.add_child(
                    tree.root,
                    &format!(
                        "set protocols pim interface {iface_name} mode {}",
                        cisco_pim_mode_str(mode)
                    ),
                    false,
                    false,
                )?;
                if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                    tree.add_child(
                        tree.root,
                        &format!(
                            "set protocols pim interface {iface_name} priority {}",
                            icfg.dr_priority
                        ),
                        false,
                        false,
                    )?;
                }
            }
            if let Some(v) = icfg.igmp_version {
                tree.add_child(
                    tree.root,
                    &format!("set protocols igmp interface {iface_name} version {v}"),
                    false,
                    false,
                )?;
            }
            for join in &icfg.static_joins {
                tree.add_child(
                    tree.root,
                    &format!(
                        "set protocols igmp interface {iface_name} static group {}",
                        join.group
                    ),
                    false,
                    false,
                )?;
            }
        }
    }
    for (vrf_name, vrf) in &mcast.vrfs {
        if vrf_name == DEFAULT_VRF {
            continue;
        }
        if let Some(mvpn) = &vrf.mvpn {
            if mvpn.rpt_spt_mode {
                tree.add_child(
                    tree.root,
                    &format!("set routing-instances {vrf_name} protocols mvpn"),
                    false,
                    false,
                )?;
            } else {
                tree.add_child(
                    tree.root,
                    &format!("set routing-instances {vrf_name} protocols mvpn mvpn-mode spt-only"),
                    false,
                    false,
                )?;
            }
            if let Some(tunnel) = &mvpn.default_mdt_or_ipmsi {
                let pt_line = match tunnel {
                    PmsiTunnelSpec::MldpP2mp { .. } => {
                        format!("set routing-instances {vrf_name} provider-tunnel ldp-p2mp")
                    }
                    PmsiTunnelSpec::RsvpTeP2mp { template_name } => format!(
                        "set routing-instances {vrf_name} provider-tunnel rsvp-te label-switched-path-template {template_name}"
                    ),
                    PmsiTunnelSpec::IngressReplication { .. } => format!(
                        "set routing-instances {vrf_name} provider-tunnel ingress-replication"
                    ),
                    PmsiTunnelSpec::Bier { sub_domain_id, .. } => format!(
                        "set routing-instances {vrf_name} provider-tunnel bier sub-domain {sub_domain_id}"
                    ),
                    _ => String::new(),
                };
                if !pt_line.is_empty() {
                    tree.add_child(tree.root, &pt_line, false, false)?;
                }
            }
        }
    }
    if let Some(evpn) = &mcast.evpn {
        if evpn.smet_enabled || evpn.igmp_snooping_proxy {
            tree.add_child(
                tree.root,
                "set protocols evpn igmp-snooping proxy",
                false,
                false,
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Nokia SR Linux (SRL)
// ---------------------------------------------------------------------------

fn lower_srl_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    for nid in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(nid) else {
            continue;
        };
        let toks: Vec<&str> = node.text.split_whitespace().collect();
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

fn emit_srl_multicast(mcast: &MulticastConfig, tree: &mut Tree) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        if vrf.enabled {
            let ni = tree.add_child(
                tree.root,
                &format!("network-instance {vrf_name}"),
                false,
                false,
            )?;
            tree.add_child(ni, "protocols pim", false, false)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Standalone text helpers for FRR & Nokia SR-OS
// ---------------------------------------------------------------------------

/// Parses FRR `pimd` / `bgpd` multicast lines directly into `model.multicast`.
pub fn lower_frr_multicast_lines(text: &str, model: &mut NeutralConfig) {
    let mut cur_iface: Option<String> = None;
    let mut in_mbgp_v4 = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            cur_iface = None;
            in_mbgp_v4 = false;
        }
        match toks.as_slice() {
            ["interface", name, ..] => {
                cur_iface = Some((*name).to_string());
            }
            ["ip", "pim", ..] if cur_iface.is_none() => {
                let _ = lower_cisco_pim_global_line(&toks, model, false);
                model.multicast_mut().default_vrf_mut().enabled = true;
            }
            ["ip", "pim"] | ["ip", "pim", "sm"] if cur_iface.is_some() => {
                if let Some(iface) = &cur_iface {
                    model.multicast_mut().interface_mut(iface).pim_mode = Some(PimMode::Sparse);
                    model.multicast_mut().default_vrf_mut().enabled = true;
                }
            }
            ["ip", "igmp"] if cur_iface.is_some() => {
                if let Some(iface) = &cur_iface {
                    model.multicast_mut().interface_mut(iface).igmp_version = Some(3);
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
            }
            ["neighbor", ip_s, "activate"] if in_mbgp_v4 => {
                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                    model
                        .multicast_mut()
                        .mbgp_mut()
                        .neighbors
                        .push(MbgpNeighbor {
                            peer_ip,
                            remote_as: None,
                            activate_v4: true,
                            activate_v6: false,
                            route_policy_in: None,
                            route_policy_out: None,
                            password: None,
                        });
                }
            }
            _ => {}
        }
    }
    if model
        .multicast
        .as_deref()
        .is_some_and(MulticastConfig::is_empty)
    {
        model.multicast = None;
    } else {
        append_structure_refs(model);
    }
}

/// Parses Nokia SR-OS `pim` / `mvpn` / `mldp` / `p2mp` lines into `model.multicast`.
pub fn lower_sros_multicast_lines(text: &str, model: &mut NeutralConfig) {
    let mut in_pim = false;
    let mut in_mvpn = false;
    let mut cur_vrf = DEFAULT_VRF.to_string();
    for raw in text.lines() {
        let line = raw.trim();
        let toks: Vec<&str> = line.split_whitespace().collect();
        match toks.as_slice() {
            ["vprn", id, ..] => {
                cur_vrf = format!("vprn-{id}");
                in_pim = false;
                in_mvpn = false;
            }
            ["pim"] => {
                in_pim = true;
                model.multicast_mut().vrf_mut(&cur_vrf).enabled = true;
            }
            ["mvpn"] => {
                in_mvpn = true;
                model
                    .multicast_mut()
                    .vrf_mut(&cur_vrf)
                    .mvpn
                    .get_or_insert_with(Default::default)
                    .mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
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
            ["rsvp-p2mp", tmpl] if in_mvpn => {
                let mvpn = model
                    .multicast_mut()
                    .vrf_mut(&cur_vrf)
                    .mvpn
                    .get_or_insert_with(Default::default);
                mvpn.default_mdt_or_ipmsi = Some(PmsiTunnelSpec::RsvpTeP2mp {
                    template_name: (*tmpl).to_string(),
                });
                model
                    .multicast_mut()
                    .mpls_mut()
                    .rsvp_p2mp_tunnels
                    .push(RsvpP2mpTunnel {
                        name: (*tmpl).to_string(),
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
            ["exit"] => {
                if in_mvpn {
                    in_mvpn = false;
                } else if in_pim {
                    in_pim = false;
                }
            }
            _ => {}
        }
    }
    if model
        .multicast
        .as_deref()
        .is_some_and(MulticastConfig::is_empty)
    {
        model.multicast = None;
    } else {
        append_structure_refs(model);
    }
}

/// Ensures `RsvpP2mpTunnel` and `RpfLookupMode` / `UmhSelection` stay imported cleanly.
#[allow(dead_code)]
const fn _keep_imports() -> (RpfLookupMode, UmhSelection) {
    (
        RpfLookupMode::LongestPrefixAcrossAll,
        UmhSelection::HighestPeIp,
    )
}
