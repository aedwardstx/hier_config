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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Display, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::{
    BierEncap, BierSubDomainConfig, BierUnderlay, BitStringLength, BsrCandidate, ConsumedNodes,
    DEFAULT_BSR_HASH_MASK_LEN_V4, DEFAULT_BSR_PRIORITY, DEFAULT_MULTICAST_TTL_THRESHOLD,
    DEFAULT_PIM_DR_PRIORITY, DEFAULT_PIM_HELLO_INTERVAL_SECS, DEFAULT_RP_CANDIDATE_PRIORITY,
    DEFAULT_VRF, EvpnMulticastConfig, IgmpSnoopingVlanConfig, IgmpSsmMap, InterfaceMulticastConfig,
    IpPrefix, Ipv4Prefix, Ipv6Prefix, IrLabelMode, LabelBlock, MbgpNeighbor, MplsMulticastConfig,
    MsdpPeer, MsdpVrfConfig, MulticastConfig, MulticastEcmpMode, MulticastGroupJoin,
    MvpnBgpNeighbor, MvpnSignalingMode, MvpnVrfConfig, NeutralConfig, PimMode, PmsiTunnelSpec,
    RenderError, RpCandidate, RpfLookupMode, RsvpP2mpTunnel, SPmsiPolicySpec, SecretValue,
    SptThreshold, SrReplicationBranch, SrReplicationNode, SrTreePolicy, StaticMroute,
    StaticRpEntry, TeMetricType, UmhSelection, VrfMulticastConfig,
};

// ---------------------------------------------------------------------------
// Shared Emitter, Tree Traversal, and Token/Parsing Primitives
// ---------------------------------------------------------------------------

use crate::codec_util::{TreeEm as Em, walk_children_tokens as walk_children};

fn lower_set_lines(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(&[&str], &mut NeutralConfig) -> bool,
) {
    walk_children(tree, tree.root, |nid, toks| {
        let rest = toks.strip_prefix(&["set"]).unwrap_or(toks);
        if f(rest, model) {
            consumed.mark(nid);
        }
    });
}

fn push_opt<T: Display>(line: &mut String, kw: &str, val: Option<T>) {
    if let Some(v) = val {
        let _ = write!(line, " {kw}{v}");
    }
}

fn push_flag(line: &mut String, cond: bool, flag: &str) {
    if cond {
        line.push_str(flag);
    }
}

fn vrf_tok(vrf_name: &str) -> String {
    if vrf_name == DEFAULT_VRF {
        String::new()
    } else {
        format!(" vrf {vrf_name}")
    }
}

fn split_vrf<'a>(toks: &'a [&'a str], start: usize) -> (&'a str, &'a [&'a str]) {
    if toks.len() >= start + 2 && toks[start].eq_ignore_ascii_case("vrf") {
        (toks[start + 1], &toks[start + 2..])
    } else {
        (DEFAULT_VRF, &toks[start..])
    }
}

fn mvpn_mut<'a>(model: &'a mut NeutralConfig, vrf: &str) -> &'a mut MvpnVrfConfig {
    model
        .multicast_mut()
        .vrf_mut(vrf)
        .mvpn
        .get_or_insert_with(Default::default)
}

fn msdp_mut<'a>(model: &'a mut NeutralConfig, vrf: &str) -> &'a mut MsdpVrfConfig {
    model
        .multicast_mut()
        .vrf_mut(vrf)
        .msdp
        .get_or_insert_with(Default::default)
}

fn parse_ip_prefix(s: &str) -> Option<IpPrefix> {
    if let Ok(p) = s.parse::<IpPrefix>() {
        return Some(p);
    }
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4),
        IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6),
    }
}

fn parse_v4_prefix_from_mask(net_s: &str, mask_s: &str) -> Option<Ipv4Prefix> {
    let net: Ipv4Addr = net_s.parse().ok()?;
    let bits = u32::from(mask_s.parse::<Ipv4Addr>().ok()?);
    let plen = u8::try_from(bits.leading_ones()).ok()?;
    let expected = if plen == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(plen))
    };
    (bits == expected)
        .then(|| Ipv4Prefix::new(net, plen).ok())
        .flatten()
}

fn find_kw_value<'a>(tokens: &'a [&'a str], kw: &str) -> Option<&'a str> {
    tokens
        .iter()
        .position(|t| t.eq_ignore_ascii_case(kw))
        .and_then(|idx| tokens.get(idx + 1).copied())
}

fn parse_kv<T: FromStr>(tokens: &[&str], kw: &str) -> Option<T> {
    find_kw_value(tokens, kw).and_then(|s| s.parse().ok())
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

const fn vrp_pim_mode_str(mode: PimMode) -> &'static str {
    match mode {
        PimMode::Sparse | PimMode::SparseDense => "sm",
        PimMode::Dense => "dm",
        PimMode::SsmOnly => "ssm",
        PimMode::Bidir => "bidir",
        PimMode::Passive => "silent",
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

fn parse_group_join(grp_s: &str, tail: &[&str]) -> Option<MulticastGroupJoin> {
    Some(MulticastGroupJoin {
        group: grp_s.parse().ok()?,
        source: parse_kv(tail, "source"),
    })
}

fn format_join_line(cmd: &str, join: &MulticastGroupJoin) -> String {
    match join.source {
        Some(src) => format!("{cmd} {} source {src}", join.group),
        None => format!("{cmd} {}", join.group),
    }
}

fn parse_rp_candidate(iface: &str, tail: &[&str]) -> RpCandidate {
    let group_prefixes = tail
        .windows(2)
        .filter(|w| w[0].eq_ignore_ascii_case("group-prefix"))
        .filter_map(|w| parse_ip_prefix(w[1]))
        .collect();
    RpCandidate {
        source_iface: iface.to_string(),
        group_acl: find_kw_value(tail, "group-list").map(str::to_string),
        group_prefixes,
        priority: parse_kv(tail, "priority").unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY),
        bidir: has_kw(tail, "bidir"),
        holdtime_secs: parse_kv(tail, "interval").or_else(|| parse_kv(tail, "holdtime")),
    }
}

fn emit_cisco_rp_candidate(
    em: &mut Em<'_>,
    vrf_t: &str,
    cmd: &str,
    cand: &RpCandidate,
) -> Result<(), RenderError> {
    let mut line = format!("ip pim{vrf_t} {cmd} {}", cand.source_iface);
    push_opt(&mut line, "group-list ", cand.group_acl.as_deref());
    for gp in &cand.group_prefixes {
        let _ = write!(line, " group-prefix {gp}");
    }
    if cand.priority != DEFAULT_RP_CANDIDATE_PRIORITY {
        let _ = write!(line, " priority {}", cand.priority);
    }
    push_opt(&mut line, "holdtime ", cand.holdtime_secs);
    push_flag(&mut line, cand.bidir, " bidir");
    em.r(&line)?;
    Ok(())
}

fn format_static_rp_line(
    prefix: &str,
    rp: &StaticRpEntry,
    acl_kw: &str,
    pfx_kw: &str,
    bidir_kw: &str,
    override_kw: &str,
) -> String {
    let mut line = format!("{prefix}{}", rp.rp_addr);
    if !acl_kw.is_empty() || rp.group_acl.is_some() {
        push_opt(&mut line, acl_kw, rp.group_acl.as_deref());
    }
    for gp in &rp.group_prefixes {
        let _ = write!(line, " {pfx_kw}{gp}");
    }
    push_flag(&mut line, rp.bidir && !bidir_kw.is_empty(), bidir_kw);
    push_flag(
        &mut line,
        rp.override_dynamic && !override_kw.is_empty(),
        override_kw,
    );
    line
}

fn push_static_rp_merged(
    vrf: &mut VrfMulticastConfig,
    rp_addr: IpAddr,
    group_prefixes: Vec<IpPrefix>,
    bidir: bool,
    override_dynamic: bool,
) {
    if let Some(existing) = vrf.rp_config.static_rps.iter_mut().find(|r| {
        r.rp_addr == rp_addr && r.bidir == bidir && r.override_dynamic == override_dynamic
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
            import_policy: None,
            export_policy: None,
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
            import_policy: None,
            export_policy: None,
        });
        neighbors.last_mut().expect("just pushed")
    }
}

fn set_parsed<T: FromStr>(slot: &mut T, s: &str) -> bool {
    s.parse().is_ok_and(|v| {
        *slot = v;
        true
    })
}

fn set_parsed_opt<T: FromStr>(slot: &mut Option<T>, s: &str) -> bool {
    s.parse().is_ok_and(|v| {
        *slot = Some(v);
        true
    })
}

fn set_pim_mode(slot: &mut Option<PimMode>, mode_s: &str) -> bool {
    parse_pim_mode(mode_s).is_some_and(|m| {
        *slot = Some(m);
        true
    })
}

fn push_join(list: &mut Vec<MulticastGroupJoin>, grp_s: &str, tail: &[&str]) -> bool {
    parse_group_join(grp_s, tail).is_some_and(|j| {
        list.push(j);
        true
    })
}

fn with_msdp_peer(peers: &mut Vec<MsdpPeer>, ip_s: &str, f: impl FnOnce(&mut MsdpPeer)) -> bool {
    ip_s.parse::<IpAddr>().is_ok_and(|peer_ip| {
        f(ensure_msdp_peer(peers, peer_ip));
        true
    })
}

fn with_mbgp_nbr(
    model: &mut NeutralConfig,
    ip_s: &str,
    is_v6: bool,
    f: impl FnOnce(&mut MbgpNeighbor),
) -> bool {
    ip_s.parse::<IpAddr>().is_ok_and(|peer_ip| {
        f(ensure_mbgp_nbr(
            &mut model.multicast_mut().mbgp_mut().neighbors,
            peer_ip,
            is_v6,
        ));
        true
    })
}

fn with_mvpn_nbr(
    model: &mut NeutralConfig,
    ip_s: &str,
    is_v6: bool,
    f: impl FnOnce(&mut MvpnBgpNeighbor),
) -> bool {
    ip_s.parse::<IpAddr>().is_ok_and(|peer_ip| {
        f(ensure_mvpn_nbr(
            &mut model.multicast_mut().mvpn_bgp_mut().neighbors,
            peer_ip,
            is_v6,
        ));
        true
    })
}

const fn append_structure_refs(_model: &mut NeutralConfig) {}

fn finalize_multicast(model: &mut NeutralConfig) {
    if model.multicast().is_some_and(MulticastConfig::is_empty) {
        model.routing.multicast = None;
    } else {
        append_structure_refs(model);
    }
}

// ---------------------------------------------------------------------------
// Public Dispatch Entrypoints
// ---------------------------------------------------------------------------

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
        Platform::JuniperJunos => lower_set_lines(tree, model, consumed, lower_junos_set_tokens),
        Platform::AristaEos => lower_eos_multicast(tree, model, consumed),
        Platform::CiscoNxos => lower_nxos_multicast(tree, model, consumed),
        Platform::NokiaSrl => lower_srl_multicast(tree, model, consumed),
        Platform::ArubaAoscx => lower_aoscx_multicast(tree, model, consumed),
        Platform::HuaweiVrp | Platform::HpComware5 => lower_vrp_multicast(tree, model, consumed),
        Platform::Vyos => lower_set_lines(tree, model, consumed, lower_vyos_set_tokens),
        Platform::CiscoIos
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::FortinetFortios
        | Platform::Generic => lower_cisco_ios_multicast(tree, model, consumed),
    }
    finalize_multicast(model);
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
    let Some(mcast) = model.multicast().filter(|m| !m.is_empty()) else {
        return Ok(());
    };
    let mut em = Em(tree);
    match platform {
        Platform::CiscoXr => emit_xr_multicast(mcast, model, &mut em),
        Platform::JuniperJunos => emit_junos_multicast(mcast, &mut em),
        Platform::AristaEos => emit_eos_multicast(mcast, model, &mut em),
        Platform::CiscoNxos => emit_nxos_multicast(mcast, model, &mut em),
        Platform::NokiaSrl => emit_srl_multicast(mcast, &mut em),
        Platform::ArubaAoscx => emit_cisco_ios_multicast_inner(mcast, model, &mut em, true, false),
        Platform::HuaweiVrp | Platform::HpComware5 => emit_vrp_multicast(mcast, model, &mut em),
        Platform::Vyos => emit_vyos_multicast(mcast, &mut em),
        Platform::CiscoIos
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::FortinetFortios
        | Platform::Generic => emit_cisco_ios_multicast_inner(mcast, model, &mut em, false, false),
    }
}

// ---------------------------------------------------------------------------
// Cisco IOS / IOS-XE (and Cisco-like baseline platforms)
// ---------------------------------------------------------------------------

fn lower_cisco_ios_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    walk_children(tree, tree.root, |nid, toks| {
        let ok = match toks {
            ["ip", "multicast-routing", ..] => {
                model
                    .multicast_mut()
                    .vrf_mut(find_kw_value(toks, "vrf").unwrap_or(DEFAULT_VRF))
                    .enabled = true;
                true
            }
            ["ipv6", "multicast-routing", ..] => {
                model
                    .multicast_mut()
                    .vrf_mut(find_kw_value(toks, "vrf").unwrap_or(DEFAULT_VRF))
                    .ipv6_enabled = true;
                true
            }
            ["ip", "multicast", ..] => {
                let (vrf_name, rest) = split_vrf(toks, 2);
                match rest {
                    ["multipath", ..] => {
                        model.multicast_mut().vrf_mut(vrf_name).multipath_mode =
                            if has_kw(rest, "s-g-hash") {
                                MulticastEcmpMode::SourceGroupHash
                            } else {
                                MulticastEcmpMode::SourceHash
                            };
                        true
                    }
                    ["rpf", "select", mode_s, ..] => parse_rpf_mode(mode_s).is_some_and(|rm| {
                        model.multicast_mut().vrf_mut(vrf_name).rpf_lookup_mode = rm;
                        true
                    }),
                    _ => false,
                }
            }
            ["ip", "pim", ..] => lower_cisco_pim_global_line(toks, model, false),
            ["ipv6", "pim", ..] => lower_cisco_pim_global_line(toks, model, true),
            ["ip", "mroute", ..] => lower_cisco_mroute_line(toks, model, false),
            ["ipv6", "mroute", ..] => lower_cisco_mroute_line(toks, model, true),
            ["ip", "msdp", ..] => lower_cisco_msdp_line(toks, model),
            ["no", "ip", "igmp", "snooping", ..] | ["ip", "igmp", "snooping", ..] => {
                lower_cisco_igmp_snooping_line(toks, model)
            }
            ["mpls", "mldp", ..] => {
                let mpls = model.multicast_mut().mpls_mut();
                if has_kw(toks, "mofrr") {
                    mpls.mldp_mofrr = true;
                } else if has_kw(toks, "recursive-fec") {
                    mpls.mldp_recursive_fec = true;
                } else if has_kw(toks, "in-band") {
                    mpls.mldp_in_band = true;
                } else {
                    mpls.mldp_enabled = true;
                }
                true
            }
            ["mpls", "traffic-eng", "p2mp-tunnel", ..] => {
                lower_flat_rsvp_p2mp_line(&toks[3..], model)
            }
            ["segment-routing", "traffic-eng", "p2mp-policy", ..] => {
                lower_flat_sr_tree_policy_line(tree, nid, &toks[3..], model, consumed)
            }
            ["bier"] => {
                lower_xr_bier_block(tree, nid, model, consumed);
                false
            }
            ["evpn"] => {
                lower_evpn_multicast_block(tree, nid, model, consumed);
                false
            }
            ["interface", iface_name, ..] => {
                lower_cisco_interface_multicast(tree, nid, iface_name, model, consumed);
                false
            }
            ["vrf", "definition", vrf_name] | ["ip", "vrf", vrf_name] => {
                lower_cisco_vrf_mdt(tree, nid, vrf_name, model, consumed);
                false
            }
            ["router", "bgp", _asn] => {
                lower_cisco_bgp_multicast(tree, nid, model, consumed);
                false
            }
            _ => false,
        };
        if ok {
            consumed.mark(nid);
        }
    });
}

fn lower_evpn_multicast_block(
    tree: &Tree,
    evpn_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let (mut all_ok, mut touched) = (true, false);
    walk_children(tree, evpn_id, |cid, ctoks| {
        let ok = match ctoks {
            ["igmp-snooping", "proxy", "smet"] => {
                let evpn = model.multicast_mut().evpn_mut();
                evpn.igmp_snooping_proxy = true;
                evpn.smet_enabled = true;
                true
            }
            ["igmp-snooping", "proxy"] => {
                model.multicast_mut().evpn_mut().igmp_snooping_proxy = true;
                true
            }
            ["mld-snooping", "proxy"] => {
                model.multicast_mut().evpn_mut().mld_snooping_proxy = true;
                true
            }
            ["smet"] => {
                model.multicast_mut().evpn_mut().smet_enabled = true;
                true
            }
            ["oism", tail @ ..] => {
                let evpn = model.multicast_mut().evpn_mut();
                evpn.oism_enabled = true;
                evpn.sbd_vni = parse_kv(tail, "sbd-vni");
                true
            }
            ["underlay-tunnel", tail @ ..] => parse_pmsi_spec_tokens(tail).is_some_and(|spec| {
                model.multicast_mut().evpn_mut().underlay_tunnel = Some(spec);
                true
            }),
            _ => false,
        };
        if ok {
            touched = true;
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    });
    if touched && all_ok {
        consumed.mark(evpn_id);
    }
}

fn lower_flat_rsvp_p2mp_line(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let Some(&name) = toks.first() else {
        return false;
    };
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
            tunnel_id: parse_kv(toks, "id").unwrap_or(1),
            source: parse_kv(toks, "source"),
            leaves,
            metric_type: find_kw_value(toks, "metric")
                .map_or(TeMetricType::Te, parse_te_metric_type),
            affinity_include: parse_kv(toks, "affinity-include").unwrap_or(0),
            affinity_exclude: parse_kv(toks, "affinity-exclude").unwrap_or(0),
            bandwidth_kbps: parse_kv(toks, "bandwidth"),
            fast_reroute_link_node: has_kw(toks, "fast-reroute"),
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
    let Some(tree_id) = toks.first().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(root_ip) = parse_kv::<IpAddr>(toks, "root") else {
        return false;
    };
    let leaves: BTreeSet<IpAddr> = find_kw_value(toks, "leaves")
        .map_or_default(|csv| csv.split(',').filter_map(|x| x.parse().ok()).collect());
    let mut replication_segments = BTreeMap::new();
    walk_children(tree, pol_id, |cid, ct| {
        if let ["node", node_name, tail @ ..] = ct {
            let mut downstream_branches = Vec::new();
            walk_children(tree, cid, |gcid, gt| {
                if let ["branch", nh_s, btail @ ..] = gt {
                    if let Ok(next_hop) = nh_s.parse::<IpAddr>() {
                        downstream_branches.push(SrReplicationBranch {
                            next_hop,
                            out_iface: find_kw_value(btail, "iface").map(str::to_string),
                            out_label: parse_kv(btail, "out-label"),
                            out_srv6_sid: parse_kv(btail, "out-sid"),
                        });
                        consumed.mark(gcid);
                    }
                }
            });
            replication_segments.insert(
                (*node_name).to_string(),
                SrReplicationNode {
                    incoming_label: parse_kv(tail, "in-label"),
                    incoming_srv6_sid: parse_kv(tail, "in-sid"),
                    downstream_branches,
                    is_leaf: has_kw(tail, "leaf"),
                },
            );
            consumed.mark(cid);
        }
    });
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

fn lower_cisco_pim_global_line(toks: &[&str], model: &mut NeutralConfig, _is_v6: bool) -> bool {
    let (vrf_name, rest) = split_vrf(toks, 2);
    if rest.is_empty() {
        return false;
    }
    let vrf = model.multicast_mut().vrf_mut(vrf_name);
    match rest {
        ["rp-address", ip_s, tail @ ..] => {
            let Ok(rp_addr) = ip_s.parse::<IpAddr>() else {
                return false;
            };
            let (mut group_prefixes, mut group_acl, mut idx) = (Vec::new(), None, 0usize);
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
                    group_acl.get_or_insert_with(|| tok.to_string());
                    idx += 1;
                }
            }
            vrf.rp_config.static_rps.push(StaticRpEntry {
                rp_addr,
                group_acl,
                group_prefixes,
                bidir: has_kw(tail, "bidir"),
                override_dynamic: has_kw(tail, "override"),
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
        ["ssm", "range-prefix", pfx_s] => parse_ip_prefix(pfx_s).is_some_and(|p| {
            vrf.ssm_enabled = true;
            match p {
                IpPrefix::V4(v4) => vrf.ssm_ranges_v4.push(v4),
                IpPrefix::V6(v6) => vrf.ssm_ranges_v6.push(v6),
            }
            true
        }),
        ["spt-threshold", "infinity", tail @ ..] => {
            vrf.spt_switchover = find_kw_value(tail, "group-list")
                .map_or(SptThreshold::Infinity, |acl| {
                    SptThreshold::InfinityAcl(acl.to_string())
                });
            true
        }
        ["spt-threshold", kbps_s, ..] => kbps_s.parse::<u64>().is_ok_and(|kbps| {
            vrf.spt_switchover = if kbps == 0 {
                SptThreshold::Immediate
            } else {
                SptThreshold::RateKbps(kbps)
            };
            true
        }),
        ["bsr-candidate", iface, tail @ ..] => {
            vrf.rp_config.bsr_candidate = Some(BsrCandidate {
                source_iface: (*iface).to_string(),
                hash_mask_len: tail
                    .first()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4),
                priority: tail
                    .get(1)
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(DEFAULT_BSR_PRIORITY),
                scope_prefix: find_kw_value(tail, "scope-prefix").and_then(parse_ip_prefix),
            });
            true
        }
        ["rp-candidate", iface, tail @ ..] => {
            vrf.rp_config
                .rp_candidates
                .push(parse_rp_candidate(iface, tail));
            true
        }
        ["send-rp-announce", iface, tail @ ..] => {
            vrf.rp_config
                .auto_rp_candidates
                .push(parse_rp_candidate(iface, tail));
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
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn lower_cisco_mroute_line(toks: &[&str], model: &mut NeutralConfig, is_v6: bool) -> bool {
    let (vrf_name, rest) = split_vrf(toks, 2);
    let (source_prefix, tail) = if !is_v6 && rest.len() >= 3 {
        if let Some(p4) = parse_v4_prefix_from_mask(rest[0], rest[1]) {
            (IpPrefix::V4(p4), &rest[2..])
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
    let (mut rpf_neighbor, mut rpf_iface, mut admin_distance) = (None, None, 0u8);
    for tok in tail {
        if let Ok(ip) = tok.parse::<IpAddr>() {
            rpf_neighbor = Some(ip);
        } else if let Ok(ad) = tok.parse::<u8>() {
            admin_distance = ad;
        } else {
            rpf_iface.get_or_insert_with(|| (*tok).to_string());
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
    let (vrf_name, rest) = split_vrf(toks, 2);
    let msdp = msdp_mut(model, vrf_name);
    match rest {
        ["originator-id", iface] => {
            msdp.originator_id = Some((*iface).to_string());
            true
        }
        ["peer", ip_s, tail @ ..] => with_msdp_peer(&mut msdp.peers, ip_s, |p| {
            if let Some(cs) = find_kw_value(tail, "connect-source") {
                p.connect_source = Some(cs.to_string());
            }
        }),
        ["mesh-group", grp, ip_s] => with_msdp_peer(&mut msdp.peers, ip_s, |p| {
            p.mesh_group = Some((*grp).to_string());
        }),
        ["password", "peer", ip_s, tail @ ..] => tail.last().is_some_and(|secret| {
            with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                p.password = Some(SecretValue::new(*secret));
            })
        }),
        ["sa-filter", dir, ip_s, "list", acl] => {
            if !dir.eq_ignore_ascii_case("in") && !dir.eq_ignore_ascii_case("out") {
                return false;
            }
            with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                if dir.eq_ignore_ascii_case("in") {
                    p.sa_filter_in = Some((*acl).to_string());
                } else {
                    p.sa_filter_out = Some((*acl).to_string());
                }
            })
        }
        ["default-peer", ip_s, ..] => {
            with_msdp_peer(&mut msdp.peers, ip_s, |p| p.default_peer = true)
        }
        _ => false,
    }
}

fn lower_cisco_igmp_snooping_line(toks: &[&str], model: &mut NeutralConfig) -> bool {
    let Some(vlan_id) = parse_kv::<u16>(toks, "vlan") else {
        return false;
    };
    let is_negated = toks.first().is_some_and(|t| t.eq_ignore_ascii_case("no"));
    let entry = model
        .multicast_mut()
        .igmp_snooping_vlans
        .entry(vlan_id)
        .or_default();
    if is_negated {
        if has_kw(toks, "flood-unknown") {
            entry.flood_unknown_multicast = false;
        } else {
            entry.enabled = false;
        }
        return true;
    }
    if has_kw(toks, "querier") {
        entry.querier_enabled = true;
        entry.querier_ip = parse_kv(toks, "address");
    } else if has_kw(toks, "immediate-leave") {
        entry.immediate_leave = true;
    } else if let Some(iface) = find_kw_value(toks, "interface") {
        if has_kw(toks, "mrouter") {
            entry.static_mrouter_ifaces.insert(iface.to_string());
        } else if let Some(grp) = parse_kv::<IpAddr>(toks, "static") {
            entry
                .static_member_ports
                .entry(grp)
                .or_default()
                .insert(iface.to_string());
        }
    }
    true
}

fn iface_mut<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut InterfaceMulticastConfig {
    model.multicast_mut().interface_mut(name)
}

fn lower_cisco_interface_multicast(
    tree: &Tree,
    iface_id: NodeId,
    iface_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, iface_id, |cid, toks| {
        let ok = match toks {
            ["ip", "pim", "bfd"] => {
                iface_mut(model, iface_name).bfd_enabled = true;
                true
            }
            ["ip", "pim", "query-interval" | "hello-interval", s] => s.parse().is_ok_and(|v| {
                iface_mut(model, iface_name).hello_interval_secs = v;
                true
            }),
            ["ip", "pim", "authentication-key", sec_s, ..] => {
                iface_mut(model, iface_name).pim_auth_key = Some(SecretValue::new(*sec_s));
                true
            }
            ["ip", "pim", mode_s] => parse_pim_mode(mode_s).is_some_and(|m| {
                iface_mut(model, iface_name).pim_mode = Some(m);
                true
            }),
            ["ipv6", "pim", mode_s] => parse_pim_mode(mode_s).is_some_and(|m| {
                iface_mut(model, iface_name).pim_v6_mode = Some(m);
                true
            }),
            ["ip", "pim", "dr-priority", p] => p.parse().is_ok_and(|v| {
                iface_mut(model, iface_name).dr_priority = v;
                true
            }),
            ["ip", "multicast", "boundary", acl, ..] => {
                iface_mut(model, iface_name).boundary_acl = Some((*acl).to_string());
                true
            }
            ["ip", "multicast", "ttl-threshold", t] => t.parse().is_ok_and(|v| {
                iface_mut(model, iface_name).ttl_threshold = v;
                true
            }),
            ["ip", "igmp", "version", v] => v.parse().is_ok_and(|ver| {
                iface_mut(model, iface_name).igmp_version = Some(ver);
                true
            }),
            ["ipv6", "mld", "version", v] => v.parse().is_ok_and(|ver| {
                iface_mut(model, iface_name).mld_version = Some(ver);
                true
            }),
            ["ip", "igmp", "static-group", grp_s, tail @ ..]
            | ["ipv6", "mld", "static-group", grp_s, tail @ ..] => parse_group_join(grp_s, tail)
                .is_some_and(|j| {
                    iface_mut(model, iface_name).static_joins.push(j);
                    true
                }),
            ["ip", "igmp", "join-group", grp_s, tail @ ..]
            | ["ipv6", "mld", "join-group", grp_s, tail @ ..] => parse_group_join(grp_s, tail)
                .is_some_and(|j| {
                    iface_mut(model, iface_name).igmp_join_groups.push(j);
                    true
                }),
            ["ip", "igmp", "ssm-map", "static", acl, src_s] => {
                src_s.parse::<IpAddr>().is_ok_and(|source_ip| {
                    iface_mut(model, iface_name).ssm_maps.push(IgmpSsmMap {
                        group_acl: (*acl).to_string(),
                        source_ip,
                    });
                    true
                })
            }
            _ => false,
        };
        if ok {
            consumed.mark(cid);
        }
    });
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
        ["bier", "sub-domain", sd_s, tail @ ..] => Some(PmsiTunnelSpec::Bier {
            sub_domain_id: sd_s.parse().ok()?,
            bsl: parse_kv::<u16>(tail, "bsl")
                .and_then(BitStringLength::from_bits)
                .unwrap_or(BitStringLength::Bsl256),
        }),
        ["ingress-replication", tail @ ..] => Some(PmsiTunnelSpec::IngressReplication {
            label_mode: if has_kw(tail, "per-tunnel") {
                IrLabelMode::PerTunnel
            } else {
                IrLabelMode::PerVrf
            },
        }),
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
            push_flag(&mut s, *in_band_signaling, " in-band");
            push_flag(&mut s, *recursive_fec, " recursive-fec");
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
    walk_children(tree, vrf_id, |cid, toks| {
        let ok = match toks {
            ["mdt", "default", rest @ ..] => parse_pmsi_spec_tokens(rest).is_some_and(|spec| {
                let mvpn = mvpn_mut(model, vrf_name);
                if matches!(spec, PmsiTunnelSpec::GreDefaultMdt { .. }) {
                    mvpn.mode = MvpnSignalingMode::DraftRosenGre;
                }
                mvpn.default_mdt_or_ipmsi = Some(spec);
                true
            }),
            ["mdt", "overlay", "use-bgp", ..] => {
                let mvpn = mvpn_mut(model, vrf_name);
                let spt_only = has_kw(toks, "spt-only");
                mvpn.mode = if spt_only {
                    MvpnSignalingMode::BgpNgMvpnSptOnly
                } else {
                    MvpnSignalingMode::BgpNgMvpnRfc6514
                };
                mvpn.rpt_spt_mode = !spt_only;
                true
            }
            ["mdt", "umh-selection", mode_s] => parse_umh_mode(mode_s).is_some_and(|um| {
                mvpn_mut(model, vrf_name).umh_selection = um;
                true
            }),
            ["mdt", "auto-discovery-only"] => {
                mvpn_mut(model, vrf_name).auto_discovery_only = true;
                true
            }
            ["mdt", "vrf-route-import", rt] => {
                mvpn_mut(model, vrf_name).vrf_import_rt_override = Some((*rt).to_string());
                true
            }
            ["mdt", "data", rest @ ..] => {
                let acl_match = find_kw_value(rest, "list").map(str::to_string);
                let tunnel = match parse_pmsi_spec_tokens(rest) {
                    Some(PmsiTunnelSpec::IngressReplication { .. }) => {
                        PmsiTunnelSpec::IngressReplication {
                            label_mode: if has_kw(rest, "per-vrf") {
                                IrLabelMode::PerVrf
                            } else {
                                IrLabelMode::PerTunnel
                            },
                        }
                    }
                    Some(spec) => spec,
                    None => PmsiTunnelSpec::IngressReplication {
                        label_mode: IrLabelMode::PerTunnel,
                    },
                };
                let name = find_kw_value(rest, "name")
                    .map(str::to_string)
                    .or_else(|| acl_match.clone())
                    .unwrap_or_else(|| "data-mdt".to_string());
                mvpn_mut(model, vrf_name)
                    .data_mdt_or_spmsi
                    .push(SPmsiPolicySpec {
                        name,
                        c_source_prefix: find_kw_value(rest, "source-prefix")
                            .and_then(parse_ip_prefix),
                        c_group_prefix: find_kw_value(rest, "group-prefix")
                            .and_then(parse_ip_prefix),
                        acl_match,
                        threshold_kbps: parse_kv(rest, "threshold"),
                        tunnel,
                        max_tunnels: parse_kv(rest, "max-tunnels"),
                    });
                true
            }
            _ => false,
        };
        if ok {
            consumed.mark(cid);
        }
    });
}

fn lower_cisco_bgp_multicast(
    tree: &Tree,
    bgp_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, bgp_id, |cid, toks| {
        if let [
            "address-family",
            af @ ("ipv4" | "ipv6"),
            kind @ ("multicast" | "mvpn"),
        ] = toks
        {
            let (is_v6, is_mvpn) = (*af == "ipv6", *kind == "mvpn");
            let mut all_ok = true;
            walk_children(tree, cid, |gcid, ctoks| {
                let ok = if is_mvpn {
                    match ctoks {
                        ["neighbor", ip_s, "activate"] => with_mvpn_nbr(model, ip_s, is_v6, |n| {
                            *(if is_v6 {
                                &mut n.activate_v6
                            } else {
                                &mut n.activate_v4
                            }) = true;
                        }),
                        ["neighbor", ip_s, "route-reflector-client"] => {
                            with_mvpn_nbr(model, ip_s, is_v6, |n| n.route_reflector_client = true)
                        }
                        ["neighbor", ip_s, "route-map", rm, dir @ ("in" | "out")] => {
                            with_mvpn_nbr(model, ip_s, is_v6, |n| {
                                *(if *dir == "in" {
                                    &mut n.import_policy
                                } else {
                                    &mut n.export_policy
                                }) = Some((*rm).to_string());
                            })
                        }
                        ["retain", "route-target", "all"] => {
                            model.multicast_mut().mvpn_bgp_mut().retain_route_target_all = true;
                            true
                        }
                        ["exit-address-family"] => true,
                        _ => false,
                    }
                } else {
                    match ctoks {
                        ["network", net_s, "mask", mask_s, ..] => {
                            parse_v4_prefix_from_mask(net_s, mask_s).is_some_and(|v4| {
                                model.multicast_mut().mbgp_mut().networks_v4.push(v4);
                                true
                            })
                        }
                        ["network", pfx_s, ..] => {
                            let parsed = pfx_s.parse::<IpPrefix>().ok().or_else(|| {
                                if let Ok(v4) = pfx_s.parse::<Ipv4Addr>() {
                                    let plen = match v4.octets()[0] {
                                        0 => 0,
                                        1..=127 => 8,
                                        128..=191 => 16,
                                        192..=223 => 24,
                                        _ => 32,
                                    };
                                    Ipv4Prefix::new(v4, plen).ok().map(IpPrefix::V4)
                                } else {
                                    parse_ip_prefix(pfx_s)
                                }
                            });
                            parsed.is_some_and(|p| {
                                let mbgp = model.multicast_mut().mbgp_mut();
                                match p {
                                    IpPrefix::V4(v4) => mbgp.networks_v4.push(v4),
                                    IpPrefix::V6(v6) => mbgp.networks_v6.push(v6),
                                }
                                true
                            })
                        }
                        ["neighbor", ip_s, "activate"] => with_mbgp_nbr(model, ip_s, is_v6, |n| {
                            *(if is_v6 {
                                &mut n.activate_v6
                            } else {
                                &mut n.activate_v4
                            }) = true;
                        }),
                        ["neighbor", ip_s, "remote-as", asn_s] => {
                            asn_s.parse::<u32>().is_ok_and(|asn| {
                                with_mbgp_nbr(model, ip_s, is_v6, |n| n.remote_as = Some(asn))
                            })
                        }
                        ["neighbor", ip_s, "password", sec_s, ..] => {
                            with_mbgp_nbr(model, ip_s, is_v6, |n| {
                                n.password = Some(SecretValue::new(*sec_s));
                            })
                        }
                        ["neighbor", ip_s, "route-map", rm, dir @ ("in" | "out")] => {
                            with_mbgp_nbr(model, ip_s, is_v6, |n| {
                                *(if *dir == "in" {
                                    &mut n.import_policy
                                } else {
                                    &mut n.export_policy
                                }) = Some((*rm).to_string());
                            })
                        }
                        ["exit-address-family"] => true,
                        _ => false,
                    }
                };
                if ok {
                    consumed.mark(gcid);
                } else {
                    all_ok = false;
                }
            });
            if all_ok {
                consumed.mark(cid);
            }
        }
    });
}

fn emit_cisco_ios_multicast_inner(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
    skip_model_vlan_snoop: bool,
    nxos_vrf_context: bool,
) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let vt = vrf_tok(vrf_name);
        em.r_if(vrf.enabled, &format!("ip multicast-routing{vt}"))?;
        em.r_if(vrf.ipv6_enabled, &format!("ipv6 multicast-routing{vt}"))?;
        if vrf.rpf_lookup_mode != RpfLookupMode::LongestPrefixAcrossAll {
            em.r(&format!(
                "ip multicast{vt} rpf select {}",
                rpf_mode_str(vrf.rpf_lookup_mode)
            ))?;
        }
        if vrf.multipath_mode != MulticastEcmpMode::Disabled {
            let suffix = match vrf.multipath_mode {
                MulticastEcmpMode::SourceGroupHash => " s-g-hash",
                MulticastEcmpMode::SourceHash | MulticastEcmpMode::Disabled => "",
            };
            em.r(&format!("ip multicast{vt} multipath{suffix}"))?;
        }
        emit_cisco_vrf_pim_and_msdp(vrf_name, vrf, em, nxos_vrf_context)?;
        emit_cisco_vrf_mdt_if_named(vrf_name, vrf, em)?;
    }
    emit_cisco_interfaces_multicast(&mcast.interfaces, em)?;
    emit_cisco_igmp_snooping(&mcast.igmp_snooping_vlans, model, em, skip_model_vlan_snoop)?;
    emit_cisco_tail_blocks(mcast, model, em)
}

fn emit_cisco_vrf_mdt_if_named(
    vrf_name: &str,
    vrf: &VrfMulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if let Some(mvpn) = &vrf.mvpn {
        if vrf_name != DEFAULT_VRF {
            let vrf_node = em.r(&format!("vrf definition {vrf_name}"))?;
            emit_cisco_vrf_mdt(vrf_node, mvpn, em)?;
        }
    }
    Ok(())
}

fn emit_cisco_tail_blocks(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if let Some(mpls) = &mcast.mpls {
        emit_cisco_mpls_multicast(mpls, em)?;
    }
    if let Some(evpn) = &mcast.evpn {
        emit_evpn_multicast_block(evpn, em)?;
    }
    emit_cisco_bgp_multicast(mcast, model, em)
}

fn emit_cisco_interfaces_multicast(
    interfaces: &BTreeMap<String, InterfaceMulticastConfig>,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    for (iface_name, icfg) in interfaces {
        let n = em.r(&format!("interface {iface_name}"))?;
        if !(em.0.driver.platform == Platform::ArubaAoscx && icfg.pim_mode == Some(PimMode::Sparse))
        {
            em.c_opt(n, "ip pim ", icfg.pim_mode.map(cisco_pim_mode_str))?;
        }
        em.c_opt(n, "ipv6 pim ", icfg.pim_v6_mode.map(cisco_pim_mode_str))?;
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            em.c(n, &format!("ip pim dr-priority {}", icfg.dr_priority))?;
        }
        if icfg.hello_interval_secs != DEFAULT_PIM_HELLO_INTERVAL_SECS {
            em.c(
                n,
                &format!("ip pim query-interval {}", icfg.hello_interval_secs),
            )?;
        }
        em.c_if(n, icfg.bfd_enabled, "ip pim bfd")?;
        em.c_opt(
            n,
            "ip pim authentication-key ",
            icfg.pim_auth_key.as_ref().map(SecretValue::reveal),
        )?;
        em.c_opt(n, "ip multicast boundary ", icfg.boundary_acl.as_deref())?;
        if icfg.ttl_threshold != DEFAULT_MULTICAST_TTL_THRESHOLD {
            em.c(
                n,
                &format!("ip multicast ttl-threshold {}", icfg.ttl_threshold),
            )?;
        }
        em.c_opt(n, "ip igmp version ", icfg.igmp_version)?;
        em.c_opt(n, "ipv6 mld version ", icfg.mld_version)?;
        for (joins, v4_cmd, v6_cmd) in [
            (
                &icfg.static_joins,
                "ip igmp static-group",
                "ipv6 mld static-group",
            ),
            (
                &icfg.igmp_join_groups,
                "ip igmp join-group",
                "ipv6 mld join-group",
            ),
        ] {
            for join in joins {
                let cmd = if join.group.is_ipv6() { v6_cmd } else { v4_cmd };
                em.c(n, &format_join_line(cmd, join))?;
            }
        }
        for ssm_map in &icfg.ssm_maps {
            em.c(
                n,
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
    vlans: &BTreeMap<u16, IgmpSnoopingVlanConfig>,
    model: &NeutralConfig,
    em: &mut Em<'_>,
    skip_model_vlan_snoop: bool,
) -> Result<(), RenderError> {
    for (vlan_id, snoop) in vlans {
        let mut emitted_any = false;
        let pfx = format!("ip igmp snooping vlan {vlan_id}");
        if !snoop.enabled {
            em.r(&format!("no {pfx}"))?;
            emitted_any = true;
        }
        if snoop.querier_enabled {
            let mut line = format!("{pfx} querier");
            push_opt(&mut line, "address ", snoop.querier_ip);
            em.r(&line)?;
            emitted_any = true;
        }
        if snoop.immediate_leave {
            em.r(&format!("{pfx} immediate-leave"))?;
            emitted_any = true;
        }
        if !snoop.flood_unknown_multicast {
            em.r(&format!("no {pfx} flood-unknown"))?;
            emitted_any = true;
        }
        for mrouter in &snoop.static_mrouter_ifaces {
            em.r(&format!("{pfx} mrouter interface {mrouter}"))?;
            emitted_any = true;
        }
        for (grp, ports) in &snoop.static_member_ports {
            for port in ports {
                em.r(&format!("{pfx} static {grp} interface {port}"))?;
                emitted_any = true;
            }
        }
        let already_in_vlan_stanza =
            skip_model_vlan_snoop && model.vlans().is_some_and(|m| m.contains_key(vlan_id));
        em.r_if(
            !emitted_any && snoop.enabled && !already_in_vlan_stanza,
            &pfx,
        )?;
    }
    Ok(())
}

fn emit_cisco_mpls_multicast(
    mpls: &MplsMulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    em.r_if(mpls.mldp_enabled, "mpls mldp")?;
    em.r_if(mpls.mldp_in_band, "mpls mldp in-band")?;
    em.r_if(mpls.mldp_recursive_fec, "mpls mldp recursive-fec")?;
    em.r_if(mpls.mldp_mofrr, "mpls mldp mofrr")?;
    for tun in &mpls.rsvp_p2mp_tunnels {
        let mut line = format!(
            "mpls traffic-eng p2mp-tunnel {} id {} metric {}",
            tun.name,
            tun.tunnel_id,
            te_metric_type_str(tun.metric_type)
        );
        push_opt(&mut line, "source ", tun.source);
        if !tun.leaves.is_empty() {
            let csv: Vec<String> = tun.leaves.iter().map(ToString::to_string).collect();
            let _ = write!(line, " leaves {}", csv.join(","));
        }
        push_opt(
            &mut line,
            "affinity-include ",
            (tun.affinity_include != 0).then_some(tun.affinity_include),
        );
        push_opt(
            &mut line,
            "affinity-exclude ",
            (tun.affinity_exclude != 0).then_some(tun.affinity_exclude),
        );
        push_opt(&mut line, "bandwidth ", tun.bandwidth_kbps);
        push_flag(&mut line, tun.fast_reroute_link_node, " fast-reroute");
        em.r(&line)?;
    }
    for pol in &mpls.sr_p2mp_policies {
        let mut hdr = format!(
            "segment-routing traffic-eng p2mp-policy {} root {}",
            pol.tree_id, pol.root
        );
        if !pol.leaves.is_empty() {
            let csv: Vec<String> = pol.leaves.iter().map(ToString::to_string).collect();
            let _ = write!(hdr, " leaves {}", csv.join(","));
        }
        let pol_node = em.r(&hdr)?;
        for (node_name, seg) in &pol.replication_segments {
            let mut nline = format!("node {node_name}");
            push_opt(&mut nline, "in-label ", seg.incoming_label);
            push_opt(&mut nline, "in-sid ", seg.incoming_srv6_sid);
            push_flag(&mut nline, seg.is_leaf, " leaf");
            let seg_node = em.c(pol_node, &nline)?;
            for br in &seg.downstream_branches {
                let mut bline = format!("branch {}", br.next_hop);
                push_opt(&mut bline, "iface ", br.out_iface.as_deref());
                push_opt(&mut bline, "out-label ", br.out_label);
                push_opt(&mut bline, "out-sid ", br.out_srv6_sid);
                em.c(seg_node, &bline)?;
            }
        }
    }
    if !mpls.bier_domains.is_empty() {
        emit_bier_block(&mpls.bier_domains, em)?;
    }
    Ok(())
}

fn emit_bier_block(
    domains: &BTreeMap<u8, BierSubDomainConfig>,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    let bier_node = em.r("bier")?;
    for (sd_id, sd) in domains {
        let sd_node = em.c(bier_node, &format!("sub-domain {sd_id}"))?;
        em.c(sd_node, &format!("bfr-id {}", sd.bfr_id))?;
        em.c(sd_node, &format!("bfr-prefix {}", sd.bfr_prefix))?;
        em.c(sd_node, &format!("bit-string-length {}", sd.bsl.bits()))?;
        match sd.encap {
            BierEncap::Mpls { label_block } => {
                em.c(
                    sd_node,
                    &format!(
                        "encapsulation mpls {} {}",
                        label_block.start, label_block.end
                    ),
                )?;
            }
            BierEncap::Ipv6 => {
                em.c(sd_node, "encapsulation ipv6")?;
            }
        }
        if sd.underlay_igp != BierUnderlay::Isis {
            em.c(
                sd_node,
                &format!("underlay {}", bier_underlay_str(sd.underlay_igp)),
            )?;
        }
    }
    Ok(())
}

fn emit_evpn_multicast_block(
    evpn: &EvpnMulticastConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if evpn.is_empty() {
        return Ok(());
    }
    let n = em.r("evpn")?;
    if evpn.igmp_snooping_proxy && evpn.smet_enabled {
        em.c(n, "igmp-snooping proxy smet")?;
    } else {
        em.c_if(n, evpn.igmp_snooping_proxy, "igmp-snooping proxy")?;
        em.c_if(n, evpn.smet_enabled, "smet")?;
    }
    em.c_if(n, evpn.mld_snooping_proxy, "mld-snooping proxy")?;
    if evpn.oism_enabled {
        let mut line = "oism".to_string();
        push_opt(&mut line, "sbd-vni ", evpn.sbd_vni);
        em.c(n, &line)?;
    }
    if let Some(ut) = &evpn.underlay_tunnel {
        em.c(
            n,
            &format!("underlay-tunnel {}", format_pmsi_spec_tokens(ut, false)),
        )?;
    }
    Ok(())
}

fn emit_cisco_vrf_pim_and_msdp(
    vrf_name: &str,
    vrf: &VrfMulticastConfig,
    em: &mut Em<'_>,
    nxos_vrf_context: bool,
) -> Result<(), RenderError> {
    let vt = vrf_tok(vrf_name);
    if vrf.ssm_enabled {
        if nxos_vrf_context && vrf_name != DEFAULT_VRF {
            let vrf_node = em.r(&format!("vrf context {vrf_name}"))?;
            if let Some(acl) = &vrf.ssm_policy_acl {
                em.c(vrf_node, &format!("ip pim ssm range {acl}"))?;
            } else if vrf.ssm_ranges_v4.is_empty() && vrf.ssm_ranges_v6.is_empty() {
                em.c(vrf_node, "ip pim ssm default")?;
            }
            for p4 in &vrf.ssm_ranges_v4 {
                em.c(vrf_node, &format!("ip pim ssm range {p4}"))?;
            }
            for p6 in &vrf.ssm_ranges_v6 {
                em.c(vrf_node, &format!("ipv6 pim ssm range {p6}"))?;
            }
        } else {
            if let Some(acl) = &vrf.ssm_policy_acl {
                em.r(&format!("ip pim{vt} ssm range {acl}"))?;
            } else if vrf.ssm_ranges_v4.is_empty() && vrf.ssm_ranges_v6.is_empty() {
                em.r(&format!("ip pim{vt} ssm default"))?;
            }
            for p4 in &vrf.ssm_ranges_v4 {
                em.r(&format!("ip pim{vt} ssm range-prefix {p4}"))?;
            }
            for p6 in &vrf.ssm_ranges_v6 {
                em.r(&format!("ipv6 pim{vt} ssm range-prefix {p6}"))?;
            }
        }
    }
    match &vrf.spt_switchover {
        SptThreshold::Immediate => {}
        SptThreshold::Infinity => {
            em.r(&format!("ip pim{vt} spt-threshold infinity"))?;
        }
        SptThreshold::InfinityAcl(acl) => {
            em.r(&format!(
                "ip pim{vt} spt-threshold infinity group-list {acl}"
            ))?;
        }
        SptThreshold::RateKbps(kbps) => {
            em.r(&format!("ip pim{vt} spt-threshold {kbps}"))?;
        }
    }
    for rp in &vrf.rp_config.static_rps {
        let proto = if rp.rp_addr.is_ipv6() { "ipv6" } else { "ip" };
        let line = format_static_rp_line(
            &format!("{proto} pim{vt} rp-address "),
            rp,
            "",
            "group-prefix ",
            " bidir",
            " override",
        );
        em.r(&line)?;
    }
    if let Some(bsr) = &vrf.rp_config.bsr_candidate {
        let mut line = format!(
            "ip pim{vt} bsr-candidate {} {} {}",
            bsr.source_iface, bsr.hash_mask_len, bsr.priority
        );
        push_opt(&mut line, "scope-prefix ", bsr.scope_prefix);
        em.r(&line)?;
    }
    for cand in &vrf.rp_config.rp_candidates {
        emit_cisco_rp_candidate(em, &vt, "rp-candidate", cand)?;
    }
    for cand in &vrf.rp_config.auto_rp_candidates {
        emit_cisco_rp_candidate(em, &vt, "send-rp-announce", cand)?;
    }
    em.r_opt(
        &format!("ip pim{vt} send-rp-discovery "),
        vrf.rp_config.auto_rp_mapping_agent.as_deref(),
    )?;
    em.r_if(
        vrf.rp_config.auto_rp_listener,
        &format!("ip pim{vt} autorp listener"),
    )?;
    em.r_if(
        vrf.rp_config.embedded_rp_v6,
        &format!("ipv6 pim{vt} embedded-rp"),
    )?;
    for (rp_ip, peers) in &vrf.rp_config.anycast_rp_peers {
        for peer_ip in peers {
            em.r(&format!("ip pim{vt} anycast-rp {rp_ip} {peer_ip}"))?;
        }
    }
    for mr in &vrf.static_mroutes {
        let proto = match mr.source_prefix {
            IpPrefix::V4(_) => "ip",
            IpPrefix::V6(_) => "ipv6",
        };
        let mut line = format!("{proto} mroute{vt} {}", mr.source_prefix);
        push_opt(&mut line, "", mr.rpf_neighbor);
        push_opt(&mut line, "", mr.rpf_iface.as_deref());
        push_opt(
            &mut line,
            "",
            (mr.admin_distance > 0).then_some(mr.admin_distance),
        );
        em.r(&line)?;
    }
    if let Some(msdp) = &vrf.msdp {
        em.r_opt(
            &format!("ip msdp{vt} originator-id "),
            msdp.originator_id.as_deref(),
        )?;
        for peer in &msdp.peers {
            let mut line = format!("ip msdp{vt} peer {}", peer.peer_ip);
            push_opt(&mut line, "connect-source ", peer.connect_source.as_deref());
            em.r(&line)?;
            if let Some(mg) = &peer.mesh_group {
                em.r(&format!("ip msdp{vt} mesh-group {mg} {}", peer.peer_ip))?;
            }
            if let Some(acl) = &peer.sa_filter_in {
                em.r(&format!(
                    "ip msdp{vt} sa-filter in {} list {acl}",
                    peer.peer_ip
                ))?;
            }
            if let Some(acl) = &peer.sa_filter_out {
                em.r(&format!(
                    "ip msdp{vt} sa-filter out {} list {acl}",
                    peer.peer_ip
                ))?;
            }
            em.r_if(
                peer.default_peer,
                &format!("ip msdp{vt} default-peer {}", peer.peer_ip),
            )?;
            if let Some(pwd) = &peer.password {
                em.r(&format!(
                    "ip msdp{vt} password peer {} {}",
                    peer.peer_ip,
                    pwd.reveal()
                ))?;
            }
        }
    }
    Ok(())
}

fn emit_cisco_vrf_mdt(
    vrf_node: NodeId,
    mvpn: &MvpnVrfConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if let Some(tunnel) = &mvpn.default_mdt_or_ipmsi {
        em.c(
            vrf_node,
            &format!("mdt default {}", format_pmsi_spec_tokens(tunnel, false)),
        )?;
    }
    match mvpn.mode {
        MvpnSignalingMode::BgpNgMvpnRfc6514 => {
            em.c(vrf_node, "mdt overlay use-bgp")?;
        }
        MvpnSignalingMode::BgpNgMvpnSptOnly => {
            em.c(vrf_node, "mdt overlay use-bgp spt-only")?;
        }
        MvpnSignalingMode::DraftRosenGre => {}
    }
    if mvpn.umh_selection != UmhSelection::HighestPeIp {
        em.c(
            vrf_node,
            &format!("mdt umh-selection {}", umh_mode_str(mvpn.umh_selection)),
        )?;
    }
    em.c_if(
        vrf_node,
        mvpn.auto_discovery_only,
        "mdt auto-discovery-only",
    )?;
    em.c_opt(
        vrf_node,
        "mdt vrf-route-import ",
        mvpn.vrf_import_rt_override.as_deref(),
    )?;
    for spmsi in &mvpn.data_mdt_or_spmsi {
        let mut line = format!("mdt data {}", format_pmsi_spec_tokens(&spmsi.tunnel, true));
        push_opt(&mut line, "source-prefix ", spmsi.c_source_prefix);
        push_opt(&mut line, "group-prefix ", spmsi.c_group_prefix);
        push_opt(&mut line, "threshold ", spmsi.threshold_kbps);
        push_opt(&mut line, "list ", spmsi.acl_match.as_deref());
        push_opt(&mut line, "max-tunnels ", spmsi.max_tunnels);
        let default_name = spmsi.acl_match.as_deref().unwrap_or("data-mdt");
        if spmsi.name != default_name {
            let _ = write!(line, " name {}", spmsi.name);
        }
        em.c(vrf_node, &line)?;
    }
    Ok(())
}

fn emit_cisco_bgp_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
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
    let bgp_node = em.r(&format!("router bgp {asn}"))?;
    if let Some(mbgp) = &mcast.mbgp {
        for (is_v6, af_hdr) in [
            (false, "address-family ipv4 multicast"),
            (true, "address-family ipv6 multicast"),
        ] {
            let has_nets = if is_v6 {
                !mbgp.networks_v6.is_empty()
            } else {
                !mbgp.networks_v4.is_empty()
            };
            let has_nbrs = mbgp
                .neighbors
                .iter()
                .any(|n| if is_v6 { n.activate_v6 } else { n.activate_v4 });
            if !has_nets && !has_nbrs {
                continue;
            }
            let af = em.c(bgp_node, af_hdr)?;
            if is_v6 {
                for net in &mbgp.networks_v6 {
                    em.c(af, &format!("network {net}"))?;
                }
            } else {
                for net in &mbgp.networks_v4 {
                    em.c(af, &format!("network {net}"))?;
                }
            }
            for nbr in mbgp
                .neighbors
                .iter()
                .filter(|n| if is_v6 { n.activate_v6 } else { n.activate_v4 })
            {
                let ip = nbr.peer_ip;
                em.c_opt(af, &format!("neighbor {ip} remote-as "), nbr.remote_as)?;
                em.c_opt(
                    af,
                    &format!("neighbor {ip} password "),
                    nbr.password.as_ref().map(SecretValue::reveal),
                )?;
                em.c(af, &format!("neighbor {ip} activate"))?;
                if let Some(pol) = &nbr.import_policy {
                    em.c(af, &format!("neighbor {ip} route-map {pol} in"))?;
                }
                if let Some(pol) = &nbr.export_policy {
                    em.c(af, &format!("neighbor {ip} route-map {pol} out"))?;
                }
            }
        }
    }
    if let Some(mvpn) = &mcast.mvpn_bgp {
        for (is_v6, af_hdr) in [
            (false, "address-family ipv4 mvpn"),
            (true, "address-family ipv6 mvpn"),
        ] {
            let emit_retain = !is_v6 && mvpn.retain_route_target_all;
            let has_nbrs = mvpn
                .neighbors
                .iter()
                .any(|n| if is_v6 { n.activate_v6 } else { n.activate_v4 });
            if !emit_retain && !has_nbrs {
                continue;
            }
            let af = em.c(bgp_node, af_hdr)?;
            em.c_if(af, emit_retain, "retain route-target all")?;
            for nbr in mvpn
                .neighbors
                .iter()
                .filter(|n| if is_v6 { n.activate_v6 } else { n.activate_v4 })
            {
                let ip = nbr.peer_ip;
                em.c(af, &format!("neighbor {ip} activate"))?;
                em.c_if(
                    af,
                    nbr.route_reflector_client,
                    &format!("neighbor {ip} route-reflector-client"),
                )?;
                if let Some(pol) = &nbr.import_policy {
                    em.c(af, &format!("neighbor {ip} route-map {pol} in"))?;
                }
                if let Some(pol) = &nbr.export_policy {
                    em.c(af, &format!("neighbor {ip} route-map {pol} out"))?;
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cisco IOS-XR
// ---------------------------------------------------------------------------

fn lower_xr_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    walk_children(tree, tree.root, |nid, toks| match toks {
        ["multicast-routing"] => lower_xr_multicast_routing_block(tree, nid, model, consumed),
        ["router", "pim"] => lower_xr_router_pim_block(tree, nid, model, consumed),
        ["router", "igmp"] => lower_xr_router_igmp_or_mld_block(tree, nid, false, model, consumed),
        ["router", "mld"] => lower_xr_router_igmp_or_mld_block(tree, nid, true, model, consumed),
        ["router", "msdp"] => {
            lower_xr_msdp_vrf_children(tree, nid, DEFAULT_VRF, model, consumed);
            consumed.mark(nid);
        }
        ["mpls", "ldp"] => walk_children(tree, nid, |cid, ctoks| {
            if ctoks.first() == Some(&"mldp") {
                let mpls = model.multicast_mut().mpls_mut();
                mpls.mldp_enabled = true;
                walk_children(tree, cid, |gcid, gt| {
                    if has_kw(gt, "mofrr") {
                        mpls.mldp_mofrr = true;
                        consumed.mark(gcid);
                    } else if has_kw(gt, "recursive-forwarding") {
                        mpls.mldp_recursive_fec = true;
                        consumed.mark(gcid);
                    } else if has_kw(gt, "in-band-signaling") {
                        mpls.mldp_in_band = true;
                        consumed.mark(gcid);
                    }
                });
                consumed.mark(cid);
            }
        }),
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
        ["bier"] => lower_xr_bier_block(tree, nid, model, consumed),
        ["evpn"] => lower_evpn_multicast_block(tree, nid, model, consumed),
        ["router", "bgp", _asn] => lower_cisco_bgp_multicast(tree, nid, model, consumed),
        _ => {}
    });
}

fn lower_xr_vrf_af_blocks(
    tree: &Tree,
    blk_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut on_af: impl FnMut(NodeId, &str, bool, &mut ConsumedNodes),
) {
    let mut all_ok = true;
    walk_children(tree, blk_id, |cid, toks| match toks {
        ["address-family", af @ ("ipv4" | "ipv6")] => {
            on_af(cid, DEFAULT_VRF, *af == "ipv6", consumed);
            consumed.mark(cid);
        }
        ["vrf", vrf_name] => {
            walk_children(tree, cid, |gcid, gt| {
                if let ["address-family", af @ ("ipv4" | "ipv6")] = gt {
                    on_af(gcid, vrf_name, *af == "ipv6", consumed);
                    consumed.mark(gcid);
                }
            });
            consumed.mark(cid);
        }
        _ => all_ok = false,
    });
    if all_ok {
        consumed.mark(blk_id);
    }
}

fn lower_xr_multicast_routing_block(
    tree: &Tree,
    mr_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_xr_vrf_af_blocks(tree, mr_id, consumed, |af_id, vrf_name, is_v6, consumed| {
        let vrf = model.multicast_mut().vrf_mut(vrf_name);
        if is_v6 {
            vrf.ipv6_enabled = true;
        } else {
            vrf.enabled = true;
        }
        if vrf_name == DEFAULT_VRF {
            walk_children(tree, af_id, |gcid, gt| {
                if gt == ["interface", "all", "enable"] {
                    consumed.mark(gcid);
                } else if gt.first() == Some(&"mdt") {
                    lower_cisco_vrf_mdt(tree, af_id, DEFAULT_VRF, model, consumed);
                    consumed.mark(gcid);
                }
            });
        } else {
            lower_cisco_vrf_mdt(tree, af_id, vrf_name, model, consumed);
        }
    });
}

fn lower_xr_router_pim_block(
    tree: &Tree,
    pim_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    lower_xr_vrf_af_blocks(
        tree,
        pim_id,
        consumed,
        |af_id, vrf_name, is_v6, consumed| {
            lower_xr_pim_af_children(tree, af_id, vrf_name, is_v6, model, consumed);
        },
    );
}

fn lower_xr_pim_af_children(
    tree: &Tree,
    af_id: NodeId,
    vrf_name: &str,
    is_v6: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, af_id, |cid, toks| match toks {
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
            model
                .multicast_mut()
                .vrf_mut(vrf_name)
                .rp_config
                .bsr_candidate = Some(BsrCandidate {
                source_iface: (*iface).to_string(),
                hash_mask_len: tail
                    .first()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4),
                priority: tail
                    .get(1)
                    .and_then(|t| t.parse().ok())
                    .unwrap_or(DEFAULT_BSR_PRIORITY),
                scope_prefix: None,
            });
            consumed.mark(cid);
        }
        ["bsr", "candidate-rp", iface, tail @ ..] => {
            model
                .multicast_mut()
                .vrf_mut(vrf_name)
                .rp_config
                .rp_candidates
                .push(RpCandidate {
                    source_iface: (*iface).to_string(),
                    group_acl: find_kw_value(tail, "group-list").map(str::to_string),
                    group_prefixes: Vec::new(),
                    priority: parse_kv(tail, "priority").unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY),
                    bidir: has_kw(tail, "bidir"),
                    holdtime_secs: None,
                });
            consumed.mark(cid);
        }
        ["interface", iface_name] => {
            let icfg = model.multicast_mut().interface_mut(iface_name);
            *(if is_v6 {
                &mut icfg.pim_v6_mode
            } else {
                &mut icfg.pim_mode
            }) = Some(PimMode::Sparse);
            walk_children(tree, cid, |gcid, gt| {
                let ok = match gt {
                    ["dr-priority", p_s] => set_parsed(&mut icfg.dr_priority, p_s),
                    ["hello-interval", s_s] => set_parsed(&mut icfg.hello_interval_secs, s_s),
                    ["bfd", "fast-detect"] => {
                        icfg.bfd_enabled = true;
                        true
                    }
                    ["enable" | "sparse-mode"] => true,
                    ["mode", m_s] => set_pim_mode(
                        if is_v6 {
                            &mut icfg.pim_v6_mode
                        } else {
                            &mut icfg.pim_mode
                        },
                        m_s,
                    ),
                    _ => false,
                };
                if ok {
                    consumed.mark(gcid);
                }
            });
            consumed.mark(cid);
        }
        _ => {}
    });
}

fn lower_xr_router_igmp_or_mld_block(
    tree: &Tree,
    blk_id: NodeId,
    is_mld: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, blk_id, |cid, toks| {
        if let ["interface", iface_name] = toks {
            walk_children(tree, cid, |gcid, gt| {
                let icfg = model.multicast_mut().interface_mut(iface_name);
                let ok = match gt {
                    ["version", v_s] => set_parsed_opt(
                        if is_mld {
                            &mut icfg.mld_version
                        } else {
                            &mut icfg.igmp_version
                        },
                        v_s,
                    ),
                    ["static-group", grp_s, tail @ ..] => {
                        push_join(&mut icfg.static_joins, grp_s, tail)
                    }
                    ["join-group", grp_s, tail @ ..] => {
                        push_join(&mut icfg.igmp_join_groups, grp_s, tail)
                    }
                    _ => false,
                };
                if ok {
                    consumed.mark(gcid);
                }
            });
            consumed.mark(cid);
        }
    });
    consumed.mark(blk_id);
}

fn lower_xr_msdp_vrf_children(
    tree: &Tree,
    parent_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, parent_id, |cid, toks| match toks {
        ["vrf", sub_vrf] => {
            lower_xr_msdp_vrf_children(tree, cid, sub_vrf, model, consumed);
            consumed.mark(cid);
        }
        ["originator-id", iface] => {
            msdp_mut(model, vrf_name).originator_id = Some((*iface).to_string());
            consumed.mark(cid);
        }
        ["default-peer", ip_s] => {
            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                ensure_msdp_peer(&mut msdp_mut(model, vrf_name).peers, peer_ip).default_peer = true;
                consumed.mark(cid);
            }
        }
        ["peer", ip_s] => {
            if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                let peer = ensure_msdp_peer(&mut msdp_mut(model, vrf_name).peers, peer_ip);
                walk_children(tree, cid, |gcid, gt| {
                    let ok = match gt {
                        ["connect-source", iface] => {
                            peer.connect_source = Some((*iface).to_string());
                            true
                        }
                        ["mesh-group", grp] => {
                            peer.mesh_group = Some((*grp).to_string());
                            true
                        }
                        ["sa-filter", "in", acl] => {
                            peer.sa_filter_in = Some((*acl).to_string());
                            true
                        }
                        ["sa-filter", "out", acl] => {
                            peer.sa_filter_out = Some((*acl).to_string());
                            true
                        }
                        ["password", ..] => gt.last().is_some_and(|sec| {
                            peer.password = Some(SecretValue::new(*sec));
                            true
                        }),
                        _ => false,
                    };
                    if ok {
                        consumed.mark(gcid);
                    }
                });
                consumed.mark(cid);
            }
        }
        _ => {}
    });
}

fn lower_xr_bier_block(
    tree: &Tree,
    bier_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, bier_id, |cid, toks| {
        if let ["sub-domain", sd_s] = toks {
            if let Ok(sub_domain_id) = sd_s.parse::<u8>() {
                let mut sd = BierSubDomainConfig {
                    sub_domain_id,
                    bfr_id: 0,
                    bfr_prefix: IpPrefix::V4(
                        Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 32).expect("valid"),
                    ),
                    bsl: BitStringLength::Bsl256,
                    encap: BierEncap::Mpls {
                        label_block: LabelBlock::new(16_000, 16_015),
                    },
                    underlay_igp: BierUnderlay::Isis,
                };
                walk_children(tree, cid, |gcid, gt| {
                    let ok = match gt {
                        ["bfr-id", id_s] => id_s.parse().is_ok_and(|v| {
                            sd.bfr_id = v;
                            true
                        }),
                        ["bfr-prefix", pfx_s] => parse_ip_prefix(pfx_s).is_some_and(|p| {
                            sd.bfr_prefix = p;
                            true
                        }),
                        ["bit-string-length", bits_s] => bits_s
                            .parse::<u16>()
                            .ok()
                            .and_then(BitStringLength::from_bits)
                            .is_some_and(|b| {
                                sd.bsl = b;
                                true
                            }),
                        ["encapsulation", "mpls", start_s, end_s] => {
                            if let (Ok(s), Ok(e)) = (start_s.parse(), end_s.parse()) {
                                sd.encap = BierEncap::Mpls {
                                    label_block: LabelBlock::new(s, e),
                                };
                                true
                            } else {
                                false
                            }
                        }
                        ["encapsulation", "ipv6"] => {
                            sd.encap = BierEncap::Ipv6;
                            true
                        }
                        ["underlay", u_s] => {
                            sd.underlay_igp = parse_bier_underlay(u_s);
                            true
                        }
                        _ => false,
                    };
                    if ok {
                        consumed.mark(gcid);
                    }
                });
                model
                    .multicast_mut()
                    .mpls_mut()
                    .bier_domains
                    .insert(sub_domain_id, sd);
                consumed.mark(cid);
            }
        }
    });
    consumed.mark(bier_id);
}

fn emit_xr_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if mcast
        .vrfs
        .values()
        .any(|v| v.enabled || v.ipv6_enabled || v.mvpn.is_some())
    {
        let mr_node = em.r("multicast-routing")?;
        for (vrf_name, vrf) in &mcast.vrfs {
            if !vrf.enabled && !vrf.ipv6_enabled && vrf.mvpn.is_none() {
                continue;
            }
            let parent = em.vrf_node(mr_node, vrf_name)?;
            if vrf.enabled || vrf.mvpn.is_some() {
                let af4 = em.c(parent, "address-family ipv4")?;
                if let Some(mvpn) = &vrf.mvpn {
                    emit_cisco_vrf_mdt(af4, mvpn, em)?;
                }
            }
            em.c_if(parent, vrf.ipv6_enabled, "address-family ipv6")?;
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
        let pim_node = em.r("router pim")?;
        let mut vrf_keys: BTreeSet<&str> = mcast.vrfs.keys().map(String::as_str).collect();
        if has_pim_ifaces {
            vrf_keys.insert(DEFAULT_VRF);
        }
        for vrf_name in vrf_keys {
            let vrf_opt = mcast.vrfs.get(vrf_name);
            let parent = em.vrf_node(pim_node, vrf_name)?;
            for is_v6 in [false, true] {
                let has_rp = vrf_opt.is_some_and(|v| {
                    v.rp_config
                        .static_rps
                        .iter()
                        .any(|r| r.rp_addr.is_ipv6() == is_v6)
                        || if is_v6 {
                            v.rp_config.embedded_rp_v6
                        } else {
                            v.rp_config.bsr_candidate.is_some()
                                || !v.rp_config.rp_candidates.is_empty()
                                || v.ssm_enabled
                                || v.ssm_policy_acl.is_some()
                        }
                });
                let has_if = vrf_name == DEFAULT_VRF
                    && mcast.interfaces.values().any(|i| {
                        if is_v6 {
                            i.pim_v6_mode.is_some()
                        } else {
                            i.pim_mode.is_some()
                        }
                    });
                if !has_rp && !has_if {
                    continue;
                }
                let af = em.c(
                    parent,
                    if is_v6 {
                        "address-family ipv6"
                    } else {
                        "address-family ipv4"
                    },
                )?;
                if let Some(vrf) = vrf_opt {
                    for rp in vrf
                        .rp_config
                        .static_rps
                        .iter()
                        .filter(|r| r.rp_addr.is_ipv6() == is_v6)
                    {
                        let mut line = format!("rp-address {}", rp.rp_addr);
                        push_opt(&mut line, "", rp.group_acl.as_deref());
                        push_flag(&mut line, rp.bidir, " bidir");
                        push_flag(&mut line, rp.override_dynamic, " override");
                        em.c(af, &line)?;
                    }
                    if is_v6 {
                        em.c_if(af, vrf.rp_config.embedded_rp_v6, "embedded-rp")?;
                    } else {
                        if let Some(acl) = &vrf.ssm_policy_acl {
                            em.c(af, &format!("ssm range {acl}"))?;
                        } else if vrf.ssm_enabled {
                            em.c(af, "ssm default")?;
                        }
                        if let Some(bsr) = &vrf.rp_config.bsr_candidate {
                            em.c(
                                af,
                                &format!(
                                    "bsr candidate-bsr {} {} {}",
                                    bsr.source_iface, bsr.hash_mask_len, bsr.priority
                                ),
                            )?;
                        }
                        for cand in &vrf.rp_config.rp_candidates {
                            let mut line = format!("bsr candidate-rp {}", cand.source_iface);
                            push_opt(&mut line, "group-list ", cand.group_acl.as_deref());
                            if cand.priority != DEFAULT_RP_CANDIDATE_PRIORITY {
                                let _ = write!(line, " priority {}", cand.priority);
                            }
                            push_flag(&mut line, cand.bidir, " bidir");
                            em.c(af, &line)?;
                        }
                    }
                }
                if vrf_name == DEFAULT_VRF {
                    for (iface_name, icfg) in &mcast.interfaces {
                        let mode_opt = if is_v6 {
                            icfg.pim_v6_mode
                        } else {
                            icfg.pim_mode
                        };
                        if let Some(mode) = mode_opt {
                            let in_node = em.c(af, &format!("interface {iface_name}"))?;
                            em.c(in_node, "enable")?;
                            if mode != PimMode::Sparse {
                                em.c(in_node, &format!("mode {}", cisco_pim_mode_str(mode)))?;
                            }
                            if !is_v6 {
                                if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                                    em.c(in_node, &format!("dr-priority {}", icfg.dr_priority))?;
                                }
                                if icfg.hello_interval_secs != DEFAULT_PIM_HELLO_INTERVAL_SECS {
                                    em.c(
                                        in_node,
                                        &format!("hello-interval {}", icfg.hello_interval_secs),
                                    )?;
                                }
                                em.c_if(in_node, icfg.bfd_enabled, "bfd fast-detect")?;
                            }
                        }
                    }
                }
            }
        }
    }

    emit_xr_igmp_or_mld(mcast, false, em)?;
    emit_xr_igmp_or_mld(mcast, true, em)?;

    if mcast
        .vrfs
        .values()
        .any(|v| v.msdp.as_ref().is_some_and(|m| !m.is_empty()))
    {
        let msdp_node = em.r("router msdp")?;
        for (vrf_name, vrf) in &mcast.vrfs {
            let Some(msdp) = vrf.msdp.as_ref().filter(|m| !m.is_empty()) else {
                continue;
            };
            let parent = em.vrf_node(msdp_node, vrf_name)?;
            em.c_opt(parent, "originator-id ", msdp.originator_id.as_deref())?;
            for peer in &msdp.peers {
                em.c_if(
                    parent,
                    peer.default_peer,
                    &format!("default-peer {}", peer.peer_ip),
                )?;
                let pnode = em.c(parent, &format!("peer {}", peer.peer_ip))?;
                em.c_opt(pnode, "connect-source ", peer.connect_source.as_deref())?;
                em.c_opt(pnode, "mesh-group ", peer.mesh_group.as_deref())?;
                em.c_opt(pnode, "sa-filter in ", peer.sa_filter_in.as_deref())?;
                em.c_opt(pnode, "sa-filter out ", peer.sa_filter_out.as_deref())?;
                em.c_opt(
                    pnode,
                    "password ",
                    peer.password.as_ref().map(SecretValue::reveal),
                )?;
            }
        }
    }

    if let Some(mpls) = &mcast.mpls {
        if mpls.mldp_enabled || mpls.mldp_mofrr || mpls.mldp_recursive_fec || mpls.mldp_in_band {
            let ldp_node = em.r("mpls ldp")?;
            let mldp_node = em.c(ldp_node, "mldp")?;
            em.c_if(mldp_node, mpls.mldp_in_band, "in-band-signaling")?;
            em.c_if(mldp_node, mpls.mldp_mofrr, "mofrr")?;
            em.c_if(mldp_node, mpls.mldp_recursive_fec, "recursive-forwarding")?;
        }
        let mut rest_mpls = mpls.clone();
        rest_mpls.mldp_enabled = false;
        rest_mpls.mldp_in_band = false;
        rest_mpls.mldp_recursive_fec = false;
        rest_mpls.mldp_mofrr = false;
        emit_cisco_mpls_multicast(&rest_mpls, em)?;
    }
    if let Some(evpn) = &mcast.evpn {
        emit_evpn_multicast_block(evpn, em)?;
    }
    emit_cisco_bgp_multicast(mcast, model, em)
}

fn emit_xr_igmp_or_mld(
    mcast: &MulticastConfig,
    is_mld: bool,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    let any_match = mcast.interfaces.values().any(|i| {
        (if is_mld {
            i.mld_version.is_some()
        } else {
            i.igmp_version.is_some()
        }) || i
            .static_joins
            .iter()
            .chain(&i.igmp_join_groups)
            .any(|j| j.group.is_ipv6() == is_mld)
    });
    if !any_match {
        return Ok(());
    }
    let blk_node = em.r(if is_mld { "router mld" } else { "router igmp" })?;
    for (iface_name, icfg) in &mcast.interfaces {
        let ver = if is_mld {
            icfg.mld_version
        } else {
            icfg.igmp_version
        };
        let sjoins: Vec<_> = icfg
            .static_joins
            .iter()
            .filter(|j| j.group.is_ipv6() == is_mld)
            .collect();
        let jjoins: Vec<_> = icfg
            .igmp_join_groups
            .iter()
            .filter(|j| j.group.is_ipv6() == is_mld)
            .collect();
        if ver.is_none() && sjoins.is_empty() && jjoins.is_empty() {
            continue;
        }
        let in_node = em.c(blk_node, &format!("interface {iface_name}"))?;
        em.c_opt(in_node, "version ", ver)?;
        for join in sjoins {
            em.c(in_node, &format_join_line("static-group", join))?;
        }
        for join in jjoins {
            em.c(in_node, &format_join_line("join-group", join))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Cisco NX-OS & Arista EOS
// ---------------------------------------------------------------------------

fn lower_nxos_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    lower_cisco_ios_multicast(tree, model, consumed);
    walk_children(tree, tree.root, |nid, toks| {
        if let ["vrf", "context", vrf_name] = toks {
            walk_children(tree, nid, |cid, ctoks| {
                let ok = match ctoks {
                    ["ip", "pim", "ssm", "range", arg] => {
                        let vrf = model.multicast_mut().vrf_mut(vrf_name);
                        vrf.ssm_enabled = true;
                        if let Ok(p4) = arg.parse::<Ipv4Prefix>() {
                            if !vrf.ssm_ranges_v4.contains(&p4) {
                                vrf.ssm_ranges_v4.push(p4);
                            }
                        } else {
                            vrf.ssm_policy_acl = Some((*arg).to_string());
                        }
                        true
                    }
                    ["ip", "pim", "ssm", "range", "route-map", rm] => {
                        let vrf = model.multicast_mut().vrf_mut(vrf_name);
                        vrf.ssm_enabled = true;
                        vrf.ssm_policy_acl = Some(format!("route-map {rm}"));
                        true
                    }
                    ["ipv6", "pim", "ssm", "range", arg] => {
                        let vrf = model.multicast_mut().vrf_mut(vrf_name);
                        vrf.ssm_enabled = true;
                        if let Ok(p6) = arg.parse::<Ipv6Prefix>() {
                            if !vrf.ssm_ranges_v6.contains(&p6) {
                                vrf.ssm_ranges_v6.push(p6);
                            }
                        } else {
                            vrf.ssm_policy_acl = Some((*arg).to_string());
                        }
                        true
                    }
                    ["ipv6", "pim", "ssm", "range", "route-map", rm] => {
                        let vrf = model.multicast_mut().vrf_mut(vrf_name);
                        vrf.ssm_enabled = true;
                        vrf.ssm_policy_acl = Some(format!("route-map {rm}"));
                        true
                    }
                    _ => false,
                };
                if ok {
                    consumed.mark(cid);
                }
            });
            return;
        }
        let ok = match toks {
            ["feature", "pim"] => {
                model.multicast_mut().default_vrf_mut().enabled = true;
                true
            }
            ["feature", "msdp"] => {
                let _ = msdp_mut(model, DEFAULT_VRF);
                true
            }
            ["feature", "ngmvpn"] => {
                mvpn_mut(model, DEFAULT_VRF).mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
                true
            }
            _ => false,
        };
        if ok {
            consumed.mark(nid);
        }
    });
}

fn emit_nxos_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    em.r_if(mcast.vrfs.values().any(|v| v.enabled), "feature pim")?;
    em.r_if(
        mcast
            .vrfs
            .values()
            .any(|v| v.msdp.as_ref().is_some_and(|m| !m.is_empty())),
        "feature msdp",
    )?;
    em.r_if(
        mcast.vrfs.values().any(|v| v.mvpn.is_some()),
        "feature ngmvpn",
    )?;
    emit_cisco_ios_multicast_inner(mcast, model, em, false, true)
}

fn lower_eos_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    lower_cisco_ios_multicast(tree, model, consumed);
    walk_children(tree, tree.root, |nid, toks| match toks {
        ["router", "multicast"] => {
            walk_children(tree, nid, |cid, ct| match ct {
                ["ipv4" | "routing" | "ipv6"] => {
                    let vrf = model.multicast_mut().default_vrf_mut();
                    if ct == ["ipv6"] {
                        vrf.ipv6_enabled = true;
                    } else {
                        vrf.enabled = true;
                    }
                    consumed.mark(cid);
                    walk_children(tree, cid, |gcid, gt| {
                        if gt == ["routing"] {
                            consumed.mark(gcid);
                        }
                    });
                }
                ["vrf", vrf_name] => {
                    consumed.mark(cid);
                    walk_children(tree, cid, |gcid, gt| {
                        if matches!(gt, ["ipv4" | "ipv6"]) {
                            let vrf = model.multicast_mut().vrf_mut(vrf_name);
                            if gt == ["ipv6"] {
                                vrf.ipv6_enabled = true;
                            } else {
                                vrf.enabled = true;
                            }
                            consumed.mark(gcid);
                            for gg in tree.arena[gcid].children.iter() {
                                consumed.mark(gg);
                            }
                        }
                    });
                }
                _ => {}
            });
            consumed.mark(nid);
        }
        ["router", "pim", "sparse-mode"] => {
            lower_eos_pim_children(tree, nid, DEFAULT_VRF, model, consumed);
            consumed.mark(nid);
        }
        ["interface", iface_name, ..] => walk_children(tree, nid, |cid, ct| {
            let ok = match ct {
                ["pim", "ipv4", "bfd"] => {
                    iface_mut(model, iface_name).bfd_enabled = true;
                    true
                }
                ["pim", "ipv4", mode_s] => parse_pim_mode(mode_s).is_some_and(|m| {
                    iface_mut(model, iface_name).pim_mode = Some(m);
                    true
                }),
                ["pim", "ipv6", mode_s] => parse_pim_mode(mode_s).is_some_and(|m| {
                    iface_mut(model, iface_name).pim_v6_mode = Some(m);
                    true
                }),
                ["pim", "ipv4", "dr-priority", p_s] => p_s.parse::<u32>().is_ok_and(|p| {
                    iface_mut(model, iface_name).dr_priority = p;
                    true
                }),
                _ => false,
            };
            if ok {
                consumed.mark(cid);
            }
        }),
        _ => {}
    });
}

fn lower_eos_pim_children(
    tree: &Tree,
    parent_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    walk_children(tree, parent_id, |cid, ct| match ct {
        ["vrf", sub_vrf] => {
            lower_eos_pim_children(tree, cid, sub_vrf, model, consumed);
            consumed.mark(cid);
        }
        ["ipv4" | "ipv6"] => {
            walk_children(tree, cid, |gcid, gt| {
                let ok = match gt {
                    ["rp", "address", ip_s, tail @ ..] => {
                        ip_s.parse::<IpAddr>().is_ok_and(|rp_addr| {
                            model
                                .multicast_mut()
                                .vrf_mut(vrf_name)
                                .rp_config
                                .static_rps
                                .push(StaticRpEntry {
                                    rp_addr,
                                    group_acl: find_kw_value(tail, "access-list")
                                        .map(str::to_string),
                                    group_prefixes: tail
                                        .iter()
                                        .filter_map(|t| parse_ip_prefix(t))
                                        .collect(),
                                    bidir: has_kw(tail, "bidir"),
                                    override_dynamic: has_kw(tail, "override"),
                                });
                            true
                        })
                    }
                    ["ssm", "range", "standard"] => {
                        model.multicast_mut().vrf_mut(vrf_name).ssm_enabled = true;
                        true
                    }
                    ["ssm", "range", acl] => {
                        let v = model.multicast_mut().vrf_mut(vrf_name);
                        v.ssm_enabled = true;
                        v.ssm_policy_acl = Some((*acl).to_string());
                        true
                    }
                    _ => false,
                };
                if ok {
                    consumed.mark(gcid);
                }
            });
            consumed.mark(cid);
        }
        _ => {}
    });
}

fn emit_eos_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if mcast.vrfs.values().any(|v| v.enabled || v.ipv6_enabled) {
        let rm = em.r("router multicast")?;
        for (vrf_name, vrf) in &mcast.vrfs {
            if !vrf.enabled && !vrf.ipv6_enabled {
                continue;
            }
            let parent = em.vrf_node(rm, vrf_name)?;
            if vrf.enabled {
                let ipv4 = em.c(parent, "ipv4")?;
                em.c(ipv4, "routing")?;
            }
            if vrf.ipv6_enabled {
                let ipv6 = em.c(parent, "ipv6")?;
                em.c(ipv6, "routing")?;
            }
        }
    }
    for (vrf_name, vrf) in &mcast.vrfs {
        let has_eos_rp = !vrf.rp_config.static_rps.is_empty()
            || (vrf.ssm_enabled && vrf.ssm_ranges_v4.is_empty() && vrf.ssm_ranges_v6.is_empty());
        if has_eos_rp {
            let rpim = em.r("router pim sparse-mode")?;
            let parent = em.vrf_node(rpim, vrf_name)?;
            for (is_v6, af_name) in [(false, "ipv4"), (true, "ipv6")] {
                let rps: Vec<_> = vrf
                    .rp_config
                    .static_rps
                    .iter()
                    .filter(|r| r.rp_addr.is_ipv6() == is_v6)
                    .collect();
                let emit_ssm = !is_v6 && vrf.ssm_enabled && vrf.ssm_ranges_v4.is_empty();
                if rps.is_empty() && (is_v6 || !vrf.ssm_enabled) {
                    continue;
                }
                let af = em.c(parent, af_name)?;
                for rp in rps {
                    let line = format_static_rp_line(
                        "rp address ",
                        rp,
                        "access-list ",
                        "",
                        " bidir",
                        " override",
                    );
                    em.c(af, &line)?;
                }
                if emit_ssm {
                    let rng = vrf.ssm_policy_acl.as_deref().unwrap_or("standard");
                    em.c(af, &format!("ssm range {rng}"))?;
                }
            }
        }
        let mut rem_vrf = vrf.clone();
        rem_vrf.enabled = false;
        rem_vrf.ipv6_enabled = false;
        rem_vrf.rp_config.static_rps.clear();
        if rem_vrf.ssm_ranges_v4.is_empty() && rem_vrf.ssm_ranges_v6.is_empty() {
            rem_vrf.ssm_enabled = false;
            rem_vrf.ssm_policy_acl = None;
        }
        emit_cisco_vrf_pim_and_msdp(vrf_name, &rem_vrf, em, false)?;
        emit_cisco_vrf_mdt_if_named(vrf_name, vrf, em)?;
    }
    for (iface_name, icfg) in &mcast.interfaces {
        let in_node = em.r(&format!("interface {iface_name}"))?;
        em.c_opt(in_node, "pim ipv4 ", icfg.pim_mode.map(cisco_pim_mode_str))?;
        em.c_opt(
            in_node,
            "pim ipv6 ",
            icfg.pim_v6_mode.map(cisco_pim_mode_str),
        )?;
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            em.c(
                in_node,
                &format!("pim ipv4 dr-priority {}", icfg.dr_priority),
            )?;
        }
        em.c_if(in_node, icfg.bfd_enabled, "pim ipv4 bfd")?;
        let mut rem_if = icfg.clone();
        rem_if.pim_mode = None;
        rem_if.pim_v6_mode = None;
        rem_if.dr_priority = DEFAULT_PIM_DR_PRIORITY;
        rem_if.bfd_enabled = false;
        if rem_if != InterfaceMulticastConfig::default() {
            let mut single = BTreeMap::new();
            single.insert(iface_name.clone(), rem_if);
            emit_cisco_interfaces_multicast(&single, em)?;
        }
    }
    emit_cisco_igmp_snooping(&mcast.igmp_snooping_vlans, model, em, false)?;
    emit_cisco_tail_blocks(mcast, model, em)
}

// ---------------------------------------------------------------------------
// Juniper Junos & Nokia SR Linux Shared IGMP/MLD Helper + Dialect Codecs
// ---------------------------------------------------------------------------

fn lower_set_igmp_mld_tail(
    icfg: &mut InterfaceMulticastConfig,
    is_mld: bool,
    tail: &[&str],
) -> bool {
    match tail {
        ["version", v_s] => v_s.parse::<u8>().is_ok_and(|v| {
            *(if is_mld {
                &mut icfg.mld_version
            } else {
                &mut icfg.igmp_version
            }) = Some(v);
            true
        }),
        ["static", "group", grp_s, gtail @ ..] | ["static-group", grp_s, gtail @ ..] => {
            parse_group_join(grp_s, gtail).is_some_and(|j| {
                icfg.static_joins.push(j);
                true
            })
        }
        _ => false,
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
        ] => ip_s.parse::<IpAddr>().is_ok_and(|rp_addr| {
            let vrf = model.multicast_mut().vrf_mut(vrf_name);
            if rp_addr.is_ipv6() {
                vrf.ipv6_enabled = true;
            } else {
                vrf.enabled = true;
            }
            let gps = find_kw_value(tail, "group-ranges")
                .and_then(parse_ip_prefix)
                .into_iter()
                .collect();
            push_static_rp_merged(
                vrf,
                rp_addr,
                gps,
                has_kw(tail, "bidirectional"),
                has_kw(tail, "override"),
            );
            true
        }),
        [
            "protocols",
            "pim",
            "rp",
            "bootstrap-priority",
            prio_s,
            "source-interface",
            iface,
        ] => prio_s.parse::<u8>().is_ok_and(|priority| {
            let vrf = model.multicast_mut().vrf_mut(vrf_name);
            vrf.enabled = true;
            vrf.rp_config.bsr_candidate = Some(BsrCandidate {
                source_iface: (*iface).to_string(),
                hash_mask_len: DEFAULT_BSR_HASH_MASK_LEN_V4,
                priority,
                scope_prefix: None,
            });
            true
        }),
        [
            "protocols",
            "pim",
            "rp",
            "local",
            "interface",
            iface,
            tail @ ..,
        ] => {
            let vrf = model.multicast_mut().vrf_mut(vrf_name);
            vrf.enabled = true;
            vrf.rp_config.rp_candidates.push(RpCandidate {
                source_iface: (*iface).to_string(),
                group_acl: None,
                group_prefixes: Vec::new(),
                priority: parse_kv(tail, "priority").unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY),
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
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    if let Ok(p) = p_s.parse() {
                        icfg.dr_priority = p;
                    }
                }
                ["bfd-liveness-detection", ..] => {
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    icfg.bfd_enabled = true;
                }
                _ => {
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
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
        ] => lower_set_igmp_mld_tail(
            model.multicast_mut().interface_mut(iface_name),
            *proto == "mld",
            tail,
        ),
        ["protocols", "msdp", tail @ ..] => {
            let msdp = msdp_mut(model, vrf_name);
            match tail {
                ["local-address", iface] => {
                    msdp.originator_id = Some((*iface).to_string());
                    true
                }
                ["peer", ip_s, ptail @ ..] => ip_s.parse::<IpAddr>().is_ok_and(|peer_ip| {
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
                }),
                _ => false,
            }
        }
        ["protocols", "mvpn", tail @ ..] => {
            let mvpn = mvpn_mut(model, vrf_name);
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
            let spec = match tail {
                ["ldp-p2mp", ..] => Some(PmsiTunnelSpec::MldpP2mp {
                    in_band_signaling: false,
                    recursive_fec: false,
                }),
                ["rsvp-te", "label-switched-path-template", tmpl] => {
                    Some(PmsiTunnelSpec::RsvpTeP2mp {
                        template_name: (*tmpl).to_string(),
                    })
                }
                ["ingress-replication", ..] => Some(PmsiTunnelSpec::IngressReplication {
                    label_mode: IrLabelMode::PerVrf,
                }),
                ["bier", "sub-domain", sd_s, btail @ ..] => {
                    sd_s.parse::<u8>().ok().map(|sub_domain_id| {
                        let bsl = parse_kv::<u16>(btail, "bsl")
                            .and_then(BitStringLength::from_bits)
                            .unwrap_or(BitStringLength::Bsl256);
                        PmsiTunnelSpec::Bier { sub_domain_id, bsl }
                    })
                }
                ["sr-p2mp", id_s] => id_s
                    .parse::<u32>()
                    .ok()
                    .map(|tree_id| PmsiTunnelSpec::SrTreeSid { tree_id }),
                _ => None,
            };
            spec.is_some_and(|s| {
                mvpn_mut(model, vrf_name).default_mdt_or_ipmsi = Some(s);
                true
            })
        }
        ["protocols", "evpn", tail @ ..]
            if has_kw(tail, "igmp-snooping") || has_kw(tail, "smet") || has_kw(tail, "oism") =>
        {
            let evpn = model.multicast_mut().evpn_mut();
            if has_kw(tail, "oism") {
                evpn.oism_enabled = true;
                evpn.sbd_vni = parse_kv(tail, "sbd-vni");
            } else {
                evpn.igmp_snooping_proxy = true;
                evpn.smet_enabled = true;
            }
            true
        }
        _ => false,
    }
}

fn emit_junos_multicast(mcast: &MulticastConfig, em: &mut Em<'_>) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let pfx = if vrf_name == DEFAULT_VRF {
            "set".to_string()
        } else {
            format!("set routing-instances {vrf_name}")
        };
        for rp in &vrf.rp_config.static_rps {
            let mut base = format!("{pfx} protocols pim rp static address {}", rp.rp_addr);
            push_flag(&mut base, rp.bidir, " bidirectional");
            push_flag(&mut base, rp.override_dynamic, " override");
            if rp.group_prefixes.is_empty() {
                em.r(&base)?;
            } else {
                for gp in &rp.group_prefixes {
                    em.r(&format!("{base} group-ranges {gp}"))?;
                }
            }
        }
        if let Some(bsr) = &vrf.rp_config.bsr_candidate {
            em.r(&format!(
                "{pfx} protocols pim rp bootstrap-priority {} source-interface {}",
                bsr.priority, bsr.source_iface
            ))?;
        }
        for cand in &vrf.rp_config.rp_candidates {
            let mut line = format!(
                "{pfx} protocols pim rp local interface {} priority {}",
                cand.source_iface, cand.priority
            );
            push_flag(&mut line, cand.bidir, " bidirectional");
            em.r(&line)?;
        }
        if let Some(msdp) = &vrf.msdp {
            em.r_opt(
                &format!("{pfx} protocols msdp local-address "),
                msdp.originator_id.as_deref(),
            )?;
            for peer in &msdp.peers {
                let mut pline = format!("{pfx} protocols msdp peer {}", peer.peer_ip);
                push_opt(&mut pline, "group ", peer.mesh_group.as_deref());
                push_flag(&mut pline, peer.default_peer, " default-peer");
                push_opt(
                    &mut pline,
                    "authentication-key ",
                    peer.password.as_ref().map(SecretValue::reveal),
                );
                em.r(&pline)?;
            }
        }
        if vrf_name != DEFAULT_VRF {
            if let Some(mvpn) = &vrf.mvpn {
                em.r(&format!(
                    "{pfx} protocols mvpn{}",
                    if mvpn.rpt_spt_mode {
                        ""
                    } else {
                        " mvpn-mode spt-only"
                    }
                ))?;
                em.r_if(
                    mvpn.umh_selection == UmhSelection::BgpSingleForwarder,
                    &format!("{pfx} protocols mvpn unicast-umh-election"),
                )?;
                if let Some(tunnel) = &mvpn.default_mdt_or_ipmsi {
                    let pt = match tunnel {
                        PmsiTunnelSpec::MldpP2mp { .. } => "ldp-p2mp".to_string(),
                        PmsiTunnelSpec::RsvpTeP2mp { template_name } => {
                            format!("rsvp-te label-switched-path-template {template_name}")
                        }
                        PmsiTunnelSpec::IngressReplication { .. } => {
                            "ingress-replication".to_string()
                        }
                        PmsiTunnelSpec::Bier { sub_domain_id, bsl } => {
                            if *bsl == BitStringLength::Bsl256 {
                                format!("bier sub-domain {sub_domain_id}")
                            } else {
                                format!("bier sub-domain {sub_domain_id} bsl {}", bsl.bits())
                            }
                        }
                        PmsiTunnelSpec::SrTreeSid { tree_id } => format!("sr-p2mp {tree_id}"),
                        _ => String::new(),
                    };
                    if !pt.is_empty() {
                        em.r(&format!("{pfx} provider-tunnel {pt}"))?;
                    }
                }
            }
        }
    }

    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            let p = format!("set protocols pim interface {iface_name}");
            em.r(&format!("{p} mode {}", cisco_pim_mode_str(mode)))?;
            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                em.r(&format!("{p} priority {}", icfg.dr_priority))?;
            }
            em.r_if(icfg.bfd_enabled, &format!("{p} bfd-liveness-detection"))?;
        }
        em.r_opt(
            &format!("set protocols pim interface {iface_name} family inet6 mode "),
            icfg.pim_v6_mode.map(cisco_pim_mode_str),
        )?;
        em.r_opt(
            &format!("set protocols igmp interface {iface_name} version "),
            icfg.igmp_version,
        )?;
        em.r_opt(
            &format!("set protocols mld interface {iface_name} version "),
            icfg.mld_version,
        )?;
        for join in &icfg.static_joins {
            let proto = if join.group.is_ipv6() { "mld" } else { "igmp" };
            em.r(&format_join_line(
                &format!("set protocols {proto} interface {iface_name} static group"),
                join,
            ))?;
        }
    }

    if let Some(evpn) = &mcast.evpn {
        em.r_if(
            evpn.smet_enabled || evpn.igmp_snooping_proxy,
            "set protocols evpn igmp-snooping proxy",
        )?;
        if evpn.oism_enabled {
            let mut line = "set protocols evpn oism".to_string();
            push_opt(&mut line, "sbd-vni ", evpn.sbd_vni);
            em.r(&line)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Nokia SR Linux (SRL — flat `set [/] network-instance ...` + block fallback)
// ---------------------------------------------------------------------------

fn lower_srl_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    walk_children(tree, tree.root, |nid, toks| {
        let rest = match toks {
            ["set", "/", tail @ ..] | ["set", tail @ ..] => tail,
            other => other,
        };
        if lower_srl_set_tokens(rest, model) {
            consumed.mark(nid);
        } else if let ["network-instance", vrf_name, ..] = toks {
            walk_children(tree, nid, |cid, ct| {
                if ct == ["protocols", "pim"] {
                    model.multicast_mut().vrf_mut(vrf_name).enabled = true;
                    consumed.mark(cid);
                }
            });
        }
    });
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
                    ip_s.parse::<IpAddr>().is_ok_and(|rp_addr| {
                        model
                            .multicast_mut()
                            .vrf_mut(vrf_name)
                            .rp_config
                            .static_rps
                            .push(StaticRpEntry {
                                rp_addr,
                                group_acl: None,
                                group_prefixes: rtail
                                    .iter()
                                    .filter_map(|s| parse_ip_prefix(s))
                                    .collect(),
                                bidir: has_kw(rtail, "bidir"),
                                override_dynamic: has_kw(rtail, "override"),
                            });
                        true
                    })
                }
                ["interface", iface_name, itail @ ..] => {
                    let icfg = model.multicast_mut().interface_mut(iface_name);
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    match itail {
                        ["mode", m_s] => {
                            if let Some(m) = parse_pim_mode(m_s) {
                                icfg.pim_mode = Some(m);
                            }
                        }
                        ["dr-priority", p_s] => {
                            if let Ok(p) = p_s.parse() {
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
        ] => lower_set_igmp_mld_tail(
            model.multicast_mut().interface_mut(iface_name),
            *proto == "mld",
            tail,
        ),
        [
            "network-instance",
            vrf_name,
            "protocols",
            "bgp-vpn",
            "mvpn",
            tail @ ..,
        ] => {
            let mvpn = mvpn_mut(model, vrf_name);
            let spt_only = has_kw(tail, "spt-only");
            mvpn.mode = if spt_only {
                MvpnSignalingMode::BgpNgMvpnSptOnly
            } else {
                MvpnSignalingMode::BgpNgMvpnRfc6514
            };
            if spt_only {
                mvpn.rpt_spt_mode = false;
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

fn emit_srl_multicast(mcast: &MulticastConfig, em: &mut Em<'_>) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let ni = format!("set network-instance {vrf_name} protocols");
        em.r_if(vrf.enabled, &format!("{ni} pim admin-state enable"))?;
        if vrf.ssm_enabled {
            let rng = vrf.ssm_policy_acl.as_deref().unwrap_or("default");
            em.r(&format!("{ni} pim ssm range {rng}"))?;
        }
        for rp in &vrf.rp_config.static_rps {
            let line = format_static_rp_line(
                &format!("{ni} pim rp static-rp "),
                rp,
                "",
                "",
                " bidir",
                " override",
            );
            em.r(&line)?;
        }
        if let Some(mvpn) = &vrf.mvpn {
            let mut line = format!("{ni} bgp-vpn mvpn");
            if let Some(spec) = &mvpn.default_mdt_or_ipmsi {
                let _ = write!(line, " {}", format_pmsi_spec_tokens(spec, false));
            }
            push_flag(&mut line, !mvpn.rpt_spt_mode, " spt-only");
            em.r(&line)?;
        }
    }
    let def_ni = "set network-instance default protocols";
    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            let p = format!("{def_ni} pim interface {iface_name}");
            em.r(&format!("{p} mode {}", cisco_pim_mode_str(mode)))?;
            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                em.r(&format!("{p} dr-priority {}", icfg.dr_priority))?;
            }
        }
        em.r_opt(
            &format!("{def_ni} igmp interface {iface_name} version "),
            icfg.igmp_version,
        )?;
        em.r_opt(
            &format!("{def_ni} mld interface {iface_name} version "),
            icfg.mld_version,
        )?;
        for join in &icfg.static_joins {
            let proto = if join.group.is_ipv6() { "mld" } else { "igmp" };
            em.r(&format_join_line(
                &format!("{def_ni} {proto} interface {iface_name} static-group"),
                join,
            ))?;
        }
    }
    if let Some(evpn) = &mcast.evpn {
        em.r_if(
            evpn.smet_enabled || evpn.igmp_snooping_proxy,
            &format!("{def_ni} bgp-evpn igmp-snooping-proxy"),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Aruba AOS-CX (`router pim [vrf <vrf>]` + interface `ip pim-sparse` + IOS fallback)
// ---------------------------------------------------------------------------

fn lower_aoscx_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    lower_cisco_ios_multicast(tree, model, consumed);
    walk_children(tree, tree.root, |nid, toks| match toks {
        ["router", "pim", tail @ ..] => {
            let vrf_name = find_kw_value(tail, "vrf").unwrap_or(DEFAULT_VRF);
            model.multicast_mut().vrf_mut(vrf_name).enabled = true;
            walk_children(tree, nid, |cid, ct| {
                let ok = match ct {
                    ["enable"] => true,
                    ["rp-address", ip_s, rtail @ ..] => {
                        ip_s.parse::<IpAddr>().is_ok_and(|rp_addr| {
                            model
                                .multicast_mut()
                                .vrf_mut(vrf_name)
                                .rp_config
                                .static_rps
                                .push(StaticRpEntry {
                                    rp_addr,
                                    group_acl: None,
                                    group_prefixes: rtail
                                        .iter()
                                        .filter_map(|s| parse_ip_prefix(s))
                                        .collect(),
                                    bidir: has_kw(rtail, "bidir"),
                                    override_dynamic: has_kw(rtail, "override"),
                                });
                            true
                        })
                    }
                    ["bsr-candidate", "source-ip-interface", iface, btail @ ..] => {
                        model
                            .multicast_mut()
                            .vrf_mut(vrf_name)
                            .rp_config
                            .bsr_candidate = Some(BsrCandidate {
                            source_iface: (*iface).to_string(),
                            hash_mask_len: parse_kv(btail, "hash-mask-length")
                                .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4),
                            priority: parse_kv(btail, "priority").unwrap_or(DEFAULT_BSR_PRIORITY),
                            scope_prefix: None,
                        });
                        true
                    }
                    ["rp-candidate", "source-ip-interface", iface, rtail @ ..] => {
                        model
                            .multicast_mut()
                            .vrf_mut(vrf_name)
                            .rp_config
                            .rp_candidates
                            .push(RpCandidate {
                                source_iface: (*iface).to_string(),
                                group_acl: None,
                                group_prefixes: find_kw_value(rtail, "group-prefix")
                                    .and_then(parse_ip_prefix)
                                    .into_iter()
                                    .collect(),
                                priority: parse_kv(rtail, "priority")
                                    .unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY),
                                bidir: false,
                                holdtime_secs: None,
                            });
                        true
                    }
                    ["ssm", "range", rng] => {
                        let v = model.multicast_mut().vrf_mut(vrf_name);
                        v.ssm_enabled = true;
                        if *rng != "default" {
                            v.ssm_policy_acl = Some((*rng).to_string());
                        }
                        true
                    }
                    _ => false,
                };
                if ok {
                    consumed.mark(cid);
                }
            });
            consumed.mark(nid);
        }
        ["interface", iface_name, ..] => walk_children(tree, nid, |cid, ct| {
            let ok = match ct {
                ["ip", "pim-sparse", "dr-priority", p_s] => p_s.parse::<u32>().is_ok_and(|p| {
                    let icfg = model.multicast_mut().interface_mut(iface_name);
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    icfg.dr_priority = p;
                    true
                }),
                ["ip", "pim-sparse", "hello-interval", s_s] => s_s.parse::<u16>().is_ok_and(|s| {
                    let icfg = model.multicast_mut().interface_mut(iface_name);
                    icfg.pim_mode.get_or_insert(PimMode::Sparse);
                    icfg.hello_interval_secs = s;
                    true
                }),
                _ => false,
            };
            if ok {
                consumed.mark(cid);
            }
        }),
        _ => {}
    });
}

// ---------------------------------------------------------------------------
// Huawei VRP & HP Comware5 (`multicast routing-enable`, `pim`, `msdp`, `igmp`)
// ---------------------------------------------------------------------------

fn lower_vrp_multicast(tree: &Tree, model: &mut NeutralConfig, consumed: &mut ConsumedNodes) {
    lower_cisco_ios_multicast(tree, model, consumed);
    walk_children(tree, tree.root, |nid, toks| match toks {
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
            walk_children(tree, nid, |cid, ct| {
                let ok = match ct {
                    ["static-rp", ip_s, rtail @ ..] => {
                        ip_s.parse::<IpAddr>().is_ok_and(|rp_addr| {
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
                                    override_dynamic: has_kw(rtail, "preferred"),
                                });
                            true
                        })
                    }
                    ["c-bsr", iface, btail @ ..] => {
                        model
                            .multicast_mut()
                            .vrf_mut(vrf_name)
                            .rp_config
                            .bsr_candidate = Some(BsrCandidate {
                            source_iface: (*iface).to_string(),
                            hash_mask_len: btail
                                .first()
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(DEFAULT_BSR_HASH_MASK_LEN_V4),
                            priority: btail
                                .get(1)
                                .and_then(|s| s.parse().ok())
                                .unwrap_or(DEFAULT_BSR_PRIORITY),
                            scope_prefix: None,
                        });
                        true
                    }
                    ["c-rp", iface, rtail @ ..] => {
                        model
                            .multicast_mut()
                            .vrf_mut(vrf_name)
                            .rp_config
                            .rp_candidates
                            .push(RpCandidate {
                                source_iface: (*iface).to_string(),
                                group_acl: find_kw_value(rtail, "group-policy").map(str::to_string),
                                group_prefixes: Vec::new(),
                                priority: parse_kv(rtail, "priority")
                                    .unwrap_or(DEFAULT_RP_CANDIDATE_PRIORITY),
                                bidir: false,
                                holdtime_secs: None,
                            });
                        true
                    }
                    ["ssm-policy", acl] => {
                        let v = model.multicast_mut().vrf_mut(vrf_name);
                        v.ssm_enabled = true;
                        if *acl != "default" {
                            v.ssm_policy_acl = Some((*acl).to_string());
                        }
                        true
                    }
                    _ => false,
                };
                if ok {
                    consumed.mark(cid);
                }
            });
            consumed.mark(nid);
        }
        ["msdp", tail @ ..] => {
            let vrf_name = find_kw_value(tail, "vpn-instance").unwrap_or(DEFAULT_VRF);
            let msdp = msdp_mut(model, vrf_name);
            walk_children(tree, nid, |cid, ct| {
                let ok = match ct {
                    ["originating-rp", iface] => {
                        msdp.originator_id = Some((*iface).to_string());
                        true
                    }
                    ["peer", ip_s, "connect-interface", iface] => {
                        with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                            p.connect_source = Some((*iface).to_string());
                        })
                    }
                    ["peer", ip_s, "mesh-group", mg] => {
                        with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                            p.mesh_group = Some((*mg).to_string());
                        })
                    }
                    ["peer", ip_s, "cipher", sec_s] => with_msdp_peer(&mut msdp.peers, ip_s, |p| {
                        p.password = Some(SecretValue::new(*sec_s));
                    }),
                    ["static-rpf-peer", ip_s] => {
                        with_msdp_peer(&mut msdp.peers, ip_s, |p| p.default_peer = true)
                    }
                    _ => false,
                };
                if ok {
                    consumed.mark(cid);
                }
            });
            consumed.mark(nid);
        }
        ["interface", iface_name, ..] => walk_children(tree, nid, |cid, ct| {
            let ok = match ct {
                ["pim", mode_s] => parse_pim_mode(mode_s).is_some_and(|m| {
                    iface_mut(model, iface_name).pim_mode = Some(m);
                    true
                }),
                ["pim", "ipv6", mode_s] => parse_pim_mode(mode_s).is_some_and(|m| {
                    iface_mut(model, iface_name).pim_v6_mode = Some(m);
                    true
                }),
                ["pim", "hello-option", "dr-priority", p_s] => p_s.parse().is_ok_and(|p| {
                    iface_mut(model, iface_name).dr_priority = p;
                    true
                }),
                ["igmp", "enable"] => {
                    iface_mut(model, iface_name).igmp_version.get_or_insert(2);
                    true
                }
                ["igmp", "version", v_s] => v_s.parse().is_ok_and(|v| {
                    iface_mut(model, iface_name).igmp_version = Some(v);
                    true
                }),
                ["igmp", "static-group", grp_s, gtail @ ..] => parse_group_join(grp_s, gtail)
                    .is_some_and(|j| {
                        iface_mut(model, iface_name).static_joins.push(j);
                        true
                    }),
                _ => false,
            };
            if ok {
                consumed.mark(cid);
            }
        }),
        _ => {}
    });
}

fn emit_vrp_multicast(
    mcast: &MulticastConfig,
    model: &NeutralConfig,
    em: &mut Em<'_>,
) -> Result<(), RenderError> {
    if let Some(def) = mcast.vrfs.get(DEFAULT_VRF) {
        em.r_if(def.enabled, "multicast routing-enable")?;
        em.r_if(def.ipv6_enabled, "multicast ipv6 routing-enable")?;
    }
    for (vrf_name, vrf) in &mcast.vrfs {
        let vpn_sfx = if vrf_name == DEFAULT_VRF {
            String::new()
        } else {
            format!(" vpn-instance {vrf_name}")
        };
        if !vrf.rp_config.static_rps.is_empty()
            || vrf.rp_config.bsr_candidate.is_some()
            || !vrf.rp_config.rp_candidates.is_empty()
            || vrf.ssm_enabled
            || (vrf_name != DEFAULT_VRF && vrf.enabled)
        {
            let pim_node = em.r(&format!("pim{vpn_sfx}"))?;
            for rp in &vrf.rp_config.static_rps {
                let mut line = format!("static-rp {}", rp.rp_addr);
                push_opt(&mut line, "", rp.group_acl.as_deref());
                push_flag(&mut line, rp.override_dynamic, " preferred");
                em.c(pim_node, &line)?;
            }
            if let Some(bsr) = &vrf.rp_config.bsr_candidate {
                em.c(
                    pim_node,
                    &format!(
                        "c-bsr {} {} {}",
                        bsr.source_iface, bsr.hash_mask_len, bsr.priority
                    ),
                )?;
            }
            for cand in &vrf.rp_config.rp_candidates {
                let mut line = format!("c-rp {} priority {}", cand.source_iface, cand.priority);
                push_opt(&mut line, "group-policy ", cand.group_acl.as_deref());
                em.c(pim_node, &line)?;
            }
            if vrf.ssm_enabled {
                let pol = vrf.ssm_policy_acl.as_deref().unwrap_or("default");
                em.c(pim_node, &format!("ssm-policy {pol}"))?;
            }
        }
        if let Some(msdp) = vrf.msdp.as_ref().filter(|m| !m.is_empty()) {
            let mnode = em.r(&format!("msdp{vpn_sfx}"))?;
            em.c_opt(mnode, "originating-rp ", msdp.originator_id.as_deref())?;
            for peer in &msdp.peers {
                let ip = peer.peer_ip;
                em.c_opt(
                    mnode,
                    &format!("peer {ip} connect-interface "),
                    peer.connect_source.as_deref(),
                )?;
                em.c_opt(
                    mnode,
                    &format!("peer {ip} mesh-group "),
                    peer.mesh_group.as_deref(),
                )?;
                em.c_opt(
                    mnode,
                    &format!("peer {ip} cipher "),
                    peer.password.as_ref().map(SecretValue::reveal),
                )?;
                em.c_if(mnode, peer.default_peer, &format!("static-rpf-peer {ip}"))?;
            }
        }
        emit_cisco_vrf_mdt_if_named(vrf_name, vrf, em)?;
    }
    for (iface_name, icfg) in &mcast.interfaces {
        let in_node = em.r(&format!("interface {iface_name}"))?;
        em.c_opt(in_node, "pim ", icfg.pim_mode.map(vrp_pim_mode_str))?;
        em.c_opt(in_node, "pim ipv6 ", icfg.pim_v6_mode.map(vrp_pim_mode_str))?;
        if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
            em.c(
                in_node,
                &format!("pim hello-option dr-priority {}", icfg.dr_priority),
            )?;
        }
        em.c_opt(in_node, "igmp version ", icfg.igmp_version)?;
        for join in &icfg.static_joins {
            em.c(in_node, &format_join_line("igmp static-group", join))?;
        }
    }
    emit_cisco_tail_blocks(mcast, model, em)
}

// ---------------------------------------------------------------------------
// VyOS (`set protocols pim / pim6 / igmp ...`)
// ---------------------------------------------------------------------------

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
                push_static_rp_merged(vrf, rp_addr, vec![gp], false, false);
                true
            } else {
                false
            }
        }
        ["protocols", proto @ ("pim" | "pim6"), "rp", "address", ip_s] => {
            ip_s.parse::<IpAddr>().is_ok_and(|rp_addr| {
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
                true
            })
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
            vrf.spt_switchover = find_kw_value(tail, "prefix-list")
                .map_or(SptThreshold::Infinity, |pl| {
                    SptThreshold::InfinityAcl(pl.to_string())
                });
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
            *(if is_v6 {
                &mut vrf.ipv6_enabled
            } else {
                &mut vrf.enabled
            }) = true;
            let icfg = model.multicast_mut().interface_mut(iface_name);
            (if is_v6 {
                &mut icfg.pim_v6_mode
            } else {
                &mut icfg.pim_mode
            })
            .get_or_insert(PimMode::Sparse);
            match tail {
                [] => true,
                ["passive"] => {
                    *(if is_v6 {
                        &mut icfg.pim_v6_mode
                    } else {
                        &mut icfg.pim_mode
                    }) = Some(PimMode::Passive);
                    true
                }
                ["dr-priority", p_s] => p_s.parse().is_ok_and(|p| {
                    icfg.dr_priority = p;
                    true
                }),
                ["hello", s_s] => s_s.parse().is_ok_and(|s| {
                    icfg.hello_interval_secs = s;
                    true
                }),
                ["bfd"] => {
                    icfg.bfd_enabled = true;
                    true
                }
                ["igmp", "version", v_s] => v_s.parse().is_ok_and(|v| {
                    icfg.igmp_version = Some(v);
                    true
                }),
                ["igmp" | "mld", "join", grp_s, gtail @ ..] => parse_group_join(grp_s, gtail)
                    .is_some_and(|j| {
                        icfg.static_joins.push(j);
                        true
                    }),
                _ => false,
            }
        }
        _ => false,
    }
}

fn emit_vyos_multicast(mcast: &MulticastConfig, em: &mut Em<'_>) -> Result<(), RenderError> {
    for (vrf_name, vrf) in &mcast.vrfs {
        let pfx = if vrf_name == DEFAULT_VRF {
            "set".to_string()
        } else {
            format!("set vrf name {vrf_name}")
        };
        for rp in &vrf.rp_config.static_rps {
            let proto = if rp.rp_addr.is_ipv6() { "pim6" } else { "pim" };
            let base = format!("{pfx} protocols {proto} rp address {}", rp.rp_addr);
            if rp.group_prefixes.is_empty() {
                em.r(&base)?;
            } else {
                for gp in &rp.group_prefixes {
                    em.r(&format!("{base} group {gp}"))?;
                }
            }
        }
        match &vrf.spt_switchover {
            SptThreshold::Infinity => {
                em.r(&format!(
                    "{pfx} protocols pim spt-switchover infinity-and-beyond"
                ))?;
            }
            SptThreshold::InfinityAcl(acl) => {
                em.r(&format!(
                    "{pfx} protocols pim spt-switchover infinity-and-beyond prefix-list {acl}"
                ))?;
            }
            _ => {}
        }
    }
    for (iface_name, icfg) in &mcast.interfaces {
        if let Some(mode) = icfg.pim_mode {
            let p = format!("set protocols pim interface {iface_name}");
            let sfx = if mode == PimMode::Passive {
                " passive"
            } else {
                ""
            };
            em.r(&format!("{p}{sfx}"))?;
            if icfg.dr_priority != DEFAULT_PIM_DR_PRIORITY {
                em.r(&format!("{p} dr-priority {}", icfg.dr_priority))?;
            }
            if icfg.hello_interval_secs != DEFAULT_PIM_HELLO_INTERVAL_SECS {
                em.r(&format!("{p} hello {}", icfg.hello_interval_secs))?;
            }
            em.r_if(icfg.bfd_enabled, &format!("{p} bfd"))?;
        }
        if let Some(mode) = icfg.pim_v6_mode {
            let sfx = if mode == PimMode::Passive {
                " passive"
            } else {
                ""
            };
            em.r(&format!("set protocols pim6 interface {iface_name}{sfx}"))?;
        }
        em.r_opt(
            &format!("set protocols pim interface {iface_name} igmp version "),
            icfg.igmp_version,
        )?;
        for join in &icfg.static_joins {
            let (p_cmd, m_cmd) = if join.group.is_ipv6() {
                ("pim6", "mld")
            } else {
                ("pim", "igmp")
            };
            em.r(&format_join_line(
                &format!("set protocols {p_cmd} interface {iface_name} {m_cmd} join"),
                join,
            ))?;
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
                    vrf.rp_config.static_rps.push(StaticRpEntry {
                        rp_addr,
                        group_acl: None,
                        group_prefixes: tail.iter().filter_map(|s| parse_ip_prefix(s)).collect(),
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
    finalize_multicast(model);
}

/// Parses FRR `pimd` / `bgpd` multicast lines directly into `model.multicast`.
pub fn lower_frr_multicast_lines(text: &str, model: &mut NeutralConfig) {
    let (mut cur_iface, mut in_mbgp_v4, mut in_mvpn_v4) = (None::<String>, false, false);
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            (cur_iface, in_mbgp_v4, in_mvpn_v4) = (None, false, false);
        }
        match toks.as_slice() {
            ["interface", name, ..] => cur_iface = Some((*name).to_string()),
            ["ip", "pim", "rp", ip_s, tail @ ..] if cur_iface.is_none() => {
                if let Ok(rp_addr) = ip_s.parse::<IpAddr>() {
                    let vrf = model.multicast_mut().default_vrf_mut();
                    vrf.enabled = true;
                    vrf.rp_config.static_rps.push(StaticRpEntry {
                        rp_addr,
                        group_acl: None,
                        group_prefixes: tail.iter().filter_map(|s| parse_ip_prefix(s)).collect(),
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
            ["ip" | "ipv6", "pim"] | ["ip" | "ipv6", "pim", "sm" | "ssm" | "passive"]
                if cur_iface.is_some() =>
            {
                if let Some(iface) = &cur_iface {
                    let is_v6 = toks[0] == "ipv6";
                    let m = toks
                        .get(2)
                        .and_then(|s| parse_pim_mode(s))
                        .unwrap_or(PimMode::Sparse);
                    if is_v6 {
                        model.multicast_mut().interface_mut(iface).pim_v6_mode = Some(m);
                        model.multicast_mut().default_vrf_mut().ipv6_enabled = true;
                    } else {
                        model.multicast_mut().interface_mut(iface).pim_mode = Some(m);
                        model.multicast_mut().default_vrf_mut().enabled = true;
                    }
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
            ["address-family", "ipv4", "multicast"] => (in_mbgp_v4, in_mvpn_v4) = (true, false),
            ["address-family", "ipv4", "mvpn"] => (in_mbgp_v4, in_mvpn_v4) = (false, true),
            ["address-family", "l2vpn", "evpn"] | ["exit-address-family"] => {
                (in_mbgp_v4, in_mvpn_v4) = (false, false);
            }
            ["neighbor", ip_s, "activate"] if in_mbgp_v4 || in_mvpn_v4 => {
                if let Ok(peer_ip) = ip_s.parse::<IpAddr>() {
                    if in_mbgp_v4 {
                        ensure_mbgp_nbr(
                            &mut model.multicast_mut().mbgp_mut().neighbors,
                            peer_ip,
                            false,
                        )
                        .activate_v4 = true;
                    } else {
                        ensure_mvpn_nbr(
                            &mut model.multicast_mut().mvpn_bgp_mut().neighbors,
                            peer_ip,
                            false,
                        )
                        .activate_v4 = true;
                    }
                }
            }
            _ => {}
        }
    }
    finalize_multicast(model);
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
            lines.push(format_static_rp_line("ip pim rp ", rp, "", "", "", ""));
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
                push_opt(&mut l, "connect-source ", peer.connect_source.as_deref());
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
            let mut l = format!(" ip igmp join {}", j.group);
            push_opt(&mut l, "", j.source);
            lines.push(l);
        }
    }
    lines.join("\n")
}

/// Parses Nokia SR-OS `pim` / `igmp` / `mvpn` / `mldp` / `p2mp` / `bier` lines into `model.multicast`.
pub fn lower_sros_multicast_lines(text: &str, model: &mut NeutralConfig) {
    let (mut in_pim, mut in_igmp, mut in_mvpn) = (false, false, false);
    let (mut cur_iface, mut cur_vrf) = (None::<String>, DEFAULT_VRF.to_string());
    for raw in text.lines() {
        let toks: Vec<&str> = raw
            .trim()
            .trim_end_matches('{')
            .split_whitespace()
            .collect();
        match toks.as_slice() {
            ["router"] | ["configure", "router"] => {
                (cur_vrf, in_pim, in_igmp, in_mvpn, cur_iface) =
                    (DEFAULT_VRF.to_string(), false, false, false, None);
            }
            ["vprn", id, tail @ ..] => {
                let explicit_name = find_kw_value(tail, "name").map(|s| s.trim_matches('"'));
                cur_vrf = explicit_name.map_or_else(
                    || {
                        if model.vrfs.contains_key(*id) {
                            (*id).to_string()
                        } else {
                            format!("vprn-{id}")
                        }
                    },
                    str::to_string,
                );
                (in_pim, in_igmp, in_mvpn, cur_iface) = (false, false, false, None);
            }
            ["pim"] => {
                (in_pim, in_igmp, in_mvpn) = (true, false, false);
                model.multicast_mut().vrf_mut(&cur_vrf).enabled = true;
            }
            ["igmp"] => (in_igmp, in_pim) = (true, false),
            ["mvpn"] => {
                (in_mvpn, in_pim, in_igmp) = (true, false, false);
                mvpn_mut(model, &cur_vrf).mode = MvpnSignalingMode::BgpNgMvpnRfc6514;
            }
            ["interface", if_raw, ..] if in_pim || in_igmp => {
                let ifn = if_raw.trim_matches('"').to_string();
                if in_pim {
                    model.multicast_mut().interface_mut(&ifn).pim_mode = Some(PimMode::Sparse);
                }
                cur_iface = Some(ifn);
            }
            ["priority", p_s] if in_pim && cur_iface.is_some() => {
                if let (Some(ifn), Ok(p)) = (&cur_iface, p_s.parse()) {
                    model.multicast_mut().interface_mut(ifn).dr_priority = p;
                }
            }
            ["version", v_s] if in_igmp && cur_iface.is_some() => {
                if let (Some(ifn), Ok(v)) = (&cur_iface, v_s.parse()) {
                    model.multicast_mut().interface_mut(ifn).igmp_version = Some(v);
                }
            }
            ["address", ip_s] if in_pim => {
                if let Ok(rp_addr) = ip_s.parse() {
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
                mvpn_mut(model, &cur_vrf).default_mdt_or_ipmsi = Some(PmsiTunnelSpec::MldpP2mp {
                    in_band_signaling: false,
                    recursive_fec: false,
                });
                model.multicast_mut().mpls_mut().mldp_enabled = true;
            }
            ["rsvp-p2mp", tmpl] | ["rsvp", "lsp-template", tmpl] if in_mvpn => {
                let name = tmpl.trim_matches('"').to_string();
                mvpn_mut(model, &cur_vrf).default_mdt_or_ipmsi = Some(PmsiTunnelSpec::RsvpTeP2mp {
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
                    mvpn_mut(model, &cur_vrf).umh_selection = um;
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
    finalize_multicast(model);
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
            group_prefixes: vec![IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(239, 1, 0, 0), 16).unwrap(),
            )],
            bidir: true,
            override_dynamic: true,
        });
        def.rp_config.bsr_candidate = Some(BsrCandidate {
            source_iface: "Loopback0".into(),
            hash_mask_len: 30,
            priority: 120,
            scope_prefix: Some(IpPrefix::V4(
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
                c_source_prefix: Some(IpPrefix::V4(
                    Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap(),
                )),
                c_group_prefix: Some(IpPrefix::V4(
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

        let mut tree_segs = BTreeMap::new();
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
                    bfr_prefix: IpPrefix::V4(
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
                import_policy: Some("IN_POL".into()),
                export_policy: Some("OUT_POL".into()),
                password: Some(SecretValue::new("bgp-mcast-pwd")),
            }],
        });
        mc.mvpn_bgp = Some(MvpnBgpConfig {
            neighbors: vec![MvpnBgpNeighbor {
                peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                activate_v4: true,
                activate_v6: false,
                route_reflector_client: true,
                import_policy: Some("MVPN_IN".into()),
                export_policy: None,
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
                group_prefixes: vec![IpPrefix::V4(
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
