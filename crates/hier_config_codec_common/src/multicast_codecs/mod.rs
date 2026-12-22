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
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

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

mod cisco_ios;
mod cisco_xr_nxos_eos;
mod other_platforms;

use cisco_ios::{emit_cisco_ios_multicast_inner, iface_mut, lower_cisco_ios_multicast};
use cisco_xr_nxos_eos::{
    emit_eos_multicast, emit_nxos_multicast, emit_xr_multicast, lower_eos_multicast,
    lower_nxos_multicast, lower_xr_multicast,
};
use other_platforms::{
    emit_fortios_multicast, emit_junos_multicast, emit_srl_multicast, emit_vrp_multicast,
    emit_vyos_multicast, lower_aoscx_multicast, lower_fortios_multicast, lower_junos_set_tokens,
    lower_srl_multicast, lower_vrp_multicast, lower_vyos_set_tokens,
};
pub use other_platforms::{
    emit_frr_multicast_lines, lower_frr_multicast_lines, lower_nclu_multicast_lines,
    lower_sros_multicast_lines,
};

// ---------------------------------------------------------------------------
// Shared Emitter, Tree Traversal, and Token/Parsing Primitives
// ---------------------------------------------------------------------------

use crate::codec_util::{
    TreeEm as Em, find_kw_value, has_kw, parse_ip_prefix, parse_kv, push_flag, push_opt,
    push_unique, set_parsed, set_parsed_opt, walk_children_tokens as walk_children,
    walk_children_tokens_all_ok, walk_ok,
};

fn lower_set_lines(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(&[&str], &mut NeutralConfig) -> bool,
) {
    walk_ok(tree, tree.root, consumed, |toks| {
        f(toks.strip_prefix(&["set"]).unwrap_or(toks), model)
    });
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

fn vrf_mut<'a>(model: &'a mut NeutralConfig, vrf: &str) -> &'a mut VrfMulticastConfig {
    model.multicast_mut().vrf_mut(vrf)
}

fn mvpn_mut<'a>(model: &'a mut NeutralConfig, vrf: &str) -> &'a mut MvpnVrfConfig {
    vrf_mut(model, vrf)
        .mvpn
        .get_or_insert_with(Default::default)
}

fn msdp_mut<'a>(model: &'a mut NeutralConfig, vrf: &str) -> &'a mut MsdpVrfConfig {
    vrf_mut(model, vrf)
        .msdp
        .get_or_insert_with(Default::default)
}

const fn enable_vrf_af(vrf: &mut VrfMulticastConfig, is_v6: bool) {
    *(if is_v6 {
        &mut vrf.ipv6_enabled
    } else {
        &mut vrf.enabled
    }) = true;
}

const fn pim_mode_slot(icfg: &mut InterfaceMulticastConfig, is_v6: bool) -> &mut Option<PimMode> {
    if is_v6 {
        &mut icfg.pim_v6_mode
    } else {
        &mut icfg.pim_mode
    }
}

fn set_str(slot: &mut Option<String>, val: &str) -> bool {
    *slot = Some(val.to_string());
    true
}

fn set_ssm_acl(vrf: &mut VrfMulticastConfig, acl: &str, default_kw: &str) -> bool {
    vrf.ssm_enabled = true;
    if acl != default_kw {
        vrf.ssm_policy_acl = Some(acl.to_string());
    }
    true
}

fn parse_into_iface<T: std::str::FromStr>(
    model: &mut NeutralConfig,
    iface: &str,
    raw: &str,
    f: impl FnOnce(&mut InterfaceMulticastConfig, T),
) -> bool {
    raw.parse().is_ok_and(|v| {
        f(iface_mut(model, iface), v);
        true
    })
}

fn set_iface_pim_mode(model: &mut NeutralConfig, iface: &str, is_v6: bool, mode_s: &str) -> bool {
    parse_pim_mode(mode_s).is_some_and(|m| {
        *pim_mode_slot(iface_mut(model, iface), is_v6) = Some(m);
        true
    })
}

fn push_iface_join(
    model: &mut NeutralConfig,
    iface: &str,
    grp_s: &str,
    tail: &[&str],
    is_static: bool,
) -> bool {
    parse_group_join(grp_s, tail).is_some_and(|j| {
        let icfg = iface_mut(model, iface);
        if is_static {
            &mut icfg.static_joins
        } else {
            &mut icfg.igmp_join_groups
        }
        .push(j);
        true
    })
}

fn push_static_rp(
    model: &mut NeutralConfig,
    vrf_name: &str,
    ip_s: &str,
    group_acl: Option<String>,
    group_prefixes: Vec<IpPrefix>,
    bidir: bool,
    override_dynamic: bool,
) -> bool {
    ip_s.parse::<IpAddr>().is_ok_and(|rp_addr| {
        vrf_mut(model, vrf_name)
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr,
                group_acl,
                group_prefixes,
                bidir,
                override_dynamic,
            });
        true
    })
}

fn set_bsr(
    vrf: &mut VrfMulticastConfig,
    iface: &str,
    hash_mask_len: u8,
    priority: u8,
    scope_prefix: Option<IpPrefix>,
) -> bool {
    vrf.rp_config.bsr_candidate = Some(BsrCandidate {
        source_iface: iface.to_string(),
        hash_mask_len,
        priority,
        scope_prefix,
    });
    true
}

fn push_rp_cand(
    vrf: &mut VrfMulticastConfig,
    iface: &str,
    group_acl: Option<String>,
    group_prefixes: Vec<IpPrefix>,
    priority: u8,
    bidir: bool,
    holdtime_secs: Option<u16>,
) -> bool {
    vrf.rp_config.rp_candidates.push(RpCandidate {
        source_iface: iface.to_string(),
        group_acl,
        group_prefixes,
        priority,
        bidir,
        holdtime_secs,
    });
    true
}

fn parse_v4_prefix_from_mask(net_s: &str, mask_s: &str) -> Option<Ipv4Prefix> {
    crate::codec_util::parse_ipv4_cmd(&[net_s, mask_s])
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
        model.routing_mut().multicast = None;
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
        Platform::FortinetFortios => lower_fortios_multicast(tree, model, consumed),
        Platform::CiscoIos
        | Platform::RuckusFastiron
        | Platform::HpProcurve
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
        Platform::FortinetFortios => emit_fortios_multicast(mcast, &mut em),
        Platform::CiscoIos
        | Platform::RuckusFastiron
        | Platform::HpProcurve
        | Platform::Generic => emit_cisco_ios_multicast_inner(mcast, model, &mut em, false, false),
    }
}
