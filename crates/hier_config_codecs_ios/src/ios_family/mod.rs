//! Shared IOS-like CLI codec engine & dialect primitives.
//!
//! Deduplicates common lowering, canonicalization, and emission subsystems
//! across Cisco IOS/IOS-XE, Arista EOS, Cisco NX-OS, Cisco IOS-XR, Aruba
//! AOS-CX, and HP `ProCurve` via compact dialect descriptors.

use crate::arista_eos::{canonicalize_eos_interface_name, canonicalize_port_token_cow};
use crate::cisco_ios::{canonicalize_interface_name, emit_ios_urpf_line, lower_ios_urpf_line};
use crate::cisco_nxos::canonicalize_nxos_interface_name;
use crate::cisco_xr::canonicalize_xr_interface_name;
use crate::policy_fwd::{
    lower_interface_pbr_leaf, parse_acl_network_object_group, parse_acl_service_object_group,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::SecretValue;
use hier_config_ir::codec::RenderError;
use hier_config_ir::isis::{IsisInterfaceConfig, IsisLevel, IsisNetworkType};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, TtlMatch, format_dscp_value,
    parse_dscp_value,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    AsPathAccessList, AsPathAccessListEntry, BgpAggregate, BgpConditionalAdvertisement,
    BgpConditionalInjection, BgpDynamicPeerRange, BgpMaximumPrefix, BgpNeighbor, BgpOrigin,
    BgpPeerGroup, BgpProcess, CommunityList, CommunityListEntry, MetricOp, OspfArea, OspfNetwork,
    OspfProcess, TrackKind, TrackObject, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    SwitchportMode, UrpfMode,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

mod acl;
mod bgp;
mod interfaces;
mod policy;
mod routing;

pub(crate) use acl::*;
pub(crate) use bgp::*;
pub(crate) use interfaces::*;
pub(crate) use policy::*;
pub(crate) use routing::*;

/// Default sequence step used when synthesizing ACL entry sequence numbers.
pub(crate) const ACL_SEQ_STEP: u32 = 10;

/// Dialect selector for IOS-like CLI platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IosDialect {
    CiscoIos,
    AristaEos,
    CiscoNxos,
    CiscoXr,
    ArubaAoscx,
}

// ---------------------------------------------------------------------------
// Core primitives: masks, wildcards, VLAN lists, tree copying, IS-IS levels
// ---------------------------------------------------------------------------

pub(crate) use crate::codec_util::{copy_children_verbatim, mask_to_prefix_len};

/// Converts a contiguous IPv4 wildcard mask to its prefix length (`0..=32`).
pub(crate) fn wildcard_to_prefix_len(wildcard: Ipv4Addr) -> Option<u8> {
    let mask = Ipv4Addr::from(!u32::from(wildcard));
    mask_to_prefix_len(mask)
}

/// Parses a comma-separated VLAN list containing single IDs and `a-b` ranges (`1..=4094`).
pub(crate) fn parse_vlan_list(spec: &str) -> Option<BTreeSet<u16>> {
    let mut out = BTreeSet::new();
    for part in spec.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let start = a.trim().parse::<u16>().ok()?;
            let end = b.trim().parse::<u16>().ok()?;
            if start == 0 || end > 4094 || start > end {
                return None;
            }
            for v in start..=end {
                out.insert(v);
            }
        } else {
            let v = p.parse::<u16>().ok()?;
            if v == 0 || v > 4094 {
                return None;
            }
            out.insert(v);
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Formats a sorted set of VLAN IDs into compact comma-separated ranges (`10,20-22,30`).
pub(crate) fn format_vlan_ranges(vlans: &BTreeSet<u16>) -> String {
    let mut out = String::new();
    let mut iter = vlans.iter().copied();
    let Some(mut start) = iter.next() else {
        return out;
    };
    let mut end = start;
    for vid in iter {
        if vid != end.saturating_add(1) {
            append_vlan_range(&mut out, start, end);
            start = vid;
        }
        end = vid;
    }
    append_vlan_range(&mut out, start, end);
    out
}

fn append_vlan_range(out: &mut String, start: u16, end: u16) {
    if !out.is_empty() {
        out.push(',');
    }
    if start == end {
        let _ = write!(out, "{start}");
    } else {
        let _ = write!(out, "{start}-{end}");
    }
}

/// Parses an IS-IS level keyword (`level-1`, `level-2`, `level-2-only`, `level-1-2`).
#[allow(dead_code)]
pub(crate) fn parse_isis_level(token: &str) -> Option<IsisLevel> {
    match token.trim() {
        "level-1" => Some(IsisLevel::Level1),
        "level-2" | "level-2-only" => Some(IsisLevel::Level2),
        "level-1-2" => Some(IsisLevel::Level1_2),
        _ => None,
    }
}

/// Formats an [`IsisLevel`] for IOS / EOS / XR (`level-2-only` vs `level-2`).
#[allow(dead_code)]
pub(crate) const fn format_isis_level(level: IsisLevel, level2_only: bool) -> &'static str {
    match level {
        IsisLevel::Level1 => "level-1",
        IsisLevel::Level2 => {
            if level2_only {
                "level-2-only"
            } else {
                "level-2"
            }
        }
        IsisLevel::Level1_2 => "level-1-2",
    }
}

/// Extracts trailing digits from a bundle interface name (e.g. `Port-Channel10` -> `10`).
pub(crate) fn extract_bundle_number(name: &str) -> Option<u32> {
    let digits: String = name
        .chars()
        .rev()
        .take_while(char::is_ascii_digit)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

// ---------------------------------------------------------------------------
// Shared NX-OS / IOS-XR CIDR ACL engine (IPv4 & IPv6)
// ---------------------------------------------------------------------------

fn lower_acl_leaf_children<L>(
    tree: &Tree,
    node_id: NodeId,
    consumed: &mut ConsumedNodes,
    lines: &mut Vec<L>,
    parse_line: &mut impl FnMut(&str) -> Option<L>,
) {
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    for child_id in children {
        if let Some(child) = tree.get(child_id)
            && child.is_leaf()
            && let Some(line) = parse_line(child.text.trim())
        {
            lines.push(line);
            consumed.mark(child_id);
        }
    }
}

fn format_acl_endpoint<T: std::fmt::Display>(
    prefix: Option<T>,
    obj_group: Option<&str>,
    grp_kw: &str,
) -> String {
    obj_group.map_or_else(
        || prefix.map_or_else(|| "any".to_string(), |p| p.to_string()),
        |grp| format!("{grp_kw} {grp}"),
    )
}

/// Joins an iterator of `Display` values with spaces.
pub(crate) fn join_display<T: std::fmt::Display>(iter: impl IntoIterator<Item = T>) -> String {
    let mut out = String::new();
    for (i, item) in iter.into_iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{item}");
    }
    out
}

/// Canonicalizes an interface name using an ASCII-case-insensitive `(prefix, canonical)` table.
pub(crate) fn canonicalize_interface_name_by_table<'a>(
    raw: &'a str,
    table: &[(&str, &str)],
) -> Cow<'a, str> {
    let trimmed = raw.trim();
    let Some(digit_idx) = trimmed.find(|c: char| c.is_ascii_digit()) else {
        return Cow::Borrowed(trimmed);
    };
    let (prefix, suffix) = trimmed.split_at(digit_idx);
    let prefix_trimmed = prefix.trim_end();
    for &(abbr, canonical) in table {
        if prefix_trimmed.eq_ignore_ascii_case(abbr) {
            return if prefix == canonical {
                Cow::Borrowed(trimmed)
            } else {
                Cow::Owned(format!("{canonical}{suffix}"))
            };
        }
    }
    Cow::Borrowed(trimmed)
}

/// Parsed tail of a static route including optional `name <label>` (possibly quoted).
pub(crate) type ParsedRouteTailWithName = (
    StaticRouteNextHop,
    Option<u8>,
    Option<u32>,
    Option<u32>,
    Option<String>,
);

/// Expands top-level `vlan <range>` nodes (e.g. `vlan 10-20,30`) into individual
/// `vlan <id>` nodes in `tree` (copying any leaf children onto each expanded VLAN)
/// so strict rendering round-trips with zero remediation diff.
pub(crate) fn expand_vlan_ranges_in_place(
    tree: &mut Tree,
) -> Result<(), hier_config_ir::LowerError> {
    let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
    for id in top_ids {
        let Some(rest) = tree.arena[id]
            .text
            .trim()
            .strip_prefix("vlan ")
            .map(str::trim)
        else {
            continue;
        };
        if !(rest.contains(',') || rest.contains('-')) {
            continue;
        }
        let Some(ids) = parse_vlan_list(rest) else {
            continue;
        };
        if ids.is_empty() {
            continue;
        }
        let child_texts: Vec<String> = tree.arena[id]
            .children
            .iter()
            .filter(|&cid| tree.arena[cid].children.is_empty())
            .map(|cid| tree.arena[cid].text.to_string())
            .collect();
        if child_texts.len() != tree.arena[id].children.len() {
            continue;
        }
        tree.delete_child(id);
        for vid in ids {
            let vnode = tree.add_child(tree.root, &format!("vlan {vid}"), false, false)?;
            for ctext in &child_texts {
                tree.add_child(vnode, ctext, false, false)?;
            }
        }
    }
    Ok(())
}

/// Hook for dialect-specific `neighbor ...` or `redistribute ...` child lines.
pub(crate) type BgpSubLineHook = fn(&str, &mut BgpProcess) -> bool;

/// Compact tree emission helper wrapping `&mut Tree` and a `dedup` flag.
pub(crate) struct Emitter<'a> {
    pub(crate) tree: &'a mut Tree,
    pub(crate) dedup: bool,
}

impl<'a> Emitter<'a> {
    #[inline]
    pub(crate) const fn new(tree: &'a mut Tree, dedup: bool) -> Self {
        Self { tree, dedup }
    }

    #[inline]
    pub(crate) fn line(&mut self, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
        Ok(add_line(self.tree, parent, text, self.dedup)?)
    }

    #[inline]
    pub(crate) fn flag(
        &mut self,
        parent: NodeId,
        cond: bool,
        text: &str,
    ) -> Result<(), RenderError> {
        if cond {
            add_line(self.tree, parent, text, self.dedup)?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn flags(
        &mut self,
        parent: NodeId,
        items: &[(bool, &str)],
    ) -> Result<(), RenderError> {
        for &(cond, text) in items {
            if cond {
                add_line(self.tree, parent, text, self.dedup)?;
            }
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn opt<T: std::fmt::Display>(
        &mut self,
        parent: NodeId,
        val: Option<T>,
        prefix: &str,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            add_line(self.tree, parent, &format!("{prefix} {v}"), self.dedup)?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn opt_str(
        &mut self,
        parent: NodeId,
        val: Option<&str>,
        prefix: &str,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            add_line(self.tree, parent, &format!("{prefix} {v}"), self.dedup)?;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn opt_fmt<T>(
        &mut self,
        parent: NodeId,
        val: Option<T>,
        f: impl FnOnce(T) -> String,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            add_line(self.tree, parent, &f(v), self.dedup)?;
        }
        Ok(())
    }
}

/// Strips `prefix` from `line`, trims, and parses into `T`.
#[inline]
pub(crate) fn strip_parse<T: std::str::FromStr>(line: &str, prefix: &str) -> Option<T> {
    line.strip_prefix(prefix)?.trim().parse::<T>().ok()
}

/// Iterates `(child_id, trimmed_text, is_leaf)` over all children of `parent_id`.
#[inline]
pub(crate) fn child_nodes(
    tree: &Tree,
    parent_id: NodeId,
) -> impl Iterator<Item = (NodeId, &str, bool)> {
    tree.arena[parent_id]
        .children
        .iter()
        .filter_map(move |cid| tree.get(cid).map(|n| (cid, n.text.trim(), n.is_leaf())))
}

/// Lowers every child of `parent_id` via `f`, marking consumed children and returning whether all succeeded.
pub(crate) fn lower_children_with(
    tree: &Tree,
    parent_id: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(NodeId, &str, bool, &mut ConsumedNodes) -> bool,
) -> bool {
    let mut all_ok = true;
    for (cid, line, is_leaf) in child_nodes(tree, parent_id) {
        if f(cid, line, is_leaf, consumed) {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    all_ok
}

/// Records a structure definition on both `model` and `consumed`.
#[inline]
pub(crate) fn define_structure(
    _model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    kind: StructureKind,
    name: &str,
    node_id: NodeId,
) {
    let id = StructureId::new(kind, name);
    consumed.record_definition(id, node_id);
}

/// Canonicalizes `ip address [virtual] <ip> <mask> [extra...]` to CIDR notation.
pub(crate) fn canonicalize_ip_address_line_cow<'a>(
    full_line: &'a str,
    rest: &str,
    strip_virtual: bool,
) -> Cow<'a, str> {
    let (is_virtual, effective_rest) = if strip_virtual {
        rest.strip_prefix("virtual ")
            .map_or((false, rest), |after| (true, after.trim()))
    } else {
        (false, rest)
    };
    let mut iter = effective_rest.split_whitespace();
    let Some(first) = iter.next() else {
        return Cow::Borrowed(full_line);
    };
    if let Some(second) = iter.next() {
        if let (Ok(ip), Ok(mask)) = (first.parse::<Ipv4Addr>(), second.parse::<Ipv4Addr>())
            && let Some(prefix_len) = mask_to_prefix_len(mask)
        {
            let mut line = format!("ip address {ip}/{prefix_len}");
            for extra in iter {
                line.push(' ');
                line.push_str(extra);
            }
            return Cow::Owned(line);
        }
        if is_virtual && first.parse::<Ipv4Prefix>().is_ok() {
            let mut line = format!("ip address {first} {second}");
            for extra in iter {
                line.push(' ');
                line.push_str(extra);
            }
            return Cow::Owned(line);
        }
    } else if is_virtual && first.parse::<Ipv4Prefix>().is_ok() {
        return Cow::Owned(format!("ip address {first}"));
    }
    Cow::Borrowed(full_line)
}

/// Adds a child line to `tree` under `parent` (deduplicating when `dedup` is true).
#[inline]
pub(crate) fn add_line(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
    dedup: bool,
) -> Result<NodeId, hier_config_core::TreeError> {
    tree.add_child(parent, text, dedup, dedup)
}

#[inline]
pub(crate) fn add_line_f(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
) -> Result<NodeId, hier_config_core::TreeError> {
    tree.add_child(parent, text, false, false)
}

#[inline]
pub(crate) fn add_line_t(
    tree: &mut Tree,
    parent: NodeId,
    text: &str,
) -> Result<NodeId, hier_config_core::TreeError> {
    tree.add_child(parent, text, true, true)
}

/// Parses a VLAN stanza header's ID list (`"10"` or `"10,20-25"`), returning valid `1..=4094` IDs.
pub(crate) fn parse_vlan_stanza_ids(rest: &str) -> Option<Vec<u16>> {
    let rest = rest.trim();
    if let Ok(id) = rest.parse::<u16>() {
        return (1..=4094).contains(&id).then(|| vec![id]);
    }
    if rest.contains(',') || rest.contains('-') {
        return parse_vlan_list(rest)
            .filter(|ids| !ids.is_empty())
            .map(|ids| ids.into_iter().collect());
    }
    None
}

/// Ensures every VLAN ID in `vlan_ids` exists in `model.switching_mut().vlans`.
pub(crate) fn ensure_vlans(model: &mut NeutralConfig, vlan_ids: &[u16]) {
    let vlans = &mut model.switching_mut().vlans;
    for &id in vlan_ids {
        vlans
            .entry(id)
            .or_insert_with(|| hier_config_ir::NeutralVlan::new(id));
    }
}

/// Shared block-style BGP peer top-level attribute lowering for NX-OS and IOS-XR.
macro_rules! lower_block_bgp_peer_line_common {
    ($peer:expr, $nline:expr, $canon_iface:expr) => {{
        if let Some(asn) = $crate::ios_family::strip_parse::<u32>($nline, "remote-as ") {
            $peer.remote_as = Some(asn);
            Some(true)
        } else if let Some(desc) = $nline.strip_prefix("description ") {
            $peer.description = Some(desc.trim().to_string());
            Some(true)
        } else if let Some(src) = $nline.strip_prefix("update-source ") {
            $peer.update_source = Some(($canon_iface)(src.trim()));
            Some(true)
        } else if let Some(ttl) = $crate::ios_family::strip_parse::<u8>($nline, "ebgp-multihop ") {
            $peer.ebgp_multihop = Some(ttl);
            Some(true)
        } else if let Some(rest) = $nline.strip_prefix("local-as ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if let Some(Ok(asn)) = toks.first().map(|s| s.parse::<u32>()) {
                $peer.local_as = Some(asn);
                $peer.local_as_no_prepend |= toks[1..].contains(&"no-prepend");
                $peer.local_as_replace_as |= toks[1..].contains(&"replace-as");
                Some(true)
            } else {
                None
            }
        } else if matches!(
            $nline,
            "capability extended-nexthop" | "extended-nexthop" | "extended-nexthop-encoding"
        ) {
            $peer.extended_nexthop = true;
            Some(true)
        } else if $nline == "shutdown" {
            $peer.enabled = Some(false);
            Some(true)
        } else {
            None
        }
    }};
}
pub(crate) use lower_block_bgp_peer_line_common;

/// Emits VLAN stanzas for IOS, EOS, NX-OS, or AOS-CX.
pub(crate) fn emit_vlans(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, dialect == IosDialect::CiscoIos);
    let inactive_cmd = if matches!(dialect, IosDialect::AristaEos | IosDialect::CiscoNxos) {
        "state suspend"
    } else {
        "shutdown"
    };
    for vlan in model.vlans().into_iter().flat_map(BTreeMap::values) {
        let node = e.line(e.tree.root, &format!("vlan {}", vlan.id))?;
        e.opt_str(node, vlan.name.as_deref(), "name")?;
        e.flag(node, !vlan.is_active(), inactive_cmd)?;
        if dialect == IosDialect::AristaEos
            && let Some(ext) = &vlan.extensions
        {
            for tg in &ext.trunk_groups {
                e.line(node, &format!("trunk group {tg}"))?;
            }
        }
        if dialect == IosDialect::CiscoNxos {
            if let Some(ext) = &vlan.extensions {
                e.opt_str(node, ext.private_vlan_mode.as_deref(), "private-vlan")?;
                e.opt_str(
                    node,
                    ext.private_vlan_association.as_deref(),
                    "private-vlan association",
                )?;
            }
            if let Some(vni) = model
                .vxlan_vnis()
                .into_iter()
                .flat_map(BTreeMap::values)
                .find(|v| !v.is_l3 && v.vlan == Some(vlan.id))
            {
                e.line(node, &format!("vn-segment {}", vni.vni))?;
            }
        }
        e.flag(
            node,
            dialect == IosDialect::ArubaAoscx
                && model
                    .multicast()
                    .and_then(|m| m.igmp_snooping_vlans.get(&vlan.id))
                    .is_some_and(|s| s.enabled),
            "ip igmp snooping enable",
        )?;
    }
    Ok(())
}

/// Emits VRF stanzas for IOS, EOS, XR, or AOS-CX.
pub(crate) fn emit_vrfs(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let mut e = Emitter::new(tree, dialect == IosDialect::CiscoIos);
    let hdr_prefix = match dialect {
        IosDialect::CiscoIos => "vrf definition",
        IosDialect::AristaEos => "vrf instance",
        _ => "vrf",
    };
    for vrf in model.vrfs.values() {
        let node = e.line(e.tree.root, &format!("{hdr_prefix} {}", vrf.name))?;
        e.opt_str(node, vrf.description.as_deref(), "description")?;
        if dialect != IosDialect::CiscoXr {
            e.opt_str(node, vrf.route_distinguisher.as_deref(), "rd")?;
        }
        if matches!(dialect, IosDialect::CiscoIos | IosDialect::AristaEos) {
            for rt in &vrf.import_route_targets {
                e.line(node, &format!("route-target import {rt}"))?;
            }
            for rt in &vrf.export_route_targets {
                e.line(node, &format!("route-target export {rt}"))?;
            }
        }
        if dialect == IosDialect::CiscoIos {
            e.flag(node, vrf.ipv4_routing == Some(true), "address-family ipv4")?;
            e.flag(node, vrf.ipv6_routing == Some(true), "address-family ipv6")?;
            crate::ospf_vrf_codecs::emit_ios_vrf_leak_children(e.tree, node, &vrf.name, model)?;
        } else if dialect == IosDialect::CiscoXr {
            crate::ospf_vrf_codecs::emit_xr_vrf_leak_children(e.tree, node, vrf, model)?;
        }
    }
    Ok(())
}

/// Emits `QoS` `class-map` stanzas for Cisco IOS or Cisco IOS-XR.
pub(crate) fn emit_qos_class_maps(
    tree: &mut Tree,
    model: &NeutralConfig,
    dialect: IosDialect,
) -> Result<(), RenderError> {
    let Some(qos_maps) = model.services.as_deref().map(|s| &s.qos_class_maps) else {
        return Ok(());
    };
    let is_xr = dialect == IosDialect::CiscoXr;
    let mut e = Emitter::new(tree, dialect == IosDialect::CiscoIos);
    for cm in qos_maps.values() {
        let mode = match cm.match_mode {
            hier_config_ir::QosClassMatchMode::MatchAll => "match-all",
            hier_config_ir::QosClassMatchMode::MatchAny => "match-any",
        };
        let header = match (is_xr, &cm.class_type) {
            (true, Some(ct)) => format!("class-map type {ct} {mode} {}", cm.name),
            _ => format!("class-map {mode} {}", cm.name),
        };
        let parent = e.line(e.tree.root, &header)?;
        if !is_xr {
            e.opt_str(parent, cm.description.as_deref(), "description")?;
        }
        for clause in &cm.clauses {
            let prefix = if is_xr && clause.negated {
                "match not"
            } else {
                "match"
            };
            let line = match &clause.criterion {
                hier_config_ir::QosMatchCriterion::Dscp(vals) => Some(format!(
                    "{prefix} dscp {}",
                    join_display(vals.iter().map(|&v| format_dscp_value(v)))
                )),
                hier_config_ir::QosMatchCriterion::Cos(vals) => {
                    Some(format!("{prefix} cos {}", join_display(vals)))
                }
                hier_config_ir::QosMatchCriterion::Precedence(vals) if is_xr => {
                    Some(format!("{prefix} precedence {}", join_display(vals)))
                }
                hier_config_ir::QosMatchCriterion::Ipv4AccessGroup(acl) => Some(if is_xr {
                    format!("{prefix} access-group ipv4 {acl}")
                } else {
                    format!("match access-group name {acl}")
                }),
                hier_config_ir::QosMatchCriterion::Ipv6AccessGroup(acl) if is_xr => {
                    Some(format!("{prefix} access-group ipv6 {acl}"))
                }
                hier_config_ir::QosMatchCriterion::Protocol(proto) if is_xr => {
                    Some(format!("{prefix} protocol {proto}"))
                }
                hier_config_ir::QosMatchCriterion::QosGroup(vals) if is_xr => {
                    Some(format!("{prefix} qos-group {}", join_display(vals)))
                }
                _ => None,
            };
            if let Some(l) = line {
                e.line(parent, &l)?;
            }
        }
        e.flag(parent, is_xr, "end-class-map")?;
    }
    Ok(())
}
