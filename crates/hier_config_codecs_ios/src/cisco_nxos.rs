//! Bidirectional vendor-neutral codec for Cisco NX-OS (`Platform::CiscoNxos`).
//!
//! Covers hostname, VRFs (`vrf context`), VLANs, physical/SVI/loopback/port-channel
//! interfaces, IPv4/IPv6 addresses, dot1q access/trunk settings, LAG membership,
//! IPv4/IPv6 ACLs, and global/VRF static routes.

use crate::evpn_topo_codecs::{
    emit_nxos_nve, emit_nxos_vpc_domain, emit_tunnel_lines, emit_vlan_rewrite_line,
    lower_fhrp_line, lower_nxos_nve_stanza, lower_nxos_vpc_domain, lower_tunnel_line,
    lower_vlan_rewrite_line,
};
use crate::ios_family::{self, IosDialect, format_vlan_ranges, parse_vlan_list};
use crate::ospf_vrf_codecs::{
    emit_ios_eos_interface_ospf_network_type, emit_ios_eos_ospf_advanced_children,
    lower_ios_eos_ospf_advanced_child,
};
use crate::policy_fwd::{
    emit_policy_fwd_with_opts, lower_interface_pbr_leaf, lower_policy_fwd_top_node,
};
use crate::stp_codecs::{
    emit_stp_global, emit_stp_interface_lines, lower_stp_global_line, lower_stp_interface_line,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, LoweringMode, PlatformCodec, RenderError};
use hier_config_ir::evpn::{DEFAULT_FHRP_PRIORITY, FhrpProtocol, FirstHopRedundancyGroup};
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix, Ipv6Prefix};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{BgpNeighbor, BgpProcess, OspfArea, OspfProcess, parse_ospf_area};
use hier_config_ir::schema::{
    DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVlan, NeutralVrf, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind,
};
use hier_config_ir::stp::{StpConfig, StpInterfaceConfig};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

/// Bidirectional [`PlatformCodec`] implementation for Cisco NX-OS.
#[derive(Debug, Clone, Copy, Default)]
pub struct CiscoNxosCodec;

/// Shared static [`CiscoNxosCodec`] instance registered for [`Platform::CiscoNxos`].
pub static CISCO_NXOS_CODEC: CiscoNxosCodec = CiscoNxosCodec;

impl PlatformCodec for CiscoNxosCodec {
    fn platform(&self) -> Platform {
        Platform::CiscoNxos
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        self.canonicalize_owned_tree(tree.clone())
    }

    fn canonicalize_owned_tree(&self, mut tree: Tree) -> Result<Tree, LowerError> {
        let root_children: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
        let mut community_seq_counts: BTreeMap<String, u32> = BTreeMap::new();

        for child_id in root_children {
            canonicalize_nxos_root_node_in_place(&mut tree, child_id, &mut community_seq_counts);
        }
        ios_family::expand_vlan_ranges_in_place(&mut tree)?;

        Ok(tree)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        self.lower_with_mode(canonical_tree, vendor_ext, consumed, LoweringMode::Full)
    }

    fn lower_with_mode(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
        mode: LoweringMode,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let section_index = crate::codec_util::TreeSectionIndex::build(
            canonical_tree,
            canonicalize_nxos_interface_name,
        );
        let mut scratch_ext: Option<Box<hier_config_ir::VendorExtension>> = None;
        let active_ext = if mode == LoweringMode::ForwardingOnly {
            &mut scratch_ext
        } else {
            vendor_ext
        };

        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            lower_nxos_root_node(canonical_tree, child_id, &mut model, active_ext, consumed);
        }
        ios_family::reconcile_evpn_vxlan(&mut model, IosDialect::CiscoNxos);
        crate::ospf_vrf_codecs::lower_ios_eos_ospf_interface_network_types_indexed(
            canonical_tree,
            &section_index,
            &mut model,
            consumed,
        );
        crate::eigrp_rip_codecs::lower_eigrp_rip_and_interface_metrics_indexed(
            canonical_tree,
            &section_index,
            &mut model,
            consumed,
            canonicalize_nxos_interface_name,
        );
        lower_nxos_eigrp_extras(canonical_tree, &section_index, &mut model, consumed);
        crate::ipv6_routing_codecs::lower_ospfv3_processes_and_interfaces_indexed(
            canonical_tree,
            &section_index,
            &mut model,
            consumed,
            canonicalize_nxos_interface_name,
        );
        crate::policy_fwd::synthesize_pbr_policies_indexed(
            canonical_tree,
            &section_index,
            &mut model,
            consumed,
            canonicalize_nxos_interface_name,
        );
        ios_family::prune_pure_pbr_route_policies(&mut model);
        lower_nxos_isis(canonical_tree, &section_index, &mut model, consumed);
        crate::qos_codecs::lower_qos_policy_maps_indexed(
            canonical_tree,
            &section_index,
            &mut model,
            consumed,
        );

        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::CiscoNxos);

        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), false, false)?;
        }

        ios_family::emit_vlans(&mut tree, model, IosDialect::CiscoNxos)?;
        emit_stp_global(&mut tree, model, false)?;
        emit_vrfs_and_vrf_routes(&mut tree, model, vendor_ext)?;
        if let Some(acls) = model.ipv4_acls() {
            ios_family::emit_cidr_ipv4_acls(&mut tree, acls, IosDialect::CiscoNxos)?;
        }
        if let Some(acls) = model.ipv6_acls() {
            ios_family::emit_cidr_ipv6_acls(&mut tree, acls, IosDialect::CiscoNxos)?;
        }
        ios_family::emit_prefix_lists(
            &mut tree,
            &model.policy.prefix_lists,
            IosDialect::CiscoNxos,
        )?;
        ios_family::emit_community_lists(
            &mut tree,
            &model.policy.community_lists,
            IosDialect::CiscoNxos,
        )?;
        ios_family::emit_as_path_lists(&mut tree, &model.policy.as_path_lists, false)?;
        ios_family::emit_route_policies(
            &mut tree,
            &model.policy.route_policies,
            &model.policy.community_lists,
            IosDialect::CiscoNxos,
            None,
        )?;
        emit_interfaces(&mut tree, model)?;
        emit_nxos_nve(&mut tree, model)?;
        emit_nxos_evpn(&mut tree, model)?;
        emit_nxos_vpc_domain(&mut tree, model)?;
        crate::eigrp_rip_codecs::emit_eigrp_and_rip_processes(&mut tree, model, false)?;
        emit_nxos_ospf_processes(&mut tree, model)?;
        crate::ipv6_routing_codecs::emit_nxos_ospfv3_processes(&mut tree, model)?;
        emit_nxos_isis_processes(&mut tree, &model.routing.isis_processes)?;
        emit_nxos_bgp_processes(&mut tree, &model.routing.bgp_processes, model)?;
        ios_family::emit_track_objects(
            &mut tree,
            &model.routing.track_objects,
            IosDialect::CiscoNxos,
        )?;
        emit_global_static_routes(&mut tree, &model.routing.static_routes, vendor_ext)?;
        emit_policy_fwd_with_opts(&mut tree, model, false)?;
        crate::qos_codecs::emit_qos_policy_maps(&mut tree, model, false, false)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

fn canonicalize_nxos_root_node_in_place(
    tree: &mut Tree,
    child_id: NodeId,
    community_seq_counts: &mut BTreeMap<String, u32>,
) {
    let trimmed = tree.arena[child_id].text.trim();
    if trimmed.is_empty() {
        tree.delete_child(child_id);
        return;
    }

    if let Some(rest) = trimmed.strip_prefix("interface ") {
        let raw_name = rest.trim();
        let canonical_name = canonicalize_nxos_interface_name_cow(raw_name);
        if matches!(canonical_name, Cow::Owned(_))
            || tree.arena[child_id].text.as_ref() != trimmed
            || raw_name.len() != rest.len()
        {
            let header = format!("interface {canonical_name}");
            if tree.arena[child_id].text.as_ref() != header {
                tree.set_text(child_id, &header);
            }
        }
        canonicalize_interface_children_in_place(tree, child_id);
        return;
    }

    if trimmed.starts_with("ip route ") || trimmed.starts_with("ipv6 route ") {
        let canonical = canonicalize_static_route_line_cow(trimmed);
        if tree.arena[child_id].text.as_ref() != canonical.as_ref() {
            let owned = canonical.into_owned();
            tree.set_text(child_id, &owned);
        }
        return;
    }

    if trimmed.starts_with("ip community-list ") || trimmed.starts_with("ip extcommunity-list ") {
        if let Some(canonical) =
            canonicalize_nxos_community_list_line(trimmed, community_seq_counts)
            && tree.arena[child_id].text.as_ref() != canonical
        {
            tree.set_text(child_id, &canonical);
        }
        return;
    }

    if tree.arena[child_id].text.as_ref() != trimmed {
        let owned = trimmed.to_string();
        tree.set_text(child_id, &owned);
    }

    let text = tree.arena[child_id].text.as_ref();
    if text.starts_with("vrf context ") {
        canonicalize_vrf_children_in_place(tree, child_id);
    } else if text.starts_with("ip access-list ") || text.starts_with("ipv6 access-list ") {
        ios_family::canonicalize_acl_children_in_place(
            tree,
            child_id,
            text.starts_with("ipv6 "),
            IosDialect::CiscoNxos,
        );
    } else if text.starts_with("vlan ") {
        canonicalize_vlan_children_in_place(tree, child_id);
    }
}

pub use crate::canonicalize::canonicalize_nxos_interface_name;
use crate::canonicalize::canonicalize_nxos_interface_name_cow;

fn canonicalize_vlan_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for child_id in children {
        let text = tree.arena[child_id].text.trim();
        if text == "no shutdown" || text == "state active" {
            tree.delete_child(child_id);
            continue;
        }
        if text == "shutdown" {
            tree.set_text(child_id, "state suspend");
        } else if tree.arena[child_id].text.as_ref() != text {
            let owned = text.to_string();
            tree.set_text(child_id, &owned);
        }
    }
}

fn canonicalize_vrf_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    for child_id in children {
        let text = tree.arena[child_id].text.trim();
        if text.starts_with("ip route ") || text.starts_with("ipv6 route ") {
            let canonical = canonicalize_static_route_line_cow(text);
            if tree.arena[child_id].text.as_ref() != canonical.as_ref() {
                let owned = canonical.into_owned();
                tree.set_text(child_id, &owned);
            }
            continue;
        }
        if tree.arena[child_id].text.as_ref() != text {
            let owned = text.to_string();
            tree.set_text(child_id, &owned);
        }
    }
}

fn canonicalize_interface_children_in_place(tree: &mut Tree, parent_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[parent_id].children.iter().collect();
    let has_explicit_switchport_mode = children.iter().any(|&id| {
        let t = tree.arena[id].text.trim();
        matches!(
            t,
            "switchport mode access" | "switchport mode trunk" | "switchport mode dot1q-tunnel"
        )
    });

    let mut allowed_vlans = BTreeSet::new();
    let mut allowed_vlan_nodes: Vec<NodeId> = Vec::new();

    for &child_id in &children {
        if let Some(rest) = tree.arena[child_id]
            .text
            .trim()
            .strip_prefix("switchport trunk allowed vlan ")
        {
            let trimmed = rest.strip_prefix("add ").unwrap_or(rest).trim();
            if let Some(vlans) = parse_vlan_list(trimmed) {
                allowed_vlans.extend(vlans);
                allowed_vlan_nodes.push(child_id);
            }
        }
    }

    let first_allowed_id = allowed_vlan_nodes.first().copied();

    for child_id in children {
        let text = tree.arena[child_id].text.trim();

        if text == "no shutdown" {
            tree.delete_child(child_id);
            continue;
        }
        if text == "switchport" {
            if has_explicit_switchport_mode {
                tree.delete_child(child_id);
            } else {
                tree.set_text(child_id, "switchport mode access");
            }
            continue;
        }
        if !allowed_vlans.is_empty() && allowed_vlan_nodes.contains(&child_id) {
            if first_allowed_id == Some(child_id) {
                let canonical = format!(
                    "switchport trunk allowed vlan {}",
                    format_vlan_ranges(&allowed_vlans)
                );
                if tree.arena[child_id].text.as_ref() != canonical {
                    tree.set_text(child_id, &canonical);
                }
            } else {
                tree.delete_child(child_id);
            }
            continue;
        }

        let canonical_line = canonicalize_nxos_interface_leaf_line_cow(text);

        if tree.arena[child_id].text.as_ref() != canonical_line.as_ref() {
            let owned = canonical_line.into_owned();
            tree.set_text(child_id, &owned);
        }

        if tree.arena[child_id].text.trim().starts_with("hsrp ")
            && !tree.arena[child_id].children.is_empty()
        {
            canonicalize_nxos_hsrp_children_in_place(tree, child_id);
        }
    }

    ensure_nxos_hsrp_version_line(tree, parent_id);
}

fn canonicalize_nxos_interface_leaf_line_cow(text: &str) -> Cow<'_, str> {
    if let Some(rest) = text.strip_prefix("ip address ") {
        ios_family::canonicalize_ip_address_line_cow(text, rest.trim(), false)
    } else if let Some(group_id) = ios_family::parse_channel_group(text) {
        Cow::Owned(format!("channel-group {group_id} mode active"))
    } else if let Some(rest) = text.strip_prefix("ipv6 access-group ") {
        Cow::Owned(format!("ipv6 traffic-filter {}", rest.trim()))
    } else if text.starts_with("hsrp version ") {
        Cow::Borrowed("hsrp version 2")
    } else {
        Cow::Borrowed(text)
    }
}

fn ensure_nxos_hsrp_version_line(tree: &mut Tree, parent_id: NodeId) {
    let has_hsrp_group = tree.arena[parent_id].children.iter().any(|cid| {
        let t = tree.arena[cid].text.trim();
        t.strip_prefix("hsrp ")
            .and_then(|s| s.trim().parse::<u16>().ok())
            .is_some()
    });
    let has_hsrp_version = tree.arena[parent_id]
        .children
        .iter()
        .any(|cid| tree.arena[cid].text.trim().starts_with("hsrp version "));
    if has_hsrp_group && !has_hsrp_version {
        let _ = tree.add_child(parent_id, "hsrp version 2", false, false);
    }
}

fn canonicalize_nxos_hsrp_children_in_place(tree: &mut Tree, hsrp_id: NodeId) {
    let children: Vec<NodeId> = tree.arena[hsrp_id].children.iter().collect();
    for cid in children {
        let trimmed = tree.arena[cid].text.trim();
        let canonical: Cow<'_, str> = if trimmed == "preempt" || trimmed.starts_with("preempt ") {
            Cow::Borrowed("preempt")
        } else {
            Cow::Borrowed(trimmed)
        };
        if tree.arena[cid].text.as_ref() != canonical.as_ref() {
            let owned = canonical.into_owned();
            tree.set_text(cid, &owned);
        }
    }
}

fn canonicalize_nxos_community_list_line(
    text: &str,
    seq_counts: &mut BTreeMap<String, u32>,
) -> Option<String> {
    let (prefix_kw, rest) = if let Some(r) = text.strip_prefix("ip community-list ") {
        ("ip community-list", r)
    } else {
        let r = text.strip_prefix("ip extcommunity-list ")?;
        ("ip extcommunity-list", r)
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    let (kind, name, mut idx) = match tokens.as_slice() {
        ["standard", name, ..] => ("standard", *name, 2),
        ["expanded", name, ..] => ("expanded", *name, 2),
        _ => return None,
    };
    if tokens.get(idx) == Some(&"seq")
        && idx + 1 < tokens.len()
        && tokens[idx + 1].parse::<u32>().is_ok()
    {
        idx += 2;
    }
    let action = match tokens.get(idx).copied() {
        Some("permit") => "permit",
        Some("deny") => "deny",
        _ => return None,
    };
    let vals = tokens.get(idx + 1..)?;
    if vals.is_empty() {
        return None;
    }
    let count = seq_counts.entry(format!("{prefix_kw}:{name}")).or_insert(0);
    *count += 1;
    let seq = count.saturating_mul(10);
    Some(format!(
        "{prefix_kw} {kind} {name} seq {seq} {action} {}",
        vals.join(" ")
    ))
}

fn route_tail_needs_reorder(tail: &[&str]) -> bool {
    let mut saw_tag_or_track = false;
    let mut idx = 0;
    while idx < tail.len() {
        let tok = tail[idx];
        if (tok == "tag" || tok == "track") && idx + 1 < tail.len() {
            saw_tag_or_track = true;
            idx += 2;
            continue;
        }
        if saw_tag_or_track && tok.parse::<u8>().is_ok() {
            return true;
        }
        idx += 1;
    }
    false
}

fn append_parsed_route_tail(out: &mut String, parsed: &ios_family::ParsedRouteTail) {
    let (next_hop, ad, tag, track) = parsed;
    match next_hop {
        StaticRouteNextHop::Ip { address } => {
            let _ = write!(out, " {address}");
        }
        StaticRouteNextHop::Interface { interface } => {
            let _ = write!(out, " {interface}");
        }
        StaticRouteNextHop::InterfaceAndIp { interface, address } => {
            let _ = write!(out, " {interface} {address}");
        }
        StaticRouteNextHop::Discard => {
            out.push_str(" Null0");
        }
        StaticRouteNextHop::NextVrf { vrf } => {
            let _ = write!(out, " vrf {vrf}");
        }
    }
    if let Some(ad_val) = ad {
        let _ = write!(out, " {ad_val}");
    }
    if let Some(tag_val) = tag {
        let _ = write!(out, " tag {tag_val}");
    }
    if let Some(track_val) = track {
        let _ = write!(out, " track {track_val}");
    }
}

fn canonicalize_static_route_line_cow(text: &str) -> Cow<'_, str> {
    ios_family::canonicalize_cidr_static_route_line_cow(
        text,
        IosDialect::CiscoNxos,
        canonicalize_nxos_interface_name_cow,
        Some(route_tail_needs_reorder),
        Some(append_parsed_route_tail),
    )
}

// ---------------------------------------------------------------------------
// Lowering helpers
// ---------------------------------------------------------------------------

fn lower_nxos_root_node(
    tree: &Tree,
    child_id: NodeId,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    let Some(node) = tree.get(child_id) else {
        return;
    };
    let text = node.text.trim();

    if let Some(rest) = text.strip_prefix("hostname ") {
        let host = rest.trim();
        if !host.is_empty() {
            model.system.hostname = Some(host.to_string());
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("vrf context ") {
        lower_vrf_stanza(tree, child_id, rest.trim(), model, vendor_ext, consumed);
    } else if let Some(rest) = text.strip_prefix("vlan ") {
        lower_vlan_stanza(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("interface ") {
        let iface = rest.trim();
        if iface
            .as_bytes()
            .get(..3)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"nve"))
        {
            lower_nxos_nve_stanza(tree, child_id, model, consumed);
        } else {
            lower_interface_stanza(tree, child_id, iface, model, consumed);
        }
    } else if let Some(rest) = text.strip_prefix("vpc domain ") {
        lower_nxos_vpc_domain(tree, child_id, rest.trim(), model, consumed);
        // Unmodeled vPC domain options (`role priority`, `peer-gateway`, `auto-recovery`,
        // `delay restore`, etc.) are not stored on `MlagDomain`; keep them in residual
        // so `to_hconfig()` preserves them losslessly.
    } else if let Some(rest) = text.strip_prefix("ip route ") {
        if node.is_leaf()
            && lower_static_route(false, DEFAULT_VRF, rest.trim(), text, model, vendor_ext)
        {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ipv6 route ") {
        if node.is_leaf()
            && lower_static_route(true, DEFAULT_VRF, rest.trim(), text, model, vendor_ext)
        {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("ip access-list ") {
        ios_family::lower_cidr_ipv4_acl_stanza(
            tree,
            child_id,
            rest.trim(),
            IosDialect::CiscoNxos,
            model,
            consumed,
        );
    } else if let Some(rest) = text.strip_prefix("ipv6 access-list ") {
        ios_family::lower_cidr_ipv6_acl_stanza(
            tree,
            child_id,
            rest.trim(),
            IosDialect::CiscoNxos,
            model,
            consumed,
        );
    } else if !lower_policy_fwd_top_node(
        tree,
        child_id,
        model,
        consumed,
        canonicalize_nxos_interface_name,
    ) {
        lower_nxos_routing_root(tree, child_id, node.is_leaf(), text, model, consumed);
    }
}

fn lower_nxos_stp_global_line(text: &str, model: &mut NeutralConfig) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let recognized = matches!(
        tokens.as_slice(),
        ["spanning-tree", "port", "type", "edge" | "network"]
            | [
                "spanning-tree",
                "port",
                "type",
                "edge" | "network",
                "default"
            ]
            | [
                "spanning-tree",
                "port",
                "type",
                "edge",
                "bpduguard" | "bpdufilter"
            ]
            | [
                "spanning-tree",
                "port",
                "type",
                "edge",
                "bpduguard" | "bpdufilter",
                "default"
            ]
            | ["spanning-tree", "loopguard", "default"]
    );
    if recognized {
        model
            .switching_mut()
            .stp
            .get_or_insert_with(StpConfig::default);
    }
    // Keep unmodeled global STP port-type/guard defaults in residual for lossless round-trip.
    false
}

fn lower_nxos_routing_root(
    tree: &Tree,
    child_id: NodeId,
    is_leaf: bool,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if is_leaf && (lower_stp_global_line(text, model) || lower_nxos_stp_global_line(text, model)) {
        consumed.mark(child_id);
        return;
    }
    if text.starts_with("ip as-path access-list ") {
        if is_leaf && ios_family::lower_as_path_list_line(text, model) {
            consumed.mark(child_id);
        }
        return;
    }
    if text.starts_with("ip prefix-list ") {
        if is_leaf && ios_family::lower_prefix_list_line(text, model) {
            consumed.mark(child_id);
            if let Some(pl_name) = text
                .strip_prefix("ip prefix-list ")
                .and_then(|r| r.split_whitespace().next())
            {
                consumed.record_definition(
                    StructureId::new(StructureKind::PrefixList, pl_name),
                    child_id,
                );
            }
        }
        return;
    }
    if ios_family::lower_policy_list_root(
        tree,
        child_id,
        is_leaf,
        text,
        IosDialect::CiscoNxos,
        model,
        consumed,
    ) {
        return;
    }
    if text == "evpn" {
        lower_nxos_evpn_stanza(tree, child_id, model, consumed);
    } else if text.starts_with("no route-map ") {
        if lower_nxos_no_route_map(text, model) {
            consumed.mark(child_id);
        }
    } else if let Some(rest) = text.strip_prefix("router ospf ") {
        lower_nxos_ospf(tree, child_id, rest.trim(), model, consumed);
    } else if let Some(rest) = text.strip_prefix("router bgp ") {
        lower_nxos_bgp(tree, child_id, rest.trim(), model, consumed);
    } else if text.starts_with("track ")
        && is_leaf
        && ios_family::lower_track_line(text, IosDialect::CiscoNxos, model)
    {
        consumed.mark(child_id);
    }
}

fn lower_vrf_stanza(
    tree: &Tree,
    node_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    if vrf_name.is_empty() || vrf_name.contains(char::is_whitespace) {
        return;
    }
    model
        .vrfs
        .entry(vrf_name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: vrf_name.to_string(),
            ..NeutralVrf::default()
        });
    if tree.arena[node_id].children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    for (child_id, text, is_leaf) in ios_family::child_nodes(tree, node_id) {
        if !is_leaf {
            if matches!(
                text,
                "address-family ipv4 unicast" | "address-family ipv6 unicast"
            ) {
                lower_vrf_ipv4_af(tree, child_id, vrf_name, model, consumed);
            }
            continue;
        }
        if let Some(desc) = text.strip_prefix("description ") {
            if let Some(vrf) = model.vrfs.get_mut(vrf_name) {
                vrf.description = Some(desc.trim().to_string());
                consumed.mark(child_id);
            }
        } else if let Some(rd) = text.strip_prefix("rd ") {
            if let Some(vrf) = model.vrfs.get_mut(vrf_name) {
                vrf.route_distinguisher = Some(rd.trim().to_string());
                consumed.mark(child_id);
            }
        } else if let Some(vni) = ios_family::strip_parse::<u32>(text, "vni ") {
            let entry = model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| hier_config_ir::VxlanVniConfig::l3(vni, vrf_name));
            entry.is_l3 = true;
            entry.vrf = Some(vrf_name.to_string());
            consumed.mark(child_id);
        } else if let Some(rest) = text.strip_prefix("ip route ") {
            if lower_static_route(false, vrf_name, rest.trim(), text, model, vendor_ext) {
                consumed.mark(child_id);
            }
        } else if let Some(rest) = text.strip_prefix("ipv6 route ")
            && lower_static_route(true, vrf_name, rest.trim(), text, model, vendor_ext)
        {
            consumed.mark(child_id);
        }
    }
}

fn lower_vrf_ipv4_af(
    tree: &Tree,
    af_id: NodeId,
    vrf_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let all_ok = ios_family::lower_children_with(tree, af_id, consumed, |_, text, _, _| {
        let toks: Vec<&str> = text.split_whitespace().collect();
        match toks.as_slice() {
            ["route-target", dir @ ("import" | "export" | "both"), rt]
            | [
                "route-target",
                dir @ ("import" | "export" | "both"),
                rt,
                "evpn",
            ] => {
                if let Some(vrf) = model.vrfs.get_mut(vrf_name) {
                    if *dir != "export" {
                        vrf.import_route_targets.insert((*rt).to_string());
                    }
                    if *dir != "import" {
                        vrf.export_route_targets.insert((*rt).to_string());
                    }
                }
                true
            }
            _ => false,
        }
    });
    if all_ok {
        consumed.mark(af_id);
    }
}

#[allow(clippy::cognitive_complexity)]
fn lower_vlan_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let no_children = tree.arena[node_id].children.is_empty();
    if no_children && (rest.contains(',') || rest.contains('-')) {
        if let Some(ids) = parse_vlan_list(rest) {
            for vid in ids {
                model
                    .switching_mut()
                    .vlans
                    .entry(vid)
                    .or_insert_with(|| NeutralVlan::new(vid));
            }
            consumed.mark(node_id);
        }
        return;
    }
    let Ok(vlan_id) = rest.parse::<u16>() else {
        return;
    };
    if vlan_id == 0 || vlan_id > 4094 {
        return;
    }
    model
        .switching_mut()
        .vlans
        .entry(vlan_id)
        .or_insert_with(|| NeutralVlan::new(vlan_id));
    if no_children {
        consumed.mark(node_id);
        return;
    }
    let all_ok = ios_family::lower_children_with(tree, node_id, consumed, |_, text, is_leaf, _| {
        if !is_leaf {
            return false;
        }
        if let Some(name) = text.strip_prefix("name ") {
            if let Some(v) = model.switching_mut().vlans.get_mut(&vlan_id) {
                v.name = Some(name.trim().to_string());
            }
            true
        } else if matches!(
            text,
            "state suspend" | "shutdown" | "state active" | "no shutdown"
        ) {
            if let Some(v) = model.switching_mut().vlans.get_mut(&vlan_id) {
                v.active = if matches!(text, "state active" | "no shutdown") {
                    None
                } else {
                    Some(false)
                };
            }
            true
        } else if let Some(mode) = text
            .strip_prefix("private-vlan ")
            .filter(|m| matches!(*m, "primary" | "community" | "isolated"))
        {
            if let Some(v) = model.switching_mut().vlans.get_mut(&vlan_id) {
                v.extensions_mut().private_vlan_mode = Some(mode.to_string());
            }
            true
        } else if let Some(assoc) = text.strip_prefix("private-vlan association ") {
            if let Some(v) = model.switching_mut().vlans.get_mut(&vlan_id) {
                v.extensions_mut().private_vlan_association = Some(assoc.trim().to_string());
            }
            true
        } else if let Some(vni) = ios_family::strip_parse::<u32>(text, "vn-segment ") {
            let entry = model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| hier_config_ir::VxlanVniConfig::l2(vni, vlan_id));
            entry.is_l3 = false;
            entry.vlan = Some(vlan_id);
            true
        } else {
            false
        }
    });
    if all_ok {
        consumed.mark(node_id);
    }
}

#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
fn lower_interface_stanza(
    tree: &Tree,
    node_id: NodeId,
    raw_name: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let name = canonicalize_nxos_interface_name(raw_name);
    if name.is_empty() {
        return;
    }

    let iface = model
        .interfaces
        .entry(name.clone())
        .or_insert_with(|| NeutralInterface::new(&name));

    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }

    let mut vpc_peer_link = false;
    let mut vpc_id: Option<u32> = None;
    let mut has_stp_network = false;
    let mut ospf_area_binding: Option<(String, u32)> = None;
    let mut ospf_cost: Option<u32> = None;
    let mut ospf_passive: Option<bool> = None;
    for child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        if !child.is_leaf() {
            if let Some(group_s) = text.strip_prefix("hsrp ")
                && let Some(id_tok) = group_s.split_whitespace().next()
                && let Ok(group_id) = id_tok.parse::<u16>()
            {
                lower_nxos_hsrp_stanza(tree, child_id, group_id, iface, consumed);
            }
            continue;
        }
        if text.starts_with("hsrp version ") || lower_interface_leaf(text, iface) {
            consumed.mark(child_id);
        } else if let Some(binding) = parse_nxos_interface_ospf_area(text) {
            ospf_area_binding = Some(binding);
            consumed.mark(child_id);
        } else if let Some(cost_s) = text.strip_prefix("ip ospf cost ")
            && let Ok(cost) = cost_s.trim().parse::<u32>()
        {
            ospf_cost = Some(cost);
            consumed.mark(child_id);
        } else if text == "ip ospf passive-interface" {
            ospf_passive = Some(true);
            consumed.mark(child_id);
        } else if text == "no ip ospf passive-interface" {
            ospf_passive = Some(false);
            consumed.mark(child_id);
        } else if text == "spanning-tree port type network" {
            has_stp_network = true;
            let stp = iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default);
            stp.network_port = true;
            stp.portfast = false;
            consumed.mark(child_id);
        } else if text == "vpc peer-link" {
            vpc_peer_link = true;
            consumed.mark(child_id);
        } else if let Some(id_s) = text.strip_prefix("vpc ")
            && let Ok(id) = id_s.trim().parse::<u32>()
        {
            vpc_id = Some(id);
            consumed.mark(child_id);
        }
    }
    let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
    apply_nxos_interface_ospf(
        model,
        &name,
        &iface_vrf,
        ospf_area_binding,
        ospf_cost,
        ospf_passive,
    );
    if has_stp_network {
        model
            .switching_mut()
            .stp
            .get_or_insert_with(StpConfig::default);
    }
    if vpc_peer_link {
        model
            .switching_mut()
            .mlag
            .get_or_insert_with(hier_config_ir::MlagDomain::default)
            .peer_link = Some(name.clone());
    }
    if let Some(id) = vpc_id {
        model
            .switching_mut()
            .mlag
            .get_or_insert_with(hier_config_ir::MlagDomain::default)
            .member_lags
            .insert(id, name);
    }
}

fn lower_nxos_hsrp_stanza(
    tree: &Tree,
    hsrp_id: NodeId,
    group_id: u16,
    iface: &mut NeutralInterface,
    consumed: &mut ConsumedNodes,
) {
    let mut virtual_ip: Option<IpAddr> = None;
    let mut priority = DEFAULT_FHRP_PRIORITY;
    let mut preempt = false;
    let mut hsrp_auth: Option<hier_config_ir::SecretValue> = None;
    let mut any_modeled = false;

    for cid in tree.arena[hsrp_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        if !child.is_leaf() {
            continue;
        }
        let text = child.text.trim();
        let tokens: Vec<&str> = text.split_whitespace().collect();
        match tokens.as_slice() {
            ["ip", ip_s] => {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    virtual_ip = Some(ip);
                    any_modeled = true;
                    consumed.mark(cid);
                }
            }
            ["priority", prio_s, ..] => {
                if let Ok(p) = prio_s.parse::<u16>() {
                    priority = p;
                    any_modeled = true;
                    if tokens.len() == 2 {
                        consumed.mark(cid);
                    }
                }
            }
            ["preempt", ..] => {
                preempt = true;
                any_modeled = true;
                consumed.mark(cid);
            }
            ["authentication", "text", secret] => {
                hsrp_auth = Some(hier_config_ir::SecretValue::new(*secret));
                any_modeled = true;
                consumed.mark(cid);
            }
            // Leave other unmodeled HSRP sub-commands unconsumed so `ResidualConfig`
            // preserves them losslessly under `hsrp <group>`.
            _ => {}
        }
    }

    if any_modeled {
        let vip = virtual_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        if let Some(existing) = iface
            .protocols_mut()
            .fhrp_groups
            .iter_mut()
            .find(|g| g.protocol == FhrpProtocol::Hsrp && g.group_id == group_id)
        {
            if virtual_ip.is_some() {
                existing.virtual_ip = vip;
            }
            if priority != DEFAULT_FHRP_PRIORITY {
                existing.priority = priority;
            }
            if preempt {
                existing.preempt = true;
            }
            if hsrp_auth.is_some() {
                existing.auth = hsrp_auth;
            }
        } else {
            iface
                .protocols_mut()
                .fhrp_groups
                .push(FirstHopRedundancyGroup {
                    protocol: FhrpProtocol::Hsrp,
                    group_id,
                    virtual_ip: vip,
                    priority,
                    preempt,
                    auth: hsrp_auth,
                    virtual_mac: None,
                });
        }
    }
}

fn emit_nxos_fhrp_lines(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let mut groups = iface.fhrp_groups().to_vec();
    groups.sort_by_key(|g| (g.protocol, g.group_id, g.virtual_ip));
    let mut e = ios_family::Emitter::new(tree, false);
    e.flag(
        parent,
        groups.iter().any(|g| g.protocol == FhrpProtocol::Hsrp),
        "hsrp version 2",
    )?;
    for g in groups {
        match g.protocol {
            FhrpProtocol::Hsrp => {
                let hsrp_node = e.line(parent, &format!("hsrp {}", g.group_id))?;
                e.flag(hsrp_node, g.preempt, "preempt")?;
                if g.priority != DEFAULT_FHRP_PRIORITY {
                    e.line(hsrp_node, &format!("priority {}", g.priority))?;
                }
                if g.virtual_ip != IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                    e.line(hsrp_node, &format!("ip {}", g.virtual_ip))?;
                }
                e.opt_fmt(hsrp_node, g.auth.as_ref(), |sec| {
                    format!("authentication text {}", sec.reveal())
                })?;
            }
            FhrpProtocol::Vrrp => {
                e.line(parent, &format!("vrrp {} ip {}", g.group_id, g.virtual_ip))?;
                if g.priority != DEFAULT_FHRP_PRIORITY {
                    e.line(
                        parent,
                        &format!("vrrp {} priority {}", g.group_id, g.priority),
                    )?;
                }
                e.flag(parent, g.preempt, &format!("vrrp {} preempt", g.group_id))?;
            }
            FhrpProtocol::ActiveGateway => {}
        }
    }
    Ok(())
}

fn lower_interface_leaf(text: &str, iface: &mut NeutralInterface) -> bool {
    ios_family::lower_interface_l3_leaf(text, iface, IosDialect::CiscoNxos)
        || lower_fhrp_line(text, iface)
        || lower_tunnel_line(text, iface)
        || lower_vlan_rewrite_line(text, iface)
        || lower_stp_interface_line(text, iface)
        || lower_nxos_stp_interface_line(text, iface)
        || lower_interface_pbr_leaf(text, iface)
        || ios_family::lower_interface_l2_and_acl_leaf(text, iface, IosDialect::CiscoNxos)
        || ios_family::lower_interface_services_leaf(text, iface, IosDialect::CiscoNxos)
}

fn lower_nxos_stp_interface_line(text: &str, iface: &mut NeutralInterface) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    match tokens.as_slice() {
        [
            "spanning-tree",
            "port",
            "type",
            "edge",
            kind @ ("trunk" | "bpdufilter" | "bpduguard"),
        ] => {
            let stp = iface
                .protocols_mut()
                .stp
                .get_or_insert_with(StpInterfaceConfig::default);
            stp.portfast = true;
            stp.network_port = false;
            stp.bpdu_filter |= *kind == "bpdufilter";
            stp.bpdu_guard |= *kind == "bpduguard";
            true
        }
        ["spanning-tree", "port", "type", "normal"] => {
            if let Some(stp) = iface
                .protocols
                .as_mut()
                .and_then(|p| std::sync::Arc::make_mut(p).stp.as_mut())
            {
                stp.portfast = false;
                stp.network_port = false;
            }
            true
        }
        ["spanning-tree", "bpduguard", "disable"] => {
            if let Some(stp) = iface
                .protocols
                .as_mut()
                .and_then(|p| std::sync::Arc::make_mut(p).stp.as_mut())
            {
                stp.bpdu_guard = false;
            }
            true
        }
        ["spanning-tree", "guard", "none"] => {
            if let Some(stp) = iface
                .protocols
                .as_mut()
                .and_then(|p| std::sync::Arc::make_mut(p).stp.as_mut())
            {
                stp.root_guard = false;
                stp.loop_guard = false;
            }
            true
        }
        _ => false,
    }
}

fn lower_static_route(
    is_v6: bool,
    vrf: &str,
    rest: &str,
    _line_text: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
) -> bool {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() < 2 {
        return false;
    }
    let prefix = if is_v6 {
        let Ok(p) = tokens[0].parse::<Ipv6Prefix>() else {
            return false;
        };
        IpPrefix::V6(p)
    } else {
        let Ok(p) = tokens[0].parse::<Ipv4Prefix>() else {
            return false;
        };
        IpPrefix::V4(p)
    };
    let Some((next_hop, admin_distance, tag, track_id, route_name)) =
        ios_family::parse_route_tail_with_name(&tokens[1..], IosDialect::CiscoNxos)
    else {
        return false;
    };
    let route = StaticRoute {
        vrf: vrf.to_string(),
        prefix,
        next_hop,
        admin_distance,
        tag,
        track_id,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    };
    if let Some(name) = route_name
        && let Ok(base) = ios_family::format_cidr_static_route(&route, IosDialect::CiscoNxos)
    {
        vendor_ext
            .get_or_insert_with(|| {
                Box::new(hier_config_ir::VendorExtension::for_platform(
                    Platform::CiscoNxos,
                ))
            })
            .data_mut()
            .extra_attributes
            .insert(format!("static_route_name:{vrf}:{base}"), name);
    }
    model.routing_mut().static_routes.push(route);
    true
}

// ---------------------------------------------------------------------------
// Emission helpers
// ---------------------------------------------------------------------------

fn emit_vrfs_and_vrf_routes(
    tree: &mut Tree,
    model: &NeutralConfig,
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    let mut vrf_names: BTreeSet<String> = model.vrfs.keys().cloned().collect();
    vrf_names.extend(
        model
            .routing
            .static_routes
            .iter()
            .filter(|r| r.vrf != DEFAULT_VRF)
            .map(|r| r.vrf.clone()),
    );
    let mut e = ios_family::Emitter::new(tree, false);
    for vrf_name in vrf_names {
        let node = e.line(e.tree.root, &format!("vrf context {vrf_name}"))?;
        if let Some(vrf) = model.vrfs.get(&vrf_name) {
            e.opt_str(node, vrf.description.as_deref(), "description")?;
            e.opt_str(node, vrf.route_distinguisher.as_deref(), "rd")?;
            if !vrf.import_route_targets.is_empty() || !vrf.export_route_targets.is_empty() {
                let af_node = e.line(node, "address-family ipv4 unicast")?;
                for rt in &vrf.import_route_targets {
                    e.line(af_node, &format!("route-target import {rt}"))?;
                }
                for rt in &vrf.export_route_targets {
                    e.line(af_node, &format!("route-target export {rt}"))?;
                }
            }
        }
        if let Some(vni) = model
            .vxlan_vnis()
            .into_iter()
            .flat_map(BTreeMap::values)
            .find(|v| v.is_l3 && v.vrf.as_deref() == Some(vrf_name.as_str()))
        {
            e.line(node, &format!("vni {}", vni.vni))?;
        }
        for route in model
            .routing
            .static_routes
            .iter()
            .filter(|r| r.vrf == vrf_name)
        {
            let base = ios_family::format_cidr_static_route(route, IosDialect::CiscoNxos)?;
            let route_name = vendor_ext
                .and_then(|ext| {
                    ext.data()
                        .extra_attributes
                        .get(&format!("static_route_name:{vrf_name}:{base}"))
                })
                .map(String::as_str);
            e.line(
                node,
                &ios_family::format_cidr_static_route_with_name(
                    route,
                    IosDialect::CiscoNxos,
                    route_name,
                )?,
            )?;
        }
    }
    Ok(())
}

fn emit_interfaces(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for iface in model.interfaces.values() {
        let node = ios_family::add_line_f(tree, tree.root, &format!("interface {}", iface.name))?;
        emit_interface_l2_and_meta(tree, node, iface)?;
        ios_family::emit_interface_l3_and_acls(tree, node, iface, IosDialect::CiscoNxos)?;
        emit_nxos_interface_ospf(tree, node, iface, model)?;
        emit_nxos_interface_isis(tree, node, iface)?;
        emit_ios_eos_interface_ospf_network_type(
            tree,
            node,
            &iface.name,
            iface.vrf().unwrap_or(DEFAULT_VRF),
            model,
            false,
        )?;
        if let Some(mlag) = model.mlag() {
            if mlag.peer_link.as_deref() == Some(iface.name.as_str()) {
                ios_family::add_line_f(tree, node, "vpc peer-link")?;
            }
            for (&id, member) in &mlag.member_lags {
                if member == &iface.name {
                    ios_family::add_line_f(tree, node, &format!("vpc {id}"))?;
                }
            }
        }
    }
    Ok(())
}

fn emit_interface_l2_and_meta(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    e.opt_str(node, iface.description.as_deref(), "description")?;
    e.opt_str(node, iface.vrf(), "vrf member")?;
    e.opt(node, iface.mtu, "mtu")?;
    ios_family::emit_interface_switchport_and_bundle(
        e.tree,
        node,
        iface,
        false,
        IosDialect::CiscoNxos,
    )?;
    emit_vlan_rewrite_line(e.tree, node, iface, false)?;
    emit_nxos_fhrp_lines(e.tree, node, iface)?;
    emit_tunnel_lines(e.tree, node, iface)?;
    emit_stp_interface_lines(e.tree, node, iface)?;
    crate::eigrp_rip_codecs::emit_interface_eigrp_metrics(e.tree, node, iface, false)?;
    crate::ipv6_routing_codecs::emit_nxos_interface_ospfv3(e.tree, node, iface)?;
    emit_nxos_interface_services(e.tree, node, iface)
}

fn emit_nxos_interface_services(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    let Some(svc) = iface.services() else {
        return Ok(());
    };
    let mut e = ios_family::Emitter::new(tree, false);
    for helper in &svc.dhcp_helpers {
        e.line(node, &format!("ip dhcp relay address {}", helper.address))?;
    }
    e.flags(
        node,
        &[
            (svc.ip_redirects == Some(false), "no ip redirects"),
            (svc.ipv6_redirects == Some(false), "no ipv6 redirects"),
        ],
    )?;
    e.opt_str(node, svc.speed.as_deref(), "speed")?;
    for fm in &svc.flow_monitors {
        e.line(node, fm)?;
    }
    e.opt_str(
        node,
        svc.switchport_description.as_deref(),
        "switchport description",
    )?;
    Ok(())
}

fn emit_global_static_routes(
    tree: &mut Tree,
    routes: &[StaticRoute],
    vendor_ext: Option<&hier_config_ir::VendorExtension>,
) -> Result<(), RenderError> {
    for route in routes.iter().filter(|r| r.vrf == DEFAULT_VRF) {
        let base = ios_family::format_cidr_static_route(route, IosDialect::CiscoNxos)?;
        let route_name = vendor_ext
            .and_then(|ext| {
                ext.data()
                    .extra_attributes
                    .get(&format!("static_route_name:{DEFAULT_VRF}:{base}"))
            })
            .map(String::as_str);
        let line = ios_family::format_cidr_static_route_with_name(
            route,
            IosDialect::CiscoNxos,
            route_name,
        )?;
        ios_family::add_line_f(tree, tree.root, &line)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// NX-OS route-map, router bgp, and track
// ---------------------------------------------------------------------------

fn lower_nxos_bgp_common_child(
    tree: &Tree,
    cid: NodeId,
    line: &str,
    proc: &mut BgpProcess,
    consumed: &mut ConsumedNodes,
) -> Option<bool> {
    if let Some(rid_s) = line.strip_prefix("router-id ")
        && let Ok(rid) = rid_s.trim().parse::<Ipv4Addr>()
    {
        proc.router_id = Some(rid);
        consumed.mark(cid);
        return Some(true);
    }
    match line {
        "bestpath med missing-as-worst" => {
            proc.bestpath_med_missing_as_worst = true;
            consumed.mark(cid);
            return Some(true);
        }
        "bestpath med deterministic" | "bgp deterministic-med" => {
            proc.deterministic_med = true;
            consumed.mark(cid);
            return Some(true);
        }
        "bestpath med always-compare-med" | "bgp always-compare-med" => {
            proc.always_compare_med = true;
            consumed.mark(cid);
            return Some(true);
        }
        "address-family ipv4 unicast" => {
            let ok = lower_nxos_bgp_af(tree, cid, proc, consumed);
            if ok {
                consumed.mark(cid);
            }
            return Some(ok);
        }
        "address-family ipv6 unicast" => {
            let ok = crate::ipv6_routing_codecs::lower_nxos_bgp_ipv6_af(tree, cid, proc, consumed);
            if ok {
                consumed.mark(cid);
            }
            return Some(ok);
        }
        _ => {}
    }
    if let Some(lp_s) = line.strip_prefix("default-local-preference ")
        && let Ok(lp) = lp_s.trim().parse::<u32>()
    {
        proc.default_local_preference = Some(lp);
        consumed.mark(cid);
        return Some(true);
    }
    if let Some((peer_ip, inline_remote_as)) = parse_nxos_bgp_neighbor_header(line) {
        let ok = lower_nxos_bgp_neighbor_stanza(tree, cid, peer_ip, proc, consumed);
        if ok {
            consumed.mark(cid);
        }
        if let Some(ras) = inline_remote_as {
            let nbr = proc
                .neighbors
                .entry(peer_ip)
                .or_insert_with(|| BgpNeighbor::new(peer_ip));
            if nbr.remote_as.is_none() {
                nbr.remote_as = Some(ras);
            }
        }
        return Some(ok);
    }
    if let Some(tmpl_name) = line.strip_prefix("template peer ").map(str::trim)
        && !tmpl_name.is_empty()
    {
        lower_nxos_bgp_template_peer(tree, cid, tmpl_name, proc);
        return Some(false);
    }
    None
}

fn lower_nxos_bgp(
    tree: &Tree,
    node_id: NodeId,
    as_s: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Ok(local_as) = as_s.parse::<u32>() else {
        return;
    };
    let mut proc = BgpProcess::new(local_as);
    // Cisco NX-OS redistributes both eBGP and iBGP routes into IGPs by default (LV#24).
    proc.redistribute_internal = true;
    let mut vrf_procs: Vec<BgpProcess> = Vec::new();
    let mut all_ok = true;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let line = child.text.trim();
        if let Some(ok) = lower_nxos_bgp_common_child(tree, cid, line, &mut proc, consumed) {
            all_ok &= ok;
        } else if let Some(cid_s) = line
            .strip_prefix("confederation identifier ")
            .or_else(|| line.strip_prefix("bgp confederation identifier "))
            && let Ok(confed_id) = cid_s.trim().parse::<u32>()
        {
            proc.confederation_id = Some(confed_id);
            consumed.mark(cid);
        } else if let Some(peers_s) = line
            .strip_prefix("confederation peers ")
            .or_else(|| line.strip_prefix("bgp confederation peers "))
        {
            if ios_family::parse_confederation_peers(peers_s, &mut proc.confederation_peers) {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
        } else if line == "bestpath as-path multipath-relax" {
            proc.multipath_relax = true;
            consumed.mark(cid);
        } else if let Some(vrf_s) = line.strip_prefix("vrf ")
            && !vrf_s.trim().is_empty()
        {
            let vrf_name = vrf_s.trim();
            let mut vrf_proc = BgpProcess::new(local_as);
            vrf_proc.vrf = vrf_name.to_string();
            vrf_proc.redistribute_internal = true;
            let mut vrf_ok = true;
            for vcid in tree.arena[cid].children.iter() {
                if let Some(vchild) = tree.get(vcid) {
                    vrf_ok &= lower_nxos_bgp_common_child(
                        tree,
                        vcid,
                        vchild.text.trim(),
                        &mut vrf_proc,
                        consumed,
                    )
                    .unwrap_or(false);
                }
            }
            if vrf_ok {
                consumed.mark(cid);
            } else {
                all_ok = false;
            }
            vrf_procs.push(vrf_proc);
        } else {
            all_ok = false;
        }
    }
    proc.resolve_peer_group_inheritance();
    for vp in &mut vrf_procs {
        for nbr in vp.neighbors.values_mut() {
            if let Some(pg_name) = nbr.peer_group.as_deref()
                && !vp.peer_groups.contains_key(pg_name)
                && let Some(gpg) = proc.peer_groups.get(pg_name)
            {
                nbr.apply_peer_group(gpg);
            }
        }
        vp.resolve_peer_group_inheritance();
    }
    if all_ok {
        consumed.mark(node_id);
    }
    model.routing_mut().bgp_processes.push(proc);
    model.routing_mut().bgp_processes.extend(vrf_procs);
}

#[allow(clippy::cognitive_complexity)]
fn lower_nxos_bgp_af(
    tree: &Tree,
    af_id: NodeId,
    proc: &mut BgpProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    ios_family::lower_children_with(tree, af_id, consumed, |_, af_line, _, _| {
        if let Some(net_s) = af_line.strip_prefix("network ") {
            let net_toks: Vec<&str> = net_s.split_whitespace().collect();
            return match net_toks.as_slice() {
                [cidr] | [cidr, "route-map", _] => cidr.parse::<IpPrefix>().is_ok_and(|p| {
                    let canon = p.canonical();
                    proc.networks.push(canon);
                    if let Some(&rm) = net_toks.get(2) {
                        proc.network_policies.insert(canon, rm.to_string());
                    }
                    true
                }),
                _ => false,
            };
        }
        if let Some(mp_s) = af_line.strip_prefix("maximum-paths ") {
            let mp_tokens: Vec<&str> = mp_s.split_whitespace().collect();
            return match mp_tokens.as_slice() {
                [n_s] => n_s.parse().is_ok_and(|n| {
                    proc.maximum_paths = Some(n);
                    true
                }),
                ["ibgp", n_s] => n_s.parse().is_ok_and(|n| {
                    proc.maximum_paths_ibgp = Some(n);
                    true
                }),
                ["eibgp", n_s] => n_s.parse().is_ok_and(|n| {
                    proc.maximum_paths_eibgp = Some(n);
                    true
                }),
                _ => false,
            };
        }
        if let Some(dist_s) = af_line.strip_prefix("distance ") {
            let dist_tokens: Vec<&str> = dist_s.split_whitespace().collect();
            if let [e_s, i_s, l_s] = dist_tokens.as_slice()
                && let (Ok(e), Ok(i), Ok(l)) = (e_s.parse(), i_s.parse(), l_s.parse())
            {
                proc.distance_ebgp = Some(e);
                proc.distance_ibgp = Some(i);
                proc.distance_local = Some(l);
                return true;
            }
            return false;
        }
        if let Some(lp) = ios_family::strip_parse::<u32>(af_line, "default-local-preference ") {
            proc.default_local_preference = Some(lp);
            return true;
        }
        if let Some(rest) = af_line.strip_prefix("redistribute ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            let rm = toks
                .windows(2)
                .find_map(|w| (w[0] == "route-map").then(|| w[1].to_string()));
            let slot: Option<(&mut bool, &mut Option<String>)> = match toks.first().copied() {
                Some("direct") => Some((
                    &mut proc.redistribute_connected,
                    &mut proc.redistribute_connected_policy,
                )),
                Some("static") => Some((
                    &mut proc.redistribute_static,
                    &mut proc.redistribute_static_policy,
                )),
                Some("ospf") => Some((
                    &mut proc.redistribute_ospf,
                    &mut proc.redistribute_ospf_policy,
                )),
                Some("rip") => Some((
                    &mut proc.redistribute_rip,
                    &mut proc.redistribute_rip_policy,
                )),
                Some("eigrp") => Some((
                    &mut proc.redistribute_eigrp,
                    &mut proc.redistribute_eigrp_policy,
                )),
                _ => None,
            };
            if let Some((flag, policy_slot)) = slot {
                *flag = true;
                if rm.is_some() {
                    *policy_slot = rm;
                }
                return true;
            }
        }
        false
    })
}

fn lower_nxos_bgp_neighbor_stanza(
    tree: &Tree,
    cid: NodeId,
    peer_ip: IpAddr,
    proc: &mut BgpProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut nbr = BgpNeighbor::new(peer_ip);
    let nbr_ok =
        ios_family::lower_children_with(tree, cid, consumed, |ncid, nline, _, consumed| {
            if nline == "address-family ipv6 unicast"
                && let IpAddr::V6(v6_peer) = peer_ip
            {
                crate::ipv6_routing_codecs::lower_nxos_bgp_neighbor_ipv6_af(
                    tree, ncid, v6_peer, proc, consumed,
                )
            } else {
                lower_nxos_bgp_neighbor_line(tree, ncid, nline, &mut nbr, consumed)
            }
        });
    proc.neighbors.insert(peer_ip, nbr);
    nbr_ok
}

fn lower_nxos_bgp_neighbor_line(
    tree: &Tree,
    ncid: NodeId,
    nline: &str,
    nbr: &mut BgpNeighbor,
    consumed: &mut ConsumedNodes,
) -> bool {
    if let Some(ok) =
        ios_family::lower_block_bgp_peer_line_common!(nbr, nline, canonicalize_nxos_interface_name)
    {
        return ok;
    }
    match nline {
        "remove-private-as" => {
            nbr.remove_private_as = true;
            return true;
        }
        "address-family ipv4 unicast" | "address-family ipv6 unicast" => {
            if nline == "address-family ipv4 unicast" && nbr.peer_ip.is_ipv6() {
                nbr.activated = Some(true);
            }
            return lower_nxos_bgp_neighbor_af(tree, ncid, nbr, consumed);
        }
        _ => {}
    }
    if let Some(pg) = nline.strip_prefix("inherit peer ").map(str::trim)
        && !pg.is_empty()
        && !pg.contains(char::is_whitespace)
    {
        nbr.peer_group = Some(pg.to_string());
    }
    false
}

fn lower_nxos_bgp_template_peer(tree: &Tree, cid: NodeId, tmpl_name: &str, proc: &mut BgpProcess) {
    let mut dummy = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    dummy.send_community = false;
    let mut scratch = ConsumedNodes::new();
    for (tcid, tline, _) in ios_family::child_nodes(tree, cid) {
        let _ = lower_nxos_bgp_neighbor_line(tree, tcid, tline, &mut dummy, &mut scratch);
    }
    if let Some(parent_pg) = dummy
        .peer_group
        .as_deref()
        .and_then(|n| proc.peer_groups.get(n))
        .cloned()
    {
        dummy.apply_peer_group(&parent_pg);
    }
    let pg = proc
        .peer_groups
        .entry(tmpl_name.to_string())
        .or_insert_with(|| hier_config_ir::BgpPeerGroup::new(tmpl_name));
    pg.remote_as = dummy.remote_as.or(pg.remote_as);
    pg.description = dummy.description.or_else(|| pg.description.take());
    pg.update_source = dummy.update_source.or_else(|| pg.update_source.take());
    pg.ebgp_multihop = dummy.ebgp_multihop.or(pg.ebgp_multihop);
    pg.import_policy = dummy.import_policy.or_else(|| pg.import_policy.take());
    pg.export_policy = dummy.export_policy.or_else(|| pg.export_policy.take());
    pg.next_hop_self |= dummy.next_hop_self;
    pg.route_reflector_client |= dummy.route_reflector_client;
    pg.send_community |= dummy.send_community;
    pg.default_originate |= dummy.default_originate;
    pg.default_originate_route_map = dummy
        .default_originate_route_map
        .or_else(|| pg.default_originate_route_map.take());
    pg.allowas_in = dummy.allowas_in.or(pg.allowas_in);
    pg.maximum_prefix = dummy.maximum_prefix.or(pg.maximum_prefix);
    pg.remove_private_as |= dummy.remove_private_as;
    pg.weight = dummy.weight.or(pg.weight);
    pg.enabled = dummy.enabled.or(pg.enabled);
}

fn lower_nxos_bgp_neighbor_af(
    tree: &Tree,
    ncid: NodeId,
    nbr: &mut BgpNeighbor,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut af_ok = true;
    for af_id in tree.arena[ncid].children.iter() {
        let Some(af_n) = tree.get(af_id) else {
            continue;
        };
        let toks: Vec<&str> = af_n.text.split_whitespace().collect();
        let ok = ios_family::lower_block_bgp_peer_af_common!(nbr, toks.as_slice()).unwrap_or_else(
            || match toks.as_slice() {
                ["route-map", name, "in"] => {
                    nbr.import_policy = Some((*name).to_string());
                    true
                }
                ["route-map", name, "out"] => {
                    nbr.export_policy = Some((*name).to_string());
                    true
                }
                ["send-community"] | ["send-community", "standard" | "both" | "extended"] => {
                    nbr.send_community = true;
                    true
                }
                ["default-originate", "route-map", rm] => {
                    nbr.default_originate = true;
                    nbr.default_originate_route_map = Some((*rm).to_string());
                    true
                }
                _ => false,
            },
        );
        if ok {
            consumed.mark(af_id);
        } else {
            af_ok = false;
        }
    }
    af_ok
}

fn emit_nxos_bgp_scope(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    model: &NeutralConfig,
    is_vrf: bool,
) -> Result<(), RenderError> {
    if is_vrf {
        if let Some(rid) = proc.router_id {
            ios_family::add_line_f(tree, parent_id, &format!("router-id {rid}"))?;
        }
        ios_family::emit_bgp_nxos_med_and_lp(tree, parent_id, proc)?;
    } else {
        ios_family::emit_bgp_process_knobs(tree, parent_id, proc, IosDialect::CiscoNxos)?;
    }
    emit_nxos_bgp_ipv4_af(tree, parent_id, proc, model)?;
    crate::ipv6_routing_codecs::emit_nxos_bgp_ipv6_af(tree, parent_id, proc)?;
    for nbr in proc.neighbors.values() {
        let v6_nbr = match nbr.peer_ip {
            IpAddr::V6(v6) => proc.ipv6_unicast.as_ref().and_then(|c| c.neighbor(v6)),
            IpAddr::V4(_) => None,
        };
        emit_nxos_bgp_neighbor(tree, parent_id, nbr, v6_nbr)?;
    }
    Ok(())
}

fn emit_nxos_bgp_processes(
    tree: &mut Tree,
    procs: &[BgpProcess],
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for proc in procs.iter().filter(|p| p.vrf == DEFAULT_VRF) {
        let bgp_id =
            ios_family::add_line_f(tree, tree.root, &format!("router bgp {}", proc.local_as))?;
        emit_nxos_bgp_scope(tree, bgp_id, proc, model, false)?;
        for vrf_proc in procs
            .iter()
            .filter(|vp| vp.local_as == proc.local_as && vp.vrf != DEFAULT_VRF)
        {
            let vrf_id = ios_family::add_line_f(tree, bgp_id, &format!("vrf {}", vrf_proc.vrf))?;
            emit_nxos_bgp_scope(tree, vrf_id, vrf_proc, model, true)?;
        }
    }
    Ok(())
}

fn emit_nxos_bgp_ipv4_af(
    tree: &mut Tree,
    parent_id: NodeId,
    proc: &BgpProcess,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let has_distance = proc.distance_ebgp.is_some()
        || proc.distance_ibgp.is_some()
        || proc.distance_local.is_some();
    if proc.networks.is_empty()
        && proc.maximum_paths.is_none()
        && proc.maximum_paths_ibgp.is_none()
        && proc.maximum_paths_eibgp.is_none()
        && !has_distance
        && !proc.redistribute_connected
        && !proc.redistribute_static
        && !proc.redistribute_ospf
        && !proc.redistribute_rip
        && !proc.redistribute_eigrp
    {
        return Ok(());
    }
    let af_id = tree.add_child(parent_id, "address-family ipv4 unicast", false, false)?;
    ios_family::emit_bgp_maximum_paths(tree, af_id, proc, IosDialect::CiscoNxos)?;
    ios_family::emit_bgp_distance(tree, af_id, proc, IosDialect::CiscoNxos)?;
    ios_family::emit_bgp_networks(tree, af_id, proc, IosDialect::CiscoNxos)?;
    let eigrp_asn = model
        .routing
        .eigrp_processes
        .iter()
        .find(|ep| ep.vrf == proc.vrf)
        .map_or(1, |ep| ep.asn);
    ios_family::emit_bgp_redistributions(
        tree,
        af_id,
        proc,
        IosDialect::CiscoNxos,
        Some("1"),
        Some(eigrp_asn),
    )
}

fn emit_nxos_bgp_neighbor(
    tree: &mut Tree,
    bgp_id: NodeId,
    nbr: &BgpNeighbor,
    v6_nbr: Option<&hier_config_ir::BgpIpv6Neighbor>,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    let nbr_id = e.line(bgp_id, &format!("neighbor {}", nbr.peer_ip))?;
    e.opt(nbr_id, nbr.remote_as, "remote-as")?;
    e.opt_str(nbr_id, nbr.description.as_deref(), "description")?;
    e.opt_str(nbr_id, nbr.update_source.as_deref(), "update-source")?;
    e.opt(nbr_id, nbr.ebgp_multihop, "ebgp-multihop")?;
    if let Some(las) = nbr.local_as {
        let mut line = format!("local-as {las}");
        if nbr.local_as_no_prepend {
            line.push_str(" no-prepend");
        }
        if nbr.local_as_replace_as {
            line.push_str(" replace-as");
        }
        e.line(nbr_id, &line)?;
    }
    e.flags(
        nbr_id,
        &[
            (nbr.extended_nexthop, "capability extended-nexthop"),
            (nbr.remove_private_as, "remove-private-as"),
            (!nbr.is_enabled(), "shutdown"),
        ],
    )?;
    if let Some(v6) = v6_nbr {
        if nbr.activated == Some(true) {
            emit_nxos_bgp_neighbor_af(e.tree, nbr_id, nbr)?;
        }
        crate::ipv6_routing_codecs::emit_nxos_bgp_neighbor_ipv6_af(e.tree, nbr_id, v6)
    } else {
        emit_nxos_bgp_neighbor_af(e.tree, nbr_id, nbr)
    }
}

fn emit_nxos_bgp_neighbor_af(
    tree: &mut Tree,
    nbr_id: NodeId,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    let mut e = ios_family::Emitter::new(tree, false);
    let af_id = e.line(nbr_id, "address-family ipv4 unicast")?;
    e.opt_fmt(af_id, nbr.import_policy.as_deref(), |rm| {
        format!("route-map {rm} in")
    })?;
    e.opt_fmt(af_id, nbr.export_policy.as_deref(), |rm| {
        format!("route-map {rm} out")
    })?;
    e.flags(
        af_id,
        &[
            (nbr.next_hop_self, "next-hop-self"),
            (nbr.route_reflector_client, "route-reflector-client"),
            (nbr.send_community, "send-community"),
            (
                nbr.soft_reconfiguration_inbound_always,
                "soft-reconfiguration inbound always",
            ),
            (
                !nbr.soft_reconfiguration_inbound_always && nbr.soft_reconfiguration_inbound,
                "soft-reconfiguration inbound",
            ),
        ],
    )?;
    if nbr.default_originate {
        let line = nbr.default_originate_route_map.as_ref().map_or_else(
            || "default-originate".to_string(),
            |rm| format!("default-originate route-map {rm}"),
        );
        e.line(af_id, &line)?;
    }
    e.opt(af_id, nbr.allowas_in, "allowas-in")?;
    e.flag(af_id, nbr.as_override, "as-override")?;
    if let Some(mp) = nbr.maximum_prefix {
        e.line(af_id, &ios_family::format_bgp_maximum_prefix(mp))?;
    }
    e.opt(af_id, nbr.weight, "weight")
}

fn apply_nxos_interface_ospf(
    model: &mut NeutralConfig,
    iface_name: &str,
    iface_vrf: &str,
    ospf_area_binding: Option<(String, u32)>,
    ospf_cost: Option<u32>,
    ospf_passive: Option<bool>,
) {
    let proc = if let Some((pid, area_id)) = ospf_area_binding {
        let proc = ensure_nxos_ospf_process(model, &pid, iface_vrf);
        proc.interface_areas.insert(iface_name.to_owned(), area_id);
        proc.areas.entry(area_id).or_insert(OspfArea {
            id: area_id,
            stub: false,
            nssa: false,
        });
        proc
    } else if (ospf_cost.is_some() || ospf_passive.is_some())
        && let Some(proc) = model
            .routing_mut()
            .ospf_processes
            .iter_mut()
            .find(|p| p.vrf == iface_vrf)
    {
        proc
    } else {
        return;
    };
    if let Some(cost) = ospf_cost {
        proc.interface_costs.insert(iface_name.to_owned(), cost);
    }
    match ospf_passive {
        Some(true) => {
            proc.passive_interfaces.insert(iface_name.to_owned());
        }
        Some(false) => {
            proc.active_interfaces.insert(iface_name.to_owned());
        }
        None => {}
    }
}

fn ensure_nxos_ospf_process<'a>(
    model: &'a mut NeutralConfig,
    process_id: &str,
    vrf: &str,
) -> &'a mut OspfProcess {
    if let Some(idx) = model
        .routing
        .ospf_processes
        .iter()
        .position(|p| p.process_id == process_id && p.vrf == vrf)
    {
        return &mut model.routing_mut().ospf_processes[idx];
    }
    let mut proc = OspfProcess::new(process_id);
    proc.vrf = vrf.to_string();
    model.routing_mut().ospf_processes.push(proc);
    let last = model.routing.ospf_processes.len() - 1;
    &mut model.routing_mut().ospf_processes[last]
}

fn parse_nxos_interface_ospf_area(text: &str) -> Option<(String, u32)> {
    let rest = text.strip_prefix("ip router ospf ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() >= 3 && tokens[1] == "area" {
        let area_id = parse_ospf_area(tokens[2])?;
        return Some((tokens[0].to_string(), area_id));
    }
    None
}

fn lower_nxos_ospf(
    tree: &Tree,
    node_id: NodeId,
    process_id: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if process_id.is_empty() || process_id.contains(char::is_whitespace) {
        return;
    }
    let _ = ensure_nxos_ospf_process(model, process_id, DEFAULT_VRF);
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    lower_nxos_ospf_children(tree, &children, process_id, DEFAULT_VRF, model, consumed);
}

fn lower_nxos_ospf_children(
    tree: &Tree,
    children: &[NodeId],
    process_id: &str,
    vrf: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for &child_id in children {
        let Some(child) = tree.get(child_id) else {
            continue;
        };
        let text = child.text.trim();
        if let Some(vrf_name) = text.strip_prefix("vrf ") {
            let vrf_name = vrf_name.trim();
            if !vrf_name.is_empty() && !vrf_name.contains(char::is_whitespace) {
                let _ = ensure_nxos_ospf_process(model, process_id, vrf_name);
                let sub: Vec<NodeId> = child.children.iter().collect();
                if sub.is_empty() {
                    consumed.mark(child_id);
                } else {
                    lower_nxos_ospf_children(tree, &sub, process_id, vrf_name, model, consumed);
                    if sub.iter().all(|&sid| consumed.is_consumed(sid)) {
                        consumed.mark(child_id);
                    }
                }
                continue;
            }
        }
        if text == "address-family ipv4 unicast" || text == "address-family ipv4" {
            let sub: Vec<NodeId> = child.children.iter().collect();
            if sub.is_empty() {
                consumed.mark(child_id);
            } else {
                lower_nxos_ospf_children(tree, &sub, process_id, vrf, model, consumed);
                if sub.iter().all(|&sid| consumed.is_consumed(sid)) {
                    consumed.mark(child_id);
                }
            }
            continue;
        }
        if !child.is_leaf() {
            continue;
        }
        let idx = model
            .routing
            .ospf_processes
            .iter()
            .position(|p| p.process_id == process_id && p.vrf == vrf)
            .unwrap_or_else(|| {
                let mut p = OspfProcess::new(process_id);
                p.vrf = vrf.to_string();
                model.routing_mut().ospf_processes.push(p);
                model.routing.ospf_processes.len() - 1
            });
        let mut placeholder = OspfProcess::new(process_id);
        placeholder.vrf = vrf.to_string();
        let mut proc = std::mem::replace(&mut model.routing_mut().ospf_processes[idx], placeholder);
        let handled = if let Some(rid_s) = text.strip_prefix("router-id ") {
            rid_s.trim().parse::<Ipv4Addr>().is_ok_and(|rid| {
                proc.router_id = Some(rid);
                true
            })
        } else if text == "passive-interface default" {
            proc.passive_interface_default = true;
            true
        } else if let Some(iface_s) = text.strip_prefix("passive-interface ") {
            proc.passive_interfaces
                .insert(canonicalize_nxos_interface_name(iface_s.trim()));
            true
        } else if let Some(iface_s) = text.strip_prefix("no passive-interface ") {
            proc.active_interfaces
                .insert(canonicalize_nxos_interface_name(iface_s.trim()));
            true
        } else {
            lower_ios_eos_ospf_advanced_child(text, &mut proc, model)
        };
        model.routing_mut().ospf_processes[idx] = proc;
        if handled {
            consumed.mark(child_id);
        }
    }
}

fn emit_nxos_interface_ospf(
    tree: &mut Tree,
    node: NodeId,
    iface: &NeutralInterface,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
    for proc in &model.routing.ospf_processes {
        if proc.vrf != iface_vrf {
            continue;
        }
        if let Some(&area_id) = proc.interface_areas.get(iface.name.as_str()) {
            let area_str = Ipv4Addr::from(area_id);
            ios_family::add_line_f(
                tree,
                node,
                &format!("ip router ospf {} area {area_str}", proc.process_id),
            )?;
        }
        if let Some(&cost) = proc.interface_costs.get(iface.name.as_str()) {
            ios_family::add_line_f(tree, node, &format!("ip ospf cost {cost}"))?;
        }
        if proc.passive_interfaces.contains(iface.name.as_str()) {
            tree.add_child(node, "ip ospf passive-interface", false, false)?;
        } else if proc.active_interfaces.contains(iface.name.as_str()) {
            tree.add_child(node, "no ip ospf passive-interface", false, false)?;
        }
    }
    Ok(())
}

fn emit_nxos_ospf_processes(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let mut pid_order: Vec<&str> = Vec::new();
    let mut by_pid: BTreeMap<&str, Vec<&OspfProcess>> = BTreeMap::new();
    for proc in &model.routing.ospf_processes {
        let pid = proc.process_id.as_str();
        let entry = by_pid.entry(pid).or_default();
        if entry.is_empty() {
            pid_order.push(pid);
        }
        entry.push(proc);
    }
    for pid in pid_order {
        let Some(procs) = by_pid.get(pid) else {
            continue;
        };
        let ospf_node = ios_family::add_line_f(tree, tree.root, &format!("router ospf {pid}"))?;
        for &proc in procs {
            let target = if proc.vrf == DEFAULT_VRF {
                ospf_node
            } else {
                tree.add_child(ospf_node, &format!("vrf {}", proc.vrf), false, false)?
            };
            if let Some(rid) = proc.router_id {
                ios_family::add_line_f(tree, target, &format!("router-id {rid}"))?;
            }
            if proc.passive_interface_default {
                tree.add_child(target, "passive-interface default", false, false)?;
            }
            emit_ios_eos_ospf_advanced_children(tree, target, proc, model, false)?;
        }
    }
    Ok(())
}

fn parse_nxos_bgp_neighbor_header(line: &str) -> Option<(IpAddr, Option<u32>)> {
    let rest = line.strip_prefix("neighbor ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [ip_s] => ip_s.parse::<IpAddr>().ok().map(|ip| (ip, None)),
        [ip_s, "remote-as", asn_s] => {
            let ip = ip_s.parse::<IpAddr>().ok()?;
            let asn = asn_s.parse::<u32>().ok()?;
            Some((ip, Some(asn)))
        }
        _ => None,
    }
}

/// Lowers NX-OS `no route-map <name>` and `no route-map <name> [permit|deny] <seq>` negations.
fn lower_nxos_no_route_map(text: &str, model: &mut NeutralConfig) -> bool {
    let Some(rest) = text.strip_prefix("no route-map ") else {
        return false;
    };
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [name] => {
            model.policy_mut().route_policies.remove(name);
            true
        }
        [name, "permit" | "deny", seq_s] | [name, seq_s] => {
            let Ok(seq) = seq_s.parse::<u32>() else {
                return false;
            };
            if let Some(policy) = model.policy_mut().route_policies.get_mut(name) {
                let pol = std::sync::Arc::make_mut(policy);
                pol.statements.retain(|stmt| stmt.sequence != Some(seq));
                if pol.statements.is_empty() {
                    model.policy_mut().route_policies.remove(name);
                }
            }
            true
        }
        _ => false,
    }
}

/// Lowers top-level NX-OS `evpn` -> `vni <vni> l2` stanza into `model.vxlan_vnis`.
fn lower_nxos_evpn_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let all_ok =
        ios_family::lower_children_with(tree, node_id, consumed, |cid, text, _, consumed| {
            let tokens: Vec<&str> = text.split_whitespace().collect();
            let ["vni", vni_s, "l2"] = tokens.as_slice() else {
                return false;
            };
            let Ok(vni) = vni_s.parse::<u32>() else {
                return false;
            };
            let entry = model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| hier_config_ir::VxlanVniConfig::l2(vni, 0));
            entry.is_l3 = false;
            ios_family::lower_children_with(tree, cid, consumed, |_, sub_text, _, _| {
                let sub_tokens: Vec<&str> = sub_text.split_whitespace().collect();
                match sub_tokens.as_slice() {
                    ["rd", rd] => {
                        entry.route_distinguisher = Some((*rd).to_string());
                        true
                    }
                    ["route-target", dir @ ("import" | "export" | "both"), rt] => {
                        if *dir != "export" {
                            entry.import_rts.insert((*rt).to_string());
                        }
                        if *dir != "import" {
                            entry.export_rts.insert((*rt).to_string());
                        }
                        true
                    }
                    _ => false,
                }
            })
        });
    if all_ok {
        consumed.mark(node_id);
    }
}

/// Emits top-level NX-OS `evpn` -> `vni <vni> l2` stanza when L2 VNIs have RD/RTs.
fn emit_nxos_evpn(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let l2_evpn_vnis: Vec<&hier_config_ir::VxlanVniConfig> = model
        .vxlan_vnis()
        .into_iter()
        .flat_map(BTreeMap::values)
        .filter(|v| {
            !v.is_l3
                && (v.route_distinguisher.is_some()
                    || !v.import_rts.is_empty()
                    || !v.export_rts.is_empty())
        })
        .collect();
    if l2_evpn_vnis.is_empty() {
        return Ok(());
    }
    let mut e = ios_family::Emitter::new(tree, false);
    let evpn_node = e.line(e.tree.root, "evpn")?;
    for cfg in l2_evpn_vnis {
        let vni_node = e.line(evpn_node, &format!("vni {} l2", cfg.vni))?;
        e.opt_str(vni_node, cfg.route_distinguisher.as_deref(), "rd")?;
        for rt in &cfg.import_rts {
            e.line(vni_node, &format!("route-target import {rt}"))?;
        }
        for rt in &cfg.export_rts {
            e.line(vni_node, &format!("route-target export {rt}"))?;
        }
    }
    Ok(())
}

/// Lowers NX-OS-specific EIGRP commands not covered by the shared helper:
/// - 6-coefficient `metric weights <tos> <k1> <k2> <k3> <k4> <k5> <k6>` (wide metrics)
/// - `address-family ipv4 unicast` child blocks inside default/VRF `router eigrp`
/// - Named `router eigrp <tag>` with `autonomous-system <asn>`
fn lower_nxos_eigrp_extras(
    tree: &Tree,
    index: &crate::codec_util::TreeSectionIndex,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for &top_id in &index.router_eigrp {
        let text = tree.arena[top_id].text.trim();
        let Some(rest) = text.strip_prefix("router eigrp ") else {
            continue;
        };
        let header_toks: Vec<&str> = rest.split_whitespace().collect();
        let Some(&tag) = header_toks.first() else {
            continue;
        };
        let header_asn = tag.parse::<u32>().ok();
        let resolved_asn = header_asn.or_else(|| find_nxos_eigrp_asn(tree, top_id));
        let Some(asn) = resolved_asn else {
            continue;
        };

        let is_named = header_asn.is_none();
        if is_named {
            consumed.mark(top_id);
            bind_nxos_named_eigrp_interfaces(tree, &index.interfaces, tag, asn, model, consumed);
        }

        for child_id in tree.arena[top_id].children.iter() {
            let child_text = tree.arena[child_id].text.trim();
            if let Some(vrf_name) = parse_nxos_eigrp_vrf(child_text) {
                let proc = ensure_nxos_eigrp_process(model, asn, vrf_name);
                if is_named {
                    proc.wide_metrics = true;
                }
                apply_nxos_eigrp_block_extras(tree, child_id, proc, consumed);
            } else if child_text == "address-family ipv4 unicast" {
                let proc = ensure_nxos_eigrp_process(model, asn, DEFAULT_VRF);
                if is_named {
                    proc.wide_metrics = true;
                }
                apply_nxos_eigrp_block_extras(tree, child_id, proc, consumed);
            } else if let Some(proc) = find_nxos_eigrp_process_mut(model, asn, DEFAULT_VRF) {
                if is_named {
                    proc.wide_metrics = true;
                }
                if apply_nxos_eigrp_leaf_extra(child_text, proc) {
                    consumed.mark(child_id);
                }
            } else if is_named {
                let proc = ensure_nxos_eigrp_process(model, asn, DEFAULT_VRF);
                proc.wide_metrics = true;
                if apply_nxos_eigrp_leaf_extra(child_text, proc) {
                    consumed.mark(child_id);
                }
            }
        }
    }
}

fn bind_nxos_named_eigrp_interfaces(
    tree: &Tree,
    interfaces: &[crate::codec_util::IndexedInterface],
    tag: &str,
    asn: u32,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let router_line = format!("ip router eigrp {tag}");
    let passive_line = format!("ip passive-interface eigrp {tag}");
    for indexed_if in interfaces {
        let top_id = indexed_if.node_id;
        let Some(iface) = model.interfaces.get_mut(&indexed_if.canonical_name) else {
            continue;
        };
        for cid in tree.arena[top_id].children.iter() {
            let line = tree.arena[cid].text.trim();
            if line == router_line {
                iface.protocols_mut().eigrp.get_or_insert_default().asn = Some(asn);
                consumed.mark(cid);
            } else if line == passive_line {
                let e = iface.protocols_mut().eigrp.get_or_insert_default();
                e.asn = Some(asn);
                e.passive = true;
                consumed.mark(cid);
            }
        }
    }
}

fn find_nxos_eigrp_asn(tree: &Tree, top_id: NodeId) -> Option<u32> {
    for cid in tree.arena[top_id].children.iter() {
        let text = tree.arena[cid].text.trim();
        if let Some(asn_s) = text.strip_prefix("autonomous-system ")
            && let Ok(asn) = asn_s.trim().parse::<u32>()
        {
            return Some(asn);
        }
        if let Some(nested) = find_nxos_eigrp_asn(tree, cid) {
            return Some(nested);
        }
    }
    None
}

fn parse_nxos_eigrp_vrf(line: &str) -> Option<&str> {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    match tokens.as_slice() {
        ["vrf", vrf]
        | ["address-family", "ipv4", "vrf", vrf]
        | ["address-family", "ipv4", "unicast", "vrf", vrf] => Some(*vrf),
        _ => None,
    }
}

fn find_nxos_eigrp_process_mut<'a>(
    model: &'a mut NeutralConfig,
    asn: u32,
    vrf: &str,
) -> Option<&'a mut hier_config_ir::EigrpProcess> {
    model
        .routing_mut()
        .eigrp_processes
        .iter_mut()
        .find(|p| p.asn == asn && p.vrf == vrf)
}

fn ensure_nxos_eigrp_process<'a>(
    model: &'a mut NeutralConfig,
    asn: u32,
    vrf: &str,
) -> &'a mut hier_config_ir::EigrpProcess {
    if let Some(pos) = model
        .routing
        .eigrp_processes
        .iter()
        .position(|p| p.asn == asn && p.vrf == vrf)
    {
        return &mut model.routing_mut().eigrp_processes[pos];
    }
    let mut proc = hier_config_ir::EigrpProcess::new(asn);
    proc.vrf = vrf.to_string();
    model.routing_mut().eigrp_processes.push(proc);
    let last = model.routing.eigrp_processes.len() - 1;
    &mut model.routing_mut().eigrp_processes[last]
}

fn apply_nxos_eigrp_block_extras(
    tree: &Tree,
    block_id: NodeId,
    proc: &mut hier_config_ir::EigrpProcess,
    consumed: &mut ConsumedNodes,
) {
    for sub_id in tree.arena[block_id].children.iter() {
        let sub_text = tree.arena[sub_id].text.trim();
        if sub_text == "address-family ipv4 unicast" {
            apply_nxos_eigrp_block_extras(tree, sub_id, proc, consumed);
        } else if apply_nxos_eigrp_leaf_extra(sub_text, proc) {
            consumed.mark(sub_id);
        }
    }
}

fn parse_nxos_eigrp_k_values(tokens: &[&str]) -> Option<hier_config_ir::EigrpKValues> {
    let (tos, k1, k2, k3, k4, k5, k6) = match tokens {
        ["metric", "weights", tos, k1, k2, k3, k4, k5] => (*tos, *k1, *k2, *k3, *k4, *k5, "0"),
        ["metric", "weights", tos, k1, k2, k3, k4, k5, k6] => (*tos, *k1, *k2, *k3, *k4, *k5, *k6),
        _ => return None,
    };
    if tos != "0" {
        return None;
    }
    Some(hier_config_ir::EigrpKValues::new_wide(
        k1.parse::<u8>().ok()?,
        k2.parse::<u8>().ok()?,
        k3.parse::<u8>().ok()?,
        k4.parse::<u8>().ok()?,
        k5.parse::<u8>().ok()?,
        k6.parse::<u8>().ok()?,
    ))
}

fn apply_nxos_eigrp_leaf_extra(line: &str, proc: &mut hier_config_ir::EigrpProcess) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if let Some(k_values) = parse_nxos_eigrp_k_values(&tokens) {
        proc.k_values = k_values;
        return true;
    }
    match tokens.as_slice() {
        ["autonomous-system", asn_s] => asn_s.parse::<u32>().is_ok(),
        ["router-id", rid] | ["eigrp", "router-id", rid] => {
            rid.parse::<Ipv4Addr>().is_ok_and(|ip| {
                proc.router_id = Some(ip);
                true
            })
        }
        ["metric", "rib-scale", scale] => scale.parse::<u8>().is_ok_and(|val| {
            val > 0 && {
                proc.rib_scale = Some(val);
                true
            }
        }),
        ["auto-summary"] => {
            proc.auto_summary = true;
            true
        }
        ["redistribute", "direct" | "connected", tail @ ..] => {
            proc.redistribute_connected = true;
            if let ["route-map", rm] = tail {
                proc.redistribute_connected_policy = Some((*rm).to_string());
            }
            true
        }
        ["redistribute", "static", tail @ ..] => {
            proc.redistribute_static = true;
            if let ["route-map", rm] = tail {
                proc.redistribute_static_policy = Some((*rm).to_string());
            }
            true
        }
        ["redistribute", "bgp", tail @ ..] => {
            proc.redistribute_bgp = true;
            if let Some(rm) = tail
                .windows(2)
                .find_map(|w| (w[0] == "route-map").then_some(w[1]))
            {
                proc.redistribute_bgp_policy = Some(rm.to_string());
            }
            true
        }
        ["redistribute", "ospf", _, tail @ ..] => {
            proc.redistribute_ospf = true;
            if let ["route-map", rm] = tail {
                proc.redistribute_ospf_policy = Some((*rm).to_string());
            }
            true
        }
        ["redistribute", "ospf"] => {
            proc.redistribute_ospf = true;
            true
        }
        _ => false,
    }
}

fn lower_nxos_isis(
    tree: &Tree,
    index: &crate::codec_util::TreeSectionIndex,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for &root_id in &index.router_isis {
        let text = tree.arena[root_id].text.trim();
        if let Some(rest) = text.strip_prefix("router isis") {
            lower_nxos_isis_process(tree, root_id, rest.trim(), model, consumed);
        }
    }
    for iface in &index.interfaces {
        lower_nxos_isis_interface(tree, iface.node_id, &iface.canonical_name, model, consumed);
    }
}

fn lower_nxos_isis_vrf_children(
    tree: &Tree,
    parent_id: NodeId,
    tag: &str,
    vrf: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    use hier_config_ir::isis::{IsisLevel, IsisNetAddress, IsisProcess};

    let proc_idx = model
        .routing
        .isis_processes
        .iter()
        .position(|p| p.tag == tag && p.vrf == vrf)
        .unwrap_or_else(|| {
            let mut proc = IsisProcess::new(tag.to_string());
            proc.vrf = vrf.to_string();
            model.routing_mut().isis_processes.push(proc);
            model.routing.isis_processes.len() - 1
        });
    let mut all_consumed = true;
    for (child_id, line, _) in ios_family::child_nodes(tree, parent_id) {
        if let Some(vrf_rest) = line.strip_prefix("vrf ")
            && vrf == DEFAULT_VRF
        {
            let vrf_name = vrf_rest.trim();
            if !vrf_name.is_empty()
                && lower_nxos_isis_vrf_children(tree, child_id, tag, vrf_name, model, consumed)
            {
                consumed.mark(child_id);
            } else {
                all_consumed = false;
            }
            continue;
        }
        let Some(proc) = model.routing_mut().isis_processes.get_mut(proc_idx) else {
            break;
        };
        if let Some(net_s) = line.strip_prefix("net ") {
            if let Some(net) = IsisNetAddress::parse(net_s.trim()) {
                proc.net_address = Some(net);
                consumed.mark(child_id);
            } else {
                all_consumed = false;
            }
        } else if let Some(lvl_s) = line.strip_prefix("is-type ") {
            if let Some(lvl) = ios_family::parse_isis_level(lvl_s) {
                proc.level = lvl;
                consumed.mark(child_id);
            } else {
                proc.level = IsisLevel::Level1_2;
                all_consumed = false;
            }
        } else if line == "passive-interface default" {
            proc.passive_interface_default = true;
            consumed.mark(child_id);
        } else if line == "log-adjacency-changes" {
            proc.log_adjacency_changes = true;
            consumed.mark(child_id);
        } else if line == "address-family ipv4 unicast" || line == "address-family ipv6 unicast" {
            if lower_nxos_isis_af_children(
                tree,
                child_id,
                line == "address-family ipv6 unicast",
                proc,
                consumed,
            ) {
                consumed.mark(child_id);
            } else {
                all_consumed = false;
            }
        } else {
            all_consumed = false;
        }
    }
    all_consumed
}

fn lower_nxos_isis_af_children(
    tree: &Tree,
    af_id: NodeId,
    is_v6: bool,
    proc: &mut hier_config_ir::isis::IsisProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    if is_v6 {
        proc.ipv6_enabled = true;
    }
    let mut af_all_consumed = true;
    for (af_cid, af_line, _) in ios_family::child_nodes(tree, af_id) {
        if af_line.starts_with("redistribute direct") {
            proc.redistribute_connected = true;
            consumed.mark(af_cid);
        } else if af_line.starts_with("redistribute static") {
            proc.redistribute_static = true;
            consumed.mark(af_cid);
        } else {
            af_all_consumed = false;
        }
    }
    af_all_consumed
}

fn lower_nxos_isis_process(
    tree: &Tree,
    root_id: NodeId,
    tag: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if lower_nxos_isis_vrf_children(tree, root_id, tag, DEFAULT_VRF, model, consumed) {
        consumed.mark(root_id);
    }
}

fn lower_nxos_isis_interface(
    tree: &Tree,
    root_id: NodeId,
    ifname: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    use hier_config_ir::isis::{IsisInterfaceConfig, IsisLevel, IsisNetworkType};

    let ifname = ifname.to_string();
    let (mut isis_tag, mut level, mut net_type, mut passive) = (None, None, None, false);
    let (mut metric_l1, mut metric_l2) = (None, None);
    let mut matched_nodes: Vec<NodeId> = Vec::new();
    for (child_id, line, _) in ios_family::child_nodes(tree, root_id) {
        if let Some(t) = line
            .strip_prefix("ip router isis")
            .or_else(|| line.strip_prefix("ipv6 router isis"))
        {
            isis_tag = Some(t.trim().to_string());
            matched_nodes.push(child_id);
        } else if let Some(ct) = line.strip_prefix("isis circuit-type ") {
            level = Some(ios_family::parse_isis_level(ct).unwrap_or(IsisLevel::Level1_2));
            matched_nodes.push(child_id);
        } else if line == "isis network point-to-point" {
            net_type = Some(IsisNetworkType::PointToPoint);
            matched_nodes.push(child_id);
        } else if line == "isis network broadcast" {
            net_type = Some(IsisNetworkType::Broadcast);
            matched_nodes.push(child_id);
        } else if line.starts_with("isis passive-interface") {
            passive = true;
            matched_nodes.push(child_id);
        } else if let Some(m_rest) = line
            .strip_prefix("isis metric ")
            .or_else(|| line.strip_prefix("isis ipv6 metric "))
        {
            let mtoks: Vec<&str> = m_rest.split_whitespace().collect();
            if let Some(Ok(m)) = mtoks.first().map(|v| v.parse::<u32>()) {
                match mtoks.get(1).copied() {
                    Some("level-1") => metric_l1 = Some(m),
                    Some("level-2") => metric_l2 = Some(m),
                    _ => {
                        metric_l1 = Some(m);
                        metric_l2 = Some(m);
                    }
                }
                matched_nodes.push(child_id);
            }
        }
    }
    let (Some(tag), Some(iface)) = (isis_tag, model.interfaces.get_mut(&ifname)) else {
        return;
    };
    for nid in matched_nodes {
        consumed.mark(nid);
    }
    let cfg = iface
        .protocols_mut()
        .isis
        .get_or_insert_with(|| IsisInterfaceConfig::new(Some(tag.clone())));
    cfg.process_tag = Some(tag);
    cfg.level = level.or(cfg.level);
    cfg.network_type = net_type.or(cfg.network_type);
    cfg.passive |= passive;
    cfg.metric_l1 = metric_l1.or(cfg.metric_l1);
    cfg.metric_l2 = metric_l2.or(cfg.metric_l2);
}

fn emit_nxos_isis_process_body(
    e: &mut ios_family::Emitter<'_>,
    parent: NodeId,
    proc: &hier_config_ir::isis::IsisProcess,
) -> Result<(), RenderError> {
    use hier_config_ir::isis::IsisLevel;

    e.opt(parent, proc.net_address.as_ref(), "net")?;
    if proc.level != IsisLevel::Level1_2 {
        e.line(
            parent,
            &format!(
                "is-type {}",
                ios_family::format_isis_level(proc.level, false)
            ),
        )?;
    }
    e.flag(
        parent,
        proc.passive_interface_default,
        "passive-interface default",
    )?;
    e.flag(parent, proc.log_adjacency_changes, "log-adjacency-changes")?;
    if proc.redistribute_connected || proc.redistribute_static {
        let af_id = e.line(parent, "address-family ipv4 unicast")?;
        e.flag(af_id, proc.redistribute_connected, "redistribute direct")?;
        e.flag(af_id, proc.redistribute_static, "redistribute static")?;
    }
    if proc.ipv6_enabled {
        e.line(parent, "address-family ipv6 unicast")?;
    }
    Ok(())
}

fn emit_nxos_isis_processes(
    tree: &mut Tree,
    procs: &[hier_config_ir::isis::IsisProcess],
) -> Result<(), RenderError> {
    if procs.is_empty() {
        return Ok(());
    }
    let mut e = ios_family::Emitter::new(tree, false);
    let mut by_tag: BTreeMap<&str, Vec<&hier_config_ir::isis::IsisProcess>> = BTreeMap::new();
    for proc in procs {
        let tag = if proc.tag.is_empty() {
            DEFAULT_VRF
        } else {
            proc.tag.as_str()
        };
        by_tag.entry(tag).or_default().push(proc);
    }
    for (tag, group) in by_tag {
        let isis_id = e.line(e.tree.root, &format!("router isis {tag}"))?;
        for proc in group.iter().copied().filter(|p| p.vrf == DEFAULT_VRF) {
            emit_nxos_isis_process_body(&mut e, isis_id, proc)?;
        }
        for proc in group.iter().copied().filter(|p| p.vrf != DEFAULT_VRF) {
            let vrf_id = e.line(isis_id, &format!("vrf {}", proc.vrf))?;
            emit_nxos_isis_process_body(&mut e, vrf_id, proc)?;
        }
    }
    Ok(())
}

fn emit_nxos_interface_isis(
    tree: &mut Tree,
    parent: NodeId,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    use hier_config_ir::isis::IsisNetworkType;

    let Some(cfg) = iface.isis() else {
        return Ok(());
    };
    let mut e = ios_family::Emitter::new(tree, false);
    let tag = cfg
        .process_tag
        .as_deref()
        .filter(|t| !t.is_empty())
        .unwrap_or(DEFAULT_VRF);
    let pfx = if iface.ipv4_addresses().is_empty() && !iface.ipv6_addresses().is_empty() {
        "ipv6 router isis"
    } else {
        "ip router isis"
    };
    e.line(parent, &format!("{pfx} {tag}"))?;
    e.opt_fmt(parent, cfg.level, |l| {
        format!(
            "isis circuit-type {}",
            ios_family::format_isis_level(l, false)
        )
    })?;
    e.opt_fmt(parent, cfg.network_type, |nt| match nt {
        IsisNetworkType::PointToPoint => "isis network point-to-point".to_string(),
        IsisNetworkType::Broadcast => "isis network broadcast".to_string(),
    })?;
    e.flag(parent, cfg.passive, "isis passive-interface")?;
    match (cfg.metric_l1, cfg.metric_l2) {
        (Some(m1), Some(m2)) if m1 == m2 => {
            e.line(parent, &format!("isis metric {m1}"))?;
        }
        (m1, m2) => {
            e.opt_fmt(parent, m1, |m| format!("isis metric {m} level-1"))?;
            e.opt_fmt(parent, m2, |m| format!("isis metric {m} level-2"))?;
        }
    }
    Ok(())
}
