use super::{
    BTreeMap, BTreeSet, ConsumedNodes, DEFAULT_VRF, IosDialect, IpAddr, Ipv4Addr, Ipv4Prefix,
    Ipv6Prefix, LowerError, NeutralConfig, NeutralInterface, NeutralVrf, NodeId, Platform,
    RenderError, Tree, canonicalize_interface_name, format_vlan_list, ios_family, lower_fhrp_line,
    lower_ios_nac_interface_line, lower_stp_interface_line, lower_tunnel_line,
    lower_vlan_rewrite_line, mask_to_prefix_len, parse_ospf_area, parse_vlan_list,
};

// ---------------------------------------------------------------------------
// Mask, VLAN, and port helpers
// ---------------------------------------------------------------------------

pub(super) fn parse_ipv4_interface_addr(text: &str) -> Option<(Ipv4Prefix, bool)> {
    let rest = text.strip_prefix("ip address ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => Some((cidr.parse::<Ipv4Prefix>().ok()?, false)),
        [cidr, "secondary"] => Some((cidr.parse::<Ipv4Prefix>().ok()?, true)),
        [ip_s, mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let len = if let Some(len_s) = mask_s.strip_prefix('/') {
                len_s.parse::<u8>().ok()?
            } else {
                let mask = mask_s.parse::<Ipv4Addr>().ok()?;
                mask_to_prefix_len(mask)?
            };
            Some((Ipv4Prefix::new(ip, len).ok()?, false))
        }
        [ip_s, mask_s, "secondary"] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            let len = mask_to_prefix_len(mask)?;
            Some((Ipv4Prefix::new(ip, len).ok()?, true))
        }
        _ => None,
    }
}

use ios_family::parse_dot1q_encap;

pub(super) fn parse_channel_group(text: &str) -> Option<u32> {
    let rest = text.strip_prefix("channel-group ")?;
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [id_s] | [id_s, "mode", _] => id_s.parse::<u32>().ok(),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Canonicalization helpers
// ---------------------------------------------------------------------------

pub(super) fn is_vrf_address_family_header(text: &str) -> bool {
    matches!(
        text.trim(),
        "address-family ipv4"
            | "address-family ipv4 unicast"
            | "address-family ipv6"
            | "address-family ipv6 unicast"
    )
}

pub(super) fn canonicalize_vrf_stanza(tree: &mut Tree, vrf_id: NodeId) -> Result<(), LowerError> {
    let child_ids: Vec<NodeId> = tree.arena[vrf_id].children.iter().collect();
    for child_id in child_ids {
        let text = tree.arena[child_id].text.to_string();
        if let Some(rt) = text.strip_prefix("route-target both ") {
            let rt = rt.trim();
            if !rt.is_empty() {
                ios_family::add_line_t(tree, vrf_id, &format!("route-target import {rt}"))?;
                ios_family::add_line_t(tree, vrf_id, &format!("route-target export {rt}"))?;
                tree.delete_child(child_id);
            }
        } else if is_vrf_address_family_header(&text) {
            let gc_ids: Vec<NodeId> = tree.arena[child_id].children.iter().collect();
            for gc_id in gc_ids {
                let gc_text = tree.arena[gc_id].text.to_string();
                if let Some(rt) = gc_text.strip_prefix("route-target both ") {
                    let rt = rt.trim();
                    if !rt.is_empty() {
                        ios_family::add_line_t(
                            tree,
                            child_id,
                            &format!("route-target import {rt}"),
                        )?;
                        ios_family::add_line_t(
                            tree,
                            child_id,
                            &format!("route-target export {rt}"),
                        )?;
                        tree.delete_child(gc_id);
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn canonicalize_vlan_stanza(tree: &mut Tree, vlan_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[vlan_id].children.iter().collect();
    let has_shutdown = child_ids
        .iter()
        .any(|&id| tree.arena[id].text.trim() == "shutdown");
    if !has_shutdown {
        for child_id in child_ids {
            if tree.arena[child_id].text.trim() == "no shutdown" {
                tree.delete_child(child_id);
            }
        }
    }
}

#[allow(clippy::cognitive_complexity)]
pub(super) fn canonicalize_interface_stanza(tree: &mut Tree, iface_id: NodeId) {
    let child_ids: Vec<NodeId> = tree.arena[iface_id].children.iter().collect();
    let has_shutdown = child_ids
        .iter()
        .any(|&id| tree.arena[id].text.trim() == "shutdown");

    let mut allowed_vlans = BTreeSet::new();
    let mut allowed_vlan_nodes: Vec<NodeId> = Vec::new();

    for child_id in child_ids {
        let text = tree.arena[child_id].text.as_ref();
        if text.trim() == "no shutdown" && !has_shutdown {
            tree.delete_child(child_id);
        } else if let Some(vrf) = text
            .strip_prefix("ip vrf forwarding ")
            .or_else(|| text.strip_prefix("vrf "))
            .filter(|v| !v.starts_with("forwarding ") && !v.trim().contains(char::is_whitespace))
        {
            let canonical = format!("vrf forwarding {}", vrf.trim());
            if tree.arena[child_id].text.as_ref() != canonical {
                tree.set_text(child_id, &canonical);
            }
        } else if let Some((prefix, secondary)) = parse_ipv4_interface_addr(text) {
            let suffix = if secondary { " secondary" } else { "" };
            let canonical = format!("ip address {} {}{suffix}", prefix.addr(), prefix.mask());
            if tree.arena[child_id].text.as_ref() != canonical {
                tree.set_text(child_id, &canonical);
            }
        } else if let Some(rest) = text.strip_prefix("ipv6 address ") {
            let mut iter = rest.split_whitespace();
            if let (Some(tok), None) = (iter.next(), iter.next())
                && let Ok(prefix) = tok.parse::<Ipv6Prefix>()
            {
                let canonical = format!("ipv6 address {prefix}");
                if tree.arena[child_id].text.as_ref() != canonical {
                    tree.set_text(child_id, &canonical);
                }
            }
        } else if let Some(vlan) = parse_dot1q_encap(text) {
            let canonical = format!("encapsulation dot1Q {vlan}");
            if tree.arena[child_id].text.as_ref() != canonical {
                tree.set_text(child_id, &canonical);
            }
        } else if let Some(group_id) = parse_channel_group(text) {
            let canonical = format!("channel-group {group_id} mode active");
            if tree.arena[child_id].text.as_ref() != canonical {
                tree.set_text(child_id, &canonical);
            }
        } else if let Some(spec) = text
            .strip_prefix("switchport trunk allowed vlan add ")
            .or_else(|| text.strip_prefix("switchport trunk allowed vlan "))
            && let Some(parsed) = parse_vlan_list(spec)
        {
            allowed_vlans.extend(parsed);
            allowed_vlan_nodes.push(child_id);
        }
    }

    if let Some((&first_id, extra_ids)) = allowed_vlan_nodes.split_first() {
        let canonical = format!(
            "switchport trunk allowed vlan {}",
            format_vlan_list(&allowed_vlans)
        );
        if tree.arena[first_id].text.as_ref() != canonical {
            tree.set_text(first_id, &canonical);
        }
        for &extra_id in extra_ids {
            tree.delete_child(extra_id);
        }
    }
}

// ---------------------------------------------------------------------------
// Lowering helpers
// ---------------------------------------------------------------------------

pub(super) fn lower_ios_route_target_line(line: &str, vrf: &mut NeutralVrf) -> bool {
    for (pfx, imp, exp) in [
        ("route-target import ", true, false),
        ("route-target export ", false, true),
        ("route-target both ", true, true),
    ] {
        if let Some(clean_rt) = line
            .strip_prefix(pfx)
            .and_then(parse_ios_route_target_value)
        {
            if imp {
                vrf.import_route_targets.insert(clean_rt.clone());
            }
            if exp {
                vrf.export_route_targets.insert(clean_rt);
            }
            return true;
        }
    }
    false
}

pub(super) fn lower_vrf(
    tree: &Tree,
    vrf_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let text = tree.arena[vrf_id].text.as_ref();
    let name = text
        .strip_prefix("vrf definition ")
        .or_else(|| text.strip_prefix("ip vrf "))
        .map_or_default(str::trim);
    if name.is_empty() || name.contains(char::is_whitespace) {
        return;
    }
    consumed.mark(vrf_id);
    let vrf = crate::codec_util::ensure_vrf(model, name);
    for (child_id, child, is_leaf) in ios_family::child_nodes(tree, vrf_id) {
        if let Some(desc) = child.strip_prefix("description ") {
            vrf.description = Some(desc.trim().to_string());
            consumed.mark(child_id);
        } else if let Some(rd) = child.strip_prefix("rd ") {
            vrf.route_distinguisher = Some(rd.trim().to_string());
            consumed.mark(child_id);
        } else if lower_ios_route_target_line(child, vrf)
            || (child == "exit-address-family" && is_leaf)
        {
            consumed.mark(child_id);
        } else if is_vrf_address_family_header(child) {
            lower_vrf_address_family(tree, child_id, vrf, consumed);
        }
    }
    crate::ospf_vrf_codecs::lower_ios_vrf_leak_children(tree, vrf_id, name, model, consumed);
}

pub(super) fn lower_vrf_address_family(
    tree: &Tree,
    af_id: NodeId,
    vrf: &mut NeutralVrf,
    consumed: &mut ConsumedNodes,
) {
    let is_v6 = tree.arena[af_id]
        .text
        .trim()
        .starts_with("address-family ipv6");
    let mut any_consumed = tree.arena[af_id].is_leaf();
    let mut had_route_target = false;
    for (gc_id, gc, _) in ios_family::child_nodes(tree, af_id) {
        if lower_ios_route_target_line(gc, vrf) {
            consumed.mark(gc_id);
            any_consumed = true;
            had_route_target = true;
        } else if gc == "exit-address-family" {
            consumed.mark(gc_id);
            any_consumed = true;
        }
    }
    if any_consumed {
        consumed.mark(af_id);
        if !had_route_target {
            if is_v6 {
                vrf.ipv6_routing = Some(true);
            } else {
                vrf.ipv4_routing = Some(true);
            }
        }
    }
}

pub(super) fn lower_vlan(
    tree: &Tree,
    vlan_id_node: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(rest) = tree.arena[vlan_id_node].text.trim().strip_prefix("vlan ") else {
        return;
    };
    let Some(vlan_ids) = ios_family::parse_vlan_stanza_ids(rest) else {
        return;
    };
    ios_family::ensure_vlans(model, &vlan_ids);
    if ios_family::lower_children_with(tree, vlan_id_node, consumed, |_, child, _, _| {
        if let Some(name) = child.strip_prefix("name ") {
            let trimmed = name.trim().to_string();
            for &id in &vlan_ids {
                if let Some(v) = model.switching_mut().vlans.get_mut(&id) {
                    v.name = Some(trimmed.clone());
                }
            }
            true
        } else if matches!(child, "shutdown" | "no shutdown") {
            let active = child == "no shutdown";
            for &id in &vlan_ids {
                if let Some(v) = model.switching_mut().vlans.get_mut(&id) {
                    v.active = Some(active);
                }
            }
            true
        } else {
            false
        }
    }) {
        consumed.mark(vlan_id_node);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lower_interface(
    tree: &Tree,
    iface_id: NodeId,
    iface_templates: &BTreeMap<String, (NodeId, Vec<String>)>,
    applied_templates: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
    pending_ospf_costs: &mut Vec<(String, u32, NodeId)>,
    pending_ospf_areas: &mut Vec<(String, String, u32, NodeId)>,
) {
    let Some(raw_name) = tree.arena[iface_id]
        .text
        .as_ref()
        .strip_prefix("interface ")
    else {
        return;
    };
    let name = canonicalize_interface_name(raw_name);
    if name.is_empty() {
        return;
    }
    consumed.mark(iface_id);
    let mut iface = model
        .interfaces
        .remove(&name)
        .unwrap_or_else(|| NeutralInterface::new(&name));
    let (mut cbac_in, mut cbac_out) = (None, None);

    for (child_id, child, _) in ios_family::child_nodes(tree, iface_id) {
        if let Some(tpl_name) = child.strip_prefix("source template ").map(str::trim)
            && let Some((_, tpl_lines)) = iface_templates.get(tpl_name)
        {
            applied_templates.insert(tpl_name.to_string());
            for tpl_line in tpl_lines {
                let _ = lower_interface_child(tpl_line, &mut iface, &mut cbac_in, &mut cbac_out);
            }
            consumed.mark(child_id);
        }
    }
    for child_id in tree.arena[iface_id].children.iter() {
        let child = tree.arena[child_id].text.as_ref();
        if child.trim().starts_with("source template ") {
            continue;
        }
        if lower_interface_child(child, &mut iface, &mut cbac_in, &mut cbac_out) {
            consumed.mark(child_id);
        } else if let Some(cost) = ios_family::strip_parse::<u32>(child, "ip ospf cost ") {
            pending_ospf_costs.push((name.clone(), cost, child_id));
        } else if let Some(rest) = child.strip_prefix("ip ospf ") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            if let [pid, "area", area_s] = tokens.as_slice()
                && let Some(area) = parse_ospf_area(area_s)
            {
                pending_ospf_areas.push((name.clone(), (*pid).to_string(), area, child_id));
            }
        }
    }
    if cbac_in.is_some() || cbac_out.is_some() {
        let ext = crate::codec_util::vendor_ext_data(vendor_ext, Platform::CiscoIos);
        if let Some(grp) = cbac_in {
            ext.interface_cbac_in.insert(name.clone(), grp);
        }
        if let Some(grp) = cbac_out {
            ext.interface_cbac_out.insert(name.clone(), grp);
        }
    }
    model.interfaces.insert(name, iface);
}

#[allow(clippy::too_many_lines)]
pub(super) fn lower_interface_child(
    child: &str,
    iface: &mut NeutralInterface,
    cbac_in: &mut Option<String>,
    cbac_out: &mut Option<String>,
) -> bool {
    let trimmed = child.trim();
    if let Some(desc) = child.strip_prefix("description ") {
        iface.set_description(desc.trim().to_string());
        return true;
    }
    match trimmed {
        "shutdown" => {
            iface.enabled = Some(false);
            return true;
        }
        "no shutdown" => {
            iface.enabled = None;
            return true;
        }
        "ip local-proxy-arp" => {
            iface.l3_mut().local_proxy_arp = true;
            return true;
        }
        "no ip local-proxy-arp" => {
            iface.l3_mut().local_proxy_arp = false;
            return true;
        }
        "no snmp trap link-status" => {
            iface.protocols_mut().snmp_trap_link_status = Some(false);
            return true;
        }
        "snmp trap link-status" => {
            iface.protocols_mut().snmp_trap_link_status = Some(true);
            return true;
        }
        "ip proxy-arp" | "no ip proxy-arp" => return false,
        _ => {}
    }
    if lower_ios_urpf_line(trimmed, iface)
        || lower_fhrp_line(trimmed, iface)
        || lower_tunnel_line(trimmed, iface)
        || lower_vlan_rewrite_line(trimmed, iface)
        || lower_stp_interface_line(trimmed, iface)
        || lower_ios_nac_interface_line(trimmed, iface)
    {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("ip inspect ") {
        let toks: Vec<&str> = rest.split_whitespace().collect();
        match toks.as_slice() {
            [cbac_name, "in"] => {
                *cbac_in = Some((*cbac_name).to_string());
                return true;
            }
            [cbac_name, "out"] => {
                *cbac_out = Some((*cbac_name).to_string());
                return true;
            }
            _ => {}
        }
    }
    if let Some(vrf) = child
        .strip_prefix("vrf forwarding ")
        .or_else(|| child.strip_prefix("ip vrf forwarding "))
        .or_else(|| {
            child
                .strip_prefix("vrf ")
                .filter(|v| !v.trim().contains(char::is_whitespace))
        })
    {
        let vrf_name = vrf.trim().to_string();
        if !vrf_name.is_empty() {
            iface.l3_mut().vrf = Some(vrf_name);
            return true;
        }
    }
    if let Some(mtu) = ios_family::strip_parse::<u32>(child, "mtu ") {
        iface.mtu = Some(mtu);
        return true;
    }
    if let Some((prefix, _)) = parse_ipv4_interface_addr(child) {
        iface.l3_mut().ipv4_addresses.push(prefix);
        return true;
    }
    if let Some(prefix) = ios_family::strip_parse::<Ipv6Prefix>(child, "ipv6 address ") {
        iface.l3_mut().ipv6_addresses.push(prefix);
        return true;
    }
    if let Some(vlan) = parse_dot1q_encap(child) {
        iface.l2_mut().native_vlan = Some(vlan);
        return true;
    }
    ios_family::lower_interface_isis(trimmed, iface, IosDialect::CiscoIos)
        || crate::mpls_codecs::lower_ios_eos_mpls_interface_leaf(trimmed, iface)
        || ios_family::lower_interface_l2_and_acl_leaf(trimmed, iface, IosDialect::CiscoIos)
        || ios_family::lower_interface_services_leaf(trimmed, iface, IosDialect::CiscoIos)
}

pub(super) fn lower_ios_qos_class_maps(
    tree: &Tree,
    class_maps: &[NodeId],
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for &top_id in class_maps {
        if consumed.is_consumed(top_id) {
            continue;
        }
        let text = tree.arena[top_id].text.trim();
        let tokens: Vec<&str> = text.split_whitespace().collect();
        if tokens.len() < 3 || tokens[0] != "class-map" {
            continue;
        }
        let (match_mode, name_idx) = match tokens[1] {
            "match-any" => (hier_config_ir::QosClassMatchMode::MatchAny, 2),
            "match-all" => (hier_config_ir::QosClassMatchMode::MatchAll, 2),
            _ => continue,
        };
        let class_name = tokens[name_idx..].join(" ");
        let mut cm = hier_config_ir::QosClassMap::new(class_name.clone(), match_mode);
        let mut all_ok = true;
        for cid in tree.arena[top_id].children.iter() {
            let cline = tree.arena[cid].text.trim();
            if let Some(desc) = cline.strip_prefix("description ") {
                cm.description = Some(desc.to_string());
                consumed.mark(cid);
            } else if let Some(dscp_s) = cline
                .strip_prefix("match dscp ")
                .or_else(|| cline.strip_prefix("match ip dscp "))
            {
                let vals: Option<Vec<u8>> = dscp_s
                    .split_whitespace()
                    .map(hier_config_ir::parse_dscp_value)
                    .collect();
                if let Some(v) = vals
                    && !v.is_empty()
                {
                    cm.clauses
                        .push(hier_config_ir::QosClassMatchClause::positive(
                            hier_config_ir::QosMatchCriterion::Dscp(v),
                        ));
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            } else if let Some(cos_s) = cline.strip_prefix("match cos ") {
                let vals: Option<Vec<u8>> = cos_s
                    .split_whitespace()
                    .map(|t| t.parse::<u8>().ok().filter(|v| *v <= 7))
                    .collect();
                if let Some(v) = vals
                    && !v.is_empty()
                {
                    cm.clauses
                        .push(hier_config_ir::QosClassMatchClause::positive(
                            hier_config_ir::QosMatchCriterion::Cos(v),
                        ));
                    consumed.mark(cid);
                } else {
                    all_ok = false;
                }
            } else if let Some(acl_s) = cline.strip_prefix("match access-group name ") {
                let acl = acl_s.trim();
                if acl.is_empty() {
                    all_ok = false;
                } else {
                    cm.clauses
                        .push(hier_config_ir::QosClassMatchClause::positive(
                            hier_config_ir::QosMatchCriterion::Ipv4AccessGroup(acl.to_string()),
                        ));
                    consumed.mark(cid);
                }
            } else {
                all_ok = false;
            }
        }
        if all_ok || cm.description.is_some() || !cm.clauses.is_empty() {
            model.services_mut().qos_class_maps.insert(class_name, cm);
            if all_ok {
                consumed.mark(top_id);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// IOS-XE EVPN VRF route-target stitching (#8816), templates (#5858),
// SSO redundancy headers (#9385), ip policy-list (#8761), VRF crypto
// keyring/ISAKMP (#8104), and ZBFW ACL / CBAC inspection (#1260, #1296)
// ---------------------------------------------------------------------------

/// Parses an IOS/IOS-XE VRF `route-target` value, stripping optional trailing
/// `stitching` keyword used in EVPN VRF stitching (#8816).
pub(super) fn parse_ios_route_target_value(raw: &str) -> Option<String> {
    let toks: Vec<&str> = raw.split_whitespace().collect();
    match toks.as_slice() {
        [rt] | [rt, "stitching"] if !rt.is_empty() => Some((*rt).to_string()),
        _ => None,
    }
}

/// Collects IOS-XE `template <name>` stanzas for `source template <name>` inheritance (#5858).
pub(super) fn collect_ios_interface_templates(
    tree: &Tree,
    templates: &[NodeId],
) -> BTreeMap<String, (NodeId, Vec<String>)> {
    let mut out = BTreeMap::new();
    for &top_id in templates {
        let text = tree.arena[top_id].text.trim();
        let Some(name) = text.strip_prefix("template ").map(str::trim) else {
            continue;
        };
        if name.is_empty() || name.contains(char::is_whitespace) {
            continue;
        }
        let lines: Vec<String> = tree.arena[top_id]
            .children
            .iter()
            .map(|cid| tree.arena[cid].text.trim().to_string())
            .collect();
        out.insert(name.to_string(), (top_id, lines));
    }
    out
}

pub(super) fn consume_applied_ios_templates(
    tree: &Tree,
    templates: &BTreeMap<String, (NodeId, Vec<String>)>,
    applied: &BTreeSet<String>,
    consumed: &mut ConsumedNodes,
) {
    for tpl_name in applied {
        if let Some((node_id, _)) = templates.get(tpl_name) {
            consumed.mark_subtree(tree, *node_id);
        }
    }
}

pub(super) fn lower_ios_static_arp(
    tree: &Tree,
    arp_nodes: &[NodeId],
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for &top_id in arp_nodes {
        let text = tree.arena[top_id].text.trim();
        let Some(rest) = text.strip_prefix("arp ") else {
            continue;
        };
        let toks: Vec<&str> = rest.split_whitespace().collect();
        let (target_vrf, idx) = if toks.len() >= 5 && toks[0].eq_ignore_ascii_case("vrf") {
            (toks[1], 2usize)
        } else {
            (DEFAULT_VRF, 0usize)
        };
        if toks.len() < idx + 3 || !toks[idx + 2].eq_ignore_ascii_case("arpa") {
            continue;
        }
        let Ok(v4) = toks[idx].parse::<Ipv4Addr>() else {
            continue;
        };
        let mac = toks[idx + 1];
        let explicit_if = toks.get(idx + 3).copied().map(canonicalize_interface_name);
        let matched_if = if let Some(ref cname) = explicit_if {
            Some(cname.clone())
        } else {
            model
                .interfaces
                .iter()
                .find(|(_, iface)| {
                    iface.vrf().unwrap_or(DEFAULT_VRF) == target_vrf
                        && iface.ipv4_addresses().iter().any(|pfx| pfx.contains(v4))
                })
                .map(|(name, _)| name.clone())
        };
        let Some(if_name) = matched_if else {
            continue;
        };
        let iface = crate::codec_util::ensure_interface(model, &if_name);
        let ip = IpAddr::V4(v4);
        if let Some(existing) = iface
            .l3_mut()
            .static_arp_entries
            .iter_mut()
            .find(|e| e.ip == ip)
        {
            existing.mac = Some(mac.to_string());
            if let Some(l2) = explicit_if {
                existing.l2_interface = Some(l2);
            }
        } else {
            iface
                .l3_mut()
                .static_arp_entries
                .push(hier_config_ir::StaticArpEntry {
                    ip,
                    mac: Some(mac.to_string()),
                    l2_interface: explicit_if,
                });
        }
        consumed.mark(top_id);
    }
}

pub(crate) fn lower_ios_urpf_line(trimmed: &str, iface: &mut NeutralInterface) -> bool {
    ios_family::lower_urpf_line(trimmed, iface, IosDialect::CiscoIos)
}

pub(crate) fn emit_ios_urpf_line(
    tree: &mut Tree,
    iface_id: NodeId,
    iface: &NeutralInterface,
    dedup: bool,
) -> Result<(), RenderError> {
    ios_family::emit_urpf_line(tree, iface_id, iface, IosDialect::CiscoIos, dedup)
}
