//! Bidirectional vendor-neutral codec for Huawei VRP (`Platform::HuaweiVrp`).
//!
//! Covers `sysname`, VLANs (`vlan <id>`, `vlan batch`), VRFs (`ip vpn-instance`),
//! interfaces (L2 access/trunk/hybrid, `eth-trunk` LAGs, IPv4/IPv6 addressing,
//! MTU, VRF binding, interface STP, `traffic-filter` ACL bindings), global STP,
//! static routes (`ip route-static`), OSPF (`ospf`), BGP (`bgp`), IPv4 ACLs
//! (`acl [number] <id>` / `acl name <name>`), and Huawei USG firewall zones,
//! security policies, and NAT.

use crate::platforms::ios_family::add_line_f;
use crate::platforms::vrp_comware_common::{self, VrpDialect, parse_mask_or_plen};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::firewall::{SecurityZone, ZonePolicyRule};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatPool, NatRule};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{AclAction, NeutralConfig};
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::sync::Arc;

/// Bidirectional [`PlatformCodec`] for Huawei VRP (`Platform::HuaweiVrp`).
#[derive(Debug, Clone, Copy, Default)]
pub struct HuaweiVrpCodec;

/// Shared static [`HuaweiVrpCodec`] instance registered for [`Platform::HuaweiVrp`].
pub static HUAWEI_VRP_CODEC: HuaweiVrpCodec = HuaweiVrpCodec;

impl PlatformCodec for HuaweiVrpCodec {
    fn platform(&self) -> Platform {
        Platform::HuaweiVrp
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        vrp_comware_common::canonicalize(tree, VrpDialect::HuaweiVrp)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        Ok(vrp_comware_common::lower(
            canonical_tree,
            VrpDialect::HuaweiVrp,
            consumed,
            Some(lower_vrp_firewall_root_node),
        ))
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        vrp_comware_common::emit(
            model,
            vendor_ext,
            VrpDialect::HuaweiVrp,
            Some(emit_vrp_firewall_and_nat),
        )
    }
}

fn emit_vrp_firewall_and_nat(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    emit_vrp_firewall_zones(tree, model)?;
    emit_vrp_security_policy(tree, model)?;
    emit_vrp_nat_pools(tree, model)?;
    emit_vrp_nat_policy(tree, model)?;
    emit_vrp_nat_servers(tree, model)?;
    Ok(())
}

fn lower_vrp_firewall_root_node(
    tree: &Tree,
    child_id: NodeId,
    text: &str,
    is_leaf: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    if let Some(rest) = text.strip_prefix("firewall zone ") {
        lower_vrp_firewall_zone_stanza(tree, child_id, rest.trim(), model, consumed);
        return true;
    }
    if text == "security-policy" {
        lower_vrp_security_policy_stanza(tree, child_id, model, consumed);
        return true;
    }
    if text == "nat-policy" {
        lower_vrp_nat_policy_stanza(tree, child_id, model, consumed);
        return true;
    }
    if let Some(rest) = text.strip_prefix("nat address-group ") {
        lower_vrp_nat_pool_stanza(tree, child_id, rest.trim(), model, consumed);
        return true;
    }
    if let Some(rest) = text.strip_prefix("nat server ")
        && is_leaf
        && lower_vrp_nat_server(rest, model)
    {
        consumed.mark(child_id);
        return true;
    }
    false
}

// ---------------------------------------------------------------------------
// Huawei USG / VRP Firewall: zones, security-policy, nat-policy, nat server
// ---------------------------------------------------------------------------

fn lower_vrp_firewall_zone_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let name = rest
        .strip_prefix("name ")
        .unwrap_or(rest)
        .split_whitespace()
        .next()
        .unwrap_or("");
    if name.is_empty() {
        return;
    }
    let zone = model
        .security_mut()
        .security_zones
        .entry(name.to_string())
        .or_insert_with(|| SecurityZone::new(name));
    let children: Vec<NodeId> = tree.arena[node_id].children.iter().collect();
    if children.is_empty() {
        consumed.mark(node_id);
        return;
    }
    let mut all_consumed = true;
    for cid in children {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let t = child.text.trim();
        if child.is_leaf()
            && let Some(iface) = t.strip_prefix("add interface ").map(str::trim)
            && !iface.is_empty()
        {
            zone.interfaces.insert(iface.to_string());
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn lower_vrp_security_policy_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut all_consumed = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let t = child.text.trim();
        if let Some(rname) = t.strip_prefix("rule name ").map(str::trim)
            && !rname.is_empty()
        {
            if !lower_vrp_security_rule(tree, cid, rname, model, consumed) {
                all_consumed = false;
            }
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

fn lower_vrp_security_rule(
    tree: &Tree,
    rule_id: NodeId,
    rname: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut rule = ZonePolicyRule::new(rname, AclAction::Deny);
    let mut all_consumed = true;

    for sub_id in tree.arena[rule_id].children.iter() {
        let Some(sub) = tree.get(sub_id) else {
            continue;
        };
        if sub.is_leaf() && apply_vrp_security_rule_leaf(sub.text.trim(), &mut rule) {
            consumed.mark(sub_id);
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(rule_id);
    }
    rule.ip_protocols.sort();
    rule.dst_ports.sort();
    model.security_mut().zone_policies.push(Arc::new(rule));
    all_consumed
}

fn apply_vrp_security_rule_leaf(text: &str, rule: &mut ZonePolicyRule) -> bool {
    if let Some(z) = text.strip_prefix("source-zone ").map(str::trim)
        && !z.is_empty()
    {
        if !z.eq_ignore_ascii_case("any") {
            rule.src_zones.insert(z.to_string());
        }
        return true;
    }
    if let Some(z) = text.strip_prefix("destination-zone ").map(str::trim)
        && !z.is_empty()
    {
        if !z.eq_ignore_ascii_case("any") {
            rule.dst_zones.insert(z.to_string());
        }
        return true;
    }
    if let Some(rest) = text.strip_prefix("source-address ") {
        return apply_vrp_policy_address(rest, &mut rule.src_prefixes, &mut rule.src_object_groups);
    }
    if let Some(rest) = text.strip_prefix("destination-address ") {
        return apply_vrp_policy_address(rest, &mut rule.dst_prefixes, &mut rule.dst_object_groups);
    }
    if let Some(svc) = text.strip_prefix("service ").map(str::trim)
        && !svc.is_empty()
    {
        if !svc.eq_ignore_ascii_case("any") {
            rule.applications.insert(svc.to_string());
            apply_vrp_well_known_service(svc, rule);
        }
        return true;
    }
    match text {
        "action permit" => {
            rule.action = AclAction::Permit;
            true
        }
        "action deny" => {
            rule.action = AclAction::Deny;
            true
        }
        "disable" => {
            rule.enabled = false;
            true
        }
        "enable" => {
            rule.enabled = true;
            true
        }
        _ => false,
    }
}

fn apply_vrp_policy_address(
    rest: &str,
    prefixes: &mut Vec<IpPrefix>,
    groups: &mut hier_config_ir::catalog::SharedStrSet,
) -> bool {
    let trimmed = rest.trim();
    if trimmed.eq_ignore_ascii_case("any") {
        return true;
    }
    if let Some(grp) = trimmed.strip_prefix("address-set ").map(str::trim)
        && !grp.is_empty()
    {
        groups.insert(grp.to_string());
        return true;
    }
    if let Some(pfx) = parse_vrp_address_spec(trimmed) {
        let ip_pfx = IpPrefix::V4(pfx);
        if !prefixes.contains(&ip_pfx) {
            prefixes.push(ip_pfx);
        }
        return true;
    }
    false
}

fn parse_vrp_address_spec(spec: &str) -> Option<Ipv4Prefix> {
    let toks: Vec<&str> = spec.split_whitespace().collect();
    match toks.as_slice() {
        [cidr] => {
            if cidr.contains('/') {
                cidr.parse::<Ipv4Prefix>().ok()
            } else {
                let ip = cidr.parse::<Ipv4Addr>().ok()?;
                Ipv4Prefix::new(ip, 32).ok()
            }
        }
        [ip_s, mask_s] | [ip_s, "mask", mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let plen = parse_mask_or_plen(mask_s)?;
            Ipv4Prefix::new(ip, plen).ok()
        }
        _ => None,
    }
}

fn apply_vrp_well_known_service(svc: &str, rule: &mut ZonePolicyRule) {
    let lower = svc.to_ascii_lowercase();
    let (proto, port) = match lower.as_str() {
        "http" | "www" => (IpProtocol::Tcp, Some(80)),
        "https" => (IpProtocol::Tcp, Some(443)),
        "ssh" => (IpProtocol::Tcp, Some(22)),
        "telnet" => (IpProtocol::Tcp, Some(23)),
        "ftp" => (IpProtocol::Tcp, Some(21)),
        "smtp" => (IpProtocol::Tcp, Some(25)),
        "dns" => (IpProtocol::Udp, Some(53)),
        "icmp" => (IpProtocol::Icmp, None),
        _ => return,
    };
    if !rule.ip_protocols.contains(&proto) {
        rule.ip_protocols.push(proto);
    }
    if let Some(p) = port {
        let pr = PortRange::single(p);
        if !rule.dst_ports.contains(&pr) {
            rule.dst_ports.push(pr);
        }
    }
}

fn lower_vrp_nat_pool_stanza(
    tree: &Tree,
    node_id: NodeId,
    rest: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let Some(name) = rest.split_whitespace().next() else {
        return;
    };
    let mut start_ip: Option<Ipv4Addr> = None;
    let mut end_ip: Option<Ipv4Addr> = None;
    let mut all_consumed = true;

    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        if child.is_leaf()
            && let ["section", _, s, e] = toks.as_slice()
            && let (Ok(sip), Ok(eip)) = (s.parse::<Ipv4Addr>(), e.parse::<Ipv4Addr>())
        {
            start_ip = Some(sip);
            end_ip = Some(eip);
            consumed.mark(cid);
        } else {
            all_consumed = false;
        }
    }
    if let (Some(s), Some(e)) = (start_ip, end_ip) {
        model.security_mut().nat_pools.insert(
            name.to_string(),
            NatPool {
                name: name.to_string(),
                start_ip: s,
                end_ip: e,
                prefix_len: 32,
            },
        );
        if all_consumed {
            consumed.mark(node_id);
        }
    }
}

fn lower_vrp_nat_policy_stanza(
    tree: &Tree,
    node_id: NodeId,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let mut all_consumed = true;
    for cid in tree.arena[node_id].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let t = child.text.trim();
        if let Some(rname) = t.strip_prefix("rule name ").map(str::trim)
            && !rname.is_empty()
        {
            if !lower_vrp_nat_policy_rule(tree, cid, rname, model, consumed) {
                all_consumed = false;
            }
        } else {
            all_consumed = false;
        }
    }
    if all_consumed {
        consumed.mark(node_id);
    }
}

enum VrpNatAction {
    SourceEasyIp,
    SourcePool { pool: String, overload: bool },
    DestinationStatic { ip: Ipv4Addr },
}

fn parse_vrp_nat_action(text: &str) -> Option<VrpNatAction> {
    let toks: Vec<&str> = text.split_whitespace().collect();
    match toks.as_slice() {
        ["action", "source-nat", "easy-ip"] => Some(VrpNatAction::SourceEasyIp),
        ["action", "source-nat", "address-group", pool] => Some(VrpNatAction::SourcePool {
            pool: (*pool).to_string(),
            overload: true,
        }),
        ["action", "source-nat", "address-group", pool, "no-pat"] => {
            Some(VrpNatAction::SourcePool {
                pool: (*pool).to_string(),
                overload: false,
            })
        }
        [
            "action",
            "destination-nat",
            "static",
            "address-to-address",
            "address",
            ip_s,
            ..,
        ] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            Some(VrpNatAction::DestinationStatic { ip })
        }
        _ => None,
    }
}

fn lower_vrp_nat_policy_rule(
    tree: &Tree,
    rule_id: NodeId,
    rname: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut dst_zone: Option<String> = None;
    let mut src_prefix: Option<Ipv4Prefix> = None;
    let mut dst_prefix: Option<Ipv4Prefix> = None;
    let mut action: Option<VrpNatAction> = None;
    let mut consumed_children: Vec<NodeId> = Vec::new();
    let mut all_consumed = true;

    for sub_id in tree.arena[rule_id].children.iter() {
        let Some(sub) = tree.get(sub_id) else {
            continue;
        };
        let t = sub.text.trim();
        if !sub.is_leaf() {
            all_consumed = false;
            continue;
        }
        if let Some(z) = t.strip_prefix("destination-zone ").map(str::trim)
            && !z.is_empty()
        {
            dst_zone = Some(z.to_string());
            consumed_children.push(sub_id);
        } else if let Some(rest) = t.strip_prefix("source-address ")
            && let Some(pfx) = parse_vrp_address_spec(rest.trim())
        {
            src_prefix = Some(pfx);
            consumed_children.push(sub_id);
        } else if let Some(rest) = t.strip_prefix("destination-address ")
            && let Some(pfx) = parse_vrp_address_spec(rest.trim())
        {
            dst_prefix = Some(pfx);
            consumed_children.push(sub_id);
        } else if let Some(act) = parse_vrp_nat_action(t) {
            action = Some(act);
            consumed_children.push(sub_id);
        } else {
            all_consumed = false;
        }
    }

    let Some(act) = action else {
        return false;
    };
    for cid in consumed_children {
        consumed.mark(cid);
    }
    if all_consumed {
        consumed.mark(rule_id);
    }

    push_vrp_nat_policy_rule(rname, act, dst_zone, src_prefix, dst_prefix, model);
    all_consumed
}

fn push_vrp_nat_policy_rule(
    rname: &str,
    act: VrpNatAction,
    dst_zone: Option<String>,
    src_prefix: Option<Ipv4Prefix>,
    dst_prefix: Option<Ipv4Prefix>,
    model: &mut NeutralConfig,
) {
    match act {
        VrpNatAction::SourceEasyIp => {
            model.security_mut().nat_rules.push(NatRule {
                name: rname.to_string(),
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: src_prefix.map(IpPrefix::V4),
                translated_prefix: None,
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: dst_zone,
                vrf: None,
                overload: true,
                match_route_map: None,
                reversible: false,
            });
        }
        VrpNatAction::SourcePool { pool, overload } => {
            model.security_mut().nat_rules.push(NatRule {
                name: rname.to_string(),
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: src_prefix.map(IpPrefix::V4),
                translated_prefix: None,
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: Some(pool),
                interface: dst_zone,
                vrf: None,
                overload,
                match_route_map: None,
                reversible: false,
            });
        }
        VrpNatAction::DestinationStatic { ip } => {
            if let Ok(t_pfx) = Ipv4Prefix::new(ip, 32) {
                model.security_mut().nat_rules.push(NatRule {
                    name: rname.to_string(),
                    direction: NatDirection::Destination,
                    kind: NatKind::Static,
                    match_acl: None,
                    match_prefix: dst_prefix.map(IpPrefix::V4),
                    translated_prefix: Some(IpPrefix::V4(t_pfx)),
                    ip_protocol: None,
                    match_port: None,
                    translated_port: None,
                    pool_name: None,
                    interface: dst_zone,
                    vrf: None,
                    overload: false,
                    match_route_map: None,
                    reversible: false,
                });
            }
        }
    }
}

fn parse_vrp_port_token(tok: &str) -> Option<u16> {
    if let Ok(p) = tok.parse::<u16>() {
        return Some(p);
    }
    match tok.to_ascii_lowercase().as_str() {
        "ftp" => Some(21),
        "ssh" => Some(22),
        "telnet" => Some(23),
        "smtp" => Some(25),
        "dns" => Some(53),
        "www" | "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

fn lower_vrp_nat_server(rest: &str, model: &mut NeutralConfig) -> bool {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.is_empty() {
        return false;
    }
    let mut idx = 0;
    let mut name: Option<String> = None;
    let first_is_kw = matches!(
        toks[0],
        "zone" | "protocol" | "global" | "inside" | "vpn-instance"
    );
    if !first_is_kw {
        name = Some(toks[0].to_string());
        idx = 1;
    }

    let mut zone: Option<String> = None;
    let mut vrf: Option<String> = None;
    let mut ip_protocol: Option<u8> = None;
    let mut global_ip: Option<Ipv4Addr> = None;
    let mut global_port: Option<u16> = None;
    let mut inside_ip: Option<Ipv4Addr> = None;
    let mut inside_port: Option<u16> = None;

    while idx < toks.len() {
        match toks[idx] {
            "zone" if idx + 1 < toks.len() => {
                zone = Some(toks[idx + 1].to_string());
                idx += 2;
            }
            "vpn-instance" if idx + 1 < toks.len() => {
                vrf = Some(toks[idx + 1].to_string());
                idx += 2;
            }
            "protocol" if idx + 1 < toks.len() => {
                ip_protocol = match toks[idx + 1].to_ascii_lowercase().as_str() {
                    "tcp" => Some(6),
                    "udp" => Some(17),
                    "icmp" => Some(1),
                    other => other.parse::<u8>().ok(),
                };
                idx += 2;
            }
            "global" if idx + 1 < toks.len() => {
                if let Ok(ip) = toks[idx + 1].parse::<Ipv4Addr>() {
                    global_ip = Some(ip);
                    idx += 2;
                    if idx < toks.len()
                        && let Some(p) = parse_vrp_port_token(toks[idx])
                    {
                        global_port = Some(p);
                        idx += 1;
                    }
                } else {
                    idx += 1;
                }
            }
            "inside" if idx + 1 < toks.len() => {
                if let Ok(ip) = toks[idx + 1].parse::<Ipv4Addr>() {
                    inside_ip = Some(ip);
                    idx += 2;
                    if idx < toks.len()
                        && let Some(p) = parse_vrp_port_token(toks[idx])
                    {
                        inside_port = Some(p);
                        idx += 1;
                    }
                } else {
                    idx += 1;
                }
            }
            _ => idx += 1,
        }
    }

    let (Some(g_ip), Some(i_ip)) = (global_ip, inside_ip) else {
        return false;
    };
    let (Ok(g_pfx), Ok(i_pfx)) = (Ipv4Prefix::new(g_ip, 32), Ipv4Prefix::new(i_ip, 32)) else {
        return false;
    };
    let rule_name = name.unwrap_or_else(|| match global_port {
        Some(p) => format!("nat-server-{g_ip}-{p}"),
        None => format!("nat-server-{g_ip}"),
    });
    model.security_mut().nat_rules.push(NatRule {
        name: rule_name,
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4(g_pfx)),
        translated_prefix: Some(IpPrefix::V4(i_pfx)),
        ip_protocol,
        match_port: global_port,
        translated_port: inside_port,
        pool_name: None,
        interface: zone,
        vrf,
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    true
}

fn emit_vrp_firewall_zones(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for zone in model
        .security_zones()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let node = add_line_f(tree, tree.root, &format!("firewall zone {}", zone.name))?;
        for iface in &zone.interfaces {
            add_line_f(tree, node, &format!("add interface {iface}"))?;
        }
    }
    Ok(())
}

fn emit_vrp_security_policy(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    if model.zone_policies().is_empty() {
        return Ok(());
    }
    let root = tree.add_child(tree.root, "security-policy", false, false)?;
    for rule in model.zone_policies() {
        let rnode = add_line_f(tree, root, &format!("rule name {}", rule.name))?;
        for z in &rule.src_zones {
            add_line_f(tree, rnode, &format!("source-zone {z}"))?;
        }
        for z in &rule.dst_zones {
            add_line_f(tree, rnode, &format!("destination-zone {z}"))?;
        }
        for pfx in &rule.src_prefixes {
            if let IpPrefix::V4(v4) = pfx {
                add_line_f(
                    tree,
                    rnode,
                    &format!("source-address {} {}", v4.addr(), v4.mask()),
                )?;
            }
        }
        for grp in &rule.src_object_groups {
            add_line_f(tree, rnode, &format!("source-address address-set {grp}"))?;
        }
        for pfx in &rule.dst_prefixes {
            if let IpPrefix::V4(v4) = pfx {
                add_line_f(
                    tree,
                    rnode,
                    &format!("destination-address {} {}", v4.addr(), v4.mask()),
                )?;
            }
        }
        for grp in &rule.dst_object_groups {
            add_line_f(
                tree,
                rnode,
                &format!("destination-address address-set {grp}"),
            )?;
        }
        for app in &rule.applications {
            add_line_f(tree, rnode, &format!("service {app}"))?;
        }
        if !rule.enabled {
            add_line_f(tree, rnode, "disable")?;
        }
        let act = match rule.action {
            AclAction::Permit => "action permit",
            AclAction::Deny => "action deny",
        };
        add_line_f(tree, rnode, act)?;
    }
    Ok(())
}

fn emit_vrp_nat_pools(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pool in model
        .nat_pools()
        .into_iter()
        .flat_map(std::collections::BTreeMap::values)
    {
        let node = add_line_f(tree, tree.root, &format!("nat address-group {}", pool.name))?;
        add_line_f(
            tree,
            node,
            &format!("section 0 {} {}", pool.start_ip, pool.end_ip),
        )?;
    }
    Ok(())
}

fn emit_vrp_nat_policy(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let snat_rules: Vec<&NatRule> = model
        .nat_rules()
        .iter()
        .filter(|r| r.direction == NatDirection::Source)
        .collect();
    if snat_rules.is_empty() {
        return Ok(());
    }
    let root = tree.add_child(tree.root, "nat-policy", false, false)?;
    for rule in snat_rules {
        let rnode = add_line_f(tree, root, &format!("rule name {}", rule.name))?;
        if let Some(zone) = &rule.interface {
            add_line_f(tree, rnode, &format!("destination-zone {zone}"))?;
        }
        if let Some(IpPrefix::V4(v4)) = rule.match_prefix {
            add_line_f(
                tree,
                rnode,
                &format!("source-address {} {}", v4.addr(), v4.mask()),
            )?;
        }
        if let Some(pool) = &rule.pool_name {
            let line = if rule.overload {
                format!("action source-nat address-group {pool}")
            } else {
                format!("action source-nat address-group {pool} no-pat")
            };
            add_line_f(tree, rnode, &line)?;
        } else {
            tree.add_child(rnode, "action source-nat easy-ip", false, false)?;
        }
    }
    Ok(())
}

fn emit_vrp_nat_servers(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for rule in model.nat_rules() {
        if rule.direction != NatDirection::Destination {
            continue;
        }
        let (Some(IpPrefix::V4(g_pfx)), Some(IpPrefix::V4(i_pfx))) =
            (rule.match_prefix, rule.translated_prefix)
        else {
            continue;
        };
        let mut line = format!("nat server {}", rule.name);
        if let Some(zone) = &rule.interface {
            let _ = write!(line, " zone {zone}");
        }
        if let Some(proto) = rule.ip_protocol {
            match proto {
                6 => line.push_str(" protocol tcp"),
                17 => line.push_str(" protocol udp"),
                1 => line.push_str(" protocol icmp"),
                other => {
                    let _ = write!(line, " protocol {other}");
                }
            }
        }
        let _ = write!(line, " global {}", g_pfx.addr());
        if let Some(gp) = rule.match_port {
            let _ = write!(line, " {gp}");
        }
        let _ = write!(line, " inside {}", i_pfx.addr());
        if let Some(ip_port) = rule.translated_port {
            let _ = write!(line, " {ip_port}");
        }
        if let Some(vrf) = &rule.vrf {
            let _ = write!(line, " vpn-instance {vrf}");
        }
        add_line_f(tree, tree.root, &line)?;
    }
    Ok(())
}
