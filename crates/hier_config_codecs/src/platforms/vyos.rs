//! Bidirectional vendor-neutral codec for set-style `VyOS` (`Platform::Vyos`).
//!
//! Covers `set system host-name`, `set interfaces ...` (IPv4/IPv6 addresses,
//! description, disable, MTU, VRF, firewall bindings), `set vrf name ...`,
//! `set protocols static route` / `route6` (global and per-VRF), and
//! `set firewall name` / `ipv6-name` rules.

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVrf, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    StructureRef,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;

/// Bidirectional [`PlatformCodec`] implementation for set-style `VyOS` configurations.
#[derive(Debug, Clone, Copy, Default)]
pub struct VyosCodec;

/// Shared static [`VyosCodec`] instance registered for [`Platform::Vyos`].
pub static VYOS_CODEC: VyosCodec = VyosCodec;

const ACL_SEQ_STEP: u32 = 10;

impl PlatformCodec for VyosCodec {
    fn platform(&self) -> Platform {
        Platform::Vyos
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        let mut out = Tree::new(tree.driver.clone());
        let root_children: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();

        for child_id in root_children {
            let Some(node) = tree.get(child_id) else {
                continue;
            };
            let trimmed = node.text.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            let canonical_line = canonicalize_vyos_set_line(trimmed);
            out.add_child(out.root, &canonical_line, false, false)?;
        }

        Ok(out)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let mut state = VyosLowerState::default();

        let root_children: Vec<NodeId> = canonical_tree.arena[canonical_tree.root]
            .children
            .iter()
            .collect();

        for child_id in root_children {
            let Some(node) = canonical_tree.get(child_id) else {
                continue;
            };
            if !node.is_leaf() {
                continue;
            }
            let text = node.text.trim();
            let tokens = tokenize_vyos_line(text);
            let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
            if refs.first() != Some(&"set") {
                continue;
            }
            if lower_set_tokens(&refs[1..], text, child_id, &mut model, &mut state) {
                consumed.mark(child_id);
            }
        }

        finalize_vyos_state(state, &mut model, consumed);
        model.structure_references_mut().sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });

        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::Vyos);

        if let Some(hostname) = &model.system.hostname {
            add_root_line(
                &mut tree,
                &format!("set system host-name {}", format_vyos_token(hostname)),
            )?;
        }

        emit_vrfs(&mut tree, &model.vrfs)?;
        emit_interfaces(&mut tree, &model.interfaces)?;
        emit_static_routes(&mut tree, &model.routing.static_routes)?;
        if let Some(acls) = model.ipv4_acls() {
            for acl in acls.values() {
                emit_firewall_rules(
                    &mut tree,
                    "name",
                    &acl.name,
                    acl.lines.iter().map(firewall_rule_ref!()),
                )?;
            }
        }
        if let Some(acls) = model.ipv6_acls() {
            for acl in acls.values() {
                emit_firewall_rules(
                    &mut tree,
                    "ipv6-name",
                    &acl.name,
                    acl.lines.iter().map(firewall_rule_ref!()),
                )?;
            }
        }
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

#[derive(Default)]
struct VyosLowerState {
    route_order: Vec<(String, IpPrefix)>,
    routes: BTreeMap<(String, IpPrefix), RouteAccumulator>,
    v4_firewalls: BTreeMap<String, BTreeMap<u32, RuleBuilder<Ipv4Prefix>>>,
    v6_firewalls: BTreeMap<String, BTreeMap<u32, RuleBuilder<Ipv6Prefix>>>,
}

#[derive(Default)]
struct RouteAccumulator {
    next_hops: Vec<(StaticRouteNextHop, Option<u8>, NodeId, String)>,
}

struct RuleBuilder<P> {
    action: Option<AclAction>,
    protocol: IpProtocol,
    src_prefix: Option<P>,
    dst_prefix: Option<P>,
    src_ports: Vec<PortRange>,
    dst_ports: Vec<PortRange>,
    log: bool,
    node_ids: Vec<NodeId>,
}

impl<P> Default for RuleBuilder<P> {
    fn default() -> Self {
        Self {
            action: None,
            protocol: IpProtocol::Any,
            src_prefix: None,
            dst_prefix: None,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            log: false,
            node_ids: Vec::new(),
        }
    }
}

fn canonicalize_vyos_set_line(line: &str) -> String {
    let mut tokens = tokenize_vyos_line(line);
    if tokens.first().map(String::as_str) != Some("set") {
        return line.to_string();
    }

    // Normalize `firewall name|ipv6-name <acl> rule <seq> action reject` -> `drop`
    if tokens.len() >= 8
        && tokens[1] == "firewall"
        && matches!(tokens[2].as_str(), "name" | "ipv6-name")
        && tokens[4] == "rule"
        && tokens[6] == "action"
        && tokens[7] == "reject"
    {
        tokens[7] = "drop".to_string();
    }

    format_vyos_tokens(&tokens)
}

fn tokenize_vyos_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote_char: Option<char> = None;

    for ch in line.chars() {
        if let Some(q) = quote_char {
            if ch == q {
                quote_char = None;
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote_char = Some(ch);
        } else if ch.is_ascii_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn format_vyos_token(tok: &str) -> String {
    if tok.is_empty() || tok.chars().any(char::is_whitespace) {
        format!("\"{tok}\"")
    } else {
        tok.to_string()
    }
}

fn format_vyos_tokens(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|t| format_vyos_token(t))
        .collect::<Vec<_>>()
        .join(" ")
}

fn infer_vyos_iface_kind(name: &str) -> (&'static str, &str, Option<&str>) {
    let (base, vif) = match name.split_once('.') {
        Some((b, v)) if v.parse::<u16>().is_ok() => (b, Some(v)),
        _ => (name, None),
    };
    let kind = if base == "lo"
        || base
            .strip_prefix("lo")
            .is_some_and(|s| s.chars().all(|c| c.is_ascii_digit()))
    {
        "loopback"
    } else if base.starts_with("bond") {
        "bonding"
    } else if base.starts_with("br") {
        "bridge"
    } else if base.starts_with("dum") {
        "dummy"
    } else if base.starts_with("wg") {
        "wireguard"
    } else {
        "ethernet"
    };
    (kind, base, vif)
}

fn ensure_interface<'a>(
    model: &'a mut NeutralConfig,
    iface_name: &str,
) -> &'a mut NeutralInterface {
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Interface, iface_name));
    model
        .interfaces
        .entry(iface_name.to_string())
        .or_insert_with(|| NeutralInterface::new(iface_name))
}

fn ensure_vrf<'a>(model: &'a mut NeutralConfig, vrf_name: &str) -> &'a mut NeutralVrf {
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vrf, vrf_name));
    model
        .vrfs
        .entry(vrf_name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: vrf_name.to_string(),
            ..NeutralVrf::default()
        })
}

fn lower_set_tokens(
    tokens: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    state: &mut VyosLowerState,
) -> bool {
    match tokens {
        ["system", "host-name", host] => {
            model.system.hostname = Some((*host).to_string());
            true
        }
        ["interfaces", _kind, iface, "vif", vid, rest @ ..] => {
            let logical = format!("{iface}.{vid}");
            lower_interface_rest(&logical, rest, line_text, model)
        }
        ["interfaces", _kind, iface, rest @ ..] => {
            lower_interface_rest(iface, rest, line_text, model)
        }
        ["vrf", "name", vrf, "description", desc] => {
            ensure_vrf(model, vrf).description = Some((*desc).to_string());
            true
        }
        ["vrf", "name", vrf, "protocols", "static", rest @ ..] => {
            ensure_vrf(model, vrf);
            lower_static_route_tokens(vrf, rest, line_text, node_id, state)
        }
        ["protocols", "static", rest @ ..] => {
            lower_static_route_tokens(DEFAULT_VRF, rest, line_text, node_id, state)
        }
        [
            "firewall",
            kind @ ("name" | "ipv6-name"),
            acl_name,
            "rule",
            seq_str,
            rest @ ..,
        ] => lower_firewall_rule_tokens(
            kind == &"ipv6-name",
            acl_name,
            seq_str,
            rest,
            node_id,
            state,
        ),
        _ => false,
    }
}

fn lower_interface_rest(
    iface_name: &str,
    rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
) -> bool {
    match rest {
        ["description", desc] => {
            ensure_interface(model, iface_name).set_description(*desc);
            true
        }
        ["disable"] => {
            ensure_interface(model, iface_name).enabled = false;
            true
        }
        ["mtu", mtu_str] => {
            if let Ok(mtu) = mtu_str.parse::<u32>() {
                ensure_interface(model, iface_name).mtu = Some(mtu);
                true
            } else {
                false
            }
        }
        ["vrf", vrf_name] => {
            ensure_interface(model, iface_name).l3_mut().vrf = Some((*vrf_name).to_string());
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vrf, *vrf_name),
                context: format!("interface {iface_name} vrf"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["address", cidr] => {
            if let Ok(v4) = cidr.parse::<Ipv4Prefix>() {
                ensure_interface(model, iface_name)
                    .l3_mut()
                    .ipv4_addresses
                    .push(v4);
                return true;
            }
            if let Ok(v6) = cidr.parse::<Ipv6Prefix>() {
                ensure_interface(model, iface_name)
                    .l3_mut()
                    .ipv6_addresses
                    .push(v6);
                return true;
            }
            false
        }
        [
            "firewall",
            dir @ ("in" | "out"),
            kind @ ("name" | "ipv6-name"),
            acl_name,
        ] => {
            let iface = ensure_interface(model, iface_name);
            let (struct_kind, field) = match (*kind, *dir) {
                ("name", "in") => {
                    iface.security_mut().ingress_ipv4_acl = Some((*acl_name).to_string());
                    (StructureKind::Ipv4Acl, "ingress_ipv4_acl")
                }
                ("name", _) => {
                    iface.security_mut().egress_ipv4_acl = Some((*acl_name).to_string());
                    (StructureKind::Ipv4Acl, "egress_ipv4_acl")
                }
                (_, "in") => {
                    iface.security_mut().ingress_ipv6_acl = Some((*acl_name).to_string());
                    (StructureKind::Ipv6Acl, "ingress_ipv6_acl")
                }
                _ => {
                    iface.security_mut().egress_ipv6_acl = Some((*acl_name).to_string());
                    (StructureKind::Ipv6Acl, "egress_ipv6_acl")
                }
            };
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(struct_kind, *acl_name),
                context: format!("interface {iface_name} {field}"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        _ => false,
    }
}

fn lower_static_route_tokens(
    vrf_name: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    state: &mut VyosLowerState,
) -> bool {
    let (prefix, tail) = match rest {
        ["route", prefix_str, tail @ ..] => {
            let Ok(v4) = prefix_str.parse::<Ipv4Prefix>() else {
                return false;
            };
            (IpPrefix::V4(v4), tail)
        }
        ["route6", prefix_str, tail @ ..] => {
            let Ok(v6) = prefix_str.parse::<Ipv6Prefix>() else {
                return false;
            };
            (IpPrefix::V6(v6), tail)
        }
        _ => return false,
    };

    let (nh_tokens, ad) = match tail {
        [head @ .., "distance", ad_str] => {
            let Ok(ad) = ad_str.parse::<u8>() else {
                return false;
            };
            (head, Some(ad))
        }
        _ => (tail, None),
    };
    let next_hop = match nh_tokens {
        ["next-hop", ip_str] => {
            let Ok(address) = ip_str.parse::<IpAddr>() else {
                return false;
            };
            StaticRouteNextHop::Ip { address }
        }
        ["interface", iface] => StaticRouteNextHop::Interface {
            interface: (*iface).to_string(),
        },
        ["blackhole"] => StaticRouteNextHop::Discard,
        _ => return false,
    };

    let key = (vrf_name.to_string(), prefix);
    if !state.routes.contains_key(&key) {
        state.route_order.push(key.clone());
    }
    state.routes.entry(key).or_default().next_hops.push((
        next_hop,
        ad,
        node_id,
        line_text.to_string(),
    ));
    // Marked consumed in finalize_vyos_state.
    false
}

fn lower_firewall_rule_tokens(
    is_v6: bool,
    acl_name: &str,
    seq_str: &str,
    rest: &[&str],
    node_id: NodeId,
    state: &mut VyosLowerState,
) -> bool {
    let Ok(seq) = seq_str.parse::<u32>() else {
        return false;
    };
    if is_v6 {
        insert_firewall_rule(&mut state.v6_firewalls, acl_name, seq, rest, node_id);
    } else {
        insert_firewall_rule(&mut state.v4_firewalls, acl_name, seq, rest, node_id);
    }
    false
}

fn insert_firewall_rule<P: std::str::FromStr>(
    map: &mut BTreeMap<String, BTreeMap<u32, RuleBuilder<P>>>,
    acl_name: &str,
    seq: u32,
    rest: &[&str],
    node_id: NodeId,
) {
    let rule = map
        .entry(acl_name.to_string())
        .or_default()
        .entry(seq)
        .or_default();
    if apply_rule_tokens(rule, rest) {
        rule.node_ids.push(node_id);
    }
}

fn apply_rule_tokens<P: std::str::FromStr>(rule: &mut RuleBuilder<P>, rest: &[&str]) -> bool {
    match rest {
        ["source", "address", cidr] => cidr.parse::<P>().is_ok_and(|p| {
            rule.src_prefix = Some(p);
            true
        }),
        ["destination", "address", cidr] => cidr.parse::<P>().is_ok_and(|p| {
            rule.dst_prefix = Some(p);
            true
        }),
        ["action", "accept"] => {
            rule.action = Some(AclAction::Permit);
            true
        }
        ["action", "drop" | "reject"] => {
            rule.action = Some(AclAction::Deny);
            true
        }
        ["protocol", "all"] => {
            rule.protocol = IpProtocol::Any;
            true
        }
        ["protocol", proto_str] => proto_str.parse::<IpProtocol>().is_ok_and(|proto| {
            rule.protocol = proto;
            true
        }),
        ["source", "port", port_str] => parse_vyos_port_range(port_str).is_some_and(|range| {
            rule.src_ports.push(range);
            true
        }),
        ["destination", "port", port_str] => parse_vyos_port_range(port_str).is_some_and(|range| {
            rule.dst_ports.push(range);
            true
        }),
        ["log", "enable"] => {
            rule.log = true;
            true
        }
        _ => false,
    }
}

fn parse_vyos_port_range(tok: &str) -> Option<PortRange> {
    if let Some((s, e)) = tok.split_once('-') {
        let start = s.parse::<u16>().ok()?;
        let end = e.parse::<u16>().ok()?;
        PortRange::new(start, end).ok()
    } else {
        let port = tok.parse::<u16>().ok()?;
        Some(PortRange::single(port))
    }
}

fn finalize_vyos_static_routes(
    route_order: Vec<(String, IpPrefix)>,
    routes: &mut BTreeMap<(String, IpPrefix), RouteAccumulator>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for key in route_order {
        let Some(acc) = routes.remove(&key) else {
            continue;
        };
        let (vrf, prefix) = key;
        for (next_hop, admin_distance, node_id, line_text) in acc.next_hops {
            if let StaticRouteNextHop::Interface { ref interface } = next_hop {
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Interface, interface.clone()),
                    context: "static_route next_hop".to_string(),
                    line_text: Some(line_text),
                });
            }
            model.routing.static_routes.push(StaticRoute {
                vrf: vrf.clone(),
                prefix,
                next_hop,
                admin_distance,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
            consumed.mark(node_id);
        }
    }
}

fn finalize_firewalls<P, L>(
    firewalls: BTreeMap<String, BTreeMap<u32, RuleBuilder<P>>>,
    kind: StructureKind,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    build_line: impl Fn(u32, AclAction, RuleBuilder<P>) -> L,
    mut insert_acl: impl FnMut(&mut NeutralConfig, String, Vec<L>),
) {
    for (name, rules) in firewalls {
        let mut lines = Vec::new();
        for (seq, rb) in rules {
            if let Some(action) = rb.action {
                for &id in &rb.node_ids {
                    consumed.mark(id);
                    consumed.record_definition(StructureId::new(kind, &name), id);
                }
                lines.push(build_line(seq, action, rb));
            }
        }
        if !lines.is_empty() {
            model
                .defined_structures_mut()
                .insert(StructureId::new(kind, &name));
            insert_acl(model, name, lines);
        }
    }
}

macro_rules! build_acl_line {
    ($ty:ident, $seq:expr, $action:expr, $rb:expr) => {
        $ty {
            name: None,
            sequence: Some($seq),
            action: $action,
            protocol: $rb.protocol,
            src_prefix: $rb.src_prefix,
            dst_prefix: $rb.dst_prefix,
            src_ports: $rb.src_ports,
            dst_ports: $rb.dst_ports,
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            log: $rb.log,
            src_object_group: None,
            dst_object_group: None,
            service_object_group: None,
            dscps: Vec::new(),
            ttl: None,
            tracked: false,
            interface_match: None,
        }
    };
}

fn finalize_vyos_state(
    mut state: VyosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    finalize_vyos_static_routes(state.route_order, &mut state.routes, model, consumed);

    finalize_firewalls(
        state.v4_firewalls,
        StructureKind::Ipv4Acl,
        model,
        consumed,
        |seq, action, rb| build_acl_line!(AclLine, seq, action, rb),
        |m, name, lines| {
            m.security_mut()
                .ipv4_acls
                .insert(name.clone(), IpAccessList { name, lines });
        },
    );
    finalize_firewalls(
        state.v6_firewalls,
        StructureKind::Ipv6Acl,
        model,
        consumed,
        |seq, action, rb| build_acl_line!(Ipv6AclLine, seq, action, rb),
        |m, name, lines| {
            m.security_mut()
                .ipv6_acls
                .insert(name.clone(), Ipv6AccessList { name, lines });
        },
    );
}

// ---------------------------------------------------------------------------
// Emission helpers
// ---------------------------------------------------------------------------

fn add_root_line(tree: &mut Tree, line: &str) -> Result<(), RenderError> {
    tree.add_child(tree.root, line, false, false)?;
    Ok(())
}

fn emit_vrfs(tree: &mut Tree, vrfs: &BTreeMap<String, NeutralVrf>) -> Result<(), RenderError> {
    for vrf in vrfs.values() {
        if let Some(desc) = &vrf.description {
            add_root_line(
                tree,
                &format!(
                    "set vrf name {} description {}",
                    vrf.name,
                    format_vyos_token(desc)
                ),
            )?;
        }
    }
    Ok(())
}

fn emit_interfaces(
    tree: &mut Tree,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    for iface in interfaces.values() {
        let (kind, base, vif) = infer_vyos_iface_kind(&iface.name);
        let prefix = match vif {
            Some(vid) => format!("set interfaces {kind} {base} vif {vid}"),
            None => format!("set interfaces {kind} {base}"),
        };

        for addr in iface.ipv4_addresses() {
            add_root_line(tree, &format!("{prefix} address {addr}"))?;
        }
        for addr in iface.ipv6_addresses() {
            add_root_line(tree, &format!("{prefix} address {addr}"))?;
        }
        if let Some(desc) = &iface.description {
            add_root_line(
                tree,
                &format!("{prefix} description {}", format_vyos_token(desc)),
            )?;
        }
        if let Some(mtu) = iface.mtu {
            add_root_line(tree, &format!("{prefix} mtu {mtu}"))?;
        }
        if let Some(vrf) = iface.vrf() {
            add_root_line(tree, &format!("{prefix} vrf {vrf}"))?;
        }
        for (dir, fw_kind, acl) in [
            ("in", "name", iface.ingress_ipv4_acl()),
            ("out", "name", iface.egress_ipv4_acl()),
            ("in", "ipv6-name", iface.ingress_ipv6_acl()),
            ("out", "ipv6-name", iface.egress_ipv6_acl()),
        ] {
            if let Some(acl) = acl {
                add_root_line(tree, &format!("{prefix} firewall {dir} {fw_kind} {acl}"))?;
            }
        }
        if !iface.enabled {
            add_root_line(tree, &format!("{prefix} disable"))?;
        }
    }
    Ok(())
}

fn emit_static_routes(tree: &mut Tree, routes: &[StaticRoute]) -> Result<(), RenderError> {
    for route in routes {
        let base = if route.vrf == DEFAULT_VRF {
            "set protocols static".to_string()
        } else {
            format!("set vrf name {} protocols static", route.vrf)
        };
        let route_kw = if route.prefix.is_ipv6() {
            "route6"
        } else {
            "route"
        };
        let nh_part = match &route.next_hop {
            StaticRouteNextHop::Ip { address }
            | StaticRouteNextHop::InterfaceAndIp { address, .. } => format!("next-hop {address}"),
            StaticRouteNextHop::Interface { interface } => format!("interface {interface}"),
            StaticRouteNextHop::Discard => "blackhole".to_string(),
            StaticRouteNextHop::NextVrf { .. } => {
                return Err(RenderError::UnsupportedFeature {
                    platform: Platform::Vyos,
                    feature: "static_route.next_vrf".to_string(),
                });
            }
        };
        let mut line = format!("{base} {route_kw} {} {nh_part}", route.prefix);
        if let Some(ad) = route.admin_distance {
            let _ = write!(line, " distance {ad}");
        }
        add_root_line(tree, &line)?;
    }
    Ok(())
}

struct FirewallRuleRef<'a, P> {
    sequence: Option<u32>,
    action: AclAction,
    protocol: IpProtocol,
    src_prefix: Option<P>,
    dst_prefix: Option<P>,
    src_ports: &'a [PortRange],
    dst_ports: &'a [PortRange],
    log: bool,
}

macro_rules! firewall_rule_ref {
    () => {
        |line| FirewallRuleRef {
            sequence: line.sequence,
            action: line.action,
            protocol: line.protocol,
            src_prefix: line.src_prefix,
            dst_prefix: line.dst_prefix,
            src_ports: &line.src_ports,
            dst_ports: &line.dst_ports,
            log: line.log,
        }
    };
}
use firewall_rule_ref;

fn emit_firewall_rules<'a, P: std::fmt::Display + Copy>(
    tree: &mut Tree,
    fw_kind: &str,
    name: &str,
    lines: impl Iterator<Item = FirewallRuleRef<'a, P>>,
) -> Result<(), RenderError> {
    for (idx, line) in lines.enumerate() {
        let seq = line.sequence.unwrap_or_else(|| {
            u32::try_from(idx + 1)
                .unwrap_or(u32::MAX / ACL_SEQ_STEP)
                .saturating_mul(ACL_SEQ_STEP)
        });
        let prefix = format!("set firewall {fw_kind} {name} rule {seq}");
        let action = match line.action {
            AclAction::Permit => "accept",
            AclAction::Deny => "drop",
        };
        add_root_line(tree, &format!("{prefix} action {action}"))?;
        if line.protocol != IpProtocol::Any {
            add_root_line(tree, &format!("{prefix} protocol {}", line.protocol))?;
        }
        if let Some(src) = line.src_prefix {
            add_root_line(tree, &format!("{prefix} source address {src}"))?;
        }
        for port in line.src_ports {
            add_root_line(tree, &format!("{prefix} source port {port}"))?;
        }
        if let Some(dst) = line.dst_prefix {
            add_root_line(tree, &format!("{prefix} destination address {dst}"))?;
        }
        for port in line.dst_ports {
            add_root_line(tree, &format!("{prefix} destination port {port}"))?;
        }
        if line.log {
            add_root_line(tree, &format!("{prefix} log enable"))?;
        }
    }
    Ok(())
}
