//! Bidirectional vendor-neutral codec for set-style `VyOS` (`Platform::Vyos`).
//!
//! Covers `set system host-name`, `set interfaces ...` (IPv4/IPv6 addresses,
//! description, disable, MTU, VRF, firewall bindings), `set vrf name ...`,
//! `set protocols static route` / `route6` (global and per-VRF), and
//! `set firewall name` / `ipv6-name` rules.

use crate::codec_util::{
    TreeEm, blank_acl_line, blank_ipv6_acl_line, ensure_interface, ensure_vrf, push_opt,
    set_parsed, set_parsed_opt,
};
use crate::firewall_codecs::OrderedMap;
use crate::frr_cumulus_codecs::make_static_route;
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVrf, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
};
use std::collections::BTreeMap;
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
        for child_id in tree.arena[tree.root].children.iter() {
            let Some(node) = tree.get(child_id) else {
                continue;
            };
            let trimmed = node.text.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            out.add_child(out.root, &canonicalize_vyos_set_line(trimmed), false, false)?;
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

        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let Some(node) = canonical_tree.get(child_id) else {
                continue;
            };
            if !node.is_leaf() {
                continue;
            }
            let tokens = tokenize_vyos_line(node.text.trim());
            let refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
            if refs.first() == Some(&"set")
                && lower_set_tokens(&refs[1..], child_id, &mut model, &mut state)
            {
                consumed.mark(child_id);
            }
        }

        finalize_vyos_state(state, &mut model, consumed);
        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::Vyos);
        {
            let mut em = TreeEm(&mut tree);
            em.r_opt(
                "set system host-name ",
                model.system.hostname.as_deref().map(format_vyos_token),
            )?;
            emit_vrfs(&mut em, &model.vrfs)?;
            emit_interfaces(&mut em, &model.interfaces)?;
            emit_static_routes(&mut em, &model.routing.static_routes)?;
            if let Some(acls) = model.ipv4_acls() {
                for acl in acls.values() {
                    emit_firewall_rules(
                        &mut em,
                        "name",
                        &acl.name,
                        acl.lines.iter().map(firewall_rule_ref!()),
                    )?;
                }
            }
            if let Some(acls) = model.ipv6_acls() {
                for acl in acls.values() {
                    emit_firewall_rules(
                        &mut em,
                        "ipv6-name",
                        &acl.name,
                        acl.lines.iter().map(firewall_rule_ref!()),
                    )?;
                }
            }
        }
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

type RouteNextHops = Vec<(StaticRouteNextHop, Option<u8>, NodeId)>;

#[derive(Default)]
struct VyosLowerState {
    routes: OrderedMap<(String, IpPrefix), RouteNextHops>,
    v4_firewalls: BTreeMap<String, BTreeMap<u32, RuleBuilder<Ipv4Prefix>>>,
    v6_firewalls: BTreeMap<String, BTreeMap<u32, RuleBuilder<Ipv6Prefix>>>,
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
    let kind = if base
        .strip_prefix("lo")
        .is_some_and(|s| s.chars().all(|c| c.is_ascii_digit()))
    {
        "loopback"
    } else {
        [
            ("bond", "bonding"),
            ("br", "bridge"),
            ("dum", "dummy"),
            ("wg", "wireguard"),
        ]
        .into_iter()
        .find_map(|(pfx, k)| base.starts_with(pfx).then_some(k))
        .unwrap_or("ethernet")
    };
    (kind, base, vif)
}

fn lower_set_tokens(
    tokens: &[&str],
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
            lower_interface_rest(&format!("{iface}.{vid}"), rest, model)
        }
        ["interfaces", _kind, iface, rest @ ..] => lower_interface_rest(iface, rest, model),
        ["vrf", "name", vrf, "description", desc] => {
            ensure_vrf(model, vrf).description = Some((*desc).to_string());
            true
        }
        ["vrf", "name", vrf, "protocols", "static", rest @ ..] => {
            ensure_vrf(model, vrf);
            lower_static_route_tokens(vrf, rest, node_id, state)
        }
        ["protocols", "static", rest @ ..] => {
            lower_static_route_tokens(DEFAULT_VRF, rest, node_id, state)
        }
        [
            "firewall",
            kind @ ("name" | "ipv6-name"),
            acl_name,
            "rule",
            seq_str,
            rest @ ..,
        ] => lower_firewall_rule_tokens(
            *kind == "ipv6-name",
            acl_name,
            seq_str,
            rest,
            node_id,
            state,
        ),
        _ => false,
    }
}

fn lower_interface_rest(iface_name: &str, rest: &[&str], model: &mut NeutralConfig) -> bool {
    match rest {
        ["description", desc] => {
            ensure_interface(model, iface_name).set_description(*desc);
            true
        }
        ["disable"] => {
            ensure_interface(model, iface_name).enabled = Some(false);
            true
        }
        ["mtu", mtu_str] => set_parsed_opt(&mut ensure_interface(model, iface_name).mtu, mtu_str),
        ["vrf", vrf_name] => {
            ensure_interface(model, iface_name).l3_mut().vrf = Some((*vrf_name).to_string());
            true
        }
        ["address", cidr] => {
            if let Ok(v4) = cidr.parse::<Ipv4Prefix>() {
                ensure_interface(model, iface_name)
                    .l3_mut()
                    .ipv4_addresses
                    .push(v4);
                true
            } else if let Ok(v6) = cidr.parse::<Ipv6Prefix>() {
                ensure_interface(model, iface_name)
                    .l3_mut()
                    .ipv6_addresses
                    .push(v6);
                true
            } else {
                false
            }
        }
        [
            "firewall",
            dir @ ("in" | "out"),
            kind @ ("name" | "ipv6-name"),
            acl_name,
        ] => {
            let sec = ensure_interface(model, iface_name).security_mut();
            let slot = match (*kind, *dir) {
                ("name", "in") => &mut sec.ingress_ipv4_acl,
                ("name", _) => &mut sec.egress_ipv4_acl,
                (_, "in") => &mut sec.ingress_ipv6_acl,
                _ => &mut sec.egress_ipv6_acl,
            };
            *slot = Some((*acl_name).to_string());
            true
        }
        _ => false,
    }
}

fn lower_static_route_tokens(
    vrf_name: &str,
    rest: &[&str],
    node_id: NodeId,
    state: &mut VyosLowerState,
) -> bool {
    let (prefix, tail) = match rest {
        ["route", p, tail @ ..] => {
            let Ok(v4) = p.parse::<Ipv4Prefix>() else {
                return false;
            };
            (IpPrefix::V4(v4), tail)
        }
        ["route6", p, tail @ ..] => {
            let Ok(v6) = p.parse::<Ipv6Prefix>() else {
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

    state
        .routes
        .entry_mut((vrf_name.to_string(), prefix))
        .push((next_hop, ad, node_id));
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
        ["source", "address", cidr] => set_parsed_opt(&mut rule.src_prefix, cidr),
        ["destination", "address", cidr] => set_parsed_opt(&mut rule.dst_prefix, cidr),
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
        ["protocol", proto_str] => set_parsed(&mut rule.protocol, proto_str),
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
        PortRange::new(s.parse().ok()?, e.parse().ok()?).ok()
    } else {
        Some(PortRange::single(tok.parse().ok()?))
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
            insert_acl(model, name, lines);
        }
    }
}

macro_rules! build_acl_line {
    ($ty:ident, $blank:ident, $seq:expr, $action:expr, $rb:expr) => {
        $ty {
            src_prefix: $rb.src_prefix,
            dst_prefix: $rb.dst_prefix,
            src_ports: $rb.src_ports,
            dst_ports: $rb.dst_ports,
            log: $rb.log,
            ..$blank(Some($seq), $action, $rb.protocol)
        }
    };
}

fn finalize_vyos_state(
    state: VyosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for ((vrf, prefix), next_hops) in state.routes.into_ordered_vec() {
        for (next_hop, admin_distance, node_id) in next_hops {
            model.routing_mut().static_routes.push(make_static_route(
                vrf.clone(),
                prefix,
                next_hop,
                admin_distance,
            ));
            consumed.mark(node_id);
        }
    }

    finalize_firewalls(
        state.v4_firewalls,
        StructureKind::Ipv4Acl,
        model,
        consumed,
        |seq, action, rb| build_acl_line!(AclLine, blank_acl_line, seq, action, rb),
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
        |seq, action, rb| build_acl_line!(Ipv6AclLine, blank_ipv6_acl_line, seq, action, rb),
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

fn emit_vrfs(em: &mut TreeEm<'_>, vrfs: &BTreeMap<String, NeutralVrf>) -> Result<(), RenderError> {
    for vrf in vrfs.values() {
        em.r_opt(
            &format!("set vrf name {} description ", vrf.name),
            vrf.description.as_deref().map(format_vyos_token),
        )?;
    }
    Ok(())
}

fn emit_interfaces(
    em: &mut TreeEm<'_>,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    for iface in interfaces.values() {
        let (kind, base, vif) = infer_vyos_iface_kind(&iface.name);
        let prefix = match vif {
            Some(vid) => format!("set interfaces {kind} {base} vif {vid}"),
            None => format!("set interfaces {kind} {base}"),
        };

        for addr in iface.ipv4_addresses() {
            em.r_new(&format!("{prefix} address {addr}"))?;
        }
        for addr in iface.ipv6_addresses() {
            em.r_new(&format!("{prefix} address {addr}"))?;
        }
        em.r_opt(
            &format!("{prefix} description "),
            iface.description.as_deref().map(format_vyos_token),
        )?;
        em.r_opt(&format!("{prefix} mtu "), iface.mtu)?;
        em.r_opt(&format!("{prefix} vrf "), iface.vrf())?;
        for (dir, fw_kind, acl) in [
            ("in", "name", iface.ingress_ipv4_acl()),
            ("out", "name", iface.egress_ipv4_acl()),
            ("in", "ipv6-name", iface.ingress_ipv6_acl()),
            ("out", "ipv6-name", iface.egress_ipv6_acl()),
        ] {
            em.r_opt(&format!("{prefix} firewall {dir} {fw_kind} "), acl)?;
        }
        em.r_if(!iface.is_enabled(), &format!("{prefix} disable"))?;
    }
    Ok(())
}

fn emit_static_routes(em: &mut TreeEm<'_>, routes: &[StaticRoute]) -> Result<(), RenderError> {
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
        push_opt(&mut line, "distance ", route.admin_distance);
        em.r_new(&line)?;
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
    em: &mut TreeEm<'_>,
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
        em.r_new(&format!("{prefix} action {action}"))?;
        em.r_opt(
            &format!("{prefix} protocol "),
            (line.protocol != IpProtocol::Any).then_some(line.protocol),
        )?;
        em.r_opt(&format!("{prefix} source address "), line.src_prefix)?;
        for port in line.src_ports {
            em.r_new(&format!("{prefix} source port {port}"))?;
        }
        em.r_opt(&format!("{prefix} destination address "), line.dst_prefix)?;
        for port in line.dst_ports {
            em.r_new(&format!("{prefix} destination port {port}"))?;
        }
        em.r_if(line.log, &format!("{prefix} log enable"))?;
    }
    Ok(())
}
