//! Shared internal tree-emission, tree-traversal, and parsing utilities used
//! across the built-in codec modules.

#![allow(clippy::missing_errors_doc)]

use std::fmt::{Display, Write as _};
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, RenderError};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVrf, PrefixList, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
    StaticRoute, StaticRouteNextHop,
};
use hier_config_ir::{PlatformExtensionData, VendorExtension};

/// Thin ergonomic emitter wrapping `&mut Tree` for deduplicated line/stanza
/// emission across codecs.
#[derive(Debug)]
pub struct TreeEm<'a>(pub &'a mut Tree);

impl TreeEm<'_> {
    pub fn r(&mut self, text: &str) -> Result<NodeId, RenderError> {
        let root = self.0.root;
        self.c(root, text)
    }

    pub fn r_new(&mut self, text: &str) -> Result<NodeId, RenderError> {
        let root = self.0.root;
        self.c_new(root, text)
    }

    pub fn c(&mut self, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
        if let Some(existing) = self.0.get_child_by_text(parent, text) {
            Ok(existing)
        } else {
            Ok(self.0.add_child(parent, text, false, false)?)
        }
    }

    pub fn c_new(&mut self, parent: NodeId, text: &str) -> Result<NodeId, RenderError> {
        Ok(self.0.add_child(parent, text, false, false)?)
    }

    pub fn r_if(&mut self, cond: bool, text: &str) -> Result<(), RenderError> {
        if cond {
            self.r(text)?;
        }
        Ok(())
    }

    pub fn c_if(&mut self, parent: NodeId, cond: bool, text: &str) -> Result<(), RenderError> {
        if cond {
            self.c(parent, text)?;
        }
        Ok(())
    }

    pub fn c_opt<T: Display>(
        &mut self,
        parent: NodeId,
        prefix: &str,
        val: Option<T>,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            self.c(parent, &format!("{prefix}{v}"))?;
        }
        Ok(())
    }

    pub fn r_opt<T: Display>(&mut self, prefix: &str, val: Option<T>) -> Result<(), RenderError> {
        let root = self.0.root;
        self.c_opt(root, prefix, val)
    }

    pub fn r_kv<T: Display>(&mut self, key: &str, val: Option<T>) -> Result<(), RenderError> {
        if let Some(v) = val {
            self.r(&format!("{key} {v}"))?;
        }
        Ok(())
    }

    pub fn c_kv<T: Display>(
        &mut self,
        parent: NodeId,
        key: &str,
        val: Option<T>,
    ) -> Result<(), RenderError> {
        if let Some(v) = val {
            self.c(parent, &format!("{key} {v}"))?;
        }
        Ok(())
    }

    pub fn vrf_node(&mut self, parent: NodeId, vrf_name: &str) -> Result<NodeId, RenderError> {
        if vrf_name == DEFAULT_VRF {
            Ok(parent)
        } else {
            self.c(parent, &format!("vrf {vrf_name}"))
        }
    }
}

/// Walks every non-empty tokenized child of `parent`.
pub fn walk_children_tokens(tree: &Tree, parent: NodeId, mut f: impl FnMut(NodeId, &[&str])) {
    for cid in tree.arena[parent].children.iter() {
        if let Some(node) = tree.get(cid) {
            let toks: Vec<&str> = node.text.split_whitespace().collect();
            if !toks.is_empty() {
                f(cid, &toks);
            }
        }
    }
}

/// Walks every child of `parent`, tokenizes its text, and calls `f`.
/// When `f` returns `true`, marks the child consumed; otherwise records
/// `all_ok = false`. Returns `all_ok`.
pub fn walk_children_tokens_ok(
    tree: &Tree,
    parent: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(NodeId, &[&str], &mut ConsumedNodes) -> bool,
) -> bool {
    let mut all_ok = true;
    for cid in tree.arena[parent].children.iter() {
        let Some(child) = tree.get(cid) else {
            continue;
        };
        let toks: Vec<&str> = child.text.split_whitespace().collect();
        if f(cid, &toks, consumed) {
            consumed.mark(cid);
        } else {
            all_ok = false;
        }
    }
    all_ok
}

/// Same as [`walk_children_tokens_ok`], and also marks `parent` consumed when
/// every child was handled.
pub fn walk_children_tokens_all_ok(
    tree: &Tree,
    parent: NodeId,
    consumed: &mut ConsumedNodes,
    f: impl FnMut(NodeId, &[&str], &mut ConsumedNodes) -> bool,
) -> bool {
    let all_ok = walk_children_tokens_ok(tree, parent, consumed, f);
    if all_ok {
        consumed.mark(parent);
    }
    all_ok
}

/// Recursively copies children from `src_parent` in `src` under `dst_parent` in `dst`.
pub fn copy_children_verbatim(
    src: &Tree,
    src_parent: NodeId,
    dst: &mut Tree,
    dst_parent: NodeId,
) -> Result<(), LowerError> {
    for child_id in src.arena[src_parent].children.iter() {
        let Some(child) = src.get(child_id) else {
            continue;
        };
        let new_id = dst.add_child(dst_parent, child.text.trim(), false, false)?;
        if !child.children.is_empty() {
            copy_children_verbatim(src, child_id, dst, new_id)?;
        }
    }
    Ok(())
}

/// Ensures an interface entry exists in `model.interfaces` and returns a mutable reference.
pub fn ensure_interface<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut NeutralInterface {
    model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name))
}

/// Ensures a VRF entry exists in `model.vrfs` and returns a mutable reference.
pub fn ensure_vrf<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut NeutralVrf {
    model
        .vrfs
        .entry(name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: name.to_string(),
            ..NeutralVrf::default()
        })
}

/// Ensures a [`VendorExtension`] exists for `platform` and returns its mutable data.
pub fn vendor_ext_data(
    vendor_ext: &mut Option<Box<VendorExtension>>,
    platform: Platform,
) -> &mut PlatformExtensionData {
    vendor_ext
        .get_or_insert_with(|| Box::new(VendorExtension::for_platform(platform)))
        .data_mut()
}

/// Formats a [`PortRange`] as `"N"` when single-port or `"start-end"` otherwise.
pub fn format_port_range(range: PortRange) -> String {
    if range.start() == range.end() {
        range.start().to_string()
    } else {
        format!("{}-{}", range.start(), range.end())
    }
}

/// Converts a contiguous IPv4 subnet mask to its CIDR prefix length (`0..=32`).
pub fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    if bits.trailing_zeros() + ones == 32 {
        u8::try_from(ones).ok()
    } else {
        None
    }
}

/// Parses an `<ipv4> <mask>` pair or `<ipv4>/<len>` CIDR into [`Ipv4Prefix`].
pub fn parse_ipv4_cmd(tokens: &[&str]) -> Option<Ipv4Prefix> {
    match tokens {
        [cidr] if cidr.contains('/') => cidr.parse::<Ipv4Prefix>().ok(),
        [addr, mask] => {
            let ip: Ipv4Addr = addr.parse().ok()?;
            let m: Ipv4Addr = mask.parse().ok()?;
            let len = mask_to_prefix_len(m)?;
            Ipv4Prefix::new(ip, len).ok()
        }
        _ => None,
    }
}

/// Strips one layer of matching outer `"` or `'` quotes if present.
pub fn strip_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

/// Pushes `item` into `vec` only if not already present.
pub fn push_unique<T: PartialEq>(vec: &mut Vec<T>, item: T) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

/// Walks every non-empty tokenized child of `parent`, marking consumed when `f` returns `true`.
pub fn walk_ok(
    tree: &Tree,
    parent: NodeId,
    consumed: &mut ConsumedNodes,
    mut f: impl FnMut(&[&str]) -> bool,
) -> bool {
    walk_children_tokens_ok(tree, parent, consumed, |_, toks, _| {
        !toks.is_empty() && f(toks)
    })
}

/// Appends `" {kw}{val}"` to `line` when `val` is `Some`.
pub fn push_opt<T: Display>(line: &mut String, kw: &str, val: Option<T>) {
    if let Some(v) = val {
        let _ = write!(line, " {kw}{v}");
    }
}

/// Appends `flag` to `line` when `cond` is `true`.
pub fn push_flag(line: &mut String, cond: bool, flag: &str) {
    if cond {
        line.push_str(flag);
    }
}

/// Finds the token immediately following `kw` (case-insensitive).
pub fn find_kw_value<'a>(tokens: &'a [&'a str], kw: &str) -> Option<&'a str> {
    tokens
        .iter()
        .position(|t| t.eq_ignore_ascii_case(kw))
        .and_then(|idx| tokens.get(idx + 1).copied())
}

/// Parses the token immediately following `kw` (case-insensitive) via [`FromStr`].
pub fn parse_kv<T: FromStr>(tokens: &[&str], kw: &str) -> Option<T> {
    find_kw_value(tokens, kw).and_then(|s| s.parse().ok())
}

/// Returns `true` if `tokens` contains `kw` (case-insensitive).
pub fn has_kw(tokens: &[&str], kw: &str) -> bool {
    tokens.iter().any(|t| t.eq_ignore_ascii_case(kw))
}

/// Parses a CIDR prefix or bare IP address (as `/32` or `/128`) into [`IpPrefix`].
pub fn parse_ip_prefix(s: &str) -> Option<IpPrefix> {
    if let Ok(p) = s.parse::<IpPrefix>() {
        return Some(p);
    }
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4),
        IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6),
    }
}

/// Parses `s` into `slot`, returning `true` on success.
pub fn set_parsed<T: FromStr>(slot: &mut T, s: &str) -> bool {
    s.parse().is_ok_and(|v| {
        *slot = v;
        true
    })
}

/// Parses `s` into `Some(v)` in `slot`, returning `true` on success.
pub fn set_parsed_opt<T: FromStr>(slot: &mut Option<T>, s: &str) -> bool {
    s.parse().is_ok_and(|v| {
        *slot = Some(v);
        true
    })
}

/// Ensures an IPv4 ACL entry exists in `model.security_mut().ipv4_acls`.
#[allow(dead_code)]
pub fn ensure_v4_acl<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut IpAccessList {
    model
        .security_mut()
        .ipv4_acls
        .entry_mut_or_insert_with(name, || IpAccessList {
            name: name.to_string(),
            lines: Vec::new(),
        })
}

/// Ensures an IPv6 ACL entry exists in `model.security_mut().ipv6_acls`.
#[allow(dead_code)]
pub fn ensure_v6_acl<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut Ipv6AccessList {
    model
        .security_mut()
        .ipv6_acls
        .entry_mut_or_insert_with(name, || Ipv6AccessList {
            name: name.to_string(),
            lines: Vec::new(),
        })
}

/// Ensures a route policy entry exists in `model.policy_mut().route_policies`.
#[allow(dead_code)]
pub fn ensure_route_policy<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut RoutePolicy {
    model
        .policy_mut()
        .route_policies
        .entry_mut_or_insert_with(name, || RoutePolicy {
            name: name.to_string(),
            statements: Vec::new(),
        })
}

/// Ensures a prefix-list entry exists in `model.policy_mut().prefix_lists`.
#[allow(dead_code)]
pub fn ensure_prefix_list<'a>(model: &'a mut NeutralConfig, name: &str) -> &'a mut PrefixList {
    model
        .policy_mut()
        .prefix_lists
        .entry_mut_or_insert_with(name, || PrefixList {
            name: name.to_string(),
            entries: Vec::new(),
        })
}

/// Constructs a baseline [`AclLine`] with empty matchers for struct-update syntax.
#[allow(dead_code)]
pub const fn blank_acl_line(
    sequence: Option<u32>,
    action: AclAction,
    protocol: IpProtocol,
) -> AclLine {
    AclLine {
        name: None,
        sequence,
        action,
        protocol,
        src_prefix: None,
        dst_prefix: None,
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    }
}

/// Constructs a baseline [`Ipv6AclLine`] with empty matchers for struct-update syntax.
#[allow(dead_code)]
pub const fn blank_ipv6_acl_line(
    sequence: Option<u32>,
    action: AclAction,
    protocol: IpProtocol,
) -> Ipv6AclLine {
    Ipv6AclLine {
        name: None,
        sequence,
        action,
        protocol,
        src_prefix: None,
        dst_prefix: None,
        src_ports: Vec::new(),
        dst_ports: Vec::new(),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        dscps: Vec::new(),
        ttl: None,
        tracked: false,
        interface_match: None,
    }
}

/// Pre-canonicalized top-level `interface <name>` stanza header.
#[derive(Debug, Clone)]
pub struct IndexedInterface {
    pub node_id: NodeId,
    pub canonical_name: String,
}

/// Single-pass `O(TopNodes)` index over top-level `Tree` children, classifying
/// stanzas into section buckets and caching canonicalized interface names once.
#[derive(Debug, Default)]
pub struct TreeSectionIndex {
    /// Pre-canonicalized `interface <name>` stanzas in original tree order.
    pub interfaces: Vec<IndexedInterface>,
    /// `template <name>` stanzas (IOS-XE interface templates).
    pub templates: Vec<NodeId>,
    /// `route-map <name> ...` stanzas.
    pub route_maps: Vec<NodeId>,
    /// `router eigrp ...` stanzas.
    pub router_eigrp: Vec<NodeId>,
    /// `router rip` / `router rip ...` stanzas.
    pub router_rip: Vec<NodeId>,
    /// `router ospfv3 ...` and `ipv6 router ospf ...` stanzas.
    pub router_ospfv3: Vec<NodeId>,
    /// `router isis ...` stanzas.
    pub router_isis: Vec<NodeId>,
    /// `bfd-template single-hop ...` and `bfd` stanzas.
    pub bfd_templates: Vec<NodeId>,
    /// `class-map ...` stanzas.
    pub class_maps: Vec<NodeId>,
    /// `policy-map ...` stanzas.
    pub policy_maps: Vec<NodeId>,
    /// `zone security ...` and `zone-pair security ...` stanzas.
    pub zones: Vec<NodeId>,
    /// `ip inspect name ...` stanzas (IOS CBAC).
    pub ip_inspect: Vec<NodeId>,
    /// `arp ...` stanzas (static ARP).
    pub arp: Vec<NodeId>,
    /// `crypto ...` stanzas (keyring, isakmp, ipsec).
    pub crypto: Vec<NodeId>,
    /// `aaa group server tacacs+ ...` and `tacacs-server host ...` stanzas (EOS TACACS VRF refs).
    pub tacacs: Vec<NodeId>,
}

impl TreeSectionIndex {
    /// Builds a section index in a single `O(TopNodes)` pass over `tree.root` children,
    /// canonicalizing each `interface <name>` header exactly once.
    pub fn build(tree: &Tree, canonicalize_iface: impl Fn(&str) -> String) -> Self {
        let mut idx = Self::default();
        for top_id in tree.arena[tree.root].children.iter() {
            let text = tree.arena[top_id].text.trim();
            idx.classify_top_node(top_id, text, &canonicalize_iface);
        }
        idx
    }

    fn classify_top_node(
        &mut self,
        top_id: NodeId,
        text: &str,
        canonicalize_iface: &impl Fn(&str) -> String,
    ) {
        let first = text.split_ascii_whitespace().next().unwrap_or_default();
        match first {
            "interface" => {
                if let Some(raw) = text.strip_prefix("interface ") {
                    self.interfaces.push(IndexedInterface {
                        node_id: top_id,
                        canonical_name: canonicalize_iface(raw.trim()),
                    });
                }
            }
            "template" if text.starts_with("template ") => self.templates.push(top_id),
            "route-map" if text.starts_with("route-map ") => self.route_maps.push(top_id),
            "router" => self.classify_router_node(top_id, text),
            "ipv6" if text.starts_with("ipv6 router ospf ") => self.router_ospfv3.push(top_id),
            "bfd" if text == "bfd" => self.bfd_templates.push(top_id),
            "bfd-template" if text.starts_with("bfd-template single-hop ") => {
                self.bfd_templates.push(top_id);
            }
            _ => self.classify_policy_or_security_node(first, top_id, text),
        }
    }

    fn classify_policy_or_security_node(&mut self, first: &str, top_id: NodeId, text: &str) {
        match first {
            "class-map" if text.starts_with("class-map ") => self.class_maps.push(top_id),
            "policy-map" if text.starts_with("policy-map ") => self.policy_maps.push(top_id),
            "zone" | "zone-pair"
                if text.starts_with("zone security ")
                    || text.starts_with("zone-pair security ") =>
            {
                self.zones.push(top_id);
            }
            "ip" if text.starts_with("ip inspect name ") => self.ip_inspect.push(top_id),
            "arp" if text.starts_with("arp ") => self.arp.push(top_id),
            "crypto" if text.starts_with("crypto ") => self.crypto.push(top_id),
            "aaa" if text.starts_with("aaa group server tacacs+ ") => self.tacacs.push(top_id),
            "tacacs-server" if text.starts_with("tacacs-server host ") => {
                self.tacacs.push(top_id);
            }
            _ => {}
        }
    }

    fn classify_router_node(&mut self, top_id: NodeId, text: &str) {
        if text.starts_with("router eigrp ") {
            self.router_eigrp.push(top_id);
        } else if text == "router rip" || text.starts_with("router rip ") {
            self.router_rip.push(top_id);
        } else if text.starts_with("router ospfv3 ") {
            self.router_ospfv3.push(top_id);
        } else if text.starts_with("router isis") {
            self.router_isis.push(top_id);
        }
    }
}

/// Builds a [`StaticRoute`] with default optional metadata fields.
#[must_use]
pub const fn make_static_route(
    vrf: String,
    prefix: IpPrefix,
    next_hop: StaticRouteNextHop,
    admin_distance: Option<u8>,
) -> StaticRoute {
    StaticRoute {
        vrf,
        prefix,
        next_hop,
        admin_distance,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

/// Returns the token immediately following `key` in `toks`.
#[must_use]
pub fn tok_after<'a>(toks: &[&'a str], key: &str) -> Option<&'a str> {
    toks.windows(2).find(|w| w[0] == key).map(|w| w[1])
}

/// Parses an IPv4 host address (as `/32`) or CIDR prefix.
#[must_use]
pub fn parse_host_or_cidr(raw: &str) -> Option<Ipv4Prefix> {
    let trimmed = raw.trim();
    if trimmed.contains('/') {
        trimmed.parse::<Ipv4Prefix>().ok()
    } else {
        Ipv4Prefix::new(trimmed.parse::<Ipv4Addr>().ok()?, 32).ok()
    }
}

/// Parses an FRR/IMISH `route-map <name> permit|deny <seq>` header and inserts
/// a new [`RoutePolicyStatement`], returning `(policy_name, statement_index)`.
pub fn parse_frr_route_map_header(
    rest: &str,
    model: &mut NeutralConfig,
) -> Option<(String, usize)> {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 3 {
        return None;
    }
    let name = toks[0].to_string();
    let action = match toks[1] {
        "permit" => RoutePolicyAction::Permit,
        "deny" => RoutePolicyAction::Deny,
        _ => return None,
    };
    let seq = toks[2].parse::<u32>().ok()?;
    let policy = ensure_route_policy(model, &name);
    let mut stmt = RoutePolicyStatement::new(action);
    stmt.sequence = Some(seq);
    policy.statements.push(stmt);
    Some((name, policy.statements.len() - 1))
}

/// Parses an FRR/IMISH `ip prefix-list <name> [seq <N>] permit|deny <pfx> [ge <G>] [le <L>]`
/// line into `model`.
pub fn parse_frr_prefix_list(rest: &str, model: &mut NeutralConfig, default_le_32: bool) {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    if toks.len() < 3 || toks.get(1) == Some(&"description") {
        return;
    }
    let name = toks[0].to_string();
    let mut idx = 1;
    let mut seq: Option<u32> = None;
    if toks.get(idx) == Some(&"seq")
        && let Some(s) = toks.get(idx + 1).and_then(|v| v.parse::<u32>().ok())
    {
        seq = Some(s);
        idx += 2;
    }
    let action = match toks.get(idx).copied() {
        Some("permit") => AclAction::Permit,
        Some("deny") => AclAction::Deny,
        _ => return,
    };
    let Some(&pfx_tok) = toks.get(idx + 1) else {
        return;
    };
    let pfx = if pfx_tok.eq_ignore_ascii_case("any") {
        let Ok(zero) = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0) else {
            return;
        };
        zero
    } else if let Ok(p) = pfx_tok.parse::<Ipv4Prefix>() {
        p
    } else {
        return;
    };
    let tail = &toks[idx + 2..];
    let ge = tok_after(tail, "ge").and_then(|s| s.parse::<u8>().ok());
    let mut le = tok_after(tail, "le").and_then(|s| s.parse::<u8>().ok());
    if default_le_32 && (pfx_tok.eq_ignore_ascii_case("any") || ge.is_some()) && le.is_none() {
        le = Some(32);
    }
    ensure_prefix_list(model, &name)
        .entries
        .push(hier_config_ir::PrefixListEntry {
            sequence: seq,
            action,
            prefix: IpPrefix::V4(pfx),
            min_prefix_len: ge,
            max_prefix_len: le,
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn tree_section_index_classifies_sections_and_canonicalizes_interfaces_once() {
        let mut tree = Tree::for_platform(Platform::CiscoIos);
        for line in [
            "hostname r1",
            "template ACCESS_PORT",
            "interface Gi0/0",
            "interface Lo0",
            "route-map PBR permit 10",
            "router eigrp 100",
            "router rip",
            "router ospfv3 1",
            "ipv6 router ospf 2",
            "router isis CORE",
            "bfd-template single-hop FAST",
            "class-map type traffic MATCH_WEB",
            "policy-map type pbr PBR_POLICY",
            "zone security INSIDE",
            "zone-pair security IN_TO_OUT source INSIDE destination OUTSIDE",
            "ip inspect name CBAC tcp",
            "arp 10.0.0.1 0011.2233.4455 ARPA",
            "crypto keyring KR1",
            "aaa group server tacacs+ TAC_GRP",
            "tacacs-server host 192.0.2.10",
        ] {
            tree.add_child(tree.root, line, false, false)
                .expect("add top node");
        }

        let canon_calls = Cell::new(0usize);
        let idx = TreeSectionIndex::build(&tree, |raw| {
            canon_calls.set(canon_calls.get() + 1);
            crate::canonicalize::canonicalize_interface_name(raw)
        });

        assert_eq!(canon_calls.get(), 2, "each interface canonicalized once");
        assert_eq!(
            (
                idx.interfaces.len(),
                idx.interfaces[0].canonical_name.as_str(),
                idx.interfaces[1].canonical_name.as_str(),
            ),
            (2, "GigabitEthernet0/0", "Loopback0")
        );
        let counts = [
            idx.templates.len(),
            idx.route_maps.len(),
            idx.router_eigrp.len(),
            idx.router_rip.len(),
            idx.router_ospfv3.len(),
            idx.router_isis.len(),
            idx.bfd_templates.len(),
            idx.class_maps.len(),
            idx.policy_maps.len(),
            idx.zones.len(),
            idx.ip_inspect.len(),
            idx.arp.len(),
            idx.crypto.len(),
            idx.tacacs.len(),
        ];
        assert_eq!(counts, [1, 1, 1, 1, 2, 1, 1, 1, 1, 2, 1, 1, 1, 2]);
    }
}
