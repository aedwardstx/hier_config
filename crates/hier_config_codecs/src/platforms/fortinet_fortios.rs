//! Bidirectional vendor-neutral codec for Fortinet `FortiOS` (`Platform::FortinetFortios`).
//!
//! Covers `config system global` (`set hostname`), `config system interface`
//! (`edit "<name>"` with IPv4, description, admin status, MTU, VDOM/VRF), and
//! `config router static` / `config router static6`.

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::evpn::TunnelConfig;
use hier_config_ir::firewall::{ApplicationGroup, SecurityZone};
use hier_config_ir::load_balancer::{LoadBalancerPool, PoolMember, VirtualServer};
use hier_config_ir::policy_fwd::{
    NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup, PbrEntry, PbrPolicy,
    ServiceObjectEntry, ServiceObjectGroup,
};
use hier_config_ir::primitives::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    BgpAggregate, BgpNeighbor, BgpOrigin, BgpPeerGroup, BgpProcess, OspfArea, OspfNetwork,
    OspfProcess, format_ospf_area_dotted, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, DEFAULT_VRF, NeutralConfig, NeutralInterface, NeutralVrf, PrefixList,
    PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind, StructureRef,
};
use hier_config_ir::secret::SecretValue;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

/// Bidirectional [`PlatformCodec`] implementation for Fortinet `FortiOS`.
#[derive(Debug, Clone, Copy, Default)]
pub struct FortinetFortiosCodec;

/// Shared static [`FortinetFortiosCodec`] instance registered for [`Platform::FortinetFortios`].
pub static FORTINET_FORTIOS_CODEC: FortinetFortiosCodec = FortinetFortiosCodec;

fn promote_single_root_vdom(model: &mut NeutralConfig, has_vdom_stanza: bool) {
    if has_vdom_stanza
        || model.interfaces.is_empty()
        || !model.interfaces.values().all(|i| i.vrf() == Some("root"))
    {
        return;
    }
    let set_root = |vrf: &mut String| {
        if vrf == DEFAULT_VRF {
            *vrf = "root".to_string();
        }
    };
    model
        .routing
        .bgp_processes
        .iter_mut()
        .for_each(|p| set_root(&mut p.vrf));
    model
        .routing
        .ospf_processes
        .iter_mut()
        .for_each(|p| set_root(&mut p.vrf));
    model
        .routing
        .static_routes
        .iter_mut()
        .for_each(|r| set_root(&mut r.vrf));
}

impl PlatformCodec for FortinetFortiosCodec {
    fn platform(&self) -> Platform {
        Platform::FortinetFortios
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn redact_secret_line(&self, line: &str) -> String {
        let base = hier_config_ir::redact_secret_line(line);
        if let Some((prefix, _)) = base.split_once(" ENC ") {
            return format!("{prefix} ENC <REDACTED>");
        }
        base
    }

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        let mut out = Tree::new(tree.driver.clone());
        let root = out.root;
        let mut c = Canon {
            src: tree,
            dst: &mut out,
        };
        for (child_id, text, _) in non_delim_children(tree, tree.root) {
            if !text.starts_with('#') {
                let p = c.add(root, text)?;
                c.section(child_id, text, p)?;
            }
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
        let has_vdom_stanza =
            child_entries(canonical_tree, canonical_tree.root).any(|(_, t, _)| t == "config vdom");
        let mut current_flat_vdom: Option<String> = None;

        for (child_id, text, _) in child_entries(canonical_tree, canonical_tree.root) {
            if text == "config global" {
                current_flat_vdom = None;
                let mut ctx = LowerCtx {
                    vdom: None,
                    model: &mut model,
                    consumed,
                };
                for sub_id in canonical_tree.arena[child_id].children.iter() {
                    lower_fortios_section(canonical_tree, sub_id, &mut ctx);
                }
            } else if text == "config vdom" {
                let mut has_nested_edits = false;
                for (edit_id, vdom_name) in any_edit_blocks(canonical_tree, child_id) {
                    has_nested_edits = true;
                    if vdom_name.is_empty() {
                        continue;
                    }
                    ensure_vdom_vrf(&mut model, vdom_name);
                    let mut ctx = LowerCtx {
                        vdom: Some(vdom_name),
                        model: &mut model,
                        consumed,
                    };
                    for sub_id in canonical_tree.arena[edit_id].children.iter() {
                        lower_fortios_section(canonical_tree, sub_id, &mut ctx);
                    }
                }
                if !has_nested_edits {
                    current_flat_vdom = None;
                }
            } else if let Some(vdom_name) = strip_set_quoted(text, "edit ") {
                ensure_vdom_vrf(&mut model, vdom_name);
                current_flat_vdom = Some(vdom_name.to_string());
            } else if !text.starts_with("edit ") {
                let mut ctx = LowerCtx {
                    vdom: current_flat_vdom.as_deref(),
                    model: &mut model,
                    consumed,
                };
                lower_fortios_section(canonical_tree, child_id, &mut ctx);
            }
        }

        promote_single_root_vdom(&mut model, has_vdom_stanza);

        crate::firewall_codecs::lower_fortios_firewall(canonical_tree, &mut model, consumed);
        bind_fortios_policy_application_lists(canonical_tree, &mut model, consumed);

        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::FortinetFortios);
        {
            let mut e = FE(&mut tree);
            if let Some(hostname) = &model.system.hostname {
                let g = e.sec("config system global")?;
                e.setq(g, "hostname", hostname)?;
            }
            emit_interfaces(&mut e, &model.interfaces)?;
            emit_vpn_ipsec_phase1(&mut e, &model.interfaces)?;
            if let Some(sec) = model.security.as_deref() {
                emit_firewall_object_groups(&mut e, &sec.network_object_groups)?;
                emit_firewall_service_custom(&mut e, &sec.service_object_groups)?;
                if !sec.application_groups.is_empty() {
                    let s = e.sec("config firewall service group")?;
                    for g in sec.application_groups.values() {
                        let ed = e.ed(s, &g.name)?;
                        if !g.members.is_empty() {
                            e.qlist(ed, "member", g.members.iter().map(String::as_str))?;
                        }
                    }
                }
            }
            emit_firewall_nat(&mut e, model)?;
            emit_router_prefix_lists(&mut e, &model.policy.prefix_lists)?;
            emit_router_route_maps(&mut e, &model.policy.route_policies)?;
            emit_router_bgp(&mut e, &model.routing.bgp_processes)?;
            emit_router_ospf(&mut e, &model.routing.ospf_processes)?;
            emit_static_routes(&mut e, &model.routing.static_routes)?;
            emit_router_policy(&mut e, model)?;
        }
        crate::firewall_codecs::emit_fortios_firewall(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

// ---------------------------------------------------------------------------
// Tree traversal & canonicalization helpers
// ---------------------------------------------------------------------------

fn child_entries(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str, bool)> {
    tree.arena[parent]
        .children
        .iter()
        .filter_map(|id| tree.get(id).map(|n| (id, n.text.trim(), n.is_branch())))
}

fn non_delim_children(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str, bool)> {
    child_entries(tree, parent)
        .filter(|&(_, text, _)| !text.is_empty() && text != "next" && text != "end")
}

fn leaf_children(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str)> {
    tree.arena[parent].children.iter().filter_map(|id| {
        tree.get(id)
            .filter(|n| n.is_leaf())
            .map(|n| (id, n.text.trim()))
    })
}

fn edit_blocks(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str)> {
    child_entries(tree, parent).filter_map(|(id, text, _)| {
        let name = strip_quotes(text.strip_prefix("edit ")?);
        (!name.is_empty()).then_some((id, name))
    })
}

fn any_edit_blocks(tree: &Tree, parent: NodeId) -> impl Iterator<Item = (NodeId, &str)> {
    child_entries(tree, parent)
        .filter_map(|(id, text, _)| Some((id, strip_quotes(text.strip_prefix("edit ")?))))
}

fn mark_all(consumed: &mut ConsumedNodes, ids: &[NodeId]) {
    for &id in ids {
        consumed.mark(id);
    }
}

fn scope_vdom_name(vdom: Option<&str>, name: &str) -> String {
    match vdom {
        Some(v) if !v.is_empty() => format!("{v}::{name}"),
        _ => name.to_string(),
    }
}

fn ensure_vdom_vrf(model: &mut NeutralConfig, vdom: &str) {
    if vdom.is_empty() {
        return;
    }
    model
        .vrfs
        .entry(vdom.to_string())
        .or_insert_with(|| NeutralVrf {
            name: vdom.to_string(),
            ..NeutralVrf::default()
        });
}

struct Canon<'a> {
    src: &'a Tree,
    dst: &'a mut Tree,
}

impl Canon<'_> {
    fn add(&mut self, p: NodeId, text: &str) -> Result<NodeId, LowerError> {
        Ok(self.dst.add_child(p, text, false, false)?)
    }

    fn copy_node(
        &mut self,
        id: NodeId,
        text: &str,
        is_branch: bool,
        dst_p: NodeId,
    ) -> Result<(), LowerError> {
        let new_id = self.add(dst_p, text)?;
        if is_branch {
            self.copy_children(id, new_id)?;
        }
        Ok(())
    }

    fn copy_children(&mut self, src_p: NodeId, dst_p: NodeId) -> Result<(), LowerError> {
        for (id, text, is_branch) in non_delim_children(self.src, src_p) {
            self.copy_node(id, text, is_branch, dst_p)?;
        }
        Ok(())
    }

    fn mapped(
        &mut self,
        src_p: NodeId,
        dst_p: NodeId,
        mut map: impl FnMut(&str) -> Option<String>,
    ) -> Result<(), LowerError> {
        for (id, text, is_branch) in non_delim_children(self.src, src_p) {
            if let Some(canon) = map(text) {
                self.copy_node(id, &canon, is_branch, dst_p)?;
            }
        }
        Ok(())
    }

    fn flat(
        &mut self,
        src_p: NodeId,
        dst_p: NodeId,
        mut map: impl FnMut(&str) -> String,
    ) -> Result<(), LowerError> {
        for (_, text, _) in non_delim_children(self.src, src_p) {
            self.add(dst_p, &map(text))?;
        }
        Ok(())
    }

    fn edits(
        &mut self,
        src_p: NodeId,
        dst_p: NodeId,
        numbered: bool,
        mut on_edit: impl FnMut(&mut Self, NodeId, NodeId) -> Result<(), LowerError>,
    ) -> Result<(), LowerError> {
        let mut next_id: u32 = 1;
        for (id, text, is_branch) in non_delim_children(self.src, src_p) {
            if let Some(rest) = text.strip_prefix("edit ") {
                let label = if numbered {
                    let cur = next_id;
                    next_id = next_id.saturating_add(1);
                    format!("edit {cur}")
                } else {
                    format!("edit \"{}\"", strip_quotes(rest))
                };
                let en = self.add(dst_p, &label)?;
                on_edit(self, id, en)?;
            } else {
                self.copy_node(id, text, is_branch, dst_p)?;
            }
        }
        Ok(())
    }

    fn quoted_edits(
        &mut self,
        src_p: NodeId,
        dst_p: NodeId,
        mut map: impl FnMut(&str) -> String,
    ) -> Result<(), LowerError> {
        self.edits(src_p, dst_p, false, |c, id, en| c.flat(id, en, &mut map))
    }

    fn redist(&mut self, id: NodeId, proto_rest: &str, dst_p: NodeId) -> Result<(), LowerError> {
        let sub = self.add(
            dst_p,
            &format!("config redistribute \"{}\"", strip_quotes(proto_rest)),
        )?;
        self.flat(id, sub, |t| {
            canonicalize_quoted_set(t, &["set route-map "]).unwrap_or_else(|| t.to_string())
        })
    }

    fn num_pfx(&mut self, src_p: NodeId, dst_p: NodeId) -> Result<(), LowerError> {
        self.edits(src_p, dst_p, true, |c, id, en| {
            c.flat(id, en, |t| {
                canonicalize_ipv4_set(t, "set prefix ")
                    .or_else(|| canonicalize_ospf_area_set(t))
                    .unwrap_or_else(|| t.to_string())
            })
        })
    }

    fn sections(&mut self, src_p: NodeId, dst_p: NodeId) -> Result<(), LowerError> {
        for (sub_id, sub_text, _) in non_delim_children(self.src, src_p) {
            let sub_p = self.add(dst_p, sub_text)?;
            self.section(sub_id, sub_text, sub_p)?;
        }
        Ok(())
    }

    fn section(&mut self, id: NodeId, text: &str, dst_p: NodeId) -> Result<(), LowerError> {
        match text {
            "config global" => self.sections(id, dst_p),
            "config vdom" => self.edits(id, dst_p, false, Self::sections),
            "config system global" => self.mapped(id, dst_p, |t| {
                Some(
                    canonicalize_quoted_set(t, &["set hostname "]).unwrap_or_else(|| t.to_string()),
                )
            }),
            "config system interface" => self.edits(id, dst_p, false, Self::iface_edit),
            "config router static" | "config router static6" => {
                let is_v6 = text == "config router static6";
                self.edits(id, dst_p, true, |c, eid, en| {
                    c.mapped(eid, en, |t| Some(canonicalize_static_leaf(t, is_v6)))
                })
            }
            "config firewall address" => self.quoted_edits(id, dst_p, |t| {
                canonicalize_ipv4_set(t, "set subnet ")
                    .or_else(|| canonicalize_quoted_set(t, &["set fqdn "]))
                    .unwrap_or_else(|| t.to_string())
            }),
            "config firewall addrgrp" | "config firewall service group" => {
                self.quoted_edits(id, dst_p, |t| {
                    canonicalize_quoted_list_set(t, "set member ", false)
                        .unwrap_or_else(|| t.to_string())
                })
            }
            "config firewall vip" => self.quoted_edits(id, dst_p, |t| {
                canonicalize_quoted_set(t, &["set mappedip ", "set extintf "])
                    .unwrap_or_else(|| t.to_string())
            }),
            "config firewall ippool" => self.edits(id, dst_p, false, Self::copy_children),
            "config router bgp" => self.router_bgp(id, dst_p),
            "config router ospf" => self.router_ospf(id, dst_p),
            "config system zone" => crate::firewall_codecs::canonicalize_fortios_system_zone(
                self.src, id, self.dst, dst_p,
            ),
            "config firewall policy" => {
                crate::firewall_codecs::canonicalize_fortios_firewall_policy(
                    self.src, id, self.dst, dst_p,
                )
            }
            _ => self.copy_children(id, dst_p),
        }
    }

    fn iface_edit(&mut self, src_p: NodeId, dst_p: NodeId) -> Result<(), LowerError> {
        for (id, text, is_branch) in non_delim_children(self.src, src_p) {
            if text == "set status up" {
                continue;
            }
            let canon = canonicalize_ipv4_set(text, "set ip ")
                .or_else(|| {
                    canonicalize_quoted_set(
                        text,
                        &["set description ", "set vdom ", "set interface "],
                    )
                })
                .or_else(|| canonicalize_quoted_list_set(text, "set member ", true))
                .unwrap_or_else(|| text.to_string());
            let new_id = self.add(dst_p, &canon)?;
            if is_branch {
                if text == "config ipv6" {
                    self.mapped(id, new_id, |t| {
                        Some(
                            t.strip_prefix("set ip6-address ")
                                .and_then(|r| strip_quotes(r).parse::<Ipv6Prefix>().ok())
                                .map_or_else(
                                    || t.to_string(),
                                    |v6| format!("set ip6-address {v6}"),
                                ),
                        )
                    })?;
                } else {
                    self.copy_children(id, new_id)?;
                }
            }
        }
        Ok(())
    }

    fn router_bgp(&mut self, src_p: NodeId, dst_p: NodeId) -> Result<(), LowerError> {
        for (id, text, is_branch) in non_delim_children(self.src, src_p) {
            if let Some(proto_rest) = text.strip_prefix("config redistribute ") {
                self.redist(id, proto_rest, dst_p)?;
            } else if text == "config neighbor" {
                let sub = self.add(dst_p, text)?;
                self.quoted_edits(id, sub, |t| {
                    canonicalize_quoted_set(
                        t,
                        &[
                            "set description ",
                            "set update-source ",
                            "set route-map-in ",
                            "set route-map-out ",
                            "set default-originate-routemap ",
                        ],
                    )
                    .unwrap_or_else(|| t.to_string())
                })?;
            } else if text == "config network" || text == "config aggregate-address" {
                let sub = self.add(dst_p, text)?;
                self.num_pfx(id, sub)?;
            } else {
                self.copy_node(id, text, is_branch, dst_p)?;
            }
        }
        Ok(())
    }

    fn router_ospf(&mut self, src_p: NodeId, dst_p: NodeId) -> Result<(), LowerError> {
        for (id, text, is_branch) in non_delim_children(self.src, src_p) {
            if let Some(proto_rest) = text.strip_prefix("config redistribute ") {
                self.redist(id, proto_rest, dst_p)?;
            } else if let Some(canon) =
                canonicalize_quoted_list_set(text, "set passive-interface ", true)
            {
                self.add(dst_p, &canon)?;
            } else if text == "config area" {
                let sub = self.add(dst_p, text)?;
                for (aid, atext, abranch) in non_delim_children(self.src, id) {
                    if let Some(rest) = atext.strip_prefix("edit ")
                        && let Some(area) = parse_ospf_area(strip_quotes(rest))
                    {
                        let en =
                            self.add(sub, &format!("edit {}", format_ospf_area_dotted(area)))?;
                        self.copy_children(aid, en)?;
                    } else {
                        self.copy_node(aid, atext, abranch, sub)?;
                    }
                }
            } else if text == "config ospf-interface" {
                let sub = self.add(dst_p, text)?;
                self.quoted_edits(id, sub, |t| {
                    canonicalize_quoted_set(t, &["set interface "])
                        .or_else(|| canonicalize_ospf_area_set(t))
                        .unwrap_or_else(|| t.to_string())
                })?;
            } else if text == "config network" {
                let sub = self.add(dst_p, text)?;
                self.num_pfx(id, sub)?;
            } else {
                self.copy_node(id, text, is_branch, dst_p)?;
            }
        }
        Ok(())
    }
}

struct LowerCtx<'a> {
    vdom: Option<&'a str>,
    model: &'a mut NeutralConfig,
    consumed: &'a mut ConsumedNodes,
}

fn lower_fortios_section(tree: &Tree, id: NodeId, ctx: &mut LowerCtx<'_>) {
    let Some(node) = tree.get(id) else { return };
    match node.text.trim() {
        "config system global" => lower_system_global(tree, id, ctx),
        "config system interface" => lower_system_interface(tree, id, ctx),
        "config system sdwan" | "config system virtual-wan-link" => {
            lower_system_sdwan(tree, id, ctx);
        }
        "config router static" => lower_router_static(tree, id, false, ctx),
        "config router static6" => lower_router_static(tree, id, true, ctx),
        "config router prefix-list" => lower_router_prefix_list(tree, id, false, ctx),
        "config router prefix-list6" => lower_router_prefix_list(tree, id, true, ctx),
        "config router route-map" => lower_router_route_map(tree, id, ctx),
        "config router policy" => lower_router_policy(tree, id, ctx),
        "config firewall address" => lower_firewall_address(tree, id, ctx),
        "config firewall address6" => lower_firewall_address6(tree, id, ctx),
        "config firewall wildcard-fqdn custom" => lower_firewall_wildcard_fqdn(tree, id, ctx),
        "config firewall addrgrp" => lower_firewall_addrgrp(tree, id, ctx),
        "config firewall service custom" => lower_firewall_service_custom(tree, id, ctx),
        "config firewall service group" => lower_firewall_service_group(tree, id, ctx),
        "config application list" => lower_application_list(tree, id, ctx),
        "config firewall vip" => lower_firewall_vip(tree, id, ctx),
        "config firewall ippool" => lower_firewall_ippool(tree, id, ctx),
        "config firewall central-snat-map" => lower_firewall_central_snat(tree, id, ctx),
        "config router bgp" => lower_router_bgp(tree, id, ctx),
        "config router ospf" => lower_router_ospf(tree, id, ctx),
        "config vpn ipsec phase1-interface" | "config vpn ipsec phase1" => {
            lower_vpn_ipsec_phase1(tree, id, ctx);
        }
        "config vpn ipsec phase2-interface" | "config vpn ipsec phase2" => {
            lower_vpn_ipsec_phase2(tree, id, ctx);
        }
        _ => {}
    }
}

fn strip_quotes(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(trimmed)
}

fn canonicalize_quoted_set(text: &str, prefixes: &[&str]) -> Option<String> {
    prefixes.iter().find_map(|kw| {
        text.strip_prefix(kw)
            .map(|rest| format!("{kw}\"{}\"", strip_quotes(rest)))
    })
}

fn canonicalize_ipv4_set(text: &str, prefix_kw: &str) -> Option<String> {
    let pfx = parse_fortios_ipv4(text, prefix_kw)?;
    Some(format!("{prefix_kw}{} {}", pfx.addr(), pfx.mask()))
}

fn canonicalize_ospf_area_set(text: &str) -> Option<String> {
    let area = parse_ospf_area(strip_quotes(text.strip_prefix("set area ")?))?;
    Some(format!("set area {}", format_ospf_area_dotted(area)))
}

fn canonicalize_quoted_list_set(text: &str, prefix_kw: &str, sort: bool) -> Option<String> {
    let mut items = split_quoted_tokens(text.strip_prefix(prefix_kw)?);
    if sort {
        items.sort();
    }
    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    Some(format!("{prefix_kw}{}", format_quoted_list(refs)))
}

fn canonicalize_static_leaf(text: &str, is_v6: bool) -> String {
    if !is_v6 && let Some(canon) = canonicalize_ipv4_set(text, "set dst ") {
        return canon;
    }
    if is_v6
        && let Some(rest) = text.strip_prefix("set dst ")
        && let Ok(prefix) = rest.trim().parse::<Ipv6Prefix>()
    {
        return format!("set dst {prefix}");
    }
    canonicalize_quoted_set(text, &["set device "]).unwrap_or_else(|| text.to_string())
}

// ---------------------------------------------------------------------------
// Lowering helpers
// ---------------------------------------------------------------------------

macro_rules! push_ref {
    ($refs:expr, $kind:ident, $target:expr, $ctx:expr, $line:expr) => {
        $refs.push(StructureRef {
            target: StructureId::new(StructureKind::$kind, $target),
            context: $ctx.into(),
            line_text: Some($line.into()),
        })
    };
}

fn collect_set_leaves(
    tree: &Tree,
    parent: NodeId,
    mut on_leaf: impl FnMut(&str, &str, &str) -> bool,
) -> Vec<NodeId> {
    leaf_children(tree, parent)
        .filter_map(|(id, text)| {
            let (k, v) = split_set_leaf(text)?;
            on_leaf(k, v, text).then_some(id)
        })
        .collect()
}

fn mark_set_leaves(
    tree: &Tree,
    parent: NodeId,
    consumed: &mut ConsumedNodes,
    on_leaf: impl FnMut(&str, &str, &str) -> bool,
) {
    for id in collect_set_leaves(tree, parent, on_leaf) {
        consumed.mark(id);
    }
}

fn split_set_leaf(text: &str) -> Option<(&str, &str)> {
    text.strip_prefix("set ")?.split_once(' ')
}

fn parse_enable_disable(val: &str) -> Option<bool> {
    match val {
        "enable" => Some(true),
        "disable" => Some(false),
        _ => None,
    }
}

fn strip_set_quoted<'a>(text: &'a str, kw: &str) -> Option<&'a str> {
    let val = strip_quotes(text.strip_prefix(kw)?);
    (!val.is_empty()).then_some(val)
}

fn strip_set_parsed<T: std::str::FromStr>(text: &str, kw: &str) -> Option<T> {
    strip_quotes(text.strip_prefix(kw)?).parse::<T>().ok()
}

fn parse_fortios_first<T: std::str::FromStr>(raw: &str) -> Option<T> {
    strip_quotes(raw)
        .split('-')
        .next()?
        .trim()
        .parse::<T>()
        .ok()
}

fn set_some<T>(slot: &mut Option<T>, val: Option<T>) -> bool {
    let Some(v) = val else { return false };
    *slot = Some(v);
    true
}

fn parse_into<T: std::str::FromStr>(slot: &mut Option<T>, raw: &str) -> bool {
    set_some(slot, strip_quotes(raw).parse::<T>().ok())
}

const fn set_bool(slot: &mut bool, val: Option<bool>) -> bool {
    let Some(v) = val else { return false };
    *slot = v;
    true
}

fn push_unique<T: PartialEq>(vec: &mut Vec<T>, val: T) {
    if !vec.contains(&val) {
        vec.push(val);
    }
}

fn ensure_interface<'a>(
    model: &'a mut NeutralConfig,
    name: &str,
    vdom: Option<&str>,
) -> &'a mut NeutralInterface {
    let iface = model
        .interfaces
        .entry(name.to_string())
        .or_insert_with(|| NeutralInterface::new(name));
    if iface.vrf().is_none()
        && let Some(v) = vdom
    {
        iface.l3_mut().vrf = Some(v.to_string());
    }
    iface
}

fn new_nat_rule(
    name: String,
    direction: NatDirection,
    kind: NatKind,
    vdom: Option<&str>,
) -> NatRule {
    NatRule {
        name,
        direction,
        kind,
        match_acl: None,
        match_prefix: None,
        translated_prefix: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: None,
        vrf: vdom.map(str::to_string),
        overload: false,
        match_route_map: None,
        reversible: false,
    }
}

fn default_ip_prefix(is_v6: bool) -> Option<IpPrefix> {
    if is_v6 {
        Ipv6Prefix::new(std::net::Ipv6Addr::UNSPECIFIED, 0)
            .ok()
            .map(IpPrefix::V6)
    } else {
        Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)
            .ok()
            .map(IpPrefix::V4)
    }
}

fn push_addr_if_set<P: Copy + PartialEq>(list: &mut Vec<P>, prefix: P, is_unset: bool) {
    if !is_unset && !list.contains(&prefix) {
        list.push(prefix);
    }
}

fn push_ipv4_if_set(iface: &mut NeutralInterface, prefix: Ipv4Prefix) {
    let unset = prefix.addr().is_unspecified() && prefix.prefix_len() == 0;
    push_addr_if_set(&mut iface.l3_mut().ipv4_addresses, prefix, unset);
}

fn push_ipv6_if_set(iface: &mut NeutralInterface, prefix: Ipv6Prefix) {
    let unset = prefix.addr().is_unspecified() && prefix.prefix_len() == 0;
    push_addr_if_set(&mut iface.l3_mut().ipv6_addresses, prefix, unset);
}

fn ensure_network_object_group<'a>(
    model: &'a mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    edit_id: NodeId,
    vdom: Option<&str>,
    raw_name: &str,
) -> &'a mut NetworkObjectGroup {
    let name = scope_vdom_name(vdom, raw_name);
    consumed.record_definition(
        StructureId::new(StructureKind::NetworkObjectGroup, &name),
        edit_id,
    );
    std::sync::Arc::make_mut(
        model
            .security_mut()
            .network_object_groups
            .entry(name.clone())
            .or_insert_with(|| std::sync::Arc::new(NetworkObjectGroup::new(&name))),
    )
}

fn lower_system_global(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (child_id, text) in leaf_children(tree, node_id) {
        if let Some(host) = strip_set_quoted(text, "set hostname ") {
            ctx.model.system.hostname = Some(host.to_string());
            ctx.consumed.mark(child_id);
        }
    }
}

fn lower_system_interface(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, name) in edit_blocks(tree, node_id) {
        let iface = ensure_interface(ctx.model, name, ctx.vdom);
        if tree.arena[edit_id].children.is_empty() {
            ctx.consumed.mark(edit_id);
            continue;
        }

        let mut refs = Vec::new();
        let mut agg_members: Vec<String> = Vec::new();
        for (child_id, text, is_branch) in child_entries(tree, edit_id) {
            if text == "config ipv6" {
                lower_interface_ipv6(tree, child_id, iface, ctx.consumed);
            } else if text == "config secondaryip" {
                for (sec_id, _) in any_edit_blocks(tree, child_id) {
                    for (leaf_id, ltext) in leaf_children(tree, sec_id) {
                        if let Some(prefix) = parse_fortios_ipv4(ltext, "set ip ") {
                            push_ipv4_if_set(iface, prefix);
                            ctx.consumed.mark(leaf_id);
                        }
                    }
                }
            } else if !is_branch {
                if let Some(m_rest) = text.strip_prefix("set member ") {
                    let members = split_quoted_tokens(m_rest);
                    if !members.is_empty() {
                        agg_members.extend(members);
                        ctx.consumed.mark(child_id);
                    }
                } else if lower_interface_leaf(text, name, iface, &mut refs) {
                    ctx.consumed.mark(child_id);
                }
            }
        }
        if let Some(vrf_name) = iface.vrf().map(str::to_string) {
            ensure_vdom_vrf(ctx.model, &vrf_name);
        }
        for member_name in agg_members {
            ensure_interface(ctx.model, &member_name, None).set_bundle_id(name.to_string());
            push_ref!(
                &mut refs,
                Interface,
                name,
                format!("interface {member_name} bundle_id"),
                format!("set interface \"{name}\"")
            );
        }
    }
}

fn lower_interface_ipv6(
    tree: &Tree,
    ipv6_node_id: NodeId,
    iface: &mut NeutralInterface,
    consumed: &mut ConsumedNodes,
) {
    if tree.arena[ipv6_node_id].children.is_empty() {
        consumed.mark(ipv6_node_id);
        return;
    }
    for (sub_id, text, is_branch) in child_entries(tree, ipv6_node_id) {
        if !is_branch {
            if let Some(v6) = strip_set_parsed::<Ipv6Prefix>(text, "set ip6-address ") {
                push_ipv6_if_set(iface, v6);
                consumed.mark(sub_id);
            }
        } else if text == "config ip6-extra-addr" {
            for (edit_id, rest) in any_edit_blocks(tree, sub_id) {
                if let Ok(v6) = rest.parse::<Ipv6Prefix>() {
                    if !iface.ipv6_addresses().contains(&v6) {
                        iface.l3_mut().ipv6_addresses.push(v6);
                    }
                    consumed.mark(edit_id);
                    continue;
                }
                for (leaf_id, leaf_text) in child_entries(tree, edit_id).map(|(id, t, _)| (id, t)) {
                    if let Some(v6) = strip_set_parsed::<Ipv6Prefix>(leaf_text, "set prefix ") {
                        if !iface.ipv6_addresses().contains(&v6) {
                            iface.l3_mut().ipv6_addresses.push(v6);
                        }
                        consumed.mark(leaf_id);
                    }
                }
            }
        }
    }
}

fn lower_interface_leaf(
    text: &str,
    iface_name: &str,
    iface: &mut NeutralInterface,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let Some((key, val)) = split_set_leaf(text) else {
        return false;
    };
    let q = strip_quotes(val);
    match key {
        "ip" => {
            let Some(pfx) = parse_fortios_ipv4_val(val) else {
                return false;
            };
            push_ipv4_if_set(iface, pfx);
        }
        "description" => iface.set_description(q.to_string()),
        "status" if matches!(val, "down" | "disable") => iface.enabled = Some(false),
        "status" if matches!(val, "up" | "enable") => iface.enabled = None,
        "mtu" => return parse_into(&mut iface.mtu, val),
        "mtu-override" | "secondary-IP" if matches!(val, "enable" | "disable") => {}
        "vdom" if !q.is_empty() => {
            iface.l3_mut().vrf = Some(q.to_string());
            push_ref!(refs, Vrf, q, format!("interface {iface_name} vrf"), text);
        }
        "vrf" => {
            if let Ok(id) = q.parse::<u32>()
                && id > 0
            {
                let s = id.to_string();
                iface.l3_mut().vrf = Some(s.clone());
                push_ref!(refs, Vrf, &s, format!("interface {iface_name} vrf"), text);
            }
            return false;
        }
        "type" if val == "aggregate" => {}
        "type" if val == "tunnel" => {
            iface
                .tunnel
                .get_or_insert_with(|| Box::new(TunnelConfig::default()));
        }
        "vlanid" => {
            let Ok(vid) = q.parse::<u16>() else {
                return false;
            };
            if !(1..=4094).contains(&vid) {
                return false;
            }
            iface.l2_mut().native_vlan = Some(vid);
            push_ref!(
                refs,
                Vlan,
                &vid.to_string(),
                format!("interface {iface_name} vlanid"),
                text
            );
        }
        "interface" if !q.is_empty() => {
            iface.set_bundle_id(q.to_string());
            push_ref!(
                refs,
                Interface,
                q,
                format!("interface {iface_name} bundle_id"),
                format!("set interface \"{q}\"")
            );
        }
        _ => return false,
    }
    true
}

fn lower_router_static(tree: &Tree, node_id: NodeId, is_v6: bool, ctx: &mut LowerCtx<'_>) {
    for (edit_id, _) in any_edit_blocks(tree, node_id) {
        let (mut prefix, mut gateway, mut device, mut blackhole, mut distance) =
            (None, None, None, false, None);
        let matched_ids = collect_set_leaves(tree, edit_id, |key, val, _| {
            let q = strip_quotes(val);
            match key {
                "dst" if !is_v6 => {
                    set_some(&mut prefix, parse_fortios_ipv4_val(val).map(IpPrefix::V4))
                }
                "dst" => set_some(&mut prefix, q.parse().ok().map(IpPrefix::V6)),
                "gateway" => q.parse::<IpAddr>().is_ok_and(|ip| {
                    if !ip.is_unspecified() {
                        gateway = Some(ip);
                    }
                    true
                }),
                "device" if !q.is_empty() => {
                    device = Some(q.to_string());
                    true
                }
                "blackhole" if val == "enable" => {
                    blackhole = true;
                    true
                }
                "distance" => parse_into(&mut distance, val),
                _ => false,
            }
        });

        let prefix = if let Some(p) = prefix {
            p
        } else if blackhole || gateway.is_some() || device.is_some() {
            let Some(p) = default_ip_prefix(is_v6) else {
                continue;
            };
            p
        } else {
            continue;
        };
        let next_hop = if blackhole {
            StaticRouteNextHop::Discard
        } else {
            if let Some(interface) = &device {
                push_ref!(
                    &mut Vec::new(),
                    Interface,
                    interface,
                    "static_route next_hop",
                    format!("set device \"{interface}\"")
                );
            }
            match (device, gateway) {
                (Some(interface), Some(address)) => {
                    StaticRouteNextHop::InterfaceAndIp { interface, address }
                }
                (None, Some(address)) => StaticRouteNextHop::Ip { address },
                (Some(interface), None) => StaticRouteNextHop::Interface { interface },
                (None, None) => continue,
            }
        };

        mark_all(ctx.consumed, &matched_ids);
        ctx.model.routing.static_routes.push(StaticRoute {
            vrf: ctx.vdom.unwrap_or(DEFAULT_VRF).to_string(),
            prefix,
            next_hop,
            admin_distance: distance,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }
}

fn push_fqdn_unique(group: &mut NetworkObjectGroup, raw: &str) {
    let fqdn = strip_quotes(raw);
    if !fqdn.is_empty() && !group.fqdns.iter().any(|f| f.eq_ignore_ascii_case(fqdn)) {
        group.fqdns.push(fqdn.to_string());
    }
}

fn for_each_net_group_edit(
    tree: &Tree,
    node_id: NodeId,
    ctx: &mut LowerCtx<'_>,
    mut on_edit: impl FnMut(NodeId, &mut NetworkObjectGroup, &mut ConsumedNodes),
) {
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let group =
            ensure_network_object_group(ctx.model, ctx.consumed, edit_id, ctx.vdom, raw_name);
        if tree.arena[edit_id].children.is_empty() {
            ctx.consumed.mark(edit_id);
        } else {
            on_edit(edit_id, group, ctx.consumed);
        }
    }
}

fn lower_firewall_address(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for_each_net_group_edit(tree, node_id, ctx, |edit_id, group, consumed| {
        let (mut start_ip, mut end_ip, mut range_ids) = (None, None, Vec::new());
        for (child_id, text) in leaf_children(tree, edit_id) {
            if let Some(pfx) = parse_fortios_ipv4(text, "set subnet ") {
                group.prefixes.push(pfx);
                consumed.mark(child_id);
            } else if let Some(rest) = text.strip_prefix("set fqdn ") {
                push_fqdn_unique(group, rest);
                consumed.mark(child_id);
            } else if matches!(
                text,
                "set type ipmask" | "set type iprange" | "set type fqdn"
            ) {
                consumed.mark(child_id);
            } else if let Some(ip) = strip_set_parsed::<Ipv4Addr>(text, "set start-ip ") {
                start_ip = Some(ip);
                range_ids.push(child_id);
            } else if let Some(ip) = strip_set_parsed::<Ipv4Addr>(text, "set end-ip ") {
                end_ip = Some(ip);
                range_ids.push(child_id);
            }
        }
        if let (Some(s), Some(e)) = (start_ip, end_ip) {
            group.prefixes.extend(ipv4_range_to_prefixes(s, e));
            mark_all(consumed, &range_ids);
        }
    });
}

fn lower_firewall_address6(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for_each_net_group_edit(tree, node_id, ctx, |edit_id, group, consumed| {
        for (child_id, text) in leaf_children(tree, edit_id) {
            if let Some(rest) = text.strip_prefix("set ip6 ")
                && let Ok(pfx) = strip_quotes(rest).parse::<Ipv6Prefix>()
            {
                group.ipv6_prefixes.push(pfx);
                consumed.mark(child_id);
            } else if text.starts_with("set comment ") {
                consumed.mark(child_id);
            }
        }
    });
}

fn lower_firewall_wildcard_fqdn(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for_each_net_group_edit(tree, node_id, ctx, |edit_id, group, consumed| {
        for (child_id, text) in leaf_children(tree, edit_id) {
            if let Some(rest) = text.strip_prefix("set wildcard-fqdn ") {
                push_fqdn_unique(group, rest);
                consumed.mark(child_id);
            }
        }
    });
}

fn lower_firewall_addrgrp(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    let vdom = ctx.vdom;
    for_each_net_group_edit(tree, node_id, ctx, |edit_id, group, consumed| {
        for (child_id, text) in leaf_children(tree, edit_id) {
            if let Some(m_rest) = text.strip_prefix("set member ") {
                let members: Vec<String> = split_quoted_tokens(m_rest)
                    .into_iter()
                    .map(|m| scope_vdom_name(vdom, &m))
                    .collect();
                if !members.is_empty() {
                    group.nested_groups.extend(members);
                    consumed.mark(child_id);
                }
            }
        }
    });
}

fn lower_firewall_service_group(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, name) in edit_blocks(tree, node_id) {
        let group = ctx
            .model
            .security_mut()
            .application_groups
            .entry(name.to_string())
            .or_insert_with(|| ApplicationGroup::new(name));
        if tree.arena[edit_id].children.is_empty() {
            ctx.consumed.mark(edit_id);
            continue;
        }
        for (child_id, text) in leaf_children(tree, edit_id) {
            if let Some(m_rest) = text.strip_prefix("set member ") {
                for member in split_quoted_tokens(m_rest) {
                    push_unique(&mut group.members, member);
                }
                ctx.consumed.mark(child_id);
            }
        }
    }
}

fn lower_application_list(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, name) in edit_blocks(tree, node_id) {
        let (mut members, mut matched_ids) = (Vec::new(), Vec::new());
        collect_fortios_app_list_members(tree, edit_id, &mut members, &mut matched_ids);
        if !members.is_empty() {
            let group = ctx
                .model
                .security_mut()
                .application_groups
                .entry(name.to_string())
                .or_insert_with(|| ApplicationGroup::new(name));
            for member in members {
                push_unique(&mut group.members, member);
            }
            mark_all(ctx.consumed, &matched_ids);
        }
    }
}

fn collect_fortios_app_list_members(
    tree: &Tree,
    parent_id: NodeId,
    members: &mut Vec<String>,
    matched_ids: &mut Vec<NodeId>,
) {
    for (child_id, text, is_branch) in child_entries(tree, parent_id) {
        if is_branch {
            collect_fortios_app_list_members(tree, child_id, members, matched_ids);
        } else if let Some(rest) = text
            .strip_prefix("set application ")
            .or_else(|| text.strip_prefix("set member "))
        {
            members.extend(split_quoted_tokens(rest));
            matched_ids.push(child_id);
        }
    }
}

fn bind_fortios_policy_application_lists(
    tree: &Tree,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (root_child, text, _) in child_entries(tree, tree.root) {
        if text != "config firewall policy" {
            continue;
        }
        for (edit_id, id_str) in any_edit_blocks(tree, root_child) {
            let mut policy_name = format!("policy-{id_str}");
            let mut app_lists: Vec<(String, NodeId)> = Vec::new();
            for (leaf_id, ltext) in leaf_children(tree, edit_id) {
                if let Some(n) = strip_set_quoted(ltext, "set name ") {
                    policy_name = n.to_string();
                } else if let Some(list_name) = strip_set_quoted(ltext, "set application-list ") {
                    app_lists.push((list_name.to_string(), leaf_id));
                }
            }
            if !app_lists.is_empty()
                && let Some(rule_arc) = model
                    .security_mut()
                    .zone_policies
                    .iter_mut()
                    .find(|r| r.name == policy_name)
            {
                let rule = std::sync::Arc::make_mut(rule_arc);
                for (list_name, leaf_id) in app_lists {
                    rule.applications.insert(list_name);
                    consumed.mark(leaf_id);
                }
            }
        }
    }
}

#[derive(Default)]
struct FortiVipEntry {
    extip: Option<Ipv4Addr>,
    mappedip: Option<Ipv4Addr>,
    extintf: Option<String>,
    portforward: bool,
    protocol: Option<u8>,
    extport: Option<u16>,
    mappedport: Option<u16>,
}

fn parse_fortios_vip_leaf(text: &str, entry: &mut FortiVipEntry) -> bool {
    let Some((key, val)) = split_set_leaf(text) else {
        return false;
    };
    match key {
        "extip" => return set_some(&mut entry.extip, parse_fortios_first(val)),
        "mappedip" => return set_some(&mut entry.mappedip, parse_fortios_first(val)),
        "extintf" => {
            let iface = strip_quotes(val);
            if !iface.is_empty() && !iface.eq_ignore_ascii_case("any") {
                entry.extintf = Some(iface.to_string());
            }
        }
        "portforward" => return set_bool(&mut entry.portforward, parse_enable_disable(val)),
        "protocol" => {
            entry.protocol = Some(match strip_quotes(val).to_ascii_lowercase().as_str() {
                "tcp" => 6,
                "udp" => 17,
                _ => return false,
            });
        }
        "extport" => return set_some(&mut entry.extport, parse_fortios_first(val)),
        "mappedport" => return set_some(&mut entry.mappedport, parse_fortios_first(val)),
        _ => return false,
    }
    true
}

fn lower_firewall_vip(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(ctx.vdom, raw_name);
        let mut entry = FortiVipEntry::default();
        let matched_ids = collect_set_leaves(tree, edit_id, |_, _, text| {
            parse_fortios_vip_leaf(text, &mut entry)
        });

        if let (Some(ext), Some(mapped)) = (entry.extip, entry.mappedip)
            && let (Ok(ext_pfx), Ok(mapped_pfx)) =
                (Ipv4Prefix::new(ext, 32), Ipv4Prefix::new(mapped, 32))
        {
            let mut rule = new_nat_rule(
                name.clone(),
                NatDirection::Destination,
                NatKind::Static,
                ctx.vdom,
            );
            rule.match_prefix = Some(IpPrefix::V4(ext_pfx));
            rule.translated_prefix = Some(IpPrefix::V4(mapped_pfx));
            rule.ip_protocol = entry.protocol;
            rule.match_port = entry.extport;
            rule.translated_port = entry.mappedport.or(entry.extport);
            rule.interface = entry.extintf;
            rule.overload = entry.portforward;
            ctx.model.security_mut().nat_rules.push(rule);

            if entry.portforward {
                let pool_name = format!("{name}_pool");
                let mut pool = LoadBalancerPool::new(&pool_name);
                pool.members.push(PoolMember::new(
                    IpAddr::V4(mapped),
                    entry.mappedport.or(entry.extport).unwrap_or(0),
                ));
                ctx.model
                    .services_mut()
                    .lb_pools
                    .insert(pool_name.clone(), pool);

                let mut vs = VirtualServer::new(&name, IpAddr::V4(ext), pool_name);
                vs.vip_port = entry.extport;
                vs.protocol = entry.protocol;
                ctx.model.services_mut().virtual_servers.insert(name, vs);
            }

            mark_all(ctx.consumed, &matched_ids);
        }
    }
}

fn lower_firewall_ippool(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(ctx.vdom, raw_name);
        let (mut start_ip, mut end_ip, mut overload) = (None, None, true);
        let matched_ids = collect_set_leaves(tree, edit_id, |key, val, _| match key {
            "startip" => parse_into(&mut start_ip, val),
            "endip" => parse_into(&mut end_ip, val),
            "type" => {
                overload = !strip_quotes(val).eq_ignore_ascii_case("one-to-one");
                true
            }
            _ => false,
        });

        if let Some(start) = start_ip {
            let end = end_ip.unwrap_or(start);
            let translated_pfx = ipv4_range_to_prefixes(start, end)
                .first()
                .copied()
                .or_else(|| Ipv4Prefix::new(start, 32).ok());
            let prefix_len = translated_pfx.map_or(32, Ipv4Prefix::prefix_len);

            ctx.model.security_mut().nat_pools.insert(
                name.clone(),
                NatPool {
                    name: name.clone(),
                    start_ip: start,
                    end_ip: end,
                    prefix_len,
                },
            );
            let mut rule = new_nat_rule(
                name.clone(),
                NatDirection::Source,
                NatKind::DynamicPool,
                ctx.vdom,
            );
            rule.translated_prefix = translated_pfx.map(IpPrefix::V4);
            rule.pool_name = Some(name);
            rule.overload = overload;
            ctx.model.security_mut().nat_rules.push(rule);
            mark_all(ctx.consumed, &matched_ids);
        }
    }
}

fn emit_firewall_nat(e: &mut FE<'_>, model: &NeutralConfig) -> Result<(), RenderError> {
    let vips: Vec<_> = model
        .nat_rules()
        .iter()
        .filter(|r| r.direction == NatDirection::Destination)
        .collect();
    if !vips.is_empty() {
        let s = e.sec("config firewall vip")?;
        for vip in vips {
            let ed = e.ed(s, &vip.name)?;
            e.opt(ed, "extip", vip.match_ipv4_prefix().map(Ipv4Prefix::addr))?;
            if let Some(m) = vip.translated_ipv4_prefix() {
                e.setq(ed, "mappedip", &m.addr().to_string())?;
            }
            e.optq(ed, "extintf", vip.interface.as_deref())?;
            if let Some(vs) = model.virtual_servers().and_then(|m| m.get(&vip.name)) {
                e.ln(ed, "set portforward enable")?;
                e.opt(
                    ed,
                    "protocol",
                    vs.protocol.map(|p| if p == 17 { "udp" } else { "tcp" }),
                )?;
                e.opt(ed, "extport", vs.vip_port)?;
                if let Some(pool) = model.lb_pools().and_then(|m| m.get(&vs.pool_name))
                    && let Some(m) = pool.members.first()
                    && m.port != 0
                {
                    e.set(ed, "mappedport", m.port)?;
                }
            }
        }
    }
    if let Some(pools) = model.nat_pools()
        && !pools.is_empty()
    {
        let s = e.sec("config firewall ippool")?;
        for pool in pools.values() {
            let ed = e.ed(s, &pool.name)?;
            e.set(ed, "startip", pool.start_ip)?;
            e.set(ed, "endip", pool.end_ip)?;
        }
    }
    let csnats: Vec<_> = model
        .nat_rules()
        .iter()
        .filter(|r| {
            r.direction == NatDirection::Source
                && (r.name.starts_with("central-snat-") || r.name.contains(":central-snat-"))
        })
        .collect();
    if !csnats.is_empty() {
        let s = e.sec("config firewall central-snat-map")?;
        for (idx, rule) in csnats.iter().enumerate() {
            let rule_id = rule
                .name
                .rsplit("central-snat-")
                .next()
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or_else(|| u32::try_from(idx + 1).unwrap_or(1));
            let ed = e.ln(s, &format!("edit {rule_id}"))?;
            e.optq(ed, "dstintf", rule.interface.as_deref())?;
            e.optq(ed, "nat-ippool", rule.pool_name.as_deref())?;
        }
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
fn lower_router_bgp(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    let mut bgp = BgpProcess::new(0);
    if let Some(v) = ctx.vdom {
        bgp.vrf = v.to_string();
    }
    let mut saw_any = false;
    let mut refs: Vec<StructureRef> = Vec::new();

    for (child_id, text, is_branch) in child_entries(tree, node_id) {
        let matched = if is_branch {
            match text {
                "config neighbor" => {
                    lower_bgp_neighbors(tree, child_id, ctx.vdom, &mut bgp, &mut refs, ctx.consumed)
                }
                "config neighbor-group" => lower_bgp_neighbor_groups(
                    tree,
                    child_id,
                    ctx.vdom,
                    &mut bgp,
                    &mut refs,
                    ctx.consumed,
                ),
                "config network" | "config network6" => {
                    let is_v6 = text == "config network6";
                    let mut ok = false;
                    for (eid, _) in any_edit_blocks(tree, child_id) {
                        for (lid, ltext) in leaf_children(tree, eid) {
                            let pfx = if is_v6 {
                                strip_set_parsed::<Ipv6Prefix>(ltext, "set prefix6 ")
                                    .map(IpPrefix::V6)
                            } else {
                                parse_fortios_ipv4(ltext, "set prefix ").map(IpPrefix::V4)
                            };
                            if let Some(p) = pfx {
                                bgp.networks.push(p);
                                ctx.consumed.mark(lid);
                                ok = true;
                            }
                        }
                    }
                    ok
                }
                "config aggregate-address" => {
                    let mut ok = false;
                    for (eid, _) in any_edit_blocks(tree, child_id) {
                        let (mut prefix, mut summary_only, mut ids) = (None, false, Vec::new());
                        for (lid, ltext) in leaf_children(tree, eid) {
                            if let Some(v4) = parse_fortios_ipv4(ltext, "set prefix ") {
                                prefix = Some(IpPrefix::V4(v4));
                                ids.push(lid);
                            } else if ltext == "set summary-only enable" {
                                summary_only = true;
                                ids.push(lid);
                            }
                        }
                        if let Some(prefix) = prefix {
                            bgp.aggregates.push(BgpAggregate {
                                prefix,
                                summary_only,
                                aggregator: None,
                                attribute_policy: None,
                            });
                            mark_all(ctx.consumed, &ids);
                            ok = true;
                        }
                    }
                    ok
                }
                _ => text.strip_prefix("config redistribute ").is_some_and(|r| {
                    lower_bgp_redistribute(
                        tree,
                        child_id,
                        strip_quotes(r),
                        ctx.vdom,
                        &mut bgp,
                        &mut refs,
                        ctx.consumed,
                    )
                }),
            }
        } else {
            let leaf_ok = if let Some(asn) = strip_set_parsed::<u32>(text, "set as ") {
                bgp.local_as = asn;
                true
            } else if let Some(rid) = strip_set_parsed::<Ipv4Addr>(text, "set router-id ") {
                bgp.router_id = Some(rid);
                true
            } else {
                false
            };
            if leaf_ok {
                ctx.consumed.mark(child_id);
            }
            leaf_ok
        };
        saw_any |= matched;
    }

    if saw_any {
        ctx.model.routing.bgp_processes.push(bgp);
    }
}

fn lower_scoped_ref(
    val: &str,
    kw: &str,
    vdom: Option<&str>,
    kind: StructureKind,
    context: String,
    slot: &mut Option<String>,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let name = scope_vdom_name(vdom, strip_quotes(val));
    if name.is_empty() {
        return false;
    }
    *slot = Some(name.clone());
    refs.push(StructureRef {
        target: StructureId::new(kind, &name),
        context,
        line_text: Some(format!("set {kw} \"{name}\"")),
    });
    true
}

fn lower_bgp_neighbor_groups(
    tree: &Tree,
    section_id: NodeId,
    vdom: Option<&str>,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for (edit_id, group_name) in edit_blocks(tree, section_id) {
        let grp = bgp
            .peer_groups
            .entry(group_name.to_string())
            .or_insert_with(|| BgpPeerGroup::new(group_name));
        matched_any = true;
        mark_set_leaves(tree, edit_id, consumed, |key, val, _| match key {
            "remote-as" => parse_into(&mut grp.remote_as, val),
            "next-hop-self" => set_bool(&mut grp.next_hop_self, parse_enable_disable(val)),
            "route-map-in" | "route-map-out" => {
                let (dir, slot) = if key == "route-map-in" {
                    ("import_policy", &mut grp.import_policy)
                } else {
                    ("export_policy", &mut grp.export_policy)
                };
                lower_scoped_ref(
                    val,
                    key,
                    vdom,
                    StructureKind::RoutePolicy,
                    format!("bgp neighbor-group {group_name} {dir}"),
                    slot,
                    refs,
                )
            }
            _ => false,
        });
    }
    matched_any
}

fn lower_bgp_neighbors(
    tree: &Tree,
    section_id: NodeId,
    vdom: Option<&str>,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for (edit_id, peer_str) in edit_blocks(tree, section_id) {
        let Ok(peer_ip) = peer_str.parse::<IpAddr>() else {
            continue;
        };
        let nbr = bgp
            .neighbors
            .entry(peer_ip)
            .or_insert_with(|| BgpNeighbor::new(peer_ip));
        matched_any = true;
        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for (child_id, text) in leaf_children(tree, edit_id) {
            if lower_bgp_neighbor_leaf(text, peer_ip, vdom, nbr, refs) {
                consumed.mark(child_id);
            }
        }
    }
    matched_any
}

fn lower_bgp_neighbor_leaf(
    text: &str,
    peer_ip: IpAddr,
    vdom: Option<&str>,
    nbr: &mut BgpNeighbor,
    refs: &mut Vec<StructureRef>,
) -> bool {
    let Some((key, val)) = split_set_leaf(text) else {
        return false;
    };
    let q = strip_quotes(val);
    match key {
        "remote-as" => return parse_into(&mut nbr.remote_as, val),
        "description" => nbr.description = Some(q.to_string()),
        "update-source" if !q.is_empty() => {
            nbr.update_source = Some(q.to_string());
            push_ref!(
                refs,
                Interface,
                q,
                format!("bgp neighbor {peer_ip} update_source"),
                format!("set update-source \"{q}\"")
            );
        }
        "ebgp-enforce-multihop" if val == "enable" => {
            nbr.ebgp_multihop.get_or_insert(255);
        }
        "ebgp-multihop-ttl" => return parse_into(&mut nbr.ebgp_multihop, val),
        "next-hop-self" => return set_bool(&mut nbr.next_hop_self, parse_enable_disable(val)),
        "route-reflector-client" if val == "enable" => nbr.route_reflector_client = true,
        "send-community" if matches!(val, "both" | "standard" | "extended") => {
            nbr.send_community = true;
        }
        "route-map-in" | "route-map-out" | "prefix-list-in" | "prefix-list-out" => {
            let (kind, ctx_label, slot) = match key {
                "route-map-in" => (
                    StructureKind::RoutePolicy,
                    "import_policy",
                    &mut nbr.import_policy,
                ),
                "route-map-out" => (
                    StructureKind::RoutePolicy,
                    "export_policy",
                    &mut nbr.export_policy,
                ),
                "prefix-list-in" => (
                    StructureKind::PrefixList,
                    "prefix_list_in",
                    &mut nbr.distribute_list_in,
                ),
                _ => (
                    StructureKind::PrefixList,
                    "prefix_list_out",
                    &mut nbr.distribute_list_out,
                ),
            };
            return lower_scoped_ref(
                val,
                key,
                vdom,
                kind,
                format!("bgp neighbor {peer_ip} {ctx_label}"),
                slot,
                refs,
            );
        }
        "neighbor-group" if !q.is_empty() => nbr.peer_group = Some(q.to_string()),
        "default-originate" if val == "enable" => nbr.default_originate = true,
        "default-originate-routemap" if !q.is_empty() => {
            nbr.default_originate = true;
            nbr.default_originate_route_map = Some(q.to_string());
        }
        "local-as" => return parse_into(&mut nbr.local_as, val),
        "local-as-no-prepend" if val == "enable" => nbr.local_as_no_prepend = true,
        "local-as-replace-as" if val == "enable" => nbr.local_as_replace_as = true,
        "allowas-in" => return parse_into(&mut nbr.allowas_in, val),
        "remove-private-as" if val == "enable" => nbr.remove_private_as = true,
        "weight" => return parse_into(&mut nbr.weight, val),
        "shutdown" => return set_some(&mut nbr.enabled, parse_enable_disable(val).map(|s| !s)),
        "activate" => return set_some(&mut nbr.activated, parse_enable_disable(val)),
        "password" if !q.is_empty() => nbr.password = Some(SecretValue::new(q)),
        _ => return false,
    }
    true
}

fn lower_redistribute_status(
    tree: &Tree,
    section_id: NodeId,
    vdom: Option<&str>,
    allow_route_map: bool,
    consumed: &mut ConsumedNodes,
) -> Option<(bool, Option<String>)> {
    let mut enabled = false;
    let mut policy: Option<String> = None;
    let mut matched_ids = Vec::new();
    for (child_id, text) in leaf_children(tree, section_id) {
        if let Some(st) = text
            .strip_prefix("set status ")
            .and_then(parse_enable_disable)
        {
            enabled = st;
            matched_ids.push(child_id);
        } else if allow_route_map && let Some(rm_rest) = text.strip_prefix("set route-map ") {
            let rm = scope_vdom_name(vdom, strip_quotes(rm_rest));
            if !rm.is_empty() {
                policy = Some(rm);
                matched_ids.push(child_id);
            }
        }
    }
    if matched_ids.is_empty() {
        return None;
    }
    mark_all(consumed, &matched_ids);
    Some((enabled, policy))
}

fn lower_bgp_redistribute(
    tree: &Tree,
    section_id: NodeId,
    proto: &str,
    vdom: Option<&str>,
    bgp: &mut BgpProcess,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> bool {
    if !matches!(proto, "connected" | "static" | "ospf" | "rip") {
        return false;
    }
    let Some((enabled, policy)) = lower_redistribute_status(tree, section_id, vdom, true, consumed)
    else {
        return false;
    };
    if proto == "rip" && enabled {
        return false;
    }
    if enabled {
        if let Some(rm) = &policy {
            push_ref!(
                refs,
                RoutePolicy,
                rm,
                format!("bgp redistribute {proto}"),
                format!("set route-map \"{rm}\"")
            );
        }
        match proto {
            "connected" => {
                bgp.redistribute_connected = true;
                bgp.redistribute_connected_policy = policy;
            }
            "static" => {
                bgp.redistribute_static = true;
                bgp.redistribute_static_policy = policy;
            }
            "ospf" => {
                bgp.redistribute_ospf = true;
                bgp.redistribute_ospf_policy = policy;
            }
            _ => {}
        }
    }
    true
}

fn lower_router_ospf(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    let mut ospf = OspfProcess::new("default");
    if let Some(v) = ctx.vdom {
        ospf.vrf = v.to_string();
    }
    let mut saw_any = false;

    for (child_id, text, is_branch) in child_entries(tree, node_id) {
        let matched = if is_branch {
            match text {
                "config area" => lower_ospf_areas(tree, child_id, &mut ospf, ctx.consumed),
                "config ospf-interface" => {
                    lower_ospf_interfaces(tree, child_id, &mut ospf, ctx.consumed)
                }
                "config network" => lower_ospf_networks(tree, child_id, &mut ospf, ctx.consumed),
                _ => text.strip_prefix("config redistribute ").is_some_and(|r| {
                    let proto = strip_quotes(r);
                    if !matches!(proto, "connected" | "static") {
                        return false;
                    }
                    let Some((enabled, _)) =
                        lower_redistribute_status(tree, child_id, None, false, ctx.consumed)
                    else {
                        return false;
                    };
                    if enabled {
                        if proto == "connected" {
                            ospf.redistribute_connected = true;
                        } else {
                            ospf.redistribute_static = true;
                        }
                    }
                    true
                }),
            }
        } else {
            let leaf_ok = if let Some(rid) = strip_set_parsed::<Ipv4Addr>(text, "set router-id ") {
                ospf.router_id = Some(rid);
                true
            } else if let Some(pass_rest) = text.strip_prefix("set passive-interface ") {
                let ifaces = split_quoted_tokens(pass_rest);
                if ifaces.is_empty() {
                    false
                } else {
                    ospf.passive_interfaces.extend(ifaces);
                    true
                }
            } else {
                false
            };
            if leaf_ok {
                ctx.consumed.mark(child_id);
            }
            leaf_ok
        };
        saw_any |= matched;
    }

    if saw_any {
        ctx.model.routing.ospf_processes.push(ospf);
    }
}

fn lower_ospf_areas(
    tree: &Tree,
    section_id: NodeId,
    ospf: &mut OspfProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for (edit_id, area_str) in edit_blocks(tree, section_id) {
        let Some(area_id) = parse_ospf_area(area_str) else {
            continue;
        };
        let area = ospf.areas.entry(area_id).or_insert(OspfArea {
            id: area_id,
            stub: false,
            nssa: false,
        });
        matched_any = true;

        if tree.arena[edit_id].children.is_empty() {
            consumed.mark(edit_id);
            continue;
        }
        for (child_id, text) in leaf_children(tree, edit_id) {
            match text {
                "set type stub" => (area.stub, area.nssa) = (true, false),
                "set type nssa" => (area.stub, area.nssa) = (false, true),
                "set type regular" => (area.stub, area.nssa) = (false, false),
                _ => continue,
            }
            consumed.mark(child_id);
        }
    }
    matched_any
}

fn lower_ospf_interfaces(
    tree: &Tree,
    section_id: NodeId,
    ospf: &mut OspfProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for (edit_id, _) in any_edit_blocks(tree, section_id) {
        let (mut iface_name, mut cost, mut area) = (None, None, None);
        let matched_ids = collect_set_leaves(tree, edit_id, |key, val, _| {
            let q = strip_quotes(val);
            match key {
                "interface" if !q.is_empty() => {
                    iface_name = Some(q.to_string());
                    true
                }
                "cost" => parse_into(&mut cost, val),
                "area" => set_some(&mut area, parse_ospf_area(q)),
                _ => false,
            }
        });
        if let Some(iface) = iface_name
            && (cost.is_some() || area.is_some())
        {
            if let Some(c) = cost {
                ospf.interface_costs.insert(iface.clone(), c);
            }
            if let Some(a) = area {
                ospf.interface_areas.insert(iface, a);
            }
            mark_all(consumed, &matched_ids);
            matched_any = true;
        }
    }
    matched_any
}

fn lower_ospf_networks(
    tree: &Tree,
    section_id: NodeId,
    ospf: &mut OspfProcess,
    consumed: &mut ConsumedNodes,
) -> bool {
    let mut matched_any = false;
    for (edit_id, _) in any_edit_blocks(tree, section_id) {
        let (mut prefix, mut area) = (None, None);
        let matched_ids = collect_set_leaves(tree, edit_id, |key, val, _| match key {
            "prefix" => set_some(&mut prefix, parse_fortios_ipv4_val(val)),
            "area" => set_some(&mut area, parse_ospf_area(strip_quotes(val))),
            _ => false,
        });
        if let Some(prefix) = prefix {
            let eff_area = area.unwrap_or(0);
            ospf.areas.entry(eff_area).or_insert(OspfArea {
                id: eff_area,
                stub: false,
                nssa: false,
            });
            ospf.networks.push(OspfNetwork {
                prefix,
                area: eff_area,
            });
            if area.is_some() {
                mark_all(consumed, &matched_ids);
                matched_any = true;
            }
        }
    }
    matched_any
}

// ---------------------------------------------------------------------------
// Emission helpers
// ---------------------------------------------------------------------------

struct FE<'a>(&'a mut Tree);

impl FE<'_> {
    fn ln(&mut self, p: NodeId, s: &str) -> Result<NodeId, RenderError> {
        Ok(self.0.add_child(p, s, false, false)?)
    }
    fn sec(&mut self, s: &str) -> Result<NodeId, RenderError> {
        self.ln(self.0.root, s)
    }
    fn ed(&mut self, s: NodeId, name: &str) -> Result<NodeId, RenderError> {
        self.ln(s, &format!("edit \"{name}\""))
    }
    fn edn(&mut self, s: NodeId, n: impl std::fmt::Display) -> Result<NodeId, RenderError> {
        self.ln(s, &format!("edit {n}"))
    }
    fn set(&mut self, p: NodeId, k: &str, v: impl std::fmt::Display) -> Result<(), RenderError> {
        self.ln(p, &format!("set {k} {v}"))?;
        Ok(())
    }
    fn setq(&mut self, p: NodeId, k: &str, v: &str) -> Result<(), RenderError> {
        self.ln(p, &format!("set {k} \"{v}\""))?;
        Ok(())
    }
    fn opt<T: std::fmt::Display>(
        &mut self,
        p: NodeId,
        k: &str,
        v: Option<T>,
    ) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.set(p, k, v)?;
        }
        Ok(())
    }
    fn optq(&mut self, p: NodeId, k: &str, v: Option<&str>) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.setq(p, k, v)?;
        }
        Ok(())
    }
    fn optqs(&mut self, p: NodeId, pairs: &[(&str, Option<&str>)]) -> Result<(), RenderError> {
        for &(k, v) in pairs {
            self.optq(p, k, v)?;
        }
        Ok(())
    }
    fn en(&mut self, p: NodeId, k: &str, on: bool) -> Result<(), RenderError> {
        if on {
            self.ln(p, &format!("set {k} enable"))?;
        }
        Ok(())
    }
    fn ens(&mut self, p: NodeId, pairs: &[(&str, bool)]) -> Result<(), RenderError> {
        for &(k, on) in pairs {
            self.en(p, k, on)?;
        }
        Ok(())
    }
    fn v4(&mut self, p: NodeId, k: &str, pfx: Ipv4Prefix) -> Result<(), RenderError> {
        self.ln(p, &format!("set {k} {} {}", pfx.addr(), pfx.mask()))?;
        Ok(())
    }
    fn qlist<'a>(
        &mut self,
        p: NodeId,
        k: &str,
        items: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), RenderError> {
        self.ln(p, &format!("set {k} {}", format_quoted_list(items)))?;
        Ok(())
    }
    fn numbered<T>(
        &mut self,
        parent: NodeId,
        hdr: &str,
        items: &[T],
        mut on_item: impl FnMut(&mut Self, NodeId, &T) -> Result<(), RenderError>,
    ) -> Result<(), RenderError> {
        if items.is_empty() {
            return Ok(());
        }
        let sec = self.ln(parent, hdr)?;
        for (i, item) in items.iter().enumerate() {
            let ed = self.edn(sec, i + 1)?;
            on_item(self, ed, item)?;
        }
        Ok(())
    }
    fn redist(
        &mut self,
        parent: NodeId,
        proto: &str,
        enabled: bool,
        pol: Option<&str>,
    ) -> Result<(), RenderError> {
        if enabled {
            let sec = self.ln(parent, &format!("config redistribute \"{proto}\""))?;
            self.ln(sec, "set status enable")?;
            self.optq(sec, "route-map", pol)?;
        }
        Ok(())
    }
}

fn emit_interfaces(
    e: &mut FE<'_>,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    if interfaces.is_empty() {
        return Ok(());
    }
    let mut agg_members: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for iface in interfaces.values() {
        if let Some(parent) = iface.bundle_id()
            && iface.native_vlan().is_none()
            && iface.tunnel.is_none()
            && interfaces.contains_key(parent)
        {
            agg_members
                .entry(parent)
                .or_default()
                .push(iface.name.as_str());
        }
    }

    let section = e.sec("config system interface")?;
    for iface in interfaces.values() {
        let ed = e.ed(section, &iface.name)?;
        e.optq(ed, "vdom", iface.vrf())?;
        if iface.tunnel.is_some() {
            e.ln(ed, "set type tunnel")?;
        } else if let Some(members) = agg_members.get(iface.name.as_str()) {
            e.ln(ed, "set type aggregate")?;
            e.qlist(ed, "member", members.iter().copied())?;
        }
        e.opt(ed, "vlanid", iface.native_vlan())?;
        if let Some(parent) = iface.bundle_id()
            && (iface.native_vlan().is_some()
                || iface.tunnel.is_some()
                || !interfaces.contains_key(parent))
        {
            e.setq(ed, "interface", parent)?;
        }
        if let Some(&primary) = iface.ipv4_addresses().first() {
            e.v4(ed, "ip", primary)?;
        }
        if iface.ipv4_addresses().len() > 1 {
            e.ln(ed, "set secondary-IP enable")?;
            e.numbered(
                ed,
                "config secondaryip",
                &iface.ipv4_addresses()[1..],
                |e, se, &ip| e.v4(se, "ip", ip),
            )?;
        }
        if !iface.ipv6_addresses().is_empty() {
            let v6 = e.ln(ed, "config ipv6")?;
            e.opt(v6, "ip6-address", iface.ipv6_addresses().first())?;
            e.numbered(
                v6,
                "config ip6-extra-addr",
                &iface.ipv6_addresses()[1..],
                |e, ee, ip| e.set(ee, "prefix", ip),
            )?;
        }
        e.optq(ed, "description", iface.description.as_deref())?;
        e.opt(ed, "mtu", iface.mtu)?;
        if !iface.is_enabled() {
            e.ln(ed, "set status down")?;
        }
    }
    Ok(())
}

fn is_wildcard_fqdn_group(g: &NetworkObjectGroup) -> bool {
    g.prefixes.is_empty()
        && g.nested_groups.is_empty()
        && !g.fqdns.is_empty()
        && g.fqdns.iter().all(|f| f.starts_with("*."))
}

fn emit_firewall_object_groups(
    e: &mut FE<'_>,
    groups: &hier_config_ir::CatalogMap<NetworkObjectGroup>,
) -> Result<(), RenderError> {
    let vals = || groups.values().map(std::sync::Arc::as_ref);
    let wildcard_fqdn: Vec<_> = vals().filter(|g| is_wildcard_fqdn_group(g)).collect();
    let addr: Vec<_> = vals()
        .filter(|g| {
            (!g.prefixes.is_empty()
                || (!g.fqdns.is_empty() && !is_wildcard_fqdn_group(g))
                || (g.ipv6_prefixes.is_empty() && g.nested_groups.is_empty()))
                && !is_wildcard_fqdn_group(g)
        })
        .collect();
    if !addr.is_empty() {
        let s = e.sec("config firewall address")?;
        for g in addr {
            let ed = e.ed(s, &g.name)?;
            if !g.prefixes.is_empty() {
                e.ln(ed, "set type ipmask")?;
                for &pfx in &g.prefixes {
                    e.v4(ed, "subnet", pfx)?;
                }
            } else if !g.fqdns.is_empty() {
                e.ln(ed, "set type fqdn")?;
                for fqdn in &g.fqdns {
                    e.setq(ed, "fqdn", fqdn)?;
                }
            }
        }
    }
    let addr6: Vec<_> = vals().filter(|g| !g.ipv6_prefixes.is_empty()).collect();
    if !addr6.is_empty() {
        let s = e.sec("config firewall address6")?;
        for g in addr6 {
            let ed = e.ed(s, &g.name)?;
            for &pfx in &g.ipv6_prefixes {
                e.set(ed, "ip6", pfx)?;
            }
        }
    }
    if !wildcard_fqdn.is_empty() {
        let s = e.sec("config firewall wildcard-fqdn custom")?;
        for g in wildcard_fqdn {
            let ed = e.ed(s, &g.name)?;
            for fqdn in &g.fqdns {
                e.setq(ed, "wildcard-fqdn", fqdn)?;
            }
        }
    }
    let nested: Vec<_> = vals().filter(|g| !g.nested_groups.is_empty()).collect();
    if !nested.is_empty() {
        let s = e.sec("config firewall addrgrp")?;
        for g in nested {
            let ed = e.ed(s, &g.name)?;
            e.qlist(ed, "member", g.nested_groups.iter().map(String::as_str))?;
        }
    }
    Ok(())
}

fn emit_router_bgp(e: &mut FE<'_>, processes: &[BgpProcess]) -> Result<(), RenderError> {
    for bgp in processes {
        let s = e.sec("config router bgp")?;
        e.set(s, "as", bgp.local_as)?;
        e.opt(s, "router-id", bgp.router_id)?;
        emit_bgp_neighbors(e, s, &bgp.neighbors)?;
        let (v4, v6): (Vec<_>, Vec<_>) = bgp.networks.iter().copied().partition(|p| !p.is_ipv6());
        e.numbered(s, "config network", &v4, |e, ed, p| match *p {
            IpPrefix::V4(v) => e.v4(ed, "prefix", v),
            IpPrefix::V6(_) => Ok(()),
        })?;
        e.numbered(s, "config network6", &v6, |e, ed, p| {
            e.set(ed, "prefix6", p)
        })?;
        e.numbered(
            s,
            "config aggregate-address",
            &bgp.aggregates,
            |e, ed, agg| {
                if let IpPrefix::V4(v) = agg.prefix {
                    e.v4(ed, "prefix", v)?;
                }
                e.en(ed, "summary-only", agg.summary_only)
            },
        )?;
        e.redist(
            s,
            "connected",
            bgp.redistribute_connected,
            bgp.redistribute_connected_policy.as_deref(),
        )?;
        e.redist(
            s,
            "static",
            bgp.redistribute_static,
            bgp.redistribute_static_policy.as_deref(),
        )?;
        e.redist(
            s,
            "ospf",
            bgp.redistribute_ospf,
            bgp.redistribute_ospf_policy.as_deref(),
        )?;
    }
    Ok(())
}

fn emit_bgp_neighbors(
    e: &mut FE<'_>,
    parent: NodeId,
    neighbors: &BTreeMap<IpAddr, BgpNeighbor>,
) -> Result<(), RenderError> {
    if neighbors.is_empty() {
        return Ok(());
    }
    let s = e.ln(parent, "config neighbor")?;
    for nbr in neighbors.values() {
        let ed = e.ed(s, &nbr.peer_ip.to_string())?;
        e.opt(ed, "remote-as", nbr.remote_as)?;
        e.optqs(
            ed,
            &[
                ("description", nbr.description.as_deref()),
                ("update-source", nbr.update_source.as_deref()),
            ],
        )?;
        if let Some(ttl) = nbr.ebgp_multihop {
            if ttl == 255 {
                e.ln(ed, "set ebgp-enforce-multihop enable")?;
            } else {
                e.set(ed, "ebgp-multihop-ttl", ttl)?;
            }
        }
        if nbr.send_community {
            e.ln(ed, "set send-community both")?;
        }
        e.optqs(
            ed,
            &[
                ("route-map-in", nbr.import_policy.as_deref()),
                ("route-map-out", nbr.export_policy.as_deref()),
                (
                    "default-originate-routemap",
                    nbr.default_originate_route_map.as_deref(),
                ),
            ],
        )?;
        if let Some(ref pwd) = nbr.password {
            e.set(ed, "password", pwd.reveal())?;
        }
        e.ens(
            ed,
            &[
                ("next-hop-self", nbr.next_hop_self),
                ("route-reflector-client", nbr.route_reflector_client),
                ("default-originate", nbr.default_originate),
                ("local-as-no-prepend", nbr.local_as_no_prepend),
                ("local-as-replace-as", nbr.local_as_replace_as),
                ("remove-private-as", nbr.remove_private_as),
                ("shutdown", !nbr.is_enabled()),
            ],
        )?;
        e.opt(ed, "local-as", nbr.local_as)?;
        e.opt(ed, "allowas-in", nbr.allowas_in)?;
        e.opt(ed, "weight", nbr.weight)?;
        e.opt(
            ed,
            "activate",
            nbr.activated.map(|a| if a { "enable" } else { "disable" }),
        )?;
    }
    Ok(())
}

fn emit_router_ospf(e: &mut FE<'_>, processes: &[OspfProcess]) -> Result<(), RenderError> {
    for ospf in processes {
        let s = e.sec("config router ospf")?;
        e.opt(s, "router-id", ospf.router_id)?;
        if !ospf.passive_interfaces.is_empty() {
            e.qlist(
                s,
                "passive-interface",
                ospf.passive_interfaces.iter().map(String::as_str),
            )?;
        }
        if !ospf.areas.is_empty() {
            let area_sec = e.ln(s, "config area")?;
            for area in ospf.areas.values() {
                let ed = e.edn(area_sec, format_ospf_area_dotted(area.id))?;
                if area.stub {
                    e.ln(ed, "set type stub")?;
                } else if area.nssa {
                    e.ln(ed, "set type nssa")?;
                }
            }
        }
        let ospf_ifaces: BTreeSet<&str> = ospf
            .interface_costs
            .keys()
            .chain(ospf.interface_areas.keys())
            .map(String::as_str)
            .collect();
        if !ospf_ifaces.is_empty() {
            let if_sec = e.ln(s, "config ospf-interface")?;
            for iface in ospf_ifaces {
                let ed = e.ed(if_sec, iface)?;
                e.setq(ed, "interface", iface)?;
                e.opt(ed, "cost", ospf.interface_costs.get(iface).copied())?;
                e.opt(
                    ed,
                    "area",
                    ospf.interface_areas
                        .get(iface)
                        .copied()
                        .map(format_ospf_area_dotted),
                )?;
            }
        }
        e.numbered(s, "config network", &ospf.networks, |e, ed, net| {
            e.v4(ed, "prefix", net.prefix)?;
            e.set(ed, "area", format_ospf_area_dotted(net.area))
        })?;
        e.redist(s, "connected", ospf.redistribute_connected, None)?;
        e.redist(s, "static", ospf.redistribute_static, None)?;
    }
    Ok(())
}

fn emit_static_routes(e: &mut FE<'_>, routes: &[StaticRoute]) -> Result<(), RenderError> {
    let root = e.0.root;
    for (is_v6, header) in [
        (false, "config router static"),
        (true, "config router static6"),
    ] {
        let subset: Vec<_> = routes
            .iter()
            .filter(|r| r.prefix.is_ipv6() == is_v6)
            .collect();
        e.numbered(root, header, &subset, |e, ed, route| {
            match route.prefix {
                IpPrefix::V4(v4) => e.v4(ed, "dst", v4)?,
                IpPrefix::V6(v6) => e.set(ed, "dst", v6)?,
            }
            match &route.next_hop {
                StaticRouteNextHop::Ip { address } => e.set(ed, "gateway", address)?,
                StaticRouteNextHop::Interface { interface } => e.setq(ed, "device", interface)?,
                StaticRouteNextHop::InterfaceAndIp { interface, address } => {
                    e.set(ed, "gateway", address)?;
                    e.setq(ed, "device", interface)?;
                }
                StaticRouteNextHop::Discard => {
                    e.ln(ed, "set blackhole enable")?;
                }
                StaticRouteNextHop::NextVrf { .. } => {
                    return Err(RenderError::UnsupportedFeature {
                        platform: Platform::FortinetFortios,
                        feature: "static_route.next_vrf".to_string(),
                    });
                }
            }
            e.opt(ed, "distance", route.admin_distance)
        })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Prefix-list, route-map, IPsec VPN, SD-WAN, PBR, and FortiOS 7.4+ lowering/emit
// ---------------------------------------------------------------------------

fn for_each_config_rule(
    tree: &Tree,
    edit_id: NodeId,
    mut on_rule: impl FnMut(NodeId, Option<u32>),
) {
    for (sub_id, text, _) in child_entries(tree, edit_id) {
        if text != "config rule" {
            continue;
        }
        for (rule_id, seq_str) in any_edit_blocks(tree, sub_id) {
            on_rule(rule_id, seq_str.parse::<u32>().ok());
        }
    }
}

fn lower_router_prefix_list(tree: &Tree, node_id: NodeId, is_v6: bool, ctx: &mut LowerCtx<'_>) {
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(ctx.vdom, raw_name);
        let mut pl = PrefixList {
            name: name.clone(),
            entries: Vec::new(),
        };
        let mut saw_rule = false;

        for_each_config_rule(tree, edit_id, |rule_id, seq| {
            if let Some(entry) = lower_prefix_list_rule(tree, rule_id, seq, is_v6, ctx.consumed) {
                pl.entries.push(entry);
                saw_rule = true;
            }
        });

        if saw_rule || tree.arena[edit_id].children.is_empty() {
            ctx.model.policy_mut().prefix_lists.insert(name, pl);
        }
    }
}

fn lower_prefix_list_rule(
    tree: &Tree,
    rule_id: NodeId,
    sequence: Option<u32>,
    is_v6: bool,
    consumed: &mut ConsumedNodes,
) -> Option<PrefixListEntry> {
    let (mut action, mut prefix, mut min_prefix_len, mut max_prefix_len) =
        (AclAction::Permit, None, None, None);
    let matched_ids = collect_set_leaves(tree, rule_id, |key, val, _| {
        let q = strip_quotes(val);
        match key {
            "action" => match q {
                "permit" => {
                    action = AclAction::Permit;
                    true
                }
                "deny" => {
                    action = AclAction::Deny;
                    true
                }
                _ => false,
            },
            "prefix" | "prefix6" => {
                set_some(&mut prefix, parse_fortios_prefix_list_target(val, is_v6))
            }
            "ge" | "le" => q.parse::<u8>().is_ok_and(|n| {
                if n > 0 {
                    *(if key == "ge" {
                        &mut min_prefix_len
                    } else {
                        &mut max_prefix_len
                    }) = Some(n);
                }
                true
            }),
            _ => false,
        }
    });
    let prefix = prefix?;
    mark_all(consumed, &matched_ids);
    Some(PrefixListEntry {
        sequence,
        action,
        prefix,
        min_prefix_len,
        max_prefix_len,
    })
}

fn parse_fortios_prefix_list_target(pfx_rest: &str, is_v6: bool) -> Option<IpPrefix> {
    let trimmed = strip_quotes(pfx_rest);
    if trimmed.eq_ignore_ascii_case("any") {
        return default_ip_prefix(is_v6);
    }
    if is_v6 {
        trimmed.parse::<Ipv6Prefix>().ok().map(IpPrefix::V6)
    } else {
        parse_fortios_ipv4_val(pfx_rest).map(IpPrefix::V4)
    }
}

fn lower_router_route_map(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(ctx.vdom, raw_name);
        let mut policy = RoutePolicy {
            name: name.clone(),
            statements: Vec::new(),
        };
        let mut refs: Vec<StructureRef> = Vec::new();

        for_each_config_rule(tree, edit_id, |rule_id, seq| {
            if let Some(stmt) =
                lower_route_map_rule(tree, rule_id, &name, seq, ctx.vdom, &mut refs, ctx.consumed)
            {
                policy.statements.push(stmt);
            }
        });

        ctx.model.policy_mut().route_policies.insert(name, policy);
    }
}

#[allow(clippy::too_many_lines)]
fn lower_route_map_rule(
    tree: &Tree,
    rule_id: NodeId,
    rm_name: &str,
    sequence: Option<u32>,
    vdom: Option<&str>,
    refs: &mut Vec<StructureRef>,
    consumed: &mut ConsumedNodes,
) -> Option<RoutePolicyStatement> {
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.sequence = sequence;
    let mut community_additive = false;
    let mut raw_communities: Vec<String> = Vec::new();
    let matched_ids = collect_set_leaves(tree, rule_id, |key, val, text| {
        let q = strip_quotes(val);
        match key {
            "action" => match q {
                "permit" => {
                    stmt.action = RoutePolicyAction::Permit;
                    true
                }
                "deny" => {
                    stmt.action = RoutePolicyAction::Deny;
                    true
                }
                _ => false,
            },
            "match-ip-address" | "match-ip6-address" if !q.is_empty() => {
                let scoped = scope_vdom_name(vdom, q);
                stmt.match_prefix_lists.push(scoped.clone());
                push_ref!(
                    refs,
                    PrefixList,
                    &scoped,
                    format!("route-map {rm_name} match-ip-address"),
                    text
                );
                true
            }
            "match-community" if !q.is_empty() => {
                stmt.match_communities.push(q.to_string());
                true
            }
            "match-as-path" if !q.is_empty() => {
                stmt.match_as_path_lists.push(q.to_string());
                true
            }
            "match-interface" if !q.is_empty() => {
                stmt.match_interfaces.push(q.to_string());
                true
            }
            "set-local-preference" => parse_into(&mut stmt.set_local_preference, val),
            "set-metric" => parse_into(&mut stmt.set_metric, val),
            "set-ip-nexthop" => parse_into(&mut stmt.set_next_hop, val),
            "set-aspath" => {
                let asns: Vec<u32> = split_quoted_tokens(val)
                    .into_iter()
                    .flat_map(|t| {
                        t.split_whitespace()
                            .filter_map(|p| p.parse().ok())
                            .collect::<Vec<_>>()
                    })
                    .collect();
                !asns.is_empty() && {
                    stmt.set_as_path_prepend.extend(asns);
                    true
                }
            }
            "set-community" => {
                let comms = split_quoted_tokens(val);
                !comms.is_empty() && {
                    raw_communities.extend(comms);
                    true
                }
            }
            "set-community-additive" => {
                set_bool(&mut community_additive, parse_enable_disable(val))
            }
            "set-origin" => set_some(
                &mut stmt.set_origin,
                match q {
                    "igp" => Some(BgpOrigin::Igp),
                    "egp" => Some(BgpOrigin::Egp),
                    "incomplete" => Some(BgpOrigin::Incomplete),
                    _ => None,
                },
            ),
            "set-tag" => parse_into(&mut stmt.set_tag, val),
            _ => false,
        }
    });

    if !raw_communities.is_empty() {
        if community_additive {
            stmt.add_communities.extend(raw_communities);
        } else {
            stmt.set_communities.extend(raw_communities);
        }
    }
    if matched_ids.is_empty() && !tree.arena[rule_id].children.is_empty() {
        return None;
    }
    mark_all(consumed, &matched_ids);
    Some(stmt)
}

fn lower_vpn_ipsec_phase1(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(ctx.vdom, raw_name);
        let iface = ensure_interface(ctx.model, &name, ctx.vdom);
        let mut tunnel = iface.tunnel.take().unwrap_or_default();
        let mut refs: Vec<StructureRef> = Vec::new();
        mark_set_leaves(tree, edit_id, ctx.consumed, |key, val, text| {
            let q = strip_quotes(val);
            match key {
                "interface" if !q.is_empty() => {
                    iface.set_bundle_id(q.to_string());
                    push_ref!(
                        &mut refs,
                        Interface,
                        q,
                        format!("vpn ipsec phase1 {name} interface"),
                        text
                    );
                    true
                }
                "remote-gw" => parse_into(&mut tunnel.destination_ip, val),
                "local-gw" => q.parse::<IpAddr>().is_ok_and(|ip| {
                    if !ip.is_unspecified() {
                        tunnel.source_ip = Some(ip);
                    }
                    true
                }),
                "proposal" if !q.is_empty() => {
                    tunnel.ipsec_profile = Some(q.to_string());
                    true
                }
                "psksecret" if !q.is_empty() => {
                    tunnel.pre_shared_key = Some(SecretValue::new(q));
                    true
                }
                _ => false,
            }
        });
        tunnel.ipsec_profile.get_or_insert(name);
        iface.tunnel = Some(tunnel);
    }
}

fn lower_vpn_ipsec_phase2(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let (mut phase1_name, mut proposal, mut dst_subnet) = (None, None, None);

        for (_, text) in leaf_children(tree, edit_id) {
            if let Some(p1_clean) = strip_set_quoted(text, "set phase1name ") {
                phase1_name = Some(scope_vdom_name(ctx.vdom, p1_clean));
            } else if let Some(p) = strip_set_quoted(text, "set proposal ") {
                proposal = Some(p.to_string());
            } else if let Some(pfx) = parse_fortios_ipv4(text, "set dst-subnet ") {
                dst_subnet = Some(pfx);
            }
        }

        if let Some(p1) = phase1_name {
            push_ref!(
                &mut Vec::new(),
                Interface,
                &p1,
                format!("vpn ipsec phase2 {raw_name} phase1name"),
                format!("set phase1name \"{p1}\"")
            );
            let iface = ctx
                .model
                .interfaces
                .entry(p1.clone())
                .or_insert_with(|| NeutralInterface::new(&p1));
            let tunnel = iface
                .tunnel
                .get_or_insert_with(|| Box::new(TunnelConfig::default()));
            if tunnel.ipsec_profile.is_none() {
                tunnel.ipsec_profile = proposal.or_else(|| Some(raw_name.to_string()));
            }
            let _ = dst_subnet;
        }
    }
}

fn push_service_portranges(group: &mut ServiceObjectGroup, protocol: IpProtocol, rest: &str) {
    for spec in split_quoted_tokens(rest) {
        if let Some(range) = parse_fortios_port_spec(&spec) {
            group.entries.push(ServiceObjectEntry {
                protocol,
                src_ports: Vec::new(),
                dst_ports: vec![range],
                icmp_type: None,
                icmp_code: None,
            });
        }
    }
}

fn lower_firewall_service_custom(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, raw_name) in edit_blocks(tree, node_id) {
        let name = scope_vdom_name(ctx.vdom, raw_name);
        let mut group = ServiceObjectGroup::new(&name);
        let matched_ids = collect_set_leaves(tree, edit_id, |key, val, _| match key {
            "tcp-portrange" => {
                push_service_portranges(&mut group, IpProtocol::Tcp, val);
                true
            }
            "udp-portrange" => {
                push_service_portranges(&mut group, IpProtocol::Udp, val);
                true
            }
            "protocol" if strip_quotes(val).eq_ignore_ascii_case("TCP/UDP/SCTP") => true,
            "protocol" if strip_quotes(val).eq_ignore_ascii_case("ICMP") => {
                group.entries.push(ServiceObjectEntry {
                    protocol: IpProtocol::Icmp,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    icmp_type: None,
                    icmp_code: None,
                });
                true
            }
            _ => false,
        });

        if !group.entries.is_empty() {
            mark_all(ctx.consumed, &matched_ids);
            ctx.model
                .security_mut()
                .service_object_groups
                .insert(name, std::sync::Arc::new(group));
        }
    }
}

fn parse_fortios_port_spec(spec: &str) -> Option<PortRange> {
    let dst_part = spec.split(':').next()?;
    if let Some((start_s, end_s)) = dst_part.split_once('-') {
        PortRange::new(start_s.parse().ok()?, end_s.parse().ok()?).ok()
    } else {
        let port = dst_part.parse::<u16>().ok()?;
        PortRange::new(port, port).ok()
    }
}

fn lower_system_sdwan(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    let mut zone_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (sub_id, text, _) in child_entries(tree, node_id) {
        match text {
            "set status enable" | "set status disable" => {
                ctx.consumed.mark(sub_id);
            }
            "config zone" => {
                for (edit_id, raw_z) in edit_blocks(tree, sub_id) {
                    zone_members
                        .entry(scope_vdom_name(ctx.vdom, raw_z))
                        .or_default();
                    ctx.consumed.mark(edit_id);
                }
            }
            "config members" => {
                for edit_id in tree.arena[sub_id].children.iter() {
                    let mut iface_name: Option<String> = None;
                    let mut zone_name = scope_vdom_name(ctx.vdom, "virtual-wan-link");
                    let mut matched = Vec::new();
                    for (lid, ltext, _) in child_entries(tree, edit_id) {
                        if let Some(i) = strip_set_quoted(ltext, "set interface ") {
                            iface_name = Some(i.to_string());
                            matched.push(lid);
                        } else if let Some(z) = strip_set_quoted(ltext, "set zone ") {
                            zone_name = scope_vdom_name(ctx.vdom, z);
                            matched.push(lid);
                        } else if strip_set_parsed::<IpAddr>(ltext, "set gateway ").is_some() {
                            matched.push(lid);
                        }
                    }
                    if let Some(iface) = iface_name {
                        zone_members.entry(zone_name).or_default().push(iface);
                        mark_all(ctx.consumed, &matched);
                    }
                }
            }
            "config service" => {
                for (edit_id, _) in any_edit_blocks(tree, sub_id) {
                    for (lid, ltext, _) in child_entries(tree, edit_id) {
                        if ltext.starts_with("set name ")
                            || ltext.starts_with("set mode ")
                            || ltext.starts_with("set priority-members ")
                        {
                            ctx.consumed.mark(lid);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for (zname, ifaces) in zone_members {
        let zone = ctx
            .model
            .security_mut()
            .security_zones
            .entry(zname.clone())
            .or_insert_with(|| SecurityZone::new(&zname));
        zone.interfaces.extend(ifaces);
    }
}

fn lower_router_policy(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    let policy_name = scope_vdom_name(ctx.vdom, "fortios-pbr");
    let mut pbr = PbrPolicy::new(&policy_name);
    for (edit_id, seq_str) in any_edit_blocks(tree, node_id) {
        let mut entry = PbrEntry {
            sequence: Some(seq_str.parse::<u32>().unwrap_or(10)),
            match_acl: None,
            set_next_hop: None,
            set_next_vrf: None,
            drop: false,
        };
        let mut input_dev: Option<String> = None;
        let mut matched = Vec::new();
        for (lid, text, _) in child_entries(tree, edit_id) {
            if let Some(ip) = strip_set_parsed::<IpAddr>(text, "set gateway ")
                && !ip.is_unspecified()
            {
                entry.set_next_hop = Some(ip);
                matched.push(lid);
            } else if let Some(rest) = text.strip_prefix("set action ")
                && strip_quotes(rest).eq_ignore_ascii_case("stop-policy-routing")
            {
                entry.drop = true;
                matched.push(lid);
            } else if let Some(dev) = strip_set_quoted(text, "set input-device ") {
                input_dev = Some(dev.to_string());
                matched.push(lid);
            }
        }
        if entry.set_next_hop.is_some() || entry.drop {
            mark_all(ctx.consumed, &matched);
            pbr.entries.push(entry);
            if let Some(dev) = input_dev
                && let Some(iface) = ctx.model.interfaces.get_mut(&dev)
            {
                iface.security_mut().pbr_policy = Some(policy_name.clone());
            }
        }
    }
    if !pbr.entries.is_empty() {
        ctx.model
            .overlays_mut()
            .pbr_policies
            .insert(policy_name, pbr);
    }
}

fn emit_router_policy(e: &mut FE<'_>, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(overlays) = model.overlays.as_deref() else {
        return Ok(());
    };
    if overlays.pbr_policies.is_empty() {
        return Ok(());
    }
    let s = e.sec("config router policy")?;
    let mut seq_counter = 1u32;
    for (pol_name, pbr) in &overlays.pbr_policies {
        let input_dev = model
            .interfaces
            .values()
            .find(|iface| iface.pbr_policy() == Some(pol_name.as_str()))
            .map(|iface| iface.name.as_str());
        for entry in &pbr.entries {
            let seq = entry.sequence.unwrap_or(seq_counter);
            seq_counter = seq.saturating_add(1);
            let ed = e.ln(s, &format!("edit {seq}"))?;
            e.optq(ed, "input-device", input_dev)?;
            if entry.drop {
                e.ln(ed, "set action stop-policy-routing")?;
            }
            e.opt(ed, "gateway", entry.set_next_hop)?;
        }
    }
    Ok(())
}

fn lower_firewall_central_snat(tree: &Tree, node_id: NodeId, ctx: &mut LowerCtx<'_>) {
    for (edit_id, rule_id) in any_edit_blocks(tree, node_id) {
        let name = scope_vdom_name(ctx.vdom, &format!("central-snat-{rule_id}"));
        let (mut dst_intf, mut pool_name, mut nat_enabled) = (None, None, true);
        let mut matched = Vec::new();

        for (lid, text, _) in child_entries(tree, edit_id) {
            if let Some(rest) = text.strip_prefix("set dstintf ") {
                dst_intf = split_quoted_tokens(rest).into_iter().next();
                matched.push(lid);
            } else if let Some(rest) = text.strip_prefix("set nat-ippool ") {
                pool_name = split_quoted_tokens(rest)
                    .into_iter()
                    .next()
                    .map(|p| scope_vdom_name(ctx.vdom, &p));
                matched.push(lid);
            } else if text == "set nat disable" {
                nat_enabled = false;
                matched.push(lid);
            }
        }

        if nat_enabled && (dst_intf.is_some() || pool_name.is_some()) {
            mark_all(ctx.consumed, &matched);
            let translated_prefix = pool_name
                .as_ref()
                .and_then(|p| ctx.model.nat_pools().and_then(|m| m.get(p)))
                .and_then(|pool| Ipv4Prefix::new(pool.start_ip, pool.prefix_len).ok())
                .map(IpPrefix::V4);
            let mut rule = new_nat_rule(name, NatDirection::Source, NatKind::DynamicPool, ctx.vdom);
            rule.translated_prefix = translated_prefix;
            rule.pool_name = pool_name;
            rule.interface = dst_intf;
            rule.overload = true;
            ctx.model.security_mut().nat_rules.push(rule);
        } else if !nat_enabled {
            mark_all(ctx.consumed, &matched);
        }
    }
}

fn emit_router_prefix_lists(
    e: &mut FE<'_>,
    prefix_lists: &BTreeMap<String, PrefixList>,
) -> Result<(), RenderError> {
    if prefix_lists.is_empty() {
        return Ok(());
    }
    let s = e.sec("config router prefix-list")?;
    for pl in prefix_lists.values() {
        let ed = e.ed(s, &pl.name)?;
        if !pl.entries.is_empty() {
            let rules = e.ln(ed, "config rule")?;
            for (idx, entry) in pl.entries.iter().enumerate() {
                let seq = entry
                    .sequence
                    .unwrap_or_else(|| u32::try_from(idx + 1).unwrap_or(u32::MAX));
                let re = e.edn(rules, seq)?;
                e.set(
                    re,
                    "action",
                    if entry.action == AclAction::Permit {
                        "permit"
                    } else {
                        "deny"
                    },
                )?;
                match entry.prefix {
                    IpPrefix::V4(v4) if v4.addr().is_unspecified() && v4.prefix_len() == 0 => {
                        e.ln(re, "set prefix any")?;
                    }
                    IpPrefix::V4(v4) => e.v4(re, "prefix", v4)?,
                    IpPrefix::V6(v6) => e.set(re, "prefix6", v6)?,
                }
                e.opt(re, "ge", entry.min_prefix_len)?;
                e.opt(re, "le", entry.max_prefix_len)?;
            }
        }
    }
    Ok(())
}

fn emit_router_route_maps(
    e: &mut FE<'_>,
    route_policies: &BTreeMap<String, RoutePolicy>,
) -> Result<(), RenderError> {
    if route_policies.is_empty() {
        return Ok(());
    }
    let s = e.sec("config router route-map")?;
    for rp in route_policies.values() {
        let ed = e.ed(s, &rp.name)?;
        if rp.statements.is_empty() {
            continue;
        }
        let rules = e.ln(ed, "config rule")?;
        for (idx, stmt) in rp.statements.iter().enumerate() {
            let seq = stmt
                .sequence
                .unwrap_or_else(|| u32::try_from((idx + 1) * 10).unwrap_or(u32::MAX));
            let re = e.edn(rules, seq)?;
            e.set(
                re,
                "action",
                if stmt.action == RoutePolicyAction::Permit {
                    "permit"
                } else {
                    "deny"
                },
            )?;
            for (key, items) in [
                ("match-ip-address", &stmt.match_prefix_lists),
                ("match-community", &stmt.match_communities),
                ("match-as-path", &stmt.match_as_path_lists),
                ("match-interface", &stmt.match_interfaces),
            ] {
                for item in items {
                    e.setq(re, key, item)?;
                }
            }
            e.opt(re, "set-local-preference", stmt.set_local_preference)?;
            e.opt(re, "set-metric", stmt.set_metric)?;
            e.opt(re, "set-ip-nexthop", stmt.set_next_hop)?;
            if !stmt.set_as_path_prepend.is_empty() {
                let as_str = stmt
                    .set_as_path_prepend
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(" ");
                e.setq(re, "set-aspath", &as_str)?;
            }
            if !stmt.set_communities.is_empty() {
                e.qlist(
                    re,
                    "set-community",
                    stmt.set_communities.iter().map(String::as_str),
                )?;
            } else if !stmt.add_communities.is_empty() {
                e.qlist(
                    re,
                    "set-community",
                    stmt.add_communities.iter().map(String::as_str),
                )?;
                e.ln(re, "set set-community-additive enable")?;
            }
            e.opt(
                re,
                "set-origin",
                stmt.set_origin.map(|o| match o {
                    BgpOrigin::Igp => "igp",
                    BgpOrigin::Egp => "egp",
                    BgpOrigin::Incomplete => "incomplete",
                }),
            )?;
            e.opt(re, "set-tag", stmt.set_tag)?;
        }
    }
    Ok(())
}

fn emit_vpn_ipsec_phase1(
    e: &mut FE<'_>,
    interfaces: &BTreeMap<String, NeutralInterface>,
) -> Result<(), RenderError> {
    let ipsec_tunnels: Vec<_> = interfaces
        .values()
        .filter(|iface| {
            iface.tunnel.as_ref().is_some_and(|t| {
                t.destination_ip.is_some()
                    || t.source_ip.is_some()
                    || t.ipsec_profile.is_some()
                    || t.pre_shared_key.is_some()
            })
        })
        .collect();
    if ipsec_tunnels.is_empty() {
        return Ok(());
    }
    let s = e.sec("config vpn ipsec phase1-interface")?;
    for iface in ipsec_tunnels {
        let Some(t) = &iface.tunnel else { continue };
        let ed = e.ed(s, &iface.name)?;
        e.optq(ed, "interface", iface.bundle_id())?;
        e.opt(ed, "remote-gw", t.destination_ip)?;
        e.opt(ed, "local-gw", t.source_ip)?;
        e.opt(ed, "proposal", t.ipsec_profile.as_deref())?;
        e.opt(
            ed,
            "psksecret",
            t.pre_shared_key.as_ref().map(SecretValue::reveal),
        )?;
    }
    Ok(())
}

fn format_port_range(p: PortRange) -> String {
    if p.start() == p.end() {
        p.start().to_string()
    } else {
        format!("{}-{}", p.start(), p.end())
    }
}

fn emit_firewall_service_custom(
    e: &mut FE<'_>,
    services: &hier_config_ir::catalog::CatalogMap<ServiceObjectGroup>,
) -> Result<(), RenderError> {
    if services.is_empty() {
        return Ok(());
    }
    let s = e.sec("config firewall service custom")?;
    for svc in services.values() {
        let ed = e.ed(s, &svc.name)?;
        let (mut tcp, mut udp, mut icmp) = (Vec::new(), Vec::new(), false);
        for entry in &svc.entries {
            match entry.protocol {
                IpProtocol::Tcp => {
                    tcp.extend(entry.dst_ports.iter().copied().map(format_port_range));
                }
                IpProtocol::Udp => {
                    udp.extend(entry.dst_ports.iter().copied().map(format_port_range));
                }
                IpProtocol::Icmp => icmp = true,
                _ => {}
            }
        }
        if icmp {
            e.ln(ed, "set protocol ICMP")?;
        }
        if !tcp.is_empty() {
            e.set(ed, "tcp-portrange", tcp.join(" "))?;
        }
        if !udp.is_empty() {
            e.set(ed, "udp-portrange", udp.join(" "))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

fn parse_fortios_ipv4(text: &str, prefix_kw: &str) -> Option<Ipv4Prefix> {
    parse_fortios_ipv4_val(text.strip_prefix(prefix_kw)?)
}

fn parse_fortios_ipv4_val(rest: &str) -> Option<Ipv4Prefix> {
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    match tokens.as_slice() {
        [cidr] => cidr.parse::<Ipv4Prefix>().ok(),
        [ip_s, mask_s] => {
            let ip = ip_s.parse::<Ipv4Addr>().ok()?;
            let mask = mask_s.parse::<Ipv4Addr>().ok()?;
            Ipv4Prefix::new(ip, mask_to_prefix_len(mask)?).ok()
        }
        _ => None,
    }
}

const fn mask_to_prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = mask.to_bits();
    let ones = bits.leading_ones();
    let zeros = bits.trailing_zeros();
    if ones + zeros == 32 {
        #[allow(clippy::cast_possible_truncation)]
        Some(ones as u8)
    } else {
        None
    }
}

fn split_quoted_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;

    for ch in input.trim().chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                if !in_quotes && !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

fn format_quoted_list<'a, I>(items: I) -> String
where
    I: IntoIterator<Item = &'a str>,
{
    items
        .into_iter()
        .map(|item| format!("\"{item}\""))
        .collect::<Vec<_>>()
        .join(" ")
}

fn ipv4_range_to_prefixes(start: Ipv4Addr, end: Ipv4Addr) -> Vec<Ipv4Prefix> {
    let mut s = start.to_bits();
    let e = end.to_bits();
    let mut out = Vec::new();
    if s > e {
        return out;
    }
    loop {
        let max_align = if s == 0 { 32 } else { s.trailing_zeros() };
        let remaining = u64::from(e) - u64::from(s) + 1;
        let max_rem = remaining.ilog2();
        let host_bits = max_align.min(max_rem);
        #[allow(clippy::cast_possible_truncation)]
        let prefix_len = (32 - host_bits) as u8;
        if let Ok(pfx) = Ipv4Prefix::new(Ipv4Addr::from_bits(s), prefix_len) {
            out.push(pfx);
        }
        let block = 1u64 << host_bits;
        if u64::from(s) + block > u64::from(e) {
            break;
        }
        #[allow(clippy::cast_possible_truncation)]
        {
            s = (u64::from(s) + block) as u32;
        }
    }
    out
}
