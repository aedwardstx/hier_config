//! Bidirectional Cisco IOS / IOS-XE [`PlatformCodec`] implementation.
//!
//! Covers tree canonicalization (interface name expansion, ACL port alias
//! normalization, VRF/ACL header unification), lowering to [`NeutralConfig`]
//! with [`ConsumedNodes`] tracking, and canonical Cisco IOS [`Tree`] emission.

use super::ios_family::{
    self, IosDialect, format_vlan_ranges as format_vlan_list, mask_to_prefix_len, parse_vlan_list,
    wildcard_to_prefix_len,
};
use crate::evpn_topo_codecs::{
    emit_fhrp_lines, emit_tunnel_lines, emit_vlan_rewrite_line, lower_fhrp_line, lower_tunnel_line,
    lower_vlan_rewrite_line,
};
use crate::nac_codecs::{
    emit_ios_nac_global, emit_ios_nac_interface_lines, lower_ios_nac_global_line,
    lower_ios_nac_interface_line,
};
use crate::policy_fwd::{
    emit_policy_fwd, lower_policy_fwd_top_node, parse_acl_network_object_group,
    parse_acl_service_object_group,
};
use crate::stp_codecs::{
    emit_stp_global, emit_stp_interface_lines, lower_stp_global_line, lower_stp_interface_line,
};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, LoweringMode, PlatformCodec, RenderError};
use hier_config_ir::eigrp_rip::{EigrpRedistributeEntry, EigrpSeedMetric};
use hier_config_ir::firewall::CbacInspectGroup;
use hier_config_ir::isis::{
    IsisAddressFamily, IsisL2ToL1LeakPolicy, IsisLevel, IsisMetricStyle, IsisProcess,
    IsisRedistributeProtocol, IsisRedistributeRule, IsisSummaryAddress,
};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{BgpProcess, OspfProcess, parse_ospf_area};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVrf, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind,
};
use hier_config_ir::secret::SecretValue;
use hier_config_ir::stp::StpConfig;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

mod emit;
mod interfaces;
mod routing;
mod security;

use emit::{
    emit_bgp_processes, emit_interfaces, emit_ios_cbac_groups, emit_ios_eigrp_extras,
    emit_ios_static_arp, emit_ipv4_acls, emit_ipv6_acls, emit_isis_processes, emit_secrets,
    emit_static_routes,
};
use interfaces::{
    canonicalize_interface_stanza, canonicalize_vlan_stanza, canonicalize_vrf_stanza,
    collect_ios_interface_templates, consume_applied_ios_templates, lower_interface,
    lower_ios_qos_class_maps, lower_ios_static_arp, lower_vlan, lower_vrf,
};
use routing::{
    canonicalize_bgp_stanza, canonicalize_isis_stanza, canonicalize_ospf_stanza,
    format_ios_isis_leak, format_ios_isis_redist_rule, format_static_route,
    format_static_route_with_name, lower_bgp_process, lower_ios_eigrp_extras,
    lower_ipv4_static_route, lower_ipv6_static_route, lower_isis_process, lower_ospf_process,
    parse_static_route,
};
use security::{
    canonicalize_ipv4_acl_stanza, canonicalize_ipv6_acl_stanza, canonicalize_numbered_acls,
    collect_acl_remarks, format_ipv6_acl_line, lower_ios_cbac_inspection,
    lower_ios_crypto_keyring_and_isakmp, lower_ios_policy_list, lower_ipv4_acl, lower_ipv6_acl,
    lower_secret, mark_ios_cbac_skipped,
};

pub(crate) use interfaces::{emit_ios_urpf_line, lower_ios_urpf_line};
pub(crate) use security::{format_ipv4_acl_line, parse_ipv4_acl_line};

/// Bidirectional [`PlatformCodec`] for Cisco IOS / IOS-XE (`Platform::CiscoIos`).
#[derive(Debug, Clone, Copy, Default)]
pub struct CiscoIosCodec;

/// Shared static [`CiscoIosCodec`] instance registered for [`Platform::CiscoIos`].
pub static CISCO_IOS_CODEC: CiscoIosCodec = CiscoIosCodec;

const ACL_SEQ_STEP: u32 = 10;

use crate::canonicalize::canonicalize_interface_name_cow;
pub use crate::canonicalize::{canonicalize_interface_name, canonicalize_l4_port};

impl PlatformCodec for CiscoIosCodec {
    fn platform(&self) -> Platform {
        Platform::CiscoIos
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        self.canonicalize_owned_tree(tree.clone())
    }

    fn canonicalize_owned_tree(&self, mut tree: Tree) -> Result<Tree, LowerError> {
        let has_numbered_acl = tree.arena[tree.root]
            .children
            .iter()
            .any(|id| tree.arena[id].text.starts_with("access-list "));
        if has_numbered_acl {
            canonicalize_numbered_acls(&mut tree)?;
        }

        let top_ids: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();
        for id in top_ids {
            canonicalize_top_node(&mut tree, id)?;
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

    #[allow(clippy::too_many_lines)]
    fn lower_with_mode(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
        mode: LoweringMode,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let section_index =
            crate::codec_util::TreeSectionIndex::build(canonical_tree, canonicalize_interface_name);
        let mut pending_ospf_costs: Vec<(String, u32, NodeId)> = Vec::new();
        let mut pending_ospf_areas: Vec<(String, String, u32, NodeId)> = Vec::new();
        let iface_templates =
            collect_ios_interface_templates(canonical_tree, &section_index.templates);
        let mut applied_templates: BTreeSet<String> = BTreeSet::new();
        let mut saw_primary_config = false;
        let forwarding_only = mode == LoweringMode::ForwardingOnly;
        let mut scratch_ext: Option<Box<hier_config_ir::VendorExtension>> = None;
        let active_ext = if forwarding_only {
            &mut scratch_ext
        } else {
            vendor_ext
        };

        for top_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let text = canonical_tree.arena[top_id].text.trim();
            if is_ios_sso_standby_separator(text, saw_primary_config) {
                break;
            }
            if text.starts_with("hostname ")
                || text.starts_with("interface ")
                || text.starts_with("vrf definition ")
                || text.starts_with("router ")
            {
                saw_primary_config = true;
            }
            lower_top_node(
                canonical_tree,
                top_id,
                &iface_templates,
                &mut applied_templates,
                &mut model,
                active_ext,
                consumed,
                &mut pending_ospf_costs,
                &mut pending_ospf_areas,
            );
        }
        consume_applied_ios_templates(
            canonical_tree,
            &iface_templates,
            &applied_templates,
            consumed,
        );

        ios_family::attach_pending_iface_ospf(
            &mut model,
            consumed,
            pending_ospf_costs,
            pending_ospf_areas
                .into_iter()
                .map(|(i, p, a, n)| (i, Some(p), a, n))
                .collect(),
        );
        crate::ospf_vrf_codecs::lower_ios_eos_ospf_interface_network_types_indexed(
            canonical_tree,
            &section_index,
            &mut model,
            consumed,
        );
        crate::ospf_vrf_codecs::lower_ios_eos_bfd_templates_and_interfaces_indexed(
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
            canonicalize_interface_name,
        );
        lower_ios_eigrp_extras(
            canonical_tree,
            &section_index.router_eigrp,
            &mut model,
            consumed,
        );
        crate::ipv6_routing_codecs::lower_ospfv3_processes_and_interfaces_indexed(
            canonical_tree,
            &section_index,
            &mut model,
            consumed,
            canonicalize_interface_name,
        );
        crate::policy_fwd::synthesize_pbr_policies_indexed(
            canonical_tree,
            &section_index,
            &mut model,
            consumed,
            canonicalize_interface_name,
        );
        ios_family::prune_pure_pbr_route_policies(&mut model);
        crate::firewall_codecs::lower_ios_zbfw_indexed(
            canonical_tree,
            &section_index,
            &mut model,
            consumed,
        );
        if forwarding_only {
            mark_ios_cbac_skipped(&section_index.ip_inspect, consumed);
        } else {
            lower_ios_cbac_inspection(
                canonical_tree,
                &section_index.ip_inspect,
                &mut model,
                active_ext,
                consumed,
            );
        }
        lower_ios_static_arp(canonical_tree, &section_index.arp, &mut model, consumed);
        lower_ios_crypto_keyring_and_isakmp(
            canonical_tree,
            &section_index.crypto,
            &mut model,
            consumed,
        );
        lower_ios_qos_class_maps(
            canonical_tree,
            &section_index.class_maps,
            &mut model,
            consumed,
        );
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
        let mut tree =
            Tree::new((*hier_config_core::Driver::cached_for_platform(Platform::CiscoIos)).clone());

        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), true, true)?;
        }

        emit_secrets(&mut tree, model)?;
        ios_family::emit_vrfs(&mut tree, model, IosDialect::CiscoIos)?;
        ios_family::emit_vlans(&mut tree, model, IosDialect::CiscoIos)?;
        emit_stp_global(&mut tree, model, false)?;
        if model.stp().is_some_and(|s| s.extend_system_id) {
            tree.add_child(tree.root, "spanning-tree extend system-id", true, true)?;
        }
        emit_ios_nac_global(&mut tree, model)?;
        emit_ipv4_acls(&mut tree, model, vendor_ext)?;
        emit_ipv6_acls(&mut tree, model, vendor_ext)?;
        ios_family::emit_prefix_lists(&mut tree, &model.policy.prefix_lists, IosDialect::CiscoIos)?;
        ios_family::emit_community_lists(
            &mut tree,
            &model.policy.community_lists,
            IosDialect::CiscoIos,
        )?;
        ios_family::emit_as_path_lists(&mut tree, &model.policy.as_path_lists, true)?;
        ios_family::emit_route_policies(
            &mut tree,
            &model.policy.route_policies,
            &model.policy.community_lists,
            IosDialect::CiscoIos,
            None,
        )?;
        crate::ospf_vrf_codecs::emit_ios_eos_bfd_templates(&mut tree, model, true)?;
        emit_interfaces(&mut tree, model, vendor_ext)?;
        ios_family::emit_ospf_processes(&mut tree, model, IosDialect::CiscoIos)?;
        crate::ipv6_routing_codecs::emit_ios_eos_ospfv3_processes(&mut tree, model, true)?;
        emit_isis_processes(&mut tree, model)?;
        crate::eigrp_rip_codecs::emit_eigrp_and_rip_processes(&mut tree, model, true)?;
        emit_ios_eigrp_extras(&mut tree, model)?;
        emit_bgp_processes(&mut tree, model)?;
        ios_family::emit_track_objects(
            &mut tree,
            &model.routing.track_objects,
            IosDialect::CiscoIos,
        )?;
        emit_static_routes(&mut tree, model, vendor_ext)?;
        emit_ios_static_arp(&mut tree, model)?;
        emit_policy_fwd(&mut tree, model)?;
        emit_ios_cbac_groups(&mut tree, vendor_ext)?;
        ios_family::emit_qos_class_maps(&mut tree, model, IosDialect::CiscoIos)?;
        crate::qos_codecs::emit_qos_policy_maps(&mut tree, model, true, false)?;
        crate::firewall_codecs::emit_ios_zbfw(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

fn canonicalize_top_node(cloned: &mut Tree, id: NodeId) -> Result<(), LowerError> {
    let text = cloned.arena[id].text.as_ref();
    if let Some(rest) = text.strip_prefix("hostname ") {
        let trimmed = rest.trim();
        if trimmed.len() != rest.len() {
            let canonical = format!("hostname {trimmed}");
            cloned.set_text(id, &canonical);
        }
    } else if let Some(rest) = text.strip_prefix("interface ") {
        let canon_if = canonicalize_interface_name_cow(rest);
        if matches!(canon_if, Cow::Owned(_)) || canon_if.len() != rest.len() {
            let canonical = format!("interface {canon_if}");
            if cloned.arena[id].text.as_ref() != canonical {
                cloned.set_text(id, &canonical);
            }
        }
        canonicalize_interface_stanza(cloned, id);
    } else if let Some(rest) = text.strip_prefix("ip vrf ") {
        let name = rest.trim();
        if !name.is_empty() && !name.contains(char::is_whitespace) {
            let canonical = format!("vrf definition {name}");
            cloned.set_text(id, &canonical);
            canonicalize_vrf_stanza(cloned, id)?;
        }
    } else if text.starts_with("vrf definition ") {
        canonicalize_vrf_stanza(cloned, id)?;
    } else if text.starts_with("vlan ") {
        canonicalize_vlan_stanza(cloned, id);
    } else {
        canonicalize_top_acl_and_routing(cloned, id);
    }
    Ok(())
}

fn canonicalize_top_acl_and_routing(cloned: &mut Tree, id: NodeId) {
    let text = cloned.arena[id].text.as_ref();
    if let Some(rest) = text.strip_prefix("ip access-list standard ") {
        let name = rest.trim();
        if !name.is_empty() {
            let canonical = format!("ip access-list extended {name}");
            cloned.set_text(id, &canonical);
            canonicalize_ipv4_acl_stanza(cloned, id, true);
        }
    } else if text.starts_with("ip access-list extended ") {
        canonicalize_ipv4_acl_stanza(cloned, id, false);
    } else if text.starts_with("ipv6 access-list ") {
        canonicalize_ipv6_acl_stanza(cloned, id);
    } else if text.starts_with("ip route ") {
        if let Some((route, route_name)) = parse_static_route(text, false)
            && let Ok(canonical) = format_static_route_with_name(&route, route_name.as_deref())
            && cloned.arena[id].text.as_ref() != canonical
        {
            cloned.set_text(id, &canonical);
        }
    } else if text.starts_with("ipv6 route ") {
        if let Some((route, route_name)) = parse_static_route(text, true)
            && let Ok(canonical) = format_static_route_with_name(&route, route_name.as_deref())
            && cloned.arena[id].text.as_ref() != canonical
        {
            cloned.set_text(id, &canonical);
        }
    } else if text.starts_with("router ospf ") {
        canonicalize_ospf_stanza(cloned, id);
    } else if text == "router isis" || text.starts_with("router isis ") {
        canonicalize_isis_stanza(cloned, id);
    } else if text.starts_with("router bgp ") {
        canonicalize_bgp_stanza(cloned, id);
    }
}

#[allow(clippy::too_many_arguments)]
fn lower_top_node(
    tree: &Tree,
    top_id: NodeId,
    iface_templates: &BTreeMap<String, (NodeId, Vec<String>)>,
    applied_templates: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
    pending_ospf_costs: &mut Vec<(String, u32, NodeId)>,
    pending_ospf_areas: &mut Vec<(String, String, u32, NodeId)>,
) {
    let text = tree.arena[top_id].text.as_ref();
    if let Some(host) = text.strip_prefix("hostname ") {
        let host = host.trim();
        if !host.is_empty() {
            // Keep first active hostname so duplicate/standby SSO headers cannot overwrite (#9385).
            if model.system.hostname.is_none() {
                model.system.hostname = Some(host.to_string());
            }
            consumed.mark(top_id);
        }
    } else if text.trim() == "redundancy" {
        // Redundancy stanzas (`mode sso`, `main-cpu`, `auto-sync`) have no IR fields;
        // keep them in residual so `to_hconfig()` preserves them losslessly (#9385).
    } else if text.starts_with("vrf definition ") || text.starts_with("ip vrf ") {
        lower_vrf(tree, top_id, model, consumed);
    } else if text.starts_with("vlan ") {
        lower_vlan(tree, top_id, model, consumed);
    } else if tree.arena[top_id].is_leaf() && text.trim() == "spanning-tree extend system-id" {
        model
            .switching_mut()
            .stp
            .get_or_insert_with(StpConfig::default)
            .extend_system_id = true;
        consumed.mark(top_id);
    } else if tree.arena[top_id].is_leaf()
        && (lower_stp_global_line(text, model) || lower_ios_nac_global_line(text, model))
    {
        consumed.mark(top_id);
    } else if text.starts_with("interface ") {
        lower_interface(
            tree,
            top_id,
            iface_templates,
            applied_templates,
            model,
            vendor_ext,
            consumed,
            pending_ospf_costs,
            pending_ospf_areas,
        );
    } else if text.starts_with("ip access-list ") {
        lower_ipv4_acl(tree, top_id, model, vendor_ext, consumed);
    } else if text.starts_with("ipv6 access-list ") {
        lower_ipv6_acl(tree, top_id, model, vendor_ext, consumed);
    } else if !lower_policy_fwd_top_node(tree, top_id, model, consumed, canonicalize_interface_name)
        && !crate::mpls_codecs::lower_ios_eos_mpls_top_node(tree, top_id, text, model, consumed)
    {
        lower_top_routing_and_secrets(tree, top_id, text, model, vendor_ext, consumed);
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_top_routing_and_secrets(
    tree: &Tree,
    top_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
    consumed: &mut ConsumedNodes,
) {
    if let Some(rest) = text.strip_prefix("ip policy-list ") {
        lower_ios_policy_list(tree, top_id, rest.trim(), model, consumed);
        return;
    }
    if let Some(rm_name) = text
        .strip_prefix("ip local policy route-map ")
        .map(str::trim)
    {
        if !rm_name.is_empty() && !rm_name.contains(char::is_whitespace) {
            consumed.record_reference_line(
                StructureId::new(StructureKind::RoutePolicy, rm_name),
                "ip local policy route-map",
                text,
            );
        }
        return;
    }
    if text.starts_with("ip prefix-list ") || text.starts_with("ipv6 prefix-list ") {
        if ios_family::lower_prefix_list_line(text, model) {
            consumed.mark(top_id);
            if let Some(pl_name) = text
                .strip_prefix("ip prefix-list ")
                .or_else(|| text.strip_prefix("ipv6 prefix-list "))
                .and_then(|r| r.split_whitespace().next())
            {
                consumed.record_definition(
                    StructureId::new(StructureKind::PrefixList, pl_name),
                    top_id,
                );
            }
        } else if !tree.arena[top_id].children.is_empty() {
            let pl_name = text.trim_start_matches("ip prefix-list ").trim();
            if !pl_name.is_empty() && !pl_name.contains(char::is_whitespace) {
                let mut all_ok = true;
                let mut any_ok = false;
                for cid in tree.arena[top_id].children.iter() {
                    let ctext = tree.arena[cid].text.trim();
                    let synthetic = format!("ip prefix-list {pl_name} {ctext}");
                    if ios_family::lower_prefix_list_line(&synthetic, model) {
                        consumed.mark(cid);
                        any_ok = true;
                    } else {
                        all_ok = false;
                    }
                }
                if any_ok {
                    consumed.record_definition(
                        StructureId::new(StructureKind::PrefixList, pl_name),
                        top_id,
                    );
                }
                if all_ok {
                    consumed.mark(top_id);
                }
            }
        }
    } else if ios_family::lower_policy_list_root(
        tree,
        top_id,
        true,
        text,
        IosDialect::CiscoIos,
        model,
        consumed,
    ) {
        // Handled by shared policy-list root lowering.
    } else if text.starts_with("track ") {
        if ios_family::lower_track_line(text, IosDialect::CiscoIos, model) {
            consumed.mark(top_id);
        }
    } else if text.starts_with("router ") {
        lower_top_router_protocol(tree, top_id, text, model, consumed);
    } else if text.starts_with("ip route ") {
        if lower_ipv4_static_route(text, model, vendor_ext) {
            consumed.mark(top_id);
        }
    } else if let Some(rest) = text.strip_prefix("ip default-gateway ") {
        if let Ok(gw) = rest.trim().parse::<Ipv4Addr>()
            && let Ok(prefix) = Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)
        {
            model.routing_mut().static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(prefix),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(gw),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
            consumed.mark(top_id);
        }
    } else if text.starts_with("ipv6 route ") {
        if lower_ipv6_static_route(text, model, vendor_ext) {
            consumed.mark(top_id);
        }
    } else if lower_secret(text, model) {
        consumed.mark(top_id);
    }
}

fn lower_top_router_protocol(
    tree: &Tree,
    top_id: NodeId,
    text: &str,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    if text.starts_with("router ospf ") {
        lower_ospf_process(tree, top_id, model, consumed);
    } else if text == "router isis" || text.starts_with("router isis ") {
        lower_isis_process(tree, top_id, model, consumed);
    } else if text.starts_with("router bgp ") {
        lower_bgp_process(tree, top_id, model, consumed);
    }
}

/// Detects duplicate/standby IOS-XE SSO / WLC config section headers so standby
/// dumps do not overwrite primary hostname or interfaces (#9385).
fn is_ios_sso_standby_separator(line: &str, saw_primary_config: bool) -> bool {
    if !saw_primary_config {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    lower.starts_with("standby configuration")
        || lower.starts_with("current configuration")
        || lower.starts_with("building configuration")
        || lower.starts_with("--- standby")
}
