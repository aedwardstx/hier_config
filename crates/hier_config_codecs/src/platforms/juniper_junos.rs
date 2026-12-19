//! Bidirectional vendor-neutral codec for set-style Juniper Junos (`Platform::JuniperJunos`).

use crate::evpn_topo_codecs::{emit_junos_unit_evpn_topo, lower_junos_unit_evpn_topo};
use crate::platforms::arista_eos::canonicalize_port_token_cow;
use crate::stp_codecs::{emit_junos_stp, lower_junos_stp_tokens};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::bfd::{BfdTimers, InterfaceBfdConfig};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::evpn::{FhrpProtocol, FirstHopRedundancyGroup, VlanRewrite, VxlanVniConfig};
use hier_config_ir::firewall::{ApplicationGroup, FilterInterfaceMatch, ZonePolicyRule};
use hier_config_ir::ipv6_routing::{Ospfv3AddressFamily, Ospfv3InterfaceConfig, Ospfv3Process};
use hier_config_ir::isis::{
    IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisNetworkType, IsisProcess,
};
use hier_config_ir::nfv_sdwan::TransparentBridgeChain;
use hier_config_ir::policy_fwd::{
    NatDirection, NatKind, NatPool, NatRule, ServiceObjectEntry, ServiceObjectGroup,
};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, format_junos_dscp_value,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    AsPathAccessList, AsPathAccessListEntry, BgpAggregate, BgpAggregator, BgpDynamicPeerRange,
    BgpNeighbor, BgpOrigin, BgpProcess, CommunityList, CommunityListEntry, MetricOp, OspfArea,
    OspfProcess, RouteExistenceCondition, expand_community_list_literals, format_ospf_area_dotted,
    parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, FabricRedundancyMode, IpAccessList, Ipv6AccessList,
    Ipv6AclLine, NeutralConfig, NeutralInterface, NeutralVlan, NeutralVrf, PrefixList,
    PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, StaticRoute,
    StaticRouteNextHop, StructureId, StructureKind, StructureRef, SwitchportMode, UrpfMode,
};
use hier_config_ir::secret::SecretValue;
use hier_config_ir::stp::{StpConfig, StpInterfaceConfig, StpMode};
use hier_config_ir::vendor_ext::VendorExtension;
use hier_config_ir::vrf_leak::{OspfAreaRange, VrfLeakConfig};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

/// Bidirectional [`PlatformCodec`] implementation for set-style Juniper Junos configurations.
#[derive(Debug, Clone, Copy, Default)]
pub struct JuniperJunosCodec;

/// Shared static [`JuniperJunosCodec`] instance registered in [`crate::codec_for_platform`].
pub static JUNIPER_JUNOS_CODEC: JuniperJunosCodec = JuniperJunosCodec;

impl PlatformCodec for JuniperJunosCodec {
    fn platform(&self) -> Platform {
        Platform::JuniperJunos
    }

    crate::impl_management_and_vendor_ext_hooks!();

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        self.canonicalize_owned_tree(tree.clone())
    }

    fn canonicalize_owned_tree(&self, mut tree: Tree) -> Result<Tree, LowerError> {
        let root_children: Vec<NodeId> = tree.arena[tree.root].children.iter().collect();

        for child_id in root_children {
            let action = {
                let raw = tree.arena[child_id].text.as_ref();
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.starts_with('!')
                    || trimmed.starts_with('#')
                    || trimmed.starts_with("set !")
                    || trimmed.starts_with("set #")
                {
                    JunosCanonAction::Delete
                } else {
                    let canonical = canonicalize_junos_set_line_cow(trimmed);
                    if raw == canonical.as_ref() {
                        JunosCanonAction::Keep
                    } else {
                        JunosCanonAction::Replace(canonical.into_owned())
                    }
                }
            };
            match action {
                JunosCanonAction::Delete => tree.delete_child(child_id),
                JunosCanonAction::Replace(owned) => tree.set_text(child_id, &owned),
                JunosCanonAction::Keep => {}
            }
        }

        Ok(tree)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let mut state = JunosLowerState::default();
        let deactivated_prefixes = collect_deactivated_prefixes(canonical_tree);

        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let Some(node) = canonical_tree.get(child_id) else {
                continue;
            };
            if !node.is_leaf() {
                continue;
            }
            let text = node.text.trim();
            let owned_tokens = tokenize_junos_line_fast(text);
            if owned_tokens.first().map(String::as_str) != Some("set") {
                continue;
            }
            let set_body = &owned_tokens[1..];
            if set_body.iter().any(|t| t == "inactive:")
                || is_deactivated_path(set_body, &deactivated_prefixes)
            {
                continue;
            }
            state.active_set_paths.push(set_body.to_vec());
            let qrefs: Vec<&str> = set_body.iter().map(String::as_str).collect();
            if lower_set_tokens(
                &qrefs, text, child_id, &mut model, vendor_ext, &mut state, consumed,
            ) {
                consumed.mark(child_id);
            }
        }

        finalize_junos_state(state, &mut model, consumed);
        model.structure_references_mut().sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });
        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::JuniperJunos);

        if let Some(hostname) = &model.system.hostname {
            tree.add_child(
                tree.root,
                &format!("set system host-name {hostname}"),
                false,
                false,
            )?;
        }
        if let Some(mode) = vendor_ext.and_then(|e| e.data().fabric_redundancy_mode) {
            let mode_str = match mode {
                FabricRedundancyMode::Redundant => "redundant",
                FabricRedundancyMode::IncreasedBandwidth => "increased-bandwidth",
            };
            tree.add_child(
                tree.root,
                &format!("set chassis fabric redundancy-mode {mode_str}"),
                false,
                false,
            )?;
        }

        emit_interfaces(&mut tree, &model.interfaces, vendor_ext)?;
        if let Some(vlans) = model.vlans() {
            emit_vlans(&mut tree, vlans)?;
        }
        emit_routing_options_globals(&mut tree, model, vendor_ext)?;
        emit_global_static_routes(&mut tree, &model.routing.static_routes)?;
        emit_routing_instances(&mut tree, model)?;
        emit_junos_evpn_vnis(&mut tree, model)?;
        emit_policy_options(&mut tree, model)?;
        emit_protocols_ospf(&mut tree, &model.routing.ospf_processes, model)?;
        crate::ipv6_routing_codecs::emit_junos_ospf3(&mut tree, model)?;
        emit_protocols_isis(&mut tree, model)?;
        emit_protocols_bgp(&mut tree, &model.routing.bgp_processes)?;
        emit_junos_stp(&mut tree, model)?;
        if let Some(acls) = model.ipv4_acls() {
            emit_ipv4_filters(&mut tree, acls)?;
        }
        if let Some(acls) = model.ipv6_acls() {
            emit_ipv6_filters(&mut tree, acls)?;
        }
        crate::firewall_codecs::emit_junos_srx_firewall(&mut tree, model)?;
        emit_junos_srx_address_exclusions(&mut tree, model)?;
        emit_junos_srx_nat(&mut tree, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, &mut tree)?;

        Ok(tree)
    }
}

#[derive(Default)]
struct JunosLowerState {
    /// Static routes keyed by `(vrf, prefix)` preserving insertion order.
    route_order: Vec<(String, IpPrefix)>,
    routes: BTreeMap<(String, IpPrefix), RouteAccumulator>,
    /// Named VLAN references on interfaces (`interface_name`, `vlan_token`, `node_id`, `line_text`).
    pending_iface_vlans: Vec<(String, String, NodeId, String)>,
    /// Named or deferred `native-vlan-id` references (`interface_name`, `vlan_token`, `node_id`, `line_text`).
    pending_native_vlans: Vec<(String, String, NodeId, String)>,
    /// Junos `interfaces interface-range <name> ...` definitions expanded onto members in finalize.
    interface_ranges: BTreeMap<String, JunosInterfaceRange>,
    /// Ordered IPv4 firewall filter builders.
    v4_filters: BTreeMap<String, FilterBuilder<Ipv4Prefix>>,
    /// Ordered IPv6 firewall filter builders.
    v6_filters: BTreeMap<String, FilterBuilder<Ipv6Prefix>>,
    /// Global router-id (`set routing-options router-id <ip>`).
    router_id: Option<(Ipv4Addr, NodeId)>,
    /// Global autonomous-system (`set routing-options autonomous-system <asn>`).
    autonomous_system: Option<(u32, NodeId)>,
    /// Global AS-path loop allowance (`set routing-options autonomous-system [asn] loops <N>`, LV#44).
    as_loops: Option<(u8, NodeId)>,
    /// Global BGP AS-path loop allowance (`set protocols bgp [family inet unicast] loops <N>`, LV#44).
    bgp_loops: Option<u8>,
    /// Policy-options route-existence condition builders (`#6765`).
    conditions: BTreeMap<String, JunosConditionBuilder>,
    /// Global confederation ID (`set routing-options confederation <id>`).
    confederation_id: Option<(u32, NodeId)>,
    /// Global confederation member ASNs (`set routing-options confederation members <asn>`).
    confederation_peers: Vec<(u32, NodeId)>,
    /// Global resolution RIB import policy (`set routing-options resolution rib inet.0 import <policy>`).
    resolution_import_policy: Option<(String, NodeId)>,
    /// Policy-statement builders keyed by policy name.
    policies: BTreeMap<String, PolicyBuilder>,
    /// OSPF process builder for default VRF.
    ospf: Option<OspfProcess>,
    /// OSPF process builders for non-default routing-instances keyed by VRF name.
    vrf_ospf: BTreeMap<String, OspfProcess>,
    /// Interfaces explicitly disabled under `protocols ospf area <id> interface <if> disable` per VRF.
    ospf_disabled_interfaces: BTreeMap<String, BTreeSet<String>>,
    /// IS-IS process builder for default VRF.
    isis: Option<JunosIsisBuilder>,
    /// BGP group builders keyed by group name.
    bgp_groups: BTreeMap<String, JunosBgpGroup>,
    /// Per-VRF BGP group builders (`routing-instances <vrf> protocols bgp ...`).
    vrf_bgp_groups: BTreeMap<String, BTreeMap<String, JunosBgpGroup>>,
    /// Per-VRF router-id (`routing-instances <vrf> routing-options router-id <ip>`).
    vrf_router_id: BTreeMap<String, Ipv4Addr>,
    /// Per-VRF autonomous-system (`routing-instances <vrf> routing-options autonomous-system <asn>`).
    vrf_autonomous_system: BTreeMap<String, u32>,
    /// Dynamic BGP peer ranges (`set protocols bgp group <g> allow <prefix>`).
    bgp_dynamic_ranges: Vec<BgpDynamicPeerRange>,
    /// Whether BGP multipath multiple-as (`multipath_relax`) is enabled.
    bgp_multipath_relax: bool,
    /// Accumulated Junos SRX security zone/policy state.
    firewall: crate::firewall_codecs::JunosFirewallLowerState,
    /// Global SRX address-book entries (`set security address-book global address <name> <prefix>`).
    global_address_book: BTreeMap<String, IpPrefix>,
    /// Ordered Junos SRX global security policies (`set security policies global policy <name> ...`).
    global_policy_order: Vec<String>,
    /// Junos SRX global security policy builders keyed by policy name.
    global_policies: BTreeMap<String, JunosGlobalPolicyBuilder>,
    /// Junos SRX policy address negation flags keyed by `(src_zone, dst_zone, policy_name)`.
    /// Tracks `source-address-excluded` / `destination-address-excluded` (#1237).
    srx_address_exclusions: BTreeMap<(String, String, String), (bool, bool)>,
    /// Accumulated Junos SRX source/destination NAT pools and rule-sets.
    nat: JunosNatLowerState,
    /// Pending VLAN-to-VNI mappings (`vlan_name`, `vni`, `line_text`).
    pending_vlan_vnis: Vec<(String, u32, String)>,
    /// Pending `set vlans <name> interface <iface>` bindings (`vlan_name`, `iface_name`, `line_text`).
    pending_vlan_ifaces: Vec<(String, String, String)>,
    /// Pending `set vlans <name> l3-interface <irb>` bindings (`vlan_name`, `irb_name`, `line_text`).
    pending_vlan_l3_ifaces: Vec<(String, String, String)>,
    /// Global or instance VTEP source interface (`switch-options vtep-source-interface <iface>`).
    vtep_source_interface: Option<String>,
    /// Per-VRF VTEP source interfaces (`routing-instances <vrf> vtep-source-interface <iface>`).
    vrf_vtep_source_interfaces: BTreeMap<String, String>,
    /// Per-VNI EVPN route targets from `protocols evpn vni-options vni <n> vrf-target <rt>` (#5036).
    evpn_vni_rts: BTreeMap<u32, BTreeSet<String>>,
    /// Per-VRF `routing-options static defaults resolve` / `no-resolve` (`LV#45`).
    static_defaults_resolve: BTreeMap<String, bool>,
    /// VRFs with `routing-options auto-export` configured (`LV#117`).
    auto_export_vrfs: BTreeSet<String>,
    /// VLANs with `vxlan encapsulate-inner-vlan` configured (#5036).
    encapsulate_inner_vlan_vlans: BTreeSet<String>,
    /// Active (non-deactivated) `set` token paths collected during `lower()` for `apply-path` (#8577).
    active_set_paths: Vec<Vec<String>>,
    /// `policy-options prefix-list <name> apply-path <pattern>` declarations (#8577).
    prefix_list_apply_paths: Vec<(String, String)>,
    /// `groups <name> <rest...>` definitions for `apply-groups` inheritance (#3437, #6411).
    groups: BTreeMap<String, Vec<Vec<String>>>,
    /// Ordered global `apply-groups` list (#3437, #6411).
    global_apply_groups: Vec<String>,
    /// Scoped interface/unit `apply-groups` lists keyed by canonical interface name (#3437, #6411).
    iface_apply_groups: BTreeMap<String, Vec<String>>,
    /// Deferred `protocols rstp|stp|mstp|vstp interface all ...` settings expanded in finalize (#5986).
    stp_interface_all_attrs: Vec<Vec<String>>,
    /// `routing-options aggregate route <pfx> ...` entries keyed by `(vrf, prefix)` (#1238).
    aggregate_routes: BTreeMap<(String, IpPrefix), JunosAggregateBuilder>,
    /// `protocols connections interface-switch <name> interface <if>` cross-connects (#4850).
    l2_connections: BTreeMap<String, Vec<String>>,
    /// `applications application <name>` builders (#2837).
    applications: BTreeMap<String, JunosApplicationBuilder>,
    /// `applications application-set <name>` builders (#2837).
    application_sets: BTreeMap<String, Vec<String>>,
}

#[derive(Default)]
struct JunosConditionBuilder {
    prefix: Option<IpPrefix>,
    vrf: Option<String>,
    node_ids: Vec<NodeId>,
}

#[derive(Default)]
struct JunosAggregateBuilder {
    discard: bool,
    policy: Option<String>,
    aggregator_asn: Option<u32>,
    aggregator_ip: Option<Ipv4Addr>,
    node_ids: Vec<NodeId>,
}

#[derive(Default)]
struct JunosApplicationBuilder {
    protocol: IpProtocol,
    src_ports: Vec<PortRange>,
    dst_ports: Vec<PortRange>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    terms: BTreeMap<String, ServiceObjectEntry>,
}

#[derive(Clone, Debug)]
struct JunosRouteFilterEntry {
    prefix: IpPrefix,
    min_prefix_len: Option<u8>,
    max_prefix_len: Option<u8>,
    /// Explicit per-line action (`accept`/`reject`), or `None` to inherit term's `then` action.
    inline_action: Option<RoutePolicyAction>,
    /// Tie-breaker: `true` for `exact` (most specific before range matches of same prefix len).
    is_exact: bool,
}

#[derive(Clone, Debug)]
struct JunosPrefixListFilterEntry {
    prefix_list_name: String,
    match_type: String,
    inline_action: Option<RoutePolicyAction>,
}

#[derive(Default)]
struct JunosInterfaceRangeUnit {
    switchport_mode: Option<SwitchportMode>,
    native_vlan: Option<(String, NodeId, String)>,
    vlan_members: Vec<(String, NodeId, String)>,
    filters: Vec<(String, String, String, String)>,
    node_ids: Vec<NodeId>,
}

#[derive(Default)]
struct JunosInterfaceRange {
    members: Vec<String>,
    /// Wildcard or character-class member patterns (`xe-*/0/*`, `ge-0/0/[0-47]`) (#4849).
    member_patterns: Vec<String>,
    phys_native_vlan: Option<(String, NodeId, String)>,
    phys_mtu: Option<u32>,
    phys_disabled: bool,
    phys_description: Option<String>,
    units: BTreeMap<String, JunosInterfaceRangeUnit>,
    node_ids: Vec<NodeId>,
}

#[derive(Default)]
struct JunosGlobalPolicyBuilder {
    src_zones: BTreeSet<String>,
    dst_zones: BTreeSet<String>,
    src_addrs: Vec<String>,
    dst_addrs: Vec<String>,
    applications: BTreeSet<String>,
    action: Option<AclAction>,
    log: bool,
    negate_src_addresses: bool,
    negate_dst_addresses: bool,
}

#[derive(Default)]
struct PolicyBuilder {
    term_order: Vec<String>,
    terms: BTreeMap<String, PolicyTermBuilder>,
}

#[derive(Clone, Debug)]
enum JunosCommunityOp {
    Set(String),
    Add(String),
    Delete(String),
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
struct PolicyTermBuilder {
    action: Option<RoutePolicyAction>,
    match_prefix_lists: Vec<String>,
    match_communities: Vec<String>,
    match_as_path_lists: Vec<String>,
    match_policies: Vec<String>,
    match_conditions: Vec<String>,
    match_instances: Vec<String>,
    match_protocols: Vec<String>,
    route_filters: Vec<JunosRouteFilterEntry>,
    prefix_list_filters: Vec<JunosPrefixListFilterEntry>,
    set_local_preference: Option<u32>,
    set_local_preference_op: Option<MetricOp>,
    set_metric: Option<u32>,
    set_metric_op: Option<MetricOp>,
    set_metric_multiplier: Option<u32>,
    set_metric_offset: Option<i64>,
    set_next_hop: Option<IpAddr>,
    set_next_hop_self: bool,
    set_as_path_prepend: Vec<u32>,
    community_ops: Vec<JunosCommunityOp>,
    set_origin: Option<BgpOrigin>,
    set_tag: Option<u32>,
    match_color: Option<u32>,
    match_color2: Option<u32>,
    set_color: Option<u32>,
    set_color2: Option<u32>,
    set_default_action: Option<RoutePolicyAction>,
    next_term: bool,
    next_policy: bool,
    has_then_mutation: bool,
    has_unrecognized_line: bool,
    call_policy: Option<String>,
    node_ids: Vec<NodeId>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
struct JunosBgpGroup {
    peer_as: Option<u32>,
    local_address: Option<IpAddr>,
    ebgp_multihop: Option<u8>,
    import_policies: Vec<String>,
    export_policies: Vec<String>,
    password: Option<SecretValue>,
    route_reflector_client: bool,
    local_as: Option<u32>,
    loops: Option<u8>,
    remove_private_as: bool,
    advertise_peer_as: bool,
    add_path_send: bool,
    add_path_receive: bool,
    family_inet6_unicast: bool,
    extended_nexthop: bool,
    neighbors: BTreeMap<IpAddr, BgpNeighbor>,
}

#[derive(Default)]
struct RouteAccumulator {
    next_hops: Vec<(StaticRouteNextHop, NodeId, String)>,
    preference: Option<(u8, NodeId)>,
    tag: Option<(u32, NodeId)>,
    /// Parsed `as-path path <asns>` attribute on Junos static routes (#7001).
    as_path: Vec<u32>,
    as_path_nodes: Vec<NodeId>,
    /// Parsed `color <u32>` / `color2 <u32>` attributes on Junos static routes (#10488).
    color: Option<(u32, NodeId)>,
    color2: Option<(u32, NodeId)>,
    /// Explicit per-route `resolve` (`true`) or `no-resolve` (`false`) (`LV#45`).
    explicit_resolve: Option<(bool, NodeId)>,
}

struct FilterBuilder<P> {
    term_order: Vec<String>,
    terms: BTreeMap<String, TermBuilder<P>>,
}

impl<P> Default for FilterBuilder<P> {
    fn default() -> Self {
        Self {
            term_order: Vec::new(),
            terms: BTreeMap::new(),
        }
    }
}

struct TermBuilder<P> {
    action: Option<AclAction>,
    protocol: IpProtocol,
    src_prefix: Option<P>,
    dst_prefix: Option<P>,
    src_ports: Vec<PortRange>,
    dst_ports: Vec<PortRange>,
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    dscp_values: Vec<u8>,
    interface_match: FilterInterfaceMatch,
    log: bool,
    node_ids: Vec<NodeId>,
}

impl<P> Default for TermBuilder<P> {
    fn default() -> Self {
        Self {
            action: None,
            protocol: IpProtocol::Any,
            src_prefix: None,
            dst_prefix: None,
            src_ports: Vec::new(),
            dst_ports: Vec::new(),
            tcp_flags: None,
            icmp_type: None,
            icmp_code: None,
            dscp_values: Vec::new(),
            interface_match: FilterInterfaceMatch::new(),
            log: false,
            node_ids: Vec::new(),
        }
    }
}

enum JunosCanonAction {
    Keep,
    Delete,
    Replace(String),
}

fn canonicalize_junos_set_line_cow(line: &str) -> Cow<'_, str> {
    if let Some(rest) = line.strip_prefix("set deactivate ") {
        return Cow::Owned(format!("deactivate {rest}"));
    }
    if let Some(rest) = line.strip_prefix("set activate ") {
        return Cow::Owned(format!("activate {rest}"));
    }
    if !line.contains('"') {
        let refs: Vec<&str> = line.split_ascii_whitespace().collect();
        if refs.first() != Some(&"set") {
            return Cow::Borrowed(line);
        }

        let is_port_mode = refs.len() >= 8
            && refs[1] == "interfaces"
            && refs[3] == "unit"
            && refs[5] == "family"
            && refs[6] == "ethernet-switching"
            && refs[7] == "port-mode";

        let is_fw_term = refs.len() >= 9
            && refs[1] == "firewall"
            && refs[2] == "family"
            && refs[4] == "filter"
            && refs[6] == "term";
        let is_fw_reject = is_fw_term && refs[8] == "then" && refs.get(9) == Some(&"reject");
        let fw_port_canon = if is_fw_term
            && refs[8] == "from"
            && matches!(refs.get(9), Some(&"source-port" | &"destination-port"))
        {
            refs.get(10).and_then(|port_tok| {
                let c = canonicalize_port_range_token_cow(port_tok);
                (c.as_ref() != *port_tok).then_some(c)
            })
        } else {
            None
        };

        let is_static_reject =
            refs.last() == Some(&"reject") && refs.contains(&"static") && refs.contains(&"route");

        if !is_port_mode
            && !is_fw_reject
            && fw_port_canon.is_none()
            && !is_static_reject
            && !line.contains("  ")
            && !line.contains('\t')
        {
            return Cow::Borrowed(line);
        }

        let mut out = String::with_capacity(line.len() + 8);
        let last_idx = refs.len().saturating_sub(1);
        for (idx, &tok) in refs.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            if idx == 7 && is_port_mode {
                out.push_str("interface-mode");
            } else if idx == 9 && is_fw_reject {
                out.push_str("discard");
            } else if idx == 10
                && let Some(ref port_c) = fw_port_canon
            {
                out.push_str(port_c);
            } else if idx == last_idx && is_static_reject {
                out.push_str("discard");
            } else {
                out.push_str(tok);
            }
        }
        return Cow::Owned(out);
    }

    Cow::Owned(canonicalize_junos_set_line_quoted(line))
}

fn canonicalize_junos_set_line_quoted(line: &str) -> String {
    let mut out = tokenize_junos_line(line);
    if out.first().map(String::as_str) != Some("set") {
        return line.to_string();
    }

    // Normalize legacy `port-mode` -> `interface-mode`
    if out.len() >= 8
        && out[1] == "interfaces"
        && out[3] == "unit"
        && out[5] == "family"
        && out[6] == "ethernet-switching"
        && out[7] == "port-mode"
    {
        out[7] = "interface-mode".to_string();
    }

    // Normalize `then reject` -> `then discard` on firewall filters
    if out.len() >= 9
        && out[1] == "firewall"
        && out[2] == "family"
        && out[4] == "filter"
        && out[6] == "term"
    {
        if out[8] == "then" && out.get(9).map(String::as_str) == Some("reject") {
            out[9] = "discard".to_string();
        } else if out[8] == "from"
            && matches!(
                out.get(9).map(String::as_str),
                Some("source-port" | "destination-port")
            )
            && let Some(port_tok) = out.get(10)
        {
            out[10] = canonicalize_port_range_token_cow(port_tok).into_owned();
        }
    }

    // Normalize `reject` -> `discard` on static routes
    if out.last().map(String::as_str) == Some("reject")
        && out.iter().any(|t| t == "static")
        && out.iter().any(|t| t == "route")
        && let Some(last) = out.last_mut()
    {
        *last = "discard".to_string();
    }

    format_junos_tokens(&out)
}

fn canonicalize_port_range_token_cow(tok: &str) -> Cow<'_, str> {
    if let Some((start, end)) = tok.split_once('-') {
        let cs = canonicalize_port_token_cow(start);
        let ce = canonicalize_port_token_cow(end);
        if cs.as_ref() == start && ce.as_ref() == end {
            Cow::Borrowed(tok)
        } else {
            Cow::Owned(format!("{cs}-{ce}"))
        }
    } else {
        canonicalize_port_token_cow(tok)
    }
}

fn tokenize_junos_line(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote_char: Option<char> = None;
    let mut escaped = false;

    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && quote_char.is_some() {
            escaped = true;
            continue;
        }
        if let Some(q) = quote_char {
            let closes = (q == '"' && ch == '"') || (q == '\u{201C}' && ch == '\u{201D}');
            if closes {
                quote_char = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if (ch == '"' || ch == '\u{201C}') && current.is_empty() {
            quote_char = Some(ch);
        } else if ch == '"' {
            quote_char = Some('"');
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

fn tokenize_junos_line_fast(line: &str) -> Vec<String> {
    if line.contains('"') || line.contains('\u{201C}') || line.contains('\u{201D}') {
        tokenize_junos_line(line)
    } else {
        line.split_ascii_whitespace().map(str::to_string).collect()
    }
}

fn clean_junos_description(parts: &[&str]) -> String {
    let joined = parts.join(" ");
    let trimmed = joined.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\u{201C}')
        .and_then(|s| s.strip_suffix('\u{201D}'))
    {
        return inner.to_string();
    }
    if let Some(inner) = trimmed
        .strip_prefix('\u{2018}')
        .and_then(|s| s.strip_suffix('\u{2019}'))
    {
        return inner.to_string();
    }
    trimmed.to_string()
}

fn format_junos_token(tok: &str) -> String {
    if tok.is_empty()
        || tok
            .chars()
            .any(|c| c.is_whitespace() || c == '|' || c == ';')
    {
        format!("\"{tok}\"")
    } else {
        tok.to_string()
    }
}

fn format_junos_tokens(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|t| format_junos_token(t))
        .collect::<Vec<_>>()
        .join(" ")
}

fn collect_deactivated_prefixes(tree: &Tree) -> Vec<Vec<String>> {
    let mut deactivated: Vec<Vec<String>> = Vec::new();
    for child_id in tree.arena[tree.root].children.iter() {
        let Some(node) = tree.get(child_id) else {
            continue;
        };
        if !node.is_leaf() {
            continue;
        }
        let text = node.text.trim();
        let normalized = text
            .strip_prefix("set deactivate ")
            .map(|r| format!("deactivate {r}"))
            .or_else(|| {
                text.strip_prefix("set activate ")
                    .map(|r| format!("activate {r}"))
            });
        let eff = normalized.as_deref().unwrap_or(text);
        if eff.starts_with("deactivate ") {
            let toks = tokenize_junos_line_fast(eff);
            if toks.len() > 1 {
                deactivated.push(toks[1..].to_vec());
            }
        } else if eff.starts_with("activate ") {
            let toks = tokenize_junos_line_fast(eff);
            if toks.len() > 1 {
                let target = &toks[1..];
                deactivated.retain(|prefix| {
                    !(prefix.len() >= target.len() && prefix[..target.len()] == *target)
                });
            }
        }
    }
    deactivated
}

fn is_deactivated_path(set_body: &[String], deactivated_prefixes: &[Vec<String>]) -> bool {
    deactivated_prefixes
        .iter()
        .any(|prefix| set_body.len() >= prefix.len() && set_body[..prefix.len()] == prefix[..])
}

/// Parses a single `[...]` character class starting at `chars[start] == '['`.
/// Returns `(matched_chars, negated, next_index_after_closing_bracket)`.
fn parse_junos_char_class(chars: &[char], start: usize) -> Option<(Vec<char>, bool, usize)> {
    if chars.get(start) != Some(&'[') {
        return None;
    }
    let mut idx = start + 1;
    let negated = matches!(chars.get(idx), Some('!' | '^'));
    if negated {
        idx += 1;
    }
    let mut allowed = Vec::new();
    while idx < chars.len() {
        let ch = chars[idx];
        if ch == ']' && (!allowed.is_empty() || idx > start + 1) {
            return Some((allowed, negated, idx + 1));
        }
        if ch == ',' {
            idx += 1;
            continue;
        }
        if chars.get(idx + 1) == Some(&'-')
            && let Some(&end_ch) = chars.get(idx + 2)
            && end_ch != ']'
        {
            for c in ch..=end_ch {
                if !allowed.contains(&c) {
                    allowed.push(c);
                }
            }
            idx += 3;
        } else {
            if !allowed.contains(&ch) {
                allowed.push(ch);
            }
            idx += 1;
        }
    }
    None
}

fn junos_wildcard_match_slices(pat: &[char], txt: &[char]) -> bool {
    if pat.is_empty() {
        return txt.is_empty();
    }
    match pat[0] {
        '*' => {
            if junos_wildcard_match_slices(&pat[1..], txt) {
                return true;
            }
            !txt.is_empty() && junos_wildcard_match_slices(pat, &txt[1..])
        }
        '?' => !txt.is_empty() && junos_wildcard_match_slices(&pat[1..], &txt[1..]),
        '[' => {
            if let Some((allowed, negated, next_idx)) = parse_junos_char_class(pat, 0) {
                let Some(&ch) = txt.first() else {
                    return false;
                };
                let in_set = allowed.contains(&ch);
                let matched = if negated { !in_set } else { in_set };
                matched && junos_wildcard_match_slices(&pat[next_idx..], &txt[1..])
            } else {
                txt.first() == Some(&'[') && junos_wildcard_match_slices(&pat[1..], &txt[1..])
            }
        }
        literal => {
            txt.first() == Some(&literal) && junos_wildcard_match_slices(&pat[1..], &txt[1..])
        }
    }
}

/// Matches `candidate` against a Junos wildcard/character-class pattern
/// (e.g. `xe-*/0/*`, `ge-0/0/[0-47]`, `ge-0/0/[0-3,5-7]`, `<*>`).
#[must_use]
pub fn junos_wildcard_matches(pattern: &str, candidate: &str) -> bool {
    let stripped = pattern
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(pattern);
    let pat_chars: Vec<char> = stripped.chars().collect();
    let txt_chars: Vec<char> = candidate.chars().collect();
    junos_wildcard_match_slices(&pat_chars, &txt_chars)
}

/// Expands a bounded Junos character-class interface pattern (e.g. `ge-0/0/[0-47]`)
/// into concrete interface names when it contains `[...]` and no unbounded `*`/`?`.
fn expand_junos_char_class_pattern(pattern: &str) -> Vec<String> {
    if pattern.contains('*') || pattern.contains('?') || !pattern.contains('[') {
        return Vec::new();
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut results = vec![String::new()];
    let mut idx = 0;
    while idx < chars.len() {
        if chars[idx] == '['
            && let Some((allowed, negated, next_idx)) = parse_junos_char_class(&chars, idx)
        {
            if negated || allowed.is_empty() {
                return Vec::new();
            }
            let mut next_results = Vec::new();
            for prefix in &results {
                for &ch in &allowed {
                    if next_results.len() >= 512 {
                        return Vec::new();
                    }
                    let mut s = prefix.clone();
                    s.push(ch);
                    next_results.push(s);
                }
            }
            results = next_results;
            idx = next_idx;
        } else {
            for s in &mut results {
                s.push(chars[idx]);
            }
            idx += 1;
        }
    }
    results
}

/// Default Junos IS-IS BFD multiplier when `bfd-liveness-detection` is enabled (#1607).
pub const JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER: u8 = 3;

/// Default Junos IS-IS interface DIS priority (#1606).
pub const JUNOS_ISIS_DEFAULT_PRIORITY: u8 = 64;

/// Default Junos IS-IS hold time in seconds: 9s for DIS on broadcast, 27s for P2P / non-DIS (#1606).
#[must_use]
pub const fn junos_isis_default_hold_time_secs(is_dis: bool) -> u32 {
    if is_dis { 9 } else { 27 }
}

/// Parses a Junos DSCP token (numeric `0..=63` or standard alias like `ef`, `af11`, `cs6`, `be`) (#7950).
#[must_use]
pub fn parse_junos_dscp(raw: &str) -> Option<u8> {
    if let Ok(num) = raw.parse::<u8>() {
        return (num <= 63).then_some(num);
    }
    match raw.to_ascii_lowercase().as_str() {
        "be" | "default" | "cs0" => Some(0),
        "cs1" => Some(8),
        "af11" => Some(10),
        "af12" => Some(12),
        "af13" => Some(14),
        "cs2" => Some(16),
        "af21" => Some(18),
        "af22" => Some(20),
        "af23" => Some(22),
        "cs3" => Some(24),
        "af31" => Some(26),
        "af32" => Some(28),
        "af33" => Some(30),
        "cs4" => Some(32),
        "af41" => Some(34),
        "af42" => Some(36),
        "af43" => Some(38),
        "cs5" => Some(40),
        "ef" => Some(46),
        "cs6" => Some(48),
        "cs7" => Some(56),
        _ => None,
    }
}

fn is_junos_community_regex_expr(expr: &str) -> bool {
    let has_non_dot_meta = expr.chars().any(|c| {
        matches!(
            c,
            '*' | '?' | '+' | '[' | ']' | '(' | ')' | '^' | '$' | '|' | '_' | '\\'
        )
    });
    if has_non_dot_meta {
        return true;
    }
    if !expr.contains('.') {
        return false;
    }
    // IPv4-admin extended communities such as `target:192.0.2.1:100` or `192.0.2.1:100`
    // contain dots in the IPv4 administrator field and are literal communities, not regexes.
    !expr
        .split(':')
        .filter(|seg| seg.contains('.'))
        .all(|seg| seg.parse::<Ipv4Addr>().is_ok())
}

/// Translates a Junos BGP community member regex/wildcard expression into a Rust regex
/// suitable for both standalone `regex::Regex` matching and [`CommunityList::matches`] (#1792).
///
/// Handles:
/// - Wildcard fields (`65001:*`, `*:100`, `*:*`, `target:65001:*`) -> `[^:\s]+`
/// - Underscore delimiters (`_`) -> `(?:^|\s|$)` (space-free so expanded term splitting stays intact)
/// - Character classes (`[0-9]`, `[1-3]`), alternation (`(100|200)`), and anchors (`^`, `$`)
#[must_use]
pub fn translate_junos_community_regex(expr: &str) -> String {
    // Fast path for pure colon-delimited wildcard expressions without regex syntax
    // (e.g. `65001:*`, `*:100`, `*:*`, `target:65001:*`).
    let has_regex_meta = expr.chars().any(|c| {
        matches!(
            c,
            '?' | '+' | '[' | '(' | '^' | '$' | '|' | '.' | '_' | '\\'
        )
    });
    if !has_regex_meta && expr.contains('*') {
        let translated_fields: Vec<String> = expr
            .split(':')
            .map(|field| {
                if field == "*" {
                    r"[^:\s]+".to_string()
                } else if field.contains('*') {
                    field.replace('*', r"[^:\s]*")
                } else {
                    field.to_string()
                }
            })
            .collect();
        return format!(r"(?:^|\s){}(?:\s|$)", translated_fields.join(":"));
    }

    let chars: Vec<char> = expr.chars().collect();
    let mut out = String::with_capacity(expr.len() + 16);
    let mut in_bracket = false;
    let mut escaped = false;

    for (idx, &ch) in chars.iter().enumerate() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            out.push(ch);
            escaped = true;
            continue;
        }
        if ch == '[' {
            in_bracket = true;
            out.push(ch);
            continue;
        }
        if ch == ']' && in_bracket {
            in_bracket = false;
            out.push(ch);
            continue;
        }
        if !in_bracket && ch == '_' {
            out.push_str(r"(?:^|\s|$)");
            continue;
        }
        if !in_bracket && ch == '*' {
            let prev = idx.checked_sub(1).and_then(|p| chars.get(p).copied());
            let is_standalone_wildcard = matches!(prev, None | Some(':' | '^' | '(' | '|' | '_'));
            if is_standalone_wildcard {
                out.push_str(r"[^:\s]+");
                continue;
            }
        }
        out.push(ch);
    }

    out
}

#[allow(clippy::too_many_lines)]
fn lower_set_tokens(
    tokens: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    state: &mut JunosLowerState,
    consumed: &mut ConsumedNodes,
) -> bool {
    match tokens {
        ["groups", group_name, rest @ ..] if !rest.is_empty() => {
            state
                .groups
                .entry((*group_name).to_string())
                .or_default()
                .push(rest.iter().map(|s| (*s).to_string()).collect());
            // Keep in residual for lossless round-tripping (#3437, #6411).
            false
        }
        ["apply-groups", groups @ ..] if !groups.is_empty() => {
            for &raw in groups {
                let cleaned = raw.trim_matches(|c| c == '[' || c == ']');
                if !cleaned.is_empty() {
                    state.global_apply_groups.push(cleaned.to_string());
                }
            }
            false
        }
        ["system", "host-name", host] => {
            model.system.hostname = Some((*host).to_string());
            true
        }
        ["chassis", "fabric", "redundancy-mode", "redundant"] => {
            vendor_ext
                .get_or_insert_with(|| {
                    Box::new(VendorExtension::for_platform(Platform::JuniperJunos))
                })
                .data_mut()
                .fabric_redundancy_mode = Some(FabricRedundancyMode::Redundant);
            true
        }
        [
            "chassis",
            "fabric",
            "redundancy-mode",
            "increased-bandwidth",
        ] => {
            vendor_ext
                .get_or_insert_with(|| {
                    Box::new(VendorExtension::for_platform(Platform::JuniperJunos))
                })
                .data_mut()
                .fabric_redundancy_mode = Some(FabricRedundancyMode::IncreasedBandwidth);
            true
        }
        ["system", "authentication-order", ..] | ["snmp", "community", ..] => {
            crate::aaa_snmp_codecs::lower_junos_aaa_snmp_tokens(tokens, line_text, model)
        }
        ["interfaces", "interface-range", range_name, rest @ ..] => {
            lower_interface_range_tokens(range_name, rest, line_text, node_id, state)
        }
        ["interfaces", iface, rest @ ..] => {
            lower_interface_tokens(iface, rest, line_text, node_id, model, vendor_ext, state)
        }
        ["vlans", vlan_name, "vlan-id", vid_str] => lower_vlan_tokens(vlan_name, vid_str, model),
        ["vlans", vlan_name, "vxlan", "vni", vni_s] => {
            if let Ok(vni) = vni_s.parse::<u32>() {
                state.pending_vlan_vnis.push((
                    (*vlan_name).to_string(),
                    vni,
                    line_text.to_string(),
                ));
                true
            } else {
                false
            }
        }
        ["vlans", vlan_name, "vxlan", "encapsulate-inner-vlan"] => {
            state
                .encapsulate_inner_vlan_vlans
                .insert((*vlan_name).to_string());
            // Keep in residual for lossless round-tripping (#5036).
            false
        }
        ["vlans", vlan_name, "interface", iface_name] => {
            ensure_interface(model, iface_name);
            state.pending_vlan_ifaces.push((
                (*vlan_name).to_string(),
                (*iface_name).to_string(),
                line_text.to_string(),
            ));
            true
        }
        ["vlans", vlan_name, "l3-interface", irb_name] => {
            ensure_interface(model, irb_name);
            state.pending_vlan_l3_ifaces.push((
                (*vlan_name).to_string(),
                (*irb_name).to_string(),
                line_text.to_string(),
            ));
            true
        }
        ["switch-options", "vtep-source-interface", iface] => {
            state.vtep_source_interface = Some((*iface).to_string());
            true
        }
        ["protocols", "evpn", rest @ ..] => lower_junos_evpn_protocol_tokens(rest, state),
        ["routing-options", "source-packet-routing", rest @ ..]
        | ["protocols", "isis", "source-packet-routing", rest @ ..]
            if rest.first() == Some(&"srv6") =>
        {
            crate::srv6_codecs::lower_junos_srv6_tokens(rest, model)
        }
        ["routing-options", rest @ ..] => {
            lower_junos_rib_groups_defensive(rest, line_text, model, vendor_ext)
                || lower_routing_options_tokens(DEFAULT_VRF, rest, line_text, node_id, model, state)
        }
        ["routing-instances", vrf, rest @ ..] => {
            lower_routing_instance_tokens(vrf, rest, line_text, node_id, model, vendor_ext, state)
        }
        ["policy-options", rest @ ..] => {
            lower_policy_options_tokens(rest, line_text, node_id, model, state, consumed)
        }
        ["protocols", "ospf", rest @ ..] => lower_ospf_tokens(rest, model, state),
        ["protocols", "ospf3", "realm", realm, realm_rest @ ..] => {
            lower_junos_ospf3_realm_tokens(realm, realm_rest, model)
        }
        ["protocols", "ospf3", rest @ ..] => {
            crate::ipv6_routing_codecs::lower_junos_ospf3_tokens(rest, model)
        }
        ["protocols", "isis", rest @ ..] => lower_isis_tokens(rest, state),
        [
            "protocols",
            proto @ ("mpls" | "rsvp" | "ldp" | "source-packet-routing"),
            rest @ ..,
        ] => {
            let mut full = Vec::with_capacity(rest.len() + 1);
            full.push(*proto);
            full.extend_from_slice(rest);
            crate::mpls_codecs::lower_junos_mpls_tokens(&full, model)
        }
        ["protocols", "bgp", rest @ ..] => lower_bgp_tokens(rest, line_text, model, state),
        [
            "protocols",
            proto @ ("stp" | "rstp" | "mstp" | "vstp"),
            "interface",
            "all",
            attr_rest @ ..,
        ] => {
            ensure_junos_stp_mode(proto, model);
            if !attr_rest.is_empty() {
                state
                    .stp_interface_all_attrs
                    .push(attr_rest.iter().map(|s| (*s).to_string()).collect());
            }
            false
        }
        [
            "protocols",
            proto @ ("stp" | "rstp" | "mstp" | "vstp"),
            "interface",
            iface_name,
            ..,
        ] => {
            ensure_junos_stp_mode(proto, model);
            ensure_interface(model, iface_name);
            lower_junos_stp_tokens(tokens, model)
        }
        [
            "protocols",
            "stp" | "rstp" | "mstp" | "vstp" | "layer2-control",
            ..,
        ] => lower_junos_stp_tokens(tokens, model),
        [
            "protocols",
            "connections",
            "interface-switch",
            conn_name,
            "interface",
            iface_name,
        ] => {
            ensure_interface(model, iface_name);
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Interface, *iface_name),
                context: format!("protocols connections interface-switch {conn_name}"),
                line_text: Some(line_text.to_string()),
            });
            state
                .l2_connections
                .entry((*conn_name).to_string())
                .or_default()
                .push((*iface_name).to_string());
            // Keep in residual for lossless round-tripping (#4850).
            false
        }
        ["applications", rest @ ..] => {
            lower_junos_applications_tokens(rest, line_text, model, state)
        }
        [
            "firewall",
            "family",
            family,
            "filter",
            filter_name,
            "term",
            term_name,
            rest @ ..,
        ] => lower_firewall_tokens(family, filter_name, term_name, rest, node_id, state),
        ["security", "nat", rest @ ..] => lower_junos_security_nat_tokens(rest, &mut state.nat),
        ["security", rest @ ..] => lower_junos_security_extended(rest, model, state),
        _ => false,
    }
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

#[allow(clippy::too_many_lines)]
fn lower_interface_tokens(
    phys_name: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    state: &mut JunosLowerState,
) -> bool {
    match rest {
        ["apply-groups", groups @ ..] if !groups.is_empty() => {
            ensure_interface(model, phys_name);
            let entry = state
                .iface_apply_groups
                .entry(phys_name.to_string())
                .or_default();
            for &raw in groups {
                let cleaned = raw.trim_matches(|c| c == '[' || c == ']');
                if !cleaned.is_empty() {
                    entry.push(cleaned.to_string());
                }
            }
            false
        }
        ["description", desc_parts @ ..] if !desc_parts.is_empty() => {
            ensure_interface(model, phys_name).set_description(clean_junos_description(desc_parts));
            true
        }
        ["disable"] => {
            ensure_interface(model, phys_name).enabled = false;
            true
        }
        ["no-traps"] => {
            ensure_interface(model, phys_name)
                .protocols_mut()
                .snmp_trap_link_status = Some(false);
            true
        }
        ["traps"] => {
            ensure_interface(model, phys_name)
                .protocols_mut()
                .snmp_trap_link_status = Some(true);
            true
        }
        ["mtu", mtu_str] => {
            if let Ok(mtu) = mtu_str.parse::<u32>() {
                ensure_interface(model, phys_name).mtu = Some(mtu);
                true
            } else {
                false
            }
        }
        [
            "ether-options" | "gigether-options",
            "802.3ad" | "redundant-parent",
            ae_name,
        ] => {
            ensure_interface(model, phys_name).set_bundle_id((*ae_name).to_string());
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Interface, *ae_name),
                context: format!("interface {phys_name} bundle_id"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["native-vlan-id", vid_str] => {
            if let Ok(vid) = vid_str.parse::<u16>()
                && vid > 0
                && vid <= 4094
            {
                ensure_interface(model, phys_name).l2_mut().native_vlan = Some(vid);
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                    context: format!("interface {phys_name} native_vlan"),
                    line_text: Some(line_text.to_string()),
                });
                true
            } else {
                ensure_interface(model, phys_name);
                state.pending_native_vlans.push((
                    phys_name.to_string(),
                    (*vid_str).to_string(),
                    node_id,
                    line_text.to_string(),
                ));
                false
            }
        }
        ["esi", esi_rest @ ..] => {
            lower_junos_interface_esi(phys_name, esi_rest, model);
            false
        }
        ["aggregated-ether-options", "lacp", ..] => {
            ensure_interface(model, phys_name);
            false
        }
        ["tunnel", ..] => lower_junos_unit_evpn_topo(rest, ensure_interface(model, phys_name)),
        ["unit", unit_str, unit_rest @ ..] => {
            let logical_name = format!("{phys_name}.{unit_str}");
            lower_unit_tokens(
                &logical_name,
                unit_rest,
                line_text,
                node_id,
                model,
                vendor_ext,
                state,
            )
        }
        _ => false,
    }
}

fn lower_unit_tokens(
    logical_name: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    state: &mut JunosLowerState,
) -> bool {
    match rest {
        ["apply-groups", groups @ ..] if !groups.is_empty() => {
            ensure_interface(model, logical_name);
            let entry = state
                .iface_apply_groups
                .entry(logical_name.to_string())
                .or_default();
            for &raw in groups {
                let cleaned = raw.trim_matches(|c| c == '[' || c == ']');
                if !cleaned.is_empty() {
                    entry.push(cleaned.to_string());
                }
            }
            false
        }
        ["description", desc_parts @ ..] if !desc_parts.is_empty() => {
            ensure_interface(model, logical_name)
                .set_description(clean_junos_description(desc_parts));
            true
        }
        ["disable"] => {
            ensure_interface(model, logical_name).enabled = false;
            true
        }
        ["no-traps"] => {
            ensure_interface(model, logical_name)
                .protocols_mut()
                .snmp_trap_link_status = Some(false);
            true
        }
        ["traps"] => {
            ensure_interface(model, logical_name)
                .protocols_mut()
                .snmp_trap_link_status = Some(true);
            true
        }
        ["encapsulation", "vlan-bridge"] => {
            // Preserve `encapsulation vlan-bridge` in residual for lossless round-trip.
            ensure_interface(model, logical_name);
            false
        }
        ["encapsulation", "ethernet" | "frame-relay" | "vlan"] => {
            // Logical tunnel (`lt-*`) or L2 encapsulation (#4850); preserve in residual.
            ensure_interface(model, logical_name);
            false
        }
        ["peer-unit", peer_u] => {
            // `lt-*` logical tunnel peer-unit binding (#4850).
            if let Some((phys, _)) = logical_name.split_once('.') {
                let peer_iface = format!("{phys}.{peer_u}");
                ensure_interface(model, logical_name);
                vendor_ext
                    .get_or_insert_with(|| {
                        Box::new(VendorExtension::for_platform(Platform::JuniperJunos))
                    })
                    .data_mut()
                    .interface_peers
                    .insert(logical_name.to_string(), peer_iface.clone());
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Interface, peer_iface),
                    context: format!("interface {logical_name} peer-unit"),
                    line_text: Some(line_text.to_string()),
                });
            } else {
                ensure_interface(model, logical_name);
            }
            false
        }
        ["vlan-rewrite", "translate", from_s, to_s] => {
            lower_junos_vlan_rewrite_translate(logical_name, from_s, to_s, line_text, model)
        }
        ["vlan-id", vid_str] => {
            if let Ok(vid) = vid_str.parse::<u16>() {
                ensure_interface(model, logical_name).l2_mut().access_vlan = Some(vid);
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                    context: format!("interface {logical_name} access_vlan"),
                    line_text: Some(line_text.to_string()),
                });
                true
            } else {
                false
            }
        }
        ["family", family, family_rest @ ..] => {
            if lower_junos_unit_evpn_topo(rest, ensure_interface(model, logical_name)) {
                return true;
            }
            lower_unit_family_tokens(
                logical_name,
                family,
                family_rest,
                line_text,
                node_id,
                model,
                vendor_ext,
                state,
            )
        }
        _ => lower_junos_unit_evpn_topo(rest, ensure_interface(model, logical_name)),
    }
}

fn lower_junos_interface_esi(phys_name: &str, esi_rest: &[&str], model: &mut NeutralConfig) {
    let iface = ensure_interface(model, phys_name);
    let cfg = iface
        .protocols_mut()
        .evpn_esi
        .get_or_insert_with(hier_config_ir::EvpnEsiConfig::default);
    match esi_rest {
        ["all-active"] => cfg.all_active = Some(true),
        ["single-active"] => cfg.all_active = Some(false),
        [val] if val.contains(':') || *val == "auto-derive" => {
            cfg.esi = Some((*val).to_string());
        }
        ["auto-derive", ..] => {
            cfg.esi = Some("auto-derive".to_string());
        }
        _ => {}
    }
}

fn lower_junos_static_arp(
    logical_name: &str,
    cidr: &str,
    arp_ip: &str,
    arp_rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
) {
    let iface = ensure_interface(model, logical_name);
    if let Ok(prefix) = cidr.parse::<Ipv4Prefix>()
        && !iface.ipv4_addresses().contains(&prefix)
    {
        iface.l3_mut().ipv4_addresses.push(prefix);
    }
    let l2_iface = arp_rest
        .iter()
        .position(|&t| t == "l2-interface")
        .and_then(|pos| arp_rest.get(pos + 1).copied());
    let mac_addr = arp_rest
        .iter()
        .position(|&t| t == "mac")
        .and_then(|pos| arp_rest.get(pos + 1).copied());
    if let Ok(ip) = arp_ip.parse::<IpAddr>() {
        if let Some(existing) = iface
            .l3_mut()
            .static_arp_entries
            .iter_mut()
            .find(|e| e.ip == ip)
        {
            if let Some(m) = mac_addr {
                existing.mac = Some(m.to_string());
            }
            if let Some(l2) = l2_iface {
                existing.l2_interface = Some(l2.to_string());
            }
        } else {
            iface
                .l3_mut()
                .static_arp_entries
                .push(hier_config_ir::StaticArpEntry {
                    ip,
                    mac: mac_addr.map(str::to_string),
                    l2_interface: l2_iface.map(str::to_string),
                });
        }
    }
    if let Some(l2_if) = l2_iface {
        ensure_interface(model, l2_if);
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Interface, l2_if),
            context: format!("interface {logical_name} static arp l2-interface"),
            line_text: Some(line_text.to_string()),
        });
    }
}

fn register_junos_vga(iface: &mut NeutralInterface, vip: IpAddr) {
    if !iface
        .fhrp_groups()
        .iter()
        .any(|g| g.group_id == 0 && g.virtual_ip == vip)
    {
        iface
            .protocols_mut()
            .fhrp_groups
            .push(FirstHopRedundancyGroup {
                protocol: FhrpProtocol::Vrrp,
                group_id: 0,
                virtual_ip: vip,
                priority: 255,
                preempt: true,
            });
    }
}

fn lower_unit_inet_vga(
    logical_name: &str,
    is_v6: bool,
    cidr: &str,
    vga_s: &str,
    model: &mut NeutralConfig,
) -> bool {
    let Ok(vip) = vga_s.parse::<IpAddr>() else {
        return false;
    };
    if is_v6 {
        let Ok(prefix) = cidr.parse::<Ipv6Prefix>() else {
            return false;
        };
        let iface = ensure_interface(model, logical_name);
        if !iface.ipv6_addresses().contains(&prefix) {
            iface.l3_mut().ipv6_addresses.push(prefix);
        }
    } else {
        let Ok(prefix) = cidr.parse::<Ipv4Prefix>() else {
            return false;
        };
        let iface = ensure_interface(model, logical_name);
        if !iface.ipv4_addresses().contains(&prefix) {
            iface.l3_mut().ipv4_addresses.push(prefix);
        }
    }
    register_junos_vga(ensure_interface(model, logical_name), vip);
    true
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn lower_unit_family_tokens(
    logical_name: &str,
    family: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    state: &mut JunosLowerState,
) -> bool {
    match (family, rest) {
        ("inet", ["address", cidr]) => {
            if let Ok(prefix) = cidr.parse::<Ipv4Prefix>() {
                let iface = ensure_interface(model, logical_name);
                if !iface.ipv4_addresses().contains(&prefix) {
                    iface.l3_mut().ipv4_addresses.push(prefix);
                }
                true
            } else {
                false
            }
        }
        ("inet", ["address", cidr, "virtual-gateway-address", vga_s, ..]) => {
            lower_unit_inet_vga(logical_name, false, cidr, vga_s, model)
        }
        ("inet", ["address", cidr, "arp", arp_ip, arp_rest @ ..]) => {
            lower_junos_static_arp(logical_name, cidr, arp_ip, arp_rest, line_text, model);
            false
        }
        ("inet6", ["address", cidr]) => {
            if let Ok(prefix) = cidr.parse::<Ipv6Prefix>() {
                let iface = ensure_interface(model, logical_name);
                if !iface.ipv6_addresses().contains(&prefix) {
                    iface.l3_mut().ipv6_addresses.push(prefix);
                }
                true
            } else {
                false
            }
        }
        ("inet6", ["address", cidr, "virtual-gateway-address", vga_s, ..]) => {
            lower_unit_inet_vga(logical_name, true, cidr, vga_s, model)
        }
        ("iso", []) => {
            ensure_interface(model, logical_name);
            true
        }
        ("iso", ["address", net_s]) => {
            if let Some(net) = IsisNetAddress::parse(net_s) {
                ensure_interface(model, logical_name);
                state.isis.get_or_insert_default().net_address = Some(net);
                true
            } else {
                false
            }
        }
        ("inet", ["mtu", mtu_str]) => {
            if let Ok(mtu) = mtu_str.parse::<u32>() {
                ensure_interface(model, logical_name).mtu = Some(mtu);
                true
            } else {
                false
            }
        }
        ("inet" | "inet6", ["rpf-check"]) => {
            ensure_interface(model, logical_name).l3_mut().urpf_mode = Some(UrpfMode::Strict);
            true
        }
        ("inet" | "inet6", ["rpf-check", "mode", "loose"]) => {
            ensure_interface(model, logical_name).l3_mut().urpf_mode = Some(UrpfMode::Loose);
            true
        }
        ("inet" | "inet6", ["filter", filter_rest @ ..]) => lower_unit_filter_tokens(
            logical_name,
            family,
            filter_rest,
            line_text,
            model,
            vendor_ext,
        ),
        ("ethernet-switching", []) => {
            let iface = ensure_interface(model, logical_name);
            if iface.switchport_mode().is_none() {
                iface.l2_mut().mode = Some(SwitchportMode::Access);
            }
            true
        }
        ("ethernet-switching", ["interface-mode" | "port-mode", "access"]) => {
            ensure_interface(model, logical_name).l2_mut().mode = Some(SwitchportMode::Access);
            true
        }
        ("ethernet-switching", ["interface-mode" | "port-mode", "trunk"]) => {
            ensure_interface(model, logical_name).l2_mut().mode = Some(SwitchportMode::Trunk);
            true
        }
        ("ethernet-switching", ["native-vlan-id", vid_str]) => {
            if let Ok(vid) = vid_str.parse::<u16>()
                && vid > 0
                && vid <= 4094
            {
                ensure_interface(model, logical_name).l2_mut().native_vlan = Some(vid);
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                    context: format!("interface {logical_name} native_vlan"),
                    line_text: Some(line_text.to_string()),
                });
                true
            } else {
                ensure_interface(model, logical_name);
                state.pending_native_vlans.push((
                    logical_name.to_string(),
                    (*vid_str).to_string(),
                    node_id,
                    line_text.to_string(),
                ));
                false
            }
        }
        ("ethernet-switching", ["vlan-rewrite", "translate", from_s, to_s]) => {
            lower_junos_vlan_rewrite_translate(logical_name, from_s, to_s, line_text, model)
        }
        ("ethernet-switching", ["vlan", "members", members @ ..]) if !members.is_empty() => {
            ensure_interface(model, logical_name);
            for &raw_member in members {
                let cleaned = raw_member.trim_matches(|c| c == '[' || c == ']');
                if !cleaned.is_empty() {
                    state.pending_iface_vlans.push((
                        logical_name.to_string(),
                        cleaned.to_string(),
                        node_id,
                        line_text.to_string(),
                    ));
                }
            }
            false
        }
        _ => false,
    }
}

fn lower_unit_filter_tokens(
    logical_name: &str,
    family: &str,
    filter_rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> bool {
    match filter_rest {
        ["group", grp] => {
            ensure_interface(model, logical_name);
            vendor_ext
                .get_or_insert_with(|| {
                    Box::new(VendorExtension::for_platform(Platform::JuniperJunos))
                })
                .data_mut()
                .interface_filter_groups
                .insert(logical_name.to_string(), (*grp).to_string());
            true
        }
        [dir @ ("input" | "output"), acl_name]
        | [dir @ ("input" | "output"), "filter-name", acl_name] => {
            lower_unit_filter_ref(logical_name, family, dir, acl_name, line_text, model, true);
            true
        }
        [list_dir @ ("input-list" | "output-list"), list_tokens @ ..]
            if !list_tokens.is_empty() =>
        {
            let dir = if *list_dir == "input-list" {
                "input"
            } else {
                "output"
            };
            let mut any = false;
            for &raw in list_tokens {
                let acl_name = raw.trim_matches(|c| c == '[' || c == ']');
                if acl_name.is_empty() {
                    continue;
                }
                lower_unit_filter_ref(logical_name, family, dir, acl_name, line_text, model, false);
                any = true;
            }
            any
        }
        _ => false,
    }
}

fn lower_unit_filter_ref(
    logical_name: &str,
    family: &str,
    dir: &str,
    acl_name: &str,
    line_text: &str,
    model: &mut NeutralConfig,
    overwrite: bool,
) {
    let iface = ensure_interface(model, logical_name);
    let (kind, field) = match (family, dir) {
        ("inet", "input") => {
            if overwrite || iface.ingress_ipv4_acl().is_none() {
                iface.security_mut().ingress_ipv4_acl = Some(acl_name.to_string());
            }
            (StructureKind::Ipv4Acl, "ingress_ipv4_acl")
        }
        ("inet", _) => {
            if overwrite || iface.egress_ipv4_acl().is_none() {
                iface.security_mut().egress_ipv4_acl = Some(acl_name.to_string());
            }
            (StructureKind::Ipv4Acl, "egress_ipv4_acl")
        }
        (_, "input") => {
            if overwrite || iface.ingress_ipv6_acl().is_none() {
                iface.security_mut().ingress_ipv6_acl = Some(acl_name.to_string());
            }
            (StructureKind::Ipv6Acl, "ingress_ipv6_acl")
        }
        _ => {
            if overwrite || iface.egress_ipv6_acl().is_none() {
                iface.security_mut().egress_ipv6_acl = Some(acl_name.to_string());
            }
            (StructureKind::Ipv6Acl, "egress_ipv6_acl")
        }
    };
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(kind, acl_name),
        context: format!("interface {logical_name} {field}"),
        line_text: Some(line_text.to_string()),
    });
}

fn lower_vlan_tokens(vlan_name: &str, vid_str: &str, model: &mut NeutralConfig) -> bool {
    let Ok(vid) = vid_str.parse::<u16>() else {
        return false;
    };
    if vid == 0 || vid > 4094 {
        return false;
    }
    let vlan = model
        .switching_mut()
        .vlans
        .entry(vid)
        .or_insert_with(|| NeutralVlan::new(vid));
    vlan.name = Some(vlan_name.to_string());
    model
        .defined_structures_mut()
        .insert(StructureId::new(StructureKind::Vlan, vid.to_string()));
    true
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

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lower_routing_instance_tokens(
    raw_vrf_name: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
    state: &mut JunosLowerState,
) -> bool {
    let vrf_name = if raw_vrf_name == "master" {
        DEFAULT_VRF
    } else {
        raw_vrf_name
    };
    match rest {
        [
            "instance-type",
            "virtual-router" | "vrf" | "virtual-switch" | "evpn",
        ] => {
            if vrf_name != DEFAULT_VRF {
                ensure_vrf(model, vrf_name);
            }
            true
        }
        ["description", desc] => {
            ensure_vrf(model, vrf_name).description = Some((*desc).to_string());
            true
        }
        ["route-distinguisher", rd] => {
            ensure_vrf(model, vrf_name).route_distinguisher = Some((*rd).to_string());
            true
        }
        ["interface", iface_name] => {
            if matches!(rest, ["auto-export"] | ["auto-export", ..]) {
                if vrf_name != DEFAULT_VRF {
                    ensure_vrf(model, vrf_name);
                    ensure_junos_vrf_leak(model, vrf_name);
                }
                state.auto_export_vrfs.insert(vrf_name.to_string());
                return true;
            }
            if let ["static", "defaults", def_opt] = rest {
                match *def_opt {
                    "resolve" => {
                        state
                            .static_defaults_resolve
                            .insert(vrf_name.to_string(), true);
                        return false;
                    }
                    "no-resolve" => {
                        state
                            .static_defaults_resolve
                            .insert(vrf_name.to_string(), false);
                        return false;
                    }
                    _ => {}
                }
            }
            if vrf_name != DEFAULT_VRF {
                match rest {
                    ["router-id", ip_s] => {
                        if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                            state.vrf_router_id.insert(vrf_name.to_string(), ip);
                        }
                        return false;
                    }
                    ["autonomous-system", asn_s, ..] => {
                        if let Ok(asn) = asn_s.parse::<u32>() {
                            state
                                .vrf_autonomous_system
                                .insert(vrf_name.to_string(), asn);
                        }
                        return false;
                    }
                    _ => {}
                }
            }
            if vrf_name == DEFAULT_VRF {
                ensure_interface(model, iface_name);
            } else {
                ensure_vrf(model, vrf_name);
                ensure_interface(model, iface_name).l3_mut().vrf = Some(vrf_name.to_string());
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, vrf_name),
                    context: format!("routing-instances {vrf_name} interface {iface_name}"),
                    line_text: Some(line_text.to_string()),
                });
            }
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Interface, *iface_name),
                context: format!("routing-instances {vrf_name} interface"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["vlans", vlan_name, "vlan-id", vid_str] => lower_vlan_tokens(vlan_name, vid_str, model),
        ["vlans", vlan_name, "vxlan", "vni", vni_s] => {
            if let Ok(vni) = vni_s.parse::<u32>() {
                state.pending_vlan_vnis.push((
                    (*vlan_name).to_string(),
                    vni,
                    line_text.to_string(),
                ));
                true
            } else {
                false
            }
        }
        ["vlans", vlan_name, "vxlan", "encapsulate-inner-vlan"] => {
            state
                .encapsulate_inner_vlan_vlans
                .insert((*vlan_name).to_string());
            false
        }
        ["vlans", vlan_name, "interface", iface_name] => {
            ensure_interface(model, iface_name);
            state.pending_vlan_ifaces.push((
                (*vlan_name).to_string(),
                (*iface_name).to_string(),
                line_text.to_string(),
            ));
            true
        }
        ["vlans", vlan_name, "l3-interface", irb_name] => {
            ensure_interface(model, irb_name);
            state.pending_vlan_l3_ifaces.push((
                (*vlan_name).to_string(),
                (*irb_name).to_string(),
                line_text.to_string(),
            ));
            true
        }
        ["routing-options", ro_rest @ ..] => {
            if vrf_name != DEFAULT_VRF {
                ensure_vrf(model, vrf_name);
            }
            lower_junos_rib_groups_defensive(ro_rest, line_text, model, vendor_ext)
                || lower_routing_options_tokens(vrf_name, ro_rest, line_text, node_id, model, state)
        }
        ["protocols", "ospf", ospf_rest @ ..] => {
            if vrf_name != DEFAULT_VRF {
                ensure_vrf(model, vrf_name);
            }
            lower_vrf_ospf_tokens(vrf_name, ospf_rest, model, state)
        }
        ["protocols", "bgp", bgp_rest @ ..] => {
            if vrf_name == DEFAULT_VRF {
                lower_bgp_tokens(bgp_rest, line_text, model, state)
            } else {
                ensure_vrf(model, vrf_name);
                let _ = lower_vrf_bgp_tokens(vrf_name, bgp_rest, line_text, model, state);
                false
            }
        }
        ["vrf-target", ..] => {
            crate::ospf_vrf_codecs::lower_junos_vrf_target_tokens(vrf_name, rest, model)
        }
        ["vrf-import", pol] => {
            ensure_vrf(model, vrf_name);
            ensure_junos_vrf_leak(model, vrf_name).import_route_map = Some((*pol).to_string());
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *pol),
                context: format!("routing-instances {vrf_name} vrf-import"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["vrf-export", pol] => {
            ensure_vrf(model, vrf_name);
            ensure_junos_vrf_leak(model, vrf_name).export_route_map = Some((*pol).to_string());
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *pol),
                context: format!("routing-instances {vrf_name} vrf-export"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["vrf-table-label"] => true,
        ["vtep-source-interface", iface] => {
            ensure_vrf(model, vrf_name);
            state
                .vrf_vtep_source_interfaces
                .insert(vrf_name.to_string(), (*iface).to_string());
            if state.vtep_source_interface.is_none() {
                state.vtep_source_interface = Some((*iface).to_string());
            }
            true
        }
        [
            "protocols",
            "evpn",
            "ip-prefix-routes" | "irb-symmetric-routing",
            "vni",
            vni_s,
        ] => {
            if let Ok(vni) = vni_s.parse::<u32>() {
                ensure_vrf(model, vrf_name);
                model
                    .overlays_mut()
                    .vxlan_vnis
                    .entry(vni)
                    .or_insert_with(|| VxlanVniConfig::l3(vni, vrf_name));
                true
            } else {
                false
            }
        }
        ["protocols", "evpn", evpn_rest @ ..] => lower_junos_evpn_protocol_tokens(evpn_rest, state),
        _ => false,
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn lower_routing_options_tokens(
    vrf_name: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    if let ["aggregate", "route", prefix_str, agg_tail @ ..] = rest {
        if let Ok(prefix) = prefix_str.parse::<IpPrefix>() {
            let agg = state
                .aggregate_routes
                .entry((vrf_name.to_string(), prefix))
                .or_default();
            match agg_tail {
                [] => agg.node_ids.push(node_id),
                ["discard"] => {
                    agg.discard = true;
                    agg.node_ids.push(node_id);
                }
                ["policy", pol] => {
                    agg.policy = Some((*pol).to_string());
                    agg.node_ids.push(node_id);
                    model.structure_references_mut().push(StructureRef {
                        target: StructureId::new(StructureKind::RoutePolicy, *pol),
                        context: format!("routing-options aggregate route {prefix_str} policy"),
                        line_text: Some(line_text.to_string()),
                    });
                }
                ["as-path", "aggregator", asn_s, ip_s] => {
                    if let (Ok(asn), Ok(ip)) = (asn_s.parse::<u32>(), ip_s.parse::<Ipv4Addr>()) {
                        agg.aggregator_asn = Some(asn);
                        agg.aggregator_ip = Some(ip);
                        agg.node_ids.push(node_id);
                    }
                }
                _ => {}
            }
        }
        // Marked consumed in `finalize_aggregate_routes` when a matching BGP process exists (#1238).
        return false;
    }
    if matches!(rest, ["auto-export"] | ["auto-export", ..]) {
        if vrf_name != DEFAULT_VRF {
            ensure_vrf(model, vrf_name);
            ensure_junos_vrf_leak(model, vrf_name);
        }
        state.auto_export_vrfs.insert(vrf_name.to_string());
        return true;
    }
    if let ["static", "defaults", def_opt] = rest {
        match *def_opt {
            "resolve" => {
                state
                    .static_defaults_resolve
                    .insert(vrf_name.to_string(), true);
                return false;
            }
            "no-resolve" => {
                state
                    .static_defaults_resolve
                    .insert(vrf_name.to_string(), false);
                return false;
            }
            _ => {}
        }
    }
    if vrf_name != DEFAULT_VRF {
        match rest {
            ["router-id", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    state.vrf_router_id.insert(vrf_name.to_string(), ip);
                }
                return false;
            }
            ["autonomous-system", asn_s, ..] => {
                if let Ok(asn) = asn_s.parse::<u32>() {
                    state
                        .vrf_autonomous_system
                        .insert(vrf_name.to_string(), asn);
                }
                return false;
            }
            _ => {}
        }
    }
    if vrf_name == DEFAULT_VRF {
        match rest {
            ["router-id", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    state.router_id = Some((ip, node_id));
                    return false;
                }
                return false;
            }
            ["autonomous-system", asn_s] => {
                if let Ok(asn) = asn_s.parse::<u32>() {
                    state.autonomous_system = Some((asn, node_id));
                    return false;
                }
                return false;
            }
            ["autonomous-system", asn_s, "loops", loops_s] => {
                if let (Ok(asn), Ok(loops)) = (asn_s.parse::<u32>(), loops_s.parse::<u8>()) {
                    state.autonomous_system = Some((asn, node_id));
                    state.as_loops = Some((loops, node_id));
                    return false;
                }
                return false;
            }
            ["autonomous-system", "loops", loops_s] => {
                if let Ok(loops) = loops_s.parse::<u8>() {
                    state.as_loops = Some((loops, node_id));
                    return false;
                }
                return false;
            }
            ["confederation", cid_s] => {
                if let Ok(cid) = cid_s.parse::<u32>() {
                    state.confederation_id = Some((cid, node_id));
                    return false;
                }
                return false;
            }
            ["confederation", "members", asn_s] => {
                if let Ok(asn) = asn_s.parse::<u32>() {
                    state.confederation_peers.push((asn, node_id));
                    return false;
                }
                return false;
            }
            ["resolution", "rib", "inet.0", "import", pol] => {
                state.resolution_import_policy = Some(((*pol).to_string(), node_id));
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, *pol),
                    context: "routing-options resolution rib inet.0 import".to_string(),
                    line_text: None,
                });
                return false;
            }
            _ => {}
        }
    }
    let (effective_vrf, prefix, tail) = match rest {
        ["static", "route", prefix_str, tail @ ..] => {
            let Ok(v4) = prefix_str.parse::<Ipv4Prefix>() else {
                return false;
            };
            (vrf_name.to_string(), IpPrefix::V4(v4), tail)
        }
        ["rib", rib_name, "static", "route", prefix_str, tail @ ..] => {
            let Ok(pfx) = prefix_str.parse::<IpPrefix>() else {
                return false;
            };
            let (rib_vrf, _is_non_default) = resolve_junos_rib_table(vrf_name, rib_name);
            if rib_vrf != DEFAULT_VRF {
                ensure_vrf(model, &rib_vrf);
            }
            (rib_vrf, pfx, tail)
        }
        _ => return false,
    };

    let key = (effective_vrf, prefix);
    if !state.routes.contains_key(&key) {
        state.route_order.push(key.clone());
    }
    let acc = state.routes.entry(key).or_default();

    match tail {
        ["next-hop", nh] | ["next-hop", nh, "resolve" | "no-resolve"] => {
            let next_hop = nh.parse::<IpAddr>().map_or_else(
                |_| StaticRouteNextHop::Interface {
                    interface: (*nh).to_string(),
                },
                |address| StaticRouteNextHop::Ip { address },
            );
            acc.next_hops
                .push((next_hop, node_id, line_text.to_string()));
            if let [_, _, flag] = tail {
                acc.explicit_resolve = Some((*flag == "resolve", node_id));
            }
            // Consumed in finalize_junos_state once route is materialized.
            false
        }
        ["discard" | "reject"] => {
            acc.next_hops
                .push((StaticRouteNextHop::Discard, node_id, line_text.to_string()));
            false
        }
        ["preference", pref_str] => {
            if let Ok(pref) = pref_str.parse::<u8>() {
                acc.preference = Some((pref, node_id));
            }
            false
        }
        ["tag", tag_str] => {
            if let Ok(tag) = tag_str.parse::<u32>() {
                acc.tag = Some((tag, node_id));
            }
            false
        }
        ["resolve"] => {
            acc.explicit_resolve = Some((true, node_id));
            false
        }
        ["no-resolve"] => {
            acc.explicit_resolve = Some((false, node_id));
            false
        }
        ["color", color_s] => {
            if let Ok(c) = color_s.parse::<u32>() {
                acc.color = Some((c, node_id));
            }
            false
        }
        ["color2", color_s] => {
            if let Ok(c) = color_s.parse::<u32>() {
                acc.color2 = Some((c, node_id));
            }
            false
        }
        ["as-path", "path", path_tokens @ ..] if !path_tokens.is_empty() => {
            // Parse Junos static route `as-path path "..."` / `as-path path <asn>...` (#7001).
            let mut parsed = Vec::new();
            let mut all_valid = true;
            for &tok in path_tokens {
                for sub in tok.split_ascii_whitespace() {
                    if let Ok(asn) = sub.parse::<u32>() {
                        parsed.push(asn);
                    } else {
                        all_valid = false;
                    }
                }
            }
            if all_valid && !parsed.is_empty() {
                acc.as_path.extend(parsed);
                acc.as_path_nodes.push(node_id);
            }
            false
        }
        _ => false,
    }
}

fn lower_firewall_tokens(
    family: &str,
    filter_name: &str,
    term_name: &str,
    rest: &[&str],
    node_id: NodeId,
    state: &mut JunosLowerState,
) -> bool {
    match family {
        "inet" => {
            let filter = state.v4_filters.entry(filter_name.to_string()).or_default();
            if !filter.terms.contains_key(term_name) {
                filter.term_order.push(term_name.to_string());
            }
            let term = filter.terms.entry(term_name.to_string()).or_default();
            if apply_v4_term_tokens(term, rest) {
                term.node_ids.push(node_id);
            }
            // Nodes are marked consumed in finalize once term action is verified.
            false
        }
        "inet6" => {
            let filter = state.v6_filters.entry(filter_name.to_string()).or_default();
            if !filter.terms.contains_key(term_name) {
                filter.term_order.push(term_name.to_string());
            }
            let term = filter.terms.entry(term_name.to_string()).or_default();
            if apply_v6_term_tokens(term, rest) {
                term.node_ids.push(node_id);
            }
            false
        }
        _ => false,
    }
}

fn apply_v4_term_tokens(term: &mut TermBuilder<Ipv4Prefix>, rest: &[&str]) -> bool {
    match rest {
        ["from", "source-address", cidr] => {
            if let Ok(prefix) = cidr.parse::<Ipv4Prefix>() {
                term.src_prefix = Some(prefix);
                true
            } else {
                false
            }
        }
        ["from", "destination-address", cidr] => {
            if let Ok(prefix) = cidr.parse::<Ipv4Prefix>() {
                term.dst_prefix = Some(prefix);
                true
            } else {
                false
            }
        }
        other => apply_common_term_tokens(term, other),
    }
}

fn apply_v6_term_tokens(term: &mut TermBuilder<Ipv6Prefix>, rest: &[&str]) -> bool {
    match rest {
        ["from", "source-address", cidr] => {
            if let Ok(prefix) = cidr.parse::<Ipv6Prefix>() {
                term.src_prefix = Some(prefix);
                true
            } else {
                false
            }
        }
        ["from", "destination-address", cidr] => {
            if let Ok(prefix) = cidr.parse::<Ipv6Prefix>() {
                term.dst_prefix = Some(prefix);
                true
            } else {
                false
            }
        }
        other => apply_common_term_tokens(term, other),
    }
}

fn apply_common_term_tokens<P>(term: &mut TermBuilder<P>, rest: &[&str]) -> bool {
    match rest {
        ["from", "protocol" | "next-header", proto_str] => {
            if let Ok(proto) = proto_str.parse::<IpProtocol>() {
                term.protocol = proto;
                true
            } else {
                false
            }
        }
        ["from", "source-port", port_str] => {
            if let Some(range) = parse_junos_port_range(port_str) {
                term.src_ports.push(range);
                true
            } else {
                false
            }
        }
        ["from", "destination-port", port_str] => {
            if let Some(range) = parse_junos_port_range(port_str) {
                term.dst_ports.push(range);
                true
            } else {
                false
            }
        }
        ["from", "icmp-type", num_str] => {
            if let Ok(t) = num_str.parse::<u8>() {
                term.icmp_type = Some(t);
                true
            } else {
                false
            }
        }
        ["from", "icmp-code", num_str] => {
            if let Ok(c) = num_str.parse::<u8>() {
                term.icmp_code = Some(c);
                true
            } else {
                false
            }
        }
        ["from", "tcp-flags", flag_str] => {
            if let Some(flags) = parse_junos_tcp_flags(flag_str) {
                term.tcp_flags = Some(flags);
                true
            } else {
                false
            }
        }
        ["from", "dscp" | "traffic-class", dscp_toks @ ..] if !dscp_toks.is_empty() => {
            apply_term_dscp_tokens(&mut term.dscp_values, dscp_toks)
        }
        [
            "from",
            kw @ ("interface" | "interface-group" | "interface-group-except"),
            toks @ ..,
        ] if !toks.is_empty() => apply_term_interface_tokens(&mut term.interface_match, kw, toks),
        ["then", "accept"] => {
            term.action = Some(AclAction::Permit);
            true
        }
        ["then", "discard" | "reject"] => {
            term.action = Some(AclAction::Deny);
            true
        }
        ["then", "log"] => {
            term.log = true;
            true
        }
        _ => false,
    }
}

fn apply_term_dscp_tokens(dscp_values: &mut Vec<u8>, dscp_toks: &[&str]) -> bool {
    let mut parsed = Vec::new();
    for &raw in dscp_toks {
        let cleaned = raw.trim_matches(|c| c == '[' || c == ']');
        if cleaned.is_empty() {
            continue;
        }
        let Some(dscp) = parse_junos_dscp(cleaned) else {
            return false;
        };
        if !parsed.contains(&dscp) {
            parsed.push(dscp);
        }
    }
    if parsed.is_empty() {
        return false;
    }
    for dscp in parsed {
        if !dscp_values.contains(&dscp) {
            dscp_values.push(dscp);
        }
    }
    true
}

fn apply_term_interface_tokens(
    interface_match: &mut FilterInterfaceMatch,
    kw: &str,
    toks: &[&str],
) -> bool {
    let mut any = false;
    for &raw in toks {
        let cleaned = raw.trim_matches(|c| c == '[' || c == ']');
        if cleaned.is_empty() {
            continue;
        }
        any = true;
        match kw {
            "interface" => {
                interface_match.interfaces.insert(cleaned.to_string());
            }
            "interface-group" => {
                *interface_match = std::mem::take(interface_match).with_group_token(cleaned);
            }
            "interface-group-except" => {
                *interface_match = std::mem::take(interface_match).with_group_except_token(cleaned);
            }
            _ => {}
        }
    }
    any
}

fn finalize_junos_state(
    mut state: JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    expand_interface_ranges(
        state.interface_ranges,
        &mut state.pending_iface_vlans,
        &mut state.pending_native_vlans,
        model,
        consumed,
    );
    apply_junos_groups(
        &state.groups,
        &state.global_apply_groups,
        &state.iface_apply_groups,
        model,
    );
    finalize_stp_interface_all(&state.stp_interface_all_attrs, model);
    finalize_pending_iface_vlans(
        state.pending_iface_vlans,
        state.pending_native_vlans,
        model,
        consumed,
    );
    expand_prefix_list_apply_paths(
        &state.prefix_list_apply_paths,
        &state.active_set_paths,
        model,
    );
    finalize_static_routes(
        state.route_order,
        &state.routes,
        &state.static_defaults_resolve,
        model,
        consumed,
    );
    finalize_v4_filters(state.v4_filters, model, consumed);
    finalize_v6_filters(state.v6_filters, model, consumed);
    finalize_conditions(state.conditions, model, consumed);
    finalize_policies(state.policies, model, consumed);
    finalize_junos_vrf_leak_policies(&state.auto_export_vrfs, model);
    finalize_routing_protocols(
        state.router_id,
        state.autonomous_system,
        state.as_loops,
        state.bgp_loops,
        state.confederation_id,
        state.confederation_peers,
        state.resolution_import_policy,
        state.bgp_dynamic_ranges,
        state.bgp_multipath_relax,
        state.ospf,
        state.vrf_ospf,
        &state.ospf_disabled_interfaces,
        state.bgp_groups,
        state.vrf_bgp_groups,
        &state.vrf_router_id,
        &state.vrf_autonomous_system,
        model,
        consumed,
    );
    finalize_aggregate_routes(&state.aggregate_routes, model, consumed);
    finalize_isis(state.isis, model);
    finalize_junos_evpn_vnis(
        state.pending_vlan_vnis,
        state.pending_vlan_ifaces,
        state.pending_vlan_l3_ifaces,
        state.vtep_source_interface.as_deref(),
        &state.vrf_vtep_source_interfaces,
        &state.evpn_vni_rts,
        model,
    );
    finalize_l2_connections(&state.l2_connections, model);
    finalize_junos_applications(&state.applications, &state.application_sets, model);
    crate::firewall_codecs::finalize_junos_firewall(state.firewall, model);
    finalize_junos_global_policies(
        &state.global_policy_order,
        &state.global_policies,
        &state.global_address_book,
        model,
    );
    apply_junos_srx_address_exclusions(&state.srx_address_exclusions, model);
    finalize_junos_nat(&state.nat, model);
}

#[derive(Default)]
struct JunosNatPoolBuilder {
    prefix: Option<Ipv4Prefix>,
    start_ip: Option<Ipv4Addr>,
    end_ip: Option<Ipv4Addr>,
    port: Option<u16>,
}

#[derive(Default)]
struct JunosNatRuleBuilder {
    match_src: Option<Ipv4Prefix>,
    match_dst: Option<Ipv4Prefix>,
    pool_name: Option<String>,
    interface_overload: bool,
}

#[derive(Default)]
struct JunosNatRuleSetBuilder {
    from_scope: Option<String>,
    to_scope: Option<String>,
    rule_order: Vec<String>,
    rules: BTreeMap<String, JunosNatRuleBuilder>,
}

#[derive(Default)]
struct JunosNatLowerState {
    source_pools: BTreeMap<String, JunosNatPoolBuilder>,
    dest_pools: BTreeMap<String, JunosNatPoolBuilder>,
    source_rule_set_order: Vec<String>,
    source_rule_sets: BTreeMap<String, JunosNatRuleSetBuilder>,
    dest_rule_set_order: Vec<String>,
    dest_rule_sets: BTreeMap<String, JunosNatRuleSetBuilder>,
}

fn parse_junos_nat_prefix(tok: &str) -> Option<Ipv4Prefix> {
    if let Ok(pfx) = tok.parse::<Ipv4Prefix>() {
        return Some(pfx);
    }
    let ip = tok.parse::<Ipv4Addr>().ok()?;
    Ipv4Prefix::new(ip, 32).ok()
}

fn lower_junos_security_nat_tokens(tokens: &[&str], nat: &mut JunosNatLowerState) -> bool {
    match tokens {
        ["source", "pool", pool_name, "address", addr_tok] => {
            let Some(pfx) = parse_junos_nat_prefix(addr_tok) else {
                return false;
            };
            let pool = nat
                .source_pools
                .entry((*pool_name).to_string())
                .or_default();
            pool.prefix = Some(pfx);
            pool.start_ip = Some(pfx.network());
            pool.end_ip = Some(pfx.broadcast());
            true
        }
        ["source", "pool", pool_name, "address", start_s, "to", end_s] => {
            let (Ok(start), Ok(end)) = (start_s.parse::<Ipv4Addr>(), end_s.parse::<Ipv4Addr>())
            else {
                return false;
            };
            let pool = nat
                .source_pools
                .entry((*pool_name).to_string())
                .or_default();
            pool.start_ip = Some(start);
            pool.end_ip = Some(end);
            if pool.prefix.is_none() {
                pool.prefix = Ipv4Prefix::new(start, 32).ok();
            }
            true
        }
        ["destination", "pool", pool_name, "address", addr_tok] => {
            let Some(pfx) = parse_junos_nat_prefix(addr_tok) else {
                return false;
            };
            let pool = nat.dest_pools.entry((*pool_name).to_string()).or_default();
            pool.prefix = Some(pfx);
            pool.start_ip = Some(pfx.network());
            pool.end_ip = Some(pfx.broadcast());
            true
        }
        [
            "destination",
            "pool",
            pool_name,
            "address",
            addr_tok,
            "port",
            port_s,
        ] => {
            let (Some(pfx), Ok(port)) = (parse_junos_nat_prefix(addr_tok), port_s.parse::<u16>())
            else {
                return false;
            };
            let pool = nat.dest_pools.entry((*pool_name).to_string()).or_default();
            pool.prefix = Some(pfx);
            pool.start_ip = Some(pfx.network());
            pool.end_ip = Some(pfx.broadcast());
            pool.port = Some(port);
            true
        }
        ["destination", "pool", pool_name, "address", "port", port_s] => {
            let Ok(port) = port_s.parse::<u16>() else {
                return false;
            };
            let pool = nat.dest_pools.entry((*pool_name).to_string()).or_default();
            pool.port = Some(port);
            true
        }
        [
            dir @ ("source" | "destination"),
            "rule-set",
            rs_name,
            rest @ ..,
        ] => {
            let (order, map) = if *dir == "source" {
                (&mut nat.source_rule_set_order, &mut nat.source_rule_sets)
            } else {
                (&mut nat.dest_rule_set_order, &mut nat.dest_rule_sets)
            };
            if !map.contains_key(*rs_name) {
                order.push((*rs_name).to_string());
            }
            let rs = map.entry((*rs_name).to_string()).or_default();
            lower_junos_nat_ruleset_tokens(dir, rest, rs)
        }
        _ => false,
    }
}

fn lower_junos_nat_ruleset_tokens(
    dir: &str,
    tokens: &[&str],
    rs: &mut JunosNatRuleSetBuilder,
) -> bool {
    match tokens {
        ["from", "zone" | "interface", scope] => {
            rs.from_scope = Some((*scope).to_string());
            true
        }
        ["to", "zone" | "interface", scope] => {
            rs.to_scope = Some((*scope).to_string());
            true
        }
        ["rule", rule_name, rule_rest @ ..] => {
            if !rs.rules.contains_key(*rule_name) {
                rs.rule_order.push((*rule_name).to_string());
            }
            let rule = rs.rules.entry((*rule_name).to_string()).or_default();
            match rule_rest {
                ["match", "source-address", addr_tok] => {
                    if let Some(pfx) = parse_junos_nat_prefix(addr_tok) {
                        rule.match_src = Some(pfx);
                        true
                    } else {
                        false
                    }
                }
                ["match", "destination-address", addr_tok] => {
                    if let Some(pfx) = parse_junos_nat_prefix(addr_tok) {
                        rule.match_dst = Some(pfx);
                        true
                    } else {
                        false
                    }
                }
                ["match", "destination-port", _] => true,
                ["then", "source-nat", "pool", pool_name] if dir == "source" => {
                    rule.pool_name = Some((*pool_name).to_string());
                    true
                }
                ["then", "source-nat", "interface"] if dir == "source" => {
                    rule.interface_overload = true;
                    true
                }
                ["then", "destination-nat", "pool", pool_name] if dir == "destination" => {
                    rule.pool_name = Some((*pool_name).to_string());
                    true
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn finalize_junos_nat(nat: &JunosNatLowerState, model: &mut NeutralConfig) {
    for (name, pool) in nat.source_pools.iter().chain(nat.dest_pools.iter()) {
        if let (Some(start_ip), Some(end_ip)) = (pool.start_ip, pool.end_ip) {
            let prefix_len = pool.prefix.map_or(32, Ipv4Prefix::prefix_len);
            model.security_mut().nat_pools.insert(
                name.clone(),
                NatPool {
                    name: name.clone(),
                    start_ip,
                    end_ip,
                    prefix_len,
                },
            );
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::NatPool, name));
        }
    }

    for rs_name in &nat.source_rule_set_order {
        let Some(rs) = nat.source_rule_sets.get(rs_name) else {
            continue;
        };
        for rule_name in &rs.rule_order {
            let Some(rule) = rs.rules.get(rule_name) else {
                continue;
            };
            if rule.pool_name.is_none() && !rule.interface_overload {
                continue;
            }
            let translated_prefix = rule
                .pool_name
                .as_ref()
                .and_then(|p| nat.source_pools.get(p))
                .and_then(|p| p.prefix);
            model.security_mut().nat_rules.push(NatRule {
                name: format!("{rs_name}/{rule_name}"),
                direction: NatDirection::Source,
                kind: NatKind::DynamicPool,
                match_acl: None,
                match_prefix: rule.match_src.or(rule.match_dst).map(IpPrefix::V4),
                translated_prefix: translated_prefix.map(IpPrefix::V4),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: rule.pool_name.clone(),
                interface: rs.to_scope.clone().or_else(|| rs.from_scope.clone()),
                vrf: None,
                overload: true,
                match_route_map: None,
                reversible: false,
            });
        }
    }

    for rs_name in &nat.dest_rule_set_order {
        let Some(rs) = nat.dest_rule_sets.get(rs_name) else {
            continue;
        };
        for rule_name in &rs.rule_order {
            let Some(rule) = rs.rules.get(rule_name) else {
                continue;
            };
            let Some(pool_name) = &rule.pool_name else {
                continue;
            };
            let pool = nat.dest_pools.get(pool_name);
            let translated_prefix = pool.and_then(|p| p.prefix);
            let kind = if translated_prefix.is_some_and(|p| p.prefix_len() == 32) {
                NatKind::Static
            } else {
                NatKind::DynamicPool
            };
            model.security_mut().nat_rules.push(NatRule {
                name: format!("{rs_name}/{rule_name}"),
                direction: NatDirection::Destination,
                kind,
                match_acl: None,
                match_prefix: rule.match_dst.or(rule.match_src).map(IpPrefix::V4),
                translated_prefix: translated_prefix.map(IpPrefix::V4),
                ip_protocol: None,
                match_port: None,
                translated_port: pool.and_then(|p| p.port),
                pool_name: Some(pool_name.clone()),
                interface: rs.from_scope.clone().or_else(|| rs.to_scope.clone()),
                vrf: None,
                overload: pool.is_some_and(|p| p.port.is_some()),
                match_route_map: None,
                reversible: false,
            });
        }
    }
}

fn emit_junos_srx_nat(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pool in model.nat_pools().into_iter().flat_map(BTreeMap::values) {
        let is_dst = model.nat_rules().iter().any(|r| {
            r.direction == NatDirection::Destination
                && r.pool_name.as_deref() == Some(pool.name.as_str())
        });
        let dir = if is_dst { "destination" } else { "source" };
        if let Ok(pfx) = Ipv4Prefix::new(pool.start_ip, pool.prefix_len) {
            tree.add_child(
                tree.root,
                &format!("set security nat {dir} pool {} address {pfx}", pool.name),
                false,
                false,
            )?;
        }
    }
    for rule in model.nat_rules() {
        let (rs, rname) = rule
            .name
            .split_once('/')
            .unwrap_or(("default", rule.name.as_str()));
        let dir = match rule.direction {
            NatDirection::Source => "source",
            NatDirection::Destination => "destination",
        };
        if let Some(iface) = &rule.interface {
            let scope_dir = if rule.direction == NatDirection::Source {
                "to"
            } else {
                "from"
            };
            tree.add_child(
                tree.root,
                &format!("set security nat {dir} rule-set {rs} {scope_dir} zone {iface}"),
                false,
                false,
            )?;
        }
        if let Some(mpfx) = rule.match_prefix {
            let match_kw = if rule.direction == NatDirection::Source {
                "source-address"
            } else {
                "destination-address"
            };
            tree.add_child(
                tree.root,
                &format!(
                    "set security nat {dir} rule-set {rs} rule {rname} match {match_kw} {mpfx}"
                ),
                false,
                false,
            )?;
        }
        if let Some(pool_name) = &rule.pool_name {
            let then_kw = if rule.direction == NatDirection::Source {
                "source-nat"
            } else {
                "destination-nat"
            };
            tree.add_child(
                tree.root,
                &format!("set security nat {dir} rule-set {rs} rule {rname} then {then_kw} pool {pool_name}"),
                false,
                false,
            )?;
        } else if rule.direction == NatDirection::Source && rule.overload {
            tree.add_child(
                tree.root,
                &format!(
                    "set security nat source rule-set {rs} rule {rname} then source-nat interface"
                ),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

fn resolve_junos_vlan_name(model: &NeutralConfig, vlan_name: &str) -> Option<u16> {
    vlan_name
        .parse::<u16>()
        .ok()
        .filter(|&v| v > 0 && v <= 4094)
        .or_else(|| {
            model.vlans().and_then(|vlans| {
                vlans.values().find_map(|v| {
                    (v.name.as_deref() == Some(vlan_name) || format!("vlan{}", v.id) == vlan_name)
                        .then_some(v.id)
                })
            })
        })
}

#[allow(clippy::cognitive_complexity)]
fn finalize_junos_evpn_vnis(
    pending_vlan_vnis: Vec<(String, u32, String)>,
    pending_vlan_ifaces: Vec<(String, String, String)>,
    pending_vlan_l3_ifaces: Vec<(String, String, String)>,
    vtep_source_interface: Option<&str>,
    vrf_vtep_source_interfaces: &BTreeMap<String, String>,
    evpn_vni_rts: &BTreeMap<u32, BTreeSet<String>>,
    model: &mut NeutralConfig,
) {
    for (vlan_name, vni, line_text) in pending_vlan_vnis {
        if let Some(vid) = resolve_junos_vlan_name(model, &vlan_name) {
            model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| VxlanVniConfig::l2(vni, vid));
            // Track VLAN reference from VXLAN VNI binding (#6306).
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                context: format!("vlans {vlan_name} vxlan vni {vni}"),
                line_text: Some(line_text),
            });
        }
    }

    // Track VLAN and interface references from `set vlans <name> interface <iface>`
    // (including `encapsulation vlan-bridge` units) (#6306).
    for (vlan_name, iface_name, line_text) in pending_vlan_ifaces {
        if let Some(vid) = resolve_junos_vlan_name(model, &vlan_name) {
            if let Some(iface) = model.interfaces.get_mut(&iface_name)
                && iface.access_vlan().is_none()
                && iface.switchport_mode().is_none()
            {
                iface.l2_mut().access_vlan = Some(vid);
            }
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                context: format!("vlans {vlan_name} interface {iface_name}"),
                line_text: Some(line_text.clone()),
            });
        }
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Interface, iface_name),
            context: format!("vlans {vlan_name} interface"),
            line_text: Some(line_text),
        });
    }

    // Track VLAN and IRB interface references from `set vlans <name> l3-interface <irb>` (#6306).
    for (vlan_name, irb_name, line_text) in pending_vlan_l3_ifaces {
        if let Some(vid) = resolve_junos_vlan_name(model, &vlan_name) {
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                context: format!("vlans {vlan_name} l3-interface {irb_name}"),
                line_text: Some(line_text.clone()),
            });
        }
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Interface, irb_name),
            context: format!("vlans {vlan_name} l3-interface"),
            line_text: Some(line_text),
        });
    }

    let resolved_vtep_ip = vtep_source_interface.and_then(|src| {
        let iface = model.interfaces.get(src).or_else(|| {
            src.strip_suffix(".0")
                .and_then(|base| model.interfaces.get(base))
        })?;
        iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
    });

    if let Some(overlays) = model.overlays.as_deref_mut() {
        for cfg in overlays.vxlan_vnis.values_mut() {
            let vrf_src = cfg
                .vrf
                .as_deref()
                .and_then(|v| vrf_vtep_source_interfaces.get(v))
                .map(String::as_str);
            let eff_src = vrf_src.or(vtep_source_interface);
            if cfg.source_interface.is_none() {
                cfg.source_interface = eff_src.map(str::to_string);
            }
            if cfg.vtep_ip.is_none() {
                cfg.vtep_ip = eff_src
                    .and_then(|src| {
                        let iface = model.interfaces.get(src).or_else(|| {
                            src.strip_suffix(".0")
                                .and_then(|base| model.interfaces.get(base))
                        })?;
                        iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
                    })
                    .or(resolved_vtep_ip);
            }
            if let Some(rts) = evpn_vni_rts.get(&cfg.vni) {
                cfg.import_rts.extend(rts.iter().cloned());
                cfg.export_rts.extend(rts.iter().cloned());
            }
            if cfg.is_l3
                && let Some(vrf_name) = cfg.vrf.as_deref()
                && let Some(vrf) = model.vrfs.get(vrf_name)
            {
                if cfg.route_distinguisher.is_none() {
                    cfg.route_distinguisher.clone_from(&vrf.route_distinguisher);
                }
                if cfg.import_rts.is_empty() {
                    cfg.import_rts
                        .extend(vrf.import_route_targets.iter().cloned());
                }
                if cfg.export_rts.is_empty() {
                    cfg.export_rts
                        .extend(vrf.export_route_targets.iter().cloned());
                }
            }
        }
    }
}

fn resolve_junos_vlan_member_token(
    member: &str,
    vlan_name_to_id: &BTreeMap<String, u16>,
    defined_vlans: &BTreeMap<u16, NeutralVlan>,
) -> Vec<u16> {
    if member.eq_ignore_ascii_case("all") {
        return defined_vlans.keys().copied().collect();
    }
    if let Some((start_s, end_s)) = member.split_once('-')
        && let (Ok(start), Ok(end)) = (start_s.parse::<u16>(), end_s.parse::<u16>())
        && start > 0
        && start <= end
        && end <= 4094
    {
        return (start..=end).collect();
    }
    if let Ok(vid) = member.parse::<u16>()
        && vid > 0
        && vid <= 4094
    {
        return vec![vid];
    }
    vlan_name_to_id.get(member).copied().into_iter().collect()
}

fn finalize_pending_iface_vlans(
    pending: Vec<(String, String, NodeId, String)>,
    pending_native: Vec<(String, String, NodeId, String)>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let vlan_name_to_id: BTreeMap<String, u16> = model
        .vlans()
        .into_iter()
        .flat_map(BTreeMap::values)
        .filter_map(|v| v.name.as_ref().map(|n| (n.clone(), v.id)))
        .collect();

    // Resolve deferred / named `native-vlan-id` references (#7289).
    for (iface_name, raw_vlan, node_id, line_text) in pending_native {
        let resolved_vid = raw_vlan
            .parse::<u16>()
            .ok()
            .filter(|&v| v > 0 && v <= 4094)
            .or_else(|| vlan_name_to_id.get(&raw_vlan).copied());
        if let Some(vid) = resolved_vid
            && let Some(iface) = model.interfaces.get_mut(&iface_name)
        {
            if iface.native_vlan().is_none() {
                iface.l2_mut().native_vlan = Some(vid);
            }
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                context: format!("interface {iface_name} native_vlan"),
                line_text: Some(line_text),
            });
            consumed.mark(node_id);
        }
    }

    // In Junos ELS, `set interfaces <phys> native-vlan-id <vid>` applies to `<phys>.0`
    // carrying `family ethernet-switching` (#7289).
    let phys_natives: Vec<(String, u16)> = model
        .interfaces
        .iter()
        .filter_map(|(name, iface)| {
            (!name.contains('.'))
                .then_some(iface.native_vlan().map(|vid| (name.clone(), vid)))
                .flatten()
        })
        .collect();
    for (phys, vid) in phys_natives {
        let unit0_name = format!("{phys}.0");
        if let Some(unit0) = model.interfaces.get_mut(&unit0_name)
            && unit0.native_vlan().is_none()
        {
            unit0.l2_mut().native_vlan = Some(vid);
        }
    }

    let empty_vlans = BTreeMap::new();
    for (iface_name, member, node_id, line_text) in pending {
        let resolved_vids = resolve_junos_vlan_member_token(
            &member,
            &vlan_name_to_id,
            model.vlans().unwrap_or(&empty_vlans),
        );
        if resolved_vids.is_empty() {
            continue;
        }
        let mut new_refs = Vec::new();
        if let Some(iface) = model.interfaces.get_mut(&iface_name) {
            if iface.switchport_mode().is_none() {
                iface.l2_mut().mode = if iface.native_vlan().is_some()
                    || resolved_vids.len() > 1
                    || iface.allowed_vlans().is_some_and(|v| !v.is_empty())
                    || iface.access_vlan().is_some()
                {
                    Some(SwitchportMode::Trunk)
                } else {
                    Some(SwitchportMode::Access)
                };
            }
            for vid in resolved_vids {
                if iface.l2_mut().mode == Some(SwitchportMode::Access)
                    && iface.access_vlan().is_none()
                {
                    iface.l2_mut().access_vlan = Some(vid);
                } else {
                    iface.l2_mut().allowed_vlans.insert(vid);
                }
                new_refs.push(StructureRef {
                    target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                    context: format!("interface {iface_name} vlan_members"),
                    line_text: Some(line_text.clone()),
                });
            }
            consumed.mark(node_id);
        }
        model.structure_references_mut().extend(new_refs);
    }
}

fn ensure_junos_vrf_leak<'a>(
    model: &'a mut NeutralConfig,
    vrf_name: &str,
) -> &'a mut VrfLeakConfig {
    let vrf = model
        .vrfs
        .entry(vrf_name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: vrf_name.to_string(),
            ..NeutralVrf::default()
        });
    vrf.leak_policy_mut()
}

fn collect_policy_route_targets(
    pol_name: &str,
    model: &NeutralConfig,
    match_side: bool,
) -> BTreeSet<String> {
    let mut rts = BTreeSet::new();
    let Some(pol) = model.policy.route_policies.get(pol_name) else {
        return rts;
    };
    for stmt in &pol.statements {
        if stmt.action != RoutePolicyAction::Permit {
            continue;
        }
        let comm_refs: Vec<&String> = if match_side {
            stmt.match_communities.iter().collect()
        } else {
            stmt.add_communities
                .iter()
                .chain(stmt.set_communities.iter())
                .collect()
        };
        for cref in comm_refs {
            if let Some(cl) = model.policy.community_lists.get(cref.as_str()) {
                for entry in &cl.entries {
                    if entry.action == AclAction::Permit {
                        for c in &entry.communities {
                            let clean = c.strip_prefix("target:").unwrap_or(c);
                            if clean.contains(':') {
                                rts.insert(clean.to_string());
                            }
                        }
                    }
                }
            } else {
                let clean = cref.strip_prefix("target:").unwrap_or(cref);
                if clean.contains(':') {
                    rts.insert(clean.to_string());
                }
            }
        }
    }
    rts
}

fn finalize_junos_vrf_leak_policies(
    auto_export_vrfs: &BTreeSet<String>,
    model: &mut NeutralConfig,
) {
    let vrf_names: Vec<String> = model.vrfs.keys().cloned().collect();
    let global_auto = auto_export_vrfs.contains(DEFAULT_VRF);
    for vrf_name in vrf_names {
        let (imp_map, exp_map) = model
            .vrfs
            .get(&vrf_name)
            .and_then(|v| v.leak_policy.as_deref())
            .map_or((None, None), |l| {
                (l.import_route_map.clone(), l.export_route_map.clone())
            });
        if let Some(imp_pol) = imp_map {
            let derived = collect_policy_route_targets(&imp_pol, model, true);
            if !derived.is_empty() {
                if let Some(vrf) = model.vrfs.get_mut(&vrf_name) {
                    vrf.import_route_targets.extend(derived.iter().cloned());
                }
                ensure_junos_vrf_leak(model, &vrf_name)
                    .import_route_targets
                    .extend(derived);
            }
        }
        if let Some(exp_pol) = exp_map {
            let derived = collect_policy_route_targets(&exp_pol, model, false);
            if !derived.is_empty() {
                if let Some(vrf) = model.vrfs.get_mut(&vrf_name) {
                    vrf.export_route_targets.extend(derived.iter().cloned());
                }
                ensure_junos_vrf_leak(model, &vrf_name)
                    .export_route_targets
                    .extend(derived);
            }
        }
        if (global_auto || auto_export_vrfs.contains(&vrf_name))
            && vrf_name != DEFAULT_VRF
            && let Some(vrf) = model.vrfs.get(&vrf_name).cloned()
        {
            let leak = ensure_junos_vrf_leak(model, &vrf_name);
            leak.import_route_targets.extend(vrf.import_route_targets);
            leak.export_route_targets.extend(vrf.export_route_targets);
        }
    }
}

fn finalize_static_routes(
    route_order: Vec<(String, IpPrefix)>,
    routes: &BTreeMap<(String, IpPrefix), RouteAccumulator>,
    static_defaults_resolve: &BTreeMap<String, bool>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for key in route_order {
        let Some(acc) = routes.get(&key) else {
            continue;
        };
        if acc.next_hops.is_empty() {
            continue;
        }
        let (vrf, prefix) = key;
        let admin_distance = acc.preference.map(|(ad, _)| ad);
        let tag = acc.tag.map(|(t, _)| t);
        let color = acc.color.map(|(c, _)| c);
        let color2 = acc.color2.map(|(c, _)| c);

        if let Some((_, pref_id)) = acc.preference {
            consumed.mark(pref_id);
        }
        if let Some((_, tag_id)) = acc.tag {
            consumed.mark(tag_id);
        }
        if let Some((_, color_id)) = acc.color {
            consumed.mark(color_id);
        }
        if let Some((_, color2_id)) = acc.color2 {
            consumed.mark(color2_id);
        }
        for &ap_id in &acc.as_path_nodes {
            consumed.mark(ap_id);
        }
        if let Some((true, res_id)) = acc.explicit_resolve {
            consumed.mark(res_id);
        }
        let vrf_default_resolve = static_defaults_resolve.get(&vrf).copied().unwrap_or(false);
        let resolves = acc.explicit_resolve.map_or(vrf_default_resolve, |(r, _)| r);

        for (next_hop, node_id, line_text) in &acc.next_hops {
            if vrf != DEFAULT_VRF {
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, &vrf),
                    context: format!("static_route {prefix} vrf"),
                    line_text: Some(line_text.clone()),
                });
            }
            let is_ip_nh = matches!(next_hop, StaticRouteNextHop::Ip { .. });
            model.routing.static_routes.push(StaticRoute {
                vrf: vrf.clone(),
                prefix,
                next_hop: next_hop.clone(),
                admin_distance,
                tag,
                track_id: None,
                as_path: acc.as_path.clone(),
                color,
                color2,
                no_resolve: is_ip_nh && !resolves,
            });
            consumed.mark(*node_id);
        }
    }
}

fn finalize_v4_filters(
    v4_filters: BTreeMap<String, FilterBuilder<Ipv4Prefix>>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (filter_name, builder) in v4_filters {
        let mut lines = Vec::new();
        for term_name in builder.term_order {
            let Some(term) = builder.terms.get(&term_name) else {
                continue;
            };
            let Some(action) = term.action else {
                continue;
            };
            for &id in &term.node_ids {
                consumed.mark(id);
                consumed
                    .record_definition(StructureId::new(StructureKind::Ipv4Acl, &filter_name), id);
            }
            lines.push(AclLine {
                name: Some(term_name),
                sequence: None,
                action,
                protocol: term.protocol,
                src_prefix: term.src_prefix,
                dst_prefix: term.dst_prefix,
                src_ports: term.src_ports.clone(),
                dst_ports: term.dst_ports.clone(),
                tcp_flags: term.tcp_flags,
                icmp_type: term.icmp_type,
                icmp_code: term.icmp_code,
                log: term.log,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: term.dscp_values.clone(),
                ttl: None,
                tracked: false,
                interface_match: (!term.interface_match.is_empty())
                    .then(|| term.interface_match.clone()),
            });
        }
        if !lines.is_empty() {
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::Ipv4Acl, &filter_name));
            model.security_mut().ipv4_acls.insert(
                filter_name.clone(),
                IpAccessList {
                    name: filter_name,
                    lines,
                },
            );
        }
    }
}

fn finalize_v6_filters(
    v6_filters: BTreeMap<String, FilterBuilder<Ipv6Prefix>>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (filter_name, builder) in v6_filters {
        let mut lines = Vec::new();
        for term_name in builder.term_order {
            let Some(term) = builder.terms.get(&term_name) else {
                continue;
            };
            let Some(action) = term.action else {
                continue;
            };
            for &id in &term.node_ids {
                consumed.mark(id);
                consumed
                    .record_definition(StructureId::new(StructureKind::Ipv6Acl, &filter_name), id);
            }
            lines.push(Ipv6AclLine {
                name: Some(term_name),
                sequence: None,
                action,
                protocol: term.protocol,
                src_prefix: term.src_prefix,
                dst_prefix: term.dst_prefix,
                src_ports: term.src_ports.clone(),
                dst_ports: term.dst_ports.clone(),
                tcp_flags: term.tcp_flags,
                icmp_type: term.icmp_type,
                icmp_code: term.icmp_code,
                log: term.log,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: term.dscp_values.clone(),
                ttl: None,
                tracked: false,
                interface_match: (!term.interface_match.is_empty())
                    .then(|| term.interface_match.clone()),
            });
        }
        if !lines.is_empty() {
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::Ipv6Acl, &filter_name));
            model.security_mut().ipv6_acls.insert(
                filter_name.clone(),
                Ipv6AccessList {
                    name: filter_name,
                    lines,
                },
            );
        }
    }
}

fn parse_junos_port_range(raw: &str) -> Option<PortRange> {
    if let Some((start_str, end_str)) = raw.split_once('-') {
        let start = canonicalize_port_token_cow(start_str).parse::<u16>().ok()?;
        let end = canonicalize_port_token_cow(end_str).parse::<u16>().ok()?;
        PortRange::new(start, end).ok()
    } else {
        let port = canonicalize_port_token_cow(raw).parse::<u16>().ok()?;
        Some(PortRange::single(port))
    }
}

fn parse_junos_tcp_flags(raw: &str) -> Option<TcpFlags> {
    let mut bits = 0_u8;
    for part in raw.split('|') {
        match part.trim().to_ascii_lowercase().as_str() {
            "syn" => bits |= TcpFlags::SYN,
            "ack" => bits |= TcpFlags::ACK,
            "fin" => bits |= TcpFlags::FIN,
            "rst" => bits |= TcpFlags::RST,
            "psh" => bits |= TcpFlags::PSH,
            "urg" => bits |= TcpFlags::URG,
            _ => return None,
        }
    }
    (bits != 0).then(|| TcpFlags::require_all(bits))
}

fn format_junos_tcp_flags(flags: TcpFlags) -> Option<String> {
    let bits = flags.value & flags.mask;
    let mut names = Vec::new();
    if bits & TcpFlags::SYN != 0 {
        names.push("syn");
    }
    if bits & TcpFlags::ACK != 0 {
        names.push("ack");
    }
    if bits & TcpFlags::FIN != 0 {
        names.push("fin");
    }
    if bits & TcpFlags::RST != 0 {
        names.push("rst");
    }
    if bits & TcpFlags::PSH != 0 {
        names.push("psh");
    }
    if bits & TcpFlags::URG != 0 {
        names.push("urg");
    }
    (!names.is_empty()).then(|| names.join("|"))
}

fn emit_interfaces(
    tree: &mut Tree,
    interfaces: &BTreeMap<String, NeutralInterface>,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    for iface in interfaces.values() {
        if let Some((phys, unit)) = iface.name.split_once('.') {
            emit_unit_interface(tree, phys, unit, iface, vendor_ext)?;
        } else {
            emit_physical_or_unsplit_interface(tree, iface, vendor_ext)?;
        }
    }
    Ok(())
}

fn emit_physical_or_unsplit_interface(
    tree: &mut Tree,
    iface: &NeutralInterface,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    let name = &iface.name;
    if let Some(desc) = &iface.description {
        let formatted = format_junos_token(desc);
        tree.add_child(
            tree.root,
            &format!("set interfaces {name} description {formatted}"),
            false,
            false,
        )?;
    }
    if !iface.enabled {
        tree.add_child(
            tree.root,
            &format!("set interfaces {name} disable"),
            false,
            false,
        )?;
    }
    match iface.snmp_trap_link_status() {
        Some(false) => {
            tree.add_child(
                tree.root,
                &format!("set interfaces {name} no-traps"),
                false,
                false,
            )?;
        }
        Some(true) => {
            tree.add_child(
                tree.root,
                &format!("set interfaces {name} traps"),
                false,
                false,
            )?;
        }
        None => {}
    }
    if let Some(mtu) = iface.mtu {
        tree.add_child(
            tree.root,
            &format!("set interfaces {name} mtu {mtu}"),
            false,
            false,
        )?;
    }
    if let Some(bundle) = &iface.bundle_id {
        if bundle.starts_with("reth") {
            tree.add_child(
                tree.root,
                &format!("set interfaces {name} gigether-options redundant-parent {bundle}"),
                false,
                false,
            )?;
        } else {
            let ae_name = if bundle.starts_with("ae") {
                bundle.to_string()
            } else if let Some(digits) = extract_trailing_digits(bundle) {
                format!("ae{digits}")
            } else {
                bundle.to_string()
            };
            tree.add_child(
                tree.root,
                &format!("set interfaces {name} ether-options 802.3ad {ae_name}"),
                false,
                false,
            )?;
        }
    }
    if iface.switchport_mode().is_none()
        && let Some(nv) = iface.native_vlan()
    {
        tree.add_child(
            tree.root,
            &format!("set interfaces {name} native-vlan-id {nv}"),
            false,
            false,
        )?;
    }

    emit_unit_families(tree, name, "0", iface, vendor_ext)?;
    Ok(())
}

fn emit_unit_interface(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    if let Some(desc) = &iface.description {
        let formatted = format_junos_token(desc);
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} description {formatted}"),
            false,
            false,
        )?;
    }
    if !iface.enabled {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} disable"),
            false,
            false,
        )?;
    }
    match iface.snmp_trap_link_status() {
        Some(false) => {
            tree.add_child(
                tree.root,
                &format!("set interfaces {phys} unit {unit} no-traps"),
                false,
                false,
            )?;
        }
        Some(true) => {
            tree.add_child(
                tree.root,
                &format!("set interfaces {phys} unit {unit} traps"),
                false,
                false,
            )?;
        }
        None => {}
    }
    if let Some(mtu) = iface.mtu {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet mtu {mtu}"),
            false,
            false,
        )?;
    }
    emit_unit_families(tree, phys, unit, iface, vendor_ext)?;
    emit_junos_unit_evpn_topo(tree, phys, unit, iface)?;
    Ok(())
}

fn emit_unit_families(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    emit_unit_l2_family(tree, phys, unit, iface)?;
    emit_unit_l3_and_filters(tree, phys, unit, iface, vendor_ext)
}

fn emit_unit_l2_family(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    if iface.switchport_mode().is_none()
        && let Some(vid) = iface.access_vlan()
    {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} vlan-id {vid}"),
            false,
            false,
        )?;
    }

    match iface.switchport_mode() {
        Some(SwitchportMode::Access) => {
            tree.add_child(
                tree.root,
                &format!(
                    "set interfaces {phys} unit {unit} family ethernet-switching interface-mode access"
                ),
                false,
                false,
            )?;
            if let Some(vid) = iface.access_vlan() {
                tree.add_child(
                    tree.root,
                    &format!(
                        "set interfaces {phys} unit {unit} family ethernet-switching vlan members {vid}"
                    ),
                    false,
                    false,
                )?;
            }
        }
        Some(SwitchportMode::Trunk) => {
            tree.add_child(
                tree.root,
                &format!(
                    "set interfaces {phys} unit {unit} family ethernet-switching interface-mode trunk"
                ),
                false,
                false,
            )?;
            if let Some(nv) = iface.native_vlan() {
                tree.add_child(
                    tree.root,
                    &format!(
                        "set interfaces {phys} unit {unit} family ethernet-switching native-vlan-id {nv}"
                    ),
                    false,
                    false,
                )?;
            }
            if let Some(vlans) = iface.allowed_vlans() {
                for vid in vlans {
                    tree.add_child(
                        tree.root,
                        &format!(
                            "set interfaces {phys} unit {unit} family ethernet-switching vlan members {vid}"
                        ),
                        false,
                        false,
                    )?;
                }
            }
        }
        Some(SwitchportMode::Routed) | None => {}
    }
    Ok(())
}

fn emit_unit_l3_and_filters(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    for addr in iface.ipv4_addresses() {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet address {addr}"),
            false,
            false,
        )?;
    }
    for addr in iface.ipv6_addresses() {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet6 address {addr}"),
            false,
            false,
        )?;
    }
    if let Some(acl) = iface.ingress_ipv4_acl() {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet filter input {acl}"),
            false,
            false,
        )?;
    }
    if let Some(acl) = iface.egress_ipv4_acl() {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet filter output {acl}"),
            false,
            false,
        )?;
    }
    if let Some(acl) = iface.ingress_ipv6_acl() {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet6 filter input {acl}"),
            false,
            false,
        )?;
    }
    if let Some(acl) = iface.egress_ipv6_acl() {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet6 filter output {acl}"),
            false,
            false,
        )?;
    }
    let default_fam = if iface.ipv4_addresses().is_empty()
        && (!iface.ipv6_addresses().is_empty()
            || iface.ingress_ipv6_acl().is_some()
            || iface.egress_ipv6_acl().is_some())
    {
        "inet6"
    } else {
        "inet"
    };
    if let Some(grp) = vendor_ext.and_then(|e| e.data().interface_filter_groups.get(&iface.name)) {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family {default_fam} filter group {grp}"),
            false,
            false,
        )?;
    }
    match iface.urpf_mode() {
        Some(UrpfMode::Strict) => {
            tree.add_child(
                tree.root,
                &format!("set interfaces {phys} unit {unit} family {default_fam} rpf-check"),
                false,
                false,
            )?;
        }
        Some(UrpfMode::Loose) => {
            tree.add_child(
                tree.root,
                &format!(
                    "set interfaces {phys} unit {unit} family {default_fam} rpf-check mode loose"
                ),
                false,
                false,
            )?;
        }
        Some(UrpfMode::Disabled) | None => {}
    }

    Ok(())
}

fn emit_vlans(tree: &mut Tree, vlans: &BTreeMap<u16, NeutralVlan>) -> Result<(), RenderError> {
    for vlan in vlans.values() {
        let vlan_name = vlan
            .name
            .clone()
            .unwrap_or_else(|| format!("vlan{}", vlan.id));
        tree.add_child(
            tree.root,
            &format!("set vlans {vlan_name} vlan-id {}", vlan.id),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_global_static_routes(tree: &mut Tree, routes: &[StaticRoute]) -> Result<(), RenderError> {
    for route in routes {
        if route.vrf != DEFAULT_VRF {
            continue;
        }
        emit_single_static_route(tree, None, route)?;
    }
    Ok(())
}

fn emit_vrf_static_routes(
    tree: &mut Tree,
    vrf_name: &str,
    static_routes: &[StaticRoute],
) -> Result<(), RenderError> {
    for route in static_routes {
        if route.vrf == vrf_name {
            emit_single_static_route(tree, Some(vrf_name), route)?;
        }
    }
    Ok(())
}

fn emit_routing_instances(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vrf in model.vrfs.values() {
        let name = &vrf.name;
        if is_junos_non_default_rib_name(name) {
            emit_vrf_static_routes(tree, name, &model.routing.static_routes)?;
            continue;
        }
        tree.add_child(
            tree.root,
            &format!("set routing-instances {name} instance-type virtual-router"),
            false,
            false,
        )?;
        if let Some(desc) = &vrf.description {
            let formatted = format_junos_token(desc);
            tree.add_child(
                tree.root,
                &format!("set routing-instances {name} description {formatted}"),
                false,
                false,
            )?;
        }
        if let Some(rd) = &vrf.route_distinguisher {
            tree.add_child(
                tree.root,
                &format!("set routing-instances {name} route-distinguisher {rd}"),
                false,
                false,
            )?;
        }
        if !vrf.import_route_targets.is_empty()
            && vrf.import_route_targets == vrf.export_route_targets
        {
            for rt in &vrf.import_route_targets {
                tree.add_child(
                    tree.root,
                    &format!("set routing-instances {name} vrf-target target:{rt}"),
                    false,
                    false,
                )?;
            }
        } else {
            for rt in &vrf.import_route_targets {
                tree.add_child(
                    tree.root,
                    &format!("set routing-instances {name} vrf-target import target:{rt}"),
                    false,
                    false,
                )?;
            }
            for rt in &vrf.export_route_targets {
                tree.add_child(
                    tree.root,
                    &format!("set routing-instances {name} vrf-target export target:{rt}"),
                    false,
                    false,
                )?;
            }
        }
        if let Some(leak) = vrf.leak_policy.as_deref() {
            emit_junos_vrf_leak_lines(tree, name, leak)?;
        }
        for iface in model.interfaces.values() {
            if iface.vrf() == Some(name.as_str()) {
                let junos_if = if iface.name.contains('.') {
                    iface.name.clone()
                } else {
                    format!("{}.0", iface.name)
                };
                tree.add_child(
                    tree.root,
                    &format!("set routing-instances {name} interface {junos_if}"),
                    false,
                    false,
                )?;
            }
        }
        emit_vrf_static_routes(tree, name, &model.routing.static_routes)?;
        for bgp in model
            .routing
            .bgp_processes
            .iter()
            .filter(|p| p.vrf == *name)
        {
            emit_junos_bgp_aggregates(
                tree,
                &format!("set routing-instances {name} routing-options"),
                &bgp.aggregates,
            )?;
        }
    }
    Ok(())
}

fn emit_junos_vrf_leak_lines(
    tree: &mut Tree,
    name: &str,
    leak: &VrfLeakConfig,
) -> Result<(), RenderError> {
    if let Some(imp) = &leak.import_route_map {
        tree.add_child(
            tree.root,
            &format!("set routing-instances {name} vrf-import {imp}"),
            false,
            false,
        )?;
    }
    if let Some(exp) = &leak.export_route_map {
        tree.add_child(
            tree.root,
            &format!("set routing-instances {name} vrf-export {exp}"),
            false,
            false,
        )?;
    }
    if !leak.import_route_targets.is_empty()
        || !leak.export_route_targets.is_empty()
        || leak.import_route_map.is_some()
        || leak.export_route_map.is_some()
    {
        tree.add_child(
            tree.root,
            &format!("set routing-instances {name} routing-options auto-export"),
            false,
            false,
        )?;
    }
    Ok(())
}

fn emit_junos_evpn_vnis(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let Some(vxlan_vnis) = model.vxlan_vnis() else {
        return Ok(());
    };
    if vxlan_vnis.is_empty() {
        return Ok(());
    }
    if let Some(src) = vxlan_vnis
        .values()
        .find_map(|cfg| cfg.source_interface.as_deref())
    {
        tree.add_child(
            tree.root,
            &format!("set switch-options vtep-source-interface {src}"),
            false,
            false,
        )?;
    }
    for cfg in vxlan_vnis.values() {
        if cfg.is_l3 {
            if let Some(vrf) = &cfg.vrf {
                tree.add_child(
                    tree.root,
                    &format!(
                        "set routing-instances {vrf} protocols evpn ip-prefix-routes vni {}",
                        cfg.vni
                    ),
                    false,
                    false,
                )?;
            }
        } else if let Some(vid) = cfg.vlan {
            let vlan_name = model
                .vlans()
                .and_then(|m| m.get(&vid))
                .and_then(|v| v.name.clone())
                .unwrap_or_else(|| format!("vlan{vid}"));
            tree.add_child(
                tree.root,
                &format!("set vlans {vlan_name} vxlan vni {}", cfg.vni),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

fn emit_single_static_route(
    tree: &mut Tree,
    vrf: Option<&str>,
    route: &StaticRoute,
) -> Result<(), RenderError> {
    let base = match (vrf, route.prefix) {
        (None, IpPrefix::V4(p)) => format!("set routing-options static route {p}"),
        (None, IpPrefix::V6(p)) => {
            format!("set routing-options rib inet6.0 static route {p}")
        }
        (Some(rib), p) if is_junos_non_default_rib_name(rib) => {
            format!("set routing-options rib {rib} static route {p}")
        }
        (Some(v), IpPrefix::V4(p)) => {
            format!("set routing-instances {v} routing-options static route {p}")
        }
        (Some(v), IpPrefix::V6(p)) => {
            format!("set routing-instances {v} routing-options rib {v}.inet6.0 static route {p}")
        }
    };

    let nh_line = match &route.next_hop {
        StaticRouteNextHop::Ip { address } | StaticRouteNextHop::InterfaceAndIp { address, .. } => {
            format!("{base} next-hop {address}")
        }
        StaticRouteNextHop::Interface { interface } => format!("{base} next-hop {interface}"),
        StaticRouteNextHop::Discard => format!("{base} discard"),
        StaticRouteNextHop::NextVrf { vrf: target_vrf } => {
            return Err(RenderError::UnsupportedFeature {
                platform: Platform::JuniperJunos,
                feature: format!("next-vrf static route ({target_vrf})"),
            });
        }
    };
    tree.add_child(tree.root, &nh_line, false, false)?;

    if let Some(ad) = route.admin_distance {
        tree.add_child(tree.root, &format!("{base} preference {ad}"), false, false)?;
    }
    if let Some(tag) = route.tag {
        tree.add_child(tree.root, &format!("{base} tag {tag}"), false, false)?;
    }
    if let Some(c) = route.color {
        tree.add_child(tree.root, &format!("{base} color {c}"), false, false)?;
    }
    if let Some(c2) = route.color2 {
        tree.add_child(tree.root, &format!("{base} color2 {c2}"), false, false)?;
    }
    if !route.as_path.is_empty() {
        let asns = route
            .as_path
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        tree.add_child(
            tree.root,
            &format!("{base} as-path path \"{asns}\""),
            false,
            false,
        )?;
    }
    if matches!(route.next_hop, StaticRouteNextHop::Ip { .. }) && !route.no_resolve {
        tree.add_child(tree.root, &format!("{base} resolve"), false, false)?;
    }
    Ok(())
}

fn emit_ipv4_filters(
    tree: &mut Tree,
    acls: &BTreeMap<String, IpAccessList>,
) -> Result<(), RenderError> {
    for acl in acls.values() {
        for (idx, line) in acl.lines.iter().enumerate() {
            let term = term_name_for_line(line.name.as_deref(), line.sequence, idx);
            let base = format!("set firewall family inet filter {} term {term}", acl.name);
            if line.protocol != IpProtocol::Any {
                tree.add_child(
                    tree.root,
                    &format!("{base} from protocol {}", line.protocol),
                    false,
                    false,
                )?;
            }
            if let Some(src) = line.src_prefix {
                tree.add_child(
                    tree.root,
                    &format!("{base} from source-address {src}"),
                    false,
                    false,
                )?;
            }
            if let Some(dst) = line.dst_prefix {
                tree.add_child(
                    tree.root,
                    &format!("{base} from destination-address {dst}"),
                    false,
                    false,
                )?;
            }
            emit_common_term_lines(
                tree,
                &base,
                &line.src_ports,
                &line.dst_ports,
                line.tcp_flags,
                line.icmp_type,
                line.icmp_code,
                &line.dscps,
                line.interface_match.as_ref(),
                line.log,
                line.action,
            )?;
        }
    }
    Ok(())
}

fn emit_ipv6_filters(
    tree: &mut Tree,
    acls: &BTreeMap<String, Ipv6AccessList>,
) -> Result<(), RenderError> {
    for acl in acls.values() {
        for (idx, line) in acl.lines.iter().enumerate() {
            let term = term_name_for_line(line.name.as_deref(), line.sequence, idx);
            let base = format!("set firewall family inet6 filter {} term {term}", acl.name);
            if line.protocol != IpProtocol::Any {
                tree.add_child(
                    tree.root,
                    &format!("{base} from next-header {}", line.protocol),
                    false,
                    false,
                )?;
            }
            if let Some(src) = line.src_prefix {
                tree.add_child(
                    tree.root,
                    &format!("{base} from source-address {src}"),
                    false,
                    false,
                )?;
            }
            if let Some(dst) = line.dst_prefix {
                tree.add_child(
                    tree.root,
                    &format!("{base} from destination-address {dst}"),
                    false,
                    false,
                )?;
            }
            emit_common_term_lines(
                tree,
                &base,
                &line.src_ports,
                &line.dst_ports,
                line.tcp_flags,
                line.icmp_type,
                line.icmp_code,
                &line.dscps,
                line.interface_match.as_ref(),
                line.log,
                line.action,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_common_term_lines(
    tree: &mut Tree,
    base: &str,
    src_ports: &[PortRange],
    dst_ports: &[PortRange],
    tcp_flags: Option<TcpFlags>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    dscps: &[u8],
    interface_match: Option<&FilterInterfaceMatch>,
    log: bool,
    action: AclAction,
) -> Result<(), RenderError> {
    for port in src_ports {
        tree.add_child(
            tree.root,
            &format!("{base} from source-port {port}"),
            false,
            false,
        )?;
    }
    for port in dst_ports {
        tree.add_child(
            tree.root,
            &format!("{base} from destination-port {port}"),
            false,
            false,
        )?;
    }
    if let Some(flags) = tcp_flags
        && let Some(formatted) = format_junos_tcp_flags(flags)
    {
        tree.add_child(
            tree.root,
            &format!("{base} from tcp-flags {formatted}"),
            false,
            false,
        )?;
    }
    if let Some(t) = icmp_type {
        tree.add_child(
            tree.root,
            &format!("{base} from icmp-type {t}"),
            false,
            false,
        )?;
    }
    if let Some(c) = icmp_code {
        tree.add_child(
            tree.root,
            &format!("{base} from icmp-code {c}"),
            false,
            false,
        )?;
    }
    emit_term_dscp_and_interface_lines(tree, base, dscps, interface_match)?;
    if log {
        tree.add_child(tree.root, &format!("{base} then log"), false, false)?;
    }
    let action_str = match action {
        AclAction::Permit => "accept",
        AclAction::Deny => "discard",
    };
    tree.add_child(
        tree.root,
        &format!("{base} then {action_str}"),
        false,
        false,
    )?;
    Ok(())
}

fn emit_term_dscp_and_interface_lines(
    tree: &mut Tree,
    base: &str,
    dscps: &[u8],
    interface_match: Option<&FilterInterfaceMatch>,
) -> Result<(), RenderError> {
    if dscps.len() == 1 {
        tree.add_child(
            tree.root,
            &format!("{base} from dscp {}", format_junos_dscp_value(dscps[0])),
            false,
            false,
        )?;
    } else if dscps.len() > 1 {
        let joined = dscps
            .iter()
            .map(|&d| format_junos_dscp_value(d))
            .collect::<Vec<_>>()
            .join(" ");
        tree.add_child(
            tree.root,
            &format!("{base} from dscp [ {joined} ]"),
            false,
            false,
        )?;
    }
    let Some(im) = interface_match else {
        return Ok(());
    };
    for iface in &im.interfaces {
        tree.add_child(
            tree.root,
            &format!("{base} from interface {iface}"),
            false,
            false,
        )?;
    }
    for &g in &im.interface_groups {
        tree.add_child(
            tree.root,
            &format!("{base} from interface-group {g}"),
            false,
            false,
        )?;
    }
    for g in &im.named_interface_groups {
        tree.add_child(
            tree.root,
            &format!("{base} from interface-group {g}"),
            false,
            false,
        )?;
    }
    for &g in &im.interface_group_except {
        tree.add_child(
            tree.root,
            &format!("{base} from interface-group-except {g}"),
            false,
            false,
        )?;
    }
    for g in &im.named_interface_group_except {
        tree.add_child(
            tree.root,
            &format!("{base} from interface-group-except {g}"),
            false,
            false,
        )?;
    }
    Ok(())
}

fn term_name_for_line(name: Option<&str>, sequence: Option<u32>, idx: usize) -> String {
    if let Some(n) = name {
        n.to_string()
    } else if let Some(seq) = sequence {
        format!("term-{seq}")
    } else {
        format!("term-{}", idx + 1)
    }
}

fn extract_trailing_digits(s: &str) -> Option<&str> {
    let idx = s.rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
    let digits = &s[idx..];
    (!digits.is_empty()).then_some(digits)
}

// ---------------------------------------------------------------------------
// Junos Routing lowering, finalization, and emission (OSPF, BGP, Policies)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_lines)]
fn lower_policy_options_tokens(
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
    consumed: &mut ConsumedNodes,
) -> bool {
    match rest {
        ["prefix-list", name, "apply-path", path_parts @ ..] if !path_parts.is_empty() => {
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::PrefixList, *name));
            state
                .prefix_list_apply_paths
                .push(((*name).to_string(), path_parts.join(" ")));
            // Preserve `apply-path` line in residual for lossless round-tripping (#8577).
            false
        }
        ["prefix-list", name, cidr] => {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::PrefixList, *name));
            consumed.record_definition(StructureId::new(StructureKind::PrefixList, *name), node_id);
            model
                .policy_mut()
                .prefix_lists
                .entry((*name).to_string())
                .or_insert_with(|| PrefixList {
                    name: (*name).to_string(),
                    entries: Vec::new(),
                })
                .entries
                .push(PrefixListEntry {
                    sequence: None,
                    action: AclAction::Permit,
                    prefix,
                    min_prefix_len: None,
                    max_prefix_len: None,
                });
            true
        }
        ["community", name, "members", comm_parts @ ..] if !comm_parts.is_empty() => {
            consumed.record_definition(
                StructureId::new(StructureKind::CommunityList, *name),
                node_id,
            );
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::CommunityList, *name));
            let cl = model
                .policy_mut()
                .community_lists
                .entry((*name).to_string())
                .or_insert_with(|| CommunityList {
                    name: (*name).to_string(),
                    expanded: false,
                    entries: Vec::new(),
                });
            let mut any_regex = false;
            for &raw_comm in comm_parts {
                let cleaned = raw_comm.trim_matches(|c| c == '[' || c == ']');
                if cleaned.is_empty() {
                    continue;
                }
                if is_junos_community_regex_expr(cleaned) {
                    cl.expanded = true;
                    any_regex = true;
                    let translated = translate_junos_community_regex(cleaned);
                    cl.entries.push(CommunityListEntry {
                        action: AclAction::Permit,
                        communities: vec![translated],
                    });
                } else {
                    cl.entries.push(CommunityListEntry {
                        action: AclAction::Permit,
                        communities: vec![cleaned.to_string()],
                    });
                }
            }
            // Leave regex/bracketed community lines in residual so original Junos syntax
            // round-trips losslessly while `CommunityList` holds the translated Rust regex (#1792).
            !any_regex && comm_parts.len() == 1
        }
        ["as-path", name, regex] => {
            consumed.record_definition(
                StructureId::new(StructureKind::AsPathAccessList, *name),
                node_id,
            );
            model
                .policy_mut()
                .as_path_lists
                .entry((*name).to_string())
                .or_insert_with(|| AsPathAccessList {
                    name: (*name).to_string(),
                    entries: Vec::new(),
                })
                .entries
                .push(AsPathAccessListEntry {
                    action: AclAction::Permit,
                    regex: (*regex).to_string(),
                });
            true
        }
        ["condition", cond_name, "if-route-exists", cond_rest @ ..] if !cond_rest.is_empty() => {
            lower_policy_condition_tokens(cond_name, cond_rest, line_text, node_id, model, state);
            false
        }
        [
            "policy-statement",
            pol_name,
            "term",
            term_name,
            term_rest @ ..,
        ] => {
            lower_policy_statement_term(
                pol_name, term_name, term_rest, line_text, node_id, model, state,
            );
            // Consumed in finalize_policies once term action is verified.
            false
        }
        ["policy-statement", pol_name, dir @ ("from" | "then"), ..] => {
            let term_rest = &rest[2..];
            let _ = dir;
            lower_policy_statement_term(
                pol_name,
                "__policy_default__",
                term_rest,
                line_text,
                node_id,
                model,
                state,
            );
            false
        }
        _ => false,
    }
}

fn lower_policy_condition_tokens(
    cond_name: &str,
    cond_rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) {
    let mut rest = cond_rest;
    if let ["address-family", "inet" | "inet6", tail @ ..] = rest {
        rest = tail;
    }
    let mut parsed_pfx: Option<IpPrefix> = None;
    let mut parsed_vrf: Option<String> = None;
    let mut idx = 0;
    let mut ok = true;
    while idx < rest.len() {
        match rest[idx] {
            "address" => {
                if let Some(p_s) = rest.get(idx + 1)
                    && let Ok(pfx) = p_s.parse::<IpPrefix>()
                {
                    parsed_pfx = Some(pfx.canonical());
                    idx += 2;
                } else {
                    ok = false;
                    break;
                }
            }
            "table" => {
                if let Some(&tbl_s) = rest.get(idx + 1) {
                    let (vrf, _) = resolve_junos_rib_table(DEFAULT_VRF, tbl_s);
                    if vrf != DEFAULT_VRF && !is_junos_non_default_rib_name(&vrf) {
                        model.structure_references_mut().push(StructureRef {
                            target: StructureId::new(StructureKind::Vrf, &vrf),
                            context: format!("policy-options condition {cond_name} table"),
                            line_text: Some(line_text.to_string()),
                        });
                    }
                    parsed_vrf = Some(vrf);
                    idx += 2;
                } else {
                    ok = false;
                    break;
                }
            }
            tok => {
                if parsed_pfx.is_none()
                    && let Ok(pfx) = tok.parse::<IpPrefix>()
                {
                    parsed_pfx = Some(pfx.canonical());
                    idx += 1;
                } else {
                    ok = false;
                    break;
                }
            }
        }
    }
    if ok && (parsed_pfx.is_some() || parsed_vrf.is_some()) {
        let cb = state.conditions.entry(cond_name.to_string()).or_default();
        if let Some(pfx) = parsed_pfx {
            cb.prefix = Some(pfx);
        }
        if let Some(vrf) = parsed_vrf {
            cb.vrf = Some(vrf);
        }
        cb.node_ids.push(node_id);
    }
}

fn finalize_conditions(
    conditions: BTreeMap<String, JunosConditionBuilder>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (cond_name, cb) in conditions {
        let Some(prefix) = cb.prefix else {
            continue;
        };
        let sid = StructureId::new(StructureKind::RouteCondition, &cond_name);
        model.defined_structures_mut().insert(sid.clone());
        for &nid in &cb.node_ids {
            consumed.mark(nid);
            consumed.record_definition(sid.clone(), nid);
        }
        model.policy_mut().route_conditions.insert(
            cond_name.clone(),
            RouteExistenceCondition {
                name: cond_name,
                prefix,
                vrf: cb.vrf.unwrap_or_else(|| DEFAULT_VRF.to_string()),
            },
        );
    }
}

fn parse_junos_metric_expression(tokens: &[&str]) -> Option<(Option<u32>, Option<i64>)> {
    let mut mult: Option<u32> = None;
    let mut offset: Option<i64> = None;
    let mut idx = 0;
    while idx < tokens.len() {
        match tokens[idx] {
            "metric" => idx += 1,
            "multiplier" => {
                let m = tokens.get(idx + 1)?.parse::<u32>().ok()?;
                mult = Some(m);
                idx += 2;
            }
            "offset" => {
                let raw = tokens.get(idx + 1)?;
                let stripped = raw.strip_prefix('+').unwrap_or(raw);
                let o = stripped.parse::<i64>().ok()?;
                offset = Some(o);
                idx += 2;
            }
            _ => return None,
        }
    }
    (mult.is_some() || offset.is_some()).then_some((mult, offset))
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn lower_policy_statement_term(
    pol_name: &str,
    term_name: &str,
    term_rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) {
    let pol = state.policies.entry(pol_name.to_string()).or_default();
    if !pol.terms.contains_key(term_name) {
        pol.term_order.push(term_name.to_string());
    }
    let term = pol.terms.entry(term_name.to_string()).or_default();
    let matched = match term_rest {
        ["from", "prefix-list", pl] => {
            term.match_prefix_lists.push((*pl).to_string());
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::PrefixList, *pl),
                context: format!("policy-statement {pol_name} term {term_name}"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["from", "route-filter", prefix_s, rf_rest @ ..] => {
            if let Some(entry) = parse_junos_route_filter(prefix_s, rf_rest) {
                term.route_filters.push(entry);
            }
            // Keep `from route-filter` in residual for lossless round-tripping (#2972).
            false
        }
        ["from", "prefix-list-filter", pl, match_type, plf_tail @ ..] => {
            let inline_action = match plf_tail {
                ["accept"] => Some(RoutePolicyAction::Permit),
                ["reject"] => Some(RoutePolicyAction::Deny),
                _ => None,
            };
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::PrefixList, *pl),
                context: format!("policy-statement {pol_name} term {term_name}"),
                line_text: Some(line_text.to_string()),
            });
            term.prefix_list_filters.push(JunosPrefixListFilterEntry {
                prefix_list_name: (*pl).to_string(),
                match_type: (*match_type).to_string(),
                inline_action,
            });
            // Keep `from prefix-list-filter` in residual for lossless round-tripping (#2972).
            false
        }
        ["from", "color", color_s] => {
            if let Ok(c) = color_s.parse::<u32>() {
                term.match_color = Some(c);
                true
            } else {
                false
            }
        }
        ["from", "color2", color_s] => {
            if let Ok(c) = color_s.parse::<u32>() {
                term.match_color2 = Some(c);
                true
            } else {
                false
            }
        }
        ["then", "color", color_s] => {
            if let Ok(c) = color_s.parse::<u32>() {
                term.set_color = Some(c);
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "color2", color_s] => {
            if let Ok(c) = color_s.parse::<u32>() {
                term.set_color2 = Some(c);
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["from", "community", cl] => {
            term.match_communities.push((*cl).to_string());
            true
        }
        ["from", "as-path", ap] => {
            term.match_as_path_lists.push((*ap).to_string());
            true
        }
        ["from", "condition", cond_toks @ ..] if !cond_toks.is_empty() => {
            let mut any = false;
            for &raw in cond_toks {
                let cleaned = raw.trim_matches(|c| c == '[' || c == ']');
                if !cleaned.is_empty() {
                    term.match_conditions.push(cleaned.to_string());
                    model.structure_references_mut().push(StructureRef {
                        target: StructureId::new(StructureKind::RouteCondition, cleaned),
                        context: format!("policy-statement {pol_name} term {term_name}"),
                        line_text: Some(line_text.to_string()),
                    });
                    any = true;
                }
            }
            any
        }
        ["from", "protocol", proto_toks @ ..] if !proto_toks.is_empty() => {
            let mut any = false;
            let mut all_ok = true;
            for &raw in proto_toks {
                let cleaned = raw
                    .trim_matches(|c| c == '[' || c == ']')
                    .to_ascii_lowercase();
                if cleaned.is_empty() {
                    continue;
                }
                if matches!(
                    cleaned.as_str(),
                    "bgp"
                        | "direct"
                        | "connected"
                        | "static"
                        | "ospf"
                        | "ospf2"
                        | "ospf3"
                        | "isis"
                        | "evpn"
                        | "aggregate"
                        | "local"
                        | "rip"
                        | "eigrp"
                        | "pim"
                ) {
                    term.match_protocols.push(cleaned);
                    any = true;
                } else {
                    all_ok = false;
                }
            }
            any && all_ok
        }
        ["then", "accept"] => {
            term.action = Some(RoutePolicyAction::Permit);
            true
        }
        ["then", "reject"] => {
            term.action = Some(RoutePolicyAction::Deny);
            true
        }
        ["then", "default-action", "accept"] => {
            term.set_default_action = Some(RoutePolicyAction::Permit);
            term.has_then_mutation = true;
            true
        }
        ["then", "default-action", "reject"] => {
            term.set_default_action = Some(RoutePolicyAction::Deny);
            term.has_then_mutation = true;
            true
        }
        ["then", "local-preference", "add", delta_s] => {
            if let Ok(delta) = delta_s.parse::<u32>() {
                term.set_local_preference_op = Some(MetricOp::Add(delta));
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "local-preference", "subtract", delta_s] => {
            if let Ok(delta) = delta_s.parse::<u32>() {
                term.set_local_preference_op = Some(MetricOp::Subtract(delta));
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "local-preference", lp_s] => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                term.set_local_preference = Some(lp);
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "metric", "expression", expr_tail @ ..] if !expr_tail.is_empty() => {
            if let Some((mult, offset)) = parse_junos_metric_expression(expr_tail) {
                term.set_metric_multiplier = mult;
                term.set_metric_offset = offset;
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "metric", "add", delta_s] => {
            if let Ok(delta) = delta_s.parse::<u32>() {
                term.set_metric_op = Some(MetricOp::Add(delta));
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "metric", "subtract", delta_s] => {
            if let Ok(delta) = delta_s.parse::<u32>() {
                term.set_metric_op = Some(MetricOp::Subtract(delta));
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "metric", med_s] => {
            if let Ok(med) = med_s.parse::<u32>() {
                term.set_metric = Some(med);
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "next-hop", "self"] => {
            term.set_next_hop_self = true;
            term.has_then_mutation = true;
            true
        }
        ["then", "next-hop", nh_s] => {
            if let Ok(nh) = nh_s.parse::<IpAddr>() {
                term.set_next_hop = Some(nh);
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "as-path-prepend", asns_s] => {
            let parsed: Option<Vec<u32>> = asns_s
                .split_whitespace()
                .map(|t| t.parse::<u32>().ok())
                .collect();
            if let Some(list) = parsed
                && !list.is_empty()
            {
                term.set_as_path_prepend = list;
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "community", "add", comm] => {
            term.community_ops
                .push(JunosCommunityOp::Add((*comm).to_string()));
            term.has_then_mutation = true;
            true
        }
        ["then", "community", "set", comm] => {
            term.community_ops
                .push(JunosCommunityOp::Set((*comm).to_string()));
            term.has_then_mutation = true;
            true
        }
        ["then", "community", "delete", comm] => {
            term.community_ops
                .push(JunosCommunityOp::Delete((*comm).to_string()));
            term.has_then_mutation = true;
            true
        }
        ["then", "origin", origin_s] => {
            let origin = match *origin_s {
                "igp" => Some(BgpOrigin::Igp),
                "egp" => Some(BgpOrigin::Egp),
                "incomplete" => Some(BgpOrigin::Incomplete),
                _ => None,
            };
            if let Some(o) = origin {
                term.set_origin = Some(o);
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "tag", tag_s] => {
            if let Ok(tag) = tag_s.parse::<u32>() {
                term.set_tag = Some(tag);
                term.has_then_mutation = true;
                true
            } else {
                false
            }
        }
        ["then", "next", "term"] => {
            term.next_term = true;
            true
        }
        ["then", "next", "policy"] => {
            term.next_policy = true;
            true
        }
        ["from", "policy", "(", "!", callee, ")"] | ["from", "policy", "!", callee] => {
            term.match_policies.push(format!("! {callee}"));
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *callee),
                context: format!("policy-statement {pol_name} term {term_name}"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["from", "policy", pol_toks @ ..] if !pol_toks.is_empty() => {
            let joined = pol_toks.join(" ");
            let is_expr = joined.contains("||") || joined.contains("&&") || joined.contains('(');
            if is_expr {
                term.match_policies.push(format!("expr:{joined}"));
                let mut cur = String::new();
                for ch in joined.chars() {
                    if ch.is_whitespace() || matches!(ch, '(' | ')' | '!' | '&' | '|' | '[' | ']') {
                        if !cur.is_empty() {
                            model.structure_references_mut().push(StructureRef {
                                target: StructureId::new(StructureKind::RoutePolicy, &cur),
                                context: format!("policy-statement {pol_name} term {term_name}"),
                                line_text: Some(line_text.to_string()),
                            });
                            cur.clear();
                        }
                    } else {
                        cur.push(ch);
                    }
                }
                if !cur.is_empty() {
                    model.structure_references_mut().push(StructureRef {
                        target: StructureId::new(StructureKind::RoutePolicy, &cur),
                        context: format!("policy-statement {pol_name} term {term_name}"),
                        line_text: Some(line_text.to_string()),
                    });
                }
                true
            } else {
                let mut any = false;
                for &raw in pol_toks {
                    let cleaned = raw.trim_matches(|c| c == '[' || c == ']');
                    if !cleaned.is_empty() {
                        term.match_policies.push(cleaned.to_string());
                        model.structure_references_mut().push(StructureRef {
                            target: StructureId::new(StructureKind::RoutePolicy, cleaned),
                            context: format!("policy-statement {pol_name} term {term_name}"),
                            line_text: Some(line_text.to_string()),
                        });
                        any = true;
                    }
                }
                any
            }
        }
        ["from", "instance", inst] => {
            // Treat Junos `master` routing-instance name as an alias for DEFAULT_VRF (#6398).
            let canonical = if *inst == "master" {
                DEFAULT_VRF
            } else {
                *inst
            };
            if canonical != DEFAULT_VRF {
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, canonical),
                    context: format!("policy-statement {pol_name} term {term_name} from instance"),
                    line_text: Some(line_text.to_string()),
                });
            }
            term.match_instances.push((*inst).to_string());
            true
        }
        _ => {
            if !matches!(
                term_rest,
                ["from", "route-filter" | "prefix-list-filter", ..]
            ) {
                term.has_unrecognized_line = true;
            }
            false
        }
    };
    if matched {
        term.node_ids.push(node_id);
    }
}

fn lower_junos_ospf_pref_and_area_range(
    rest: &[&str],
    ospf: &mut OspfProcess,
    _model: &mut NeutralConfig,
) -> bool {
    match rest {
        ["preference", ad_s] => {
            if let Ok(ad) = ad_s.parse::<u8>() {
                ospf.advanced_mut().admin_distance = Some(ad);
                return true;
            }
            false
        }
        ["external-preference", ad_s] => {
            if let Ok(ad) = ad_s.parse::<u8>() {
                ospf.advanced_mut().external_admin_distance = Some(ad);
                return true;
            }
            false
        }
        ["area", area_s, "area-range", pfx_s, tail @ ..] => {
            let (Some(area_id), Ok(pfx)) = (parse_ospf_area(area_s), pfx_s.parse::<Ipv4Prefix>())
            else {
                return false;
            };
            let mut set_restrict = false;
            let mut override_metric: Option<u32> = None;
            let mut idx = 0;
            while idx < tail.len() {
                match tail[idx] {
                    "restrict" => {
                        set_restrict = true;
                        idx += 1;
                    }
                    "override-metric" => {
                        let Some(val) = tail.get(idx + 1).and_then(|s| s.parse::<u32>().ok())
                        else {
                            return false;
                        };
                        override_metric = Some(val);
                        idx += 2;
                    }
                    _ => return false,
                }
            }
            let canonical = pfx.canonical();
            ospf.areas.entry(area_id).or_insert(OspfArea {
                id: area_id,
                stub: false,
                nssa: false,
            });
            let adv = ospf.advanced_mut();
            if let Some(existing) = adv
                .area_ranges
                .iter_mut()
                .find(|r| r.area_id == area_id && r.prefix == canonical)
            {
                if set_restrict {
                    existing.not_advertise = true;
                }
                if let Some(m) = override_metric {
                    existing.cost = Some(m);
                }
            } else {
                adv.area_ranges.push(OspfAreaRange {
                    area_id,
                    prefix: canonical,
                    not_advertise: set_restrict,
                    cost: override_metric,
                });
            }
            true
        }
        _ => false,
    }
}

fn lower_ospf_tokens(
    rest: &[&str],
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    let ospf = state
        .ospf
        .get_or_insert_with(|| OspfProcess::new(DEFAULT_VRF));
    let disabled = state
        .ospf_disabled_interfaces
        .entry(DEFAULT_VRF.to_string())
        .or_default();
    lower_ospf_tokens_for_process(rest, ospf, disabled, model)
}

fn lower_vrf_ospf_tokens(
    vrf_name: &str,
    rest: &[&str],
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    if matches!(rest, ["auto-export"] | ["auto-export", ..]) {
        if vrf_name != DEFAULT_VRF {
            ensure_vrf(model, vrf_name);
            ensure_junos_vrf_leak(model, vrf_name);
        }
        state.auto_export_vrfs.insert(vrf_name.to_string());
        return true;
    }
    if let ["static", "defaults", def_opt] = rest {
        match *def_opt {
            "resolve" => {
                state
                    .static_defaults_resolve
                    .insert(vrf_name.to_string(), true);
                return false;
            }
            "no-resolve" => {
                state
                    .static_defaults_resolve
                    .insert(vrf_name.to_string(), false);
                return false;
            }
            _ => {}
        }
    }
    if vrf_name != DEFAULT_VRF {
        match rest {
            ["router-id", ip_s] => {
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    state.vrf_router_id.insert(vrf_name.to_string(), ip);
                }
                return false;
            }
            ["autonomous-system", asn_s, ..] => {
                if let Ok(asn) = asn_s.parse::<u32>() {
                    state
                        .vrf_autonomous_system
                        .insert(vrf_name.to_string(), asn);
                }
                return false;
            }
            _ => {}
        }
    }
    if vrf_name == DEFAULT_VRF {
        return lower_ospf_tokens(rest, model, state);
    }
    let ospf = state
        .vrf_ospf
        .entry(vrf_name.to_string())
        .or_insert_with(|| OspfProcess::new(vrf_name));
    let disabled = state
        .ospf_disabled_interfaces
        .entry(vrf_name.to_string())
        .or_default();
    lower_ospf_tokens_for_process(rest, ospf, disabled, model)
}

fn lower_ospf_tokens_for_process(
    rest: &[&str],
    ospf: &mut OspfProcess,
    disabled: &mut BTreeSet<String>,
    model: &mut NeutralConfig,
) -> bool {
    if lower_junos_ospf_pref_and_area_range(rest, ospf, model) {
        return true;
    }
    if crate::ospf_vrf_codecs::lower_junos_ospf_advanced_tokens(rest, ospf, model) {
        return true;
    }
    match rest {
        ["area", area_s, "interface", iface] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            ospf.interface_areas.insert((*iface).to_string(), area);
            ospf.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            true
        }
        ["area", area_s, "interface", iface, "disable"] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            ospf.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            disabled.insert((*iface).to_string());
            true
        }
        ["area", area_s, "interface", iface, "passive"] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            ospf.interface_areas.insert((*iface).to_string(), area);
            ospf.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            ospf.passive_interfaces.insert((*iface).to_string());
            true
        }
        ["area", area_s, "interface", iface, "metric", cost_s] => {
            let (Some(area), Ok(cost)) = (parse_ospf_area(area_s), cost_s.parse::<u32>()) else {
                return false;
            };
            ospf.interface_areas.insert((*iface).to_string(), area);
            ospf.areas.entry(area).or_insert(OspfArea {
                id: area,
                stub: false,
                nssa: false,
            });
            ospf.interface_costs.insert((*iface).to_string(), cost);
            true
        }
        ["area", area_s, "stub"] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            ospf.areas
                .entry(area)
                .or_insert(OspfArea {
                    id: area,
                    stub: false,
                    nssa: false,
                })
                .stub = true;
            true
        }
        ["area", area_s, "nssa"] => {
            let Some(area) = parse_ospf_area(area_s) else {
                return false;
            };
            ospf.areas
                .entry(area)
                .or_insert(OspfArea {
                    id: area,
                    stub: false,
                    nssa: false,
                })
                .nssa = true;
            true
        }
        _ => false,
    }
}

fn lower_vrf_bgp_tokens(
    vrf_name: &str,
    rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    let ["group", group_name, tail @ ..] = rest else {
        return false;
    };
    let mut dummy_ranges = Vec::new();
    let mut dummy_relax = false;
    let group = state
        .vrf_bgp_groups
        .entry(vrf_name.to_string())
        .or_default()
        .entry((*group_name).to_string())
        .or_default();
    apply_junos_bgp_group_tail(
        group_name,
        tail,
        line_text,
        group,
        model,
        &mut dummy_ranges,
        &mut dummy_relax,
    )
}

#[allow(clippy::too_many_lines)]
fn lower_bgp_tokens(
    rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    if let ["loops", loops_s] | ["family", "inet", "unicast", "loops", loops_s] = rest {
        if let Ok(loops) = loops_s.parse::<u8>() {
            state.bgp_loops = Some(loops);
            return true;
        }
        return false;
    }
    if let ["multipath", "multiple-as"] = rest {
        state.bgp_multipath_relax = true;
        return true;
    }
    let ["group", group_name, tail @ ..] = rest else {
        return false;
    };
    let group = state
        .bgp_groups
        .entry((*group_name).to_string())
        .or_default();
    apply_junos_bgp_group_tail(
        group_name,
        tail,
        line_text,
        group,
        model,
        &mut state.bgp_dynamic_ranges,
        &mut state.bgp_multipath_relax,
    )
}

#[allow(clippy::too_many_lines)]
fn apply_junos_bgp_group_tail(
    group_name: &str,
    tail: &[&str],
    line_text: &str,
    group: &mut JunosBgpGroup,
    model: &mut NeutralConfig,
    bgp_dynamic_ranges: &mut Vec<BgpDynamicPeerRange>,
    bgp_multipath_relax: &mut bool,
) -> bool {
    match tail {
        ["type", "external" | "internal"] => true,
        ["peer-as", asn_s] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                group.peer_as = Some(asn);
                true
            } else {
                false
            }
        }
        ["local-address", ip_s] => {
            if let Ok(ip) = ip_s.parse::<IpAddr>() {
                group.local_address = Some(ip);
                true
            } else {
                false
            }
        }
        ["multihop", "ttl", ttl_s] => {
            if let Ok(ttl) = ttl_s.parse::<u8>() {
                group.ebgp_multihop = Some(ttl);
                true
            } else {
                false
            }
        }
        ["import", pol] => {
            group.import_policies.push((*pol).to_string());
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *pol),
                context: format!("protocols bgp group {group_name} import"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["export", pol] => {
            group.export_policies.push((*pol).to_string());
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *pol),
                context: format!("protocols bgp group {group_name} export"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["local-as", asn_s] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                group.local_as = Some(asn);
                true
            } else {
                false
            }
        }
        ["local-as", "loops", loops_s]
        | ["loops", loops_s]
        | ["family", "inet", "unicast", "loops", loops_s] => {
            if let Ok(loops) = loops_s.parse::<u8>() {
                group.loops = Some(loops);
                true
            } else {
                false
            }
        }
        ["local-as", asn_s, "loops", loops_s] => {
            if let (Ok(asn), Ok(loops)) = (asn_s.parse::<u32>(), loops_s.parse::<u8>()) {
                group.local_as = Some(asn);
                group.loops = Some(loops);
                true
            } else {
                false
            }
        }
        ["extended-nexthop"] | ["family", "inet", "unicast", "extended-nexthop"] => {
            group.extended_nexthop = true;
            true
        }
        ["remove-private"] => {
            group.remove_private_as = true;
            true
        }
        ["advertise-peer-as"] => {
            group.advertise_peer_as = true;
            true
        }
        ["allow", cidr] => {
            if let Ok(listen_range) = cidr.parse::<IpPrefix>() {
                bgp_dynamic_ranges.push(BgpDynamicPeerRange {
                    listen_range,
                    peer_group: (*group_name).to_string(),
                });
                true
            } else {
                false
            }
        }
        ["multipath", "multiple-as"] => {
            *bgp_multipath_relax = true;
            true
        }
        ["family", "inet", "unicast", "add-path", "receive"] => {
            group.add_path_receive = true;
            true
        }
        ["family", "inet", "unicast", "add-path", "send", ..] => {
            group.add_path_send = true;
            true
        }
        ["family", "inet6", "unicast"] => {
            group.family_inet6_unicast = true;
            true
        }
        ["authentication-key", key] => {
            group.password = Some(SecretValue::new(*key));
            true
        }
        ["cluster", ip_s] => {
            if ip_s.parse::<Ipv4Addr>().is_ok() {
                group.route_reflector_client = true;
                true
            } else {
                false
            }
        }
        ["neighbor", ip_s, nbr_tail @ ..] => {
            lower_bgp_neighbor_tokens(group_name, ip_s, nbr_tail, line_text, group, model)
        }
        _ => false,
    }
}

#[allow(clippy::too_many_lines)]
fn lower_bgp_neighbor_tokens(
    group_name: &str,
    ip_s: &str,
    nbr_tail: &[&str],
    line_text: &str,
    group: &mut JunosBgpGroup,
    model: &mut NeutralConfig,
) -> bool {
    let Ok(peer_ip) = ip_s.parse::<IpAddr>() else {
        return false;
    };
    let nbr = group.neighbors.entry(peer_ip).or_insert_with(|| {
        let mut n = BgpNeighbor::new(peer_ip);
        n.peer_group = Some(group_name.to_string());
        n
    });
    match nbr_tail {
        ["description", desc] => {
            nbr.description = Some((*desc).to_string());
            true
        }
        ["peer-as", asn_s] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                nbr.remote_as = Some(asn);
                true
            } else {
                false
            }
        }
        ["local-address", local_s] => {
            if let Ok(ip) = local_s.parse::<IpAddr>() {
                nbr.local_address = Some(ip);
                true
            } else {
                false
            }
        }
        ["multihop", "ttl", ttl_s] => {
            if let Ok(ttl) = ttl_s.parse::<u8>() {
                nbr.ebgp_multihop = Some(ttl);
                true
            } else {
                false
            }
        }
        ["import", pol] => {
            if nbr.import_policy.is_none() && nbr.import_policy_chain.is_empty() {
                nbr.import_policy = Some((*pol).to_string());
            } else {
                if let Some(first) = nbr.import_policy.take() {
                    nbr.import_policy_chain.push(first);
                }
                nbr.import_policy_chain.push((*pol).to_string());
            }
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *pol),
                context: format!("protocols bgp group {group_name} neighbor {peer_ip} import"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["export", pol] => {
            if nbr.export_policy.is_none() && nbr.export_policy_chain.is_empty() {
                nbr.export_policy = Some((*pol).to_string());
            } else {
                if let Some(first) = nbr.export_policy.take() {
                    nbr.export_policy_chain.push(first);
                }
                nbr.export_policy_chain.push((*pol).to_string());
            }
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *pol),
                context: format!("protocols bgp group {group_name} neighbor {peer_ip} export"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["local-as", asn_s] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                nbr.local_as = Some(asn);
                true
            } else {
                false
            }
        }
        ["local-as", "loops", loops_s]
        | ["loops", loops_s]
        | ["family", "inet", "unicast", "loops", loops_s] => {
            if let Ok(loops) = loops_s.parse::<u8>() {
                nbr.allowas_in = Some(loops.saturating_sub(1));
                true
            } else {
                false
            }
        }
        ["local-as", asn_s, "loops", loops_s] => {
            if let (Ok(asn), Ok(loops)) = (asn_s.parse::<u32>(), loops_s.parse::<u8>()) {
                nbr.local_as = Some(asn);
                nbr.allowas_in = Some(loops.saturating_sub(1));
                true
            } else {
                false
            }
        }
        ["extended-nexthop"] | ["family", "inet", "unicast", "extended-nexthop"] => {
            nbr.extended_nexthop = true;
            true
        }
        ["remove-private"] => {
            nbr.remove_private_as = true;
            true
        }
        ["advertise-peer-as"] => {
            nbr.advertise_peer_as = true;
            true
        }
        ["authentication-key", key] => {
            nbr.password = Some(SecretValue::new(*key));
            true
        }
        ["shutdown"] => {
            nbr.enabled = false;
            true
        }
        _ => false,
    }
}

fn community_token_matches_delete(
    comm: &str,
    del_tok: &str,
    community_lists: &BTreeMap<String, CommunityList>,
) -> bool {
    if del_tok == "*" {
        return true;
    }
    if let Some(cl) = community_lists.get(del_tok) {
        return cl.matches(&BTreeSet::from([comm.to_string()]));
    }
    comm == del_tok
}

fn filter_community_tokens_against_delete(
    tokens: Vec<String>,
    del_tok: &str,
    community_lists: &BTreeMap<String, CommunityList>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let expanded: Vec<String> = expand_community_list_literals(&tok, community_lists)
            .into_iter()
            .map(str::to_string)
            .collect();
        if expanded
            .iter()
            .any(|c| community_token_matches_delete(c, del_tok, community_lists))
        {
            for c in expanded {
                if !community_token_matches_delete(&c, del_tok, community_lists)
                    && !out.contains(&c)
                {
                    out.push(c);
                }
            }
        } else if !out.contains(&tok) {
            out.push(tok);
        }
    }
    out
}

fn fold_junos_community_ops(
    ops: &[JunosCommunityOp],
    community_lists: &BTreeMap<String, CommunityList>,
) -> (bool, Vec<String>, Vec<String>, Vec<String>) {
    let mut replace_all = false;
    let mut clear_communities = false;
    let mut set_communities: Vec<String> = Vec::new();
    let mut delete_communities: Vec<String> = Vec::new();
    let mut add_communities: Vec<String> = Vec::new();

    for op in ops {
        match op {
            JunosCommunityOp::Set(comm) => {
                replace_all = true;
                clear_communities = false;
                set_communities.clear();
                set_communities.push(comm.clone());
                delete_communities.clear();
                add_communities.clear();
            }
            JunosCommunityOp::Add(comm) => {
                if replace_all {
                    clear_communities = false;
                    if !set_communities.contains(comm) {
                        set_communities.push(comm.clone());
                    }
                } else if !add_communities.contains(comm) {
                    add_communities.push(comm.clone());
                }
            }
            JunosCommunityOp::Delete(del_tok) => {
                if *del_tok == "*" {
                    replace_all = true;
                    clear_communities = true;
                    set_communities.clear();
                    delete_communities.clear();
                    add_communities.clear();
                } else if replace_all {
                    set_communities = filter_community_tokens_against_delete(
                        set_communities,
                        del_tok,
                        community_lists,
                    );
                    if set_communities.is_empty() {
                        clear_communities = true;
                    }
                } else {
                    add_communities = filter_community_tokens_against_delete(
                        add_communities,
                        del_tok,
                        community_lists,
                    );
                    if !delete_communities.contains(del_tok) {
                        delete_communities.push(del_tok.clone());
                    }
                }
            }
        }
    }

    (
        clear_communities,
        set_communities,
        delete_communities,
        add_communities,
    )
}

fn resolve_junos_term_control(
    term: &PolicyTermBuilder,
) -> Option<(RoutePolicyAction, Option<u32>, bool)> {
    if term.action == Some(RoutePolicyAction::Deny) {
        return Some((RoutePolicyAction::Deny, None, false));
    }
    if term.next_policy {
        if let Some(act) = term.action {
            return Some((act, None, false));
        }
        return Some((RoutePolicyAction::Permit, Some(u32::MAX), true));
    }
    if term.next_term {
        // LV#184 & LV#185: `accept` + `next term` collapses to non-terminating `next term`.
        return Some((RoutePolicyAction::Permit, Some(0), true));
    }
    if let Some(act) = term.action {
        return Some((act, None, false));
    }
    if term.set_default_action.is_some()
        || (!term.has_unrecognized_line
            && (term.has_then_mutation || !term.match_policies.is_empty()))
    {
        // Attribute-only, subroutine-only, or `default-action`-only Junos term falls through to next term/policy.
        return Some((RoutePolicyAction::Permit, None, true));
    }
    None
}

fn build_junos_policy_statement(
    term_name: Option<String>,
    term: &PolicyTermBuilder,
    action: RoutePolicyAction,
    continue_seq: Option<u32>,
    fallthrough: bool,
    match_prefix_lists: Vec<String>,
    community_lists: &BTreeMap<String, CommunityList>,
) -> RoutePolicyStatement {
    let (clear_communities, set_communities, delete_communities, add_communities) =
        fold_junos_community_ops(&term.community_ops, community_lists);
    RoutePolicyStatement {
        name: term_name,
        sequence: None,
        action,
        match_prefix_lists,
        match_communities: term.match_communities.clone(),
        match_as_path_lists: term.match_as_path_lists.clone(),
        match_policies: term.match_policies.clone(),
        match_conditions: term.match_conditions.clone(),
        match_instances: term.match_instances.clone(),
        match_protocols: term.match_protocols.clone(),
        match_color: term.match_color,
        match_color2: term.match_color2,
        set_local_preference: term.set_local_preference,
        set_local_preference_op: term.set_local_preference_op,
        set_metric: term.set_metric,
        set_metric_op: term.set_metric_op,
        set_metric_multiplier: term.set_metric_multiplier,
        set_metric_offset: term.set_metric_offset,
        set_next_hop: term.set_next_hop,
        set_next_hop_self: term.set_next_hop_self,
        set_as_path_prepend: term.set_as_path_prepend.clone(),
        clear_communities,
        set_communities,
        add_communities,
        delete_communities,
        set_origin: term.set_origin,
        set_tag: term.set_tag,
        set_color: term.set_color,
        set_color2: term.set_color2,
        set_default_action: term.set_default_action,
        fallthrough,
        continue_seq,
        on_match: if continue_seq == Some(u32::MAX) {
            hier_config_ir::TermFlow::NextPolicy {
                match_original: false,
            }
        } else if continue_seq.is_some() || fallthrough {
            hier_config_ir::TermFlow::NextTerm {
                target_seq: None,
                match_original: false,
            }
        } else {
            hier_config_ir::TermFlow::Terminate
        },
        call_policy: term.call_policy.clone(),
        ..RoutePolicyStatement::new(action)
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn finalize_policies(
    policies: BTreeMap<String, PolicyBuilder>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (pol_name, builder) in policies {
        let mut statements = Vec::new();
        let mut ordered_terms: Vec<String> = builder
            .term_order
            .iter()
            .filter(|t| t.as_str() != "__policy_default__")
            .cloned()
            .collect();
        if builder.terms.contains_key("__policy_default__") {
            ordered_terms.push("__policy_default__".to_string());
        }
        for term_name in ordered_terms {
            let Some(term) = builder.terms.get(&term_name) else {
                continue;
            };
            // Expand `route-filter` and `prefix-list-filter` entries with longest-match
            // precedence and per-line actions (#2972).
            let mut combined_rfs = term.route_filters.clone();
            for plf in &term.prefix_list_filters {
                if let Some(pl) = model.policy.prefix_lists.get(&plf.prefix_list_name) {
                    for e in &pl.entries {
                        if let Some(rf) = build_rf_from_prefix_list_entry(
                            e.prefix,
                            &plf.match_type,
                            plf.inline_action,
                        ) {
                            combined_rfs.push(rf);
                        }
                    }
                }
            }

            if !combined_rfs.is_empty() {
                // Sort longest-prefix-first; exact matches precede range matches of same length.
                combined_rfs.sort_by(|a, b| {
                    b.prefix
                        .prefix_len()
                        .cmp(&a.prefix.prefix_len())
                        .then_with(|| b.is_exact.cmp(&a.is_exact))
                });
                let has_inline_actions = combined_rfs.iter().any(|rf| rf.inline_action.is_some());
                if has_inline_actions {
                    let term_ctrl = resolve_junos_term_control(term);
                    for (idx, rf) in combined_rfs.iter().enumerate() {
                        let (eff_action, continue_seq, fallthrough) =
                            if let Some(inline_act) = rf.inline_action {
                                (inline_act, None, false)
                            } else if let Some(ctrl) = term_ctrl {
                                ctrl
                            } else {
                                continue;
                            };
                        let synth_pl = format!("__junos_rf_{pol_name}_{term_name}_{idx}");
                        model.policy_mut().prefix_lists.insert(
                            synth_pl.clone(),
                            PrefixList {
                                name: synth_pl.clone(),
                                entries: vec![PrefixListEntry {
                                    sequence: Some(10),
                                    action: AclAction::Permit,
                                    prefix: rf.prefix,
                                    min_prefix_len: rf.min_prefix_len,
                                    max_prefix_len: rf.max_prefix_len,
                                }],
                            },
                        );
                        let mut pls = term.match_prefix_lists.clone();
                        pls.push(synth_pl);
                        statements.push(build_junos_policy_statement(
                            Some(format!("{term_name}__rf_{idx}")),
                            term,
                            eff_action,
                            continue_seq,
                            fallthrough,
                            pls,
                            &model.policy.community_lists,
                        ));
                    }
                    continue;
                }
                let Some((action, continue_seq, fallthrough)) = resolve_junos_term_control(term)
                else {
                    continue;
                };
                let synth_pl = format!("__junos_rf_{pol_name}_{term_name}");
                let entries = combined_rfs
                    .iter()
                    .enumerate()
                    .map(|(i, rf)| PrefixListEntry {
                        sequence: Some(u32::try_from((i + 1) * 10).unwrap_or(u32::MAX)),
                        action: AclAction::Permit,
                        prefix: rf.prefix,
                        min_prefix_len: rf.min_prefix_len,
                        max_prefix_len: rf.max_prefix_len,
                    })
                    .collect();
                model.policy_mut().prefix_lists.insert(
                    synth_pl.clone(),
                    PrefixList {
                        name: synth_pl.clone(),
                        entries,
                    },
                );
                let mut pls = term.match_prefix_lists.clone();
                pls.push(synth_pl);
                for &nid in &term.node_ids {
                    consumed.mark(nid);
                    consumed.record_definition(
                        StructureId::new(StructureKind::RoutePolicy, &pol_name),
                        nid,
                    );
                }
                statements.push(build_junos_policy_statement(
                    Some(term_name),
                    term,
                    action,
                    continue_seq,
                    fallthrough,
                    pls,
                    &model.policy.community_lists,
                ));
                continue;
            }

            let Some((action, continue_seq, fallthrough)) = resolve_junos_term_control(term) else {
                continue;
            };
            for &nid in &term.node_ids {
                consumed.mark(nid);
                consumed.record_definition(
                    StructureId::new(StructureKind::RoutePolicy, &pol_name),
                    nid,
                );
            }
            statements.push(build_junos_policy_statement(
                Some(term_name),
                term,
                action,
                continue_seq,
                fallthrough,
                term.match_prefix_lists.clone(),
                &model.policy.community_lists,
            ));
        }
        if !statements.is_empty() {
            model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::RoutePolicy, &pol_name));
            model.policy_mut().route_policies.insert(
                pol_name.clone(),
                RoutePolicy {
                    name: pol_name,
                    statements,
                },
            );
        }
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_arguments)]
fn finalize_routing_protocols(
    router_id: Option<(Ipv4Addr, NodeId)>,
    autonomous_system: Option<(u32, NodeId)>,
    as_loops: Option<(u8, NodeId)>,
    bgp_loops: Option<u8>,
    confederation_id: Option<(u32, NodeId)>,
    confederation_peers: Vec<(u32, NodeId)>,
    resolution_import_policy: Option<(String, NodeId)>,
    bgp_dynamic_ranges: Vec<BgpDynamicPeerRange>,
    bgp_multipath_relax: bool,
    ospf_opt: Option<OspfProcess>,
    vrf_ospf: BTreeMap<String, OspfProcess>,
    ospf_disabled: &BTreeMap<String, BTreeSet<String>>,
    bgp_groups: BTreeMap<String, JunosBgpGroup>,
    vrf_bgp_groups: BTreeMap<String, BTreeMap<String, JunosBgpGroup>>,
    vrf_router_id: &BTreeMap<String, Ipv4Addr>,
    vrf_autonomous_system: &BTreeMap<String, u32>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let rid_val = router_id.map(|(ip, _)| ip);
    let mut rid_used = false;

    if let Some(mut ospf) = ospf_opt {
        if let Some(rid) = rid_val {
            ospf.router_id = Some(rid);
            rid_used = true;
        }
        expand_ospf_interface_all(&mut ospf, ospf_disabled.get(DEFAULT_VRF), model);
        model.routing.ospf_processes.push(ospf);
    }

    for (vrf_name, mut ospf) in vrf_ospf {
        if ospf.router_id.is_none() {
            ospf.router_id = vrf_router_id.get(&vrf_name).copied().or(rid_val);
        }
        expand_ospf_interface_all(&mut ospf, ospf_disabled.get(&vrf_name), model);
        model.routing.ospf_processes.push(ospf);
    }

    let global_local_as = autonomous_system.map_or(0, |(asn, _)| asn);
    let global_loops = bgp_loops.or_else(|| as_loops.map(|(l, _)| l));
    let has_explicit_bgp =
        !bgp_groups.is_empty() || autonomous_system.is_some() || confederation_id.is_some();
    if has_explicit_bgp || resolution_import_policy.is_some() {
        if let Some((_, nid)) = autonomous_system {
            consumed.mark(nid);
        }
        if let Some((_, nid)) = as_loops {
            consumed.mark(nid);
        }
        let mut bgp = BgpProcess::new(global_local_as);
        // Junos always applies deterministic-med and active main-RIB export semantics by default (#10535, #7611).
        bgp.deterministic_med = true;
        bgp.export_active_rib_routes = true;
        if let Some((pol, nid)) = resolution_import_policy {
            bgp.resolution_import_policy = Some(pol);
            consumed.mark(nid);
        }
        if has_explicit_bgp && let Some(rid) = rid_val {
            bgp.router_id = Some(rid);
            rid_used = true;
        }
        if let Some((cid, nid)) = confederation_id {
            bgp.confederation_id = Some(cid);
            consumed.mark(nid);
        }
        for (asn, nid) in confederation_peers {
            if !bgp.confederation_peers.contains(&asn) {
                bgp.confederation_peers.push(asn);
            }
            consumed.mark(nid);
        }
        bgp.dynamic_peer_ranges = bgp_dynamic_ranges;
        bgp.multipath_relax = bgp_multipath_relax;
        for (group_name, mut group) in bgp_groups {
            if group.loops.is_none() {
                group.loops = global_loops;
            }
            merge_bgp_group_into_process(&group_name, group, &mut bgp);
        }
        model.routing.bgp_processes.push(bgp);
    }

    for (vrf_name, groups) in vrf_bgp_groups {
        if groups.is_empty() {
            continue;
        }
        let vrf_asn = vrf_autonomous_system
            .get(&vrf_name)
            .copied()
            .unwrap_or(global_local_as);
        let mut vbgp = BgpProcess::new(vrf_asn);
        vbgp.vrf.clone_from(&vrf_name);
        vbgp.deterministic_med = true;
        vbgp.export_active_rib_routes = true;
        vbgp.router_id = vrf_router_id.get(&vrf_name).copied().or(rid_val);
        vbgp.multipath_relax = bgp_multipath_relax;
        for (group_name, mut group) in groups {
            if group.loops.is_none() {
                group.loops = global_loops;
            }
            merge_bgp_group_into_process(&group_name, group, &mut vbgp);
        }
        model.routing.bgp_processes.push(vbgp);
    }

    if rid_used && let Some((_, nid)) = router_id {
        consumed.mark(nid);
    }
}

fn merge_bgp_group_into_process(group_name: &str, mut group: JunosBgpGroup, bgp: &mut BgpProcess) {
    let inet6 = group.family_inet6_unicast;
    let neighbors = std::mem::take(&mut group.neighbors);
    for (peer_ip, mut nbr) in neighbors {
        apply_junos_group_defaults(&mut nbr, &group, group_name);
        if inet6 && peer_ip.is_ipv6() {
            crate::ipv6_routing_codecs::activate_junos_bgp_ipv6_neighbor(
                bgp,
                peer_ip,
                nbr.import_policy.clone(),
                nbr.export_policy.clone(),
                nbr.next_hop_self,
            );
        }
        bgp.neighbors.insert(peer_ip, nbr);
    }
}

fn apply_junos_group_defaults(nbr: &mut BgpNeighbor, group: &JunosBgpGroup, group_name: &str) {
    if nbr.remote_as.is_none() {
        nbr.remote_as = group.peer_as;
    }
    if nbr.local_address.is_none() {
        nbr.local_address = group.local_address;
    }
    if nbr.ebgp_multihop.is_none() {
        nbr.ebgp_multihop = group.ebgp_multihop;
    }
    if nbr.import_policy.is_none() && nbr.import_policy_chain.is_empty() {
        if group.import_policies.len() == 1 {
            nbr.import_policy = Some(group.import_policies[0].clone());
        } else if group.import_policies.len() > 1 {
            nbr.import_policy_chain.clone_from(&group.import_policies);
        }
    }
    if nbr.export_policy.is_none() && nbr.export_policy_chain.is_empty() {
        if group.export_policies.len() == 1 {
            nbr.export_policy = Some(group.export_policies[0].clone());
        } else if group.export_policies.len() > 1 {
            nbr.export_policy_chain.clone_from(&group.export_policies);
        }
    }
    apply_junos_group_advanced(nbr, group, group_name);
}

fn apply_junos_group_advanced(nbr: &mut BgpNeighbor, group: &JunosBgpGroup, group_name: &str) {
    if nbr.password.is_none() {
        nbr.password.clone_from(&group.password);
    }
    nbr.route_reflector_client |= group.route_reflector_client;
    if nbr.local_as.is_none() {
        nbr.local_as = group.local_as;
    }
    if nbr.allowas_in.is_none()
        && let Some(loops) = group.loops
    {
        nbr.allowas_in = Some(loops.saturating_sub(1));
    }
    nbr.extended_nexthop |= group.extended_nexthop;
    nbr.remove_private_as |= group.remove_private_as;
    nbr.advertise_peer_as |= group.advertise_peer_as;
    nbr.suppress_peer_as_on_export = !nbr.advertise_peer_as;
    nbr.add_path_send |= group.add_path_send;
    nbr.add_path_receive |= group.add_path_receive;
    if nbr.peer_group.is_none() {
        nbr.peer_group = Some(group_name.to_string());
    }
}

fn emit_routing_options_globals(
    tree: &mut Tree,
    model: &NeutralConfig,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    let router_id = model
        .routing
        .bgp_processes
        .iter()
        .find_map(|p| p.router_id)
        .or_else(|| {
            model
                .routing
                .ospf_processes
                .iter()
                .find_map(|p| p.router_id)
        });
    if let Some(rid) = router_id {
        tree.add_child(
            tree.root,
            &format!("set routing-options router-id {rid}"),
            false,
            false,
        )?;
    }
    if let Some(bgp) = model
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == DEFAULT_VRF && p.local_as != 0)
    {
        tree.add_child(
            tree.root,
            &format!("set routing-options autonomous-system {}", bgp.local_as),
            false,
            false,
        )?;
        if let Some(cid) = bgp.confederation_id {
            tree.add_child(
                tree.root,
                &format!("set routing-options confederation {cid}"),
                false,
                false,
            )?;
        }
        for &asn in &bgp.confederation_peers {
            tree.add_child(
                tree.root,
                &format!("set routing-options confederation members {asn}"),
                false,
                false,
            )?;
        }
    }
    if let Some(pol) = model
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == DEFAULT_VRF)
        .and_then(|p| p.resolution_import_policy.as_deref())
    {
        tree.add_child(
            tree.root,
            &format!("set routing-options resolution rib inet.0 import {pol}"),
            false,
            false,
        )?;
    }
    for bgp in model
        .routing
        .bgp_processes
        .iter()
        .filter(|p| p.vrf == DEFAULT_VRF)
    {
        emit_junos_bgp_aggregates(tree, "set routing-options", &bgp.aggregates)?;
    }
    emit_junos_rib_groups_local(tree, vendor_ext)?;
    crate::aaa_snmp_codecs::emit_junos_aaa_snmp(tree, model)?;
    Ok(())
}

fn emit_junos_bgp_aggregates(
    tree: &mut Tree,
    ro_prefix: &str,
    aggregates: &[BgpAggregate],
) -> Result<(), RenderError> {
    for agg in aggregates {
        let base = format!("{ro_prefix} aggregate route {}", agg.prefix);
        let mut emitted = false;
        if agg.summary_only {
            tree.add_child(tree.root, &format!("{base} discard"), false, false)?;
            emitted = true;
        }
        if let Some(aggr) = agg.aggregator {
            tree.add_child(
                tree.root,
                &format!("{base} as-path aggregator {} {}", aggr.asn, aggr.router_id),
                false,
                false,
            )?;
            emitted = true;
        }
        if let Some(pol) = &agg.attribute_policy {
            tree.add_child(tree.root, &format!("{base} policy {pol}"), false, false)?;
            emitted = true;
        }
        if !emitted {
            tree.add_child(tree.root, &base, false, false)?;
        }
    }
    Ok(())
}

fn emit_policy_options(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pl in model.policy.prefix_lists.values() {
        if pl.name.starts_with("__junos_rf_") {
            continue;
        }
        for entry in &pl.entries {
            tree.add_child(
                tree.root,
                &format!(
                    "set policy-options prefix-list {} {}",
                    pl.name, entry.prefix
                ),
                false,
                false,
            )?;
        }
    }
    for cl in model.policy.community_lists.values() {
        if cl.expanded {
            continue;
        }
        for entry in &cl.entries {
            for comm in &entry.communities {
                tree.add_child(
                    tree.root,
                    &format!("set policy-options community {} members {comm}", cl.name),
                    false,
                    false,
                )?;
            }
        }
    }
    for ap in model.policy.as_path_lists.values() {
        for entry in &ap.entries {
            let quoted = format_junos_token(&entry.regex);
            tree.add_child(
                tree.root,
                &format!("set policy-options as-path {} {quoted}", ap.name),
                false,
                false,
            )?;
        }
    }
    for cond in model.policy.route_conditions.values() {
        tree.add_child(
            tree.root,
            &format!(
                "set policy-options condition {} if-route-exists address {}",
                cond.name, cond.prefix
            ),
            false,
            false,
        )?;
        if cond.vrf != DEFAULT_VRF {
            let tbl = if is_junos_non_default_rib_name(&cond.vrf) {
                cond.vrf.clone()
            } else if cond.prefix.is_ipv6() {
                format!("{}.inet6.0", cond.vrf)
            } else {
                format!("{}.inet.0", cond.vrf)
            };
            tree.add_child(
                tree.root,
                &format!(
                    "set policy-options condition {} if-route-exists table {tbl}",
                    cond.name
                ),
                false,
                false,
            )?;
        }
    }
    for pol in model.policy.route_policies.values() {
        emit_policy_statement(tree, pol)?;
    }
    Ok(())
}

fn emit_policy_statement(tree: &mut Tree, pol: &RoutePolicy) -> Result<(), RenderError> {
    for (idx, stmt) in pol.statements.iter().enumerate() {
        if stmt.name.as_deref().is_some_and(|n| n.contains("__rf_")) {
            continue;
        }
        let base = if stmt.name.as_deref() == Some("__policy_default__") {
            format!("set policy-options policy-statement {}", pol.name)
        } else {
            let term = term_name_for_line(stmt.name.as_deref(), stmt.sequence, idx);
            format!(
                "set policy-options policy-statement {} term {term}",
                pol.name
            )
        };
        emit_policy_statement_term(tree, &base, stmt)?;
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_policy_statement_term(
    tree: &mut Tree,
    base: &str,
    stmt: &RoutePolicyStatement,
) -> Result<(), RenderError> {
    for pl in &stmt.match_prefix_lists {
        if pl.starts_with("__junos_rf_") {
            continue;
        }
        tree.add_child(
            tree.root,
            &format!("{base} from prefix-list {pl}"),
            false,
            false,
        )?;
    }
    for cl in &stmt.match_communities {
        tree.add_child(
            tree.root,
            &format!("{base} from community {cl}"),
            false,
            false,
        )?;
    }
    for ap in &stmt.match_as_path_lists {
        tree.add_child(
            tree.root,
            &format!("{base} from as-path {ap}"),
            false,
            false,
        )?;
    }
    for cond in &stmt.match_conditions {
        tree.add_child(
            tree.root,
            &format!("{base} from condition {cond}"),
            false,
            false,
        )?;
    }
    for inst in &stmt.match_instances {
        tree.add_child(
            tree.root,
            &format!("{base} from instance {inst}"),
            false,
            false,
        )?;
    }
    for proto in &stmt.match_protocols {
        tree.add_child(
            tree.root,
            &format!("{base} from protocol {proto}"),
            false,
            false,
        )?;
    }
    if let Some(c) = stmt.match_color {
        tree.add_child(tree.root, &format!("{base} from color {c}"), false, false)?;
    }
    if let Some(c2) = stmt.match_color2 {
        tree.add_child(tree.root, &format!("{base} from color2 {c2}"), false, false)?;
    }
    if let Some(op) = stmt.set_local_preference_op {
        let line = match op {
            MetricOp::Set(n) => format!("{base} then local-preference {n}"),
            MetricOp::Add(n) => format!("{base} then local-preference add {n}"),
            MetricOp::Subtract(n) => format!("{base} then local-preference subtract {n}"),
        };
        tree.add_child(tree.root, &line, false, false)?;
    } else if let Some(lp) = stmt.set_local_preference {
        tree.add_child(
            tree.root,
            &format!("{base} then local-preference {lp}"),
            false,
            false,
        )?;
    }
    if stmt.set_metric_multiplier.is_some() || stmt.set_metric_offset.is_some() {
        let mut expr = format!("{base} then metric expression metric");
        if let Some(m) = stmt.set_metric_multiplier {
            let _ = write!(expr, " multiplier {m}");
        }
        if let Some(o) = stmt.set_metric_offset {
            let _ = write!(expr, " offset {o}");
        }
        tree.add_child(tree.root, &expr, false, false)?;
    } else if let Some(op) = stmt.set_metric_op {
        let line = match op {
            MetricOp::Set(n) => format!("{base} then metric {n}"),
            MetricOp::Add(n) => format!("{base} then metric add {n}"),
            MetricOp::Subtract(n) => format!("{base} then metric subtract {n}"),
        };
        tree.add_child(tree.root, &line, false, false)?;
    } else if let Some(med) = stmt.set_metric {
        tree.add_child(
            tree.root,
            &format!("{base} then metric {med}"),
            false,
            false,
        )?;
    }
    if stmt.set_next_hop_self {
        tree.add_child(
            tree.root,
            &format!("{base} then next-hop self"),
            false,
            false,
        )?;
    } else if let Some(nh) = stmt.set_next_hop {
        tree.add_child(
            tree.root,
            &format!("{base} then next-hop {nh}"),
            false,
            false,
        )?;
    }
    if !stmt.set_as_path_prepend.is_empty() {
        let asns = stmt
            .set_as_path_prepend
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        tree.add_child(
            tree.root,
            &format!("{base} then as-path-prepend \"{asns}\""),
            false,
            false,
        )?;
    }
    if stmt.clear_communities && stmt.set_communities.is_empty() {
        tree.add_child(
            tree.root,
            &format!("{base} then community delete *"),
            false,
            false,
        )?;
    }
    for (idx, comm) in stmt.set_communities.iter().enumerate() {
        let verb = if idx == 0 { "set" } else { "add" };
        tree.add_child(
            tree.root,
            &format!("{base} then community {verb} {comm}"),
            false,
            false,
        )?;
    }
    for comm in &stmt.delete_communities {
        tree.add_child(
            tree.root,
            &format!("{base} then community delete {comm}"),
            false,
            false,
        )?;
    }
    for comm in &stmt.add_communities {
        tree.add_child(
            tree.root,
            &format!("{base} then community add {comm}"),
            false,
            false,
        )?;
    }
    emit_policy_statement_term_tail(tree, base, stmt)
}

fn emit_policy_statement_term_tail(
    tree: &mut Tree,
    base: &str,
    stmt: &RoutePolicyStatement,
) -> Result<(), RenderError> {
    if let Some(origin) = stmt.set_origin {
        let origin_s = match origin {
            BgpOrigin::Igp => "igp",
            BgpOrigin::Egp => "egp",
            BgpOrigin::Incomplete => "incomplete",
        };
        tree.add_child(
            tree.root,
            &format!("{base} then origin {origin_s}"),
            false,
            false,
        )?;
    }
    if let Some(tag) = stmt.set_tag {
        tree.add_child(tree.root, &format!("{base} then tag {tag}"), false, false)?;
    }
    if let Some(c) = stmt.set_color {
        tree.add_child(tree.root, &format!("{base} then color {c}"), false, false)?;
    }
    if let Some(c2) = stmt.set_color2 {
        tree.add_child(tree.root, &format!("{base} then color2 {c2}"), false, false)?;
    }
    if let Some(def_act) = stmt.set_default_action {
        let act_s = match def_act {
            RoutePolicyAction::Permit => "accept",
            RoutePolicyAction::Deny => "reject",
        };
        tree.add_child(
            tree.root,
            &format!("{base} then default-action {act_s}"),
            false,
            false,
        )?;
    }
    for callee in &stmt.match_policies {
        let rendered_callee = callee
            .strip_prefix('!')
            .map_or_else(|| callee.clone(), |inner| format!("( ! {} )", inner.trim()));
        tree.add_child(
            tree.root,
            &format!("{base} from policy {rendered_callee}"),
            false,
            false,
        )?;
    }
    if let Some(callee) = &stmt.call_policy {
        let rendered_callee = callee
            .strip_prefix('!')
            .map_or_else(|| callee.clone(), |inner| format!("( ! {} )", inner.trim()));
        tree.add_child(
            tree.root,
            &format!("{base} from policy {rendered_callee}"),
            false,
            false,
        )?;
    }
    if stmt.continue_seq == Some(u32::MAX) {
        tree.add_child(tree.root, &format!("{base} then next policy"), false, false)?;
    } else if stmt.continue_seq.is_some() {
        tree.add_child(tree.root, &format!("{base} then next term"), false, false)?;
    } else if !stmt.fallthrough {
        let act = match stmt.action {
            RoutePolicyAction::Permit => "accept",
            RoutePolicyAction::Deny => "reject",
        };
        tree.add_child(tree.root, &format!("{base} then {act}"), false, false)?;
    }
    Ok(())
}

fn emit_protocols_ospf(
    tree: &mut Tree,
    procs: &[OspfProcess],
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for proc in procs {
        if proc.vrf != DEFAULT_VRF {
            continue;
        }
        for (iface, &area) in &proc.interface_areas {
            let area_str = format_ospf_area_dotted(area);
            let base = format!("set protocols ospf area {area_str} interface {iface}");
            let is_passive = proc.passive_interfaces.contains(iface);
            let cost = proc.interface_costs.get(iface).copied();
            if !is_passive && cost.is_none() {
                tree.add_child(tree.root, &base, false, false)?;
            }
            if is_passive {
                tree.add_child(tree.root, &format!("{base} passive"), false, false)?;
            }
            if let Some(c) = cost {
                tree.add_child(tree.root, &format!("{base} metric {c}"), false, false)?;
            }
        }
        for area in proc.areas.values() {
            let area_str = format_ospf_area_dotted(area.id);
            if area.stub {
                tree.add_child(
                    tree.root,
                    &format!("set protocols ospf area {area_str} stub"),
                    false,
                    false,
                )?;
            }
            if area.nssa {
                tree.add_child(
                    tree.root,
                    &format!("set protocols ospf area {area_str} nssa"),
                    false,
                    false,
                )?;
            }
        }
        crate::ospf_vrf_codecs::emit_junos_ospf_advanced(tree, proc, model)?;
        if let Some(adv) = proc.advanced.as_deref() {
            if let Some(ad) = adv.admin_distance {
                tree.add_child(
                    tree.root,
                    &format!("set protocols ospf preference {ad}"),
                    false,
                    false,
                )?;
            }
            if let Some(ext_ad) = adv.external_admin_distance {
                tree.add_child(
                    tree.root,
                    &format!("set protocols ospf external-preference {ext_ad}"),
                    false,
                    false,
                )?;
            }
            for range in &adv.area_ranges {
                if let Some(m) = range.cost {
                    let dotted = format_ospf_area_dotted(range.area_id);
                    tree.add_child(
                        tree.root,
                        &format!(
                            "set protocols ospf area {dotted} area-range {} override-metric {m}",
                            range.prefix
                        ),
                        false,
                        false,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn emit_protocols_bgp(tree: &mut Tree, procs: &[BgpProcess]) -> Result<(), RenderError> {
    for proc in procs {
        if proc.vrf != DEFAULT_VRF {
            continue;
        }
        let mut emitted_groups = BTreeSet::new();
        for nbr in proc.neighbors.values() {
            let is_internal = nbr.remote_as == Some(proc.local_as) && proc.local_as != 0;
            let group_name =
                nbr.peer_group
                    .as_deref()
                    .unwrap_or(if is_internal { "IBGP" } else { "EBGP" });
            if emitted_groups.insert(group_name.to_string()) {
                let gtype = if is_internal { "internal" } else { "external" };
                tree.add_child(
                    tree.root,
                    &format!("set protocols bgp group {group_name} type {gtype}"),
                    false,
                    false,
                )?;
                crate::ipv6_routing_codecs::emit_junos_bgp_ipv6_group_family(
                    tree,
                    group_name,
                    nbr.peer_ip,
                    proc,
                )?;
            }
            let base = format!(
                "set protocols bgp group {group_name} neighbor {}",
                nbr.peer_ip
            );
            emit_junos_bgp_neighbor(tree, &base, nbr)?;
        }
    }
    Ok(())
}

fn emit_junos_bgp_neighbor(
    tree: &mut Tree,
    base: &str,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    if let Some(desc) = &nbr.description {
        tree.add_child(
            tree.root,
            &format!("{base} description {}", format_junos_token(desc)),
            false,
            false,
        )?;
    }
    if let Some(remote_as) = nbr.remote_as {
        tree.add_child(
            tree.root,
            &format!("{base} peer-as {remote_as}"),
            false,
            false,
        )?;
    }
    if let Some(local_ip) = nbr.local_address {
        tree.add_child(
            tree.root,
            &format!("{base} local-address {local_ip}"),
            false,
            false,
        )?;
    }
    if let Some(ttl) = nbr.ebgp_multihop {
        tree.add_child(
            tree.root,
            &format!("{base} multihop ttl {ttl}"),
            false,
            false,
        )?;
    }
    emit_junos_bgp_neighbor_policies(tree, base, nbr)
}

fn emit_junos_bgp_neighbor_policies(
    tree: &mut Tree,
    base: &str,
    nbr: &BgpNeighbor,
) -> Result<(), RenderError> {
    if let Some(pol) = &nbr.import_policy {
        tree.add_child(tree.root, &format!("{base} import {pol}"), false, false)?;
    }
    for pol in &nbr.import_policy_chain {
        tree.add_child(tree.root, &format!("{base} import {pol}"), false, false)?;
    }
    if let Some(pol) = &nbr.export_policy {
        tree.add_child(tree.root, &format!("{base} export {pol}"), false, false)?;
    }
    for pol in &nbr.export_policy_chain {
        tree.add_child(tree.root, &format!("{base} export {pol}"), false, false)?;
    }
    if let Some(las) = nbr.local_as {
        tree.add_child(tree.root, &format!("{base} local-as {las}"), false, false)?;
    }
    if let Some(allow) = nbr.allowas_in {
        tree.add_child(
            tree.root,
            &format!("{base} loops {}", allow.saturating_add(1)),
            false,
            false,
        )?;
    }
    if nbr.extended_nexthop {
        tree.add_child(
            tree.root,
            &format!("{base} family inet unicast extended-nexthop"),
            false,
            false,
        )?;
    }
    if nbr.remove_private_as {
        tree.add_child(tree.root, &format!("{base} remove-private"), false, false)?;
    }
    if nbr.advertise_peer_as {
        tree.add_child(
            tree.root,
            &format!("{base} advertise-peer-as"),
            false,
            false,
        )?;
    }
    if let Some(pw) = &nbr.password {
        tree.add_child(
            tree.root,
            &format!(
                "{base} authentication-key {}",
                format_junos_token(pw.reveal())
            ),
            false,
            false,
        )?;
    }
    if !nbr.enabled {
        tree.add_child(tree.root, &format!("{base} shutdown"), false, false)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// IS-IS lowering and canonical emission
// ---------------------------------------------------------------------------

#[derive(Default)]
struct JunosIsisBuilder {
    net_address: Option<IsisNetAddress>,
    level1_disabled: bool,
    level2_disabled: bool,
    interfaces: BTreeMap<String, JunosIsisIfaceBuilder>,
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
struct JunosIsisIfaceBuilder {
    metric_l1: Option<u32>,
    metric_l2: Option<u32>,
    level1_disabled: bool,
    level2_disabled: bool,
    passive: bool,
    network_type: Option<IsisNetworkType>,
    authentication_key: Option<SecretValue>,
    /// Whether `bfd-liveness-detection` was configured on this interface (#1607).
    bfd_enabled: bool,
    /// BFD desired minimum transmit interval (ms) (#1607).
    bfd_min_tx_ms: Option<u32>,
    /// BFD required minimum receive interval (ms) (#1607).
    bfd_min_rx_ms: Option<u32>,
    /// BFD multiplier from `bfd-liveness-detection` (defaults to 3 when BFD enabled) (#1607).
    bfd_multiplier: Option<u8>,
    /// Explicit IS-IS Level 1 hold-time (seconds) (#1606).
    hold_time_l1: Option<u32>,
    /// Explicit IS-IS Level 2 hold-time (seconds) (#1606).
    hold_time_l2: Option<u32>,
    /// Explicit IS-IS Level 1 hello-interval (seconds) (#1606).
    hello_interval_l1: Option<u32>,
    /// Explicit IS-IS Level 2 hello-interval (seconds) (#1606).
    hello_interval_l2: Option<u32>,
    /// Explicit IS-IS Level 1 DIS priority (#1606).
    priority_l1: Option<u8>,
    /// Explicit IS-IS Level 2 DIS priority (#1606).
    priority_l2: Option<u8>,
}

fn lower_isis_tokens(tokens: &[&str], state: &mut JunosLowerState) -> bool {
    let isis = state.isis.get_or_insert_default();
    match tokens {
        ["level", "1", "disable"] => {
            isis.level1_disabled = true;
            true
        }
        ["level", "2", "disable"] => {
            isis.level2_disabled = true;
            true
        }
        ["interface", iface] => {
            isis.interfaces.entry((*iface).to_string()).or_default();
            true
        }
        ["interface", iface, rest @ ..] => {
            let entry = isis.interfaces.entry((*iface).to_string()).or_default();
            lower_isis_iface_tokens(rest, entry)
        }
        _ => false,
    }
}

fn lower_isis_iface_tokens(tokens: &[&str], entry: &mut JunosIsisIfaceBuilder) -> bool {
    match tokens {
        ["passive"] => {
            entry.passive = true;
            true
        }
        ["point-to-point"] => {
            entry.network_type = Some(IsisNetworkType::PointToPoint);
            true
        }
        ["level", "1", "disable"] => {
            entry.level1_disabled = true;
            true
        }
        ["level", "2", "disable"] => {
            entry.level2_disabled = true;
            true
        }
        ["level", "1", "metric", m_s] => {
            if let Ok(m) = m_s.parse::<u32>() {
                entry.metric_l1 = Some(m);
                true
            } else {
                false
            }
        }
        ["level", "2", "metric", m_s] => {
            if let Ok(m) = m_s.parse::<u32>() {
                entry.metric_l2 = Some(m);
                true
            } else {
                false
            }
        }
        ["hello-authentication-key", key]
        | ["level", "1" | "2", "hello-authentication-key", key] => {
            entry.authentication_key = Some(SecretValue::new(*key));
            true
        }
        _ => {
            lower_isis_iface_bfd_tokens(tokens, entry)
                || lower_isis_iface_timer_tokens(tokens, entry)
        }
    }
}

fn lower_isis_iface_bfd_tokens(tokens: &[&str], entry: &mut JunosIsisIfaceBuilder) -> bool {
    match tokens {
        ["bfd-liveness-detection", "minimum-interval", ms_s]
        | [
            "level",
            "1" | "2",
            "bfd-liveness-detection",
            "minimum-interval",
            ms_s,
        ] => ms_s.parse::<u32>().is_ok_and(|ms| {
            entry.bfd_enabled = true;
            entry.bfd_min_tx_ms = Some(ms);
            entry.bfd_min_rx_ms = Some(ms);
            entry
                .bfd_multiplier
                .get_or_insert(JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER);
            true
        }),
        ["bfd-liveness-detection", "minimum-receive-interval", ms_s]
        | [
            "level",
            "1" | "2",
            "bfd-liveness-detection",
            "minimum-receive-interval",
            ms_s,
        ] => ms_s.parse::<u32>().is_ok_and(|ms| {
            entry.bfd_enabled = true;
            entry.bfd_min_rx_ms = Some(ms);
            entry
                .bfd_multiplier
                .get_or_insert(JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER);
            true
        }),
        [
            "bfd-liveness-detection",
            "transmit-interval",
            "minimum-interval",
            ms_s,
        ]
        | [
            "level",
            "1" | "2",
            "bfd-liveness-detection",
            "transmit-interval",
            "minimum-interval",
            ms_s,
        ] => ms_s.parse::<u32>().is_ok_and(|ms| {
            entry.bfd_enabled = true;
            entry.bfd_min_tx_ms = Some(ms);
            entry
                .bfd_multiplier
                .get_or_insert(JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER);
            true
        }),
        ["bfd-liveness-detection", "multiplier", mult_s]
        | [
            "level",
            "1" | "2",
            "bfd-liveness-detection",
            "multiplier",
            mult_s,
        ] => mult_s.parse::<u8>().is_ok_and(|m| {
            entry.bfd_enabled = true;
            entry.bfd_multiplier = Some(m);
            true
        }),
        _ => false,
    }
}

fn lower_isis_iface_timer_tokens(tokens: &[&str], entry: &mut JunosIsisIfaceBuilder) -> bool {
    match tokens {
        ["hold-time", sec_s] => sec_s.parse::<u32>().is_ok_and(|s| {
            entry.hold_time_l1 = Some(s);
            entry.hold_time_l2 = Some(s);
            true
        }),
        ["level", "1", "hold-time", sec_s] => sec_s.parse::<u32>().is_ok_and(|s| {
            entry.hold_time_l1 = Some(s);
            true
        }),
        ["level", "2", "hold-time", sec_s] => sec_s.parse::<u32>().is_ok_and(|s| {
            entry.hold_time_l2 = Some(s);
            true
        }),
        ["hello-interval", sec_s] => sec_s.parse::<u32>().is_ok_and(|s| {
            entry.hello_interval_l1 = Some(s);
            entry.hello_interval_l2 = Some(s);
            true
        }),
        ["level", "1", "hello-interval", sec_s] => sec_s.parse::<u32>().is_ok_and(|s| {
            entry.hello_interval_l1 = Some(s);
            true
        }),
        ["level", "2", "hello-interval", sec_s] => sec_s.parse::<u32>().is_ok_and(|s| {
            entry.hello_interval_l2 = Some(s);
            true
        }),
        ["priority", prio_s] => prio_s.parse::<u8>().is_ok_and(|p| {
            entry.priority_l1 = Some(p);
            entry.priority_l2 = Some(p);
            true
        }),
        ["level", "1", "priority", prio_s] => prio_s.parse::<u8>().is_ok_and(|p| {
            entry.priority_l1 = Some(p);
            true
        }),
        ["level", "2", "priority", prio_s] => prio_s.parse::<u8>().is_ok_and(|p| {
            entry.priority_l2 = Some(p);
            true
        }),
        _ => false,
    }
}

fn finalize_isis(builder_opt: Option<JunosIsisBuilder>, model: &mut NeutralConfig) {
    let Some(builder) = builder_opt else {
        return;
    };
    let mut proc = IsisProcess::new(DEFAULT_VRF);
    proc.net_address = builder.net_address;
    proc.level = match (builder.level1_disabled, builder.level2_disabled) {
        (true, false) => IsisLevel::Level2,
        (false, true) => IsisLevel::Level1,
        _ => IsisLevel::Level1_2,
    };

    for (iface_name, ib) in builder.interfaces {
        let iface = ensure_interface(model, &iface_name);
        let level = match (ib.level1_disabled, ib.level2_disabled) {
            (true, false) => Some(IsisLevel::Level2),
            (false, true) => Some(IsisLevel::Level1),
            _ => None,
        };
        let bfd = ib.bfd_enabled.then(|| {
            let tx = ib.bfd_min_tx_ms.or(ib.bfd_min_rx_ms).unwrap_or(50);
            let rx = ib.bfd_min_rx_ms.or(ib.bfd_min_tx_ms).unwrap_or(50);
            let mult = ib
                .bfd_multiplier
                .unwrap_or(JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER);
            InterfaceBfdConfig {
                enabled: true,
                timers: Some(BfdTimers::new(tx, rx, mult, false)),
                profile: None,
            }
        });
        iface.protocols_mut().isis = Some(IsisInterfaceConfig {
            process_tag: Some(DEFAULT_VRF.to_string()),
            level,
            metric_l1: ib.metric_l1,
            metric_l2: ib.metric_l2,
            passive: ib.passive,
            network_type: ib.network_type,
            authentication_key: ib.authentication_key,
            bfd,
            hello_interval_l1_secs: ib.hello_interval_l1,
            hello_interval_l2_secs: ib.hello_interval_l2,
            hold_time_l1_secs: ib.hold_time_l1,
            hold_time_l2_secs: ib.hold_time_l2,
            priority_l1: ib.priority_l1,
            priority_l2: ib.priority_l2,
            default_dis_hold_time_secs: Some(junos_isis_default_hold_time_secs(true)),
            default_non_dis_hold_time_secs: Some(junos_isis_default_hold_time_secs(false)),
            ..IsisInterfaceConfig::default()
        });
    }

    model.routing.isis_processes.push(proc);
}

fn emit_protocols_isis_processes(
    tree: &mut Tree,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for proc in &model.routing.isis_processes {
        if let Some(net) = &proc.net_address {
            tree.add_child(
                tree.root,
                &format!("set interfaces lo0 unit 0 family iso address {net}"),
                false,
                false,
            )?;
        }
        match proc.level {
            IsisLevel::Level1 => {
                tree.add_child(
                    tree.root,
                    "set protocols isis level 2 disable",
                    false,
                    false,
                )?;
            }
            IsisLevel::Level2 => {
                tree.add_child(
                    tree.root,
                    "set protocols isis level 1 disable",
                    false,
                    false,
                )?;
            }
            IsisLevel::Level1_2 => {}
        }
    }
    Ok(())
}

fn emit_protocols_isis(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    emit_protocols_isis_processes(tree, model)?;

    for iface in model.interfaces.values() {
        let Some(cfg) = iface.isis() else {
            continue;
        };
        if let Some((phys, unit)) = iface.name.split_once('.')
            && iface.name != "lo0.0"
        {
            tree.add_child(
                tree.root,
                &format!("set interfaces {phys} unit {unit} family iso"),
                false,
                false,
            )?;
        }
        let base = format!("set protocols isis interface {}", iface.name);
        let mut emitted_attr = false;
        if cfg.passive {
            tree.add_child(tree.root, &format!("{base} passive"), false, false)?;
            emitted_attr = true;
        }
        if cfg.network_type == Some(IsisNetworkType::PointToPoint) {
            tree.add_child(tree.root, &format!("{base} point-to-point"), false, false)?;
            emitted_attr = true;
        }
        match cfg.level {
            Some(IsisLevel::Level1) => {
                tree.add_child(tree.root, &format!("{base} level 2 disable"), false, false)?;
                emitted_attr = true;
            }
            Some(IsisLevel::Level2) => {
                tree.add_child(tree.root, &format!("{base} level 1 disable"), false, false)?;
                emitted_attr = true;
            }
            _ => {}
        }
        if let Some(m1) = cfg.metric_l1 {
            tree.add_child(
                tree.root,
                &format!("{base} level 1 metric {m1}"),
                false,
                false,
            )?;
            emitted_attr = true;
        }
        if let Some(m2) = cfg.metric_l2 {
            tree.add_child(
                tree.root,
                &format!("{base} level 2 metric {m2}"),
                false,
                false,
            )?;
            emitted_attr = true;
        }
        if let Some(key) = &cfg.authentication_key {
            tree.add_child(
                tree.root,
                &format!(
                    "{base} hello-authentication-key {}",
                    format_junos_token(key.reveal())
                ),
                false,
                false,
            )?;
            emitted_attr = true;
        }
        if emit_junos_isis_iface_bfd(tree, &base, cfg)? {
            emitted_attr = true;
        }
        if emit_junos_isis_iface_timers(tree, &base, cfg)? {
            emitted_attr = true;
        }
        if !emitted_attr {
            tree.add_child(tree.root, &base, false, false)?;
        }
    }

    Ok(())
}

fn emit_junos_isis_iface_bfd(
    tree: &mut Tree,
    base: &str,
    cfg: &IsisInterfaceConfig,
) -> Result<bool, RenderError> {
    let Some(bfd) = &cfg.bfd else {
        return Ok(false);
    };
    if !bfd.enabled {
        return Ok(false);
    }
    if let Some(t) = bfd.timers {
        if t.desired_min_tx_ms == t.required_min_rx_ms {
            tree.add_child(
                tree.root,
                &format!(
                    "{base} bfd-liveness-detection minimum-interval {}",
                    t.desired_min_tx_ms
                ),
                false,
                false,
            )?;
        } else {
            tree.add_child(
                tree.root,
                &format!(
                    "{base} bfd-liveness-detection minimum-receive-interval {}",
                    t.required_min_rx_ms
                ),
                false,
                false,
            )?;
            tree.add_child(
                tree.root,
                &format!(
                    "{base} bfd-liveness-detection transmit-interval minimum-interval {}",
                    t.desired_min_tx_ms
                ),
                false,
                false,
            )?;
        }
        if t.detect_multiplier != JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER {
            tree.add_child(
                tree.root,
                &format!(
                    "{base} bfd-liveness-detection multiplier {}",
                    t.detect_multiplier
                ),
                false,
                false,
            )?;
        }
    } else {
        tree.add_child(
            tree.root,
            &format!("{base} bfd-liveness-detection minimum-interval 50"),
            false,
            false,
        )?;
    }
    Ok(true)
}

fn emit_junos_isis_iface_timers(
    tree: &mut Tree,
    base: &str,
    cfg: &IsisInterfaceConfig,
) -> Result<bool, RenderError> {
    let mut any = false;
    for (lvl, val) in [
        (1, cfg.hello_interval_l1_secs),
        (2, cfg.hello_interval_l2_secs),
    ] {
        if let Some(h) = val {
            tree.add_child(
                tree.root,
                &format!("{base} level {lvl} hello-interval {h}"),
                false,
                false,
            )?;
            any = true;
        }
    }
    for (lvl, val) in [(1, cfg.hold_time_l1_secs), (2, cfg.hold_time_l2_secs)] {
        if let Some(ht) = val {
            tree.add_child(
                tree.root,
                &format!("{base} level {lvl} hold-time {ht}"),
                false,
                false,
            )?;
            any = true;
        }
    }
    for (lvl, val) in [(1, cfg.priority_l1), (2, cfg.priority_l2)] {
        if let Some(p) = val {
            tree.add_child(
                tree.root,
                &format!("{base} level {lvl} priority {p}"),
                false,
                false,
            )?;
            any = true;
        }
    }
    Ok(any)
}

// ---------------------------------------------------------------------------
// Junos interface-range expansion (#5869), OSPF interface all (#6399),
// defensive rib-groups (#6579), and extended SRX security policies (#9348, #1237)
// ---------------------------------------------------------------------------

fn expand_junos_member_range(start_iface: &str, end_iface: &str) -> Vec<String> {
    fn split_trailing_num(s: &str) -> Option<(&str, u32)> {
        let digit_start = s.rfind(|c: char| !c.is_ascii_digit()).map_or(0, |i| i + 1);
        if digit_start >= s.len() {
            return None;
        }
        let num = s[digit_start..].parse::<u32>().ok()?;
        Some((&s[..digit_start], num))
    }

    if let (Some((p1, n1)), Some((p2, n2))) = (
        split_trailing_num(start_iface),
        split_trailing_num(end_iface),
    ) && p1 == p2
        && n1 <= n2
        && n2 - n1 <= 256
    {
        return (n1..=n2).map(|n| format!("{p1}{n}")).collect();
    }
    Vec::new()
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn lower_interface_range_tokens(
    range_name: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    state: &mut JunosLowerState,
) -> bool {
    let range = state
        .interface_ranges
        .entry(range_name.to_string())
        .or_default();
    match rest {
        ["member", iface] => {
            if iface.contains('*') || iface.contains('?') || iface.contains('[') {
                // Wildcard or character-class member pattern (#4849).
                let expanded = expand_junos_char_class_pattern(iface);
                if expanded.is_empty() {
                    if !range.member_patterns.iter().any(|p| p == iface) {
                        range.member_patterns.push((*iface).to_string());
                    }
                } else {
                    for concrete in expanded {
                        if !range.members.contains(&concrete) {
                            range.members.push(concrete);
                        }
                    }
                }
            } else if !range.members.iter().any(|m| m == iface) {
                range.members.push((*iface).to_string());
            }
            range.node_ids.push(node_id);
            false
        }
        ["disable"] => {
            range.phys_disabled = true;
            range.node_ids.push(node_id);
            false
        }
        ["mtu", mtu_str] => {
            if let Ok(mtu) = mtu_str.parse::<u32>() {
                range.phys_mtu = Some(mtu);
                range.node_ids.push(node_id);
            }
            false
        }
        ["description", desc_parts @ ..] if !desc_parts.is_empty() => {
            range.phys_description = Some(clean_junos_description(desc_parts));
            range.node_ids.push(node_id);
            false
        }
        ["member-range", start_iface, "to", end_iface] => {
            for expanded in expand_junos_member_range(start_iface, end_iface) {
                if !range.members.contains(&expanded) {
                    range.members.push(expanded);
                }
            }
            range.node_ids.push(node_id);
            false
        }
        ["native-vlan-id", vid_or_name] => {
            range.phys_native_vlan =
                Some(((*vid_or_name).to_string(), node_id, line_text.to_string()));
            false
        }
        [
            "unit",
            unit_str,
            "family",
            "ethernet-switching",
            es_rest @ ..,
        ] => {
            let unit = range.units.entry((*unit_str).to_string()).or_default();
            match es_rest {
                [] => {
                    if unit.switchport_mode.is_none() {
                        unit.switchport_mode = Some(SwitchportMode::Access);
                    }
                    unit.node_ids.push(node_id);
                    false
                }
                ["interface-mode" | "port-mode", "access"] => {
                    unit.switchport_mode = Some(SwitchportMode::Access);
                    unit.node_ids.push(node_id);
                    false
                }
                ["interface-mode" | "port-mode", "trunk"] => {
                    unit.switchport_mode = Some(SwitchportMode::Trunk);
                    unit.node_ids.push(node_id);
                    false
                }
                ["native-vlan-id", vid_or_name] => {
                    unit.native_vlan =
                        Some(((*vid_or_name).to_string(), node_id, line_text.to_string()));
                    false
                }
                ["vlan", "members", members @ ..] if !members.is_empty() => {
                    for &raw in members {
                        let cleaned = raw.trim_matches(|c| c == '[' || c == ']');
                        if !cleaned.is_empty() {
                            unit.vlan_members.push((
                                cleaned.to_string(),
                                node_id,
                                line_text.to_string(),
                            ));
                        }
                    }
                    false
                }
                _ => false,
            }
        }
        [
            "unit",
            unit_str,
            "family",
            family @ ("inet" | "inet6"),
            "filter",
            filter_rest @ ..,
        ] => {
            let unit = range.units.entry((*unit_str).to_string()).or_default();
            match filter_rest {
                [dir @ ("input" | "output"), acl_name]
                | [dir @ ("input" | "output"), "filter-name", acl_name] => {
                    unit.filters.push((
                        (*family).to_string(),
                        (*dir).to_string(),
                        (*acl_name).to_string(),
                        line_text.to_string(),
                    ));
                    unit.node_ids.push(node_id);
                    false
                }
                [list_dir @ ("input-list" | "output-list"), list_tokens @ ..]
                    if !list_tokens.is_empty() =>
                {
                    let dir = if *list_dir == "input-list" {
                        "input"
                    } else {
                        "output"
                    };
                    for &raw in list_tokens {
                        let cleaned = raw.trim_matches(|c| c == '[' || c == ']');
                        if !cleaned.is_empty() {
                            unit.filters.push((
                                (*family).to_string(),
                                dir.to_string(),
                                cleaned.to_string(),
                                line_text.to_string(),
                            ));
                        }
                    }
                    unit.node_ids.push(node_id);
                    false
                }
                _ => false,
            }
        }
        _ => false,
    }
}

#[allow(clippy::cognitive_complexity)]
fn expand_interface_ranges(
    ranges: BTreeMap<String, JunosInterfaceRange>,
    pending_iface_vlans: &mut Vec<(String, String, NodeId, String)>,
    pending_native_vlans: &mut Vec<(String, String, NodeId, String)>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let known_phys_ifaces: BTreeSet<String> = model
        .interfaces
        .keys()
        .map(|name| {
            name.split_once('.')
                .map_or(name.as_str(), |(p, _)| p)
                .to_string()
        })
        .collect();

    for mut range in ranges.into_values() {
        for pat in &range.member_patterns {
            for phys in &known_phys_ifaces {
                if junos_wildcard_matches(pat, phys) && !range.members.contains(phys) {
                    range.members.push(phys.clone());
                }
            }
        }
        if range.members.is_empty() {
            continue;
        }
        for &nid in &range.node_ids {
            consumed.mark(nid);
        }
        for member in &range.members {
            if range.phys_disabled || range.phys_mtu.is_some() || range.phys_description.is_some() {
                let phys_iface = ensure_interface(model, member);
                if range.phys_disabled {
                    phys_iface.enabled = false;
                }
                if phys_iface.mtu.is_none()
                    && let Some(mtu) = range.phys_mtu
                {
                    phys_iface.mtu = Some(mtu);
                }
                if phys_iface.description.is_none()
                    && let Some(ref desc) = range.phys_description
                {
                    phys_iface.set_description(desc.clone());
                }
            }
            if let Some((ref nv_tok, nid, ref line)) = range.phys_native_vlan {
                ensure_interface(model, member);
                pending_native_vlans.push((member.clone(), nv_tok.clone(), nid, line.clone()));
            }
            for (unit_str, unit_cfg) in &range.units {
                let logical_name = format!("{member}.{unit_str}");
                let iface = ensure_interface(model, &logical_name);
                if iface.switchport_mode().is_none()
                    && let Some(mode) = unit_cfg.switchport_mode
                {
                    iface.l2_mut().mode = Some(mode);
                }
                if let Some((ref nv_tok, nid, ref line)) = unit_cfg.native_vlan {
                    pending_native_vlans.push((
                        logical_name.clone(),
                        nv_tok.clone(),
                        nid,
                        line.clone(),
                    ));
                }
                for (vlan_tok, nid, line) in &unit_cfg.vlan_members {
                    pending_iface_vlans.push((
                        logical_name.clone(),
                        vlan_tok.clone(),
                        *nid,
                        line.clone(),
                    ));
                }
                for (family, dir, acl_name, line) in &unit_cfg.filters {
                    lower_unit_filter_ref(&logical_name, family, dir, acl_name, line, model, false);
                }
                for &nid in &unit_cfg.node_ids {
                    consumed.mark(nid);
                }
            }
        }
    }
}

fn expand_ospf_interface_all(
    ospf: &mut OspfProcess,
    disabled: Option<&BTreeSet<String>>,
    model: &NeutralConfig,
) {
    if let Some(disabled_set) = disabled {
        for iface_name in disabled_set {
            ospf.interface_areas.remove(iface_name);
            ospf.passive_interfaces.remove(iface_name);
            ospf.interface_costs.remove(iface_name);
        }
    }

    let Some(all_area) = ospf.interface_areas.remove("all") else {
        return;
    };
    let all_passive = ospf.passive_interfaces.remove("all");
    let all_cost = ospf.interface_costs.remove("all");

    for (iface_name, iface) in &model.interfaces {
        if !iface.enabled || iface.ipv4_addresses().is_empty() {
            continue;
        }
        let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
        if iface_vrf != ospf.vrf {
            continue;
        }
        if disabled.is_some_and(|set| set.contains(iface_name)) {
            continue;
        }
        ospf.interface_areas
            .entry(iface_name.clone())
            .or_insert(all_area);
        if all_passive {
            ospf.passive_interfaces.insert(iface_name.clone());
        }
        if let Some(cost) = all_cost {
            ospf.interface_costs
                .entry(iface_name.clone())
                .or_insert(cost);
        }
    }
}

fn normalize_junos_master_rib(rib: &str) -> &str {
    match rib {
        "master.inet.0" => "inet.0",
        "master.inet6.0" => "inet6.0",
        other => other,
    }
}

/// Returns `true` if `name` is a Junos non-default RIB table name such as
/// `inet.2`, `inet6.2`, `VRF.inet.123`, `VRF.inet6.123`, or `mpls.0` (#3050).
#[must_use]
pub fn is_junos_non_default_rib_name(name: &str) -> bool {
    let trimmed = name.trim();
    if matches!(trimmed, "mpls.0" | "iso.0" | "inetflow.0" | "inet6flow.0") {
        return true;
    }
    let suffix = trimmed
        .strip_prefix("inet.")
        .or_else(|| trimmed.strip_prefix("inet6."))
        .or_else(|| {
            trimmed
                .rsplit_once(".inet.")
                .filter(|(prefix, _)| !prefix.is_empty())
                .map(|(_, num)| num)
        })
        .or_else(|| {
            trimmed
                .rsplit_once(".inet6.")
                .filter(|(prefix, _)| !prefix.is_empty())
                .map(|(_, num)| num)
        });
    suffix
        .is_some_and(|num| !num.is_empty() && num != "0" && num.bytes().all(|b| b.is_ascii_digit()))
}

fn resolve_junos_rib_table(context_vrf: &str, rib_name: &str) -> (String, bool) {
    let norm = normalize_junos_master_rib(rib_name.trim());
    if norm == "inet.0" || norm == "inet6.0" {
        return (context_vrf.to_string(), false);
    }
    if let Some(prefix_vrf) = norm
        .strip_suffix(".inet.0")
        .or_else(|| norm.strip_suffix(".inet6.0"))
        && !prefix_vrf.is_empty()
    {
        return (prefix_vrf.to_string(), false);
    }
    if context_vrf != DEFAULT_VRF && !norm.starts_with(&format!("{context_vrf}.")) {
        return (format!("{context_vrf}.{norm}"), true);
    }
    (norm.to_string(), true)
}

fn vrf_to_junos_rib_name_preserving_non_default(vrf: &str) -> String {
    if vrf == DEFAULT_VRF {
        "inet.0".to_string()
    } else if is_junos_non_default_rib_name(vrf) {
        vrf.to_string()
    } else {
        format!("{vrf}.inet.0")
    }
}

fn emit_junos_rib_groups_local(
    tree: &mut Tree,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    for rg in vendor_ext
        .into_iter()
        .flat_map(|e| e.data().rib_groups.values())
    {
        if let Some(src) = &rg.source_vrf {
            let exp_rib = vrf_to_junos_rib_name_preserving_non_default(src);
            tree.add_child(
                tree.root,
                &format!(
                    "set routing-options rib-groups {} export-rib {exp_rib}",
                    rg.name
                ),
                false,
                false,
            )?;
            tree.add_child(
                tree.root,
                &format!(
                    "set routing-options rib-groups {} import-rib {exp_rib}",
                    rg.name
                ),
                false,
                false,
            )?;
        }
        for target in &rg.target_vrfs {
            let imp_rib = vrf_to_junos_rib_name_preserving_non_default(target);
            tree.add_child(
                tree.root,
                &format!(
                    "set routing-options rib-groups {} import-rib {imp_rib}",
                    rg.name
                ),
                false,
                false,
            )?;
        }
        if let Some(pol) = &rg.import_policy {
            tree.add_child(
                tree.root,
                &format!(
                    "set routing-options rib-groups {} import-policy {pol}",
                    rg.name
                ),
                false,
                false,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn lower_junos_rib_groups_defensive(
    rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
    vendor_ext: &mut Option<Box<VendorExtension>>,
) -> bool {
    match rest {
        ["rib-groups", name] => {
            vendor_ext
                .get_or_insert_with(|| {
                    Box::new(VendorExtension::for_platform(Platform::JuniperJunos))
                })
                .data_mut()
                .rib_groups
                .entry((*name).to_string())
                .or_insert_with(|| hier_config_ir::vrf_leak::RibGroup {
                    name: (*name).to_string(),
                    ..hier_config_ir::vrf_leak::RibGroup::default()
                });
            true
        }
        [
            "rib-groups",
            name,
            "export-rib" | "import-rib" | "import-policy",
        ] => {
            // Partial / truncated rib-group statement — ensure entry exists without panicking (#6579).
            vendor_ext
                .get_or_insert_with(|| {
                    Box::new(VendorExtension::for_platform(Platform::JuniperJunos))
                })
                .data_mut()
                .rib_groups
                .entry((*name).to_string())
                .or_insert_with(|| hier_config_ir::vrf_leak::RibGroup {
                    name: (*name).to_string(),
                    ..hier_config_ir::vrf_leak::RibGroup::default()
                });
            true
        }
        ["rib-groups", name, "export-rib", rib] => {
            let norm = normalize_junos_master_rib(rib);
            if is_junos_non_default_rib_name(norm) {
                ensure_vrf(model, norm);
            }
            let normalized = ["rib-groups", *name, "export-rib", norm];
            crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(
                &normalized,
                line_text,
                model,
                vendor_ext,
            )
        }
        ["rib-groups", name, "import-rib", ribs @ ..] if !ribs.is_empty() => {
            let mut normalized: Vec<&str> = Vec::with_capacity(ribs.len() + 3);
            normalized.push("rib-groups");
            normalized.push(*name);
            normalized.push("import-rib");
            for &tok in ribs {
                let cleaned = tok.trim_matches(|c| c == '[' || c == ']');
                if !cleaned.is_empty() {
                    let norm = normalize_junos_master_rib(cleaned);
                    if is_junos_non_default_rib_name(norm) {
                        ensure_vrf(model, norm);
                    }
                    normalized.push(norm);
                }
            }
            if normalized.len() == 3 {
                vendor_ext
                    .get_or_insert_with(|| {
                        Box::new(VendorExtension::for_platform(Platform::JuniperJunos))
                    })
                    .data_mut()
                    .rib_groups
                    .entry((*name).to_string())
                    .or_insert_with(|| hier_config_ir::vrf_leak::RibGroup {
                        name: (*name).to_string(),
                        ..hier_config_ir::vrf_leak::RibGroup::default()
                    });
                true
            } else {
                crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(
                    &normalized,
                    line_text,
                    model,
                    vendor_ext,
                )
            }
        }
        ["rib-groups", name, "import-policy", pols @ ..] if !pols.is_empty() => {
            let rg = vendor_ext
                .get_or_insert_with(|| {
                    Box::new(VendorExtension::for_platform(Platform::JuniperJunos))
                })
                .data_mut()
                .rib_groups
                .entry((*name).to_string())
                .or_insert_with(|| hier_config_ir::vrf_leak::RibGroup {
                    name: (*name).to_string(),
                    ..hier_config_ir::vrf_leak::RibGroup::default()
                });
            let mut recorded_any = false;
            for &raw in pols {
                let pol = raw.trim_matches(|c| c == '[' || c == ']');
                if pol.is_empty() {
                    continue;
                }
                if rg.import_policy.is_none() {
                    rg.import_policy = Some(pol.to_string());
                }
                model.structure_references_mut().push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, pol),
                    context: format!("routing-options rib-groups {name} import-policy"),
                    line_text: Some(line_text.to_string()),
                });
                recorded_any = true;
            }
            recorded_any
        }
        ["interface-routes", "rib-group", ..] => true,
        _ => {
            crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(rest, line_text, model, vendor_ext)
        }
    }
}

fn parse_junos_srx_prefix_token(raw: &str) -> Option<IpPrefix> {
    if let Ok(pfx) = raw.parse::<IpPrefix>() {
        return Some(pfx);
    }
    match raw.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Ipv4Prefix::new(v4, 32).ok().map(IpPrefix::V4),
        IpAddr::V6(v6) => Ipv6Prefix::new(v6, 128).ok().map(IpPrefix::V6),
    }
}

#[allow(clippy::too_many_lines)]
fn lower_junos_security_extended(
    rest: &[&str],
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    match rest {
        ["address-book", "global", "address", addr_name, prefix_str] => {
            if let Some(pfx) = parse_junos_srx_prefix_token(prefix_str) {
                state
                    .global_address_book
                    .insert((*addr_name).to_string(), pfx);
                true
            } else {
                false
            }
        }
        ["policies", "global", "policy", policy_name, tail @ ..] => {
            if !state.global_policies.contains_key(*policy_name) {
                state.global_policy_order.push((*policy_name).to_string());
            }
            let entry = state
                .global_policies
                .entry((*policy_name).to_string())
                .or_default();
            match tail {
                ["match", "from-zone", z] => {
                    if !z.eq_ignore_ascii_case("any") {
                        entry.src_zones.insert((*z).to_string());
                    }
                    true
                }
                ["match", "to-zone", z] => {
                    if !z.eq_ignore_ascii_case("any") {
                        entry.dst_zones.insert((*z).to_string());
                    }
                    true
                }
                ["match", "source-address", addr] => {
                    entry.src_addrs.push((*addr).to_string());
                    true
                }
                ["match", "destination-address", addr] => {
                    entry.dst_addrs.push((*addr).to_string());
                    true
                }
                ["match", "source-address-excluded"] => {
                    entry.negate_src_addresses = true;
                    state
                        .srx_address_exclusions
                        .entry((
                            "any".to_string(),
                            "any".to_string(),
                            (*policy_name).to_string(),
                        ))
                        .or_default()
                        .0 = true;
                    true
                }
                ["match", "destination-address-excluded"] => {
                    entry.negate_dst_addresses = true;
                    state
                        .srx_address_exclusions
                        .entry((
                            "any".to_string(),
                            "any".to_string(),
                            (*policy_name).to_string(),
                        ))
                        .or_default()
                        .1 = true;
                    true
                }
                ["match", "application", app] => {
                    if !app.eq_ignore_ascii_case("any") {
                        entry.applications.insert((*app).to_string());
                    }
                    true
                }
                ["then", "permit", ..] => {
                    entry.action = Some(AclAction::Permit);
                    true
                }
                ["then", "deny" | "reject", ..] => {
                    entry.action = Some(AclAction::Deny);
                    true
                }
                ["then", "log", ..] => {
                    entry.log = true;
                    true
                }
                ["then", "count"] => true,
                _ => false,
            }
        }
        [
            "policies",
            "from-zone",
            src_zone,
            "to-zone",
            dst_zone,
            "policy",
            policy_name,
            tail @ ..,
        ] => match tail {
            ["match", "source-address-excluded"] => {
                state
                    .srx_address_exclusions
                    .entry((
                        (*src_zone).to_string(),
                        (*dst_zone).to_string(),
                        (*policy_name).to_string(),
                    ))
                    .or_default()
                    .0 = true;
                true
            }
            ["match", "destination-address-excluded"] => {
                state
                    .srx_address_exclusions
                    .entry((
                        (*src_zone).to_string(),
                        (*dst_zone).to_string(),
                        (*policy_name).to_string(),
                    ))
                    .or_default()
                    .1 = true;
                true
            }
            ["then", "permit", _modifier, ..] => {
                // Support SRX modifiers like `then permit no-services-offload` (#9348).
                // Return `false` so the exact modifier line is preserved losslessly in residual.
                let base = [
                    "policies",
                    "from-zone",
                    *src_zone,
                    "to-zone",
                    *dst_zone,
                    "policy",
                    *policy_name,
                    "then",
                    "permit",
                ];
                let _ = crate::firewall_codecs::lower_junos_security_tokens(
                    &base,
                    model,
                    &mut state.firewall,
                );
                false
            }
            ["then", "deny" | "reject", _modifier, ..] => {
                let base = [
                    "policies",
                    "from-zone",
                    *src_zone,
                    "to-zone",
                    *dst_zone,
                    "policy",
                    *policy_name,
                    "then",
                    "deny",
                ];
                let _ = crate::firewall_codecs::lower_junos_security_tokens(
                    &base,
                    model,
                    &mut state.firewall,
                );
                false
            }
            ["then", "count"] => false,
            _ => crate::firewall_codecs::lower_junos_security_tokens(
                rest,
                model,
                &mut state.firewall,
            ),
        },
        _ => crate::firewall_codecs::lower_junos_security_tokens(rest, model, &mut state.firewall),
    }
}

fn finalize_junos_global_policies(
    policy_order: &[String],
    policies: &BTreeMap<String, JunosGlobalPolicyBuilder>,
    global_address_book: &BTreeMap<String, IpPrefix>,
    model: &mut NeutralConfig,
) {
    for policy_name in policy_order {
        let Some(builder) = policies.get(policy_name) else {
            continue;
        };
        let action = builder.action.unwrap_or(AclAction::Deny);
        let mut rule = ZonePolicyRule::new(policy_name, action)
            .with_stateful(true)
            .with_log(builder.log);
        for z in &builder.src_zones {
            rule.src_zones.insert(z.clone());
        }
        for z in &builder.dst_zones {
            rule.dst_zones.insert(z.clone());
        }
        for addr in &builder.src_addrs {
            if addr.eq_ignore_ascii_case("any") {
                continue;
            }
            if let Some(pfx) = global_address_book
                .get(addr)
                .copied()
                .or_else(|| parse_junos_srx_prefix_token(addr))
            {
                rule.src_prefixes.push(pfx);
            }
        }
        for addr in &builder.dst_addrs {
            if addr.eq_ignore_ascii_case("any") {
                continue;
            }
            if let Some(pfx) = global_address_book
                .get(addr)
                .copied()
                .or_else(|| parse_junos_srx_prefix_token(addr))
            {
                rule.dst_prefixes.push(pfx);
            }
        }
        rule.applications = builder.applications.iter().cloned().collect();
        rule.negate_src_addresses = builder.negate_src_addresses;
        rule.negate_dst_addresses = builder.negate_dst_addresses;
        model
            .defined_structures_mut()
            .insert(StructureId::new(StructureKind::FirewallPolicy, policy_name));
        model.security_mut().zone_policies.push(Arc::new(rule));
    }
}

fn emit_junos_srx_address_exclusions(
    tree: &mut Tree,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for rule in model.zone_policies() {
        if !rule.negate_src_addresses && !rule.negate_dst_addresses {
            continue;
        }
        let src_zones: Vec<&str> = if rule.src_zones.is_empty() {
            vec!["any"]
        } else {
            rule.src_zones.iter().collect()
        };
        let dst_zones: Vec<&str> = if rule.dst_zones.is_empty() {
            vec!["any"]
        } else {
            rule.dst_zones.iter().collect()
        };
        for src in &src_zones {
            for dst in &dst_zones {
                let prefix = format!(
                    "set security policies from-zone {src} to-zone {dst} policy {}",
                    rule.name
                );
                if rule.negate_src_addresses {
                    tree.add_child(
                        tree.root,
                        &format!("{prefix} match source-address-excluded"),
                        false,
                        false,
                    )?;
                }
                if rule.negate_dst_addresses {
                    tree.add_child(
                        tree.root,
                        &format!("{prefix} match destination-address-excluded"),
                        false,
                        false,
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn apply_junos_srx_address_exclusions(
    exclusions: &BTreeMap<(String, String, String), (bool, bool)>,
    model: &mut NeutralConfig,
) {
    if exclusions.is_empty() {
        return;
    }
    let Some(sec) = model.security.as_deref_mut() else {
        return;
    };
    for rule_arc in &mut sec.zone_policies {
        let mut neg_src = rule_arc.negate_src_addresses;
        let mut neg_dst = rule_arc.negate_dst_addresses;
        for ((from_zone, to_zone, policy_name), &(excl_src, excl_dst)) in exclusions {
            if rule_arc.name != *policy_name {
                continue;
            }
            let src_match = from_zone == "any"
                || rule_arc.src_zones.is_empty()
                || rule_arc.src_zones.contains(from_zone);
            let dst_match = to_zone == "any"
                || rule_arc.dst_zones.is_empty()
                || rule_arc.dst_zones.contains(to_zone);
            if src_match && dst_match {
                neg_src |= excl_src;
                neg_dst |= excl_dst;
            }
        }
        if neg_src != rule_arc.negate_src_addresses || neg_dst != rule_arc.negate_dst_addresses {
            let rule = Arc::make_mut(rule_arc);
            rule.negate_src_addresses = neg_src;
            rule.negate_dst_addresses = neg_dst;
        }
    }
}

// ---------------------------------------------------------------------------
// Batfish Wave 1 Junos helpers (#6187, #8577, #4849, #3437, #5036, #2972,
// #1792, #10400, #6411, #3636, #5986, #6185, #8321, #1607, #1606, #1238,
// #5686, #10488, #6576, #4850, #7950, #2837)
// ---------------------------------------------------------------------------

fn parse_junos_route_filter(prefix_s: &str, rf_rest: &[&str]) -> Option<JunosRouteFilterEntry> {
    let prefix = prefix_s.parse::<IpPrefix>().ok()?;
    let base_len = prefix.prefix_len();
    let max_bits: u8 = match prefix {
        IpPrefix::V4(_) => 32,
        IpPrefix::V6(_) => 128,
    };

    let (min_len, max_len, is_exact, action_tail) = match rf_rest {
        ["exact", tail @ ..] => (None, None, true, tail),
        ["orlonger", tail @ ..] => (Some(base_len), Some(max_bits), false, tail),
        ["longer", tail @ ..] => {
            let min = base_len.saturating_add(1).min(max_bits);
            (Some(min), Some(max_bits), false, tail)
        }
        ["upto", upto_s, tail @ ..] => {
            let upto = upto_s.trim_start_matches('/').parse::<u8>().ok()?;
            (Some(base_len), Some(upto.min(max_bits)), false, tail)
        }
        ["prefix-length-range", range_s, tail @ ..] => {
            let (lo_s, hi_s) = range_s.split_once('-')?;
            let lo = lo_s.trim_start_matches('/').parse::<u8>().ok()?;
            let hi = hi_s.trim_start_matches('/').parse::<u8>().ok()?;
            (Some(lo.min(max_bits)), Some(hi.min(max_bits)), false, tail)
        }
        _ => return None,
    };

    let inline_action = match action_tail {
        ["accept", ..] => Some(RoutePolicyAction::Permit),
        ["reject", ..] => Some(RoutePolicyAction::Deny),
        _ => None,
    };

    Some(JunosRouteFilterEntry {
        prefix,
        min_prefix_len: min_len,
        max_prefix_len: max_len,
        inline_action,
        is_exact,
    })
}

fn build_rf_from_prefix_list_entry(
    prefix: IpPrefix,
    match_type: &str,
    inline_action: Option<RoutePolicyAction>,
) -> Option<JunosRouteFilterEntry> {
    let base_len = prefix.prefix_len();
    let max_bits: u8 = match prefix {
        IpPrefix::V4(_) => 32,
        IpPrefix::V6(_) => 128,
    };
    let (min_len, max_len, is_exact) = match match_type {
        "exact" => (None, None, true),
        "orlonger" => (Some(base_len), Some(max_bits), false),
        "longer" => (
            Some(base_len.saturating_add(1).min(max_bits)),
            Some(max_bits),
            false,
        ),
        _ => return None,
    };
    Some(JunosRouteFilterEntry {
        prefix,
        min_prefix_len: min_len,
        max_prefix_len: max_len,
        inline_action,
        is_exact,
    })
}

/// Applies Junos `apply-groups` inheritance in exact precedence order:
/// explicit global config > first group in `apply-groups` > subsequent groups (#3437, #6411).
fn apply_junos_groups(
    groups: &BTreeMap<String, Vec<Vec<String>>>,
    global_apply_groups: &[String],
    iface_apply_groups: &BTreeMap<String, Vec<String>>,
    model: &mut NeutralConfig,
) {
    for group_name in global_apply_groups {
        let Some(stmts) = groups.get(group_name) else {
            continue;
        };
        apply_group_statements_globally(stmts, model);
    }

    for (iface_name, group_names) in iface_apply_groups {
        for group_name in group_names {
            let Some(stmts) = groups.get(group_name) else {
                continue;
            };
            apply_group_statements_to_interface(stmts, iface_name, model);
        }
    }
}

fn apply_group_statements_globally(stmts: &[Vec<String>], model: &mut NeutralConfig) {
    let all_iface_names: Vec<String> = model.interfaces.keys().cloned().collect();
    for stmt in stmts {
        let refs: Vec<&str> = stmt.iter().map(String::as_str).collect();
        match refs.as_slice() {
            ["system", "host-name", host] => {
                if model.system.hostname.is_none() {
                    model.system.hostname = Some((*host).to_string());
                }
            }
            ["interfaces", if_pat, "mtu", mtu_s] => {
                if let Ok(mtu) = mtu_s.parse::<u32>() {
                    for iface_name in &all_iface_names {
                        let phys = iface_name
                            .split_once('.')
                            .map_or(iface_name.as_str(), |(p, _)| p);
                        let phys_has_explicit_mtu = phys != iface_name.as_str()
                            && model.interfaces.get(phys).and_then(|p| p.mtu).is_some();
                        if !phys_has_explicit_mtu
                            && junos_wildcard_matches(if_pat, phys)
                            && let Some(iface) = model.interfaces.get_mut(iface_name)
                            && iface.mtu.is_none()
                        {
                            iface.mtu = Some(mtu);
                        }
                    }
                }
            }
            ["interfaces", if_pat, "disable"] => {
                for iface_name in &all_iface_names {
                    let phys = iface_name
                        .split_once('.')
                        .map_or(iface_name.as_str(), |(p, _)| p);
                    if junos_wildcard_matches(if_pat, phys)
                        && let Some(iface) = model.interfaces.get_mut(iface_name)
                    {
                        iface.enabled = false;
                    }
                }
            }
            ["interfaces", if_pat, "unit", unit_pat, unit_rest @ ..] => {
                for iface_name in &all_iface_names {
                    let Some((phys, unit)) = iface_name.split_once('.') else {
                        continue;
                    };
                    if !junos_wildcard_matches(if_pat, phys)
                        || !junos_wildcard_matches(unit_pat, unit)
                    {
                        continue;
                    }
                    if let Some(iface) = model.interfaces.get_mut(iface_name) {
                        apply_group_unit_attr(iface, unit_rest);
                    }
                }
            }
            _ => {}
        }
    }
}

fn apply_group_statements_to_interface(
    stmts: &[Vec<String>],
    target_iface: &str,
    model: &mut NeutralConfig,
) {
    let target_names: Vec<String> = model
        .interfaces
        .keys()
        .filter(|name| {
            name.as_str() == target_iface
                || name
                    .strip_prefix(target_iface)
                    .is_some_and(|rest| rest.starts_with('.'))
        })
        .cloned()
        .collect();
    for stmt in stmts {
        let refs: Vec<&str> = stmt.iter().map(String::as_str).collect();
        match refs.as_slice() {
            ["interfaces", if_pat, "mtu", mtu_s] => {
                if let Ok(mtu) = mtu_s.parse::<u32>() {
                    for name in &target_names {
                        let phys = name.split_once('.').map_or(name.as_str(), |(p, _)| p);
                        let phys_has_explicit_mtu = phys != name.as_str()
                            && model.interfaces.get(phys).and_then(|p| p.mtu).is_some();
                        if !phys_has_explicit_mtu
                            && junos_wildcard_matches(if_pat, phys)
                            && let Some(iface) = model.interfaces.get_mut(name)
                            && iface.mtu.is_none()
                        {
                            iface.mtu = Some(mtu);
                        }
                    }
                }
            }
            ["interfaces", if_pat, "disable"] => {
                for name in &target_names {
                    let phys = name.split_once('.').map_or(name.as_str(), |(p, _)| p);
                    if junos_wildcard_matches(if_pat, phys)
                        && let Some(iface) = model.interfaces.get_mut(name)
                    {
                        iface.enabled = false;
                    }
                }
            }
            ["interfaces", if_pat, "unit", unit_pat, unit_rest @ ..] => {
                for name in &target_names {
                    let Some((phys, unit)) = name.split_once('.') else {
                        continue;
                    };
                    if junos_wildcard_matches(if_pat, phys)
                        && junos_wildcard_matches(unit_pat, unit)
                        && let Some(iface) = model.interfaces.get_mut(name)
                    {
                        apply_group_unit_attr(iface, unit_rest);
                    }
                }
            }
            _ => {}
        }
    }
}

fn apply_group_unit_attr(iface: &mut NeutralInterface, unit_rest: &[&str]) {
    match unit_rest {
        ["disable"] => iface.enabled = false,
        ["mtu", mtu_s] | ["family", "inet", "mtu", mtu_s] => {
            if iface.mtu.is_none()
                && let Ok(mtu) = mtu_s.parse::<u32>()
            {
                iface.mtu = Some(mtu);
            }
        }
        ["description", desc_parts @ ..]
            if !desc_parts.is_empty() && iface.description.is_none() =>
        {
            iface.set_description(clean_junos_description(desc_parts));
        }
        _ => {}
    }
}

/// Expands Junos `policy-options prefix-list <name> apply-path "<pattern>"` expressions
/// against all active `set` paths in the parsed configuration (#8577).
fn expand_prefix_list_apply_paths(
    apply_paths: &[(String, String)],
    active_set_paths: &[Vec<String>],
    model: &mut NeutralConfig,
) {
    for (pl_name, raw_pattern) in apply_paths {
        let pat_tokens: Vec<&str> = raw_pattern.split_ascii_whitespace().collect();
        if pat_tokens.is_empty() {
            continue;
        }
        let mut discovered: BTreeSet<IpPrefix> = BTreeSet::new();
        for set_path in active_set_paths {
            if set_path.len() < pat_tokens.len() {
                continue;
            }
            let mut matched = true;
            for (pat_tok, path_tok) in pat_tokens.iter().zip(set_path.iter()) {
                if !junos_wildcard_matches(pat_tok, path_tok) {
                    matched = false;
                    break;
                }
            }
            if !matched {
                continue;
            }
            let candidate = &set_path[pat_tokens.len() - 1];
            if let Ok(pfx) = candidate.parse::<IpPrefix>() {
                discovered.insert(pfx);
            } else if let Ok(ip) = candidate.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        if let Ok(v4p) = Ipv4Prefix::new(v4, 32) {
                            discovered.insert(IpPrefix::V4(v4p));
                        }
                    }
                    IpAddr::V6(v6) => {
                        if let Ok(v6p) = Ipv6Prefix::new(v6, 128) {
                            discovered.insert(IpPrefix::V6(v6p));
                        }
                    }
                }
            }
        }
        let pl = model
            .policy_mut()
            .prefix_lists
            .entry(pl_name.clone())
            .or_insert_with(|| PrefixList {
                name: pl_name.clone(),
                entries: Vec::new(),
            });
        for pfx in discovered {
            let already_present = pl.entries.iter().any(|e| e.prefix == pfx);
            if !already_present {
                pl.entries.push(PrefixListEntry {
                    sequence: None,
                    action: AclAction::Permit,
                    prefix: pfx,
                    min_prefix_len: None,
                    max_prefix_len: None,
                });
            }
        }
    }
}

fn ensure_junos_stp_mode(proto: &str, model: &mut NeutralConfig) {
    if model.stp().is_some() {
        return;
    }
    let mode = match proto {
        "stp" => StpMode::Pvst,
        "mstp" => StpMode::Mstp,
        _ => StpMode::RapidPvst,
    };
    model.switching_mut().stp = Some(StpConfig::new(mode));
}

fn finalize_stp_interface_all(attrs: &[Vec<String>], model: &mut NeutralConfig) {
    if attrs.is_empty() {
        return;
    }
    for iface in model.interfaces.values_mut() {
        for attr in attrs {
            let refs: Vec<&str> = attr.iter().map(String::as_str).collect();
            match refs.as_slice() {
                ["edge"] => {
                    iface
                        .protocols_mut()
                        .stp
                        .get_or_insert_with(StpInterfaceConfig::default)
                        .portfast = true;
                }
                ["no-root-port"] => {
                    iface
                        .protocols_mut()
                        .stp
                        .get_or_insert_with(StpInterfaceConfig::default)
                        .root_guard = true;
                }
                ["cost", cost_s] => {
                    if let Ok(cost) = cost_s.parse::<u32>() {
                        iface
                            .protocols_mut()
                            .stp
                            .get_or_insert_with(StpInterfaceConfig::default)
                            .cost = Some(cost);
                    }
                }
                ["priority", prio_s] => {
                    if let Ok(prio) = prio_s.parse::<u8>() {
                        iface
                            .protocols_mut()
                            .stp
                            .get_or_insert_with(StpInterfaceConfig::default)
                            .port_priority = Some(prio);
                    }
                }
                _ => {}
            }
        }
    }
}

fn lower_junos_evpn_protocol_tokens(rest: &[&str], state: &mut JunosLowerState) -> bool {
    if let ["vni-options", "vni", vni_s, "vrf-target", rt] = rest
        && let Ok(vni) = vni_s.parse::<u32>()
    {
        let normalized = rt.strip_prefix("target:").unwrap_or(rt);
        state
            .evpn_vni_rts
            .entry(vni)
            .or_default()
            .insert(normalized.to_string());
    }
    // Keep EVPN protocol stanza lines in residual for lossless round-tripping (#5036).
    false
}

/// Lowers `set protocols ospf3 realm <ipv4-unicast|ipv6-multicast|...> ...` (#8321).
fn lower_junos_ospf3_realm_tokens(
    realm: &str,
    realm_rest: &[&str],
    model: &mut NeutralConfig,
) -> bool {
    if realm == "ipv6-unicast" {
        return crate::ipv6_routing_codecs::lower_junos_ospf3_tokens(realm_rest, model);
    }
    let af = match realm {
        "ipv4-unicast" => Ospfv3AddressFamily::Ipv4Unicast,
        "ipv6-multicast" => Ospfv3AddressFamily::Ipv6Multicast,
        _ => return false,
    };
    ensure_interface_for_ospf3_realm(realm_rest, model);
    let proc_id = format!("default:{realm}");
    let proc = if let Some(pos) = model
        .routing
        .ospfv3_processes
        .iter()
        .position(|p| p.process_id == proc_id && p.vrf == DEFAULT_VRF)
    {
        &mut model.routing.ospfv3_processes[pos]
    } else {
        let mut p = Ospfv3Process::new(&proc_id);
        p.address_family = af;
        model.routing.ospfv3_processes.push(p);
        let last = model.routing.ospfv3_processes.len() - 1;
        &mut model.routing.ospfv3_processes[last]
    };
    proc.address_family = af;
    match realm_rest {
        ["router-id", rid_s] => {
            if let Ok(rid) = rid_s.parse::<Ipv4Addr>() {
                proc.router_id = Some(rid);
                true
            } else {
                false
            }
        }
        ["area", area_s, "stub"] => {
            if let Some(area_id) = parse_ospf_area(area_s) {
                proc.areas
                    .entry(area_id)
                    .or_insert(OspfArea {
                        id: area_id,
                        stub: false,
                        nssa: false,
                    })
                    .stub = true;
                true
            } else {
                false
            }
        }
        ["area", area_s, "nssa"] => {
            if let Some(area_id) = parse_ospf_area(area_s) {
                proc.areas
                    .entry(area_id)
                    .or_insert(OspfArea {
                        id: area_id,
                        stub: false,
                        nssa: false,
                    })
                    .nssa = true;
                true
            } else {
                false
            }
        }
        ["area", area_s, "interface", iface_name, tail @ ..] => {
            let Some(area_id) = parse_ospf_area(area_s) else {
                return false;
            };
            proc.areas.entry(area_id).or_insert(OspfArea {
                id: area_id,
                stub: false,
                nssa: false,
            });
            let cfg = proc
                .interfaces
                .entry((*iface_name).to_string())
                .or_insert_with(|| Ospfv3InterfaceConfig::new(&proc_id, area_id));
            cfg.area = area_id;
            match tail {
                [] => true,
                ["passive"] => {
                    cfg.passive = true;
                    proc.passive_interfaces.insert((*iface_name).to_string());
                    true
                }
                ["metric", cost_s] => {
                    if let Ok(cost) = cost_s.parse::<u32>() {
                        cfg.cost = Some(cost);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn ensure_interface_for_ospf3_realm(realm_rest: &[&str], model: &mut NeutralConfig) {
    if let ["area", area_s, "interface", iface_name, ..] = realm_rest
        && parse_ospf_area(area_s).is_some()
    {
        ensure_interface(model, iface_name);
    }
}

fn finalize_aggregate_routes(
    aggregates: &BTreeMap<(String, IpPrefix), JunosAggregateBuilder>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for ((vrf_name, prefix), agg) in aggregates {
        if let Some(bgp) = model
            .routing
            .bgp_processes
            .iter_mut()
            .find(|p| p.vrf == *vrf_name)
        {
            for &nid in &agg.node_ids {
                consumed.mark(nid);
            }
            let aggregator = agg
                .aggregator_asn
                .zip(agg.aggregator_ip)
                .map(|(asn, router_id)| BgpAggregator { asn, router_id });
            let entry = BgpAggregate {
                prefix: *prefix,
                summary_only: agg.discard,
                aggregator,
                attribute_policy: agg.policy.clone(),
            };
            if !bgp.aggregates.contains(&entry) {
                bgp.aggregates.push(entry);
            }
        }
    }
}

fn lower_junos_vlan_rewrite_translate(
    logical_name: &str,
    from_s: &str,
    to_s: &str,
    line_text: &str,
    model: &mut NeutralConfig,
) -> bool {
    let (Ok(from), Ok(to)) = (from_s.parse::<u16>(), to_s.parse::<u16>()) else {
        return false;
    };
    if from == 0 || from > 4094 || to == 0 || to > 4094 {
        return false;
    }
    ensure_interface(model, logical_name).l2_mut().vlan_rewrite = Some(VlanRewrite::Swap(from, to));
    for vid in [from, to] {
        model.structure_references_mut().push(StructureRef {
            target: StructureId::new(StructureKind::Vlan, vid.to_string()),
            context: format!("interface {logical_name} vlan_rewrite"),
            line_text: Some(line_text.to_string()),
        });
    }
    // Keep exact `vlan-rewrite translate` line in residual so strict render preserves it (#6576).
    false
}

fn finalize_l2_connections(
    l2_connections: &BTreeMap<String, Vec<String>>,
    model: &mut NeutralConfig,
) {
    for (conn_name, ifaces) in l2_connections {
        if ifaces.len() >= 2 {
            model
                .switching_mut()
                .transparent_bridges
                .push(TransparentBridgeChain::new(
                    conn_name, &ifaces[0], &ifaces[1],
                ));
        }
    }
}

fn lower_junos_applications_tokens(
    rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    match rest {
        ["application", app_name, app_rest @ ..] => {
            model.defined_structures_mut().insert(StructureId::new(
                StructureKind::ServiceObjectGroup,
                *app_name,
            ));
            let app = state
                .applications
                .entry((*app_name).to_string())
                .or_default();
            match app_rest {
                ["protocol", proto_s] => {
                    if let Ok(proto) = proto_s.parse::<IpProtocol>() {
                        app.protocol = proto;
                    }
                }
                ["destination-port", port_s] => {
                    if let Some(r) = parse_junos_port_range(port_s) {
                        app.dst_ports.push(r);
                    }
                }
                ["source-port", port_s] => {
                    if let Some(r) = parse_junos_port_range(port_s) {
                        app.src_ports.push(r);
                    }
                }
                ["icmp-type", num_s] => {
                    if let Ok(t) = num_s.parse::<u8>() {
                        app.icmp_type = Some(t);
                    }
                }
                ["icmp-code", num_s] => {
                    if let Ok(c) = num_s.parse::<u8>() {
                        app.icmp_code = Some(c);
                    }
                }
                ["term", term_name, term_rest @ ..] => {
                    let entry = app.terms.entry((*term_name).to_string()).or_default();
                    match term_rest {
                        ["protocol", proto_s] => {
                            if let Ok(proto) = proto_s.parse::<IpProtocol>() {
                                entry.protocol = proto;
                            }
                        }
                        ["destination-port", port_s] => {
                            if let Some(r) = parse_junos_port_range(port_s) {
                                entry.dst_ports.push(r);
                            }
                        }
                        ["source-port", port_s] => {
                            if let Some(r) = parse_junos_port_range(port_s) {
                                entry.src_ports.push(r);
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            // Keep `applications` lines in residual for lossless round-tripping (#2837).
            false
        }
        [
            "application-set",
            set_name,
            "application" | "application-set",
            member,
        ] => {
            model.defined_structures_mut().insert(StructureId::new(
                StructureKind::ServiceObjectGroup,
                *set_name,
            ));
            model.structure_references_mut().push(StructureRef {
                target: StructureId::new(StructureKind::ServiceObjectGroup, *member),
                context: format!("applications application-set {set_name}"),
                line_text: Some(line_text.to_string()),
            });
            state
                .application_sets
                .entry((*set_name).to_string())
                .or_default()
                .push((*member).to_string());
            false
        }
        _ => false,
    }
}

fn finalize_junos_applications(
    applications: &BTreeMap<String, JunosApplicationBuilder>,
    application_sets: &BTreeMap<String, Vec<String>>,
    model: &mut NeutralConfig,
) {
    for (app_name, app) in applications {
        let mut group = ServiceObjectGroup::new(app_name);
        if app.terms.is_empty() {
            group.entries.push(ServiceObjectEntry {
                protocol: app.protocol,
                src_ports: app.src_ports.clone(),
                dst_ports: app.dst_ports.clone(),
                icmp_type: app.icmp_type,
                icmp_code: app.icmp_code,
            });
        } else {
            group.entries.extend(app.terms.values().cloned());
        }
        model
            .security_mut()
            .service_object_groups
            .insert(app_name.clone(), Arc::new(group));
    }
    for (set_name, members) in application_sets {
        let group = model
            .security_mut()
            .application_groups
            .entry(set_name.clone())
            .or_insert_with(|| ApplicationGroup::new(set_name));
        for member in members {
            if !group.members.contains(member) {
                group.members.push(member.clone());
            }
        }
    }
}
