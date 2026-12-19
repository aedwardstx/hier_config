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

#[inline]
fn emit_line(tree: &mut Tree, line: &str) -> Result<(), RenderError> {
    tree.add_child(tree.root, line, false, false)?;
    Ok(())
}

macro_rules! emit_fmt {
    ($tree:expr, $($arg:tt)+) => {
        emit_line($tree, &format!($($arg)+))
    };
}

macro_rules! emit_filter_acls {
    ($tree:expr, $acls:expr, $family:literal, $proto_kw:literal) => {
        for acl in $acls.values() {
            for (idx, line) in acl.lines.iter().enumerate() {
                let term = term_name_for_line(line.name.as_deref(), line.sequence, idx);
                let base = format!(
                    "set firewall family {} filter {} term {term}",
                    $family, acl.name
                );
                if line.protocol != IpProtocol::Any {
                    emit_fmt!($tree, "{base} from {} {}", $proto_kw, line.protocol)?;
                }
                emit_opt(
                    $tree,
                    &format!("{base} from source-address"),
                    line.src_prefix,
                )?;
                emit_opt(
                    $tree,
                    &format!("{base} from destination-address"),
                    line.dst_prefix,
                )?;
                emit_common_term_lines(
                    $tree,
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
    };
}

fn record_ref(
    model: &mut NeutralConfig,
    kind: StructureKind,
    target: impl Into<String>,
    context: impl Into<String>,
    line_text: Option<&str>,
) {
    model.structure_references_mut().push(StructureRef {
        target: StructureId::new(kind, target),
        context: context.into(),
        line_text: line_text.map(str::to_string),
    });
}

macro_rules! push_ref {
    ($model:expr, $kind:ident, $target:expr, $line:expr, $($ctx:tt)+) => {
        record_ref(
            $model,
            StructureKind::$kind,
            $target,
            format!($($ctx)+),
            Some($line),
        )
    };
}

fn parse_into<T: std::str::FromStr>(slot: &mut Option<T>, raw: &str) -> bool {
    if let Ok(v) = raw.parse::<T>() {
        *slot = Some(v);
        true
    } else {
        false
    }
}

fn parse_with_node<T: std::str::FromStr>(
    slot: &mut Option<(T, NodeId)>,
    raw: &str,
    node_id: NodeId,
) {
    if let Ok(v) = raw.parse::<T>() {
        *slot = Some((v, node_id));
    }
}

fn push_unique<T: PartialEq>(vec: &mut Vec<T>, val: T) {
    if !vec.contains(&val) {
        vec.push(val);
    }
}

fn emit_opt<T: std::fmt::Display>(
    tree: &mut Tree,
    prefix: &str,
    val: Option<T>,
) -> Result<(), RenderError> {
    if let Some(v) = val {
        emit_fmt!(tree, "{prefix} {v}")?;
    }
    Ok(())
}

fn emit_flag(tree: &mut Tree, cond: bool, line: &str) -> Result<(), RenderError> {
    if cond {
        emit_line(tree, line)?;
    }
    Ok(())
}

fn ensure_vendor_ext(vendor_ext: &mut Option<Box<VendorExtension>>) -> &mut VendorExtension {
    vendor_ext
        .get_or_insert_with(|| Box::new(VendorExtension::for_platform(Platform::JuniperJunos)))
}

fn iter_bracketed<'a>(toks: &'a [&'a str]) -> impl Iterator<Item = &'a str> {
    toks.iter()
        .map(|raw| raw.trim_matches(|c| c == '[' || c == ']'))
        .filter(|s| !s.is_empty())
}

struct JunosLowerCtx<'a> {
    line: &'a str,
    node_id: NodeId,
    model: &'a mut NeutralConfig,
    vendor_ext: &'a mut Option<Box<VendorExtension>>,
    state: &'a mut JunosLowerState,
    consumed: &'a mut ConsumedNodes,
}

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
            let mut ctx = JunosLowerCtx {
                line: text,
                node_id: child_id,
                model: &mut model,
                vendor_ext,
                state: &mut state,
                consumed,
            };
            if lower_set_tokens(&qrefs, &mut ctx) {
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
            emit_fmt!(&mut tree, "set system host-name {hostname}")?;
        }
        if let Some(mode) = vendor_ext.and_then(|e| e.data().fabric_redundancy_mode) {
            let mode_str = match mode {
                FabricRedundancyMode::Redundant => "redundant",
                FabricRedundancyMode::IncreasedBandwidth => "increased-bandwidth",
            };
            emit_fmt!(&mut tree, "set chassis fabric redundancy-mode {mode_str}")?;
        }

        emit_interfaces(&mut tree, &model.interfaces, vendor_ext)?;
        if let Some(vlans) = model.vlans() {
            emit_vlans(&mut tree, vlans)?;
        }
        emit_routing_options_globals(&mut tree, model, vendor_ext)?;
        for route in model
            .routing
            .static_routes
            .iter()
            .filter(|r| r.vrf == DEFAULT_VRF)
        {
            emit_single_static_route(&mut tree, None, route)?;
        }
        emit_routing_instances(&mut tree, model)?;
        emit_junos_evpn_vnis(&mut tree, model)?;
        emit_policy_options(&mut tree, model)?;
        emit_protocols_ospf(&mut tree, &model.routing.ospf_processes, model)?;
        crate::ipv6_routing_codecs::emit_junos_ospf3(&mut tree, model)?;
        emit_protocols_isis(&mut tree, model)?;
        emit_protocols_bgp(&mut tree, &model.routing.bgp_processes)?;
        emit_junos_stp(&mut tree, model)?;
        if let Some(acls) = model.ipv4_acls() {
            emit_filter_acls!(&mut tree, acls, "inet", "protocol");
        }
        if let Some(acls) = model.ipv6_acls() {
            emit_filter_acls!(&mut tree, acls, "inet6", "next-header");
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

fn normalize_junos_tokens(tokens: &mut [Cow<'_, str>]) -> bool {
    if tokens.first().map(Cow::as_ref) != Some("set") {
        return false;
    }
    let mut changed = false;
    if tokens.len() >= 8
        && tokens[1] == "interfaces"
        && tokens[3] == "unit"
        && tokens[5] == "family"
        && tokens[6] == "ethernet-switching"
        && tokens[7] == "port-mode"
    {
        tokens[7] = Cow::Borrowed("interface-mode");
        changed = true;
    }
    if tokens.len() >= 9
        && tokens[1] == "firewall"
        && tokens[2] == "family"
        && tokens[4] == "filter"
        && tokens[6] == "term"
    {
        if tokens[8] == "then" && tokens.get(9).map(Cow::as_ref) == Some("reject") {
            tokens[9] = Cow::Borrowed("discard");
            changed = true;
        } else if tokens[8] == "from"
            && matches!(
                tokens.get(9).map(Cow::as_ref),
                Some("source-port" | "destination-port")
            )
            && let Some(port_tok) = tokens.get(10)
        {
            let canon = canonicalize_port_range_token_cow(port_tok.as_ref()).into_owned();
            if canon != port_tok.as_ref() {
                tokens[10] = Cow::Owned(canon);
                changed = true;
            }
        }
    }
    if tokens.last().map(Cow::as_ref) == Some("reject")
        && tokens.iter().any(|t| t == "static")
        && tokens.iter().any(|t| t == "route")
        && let Some(last) = tokens.last_mut()
    {
        *last = Cow::Borrowed("discard");
        changed = true;
    }
    changed
}

fn canonicalize_junos_set_line_cow(line: &str) -> Cow<'_, str> {
    if let Some(rest) = line.strip_prefix("set deactivate ") {
        return Cow::Owned(format!("deactivate {rest}"));
    }
    if let Some(rest) = line.strip_prefix("set activate ") {
        return Cow::Owned(format!("activate {rest}"));
    }
    if !line.contains('"') {
        let mut refs: Vec<Cow<'_, str>> =
            line.split_ascii_whitespace().map(Cow::Borrowed).collect();
        let changed = normalize_junos_tokens(&mut refs);
        if !changed && !line.contains("  ") && !line.contains('\t') {
            return Cow::Borrowed(line);
        }
        let mut out = String::with_capacity(line.len() + 8);
        for (idx, tok) in refs.iter().enumerate() {
            if idx > 0 {
                out.push(' ');
            }
            out.push_str(tok);
        }
        return Cow::Owned(out);
    }
    let mut out: Vec<Cow<'_, str>> = tokenize_junos_line(line)
        .into_iter()
        .map(Cow::Owned)
        .collect();
    if out.first().map(Cow::as_ref) != Some("set") {
        return Cow::Borrowed(line);
    }
    normalize_junos_tokens(&mut out);
    Cow::Owned(
        out.iter()
            .map(|t| format_junos_token(t))
            .collect::<Vec<_>>()
            .join(" "),
    )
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
    const ALIASES: &[(&str, u8)] = &[
        ("be", 0),
        ("default", 0),
        ("cs0", 0),
        ("cs1", 8),
        ("af11", 10),
        ("af12", 12),
        ("af13", 14),
        ("cs2", 16),
        ("af21", 18),
        ("af22", 20),
        ("af23", 22),
        ("cs3", 24),
        ("af31", 26),
        ("af32", 28),
        ("af33", 30),
        ("cs4", 32),
        ("af41", 34),
        ("af42", 36),
        ("af43", 38),
        ("cs5", 40),
        ("ef", 46),
        ("cs6", 48),
        ("cs7", 56),
    ];
    if let Ok(num) = raw.parse::<u8>() {
        return (num <= 63).then_some(num);
    }
    ALIASES
        .iter()
        .find_map(|&(k, v)| raw.eq_ignore_ascii_case(k).then_some(v))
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
fn lower_set_tokens(tokens: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    match tokens {
        ["groups", group_name, rest @ ..] if !rest.is_empty() => {
            ctx.state
                .groups
                .entry((*group_name).to_string())
                .or_default()
                .push(rest.iter().map(|s| (*s).to_string()).collect());
            false
        }
        ["apply-groups", groups @ ..] if !groups.is_empty() => {
            ctx.state
                .global_apply_groups
                .extend(iter_bracketed(groups).map(str::to_string));
            false
        }
        ["system", "host-name", host] => {
            ctx.model.system.hostname = Some((*host).to_string());
            true
        }
        [
            "chassis",
            "fabric",
            "redundancy-mode",
            mode @ ("redundant" | "increased-bandwidth"),
        ] => {
            ensure_vendor_ext(ctx.vendor_ext)
                .data_mut()
                .fabric_redundancy_mode = Some(if *mode == "redundant" {
                FabricRedundancyMode::Redundant
            } else {
                FabricRedundancyMode::IncreasedBandwidth
            });
            true
        }
        ["system", "authentication-order", ..] | ["snmp", "community", ..] => {
            crate::aaa_snmp_codecs::lower_junos_aaa_snmp_tokens(tokens, ctx.line, ctx.model)
        }
        ["interfaces", "interface-range", range_name, rest @ ..] => {
            lower_interface_range_tokens(range_name, rest, ctx)
        }
        ["interfaces", iface, rest @ ..] => lower_interface_tokens(iface, rest, ctx),
        ["vlans", vlan_name, vlan_rest @ ..] => lower_vlan_stanza(vlan_name, vlan_rest, ctx),
        ["switch-options", "vtep-source-interface", iface] => {
            ctx.state.vtep_source_interface = Some((*iface).to_string());
            true
        }
        ["protocols", "evpn", rest @ ..] => lower_junos_evpn_protocol_tokens(rest, ctx.state),
        ["routing-options", "source-packet-routing", rest @ ..]
        | ["protocols", "isis", "source-packet-routing", rest @ ..]
            if rest.first() == Some(&"srv6") =>
        {
            crate::srv6_codecs::lower_junos_srv6_tokens(rest, ctx.model)
        }
        ["routing-options", rest @ ..] => {
            lower_junos_rib_groups_defensive(rest, ctx)
                || lower_routing_options_tokens(DEFAULT_VRF, rest, ctx)
        }
        ["routing-instances", vrf, rest @ ..] => lower_routing_instance_tokens(vrf, rest, ctx),
        ["policy-options", rest @ ..] => lower_policy_options_tokens(rest, ctx),
        ["protocols", "ospf", rest @ ..] => {
            lower_vrf_ospf_tokens(DEFAULT_VRF, rest, ctx.model, ctx.state)
        }
        ["protocols", "ospf3", "realm", realm, realm_rest @ ..] => {
            lower_junos_ospf3_realm_tokens(realm, realm_rest, ctx.model)
        }
        ["protocols", "ospf3", rest @ ..] => {
            crate::ipv6_routing_codecs::lower_junos_ospf3_tokens(rest, ctx.model)
        }
        ["protocols", "isis", rest @ ..] => lower_isis_tokens(rest, ctx.state),
        [
            "protocols",
            proto @ ("mpls" | "rsvp" | "ldp" | "source-packet-routing"),
            rest @ ..,
        ] => {
            let mut full = Vec::with_capacity(rest.len() + 1);
            full.push(*proto);
            full.extend_from_slice(rest);
            crate::mpls_codecs::lower_junos_mpls_tokens(&full, ctx.model)
        }
        ["protocols", "bgp", rest @ ..] => lower_bgp_tokens(rest, ctx.line, ctx.model, ctx.state),
        [
            "protocols",
            proto @ ("stp" | "rstp" | "mstp" | "vstp"),
            "interface",
            "all",
            attr_rest @ ..,
        ] => {
            ensure_junos_stp_mode(proto, ctx.model);
            if !attr_rest.is_empty() {
                ctx.state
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
            ensure_junos_stp_mode(proto, ctx.model);
            ensure_interface(ctx.model, iface_name);
            lower_junos_stp_tokens(tokens, ctx.model)
        }
        [
            "protocols",
            "stp" | "rstp" | "mstp" | "vstp" | "layer2-control",
            ..,
        ] => lower_junos_stp_tokens(tokens, ctx.model),
        [
            "protocols",
            "connections",
            "interface-switch",
            conn_name,
            "interface",
            iface_name,
        ] => {
            ensure_interface(ctx.model, iface_name);
            push_ref!(
                ctx.model,
                Interface,
                *iface_name,
                ctx.line,
                "protocols connections interface-switch {conn_name}"
            );
            ctx.state
                .l2_connections
                .entry((*conn_name).to_string())
                .or_default()
                .push((*iface_name).to_string());
            false
        }
        ["applications", rest @ ..] => lower_junos_applications_tokens(rest, ctx),
        [
            "firewall",
            "family",
            family,
            "filter",
            filter_name,
            "term",
            term_name,
            rest @ ..,
        ] => {
            match *family {
                "inet" => lower_filter_term(
                    &mut ctx.state.v4_filters,
                    filter_name,
                    term_name,
                    rest,
                    ctx.node_id,
                ),
                "inet6" => lower_filter_term(
                    &mut ctx.state.v6_filters,
                    filter_name,
                    term_name,
                    rest,
                    ctx.node_id,
                ),
                _ => {}
            }
            false
        }
        ["security", "nat", rest @ ..] => lower_junos_security_nat_tokens(rest, &mut ctx.state.nat),
        ["security", rest @ ..] => lower_junos_security_extended(rest, ctx),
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
fn lower_common_iface_tokens(
    name: &str,
    rest: &[&str],
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> Option<bool> {
    match rest {
        ["apply-groups", groups @ ..] if !groups.is_empty() => {
            ensure_interface(model, name);
            let entry = state
                .iface_apply_groups
                .entry(name.to_string())
                .or_default();
            entry.extend(iter_bracketed(groups).map(str::to_string));
            Some(false)
        }
        ["description", desc_parts @ ..] if !desc_parts.is_empty() => {
            ensure_interface(model, name).set_description(clean_junos_description(desc_parts));
            Some(true)
        }
        ["disable"] => {
            ensure_interface(model, name).enabled = false;
            Some(true)
        }
        [kw @ ("no-traps" | "traps")] => {
            ensure_interface(model, name)
                .protocols_mut()
                .snmp_trap_link_status = Some(*kw == "traps");
            Some(true)
        }
        _ => None,
    }
}

fn lower_native_vlan(iface_name: &str, vid_str: &str, ctx: &mut JunosLowerCtx<'_>) -> bool {
    if let Ok(vid) = vid_str.parse::<u16>()
        && vid > 0
        && vid <= 4094
    {
        ensure_interface(ctx.model, iface_name).l2_mut().native_vlan = Some(vid);
        push_ref!(
            ctx.model,
            Vlan,
            vid.to_string(),
            ctx.line,
            "interface {iface_name} native_vlan"
        );
        true
    } else {
        ensure_interface(ctx.model, iface_name);
        ctx.state.pending_native_vlans.push((
            iface_name.to_string(),
            vid_str.to_string(),
            ctx.node_id,
            ctx.line.to_string(),
        ));
        false
    }
}

fn lower_interface_tokens(phys_name: &str, rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    if let Some(res) = lower_common_iface_tokens(phys_name, rest, ctx.model, ctx.state) {
        return res;
    }
    match rest {
        ["mtu", mtu_str] => mtu_str.parse::<u32>().is_ok_and(|mtu| {
            ensure_interface(ctx.model, phys_name).mtu = Some(mtu);
            true
        }),
        [
            "ether-options" | "gigether-options",
            "802.3ad" | "redundant-parent",
            ae_name,
        ] => {
            ensure_interface(ctx.model, phys_name).set_bundle_id((*ae_name).to_string());
            push_ref!(
                ctx.model,
                Interface,
                *ae_name,
                ctx.line,
                "interface {phys_name} bundle_id"
            );
            true
        }
        ["native-vlan-id", vid_str] => lower_native_vlan(phys_name, vid_str, ctx),
        ["esi", esi_rest @ ..] => {
            lower_junos_interface_esi(phys_name, esi_rest, ctx.model);
            false
        }
        ["aggregated-ether-options", "lacp", ..] => {
            ensure_interface(ctx.model, phys_name);
            false
        }
        ["tunnel", ..] => lower_junos_unit_evpn_topo(rest, ensure_interface(ctx.model, phys_name)),
        ["unit", unit_str, unit_rest @ ..] => {
            let logical_name = format!("{phys_name}.{unit_str}");
            lower_unit_tokens(&logical_name, unit_rest, ctx)
        }
        _ => false,
    }
}

fn lower_unit_tokens(logical_name: &str, rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    if let Some(res) = lower_common_iface_tokens(logical_name, rest, ctx.model, ctx.state) {
        return res;
    }
    match rest {
        [
            "encapsulation",
            "vlan-bridge" | "ethernet" | "frame-relay" | "vlan",
        ] => {
            ensure_interface(ctx.model, logical_name);
            false
        }
        ["peer-unit", peer_u] => {
            ensure_interface(ctx.model, logical_name);
            if let Some((phys, _)) = logical_name.split_once('.') {
                let peer_iface = format!("{phys}.{peer_u}");
                ensure_vendor_ext(ctx.vendor_ext)
                    .data_mut()
                    .interface_peers
                    .insert(logical_name.to_string(), peer_iface.clone());
                push_ref!(
                    ctx.model,
                    Interface,
                    peer_iface,
                    ctx.line,
                    "interface {logical_name} peer-unit"
                );
            }
            false
        }
        ["vlan-rewrite", "translate", from_s, to_s] => {
            lower_junos_vlan_rewrite_translate(logical_name, from_s, to_s, ctx.line, ctx.model)
        }
        ["vlan-id", vid_str] => vid_str.parse::<u16>().is_ok_and(|vid| {
            ensure_interface(ctx.model, logical_name)
                .l2_mut()
                .access_vlan = Some(vid);
            push_ref!(
                ctx.model,
                Vlan,
                vid.to_string(),
                ctx.line,
                "interface {logical_name} access_vlan"
            );
            true
        }),
        ["family", family, family_rest @ ..] => {
            lower_junos_unit_evpn_topo(rest, ensure_interface(ctx.model, logical_name))
                || lower_unit_family_tokens(logical_name, family, family_rest, ctx)
        }
        _ => lower_junos_unit_evpn_topo(rest, ensure_interface(ctx.model, logical_name)),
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
        push_ref!(
            model,
            Interface,
            l2_if,
            line_text,
            "interface {logical_name} static arp l2-interface"
        );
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
    let iface = ensure_interface(model, logical_name);
    if is_v6 {
        let Ok(prefix) = cidr.parse::<Ipv6Prefix>() else {
            return false;
        };
        push_unique(&mut iface.l3_mut().ipv6_addresses, prefix);
    } else {
        let Ok(prefix) = cidr.parse::<Ipv4Prefix>() else {
            return false;
        };
        push_unique(&mut iface.l3_mut().ipv4_addresses, prefix);
    }
    register_junos_vga(iface, vip);
    true
}

#[allow(clippy::too_many_lines)]
fn lower_unit_family_tokens(
    logical_name: &str,
    family: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    match (family, rest) {
        ("inet", ["address", cidr]) => cidr.parse::<Ipv4Prefix>().is_ok_and(|pfx| {
            push_unique(
                &mut ensure_interface(ctx.model, logical_name)
                    .l3_mut()
                    .ipv4_addresses,
                pfx,
            );
            true
        }),
        ("inet", ["address", cidr, "virtual-gateway-address", vga_s, ..]) => {
            lower_unit_inet_vga(logical_name, false, cidr, vga_s, ctx.model)
        }
        ("inet", ["address", cidr, "arp", arp_ip, arp_rest @ ..]) => {
            lower_junos_static_arp(logical_name, cidr, arp_ip, arp_rest, ctx.line, ctx.model);
            false
        }
        ("inet6", ["address", cidr]) => cidr.parse::<Ipv6Prefix>().is_ok_and(|pfx| {
            push_unique(
                &mut ensure_interface(ctx.model, logical_name)
                    .l3_mut()
                    .ipv6_addresses,
                pfx,
            );
            true
        }),
        ("inet6", ["address", cidr, "virtual-gateway-address", vga_s, ..]) => {
            lower_unit_inet_vga(logical_name, true, cidr, vga_s, ctx.model)
        }
        ("iso", []) => {
            ensure_interface(ctx.model, logical_name);
            true
        }
        ("iso", ["address", net_s]) => IsisNetAddress::parse(net_s).is_some_and(|net| {
            ensure_interface(ctx.model, logical_name);
            ctx.state.isis.get_or_insert_default().net_address = Some(net);
            true
        }),
        ("inet", ["mtu", mtu_str]) => mtu_str.parse::<u32>().is_ok_and(|mtu| {
            ensure_interface(ctx.model, logical_name).mtu = Some(mtu);
            true
        }),
        ("inet" | "inet6", ["rpf-check"]) => {
            ensure_interface(ctx.model, logical_name).l3_mut().urpf_mode = Some(UrpfMode::Strict);
            true
        }
        ("inet" | "inet6", ["rpf-check", "mode", "loose"]) => {
            ensure_interface(ctx.model, logical_name).l3_mut().urpf_mode = Some(UrpfMode::Loose);
            true
        }
        ("inet" | "inet6", ["filter", filter_rest @ ..]) => {
            lower_unit_filter_tokens(logical_name, family, filter_rest, ctx)
        }
        ("ethernet-switching", []) => {
            ensure_interface(ctx.model, logical_name)
                .l2_mut()
                .mode
                .get_or_insert(SwitchportMode::Access);
            true
        }
        ("ethernet-switching", ["interface-mode" | "port-mode", m @ ("access" | "trunk")]) => {
            ensure_interface(ctx.model, logical_name).l2_mut().mode = Some(if *m == "access" {
                SwitchportMode::Access
            } else {
                SwitchportMode::Trunk
            });
            true
        }
        ("ethernet-switching", ["native-vlan-id", vid_str]) => {
            lower_native_vlan(logical_name, vid_str, ctx)
        }
        ("ethernet-switching", ["vlan-rewrite", "translate", from_s, to_s]) => {
            lower_junos_vlan_rewrite_translate(logical_name, from_s, to_s, ctx.line, ctx.model)
        }
        ("ethernet-switching", ["vlan", "members", members @ ..]) if !members.is_empty() => {
            ensure_interface(ctx.model, logical_name);
            for cleaned in iter_bracketed(members) {
                ctx.state.pending_iface_vlans.push((
                    logical_name.to_string(),
                    cleaned.to_string(),
                    ctx.node_id,
                    ctx.line.to_string(),
                ));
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
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    match filter_rest {
        ["group", grp] => {
            ensure_interface(ctx.model, logical_name);
            ensure_vendor_ext(ctx.vendor_ext)
                .data_mut()
                .interface_filter_groups
                .insert(logical_name.to_string(), (*grp).to_string());
            true
        }
        [dir @ ("input" | "output"), acl_name]
        | [dir @ ("input" | "output"), "filter-name", acl_name] => {
            lower_unit_filter_ref(
                logical_name,
                family,
                dir,
                acl_name,
                ctx.line,
                ctx.model,
                true,
            );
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
            for acl_name in iter_bracketed(list_tokens) {
                lower_unit_filter_ref(
                    logical_name,
                    family,
                    dir,
                    acl_name,
                    ctx.line,
                    ctx.model,
                    false,
                );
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
    let sec = ensure_interface(model, logical_name).security_mut();
    let (slot, kind, field) = match (family, dir) {
        ("inet", "input") => (
            &mut sec.ingress_ipv4_acl,
            StructureKind::Ipv4Acl,
            "ingress_ipv4_acl",
        ),
        ("inet", _) => (
            &mut sec.egress_ipv4_acl,
            StructureKind::Ipv4Acl,
            "egress_ipv4_acl",
        ),
        (_, "input") => (
            &mut sec.ingress_ipv6_acl,
            StructureKind::Ipv6Acl,
            "ingress_ipv6_acl",
        ),
        _ => (
            &mut sec.egress_ipv6_acl,
            StructureKind::Ipv6Acl,
            "egress_ipv6_acl",
        ),
    };
    if overwrite || slot.is_none() {
        *slot = Some(acl_name.to_string());
    }
    record_ref(
        model,
        kind,
        acl_name,
        format!("interface {logical_name} {field}"),
        Some(line_text),
    );
}

fn lower_vlan_stanza(vlan_name: &str, rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    match rest {
        ["vlan-id", vid_str] => lower_vlan_tokens(vlan_name, vid_str, ctx.model),
        ["vxlan", "vni", vni_s] => vni_s.parse::<u32>().is_ok_and(|vni| {
            ctx.state
                .pending_vlan_vnis
                .push((vlan_name.to_string(), vni, ctx.line.to_string()));
            true
        }),
        ["vxlan", "encapsulate-inner-vlan"] => {
            ctx.state
                .encapsulate_inner_vlan_vlans
                .insert(vlan_name.to_string());
            false
        }
        ["interface", iface_name] => {
            ensure_interface(ctx.model, iface_name);
            ctx.state.pending_vlan_ifaces.push((
                vlan_name.to_string(),
                (*iface_name).to_string(),
                ctx.line.to_string(),
            ));
            true
        }
        ["l3-interface", irb_name] => {
            ensure_interface(ctx.model, irb_name);
            ctx.state.pending_vlan_l3_ifaces.push((
                vlan_name.to_string(),
                (*irb_name).to_string(),
                ctx.line.to_string(),
            ));
            true
        }
        _ => false,
    }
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
    ctx: &mut JunosLowerCtx<'_>,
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
                ensure_vrf(ctx.model, vrf_name);
            }
            true
        }
        ["description", desc] => {
            ensure_vrf(ctx.model, vrf_name).description = Some((*desc).to_string());
            true
        }
        ["route-distinguisher", rd] => {
            ensure_vrf(ctx.model, vrf_name).route_distinguisher = Some((*rd).to_string());
            true
        }
        ["interface", iface_name] => {
            if vrf_name == DEFAULT_VRF {
                ensure_interface(ctx.model, iface_name);
            } else {
                ensure_vrf(ctx.model, vrf_name);
                ensure_interface(ctx.model, iface_name).l3_mut().vrf = Some(vrf_name.to_string());
                push_ref!(
                    ctx.model,
                    Vrf,
                    vrf_name,
                    ctx.line,
                    "routing-instances {vrf_name} interface {iface_name}"
                );
            }
            push_ref!(
                ctx.model,
                Interface,
                *iface_name,
                ctx.line,
                "routing-instances {vrf_name} interface"
            );
            true
        }
        ["vlans", vlan_name, vlan_rest @ ..] => lower_vlan_stanza(vlan_name, vlan_rest, ctx),
        ["routing-options", ro_rest @ ..] => {
            if vrf_name != DEFAULT_VRF {
                ensure_vrf(ctx.model, vrf_name);
            }
            lower_junos_rib_groups_defensive(ro_rest, ctx)
                || lower_routing_options_tokens(vrf_name, ro_rest, ctx)
        }
        ["protocols", "ospf", ospf_rest @ ..] => {
            if vrf_name != DEFAULT_VRF {
                ensure_vrf(ctx.model, vrf_name);
            }
            lower_vrf_ospf_tokens(vrf_name, ospf_rest, ctx.model, ctx.state)
        }
        ["protocols", "bgp", bgp_rest @ ..] => {
            if vrf_name == DEFAULT_VRF {
                lower_bgp_tokens(bgp_rest, ctx.line, ctx.model, ctx.state)
            } else {
                ensure_vrf(ctx.model, vrf_name);
                let _ = lower_vrf_bgp_tokens(vrf_name, bgp_rest, ctx.line, ctx.model, ctx.state);
                false
            }
        }
        ["vrf-target", ..] => {
            crate::ospf_vrf_codecs::lower_junos_vrf_target_tokens(vrf_name, rest, ctx.model)
        }
        [dir @ ("vrf-import" | "vrf-export"), pol] => {
            ensure_vrf(ctx.model, vrf_name);
            let leak = ensure_junos_vrf_leak(ctx.model, vrf_name);
            if *dir == "vrf-import" {
                leak.import_route_map = Some((*pol).to_string());
            } else {
                leak.export_route_map = Some((*pol).to_string());
            }
            push_ref!(
                ctx.model,
                RoutePolicy,
                *pol,
                ctx.line,
                "routing-instances {vrf_name} {dir}"
            );
            true
        }
        ["vrf-table-label"] => true,
        ["vtep-source-interface", iface] => {
            ensure_vrf(ctx.model, vrf_name);
            ctx.state
                .vrf_vtep_source_interfaces
                .insert(vrf_name.to_string(), (*iface).to_string());
            ctx.state
                .vtep_source_interface
                .get_or_insert_with(|| (*iface).to_string());
            true
        }
        [
            "protocols",
            "evpn",
            "ip-prefix-routes" | "irb-symmetric-routing",
            "vni",
            vni_s,
        ] => vni_s.parse::<u32>().is_ok_and(|vni| {
            ensure_vrf(ctx.model, vrf_name);
            ctx.model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| VxlanVniConfig::l3(vni, vrf_name));
            true
        }),
        ["protocols", "evpn", evpn_rest @ ..] => {
            lower_junos_evpn_protocol_tokens(evpn_rest, ctx.state)
        }
        _ => false,
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn lower_routing_options_tokens(
    vrf_name: &str,
    rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    if let ["aggregate", "route", prefix_str, agg_tail @ ..] = rest {
        if let Ok(prefix) = prefix_str.parse::<IpPrefix>() {
            let agg = ctx
                .state
                .aggregate_routes
                .entry((vrf_name.to_string(), prefix))
                .or_default();
            match agg_tail {
                [] => agg.node_ids.push(ctx.node_id),
                ["discard"] => {
                    agg.discard = true;
                    agg.node_ids.push(ctx.node_id);
                }
                ["policy", pol] => {
                    agg.policy = Some((*pol).to_string());
                    agg.node_ids.push(ctx.node_id);
                    push_ref!(
                        ctx.model,
                        RoutePolicy,
                        *pol,
                        ctx.line,
                        "routing-options aggregate route {prefix_str} policy"
                    );
                }
                ["as-path", "aggregator", asn_s, ip_s] => {
                    if let (Ok(asn), Ok(ip)) = (asn_s.parse::<u32>(), ip_s.parse::<Ipv4Addr>()) {
                        agg.aggregator_asn = Some(asn);
                        agg.aggregator_ip = Some(ip);
                        agg.node_ids.push(ctx.node_id);
                    }
                }
                _ => {}
            }
        }
        return false;
    }
    if matches!(rest, ["auto-export"] | ["auto-export", ..]) {
        if vrf_name != DEFAULT_VRF {
            ensure_vrf(ctx.model, vrf_name);
            ensure_junos_vrf_leak(ctx.model, vrf_name);
        }
        ctx.state.auto_export_vrfs.insert(vrf_name.to_string());
        return true;
    }
    if let ["static", "defaults", def_opt @ ("resolve" | "no-resolve")] = rest {
        ctx.state
            .static_defaults_resolve
            .insert(vrf_name.to_string(), *def_opt == "resolve");
        return false;
    }
    if vrf_name == DEFAULT_VRF {
        match rest {
            ["router-id", s] => parse_with_node(&mut ctx.state.router_id, s, ctx.node_id),
            ["autonomous-system", s] => {
                parse_with_node(&mut ctx.state.autonomous_system, s, ctx.node_id);
            }
            ["autonomous-system", asn_s, "loops", loops_s] => {
                if let (Ok(asn), Ok(loops)) = (asn_s.parse(), loops_s.parse()) {
                    ctx.state.autonomous_system = Some((asn, ctx.node_id));
                    ctx.state.as_loops = Some((loops, ctx.node_id));
                }
            }
            ["autonomous-system", "loops", s] => {
                parse_with_node(&mut ctx.state.as_loops, s, ctx.node_id);
            }
            ["confederation", s] => {
                parse_with_node(&mut ctx.state.confederation_id, s, ctx.node_id);
            }
            ["confederation", "members", s] => {
                if let Ok(v) = s.parse() {
                    ctx.state.confederation_peers.push((v, ctx.node_id));
                }
            }
            ["resolution", "rib", "inet.0", "import", pol] => {
                ctx.state.resolution_import_policy = Some(((*pol).to_string(), ctx.node_id));
                record_ref(
                    ctx.model,
                    StructureKind::RoutePolicy,
                    *pol,
                    "routing-options resolution rib inet.0 import",
                    None,
                );
            }
            _ => return lower_static_route_tokens(vrf_name, rest, ctx),
        }
        return false;
    }
    match rest {
        ["router-id", ip_s] => {
            if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                ctx.state.vrf_router_id.insert(vrf_name.to_string(), ip);
            }
            false
        }
        ["autonomous-system", asn_s, ..] => {
            if let Ok(asn) = asn_s.parse::<u32>() {
                ctx.state
                    .vrf_autonomous_system
                    .insert(vrf_name.to_string(), asn);
            }
            false
        }
        _ => lower_static_route_tokens(vrf_name, rest, ctx),
    }
}

fn lower_static_route_tokens(vrf_name: &str, rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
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
            let (rib_vrf, _) = resolve_junos_rib_table(vrf_name, rib_name);
            if rib_vrf != DEFAULT_VRF {
                ensure_vrf(ctx.model, &rib_vrf);
            }
            (rib_vrf, pfx, tail)
        }
        _ => return false,
    };

    let key = (effective_vrf, prefix);
    if !ctx.state.routes.contains_key(&key) {
        ctx.state.route_order.push(key.clone());
    }
    let acc = ctx.state.routes.entry(key).or_default();

    match tail {
        ["next-hop", nh] | ["next-hop", nh, "resolve" | "no-resolve"] => {
            let next_hop = nh.parse::<IpAddr>().map_or_else(
                |_| StaticRouteNextHop::Interface {
                    interface: (*nh).to_string(),
                },
                |address| StaticRouteNextHop::Ip { address },
            );
            acc.next_hops
                .push((next_hop, ctx.node_id, ctx.line.to_string()));
            if let [_, _, flag] = tail {
                acc.explicit_resolve = Some((*flag == "resolve", ctx.node_id));
            }
        }
        ["discard" | "reject"] => {
            acc.next_hops.push((
                StaticRouteNextHop::Discard,
                ctx.node_id,
                ctx.line.to_string(),
            ));
        }
        ["preference", s] => parse_with_node(&mut acc.preference, s, ctx.node_id),
        ["tag", s] => parse_with_node(&mut acc.tag, s, ctx.node_id),
        [flag @ ("resolve" | "no-resolve")] => {
            acc.explicit_resolve = Some((*flag == "resolve", ctx.node_id));
        }
        ["color", s] => parse_with_node(&mut acc.color, s, ctx.node_id),
        ["color2", s] => parse_with_node(&mut acc.color2, s, ctx.node_id),
        ["as-path", "path", path_tokens @ ..] if !path_tokens.is_empty() => {
            let parsed: Option<Vec<u32>> = path_tokens
                .iter()
                .flat_map(|tok| tok.split_ascii_whitespace())
                .map(|sub| sub.parse::<u32>().ok())
                .collect();
            if let Some(asns) = parsed
                && !asns.is_empty()
            {
                acc.as_path.extend(asns);
                acc.as_path_nodes.push(ctx.node_id);
            }
        }
        _ => {}
    }
    false
}

fn lower_filter_term<P: std::str::FromStr>(
    filters: &mut BTreeMap<String, FilterBuilder<P>>,
    filter_name: &str,
    term_name: &str,
    rest: &[&str],
    node_id: NodeId,
) {
    let filter = filters.entry(filter_name.to_string()).or_default();
    if !filter.terms.contains_key(term_name) {
        filter.term_order.push(term_name.to_string());
    }
    let term = filter.terms.entry(term_name.to_string()).or_default();
    if apply_term_tokens(term, rest) {
        term.node_ids.push(node_id);
    }
}

fn apply_term_tokens<P: std::str::FromStr>(term: &mut TermBuilder<P>, rest: &[&str]) -> bool {
    match rest {
        ["from", "source-address", cidr] => parse_into(&mut term.src_prefix, cidr),
        ["from", "destination-address", cidr] => parse_into(&mut term.dst_prefix, cidr),
        ["from", "protocol" | "next-header", proto_str] => {
            proto_str.parse::<IpProtocol>().is_ok_and(|p| {
                term.protocol = p;
                true
            })
        }
        ["from", "source-port", port_str] => parse_junos_port_range(port_str).is_some_and(|r| {
            term.src_ports.push(r);
            true
        }),
        ["from", "destination-port", port_str] => {
            parse_junos_port_range(port_str).is_some_and(|r| {
                term.dst_ports.push(r);
                true
            })
        }
        ["from", "icmp-type", num_str] => parse_into(&mut term.icmp_type, num_str),
        ["from", "icmp-code", num_str] => parse_into(&mut term.icmp_code, num_str),
        ["from", "tcp-flags", flag_str] => parse_junos_tcp_flags(flag_str).is_some_and(|f| {
            term.tcp_flags = Some(f);
            true
        }),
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
    for cleaned in iter_bracketed(dscp_toks) {
        let Some(dscp) = parse_junos_dscp(cleaned) else {
            return false;
        };
        push_unique(&mut parsed, dscp);
    }
    if parsed.is_empty() {
        return false;
    }
    for dscp in parsed {
        push_unique(dscp_values, dscp);
    }
    true
}

fn apply_term_interface_tokens(
    interface_match: &mut FilterInterfaceMatch,
    kw: &str,
    toks: &[&str],
) -> bool {
    let mut any = false;
    for cleaned in iter_bracketed(toks) {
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

macro_rules! build_acl_line {
    ($ty:ident, $name:expr, $action:expr, $term:expr) => {
        $ty {
            name: Some($name),
            sequence: None,
            action: $action,
            protocol: $term.protocol,
            src_prefix: $term.src_prefix,
            dst_prefix: $term.dst_prefix,
            src_ports: $term.src_ports.clone(),
            dst_ports: $term.dst_ports.clone(),
            tcp_flags: $term.tcp_flags,
            icmp_type: $term.icmp_type,
            icmp_code: $term.icmp_code,
            log: $term.log,
            src_object_group: None,
            dst_object_group: None,
            service_object_group: None,
            dscps: $term.dscp_values.clone(),
            ttl: None,
            tracked: false,
            interface_match: (!$term.interface_match.is_empty())
                .then(|| $term.interface_match.clone()),
        }
    };
}

fn finalize_junos_state(
    mut state: JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    expand_interface_ranges(&mut state, model, consumed);
    apply_junos_groups(&state, model);
    finalize_stp_interface_all(&state.stp_interface_all_attrs, model);
    finalize_pending_iface_vlans(&mut state, model, consumed);
    expand_prefix_list_apply_paths(
        &state.prefix_list_apply_paths,
        &state.active_set_paths,
        model,
    );
    finalize_static_routes(&mut state, model, consumed);
    finalize_filters(
        std::mem::take(&mut state.v4_filters),
        StructureKind::Ipv4Acl,
        model,
        consumed,
        |name, action, term| build_acl_line!(AclLine, name, action, term),
        |m, name, lines| {
            m.security_mut()
                .ipv4_acls
                .insert(name.clone(), IpAccessList { name, lines });
        },
    );
    finalize_filters(
        std::mem::take(&mut state.v6_filters),
        StructureKind::Ipv6Acl,
        model,
        consumed,
        |name, action, term| build_acl_line!(Ipv6AclLine, name, action, term),
        |m, name, lines| {
            m.security_mut()
                .ipv6_acls
                .insert(name.clone(), Ipv6AccessList { name, lines });
        },
    );
    finalize_conditions(std::mem::take(&mut state.conditions), model, consumed);
    finalize_policies(std::mem::take(&mut state.policies), model, consumed);
    finalize_junos_vrf_leak_policies(&state.auto_export_vrfs, model);
    finalize_routing_protocols(&mut state, model, consumed);
    finalize_aggregate_routes(&state.aggregate_routes, model, consumed);
    finalize_isis(state.isis.take(), model);
    finalize_junos_evpn_vnis(&mut state, model);
    for (conn_name, ifaces) in &state.l2_connections {
        if ifaces.len() >= 2 {
            model
                .switching_mut()
                .transparent_bridges
                .push(TransparentBridgeChain::new(
                    conn_name, &ifaces[0], &ifaces[1],
                ));
        }
    }
    finalize_junos_applications(&state.applications, &state.application_sets, model);
    crate::firewall_codecs::finalize_junos_firewall(std::mem::take(&mut state.firewall), model);
    finalize_junos_global_policies(&state, model);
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

const fn set_nat_pool_prefix(pool: &mut JunosNatPoolBuilder, pfx: Ipv4Prefix) {
    pool.prefix = Some(pfx);
    pool.start_ip = Some(pfx.network());
    pool.end_ip = Some(pfx.broadcast());
}

fn lower_junos_security_nat_tokens(tokens: &[&str], nat: &mut JunosNatLowerState) -> bool {
    match tokens {
        [
            dir @ ("source" | "destination"),
            "pool",
            pool_name,
            "address",
            addr_tok,
        ] => {
            let Some(pfx) = parse_junos_nat_prefix(addr_tok) else {
                return false;
            };
            let pools = if *dir == "source" {
                &mut nat.source_pools
            } else {
                &mut nat.dest_pools
            };
            set_nat_pool_prefix(pools.entry((*pool_name).to_string()).or_default(), pfx);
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
            set_nat_pool_prefix(pool, pfx);
            pool.port = Some(port);
            true
        }
        ["destination", "pool", pool_name, "address", "port", port_s] => {
            let Ok(port) = port_s.parse::<u16>() else {
                return false;
            };
            nat.dest_pools
                .entry((*pool_name).to_string())
                .or_default()
                .port = Some(port);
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
                ["match", "source-address", addr_tok] => parse_junos_nat_prefix(addr_tok)
                    .is_some_and(|pfx| {
                        rule.match_src = Some(pfx);
                        true
                    }),
                ["match", "destination-address", addr_tok] => parse_junos_nat_prefix(addr_tok)
                    .is_some_and(|pfx| {
                        rule.match_dst = Some(pfx);
                        true
                    }),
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

    for (direction, order, sets, pools) in [
        (
            NatDirection::Source,
            &nat.source_rule_set_order,
            &nat.source_rule_sets,
            &nat.source_pools,
        ),
        (
            NatDirection::Destination,
            &nat.dest_rule_set_order,
            &nat.dest_rule_sets,
            &nat.dest_pools,
        ),
    ] {
        for rs_name in order {
            let Some(rs) = sets.get(rs_name) else {
                continue;
            };
            for rule_name in &rs.rule_order {
                let Some(rule) = rs.rules.get(rule_name) else {
                    continue;
                };
                let is_src = direction == NatDirection::Source;
                if is_src && rule.pool_name.is_none() && !rule.interface_overload {
                    continue;
                }
                if !is_src && rule.pool_name.is_none() {
                    continue;
                }
                let pool = rule.pool_name.as_ref().and_then(|p| pools.get(p));
                let translated_prefix = pool.and_then(|p| p.prefix);
                let kind = if !is_src && translated_prefix.is_some_and(|p| p.prefix_len() == 32) {
                    NatKind::Static
                } else {
                    NatKind::DynamicPool
                };
                let match_prefix = if is_src {
                    rule.match_src.or(rule.match_dst)
                } else {
                    rule.match_dst.or(rule.match_src)
                };
                let interface = if is_src {
                    rs.to_scope.clone().or_else(|| rs.from_scope.clone())
                } else {
                    rs.from_scope.clone().or_else(|| rs.to_scope.clone())
                };
                model.security_mut().nat_rules.push(NatRule {
                    name: format!("{rs_name}/{rule_name}"),
                    direction,
                    kind,
                    match_acl: None,
                    match_prefix: match_prefix.map(IpPrefix::V4),
                    translated_prefix: translated_prefix.map(IpPrefix::V4),
                    ip_protocol: None,
                    match_port: None,
                    translated_port: (!is_src).then(|| pool.and_then(|p| p.port)).flatten(),
                    pool_name: rule.pool_name.clone(),
                    interface,
                    vrf: None,
                    overload: is_src || pool.is_some_and(|p| p.port.is_some()),
                    match_route_map: None,
                    reversible: false,
                });
            }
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
            emit_fmt!(
                tree,
                "set security nat {dir} pool {} address {pfx}",
                pool.name
            )?;
        }
    }
    for rule in model.nat_rules() {
        let (rs, rname) = rule
            .name
            .split_once('/')
            .unwrap_or(("default", rule.name.as_str()));
        let (dir, scope_dir, match_kw, then_kw) = match rule.direction {
            NatDirection::Source => ("source", "to", "source-address", "source-nat"),
            NatDirection::Destination => (
                "destination",
                "from",
                "destination-address",
                "destination-nat",
            ),
        };
        let rs_base = format!("set security nat {dir} rule-set {rs}");
        emit_opt(
            tree,
            &format!("{rs_base} {scope_dir} zone"),
            rule.interface.as_deref(),
        )?;
        emit_opt(
            tree,
            &format!("{rs_base} rule {rname} match {match_kw}"),
            rule.match_prefix,
        )?;
        if let Some(pool_name) = &rule.pool_name {
            emit_fmt!(
                tree,
                "{rs_base} rule {rname} then {then_kw} pool {pool_name}"
            )?;
        } else if rule.direction == NatDirection::Source && rule.overload {
            emit_fmt!(tree, "{rs_base} rule {rname} then source-nat interface")?;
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
fn finalize_junos_evpn_vnis(state: &mut JunosLowerState, model: &mut NeutralConfig) {
    let pending_vlan_vnis = std::mem::take(&mut state.pending_vlan_vnis);
    let pending_vlan_ifaces = std::mem::take(&mut state.pending_vlan_ifaces);
    let pending_vlan_l3_ifaces = std::mem::take(&mut state.pending_vlan_l3_ifaces);
    let vtep_source_interface = state.vtep_source_interface.as_deref();
    let vrf_vtep_source_interfaces = &state.vrf_vtep_source_interfaces;
    let evpn_vni_rts = &state.evpn_vni_rts;
    for (vlan_name, vni, line_text) in pending_vlan_vnis {
        if let Some(vid) = resolve_junos_vlan_name(model, &vlan_name) {
            model
                .overlays_mut()
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| VxlanVniConfig::l2(vni, vid));
            // Track VLAN reference from VXLAN VNI binding (#6306).
            push_ref!(
                model,
                Vlan,
                vid.to_string(),
                &line_text,
                "vlans {vlan_name} vxlan vni {vni}"
            );
        }
    }

    // Track VLAN and interface references from `set vlans <name> (l3-)?interface <iface>` (#6306).
    for (kind_kw, is_l2, list) in [
        ("interface", true, pending_vlan_ifaces),
        ("l3-interface", false, pending_vlan_l3_ifaces),
    ] {
        for (vlan_name, iface_name, line_text) in list {
            if let Some(vid) = resolve_junos_vlan_name(model, &vlan_name) {
                if is_l2
                    && let Some(iface) = model.interfaces.get_mut(&iface_name)
                    && iface.access_vlan().is_none()
                    && iface.switchport_mode().is_none()
                {
                    iface.l2_mut().access_vlan = Some(vid);
                }
                push_ref!(
                    model,
                    Vlan,
                    vid.to_string(),
                    line_text.as_str(),
                    "vlans {vlan_name} {kind_kw} {iface_name}"
                );
            }
            push_ref!(
                model,
                Interface,
                iface_name,
                &line_text,
                "vlans {vlan_name} {kind_kw}"
            );
        }
    }

    let lookup_vtep_ip = |src: &str| {
        let iface = model.interfaces.get(src).or_else(|| {
            src.strip_suffix(".0")
                .and_then(|base| model.interfaces.get(base))
        })?;
        iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr()))
    };
    let resolved_vtep_ip = vtep_source_interface.and_then(lookup_vtep_ip);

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
                cfg.vtep_ip = eff_src.and_then(lookup_vtep_ip).or(resolved_vtep_ip);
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
    state: &mut JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let pending = std::mem::take(&mut state.pending_iface_vlans);
    let pending_native = std::mem::take(&mut state.pending_native_vlans);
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
            push_ref!(
                model,
                Vlan,
                vid.to_string(),
                &line_text,
                "interface {iface_name} native_vlan"
            );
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
    let mut push_rt = |raw: &str| {
        let clean = raw.strip_prefix("target:").unwrap_or(raw);
        if clean.contains(':') {
            rts.insert(clean.to_string());
        }
    };
    for stmt in pol
        .statements
        .iter()
        .filter(|s| s.action == RoutePolicyAction::Permit)
    {
        let comm_refs: Box<dyn Iterator<Item = &String> + '_> = if match_side {
            Box::new(stmt.match_communities.iter())
        } else {
            Box::new(
                stmt.add_communities
                    .iter()
                    .chain(stmt.set_communities.iter()),
            )
        };
        for cref in comm_refs {
            if let Some(cl) = model.policy.community_lists.get(cref.as_str()) {
                for c in cl
                    .entries
                    .iter()
                    .filter(|e| e.action == AclAction::Permit)
                    .flat_map(|e| &e.communities)
                {
                    push_rt(c);
                }
            } else {
                push_rt(cref);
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
        for (is_import, pol_opt) in [(true, imp_map), (false, exp_map)] {
            if let Some(pol) = pol_opt {
                let derived = collect_policy_route_targets(&pol, model, is_import);
                if !derived.is_empty() {
                    if let Some(vrf) = model.vrfs.get_mut(&vrf_name) {
                        let dst = if is_import {
                            &mut vrf.import_route_targets
                        } else {
                            &mut vrf.export_route_targets
                        };
                        dst.extend(derived.iter().cloned());
                    }
                    let leak = ensure_junos_vrf_leak(model, &vrf_name);
                    if is_import {
                        leak.import_route_targets.extend(derived);
                    } else {
                        leak.export_route_targets.extend(derived);
                    }
                }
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
    state: &mut JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let route_order = std::mem::take(&mut state.route_order);
    for key in route_order {
        let Some(acc) = state.routes.get(&key) else {
            continue;
        };
        if acc.next_hops.is_empty() {
            continue;
        }
        let (vrf, prefix) = key;
        for id in [
            acc.preference.map(|x| x.1),
            acc.tag.map(|x| x.1),
            acc.color.map(|x| x.1),
            acc.color2.map(|x| x.1),
            acc.explicit_resolve.and_then(|(r, id)| r.then_some(id)),
        ]
        .into_iter()
        .flatten()
        .chain(acc.as_path_nodes.iter().copied())
        {
            consumed.mark(id);
        }
        let vrf_default_resolve = state
            .static_defaults_resolve
            .get(&vrf)
            .copied()
            .unwrap_or(false);
        let resolves = acc.explicit_resolve.map_or(vrf_default_resolve, |(r, _)| r);

        for (next_hop, node_id, line_text) in &acc.next_hops {
            if vrf != DEFAULT_VRF {
                push_ref!(
                    model,
                    Vrf,
                    &vrf,
                    line_text.as_str(),
                    "static_route {prefix} vrf"
                );
            }
            let is_ip_nh = matches!(next_hop, StaticRouteNextHop::Ip { .. });
            model.routing.static_routes.push(StaticRoute {
                vrf: vrf.clone(),
                prefix,
                next_hop: next_hop.clone(),
                admin_distance: acc.preference.map(|x| x.0),
                tag: acc.tag.map(|x| x.0),
                track_id: None,
                as_path: acc.as_path.clone(),
                color: acc.color.map(|x| x.0),
                color2: acc.color2.map(|x| x.0),
                no_resolve: is_ip_nh && !resolves,
            });
            consumed.mark(*node_id);
        }
    }
}

fn finalize_filters<P, L>(
    filters: BTreeMap<String, FilterBuilder<P>>,
    kind: StructureKind,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    mut build_line: impl FnMut(String, AclAction, &TermBuilder<P>) -> L,
    mut insert_acl: impl FnMut(&mut NeutralConfig, String, Vec<L>),
) {
    for (filter_name, builder) in filters {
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
                consumed.record_definition(StructureId::new(kind, &filter_name), id);
            }
            lines.push(build_line(term_name, action, term));
        }
        if !lines.is_empty() {
            model
                .defined_structures_mut()
                .insert(StructureId::new(kind, &filter_name));
            insert_acl(model, filter_name, lines);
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
    let names: Vec<&str> = [
        (TcpFlags::SYN, "syn"),
        (TcpFlags::ACK, "ack"),
        (TcpFlags::FIN, "fin"),
        (TcpFlags::RST, "rst"),
        (TcpFlags::PSH, "psh"),
        (TcpFlags::URG, "urg"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (bits & bit != 0).then_some(name))
    .collect();
    (!names.is_empty()).then(|| names.join("|"))
}

fn emit_common_iface_lines(
    tree: &mut Tree,
    base: &str,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    if let Some(desc) = &iface.description {
        emit_fmt!(tree, "{base} description {}", format_junos_token(desc))?;
    }
    emit_flag(tree, !iface.enabled, &format!("{base} disable"))?;
    match iface.snmp_trap_link_status() {
        Some(false) => emit_fmt!(tree, "{base} no-traps")?,
        Some(true) => emit_fmt!(tree, "{base} traps")?,
        None => {}
    }
    Ok(())
}

fn emit_interfaces(
    tree: &mut Tree,
    interfaces: &BTreeMap<String, NeutralInterface>,
    vendor_ext: Option<&VendorExtension>,
) -> Result<(), RenderError> {
    for iface in interfaces.values() {
        if let Some((phys, unit)) = iface.name.split_once('.') {
            let base = format!("set interfaces {phys} unit {unit}");
            emit_common_iface_lines(tree, &base, iface)?;
            emit_opt(tree, &format!("{base} family inet mtu"), iface.mtu)?;
            emit_unit_l2_family(tree, phys, unit, iface)?;
            emit_unit_l3_and_filters(tree, phys, unit, iface, vendor_ext)?;
            emit_junos_unit_evpn_topo(tree, phys, unit, iface)?;
        } else {
            let name = &iface.name;
            let base = format!("set interfaces {name}");
            emit_common_iface_lines(tree, &base, iface)?;
            emit_opt(tree, &format!("{base} mtu"), iface.mtu)?;
            if let Some(bundle) = &iface.bundle_id {
                if bundle.starts_with("reth") {
                    emit_fmt!(tree, "{base} gigether-options redundant-parent {bundle}")?;
                } else {
                    let ae_name = if bundle.starts_with("ae") {
                        bundle.to_string()
                    } else if let Some(digits) = extract_trailing_digits(bundle) {
                        format!("ae{digits}")
                    } else {
                        bundle.to_string()
                    };
                    emit_fmt!(tree, "{base} ether-options 802.3ad {ae_name}")?;
                }
            }
            if iface.switchport_mode().is_none() {
                emit_opt(tree, &format!("{base} native-vlan-id"), iface.native_vlan())?;
            }
            emit_unit_l2_family(tree, name, "0", iface)?;
            emit_unit_l3_and_filters(tree, name, "0", iface, vendor_ext)?;
        }
    }
    Ok(())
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
        emit_fmt!(tree, "set interfaces {phys} unit {unit} vlan-id {vid}")?;
    }

    match iface.switchport_mode() {
        Some(SwitchportMode::Access) => {
            emit_fmt!(
                tree,
                "set interfaces {phys} unit {unit} family ethernet-switching interface-mode access"
            )?;
            if let Some(vid) = iface.access_vlan() {
                emit_fmt!(
                    tree,
                    "set interfaces {phys} unit {unit} family ethernet-switching vlan members {vid}"
                )?;
            }
        }
        Some(SwitchportMode::Trunk) => {
            emit_fmt!(
                tree,
                "set interfaces {phys} unit {unit} family ethernet-switching interface-mode trunk"
            )?;
            if let Some(nv) = iface.native_vlan() {
                emit_fmt!(
                    tree,
                    "set interfaces {phys} unit {unit} family ethernet-switching native-vlan-id {nv}"
                )?;
            }
            if let Some(vlans) = iface.allowed_vlans() {
                for vid in vlans {
                    emit_fmt!(
                        tree,
                        "set interfaces {phys} unit {unit} family ethernet-switching vlan members {vid}"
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
    let base = format!("set interfaces {phys} unit {unit} family");
    for addr in iface.ipv4_addresses() {
        emit_fmt!(tree, "{base} inet address {addr}")?;
    }
    for addr in iface.ipv6_addresses() {
        emit_fmt!(tree, "{base} inet6 address {addr}")?;
    }
    for (fam, dir, acl) in [
        ("inet", "input", iface.ingress_ipv4_acl()),
        ("inet", "output", iface.egress_ipv4_acl()),
        ("inet6", "input", iface.ingress_ipv6_acl()),
        ("inet6", "output", iface.egress_ipv6_acl()),
    ] {
        if let Some(acl) = acl {
            emit_fmt!(tree, "{base} {fam} filter {dir} {acl}")?;
        }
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
        emit_fmt!(tree, "{base} {default_fam} filter group {grp}")?;
    }
    match iface.urpf_mode() {
        Some(UrpfMode::Strict) => emit_fmt!(tree, "{base} {default_fam} rpf-check")?,
        Some(UrpfMode::Loose) => emit_fmt!(tree, "{base} {default_fam} rpf-check mode loose")?,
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
        emit_fmt!(tree, "set vlans {vlan_name} vlan-id {}", vlan.id)?;
    }
    Ok(())
}

fn emit_routing_instances(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vrf in model.vrfs.values() {
        let name = &vrf.name;
        if is_junos_non_default_rib_name(name) {
            for route in model
                .routing
                .static_routes
                .iter()
                .filter(|r| r.vrf == *name)
            {
                emit_single_static_route(tree, Some(name), route)?;
            }
            continue;
        }
        let base = format!("set routing-instances {name}");
        emit_fmt!(tree, "{base} instance-type virtual-router")?;
        emit_opt(
            tree,
            &format!("{base} description"),
            vrf.description.as_deref().map(format_junos_token),
        )?;
        emit_opt(
            tree,
            &format!("{base} route-distinguisher"),
            vrf.route_distinguisher.as_deref(),
        )?;
        if !vrf.import_route_targets.is_empty()
            && vrf.import_route_targets == vrf.export_route_targets
        {
            for rt in &vrf.import_route_targets {
                emit_fmt!(tree, "{base} vrf-target target:{rt}")?;
            }
        } else {
            for rt in &vrf.import_route_targets {
                emit_fmt!(tree, "{base} vrf-target import target:{rt}")?;
            }
            for rt in &vrf.export_route_targets {
                emit_fmt!(tree, "{base} vrf-target export target:{rt}")?;
            }
        }
        if let Some(leak) = vrf.leak_policy.as_deref() {
            emit_opt(
                tree,
                &format!("{base} vrf-import"),
                leak.import_route_map.as_deref(),
            )?;
            emit_opt(
                tree,
                &format!("{base} vrf-export"),
                leak.export_route_map.as_deref(),
            )?;
            let has_leak = !leak.import_route_targets.is_empty()
                || !leak.export_route_targets.is_empty()
                || leak.import_route_map.is_some()
                || leak.export_route_map.is_some();
            emit_flag(
                tree,
                has_leak,
                &format!("{base} routing-options auto-export"),
            )?;
        }
        for iface in model
            .interfaces
            .values()
            .filter(|i| i.vrf() == Some(name.as_str()))
        {
            let junos_if = if iface.name.contains('.') {
                iface.name.clone()
            } else {
                format!("{}.0", iface.name)
            };
            emit_fmt!(tree, "{base} interface {junos_if}")?;
        }
        for route in model
            .routing
            .static_routes
            .iter()
            .filter(|r| r.vrf == *name)
        {
            emit_single_static_route(tree, Some(name), route)?;
        }
        for bgp in model
            .routing
            .bgp_processes
            .iter()
            .filter(|p| p.vrf == *name)
        {
            emit_junos_bgp_aggregates(tree, &format!("{base} routing-options"), &bgp.aggregates)?;
        }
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
        emit_fmt!(tree, "set switch-options vtep-source-interface {src}")?;
    }
    for cfg in vxlan_vnis.values() {
        if cfg.is_l3 {
            if let Some(vrf) = &cfg.vrf {
                emit_fmt!(
                    tree,
                    "set routing-instances {vrf} protocols evpn ip-prefix-routes vni {}",
                    cfg.vni
                )?;
            }
        } else if let Some(vid) = cfg.vlan {
            let vlan_name = model
                .vlans()
                .and_then(|m| m.get(&vid))
                .and_then(|v| v.name.clone())
                .unwrap_or_else(|| format!("vlan{vid}"));
            emit_fmt!(tree, "set vlans {vlan_name} vxlan vni {}", cfg.vni)?;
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
    emit_line(tree, &nh_line)?;

    emit_opt(tree, &format!("{base} preference"), route.admin_distance)?;
    emit_opt(tree, &format!("{base} tag"), route.tag)?;
    emit_opt(tree, &format!("{base} color"), route.color)?;
    emit_opt(tree, &format!("{base} color2"), route.color2)?;
    if !route.as_path.is_empty() {
        let asns = route
            .as_path
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        emit_fmt!(tree, "{base} as-path path \"{asns}\"")?;
    }
    emit_flag(
        tree,
        matches!(route.next_hop, StaticRouteNextHop::Ip { .. }) && !route.no_resolve,
        &format!("{base} resolve"),
    )?;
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
        emit_fmt!(tree, "{base} from source-port {port}")?;
    }
    for port in dst_ports {
        emit_fmt!(tree, "{base} from destination-port {port}")?;
    }
    emit_opt(
        tree,
        &format!("{base} from tcp-flags"),
        tcp_flags.and_then(format_junos_tcp_flags),
    )?;
    emit_opt(tree, &format!("{base} from icmp-type"), icmp_type)?;
    emit_opt(tree, &format!("{base} from icmp-code"), icmp_code)?;
    if dscps.len() == 1 {
        emit_fmt!(
            tree,
            "{base} from dscp {}",
            format_junos_dscp_value(dscps[0])
        )?;
    } else if dscps.len() > 1 {
        let joined = dscps
            .iter()
            .map(|&d| format_junos_dscp_value(d))
            .collect::<Vec<_>>()
            .join(" ");
        emit_fmt!(tree, "{base} from dscp [ {joined} ]")?;
    }
    if let Some(im) = interface_match {
        for iface in &im.interfaces {
            emit_fmt!(tree, "{base} from interface {iface}")?;
        }
        for &g in &im.interface_groups {
            emit_fmt!(tree, "{base} from interface-group {g}")?;
        }
        for g in &im.named_interface_groups {
            emit_fmt!(tree, "{base} from interface-group {g}")?;
        }
        for &g in &im.interface_group_except {
            emit_fmt!(tree, "{base} from interface-group-except {g}")?;
        }
        for g in &im.named_interface_group_except {
            emit_fmt!(tree, "{base} from interface-group-except {g}")?;
        }
    }
    emit_flag(tree, log, &format!("{base} then log"))?;
    let action_str = match action {
        AclAction::Permit => "accept",
        AclAction::Deny => "discard",
    };
    emit_fmt!(tree, "{base} then {action_str}")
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
fn lower_policy_options_tokens(rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    match rest {
        ["prefix-list", name, "apply-path", path_parts @ ..] if !path_parts.is_empty() => {
            ctx.model
                .defined_structures_mut()
                .insert(StructureId::new(StructureKind::PrefixList, *name));
            ctx.state
                .prefix_list_apply_paths
                .push(((*name).to_string(), path_parts.join(" ")));
            false
        }
        ["prefix-list", name, cidr] => cidr.parse::<IpPrefix>().is_ok_and(|prefix| {
            let sid = StructureId::new(StructureKind::PrefixList, *name);
            ctx.model.defined_structures_mut().insert(sid.clone());
            ctx.consumed.record_definition(sid, ctx.node_id);
            ctx.model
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
        }),
        ["community", name, "members", comm_parts @ ..] if !comm_parts.is_empty() => {
            let sid = StructureId::new(StructureKind::CommunityList, *name);
            ctx.consumed.record_definition(sid.clone(), ctx.node_id);
            ctx.model.defined_structures_mut().insert(sid);
            let cl = ctx
                .model
                .policy_mut()
                .community_lists
                .entry((*name).to_string())
                .or_insert_with(|| CommunityList {
                    name: (*name).to_string(),
                    expanded: false,
                    entries: Vec::new(),
                });
            let mut any_regex = false;
            for cleaned in iter_bracketed(comm_parts) {
                let comm = if is_junos_community_regex_expr(cleaned) {
                    cl.expanded = true;
                    any_regex = true;
                    translate_junos_community_regex(cleaned)
                } else {
                    cleaned.to_string()
                };
                cl.entries.push(CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![comm],
                });
            }
            !any_regex && comm_parts.len() == 1
        }
        ["as-path", name, regex] => {
            ctx.consumed.record_definition(
                StructureId::new(StructureKind::AsPathAccessList, *name),
                ctx.node_id,
            );
            ctx.model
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
            lower_policy_condition_tokens(cond_name, cond_rest, ctx);
            false
        }
        [
            "policy-statement",
            pol_name,
            "term",
            term_name,
            term_rest @ ..,
        ] => {
            lower_policy_statement_term(pol_name, term_name, term_rest, ctx);
            false
        }
        ["policy-statement", pol_name, "from" | "then", ..] => {
            lower_policy_statement_term(pol_name, "__policy_default__", &rest[2..], ctx);
            false
        }
        _ => false,
    }
}

fn lower_policy_condition_tokens(cond_name: &str, cond_rest: &[&str], ctx: &mut JunosLowerCtx<'_>) {
    let rest = match cond_rest {
        ["address-family", "inet" | "inet6", tail @ ..] => tail,
        other => other,
    };
    let (mut parsed_pfx, mut parsed_vrf, mut idx, mut ok) = (None, None, 0, true);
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
                        push_ref!(
                            ctx.model,
                            Vrf,
                            &vrf,
                            ctx.line,
                            "policy-options condition {cond_name} table"
                        );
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
        let cb = ctx
            .state
            .conditions
            .entry(cond_name.to_string())
            .or_default();
        if parsed_pfx.is_some() {
            cb.prefix = parsed_pfx;
        }
        if parsed_vrf.is_some() {
            cb.vrf = parsed_vrf;
        }
        cb.node_ids.push(ctx.node_id);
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
fn parse_then<T: std::str::FromStr>(slot: &mut Option<T>, flag: &mut bool, raw: &str) -> bool {
    if parse_into(slot, raw) {
        *flag = true;
        true
    } else {
        false
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn lower_policy_statement_term(
    pol_name: &str,
    term_name: &str,
    term_rest: &[&str],
    ctx: &mut JunosLowerCtx<'_>,
) {
    let pol = ctx.state.policies.entry(pol_name.to_string()).or_default();
    if !pol.terms.contains_key(term_name) {
        pol.term_order.push(term_name.to_string());
    }
    let term = pol.terms.entry(term_name.to_string()).or_default();
    let ref_ctx = format!("policy-statement {pol_name} term {term_name}");
    let matched = match term_rest {
        ["from", "prefix-list", pl] => {
            term.match_prefix_lists.push((*pl).to_string());
            record_ref(
                ctx.model,
                StructureKind::PrefixList,
                *pl,
                &ref_ctx,
                Some(ctx.line),
            );
            true
        }
        ["from", "route-filter", prefix_s, rf_rest @ ..] => {
            if let Some(entry) = parse_junos_route_filter(prefix_s, rf_rest) {
                term.route_filters.push(entry);
            }
            false
        }
        ["from", "prefix-list-filter", pl, match_type, plf_tail @ ..] => {
            let inline_action = match plf_tail {
                ["accept"] => Some(RoutePolicyAction::Permit),
                ["reject"] => Some(RoutePolicyAction::Deny),
                _ => None,
            };
            record_ref(
                ctx.model,
                StructureKind::PrefixList,
                *pl,
                &ref_ctx,
                Some(ctx.line),
            );
            term.prefix_list_filters.push(JunosPrefixListFilterEntry {
                prefix_list_name: (*pl).to_string(),
                match_type: (*match_type).to_string(),
                inline_action,
            });
            false
        }
        ["from", "color", s] => parse_into(&mut term.match_color, s),
        ["from", "color2", s] => parse_into(&mut term.match_color2, s),
        ["then", "color", s] => parse_then(&mut term.set_color, &mut term.has_then_mutation, s),
        ["then", "color2", s] => parse_then(&mut term.set_color2, &mut term.has_then_mutation, s),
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
            for cleaned in iter_bracketed(cond_toks) {
                term.match_conditions.push(cleaned.to_string());
                record_ref(
                    ctx.model,
                    StructureKind::RouteCondition,
                    cleaned,
                    &ref_ctx,
                    Some(ctx.line),
                );
                any = true;
            }
            any
        }
        ["from", "protocol", proto_toks @ ..] if !proto_toks.is_empty() => {
            let (mut any, mut all_ok) = (false, true);
            for raw in iter_bracketed(proto_toks) {
                let cleaned = raw.to_ascii_lowercase();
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
        ["then", act @ ("accept" | "reject")] => {
            term.action = Some(if *act == "accept" {
                RoutePolicyAction::Permit
            } else {
                RoutePolicyAction::Deny
            });
            true
        }
        ["then", "default-action", act @ ("accept" | "reject")] => {
            term.set_default_action = Some(if *act == "accept" {
                RoutePolicyAction::Permit
            } else {
                RoutePolicyAction::Deny
            });
            term.has_then_mutation = true;
            true
        }
        [
            "then",
            kw @ ("local-preference" | "metric"),
            op @ ("add" | "subtract"),
            delta_s,
        ] => delta_s.parse::<u32>().is_ok_and(|delta| {
            let m = if *op == "add" {
                MetricOp::Add(delta)
            } else {
                MetricOp::Subtract(delta)
            };
            if *kw == "local-preference" {
                term.set_local_preference_op = Some(m);
            } else {
                term.set_metric_op = Some(m);
            }
            term.has_then_mutation = true;
            true
        }),
        ["then", "local-preference", s] => parse_then(
            &mut term.set_local_preference,
            &mut term.has_then_mutation,
            s,
        ),
        ["then", "metric", "expression", expr_tail @ ..] if !expr_tail.is_empty() => {
            parse_junos_metric_expression(expr_tail).is_some_and(|(mult, offset)| {
                term.set_metric_multiplier = mult;
                term.set_metric_offset = offset;
                term.has_then_mutation = true;
                true
            })
        }
        ["then", "metric", s] => parse_then(&mut term.set_metric, &mut term.has_then_mutation, s),
        ["then", "next-hop", "self"] => {
            term.set_next_hop_self = true;
            term.has_then_mutation = true;
            true
        }
        ["then", "next-hop", s] => {
            parse_then(&mut term.set_next_hop, &mut term.has_then_mutation, s)
        }
        ["then", "as-path-prepend", asns_s] => {
            let parsed: Option<Vec<u32>> = asns_s
                .split_whitespace()
                .map(|t| t.parse::<u32>().ok())
                .collect();
            parsed.is_some_and(|list| {
                if list.is_empty() {
                    return false;
                }
                term.set_as_path_prepend = list;
                term.has_then_mutation = true;
                true
            })
        }
        ["then", "community", op @ ("add" | "set" | "delete"), comm] => {
            let c = (*comm).to_string();
            term.community_ops.push(match *op {
                "add" => JunosCommunityOp::Add(c),
                "set" => JunosCommunityOp::Set(c),
                _ => JunosCommunityOp::Delete(c),
            });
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
            origin.is_some_and(|o| {
                term.set_origin = Some(o);
                term.has_then_mutation = true;
                true
            })
        }
        ["then", "tag", s] => parse_then(&mut term.set_tag, &mut term.has_then_mutation, s),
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
            record_ref(
                ctx.model,
                StructureKind::RoutePolicy,
                *callee,
                &ref_ctx,
                Some(ctx.line),
            );
            true
        }
        ["from", "policy", pol_toks @ ..] if !pol_toks.is_empty() => {
            let joined = pol_toks.join(" ");
            if joined.contains("||") || joined.contains("&&") || joined.contains('(') {
                term.match_policies.push(format!("expr:{joined}"));
                for tok in joined
                    .split(|c: char| {
                        c.is_whitespace() || matches!(c, '(' | ')' | '!' | '&' | '|' | '[' | ']')
                    })
                    .filter(|s| !s.is_empty())
                {
                    record_ref(
                        ctx.model,
                        StructureKind::RoutePolicy,
                        tok,
                        &ref_ctx,
                        Some(ctx.line),
                    );
                }
                true
            } else {
                let mut any = false;
                for cleaned in iter_bracketed(pol_toks) {
                    term.match_policies.push(cleaned.to_string());
                    record_ref(
                        ctx.model,
                        StructureKind::RoutePolicy,
                        cleaned,
                        &ref_ctx,
                        Some(ctx.line),
                    );
                    any = true;
                }
                any
            }
        }
        ["from", "instance", inst] => {
            let canonical = if *inst == "master" {
                DEFAULT_VRF
            } else {
                *inst
            };
            if canonical != DEFAULT_VRF {
                record_ref(
                    ctx.model,
                    StructureKind::Vrf,
                    canonical,
                    format!("{ref_ctx} from instance"),
                    Some(ctx.line),
                );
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
        term.node_ids.push(ctx.node_id);
    }
}

fn ensure_ospf_area(areas: &mut BTreeMap<u32, OspfArea>, id: u32) -> &mut OspfArea {
    areas.entry(id).or_insert(OspfArea {
        id,
        stub: false,
        nssa: false,
    })
}

fn lower_junos_ospf_pref_and_area_range(
    rest: &[&str],
    ospf: &mut OspfProcess,
    _model: &mut NeutralConfig,
) -> bool {
    match rest {
        ["preference", s] => parse_into(&mut ospf.advanced_mut().admin_distance, s),
        ["external-preference", s] => {
            parse_into(&mut ospf.advanced_mut().external_admin_distance, s)
        }
        ["area", area_s, "area-range", pfx_s, tail @ ..] => {
            let (Some(area_id), Ok(pfx)) = (parse_ospf_area(area_s), pfx_s.parse::<Ipv4Prefix>())
            else {
                return false;
            };
            let (mut set_restrict, mut override_metric, mut idx) = (false, None, 0);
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
            ensure_ospf_area(&mut ospf.areas, area_id);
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

fn lower_vrf_ospf_tokens(
    vrf_name: &str,
    rest: &[&str],
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    let ospf = if vrf_name == DEFAULT_VRF {
        state
            .ospf
            .get_or_insert_with(|| OspfProcess::new(DEFAULT_VRF))
    } else {
        state
            .vrf_ospf
            .entry(vrf_name.to_string())
            .or_insert_with(|| OspfProcess::new(vrf_name))
    };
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
    if lower_junos_ospf_pref_and_area_range(rest, ospf, model)
        || crate::ospf_vrf_codecs::lower_junos_ospf_advanced_tokens(rest, ospf, model)
    {
        return true;
    }
    let ["area", area_s, tail @ ..] = rest else {
        return false;
    };
    let Some(area) = parse_ospf_area(area_s) else {
        return false;
    };
    match tail {
        ["interface", iface, itail @ ..] => {
            ensure_ospf_area(&mut ospf.areas, area);
            match itail {
                ["disable"] => {
                    disabled.insert((*iface).to_string());
                    true
                }
                [] => {
                    ospf.interface_areas.insert((*iface).to_string(), area);
                    true
                }
                ["passive"] => {
                    ospf.interface_areas.insert((*iface).to_string(), area);
                    ospf.passive_interfaces.insert((*iface).to_string());
                    true
                }
                ["metric", cost_s] => cost_s.parse::<u32>().is_ok_and(|cost| {
                    ospf.interface_areas.insert((*iface).to_string(), area);
                    ospf.interface_costs.insert((*iface).to_string(), cost);
                    true
                }),
                _ => false,
            }
        }
        ["stub"] => {
            ensure_ospf_area(&mut ospf.areas, area).stub = true;
            true
        }
        ["nssa"] => {
            ensure_ospf_area(&mut ospf.areas, area).nssa = true;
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

fn push_bgp_policy_chain(single: &mut Option<String>, chain: &mut Vec<String>, pol: &str) {
    if single.is_none() && chain.is_empty() {
        *single = Some(pol.to_string());
    } else {
        if let Some(first) = single.take() {
            chain.push(first);
        }
        chain.push(pol.to_string());
    }
}

macro_rules! lower_bgp_common_tail {
    ($tail:expr, $target:expr, $peer_as_field:ident, $loops_set:expr) => {
        match $tail {
            ["peer-as", s] => Some(parse_into(&mut $target.$peer_as_field, s)),
            ["local-address", s] => Some(parse_into(&mut $target.local_address, s)),
            ["multihop", "ttl", s] => Some(parse_into(&mut $target.ebgp_multihop, s)),
            ["local-as", s] => Some(parse_into(&mut $target.local_as, s)),
            ["local-as", "loops", s] | ["loops", s] | ["family", "inet", "unicast", "loops", s] => {
                Some(s.parse::<u8>().is_ok_and(|l| {
                    $loops_set($target, l);
                    true
                }))
            }
            ["local-as", asn_s, "loops", loops_s] => Some(
                if let (Ok(asn), Ok(l)) = (asn_s.parse::<u32>(), loops_s.parse::<u8>()) {
                    $target.local_as = Some(asn);
                    $loops_set($target, l);
                    true
                } else {
                    false
                },
            ),
            ["extended-nexthop"] | ["family", "inet", "unicast", "extended-nexthop"] => {
                $target.extended_nexthop = true;
                Some(true)
            }
            ["remove-private"] => {
                $target.remove_private_as = true;
                Some(true)
            }
            ["advertise-peer-as"] => {
                $target.advertise_peer_as = true;
                Some(true)
            }
            ["authentication-key", key] => {
                $target.password = Some(SecretValue::new(*key));
                Some(true)
            }
            _ => None,
        }
    };
}

fn apply_junos_bgp_group_tail(
    group_name: &str,
    tail: &[&str],
    line_text: &str,
    group: &mut JunosBgpGroup,
    model: &mut NeutralConfig,
    bgp_dynamic_ranges: &mut Vec<BgpDynamicPeerRange>,
    bgp_multipath_relax: &mut bool,
) -> bool {
    if let Some(res) = lower_bgp_common_tail!(tail, group, peer_as, |g: &mut JunosBgpGroup, l| g
        .loops =
        Some(l))
    {
        return res;
    }
    match tail {
        ["type", "external" | "internal"] => true,
        [dir @ ("import" | "export"), pol] => {
            if *dir == "import" {
                group.import_policies.push((*pol).to_string());
            } else {
                group.export_policies.push((*pol).to_string());
            }
            record_ref(
                model,
                StructureKind::RoutePolicy,
                *pol,
                format!("protocols bgp group {group_name} {dir}"),
                Some(line_text),
            );
            true
        }
        ["allow", cidr] => cidr.parse::<IpPrefix>().is_ok_and(|listen_range| {
            bgp_dynamic_ranges.push(BgpDynamicPeerRange {
                listen_range,
                peer_group: group_name.to_string(),
            });
            true
        }),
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
        ["cluster", ip_s] => ip_s.parse::<Ipv4Addr>().is_ok_and(|_| {
            group.route_reflector_client = true;
            true
        }),
        ["neighbor", ip_s, nbr_tail @ ..] => {
            lower_bgp_neighbor_tokens(group_name, ip_s, nbr_tail, line_text, group, model)
        }
        _ => false,
    }
}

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
    if let Some(res) =
        lower_bgp_common_tail!(nbr_tail, nbr, remote_as, |n: &mut BgpNeighbor, l: u8| n
            .allowas_in =
            Some(l.saturating_sub(1)))
    {
        return res;
    }
    match nbr_tail {
        ["description", desc] => {
            nbr.description = Some((*desc).to_string());
            true
        }
        [dir @ ("import" | "export"), pol] => {
            if *dir == "import" {
                push_bgp_policy_chain(&mut nbr.import_policy, &mut nbr.import_policy_chain, pol);
            } else {
                push_bgp_policy_chain(&mut nbr.export_policy, &mut nbr.export_policy_chain, pol);
            }
            record_ref(
                model,
                StructureKind::RoutePolicy,
                *pol,
                format!("protocols bgp group {group_name} neighbor {peer_ip} {dir}"),
                Some(line_text),
            );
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

fn insert_synth_rf_pl(model: &mut NeutralConfig, name: String, rfs: &[JunosRouteFilterEntry]) {
    let entries = rfs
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
    model
        .policy_mut()
        .prefix_lists
        .insert(name.clone(), PrefixList { name, entries });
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
            let mut combined_rfs = term.route_filters.clone();
            for plf in &term.prefix_list_filters {
                if let Some(pl) = model.policy.prefix_lists.get(&plf.prefix_list_name) {
                    combined_rfs.extend(pl.entries.iter().filter_map(|e| {
                        build_rf_from_prefix_list_entry(
                            e.prefix,
                            &plf.match_type,
                            plf.inline_action,
                        )
                    }));
                }
            }

            if !combined_rfs.is_empty() {
                combined_rfs.sort_by(|a, b| {
                    b.prefix
                        .prefix_len()
                        .cmp(&a.prefix.prefix_len())
                        .then_with(|| b.is_exact.cmp(&a.is_exact))
                });
                if combined_rfs.iter().any(|rf| rf.inline_action.is_some()) {
                    let term_ctrl = resolve_junos_term_control(term);
                    for (idx, rf) in combined_rfs.iter().enumerate() {
                        let Some((eff_action, continue_seq, fallthrough)) =
                            rf.inline_action.map(|a| (a, None, false)).or(term_ctrl)
                        else {
                            continue;
                        };
                        let synth_pl = format!("__junos_rf_{pol_name}_{term_name}_{idx}");
                        insert_synth_rf_pl(model, synth_pl.clone(), std::slice::from_ref(rf));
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
            }

            let Some((action, continue_seq, fallthrough)) = resolve_junos_term_control(term) else {
                continue;
            };
            let mut pls = term.match_prefix_lists.clone();
            if !combined_rfs.is_empty() {
                let synth_pl = format!("__junos_rf_{pol_name}_{term_name}");
                insert_synth_rf_pl(model, synth_pl.clone(), &combined_rfs);
                pls.push(synth_pl);
            }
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

#[allow(clippy::cognitive_complexity)]
fn finalize_routing_protocols(
    state: &mut JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let rid_val = state.router_id.map(|(ip, _)| ip);
    let mut rid_used = false;

    if let Some(mut ospf) = state.ospf.take() {
        if let Some(rid) = rid_val {
            ospf.router_id = Some(rid);
            rid_used = true;
        }
        expand_ospf_interface_all(
            &mut ospf,
            state.ospf_disabled_interfaces.get(DEFAULT_VRF),
            model,
        );
        model.routing.ospf_processes.push(ospf);
    }
    for (vrf_name, mut ospf) in std::mem::take(&mut state.vrf_ospf) {
        if ospf.router_id.is_none() {
            ospf.router_id = state.vrf_router_id.get(&vrf_name).copied().or(rid_val);
        }
        expand_ospf_interface_all(
            &mut ospf,
            state.ospf_disabled_interfaces.get(&vrf_name),
            model,
        );
        model.routing.ospf_processes.push(ospf);
    }

    let global_local_as = state.autonomous_system.map_or(0, |(asn, _)| asn);
    let global_loops = state.bgp_loops.or_else(|| state.as_loops.map(|(l, _)| l));
    let bgp_groups = std::mem::take(&mut state.bgp_groups);
    let has_explicit_bgp = !bgp_groups.is_empty()
        || state.autonomous_system.is_some()
        || state.confederation_id.is_some();
    if has_explicit_bgp || state.resolution_import_policy.is_some() {
        for nid in [
            state.autonomous_system.map(|x| x.1),
            state.as_loops.map(|x| x.1),
        ]
        .into_iter()
        .flatten()
        {
            consumed.mark(nid);
        }
        let mut bgp = BgpProcess::new(global_local_as);
        // Junos always applies deterministic-med and active main-RIB export semantics by default (#10535, #7611).
        bgp.deterministic_med = true;
        bgp.export_active_rib_routes = true;
        if let Some((pol, nid)) = state.resolution_import_policy.take() {
            bgp.resolution_import_policy = Some(pol);
            consumed.mark(nid);
        }
        if has_explicit_bgp && let Some(rid) = rid_val {
            bgp.router_id = Some(rid);
            rid_used = true;
        }
        if let Some((cid, nid)) = state.confederation_id.take() {
            bgp.confederation_id = Some(cid);
            consumed.mark(nid);
        }
        for (asn, nid) in std::mem::take(&mut state.confederation_peers) {
            push_unique(&mut bgp.confederation_peers, asn);
            consumed.mark(nid);
        }
        bgp.dynamic_peer_ranges = std::mem::take(&mut state.bgp_dynamic_ranges);
        bgp.multipath_relax = state.bgp_multipath_relax;
        merge_bgp_groups(bgp_groups, global_loops, &mut bgp);
        model.routing.bgp_processes.push(bgp);
    }

    for (vrf_name, groups) in std::mem::take(&mut state.vrf_bgp_groups) {
        if groups.is_empty() {
            continue;
        }
        let vrf_asn = state
            .vrf_autonomous_system
            .get(&vrf_name)
            .copied()
            .unwrap_or(global_local_as);
        let mut vbgp = BgpProcess::new(vrf_asn);
        vbgp.vrf.clone_from(&vrf_name);
        vbgp.deterministic_med = true;
        vbgp.export_active_rib_routes = true;
        vbgp.router_id = state.vrf_router_id.get(&vrf_name).copied().or(rid_val);
        vbgp.multipath_relax = state.bgp_multipath_relax;
        merge_bgp_groups(groups, global_loops, &mut vbgp);
        model.routing.bgp_processes.push(vbgp);
    }

    if rid_used && let Some((_, nid)) = state.router_id {
        consumed.mark(nid);
    }
}

fn merge_bgp_groups(
    groups: BTreeMap<String, JunosBgpGroup>,
    global_loops: Option<u8>,
    bgp: &mut BgpProcess,
) {
    for (group_name, mut group) in groups {
        if group.loops.is_none() {
            group.loops = global_loops;
        }
        let inet6 = group.family_inet6_unicast;
        for (peer_ip, mut nbr) in std::mem::take(&mut group.neighbors) {
            apply_junos_group_defaults(&mut nbr, &group, &group_name);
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
}

fn apply_junos_group_defaults(nbr: &mut BgpNeighbor, group: &JunosBgpGroup, group_name: &str) {
    let inherit_pol = |single: &mut Option<String>, chain: &mut Vec<String>, src: &[String]| {
        if single.is_none() && chain.is_empty() {
            if src.len() == 1 {
                *single = Some(src[0].clone());
            } else if src.len() > 1 {
                *chain = src.to_vec();
            }
        }
    };
    nbr.remote_as = nbr.remote_as.or(group.peer_as);
    nbr.local_address = nbr.local_address.or(group.local_address);
    nbr.ebgp_multihop = nbr.ebgp_multihop.or(group.ebgp_multihop);
    inherit_pol(
        &mut nbr.import_policy,
        &mut nbr.import_policy_chain,
        &group.import_policies,
    );
    inherit_pol(
        &mut nbr.export_policy,
        &mut nbr.export_policy_chain,
        &group.export_policies,
    );
    if nbr.password.is_none() {
        nbr.password.clone_from(&group.password);
    }
    nbr.route_reflector_client |= group.route_reflector_client;
    nbr.local_as = nbr.local_as.or(group.local_as);
    nbr.allowas_in = nbr
        .allowas_in
        .or_else(|| group.loops.map(|l| l.saturating_sub(1)));
    nbr.extended_nexthop |= group.extended_nexthop;
    nbr.remove_private_as |= group.remove_private_as;
    nbr.advertise_peer_as |= group.advertise_peer_as;
    nbr.suppress_peer_as_on_export = !nbr.advertise_peer_as;
    nbr.add_path_send |= group.add_path_send;
    nbr.add_path_receive |= group.add_path_receive;
    nbr.peer_group.get_or_insert_with(|| group_name.to_string());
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
    emit_opt(tree, "set routing-options router-id", router_id)?;
    if let Some(bgp) = model
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == DEFAULT_VRF && p.local_as != 0)
    {
        emit_fmt!(
            tree,
            "set routing-options autonomous-system {}",
            bgp.local_as
        )?;
        emit_opt(
            tree,
            "set routing-options confederation",
            bgp.confederation_id,
        )?;
        for &asn in &bgp.confederation_peers {
            emit_fmt!(tree, "set routing-options confederation members {asn}")?;
        }
    }
    emit_opt(
        tree,
        "set routing-options resolution rib inet.0 import",
        model
            .routing
            .bgp_processes
            .iter()
            .find(|p| p.vrf == DEFAULT_VRF)
            .and_then(|p| p.resolution_import_policy.as_deref()),
    )?;
    for bgp in model
        .routing
        .bgp_processes
        .iter()
        .filter(|p| p.vrf == DEFAULT_VRF)
    {
        emit_junos_bgp_aggregates(tree, "set routing-options", &bgp.aggregates)?;
    }
    emit_junos_rib_groups_local(tree, vendor_ext)?;
    crate::aaa_snmp_codecs::emit_junos_aaa_snmp(tree, model)
}

fn emit_junos_bgp_aggregates(
    tree: &mut Tree,
    ro_prefix: &str,
    aggregates: &[BgpAggregate],
) -> Result<(), RenderError> {
    for agg in aggregates {
        let base = format!("{ro_prefix} aggregate route {}", agg.prefix);
        emit_flag(tree, agg.summary_only, &format!("{base} discard"))?;
        if let Some(aggr) = agg.aggregator {
            emit_fmt!(
                tree,
                "{base} as-path aggregator {} {}",
                aggr.asn,
                aggr.router_id
            )?;
        }
        emit_opt(
            tree,
            &format!("{base} policy"),
            agg.attribute_policy.as_deref(),
        )?;
        emit_flag(
            tree,
            !agg.summary_only && agg.aggregator.is_none() && agg.attribute_policy.is_none(),
            &base,
        )?;
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity)]
fn emit_policy_options(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pl in model.policy.prefix_lists.values() {
        if pl.name.starts_with("__junos_rf_") {
            continue;
        }
        for entry in &pl.entries {
            emit_fmt!(
                tree,
                "set policy-options prefix-list {} {}",
                pl.name,
                entry.prefix
            )?;
        }
    }
    for cl in model.policy.community_lists.values() {
        if cl.expanded {
            continue;
        }
        for entry in &cl.entries {
            for comm in &entry.communities {
                emit_fmt!(
                    tree,
                    "set policy-options community {} members {comm}",
                    cl.name
                )?;
            }
        }
    }
    for ap in model.policy.as_path_lists.values() {
        for entry in &ap.entries {
            let quoted = format_junos_token(&entry.regex);
            emit_fmt!(tree, "set policy-options as-path {} {quoted}", ap.name)?;
        }
    }
    for cond in model.policy.route_conditions.values() {
        emit_fmt!(
            tree,
            "set policy-options condition {} if-route-exists address {}",
            cond.name,
            cond.prefix
        )?;
        if cond.vrf != DEFAULT_VRF {
            let tbl = if is_junos_non_default_rib_name(&cond.vrf) {
                cond.vrf.clone()
            } else if cond.prefix.is_ipv6() {
                format!("{}.inet6.0", cond.vrf)
            } else {
                format!("{}.inet.0", cond.vrf)
            };
            emit_fmt!(
                tree,
                "set policy-options condition {} if-route-exists table {tbl}",
                cond.name
            )?;
        }
    }
    for pol in model.policy.route_policies.values() {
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
    }
    Ok(())
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn emit_policy_statement_term(
    tree: &mut Tree,
    base: &str,
    stmt: &RoutePolicyStatement,
) -> Result<(), RenderError> {
    let emit_metric_op = |t: &mut Tree, kw: &str, op: MetricOp| match op {
        MetricOp::Set(n) => emit_fmt!(t, "{base} then {kw} {n}"),
        MetricOp::Add(n) => emit_fmt!(t, "{base} then {kw} add {n}"),
        MetricOp::Subtract(n) => emit_fmt!(t, "{base} then {kw} subtract {n}"),
    };
    for pl in stmt
        .match_prefix_lists
        .iter()
        .filter(|pl| !pl.starts_with("__junos_rf_"))
    {
        emit_fmt!(tree, "{base} from prefix-list {pl}")?;
    }
    for (kw, vals) in [
        ("community", &stmt.match_communities),
        ("as-path", &stmt.match_as_path_lists),
        ("condition", &stmt.match_conditions),
        ("instance", &stmt.match_instances),
        ("protocol", &stmt.match_protocols),
    ] {
        for v in vals {
            emit_fmt!(tree, "{base} from {kw} {v}")?;
        }
    }
    emit_opt(tree, &format!("{base} from color"), stmt.match_color)?;
    emit_opt(tree, &format!("{base} from color2"), stmt.match_color2)?;
    if let Some(op) = stmt.set_local_preference_op {
        emit_metric_op(tree, "local-preference", op)?;
    } else {
        emit_opt(
            tree,
            &format!("{base} then local-preference"),
            stmt.set_local_preference,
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
        emit_line(tree, &expr)?;
    } else if let Some(op) = stmt.set_metric_op {
        emit_metric_op(tree, "metric", op)?;
    } else {
        emit_opt(tree, &format!("{base} then metric"), stmt.set_metric)?;
    }
    if stmt.set_next_hop_self {
        emit_fmt!(tree, "{base} then next-hop self")?;
    } else {
        emit_opt(tree, &format!("{base} then next-hop"), stmt.set_next_hop)?;
    }
    if !stmt.set_as_path_prepend.is_empty() {
        let asns = stmt
            .set_as_path_prepend
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        emit_fmt!(tree, "{base} then as-path-prepend \"{asns}\"")?;
    }
    emit_flag(
        tree,
        stmt.clear_communities && stmt.set_communities.is_empty(),
        &format!("{base} then community delete *"),
    )?;
    for (idx, comm) in stmt.set_communities.iter().enumerate() {
        let verb = if idx == 0 { "set" } else { "add" };
        emit_fmt!(tree, "{base} then community {verb} {comm}")?;
    }
    for (verb, list) in [
        ("delete", &stmt.delete_communities),
        ("add", &stmt.add_communities),
    ] {
        for comm in list {
            emit_fmt!(tree, "{base} then community {verb} {comm}")?;
        }
    }
    emit_opt(
        tree,
        &format!("{base} then origin"),
        stmt.set_origin.map(|o| match o {
            BgpOrigin::Igp => "igp",
            BgpOrigin::Egp => "egp",
            BgpOrigin::Incomplete => "incomplete",
        }),
    )?;
    for (kw, val) in [
        ("tag", stmt.set_tag),
        ("color", stmt.set_color),
        ("color2", stmt.set_color2),
    ] {
        emit_opt(tree, &format!("{base} then {kw}"), val)?;
    }
    emit_opt(
        tree,
        &format!("{base} then default-action"),
        stmt.set_default_action.map(|a| match a {
            RoutePolicyAction::Permit => "accept",
            RoutePolicyAction::Deny => "reject",
        }),
    )?;
    for callee in stmt.match_policies.iter().chain(stmt.call_policy.iter()) {
        let rendered = callee
            .strip_prefix('!')
            .map_or_else(|| callee.clone(), |i| format!("( ! {} )", i.trim()));
        emit_fmt!(tree, "{base} from policy {rendered}")?;
    }
    if stmt.continue_seq == Some(u32::MAX) {
        emit_fmt!(tree, "{base} then next policy")?;
    } else if stmt.continue_seq.is_some() {
        emit_fmt!(tree, "{base} then next term")?;
    } else if !stmt.fallthrough {
        let act = if stmt.action == RoutePolicyAction::Permit {
            "accept"
        } else {
            "reject"
        };
        emit_fmt!(tree, "{base} then {act}")?;
    }
    Ok(())
}

fn emit_protocols_ospf(
    tree: &mut Tree,
    procs: &[OspfProcess],
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for proc in procs.iter().filter(|p| p.vrf == DEFAULT_VRF) {
        for (iface, &area) in &proc.interface_areas {
            let area_str = format_ospf_area_dotted(area);
            let base = format!("set protocols ospf area {area_str} interface {iface}");
            let is_passive = proc.passive_interfaces.contains(iface);
            let cost = proc.interface_costs.get(iface).copied();
            emit_flag(tree, !is_passive && cost.is_none(), &base)?;
            emit_flag(tree, is_passive, &format!("{base} passive"))?;
            emit_opt(tree, &format!("{base} metric"), cost)?;
        }
        for area in proc.areas.values() {
            let area_str = format_ospf_area_dotted(area.id);
            emit_flag(
                tree,
                area.stub,
                &format!("set protocols ospf area {area_str} stub"),
            )?;
            emit_flag(
                tree,
                area.nssa,
                &format!("set protocols ospf area {area_str} nssa"),
            )?;
        }
        crate::ospf_vrf_codecs::emit_junos_ospf_advanced(tree, proc, model)?;
        if let Some(adv) = proc.advanced.as_deref() {
            emit_opt(tree, "set protocols ospf preference", adv.admin_distance)?;
            emit_opt(
                tree,
                "set protocols ospf external-preference",
                adv.external_admin_distance,
            )?;
            for range in &adv.area_ranges {
                if let Some(m) = range.cost {
                    let dotted = format_ospf_area_dotted(range.area_id);
                    emit_fmt!(
                        tree,
                        "set protocols ospf area {dotted} area-range {} override-metric {m}",
                        range.prefix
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
                emit_fmt!(tree, "set protocols bgp group {group_name} type {gtype}")?;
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
        emit_fmt!(tree, "{base} description {}", format_junos_token(desc))?;
    }
    emit_opt(tree, &format!("{base} peer-as"), nbr.remote_as)?;
    emit_opt(tree, &format!("{base} local-address"), nbr.local_address)?;
    emit_opt(tree, &format!("{base} multihop ttl"), nbr.ebgp_multihop)?;
    for (dir, single, chain) in [
        ("import", &nbr.import_policy, &nbr.import_policy_chain),
        ("export", &nbr.export_policy, &nbr.export_policy_chain),
    ] {
        for pol in single.iter().chain(chain) {
            emit_fmt!(tree, "{base} {dir} {pol}")?;
        }
    }
    emit_opt(tree, &format!("{base} local-as"), nbr.local_as)?;
    emit_opt(
        tree,
        &format!("{base} loops"),
        nbr.allowas_in.map(|a| a.saturating_add(1)),
    )?;
    for (flag, kw) in [
        (nbr.extended_nexthop, "family inet unicast extended-nexthop"),
        (nbr.remove_private_as, "remove-private"),
        (nbr.advertise_peer_as, "advertise-peer-as"),
    ] {
        if flag {
            emit_fmt!(tree, "{base} {kw}")?;
        }
    }
    if let Some(pw) = &nbr.password {
        emit_fmt!(
            tree,
            "{base} authentication-key {}",
            format_junos_token(pw.reveal())
        )?;
    }
    emit_flag(tree, !nbr.enabled, &format!("{base} shutdown"))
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

fn set_isis_level_opt<T: Copy + std::str::FromStr>(
    l1: &mut Option<T>,
    l2: &mut Option<T>,
    lvl: Option<&str>,
    raw: &str,
) -> bool {
    raw.parse::<T>().is_ok_and(|v| {
        if lvl != Some("2") {
            *l1 = Some(v);
        }
        if lvl != Some("1") {
            *l2 = Some(v);
        }
        true
    })
}

fn lower_isis_iface_tokens(tokens: &[&str], entry: &mut JunosIsisIfaceBuilder) -> bool {
    let (lvl, rest) = match tokens {
        ["level", l @ ("1" | "2"), tail @ ..] => (Some(*l), tail),
        other => (None, other),
    };
    match (lvl, rest) {
        (None, ["passive"]) => {
            entry.passive = true;
            true
        }
        (None, ["point-to-point"]) => {
            entry.network_type = Some(IsisNetworkType::PointToPoint);
            true
        }
        (Some("1"), ["disable"]) => {
            entry.level1_disabled = true;
            true
        }
        (Some("2"), ["disable"]) => {
            entry.level2_disabled = true;
            true
        }
        (Some("1"), ["metric", s]) => parse_into(&mut entry.metric_l1, s),
        (Some("2"), ["metric", s]) => parse_into(&mut entry.metric_l2, s),
        (_, ["hello-authentication-key", key]) => {
            entry.authentication_key = Some(SecretValue::new(*key));
            true
        }
        (_, ["hold-time", s]) => {
            set_isis_level_opt(&mut entry.hold_time_l1, &mut entry.hold_time_l2, lvl, s)
        }
        (_, ["hello-interval", s]) => set_isis_level_opt(
            &mut entry.hello_interval_l1,
            &mut entry.hello_interval_l2,
            lvl,
            s,
        ),
        (_, ["priority", s]) => {
            set_isis_level_opt(&mut entry.priority_l1, &mut entry.priority_l2, lvl, s)
        }
        (_, ["bfd-liveness-detection", bfd_tail @ ..]) => {
            lower_isis_iface_bfd_tokens(bfd_tail, entry)
        }
        _ => false,
    }
}

fn lower_isis_iface_bfd_tokens(bfd_tail: &[&str], entry: &mut JunosIsisIfaceBuilder) -> bool {
    let apply_ms = |e: &mut JunosIsisIfaceBuilder, ms_s: &str, set_tx: bool, set_rx: bool| {
        ms_s.parse::<u32>().is_ok_and(|ms| {
            e.bfd_enabled = true;
            if set_tx {
                e.bfd_min_tx_ms = Some(ms);
            }
            if set_rx {
                e.bfd_min_rx_ms = Some(ms);
            }
            e.bfd_multiplier
                .get_or_insert(JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER);
            true
        })
    };
    match bfd_tail {
        ["minimum-interval", ms_s] => apply_ms(entry, ms_s, true, true),
        ["minimum-receive-interval", ms_s] => apply_ms(entry, ms_s, false, true),
        ["transmit-interval", "minimum-interval", ms_s] => apply_ms(entry, ms_s, true, false),
        ["multiplier", mult_s] => mult_s.parse::<u8>().is_ok_and(|m| {
            entry.bfd_enabled = true;
            entry.bfd_multiplier = Some(m);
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

fn emit_protocols_isis(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for proc in &model.routing.isis_processes {
        emit_opt(
            tree,
            "set interfaces lo0 unit 0 family iso address",
            proc.net_address.as_ref(),
        )?;
        match proc.level {
            IsisLevel::Level1 => emit_line(tree, "set protocols isis level 2 disable")?,
            IsisLevel::Level2 => emit_line(tree, "set protocols isis level 1 disable")?,
            IsisLevel::Level1_2 => {}
        }
    }

    for iface in model.interfaces.values() {
        let Some(cfg) = iface.isis() else { continue };
        if let Some((phys, unit)) = iface.name.split_once('.')
            && iface.name != "lo0.0"
        {
            emit_fmt!(tree, "set interfaces {phys} unit {unit} family iso")?;
        }
        let base = format!("set protocols isis interface {}", iface.name);
        let mut emitted = false;
        let mut emit_if = |t: &mut Tree, cond: bool, suffix: &str| -> Result<(), RenderError> {
            if cond {
                emit_fmt!(t, "{base} {suffix}")?;
                emitted = true;
            }
            Ok(())
        };
        emit_if(tree, cfg.passive, "passive")?;
        emit_if(
            tree,
            cfg.network_type == Some(IsisNetworkType::PointToPoint),
            "point-to-point",
        )?;
        emit_if(
            tree,
            cfg.level == Some(IsisLevel::Level1),
            "level 2 disable",
        )?;
        emit_if(
            tree,
            cfg.level == Some(IsisLevel::Level2),
            "level 1 disable",
        )?;
        for (lvl, kw, val) in [
            (1, "metric", cfg.metric_l1),
            (2, "metric", cfg.metric_l2),
            (1, "hello-interval", cfg.hello_interval_l1_secs),
            (2, "hello-interval", cfg.hello_interval_l2_secs),
            (1, "hold-time", cfg.hold_time_l1_secs),
            (2, "hold-time", cfg.hold_time_l2_secs),
            (1, "priority", cfg.priority_l1.map(u32::from)),
            (2, "priority", cfg.priority_l2.map(u32::from)),
        ] {
            if let Some(v) = val {
                emit_fmt!(tree, "{base} level {lvl} {kw} {v}")?;
                emitted = true;
            }
        }
        if let Some(key) = &cfg.authentication_key {
            emit_fmt!(
                tree,
                "{base} hello-authentication-key {}",
                format_junos_token(key.reveal())
            )?;
            emitted = true;
        }
        emitted |= emit_junos_isis_iface_bfd(tree, &base, cfg)?;
        emit_flag(tree, !emitted, &base)?;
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
            emit_fmt!(
                tree,
                "{base} bfd-liveness-detection minimum-interval {}",
                t.desired_min_tx_ms
            )?;
        } else {
            emit_fmt!(
                tree,
                "{base} bfd-liveness-detection minimum-receive-interval {}",
                t.required_min_rx_ms
            )?;
            emit_fmt!(
                tree,
                "{base} bfd-liveness-detection transmit-interval minimum-interval {}",
                t.desired_min_tx_ms
            )?;
        }
        if t.detect_multiplier != JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER {
            emit_fmt!(
                tree,
                "{base} bfd-liveness-detection multiplier {}",
                t.detect_multiplier
            )?;
        }
    } else {
        emit_fmt!(tree, "{base} bfd-liveness-detection minimum-interval 50")?;
    }
    Ok(true)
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
    ctx: &mut JunosLowerCtx<'_>,
) -> bool {
    let range = ctx
        .state
        .interface_ranges
        .entry(range_name.to_string())
        .or_default();
    match rest {
        ["member", iface] => {
            if iface.contains('*') || iface.contains('?') || iface.contains('[') {
                let expanded = expand_junos_char_class_pattern(iface);
                if expanded.is_empty() {
                    push_unique(&mut range.member_patterns, (*iface).to_string());
                } else {
                    for concrete in expanded {
                        push_unique(&mut range.members, concrete);
                    }
                }
            } else {
                push_unique(&mut range.members, (*iface).to_string());
            }
            range.node_ids.push(ctx.node_id);
        }
        ["disable"] => {
            range.phys_disabled = true;
            range.node_ids.push(ctx.node_id);
        }
        ["mtu", mtu_str] => {
            if parse_into(&mut range.phys_mtu, mtu_str) {
                range.node_ids.push(ctx.node_id);
            }
        }
        ["description", desc_parts @ ..] if !desc_parts.is_empty() => {
            range.phys_description = Some(clean_junos_description(desc_parts));
            range.node_ids.push(ctx.node_id);
        }
        ["member-range", start_iface, "to", end_iface] => {
            for expanded in expand_junos_member_range(start_iface, end_iface) {
                push_unique(&mut range.members, expanded);
            }
            range.node_ids.push(ctx.node_id);
        }
        ["native-vlan-id", vid_or_name] => {
            range.phys_native_vlan = Some((
                (*vid_or_name).to_string(),
                ctx.node_id,
                ctx.line.to_string(),
            ));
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
                    unit.switchport_mode.get_or_insert(SwitchportMode::Access);
                    unit.node_ids.push(ctx.node_id);
                }
                ["interface-mode" | "port-mode", m @ ("access" | "trunk")] => {
                    unit.switchport_mode = Some(if *m == "access" {
                        SwitchportMode::Access
                    } else {
                        SwitchportMode::Trunk
                    });
                    unit.node_ids.push(ctx.node_id);
                }
                ["native-vlan-id", vid_or_name] => {
                    unit.native_vlan = Some((
                        (*vid_or_name).to_string(),
                        ctx.node_id,
                        ctx.line.to_string(),
                    ));
                }
                ["vlan", "members", members @ ..] if !members.is_empty() => {
                    for cleaned in iter_bracketed(members) {
                        unit.vlan_members.push((
                            cleaned.to_string(),
                            ctx.node_id,
                            ctx.line.to_string(),
                        ));
                    }
                }
                _ => {}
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
                        ctx.line.to_string(),
                    ));
                    unit.node_ids.push(ctx.node_id);
                }
                [list_dir @ ("input-list" | "output-list"), list_tokens @ ..]
                    if !list_tokens.is_empty() =>
                {
                    let dir = if *list_dir == "input-list" {
                        "input"
                    } else {
                        "output"
                    };
                    for cleaned in iter_bracketed(list_tokens) {
                        unit.filters.push((
                            (*family).to_string(),
                            dir.to_string(),
                            cleaned.to_string(),
                            ctx.line.to_string(),
                        ));
                    }
                    unit.node_ids.push(ctx.node_id);
                }
                _ => {}
            }
        }
        _ => {}
    }
    false
}

#[allow(clippy::cognitive_complexity)]
fn expand_interface_ranges(
    state: &mut JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    let ranges = std::mem::take(&mut state.interface_ranges);
    let pending_iface_vlans = &mut state.pending_iface_vlans;
    let pending_native_vlans = &mut state.pending_native_vlans;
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
        let base = format!("set routing-options rib-groups {}", rg.name);
        if let Some(src) = &rg.source_vrf {
            let exp_rib = vrf_to_junos_rib_name_preserving_non_default(src);
            emit_fmt!(tree, "{base} export-rib {exp_rib}")?;
            emit_fmt!(tree, "{base} import-rib {exp_rib}")?;
        }
        for target in &rg.target_vrfs {
            emit_fmt!(
                tree,
                "{base} import-rib {}",
                vrf_to_junos_rib_name_preserving_non_default(target)
            )?;
        }
        emit_opt(
            tree,
            &format!("{base} import-policy"),
            rg.import_policy.as_deref(),
        )?;
    }
    Ok(())
}

fn ensure_junos_rib_group<'a>(
    vendor_ext: &'a mut Option<Box<VendorExtension>>,
    name: &str,
) -> &'a mut hier_config_ir::vrf_leak::RibGroup {
    ensure_vendor_ext(vendor_ext)
        .data_mut()
        .rib_groups
        .entry(name.to_string())
        .or_insert_with(|| hier_config_ir::vrf_leak::RibGroup {
            name: name.to_string(),
            ..hier_config_ir::vrf_leak::RibGroup::default()
        })
}

fn lower_junos_rib_groups_defensive(rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    match rest {
        ["rib-groups", name]
        | [
            "rib-groups",
            name,
            "export-rib" | "import-rib" | "import-policy",
        ] => {
            ensure_junos_rib_group(ctx.vendor_ext, name);
            true
        }
        ["rib-groups", name, "export-rib", rib] => {
            let norm = normalize_junos_master_rib(rib);
            if is_junos_non_default_rib_name(norm) {
                ensure_vrf(ctx.model, norm);
            }
            let normalized = ["rib-groups", *name, "export-rib", norm];
            crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(
                &normalized,
                ctx.line,
                ctx.model,
                ctx.vendor_ext,
            )
        }
        ["rib-groups", name, "import-rib", ribs @ ..] if !ribs.is_empty() => {
            let mut normalized: Vec<&str> = Vec::with_capacity(ribs.len() + 3);
            normalized.extend(["rib-groups", *name, "import-rib"]);
            for cleaned in iter_bracketed(ribs) {
                let norm = normalize_junos_master_rib(cleaned);
                if is_junos_non_default_rib_name(norm) {
                    ensure_vrf(ctx.model, norm);
                }
                normalized.push(norm);
            }
            if normalized.len() == 3 {
                ensure_junos_rib_group(ctx.vendor_ext, name);
                true
            } else {
                crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(
                    &normalized,
                    ctx.line,
                    ctx.model,
                    ctx.vendor_ext,
                )
            }
        }
        ["rib-groups", name, "import-policy", pols @ ..] if !pols.is_empty() => {
            let rg = ensure_junos_rib_group(ctx.vendor_ext, name);
            let mut recorded_any = false;
            for pol in iter_bracketed(pols) {
                rg.import_policy.get_or_insert_with(|| pol.to_string());
                push_ref!(
                    ctx.model,
                    RoutePolicy,
                    pol,
                    ctx.line,
                    "routing-options rib-groups {name} import-policy"
                );
                recorded_any = true;
            }
            recorded_any
        }
        ["interface-routes", "rib-group", ..] => true,
        _ => crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(
            rest,
            ctx.line,
            ctx.model,
            ctx.vendor_ext,
        ),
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

fn record_srx_excl(
    state: &mut JunosLowerState,
    src_zone: &str,
    dst_zone: &str,
    policy_name: &str,
    is_src: bool,
) {
    let excl = state
        .srx_address_exclusions
        .entry((
            src_zone.to_string(),
            dst_zone.to_string(),
            policy_name.to_string(),
        ))
        .or_default();
    if is_src {
        excl.0 = true;
    } else {
        excl.1 = true;
    }
}

#[allow(clippy::too_many_lines)]
fn lower_junos_security_extended(rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    let (model, state) = (&mut *ctx.model, &mut *ctx.state);
    match rest {
        ["address-book", "global", "address", addr_name, prefix_str] => {
            parse_junos_srx_prefix_token(prefix_str).is_some_and(|pfx| {
                state
                    .global_address_book
                    .insert((*addr_name).to_string(), pfx);
                true
            })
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
                [
                    "match",
                    kw @ ("source-address-excluded" | "destination-address-excluded"),
                ] => {
                    let is_src = *kw == "source-address-excluded";
                    if is_src {
                        entry.negate_src_addresses = true;
                    } else {
                        entry.negate_dst_addresses = true;
                    }
                    record_srx_excl(state, "any", "any", policy_name, is_src);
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
            [
                "match",
                kw @ ("source-address-excluded" | "destination-address-excluded"),
            ] => {
                record_srx_excl(
                    state,
                    src_zone,
                    dst_zone,
                    policy_name,
                    *kw == "source-address-excluded",
                );
                true
            }
            ["then", act @ ("permit" | "deny" | "reject"), _modifier, ..] => {
                let base = [
                    "policies",
                    "from-zone",
                    *src_zone,
                    "to-zone",
                    *dst_zone,
                    "policy",
                    *policy_name,
                    "then",
                    if *act == "permit" { "permit" } else { "deny" },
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

fn finalize_junos_global_policies(state: &JunosLowerState, model: &mut NeutralConfig) {
    let resolve_addrs = |addrs: &[String]| -> Vec<IpPrefix> {
        addrs
            .iter()
            .filter(|a| !a.eq_ignore_ascii_case("any"))
            .filter_map(|addr| {
                state
                    .global_address_book
                    .get(addr)
                    .copied()
                    .or_else(|| parse_junos_srx_prefix_token(addr))
            })
            .collect()
    };
    for policy_name in &state.global_policy_order {
        let Some(builder) = state.global_policies.get(policy_name) else {
            continue;
        };
        let mut rule = ZonePolicyRule::new(policy_name, builder.action.unwrap_or(AclAction::Deny))
            .with_stateful(true)
            .with_log(builder.log);
        rule.src_zones.extend(builder.src_zones.iter().cloned());
        rule.dst_zones.extend(builder.dst_zones.iter().cloned());
        rule.src_prefixes = resolve_addrs(&builder.src_addrs);
        rule.dst_prefixes = resolve_addrs(&builder.dst_addrs);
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
                    emit_fmt!(tree, "{prefix} match source-address-excluded")?;
                }
                if rule.negate_dst_addresses {
                    emit_fmt!(tree, "{prefix} match destination-address-excluded")?;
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
    let (base_len, max_bits) = (prefix.prefix_len(), if prefix.is_ipv6() { 128 } else { 32 });
    let (min_prefix_len, max_prefix_len, is_exact, action_tail) = match rf_rest {
        [m @ ("exact" | "orlonger" | "longer"), tail @ ..] => {
            let e = build_rf_from_prefix_list_entry(prefix, m, None)?;
            (e.min_prefix_len, e.max_prefix_len, e.is_exact, tail)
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
        min_prefix_len,
        max_prefix_len,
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
    let max_bits = if prefix.is_ipv6() { 128 } else { 32 };
    let (min_prefix_len, max_prefix_len, is_exact) = match match_type {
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
        min_prefix_len,
        max_prefix_len,
        inline_action,
        is_exact,
    })
}

/// Applies Junos `apply-groups` inheritance in exact precedence order:
/// explicit global config > first group in `apply-groups` > subsequent groups (#3437, #6411).
fn apply_junos_groups(state: &JunosLowerState, model: &mut NeutralConfig) {
    let all_ifaces: Vec<String> = model.interfaces.keys().cloned().collect();
    for group_name in &state.global_apply_groups {
        if let Some(stmts) = state.groups.get(group_name) {
            apply_group_statements(stmts, &all_ifaces, true, model);
        }
    }
    for (target_iface, group_names) in &state.iface_apply_groups {
        let targets: Vec<String> = model
            .interfaces
            .keys()
            .filter(|name| {
                name.as_str() == target_iface
                    || name
                        .strip_prefix(target_iface.as_str())
                        .is_some_and(|rest| rest.starts_with('.'))
            })
            .cloned()
            .collect();
        for group_name in group_names {
            if let Some(stmts) = state.groups.get(group_name) {
                apply_group_statements(stmts, &targets, false, model);
            }
        }
    }
}

fn apply_group_statements(
    stmts: &[Vec<String>],
    target_names: &[String],
    allow_global: bool,
    model: &mut NeutralConfig,
) {
    for stmt in stmts {
        let refs: Vec<&str> = stmt.iter().map(String::as_str).collect();
        match refs.as_slice() {
            ["system", "host-name", host] if allow_global => {
                model
                    .system
                    .hostname
                    .get_or_insert_with(|| (*host).to_string());
            }
            ["interfaces", if_pat, "mtu", mtu_s] => {
                if let Ok(mtu) = mtu_s.parse::<u32>() {
                    for name in target_names {
                        let phys = name.split_once('.').map_or(name.as_str(), |(p, _)| p);
                        let phys_has_mtu = phys != name.as_str()
                            && model.interfaces.get(phys).and_then(|p| p.mtu).is_some();
                        if !phys_has_mtu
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
                for name in target_names {
                    let phys = name.split_once('.').map_or(name.as_str(), |(p, _)| p);
                    if junos_wildcard_matches(if_pat, phys)
                        && let Some(iface) = model.interfaces.get_mut(name)
                    {
                        iface.enabled = false;
                    }
                }
            }
            ["interfaces", if_pat, "unit", unit_pat, unit_rest @ ..] => {
                for name in target_names {
                    if let Some((phys, unit)) = name.split_once('.')
                        && junos_wildcard_matches(if_pat, phys)
                        && junos_wildcard_matches(unit_pat, unit)
                        && let Some(iface) = model.interfaces.get_mut(name)
                    {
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
                }
            }
            _ => {}
        }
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
            if set_path.len() >= pat_tokens.len()
                && pat_tokens
                    .iter()
                    .zip(set_path)
                    .all(|(p, s)| junos_wildcard_matches(p, s))
                && let Some(pfx) = parse_junos_srx_prefix_token(&set_path[pat_tokens.len() - 1])
            {
                discovered.insert(pfx);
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
    fn ensure_stp(iface: &mut NeutralInterface) -> &mut StpInterfaceConfig {
        iface
            .protocols_mut()
            .stp
            .get_or_insert_with(StpInterfaceConfig::default)
    }
    if attrs.is_empty() {
        return;
    }
    for iface in model.interfaces.values_mut() {
        for attr in attrs {
            let refs: Vec<&str> = attr.iter().map(String::as_str).collect();
            match refs.as_slice() {
                ["edge"] => ensure_stp(iface).portfast = true,
                ["no-root-port"] => ensure_stp(iface).root_guard = true,
                ["cost", s] => {
                    if let Ok(v) = s.parse() {
                        ensure_stp(iface).cost = Some(v);
                    }
                }
                ["priority", s] => {
                    if let Ok(v) = s.parse() {
                        ensure_stp(iface).port_priority = Some(v);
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
        state
            .evpn_vni_rts
            .entry(vni)
            .or_default()
            .insert(rt.strip_prefix("target:").unwrap_or(rt).to_string());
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
    if let ["area", area_s, "interface", iface_name, ..] = realm_rest
        && parse_ospf_area(area_s).is_some()
    {
        ensure_interface(model, iface_name);
    }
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
        ["router-id", s] => parse_into(&mut proc.router_id, s),
        ["area", area_s, tail @ ..] => {
            let Some(area_id) = parse_ospf_area(area_s) else {
                return false;
            };
            match tail {
                ["stub"] => {
                    ensure_ospf_area(&mut proc.areas, area_id).stub = true;
                    true
                }
                ["nssa"] => {
                    ensure_ospf_area(&mut proc.areas, area_id).nssa = true;
                    true
                }
                ["interface", iface_name, itail @ ..] => {
                    ensure_ospf_area(&mut proc.areas, area_id);
                    let cfg = proc
                        .interfaces
                        .entry((*iface_name).to_string())
                        .or_insert_with(|| Ospfv3InterfaceConfig::new(&proc_id, area_id));
                    cfg.area = area_id;
                    match itail {
                        [] => true,
                        ["passive"] => {
                            cfg.passive = true;
                            proc.passive_interfaces.insert((*iface_name).to_string());
                            true
                        }
                        ["metric", s] => parse_into(&mut cfg.cost, s),
                        _ => false,
                    }
                }
                _ => false,
            }
        }
        _ => false,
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
        push_ref!(
            model,
            Vlan,
            vid.to_string(),
            line_text,
            "interface {logical_name} vlan_rewrite"
        );
    }
    // Keep exact `vlan-rewrite translate` line in residual so strict render preserves it (#6576).
    false
}

fn apply_junos_app_proto_ports(
    protocol: &mut IpProtocol,
    src_ports: &mut Vec<PortRange>,
    dst_ports: &mut Vec<PortRange>,
    tokens: &[&str],
) {
    match tokens {
        ["protocol", proto_s] => {
            if let Ok(proto) = proto_s.parse::<IpProtocol>() {
                *protocol = proto;
            }
        }
        ["destination-port", port_s] => {
            if let Some(r) = parse_junos_port_range(port_s) {
                dst_ports.push(r);
            }
        }
        ["source-port", port_s] => {
            if let Some(r) = parse_junos_port_range(port_s) {
                src_ports.push(r);
            }
        }
        _ => {}
    }
}

fn lower_junos_applications_tokens(rest: &[&str], ctx: &mut JunosLowerCtx<'_>) -> bool {
    match rest {
        ["application", app_name, app_rest @ ..] => {
            ctx.model.defined_structures_mut().insert(StructureId::new(
                StructureKind::ServiceObjectGroup,
                *app_name,
            ));
            let app = ctx
                .state
                .applications
                .entry((*app_name).to_string())
                .or_default();
            match app_rest {
                ["icmp-type", s] => {
                    parse_into(&mut app.icmp_type, s);
                }
                ["icmp-code", s] => {
                    parse_into(&mut app.icmp_code, s);
                }
                ["term", term_name, term_rest @ ..] => {
                    let entry = app.terms.entry((*term_name).to_string()).or_default();
                    apply_junos_app_proto_ports(
                        &mut entry.protocol,
                        &mut entry.src_ports,
                        &mut entry.dst_ports,
                        term_rest,
                    );
                }
                _ => apply_junos_app_proto_ports(
                    &mut app.protocol,
                    &mut app.src_ports,
                    &mut app.dst_ports,
                    app_rest,
                ),
            }
            false
        }
        [
            "application-set",
            set_name,
            "application" | "application-set",
            member,
        ] => {
            ctx.model.defined_structures_mut().insert(StructureId::new(
                StructureKind::ServiceObjectGroup,
                *set_name,
            ));
            push_ref!(
                ctx.model,
                ServiceObjectGroup,
                *member,
                ctx.line,
                "applications application-set {set_name}"
            );
            ctx.state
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
            push_unique(&mut group.members, member.clone());
        }
    }
}
