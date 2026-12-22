//! Bidirectional vendor-neutral codec for set-style Juniper Junos (`Platform::JuniperJunos`).

use crate::canonicalize::canonicalize_port_token_cow;
use crate::codec_util::{
    blank_acl_line, blank_ipv6_acl_line, ensure_prefix_list, find_kw_value, parse_ip_prefix,
    push_opt, set_parsed, set_parsed_opt, vendor_ext_data,
};
use crate::evpn_topo_codecs::{emit_junos_unit_evpn_topo, lower_junos_unit_evpn_topo};
use crate::firewall_codecs::{
    OrderedMap, ensure_app_group, ensure_vrf, new_nat_rule, zones_or_any,
};
use crate::frr_cumulus_codecs::{parse_host_or_cidr as parse_junos_nat_prefix, push_unique};
use crate::mpls_codecs::ensure_iface as ensure_interface;
use crate::stp_codecs::{emit_junos_stp, lower_junos_stp_tokens};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::FabricRedundancyMode;
use hier_config_ir::bfd::{BfdTimers, InterfaceBfdConfig};
use hier_config_ir::codec::{LowerError, LoweringMode, PlatformCodec, RenderError};
use hier_config_ir::evpn::{FhrpProtocol, FirstHopRedundancyGroup, VlanRewrite, VxlanVniConfig};
use hier_config_ir::firewall::{FilterInterfaceMatch, ZonePolicyRule};
use hier_config_ir::ipv6_routing::{Ospfv3AddressFamily, Ospfv3InterfaceConfig, Ospfv3Process};
use hier_config_ir::isis::{
    IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisNetworkType, IsisProcess,
};
use hier_config_ir::nfv_sdwan::TransparentBridgeChain;
use hier_config_ir::policy_fwd::{
    NatDirection, NatKind, NatPool, PbrEntry, PbrPolicy, ServiceObjectEntry, ServiceObjectGroup,
};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags, TtlMatch,
    format_junos_dscp_value,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    AsPathAccessList, AsPathAccessListEntry, BgpAggregate, BgpAggregator, BgpDynamicPeerRange,
    BgpMaximumPrefix, BgpNeighbor, BgpOrigin, BgpProcess, CommunityList, CommunityListEntry,
    MetricOp, OspfArea, OspfProcess, RouteExistenceCondition, expand_community_list_literals,
    format_ospf_area_dotted, parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, SwitchportMode, UrpfMode,
};
use hier_config_ir::secret::SecretValue;
use hier_config_ir::stp::{StpConfig, StpInterfaceConfig, StpMode};
use hier_config_ir::vendor_ext::VendorExtension;
use hier_config_ir::vrf_leak::{OspfAreaRange, VrfLeakConfig};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

macro_rules! jf {
    ($j:expr, $($arg:tt)+) => {
        $j.l(&format!($($arg)+))
    };
}

macro_rules! build_acl_line {
    ($ty:ident, $blank:ident, $name:expr, $action:expr, $term:expr) => {
        $ty {
            name: Some($name),
            src_prefix: $term.src_prefix,
            dst_prefix: $term.dst_prefix,
            src_ports: $term.src_ports.clone(),
            dst_ports: $term.dst_ports.clone(),
            tcp_flags: $term.tcp_flags,
            icmp_type: $term.icmp_type,
            icmp_code: $term.icmp_code,
            log: $term.log,
            dscps: $term.dscp_values.clone(),
            ttl: $term.ttl,
            tracked: $term.tracked,
            interface_match: (!$term.interface_match.is_empty())
                .then(|| $term.interface_match.clone()),
            ..$blank(None, $action, $term.protocol)
        }
    };
}

mod emit;
mod interfaces;
mod parse;
mod policy;
mod routing;
mod security;

#[allow(clippy::wildcard_imports)]
use emit::*;
#[allow(clippy::wildcard_imports)]
use interfaces::*;
#[allow(clippy::wildcard_imports)]
use parse::*;
#[allow(clippy::wildcard_imports)]
use policy::*;
#[allow(clippy::wildcard_imports)]
use routing::*;
#[allow(clippy::wildcard_imports)]
use security::*;

pub use parse::{
    JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER, JUNOS_ISIS_DEFAULT_PRIORITY,
    junos_isis_default_hold_time_secs, junos_wildcard_matches, parse_junos_dscp,
    translate_junos_community_regex,
};
pub use routing::is_junos_non_default_rib_name;

/// Bidirectional [`PlatformCodec`] implementation for set-style Juniper Junos configurations.
#[derive(Debug, Clone, Copy, Default)]
pub struct JuniperJunosCodec;

/// Shared static [`JuniperJunosCodec`] instance registered in [`crate::codec_for_platform`].
pub static JUNIPER_JUNOS_CODEC: JuniperJunosCodec = JuniperJunosCodec;

struct JE<'a>(&'a mut Tree);

impl JE<'_> {
    fn l(&mut self, line: &str) -> Result<(), RenderError> {
        self.0.add_child(self.0.root, line, false, false)?;
        Ok(())
    }
    fn kv(&mut self, base: &str, k: &str, v: impl std::fmt::Display) -> Result<(), RenderError> {
        self.l(&format!("{base} {k} {v}"))
    }
    fn opt<T: std::fmt::Display>(
        &mut self,
        base: &str,
        k: &str,
        v: Option<T>,
    ) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.kv(base, k, v)?;
        }
        Ok(())
    }
    fn raw_opt<T: std::fmt::Display>(
        &mut self,
        prefix: &str,
        v: Option<T>,
    ) -> Result<(), RenderError> {
        if let Some(v) = v {
            self.l(&format!("{prefix} {v}"))?;
        }
        Ok(())
    }
    fn flag(&mut self, cond: bool, base: &str, k: &str) -> Result<(), RenderError> {
        if cond {
            self.l(&format!("{base} {k}"))?;
        }
        Ok(())
    }
    fn raw_flag(&mut self, cond: bool, line: &str) -> Result<(), RenderError> {
        if cond {
            self.l(line)?;
        }
        Ok(())
    }
    fn flags(&mut self, base: &str, pairs: &[(bool, &str)]) -> Result<(), RenderError> {
        for &(cond, k) in pairs {
            self.flag(cond, base, k)?;
        }
        Ok(())
    }
    fn list<T: std::fmt::Display>(
        &mut self,
        base: &str,
        k: &str,
        items: impl IntoIterator<Item = T>,
    ) -> Result<(), RenderError> {
        for v in items {
            self.kv(base, k, v)?;
        }
        Ok(())
    }
}

macro_rules! emit_filter_acls {
    ($j:expr, $acls:expr, $family:literal, $proto_kw:literal) => {
        for acl in $acls.values() {
            for (idx, line) in acl.lines.iter().enumerate() {
                let term = term_name_for_line(line.name.as_deref(), line.sequence, idx);
                let base = format!(
                    "set firewall family {} filter {} term {term}",
                    $family, acl.name
                );
                if line.protocol != IpProtocol::Any {
                    jf!($j, "{base} from {} {}", $proto_kw, line.protocol)?;
                }
                $j.opt(&base, "from source-address", line.src_prefix)?;
                $j.opt(&base, "from destination-address", line.dst_prefix)?;
                emit_junos_ttl_match($j, &base, line.ttl, $family == "inet6")?;
                emit_common_term_lines(
                    $j,
                    &base,
                    &line.src_ports,
                    &line.dst_ports,
                    line.tcp_flags,
                    line.icmp_type,
                    line.icmp_code,
                    &line.dscps,
                    line.interface_match.as_ref(),
                    line.tracked,
                    line.log,
                    line.action,
                )?;
            }
        }
    };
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
    forwarding_only: bool,
}

impl JunosLowerCtx<'_> {
    fn rref(&mut self, kind: StructureKind, target: impl Into<String>, context: impl Into<String>) {
        self.consumed
            .record_reference_line(StructureId::new(kind, target), context, self.line);
    }
    fn def(&mut self, kind: StructureKind, name: &str) {
        let sid = StructureId::new(kind, name);
        self.consumed.record_definition(sid, self.node_id);
    }
    fn iface(&mut self, name: &str) -> &mut NeutralInterface {
        ensure_interface(self.model, name)
    }
    fn vrf(&mut self, name: &str) -> &mut NeutralVrf {
        ensure_vrf(self.model, name)
    }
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
            let trimmed = tree.arena[child_id].text.trim();
            if trimmed.is_empty()
                || trimmed.starts_with(['!', '#'])
                || trimmed.starts_with("set !")
                || trimmed.starts_with("set #")
            {
                tree.delete_child(child_id);
                continue;
            }
            let replacement = {
                let raw = tree.arena[child_id].text.as_ref();
                let canon = canonicalize_junos_set_line_cow(trimmed);
                (raw != canon.as_ref()).then(|| canon.into_owned())
            };
            if let Some(owned) = replacement {
                tree.set_text(child_id, &owned);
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
        self.lower_with_mode(canonical_tree, vendor_ext, consumed, LoweringMode::Full)
    }

    fn lower_with_mode(
        &self,
        canonical_tree: &Tree,
        vendor_ext: &mut Option<Box<VendorExtension>>,
        consumed: &mut ConsumedNodes,
        mode: LoweringMode,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let mut state = JunosLowerState::default();
        let deactivated_trie = collect_deactivated_prefixes(canonical_tree);
        let mut deactivated_parents: Vec<String> = Vec::new();
        let forwarding_only = mode == LoweringMode::ForwardingOnly;
        let mut tokens: Vec<Cow<'_, str>> = Vec::with_capacity(16);

        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let Some(node) = canonical_tree.get(child_id).filter(|n| n.is_leaf()) else {
                continue;
            };
            let text = node.text.trim();
            tokenize_junos_line_into(text, &mut tokens);
            match tokens.first().map(Cow::as_ref) {
                Some("deactivate") => {
                    let drefs: Vec<&str> = tokens[1..].iter().map(Cow::as_ref).collect();
                    let target = match drefs.as_slice() {
                        ["interfaces", iface, "unit", unit] => Some(format!("{iface}.{unit}")),
                        ["interfaces", iface] => {
                            deactivated_parents.push((*iface).to_string());
                            Some((*iface).to_string())
                        }
                        _ => None,
                    };
                    if let Some(name) = target {
                        ensure_interface(&mut model, &name)
                            .services_mut()
                            .deactivated = true;
                        consumed.mark(child_id);
                    }
                    continue;
                }
                Some("set") => {}
                _ => continue,
            }
            let set_body = &tokens[1..];
            if set_body.iter().any(|t| t.as_ref() == "inactive:")
                || deactivated_trie.matches(set_body)
            {
                continue;
            }
            state.active_set_nodes.push(child_id);
            let qrefs: Vec<&str> = set_body.iter().map(Cow::as_ref).collect();
            let mut ctx = JunosLowerCtx {
                line: text,
                node_id: child_id,
                model: &mut model,
                vendor_ext,
                state: &mut state,
                consumed,
                forwarding_only,
            };
            if lower_set_tokens(&qrefs, &mut ctx) {
                consumed.mark(child_id);
            }
        }

        finalize_junos_state(canonical_tree, state, &mut model, consumed);
        if !deactivated_parents.is_empty() {
            for (name, iface) in &mut model.interfaces {
                if let Some((parent, _unit)) = name.split_once('.')
                    && deactivated_parents.iter().any(|p| p == parent)
                {
                    iface.services_mut().deactivated = true;
                }
            }
        }
        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        vendor_ext: Option<&VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::JuniperJunos);
        let mut j = JE(&mut tree);
        j.raw_opt("set system host-name", model.system.hostname.as_deref())?;
        if let Some(mode) = vendor_ext.and_then(|e| e.data().fabric_redundancy_mode) {
            let s = match mode {
                FabricRedundancyMode::Redundant => "redundant",
                FabricRedundancyMode::IncreasedBandwidth => "increased-bandwidth",
            };
            jf!(j, "set chassis fabric redundancy-mode {s}")?;
        }
        emit_interfaces(&mut j, &model.interfaces, vendor_ext)?;
        if let Some(vlans) = model.vlans() {
            emit_vlans(&mut j, vlans)?;
        }
        emit_routing_options_globals(&mut j, model, vendor_ext)?;
        for route in model
            .routing
            .static_routes
            .iter()
            .filter(|r| r.vrf == DEFAULT_VRF)
        {
            emit_single_static_route(&mut j, None, route)?;
        }
        emit_routing_instances(&mut j, model)?;
        emit_junos_evpn_vnis(&mut j, model)?;
        emit_policy_options(&mut j, model)?;
        emit_protocols_ospf(&mut j, &model.routing.ospf_processes, model)?;
        crate::ipv6_routing_codecs::emit_junos_ospf3(j.0, model)?;
        emit_protocols_isis(&mut j, model)?;
        emit_protocols_bgp(&mut j, &model.routing.bgp_processes)?;
        emit_junos_stp(j.0, model)?;
        if let Some(acls) = model.ipv4_acls() {
            emit_filter_acls!(&mut j, acls, "inet", "protocol");
        }
        if let Some(acls) = model.ipv6_acls() {
            emit_filter_acls!(&mut j, acls, "inet6", "next-header");
        }
        emit_junos_fbf_policies(&mut j, model)?;
        crate::firewall_codecs::emit_junos_srx_firewall(j.0, model)?;
        emit_junos_srx_address_exclusions(&mut j, model)?;
        emit_junos_srx_nat(&mut j, model)?;
        crate::emit_platform_management_and_ext(self.platform(), model, vendor_ext, j.0)?;

        Ok(tree)
    }
}

#[derive(Default)]
struct JunosLowerState {
    /// Static routes keyed by `(vrf, prefix)` preserving insertion order.
    routes: OrderedMap<(String, IpPrefix), RouteAccumulator>,
    /// Named VLAN references on interfaces (`interface_name`, `vlan_token`, `node_id`, `line_text`).
    pending_iface_vlans: Vec<(String, String, NodeId, String)>,
    /// Named or deferred `native-vlan-id` references (`interface_name`, `vlan_token`, `node_id`).
    pending_native_vlans: Vec<(String, String, NodeId)>,
    /// Junos `interfaces interface-range <name> ...` definitions expanded onto members in finalize.
    interface_ranges: BTreeMap<String, JunosInterfaceRange>,
    /// Ordered IPv4 firewall filter builders.
    v4_filters: BTreeMap<String, FilterBuilder<Ipv4Prefix>>,
    /// Ordered IPv6 firewall filter builders.
    v6_filters: BTreeMap<String, FilterBuilder<Ipv6Prefix>>,
    /// Ordered L2 (`ethernet-switching`) firewall filter builders.
    l2_filters: BTreeMap<String, FilterBuilder<Ipv4Prefix>>,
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
    global_policies: OrderedMap<String, JunosGlobalPolicyBuilder>,
    /// Junos SRX policy address negation flags keyed by `(src_zone, dst_zone, policy_name)`.
    /// Tracks `source-address-excluded` / `destination-address-excluded` (#1237).
    srx_address_exclusions: BTreeMap<(String, String, String), (bool, bool)>,
    /// Accumulated Junos SRX source/destination NAT pools and rule-sets.
    nat: JunosNatLowerState,
    /// Pending VLAN-to-VNI mappings (`vlan_name`, `vni`).
    pending_vlan_vnis: Vec<(String, u32)>,
    /// Pending `set vlans <name> interface <iface>` bindings (`vlan_name`, `iface_name`).
    pending_vlan_ifaces: Vec<(String, String)>,
    /// Pending `set vlans <name> l3-interface <irb>` bindings (`vlan_name`, `irb_name`).
    pending_vlan_l3_ifaces: Vec<(String, String)>,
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
    /// Active (non-deactivated) `set` node handles collected during `lower()` for lazy `apply-path` expansion (#8577).
    active_set_nodes: Vec<NodeId>,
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
    /// Resolved `interface-range` name -> member physical interface names.
    resolved_range_members: BTreeMap<String, Vec<String>>,
    /// Pending `vlans <name> forwarding-options dhcp-security ...` per VLAN name.
    pending_vlan_dhcp_sec: BTreeMap<String, JunosVlanDhcpSec>,
    /// Pending `vlans <name> switch-options interface <iface>` per VLAN name.
    pending_vlan_switch_opts: BTreeMap<String, BTreeSet<String>>,
    /// Pending `protocols dot1x authenticator interface <target> ...` policies.
    pending_dot1x: BTreeMap<String, hier_config_ir::SwitchportNacPolicy>,
    /// Pending `switch-options interface <target> interface-mac-limit ...` limits.
    pending_mac_limits: BTreeMap<String, (Option<u32>, Option<String>)>,
    /// Pending `switch-options voip interface <target> vlan <vlan_tok>`.
    pending_voice_vlans: Vec<(String, String)>,
    /// Pending `switch-options voip interface <target> forwarding-class <fc>`.
    pending_voice_fcs: Vec<(String, String)>,
    /// Pending `poe interface <target> [disable]` settings.
    pending_poe: Vec<(String, bool)>,
    /// Whether `protocols rstp|stp|mstp bpdu-block-on-edge` is configured globally.
    stp_bpdu_block_on_edge: bool,
}

#[derive(Default)]
struct JunosVlanDhcpSec {
    mine_v4: bool,
    mine_v6: bool,
    groups: BTreeMap<String, hier_config_ir::VlanDhcpSecurityGroup>,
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
    entry: ServiceObjectEntry,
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
    native_vlan: Option<(String, NodeId)>,
    vlan_members: Vec<(String, NodeId, String)>,
    filters: Vec<(String, String, String)>,
    node_ids: Vec<NodeId>,
}

#[derive(Default)]
struct JunosInterfaceRange {
    members: Vec<String>,
    /// Wildcard or character-class member patterns (`xe-*/0/*`, `ge-0/0/[0-47]`) (#4849).
    member_patterns: Vec<String>,
    phys_native_vlan: Option<(String, NodeId)>,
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

type PolicyBuilder = OrderedMap<String, PolicyTermBuilder>;

#[derive(Clone, Debug)]
enum JunosCommunityOp {
    Set(String),
    Add(String),
    Delete(String),
}

#[allow(clippy::struct_excessive_bools)]
struct PolicyTermBuilder {
    action: Option<RoutePolicyAction>,
    stmt: RoutePolicyStatement,
    route_filters: Vec<JunosRouteFilterEntry>,
    prefix_list_filters: Vec<JunosPrefixListFilterEntry>,
    community_ops: Vec<JunosCommunityOp>,
    next_term: bool,
    next_policy: bool,
    has_then_mutation: bool,
    has_unrecognized_line: bool,
    node_ids: Vec<NodeId>,
}

impl Default for PolicyTermBuilder {
    fn default() -> Self {
        Self {
            action: None,
            stmt: RoutePolicyStatement::new(RoutePolicyAction::Permit),
            route_filters: Vec::new(),
            prefix_list_filters: Vec::new(),
            community_ops: Vec::new(),
            next_term: false,
            next_policy: false,
            has_then_mutation: false,
            has_unrecognized_line: false,
            node_ids: Vec::new(),
        }
    }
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
    as_override: bool,
    advertise_peer_as: bool,
    add_path_send: bool,
    add_path_receive: bool,
    family_inet6_unicast: bool,
    extended_nexthop: bool,
    maximum_prefix: Option<BgpMaximumPrefix>,
    neighbors: BTreeMap<IpAddr, BgpNeighbor>,
}

#[derive(Default)]
struct RouteAccumulator {
    next_hops: Vec<(StaticRouteNextHop, NodeId)>,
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

type FilterBuilder<P> = OrderedMap<String, TermBuilder<P>>;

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
    ttl: Option<TtlMatch>,
    tracked: bool,
    interface_match: FilterInterfaceMatch,
    routing_instance: Option<String>,
    next_ip: Option<IpAddr>,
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
            ttl: None,
            tracked: false,
            interface_match: FilterInterfaceMatch::new(),
            routing_instance: None,
            next_ip: None,
            log: false,
            node_ids: Vec::new(),
        }
    }
}

fn tokenize_junos_line_into<'a>(line: &'a str, out: &mut Vec<Cow<'a, str>>) {
    out.clear();
    if line.contains('"') || line.contains('\u{201C}') || line.contains('\u{201D}') {
        out.extend(tokenize_junos_line(line).into_iter().map(Cow::Owned));
    } else {
        out.extend(line.split_ascii_whitespace().map(Cow::Borrowed));
    }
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
            return false;
        }
        ["apply-groups", groups @ ..] if !groups.is_empty() => {
            ctx.state
                .global_apply_groups
                .extend(iter_bracketed(groups).map(str::to_string));
            return false;
        }
        ["system", "host-name", host] => ctx.model.system.hostname = Some((*host).to_string()),
        [
            "chassis",
            "fabric",
            "redundancy-mode",
            mode @ ("redundant" | "increased-bandwidth"),
        ] => {
            if ctx.forwarding_only {
                ctx.consumed.mark_skipped_by_mode(ctx.node_id);
                return false;
            }
            vext(ctx.vendor_ext).fabric_redundancy_mode = Some(if *mode == "redundant" {
                FabricRedundancyMode::Redundant
            } else {
                FabricRedundancyMode::IncreasedBandwidth
            });
        }
        ["system", "authentication-order", ..] | ["snmp", "community", ..] => {
            if ctx.forwarding_only {
                ctx.consumed.mark_skipped_by_mode(ctx.node_id);
                return false;
            }
            return crate::aaa_snmp_codecs::lower_junos_aaa_snmp_tokens(
                tokens, ctx.line, ctx.model,
            );
        }
        ["interfaces", "interface-range", range_name, rest @ ..] => {
            return lower_interface_range_tokens(range_name, rest, ctx);
        }
        ["interfaces", iface, rest @ ..] => return lower_interface_tokens(iface, rest, ctx),
        ["vlans", vlan_name, vlan_rest @ ..] => {
            return lower_vlan_stanza(vlan_name, vlan_rest, ctx);
        }
        ["switch-options", "vtep-source-interface", iface] => {
            ctx.state.vtep_source_interface = Some((*iface).to_string());
        }
        [
            "switch-options",
            "voip",
            "interface",
            target,
            "vlan",
            vlan_tok,
        ] => {
            ctx.state
                .pending_voice_vlans
                .push(((*target).to_string(), (*vlan_tok).to_string()));
        }
        [
            "switch-options",
            "voip",
            "interface",
            target,
            "forwarding-class",
            fc,
        ] => {
            ctx.state
                .pending_voice_fcs
                .push(((*target).to_string(), (*fc).to_string()));
        }
        [
            "switch-options",
            "interface",
            target,
            "interface-mac-limit",
            rest @ ..,
        ] => {
            return lower_junos_mac_limit(target, rest, ctx.state);
        }
        [
            "protocols",
            "dot1x",
            "authenticator",
            "interface",
            target,
            rest @ ..,
        ] => {
            return lower_junos_dot1x_interface(target, rest, ctx.state);
        }
        [
            "protocols",
            "dot1x",
            "authenticator",
            "authentication-profile-name",
            _,
        ] => {}
        ["poe", "interface", target] | ["poe", "interface", target, "disable"] => {
            ctx.state
                .pending_poe
                .push(((*target).to_string(), tokens.len() == 3));
        }
        ["protocols", "rstp" | "stp" | "mstp", "bpdu-block-on-edge"] => {
            ctx.state.stp_bpdu_block_on_edge = true;
        }
        [
            "protocols",
            "lldp",
            "interface" | "port-id-subtype" | "port-description-type",
            val,
        ]
        | ["protocols", "lldp-med", "interface", val] => {
            let lldp = ctx
                .model
                .switching_mut()
                .lldp
                .get_or_insert_with(|| Box::new(hier_config_ir::LldpConfig::default()));
            match (tokens[1], tokens[2]) {
                ("lldp", "interface") => {
                    lldp.interfaces.insert((*val).to_string());
                }
                ("lldp", "port-id-subtype") => lldp.port_id_subtype = Some((*val).to_string()),
                ("lldp", "port-description-type") => {
                    lldp.port_description_type = Some((*val).to_string());
                }
                _ => {
                    lldp.med_interfaces.insert((*val).to_string());
                }
            }
        }
        ["protocols", "evpn", rest @ ..] => {
            return lower_junos_evpn_protocol_tokens(rest, ctx.state);
        }
        ["routing-options", "source-packet-routing", rest @ ..]
        | ["protocols", "isis", "source-packet-routing", rest @ ..]
            if rest.first() == Some(&"srv6") =>
        {
            return crate::srv6_codecs::lower_junos_srv6_tokens(rest, ctx.model);
        }
        ["routing-options", rest @ ..] => {
            return lower_junos_rib_groups_defensive(rest, ctx)
                || lower_routing_options_tokens(DEFAULT_VRF, rest, ctx);
        }
        ["routing-instances", vrf, rest @ ..] => {
            return lower_routing_instance_tokens(vrf, rest, ctx);
        }
        ["policy-options", rest @ ..] => return lower_policy_options_tokens(rest, ctx),
        ["protocols", "ospf", rest @ ..] => {
            return lower_vrf_ospf_tokens(DEFAULT_VRF, rest, ctx.model, ctx.state);
        }
        ["protocols", "ospf3", "realm", realm, realm_rest @ ..] => {
            return lower_junos_ospf3_realm_tokens(realm, realm_rest, ctx.model);
        }
        ["protocols", "ospf3", rest @ ..] => {
            return crate::ipv6_routing_codecs::lower_junos_ospf3_tokens(rest, ctx.model);
        }
        ["protocols", "isis", rest @ ..] => return lower_isis_tokens(rest, ctx.state),
        [
            "protocols",
            proto @ ("mpls" | "rsvp" | "ldp" | "source-packet-routing"),
            rest @ ..,
        ] => {
            let mut full = Vec::with_capacity(rest.len() + 1);
            full.push(*proto);
            full.extend_from_slice(rest);
            return crate::mpls_codecs::lower_junos_mpls_tokens(&full, ctx.model);
        }
        ["protocols", "bgp", rest @ ..] => return lower_bgp_tokens(DEFAULT_VRF, rest, ctx.state),
        [
            "protocols",
            proto @ ("stp" | "rstp" | "mstp" | "vstp"),
            "interface",
            iface_name,
            attr_rest @ ..,
        ] => {
            ensure_junos_stp_mode(proto, ctx.model);
            if *iface_name == "all" {
                if !attr_rest.is_empty() {
                    ctx.state
                        .stp_interface_all_attrs
                        .push(attr_rest.iter().map(|s| (*s).to_string()).collect());
                }
                return false;
            }
            ctx.iface(iface_name);
            return lower_junos_stp_tokens(tokens, ctx.model);
        }
        [
            "protocols",
            "stp" | "rstp" | "mstp" | "vstp" | "layer2-control",
            ..,
        ] => {
            return lower_junos_stp_tokens(tokens, ctx.model);
        }
        [
            "protocols",
            "connections",
            "interface-switch",
            conn_name,
            "interface",
            iface_name,
        ] => {
            ctx.iface(iface_name);
            ctx.rref(
                StructureKind::Interface,
                *iface_name,
                format!("protocols connections interface-switch {conn_name}"),
            );
            ctx.state
                .l2_connections
                .entry((*conn_name).to_string())
                .or_default()
                .push((*iface_name).to_string());
            return false;
        }
        ["applications", rest @ ..] => return lower_junos_applications_tokens(rest, ctx),
        [
            "firewall",
            "family",
            family,
            "filter",
            fname,
            "term",
            tname,
            rest @ ..,
        ] => {
            match *family {
                "inet" => {
                    lower_filter_term(&mut ctx.state.v4_filters, fname, tname, rest, ctx.node_id);
                }
                "inet6" => {
                    lower_filter_term(&mut ctx.state.v6_filters, fname, tname, rest, ctx.node_id);
                }
                "ethernet-switching" => {
                    lower_filter_term(&mut ctx.state.l2_filters, fname, tname, rest, ctx.node_id);
                }
                _ => {}
            }
            return false;
        }
        ["security", "nat", rest @ ..] => {
            return lower_junos_security_nat_tokens(rest, &mut ctx.state.nat);
        }
        ["security", rest @ ..] => return lower_junos_security_extended(rest, ctx),
        _ => return false,
    }
    true
}

fn merge_opt<T>(dst: &mut Option<T>, src: Option<T>) {
    if src.is_some() {
        *dst = src;
    }
}

fn lower_filter_term<P: std::str::FromStr>(
    filters: &mut BTreeMap<String, FilterBuilder<P>>,
    filter_name: &str,
    term_name: &str,
    rest: &[&str],
    node_id: NodeId,
) {
    let term = filters
        .entry(filter_name.to_string())
        .or_default()
        .entry_mut(term_name.to_string());
    if apply_term_tokens(term, rest) {
        term.node_ids.push(node_id);
    }
}

fn apply_term_tokens<P: std::str::FromStr>(term: &mut TermBuilder<P>, rest: &[&str]) -> bool {
    match rest {
        ["from", "source-address", cidr] => set_parsed_opt(&mut term.src_prefix, cidr),
        ["from", "destination-address", cidr] => set_parsed_opt(&mut term.dst_prefix, cidr),
        ["from", "protocol" | "next-header", proto_str] => {
            set_parsed(&mut term.protocol, proto_str)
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
        ["from", "icmp-type", num_str] => set_parsed_opt(&mut term.icmp_type, num_str),
        ["from", "icmp-code", num_str] => set_parsed_opt(&mut term.icmp_code, num_str),
        ["from", "tcp-flags", flag_str] => parse_junos_tcp_flags(flag_str).is_some_and(|f| {
            term.tcp_flags = Some(f);
            true
        }),
        ["from", "dscp" | "traffic-class", dscp_toks @ ..] if !dscp_toks.is_empty() => {
            apply_term_dscp_tokens(&mut term.dscp_values, dscp_toks)
        }
        ["from", "ttl" | "hop-limit", val] => parse_junos_ttl(val, false).is_some_and(|t| {
            term.ttl = Some(t);
            true
        }),
        ["from", "ttl-except" | "hop-limit-except", val] => {
            parse_junos_ttl(val, true).is_some_and(|t| {
                term.ttl = Some(t);
                true
            })
        }
        ["then", "tracked"] => {
            term.tracked = true;
            true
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
        ["then", "routing-instance", ri] => {
            term.routing_instance =
                Some(if *ri == "master" { DEFAULT_VRF } else { *ri }.to_string());
            true
        }
        ["then", "next-ip" | "next-ip6", ip_s, ..] => {
            set_parsed_opt(&mut term.next_ip, ip_s.split('/').next().unwrap_or(ip_s))
        }
        ["then", "log"] => {
            term.log = true;
            true
        }
        _ => false,
    }
}

fn finalize_junos_state(
    canonical_tree: &Tree,
    mut state: JunosLowerState,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    expand_interface_ranges(&mut state, model, consumed);
    apply_junos_groups(&state, model);
    finalize_stp_interface_all(&state.stp_interface_all_attrs, model);
    finalize_pending_iface_vlans(&mut state, model, consumed);
    finalize_junos_vlan_extensions_and_switch_opts(&mut state, model);
    expand_prefix_list_apply_paths(
        canonical_tree,
        &state.prefix_list_apply_paths,
        &state.active_set_nodes,
        model,
    );
    finalize_static_routes(&mut state, model, consumed);
    extract_junos_fbf_policies(&mut state.v4_filters, false, model, consumed, IpPrefix::V4);
    extract_junos_fbf_policies(&mut state.v6_filters, true, model, consumed, IpPrefix::V6);
    macro_rules! fin_filters {
        ($src:expr, $kind:expr, $line_ty:ident, $blank:ident, $acl_ty:ident, $field:ident) => {
            finalize_filters(
                std::mem::take(&mut $src),
                $kind,
                model,
                consumed,
                |name, action, term| build_acl_line!($line_ty, $blank, name, action, term),
                |m, name, lines| {
                    m.security_mut()
                        .$field
                        .insert(name.clone(), $acl_ty { name, lines });
                },
            );
        };
    }
    fin_filters!(
        state.v4_filters,
        StructureKind::Ipv4Acl,
        AclLine,
        blank_acl_line,
        IpAccessList,
        ipv4_acls
    );
    fin_filters!(
        state.v6_filters,
        StructureKind::Ipv6Acl,
        Ipv6AclLine,
        blank_ipv6_acl_line,
        Ipv6AccessList,
        ipv6_acls
    );
    fin_filters!(
        state.l2_filters,
        StructureKind::Ipv4Acl,
        AclLine,
        blank_acl_line,
        IpAccessList,
        l2_acls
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

fn ensure_junos_vrf_leak<'a>(
    model: &'a mut NeutralConfig,
    vrf_name: &str,
) -> &'a mut VrfLeakConfig {
    ensure_vrf(model, vrf_name).leak_policy_mut()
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
        for (term_name, term) in builder.into_ordered_vec() {
            let Some(action) = term.action else {
                continue;
            };
            mark_def(consumed, kind, &filter_name, &term.node_ids);
            lines.push(build_line(term_name, action, &term));
        }
        if !lines.is_empty() {
            insert_acl(model, filter_name, lines);
        }
    }
}

fn extract_junos_fbf_policies<P: Copy>(
    filters: &mut BTreeMap<String, FilterBuilder<P>>,
    is_v6: bool,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
    to_prefix: fn(P) -> IpPrefix,
) {
    let fbf_names: Vec<String> = filters
        .iter()
        .filter(|(_, builder)| {
            builder
                .map
                .values()
                .any(|t| t.routing_instance.is_some() || t.next_ip.is_some())
        })
        .map(|(name, _)| name.clone())
        .collect();

    for filter_name in fbf_names {
        let Some(builder) = filters.remove(&filter_name) else {
            continue;
        };
        let mut entries = Vec::new();
        for (idx, (term_name, term)) in builder.into_ordered_vec().into_iter().enumerate() {
            if term.action.is_none() && term.routing_instance.is_none() && term.next_ip.is_none() {
                continue;
            }
            mark_def(
                consumed,
                StructureKind::PbrPolicy,
                &filter_name,
                &term.node_ids,
            );
            if let Some(ri) = &term.routing_instance
                && ri != DEFAULT_VRF
            {
                ensure_vrf(model, ri);
            }
            let seq = u32::try_from((idx + 1) * 10).unwrap_or(u32::MAX);
            let mut entry = PbrEntry {
                sequence: Some(seq),
                name: Some(term_name),
                src_prefixes: term.src_prefix.map(to_prefix).into_iter().collect(),
                dst_prefixes: term.dst_prefix.map(to_prefix).into_iter().collect(),
                protocol: (term.protocol != IpProtocol::Any).then_some(term.protocol),
                src_ports: term.src_ports,
                dst_ports: term.dst_ports,
                dscps: term.dscp_values,
                ..PbrEntry::default()
            };
            if term.action == Some(AclAction::Deny) {
                entry.drop = true;
            } else if term.routing_instance.is_some() || term.next_ip.is_some() {
                entry.set_next_vrf = term.routing_instance;
                entry.set_next_hop = term.next_ip;
            } else {
                entry.bypass = true;
            }
            entries.push(entry);
        }
        if entries.is_empty() {
            continue;
        }
        for iface in model.interfaces.values_mut() {
            let sec = iface.security_mut();
            if is_v6 {
                if sec.ingress_ipv6_acl.as_deref() == Some(filter_name.as_str()) {
                    sec.ingress_ipv6_acl = None;
                    sec.ipv6_pbr_policy = Some(filter_name.clone());
                }
            } else if sec.ingress_ipv4_acl.as_deref() == Some(filter_name.as_str()) {
                sec.ingress_ipv4_acl = None;
                sec.pbr_policy = Some(filter_name.clone());
            }
        }
        model.overlays_mut().pbr_policies.insert(
            filter_name.clone(),
            PbrPolicy {
                name: filter_name,
                entries,
            },
        );
    }
}

fn parse_then<T: std::str::FromStr>(slot: &mut Option<T>, flag: &mut bool, raw: &str) -> bool {
    let ok = set_parsed_opt(slot, raw);
    *flag |= ok;
    ok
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

fn ensure_junos_rib_group<'a>(
    vendor_ext: &'a mut Option<Box<VendorExtension>>,
    name: &str,
) -> &'a mut hier_config_ir::vrf_leak::RibGroup {
    vext(vendor_ext)
        .rib_groups
        .entry(name.to_string())
        .or_insert_with(|| hier_config_ir::vrf_leak::RibGroup {
            name: name.to_string(),
            ..hier_config_ir::vrf_leak::RibGroup::default()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junos_wildcard_matches_char_classes_and_adversarial_non_dos() {
        assert!(junos_wildcard_matches("xe-*/0/*", "xe-0/0/1"));
        assert!(junos_wildcard_matches("ge-0/0/[0-3,5-7]", "ge-0/0/2"));
        assert!(!junos_wildcard_matches("ge-0/0/[0-3,5-7]", "ge-0/0/4"));
        assert!(junos_wildcard_matches("ge-0/0/[^0-3]", "ge-0/0/9"));
        assert!(!junos_wildcard_matches("ge-0/0/[^0-3]", "ge-0/0/1"));
        assert!(junos_wildcard_matches("<*>", "anything"));
        assert!(junos_wildcard_matches("*[a-z]*b", "xxa123b"));
        assert!(!junos_wildcard_matches("*[a-z]*b", "xxa123c"));

        // Adversarial backtracking patterns (plain and with char class) must finish in O(|P| * |T|).
        let start = std::time::Instant::now();
        assert!(!junos_wildcard_matches(
            "*a*a*a*a*a*a*a*a*a*a*a*a*b",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaac"
        ));
        assert!(!junos_wildcard_matches(
            "*[a]*[a]*[a]*[a]*[a]*[a]*[a]*[a]*[a]*[a]*b",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaac"
        ));
        assert!(
            start.elapsed() < std::time::Duration::from_millis(50),
            "junos_wildcard_matches took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn junos_borrowing_tokenizer_and_deactivation_trie() {
        let mut buf = Vec::new();
        tokenize_junos_line_into("set interfaces ge-0/0/0 unit 0 family inet", &mut buf);
        assert_eq!(buf.len(), 7);
        assert!(buf.iter().all(|c| matches!(c, Cow::Borrowed(_))));

        tokenize_junos_line_into(
            "set interfaces ge-0/0/0 description \"uplink to core\"",
            &mut buf,
        );
        assert_eq!(buf.len(), 5);
        assert_eq!(buf[4].as_ref(), "uplink to core");

        let mut trie = DeactivationTrie::default();
        assert!(trie.is_empty());
        let p1: Vec<Cow<'_, str>> = vec![Cow::Borrowed("interfaces"), Cow::Borrowed("ge-0/0/1")];
        let p2: Vec<Cow<'_, str>> = vec![
            Cow::Borrowed("interfaces"),
            Cow::Borrowed("ge-0/0/1"),
            Cow::Borrowed("unit"),
            Cow::Borrowed("0"),
        ];
        let p3: Vec<Cow<'_, str>> = vec![Cow::Borrowed("interfaces"), Cow::Borrowed("ge-0/0/2")];
        trie.insert(&p1);
        assert!(trie.matches(&p1));
        assert!(trie.matches(&p2));
        assert!(!trie.matches(&p3));
        trie.remove_prefix(&p1);
        assert!(trie.is_empty());
        assert!(!trie.matches(&p2));
    }
}
