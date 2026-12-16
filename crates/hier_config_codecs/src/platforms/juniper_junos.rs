//! Bidirectional vendor-neutral codec for set-style Juniper Junos (`Platform::JuniperJunos`).

use crate::evpn_topo_codecs::{emit_junos_unit_evpn_topo, lower_junos_unit_evpn_topo};
use crate::platforms::arista_eos::canonicalize_port_token_cow;
use crate::stp_codecs::{emit_junos_stp, lower_junos_stp_tokens};
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::codec::{LowerError, PlatformCodec, RenderError};
use hier_config_ir::evpn::VxlanVniConfig;
use hier_config_ir::firewall::ZonePolicyRule;
use hier_config_ir::isis::{
    IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisNetworkType, IsisProcess,
};
use hier_config_ir::policy_fwd::{NatDirection, NatKind, NatPool, NatRule};
use hier_config_ir::primitives::{
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange, TcpFlags,
};
use hier_config_ir::residual::ConsumedNodes;
use hier_config_ir::routing::{
    AsPathAccessList, AsPathAccessListEntry, BgpDynamicPeerRange, BgpNeighbor, BgpOrigin,
    BgpProcess, CommunityList, CommunityListEntry, OspfArea, OspfProcess, format_ospf_area_dotted,
    parse_ospf_area,
};
use hier_config_ir::schema::{
    AclAction, AclLine, DEFAULT_VRF, IpAccessList, Ipv6AccessList, Ipv6AclLine, NeutralConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, PrefixList, PrefixListEntry, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind, StructureRef, SwitchportMode,
};
use hier_config_ir::secret::SecretValue;
use hier_config_ir::vrf_leak::{OspfAreaRange, ospf_advanced_key};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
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
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        let mut state = JunosLowerState::default();
        let mut refs: Vec<&str> = Vec::with_capacity(16);

        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let Some(node) = canonical_tree.get(child_id) else {
                continue;
            };
            if !node.is_leaf() {
                continue;
            }
            let text = node.text.trim();
            if text.contains('"') {
                let quoted_tokens = tokenize_junos_line(text);
                let qrefs: Vec<&str> = quoted_tokens.iter().map(String::as_str).collect();
                if qrefs.first() != Some(&"set") {
                    continue;
                }
                if lower_set_tokens(
                    &qrefs[1..],
                    text,
                    child_id,
                    &mut model,
                    &mut state,
                    consumed,
                ) {
                    consumed.mark(child_id);
                }
            } else {
                refs.clear();
                refs.extend(text.split_ascii_whitespace());
                if refs.first() != Some(&"set") {
                    continue;
                }
                if lower_set_tokens(&refs[1..], text, child_id, &mut model, &mut state, consumed) {
                    consumed.mark(child_id);
                }
            }
        }

        finalize_junos_state(state, &mut model, consumed);
        model.structure_references.sort_by(|a, b| {
            (&a.target, &a.context, &a.line_text).cmp(&(&b.target, &b.context, &b.line_text))
        });
        Ok(model)
    }

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::JuniperJunos);

        if let Some(hostname) = &model.hostname {
            tree.add_child(
                tree.root,
                &format!("set system host-name {hostname}"),
                false,
                false,
            )?;
        }

        emit_interfaces(&mut tree, &model.interfaces)?;
        emit_vlans(&mut tree, &model.vlans)?;
        emit_routing_options_globals(&mut tree, model)?;
        emit_global_static_routes(&mut tree, &model.static_routes)?;
        emit_routing_instances(&mut tree, model)?;
        emit_junos_evpn_vnis(&mut tree, model)?;
        emit_policy_options(&mut tree, model)?;
        emit_protocols_ospf(&mut tree, &model.ospf_processes, model)?;
        crate::ipv6_routing_codecs::emit_junos_ospf3(&mut tree, model)?;
        emit_protocols_isis(&mut tree, model)?;
        emit_protocols_bgp(&mut tree, &model.bgp_processes)?;
        emit_junos_stp(&mut tree, model)?;
        emit_ipv4_filters(&mut tree, &model.ipv4_acls)?;
        emit_ipv6_filters(&mut tree, &model.ipv6_acls)?;
        crate::firewall_codecs::emit_junos_srx_firewall(&mut tree, model)?;
        emit_junos_srx_address_exclusions(&mut tree, model)?;
        emit_junos_srx_nat(&mut tree, model)?;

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
    /// Global confederation ID (`set routing-options confederation <id>`).
    confederation_id: Option<(u32, NodeId)>,
    /// Global confederation member ASNs (`set routing-options confederation members <asn>`).
    confederation_peers: Vec<(u32, NodeId)>,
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
    phys_native_vlan: Option<(String, NodeId, String)>,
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

#[derive(Default)]
struct PolicyTermBuilder {
    action: Option<RoutePolicyAction>,
    match_prefix_lists: Vec<String>,
    match_communities: Vec<String>,
    match_as_path_lists: Vec<String>,
    set_local_preference: Option<u32>,
    set_metric: Option<u32>,
    set_next_hop: Option<IpAddr>,
    set_as_path_prepend: Vec<u32>,
    set_communities: Vec<String>,
    add_communities: Vec<String>,
    delete_communities: Vec<String>,
    set_origin: Option<BgpOrigin>,
    set_tag: Option<u32>,
    continue_seq: Option<u32>,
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
    remove_private_as: bool,
    add_path_send: bool,
    add_path_receive: bool,
    family_inet6_unicast: bool,
    neighbors: BTreeMap<IpAddr, BgpNeighbor>,
}

#[derive(Default)]
struct RouteAccumulator {
    next_hops: Vec<(StaticRouteNextHop, NodeId, String)>,
    preference: Option<(u8, NodeId)>,
    tag: Option<(u32, NodeId)>,
    /// Parsed `as-path path <asns>` attribute on Junos static routes (#7001).
    /// Preserved in residual until `StaticRoute.as_path` is added to the IR.
    as_path: Vec<u32>,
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
    let mut in_quotes = false;

    for ch in line.chars() {
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch.is_ascii_whitespace() && !in_quotes {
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

fn format_junos_token(tok: &str) -> String {
    if tok.is_empty() || tok.chars().any(char::is_whitespace) {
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

fn lower_set_tokens(
    tokens: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
    consumed: &mut ConsumedNodes,
) -> bool {
    match tokens {
        ["system", "host-name", host] => {
            model.hostname = Some((*host).to_string());
            true
        }
        ["system", "authentication-order", ..] | ["snmp", "community", ..] => {
            crate::aaa_snmp_codecs::lower_junos_aaa_snmp_tokens(tokens, line_text, model)
        }
        ["interfaces", "interface-range", range_name, rest @ ..] => {
            lower_interface_range_tokens(range_name, rest, line_text, node_id, state)
        }
        ["interfaces", iface, rest @ ..] => {
            lower_interface_tokens(iface, rest, line_text, node_id, model, state)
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
        ["routing-options", rest @ ..] => {
            lower_junos_rib_groups_defensive(rest, line_text, model)
                || lower_routing_options_tokens(DEFAULT_VRF, rest, line_text, node_id, state)
        }
        ["routing-instances", vrf, rest @ ..] => {
            lower_routing_instance_tokens(vrf, rest, line_text, node_id, model, state)
        }
        ["policy-options", rest @ ..] => {
            lower_policy_options_tokens(rest, line_text, node_id, model, state, consumed)
        }
        ["protocols", "ospf", rest @ ..] => lower_ospf_tokens(rest, model, state),
        ["protocols", "ospf3", rest @ ..] => {
            crate::ipv6_routing_codecs::lower_junos_ospf3_tokens(rest, model)
        }
        ["protocols", "isis", rest @ ..] => lower_isis_tokens(rest, state),
        ["protocols", "bgp", rest @ ..] => lower_bgp_tokens(rest, line_text, model, state),
        [
            "protocols",
            "stp" | "rstp" | "mstp" | "vstp" | "layer2-control",
            ..,
        ] => lower_junos_stp_tokens(tokens, model),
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
        .defined_structures
        .insert(StructureId::new(StructureKind::Interface, iface_name));
    model
        .interfaces
        .entry(iface_name.to_string())
        .or_insert_with(|| NeutralInterface::new(iface_name))
}

fn lower_interface_tokens(
    phys_name: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    match rest {
        ["description", desc] => {
            ensure_interface(model, phys_name).description = Some((*desc).to_string());
            true
        }
        ["disable"] => {
            ensure_interface(model, phys_name).enabled = false;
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
        ["ether-options" | "gigether-options", "802.3ad", ae_name] => {
            ensure_interface(model, phys_name).bundle_id = Some((*ae_name).to_string());
            model.structure_references.push(StructureRef {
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
                ensure_interface(model, phys_name).native_vlan = Some(vid);
                model.structure_references.push(StructureRef {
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
        ["esi", ..] | ["aggregated-ether-options", "lacp", ..] => {
            // Ensure the aggregated Ethernet interface exists in the model & defined_structures,
            // while preserving exact EVPN ESI / LACP lines losslessly in residual (#6303).
            ensure_interface(model, phys_name);
            false
        }
        ["tunnel", ..] => lower_junos_unit_evpn_topo(rest, ensure_interface(model, phys_name)),
        ["unit", unit_str, unit_rest @ ..] => {
            let logical_name = format!("{phys_name}.{unit_str}");
            lower_unit_tokens(&logical_name, unit_rest, line_text, node_id, model, state)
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
    state: &mut JunosLowerState,
) -> bool {
    match rest {
        ["description", desc] => {
            ensure_interface(model, logical_name).description = Some((*desc).to_string());
            true
        }
        ["disable"] => {
            ensure_interface(model, logical_name).enabled = false;
            true
        }
        ["encapsulation", "vlan-bridge"] => {
            ensure_interface(model, logical_name);
            true
        }
        ["vlan-id", vid_str] => {
            if let Ok(vid) = vid_str.parse::<u16>() {
                ensure_interface(model, logical_name).access_vlan = Some(vid);
                model.structure_references.push(StructureRef {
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
                state,
            )
        }
        _ => lower_junos_unit_evpn_topo(rest, ensure_interface(model, logical_name)),
    }
}

fn lower_unit_family_tokens(
    logical_name: &str,
    family: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    match (family, rest) {
        ("inet", ["address", cidr]) => {
            if let Ok(prefix) = cidr.parse::<Ipv4Prefix>() {
                ensure_interface(model, logical_name)
                    .ipv4_addresses
                    .push(prefix);
                true
            } else {
                false
            }
        }
        ("inet6", ["address", cidr]) => {
            if let Ok(prefix) = cidr.parse::<Ipv6Prefix>() {
                ensure_interface(model, logical_name)
                    .ipv6_addresses
                    .push(prefix);
                true
            } else {
                false
            }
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
        ("inet" | "inet6", ["filter", filter_rest @ ..]) => {
            lower_unit_filter_tokens(logical_name, family, filter_rest, line_text, model)
        }
        ("ethernet-switching", []) => {
            let iface = ensure_interface(model, logical_name);
            if iface.switchport_mode.is_none() {
                iface.switchport_mode = Some(SwitchportMode::Access);
            }
            true
        }
        ("ethernet-switching", ["interface-mode" | "port-mode", "access"]) => {
            ensure_interface(model, logical_name).switchport_mode = Some(SwitchportMode::Access);
            true
        }
        ("ethernet-switching", ["interface-mode" | "port-mode", "trunk"]) => {
            ensure_interface(model, logical_name).switchport_mode = Some(SwitchportMode::Trunk);
            true
        }
        ("ethernet-switching", ["native-vlan-id", vid_str]) => {
            if let Ok(vid) = vid_str.parse::<u16>()
                && vid > 0
                && vid <= 4094
            {
                ensure_interface(model, logical_name).native_vlan = Some(vid);
                model.structure_references.push(StructureRef {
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
) -> bool {
    match filter_rest {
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
            if overwrite || iface.ingress_ipv4_acl.is_none() {
                iface.ingress_ipv4_acl = Some(acl_name.to_string());
            }
            (StructureKind::Ipv4Acl, "ingress_ipv4_acl")
        }
        ("inet", _) => {
            if overwrite || iface.egress_ipv4_acl.is_none() {
                iface.egress_ipv4_acl = Some(acl_name.to_string());
            }
            (StructureKind::Ipv4Acl, "egress_ipv4_acl")
        }
        (_, "input") => {
            if overwrite || iface.ingress_ipv6_acl.is_none() {
                iface.ingress_ipv6_acl = Some(acl_name.to_string());
            }
            (StructureKind::Ipv6Acl, "ingress_ipv6_acl")
        }
        _ => {
            if overwrite || iface.egress_ipv6_acl.is_none() {
                iface.egress_ipv6_acl = Some(acl_name.to_string());
            }
            (StructureKind::Ipv6Acl, "egress_ipv6_acl")
        }
    };
    model.structure_references.push(StructureRef {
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
        .vlans
        .entry(vid)
        .or_insert_with(|| NeutralVlan::new(vid));
    vlan.name = Some(vlan_name.to_string());
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Vlan, vid.to_string()));
    true
}

fn ensure_vrf<'a>(model: &'a mut NeutralConfig, vrf_name: &str) -> &'a mut NeutralVrf {
    model
        .defined_structures
        .insert(StructureId::new(StructureKind::Vrf, vrf_name));
    model
        .vrfs
        .entry(vrf_name.to_string())
        .or_insert_with(|| NeutralVrf {
            name: vrf_name.to_string(),
            ..NeutralVrf::default()
        })
}

#[allow(clippy::too_many_lines)]
fn lower_routing_instance_tokens(
    raw_vrf_name: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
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
            if vrf_name == DEFAULT_VRF {
                ensure_interface(model, iface_name);
            } else {
                ensure_vrf(model, vrf_name);
                ensure_interface(model, iface_name).vrf = Some(vrf_name.to_string());
                model.structure_references.push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, vrf_name),
                    context: format!("routing-instances {vrf_name} interface {iface_name}"),
                    line_text: Some(line_text.to_string()),
                });
            }
            model.structure_references.push(StructureRef {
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
            lower_junos_rib_groups_defensive(ro_rest, line_text, model)
                || lower_routing_options_tokens(vrf_name, ro_rest, line_text, node_id, state)
        }
        ["protocols", "ospf", ospf_rest @ ..] => {
            if vrf_name != DEFAULT_VRF {
                ensure_vrf(model, vrf_name);
            }
            lower_vrf_ospf_tokens(vrf_name, ospf_rest, model, state)
        }
        ["vrf-target", ..] => {
            crate::ospf_vrf_codecs::lower_junos_vrf_target_tokens(vrf_name, rest, model)
        }
        ["vtep-source-interface", iface] => {
            ensure_vrf(model, vrf_name);
            state.vtep_source_interface = Some((*iface).to_string());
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
                    .vxlan_vnis
                    .entry(vni)
                    .or_insert_with(|| VxlanVniConfig::l3(vni, vrf_name));
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn lower_routing_options_tokens(
    vrf_name: &str,
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    state: &mut JunosLowerState,
) -> bool {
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
            _ => {}
        }
    }
    let (prefix, tail) = match rest {
        ["static", "route", prefix_str, tail @ ..] => {
            let Ok(v4) = prefix_str.parse::<Ipv4Prefix>() else {
                return false;
            };
            (IpPrefix::V4(v4), tail)
        }
        ["rib", rib_name, "static", "route", prefix_str, tail @ ..]
            if rib_name.ends_with("inet6.0") =>
        {
            let Ok(v6) = prefix_str.parse::<Ipv6Prefix>() else {
                return false;
            };
            (IpPrefix::V6(v6), tail)
        }
        _ => return false,
    };

    let key = (vrf_name.to_string(), prefix);
    if !state.routes.contains_key(&key) {
        state.route_order.push(key.clone());
    }
    let acc = state.routes.entry(key).or_default();

    match tail {
        ["next-hop", nh] => {
            let next_hop = nh.parse::<IpAddr>().map_or_else(
                |_| StaticRouteNextHop::Interface {
                    interface: (*nh).to_string(),
                },
                |address| StaticRouteNextHop::Ip { address },
            );
            acc.next_hops
                .push((next_hop, node_id, line_text.to_string()));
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
        ["as-path", "path", path_tokens @ ..] if !path_tokens.is_empty() => {
            // Parse Junos static route `as-path path "..."` / `as-path path <asn>...` (#7001).
            // Leave unconsumed so `NeutralDeviceConfig.residual` preserves it losslessly
            // until `StaticRoute.as_path` is added to the IR.
            for &tok in path_tokens {
                for sub in tok.split_ascii_whitespace() {
                    if let Ok(asn) = sub.parse::<u32>() {
                        acc.as_path.push(asn);
                    }
                }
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
    finalize_pending_iface_vlans(
        state.pending_iface_vlans,
        state.pending_native_vlans,
        model,
        consumed,
    );
    finalize_static_routes(state.route_order, &state.routes, model, consumed);
    finalize_v4_filters(state.v4_filters, model, consumed);
    finalize_v6_filters(state.v6_filters, model, consumed);
    finalize_policies(state.policies, model, consumed);
    finalize_routing_protocols(
        state.router_id,
        state.autonomous_system,
        state.confederation_id,
        state.confederation_peers,
        state.bgp_dynamic_ranges,
        state.bgp_multipath_relax,
        state.ospf,
        state.vrf_ospf,
        &state.ospf_disabled_interfaces,
        state.bgp_groups,
        model,
        consumed,
    );
    finalize_isis(state.isis, model);
    finalize_junos_evpn_vnis(
        state.pending_vlan_vnis,
        state.pending_vlan_ifaces,
        state.pending_vlan_l3_ifaces,
        state.vtep_source_interface.as_deref(),
        model,
    );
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
            model.nat_pools.insert(
                name.clone(),
                NatPool {
                    name: name.clone(),
                    start_ip,
                    end_ip,
                    prefix_len,
                },
            );
            model
                .defined_structures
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
            model.nat_rules.push(NatRule {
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
            model.nat_rules.push(NatRule {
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
            });
        }
    }
}

fn emit_junos_srx_nat(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pool in model.nat_pools.values() {
        let is_dst = model.nat_rules.iter().any(|r| {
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
    for rule in &model.nat_rules {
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
            model.vlans.values().find_map(|v| {
                (v.name.as_deref() == Some(vlan_name) || format!("vlan{}", v.id) == vlan_name)
                    .then_some(v.id)
            })
        })
}

fn finalize_junos_evpn_vnis(
    pending_vlan_vnis: Vec<(String, u32, String)>,
    pending_vlan_ifaces: Vec<(String, String, String)>,
    pending_vlan_l3_ifaces: Vec<(String, String, String)>,
    vtep_source_interface: Option<&str>,
    model: &mut NeutralConfig,
) {
    for (vlan_name, vni, line_text) in pending_vlan_vnis {
        if let Some(vid) = resolve_junos_vlan_name(model, &vlan_name) {
            model
                .vxlan_vnis
                .entry(vni)
                .or_insert_with(|| VxlanVniConfig::l2(vni, vid));
            // Track VLAN reference from VXLAN VNI binding (#6306).
            model.structure_references.push(StructureRef {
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
                && iface.access_vlan.is_none()
                && iface.switchport_mode.is_none()
            {
                iface.access_vlan = Some(vid);
            }
            model.structure_references.push(StructureRef {
                target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                context: format!("vlans {vlan_name} interface {iface_name}"),
                line_text: Some(line_text.clone()),
            });
        }
        model.structure_references.push(StructureRef {
            target: StructureId::new(StructureKind::Interface, iface_name),
            context: format!("vlans {vlan_name} interface"),
            line_text: Some(line_text),
        });
    }

    // Track VLAN and IRB interface references from `set vlans <name> l3-interface <irb>` (#6306).
    for (vlan_name, irb_name, line_text) in pending_vlan_l3_ifaces {
        if let Some(vid) = resolve_junos_vlan_name(model, &vlan_name) {
            model.structure_references.push(StructureRef {
                target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                context: format!("vlans {vlan_name} l3-interface {irb_name}"),
                line_text: Some(line_text.clone()),
            });
        }
        model.structure_references.push(StructureRef {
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
        iface.ipv4_addresses.first().map(|p| IpAddr::V4(p.addr()))
    });

    for cfg in model.vxlan_vnis.values_mut() {
        if cfg.source_interface.is_none() {
            cfg.source_interface = vtep_source_interface.map(str::to_string);
        }
        if cfg.vtep_ip.is_none() {
            cfg.vtep_ip = resolved_vtep_ip;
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
        .vlans
        .values()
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
            if iface.native_vlan.is_none() {
                iface.native_vlan = Some(vid);
            }
            model.structure_references.push(StructureRef {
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
                .then_some(iface.native_vlan.map(|vid| (name.clone(), vid)))
                .flatten()
        })
        .collect();
    for (phys, vid) in phys_natives {
        let unit0_name = format!("{phys}.0");
        if let Some(unit0) = model.interfaces.get_mut(&unit0_name)
            && unit0.native_vlan.is_none()
        {
            unit0.native_vlan = Some(vid);
        }
    }

    for (iface_name, member, node_id, line_text) in pending {
        let resolved_vids =
            resolve_junos_vlan_member_token(&member, &vlan_name_to_id, &model.vlans);
        if resolved_vids.is_empty() {
            continue;
        }
        if let Some(iface) = model.interfaces.get_mut(&iface_name) {
            if iface.switchport_mode.is_none() {
                iface.switchport_mode = if iface.native_vlan.is_some()
                    || resolved_vids.len() > 1
                    || !iface.allowed_vlans.is_empty()
                    || iface.access_vlan.is_some()
                {
                    Some(SwitchportMode::Trunk)
                } else {
                    Some(SwitchportMode::Access)
                };
            }
            for vid in resolved_vids {
                if iface.switchport_mode == Some(SwitchportMode::Access)
                    && iface.access_vlan.is_none()
                {
                    iface.access_vlan = Some(vid);
                } else {
                    iface.allowed_vlans.insert(vid);
                }
                model.structure_references.push(StructureRef {
                    target: StructureId::new(StructureKind::Vlan, vid.to_string()),
                    context: format!("interface {iface_name} vlan_members"),
                    line_text: Some(line_text.clone()),
                });
            }
            consumed.mark(node_id);
        }
    }
}

fn finalize_static_routes(
    route_order: Vec<(String, IpPrefix)>,
    routes: &BTreeMap<(String, IpPrefix), RouteAccumulator>,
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

        if let Some((_, pref_id)) = acc.preference {
            consumed.mark(pref_id);
        }
        if let Some((_, tag_id)) = acc.tag {
            consumed.mark(tag_id);
        }

        for (next_hop, node_id, line_text) in &acc.next_hops {
            if vrf != DEFAULT_VRF {
                model.structure_references.push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, &vrf),
                    context: format!("static_route {prefix} vrf"),
                    line_text: Some(line_text.clone()),
                });
            }
            model.static_routes.push(StaticRoute {
                vrf: vrf.clone(),
                prefix,
                next_hop: next_hop.clone(),
                admin_distance,
                tag,
                track_id: None,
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
            });
        }
        if !lines.is_empty() {
            model
                .defined_structures
                .insert(StructureId::new(StructureKind::Ipv4Acl, &filter_name));
            model.ipv4_acls.insert(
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
            });
        }
        if !lines.is_empty() {
            model
                .defined_structures
                .insert(StructureId::new(StructureKind::Ipv6Acl, &filter_name));
            model.ipv6_acls.insert(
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
) -> Result<(), RenderError> {
    for iface in interfaces.values() {
        if let Some((phys, unit)) = iface.name.split_once('.') {
            emit_unit_interface(tree, phys, unit, iface)?;
        } else {
            emit_physical_or_unsplit_interface(tree, iface)?;
        }
    }
    Ok(())
}

fn emit_physical_or_unsplit_interface(
    tree: &mut Tree,
    iface: &NeutralInterface,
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
    if let Some(mtu) = iface.mtu {
        tree.add_child(
            tree.root,
            &format!("set interfaces {name} mtu {mtu}"),
            false,
            false,
        )?;
    }
    if let Some(bundle) = &iface.bundle_id {
        let ae_name = if bundle.starts_with("ae") {
            bundle.clone()
        } else if let Some(digits) = extract_trailing_digits(bundle) {
            format!("ae{digits}")
        } else {
            bundle.clone()
        };
        tree.add_child(
            tree.root,
            &format!("set interfaces {name} ether-options 802.3ad {ae_name}"),
            false,
            false,
        )?;
    }
    if iface.switchport_mode.is_none()
        && let Some(nv) = iface.native_vlan
    {
        tree.add_child(
            tree.root,
            &format!("set interfaces {name} native-vlan-id {nv}"),
            false,
            false,
        )?;
    }

    emit_unit_families(tree, name, "0", iface)?;
    Ok(())
}

fn emit_unit_interface(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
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
    if let Some(mtu) = iface.mtu {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet mtu {mtu}"),
            false,
            false,
        )?;
    }
    emit_unit_families(tree, phys, unit, iface)?;
    emit_junos_unit_evpn_topo(tree, phys, unit, iface)?;
    Ok(())
}

fn emit_unit_families(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    emit_unit_l2_family(tree, phys, unit, iface)?;
    emit_unit_l3_and_filters(tree, phys, unit, iface)
}

fn emit_unit_l2_family(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    if iface.switchport_mode.is_none()
        && let Some(vid) = iface.access_vlan
    {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} vlan-id {vid}"),
            false,
            false,
        )?;
    }

    match iface.switchport_mode {
        Some(SwitchportMode::Access) => {
            tree.add_child(
                tree.root,
                &format!(
                    "set interfaces {phys} unit {unit} family ethernet-switching interface-mode access"
                ),
                false,
                false,
            )?;
            if let Some(vid) = iface.access_vlan {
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
            if let Some(nv) = iface.native_vlan {
                tree.add_child(
                    tree.root,
                    &format!(
                        "set interfaces {phys} unit {unit} family ethernet-switching native-vlan-id {nv}"
                    ),
                    false,
                    false,
                )?;
            }
            for vid in &iface.allowed_vlans {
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
        Some(SwitchportMode::Routed) | None => {}
    }
    Ok(())
}

fn emit_unit_l3_and_filters(
    tree: &mut Tree,
    phys: &str,
    unit: &str,
    iface: &NeutralInterface,
) -> Result<(), RenderError> {
    for addr in &iface.ipv4_addresses {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet address {addr}"),
            false,
            false,
        )?;
    }
    for addr in &iface.ipv6_addresses {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet6 address {addr}"),
            false,
            false,
        )?;
    }
    if let Some(acl) = &iface.ingress_ipv4_acl {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet filter input {acl}"),
            false,
            false,
        )?;
    }
    if let Some(acl) = &iface.egress_ipv4_acl {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet filter output {acl}"),
            false,
            false,
        )?;
    }
    if let Some(acl) = &iface.ingress_ipv6_acl {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet6 filter input {acl}"),
            false,
            false,
        )?;
    }
    if let Some(acl) = &iface.egress_ipv6_acl {
        tree.add_child(
            tree.root,
            &format!("set interfaces {phys} unit {unit} family inet6 filter output {acl}"),
            false,
            false,
        )?;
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

fn emit_routing_instances(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for vrf in model.vrfs.values() {
        let name = &vrf.name;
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
        for iface in model.interfaces.values() {
            if iface.vrf.as_deref() == Some(name.as_str()) {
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
        for route in &model.static_routes {
            if route.vrf == *name {
                emit_single_static_route(tree, Some(name), route)?;
            }
        }
    }
    Ok(())
}

fn emit_junos_evpn_vnis(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    if model.vxlan_vnis.is_empty() {
        return Ok(());
    }
    if let Some(src) = model
        .vxlan_vnis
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
    for cfg in model.vxlan_vnis.values() {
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
                .vlans
                .get(&vid)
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

fn lower_policy_options_tokens(
    rest: &[&str],
    line_text: &str,
    node_id: NodeId,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
    consumed: &mut ConsumedNodes,
) -> bool {
    match rest {
        ["prefix-list", name, cidr] => {
            let Ok(prefix) = cidr.parse::<IpPrefix>() else {
                return false;
            };
            model
                .defined_structures
                .insert(StructureId::new(StructureKind::PrefixList, *name));
            consumed.record_definition(StructureId::new(StructureKind::PrefixList, *name), node_id);
            model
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
        ["community", name, "members", comm] => {
            consumed.record_definition(
                StructureId::new(StructureKind::CommunityList, *name),
                node_id,
            );
            model
                .community_lists
                .entry((*name).to_string())
                .or_insert_with(|| CommunityList {
                    name: (*name).to_string(),
                    expanded: false,
                    entries: Vec::new(),
                })
                .entries
                .push(CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec![(*comm).to_string()],
                });
            true
        }
        ["as-path", name, regex] => {
            consumed.record_definition(
                StructureId::new(StructureKind::AsPathAccessList, *name),
                node_id,
            );
            model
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
        _ => false,
    }
}

#[allow(clippy::too_many_lines)]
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
            model.structure_references.push(StructureRef {
                target: StructureId::new(StructureKind::PrefixList, *pl),
                context: format!("policy-statement {pol_name} term {term_name}"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["from", "community", cl] => {
            term.match_communities.push((*cl).to_string());
            true
        }
        ["from", "as-path", ap] => {
            term.match_as_path_lists.push((*ap).to_string());
            true
        }
        ["then", "accept"] => {
            term.action = Some(RoutePolicyAction::Permit);
            true
        }
        ["then", "reject"] => {
            term.action = Some(RoutePolicyAction::Deny);
            true
        }
        ["then", "local-preference", lp_s] => {
            if let Ok(lp) = lp_s.parse::<u32>() {
                term.set_local_preference = Some(lp);
                true
            } else {
                false
            }
        }
        ["then", "metric", med_s] => {
            if let Ok(med) = med_s.parse::<u32>() {
                term.set_metric = Some(med);
                true
            } else {
                false
            }
        }
        ["then", "next-hop", nh_s] => {
            if let Ok(nh) = nh_s.parse::<IpAddr>() {
                term.set_next_hop = Some(nh);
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
                true
            } else {
                false
            }
        }
        ["then", "community", "add", comm] => {
            term.add_communities.push((*comm).to_string());
            true
        }
        ["then", "community", "set", comm] => {
            term.set_communities.push((*comm).to_string());
            true
        }
        ["then", "community", "delete", comm] => {
            term.delete_communities.push((*comm).to_string());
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
                true
            } else {
                false
            }
        }
        ["then", "tag", tag_s] => {
            if let Ok(tag) = tag_s.parse::<u32>() {
                term.set_tag = Some(tag);
                true
            } else {
                false
            }
        }
        ["then", "next", "term"] => {
            term.continue_seq = Some(0);
            if term.action.is_none() {
                term.action = Some(RoutePolicyAction::Permit);
            }
            true
        }
        ["from", "policy", callee] => {
            term.call_policy = Some((*callee).to_string());
            model.structure_references.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *callee),
                context: format!("policy-statement {pol_name} term {term_name}"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["from", "instance", inst] => {
            // Treat Junos `master` routing-instance name as an alias for DEFAULT_VRF (#6398).
            let canonical = if *inst == "master" {
                DEFAULT_VRF
            } else {
                *inst
            };
            if canonical != DEFAULT_VRF {
                model.structure_references.push(StructureRef {
                    target: StructureId::new(StructureKind::Vrf, canonical),
                    context: format!("policy-statement {pol_name} term {term_name} from instance"),
                    line_text: Some(line_text.to_string()),
                });
            }
            true
        }
        _ => false,
    };
    if matched {
        term.node_ids.push(node_id);
    }
}

fn lower_junos_ospf_pref_and_area_range(
    rest: &[&str],
    ospf: &mut OspfProcess,
    model: &mut NeutralConfig,
) -> bool {
    match rest {
        ["preference", ad_s] => {
            if let Ok(ad) = ad_s.parse::<u8>() {
                let key = ospf_advanced_key(&ospf.vrf, &ospf.process_id);
                model.ospf_advanced.entry(key).or_default().admin_distance = Some(ad);
                return true;
            }
            false
        }
        ["external-preference", ad_s] => {
            if let Ok(ad) = ad_s.parse::<u8>() {
                let key = ospf_advanced_key(&ospf.vrf, &ospf.process_id);
                model
                    .ospf_advanced
                    .entry(key)
                    .or_default()
                    .external_admin_distance = Some(ad);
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
            let key = ospf_advanced_key(&ospf.vrf, &ospf.process_id);
            let adv = model.ospf_advanced.entry(key).or_default();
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

#[allow(clippy::too_many_lines)]
fn lower_bgp_tokens(
    rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
    state: &mut JunosLowerState,
) -> bool {
    let ["group", group_name, tail @ ..] = rest else {
        return false;
    };
    let group = state
        .bgp_groups
        .entry((*group_name).to_string())
        .or_default();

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
            model.structure_references.push(StructureRef {
                target: StructureId::new(StructureKind::RoutePolicy, *pol),
                context: format!("protocols bgp group {group_name} import"),
                line_text: Some(line_text.to_string()),
            });
            true
        }
        ["export", pol] => {
            group.export_policies.push((*pol).to_string());
            model.structure_references.push(StructureRef {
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
        ["remove-private"] => {
            group.remove_private_as = true;
            true
        }
        ["allow", cidr] => {
            if let Ok(listen_range) = cidr.parse::<IpPrefix>() {
                state.bgp_dynamic_ranges.push(BgpDynamicPeerRange {
                    listen_range,
                    peer_group: (*group_name).to_string(),
                });
                true
            } else {
                false
            }
        }
        ["multipath", "multiple-as"] => {
            state.bgp_multipath_relax = true;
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
            model.structure_references.push(StructureRef {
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
            model.structure_references.push(StructureRef {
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
        ["remove-private"] => {
            nbr.remove_private_as = true;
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

fn finalize_policies(
    policies: BTreeMap<String, PolicyBuilder>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for (pol_name, builder) in policies {
        let mut statements = Vec::new();
        for term_name in builder.term_order {
            let Some(term) = builder.terms.get(&term_name) else {
                continue;
            };
            let Some(action) = term.action else {
                continue;
            };
            for &nid in &term.node_ids {
                consumed.mark(nid);
                consumed.record_definition(
                    StructureId::new(StructureKind::RoutePolicy, &pol_name),
                    nid,
                );
            }
            statements.push(RoutePolicyStatement {
                name: Some(term_name),
                sequence: None,
                action,
                match_prefix_lists: term.match_prefix_lists.clone(),
                match_communities: term.match_communities.clone(),
                match_as_path_lists: term.match_as_path_lists.clone(),
                set_local_preference: term.set_local_preference,
                set_metric: term.set_metric,
                set_next_hop: term.set_next_hop,
                set_as_path_prepend: term.set_as_path_prepend.clone(),
                set_communities: term.set_communities.clone(),
                add_communities: term.add_communities.clone(),
                delete_communities: term.delete_communities.clone(),
                set_origin: term.set_origin,
                set_tag: term.set_tag,
                continue_seq: term.continue_seq,
                call_policy: term.call_policy.clone(),
                ..RoutePolicyStatement::new(action)
            });
        }
        if !statements.is_empty() {
            model
                .defined_structures
                .insert(StructureId::new(StructureKind::RoutePolicy, &pol_name));
            model.route_policies.insert(
                pol_name.clone(),
                RoutePolicy {
                    name: pol_name,
                    statements,
                },
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_routing_protocols(
    router_id: Option<(Ipv4Addr, NodeId)>,
    autonomous_system: Option<(u32, NodeId)>,
    confederation_id: Option<(u32, NodeId)>,
    confederation_peers: Vec<(u32, NodeId)>,
    bgp_dynamic_ranges: Vec<BgpDynamicPeerRange>,
    bgp_multipath_relax: bool,
    ospf_opt: Option<OspfProcess>,
    vrf_ospf: BTreeMap<String, OspfProcess>,
    ospf_disabled: &BTreeMap<String, BTreeSet<String>>,
    bgp_groups: BTreeMap<String, JunosBgpGroup>,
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
        model.ospf_processes.push(ospf);
    }

    for (vrf_name, mut ospf) in vrf_ospf {
        expand_ospf_interface_all(&mut ospf, ospf_disabled.get(&vrf_name), model);
        model.ospf_processes.push(ospf);
    }

    if !bgp_groups.is_empty() || autonomous_system.is_some() || confederation_id.is_some() {
        let local_as = autonomous_system.map_or(0, |(asn, _)| asn);
        if let Some((_, nid)) = autonomous_system {
            consumed.mark(nid);
        }
        let mut bgp = BgpProcess::new(local_as);
        if let Some(rid) = rid_val {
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
        for (group_name, group) in bgp_groups {
            merge_bgp_group_into_process(&group_name, group, &mut bgp);
        }
        model.bgp_processes.push(bgp);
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
    nbr.remove_private_as |= group.remove_private_as;
    nbr.add_path_send |= group.add_path_send;
    nbr.add_path_receive |= group.add_path_receive;
    if nbr.peer_group.is_none() {
        nbr.peer_group = Some(group_name.to_string());
    }
}

fn emit_routing_options_globals(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    let router_id = model
        .bgp_processes
        .iter()
        .find_map(|p| p.router_id)
        .or_else(|| model.ospf_processes.iter().find_map(|p| p.router_id));
    if let Some(rid) = router_id {
        tree.add_child(
            tree.root,
            &format!("set routing-options router-id {rid}"),
            false,
            false,
        )?;
    }
    if let Some(bgp) = model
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
    crate::ospf_vrf_codecs::emit_junos_rib_groups(tree, model)?;
    crate::aaa_snmp_codecs::emit_junos_aaa_snmp(tree, model)?;
    Ok(())
}

fn emit_policy_options(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for pl in model.prefix_lists.values() {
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
    for cl in model.community_lists.values() {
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
    for ap in model.as_path_lists.values() {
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
    for pol in model.route_policies.values() {
        emit_policy_statement(tree, pol)?;
    }
    Ok(())
}

fn emit_policy_statement(tree: &mut Tree, pol: &RoutePolicy) -> Result<(), RenderError> {
    for (idx, stmt) in pol.statements.iter().enumerate() {
        let term = term_name_for_line(stmt.name.as_deref(), stmt.sequence, idx);
        let base = format!(
            "set policy-options policy-statement {} term {term}",
            pol.name
        );
        emit_policy_statement_term(tree, &base, stmt)?;
    }
    Ok(())
}

fn emit_policy_statement_term(
    tree: &mut Tree,
    base: &str,
    stmt: &RoutePolicyStatement,
) -> Result<(), RenderError> {
    for pl in &stmt.match_prefix_lists {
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
    if let Some(lp) = stmt.set_local_preference {
        tree.add_child(
            tree.root,
            &format!("{base} then local-preference {lp}"),
            false,
            false,
        )?;
    }
    if let Some(med) = stmt.set_metric {
        tree.add_child(
            tree.root,
            &format!("{base} then metric {med}"),
            false,
            false,
        )?;
    }
    if let Some(nh) = stmt.set_next_hop {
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
    for comm in &stmt.set_communities {
        tree.add_child(
            tree.root,
            &format!("{base} then community set {comm}"),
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
    for comm in &stmt.delete_communities {
        tree.add_child(
            tree.root,
            &format!("{base} then community delete {comm}"),
            false,
            false,
        )?;
    }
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
    if let Some(callee) = &stmt.call_policy {
        tree.add_child(
            tree.root,
            &format!("{base} from policy {callee}"),
            false,
            false,
        )?;
    }
    if stmt.continue_seq.is_some() {
        tree.add_child(tree.root, &format!("{base} then next term"), false, false)?;
    } else {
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
        let adv_key = ospf_advanced_key(&proc.vrf, &proc.process_id);
        if let Some(adv) = model.ospf_advanced.get(&adv_key) {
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
    if nbr.remove_private_as {
        tree.add_child(tree.root, &format!("{base} remove-private"), false, false)?;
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

#[derive(Default)]
struct JunosIsisIfaceBuilder {
    metric_l1: Option<u32>,
    metric_l2: Option<u32>,
    level1_disabled: bool,
    level2_disabled: bool,
    passive: bool,
    network_type: Option<IsisNetworkType>,
    authentication_key: Option<SecretValue>,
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
        iface.isis = Some(IsisInterfaceConfig {
            process_tag: Some(DEFAULT_VRF.to_string()),
            level,
            metric_l1: ib.metric_l1,
            metric_l2: ib.metric_l2,
            passive: ib.passive,
            network_type: ib.network_type,
            authentication_key: ib.authentication_key,
        });
    }

    model.isis_processes.push(proc);
}

fn emit_protocols_isis(tree: &mut Tree, model: &NeutralConfig) -> Result<(), RenderError> {
    for proc in &model.isis_processes {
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

    for iface in model.interfaces.values() {
        let Some(cfg) = &iface.isis else {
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
        if !emitted_attr {
            tree.add_child(tree.root, &base, false, false)?;
        }
    }

    Ok(())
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

#[allow(clippy::too_many_lines)]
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
            if !range.members.iter().any(|m| m == iface) {
                range.members.push((*iface).to_string());
            }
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

fn expand_interface_ranges(
    ranges: BTreeMap<String, JunosInterfaceRange>,
    pending_iface_vlans: &mut Vec<(String, String, NodeId, String)>,
    pending_native_vlans: &mut Vec<(String, String, NodeId, String)>,
    model: &mut NeutralConfig,
    consumed: &mut ConsumedNodes,
) {
    for range in ranges.into_values() {
        if range.members.is_empty() {
            continue;
        }
        for &nid in &range.node_ids {
            consumed.mark(nid);
        }
        for member in &range.members {
            if let Some((ref nv_tok, nid, ref line)) = range.phys_native_vlan {
                ensure_interface(model, member);
                pending_native_vlans.push((member.clone(), nv_tok.clone(), nid, line.clone()));
            }
            for (unit_str, unit_cfg) in &range.units {
                let logical_name = format!("{member}.{unit_str}");
                let iface = ensure_interface(model, &logical_name);
                if iface.switchport_mode.is_none()
                    && let Some(mode) = unit_cfg.switchport_mode
                {
                    iface.switchport_mode = Some(mode);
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
        if !iface.enabled || iface.ipv4_addresses.is_empty() {
            continue;
        }
        let iface_vrf = iface.vrf.as_deref().unwrap_or(DEFAULT_VRF);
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

fn lower_junos_rib_groups_defensive(
    rest: &[&str],
    line_text: &str,
    model: &mut NeutralConfig,
) -> bool {
    match rest {
        ["rib-groups", name] => {
            model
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
            model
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
            let normalized = ["rib-groups", *name, "export-rib", norm];
            crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(&normalized, line_text, model)
        }
        ["rib-groups", name, "import-rib", ribs @ ..] if !ribs.is_empty() => {
            let mut normalized: Vec<&str> = Vec::with_capacity(ribs.len() + 3);
            normalized.push("rib-groups");
            normalized.push(*name);
            normalized.push("import-rib");
            for &tok in ribs {
                let cleaned = tok.trim_matches(|c| c == '[' || c == ']');
                if !cleaned.is_empty() {
                    normalized.push(normalize_junos_master_rib(cleaned));
                }
            }
            if normalized.len() == 3 {
                model
                    .rib_groups
                    .entry((*name).to_string())
                    .or_insert_with(|| hier_config_ir::vrf_leak::RibGroup {
                        name: (*name).to_string(),
                        ..hier_config_ir::vrf_leak::RibGroup::default()
                    });
                true
            } else {
                crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(&normalized, line_text, model)
            }
        }
        ["rib-groups", name, "import-policy", pols @ ..] if !pols.is_empty() => {
            let rg = model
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
                model.structure_references.push(StructureRef {
                    target: StructureId::new(StructureKind::RoutePolicy, pol),
                    context: format!("routing-options rib-groups {name} import-policy"),
                    line_text: Some(line_text.to_string()),
                });
                recorded_any = true;
            }
            recorded_any
        }
        ["interface-routes", "rib-group", ..] => true,
        _ => crate::ospf_vrf_codecs::lower_junos_rib_group_tokens(rest, line_text, model),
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
                crate::firewall_codecs::lower_junos_security_tokens(
                    &base,
                    model,
                    &mut state.firewall,
                )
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
                crate::firewall_codecs::lower_junos_security_tokens(
                    &base,
                    model,
                    &mut state.firewall,
                )
            }
            ["then", "count"] => true,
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
            .defined_structures
            .insert(StructureId::new(StructureKind::FirewallPolicy, policy_name));
        model.zone_policies.push(Arc::new(rule));
    }
}

fn emit_junos_srx_address_exclusions(
    tree: &mut Tree,
    model: &NeutralConfig,
) -> Result<(), RenderError> {
    for rule in &model.zone_policies {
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
    for rule_arc in &mut model.zone_policies {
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
