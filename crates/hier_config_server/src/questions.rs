//! Complete verification question dispatch covering all declarative scenario questions,
//! specifier resolution, symbolic/concrete dataplane queries, and `NodeSpecifier` glob expansion.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use hier_config_dataplane::evpn::{
    verify_vxlan_underlay_reachability, verify_vxlan_underlay_reachability_with_inner_mtu,
};
use hier_config_dataplane::{
    BgpRouteConstraints, Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix,
    Ipv6Prefix as HsIpv6Prefix, MulticastPhase, PortRange as HsPortRange, RouteProtocol,
    SlaEvaluator, StartLocation, TcpFlags,
};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, RoutePolicyAction, RoutePolicyContext, StructureKind,
};
use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion, AnswerColumn,
    AnswerColumnType, AnswerRow, AnswerTable, BgpEdgesQuestion, BgpPeerConfigurationQuestion,
    BgpProcessConfigurationQuestion, BgpRibQuestion, BgpSessionCompatibilityQuestion,
    BgpSessionStatusQuestion, BidirectionalReachabilityQuestion, BidirectionalTracerouteQuestion,
    CompareFiltersQuestion, ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion,
    CompareSameNameQuestion, ControlPlaneSecurityQuestion, DefinedStructuresQuestion,
    DestinationReachabilityQuestion, DetectLoopsQuestion, EdgeType, EdgesQuestion,
    EigrpEdgesQuestion, EvpnL3VniPropertiesQuestion, EvpnMulticastSmetQuestion, EvpnRibQuestion,
    F5BigipVipConfigurationQuestion, FileParseStatusQuestion, FilterLineReachabilityQuestion,
    FilterTableQuestion, FindMatchingFilterLinesQuestion, FleetUnknownsSummaryQuestion,
    HeaderConstraint, InitIssuesQuestion, InterfaceMtuQuestion, InterfacePropertiesQuestion,
    IpOwnersQuestion, IpsecEdgesQuestion, IpsecSessionStatusQuestion, IsisEdgesQuestion,
    IsisProcessConfigQuestion, IsisSessionCompatibilityQuestion, Layer3EdgesQuestion,
    LinuxTcQosQuestion, LoopbackMultipathConsistencyQuestion, LpmRoutesQuestion,
    ManagementPostureQuestion, MlagPropertiesQuestion, MplsLfibQuestion, MplsTeTunnelsQuestion,
    MtuComparator, MulticastRpStatusQuestion, MulticastRpfAuditQuestion, MulticastTreeQuestion,
    MultipathConsistencyQuestion, MvpnPmsiStatusQuestion, NamedStructuresQuestion,
    NatRulesQuestion, NetworkAuditSuite, NfvChainsQuestion, NodePropertiesQuestion,
    OspfAreaConfigurationQuestion, OspfEdgesQuestion, OspfInterfaceConfigurationQuestion,
    OspfProcessConfigurationQuestion, OspfSessionCompatibilityQuestion, OutliersQuestion,
    ParseWarningQuestion, PolicyPathQuestion, PrefixTracerQuestion, ReachabilityQuestion,
    RecoverySloPolicy, ReferencedStructuresQuestion, ResiliencyProbeFlow,
    ResiliencyScannerQuestion, ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion,
    ResolveIpSpecifierQuestion, ResolveIpsOfLocationSpecifierQuestion,
    ResolveLocationSpecifierQuestion, ResolveNodeSpecifierQuestion, RouteLeakScenario,
    RouteLeakSimulationQuestion, RoutePolicyDirection, RoutesQuestion, SdWanPathsQuestion,
    SearchFiltersQuestion, SearchRoutePoliciesQuestion, SiteSymmetryQuestion,
    SnmpCommunityClientsQuestion, Srv6LocatorsQuestion, Srv6SidTableQuestion,
    Srv6TePoliciesQuestion, Srv6TiLfaBackupsQuestion, StpTopologyQuestion,
    SubnetMultipathConsistencyQuestion, SwitchedVlanPropertiesQuestion, TelemetryAndFlowQuestion,
    TestFiltersQuestion, TestRoutePoliciesQuestion, TiLfaBackupsQuestion, TracerouteQuestion,
    TransferBddValidationQuestion, UndefinedReferencesQuestion, UniqueIpAssignmentsQuestion,
    UnknownsLedgerQuestion, UnusedStructuresQuestion, UserProvidedLayer1EdgesQuestion,
    VendorExtensionsQuestion, ViConversionStatusQuestion, ViConversionWarningQuestion,
    ViModelQuestion, VirtualServersQuestion, VrrpHsrpPropertiesQuestion, VrrpPropertiesQuestion,
    VxlanEdgesQuestion, VxlanVniPropertiesQuestion, ZonePoliciesQuestion, parse_specifier,
    resolve_nodes,
};
use hier_config_topology::NetworkSnapshot;
use serde_json::Value;

use crate::datasets::LoadedDataset;
use crate::error::ServerError;

/// Lists all supported question names for UI autocomplete and MCP tool schemas.
pub const SUPPORTED_QUESTIONS: &[&str] = &[
    "a10_virtual_server_configuration",
    "aaa_authentication_login",
    "assertions",
    "audit_suite",
    "bgp_edges",
    "bgp_peer_configuration",
    "bgp_process_configuration",
    "bgp_rib",
    "bgp_session_compatibility",
    "bgp_session_status",
    "bidirectional_reachability",
    "bidirectional_traceroute",
    "compare_filters",
    "compare_peer_group_policies",
    "compare_route_policies",
    "compare_same_name",
    "control_plane_security",
    "defined_structures",
    "destination_reachability",
    "detect_loops",
    "eigrp_edges",
    "evpn_l3_vni_properties",
    "evpn_multicast_smet",
    "evpn_rib",
    "f5_bigip_vip_configuration",
    "file_parse_status",
    "filter_line_reachability",
    "filter_table",
    "find_matching_filter_lines",
    "fleet_unknowns_summary",
    "init_issues",
    "interface_mtu",
    "interface_properties",
    "ip_owners",
    "ipsec_edges",
    "ipsec_session_status",
    "isis_edges",
    "isis_process_config",
    "isis_session_compatibility",
    "layer1_edges",
    "layer2_edges",
    "layer2_summary_edges",
    "layer3_edges",
    "linux_tc_qos",
    "loopback_multipath_consistency",
    "lpm_routes",
    "management_posture",
    "mlag_properties",
    "modeling_coverage",
    "mpls_lfib",
    "mpls_te_tunnels",
    "multicast_rp_status",
    "multicast_rpf_audit",
    "multicast_tree",
    "multipath_consistency",
    "mvpn_pmsi_status",
    "named_structures",
    "nat_rules",
    "neutral_query",
    "nfv_chains",
    "node_properties",
    "ospf_area_configuration",
    "ospf_edges",
    "ospf_interface_configuration",
    "ospf_process_configuration",
    "ospf_session_compatibility",
    "ospf_session_status",
    "outliers",
    "parse_warning",
    "policy_path",
    "prefix_tracer",
    "reachability",
    "reachability_epistemic",
    "referenced_structures",
    "resiliency_issues",
    "resiliency_scanner",
    "resolve_filter_specifier",
    "resolve_interface_specifier",
    "resolve_ip_specifier",
    "resolve_ips_of_location_specifier",
    "resolve_location_specifier",
    "resolve_node_specifier",
    "route_leak_simulation",
    "routes",
    "sdwan_paths",
    "search_filters",
    "search_route_policies",
    "site_symmetry",
    "snmp_community_clients",
    "srv6_locators",
    "srv6_sid_table",
    "srv6_te_policies",
    "srv6_ti_lfa_backups",
    "stp_topology",
    "subnet_multipath_consistency",
    "switched_vlan_properties",
    "telemetry_and_flow",
    "test_filters",
    "test_filters_checked",
    "test_route_policies",
    "ti_lfa_backups",
    "traceroute",
    "traceroute_question",
    "transfer_bdd_validation",
    "undefined_references",
    "unique_ip_assignments",
    "unknowns_ledger",
    "unused_structures",
    "user_provided_layer1_edges",
    "vendor_extensions",
    "vi_conversion_status",
    "vi_conversion_warning",
    "vi_model",
    "virtual_servers",
    "vlan_properties",
    "vrrp_hsrp_properties",
    "vrrp_properties",
    "vxlan_edges",
    "vxlan_underlay_reachability",
    "vxlan_vni_properties",
    "zone_policies",
];

/// Matches a glob pattern supporting `*` and `?`.
pub(crate) fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Matches a single `*`/`?` glob token against `known`, falling back to case-insensitive matching
/// if no exact-case match is found.
pub(crate) fn match_glob_against(known: &[String], token: &str, matched: &mut BTreeSet<String>) {
    let before = matched.len();
    for name in known {
        if glob_matches(token, name) {
            matched.insert(name.clone());
        }
    }
    if matched.len() == before {
        let lower_tok = token.to_ascii_lowercase();
        for name in known {
            if glob_matches(&lower_tok, &name.to_ascii_lowercase()) {
                matched.insert(name.clone());
            }
        }
    }
}

/// Expands node filter patterns (globs like `leaf*`, `*core*`, `rtr-?`, comma-separated lists,
/// or Batfish `NodeSpecifier` expressions) against `snapshot`'s known device names.
#[must_use]
pub fn expand_node_patterns(snapshot: &NetworkSnapshot, raw_patterns: &[String]) -> Vec<String> {
    if raw_patterns.is_empty() {
        return Vec::new();
    }
    let known: Vec<String> = snapshot.devices().keys().cloned().collect();
    let mut matched = BTreeSet::new();

    for entry in raw_patterns {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        // If it looks like a full NodeSpecifier expression with set operators or regex, try it first.
        if (trimmed.starts_with('/')
            || trimmed.starts_with('@')
            || trimmed.contains('&')
            || trimmed.contains('\\'))
            && let Ok(expr) = parse_specifier(trimmed)
            && let Ok(resolved) = resolve_nodes(&expr, snapshot)
        {
            matched.extend(resolved);
            continue;
        }

        for token in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if token.contains('*') || token.contains('?') {
                match_glob_against(&known, token, &mut matched);
            } else if let Ok(expr) = parse_specifier(token)
                && let Ok(resolved) = resolve_nodes(&expr, snapshot)
                && !resolved.is_empty()
            {
                matched.extend(resolved);
            } else {
                matched.insert(token.to_string());
            }
        }
    }

    matched.into_iter().collect()
}

fn param_str<'a>(p: &'a Value, key: &str) -> Option<&'a str> {
    p.get(key).and_then(Value::as_str)
}

fn param_str_or<'a>(p: &'a Value, primary: &str, fallback: &str) -> Option<&'a str> {
    p.get(primary)
        .or_else(|| p.get(fallback))
        .and_then(Value::as_str)
}

fn param_bool(p: &Value, key: &str) -> Option<bool> {
    p.get(key).and_then(Value::as_bool)
}

fn param_int<T: TryFrom<u64>>(p: &Value, key: &str) -> Option<T> {
    p.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| T::try_from(v).ok())
}

fn param_str_list(p: &Value, key: &str) -> Vec<String> {
    match p.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn param_int_list<T: TryFrom<u64>>(p: &Value, key: &str) -> Vec<T> {
    match p.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_u64)
            .filter_map(|v| T::try_from(v).ok())
            .collect(),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| T::try_from(v).ok())
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

fn param_ip_list(p: &Value, key: &str) -> Vec<IpAddr> {
    param_str_list(p, key)
        .into_iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .collect()
}

fn parse_proto_num(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "icmp" => 1,
        "igmp" => 2,
        "tcp" => 6,
        "udp" => 17,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "icmpv6" => 58,
        "ospf" => 89,
        other => other.parse::<u8>().unwrap_or(6),
    }
}

fn parse_disposition(s: &str) -> FlowDisposition {
    match s.trim().to_ascii_uppercase().as_str() {
        "DENIED_IN" => FlowDisposition::DeniedIn,
        "DENIED_OUT" => FlowDisposition::DeniedOut,
        "NO_ROUTE" => FlowDisposition::NoRoute,
        "NULL_ROUTED" => FlowDisposition::NullRouted,
        "LOOP" => FlowDisposition::Loop,
        "NEIGHBOR_UNREACHABLE" => FlowDisposition::NeighborUnreachable,
        "DELIVERED_TO_SUBNET" => FlowDisposition::DeliveredToSubnet,
        "EXITS_NETWORK" => FlowDisposition::ExitsNetwork,
        "INSUFFICIENT_INFO" => FlowDisposition::InsufficientInfo,
        _ => FlowDisposition::Accepted,
    }
}

fn parse_route_protocol(s: &str) -> RouteProtocol {
    match s.trim().to_ascii_lowercase().as_str() {
        "connected" | "local" => RouteProtocol::Connected,
        "ospf" => RouteProtocol::Ospf,
        "bgp" | "ebgp" => RouteProtocol::Ebgp,
        "ibgp" => RouteProtocol::Ibgp,
        "isis" | "isis_l1" => RouteProtocol::IsisL1,
        "isis_l2" => RouteProtocol::IsisL2,
        "rip" => RouteProtocol::Rip,
        _ => RouteProtocol::Static,
    }
}

fn parse_param_or<T>(p: &Value, key: &str, default: &str, label: &str) -> Result<T, ServerError>
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    param_str(p, key)
        .unwrap_or(default)
        .parse::<T>()
        .map_err(|err| ServerError::BadRequest(format!("invalid {label}: {err}")))
}

fn answer_cols(specs: &[(&str, AnswerColumnType)]) -> Vec<AnswerColumn> {
    specs
        .iter()
        .map(|(name, ty)| AnswerColumn::new(*name, *ty))
        .collect()
}

fn parse_acl_action(s: &str) -> AclAction {
    if s.trim().eq_ignore_ascii_case("deny") {
        AclAction::Deny
    } else {
        AclAction::Permit
    }
}

fn parse_route_policy_action(s: &str) -> RoutePolicyAction {
    if s.trim().eq_ignore_ascii_case("deny") {
        RoutePolicyAction::Deny
    } else {
        RoutePolicyAction::Permit
    }
}

fn parse_route_policy_direction(s: &str) -> RoutePolicyDirection {
    if s.trim().eq_ignore_ascii_case("out") {
        RoutePolicyDirection::Out
    } else {
        RoutePolicyDirection::In
    }
}

fn parse_structure_kind(raw: &str) -> Option<StructureKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ipv4_acl" | "acl" => Some(StructureKind::Ipv4Acl),
        "ipv6_acl" => Some(StructureKind::Ipv6Acl),
        "prefix_list" => Some(StructureKind::PrefixList),
        "route_policy" | "route_map" => Some(StructureKind::RoutePolicy),
        "vrf" => Some(StructureKind::Vrf),
        "vlan" => Some(StructureKind::Vlan),
        "interface" => Some(StructureKind::Interface),
        "network_object_group" => Some(StructureKind::NetworkObjectGroup),
        "service_object_group" => Some(StructureKind::ServiceObjectGroup),
        "community_list" => Some(StructureKind::CommunityList),
        "as_path_access_list" => Some(StructureKind::AsPathAccessList),
        "nat_pool" => Some(StructureKind::NatPool),
        "pbr_policy" => Some(StructureKind::PbrPolicy),
        "security_zone" => Some(StructureKind::SecurityZone),
        "firewall_policy" => Some(StructureKind::FirewallPolicy),
        "lb_pool" => Some(StructureKind::LbPool),
        "virtual_server" => Some(StructureKind::VirtualServer),
        "nac_user_role" => Some(StructureKind::NacUserRole),
        "route_condition" => Some(StructureKind::RouteCondition),
        _ => None,
    }
}

fn parse_hs_prefix(spec: &str) -> Option<hier_config_dataplane::IpPrefix> {
    if let Ok(v4) = spec.parse::<hier_config_ir::Ipv4Prefix>() {
        return HsIpv4Prefix::new(v4.network(), v4.prefix_len())
            .ok()
            .map(hier_config_dataplane::IpPrefix::V4);
    }
    if let Ok(v6) = spec.parse::<hier_config_ir::Ipv6Prefix>() {
        return HsIpv6Prefix::new(v6.network(), v6.prefix_len())
            .ok()
            .map(hier_config_dataplane::IpPrefix::V6);
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(a) => HsIpv4Prefix::new(a, 32)
                .ok()
                .map(hier_config_dataplane::IpPrefix::V4),
            IpAddr::V6(a) => HsIpv6Prefix::new(a, 128)
                .ok()
                .map(hier_config_dataplane::IpPrefix::V6),
        };
    }
    None
}

fn parse_port_range(val: &Value) -> Option<HsPortRange> {
    if let Some(n) = val.as_u64().and_then(|v| u16::try_from(v).ok()) {
        return Some(HsPortRange::single(n));
    }
    if let Some(s) = val.as_str() {
        if let Some((lo, hi)) = s.split_once('-') {
            let l = lo.trim().parse::<u16>().ok()?;
            let h = hi.trim().parse::<u16>().ok()?;
            return HsPortRange::new(l, h).ok();
        }
        let p = s.trim().parse::<u16>().ok()?;
        return Some(HsPortRange::single(p));
    }
    if let Some(obj) = val.as_object() {
        let lo = obj
            .get("start")
            .or_else(|| obj.get("low"))
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())?;
        let hi = obj
            .get("end")
            .or_else(|| obj.get("high"))
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok())?;
        return HsPortRange::new(lo, hi).ok();
    }
    None
}

fn push_prefixes(p: &Value, keys: &[&str], out: &mut Vec<hier_config_dataplane::IpPrefix>) {
    for key in keys {
        out.extend(
            param_str_list(p, key)
                .iter()
                .filter_map(|s| parse_hs_prefix(s)),
        );
    }
}

fn push_port_ranges(p: &Value, keys: &[&str], out: &mut Vec<HsPortRange>) {
    for key in keys {
        match p.get(*key) {
            Some(Value::Array(arr)) => out.extend(arr.iter().filter_map(parse_port_range)),
            Some(other) => out.extend(parse_port_range(other)),
            None => {}
        }
    }
}

fn parse_header_constraint(p: &Value) -> HeaderConstraint {
    let mut hc = HeaderConstraint::any();
    push_prefixes(
        p,
        &["src_ips", "src_prefixes", "src_ip"],
        &mut hc.src_prefixes,
    );
    push_prefixes(
        p,
        &["dst_ips", "dst_prefixes", "dst_ip"],
        &mut hc.dst_prefixes,
    );
    for key in ["ip_protocols", "ip_protocol", "protocol"] {
        hc.ip_protocols
            .extend(param_str_list(p, key).iter().map(|s| parse_proto_num(s)));
    }
    push_port_ranges(p, &["src_ports", "src_port"], &mut hc.src_ports);
    push_port_ranges(p, &["dst_ports", "dst_port"], &mut hc.dst_ports);
    hc
}

fn parse_start_location(
    p: &Value,
    fallback_node: Option<&str>,
) -> Result<StartLocation, ServerError> {
    let node = param_str(p, "start_node")
        .or_else(|| param_str(p, "start"))
        .or(fallback_node)
        .ok_or_else(|| {
            ServerError::BadRequest("question requires 'start_node' parameter".to_string())
        })?;
    if let Some(iface) = param_str(p, "start_interface") {
        Ok(StartLocation::interface(node, iface))
    } else {
        let vrf = param_str(p, "start_vrf").unwrap_or(DEFAULT_VRF);
        Ok(StartLocation::node_vrf(node, vrf))
    }
}

fn parse_flow_from_params(p: &Value) -> Result<Flow, ServerError> {
    Ok(Flow {
        src_ip: parse_param_or(p, "src_ip", "192.0.2.1", "src_ip")?,
        dst_ip: parse_param_or(p, "dst_ip", "198.51.100.1", "dst_ip")?,
        ip_protocol: param_str_or(p, "ip_protocol", "protocol").map_or(6, parse_proto_num),
        src_port: param_int(p, "src_port").unwrap_or(54_321),
        dst_port: param_int(p, "dst_port").unwrap_or(443),
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    })
}

fn parse_route_policy_context(p: &Value) -> RoutePolicyContext {
    let prefix: IpPrefix = param_str(p, "prefix")
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            "10.0.0.0/8"
                .parse::<IpPrefix>()
                .unwrap_or_else(|_| unreachable!("static valid prefix"))
        });
    let mut ctx = RoutePolicyContext::new(prefix);
    if let Some(lp) = param_int(p, "local_preference") {
        ctx.local_preference = lp;
    }
    if let Some(med) = param_int(p, "med") {
        ctx.metric = med;
    }
    if let Some(nh) = param_str(p, "next_hop").and_then(|s| s.parse().ok()) {
        ctx.next_hop = Some(nh);
    }
    ctx.communities = param_str_list(p, "communities").into_iter().collect();
    ctx.as_path = param_int_list(p, "as_path");
    ctx
}

fn parse_bgp_route_constraints(p: &Value, key: &str) -> Option<BgpRouteConstraints> {
    let obj = p.get(key)?;
    Some(BgpRouteConstraints {
        required_communities: param_str_list(obj, "required_communities")
            .into_iter()
            .collect(),
        forbidden_communities: param_str_list(obj, "forbidden_communities")
            .into_iter()
            .collect(),
        ..BgpRouteConstraints::default()
    })
}

fn merge_answer_tables(name: &str, tables: Vec<AnswerTable>) -> AnswerTable {
    let mut iter = tables.into_iter();
    let Some(first) = iter.next() else {
        return AnswerTable::new(name, Vec::new());
    };
    let columns = first.columns().to_vec();
    let mut rows = first.rows().to_vec();
    for tbl in iter {
        rows.extend(tbl.rows().iter().cloned());
    }
    AnswerTable::new(name, columns).with_rows(rows)
}

fn bad_req(err: impl std::fmt::Display) -> ServerError {
    ServerError::BadRequest(err.to_string())
}

macro_rules! with_nonempty {
    ($rq:ident, $method:ident, $val:expr) => {{
        let v = $val;
        if !v.is_empty() {
            $rq = $rq.$method(v);
        }
    }};
}

macro_rules! with_some {
    ($rq:ident, $method:ident, $opt:expr) => {
        if let Some(v) = $opt {
            $rq = $rq.$method(v);
        }
    };
}

macro_rules! exec_nodes {
    ($q:expr, $nodes:expr, $target:expr) => {{
        let mut rq = $q;
        with_nonempty!(rq, with_nodes, $nodes);
        rq.execute($target)
    }};
}

macro_rules! with_opts {
    ($init:expr $(, nonempty $nm:ident($nv:expr))* $(, some $sm:ident($sv:expr))*) => {{
        let mut rq = $init;
        $(with_nonempty!(rq, $nm, $nv);)*
        $(with_some!(rq, $sm, $sv);)*
        rq
    }};
}

macro_rules! nodes_dispatch {
    ($q:expr, $nodes:expr, $target:expr, { $($($pat:literal)|+ => $ty:ident),+ $(,)? }) => {
        match $q.as_str() {
            $($($pat)|+ => return Ok(exec_nodes!($ty::new(), $nodes, $target)),)+
            _ => {}
        }
    };
}

fn default_audit_suite() -> NetworkAuditSuite {
    NetworkAuditSuite::new()
        .assert_no_forwarding_loops("no_forwarding_loops")
        .assert_zero_undefined_references("zero_undefined_references")
        .assert_no_shadowed_acls("no_shadowed_acls")
}

fn rib_nodes_param(
    snapshot: &NetworkSnapshot,
    mut nodes: Vec<String>,
    params: &Value,
) -> Vec<String> {
    if nodes.is_empty()
        && let Some(n) = param_str(params, "node")
    {
        nodes = expand_node_patterns(snapshot, &[n.to_string()]);
    }
    nodes
}

fn parse_structure_kinds(params: &Value) -> Vec<StructureKind> {
    param_str_list(params, "structure_kinds")
        .iter()
        .filter_map(|s| parse_structure_kind(s))
        .collect()
}

#[allow(clippy::cognitive_complexity)]
fn execute_reachability_with_globbing(
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    req_nodes: &[String],
    params: &Value,
    epistemic: bool,
) -> Result<AnswerTable, ServerError> {
    let mut headers = parse_header_constraint(params);

    // Expand optional dst_nodes glob patterns into destination prefixes if dst_prefixes not set.
    let dst_nodes = expand_node_patterns(snapshot, &param_str_list(params, "dst_nodes"));
    if !dst_nodes.is_empty() && headers.dst_prefixes.is_empty() {
        for dst_name in &dst_nodes {
            if let Some(dev) = snapshot.device(dst_name) {
                for iface in dev.neutral.interfaces.values() {
                    for v4 in iface.ipv4_addresses() {
                        if let Ok(hp) = HsIpv4Prefix::new(v4.network(), 32) {
                            headers
                                .dst_prefixes
                                .push(hier_config_dataplane::IpPrefix::V4(hp));
                        }
                    }
                    for v6 in iface.ipv6_addresses() {
                        if let Ok(hp) = HsIpv6Prefix::new(v6.network(), 128) {
                            headers
                                .dst_prefixes
                                .push(hier_config_dataplane::IpPrefix::V6(hp));
                        }
                    }
                }
            }
        }
    }

    // Collect source node patterns from src_nodes, start_node, start, req.nodes, or params.nodes.
    let mut raw_src_nodes = param_str_list(params, "src_nodes");
    if raw_src_nodes.is_empty() {
        if let Some(s) = param_str_or(params, "start_node", "start") {
            raw_src_nodes.push(s.to_string());
        } else if !req_nodes.is_empty() {
            raw_src_nodes.extend(req_nodes.iter().cloned());
        } else {
            raw_src_nodes = param_str_list(params, "nodes");
        }
    }

    let actions: Vec<FlowDisposition> = param_str_list(params, "actions")
        .iter()
        .map(|s| parse_disposition(s))
        .collect();
    let max_hops: Option<usize> = param_int(params, "max_hops");
    let max_bdd_nodes: Option<usize> = param_int(params, "max_bdd_nodes");
    let ignore_filters = param_bool(params, "ignore_filters").unwrap_or(false);
    let start_vrf = param_str(params, "start_vrf").unwrap_or(DEFAULT_VRF);
    let start_iface = param_str(params, "start_interface");

    let run_q = |start_loc: Option<StartLocation>| -> Result<AnswerTable, ServerError> {
        let mut q = ReachabilityQuestion::new().with_headers(headers.clone());
        with_some!(q, with_start_location, start_loc);
        with_nonempty!(q, with_actions, actions.clone());
        with_some!(q, with_max_hops, max_hops);
        with_some!(q, with_max_bdd_nodes, max_bdd_nodes);
        if ignore_filters {
            q = q.with_ignore_filters(true);
        }
        if epistemic {
            q.execute_with_epistemic(dataplane)
                .map(|(t, _)| t)
                .map_err(bad_req)
        } else {
            q.execute(dataplane).map_err(bad_req)
        }
    };

    if raw_src_nodes.is_empty() {
        return run_q(None);
    }

    let expanded_starts = expand_node_patterns(snapshot, &raw_src_nodes);
    if expanded_starts.is_empty() {
        return Ok(AnswerTable::new("reachability", Vec::new()));
    }

    let mut tables = Vec::with_capacity(expanded_starts.len());
    for node in expanded_starts {
        let loc = start_iface.map_or_else(
            || StartLocation::node_vrf(&node, start_vrf),
            |iface| StartLocation::interface(&node, iface),
        );
        tables.push(run_q(Some(loc))?);
    }
    Ok(merge_answer_tables("reachability", tables))
}

const MAX_SCOPED_QUESTION_DEVICES: usize = 60;
const DEFAULT_LAZY_NEUTRAL_QUERY_MAX_DEVICES: usize = 500;
const NEUTRAL_QUERY_SAMPLE_NODES_LIMIT: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSegment {
    Key(String),
    Wildcard,
    Index(usize),
}

fn parse_neutral_path(raw: &str) -> Result<Vec<PathSegment>, ServerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ServerError::BadRequest(
            "neutral_query requires a non-empty 'path' parameter (e.g. 'management.time_and_naming.ntp_servers[*].address')".to_string(),
        ));
    }

    let mut segments = Vec::new();
    for part in trimmed.split('.') {
        if part.is_empty() {
            return Err(ServerError::BadRequest(format!(
                "invalid neutral_query path '{trimmed}': empty segment"
            )));
        }
        if part == "*" {
            segments.push(PathSegment::Wildcard);
            continue;
        }
        let mut rest = part;
        if let Some(bracket_pos) = rest.find('[') {
            let prefix = &rest[..bracket_pos];
            if !prefix.is_empty() {
                if prefix == "*" {
                    segments.push(PathSegment::Wildcard);
                } else {
                    segments.push(PathSegment::Key(prefix.to_string()));
                }
            }
            rest = &rest[bracket_pos..];
            while !rest.is_empty() {
                let Some(after_open) = rest.strip_prefix('[') else {
                    return Err(ServerError::BadRequest(format!(
                        "invalid neutral_query path '{trimmed}': unexpected token '{rest}'"
                    )));
                };
                let Some(close_pos) = after_open.find(']') else {
                    return Err(ServerError::BadRequest(format!(
                        "invalid neutral_query path '{trimmed}': unclosed '['"
                    )));
                };
                let inner = after_open[..close_pos].trim();
                if inner == "*" {
                    segments.push(PathSegment::Wildcard);
                } else {
                    let idx = inner.parse::<usize>().map_err(|_| {
                        ServerError::BadRequest(format!(
                            "invalid neutral_query path '{trimmed}': expected '*' or non-negative integer inside '[...]', got '{inner}'"
                        ))
                    })?;
                    segments.push(PathSegment::Index(idx));
                }
                rest = &after_open[close_pos + 1..];
            }
        } else {
            segments.push(PathSegment::Key(part.to_string()));
        }
    }

    if segments.is_empty() {
        return Err(ServerError::BadRequest(
            "neutral_query requires a non-empty 'path' parameter".to_string(),
        ));
    }
    Ok(segments)
}

fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "secrets"
        || lower == "secret"
        || lower == "password"
        || lower == "psk"
        || lower == "passphrase"
        || lower == "private_key"
        || lower == "pre_shared_key"
        || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("_psk")
        || lower.ends_with("_passphrase")
}

fn append_key_path(base: &str, key: &str) -> String {
    if base.is_empty() {
        key.to_string()
    } else {
        format!("{base}.{key}")
    }
}

fn append_index_path(base: &str, idx: usize) -> String {
    format!("{base}[{idx}]")
}

fn format_leaf_value(val: &Value, redacted: bool) -> Option<String> {
    if redacted {
        return match val {
            Value::Null => None,
            _ => Some("<REDACTED>".to_string()),
        };
    }
    match val {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(_) | Value::Object(_) => serde_json::to_string(val).ok(),
    }
}

fn collect_neutral_matches(
    current: &Value,
    segments: &[PathSegment],
    resolved_path: &str,
    redacted: bool,
    out: &mut Vec<(String, String)>,
) {
    let Some((head, tail)) = segments.split_first() else {
        if let Some(rendered) = format_leaf_value(current, redacted) {
            out.push((resolved_path.to_string(), rendered));
        }
        return;
    };

    match head {
        PathSegment::Key(key) => {
            if let Value::Object(map) = current
                && let Some(next) = map.get(key)
            {
                let next_path = append_key_path(resolved_path, key);
                let next_redacted = redacted || is_secret_key(key);
                collect_neutral_matches(next, tail, &next_path, next_redacted, out);
            }
        }
        PathSegment::Wildcard => match current {
            Value::Object(map) => {
                for (k, v) in map {
                    let next_path = append_key_path(resolved_path, k);
                    let next_redacted = redacted || is_secret_key(k);
                    collect_neutral_matches(v, tail, &next_path, next_redacted, out);
                }
            }
            Value::Array(arr) => {
                for (idx, v) in arr.iter().enumerate() {
                    let next_path = append_index_path(resolved_path, idx);
                    collect_neutral_matches(v, tail, &next_path, redacted, out);
                }
            }
            _ => {}
        },
        PathSegment::Index(idx) => {
            if let Value::Array(arr) = current
                && let Some(v) = arr.get(*idx)
            {
                let next_path = append_index_path(resolved_path, *idx);
                collect_neutral_matches(v, tail, &next_path, redacted, out);
            }
        }
    }
}

enum ValueFilter {
    Regex(String),
    Substring(String),
}

impl ValueFilter {
    fn compile(raw: Option<&str>) -> Option<Self> {
        let trimmed = raw?.trim();
        if trimmed.is_empty() {
            return None;
        }
        if hier_config_core::regex_cache::regex(trimmed).is_some() {
            Some(Self::Regex(trimmed.to_string()))
        } else {
            Some(Self::Substring(trimmed.to_ascii_lowercase()))
        }
    }

    fn matches(&self, candidate: &str) -> bool {
        match self {
            Self::Regex(pat) => {
                hier_config_core::regex_cache::regex(pat).is_some_and(|re| re.is_match(candidate))
            }
            Self::Substring(needle) => candidate.to_ascii_lowercase().contains(needle),
        }
    }
}

fn param_bool_flexible(p: &Value, key: &str) -> bool {
    match p.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        ),
        Some(Value::Number(n)) => n.as_u64().is_some_and(|v| v != 0),
        _ => false,
    }
}

fn param_usize_flexible(p: &Value, key: &str) -> Option<usize> {
    match p.get(key) {
        Some(Value::Number(n)) => n.as_u64().and_then(|v| usize::try_from(v).ok()),
        Some(Value::String(s)) => s.trim().parse::<usize>().ok(),
        _ => None,
    }
}

fn match_regex_against(known: &[String], pattern: &str, matched: &mut BTreeSet<String>) {
    if let Some(re) = hier_config_core::regex_cache::regex(pattern) {
        for name in known {
            if re.is_match(name) {
                matched.insert(name.clone());
            }
        }
    }
}

fn match_single_node_token(known: &[String], token: &str, matched: &mut BTreeSet<String>) {
    let before = matched.len();
    if let Some(inner) = token
        .strip_prefix('/')
        .and_then(|s| s.strip_suffix('/'))
        .filter(|s| !s.is_empty())
    {
        match_regex_against(known, inner, matched);
        return;
    }
    if token.contains('*') || token.contains('?') {
        match_glob_against(known, token, matched);
    } else if known.iter().any(|n| n == token) {
        matched.insert(token.to_string());
    } else {
        for name in known {
            if name.eq_ignore_ascii_case(token) {
                matched.insert(name.clone());
            }
        }
    }
    if matched.len() == before {
        match_regex_against(known, token, matched);
    }
}

fn match_neutral_query_nodes(known: &[String], raw_patterns: &[String]) -> Vec<String> {
    let mut matched = BTreeSet::new();
    for entry in raw_patterns {
        for token in entry
            .trim()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match_single_node_token(known, token, &mut matched);
        }
    }
    matched.into_iter().collect()
}

fn build_neutral_distinct_table(raw_matches: Vec<(String, String, String)>) -> AnswerTable {
    let mut grouped: BTreeMap<String, (BTreeSet<String>, u64)> = BTreeMap::new();
    for (node, _path, val) in raw_matches {
        let entry = grouped.entry(val).or_default();
        entry.0.insert(node);
        entry.1 += 1;
    }

    let mut ranked: Vec<(String, BTreeSet<String>, u64)> = grouped
        .into_iter()
        .map(|(val, (devs, count))| (val, devs, count))
        .collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

    let columns = answer_cols(&[
        ("Value", AnswerColumnType::String),
        ("DeviceCount", AnswerColumnType::Integer),
        ("MatchCount", AnswerColumnType::Integer),
        ("SampleNodes", AnswerColumnType::String),
    ]);
    let mut table = AnswerTable::new("neutral_query", columns);
    for (val, devs, match_count) in ranked {
        let dev_count = devs.len();
        let sample: Vec<&String> = devs.iter().take(NEUTRAL_QUERY_SAMPLE_NODES_LIMIT).collect();
        let mut sample_str = sample
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if dev_count > NEUTRAL_QUERY_SAMPLE_NODES_LIMIT {
            use std::fmt::Write as _;
            let _ = write!(
                sample_str,
                " (+{} more)",
                dev_count - NEUTRAL_QUERY_SAMPLE_NODES_LIMIT
            );
        }
        table.push_row(
            AnswerRow::new()
                .with_value("Value", val)
                .with_value("DeviceCount", dev_count as u64)
                .with_value("MatchCount", match_count)
                .with_value("SampleNodes", sample_str),
        );
    }
    table
}

fn execute_neutral_query(
    dataset: &LoadedDataset,
    raw_nodes: &[String],
    params: &Value,
) -> Result<AnswerTable, ServerError> {
    let path_str = param_str(params, "path").unwrap_or("");
    let segments = parse_neutral_path(path_str)?;
    let value_filter = ValueFilter::compile(param_str(params, "value_filter"));
    let distinct = param_bool_flexible(params, "distinct");
    let max_devices = param_usize_flexible(params, "max_devices");

    let (snapshot, target_nodes): (Arc<NetworkSnapshot>, Vec<String>) = if dataset
        .is_large_lazy_fleet()
    {
        let known = dataset.device_names();
        if raw_nodes.is_empty() {
            let Some(cap) = max_devices.filter(|&c| c > 0) else {
                return Err(ServerError::BadRequest(format!(
                    "snapshot '{}' has {} lazy devices; specify 'nodes' (e.g. 'ar-*' or a regex) or explicit 'max_devices' (e.g. 200) to run 'neutral_query' without hydrating the full fleet",
                    dataset.id,
                    dataset.device_count()
                )));
            };
            let selected: Vec<String> = known.into_iter().take(cap).collect();
            let scoped = dataset.build_scoped_snapshot(&selected)?;
            (Arc::new(scoped), selected)
        } else {
            let cap = max_devices
                .filter(|&c| c > 0)
                .unwrap_or(DEFAULT_LAZY_NEUTRAL_QUERY_MAX_DEVICES);
            let mut matched = match_neutral_query_nodes(&known, raw_nodes);
            matched.truncate(cap);
            if matched.is_empty() {
                return Ok(empty_neutral_query_table(distinct));
            }
            let scoped = dataset.build_scoped_snapshot(&matched)?;
            (Arc::new(scoped), matched)
        }
    } else {
        let snap = dataset.snapshot()?;
        let known: Vec<String> = snap.devices().keys().cloned().collect();
        let mut selected = if raw_nodes.is_empty() {
            known
        } else {
            match_neutral_query_nodes(&known, raw_nodes)
        };
        if let Some(cap) = max_devices.filter(|&c| c > 0) {
            selected.truncate(cap);
        }
        (snap, selected)
    };

    let mut raw_matches: Vec<(String, String, String)> = Vec::new();
    for node_name in &target_nodes {
        let Some(dev) = snapshot.device(node_name) else {
            continue;
        };
        let neutral_val = serde_json::to_value(&dev.neutral).map_err(|err| {
            ServerError::Internal(format!("neutral config serialization failed: {err}"))
        })?;
        let mut device_matches = Vec::new();
        collect_neutral_matches(&neutral_val, &segments, "", false, &mut device_matches);
        for (resolved_path, rendered_val) in device_matches {
            if value_filter
                .as_ref()
                .is_none_or(|flt| flt.matches(&rendered_val))
            {
                raw_matches.push((node_name.clone(), resolved_path, rendered_val));
            }
        }
    }

    if distinct {
        return Ok(build_neutral_distinct_table(raw_matches));
    }

    let columns = answer_cols(&[
        ("Node", AnswerColumnType::String),
        ("Path", AnswerColumnType::String),
        ("Value", AnswerColumnType::String),
    ]);
    let rows = raw_matches
        .into_iter()
        .map(|(node, path, val)| {
            AnswerRow::new()
                .with_value("Node", node)
                .with_value("Path", path)
                .with_value("Value", val)
        })
        .collect();
    Ok(AnswerTable::new("neutral_query", columns).with_rows(rows))
}

fn empty_neutral_query_table(distinct: bool) -> AnswerTable {
    let columns = if distinct {
        answer_cols(&[
            ("Value", AnswerColumnType::String),
            ("DeviceCount", AnswerColumnType::Integer),
            ("MatchCount", AnswerColumnType::Integer),
            ("SampleNodes", AnswerColumnType::String),
        ])
    } else {
        answer_cols(&[
            ("Node", AnswerColumnType::String),
            ("Path", AnswerColumnType::String),
            ("Value", AnswerColumnType::String),
        ])
    };
    AnswerTable::new("neutral_query", columns)
}

fn lazy_inventory_answer_table(dataset: &LoadedDataset, q: &str) -> Option<AnswerTable> {
    let summaries = dataset.lazy_device_summaries();
    match q {
        "node_properties" | "file_parse_status" | "vi_conversion_status" => {
            let cols = answer_cols(&[
                ("node", AnswerColumnType::String),
                ("platform", AnswerColumnType::String),
                ("site", AnswerColumnType::String),
                ("role", AnswerColumnType::String),
                ("status", AnswerColumnType::String),
            ]);
            let rows = summaries
                .into_iter()
                .map(|s| {
                    AnswerRow::new()
                        .with_value("node", s.id)
                        .with_value(
                            "platform",
                            s.platform.unwrap_or_else(|| "Generic".to_string()),
                        )
                        .with_value("site", s.site)
                        .with_value("role", s.role)
                        .with_value("status", "LAZY_DISCOVERED")
                })
                .collect();
            Some(AnswerTable::new(q, cols).with_rows(rows))
        }
        "fleet_unknowns_summary" => {
            let stats = dataset.lazy_stats();
            let cols = answer_cols(&[
                ("total_devices", AnswerColumnType::Integer),
                ("hydrated_devices", AnswerColumnType::Integer),
                ("mode", AnswerColumnType::String),
            ]);
            let row = AnswerRow::new()
                .with_value("total_devices", stats.total_devices as u64)
                .with_value("hydrated_devices", stats.hydrated_devices as u64)
                .with_value("mode", "lazy_overview");
            Some(AnswerTable::new(q, cols).with_rows(vec![row]))
        }
        _ => None,
    }
}

/// Dispatches ANY supported verification question against `dataset` with full
/// `NodeSpecifier` glob expansion and cached snapshot/dataplane reuse.
///
/// For large lazy file-backed fleets (`> 120` devices), node-filtered queries hydrate
/// **only** the matched devices (capped at 60), inventory questions return zero-hydration
/// metadata tables, and unscoped dataplane queries return fast actionable guidance.
///
/// # Errors
///
/// Returns [`ServerError::BadRequest`] for unknown questions or invalid parameters.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub fn dispatch_question(
    dataset: &LoadedDataset,
    question: &str,
    req_nodes: &[String],
    params: &Value,
) -> Result<AnswerTable, ServerError> {
    let q = question.trim().to_ascii_lowercase();

    // Combine top-level `req.nodes` and `params.nodes` before touching full-fleet hydration.
    let raw_nodes = if req_nodes.is_empty() {
        param_str_list(params, "nodes")
    } else {
        req_nodes.to_vec()
    };

    if q == "neutral_query" {
        return execute_neutral_query(dataset, &raw_nodes, params);
    }

    let mut scope_candidates = raw_nodes.clone();
    if scope_candidates.is_empty() {
        for key in ["node", "start_node", "start"] {
            if let Some(n) = param_str(params, key).filter(|s| !s.trim().is_empty()) {
                scope_candidates.push(n.to_string());
            }
        }
        scope_candidates.extend(param_str_list(params, "src_nodes"));
    }

    let mut is_scoped_lazy = false;
    let snapshot: Arc<NetworkSnapshot> = if dataset.is_large_lazy_fleet() {
        if scope_candidates.is_empty() {
            if let Some(tbl) = lazy_inventory_answer_table(dataset, &q) {
                return Ok(tbl);
            }
            return Err(ServerError::BadRequest(format!(
                "snapshot '{}' has {} lazy devices; provide a node filter (e.g. 'site01-*' or a hostname, max {} devices) to run '{}' without hydrating the full fleet",
                dataset.id,
                dataset.device_count(),
                MAX_SCOPED_QUESTION_DEVICES,
                q
            )));
        }
        let mut matched = dataset.match_device_names(&scope_candidates);
        if matched.is_empty() {
            return Ok(AnswerTable::new(&q, Vec::new()));
        }
        matched.truncate(MAX_SCOPED_QUESTION_DEVICES);
        is_scoped_lazy = true;
        Arc::new(dataset.build_scoped_snapshot(&matched)?)
    } else {
        dataset.snapshot()?
    };

    let nodes = expand_node_patterns(&snapshot, &raw_nodes);
    let vrfs = param_str_list(params, "vrfs");
    let vnis: Vec<u32> = param_int_list(params, "vnis");
    let vips = param_ip_list(params, "vips");
    let structure_types = param_str_list(params, "structure_types");
    let names = param_str_list(params, "names");
    let first_node = snapshot.devices().keys().next().map(String::as_str);

    macro_rules! resolve_q {
        ($ty:ident, $key:literal, $def:literal) => {
            return $ty::new(param_str_or(params, $key, "specifier").unwrap_or($def))
                .execute(&snapshot)
                .map_err(bad_req)
        };
        ($ty:ident, $key:literal, $def:literal, with_nodes) => {{
            return with_opts!(
                $ty::new(param_str_or(params, $key, "specifier").unwrap_or($def)),
                some with_nodes(param_str(params, "nodes"))
            )
            .execute(&snapshot)
            .map_err(bad_req);
        }};
    }
    macro_rules! struct_types_q {
        ($ty:ident) => {
            return Ok(with_opts!(
                $ty::new(),
                nonempty with_nodes(nodes),
                nonempty with_structure_types(structure_types),
                nonempty with_names(names)
            )
            .execute(&snapshot))
        };
    }
    macro_rules! struct_kinds_q {
        ($ty:ident) => {
            return Ok(with_opts!(
                $ty::new(),
                nonempty with_nodes(nodes),
                nonempty with_structure_kinds(parse_structure_kinds(params))
            )
            .execute(&snapshot))
        };
    }

    // Snapshot-only questions (no Dataplane convergence needed)
    nodes_dispatch!(q, nodes, &snapshot, {
        "node_properties" => NodePropertiesQuestion,
        "bgp_peer_configuration" => BgpPeerConfigurationQuestion,
        "bgp_process_configuration" => BgpProcessConfigurationQuestion,
        "ospf_process_configuration" => OspfProcessConfigurationQuestion,
        "ospf_area_configuration" => OspfAreaConfigurationQuestion,
        "ospf_interface_configuration" => OspfInterfaceConfigurationQuestion,
        "nat_rules" => NatRulesQuestion,
        "unknowns_ledger" | "unknowns" => UnknownsLedgerQuestion,
        "aaa_authentication_login" => AaaAuthenticationLoginQuestion,
        "file_parse_status" => FileParseStatusQuestion,
        "init_issues" => InitIssuesQuestion,
        "parse_warning" => ParseWarningQuestion,
        "vi_conversion_status" => ViConversionStatusQuestion,
        "vi_conversion_warning" => ViConversionWarningQuestion,
        "user_provided_layer1_edges" => UserProvidedLayer1EdgesQuestion,
        "vi_model" => ViModelQuestion,
        "layer3_edges" | "l3_edges" => Layer3EdgesQuestion,
    });
    match q.as_str() {
        "resolve_node_specifier" => resolve_q!(ResolveNodeSpecifierQuestion, "nodes", ".*"),
        "resolve_interface_specifier" => {
            resolve_q!(
                ResolveInterfaceSpecifierQuestion,
                "interfaces",
                ".*",
                with_nodes
            );
        }
        "resolve_ip_specifier" => resolve_q!(ResolveIpSpecifierQuestion, "ips", "0.0.0.0/0"),
        "resolve_filter_specifier" => {
            resolve_q!(
                ResolveFilterSpecifierQuestion,
                "filters",
                "/.*/",
                with_nodes
            );
        }
        "resolve_location_specifier" => {
            resolve_q!(ResolveLocationSpecifierQuestion, "locations", "/.*/");
        }
        "resolve_ips_of_location_specifier" => {
            resolve_q!(ResolveIpsOfLocationSpecifierQuestion, "locations", "/.*/");
        }
        "interface_properties" | "interfaces" => {
            return Ok(with_opts!(
                InterfacePropertiesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_interfaces(param_str_list(params, "interfaces")),
                nonempty with_vrfs(vrfs),
                some with_only_active(param_bool(params, "only_active").filter(|&b| b))
            )
            .execute(&snapshot));
        }
        "interface_mtu" => {
            let mtu_bytes: u32 = param_int(params, "mtu_bytes").unwrap_or(1500);
            let cmp = MtuComparator::parse(param_str(params, "comparator").unwrap_or("<"))
                .map_err(bad_req)?;
            return Ok(exec_nodes!(
                InterfaceMtuQuestion::new(mtu_bytes, cmp),
                nodes,
                &snapshot
            ));
        }
        "switched_vlan_properties" | "vlan_properties" => {
            return Ok(with_opts!(
                SwitchedVlanPropertiesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_vlans(param_int_list::<u16>(params, "vlans"))
            )
            .execute(&snapshot));
        }
        "evpn_l3_vni_properties" => {
            return Ok(with_opts!(
                EvpnL3VniPropertiesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_vnis(vnis)
            )
            .execute(&snapshot));
        }
        "vrrp_properties" => {
            return Ok(with_opts!(
                VrrpPropertiesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_interfaces(param_str_list(params, "interfaces")),
                nonempty with_virtual_addresses(param_ip_list(params, "virtual_addresses")),
                some with_exclude_shut_interfaces(param_bool(params, "exclude_shut_interfaces"))
            )
            .execute(&snapshot));
        }
        "filter_line_reachability" | "shadowed_rules" => {
            return with_opts!(
                FilterLineReachabilityQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            )
            .execute(&snapshot)
            .map_err(bad_req);
        }
        "search_filters" => {
            let action = parse_acl_action(param_str(params, "action").unwrap_or("permit"));
            return with_opts!(
                SearchFiltersQuestion::new(action).with_headers(parse_header_constraint(params)),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            )
            .execute(&snapshot)
            .map_err(bad_req);
        }
        "compare_filters" => {
            return with_opts!(
                CompareFiltersQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters")),
                some with_reference_filter(param_str(params, "reference_filter"))
            )
            .execute_same_snapshot(&snapshot)
            .map_err(bad_req);
        }
        "find_matching_filter_lines" => {
            return with_opts!(
                FindMatchingFilterLinesQuestion::new()
                    .with_headers(parse_header_constraint(params)),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters"))
            )
            .execute(&snapshot)
            .map_err(bad_req);
        }
        "test_filters" | "test_filters_checked" => {
            return Ok(with_opts!(
                TestFiltersQuestion::new(parse_flow_from_params(params)?),
                nonempty with_nodes(nodes),
                nonempty with_filters(param_str_list(params, "filters"))
            )
            .execute(&snapshot));
        }
        "search_route_policies" => {
            let input =
                parse_bgp_route_constraints(params, "input_constraints").unwrap_or_default();
            let action = parse_route_policy_action(param_str(params, "action").unwrap_or("permit"));
            return Ok(with_opts!(
                SearchRoutePoliciesQuestion::new(input, action),
                nonempty with_nodes(nodes),
                nonempty with_policies(param_str_list(params, "policies")),
                some with_output_constraints(parse_bgp_route_constraints(params, "output_constraints")),
                some with_violated_output_constraints(parse_bgp_route_constraints(params, "violated_output_constraints"))
            )
            .execute(&snapshot));
        }
        "compare_route_policies" => {
            return Ok(with_opts!(
                CompareRoutePoliciesQuestion::new(
                    param_str(params, "policy_a").unwrap_or(""),
                    param_str(params, "policy_b").unwrap_or(""),
                ),
                nonempty with_nodes(nodes),
                some with_input_constraints(parse_bgp_route_constraints(params, "input_constraints"))
            )
            .execute(&snapshot));
        }
        "compare_peer_group_policies" => {
            let dir = parse_route_policy_direction(param_str(params, "direction").unwrap_or("in"));
            return Ok(with_opts!(
                ComparePeerGroupPoliciesQuestion::new(
                    param_str(params, "peer_group_a").unwrap_or(""),
                    param_str(params, "peer_group_b").unwrap_or(""),
                    dir,
                ),
                nonempty with_nodes(nodes),
                some with_input_constraints(parse_bgp_route_constraints(params, "input_constraints"))
            )
            .execute(&snapshot));
        }
        "test_route_policies" => {
            let dir = parse_route_policy_direction(param_str(params, "direction").unwrap_or("in"));
            return Ok(with_opts!(
                TestRoutePoliciesQuestion::new(parse_route_policy_context(params))
                    .with_direction(dir),
                nonempty with_nodes(nodes),
                nonempty with_policies(param_str_list(params, "policies"))
            )
            .execute(&snapshot));
        }
        "transfer_bdd_validation" => {
            return Ok(with_opts!(
                TransferBddValidationQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_policies(param_str_list(params, "policies")),
                some with_retain_all_paths(param_bool(params, "retain_all_paths")),
                some with_seed(params.get("seed").and_then(Value::as_u64))
            )
            .execute(&snapshot));
        }
        "zone_policies" => {
            return Ok(with_opts!(
                ZonePoliciesQuestion::new(),
                some with_node(param_str(params, "node").or_else(|| nodes.first().map(String::as_str))),
                some with_src_zone(param_str(params, "src_zone")),
                some with_dst_zone(param_str(params, "dst_zone")),
                some with_action(param_str(params, "action").map(parse_acl_action))
            )
            .execute(&snapshot));
        }
        "control_plane_security" => {
            return Ok(with_opts!(
                ControlPlaneSecurityQuestion::new(),
                nonempty with_nodes(nodes),
                some with_require_max_prefix_on_ibgp(param_bool(params, "require_max_prefix_on_ibgp")),
                some with_require_auth_on_ibgp(param_bool(params, "require_auth_on_ibgp")),
                some with_check_copp(param_bool(params, "check_copp"))
            )
            .execute_table(&snapshot));
        }
        "site_symmetry" => {
            let site_map = params
                .get("site_map")
                .and_then(Value::as_object)
                .map(|obj| {
                    obj.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect::<BTreeMap<_, _>>()
                });
            return Ok(with_opts!(
                SiteSymmetryQuestion::new(),
                nonempty with_nodes(nodes),
                some with_site_map(site_map),
                some with_site_delimiter(param_str(params, "site_delimiter")),
                some with_snowflake_max_size(param_int::<usize>(params, "snowflake_max_size"))
            )
            .execute(&snapshot)
            .to_answer_table());
        }
        "unused_structures" => struct_kinds_q!(UnusedStructuresQuestion),
        "undefined_references" => struct_kinds_q!(UndefinedReferencesQuestion),
        "defined_structures" => struct_types_q!(DefinedStructuresQuestion),
        "referenced_structures" => struct_types_q!(ReferencedStructuresQuestion),
        "named_structures" => struct_types_q!(NamedStructuresQuestion),
        "compare_same_name" => struct_types_q!(CompareSameNameQuestion),
        "fleet_unknowns_summary" => {
            return Ok(FleetUnknownsSummaryQuestion::new()
                .with_include_benign(param_bool(params, "include_benign").unwrap_or(false))
                .execute(&snapshot));
        }
        "outliers" => {
            return Ok(with_opts!(
                OutliersQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_properties(param_str_list(params, "properties")),
                nonempty with_structure_types(structure_types),
                some with_hypothesis(param_str(params, "hypothesis"))
            )
            .execute(&snapshot));
        }
        "management_posture" => {
            return Ok(ManagementPostureQuestion {
                nodes,
                failures_only: param_bool(params, "failures_only").unwrap_or(false),
            }
            .evaluate(&snapshot));
        }
        "telemetry_and_flow" => return Ok(TelemetryAndFlowQuestion { nodes }.evaluate(&snapshot)),
        "vendor_extensions" => return Ok(VendorExtensionsQuestion { nodes }.evaluate(&snapshot)),
        "snmp_community_clients" => {
            return Ok(with_opts!(
                SnmpCommunityClientsQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_communities(param_str_list(params, "communities"))
            )
            .execute(&snapshot));
        }
        "modeling_coverage" => {
            let summary = snapshot.modeling_coverage();
            let columns = answer_cols(&[
                ("device", AnswerColumnType::String),
                ("platform", AnswerColumnType::String),
                ("total_lines", AnswerColumnType::Integer),
                ("residual_lines", AnswerColumnType::Integer),
                ("modeled_lines", AnswerColumnType::Integer),
                ("coverage_pct", AnswerColumnType::String),
            ]);
            let rows = summary
                .devices
                .iter()
                .map(|d| {
                    AnswerRow::new()
                        .with_value("device", d.device.clone())
                        .with_value("platform", d.platform.clone())
                        .with_value("total_lines", d.total_lines as u64)
                        .with_value("residual_lines", d.residual_lines as u64)
                        .with_value("modeled_lines", d.modeled_lines as u64)
                        .with_value("coverage_pct", format!("{:.2}", d.coverage_pct))
                })
                .collect();
            return Ok(AnswerTable::new("modeling_coverage", columns).with_rows(rows));
        }
        _ => {}
    }

    // Dataplane-backed questions
    let dataplane: Arc<Dataplane> = if is_scoped_lazy {
        Arc::new(Dataplane::from_snapshot(&snapshot))
    } else {
        dataset.dataplane()?
    };
    macro_rules! dp_nodes_and {
        ($ty:ident, $method:ident, $val:expr) => {
            with_opts!($ty::new(), nonempty with_nodes(nodes), nonempty $method($val))
                .execute(&dataplane)
        };
    }
    macro_rules! dp_multipath {
        ($ty:ident) => {{
            let start = params
                .get("start_node")
                .map(|_| parse_start_location(params, first_node))
                .transpose()?;
            let targets = expand_node_patterns(&snapshot, &param_str_list(params, "target_nodes"));
            with_opts!(
                $ty::new(),
                nonempty with_target_nodes(if targets.is_empty() { nodes } else { targets }),
                some with_start_location(start),
                some with_max_hops(param_int::<usize>(params, "max_hops")),
                some with_max_bdd_nodes(param_int::<usize>(params, "max_bdd_nodes"))
            )
            .execute(&dataplane)
            .map_err(bad_req)?
        }};
    }

    nodes_dispatch!(q, nodes, &dataplane, {
        "bgp_session_compatibility" | "bgp_sessions" => BgpSessionCompatibilityQuestion,
        "ospf_session_compatibility" | "ospf_session_status" | "ospf_sessions" => OspfSessionCompatibilityQuestion,
        "isis_session_compatibility" | "isis_sessions" => IsisSessionCompatibilityQuestion,
        "isis_edges" => IsisEdgesQuestion,
        "isis_process_config" => IsisProcessConfigQuestion,
        "eigrp_edges" => EigrpEdgesQuestion,
        "mpls_lfib" => MplsLfibQuestion,
        "ti_lfa_backups" => TiLfaBackupsQuestion,
        "mpls_te_tunnels" => MplsTeTunnelsQuestion,
        "srv6_locators" => Srv6LocatorsQuestion,
        "srv6_sid_table" => Srv6SidTableQuestion,
        "srv6_te_policies" => Srv6TePoliciesQuestion,
        "srv6_ti_lfa_backups" => Srv6TiLfaBackupsQuestion,
        "multicast_rpf_audit" => MulticastRpfAuditQuestion,
        "multicast_rp_status" => MulticastRpStatusQuestion,
        "mvpn_pmsi_status" => MvpnPmsiStatusQuestion,
        "evpn_multicast_smet" => EvpnMulticastSmetQuestion,
        "mlag_properties" | "mlag" => MlagPropertiesQuestion,
        "vrrp_hsrp_properties" | "vrrp_hsrp" => VrrpHsrpPropertiesQuestion,
        "ipsec_edges" => IpsecEdgesQuestion,
        "nfv_chains" => NfvChainsQuestion,
    });

    let table = match q.as_str() {
        "routes" => {
            let protos: Vec<RouteProtocol> = param_str_list(params, "protocols")
                .iter()
                .map(|s| parse_route_protocol(s))
                .collect();
            let prefix = param_str(params, "prefix")
                .map(|pfx| {
                    pfx.parse()
                        .map_err(|e| ServerError::BadRequest(format!("invalid prefix '{pfx}': {e}")))
                })
                .transpose()?;
            with_opts!(
                RoutesQuestion::new(),
                nonempty with_nodes(nodes),
                nonempty with_vrfs(vrfs),
                nonempty with_protocols(protos),
                some with_prefix(prefix),
                some with_limit(param_int::<usize>(params, "limit"))
            )
            .execute(&dataplane)
        }
        "lpm_routes" => with_opts!(
            LpmRoutesQuestion::new(parse_param_or(params, "ip", "0.0.0.0", "ip")?),
            nonempty with_nodes(nodes),
            nonempty with_vrfs(vrfs)
        )
        .execute(&dataplane),
        "prefix_tracer" => with_opts!(
            PrefixTracerQuestion::new(parse_param_or(params, "prefix", "0.0.0.0/0", "prefix")?),
            nonempty with_nodes(nodes),
            nonempty with_vrfs(vrfs)
        )
        .execute(&dataplane),
        "bgp_rib" => {
            let mut rib_vrfs = vrfs;
            if rib_vrfs.is_empty()
                && let Some(v) = param_str(params, "vrf")
            {
                rib_vrfs.push(v.to_string());
            }
            with_opts!(
                BgpRibQuestion::new(),
                nonempty with_nodes(rib_nodes_param(&snapshot, nodes, params)),
                nonempty with_vrfs(rib_vrfs)
            )
            .execute(&dataplane)
        }
        "evpn_rib" => with_opts!(
            EvpnRibQuestion::new(),
            nonempty with_nodes(rib_nodes_param(&snapshot, nodes, params)),
            nonempty with_vnis(vnis),
            nonempty with_route_types(param_str_list(params, "route_types"))
        )
        .execute(&dataplane),
        "bgp_session_status" => dp_nodes_and!(BgpSessionStatusQuestion, with_status, param_str_list(params, "status")),
        "bgp_edges" => dp_nodes_and!(BgpEdgesQuestion, with_remote_nodes, expand_node_patterns(&snapshot, &param_str_list(params, "remote_nodes"))),
        "ospf_edges" => dp_nodes_and!(OspfEdgesQuestion, with_remote_nodes, expand_node_patterns(&snapshot, &param_str_list(params, "remote_nodes"))),
        "detect_loops" | "loops" => DetectLoopsQuestion::new()
            .execute(&dataplane)
            .map_err(bad_req)?,
        "multipath_consistency" | "multipath" => MultipathConsistencyQuestion::new()
            .execute(&dataplane)
            .map_err(bad_req)?,
        "loopback_multipath_consistency" => dp_multipath!(LoopbackMultipathConsistencyQuestion),
        "subnet_multipath_consistency" => dp_multipath!(SubnetMultipathConsistencyQuestion),
        "multicast_tree" => {
            let start_node = param_str(params, "start_node")
                .or(first_node)
                .unwrap_or_default();
            let source: IpAddr = parse_param_or(params, "source", "0.0.0.0", "source IP")?;
            let group: IpAddr = parse_param_or(params, "group", "239.0.0.1", "group IP")?;
            let phase = param_str(params, "phase").map(|phase_s| match phase_s {
                "rpt" | "shared" => MulticastPhase::SharedTree,
                "both" => MulticastPhase::Both,
                _ => MulticastPhase::ShortestPathTree,
            });
            with_opts!(
                MulticastTreeQuestion::new(start_node, source, group),
                some with_vrf(param_str(params, "vrf")),
                some with_phase(phase)
            )
            .execute(&dataplane)
        }
        "layer1_edges" | "layer2_edges" | "layer2_summary_edges" => {
            let edge_type = if q == "layer1_edges" {
                EdgeType::Layer1
            } else {
                EdgeType::Layer2
            };
            let summary = q == "layer2_summary_edges"
                || (q == "layer2_edges" && param_bool(params, "summary") == Some(true));
            with_opts!(
                EdgesQuestion::new(edge_type),
                nonempty with_nodes(nodes),
                some with_summary(summary.then_some(true)),
                some with_limit(param_int::<usize>(params, "limit"))
            )
            .execute_dataplane(&dataplane)
        }
        "stp_topology" | "stp" => with_opts!(
            StpTopologyQuestion::new(),
            nonempty with_nodes(nodes),
            nonempty with_vlans(param_int_list::<u16>(params, "vlans"))
        )
        .execute_on_dataplane(&dataplane),
        "ip_owners" => dp_nodes_and!(IpOwnersQuestion, with_vrfs, vrfs),
        "unique_ip_assignments" => with_opts!(
            UniqueIpAssignmentsQuestion::new(),
            nonempty with_vrfs(vrfs),
            nonempty with_ips(param_ip_list(params, "ips"))
        )
        .execute(&dataplane),
        "ipsec_session_status" => dp_nodes_and!(IpsecSessionStatusQuestion, with_status, param_str_list(params, "status")),
        "virtual_servers" => dp_nodes_and!(VirtualServersQuestion, with_vips, vips),
        "f5_bigip_vip_configuration" => dp_nodes_and!(F5BigipVipConfigurationQuestion, with_vips, vips),
        "a10_virtual_server_configuration" => dp_nodes_and!(A10VirtualServerConfigurationQuestion, with_vips, vips),
        "vxlan_edges" => dp_nodes_and!(VxlanEdgesQuestion, with_vnis, vnis),
        "vxlan_vni_properties" => dp_nodes_and!(VxlanVniPropertiesQuestion, with_vnis, vnis),
        "vxlan_underlay_reachability" => {
            let res = param_int::<u32>(params, "inner_mtu").map_or_else(
                || verify_vxlan_underlay_reachability(&dataplane),
                |inner_mtu| {
                    verify_vxlan_underlay_reachability_with_inner_mtu(&dataplane, inner_mtu)
                },
            );
            let columns = answer_cols(&[
                ("src_node", AnswerColumnType::String),
                ("dst_node", AnswerColumnType::String),
                ("src_vtep", AnswerColumnType::String),
                ("dst_vtep", AnswerColumnType::String),
                ("reachable", AnswerColumnType::Boolean),
                ("mtu_ok", AnswerColumnType::Boolean),
                ("encap_overhead_bytes", AnswerColumnType::Integer),
            ]);
            let rows = res
                .pairs
                .iter()
                .map(|pair| {
                    AnswerRow::new()
                        .with_value("src_node", pair.src_node.clone())
                        .with_value("dst_node", pair.dst_node.clone())
                        .with_value("src_vtep", pair.src_vtep_ip.to_string())
                        .with_value("dst_vtep", pair.dst_vtep_ip.to_string())
                        .with_value("reachable", pair.reachable)
                        .with_value("required_outer_mtu", u64::from(pair.required_outer_mtu))
                        .with_value("encap_overhead_bytes", u64::from(pair.encap_overhead_bytes))
                })
                .collect();
            AnswerTable::new("vxlan_underlay_reachability", columns).with_rows(rows)
        }
        "sdwan_paths" => with_opts!(
            SdWanPathsQuestion::new(),
            nonempty with_src_nodes(expand_node_patterns(&snapshot, &param_str_list(params, "src_nodes"))),
            nonempty with_dst_nodes(expand_node_patterns(&snapshot, &param_str_list(params, "dst_nodes")))
        )
        .execute(&dataplane, &SlaEvaluator::default()),
        "linux_tc_qos" => {
            let node = param_str(params, "node").or(first_node).unwrap_or("");
            let iface = param_str(params, "interface").unwrap_or("eth0");
            with_opts!(
                LinuxTcQosQuestion::new(node, iface, parse_flow_from_params(params)?),
                some with_dscp(param_int::<u8>(params, "dscp")),
                some with_fwmark(param_int::<u32>(params, "fwmark"))
            )
            .execute(&dataplane)
        }
        "reachability" | "reachability_epistemic" => {
            return execute_reachability_with_globbing(
                &snapshot,
                &dataplane,
                req_nodes,
                params,
                q == "reachability_epistemic",
            );
        }
        "destination_reachability" => {
            let target = parse_header_constraint(params.get("target").unwrap_or(params));
            let mut rq = DestinationReachabilityQuestion::new(target);
            if params.get("start_node").is_some() {
                rq = rq.with_start_location(parse_start_location(params, first_node)?);
            }
            if let Some(allowed) = params.get("allowed_flows").and_then(Value::as_array) {
                for item in allowed {
                    rq = rq.with_allowed_flow(parse_header_constraint(item));
                }
            }
            rq.execute(&dataplane).map_err(bad_req)?
        }
        "bidirectional_reachability" => BidirectionalReachabilityQuestion::new()
            .with_start_location(parse_start_location(params, first_node)?)
            .with_headers(parse_header_constraint(params))
            .execute(&dataplane)
            .map_err(bad_req)?,
        "traceroute" | "traceroute_question" => with_opts!(
            TracerouteQuestion::new(
                parse_start_location(params, first_node)?,
                parse_flow_from_params(params)?,
            ),
            some with_ignore_filters(param_bool(params, "ignore_filters").filter(|&b| b)),
            some with_max_hops(param_int::<usize>(params, "max_hops"))
        )
        .execute(&dataplane),
        "bidirectional_traceroute" => with_opts!(
            BidirectionalTracerouteQuestion::new(
                parse_start_location(params, first_node)?,
                parse_flow_from_params(params)?,
            ),
            some with_max_hops(param_int::<usize>(params, "max_hops"))
        )
        .execute(&dataplane),
        "policy_path" => with_opts!(
            PolicyPathQuestion::new(
                parse_start_location(params, first_node)?,
                parse_flow_from_params(params)?,
            )
            .with_bidirectional(param_bool(params, "bidirectional").unwrap_or(true))
            .with_ignore_filters(param_bool(params, "ignore_filters").unwrap_or(false)),
            some with_max_hops(param_int::<usize>(params, "max_hops"))
        )
        .execute(&dataplane)
        .to_answer_table(),
        "resiliency_issues" | "resiliency_scanner" => {
            let mut rq = with_opts!(
                ResiliencyScannerQuestion::new(),
                nonempty with_nodes(nodes.clone()),
                some with_min_bandwidth_bps(params.get("min_bandwidth_bps").and_then(Value::as_u64))
            );
            if let (Some(det), Some(rec)) = (
                params.get("max_detection_ms").and_then(Value::as_u64),
                params.get("max_recovery_ms").and_then(Value::as_u64),
            ) {
                rq = rq.with_recovery_policy(with_opts!(
                    RecoverySloPolicy::new("scenario_slo", det, rec),
                    nonempty with_nodes(nodes)
                ));
            }
            if let Some(probes) = params.get("probe_flows").and_then(Value::as_array) {
                for pv in probes {
                    if let (Ok(start), Ok(flow)) = (
                        parse_start_location(pv, first_node),
                        parse_flow_from_params(pv),
                    ) {
                        rq = rq.with_probe_flow(ResiliencyProbeFlow::new(start, flow));
                    }
                }
            }
            rq.execute_table(&dataplane)
        }
        "route_leak_simulation" => {
            let target = param_str(params, "target_node")
                .or(first_node)
                .unwrap_or("r1");
            let scenario = match param_str(params, "scenario").unwrap_or("rfc1918") {
                "default" | "default_route_leak" => RouteLeakScenario::DefaultRouteLeak,
                "hijack" | "more_specific_hijack" => RouteLeakScenario::MoreSpecificHijack {
                    prefix: parse_param_or(params, "prefix", "10.1.0.0/24", "prefix")?,
                },
                "custom" | "custom_prefixes" => RouteLeakScenario::CustomPrefixes {
                    prefixes: param_str_list(params, "prefixes")
                        .into_iter()
                        .filter_map(|s| s.parse().ok())
                        .collect(),
                },
                _ => match param_str(params, "prefix") {
                    Some(raw) => RouteLeakScenario::Rfc1918Leak {
                        prefix: raw
                            .parse()
                            .map_err(|e| ServerError::BadRequest(format!("invalid prefix: {e}")))?,
                    },
                    None => RouteLeakScenario::rfc1918_default(),
                },
            };
            let comms: BTreeSet<_> = param_str_list(params, "communities").into_iter().collect();
            let q_nodes: BTreeSet<_> = param_str_list(params, "quarantine_nodes")
                .into_iter()
                .collect();
            with_opts!(
                RouteLeakSimulationQuestion::new(target, scenario),
                nonempty with_communities(comms),
                nonempty with_quarantine_nodes(q_nodes),
                some with_vrf(param_str(params, "vrf")),
                some with_origin_as(param_int::<u32>(params, "origin_as")),
                some with_peer_ip(param_str(params, "peer_ip").and_then(|s| s.parse().ok())),
                some with_next_hop_ip(param_str(params, "next_hop_ip").and_then(|s| s.parse().ok()))
            )
            .execute_table(&dataplane)
        }
        "filter_table" => {
            let source_q = param_str(params, "source_question").unwrap_or("node_properties");
            let source_table = dispatch_question(dataset, source_q, req_nodes, &Value::Null)?;
            with_opts!(
                FilterTableQuestion::new(),
                nonempty with_columns(param_str_list(params, "columns")),
                some with_filter(param_str_or(params, "filter", "filter_expr"))
            )
            .execute(&source_table)
            .map_err(bad_req)?
        }
        "assertions" | "audit_suite" => {
            let suite = if params.is_object() && params.get("assertions").is_some() {
                NetworkAuditSuite::from_json(&params.to_string())
                    .unwrap_or_else(|_| default_audit_suite())
            } else {
                default_audit_suite()
            };
            let report = suite.evaluate(&snapshot, &dataplane);
            let columns = answer_cols(&[
                ("name", AnswerColumnType::String),
                ("passed", AnswerColumnType::Boolean),
                ("summary", AnswerColumnType::String),
            ]);
            let rows = report
                .findings
                .into_iter()
                .map(|f| {
                    AnswerRow::new()
                        .with_value("name", f.name)
                        .with_value("passed", f.passed)
                        .with_value("summary", f.summary)
                })
                .collect();
            AnswerTable::new(q, columns).with_rows(rows)
        }
        other => {
            return Err(ServerError::BadRequest(format!(
                "unsupported question '{other}'; supported: {}",
                SUPPORTED_QUESTIONS.join(", ")
            )));
        }
    };
    Ok(table)
}
