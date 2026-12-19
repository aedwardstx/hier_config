//! Complete verification question dispatch covering all declarative scenario questions,
//! specifier resolution, symbolic/concrete dataplane queries, and `NodeSpecifier` glob expansion.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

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
                let mut found_exact_case = false;
                for name in &known {
                    if glob_matches(token, name) {
                        matched.insert(name.clone());
                        found_exact_case = true;
                    }
                }
                if !found_exact_case {
                    let lower_tok = token.to_ascii_lowercase();
                    for name in &known {
                        if glob_matches(&lower_tok, &name.to_ascii_lowercase()) {
                            matched.insert(name.clone());
                        }
                    }
                }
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

fn param_usize(p: &Value, key: &str) -> Option<usize> {
    p.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
}

fn param_u32(p: &Value, key: &str) -> Option<u32> {
    p.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

fn param_u16_or(p: &Value, key: &str, default: u16) -> u16 {
    p.get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(default)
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

fn param_u16_list(p: &Value, key: &str) -> Vec<u16> {
    match p.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_u64)
            .filter_map(|v| u16::try_from(v).ok())
            .collect(),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .into_iter()
            .collect(),
        _ => Vec::new(),
    }
}

fn param_u32_list(p: &Value, key: &str) -> Vec<u32> {
    match p.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_u64)
            .filter_map(|v| u32::try_from(v).ok())
            .collect(),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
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

#[allow(clippy::cognitive_complexity)]
fn parse_header_constraint(p: &Value) -> HeaderConstraint {
    let mut hc = HeaderConstraint::any();
    for key in ["src_ips", "src_prefixes", "src_ip"] {
        for s in param_str_list(p, key) {
            if let Some(pfx) = parse_hs_prefix(&s) {
                hc.src_prefixes.push(pfx);
            }
        }
    }
    for key in ["dst_ips", "dst_prefixes", "dst_ip"] {
        for s in param_str_list(p, key) {
            if let Some(pfx) = parse_hs_prefix(&s) {
                hc.dst_prefixes.push(pfx);
            }
        }
    }
    for key in ["ip_protocols", "ip_protocol", "protocol"] {
        for s in param_str_list(p, key) {
            hc.ip_protocols.push(parse_proto_num(&s));
        }
    }
    for key in ["src_ports", "src_port"] {
        if let Some(v) = p.get(key) {
            match v {
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(r) = parse_port_range(item) {
                            hc.src_ports.push(r);
                        }
                    }
                }
                other => {
                    if let Some(r) = parse_port_range(other) {
                        hc.src_ports.push(r);
                    }
                }
            }
        }
    }
    for key in ["dst_ports", "dst_port"] {
        if let Some(v) = p.get(key) {
            match v {
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(r) = parse_port_range(item) {
                            hc.dst_ports.push(r);
                        }
                    }
                }
                other => {
                    if let Some(r) = parse_port_range(other) {
                        hc.dst_ports.push(r);
                    }
                }
            }
        }
    }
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
    let src_ip: IpAddr = param_str(p, "src_ip")
        .unwrap_or("192.0.2.1")
        .parse()
        .map_err(|err| ServerError::BadRequest(format!("invalid src_ip: {err}")))?;
    let dst_ip: IpAddr = param_str(p, "dst_ip")
        .unwrap_or("198.51.100.1")
        .parse()
        .map_err(|err| ServerError::BadRequest(format!("invalid dst_ip: {err}")))?;
    let ip_protocol = param_str(p, "ip_protocol")
        .or_else(|| param_str(p, "protocol"))
        .map_or(6, parse_proto_num);
    let src_port = param_u16_or(p, "src_port", 54_321);
    let dst_port = param_u16_or(p, "dst_port", 443);
    Ok(Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port,
        dst_port,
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
    if let Some(lp) = param_u32(p, "local_preference") {
        ctx.local_preference = lp;
    }
    if let Some(med) = param_u32(p, "med") {
        ctx.metric = med;
    }
    if let Some(nh) = param_str(p, "next_hop").and_then(|s| s.parse().ok()) {
        ctx.next_hop = Some(nh);
    }
    ctx.communities = param_str_list(p, "communities").into_iter().collect();
    if let Some(arr) = p.get("as_path").and_then(Value::as_array) {
        ctx.as_path = arr
            .iter()
            .filter_map(Value::as_u64)
            .filter_map(|v| u32::try_from(v).ok())
            .collect();
    }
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
    let raw_dst_nodes = param_str_list(params, "dst_nodes");
    let dst_nodes = expand_node_patterns(snapshot, &raw_dst_nodes);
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
        if let Some(s) = param_str(params, "start_node").or_else(|| param_str(params, "start")) {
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
    let max_hops = param_usize(params, "max_hops");
    let max_bdd_nodes = param_usize(params, "max_bdd_nodes");
    let ignore_filters = param_bool(params, "ignore_filters").unwrap_or(false);
    let start_vrf = param_str(params, "start_vrf").unwrap_or(DEFAULT_VRF);
    let start_iface = param_str(params, "start_interface");

    let build_q = |start_loc: Option<StartLocation>| {
        let mut q = ReachabilityQuestion::new().with_headers(headers.clone());
        if let Some(loc) = start_loc {
            q = q.with_start_location(loc);
        }
        if !actions.is_empty() {
            q = q.with_actions(actions.clone());
        }
        if let Some(h) = max_hops {
            q = q.with_max_hops(h);
        }
        if let Some(b) = max_bdd_nodes {
            q = q.with_max_bdd_nodes(b);
        }
        if ignore_filters {
            q = q.with_ignore_filters(true);
        }
        q
    };

    if raw_src_nodes.is_empty() {
        let q = build_q(None);
        return if epistemic {
            q.execute_with_epistemic(dataplane)
                .map(|(t, _)| t)
                .map_err(|e| ServerError::BadRequest(e.to_string()))
        } else {
            q.execute(dataplane)
                .map_err(|e| ServerError::BadRequest(e.to_string()))
        };
    }

    let expanded_starts = expand_node_patterns(snapshot, &raw_src_nodes);
    if expanded_starts.is_empty() {
        return Ok(AnswerTable::new("reachability", Vec::new()));
    }

    let mut tables = Vec::with_capacity(expanded_starts.len());
    for node in expanded_starts {
        let loc = if let Some(iface) = start_iface {
            StartLocation::interface(node, iface)
        } else {
            StartLocation::node_vrf(node, start_vrf)
        };
        let q = build_q(Some(loc));
        let tbl = if epistemic {
            q.execute_with_epistemic(dataplane)
                .map(|(t, _)| t)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?
        } else {
            q.execute(dataplane)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?
        };
        tables.push(tbl);
    }

    Ok(merge_answer_tables("reachability", tables))
}

/// Dispatches ANY supported verification question against `dataset` with full
/// `NodeSpecifier` glob expansion and cached snapshot/dataplane reuse.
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
    let snapshot = dataset.snapshot()?;

    // Combine top-level `req.nodes` and `params.nodes`, expanding globs / NodeSpecifiers.
    let mut raw_nodes = req_nodes.to_vec();
    if raw_nodes.is_empty() {
        raw_nodes = param_str_list(params, "nodes");
    }
    let nodes = expand_node_patterns(&snapshot, &raw_nodes);
    let vrfs = param_str_list(params, "vrfs");
    let vnis = param_u32_list(params, "vnis");
    let vips = param_ip_list(params, "vips");
    let structure_types = param_str_list(params, "structure_types");
    let names = param_str_list(params, "names");
    let first_node = snapshot.devices().keys().next().map(String::as_str);

    // Snapshot-only questions (no Dataplane convergence needed)
    match q.as_str() {
        "resolve_node_specifier" => {
            let spec = param_str_or(params, "nodes", "specifier").unwrap_or(".*");
            return ResolveNodeSpecifierQuestion::new(spec)
                .execute(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "resolve_interface_specifier" => {
            let spec = param_str_or(params, "interfaces", "specifier").unwrap_or(".*");
            let mut rq = ResolveInterfaceSpecifierQuestion::new(spec);
            if let Some(n) = param_str(params, "nodes") {
                rq = rq.with_nodes(n);
            }
            return rq
                .execute(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "resolve_ip_specifier" => {
            let spec = param_str_or(params, "ips", "specifier").unwrap_or("0.0.0.0/0");
            return ResolveIpSpecifierQuestion::new(spec)
                .execute(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "resolve_filter_specifier" => {
            let spec = param_str_or(params, "filters", "specifier").unwrap_or("/.*/");
            let mut rq = ResolveFilterSpecifierQuestion::new(spec);
            if let Some(n) = param_str(params, "nodes") {
                rq = rq.with_nodes(n);
            }
            return rq
                .execute(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "resolve_location_specifier" => {
            let spec = param_str_or(params, "locations", "specifier").unwrap_or("/.*/");
            return ResolveLocationSpecifierQuestion::new(spec)
                .execute(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "resolve_ips_of_location_specifier" => {
            let spec = param_str_or(params, "locations", "specifier").unwrap_or("/.*/");
            return ResolveIpsOfLocationSpecifierQuestion::new(spec)
                .execute(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "node_properties" => {
            let mut rq = NodePropertiesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "interface_properties" | "interfaces" => {
            let mut rq = InterfacePropertiesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let ifaces = param_str_list(params, "interfaces");
            if !ifaces.is_empty() {
                rq = rq.with_interfaces(ifaces);
            }
            if !vrfs.is_empty() {
                rq = rq.with_vrfs(vrfs);
            }
            if param_bool(params, "only_active") == Some(true) {
                rq = rq.with_only_active(true);
            }
            return Ok(rq.execute(&snapshot));
        }
        "interface_mtu" => {
            let mtu_bytes = param_u32(params, "mtu_bytes").unwrap_or(1500);
            let cmp = MtuComparator::parse(param_str(params, "comparator").unwrap_or("<"))
                .map_err(|e| ServerError::BadRequest(e.to_string()))?;
            let mut rq = InterfaceMtuQuestion::new(mtu_bytes, cmp);
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "switched_vlan_properties" | "vlan_properties" => {
            let mut rq = SwitchedVlanPropertiesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let vlans = param_u16_list(params, "vlans");
            if !vlans.is_empty() {
                rq = rq.with_vlans(vlans);
            }
            return Ok(rq.execute(&snapshot));
        }
        "bgp_peer_configuration" => {
            let mut rq = BgpPeerConfigurationQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "bgp_process_configuration" => {
            let mut rq = BgpProcessConfigurationQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "ospf_process_configuration" => {
            let mut rq = OspfProcessConfigurationQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "ospf_area_configuration" => {
            let mut rq = OspfAreaConfigurationQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "ospf_interface_configuration" => {
            let mut rq = OspfInterfaceConfigurationQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "evpn_l3_vni_properties" => {
            let mut rq = EvpnL3VniPropertiesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vnis.is_empty() {
                rq = rq.with_vnis(vnis);
            }
            return Ok(rq.execute(&snapshot));
        }
        "vrrp_properties" => {
            let mut rq = VrrpPropertiesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let ifaces = param_str_list(params, "interfaces");
            if !ifaces.is_empty() {
                rq = rq.with_interfaces(ifaces);
            }
            let vaddrs = param_ip_list(params, "virtual_addresses");
            if !vaddrs.is_empty() {
                rq = rq.with_virtual_addresses(vaddrs);
            }
            if let Some(ex) = param_bool(params, "exclude_shut_interfaces") {
                rq = rq.with_exclude_shut_interfaces(ex);
            }
            return Ok(rq.execute(&snapshot));
        }
        "filter_line_reachability" | "shadowed_rules" => {
            let mut rq = FilterLineReachabilityQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let filters = param_str_list(params, "filters");
            if !filters.is_empty() {
                rq = rq.with_filters(filters);
            }
            if let Some(b) = param_usize(params, "max_bdd_nodes") {
                rq = rq.with_max_bdd_nodes(b);
            }
            return rq
                .execute(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "search_filters" => {
            let action = parse_acl_action(param_str(params, "action").unwrap_or("permit"));
            let mut rq =
                SearchFiltersQuestion::new(action).with_headers(parse_header_constraint(params));
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let filters = param_str_list(params, "filters");
            if !filters.is_empty() {
                rq = rq.with_filters(filters);
            }
            if let Some(b) = param_usize(params, "max_bdd_nodes") {
                rq = rq.with_max_bdd_nodes(b);
            }
            return rq
                .execute(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "compare_filters" => {
            let mut rq = CompareFiltersQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let filters = param_str_list(params, "filters");
            if !filters.is_empty() {
                rq = rq.with_filters(filters);
            }
            if let Some(rf) = param_str(params, "reference_filter") {
                rq = rq.with_reference_filter(rf);
            }
            return rq
                .execute_same_snapshot(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "find_matching_filter_lines" => {
            let mut rq = FindMatchingFilterLinesQuestion::new()
                .with_headers(parse_header_constraint(params));
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let filters = param_str_list(params, "filters");
            if !filters.is_empty() {
                rq = rq.with_filters(filters);
            }
            return rq
                .execute(&snapshot)
                .map_err(|e| ServerError::BadRequest(e.to_string()));
        }
        "test_filters" | "test_filters_checked" => {
            let flow = parse_flow_from_params(params)?;
            let mut rq = TestFiltersQuestion::new(flow);
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let filters = param_str_list(params, "filters");
            if !filters.is_empty() {
                rq = rq.with_filters(filters);
            }
            return Ok(rq.execute(&snapshot));
        }
        "search_route_policies" => {
            let input =
                parse_bgp_route_constraints(params, "input_constraints").unwrap_or_default();
            let action = parse_route_policy_action(param_str(params, "action").unwrap_or("permit"));
            let mut rq = SearchRoutePoliciesQuestion::new(input, action);
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let policies = param_str_list(params, "policies");
            if !policies.is_empty() {
                rq = rq.with_policies(policies);
            }
            if let Some(out) = parse_bgp_route_constraints(params, "output_constraints") {
                rq = rq.with_output_constraints(out);
            }
            if let Some(viol) = parse_bgp_route_constraints(params, "violated_output_constraints") {
                rq = rq.with_violated_output_constraints(viol);
            }
            return Ok(rq.execute(&snapshot));
        }
        "compare_route_policies" => {
            let policy_a = param_str(params, "policy_a").unwrap_or("");
            let policy_b = param_str(params, "policy_b").unwrap_or("");
            let mut rq = CompareRoutePoliciesQuestion::new(policy_a, policy_b);
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if let Some(input) = parse_bgp_route_constraints(params, "input_constraints") {
                rq = rq.with_input_constraints(input);
            }
            return Ok(rq.execute(&snapshot));
        }
        "compare_peer_group_policies" => {
            let pg_a = param_str(params, "peer_group_a").unwrap_or("");
            let pg_b = param_str(params, "peer_group_b").unwrap_or("");
            let dir = parse_route_policy_direction(param_str(params, "direction").unwrap_or("in"));
            let mut rq = ComparePeerGroupPoliciesQuestion::new(pg_a, pg_b, dir);
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if let Some(input) = parse_bgp_route_constraints(params, "input_constraints") {
                rq = rq.with_input_constraints(input);
            }
            return Ok(rq.execute(&snapshot));
        }
        "test_route_policies" => {
            let ctx = parse_route_policy_context(params);
            let dir = parse_route_policy_direction(param_str(params, "direction").unwrap_or("in"));
            let mut rq = TestRoutePoliciesQuestion::new(ctx).with_direction(dir);
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let policies = param_str_list(params, "policies");
            if !policies.is_empty() {
                rq = rq.with_policies(policies);
            }
            return Ok(rq.execute(&snapshot));
        }
        "transfer_bdd_validation" => {
            let mut rq = TransferBddValidationQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let policies = param_str_list(params, "policies");
            if !policies.is_empty() {
                rq = rq.with_policies(policies);
            }
            if let Some(r) = param_bool(params, "retain_all_paths") {
                rq = rq.with_retain_all_paths(r);
            }
            if let Some(seed) = params.get("seed").and_then(Value::as_u64) {
                rq = rq.with_seed(seed);
            }
            return Ok(rq.execute(&snapshot));
        }
        "nat_rules" => {
            let mut rq = NatRulesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "zone_policies" => {
            let mut rq = ZonePoliciesQuestion::new();
            if let Some(n) = param_str(params, "node").or_else(|| nodes.first().map(String::as_str))
            {
                rq = rq.with_node(n);
            }
            if let Some(sz) = param_str(params, "src_zone") {
                rq = rq.with_src_zone(sz);
            }
            if let Some(dz) = param_str(params, "dst_zone") {
                rq = rq.with_dst_zone(dz);
            }
            if let Some(a) = param_str(params, "action") {
                rq = rq.with_action(parse_acl_action(a));
            }
            return Ok(rq.execute(&snapshot));
        }
        "control_plane_security" => {
            let mut rq = ControlPlaneSecurityQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if let Some(v) = param_bool(params, "require_max_prefix_on_ibgp") {
                rq = rq.with_require_max_prefix_on_ibgp(v);
            }
            if let Some(v) = param_bool(params, "require_auth_on_ibgp") {
                rq = rq.with_require_auth_on_ibgp(v);
            }
            if let Some(v) = param_bool(params, "check_copp") {
                rq = rq.with_check_copp(v);
            }
            return Ok(rq.execute_table(&snapshot));
        }
        "site_symmetry" => {
            let mut rq = SiteSymmetryQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if let Some(map_obj) = params.get("site_map").and_then(Value::as_object) {
                let map: BTreeMap<String, String> = map_obj
                    .iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect();
                rq = rq.with_site_map(map);
            }
            if let Some(delim) = param_str(params, "site_delimiter") {
                rq = rq.with_site_delimiter(delim);
            }
            if let Some(max_sz) = param_usize(params, "snowflake_max_size") {
                rq = rq.with_snowflake_max_size(max_sz);
            }
            return Ok(rq.execute(&snapshot).to_answer_table());
        }
        "unused_structures" => {
            let mut rq = UnusedStructuresQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let kinds: Vec<StructureKind> = param_str_list(params, "structure_kinds")
                .iter()
                .filter_map(|s| parse_structure_kind(s))
                .collect();
            if !kinds.is_empty() {
                rq = rq.with_structure_kinds(kinds);
            }
            return Ok(rq.execute(&snapshot));
        }
        "undefined_references" => {
            let mut rq = UndefinedReferencesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let kinds: Vec<StructureKind> = param_str_list(params, "structure_kinds")
                .iter()
                .filter_map(|s| parse_structure_kind(s))
                .collect();
            if !kinds.is_empty() {
                rq = rq.with_structure_kinds(kinds);
            }
            return Ok(rq.execute(&snapshot));
        }
        "defined_structures" => {
            let mut rq = DefinedStructuresQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !structure_types.is_empty() {
                rq = rq.with_structure_types(structure_types);
            }
            if !names.is_empty() {
                rq = rq.with_names(names);
            }
            return Ok(rq.execute(&snapshot));
        }
        "referenced_structures" => {
            let mut rq = ReferencedStructuresQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !structure_types.is_empty() {
                rq = rq.with_structure_types(structure_types);
            }
            if !names.is_empty() {
                rq = rq.with_names(names);
            }
            return Ok(rq.execute(&snapshot));
        }
        "named_structures" => {
            let mut rq = NamedStructuresQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !structure_types.is_empty() {
                rq = rq.with_structure_types(structure_types);
            }
            if !names.is_empty() {
                rq = rq.with_names(names);
            }
            return Ok(rq.execute(&snapshot));
        }
        "compare_same_name" => {
            let mut rq = CompareSameNameQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !structure_types.is_empty() {
                rq = rq.with_structure_types(structure_types);
            }
            if !names.is_empty() {
                rq = rq.with_names(names);
            }
            return Ok(rq.execute(&snapshot));
        }
        "unknowns_ledger" | "unknowns" => {
            let mut rq = UnknownsLedgerQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "fleet_unknowns_summary" => {
            return Ok(FleetUnknownsSummaryQuestion::new()
                .with_include_benign(param_bool(params, "include_benign").unwrap_or(false))
                .execute(&snapshot));
        }
        "outliers" => {
            let mut rq = OutliersQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let props = param_str_list(params, "properties");
            if !props.is_empty() {
                rq = rq.with_properties(props);
            }
            if !structure_types.is_empty() {
                rq = rq.with_structure_types(structure_types);
            }
            if let Some(h) = param_str(params, "hypothesis") {
                rq = rq.with_hypothesis(h);
            }
            return Ok(rq.execute(&snapshot));
        }
        "management_posture" => {
            let failures_only = param_bool(params, "failures_only").unwrap_or(false);
            return Ok(ManagementPostureQuestion {
                nodes,
                failures_only,
            }
            .evaluate(&snapshot));
        }
        "telemetry_and_flow" => {
            return Ok(TelemetryAndFlowQuestion { nodes }.evaluate(&snapshot));
        }
        "vendor_extensions" => {
            return Ok(VendorExtensionsQuestion { nodes }.evaluate(&snapshot));
        }
        "aaa_authentication_login" => {
            let mut rq = AaaAuthenticationLoginQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "snmp_community_clients" => {
            let mut rq = SnmpCommunityClientsQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let comms = param_str_list(params, "communities");
            if !comms.is_empty() {
                rq = rq.with_communities(comms);
            }
            return Ok(rq.execute(&snapshot));
        }
        "file_parse_status" => {
            let mut rq = FileParseStatusQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "init_issues" => {
            let mut rq = InitIssuesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "parse_warning" => {
            let mut rq = ParseWarningQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "vi_conversion_status" => {
            let mut rq = ViConversionStatusQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "vi_conversion_warning" => {
            let mut rq = ViConversionWarningQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "user_provided_layer1_edges" => {
            let mut rq = UserProvidedLayer1EdgesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "vi_model" => {
            let mut rq = ViModelQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            return Ok(rq.execute(&snapshot));
        }
        "modeling_coverage" => {
            let summary = snapshot.modeling_coverage();
            let columns = vec![
                AnswerColumn::new("device", AnswerColumnType::String),
                AnswerColumn::new("platform", AnswerColumnType::String),
                AnswerColumn::new("total_lines", AnswerColumnType::Integer),
                AnswerColumn::new("residual_lines", AnswerColumnType::Integer),
                AnswerColumn::new("modeled_lines", AnswerColumnType::Integer),
                AnswerColumn::new("coverage_pct", AnswerColumnType::String),
            ];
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
    let dataplane = dataset.dataplane()?;
    let table = match q.as_str() {
        "routes" => {
            let mut rq = RoutesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vrfs.is_empty() {
                rq = rq.with_vrfs(vrfs);
            }
            let protos: Vec<RouteProtocol> = param_str_list(params, "protocols")
                .iter()
                .map(|s| parse_route_protocol(s))
                .collect();
            if !protos.is_empty() {
                rq = rq.with_protocols(protos);
            }
            if let Some(pfx) = param_str(params, "prefix") {
                let parsed = pfx
                    .parse()
                    .map_err(|e| ServerError::BadRequest(format!("invalid prefix '{pfx}': {e}")))?;
                rq = rq.with_prefix(parsed);
            }
            if let Some(limit) = param_usize(params, "limit") {
                rq = rq.with_limit(limit);
            }
            rq.execute(&dataplane)
        }
        "lpm_routes" => {
            let ip: IpAddr = param_str(params, "ip")
                .unwrap_or("0.0.0.0")
                .parse()
                .map_err(|e| ServerError::BadRequest(format!("invalid ip: {e}")))?;
            let mut rq = LpmRoutesQuestion::new(ip);
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vrfs.is_empty() {
                rq = rq.with_vrfs(vrfs);
            }
            rq.execute(&dataplane)
        }
        "prefix_tracer" => {
            let prefix: IpPrefix = param_str(params, "prefix")
                .unwrap_or("0.0.0.0/0")
                .parse()
                .map_err(|e| ServerError::BadRequest(format!("invalid prefix: {e}")))?;
            let mut rq = PrefixTracerQuestion::new(prefix);
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vrfs.is_empty() {
                rq = rq.with_vrfs(vrfs);
            }
            rq.execute(&dataplane)
        }
        "bgp_rib" => {
            let mut rq = BgpRibQuestion::new();
            let mut rib_nodes = nodes;
            if rib_nodes.is_empty()
                && let Some(n) = param_str(params, "node")
            {
                rib_nodes = expand_node_patterns(&snapshot, &[n.to_string()]);
            }
            if !rib_nodes.is_empty() {
                rq = rq.with_nodes(rib_nodes);
            }
            let mut rib_vrfs = vrfs;
            if rib_vrfs.is_empty()
                && let Some(v) = param_str(params, "vrf")
            {
                rib_vrfs.push(v.to_string());
            }
            if !rib_vrfs.is_empty() {
                rq = rq.with_vrfs(rib_vrfs);
            }
            rq.execute(&dataplane)
        }
        "evpn_rib" => {
            let mut rq = EvpnRibQuestion::new();
            let mut rib_nodes = nodes;
            if rib_nodes.is_empty()
                && let Some(n) = param_str(params, "node")
            {
                rib_nodes = expand_node_patterns(&snapshot, &[n.to_string()]);
            }
            if !rib_nodes.is_empty() {
                rq = rq.with_nodes(rib_nodes);
            }
            if !vnis.is_empty() {
                rq = rq.with_vnis(vnis);
            }
            let rtypes = param_str_list(params, "route_types");
            if !rtypes.is_empty() {
                rq = rq.with_route_types(rtypes);
            }
            rq.execute(&dataplane)
        }
        "bgp_session_compatibility" | "bgp_sessions" => {
            let mut rq = BgpSessionCompatibilityQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "bgp_session_status" => {
            let mut rq = BgpSessionStatusQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let st = param_str_list(params, "status");
            if !st.is_empty() {
                rq = rq.with_status(st);
            }
            rq.execute(&dataplane)
        }
        "bgp_edges" => {
            let mut rq = BgpEdgesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let remote = expand_node_patterns(&snapshot, &param_str_list(params, "remote_nodes"));
            if !remote.is_empty() {
                rq = rq.with_remote_nodes(remote);
            }
            rq.execute(&dataplane)
        }
        "ospf_session_compatibility" | "ospf_session_status" | "ospf_sessions" => {
            let mut rq = OspfSessionCompatibilityQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "ospf_edges" => {
            let mut rq = OspfEdgesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let remote = expand_node_patterns(&snapshot, &param_str_list(params, "remote_nodes"));
            if !remote.is_empty() {
                rq = rq.with_remote_nodes(remote);
            }
            rq.execute(&dataplane)
        }
        "isis_session_compatibility" | "isis_sessions" => {
            let mut rq = IsisSessionCompatibilityQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "isis_edges" => {
            let mut rq = IsisEdgesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "isis_process_config" => {
            let mut rq = IsisProcessConfigQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "eigrp_edges" => {
            let mut rq = EigrpEdgesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "detect_loops" | "loops" => DetectLoopsQuestion::new()
            .execute(&dataplane)
            .map_err(|e| ServerError::BadRequest(e.to_string()))?,
        "multipath_consistency" | "multipath" => MultipathConsistencyQuestion::new()
            .execute(&dataplane)
            .map_err(|e| ServerError::BadRequest(e.to_string()))?,
        "loopback_multipath_consistency" => {
            let mut rq = LoopbackMultipathConsistencyQuestion::new();
            if params.get("start_node").is_some() {
                rq = rq.with_start_location(parse_start_location(params, first_node)?);
            }
            let targets = expand_node_patterns(&snapshot, &param_str_list(params, "target_nodes"));
            let effective = if targets.is_empty() { nodes } else { targets };
            if !effective.is_empty() {
                rq = rq.with_target_nodes(effective);
            }
            if let Some(h) = param_usize(params, "max_hops") {
                rq = rq.with_max_hops(h);
            }
            if let Some(b) = param_usize(params, "max_bdd_nodes") {
                rq = rq.with_max_bdd_nodes(b);
            }
            rq.execute(&dataplane)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?
        }
        "subnet_multipath_consistency" => {
            let mut rq = SubnetMultipathConsistencyQuestion::new();
            if params.get("start_node").is_some() {
                rq = rq.with_start_location(parse_start_location(params, first_node)?);
            }
            let targets = expand_node_patterns(&snapshot, &param_str_list(params, "target_nodes"));
            let effective = if targets.is_empty() { nodes } else { targets };
            if !effective.is_empty() {
                rq = rq.with_target_nodes(effective);
            }
            if let Some(h) = param_usize(params, "max_hops") {
                rq = rq.with_max_hops(h);
            }
            if let Some(b) = param_usize(params, "max_bdd_nodes") {
                rq = rq.with_max_bdd_nodes(b);
            }
            rq.execute(&dataplane)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?
        }
        "mpls_lfib" => {
            let mut rq = MplsLfibQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "ti_lfa_backups" => {
            let mut rq = TiLfaBackupsQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "mpls_te_tunnels" => {
            let mut rq = MplsTeTunnelsQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "srv6_locators" => {
            let mut rq = Srv6LocatorsQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "srv6_sid_table" => {
            let mut rq = Srv6SidTableQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "srv6_te_policies" => {
            let mut rq = Srv6TePoliciesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "srv6_ti_lfa_backups" => {
            let mut rq = Srv6TiLfaBackupsQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "multicast_tree" => {
            let start_node = param_str(params, "start_node")
                .or(first_node)
                .unwrap_or_default();
            let source: IpAddr = param_str(params, "source")
                .unwrap_or("0.0.0.0")
                .parse()
                .map_err(|e| ServerError::BadRequest(format!("invalid source IP: {e}")))?;
            let group: IpAddr = param_str(params, "group")
                .unwrap_or("239.0.0.1")
                .parse()
                .map_err(|e| ServerError::BadRequest(format!("invalid group IP: {e}")))?;
            let mut rq = MulticastTreeQuestion::new(start_node, source, group);
            if let Some(vrf) = param_str(params, "vrf") {
                rq = rq.with_vrf(vrf);
            }
            if let Some(phase_s) = param_str(params, "phase") {
                let phase = match phase_s {
                    "rpt" | "shared" => MulticastPhase::SharedTree,
                    "both" => MulticastPhase::Both,
                    _ => MulticastPhase::ShortestPathTree,
                };
                rq = rq.with_phase(phase);
            }
            rq.execute(&dataplane)
        }
        "multicast_rpf_audit" => {
            let mut rq = MulticastRpfAuditQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "multicast_rp_status" => {
            let mut rq = MulticastRpStatusQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "mvpn_pmsi_status" => {
            let mut rq = MvpnPmsiStatusQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "evpn_multicast_smet" => {
            let mut rq = EvpnMulticastSmetQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "layer1_edges" => {
            let mut rq = EdgesQuestion::new(EdgeType::Layer1);
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if let Some(limit) = param_usize(params, "limit") {
                rq = rq.with_limit(limit);
            }
            rq.execute_dataplane(&dataplane)
        }
        "layer2_edges" | "layer2_summary_edges" => {
            let mut rq = EdgesQuestion::new(EdgeType::Layer2);
            if q == "layer2_summary_edges" || param_bool(params, "summary") == Some(true) {
                rq = rq.with_summary(true);
            }
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if let Some(limit) = param_usize(params, "limit") {
                rq = rq.with_limit(limit);
            }
            rq.execute_dataplane(&dataplane)
        }
        "layer3_edges" | "l3_edges" => {
            let mut rq = Layer3EdgesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&snapshot)
        }
        "stp_topology" | "stp" => {
            let mut rq = StpTopologyQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let vlans = param_u16_list(params, "vlans");
            if !vlans.is_empty() {
                rq = rq.with_vlans(vlans);
            }
            rq.execute_on_dataplane(&dataplane)
        }
        "ip_owners" => {
            let mut rq = IpOwnersQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vrfs.is_empty() {
                rq = rq.with_vrfs(vrfs);
            }
            rq.execute(&dataplane)
        }
        "unique_ip_assignments" => {
            let mut rq = UniqueIpAssignmentsQuestion::new();
            if !vrfs.is_empty() {
                rq = rq.with_vrfs(vrfs);
            }
            let ips = param_ip_list(params, "ips");
            if !ips.is_empty() {
                rq = rq.with_ips(ips);
            }
            rq.execute(&dataplane)
        }
        "mlag_properties" | "mlag" => {
            let mut rq = MlagPropertiesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "vrrp_hsrp_properties" | "vrrp_hsrp" => {
            let mut rq = VrrpHsrpPropertiesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "ipsec_edges" => {
            let mut rq = IpsecEdgesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "ipsec_session_status" => {
            let mut rq = IpsecSessionStatusQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            let st = param_str_list(params, "status");
            if !st.is_empty() {
                rq = rq.with_status(st);
            }
            rq.execute(&dataplane)
        }
        "virtual_servers" => {
            let mut rq = VirtualServersQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vips.is_empty() {
                rq = rq.with_vips(vips);
            }
            rq.execute(&dataplane)
        }
        "f5_bigip_vip_configuration" => {
            let mut rq = F5BigipVipConfigurationQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vips.is_empty() {
                rq = rq.with_vips(vips);
            }
            rq.execute(&dataplane)
        }
        "a10_virtual_server_configuration" => {
            let mut rq = A10VirtualServerConfigurationQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vips.is_empty() {
                rq = rq.with_vips(vips);
            }
            rq.execute(&dataplane)
        }
        "nfv_chains" => {
            let mut rq = NfvChainsQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            rq.execute(&dataplane)
        }
        "vxlan_edges" => {
            let mut rq = VxlanEdgesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vnis.is_empty() {
                rq = rq.with_vnis(vnis);
            }
            rq.execute(&dataplane)
        }
        "vxlan_vni_properties" => {
            let mut rq = VxlanVniPropertiesQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes);
            }
            if !vnis.is_empty() {
                rq = rq.with_vnis(vnis);
            }
            rq.execute(&dataplane)
        }
        "vxlan_underlay_reachability" => {
            let res = if let Some(inner_mtu) = param_u32(params, "inner_mtu") {
                verify_vxlan_underlay_reachability_with_inner_mtu(&dataplane, inner_mtu)
            } else {
                verify_vxlan_underlay_reachability(&dataplane)
            };
            let columns = vec![
                AnswerColumn::new("src_node", AnswerColumnType::String),
                AnswerColumn::new("dst_node", AnswerColumnType::String),
                AnswerColumn::new("src_vtep", AnswerColumnType::String),
                AnswerColumn::new("dst_vtep", AnswerColumnType::String),
                AnswerColumn::new("reachable", AnswerColumnType::Boolean),
                AnswerColumn::new("mtu_ok", AnswerColumnType::Boolean),
                AnswerColumn::new("encap_overhead_bytes", AnswerColumnType::Integer),
            ];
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
        "sdwan_paths" => {
            let mut rq = SdWanPathsQuestion::new();
            let src = expand_node_patterns(&snapshot, &param_str_list(params, "src_nodes"));
            let dst = expand_node_patterns(&snapshot, &param_str_list(params, "dst_nodes"));
            if !src.is_empty() {
                rq = rq.with_src_nodes(src);
            }
            if !dst.is_empty() {
                rq = rq.with_dst_nodes(dst);
            }
            rq.execute(&dataplane, &SlaEvaluator::default())
        }
        "linux_tc_qos" => {
            let node = param_str(params, "node").or(first_node).unwrap_or("");
            let iface = param_str(params, "interface").unwrap_or("eth0");
            let flow = parse_flow_from_params(params)?;
            let mut rq = LinuxTcQosQuestion::new(node, iface, flow);
            if let Some(dscp) = param_u32(params, "dscp").and_then(|v| u8::try_from(v).ok()) {
                rq = rq.with_dscp(dscp);
            }
            if let Some(fwmark) = param_u32(params, "fwmark") {
                rq = rq.with_fwmark(fwmark);
            }
            rq.execute(&dataplane)
        }
        "reachability" => {
            return execute_reachability_with_globbing(
                &snapshot, &dataplane, req_nodes, params, false,
            );
        }
        "reachability_epistemic" => {
            return execute_reachability_with_globbing(
                &snapshot, &dataplane, req_nodes, params, true,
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
            rq.execute(&dataplane)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?
        }
        "bidirectional_reachability" => {
            let start = parse_start_location(params, first_node)?;
            BidirectionalReachabilityQuestion::new()
                .with_start_location(start)
                .with_headers(parse_header_constraint(params))
                .execute(&dataplane)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?
        }
        "traceroute" | "traceroute_question" => {
            let start = parse_start_location(params, first_node)?;
            let flow = parse_flow_from_params(params)?;
            let mut rq = TracerouteQuestion::new(start, flow);
            if param_bool(params, "ignore_filters") == Some(true) {
                rq = rq.with_ignore_filters(true);
            }
            if let Some(h) = param_usize(params, "max_hops") {
                rq = rq.with_max_hops(h);
            }
            rq.execute(&dataplane)
        }
        "bidirectional_traceroute" => {
            let start = parse_start_location(params, first_node)?;
            let flow = parse_flow_from_params(params)?;
            let mut rq = BidirectionalTracerouteQuestion::new(start, flow);
            if let Some(h) = param_usize(params, "max_hops") {
                rq = rq.with_max_hops(h);
            }
            rq.execute(&dataplane)
        }
        "policy_path" => {
            let start = parse_start_location(params, first_node)?;
            let flow = parse_flow_from_params(params)?;
            let mut rq = PolicyPathQuestion::new(start, flow)
                .with_bidirectional(param_bool(params, "bidirectional").unwrap_or(true))
                .with_ignore_filters(param_bool(params, "ignore_filters").unwrap_or(false));
            if let Some(h) = param_usize(params, "max_hops") {
                rq = rq.with_max_hops(h);
            }
            rq.execute(&dataplane).to_answer_table()
        }
        "resiliency_issues" | "resiliency_scanner" => {
            let mut rq = ResiliencyScannerQuestion::new();
            if !nodes.is_empty() {
                rq = rq.with_nodes(nodes.clone());
            }
            if let Some(bw) = params.get("min_bandwidth_bps").and_then(Value::as_u64) {
                rq = rq.with_min_bandwidth_bps(bw);
            }
            if let (Some(det), Some(rec)) = (
                params.get("max_detection_ms").and_then(Value::as_u64),
                params.get("max_recovery_ms").and_then(Value::as_u64),
            ) {
                let mut slo = RecoverySloPolicy::new("scenario_slo", det, rec);
                if !nodes.is_empty() {
                    slo = slo.with_nodes(nodes);
                }
                rq = rq.with_recovery_policy(slo);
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
            let scenario_kind = param_str(params, "scenario").unwrap_or("rfc1918");
            let scenario = match scenario_kind {
                "default" | "default_route_leak" => RouteLeakScenario::DefaultRouteLeak,
                "hijack" | "more_specific_hijack" => {
                    let pfx = param_str(params, "prefix")
                        .unwrap_or("10.1.0.0/24")
                        .parse()
                        .map_err(|e| ServerError::BadRequest(format!("invalid prefix: {e}")))?;
                    RouteLeakScenario::MoreSpecificHijack { prefix: pfx }
                }
                "custom" | "custom_prefixes" => {
                    let pfxs = param_str_list(params, "prefixes")
                        .into_iter()
                        .filter_map(|s| s.parse().ok())
                        .collect();
                    RouteLeakScenario::CustomPrefixes { prefixes: pfxs }
                }
                _ => match param_str(params, "prefix") {
                    Some(raw) => RouteLeakScenario::Rfc1918Leak {
                        prefix: raw
                            .parse()
                            .map_err(|e| ServerError::BadRequest(format!("invalid prefix: {e}")))?,
                    },
                    None => RouteLeakScenario::rfc1918_default(),
                },
            };
            let mut rq = RouteLeakSimulationQuestion::new(target, scenario);
            if let Some(vrf) = param_str(params, "vrf") {
                rq = rq.with_vrf(vrf);
            }
            if let Some(asn) = param_u32(params, "origin_as") {
                rq = rq.with_origin_as(asn);
            }
            if let Some(peer) = param_str(params, "peer_ip").and_then(|s| s.parse().ok()) {
                rq = rq.with_peer_ip(peer);
            }
            if let Some(nh) = param_str(params, "next_hop_ip").and_then(|s| s.parse().ok()) {
                rq = rq.with_next_hop_ip(nh);
            }
            let comms = param_str_list(params, "communities");
            if !comms.is_empty() {
                rq = rq.with_communities(comms.into_iter().collect());
            }
            let q_nodes = param_str_list(params, "quarantine_nodes");
            if !q_nodes.is_empty() {
                rq = rq.with_quarantine_nodes(q_nodes.into_iter().collect());
            }
            rq.execute_table(&dataplane)
        }
        "filter_table" => {
            let source_q = param_str(params, "source_question").unwrap_or("node_properties");
            let source_table = dispatch_question(dataset, source_q, req_nodes, &Value::Null)?;
            let mut rq = FilterTableQuestion::new();
            let cols = param_str_list(params, "columns");
            if !cols.is_empty() {
                rq = rq.with_columns(cols);
            }
            if let Some(expr) = params
                .get("filter")
                .or_else(|| params.get("filter_expr"))
                .and_then(Value::as_str)
            {
                rq = rq.with_filter(expr);
            }
            rq.execute(&source_table)
                .map_err(|e| ServerError::BadRequest(e.to_string()))?
        }
        "assertions" | "audit_suite" => {
            let suite = if params.is_object() && params.get("assertions").is_some() {
                NetworkAuditSuite::from_json(&params.to_string()).unwrap_or_else(|_| {
                    NetworkAuditSuite::new()
                        .assert_no_forwarding_loops("no_forwarding_loops")
                        .assert_zero_undefined_references("zero_undefined_references")
                        .assert_no_shadowed_acls("no_shadowed_acls")
                })
            } else {
                NetworkAuditSuite::new()
                    .assert_no_forwarding_loops("no_forwarding_loops")
                    .assert_zero_undefined_references("zero_undefined_references")
                    .assert_no_shadowed_acls("no_shadowed_acls")
            };
            let report = suite.evaluate(&snapshot, &dataplane);
            let columns = vec![
                AnswerColumn::new("name", AnswerColumnType::String),
                AnswerColumn::new("passed", AnswerColumnType::Boolean),
                AnswerColumn::new("summary", AnswerColumnType::String),
            ];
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
