use super::checks_security::*;
use super::schema::*;
use super::*;
use hier_config_questions::{
    EvpnMulticastSmetQuestion, IsisProcessConfigQuestion, ManagementPostureQuestion,
    MplsLfibQuestion, MplsTeTunnelsQuestion, MulticastRpStatusQuestion, MulticastRpfAuditQuestion,
    MulticastTreeQuestion, MvpnPmsiStatusQuestion, Srv6LocatorsQuestion, Srv6SidTableQuestion,
    Srv6TePoliciesQuestion, Srv6TiLfaBackupsQuestion, TelemetryAndFlowQuestion,
    TiLfaBackupsQuestion, VendorExtensionsQuestion,
};

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn run_routing_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    check: &ScenarioCheck,
) -> bool {
    let p = &check.params;
    let nodes = param_str_list(p, "nodes");
    let vrfs = param_str_list(p, "vrfs");
    let table = match check.question.as_str() {
        "search_route_policies" => {
            let input = parse_bgp_route_constraints(p, "input_constraints").unwrap_or_default();
            let action = parse_route_policy_action(
                p.get("action").and_then(|v| v.as_str()).unwrap_or("permit"),
            );
            let mut q = SearchRoutePoliciesQuestion::new(input, action);
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let policies = param_str_list(p, "policies");
            if !policies.is_empty() {
                q = q.with_policies(policies);
            }
            if let Some(out) = parse_bgp_route_constraints(p, "output_constraints") {
                q = q.with_output_constraints(out);
            }
            if let Some(viol) = parse_bgp_route_constraints(p, "violated_output_constraints") {
                q = q.with_violated_output_constraints(viol);
            }
            q.execute(snapshot)
        }
        "compare_route_policies" => {
            let policy_a = p
                .get("policy_a")
                .and_then(|v| v.as_str())
                .expect("compare_route_policies requires policy_a");
            let policy_b = p
                .get("policy_b")
                .and_then(|v| v.as_str())
                .expect("compare_route_policies requires policy_b");
            let mut q = CompareRoutePoliciesQuestion::new(policy_a, policy_b);
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if let Some(input) = parse_bgp_route_constraints(p, "input_constraints") {
                q = q.with_input_constraints(input);
            }
            q.execute(snapshot)
        }
        "compare_peer_group_policies" => {
            let peer_group_a = p
                .get("peer_group_a")
                .and_then(|v| v.as_str())
                .expect("compare_peer_group_policies requires peer_group_a");
            let peer_group_b = p
                .get("peer_group_b")
                .and_then(|v| v.as_str())
                .expect("compare_peer_group_policies requires peer_group_b");
            let dir = parse_route_policy_direction(
                p.get("direction").and_then(|v| v.as_str()).unwrap_or("in"),
            );
            let mut q = ComparePeerGroupPoliciesQuestion::new(peer_group_a, peer_group_b, dir);
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if let Some(input) = parse_bgp_route_constraints(p, "input_constraints") {
                q = q.with_input_constraints(input);
            }
            q.execute(snapshot)
        }
        "transfer_bdd_validation" => {
            let mut q = TransferBddValidationQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let policies = param_str_list(p, "policies");
            if !policies.is_empty() {
                q = q.with_policies(policies);
            }
            if let Some(retain) = p
                .get("retain_all_paths")
                .and_then(serde_json::Value::as_bool)
            {
                q = q.with_retain_all_paths(retain);
            }
            if let Some(seed) = p.get("seed").and_then(serde_json::Value::as_u64) {
                q = q.with_seed(seed);
            }
            q.execute(snapshot)
        }
        "isis_process_config" => {
            let mut q = IsisProcessConfigQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "mpls_lfib" => {
            let mut q = MplsLfibQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "ti_lfa_backups" => {
            let mut q = TiLfaBackupsQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "mpls_te_tunnels" => {
            let mut q = MplsTeTunnelsQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "srv6_locators" => {
            let mut q = Srv6LocatorsQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "srv6_sid_table" => {
            let mut q = Srv6SidTableQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "srv6_te_policies" => {
            let mut q = Srv6TePoliciesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "srv6_ti_lfa_backups" => {
            let mut q = Srv6TiLfaBackupsQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "multicast_tree" => {
            let start_node = p
                .get("start_node")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            let source: IpAddr = p
                .get("source")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("0.0.0.0")
                .parse()
                .expect("valid multicast source IP");
            let group: IpAddr = p
                .get("group")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("239.0.0.1")
                .parse()
                .expect("valid multicast group IP");
            let mut q = MulticastTreeQuestion::new(start_node, source, group);
            if let Some(vrf) = p.get("vrf").and_then(serde_json::Value::as_str) {
                q = q.with_vrf(vrf);
            }
            if let Some(phase_s) = p.get("phase").and_then(serde_json::Value::as_str) {
                let phase = match phase_s {
                    "rpt" | "shared" => hier_config_dataplane::MulticastPhase::SharedTree,
                    "both" => hier_config_dataplane::MulticastPhase::Both,
                    _ => hier_config_dataplane::MulticastPhase::ShortestPathTree,
                };
                q = q.with_phase(phase);
            }
            q.execute(dataplane)
        }
        "multicast_rpf_audit" => {
            let mut q = MulticastRpfAuditQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "multicast_rp_status" => {
            let mut q = MulticastRpStatusQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "mvpn_pmsi_status" => {
            let mut q = MvpnPmsiStatusQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "evpn_multicast_smet" => {
            let mut q = EvpnMulticastSmetQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "management_posture" => {
            let failures_only = p
                .get("failures_only")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let q = ManagementPostureQuestion {
                nodes,
                failures_only,
            };
            q.evaluate(snapshot)
        }
        "telemetry_and_flow" => {
            let q = TelemetryAndFlowQuestion { nodes };
            q.evaluate(snapshot)
        }
        "vendor_extensions" => {
            let q = VendorExtensionsQuestion { nodes };
            q.evaluate(snapshot)
        }
        "test_route_policies" => {
            let ctx = parse_route_policy_context(p);
            let dir = parse_route_policy_direction(
                p.get("direction").and_then(|v| v.as_str()).unwrap_or("in"),
            );
            let mut q = TestRoutePoliciesQuestion::new(ctx).with_direction(dir);
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let policies = param_str_list(p, "policies");
            if !policies.is_empty() {
                q = q.with_policies(policies);
            }
            q.execute(snapshot)
        }
        "ip_owners" => {
            let mut q = IpOwnersQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vrfs.is_empty() {
                q = q.with_vrfs(vrfs);
            }
            q.execute(dataplane)
        }
        "lpm_routes" => {
            let ip: IpAddr = p
                .get("ip")
                .and_then(|v| v.as_str())
                .expect("lpm_routes requires ip")
                .parse()
                .expect("valid lpm_routes ip");
            let mut q = LpmRoutesQuestion::new(ip);
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vrfs.is_empty() {
                q = q.with_vrfs(vrfs);
            }
            q.execute(dataplane)
        }
        "unique_ip_assignments" => {
            let mut q = UniqueIpAssignmentsQuestion::new();
            if !vrfs.is_empty() {
                q = q.with_vrfs(vrfs);
            }
            let ips = param_ip_list(p, "ips");
            if !ips.is_empty() {
                q = q.with_ips(ips);
            }
            q.execute(dataplane)
        }
        "prefix_tracer" => {
            let prefix: IpPrefix = p
                .get("prefix")
                .and_then(|v| v.as_str())
                .expect("prefix_tracer requires prefix")
                .parse()
                .expect("valid prefix_tracer prefix");
            let mut q = PrefixTracerQuestion::new(prefix);
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vrfs.is_empty() {
                q = q.with_vrfs(vrfs);
            }
            q.execute(dataplane)
        }
        "bgp_edges" => {
            let mut q = BgpEdgesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let remote_nodes = param_str_list(p, "remote_nodes");
            if !remote_nodes.is_empty() {
                q = q.with_remote_nodes(remote_nodes);
            }
            q.execute(dataplane)
        }
        "ospf_edges" => {
            let mut q = OspfEdgesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let remote_nodes = param_str_list(p, "remote_nodes");
            if !remote_nodes.is_empty() {
                q = q.with_remote_nodes(remote_nodes);
            }
            q.execute(dataplane)
        }
        "eigrp_edges" => {
            let mut q = EigrpEdgesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "isis_edges" => {
            let mut q = IsisEdgesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "isis_session_compatibility" => {
            let mut q = IsisSessionCompatibilityQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "bgp_session_status" => {
            let mut q = BgpSessionStatusQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let status = param_str_list(p, "status");
            if !status.is_empty() {
                q = q.with_status(status);
            }
            q.execute(dataplane)
        }
        "bgp_peer_configuration" => {
            let mut q = BgpPeerConfigurationQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "bgp_process_configuration" => {
            let mut q = BgpProcessConfigurationQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "ospf_process_configuration" => {
            let mut q = OspfProcessConfigurationQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "ospf_area_configuration" => {
            let mut q = OspfAreaConfigurationQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "ospf_interface_configuration" => {
            let mut q = OspfInterfaceConfigurationQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        _ => return false,
    };
    assert_table_expectation(scenario_name, &check.question, &table, &check.expect);
    true
}

fn parse_witness_flow_from_answer_value(val: &AnswerValue) -> Option<Flow> {
    let map = val.as_map()?;
    let src_ip: IpAddr = map.get("src_ip")?.as_str()?.parse().ok()?;
    let dst_ip: IpAddr = map.get("dst_ip")?.as_str()?.parse().ok()?;
    let ip_protocol = u8::try_from(map.get("ip_protocol")?.as_u64()?).ok()?;
    let src_port = u16::try_from(map.get("src_port")?.as_u64()?).ok()?;
    let dst_port = u16::try_from(map.get("dst_port")?.as_u64()?).ok()?;
    let icmp_type = u8::try_from(map.get("icmp_type")?.as_u64()?).ok()?;
    let icmp_code = u8::try_from(map.get("icmp_code")?.as_u64()?).ok()?;
    let tcp_flags_bits = u8::try_from(map.get("tcp_flags")?.as_u64()?).ok()?;
    Some(Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type,
        icmp_code,
        tcp_flags: TcpFlags::from_bits(tcp_flags_bits),
    })
}

fn replay_reachability_witnesses_from_table(
    scenario_name: &str,
    dataplane: &Dataplane,
    start: &StartLocation,
    table: &AnswerTable,
) -> bool {
    let tracer = TracerouteEngine::new(dataplane);
    let mut replayed_any = false;
    for row in table {
        let Some(disp_str) = row.get("disposition").and_then(AnswerValue::as_str) else {
            return false;
        };
        let Some(witness_flow) = row
            .get("witness_flow")
            .and_then(parse_witness_flow_from_answer_value)
        else {
            return false;
        };
        let disp = parse_disposition(disp_str);
        let concrete_traces = tracer.trace(start, witness_flow);
        assert!(
            concrete_traces.iter().any(|t| t.disposition == disp),
            "scenario '{scenario_name}' [reachability witness replay]: symbolic disposition {disp:?} for flow {witness_flow:?} did not match concrete traces {:?}",
            concrete_traces
                .iter()
                .map(|t| t.disposition)
                .collect::<Vec<_>>()
        );
        replayed_any = true;
    }
    replayed_any
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn run_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    check: &ScenarioCheck,
    replay_symbolic_witnesses: bool,
) {
    let p = &check.params;
    match check.question.as_str() {
        "routes" => {
            let mut q = RoutesQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let vrfs = param_str_list(p, "vrfs");
            if !vrfs.is_empty() {
                q = q.with_vrfs(vrfs);
            }
            let protocols: Vec<RouteProtocol> = param_str_list(p, "protocols")
                .iter()
                .map(|s| parse_route_protocol(s))
                .collect();
            if !protocols.is_empty() {
                q = q.with_protocols(protocols);
            }
            if let Some(prefix_str) = p.get("prefix").and_then(serde_json::Value::as_str) {
                let pfx: IpPrefix = prefix_str.parse().expect("valid routes prefix");
                q = q.with_prefix(pfx);
            }
            if let Some(limit) = p
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_limit(limit);
            }
            let table = q.execute(dataplane);
            assert_table_expectation(scenario_name, "routes", &table, &check.expect);
        }
        "bgp_rib" => {
            let mut q = BgpRibQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let vrfs = param_str_list(p, "vrfs");
            if !vrfs.is_empty() {
                q = q.with_vrfs(vrfs);
            }
            let table = q.execute(dataplane);
            assert_table_expectation(scenario_name, "bgp_rib", &table, &check.expect);
        }
        "assertions" => {
            run_assertion_check(scenario_name, snapshot, dataplane, p, &check.expect);
        }
        "layer1_edges" => {
            let mut q = EdgesQuestion::new(EdgeType::Layer1);
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if let Some(limit) = p
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_limit(limit);
            }
            let table = q.execute_dataplane(dataplane);
            assert_table_expectation(scenario_name, "layer1_edges", &table, &check.expect);
        }
        "layer2_edges" => {
            let mut q = EdgesQuestion::new(EdgeType::Layer2);
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if let Some(summary) = p.get("summary").and_then(serde_json::Value::as_bool) {
                q = q.with_summary(summary);
            }
            if let Some(limit) = p
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_limit(limit);
            }
            let table = q.execute_dataplane(dataplane);
            assert_table_expectation(scenario_name, "layer2_edges", &table, &check.expect);
        }
        "layer2_summary_edges" => {
            let mut q = EdgesQuestion::new(EdgeType::Layer2).with_summary(true);
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if let Some(limit) = p
                .get("limit")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_limit(limit);
            }
            let table = q.execute_dataplane(dataplane);
            assert_table_expectation(scenario_name, "layer2_summary_edges", &table, &check.expect);
        }
        "layer3_edges" => {
            static SNAP_ONCE: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            let table = if SNAP_ONCE.swap(true, std::sync::atomic::Ordering::Relaxed) {
                EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(dataplane)
            } else {
                EdgesQuestion::new(EdgeType::Layer3).execute(snapshot)
            };
            assert_table_expectation(scenario_name, "layer3_edges", &table, &check.expect);
        }
        "filter_line_reachability" => {
            let mut q = FilterLineReachabilityQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let filters = param_str_list(p, "filters");
            if !filters.is_empty() {
                q = q.with_filters(filters);
            }
            if let Some(max_bdd) = p
                .get("max_bdd_nodes")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_max_bdd_nodes(max_bdd);
            }
            let table = q
                .execute(snapshot)
                .expect("filter_line_reachability execute");
            assert_table_expectation(
                scenario_name,
                "filter_line_reachability",
                &table,
                &check.expect,
            );
        }
        "search_filters" => {
            let headers = parse_header_constraint(p);
            let action = match p
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("permit")
                .to_ascii_lowercase()
                .as_str()
            {
                "deny" => AclAction::Deny,
                _ => AclAction::Permit,
            };
            let mut q = SearchFiltersQuestion::new(action).with_headers(headers);
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let filters = param_str_list(p, "filters");
            if !filters.is_empty() {
                q = q.with_filters(filters);
            }
            if let Some(max_bdd) = p
                .get("max_bdd_nodes")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_max_bdd_nodes(max_bdd);
            }
            let table = q.execute(snapshot).expect("search_filters execute");
            assert_table_expectation(scenario_name, "search_filters", &table, &check.expect);
        }
        "test_filters" => {
            let flow = parse_flow_from_params(p);
            let mut q = TestFiltersQuestion::new(flow);
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let filters = param_str_list(p, "filters");
            if !filters.is_empty() {
                q = q.with_filters(filters);
            }
            let table = q.execute(snapshot);
            assert_table_expectation(scenario_name, "test_filters", &table, &check.expect);
        }
        "detect_loops" => {
            let table = DetectLoopsQuestion::new()
                .execute(dataplane)
                .expect("detect_loops execute");
            assert_table_expectation(scenario_name, "detect_loops", &table, &check.expect);
        }
        "multipath_consistency" => {
            let table = MultipathConsistencyQuestion::new()
                .execute(dataplane)
                .expect("multipath_consistency execute");
            assert_table_expectation(
                scenario_name,
                "multipath_consistency",
                &table,
                &check.expect,
            );
        }
        "unused_structures" => {
            let mut q = UnusedStructuresQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let kinds: Vec<StructureKind> = param_str_list(p, "structure_kinds")
                .iter()
                .filter_map(|s| parse_structure_kind(s))
                .collect();
            if !kinds.is_empty() {
                q = q.with_structure_kinds(kinds);
            }
            let table = q.execute(snapshot);
            assert_table_expectation(scenario_name, "unused_structures", &table, &check.expect);
        }
        "undefined_references" => {
            let mut q = UndefinedReferencesQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let kinds: Vec<StructureKind> = param_str_list(p, "structure_kinds")
                .iter()
                .filter_map(|s| parse_structure_kind(s))
                .collect();
            if !kinds.is_empty() {
                q = q.with_structure_kinds(kinds);
            }
            let table = q.execute(snapshot);
            assert_table_expectation(scenario_name, "undefined_references", &table, &check.expect);
        }
        "bgp_session_compatibility" => {
            let table = BgpSessionCompatibilityQuestion::new().execute(dataplane);
            assert_table_expectation(
                scenario_name,
                "bgp_session_compatibility",
                &table,
                &check.expect,
            );
        }
        "ospf_session_compatibility" => {
            let table = OspfSessionCompatibilityQuestion::new().execute(dataplane);
            assert_table_expectation(
                scenario_name,
                "ospf_session_compatibility",
                &table,
                &check.expect,
            );
        }
        "reachability" => {
            let headers = parse_header_constraint(p);
            let mut q = ReachabilityQuestion::new().with_headers(headers.clone());
            let start_opt = p
                .get("start_node")
                .and_then(|v| v.as_str())
                .map(|_| parse_start_location(p));
            if let Some(start) = &start_opt {
                q = q.with_start_location(start.clone());
            }
            let actions: Vec<FlowDisposition> = param_str_list(p, "actions")
                .iter()
                .map(|s| parse_disposition(s))
                .collect();
            let actions_empty = actions.is_empty();
            if !actions_empty {
                q = q.with_actions(actions);
            }
            let max_hops_opt = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok());
            if let Some(max_hops) = max_hops_opt {
                q = q.with_max_hops(max_hops);
            }
            if let Some(max_bdd) = p
                .get("max_bdd_nodes")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_max_bdd_nodes(max_bdd);
            }
            let ignore_filters = p
                .get("ignore_filters")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if ignore_filters {
                q = q.with_ignore_filters(true);
            }
            let req_transit = param_str_list(p, "required_transit_nodes");
            let forb_transit = param_str_list(p, "forbidden_transit_nodes");
            if !req_transit.is_empty() || !forb_transit.is_empty() {
                q = q.with_path_constraints(hier_config_dataplane::symbolic::PathConstraints {
                    required_transit_nodes: req_transit.into_iter().collect(),
                    forbidden_transit_nodes: forb_transit.into_iter().collect(),
                });
            }
            let table = q.execute(dataplane).expect("reachability execute");
            assert_table_expectation(scenario_name, "reachability", &table, &check.expect);

            // Invariant 3: Concrete <-> Symbolic witness replay.
            if replay_symbolic_witnesses
                && !ignore_filters
                && let Some(start) = start_opt
            {
                let replayed_from_table = actions_empty
                    && max_hops_opt.is_none()
                    && !headers.dst_prefixes.is_empty()
                    && replay_reachability_witnesses_from_table(
                        scenario_name,
                        dataplane,
                        &start,
                        &table,
                    );
                if !replayed_from_table {
                    let mut arena = BddArena::new();
                    let constraint = headers
                        .encode(&mut arena)
                        .expect("header constraint to BDD");
                    let sym = SymbolicReachabilityEngine::new(dataplane)
                        .reachability(&mut arena, &start, constraint)
                        .expect("symbolic reachability witness replay");
                    let tracer = TracerouteEngine::new(dataplane);
                    for (disp, witness_flow) in sym.witnesses(&arena) {
                        let concrete_traces = tracer.trace(&start, witness_flow);
                        assert!(
                            concrete_traces.iter().any(|t| t.disposition == disp),
                            "scenario '{scenario_name}' [reachability witness replay]: symbolic disposition {disp:?} for flow {witness_flow:?} did not match concrete traces {:?}",
                            concrete_traces
                                .iter()
                                .map(|t| t.disposition)
                                .collect::<Vec<_>>()
                        );
                    }
                }
            }
        }
        "reachability_epistemic" => {
            let headers = parse_header_constraint(p);
            let mut q = ReachabilityQuestion::new().with_headers(headers);
            if p.get("start_node").is_some() {
                q = q.with_start_location(parse_start_location(p));
            }
            let actions: Vec<FlowDisposition> = param_str_list(p, "actions")
                .iter()
                .map(|s| parse_disposition(s))
                .collect();
            let actions_empty = actions.is_empty();
            if !actions_empty {
                q = q.with_actions(actions);
            }
            let max_hops_opt = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok());
            if let Some(max_hops) = max_hops_opt {
                q = q.with_max_hops(max_hops);
            }
            if let Some(max_bdd) = p
                .get("max_bdd_nodes")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_max_bdd_nodes(max_bdd);
            }
            let (table, ledger) = q
                .execute_with_epistemic(dataplane)
                .expect("reachability_epistemic execute");
            if let Some(exp_verdict) = &check.expect.verdict {
                assert_eq!(
                    ledger.verdict,
                    parse_verdict(exp_verdict),
                    "scenario '{scenario_name}' [reachability_epistemic]: verdict mismatch; entries={:?}",
                    ledger.entries
                );
            }
            assert_table_expectation(
                scenario_name,
                "reachability_epistemic",
                &table,
                &check.expect,
            );
        }
        "traceroute_question" => {
            let start = parse_start_location(p);
            let mut q = if p
                .get("from_optional_src")
                .and_then(serde_json::Value::as_bool)
                == Some(true)
            {
                let dst_ip: IpAddr = p
                    .get("dst_ip")
                    .and_then(|v| v.as_str())
                    .expect("dst_ip required")
                    .parse()
                    .expect("valid dst_ip");
                let src_ip: Option<IpAddr> = p
                    .get("src_ip")
                    .and_then(|v| v.as_str())
                    .map(|s| s.parse().expect("valid src_ip"));
                let proto = p
                    .get("ip_protocol")
                    .and_then(|v| v.as_str())
                    .map_or(6, parse_proto_num);
                let src_port = p
                    .get("src_port")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(49152);
                let dst_port = p
                    .get("dst_port")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(80);
                TracerouteQuestion::from_optional_src(
                    start, src_ip, dst_ip, proto, src_port, dst_port,
                )
            } else {
                let flow = parse_flow_from_params(p);
                TracerouteQuestion::new(start, flow)
            };
            if p.get("ignore_filters").and_then(serde_json::Value::as_bool) == Some(true) {
                q = q.with_ignore_filters(true);
            }
            let max_hops_opt = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok());
            if let Some(max_hops) = max_hops_opt {
                q = q.with_max_hops(max_hops);
            }
            let (table, ledger) = q.execute_with_epistemic(dataplane);
            let _verdict_info = q.epistemic_verdict_for_trace(dataplane);
            if let Some(exp_verdict) = &check.expect.verdict {
                assert_eq!(
                    ledger.verdict,
                    parse_verdict(exp_verdict),
                    "scenario '{scenario_name}' [traceroute_question]: verdict mismatch; entries={:?}",
                    ledger.entries
                );
            }
            assert_table_expectation(scenario_name, "traceroute_question", &table, &check.expect);
        }
        "traceroute" => {
            let start = parse_start_location(p);
            let flow = parse_flow_from_params(p);
            let l7_ctx: Option<L7FlowContext> = p
                .get("l7")
                .map(|v| serde_json::from_value(v.clone()).expect("valid l7 context"));
            let engine = TracerouteEngine::new(dataplane);
            let traces = match l7_ctx.as_ref() {
                Some(l7) => engine.with_l7_context(l7).trace(&start, flow),
                None => engine.trace(&start, flow),
            };
            assert!(
                !traces.is_empty(),
                "scenario '{scenario_name}' [traceroute]: expected at least one trace"
            );
            if let Some(exp_disp) = &check.expect.disposition {
                let expected = parse_disposition(exp_disp);
                assert!(
                    traces.iter().any(|t| t.disposition == expected),
                    "scenario '{scenario_name}' [traceroute]: expected disposition {expected:?}, got {:?}",
                    traces.iter().map(|t| t.disposition).collect::<Vec<_>>()
                );
            }
        }
        "unknowns_ledger" => {
            let ledger = UnknownsLedger::for_snapshot(snapshot);
            if let Some(exp_verdict) = &check.expect.verdict {
                assert_eq!(
                    ledger.verdict,
                    parse_verdict(exp_verdict),
                    "scenario '{scenario_name}' [unknowns_ledger]: verdict mismatch; entries={:?}",
                    ledger.entries
                );
            }
            for lineage in &check.expect.contains_lineages {
                assert!(
                    ledger.entries.iter().any(|e| &e.lineage == lineage),
                    "scenario '{scenario_name}' [unknowns_ledger]: missing lineage {lineage:?} in {:?}",
                    ledger.entries
                );
            }
            for prefix in &check.expect.excludes_prefixes {
                assert!(
                    !ledger
                        .entries
                        .iter()
                        .any(|e| e.lineage.first().is_some_and(|first| first == prefix)),
                    "scenario '{scenario_name}' [unknowns_ledger]: unexpected prefix '{prefix}' in {:?}",
                    ledger.entries
                );
            }
        }
        other => {
            if run_routing_check(scenario_name, snapshot, dataplane, check)
                || run_overlay_security_check(scenario_name, snapshot, dataplane, check)
                || run_introspection_audit_check(scenario_name, snapshot, dataplane, check)
                || run_extra_declarative_check(scenario_name, snapshot, dataplane, check)
            {
                return;
            }
            panic!("scenario '{scenario_name}': unsupported question '{other}'");
        }
    }
}

pub(crate) fn parse_start_location(params: &serde_json::Value) -> StartLocation {
    let node = params
        .get("start_node")
        .and_then(|v| v.as_str())
        .expect("start_node required");
    if let Some(iface) = params.get("start_interface").and_then(|v| v.as_str()) {
        StartLocation::interface(node, iface)
    } else {
        let vrf = params
            .get("start_vrf")
            .and_then(|v| v.as_str())
            .unwrap_or("default");
        StartLocation::node_vrf(node, vrf)
    }
}

pub(crate) fn parse_flow_from_params(params: &serde_json::Value) -> Flow {
    let src_ip: IpAddr = params
        .get("src_ip")
        .and_then(|v| v.as_str())
        .unwrap_or("192.0.2.1")
        .parse()
        .expect("valid src_ip");
    let dst_ip: IpAddr = params
        .get("dst_ip")
        .and_then(|v| v.as_str())
        .unwrap_or("198.51.100.1")
        .parse()
        .expect("valid dst_ip");
    let ip_protocol = params
        .get("ip_protocol")
        .and_then(|v| v.as_str())
        .map_or(6, parse_proto_num);
    let src_port = params
        .get("src_port")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(54321);
    let dst_port = params
        .get("dst_port")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(443);
    Flow {
        src_ip,
        dst_ip,
        ip_protocol,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

pub(crate) fn is_scenario_json_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name == "manifest.json" || file_name.ends_with(".override.json") {
        return false;
    }
    path.extension().and_then(|e| e.to_str()) == Some("json")
}

pub(crate) fn collect_scenario_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", dir.display()))
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            collect_scenario_files(&path, out);
        } else if path.is_file() && is_scenario_json_file(&path) {
            out.push(path);
        }
    }
}

/// Returns true for self-contained invariant suites that build their own internal
/// fixtures and do not depend on `[fast]` / `[fork]` dataplane differences.
/// Running these on `[ref]` only preserves 100% of assertions and coverage while
/// avoiding redundant 2x-3x execution.
pub(crate) fn is_self_contained_check(question: &str) -> bool {
    matches!(
        question,
        "core_ir_deep_invariants"
            | "questions_deep_surface_invariants"
            | "answer_and_questions_invariants"
            | "dataplane_fib_arena_bdd_invariants"
            | "topology_l2_snapshot_invariants"
            | "bgp_ir_and_nat_acl_deep_invariants"
            | "openconfig_codec_suite"
            | "minesweeper_wave3_suite"
            | "dataplane_wave2_security_suite"
            | "igp_wave2_suite"
            | "questions_wave3_suite"
            | "hier_config_core_remediation"
            | "hier_config_core_formats"
            | "hier_config_core_views"
            | "hier_config_core_tree_driver"
    )
}

/// Priority weight for LPT (Longest Processing Time first) scheduling so the
/// heaviest scenarios start at t=0 and never sit at the tail.
pub(crate) fn scenario_lpt_priority(path: &Path) -> u64 {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    match stem {
        "dataplane_control_fib_minesweeper_deep_mcdc" => 10_000_000,
        "dataplane_nat_pbr_fw_bdd_simd_mcdc" => 9_000_000,
        "dataplane_ctrl_fib_arena_rib_w3_mcdc" => 8_000_000,
        "dataplane_nat_pbr_fw_cloud_deep_mcdc" => 7_000_000,
        "dataplane_nat_bdd_ap_fw_w3_mcdc" => 6_000_000,
        "clos_scale_fast_paths_mcdc" => 5_000_000,
        "dataplane_ctrl_fib_rib_arena_mcdc" => 4_500_000,
        "c92_w2_runner_deep_surface_mcdc" => 4_000_000,
        "core_remediation_formats_views_mcdc" => 3_500_000,
        "questions_answer_analysis_vrrp_deep_mcdc" => 3_200_000,
        "c92_w2_control_plane_minesweeper_mcdc" => 3_000_000,
        _ => fs::metadata(path).map_or(0, |m| m.len()),
    }
}
