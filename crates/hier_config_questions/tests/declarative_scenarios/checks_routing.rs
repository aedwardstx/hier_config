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
use hier_config_questions_core::{AnswerColumn, AnswerColumnType};

pub(crate) fn parse_start_locations(p: &serde_json::Value) -> Vec<StartLocation> {
    if p.get("start_node").is_some() {
        return vec![parse_start_location(p)];
    }
    let vrf = param_str(p, "start_vrf").unwrap_or("default");
    let enter = param_bool(p, "enter_interface").unwrap_or(true);
    let iface = param_str(p, "start_interface");
    let mut locs = Vec::new();
    for key in ["src_nodes", "start_nodes"] {
        for node in param_str_list(p, key) {
            if enter && let Some(ifname) = iface {
                locs.push(StartLocation::interface(node, ifname));
            } else {
                locs.push(StartLocation::node_vrf(node, vrf));
            }
        }
    }
    locs
}

fn build_reachability_question(
    p: &serde_json::Value,
    headers: HeaderConstraint,
) -> (
    ReachabilityQuestion,
    Vec<StartLocation>,
    bool,
    Option<usize>,
    bool,
) {
    let mut q = ReachabilityQuestion::new().with_headers(headers);
    let starts = parse_start_locations(p);
    for loc in &starts {
        q = q.with_start_location(loc.clone());
    }
    let actions: Vec<FlowDisposition> = param_str_list(p, "actions")
        .iter()
        .map(|s| parse_disposition(s))
        .collect();
    let actions_empty = actions.is_empty();
    opt_list!(q, actions, with_actions);
    let max_hops_opt = param_usize(p, "max_hops");
    opt_set!(q, max_hops_opt, with_max_hops);
    opt_set!(q, param_usize(p, "max_bdd_nodes"), with_max_bdd_nodes);
    let ignore_filters = param_bool(p, "ignore_filters").unwrap_or(false);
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
    (q, starts, actions_empty, max_hops_opt, ignore_filters)
}

fn assert_epistemic_verdict(
    scenario_name: &str,
    question: &str,
    ledger: &UnknownsLedger,
    expect: &CheckExpectation,
) {
    if let Some(exp_verdict) = &expect.verdict {
        assert_eq!(
            ledger.verdict,
            parse_verdict(exp_verdict),
            "scenario '{scenario_name}' [{question}]: verdict mismatch; entries={:?}",
            ledger.entries
        );
    }
}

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
            let action = parse_route_policy_action(param_str(p, "action").unwrap_or("permit"));
            let mut q = SearchRoutePoliciesQuestion::new(input, action);
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, param_str_list(p, "policies"), with_policies);
            opt_set!(
                q,
                parse_bgp_route_constraints(p, "output_constraints"),
                with_output_constraints
            );
            opt_set!(
                q,
                parse_bgp_route_constraints(p, "violated_output_constraints"),
                with_violated_output_constraints
            );
            q.execute(snapshot)
        }
        "compare_route_policies" => {
            let a = param_str(p, "policy_a").expect("compare_route_policies requires policy_a");
            let b = param_str(p, "policy_b").expect("compare_route_policies requires policy_b");
            let mut q = CompareRoutePoliciesQuestion::new(a, b);
            opt_list!(q, nodes, with_nodes);
            opt_set!(
                q,
                parse_bgp_route_constraints(p, "input_constraints"),
                with_input_constraints
            );
            q.execute(snapshot)
        }
        "compare_peer_group_policies" => {
            let a = param_str(p, "peer_group_a")
                .expect("compare_peer_group_policies requires peer_group_a");
            let b = param_str(p, "peer_group_b")
                .expect("compare_peer_group_policies requires peer_group_b");
            let dir = parse_route_policy_direction(param_str(p, "direction").unwrap_or("in"));
            let mut q = ComparePeerGroupPoliciesQuestion::new(a, b, dir);
            opt_list!(q, nodes, with_nodes);
            opt_set!(
                q,
                parse_bgp_route_constraints(p, "input_constraints"),
                with_input_constraints
            );
            q.execute(snapshot)
        }
        "transfer_bdd_validation" => {
            let mut q = TransferBddValidationQuestion::new();
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, param_str_list(p, "policies"), with_policies);
            opt_set!(q, param_bool(p, "retain_all_paths"), with_retain_all_paths);
            opt_set!(q, param_u64(p, "seed"), with_seed);
            q.execute(snapshot)
        }
        "isis_process_config" => exec_nodes!(IsisProcessConfigQuestion, nodes, dataplane),
        "mpls_lfib" => exec_nodes!(MplsLfibQuestion, nodes, dataplane),
        "ti_lfa_backups" => exec_nodes!(TiLfaBackupsQuestion, nodes, dataplane),
        "mpls_te_tunnels" => exec_nodes!(MplsTeTunnelsQuestion, nodes, dataplane),
        "srv6_locators" => exec_nodes!(Srv6LocatorsQuestion, nodes, dataplane),
        "srv6_sid_table" => exec_nodes!(Srv6SidTableQuestion, nodes, dataplane),
        "srv6_te_policies" => exec_nodes!(Srv6TePoliciesQuestion, nodes, dataplane),
        "srv6_ti_lfa_backups" => exec_nodes!(Srv6TiLfaBackupsQuestion, nodes, dataplane),
        "multicast_tree" => {
            let start_node = param_str(p, "start_node").unwrap_or_default();
            let source: IpAddr = param_str(p, "source")
                .unwrap_or("0.0.0.0")
                .parse()
                .expect("valid multicast source IP");
            let group: IpAddr = param_str(p, "group")
                .unwrap_or("239.0.0.1")
                .parse()
                .expect("valid multicast group IP");
            let mut q = MulticastTreeQuestion::new(start_node, source, group);
            opt_set!(q, param_str(p, "vrf"), with_vrf);
            if let Some(phase_s) = param_str(p, "phase") {
                q = q.with_phase(match phase_s {
                    "rpt" | "shared" => hier_config_forwarding::MulticastPhase::SharedTree,
                    "both" => hier_config_forwarding::MulticastPhase::Both,
                    _ => hier_config_forwarding::MulticastPhase::ShortestPathTree,
                });
            }
            q.execute(dataplane)
        }
        "multicast_rpf_audit" => exec_nodes!(MulticastRpfAuditQuestion, nodes, dataplane),
        "multicast_rp_status" => exec_nodes!(MulticastRpStatusQuestion, nodes, dataplane),
        "mvpn_pmsi_status" => exec_nodes!(MvpnPmsiStatusQuestion, nodes, dataplane),
        "evpn_multicast_smet" => exec_nodes!(EvpnMulticastSmetQuestion, nodes, dataplane),
        "management_posture" => ManagementPostureQuestion {
            nodes,
            failures_only: param_bool(p, "failures_only").unwrap_or(false),
        }
        .evaluate(snapshot),
        "telemetry_and_flow" => TelemetryAndFlowQuestion { nodes }.evaluate(snapshot),
        "vendor_extensions" => VendorExtensionsQuestion { nodes }.evaluate(snapshot),
        "test_route_policies" => {
            let dir = parse_route_policy_direction(param_str(p, "direction").unwrap_or("in"));
            exec_nodes_list!(
                TestRoutePoliciesQuestion::new(parse_route_policy_context(p)).with_direction(dir),
                nodes,
                param_str_list(p, "policies"),
                with_policies,
                snapshot
            )
        }
        "ip_owners" => exec_nodes_list!(IpOwnersQuestion, nodes, vrfs, with_vrfs, dataplane),
        "lpm_routes" => {
            let ip: IpAddr = param_str(p, "ip")
                .expect("lpm_routes requires ip")
                .parse()
                .expect("valid lpm_routes ip");
            exec_nodes_list!(
                LpmRoutesQuestion::new(ip),
                nodes,
                vrfs,
                with_vrfs,
                dataplane
            )
        }
        "unique_ip_assignments" => {
            let mut q = UniqueIpAssignmentsQuestion::new();
            opt_list!(q, vrfs, with_vrfs);
            opt_list!(q, param_ip_list(p, "ips"), with_ips);
            q.execute(dataplane)
        }
        "prefix_tracer" => {
            let prefix: IpPrefix = param_str(p, "prefix")
                .expect("prefix_tracer requires prefix")
                .parse()
                .expect("valid prefix_tracer prefix");
            exec_nodes_list!(
                PrefixTracerQuestion::new(prefix),
                nodes,
                vrfs,
                with_vrfs,
                dataplane
            )
        }
        "bgp_edges" => exec_nodes_list!(
            BgpEdgesQuestion,
            nodes,
            param_str_list(p, "remote_nodes"),
            with_remote_nodes,
            dataplane
        ),
        "ospf_edges" => exec_nodes_list!(
            OspfEdgesQuestion,
            nodes,
            param_str_list(p, "remote_nodes"),
            with_remote_nodes,
            dataplane
        ),
        "eigrp_edges" => exec_nodes!(EigrpEdgesQuestion, nodes, dataplane),
        "isis_edges" => exec_nodes!(IsisEdgesQuestion, nodes, dataplane),
        "isis_session_compatibility" => {
            exec_nodes!(IsisSessionCompatibilityQuestion, nodes, dataplane)
        }
        "bgp_session_status" => exec_nodes_list!(
            BgpSessionStatusQuestion,
            nodes,
            param_str_list(p, "status"),
            with_status,
            dataplane
        ),
        "bgp_peer_configuration" => exec_nodes!(BgpPeerConfigurationQuestion, nodes, snapshot),
        "bgp_process_configuration" => {
            exec_nodes!(BgpProcessConfigurationQuestion, nodes, snapshot)
        }
        "ospf_process_configuration" => {
            exec_nodes!(OspfProcessConfigurationQuestion, nodes, snapshot)
        }
        "ospf_area_configuration" => exec_nodes!(OspfAreaConfigurationQuestion, nodes, snapshot),
        "ospf_interface_configuration" => {
            exec_nodes!(OspfInterfaceConfigurationQuestion, nodes, snapshot)
        }
        _ => return false,
    };
    assert_table_expectation(scenario_name, &check.question, &table, &check.expect);
    true
}

fn parse_witness_flow_from_answer_value(val: &AnswerValue) -> Option<Flow> {
    let map = val.as_map()?;
    let u = |k| map.get(k)?.as_u64();
    Some(Flow {
        src_ip: map.get("src_ip")?.as_str()?.parse().ok()?,
        dst_ip: map.get("dst_ip")?.as_str()?.parse().ok()?,
        ip_protocol: u8::try_from(u("ip_protocol")?).ok()?,
        src_port: u16::try_from(u("src_port")?).ok()?,
        dst_port: u16::try_from(u("dst_port")?).ok()?,
        icmp_type: u8::try_from(u("icmp_type")?).ok()?,
        icmp_code: u8::try_from(u("icmp_code")?).ok()?,
        tcp_flags: TcpFlags::from_bits(u8::try_from(u("tcp_flags")?).ok()?),
    })
}

fn assert_witness_matches_concrete(
    scenario_name: &str,
    tracer: &TracerouteEngine<'_>,
    start: &StartLocation,
    disp: FlowDisposition,
    witness_flow: Flow,
) {
    let concrete_traces = tracer.trace(start, witness_flow);
    assert!(
        concrete_traces.iter().any(|t| t.disposition == disp),
        "scenario '{scenario_name}' [reachability witness replay]: symbolic disposition {disp:?} for flow {witness_flow:?} did not match concrete traces {:?}",
        concrete_traces
            .iter()
            .map(|t| t.disposition)
            .collect::<Vec<_>>()
    );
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
        assert_witness_matches_concrete(
            scenario_name,
            &tracer,
            start,
            parse_disposition(disp_str),
            witness_flow,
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
    run_check_with_failover(
        scenario_name,
        snapshot,
        dataplane,
        check,
        replay_symbolic_witnesses,
        None,
    );
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn run_check_with_failover(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    check: &ScenarioCheck,
    replay_symbolic_witnesses: bool,
    shared_failover: Option<&OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>>,
) {
    let p = &check.params;
    let parse_kinds = || -> Vec<StructureKind> {
        param_str_list(p, "structure_kinds")
            .iter()
            .filter_map(|s| parse_structure_kind(s))
            .collect()
    };
    let table = match check.question.as_str() {
        "routes" => {
            let mut q = RoutesQuestion::new();
            opt_list!(q, param_str_list(p, "nodes"), with_nodes);
            opt_list!(q, param_str_list(p, "vrfs"), with_vrfs);
            let protocols: Vec<RouteProtocol> = param_str_list(p, "protocols")
                .iter()
                .map(|s| parse_route_protocol(s))
                .collect();
            opt_list!(q, protocols, with_protocols);
            if let Some(prefix_str) = param_str(p, "prefix") {
                q = q.with_prefix(prefix_str.parse().expect("valid routes prefix"));
            }
            opt_set!(q, param_usize(p, "limit"), with_limit);
            q.execute(dataplane)
        }
        "bgp_rib" => exec_nodes_list!(
            BgpRibQuestion::new(),
            param_str_list(p, "nodes"),
            param_str_list(p, "vrfs"),
            with_vrfs,
            dataplane
        ),
        "assertions" => {
            run_assertion_check(scenario_name, snapshot, dataplane, p, &check.expect);
            return;
        }
        q_name @ ("layer1_edges" | "layer2_edges" | "layer2_summary_edges") => {
            let mut q = EdgesQuestion::new(if q_name == "layer1_edges" {
                EdgeType::Layer1
            } else {
                EdgeType::Layer2
            });
            if q_name == "layer2_summary_edges" {
                q = q.with_summary(true);
            } else if q_name == "layer2_edges" {
                opt_set!(q, param_bool(p, "summary"), with_summary);
            }
            opt_list!(q, param_str_list(p, "nodes"), with_nodes);
            opt_set!(q, param_usize(p, "limit"), with_limit);
            q.execute_dataplane(dataplane)
        }
        "layer3_edges" => {
            static SNAP_ONCE: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if SNAP_ONCE.swap(true, std::sync::atomic::Ordering::Relaxed) {
                EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(dataplane)
            } else {
                EdgesQuestion::new(EdgeType::Layer3).execute(snapshot)
            }
        }
        "filter_line_reachability" => {
            let mut q = FilterLineReachabilityQuestion::new();
            opt_list!(q, param_str_list(p, "nodes"), with_nodes);
            opt_list!(q, param_str_list(p, "filters"), with_filters);
            opt_set!(q, param_usize(p, "max_bdd_nodes"), with_max_bdd_nodes);
            q.execute(snapshot)
                .expect("filter_line_reachability execute")
        }
        "search_filters" => {
            let action = parse_acl_action(param_str(p, "action").unwrap_or("permit"));
            let mut q = SearchFiltersQuestion::new(action).with_headers(parse_header_constraint(p));
            opt_list!(q, param_str_list(p, "nodes"), with_nodes);
            opt_list!(q, param_str_list(p, "filters"), with_filters);
            opt_set!(q, param_usize(p, "max_bdd_nodes"), with_max_bdd_nodes);
            q.execute(snapshot).expect("search_filters execute")
        }
        "test_filters" => exec_nodes_list!(
            TestFiltersQuestion::new(parse_flow_from_params(p)),
            param_str_list(p, "nodes"),
            param_str_list(p, "filters"),
            with_filters,
            snapshot
        ),
        "detect_loops" => DetectLoopsQuestion::new()
            .execute(dataplane)
            .expect("detect_loops execute"),
        "multipath_consistency" => MultipathConsistencyQuestion::new()
            .execute(dataplane)
            .expect("multipath_consistency execute"),
        "unused_structures" => exec_nodes_list!(
            UnusedStructuresQuestion::new(),
            param_str_list(p, "nodes"),
            parse_kinds(),
            with_structure_kinds,
            snapshot
        ),
        "undefined_references" => exec_nodes_list!(
            UndefinedReferencesQuestion::new(),
            param_str_list(p, "nodes"),
            parse_kinds(),
            with_structure_kinds,
            snapshot
        ),
        "bgp_session_compatibility" => BgpSessionCompatibilityQuestion::new().execute(dataplane),
        "ospf_session_compatibility" => OspfSessionCompatibilityQuestion::new().execute(dataplane),
        "adjacency_obstructions" => {
            let mut q = hier_config_questions::AdjacencyObstructionsQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let protos = param_str_list(p, "protocols");
            if !protos.is_empty() {
                q = q.with_protocols(protos);
            }
            q.execute(dataplane)
        }
        "reachability" => {
            let headers = parse_header_constraint(p);
            let (q, starts, actions_empty, max_hops_opt, ignore_filters) =
                build_reachability_question(p, headers.clone());
            let table = q.execute(dataplane).expect("reachability execute");
            assert_table_expectation(scenario_name, "reachability", &table, &check.expect);

            // Invariant 3: Concrete <-> Symbolic witness replay.
            if replay_symbolic_witnesses && !ignore_filters && starts.len() == 1 {
                let start = &starts[0];
                let replayed_from_table = actions_empty
                    && max_hops_opt.is_none()
                    && !headers.dst_prefixes.is_empty()
                    && replay_reachability_witnesses_from_table(
                        scenario_name,
                        dataplane,
                        start,
                        &table,
                    );
                if !replayed_from_table {
                    let mut arena = BddArena::new();
                    let constraint = headers
                        .encode(&mut arena)
                        .expect("header constraint to BDD");
                    let sym = SymbolicReachabilityEngine::new(dataplane)
                        .reachability(&mut arena, start, constraint)
                        .expect("symbolic reachability witness replay");
                    let tracer = TracerouteEngine::new(dataplane);
                    for (disp, witness_flow) in sym.witnesses(&arena) {
                        assert_witness_matches_concrete(
                            scenario_name,
                            &tracer,
                            start,
                            disp,
                            witness_flow,
                        );
                    }
                }
            }
            return;
        }
        "reachability_epistemic" => {
            let (q, ..) = build_reachability_question(p, parse_header_constraint(p));
            let (table, ledger) = q
                .execute_with_epistemic(dataplane)
                .expect("reachability_epistemic execute");
            assert_epistemic_verdict(
                scenario_name,
                "reachability_epistemic",
                &ledger,
                &check.expect,
            );
            table
        }
        "traceroute_question" => {
            let start = parse_start_location(p);
            let mut q = if param_bool(p, "from_optional_src") == Some(true) {
                let dst_ip: IpAddr = param_str(p, "dst_ip")
                    .expect("dst_ip required")
                    .parse()
                    .expect("valid dst_ip");
                let src_ip: Option<IpAddr> =
                    param_str(p, "src_ip").map(|s| s.parse().expect("valid src_ip"));
                let proto = param_str_or(p, "ip_protocol", "protocol").map_or(6, parse_proto_num);
                TracerouteQuestion::from_optional_src(
                    start,
                    src_ip,
                    dst_ip,
                    proto,
                    param_int::<u16>(p, "src_port").unwrap_or(49152),
                    param_int::<u16>(p, "dst_port").unwrap_or(80),
                )
            } else {
                TracerouteQuestion::new(start, parse_flow_from_params(p))
            };
            if param_bool(p, "ignore_filters") == Some(true) {
                q = q.with_ignore_filters(true);
            }
            opt_set!(q, param_usize(p, "max_hops"), with_max_hops);
            let (table, ledger) = q.execute_with_epistemic(dataplane);
            let _ = q.epistemic_verdict_for_trace(dataplane);
            assert_epistemic_verdict(scenario_name, "traceroute_question", &ledger, &check.expect);
            table
        }
        "traceroute" => {
            let start = parse_start_location(p);
            let flow = parse_flow_from_params(p);
            let l7_ctx: Option<L7FlowContext> = p
                .get("l7")
                .map(|v| serde_json::from_value(v.clone()).expect("valid l7 context"));
            let mut engine = TracerouteEngine::new(dataplane);
            if param_bool(p, "ignore_filters") == Some(true) {
                engine = engine.with_ignore_filters(true);
            }
            if let Some(mh) = param_usize(p, "max_hops") {
                engine = engine.with_max_hops(mh);
            }
            let traces = match l7_ctx.as_ref() {
                Some(l7) => engine.with_l7_context(l7).trace(&start, flow),
                None => engine.trace(&start, flow),
            };
            assert!(
                !traces.is_empty(),
                "scenario '{scenario_name}' [traceroute]: expected at least one trace"
            );
            if let Some(min_t) = check.expect.min_traces {
                assert!(
                    traces.len() >= min_t,
                    "scenario '{scenario_name}' [traceroute]: expected >= {min_t} traces, got {}",
                    traces.len()
                );
            }
            if let Some(max_t) = check.expect.max_traces {
                assert!(
                    traces.len() <= max_t,
                    "scenario '{scenario_name}' [traceroute]: expected <= {max_t} traces, got {}",
                    traces.len()
                );
            }
            let cols = vec![
                AnswerColumn::new("disposition", AnswerColumnType::String),
                AnswerColumn::new("hop_count", AnswerColumnType::Integer),
                AnswerColumn::new("path", AnswerColumnType::String),
                AnswerColumn::new("last_step", AnswerColumnType::String),
            ];
            let trace_rows = traces
                .iter()
                .map(|t| {
                    let mut r = AnswerRow::new();
                    r.insert(
                        "disposition",
                        hier_config_questions_core::disposition_name(t.disposition),
                    );
                    r.insert("hop_count", i64::try_from(t.hops.len()).unwrap_or(0));
                    let path = t
                        .hops
                        .iter()
                        .map(|h| format!("{}({})", h.node, h.vrf))
                        .collect::<Vec<_>>()
                        .join(" -> ");
                    r.insert("path", path);
                    let last_step = t
                        .hops
                        .last()
                        .and_then(|h| h.steps.last())
                        .map_or_else(String::new, |s| format!("{s:?}"));
                    r.insert("last_step", last_step);
                    r
                })
                .collect();
            let trace_table = AnswerTable::new("traceroute", cols).with_rows(trace_rows);
            assert_table_expectation(scenario_name, "traceroute", &trace_table, &check.expect);
            return;
        }
        "unknowns_ledger" => {
            let ledger = UnknownsLedger::for_snapshot(snapshot);
            assert_epistemic_verdict(scenario_name, "unknowns_ledger", &ledger, &check.expect);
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
            return;
        }
        other => {
            if run_routing_check(scenario_name, snapshot, dataplane, check)
                || run_overlay_security_check(
                    scenario_name,
                    snapshot,
                    dataplane,
                    check,
                    shared_failover,
                )
                || run_introspection_audit_check(scenario_name, snapshot, dataplane, check)
                || run_extra_declarative_check(scenario_name, snapshot, dataplane, check)
            {
                return;
            }
            panic!("scenario '{scenario_name}': unsupported question '{other}'");
        }
    };
    assert_table_expectation(scenario_name, &check.question, &table, &check.expect);
}

pub(crate) fn parse_start_location(params: &serde_json::Value) -> StartLocation {
    let node = param_str(params, "start_node").expect("start_node required");
    let enter = param_bool(params, "enter_interface").unwrap_or(true);
    match param_str(params, "start_interface").filter(|_| enter) {
        Some(iface) => StartLocation::interface(node, iface),
        None => StartLocation::node_vrf(node, param_str(params, "start_vrf").unwrap_or("default")),
    }
}

pub(crate) fn parse_flow_from_params(params: &serde_json::Value) -> Flow {
    let ip_protocol = param_str_or(params, "ip_protocol", "protocol").map_or(6, parse_proto_num);
    let tcp_flags = if let Some(flags_obj) = params
        .get("tcp_flags")
        .and_then(serde_json::Value::as_object)
    {
        let mut bits = 0u8;
        for (k, bit) in [
            ("fin", TcpFlags::FIN),
            ("syn", TcpFlags::SYN),
            ("rst", TcpFlags::RST),
            ("psh", TcpFlags::PSH),
            ("ack", TcpFlags::ACK),
            ("urg", TcpFlags::URG),
        ] {
            if flags_obj.get(k).and_then(serde_json::Value::as_bool) == Some(true) {
                bits |= bit;
            }
        }
        TcpFlags::from_bits(bits)
    } else if ip_protocol == 6 {
        TcpFlags::from_bits(TcpFlags::SYN)
    } else {
        TcpFlags::NONE
    };
    Flow {
        src_ip: param_str(params, "src_ip")
            .unwrap_or("192.0.2.1")
            .parse()
            .expect("valid src_ip"),
        dst_ip: param_str(params, "dst_ip")
            .unwrap_or("198.51.100.1")
            .parse()
            .expect("valid dst_ip"),
        ip_protocol,
        src_port: param_int::<u16>(params, "src_port").unwrap_or(54321),
        dst_port: param_int::<u16>(params, "dst_port").unwrap_or(
            if matches!(ip_protocol, 1 | 58) {
                0
            } else {
                443
            },
        ),
        icmp_type: param_int::<u8>(params, "icmp_type").unwrap_or(0),
        icmp_code: param_int::<u8>(params, "icmp_code").unwrap_or(0),
        tcp_flags,
    }
}

pub(crate) fn verify_embedded_audit_suite(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    suite: Option<&NetworkAuditSuite>,
) -> Option<hier_config_questions::AuditReport> {
    verify_embedded_audit_suite_with_failover(scenario_name, snapshot, dataplane, suite, None)
}

pub(crate) fn verify_embedded_audit_suite_with_failover(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    suite: Option<&NetworkAuditSuite>,
    shared_failover: Option<&OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>>,
) -> Option<hier_config_questions::AuditReport> {
    let suite = suite?;
    let report = suite.evaluate_with_cached_default_failover(snapshot, dataplane, shared_failover);
    assert!(
        report.all_passed(),
        "scenario '{scenario_name}' [embedded audit_suite]: {}/{} assertions failed:\n{report}",
        report.failed_count,
        report.findings.len()
    );
    Some(report)
}

pub(crate) fn is_scenario_json_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    file_name != "manifest.json"
        && !file_name.ends_with(".override.json")
        && path.extension().and_then(|e| e.to_str()) == Some("json")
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

/// Priority weight for LPT (Longest Processing Time first) scheduling.
pub(crate) fn scenario_lpt_priority(path: &Path) -> u64 {
    match path.file_stem().and_then(|s| s.to_str()).unwrap_or("") {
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
