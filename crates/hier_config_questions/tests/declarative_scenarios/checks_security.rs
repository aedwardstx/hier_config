use super::checks_routing::{parse_flow_from_params, parse_start_location, parse_start_locations};
use super::schema::*;
use super::*;
use hier_config_auditors::{
    ControlPlaneSecurityQuestion, RecoverySloPolicy, ResiliencyProbeFlow,
    ResiliencyScannerQuestion, RouteLeakScenario, RouteLeakSimulationQuestion,
    SiteSymmetryQuestion,
};
use hier_config_questions::PolicyPathQuestion;

macro_rules! exec_struct_q {
    ($q:ident, $nodes:expr, $types:expr, $names:expr, $snap:expr) => {{
        let mut q = $q::new();
        opt_list!(q, $nodes, with_nodes);
        opt_list!(q, $types, with_structure_types);
        opt_list!(q, $names, with_names);
        q.execute($snap)
    }};
}

macro_rules! resolve_spec {
    ($q:ident, $p:expr, $key:literal, $def:literal, $snap:expr) => {
        $q::new(param_str_or($p, $key, "specifier").unwrap_or($def))
            .execute($snap)
            .expect(stringify!($q))
    };
    ($q:ident, $p:expr, $key:literal, $def:literal, $snap:expr, with_nodes) => {{
        let mut q = $q::new(param_str_or($p, $key, "specifier").unwrap_or($def));
        opt_set!(q, param_str($p, "nodes"), with_nodes);
        q.execute($snap).expect(stringify!($q))
    }};
}

macro_rules! exec_multipath_q {
    ($q:expr, $p:expr, $nodes:expr, $dp:expr, $err:literal) => {{
        let mut q = $q;
        if $p.get("start_node").is_some() {
            q = q.with_start_location(parse_start_location($p));
        }
        let t = param_str_list($p, "target_nodes");
        opt_list!(q, if t.is_empty() { $nodes } else { t }, with_target_nodes);
        opt_set!(q, param_usize($p, "max_hops"), with_max_hops);
        opt_set!(q, param_usize($p, "max_bdd_nodes"), with_max_bdd_nodes);
        q.execute($dp).expect($err)
    }};
}

fn build_linux_tc_qos_question(p: &serde_json::Value, ctx: &str) -> LinuxTcQosQuestion {
    let node = param_str(p, "node").unwrap_or_else(|| panic!("{ctx} requires node"));
    let interface = param_str(p, "interface").unwrap_or_else(|| panic!("{ctx} requires interface"));
    let mut q = LinuxTcQosQuestion::new(node, interface, parse_flow_from_params(p));
    opt_set!(q, param_int::<u8>(p, "dscp"), with_dscp);
    opt_set!(q, param_u32(p, "fwmark"), with_fwmark);
    q
}

#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::items_after_statements
)]
pub(crate) fn run_overlay_security_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    check: &ScenarioCheck,
    shared_failover: Option<&OnceLock<Vec<hier_config_auditors::ResiliencyIssue>>>,
) -> bool {
    let p = &check.params;
    let nodes = param_str_list(p, "nodes");
    let vnis: Vec<u32> = param_int_list(p, "vnis");
    let vips = param_ip_list(p, "vips");
    let table = match check.question.as_str() {
        "evpn_rib" => {
            let mut q = EvpnRibQuestion::new();
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, vnis, with_vnis);
            opt_list!(q, param_str_list(p, "route_types"), with_route_types);
            q.execute(dataplane)
        }
        "vxlan_edges" => exec_nodes_list!(VxlanEdgesQuestion, nodes, vnis, with_vnis, dataplane),
        "vxlan_vni_properties" => {
            exec_nodes_list!(
                VxlanVniPropertiesQuestion,
                nodes,
                vnis,
                with_vnis,
                dataplane
            )
        }
        "evpn_l3_vni_properties" => {
            exec_nodes_list!(
                EvpnL3VniPropertiesQuestion,
                nodes,
                vnis,
                with_vnis,
                snapshot
            )
        }
        "mlag_properties" => exec_nodes!(MlagPropertiesQuestion, nodes, dataplane),
        "vrrp_hsrp_properties" => exec_nodes!(VrrpHsrpPropertiesQuestion, nodes, dataplane),
        "vrrp_properties" => {
            let mut q = VrrpPropertiesQuestion::new();
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, param_str_list(p, "interfaces"), with_interfaces);
            opt_list!(
                q,
                param_ip_list(p, "virtual_addresses"),
                with_virtual_addresses
            );
            opt_set!(
                q,
                param_bool(p, "exclude_shut_interfaces"),
                with_exclude_shut_interfaces
            );
            q.execute(snapshot)
        }
        "ipsec_edges" => exec_nodes!(IpsecEdgesQuestion, nodes, dataplane),
        "ipsec_session_status" => exec_nodes_list!(
            IpsecSessionStatusQuestion,
            nodes,
            param_str_list(p, "status"),
            with_status,
            dataplane
        ),
        "stp_topology" => {
            let mut q = StpTopologyQuestion::new();
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, param_int_list::<u16>(p, "vlans"), with_vlans);
            static STP_SNAP_ONCE: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if STP_SNAP_ONCE.swap(true, std::sync::atomic::Ordering::Relaxed) {
                q.execute_on_dataplane(dataplane)
            } else {
                q.execute(snapshot)
            }
        }
        "zone_policies" => {
            let mut q = ZonePoliciesQuestion::new();
            opt_set!(q, param_str(p, "node"), with_node);
            opt_set!(q, param_str(p, "src_zone"), with_src_zone);
            opt_set!(q, param_str(p, "dst_zone"), with_dst_zone);
            opt_set!(q, param_str(p, "action").map(parse_acl_action), with_action);
            q.execute(snapshot)
        }
        "nat_rules" => exec_nodes!(NatRulesQuestion, nodes, snapshot),
        "pbr_policies" => {
            let mut q = PbrPoliciesQuestion::new();
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, param_str_list(p, "policies"), with_policies);
            q.execute(dataplane)
        }
        "policy_path" => {
            let mut q = PolicyPathQuestion::new(parse_start_location(p), parse_flow_from_params(p))
                .with_bidirectional(param_bool(p, "bidirectional").unwrap_or(true))
                .with_ignore_filters(param_bool(p, "ignore_filters").unwrap_or(false));
            opt_set!(q, param_usize(p, "max_hops"), with_max_hops);
            let report = q.execute(dataplane);
            let _ = report.minimal_enforcement_cut_set.len();
            for path in &report.forward_paths {
                touch!(path; enforcement_points, enforcement_devices, stateful_firewall_devices);
                for hop in &path.hops {
                    let _ = (
                        hop.nat_applied(),
                        hop.pre_nat_flow.format_src(),
                        hop.pre_nat_flow.format_dst(),
                    );
                }
            }
            report.to_answer_table()
        }
        "resiliency_issues" => {
            let mut q = ResiliencyScannerQuestion::new();
            opt_list!(q, nodes.clone(), with_nodes);
            opt_set!(q, param_u64(p, "min_bandwidth_bps"), with_min_bandwidth_bps);
            if let (Some(det), Some(rec)) = (
                param_u64(p, "max_detection_ms"),
                param_u64(p, "max_recovery_ms"),
            ) {
                let mut slo = RecoverySloPolicy::new("scenario_slo", det, rec);
                opt_list!(slo, nodes, with_nodes);
                q = q.with_recovery_policy(slo);
            }
            let has_probes = p
                .get("probe_flows")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|a| !a.is_empty());
            if let Some(probes) = p.get("probe_flows").and_then(serde_json::Value::as_array) {
                for pv in probes {
                    q = q.with_probe_flow(ResiliencyProbeFlow::new(
                        parse_start_location(pv),
                        parse_flow_from_params(pv),
                    ));
                }
            }
            if has_probes {
                q.execute_table_with_cached_default_failover(dataplane, None)
            } else if let Some(cell) = shared_failover {
                let cached = cell.get_or_init(|| {
                    ResiliencyScannerQuestion::scan_default_asymmetric_stateful_failover(dataplane)
                });
                q.execute_table_with_cached_default_failover(dataplane, Some(cached))
            } else {
                let cached =
                    ResiliencyScannerQuestion::scan_default_asymmetric_stateful_failover(dataplane);
                q.execute_table_with_cached_default_failover(dataplane, Some(&cached))
            }
        }
        "control_plane_security" => {
            let mut q = ControlPlaneSecurityQuestion::new();
            opt_list!(q, nodes, with_nodes);
            opt_set!(
                q,
                param_bool(p, "require_max_prefix_on_ibgp"),
                with_require_max_prefix_on_ibgp
            );
            opt_set!(
                q,
                param_bool(p, "require_auth_on_ibgp"),
                with_require_auth_on_ibgp
            );
            opt_set!(q, param_bool(p, "check_copp"), with_check_copp);
            q.execute_table(snapshot)
        }
        "route_leak_simulation" => {
            let target = param_str(p, "target_node").unwrap_or("r1");
            let scenario = match param_str(p, "scenario").unwrap_or("rfc1918") {
                "default" | "default_route_leak" => RouteLeakScenario::DefaultRouteLeak,
                "hijack" | "more_specific_hijack" => RouteLeakScenario::MoreSpecificHijack {
                    prefix: param_str(p, "prefix")
                        .unwrap_or("10.1.0.0/24")
                        .parse()
                        .expect("valid hijack prefix"),
                },
                "custom" | "custom_prefixes" => RouteLeakScenario::CustomPrefixes {
                    prefixes: param_str_list(p, "prefixes")
                        .into_iter()
                        .map(|s| s.parse().expect("valid custom prefix"))
                        .collect(),
                },
                _ => {
                    param_str(p, "prefix").map_or_else(RouteLeakScenario::rfc1918_default, |raw| {
                        RouteLeakScenario::Rfc1918Leak {
                            prefix: raw.parse().expect("valid rfc1918 prefix"),
                        }
                    })
                }
            };
            let mut q = RouteLeakSimulationQuestion::new(target, scenario);
            opt_set!(q, param_str(p, "vrf"), with_vrf);
            opt_set!(q, param_u32(p, "origin_as"), with_origin_as);
            opt_set!(
                q,
                param_str(p, "peer_ip").map(|s| s.parse().expect("valid peer_ip")),
                with_peer_ip
            );
            opt_set!(
                q,
                param_str(p, "next_hop_ip").map(|s| s.parse().expect("valid next_hop_ip")),
                with_next_hop_ip
            );
            opt_list!(
                q,
                param_str_list(p, "communities")
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
                with_communities
            );
            opt_list!(
                q,
                param_str_list(p, "quarantine_nodes")
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
                with_quarantine_nodes
            );
            q.execute_table(dataplane)
        }
        "site_symmetry" => {
            let mut q = SiteSymmetryQuestion::new();
            opt_list!(q, nodes, with_nodes);
            if let Some(map_obj) = p.get("site_map").and_then(serde_json::Value::as_object) {
                let map = map_obj
                    .iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect();
                q = q.with_site_map(map);
            }
            opt_set!(q, param_str(p, "site_delimiter"), with_site_delimiter);
            opt_set!(
                q,
                param_usize(p, "snowflake_max_size"),
                with_snowflake_max_size
            );
            let report = q.execute(snapshot);
            let _ = report.canonical_cohort_count();
            if let Some(first_site) = report.cohorts.first().and_then(|c| c.members.first()) {
                let _ = report.site_cohort(first_site);
            }
            report.to_answer_table()
        }
        "virtual_servers" => {
            exec_nodes_list!(VirtualServersQuestion, nodes, vips, with_vips, dataplane)
        }
        "f5_bigip_vip_configuration" => exec_nodes_list!(
            F5BigipVipConfigurationQuestion,
            nodes,
            vips,
            with_vips,
            dataplane
        ),
        "a10_virtual_server_configuration" => exec_nodes_list!(
            A10VirtualServerConfigurationQuestion,
            nodes,
            vips,
            with_vips,
            dataplane
        ),
        "nfv_chains" => exec_nodes!(NfvChainsQuestion, nodes, dataplane),
        "sdwan_paths" => {
            let mut q = SdWanPathsQuestion::new();
            opt_list!(q, param_str_list(p, "src_nodes"), with_src_nodes);
            opt_list!(q, param_str_list(p, "dst_nodes"), with_dst_nodes);
            q.execute(dataplane, &parse_sla_evaluator(p))
        }
        "linux_tc_qos" => build_linux_tc_qos_question(p, "linux_tc_qos").execute(dataplane),
        "compare_filters" => {
            let mut q = CompareFiltersQuestion::new();
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, param_str_list(p, "filters"), with_filters);
            opt_set!(q, param_str(p, "reference_filter"), with_reference_filter);
            q.execute_same_snapshot(snapshot)
                .expect("compare_filters execute")
        }
        "find_matching_filter_lines" => {
            let mut q =
                FindMatchingFilterLinesQuestion::new().with_headers(parse_header_constraint(p));
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, param_str_list(p, "filters"), with_filters);
            q.execute(snapshot)
                .expect("find_matching_filter_lines execute")
        }
        "bidirectional_traceroute" => {
            let mut q = BidirectionalTracerouteQuestion::new(
                parse_start_location(p),
                parse_flow_from_params(p),
            );
            opt_set!(q, param_usize(p, "max_hops"), with_max_hops);
            q.execute(dataplane)
        }
        "bidirectional_reachability" => {
            let mut q =
                BidirectionalReachabilityQuestion::new().with_headers(parse_header_constraint(p));
            let starts = parse_start_locations(p);
            if starts.is_empty() {
                q = q.with_start_location(parse_start_location(p));
            } else {
                for loc in starts {
                    q = q.with_start_location(loc);
                }
            }
            opt_set!(
                q,
                param_bool(p, "require_return_success"),
                with_require_return_success
            );
            opt_set!(q, param_usize(p, "max_hops"), with_max_hops);
            q.execute(dataplane)
                .expect("bidirectional_reachability execute")
        }
        "loopback_multipath_consistency" => exec_multipath_q!(
            LoopbackMultipathConsistencyQuestion::new(),
            p,
            nodes,
            dataplane,
            "loopback_multipath_consistency execute"
        ),
        "subnet_multipath_consistency" => exec_multipath_q!(
            SubnetMultipathConsistencyQuestion::new(),
            p,
            nodes,
            dataplane,
            "subnet_multipath_consistency execute"
        ),
        _ => return false,
    };
    assert_table_expectation(scenario_name, &check.question, &table, &check.expect);
    true
}

pub(crate) fn run_modeling_coverage_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    expect: &CheckExpectation,
) {
    let summary = snapshot.modeling_coverage();
    if let Some(min_pct) = expect.min_fleet_coverage_pct {
        assert!(
            summary.fleet_coverage_pct >= min_pct,
            "scenario '{scenario_name}' [modeling_coverage]: expected fleet_coverage_pct >= {min_pct}, got {}",
            summary.fleet_coverage_pct
        );
    }
    if let Some(max_res) = expect.max_residual_lines {
        assert!(
            summary.residual_lines <= max_res,
            "scenario '{scenario_name}' [modeling_coverage]: expected residual_lines <= {max_res}, got {}",
            summary.residual_lines
        );
    }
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
    let table = AnswerTable::new("modeling_coverage", columns).with_rows(rows);
    assert_table_expectation(scenario_name, "modeling_coverage", &table, expect);
}

pub(crate) fn parse_endpoint_selector(val: &serde_json::Value) -> EndpointSelector {
    if let Some(s) = val.as_str() {
        return s
            .parse::<IpPrefix>()
            .map_or_else(|_| EndpointSelector::device(s), EndpointSelector::network);
    }
    if let Ok(sel) = serde_json::from_value::<EndpointSelector>(val.clone()) {
        return sel;
    }
    if let Some(cidr) = param_str_or(val, "network", "cidr") {
        return EndpointSelector::parse_network(cidr)
            .unwrap_or_else(|err| panic!("invalid EndpointSelector network '{cidr}': {err}"));
    }
    if let Some(dev) = param_str_or(val, "device", "node") {
        if let Some(iface) = param_str(val, "interface") {
            return EndpointSelector::interface(dev, iface);
        }
        if let Some(vrf) = param_str(val, "vrf") {
            return EndpointSelector::device_vrf(dev, vrf);
        }
        return EndpointSelector::device(dev);
    }
    panic!("invalid EndpointSelector JSON: {val}");
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn run_audit_suite_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    params: &serde_json::Value,
    expect: &CheckExpectation,
) {
    let mut suite = NetworkAuditSuite::new();
    opt_set!(suite, param_usize(params, "max_hops"), with_max_hops);
    opt_set!(
        suite,
        param_usize(params, "max_bdd_nodes"),
        with_max_bdd_nodes
    );

    let apply_builtin = |s: NetworkAuditSuite, kind: &str, name: &str, ctx: &str| match kind {
        "no_loops" | "no_forwarding_loops" => s.assert_no_forwarding_loops(name),
        "no_undefined_references" | "zero_undefined_references" => {
            s.assert_zero_undefined_references(name)
        }
        "no_shadowed_filters" | "no_shadowed_acls" => s.assert_no_shadowed_acls(name),
        other => panic!("scenario '{scenario_name}' [audit_suite]: unsupported {ctx} '{other}'"),
    };
    let (mut check_unused, mut check_bgp_compat, mut check_ospf_compat) = (false, false, false);
    for name in param_str_list(params, "checks") {
        let key = name.trim().to_ascii_lowercase();
        match key.as_str() {
            "no_unused_structures" => check_unused = true,
            "bgp_sessions_compatible" => check_bgp_compat = true,
            "ospf_sessions_compatible" => check_ospf_compat = true,
            other => {
                let canonical = match other {
                    "no_loops" | "no_forwarding_loops" => "no_loops",
                    "no_undefined_references" | "zero_undefined_references" => {
                        "no_undefined_references"
                    }
                    _ => "no_shadowed_filters",
                };
                suite = apply_builtin(suite, other, canonical, "check");
            }
        }
    }

    if let Some(assertions) = params
        .get("assertions")
        .and_then(serde_json::Value::as_array)
    {
        for (idx, item) in assertions.iter().enumerate() {
            let kind = param_str(item, "type").expect("audit_suite assertion requires 'type'");
            let default_name = format!("{kind}_{idx}");
            let name = param_str(item, "name").unwrap_or(&default_name);
            let headers = item.get("headers").map(parse_header_constraint);
            let req_src_dst = || {
                (
                    parse_endpoint_selector(item.get("src").expect("assertion requires 'src'")),
                    parse_endpoint_selector(item.get("dst").expect("assertion requires 'dst'")),
                )
            };
            let req_devs = || {
                (
                    param_str(item, "device_a").expect("assertion requires device_a"),
                    param_str(item, "device_b").expect("assertion requires device_b"),
                )
            };
            match kind.trim().to_ascii_lowercase().as_str() {
                "network_can_reach" | "require_reachability" => {
                    let (src, dst) = req_src_dst();
                    let require_all = param_bool(item, "require_all_headers").unwrap_or(false);
                    suite = suite.assert_network_can_reach(name, src, dst, headers, require_all);
                }
                "network_cannot_reach" | "forbid_reachability" => {
                    let (src, dst) = req_src_dst();
                    suite = suite.assert_network_cannot_reach(name, src, dst, headers);
                }
                "require_vrf_isolation" => {
                    let node_a = param_str_or(item, "node_a", "device_a")
                        .expect("require_vrf_isolation requires node_a/device_a");
                    let vrf_a =
                        param_str(item, "vrf_a").expect("require_vrf_isolation requires vrf_a");
                    let node_b = param_str_or(item, "node_b", "device_b").unwrap_or(node_a);
                    let vrf_b =
                        param_str(item, "vrf_b").expect("require_vrf_isolation requires vrf_b");
                    suite = suite.assert_network_cannot_reach(
                        name,
                        EndpointSelector::device_vrf(node_a, vrf_a),
                        EndpointSelector::device_vrf(node_b, vrf_b),
                        headers,
                    );
                }
                "bgp_adjacency" => {
                    let (a, b) = req_devs();
                    let pair = param_int_list::<u32>(item, "expected_as_pair");
                    let as_pair = (pair.len() >= 2).then(|| (pair[0], pair[1]));
                    suite = suite.assert_bgp_adjacency(name, a, b, as_pair);
                }
                "ospf_adjacency" => {
                    let (a, b) = req_devs();
                    suite =
                        suite.assert_ospf_adjacency(name, a, b, param_u32(item, "expected_area"));
                }
                "isis_adjacency" => {
                    let (a, b) = req_devs();
                    suite = suite.assert_isis_adjacency(
                        name,
                        a,
                        b,
                        param_str(item, "expected_level").map(parse_isis_level),
                    );
                }
                "l3_adjacency" => {
                    let (a, b) = req_devs();
                    suite = suite.assert_l3_adjacency(name, a, b);
                }
                "no_protocol_adjacency" => {
                    let proto = parse_adjacency_protocol(
                        param_str(item, "protocol")
                            .expect("no_protocol_adjacency requires protocol"),
                    );
                    let (a, b) = req_devs();
                    suite = suite.assert_no_protocol_adjacency(name, proto, a, b);
                }
                "multipath_consistency" => {
                    let (src, dst) = req_src_dst();
                    suite = suite.assert_multipath_consistency(name, src, dst, headers);
                }
                "bidirectional_reachability" => {
                    let (src, dst) = req_src_dst();
                    suite = suite.assert_bidirectional_reachability(name, src, dst, headers);
                }
                "waypoint_required" => {
                    let (src, dst) = req_src_dst();
                    let waypoints = param_str_list(item, "waypoints");
                    suite = suite.assert_waypoint_required(name, src, dst, waypoints, headers);
                }
                "zero_resiliency_issues"
                | "zero_control_plane_security_issues"
                | "route_leak_contained" => {
                    let mut obj = item.clone();
                    if let Some(map) = obj.as_object_mut()
                        && !map.contains_key("name")
                    {
                        map.insert("name".into(), serde_json::Value::String(name.to_string()));
                    }
                    let parsed: hier_config_questions::audit::NamedAssertion =
                        serde_json::from_value(obj).expect("valid NamedAssertion JSON");
                    suite = suite.with_named_assertion(parsed);
                }
                other => suite = apply_builtin(suite, other, name, "assertion type"),
            }
        }
    }

    let report = suite.evaluate(snapshot, dataplane);
    assert_ne!(format!("{report}"), "");
    assert_ne!(report.to_json().expect("AuditReport::to_json"), "");
    assert_ne!(
        serde_json::to_string(&report).expect("serde_json::to_string(AuditReport)"),
        ""
    );
    let _ = report.all_passed();
    for finding in &report.findings {
        assert_ne!(finding.to_json().expect("AuditFinding::to_json"), "");
        assert!(report.finding(&finding.name).is_some());
    }

    let mk_row = |name: String, passed: bool, summary: String| {
        AnswerRow::new()
            .with_value("name", name)
            .with_value("passed", passed)
            .with_value("summary", summary)
    };
    let (mut passed_count, mut failed_count) = (report.passed_count, report.failed_count);
    let mut rows: Vec<AnswerRow> = report
        .findings
        .iter()
        .map(|f| mk_row(f.name.clone(), f.passed, f.summary.clone()))
        .collect();

    let mut push_extra = |name: &str, passed: bool, summary: String| {
        if passed {
            passed_count += 1;
        } else {
            failed_count += 1;
        }
        rows.push(mk_row(name.to_string(), passed, summary));
    };
    let count_incompat = |tbl: &AnswerTable, col: &str| {
        tbl.rows()
            .iter()
            .filter(|r| {
                r.get(col)
                    .and_then(AnswerValue::as_str)
                    .is_some_and(|s| s != "UNIQUE_MATCH")
            })
            .count()
    };

    if check_unused {
        let unused = UnusedStructuresQuestion::new().execute(snapshot);
        push_extra(
            "no_unused_structures",
            unused.is_empty(),
            format!("{} unused structures found", unused.len()),
        );
    }
    if check_bgp_compat {
        let n = count_incompat(
            &BgpSessionCompatibilityQuestion::new().execute(dataplane),
            "configured_status",
        );
        push_extra(
            "bgp_sessions_compatible",
            n == 0,
            format!("{n} incompatible BGP sessions found"),
        );
    }
    if check_ospf_compat {
        let n = count_incompat(
            &OspfSessionCompatibilityQuestion::new().execute(dataplane),
            "session_status",
        );
        push_extra(
            "ospf_sessions_compatible",
            n == 0,
            format!("{n} incompatible OSPF sessions found"),
        );
    }

    if let Some(exp_passed) = expect.passed {
        assert_eq!(
            failed_count == 0,
            exp_passed,
            "scenario '{scenario_name}' [audit_suite]: passed mismatch (passed_count={passed_count}, failed_count={failed_count}); report:\n{report}"
        );
    }
    if let Some(exp_pc) = expect.passed_count {
        assert_eq!(
            passed_count, exp_pc,
            "scenario '{scenario_name}' [audit_suite]: passed_count mismatch; report:\n{report}"
        );
    }
    if let Some(exp_fc) = expect.failed_count {
        assert_eq!(
            failed_count, exp_fc,
            "scenario '{scenario_name}' [audit_suite]: failed_count mismatch; report:\n{report}"
        );
    }

    let columns = vec![
        AnswerColumn::new("name", AnswerColumnType::String),
        AnswerColumn::new("passed", AnswerColumnType::Boolean),
        AnswerColumn::new("summary", AnswerColumnType::String),
    ];
    let table = AnswerTable::new("audit_suite", columns).with_rows(rows);
    assert_table_expectation(scenario_name, "audit_suite", &table, expect);
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn run_introspection_audit_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    check: &ScenarioCheck,
) -> bool {
    let p = &check.params;
    let nodes = param_str_list(p, "nodes");
    let structure_types = param_str_list(p, "structure_types");
    let names = param_str_list(p, "names");
    let table = match check.question.as_str() {
        "modeling_coverage" => {
            run_modeling_coverage_check(scenario_name, snapshot, &check.expect);
            return true;
        }
        "audit_suite" => {
            run_audit_suite_check(scenario_name, snapshot, dataplane, p, &check.expect);
            return true;
        }
        "node_properties" => exec_nodes!(NodePropertiesQuestion::new(), nodes, snapshot),
        "interface_properties" => {
            let mut q = InterfacePropertiesQuestion::new();
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, param_str_list(p, "interfaces"), with_interfaces);
            opt_list!(q, param_str_list(p, "vrfs"), with_vrfs);
            if param_bool(p, "only_active") == Some(true) {
                q = q.with_only_active(true);
            }
            q.execute(snapshot)
        }
        "interface_mtu" => {
            let cmp = MtuComparator::parse(param_str(p, "comparator").unwrap_or("<"))
                .expect("valid interface_mtu comparator");
            exec_nodes!(
                InterfaceMtuQuestion::new(param_u32(p, "mtu_bytes").unwrap_or(1500), cmp),
                nodes,
                snapshot
            )
        }
        "switched_vlan_properties" => exec_nodes_list!(
            SwitchedVlanPropertiesQuestion::new(),
            nodes,
            param_int_list::<u16>(p, "vlans"),
            with_vlans,
            snapshot
        ),
        "defined_structures" => {
            exec_struct_q!(
                DefinedStructuresQuestion,
                nodes,
                structure_types,
                names,
                snapshot
            )
        }
        "referenced_structures" => {
            exec_struct_q!(
                ReferencedStructuresQuestion,
                nodes,
                structure_types,
                names,
                snapshot
            )
        }
        "named_structures" => {
            exec_struct_q!(
                NamedStructuresQuestion,
                nodes,
                structure_types,
                names,
                snapshot
            )
        }
        "file_parse_status" => exec_nodes!(FileParseStatusQuestion, nodes, snapshot),
        "outliers" => {
            let mut q = OutliersQuestion::new();
            opt_list!(q, nodes, with_nodes);
            opt_list!(q, param_str_list(p, "properties"), with_properties);
            opt_list!(q, structure_types, with_structure_types);
            opt_set!(q, param_str(p, "hypothesis"), with_hypothesis);
            q.execute(snapshot)
        }
        "compare_same_name" => {
            exec_struct_q!(
                CompareSameNameQuestion,
                nodes,
                structure_types,
                names,
                snapshot
            )
        }
        "aaa_authentication_login" => exec_nodes!(AaaAuthenticationLoginQuestion, nodes, snapshot),
        "snmp_community_clients" => exec_nodes_list!(
            SnmpCommunityClientsQuestion,
            nodes,
            param_str_list(p, "communities"),
            with_communities,
            snapshot
        ),
        "fleet_unknowns_summary" => FleetUnknownsSummaryQuestion::new()
            .with_include_benign(param_bool(p, "include_benign").unwrap_or(false))
            .execute(snapshot),
        "resolve_node_specifier" => {
            resolve_spec!(ResolveNodeSpecifierQuestion, p, "nodes", ".*", snapshot)
        }
        "resolve_interface_specifier" => resolve_spec!(
            ResolveInterfaceSpecifierQuestion,
            p,
            "interfaces",
            ".*",
            snapshot,
            with_nodes
        ),
        "resolve_ip_specifier" => ResolveIpSpecifierQuestion::new(
            param_str_or(p, "ips", "specifier")
                .expect("resolve_ip_specifier requires ips or specifier"),
        )
        .execute(snapshot)
        .expect("resolve_ip_specifier execute"),
        "resolve_filter_specifier" => resolve_spec!(
            ResolveFilterSpecifierQuestion,
            p,
            "filters",
            "/.*/",
            snapshot,
            with_nodes
        ),
        "resolve_location_specifier" => {
            resolve_spec!(
                ResolveLocationSpecifierQuestion,
                p,
                "locations",
                "/.*/",
                snapshot
            )
        }
        "resolve_ips_of_location_specifier" => resolve_spec!(
            ResolveIpsOfLocationSpecifierQuestion,
            p,
            "locations",
            "/.*/",
            snapshot
        ),
        "init_issues" => exec_nodes!(InitIssuesQuestion, nodes, snapshot),
        "parse_warning" => exec_nodes!(ParseWarningQuestion, nodes, snapshot),
        "vi_conversion_status" => exec_nodes!(ViConversionStatusQuestion, nodes, snapshot),
        "vi_conversion_warning" => exec_nodes!(ViConversionWarningQuestion, nodes, snapshot),
        "user_provided_layer1_edges" => {
            exec_nodes!(UserProvidedLayer1EdgesQuestion, nodes, snapshot)
        }
        "vi_model" => exec_nodes!(ViModelQuestion, nodes, snapshot),
        "filter_table" => {
            let source_table = match param_str(p, "source_question").unwrap_or("node_properties") {
                "routes" => RoutesQuestion::new().execute(dataplane),
                "bgp_rib" => BgpRibQuestion::new().execute(dataplane),
                "interface_properties" => InterfacePropertiesQuestion::new().execute(snapshot),
                "defined_structures" => DefinedStructuresQuestion::new().execute(snapshot),
                "ip_owners" => IpOwnersQuestion::new().execute(dataplane),
                "vi_model" => ViModelQuestion::new().execute(snapshot),
                "node_properties" => NodePropertiesQuestion::new().execute(snapshot),
                other => panic!(
                    "scenario '{scenario_name}' [filter_table]: unsupported source_question '{other}'"
                ),
            };
            let mut q = FilterTableQuestion::new();
            opt_list!(q, param_str_list(p, "columns"), with_columns);
            opt_set!(q, param_str_or(p, "filter", "filter_expr"), with_filter);
            q.execute(&source_table).expect("filter_table execute")
        }
        _ => return false,
    };
    assert_table_expectation(scenario_name, &check.question, &table, &check.expect);
    true
}

pub(crate) fn build_flow_assertion_table(
    dataplane: &Dataplane,
    p: &serde_json::Value,
) -> AnswerTable {
    match param_str(p, "source_question") {
        Some("traceroute") => {
            return TracerouteQuestion::new(parse_start_location(p), parse_flow_from_params(p))
                .execute(dataplane);
        }
        Some("bidirectional_reachability") => {
            let mut bq =
                BidirectionalReachabilityQuestion::new().with_headers(parse_header_constraint(p));
            for loc in parse_start_locations(p) {
                bq = bq.with_start_location(loc);
            }
            opt_set!(
                bq,
                param_bool(p, "require_return_success"),
                with_require_return_success
            );
            return bq
                .execute(dataplane)
                .expect("bidirectional_reachability execute for assertion");
        }
        _ => {}
    }
    let mut q = ReachabilityQuestion::new().with_headers(parse_header_constraint(p));
    for loc in parse_start_locations(p) {
        q = q.with_start_location(loc);
    }
    let actions: Vec<FlowDisposition> = param_str_list(p, "actions")
        .iter()
        .map(|s| parse_disposition(s))
        .collect();
    opt_list!(q, actions, with_actions);
    q.execute(dataplane)
        .expect("reachability execute for assertion")
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn run_assertion_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    p: &serde_json::Value,
    expect: &CheckExpectation,
) {
    let kind = param_str(p, "kind").expect("assertions check requires params.kind");
    let result = match kind.trim().to_ascii_lowercase().as_str() {
        "all_flows_accepted" => {
            assert_all_flows_accepted(&build_flow_assertion_table(dataplane, p))
        }
        "no_flows_accepted" => assert_no_flows_accepted(&build_flow_assertion_table(dataplane, p)),
        "all_flows_succeeded" => {
            assert_all_flows_succeeded(&build_flow_assertion_table(dataplane, p))
        }
        "no_flows_succeeded" => {
            assert_no_flows_succeeded(&build_flow_assertion_table(dataplane, p))
        }
        "disposition_equals" => {
            let exp_disp = parse_disposition(
                param_str_or(p, "expected_disposition", "disposition")
                    .expect("disposition_equals requires expected_disposition"),
            );
            assert_disposition_equals(&build_flow_assertion_table(dataplane, p), exp_disp)
        }
        "disposition_in" => {
            let mut allowed: Vec<FlowDisposition> = param_str_list(p, "allowed_dispositions")
                .iter()
                .map(|s| parse_disposition(s))
                .collect();
            if allowed.is_empty() {
                allowed = param_str_list(p, "dispositions")
                    .iter()
                    .map(|s| parse_disposition(s))
                    .collect();
            }
            assert_disposition_in(&build_flow_assertion_table(dataplane, p), &allowed)
        }
        "no_disposition_in" => {
            let forbidden: Vec<FlowDisposition> = param_str_list(p, "forbidden_dispositions")
                .iter()
                .map(|s| parse_disposition(s))
                .collect();
            assert_no_disposition_in(&build_flow_assertion_table(dataplane, p), &forbidden)
        }
        "bidirectional_success" | "bidirectional_reachability" => {
            let mut bq =
                BidirectionalReachabilityQuestion::new().with_headers(parse_header_constraint(p));
            for loc in parse_start_locations(p) {
                bq = bq.with_start_location(loc);
            }
            opt_set!(
                bq,
                param_bool(p, "require_return_success"),
                with_require_return_success
            );
            let tbl = bq
                .execute(dataplane)
                .expect("bidirectional_reachability execute for assertion");
            let want = param_bool(p, "expected_bidirectional")
                .or_else(|| param_bool(p, "bidirectional_success"))
                .unwrap_or(true);
            assert_bidirectional_success(&tbl, want)
        }
        "no_shadowed_filter_lines" => {
            let mut q = FilterLineReachabilityQuestion::new();
            opt_list!(q, param_str_list(p, "nodes"), with_nodes);
            assert_no_shadowed_filter_lines(
                &q.execute(snapshot)
                    .expect("filter_line_reachability execute for assertion"),
            )
        }
        "zero_undefined_references" => {
            assert_zero_undefined_references(&UndefinedReferencesQuestion::new().execute(snapshot))
        }
        "traffic_traverses_nfv" => assert_traffic_traverses_nfv(
            dataplane,
            &parse_start_location(p),
            parse_flow_from_params(p),
            param_str(p, "nfv_node").expect("traffic_traverses_nfv requires nfv_node"),
        ),
        "stp_root_bridge" | "stp_port_state" => {
            let vlan = param_int::<u16>(p, "vlan").expect("stp assertion requires vlan");
            let table = StpTopologyQuestion::new().execute_on_dataplane(dataplane);
            if kind.eq_ignore_ascii_case("stp_root_bridge") {
                assert_stp_root_bridge(
                    &table,
                    vlan,
                    param_str_or(p, "expected_root", "root_bridge")
                        .expect("stp_root_bridge requires expected_root"),
                )
            } else {
                assert_stp_port_state(
                    &table,
                    vlan,
                    param_str(p, "node").expect("stp_port_state requires node"),
                    param_str(p, "interface").expect("stp_port_state requires interface"),
                    parse_stp_port_role(
                        param_str_or(p, "expected_role", "role")
                            .expect("stp_port_state requires expected_role"),
                    ),
                )
            }
        }
        "stateful_bidirectional_reachability" => assert_stateful_bidirectional_reachability(
            dataplane,
            &parse_start_location(p),
            parse_flow_from_params(p),
        ),
        "vip_reaches_backends" => assert_vip_reaches_backends(
            dataplane,
            &parse_start_location(p),
            parse_flow_from_params(p),
            &param_ip_list(p, "expected_backends"),
        ),
        "qos_class" => assert_qos_class(
            &build_linux_tc_qos_question(p, "qos_class").execute(dataplane),
            param_str(p, "expected_class"),
            param_u32(p, "max_priority"),
            param_u64(p, "min_rate_bps").unwrap_or(0),
        ),
        other => panic!("scenario '{scenario_name}' [assertions]: unsupported kind '{other}'"),
    };
    let expected_passed = expect.passed.unwrap_or(true);
    let _ = format!("{result}");
    assert_eq!(result.is_passed(), result.passed);
    assert_eq!(result.is_failed(), !result.passed);
    assert_eq!(
        result.passed, expected_passed,
        "scenario '{scenario_name}' [assertions:{kind}]: expected passed={expected_passed}, got {result}"
    );
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn run_vxlan_underlay_reachability_check(
    scenario_name: &str,
    dataplane: &Dataplane,
    p: &serde_json::Value,
) {
    use hier_config_dataplane::evpn::{
        VXLAN_IPV4_ENCAP_OVERHEAD_BYTES, VXLAN_IPV6_ENCAP_OVERHEAD_BYTES,
        verify_vxlan_underlay_reachability, verify_vxlan_underlay_reachability_with_inner_mtu,
    };
    use hier_config_ir::{
        AclLine, IpAccessList, NeutralInterface, StaticRoute, StaticRouteNextHop, VxlanVniConfig,
    };

    let result = param_u32(p, "inner_mtu").map_or_else(
        || verify_vxlan_underlay_reachability(dataplane),
        |mtu| verify_vxlan_underlay_reachability_with_inner_mtu(dataplane, mtu),
    );
    if let Some(exp_all) = param_bool(p, "expect_all_reachable") {
        assert_eq!(
            result.all_reachable(),
            exp_all,
            "scenario '{scenario_name}' [vxlan_underlay_reachability]: all_reachable mismatch: {:?}",
            result.pairs
        );
    }
    if let Some(exp_pairs) = param_usize(p, "expect_pair_count") {
        assert_eq!(result.pairs.len(), exp_pairs);
    }
    let _ = (
        result.unreachable_pairs(),
        result.acl_blocked_pairs(),
        result.mtu_violating_pairs(),
    );

    if param_bool(p, "run_full_matrix").unwrap_or(false) {
        let mk_static = |pfx: &str, nh: &str| {
            StaticRoute::new(
                pfx.parse().expect("pfx"),
                StaticRouteNextHop::Ip {
                    address: nh.parse().expect("nh"),
                },
            )
        };
        let mk_if = |name: &str, cidr: &str, is_v6: bool, mtu: Option<u32>| {
            let mut i = NeutralInterface::new(name);
            if is_v6 {
                i.l3_mut().ipv6_addresses.push(cidr.parse().expect("v6"));
            } else {
                i.l3_mut().ipv4_addresses.push(cidr.parse().expect("v4"));
            }
            i.mtu = mtu;
            i
        };
        let mk_leaf =
            |lo: &str, e1: &str, is_v6, mtu, route: Option<(&str, &str)>, vni: (u32, u16)| {
                let mut l = NeutralConfig::new();
                l.interfaces
                    .insert("Loopback0".into(), mk_if("Loopback0", lo, is_v6, None));
                l.interfaces
                    .insert("Ethernet1".into(), mk_if("Ethernet1", e1, is_v6, Some(mtu)));
                if let Some((pfx, nh)) = route {
                    l.routing_mut().static_routes.push(mk_static(pfx, nh));
                }
                let mut v = VxlanVniConfig::l2(vni.0, vni.1);
                v.source_interface = Some("Loopback0".into());
                l.overlays_mut().vxlan_vnis.insert(vni.0, v);
                NeutralDeviceConfig::from_model(l)
            };
        let add_leaf_pair = |snap: NetworkSnapshot,
                             is_v6,
                             mtu,
                             vni,
                             l1: (&str, &str, Option<(&str, &str)>),
                             l2: (&str, &str, Option<(&str, &str)>)| {
            snap.with_device("leaf1", mk_leaf(l1.0, l1.1, is_v6, mtu, l1.2, vni))
                .with_device("leaf2", mk_leaf(l2.0, l2.1, is_v6, mtu, l2.2, vni))
        };
        let build_v4_snap = |spine_acl: Option<IpAccessList>,
                             spine_mtu: Option<u32>,
                             include_routes: bool| {
            let mut spine = NeutralConfig::new();
            let mut sp_e1 = mk_if("Ethernet1", "10.0.1.2/30", false, spine_mtu);
            if let Some(acl) = spine_acl {
                sp_e1.security_mut().ingress_ipv4_acl = Some(acl.name.clone());
                spine.security_mut().ipv4_acls.insert(acl.name.clone(), acl);
            }
            spine.interfaces.insert("Ethernet1".into(), sp_e1);
            spine.interfaces.insert(
                "Ethernet2".into(),
                mk_if("Ethernet2", "10.0.2.1/30", false, spine_mtu),
            );
            spine.routing_mut().static_routes.extend([
                mk_static("10.255.0.1/32", "10.0.1.1"),
                mk_static("10.255.0.2/32", "10.0.2.2"),
            ]);
            add_leaf_pair(
                NetworkSnapshot::new().with_device("spine", NeutralDeviceConfig::from_model(spine)),
                false,
                9000,
                (10_010, 10),
                (
                    "10.255.0.1/32",
                    "10.0.1.1/30",
                    include_routes.then_some(("10.255.0.2/32", "10.0.1.2")),
                ),
                (
                    "10.255.0.2/32",
                    "10.0.2.2/30",
                    include_routes.then_some(("10.255.0.1/32", "10.0.2.1")),
                ),
            )
        };

        // Case A: Clean IPv4 jumbo underlay
        let clean = verify_vxlan_underlay_reachability(&Dataplane::from_snapshot(&build_v4_snap(
            None,
            Some(9000),
            true,
        )));
        assert!(clean.all_reachable() && clean.pairs.len() == 2);
        assert_eq!(
            clean.pairs[0].encap_overhead_bytes,
            VXLAN_IPV4_ENCAP_OVERHEAD_BYTES
        );

        // Case B: UDP 4789 ACL block
        let base_line = |seq, action, protocol, dst_ports| AclLine {
            sequence: Some(seq),
            protocol,
            dst_ports,
            ..AclLine::new(action)
        };
        let block_acl = IpAccessList {
            name: "BLOCK_VXLAN".into(),
            lines: vec![
                base_line(
                    10,
                    AclAction::Deny,
                    IpProtocol::Udp,
                    vec![PortRange::single(4789)],
                ),
                base_line(20, AclAction::Permit, IpProtocol::Any, Vec::new()),
            ],
        };
        let blocked = verify_vxlan_underlay_reachability(&Dataplane::from_snapshot(
            &build_v4_snap(Some(block_acl), Some(9000), true),
        ));
        assert!(
            !blocked.all_reachable()
                && blocked.acl_blocked_pairs().len() == 1
                && blocked.unreachable_pairs().len() == 1
        );

        // Case C: IPv4 50B MTU violation + inner MTU 1450 pass
        let dp_mtu = Dataplane::from_snapshot(&build_v4_snap(None, Some(1500), true));
        let mtu_fail = verify_vxlan_underlay_reachability(&dp_mtu);
        assert!(!mtu_fail.all_reachable() && mtu_fail.mtu_violating_pairs().len() == 2);
        assert!(verify_vxlan_underlay_reachability_with_inner_mtu(&dp_mtu, 1450).all_reachable());

        // Case D: Missing VTEP route -> NoRoute
        let noroute = verify_vxlan_underlay_reachability(&Dataplane::from_snapshot(
            &build_v4_snap(None, Some(9000), false),
        ));
        assert!(
            !noroute.all_reachable()
                && noroute
                    .pairs
                    .iter()
                    .all(|pair| pair.dispositions.contains(&FlowDisposition::NoRoute))
        );

        // Case E: IPv6 70B MTU violation + inner MTU 1490 pass
        let snap_v6 = add_leaf_pair(
            NetworkSnapshot::new(),
            true,
            1560,
            (20_020, 20),
            (
                "2001:db8:ffff::1/128",
                "2001:db8:1::1/64",
                Some(("2001:db8:ffff::2/128", "2001:db8:1::2")),
            ),
            (
                "2001:db8:ffff::2/128",
                "2001:db8:1::2/64",
                Some(("2001:db8:ffff::1/128", "2001:db8:1::1")),
            ),
        );
        let dp_v6 = Dataplane::from_snapshot(&snap_v6);
        let v6_fail = verify_vxlan_underlay_reachability(&dp_v6);
        assert!(!v6_fail.all_reachable() && v6_fail.mtu_violating_pairs().len() == 2);
        assert_eq!(
            v6_fail.pairs[0].encap_overhead_bytes,
            VXLAN_IPV6_ENCAP_OVERHEAD_BYTES
        );
        assert!(verify_vxlan_underlay_reachability_with_inner_mtu(&dp_v6, 1490).all_reachable());
    }
}

pub(crate) fn run_destination_reachability_check(
    scenario_name: &str,
    dataplane: &Dataplane,
    p: &serde_json::Value,
    expect: &CheckExpectation,
) {
    let mut q =
        DestinationReachabilityQuestion::new(parse_header_constraint(p.get("target").unwrap_or(p)));
    for loc in parse_start_locations(p) {
        q = q.with_start_location(loc);
    }
    if let Some(allowed_arr) = p.get("allowed_flows").and_then(serde_json::Value::as_array) {
        for item in allowed_arr {
            q = q.with_allowed_flow(parse_header_constraint(item));
        }
    }
    let table = q
        .execute(dataplane)
        .expect("destination_reachability execute");
    if let Some(exp_compliant) = param_bool(p, "expect_compliant") {
        assert_eq!(
            q.is_compliant(dataplane).expect("is_compliant"),
            exp_compliant,
            "scenario '{scenario_name}' [destination_reachability]: compliance mismatch"
        );
    }
    assert_table_expectation(scenario_name, "destination_reachability", &table, expect);
}

pub(crate) fn run_test_filters_checked_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    p: &serde_json::Value,
    expect: &CheckExpectation,
) {
    let mut q = TestFiltersQuestion::new(parse_flow_from_params(p));
    opt_list!(q, param_str_list(p, "nodes"), with_nodes);
    opt_list!(q, param_str_list(p, "filters"), with_filters);
    let table = if param_bool(p, "expect_error").unwrap_or(false) {
        assert!(q.validate().is_err() && q.execute_checked(snapshot).is_err());
        q.execute(snapshot)
    } else {
        q.validate().expect("test_filters_checked validate");
        q.execute_checked(snapshot)
            .expect("test_filters_checked execute_checked")
    };
    assert_table_expectation(scenario_name, "test_filters_checked", &table, expect);
}

pub(crate) fn run_extra_declarative_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    check: &ScenarioCheck,
) -> bool {
    let p = &check.params;
    match check.question.as_str() {
        "vxlan_underlay_reachability" => {
            run_vxlan_underlay_reachability_check(scenario_name, dataplane, p);
        }
        "destination_reachability" => {
            run_destination_reachability_check(scenario_name, dataplane, p, &check.expect);
        }
        "test_filters_checked" => {
            run_test_filters_checked_check(scenario_name, snapshot, p, &check.expect);
        }
        q @ ("segmentation_audit"
        | "segmentation_proofs"
        | "pci_scope"
        | "scope_reduction"
        | "segmentation_prune_pack") => {
            let table = run_segmentation_table(scenario_name, snapshot, q, p);
            assert_table_expectation(scenario_name, q, &table, &check.expect);
        }
        _ => return false,
    }
    true
}

fn run_segmentation_table(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    question: &str,
    params: &serde_json::Value,
) -> AnswerTable {
    use hier_config_compliance::segmentation as seg;
    fn ok<T, E: std::fmt::Display>(scenario: &str, question: &str, r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("scenario '{scenario}' [{question}]: {e}"))
    }
    let req = ok(
        scenario_name,
        question,
        seg::SegmentationRequest::from_params(params),
    );
    match question {
        "segmentation_audit" | "segmentation_proofs" => {
            let report = ok(
                scenario_name,
                question,
                seg::run_segmentation_audit(snapshot, &req.policy, &req.options),
            );
            if question == "segmentation_audit" {
                seg::findings_to_answer_table(&report)
            } else {
                seg::proofs_to_answer_table(&report)
            }
        }
        "segmentation_prune_pack" => seg::prune_pack_to_answer_table(&ok(
            scenario_name,
            question,
            seg::build_prune_pack(snapshot, &req.policy, req.options.as_of.as_deref()),
        )),
        _ => {
            let scope = ok(
                scenario_name,
                question,
                seg::run_pci_scope(snapshot, &req.policy, &req.options),
            );
            if question == "pci_scope" {
                seg::scope_to_answer_table(&scope)
            } else {
                seg::candidates_to_answer_table(&scope)
            }
        }
    }
}
