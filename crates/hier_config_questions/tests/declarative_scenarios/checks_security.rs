use super::checks_routing::{parse_flow_from_params, parse_start_location};
use super::schema::*;
use super::*;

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
) -> bool {
    let p = &check.params;
    let nodes = param_str_list(p, "nodes");
    let vnis = param_u32_list(p, "vnis");
    let vips = param_ip_list(p, "vips");
    let table = match check.question.as_str() {
        "evpn_rib" => {
            let mut q = EvpnRibQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vnis.is_empty() {
                q = q.with_vnis(vnis);
            }
            let route_types = param_str_list(p, "route_types");
            if !route_types.is_empty() {
                q = q.with_route_types(route_types);
            }
            q.execute(dataplane)
        }
        "vxlan_edges" => {
            let mut q = VxlanEdgesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vnis.is_empty() {
                q = q.with_vnis(vnis);
            }
            q.execute(dataplane)
        }
        "vxlan_vni_properties" => {
            let mut q = VxlanVniPropertiesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vnis.is_empty() {
                q = q.with_vnis(vnis);
            }
            q.execute(dataplane)
        }
        "evpn_l3_vni_properties" => {
            let mut q = EvpnL3VniPropertiesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vnis.is_empty() {
                q = q.with_vnis(vnis);
            }
            q.execute(snapshot)
        }
        "mlag_properties" => {
            let mut q = MlagPropertiesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "vrrp_hsrp_properties" => {
            let mut q = VrrpHsrpPropertiesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "vrrp_properties" => {
            let mut q = VrrpPropertiesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let interfaces = param_str_list(p, "interfaces");
            if !interfaces.is_empty() {
                q = q.with_interfaces(interfaces);
            }
            let virtual_addresses = param_ip_list(p, "virtual_addresses");
            if !virtual_addresses.is_empty() {
                q = q.with_virtual_addresses(virtual_addresses);
            }
            if let Some(exclude_shut) = p
                .get("exclude_shut_interfaces")
                .and_then(serde_json::Value::as_bool)
            {
                q = q.with_exclude_shut_interfaces(exclude_shut);
            }
            q.execute(snapshot)
        }
        "ipsec_edges" => {
            let mut q = IpsecEdgesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "ipsec_session_status" => {
            let mut q = IpsecSessionStatusQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let status = param_str_list(p, "status");
            if !status.is_empty() {
                q = q.with_status(status);
            }
            q.execute(dataplane)
        }
        "stp_topology" => {
            let mut q = StpTopologyQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let vlans = param_u16_list(p, "vlans");
            if !vlans.is_empty() {
                q = q.with_vlans(vlans);
            }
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
            if let Some(node) = p.get("node").and_then(|v| v.as_str()) {
                q = q.with_node(node);
            }
            if let Some(src_zone) = p.get("src_zone").and_then(|v| v.as_str()) {
                q = q.with_src_zone(src_zone);
            }
            if let Some(dst_zone) = p.get("dst_zone").and_then(|v| v.as_str()) {
                q = q.with_dst_zone(dst_zone);
            }
            if let Some(action) = p.get("action").and_then(|v| v.as_str()) {
                q = q.with_action(parse_acl_action(action));
            }
            q.execute(snapshot)
        }
        "nat_rules" => {
            let mut q = NatRulesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "policy_path" => {
            let start = parse_start_location(p);
            let flow = crate::checks_routing::parse_flow_from_params(p);
            let bidirectional = p
                .get("bidirectional")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            let ignore_filters = p
                .get("ignore_filters")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let mut q = hier_config_questions::PolicyPathQuestion::new(start, flow)
                .with_bidirectional(bidirectional)
                .with_ignore_filters(ignore_filters);
            if let Some(hops) = p.get("max_hops").and_then(serde_json::Value::as_u64) {
                q = q.with_max_hops(usize::try_from(hops).unwrap_or(32));
            }
            let report = q.execute(dataplane);
            let _ = report.minimal_enforcement_cut_set.len();
            for path in &report.forward_paths {
                let _ = path.enforcement_points();
                let _ = path.enforcement_devices();
                let _ = path.stateful_firewall_devices();
                for hop in &path.hops {
                    let _ = hop.nat_applied();
                    let _ = hop.pre_nat_flow.format_src();
                    let _ = hop.pre_nat_flow.format_dst();
                }
            }
            report.to_answer_table()
        }
        "resiliency_issues" => {
            let mut q = hier_config_questions::ResiliencyScannerQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes.clone());
            }
            if let Some(bw) = p
                .get("min_bandwidth_bps")
                .and_then(serde_json::Value::as_u64)
            {
                q = q.with_min_bandwidth_bps(bw);
            }
            if let (Some(det), Some(rec)) = (
                p.get("max_detection_ms")
                    .and_then(serde_json::Value::as_u64),
                p.get("max_recovery_ms").and_then(serde_json::Value::as_u64),
            ) {
                let mut slo =
                    hier_config_questions::RecoverySloPolicy::new("scenario_slo", det, rec);
                if !nodes.is_empty() {
                    slo = slo.with_nodes(nodes);
                }
                q = q.with_recovery_policy(slo);
            }
            if let Some(probes) = p.get("probe_flows").and_then(serde_json::Value::as_array) {
                for probe_val in probes {
                    let start = parse_start_location(probe_val);
                    let flow = crate::checks_routing::parse_flow_from_params(probe_val);
                    let probe = hier_config_questions::ResiliencyProbeFlow::new(start, flow);
                    q = q.with_probe_flow(probe);
                }
            }
            let _ = hier_config_questions::find_resiliency_issues(dataplane);
            q.execute_table(dataplane)
        }
        "control_plane_security" => {
            let mut q = hier_config_questions::ControlPlaneSecurityQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if let Some(v) = p
                .get("require_max_prefix_on_ibgp")
                .and_then(serde_json::Value::as_bool)
            {
                q = q.with_require_max_prefix_on_ibgp(v);
            }
            if let Some(v) = p
                .get("require_auth_on_ibgp")
                .and_then(serde_json::Value::as_bool)
            {
                q = q.with_require_auth_on_ibgp(v);
            }
            if let Some(v) = p.get("check_copp").and_then(serde_json::Value::as_bool) {
                q = q.with_check_copp(v);
            }
            q.execute_table(snapshot)
        }
        "route_leak_simulation" => {
            let target = p
                .get("target_node")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("r1");
            let scenario_kind = p
                .get("scenario")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("rfc1918");
            let scenario = match scenario_kind {
                "default" | "default_route_leak" => {
                    hier_config_questions::RouteLeakScenario::DefaultRouteLeak
                }
                "hijack" | "more_specific_hijack" => {
                    let pfx = p
                        .get("prefix")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("10.1.0.0/24")
                        .parse()
                        .expect("valid hijack prefix");
                    hier_config_questions::RouteLeakScenario::MoreSpecificHijack { prefix: pfx }
                }
                "custom" | "custom_prefixes" => {
                    let pfxs = param_str_list(p, "prefixes")
                        .into_iter()
                        .map(|s| s.parse().expect("valid custom prefix"))
                        .collect();
                    hier_config_questions::RouteLeakScenario::CustomPrefixes { prefixes: pfxs }
                }
                _ => match p.get("prefix").and_then(serde_json::Value::as_str) {
                    Some(raw) => hier_config_questions::RouteLeakScenario::Rfc1918Leak {
                        prefix: raw.parse().expect("valid rfc1918 prefix"),
                    },
                    None => hier_config_questions::RouteLeakScenario::rfc1918_default(),
                },
            };
            let mut q = hier_config_questions::RouteLeakSimulationQuestion::new(target, scenario);
            if let Some(vrf) = p.get("vrf").and_then(serde_json::Value::as_str) {
                q = q.with_vrf(vrf);
            }
            if let Some(asn) = p.get("origin_as").and_then(serde_json::Value::as_u64) {
                q = q.with_origin_as(u32::try_from(asn).unwrap_or(65_500));
            }
            if let Some(peer) = p.get("peer_ip").and_then(serde_json::Value::as_str) {
                q = q.with_peer_ip(peer.parse().expect("valid peer_ip"));
            }
            if let Some(nh) = p.get("next_hop_ip").and_then(serde_json::Value::as_str) {
                q = q.with_next_hop_ip(nh.parse().expect("valid next_hop_ip"));
            }
            let comms = param_str_list(p, "communities");
            if !comms.is_empty() {
                q = q.with_communities(comms.into_iter().collect());
            }
            let q_nodes = param_str_list(p, "quarantine_nodes");
            if !q_nodes.is_empty() {
                q = q.with_quarantine_nodes(q_nodes.into_iter().collect());
            }
            q.execute_table(dataplane)
        }
        "site_symmetry" => {
            let mut q = hier_config_questions::SiteSymmetryQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if let Some(map_obj) = p.get("site_map").and_then(serde_json::Value::as_object) {
                let map: BTreeMap<String, String> = map_obj
                    .iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect();
                q = q.with_site_map(map);
            }
            if let Some(delim) = p.get("site_delimiter").and_then(serde_json::Value::as_str) {
                q = q.with_site_delimiter(delim);
            }
            if let Some(max_sz) = p
                .get("snowflake_max_size")
                .and_then(serde_json::Value::as_u64)
            {
                q = q.with_snowflake_max_size(usize::try_from(max_sz).unwrap_or(1));
            }
            let report = q.execute(snapshot);
            let _ = report.canonical_cohort_count();
            if let Some(first_cohort) = report.cohorts.first()
                && let Some(first_site) = first_cohort.members.first()
            {
                let _ = report.site_cohort(first_site);
            }
            report.to_answer_table()
        }
        "virtual_servers" => {
            let mut q = VirtualServersQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vips.is_empty() {
                q = q.with_vips(vips);
            }
            q.execute(dataplane)
        }
        "f5_bigip_vip_configuration" => {
            let mut q = F5BigipVipConfigurationQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vips.is_empty() {
                q = q.with_vips(vips);
            }
            q.execute(dataplane)
        }
        "a10_virtual_server_configuration" => {
            let mut q = A10VirtualServerConfigurationQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !vips.is_empty() {
                q = q.with_vips(vips);
            }
            q.execute(dataplane)
        }
        "nfv_chains" => {
            let mut q = NfvChainsQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(dataplane)
        }
        "sdwan_paths" => {
            let mut q = SdWanPathsQuestion::new();
            let src_nodes = param_str_list(p, "src_nodes");
            if !src_nodes.is_empty() {
                q = q.with_src_nodes(src_nodes);
            }
            let dst_nodes = param_str_list(p, "dst_nodes");
            if !dst_nodes.is_empty() {
                q = q.with_dst_nodes(dst_nodes);
            }
            let evaluator = parse_sla_evaluator(p);
            q.execute(dataplane, &evaluator)
        }
        "linux_tc_qos" => {
            let node = p
                .get("node")
                .and_then(|v| v.as_str())
                .expect("linux_tc_qos requires node");
            let interface = p
                .get("interface")
                .and_then(|v| v.as_str())
                .expect("linux_tc_qos requires interface");
            let flow = parse_flow_from_params(p);
            let mut q = LinuxTcQosQuestion::new(node, interface, flow);
            if let Some(dscp) = p
                .get("dscp")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u8::try_from(n).ok())
            {
                q = q.with_dscp(dscp);
            }
            if let Some(fwmark) = p
                .get("fwmark")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
            {
                q = q.with_fwmark(fwmark);
            }
            q.execute(dataplane)
        }
        "compare_filters" => {
            let mut q = CompareFiltersQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let filters = param_str_list(p, "filters");
            if !filters.is_empty() {
                q = q.with_filters(filters);
            }
            if let Some(ref_filter) = p.get("reference_filter").and_then(|v| v.as_str()) {
                q = q.with_reference_filter(ref_filter);
            }
            q.execute_same_snapshot(snapshot)
                .expect("compare_filters execute")
        }
        "find_matching_filter_lines" => {
            let headers = parse_header_constraint(p);
            let mut q = FindMatchingFilterLinesQuestion::new().with_headers(headers);
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let filters = param_str_list(p, "filters");
            if !filters.is_empty() {
                q = q.with_filters(filters);
            }
            q.execute(snapshot)
                .expect("find_matching_filter_lines execute")
        }
        "bidirectional_traceroute" => {
            let start = parse_start_location(p);
            let flow = parse_flow_from_params(p);
            let mut q = BidirectionalTracerouteQuestion::new(start, flow);
            let max_hops_opt = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok());
            if let Some(max_hops) = max_hops_opt {
                q = q.with_max_hops(max_hops);
            }
            q.execute(dataplane)
        }
        "bidirectional_reachability" => {
            let start = parse_start_location(p);
            let headers = parse_header_constraint(p);
            BidirectionalReachabilityQuestion::new()
                .with_start_location(start)
                .with_headers(headers)
                .execute(dataplane)
                .expect("bidirectional_reachability execute")
        }
        "loopback_multipath_consistency" => {
            let mut q = LoopbackMultipathConsistencyQuestion::new();
            if p.get("start_node").is_some() {
                q = q.with_start_location(parse_start_location(p));
            }
            let target_nodes = {
                let t = param_str_list(p, "target_nodes");
                if t.is_empty() { nodes } else { t }
            };
            if !target_nodes.is_empty() {
                q = q.with_target_nodes(target_nodes);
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
            q.execute(dataplane)
                .expect("loopback_multipath_consistency execute")
        }
        "subnet_multipath_consistency" => {
            let mut q = SubnetMultipathConsistencyQuestion::new();
            if p.get("start_node").is_some() {
                q = q.with_start_location(parse_start_location(p));
            }
            let target_nodes = {
                let t = param_str_list(p, "target_nodes");
                if t.is_empty() { nodes } else { t }
            };
            if !target_nodes.is_empty() {
                q = q.with_target_nodes(target_nodes);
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
            q.execute(dataplane)
                .expect("subnet_multipath_consistency execute")
        }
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
    if let Some(cidr) = val
        .get("network")
        .or_else(|| val.get("cidr"))
        .and_then(|v| v.as_str())
    {
        return EndpointSelector::parse_network(cidr)
            .unwrap_or_else(|err| panic!("invalid EndpointSelector network '{cidr}': {err}"));
    }
    if let Some(dev) = val
        .get("device")
        .or_else(|| val.get("node"))
        .and_then(|v| v.as_str())
    {
        if let Some(iface) = val.get("interface").and_then(|v| v.as_str()) {
            return EndpointSelector::interface(dev, iface);
        }
        if let Some(vrf) = val.get("vrf").and_then(|v| v.as_str()) {
            return EndpointSelector::device_vrf(dev, vrf);
        }
        return EndpointSelector::device(dev);
    }
    panic!("invalid EndpointSelector JSON: {val}");
}

pub(crate) fn parse_adjacency_protocol(raw: &str) -> AdjacencyProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bgp" => AdjacencyProtocol::Bgp,
        "ospf" => AdjacencyProtocol::Ospf,
        "isis" => AdjacencyProtocol::Isis,
        "l3" => AdjacencyProtocol::L3,
        other => panic!("unsupported AdjacencyProtocol '{other}'"),
    }
}

pub(crate) fn parse_isis_level(raw: &str) -> IsisLevel {
    match raw.trim().to_ascii_lowercase().as_str() {
        "level1" | "l1" | "level_1" => IsisLevel::Level1,
        "level2" | "l2" | "level_2" => IsisLevel::Level2,
        "level1_2" | "l1_l2" | "l12" | "level_1_2" => IsisLevel::Level1_2,
        other => panic!("unsupported IsisLevel '{other}'"),
    }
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
    if let Some(max_hops) = params
        .get("max_hops")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
    {
        suite = suite.with_max_hops(max_hops);
    }
    if let Some(max_bdd) = params
        .get("max_bdd_nodes")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
    {
        suite = suite.with_max_bdd_nodes(max_bdd);
    }

    let mut check_unused_structures = false;
    let mut check_bgp_sessions_compatible = false;
    let mut check_ospf_sessions_compatible = false;

    for name in param_str_list(params, "checks") {
        match name.trim().to_ascii_lowercase().as_str() {
            "no_loops" | "no_forwarding_loops" => {
                suite = suite.assert_no_forwarding_loops("no_loops");
            }
            "no_undefined_references" | "zero_undefined_references" => {
                suite = suite.assert_zero_undefined_references("no_undefined_references");
            }
            "no_shadowed_filters" | "no_shadowed_acls" => {
                suite = suite.assert_no_shadowed_acls("no_shadowed_filters");
            }
            "no_unused_structures" => {
                check_unused_structures = true;
            }
            "bgp_sessions_compatible" => {
                check_bgp_sessions_compatible = true;
            }
            "ospf_sessions_compatible" => {
                check_ospf_sessions_compatible = true;
            }
            other => {
                panic!("scenario '{scenario_name}' [audit_suite]: unsupported check '{other}'")
            }
        }
    }

    if let Some(assertions) = params.get("assertions").and_then(|v| v.as_array()) {
        for (idx, item) in assertions.iter().enumerate() {
            let kind = item
                .get("type")
                .and_then(|v| v.as_str())
                .expect("audit_suite assertion requires 'type'");
            let default_name = format!("{kind}_{idx}");
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or(&default_name);
            let headers = item.get("headers").map(parse_header_constraint);
            match kind.trim().to_ascii_lowercase().as_str() {
                "network_can_reach" | "require_reachability" => {
                    let src = parse_endpoint_selector(
                        item.get("src")
                            .expect("require_reachability assertion requires 'src'"),
                    );
                    let dst = parse_endpoint_selector(
                        item.get("dst")
                            .expect("require_reachability assertion requires 'dst'"),
                    );
                    let require_all = item
                        .get("require_all_headers")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    suite = suite.assert_network_can_reach(name, src, dst, headers, require_all);
                }
                "network_cannot_reach" | "forbid_reachability" => {
                    let src = parse_endpoint_selector(
                        item.get("src")
                            .expect("forbid_reachability assertion requires 'src'"),
                    );
                    let dst = parse_endpoint_selector(
                        item.get("dst")
                            .expect("forbid_reachability assertion requires 'dst'"),
                    );
                    suite = suite.assert_network_cannot_reach(name, src, dst, headers);
                }
                "require_vrf_isolation" => {
                    let node_a = item
                        .get("node_a")
                        .or_else(|| item.get("device_a"))
                        .and_then(|v| v.as_str())
                        .expect("require_vrf_isolation requires node_a/device_a");
                    let vrf_a = item
                        .get("vrf_a")
                        .and_then(|v| v.as_str())
                        .expect("require_vrf_isolation requires vrf_a");
                    let node_b = item
                        .get("node_b")
                        .or_else(|| item.get("device_b"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(node_a);
                    let vrf_b = item
                        .get("vrf_b")
                        .and_then(|v| v.as_str())
                        .expect("require_vrf_isolation requires vrf_b");
                    suite = suite.assert_network_cannot_reach(
                        name,
                        EndpointSelector::device_vrf(node_a, vrf_a),
                        EndpointSelector::device_vrf(node_b, vrf_b),
                        headers,
                    );
                }
                "bgp_adjacency" => {
                    let a = item
                        .get("device_a")
                        .and_then(|v| v.as_str())
                        .expect("bgp_adjacency requires device_a");
                    let b = item
                        .get("device_b")
                        .and_then(|v| v.as_str())
                        .expect("bgp_adjacency requires device_b");
                    let as_pair = item.get("expected_as_pair").and_then(|v| {
                        let arr = v.as_array()?;
                        let a_as = u32::try_from(arr.first()?.as_u64()?).ok()?;
                        let b_as = u32::try_from(arr.get(1)?.as_u64()?).ok()?;
                        Some((a_as, b_as))
                    });
                    suite = suite.assert_bgp_adjacency(name, a, b, as_pair);
                }
                "ospf_adjacency" => {
                    let a = item
                        .get("device_a")
                        .and_then(|v| v.as_str())
                        .expect("ospf_adjacency requires device_a");
                    let b = item
                        .get("device_b")
                        .and_then(|v| v.as_str())
                        .expect("ospf_adjacency requires device_b");
                    let area = item
                        .get("expected_area")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|n| u32::try_from(n).ok());
                    suite = suite.assert_ospf_adjacency(name, a, b, area);
                }
                "isis_adjacency" => {
                    let a = item
                        .get("device_a")
                        .and_then(|v| v.as_str())
                        .expect("isis_adjacency requires device_a");
                    let b = item
                        .get("device_b")
                        .and_then(|v| v.as_str())
                        .expect("isis_adjacency requires device_b");
                    let level = item
                        .get("expected_level")
                        .and_then(|v| v.as_str())
                        .map(parse_isis_level);
                    suite = suite.assert_isis_adjacency(name, a, b, level);
                }
                "l3_adjacency" => {
                    let a = item
                        .get("device_a")
                        .and_then(|v| v.as_str())
                        .expect("l3_adjacency requires device_a");
                    let b = item
                        .get("device_b")
                        .and_then(|v| v.as_str())
                        .expect("l3_adjacency requires device_b");
                    suite = suite.assert_l3_adjacency(name, a, b);
                }
                "no_protocol_adjacency" => {
                    let proto = parse_adjacency_protocol(
                        item.get("protocol")
                            .and_then(|v| v.as_str())
                            .expect("no_protocol_adjacency requires protocol"),
                    );
                    let a = item
                        .get("device_a")
                        .and_then(|v| v.as_str())
                        .expect("no_protocol_adjacency requires device_a");
                    let b = item
                        .get("device_b")
                        .and_then(|v| v.as_str())
                        .expect("no_protocol_adjacency requires device_b");
                    suite = suite.assert_no_protocol_adjacency(name, proto, a, b);
                }
                "multipath_consistency" => {
                    let src = parse_endpoint_selector(
                        item.get("src")
                            .expect("multipath_consistency assertion requires 'src'"),
                    );
                    let dst = parse_endpoint_selector(
                        item.get("dst")
                            .expect("multipath_consistency assertion requires 'dst'"),
                    );
                    suite = suite.assert_multipath_consistency(name, src, dst, headers);
                }
                "no_loops" | "no_forwarding_loops" => {
                    suite = suite.assert_no_forwarding_loops(name);
                }
                "no_shadowed_filters" | "no_shadowed_acls" => {
                    suite = suite.assert_no_shadowed_acls(name);
                }
                "no_undefined_references" | "zero_undefined_references" => {
                    suite = suite.assert_zero_undefined_references(name);
                }
                other => {
                    panic!(
                        "scenario '{scenario_name}' [audit_suite]: unsupported assertion type '{other}'"
                    )
                }
            }
        }
    }

    let report = suite.evaluate(snapshot, dataplane);
    // Exercise AuditReport / AuditFinding formatting and JSON serialization paths.
    let display_text = format!("{report}");
    assert_ne!(display_text, "");
    let json_pretty = report.to_json().expect("AuditReport::to_json");
    assert_ne!(json_pretty, "");
    let json_compact = serde_json::to_string(&report).expect("serde_json::to_string(AuditReport)");
    assert_ne!(json_compact, "");
    let _ = report.all_passed();
    for finding in &report.findings {
        let finding_json = finding.to_json().expect("AuditFinding::to_json");
        assert_ne!(finding_json, "");
        assert!(report.finding(&finding.name).is_some());
    }

    let mut passed_count = report.passed_count;
    let mut failed_count = report.failed_count;
    let mut rows: Vec<AnswerRow> = report
        .findings
        .iter()
        .map(|f| {
            AnswerRow::new()
                .with_value("name", f.name.clone())
                .with_value("passed", f.passed)
                .with_value("summary", f.summary.clone())
        })
        .collect();

    if check_unused_structures {
        let unused = UnusedStructuresQuestion::new().execute(snapshot);
        let unused_passed = unused.is_empty();
        if unused_passed {
            passed_count += 1;
        } else {
            failed_count += 1;
        }
        rows.push(
            AnswerRow::new()
                .with_value("name", "no_unused_structures")
                .with_value("passed", unused_passed)
                .with_value(
                    "summary",
                    format!("{} unused structures found", unused.len()),
                ),
        );
    }

    if check_bgp_sessions_compatible {
        let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(dataplane);
        let incompatible = bgp_compat
            .rows()
            .iter()
            .filter(|r| {
                r.get("configured_status")
                    .and_then(AnswerValue::as_str)
                    .is_some_and(|s| s != "UNIQUE_MATCH")
            })
            .count();
        let bgp_passed = incompatible == 0;
        if bgp_passed {
            passed_count += 1;
        } else {
            failed_count += 1;
        }
        rows.push(
            AnswerRow::new()
                .with_value("name", "bgp_sessions_compatible")
                .with_value("passed", bgp_passed)
                .with_value(
                    "summary",
                    format!("{incompatible} incompatible BGP sessions found"),
                ),
        );
    }

    if check_ospf_sessions_compatible {
        let ospf_compat = OspfSessionCompatibilityQuestion::new().execute(dataplane);
        let incompatible = ospf_compat
            .rows()
            .iter()
            .filter(|r| {
                r.get("session_status")
                    .and_then(AnswerValue::as_str)
                    .is_some_and(|s| s != "UNIQUE_MATCH")
            })
            .count();
        let ospf_passed = incompatible == 0;
        if ospf_passed {
            passed_count += 1;
        } else {
            failed_count += 1;
        }
        rows.push(
            AnswerRow::new()
                .with_value("name", "ospf_sessions_compatible")
                .with_value("passed", ospf_passed)
                .with_value(
                    "summary",
                    format!("{incompatible} incompatible OSPF sessions found"),
                ),
        );
    }

    let all_passed = failed_count == 0;
    if let Some(exp_passed) = expect.passed {
        assert_eq!(
            all_passed, exp_passed,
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
        "node_properties" => {
            let mut q = NodePropertiesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "interface_properties" => {
            let mut q = InterfacePropertiesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let interfaces = param_str_list(p, "interfaces");
            if !interfaces.is_empty() {
                q = q.with_interfaces(interfaces);
            }
            let vrfs = param_str_list(p, "vrfs");
            if !vrfs.is_empty() {
                q = q.with_vrfs(vrfs);
            }
            if p.get("only_active").and_then(serde_json::Value::as_bool) == Some(true) {
                q = q.with_only_active(true);
            }
            q.execute(snapshot)
        }
        "interface_mtu" => {
            let mtu_bytes = p
                .get("mtu_bytes")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(1500);
            let cmp =
                MtuComparator::parse(p.get("comparator").and_then(|v| v.as_str()).unwrap_or("<"))
                    .expect("valid interface_mtu comparator");
            let mut q = InterfaceMtuQuestion::new(mtu_bytes, cmp);
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "switched_vlan_properties" => {
            let mut q = SwitchedVlanPropertiesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let vlans = param_u16_list(p, "vlans");
            if !vlans.is_empty() {
                q = q.with_vlans(vlans);
            }
            q.execute(snapshot)
        }
        "defined_structures" => {
            let mut q = DefinedStructuresQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !structure_types.is_empty() {
                q = q.with_structure_types(structure_types);
            }
            if !names.is_empty() {
                q = q.with_names(names);
            }
            q.execute(snapshot)
        }
        "referenced_structures" => {
            let mut q = ReferencedStructuresQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !structure_types.is_empty() {
                q = q.with_structure_types(structure_types);
            }
            if !names.is_empty() {
                q = q.with_names(names);
            }
            q.execute(snapshot)
        }
        "named_structures" => {
            let mut q = NamedStructuresQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !structure_types.is_empty() {
                q = q.with_structure_types(structure_types);
            }
            if !names.is_empty() {
                q = q.with_names(names);
            }
            q.execute(snapshot)
        }
        "file_parse_status" => {
            let mut q = FileParseStatusQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "outliers" => {
            let mut q = OutliersQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let properties = param_str_list(p, "properties");
            if !properties.is_empty() {
                q = q.with_properties(properties);
            }
            if !structure_types.is_empty() {
                q = q.with_structure_types(structure_types);
            }
            if let Some(hyp) = p.get("hypothesis").and_then(|v| v.as_str()) {
                q = q.with_hypothesis(hyp);
            }
            q.execute(snapshot)
        }
        "compare_same_name" => {
            let mut q = CompareSameNameQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            if !structure_types.is_empty() {
                q = q.with_structure_types(structure_types);
            }
            if !names.is_empty() {
                q = q.with_names(names);
            }
            q.execute(snapshot)
        }
        "aaa_authentication_login" => {
            let mut q = AaaAuthenticationLoginQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "snmp_community_clients" => {
            let mut q = SnmpCommunityClientsQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let communities = param_str_list(p, "communities");
            if !communities.is_empty() {
                q = q.with_communities(communities);
            }
            q.execute(snapshot)
        }
        "fleet_unknowns_summary" => {
            let include_benign = p
                .get("include_benign")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            FleetUnknownsSummaryQuestion::new()
                .with_include_benign(include_benign)
                .execute(snapshot)
        }
        "resolve_node_specifier" => {
            let spec = p
                .get("nodes")
                .or_else(|| p.get("specifier"))
                .and_then(|v| v.as_str())
                .unwrap_or(".*");
            ResolveNodeSpecifierQuestion::new(spec)
                .execute(snapshot)
                .expect("resolve_node_specifier execute")
        }
        "resolve_interface_specifier" => {
            let spec = p
                .get("interfaces")
                .or_else(|| p.get("specifier"))
                .and_then(|v| v.as_str())
                .unwrap_or(".*");
            let mut q = ResolveInterfaceSpecifierQuestion::new(spec);
            if let Some(node_spec) = p.get("nodes").and_then(|v| v.as_str()) {
                q = q.with_nodes(node_spec);
            }
            q.execute(snapshot)
                .expect("resolve_interface_specifier execute")
        }
        "resolve_ip_specifier" => {
            let spec = p
                .get("ips")
                .or_else(|| p.get("specifier"))
                .and_then(|v| v.as_str())
                .expect("resolve_ip_specifier requires ips or specifier");
            ResolveIpSpecifierQuestion::new(spec)
                .execute(snapshot)
                .expect("resolve_ip_specifier execute")
        }
        "resolve_filter_specifier" => {
            let spec = p
                .get("filters")
                .or_else(|| p.get("specifier"))
                .and_then(|v| v.as_str())
                .unwrap_or("/.*/");
            let mut q = ResolveFilterSpecifierQuestion::new(spec);
            if let Some(node_spec) = p.get("nodes").and_then(|v| v.as_str()) {
                q = q.with_nodes(node_spec);
            }
            q.execute(snapshot)
                .expect("resolve_filter_specifier execute")
        }
        "resolve_location_specifier" => {
            let spec = p
                .get("locations")
                .or_else(|| p.get("specifier"))
                .and_then(|v| v.as_str())
                .unwrap_or("/.*/");
            ResolveLocationSpecifierQuestion::new(spec)
                .execute(snapshot)
                .expect("resolve_location_specifier execute")
        }
        "resolve_ips_of_location_specifier" => {
            let spec = p
                .get("locations")
                .or_else(|| p.get("specifier"))
                .and_then(|v| v.as_str())
                .unwrap_or("/.*/");
            ResolveIpsOfLocationSpecifierQuestion::new(spec)
                .execute(snapshot)
                .expect("resolve_ips_of_location_specifier execute")
        }
        "init_issues" => {
            let mut q = InitIssuesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "parse_warning" => {
            let mut q = ParseWarningQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "vi_conversion_status" => {
            let mut q = ViConversionStatusQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "vi_conversion_warning" => {
            let mut q = ViConversionWarningQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "user_provided_layer1_edges" => {
            let mut q = UserProvidedLayer1EdgesQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "vi_model" => {
            let mut q = ViModelQuestion::new();
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            q.execute(snapshot)
        }
        "filter_table" => {
            let source_q = p
                .get("source_question")
                .and_then(|v| v.as_str())
                .unwrap_or("node_properties");
            let source_table = match source_q {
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
            let cols = param_str_list(p, "columns");
            if !cols.is_empty() {
                q = q.with_columns(cols);
            }
            if let Some(expr) = p
                .get("filter")
                .or_else(|| p.get("filter_expr"))
                .and_then(|v| v.as_str())
            {
                q = q.with_filter(expr);
            }
            q.execute(&source_table).expect("filter_table execute")
        }
        _ => return false,
    };
    assert_table_expectation(scenario_name, &check.question, &table, &check.expect);
    true
}

pub(crate) fn parse_stp_port_role(raw: &str) -> StpPortRole {
    match raw.trim().to_ascii_lowercase().as_str() {
        "root" => StpPortRole::Root,
        "designated" => StpPortRole::Designated,
        "blocked" => StpPortRole::Blocked,
        other => panic!("unsupported StpPortRole '{other}'"),
    }
}

pub(crate) fn build_flow_assertion_table(
    dataplane: &Dataplane,
    p: &serde_json::Value,
) -> AnswerTable {
    if p.get("source_question").and_then(|v| v.as_str()) == Some("traceroute") {
        let start = parse_start_location(p);
        let flow = parse_flow_from_params(p);
        return TracerouteQuestion::new(start, flow).execute(dataplane);
    }
    let headers = parse_header_constraint(p);
    let mut q = ReachabilityQuestion::new().with_headers(headers);
    if p.get("start_node").is_some() {
        q = q.with_start_location(parse_start_location(p));
    }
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
    let kind = p
        .get("kind")
        .and_then(|v| v.as_str())
        .expect("assertions check requires params.kind");
    let result = match kind.trim().to_ascii_lowercase().as_str() {
        "all_flows_accepted" => {
            let table = build_flow_assertion_table(dataplane, p);
            assert_all_flows_accepted(&table)
        }
        "no_flows_accepted" => {
            let table = build_flow_assertion_table(dataplane, p);
            assert_no_flows_accepted(&table)
        }
        "no_shadowed_filter_lines" => {
            let mut q = FilterLineReachabilityQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
            }
            let table = q
                .execute(snapshot)
                .expect("filter_line_reachability execute for assertion");
            assert_no_shadowed_filter_lines(&table)
        }
        "zero_undefined_references" => {
            let table = UndefinedReferencesQuestion::new().execute(snapshot);
            assert_zero_undefined_references(&table)
        }
        "traffic_traverses_nfv" => {
            let start = parse_start_location(p);
            let flow = parse_flow_from_params(p);
            let nfv_node = p
                .get("nfv_node")
                .and_then(|v| v.as_str())
                .expect("traffic_traverses_nfv requires nfv_node");
            assert_traffic_traverses_nfv(dataplane, &start, flow, nfv_node)
        }
        "stp_root_bridge" => {
            let vlan = p
                .get("vlan")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .expect("stp_root_bridge requires vlan");
            let expected_root = p
                .get("expected_root")
                .or_else(|| p.get("root_bridge"))
                .and_then(|v| v.as_str())
                .expect("stp_root_bridge requires expected_root");
            let table = StpTopologyQuestion::new().execute_on_dataplane(dataplane);
            assert_stp_root_bridge(&table, vlan, expected_root)
        }
        "stp_port_state" => {
            let vlan = p
                .get("vlan")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .expect("stp_port_state requires vlan");
            let node = p
                .get("node")
                .and_then(|v| v.as_str())
                .expect("stp_port_state requires node");
            let interface = p
                .get("interface")
                .and_then(|v| v.as_str())
                .expect("stp_port_state requires interface");
            let role_raw = p
                .get("expected_role")
                .or_else(|| p.get("role"))
                .and_then(|v| v.as_str())
                .expect("stp_port_state requires expected_role");
            let table = StpTopologyQuestion::new().execute_on_dataplane(dataplane);
            assert_stp_port_state(&table, vlan, node, interface, parse_stp_port_role(role_raw))
        }
        "stateful_bidirectional_reachability" => {
            let start = parse_start_location(p);
            let flow = parse_flow_from_params(p);
            assert_stateful_bidirectional_reachability(dataplane, &start, flow)
        }
        "vip_reaches_backends" => {
            let start = parse_start_location(p);
            let flow = parse_flow_from_params(p);
            let expected_backends = param_ip_list(p, "expected_backends");
            assert_vip_reaches_backends(dataplane, &start, flow, &expected_backends)
        }
        "qos_class" => {
            let node = p
                .get("node")
                .and_then(|v| v.as_str())
                .expect("qos_class requires node");
            let interface = p
                .get("interface")
                .and_then(|v| v.as_str())
                .expect("qos_class requires interface");
            let flow = parse_flow_from_params(p);
            let mut q = LinuxTcQosQuestion::new(node, interface, flow);
            if let Some(dscp) = p
                .get("dscp")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u8::try_from(n).ok())
            {
                q = q.with_dscp(dscp);
            }
            if let Some(fwmark) = p
                .get("fwmark")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
            {
                q = q.with_fwmark(fwmark);
            }
            let table = q.execute(dataplane);
            let expected_class = p.get("expected_class").and_then(|v| v.as_str());
            let max_priority = p
                .get("max_priority")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u32::try_from(n).ok());
            let min_rate_bps = p
                .get("min_rate_bps")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            assert_qos_class(&table, expected_class, max_priority, min_rate_bps)
        }
        other => panic!("scenario '{scenario_name}' [assertions]: unsupported kind '{other}'"),
    };
    let expected_passed = expect.passed.unwrap_or(true);
    let _formatted = format!("{result}");
    assert_eq!(result.is_passed(), result.passed);
    assert_eq!(result.is_failed(), !result.passed);
    assert_eq!(
        result.passed, expected_passed,
        "scenario '{scenario_name}' [assertions:{kind}]: expected passed={expected_passed}, got {result}"
    );
}

pub(crate) fn parse_structure_kind(raw: &str) -> Option<StructureKind> {
    match raw.to_ascii_lowercase().as_str() {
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
        AclLine, DEFAULT_VRF, IpAccessList, NeutralInterface, StaticRoute, StaticRouteNextHop,
        VxlanVniConfig,
    };

    // 1. Run against the scenario's own dataplane.
    let result = if let Some(inner_mtu) = p
        .get("inner_mtu")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    {
        verify_vxlan_underlay_reachability_with_inner_mtu(dataplane, inner_mtu)
    } else {
        verify_vxlan_underlay_reachability(dataplane)
    };
    if let Some(exp_all) = p
        .get("expect_all_reachable")
        .and_then(serde_json::Value::as_bool)
    {
        assert_eq!(
            result.all_reachable(),
            exp_all,
            "scenario '{scenario_name}' [vxlan_underlay_reachability]: all_reachable mismatch: {:?}",
            result.pairs
        );
    }
    if let Some(exp_pairs) = p
        .get("expect_pair_count")
        .and_then(serde_json::Value::as_u64)
        .and_then(|v| usize::try_from(v).ok())
    {
        assert_eq!(result.pairs.len(), exp_pairs);
    }
    let _ = result.unreachable_pairs();
    let _ = result.acl_blocked_pairs();
    let _ = result.mtu_violating_pairs();

    // 2. Full 5-case EVPN VXLAN underlay matrix (clean IPv4, UDP 4789 ACL block,
    //    50B IPv4 MTU violation + 1450 pass, 70B IPv6 MTU violation + 1490 pass, NoRoute).
    if p.get("run_full_matrix")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        let build_v4_snap =
            |spine_acl: Option<IpAccessList>, spine_mtu: Option<u32>, include_routes: bool| {
                let mut leaf1 = NeutralConfig::new();
                let mut l1_lo = NeutralInterface::new("Loopback0");
                l1_lo
                    .l3_mut()
                    .ipv4_addresses
                    .push("10.255.0.1/32".parse().expect("v4"));
                leaf1.interfaces.insert("Loopback0".into(), l1_lo);
                let mut l1_e1 = NeutralInterface::new("Ethernet1");
                l1_e1
                    .l3_mut()
                    .ipv4_addresses
                    .push("10.0.1.1/30".parse().expect("v4"));
                l1_e1.mtu = Some(9000);
                leaf1.interfaces.insert("Ethernet1".into(), l1_e1);
                if include_routes {
                    leaf1.routing.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.into(),
                        prefix: IpPrefix::V4("10.255.0.2/32".parse().expect("v4")),
                        next_hop: StaticRouteNextHop::Ip {
                            address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
                        },
                        admin_distance: None,
                        tag: None,
                        track_id: None,
                        as_path: Vec::new(),
                        color: None,
                        color2: None,
                        no_resolve: false,
                    });
                }
                let mut vni1 = VxlanVniConfig::l2(10_010, 10);
                vni1.source_interface = Some("Loopback0".into());
                leaf1.overlays_mut().vxlan_vnis.insert(10_010, vni1);

                let mut spine = NeutralConfig::new();
                let mut sp_e1 = NeutralInterface::new("Ethernet1");
                sp_e1
                    .l3_mut()
                    .ipv4_addresses
                    .push("10.0.1.2/30".parse().expect("v4"));
                sp_e1.mtu = spine_mtu;
                if let Some(acl) = spine_acl {
                    sp_e1.security_mut().ingress_ipv4_acl = Some(acl.name.clone());
                    spine.security_mut().ipv4_acls.insert(acl.name.clone(), acl);
                }
                spine.interfaces.insert("Ethernet1".into(), sp_e1);
                let mut sp_e2 = NeutralInterface::new("Ethernet2");
                sp_e2
                    .l3_mut()
                    .ipv4_addresses
                    .push("10.0.2.1/30".parse().expect("v4"));
                sp_e2.mtu = spine_mtu;
                spine.interfaces.insert("Ethernet2".into(), sp_e2);
                spine.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.into(),
                    prefix: IpPrefix::V4("10.255.0.1/32".parse().expect("v4")),
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
                    },
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });
                spine.routing.static_routes.push(StaticRoute {
                    vrf: DEFAULT_VRF.into(),
                    prefix: IpPrefix::V4("10.255.0.2/32".parse().expect("v4")),
                    next_hop: StaticRouteNextHop::Ip {
                        address: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)),
                    },
                    admin_distance: None,
                    tag: None,
                    track_id: None,
                    as_path: Vec::new(),
                    color: None,
                    color2: None,
                    no_resolve: false,
                });

                let mut leaf2 = NeutralConfig::new();
                let mut l2_lo = NeutralInterface::new("Loopback0");
                l2_lo
                    .l3_mut()
                    .ipv4_addresses
                    .push("10.255.0.2/32".parse().expect("v4"));
                leaf2.interfaces.insert("Loopback0".into(), l2_lo);
                let mut l2_e1 = NeutralInterface::new("Ethernet1");
                l2_e1
                    .l3_mut()
                    .ipv4_addresses
                    .push("10.0.2.2/30".parse().expect("v4"));
                l2_e1.mtu = Some(9000);
                leaf2.interfaces.insert("Ethernet1".into(), l2_e1);
                if include_routes {
                    leaf2.routing.static_routes.push(StaticRoute {
                        vrf: DEFAULT_VRF.into(),
                        prefix: IpPrefix::V4("10.255.0.1/32".parse().expect("v4")),
                        next_hop: StaticRouteNextHop::Ip {
                            address: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1)),
                        },
                        admin_distance: None,
                        tag: None,
                        track_id: None,
                        as_path: Vec::new(),
                        color: None,
                        color2: None,
                        no_resolve: false,
                    });
                }
                let mut vni2 = VxlanVniConfig::l2(10_010, 10);
                vni2.source_interface = Some("Loopback0".into());
                leaf2.overlays_mut().vxlan_vnis.insert(10_010, vni2);

                NetworkSnapshot::new()
                    .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1))
                    .with_device("spine", NeutralDeviceConfig::from_model(spine))
                    .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2))
            };

        // Case A: Clean IPv4 jumbo underlay
        let dp_clean = Dataplane::from_snapshot(&build_v4_snap(None, Some(9000), true));
        let clean = verify_vxlan_underlay_reachability(&dp_clean);
        assert!(clean.all_reachable());
        assert_eq!(clean.pairs.len(), 2);
        assert_eq!(
            clean.pairs[0].encap_overhead_bytes,
            VXLAN_IPV4_ENCAP_OVERHEAD_BYTES
        );

        // Case B: UDP 4789 ACL block
        let block_acl = IpAccessList {
            name: "BLOCK_VXLAN".into(),
            lines: vec![
                AclLine {
                    name: None,
                    sequence: Some(10),
                    action: AclAction::Deny,
                    protocol: IpProtocol::Udp,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: vec![PortRange::single(4789)],
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: false,
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
                AclLine {
                    name: None,
                    sequence: Some(20),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    tcp_flags: None,
                    icmp_type: None,
                    icmp_code: None,
                    log: false,
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
            ],
        };
        let dp_acl = Dataplane::from_snapshot(&build_v4_snap(Some(block_acl), Some(9000), true));
        let blocked = verify_vxlan_underlay_reachability(&dp_acl);
        assert!(!blocked.all_reachable());
        assert_eq!(blocked.acl_blocked_pairs().len(), 1);
        assert_eq!(blocked.unreachable_pairs().len(), 1);

        // Case C: IPv4 50B MTU violation (1500 + 50 = 1550 > 1500) + inner MTU 1450 pass
        let dp_mtu = Dataplane::from_snapshot(&build_v4_snap(None, Some(1500), true));
        let mtu_fail = verify_vxlan_underlay_reachability(&dp_mtu);
        assert!(!mtu_fail.all_reachable());
        assert_eq!(mtu_fail.mtu_violating_pairs().len(), 2);
        let mtu_ok = verify_vxlan_underlay_reachability_with_inner_mtu(&dp_mtu, 1450);
        assert!(mtu_ok.all_reachable());

        // Case D: Missing VTEP route -> NoRoute
        let dp_noroute = Dataplane::from_snapshot(&build_v4_snap(None, Some(9000), false));
        let noroute = verify_vxlan_underlay_reachability(&dp_noroute);
        assert!(!noroute.all_reachable());
        assert!(
            noroute
                .pairs
                .iter()
                .all(|pair| pair.dispositions.contains(&FlowDisposition::NoRoute))
        );

        // Case E: IPv6 70B MTU violation (1500 + 70 = 1570 > 1560) + inner MTU 1490 pass
        let mut v6_l1 = NeutralConfig::new();
        let mut v6_l1_lo = NeutralInterface::new("Loopback0");
        v6_l1_lo
            .l3_mut()
            .ipv6_addresses
            .push("2001:db8:ffff::1/128".parse().expect("v6"));
        v6_l1.interfaces.insert("Loopback0".into(), v6_l1_lo);
        let mut v6_l1_e1 = NeutralInterface::new("Ethernet1");
        v6_l1_e1
            .l3_mut()
            .ipv6_addresses
            .push("2001:db8:1::1/64".parse().expect("v6"));
        v6_l1_e1.mtu = Some(1560);
        v6_l1.interfaces.insert("Ethernet1".into(), v6_l1_e1);
        v6_l1.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: IpPrefix::V6("2001:db8:ffff::2/128".parse().expect("v6")),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V6("2001:db8:1::2".parse::<Ipv6Addr>().expect("v6")),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        let mut v6_vni1 = VxlanVniConfig::l2(20_020, 20);
        v6_vni1.source_interface = Some("Loopback0".into());
        v6_l1.overlays_mut().vxlan_vnis.insert(20_020, v6_vni1);

        let mut v6_l2 = NeutralConfig::new();
        let mut v6_l2_lo = NeutralInterface::new("Loopback0");
        v6_l2_lo
            .l3_mut()
            .ipv6_addresses
            .push("2001:db8:ffff::2/128".parse().expect("v6"));
        v6_l2.interfaces.insert("Loopback0".into(), v6_l2_lo);
        let mut v6_l2_e1 = NeutralInterface::new("Ethernet1");
        v6_l2_e1
            .l3_mut()
            .ipv6_addresses
            .push("2001:db8:1::2/64".parse().expect("v6"));
        v6_l2_e1.mtu = Some(1560);
        v6_l2.interfaces.insert("Ethernet1".into(), v6_l2_e1);
        v6_l2.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.into(),
            prefix: IpPrefix::V6("2001:db8:ffff::1/128".parse().expect("v6")),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V6("2001:db8:1::1".parse::<Ipv6Addr>().expect("v6")),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        let mut v6_vni2 = VxlanVniConfig::l2(20_020, 20);
        v6_vni2.source_interface = Some("Loopback0".into());
        v6_l2.overlays_mut().vxlan_vnis.insert(20_020, v6_vni2);

        let snap_v6 = NetworkSnapshot::new()
            .with_device("leaf1", NeutralDeviceConfig::from_model(v6_l1))
            .with_device("leaf2", NeutralDeviceConfig::from_model(v6_l2));
        let dp_v6 = Dataplane::from_snapshot(&snap_v6);
        let v6_fail = verify_vxlan_underlay_reachability(&dp_v6);
        assert!(!v6_fail.all_reachable());
        assert_eq!(
            v6_fail.pairs[0].encap_overhead_bytes,
            VXLAN_IPV6_ENCAP_OVERHEAD_BYTES
        );
        assert_eq!(v6_fail.mtu_violating_pairs().len(), 2);
        let v6_ok = verify_vxlan_underlay_reachability_with_inner_mtu(&dp_v6, 1490);
        assert!(v6_ok.all_reachable());
    }
}

pub(crate) fn run_destination_reachability_check(
    scenario_name: &str,
    dataplane: &Dataplane,
    p: &serde_json::Value,
    expect: &CheckExpectation,
) {
    let target = parse_header_constraint(p.get("target").unwrap_or(p));
    let mut q = DestinationReachabilityQuestion::new(target);
    if p.get("start_node").is_some() {
        q = q.with_start_location(parse_start_location(p));
    }
    if let Some(allowed_arr) = p.get("allowed_flows").and_then(serde_json::Value::as_array) {
        for item in allowed_arr {
            q = q.with_allowed_flow(parse_header_constraint(item));
        }
    }
    let table = q
        .execute(dataplane)
        .expect("destination_reachability execute");
    if let Some(exp_compliant) = p
        .get("expect_compliant")
        .and_then(serde_json::Value::as_bool)
    {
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
    if p.get("expect_error")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        assert!(q.validate().is_err());
        assert!(q.execute_checked(snapshot).is_err());
        let table = q.execute(snapshot);
        assert_table_expectation(scenario_name, "test_filters_checked", &table, expect);
    } else {
        q.validate().expect("test_filters_checked validate");
        let table = q
            .execute_checked(snapshot)
            .expect("test_filters_checked execute_checked");
        assert_table_expectation(scenario_name, "test_filters_checked", &table, expect);
    }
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
            true
        }
        "destination_reachability" => {
            run_destination_reachability_check(scenario_name, dataplane, p, &check.expect);
            true
        }
        "test_filters_checked" => {
            run_test_filters_checked_check(scenario_name, snapshot, p, &check.expect);
            true
        }
        _ => false,
    }
}
