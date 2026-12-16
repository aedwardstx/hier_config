//! Native JSON declarative test-scenario runner for `hier_config`.
//!
//! Recursively auto-discovers and executes every `*.json` scenario under
//! `testdata/scenarios/` (including `native/` and `batfish_imported/`, while
//! skipping `manifest.json` and `*.override.json` files) in deterministic
//! sorted order with zero external Batfish dependency.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix, L7FlowContext,
    PortRange as HsPortRange, StartLocation, TcpFlags, TracerouteEngine,
};
use hier_config_ir::{IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, PortRange};
use hier_config_questions::{
    AnswerTable, AnswerValue, BgpSessionCompatibilityQuestion, DetectLoopsQuestion, EdgeType,
    EdgesQuestion, EpistemicVerdict, FilterLineReachabilityQuestion, HeaderConstraint,
    MultipathConsistencyQuestion, OspfSessionCompatibilityQuestion, ReachabilityQuestion,
    RoutesQuestion, TestFiltersQuestion, UndefinedReferencesQuestion, UnknownsLedger,
    UnusedStructuresQuestion,
};
use hier_config_topology::{HostEndpoint, IsdbServiceEndpoint, NetworkSnapshot};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct DeclarativeScenario {
    schema_version: u32,
    name: String,
    #[serde(default)]
    #[allow(dead_code)]
    description: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    provenance: Option<ScenarioProvenance>,
    devices: Vec<ScenarioDevice>,
    #[serde(default)]
    hosts: Vec<ScenarioHost>,
    #[serde(default)]
    fqdn_resolutions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    isdb_resolutions: BTreeMap<String, Vec<ScenarioIsdbEndpoint>>,
    checks: Vec<ScenarioCheck>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ScenarioProvenance {
    source: String,
    #[serde(default)]
    license: Option<String>,
    #[serde(default)]
    upstream_ref: Option<String>,
    #[serde(default)]
    override_applied: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct ScenarioDevice {
    name: String,
    platform: String,
    #[serde(default)]
    config: Option<String>,
    #[serde(default)]
    config_file: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ScenarioHost {
    name: String,
    #[serde(default = "default_eth0")]
    interface: String,
    #[serde(default)]
    ipv4_addresses: Vec<String>,
    #[serde(default)]
    ipv6_addresses: Vec<String>,
    #[serde(default)]
    gateway_ipv4: Option<Ipv4Addr>,
    #[serde(default)]
    gateway_ipv6: Option<Ipv6Addr>,
    #[serde(default)]
    vrf: Option<String>,
}

fn default_eth0() -> String {
    "eth0".to_string()
}

#[derive(Debug, Deserialize)]
struct ScenarioIsdbEndpoint {
    prefix: String,
    #[serde(default = "default_any_proto")]
    protocol: String,
    #[serde(default)]
    dst_port: Option<(u16, u16)>,
}

fn default_any_proto() -> String {
    "any".to_string()
}

#[derive(Debug, Deserialize)]
struct ScenarioCheck {
    question: String,
    #[serde(default)]
    params: serde_json::Value,
    expect: CheckExpectation,
}

#[derive(Debug, Default, Deserialize)]
struct CheckExpectation {
    #[serde(default = "default_match_mode")]
    mode: String,
    #[serde(default)]
    row_count: Option<usize>,
    #[serde(default)]
    min_rows: Option<usize>,
    #[serde(default)]
    max_rows: Option<usize>,
    #[serde(default)]
    rows: Option<Vec<BTreeMap<String, serde_json::Value>>>,
    #[serde(default)]
    disposition: Option<String>,
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    contains_lineages: Vec<Vec<String>>,
    #[serde(default)]
    excludes_prefixes: Vec<String>,
}

fn default_match_mode() -> String {
    "subset".to_string()
}

fn parse_platform(raw: &str) -> Platform {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ARISTA_EOS" | "ARISTA" => Platform::AristaEos,
        "ARUBA_AOSCX" => Platform::ArubaAoscx,
        "CISCO_IOS" | "CISCO" | "IOS" => Platform::CiscoIos,
        "CISCO_NXOS" | "NXOS" => Platform::CiscoNxos,
        "CISCO_XR" | "IOS_XR" => Platform::CiscoXr,
        "FORTINET_FORTIOS" | "FORTIOS" => Platform::FortinetFortios,
        "GENERIC" => Platform::Generic,
        "HP_COMWARE5" => Platform::HpComware5,
        "HP_PROCURVE" => Platform::HpProcurve,
        "HUAWEI_VRP" => Platform::HuaweiVrp,
        "JUNIPER_JUNOS" | "JUNOS" => Platform::JuniperJunos,
        "NOKIA_SRL" => Platform::NokiaSrl,
        "RUCKUS_FASTIRON" => Platform::RuckusFastiron,
        "VYOS" => Platform::Vyos,
        other => panic!("unsupported scenario platform '{other}'"),
    }
}

fn parse_protocol(raw: &str) -> IpProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "any" | "ip" => IpProtocol::Any,
        "tcp" => IpProtocol::Tcp,
        "udp" => IpProtocol::Udp,
        "icmp" => IpProtocol::Icmp,
        "icmpv6" => IpProtocol::Icmpv6,
        "gre" => IpProtocol::Gre,
        "esp" => IpProtocol::Esp,
        "ah" => IpProtocol::Ah,
        "ospf" => IpProtocol::Ospf,
        other => IpProtocol::Number(
            other
                .parse::<u8>()
                .unwrap_or_else(|_| panic!("invalid IP protocol '{raw}'")),
        ),
    }
}

fn parse_proto_num(raw: &str) -> u8 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "icmp" => 1,
        "tcp" => 6,
        "udp" => 17,
        "gre" => 47,
        "icmpv6" => 58,
        other => other
            .parse::<u8>()
            .unwrap_or_else(|_| panic!("invalid flow protocol '{raw}'")),
    }
}

fn parse_disposition(raw: &str) -> FlowDisposition {
    match raw.trim().to_ascii_lowercase().as_str() {
        "accepted" => FlowDisposition::Accepted,
        "delivered_to_subnet" => FlowDisposition::DeliveredToSubnet,
        "exits_network" => FlowDisposition::ExitsNetwork,
        "denied_in" => FlowDisposition::DeniedIn,
        "denied_out" => FlowDisposition::DeniedOut,
        "no_route" => FlowDisposition::NoRoute,
        "null_routed" => FlowDisposition::NullRouted,
        "neighbor_unreachable" => FlowDisposition::NeighborUnreachable,
        "loop" => FlowDisposition::Loop,
        "insufficient_info" => FlowDisposition::InsufficientInfo,
        other => panic!("unsupported FlowDisposition '{other}'"),
    }
}

fn parse_verdict(raw: &str) -> EpistemicVerdict {
    match raw.trim().to_ascii_lowercase().as_str() {
        "proven" => EpistemicVerdict::Proven,
        "conditional" => EpistemicVerdict::Conditional,
        "unverifiable" => EpistemicVerdict::Unverifiable,
        other => panic!("unsupported EpistemicVerdict '{other}'"),
    }
}

fn build_snapshot(scenario_path: &Path, scenario: &DeclarativeScenario) -> NetworkSnapshot {
    let base_dir = scenario_path.parent().unwrap_or_else(|| Path::new("."));
    let mut snapshot = NetworkSnapshot::new();

    for dev in &scenario.devices {
        let platform = parse_platform(&dev.platform);
        let text = match (&dev.config, &dev.config_file) {
            (Some(inline), None) => inline.clone(),
            (None, Some(rel_path)) => {
                let full = base_dir.join(rel_path);
                fs::read_to_string(&full).unwrap_or_else(|err| {
                    panic!(
                        "scenario '{}': failed to read config_file '{}': {err}",
                        scenario.name,
                        full.display()
                    )
                })
            }
            _ => panic!(
                "scenario '{}': device '{}' must specify exactly one of `config` or `config_file`",
                scenario.name, dev.name
            ),
        };
        let tree = Tree::from_str(platform, &text).unwrap_or_else(|err| {
            panic!(
                "scenario '{}': parse failed for '{}': {err}",
                scenario.name, dev.name
            )
        });
        let neutral = lower_tree(&tree).unwrap_or_else(|err| {
            panic!(
                "scenario '{}': lower failed for '{}': {err}",
                scenario.name, dev.name
            )
        });
        snapshot = snapshot.with_device(&dev.name, neutral);
    }

    for host in &scenario.hosts {
        let mut ep = HostEndpoint::new(&host.name, &host.interface);
        for raw in &host.ipv4_addresses {
            let pfx: Ipv4Prefix = raw
                .parse()
                .unwrap_or_else(|err| panic!("invalid host IPv4 '{raw}': {err}"));
            ep = ep.with_ipv4(pfx);
        }
        for raw in &host.ipv6_addresses {
            let pfx: Ipv6Prefix = raw
                .parse()
                .unwrap_or_else(|err| panic!("invalid host IPv6 '{raw}': {err}"));
            ep = ep.with_ipv6(pfx);
        }
        if let Some(gw) = host.gateway_ipv4 {
            ep = ep.with_gateway_ipv4(gw);
        }
        if let Some(gw6) = host.gateway_ipv6 {
            ep = ep.with_gateway_ipv6(gw6);
        }
        if let Some(vrf) = &host.vrf {
            ep = ep.with_vrf(vrf);
        }
        snapshot = snapshot.with_host(ep);
    }

    for (fqdn, raw_prefixes) in &scenario.fqdn_resolutions {
        let prefixes: Vec<IpPrefix> = raw_prefixes
            .iter()
            .map(|p| {
                p.parse::<IpPrefix>()
                    .unwrap_or_else(|err| panic!("invalid FQDN prefix '{p}': {err}"))
            })
            .collect();
        snapshot = snapshot.with_fqdn_resolution(fqdn, prefixes);
    }

    for (service, raw_eps) in &scenario.isdb_resolutions {
        let eps: Vec<IsdbServiceEndpoint> = raw_eps
            .iter()
            .map(|ep| {
                let prefix: IpPrefix = ep
                    .prefix
                    .parse()
                    .unwrap_or_else(|err| panic!("invalid ISDB prefix '{}': {err}", ep.prefix));
                let protocol = parse_protocol(&ep.protocol);
                let dst_port = ep.dst_port.map(|(s, e)| {
                    PortRange::new(s, e)
                        .unwrap_or_else(|err| panic!("invalid ISDB port ({s}, {e}): {err}"))
                });
                IsdbServiceEndpoint::new(prefix, protocol, dst_port)
            })
            .collect();
        snapshot = snapshot.with_isdb_resolution(service, eps);
    }

    snapshot
}

fn answer_value_to_json(val: &AnswerValue) -> serde_json::Value {
    match val {
        AnswerValue::Null => serde_json::Value::Null,
        AnswerValue::Bool(b) => serde_json::Value::Bool(*b),
        AnswerValue::UInt(n) => serde_json::Value::Number((*n).into()),
        AnswerValue::Int(n) => serde_json::Value::Number((*n).into()),
        AnswerValue::String(s) => serde_json::Value::String(s.clone()),
        AnswerValue::List(items) => {
            serde_json::Value::Array(items.iter().map(answer_value_to_json).collect())
        }
        other => serde_json::to_value(other).unwrap_or(serde_json::Value::Null),
    }
}

fn table_to_maps(table: &AnswerTable) -> Vec<BTreeMap<String, serde_json::Value>> {
    (0..table.len())
        .filter_map(|idx| table.row_at(idx))
        .map(|row| {
            row.values()
                .map(|(k, v)| (k.to_string(), answer_value_to_json(v)))
                .collect()
        })
        .collect()
}

fn assert_table_expectation(
    scenario_name: &str,
    question: &str,
    table: &AnswerTable,
    expect: &CheckExpectation,
) {
    let actual_rows = table_to_maps(table);
    if let Some(expected_count) = expect.row_count {
        assert_eq!(
            actual_rows.len(),
            expected_count,
            "scenario '{scenario_name}' [{question}]: row_count mismatch; actual={actual_rows:?}"
        );
    }
    if let Some(min_rows) = expect.min_rows {
        assert!(
            actual_rows.len() >= min_rows,
            "scenario '{scenario_name}' [{question}]: expected >= {min_rows} rows, got {}",
            actual_rows.len()
        );
    }
    if let Some(max_rows) = expect.max_rows {
        assert!(
            actual_rows.len() <= max_rows,
            "scenario '{scenario_name}' [{question}]: expected <= {max_rows} rows, got {}",
            actual_rows.len()
        );
    }
    if let Some(expected_rows) = &expect.rows {
        if expect.mode.eq_ignore_ascii_case("exact") {
            assert_eq!(
                actual_rows.len(),
                expected_rows.len(),
                "scenario '{scenario_name}' [{question}]: exact mode row count mismatch; actual={actual_rows:?}"
            );
        }
        for exp_row in expected_rows {
            let found = actual_rows.iter().any(|act_row| {
                exp_row
                    .iter()
                    .all(|(k, v)| act_row.get(k).is_some_and(|av| av == v))
            });
            assert!(
                found,
                "scenario '{scenario_name}' [{question}]: expected row {exp_row:?} not found in actual rows {actual_rows:?}"
            );
        }
    }
}

fn param_str_list(params: &serde_json::Value, key: &str) -> Vec<String> {
    params
        .get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn run_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    check: &ScenarioCheck,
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
            let table = q.execute(dataplane);
            assert_table_expectation(scenario_name, "routes", &table, &check.expect);
        }
        "layer3_edges" => {
            let table = EdgesQuestion::new(EdgeType::Layer3).execute(snapshot);
            assert_table_expectation(scenario_name, "layer3_edges", &table, &check.expect);
        }
        "filter_line_reachability" => {
            let mut q = FilterLineReachabilityQuestion::new();
            let nodes = param_str_list(p, "nodes");
            if !nodes.is_empty() {
                q = q.with_nodes(nodes);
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
            let table = UnusedStructuresQuestion::new().execute(snapshot);
            assert_table_expectation(scenario_name, "unused_structures", &table, &check.expect);
        }
        "undefined_references" => {
            let table = UndefinedReferencesQuestion::new().execute(snapshot);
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
            let start = parse_start_location(p);
            let mut headers = HeaderConstraint::ipv4();
            if let Some(dst) = p.get("dst_ip").and_then(|v| v.as_str()) {
                let pfx: Ipv4Prefix = dst.parse().expect("valid reachability dst_ip CIDR");
                headers = headers
                    .with_dst_ipv4(HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len()).expect("pfx"));
            }
            if let Some(port) = p
                .get("dst_port")
                .and_then(|v| v.as_u64())
                .and_then(|n| u16::try_from(n).ok())
            {
                headers = headers.with_dst_port(HsPortRange::single(port));
            }
            let table = ReachabilityQuestion::new()
                .with_start_location(start)
                .with_headers(headers)
                .execute(dataplane)
                .expect("reachability execute");
            assert_table_expectation(scenario_name, "reachability", &table, &check.expect);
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
        other => panic!("scenario '{scenario_name}': unsupported question '{other}'"),
    }
}

fn parse_start_location(params: &serde_json::Value) -> StartLocation {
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

fn parse_flow_from_params(params: &serde_json::Value) -> Flow {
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
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok())
        .unwrap_or(54321);
    let dst_port = params
        .get("dst_port")
        .and_then(|v| v.as_u64())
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

fn is_scenario_json_file(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if file_name == "manifest.json" || file_name.ends_with(".override.json") {
        return false;
    }
    path.extension().and_then(|e| e.to_str()) == Some("json")
}

fn collect_scenario_files(dir: &Path, out: &mut Vec<PathBuf>) {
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

#[test]
fn run_all_native_declarative_json_scenarios() {
    let scenarios_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("testdata")
        .join("scenarios");
    assert!(
        scenarios_dir.is_dir(),
        "expected native scenarios directory at {}",
        scenarios_dir.display()
    );

    let mut files = Vec::new();
    collect_scenario_files(&scenarios_dir, &mut files);
    files.sort();
    assert!(
        !files.is_empty(),
        "expected at least one .json scenario under {}",
        scenarios_dir.display()
    );

    for path in files {
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        let scenario: DeclarativeScenario = serde_json::from_str(&raw)
            .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
        assert_eq!(
            scenario.schema_version,
            1,
            "unsupported schema_version in {}",
            path.display()
        );
        let snapshot = build_snapshot(&path, &scenario);
        let dataplane = Dataplane::from_snapshot(&snapshot);
        for check in &scenario.checks {
            run_check(&scenario.name, &snapshot, &dataplane, check);
        }
    }
}

#[test]
fn scenario_discovery_skips_manifest_and_override_files() {
    assert!(is_scenario_json_file(Path::new(
        "testdata/scenarios/native/ebgp_acl_reachability.json"
    )));
    assert!(is_scenario_json_file(Path::new(
        "testdata/scenarios/batfish_imported/basic_routes.json"
    )));
    assert!(!is_scenario_json_file(Path::new(
        "testdata/scenarios/batfish_imported/manifest.json"
    )));
    assert!(!is_scenario_json_file(Path::new(
        "testdata/scenarios/batfish_overrides/basic_routes.override.json"
    )));
    assert!(!is_scenario_json_file(Path::new(
        "testdata/scenarios/batfish_imported/README.md"
    )));
}
