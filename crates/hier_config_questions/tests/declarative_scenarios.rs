//! Native JSON declarative test-scenario runner (v2) for `hier_config`.
//!
//! Recursively auto-discovers and executes every `*.json` scenario under
//! `testdata/scenarios/` (including `native/` and `batfish_imported/`, while
//! skipping `manifest.json` and `*.override.json` files) in deterministic
//! sorted order with zero external Batfish dependency.
//!
//! Schema v2 scenarios additionally support `perturbations` (single-condition
//! MC/DC flips), `layer1_edges`, `cloud`, `external_bgp_announcements`,
//! `operational_facts`, and the automatic **5x Invariant Multiplier**:
//! 1. Strict `NeutralConfig`-only identical CLI emission (empty residual +
//!    zero `WorkflowRemediation` diff)
//! 2. Explicit domain assertions (`checks`)
//! 3. Concrete <-> Symbolic witness replay (`BDD == Trace`)
//! 4. Fast-path <-> Reference-path equivalence (`ActiveOnly` + `from_snapshot_lazy`
//!    + test-mode parallel threshold `2`)
//! 5. Incremental `fork_with_snapshot()` <-> cold `Dataplane::from_snapshot()` equivalence

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_codecs::{lower_tree_with_opts, render_tree};
use hier_config_core::{Platform, Tree, WorkflowRemediation};
use hier_config_dataplane::{
    BddArena, Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix, L7FlowContext,
    PortRange as HsPortRange, RouteProtocol, StartLocation, SymbolicReachabilityEngine, TcpFlags,
    TracerouteEngine, set_test_parallel_threshold,
};
use hier_config_ir::{
    AclAction, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, LoweringMode, LoweringOptions,
    PortRange, RenderMode,
};
use hier_config_questions::{
    AnswerTable, AnswerValue, BgpRibQuestion, BgpSessionCompatibilityQuestion, DetectLoopsQuestion,
    EdgeType, EdgesQuestion, EpistemicVerdict, FilterLineReachabilityQuestion, HeaderConstraint,
    MultipathConsistencyQuestion, OspfSessionCompatibilityQuestion, ReachabilityQuestion,
    RoutesQuestion, SearchFiltersQuestion, TestFiltersQuestion, UndefinedReferencesQuestion,
    UnknownsLedger, UnusedStructuresQuestion,
};
use hier_config_topology::{
    ExternalBgpAnnouncement, HostEndpoint, IsdbServiceEndpoint, Layer1Edge, Layer1Topology,
    NetworkSnapshot, NodeInterface, OperationalFactBundle,
};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
struct DeclarativeScenario {
    schema_version: u32,
    name: String,
    #[serde(default)]
    #[allow(dead_code)]
    description: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    provenance: Option<ScenarioProvenance>,
    #[serde(default)]
    require_identical_neutral_emit: Option<bool>,
    devices: Vec<ScenarioDevice>,
    #[serde(default)]
    layer1_edges: Vec<ScenarioLayer1Edge>,
    #[serde(default)]
    hosts: Vec<ScenarioHost>,
    #[serde(default)]
    cloud: Option<ScenarioCloud>,
    #[serde(default)]
    external_bgp_announcements: Vec<ExternalBgpAnnouncement>,
    #[serde(default)]
    operational_facts: Option<OperationalFactBundle>,
    #[serde(default)]
    fqdn_resolutions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    isdb_resolutions: BTreeMap<String, Vec<ScenarioIsdbEndpoint>>,
    checks: Vec<ScenarioCheck>,
    #[serde(default)]
    perturbations: Vec<ScenarioPerturbation>,
}

impl DeclarativeScenario {
    fn require_identical_emit_default(&self) -> bool {
        self.require_identical_neutral_emit
            .unwrap_or(self.schema_version >= 2)
    }
}

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
struct ScenarioDevice {
    name: String,
    platform: String,
    #[serde(default)]
    config: Option<String>,
    #[serde(default)]
    config_file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ScenarioLayer1Edge {
    node1: String,
    iface1: String,
    node2: String,
    iface2: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ScenarioCloud {
    #[serde(default)]
    aws_json: Option<serde_json::Value>,
    #[serde(default)]
    azure_json: Option<serde_json::Value>,
    #[serde(default)]
    gcp_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct CliReplacement {
    device: String,
    target: String,
    replacement: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ScenarioPerturbation {
    id: String,
    #[serde(default)]
    #[allow(dead_code)]
    condition: Option<String>,
    #[serde(default)]
    replace_cli: Option<CliReplacement>,
    #[serde(default)]
    replace_clis: Vec<CliReplacement>,
    #[serde(default)]
    add_layer1_edges: Vec<ScenarioLayer1Edge>,
    #[serde(default)]
    remove_layer1_edges: Vec<ScenarioLayer1Edge>,
    #[serde(default)]
    require_identical_neutral_emit: Option<bool>,
    checks: Vec<ScenarioCheck>,
}

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
struct ScenarioCheck {
    question: String,
    #[serde(default)]
    params: serde_json::Value,
    expect: CheckExpectation,
}

#[derive(Debug, Clone, Default, Deserialize)]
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

struct ParallelThresholdGuard;

impl ParallelThresholdGuard {
    fn set(threshold: usize) -> Self {
        set_test_parallel_threshold(threshold);
        Self
    }
}

impl Drop for ParallelThresholdGuard {
    fn drop(&mut self) {
        set_test_parallel_threshold(0);
    }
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

fn parse_route_protocol(raw: &str) -> RouteProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "connected" => RouteProtocol::Connected,
        "static" => RouteProtocol::Static,
        "ospf" => RouteProtocol::Ospf,
        "ospf_inter_area" | "ospfia" => RouteProtocol::OspfInterArea,
        "ospf_e1" | "ospfe1" => RouteProtocol::OspfE1,
        "ospf_e2" | "ospfe2" => RouteProtocol::OspfE2,
        "ebgp" => RouteProtocol::Ebgp,
        "ibgp" => RouteProtocol::Ibgp,
        "isis_l1" => RouteProtocol::IsisL1,
        "isis_l2" => RouteProtocol::IsisL2,
        "eigrp_internal" | "eigrp" => RouteProtocol::EigrpInternal,
        "eigrp_external" => RouteProtocol::EigrpExternal,
        "rip" => RouteProtocol::Rip,
        other => panic!("unsupported RouteProtocol '{other}'"),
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

fn resolve_device_configs(
    scenario_path: &Path,
    scenario: &DeclarativeScenario,
) -> Vec<(String, Platform, String)> {
    let base_dir = scenario_path.parent().unwrap_or_else(|| Path::new("."));
    scenario
        .devices
        .iter()
        .map(|dev| {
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
            (dev.name.clone(), platform, text)
        })
        .collect()
}

fn normalize_cli_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty())
        .map(str::to_string)
        .collect()
}

/// Invariant 1: Strict `NeutralConfig`-only identical CLI emission.
fn verify_strict_neutral_identical_emit(
    label: &str,
    dev_name: &str,
    platform: Platform,
    input_text: &str,
    input_tree: &Tree,
    neutral: &hier_config_ir::NeutralDeviceConfig,
) {
    assert!(
        neutral.residual.is_empty(),
        "scenario '{label}': device '{dev_name}' has non-empty residual under require_identical_neutral_emit=true: {:?}",
        neutral.residual
    );
    let rendered = render_tree(neutral, platform, RenderMode::Strict).unwrap_or_else(|err| {
        panic!("scenario '{label}': strict NeutralConfig render failed for '{dev_name}': {err}")
    });
    let emitted_text = rendered.tree.dump_simple(false).join("\n");
    let input_lines = normalize_cli_lines(input_text);
    let emitted_lines = normalize_cli_lines(&emitted_text);
    assert_eq!(
        emitted_lines, input_lines,
        "scenario '{label}': NeutralConfig-only emitted CLI differs from input CLI on '{dev_name}'.\n--- input ---\n{input_text}\n--- emitted ---\n{emitted_text}"
    );
    let workflow = WorkflowRemediation::new(input_tree.clone(), rendered.tree)
        .unwrap_or_else(|err| panic!("scenario '{label}': WorkflowRemediation failed: {err}"));
    let remediation = workflow
        .remediation_config()
        .unwrap_or_else(|err| panic!("scenario '{label}': remediation_config failed: {err}"));
    assert!(
        remediation.is_empty(),
        "scenario '{label}': non-empty WorkflowRemediation diff for '{dev_name}':\n{}",
        remediation.dump_simple(false).join("\n")
    );
}

fn build_snapshot_from_resolved(
    label: &str,
    scenario: &DeclarativeScenario,
    devices: &[(String, Platform, String)],
    layer1_edges: &[ScenarioLayer1Edge],
    lowering_mode: LoweringMode,
    require_identical_emit: bool,
) -> NetworkSnapshot {
    let mut snapshot = NetworkSnapshot::new();
    let opts = LoweringOptions {
        mode: lowering_mode,
        ..LoweringOptions::default()
    };

    for (dev_name, platform, text) in devices {
        let tree = Tree::from_str(*platform, text).unwrap_or_else(|err| {
            panic!("scenario '{label}': parse failed for '{dev_name}': {err}")
        });
        let neutral = lower_tree_with_opts(&tree, opts).unwrap_or_else(|err| {
            panic!("scenario '{label}': lower failed for '{dev_name}': {err}")
        });
        if require_identical_emit && lowering_mode == LoweringMode::Full {
            verify_strict_neutral_identical_emit(label, dev_name, *platform, text, &tree, &neutral);
        }
        snapshot = snapshot.with_device(dev_name, neutral);
    }

    if !layer1_edges.is_empty() {
        let mut l1 = Layer1Topology::new();
        for edge in layer1_edges {
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(&edge.node1, &edge.iface1),
                NodeInterface::new(&edge.node2, &edge.iface2),
            ));
        }
        snapshot = snapshot.with_layer1(l1);
    }

    if let Some(cloud) = &scenario.cloud {
        if let Some(aws) = &cloud.aws_json {
            let raw = serde_json::to_string(aws).expect("serialize aws_json");
            load_aws_json_into_snapshot(&mut snapshot, &raw)
                .unwrap_or_else(|err| panic!("scenario '{label}': load_aws_json failed: {err}"));
        }
        if let Some(azure) = &cloud.azure_json {
            let raw = serde_json::to_string(azure).expect("serialize azure_json");
            load_azure_json_into_snapshot(&mut snapshot, &raw)
                .unwrap_or_else(|err| panic!("scenario '{label}': load_azure_json failed: {err}"));
        }
        if let Some(gcp) = &cloud.gcp_json {
            let raw = serde_json::to_string(gcp).expect("serialize gcp_json");
            load_gcp_json_into_snapshot(&mut snapshot, &raw)
                .unwrap_or_else(|err| panic!("scenario '{label}': load_gcp_json failed: {err}"));
        }
    }

    for announcement in &scenario.external_bgp_announcements {
        snapshot = snapshot.with_external_bgp_announcement(announcement.clone());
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

    if let Some(facts) = &scenario.operational_facts {
        snapshot.apply_fact_bundle(facts);
    }

    snapshot
}

fn apply_perturbation(
    scenario_name: &str,
    base_devices: &[(String, Platform, String)],
    base_edges: &[ScenarioLayer1Edge],
    pert: &ScenarioPerturbation,
) -> (Vec<(String, Platform, String)>, Vec<ScenarioLayer1Edge>) {
    let mut devices = base_devices.to_vec();
    let mut replacements: Vec<&CliReplacement> = Vec::new();
    if let Some(single) = &pert.replace_cli {
        replacements.push(single);
    }
    replacements.extend(pert.replace_clis.iter());

    for rep in replacements {
        let Some((_, _, text)) = devices.iter_mut().find(|(name, _, _)| name == &rep.device) else {
            panic!(
                "scenario '{scenario_name}' perturbation '{}': unknown device '{}'",
                pert.id, rep.device
            );
        };
        assert!(
            text.contains(&rep.target),
            "scenario '{scenario_name}' perturbation '{}': target {:?} not found in device '{}' config:\n{text}",
            pert.id,
            rep.target,
            rep.device
        );
        *text = text.replacen(&rep.target, &rep.replacement, 1);
    }

    let mut edges = base_edges.to_vec();
    for rem in &pert.remove_layer1_edges {
        edges.retain(|e| e != rem);
    }
    edges.extend(pert.add_layer1_edges.iter().cloned());

    (devices, edges)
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

fn parse_header_constraint(p: &serde_json::Value) -> HeaderConstraint {
    let mut headers = HeaderConstraint::ipv4();
    if let Some(dst) = p.get("dst_ip").and_then(|v| v.as_str()) {
        let pfx: Ipv4Prefix = dst.parse().expect("valid reachability dst_ip CIDR");
        headers =
            headers.with_dst_ipv4(HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len()).expect("pfx"));
    }
    if let Some(src) = p.get("src_ip").and_then(|v| v.as_str()) {
        let pfx: Ipv4Prefix = src.parse().expect("valid reachability src_ip CIDR");
        headers =
            headers.with_src_ipv4(HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len()).expect("pfx"));
    }
    if let Some(port) = p
        .get("dst_port")
        .and_then(|v| v.as_u64())
        .and_then(|n| u16::try_from(n).ok())
    {
        headers = headers.with_dst_port(HsPortRange::single(port));
    }
    if let Some(proto) = p.get("ip_protocol").and_then(|v| v.as_str()) {
        headers = headers.with_ip_protocol(parse_proto_num(proto));
    }
    headers
}

fn run_check(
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
            let headers = parse_header_constraint(p);
            let table = ReachabilityQuestion::new()
                .with_start_location(start.clone())
                .with_headers(headers.clone())
                .execute(dataplane)
                .expect("reachability execute");
            assert_table_expectation(scenario_name, "reachability", &table, &check.expect);

            // Invariant 3: Concrete <-> Symbolic witness replay.
            if replay_symbolic_witnesses {
                let mut arena = BddArena::new();
                let constraint = headers
                    .encode(&mut arena)
                    .expect("header constraint to BDD");
                let sym = SymbolicReachabilityEngine::new(dataplane)
                    .reachability(&mut arena, &start, constraint)
                    .expect("symbolic reachability witness replay");
                let tracer = TracerouteEngine::new(dataplane);
                for (disp, witness_flow) in sym.witnesses(&arena) {
                    let traces = tracer.trace(&start, witness_flow);
                    assert!(
                        traces.iter().any(|t| t.disposition == disp),
                        "scenario '{scenario_name}' [reachability witness replay]: symbolic disposition {disp:?} for flow {witness_flow:?} did not match concrete traces {:?}",
                        traces.iter().map(|t| t.disposition).collect::<Vec<_>>()
                    );
                }
            }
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

/// Executes all checks on a state under both the eager `Full` reference path and
/// (for Schema v2) the fleet fast path (`ActiveOnly` + `from_snapshot_lazy` + parallel=2).
fn run_state_with_multiplier(
    label: &str,
    scenario: &DeclarativeScenario,
    devices: &[(String, Platform, String)],
    edges: &[ScenarioLayer1Edge],
    checks: &[ScenarioCheck],
    require_identical_emit: bool,
    base_dataplane_for_fork: Option<&Dataplane>,
) -> Dataplane {
    // Reference path: LoweringMode::Full + eager Dataplane::from_snapshot
    // (also enforces Invariant 1: strict NeutralConfig-only identical emission).
    let ref_snapshot = build_snapshot_from_resolved(
        label,
        scenario,
        devices,
        edges,
        LoweringMode::Full,
        require_identical_emit,
    );
    let ref_dataplane = Dataplane::from_snapshot(&ref_snapshot);
    let is_v2 = scenario.schema_version >= 2;

    // Invariants 2 & 3: explicit checks + concrete<->symbolic witness replay.
    for check in checks {
        run_check(label, &ref_snapshot, &ref_dataplane, check, is_v2);
    }

    if is_v2 {
        // Invariant 4: Fleet fast-path equivalence (ActiveOnly + lazy FIB + parallel threshold=2).
        let _guard = ParallelThresholdGuard::set(2);
        let fast_snapshot = build_snapshot_from_resolved(
            &format!("{label}[fast]"),
            scenario,
            devices,
            edges,
            LoweringMode::ActiveOnly,
            false,
        );
        let fast_dataplane = Dataplane::from_snapshot_lazy(&fast_snapshot);
        for check in checks {
            run_check(
                &format!("{label}[fast]"),
                &fast_snapshot,
                &fast_dataplane,
                check,
                false,
            );
        }

        // Invariant 5: Incremental fork_with_snapshot() <-> cold Dataplane equivalence.
        if let Some(base_dp) = base_dataplane_for_fork {
            let forked_dp = base_dp.fork_with_snapshot(&ref_snapshot);
            for check in checks {
                run_check(
                    &format!("{label}[fork]"),
                    &ref_snapshot,
                    &forked_dp,
                    check,
                    false,
                );
            }
        }
    }

    ref_dataplane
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
        assert!(
            matches!(scenario.schema_version, 1 | 2),
            "unsupported schema_version {} in {}",
            scenario.schema_version,
            path.display()
        );

        let base_devices = resolve_device_configs(&path, &scenario);
        let base_emit = scenario.require_identical_emit_default();
        let base_dp = run_state_with_multiplier(
            &scenario.name,
            &scenario,
            &base_devices,
            &scenario.layer1_edges,
            &scenario.checks,
            base_emit,
            None,
        );

        for pert in &scenario.perturbations {
            let (pert_devices, pert_edges) =
                apply_perturbation(&scenario.name, &base_devices, &scenario.layer1_edges, pert);
            let pert_label = format!("{}::{}", scenario.name, pert.id);
            let pert_emit = pert.require_identical_neutral_emit.unwrap_or(base_emit);
            let _ = run_state_with_multiplier(
                &pert_label,
                &scenario,
                &pert_devices,
                &pert_edges,
                &pert.checks,
                pert_emit,
                Some(&base_dp),
            );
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
