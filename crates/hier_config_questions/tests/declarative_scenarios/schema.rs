use super::*;

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct DeclarativeScenario {
    pub(crate) schema_version: u32,
    pub(crate) name: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) description: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) provenance: Option<ScenarioProvenance>,
    #[serde(default)]
    pub(crate) require_identical_neutral_emit: Option<bool>,
    pub(crate) devices: Vec<ScenarioDevice>,
    #[serde(default)]
    pub(crate) layer1_edges: Vec<ScenarioLayer1Edge>,
    #[serde(default)]
    pub(crate) hosts: Vec<ScenarioHost>,
    #[serde(default)]
    pub(crate) cloud: Option<ScenarioCloud>,
    #[serde(default)]
    pub(crate) firewall_manager: Option<ScenarioFirewallManager>,
    #[serde(default)]
    pub(crate) isp_configuration: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) external_bgp_announcements: Vec<ExternalBgpAnnouncement>,
    #[serde(default)]
    pub(crate) operational_facts: Option<OperationalFactBundle>,
    #[serde(default)]
    pub(crate) fqdn_resolutions: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub(crate) isdb_resolutions: BTreeMap<String, Vec<ScenarioIsdbEndpoint>>,
    #[serde(default)]
    pub(crate) checks: Vec<ScenarioCheck>,
    #[serde(default)]
    pub(crate) connectivity_probes: Vec<ScenarioConnectivityProbe>,
    #[serde(default)]
    pub(crate) perturbations: Vec<ScenarioPerturbation>,
}

impl DeclarativeScenario {
    pub(crate) fn require_identical_emit_default(&self) -> bool {
        self.require_identical_neutral_emit.unwrap_or(false)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub(crate) struct ScenarioProvenance {
    pub(crate) source: String,
    #[serde(default)]
    pub(crate) license: Option<String>,
    #[serde(default)]
    pub(crate) upstream_ref: Option<String>,
    #[serde(default)]
    pub(crate) override_applied: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) sickbay: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioCliOutput {
    pub(crate) command: String,
    #[serde(default = "default_cli_output_format")]
    pub(crate) format: String,
    pub(crate) output: String,
    #[serde(default)]
    pub(crate) truncated: bool,
}

pub(crate) fn default_cli_output_format() -> String {
    "text".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioConnectivityProbe {
    pub(crate) source_node: String,
    #[serde(default)]
    pub(crate) source_interface: Option<String>,
    #[serde(default)]
    pub(crate) enter_interface: bool,
    #[serde(default)]
    pub(crate) vrf: Option<String>,
    pub(crate) command: String,
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    #[serde(default = "default_icmp_proto")]
    pub(crate) protocol: String,
    #[serde(default)]
    pub(crate) dst_port: Option<u16>,
    pub(crate) expected_success: bool,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) raw_output: Option<String>,
}

pub(crate) fn default_icmp_proto() -> String {
    "icmp".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioDevice {
    pub(crate) name: String,
    pub(crate) platform: String,
    #[serde(default)]
    pub(crate) config: Option<String>,
    #[serde(default)]
    pub(crate) config_file: Option<String>,
    #[serde(default)]
    pub(crate) cli_outputs: Vec<ScenarioCliOutput>,
    #[serde(default)]
    pub(crate) render_targets: Vec<String>,
    #[serde(default)]
    pub(crate) transparent_bridges: Vec<serde_json::Value>,
    #[serde(default)]
    pub(crate) sdwan_overlay: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) generated_static_routes: Vec<GeneratedStaticRoutesSpec>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct GeneratedStaticRoutesSpec {
    pub(crate) count: usize,
    #[serde(default = "default_gen_base_ip")]
    pub(crate) base_ip: IpAddr,
    #[serde(default = "default_gen_prefix_len")]
    pub(crate) prefix_len: u8,
    pub(crate) next_hop: IpAddr,
    #[serde(default)]
    pub(crate) vrf: Option<String>,
}

pub(crate) const fn default_gen_base_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 100, 0, 0))
}

pub(crate) const fn default_gen_prefix_len() -> u8 {
    24
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ScenarioLayer1Edge {
    pub(crate) node1: String,
    pub(crate) iface1: String,
    pub(crate) node2: String,
    pub(crate) iface2: String,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(clippy::struct_field_names)]
pub(crate) struct ScenarioCloud {
    #[serde(default, alias = "aws")]
    pub(crate) aws_json: Option<serde_json::Value>,
    #[serde(default, alias = "azure")]
    pub(crate) azure_json: Option<serde_json::Value>,
    #[serde(default, alias = "gcp")]
    pub(crate) gcp_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(clippy::struct_field_names)]
pub(crate) struct ScenarioFirewallManager {
    #[serde(default)]
    pub(crate) panorama_json: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) fortimanager_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct CliReplacement {
    pub(crate) device: String,
    pub(crate) target: String,
    pub(crate) replacement: String,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioPerturbation {
    pub(crate) id: String,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) condition: Option<String>,
    #[serde(default)]
    pub(crate) replace_cli: Option<CliReplacement>,
    #[serde(default)]
    pub(crate) replace_clis: Vec<CliReplacement>,
    #[serde(default)]
    pub(crate) add_layer1_edges: Vec<ScenarioLayer1Edge>,
    #[serde(default)]
    pub(crate) remove_layer1_edges: Vec<ScenarioLayer1Edge>,
    #[serde(default)]
    pub(crate) require_identical_neutral_emit: Option<bool>,
    pub(crate) checks: Vec<ScenarioCheck>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioHost {
    pub(crate) name: String,
    #[serde(default = "default_eth0")]
    pub(crate) interface: String,
    #[serde(default)]
    pub(crate) ipv4_addresses: Vec<String>,
    #[serde(default)]
    pub(crate) ipv6_addresses: Vec<String>,
    #[serde(default)]
    pub(crate) gateway_ipv4: Option<Ipv4Addr>,
    #[serde(default)]
    pub(crate) gateway_ipv6: Option<Ipv6Addr>,
    #[serde(default)]
    pub(crate) vrf: Option<String>,
}

pub(crate) fn default_eth0() -> String {
    "eth0".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioIsdbEndpoint {
    pub(crate) prefix: String,
    #[serde(default = "default_any_proto")]
    pub(crate) protocol: String,
    #[serde(default)]
    pub(crate) dst_port: Option<(u16, u16)>,
}

pub(crate) fn default_any_proto() -> String {
    "any".to_string()
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioCheck {
    pub(crate) question: String,
    #[serde(default)]
    pub(crate) params: serde_json::Value,
    pub(crate) expect: CheckExpectation,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct CheckExpectation {
    #[serde(default = "default_match_mode")]
    pub(crate) mode: String,
    #[serde(default)]
    pub(crate) row_count: Option<usize>,
    #[serde(default)]
    pub(crate) min_rows: Option<usize>,
    #[serde(default)]
    pub(crate) max_rows: Option<usize>,
    #[serde(default)]
    pub(crate) rows: Option<Vec<BTreeMap<String, serde_json::Value>>>,
    #[serde(default)]
    pub(crate) disposition: Option<String>,
    #[serde(default)]
    pub(crate) verdict: Option<String>,
    #[serde(default)]
    pub(crate) contains_lineages: Vec<Vec<String>>,
    #[serde(default)]
    pub(crate) excludes_prefixes: Vec<String>,
    #[serde(default)]
    pub(crate) passed: Option<bool>,
    #[serde(default)]
    pub(crate) passed_count: Option<usize>,
    #[serde(default)]
    pub(crate) failed_count: Option<usize>,
    #[serde(default)]
    pub(crate) min_fleet_coverage_pct: Option<f64>,
    #[serde(default)]
    pub(crate) max_residual_lines: Option<usize>,
}

pub(crate) fn default_match_mode() -> String {
    "subset".to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DevicePlatform {
    Core(Platform),
    CiscoAsa,
    PaloAlto,
    CheckPoint,
    FrrCumulusSonic,
    Linux,
    F5Bigip,
    F5Tmsh,
    A10Acos,
    HaProxy,
    NokiaSros,
    Fastpath,
    Mrv,
    OpenConfig,
}

pub(crate) fn parse_platform(raw: &str) -> DevicePlatform {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ARISTA_EOS" | "ARISTA" => DevicePlatform::Core(Platform::AristaEos),
        "ARUBA_AOSCX" => DevicePlatform::Core(Platform::ArubaAoscx),
        "CISCO_IOS" | "CISCO" | "IOS" => DevicePlatform::Core(Platform::CiscoIos),
        "CISCO_NXOS" | "NXOS" => DevicePlatform::Core(Platform::CiscoNxos),
        "CISCO_XR" | "IOS_XR" => DevicePlatform::Core(Platform::CiscoXr),
        "FORTINET_FORTIOS" | "FORTIOS" => DevicePlatform::Core(Platform::FortinetFortios),
        "GENERIC" => DevicePlatform::Core(Platform::Generic),
        "HP_COMWARE5" => DevicePlatform::Core(Platform::HpComware5),
        "HP_PROCURVE" => DevicePlatform::Core(Platform::HpProcurve),
        "HUAWEI_VRP" => DevicePlatform::Core(Platform::HuaweiVrp),
        "JUNIPER_JUNOS" | "JUNOS" => DevicePlatform::Core(Platform::JuniperJunos),
        "NOKIA_SRL" => DevicePlatform::Core(Platform::NokiaSrl),
        "RUCKUS_FASTIRON" => DevicePlatform::Core(Platform::RuckusFastiron),
        "VYOS" => DevicePlatform::Core(Platform::Vyos),
        "CISCO_ASA" | "ASA" => DevicePlatform::CiscoAsa,
        "PALO_ALTO" | "PANOS" | "PAN_OS" => DevicePlatform::PaloAlto,
        "CHECKPOINT" => DevicePlatform::CheckPoint,
        "FRR" | "CUMULUS" | "SONIC" | "FRR_CUMULUS_SONIC" => DevicePlatform::FrrCumulusSonic,
        "LINUX" => DevicePlatform::Linux,
        "F5_BIGIP" => DevicePlatform::F5Bigip,
        "F5_TMSH" => DevicePlatform::F5Tmsh,
        "A10_ACOS" | "A10" => DevicePlatform::A10Acos,
        "HAPROXY" => DevicePlatform::HaProxy,
        "NOKIA_SROS" | "SROS" => DevicePlatform::NokiaSros,
        "FASTPATH" => DevicePlatform::Fastpath,
        "MRV" => DevicePlatform::Mrv,
        "OPENCONFIG" | "OC" => DevicePlatform::OpenConfig,
        other => panic!("unsupported scenario platform '{other}'"),
    }
}

pub(crate) fn parse_protocol(raw: &str) -> IpProtocol {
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

pub(crate) fn parse_proto_num(raw: &str) -> u8 {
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

pub(crate) fn parse_disposition(raw: &str) -> FlowDisposition {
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

pub(crate) fn parse_route_protocol(raw: &str) -> RouteProtocol {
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

pub(crate) fn parse_verdict(raw: &str) -> EpistemicVerdict {
    match raw.trim().to_ascii_lowercase().as_str() {
        "proven" => EpistemicVerdict::Proven,
        "conditional" => EpistemicVerdict::Conditional,
        "unverifiable" => EpistemicVerdict::Unverifiable,
        other => panic!("unsupported EpistemicVerdict '{other}'"),
    }
}

pub(crate) fn answer_value_to_json(val: &AnswerValue) -> serde_json::Value {
    match val {
        AnswerValue::Null => serde_json::Value::Null,
        AnswerValue::Bool(b) => serde_json::Value::Bool(*b),
        AnswerValue::UInt(n) => serde_json::Value::Number((*n).into()),
        AnswerValue::Int(n) => serde_json::Value::Number((*n).into()),
        AnswerValue::String(s) => serde_json::Value::String(s.clone()),
        AnswerValue::List(items) => {
            serde_json::Value::Array(items.iter().map(answer_value_to_json).collect())
        }
        other @ AnswerValue::Map(_) => {
            serde_json::to_value(other).unwrap_or(serde_json::Value::Null)
        }
    }
}

pub(crate) fn table_to_maps(table: &AnswerTable) -> Vec<BTreeMap<String, serde_json::Value>> {
    table
        .iter()
        .map(|row| {
            row.values()
                .map(|(k, v)| (k.to_string(), answer_value_to_json(v)))
                .collect()
        })
        .collect()
}

#[allow(clippy::cognitive_complexity)]
#[allow(clippy::too_many_lines)]
pub(crate) fn exercise_answer_table_helpers(
    scenario_name: &str,
    question: &str,
    table: &AnswerTable,
) {
    if table.is_empty() {
        return;
    }
    assert_ne!(table.question(), "");
    assert_ne!(table.columns(), []);
    assert!(table.row_at(table.len()).is_none());
    if table.len() > 256 {
        static LARGE_EXERCISED: OnceLock<Mutex<BTreeSet<(String, bool)>>> = OnceLock::new();
        let is_segmented = table.len() >= 4_096;
        let first_large = LARGE_EXERCISED
            .get_or_init(|| Mutex::new(BTreeSet::new()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((table.question().to_string(), is_segmented));
        if let Some(first_row) = table.row_at(0) {
            assert!(!first_row.is_empty());
            if let Some(second_row) = table.row_at(1) {
                let _ = first_row.cmp(&second_row);
            }
        }
        if first_large {
            let iter = table.iter();
            assert_eq!(iter.size_hint(), (table.len(), Some(table.len())));
            assert_eq!(iter.len(), table.len());
            assert_eq!(table.iter().count(), table.len());
            assert_eq!(table.rows().len(), table.len());
            // Exercise Serialize on Columnar/LazySegmented directly without full 4k-row deserialize.
            let raw_json = serde_json::to_string(table).unwrap_or_else(|err| {
                panic!(
                    "scenario '{scenario_name}' [{question}]: AnswerTable serialize failed: {err}"
                )
            });
            assert_ne!(raw_json, "");
            let mut cloned = table.clone();
            assert_eq!(&cloned, table);
            if !is_segmented {
                cloned.sort_rows();
            }
            cloned.truncate_rows(2);
            assert_eq!(cloned.len(), 2);
            cloned.sort_rows();
            if let Some(mut mutated) = cloned.row_at(0) {
                mutated.insert("__scenario_probe", AnswerValue::from(true));
                cloned.push_row(mutated);
            }
            cloned.truncate_rows(0);
            assert!(cloned.is_empty());
        }
        return;
    }
    let json = table.to_json().unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [{question}]: AnswerTable::to_json failed: {err}")
    });
    assert_ne!(json, "");
    let parsed: AnswerTable = serde_json::from_str(&json).unwrap_or_else(|err| {
        panic!(
            "scenario '{scenario_name}' [{question}]: AnswerTable serde round-trip failed: {err}"
        )
    });
    assert_eq!(parsed.question(), table.question());
    assert_eq!(parsed.columns(), table.columns());
    assert_eq!(parsed.len(), table.len());
    let _ = &parsed == table;
    let json_val = table.to_json_value().unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [{question}]: AnswerTable::to_json_value failed: {err}")
    });
    assert!(json_val.is_object());
    assert_ne!(table.columns(), []);
    assert_eq!(table.rows().len(), table.len());
    let iter = table.iter();
    assert_eq!(iter.size_hint(), (table.len(), Some(table.len())));
    assert_eq!(iter.len(), table.len());
    assert_eq!(table.iter().count(), table.len());
    assert!(table.row_at(table.len()).is_none());

    if let Some(first_row) = table.row_at(0) {
        assert!(!first_row.is_empty());
        assert_ne!(first_row.len(), 0);
        let mut hasher = DefaultHasher::new();
        first_row.hash(&mut hasher);
        let _ = hasher.finish();
        if let Some(second_row) = table.row_at(1) {
            let _ = first_row.cmp(&second_row);
            let _ = first_row == second_row;
        }
        for col in table.columns() {
            if let Some(val) = first_row.get(&col.name) {
                let _ = val.to_string();
                let _ = val.is_null();
                let _ = val.as_bool();
                let _ = val.as_u64();
                let _ = val.as_i64();
                let _ = val.as_str();
                let _ = val.as_list();
                let _ = val.as_map();
            }
        }
    }

    // Exercise clone, sort_rows, truncate_rows, push_row, and AnswerRow copy-on-write mutation
    // across both Rows and Columnar/LazySegmented storage backends.
    let mut cloned = table.clone();
    assert_eq!(&cloned, table);
    cloned.sort_rows();
    let keep = cloned.len().min(2);
    cloned.truncate_rows(keep);
    assert_eq!(cloned.len(), keep);
    if let Some(mut mutated) = cloned.row_at(0) {
        if let Some(first_col) = table.columns().first() {
            mutated.insert(first_col.name.clone(), AnswerValue::Null);
        }
        mutated.insert("__scenario_probe", AnswerValue::from(true));
        cloned.push_row(mutated);
        cloned.sort_rows();
    }
    cloned.truncate_rows(0);
    assert!(cloned.is_empty());
}

#[allow(clippy::cognitive_complexity)]
pub(crate) fn assert_table_expectation(
    scenario_name: &str,
    question: &str,
    table: &AnswerTable,
    expect: &CheckExpectation,
) {
    if !scenario_name.ends_with("[fast]") && !scenario_name.ends_with("[fork]") {
        static EXERCISED: OnceLock<Mutex<BTreeSet<(String, bool, u8)>>> = OnceLock::new();
        let bucket = match table.len() {
            4_096.. => 2,
            257.. => 1,
            _ => 0,
        };
        let key = (table.question().to_string(), table.is_empty(), bucket);
        let should_exercise = EXERCISED
            .get_or_init(|| Mutex::new(BTreeSet::new()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key);
        if should_exercise {
            exercise_answer_table_helpers(scenario_name, question, table);
        }
    }
    let row_len = table.len();
    if let Some(expected_count) = expect.row_count {
        assert_eq!(
            row_len, expected_count,
            "scenario '{scenario_name}' [{question}]: row_count mismatch (expected {expected_count}, got {row_len})"
        );
    }
    if let Some(min_rows) = expect.min_rows {
        assert!(
            row_len >= min_rows,
            "scenario '{scenario_name}' [{question}]: expected >= {min_rows} rows, got {row_len}"
        );
    }
    if let Some(max_rows) = expect.max_rows {
        assert!(
            row_len <= max_rows,
            "scenario '{scenario_name}' [{question}]: expected <= {max_rows} rows, got {row_len}"
        );
    }
    if let Some(expected_rows) = &expect.rows {
        let actual_rows = table_to_maps(table);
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

pub(crate) fn param_str<'a>(params: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    params.get(key).and_then(serde_json::Value::as_str)
}

pub(crate) fn param_bool(params: &serde_json::Value, key: &str) -> Option<bool> {
    params.get(key).and_then(serde_json::Value::as_bool)
}

pub(crate) fn param_usize(params: &serde_json::Value, key: &str) -> Option<usize> {
    params
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
}

pub(crate) fn param_u32(params: &serde_json::Value, key: &str) -> Option<u32> {
    params
        .get(key)
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
}

pub(crate) fn param_str_list(params: &serde_json::Value, key: &str) -> Vec<String> {
    params
        .get(key)
        .and_then(|v| v.as_array())
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
}

pub(crate) fn param_u32_list(params: &serde_json::Value, key: &str) -> Vec<u32> {
    params
        .get(key)
        .and_then(|v| v.as_array())
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().and_then(|n| u32::try_from(n).ok()))
                .collect()
        })
}

pub(crate) fn param_u16_list(params: &serde_json::Value, key: &str) -> Vec<u16> {
    params
        .get(key)
        .and_then(|v| v.as_array())
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok()))
                .collect()
        })
}

pub(crate) fn param_ip_list(params: &serde_json::Value, key: &str) -> Vec<IpAddr> {
    param_str_list(params, key)
        .iter()
        .map(|s| {
            s.parse::<IpAddr>()
                .unwrap_or_else(|err| panic!("invalid IP '{s}': {err}"))
        })
        .collect()
}

pub(crate) fn parse_acl_action(raw: &str) -> AclAction {
    match raw.trim().to_ascii_lowercase().as_str() {
        "deny" => AclAction::Deny,
        _ => AclAction::Permit,
    }
}

pub(crate) fn parse_route_policy_action(raw: &str) -> RoutePolicyAction {
    match raw.trim().to_ascii_lowercase().as_str() {
        "deny" => RoutePolicyAction::Deny,
        _ => RoutePolicyAction::Permit,
    }
}

pub(crate) fn parse_route_policy_direction(raw: &str) -> RoutePolicyDirection {
    match raw.trim().to_ascii_lowercase().as_str() {
        "out" => RoutePolicyDirection::Out,
        _ => RoutePolicyDirection::In,
    }
}

pub(crate) fn parse_bgp_route_constraints(
    params: &serde_json::Value,
    key: &str,
) -> Option<BgpRouteConstraints> {
    params.get(key).map(|v| {
        serde_json::from_value(v.clone())
            .unwrap_or_else(|err| panic!("invalid BgpRouteConstraints in '{key}': {err}"))
    })
}

pub(crate) fn parse_route_policy_context(p: &serde_json::Value) -> RoutePolicyContext {
    let prefix: IpPrefix = p
        .get("prefix")
        .and_then(|v| v.as_str())
        .unwrap_or("10.0.0.0/24")
        .parse()
        .expect("valid route policy prefix");
    let mut ctx = RoutePolicyContext::new(prefix);
    if let Some(lp) = p
        .get("local_preference")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        ctx.local_preference = lp;
    }
    if let Some(med) = p
        .get("metric")
        .or_else(|| p.get("med"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        ctx.metric = med;
    }
    let as_path = param_u32_list(p, "as_path");
    if !as_path.is_empty() {
        ctx.as_path = as_path;
    }
    let communities: BTreeSet<String> = param_str_list(p, "communities").into_iter().collect();
    if !communities.is_empty() {
        ctx.communities = communities;
    }
    if let Some(nh) = p.get("next_hop").and_then(|v| v.as_str()) {
        ctx.next_hop = Some(nh.parse().expect("valid route policy next_hop"));
    }
    if let Some(tag) = p
        .get("tag")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        ctx.tag = Some(tag);
    }
    ctx
}

pub(crate) fn parse_sla_evaluator(p: &serde_json::Value) -> SlaEvaluator {
    let mut evaluator = SlaEvaluator::new();
    if let Some(entries) = p.get("edge_metrics").and_then(|v| v.as_array()) {
        for entry in entries {
            let src = entry
                .get("src_node")
                .and_then(|v| v.as_str())
                .expect("edge_metrics.src_node required");
            let dst = entry
                .get("dst_node")
                .and_then(|v| v.as_str())
                .expect("edge_metrics.dst_node required");
            let color = entry
                .get("color")
                .and_then(|v| v.as_str())
                .expect("edge_metrics.color required");
            let latency_ms = entry
                .get("latency_ms")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let loss_pct_x100 = entry
                .get("loss_pct_x100")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let jitter_ms = entry
                .get("jitter_ms")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            evaluator.set_edge_metrics(
                src,
                dst,
                color,
                LinkSlaMetrics::new(latency_ms, loss_pct_x100, jitter_ms),
            );
        }
    }
    evaluator
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn parse_header_constraint(p: &serde_json::Value) -> HeaderConstraint {
    let is_any = p
        .get("family")
        .and_then(|v| v.as_str())
        .is_some_and(|f| f.eq_ignore_ascii_case("any") || f.eq_ignore_ascii_case("dual"));
    let is_v6 = !is_any
        && (p
            .get("family")
            .and_then(|v| v.as_str())
            .is_some_and(|f| f.eq_ignore_ascii_case("ipv6") || f.eq_ignore_ascii_case("v6"))
            || p.get("dst_ipv6").is_some()
            || p.get("src_ipv6").is_some()
            || p.get("dst_ip")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.contains(':'))
            || p.get("src_ip")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.contains(':')));

    let mut headers = if is_any {
        HeaderConstraint::any()
    } else if is_v6 {
        let mut h = HeaderConstraint::ipv6();
        if let Some(dst) = p
            .get("dst_ipv6")
            .or_else(|| p.get("dst_ip"))
            .and_then(|v| v.as_str())
        {
            let pfx: Ipv6Prefix = dst.parse().expect("valid reachability dst_ipv6 CIDR");
            h = h.with_dst_ipv6(HsIpv6Prefix::new(pfx.addr(), pfx.prefix_len()).expect("pfx"));
        }
        if let Some(src) = p
            .get("src_ipv6")
            .or_else(|| p.get("src_ip"))
            .and_then(|v| v.as_str())
        {
            let pfx: Ipv6Prefix = src.parse().expect("valid reachability src_ipv6 CIDR");
            h = h.with_src_ipv6(HsIpv6Prefix::new(pfx.addr(), pfx.prefix_len()).expect("pfx"));
        }
        h
    } else {
        let mut h = HeaderConstraint::ipv4();
        if let Some(dst) = p.get("dst_ip").and_then(|v| v.as_str()) {
            let pfx: Ipv4Prefix = dst.parse().expect("valid reachability dst_ip CIDR");
            h = h.with_dst_ipv4(HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len()).expect("pfx"));
        }
        if let Some(src) = p.get("src_ip").and_then(|v| v.as_str()) {
            let pfx: Ipv4Prefix = src.parse().expect("valid reachability src_ip CIDR");
            h = h.with_src_ipv4(HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len()).expect("pfx"));
        }
        h
    };
    if let Some(port) = p
        .get("src_port")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
    {
        headers = headers.with_src_port(HsPortRange::single(port));
    }
    if let Some(port) = p
        .get("dst_port")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
    {
        headers = headers.with_dst_port(HsPortRange::single(port));
    }
    if let Some(proto) = p.get("ip_protocol").and_then(|v| v.as_str()) {
        headers = headers.with_ip_protocol(parse_proto_num(proto));
    }
    if let Some(icmp_type) = p
        .get("icmp_type")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u8::try_from(n).ok())
    {
        headers = headers.with_icmp_type(icmp_type);
    }
    if let Some(icmp_code) = p
        .get("icmp_code")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| u8::try_from(n).ok())
    {
        headers = headers.with_icmp_code(icmp_code);
    }
    if let Some(flags_obj) = p.get("tcp_flags").and_then(serde_json::Value::as_object) {
        let mut mask = 0u8;
        let mut val = 0u8;
        for (k, bit) in [
            ("fin", TcpFlags::FIN),
            ("syn", TcpFlags::SYN),
            ("rst", TcpFlags::RST),
            ("psh", TcpFlags::PSH),
            ("ack", TcpFlags::ACK),
            ("urg", TcpFlags::URG),
        ] {
            if let Some(set) = flags_obj.get(k).and_then(serde_json::Value::as_bool) {
                mask |= bit;
                if set {
                    val |= bit;
                }
            }
        }
        headers = headers.with_tcp_flags(TcpFlagsMatch::new(mask, val));
    }
    headers
}
