use super::*;

macro_rules! default_str_fn {
    ($($name:ident => $val:literal),+ $(,)?) => {
        $(pub(crate) fn $name() -> String { $val.to_string() })+
    };
}

default_str_fn!(
    default_cli_output_format => "text",
    default_icmp_proto => "icmp",
    default_eth0 => "eth0",
    default_any_proto => "any",
    default_match_mode => "subset",
);

pub(crate) const fn default_gen_base_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 100, 0, 0))
}

pub(crate) const fn default_gen_prefix_len() -> u8 {
    24
}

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
    pub(crate) audit_suite: Option<NetworkAuditSuite>,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) builtin_hygiene_checks: Option<bool>,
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

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioDevice {
    pub(crate) name: String,
    pub(crate) platform: String,
    #[serde(default)]
    pub(crate) config: Option<String>,
    #[serde(default)]
    pub(crate) config_file: Option<String>,
    #[serde(default)]
    pub(crate) neutral: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) vendor_ext: Option<serde_json::Value>,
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
    #[serde(default)]
    pub(crate) active_multicast_sources: Vec<ScenarioActiveMulticastSource>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioActiveMulticastSource {
    #[serde(default)]
    pub(crate) vrf: Option<String>,
    pub(crate) source: IpAddr,
    pub(crate) group: IpAddr,
    #[serde(default)]
    pub(crate) ingress_iface: Option<String>,
    #[serde(default)]
    pub(crate) rate_kbps: Option<u64>,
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ScenarioLayer1Edge {
    pub(crate) node1: String,
    pub(crate) iface1: String,
    pub(crate) node2: String,
    pub(crate) iface2: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_field_names)]
pub(crate) struct ScenarioCloud {
    #[serde(alias = "aws")]
    pub(crate) aws_json: Option<serde_json::Value>,
    #[serde(alias = "azure")]
    pub(crate) azure_json: Option<serde_json::Value>,
    #[serde(alias = "gcp")]
    pub(crate) gcp_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_field_names)]
pub(crate) struct ScenarioFirewallManager {
    pub(crate) panorama_json: Option<serde_json::Value>,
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
    pub(crate) merge_neutrals: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub(crate) replace_neutrals: BTreeMap<String, serde_json::Value>,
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

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioIsdbEndpoint {
    pub(crate) prefix: String,
    #[serde(default = "default_any_proto")]
    pub(crate) protocol: String,
    #[serde(default)]
    pub(crate) dst_port: Option<(u16, u16)>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct ScenarioCheck {
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) category: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) severity: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) tags: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub(crate) description: Option<String>,
    pub(crate) question: String,
    #[serde(default)]
    pub(crate) params: serde_json::Value,
    pub(crate) expect: CheckExpectation,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct CheckExpectation {
    #[serde(default = "default_match_mode")]
    pub(crate) mode: String,
    pub(crate) row_count: Option<usize>,
    #[serde(alias = "row_count_min")]
    pub(crate) min_rows: Option<usize>,
    #[serde(alias = "row_count_max")]
    pub(crate) max_rows: Option<usize>,
    pub(crate) empty: Option<bool>,
    #[serde(alias = "contains_rows", alias = "rows_contain")]
    pub(crate) rows: Option<Vec<BTreeMap<String, serde_json::Value>>>,
    pub(crate) absent_rows: Vec<BTreeMap<String, serde_json::Value>>,
    pub(crate) disposition: Option<String>,
    pub(crate) dispositions: Vec<String>,
    pub(crate) forbidden_dispositions: Vec<String>,
    pub(crate) min_traces: Option<usize>,
    pub(crate) max_traces: Option<usize>,
    pub(crate) verdict: Option<String>,
    pub(crate) contains_lineages: Vec<Vec<String>>,
    pub(crate) excludes_prefixes: Vec<String>,
    #[serde(alias = "all_passed")]
    pub(crate) passed: Option<bool>,
    pub(crate) passed_count: Option<usize>,
    pub(crate) failed_count: Option<usize>,
    pub(crate) min_fleet_coverage_pct: Option<f64>,
    pub(crate) max_residual_lines: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DevicePlatform {
    Core(Platform),
    CiscoAsa,
    PaloAlto,
    PaloAltoIon,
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
    Neutral,
}

macro_rules! enum_parser {
    ($fn_name:ident -> $ret:ty, $label:literal { $($pat:pat => $val:expr),+ $(,)? }) => {
        pub(crate) fn $fn_name(raw: &str) -> $ret {
            match raw.trim().to_ascii_lowercase().as_str() {
                $($pat => $val,)+
                other => panic!("unsupported {} '{other}'", $label),
            }
        }
    };
}

pub(crate) fn parse_platform(raw: &str) -> DevicePlatform {
    use DevicePlatform as DP;
    match raw.trim().to_ascii_uppercase().as_str() {
        "ARISTA_EOS" | "ARISTA" => DP::Core(Platform::AristaEos),
        "ARUBA_AOSCX" => DP::Core(Platform::ArubaAoscx),
        "CISCO_IOS" | "CISCO" | "IOS" => DP::Core(Platform::CiscoIos),
        "CISCO_NXOS" | "NXOS" => DP::Core(Platform::CiscoNxos),
        "CISCO_XR" | "IOS_XR" => DP::Core(Platform::CiscoXr),
        "FORTINET_FORTIOS" | "FORTIOS" => DP::Core(Platform::FortinetFortios),
        "GENERIC" => DP::Core(Platform::Generic),
        "HP_COMWARE5" => DP::Core(Platform::HpComware5),
        "HP_PROCURVE" => DP::Core(Platform::HpProcurve),
        "HUAWEI_VRP" => DP::Core(Platform::HuaweiVrp),
        "JUNIPER_JUNOS" | "JUNOS" => DP::Core(Platform::JuniperJunos),
        "NOKIA_SRL" => DP::Core(Platform::NokiaSrl),
        "RUCKUS_FASTIRON" => DP::Core(Platform::RuckusFastiron),
        "VYOS" => DP::Core(Platform::Vyos),
        "CISCO_ASA" | "ASA" => DP::CiscoAsa,
        "PALO_ALTO" | "PANOS" | "PAN_OS" => DP::PaloAlto,
        "PALOALTO_ION" | "PALO_ALTO_ION" | "PRISMA_SDWAN" => DP::PaloAltoIon,
        "CHECKPOINT" => DP::CheckPoint,
        "FRR" | "CUMULUS" | "SONIC" | "FRR_CUMULUS_SONIC" => DP::FrrCumulusSonic,
        "LINUX" => DP::Linux,
        "F5_BIGIP" => DP::F5Bigip,
        "F5_TMSH" => DP::F5Tmsh,
        "A10_ACOS" | "A10" => DP::A10Acos,
        "HAPROXY" => DP::HaProxy,
        "NOKIA_SROS" | "SROS" => DP::NokiaSros,
        "FASTPATH" => DP::Fastpath,
        "MRV" => DP::Mrv,
        "OPENCONFIG" | "OC" => DP::OpenConfig,
        "NEUTRAL" | "NEUTRAL_JSON" | "VENDOR_NEUTRAL" => DP::Neutral,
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
        "rsvp" => 46,
        "gre" => 47,
        "esp" => 50,
        "ah" => 51,
        "icmpv6" => 58,
        "eigrp" => 88,
        "ospf" => 89,
        "pim" => 103,
        "vrrp" => 112,
        other => other
            .parse::<u8>()
            .unwrap_or_else(|_| panic!("invalid flow protocol '{raw}'")),
    }
}

enum_parser!(parse_disposition -> FlowDisposition, "FlowDisposition" {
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
});

enum_parser!(parse_route_protocol -> RouteProtocol, "RouteProtocol" {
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
});

enum_parser!(parse_verdict -> EpistemicVerdict, "EpistemicVerdict" {
    "proven" => EpistemicVerdict::Proven,
    "conditional" => EpistemicVerdict::Conditional,
    "unverifiable" => EpistemicVerdict::Unverifiable,
});

enum_parser!(parse_adjacency_protocol -> AdjacencyProtocol, "AdjacencyProtocol" {
    "bgp" => AdjacencyProtocol::Bgp,
    "ospf" => AdjacencyProtocol::Ospf,
    "isis" => AdjacencyProtocol::Isis,
    "l3" => AdjacencyProtocol::L3,
});

enum_parser!(parse_isis_level -> IsisLevel, "IsisLevel" {
    "level1" | "l1" | "level_1" => IsisLevel::Level1,
    "level2" | "l2" | "level_2" => IsisLevel::Level2,
    "level1_2" | "l1_l2" | "l12" | "level_1_2" => IsisLevel::Level1_2,
});

enum_parser!(parse_stp_port_role -> StpPortRole, "StpPortRole" {
    "root" => StpPortRole::Root,
    "designated" => StpPortRole::Designated,
    "blocked" => StpPortRole::Blocked,
});

pub(crate) fn parse_acl_action(raw: &str) -> AclAction {
    if raw.trim().eq_ignore_ascii_case("deny") {
        AclAction::Deny
    } else {
        AclAction::Permit
    }
}

pub(crate) fn parse_route_policy_action(raw: &str) -> RoutePolicyAction {
    if raw.trim().eq_ignore_ascii_case("deny") {
        RoutePolicyAction::Deny
    } else {
        RoutePolicyAction::Permit
    }
}

pub(crate) fn parse_route_policy_direction(raw: &str) -> RoutePolicyDirection {
    if raw.trim().eq_ignore_ascii_case("out") {
        RoutePolicyDirection::Out
    } else {
        RoutePolicyDirection::In
    }
}

pub(crate) fn parse_structure_kind(raw: &str) -> Option<StructureKind> {
    Some(match raw.to_ascii_lowercase().as_str() {
        "ipv4_acl" | "acl" => StructureKind::Ipv4Acl,
        "ipv6_acl" => StructureKind::Ipv6Acl,
        "prefix_list" => StructureKind::PrefixList,
        "route_policy" | "route_map" => StructureKind::RoutePolicy,
        "vrf" => StructureKind::Vrf,
        "vlan" => StructureKind::Vlan,
        "interface" => StructureKind::Interface,
        "network_object_group" => StructureKind::NetworkObjectGroup,
        "service_object_group" => StructureKind::ServiceObjectGroup,
        "community_list" => StructureKind::CommunityList,
        "as_path_access_list" => StructureKind::AsPathAccessList,
        "nat_pool" => StructureKind::NatPool,
        "pbr_policy" => StructureKind::PbrPolicy,
        "security_zone" => StructureKind::SecurityZone,
        "firewall_policy" => StructureKind::FirewallPolicy,
        "lb_pool" => StructureKind::LbPool,
        "virtual_server" => StructureKind::VirtualServer,
        "nac_user_role" => StructureKind::NacUserRole,
        "route_condition" => StructureKind::RouteCondition,
        _ => return None,
    })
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
pub(crate) fn exercise_answer_table_helpers(
    scenario_name: &str,
    question: &str,
    table: &AnswerTable,
) {
    if table.is_empty() {
        return;
    }
    macro_rules! ok {
        ($e:expr, $ctx:literal) => {
            ($e).unwrap_or_else(|err| {
                panic!(
                    "scenario '{scenario_name}' [{question}]: {} failed: {err}",
                    $ctx
                )
            })
        };
    }
    assert_ne!(table.question(), "");
    assert_ne!(table.columns(), []);
    assert!(table.row_at(table.len()).is_none());

    let is_large = table.len() > 256;
    let is_segmented = table.len() >= 4_096;
    if is_large {
        static LARGE_EXERCISED: OnceLock<Mutex<BTreeSet<(String, bool)>>> = OnceLock::new();
        let first_large =
            lock_unpoison(LARGE_EXERCISED.get_or_init(|| Mutex::new(BTreeSet::new())))
                .insert((table.question().to_string(), is_segmented));
        if let Some(first_row) = table.row_at(0) {
            assert!(!first_row.is_empty());
            if let Some(second_row) = table.row_at(1) {
                let _ = first_row.cmp(&second_row);
            }
        }
        if !first_large {
            return;
        }
        assert_ne!(
            ok!(serde_json::to_string(table), "AnswerTable serialize"),
            ""
        );
    } else {
        let json = ok!(table.to_json(), "AnswerTable::to_json");
        assert_ne!(json, "");
        let parsed: AnswerTable = ok!(serde_json::from_str(&json), "AnswerTable serde round-trip");
        assert_eq!(parsed.question(), table.question());
        assert_eq!(parsed.columns(), table.columns());
        assert_eq!(parsed.len(), table.len());
        let _ = &parsed == table;
        assert!(ok!(table.to_json_value(), "AnswerTable::to_json_value").is_object());
        if let Some(first_row) = table.row_at(0) {
            assert!(!first_row.is_empty());
            let mut hasher = DefaultHasher::new();
            first_row.hash(&mut hasher);
            let _ = hasher.finish();
            if let Some(second_row) = table.row_at(1) {
                let _ = (first_row.cmp(&second_row), first_row == second_row);
            }
            for col in table.columns() {
                if let Some(val) = first_row.get(&col.name) {
                    touch!(val; to_string, is_null, as_bool, as_u64, as_i64, as_str, as_list, as_map);
                }
            }
        }
    }

    let iter = table.iter();
    assert_eq!(iter.size_hint(), (table.len(), Some(table.len())));
    assert_eq!(iter.len(), table.len());
    assert_eq!(table.iter().count(), table.len());
    assert_eq!(table.rows().len(), table.len());

    let mut cloned = table.clone();
    assert_eq!(&cloned, table);
    if !is_segmented {
        cloned.sort_rows();
    }
    let keep = cloned.len().min(2);
    cloned.truncate_rows(keep);
    assert_eq!(cloned.len(), keep);
    if is_large {
        cloned.sort_rows();
    }
    if let Some(mut mutated) = cloned.row_at(0) {
        if !is_large && let Some(first_col) = table.columns().first() {
            mutated.insert(first_col.name.clone(), AnswerValue::Null);
        }
        mutated.insert("__scenario_probe", AnswerValue::from(true));
        cloned.push_row(mutated);
        if !is_large {
            cloned.sort_rows();
        }
    }
    cloned.truncate_rows(0);
    assert!(cloned.is_empty());
}

fn row_disposition_str(row: &AnswerRow) -> Option<&str> {
    row.get("disposition")
        .or_else(|| row.get("forward_disposition"))
        .or_else(|| row.get("Forward_Disposition"))
        .and_then(AnswerValue::as_str)
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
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
        if lock_unpoison(EXERCISED.get_or_init(|| Mutex::new(BTreeSet::new()))).insert(key) {
            exercise_answer_table_helpers(scenario_name, question, table);
        }
    }
    let row_len = table.len();
    if expect.mode.eq_ignore_ascii_case("non_empty") {
        assert!(
            row_len >= 1,
            "scenario '{scenario_name}' [{question}]: mode='non_empty' expected >= 1 row, got 0"
        );
    } else if expect.mode.eq_ignore_ascii_case("empty") {
        assert_eq!(
            row_len, 0,
            "scenario '{scenario_name}' [{question}]: mode='empty' expected 0 rows, got {row_len}"
        );
    }
    if let Some(exp_empty) = expect.empty {
        assert_eq!(
            table.is_empty(),
            exp_empty,
            "scenario '{scenario_name}' [{question}]: expected empty={exp_empty}, got {row_len} rows"
        );
    }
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
    if let Some(exp_disp) = &expect.disposition {
        let wanted = hier_config_questions_core::disposition_name(parse_disposition(exp_disp));
        let observed: Vec<&str> = table
            .rows()
            .iter()
            .filter_map(row_disposition_str)
            .collect();
        assert!(
            observed.contains(&wanted),
            "scenario '{scenario_name}' [{question}]: expected disposition '{wanted}', observed {observed:?}, rows={:?}",
            table.rows()
        );
    }
    if !expect.dispositions.is_empty() {
        let allowed: Vec<&str> = expect
            .dispositions
            .iter()
            .map(|s| hier_config_questions_core::disposition_name(parse_disposition(s)))
            .collect();
        let observed: Vec<&str> = table
            .rows()
            .iter()
            .filter_map(row_disposition_str)
            .collect();
        assert!(
            !observed.is_empty() && observed.iter().all(|d| allowed.contains(d)),
            "scenario '{scenario_name}' [{question}]: expected all dispositions in {allowed:?}, observed {observed:?}"
        );
    }
    if !expect.forbidden_dispositions.is_empty() {
        let forbidden: Vec<&str> = expect
            .forbidden_dispositions
            .iter()
            .map(|s| hier_config_questions_core::disposition_name(parse_disposition(s)))
            .collect();
        let offending: Vec<&str> = table
            .rows()
            .iter()
            .filter_map(row_disposition_str)
            .filter(|d| forbidden.contains(d))
            .collect();
        assert!(
            offending.is_empty(),
            "scenario '{scenario_name}' [{question}]: observed forbidden dispositions {offending:?} (forbidden={forbidden:?})"
        );
    }
    if expect.rows.is_some() || !expect.absent_rows.is_empty() {
        let actual_rows = table_to_maps(table);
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
        for abs_row in &expect.absent_rows {
            let found = actual_rows.iter().any(|act_row| {
                abs_row
                    .iter()
                    .all(|(k, v)| act_row.get(k).is_some_and(|av| av == v))
            });
            assert!(
                !found,
                "scenario '{scenario_name}' [{question}]: forbidden absent_row {abs_row:?} was present in actual rows {actual_rows:?}"
            );
        }
    }
}

pub(crate) fn param_str<'a>(params: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    params.get(key).and_then(serde_json::Value::as_str)
}

pub(crate) fn param_str_or<'a>(
    params: &'a serde_json::Value,
    primary: &str,
    fallback: &str,
) -> Option<&'a str> {
    params
        .get(primary)
        .or_else(|| params.get(fallback))
        .and_then(serde_json::Value::as_str)
}

pub(crate) fn param_bool(params: &serde_json::Value, key: &str) -> Option<bool> {
    params.get(key).and_then(serde_json::Value::as_bool)
}

pub(crate) fn param_u64(params: &serde_json::Value, key: &str) -> Option<u64> {
    params.get(key).and_then(serde_json::Value::as_u64)
}

pub(crate) fn param_int<T: TryFrom<u64>>(params: &serde_json::Value, key: &str) -> Option<T> {
    param_u64(params, key).and_then(|n| T::try_from(n).ok())
}

pub(crate) fn param_usize(params: &serde_json::Value, key: &str) -> Option<usize> {
    param_int(params, key)
}

pub(crate) fn param_u32(params: &serde_json::Value, key: &str) -> Option<u32> {
    param_int(params, key)
}

pub(crate) fn param_str_list(params: &serde_json::Value, key: &str) -> Vec<String> {
    params
        .get(key)
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
}

pub(crate) fn param_int_list<T: TryFrom<u64>>(params: &serde_json::Value, key: &str) -> Vec<T> {
    params
        .get(key)
        .and_then(serde_json::Value::as_array)
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().and_then(|n| T::try_from(n).ok()))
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
    let prefix: IpPrefix = param_str(p, "prefix")
        .unwrap_or("10.0.0.0/24")
        .parse()
        .expect("valid route policy prefix");
    let mut ctx = RoutePolicyContext::new(prefix);
    if let Some(lp) = param_u32(p, "local_preference") {
        ctx.local_preference = lp;
    }
    if let Some(med) = param_u32(p, "metric").or_else(|| param_u32(p, "med")) {
        ctx.metric = med;
    }
    let as_path: Vec<u32> = param_int_list(p, "as_path");
    if !as_path.is_empty() {
        ctx.as_path = as_path;
    }
    let communities: BTreeSet<String> = param_str_list(p, "communities").into_iter().collect();
    if !communities.is_empty() {
        ctx.communities = communities;
    }
    if let Some(nh) = param_str(p, "next_hop") {
        ctx.next_hop = Some(nh.parse().expect("valid route policy next_hop"));
    }
    ctx.tag = param_u32(p, "tag");
    ctx
}

pub(crate) fn parse_sla_evaluator(p: &serde_json::Value) -> SlaEvaluator {
    let mut evaluator = SlaEvaluator::new();
    if let Some(entries) = p.get("edge_metrics").and_then(serde_json::Value::as_array) {
        for entry in entries {
            let src = param_str(entry, "src_node").expect("edge_metrics.src_node required");
            let dst = param_str(entry, "dst_node").expect("edge_metrics.dst_node required");
            let color = param_str(entry, "color").expect("edge_metrics.color required");
            evaluator.set_edge_metrics(
                src,
                dst,
                color,
                LinkSlaMetrics::new(
                    param_u32(entry, "latency_ms").unwrap_or(0),
                    param_u32(entry, "loss_pct_x100").unwrap_or(0),
                    param_u32(entry, "jitter_ms").unwrap_or(0),
                ),
            );
        }
    }
    evaluator
}

fn collect_str_or_list<'a>(p: &'a serde_json::Value, keys: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    for &key in keys {
        match p.get(key) {
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => out.push(s.trim()),
            Some(serde_json::Value::Array(arr)) => {
                out.extend(
                    arr.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty()),
                );
            }
            _ => {}
        }
    }
    out
}

fn parse_hs_v4(raw: &str) -> HsIpv4Prefix {
    if let Ok(ip) = raw.parse::<Ipv4Addr>() {
        return HsIpv4Prefix::new(ip, 32).expect("v4 /32");
    }
    let pfx: Ipv4Prefix = raw
        .parse()
        .unwrap_or_else(|e| panic!("valid reachability ipv4 CIDR '{raw}': {e}"));
    HsIpv4Prefix::new(pfx.addr(), pfx.prefix_len()).expect("v4 pfx")
}

fn parse_hs_v6(raw: &str) -> HsIpv6Prefix {
    if let Ok(ip) = raw.parse::<Ipv6Addr>() {
        return HsIpv6Prefix::new(ip, 128).expect("v6 /128");
    }
    let pfx: Ipv6Prefix = raw
        .parse()
        .unwrap_or_else(|e| panic!("valid reachability ipv6 CIDR '{raw}': {e}"));
    HsIpv6Prefix::new(pfx.addr(), pfx.prefix_len()).expect("v6 pfx")
}

fn collect_port_ranges(p: &serde_json::Value, keys: &[&str]) -> Vec<HsPortRange> {
    let mut out = Vec::new();
    let parse_one = |v: &serde_json::Value, dst: &mut Vec<HsPortRange>| match v {
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64().and_then(|x| u16::try_from(x).ok()) {
                dst.push(HsPortRange::single(u));
            }
        }
        serde_json::Value::String(s) => {
            let t = s.trim();
            if let Some((a, b)) = t.split_once('-') {
                let lo: u16 = a.trim().parse().expect("valid port range start");
                let hi: u16 = b.trim().parse().expect("valid port range end");
                dst.push(HsPortRange::new(lo, hi).expect("valid port range"));
            } else if let Ok(port) = t.parse::<u16>() {
                dst.push(HsPortRange::single(port));
            }
        }
        serde_json::Value::Array(pair) if pair.len() == 2 => {
            if let (Some(lo), Some(hi)) = (
                pair[0].as_u64().and_then(|x| u16::try_from(x).ok()),
                pair[1].as_u64().and_then(|x| u16::try_from(x).ok()),
            ) {
                dst.push(HsPortRange::new(lo, hi).expect("valid port pair"));
            }
        }
        serde_json::Value::Object(m) => {
            if let (Some(lo), Some(hi)) = (
                m.get("start")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|x| u16::try_from(x).ok()),
                m.get("end")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|x| u16::try_from(x).ok()),
            ) {
                dst.push(HsPortRange::new(lo, hi).expect("valid port range obj"));
            }
        }
        _ => {}
    };
    for &k in keys {
        match p.get(k) {
            Some(serde_json::Value::Array(arr)) => {
                let is_num_pair = arr.len() == 2
                    && arr.iter().all(serde_json::Value::is_u64)
                    && k.ends_with("_port");
                if is_num_pair {
                    parse_one(&serde_json::Value::Array(arr.clone()), &mut out);
                } else {
                    for item in arr {
                        parse_one(item, &mut out);
                    }
                }
            }
            Some(v) => parse_one(v, &mut out),
            None => {}
        }
    }
    out
}

fn collect_proto_nums(p: &serde_json::Value) -> Vec<u8> {
    let mut out = Vec::new();
    let push_val = |v: &serde_json::Value, dst: &mut Vec<u8>| match v {
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64().and_then(|x| u8::try_from(x).ok()) {
                dst.push(u);
            }
        }
        serde_json::Value::String(s) => {
            let t = s.trim();
            if !t.is_empty() && !t.eq_ignore_ascii_case("any") && !t.eq_ignore_ascii_case("ip") {
                dst.push(parse_proto_num(t));
            }
        }
        _ => {}
    };
    for k in ["ip_protocol", "protocol", "ip_protocols", "protocols"] {
        match p.get(k) {
            Some(serde_json::Value::Array(arr)) => {
                for item in arr {
                    push_val(item, &mut out);
                }
            }
            Some(v) => push_val(v, &mut out),
            None => {}
        }
    }
    out
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) fn parse_header_constraint(p: &serde_json::Value) -> HeaderConstraint {
    let src_raw = collect_str_or_list(p, &["src_ipv6", "src_ip", "src_ips", "src_prefixes"]);
    let dst_raw = collect_str_or_list(p, &["dst_ipv6", "dst_ip", "dst_ips", "dst_prefixes"]);
    let any_v6 = src_raw
        .iter()
        .chain(dst_raw.iter())
        .any(|s| s.contains(':'));
    let any_v4 = src_raw
        .iter()
        .chain(dst_raw.iter())
        .any(|s| !s.contains(':'));

    let fam = param_str(p, "family");
    let is_any = fam
        .is_some_and(|f| f.eq_ignore_ascii_case("any") || f.eq_ignore_ascii_case("dual"))
        || (any_v4 && any_v6);
    let is_v6 = !is_any
        && (fam.is_some_and(|f| f.eq_ignore_ascii_case("ipv6") || f.eq_ignore_ascii_case("v6"))
            || any_v6);

    let mut headers = if is_any {
        let mut h = HeaderConstraint::any();
        for s in src_raw {
            if s.contains(':') {
                h = h.with_src_ipv6(parse_hs_v6(s));
            } else {
                h = h.with_src_ipv4(parse_hs_v4(s));
            }
        }
        for d in dst_raw {
            if d.contains(':') {
                h = h.with_dst_ipv6(parse_hs_v6(d));
            } else {
                h = h.with_dst_ipv4(parse_hs_v4(d));
            }
        }
        h
    } else if is_v6 {
        let mut h = HeaderConstraint::ipv6();
        for s in src_raw {
            h = h.with_src_ipv6(parse_hs_v6(s));
        }
        for d in dst_raw {
            h = h.with_dst_ipv6(parse_hs_v6(d));
        }
        h
    } else {
        let mut h = HeaderConstraint::ipv4();
        for s in src_raw {
            h = h.with_src_ipv4(parse_hs_v4(s));
        }
        for d in dst_raw {
            h = h.with_dst_ipv4(parse_hs_v4(d));
        }
        h
    };
    for sp in collect_port_ranges(p, &["src_port", "src_ports"]) {
        headers = headers.with_src_port(sp);
    }
    for dp in collect_port_ranges(p, &["dst_port", "dst_ports"]) {
        headers = headers.with_dst_port(dp);
    }
    for proto in collect_proto_nums(p) {
        headers = headers.with_ip_protocol(proto);
    }
    opt_set!(headers, param_int::<u8>(p, "icmp_type"), with_icmp_type);
    opt_set!(headers, param_int::<u8>(p, "icmp_code"), with_icmp_code);
    if let Some(flags_obj) = p.get("tcp_flags").and_then(serde_json::Value::as_object) {
        let (mut mask, mut val) = (0u8, 0u8);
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
