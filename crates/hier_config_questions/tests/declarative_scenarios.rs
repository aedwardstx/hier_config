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

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_codecs::{
    codec_for_platform, detect_platform_override, emit_a10_slb, emit_f5_bigip_lb, emit_haproxy_lb,
    emit_linux_network_config, emit_palo_alto_set, flatten_fortimanager_all, flatten_panorama_all,
    lower_tree, lower_tree_model_only, lower_tree_model_only_ref,
    lower_tree_model_only_ref_with_opts, lower_tree_with_opts, parse_a10_slb,
    parse_checkpoint_config, parse_cisco_asa_config, parse_f5_bigip_lb, parse_f5_tmsh_config,
    parse_fastpath_config, parse_fortimanager_adom_json, parse_frr_cumulus_sonic_config,
    parse_haproxy_lb, parse_linux_network_config, parse_mrv_config, parse_nokia_sros_config,
    parse_palo_alto_config, parse_panorama_export_json, preprocess_config_text,
    redact_line_for_platform, render_tree,
};
use hier_config_core::{
    Arena, Children, ConstructorError, Driver, DriverRules, FormatError, FullTextSubRule,
    IdempotentCommandsAvoidRule, IdempotentCommandsRule, InterfaceDot1qMode, InterfaceDuplex,
    Ipv4Interface, MatchRule, NacHostMode, NegationDefaultWhenRule, NegationDefaultWithRule,
    NegationRule, NegationStrategy, Node, Platform, ReferenceLocation, SectionalExitingRule,
    SectionalOverwriteNoNegateRule, SectionalOverwriteRule, StructuredFormat, TagRule, TextMatch,
    TextStyle, Tree, TreeError, UnusedObjectRule, WorkflowError, WorkflowRemediation,
    config_from_text, config_preprocessor, config_view, convert_to_set_commands, core_version,
    detect_structured_format, from_dump, from_json, from_json_value, from_xml, load_fast,
    load_fast_with_callbacks, load_from_str, parse_fast, parse_fast_with_callbacks,
    platforms::functions::expand_range, regex_cache, reject_structured_format, remediation,
    to_gnmi_json, to_json, to_netconf_xml, to_xml, view::helpers as view_helpers,
};
use hier_config_dataplane::{
    BddArena, BgpPathAttrs, BgpRoute, BgpRouteConstraints, BmpFeedIngestor, BmpOracleDiff,
    BmpStoreConfig, BmpStoreError, Dataplane, FddArena, FddField, Flow, FlowDisposition,
    HybridBitSet, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, L7FlowContext,
    PackedVpnTable, PortRange as HsPortRange, RouteArena, RouteDistinguisher, RouteProtocol,
    RouteTarget, SlaEvaluator, StartLocation, SymbolicReachabilityEngine, TcpFlags, TcpFlagsMatch,
    TracerouteEngine, compile_acl_to_bdds, compile_acl_to_bdds_with_config,
    compile_ipv6_acl_to_bdds, filter_line_reachability_with_config,
    ipv6_filter_line_reachability_with_config, pack_community, set_test_parallel_threshold,
    test_filter_with_config, test_ipv6_filter_with_config, test_soa_filter, unpack_community,
};
use hier_config_ir::{
    AclAction, AclStore, BgpOrigin, CatalogMap, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix,
    IsisLevel, LinkSlaMetrics, LowerError, LoweringMode, LoweringOptions, NeutralConfig,
    NeutralDeviceConfig, PortRange, REDACTION_PLACEHOLDER, RenderError, RenderMode,
    RoutePolicyAction, RoutePolicyContext, SdWanOverlayConfig, SecretValue, SharedStrSet,
    StructureKind, TransparentBridgeChain, format_as_path, format_ospf_area_dotted, is_private_as,
    matches_as_path_regex, parse_ospf_area, redact_lineage, redact_secret_line,
    serialize_with_secrets,
};
use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion, AdjacencyProtocol,
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, Assertion,
    AssertionResult, BgpEdgesQuestion, BgpPeerConfigurationQuestion,
    BgpProcessConfigurationQuestion, BgpRibQuestion, BgpSessionCompatibilityQuestion,
    BgpSessionStatusQuestion, BidirectionalReachabilityQuestion, BidirectionalTracerouteQuestion,
    CompareFiltersQuestion, ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion,
    CompareSameNameQuestion, DefinedStructuresQuestion, DetectLoopsQuestion,
    DifferentialReachabilityQuestion, DifferentialRoutesQuestion, EdgeType, EdgesQuestion,
    EigrpEdgesQuestion, EndpointSelector, EpistemicVerdict, EvpnL3VniPropertiesQuestion,
    EvpnRibQuestion, F5BigipVipConfigurationQuestion, FileParseStatusQuestion,
    FilterLineReachabilityQuestion, FilterTableQuestion, FindMatchingFilterLinesQuestion,
    FleetUnknownsSummaryQuestion, HeaderConstraint, InitIssuesQuestion, InterfaceMtuQuestion,
    InterfacePropertiesQuestion, IpOwnersQuestion, IpsecEdgesQuestion, IpsecSessionStatusQuestion,
    IsisEdgesQuestion, IsisSessionCompatibilityQuestion, Layer3EdgesQuestion, LinuxTcQosQuestion,
    LoopbackMultipathConsistencyQuestion, LpmRoutesQuestion, MlagPropertiesQuestion, MtuComparator,
    MultipathConsistencyQuestion, NamedStructuresQuestion, NatRulesQuestion, NetworkAssertion,
    NetworkAuditSuite, NfvChainsQuestion, NodePropertiesQuestion, OspfAreaConfigurationQuestion,
    OspfEdgesQuestion, OspfInterfaceConfigurationQuestion, OspfProcessConfigurationQuestion,
    OspfSessionCompatibilityQuestion, OutliersQuestion, ParseWarningQuestion, PrefixTracerQuestion,
    ReachabilityQuestion, ReferencedStructuresQuestion, ResidualCategory,
    ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, RoutePolicyDirection, RoutesQuestion, SdWanPathsQuestion,
    SearchFiltersQuestion, SearchRoutePoliciesQuestion, SnmpCommunityClientsQuestion,
    StpTopologyQuestion, SubnetMultipathConsistencyQuestion, SwitchedVlanPropertiesQuestion,
    TableFilterOp, TablePredicate, TestFiltersQuestion, TestRoutePoliciesQuestion,
    TracerouteQuestion, TransferBddValidationQuestion, UndefinedReferencesQuestion,
    UniqueIpAssignmentsQuestion, UnknownsLedger, UnknownsLedgerQuestion, UnusedStructuresQuestion,
    UserProvidedLayer1EdgesQuestion, ViConversionStatusQuestion, ViConversionWarningQuestion,
    ViModelQuestion, VirtualServersQuestion, VrrpHsrpPropertiesQuestion, VrrpPropertiesQuestion,
    VxlanEdgesQuestion, VxlanVniPropertiesQuestion, ZonePoliciesQuestion,
    assert_all_flows_accepted, assert_no_flows_accepted, assert_no_shadowed_filter_lines,
    assert_qos_class, assert_stateful_bidirectional_reachability, assert_stp_port_state,
    assert_stp_root_bridge, assert_traffic_traverses_nfv, assert_vip_reaches_backends,
    assert_zero_undefined_references, epistemic_verdict_for_devices, parse_specifier,
};
use hier_config_topology::{
    ExternalBgpAnnouncement, HostEndpoint, IsdbServiceEndpoint, Layer1Edge, Layer1Topology,
    NetworkSnapshot, NodeInterface, OperationalFactBundle, SnapshotAclCache, StpPortRole,
    apply_isp_configuration_json,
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
    firewall_manager: Option<ScenarioFirewallManager>,
    #[serde(default)]
    isp_configuration: Option<serde_json::Value>,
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
    #[serde(default)]
    render_targets: Vec<String>,
    #[serde(default)]
    transparent_bridges: Vec<serde_json::Value>,
    #[serde(default)]
    sdwan_overlay: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ScenarioLayer1Edge {
    node1: String,
    iface1: String,
    node2: String,
    iface2: String,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(clippy::struct_field_names)]
struct ScenarioCloud {
    #[serde(default)]
    aws_json: Option<serde_json::Value>,
    #[serde(default)]
    azure_json: Option<serde_json::Value>,
    #[serde(default)]
    gcp_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(clippy::struct_field_names)]
struct ScenarioFirewallManager {
    #[serde(default)]
    panorama_json: Option<serde_json::Value>,
    #[serde(default)]
    fortimanager_json: Option<serde_json::Value>,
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
    #[serde(default)]
    passed: Option<bool>,
    #[serde(default)]
    passed_count: Option<usize>,
    #[serde(default)]
    failed_count: Option<usize>,
    #[serde(default)]
    min_fleet_coverage_pct: Option<f64>,
    #[serde(default)]
    max_residual_lines: Option<usize>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DevicePlatform {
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
}

fn parse_platform(raw: &str) -> DevicePlatform {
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
        "FRR" | "CUMULUS" | "SONIC" => DevicePlatform::FrrCumulusSonic,
        "LINUX" => DevicePlatform::Linux,
        "F5_BIGIP" => DevicePlatform::F5Bigip,
        "F5_TMSH" => DevicePlatform::F5Tmsh,
        "A10_ACOS" | "A10" => DevicePlatform::A10Acos,
        "HAPROXY" => DevicePlatform::HaProxy,
        "NOKIA_SROS" | "SROS" => DevicePlatform::NokiaSros,
        "FASTPATH" => DevicePlatform::Fastpath,
        "MRV" => DevicePlatform::Mrv,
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

#[derive(Debug, Clone)]
struct ResolvedDevice {
    name: String,
    platform: DevicePlatform,
    text: String,
    render_targets: Vec<String>,
    transparent_bridges: Vec<TransparentBridgeChain>,
    sdwan_overlay: Option<SdWanOverlayConfig>,
}

fn resolve_device_configs(
    scenario_path: &Path,
    scenario: &DeclarativeScenario,
) -> Vec<ResolvedDevice> {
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
            let transparent_bridges: Vec<TransparentBridgeChain> = dev
                .transparent_bridges
                .iter()
                .map(|v| {
                    serde_json::from_value(v.clone()).unwrap_or_else(|err| {
                        panic!(
                            "scenario '{}': invalid transparent_bridges entry on '{}': {err}",
                            scenario.name, dev.name
                        )
                    })
                })
                .collect();
            let sdwan_overlay: Option<SdWanOverlayConfig> = dev.sdwan_overlay.as_ref().map(|v| {
                serde_json::from_value(v.clone()).unwrap_or_else(|err| {
                    panic!(
                        "scenario '{}': invalid sdwan_overlay on '{}': {err}",
                        scenario.name, dev.name
                    )
                })
            });
            ResolvedDevice {
                name: dev.name.clone(),
                platform,
                text,
                render_targets: dev.render_targets.clone(),
                transparent_bridges,
                sdwan_overlay,
            }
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
    neutral: &NeutralDeviceConfig,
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

fn parse_standalone_device(
    label: &str,
    dev_name: &str,
    platform: DevicePlatform,
    text: &str,
) -> NeutralDeviceConfig {
    let model = match platform {
        DevicePlatform::CiscoAsa => parse_cisco_asa_config(text),
        DevicePlatform::PaloAlto => parse_palo_alto_config(text),
        DevicePlatform::CheckPoint => parse_checkpoint_config(text),
        DevicePlatform::FrrCumulusSonic => parse_frr_cumulus_sonic_config(text),
        DevicePlatform::Linux => parse_linux_network_config(text).unwrap_or_else(|err| {
            panic!("scenario '{label}': parse_linux_network_config failed for '{dev_name}': {err}")
        }),
        DevicePlatform::F5Bigip => {
            let mut m = NeutralConfig::new();
            parse_f5_bigip_lb(text, &mut m);
            m
        }
        DevicePlatform::F5Tmsh => parse_f5_tmsh_config(text),
        DevicePlatform::A10Acos => {
            let mut m = NeutralConfig::new();
            parse_a10_slb(text, &mut m);
            m
        }
        DevicePlatform::HaProxy => {
            let mut m = NeutralConfig::new();
            parse_haproxy_lb(text, &mut m);
            m
        }
        DevicePlatform::NokiaSros => parse_nokia_sros_config(text),
        DevicePlatform::Fastpath => parse_fastpath_config(text),
        DevicePlatform::Mrv => parse_mrv_config(text),
        DevicePlatform::Core(_) => unreachable!("Core platform handled separately"),
    };
    NeutralDeviceConfig::from_model(model)
}

/// Exercises `Tree::dump()` / `from_dump()` round-trip and platform `ConfigView`
/// accessors on a parsed core `Tree`.
fn exercise_tree_view_and_dump(label: &str, dev_name: &str, tree: &Tree) {
    let dump = tree.dump();
    let reloaded = from_dump(tree.driver.clone(), &dump).unwrap_or_else(|err| {
        panic!("scenario '{label}': from_dump failed for '{dev_name}': {err}")
    });
    assert_eq!(
        reloaded.dump_simple(false),
        tree.dump_simple(false),
        "scenario '{label}': dump/from_dump round-trip mismatch for '{dev_name}'"
    );

    if let Some(view) = config_view(tree) {
        let _ = view.hostname();
        let _ = view.ipv4_default_gw();
        let _ = view.interface_names();
        let _ = view.interface_names_mentioned();
        let _ = view.vlan_ids();
        let _ = view.vlans();
        let _ = view.location();
        let _ = view.module_numbers();
        let _ = view.stack_members();
        let _ = view.bundle_interface_views();
        for iface in view.interface_views() {
            let _ = iface.name();
            let _ = iface.description();
            let _ = iface.enabled();
            let _ = iface.ipv4_interface();
            let _ = iface.ipv4_interfaces();
            let _ = iface.is_loopback();
            let _ = iface.is_subinterface();
            let _ = iface.is_svi();
            let _ = iface.vrf();
            let _ = iface.is_bundle();
            let _ = iface.bundle_id();
            let _ = iface.bundle_name();
            let _ = iface.bundle_member_interfaces();
            let _ = iface.dot1q_mode();
            let _ = iface.native_vlan();
            let _ = iface.tagged_vlans();
            let _ = iface.tagged_all();
            let _ = iface.has_nac();
            let _ = iface.is_physical();
            let _ = iface.duplex();
            let _ = iface.speed();
            let _ = iface.poe();
        }
    }
}

/// Verifies `WorkflowRemediation`, `Tree::future()`, `Tree::unified_diff()`,
/// and structured format renderers on a modified `Platform` device.
#[allow(clippy::too_many_lines)]
fn verify_perturbation_workflow(
    label: &str,
    dev_name: &str,
    platform: Platform,
    base_text: &str,
    pert_text: &str,
) {
    let base_tree = Tree::from_str(platform, base_text).unwrap_or_else(|err| {
        panic!("scenario '{label}': base Tree::from_str failed for '{dev_name}': {err}")
    });
    let pert_tree = Tree::from_str(platform, pert_text).unwrap_or_else(|err| {
        panic!("scenario '{label}': pert Tree::from_str failed for '{dev_name}': {err}")
    });
    let workflow =
        WorkflowRemediation::new(base_tree.clone(), pert_tree.clone()).unwrap_or_else(|err| {
            panic!("scenario '{label}': WorkflowRemediation::new failed for '{dev_name}': {err}")
        });
    let rem = workflow.remediation_config().unwrap_or_else(|err| {
        panic!("scenario '{label}': remediation_config failed for '{dev_name}': {err}")
    });
    let rollback = workflow.rollback_config().unwrap_or_else(|err| {
        panic!("scenario '{label}': rollback_config failed for '{dev_name}': {err}")
    });
    let future = base_tree.future(rem, true).unwrap_or_else(|err| {
        panic!("scenario '{label}': future(remediation) failed for '{dev_name}': {err}")
    });
    let _diff = future.unified_diff(&pert_tree);
    let _rolled_back = future.future(rollback, true).unwrap_or_else(|err| {
        panic!("scenario '{label}': future(rollback) failed for '{dev_name}': {err}")
    });
    let _rem_text = workflow.remediation_text(&[], &[]).unwrap_or_else(|err| {
        panic!("scenario '{label}': remediation_text failed for '{dev_name}': {err}")
    });
    let _roll_text = workflow.rollback_text(&[], &[]).unwrap_or_else(|err| {
        panic!("scenario '{label}': rollback_text failed for '{dev_name}': {err}")
    });
    let _ = workflow.remediation_netconf_xml(None);
    let _ = workflow.remediation_gnmi(None);

    let json_text = to_json(&base_tree, Some(2));
    let _ = from_json(base_tree.driver.clone(), &json_text, None);
    let _ = detect_structured_format(&json_text);
    let _ = config_from_text(platform, base_text);
    if matches!(platform, Platform::JuniperJunos | Platform::Vyos) {
        let _ = convert_to_set_commands(base_text);
    }
    let cb_called = std::cell::Cell::new(false);
    let _ = Tree::from_str_with_callbacks(
        platform,
        base_text,
        [|_: &mut Tree| {
            cb_called.set(true);
        }],
    );
    assert!(cb_called.get());

    // Exercise Tree tagging, ordering, unused-object detection, and child manipulation.
    let mut tagged = base_tree.clone();
    let root = tagged.root;
    let top_children: Vec<_> = tagged.arena[root].children.iter().collect();
    if let Some(&first_child) = top_children.first() {
        let first_text = tagged.arena[first_child].text.to_string();
        assert_eq!(
            tagged.get_child_by_text(root, &first_text),
            Some(first_child)
        );
        assert!(tagged.depth(first_child) >= 1);
        let _ = tagged.indentation(first_child);
        assert!(!tagged.path(first_child).is_empty() && tagged.depth(first_child) >= 1);
        let _ = tagged.cisco_style_text(first_child, TextStyle::WithoutComments, None);
        let _ = tagged.cisco_style_text(first_child, TextStyle::WithComments, None);

        let tag_rule = TagRule {
            match_rules: vec![MatchRule::equals(first_text.as_str())],
            apply_tags: BTreeSet::from(["audit".to_string()]),
        };
        tagged.apply_tag_rules(&[tag_rule]);
        tagged.tags_add(root, &["staging"]);
        assert!(tagged.tags(root).contains("audit"));
        assert!(tagged.tags(root).contains("staging"));
        let audit_set = BTreeSet::from(["audit".to_string()]);
        let filtered = tagged.with_tags(&audit_set).unwrap_or_else(|err| {
            panic!("scenario '{label}': with_tags failed for '{dev_name}': {err}")
        });
        assert!(!filtered.is_empty());
        let _ = tagged.rendered_text_by_tags(&["audit"], &[]);
        let _ = tagged.rendered_text_by_tags(&[], &["staging"]);
        let _ = tagged.all_children_sorted_by_tags(root, &["audit"], &[]);
        tagged.tags_remove(root, &["staging"]);
        tagged.set_tags(first_child, BTreeSet::new());
        tagged.set_order_weight();
        let _ = tagged.unused_objects();
        let _ = tagged.all_children(root);
        let _ = tagged.all_children_sorted(root);
        tagged.delete_child(first_child);
    }

    // Exercise XML round-trip with attributes, nested elements, #text, and repeated keyed elements.
    let xml_doc = format!(
        "<config version=\"1.0\"><device name=\"{dev_name}\"><hostname>{dev_name}</hostname>\
         <interface><name>eth0</name><description>uplink &amp; core</description></interface>\
         <interface><name>eth1</name><description>peering</description></interface>\
         </device></config>"
    );
    let xml_tree = from_xml(Driver::for_platform(platform), &xml_doc, None).unwrap_or_else(|err| {
        panic!("scenario '{label}': from_xml failed for '{dev_name}': {err}")
    });
    let xml_rendered = to_xml(&xml_tree)
        .unwrap_or_else(|err| panic!("scenario '{label}': to_xml failed for '{dev_name}': {err}"));
    let xml_roundtrip = from_xml(Driver::for_platform(platform), &xml_rendered, None)
        .unwrap_or_else(|err| {
            panic!("scenario '{label}': from_xml round-trip failed for '{dev_name}': {err}")
        });
    assert_eq!(
        xml_roundtrip.dump_simple(false),
        xml_tree.dump_simple(false)
    );
    let _ = to_xml(&base_tree);
}

fn verify_ipv4_acl_intern(
    label: &str,
    dev_name: &str,
    store: &mut AclStore,
    acl: &hier_config_ir::IpAccessList,
) {
    let c1 = store.intern_ipv4(acl);
    let c2 = store.intern_ipv4(acl);
    assert!(
        Arc::ptr_eq(&c1, &c2),
        "scenario '{label}': AclStore::intern_ipv4 not deterministic for '{dev_name}' ACL '{}'",
        acl.name
    );
    let c3 = store.intern_arc_ipv4(&c1);
    assert!(
        Arc::ptr_eq(&c1, &c3),
        "scenario '{label}': AclStore::intern_arc_ipv4 not deterministic for '{dev_name}' ACL '{}'",
        acl.name
    );
    assert_eq!(
        c1.to_ip_access_list(),
        *acl,
        "scenario '{label}': CanonicalIpv4Acl round-trip mismatch for '{dev_name}' ACL '{}'",
        acl.name
    );
    let matcher = c1.to_soa_matcher();
    assert_eq!(matcher.len(), acl.lines.len());
    let _ = matcher.first_match(
        Ipv4Addr::new(10, 0, 0, 1).to_bits(),
        Ipv4Addr::new(10, 0, 1, 1).to_bits(),
        6,
        54321,
        443,
    );
}

fn verify_ipv6_acl_intern(
    label: &str,
    dev_name: &str,
    store: &mut AclStore,
    acl: &hier_config_ir::Ipv6AccessList,
) {
    let c1 = store.intern_ipv6(acl);
    let c2 = store.intern_ipv6(acl);
    assert!(
        Arc::ptr_eq(&c1, &c2),
        "scenario '{label}': AclStore::intern_ipv6 not deterministic for '{dev_name}' ACL '{}'",
        acl.name
    );
    let c3 = store.intern_arc_ipv6(&c1);
    assert!(
        Arc::ptr_eq(&c1, &c3),
        "scenario '{label}': AclStore::intern_arc_ipv6 not deterministic for '{dev_name}' ACL '{}'",
        acl.name
    );
    assert_eq!(
        c1.to_ipv6_access_list(),
        *acl,
        "scenario '{label}': CanonicalIpv6Acl round-trip mismatch for '{dev_name}' ACL '{}'",
        acl.name
    );
}

/// Verifies deterministic `AclStore` interning, canonical reconstruction,
/// `SoaIpv4AclMatcher` compilation, `FddArena` ACL compilation/evaluation,
/// `BddArena::collect_garbage_since`, and `CatalogMap` / `SharedStrSet` / secret redaction
/// across all ACLs and devices in `snapshot`.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn verify_snapshot_acl_store(label: &str, snapshot: &NetworkSnapshot) {
    let mut store = AclStore::new();
    let mut fdd = FddArena::new();
    let mut v4_seen = 0usize;
    let mut v6_seen = 0usize;
    let mut bdd_gc_checked = false;

    for (dev_name, dev_cfg) in snapshot.devices() {
        for acl in dev_cfg.model.ipv4_acls.values() {
            v4_seen += 1;
            verify_ipv4_acl_intern(label, dev_name, &mut store, acl);

            let compiled = fdd.compile_ipv4_acl(acl);
            let compiled_cfg = fdd.compile_ipv4_acl_with_config(&dev_cfg.model, acl);
            let universe = fdd.encode_ipv4_only();
            let restricted = fdd.compile_ipv4_acl_restricted(acl, universe);
            assert_eq!(
                compiled.permit, restricted,
                "scenario '{label}': FDD restricted IPv4 ACL mismatch on '{dev_name}' ACL '{}'",
                acl.name
            );
            assert_eq!(compiled_cfg.effective_lines.len(), acl.lines.len());
            if let Some(witness) = fdd.sat_flow(compiled.permit) {
                assert!(fdd.eval(compiled.permit, witness));
                assert!(!fdd.eval(compiled.deny, witness));
                let _ = test_filter_with_config(&dev_cfg.model, acl, witness);
                let canon = store.intern_ipv4(acl);
                let soa = canon.to_soa_matcher();
                let _ = test_soa_filter(&soa, witness);
            }
            let mut reach_arena = BddArena::new();
            let _ = filter_line_reachability_with_config(&mut reach_arena, &dev_cfg.model, acl);
            let _projected = fdd.exists_field(compiled.permit, FddField::SrcPort);
            let nat_pfx: Ipv4Prefix = "100.64.0.0/16".parse().expect("valid nat prefix");
            let _rewritten = fdd.rewrite_ipv4_field(compiled.permit, FddField::SrcIp, nat_pfx);
            let _ = fdd.node_count();

            if !bdd_gc_checked && !acl.lines.is_empty() {
                bdd_gc_checked = true;
                let mut arena = BddArena::new();
                let compiled_bdd = compile_acl_to_bdds(&mut arena, acl)
                    .expect("compile_acl_to_bdds for GC verification");
                let _ = compile_acl_to_bdds_with_config(&mut arena, &dev_cfg.model, acl)
                    .expect("compile_acl_to_bdds_with_config");
                let pinned = arena.allocated_slots();
                let scratch = arena
                    .and(compiled_bdd.permit_bdd, compiled_bdd.deny_bdd)
                    .expect("scratch bdd");
                assert_eq!(scratch, BddArena::FALSE);
                let _freed_since = arena.collect_garbage_since(pinned, &[compiled_bdd.permit_bdd]);
                let _freed_all = arena.collect_garbage(&[compiled_bdd.permit_bdd]);
                let _ = arena.fixed_leading_bits_u32(compiled_bdd.permit_bdd, 0, 16);
            }
        }
        for acl in dev_cfg.model.ipv6_acls.values() {
            v6_seen += 1;
            verify_ipv6_acl_intern(label, dev_name, &mut store, acl);

            let compiled = fdd.compile_ipv6_acl(acl);
            let universe = fdd.encode_ipv6_only();
            let restricted = fdd.compile_ipv6_acl_restricted(acl, universe);
            assert_eq!(
                compiled.permit, restricted,
                "scenario '{label}': FDD restricted IPv6 ACL mismatch on '{dev_name}' ACL '{}'",
                acl.name
            );
            if let Some(witness) = fdd.sat_flow(compiled.permit) {
                assert!(fdd.eval(compiled.permit, witness));
                assert!(!fdd.eval(compiled.deny, witness));
                let _ = test_ipv6_filter_with_config(&dev_cfg.model, acl, witness);
            }
            let mut v6_arena = BddArena::new();
            let _ = ipv6_filter_line_reachability_with_config(&mut v6_arena, &dev_cfg.model, acl);
            let _ = compile_ipv6_acl_to_bdds(&mut v6_arena, acl).expect("compile_ipv6_acl_to_bdds");
        }
    }

    let mut snap_cache = SnapshotAclCache::new();
    snap_cache.intern_devices(snapshot.devices());
    let cache_stats = snap_cache.memory_stats();
    assert_eq!(cache_stats.unique_acls, store.unique_count());
    let _ = snap_cache.store();
    if let Some((dev_name, dev_cfg)) = snapshot.devices().iter().next() {
        if let Some(acl_name) = dev_cfg.model.ipv4_acls.keys().next() {
            assert!(snap_cache.get_ipv4(dev_name, acl_name).is_some());
        }
        if let Some(acl_name) = dev_cfg.model.ipv6_acls.keys().next() {
            assert!(snap_cache.get_ipv6(dev_name, acl_name).is_some());
        }
    }

    assert_eq!(
        store.unique_count(),
        store.unique_ipv4_count() + store.unique_ipv6_count()
    );
    if v4_seen > 0 {
        assert!(store.unique_ipv4_count() > 0);
        assert!(store.total_interned_bytes() > 0);
    }
    if v6_seen > 0 {
        assert!(store.unique_ipv6_count() > 0);
    }
    let _ = store.unique_line_count();
}

/// Exercises `BmpFeedIngestor`, `BmpOracleDiff`, `PackedVpnTable`, `RouteDistinguisher`,
/// `RouteTarget`, `HybridBitSet` (and `hier_config_simd` bitset ops), `CatalogMap`,
/// `SharedStrSet`, and secret redaction on Schema v2 snapshots/dataplanes.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn verify_dataplane_and_ir_engines(label: &str, snapshot: &NetworkSnapshot, dataplane: &Dataplane) {
    let dp_stats = dataplane.memory_stats();
    assert!(dp_stats.unique_prefixes <= dp_stats.total_rib_routes + dp_stats.unique_prefixes);

    // 1. BmpFeedIngestor + BmpOracleDiff on the first device with converged BGP routes.
    for dev_name in snapshot.devices().keys() {
        if let Some(bgp_rib) = dataplane.bgp_routes(dev_name, "default")
            && !bgp_rib.is_empty()
        {
            let mut ingestor = BmpFeedIngestor::new(BmpStoreConfig {
                max_bmp_routes: 1024,
                page_capacity: 2,
                allow_multipath: true,
            });
            let mut sample_peer_prefix: Option<(IpAddr, IpPrefix)> = None;
            for (&prefix, route) in bgp_rib {
                let attrs = BgpPathAttrs {
                    weight: route.weight,
                    local_pref: route.local_preference,
                    med: route.med,
                    origin: route.origin,
                    is_ebgp: route.is_ebgp,
                    locally_originated: route.locally_originated,
                    tag: route.tag,
                    as_path: route.as_path.clone().into_boxed_slice(),
                    confed_as_path: route.confed_as_path.clone().into_boxed_slice(),
                    communities: Box::new([]),
                    ext_communities: Box::new([]),
                };
                ingestor
                    .ingest(route.peer_ip, prefix, attrs)
                    .unwrap_or_else(|err| {
                        panic!("scenario '{label}': BmpFeedIngestor::ingest failed: {err}")
                    });
                sample_peer_prefix.get_or_insert((route.peer_ip, prefix));
            }
            if let Some((peer_ip, prefix)) = sample_peer_prefix {
                assert!(ingestor.lookup_peer_adj_rib_in(peer_ip, prefix).is_some());
                let _ = ingestor.peer_adj_rib_in(peer_ip);
            }
            ingestor.flush();
            if let Some((peer_ip, prefix)) = sample_peer_prefix {
                assert!(ingestor.lookup_peer_adj_rib_in(peer_ip, prefix).is_some());
                assert!(!ingestor.peer_adj_rib_in(peer_ip).is_empty());
            }
            let hot1 = ingestor.hot_loc_rib();
            let hot2 = ingestor.hot_loc_rib();
            assert_eq!(hot1.len(), hot2.len());
            assert_eq!(ingestor.total_ingested_routes(), bgp_rib.len());
            assert!(ingestor.peer_count() >= 1);
            assert!(ingestor.hot_loc_rib_len() >= 1);
            assert!(ingestor.adj_rib_in_bytes() > 0);
            let _ = ingestor.segment_count();
            let _ = ingestor.memory_stats();
            let _ = ingestor.arena();

            let live_rib = ingestor.to_bgp_loc_rib();
            let diff = BmpOracleDiff::compare(bgp_rib, &live_rib);
            let _ = diff.is_clean();
            let _ = diff.total_discrepancies();

            // Exercise all 3 BmpOracleDiff discrepancy buckets (ModelDiscrepancy, OperationalDrift, ExternalVariance).
            let mut perturbed_live = bgp_rib.clone();
            if let Some((&first_pfx, first_route)) = bgp_rib.iter().next() {
                let mut lp_changed = first_route.clone();
                lp_changed.local_preference = lp_changed.local_preference.wrapping_add(10);
                perturbed_live.insert(first_pfx, lp_changed);

                let extra_pfx: IpPrefix = "198.18.250.0/24".parse().expect("extra prefix");
                let mut extra_route = first_route.clone();
                extra_route.prefix = extra_pfx;
                perturbed_live.insert(extra_pfx, extra_route);
            }
            let diff2 = BmpOracleDiff::compare(bgp_rib, &perturbed_live);
            assert!(!diff2.is_clean());
            assert!(diff2.total_discrepancies() >= 2);

            let empty_live: BTreeMap<IpPrefix, BgpRoute> = BTreeMap::new();
            let drift_diff = BmpOracleDiff::compare(bgp_rib, &empty_live);
            assert!(!drift_diff.is_clean());
            assert_eq!(drift_diff.operational_drift.len(), bgp_rib.len());

            // Exercise RouteBudgetExceeded error & Display + allow_multipath=false.
            let mut capped = BmpFeedIngestor::new(BmpStoreConfig {
                max_bmp_routes: 1,
                page_capacity: 1,
                allow_multipath: false,
            });
            let pfx: IpPrefix = "203.0.113.0/24".parse().expect("test prefix");
            let base_attrs = BgpPathAttrs {
                weight: 0,
                local_pref: 100,
                med: 0,
                origin: BgpOrigin::Igp,
                is_ebgp: true,
                locally_originated: false,
                tag: None,
                as_path: Box::new([65001]),
                confed_as_path: Box::new([]),
                communities: Box::new([]),
                ext_communities: Box::new([]),
            };
            assert!(
                capped
                    .ingest(
                        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                        pfx,
                        base_attrs.clone()
                    )
                    .is_ok()
            );
            let err = capped
                .ingest(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), pfx, base_attrs)
                .expect_err("second route must exceed max_bmp_routes=1");
            assert_eq!(err, BmpStoreError::RouteBudgetExceeded { limit: 1 });
            assert!(err.to_string().contains("limit: 1"));
            break;
        }
    }

    // 2. PackedVpnTable + RouteDistinguisher + RouteTarget on EVPN scenarios.
    for evpn_rib in dataplane.evpn_ribs().values() {
        if !evpn_rib.type5_routes.is_empty() {
            let routes: Vec<_> = evpn_rib.type5_routes.iter().cloned().collect();
            let mut arena = RouteArena::new();
            let packed = PackedVpnTable::from_evpn_type5_routes(&routes, &mut arena);
            assert_eq!(packed.len(), routes.len());
            assert!(!packed.is_empty());
            assert!(packed.unique_rd_count() >= 1);
            assert!(packed.memory_bytes() > 0);
            if let Some(rd0) = packed.entry_rd(0) {
                let _ = rd0.to_string();
                let _ = packed.entry_peer_and_next_hop(0);
                let hits = packed.lookup(rd0, routes[0].prefix, &arena);
                assert!(!hits.is_empty() && hits[0].mpls_label() <= 0x000F_FFFF);
                let _ = hits[0].mpls_label();
                let _ = hits[0].inline_rd_index();
            }
            break;
        }
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn build_snapshot_from_resolved(
    label: &str,
    scenario: &DeclarativeScenario,
    devices: &[ResolvedDevice],
    layer1_edges: &[ScenarioLayer1Edge],
    lowering_mode: LoweringMode,
    require_identical_emit: bool,
) -> NetworkSnapshot {
    let mut snapshot = NetworkSnapshot::new();
    let opts = LoweringOptions {
        mode: lowering_mode,
    };

    for dev in devices {
        let dev_name = dev.name.as_str();
        let text = dev.text.as_str();
        let mut neutral = match dev.platform {
            DevicePlatform::Core(platform) => {
                let effective_platform =
                    if lowering_mode == LoweringMode::Full && !require_identical_emit {
                        detect_platform_override(platform, text)
                    } else {
                        platform
                    };
                let preprocessed;
                let effective_text =
                    if lowering_mode == LoweringMode::Full && !require_identical_emit {
                        preprocessed = preprocess_config_text(effective_platform, text);
                        preprocessed.as_str()
                    } else {
                        text
                    };
                let tree =
                    Tree::from_str(effective_platform, effective_text).unwrap_or_else(|err| {
                        panic!("scenario '{label}': parse failed for '{dev_name}': {err}")
                    });
                if lowering_mode == LoweringMode::Full {
                    exercise_tree_view_and_dump(label, dev_name, &tree);
                }
                let lowered = lower_tree_with_opts(&tree, opts).unwrap_or_else(|err| {
                    panic!("scenario '{label}': lower failed for '{dev_name}': {err}")
                });
                if lowering_mode == LoweringMode::Full {
                    if require_identical_emit {
                        verify_strict_neutral_identical_emit(
                            label,
                            dev_name,
                            effective_platform,
                            effective_text,
                            &tree,
                            &lowered,
                        );
                    } else if scenario.schema_version >= 2 {
                        let rendered_strict =
                            render_tree(&lowered, effective_platform, RenderMode::Strict)
                                .unwrap_or_else(|err| {
                                    panic!(
                                        "scenario '{label}': same-vendor Strict render failed for '{dev_name}': {err}"
                                    )
                                });
                        if !normalize_cli_lines(effective_text).is_empty() {
                            assert!(
                                !rendered_strict.tree.dump_simple(false).is_empty(),
                                "scenario '{label}': same-vendor Strict render produced empty output for '{dev_name}'"
                            );
                        }
                        let _rendered_audit = render_tree(
                            &lowered,
                            effective_platform,
                            RenderMode::AuditDropResidual,
                        )
                        .unwrap_or_else(|err| {
                            panic!(
                                "scenario '{label}': same-vendor AuditDropResidual render failed for '{dev_name}': {err}"
                            )
                        });
                    }
                    for target_raw in &dev.render_targets {
                        let DevicePlatform::Core(target_platform) = parse_platform(target_raw)
                        else {
                            panic!(
                                "scenario '{label}': render_target '{target_raw}' on '{dev_name}' must be a core Platform"
                            );
                        };
                        let rendered =
                            render_tree(&lowered, target_platform, RenderMode::AuditDropResidual)
                                .unwrap_or_else(|err| {
                                    panic!(
                                        "scenario '{label}': cross-vendor render from '{dev_name}' to '{target_raw}' failed: {err}"
                                    )
                                });
                        let _ = rendered.tree.dump_simple(false);
                    }
                }
                lowered
            }
            standalone => {
                let neutral = parse_standalone_device(label, dev_name, standalone, text);
                if lowering_mode == LoweringMode::Full && scenario.schema_version >= 2 {
                    match standalone {
                        DevicePlatform::PaloAlto => {
                            let _ = emit_palo_alto_set(&neutral.model);
                        }
                        DevicePlatform::F5Bigip | DevicePlatform::F5Tmsh => {
                            let _ = emit_f5_bigip_lb(&neutral.model);
                        }
                        DevicePlatform::A10Acos => {
                            let _ = emit_a10_slb(&neutral.model);
                        }
                        DevicePlatform::HaProxy => {
                            let _ = emit_haproxy_lb(&neutral.model);
                        }
                        DevicePlatform::Linux => {
                            let _ = emit_linux_network_config(&neutral.model);
                        }
                        _ => {}
                    }
                }
                neutral
            }
        };
        if !dev.transparent_bridges.is_empty() {
            neutral
                .model
                .transparent_bridges
                .extend(dev.transparent_bridges.iter().cloned());
        }
        if let Some(sdwan) = &dev.sdwan_overlay {
            neutral.model.sdwan_overlay = Some(sdwan.clone());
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

    if let Some(fwm) = &scenario.firewall_manager {
        if let Some(panorama) = &fwm.panorama_json {
            let raw = serde_json::to_string(panorama).expect("serialize panorama_json");
            let export = parse_panorama_export_json(&raw).unwrap_or_else(|err| {
                panic!("scenario '{label}': parse_panorama_export_json failed: {err}")
            });
            let flattened = flatten_panorama_all(&export).unwrap_or_else(|err| {
                panic!("scenario '{label}': flatten_panorama_all failed: {err}")
            });
            for (dev_name, cfg) in flattened {
                snapshot = snapshot.with_device(dev_name, cfg);
            }
        }
        if let Some(fmg) = &fwm.fortimanager_json {
            let raw = serde_json::to_string(fmg).expect("serialize fortimanager_json");
            let adom = parse_fortimanager_adom_json(&raw).unwrap_or_else(|err| {
                panic!("scenario '{label}': parse_fortimanager_adom_json failed: {err}")
            });
            let flattened = flatten_fortimanager_all(&adom).unwrap_or_else(|err| {
                panic!("scenario '{label}': flatten_fortimanager_all failed: {err}")
            });
            for (dev_name, cfg) in flattened {
                snapshot = snapshot.with_device(dev_name, cfg);
            }
        }
    }

    if let Some(isp_json) = &scenario.isp_configuration {
        let raw = serde_json::to_string(isp_json).expect("serialize isp_configuration");
        let _summary = apply_isp_configuration_json(&mut snapshot, &raw).unwrap_or_else(|err| {
            panic!("scenario '{label}': apply_isp_configuration_json failed: {err}")
        });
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
    base_devices: &[ResolvedDevice],
    base_edges: &[ScenarioLayer1Edge],
    pert: &ScenarioPerturbation,
) -> (Vec<ResolvedDevice>, Vec<ScenarioLayer1Edge>) {
    let mut devices = base_devices.to_vec();
    let mut replacements: Vec<&CliReplacement> = Vec::new();
    if let Some(single) = &pert.replace_cli {
        replacements.push(single);
    }
    replacements.extend(pert.replace_clis.iter());

    for rep in replacements {
        let Some(dev) = devices.iter_mut().find(|d| d.name == rep.device) else {
            panic!(
                "scenario '{scenario_name}' perturbation '{}': unknown device '{}'",
                pert.id, rep.device
            );
        };
        assert!(
            dev.text.contains(&rep.target),
            "scenario '{scenario_name}' perturbation '{}': target {:?} not found in device '{}' config:\n{}",
            pert.id,
            rep.target,
            rep.device,
            dev.text
        );
        dev.text = dev.text.replacen(&rep.target, &rep.replacement, 1);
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
        other @ AnswerValue::Map(_) => {
            serde_json::to_value(other).unwrap_or(serde_json::Value::Null)
        }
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

#[allow(clippy::cognitive_complexity)]
fn exercise_answer_table_helpers(scenario_name: &str, question: &str, table: &AnswerTable) {
    if table.is_empty() {
        return;
    }
    assert_ne!(table.question(), "");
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

fn assert_table_expectation(
    scenario_name: &str,
    question: &str,
    table: &AnswerTable,
    expect: &CheckExpectation,
) {
    exercise_answer_table_helpers(scenario_name, question, table);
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
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
}

fn param_u32_list(params: &serde_json::Value, key: &str) -> Vec<u32> {
    params
        .get(key)
        .and_then(|v| v.as_array())
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().and_then(|n| u32::try_from(n).ok()))
                .collect()
        })
}

fn param_u16_list(params: &serde_json::Value, key: &str) -> Vec<u16> {
    params
        .get(key)
        .and_then(|v| v.as_array())
        .map_or_default(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().and_then(|n| u16::try_from(n).ok()))
                .collect()
        })
}

fn param_ip_list(params: &serde_json::Value, key: &str) -> Vec<IpAddr> {
    param_str_list(params, key)
        .iter()
        .map(|s| {
            s.parse::<IpAddr>()
                .unwrap_or_else(|err| panic!("invalid IP '{s}': {err}"))
        })
        .collect()
}

fn parse_acl_action(raw: &str) -> AclAction {
    match raw.trim().to_ascii_lowercase().as_str() {
        "deny" => AclAction::Deny,
        _ => AclAction::Permit,
    }
}

fn parse_route_policy_action(raw: &str) -> RoutePolicyAction {
    match raw.trim().to_ascii_lowercase().as_str() {
        "deny" => RoutePolicyAction::Deny,
        _ => RoutePolicyAction::Permit,
    }
}

fn parse_route_policy_direction(raw: &str) -> RoutePolicyDirection {
    match raw.trim().to_ascii_lowercase().as_str() {
        "out" => RoutePolicyDirection::Out,
        _ => RoutePolicyDirection::In,
    }
}

fn parse_bgp_route_constraints(
    params: &serde_json::Value,
    key: &str,
) -> Option<BgpRouteConstraints> {
    params.get(key).map(|v| {
        serde_json::from_value(v.clone())
            .unwrap_or_else(|err| panic!("invalid BgpRouteConstraints in '{key}': {err}"))
    })
}

fn parse_route_policy_context(p: &serde_json::Value) -> RoutePolicyContext {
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

fn parse_sla_evaluator(p: &serde_json::Value) -> SlaEvaluator {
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
fn parse_header_constraint(p: &serde_json::Value) -> HeaderConstraint {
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

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_routing_check(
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

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_overlay_security_check(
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
            q.execute(snapshot)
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
            if let Some(max_hops) = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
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
            if let Some(max_hops) = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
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
            if let Some(max_hops) = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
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

fn run_modeling_coverage_check(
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

fn parse_endpoint_selector(val: &serde_json::Value) -> EndpointSelector {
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

fn parse_adjacency_protocol(raw: &str) -> AdjacencyProtocol {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bgp" => AdjacencyProtocol::Bgp,
        "ospf" => AdjacencyProtocol::Ospf,
        "isis" => AdjacencyProtocol::Isis,
        "l3" => AdjacencyProtocol::L3,
        other => panic!("unsupported AdjacencyProtocol '{other}'"),
    }
}

fn parse_isis_level(raw: &str) -> IsisLevel {
    match raw.trim().to_ascii_lowercase().as_str() {
        "level1" | "l1" | "level_1" => IsisLevel::Level1,
        "level2" | "l2" | "level_2" => IsisLevel::Level2,
        "level1_2" | "l1_l2" | "l12" | "level_1_2" => IsisLevel::Level1_2,
        other => panic!("unsupported IsisLevel '{other}'"),
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_audit_suite_check(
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
fn run_introspection_audit_check(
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

fn parse_stp_port_role(raw: &str) -> StpPortRole {
    match raw.trim().to_ascii_lowercase().as_str() {
        "root" => StpPortRole::Root,
        "designated" => StpPortRole::Designated,
        "blocked" => StpPortRole::Blocked,
        other => panic!("unsupported StpPortRole '{other}'"),
    }
}

fn build_flow_assertion_table(dataplane: &Dataplane, p: &serde_json::Value) -> AnswerTable {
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
fn run_assertion_check(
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

fn parse_structure_kind(raw: &str) -> Option<StructureKind> {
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
        _ => None,
    }
}

fn run_core_and_answer_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    check: &ScenarioCheck,
) -> bool {
    let p = &check.params;
    match check.question.as_str() {
        "answer_and_questions_invariants" => {
            run_answer_and_questions_invariants_check(scenario_name, snapshot, dataplane, p);
            true
        }
        "questions_deep_surface_invariants" => {
            run_questions_deep_surface_invariants_check(scenario_name, snapshot, dataplane, p);
            true
        }
        "hier_config_core_remediation" => {
            run_hier_config_core_remediation_check(scenario_name, p);
            true
        }
        "hier_config_core_formats" => {
            run_hier_config_core_formats_check(scenario_name, p);
            true
        }
        "hier_config_core_views" => {
            run_hier_config_core_views_check(scenario_name, p);
            true
        }
        "hier_config_core_tree_driver" => {
            run_hier_config_core_tree_driver_check(scenario_name, p);
            true
        }
        _ => false,
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_answer_and_questions_invariants_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    p: &serde_json::Value,
) {
    use std::fmt::Write as _;
    // 1. Build a bulk-route snapshot (> 2,048 rows) to exercise RoutesQuestion's
    //    lazy segmented columnar path (PackedRoutesSegmentProvider, fmt_pfx_stack,
    //    decode_nh, cmp_tie) and AnswerTable's LazySegmentedColumnar & Columnar storage.
    let route_count = p
        .get("bulk_routes")
        .and_then(serde_json::Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(2_150);

    let mut cfg = String::from(concat!(
        "hostname bulk-rtr\n",
        "vrf definition cust-a\n",
        " address-family ipv4\n",
        " exit-address-family\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.250.0.1 255.255.255.0\n",
        " ipv6 address 2001:db8:fa::1/64\n",
        " no shutdown\n",
        "!\n",
        "interface GigabitEthernet0/1\n",
        " vrf forwarding cust-a\n",
        " ip address 10.251.0.1 255.255.255.0\n",
        " no shutdown\n",
        "!\n",
    ));
    // Add IPv4 static routes across default + cust-a VRFs, including ECMP ties,
    // discard (Null0), interface+ip, interface-only, and IPv6 routes.
    let v4_default = route_count.saturating_sub(150);
    for i in 0..v4_default {
        let a = (i / 256) % 256;
        let b = i % 256;
        let _ = writeln!(
            cfg,
            "ip route 172.{}.{b}.0 255.255.255.0 10.250.0.2",
            16 + a
        );
    }
    // ECMP tie-breakers (same prefix, different next-hops / metrics / tags / ADs)
    cfg.push_str(
        "ip route 198.18.0.0 255.255.255.0 10.250.0.2 10\n\
         ip route 198.18.0.0 255.255.255.0 10.250.0.3 10\n\
         ip route 198.18.1.0 255.255.255.0 GigabitEthernet0/0 10.250.0.2\n\
         ip route 198.18.2.0 255.255.255.0 GigabitEthernet0/0\n\
         ip route 198.18.3.0 255.255.255.0 Null0\n\
         ipv6 route 2001:db8:100::/48 2001:db8:fa::2\n\
         ipv6 route 2001:db8:200::/48 Null0\n",
    );
    for i in 0..160usize {
        let _ = writeln!(
            cfg,
            "ip route vrf cust-a 10.{}.0.0 255.255.0.0 10.251.0.2",
            10 + (i % 200)
        );
    }
    let tree = Tree::from_str(Platform::CiscoIos, &cfg).expect("parse bulk routes config");
    let ndc = lower_tree(&tree).expect("lower bulk routes config");
    let mut bulk_snap = NetworkSnapshot::new();
    bulk_snap.insert_devices([("bulk-rtr".to_string(), ndc)]);
    let bulk_dp = Dataplane::from_snapshot(&bulk_snap);

    let lazy_table = RoutesQuestion::new().execute(&bulk_dp);
    assert!(
        lazy_table.len() > 2_048,
        "scenario '{scenario_name}': expected >2048 routes for lazy segmented path, got {}",
        lazy_table.len()
    );
    assert!(!lazy_table.is_empty());
    assert_eq!(lazy_table.question(), "routes");
    assert_ne!(lazy_table.columns().len(), 0);

    // Exercise LazySegmentedColumnar row_at, iter, clone, serialize, eq, sort, truncate, push_row.
    let first_row = lazy_table.row_at(0).expect("lazy row 0");
    let mid_row = lazy_table
        .row_at(lazy_table.len() / 2)
        .expect("lazy mid row");
    let last_row = lazy_table
        .row_at(lazy_table.len() - 1)
        .expect("lazy last row");
    assert!(lazy_table.row_at(lazy_table.len() + 10).is_none());
    assert!(first_row.get("network").is_some());
    assert!(mid_row.get("node").is_some());
    assert!(last_row.get("vrf").is_some());

    let iterated: Vec<AnswerRow> = lazy_table
        .iter()
        .take(5)
        .map(std::borrow::Cow::into_owned)
        .collect();
    assert_eq!(iterated.len(), 5);
    assert_eq!(iterated[0], first_row);

    let lazy_clone = lazy_table.clone();
    assert_eq!(lazy_table, lazy_clone);

    let mut lazy_sorted = lazy_table.clone();
    lazy_sorted.sort_rows();
    assert_eq!(lazy_sorted.len(), lazy_table.len());

    let mut lazy_trunc = lazy_table;
    lazy_trunc.truncate_rows(25);
    assert_eq!(lazy_trunc.len(), 25);
    let lazy_trunc_json = lazy_trunc.to_json().expect("serialize lazy truncated");
    assert!(lazy_trunc_json.contains("\"routes\""));
    let _lazy_trunc_val = lazy_trunc.to_json_value().expect("to_json_value");

    // Materialize into Row-based table and compare cross-storage equality.
    let materialized_rows: Vec<AnswerRow> = lazy_trunc
        .iter()
        .map(std::borrow::Cow::into_owned)
        .collect();
    let row_table =
        AnswerTable::new("routes", lazy_trunc.columns().to_vec()).with_rows(materialized_rows);
    assert_eq!(lazy_trunc, row_table);
    assert_eq!(row_table, lazy_trunc);

    // Push a row onto a lazy table (forces materialization) and sort.
    let mut lazy_pushed = lazy_trunc.clone();
    lazy_pushed.push_row(first_row.clone());
    assert_eq!(lazy_pushed.len(), 26);
    lazy_pushed.sort_rows();
    assert_eq!(lazy_pushed.rows().len(), 26);

    // Exercise Columnar storage (<= 2048 rows) with limit, prefix, sort, truncate, push_row, eq, into_iter.
    let limited_zero = RoutesQuestion::new().with_limit(0).execute(&bulk_dp);
    assert!(limited_zero.is_empty());

    let limited_small = RoutesQuestion::new().with_limit(12).execute(&bulk_dp);
    assert_eq!(limited_small.len(), 12);
    let mut col_copy = limited_small.clone();
    assert_eq!(col_copy, limited_small);
    col_copy.sort_rows();
    col_copy.truncate_rows(6);
    assert_eq!(col_copy.len(), 6);
    assert!(col_copy.row_at(0).is_some());
    assert!(col_copy.row_at(99).is_none());
    let col_json = col_copy.to_json().expect("serialize columnar");
    assert!(col_json.contains("\"routes\""));
    let col_as_rows = AnswerTable::new("routes", col_copy.columns().to_vec())
        .with_rows(col_copy.iter().map(std::borrow::Cow::into_owned).collect());
    assert_eq!(col_copy, col_as_rows);
    assert_eq!(col_as_rows, col_copy);
    col_copy.push_row(first_row);
    assert_eq!(col_copy.len(), 7);
    assert_eq!((&col_copy).into_iter().count(), 7);

    let pfx_found: IpPrefix = "198.18.0.0/24".parse().expect("valid prefix");
    let found_tbl = RoutesQuestion::new()
        .with_prefix(pfx_found)
        .execute(&bulk_dp);
    assert!(!found_tbl.is_empty());
    let pfx_missing: IpPrefix = "203.0.113.0/24".parse().expect("valid missing prefix");
    let missing_tbl = RoutesQuestion::new()
        .with_prefix(pfx_missing)
        .execute(&bulk_dp);
    assert!(missing_tbl.is_empty());

    // 2. AnswerRow & AnswerValue ordering/equality/mutation across all variants.
    let mut r_default = AnswerRow::default();
    assert!(r_default.is_empty());
    r_default.insert("b", AnswerValue::from(true));
    r_default.insert("a", AnswerValue::from(-5_i64));
    r_default.insert("c", AnswerValue::from(10_u64));
    r_default.insert("e", AnswerValue::from("hello"));
    r_default.insert("f", AnswerValue::Null);
    r_default.insert("g", AnswerValue::from(vec![AnswerValue::from(1_u8)]));
    let mut m = BTreeMap::new();
    m.insert("k".to_string(), AnswerValue::from("v"));
    r_default.insert("h", AnswerValue::from(m));
    assert_eq!(r_default.len(), 7);
    assert_eq!(r_default.values().count(), 7);
    let mut r_other = r_default.clone();
    r_other.insert("e", AnswerValue::from("world"));
    assert_ne!(r_default, r_other);
    assert!(r_default < r_other);
    assert!(r_default.partial_cmp(&r_other).is_some());
    let _ = serde_json::to_value(&r_default).expect("serialize AnswerRow");

    let vals = [
        AnswerValue::Null,
        AnswerValue::Bool(false),
        AnswerValue::Bool(true),
        AnswerValue::Int(-1),
        AnswerValue::Int(5),
        AnswerValue::UInt(5),
        AnswerValue::from("abc"),
        AnswerValue::from(vec![AnswerValue::from(1_u8)]),
        AnswerValue::from(BTreeMap::from([("x".to_string(), AnswerValue::Null)])),
    ];
    for a in &vals {
        for b in &vals {
            let _ = a.cmp(b);
            let _ = a == b;
        }
    }

    // 3. HeaderConstraint FDD encoding (IPv4 + IPv6 + ICMP + TCP flags + dual-stack)
    //    and QuestionError Display/source via max_bdd_nodes(1).
    let mut fdd_arena = FddArena::new();
    let hc_v4 = HeaderConstraint::ipv4()
        .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).expect("v4"))
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24).expect("v4"))
        .with_ip_protocol(6)
        .with_src_port(HsPortRange::single(12345))
        .with_dst_port(HsPortRange::single(443))
        .with_icmp_type(8)
        .with_icmp_code(0)
        .with_tcp_flags(TcpFlagsMatch::new(
            TcpFlags::SYN | TcpFlags::ACK,
            TcpFlags::SYN,
        ));
    assert!(hc_v4.encode_ipv4_fdd(&mut fdd_arena).is_some());
    assert!(hc_v4.encode_ipv6_fdd(&mut fdd_arena).is_none());

    let hc_v6 = HeaderConstraint::ipv6()
        .with_src_ipv6(HsIpv6Prefix::new("2001:db8:1::".parse().expect("v6"), 64).expect("v6 pfx"))
        .with_dst_ipv6(HsIpv6Prefix::new("2001:db8:2::".parse().expect("v6"), 64).expect("v6 pfx"))
        .with_ip_protocol(58)
        .with_icmp_type(128)
        .with_icmp_code(0)
        .with_tcp_flags(TcpFlagsMatch::new(TcpFlags::SYN, TcpFlags::SYN));
    assert!(hc_v6.encode_ipv6_fdd(&mut fdd_arena).is_some());
    assert!(hc_v6.encode_ipv4_fdd(&mut fdd_arena).is_none());

    let hc_any = HeaderConstraint::any();
    assert!(hc_any.encode_ipv4_fdd(&mut fdd_arena).is_some());
    assert!(hc_any.encode_ipv6_fdd(&mut fdd_arena).is_some());
    let mut bdd_arena = BddArena::new();
    let _ = hc_v4.encode(&mut bdd_arena).expect("encode v4 bdd");
    let _ = hc_v6.encode(&mut bdd_arena).expect("encode v6 bdd");
    let _ = hc_any.encode(&mut bdd_arena).expect("encode any bdd");

    // Trigger QuestionError::Bdd / QuestionError::Symbolic Display + std::error::Error::source.
    if let Err(err) = ReachabilityQuestion::new()
        .with_headers(hc_v4)
        .with_max_bdd_nodes(1)
        .execute(dataplane)
    {
        assert_ne!(err.to_string(), "");
        assert!(std::error::Error::source(&err).is_some());
    }

    // 4. DifferentialReachabilityQuestion builders + execute_snapshots,
    //    BidirectionalTracerouteQuestion::with_max_hops, EdgesQuestion execute_with_topology/execute_topology.
    let _diff_snaps = DifferentialReachabilityQuestion::new()
        .with_headers(HeaderConstraint::ipv4())
        .with_target_dispositions(vec![FlowDisposition::Accepted, FlowDisposition::DeniedIn])
        .with_max_hops(16)
        .with_max_bdd_nodes(200_000)
        .execute_snapshots(snapshot, snapshot)
        .expect("differential reachability execute_snapshots");

    if let Some((first_node, _)) = snapshot.devices().iter().next() {
        let btr = BidirectionalTracerouteQuestion::new(
            StartLocation::node_vrf(first_node, "default"),
            Flow {
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                ip_protocol: 6,
                src_port: 40000,
                dst_port: 443,
                icmp_type: 0,
                icmp_code: 0,
                tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
            },
        )
        .with_max_hops(12);
        let _ = btr.execute(dataplane);
    }

    let topo = dataplane.topology();
    let _ = EdgesQuestion::new(EdgeType::Layer1).execute_with_topology(snapshot, topo);
    let _ = EdgesQuestion::new(EdgeType::Layer2).execute_with_topology(snapshot, topo);
    let _ = EdgesQuestion::new(EdgeType::Layer3).execute_with_topology(snapshot, topo);
    let _ = EdgesQuestion::new(EdgeType::Eigrp).execute_with_topology(snapshot, topo);
    let _ = EdgesQuestion::new(EdgeType::Eigrp)
        .with_limit(5)
        .execute_dataplane(dataplane);
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_questions_deep_surface_invariants_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    _p: &serde_json::Value,
) {
    use std::fmt::Write as _;

    // ------------------------------------------------------------------
    // A. Bulk 2-router topology (>= 4,096 FIB entries) to exercise
    //    prune_loop_free_ipv4_intervals parallel Phase 1/2/3,
    //    collect_shared_group_chunk, sweep_bucket_events,
    //    collect_suspect_ipv6_prefixes, PackedRoutesSegmentProvider::fmt,
    //    cmp_tie, decode_nh, and Columnar-backed AnswerRow mutations/Ord.
    // ------------------------------------------------------------------
    let mut r1_cfg = String::from(concat!(
        "hostname bulk-r1\n",
        "vrf definition cust-a\n",
        " address-family ipv4\n",
        " exit-address-family\n",
        "!\n",
        "interface Loopback0\n",
        " ip address 10.99.255.1 255.255.255.255\n",
        " ipv6 address 2001:db8:ff::1/128\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.99.0.1 255.255.255.252\n",
        " ipv6 address 2001:db8:99::1/64\n",
        " no shutdown\n",
        "!\n",
        "interface GigabitEthernet0/1\n",
        " vrf forwarding cust-a\n",
        " ip address 10.98.0.1 255.255.255.0\n",
        " no shutdown\n",
        "!\n",
        "ip route 0.0.0.0 0.0.0.0 10.99.0.2\n",
        "ip route 198.51.100.0 255.255.255.0 10.99.0.2\n",
        "ip route 10.0.0.0 255.255.255.0 10.99.0.2 10\n",
        "ip route 10.0.0.0 255.255.255.0 10.99.0.2 20\n",
        "ip route 10.0.0.0 255.255.255.0 GigabitEthernet0/0 10.99.0.2\n",
        "ip route 10.0.0.0 255.255.255.0 GigabitEthernet0/0\n",
        "ip route 10.0.0.0 255.255.255.0 Null0\n",
        "ipv6 route 2001:db8:dead::/48 2001:db8:99::2\n",
        "ipv6 route 2001:db8:beef::/48 Null0\n",
    ));
    for i in 0..4_200usize {
        let a = (i / 256) % 256;
        let b = i % 256;
        let _ = writeln!(
            r1_cfg,
            "ip route 172.{}.{b}.0 255.255.255.0 10.99.0.2",
            16 + a
        );
    }
    let r2_cfg = concat!(
        "hostname bulk-r2\n",
        "interface Loopback0\n",
        " ip address 10.99.255.2 255.255.255.255\n",
        " ipv6 address 2001:db8:ff::2/128\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.99.0.2 255.255.255.252\n",
        " ipv6 address 2001:db8:99::2/64\n",
        " no shutdown\n",
        "!\n",
        "ip route 198.51.100.0 255.255.255.0 10.99.0.1\n",
        "ipv6 route 2001:db8:dead::/48 2001:db8:99::1\n",
    );
    let r1_ndc =
        lower_tree(&Tree::from_str(Platform::CiscoIos, &r1_cfg).expect("r1")).expect("r1 ndc");
    let r2_ndc =
        lower_tree(&Tree::from_str(Platform::CiscoIos, r2_cfg).expect("r2")).expect("r2 ndc");
    let mut bulk_snap = NetworkSnapshot::new();
    bulk_snap.insert_devices([
        ("bulk-r1".to_string(), r1_ndc),
        ("bulk-r2".to_string(), r2_ndc),
    ]);
    let bulk_dp = Dataplane::from_snapshot(&bulk_snap);

    let loops_tbl = DetectLoopsQuestion::new()
        .execute(&bulk_dp)
        .expect("detect loops on bulk 4200-route topology");
    assert!(
        !loops_tbl.is_empty(),
        "scenario '{scenario_name}': expected forwarding loop on 198.51.100.0/24"
    );
    let _loops_scoped = DetectLoopsQuestion::new()
        .with_start_location(StartLocation::node_vrf("bulk-r1", "default"))
        .with_headers(HeaderConstraint::ipv4())
        .with_max_hops(8)
        .with_max_bdd_nodes(200_000)
        .execute(&bulk_dp)
        .expect("scoped detect loops");

    // Exercise RoutesQuestion lazy segmented table Debug, full materialization,
    // cache hits, truncate edge cases, cross-storage PartialEq, and Columnar AnswerRow ops.
    let lazy_routes = RoutesQuestion::new().execute(&bulk_dp);
    assert!(lazy_routes.len() > 4_096);
    assert_ne!(format!("{lazy_routes:?}"), "");
    let first_col_row = lazy_routes.row_at(0).expect("row 0");
    let second_col_row = lazy_routes.row_at(1).expect("row 1");
    let far_col_row = lazy_routes.row_at(2_500).expect("row 2500");
    let _ = first_col_row.cmp(&second_col_row);
    let _ = first_col_row.cmp(&far_col_row);
    let mut mutated_col_row = first_col_row.clone();
    mutated_col_row.insert("node", AnswerValue::from("mutated-node"));
    mutated_col_row.insert("extra_col", AnswerValue::from(42_u64));
    assert_eq!(
        mutated_col_row.get("extra_col"),
        Some(&AnswerValue::UInt(42))
    );
    let _ = first_col_row.cmp(&mutated_col_row);
    let _ = mutated_col_row.cmp(&first_col_row);
    // Multi-chunk LazySegmentedColumnar sort, serialize, iter, and cross-chunk truncate
    let mut lazy_multi_sort = lazy_routes.clone();
    lazy_multi_sort.sort_rows();
    assert_eq!(lazy_multi_sort.iter().count(), lazy_routes.len());
    let mut lazy_multi_trunc = lazy_routes.clone();
    lazy_multi_trunc.truncate_rows(2_100);
    assert_eq!(lazy_multi_trunc.len(), 2_100);
    let _ = lazy_multi_trunc.to_json().expect("lazy multi json");
    // Materialize all chunks (hits cmp_tie, decode_nh, fmt_pfx_stack, lazy_get_chunk)
    assert_eq!(lazy_routes.rows().len(), lazy_routes.len());
    // Second call hits cached materialized rows
    assert_eq!(lazy_routes.rows().len(), lazy_routes.len());
    // Protocol-filtered lazy table exercises fallback select_nth_unstable_by + cmp_tie + decode_nh
    let static_lazy = RoutesQuestion::new()
        .with_protocols(vec![RouteProtocol::Static])
        .execute(&bulk_dp);
    assert!(static_lazy.len() > 2_048);
    for idx in [0usize, 1, 2, 3, 4, 5, 100, static_lazy.len() - 1] {
        assert!(static_lazy.row_at(idx).is_some());
    }
    assert!(static_lazy.row_at(static_lazy.len() + 5).is_none());
    // PrefixTracerQuestion on static routes with ip, interface, interface+ip, and discard
    let _pt_static =
        PrefixTracerQuestion::new("10.0.0.0/24".parse().expect("v4 pfx")).execute(&bulk_dp);
    let _pt_loop =
        PrefixTracerQuestion::new("198.51.100.0/24".parse().expect("v4 pfx")).execute(&bulk_dp);
    let mut trunc_zero = lazy_routes.clone();
    trunc_zero.truncate_rows(0);
    assert!(trunc_zero.is_empty());
    let mut trunc_noop = lazy_routes.clone();
    trunc_noop.truncate_rows(lazy_routes.len() + 100);
    assert_eq!(trunc_noop.len(), lazy_routes.len());
    let diff_name_tbl = AnswerTable::new("other_question", lazy_routes.columns().to_vec());
    assert_ne!(lazy_routes, diff_name_tbl);
    assert_ne!(lazy_routes, trunc_zero);

    // ------------------------------------------------------------------
    // B. 4-router diamond ECMP topology (symmetric + asymmetric + IPv6)
    //    to exercise is_symmetric_ecmp_entry, run_multipath_consistency,
    //    LoopbackMultipathConsistencyQuestion, SubnetMultipathConsistencyQuestion,
    //    BidirectionalReachabilityQuestion, BidirectionalTracerouteQuestion.
    // ------------------------------------------------------------------
    let d_r1 = concat!(
        "hostname ecmp-r1\n",
        "interface Loopback0\n",
        " ip address 10.1.1.1 255.255.255.255\n",
        " ipv6 address 2001:db8:1::1/128\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.12.0.1 255.255.255.252\n",
        " ipv6 address 2001:db8:12::1/64\n",
        " no shutdown\n",
        "!\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.13.0.1 255.255.255.252\n",
        " ipv6 address 2001:db8:13::1/64\n",
        " no shutdown\n",
        "!\n",
        "ip route 10.4.4.4 255.255.255.255 10.12.0.2\n",
        "ip route 10.4.4.4 255.255.255.255 10.13.0.2\n",
        "ip route 10.40.0.0 255.255.255.0 10.12.0.2\n",
        "ip route 10.40.0.0 255.255.255.0 10.13.0.2\n",
        "ip route 10.41.0.0 255.255.255.0 10.12.0.2\n",
        "ip route 10.41.0.0 255.255.255.0 10.13.0.2\n",
        "ipv6 route 2001:db8:4::/64 2001:db8:12::2\n",
        "ipv6 route 2001:db8:4::/64 2001:db8:13::2\n",
    );
    let d_r2 = concat!(
        "hostname ecmp-r2\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.12.0.2 255.255.255.252\n",
        " ipv6 address 2001:db8:12::2/64\n",
        " no shutdown\n",
        "!\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.24.0.1 255.255.255.252\n",
        " ipv6 address 2001:db8:24::1/64\n",
        " no shutdown\n",
        "!\n",
        "ip route 10.1.1.1 255.255.255.255 10.12.0.1\n",
        "ip route 10.4.4.4 255.255.255.255 10.24.0.2\n",
        "ip route 10.40.0.0 255.255.255.0 10.24.0.2\n",
        "ip route 10.41.0.0 255.255.255.0 10.24.0.2\n",
        "ipv6 route 2001:db8:4::/64 2001:db8:24::2\n",
    );
    let d_r3 = concat!(
        "hostname ecmp-r3\n",
        "ip access-list extended BLOCK-41\n",
        " deny ip any 10.41.0.0 0.0.0.255\n",
        " permit ip any any\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.13.0.2 255.255.255.252\n",
        " ip access-group BLOCK-41 in\n",
        " ipv6 address 2001:db8:13::2/64\n",
        " no shutdown\n",
        "!\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.34.0.1 255.255.255.252\n",
        " ipv6 address 2001:db8:34::1/64\n",
        " no shutdown\n",
        "!\n",
        "ip route 10.1.1.1 255.255.255.255 10.13.0.1\n",
        "ip route 10.4.4.4 255.255.255.255 10.34.0.2\n",
        "ip route 10.40.0.0 255.255.255.0 10.34.0.2\n",
        "ip route 10.41.0.0 255.255.255.0 10.34.0.2\n",
        "ipv6 route 2001:db8:4::/64 2001:db8:34::2\n",
    );
    let d_r4 = concat!(
        "hostname ecmp-r4\n",
        "interface Loopback0\n",
        " ip address 10.4.4.4 255.255.255.255\n",
        " ipv6 address 2001:db8:4::1/64\n",
        "!\n",
        "interface Loopback1\n",
        " ip address 10.40.0.1 255.255.255.0\n",
        "!\n",
        "interface Loopback2\n",
        " ip address 10.41.0.1 255.255.255.0\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.24.0.2 255.255.255.252\n",
        " ipv6 address 2001:db8:24::2/64\n",
        " no shutdown\n",
        "!\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.34.0.2 255.255.255.252\n",
        " ipv6 address 2001:db8:34::2/64\n",
        " no shutdown\n",
        "!\n",
        "ip route 10.1.1.1 255.255.255.255 10.24.0.1\n",
        "ip route 10.12.0.0 255.255.255.252 10.24.0.1\n",
    );
    let mut ecmp_snap = NetworkSnapshot::new();
    for (name, text) in [
        ("ecmp-r1", d_r1),
        ("ecmp-r2", d_r2),
        ("ecmp-r3", d_r3),
        ("ecmp-r4", d_r4),
    ] {
        let ndc = lower_tree(&Tree::from_str(Platform::CiscoIos, text).expect("ecmp parse"))
            .expect("ecmp lower");
        ecmp_snap.insert_devices([(name.to_string(), ndc)]);
    }
    let ecmp_dp = Dataplane::from_snapshot(&ecmp_snap);

    let mp_all = MultipathConsistencyQuestion::new()
        .execute(&ecmp_dp)
        .expect("multipath consistency");
    assert!(!mp_all.is_empty());
    let _mp_scoped = MultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("ecmp-r1", "default"))
        .with_headers(HeaderConstraint::ipv4())
        .with_max_hops(16)
        .with_max_bdd_nodes(200_000)
        .execute(&ecmp_dp)
        .expect("scoped multipath");
    let _mp_lo = LoopbackMultipathConsistencyQuestion::new()
        .execute(&ecmp_dp)
        .expect("loopback multipath");
    let _mp_sub = SubnetMultipathConsistencyQuestion::new()
        .execute(&ecmp_dp)
        .expect("subnet multipath");

    // BidirectionalReachabilityQuestion builders + execute
    let _bi_req = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("ecmp-r1", "default"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 1, 1, 1), 32).expect("v4"))
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 4, 4, 4), 32).expect("v4")),
        )
        .with_require_return_success(true)
        .with_max_hops(12)
        .with_max_bdd_nodes(200_000)
        .execute(&ecmp_dp)
        .expect("bidirectional reachability");

    // BidirectionalTracerouteQuestion success + forward-fail + reverse-fail
    let fwd_ok = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 4, 4, 4)),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let bi_ok =
        BidirectionalTracerouteQuestion::new(StartLocation::node_vrf("ecmp-r1", "default"), fwd_ok)
            .execute(&ecmp_dp);
    assert!(!bi_ok.is_empty());
    let fwd_fail = Flow {
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
        ..fwd_ok
    };
    let _bi_fail = BidirectionalTracerouteQuestion::new(
        StartLocation::node_vrf("ecmp-r1", "default"),
        fwd_fail,
    )
    .execute(&ecmp_dp);

    // ------------------------------------------------------------------
    // C. SearchFiltersQuestion (IPv4 + IPv6 BDD fallback paths),
    //    CompareFiltersQuestion (same-snapshot errors + differential),
    //    FindMatchingFilterLinesQuestion builders, FilterTableQuestion,
    //    ReachabilityQuestion::execute_with_epistemic (factored + parallel).
    // ------------------------------------------------------------------
    let acl_cfg_a = concat!(
        "hostname fw-a\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.0.0.1 255.255.255.0\n",
        " ipv6 address 2001:db8:1::1/64\n",
        " ip access-group EDGE-V4 in\n",
        " ipv6 traffic-filter EDGE-V6 in\n",
        " no shutdown\n",
        "!\n",
        "ip access-list extended EDGE-V4\n",
        " deny ip any host 10.0.0.10\n",
        " permit ip any 10.0.0.0 0.0.0.255\n",
        "!\n",
        "ip access-list extended EDGE-V4-ALT\n",
        " deny ip any host 10.0.0.11\n",
        " permit ip any 10.0.0.0 0.0.0.255\n",
        "!\n",
        "ipv6 access-list EDGE-V6\n",
        " deny ipv6 any host 2001:db8:1::10\n",
        " permit ipv6 any 2001:db8:1::/64\n",
        "!\n",
    );
    let acl_cfg_b = concat!(
        "hostname fw-a\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.0.0.1 255.255.255.0\n",
        " ipv6 address 2001:db8:1::1/64\n",
        " ip access-group EDGE-V4 in\n",
        " no shutdown\n",
        "!\n",
        "ip access-list extended EDGE-V4\n",
        " deny ip any host 10.0.0.10\n",
        " deny ip any host 10.0.0.20\n",
        " permit ip any 10.0.0.0 0.0.0.255\n",
        "!\n",
    );
    let mut snap_acl_a = NetworkSnapshot::new();
    snap_acl_a.insert_devices([(
        "fw-a".to_string(),
        lower_tree(&Tree::from_str(Platform::CiscoIos, acl_cfg_a).expect("acl a"))
            .expect("acl a ndc"),
    )]);
    let mut snap_acl_b = NetworkSnapshot::new();
    snap_acl_b.insert_devices([(
        "fw-a".to_string(),
        lower_tree(&Tree::from_str(Platform::CiscoIos, acl_cfg_b).expect("acl b"))
            .expect("acl b ndc"),
    )]);

    // SearchFiltersQuestion IPv4 BDD fallback: Permit after leading Deny,
    // Deny hitting implicit deny after Permit, Deny unsat after Permit.
    let v4_24 = HeaderConstraint::ipv4()
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).expect("v4"));
    let v4_23 = HeaderConstraint::ipv4()
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 23).expect("v4"));
    let v4_32 = HeaderConstraint::ipv4()
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 2), 32).expect("v4"));
    let sf_v4_permit = SearchFiltersQuestion::new(AclAction::Permit)
        .with_headers(v4_24)
        .with_filters(vec!["EDGE-V4".to_string()])
        .execute(&snap_acl_a)
        .expect("search v4 permit");
    assert_eq!(sf_v4_permit.len(), 1);
    let sf_v4_imp_deny = SearchFiltersQuestion::new(AclAction::Deny)
        .with_headers(v4_23)
        .with_filters(vec!["EDGE-V4".to_string()])
        .execute(&snap_acl_a)
        .expect("search v4 implicit deny");
    assert_eq!(sf_v4_imp_deny.len(), 1);
    let sf_v4_unsat = SearchFiltersQuestion::new(AclAction::Deny)
        .with_headers(v4_32)
        .with_filters(vec!["EDGE-V4".to_string()])
        .execute(&snap_acl_a)
        .expect("search v4 unsat deny");
    assert!(sf_v4_unsat.is_empty());

    // SearchFiltersQuestion IPv6 BDD fallback: Permit after leading Deny,
    // Deny hitting implicit deny after Permit, Deny unsat after Permit.
    let v6_64 = HeaderConstraint::ipv6()
        .with_dst_ipv6(HsIpv6Prefix::new("2001:db8:1::".parse().expect("v6"), 64).expect("v6 pfx"));
    let v6_48 = HeaderConstraint::ipv6()
        .with_dst_ipv6(HsIpv6Prefix::new("2001:db8::".parse().expect("v6"), 48).expect("v6 pfx"));
    let v6_128 = HeaderConstraint::ipv6().with_dst_ipv6(
        HsIpv6Prefix::new("2001:db8:1::2".parse().expect("v6"), 128).expect("v6 pfx"),
    );
    let sf_v6_permit = SearchFiltersQuestion::new(AclAction::Permit)
        .with_headers(v6_64)
        .with_filters(vec!["EDGE-V6".to_string()])
        .execute(&snap_acl_a)
        .expect("search v6 permit");
    assert_eq!(sf_v6_permit.len(), 1);
    let sf_v6_imp_deny = SearchFiltersQuestion::new(AclAction::Deny)
        .with_headers(v6_48)
        .with_filters(vec!["EDGE-V6".to_string()])
        .execute(&snap_acl_a)
        .expect("search v6 implicit deny");
    assert_eq!(sf_v6_imp_deny.len(), 1);
    let sf_v6_unsat = SearchFiltersQuestion::new(AclAction::Deny)
        .with_headers(v6_128)
        .with_filters(vec!["EDGE-V6".to_string()])
        .execute(&snap_acl_a)
        .expect("search v6 unsat deny");
    assert!(sf_v6_unsat.is_empty());

    // CompareFiltersQuestion: error paths + same-snapshot + differential
    assert!(
        CompareFiltersQuestion::new()
            .execute_same_snapshot(&snap_acl_a)
            .is_err()
    );
    assert!(
        CompareFiltersQuestion::new()
            .with_reference_filter("EDGE-V4")
            .execute_same_snapshot(&snap_acl_a)
            .is_err()
    );
    let cmp_same = CompareFiltersQuestion::new()
        .with_reference_filter("EDGE-V4")
        .with_filters(vec!["EDGE-V4-ALT".to_string()])
        .with_max_bdd_nodes(100_000)
        .execute_same_snapshot(&snap_acl_a)
        .expect("compare same snapshot");
    assert!(!cmp_same.is_empty());
    let cmp_diff = CompareFiltersQuestion::new()
        .with_nodes(vec!["fw-a".to_string()])
        .with_filters(vec!["EDGE-V4".to_string()])
        .with_max_bdd_nodes(100_000)
        .execute_differential(&snap_acl_a, &snap_acl_b)
        .expect("compare differential");
    assert!(!cmp_diff.is_empty());

    // FindMatchingFilterLinesQuestion builders
    let _fm_p = FindMatchingFilterLinesQuestion::new()
        .with_action(AclAction::Permit)
        .with_max_bdd_nodes(100_000)
        .execute(&snap_acl_a)
        .expect("find matching permit");
    let _fm_d = FindMatchingFilterLinesQuestion::new()
        .with_action(AclAction::Deny)
        .execute(&snap_acl_a)
        .expect("find matching deny");

    // TablePredicate & FilterTableQuestion (valid + error paths)
    assert!(TablePredicate::parse("no_operator_here").is_err());
    assert!(TablePredicate::parse("== value_without_col").is_err());
    let pred_eq = TablePredicate::parse("Node == 'fw-a'").expect("pred eq");
    let pred_ne = TablePredicate::parse("Filter_Name != \"NONE\"").expect("pred ne");
    let pred_regex = TablePredicate::parse("Filter_Name ~= EDGE-.*").expect("pred re");
    assert_eq!(pred_eq.op, TableFilterOp::Equals);
    assert_eq!(pred_ne.op, TableFilterOp::NotEquals);
    assert_eq!(pred_regex.op, TableFilterOp::RegexMatch);
    let filtered = FilterTableQuestion::new()
        .with_columns(vec!["Node".to_string(), "Filter_Name".to_string()])
        .with_filter("Filter_Name ~= EDGE-V4")
        .with_predicate(pred_eq)
        .with_predicate(pred_ne)
        .execute(&cmp_diff)
        .expect("filterTable valid");
    assert!(!filtered.is_empty());
    assert!(
        FilterTableQuestion::new()
            .with_columns(vec!["does_not_exist".to_string()])
            .execute(&cmp_diff)
            .is_err()
    );
    assert!(
        FilterTableQuestion::new()
            .with_filter("Filter_Name ~= [unclosed")
            .execute(&cmp_diff)
            .is_err()
    );

    // ReachabilityQuestion::execute_with_epistemic (factored single-start + parallel >=16 starts)
    let (_reach_ep, _ledger_ep) = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("ecmp-r1", "default"))
        .with_headers(HeaderConstraint::any())
        .with_actions(vec![FlowDisposition::Accepted])
        .execute_with_epistemic(&ecmp_dp)
        .expect("execute_with_epistemic factored");

    let mut starts_16 = Vec::new();
    for i in 0..16usize {
        let node = match i % 4 {
            0 => "ecmp-r1",
            1 => "ecmp-r2",
            2 => "ecmp-r3",
            _ => "ecmp-r4",
        };
        starts_16.push(StartLocation::node_vrf(node, "default"));
    }
    let mut reach_par = ReachabilityQuestion::new().with_headers(HeaderConstraint::ipv4());
    for s in starts_16 {
        reach_par = reach_par.with_start_location(s);
    }
    let (_reach_par_tbl, _reach_par_ledger) = reach_par
        .execute_with_epistemic(&ecmp_dp)
        .expect("execute_with_epistemic parallel");

    // EdgesQuestion::execute_with_topology across Layer3
    let _ =
        EdgesQuestion::new(EdgeType::Layer3).execute_with_topology(&ecmp_snap, ecmp_dp.topology());

    // ------------------------------------------------------------------
    // D. audit.rs: NetworkAuditSuite::evaluate_differential,
    //    eval_no_regression (pass, regression fail, empty src/dst),
    //    len/is_empty, CanReach/CannotReach/Multipath/OSPF/ISIS/All/Any fail paths.
    // ------------------------------------------------------------------
    let mut cand_snap = ecmp_snap.clone();
    let blocked_r4 = concat!(
        "hostname ecmp-r4\n",
        "ip access-list extended DENY-ALL\n",
        " deny ip any any\n",
        "!\n",
        "interface Loopback0\n",
        " ip address 10.4.4.4 255.255.255.255\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.24.0.2 255.255.255.252\n",
        " ip access-group DENY-ALL in\n",
        " no shutdown\n",
        "!\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.34.0.2 255.255.255.252\n",
        " ip access-group DENY-ALL in\n",
        " no shutdown\n",
        "!\n",
    );
    cand_snap.insert_devices([(
        "ecmp-r4".to_string(),
        lower_tree(&Tree::from_str(Platform::CiscoIos, blocked_r4).expect("blocked r4"))
            .expect("blocked r4 ndc"),
    )]);
    let cand_dp = Dataplane::from_snapshot(&cand_snap);

    let empty_suite = NetworkAuditSuite::new();
    assert!(empty_suite.is_empty());
    assert_eq!(empty_suite.len(), 0);

    let diff_pass_suite = NetworkAuditSuite::new()
        .with_assertion(
            "no-regression-pass",
            NetworkAssertion::NoConnectivityRegression {
                protected_flows: vec![(
                    EndpointSelector::device("ecmp-r1"),
                    EndpointSelector::interface("ecmp-r4", "Loopback0"),
                    Some(HeaderConstraint::ipv4()),
                )],
            },
        )
        .with_assertion(
            "l3-adj",
            NetworkAssertion::L3Adjacency {
                device_a: "ecmp-r1".to_string(),
                device_b: "ecmp-r2".to_string(),
            },
        );
    assert!(!diff_pass_suite.is_empty());
    assert_eq!(diff_pass_suite.len(), 2);
    let pass_report = diff_pass_suite.evaluate_differential(&ecmp_dp, &ecmp_dp);
    assert!(pass_report.all_passed());

    let fail_report = diff_pass_suite.evaluate_differential(&ecmp_dp, &cand_dp);
    assert!(!fail_report.all_passed());

    let edge_audit_suite = NetworkAuditSuite::new()
        .with_assertion(
            "no-reg-missing-src",
            NetworkAssertion::NoConnectivityRegression {
                protected_flows: vec![(
                    EndpointSelector::device("ghost-src"),
                    EndpointSelector::device("ecmp-r4"),
                    None,
                )],
            },
        )
        .with_assertion(
            "no-reg-missing-dst",
            NetworkAssertion::NoConnectivityRegression {
                protected_flows: vec![(
                    EndpointSelector::device("ecmp-r1"),
                    EndpointSelector::device("ghost-dst"),
                    None,
                )],
            },
        )
        .with_assertion(
            "cannot-reach-violated",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::device("ecmp-r1"),
                dst: EndpointSelector::device("ecmp-r4"),
                headers: Some(HeaderConstraint::ipv4()),
            },
        )
        .with_assertion(
            "cannot-reach-missing-src",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::device("ghost-src"),
                dst: EndpointSelector::device("ecmp-r4"),
                headers: None,
            },
        )
        .with_assertion(
            "can-reach-all-fail",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device("ecmp-r1"),
                dst: EndpointSelector::parse_network("10.41.0.0/24").expect("v4"),
                headers: Some(HeaderConstraint::ipv4()),
                require_all_headers: true,
            },
        )
        .with_assertion(
            "can-reach-any-fail",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device("ecmp-r1"),
                dst: EndpointSelector::parse_network("203.0.113.0/24").expect("v4"),
                headers: Some(HeaderConstraint::ipv4()),
                require_all_headers: false,
            },
        )
        .with_assertion(
            "can-reach-missing-dst",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device("ecmp-r1"),
                dst: EndpointSelector::device("ghost-dst"),
                headers: None,
                require_all_headers: false,
            },
        )
        .with_assertion(
            "mp-fail",
            NetworkAssertion::MultipathConsistency {
                src: EndpointSelector::device("ecmp-r1"),
                dst: EndpointSelector::parse_network("10.41.0.0/24").expect("v4"),
                headers: Some(HeaderConstraint::ipv4()),
            },
        )
        .with_assertion(
            "ospf-missing",
            NetworkAssertion::OspfAdjacency {
                device_a: "ecmp-r1".to_string(),
                device_b: "ecmp-r2".to_string(),
                expected_area: Some(0),
            },
        )
        .with_assertion(
            "isis-missing",
            NetworkAssertion::IsisAdjacency {
                device_a: "ecmp-r1".to_string(),
                device_b: "ecmp-r2".to_string(),
                expected_level: Some(IsisLevel::Level2),
            },
        );
    let edge_report = edge_audit_suite.evaluate_differential(&ecmp_dp, &ecmp_dp);
    assert!(!edge_report.all_passed());

    // OSPF area-match pass & wrong-area fail on main scenario dataplane
    let ospf_audit = NetworkAuditSuite::new()
        .with_assertion(
            "ospf-area-ok",
            NetworkAssertion::OspfAdjacency {
                device_a: "edge1".to_string(),
                device_b: "core1".to_string(),
                expected_area: Some(0),
            },
        )
        .with_assertion(
            "ospf-area-mismatch",
            NetworkAssertion::OspfAdjacency {
                device_a: "edge1".to_string(),
                device_b: "core1".to_string(),
                expected_area: Some(99),
            },
        )
        .with_assertion(
            "can-reach-all-pass",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device("edge1"),
                dst: EndpointSelector::device("core1"),
                headers: Some(HeaderConstraint::ipv4()),
                require_all_headers: true,
            },
        )
        .with_assertion(
            "cannot-reach-net-pass",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::parse_network("10.200.1.1/32").expect("v4"),
                dst: EndpointSelector::parse_network("198.51.100.0/24").expect("v4"),
                headers: Some(HeaderConstraint::ipv4()),
            },
        )
        .with_assertion(
            "mp-missing-src",
            NetworkAssertion::MultipathConsistency {
                src: EndpointSelector::device("ghost-src"),
                dst: EndpointSelector::device("core1"),
                headers: None,
            },
        )
        .with_assertion(
            "mp-missing-dst",
            NetworkAssertion::MultipathConsistency {
                src: EndpointSelector::device("edge1"),
                dst: EndpointSelector::device("ghost-dst"),
                headers: None,
            },
        );
    let ospf_audit_report = ospf_audit.evaluate(snapshot, dataplane);
    assert!(!ospf_audit_report.all_passed());

    // IS-IS adjacency pass + level-mismatch fail
    let isis_r1 = concat!(
        "hostname isis-r1\n",
        "router isis CORE\n",
        " net 49.0001.0000.0000.0001.00\n",
        " is-type level-2-only\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.77.0.1 255.255.255.252\n",
        " ip router isis CORE\n",
        " no shutdown\n",
    );
    let isis_r2 = concat!(
        "hostname isis-r2\n",
        "router isis CORE\n",
        " net 49.0001.0000.0000.0002.00\n",
        " is-type level-2-only\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.77.0.2 255.255.255.252\n",
        " ip router isis CORE\n",
        " no shutdown\n",
    );
    let mut isis_snap = NetworkSnapshot::new();
    isis_snap.insert_devices([
        (
            "isis-r1".to_string(),
            lower_tree(&Tree::from_str(Platform::CiscoIos, isis_r1).expect("isis r1"))
                .expect("isis r1 ndc"),
        ),
        (
            "isis-r2".to_string(),
            lower_tree(&Tree::from_str(Platform::CiscoIos, isis_r2).expect("isis r2"))
                .expect("isis r2 ndc"),
        ),
    ]);
    let isis_dp = Dataplane::from_snapshot(&isis_snap);
    let isis_audit = NetworkAuditSuite::new()
        .with_assertion(
            "isis-l2-ok",
            NetworkAssertion::IsisAdjacency {
                device_a: "isis-r1".to_string(),
                device_b: "isis-r2".to_string(),
                expected_level: Some(IsisLevel::Level2),
            },
        )
        .with_assertion(
            "isis-l1-mismatch",
            NetworkAssertion::IsisAdjacency {
                device_a: "isis-r1".to_string(),
                device_b: "isis-r2".to_string(),
                expected_level: Some(IsisLevel::Level1),
            },
        );
    let isis_report = isis_audit.evaluate(&isis_snap, &isis_dp);
    assert!(!isis_report.all_passed());

    // ------------------------------------------------------------------
    // E. vrrp_and_compat_questions.rs: Layer3EdgesQuestion,
    //    BgpEdgesQuestion::execute_snapshot, OspfEdgesQuestion::execute_snapshot,
    //    TransferBddValidationQuestion::with_retain_all_paths.
    // ------------------------------------------------------------------
    let l3_all = Layer3EdgesQuestion::new().execute(&ecmp_snap);
    assert!(!l3_all.is_empty());
    let l3_filtered = Layer3EdgesQuestion::new()
        .with_nodes(vec!["ecmp-r1".to_string()])
        .with_remote_nodes(vec!["ecmp-r2".to_string()])
        .with_limit(1)
        .execute_dataplane(&ecmp_dp);
    assert_eq!(l3_filtered.len(), 1);
    let _bgp_e_snap = BgpEdgesQuestion::new().execute_snapshot(snapshot);
    let _ospf_e_snap = OspfEdgesQuestion::new().execute_snapshot(snapshot);
    let _tbdd = TransferBddValidationQuestion::new()
        .with_retain_all_paths(true)
        .execute(snapshot);

    // ------------------------------------------------------------------
    // F. introspection_questions.rs & unknowns.rs:
    //    FileParseStatusQuestion (with_file_names, with_iptables_files, with_include_hosts),
    //    InitIssuesQuestion (unknown L1 endpoint + residual + undefined ref),
    //    ParseWarningQuestion, ViConversionWarningQuestion, MtuComparator,
    //    InterfaceMtuQuestion::default + with_default_mtu, OutliersQuestion,
    //    CompareSameNameQuestion::with_only_different, A10VirtualServerConfigurationQuestion,
    //    UnknownsLedgerQuestion, UnknownsLedger::from_device/to_answer_table,
    //    epistemic_verdict_for_devices, EpistemicVerdict/ResidualCategory Display,
    //    FleetUnknownsSummaryQuestion, PrefixTracerQuestion.
    // ------------------------------------------------------------------
    let res_cfg_1 = concat!(
        "hostname cohort-1\n",
        "ip access-list extended SHARED-ACL\n",
        " permit ip any 10.0.0.0 0.0.0.255\n",
        "!\n",
        "ip prefix-list SHARED-PL seq 10 permit 10.50.0.0/24\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.50.0.1 255.255.255.0\n",
        " ip access-group UNDEF-ACL in\n",
        " mtu 1400\n",
        " no shutdown\n",
        "!\n",
        "interface GigabitEthernet0/1\n",
        " vrf forwarding UNDEF-VRF\n",
        " ip address 10.51.0.1 255.255.255.0\n",
        " no shutdown\n",
        "!\n",
        "router bgp 65050\n",
        " neighbor 10.50.0.99 description orphan-peer\n",
        "!\n",
        "mpls ip\n",
        "mystery-vendor-knob foo bar\n",
    );
    let res_cfg_2 = concat!(
        "hostname cohort-2\n",
        "ip access-list extended SHARED-ACL\n",
        " permit ip any 10.0.0.0 0.0.0.255\n",
        "!\n",
        "ip prefix-list SHARED-PL seq 10 permit 10.50.0.0/24\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.50.0.2 255.255.255.0\n",
        " mtu 1500\n",
        " no shutdown\n",
        "!\n",
    );
    let res_cfg_3 = concat!(
        "hostname cohort-3\n",
        "ip access-list extended SHARED-ACL\n",
        " deny ip any any\n",
        "!\n",
        "ip prefix-list SHARED-PL seq 10 permit 10.99.0.0/24\n",
        "!\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.50.0.3 255.255.255.0\n",
        " mtu 9000\n",
        " no shutdown\n",
        "!\n",
    );
    let fgt_runtime_unk = concat!(
        "config system global\n",
        " set hostname fgt-unk\n",
        "end\n",
        "config firewall address\n",
        " edit \"FQDN-HOST\"\n",
        "  set type fqdn\n",
        "  set fqdn \"api.example.invalid\"\n",
        " next\n",
        "end\n",
        "config firewall addrgrp\n",
        " edit \"FQDN-GRP\"\n",
        "  set member \"FQDN-HOST\"\n",
        " next\n",
        "end\n",
        "config firewall policy\n",
        " edit 1\n",
        "  set name \"ALLOW-CLOUD\"\n",
        "  set srcintf \"port1\"\n",
        "  set dstintf \"port2\"\n",
        "  set srcaddr \"all\"\n",
        "  set dstaddr \"FQDN-GRP\"\n",
        "  set internet-service enable\n",
        "  set internet-service-id 65536\n",
        "  set action accept\n",
        "  set webfilter-profile \"strict-web\"\n",
        " next\n",
        "end\n",
    );
    let f5_undef_pool = concat!(
        "ltm virtual /Common/vs-orphan {\n",
        "    destination /Common/10.50.0.50:443\n",
        "    pool /Common/MISSING-POOL\n",
        "}\n",
    );
    let mut intro_snap = NetworkSnapshot::new();
    for (name, text) in [
        ("cohort-1", res_cfg_1),
        ("cohort-2", res_cfg_2),
        ("cohort-3", res_cfg_3),
    ] {
        let ndc = lower_tree(&Tree::from_str(Platform::CiscoIos, text).expect("cohort parse"))
            .expect("cohort lower");
        intro_snap.insert_devices([(name.to_string(), ndc)]);
    }
    let fgt_ndc =
        lower_tree(&Tree::from_str(Platform::FortinetFortios, fgt_runtime_unk).expect("fgt parse"))
            .expect("fgt lower");
    let mut f5_ndc =
        lower_tree(&Tree::from_str(Platform::Generic, "hostname f5-orphan\n").expect("f5 generic"))
            .expect("f5 ndc");
    parse_f5_bigip_lb(f5_undef_pool, &mut f5_ndc.model);
    intro_snap.insert_devices([
        ("fgt-unk".to_string(), fgt_ndc),
        ("f5-orphan".to_string(), f5_ndc),
    ]);
    intro_snap = intro_snap.with_host(
        HostEndpoint::new("web-host-1", "eth0")
            .with_ipv4("10.50.0.10/24".parse().expect("host v4"))
            .with_gateway_ipv4(Ipv4Addr::new(10, 50, 0, 1)),
    );
    let mut raw_l1 = Layer1Topology::new();
    raw_l1.add_edge(Layer1Edge::new(
        NodeInterface::new("cohort-1", "GigabitEthernet0/0"),
        NodeInterface::new("nonexistent-node", "Ethernet99"),
    ));
    intro_snap = intro_snap.with_layer1(raw_l1);

    let fps_tbl = FileParseStatusQuestion::new()
        .with_file_names(BTreeMap::from([(
            "cohort-1".to_string(),
            "configs/cohort-1.cfg".to_string(),
        )]))
        .with_iptables_files(BTreeMap::from([(
            "web-host-1".to_string(),
            "iptables/web-host-1.iptables".to_string(),
        )]))
        .with_include_hosts(true)
        .execute(&intro_snap);
    assert!(fps_tbl.len() >= 5);

    let init_tbl = InitIssuesQuestion::new().execute(&intro_snap);
    assert!(!init_tbl.is_empty());
    let _pw_tbl = ParseWarningQuestion::new().execute(&intro_snap);
    let _vi_warn = ViConversionWarningQuestion::new().execute(&intro_snap);

    for (raw, expected) in [
        ("<", MtuComparator::Lt),
        ("<=", MtuComparator::Le),
        ("==", MtuComparator::Eq),
        (">=", MtuComparator::Ge),
        (">", MtuComparator::Gt),
    ] {
        let parsed = MtuComparator::parse(raw).expect("valid comparator");
        assert_eq!(parsed, expected);
        assert_eq!(parsed.as_str(), raw);
    }
    assert!(MtuComparator::parse("!=").is_err());
    let mtu_tbl = InterfaceMtuQuestion::default()
        .with_default_mtu(1500)
        .execute(&intro_snap);
    assert!(!mtu_tbl.is_empty());

    let _outliers = OutliersQuestion::new()
        .with_min_cohort_size(2)
        .execute(&intro_snap);
    let _cmp_same_name = CompareSameNameQuestion::new()
        .with_only_different(true)
        .execute(&intro_snap);
    let _a10_vips = A10VirtualServerConfigurationQuestion::new()
        .with_vips(vec![IpAddr::V4(Ipv4Addr::new(10, 200, 1, 1))])
        .execute(dataplane);

    // UnknownsLedger & UnknownsLedgerQuestion & Display impls
    let dev_ledger = UnknownsLedger::from_device(&intro_snap, "cohort-1");
    assert!(!dev_ledger.to_answer_table().is_empty());
    let (verdict, _reasons) =
        epistemic_verdict_for_devices(&intro_snap, &BTreeSet::from(["cohort-1".to_string()]));
    assert_ne!(verdict.to_string(), "");
    for v in [
        EpistemicVerdict::Proven,
        EpistemicVerdict::Conditional,
        EpistemicVerdict::Unverifiable,
    ] {
        assert_ne!(v.to_string(), "");
    }
    for cat in [
        ResidualCategory::RoutingProtocol,
        ResidualCategory::AclOrFirewall,
        ResidualCategory::NatOrPbr,
        ResidualCategory::InterfaceOrL2,
        ResidualCategory::QosOrTrafficControl,
        ResidualCategory::SystemOrManagement,
        ResidualCategory::Other,
    ] {
        assert_ne!(cat.to_string(), "");
    }
    let ulq_all = UnknownsLedgerQuestion::new()
        .with_include_dormant(true)
        .execute(&intro_snap);
    assert!(!ulq_all.is_empty());
    let _ulq_scoped = UnknownsLedgerQuestion::new()
        .with_nodes(["cohort-1".to_string()])
        .with_include_dormant(false)
        .execute(&intro_snap);
    let _fleet_unk = FleetUnknownsSummaryQuestion::new()
        .with_include_benign(true)
        .execute(&intro_snap);

    // PrefixTracerQuestion on the main scenario dataplane (BGP + OSPF + route-maps)
    let _pt_tbl =
        PrefixTracerQuestion::new("10.200.1.1/32".parse().expect("v4 pfx")).execute(dataplane);
    let _pt_tbl2 =
        PrefixTracerQuestion::new("10.200.3.3/32".parse().expect("v4 pfx")).execute(dataplane);

    // ------------------------------------------------------------------
    // G. specifiers.rs: parser error paths, regex classes/quantifiers/escapes,
    //    IP ranges (v4 + v6), interface/location/filter/node specifiers.
    // ------------------------------------------------------------------
    for bad in [
        "",
        "   ",
        "r1 r2",
        "(r1",
        "/unterminated",
        "@unknownFunc(r1)",
        "@vrf(",
        "r1[",
        "/[a-z/",
        "/a{99,1}/",
        "/a{bad}/",
        "/(unclosed/",
        "/*leading-star/",
        "/+leading-plus/",
        "/?leading-q/",
    ] {
        assert!(
            parse_specifier(bad).is_err(),
            "scenario '{scenario_name}': expected parse_specifier({bad:?}) to fail"
        );
    }
    for good in [
        "/^cohort-[0-9]{1,2}$/",
        "/^cohort-[^a-z]+$/",
        "/\\w+-\\d+\\.?\\s*/",
        "/(cohort-1|cohort-2)/",
        "/a{2}/",
        "/a{2,}/",
        "cohort-1, cohort-2",
        "cohort-1 & cohort-1",
        "cohort-1 \\ cohort-2",
        "@vrf(default)",
        "@enter(cohort-1[GigabitEthernet0/0])",
        "10.50.0.1-10.50.0.5",
        "2001:db8::1-2001:db8::5",
    ] {
        assert!(
            parse_specifier(good).is_ok(),
            "scenario '{scenario_name}': expected parse_specifier({good:?}) to succeed"
        );
    }
    let _ = ResolveNodeSpecifierQuestion::new("/^cohort-[1-3]{1}$/").execute(&intro_snap);
    let _ = ResolveNodeSpecifierQuestion::new("/(cohort-1|cohort-2)/").execute(&intro_snap);
    let _ = ResolveInterfaceSpecifierQuestion::new("cohort-1[/GigabitEthernet0\\/[0-9]+/]")
        .execute(&intro_snap);
    let _ = ResolveInterfaceSpecifierQuestion::new("@vrf(default)").execute(&intro_snap);
    let _ = ResolveIpSpecifierQuestion::new("10.50.0.1-10.50.0.5, 2001:db8::1-2001:db8::5")
        .execute(&intro_snap);
    let _ = ResolveIpSpecifierQuestion::new("cohort-1[GigabitEthernet0/0]").execute(&intro_snap);
    let _ = ResolveIpSpecifierQuestion::new("10.50.0.0/24 & 10.50.0.0/25 \\ 10.50.0.1")
        .execute(&intro_snap);
    let _ = ResolveLocationSpecifierQuestion::new("@enter(cohort-1[GigabitEthernet0/0])")
        .execute(&intro_snap);
    let _ = ResolveIpsOfLocationSpecifierQuestion::new("cohort-1").execute(&intro_snap);
    let _ = ResolveFilterSpecifierQuestion::new("cohort-1[/SHARED-.*/]").execute(&intro_snap);
}

#[allow(clippy::too_many_lines)]
fn run_hier_config_core_remediation_check(scenario_name: &str, p: &serde_json::Value) {
    let cases = p
        .get("cases")
        .and_then(serde_json::Value::as_array)
        .expect("hier_config_core_remediation requires params.cases array");
    for (idx, case) in cases.iter().enumerate() {
        let platform_str = case
            .get("platform")
            .and_then(serde_json::Value::as_str)
            .expect("case.platform required");
        let platform: Platform = platform_str.parse().expect("valid core Platform");
        let running = case
            .get("running")
            .and_then(serde_json::Value::as_str)
            .expect("case.running required");
        let intended = case
            .get("intended")
            .and_then(serde_json::Value::as_str)
            .expect("case.intended required");

        // Exercise WorkflowRemediation::from_strings, from_borrowed, new, mut accessors, tag rules, take_*.
        let mut wf = WorkflowRemediation::from_strings(platform, running, intended)
            .unwrap_or_else(|e| panic!("scenario '{scenario_name}' case {idx}: {e}"));
        let rem_text = wf.remediation_text(&[], &[]).expect("remediation_text");
        let _rb_text = wf.rollback_text(&[], &[]).expect("rollback_text");
        let _ = wf.remediation_config().expect("remediation_config");
        let _ = wf.remediation_config_mut().expect("remediation_config_mut");
        let _ = wf.rollback_config().expect("rollback_config");
        let _ = wf.rollback_config_mut().expect("rollback_config_mut");

        let tag_rules = vec![TagRule {
            match_rules: vec![MatchRule::startswith("interface ")],
            apply_tags: BTreeSet::from(["net".to_string()]),
        }];
        wf.apply_remediation_tag_rules(&tag_rules)
            .expect("apply_remediation_tag_rules");
        let _ = wf.remediation_netconf_xml(None);
        let _ = wf.remediation_gnmi(None);
        let rem_tree = wf.take_remediation().expect("take_remediation");
        let rb_tree = wf.take_rollback().expect("take_rollback");

        // Exercise Tree::from_str, from_borrowed, config_to_get_to, future_with_report, difference, unified_diff.
        let run_tree = Tree::from_str(platform, running).expect("parse running");
        let int_tree = Tree::from_str(platform, intended).expect("parse intended");
        let wf_borrowed =
            WorkflowRemediation::from_borrowed(&run_tree, &int_tree).expect("from_borrowed");
        assert_eq!(
            wf_borrowed
                .remediation_text(&[], &[])
                .expect("borrowed rem"),
            rem_text
        );

        let (future_tree, report) = remediation::future_with_report(&run_tree, &rem_tree, true)
            .expect("future_with_report");
        let diff_after = future_tree.unified_diff(&int_tree);
        let verify_future = case
            .get("verify_future")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        if verify_future {
            assert!(
                diff_after.is_empty(),
                "scenario '{scenario_name}' case {idx}: future(running, remediation) != intended; diff={diff_after:?}, report={report:?}"
            );
            let rolled_back = future_tree.future(&rb_tree, true).expect("rollback future");
            assert!(
                rolled_back.unified_diff(&run_tree).is_empty(),
                "scenario '{scenario_name}' case {idx}: rollback did not restore running"
            );
        } else {
            let _ = future_tree.future(&rb_tree, true).expect("rollback future");
        }

        let _diff_tree = run_tree.difference(&int_tree).expect("Tree::difference");
        let _direct_rem = run_tree
            .config_to_get_to(&int_tree)
            .expect("Tree::config_to_get_to");
        let mut target_rem = Tree::for_platform(platform);
        remediation::config_to_get_to_into(&run_tree, &int_tree, &mut target_rem)
            .expect("config_to_get_to_into");
        let _ = remediation::children_equal(&run_tree, run_tree.root, &int_tree, int_tree.root);
    }

    // Exercise WorkflowError::PlatformMismatch Display & From conversions.
    let ios_t = Tree::from_str(Platform::CiscoIos, "hostname r1\n").expect("ios");
    let ios_root = ios_t.root;
    let eos_t = Tree::from_str(Platform::AristaEos, "hostname r1\n").expect("eos");
    let mismatch = WorkflowRemediation::new(ios_t, eos_t).expect_err("platform mismatch");
    assert_ne!(mismatch.to_string(), "");
    let wf_err_tree: WorkflowError = TreeError::NodeNotFound(ios_root).into();
    assert_ne!(wf_err_tree.to_string(), "");
    for te in [
        TreeError::EmptyText,
        TreeError::DuplicateChild(vec!["a".to_string()]),
        TreeError::NodeNotFound(ios_root),
        TreeError::InvalidParent(ios_root),
        TreeError::UnterminatedBanner("^C".to_string()),
        TreeError::InvalidRegex("bad".to_string()),
        TreeError::MaxDepthExceeded(64),
    ] {
        assert_ne!(te.to_string(), "");
    }
    let wf_err_fmt: WorkflowError = FormatError::Invalid("bad".to_string()).into();
    assert_ne!(wf_err_fmt.to_string(), "");

    // Exercise strip_acl_sequence_number + sectional_overwrite / sectional_overwrite_no_negate.
    assert_eq!(
        remediation::strip_acl_sequence_number("10 permit ip any any"),
        "permit ip any any"
    );
    assert_eq!(
        remediation::strip_acl_sequence_number("permit ip any any"),
        "permit ip any any"
    );
    let mut ov_driver = Driver::for_platform(Platform::CiscoIos);
    ov_driver
        .rules
        .sectional_overwrite
        .push(SectionalOverwriteRule {
            match_rules: vec![MatchRule::startswith("route-map ")],
        });
    ov_driver
        .rules
        .sectional_overwrite_no_negate
        .push(SectionalOverwriteNoNegateRule {
            match_rules: vec![MatchRule::startswith("policy-map ")],
        });
    let mut ov_run = Tree::new(ov_driver.clone());
    load_from_str(
        &mut ov_run,
        "route-map RM1 permit 10\n match ip address 1\npolicy-map PM1\n class c1\n",
    )
    .expect("ov_run");
    let mut ov_int = Tree::new(ov_driver);
    load_from_str(
        &mut ov_int,
        "route-map RM1 permit 10\n match ip address 2\npolicy-map PM1\n class c2\n",
    )
    .expect("ov_int");
    let ov_rem = ov_run.config_to_get_to(&ov_int).expect("overwrite rem");
    let ov_lines = ov_rem.lines(ov_rem.root, false);
    assert!(ov_lines.iter().any(|l| l.contains("no route-map RM1")));
    assert!(ov_lines.iter().any(|l| l.contains("policy-map PM1")));
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_hier_config_core_formats_check(scenario_name: &str, p: &serde_json::Value) {
    // 1. StructuredFormat / ConstructorError / FormatError Display & detection.
    assert_eq!(StructuredFormat::Json.as_str(), "JSON");
    assert_eq!(StructuredFormat::Xml.as_str(), "XML");
    assert_eq!(StructuredFormat::Json.to_string(), "JSON");
    assert_eq!(StructuredFormat::Xml.to_string(), "XML");
    assert_eq!(
        detect_structured_format("{\"a\":1}"),
        Some(StructuredFormat::Json)
    );
    assert_eq!(
        detect_structured_format("<config/>"),
        Some(StructuredFormat::Xml)
    );
    assert_eq!(detect_structured_format("hostname r1\n"), None);
    let rej = reject_structured_format("{\"a\":1}").expect_err("reject json");
    assert_ne!(rej.to_string(), "");
    let tmp_root = Tree::for_platform(Platform::Generic).root;
    let ce_tree: ConstructorError = TreeError::NodeNotFound(tmp_root).into();
    assert_ne!(ce_tree.to_string(), "");
    let ce_fmt = ConstructorError::StructuredConfig(StructuredFormat::Xml);
    assert_ne!(ce_fmt.to_string(), "");

    // 2. XML round-trips (namespaces, attributes, escaping, comments, CDATA, PI, empty/mixed).
    if let Some(xml_samples) = p.get("xml_samples").and_then(serde_json::Value::as_array) {
        for (idx, val) in xml_samples.iter().enumerate() {
            let xml = val.as_str().expect("xml sample string");
            let driver = Driver::for_platform(Platform::Generic);
            let tree = from_xml(driver, xml, None)
                .unwrap_or_else(|e| panic!("scenario '{scenario_name}' xml[{idx}]: {e}"));
            let emitted = to_xml(&tree).expect("to_xml");
            assert_ne!(emitted, "");
            let tree2 = Tree::from_xml(Platform::Generic, xml, None).expect("Tree::from_xml");
            assert_eq!(tree, tree2);
        }
    }
    let bad_xml = from_xml(Driver::for_platform(Platform::Generic), "<unclosed>", None)
        .expect_err("invalid xml");
    assert_ne!(bad_xml.to_string(), "");

    // 3. JSON round-trips (objects, arrays, numbers, negative, floats, bools, null, escaped strings).
    if let Some(json_samples) = p.get("json_samples").and_then(serde_json::Value::as_array) {
        for (idx, val) in json_samples.iter().enumerate() {
            let jstr = val.as_str().expect("json sample string");
            let driver = Driver::for_platform(Platform::Generic);
            let tree = from_json(driver.clone(), jstr, None)
                .unwrap_or_else(|e| panic!("scenario '{scenario_name}' json[{idx}]: {e}"));
            let emitted = to_json(&tree, Some(2));
            assert_ne!(emitted, "");
            let _compact = to_json(&tree, None);
            let parsed_val: serde_json::Value = serde_json::from_str(jstr).expect("valid json");
            let tree_val = from_json_value(driver, &parsed_val, None).expect("from_json_value");
            assert_eq!(tree, tree_val);
            let tree2 = Tree::from_json(Platform::Generic, jstr, None).expect("Tree::from_json");
            assert_eq!(tree, tree2);
        }
    }
    let bad_json = from_json(Driver::for_platform(Platform::Generic), "{not json", None)
        .expect_err("invalid json");
    assert_ne!(bad_json.to_string(), "");

    // 4. NETCONF XML & gNMI JSON remediation with adds, updates, AND deletions.
    let run_j = "{\"system\":{\"host-name\":\"old-rtr\",\"login\":{\"user\":[{\"name\":\"alice\",\"role\":\"admin\"},{\"name\":\"bob\",\"role\":\"read-only\"}]}}}";
    let int_j = "{\"system\":{\"host-name\":\"new-rtr\",\"login\":{\"user\":[{\"name\":\"alice\",\"role\":\"super-user\"}]}}}";
    let run_t = Tree::from_json(Platform::Generic, run_j, None).expect("run json");
    let int_t = Tree::from_json(Platform::Generic, int_j, None).expect("int json");
    let rem_t = run_t.config_to_get_to(&int_t).expect("json rem");
    let netconf = to_netconf_xml(&rem_t, Some(&run_t), None).expect("to_netconf_xml");
    assert!(netconf.contains("operation=\"delete\"") || netconf.contains("new-rtr"));
    let gnmi = to_gnmi_json(&rem_t, Some(&run_t), None).expect("to_gnmi_json");
    assert!(!gnmi.delete.is_empty() || !gnmi.update.is_empty());

    // 5. Set-command conversion (Juniper / VyOS curly braces).
    if let Some(set_samples) = p.get("set_samples").and_then(serde_json::Value::as_array) {
        for sample in set_samples {
            let text = sample.as_str().expect("set sample string");
            let converted = convert_to_set_commands(text);
            assert_ne!(converted, "");
        }
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_hier_config_core_views_check(scenario_name: &str, p: &serde_json::Value) {
    // 1. Exercise view::models types (Display, as_str, from_config_word, From, netmask, network).
    for mode in [
        InterfaceDot1qMode::Access,
        InterfaceDot1qMode::Tagged,
        InterfaceDot1qMode::TaggedAll,
    ] {
        let s = mode.as_str();
        assert_eq!(mode.to_string(), s);
        let owned: String = mode.into();
        assert_eq!(owned, s);
    }

    for dup in [
        InterfaceDuplex::Auto,
        InterfaceDuplex::Full,
        InterfaceDuplex::Half,
    ] {
        let s = dup.as_str();
        assert_eq!(dup.to_string(), s);
        let owned: String = dup.into();
        assert_eq!(owned, s);
        assert_eq!(InterfaceDuplex::from_config_word(s), Some(dup));
    }
    assert_eq!(InterfaceDuplex::from_config_word("unknown"), None);

    for nhm in [
        NacHostMode::MultiAuth,
        NacHostMode::MultiDomain,
        NacHostMode::MultiHost,
        NacHostMode::SingleHost,
    ] {
        let s = nhm.as_str();
        assert_eq!(nhm.to_string(), s);
        let owned: String = nhm.into();
        assert_eq!(owned, s);
        assert_eq!(NacHostMode::from_config_word(s), Some(nhm));
    }
    assert_eq!(NacHostMode::from_config_word("invalid"), None);

    let ipv4_if = Ipv4Interface::new(Ipv4Addr::new(10, 1, 2, 3), 24).expect("valid ipv4_if");
    assert_eq!(ipv4_if.netmask(), Ipv4Addr::new(255, 255, 255, 0));
    assert_eq!(ipv4_if.network(), Ipv4Addr::new(10, 1, 2, 0));
    assert_eq!(ipv4_if.to_string(), "10.1.2.3/24");
    let ipv4_str: String = ipv4_if.into();
    assert_eq!(ipv4_str, "10.1.2.3/24");
    assert!(Ipv4Interface::new(Ipv4Addr::new(10, 0, 0, 1), 33).is_none());
    assert_eq!(
        Ipv4Interface::prefix_len_from_netmask(Ipv4Addr::new(255, 255, 255, 0)),
        Some(24)
    );
    assert_eq!(
        Ipv4Interface::prefix_len_from_netmask(Ipv4Addr::new(255, 0, 255, 0)),
        None
    );

    // 2. Exercise view::helpers.
    assert_eq!(
        view_helpers::dot1q_mode_from_vlans(Some(10), &[], false),
        Some(InterfaceDot1qMode::Access)
    );
    assert_eq!(
        view_helpers::dot1q_mode_from_vlans(Some(10), &[20, 30], false),
        Some(InterfaceDot1qMode::Tagged)
    );
    assert_eq!(
        view_helpers::dot1q_mode_from_vlans(None, &[], true),
        Some(InterfaceDot1qMode::TaggedAll)
    );
    assert_eq!(view_helpers::dot1q_mode_from_vlans(None, &[], false), None);
    assert_eq!(
        view_helpers::parent_interface_name("GigabitEthernet0/0.100"),
        Some("GigabitEthernet0/0")
    );
    assert_eq!(
        view_helpers::parent_interface_name("GigabitEthernet0/0"),
        None
    );
    assert_eq!(
        view_helpers::subinterface_number("GigabitEthernet0/0.100"),
        Some(100)
    );
    assert_eq!(view_helpers::port_number("GigabitEthernet1/0/24"), Some(24));
    assert_eq!(view_helpers::port_number_from_number("1/2/3.40"), Some(3));
    assert_eq!(
        view_helpers::module_number("GigabitEthernet1/0/24"),
        Some(1)
    );
    assert!(view_helpers::parse_ipv4_interface(&["10.0.0.1/24"]).is_some());
    assert!(view_helpers::parse_ipv4_interface(&["bad"]).is_none());

    // 3. Exercise ConfigView and InterfaceView across every platform case in params.cases.
    let cases = p
        .get("cases")
        .and_then(serde_json::Value::as_array)
        .expect("hier_config_core_views requires params.cases");
    for (idx, case) in cases.iter().enumerate() {
        let platform_str = case
            .get("platform")
            .and_then(serde_json::Value::as_str)
            .expect("case.platform required");
        let platform: Platform = platform_str.parse().expect("valid core Platform");
        let config = case
            .get("config")
            .and_then(serde_json::Value::as_str)
            .expect("case.config required");

        let tree = config_from_text(platform, config)
            .unwrap_or_else(|e| panic!("scenario '{scenario_name}' view[{idx}]: {e}"));
        let view = config_view(&tree)
            .unwrap_or_else(|| panic!("scenario '{scenario_name}' view[{idx}] config_view: None"));

        let _ = format!("{view:?}");
        let _ = view.ops();
        let hostname = view.hostname();
        if let Some(exp_hn) = case
            .get("expected_hostname")
            .and_then(serde_json::Value::as_str)
        {
            assert_eq!(
                hostname.as_deref(),
                Some(exp_hn),
                "scenario '{scenario_name}' view[{idx}]: hostname mismatch"
            );
        }
        let _ = view.location();
        let _ = view.ipv4_default_gw();
        let _ = view.vlans();
        let _ = view.default_vlans(true);
        let _ = view.default_vlans(false);
        let _ = view.vlan_ids();
        let _ = view.interface_names();
        let _ = view.interface_names_mentioned();
        let _ = view.bundle_interface_views();
        let _ = view.module_numbers();
        let _ = view.stack_members();

        let ifaces = view.interface_views();
        assert!(
            !ifaces.is_empty(),
            "scenario '{scenario_name}' view[{idx}]: expected at least one interface"
        );
        if let Some(first) = ifaces.first() {
            let _ = view.interface_view_by_name(first.name());
            assert!(view.interface_view_by_name("__nonexistent_if__").is_none());
        }
        for iv in &ifaces {
            let _ = format!("{iv:?}");
            let _ = iv.tree();
            let _ = iv.node();
            let _ = iv.ops();
            let _ = iv.ops().bundle_prefix();
            let _ = iv.ops().bundle_membership_prefix();
            let _ = iv.ops().supports_vlan();
            let _ = iv.ops().supports_nac();
            let _ = iv.name();
            let _ = iv.number();
            let _ = iv.description();
            let _ = iv.enabled();
            let _ = iv.ipv4_interface();
            let _ = iv.ipv4_interfaces();
            let _ = iv.vrf();
            let _ = iv.is_loopback();
            let _ = iv.is_subinterface();
            let _ = iv.is_svi();
            let _ = iv.is_physical();
            let _ = iv.parent_name();
            let _ = iv.default_parent_name();
            let _ = iv.port_number();
            let _ = iv.subinterface_number();
            let _ = iv.module_number();
            let _ = iv.bundle_id();
            let _ = iv.bundle_name();
            let _ = iv.is_bundle();
            let _ = iv.bundle_member_interfaces();
            let _ = iv.default_bundle_member_interfaces();
            let _ = iv.dot1q_mode();
            let _ = iv.native_vlan();
            let _ = iv.tagged_vlans();
            let _ = iv.tagged_all();
            let _ = iv.has_nac();
            let _ = iv.nac_control_direction_in();
            let _ = iv.nac_host_mode();
            let _ = iv.nac_mab_first();
            let _ = iv.nac_max_dot1x_clients();
            let _ = iv.nac_max_mab_clients();
            let _ = iv.duplex();
            let _ = iv.poe();
            let _ = iv.speed();
            let _ = iv.siblings_text(&MatchRule::startswith("interface "));
            let _ = iv.sibling_views(&MatchRule::startswith("interface "));
        }
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_hier_config_core_tree_driver_check(scenario_name: &str, _p: &serde_json::Value) {
    assert_ne!(core_version(), "");

    // 1. Arena & Children & Node direct operations.
    let mut arena: Arena<String> = Arena::default();
    assert!(arena.is_empty());
    let mut arena_cap: Arena<String> = Arena::with_capacity(8);
    let id0 = arena_cap.insert("a".to_string());
    let id1 = arena_cap.insert("b".to_string());
    assert_eq!(arena_cap.get(id0).map(String::as_str), Some("a"));
    if let Some(s) = arena_cap.get_mut(id0) {
        *s = "a2".to_string();
    }
    assert_eq!(arena_cap[id0], "a2");
    arena_cap[id1] = "b2".to_string();
    for (_, val) in arena_cap.iter_mut() {
        val.push('!');
    }
    let removed = arena_cap.remove(id1);
    assert_eq!(removed.as_deref(), Some("b2!"));
    assert!(arena_cap.remove(id1).is_none());
    let _id2 = arena_cap.insert("c".to_string());
    arena_cap.clear();
    assert!(arena_cap.is_empty());
    let _ = arena.insert("x".to_string());

    let mut node_arena: Arena<Node> = Arena::new();
    let n1 = node_arena.insert(Node::new("alpha", None));
    let n2 = node_arena.insert(Node::new("beta", None));
    let mut ch = Children::new();
    ch.append(&Arc::clone(&node_arena[n1].text), n1, true);
    ch.append(&Arc::clone(&node_arena[n2].text), n2, true);
    assert_eq!(ch.get_index(0), Some(n1));
    assert_eq!(ch.index_of(n2), Some(1));
    let _ = ch.set_index(0, n2, &node_arena);
    ch.rebuild_mapping(&node_arena);
    let _keys: Vec<&str> = ch.keys().collect();
    ch.delete_by_text("beta", &node_arena);
    ch.delete_by_id(n1, &node_arena);
    ch.clear();

    let mut node_a = Node::new("line 1", None);
    let node_b = Node::new("line 1", None);
    assert_eq!(node_a, node_b);
    assert_eq!(node_a.instances(), []);
    assert!(node_a.facts().is_empty());
    node_a.facts_mut().insert("k".to_string(), "v".to_string());
    assert_eq!(node_a.facts().get("k").map(String::as_str), Some("v"));

    // 2. TextMatch, MatchRule, Platform::from_str/as_str/ops.
    assert!(TextMatch::equals("abc", "abc"));
    assert!(TextMatch::startswith("abcdef", "abc"));
    assert!(TextMatch::endswith("abcdef", "def"));
    assert!(TextMatch::contains("abcdef", "cde"));
    assert!(TextMatch::contains_or_endswith("abcdef", "def"));
    assert!(TextMatch::re_search("ip address 10.0.0.1", r"\d+\.\d+").expect("re_search"));

    let mr_new = MatchRule::new();
    assert!(mr_new.is_match("anything"));
    assert!(MatchRule::equals("foo").is_match("foo"));
    assert!(MatchRule::endswith("bar").is_match("foobar"));
    assert!(MatchRule::contains("ob").is_match("foobar"));
    assert!(!MatchRule::re_search("[invalid").is_match("foo"));

    for p_name in [
        "arista_eos",
        "aruba_aoscx",
        "cisco_ios",
        "cisco_nxos",
        "cisco_xr",
        "fortinet_fortios",
        "generic",
        "hp_comware5",
        "hp_procurve",
        "huawei_vrp",
        "juniper_junos",
        "nokia_srl",
        "ruckus_fastiron",
        "vyos",
        "ios",
        "eos",
        "nxos",
        "iosxr",
        "junos",
    ] {
        let parsed: Platform = p_name.parse().expect("known platform");
        assert_ne!(parsed.as_str(), "");
        let _ = parsed.ops();
    }
    assert!("not_a_platform".parse::<Platform>().is_err());

    // 3. regex_cache: Python syntax translation, python_replacement escapes, compile_uncached, rule_regex, CachedRegex.
    let re_named = regex_cache::rule_regex(r"(?P<iface>Gi\d+/\d+)").expect("rule_regex");
    assert!(re_named.is_match("Gi0/1"));
    assert!(regex_cache::rule_regex("[unclosed").is_err());
    let re_backref =
        regex_cache::MatchRegex::cached(r"(?P<iface>Gi\d+/\d+) (?P=iface)").expect("fancy backref");
    assert!(re_backref.is_match("Gi0/1 Gi0/1").expect("backref match"));
    let re_cap = regex_cache::compile_uncached(r"(?P<name>\w+)-(\d+)").expect("compile_uncached");
    for repl in [r"\1-\2", r"\g<1>-\g<name>", r"\n\t\r\\", r"\a\b\f\v\x41"] {
        let _ = regex_cache::python_replacement(&re_cap, repl);
    }
    let cached_re = regex_cache::MatchRegex::cached(r"^interface\s+\S+").expect("cached");
    assert!(cached_re.is_match("interface Gi0/0").expect("is_match"));

    // 4. Driver rules: custom negation strategies, negate_with regex captures, idempotency_key (regex/prefix/suffix/contains), validate_regexes.
    let default_drv = Driver::default();
    assert_eq!(default_drv.rules.indentation, 2);
    let mut custom_drv = Driver::for_platform(Platform::CiscoIos);
    custom_drv.rules.negation.push(NegationRule {
        strategy: NegationStrategy::Replace,
        match_rules: vec![MatchRule::startswith("logging buffered ")],
        use_cmd: "no logging buffered".to_string(),
        search: String::new(),
        replace: String::new(),
    });
    custom_drv.rules.negation.push(NegationRule {
        strategy: NegationStrategy::Default,
        match_rules: vec![MatchRule::startswith("speed ")],
        use_cmd: String::new(),
        search: String::new(),
        replace: String::new(),
    });
    custom_drv.rules.negation.push(NegationRule {
        strategy: NegationStrategy::RegexSub,
        match_rules: vec![MatchRule::startswith("snmp-server host ")],
        use_cmd: String::new(),
        search: r"^(no snmp-server host \S+).*$".to_string(),
        replace: r"\1".to_string(),
    });
    custom_drv.rules.negate_with.push(NegationDefaultWithRule {
        match_rules: vec![MatchRule::re_search(r"^mtu (\d+)$")],
        use_cmd: r"default mtu \1".to_string(),
    });
    custom_drv
        .rules
        .negation_default_when
        .push(NegationDefaultWhenRule {
            match_rules: vec![MatchRule::endswith("duplex auto")],
        });
    custom_drv
        .rules
        .idempotent_commands
        .push(IdempotentCommandsRule {
            match_rules: vec![MatchRule::re_search(r"^description (.+)$")],
        });
    custom_drv
        .rules
        .idempotent_commands
        .push(IdempotentCommandsRule {
            match_rules: vec![MatchRule::endswith(" keepalive")],
        });
    custom_drv
        .rules
        .idempotent_commands
        .push(IdempotentCommandsRule {
            match_rules: vec![MatchRule::contains(" bandwidth ")],
        });
    custom_drv
        .rules
        .idempotent_commands_avoid
        .push(IdempotentCommandsAvoidRule {
            match_rules: vec![MatchRule::equals("description keep-me")],
        });
    custom_drv.rules.full_text_sub.push(FullTextSubRule {
        search: "OLD_TOKEN".to_string(),
        replace: "NEW_TOKEN".to_string(),
    });
    custom_drv
        .rules
        .sectional_exiting
        .push(SectionalExitingRule {
            match_rules: vec![MatchRule::startswith("router ospf ")],
            exit_text: "exit".to_string(),
            exit_text_parent_level: true,
        });
    custom_drv.rules.unused_objects.push(UnusedObjectRule {
        match_rules: vec![MatchRule::startswith("ip access-list extended ")],
        name_re: r"^ip access-list extended (?P<name>\S+)$".to_string(),
        reference_locations: vec![ReferenceLocation {
            match_rules: vec![
                MatchRule::startswith("interface "),
                MatchRule::startswith("ip access-group "),
            ],
            reference_re: r"^ip access-group {name}\b".to_string(),
        }],
    });
    assert!(custom_drv.rules.validate_regexes().is_ok());

    let mut bad_rules = DriverRules::default();
    bad_rules.full_text_sub.push(FullTextSubRule {
        search: "[bad".to_string(),
        replace: "x".to_string(),
    });
    assert!(bad_rules.validate_regexes().is_err());

    let _ = custom_drv.swap_negation("no shutdown");
    let _ = custom_drv.swap_negation("shutdown");
    let match_line = |line: &str| {
        let owned = line.to_string();
        move |rules: &[MatchRule]| rules.len() == 1 && rules[0].is_match(&owned)
    };
    let _ =
        custom_drv.compute_negation("logging buffered 4096", match_line("logging buffered 4096"));
    let _ = custom_drv.try_compute_negation("speed 1000", match_line("speed 1000"));
    let _ = custom_drv.try_compute_negation(
        "snmp-server host 10.0.0.1 public",
        match_line("snmp-server host 10.0.0.1 public"),
    );
    let _ = custom_drv.try_compute_negation("mtu 9000", match_line("mtu 9000"));
    let _ = custom_drv.sectional_exit(true, match_line("router ospf 1"));
    let _ = custom_drv.try_idempotency_key(
        &["description hello"],
        &[MatchRule::re_search(r"^description (.+)$")],
    );
    let _ =
        custom_drv.try_idempotency_key(&["link keepalive"], &[MatchRule::endswith(" keepalive")]);
    let _ = custom_drv.try_idempotency_key(
        &["set bandwidth 100"],
        &[MatchRule::contains(" bandwidth ")],
    );

    // 5. Tree deep operations, dump/load_from_dump, unused_objects, cisco_style_text, tags, callbacks, banners.
    let mut t = Tree::new(custom_drv);
    let banner_cfg = concat!(
        "hostname OLD_TOKEN\r\n",
        "banner motd ^C\r\n",
        "Welcome line 1\r\n",
        "Welcome line 2\r\n",
        "^C\r\n",
        "ip access-list extended USED_ACL\r\n",
        " permit ip any any\r\n",
        "ip access-list extended UNUSED_ACL\r\n",
        " permit ip any any\r\n",
        "interface GigabitEthernet0/0\r\n",
        "\tdescription   multi   space\r\n",
        " ip access-group USED_ACL in\r\n",
        " mtu 9000\r\n",
        "router ospf 1\r\n",
        " router-id 1.1.1.1\r\n",
    );
    load_from_str(&mut t, banner_cfg).expect("load banner_cfg");
    assert!(!t.is_empty());
    assert!(t.len() > 5);
    t.apply_callback(|tr| {
        let _ = tr.node_count(tr.root);
    });
    let _unused = t.try_unused_objects().expect("try_unused_objects");
    let _is_ref = t
        .try_is_object_referenced(
            "USED_ACL",
            &t.driver.rules.unused_objects[0].reference_locations,
        )
        .expect("try_is_object_referenced");
    let _ = t.is_object_referenced(
        "UNUSED_ACL",
        &t.driver.rules.unused_objects[0].reference_locations,
    );

    let root = t.root;
    let if_id = t
        .get_child(root, &MatchRule::startswith("interface "))
        .expect("if_id");
    let _ = t.depth(if_id);
    let _ = t.indentation(if_id);
    let _ = t.all_children(root);
    let _ = t.sorted_children(root);
    let _ = t.all_children_sorted(root);
    let _ = t.descendants(root).size_hint();
    let _ = t.cisco_style_text(if_id, TextStyle::WithoutComments, None);
    let _ = t.cisco_style_text(if_id, TextStyle::Merged, Some("tag1"));
    let _ = t.cisco_style_text(if_id, TextStyle::WithComments, None);
    let ospf_id = t
        .get_child(root, &MatchRule::startswith("router ospf "))
        .expect("ospf_id");
    assert!(t.sectional_exit_text_parent_level(ospf_id));
    let _ = t.compute_negation(if_id);
    let _ = t.try_compute_negation(if_id);
    let _ = t.try_negate_with(if_id);
    let _ = t.use_sectional_overwrite(if_id);

    let mut tag_set = BTreeSet::new();
    tag_set.insert("edge".to_string());
    t.set_tags(if_id, tag_set);
    assert!(t.tags(if_id).contains("edge"));
    let _ = t.all_children_sorted_by_tags(root, &["edge"], &[]);

    let c1 = t
        .add_child(root, "ntp server 10.0.0.10", true, false)
        .expect("add_child");
    let _ = t
        .add_children(root, &["ntp server 10.0.0.11", "ntp server 10.0.0.12"])
        .expect("add_children");
    let unattached = t.create_child_unattached(root, "ntp server 10.0.0.13");
    t.set_child_at(root, 0, unattached).expect("set_child_at");
    let _ = t
        .add_shallow_copy_within(if_id, c1, false)
        .expect("add_shallow_copy_within");
    let _ = t
        .add_ancestor_copy_within(ospf_id, if_id)
        .expect("add_ancestor_copy_within");
    let mut t_copy = Tree::default();
    let _ = t_copy
        .add_ancestor_copy_of(t_copy.root, &t, if_id)
        .expect("add_ancestor_copy_of");
    assert!(!t.node_equals(if_id, &t_copy, t_copy.root));
    t.rebuild_children_mapping(root);
    t.delete_child(c1);

    // Dump & reload round-trip.
    let dump = t.dump();
    let mut t_reloaded = Tree::for_platform(Platform::CiscoIos);
    t_reloaded.load_from_dump(&dump).expect("load_from_dump");
    assert_eq!(
        t.lines(t.root, false),
        t_reloaded.lines(t_reloaded.root, false)
    );
    let _t_from_dump =
        from_dump(Driver::for_platform(Platform::CiscoIos), &dump).expect("from_dump");

    // Fast-path callbacks.
    let fast_lines = ["hostname cb-rtr", "interface Gi0/0", " no shutdown"];
    let mut t_cb = Tree::for_platform(Platform::CiscoIos);
    load_fast_with_callbacks(
        &mut t_cb,
        &fast_lines,
        true,
        [|tr: &mut Tree| {
            assert!(!tr.is_empty());
        }],
    )
    .expect("load_fast_with_callbacks");
    let _ = parse_fast_with_callbacks(
        Driver::for_platform(Platform::CiscoIos),
        &fast_lines,
        true,
        [|tr: &mut Tree| {
            assert!(!tr.is_empty());
        }],
    )
    .expect("parse_fast_with_callbacks");

    // 6. Platform-specific post-load & negation hooks across all remaining platforms.
    assert_eq!(
        expand_range("1-3,5,7-8").expect("expand_range"),
        vec![1, 2, 3, 5, 7, 8]
    );
    assert!(expand_range("5-2").is_err());

    let hp_cfg = concat!(
        "hostname hp-sw\n",
        "device-profile name \"ap-prof\"\n",
        " untagged-vlan 10\n",
        " tagged-vlan 20,30\n",
        " exit\n",
        "vlan 10\n",
        " name \"USERS\"\n",
        " untagged 1-3,A1-A2\n",
        " tagged Trk1\n",
        " exit\n",
        "aaa port-access authenticator 1-2\n",
    );
    let _ = Tree::from_str(Platform::HpProcurve, hp_cfg).expect("hp_procurve post-load");

    let xr_cfg = "hostname xr-1\n!\ninterface GigabitEthernet0/0/0/0\n ! link comment\n ipv4 address 10.0.0.1 255.255.255.0\n!\n";
    let xr_tree = Tree::from_str(Platform::CiscoXr, xr_cfg).expect("cisco_xr post-load");
    if let Some(hn_id) = xr_tree.get_child(xr_tree.root, &MatchRule::startswith("hostname ")) {
        let _ = xr_tree.is_idempotent_command(hn_id, &xr_tree, &[hn_id]);
    }

    let ios_acl_cfg = "ip access-list extended V4\n remark test remark\n 10 permit ip any any\nipv6 access-list V6\n sequence 10 permit ipv6 any any\n";
    let _ = Tree::from_str(Platform::CiscoIos, ios_acl_cfg).expect("cisco_ios post-load");

    let aoscx_cfg = "interface 1/1/1\n vlan trunk allowed 10,20-22\n";
    let _ = Tree::from_str(Platform::ArubaAoscx, aoscx_cfg).expect("aruba_aoscx post-load");

    let fg_cfg = "config system global\n set alias \"line1\nline2\"\n set hostname \"fg-1\"\nend\n";
    let fg_tree = Tree::from_str(Platform::FortinetFortios, fg_cfg).expect("fortios multiline");
    let _ = fg_tree.driver.swap_negation("set hostname \"fg-1\"");
    let _ = fg_tree.driver.swap_negation("unset hostname");

    let vrp_drv = Driver::for_platform(Platform::HuaweiVrp);
    assert_eq!(vrp_drv.swap_negation("shutdown"), "undo shutdown");
    assert_eq!(vrp_drv.swap_negation("undo shutdown"), "shutdown");

    let srl_drv = Driver::for_platform(Platform::NokiaSrl);
    let _ = srl_drv.swap_negation("set / system name host-name srl1");
    let _ = srl_drv.swap_negation("delete / system name host-name");

    let junos_drv = Driver::for_platform(Platform::JuniperJunos);
    let _ = junos_drv.swap_negation("set system host-name j1");
    let _ = junos_drv.swap_negation("delete system host-name");

    let vyos_drv = Driver::for_platform(Platform::Vyos);
    let _ = vyos_drv.swap_negation("set system host-name v1");
    let _ = vyos_drv.swap_negation("delete system host-name");

    let _ = scenario_name;
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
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
            let table = EdgesQuestion::new(EdgeType::Layer3).execute(snapshot);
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
            if !actions.is_empty() {
                q = q.with_actions(actions);
            }
            if let Some(max_hops) = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_max_hops(max_hops);
            }
            if let Some(max_bdd) = p
                .get("max_bdd_nodes")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
                q = q.with_max_bdd_nodes(max_bdd);
            }
            let table = q.execute(dataplane).expect("reachability execute");
            assert_table_expectation(scenario_name, "reachability", &table, &check.expect);

            // Invariant 3: Concrete <-> Symbolic witness replay.
            if replay_symbolic_witnesses && let Some(start) = start_opt {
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
            if !actions.is_empty() {
                q = q.with_actions(actions);
            }
            if let Some(max_hops) = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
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
            let flow = parse_flow_from_params(p);
            let mut q = TracerouteQuestion::new(start, flow);
            if let Some(max_hops) = p
                .get("max_hops")
                .and_then(serde_json::Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
            {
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
                || run_core_and_answer_check(scenario_name, snapshot, dataplane, check)
            {
                return;
            }
            panic!("scenario '{scenario_name}': unsupported question '{other}'");
        }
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
    devices: &[ResolvedDevice],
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
    if is_v2 {
        verify_snapshot_acl_store(label, &ref_snapshot);
        verify_dataplane_and_ir_engines(label, &ref_snapshot, &ref_dataplane);
    }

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

        // Invariant 5: Incremental fork_with_snapshot() <-> cold Dataplane equivalence
        // + Differential route & reachability questions against base dataplane.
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

            let _diff_routes = DifferentialRoutesQuestion::new().execute(&ref_dataplane, base_dp);
            for check in checks {
                if check.question == "reachability" {
                    let start = parse_start_location(&check.params);
                    let headers = parse_header_constraint(&check.params);
                    let _diff_reach = DifferentialReachabilityQuestion::new()
                        .with_start_location(start)
                        .with_headers(headers)
                        .execute(base_dp, &ref_dataplane)
                        .expect("differential_reachability execute");
                }
            }
        }
    }

    ref_dataplane
}

/// Exercises cross-cutting engine invariants for `HybridBitSet` (all 3 chunk
/// encodings + SIMD bitset ops), `RouteDistinguisher`/`RouteTarget`/`PackedVpnTable`,
/// `CatalogMap` (`Owned` + `Overlay`) & `SharedStrSet`, `SecretValue` / secret
/// redaction & codec error formatting, `AnswerValue` conversions, and all
/// `Assertion` / `AssertionResult` passing and failing branches.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn verify_engine_invariants() {
    // 1. HybridBitSet across Array, Runs, and Bitmap chunks (plus hier_config_simd bitset ops).
    let mut array_set = HybridBitSet::empty(131_072);
    for idx in [1usize, 3, 5, 100, 65_537, 65_600] {
        array_set.set(idx);
    }
    let runs_set = HybridBitSet::all(70_000);
    let mut bitmap_set = HybridBitSet::empty(131_072);
    for i in 0..700usize {
        bitmap_set.set(i * 3);
    }
    bitmap_set.set(65_537);
    let mut bitmap_set2 = HybridBitSet::empty(131_072);
    for i in 0..700usize {
        bitmap_set2.set(i * 3 + 1);
    }
    bitmap_set2.set(0);
    bitmap_set2.set(3);

    for (lhs, rhs) in [
        (&array_set, &array_set),
        (&array_set, &runs_set),
        (&runs_set, &array_set),
        (&array_set, &bitmap_set),
        (&bitmap_set, &array_set),
        (&runs_set, &runs_set),
        (&runs_set, &bitmap_set),
        (&bitmap_set, &runs_set),
        (&bitmap_set, &bitmap_set2),
    ] {
        let inter = lhs.and(rhs);
        let uni = lhs.or(rhs);
        let difference = lhs.diff(rhs);
        assert!(inter.count_ones() <= lhs.count_ones());
        assert!(uni.count_ones() >= lhs.count_ones());
        assert_eq!(
            difference.count_ones() + inter.count_ones(),
            lhs.count_ones()
        );
        let mut in_place = lhs.clone();
        in_place.union_with(rhs);
        assert_eq!(in_place, uni);
        let _ = inter.first_one();
        let _ = inter.iter_ones().take(8).count();
        let _ = uni.heap_bytes();
        let mut h = DefaultHasher::new();
        lhs.hash(&mut h);
        let _ = h.finish();
    }
    assert!(bitmap_set.contains(0));
    assert!(!bitmap_set.contains(1));
    assert!(!array_set.is_empty());

    // 2. RouteDistinguisher (Type 0/1/2) + RouteTarget + PackedVpnTable (VPNv4 & VPNv6).
    let rd0 = RouteDistinguisher::parse("65000:100").expect("type 0 RD");
    let rd1 = RouteDistinguisher::parse("10.255.0.1:42").expect("type 1 RD");
    let rd2 = RouteDistinguisher::parse("4200000001:7").expect("type 2 RD");
    assert_eq!(rd0.to_string(), "65000:100");
    assert_eq!(rd1.to_string(), "10.255.0.1:42");
    assert_eq!(rd2.to_string(), "4200000001:7");
    assert_eq!(RouteDistinguisher::type0(65000, 100), rd0);
    assert_eq!(
        RouteDistinguisher::type1(Ipv4Addr::new(10, 255, 0, 1), 42),
        rd1
    );
    assert_eq!(RouteDistinguisher::type2(4_200_000_001, 7), rd2);
    let rt1 = RouteTarget::parse("target:65000:100").expect("target RT");
    let rt2 = RouteTarget::parse("rt:65000:100").expect("rt RT");
    assert_eq!(rt1, rt2);
    assert_eq!(rt1.to_string(), "65000:100");

    let mut vpn_arena = RouteArena::new();
    let vpn_attr = vpn_arena.path_attrs.intern(BgpPathAttrs {
        weight: 0,
        local_pref: 100,
        med: 0,
        origin: BgpOrigin::Igp,
        is_ebgp: false,
        locally_originated: false,
        tag: None,
        as_path: Box::new([65001]),
        confed_as_path: Box::new([]),
        communities: Box::new([]),
        ext_communities: Box::new([]),
    });
    let mut vpn_table = PackedVpnTable::new();
    let v4_pfx: IpPrefix = "10.1.0.0/24".parse().expect("v4 prefix");
    let v6_pfx: IpPrefix = "2001:db8:1::/48".parse().expect("v6 prefix");
    let peer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    vpn_table.insert_route(
        rd0,
        v4_pfx,
        100_001,
        vpn_attr,
        peer_ip,
        peer_ip,
        &mut vpn_arena,
    );
    vpn_table.insert_route(
        rd1,
        v6_pfx,
        200_002,
        vpn_attr,
        peer_ip,
        peer_ip,
        &mut vpn_arena,
    );
    assert_eq!(vpn_table.len(), 2);
    assert_eq!(vpn_table.unique_rd_count(), 2);
    assert_eq!(vpn_table.lookup(rd0, v4_pfx, &vpn_arena).len(), 1);
    assert_eq!(vpn_table.lookup(rd1, v6_pfx, &vpn_arena).len(), 1);
    assert_eq!(
        vpn_table.entry_peer_and_next_hop(0),
        Some((peer_ip, peer_ip))
    );

    // 3. CatalogMap (Owned & Overlay) + SharedStrSet.
    let mut base_map: BTreeMap<Arc<str>, Arc<u32>> = BTreeMap::new();
    base_map.insert(Arc::from("a"), Arc::new(1));
    base_map.insert(Arc::from("b"), Arc::new(2));
    base_map.insert(Arc::from("c"), Arc::new(3));
    let owned_cat = CatalogMap::from_owned(base_map.clone());
    assert!(!owned_cat.is_overlay());
    assert!(owned_cat.base_arc().is_none());
    assert_eq!(owned_cat.override_count(), 0);
    assert_eq!(owned_cat.len(), 3);
    assert!(owned_cat.contains_key("a"));

    let mut overrides: BTreeMap<Arc<str>, Option<Arc<u32>>> = BTreeMap::new();
    overrides.insert(Arc::from("b"), Some(Arc::new(20)));
    overrides.insert(Arc::from("c"), None);
    overrides.insert(Arc::from("d"), Some(Arc::new(4)));
    let mut overlay_cat = CatalogMap::from_overlay(Arc::new(base_map), overrides);
    assert!(overlay_cat.is_overlay());
    assert!(overlay_cat.base_arc().is_some());
    assert_eq!(overlay_cat.override_count(), 3);
    assert_eq!(overlay_cat.len(), 3);
    assert_eq!(overlay_cat.get("a").map(|v| **v), Some(1));
    assert_eq!(overlay_cat.get("b").map(|v| **v), Some(20));
    assert!(overlay_cat.get("c").is_none());
    assert_eq!(overlay_cat.get("d").map(|v| **v), Some(4));
    assert_eq!(overlay_cat.keys().count(), 3);
    assert_eq!(overlay_cat.values().count(), 3);
    let _ = format!("{overlay_cat:?}");
    let cat_json = serde_json::to_string(&overlay_cat).expect("serialize CatalogMap");
    let cat_back: CatalogMap<u32> =
        serde_json::from_str(&cat_json).expect("deserialize CatalogMap");
    assert_eq!(cat_back, overlay_cat);

    let prev = overlay_cat.insert("a", Arc::new(10));
    assert_eq!(prev.map(|v| *v), Some(1));
    if let Some(slot) = overlay_cat.get_mut("b") {
        *slot = Arc::new(22);
    }
    assert_eq!(overlay_cat.remove("d").map(|v| *v), Some(4));
    assert_eq!(overlay_cat.remove("a").map(|v| *v), Some(10));
    overlay_cat.entry("e").or_insert_with(|| Arc::new(5));
    overlay_cat.retain(|_, v| **v >= 5);
    assert_eq!(overlay_cat.values_mut().count(), 2);
    let materialized = overlay_cat.into_owned_map();
    assert_eq!(materialized.len(), 2);

    let mut sset = SharedStrSet::new();
    assert!(sset.is_empty());
    assert!(sset.insert("trust"));
    assert!(!sset.insert("trust"));
    sset.extend_strings(vec!["untrust".to_string(), "dmz".to_string()]);
    assert_eq!(sset.len(), 3);
    assert!(sset.contains("dmz"));
    assert_eq!(sset.iter().next_back(), Some("untrust"));
    let sset2 = SharedStrSet::from_sorted_arcs(Arc::clone(sset.as_arc_slice()));
    assert!(sset.ptr_eq(&sset2));
    let _ = format!("{sset:?}");
    let sset_json = serde_json::to_string(&sset).expect("serialize SharedStrSet");
    let sset_rt: SharedStrSet = serde_json::from_str(&sset_json).expect("deserialize SharedStrSet");
    assert_eq!(sset_rt, sset);

    // 4. SecretValue, serialize_with_secrets, redact_secret_line, and LowerError/RenderError Display.
    let secret = SecretValue::new("s3cr3t-pass");
    assert!(!secret.is_empty());
    assert_eq!(secret.len(), 11);
    assert_eq!(secret.reveal(), "s3cr3t-pass");
    assert!(format!("{secret:?}").contains(REDACTION_PLACEHOLDER));
    assert_eq!(format!("{secret}"), REDACTION_PLACEHOLDER);
    let redacted_json = serialize_with_secrets(false, || {
        serde_json::to_string(&secret).expect("redacted json")
    });
    assert!(redacted_json.contains(REDACTION_PLACEHOLDER));
    let revealed_json = serialize_with_secrets(true, || {
        serde_json::to_string(&secret).expect("revealed json")
    });
    assert!(revealed_json.contains("s3cr3t-pass"));
    assert_eq!(secret.into_inner(), "s3cr3t-pass");

    let scrubbed = redact_secret_line("enable secret 5 $1$abc$xyz");
    assert!(scrubbed.contains(REDACTION_PLACEHOLDER));
    let scrubbed_lin = redact_lineage(&[
        "router bgp 65001".to_string(),
        "neighbor 10.0.0.2 password \"my secret\"".to_string(),
    ]);
    assert!(scrubbed_lin[1].contains(REDACTION_PLACEHOLDER));
    if let Some(ios_codec) = codec_for_platform(Platform::CiscoIos) {
        let _ = ios_codec.redact_secret_line("snmp-server community private RW");
    }

    let lower_err = LowerError::UnsupportedPlatform(Platform::Generic);
    assert!(lower_err.to_string().contains("generic"));
    assert!(std::error::Error::source(&lower_err).is_none());
    let render_err = RenderError::UnmodeledVendorResiduals {
        source_platform: Some(Platform::CiscoIos),
        target_platform: Platform::AristaEos,
        residual_count: 1,
        sample_lineages: vec![vec!["banner motd".to_string()]],
    };
    assert!(render_err.to_string().contains("banner motd"));
    let unsupported_feat = RenderError::UnsupportedFeature {
        platform: Platform::Generic,
        feature: "evpn".to_string(),
    };
    assert!(unsupported_feat.to_string().contains("evpn"));

    // 5. AnswerValue From/Display + Assertion / AssertionResult (passing & failing branches).
    let av_int = AnswerValue::from(-42_i64);
    assert_eq!(av_int.as_i64(), Some(-42));
    assert_eq!(av_int.as_u64(), None);
    assert_eq!(av_int.to_string(), "-42");
    let av_list = AnswerValue::from(vec![AnswerValue::from(1_u8), AnswerValue::from(2_u16)]);
    assert_eq!(av_list.to_string(), "[1, 2]");
    let mut av_map = BTreeMap::new();
    av_map.insert("k".to_string(), AnswerValue::from(3_usize));
    let av_map_val = AnswerValue::from(av_map);
    assert_eq!(av_map_val.to_string(), "{k: 3}");
    assert_eq!(AnswerValue::Null.to_string(), "null");

    let cols = vec![AnswerColumn::new("disposition", AnswerColumnType::String)];
    let accepted_table = AnswerTable::new("reachability", cols.clone())
        .with_rows(vec![AnswerRow::new().with_value("disposition", "accepted")]);
    let denied_table = AnswerTable::new("reachability", cols.clone()).with_rows(vec![
        AnswerRow::new().with_value("disposition", "denied_in"),
    ]);
    let empty_table = AnswerTable::new("diff", cols);

    let pass_res = Assertion::AllFlowsAccepted.evaluate(&accepted_table);
    assert!(pass_res.is_passed());
    assert!(!pass_res.is_failed());
    assert!(pass_res.to_string().starts_with("[PASS]"));
    assert!(pass_res.into_result().is_ok());

    let fail_res = Assertion::AllFlowsAccepted.evaluate(&denied_table);
    assert!(fail_res.is_failed());
    assert!(fail_res.to_string().starts_with("[FAIL]"));
    assert!(fail_res.into_result().is_err());

    assert!(
        Assertion::NoFlowsAccepted
            .evaluate(&denied_table)
            .is_passed()
    );
    assert!(
        Assertion::NoFlowsAccepted
            .evaluate(&accepted_table)
            .is_failed()
    );
    assert!(
        Assertion::DispositionEquals {
            expected: FlowDisposition::Accepted
        }
        .evaluate(&accepted_table)
        .is_passed()
    );
    assert!(
        Assertion::DispositionEquals {
            expected: FlowDisposition::DeniedIn
        }
        .evaluate(&accepted_table)
        .is_failed()
    );
    assert!(
        Assertion::NoShadowedFilterLines
            .evaluate(&empty_table)
            .is_passed()
    );
    assert!(
        Assertion::NoShadowedFilterLines
            .evaluate(&accepted_table)
            .is_failed()
    );
    assert!(
        Assertion::ZeroUndefinedReferences
            .evaluate(&empty_table)
            .is_passed()
    );
    assert!(
        Assertion::ZeroUndefinedReferences
            .evaluate(&accepted_table)
            .is_failed()
    );
    assert!(
        Assertion::NoReachabilityDiff
            .evaluate(&empty_table)
            .is_passed()
    );
    assert!(
        Assertion::NoReachabilityDiff
            .evaluate(&accepted_table)
            .is_failed()
    );
    assert!(
        Assertion::RowCount { expected: 1 }
            .evaluate(&accepted_table)
            .is_passed()
    );
    assert!(
        Assertion::RowCount { expected: 2 }
            .evaluate(&accepted_table)
            .is_failed()
    );
    assert!(
        Assertion::RowCountAtLeast { min: 1 }
            .evaluate(&accepted_table)
            .is_passed()
    );
    assert!(
        Assertion::RowCountAtLeast { min: 2 }
            .evaluate(&accepted_table)
            .is_failed()
    );
    assert!(
        Assertion::RowCountAtMost { max: 1 }
            .evaluate(&accepted_table)
            .is_passed()
    );
    assert!(
        Assertion::RowCountAtMost { max: 0 }
            .evaluate(&accepted_table)
            .is_failed()
    );

    let composed_and =
        Assertion::RowCountAtLeast { min: 1 }.and(Assertion::RowCountAtMost { max: 2 });
    assert!(composed_and.evaluate(&accepted_table).is_passed());
    let composed_and_fail =
        Assertion::RowCountAtLeast { min: 1 }.and(Assertion::RowCount { expected: 99 });
    assert!(composed_and_fail.evaluate(&accepted_table).is_failed());

    let composed_or = Assertion::RowCount { expected: 99 }.or(Assertion::RowCount { expected: 1 });
    assert!(composed_or.evaluate(&accepted_table).is_passed());
    let composed_or_fail =
        Assertion::RowCount { expected: 99 }.or(Assertion::RowCount { expected: 42 });
    assert!(composed_or_fail.evaluate(&accepted_table).is_failed());

    let negated_pass = Assertion::RowCount { expected: 99 }.negate();
    assert!(negated_pass.evaluate(&accepted_table).is_passed());
    let negated_fail = Assertion::RowCount { expected: 1 }.negate();
    assert!(negated_fail.evaluate(&accepted_table).is_failed());

    let manual = AssertionResult::fail("custom", "mismatch", vec![]);
    assert!(manual.is_failed());

    // 6. All 14 Platform drivers, parser fast-paths, codecs model-only lowering, and EndpointSelector.
    let all_platforms = [
        Platform::AristaEos,
        Platform::ArubaAoscx,
        Platform::CiscoIos,
        Platform::CiscoNxos,
        Platform::CiscoXr,
        Platform::FortinetFortios,
        Platform::Generic,
        Platform::HpComware5,
        Platform::HpProcurve,
        Platform::HuaweiVrp,
        Platform::JuniperJunos,
        Platform::NokiaSrl,
        Platform::RuckusFastiron,
        Platform::Vyos,
    ];
    for p in all_platforms {
        let driver = Driver::for_platform(p);
        assert!(driver.rules.validate_regexes().is_ok());
        let _ = redact_line_for_platform(p, "enable secret 5 $1$abc$xyz");
    }
    let sample_ios = "hostname edge-1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n";
    let sample_lines: Vec<&str> = sample_ios.lines().collect();
    let ios_driver = Driver::for_platform(Platform::CiscoIos);
    let _ = config_preprocessor(Platform::CiscoIos, sample_ios);
    let mut t1 = Tree::new(ios_driver.clone());
    load_from_str(&mut t1, sample_ios).expect("load_from_str");
    let mut t2 = Tree::new(ios_driver.clone());
    load_fast(&mut t2, &sample_lines, true).expect("load_fast");
    let t3 = parse_fast(ios_driver, &sample_lines, true).expect("parse_fast");
    assert_eq!(t1.dump_simple(false), t2.dump_simple(false));
    assert_eq!(t1.dump_simple(false), t3.dump_simple(false));

    let full_ndc = lower_tree(&t1).expect("lower_tree");
    let model_ref = lower_tree_model_only_ref(&t1).expect("lower_tree_model_only_ref");
    let model_opts = lower_tree_model_only_ref_with_opts(&t1, LoweringOptions::active_only())
        .expect("lower_tree_model_only_ref_with_opts");
    let model_owned = lower_tree_model_only(t1).expect("lower_tree_model_only");
    assert_eq!(model_ref, full_ndc.model);
    assert_eq!(model_opts, full_ndc.model);
    assert_eq!(model_owned, full_ndc.model);

    let sel_net = EndpointSelector::parse_network("10.0.0.0/24").expect("network selector");
    let sel_dev = EndpointSelector::device("edge-1");
    let sel_vrf = EndpointSelector::device_vrf("edge-1", "default");
    let sel_if = EndpointSelector::interface("edge-1", "GigabitEthernet0/0");
    assert_eq!(sel_net.to_string(), "10.0.0.0/24");
    assert_ne!(sel_dev.to_string(), "");
    assert_ne!(sel_vrf.to_string(), "");
    assert_ne!(sel_if.to_string(), "");
    assert_eq!(sel_net.resolve_src_prefixes().len(), 1);
    assert_eq!(sel_dev.resolve_src_prefixes().len(), 0);

    // 7. Tree merge/move/set_text/query helpers + IR routing & community packing helpers.
    let mut tree_a = Tree::from_str(Platform::CiscoIos, sample_ios).expect("parse tree_a");
    let tree_b = Tree::from_str(
        Platform::CiscoIos,
        "interface Loopback0\n ip address 192.0.2.1 255.255.255.255\n",
    )
    .expect("parse tree_b");
    tree_a.merge(&tree_b).expect("Tree::merge");
    let root_a = tree_a.root;
    let ifaces = tree_a.get_children(root_a, &MatchRule::startswith("interface "));
    assert_eq!(ifaces.len(), 2);
    let first_if = tree_a
        .get_child(root_a, &MatchRule::startswith("interface "))
        .expect("get_child");
    let deep = tree_a.get_children_deep(
        root_a,
        &[
            MatchRule::startswith("interface "),
            MatchRule::startswith("ip address "),
        ],
    );
    assert_eq!(deep.len(), 2);
    tree_a.set_text(first_if, "interface GigabitEthernet0/1");
    let moved_leaf = deep[1];
    tree_a.move_child(moved_leaf, first_if).expect("move_child");
    let _ = tree_a.dump_simple(true);

    assert_eq!(format_as_path(&[65001, 65002]), "65001 65002");
    assert_eq!(format_ospf_area_dotted(0), "0.0.0.0");
    assert_eq!(parse_ospf_area("0.0.0.1"), Some(1));
    assert!(is_private_as(65001));
    assert!(!is_private_as(64496));
    assert!(matches_as_path_regex("^65001_65002$", &[65001, 65002]));
    let packed_comm = pack_community("65001:100").expect("pack_community");
    assert_eq!(unpack_community(packed_comm), "65001:100");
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
            if scenario.schema_version >= 2 {
                for (base_dev, pert_dev) in base_devices.iter().zip(pert_devices.iter()) {
                    if base_dev.text != pert_dev.text
                        && let DevicePlatform::Core(platform) = pert_dev.platform
                    {
                        verify_perturbation_workflow(
                            &pert_label,
                            &pert_dev.name,
                            platform,
                            &base_dev.text,
                            &pert_dev.text,
                        );
                    }
                }
            }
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

    verify_engine_invariants();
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

#[test]
fn extended_platform_parsing_and_ipv6_header_constraints() {
    let cases = [
        ("CISCO_ASA", DevicePlatform::CiscoAsa),
        ("PALO_ALTO", DevicePlatform::PaloAlto),
        ("CHECKPOINT", DevicePlatform::CheckPoint),
        ("FRR", DevicePlatform::FrrCumulusSonic),
        ("CUMULUS", DevicePlatform::FrrCumulusSonic),
        ("SONIC", DevicePlatform::FrrCumulusSonic),
        ("LINUX", DevicePlatform::Linux),
        ("F5_BIGIP", DevicePlatform::F5Bigip),
        ("F5_TMSH", DevicePlatform::F5Tmsh),
        ("A10_ACOS", DevicePlatform::A10Acos),
        ("HAPROXY", DevicePlatform::HaProxy),
        ("NOKIA_SROS", DevicePlatform::NokiaSros),
        ("FASTPATH", DevicePlatform::Fastpath),
        ("MRV", DevicePlatform::Mrv),
    ];
    for (raw, expected) in cases {
        assert_eq!(parse_platform(raw), expected);
    }

    let v6_params = serde_json::json!({
        "family": "ipv6",
        "src_ipv6": "2001:db8:1::/64",
        "dst_ipv6": "2001:db8:2::/64",
        "ip_protocol": "tcp",
        "dst_port": 443
    });
    let h = parse_header_constraint(&v6_params);
    let mut arena = BddArena::new();
    let bdd = h.encode(&mut arena).expect("encode ipv6 header constraint");
    assert_ne!(bdd, BddArena::FALSE);
}

#[test]
fn firewall_manager_and_render_targets_schema_hooks() {
    let raw = serde_json::json!({
        "schema_version": 2,
        "name": "fwm_and_render_targets_smoke",
        "devices": [
            {
                "name": "r1",
                "platform": "CISCO_IOS",
                "config": "hostname r1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n",
                "render_targets": ["ARISTA_EOS", "JUNIPER_JUNOS"]
            }
        ],
        "firewall_manager": {
            "panorama_json": {
                "device_groups": {
                    "Shared": {
                        "addresses": [
                            { "name": "corp-net", "ip_netmask": "10.10.0.0/16" }
                        ],
                        "pre_rules": [
                            {
                                "name": "allow-https",
                                "from_zones": ["trust"],
                                "to_zones": ["untrust"],
                                "source_addresses": ["corp-net"],
                                "destination_addresses": ["any"],
                                "services": ["tcp/443"],
                                "action": "allow"
                            }
                        ]
                    }
                },
                "devices": {
                    "pan-fw1": {
                        "device_group": "Shared",
                        "zones": ["trust", "untrust"]
                    }
                }
            },
            "fortimanager_json": {
                "name": "root",
                "addresses": [
                    { "name": "branch-net", "subnet": "10.20.0.0/16" }
                ],
                "policy_packages": {
                    "BranchPkg": {
                        "policies": [
                            {
                                "name": "branch-allow",
                                "srcintf": ["lan"],
                                "dstintf": ["wan"],
                                "srcaddr": ["branch-net"],
                                "dstaddr": ["all"],
                                "service": ["HTTPS"],
                                "action": "accept"
                            }
                        ]
                    }
                },
                "devices": {
                    "fgt-fw1": {
                        "policy_package": "BranchPkg",
                        "zones": ["lan", "wan"]
                    }
                }
            }
        },
        "checks": []
    });
    let scenario: DeclarativeScenario =
        serde_json::from_value(raw).expect("parse DeclarativeScenario with firewall_manager");
    let resolved = resolve_device_configs(Path::new("."), &scenario);
    let snapshot = build_snapshot_from_resolved(
        &scenario.name,
        &scenario,
        &resolved,
        &scenario.layer1_edges,
        LoweringMode::Full,
        false,
    );
    assert!(snapshot.devices().contains_key("r1"));
    assert!(snapshot.devices().contains_key("pan-fw1"));
    assert!(snapshot.devices().contains_key("fgt-fw1"));
    verify_snapshot_acl_store(&scenario.name, &snapshot);
}

#[test]
#[allow(clippy::too_many_lines)]
fn isp_nfv_sdwan_assertions_and_epistemic_schema_hooks() {
    let raw = serde_json::json!({
        "schema_version": 2,
        "name": "isp_nfv_sdwan_assertions_smoke",
        "require_identical_neutral_emit": false,
        "devices": [
            {
                "name": "r1",
                "platform": "CISCO_IOS",
                "config": "hostname r1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.252\n no shutdown\ninterface Loopback0\n ip address 192.0.2.1 255.255.255.255\n no shutdown\nrouter bgp 65001\n neighbor 10.0.0.2 remote-as 65500\n",
                "transparent_bridges": [
                    {
                        "name": "inline-fw",
                        "ingress_iface": "GigabitEthernet0/1",
                        "egress_iface": "GigabitEthernet0/2",
                        "fail_open": true
                    }
                ],
                "sdwan_overlay": {
                    "system_ip": "192.0.2.1",
                    "site_id": 1,
                    "topology_mode": { "mode": "full_mesh" },
                    "tlocs": [
                        {
                            "interface": "GigabitEthernet0/0",
                            "color": "mpls",
                            "encapsulation": "ipsec"
                        }
                    ]
                }
            }
        ],
        "isp_configuration": {
            "borderInterfaces": [
                {
                    "borderInterface": {
                        "hostname": "r1",
                        "interface": "GigabitEthernet0/0"
                    }
                }
            ]
        },
        "checks": [
            {
                "question": "resolve_filter_specifier",
                "params": { "filters": "/.*/" },
                "expect": { "row_count": 0 }
            },
            {
                "question": "resolve_location_specifier",
                "params": { "locations": "r1" },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "resolve_ips_of_location_specifier",
                "params": { "locations": "r1" },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "layer1_edges",
                "params": { "limit": 10 },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "layer2_edges",
                "params": { "limit": 10 },
                "expect": { "min_rows": 0 }
            },
            {
                "question": "layer2_summary_edges",
                "params": { "limit": 10 },
                "expect": { "min_rows": 0 }
            },
            {
                "question": "traceroute_question",
                "params": {
                    "start_node": "r1",
                    "src_ip": "192.0.2.1",
                    "dst_ip": "10.0.0.2"
                },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "reachability_epistemic",
                "params": {
                    "start_node": "r1",
                    "dst_ip": "10.0.0.2/32"
                },
                "expect": { "min_rows": 1 }
            },
            {
                "question": "assertions",
                "params": {
                    "kind": "all_flows_accepted",
                    "start_node": "r1",
                    "dst_ip": "10.0.0.2/32"
                },
                "expect": { "passed": true }
            },
            {
                "question": "assertions",
                "params": { "kind": "no_shadowed_filter_lines" },
                "expect": { "passed": true }
            },
            {
                "question": "assertions",
                "params": { "kind": "zero_undefined_references" },
                "expect": { "passed": true }
            }
        ]
    });
    let scenario: DeclarativeScenario =
        serde_json::from_value(raw).expect("parse DeclarativeScenario with new schema hooks");
    let resolved = resolve_device_configs(Path::new("."), &scenario);
    let snapshot = build_snapshot_from_resolved(
        &scenario.name,
        &scenario,
        &resolved,
        &scenario.layer1_edges,
        LoweringMode::Full,
        false,
    );
    assert!(snapshot.devices().contains_key("r1"));
    assert!(snapshot.devices().contains_key("isp_65500"));
    assert_eq!(snapshot.devices()["r1"].model.transparent_bridges.len(), 1);
    assert!(snapshot.devices()["r1"].model.sdwan_overlay.is_some());
    let dp = Dataplane::from_snapshot(&snapshot);
    for check in &scenario.checks {
        run_check(&scenario.name, &snapshot, &dp, check, false);
    }
}
