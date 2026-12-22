//! Internal engine, IR, dataplane, codec, core, and API surface invariant tests.
//!
//! Relocated out of `declarative_scenarios` so that declarative JSON scenarios
//! strictly exercise end-to-end config/topology/question flows while these tests
//! continue to enforce low-level data-structure, core, and Rust API invariants
//! as part of the workspace Rust test suite.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity, unused_imports)]

#[path = "../common/mod.rs"]
mod common;

use common::{
    add_v4, dp_from_ios, dp_from_models, flow, host_v4, hs_v4, iface_v4, ip_pfx as pfx, ipv4_line,
    named_config, nat_rule, parse_device, parse_ios, snap_from_models, snapshot_from_ios,
    static_route_discard, static_route_ip, static_route_next_vrf, static_route_v4, svec,
    tcp_syn_flow, v4, v4_str, v6_str,
};

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_cloud::{
    load_aws_json_into_snapshot, load_azure_json_into_snapshot, load_gcp_json_into_snapshot,
};
use hier_config_codecs::{
    OpenConfigError, codec_for_platform, emit_openconfig_json, lower_tree, lower_tree_model_only,
    lower_tree_model_only_ref, lower_tree_model_only_ref_with_opts, lower_tree_with_opts,
    parse_f5_bigip_lb, parse_openconfig_json, parse_openconfig_json_into,
    parse_panorama_export_json, redact_line_for_platform, render_tree,
};
use hier_config_control_plane::BgpRoute;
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
    Dataplane, FlowDisposition, SlaEvaluator, StartLocation, SymbolicReachabilityEngine,
    TracerouteEngine,
};
use hier_config_forwarding::L7FlowContext;
use hier_config_ir::{
    AclAction, AclStore, BgpOrigin, CatalogMap, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix,
    IsisLevel, LinkSlaMetrics, LowerError, LoweringMode, LoweringOptions, NeutralConfig,
    NeutralDeviceConfig, PortRange, REDACTION_PLACEHOLDER, RenderError, RenderMode,
    RoutePolicyAction, RoutePolicyContext, SdWanOverlayConfig, SecretValue, SharedStrSet,
    StructureKind, TransparentBridgeChain, format_as_path, format_ospf_area_dotted, is_private_as,
    matches_as_path_regex, parse_ospf_area, redact_lineage, redact_secret_line,
    serialize_with_secrets,
};
use hier_config_minesweeper::BgpRouteConstraints;
use hier_config_questions::{
    A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion, AdjacencyProtocol,
    BgpEdgesQuestion, BgpPeerConfigurationQuestion, BgpProcessConfigurationQuestion,
    BgpSessionCompatibilityQuestion, BgpSessionStatusQuestion, BidirectionalReachabilityQuestion,
    CompareFiltersQuestion, ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion,
    CompareSameNameQuestion, DefinedStructuresQuestion, DestinationReachabilityQuestion,
    DetectLoopsQuestion, EndpointSelector, EvpnL3VniPropertiesQuestion, EvpnRibQuestion,
    F5BigipVipConfigurationQuestion, FileParseStatusQuestion, FilterTableQuestion,
    FindMatchingFilterLinesQuestion, InitIssuesQuestion, InterfaceMtuQuestion, IpsecEdgesQuestion,
    IpsecSessionStatusQuestion, IsisEdgesQuestion, IsisSessionCompatibilityQuestion,
    Layer3EdgesQuestion, LinuxTcQosQuestion, LoopbackMultipathConsistencyQuestion,
    MlagPropertiesQuestion, MtuComparator, MultipathConsistencyQuestion, NamedStructuresQuestion,
    NatRulesQuestion, NetworkAssertion, NetworkAuditSuite, NfvChainsQuestion,
    NodePropertiesQuestion, OspfAreaConfigurationQuestion, OspfEdgesQuestion,
    OspfInterfaceConfigurationQuestion, OspfProcessConfigurationQuestion,
    OspfSessionCompatibilityQuestion, OutliersQuestion, ParseWarningQuestion, PrefixTracerQuestion,
    ReferencedStructuresQuestion, SdWanPathsQuestion, SearchRoutePoliciesQuestion,
    SnmpCommunityClientsQuestion, StpTopologyQuestion, SubnetMultipathConsistencyQuestion,
    SwitchedVlanPropertiesQuestion, TableFilterOp, TablePredicate, TransferBddValidationQuestion,
    UserProvidedLayer1EdgesQuestion, ViConversionStatusQuestion, ViConversionWarningQuestion,
    ViModelQuestion, VirtualServersQuestion, VrrpHsrpPropertiesQuestion, VrrpPropertiesQuestion,
    VxlanEdgesQuestion, VxlanVniPropertiesQuestion, ZonePoliciesQuestion, assert_qos_class,
    assert_stateful_bidirectional_reachability, assert_stp_port_state, assert_stp_root_bridge,
    assert_traffic_traverses_nfv, assert_vip_reaches_backends,
};
use hier_config_questions_core::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, Assertion,
    AssertionResult, BgpRibQuestion, BidirectionalTracerouteQuestion,
    DifferentialReachabilityQuestion, DifferentialRoutesQuestion, EdgeType, EdgesQuestion,
    EigrpEdgesQuestion, EpistemicVerdict, FilterLineReachabilityQuestion,
    FleetUnknownsSummaryQuestion, HeaderConstraint, InterfacePropertiesQuestion, IpOwnersQuestion,
    LpmRoutesQuestion, QuestionError, ReachabilityQuestion, ResidualCategory,
    ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion, ResolveIpSpecifierQuestion,
    ResolveIpsOfLocationSpecifierQuestion, ResolveLocationSpecifierQuestion,
    ResolveNodeSpecifierQuestion, RoutePolicyDirection, RoutesQuestion, SearchFiltersQuestion,
    TestFiltersQuestion, TestRoutePoliciesQuestion, TracerouteQuestion,
    UndefinedReferencesQuestion, UniqueIpAssignmentsQuestion, UnknownsLedger,
    UnknownsLedgerQuestion, UnusedStructuresQuestion, assert_all_flows_accepted,
    assert_no_flows_accepted, assert_no_shadowed_filter_lines, assert_zero_undefined_references,
    epistemic_verdict_for_devices, parse_specifier,
};
use hier_config_route_arena::{
    BgpPathAttrs, BmpFeedIngestor, BmpOracleDiff, BmpStoreConfig, BmpStoreError, PackedVpnTable,
    RouteArena, RouteDistinguisher, RouteProtocol, RouteTarget, pack_community, unpack_community,
};
use hier_config_symbolic::{
    BddArena, FddArena, FddField, Flow, HybridBitSet, Ipv4Prefix as HsIpv4Prefix,
    Ipv6Prefix as HsIpv6Prefix, PortRange as HsPortRange, TcpFlags, TcpFlagsMatch,
    compile_acl_to_bdds, compile_acl_to_bdds_with_config, compile_ipv6_acl_to_bdds,
    filter_line_reachability_with_config, ipv6_filter_line_reachability_with_config,
    test_filter_with_config, test_ipv6_filter_with_config, test_soa_filter,
};
use hier_config_topology::{
    ExternalBgpAnnouncement, HostEndpoint, IsdbServiceEndpoint, Layer1Edge, Layer1Topology,
    NetworkSnapshot, NodeInterface, OperationalFactBundle, SnapshotAclCache,
    SnapshotFileParseStatus, StpPortRole, apply_isp_configuration_json,
};

fn ip(s: &str) -> IpAddr {
    s.parse().expect("valid IP")
}

fn ip4(s: &str) -> Ipv4Addr {
    s.parse().expect("valid IPv4")
}

fn ip6(s: &str) -> Ipv6Addr {
    s.parse().expect("valid IPv6")
}

fn hs_v6_str(addr: &str, len: u8) -> HsIpv6Prefix {
    HsIpv6Prefix::new(ip6(addr), len).expect("valid hs IPv6 prefix")
}

const fn v4_ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn default_bgp_mut(dev: &mut NeutralDeviceConfig) -> &mut hier_config_ir::BgpProcess {
    dev.neutral
        .routing_mut()
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == "default")
        .expect("default bgp process")
}

fn bgp_neighbor(peer: &str, remote_as: u32) -> hier_config_ir::BgpNeighbor {
    let mut n = hier_config_ir::BgpNeighbor::new(ip(peer));
    n.remote_as = Some(remote_as);
    n
}

fn sample_bgp_path_attrs(
    local_pref: u32,
    med: u32,
    is_ebgp: bool,
    as_path: &[u32],
) -> BgpPathAttrs {
    BgpPathAttrs {
        weight: 0,
        local_pref,
        med,
        origin: BgpOrigin::Igp,
        is_ebgp,
        locally_originated: false,
        tag: None,
        as_path: Box::from(as_path),
        confed_as_path: Box::from([]),
        communities: Box::from([]),
        ext_communities: Box::from([]),
        aggregator: None,
        color: None,
        color2: None,
    }
}

fn acl_line(seq: u32, name: &str, action: AclAction, proto: IpProtocol) -> hier_config_ir::AclLine {
    hier_config_ir::AclLine {
        name: Some(name.into()),
        sequence: Some(seq),
        ..ipv4_line(action, proto)
    }
}

fn ipv4_acl(name: &str, lines: Vec<hier_config_ir::AclLine>) -> hier_config_ir::IpAccessList {
    hier_config_ir::IpAccessList {
        name: name.into(),
        lines,
    }
}

fn assert_non_empty_display<T: std::fmt::Display>(vals: impl IntoIterator<Item = T>) {
    for v in vals {
        assert_ne!(v.to_string(), "");
    }
}

macro_rules! touch_methods {
    ($obj:expr => $($m:ident($($arg:expr),*)),* $(,)?) => {
        $(let _ = $obj.$m($($arg),*);)*
    };
}

macro_rules! assert_eqs {
    ($($lhs:expr => $rhs:expr),+ $(,)?) => {
        $(assert_eq!($lhs, $rhs);)+
    };
}

fn col(name: &str, ty: AnswerColumnType) -> AnswerColumn {
    AnswerColumn::new(name, ty)
}

fn loc(node: &str) -> StartLocation {
    StartLocation::node_vrf(node, "default")
}

fn mr_sw(prefix: &str) -> MatchRule {
    MatchRule::startswith(prefix)
}

fn drv(p: Platform) -> Driver {
    Driver::for_platform(p)
}

fn hc_v4() -> HeaderConstraint {
    HeaderConstraint::ipv4()
}

fn add_acl_iface(cfg: &mut NeutralConfig, ifn: &str, cidr: &str, acl_name: &str) {
    let mut iface = iface_v4(ifn, cidr);
    iface.security_mut().ingress_ipv4_acl = Some(acl_name.into());
    cfg.interfaces.insert(ifn.into(), iface);
}

macro_rules! assert_display_eq_as_str {
    ($vals:expr) => {
        for v in $vals {
            assert_eq!(format!("{v}"), v.as_str());
        }
    };
}

macro_rules! assert_trace_has {
    ($traces:expr, $disp:expr $(, $($arg:tt)+)?) => {
        assert!(
            ($traces).iter().any(|t| t.disposition == $disp)
            $(, $($arg)+)?
        );
    };
}

fn append_ios_static_routes(cfg: &mut String, count: usize, nh: &str) {
    use std::fmt::Write as _;
    for i in 0..count {
        let _ = writeln!(
            cfg,
            "ip route 172.{}.{}.0 255.255.255.0 {nh}",
            16 + (i / 256) % 256,
            i % 256
        );
    }
}

fn exercise_answer_table_lifecycle(
    tbl: AnswerTable,
    trunc_to: usize,
    json_needle: Option<&str>,
) -> AnswerRow {
    let len = tbl.len();
    let first_row = tbl.row_at(0).expect("row 0");
    assert!(tbl.row_at(len / 2).is_some());
    assert!(tbl.row_at(len - 1).is_some());
    assert!(tbl.row_at(len + 10).is_none());

    let iterated: Vec<AnswerRow> = tbl
        .iter()
        .take(5)
        .map(std::borrow::Cow::into_owned)
        .collect();
    assert_eq!(iterated.len(), len.min(5));
    assert_eq!(iterated[0], first_row);

    assert_eq!(tbl, tbl.clone());
    let mut sorted = tbl.clone();
    sorted.sort_rows();
    assert_eq!(sorted.len(), len);

    let mut trunc = tbl;
    trunc.truncate_rows(trunc_to);
    assert_eq!(trunc.len(), trunc_to);
    let json = trunc.to_json().expect("serialize table");
    if let Some(needle) = json_needle {
        assert!(json.contains(needle));
    }
    let _ = trunc.to_json_value().expect("to_json_value");

    let row_table = AnswerTable::new(trunc.question(), trunc.columns().to_vec())
        .with_rows(trunc.iter().map(std::borrow::Cow::into_owned).collect());
    assert_eq!(trunc, row_table);
    assert_eq!(row_table, trunc);

    let mut pushed = trunc;
    pushed.push_row(first_row.clone());
    assert_eq!(pushed.len(), trunc_to + 1);
    pushed.sort_rows();
    assert_eq!(pushed.rows().len(), trunc_to + 1);
    assert_eq!((&pushed).into_iter().count(), trunc_to + 1);
    first_row
}

fn minimal_snapshot_and_dataplane() -> (NetworkSnapshot, Dataplane) {
    dp_from_ios(&[(
        "r1",
        "hostname r1\ninterface GigabitEthernet0/0\n  ip address 10.0.12.1 255.255.255.252\ninterface Loopback0\n  ip address 10.1.1.1 255.255.255.255\n",
    )])
}

mod dataplane_and_api;
mod ir_and_waves;
mod questions_and_core;

use dataplane_and_api::{
    run_core_ir_deep_invariants_check, run_dataplane_fib_arena_bdd_invariants_check,
    run_topology_l2_snapshot_invariants_check, verify_engine_invariants,
};
use ir_and_waves::{
    run_bgp_ir_and_nat_acl_deep_invariants_check, run_dataplane_wave2_security_suite_check,
    run_igp_wave2_suite_check, run_minesweeper_wave3_suite_check, run_openconfig_codec_suite_check,
    run_questions_wave3_suite_check,
};
use questions_and_core::{
    run_answer_and_questions_invariants_check, run_hier_config_core_formats_check,
    run_hier_config_core_remediation_check, run_hier_config_core_tree_driver_check,
    run_hier_config_core_views_check, run_questions_deep_surface_invariants_check,
};

const CORE_REMEDIATION_CASES_JSON: &str = r#"[
  {
    "name": "core_remediation_formats_views_mcdc",
    "hier_config_core_remediation": {"cases":[{"platform":"cisco_ios","running":"hostname r1\ninterface GigabitEthernet0/0\n description old\n ip address 10.0.0.1 255.255.255.0\n shutdown\n","intended":"hostname r1\ninterface GigabitEthernet0/0\n description new\n ip address 10.0.0.1 255.255.255.0\n"},{"platform":"arista_eos","running":"hostname eos1\ninterface Ethernet1\n description old\n mtu 1500\n","intended":"hostname eos1\ninterface Ethernet1\n description uplink\n mtu 9000\n"},{"platform":"cisco_xr","running":"hostname xr1\ninterface GigabitEthernet0/0/0/0\n description old\n ipv4 address 10.0.0.1 255.255.255.0\n","intended":"hostname xr1\ninterface GigabitEthernet0/0/0/0\n description core\n ipv4 address 10.0.0.1 255.255.255.0\n"},{"platform":"juniper_junos","verify_future":false,"running":"set system host-name j1\nset interfaces ge-0/0/0 description old\n","intended":"set system host-name j1\nset interfaces ge-0/0/0 description uplink\n"},{"platform":"fortinet_fortios","running":"config system global\n set hostname \"fg1\"\n set timezone 04\nend\n","intended":"config system global\n set hostname \"fg1\"\n set timezone 05\nend\n"},{"platform":"huawei_vrp","running":"sysname vrp1\ninterface GigabitEthernet0/0/1\n description old\n shutdown\n","intended":"sysname vrp1\ninterface GigabitEthernet0/0/1\n description new\n"},{"platform":"vyos","verify_future":false,"running":"set system host-name v1\nset interfaces ethernet eth0 description old\n","intended":"set system host-name v1\nset interfaces ethernet eth0 description wan\n"}]},
    "hier_config_core_formats": {"xml_samples":["<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- header comment -->\n<config xmlns=\"urn:example:cfg\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\">\n  <system nc:operation=\"merge\" note=\"a &amp; b &lt;c&gt; &quot;q&quot; &apos;s&apos;\">\n    <host-name>rtr-1</host-name>\n    <banner><![CDATA[Hello <world> & friends]]></banner>\n    <empty-leaf/>\n  </system>\n</config>","<config><system><users><user><name>alice</name><role>admin</role></user><user><name>bob</name><role>viewer</role></user></users></system></config>"],"json_samples":["{\"system\":{\"host-name\":\"rtr-1\",\"enabled\":true,\"disabled\":false,\"retries\":-3,\"ratio\":1.25,\"empty\":null,\"motd\":\"line1\\nline2\\t\\\"quoted\\\"\\\\slash\",\"interfaces\":[{\"name\":\"eth0\",\"mtu\":9000},{\"name\":\"eth1\",\"mtu\":1500}]}}"],"set_samples":["system {\n    host-name j1;\n    services {\n        ssh;\n    }\n}\ninterfaces {\n    ge-0/0/0 {\n        description \"uplink\";\n    }\n}\n"]},
    "hier_config_core_views": {"cases":[{"platform":"hp_procurve","expected_hostname":"hp-access-1","config":"hostname \"hp-access-1\"\nsnmp-server location \"Bldg1-IDF2\"\nip default-gateway 10.0.0.1\nstacking\n member 1 type \"J9726A\" mac-address 001122-334455\n member 2 type \"J9726A\" mac-address 001122-334456\n exit\ntrunk 1-2 trk1 lacp\ninterface 1\n name \"uplink-1\"\n speed-duplex auto-1000\n exit\ninterface 2\n speed-duplex 100-full\n exit\ninterface 3\n speed-duplex 10-half\n no power-over-ethernet\n exit\ninterface 4\n speed-duplex auto\n disable\n exit\nvlan 10\n name \"DATA\"\n untagged 3-4\n tagged Trk1\n ip address 10.10.0.1 255.255.255.0\n exit\nvlan 20\n name \"VOICE\"\n tagged 3,Trk1\n exit\naaa port-access authenticator 3\naaa port-access authenticator 3 client-limit 4\naaa port-access mac-based 3\naaa port-access mac-based 3 addr-limit 2\naaa port-access 3 controlled-direction in\n"},{"platform":"aruba_aoscx","expected_hostname":"cx-core-1","config":"hostname cx-core-1\nsystem location \"DC-West\"\nvlan 10\n name DATA\nvlan 20\n name MGMT\ninterface lag 1\n no shutdown\n vlan trunk native 10\n vlan trunk allowed 10,20\ninterface 1/1/1\n description uplink-a\n no shutdown\n speed 10000\n lag 1\ninterface 1/1/2\n description access-nac\n no shutdown\n vlan access 10\n aaa authentication port-access auth-precedence mac-auth dot1x\n aaa authentication port-access client-limit 2\ninterface 1/1/3\n no shutdown\n ip address 10.20.0.1/24\ninterface 1/1/3.100\n encapsulation dot1q 100\n ip address 10.20.100.1/24\n"},{"platform":"cisco_ios","expected_hostname":"ios-stack-1","config":"hostname ios-stack-1\nsnmp-server location \"Rack-A4\"\nip default-gateway 10.0.0.254\nswitch 1 provision ws-c3850-48p\nswitch 2 provision ws-c3850-48p\nvlan 10\n name USERS\nvlan 20\n name SERVERS\ninterface Port-channel1\n description core-lag\n switchport mode trunk\n switchport trunk native vlan 10\n switchport trunk allowed vlan 10,20\n no shutdown\ninterface GigabitEthernet1/0/1\n description lag-member\n channel-group 1 mode active\n speed 1000\n duplex full\n no shutdown\ninterface GigabitEthernet1/0/2\n description dot1x-port\n switchport mode access\n switchport access vlan 10\n authentication host-mode multi-domain\n authentication control-direction in\n authentication order mab dot1x\n no shutdown\ninterface GigabitEthernet1/0/3.100\n encapsulation dot1Q 100\n ip address 10.100.0.1 255.255.255.0\n no shutdown\ninterface Vlan10\n ip address 10.10.0.1 255.255.255.0\n no shutdown\n"},{"platform":"cisco_xr","expected_hostname":"xr-edge-1","config":"hostname xr-edge-1\ninterface Bundle-Ether1\n description core-bundle\n ipv4 address 10.30.0.1 255.255.255.252\ninterface GigabitEthernet0/0/0/0\n bundle id 1 mode active\nrouter static\n address-family ipv4 unicast\n  0.0.0.0/0 10.30.0.2\n"},{"platform":"arista_eos","expected_hostname":"eos-leaf-1","config":"hostname eos-leaf-1\nvrf instance prod\ninterface Ethernet1\n vrf prod\n ip address 10.40.0.1/24\n no shutdown\n"}]}
  },
  {
    "name": "topology_ir_core_w3_mcdc",
    "hier_config_core_remediation": {"cases":[{"platform":"cisco_ios","running":"hostname   r1\nno logging console\ndefault interface GigabitEthernet0/1\nbanner motd ^C\nWelcome caf\u00e9\n^C\nip access-list extended ACL_SEQ\n 10 permit tcp any any eq 443\n 20 deny ip any any\ninterface GigabitEthernet0/0\n description   old   desc\n ip address 10.0.0.1 255.255.255.0\n shutdown\n","intended":"hostname r1\nbanner motd ^C\nWelcome new\n^C\nip access-list extended ACL_SEQ\n 10 permit tcp any any eq 443\n 20 permit icmp any any\n 30 deny ip any any\ninterface GigabitEthernet0/0\n description new desc\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n","verify_future":false},{"platform":"cisco_ios","verify_future":false,"running":"hostname r1\u2028interface GigabitEthernet0/0\n description a\n","intended":"hostname r1\ninterface GigabitEthernet0/0\n description a\ninterface GigabitEthernet0/2\n description added-section\n ip address 10.9.9.1 255.255.255.0\n"},{"platform":"cisco_nxos","running":"hostname nx1\nvlan 10\n name OLD\ninterface Ethernet1/1\n description old\n mtu 1500\n shutdown\n","intended":"hostname nx1\nvlan 10\n name NEW\ninterface Ethernet1/1\n description new\n mtu 9216\n no shutdown\n","verify_future":false},{"platform":"aruba_aoscx","running":"hostname cx1\nvlan 10\n name OLD\ninterface 1/1/1\n description old\n shutdown\n","intended":"hostname cx1\nvlan 10\n name NEW\ninterface 1/1/1\n description new\n no shutdown\n","verify_future":false},{"platform":"hp_comware5","running":"sysname cw1\ninterface GigabitEthernet1/0/1\n description old\n shutdown\n","intended":"sysname cw1\ninterface GigabitEthernet1/0/1\n description new\n undo shutdown\n","verify_future":false},{"platform":"hp_procurve","running":"hostname \"hp1\"\nvlan 10\n name \"OLD\"\n untagged Trk1-Trk2\n tagged 1/1-1/2\n exit\n","intended":"hostname \"hp1\"\nvlan 10\n name \"NEW\"\n untagged Trk1-Trk3\n tagged 1/1-1/4,2/A1-2/A2\n exit\n","verify_future":false},{"platform":"nokia_srl","verify_future":false,"running":"set / system name host-name srl1\nset / interface ethernet-1/1 description old\n","intended":"set / system name host-name srl1\nset / interface ethernet-1/1 description new\n"},{"platform":"ruckus_fastiron","running":"hostname fi1\nvlan 10 name OLD\ninterface ethernet 1/1/1\n port-name old\n disable\n","intended":"hostname fi1\nvlan 10 name NEW\ninterface ethernet 1/1/1\n port-name new\n enable\n","verify_future":false},{"platform":"huawei_vrp","running":"sysname vrp1\ninterface GigabitEthernet0/0/1\n undo shutdown\n description old\n","intended":"sysname vrp1\ninterface GigabitEthernet0/0/1\n shutdown\n description new\n","verify_future":false},{"platform":"generic","running":"hostname g1\nsection alpha\n key old\n","intended":"hostname g1\nsection alpha\n key new\nsection beta\n child 1\n"},{"platform":"cisco_ios","verify_future":false,"running":"hostname r-neg\nlogging console informational\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n","intended":"hostname r-neg\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n"},{"platform":"arista_eos","verify_future":false,"running":"hostname eos-neg\ninterface Ethernet1\n logging event link-status\n mtu 1500\n","intended":"hostname eos-neg\ninterface Ethernet1\n mtu 9000\n"},{"platform":"huawei_vrp","verify_future":false,"running":"sysname vrp-swap\nalias old-alias\nremark old-remark\nsnmp-agent community read cipher mysecret mib-view all\ninterface GigabitEthernet0/0/1\n description old\n","intended":"sysname vrp-swap\ninterface GigabitEthernet0/0/1\n description new\n"},{"platform":"hp_procurve","verify_future":false,"running":"hostname \"hp-neg\"\ninterface 1\n disable\n exit\n","intended":"hostname \"hp-neg\"\ninterface 1\n exit\n"}]},
    "hier_config_core_formats": {"xml_samples":["<root xmlns:xml=\"http://www.w3.org/XML/1998/namespace\" xmlns:h=\"http://www.w3.org/1999/xhtml\" xmlns:r=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" xmlns:w=\"http://schemas.xmlsoap.org/wsdl/\" xmlns:x=\"http://www.w3.org/2001/XMLSchema\" xmlns:i=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:d=\"http://purl.org/dc/elements/1.1/\"><h:div r:about=\"x\" w:name=\"y\" x:type=\"string\" i:nil=\"false\" d:title=\"doc\">&#65;&#x42;&amp;&lt;&gt;</h:div></root>","<?xml version=\"1.0\"?><?pi target?><config><interfaces><interface><name>eth0</name><mtu>1500</mtu></interface><interface><name>eth1</name><mtu>9000</mtu></interface></interfaces></config>"],"json_samples":["{\"system\":{\"host-name\":\"caf\\u00e9-\\ud83d\\ude80\",\"note\":\"r\\u00e9sum\\u00e9 \\ud83d\\udd25 \\b\\f\\n\\r\\t\",\"nums\":[0,-42,3.14159],\"flags\":[true,false,null]}}"],"set_samples":["/* block comment */\nsystem {\n    # hash comment\n    host-name \"junos-core\";\n    ntp {\n        server [ 10.0.0.1 10.0.0.2 ];\n    }\n}\ninactive: interfaces {\n    ge-0/0/0 {\n        unit 0 {\n            family inet {\n                address 10.0.0.1/30;\n            }\n        }\n    }\n}\n"]},
    "hier_config_core_views": {"cases":[{"platform":"hp_procurve","expected_hostname":"hp-core-ranges","config":"hostname \"hp-core-ranges\"\nsnmp-server location \"DC-East\"\nip default-gateway 10.0.0.1\ntrunk 1/1-1/2 trk1 lacp\ntrunk 1/3-1/4 trk2 lacp\ntrunk 2/A1-2/A2 trk3 lacp\ninterface 1/1\n speed-duplex 10-full\n exit\ninterface 1/2\n speed-duplex 100-half\n exit\ninterface 1/3\n speed-duplex 1000-full\n exit\ninterface 1/4\n speed-duplex auto-10\n exit\ninterface 2/A1\n speed-duplex auto-100\n exit\ninterface 2/A2\n speed-duplex auto-10g\n exit\nvlan 10\n name \"TRK_VLAN\"\n untagged Trk1-Trk3\n tagged 1/1-1/4,2/A1-2/A4,2/B1-2/B2\n exit\ninterface 1/5\n speed-duplex auto-10-100\n exit\n"},{"platform":"cisco_nxos","expected_hostname":"nxos-leaf-1","config":"hostname nxos-leaf-1\nsnmp-server location \"Row3-Cab2\"\nvlan 10\n name APP\nvlan 20\n name DB\ninterface port-channel10\n description vpc-peer\n switchport mode trunk\n switchport trunk native vlan 10\n switchport trunk allowed vlan 10,20\n no shutdown\ninterface Ethernet1/1\n description lag-member\n channel-group 10 mode active\n speed 10000\n duplex full\n no shutdown\ninterface Ethernet1/2\n description access-port\n switchport mode access\n switchport access vlan 10\n no shutdown\ninterface Ethernet1/3.100\n encapsulation dot1q 100\n ip address 10.100.1.1/24\n no shutdown\ninterface Vlan10\n ip address 10.10.1.1/24\n no shutdown\ninterface loopback0\n ip address 192.0.2.99/32\n"},{"platform":"arista_eos","expected_hostname":"eos-agg-1","config":"hostname eos-agg-1\nvlan 10,20\ninterface Port-Channel10\n switchport mode trunk\n switchport trunk native vlan 10\n switchport trunk allowed vlan 10,20,99\n no shutdown\ninterface Ethernet1\n channel-group 10 mode active\n no shutdown\ninterface Ethernet2.100\n encapsulation dot1q vlan 100\n ip address 10.100.2.1/24\ninterface Vlan10\n ip address 10.10.2.1/24\ninterface Loopback0\n ip address 192.0.2.88/32\n"}]}
  }
]"#;

#[test]
fn test_answer_and_questions_invariants() {
    let (snap, dp) = minimal_snapshot_and_dataplane();
    run_answer_and_questions_invariants_check("engine_and_api_invariants", &snap, &dp, 2500);
}

#[test]
fn test_questions_deep_surface_invariants() {
    let (snap, dp) = minimal_snapshot_and_dataplane();
    run_questions_deep_surface_invariants_check("engine_and_api_invariants", &snap, &dp);
}

#[test]
fn test_hier_config_core_remediation_formats_views_and_tree_driver() {
    let suites: Vec<serde_json::Value> =
        serde_json::from_str(CORE_REMEDIATION_CASES_JSON).expect("parse core cases json");
    for suite in &suites {
        let name = suite["name"].as_str().unwrap_or("core_suite");
        run_hier_config_core_remediation_check(name, &suite["hier_config_core_remediation"]);
        run_hier_config_core_formats_check(name, &suite["hier_config_core_formats"]);
        run_hier_config_core_views_check(name, &suite["hier_config_core_views"]);
        run_hier_config_core_tree_driver_check();
    }
}

#[test]
fn test_bgp_ir_and_nat_acl_deep_invariants() {
    run_bgp_ir_and_nat_acl_deep_invariants_check("engine_and_api_invariants");
}

#[test]
fn test_dataplane_fib_arena_bdd_invariants() {
    run_dataplane_fib_arena_bdd_invariants_check();
}

#[test]
fn test_topology_l2_snapshot_invariants() {
    run_topology_l2_snapshot_invariants_check();
}

#[test]
fn test_core_ir_deep_invariants() {
    let (snap, dp) = minimal_snapshot_and_dataplane();
    run_core_ir_deep_invariants_check(&snap, &dp);
}

#[test]
fn test_engine_primitives_invariants() {
    verify_engine_invariants();
}

#[test]
fn test_wave2_wave3_wave4_rust_api_invariants() {
    run_openconfig_codec_suite_check("engine_and_api_invariants");
    run_minesweeper_wave3_suite_check();
    run_igp_wave2_suite_check();
    run_dataplane_wave2_security_suite_check();
    run_questions_wave3_suite_check();
}
