//! Internal engine, IR, dataplane, codec, core, and API surface invariant tests.
//!
//! Relocated out of `declarative_scenarios` so that declarative JSON scenarios
//! strictly exercise end-to-end config/topology/question flows while these tests
//! continue to enforce low-level data-structure, core, and Rust API invariants
//! as part of the workspace Rust test suite.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity, unused_imports)]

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
    ipv6_filter_line_reachability_with_config, pack_community, test_filter_with_config,
    test_ipv6_filter_with_config, test_soa_filter, unpack_community,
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
    CompareSameNameQuestion, DefinedStructuresQuestion, DestinationReachabilityQuestion,
    DetectLoopsQuestion, DifferentialReachabilityQuestion, DifferentialRoutesQuestion, EdgeType,
    EdgesQuestion, EigrpEdgesQuestion, EndpointSelector, EpistemicVerdict,
    EvpnL3VniPropertiesQuestion, EvpnRibQuestion, F5BigipVipConfigurationQuestion,
    FileParseStatusQuestion, FilterLineReachabilityQuestion, FilterTableQuestion,
    FindMatchingFilterLinesQuestion, FleetUnknownsSummaryQuestion, HeaderConstraint,
    InitIssuesQuestion, InterfaceMtuQuestion, InterfacePropertiesQuestion, IpOwnersQuestion,
    IpsecEdgesQuestion, IpsecSessionStatusQuestion, IsisEdgesQuestion,
    IsisSessionCompatibilityQuestion, Layer3EdgesQuestion, LinuxTcQosQuestion,
    LoopbackMultipathConsistencyQuestion, LpmRoutesQuestion, MlagPropertiesQuestion, MtuComparator,
    MultipathConsistencyQuestion, NamedStructuresQuestion, NatRulesQuestion, NetworkAssertion,
    NetworkAuditSuite, NfvChainsQuestion, NodePropertiesQuestion, OspfAreaConfigurationQuestion,
    OspfEdgesQuestion, OspfInterfaceConfigurationQuestion, OspfProcessConfigurationQuestion,
    OspfSessionCompatibilityQuestion, OutliersQuestion, ParseWarningQuestion, PrefixTracerQuestion,
    QuestionError, ReachabilityQuestion, ReferencedStructuresQuestion, ResidualCategory,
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
        .routing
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

fn run_answer_and_questions_invariants_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    route_count: usize,
) {
    use std::fmt::Write as _;
    // 1. Bulk-route snapshot (> 2,048 rows) for LazySegmentedColumnar & Columnar storage.
    let mut cfg = String::from(
        "hostname bulk-rtr\nvrf definition cust-a\n address-family ipv4\n exit-address-family\n!\n\
         interface GigabitEthernet0/0\n ip address 10.250.0.1 255.255.255.0\n ipv6 address 2001:db8:fa::1/64\n no shutdown\n!\n\
         interface GigabitEthernet0/1\n vrf forwarding cust-a\n ip address 10.251.0.1 255.255.255.0\n no shutdown\n!\n",
    );
    append_ios_static_routes(&mut cfg, route_count.saturating_sub(150), "10.250.0.2");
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
    let (_, bulk_dp) = dp_from_ios(&[("bulk-rtr", &cfg)]);

    let lazy_table = RoutesQuestion::new().execute(&bulk_dp);
    assert!(
        lazy_table.len() > 2_048,
        "scenario '{scenario_name}': expected >2048 routes for lazy segmented path, got {}",
        lazy_table.len()
    );
    assert!(!lazy_table.is_empty());
    for (idx, col_name) in [
        (0, "network"),
        (lazy_table.len() / 2, "node"),
        (lazy_table.len() - 1, "vrf"),
    ] {
        assert!(
            lazy_table
                .row_at(idx)
                .expect("lazy row")
                .get(col_name)
                .is_some()
        );
    }
    assert_eq!(lazy_table.question(), "routes");
    assert_ne!(lazy_table.columns().len(), 0);
    let _ = exercise_answer_table_lifecycle(lazy_table, 25, Some("\"routes\""));

    // Columnar storage (<= 2048 rows) with limit & prefix filters.
    assert!(
        RoutesQuestion::new()
            .with_limit(0)
            .execute(&bulk_dp)
            .is_empty()
    );
    let limited_small = RoutesQuestion::new().with_limit(12).execute(&bulk_dp);
    assert_eq!(limited_small.len(), 12);
    let _ = exercise_answer_table_lifecycle(limited_small, 6, Some("\"routes\""));

    assert!(
        !RoutesQuestion::new()
            .with_prefix(pfx("198.18.0.0/24"))
            .execute(&bulk_dp)
            .is_empty()
    );
    assert!(
        RoutesQuestion::new()
            .with_prefix(pfx("203.0.113.0/24"))
            .execute(&bulk_dp)
            .is_empty()
    );

    // 2. AnswerRow & AnswerValue ordering/equality/mutation across all variants.
    let mut r_default = AnswerRow::default();
    assert!(r_default.is_empty());
    for (k, v) in [
        ("b", AnswerValue::from(true)),
        ("a", AnswerValue::from(-5_i64)),
        ("c", AnswerValue::from(10_u64)),
        ("e", AnswerValue::from("hello")),
        ("f", AnswerValue::Null),
        ("g", AnswerValue::from(vec![AnswerValue::from(1_u8)])),
        (
            "h",
            AnswerValue::from(BTreeMap::from([("k".to_string(), AnswerValue::from("v"))])),
        ),
    ] {
        r_default.insert(k, v);
    }
    assert_eqs!(r_default.len() => 7, r_default.values().count() => 7);
    let mut r_other = r_default.clone();
    r_other.insert("e", AnswerValue::from("world"));
    assert_ne!(r_default, r_other);
    assert!(r_default < r_other && r_default.partial_cmp(&r_other).is_some());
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
            let _ = (a.cmp(b), a == b);
        }
    }

    // 3. HeaderConstraint FDD/BDD encoding (IPv4 + IPv6 + dual-stack) and QuestionError Display/source.
    let mut fdd_arena = FddArena::new();
    let hc_v4_full = hc_v4()
        .with_src_ipv4(hs_v4(10, 0, 0, 0, 24))
        .with_dst_ipv4(hs_v4(10, 1, 0, 0, 24))
        .with_ip_protocol(6)
        .with_src_port(HsPortRange::single(12345))
        .with_dst_port(HsPortRange::single(443))
        .with_icmp_type(8)
        .with_icmp_code(0)
        .with_tcp_flags(TcpFlagsMatch::new(
            TcpFlags::SYN | TcpFlags::ACK,
            TcpFlags::SYN,
        ));
    let hc_v6 = HeaderConstraint::ipv6()
        .with_src_ipv6(hs_v6_str("2001:db8:1::", 64))
        .with_dst_ipv6(hs_v6_str("2001:db8:2::", 64))
        .with_ip_protocol(58)
        .with_icmp_type(128)
        .with_icmp_code(0)
        .with_tcp_flags(TcpFlagsMatch::new(TcpFlags::SYN, TcpFlags::SYN));
    let hc_any = HeaderConstraint::any();
    let mut bdd_arena = BddArena::new();
    for (hc, exp_v4, exp_v6) in [
        (&hc_v4_full, true, false),
        (&hc_v6, false, true),
        (&hc_any, true, true),
    ] {
        assert_eq!(hc.encode_ipv4_fdd(&mut fdd_arena).is_some(), exp_v4);
        assert_eq!(hc.encode_ipv6_fdd(&mut fdd_arena).is_some(), exp_v6);
        let _ = hc.encode(&mut bdd_arena).expect("encode bdd");
    }

    if let Err(err) = ReachabilityQuestion::new()
        .with_headers(hc_v4_full)
        .with_max_bdd_nodes(1)
        .execute(dataplane)
    {
        assert_ne!(err.to_string(), "");
        assert!(std::error::Error::source(&err).is_some());
    }

    // 4. DifferentialReachabilityQuestion, BidirectionalTracerouteQuestion, EdgesQuestion.
    let _ = DifferentialReachabilityQuestion::new()
        .with_headers(hc_v4())
        .with_target_dispositions(vec![FlowDisposition::Accepted, FlowDisposition::DeniedIn])
        .with_max_hops(16)
        .with_max_bdd_nodes(200_000)
        .execute_snapshots(snapshot, snapshot)
        .expect("differential reachability execute_snapshots");

    if let Some((first_node, _)) = snapshot.devices().iter().next() {
        let _ = BidirectionalTracerouteQuestion::new(
            loc(first_node),
            tcp_syn_flow(ip4("10.0.0.1"), ip4("10.0.0.2"), 40000, 443),
        )
        .with_max_hops(12)
        .execute(dataplane);
    }

    let topo = dataplane.topology();
    for et in [
        EdgeType::Layer1,
        EdgeType::Layer2,
        EdgeType::Layer3,
        EdgeType::Eigrp,
    ] {
        let _ = EdgesQuestion::new(et).execute_with_topology(snapshot, topo);
    }
    let _ = EdgesQuestion::new(EdgeType::Eigrp)
        .with_limit(5)
        .execute_dataplane(dataplane);
}

fn run_questions_deep_surface_invariants_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) {
    // A. Bulk 2-router topology (>= 4,096 FIB entries)
    let mut r1_cfg = String::from(
        "hostname bulk-r1\nvrf definition cust-a\n address-family ipv4\n exit-address-family\n!\n\
         interface Loopback0\n ip address 10.99.255.1 255.255.255.255\n ipv6 address 2001:db8:ff::1/128\n!\n\
         interface GigabitEthernet0/0\n ip address 10.99.0.1 255.255.255.252\n ipv6 address 2001:db8:99::1/64\n no shutdown\n!\n\
         interface GigabitEthernet0/1\n vrf forwarding cust-a\n ip address 10.98.0.1 255.255.255.0\n no shutdown\n!\n\
         ip route 0.0.0.0 0.0.0.0 10.99.0.2\nip route 198.51.100.0 255.255.255.0 10.99.0.2\n\
         ip route 10.0.0.0 255.255.255.0 10.99.0.2 10\nip route 10.0.0.0 255.255.255.0 10.99.0.2 20\n\
         ip route 10.0.0.0 255.255.255.0 GigabitEthernet0/0 10.99.0.2\nip route 10.0.0.0 255.255.255.0 GigabitEthernet0/0\n\
         ip route 10.0.0.0 255.255.255.0 Null0\nipv6 route 2001:db8:dead::/48 2001:db8:99::2\nipv6 route 2001:db8:beef::/48 Null0\n",
    );
    append_ios_static_routes(&mut r1_cfg, 4_200, "10.99.0.2");
    let r2_cfg = "hostname bulk-r2\ninterface Loopback0\n ip address 10.99.255.2 255.255.255.255\n ipv6 address 2001:db8:ff::2/128\n!\n\
                  interface GigabitEthernet0/0\n ip address 10.99.0.2 255.255.255.252\n ipv6 address 2001:db8:99::2/64\n no shutdown\n!\n\
                  ip route 198.51.100.0 255.255.255.0 10.99.0.1\nipv6 route 2001:db8:dead::/48 2001:db8:99::1\n";
    let (_, bulk_dp) = dp_from_ios(&[("bulk-r1", &r1_cfg), ("bulk-r2", r2_cfg)]);

    assert_ne!(
        DetectLoopsQuestion::new()
            .execute(&bulk_dp)
            .expect("detect loops on bulk 4200-route topology")
            .len(),
        0,
        "scenario '{scenario_name}': expected forwarding loop on 198.51.100.0/24"
    );
    let _ = DetectLoopsQuestion::new()
        .with_start_location(loc("bulk-r1"))
        .with_headers(hc_v4())
        .with_max_hops(8)
        .with_max_bdd_nodes(200_000)
        .execute(&bulk_dp)
        .expect("scoped detect loops");

    let lazy_routes = RoutesQuestion::new().execute(&bulk_dp);
    assert!(lazy_routes.len() > 4_096 && !format!("{lazy_routes:?}").is_empty());
    let first_col_row = lazy_routes.row_at(0).expect("row 0");
    let mut mutated_col_row = first_col_row.clone();
    mutated_col_row.insert("node", AnswerValue::from("mutated-node"));
    mutated_col_row.insert("extra_col", AnswerValue::from(42_u64));
    assert_eq!(
        mutated_col_row.get("extra_col"),
        Some(&AnswerValue::UInt(42))
    );
    for other in [
        lazy_routes.row_at(1).expect("row 1"),
        lazy_routes.row_at(2_500).expect("row 2500"),
        mutated_col_row.clone(),
    ] {
        let _ = first_col_row.cmp(&other);
    }
    let _ = mutated_col_row.cmp(&first_col_row);

    let mut lazy_multi_sort = lazy_routes.clone();
    lazy_multi_sort.sort_rows();
    assert_eq!(lazy_multi_sort.iter().count(), lazy_routes.len());
    let mut lazy_multi_trunc = lazy_routes.clone();
    lazy_multi_trunc.truncate_rows(2_100);
    assert_eqs! {
        lazy_multi_trunc.len() => 2_100,
        lazy_routes.rows().len() => lazy_routes.len(),
        lazy_routes.rows().len() => lazy_routes.len(),
    }
    let _ = lazy_multi_trunc.to_json().expect("lazy multi json");

    let static_lazy = RoutesQuestion::new()
        .with_protocols(vec![RouteProtocol::Static])
        .execute(&bulk_dp);
    assert!(static_lazy.len() > 2_048);
    for idx in [0usize, 1, 2, 3, 4, 5, 100, static_lazy.len() - 1] {
        assert!(static_lazy.row_at(idx).is_some());
    }
    assert!(static_lazy.row_at(static_lazy.len() + 5).is_none());
    for target in ["10.0.0.0/24", "198.51.100.0/24"] {
        let _ = PrefixTracerQuestion::new(pfx(target)).execute(&bulk_dp);
    }
    let (mut trunc_zero, mut trunc_noop) = (lazy_routes.clone(), lazy_routes.clone());
    trunc_zero.truncate_rows(0);
    trunc_noop.truncate_rows(lazy_routes.len() + 100);
    assert!(trunc_zero.is_empty() && trunc_noop.len() == lazy_routes.len());
    assert_ne!(
        lazy_routes,
        AnswerTable::new("other_question", lazy_routes.columns().to_vec())
    );
    assert_ne!(lazy_routes, trunc_zero);

    // B. 4-router diamond ECMP topology
    let mk_mid = |idx: u8, in_oct: u8, out_oct: u8, acl: &str, in_acl: &str| {
        format!(
            "hostname ecmp-r{idx}\n{acl}interface GigabitEthernet0/0\n ip address 10.{in_oct}.0.2 255.255.255.252\n{in_acl} ipv6 address 2001:db8:{in_oct}::2/64\n no shutdown\n!\n\
             interface GigabitEthernet0/1\n ip address 10.{out_oct}.0.1 255.255.255.252\n ipv6 address 2001:db8:{out_oct}::1/64\n no shutdown\n!\n\
             ip route 10.1.1.1 255.255.255.255 10.{in_oct}.0.1\nip route 10.4.4.4 255.255.255.255 10.{out_oct}.0.2\n\
             ip route 10.40.0.0 255.255.255.0 10.{out_oct}.0.2\nip route 10.41.0.0 255.255.255.0 10.{out_oct}.0.2\n\
             ipv6 route 2001:db8:4::/64 2001:db8:{out_oct}::2\n"
        )
    };
    let d_r1 = "hostname ecmp-r1\ninterface Loopback0\n ip address 10.1.1.1 255.255.255.255\n ipv6 address 2001:db8:1::1/128\n!\n\
                interface GigabitEthernet0/0\n ip address 10.12.0.1 255.255.255.252\n ipv6 address 2001:db8:12::1/64\n no shutdown\n!\n\
                interface GigabitEthernet0/1\n ip address 10.13.0.1 255.255.255.252\n ipv6 address 2001:db8:13::1/64\n no shutdown\n!\n\
                ip route 10.4.4.4 255.255.255.255 10.12.0.2\nip route 10.4.4.4 255.255.255.255 10.13.0.2\n\
                ip route 10.40.0.0 255.255.255.0 10.12.0.2\nip route 10.40.0.0 255.255.255.0 10.13.0.2\n\
                ip route 10.41.0.0 255.255.255.0 10.12.0.2\nip route 10.41.0.0 255.255.255.0 10.13.0.2\n\
                ipv6 route 2001:db8:4::/64 2001:db8:12::2\nipv6 route 2001:db8:4::/64 2001:db8:13::2\n";
    let d_r2 = mk_mid(2, 12, 24, "", "");
    let d_r3 = mk_mid(
        3,
        13,
        34,
        "ip access-list extended BLOCK-41\n deny ip any 10.41.0.0 0.0.0.255\n permit ip any any\n!\n",
        " ip access-group BLOCK-41 in\n",
    );
    let d_r4 = "hostname ecmp-r4\ninterface Loopback0\n ip address 10.4.4.4 255.255.255.255\n ipv6 address 2001:db8:4::1/64\n!\n\
                interface Loopback1\n ip address 10.40.0.1 255.255.255.0\n!\ninterface Loopback2\n ip address 10.41.0.1 255.255.255.0\n!\n\
                interface GigabitEthernet0/0\n ip address 10.24.0.2 255.255.255.252\n ipv6 address 2001:db8:24::2/64\n no shutdown\n!\n\
                interface GigabitEthernet0/1\n ip address 10.34.0.2 255.255.255.252\n ipv6 address 2001:db8:34::2/64\n no shutdown\n!\n\
                ip route 10.1.1.1 255.255.255.255 10.24.0.1\nip route 10.12.0.0 255.255.255.252 10.24.0.1\n";
    let (ecmp_snap, ecmp_dp) = dp_from_ios(&[
        ("ecmp-r1", d_r1),
        ("ecmp-r2", &d_r2),
        ("ecmp-r3", &d_r3),
        ("ecmp-r4", d_r4),
    ]);

    let ecmp_r1_loc = loc("ecmp-r1");
    assert_ne!(
        MultipathConsistencyQuestion::new()
            .execute(&ecmp_dp)
            .expect("multipath")
            .len(),
        0
    );
    let _ = MultipathConsistencyQuestion::new()
        .with_start_location(ecmp_r1_loc.clone())
        .with_headers(hc_v4())
        .with_max_hops(16)
        .with_max_bdd_nodes(200_000)
        .execute(&ecmp_dp)
        .expect("scoped multipath");
    let _ = LoopbackMultipathConsistencyQuestion::new()
        .execute(&ecmp_dp)
        .expect("loopback mp");
    let _ = SubnetMultipathConsistencyQuestion::new()
        .execute(&ecmp_dp)
        .expect("subnet mp");
    let _ = BidirectionalReachabilityQuestion::new()
        .with_start_location(ecmp_r1_loc.clone())
        .with_headers(
            hc_v4()
                .with_src_ipv4(hs_v4(10, 1, 1, 1, 32))
                .with_dst_ipv4(hs_v4(10, 4, 4, 4, 32)),
        )
        .with_require_return_success(true)
        .with_max_hops(12)
        .with_max_bdd_nodes(200_000)
        .execute(&ecmp_dp)
        .expect("bidirectional reachability");

    let fwd_ok = tcp_syn_flow(ip4("10.1.1.1"), ip4("10.4.4.4"), 50000, 443);
    assert_ne!(
        BidirectionalTracerouteQuestion::new(ecmp_r1_loc.clone(), fwd_ok)
            .execute(&ecmp_dp)
            .len(),
        0
    );
    let _ = BidirectionalTracerouteQuestion::new(
        ecmp_r1_loc.clone(),
        Flow {
            dst_ip: v4_ip(198, 51, 100, 99),
            ..fwd_ok
        },
    )
    .execute(&ecmp_dp);

    // C. SearchFilters, CompareFilters, FindMatchingFilterLines, TablePredicate, FilterTable, Reachability epistemic
    let acl_hdr = "hostname fw-a\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n ipv6 address 2001:db8:1::1/64\n ip access-group EDGE-V4 in\n";
    let acl_cfg_a = format!(
        "{acl_hdr} ipv6 traffic-filter EDGE-V6 in\n no shutdown\n!\n\
         ip access-list extended EDGE-V4\n deny ip any host 10.0.0.10\n permit ip any 10.0.0.0 0.0.0.255\n!\n\
         ip access-list extended EDGE-V4-ALT\n deny ip any host 10.0.0.11\n permit ip any 10.0.0.0 0.0.0.255\n!\n\
         ipv6 access-list EDGE-V6\n deny ipv6 any host 2001:db8:1::10\n permit ipv6 any 2001:db8:1::/64\n!\n"
    );
    let acl_cfg_b = format!(
        "{acl_hdr} no shutdown\n!\n\
         ip access-list extended EDGE-V4\n deny ip any host 10.0.0.10\n deny ip any host 10.0.0.20\n permit ip any 10.0.0.0 0.0.0.255\n!\n"
    );
    let snap_acl_a = snapshot_from_ios(&[("fw-a", &acl_cfg_a)]);
    let snap_acl_b = snapshot_from_ios(&[("fw-a", &acl_cfg_b)]);

    let v4_hdr = |a, b, c, d, l| hc_v4().with_dst_ipv4(hs_v4(a, b, c, d, l));
    let v6_hdr = |a: &str, l: u8| HeaderConstraint::ipv6().with_dst_ipv6(hs_v6_str(a, l));
    for (action, hdr, filter, expected_len) in [
        (AclAction::Permit, v4_hdr(10, 0, 0, 0, 24), "EDGE-V4", 1),
        (AclAction::Deny, v4_hdr(10, 0, 0, 0, 23), "EDGE-V4", 1),
        (AclAction::Deny, v4_hdr(10, 0, 0, 2, 32), "EDGE-V4", 0),
        (AclAction::Permit, v6_hdr("2001:db8:1::", 64), "EDGE-V6", 1),
        (AclAction::Deny, v6_hdr("2001:db8::", 48), "EDGE-V6", 1),
        (AclAction::Deny, v6_hdr("2001:db8:1::2", 128), "EDGE-V6", 0),
    ] {
        let tbl = SearchFiltersQuestion::new(action)
            .with_headers(hdr)
            .with_filters(svec(&[filter]))
            .execute(&snap_acl_a)
            .expect("search filters");
        assert_eq!(tbl.len(), expected_len);
    }

    let cf = CompareFiltersQuestion::new;
    assert!(cf().execute_same_snapshot(&snap_acl_a).is_err());
    assert!(
        cf().with_reference_filter("EDGE-V4")
            .execute_same_snapshot(&snap_acl_a)
            .is_err()
    );
    assert_ne!(
        cf().with_reference_filter("EDGE-V4")
            .with_filters(svec(&["EDGE-V4-ALT"]))
            .with_max_bdd_nodes(100_000)
            .execute_same_snapshot(&snap_acl_a)
            .expect("compare same")
            .len(),
        0
    );
    let cmp_diff = cf()
        .with_nodes(svec(&["fw-a"]))
        .with_filters(svec(&["EDGE-V4"]))
        .with_max_bdd_nodes(100_000)
        .execute_differential(&snap_acl_a, &snap_acl_b)
        .expect("compare differential");
    assert_ne!(cmp_diff.len(), 0);

    for action in [AclAction::Permit, AclAction::Deny] {
        let _ = FindMatchingFilterLinesQuestion::new()
            .with_action(action)
            .with_max_bdd_nodes(100_000)
            .execute(&snap_acl_a)
            .expect("find matching");
    }

    for bad in ["no_operator_here", "== value_without_col"] {
        assert!(TablePredicate::parse(bad).is_err());
    }
    let pred_eq = TablePredicate::parse("Node == 'fw-a'").expect("pred eq");
    let pred_ne = TablePredicate::parse("Filter_Name != \"NONE\"").expect("pred ne");
    let pred_regex = TablePredicate::parse("Filter_Name ~= EDGE-.*").expect("pred re");
    assert_eqs! {
        pred_eq.op => TableFilterOp::Equals,
        pred_ne.op => TableFilterOp::NotEquals,
        pred_regex.op => TableFilterOp::RegexMatch,
    }
    let ft = FilterTableQuestion::new;
    assert_ne!(
        ft().with_columns(svec(&["Node", "Filter_Name"]))
            .with_filter("Filter_Name ~= EDGE-V4")
            .with_predicate(pred_eq)
            .with_predicate(pred_ne)
            .execute(&cmp_diff)
            .expect("filterTable valid")
            .len(),
        0
    );
    assert!(
        ft().with_columns(svec(&["does_not_exist"]))
            .execute(&cmp_diff)
            .is_err()
    );
    assert!(
        ft().with_filter("Filter_Name ~= [unclosed")
            .execute(&cmp_diff)
            .is_err()
    );

    let _ = ReachabilityQuestion::new()
        .with_start_location(ecmp_r1_loc)
        .with_headers(HeaderConstraint::any())
        .with_actions(vec![FlowDisposition::Accepted])
        .execute_with_epistemic(&ecmp_dp)
        .expect("execute_with_epistemic factored");

    let nodes_4 = ["ecmp-r1", "ecmp-r2", "ecmp-r3", "ecmp-r4"];
    let reach_par = (0..16usize).fold(ReachabilityQuestion::new().with_headers(hc_v4()), |q, i| {
        q.with_start_location(loc(nodes_4[i % 4]))
    });
    let _ = reach_par
        .execute_with_epistemic(&ecmp_dp)
        .expect("execute_with_epistemic parallel");
    let _ =
        EdgesQuestion::new(EdgeType::Layer3).execute_with_topology(&ecmp_snap, ecmp_dp.topology());

    // D. NetworkAuditSuite
    let mut cand_snap = ecmp_snap.clone();
    let blocked_r4 = "hostname ecmp-r4\nip access-list extended DENY-ALL\n deny ip any any\n!\n\
                      interface Loopback0\n ip address 10.4.4.4 255.255.255.255\n!\n\
                      interface GigabitEthernet0/0\n ip address 10.24.0.2 255.255.255.252\n ip access-group DENY-ALL in\n no shutdown\n!\n\
                      interface GigabitEthernet0/1\n ip address 10.34.0.2 255.255.255.252\n ip access-group DENY-ALL in\n no shutdown\n!\n";
    cand_snap.insert_devices([("ecmp-r4".to_string(), parse_ios(blocked_r4))]);
    let cand_dp = Dataplane::from_snapshot(&cand_snap);

    let empty_suite = NetworkAuditSuite::new();
    assert!(empty_suite.is_empty());
    assert_eq!(empty_suite.len(), 0);

    let dev = EndpointSelector::device;
    let net = |s: &str| EndpointSelector::parse_network(s).expect("v4");
    let v4_h = Some(hc_v4());
    let no_reg = |src, dst, h| NetworkAssertion::NoConnectivityRegression {
        protected_flows: vec![(src, dst, h)],
    };
    let mp = |src, dst, headers| NetworkAssertion::MultipathConsistency { src, dst, headers };
    let l3_adj = |a: &str, b: &str| NetworkAssertion::L3Adjacency {
        device_a: a.into(),
        device_b: b.into(),
    };
    let (er1, er4, gs, gd) = (
        dev("ecmp-r1"),
        dev("ecmp-r4"),
        dev("ghost-src"),
        dev("ghost-dst"),
    );

    let diff_pass_suite = NetworkAuditSuite::new()
        .with_assertion(
            "no-regression-pass",
            no_reg(
                er1.clone(),
                EndpointSelector::interface("ecmp-r4", "Loopback0"),
                v4_h.clone(),
            ),
        )
        .with_assertion("l3-adj", l3_adj("ecmp-r1", "ecmp-r2"));
    assert!(!diff_pass_suite.is_empty() && diff_pass_suite.len() == 2);
    assert!(
        diff_pass_suite
            .evaluate_differential(&ecmp_dp, &ecmp_dp)
            .all_passed()
    );
    assert!(
        !diff_pass_suite
            .evaluate_differential(&ecmp_dp, &cand_dp)
            .all_passed()
    );

    let mut edge_audit = NetworkAuditSuite::new()
        .with_assertion("no-reg-missing-src", no_reg(gs.clone(), er4.clone(), None))
        .with_assertion("no-reg-missing-dst", no_reg(er1.clone(), gd.clone(), None))
        .with_assertion(
            "mp-fail",
            mp(er1.clone(), net("10.41.0.0/24"), v4_h.clone()),
        )
        .assert_ospf_adjacency("ospf-missing", "ecmp-r1", "ecmp-r2", Some(0))
        .assert_isis_adjacency(
            "isis-missing",
            "ecmp-r1",
            "ecmp-r2",
            Some(IsisLevel::Level2),
        );
    for (n, s, d, h) in [
        (
            "cannot-reach-violated",
            er1.clone(),
            er4.clone(),
            v4_h.clone(),
        ),
        ("cannot-reach-missing-src", gs.clone(), er4, None),
    ] {
        edge_audit = edge_audit.assert_network_cannot_reach(n, s, d, h);
    }
    for (n, s, d, h, all) in [
        (
            "can-reach-all-fail",
            er1.clone(),
            net("10.41.0.0/24"),
            v4_h.clone(),
            true,
        ),
        (
            "can-reach-any-fail",
            er1.clone(),
            net("203.0.113.0/24"),
            v4_h.clone(),
            false,
        ),
        ("can-reach-missing-dst", er1, gd.clone(), None, false),
    ] {
        edge_audit = edge_audit.assert_network_can_reach(n, s, d, h, all);
    }
    assert!(
        !edge_audit
            .evaluate_differential(&ecmp_dp, &ecmp_dp)
            .all_passed()
    );

    let ospf_audit = NetworkAuditSuite::new()
        .assert_ospf_adjacency("ospf-area-ok", "edge1", "core1", Some(0))
        .assert_ospf_adjacency("ospf-area-mismatch", "edge1", "core1", Some(99))
        .assert_network_can_reach(
            "can-reach-all-pass",
            dev("edge1"),
            dev("core1"),
            v4_h.clone(),
            true,
        )
        .assert_network_cannot_reach(
            "cannot-reach-net-pass",
            net("10.200.1.1/32"),
            net("198.51.100.0/24"),
            v4_h,
        )
        .with_assertion("mp-missing-src", mp(gs, dev("core1"), None))
        .with_assertion("mp-missing-dst", mp(dev("edge1"), gd, None));
    assert!(!ospf_audit.evaluate(snapshot, dataplane).all_passed());

    let mk_isis = |i: u8| {
        format!(
            "hostname isis-r{i}\nrouter isis CORE\n net 49.0001.0000.0000.000{i}.00\n is-type level-2-only\n!\ninterface GigabitEthernet0/0\n ip address 10.77.0.{i} 255.255.255.252\n ip router isis CORE\n no shutdown\n"
        )
    };
    let (isis_r1, isis_r2) = (mk_isis(1), mk_isis(2));
    let (isis_snap, isis_dp) = dp_from_ios(&[("isis-r1", &isis_r1), ("isis-r2", &isis_r2)]);
    let isis_audit = NetworkAuditSuite::new()
        .assert_isis_adjacency("isis-l2-ok", "isis-r1", "isis-r2", Some(IsisLevel::Level2))
        .assert_isis_adjacency(
            "isis-l1-mismatch",
            "isis-r1",
            "isis-r2",
            Some(IsisLevel::Level1),
        );
    assert!(!isis_audit.evaluate(&isis_snap, &isis_dp).all_passed());

    // E. Layer3Edges, BgpEdges, OspfEdges, TransferBddValidation
    assert!(!Layer3EdgesQuestion::new().execute(&ecmp_snap).is_empty());
    assert_eq!(
        Layer3EdgesQuestion::new()
            .with_nodes(svec(&["ecmp-r1"]))
            .with_remote_nodes(svec(&["ecmp-r2"]))
            .with_limit(1)
            .execute_dataplane(&ecmp_dp)
            .len(),
        1
    );
    let _ = (
        BgpEdgesQuestion::new().execute_snapshot(snapshot),
        OspfEdgesQuestion::new().execute_snapshot(snapshot),
        TransferBddValidationQuestion::new()
            .with_retain_all_paths(true)
            .execute(snapshot),
    );

    // F. Introspection & Unknowns
    let mk_cohort = |idx: u8, acl: &str, pl: &str, mtu: u16, extra: &str| {
        format!(
            "hostname cohort-{idx}\nip access-list extended SHARED-ACL\n {acl}\n!\n\
             ip prefix-list SHARED-PL seq 10 permit {pl}\n!\n\
             interface GigabitEthernet0/0\n ip address 10.50.0.{idx} 255.255.255.0\n mtu {mtu}\n{extra} no shutdown\n!\n"
        )
    };
    let res_cfg_1 = format!(
        "{}interface GigabitEthernet0/1\n vrf forwarding UNDEF-VRF\n ip address 10.51.0.1 255.255.255.0\n no shutdown\n!\n\
         router bgp 65050\n neighbor 10.50.0.99 description orphan-peer\n!\nmpls ip\nmystery-vendor-knob foo bar\n",
        mk_cohort(
            1,
            "permit ip any 10.0.0.0 0.0.0.255",
            "10.50.0.0/24",
            1400,
            " ip access-group UNDEF-ACL in\n"
        )
    );
    let res_cfg_2 = mk_cohort(
        2,
        "permit ip any 10.0.0.0 0.0.0.255",
        "10.50.0.0/24",
        1500,
        "",
    );
    let res_cfg_3 = mk_cohort(3, "deny ip any any", "10.99.0.0/24", 9000, "");
    let fgt_runtime_unk = "config system global\n set hostname fgt-unk\nend\n\
        config firewall address\n edit \"FQDN-HOST\"\n  set type fqdn\n  set fqdn \"api.example.invalid\"\n next\nend\n\
        config firewall addrgrp\n edit \"FQDN-GRP\"\n  set member \"FQDN-HOST\"\n next\nend\n\
        config firewall policy\n edit 1\n  set name \"ALLOW-CLOUD\"\n  set srcintf \"port1\"\n  set dstintf \"port2\"\n  \
        set srcaddr \"all\"\n  set dstaddr \"FQDN-GRP\"\n  set internet-service enable\n  set internet-service-id 65536\n  \
        set action accept\n  set webfilter-profile \"strict-web\"\n next\nend\n";
    let f5_undef_pool = "ltm virtual /Common/vs-orphan {\n    destination /Common/10.50.0.50:443\n    pool /Common/MISSING-POOL\n}\n";
    let mut intro_snap = snapshot_from_ios(&[
        ("cohort-1", &res_cfg_1),
        ("cohort-2", &res_cfg_2),
        ("cohort-3", &res_cfg_3),
    ]);
    let mut f5_ndc = parse_device(Platform::Generic, "hostname f5-orphan\n");
    parse_f5_bigip_lb(f5_undef_pool, &mut f5_ndc.neutral);
    intro_snap.insert_devices([
        (
            "fgt-unk".to_string(),
            parse_device(Platform::FortinetFortios, fgt_runtime_unk),
        ),
        ("f5-orphan".to_string(), f5_ndc),
    ]);
    let mut raw_l1 = Layer1Topology::new();
    raw_l1.add_edge(Layer1Edge::new(
        NodeInterface::new("cohort-1", "GigabitEthernet0/0"),
        NodeInterface::new("nonexistent-node", "Ethernet99"),
    ));
    intro_snap = intro_snap
        .with_host(host_v4("web-host-1", "eth0", "10.50.0.10/24", "10.50.0.1"))
        .with_layer1(raw_l1);

    let fps_tbl = FileParseStatusQuestion::new()
        .with_file_names(BTreeMap::from([(
            "cohort-1".into(),
            "configs/cohort-1.cfg".into(),
        )]))
        .with_iptables_files(BTreeMap::from([(
            "web-host-1".into(),
            "iptables/web-host-1.iptables".into(),
        )]))
        .with_include_hosts(true)
        .execute(&intro_snap);
    assert!(fps_tbl.len() >= 5);
    assert!(!InitIssuesQuestion::new().execute(&intro_snap).is_empty());
    let _ = (
        ParseWarningQuestion::new().execute(&intro_snap),
        ViConversionWarningQuestion::new().execute(&intro_snap),
    );

    for (raw, expected) in [
        ("<", MtuComparator::Lt),
        ("<=", MtuComparator::Le),
        ("==", MtuComparator::Eq),
        (">=", MtuComparator::Ge),
        (">", MtuComparator::Gt),
    ] {
        let parsed = MtuComparator::parse(raw).expect("valid comparator");
        assert_eq!((parsed, parsed.as_str()), (expected, raw));
    }
    assert!(MtuComparator::parse("!=").is_err());
    assert!(
        !InterfaceMtuQuestion::default()
            .with_default_mtu(1500)
            .execute(&intro_snap)
            .is_empty()
    );
    let _ = (
        OutliersQuestion::new()
            .with_min_cohort_size(2)
            .execute(&intro_snap),
        CompareSameNameQuestion::new()
            .with_only_different(true)
            .execute(&intro_snap),
        A10VirtualServerConfigurationQuestion::new()
            .with_vips(vec![v4_ip(10, 200, 1, 1)])
            .execute(dataplane),
    );

    assert!(
        !UnknownsLedger::from_device(&intro_snap, "cohort-1")
            .to_answer_table()
            .is_empty()
    );
    let (verdict, _) =
        epistemic_verdict_for_devices(&intro_snap, &BTreeSet::from(["cohort-1".into()]));
    assert_ne!(verdict.to_string(), "");
    assert_non_empty_display([
        EpistemicVerdict::Proven,
        EpistemicVerdict::Conditional,
        EpistemicVerdict::Unverifiable,
    ]);
    assert_non_empty_display([
        ResidualCategory::RoutingProtocol,
        ResidualCategory::AclOrFirewall,
        ResidualCategory::NatOrPbr,
        ResidualCategory::InterfaceOrL2,
        ResidualCategory::QosOrTrafficControl,
        ResidualCategory::SystemOrManagement,
        ResidualCategory::Other,
    ]);
    assert!(
        !UnknownsLedgerQuestion::new()
            .with_include_dormant(true)
            .execute(&intro_snap)
            .is_empty()
    );
    let _ = (
        UnknownsLedgerQuestion::new()
            .with_nodes(["cohort-1".into()])
            .with_include_dormant(false)
            .execute(&intro_snap),
        FleetUnknownsSummaryQuestion::new()
            .with_include_benign(true)
            .execute(&intro_snap),
        PrefixTracerQuestion::new(pfx("10.200.1.1/32")).execute(dataplane),
        PrefixTracerQuestion::new(pfx("10.200.3.3/32")).execute(dataplane),
    );

    // G. specifiers.rs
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
    for spec in ["/^cohort-[1-3]{1}$/", "/(cohort-1|cohort-2)/"] {
        let _ = ResolveNodeSpecifierQuestion::new(spec).execute(&intro_snap);
    }
    for spec in ["cohort-1[/GigabitEthernet0\\/[0-9]+/]", "@vrf(default)"] {
        let _ = ResolveInterfaceSpecifierQuestion::new(spec).execute(&intro_snap);
    }
    for spec in [
        "10.50.0.1-10.50.0.5, 2001:db8::1-2001:db8::5",
        "cohort-1[GigabitEthernet0/0]",
        "10.50.0.0/24 & 10.50.0.0/25 \\ 10.50.0.1",
    ] {
        let _ = ResolveIpSpecifierQuestion::new(spec).execute(&intro_snap);
    }
    let _ = (
        ResolveLocationSpecifierQuestion::new("@enter(cohort-1[GigabitEthernet0/0])")
            .execute(&intro_snap),
        ResolveIpsOfLocationSpecifierQuestion::new("cohort-1").execute(&intro_snap),
        ResolveFilterSpecifierQuestion::new("cohort-1[/SHARED-.*/]").execute(&intro_snap),
    );
}

fn run_hier_config_core_remediation_check(scenario_name: &str, p: &serde_json::Value) {
    let cases = p["cases"].as_array().expect("params.cases array");
    for (idx, case) in cases.iter().enumerate() {
        let platform: Platform = case["platform"]
            .as_str()
            .expect("case.platform")
            .parse()
            .expect("valid core Platform");
        let running = case["running"].as_str().expect("case.running");
        let intended = case["intended"].as_str().expect("case.intended");

        let mut wf = WorkflowRemediation::from_strings(platform, running, intended)
            .unwrap_or_else(|e| panic!("scenario '{scenario_name}' case {idx}: {e}"));
        let rem_text = wf.remediation_text(&[], &[]).expect("remediation_text");
        let _ = wf.rollback_text(&[], &[]).expect("rollback_text");
        let _ = wf.remediation_config().expect("remediation_config");
        let _ = wf.remediation_config_mut().expect("remediation_config_mut");
        let _ = wf.rollback_config().expect("rollback_config");
        let _ = wf.rollback_config_mut().expect("rollback_config_mut");

        let tag_rules = vec![TagRule {
            match_rules: vec![mr_sw("interface ")],
            apply_tags: BTreeSet::from(["net".to_string()]),
        }];
        wf.apply_remediation_tag_rules(&tag_rules)
            .expect("apply_remediation_tag_rules");
        let _ = (wf.remediation_netconf_xml(None), wf.remediation_gnmi(None));
        let rem_tree = wf.take_remediation().expect("take_remediation");
        let rb_tree = wf.take_rollback().expect("take_rollback");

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
        if case["verify_future"].as_bool().unwrap_or(true) {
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

        let _ = run_tree.difference(&int_tree).expect("Tree::difference");
        let _ = run_tree
            .config_to_get_to(&int_tree)
            .expect("Tree::config_to_get_to");
        let mut target_rem = Tree::for_platform(platform);
        remediation::config_to_get_to_into(&run_tree, &int_tree, &mut target_rem)
            .expect("config_to_get_to_into");
        let _ = remediation::children_equal(&run_tree, run_tree.root, &int_tree, int_tree.root);
    }

    let ios_t = Tree::from_str(Platform::CiscoIos, "hostname r1\n").expect("ios");
    let ios_root = ios_t.root;
    let eos_t = Tree::from_str(Platform::AristaEos, "hostname r1\n").expect("eos");
    assert_non_empty_display([
        WorkflowRemediation::new(ios_t, eos_t).expect_err("platform mismatch"),
        TreeError::NodeNotFound(ios_root).into(),
        FormatError::Invalid("bad".into()).into(),
    ]);
    assert_non_empty_display([
        TreeError::EmptyText,
        TreeError::DuplicateChild(vec!["a".into()]),
        TreeError::NodeNotFound(ios_root),
        TreeError::InvalidParent(ios_root),
        TreeError::UnterminatedBanner("^C".into()),
        TreeError::InvalidRegex("bad".into()),
        TreeError::MaxDepthExceeded(64),
    ]);

    for (raw, expected) in [
        ("10 permit ip any any", "permit ip any any"),
        ("permit ip any any", "permit ip any any"),
    ] {
        assert_eq!(remediation::strip_acl_sequence_number(raw), expected);
    }
    let mut ov_driver = drv(Platform::CiscoIos);
    ov_driver
        .rules
        .sectional_overwrite
        .push(SectionalOverwriteRule {
            match_rules: vec![mr_sw("route-map ")],
        });
    ov_driver
        .rules
        .sectional_overwrite_no_negate
        .push(SectionalOverwriteNoNegateRule {
            match_rules: vec![mr_sw("policy-map ")],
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

fn run_hier_config_core_formats_check(scenario_name: &str, p: &serde_json::Value) {
    assert_display_eq_as_str!([StructuredFormat::Json, StructuredFormat::Xml]);
    for (input, exp) in [
        ("{\"a\":1}", Some(StructuredFormat::Json)),
        ("<config/>", Some(StructuredFormat::Xml)),
        ("hostname r1\n", None),
    ] {
        assert_eq!(detect_structured_format(input), exp);
    }
    let tmp_root = Tree::for_platform(Platform::Generic).root;
    assert_non_empty_display([
        reject_structured_format("{\"a\":1}").expect_err("reject json"),
        TreeError::NodeNotFound(tmp_root).into(),
        ConstructorError::StructuredConfig(StructuredFormat::Xml),
    ]);

    if let Some(xml_samples) = p["xml_samples"].as_array() {
        for (idx, val) in xml_samples.iter().enumerate() {
            let xml = val.as_str().expect("xml sample");
            let tree = from_xml(drv(Platform::Generic), xml, None)
                .unwrap_or_else(|e| panic!("scenario '{scenario_name}' xml[{idx}]: {e}"));
            assert_ne!(to_xml(&tree).expect("to_xml"), "");
            assert_eq!(
                tree,
                Tree::from_xml(Platform::Generic, xml, None).expect("Tree::from_xml")
            );
        }
    }
    assert_ne!(
        from_xml(drv(Platform::Generic), "<unclosed>", None)
            .expect_err("invalid xml")
            .to_string(),
        ""
    );

    if let Some(json_samples) = p["json_samples"].as_array() {
        for (idx, val) in json_samples.iter().enumerate() {
            let jstr = val.as_str().expect("json sample");
            let driver = drv(Platform::Generic);
            let tree = from_json(driver.clone(), jstr, None)
                .unwrap_or_else(|e| panic!("scenario '{scenario_name}' json[{idx}]: {e}"));
            assert_ne!(to_json(&tree, Some(2)), "");
            let _ = to_json(&tree, None);
            let parsed_val: serde_json::Value = serde_json::from_str(jstr).expect("valid json");
            assert_eqs! {
                tree => from_json_value(driver, &parsed_val, None).expect("from_json_value"),
                tree => Tree::from_json(Platform::Generic, jstr, None).expect("Tree::from_json"),
            }
        }
    }
    assert_ne!(
        from_json(drv(Platform::Generic), "{not json", None)
            .expect_err("invalid json")
            .to_string(),
        ""
    );

    let run_t = Tree::from_json(
        Platform::Generic,
        "{\"system\":{\"host-name\":\"old-rtr\",\"login\":{\"user\":[{\"name\":\"alice\",\"role\":\"admin\"},{\"name\":\"bob\",\"role\":\"read-only\"}]}}}",
        None,
    )
    .expect("run json");
    let int_t = Tree::from_json(
        Platform::Generic,
        "{\"system\":{\"host-name\":\"new-rtr\",\"login\":{\"user\":[{\"name\":\"alice\",\"role\":\"super-user\"}]}}}",
        None,
    )
    .expect("int json");
    let rem_t = run_t.config_to_get_to(&int_t).expect("json rem");
    let netconf = to_netconf_xml(&rem_t, Some(&run_t), None).expect("to_netconf_xml");
    assert!(netconf.contains("operation=\"delete\"") || netconf.contains("new-rtr"));
    let gnmi = to_gnmi_json(&rem_t, Some(&run_t), None).expect("to_gnmi_json");
    assert!(!gnmi.delete.is_empty() || !gnmi.update.is_empty());

    if let Some(set_samples) = p["set_samples"].as_array() {
        for sample in set_samples {
            assert_ne!(
                convert_to_set_commands(sample.as_str().expect("set sample")),
                ""
            );
        }
    }
}

fn run_hier_config_core_views_check(scenario_name: &str, p: &serde_json::Value) {
    macro_rules! check_str_enum {
        ($vals:expr) => {
            for v in $vals {
                let s = v.as_str();
                assert_eq!(
                    (v.to_string(), String::from(v)),
                    (s.to_string(), s.to_string())
                );
            }
        };
        ($vals:expr, $ty:ty, $bad:literal) => {
            for v in $vals {
                let s = v.as_str();
                assert_eq!(
                    (v.to_string(), String::from(v)),
                    (s.to_string(), s.to_string())
                );
                assert_eq!(<$ty>::from_config_word(s), Some(v));
            }
            assert_eq!(<$ty>::from_config_word($bad), None);
        };
    }
    check_str_enum!([
        InterfaceDot1qMode::Access,
        InterfaceDot1qMode::Tagged,
        InterfaceDot1qMode::TaggedAll
    ]);
    check_str_enum!(
        [
            InterfaceDuplex::Auto,
            InterfaceDuplex::Full,
            InterfaceDuplex::Half
        ],
        InterfaceDuplex,
        "unknown"
    );
    check_str_enum!(
        [
            NacHostMode::MultiAuth,
            NacHostMode::MultiDomain,
            NacHostMode::MultiHost,
            NacHostMode::SingleHost
        ],
        NacHostMode,
        "invalid"
    );

    let ipv4_if = Ipv4Interface::new(ip4("10.1.2.3"), 24).expect("valid ipv4_if");
    assert_eq!(
        (ipv4_if.netmask(), ipv4_if.network()),
        (ip4("255.255.255.0"), ip4("10.1.2.0"))
    );
    assert_eq!(
        (ipv4_if.to_string(), String::from(ipv4_if)),
        ("10.1.2.3/24".into(), "10.1.2.3/24".into())
    );
    assert!(Ipv4Interface::new(ip4("10.0.0.1"), 33).is_none());
    assert_eq!(
        Ipv4Interface::prefix_len_from_netmask(ip4("255.255.255.0")),
        Some(24)
    );
    assert_eq!(
        Ipv4Interface::prefix_len_from_netmask(ip4("255.0.255.0")),
        None
    );

    for (native, tagged, all, exp) in [
        (Some(10), &[][..], false, Some(InterfaceDot1qMode::Access)),
        (
            Some(10),
            &[20, 30][..],
            false,
            Some(InterfaceDot1qMode::Tagged),
        ),
        (None, &[][..], true, Some(InterfaceDot1qMode::TaggedAll)),
        (None, &[][..], false, None),
    ] {
        assert_eq!(
            view_helpers::dot1q_mode_from_vlans(native, tagged, all),
            exp
        );
    }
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

    for (idx, case) in p["cases"]
        .as_array()
        .expect("params.cases")
        .iter()
        .enumerate()
    {
        let platform: Platform = case["platform"]
            .as_str()
            .expect("platform")
            .parse()
            .expect("valid Platform");
        let tree = config_from_text(platform, case["config"].as_str().expect("config"))
            .unwrap_or_else(|e| panic!("scenario '{scenario_name}' view[{idx}]: {e}"));
        let view = config_view(&tree)
            .unwrap_or_else(|| panic!("scenario '{scenario_name}' view[{idx}] config_view: None"));
        let hostname = view.hostname();
        if let Some(exp_hn) = case["expected_hostname"].as_str() {
            assert_eq!(
                hostname.as_deref(),
                Some(exp_hn),
                "scenario '{scenario_name}' view[{idx}]: hostname mismatch"
            );
        }
        let _ = format!("{view:?}");
        touch_methods!(view => ops(), location(), ipv4_default_gw(), vlans(), default_vlans(true),
            default_vlans(false), vlan_ids(), interface_names(), interface_names_mentioned(),
            bundle_interface_views(), module_numbers(), stack_members());
        let ifaces = view.interface_views();
        assert!(
            !ifaces.is_empty(),
            "scenario '{scenario_name}' view[{idx}]: expected at least one interface"
        );
        if let Some(first) = ifaces.first() {
            let _ = view.interface_view_by_name(first.name());
            assert!(view.interface_view_by_name("__nonexistent_if__").is_none());
        }
        let mr_if = mr_sw("interface ");
        for iv in &ifaces {
            let _ = format!("{iv:?}");
            touch_methods!(iv.ops() => bundle_prefix(), bundle_membership_prefix(), supports_vlan(), supports_nac());
            touch_methods!(iv => tree(), node(), ops(), name(), number(), description(), enabled(),
                ipv4_interface(), ipv4_interfaces(), vrf(), is_loopback(), is_subinterface(),
                is_svi(), is_physical(), parent_name(), default_parent_name(), port_number(),
                subinterface_number(), module_number(), bundle_id(), bundle_name(), is_bundle(),
                bundle_member_interfaces(), default_bundle_member_interfaces(), dot1q_mode(),
                native_vlan(), tagged_vlans(), tagged_all(), has_nac(), nac_control_direction_in(),
                nac_host_mode(), nac_mab_first(), nac_max_dot1x_clients(), nac_max_mab_clients(),
                duplex(), poe(), speed(), siblings_text(&mr_if), sibling_views(&mr_if));
        }
    }
}

fn run_hier_config_core_tree_driver_check() {
    assert_ne!(core_version(), "");

    // 1. Arena, Children, Node
    let mut arena: Arena<String> = Arena::default();
    assert!(arena.is_empty());
    let mut arena_cap: Arena<String> = Arena::with_capacity(8);
    let (id0, id1) = (arena_cap.insert("a".into()), arena_cap.insert("b".into()));
    assert_eq!(arena_cap.get(id0).map(String::as_str), Some("a"));
    if let Some(s) = arena_cap.get_mut(id0) {
        *s = "a2".into();
    }
    assert_eq!(arena_cap[id0], "a2");
    arena_cap[id1] = "b2".into();
    for (_, val) in arena_cap.iter_mut() {
        val.push('!');
    }
    assert_eq!(arena_cap.remove(id1).as_deref(), Some("b2!"));
    assert!(arena_cap.remove(id1).is_none());
    let _ = arena_cap.insert("c".into());
    arena_cap.clear();
    assert!(arena_cap.is_empty());
    let _ = arena.insert("x".into());

    let mut node_arena: Arena<Node> = Arena::new();
    let (n1, n2) = (
        node_arena.insert(Node::new("alpha", None)),
        node_arena.insert(Node::new("beta", None)),
    );
    let mut ch = Children::new();
    ch.append(&Arc::clone(&node_arena[n1].text), n1, true);
    ch.append(&Arc::clone(&node_arena[n2].text), n2, true);
    assert_eq!((ch.get_index(0), ch.index_of(n2)), (Some(n1), Some(1)));
    let _ = ch.set_index(0, n2, &node_arena);
    ch.rebuild_mapping(&node_arena);
    let _: Vec<&str> = ch.keys().collect();
    ch.delete_by_text("beta", &node_arena);
    ch.delete_by_id(n1, &node_arena);
    ch.clear();

    let mut node_a = Node::new("line 1", None);
    assert_eq!(node_a, Node::new("line 1", None));
    assert_eq!(node_a.instances(), []);
    assert!(node_a.facts().is_empty());
    node_a.facts_mut().insert("k".into(), "v".into());
    assert_eq!(node_a.facts().get("k").map(String::as_str), Some("v"));

    // 2. TextMatch, MatchRule, Platform
    assert!(TextMatch::equals("abc", "abc") && TextMatch::startswith("abcdef", "abc"));
    assert!(TextMatch::endswith("abcdef", "def") && TextMatch::contains("abcdef", "cde"));
    assert!(TextMatch::contains_or_endswith("abcdef", "def"));
    assert!(TextMatch::re_search("ip address 10.0.0.1", r"\d+\.\d+").expect("re_search"));
    assert!(MatchRule::new().is_match("anything") && MatchRule::equals("foo").is_match("foo"));
    assert!(
        MatchRule::endswith("bar").is_match("foobar")
            && MatchRule::contains("ob").is_match("foobar")
    );
    assert!(!MatchRule::re_search("[invalid").is_match("foo"));

    for p_name in "arista_eos aruba_aoscx cisco_ios cisco_nxos cisco_xr fortinet_fortios generic \
         hp_comware5 hp_procurve huawei_vrp juniper_junos nokia_srl ruckus_fastiron vyos ios eos nxos iosxr junos"
        .split_whitespace()
    {
        let parsed: Platform = p_name.parse().expect("known platform");
        assert_ne!(parsed.as_str(), "");
        let _ = parsed.ops();
    }
    assert!("not_a_platform".parse::<Platform>().is_err());

    // 3. regex_cache
    assert!(
        regex_cache::rule_regex(r"(?P<iface>Gi\d+/\d+)")
            .expect("rule_regex")
            .is_match("Gi0/1")
    );
    assert!(regex_cache::rule_regex("[unclosed").is_err());
    assert!(
        regex_cache::MatchRegex::cached(r"(?P<iface>Gi\d+/\d+) (?P=iface)")
            .expect("fancy")
            .is_match("Gi0/1 Gi0/1")
            .expect("m")
    );
    assert!(
        regex_cache::MatchRegex::cached(r"^interface\s+\S+")
            .expect("cached")
            .is_match("interface Gi0/0")
            .expect("m")
    );
    let re_cap = regex_cache::compile_uncached(r"(?P<name>\w+)-(\d+)").expect("compile_uncached");
    for repl in [r"\1-\2", r"\g<1>-\g<name>", r"\n\t\r\\", r"\a\b\f\v\x41"] {
        let _ = regex_cache::python_replacement(&re_cap, repl);
    }

    // 4. Driver rules
    assert_eq!(Driver::default().rules.indentation, 2);
    let mut custom_drv = drv(Platform::CiscoIos);
    let neg_rule = |strategy, pat, use_cmd: &str, search: &str, replace: &str| NegationRule {
        strategy,
        match_rules: vec![mr_sw(pat)],
        use_cmd: use_cmd.into(),
        search: search.into(),
        replace: replace.into(),
    };
    custom_drv.rules.negation.extend([
        neg_rule(
            NegationStrategy::Replace,
            "logging buffered ",
            "no logging buffered",
            "",
            "",
        ),
        neg_rule(NegationStrategy::Default, "speed ", "", "", ""),
        neg_rule(
            NegationStrategy::RegexSub,
            "snmp-server host ",
            "",
            r"^(no snmp-server host \S+).*$",
            r"\1",
        ),
    ]);
    custom_drv.rules.negate_with.push(NegationDefaultWithRule {
        match_rules: vec![MatchRule::re_search(r"^mtu (\d+)$")],
        use_cmd: r"default mtu \1".into(),
    });
    custom_drv
        .rules
        .negation_default_when
        .push(NegationDefaultWhenRule {
            match_rules: vec![MatchRule::endswith("duplex auto")],
        });
    for mr in [
        MatchRule::re_search(r"^description (.+)$"),
        MatchRule::endswith(" keepalive"),
        MatchRule::contains(" bandwidth "),
    ] {
        custom_drv
            .rules
            .idempotent_commands
            .push(IdempotentCommandsRule {
                match_rules: vec![mr],
            });
    }
    custom_drv
        .rules
        .idempotent_commands_avoid
        .push(IdempotentCommandsAvoidRule {
            match_rules: vec![MatchRule::equals("description keep-me")],
        });
    custom_drv.rules.full_text_sub.push(FullTextSubRule {
        search: "OLD_TOKEN".into(),
        replace: "NEW_TOKEN".into(),
    });
    custom_drv
        .rules
        .sectional_exiting
        .push(SectionalExitingRule {
            match_rules: vec![mr_sw("router ospf ")],
            exit_text: "exit".into(),
            exit_text_parent_level: true,
        });
    custom_drv.rules.unused_objects.push(UnusedObjectRule {
        match_rules: vec![mr_sw("ip access-list extended ")],
        name_re: r"^ip access-list extended (?P<name>\S+)$".into(),
        reference_locations: vec![ReferenceLocation {
            match_rules: vec![mr_sw("interface "), mr_sw("ip access-group ")],
            reference_re: r"^ip access-group {name}\b".into(),
        }],
    });
    assert!(custom_drv.rules.validate_regexes().is_ok());

    let mut bad_rules = DriverRules::default();
    bad_rules.full_text_sub.push(FullTextSubRule {
        search: "[bad".into(),
        replace: "x".into(),
    });
    assert!(bad_rules.validate_regexes().is_err());

    let match_line = |line: &str| {
        let owned = line.to_string();
        move |rules: &[MatchRule]| rules.len() == 1 && rules[0].is_match(&owned)
    };
    let _ = (
        custom_drv.swap_negation("no shutdown"),
        custom_drv.swap_negation("shutdown"),
    );
    let _ =
        custom_drv.compute_negation("logging buffered 4096", match_line("logging buffered 4096"));
    for line in ["speed 1000", "snmp-server host 10.0.0.1 public", "mtu 9000"] {
        let _ = custom_drv.try_compute_negation(line, match_line(line));
    }
    let _ = custom_drv.sectional_exit(true, match_line("router ospf 1"));
    for (line, rule) in [
        (
            "description hello",
            MatchRule::re_search(r"^description (.+)$"),
        ),
        ("link keepalive", MatchRule::endswith(" keepalive")),
        ("set bandwidth 100", MatchRule::contains(" bandwidth ")),
    ] {
        let _ = custom_drv.try_idempotency_key(&[line], &[rule]);
    }

    // 5. Tree deep operations, dump/reload, callbacks
    let mut t = Tree::new(custom_drv);
    let banner_cfg = "hostname OLD_TOKEN\r\nbanner motd ^C\r\nWelcome line 1\r\nWelcome line 2\r\n^C\r\n\
        ip access-list extended USED_ACL\r\n permit ip any any\r\nip access-list extended UNUSED_ACL\r\n permit ip any any\r\n\
        interface GigabitEthernet0/0\r\n\tdescription   multi   space\r\n ip access-group USED_ACL in\r\n mtu 9000\r\n\
        router ospf 1\r\n router-id 1.1.1.1\r\n";
    load_from_str(&mut t, banner_cfg).expect("load banner_cfg");
    assert!(!t.is_empty() && t.len() > 5);
    t.apply_callback(|tr| {
        let _ = tr.node_count(tr.root);
    });
    let ref_locs = &t.driver.rules.unused_objects[0].reference_locations;
    let _ = t.try_unused_objects().expect("try_unused_objects");
    let _ = t
        .try_is_object_referenced("USED_ACL", ref_locs)
        .expect("ref");
    let _ = t.is_object_referenced("UNUSED_ACL", ref_locs);

    let root = t.root;
    let if_id = t.get_child(root, &mr_sw("interface ")).expect("if_id");
    let ospf_id = t.get_child(root, &mr_sw("router ospf ")).expect("ospf_id");
    assert!(t.sectional_exit_text_parent_level(ospf_id));
    touch_methods!(t => depth(if_id), indentation(if_id), all_children(root), sorted_children(root),
        all_children_sorted(root), compute_negation(if_id), try_compute_negation(if_id),
        try_negate_with(if_id), use_sectional_overwrite(if_id),
        cisco_style_text(if_id, TextStyle::WithoutComments, None),
        cisco_style_text(if_id, TextStyle::Merged, Some("tag1")),
        cisco_style_text(if_id, TextStyle::WithComments, None));
    let _ = t.descendants(root).size_hint();
    t.set_tags(if_id, BTreeSet::from(["edge".into()]));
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

    let dump = t.dump();
    let mut t_reloaded = Tree::for_platform(Platform::CiscoIos);
    t_reloaded.load_from_dump(&dump).expect("load_from_dump");
    assert_eq!(
        t.lines(t.root, false),
        t_reloaded.lines(t_reloaded.root, false)
    );
    let _ = from_dump(drv(Platform::CiscoIos), &dump).expect("from_dump");

    let fast_lines = ["hostname cb-rtr", "interface Gi0/0", " no shutdown"];
    let mut t_cb = Tree::for_platform(Platform::CiscoIos);
    let cb = [|tr: &mut Tree| assert!(!tr.is_empty())];
    load_fast_with_callbacks(&mut t_cb, &fast_lines, true, cb).expect("load_fast_cb");
    let _ = parse_fast_with_callbacks(drv(Platform::CiscoIos), &fast_lines, true, cb)
        .expect("parse_fast_cb");

    // 6. Platform post-load & negation hooks
    assert_eq!(
        expand_range("1-3,5,7-8").expect("expand_range"),
        vec![1, 2, 3, 5, 7, 8]
    );
    assert!(expand_range("5-2").is_err());
    for (p, cfg) in [
        (
            Platform::HpProcurve,
            "hostname hp-sw\ndevice-profile name \"ap-prof\"\n untagged-vlan 10\n tagged-vlan 20,30\n exit\nvlan 10\n name \"USERS\"\n untagged 1-3,A1-A2\n tagged Trk1\n exit\naaa port-access authenticator 1-2\n",
        ),
        (
            Platform::CiscoIos,
            "ip access-list extended V4\n remark test remark\n 10 permit ip any any\nipv6 access-list V6\n sequence 10 permit ipv6 any any\n",
        ),
        (
            Platform::ArubaAoscx,
            "interface 1/1/1\n vlan trunk allowed 10,20-22\n",
        ),
    ] {
        let _ = Tree::from_str(p, cfg).expect("platform post-load");
    }
    let xr_tree = Tree::from_str(Platform::CiscoXr, "hostname xr-1\n!\ninterface GigabitEthernet0/0/0/0\n ! link comment\n ipv4 address 10.0.0.1 255.255.255.0\n!\n").expect("cisco_xr");
    if let Some(hn_id) = xr_tree.get_child(xr_tree.root, &mr_sw("hostname ")) {
        let _ = xr_tree.is_idempotent_command(hn_id, &xr_tree, &[hn_id]);
    }
    let fg_tree = Tree::from_str(
        Platform::FortinetFortios,
        "config system global\n set alias \"line1\nline2\"\n set hostname \"fg-1\"\nend\n",
    )
    .expect("fortios");
    let _ = (
        fg_tree.driver.swap_negation("set hostname \"fg-1\""),
        fg_tree.driver.swap_negation("unset hostname"),
    );
    let vrp_drv = drv(Platform::HuaweiVrp);
    assert_eqs!(vrp_drv.swap_negation("shutdown") => "undo shutdown", vrp_drv.swap_negation("undo shutdown") => "shutdown");
    for (p, pos, neg) in [
        (
            Platform::NokiaSrl,
            "set / system name host-name srl1",
            "delete / system name host-name",
        ),
        (
            Platform::JuniperJunos,
            "set system host-name j1",
            "delete system host-name",
        ),
        (
            Platform::Vyos,
            "set system host-name v1",
            "delete system host-name",
        ),
    ] {
        let d = drv(p);
        let _ = (d.swap_negation(pos), d.swap_negation(neg));
    }
}

fn run_bgp_ir_and_nat_acl_deep_invariants_check(scenario_name: &str) {
    use hier_config_dataplane::acl::{
        compile_acl_to_bdds_for_interface, compile_ipv6_acl_to_bdds_for_interface,
        test_filter_on_interface, test_ipv6_filter_on_interface,
    };
    use hier_config_dataplane::bdd::BddId;
    use hier_config_dataplane::control_plane::converge_bgp_with_seed;
    use hier_config_dataplane::header_space::HeaderSpace;
    use hier_config_dataplane::nat_pbr::{
        apply_concrete_nat, eval_concrete_pbr, partition_symbolic_nat, partition_symbolic_pbr,
        symbolic_preimage_ipv4, symbolic_preimage_ipv6, symbolic_rewrite_ipv4,
        symbolic_rewrite_ipv6,
    };
    use hier_config_ir::firewall::{FilterInterfaceMatch, InterfaceFilterContext};
    use hier_config_ir::routing::{BgpConditionalAdvertisement, BgpConditionalInjection};
    use hier_config_ir::{NatDirection, NatKind, NatPool, NatRule, PbrEntry, PbrPolicy};

    type BgpRouterSpec<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        u32,
        &'a str,
        &'a [&'a str],
    );
    type NatCase<'a> = (
        &'a str,
        Option<&'a str>,
        NatDirection,
        &'a str,
        &'a str,
        Option<(u16, u16, u16, bool)>,
        &'a str,
    );

    let ios_bgp = |name: &str,
                   extra: &str,
                   ifaces: &str,
                   null_nets: &str,
                   asn: u32,
                   rid: &str,
                   nbrs: &[&str]| {
        use std::fmt::Write as _;
        let mut s = format!("hostname {name}\n{extra}");
        for tok in ifaces.split_whitespace() {
            let (ifn, cidr) = tok.split_once('=').expect("ifn=cidr");
            let (addr, mask) = match cidr.split_once('/').expect("cidr") {
                (a, "32") => (a, "255.255.255.255"),
                (a, "30") => (a, "255.255.255.252"),
                (a, "24") => (a, "255.255.255.0"),
                _ => panic!("unsupported prefix len in {cidr}"),
            };
            let _ = write!(
                s,
                "interface {ifn}\n ip address {addr} {mask}\n no shutdown\n"
            );
        }
        for net in null_nets.split_whitespace() {
            let _ = writeln!(s, "ip route {net} 255.255.255.0 Null0");
        }
        let _ = write!(s, "router bgp {asn}\n bgp router-id {rid}\n");
        for net in null_nets.split_whitespace() {
            let _ = writeln!(s, " network {net} mask 255.255.255.0");
        }
        for &n in nbrs {
            let _ = writeln!(s, " neighbor {n}");
        }
        parse_ios(&s)
    };

    // 1a. export_active_rib_routes + conditional_injections + auto_summary + NextVrf
    let dl_lines = " permit 198.51.100.0 0.0.0.255\n permit 10.10.1.0 0.0.0.255\n permit 172.16.0.0 0.0.255.255\n permit 10.0.0.0 0.255.255.255\n permit 192.168.55.0 0.0.0.255\n";
    let mut r_junos = parse_ios(&format!(
        "hostname r-junos\nvrf definition BLUE\n address-family ipv4\n exit-address-family\n\
         ip prefix-list PL-ACTIVE-OUT seq 10 permit 198.51.100.0/24\nip prefix-list PL-ACTIVE-OUT seq 20 permit 10.10.1.0/24\n\
         ip prefix-list PL-ACTIVE-OUT seq 30 permit 172.16.0.0/16 le 24\nip prefix-list PL-ACTIVE-OUT seq 40 permit 10.0.0.0/8\n\
         ip prefix-list PL-ACTIVE-OUT seq 50 permit 192.168.55.0/24\nip prefix-list PL-AGG-EXIST seq 10 permit 172.16.0.0/16\n\
         ip prefix-list PL-INJ-COPY seq 10 permit 172.16.1.0/24\nip prefix-list PL-INJ-NOCOPY seq 10 permit 172.16.2.0/24\n\
         ip prefix-list PL-INJ-NONSPEC seq 10 permit 192.168.99.0/24\nip access-list standard DL-OUT\n{dl_lines}\
         ip as-path access-list 10 permit .*\nroute-map RM-ACTIVE-OUT permit 10\n match ip address prefix-list PL-ACTIVE-OUT\n set metric 33\n\
         route-map RM-AGG-EXIST permit 10\n match ip address prefix-list PL-AGG-EXIST\n\
         route-map RM-INJ-COPY permit 10\n match ip address prefix-list PL-INJ-COPY\n set community 65100:42 additive\n\
         route-map RM-INJ-NOCOPY permit 10\n match ip address prefix-list PL-INJ-NOCOPY\n\
         route-map RM-INJ-NONSPEC permit 10\n match ip address prefix-list PL-INJ-NONSPEC\n\
         interface GigabitEthernet0/0\n ip address 10.10.12.1 255.255.255.252\n no shutdown\n\
         interface GigabitEthernet0/1\n ip address 10.10.1.1 255.255.255.0\n no shutdown\n\
         interface GigabitEthernet0/2\n vrf forwarding BLUE\n ip address 10.99.0.1 255.255.255.0\n no shutdown\n\
         interface Loopback0\n ip address 10.10.0.1 255.255.255.255\n no shutdown\n\
         ip route 198.51.100.0 255.255.255.0 10.10.1.2 10 tag 77\nip route 203.0.113.0 255.255.255.0 10.10.1.2\n\
         ip route 172.16.0.0 255.255.0.0 Null0\nip route 10.88.1.0 255.255.255.0 Null0\nip route 192.168.55.0 255.255.255.128 Null0\n\
         router bgp 65100\n bgp router-id 10.10.0.1\n network 172.16.0.0 mask 255.255.0.0\n network 10.0.0.0 mask 255.0.0.0\n \
         network 192.168.55.0 mask 255.255.255.0\n neighbor 10.10.12.2 remote-as 65200\n \
         neighbor 10.10.12.2 route-map RM-ACTIVE-OUT out\n neighbor 10.10.12.2 distribute-list DL-OUT out\n \
         neighbor 10.10.12.2 filter-list 10 out\n neighbor 10.10.12.2 send-community\n"
    ));
    let bgp = default_bgp_mut(&mut r_junos);
    bgp.export_active_rib_routes = true;
    bgp.auto_summary = true;
    bgp.conditional_injections = [
        ("RM-INJ-COPY", "RM-AGG-EXIST", true),
        ("RM-INJ-NOCOPY", "RM-AGG-EXIST", false),
        ("RM-INJ-NONSPEC", "RM-AGG-EXIST", false),
        ("RM-INJ-COPY", "MISSING-EXIST-MAP", true),
    ]
    .into_iter()
    .map(
        |(inject_map, exist_map, copy_attributes)| BgpConditionalInjection {
            inject_map: inject_map.into(),
            exist_map: exist_map.into(),
            copy_attributes,
        },
    )
    .collect();
    let mut sr_vrf = static_route_next_vrf("default", "10.99.0.0/24", "BLUE");
    sr_vrf.admin_distance = Some(5);
    sr_vrf.tag = Some(99);
    r_junos.neutral.routing.static_routes.push(sr_vrf);

    // 1b-1d. Build remaining BGP routers from a single table
    let mut cond_extra = String::new();
    for (name, net) in [
        ("COND-TRIGGER", "10.50.0.0/24"),
        ("COND-ABSENT", "10.50.99.0/24"),
        ("ADV-1", "10.50.1.0/24"),
        ("ADV-2", "10.50.2.0/24"),
        ("ADV-3", "10.50.3.0/24"),
        ("ADV-4", "10.50.4.0/24"),
    ] {
        use std::fmt::Write as _;
        let _ = write!(
            cond_extra,
            "ip prefix-list PL-{name} seq 10 permit {net}\nroute-map RM-{name} permit 10\n match ip address prefix-list PL-{name}\n"
        );
    }
    let peer_extra = format!(
        "ip access-list standard DL-IN\n{dl_lines}ip as-path access-list 20 permit .*\nroute-map RM-IN permit 10\n set local-preference 150\n"
    );
    let res_extra = "ip prefix-list PL-ALLOW-NH seq 10 permit 10.77.1.0/24\nroute-map RM-ALLOW-NH permit 10\n match ip address prefix-list PL-ALLOW-NH\n";
    let bdr2_extra = "route-map RM-HIGH-LP permit 10\n set local-preference 200\n";

    #[rustfmt::skip]
    let specs: &[BgpRouterSpec<'_>] = &[
        ("r-peer", &peer_extra, "GigabitEthernet0/0=10.10.12.2/30 Loopback0=10.20.0.2/32", "", 65200, "10.20.0.2",
            &["10.10.12.1 remote-as 65100", "10.10.12.1 route-map RM-IN in", "10.10.12.1 distribute-list DL-IN in", "10.10.12.1 filter-list 20 in"]),
        ("r-cond", &cond_extra, "GigabitEthernet0/0=10.50.12.1/30 Loopback0=10.50.255.1/32", "10.50.0.0 10.50.1.0 10.50.2.0 10.50.3.0 10.50.4.0", 65150, "10.50.255.1",
            &["10.50.12.2 remote-as 65250"]),
        ("r-cond-peer", "", "GigabitEthernet0/0=10.50.12.2/30 Loopback0=10.50.255.2/32", "", 65250, "10.50.255.2",
            &["10.50.12.1 remote-as 65150"]),
        ("r-ext", "", "GigabitEthernet0/0=10.60.1.1/30 GigabitEthernet0/1=10.60.2.1/30 Loopback0=192.0.2.1/32", "192.0.2.0", 65400, "192.0.2.1",
            &["10.60.1.2 remote-as 65300", "10.60.2.2 remote-as 65300"]),
        ("r-bdr1", "", "GigabitEthernet0/0=10.60.1.2/30 GigabitEthernet0/1=10.60.12.1/30 GigabitEthernet0/2=10.60.13.1/30 Loopback0=10.60.255.1/32", "", 65300, "10.60.255.1",
            &["10.60.1.1 remote-as 65400", "10.60.12.2 remote-as 65300", "10.60.13.2 remote-as 65300", "10.60.13.2 next-hop-self"]),
        ("r-bdr2", bdr2_extra, "GigabitEthernet0/0=10.60.2.2/30 GigabitEthernet0/1=10.60.12.2/30 Loopback0=10.60.255.2/32", "", 65300, "10.60.255.2",
            &["10.60.2.1 remote-as 65400", "10.60.2.1 route-map RM-HIGH-LP in", "10.60.12.1 remote-as 65300", "10.60.12.1 next-hop-self"]),
        ("r-core", "", "GigabitEthernet0/0=10.60.13.2/30 Loopback0=10.60.255.3/32", "", 65300, "10.60.255.3",
            &["10.60.13.1 remote-as 65300"]),
        ("r-res", res_extra, "GigabitEthernet0/0=10.77.1.1/24 GigabitEthernet0/1=10.77.2.1/24 Loopback0=10.77.255.1/32", "", 65700, "10.77.255.1",
            &["10.77.1.2 remote-as 65701", "10.77.2.2 remote-as 65702"]),
        ("r-res-p1", "", "GigabitEthernet0/0=10.77.1.2/24", "10.77.10.0", 65701, "10.77.1.2", &["10.77.1.1 remote-as 65700"]),
        ("r-res-p2", "", "GigabitEthernet0/0=10.77.2.2/24", "10.77.20.0", 65702, "10.77.2.2", &["10.77.2.1 remote-as 65700"]),
    ];
    let mut devs: BTreeMap<String, NeutralDeviceConfig> = specs
        .iter()
        .map(|&(name, extra, ifaces, nets, asn, rid, nbrs)| {
            (
                name.to_string(),
                ios_bgp(name, extra, ifaces, nets, asn, rid, nbrs),
            )
        })
        .collect();
    if let Some(nbr) = default_bgp_mut(devs.get_mut("r-cond").expect("r-cond"))
        .neighbors
        .get_mut(&v4_ip(10, 50, 12, 2))
    {
        nbr.conditional_advertisements = [
            ("RM-ADV-1", "RM-COND-TRIGGER", true),
            ("RM-ADV-2", "RM-COND-TRIGGER", false),
            ("RM-ADV-3", "RM-COND-ABSENT", false),
            ("RM-ADV-4", "RM-COND-ABSENT", true),
            ("MISSING-ADV-MAP", "RM-COND-TRIGGER", true),
        ]
        .into_iter()
        .map(|(a, c, e)| BgpConditionalAdvertisement {
            advertise_map: a.into(),
            condition_map: c.into(),
            advertise_when_exists: e,
        })
        .collect();
    }
    if let Some(nbr) = default_bgp_mut(devs.get_mut("r-bdr1").expect("r-bdr1"))
        .neighbors
        .get_mut(&ip("10.60.13.2"))
    {
        nbr.advertise_external = true;
    }
    default_bgp_mut(devs.get_mut("r-res").expect("r-res")).resolution_import_policy =
        Some("RM-ALLOW-NH".into());
    let r_res_p1 = devs["r-res-p1"].clone();

    let mut snap = NetworkSnapshot::new().with_device("r-junos", r_junos);
    snap.insert_devices(devs);

    let topo = snap.synthesize();
    let seed_a = converge_bgp_with_seed(&snap, &topo, 64, 42);
    let seed_b = converge_bgp_with_seed(&snap, &topo, 64, 1337);
    assert!(
        seed_a.report.converged,
        "scenario '{scenario_name}': seeded BGP did not converge"
    );
    assert_eq!(
        (&seed_a.bgp_ribs, &seed_a.bgp_multipath_ribs),
        (&seed_b.bgp_ribs, &seed_b.bgp_multipath_ribs)
    );

    let bgp_rib = |dev: &str| &seed_a.bgp_ribs[&(dev.to_string(), "default".to_string())];
    assert_eq!(
        bgp_rib("r-peer")[&pfx("198.51.100.0/24")].origin,
        BgpOrigin::Incomplete
    );
    assert_eq!(
        bgp_rib("r-peer")[&pfx("10.10.1.0/24")].origin,
        BgpOrigin::Igp
    );
    for (dev, net, present) in [
        ("r-peer", "203.0.113.0/24", false),
        ("r-junos", "172.16.1.0/24", true),
        ("r-junos", "172.16.2.0/24", true),
        ("r-junos", "192.168.99.0/24", false),
        ("r-junos", "10.0.0.0/8", true),
        ("r-junos", "192.168.55.0/24", true),
        ("r-cond-peer", "10.50.1.0/24", true),
        ("r-cond-peer", "10.50.2.0/24", false),
        ("r-cond-peer", "10.50.3.0/24", true),
        ("r-cond-peer", "10.50.4.0/24", false),
        ("r-core", "192.0.2.0/24", true),
        ("r-res", "10.77.10.0/24", true),
        ("r-res", "10.77.20.0/24", false),
    ] {
        assert_eq!(bgp_rib(dev).contains_key(&pfx(net)), present, "{dev} {net}");
    }

    let mut r_res_missing = ios_bgp(
        "r-res-miss",
        "",
        "GigabitEthernet0/0=10.77.1.1/24",
        "",
        65700,
        "10.77.255.9",
        &["10.77.1.2 remote-as 65701"],
    );
    default_bgp_mut(&mut r_res_missing).resolution_import_policy =
        Some("NONEXISTENT-RES-POL".into());
    let snap_miss = NetworkSnapshot::new()
        .with_device("r-res-miss", r_res_missing)
        .with_device("r-res-p1", r_res_p1);
    let res_miss = converge_bgp_with_seed(&snap_miss, &snap_miss.synthesize(), 16, 7);
    assert!(
        !res_miss
            .bgp_ribs
            .get(&("r-res-miss".into(), "default".into()))
            .is_some_and(|m| m.contains_key(&pfx("10.77.10.0/24")))
    );

    let dp_wave2 = Dataplane::from_snapshot(&snap);
    let tr_vrf = TracerouteEngine::new(&dp_wave2).trace(
        &loc("r-junos"),
        flow(v4_ip(10, 10, 0, 1), v4_ip(10, 99, 0, 1)),
    );
    assert_trace_has!(
        tr_vrf,
        FlowDisposition::Accepted,
        "scenario '{scenario_name}': expected NextVrf static route to reach 10.99.0.1 in BLUE"
    );

    // 2. nat_pbr.rs deep invariants
    let mut nat_ndc = parse_ios(
        "hostname nat-r1\nobject-group network OG-INSIDE\n 10.1.0.0 255.255.255.0\n\
         ip access-list extended ACL-SNAT-V4\n permit ip object-group OG-INSIDE any\n\
         ipv6 access-list ACL-NAT66\n permit ipv6 2001:db8:1::/64 any\n\
         ip access-list extended ACL-PBR\n permit tcp 10.5.0.0 0.0.0.255 any eq 80\n\
         route-map RM-PBR permit 10\n match ip address ACL-PBR\n set ip next-hop 10.9.9.2\n\
         interface GigabitEthernet0/0\n ip address 198.51.100.1 255.255.255.0\n ipv6 address 2001:db8:ffff::1/64\n ip policy route-map RM-PBR\n no shutdown\n\
         interface GigabitEthernet0/1\n ipv6 address 2001:db8:eeee::1/64\n no shutdown\n\
         interface GigabitEthernet0/2\n ip address 10.9.9.1 255.255.255.0\n no shutdown\n",
    );
    let nat_cfg = &mut nat_ndc.neutral;
    nat_cfg.security_mut().nat_pools.insert(
        "POOL-V4".into(),
        NatPool {
            name: "POOL-V4".into(),
            start_ip: ip4("203.0.113.10"),
            end_ip: ip4("203.0.113.20"),
            prefix_len: 24,
        },
    );
    let (src, dst, st, dyn_p) = (
        NatDirection::Source,
        NatDirection::Destination,
        NatKind::Static,
        NatKind::DynamicPool,
    );
    let (g0, g1) = ("GigabitEthernet0/0", "GigabitEthernet0/1");
    let nr = |n, d, m, t| nat_rule(n, d, st, Some(m), Some(t));
    let nat_iface = |name, ifn: &str, m| NatRule {
        interface: Some(ifn.into()),
        overload: true,
        ..nat_rule(name, src, dyn_p, Some(m), None)
    };
    let nat_port = |n, d, m, t, mp, tp, ifn: Option<&str>| NatRule {
        ip_protocol: Some(6),
        match_port: Some(mp),
        translated_port: Some(tp),
        interface: ifn.map(str::to_string),
        ..nr(n, d, m, t)
    };
    let mut rules = vec![
        NatRule {
            vrf: Some("OTHER".into()),
            ..nr("other-vrf", src, "10.1.0.0/24", "198.51.100.0/24")
        },
        nat_rule("empty-match", src, st, None, Some("198.51.100.0/24")),
        nat_port(
            "snat-v4-port",
            src,
            "10.2.0.0/24",
            "198.51.100.0/24",
            12345,
            54321,
            Some(g0),
        ),
        NatRule {
            match_acl: Some("ACL-SNAT-V4".into()),
            pool_name: Some("POOL-V4".into()),
            overload: true,
            ..nat_rule("snat-v4-pool", src, dyn_p, None, None)
        },
        nat_iface("snat-v4-iface", g0, "10.4.0.0/24"),
        nat_port(
            "dnat-v4-port",
            dst,
            "198.51.100.50/32",
            "10.1.0.50/32",
            443,
            8443,
            None,
        ),
        NatRule {
            match_acl: Some("ACL-NAT66".into()),
            ..nr("nat66-prefix", src, "2001:db8:1::/64", "2001:db8:2::/64")
        },
        nat_iface("nat66-iface", g1, "2001:db8:6::/64"),
        NatRule {
            match_acl: Some("NO-SUCH-ACL".into()),
            ..nat_rule("missing-acl", src, st, None, Some("198.51.100.99/32"))
        },
    ];
    rules.extend(
        [
            ("snat-v4-zero", src, "10.3.0.0/24", "0.0.0.0/0"),
            ("nat66-host", src, "2001:db8:3::1/128", "2001:db8:4::9/128"),
            ("nat66-zero", src, "2001:db8:5::/64", "::/0"),
            ("nat64-prefix", dst, "64:ff9b::/96", "198.51.100.0/24"),
            ("nat64-host", dst, "2001:db8:64::1/128", "203.0.113.64/32"),
            ("nat46-prefix", dst, "10.46.0.0/16", "64:ff9b::/96"),
            ("nat46-zero", dst, "10.47.0.0/24", "::/0"),
            ("nat46-host", dst, "10.48.0.1/32", "2001:db8:46::1/128"),
        ]
        .into_iter()
        .map(|(n, d, m, t)| nr(n, d, m, t)),
    );
    nat_cfg.security_mut().nat_rules = rules;

    #[rustfmt::skip]
    let nat_cases: &[NatCase<'_>] = &[
        ("snat-v4-port", Some("GigabitEthernet0/0"), src, "10.2.0.7", "8.8.8.8", Some((12345, 0, 54321, true)), "198.51.100.7"),
        ("snat-v4-pool", Some("GigabitEthernet0/0"), src, "10.1.0.5", "8.8.8.8", None, "203.0.113.10"),
        ("snat-v4-zero", None, src, "10.3.0.9", "8.8.8.8", None, "10.3.0.9"),
        ("snat-v4-iface", Some("GigabitEthernet0/0"), src, "10.4.0.9", "8.8.8.8", None, "198.51.100.1"),
        ("dnat-v4-port", None, dst, "192.0.2.10", "198.51.100.50", Some((0, 443, 8443, false)), "10.1.0.50"),
        ("nat66-prefix", None, src, "2001:db8:1::beef", "2001:db8:99::1", None, "2001:db8:2::beef"),
        ("nat66-host", None, src, "2001:db8:3::1", "2001:db8:99::1", None, "2001:db8:4::9"),
        ("nat66-zero", None, src, "2001:db8:5::42", "2001:db8:99::1", None, "2001:db8:5::42"),
        ("nat66-iface", Some("GigabitEthernet0/1"), src, "2001:db8:6::77", "2001:db8:99::1", None, "2001:db8:eeee::1"),
        ("nat64-prefix", None, dst, "2001:db8:1::1", "64:ff9b::c000:0205", None, "198.51.100.5"),
        ("nat64-host", None, dst, "2001:db8:1::1", "2001:db8:64::1", None, "203.0.113.64"),
        ("nat46-prefix", None, dst, "10.0.0.1", "10.46.1.2", None, "64:ff9b::a2e:102"),
        ("nat46-zero", None, dst, "10.0.0.1", "10.47.0.5", None, "::a2f:5"),
        ("nat46-host", None, dst, "10.0.0.1", "10.48.0.1", None, "2001:db8:46::1"),
    ];
    for &(label, iface, dir, s_ip, d_ip, tcp_ports, expected_ip) in nat_cases {
        let mut f = flow(ip(s_ip), ip(d_ip));
        if let Some((sp, dp, _, _)) = tcp_ports {
            (f.ip_protocol, f.src_port, f.dst_port) = (6, sp, dp);
        }
        let res = apply_concrete_nat(nat_cfg, "default", iface, dir, f).expect(label);
        assert_eq!(res.translated_ip, ip(expected_ip), "{label}");
        if let Some((_, _, exp_port, check_src)) = tcp_ports {
            assert_eq!(
                if check_src {
                    res.flow.src_port
                } else {
                    res.flow.dst_port
                },
                exp_port,
                "{label}"
            );
        }
    }

    let mut arena = BddArena::new();
    let all_v4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4 bdd");
    let mut sym_nat = |ifn, dir, bdd| {
        partition_symbolic_nat(&mut arena, nat_cfg, "default", ifn, dir, bdd).expect("sym nat")
    };
    let (empty_parts, empty_rem) = sym_nat(Some("GigabitEthernet0/0"), src, BddId::FALSE);
    assert!(empty_parts.is_empty() && empty_rem.is_false());
    let (snat_parts, snat_rem) = sym_nat(Some("GigabitEthernet0/0"), src, all_v4);
    assert!(snat_parts.len() >= 3 && !snat_rem.is_false());
    let (dnat_parts, _) = sym_nat(None, dst, all_v4);
    assert_eq!(dnat_parts.len(), 1);
    drop(sym_nat);
    for part in &snat_parts {
        let pulled = symbolic_preimage_ipv4(
            &mut arena,
            part.matched,
            part.transformed,
            part.direction,
            part.target_prefix,
            part.rewrite_prefix_len,
        )
        .expect("preimage v4");
        assert_eq!(pulled, part.matched);
    }
    let rw4 = symbolic_rewrite_ipv4(
        &mut arena,
        dnat_parts[0].matched,
        dst,
        v4_str("10.1.0.50/32"),
        32,
    )
    .expect("rw v4");
    assert_eq!(rw4, dnat_parts[0].transformed);

    for (dir, in_ip, target_cidr, len) in [
        (src, "2001:db8:1::", "2001:db8:2::/64", 64),
        (dst, "2001:db8:3::1", "2001:db8:4::9/128", 128),
    ] {
        let hs = hs_v6_str(in_ip, len);
        let bdd = if dir == src {
            HeaderSpace::encode_src_ipv6_prefix(&mut arena, hs)
        } else {
            HeaderSpace::encode_dst_ipv6_prefix(&mut arena, hs)
        }
        .expect("v6 bdd");
        let tgt = v6_str(target_cidr);
        let rw = symbolic_rewrite_ipv6(&mut arena, bdd, dir, tgt, len).expect("v6 rw");
        assert_eq!(
            symbolic_preimage_ipv6(&mut arena, bdd, rw, dir, tgt, len).expect("v6 pre"),
            bdd
        );
    }

    nat_cfg.overlays_mut().pbr_policies.insert(
        "RM-PBR".into(),
        PbrPolicy {
            name: "RM-PBR".into(),
            entries: vec![
                PbrEntry {
                    sequence: Some(10),
                    match_acl: Some("ACL-PBR".into()),
                    set_next_hop: Some(v4_ip(10, 9, 9, 2)),
                    set_next_vrf: None,
                    drop: false,
                },
                PbrEntry {
                    sequence: Some(20),
                    match_acl: Some("ACL-SNAT-V4".into()),
                    set_next_hop: None,
                    set_next_vrf: None,
                    drop: true,
                },
            ],
        },
    );
    if let Some(iface) = nat_cfg.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().pbr_policy = Some("RM-PBR".into());
    }
    let f_pbr = Flow {
        ip_protocol: 6,
        dst_port: 80,
        ..flow(v4_ip(10, 5, 0, 10), v4_ip(8, 8, 8, 8))
    };
    let nat_snap = NetworkSnapshot::new()
        .with_device("nat-r1", nat_ndc)
        .with_device("nat-pbr-nh", parse_ios("hostname nat-pbr-nh\ninterface GigabitEthernet0/0\n ip address 10.9.9.2 255.255.255.0\n no shutdown\n"));
    let nat_dp = Dataplane::from_snapshot(&nat_snap);
    assert!(eval_concrete_pbr(&nat_dp, "nat-r1", "default", "GigabitEthernet0/0", f_pbr).is_some());
    assert_eq!(
        partition_symbolic_pbr(
            &mut arena,
            &nat_dp,
            "nat-r1",
            "default",
            "GigabitEthernet0/0",
            all_v4
        )
        .expect("sym pbr")
        .0
        .len(),
        2
    );

    // 3. acl.rs deep invariants
    let acl_ndc = parse_ios(
        "hostname acl-r1\nipv6 access-list FILTER-V6-IFACE\n permit tcp 2001:db8:1::/64 any eq 443\n \
         deny ipv6 2001:db8:1::/64 any\n permit ipv6 2001:db8:2::/64 any\n permit ipv6 2001:db8:3::/64 any\n\
         ip access-list extended FILTER-V4-IFACE\n permit tcp 10.1.0.0 0.0.0.255 any eq 443\n \
         deny ip 10.1.0.0 0.0.0.255 any\n permit ip 10.2.0.0 0.0.0.255 any\n",
    );
    let acl6 = &acl_ndc.neutral.ipv6_acls_or_empty()["FILTER-V6-IFACE"];
    let acl4 = &acl_ndc.neutral.ipv4_acls_or_empty()["FILTER-V4-IFACE"];

    let fim = FilterInterfaceMatch::new;
    let mut iface_ctx = InterfaceFilterContext::new()
        .with_interface_group("ge-0/0/0", 10)
        .with_interface_group("ge-0/0/1", 20);
    for (acl_name, line, m) in [
        ("FILTER-V6-IFACE", 0, fim().with_interface("ge-0/0/0")),
        ("FILTER-V6-IFACE", 1, fim().with_interface_group(10)),
        ("FILTER-V6-IFACE", 2, fim().with_interface_group_except(20)),
        ("FILTER-V4-IFACE", 0, fim().with_interface("ge-0/0/*")),
        ("FILTER-V4-IFACE", 1, fim().with_interface_group(10)),
    ] {
        iface_ctx = iface_ctx.with_line_match(acl_name, line, m);
    }

    let f_v6_https = Flow {
        ip_protocol: 6,
        dst_port: 443,
        ..flow(ip("2001:db8:1::10"), ip("2001:db8:99::1"))
    };
    let (d, p) = (AclAction::Deny, AclAction::Permit);
    for (s_ip, d_ip, https, iface, exp_action, exp_line) in [
        ("10.1.0.1", "10.2.0.1", false, "ge-0/0/0", d, None),
        (
            "2001:db8:1::10",
            "2001:db8:99::1",
            true,
            "ge-0/0/0",
            p,
            Some(0),
        ),
        (
            "2001:db8:1::10",
            "2001:db8:99::1",
            true,
            "ge-0/0/1",
            d,
            None,
        ),
        (
            "2001:db8:1::20",
            "2001:db8:99::1",
            false,
            "ge-0/0/0",
            d,
            Some(1),
        ),
        (
            "2001:db8:2::5",
            "2001:db8:99::1",
            false,
            "ge-0/0/0",
            p,
            Some(2),
        ),
        (
            "2001:db8:2::5",
            "2001:db8:99::1",
            false,
            "ge-0/0/1",
            d,
            None,
        ),
        (
            "2001:db8:3::5",
            "2001:db8:99::1",
            false,
            "ge-0/0/1",
            p,
            Some(3),
        ),
    ] {
        let f = if https {
            f_v6_https
        } else {
            flow(ip(s_ip), ip(d_ip))
        };
        let res = test_ipv6_filter_on_interface(acl6, f, iface, &iface_ctx);
        assert_eq!((res.action, res.matched_line), (exp_action, exp_line));
    }

    let c6_g0 = compile_ipv6_acl_to_bdds_for_interface(&mut arena, acl6, "ge-0/0/0", &iface_ctx)
        .expect("compile v6 g0");
    let c6_g1 = compile_ipv6_acl_to_bdds_for_interface(&mut arena, acl6, "ge-0/0/1", &iface_ctx)
        .expect("compile v6 g1");
    assert!(c6_g0.permit_bdd != BddId::FALSE && c6_g1.permit_bdd != BddId::FALSE);
    assert_ne!(c6_g0.permit_bdd, c6_g1.permit_bdd);
    assert_eq!(c6_g0.line_bdds.len(), 4);
    assert!(c6_g1.line_bdds[0].is_false() && c6_g1.line_bdds[2].is_false());

    let f_v4_https = Flow {
        ip_protocol: 6,
        dst_port: 443,
        ..flow(v4_ip(10, 1, 0, 10), v4_ip(10, 99, 0, 1))
    };
    assert_eqs! {
        test_filter_on_interface(acl4, f_v4_https, "ge-0/0/0", &iface_ctx).action => p,
        test_filter_on_interface(acl4, f_v6_https, "ge-0/0/0", &iface_ctx).action => d,
    }
    for ifn in ["ge-0/0/0", "ge-0/0/1"] {
        assert_ne!(
            compile_acl_to_bdds_for_interface(&mut arena, acl4, ifn, &iface_ctx)
                .expect(ifn)
                .permit_bdd,
            BddId::FALSE
        );
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_openconfig_codec_suite_check(scenario_name: &str) {
    // 1. Empty NeutralConfig emits `{}` and parses back cleanly via parse_openconfig_json_into.
    let empty_json = emit_openconfig_json(&NeutralConfig::new()).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: emit empty failed: {err}")
    });
    assert_eq!(empty_json.trim(), "{}");
    let mut into_model = NeutralConfig::new();
    parse_openconfig_json_into("empty-host", &empty_json, &mut into_model).unwrap_or_else(|err| {
        panic!(
            "scenario '{scenario_name}' [openconfig_codec_suite]: parse_into empty failed: {err}"
        )
    });

    // 2. Comprehensive unprefixed vs prefixed equivalence & full-feature emit/reparse round-trip
    //    covering all 6 OpenConfig models + extended variants (L3VRF RD/RT, remove-private-as,
    //    IPv6 BGP AFIs, all ACL protocols/TCP flags/ICMP, routing-policy ext/as-path/community
    //    ADD/REMOVE/REPLACE, OSPF non-default area & passive, static DROP/interface-ref).
    let rich_unprefixed = r#"{
        "system": {"config":{"hostname":"oc-rich-1"},"dns":{"servers":{"server":[{"address":"1.1.1.1"},{"address":"8.8.8.8"}]}},"ntp":{"servers":{"server":[{"address":"192.0.2.123"}]}}},
        "vlans": {"vlan":[{"vlan-id":10,"config":{"vlan-id":10,"name":"USERS","status":"ACTIVE"}},{"vlan-id":20,"config":{"vlan-id":20,"name":"SERVERS","status":"ACTIVE"}},{"vlan-id":99,"config":{"vlan-id":99,"name":"OLD","status":"SUSPENDED"}}]},
        "interfaces": {"interface":[{"name":"Loopback0","config":{"name":"Loopback0","type":"iana-if-type:softwareLoopback","enabled":true},"subinterfaces":{"subinterface":[{"index":0,"ipv4":{"addresses":{"address":[{"ip":"10.255.0.1","config":{"ip":"10.255.0.1","prefix-length":32}}]}},"ipv6":{"addresses":{"address":[{"ip":"2001:db8:ff::1","config":{"ip":"2001:db8:ff::1","prefix-length":128}}]}}}]}},{"name":"Ethernet1","config":{"name":"Ethernet1","description":"Spine uplink","mtu":9216,"enabled":true},"subinterfaces":{"subinterface":[{"index":0,"ipv4":{"addresses":{"address":[{"ip":"10.0.0.1","config":{"ip":"10.0.0.1","prefix-length":30}}]}},"ipv6":{"addresses":{"address":[{"ip":"2001:db8:1::1","config":{"ip":"2001:db8:1::1","prefix-length":64}}]}}},{"index":100,"config":{"index":100,"description":"Tenant-A","enabled":true},"vlan":{"match":{"single-tagged":{"config":{"vlan-id":100}}}},"ipv4":{"addresses":{"address":[{"ip":"10.100.0.1","config":{"ip":"10.100.0.1","prefix-length":24}}]}}}]}},{"name":"Ethernet2","config":{"name":"Ethernet2","description":"LAG member","enabled":true},"ethernet":{"config":{"aggregate-id":"Port-Channel1"},"switched-vlan":{"config":{"interface-mode":"ACCESS","access-vlan":10}}}},{"name":"Port-Channel1","config":{"name":"Port-Channel1","type":"iana-if-type:ieee8023adLag","enabled":true},"aggregation":{"switched-vlan":{"config":{"interface-mode":"TRUNK","native-vlan":10,"trunk-vlans":[10,"20..22"]}}}},{"name":"Vlan10","config":{"name":"Vlan10","type":"iana-if-type:l3ipvlan","enabled":true},"routed-vlan":{"ipv4":{"addresses":{"address":[{"ip":"10.10.0.1","config":{"ip":"10.10.0.1","prefix-length":24}}]}}}},{"name":"Ethernet9","config":{"name":"Ethernet9"},"state":{"admin-status":"DOWN"}}]},
        "network-instances": {"network-instance":[{"name":"default","config":{"name":"default","type":"DEFAULT_INSTANCE"},"protocols":{"protocol":[{"identifier":"STATIC","name":"DEFAULT","static-routes":{"static":[{"prefix":"0.0.0.0/0","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"10.0.0.2","metric":10,"tag":42}}]}},{"prefix":"198.51.100.0/24","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"DROP"}}]}},{"prefix":"2001:db8:2::/48","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"2001:db8:1::2"},"interface-ref":{"config":{"interface":"Ethernet1"}}}]}}]}},{"identifier":"BGP","name":"BGP","bgp":{"global":{"config":{"as":65001,"router-id":"10.255.0.1"},"use-multiple-paths":{"ebgp":{"config":{"maximum-paths":4,"allow-multiple-as":true}},"ibgp":{"config":{"maximum-paths":2}}}},"peer-groups":{"peer-group":[{"peer-group-name":"SPINES","config":{"peer-group-name":"SPINES","peer-as":65000,"send-community":"STANDARD","remove-private-as":"PRIVATE_AS_REMOVE_ALL"},"transport":{"config":{"local-address":"Loopback0"}},"ebgp-multihop":{"config":{"enabled":true,"multihop-ttl":2}},"apply-policy":{"config":{"import-policy":["SPINE_IN"],"export-policy":["SPINE_OUT"]}}},{"peer-group-name":"CUSTOMERS","config":{"peer-group-name":"CUSTOMERS","peer-as":65500,"send-community":"BOTH","remove-private-as":"PRIVATE_AS_REPLACE_ALL"}}]},"neighbors":{"neighbor":[{"neighbor-address":"10.0.0.2","config":{"neighbor-address":"10.0.0.2","peer-as":65000,"peer-group":"SPINES","description":"spine-1","enabled":true,"remove-private-as":"REMOVE_PRIVATE_AS"},"afi-safis":{"afi-safi":[{"afi-safi-name":"IPV4_UNICAST","config":{"afi-safi-name":"IPV4_UNICAST","enabled":true}}]}},{"neighbor-address":"2001:db8:1::2","config":{"neighbor-address":"2001:db8:1::2","peer-as":65000,"enabled":true},"afi-safis":{"afi-safi":[{"afi-safi-name":"IPV6_UNICAST","config":{"afi-safi-name":"IPV6_UNICAST","enabled":true},"apply-policy":{"config":{"import-policy":["SPINE_IN"],"export-policy":["SPINE_OUT"]}}}]}}]}}},{"identifier":"OSPF","name":"1","ospfv2":{"global":{"config":{"router-id":"10.255.0.1"}},"areas":{"area":[{"identifier":"0.0.0.0","interfaces":{"interface":[{"id":"Ethernet1","config":{"id":"Ethernet1","metric":10,"network-type":"POINT_TO_POINT_NETWORK","passive":false}},{"id":"Loopback0","config":{"id":"Loopback0","passive":true}}]}},{"identifier":10,"interfaces":{"interface":[{"id":"Vlan10","config":{"id":"Vlan10","metric":20,"passive":true}}]}}]}}}]}},{"name":"TENANT_A","config":{"name":"TENANT_A","type":"L3VRF","route-distinguisher":"65001:100"},"inter-instance-policies":{"apply-policy":{"config":{}}},"interfaces":{"interface":[{"id":"Ethernet1.100","config":{"id":"Ethernet1.100","interface":"Ethernet1","subinterface":100}}]},"protocols":{"protocol":[{"identifier":"STATIC","name":"DEFAULT","static-routes":{"static":[{"prefix":"172.16.0.0/16","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"10.100.0.2"}}]}}]}}]}}]},
        "acl": {"acl-sets":{"acl-set":[{"name":"EDGE_V4","type":"ACL_IPV4","acl-entries":{"acl-entry":[{"sequence-id":10,"config":{"sequence-id":10,"description":"allow-https"},"ipv4":{"config":{"source-address":"10.0.0.0/8","destination-address":"192.0.2.0/24","protocol":"IP_TCP"}},"transport":{"config":{"source-port":"1024..65535","destination-port":443,"tcp-flags":["TCP_SYN","TCP_ACK","TCP_FIN","TCP_RST","TCP_PSH","TCP_URG"]}},"actions":{"config":{"forwarding-action":"ACCEPT","log-action":"LOG_SYSLOG"}}},{"sequence-id":20,"ipv4":{"config":{"protocol":"IP_UDP"}},"transport":{"config":{"destination-port":53}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":30,"ipv4":{"config":{"protocol":"IP_ICMP"}},"icmp":{"config":{"type":8,"code":0}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":40,"ipv4":{"config":{"protocol":"IP_GRE"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":50,"ipv4":{"config":{"protocol":"IP_ESP"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":60,"ipv4":{"config":{"protocol":"IP_AUTH"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":65,"ipv4":{"config":{"protocol":"IP_IGMP"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":70,"ipv4":{"config":{"protocol":"IP_OSPF"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":80,"ipv4":{"config":{"protocol":132}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":90,"actions":{"config":{"forwarding-action":"DROP"}}}]}},{"name":"EDGE_V6","type":"ACL_IPV6","acl-entries":{"acl-entry":[{"sequence-id":10,"ipv6":{"config":{"source-address":"2001:db8::/32","destination-address":"2001:db8:1::/48","protocol":"IP_ICMPV6"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}}]}}]},"interfaces":{"interface":[{"id":"Ethernet1","interface-ref":{"config":{"interface":"Ethernet1","subinterface":0}},"ingress-acl-sets":{"ingress-acl-set":[{"set-name":"EDGE_V4","type":"ACL_IPV4"},{"set-name":"EDGE_V6","type":"ACL_IPV6"}]},"egress-acl-sets":{"egress-acl-set":[{"set-name":"EDGE_V4","type":"ACL_IPV4"},{"set-name":"EDGE_V6","type":"ACL_IPV6"}]}}]}},
        "routing-policy": {"defined-sets":{"prefix-sets":{"prefix-set":[{"name":"CORP_PFX","prefixes":{"prefix":[{"ip-prefix":"10.0.0.0/16","masklength-range":"24..32"},{"ip-prefix":"192.0.2.0/24","masklength-range":"exact"}]}}]},"bgp-defined-sets":{"community-sets":{"community-set":[{"community-set-name":"GOLD","config":{"community-set-name":"GOLD","community-member":["65001:100"]}}]},"ext-community-sets":{"ext-community-set":[{"ext-community-set-name":"RT_100","config":{"ext-community-set-name":"RT_100","ext-community-member":["route-target:65001:100"]}}]},"as-path-sets":{"as-path-set":[{"as-path-set-name":"UPSTREAM_AS","config":{"as-path-set-name":"UPSTREAM_AS","as-path-set-member":["^65000_"]}}]}}},"policy-definitions":{"policy-definition":[{"name":"SPINE_IN","statements":{"statement":[{"name":"accept-corp","conditions":{"match-prefix-set":{"config":{"prefix-set":"CORP_PFX"}},"bgp-conditions":{"config":{"match-community-set":{"community-set":"GOLD"},"match-as-path-set":{"as-path-set":"UPSTREAM_AS"}}}},"actions":{"config":{"policy-result":"ACCEPT_ROUTE"},"bgp-actions":{"config":{"set-local-pref":250,"set-med":50,"set-route-origin":"IGP","set-next-hop":"10.0.0.2"},"set-as-path-prepend":{"config":{"asn":65001,"repeat-n":2}},"set-community":{"config":{"options":"ADD"},"inline":{"config":{"communities":["65001:200"]}}}}}},{"name":"replace-comm","actions":{"config":{"policy-result":"ACCEPT_ROUTE"},"bgp-actions":{"config":{"set-route-origin":"EGP"},"set-community":{"config":{"options":"REPLACE"},"inline":{"config":{"communities":["65001:300"]}}}}}},{"name":"remove-comm","actions":{"config":{"policy-result":"REJECT_ROUTE"},"bgp-actions":{"config":{"set-route-origin":"INCOMPLETE"},"set-community":{"config":{"options":"REMOVE"},"inline":{"config":{"communities":["65001:100"]}}}}}}]}},{"name":"SPINE_OUT","statements":{"statement":[{"name":"allow-all","actions":{"config":{"policy-result":"ACCEPT_ROUTE"}}}]}}]}}
    }"#;
    let parsed = parse_openconfig_json("fallback", rich_unprefixed).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: rich parse failed: {err}")
    });
    let emitted = emit_openconfig_json(&parsed).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: rich emit failed: {err}")
    });
    let reparsed = parse_openconfig_json("fallback", &emitted).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: rich reparse failed: {err}")
    });
    let reemitted = emit_openconfig_json(&reparsed).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: rich re-emit failed: {err}")
    });
    assert_eq!(emitted, reemitted);

    // 3. Malformed inputs exercise every OpenConfigError branch.
    let bad_inputs = [
        "{ not json",
        "[1, 2, 3]",
        r#"{"interfaces":{"interface":[{"name":"Ethernet1","subinterfaces":{"subinterface":[{"index":0,"ipv4":{"addresses":{"address":[{"ip":"999.999.0.1","prefix-length":24}]}}}]}}]}}"#,
        r#"{"interfaces":{"interface":[{"name":"Ethernet1","subinterfaces":{"subinterface":[{"index":0,"ipv6":{"addresses":{"address":[{"ip":"not-v6","prefix-length":64}]}}}]}}]}}"#,
        r#"{"interfaces":{"interface":[{"name":"Ethernet1","ethernet":{"switched-vlan":{"config":{"interface-mode":"TRUNK","trunk-vlans":["200..100"]}}}}]}}"#,
        r#"{"interfaces":{"interface":[{"name":"Ethernet1","ethernet":{"switched-vlan":{"config":{"interface-mode":"TRUNK","trunk-vlans":["abc"]}}}}]}}"#,
        r#"{"network-instances":{"network-instance":[{"name":"default","protocols":{"protocol":[{"identifier":"OSPF","name":"1","ospfv2":{"areas":{"area":[{"identifier":"bad-area"}]}}}]}}]}}"#,
        r#"{"acl":{"acl-sets":{"acl-set":[{"name":"A1","type":"ACL_IPV4","acl-entries":{"acl-entry":[{"sequence-id":10,"ipv4":{"config":{"protocol":"IP_UNKNOWN_PROTO"}}}]}}]}}}"#,
        r#"{"acl":{"acl-sets":{"acl-set":[{"name":"A2","type":"ACL_IPV4","acl-entries":{"acl-entry":[{"sequence-id":10,"transport":{"config":{"destination-port":"9000..100"}}}]}}]}}}"#,
        r#"{"routing-policy":{"defined-sets":{"prefix-sets":{"prefix-set":[{"name":"P1","prefixes":{"prefix":[{"ip-prefix":"10.0.0.0/16","masklength-range":"abc..def"}]}}]}}}}"#,
    ];
    for (idx, bad) in bad_inputs.iter().enumerate() {
        let err: OpenConfigError = parse_openconfig_json("bad-host", bad).unwrap_err();
        assert!(
            !err.to_string().is_empty(),
            "scenario '{scenario_name}' [openconfig_codec_suite]: empty error message for case {idx}"
        );
    }
}

fn run_minesweeper_wave3_suite_check() {
    use hier_config_dataplane::minesweeper::{
        AUTO_AS_PLACEHOLDER, AsExpr, BgpSessionContext, PolicyEvalOptions, PolicyVendorSemantics,
        RoutePolicyDirection as MsDir, SearchRoutePolicyQuery, StatementExtension, Uint32Op,
        compare_peer_group_policies, compare_peer_group_policies_with_options,
        compare_route_policies_with_options, search_route_policy_with_options,
    };
    use hier_config_ir::{BgpPeerGroup, BgpProcess, RoutePolicy, RoutePolicyStatement};

    let insert_pol = |cfg: &mut NeutralConfig, name: &str, stmts: Vec<RoutePolicyStatement>| {
        cfg.policy_mut().route_policies.insert(
            name.into(),
            RoutePolicy {
                name: name.into(),
                statements: stmts,
            },
        );
    };
    let search_pol = |cfg: &NeutralConfig,
                      name: &str,
                      out_c: Option<&BgpRouteConstraints>,
                      opts: &PolicyEvalOptions| {
        search_route_policy_with_options(
            cfg,
            name,
            &BgpRouteConstraints::new(),
            RoutePolicyAction::Permit,
            out_c,
            opts,
        )
    };
    let violated_query = |cfg: &NeutralConfig,
                          name: &str,
                          c: BgpRouteConstraints,
                          opts: Option<PolicyEvalOptions>| {
        let mut q = SearchRoutePolicyQuery::new(
            name,
            BgpRouteConstraints::new(),
            RoutePolicyAction::Permit,
        )
        .with_violated_output(c);
        if let Some(o) = opts {
            q = q.with_eval_options(o);
        }
        q.execute(cfg)
    };
    let cmp_pol = |cfg: &NeutralConfig, a, b, c: &BgpRouteConstraints, o1, o2| {
        compare_route_policies_with_options(cfg, a, b, c, o1, o2)
    };
    let c_any = BgpRouteConstraints::new();
    let permit = || RoutePolicyStatement::new(RoutePolicyAction::Permit);
    let no_opts = PolicyEvalOptions::new();
    let ext_opts = |pol, idx, ext| PolicyEvalOptions::new().with_statement_extension(pol, idx, ext);

    // #10108: AutoAs outbound, inbound peer-group remote_as, and fallback without BGP process
    let mut cfg = NeutralConfig::default();
    let mut s_auto = permit();
    s_auto.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
    insert_pol(&mut cfg, "AUTO_PREPEND", vec![s_auto]);

    let out_opts = PolicyEvalOptions::new().with_session_context(
        BgpSessionContext::new(MsDir::Out)
            .with_local_as(65_010)
            .with_remote_as(65_200),
    );
    let out_c = BgpRouteConstraints::new().with_as_path_prefix(vec![65_010]);
    let w_out = search_pol(&cfg, "AUTO_PREPEND", Some(&out_c), &out_opts).expect("outbound AutoAs");
    assert_eq!(
        w_out.output_route.expect("out").as_path.first().copied(),
        Some(65_010)
    );
    assert!(violated_query(&cfg, "AUTO_PREPEND", out_c, Some(out_opts)).is_none());
    assert!(search_pol(&cfg, "AUTO_PREPEND", None, &no_opts).is_some());

    let mut bgp = BgpProcess::new(65_001);
    for (name, ras) in [("PG_A", 65_100), ("PG_B", 65_200)] {
        let mut pg = BgpPeerGroup::new(name);
        pg.remote_as = Some(ras);
        pg.import_policy = Some("AUTO_PREPEND".into());
        pg.export_policy = Some("AUTO_PREPEND".into());
        bgp.peer_groups.insert(name.into(), pg);
    }
    cfg.routing.bgp_processes.push(bgp);

    let in_diff = compare_peer_group_policies(&cfg, "PG_A", "PG_B", MsDir::In).expect("diverge");
    assert_eq!(
        in_diff
            .output_a
            .as_ref()
            .and_then(|r| r.as_path.first().copied()),
        Some(65_100)
    );
    assert_eq!(
        in_diff
            .output_b
            .as_ref()
            .and_then(|r| r.as_path.first().copied()),
        Some(65_200)
    );
    assert!(compare_peer_group_policies(&cfg, "PG_A", "PG_B", MsDir::Out).is_none());
    let _ = compare_peer_group_policies_with_options(
        &cfg,
        "PG_A",
        "PG_B",
        MsDir::Out,
        &c_any,
        &PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::junos()),
    );

    // #8853: PolicyVendorSemantics
    let mk_stmt = |seq, add_c: Option<&str>, match_c: Option<&str>, lp, cont| {
        let mut s = permit();
        s.sequence = Some(seq);
        if let Some(c) = add_c {
            s.add_communities.push(c.into());
        }
        if let Some(c) = match_c {
            s.match_communities.push(c.into());
        }
        s.set_local_preference = lp;
        s.continue_seq = cont;
        s
    };
    insert_pol(
        &mut cfg,
        "RMW_POL",
        vec![
            mk_stmt(10, Some("65000:100"), None, Some(150), Some(20)),
            mk_stmt(20, None, Some("65000:100"), Some(250), None),
            mk_stmt(30, None, None, None, None),
        ],
    );

    let junos_opts = PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::junos());
    let cisco_opts =
        PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::cisco_ios());
    let lp250 = BgpRouteConstraints::new().with_local_preference(250..=250);
    assert!(violated_query(&cfg, "RMW_POL", lp250.clone(), Some(junos_opts.clone())).is_none());
    let cisco_out = violated_query(&cfg, "RMW_POL", lp250, Some(cisco_opts.clone()))
        .expect("cex")
        .output_route
        .expect("out");
    assert_eq!(cisco_out.local_preference, 150);
    assert!(cmp_pol(&cfg, "RMW_POL", "RMW_POL", &c_any, &junos_opts, &cisco_opts).is_some());

    insert_pol(
        &mut cfg,
        "ADD_CHAIN",
        vec![
            mk_stmt(10, Some("65000:100"), None, None, Some(20)),
            mk_stmt(20, Some("65000:200"), None, None, None),
        ],
    );
    let chain_base = ext_opts(
        "ADD_CHAIN",
        0,
        StatementExtension::new().with_med_op(Uint32Op::Add(20)),
    )
    .with_statement_extension(
        "ADD_CHAIN",
        1,
        StatementExtension::new().with_med_op(Uint32Op::Add(30)),
    );
    let chain_inter = chain_base
        .clone()
        .with_vendor_semantics(PolicyVendorSemantics::ReadIntermediate);
    let chain_orig = chain_base.with_vendor_semantics(PolicyVendorSemantics::ReadOriginalAll);
    assert!(
        cmp_pol(
            &cfg,
            "ADD_CHAIN",
            "ADD_CHAIN",
            &c_any,
            &chain_inter,
            &chain_orig
        )
        .is_some()
    );

    // #8173: as-path-prepend literal, AsExpr::LastAs, long regex, upper-bound violation
    let mut lit_s = permit();
    lit_s.set_as_path_prepend = vec![65_001, 65_001];
    insert_pol(&mut cfg, "PREPEND_2X", vec![lit_s]);
    insert_pol(&mut cfg, "POL_LAST_AS", vec![permit()]);
    let long_re =
        BgpRouteConstraints::new().with_as_path_regex("^65001 65001 65002 65003 65004 65005$");
    let w_re = search_pol(&cfg, "PREPEND_2X", Some(&long_re), &no_opts).expect("long regex");
    assert_eq!(
        w_re.input_route.as_path,
        vec![65_002, 65_003, 65_004, 65_005]
    );
    let len_out = violated_query(
        &cfg,
        "PREPEND_2X",
        BgpRouteConstraints::new().with_as_path_length(0..=5),
        None,
    )
    .expect("len cex")
    .output_route
    .expect("out");
    assert!(len_out.as_path.len() >= 6);

    let opts_last = ext_opts(
        "POL_LAST_AS",
        0,
        StatementExtension::new().with_as_path_prepend(vec![AsExpr::LastAs, AsExpr::LastAs]),
    );
    assert!(
        cmp_pol(
            &cfg,
            "POL_LAST_AS",
            "PREPEND_2X",
            &c_any,
            &opts_last,
            &no_opts
        )
        .is_some()
    );
    assert!(
        cmp_pol(
            &cfg,
            "POL_LAST_AS",
            "PREPEND_2X",
            &BgpRouteConstraints::new().with_as_path_regex("^65001$"),
            &opts_last,
            &no_opts
        )
        .is_none()
    );

    // #8172: Relative Uint32Op Add/Subtract on LP and MED
    insert_pol(&mut cfg, "REL_ARITH", vec![permit()]);
    let rel_opts = ext_opts(
        "REL_ARITH",
        0,
        StatementExtension::new()
            .with_local_preference_op(Uint32Op::Add(50))
            .with_med_op(Uint32Op::Subtract(20)),
    );
    let target = BgpRouteConstraints::new()
        .with_local_preference(200..=210)
        .with_med(30..=40);
    let w_rel = search_pol(&cfg, "REL_ARITH", Some(&target), &rel_opts).expect("rel arithmetic");
    let out_rel = w_rel.output_route.expect("out");
    assert_eq!(
        out_rel.local_preference,
        w_rel.input_route.local_preference + 50
    );
    assert_eq!(out_rel.med, w_rel.input_route.med - 20);
    assert!(
        search_pol(
            &cfg,
            "REL_ARITH",
            Some(&BgpRouteConstraints::new().with_local_preference(0..=49)),
            &rel_opts
        )
        .is_none()
    );
}

fn run_igp_wave2_suite_check() {
    use hier_config_dataplane::eigrp_rip::{
        EigrpExternalRouteMatchRule, EigrpMetricMatch, EigrpRouteEntry, EigrpSourceProtocol,
        RipTables, compute_eigrp_adjacencies, compute_next_rip_tables_with_default_metric,
        eigrp_composite_metric, eigrp_composite_metric_full, eigrp_k_values_compatible,
        eigrp_wide_composite_metric, rip_matching_interfaces, rip_redistribution_seed_hops,
    };
    use hier_config_dataplane::ospf_advanced::{
        BfdCompatibilityError, BfdProfile, BfdProtocolBinding, BfdTimers, OSPF_MAX_METRIC_COST,
        OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT, OspfMaxMetricOptions,
        effective_ospf_max_metric_hop_cost, negotiate_bfd_session, resolve_bfd_timers,
    };
    use hier_config_ir::{
        DEFAULT_VRF, EigrpKValues, EigrpNetwork, EigrpProcess, OspfAdvancedConfig, OspfArea,
        OspfNetwork, OspfProcess, RipProcess,
    };

    // #9736: BFD profile resolution & RFC 5880 negotiation
    let profile = BfdProfile {
        name: "FAST_IGP".into(),
        timers: BfdTimers::new(100, 150, 3, true),
        authentication_key: Some("secret-key".into()),
    };
    assert_eq!(resolve_bfd_timers(None, Some(&profile)), profile.timers);
    let override_t = BfdTimers::from_minimum_interval(250, None);
    assert_eq!(
        resolve_bfd_timers(Some(override_t), Some(&profile)),
        override_t
    );
    let neg = negotiate_bfd_session(
        profile.timers,
        BfdProtocolBinding::Ospf,
        profile.authentication_key.as_deref(),
        BfdTimers::new(200, 50, 5, true),
        BfdProtocolBinding::Ospf,
        Some("secret-key"),
    )
    .expect("compatible BFD");
    assert_eq!(
        (
            neg.tx_local_to_remote_ms,
            neg.tx_remote_to_local_ms,
            neg.local_detect_time_ms,
            neg.remote_detect_time_ms,
            neg.echo_enabled
        ),
        (100, 200, 600, 500, true)
    );

    let def = BfdTimers::default();
    let (ospf, eigrp, isis) = (
        BfdProtocolBinding::Ospf,
        BfdProtocolBinding::Eigrp,
        BfdProtocolBinding::Isis,
    );
    let bt = BfdTimers::new;
    {
        use BfdCompatibilityError::*;
        #[rustfmt::skip]
        let cases = [
            (bt(0, 50, 3, false), ospf, None, def, ospf, None, InvalidLocalTimers),
            (def, ospf, None, bt(50, 0, 3, false), ospf, None, InvalidRemoteTimers),
            (def, ospf, None, def, eigrp, None, ProtocolBindingMismatch),
            (def, isis, Some("k1"), def, isis, Some("k2"), AuthenticationMismatch),
        ];
        for (lt, lp, lk, rt, rp, rk, expected) in cases {
            assert_eq!(negotiate_bfd_session(lt, lp, lk, rt, rp, rk), Err(expected));
        }
    }

    // #2070 & #1946: EIGRP metric match, K1-K6 composite metrics & mismatch
    let ext_route = EigrpRouteEntry {
        prefix: pfx("10.50.0.0/24"),
        is_external: true,
        admin_distance: 170,
        min_bw_kbps: 100_000,
        total_delay_tens_usec: 100,
        metric: 51_200,
        egress_iface: Some("Gig0/0".into()),
        next_hop_ip: Some(v4_ip(192, 0, 2, 2)),
        advertiser_node: Some("r2".into()),
    };
    let int_route = EigrpRouteEntry {
        is_external: false,
        admin_distance: 90,
        ..ext_route.clone()
    };
    let rule = EigrpExternalRouteMatchRule {
        metric_match: Some(EigrpMetricMatch::with_deviation(50_000, 1_500, true)),
        source_protocols: BTreeSet::from([EigrpSourceProtocol::Bgp, EigrpSourceProtocol::Static]),
    };
    assert!(rule.matches_route(&ext_route, EigrpSourceProtocol::Bgp));
    assert!(!rule.matches_route(&ext_route, EigrpSourceProtocol::Ospf));
    assert!(!rule.matches_route(&int_route, EigrpSourceProtocol::Bgp));
    let exact = EigrpMetricMatch::exact(51_200, false);
    assert!(exact.matches(51_200, false) && !exact.matches(51_201, false));
    let low_dev = EigrpMetricMatch::with_deviation(10, 50, false);
    assert!(low_dev.matches(0, false) && !low_dev.matches(61, false));

    let kdef = EigrpKValues::default();
    assert_eq!(eigrp_composite_metric(100_000, 100, kdef), 51_200);
    assert_eq!(
        eigrp_composite_metric_full(100_000, 100, 128, 200, EigrpKValues::new(1, 1, 1, 1, 255)),
        64_768
    );
    let w0 = eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, kdef, 0);
    let w2 = eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, kdef, 2);
    assert_eq!(w2 - w0, 1_000);
    assert!(eigrp_k_values_compatible(kdef, 0, kdef, 0));
    assert!(!eigrp_k_values_compatible(kdef, 0, kdef, 1));

    let mk_eigrp = |name: &str, cidr: &str, k_vals: Option<EigrpKValues>| {
        let mut r = named_config(name);
        add_v4(&mut r, "Gig0/0", cidr);
        let mut e = EigrpProcess::new(100);
        if let Some(kv) = k_vals {
            e.k_values = kv;
        }
        e.networks.push(EigrpNetwork::new(v4_str("192.0.2.0/30")));
        r.routing.eigrp_processes.push(e);
        r
    };
    let e_snap = snap_from_models([
        (
            "r1",
            mk_eigrp("r1", "192.0.2.1/30", Some(EigrpKValues::new(1, 1, 1, 0, 0))),
        ),
        ("r2", mk_eigrp("r2", "192.0.2.2/30", None)),
    ]);
    assert_eq!(
        compute_eigrp_adjacencies(&e_snap, &e_snap.synthesize()).len(),
        0
    );

    // #6070 & #6071: OSPF max-metric stub vs transit & summary/external overrides
    let plain = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: false,
        summary_lsa_cost: None,
        external_lsa_cost: None,
    };
    let with_sum = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: true,
        summary_lsa_cost: Some(OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT),
        external_lsa_cost: Some(100_000),
    };
    for (opts, stub, sum, ext, expected) in [
        (plain, true, false, false, 10),
        (plain, false, false, false, OSPF_MAX_METRIC_COST),
        (with_sum, true, false, false, OSPF_MAX_METRIC_COST),
        (
            with_sum,
            false,
            true,
            false,
            OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT,
        ),
        (with_sum, false, false, true, 100_000),
    ] {
        assert_eq!(
            effective_ospf_max_metric_hop_cost(opts, stub, sum, ext, 10),
            expected
        );
    }

    let mk_ospf = |name: &str, rid: &str, links: &str, max_m: bool| {
        let mut dev = named_config(name);
        let mut o = OspfProcess::new("1");
        o.router_id = Some(ip4(rid));
        o.areas.insert(
            0,
            OspfArea {
                id: 0,
                stub: false,
                nssa: false,
            },
        );
        for tok in links.split_whitespace() {
            let (ifn, cidr) = tok.split_once('=').expect("ifn=cidr");
            add_v4(&mut dev, ifn, cidr);
            o.networks.push(OspfNetwork {
                prefix: v4_str(cidr),
                area: 0,
            });
        }
        if max_m {
            o.advanced = Some(Box::new(OspfAdvancedConfig {
                max_metric_router_lsa: true,
                ..OspfAdvancedConfig::default()
            }));
        }
        dev.routing.ospf_processes.push(o);
        dev
    };
    #[rustfmt::skip]
    let (_, ospf_dp) = dp_from_models([
        ("r1", mk_ospf("r1", "10.1.1.1", "Gig0/0=192.0.2.1/30", false)),
        ("r2", mk_ospf("r2", "10.2.2.2", "Loopback0=10.2.2.2/32 Gig0/0=192.0.2.2/30 Gig0/1=192.0.2.5/30", true)),
        ("r3", mk_ospf("r3", "10.3.3.3", "Gig0/0=192.0.2.6/30 Gig0/1=192.0.2.9/30", true)),
        ("r4", mk_ospf("r4", "10.4.4.4", "Loopback0=10.4.4.4/32 Gig0/0=192.0.2.10/30", false)),
    ]);
    let r1_rib = ospf_dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    assert!(r1_rib.routes()[&pfx("10.2.2.2/32")][0].metric < OSPF_MAX_METRIC_COST);
    assert!(r1_rib.routes()[&pfx("10.4.4.4/32")][0].metric >= OSPF_MAX_METRIC_COST * 2);

    // #7280 & #936: RIP network matching & default-metric redistribution
    for (input, expected) in [
        (None, Some(0)),
        (Some(5), Some(4)),
        (Some(16), None),
        (Some(0), None),
    ] {
        assert_eq!(rip_redistribution_seed_hops(input), expected);
    }
    let mut rip_r1 = named_config("r1");
    let mut g0 = iface_v4("Gig0/0", "10.1.12.1/30");
    g0.l3_mut().ipv4_addresses.push(v4_str("172.16.5.1/24"));
    rip_r1.interfaces.insert("Gig0/0".into(), g0);
    add_v4(&mut rip_r1, "Loopback0", "10.9.9.1/32");
    rip_r1
        .routing
        .static_routes
        .push(static_route_discard(DEFAULT_VRF, "198.51.100.0/24"));
    let mut rip1 = RipProcess::new();
    rip1.networks.push(v4_str("10.0.0.0/8"));
    rip1.passive_interfaces.insert("Loopback0".into());
    rip1.redistribute_static = true;
    rip_r1.routing.rip_processes.push(rip1.clone());
    assert_eq!(
        rip_matching_interfaces(&rip_r1, &rip1),
        vec!["Gig0/0", "Loopback0"]
    );

    let mut rip_r2 = named_config("r2");
    add_v4(&mut rip_r2, "Gig0/0", "10.1.12.2/30");
    let mut rip2 = RipProcess::new();
    rip2.networks.push(v4_str("10.1.12.0/24"));
    rip_r2.routing.rip_processes.push(rip2);

    let (rip_snap, rip_dp) = dp_from_models([("r1", rip_r1), ("r2", rip_r2)]);
    let rip_topo = rip_snap.synthesize();
    let ribs: BTreeMap<_, _> = ["r1", "r2"]
        .into_iter()
        .map(|dev| {
            let mut by_vrf = BTreeMap::new();
            if let Some(vr) = rip_dp.vrf_rib(dev, DEFAULT_VRF) {
                by_vrf.insert(DEFAULT_VRF.to_string(), vr.clone());
            }
            (dev.to_string(), by_vrf)
        })
        .collect();
    let def_metrics = BTreeMap::from([(("r1".to_string(), DEFAULT_VRF.to_string()), 5_u32)]);
    let mut tables = RipTables::new();
    for _ in 0..3 {
        tables = compute_next_rip_tables_with_default_metric(
            &rip_snap,
            &rip_topo,
            &ribs,
            &tables,
            Some(&def_metrics),
        );
    }
    assert_eq!(
        tables[&("r2".into(), DEFAULT_VRF.into())][&pfx("198.51.100.0/24")][0].hops,
        5
    );
}

fn run_dataplane_wave2_security_suite_check() {
    use hier_config_dataplane::acl::{compile_acl_to_bdds_for_interface, test_filter_on_interface};
    use hier_config_dataplane::firewall::{ZonePolicyBddCache, ZonePolicyIndex, build_return_flow};
    use hier_config_dataplane::header_space::HeaderSpace;
    use hier_config_dataplane::symbolic::{
        PathConstraints, is_singleton_flow, select_representative_flow,
    };
    use hier_config_dataplane::traceroute::{TraceHopStep, UrpfConfig, UrpfMode};
    use hier_config_ir::firewall::{FilterInterfaceMatch, InterfaceFilterContext};
    use hier_config_ir::{
        AclLine, DEFAULT_VRF, NatDirection, NatKind, NatRule, SecurityZone, TcpFlags as IrTcpFlags,
        ZonePolicyRule,
    };

    // 1. #8859 & #8904: Bidirectional trace with DNAT + SNAT and TCP SYN -> SYN-ACK/ACK established ACL
    let mut fw = NeutralConfig::new();
    add_v4(&mut fw, "eth0", "10.0.1.1/24");
    add_acl_iface(&mut fw, "eth1", "192.168.10.1/24", "ESTABLISHED_ONLY");
    fw.security_mut().ipv4_acls.insert(
        "ESTABLISHED_ONLY".into(),
        ipv4_acl(
            "ESTABLISHED_ONLY",
            vec![
                AclLine {
                    tcp_flags: Some(IrTcpFlags::require_all(IrTcpFlags::ACK)),
                    ..acl_line(10, "allow-syn-ack", AclAction::Permit, IpProtocol::Tcp)
                },
                acl_line(20, "deny-rest", AclAction::Deny, IpProtocol::Any),
            ],
        ),
    );
    for (z, ifn) in [("trust", "eth0"), ("dmz", "eth1")] {
        fw.security_mut()
            .security_zones
            .insert(z.into(), SecurityZone::new(z).with_interface(ifn));
    }
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-vip", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("dmz")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(8443))
            .with_stateful(true),
    ));
    fw.security_mut().nat_rules.extend([
        NatRule {
            interface: Some("eth0".into()),
            ip_protocol: Some(6),
            match_port: Some(443),
            translated_port: Some(8443),
            ..nat_rule(
                "dnat-vip",
                NatDirection::Destination,
                NatKind::Static,
                Some("203.0.113.10/32"),
                Some("192.168.10.20/32"),
            )
        },
        NatRule {
            interface: Some("eth1".into()),
            overload: true,
            ..nat_rule(
                "snat-dmz",
                NatDirection::Source,
                NatKind::DynamicPool,
                Some("10.0.1.0/24"),
                Some("192.168.10.1/32"),
            )
        },
    ]);
    let nat_snap = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(host_v4("client", "eth0", "10.0.1.10/24", "10.0.1.1"))
        .with_host(host_v4(
            "server",
            "eth0",
            "192.168.10.20/24",
            "192.168.10.1",
        ));
    let nat_dp = Dataplane::from_snapshot(&nat_snap);
    let syn_flow = tcp_syn_flow(ip4("10.0.1.10"), ip4("203.0.113.10"), 50000, 443);
    let bidir = TracerouteEngine::new(&nat_dp).trace_bidirectional(&loc("client"), syn_flow);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(bidir[0].reverse_flow.is_some());
    assert_trace_has!(bidir[0].reverse_traces, FlowDisposition::Accepted);
    assert_eq!(build_return_flow(syn_flow).src_ip, syn_flow.dst_ip);

    // 2. #8078 (uRPF), #7884 (with_ignore_filters), #2292 (trace_with_optional_src)
    let mut r1 = NeutralConfig::new();
    add_acl_iface(&mut r1, "eth0", "10.0.1.1/24", "DENY_ALL");
    add_v4(&mut r1, "eth1", "10.0.2.1/24");
    add_v4(&mut r1, "Loopback0", "10.255.0.1/32");
    r1.security_mut().ipv4_acls.insert(
        "DENY_ALL".into(),
        ipv4_acl(
            "DENY_ALL",
            vec![acl_line(10, "deny", AclAction::Deny, IpProtocol::Any)],
        ),
    );
    r1.routing
        .static_routes
        .push(static_route_ip(DEFAULT_VRF, "198.51.100.0/24", "10.0.2.2"));
    let mut r2 = NeutralConfig::new();
    add_v4(&mut r2, "eth0", "10.0.2.2/24");
    add_v4(&mut r2, "Loopback0", "198.51.100.50/24");
    let (_, urpf_dp) = dp_from_models([("r1", r1), ("r2", r2)]);
    let strict_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Strict);
    let loose_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Loose);
    let spoof_start = StartLocation::interface("r1", "eth0");
    let spoof_flow = tcp_syn_flow(ip4("10.0.2.99"), ip4("198.51.100.50"), 40000, 443);
    let trace_urpf = |cfg| {
        TracerouteEngine::new(&urpf_dp)
            .with_ignore_filters(true)
            .with_urpf(cfg)
            .trace(&spoof_start, spoof_flow)
    };
    assert_trace_has!(trace_urpf(&strict_cfg), FlowDisposition::DeniedIn);
    let loose_traces = trace_urpf(&loose_cfg);
    assert_trace_has!(loose_traces, FlowDisposition::Accepted);
    assert!(loose_traces.iter().any(|t| {
        t.hops.iter().any(|h| {
            h.steps
                .iter()
                .any(|s| matches!(s, TraceHopStep::FilterSkipped { .. }))
        })
    }));

    let mut arena = BddArena::new();
    for (cfg, disp) in [
        (&strict_cfg, FlowDisposition::DeniedIn),
        (&loose_cfg, FlowDisposition::Accepted),
    ] {
        let sym = SymbolicReachabilityEngine::new(&urpf_dp)
            .with_ignore_filters(true)
            .with_urpf(cfg)
            .reachability(&mut arena, &spoof_start, BddArena::TRUE)
            .expect("symbolic uRPF");
        assert!(!sym.bdd_for(disp).is_false());
    }

    let (resolved_src, opt_traces) = TracerouteEngine::new(&urpf_dp).trace_with_optional_src(
        &loc("r1"),
        None,
        v4_ip(198, 51, 100, 50),
        6,
        40000,
        443,
    );
    assert!(resolved_src.is_some());
    assert_trace_has!(opt_traces, FlowDisposition::Accepted);

    // 3. #6186: InterfaceFilterContext concrete & symbolic
    let mut jr = NeutralConfig::new();
    for (ifn, cidr) in [("ge-0/0/0.0", "10.0.0.1/24"), ("ge-0/0/1.0", "10.0.1.1/24")] {
        add_acl_iface(&mut jr, ifn, cidr, "PROTECT_RE");
    }
    add_v4(&mut jr, "lo0.0", "192.0.2.1/32");
    let protect_acl = ipv4_acl(
        "PROTECT_RE",
        vec![
            AclLine {
                dst_ports: vec![PortRange::single(22)],
                ..acl_line(10, "allow-ssh", AclAction::Permit, IpProtocol::Tcp)
            },
            acl_line(20, "deny-all", AclAction::Deny, IpProtocol::Any),
        ],
    );
    jr.security_mut()
        .ipv4_acls
        .insert("PROTECT_RE".into(), protect_acl.clone());
    let if_ctx = InterfaceFilterContext::new()
        .with_interface_group("ge-0/0/0.0", 10)
        .with_interface_group("ge-0/0/1.0", 20)
        .with_line_match(
            "PROTECT_RE",
            0,
            FilterInterfaceMatch::new().with_interface_group(10),
        );
    let ssh = tcp_syn_flow(ip4("10.0.0.2"), ip4("192.0.2.1"), 45000, 22);
    assert_eq!(
        test_filter_on_interface(&protect_acl, ssh, "ge-0/0/0.0", &if_ctx).action,
        AclAction::Permit
    );
    assert_eq!(
        test_filter_on_interface(&protect_acl, ssh, "ge-0/0/1.0", &if_ctx).action,
        AclAction::Deny
    );
    let _ = compile_acl_to_bdds_for_interface(&mut arena, &protect_acl, "ge-0/0/0.0", &if_ctx)
        .expect("compile_acl_to_bdds_for_interface");
    let (_, jr_dp) = dp_from_models([("jr1", jr)]);
    assert_trace_has!(
        TracerouteEngine::new(&jr_dp)
            .with_interface_filter_context(&if_ctx)
            .trace(&StartLocation::interface("jr1", "ge-0/0/0.0"), ssh),
        FlowDisposition::Accepted
    );
    let jr_sym = SymbolicReachabilityEngine::new(&jr_dp)
        .with_interface_filter_context(&if_ctx)
        .reachability(
            &mut arena,
            &StartLocation::interface("jr1", "ge-0/0/0.0"),
            BddArena::TRUE,
        )
        .expect("symbolic with_interface_filter_context");
    assert!(!jr_sym.bdd_for(FlowDisposition::Accepted).is_false());

    // 4. #5233 (PathConstraints) & #7511 (apply_ordered_preferences + witness_with_preferences)
    let client_loc = loc("client");
    let req_fw = PathConstraints::new().with_required_transit_node("fw");
    let forbid_fw = PathConstraints::new().with_forbidden_transit_node("fw");
    let sym_req = SymbolicReachabilityEngine::new(&nat_dp)
        .with_path_constraints(&req_fw)
        .reachability(&mut arena, &client_loc, BddArena::TRUE)
        .expect("req");
    assert!(!sym_req.bdd_for(FlowDisposition::Accepted).is_false());
    let sym_forbid = SymbolicReachabilityEngine::new(&nat_dp)
        .with_path_constraints(&forbid_fw)
        .reachability(&mut arena, &client_loc, BddArena::TRUE)
        .expect("forbid");
    let dst_server =
        HeaderSpace::encode_dst_ipv4_prefix(&mut arena, hs_v4(192, 168, 10, 20, 32)).expect("dst");
    assert!(
        arena
            .and(sym_forbid.bdd_for(FlowDisposition::Accepted), dst_server)
            .expect("and")
            .is_false()
    );

    let pref_tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("tcp");
    let pref_443 =
        HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(443)).expect("443");
    assert!(
        sym_req
            .witness_with_preferences(&mut arena, FlowDisposition::Accepted, &[pref_tcp, pref_443])
            .expect("witness")
            .is_some()
    );
    let (v0, v1, v2) = (
        arena.literal(0, true).expect("v0"),
        arena.literal(1, false).expect("v1"),
        arena.literal(2, true).expect("v2"),
    );
    let v0_v1 = arena.and(v0, v1).expect("and");
    let (refined, evaluated) = arena
        .apply_ordered_preferences(v0_v1, &[v0.negate(), v2, v1], 3)
        .expect("apply_ordered_preferences");
    assert_eq!(evaluated, 2);
    let _ = is_singleton_flow(&arena, refined);
    let _ = select_representative_flow(
        &mut arena,
        sym_req.bdd_for(FlowDisposition::Accepted),
        &[pref_tcp],
    )
    .expect("select_rep");

    // 5. #8764: Large zone-count ZonePolicyIndex & ZonePolicyBddCache
    let mut big_fw = NeutralConfig::new();
    for i in 0..48_u16 {
        let (zname, ifname) = (format!("zone_{i}"), format!("eth{i}"));
        add_v4(&mut big_fw, &ifname, &format!("10.{}.0.1/24", i + 1));
        big_fw.security_mut().security_zones.insert(
            zname.clone(),
            SecurityZone::new(&zname).with_interface(&ifname),
        );
        if i > 0 {
            big_fw.security_mut().zone_policies.push(Arc::new(
                ZonePolicyRule::new(format!("allow_{i}"), AclAction::Permit)
                    .with_src_zone("zone_0")
                    .with_dst_zone(&zname)
                    .with_ip_protocol(IpProtocol::Tcp)
                    .with_dst_port(PortRange::single(443)),
            ));
        }
    }
    let idx = ZonePolicyIndex::from_config(&big_fw);
    assert_eq!(
        (idx.interface_zone("eth0"), idx.interface_zone("eth47")),
        (Some("zone_0"), Some("zone_47"))
    );
    let mut cache = ZonePolicyBddCache::new();
    assert!(
        !idx.compile_zone_policy_cached(&mut arena, &big_fw, "zone_0", "zone_1", None, &mut cache)
            .expect("cache")
            .permit_bdd
            .is_false()
    );
    let denied = idx
        .compile_zone_policy_cached(&mut arena, &big_fw, "zone_1", "zone_2", None, &mut cache)
        .expect("deny");
    assert!(denied.permit_bdd.is_false() && denied.deny_bdd.is_true());
}

fn run_questions_wave3_suite_check() {
    use hier_config_ir::{
        AclLine, BgpProcess, DEFAULT_VRF, NeutralInterface, ResidualConfig, TunnelConfig,
    };

    let mut d_r1 = named_config("r1");
    add_v4(&mut d_r1, "GigabitEthernet0/0", "10.0.0.1/30");
    add_v4(&mut d_r1, "Loopback0", "10.10.0.1/24");
    d_r1.routing
        .static_routes
        .push(static_route_v4(v4(10, 20, 0, 10, 32), ip4("10.0.0.2")));
    let mut d_r2 = named_config("r2");
    add_acl_iface(
        &mut d_r2,
        "GigabitEthernet0/0",
        "10.0.0.2/30",
        "PROTECT_APP",
    );
    add_v4(&mut d_r2, "Loopback0", "10.20.0.10/32");
    d_r2.security_mut().ipv4_acls.insert(
        "PROTECT_APP".into(),
        ipv4_acl(
            "PROTECT_APP",
            vec![
                AclLine {
                    src_prefix: Some(v4(10, 10, 0, 0, 24)),
                    dst_prefix: Some(v4(10, 20, 0, 10, 32)),
                    dst_ports: vec![PortRange::single(443)],
                    ..acl_line(10, "allow-https", AclAction::Permit, IpProtocol::Tcp)
                },
                acl_line(20, "deny-all", AclAction::Deny, IpProtocol::Any),
            ],
        ),
    );
    let (d_snap, d_dp) = dp_from_models([("r1", d_r1), ("r2", d_r2)]);
    let target = hc_v4().with_dst_ipv4(hs_v4(10, 20, 0, 10, 32));
    let allowed_https = hc_v4()
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(443))
        .with_src_ipv4(hs_v4(10, 10, 0, 0, 24))
        .with_dst_ipv4(hs_v4(10, 20, 0, 10, 32));
    let compliant_q = DestinationReachabilityQuestion::new(target.clone())
        .with_start_location(loc("r1"))
        .with_allowed_flow(allowed_https);
    assert!(compliant_q.is_compliant(&d_dp).expect("compliant"));
    let violation_q = DestinationReachabilityQuestion::new(target)
        .with_start_location(loc("r1"))
        .with_allowed_flow(
            hc_v4()
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(8443)),
        );
    assert!(!violation_q.is_compliant(&d_dp).expect("violation"));
    assert!(
        !violation_q
            .execute(&d_dp)
            .expect("violation table")
            .is_empty()
    );

    // #5053: TestFiltersQuestion::validate() & execute_checked()
    let bad_flow = Flow {
        dst_port: 443,
        ..flow(v4_ip(10, 0, 0, 1), v4_ip(10, 0, 0, 2))
    };
    let bad_q = TestFiltersQuestion::new(bad_flow);
    assert!(matches!(
        bad_q.validate(),
        Err(QuestionError::InvalidParameter(_))
    ));
    assert!(bad_q.execute_checked(&d_snap).is_err() && !bad_q.execute(&d_snap).is_empty());
    for proto in [6_u8, 17_u8, 132_u8] {
        assert!(
            TestFiltersQuestion::new(Flow {
                ip_protocol: proto,
                ..bad_flow
            })
            .execute_checked(&d_snap)
            .is_ok()
        );
    }

    // #2719: FileParseStatusQuestion with cloud loaders & SnapshotFileParseStatus
    let mut cloud_snap = snap_from_models([("r1", NeutralConfig::new())]);
    let _ = (
        load_aws_json_into_snapshot(&mut cloud_snap, r#"{"vpcs":[]}"#),
        load_azure_json_into_snapshot(&mut cloud_snap, r#"{"vnets":[]}"#),
        load_gcp_json_into_snapshot(&mut cloud_snap, r#"{"vpcs":[]}"#),
    );
    cloud_snap.record_file_parse_status(SnapshotFileParseStatus::passed(
        "aws/us-east-1/vpcs.json",
        "AWS",
        svec(&["vpc-1"]),
    ));
    cloud_snap.record_file_parse_status(SnapshotFileParseStatus::failed(
        "azure/bad.json",
        "AZURE",
        "unexpected EOF",
    ));
    assert!(FileParseStatusQuestion::new().execute(&cloud_snap).len() >= 3);
    assert_eq!(
        FileParseStatusQuestion::new()
            .with_nodes(svec(&["vpc-1"]))
            .execute(&cloud_snap)
            .len(),
        1
    );

    // #4187: BgpRibQuestion best_path indicator with ECMP
    let mut b_r1 = named_config("r1");
    add_v4(&mut b_r1, "Gig0/0", "10.0.12.1/30");
    add_v4(&mut b_r1, "Gig0/1", "10.0.13.1/30");
    let mut bgp1 = BgpProcess::new(65001)
        .with_router_id(ip4("1.1.1.1"))
        .with_maximum_paths(2);
    for peer_ip in ["10.0.12.2", "10.0.13.2"] {
        bgp1 = bgp1.with_neighbor(bgp_neighbor(peer_ip, 65002));
    }
    b_r1.routing.bgp_processes.push(bgp1);
    let mk_peer = |name: &str, cidr: &str, rid: &str, peer: &str| {
        let mut c = named_config(name);
        add_v4(&mut c, "Gig0/0", cidr);
        add_v4(&mut c, "Loopback0", "10.99.0.1/24");
        c.routing.bgp_processes.push(
            BgpProcess::new(65002)
                .with_router_id(ip4(rid))
                .with_network(pfx("10.99.0.0/24"))
                .with_neighbor(bgp_neighbor(peer, 65001)),
        );
        c
    };
    let (_, b_dp) = dp_from_models([
        ("r1", b_r1),
        ("r2", mk_peer("r2", "10.0.12.2/30", "2.2.2.2", "10.0.12.1")),
        ("r3", mk_peer("r3", "10.0.13.2/30", "3.3.3.3", "10.0.13.1")),
    ]);
    let b_rib = BgpRibQuestion::new()
        .with_nodes(svec(&["r1"]))
        .with_prefix(pfx("10.99.0.0/24"))
        .execute(&b_dp);
    let count_best = |val: bool| {
        b_rib
            .rows()
            .iter()
            .filter(|r| r.get("best_path").and_then(AnswerValue::as_bool) == Some(val))
            .count()
    };
    assert_eq!((count_best(true), count_best(false)), (1, 1));

    // #5829 & #2646: InterfacePropertiesQuestion & BgpPeerConfigurationQuestion
    let mut sw = named_config("sw1");
    for name in [
        "GigabitEthernet0/0",
        "Port-Channel1",
        "ae0",
        "Null0",
        "Loopback0",
        "lo0.0",
        "Vlan100",
        "irb.10",
        "Tunnel0",
        "GigabitEthernet0/0.100",
        "ae0.10",
    ] {
        let mut iface = NeutralInterface::new(name);
        if name == "Loopback0" {
            iface.l3_mut().ipv4_addresses.push(v4(1, 1, 1, 1, 32));
        } else if name == "GigabitEthernet0/0" {
            iface.l3_mut().ipv4_addresses.push(v4(10, 0, 0, 1, 30));
        } else if name == "Tunnel0" {
            iface.tunnel = Some(Box::new(TunnelConfig::default()));
        }
        sw.interfaces.insert(name.into(), iface);
    }
    let mut exp_n = bgp_neighbor("2.2.2.2", 65001);
    exp_n.update_source = Some("Loopback0".into());
    sw.routing.bgp_processes.push(
        BgpProcess::new(65001)
            .with_neighbor(exp_n)
            .with_neighbor(bgp_neighbor("10.0.0.2", 65002)),
    );
    let sw_snap = snap_from_models([("sw1", sw)]);
    assert_eq!(
        InterfacePropertiesQuestion::new().execute(&sw_snap).len(),
        11
    );
    assert_eq!(
        BgpPeerConfigurationQuestion::new().execute(&sw_snap).len(),
        2
    );

    // #8653: Catalyst system-cpp-* CoPP ACLs
    let mut cat = named_config("cat9300");
    cat.management_mut().copp.host_protect_acl_v4 = Some("system-cpp-police-data".into());
    let mut gi1 = NeutralInterface::new("GigabitEthernet1/0/1");
    gi1.security_mut().ingress_ipv4_acl = Some("MISSING_CUSTOM_ACL".into());
    cat.interfaces.insert(gi1.name.clone(), gi1);
    let cat_snap = snap_from_models([("cat9300", cat)]);
    assert_eq!(
        UndefinedReferencesQuestion::new().execute(&cat_snap).len(),
        1
    );
    let _ = (
        ReferencedStructuresQuestion::new().execute(&cat_snap),
        InitIssuesQuestion::new().execute(&cat_snap),
    );

    // #8926: F5 BIG-IP net trunk structure hygiene
    let mut tree = Tree::new(Driver::for_platform(Platform::Generic));
    for (top, children) in [
        ("net trunk /Common/trunk1 {", &["1.1"][..]),
        ("net trunk /Common/unused_trunk {", &["1.3"][..]),
        (
            "net vlan /Common/external {",
            &["/Common/trunk1 {", "/Common/ghost_trunk {", "1.4 {"][..],
        ),
    ] {
        let p = tree.add_child(tree.root, top, false, false).expect("top");
        let ifs = tree
            .add_child(p, "interfaces {", false, false)
            .expect("ifs");
        for &c in children {
            tree.add_child(ifs, c, false, false).expect("child");
        }
    }
    let f5_snap = NetworkSnapshot::new().with_device(
        "f5-lb1",
        NeutralDeviceConfig::new(
            named_config("f5-lb1"),
            ResidualConfig {
                source_platform: Some(Platform::Generic),
                tree: Box::new(tree),
                dormant_roots: BTreeSet::new(),
            },
        ),
    );
    assert!(DefinedStructuresQuestion::new().execute(&f5_snap).len() >= 2);
    assert_eq!(UnusedStructuresQuestion::new().execute(&f5_snap).len(), 1);
    assert_eq!(
        UndefinedReferencesQuestion::new().execute(&f5_snap).len(),
        1
    );
    assert!(ReferencedStructuresQuestion::new().execute(&f5_snap).len() >= 2);
}

fn run_dataplane_fib_arena_bdd_invariants_check() {
    use hier_config_dataplane::fib::{
        FibAction, SharedFibCache, VrfFib, compile_device_fibs,
        compile_device_fibs_from_packed_shared, compile_device_fibs_shared, compile_host_fibs,
        compile_host_fibs_from_packed_shared, compile_host_fibs_shared,
    };
    use hier_config_dataplane::firewall::{
        FirewallSessionTable, ZonePolicyBddCache, ZonePolicyIndex, compile_zone_policy_to_bdds,
        compile_zone_policy_to_bdds_with_resolutions, evaluate_zone_transition,
        zone_policy_line_reachability, zone_rule_matches_flow, zone_rule_matches_flow_with_groups,
    };
    use hier_config_dataplane::header_space::{
        HeaderSpace, IpPrefix as HsIpPrefix, Ipv4Prefix as HsV4, Ipv6Prefix as HsV6,
        PortRange as HsPort, TcpFlags as HsTcpFlags, TcpFlagsMatch as HsTcpMatch,
    };
    use hier_config_dataplane::rib::{
        ResolvedNextHop, RibNextHop, RibRoute, TrackEvaluator, VrfRib, compute_device_ribs,
        compute_host_ribs,
    };
    use hier_config_dataplane::route_arena::{
        BgpPathAttrArena, CompactNextHop, IfaceOrdinal, NextHopGroupArena, PackedBgpTable,
        PrefixArena, SharedRibCache,
    };
    use hier_config_ir::firewall::{
        ApplicationGroup, FirewallSessionConfig, SecurityZone, WebfilterProfile,
        WebfilterUrlAction, WebfilterUrlEntry, WebfilterUrlMatchType, ZonePolicyRule,
    };
    use hier_config_topology::RuntimeResolutions;

    // 1. VrfRib + VrfFib + SharedFibCache
    let empty_rib = VrfRib::new("empty");
    assert!(empty_rib.is_empty() && empty_rib == VrfRib::new("empty"));
    let blank_fib = VrfFib::new("empty");
    assert_eq!(blank_fib.vrf(), "empty");
    assert!(!blank_fib.has_ecmp() && !blank_fib.has_ipv6_entries());

    let rich_ndc = parse_ios(
        "hostname fib-r1\nvrf definition TENANT_B\n address-family ipv4\n exit-address-family\n\
         interface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n ipv6 address 2001:db8:1::1/64\n no shutdown\n\
         interface GigabitEthernet0/1\n ip address 10.0.1.1 255.255.255.0\n ipv6 address 2001:db8:2::1/64\n no shutdown\n\
         ip route 10.10.0.0 255.255.0.0 10.0.0.2\nip route 198.51.100.0 255.255.255.0 10.10.0.5\n\
         ip route 203.0.113.0 255.255.255.0 192.168.250.1\nip route 172.16.0.0 255.255.0.0 GigabitEthernet0/0 10.0.0.2\n\
         ip route 172.16.0.0 255.255.0.0 GigabitEthernet0/1 10.0.1.2\nip route 192.0.2.0 255.255.255.0 Null0\n\
         ipv6 route 2001:db8:10::/48 2001:db8:1::2\nipv6 route 2001:db8:20::/48 2001:db8:10::5\n\
         ipv6 route 2001:db8:30::/48 2001:db8:1::2\nipv6 route 2001:db8:30::/48 2001:db8:2::2\nipv6 route 2001:db8:dead::/48 Null0\n",
    );
    let dev_ribs = compute_device_ribs(&rich_ndc.neutral);
    let rib = &dev_ribs["default"];
    assert!(!rib.is_empty() && *rib != empty_rib);

    let (conn_v4, conn_v6, direct_v4, ecmp_v4) = (
        pfx("10.0.0.0/24"),
        pfx("2001:db8:1::/64"),
        pfx("10.10.0.0/16"),
        pfx("172.16.0.0/16"),
    );
    assert!(rib.longest_prefix_match(v4_ip(198, 51, 100, 1)).is_some());
    assert!(rib.longest_prefix_match(ip("2001:db8:20::1")).is_some());
    for (prefix, proto, ad, metric, nh, expect_fwd) in [
        (
            "198.51.100.0/24",
            RouteProtocol::Ebgp,
            20,
            10,
            "10.10.0.5",
            true,
        ),
        (
            "203.0.113.0/24",
            RouteProtocol::Static,
            1,
            0,
            "192.168.250.1",
            false,
        ),
        (
            "2001:db8:20::/48",
            RouteProtocol::Ebgp,
            20,
            10,
            "2001:db8:10::5",
            true,
        ),
    ] {
        let r = RibRoute {
            prefix: pfx(prefix),
            protocol: proto,
            admin_distance: ad,
            metric,
            next_hop: RibNextHop::Ip { address: ip(nh) },
            tag: None,
        };
        assert_eq!(
            rib.resolve_route(&r)
                .iter()
                .any(|h| matches!(h, ResolvedNextHop::Forward { .. })),
            expect_fwd
        );
    }

    let local_ips = BTreeSet::from([v4_ip(10, 0, 0, 1), ip("2001:db8:1::1")]);
    let fib = VrfFib::from_rib(rib, &local_ips);
    assert!(fib.has_ecmp() && fib.has_ipv6_entries());
    let rel = fib.relative_fib();
    touch_methods!(fib => resolved_action_sets(), device_binding(),
        for_each_shared_v4_entry(|_, _| {}), for_each_shared_v6_entry(|_, _| {}));
    touch_methods!(rel => structure_hash(), v4_entry_count(), v6_entry_count(),
        collect_v4_entries(), collect_v6_entries(), relative_action_sets(),
        for_each_v4_entry(|_, _| {}), for_each_v6_entry(|_, _| {}));
    let _ = (
        fib.local_v4_overlay_entries().count(),
        fib.local_v6_overlay_entries().count(),
    );
    assert!(
        !fib.ipv4_entries_most_specific_first().is_empty()
            && !fib.ipv6_entries_most_specific_first().is_empty()
    );
    let (mut ecmp_v4_cnt, mut ecmp_v6_cnt) = (0usize, 0usize);
    fib.for_each_ecmp_v4_entry(|_, a| {
        assert!(a.len() > 1);
        ecmp_v4_cnt += 1;
    });
    fib.for_each_ecmp_v6_entry(|_, a| {
        assert!(a.len() > 1);
        ecmp_v6_cnt += 1;
    });
    assert!(ecmp_v4_cnt >= 1 && ecmp_v6_cnt >= 1);
    assert!(matches!(
        fib.lookup(v4_ip(10, 0, 0, 1)),
        Some([FibAction::Accept])
    ));
    assert!(matches!(
        fib.lookup(v4_ip(192, 0, 2, 5)),
        Some([FibAction::DropNullRoute])
    ));
    assert!(fib.lookup(ip("2001:db8:20::1")).is_some());

    let mut fib_cache = SharedFibCache::new();
    let fib_shared_a = VrfFib::from_rib_shared(rib, &local_ips, &mut fib_cache);
    let fib_shared_b = VrfFib::from_rib_shared(rib, &local_ips, &mut fib_cache);
    assert_eqs! { fib_cache.unique_count() => 1, fib_shared_a.vrf() => fib_shared_b.vrf() }
    let _ = fib_cache.intern_arc(Arc::clone(fib_shared_a.relative_fib()));
    assert!(compile_device_fibs(&rich_ndc.neutral, &dev_ribs).contains_key("default"));
    assert!(
        compile_device_fibs_shared(&rich_ndc.neutral, &dev_ribs, &mut fib_cache)
            .contains_key("default")
    );

    let host = host_v4("app-host-1", "eth0", "10.0.0.10/24", "10.0.0.1")
        .with_ipv6(v6_str("2001:db8:1::10/64"))
        .with_gateway_ipv6(ip6("2001:db8:1::1"));
    let host_ribs = compute_host_ribs(&host);
    assert!(!compile_host_fibs(&host, &host_ribs).is_empty());
    assert!(!compile_host_fibs_shared(&host, &host_ribs, &mut fib_cache).is_empty());

    let mut pfa = RouteArena::new();
    let packed_rib = rib.to_packed(&mut pfa);
    let _ = VrfFib::from_packed_rib(&packed_rib, &pfa, &local_ips);
    let _ = VrfFib::from_packed_rib_shared(&packed_rib, &pfa, &local_ips, &mut fib_cache);
    let p_dev = BTreeMap::from([("default".into(), packed_rib)]);
    let _ = compile_device_fibs_from_packed_shared(&rich_ndc.neutral, &p_dev, &pfa, &mut fib_cache);
    let p_host: BTreeMap<String, _> = host_ribs
        .iter()
        .map(|(k, v)| (k.clone(), v.to_packed(&mut pfa)))
        .collect();
    let _ = compile_host_fibs_from_packed_shared(&host, &p_host, &pfa, &mut fib_cache);

    // HybridBitSet Sparse + Dense matrix
    let mut bs_sparse_a = HybridBitSet::empty(512);
    assert!(bs_sparse_a.is_empty() && bs_sparse_a.first_one().is_none());
    bs_sparse_a.set(1);
    bs_sparse_a.set(70);
    assert!(bs_sparse_a.contains(1) && bs_sparse_a.contains(70) && !bs_sparse_a.contains(2));
    assert_eqs! {
        bs_sparse_a.first_one() => Some(1),
        bs_sparse_a.count_ones() => 2,
        bs_sparse_a.iter_ones().collect::<Vec<_>>() => vec![1, 70],
    }
    let mut bs_sparse_b = HybridBitSet::empty(512);
    bs_sparse_b.set(70);
    bs_sparse_b.set(200);
    let bs_dense_a = HybridBitSet::all(512);
    let mut bs_dense_b = HybridBitSet::empty(512);
    for i in (0..512).step_by(2) {
        bs_dense_b.set(i);
    }
    for (lhs, rhs, and_n, or_n, diff_n) in [
        (&bs_sparse_a, &bs_sparse_b, 1, 3, 1),
        (&bs_sparse_a, &bs_dense_a, 2, 512, 0),
        (&bs_dense_a, &bs_sparse_a, 2, 512, 510),
        (&bs_dense_a, &bs_dense_b, 256, 512, 256),
        (&bs_sparse_a, &bs_dense_b, 1, 257, 1),
        (&bs_dense_b, &bs_sparse_a, 1, 257, 255),
    ] {
        assert_eqs! {
            lhs.and(rhs).count_ones() => and_n,
            lhs.or(rhs).count_ones() => or_n,
            lhs.diff(rhs).count_ones() => diff_n,
        }
    }
    let mut bs_u = bs_sparse_a;
    bs_u.union_with(&bs_sparse_b);
    assert_eq!(bs_u.count_ones(), 3);
    bs_u.union_with(&bs_dense_b);
    assert!(bs_u.count_ones() >= 256 && bs_u.heap_bytes() > 0);

    let track_eval = TrackEvaluator::new()
        .with_override(1, false)
        .with_override(2, true);
    assert!(!track_eval.is_track_up(1, &rich_ndc.neutral, &dev_ribs));
    assert!(track_eval.is_track_up(2, &rich_ndc.neutral, &dev_ribs));

    // 2. RouteArena, sub-arena forks, SharedRibCache, PackedVrfRib / PackedBgpTable
    let _ = RouteArena::new().fork();
    let mut pfx_arena = PrefixArena::new();
    assert!(pfx_arena.is_empty());
    let _ = pfx_arena.fork();
    let (p1, p2) = (pfx_arena.intern(conn_v4), pfx_arena.intern(conn_v6));
    assert_eqs! { pfx_arena.len() => 2, pfx_arena.lookup(conn_v4) => Some(p1) }
    assert!(
        pfx_arena.v4_len_mask() != 0
            && pfx_arena.v6_len_mask().iter().any(|&w| w != 0)
            && pfx_arena.approx_bytes() > 0
    );
    let mut pfx_child = pfx_arena.fork();
    let p3 = pfx_child.intern(direct_v4);
    assert_eqs! {
        pfx_child.get(p1) => Some(conn_v4),
        pfx_child.get(p2) => Some(conn_v6),
        pfx_child.get(p3) => Some(direct_v4),
        pfx_child.fork().get(p3) => Some(direct_v4),
    }

    let mut attr_arena = BgpPathAttrArena::new();
    assert!(attr_arena.is_empty());
    let _ = attr_arena.fork();
    let ext1 = attr_arena.intern_ext_community("RT:65001:100");
    assert_eqs! {
        attr_arena.get_ext_community(ext1) => Some("RT:65001:100"),
        attr_arena.ext_community_len() => 1,
    }
    let mut attrs_a = sample_bgp_path_attrs(150, 10, true, &[65001, 65002]);
    attrs_a.communities = Box::from([pack_community("65001:100").expect("comm")]);
    attrs_a.ext_communities = Box::from([ext1]);
    let aid1 = attr_arena.intern(attrs_a.clone());
    assert_eq!(attr_arena.lookup(&attrs_a), Some(aid1));
    let mut attr_child = attr_arena.fork();
    let ext2 = attr_child.intern_ext_community("RT:65002:200");
    assert_eqs! {
        attr_child.get_ext_community(ext1) => Some("RT:65001:100"),
        attr_child.get_ext_community(ext2) => Some("RT:65002:200"),
    }
    let _ = attr_child.fork();

    let mut nhg_arena = NextHopGroupArena::new();
    assert!(nhg_arena.is_empty());
    let _ = nhg_arena.fork();
    let nh1 = nhg_arena.intern(vec![CompactNextHop::Connected {
        iface: IfaceOrdinal(0),
    }]);
    let mut nhg_child = nhg_arena.fork();
    assert_ne!(nh1, nhg_child.intern(vec![CompactNextHop::Discard]));
    let _ = nhg_child.fork();

    let mut full_arena = RouteArena::new();
    let (fp1, fp2) = (
        full_arena.prefixes.intern(conn_v4),
        full_arena.prefixes.intern(direct_v4),
    );
    let _ = full_arena.path_attrs.intern(attrs_a);
    let _ = full_arena
        .next_hop_groups
        .intern(vec![CompactNextHop::Discard]);
    let mut forked_arena = full_arena.fork();
    assert!(forked_arena.arena_bytes() > 0);
    assert_eqs! {
        forked_arena.prefixes.get(fp1) => Some(conn_v4),
        forked_arena.prefixes.get(fp2) => Some(direct_v4),
    }

    let mut rib_cache = SharedRibCache::new();
    assert_eqs! { rib_cache.unique_rib_count() => 0, rib_cache.unique_bgp_count() => 0 }
    let mut packed_a = rib.to_packed(&mut forked_arena);
    let packed_empty = empty_rib.to_packed(&mut forked_arena);
    rib_cache.intern_rib(&mut packed_a);
    assert_eq!(rib_cache.unique_rib_count(), 1);
    assert!(packed_a.packed_bytes() > 0 && packed_a != packed_empty);

    let bgp_route_a = BgpRoute {
        prefix: direct_v4,
        next_hop: v4_ip(10, 0, 0, 2),
        is_ebgp: true,
        weight: 0,
        local_preference: 100,
        as_path: vec![65001],
        confed_as_path: vec![],
        origin: BgpOrigin::Igp,
        med: 0,
        communities: BTreeSet::new(),
        tag: None,
        origin_router_id: ip4("10.255.0.2"),
        peer_ip: v4_ip(10, 0, 0, 2),
        locally_originated: false,
        aggregator: None,
        color: None,
        color2: None,
    };
    let bgp_route_b = BgpRoute {
        prefix: ecmp_v4,
        ..bgp_route_a.clone()
    };
    let mut bgp_tbl_a = PackedBgpTable::from_bgp_loc_rib(
        &BTreeMap::from([(direct_v4, bgp_route_a.clone())]),
        &mut forked_arena,
    );
    let bgp_tbl_b = PackedBgpTable::from_bgp_loc_rib(
        &BTreeMap::from([(direct_v4, bgp_route_a), (ecmp_v4, bgp_route_b)]),
        &mut forked_arena,
    );
    rib_cache.intern_bgp(&mut bgp_tbl_a);
    assert_eq!(rib_cache.unique_bgp_count(), 1);
    assert!(bgp_tbl_a.packed_bytes() > 0 && bgp_tbl_a != bgp_tbl_b);

    // 3. BddArena deep operations
    let mut bdd = BddArena::default();
    let default_limit = bdd.max_nodes();
    bdd.set_max_nodes(default_limit);
    assert_eq!(bdd.max_nodes(), default_limit);
    let (v0, v1, v2) = (
        bdd.var(0).expect("v0"),
        bdd.var(1).expect("v1"),
        bdd.var(2).expect("v2"),
    );
    let not_v0 = bdd.not(v0).expect("not v0");
    let x01 = bdd.xor(v0, v1).expect("xor");
    assert_eqs! {
        bdd.xor(v0, v0).expect("xor self") => BddArena::FALSE,
        bdd.xor(v0, BddArena::FALSE).expect("xor false") => v0,
        bdd.xor(v0, BddArena::TRUE).expect("xor true") => not_v0,
    }
    let imp_taut = bdd.implies(v0, v0).expect("taut");
    let imp = bdd.implies(v0, v1).expect("imp");
    assert!(bdd.is_tautology(imp_taut) && !bdd.is_tautology(imp));
    let ite_full = bdd.ite(v0, v1, v2).expect("ite full");
    for (c, t, e, exp) in [
        (BddArena::TRUE, v1, v2, v1),
        (BddArena::FALSE, v1, v2, v2),
        (v0, v1, v1, v1),
        (v0, BddArena::TRUE, BddArena::FALSE, v0),
        (v0, BddArena::FALSE, BddArena::TRUE, not_v0),
    ] {
        assert_eq!(bdd.ite(c, t, e).expect("ite"), exp);
    }
    let or12 = bdd.or(v1, v2).expect("or");
    let and12 = bdd.and(v1, v2).expect("and");
    assert_eqs! {
        bdd.restrict(ite_full, 0, true).expect("rt") => v1,
        bdd.restrict(ite_full, 0, false).expect("rf") => v2,
        bdd.exists_var(ite_full, 0).expect("ex") => or12,
        bdd.forall(ite_full, &[0]).expect("fa") => and12,
    }
    assert!(bdd.eval(x01, |v| v == 0) && !bdd.eval(x01, |v| v == 0 || v == 1));

    // 4. HeaderSpace
    assert_eqs! {
        HeaderSpace::src_port_var(0) => HeaderSpace::src_port_vars()[0],
        HeaderSpace::dst_port_var(0) => HeaderSpace::dst_port_vars()[0],
    }
    let pr_nonaligned = HsPort::new(1025, 4097).expect("nonaligned port range");
    assert!(pr_nonaligned.contains(2048) && !pr_nonaligned.contains(80));
    let _ = HeaderSpace::encode_src_port_range(&mut bdd, pr_nonaligned).expect("src pr");
    let dst_pr_bdd =
        HeaderSpace::encode_dst_port_range(&mut bdd, HsPort::new(80, 443).expect("dst"))
            .expect("dst pr");
    let v4_flow = tcp_syn_flow(ip4("10.1.2.3"), ip4("198.51.100.4"), 2048, 443);
    let v6_flow = Flow {
        ip_protocol: 58,
        icmp_type: 128,
        ..flow(ip("2001:db8:1::10"), ip("2001:db8:2::20"))
    };
    let v4_flow_bdd = HeaderSpace::encode_flow(&mut bdd, v4_flow).expect("encode v4 flow");
    let v6_flow_bdd = HeaderSpace::encode_flow(&mut bdd, v6_flow).expect("encode v6 flow");
    assert!(
        HeaderSpace::eval_flow(&bdd, v4_flow_bdd, v4_flow)
            && !HeaderSpace::eval_flow(&bdd, v4_flow_bdd, v6_flow)
            && HeaderSpace::eval_flow(&bdd, v6_flow_bdd, v6_flow)
            && HeaderSpace::eval_flow(&bdd, dst_pr_bdd, v4_flow)
    );
    let exact_syn = HsTcpMatch::exact(HsTcpFlags::from_bits(0x02));
    assert!(
        exact_syn.matches(HsTcpFlags::from_bits(0x02))
            && !exact_syn.matches(HsTcpFlags::from_bits(0x12))
    );
    let pfx_v4_hs = hs_v4(10, 1, 0, 0, 16);
    assert!(
        pfx_v4_hs.contains(ip4("10.1.2.3"))
            && HsIpPrefix::V4(pfx_v4_hs).contains(v4_flow.src_ip)
            && !HsIpPrefix::V4(pfx_v4_hs).contains(v6_flow.src_ip)
    );
    assert_non_empty_display([
        HsV4::new(Ipv4Addr::UNSPECIFIED, 33).unwrap_err(),
        HsV6::new(Ipv6Addr::UNSPECIFIED, 129).unwrap_err(),
        HsPort::new(500, 100).unwrap_err(),
    ]);

    // 5. Firewall: ZonePolicyIndex, evaluate_transition, L7 webfilter, sessions, BDD cache
    let mut fw_cfg = NeutralConfig::new();
    fw_cfg.security_mut().firewall_sessions = FirewallSessionConfig {
        enabled: true,
        match_return_flows: true,
        ..Default::default()
    };
    for (z, ifn, intra) in [
        ("trust", "eth1", AclAction::Permit),
        ("untrust", "eth2", AclAction::Deny),
    ] {
        fw_cfg.security_mut().security_zones.insert(
            z.into(),
            SecurityZone {
                name: z.into(),
                interfaces: BTreeSet::from([ifn.into()]),
                intra_zone_action: intra,
            },
        );
    }
    for (g, members) in [
        ("web-apps", &["https", "nested-apps"][..]),
        ("nested-apps", &["http", "web-apps"][..]),
    ] {
        fw_cfg.security_mut().application_groups.insert(
            g.into(),
            ApplicationGroup {
                name: g.into(),
                members: svec(members),
            },
        );
    }
    fw_cfg.security_mut().webfilter_profiles.insert(
        "corp-wf".into(),
        WebfilterProfile {
            name: "corp-wf".into(),
            url_filter_id: Some(1),
            entries: vec![WebfilterUrlEntry {
                url: "blocked.example.com".into(),
                match_type: WebfilterUrlMatchType::Simple,
                action: WebfilterUrlAction::Block,
                enabled: true,
            }],
        },
    );
    let mut allow_rule = ZonePolicyRule::new("allow-web", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust")
        .with_ip_protocol(IpProtocol::Tcp)
        .with_dst_port(PortRange::single(443))
        .with_stateful(true);
    allow_rule.src_prefixes = vec![pfx("10.1.0.0/16")];
    allow_rule.dst_prefixes = vec![pfx("198.51.100.0/24")];
    allow_rule.applications = SharedStrSet::from_iter(["web-apps".to_string()]);
    allow_rule.webfilter_profile = Some("corp-wf".into());
    let wild_deny_rule = ZonePolicyRule::new("wild-deny", AclAction::Deny).with_stateful(false);
    let negated_rule = ZonePolicyRule {
        name: "negated-test".into(),
        negate_src_addresses: true,
        negate_dst_addresses: true,
        negate_services: true,
        ..allow_rule.clone()
    };
    fw_cfg.security_mut().zone_policies =
        vec![Arc::new(allow_rule.clone()), Arc::new(wild_deny_rule)];

    assert!(!zone_rule_matches_flow(&allow_rule, v4_flow));
    let mut literal_app_rule = allow_rule.clone();
    literal_app_rule.applications = SharedStrSet::from_iter(["https".to_string()]);
    assert!(zone_rule_matches_flow(&literal_app_rule, v4_flow));
    let app_groups = &fw_cfg.security.as_deref().unwrap().application_groups;
    assert!(zone_rule_matches_flow_with_groups(
        &allow_rule,
        v4_flow,
        app_groups
    ));
    assert!(!zone_rule_matches_flow_with_groups(
        &negated_rule,
        v4_flow,
        app_groups
    ));

    let zpi = ZonePolicyIndex::from_config(&fw_cfg);
    let mut sessions = FirewallSessionTable::new();
    assert!(sessions.is_empty());
    let eval_tr =
        |in_if, out_if, fl, sess: Option<&mut FirewallSessionTable>, sni: Option<&str>| {
            let ctx = sni.map(|s| L7FlowContext {
                tls_sni: Some(s.into()),
                http_host: None,
                http_url: None,
            });
            zpi.evaluate_transition(
                "fw1",
                &fw_cfg,
                Some(in_if),
                out_if,
                fl,
                sess,
                None,
                ctx.as_ref(),
            )
            .expect("eval_transition")
        };
    let fwd_dec = eval_tr(
        "eth1",
        "eth2",
        v4_flow,
        Some(&mut sessions),
        Some("allowed.example.com"),
    );
    assert_eq!(fwd_dec.action, AclAction::Permit);
    assert_eq!(sessions.entries().len(), 1);
    assert_eq!(
        eval_tr("eth1", "eth2", v4_flow, None, Some("blocked.example.com")).action,
        AclAction::Deny
    );
    let ret_flow = hier_config_dataplane::firewall::build_return_flow(v4_flow);
    let ret_dec = eval_tr("eth2", "eth1", ret_flow, Some(&mut sessions), None);
    assert!(ret_dec.matched_session && ret_dec.action == AclAction::Permit);
    assert_eq!(
        evaluate_zone_transition("fw1", &fw_cfg, Some("eth1"), "eth2", v4_flow, None)
            .expect("direct")
            .action,
        AclAction::Permit
    );

    let mut zp_cache = ZonePolicyBddCache::new();
    let res = RuntimeResolutions::new();
    let _ = compile_zone_policy_to_bdds(&mut bdd, &fw_cfg, "trust", "untrust").expect("compile zp");
    let _ = compile_zone_policy_to_bdds_with_resolutions(
        &mut bdd,
        &fw_cfg,
        "trust",
        "untrust",
        Some(&res),
    )
    .expect("compile zp res");
    let _ =
        zone_policy_line_reachability(&mut bdd, &fw_cfg, "trust", "untrust").expect("zp shadow");
    let _ = zpi
        .compile_zone_policy_cached(
            &mut bdd,
            &fw_cfg,
            "trust",
            "untrust",
            Some(&res),
            &mut zp_cache,
        )
        .expect("cached zp");
    assert_eq!(zp_cache.compiled_signature_count(), 1);
    let mut roots = Vec::new();
    zp_cache.collect_roots(&mut roots);
    assert_eq!(roots.len(), 2);
}

fn run_topology_l2_snapshot_invariants_check() {
    use hier_config_ir::ResidualConfig;
    use hier_config_topology::advanced::{
        IpOwners, failed_ipsec_tunnel_interfaces, is_ipsec_tunnel_operationally_up,
        is_underlay_ip_reachable_fast, synthesize_tunnel_edges_with_reachability,
    };
    use hier_config_topology::layer2::{
        Layer2Topology, effective_switchport_settings, is_l3_boundary_interface,
        is_svi_operationally_up, parse_svi_vlan,
    };
    use hier_config_topology::{DeviceSource, SnapshotFileParseStatus};

    let mk_sw_cfg = |name: &str, octet: u8, peer: u8, extra: &str| {
        format!(
            "hostname {name}\nvlan 10\n name USERS\nvlan 20\n name SERVERS\n\
interface Port-Channel1\n switchport mode trunk\n switchport trunk allowed vlan 10,20\n no shutdown\n\
interface GigabitEthernet0/1\n channel-group 1 mode active\n no shutdown\n\
interface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 10\n no shutdown\n\
interface GigabitEthernet0/3\n no switchport\n ip address 10.100.0.{octet} 255.255.255.252\n no shutdown\n\
interface Vlan10\n ip address 10.10.0.{octet} 255.255.255.0\n no shutdown\n\
interface Loopback0\n ip address 192.0.2.{octet} 255.255.255.255\n no shutdown\n\
crypto isakmp policy 10\n encr aes 256\n hash sha256\n authentication pre-share\n group 14\n\
crypto isakmp key secret123 address 10.100.0.{peer}\ncrypto ipsec transform-set TS1 esp-aes 256 esp-sha256-hmac\n\
crypto ipsec profile PROF1\n set transform-set TS1\n\
interface Tunnel0\n ip address 172.16.0.{octet} 255.255.255.252\n tunnel source 10.100.0.{octet}\n tunnel destination 10.100.0.{peer}\n tunnel mode ipsec ipv4\n tunnel protection ipsec profile PROF1\n no shutdown\n\
ip access-list extended SHARED_V4\n permit ip 10.0.0.0 0.255.255.255 any\nipv6 access-list SHARED_V6\n permit ipv6 2001:db8::/32 any\n\
ip prefix-list SHARED_PL seq 10 permit 10.10.0.0/24\nroute-map SHARED_RM permit 10\n match ip address prefix-list SHARED_PL\n set local-preference 200\n\
ip route 192.0.2.{peer} 255.255.255.255 10.100.0.{peer}\n{extra}"
        )
    };
    let sw1_cfg = mk_sw_cfg(
        "sw1",
        1,
        2,
        "vlan 30\n name ORPHAN\ninterface GigabitEthernet0/3.100\n encapsulation dot1Q 100\n ip address 10.100.1.1 255.255.255.252\n no shutdown\n\
interface Vlan30\n ip address 10.30.0.1 255.255.255.0\n no shutdown\n\
interface Tunnel1\n ip address 172.16.1.1 255.255.255.252\n tunnel source 10.100.0.1\n tunnel destination 198.51.100.99\n tunnel mode ipsec ipv4\n tunnel protection ipsec profile PROF1\n no shutdown\n\
object-group network CORP_NET\n 10.10.0.0 255.255.255.0\nobject-group service CORP_SVC\n tcp eq 443\n",
    );
    let sw2_cfg = mk_sw_cfg("sw2", 2, 1, "");
    let sw1_tree = Tree::from_str(Platform::CiscoIos, &sw1_cfg).expect("sw1 tree");
    let sw1_ndc = lower_tree(&sw1_tree).expect("sw1 ndc");
    let sw2_ndc = parse_ios(&sw2_cfg);

    let mut l1 = Layer1Topology::new();
    for ifn in ["GigabitEthernet0/1", "GigabitEthernet0/3"] {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("sw1", ifn),
            NodeInterface::new("sw2", ifn),
        ));
    }
    let mut snap = NetworkSnapshot::new()
        .with_device("sw1", sw1_ndc.clone())
        .with_device("sw2", sw2_ndc)
        .with_layer1(l1);
    snap.set_device_source("sw1", DeviceSource::new(Platform::CiscoIos, "sw1.cfg"));
    assert!(snap.device_source("sw1").is_some() && snap.device_sources().len() == 1);
    snap.record_file_parse_status(SnapshotFileParseStatus::passed(
        "sw1.cfg",
        "CISCO_IOS",
        svec(&["sw1"]),
    ));
    snap.record_file_parse_status(SnapshotFileParseStatus::failed(
        "bad.cfg",
        "CISCO_IOS",
        "parse error",
    ));
    assert_eq!(snap.file_parse_statuses().len(), 2);
    assert_eq!(snap, snap.clone());
    assert_ne!(snap, NetworkSnapshot::new());

    assert!(snap.intern_device_acls().total_bindings >= 4);
    assert!(
        snap.interned_ipv4_acl("sw1", "SHARED_V4").is_some()
            && snap.interned_ipv6_acl("sw1", "SHARED_V6").is_some()
    );
    assert!(snap.interned_ipv4_acl("sw1", "MISSING").is_none());
    assert_eq!(
        snap.intern_device_policies().total_service_group_bindings,
        snap.policy_memory_stats().total_service_group_bindings
    );

    assert!(
        !snap.interface_dependencies("sw1").is_empty()
            && snap.interface_dependencies("missing").is_empty()
    );
    let (gi01, gi03, vlan10, vlan30) = (
        NodeInterface::new("sw1", "GigabitEthernet0/1"),
        NodeInterface::new("sw1", "GigabitEthernet0/3"),
        NodeInterface::new("sw1", "Vlan10"),
        NodeInterface::new("sw1", "Vlan30"),
    );
    assert!(
        snap.effective_switchport_settings(&gi01).is_some()
            && effective_switchport_settings(&snap, &gi01).is_some()
    );
    assert!(is_l3_boundary_interface(
        snap.interface(&gi03).expect("gi03")
    ));
    assert_eqs! { parse_svi_vlan("Vlan10") => Some(10), parse_svi_vlan("GigabitEthernet0/1") => None }

    let l2 = snap.synthesize_layer2();
    assert_eq!(l2, Layer2Topology::synthesize(&snap, snap.raw_layer1()));
    assert_ne!(l2, Layer2Topology::new());
    assert!(l2.logical_interface(&gi01).is_some() && !l2.broadcast_domains().is_empty());
    assert_eq!(l2.edges_iter().len(), l2.edges().len());
    let _ = (l2.stp(), l2.stp_arc());
    assert_ne!(l2.broadcast_domain_boundaries(&snap).len(), 0);
    assert!(
        snap.is_svi_operationally_up(Some(&l2), &vlan10)
            && is_svi_operationally_up(&snap, Some(&l2), &vlan10)
    );
    assert!(!is_svi_operationally_up(&snap, Some(&l2), &vlan30));

    let l3 = snap.synthesize_layer3();
    assert!(!l3.is_empty());
    let _ = snap.modeling_coverage();

    let owners = IpOwners::synthesize(&snap, &l2);
    assert!(owners.owners_of("default", v4_ip(10, 100, 0, 1)).is_some());
    let reach = |ip_a| is_underlay_ip_reachable_fast(&l3, &owners, "sw1", "default", ip_a);
    assert!(reach(v4_ip(10, 100, 0, 2)) && !reach(v4_ip(198, 51, 100, 99)));
    let tun_up = synthesize_tunnel_edges_with_reachability(&snap, &l3, &owners);
    assert_ne!(tun_up.len(), 0);
    assert_eq!(
        synthesize_tunnel_edges_with_reachability(
            &snap,
            &hier_config_topology::Layer3Topology::new(),
            &owners
        ),
        []
    );
    assert!(
        failed_ipsec_tunnel_interfaces(&snap, &tun_up)
            .iter()
            .any(|e| e.node == "sw1" && e.interface == "Tunnel1")
    );
    assert!(is_ipsec_tunnel_operationally_up(
        &snap,
        &tun_up,
        &NodeInterface::new("sw1", "Tunnel0")
    ));
    assert!(!is_ipsec_tunnel_operationally_up(
        &snap,
        &tun_up,
        &NodeInterface::new("sw1", "Tunnel1")
    ));

    // 2. ActiveOnly hydration + DeviceSource fallback
    let active_ndc = lower_tree_with_opts(
        &sw1_tree,
        LoweringOptions {
            mode: LoweringMode::ActiveOnly,
            retain_provenance: false,
        },
    )
    .expect("active-only");
    let mut hyd_snap = NetworkSnapshot::new().with_device("sw1", active_ndc.clone());
    assert!(
        hyd_snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "sw1",
                |_| Ok(sw1_ndc.clone()),
                |_| unreachable!("residual path")
            )
            .expect("hyd")
            > 0
    );
    assert_eq!(
        hyd_snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "sw1",
                |_| unreachable!(),
                |_| unreachable!()
            )
            .expect("noop"),
        0
    );

    let mut active_no_res = active_ndc;
    active_no_res.residual = ResidualConfig::default();
    let mut src_snap = NetworkSnapshot::new().with_device("sw1", active_no_res);
    src_snap.set_device_source("sw1", DeviceSource::new(Platform::CiscoIos, "sw1.cfg"));
    assert!(
        src_snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "sw1",
                |_| unreachable!("source path"),
                |_| Ok(sw1_ndc)
            )
            .expect("src hyd")
            > 0
    );
    assert!(
        src_snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "nonexistent",
                |_| unreachable!(),
                |_| unreachable!()
            )
            .is_err()
    );
}

fn run_core_ir_deep_invariants_check(snapshot: &NetworkSnapshot, dataplane: &Dataplane) {
    use hier_config_codecs::{firewall_manager as fm, linux_codecs as lc};
    use hier_config_ir::firewall::{
        FilterInterfaceMatch, WebfilterProfile, WebfilterUrlAction, WebfilterUrlEntry,
        WebfilterUrlMatchType, ZonePolicyRule,
    };
    use hier_config_ir::nfv_sdwan::{SdWanPathPolicy, SdWanSlaClass, SdWanTopologyMode};
    use hier_config_ir::residual::{ConsumedNodes, ResidualConfig};
    use hier_config_ir::stp::{DeviceRole, StpConfig, StpInterfaceConfig, StpMode};
    use hier_config_questions::disposition_name;
    use std::fmt::Write as _;

    // 1. hier_config_core::Tree deep methods
    let cfg_a = "hostname core-r1\nip access-list extended ACL_REF\n permit ip any any\ninterface GigabitEthernet0/0\n description primary\n ip access-group ACL_REF in\n ip address 10.0.0.1 255.255.255.0\n";
    let mut tree_a = Tree::from_str(Platform::CiscoIos, cfg_a).expect("tree_a");
    let tree_a2 = Tree::from_str(Platform::CiscoIos, cfg_a).expect("tree_a2");
    let tree_b =
        Tree::from_str(Platform::CiscoIos, &cfg_a.replace("primary", "secondary")).expect("tree_b");
    let (root_a, root_a2, root_b) = (tree_a.root, tree_a2.root, tree_b.root);
    assert!(
        tree_a.node_eq(root_a, &tree_a2, root_a2)
            && tree_a.node_equals(root_a, &tree_a2, root_a2)
            && tree_a.children_eq(root_a, &tree_a2, root_a2)
    );
    assert!(
        !tree_a.node_eq(root_a, &tree_b, root_b)
            && !tree_a.node_equals(root_a, &tree_b, root_b)
            && !tree_a.children_eq(root_a, &tree_b, root_b)
    );

    let first_child = tree_a.all_children(root_a)[0];
    if let Some(node_mut) = tree_a.get_mut(first_child) {
        node_mut.comments_mut().insert("checked".into());
    }
    let _ = (
        tree_a.cisco_style_text(first_child, TextStyle::WithComments, None),
        tree_a.cisco_style_text(first_child, TextStyle::WithoutComments, None),
        tree_a.cisco_style_text(first_child, TextStyle::Merged, None),
        tree_a.cisco_style_text(first_child, TextStyle::WithComments, Some("sec")),
        tree_a.try_compute_negation(first_child),
    );
    let mut desc_iter = tree_a.descendants_sorted(root_a);
    let _ = desc_iter.size_hint();
    assert!(desc_iter.next().is_some());

    let ref_locs = vec![ReferenceLocation {
        match_rules: vec![MatchRule::startswith("interface ")],
        reference_re: r"ip access-group {name}\b".into(),
    }];
    assert!(
        tree_a
            .try_is_object_referenced("ACL_REF", &ref_locs)
            .expect("ref")
    );
    assert!(
        !tree_a
            .try_is_object_referenced("ACL_UNUSED", &ref_locs)
            .expect("unref")
    );

    let cb_called = std::cell::Cell::new(false);
    let mut cb_tree = Tree::from_str_with_callbacks(
        Platform::CiscoIos,
        cfg_a,
        [|t: &mut Tree| cb_called.set(!t.is_empty())],
    )
    .expect("from_str_with_callbacks");
    assert!(cb_called.get());
    let mut apply_called = false;
    cb_tree.apply_callback(|t| apply_called = !t.is_empty());
    assert!(apply_called);

    // 2. hier_config_core::formats::xml
    let junos_drv = Driver::for_platform(Platform::JuniperJunos);
    let valid_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!-- comment --><configuration xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><system><host-name>r1 &amp; r2 &lt;ok&gt; &quot;q&quot; &apos;a&apos; &#65; &#x42;</host-name></system><interfaces><interface nc:operation=\"merge\"><name>ge-0/0/0</name></interface></interfaces></configuration>";
    let xml_tree = from_xml(junos_drv.clone(), valid_xml, None).expect("valid xml");
    let _ = (to_xml(&xml_tree), to_netconf_xml(&xml_tree, None, None));
    for bad_xml in [
        "",
        "<unclosed",
        "<a></b>",
        "<a attr=unquoted/>",
        "<a attr=\"unterminated/>",
        "<!-- unclosed comment",
        "<?unclosed pi",
        "<![CDATA[unclosed cdata",
        "<a><b/>",
        "stray text <a/>",
        "<1bad/>",
        "<a b=\"1\" b=\"2\"/>",
    ] {
        let _ = from_xml(junos_drv.clone(), bad_xml, None);
    }

    // 3. regex_cache & driver
    let py_re = regex_cache::regex(r"(?P<iface>GigabitEthernet\S+)\s+(?P<desc>.+)")
        .expect("python named group");
    assert!(py_re.is_match("GigabitEthernet0/0 uplink"));
    for (pat, expect_ok) in [
        (r"\g<iface>-\g<desc>", true),
        (r"\1-\2-\\-$1", true),
        (r"\g<1>", true),
        (r"\g<missing>", false),
        (r"\9", false),
        (r"trailing\", false),
    ] {
        assert_eq!(
            regex_cache::python_replacement(&py_re, pat).is_ok(),
            expect_ok
        );
    }
    let ios_d = drv(Platform::CiscoIos);
    let _ = (
        ios_d.swap_negation("no shutdown"),
        ios_d.swap_negation("shutdown"),
    );

    // 4. AnswerTable & AnswerValue accessors
    let mut routes_tbl = RoutesQuestion::new().execute(dataplane);
    assert!(!routes_tbl.is_empty());
    let first_row = routes_tbl.row_at(0).expect("row_at 0");
    assert!(
        !first_row.is_empty()
            && first_row.len() >= 4
            && first_row.values().count() == first_row.len()
    );
    assert!(routes_tbl.row_at(routes_tbl.len() + 10).is_none());
    let mut rows_tbl = AnswerTable::new(routes_tbl.question(), routes_tbl.columns().to_vec())
        .with_rows(
            routes_tbl
                .iter()
                .map(std::borrow::Cow::into_owned)
                .collect(),
        );
    assert_eq!(routes_tbl, rows_tbl);
    assert_eq!(rows_tbl, routes_tbl);
    routes_tbl.sort_rows();
    let _ = (
        routes_tbl.to_json().expect("to_json"),
        routes_tbl.to_json_value().expect("to_json_value"),
        routes_tbl.rows(),
    );
    if routes_tbl.len() > 1 {
        let mut trunc_tbl = RoutesQuestion::new().execute(dataplane);
        trunc_tbl.truncate_rows(1);
        assert_eq!(trunc_tbl.len(), 1);
        assert_ne!(trunc_tbl, rows_tbl);
        trunc_tbl.push_row(first_row);
        assert_eq!(trunc_tbl.len(), 2);
    }
    rows_tbl.sort_rows();
    rows_tbl.truncate_rows(1);
    assert_eq!(rows_tbl.len(), 1);

    assert!(AnswerValue::Null.is_null());
    assert_eqs! {
        AnswerValue::Bool(true).as_bool() => Some(true),
        AnswerValue::UInt(42).as_u64() => Some(42),
        AnswerValue::Int(-7).as_i64() => Some(-7),
        AnswerValue::String("ok".into()).as_str() => Some("ok"),
        AnswerValue::List(vec![AnswerValue::UInt(1)]).as_list().map(<[_]>::len) => Some(1),
        AnswerValue::Map(BTreeMap::from([("k".into(), AnswerValue::Bool(false))])).as_map().map(BTreeMap::len) => Some(1),
    }

    // 5. questions & analysis_questions deep surface
    for d in [
        FlowDisposition::Accepted,
        FlowDisposition::DeniedIn,
        FlowDisposition::DeniedOut,
        FlowDisposition::NoRoute,
        FlowDisposition::NullRouted,
        FlowDisposition::Loop,
        FlowDisposition::NeighborUnreachable,
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::ExitsNetwork,
        FlowDisposition::InsufficientInfo,
    ] {
        assert_ne!(disposition_name(d), "");
    }
    let hc_p = |ports, protos| HeaderConstraint {
        dst_ports: ports,
        ip_protocols: protos,
        ..HeaderConstraint::default()
    };
    for (hc, expect_ok) in [
        (HeaderConstraint::default(), true),
        (hc_p(vec![HsPortRange::single(443)], vec![]), false),
        (hc_p(vec![HsPortRange::single(443)], vec![1]), false),
        (hc_p(vec![HsPortRange::single(443)], vec![6]), true),
    ] {
        assert_eq!(
            TestFiltersQuestion::validate_header_constraint(&hc).is_ok(),
            expect_ok
        );
    }
    let first_dev = snapshot
        .devices()
        .keys()
        .next()
        .map_or("r1", String::as_str);
    let _ = DestinationReachabilityQuestion::new(HeaderConstraint::default())
        .with_allowed_flows(vec![HeaderConstraint::default()])
        .with_start_locations(vec![loc(first_dev)])
        .with_success_dispositions(vec![FlowDisposition::Accepted])
        .with_max_hops(16)
        .with_max_bdd_nodes(50_000);

    for expr in [
        "Protocol == connected",
        "Protocol != bgp",
        "Network ~= 10\\.",
        "Network !~= 192\\.168",
        "Admin_Distance < 200",
        "Admin_Distance <= 110",
        "Admin_Distance >= 0",
        "Admin_Distance > 0",
    ] {
        if let Ok(pred) = TablePredicate::parse(expr) {
            let _ = FilterTableQuestion::new()
                .with_predicate(pred)
                .execute(&routes_tbl);
        }
    }
    assert!(TablePredicate::parse("invalid_no_op").is_err());
    let _ = (
        PrefixTracerQuestion::new(pfx("198.51.100.0/24")).execute(dataplane),
        DetectLoopsQuestion::new().execute(dataplane),
        MultipathConsistencyQuestion::new().execute(dataplane),
        VrrpPropertiesQuestion::new().execute(snapshot),
        ViModelQuestion::new().execute(snapshot),
        Layer3EdgesQuestion::new().execute(snapshot),
        OspfEdgesQuestion::new().execute(dataplane),
        BgpEdgesQuestion::new().execute(dataplane),
    );

    // 6. Multi-chunk LazySegmented AnswerTable (> 2,048 rows)
    let mut big_snap = NetworkSnapshot::new();
    for d in 0..4u8 {
        let mut cfg = format!(
            "hostname lazy-r{d}\ninterface GigabitEthernet0/0\n ip address 10.{d}.0.1 255.255.255.0\n no shutdown\n"
        );
        for i in 0..600u16 {
            let _ = writeln!(
                cfg,
                "ip route 172.{}.{}.{} 255.255.255.255 10.{d}.0.2",
                16 + d,
                i / 256,
                i % 256
            );
        }
        big_snap = big_snap.with_device(format!("lazy-r{d}"), parse_ios(&cfg));
    }
    let big_dp = Dataplane::from_snapshot(&big_snap);
    let lazy_tbl = RoutesQuestion::new().execute(&big_dp);
    assert!(lazy_tbl.len() > 2_048);
    assert!(lazy_tbl.row_at(1_500).is_some());
    assert_eq!(lazy_tbl.iter().count(), lazy_tbl.len());
    assert_eq!(lazy_tbl, RoutesQuestion::new().execute(&big_dp));
    let _ = exercise_answer_table_lifecycle(lazy_tbl, 500, None);

    // 7. hier_config_ir deep builders, Display, ResidualConfig, STP, SD-WAN
    assert!(FilterInterfaceMatch::default().is_empty());
    let fim = FilterInterfaceMatch::default().with_interface_group_except(1);
    assert!(!fim.is_empty());
    assert!(!fim.matches("eth0", Some(&BTreeSet::from([1u8]))));
    assert!(fim.matches("eth1", Some(&BTreeSet::from([2u8]))));
    let _ = (
        ZonePolicyRule::new("r", AclAction::Permit)
            .with_enabled(true)
            .with_negate_services(true)
            .with_negate_dst_addresses(true),
        WebfilterProfile::new("wf").with_entry(WebfilterUrlEntry {
            url: "example.com".into(),
            match_type: WebfilterUrlMatchType::Simple,
            action: WebfilterUrlAction::Block,
            enabled: true,
        }),
        SdWanOverlayConfig::new(1, v4_ip(10, 0, 0, 1))
            .with_topology_mode(SdWanTopologyMode::FullMesh)
            .with_sla_class(SdWanSlaClass {
                name: "voice".into(),
                max_latency_ms: 50,
                max_jitter_ms: 10,
                max_loss_pct_x100: 100,
            })
            .with_path_policy(
                SdWanPathPolicy::new("voice-pol", "voice")
                    .with_match_dscp(46)
                    .with_match_dst_prefix(pfx("10.10.0.0/16")),
            ),
        TransparentBridgeChain::new("fw", "eth0", "eth1")
            .with_fail_open(true)
            .with_rewrite_dscp(46),
        StpConfig::default()
            .with_bridge_priority(4096)
            .with_vlan_priority(10, 8192),
    );
    assert_eq!(
        PortRange::any(),
        PortRange::new(0, 65535).expect("any port range")
    );
    assert_non_empty_display([
        "not-a-prefix".parse::<IpPrefix>().unwrap_err().to_string(),
        "10.0.0.1/33".parse::<Ipv4Prefix>().unwrap_err().to_string(),
        "2001:db8::1/129"
            .parse::<Ipv6Prefix>()
            .unwrap_err()
            .to_string(),
    ]);
    let res_empty = ResidualConfig::empty_for_platform(Platform::CiscoIos);
    assert!(
        res_empty.is_empty()
            && res_empty.leaf_lineages().is_empty()
            && res_empty.redacted_sample_lineages(5).is_empty()
    );
    assert_eq!(ConsumedNodes::new().consumed_count(), 0);
    for role in [
        DeviceRole::Router,
        DeviceRole::L2Switch,
        DeviceRole::L2L3Switch,
        DeviceRole::Firewall,
        DeviceRole::LoadBalancer,
        DeviceRole::SdWanEdge,
        DeviceRole::LinuxHost,
        DeviceRole::NfvElement,
    ] {
        assert_ne!(role.as_str(), "");
        assert_ne!(role.to_string(), "");
    }
    assert_non_empty_display([
        StpMode::Pvst,
        StpMode::RapidPvst,
        StpMode::Mstp,
        StpMode::Disabled,
    ]);
    assert!(StpInterfaceConfig::default().is_empty());

    // 8. Panorama HA / multi-vsys & Linux dual-stack ip6tables-save codecs
    let pan_active = parse_panorama_export_json(&serde_json::json!({
        "ha_role": "active",
        "device_groups": { "Shared": {
            "addresses": [{ "name": "corp-v4", "ip_netmask": "10.0.0.0/8" }],
            "pre_rules": [{ "name": "allow-https", "from_zones": ["trust"], "to_zones": ["untrust"], "source_addresses": ["corp-v4"], "destination_addresses": ["any"], "services": ["tcp/443"], "action": "allow" }]
        }},
        "devices": { "pa-ha-1": { "device_group": "Shared", "zones": ["trust", "untrust"], "vsys": { "vsys1": { "device_group": "Shared", "zones": ["trust", "untrust"] } } } }
    }).to_string()).expect("parse active panorama");
    let pan_passive = parse_panorama_export_json(&serde_json::json!({
        "ha_role": "passive",
        "device_groups": { "Shared": { "addresses": [{ "name": "backup-v4", "ip_netmask": "10.20.0.0/16" }] } },
        "devices": { "pa-ha-1": { "device_group": "Shared", "zones": ["trust", "untrust"] } }
    }).to_string()).expect("parse passive panorama");
    let vsys_ndc = fm::flatten_panorama_device_vsys(&pan_active, "pa-ha-1", "vsys1").expect("vsys");
    assert_ne!(vsys_ndc.neutral.zone_policies(), []);
    assert!(fm::flatten_panorama_device_vsys(&pan_active, "missing", "vsys1").is_err());
    assert!(fm::merge_panorama_ha_exports(&[]).is_err());
    assert!(
        fm::flatten_panorama_ha_pair(&[pan_passive, pan_active])
            .expect("ha")
            .contains_key("pa-ha-1")
    );

    let v4_ipt =
        "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n";
    let v6_ipt = "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 2001:db8::/32 -p tcp --dport 443 -j ACCEPT\n-A INPUT -p icmpv6 --icmpv6-type 128 -j ACCEPT\nCOMMIT\n";
    let dual_cfg = lc::parse_linux_dual_stack_iptables(v4_ipt, v6_ipt).expect("dual stack");
    assert!(
        !dual_cfg.neutral.ipv4_acls_or_empty().is_empty()
            && !dual_cfg.neutral.ipv6_acls_or_empty().is_empty()
    );
    let mut v6_only = NeutralDeviceConfig::from_model(NeutralConfig::new());
    lc::parse_ip6tables_save_into(v6_ipt, &mut v6_only).expect("ip6tables into");
    assert!(!v6_only.neutral.ipv6_acls_or_empty().is_empty());
}

fn verify_engine_invariants() {
    // 1. HybridBitSet across Array, Runs, and Bitmap chunks
    let mut array_set = HybridBitSet::empty(131_072);
    for idx in [1usize, 3, 5, 100, 65_537, 65_600] {
        array_set.set(idx);
    }
    let runs_set = HybridBitSet::all(70_000);
    let (mut bitmap_set, mut bitmap_set2) =
        (HybridBitSet::empty(131_072), HybridBitSet::empty(131_072));
    for i in 0..700usize {
        bitmap_set.set(i * 3);
        bitmap_set2.set(i * 3 + 1);
    }
    bitmap_set.set(65_537);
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
        let (inter, uni, difference) = (lhs.and(rhs), lhs.or(rhs), lhs.diff(rhs));
        assert!(inter.count_ones() <= lhs.count_ones() && uni.count_ones() >= lhs.count_ones());
        assert_eq!(
            difference.count_ones() + inter.count_ones(),
            lhs.count_ones()
        );
        let mut in_place = lhs.clone();
        in_place.union_with(rhs);
        assert_eq!(in_place, uni);
        let mut h = DefaultHasher::new();
        lhs.hash(&mut h);
        let _ = (
            inter.first_one(),
            inter.iter_ones().take(8).count(),
            uni.heap_bytes(),
            h.finish(),
        );
    }
    assert!(bitmap_set.contains(0) && !bitmap_set.contains(1) && !array_set.is_empty());

    // 2. RouteDistinguisher + RouteTarget + PackedVpnTable
    let (rd0, rd1, rd2) = (
        RouteDistinguisher::parse("65000:100").expect("rd0"),
        RouteDistinguisher::parse("10.255.0.1:42").expect("rd1"),
        RouteDistinguisher::parse("4200000001:7").expect("rd2"),
    );
    assert_eqs! {
        rd0.to_string() => "65000:100",
        rd1.to_string() => "10.255.0.1:42",
        rd2.to_string() => "4200000001:7",
        RouteDistinguisher::type0(65000, 100) => rd0,
        RouteDistinguisher::type1(ip4("10.255.0.1"), 42) => rd1,
        RouteDistinguisher::type2(4_200_000_001, 7) => rd2,
    }
    let rt1 = RouteTarget::parse("target:65000:100").expect("target RT");
    assert_eqs! {
        rt1 => RouteTarget::parse("rt:65000:100").expect("rt RT"),
        rt1.to_string() => "65000:100",
    }

    let mut vpn_arena = RouteArena::new();
    let vpn_attr = vpn_arena
        .path_attrs
        .intern(sample_bgp_path_attrs(100, 0, false, &[65001]));
    let mut vpn_table = PackedVpnTable::new();
    let (v4_pfx, v6_pfx, peer_ip) = (
        pfx("10.1.0.0/24"),
        pfx("2001:db8:1::/48"),
        v4_ip(192, 0, 2, 10),
    );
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
    assert_eqs! {
        vpn_table.len() => 2,
        vpn_table.unique_rd_count() => 2,
        vpn_table.lookup(rd0, v4_pfx, &vpn_arena).len() => 1,
        vpn_table.lookup(rd1, v6_pfx, &vpn_arena).len() => 1,
        vpn_table.entry_peer_and_next_hop(0) => Some((peer_ip, peer_ip)),
    }

    // 3. CatalogMap (Owned & Overlay) + SharedStrSet
    let base_map: BTreeMap<Arc<str>, Arc<u32>> = BTreeMap::from([
        (Arc::from("a"), Arc::new(1)),
        (Arc::from("b"), Arc::new(2)),
        (Arc::from("c"), Arc::new(3)),
    ]);
    let owned_cat = CatalogMap::from_owned(base_map.clone());
    assert!(
        !owned_cat.is_overlay()
            && owned_cat.base_arc().is_none()
            && owned_cat.override_count() == 0
    );
    assert_eq!(owned_cat.len(), 3);
    assert!(owned_cat.contains_key("a"));

    let overrides: BTreeMap<Arc<str>, Option<Arc<u32>>> = BTreeMap::from([
        (Arc::from("b"), Some(Arc::new(20))),
        (Arc::from("c"), None),
        (Arc::from("d"), Some(Arc::new(4))),
    ]);
    let mut overlay_cat = CatalogMap::from_overlay(Arc::new(base_map), overrides);
    assert!(overlay_cat.is_overlay() && overlay_cat.base_arc().is_some());
    assert_eqs! {
        overlay_cat.override_count() => 3,
        overlay_cat.len() => 3,
        overlay_cat.keys().count() => 3,
        overlay_cat.values().count() => 3,
        overlay_cat.get("a").map(|v| **v) => Some(1),
        overlay_cat.get("b").map(|v| **v) => Some(20),
        overlay_cat.get("c") => None,
        overlay_cat.get("d").map(|v| **v) => Some(4),
    }
    let _ = format!("{overlay_cat:?}");
    let cat_json = serde_json::to_string(&overlay_cat).expect("serialize CatalogMap");
    assert_eq!(
        serde_json::from_str::<CatalogMap<u32>>(&cat_json).expect("deser"),
        overlay_cat
    );

    assert_eq!(overlay_cat.insert("a", Arc::new(10)).map(|v| *v), Some(1));
    if let Some(slot) = overlay_cat.get_mut("b") {
        *slot = Arc::new(22);
    }
    assert_eqs! {
        overlay_cat.remove("d").map(|v| *v) => Some(4),
        overlay_cat.remove("a").map(|v| *v) => Some(10),
    }
    overlay_cat.entry("e").or_insert_with(|| Arc::new(5));
    overlay_cat.retain(|_, v| **v >= 5);
    assert_eqs! { overlay_cat.values_mut().count() => 2, overlay_cat.into_owned_map().len() => 2 }

    let mut sset = SharedStrSet::new();
    assert!(sset.is_empty() && sset.insert("trust") && !sset.insert("trust"));
    sset.extend_strings(svec(&["untrust", "dmz"]));
    assert_eqs! { sset.len() => 3, sset.contains("dmz") => true, sset.iter().next_back() => Some("untrust") }
    assert!(sset.ptr_eq(&SharedStrSet::from_sorted_arcs(Arc::clone(
        sset.as_arc_slice()
    ))));
    let _ = format!("{sset:?}");
    let sset_json = serde_json::to_string(&sset).expect("serialize SharedStrSet");
    assert_eq!(
        serde_json::from_str::<SharedStrSet>(&sset_json).expect("deser"),
        sset
    );

    // 4. SecretValue, redaction, LowerError/RenderError Display
    let secret = SecretValue::new("s3cr3t-pass");
    assert!(!secret.is_empty() && secret.len() == 11 && secret.reveal() == "s3cr3t-pass");
    assert!(
        format!("{secret:?}").contains(REDACTION_PLACEHOLDER)
            && format!("{secret}") == REDACTION_PLACEHOLDER
    );
    assert!(
        serialize_with_secrets(false, || serde_json::to_string(&secret).expect("json"))
            .contains(REDACTION_PLACEHOLDER)
    );
    assert!(
        serialize_with_secrets(true, || serde_json::to_string(&secret).expect("json"))
            .contains("s3cr3t-pass")
    );
    assert_eq!(secret.into_inner(), "s3cr3t-pass");

    assert!(redact_secret_line("enable secret 5 $1$abc$xyz").contains(REDACTION_PLACEHOLDER));
    assert!(
        redact_lineage(&svec(&[
            "router bgp 65001",
            "neighbor 10.0.0.2 password \"my secret\""
        ]))[1]
            .contains(REDACTION_PLACEHOLDER)
    );
    if let Some(ios_codec) = codec_for_platform(Platform::CiscoIos) {
        let _ = ios_codec.redact_secret_line("snmp-server community private RW");
    }

    let lower_err = LowerError::UnsupportedPlatform(Platform::Generic);
    assert!(
        lower_err.to_string().contains("generic")
            && std::error::Error::source(&lower_err).is_none()
    );
    assert!(
        RenderError::UnmodeledVendorResiduals {
            source_platform: Some(Platform::CiscoIos),
            target_platform: Platform::AristaEos,
            residual_count: 1,
            sample_lineages: vec![svec(&["banner motd"])],
        }
        .to_string()
        .contains("banner motd")
    );
    assert!(
        RenderError::UnsupportedFeature {
            platform: Platform::Generic,
            feature: "evpn".into()
        }
        .to_string()
        .contains("evpn")
    );

    // 5. AnswerValue From/Display + Assertion / AssertionResult
    let av_int = AnswerValue::from(-42_i64);
    assert_eqs! {
        av_int.as_i64() => Some(-42),
        av_int.as_u64() => None,
        av_int.to_string() => "-42",
        AnswerValue::from(vec![AnswerValue::from(1_u8), AnswerValue::from(2_u16)]).to_string() => "[1, 2]",
        AnswerValue::from(BTreeMap::from([("k".into(), AnswerValue::from(3_usize))])).to_string() => "{k: 3}",
        AnswerValue::Null.to_string() => "null",
    }

    let cols = vec![col("disposition", AnswerColumnType::String)];
    let accepted_table = AnswerTable::new("reachability", cols.clone())
        .with_rows(vec![AnswerRow::new().with_value("disposition", "accepted")]);
    let denied_table = AnswerTable::new("reachability", cols.clone()).with_rows(vec![
        AnswerRow::new().with_value("disposition", "denied_in"),
    ]);
    let empty_table = AnswerTable::new("diff", cols);

    {
        use Assertion::*;
        let pass_res = AllFlowsAccepted.evaluate(&accepted_table);
        assert!(
            pass_res.is_passed()
                && !pass_res.is_failed()
                && pass_res.to_string().starts_with("[PASS]")
                && pass_res.into_result().is_ok()
        );
        let fail_res = AllFlowsAccepted.evaluate(&denied_table);
        assert!(
            fail_res.is_failed()
                && fail_res.to_string().starts_with("[FAIL]")
                && fail_res.into_result().is_err()
        );
        let eq = |expected| DispositionEquals { expected };
        let rc = |expected| RowCount { expected };
        let ge = |min| RowCountAtLeast { min };
        let le = |max| RowCountAtMost { max };
        for (assertion, tbl, expect_pass) in [
            (NoFlowsAccepted, &denied_table, true),
            (NoFlowsAccepted, &accepted_table, false),
            (eq(FlowDisposition::Accepted), &accepted_table, true),
            (eq(FlowDisposition::DeniedIn), &accepted_table, false),
            (NoShadowedFilterLines, &empty_table, true),
            (NoShadowedFilterLines, &accepted_table, false),
            (ZeroUndefinedReferences, &empty_table, true),
            (ZeroUndefinedReferences, &accepted_table, false),
            (NoReachabilityDiff, &empty_table, true),
            (NoReachabilityDiff, &accepted_table, false),
            (rc(1), &accepted_table, true),
            (rc(2), &accepted_table, false),
            (ge(1), &accepted_table, true),
            (ge(2), &accepted_table, false),
            (le(1), &accepted_table, true),
            (le(0), &accepted_table, false),
            (ge(1).and(le(2)), &accepted_table, true),
            (ge(1).and(rc(99)), &accepted_table, false),
            (rc(99).or(rc(1)), &accepted_table, true),
            (rc(99).or(rc(42)), &accepted_table, false),
            (rc(99).negate(), &accepted_table, true),
            (rc(1).negate(), &accepted_table, false),
        ] {
            assert_eq!(assertion.evaluate(tbl).is_passed(), expect_pass);
        }
    }
    assert!(AssertionResult::fail("custom", "mismatch", vec![]).is_failed());

    // 6. Platform drivers, parser fast-paths, codecs model-only lowering, EndpointSelector
    for p in Platform::ALL {
        assert!(drv(p).rules.validate_regexes().is_ok());
        let _ = redact_line_for_platform(p, "enable secret 5 $1$abc$xyz");
    }
    let sample_ios = "hostname edge-1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n";
    let sample_lines: Vec<&str> = sample_ios.lines().collect();
    let ios_driver = drv(Platform::CiscoIos);
    let _ = config_preprocessor(Platform::CiscoIos, sample_ios);
    let mut t1 = Tree::new(ios_driver.clone());
    load_from_str(&mut t1, sample_ios).expect("load_from_str");
    let mut t2 = Tree::new(ios_driver.clone());
    load_fast(&mut t2, &sample_lines, true).expect("load_fast");
    let t3 = parse_fast(ios_driver, &sample_lines, true).expect("parse_fast");
    assert_eqs! {
        t1.dump_simple(false) => t2.dump_simple(false),
        t1.dump_simple(false) => t3.dump_simple(false),
    }

    let full_ndc = lower_tree(&t1).expect("lower_tree");
    assert_eqs! {
        lower_tree_model_only_ref(&t1).expect("ref").neutral => full_ndc.neutral,
        lower_tree_model_only_ref_with_opts(&t1, LoweringOptions::active_only()).expect("opts").neutral => full_ndc.neutral,
        lower_tree_model_only(t1).expect("owned").neutral => full_ndc.neutral,
    }

    let sel_net = EndpointSelector::parse_network("10.0.0.0/24").expect("network selector");
    let sel_dev = EndpointSelector::device("edge-1");
    assert_eq!(sel_net.to_string(), "10.0.0.0/24");
    assert_non_empty_display([
        sel_dev.clone(),
        EndpointSelector::device_vrf("edge-1", "default"),
        EndpointSelector::interface("edge-1", "GigabitEthernet0/0"),
    ]);
    assert_eqs! { sel_net.resolve_src_prefixes().len() => 1, sel_dev.resolve_src_prefixes().len() => 0 }

    // 7. Tree merge/move/set_text/query helpers + IR routing & community packing
    let mut tree_a = Tree::from_str(Platform::CiscoIos, sample_ios).expect("parse tree_a");
    let tree_b = Tree::from_str(
        Platform::CiscoIos,
        "interface Loopback0\n ip address 192.0.2.1 255.255.255.255\n",
    )
    .expect("tree_b");
    tree_a.merge(&tree_b).expect("Tree::merge");
    let root_a = tree_a.root;
    assert_eq!(tree_a.get_children(root_a, &mr_sw("interface ")).len(), 2);
    let first_if = tree_a
        .get_child(root_a, &mr_sw("interface "))
        .expect("get_child");
    let deep = tree_a.get_children_deep(root_a, &[mr_sw("interface "), mr_sw("ip address ")]);
    assert_eq!(deep.len(), 2);
    tree_a.set_text(first_if, "interface GigabitEthernet0/1");
    tree_a.move_child(deep[1], first_if).expect("move_child");
    let _ = tree_a.dump_simple(true);

    assert_eqs! {
        format_as_path(&[65001, 65002]) => "65001 65002",
        format_ospf_area_dotted(0) => "0.0.0.0",
        parse_ospf_area("0.0.0.1") => Some(1),
        unpack_community(pack_community("65001:100").expect("pack")) => "65001:100",
    }
    assert!(is_private_as(65001) && !is_private_as(64496));
    assert!(matches_as_path_regex("^65001_65002$", &[65001, 65002]));
}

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

#[test]
fn test_regex_cache_and_policy_fork_invariants() {
    for i in 0..520 {
        assert!(regex_cache::regex(&format!("^probe_regex_evict_{i}$")).is_some());
    }
    assert!(
        regex_cache::regex("^probe_regex_evict_0$").is_some()
            && regex_cache::regex("(unclosed").is_none()
    );
    assert!(
        regex_cache::rule_regex("^ok$").is_ok() && regex_cache::rule_regex("(unclosed").is_err()
    );
    assert!(regex_cache::compile_uncached(r"^foo\Z").is_some());
    assert!(
        regex_cache::MatchRegex::cached("^hello")
            .expect("linear")
            .is_match("hello world")
            .expect("m")
    );
    let bt = regex_cache::MatchRegex::cached(r"^foo(?!bar)").expect("backtracking");
    assert!(bt.is_match("foobaz").expect("m") && !bt.is_match("foobar").expect("nm"));
    assert!(regex_cache::MatchRegex::cached("(unclosed").is_err());
    let cap_re = regex_cache::regex(r"^(?P<head>\w+) (\d+)$").expect("cap");
    for (pat, ok) in [
        (r"\g<head>-\2-$1\n\t\\", true),
        (r"\g<missing>", false),
        (r"\9", false),
        (r"\", false),
    ] {
        assert_eq!(regex_cache::python_replacement(&cap_re, pat).is_ok(), ok);
    }
    assert!(
        regex_cache::fancy(r"^foo(?!bar)").is_some()
            && regex_cache::regex_set(["^a", "^b"]).is_some()
    );
    for platform in Platform::ALL {
        assert_eq!(Driver::cached_for_platform(platform).platform, platform);
    }

    let cl = hier_config_ir::CommunityList {
        name: "CL_EXP".into(),
        expanded: true,
        entries: vec![hier_config_ir::CommunityListEntry {
            action: AclAction::Permit,
            communities: svec(&["65001:.*"]),
        }],
    };
    assert!(!cl.matches(&BTreeSet::new()));
    assert!(cl.matches(&BTreeSet::from(["65001:100".into()])));
    assert!(cl.matches(&BTreeSet::from(["65001:100".into(), "65002:200".into()])));

    let base_cfg = "hostname r1\nip prefix-list PL_ACTIVE seq 10 permit 10.0.0.0/24\n\
ip community-list standard CL_ACT permit 65001:1\nip as-path access-list 10 permit ^65002_\n\
route-map RM_ACT permit 10\n  match ip address prefix-list PL_ACTIVE\n  match community CL_ACT\n  match as-path 10\n\
interface Loopback0\n  ip address 10.0.0.1 255.255.255.255\n\
router bgp 65001\n  bgp router-id 10.0.0.1\n  neighbor 10.0.0.2 remote-as 65002\n  neighbor 10.0.0.2 route-map RM_ACT in\n";
    let (s0, dp0) = dp_from_ios(&[("r1", base_cfg)]);
    let _ = &s0;
    let s_dormant =
        snapshot_from_ios(&[("r1", &format!("{base_cfg}route-map RM_DORMANT permit 10\n"))]);
    assert!(dp0.shares_routing_inputs(&s_dormant));
    let _ = dp0.fork_with_snapshot(&s_dormant);
    for (from, to) in [
        ("10.0.0.0/24", "10.0.1.0/24"),
        ("65001:1", "65001:2"),
        ("^65002_", "^65003_"),
        ("route-map RM_ACT permit 10", "route-map RM_ACT deny 10"),
    ] {
        assert!(
            !dp0.shares_routing_inputs(&snapshot_from_ios(&[("r1", &base_cfg.replace(from, to))]))
        );
    }

    let mk_discard_model = |count: u32, split_vrf: Option<u32>| {
        let mut m = NeutralConfig::new();
        for i in 0..count {
            let vrf = if split_vrf.is_some_and(|s| i >= s) {
                "VRF_B"
            } else {
                "default"
            };
            let mut sr =
                static_route_discard(vrf, &format!("10.{}.{}.0/24", (i >> 8) & 0xff, i & 0xff));
            sr.admin_distance = Some(if split_vrf.is_some() && i % 2 == 1 {
                5
            } else {
                1
            });
            m.routing.static_routes.push(sr);
        }
        m
    };
    let (_, bulk_dp) = dp_from_models([("r_bulk", mk_discard_model(4_200, None))]);
    let lazy_tbl = RoutesQuestion::new().execute(&bulk_dp);
    assert!(lazy_tbl.len() >= 4_200 && lazy_tbl.row_at(lazy_tbl.len()).is_none());
    for idx in [0, 1, 2] {
        assert!(lazy_tbl.row_at(idx).is_some());
    }
    let mut lazy_push = lazy_tbl.clone();
    lazy_push.push_row(lazy_tbl.row_at(0).expect("row0"));
    assert_eq!(lazy_push.len(), lazy_tbl.len() + 1);
    let mut lazy_sort = lazy_tbl;
    lazy_sort.sort_rows();
    lazy_sort.truncate_rows(2);
    assert!(lazy_sort.len() == 2 && lazy_sort.to_json_value().is_ok());

    let mut row_tbl: AnswerTable =
        serde_json::from_str(&lazy_sort.to_json().expect("json")).expect("from_str");
    assert_eqs! { row_tbl.len() => 2, row_tbl.is_empty() => false, row_tbl.rows().len() => 2 }
    row_tbl.sort_rows();
    row_tbl.truncate_rows(1);
    assert_eq!(row_tbl.len(), 1);

    let (_, med_dp) = dp_from_models([("r_med", mk_discard_model(300, Some(150)))]);
    let mut col_tbl = RoutesQuestion::new().execute(&med_dp);
    assert!(
        col_tbl.len() == 300
            && col_tbl.row_at(0).is_some()
            && col_tbl.row_at(299).is_some()
            && col_tbl.row_at(300).is_none()
    );
    col_tbl.sort_rows();
    col_tbl.truncate_rows(200);
    assert_eqs! { col_tbl.len() => 200, col_tbl.rows().len() => 200 }
    assert!(col_tbl.to_json().is_ok());

    let _ = DifferentialRoutesQuestion::new()
        .with_prefix(pfx("10.0.0.0/24"))
        .with_protocols(vec![RouteProtocol::Static])
        .execute(&bulk_dp, &med_dp);
    let _ = DifferentialRoutesQuestion::new()
        .with_nodes(svec(&["r_med"]))
        .with_vrfs(svec(&["default"]))
        .execute(&med_dp, &dp0);

    let mut custom_drv = drv(Platform::CiscoIos);
    custom_drv
        .rules
        .per_line_sub
        .push(hier_config_core::PerLineSubRule {
            search: "FOO_TOKEN".into(),
            replace: "BAR_TOKEN".into(),
        });
    custom_drv
        .rules
        .indent_adjust
        .push(hier_config_core::IndentAdjustRule {
            start_expression: "^interface ".into(),
            end_expression: "^!$".into(),
        });
    let custom_tree = hier_config_core::parse_tree(
        custom_drv.clone(),
        "hostname FOO_TOKEN\ninterface Gi0/0\n description hi\n!\n",
    )
    .expect("parse_tree");
    let custom_fast = parse_fast(
        custom_drv,
        &["hostname FOO_TOKEN", "interface Gi0/0", "  description hi"],
        false,
    )
    .expect("parse_fast");
    for tr in [&custom_tree, &custom_fast] {
        assert!(
            tr.dump_simple(false)
                .iter()
                .any(|l| l.contains("BAR_TOKEN"))
        );
    }

    let mix_cols = vec![
        col("flag", AnswerColumnType::Boolean),
        col("score", AnswerColumnType::String),
        col("tags", AnswerColumnType::List),
        col("meta", AnswerColumnType::Object),
    ];
    let mix_rows: Vec<AnswerRow> = (0..300i64)
        .map(|i| {
            let obj = BTreeMap::from([("k".into(), AnswerValue::Int(i))]);
            let val = match i % 5 {
                0 => AnswerValue::Null,
                1 => AnswerValue::Bool(i % 2 == 0),
                2 => AnswerValue::UInt(i.cast_unsigned()),
                3 => AnswerValue::List(vec![AnswerValue::String(format!("t{i}"))]),
                _ => AnswerValue::Map(obj.clone()),
            };
            AnswerRow::new()
                .with_value("flag", i % 2 == 0)
                .with_value("score", val)
                .with_value("tags", AnswerValue::List(vec![AnswerValue::Int(i)]))
                .with_value("meta", AnswerValue::Map(obj))
        })
        .collect();
    let mut mix_tbl = AnswerTable::new("mix_col", mix_cols).with_rows(mix_rows);
    mix_tbl.sort_rows();
    assert!(mix_tbl.len() == 300 && mix_tbl.row_at(0).is_some() && mix_tbl.to_json().is_ok());

    let enc_cols = vec![
        col("key", AnswerColumnType::Integer),
        col("const_col", AnswerColumnType::String),
        col("rle_col", AnswerColumnType::String),
    ];
    let enc_rows: Vec<AnswerRow> = (0..400i64)
        .map(|i| {
            AnswerRow::new()
                .with_value("key", 400 - i)
                .with_value("const_col", "same")
                .with_value(
                    "rle_col",
                    if i < 200 { "first_half" } else { "second_half" },
                )
        })
        .collect();
    let mut enc_tbl = AnswerTable::new("enc_col", enc_cols).with_rows(enc_rows);
    enc_tbl.sort_rows();
    enc_tbl.truncate_rows(250);
    assert_eq!((enc_tbl.len(), enc_tbl.rows().len()), (250, 250));

    let mut fps = hier_config_topology::FleetPolicyStore::new();
    let mut dev_fp = NeutralConfig::new();
    let mut ng = hier_config_ir::NetworkObjectGroup::new("CORP_NETS");
    ng.prefixes.push(v4_str("10.0.0.0/24"));
    ng.ipv6_prefixes.push(v6_str("2001:db8::/32"));
    dev_fp
        .security_mut()
        .network_object_groups
        .insert("CORP_NETS", Arc::new(ng));
    let mut sg = hier_config_ir::ServiceObjectGroup::new("WEB_SVC");
    sg.entries.push(hier_config_ir::ServiceObjectEntry {
        protocol: IpProtocol::Tcp,
        src_ports: vec![PortRange::new(1024, 65535).expect("pr")],
        dst_ports: vec![PortRange::single(443)],
        icmp_type: None,
        icmp_code: None,
    });
    dev_fp
        .security_mut()
        .service_object_groups
        .insert("WEB_SVC", Arc::new(sg));
    let mut devs = BTreeMap::from([
        (
            "fw1".into(),
            NeutralDeviceConfig::from_model(dev_fp.clone()),
        ),
        ("fw2".into(), NeutralDeviceConfig::from_model(dev_fp)),
    ]);
    fps.intern_devices_in_place(&mut devs);
    assert_eq!(devs.len(), 2);
}

#[test]
fn test_policy_path_resiliency_symmetry_api_invariants() {
    use hier_config_ir::VlanSet;
    use hier_config_questions::{
        ControlPlaneSecurityKind, FindingSeverity, PolicyFlowTuple, PolicyHopAction,
        ResiliencyIssueKind, RouteLeakScenario, SiteSymmetryQuestion, extract_config_signature,
        jaccard_similarity,
    };

    let tcp_tuple = PolicyFlowTuple {
        src_ip: v4_ip(10, 1, 0, 10),
        dst_ip: v4_ip(172, 16, 10, 50),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
    };
    let udp_tuple = PolicyFlowTuple {
        ip_protocol: 17,
        ..tcp_tuple
    };
    let icmp_tuple = PolicyFlowTuple {
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        ..tcp_tuple
    };
    let other_tuple = PolicyFlowTuple {
        ip_protocol: 47,
        src_port: 0,
        dst_port: 0,
        ..tcp_tuple
    };
    assert_eqs! {
        tcp_tuple.format_src() => "10.1.0.10:50000",
        tcp_tuple.format_dst() => "172.16.10.50:443",
        udp_tuple.format_src() => "10.1.0.10:50000",
        icmp_tuple.format_src() => "10.1.0.10",
        icmp_tuple.format_dst() => "172.16.10.50",
    }
    assert_non_empty_display([tcp_tuple, udp_tuple, icmp_tuple, other_tuple]);
    assert_display_eq_as_str!([
        PolicyHopAction::Permit,
        PolicyHopAction::SessionPermit,
        PolicyHopAction::Deny,
        PolicyHopAction::Skipped
    ]);
    assert_display_eq_as_str!([
        FindingSeverity::Critical,
        FindingSeverity::High,
        FindingSeverity::Medium,
        FindingSeverity::Low
    ]);
    assert_display_eq_as_str!([
        ResiliencyIssueKind::SinglePointOfFailure,
        ResiliencyIssueKind::MlagOrphanPort,
        ResiliencyIssueKind::UntrackedStaticRoute,
        ResiliencyIssueKind::FhrpStpTrombone,
        ResiliencyIssueKind::AsymmetricStatefulFailover,
        ResiliencyIssueKind::RecoveryTimerViolation,
        ResiliencyIssueKind::PostFailoverCapacityViolation,
    ]);
    assert_display_eq_as_str!([
        ControlPlaneSecurityKind::MissingBgpMaxPrefix,
        ControlPlaneSecurityKind::MissingBgpAuth,
        ControlPlaneSecurityKind::MismatchedBgpAuth,
        ControlPlaneSecurityKind::MissingEbgpImportPolicy,
        ControlPlaneSecurityKind::MissingEbgpExportPolicy,
        ControlPlaneSecurityKind::MissingControlPlanePolicy,
    ]);
    for sc in [
        RouteLeakScenario::DefaultRouteLeak,
        RouteLeakScenario::rfc1918_default(),
        RouteLeakScenario::MoreSpecificHijack {
            prefix: pfx("10.0.0.0/25"),
        },
        RouteLeakScenario::CustomPrefixes {
            prefixes: vec![pfx("203.0.113.0/24")],
        },
    ] {
        assert_ne!(sc.prefixes(), []);
    }

    let empty_map: BTreeMap<String, usize> = BTreeMap::new();
    assert!((jaccard_similarity(&empty_map, &empty_map) - 1.0).abs() < f64::EPSILON);
    let m1 = BTreeMap::from([("a".into(), 2usize), ("b".into(), 1)]);
    let m2 = BTreeMap::from([("a".into(), 1usize), ("c".into(), 1)]);
    let sim = jaccard_similarity(&m1, &m2);
    assert!(sim > 0.0 && sim < 1.0);
    assert_ne!(
        extract_config_signature(&NeutralConfig::new()).fingerprint_hex,
        ""
    );
    let empty_report = SiteSymmetryQuestion::new().execute(&NetworkSnapshot::new());
    assert_eqs! {
        empty_report.total_sites => 0,
        empty_report.canonical_cohort_count() => 0,
        empty_report.to_answer_table().len() => 0,
    }
    assert!(empty_report.site_cohort("none").is_none());

    let mut model = NeutralConfig::new();
    let mut iface = hier_config_ir::NeutralInterface::new("GigabitEthernet0/0");
    iface.protocols_mut().stp = Some(hier_config_ir::StpInterfaceConfig {
        portfast: true,
        bpdu_guard: true,
        root_guard: true,
        loop_guard: true,
        ..hier_config_ir::StpInterfaceConfig::default()
    });
    model.interfaces.insert("GigabitEthernet0/0".into(), iface);
    model
        .routing
        .ospfv3_processes
        .push(hier_config_ir::Ospfv3Process::new("1"));
    let (snap, dp) = dp_from_models([("edge01", model)]);
    assert!(
        !hier_config_questions::extract_device_signature(snap.device("edge01").expect("edge01"))
            .features
            .is_empty()
    );
    assert_eq!(
        SiteSymmetryQuestion::new()
            .with_site_delimiter("")
            .execute(&snap)
            .total_sites,
        1
    );
    let empty_pp = hier_config_questions::PolicyPathQuestion::new(
        loc("edge01"),
        tcp_syn_flow(ip4("10.0.0.1"), ip4("10.0.0.2"), 12345, 443),
    )
    .with_max_hops(4)
    .with_bidirectional(false)
    .with_ignore_filters(true)
    .execute(&dp);
    assert!(!empty_pp.to_answer_table().is_empty());

    assert!(
        NeutralDeviceConfig::from_model(NeutralConfig::new())
            .provenance
            .is_none()
    );
    let mut par_snap = NetworkSnapshot::new();
    for idx in 0u8..68 {
        let mut m = NeutralConfig::new();
        let lo_cidr = format!("10.200.0.{}/32", idx + 1);
        add_v4(&mut m, "Loopback0", &lo_cidr);
        add_v4(
            &mut m,
            "GigabitEthernet0/0",
            &format!("10.201.0.{}/24", idx + 1),
        );
        let mut bgp =
            hier_config_ir::BgpProcess::new(65000 + u32::from(idx)).with_network(pfx(&lo_cidr));
        let peers: Vec<(u8, u32)> = if idx > 0 {
            vec![(1, 65000)]
        } else {
            (1u8..68).map(|p| (p + 1, 65000 + u32::from(p))).collect()
        };
        for (oct, ras) in peers {
            bgp = bgp.with_neighbor(bgp_neighbor(&format!("10.201.0.{oct}"), ras));
        }
        m.routing.bgp_processes.push(bgp);
        par_snap = par_snap.with_device(
            format!("par-r{idx}"),
            NeutralDeviceConfig::new(
                m,
                hier_config_ir::ResidualConfig::empty_for_platform(Platform::CiscoIos),
            ),
        );
    }
    assert!(
        Dataplane::from_snapshot_lazy(&par_snap)
            .ribs()
            .contains_key("par-r0")
    );

    let mut vs = VlanSet::new();
    assert!(vs.is_empty());
    for vid in [10u16, 20, 30, 40, 50] {
        assert!(vs.insert(vid));
    }
    assert!(
        !vs.insert(50)
            && !vs.insert(5000)
            && !vs.contains(&5000)
            && vs.contains(&30)
            && vs.len() == 5
    );
    let expected_bt = BTreeSet::from([10, 20, 30, 40, 50]);
    assert_eqs! { vs => expected_bt, expected_bt => vs }
    let vs_json = serde_json::to_string(&vs).expect("vlan set json");
    assert_eq!(
        serde_json::from_str::<VlanSet>(&vs_json).expect("deser"),
        vs
    );
    Hash::hash(&vs, &mut DefaultHasher::new());
    assert!(vs.remove(&30) && !vs.remove(&30) && !vs.remove(&5000));
    let mut small = VlanSet::from([2u16, 1]);
    assert!(small.remove(&1) && !small.remove(&99));
    let _ = format!("{small:?} {:?}", small.iter());
    assert_eq!(
        VlanSet::from(BTreeSet::from([7u16, 8]))
            .into_iter()
            .collect::<Vec<_>>(),
        vec![7, 8]
    );
    vs.clear();
    assert!(vs.is_empty());

    let mut indep_pol = hier_config_ir::RoutePolicy {
        name: "SET_LP".into(),
        statements: vec![hier_config_ir::RoutePolicyStatement::new(
            RoutePolicyAction::Permit,
        )],
    };
    assert!(indep_pol.is_prefix_independent());
    indep_pol.statements[0]
        .match_prefix_lists
        .push("PL1".into());
    assert!(!indep_pol.is_prefix_independent());
}

#[test]
fn test_neutral_v2_merge_diff_builders_and_cohesion_invariants() {
    use hier_config_ir::{
        AclEntry, AclLine, BgpIpv6Neighbor, BgpNeighbor, BgpProcess, DEFAULT_VRF, DeviceRole,
        EigrpProcess, FhrpProtocol, FirstHopRedundancyGroup, InterfaceConfig,
        InterfaceServicesConfig, Ipv6AclLine, IsisProcess, MulticastConfig, NeutralVlan,
        NeutralVrf, OspfProcess, Ospfv3Process, PimMode, RipProcess, StaticRoute,
        StaticRouteNextHop, SwitchportMode, VrfMulticastConfig,
    };

    let push_igps = |cfg: &mut NeutralConfig| {
        cfg.routing.ospfv3_processes.push(Ospfv3Process::new("1"));
        cfg.routing.isis_processes.push(IsisProcess::new("CORE"));
        cfg.routing.eigrp_processes.push(EigrpProcess::new(100));
        cfg.routing.rip_processes.push(RipProcess::new());
    };

    let mut base_eth = InterfaceConfig::new("Ethernet1")
        .with_description("base")
        .with_enabled(false)
        .with_mtu(1500)
        .with_bandwidth_kbps(10_000_000)
        .with_bundle_id("Port-Channel1")
        .with_vrf("CORP")
        .with_ipv4_address(v4_str("10.1.0.1/31"))
        .with_ipv6_address(v6_str("2001:db8::1/64"))
        .with_switchport_mode(SwitchportMode::Trunk)
        .with_access_vlan(10)
        .with_native_vlan(1)
        .with_ingress_ipv4_acl("IN_V4")
        .with_egress_ipv4_acl("OUT_V4");
    let fhrp = |priority, preempt, mac: Option<&str>, auth: Option<&str>| FirstHopRedundancyGroup {
        protocol: FhrpProtocol::ActiveGateway,
        group_id: 0,
        virtual_ip: v4_ip(192, 0, 2, 254),
        priority,
        preempt,
        virtual_mac: mac.map(Into::into),
        auth: auth.map(SecretValue::new),
    };
    base_eth.protocols_mut().fhrp_groups.push(fhrp(
        100,
        false,
        Some("00:00:5e:00:53:01"),
        Some("secret-key"),
    ));
    base_eth.services_mut().speed = Some("10000".into());
    base_eth.services_mut().loop_protect = true;

    let mut base = NeutralConfig::new()
        .with_hostname("leaf-base")
        .with_device_role(DeviceRole::L2Switch)
        .with_ip_forwarding(true)
        .with_vrf(
            NeutralVrf::new("CORP")
                .with_description("Corp")
                .with_route_distinguisher("65001:10")
                .with_import_route_target("65001:10")
                .with_export_route_target("65001:10")
                .with_max_ecmp_paths(8),
        )
        .with_interface(base_eth)
        .with_bgp_process(
            BgpProcess::new(65001)
                .with_vrf("CORP")
                .with_router_id(ip4("10.0.0.1"))
                .with_neighbor(BgpNeighbor::new(v4_ip(10, 1, 0, 0)))
                .with_network(pfx("10.10.0.0/24"))
                .with_maximum_paths(4),
        )
        .with_ospf_process(OspfProcess::new("1"))
        .with_static_route(StaticRoute::new(
            pfx("192.0.2.0/24"),
            StaticRouteNextHop::Ip {
                address: v4_ip(10, 1, 0, 0),
            },
        ))
        .with_vlan(NeutralVlan {
            id: 100,
            name: Some("OLD".into()),
            active: Some(false),
            extensions: None,
        });
    push_igps(&mut base);
    let mut base_mc = MulticastConfig::default();
    base_mc.vrfs.insert(
        DEFAULT_VRF.into(),
        VrfMulticastConfig {
            enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    base_mc.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
    base.routing.multicast = Some(Box::new(base_mc));

    let mut ov_eth = InterfaceConfig::new("Ethernet1").with_description("overlay");
    ov_eth
        .protocols_mut()
        .fhrp_groups
        .push(fhrp(120, true, None, None));
    ov_eth.services = Some(Box::new(InterfaceServicesConfig {
        voice_vlan: Some(200),
        poe_enabled: Some(true),
        ip_redirects: Some(false),
        ipv6_redirects: Some(false),
        sflow_enabled: Some(true),
        cdp_enabled: Some(true),
        udld_mode: Some("aggressive".into()),
        service_policy_in: Some("QOS_IN".into()),
        service_policy_out: Some("QOS_OUT".into()),
        qos_trust: Some("dscp".into()),
        loop_protect_vlans: Some("10-20".into()),
        switchport_description: Some("sw".into()),
        lacp_fallback_mode: Some("individual".into()),
        lacp_fallback_timeout: Some(90),
        ..InterfaceServicesConfig::default()
    }));

    let mut overlay = NeutralConfig::new()
        .with_interface(ov_eth)
        .with_bgp_process(
            BgpProcess::new(65001)
                .with_vrf("CORP")
                .with_neighbor(BgpNeighbor::new(v4_ip(10, 1, 0, 2))),
        )
        .with_ospf_process(OspfProcess::new("1"))
        .with_vlan(NeutralVlan {
            id: 100,
            name: Some("NEW".into()),
            active: None,
            extensions: None,
        });
    push_igps(&mut overlay);
    let mut ov_mc = MulticastConfig::default();
    ov_mc.vrfs.insert(
        DEFAULT_VRF.into(),
        VrfMulticastConfig {
            ssm_enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    ov_mc.interface_mut("Ethernet1").igmp_enabled = true;
    ov_mc.interface_mut("Ethernet1").pim_local_interface = Some("Loopback0".into());
    overlay.routing.multicast = Some(Box::new(ov_mc));

    let merged = base.merge(&overlay);
    assert!(!merged.interfaces["Ethernet1"].is_enabled());
    let r = &merged.routing;
    assert_eq!(
        [
            r.bgp_processes.len(),
            r.ospf_processes.len(),
            r.ospfv3_processes.len(),
            r.isis_processes.len(),
            r.eigrp_processes.len(),
            r.rip_processes.len(),
        ],
        [1; 6]
    );
    assert!(!base.semantic_diff(&merged).is_empty() && base.semantic_diff(&base).is_empty());

    let mut v4_e: AclEntry<Ipv4Prefix> = AclLine::new(AclAction::Permit);
    v4_e.protocol = IpProtocol::Tcp;
    let mut v6_e: AclEntry<Ipv6Prefix> = Ipv6AclLine::new(AclAction::Permit);
    v6_e.protocol = IpProtocol::Tcp;
    assert_eq!(v4_e.action, v6_e.action);

    let mut v6_peer = BgpNeighbor::new(ip("2001:db8::1"));
    (v6_peer.route_reflector_client, v6_peer.send_community) = (true, true);
    assert!(
        BgpIpv6Neighbor::from_bgp_neighbor(&v6_peer)
            .expect("ipv6 peer")
            .route_reflector_client
    );

    let mut r1 = named_config("r1");
    add_v4(&mut r1, "Ethernet1", "10.0.12.1/30");
    let mut r2 = named_config("r2");
    add_v4(&mut r2, "Ethernet1", "10.0.12.2/30");
    let snap1 = snap_from_models([("r1", r1.clone()), ("r2", r2)]);
    let mut r1_mod = r1;
    add_v4(&mut r1_mod, "Loopback0", "10.255.0.1/32");
    let snap2 = snap1.with_device("r1", NeutralDeviceConfig::from_model(r1_mod));
    assert!(
        Dataplane::from_snapshot_with_seed(&snap2, 42)
            .report()
            .converged
    );

    let mut pol_cfg = named_config("pol1");
    let mut stmt = hier_config_ir::RoutePolicyStatement::new(RoutePolicyAction::Permit);
    (stmt.set_local_preference, stmt.set_metric) = (Some(250), Some(50));
    stmt.add_communities.push("65001:100".into());
    pol_cfg.policy_mut().route_policies.insert(
        "P1".into(),
        hier_config_ir::RoutePolicy {
            name: "P1".into(),
            statements: vec![stmt],
        },
    );
    assert!(
        hier_config_dataplane::minesweeper::search_route_policy(
            &pol_cfg,
            "P1",
            &BgpRouteConstraints::default(),
            RoutePolicyAction::Permit,
            None
        )
        .is_some()
    );

    let eos_dev = hier_config_codecs::device_from_text(
        Platform::AristaEos,
        "hostname eos1\ninterface Ethernet1\n no switchport\n ip address 10.0.1.1/24\n",
        LoweringOptions::default(),
    )
    .expect("eos");
    let tr = hier_config_codecs::translate_device(
        &eos_dev,
        &hier_config_codecs::MigrationSpec::new(Platform::JuniperJunos),
        RenderMode::AuditDropResidual,
    )
    .expect("translate");
    assert_ne!(tr.rendered.lines(tr.rendered.root, false).len(), 0);

    let xml = r#"<config><devices><entry name="localhost.localdomain"><device-group><entry name="DG1"><pre-rulebase><security><rules><entry name="AllowWeb"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination><service><member>any</member></service><action>allow</action></entry></rules></security></pre-rulebase></entry></device-group></entry></devices></config>"#;
    assert!(
        !hier_config_codecs::firewall_manager::parse_panorama_export_xml(xml)
            .expect("pan")
            .device_groups
            .is_empty()
    );
}
