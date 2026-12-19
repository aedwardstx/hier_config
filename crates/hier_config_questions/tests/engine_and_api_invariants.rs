//! Internal engine, IR, dataplane, codec, core, and API surface invariant tests.
//!
//! Relocated out of `declarative_scenarios` so that declarative JSON scenarios
//! strictly exercise end-to-end config/topology/question flows while these tests
//! continue to enforce low-level data-structure, core, and Rust API invariants
//! as part of the workspace Rust test suite.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity, unused_imports)]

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

fn minimal_snapshot_and_dataplane() -> (NetworkSnapshot, Dataplane) {
    let ios_cfg = "hostname r1\ninterface GigabitEthernet0/0\n  ip address 10.0.12.1 255.255.255.252\ninterface Loopback0\n  ip address 10.1.1.1 255.255.255.255\n";
    let tree = config_from_text(Platform::CiscoIos, ios_cfg).expect("parse ios");
    let dev = lower_tree(&tree).expect("lower ios");
    let snap = NetworkSnapshot::new().with_device("r1", dev);
    let dp = Dataplane::from_snapshot(&snap);
    (snap, dp)
}

#[allow(clippy::cognitive_complexity)]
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
    parse_f5_bigip_lb(f5_undef_pool, &mut f5_ndc.neutral);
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
    use hier_config_ir::{
        NatDirection, NatKind, NatPool, NatRule, PbrEntry, PbrPolicy, StaticRoute,
        StaticRouteNextHop,
    };

    let mk_flow = |src_ip: IpAddr, dst_ip: IpAddr| Flow {
        src_ip,
        dst_ip,
        ip_protocol: 0,
        src_port: 0,
        dst_port: 0,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    };

    let lower_ios = |cfg: &str| -> NeutralDeviceConfig {
        let tree = Tree::from_str(Platform::CiscoIos, cfg)
            .unwrap_or_else(|e| panic!("scenario '{scenario_name}': parse IOS failed: {e}"));
        lower_tree(&tree)
            .unwrap_or_else(|e| panic!("scenario '{scenario_name}': lower IOS failed: {e}"))
    };

    // =========================================================================
    // 1. control_plane.rs Wave 2 IR-only BGP/VRF paths:
    //    - export_active_rib_routes (with distribute_list_out/in, filter_list_out/in,
    //      connected + static routes, export/import policies)
    //    - conditional_injections (copy_attributes true & false, missing exist_map)
    //    - conditional_advertisements (exist-map & non-exist-map true/false)
    //    - advertise_external (iBGP best path + eBGP backup advertised to iBGP peer)
    //    - auto_summary (Class A /8 and Class C /24 classful origination)
    //    - resolution_import_policy (permitted NH, denied NH, missing policy name)
    //    - StaticRouteNextHop::NextVrf (inter-VRF static routing + FIB/traceroute)
    //    - converge_bgp_with_seed (multi-seed determinism)
    // =========================================================================

    // 1a. export_active_rib_routes + conditional_injections + auto_summary + NextVrf
    let mut r_junos = lower_ios(concat!(
        "hostname r-junos\n",
        "vrf definition BLUE\n",
        " address-family ipv4\n",
        " exit-address-family\n",
        "ip prefix-list PL-ACTIVE-OUT seq 10 permit 198.51.100.0/24\n",
        "ip prefix-list PL-ACTIVE-OUT seq 20 permit 10.10.1.0/24\n",
        "ip prefix-list PL-ACTIVE-OUT seq 30 permit 172.16.0.0/16 le 24\n",
        "ip prefix-list PL-ACTIVE-OUT seq 40 permit 10.0.0.0/8\n",
        "ip prefix-list PL-ACTIVE-OUT seq 50 permit 192.168.55.0/24\n",
        "ip prefix-list PL-AGG-EXIST seq 10 permit 172.16.0.0/16\n",
        "ip prefix-list PL-INJ-COPY seq 10 permit 172.16.1.0/24\n",
        "ip prefix-list PL-INJ-NOCOPY seq 10 permit 172.16.2.0/24\n",
        "ip prefix-list PL-INJ-NONSPEC seq 10 permit 192.168.99.0/24\n",
        "ip access-list standard DL-OUT\n",
        " permit 198.51.100.0 0.0.0.255\n",
        " permit 10.10.1.0 0.0.0.255\n",
        " permit 172.16.0.0 0.0.255.255\n",
        " permit 10.0.0.0 0.255.255.255\n",
        " permit 192.168.55.0 0.0.0.255\n",
        "ip as-path access-list 10 permit .*\n",
        "route-map RM-ACTIVE-OUT permit 10\n",
        " match ip address prefix-list PL-ACTIVE-OUT\n",
        " set metric 33\n",
        "route-map RM-AGG-EXIST permit 10\n",
        " match ip address prefix-list PL-AGG-EXIST\n",
        "route-map RM-INJ-COPY permit 10\n",
        " match ip address prefix-list PL-INJ-COPY\n",
        " set community 65100:42 additive\n",
        "route-map RM-INJ-NOCOPY permit 10\n",
        " match ip address prefix-list PL-INJ-NOCOPY\n",
        "route-map RM-INJ-NONSPEC permit 10\n",
        " match ip address prefix-list PL-INJ-NONSPEC\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.10.12.1 255.255.255.252\n",
        " no shutdown\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.10.1.1 255.255.255.0\n",
        " no shutdown\n",
        "interface GigabitEthernet0/2\n",
        " vrf forwarding BLUE\n",
        " ip address 10.99.0.1 255.255.255.0\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 10.10.0.1 255.255.255.255\n",
        " no shutdown\n",
        "ip route 198.51.100.0 255.255.255.0 10.10.1.2 10 tag 77\n",
        "ip route 203.0.113.0 255.255.255.0 10.10.1.2\n",
        "ip route 172.16.0.0 255.255.0.0 Null0\n",
        "ip route 10.88.1.0 255.255.255.0 Null0\n",
        "ip route 192.168.55.0 255.255.255.128 Null0\n",
        "router bgp 65100\n",
        " bgp router-id 10.10.0.1\n",
        " network 172.16.0.0 mask 255.255.0.0\n",
        " network 10.0.0.0 mask 255.0.0.0\n",
        " network 192.168.55.0 mask 255.255.255.0\n",
        " neighbor 10.10.12.2 remote-as 65200\n",
        " neighbor 10.10.12.2 route-map RM-ACTIVE-OUT out\n",
        " neighbor 10.10.12.2 distribute-list DL-OUT out\n",
        " neighbor 10.10.12.2 filter-list 10 out\n",
        " neighbor 10.10.12.2 send-community\n",
    ));
    // Mutate IR-only Wave 2 fields on r-junos:
    if let Some(bgp) = r_junos
        .neutral
        .routing
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == "default")
    {
        bgp.export_active_rib_routes = true;
        bgp.auto_summary = true;
        bgp.conditional_injections = vec![
            BgpConditionalInjection {
                inject_map: "RM-INJ-COPY".to_string(),
                exist_map: "RM-AGG-EXIST".to_string(),
                copy_attributes: true,
            },
            BgpConditionalInjection {
                inject_map: "RM-INJ-NOCOPY".to_string(),
                exist_map: "RM-AGG-EXIST".to_string(),
                copy_attributes: false,
            },
            BgpConditionalInjection {
                inject_map: "RM-INJ-NONSPEC".to_string(),
                exist_map: "RM-AGG-EXIST".to_string(),
                copy_attributes: false,
            },
            BgpConditionalInjection {
                inject_map: "RM-INJ-COPY".to_string(),
                exist_map: "MISSING-EXIST-MAP".to_string(),
                copy_attributes: true,
            },
        ];
    }
    // Add StaticRouteNextHop::NextVrf from default -> BLUE:
    r_junos.neutral.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: "10.99.0.0/24".parse().expect("next-vrf prefix"),
        next_hop: StaticRouteNextHop::NextVrf {
            vrf: "BLUE".to_string(),
        },
        admin_distance: Some(5),
        tag: Some(99),
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let r_peer = lower_ios(concat!(
        "hostname r-peer\n",
        "ip access-list standard DL-IN\n",
        " permit 198.51.100.0 0.0.0.255\n",
        " permit 10.10.1.0 0.0.0.255\n",
        " permit 172.16.0.0 0.0.255.255\n",
        " permit 10.0.0.0 0.255.255.255\n",
        " permit 192.168.55.0 0.0.0.255\n",
        "ip as-path access-list 20 permit .*\n",
        "route-map RM-IN permit 10\n",
        " set local-preference 150\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.10.12.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 10.20.0.2 255.255.255.255\n",
        " no shutdown\n",
        "router bgp 65200\n",
        " bgp router-id 10.20.0.2\n",
        " neighbor 10.10.12.1 remote-as 65100\n",
        " neighbor 10.10.12.1 route-map RM-IN in\n",
        " neighbor 10.10.12.1 distribute-list DL-IN in\n",
        " neighbor 10.10.12.1 filter-list 20 in\n",
    ));

    // 1b. conditional_advertisements (exist-map & non-exist-map)
    let mut r_cond = lower_ios(concat!(
        "hostname r-cond\n",
        "ip prefix-list PL-COND-TRIGGER seq 10 permit 10.50.0.0/24\n",
        "ip prefix-list PL-COND-ABSENT seq 10 permit 10.50.99.0/24\n",
        "ip prefix-list PL-ADV-1 seq 10 permit 10.50.1.0/24\n",
        "ip prefix-list PL-ADV-2 seq 10 permit 10.50.2.0/24\n",
        "ip prefix-list PL-ADV-3 seq 10 permit 10.50.3.0/24\n",
        "ip prefix-list PL-ADV-4 seq 10 permit 10.50.4.0/24\n",
        "route-map RM-COND-TRIGGER permit 10\n",
        " match ip address prefix-list PL-COND-TRIGGER\n",
        "route-map RM-COND-ABSENT permit 10\n",
        " match ip address prefix-list PL-COND-ABSENT\n",
        "route-map RM-ADV-1 permit 10\n",
        " match ip address prefix-list PL-ADV-1\n",
        "route-map RM-ADV-2 permit 10\n",
        " match ip address prefix-list PL-ADV-2\n",
        "route-map RM-ADV-3 permit 10\n",
        " match ip address prefix-list PL-ADV-3\n",
        "route-map RM-ADV-4 permit 10\n",
        " match ip address prefix-list PL-ADV-4\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.50.12.1 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 10.50.255.1 255.255.255.255\n",
        " no shutdown\n",
        "ip route 10.50.0.0 255.255.255.0 Null0\n",
        "ip route 10.50.1.0 255.255.255.0 Null0\n",
        "ip route 10.50.2.0 255.255.255.0 Null0\n",
        "ip route 10.50.3.0 255.255.255.0 Null0\n",
        "ip route 10.50.4.0 255.255.255.0 Null0\n",
        "router bgp 65150\n",
        " bgp router-id 10.50.255.1\n",
        " network 10.50.0.0 mask 255.255.255.0\n",
        " network 10.50.1.0 mask 255.255.255.0\n",
        " network 10.50.2.0 mask 255.255.255.0\n",
        " network 10.50.3.0 mask 255.255.255.0\n",
        " network 10.50.4.0 mask 255.255.255.0\n",
        " neighbor 10.50.12.2 remote-as 65250\n",
    ));
    if let Some(bgp) = r_cond
        .neutral
        .routing
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == "default")
        && let Some(nbr) = bgp
            .neighbors
            .get_mut(&IpAddr::V4(Ipv4Addr::new(10, 50, 12, 2)))
    {
        nbr.conditional_advertisements = vec![
            // exist-map present -> advertise 10.50.1.0/24
            BgpConditionalAdvertisement {
                advertise_map: "RM-ADV-1".to_string(),
                condition_map: "RM-COND-TRIGGER".to_string(),
                advertise_when_exists: true,
            },
            // non-exist-map present -> suppress 10.50.2.0/24
            BgpConditionalAdvertisement {
                advertise_map: "RM-ADV-2".to_string(),
                condition_map: "RM-COND-TRIGGER".to_string(),
                advertise_when_exists: false,
            },
            // non-exist-map absent -> advertise 10.50.3.0/24
            BgpConditionalAdvertisement {
                advertise_map: "RM-ADV-3".to_string(),
                condition_map: "RM-COND-ABSENT".to_string(),
                advertise_when_exists: false,
            },
            // exist-map absent -> suppress 10.50.4.0/24
            BgpConditionalAdvertisement {
                advertise_map: "RM-ADV-4".to_string(),
                condition_map: "RM-COND-ABSENT".to_string(),
                advertise_when_exists: true,
            },
            // missing advertise_map -> ignored gracefully
            BgpConditionalAdvertisement {
                advertise_map: "MISSING-ADV-MAP".to_string(),
                condition_map: "RM-COND-TRIGGER".to_string(),
                advertise_when_exists: true,
            },
        ];
    }

    let r_cond_peer = lower_ios(concat!(
        "hostname r-cond-peer\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.50.12.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 10.50.255.2 255.255.255.255\n",
        " no shutdown\n",
        "router bgp 65250\n",
        " bgp router-id 10.50.255.2\n",
        " neighbor 10.50.12.1 remote-as 65150\n",
    ));

    // 1c. advertise_external (r-bdr1 prefers iBGP from r-bdr2 with LP 200, but still
    //     advertises its eBGP backup from r-ext to iBGP peer r-core)
    let r_ext = lower_ios(concat!(
        "hostname r-ext\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.60.1.1 255.255.255.252\n",
        " no shutdown\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.60.2.1 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 192.0.2.1 255.255.255.255\n",
        " no shutdown\n",
        "ip route 192.0.2.0 255.255.255.0 Null0\n",
        "router bgp 65400\n",
        " bgp router-id 192.0.2.1\n",
        " network 192.0.2.0 mask 255.255.255.0\n",
        " neighbor 10.60.1.2 remote-as 65300\n",
        " neighbor 10.60.2.2 remote-as 65300\n",
    ));
    let mut r_bdr1 = lower_ios(concat!(
        "hostname r-bdr1\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.60.1.2 255.255.255.252\n",
        " no shutdown\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.60.12.1 255.255.255.252\n",
        " no shutdown\n",
        "interface GigabitEthernet0/2\n",
        " ip address 10.60.13.1 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 10.60.255.1 255.255.255.255\n",
        " no shutdown\n",
        "router bgp 65300\n",
        " bgp router-id 10.60.255.1\n",
        " neighbor 10.60.1.1 remote-as 65400\n",
        " neighbor 10.60.12.2 remote-as 65300\n",
        " neighbor 10.60.13.2 remote-as 65300\n",
        " neighbor 10.60.13.2 next-hop-self\n",
    ));
    if let Some(bgp) = r_bdr1
        .neutral
        .routing
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == "default")
        && let Some(nbr) = bgp
            .neighbors
            .get_mut(&IpAddr::V4(Ipv4Addr::new(10, 60, 13, 2)))
    {
        nbr.advertise_external = true;
    }
    let r_bdr2 = lower_ios(concat!(
        "hostname r-bdr2\n",
        "route-map RM-HIGH-LP permit 10\n",
        " set local-preference 200\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.60.2.2 255.255.255.252\n",
        " no shutdown\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.60.12.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 10.60.255.2 255.255.255.255\n",
        " no shutdown\n",
        "router bgp 65300\n",
        " bgp router-id 10.60.255.2\n",
        " neighbor 10.60.2.1 remote-as 65400\n",
        " neighbor 10.60.2.1 route-map RM-HIGH-LP in\n",
        " neighbor 10.60.12.1 remote-as 65300\n",
        " neighbor 10.60.12.1 next-hop-self\n",
    ));
    let r_core = lower_ios(concat!(
        "hostname r-core\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.60.13.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 10.60.255.3 255.255.255.255\n",
        " no shutdown\n",
        "router bgp 65300\n",
        " bgp router-id 10.60.255.3\n",
        " neighbor 10.60.13.1 remote-as 65300\n",
    ));

    // 1d. resolution_import_policy (permitted NH 10.77.1.2 vs denied NH 10.77.2.2)
    let mut r_res = lower_ios(concat!(
        "hostname r-res\n",
        "ip prefix-list PL-ALLOW-NH seq 10 permit 10.77.1.0/24\n",
        "route-map RM-ALLOW-NH permit 10\n",
        " match ip address prefix-list PL-ALLOW-NH\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.77.1.1 255.255.255.0\n",
        " no shutdown\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.77.2.1 255.255.255.0\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 10.77.255.1 255.255.255.255\n",
        " no shutdown\n",
        "router bgp 65700\n",
        " bgp router-id 10.77.255.1\n",
        " neighbor 10.77.1.2 remote-as 65701\n",
        " neighbor 10.77.2.2 remote-as 65702\n",
    ));
    if let Some(bgp) = r_res
        .neutral
        .routing
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == "default")
    {
        bgp.resolution_import_policy = Some("RM-ALLOW-NH".to_string());
    }
    let r_res_p1 = lower_ios(concat!(
        "hostname r-res-p1\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.77.1.2 255.255.255.0\n",
        " no shutdown\n",
        "ip route 10.77.10.0 255.255.255.0 Null0\n",
        "router bgp 65701\n",
        " bgp router-id 10.77.1.2\n",
        " network 10.77.10.0 mask 255.255.255.0\n",
        " neighbor 10.77.1.1 remote-as 65700\n",
    ));
    let r_res_p2 = lower_ios(concat!(
        "hostname r-res-p2\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.77.2.2 255.255.255.0\n",
        " no shutdown\n",
        "ip route 10.77.20.0 255.255.255.0 Null0\n",
        "router bgp 65702\n",
        " bgp router-id 10.77.2.2\n",
        " network 10.77.20.0 mask 255.255.255.0\n",
        " neighbor 10.77.2.1 remote-as 65700\n",
    ));

    let snap = NetworkSnapshot::new()
        .with_device("r-junos", r_junos)
        .with_device("r-peer", r_peer)
        .with_device("r-cond", r_cond)
        .with_device("r-cond-peer", r_cond_peer)
        .with_device("r-ext", r_ext)
        .with_device("r-bdr1", r_bdr1)
        .with_device("r-bdr2", r_bdr2)
        .with_device("r-core", r_core)
        .with_device("r-res", r_res)
        .with_device("r-res-p1", r_res_p1.clone())
        .with_device("r-res-p2", r_res_p2);

    let topo = snap.synthesize();
    let seed_a = converge_bgp_with_seed(&snap, &topo, 64, 42);
    let seed_b = converge_bgp_with_seed(&snap, &topo, 64, 1337);
    assert!(
        seed_a.report.converged,
        "scenario '{scenario_name}': seeded BGP did not converge"
    );
    assert_eq!(seed_a.bgp_ribs, seed_b.bgp_ribs);
    assert_eq!(seed_a.bgp_multipath_ribs, seed_b.bgp_multipath_ribs);

    // Assert export_active_rib_routes on r-peer:
    let r_peer_bgp = seed_a
        .bgp_ribs
        .get(&("r-peer".to_string(), "default".to_string()))
        .expect("r-peer bgp rib");
    let active_static_pfx: IpPrefix = "198.51.100.0/24".parse().expect("active static");
    let active_conn_pfx: IpPrefix = "10.10.1.0/24".parse().expect("active conn");
    let denied_static_pfx: IpPrefix = "203.0.113.0/24".parse().expect("denied static");
    assert_eq!(
        r_peer_bgp
            .get(&active_static_pfx)
            .expect("exported static route")
            .origin,
        BgpOrigin::Incomplete
    );
    assert_eq!(
        r_peer_bgp
            .get(&active_conn_pfx)
            .expect("exported connected route")
            .origin,
        BgpOrigin::Igp
    );
    assert!(!r_peer_bgp.contains_key(&denied_static_pfx));

    // Assert conditional_injections & auto_summary on r-junos:
    let r_junos_bgp = seed_a
        .bgp_ribs
        .get(&("r-junos".to_string(), "default".to_string()))
        .expect("r-junos bgp rib");
    let inj_copy: IpPrefix = "172.16.1.0/24".parse().expect("inj copy");
    let inj_nocopy: IpPrefix = "172.16.2.0/24".parse().expect("inj nocopy");
    let inj_nonspec: IpPrefix = "192.168.99.0/24".parse().expect("inj nonspec");
    assert!(r_junos_bgp.contains_key(&inj_copy));
    assert!(r_junos_bgp.contains_key(&inj_nocopy));
    assert!(!r_junos_bgp.contains_key(&inj_nonspec));
    assert!(r_junos_bgp.contains_key(&"10.0.0.0/8".parse().expect("class A summary")));
    assert!(r_junos_bgp.contains_key(&"192.168.55.0/24".parse().expect("class C summary")));

    // Assert conditional_advertisements on r-cond-peer:
    let r_cond_peer_bgp = seed_a
        .bgp_ribs
        .get(&("r-cond-peer".to_string(), "default".to_string()))
        .expect("r-cond-peer bgp rib");
    assert!(r_cond_peer_bgp.contains_key(&"10.50.1.0/24".parse().expect("adv1")));
    assert!(!r_cond_peer_bgp.contains_key(&"10.50.2.0/24".parse().expect("adv2")));
    assert!(r_cond_peer_bgp.contains_key(&"10.50.3.0/24".parse().expect("adv3")));
    assert!(!r_cond_peer_bgp.contains_key(&"10.50.4.0/24".parse().expect("adv4")));

    // Assert advertise_external on r-core:
    let r_core_bgp = seed_a
        .bgp_ribs
        .get(&("r-core".to_string(), "default".to_string()))
        .expect("r-core bgp rib");
    assert!(r_core_bgp.contains_key(&"192.0.2.0/24".parse().expect("adv external prefix")));

    // Assert resolution_import_policy on r-res:
    let r_res_bgp = seed_a
        .bgp_ribs
        .get(&("r-res".to_string(), "default".to_string()))
        .expect("r-res bgp rib");
    assert!(r_res_bgp.contains_key(&"10.77.10.0/24".parse().expect("res permitted")));
    assert!(!r_res_bgp.contains_key(&"10.77.20.0/24".parse().expect("res denied")));

    // Also verify missing resolution_import_policy rejects routes:
    let mut r_res_missing = lower_ios(concat!(
        "hostname r-res-miss\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.77.1.1 255.255.255.0\n",
        " no shutdown\n",
        "router bgp 65700\n",
        " bgp router-id 10.77.255.9\n",
        " neighbor 10.77.1.2 remote-as 65701\n",
    ));
    if let Some(bgp) = r_res_missing
        .neutral
        .routing
        .bgp_processes
        .iter_mut()
        .find(|p| p.vrf == "default")
    {
        bgp.resolution_import_policy = Some("NONEXISTENT-RES-POL".to_string());
    }
    let snap_miss = NetworkSnapshot::new()
        .with_device("r-res-miss", r_res_missing)
        .with_device("r-res-p1", r_res_p1);
    let topo_miss = snap_miss.synthesize();
    let res_miss = converge_bgp_with_seed(&snap_miss, &topo_miss, 16, 7);
    assert!(
        !res_miss
            .bgp_ribs
            .get(&("r-res-miss".to_string(), "default".to_string()))
            .is_some_and(|m| m.contains_key(&"10.77.10.0/24".parse().expect("miss pfx")))
    );

    // Assert StaticRouteNextHop::NextVrf installs in RIB/FIB and traceroute crosses VRF:
    let dp_wave2 = Dataplane::from_snapshot(&snap);
    let tr_vrf = TracerouteEngine::new(&dp_wave2).trace(
        &StartLocation::node_vrf("r-junos", "default"),
        mk_flow(
            IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
        ),
    );
    assert!(
        tr_vrf
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted),
        "scenario '{scenario_name}': expected NextVrf static route to reach 10.99.0.1 in BLUE"
    );

    // =========================================================================
    // 2. nat_pbr.rs deep invariants:
    //    - apply_concrete_nat: IPv4 static (/24, /32, /0), DynamicPool, interface
    //      overload, L4 port-forwarding (SNAT & DNAT), NAT66 (/64, /128, /0, pool,
    //      interface IPv6, IPv6 ACL), NAT64 (RFC 6052 prefix + host), NAT46 (/96,
    //      /0, /128), scope/mismatch guards
    //    - partition_symbolic_nat + symbolic_rewrite_ipv4/preimage_ipv4 +
    //      symbolic_rewrite_ipv6/preimage_ipv6
    //    - eval_concrete_pbr + partition_symbolic_pbr
    // =========================================================================
    let mut nat_ndc = lower_ios(concat!(
        "hostname nat-r1\n",
        "object-group network OG-INSIDE\n",
        " 10.1.0.0 255.255.255.0\n",
        "ip access-list extended ACL-SNAT-V4\n",
        " permit ip object-group OG-INSIDE any\n",
        "ipv6 access-list ACL-NAT66\n",
        " permit ipv6 2001:db8:1::/64 any\n",
        "ip access-list extended ACL-PBR\n",
        " permit tcp 10.5.0.0 0.0.0.255 any eq 80\n",
        "route-map RM-PBR permit 10\n",
        " match ip address ACL-PBR\n",
        " set ip next-hop 10.9.9.2\n",
        "interface GigabitEthernet0/0\n",
        " ip address 198.51.100.1 255.255.255.0\n",
        " ipv6 address 2001:db8:ffff::1/64\n",
        " ip policy route-map RM-PBR\n",
        " no shutdown\n",
        "interface GigabitEthernet0/1\n",
        " ipv6 address 2001:db8:eeee::1/64\n",
        " no shutdown\n",
        "interface GigabitEthernet0/2\n",
        " ip address 10.9.9.1 255.255.255.0\n",
        " no shutdown\n",
    ));
    let nat_cfg = &mut nat_ndc.neutral;
    nat_cfg.security_mut().nat_pools.insert(
        "POOL-V4".to_string(),
        NatPool {
            name: "POOL-V4".to_string(),
            start_ip: Ipv4Addr::new(203, 0, 113, 10),
            end_ip: Ipv4Addr::new(203, 0, 113, 20),
            prefix_len: 24,
        },
    );
    nat_cfg.security_mut().nat_rules = vec![
        // Rule 0: VRF-scoped rule that will be skipped for "default"
        NatRule {
            name: "other-vrf".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("10.1.0.0/24".parse().expect("v4")),
            translated_prefix: Some("198.51.100.0/24".parse().expect("v4")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: Some("OTHER".to_string()),
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 1: Empty match rule (neither acl nor prefix) -> false in symbolic
        NatRule {
            name: "empty-match".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: None,
            translated_prefix: Some("198.51.100.0/24".parse().expect("v4")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 2: IPv4 Static /24 SNAT with L4 port translation
        NatRule {
            name: "snat-v4-port".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("10.2.0.0/24".parse().expect("v4")),
            translated_prefix: Some("198.51.100.0/24".parse().expect("v4")),
            ip_protocol: Some(6),
            match_port: Some(12345),
            translated_port: Some(54321),
            pool_name: None,
            interface: Some("GigabitEthernet0/0".to_string()),
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 3: IPv4 DynamicPool SNAT via ACL + object-group
        NatRule {
            name: "snat-v4-pool".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl: Some("ACL-SNAT-V4".to_string()),
            match_prefix: None,
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: Some("POOL-V4".to_string()),
            interface: None,
            vrf: None,
            overload: true,
            match_route_map: None,
            reversible: false,
        },
        // Rule 4: IPv4 Static /0 identity SNAT
        NatRule {
            name: "snat-v4-zero".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("10.3.0.0/24".parse().expect("v4")),
            translated_prefix: Some("0.0.0.0/0".parse().expect("v4 zero")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 5: IPv4 interface-overload SNAT
        NatRule {
            name: "snat-v4-iface".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl: None,
            match_prefix: Some("10.4.0.0/24".parse().expect("v4")),
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: Some("GigabitEthernet0/0".to_string()),
            vrf: None,
            overload: true,
            match_route_map: None,
            reversible: false,
        },
        // Rule 6: IPv4 DNAT port-forwarding (/32 host)
        NatRule {
            name: "dnat-v4-port".to_string(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("198.51.100.50/32".parse().expect("v4")),
            translated_prefix: Some("10.1.0.50/32".parse().expect("v4")),
            ip_protocol: Some(6),
            match_port: Some(443),
            translated_port: Some(8443),
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 7: NAT66 Static /64 prefix (NPTv6) + IPv6 ACL
        NatRule {
            name: "nat66-prefix".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: Some("ACL-NAT66".to_string()),
            match_prefix: Some("2001:db8:1::/64".parse().expect("v6")),
            translated_prefix: Some("2001:db8:2::/64".parse().expect("v6")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 8: NAT66 Static /128 host + DynamicPool + /0 identity + interface IPv6
        NatRule {
            name: "nat66-host".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("2001:db8:3::1/128".parse().expect("v6")),
            translated_prefix: Some("2001:db8:4::9/128".parse().expect("v6")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        NatRule {
            name: "nat66-zero".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("2001:db8:5::/64".parse().expect("v6")),
            translated_prefix: Some("::/0".parse().expect("v6 zero")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        NatRule {
            name: "nat66-iface".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::DynamicPool,
            match_acl: None,
            match_prefix: Some("2001:db8:6::/64".parse().expect("v6")),
            translated_prefix: None,
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: Some("GigabitEthernet0/1".to_string()),
            vrf: None,
            overload: true,
            match_route_map: None,
            reversible: false,
        },
        // Rule 11: NAT64 RFC 6052 prefix (/24)
        NatRule {
            name: "nat64-prefix".to_string(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("64:ff9b::/96".parse().expect("nat64 v6")),
            translated_prefix: Some("198.51.100.0/24".parse().expect("nat64 v4")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 12: NAT64 host (/32)
        NatRule {
            name: "nat64-host".to_string(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("2001:db8:64::1/128".parse().expect("nat64 host v6")),
            translated_prefix: Some("203.0.113.64/32".parse().expect("nat64 host v4")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 13: NAT46 RFC 6052 /96 prefix
        NatRule {
            name: "nat46-prefix".to_string(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("10.46.0.0/16".parse().expect("nat46 v4")),
            translated_prefix: Some("64:ff9b::/96".parse().expect("nat46 v6")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 14: NAT46 /0 prefix and /128 host
        NatRule {
            name: "nat46-zero".to_string(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("10.47.0.0/24".parse().expect("nat46 zero v4")),
            translated_prefix: Some("::/0".parse().expect("nat46 zero v6")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        NatRule {
            name: "nat46-host".to_string(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some("10.48.0.1/32".parse().expect("nat46 host v4")),
            translated_prefix: Some("2001:db8:46::1/128".parse().expect("nat46 host v6")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        // Rule 16: Missing ACL guard
        NatRule {
            name: "missing-acl".to_string(),
            direction: NatDirection::Source,
            kind: NatKind::Static,
            match_acl: Some("NO-SUCH-ACL".to_string()),
            match_prefix: None,
            translated_prefix: Some("198.51.100.99/32".parse().expect("v4")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
    ];

    // Concrete NAT assertions:
    let mut f_snat_port = mk_flow(
        IpAddr::V4(Ipv4Addr::new(10, 2, 0, 7)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    );
    f_snat_port.ip_protocol = 6;
    f_snat_port.src_port = 12345;
    let r_snat_port = apply_concrete_nat(
        nat_cfg,
        "default",
        Some("GigabitEthernet0/0"),
        NatDirection::Source,
        f_snat_port,
    )
    .expect("snat-v4-port");
    assert_eq!(
        r_snat_port.translated_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
    );
    assert_eq!(r_snat_port.flow.src_port, 54321);

    let r_snat_pool = apply_concrete_nat(
        nat_cfg,
        "default",
        Some("GigabitEthernet0/0"),
        NatDirection::Source,
        mk_flow(
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 5)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ),
    )
    .expect("snat-v4-pool");
    assert_eq!(
        r_snat_pool.translated_ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))
    );

    let r_snat_zero = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Source,
        mk_flow(
            IpAddr::V4(Ipv4Addr::new(10, 3, 0, 9)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ),
    )
    .expect("snat-v4-zero");
    assert_eq!(
        r_snat_zero.translated_ip,
        IpAddr::V4(Ipv4Addr::new(10, 3, 0, 9))
    );

    let r_snat_iface = apply_concrete_nat(
        nat_cfg,
        "default",
        Some("GigabitEthernet0/0"),
        NatDirection::Source,
        mk_flow(
            IpAddr::V4(Ipv4Addr::new(10, 4, 0, 9)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ),
    )
    .expect("snat-v4-iface");
    assert_eq!(
        r_snat_iface.translated_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))
    );

    let mut f_dnat_port = mk_flow(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
    );
    f_dnat_port.ip_protocol = 6;
    f_dnat_port.dst_port = 443;
    let r_dnat_port = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Destination,
        f_dnat_port,
    )
    .expect("dnat-v4-port");
    assert_eq!(
        r_dnat_port.translated_ip,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 50))
    );
    assert_eq!(r_dnat_port.flow.dst_port, 8443);

    // NAT66: prefix, host, zero, interface IPv6
    let r_nat66_pfx = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Source,
        mk_flow(
            IpAddr::V6("2001:db8:1::beef".parse().expect("v6")),
            IpAddr::V6("2001:db8:99::1".parse().expect("v6")),
        ),
    )
    .expect("nat66-prefix");
    assert_eq!(
        r_nat66_pfx.translated_ip,
        IpAddr::V6("2001:db8:2::beef".parse().expect("v6"))
    );
    let r_nat66_host = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Source,
        mk_flow(
            IpAddr::V6("2001:db8:3::1".parse().expect("v6")),
            IpAddr::V6("2001:db8:99::1".parse().expect("v6")),
        ),
    )
    .expect("nat66-host");
    assert_eq!(
        r_nat66_host.translated_ip,
        IpAddr::V6("2001:db8:4::9".parse().expect("v6"))
    );
    let r_nat66_zero = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Source,
        mk_flow(
            IpAddr::V6("2001:db8:5::42".parse().expect("v6")),
            IpAddr::V6("2001:db8:99::1".parse().expect("v6")),
        ),
    )
    .expect("nat66-zero");
    assert_eq!(
        r_nat66_zero.translated_ip,
        IpAddr::V6("2001:db8:5::42".parse().expect("v6"))
    );
    let r_nat66_iface = apply_concrete_nat(
        nat_cfg,
        "default",
        Some("GigabitEthernet0/1"),
        NatDirection::Source,
        mk_flow(
            IpAddr::V6("2001:db8:6::77".parse().expect("v6")),
            IpAddr::V6("2001:db8:99::1".parse().expect("v6")),
        ),
    )
    .expect("nat66-iface");
    assert_eq!(
        r_nat66_iface.translated_ip,
        IpAddr::V6("2001:db8:eeee::1".parse().expect("v6"))
    );

    // NAT64: RFC 6052 prefix + host
    let r_nat64_pfx = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Destination,
        mk_flow(
            IpAddr::V6("2001:db8:1::1".parse().expect("v6")),
            IpAddr::V6("64:ff9b::c000:0205".parse().expect("v6")),
        ),
    )
    .expect("nat64-prefix");
    assert_eq!(
        r_nat64_pfx.translated_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))
    );
    let r_nat64_host = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Destination,
        mk_flow(
            IpAddr::V6("2001:db8:1::1".parse().expect("v6")),
            IpAddr::V6("2001:db8:64::1".parse().expect("v6")),
        ),
    )
    .expect("nat64-host");
    assert_eq!(
        r_nat64_host.translated_ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 64))
    );

    // NAT46: RFC 6052 /96 prefix, /0 prefix, /128 host
    let r_nat46_pfx = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Destination,
        mk_flow(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 46, 1, 2)),
        ),
    )
    .expect("nat46-prefix");
    assert_eq!(
        r_nat46_pfx.translated_ip,
        IpAddr::V6("64:ff9b::a2e:102".parse().expect("v6"))
    );
    let r_nat46_zero = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Destination,
        mk_flow(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 47, 0, 5)),
        ),
    )
    .expect("nat46-zero");
    assert_eq!(
        r_nat46_zero.translated_ip,
        IpAddr::V6("::a2f:5".parse().expect("v6"))
    );
    let r_nat46_host = apply_concrete_nat(
        nat_cfg,
        "default",
        None,
        NatDirection::Destination,
        mk_flow(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 48, 0, 1)),
        ),
    )
    .expect("nat46-host");
    assert_eq!(
        r_nat46_host.translated_ip,
        IpAddr::V6("2001:db8:46::1".parse().expect("v6"))
    );

    // Symbolic NAT partitioning + rewrite/preimage (IPv4 & IPv6):
    let mut arena = BddArena::new();
    let (empty_parts, empty_rem) = partition_symbolic_nat(
        &mut arena,
        nat_cfg,
        "default",
        Some("GigabitEthernet0/0"),
        NatDirection::Source,
        BddId::FALSE,
    )
    .expect("empty sym nat");
    assert_eq!(empty_parts.len(), 0);
    assert!(empty_rem.is_false());

    let all_v4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4 bdd");
    let (snat_parts, snat_rem) = partition_symbolic_nat(
        &mut arena,
        nat_cfg,
        "default",
        Some("GigabitEthernet0/0"),
        NatDirection::Source,
        all_v4,
    )
    .expect("sym snat");
    assert!(snat_parts.len() >= 3);
    assert!(!snat_rem.is_false());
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
    let (dnat_parts, _) = partition_symbolic_nat(
        &mut arena,
        nat_cfg,
        "default",
        None,
        NatDirection::Destination,
        all_v4,
    )
    .expect("sym dnat");
    assert_eq!(dnat_parts.len(), 1);

    let v4_rw = symbolic_rewrite_ipv4(
        &mut arena,
        dnat_parts[0].matched,
        NatDirection::Destination,
        "10.1.0.50/32".parse().expect("v4 pfx"),
        32,
    )
    .expect("rw v4");
    assert_eq!(v4_rw, dnat_parts[0].transformed);

    // IPv6 symbolic rewrite + preimage (Source /64 and Destination /128):
    let v6_src_bdd = HeaderSpace::encode_src_ipv6_prefix(
        &mut arena,
        HsIpv6Prefix::new("2001:db8:1::".parse().expect("v6"), 64).expect("hs v6"),
    )
    .expect("v6 src bdd");
    let v6_t64: Ipv6Prefix = "2001:db8:2::/64".parse().expect("v6 t64");
    let v6_rw_src = symbolic_rewrite_ipv6(&mut arena, v6_src_bdd, NatDirection::Source, v6_t64, 64)
        .expect("v6 rw src");
    let v6_pre_src = symbolic_preimage_ipv6(
        &mut arena,
        v6_src_bdd,
        v6_rw_src,
        NatDirection::Source,
        v6_t64,
        64,
    )
    .expect("v6 pre src");
    assert_eq!(v6_pre_src, v6_src_bdd);

    let v6_dst_bdd = HeaderSpace::encode_dst_ipv6_prefix(
        &mut arena,
        HsIpv6Prefix::new("2001:db8:3::1".parse().expect("v6"), 128).expect("hs v6"),
    )
    .expect("v6 dst bdd");
    let v6_t128: Ipv6Prefix = "2001:db8:4::9/128".parse().expect("v6 t128");
    let v6_rw_dst = symbolic_rewrite_ipv6(
        &mut arena,
        v6_dst_bdd,
        NatDirection::Destination,
        v6_t128,
        128,
    )
    .expect("v6 rw dst");
    let v6_pre_dst = symbolic_preimage_ipv6(
        &mut arena,
        v6_dst_bdd,
        v6_rw_dst,
        NatDirection::Destination,
        v6_t128,
        128,
    )
    .expect("v6 pre dst");
    assert_eq!(v6_pre_dst, v6_dst_bdd);

    // Populate PBR policy explicitly (covering NextHop, NextVrf, and Drop branches):
    nat_cfg.overlays_mut().pbr_policies.insert(
        "RM-PBR".to_string(),
        PbrPolicy {
            name: "RM-PBR".to_string(),
            entries: vec![
                PbrEntry {
                    sequence: Some(10),
                    match_acl: Some("ACL-PBR".to_string()),
                    set_next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 2))),
                    set_next_vrf: None,
                    drop: false,
                },
                PbrEntry {
                    sequence: Some(20),
                    match_acl: Some("ACL-SNAT-V4".to_string()),
                    set_next_hop: None,
                    set_next_vrf: None,
                    drop: true,
                },
            ],
        },
    );
    if let Some(iface) = nat_cfg.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().pbr_policy = Some("RM-PBR".to_string());
    }

    // Concrete & symbolic PBR:
    let mut f_pbr = mk_flow(
        IpAddr::V4(Ipv4Addr::new(10, 5, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    );
    f_pbr.ip_protocol = 6;
    f_pbr.dst_port = 80;
    let nat_pbr_nh = lower_ios(concat!(
        "hostname nat-pbr-nh\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.9.9.2 255.255.255.0\n",
        " no shutdown\n",
    ));
    let nat_snap = NetworkSnapshot::new()
        .with_device("nat-r1", nat_ndc.clone())
        .with_device("nat-pbr-nh", nat_pbr_nh);
    let nat_dp = Dataplane::from_snapshot(&nat_snap);
    assert!(eval_concrete_pbr(&nat_dp, "nat-r1", "default", "GigabitEthernet0/0", f_pbr).is_some());
    let (pbr_parts, _) = partition_symbolic_pbr(
        &mut arena,
        &nat_dp,
        "nat-r1",
        "default",
        "GigabitEthernet0/0",
        all_v4,
    )
    .expect("sym pbr");
    assert_eq!(pbr_parts.len(), 2);

    // =========================================================================
    // 3. acl.rs deep invariants:
    //    - test_ipv6_filter_on_interface & compile_ipv6_acl_to_bdds_for_interface
    //    - test_filter_on_interface & compile_acl_to_bdds_for_interface
    // =========================================================================
    let acl_ndc = lower_ios(concat!(
        "hostname acl-r1\n",
        "ipv6 access-list FILTER-V6-IFACE\n",
        " permit tcp 2001:db8:1::/64 any eq 443\n",
        " deny ipv6 2001:db8:1::/64 any\n",
        " permit ipv6 2001:db8:2::/64 any\n",
        " permit ipv6 2001:db8:3::/64 any\n",
        "ip access-list extended FILTER-V4-IFACE\n",
        " permit tcp 10.1.0.0 0.0.0.255 any eq 443\n",
        " deny ip 10.1.0.0 0.0.0.255 any\n",
        " permit ip 10.2.0.0 0.0.0.255 any\n",
    ));
    let acl6 = acl_ndc
        .neutral
        .ipv6_acls_or_empty()
        .get("FILTER-V6-IFACE")
        .expect("ipv6 acl");
    let acl4 = acl_ndc
        .neutral
        .ipv4_acls_or_empty()
        .get("FILTER-V4-IFACE")
        .expect("ipv4 acl");

    let iface_ctx = InterfaceFilterContext::new()
        .with_interface_group("ge-0/0/0", 10)
        .with_interface_group("ge-0/0/1", 20)
        .with_line_match(
            "FILTER-V6-IFACE",
            0,
            FilterInterfaceMatch::new().with_interface("ge-0/0/0"),
        )
        .with_line_match(
            "FILTER-V6-IFACE",
            1,
            FilterInterfaceMatch::new().with_interface_group(10),
        )
        .with_line_match(
            "FILTER-V6-IFACE",
            2,
            FilterInterfaceMatch::new().with_interface_group_except(20),
        )
        .with_line_match(
            "FILTER-V4-IFACE",
            0,
            FilterInterfaceMatch::new().with_interface("ge-0/0/*"),
        )
        .with_line_match(
            "FILTER-V4-IFACE",
            1,
            FilterInterfaceMatch::new().with_interface_group(10),
        );

    // Non-IPv6 flow rejected by test_ipv6_filter_on_interface:
    let non_v6_res = test_ipv6_filter_on_interface(
        acl6,
        mk_flow(
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)),
        ),
        "ge-0/0/0",
        &iface_ctx,
    );
    assert_eq!(non_v6_res.action, AclAction::Deny);
    assert_eq!(non_v6_res.matched_line, None);

    // IPv6 flow matching line 0 on ge-0/0/0, but implicitly denied on ge-0/0/1:
    let mut f_v6_https = mk_flow(
        IpAddr::V6("2001:db8:1::10".parse().expect("v6")),
        IpAddr::V6("2001:db8:99::1".parse().expect("v6")),
    );
    f_v6_https.ip_protocol = 6;
    f_v6_https.dst_port = 443;
    let res_g0_l0 = test_ipv6_filter_on_interface(acl6, f_v6_https, "ge-0/0/0", &iface_ctx);
    assert_eq!(res_g0_l0.action, AclAction::Permit);
    assert_eq!(res_g0_l0.matched_line, Some(0));

    let res_g1_miss = test_ipv6_filter_on_interface(acl6, f_v6_https, "ge-0/0/1", &iface_ctx);
    assert_eq!(res_g1_miss.action, AclAction::Deny);
    assert_eq!(res_g1_miss.matched_line, None);

    // IPv6 flow hitting line 1 (deny via group 10) on ge-0/0/0:
    let f_v6_other = mk_flow(
        IpAddr::V6("2001:db8:1::20".parse().expect("v6")),
        IpAddr::V6("2001:db8:99::1".parse().expect("v6")),
    );
    let res_g0_l1 = test_ipv6_filter_on_interface(acl6, f_v6_other, "ge-0/0/0", &iface_ctx);
    assert_eq!(res_g0_l1.action, AclAction::Deny);
    assert_eq!(res_g0_l1.matched_line, Some(1));

    // IPv6 flow hitting line 2 (interface_group_except 20): permitted on ge-0/0/0, denied on ge-0/0/1:
    let f_v6_l2 = mk_flow(
        IpAddr::V6("2001:db8:2::5".parse().expect("v6")),
        IpAddr::V6("2001:db8:99::1".parse().expect("v6")),
    );
    assert_eq!(
        test_ipv6_filter_on_interface(acl6, f_v6_l2, "ge-0/0/0", &iface_ctx).action,
        AclAction::Permit
    );
    assert_eq!(
        test_ipv6_filter_on_interface(acl6, f_v6_l2, "ge-0/0/1", &iface_ctx).action,
        AclAction::Deny
    );

    // IPv6 flow hitting line 3 (no interface constraint): permitted on both interfaces:
    let f_v6_l3 = mk_flow(
        IpAddr::V6("2001:db8:3::5".parse().expect("v6")),
        IpAddr::V6("2001:db8:99::1".parse().expect("v6")),
    );
    assert_eq!(
        test_ipv6_filter_on_interface(acl6, f_v6_l3, "ge-0/0/1", &iface_ctx).matched_line,
        Some(3)
    );

    // compile_ipv6_acl_to_bdds_for_interface equivalence check:
    let comp_v6_g0 =
        compile_ipv6_acl_to_bdds_for_interface(&mut arena, acl6, "ge-0/0/0", &iface_ctx)
            .expect("compile v6 g0");
    let comp_v6_g1 =
        compile_ipv6_acl_to_bdds_for_interface(&mut arena, acl6, "ge-0/0/1", &iface_ctx)
            .expect("compile v6 g1");
    assert_ne!(comp_v6_g0.permit_bdd, BddId::FALSE);
    assert_ne!(comp_v6_g1.permit_bdd, BddId::FALSE);
    assert_ne!(comp_v6_g0.permit_bdd, comp_v6_g1.permit_bdd);
    assert_eq!(comp_v6_g0.line_bdds.len(), 4);
    assert!(comp_v6_g1.line_bdds[0].is_false());
    assert!(comp_v6_g1.line_bdds[2].is_false());

    // IPv4 interface-scoped filter evaluation & BDD compilation:
    let mut f_v4_https = mk_flow(
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
    );
    f_v4_https.ip_protocol = 6;
    f_v4_https.dst_port = 443;
    assert_eq!(
        test_filter_on_interface(acl4, f_v4_https, "ge-0/0/0", &iface_ctx).action,
        AclAction::Permit
    );
    assert_eq!(
        test_filter_on_interface(acl4, f_v6_https, "ge-0/0/0", &iface_ctx).action,
        AclAction::Deny
    );
    let comp_v4_g0 = compile_acl_to_bdds_for_interface(&mut arena, acl4, "ge-0/0/0", &iface_ctx)
        .expect("compile v4 g0");
    let comp_v4_g1 = compile_acl_to_bdds_for_interface(&mut arena, acl4, "ge-0/0/1", &iface_ctx)
        .expect("compile v4 g1");
    assert_ne!(comp_v4_g0.permit_bdd, BddId::FALSE);
    assert_ne!(comp_v4_g1.permit_bdd, BddId::FALSE);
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
        "system": {
            "config": { "hostname": "oc-rich-1" },
            "dns": { "servers": { "server": [{ "address": "1.1.1.1" }, { "address": "8.8.8.8" }] } },
            "ntp": { "servers": { "server": [{ "address": "192.0.2.123" }] } }
        },
        "vlans": {
            "vlan": [
                { "vlan-id": 10, "config": { "vlan-id": 10, "name": "USERS", "status": "ACTIVE" } },
                { "vlan-id": 20, "config": { "vlan-id": 20, "name": "SERVERS", "status": "ACTIVE" } },
                { "vlan-id": 99, "config": { "vlan-id": 99, "name": "OLD", "status": "SUSPENDED" } }
            ]
        },
        "interfaces": {
            "interface": [
                {
                    "name": "Loopback0",
                    "config": { "name": "Loopback0", "type": "iana-if-type:softwareLoopback", "enabled": true },
                    "subinterfaces": {
                        "subinterface": [{
                            "index": 0,
                            "ipv4": { "addresses": { "address": [{ "ip": "10.255.0.1", "config": { "ip": "10.255.0.1", "prefix-length": 32 } }] } },
                            "ipv6": { "addresses": { "address": [{ "ip": "2001:db8:ff::1", "config": { "ip": "2001:db8:ff::1", "prefix-length": 128 } }] } }
                        }]
                    }
                },
                {
                    "name": "Ethernet1",
                    "config": { "name": "Ethernet1", "description": "Spine uplink", "mtu": 9216, "enabled": true },
                    "subinterfaces": {
                        "subinterface": [
                            {
                                "index": 0,
                                "ipv4": { "addresses": { "address": [{ "ip": "10.0.0.1", "config": { "ip": "10.0.0.1", "prefix-length": 30 } }] } },
                                "ipv6": { "addresses": { "address": [{ "ip": "2001:db8:1::1", "config": { "ip": "2001:db8:1::1", "prefix-length": 64 } }] } }
                            },
                            {
                                "index": 100,
                                "config": { "index": 100, "description": "Tenant-A", "enabled": true },
                                "vlan": { "match": { "single-tagged": { "config": { "vlan-id": 100 } } } },
                                "ipv4": { "addresses": { "address": [{ "ip": "10.100.0.1", "config": { "ip": "10.100.0.1", "prefix-length": 24 } }] } }
                            }
                        ]
                    }
                },
                {
                    "name": "Ethernet2",
                    "config": { "name": "Ethernet2", "description": "LAG member", "enabled": true },
                    "ethernet": {
                        "config": { "aggregate-id": "Port-Channel1" },
                        "switched-vlan": { "config": { "interface-mode": "ACCESS", "access-vlan": 10 } }
                    }
                },
                {
                    "name": "Port-Channel1",
                    "config": { "name": "Port-Channel1", "type": "iana-if-type:ieee8023adLag", "enabled": true },
                    "aggregation": {
                        "switched-vlan": { "config": { "interface-mode": "TRUNK", "native-vlan": 10, "trunk-vlans": [10, "20..22"] } }
                    }
                },
                {
                    "name": "Vlan10",
                    "config": { "name": "Vlan10", "type": "iana-if-type:l3ipvlan", "enabled": true },
                    "routed-vlan": {
                        "ipv4": { "addresses": { "address": [{ "ip": "10.10.0.1", "config": { "ip": "10.10.0.1", "prefix-length": 24 } }] } }
                    }
                },
                {
                    "name": "Ethernet9",
                    "config": { "name": "Ethernet9" },
                    "state": { "admin-status": "DOWN" }
                }
            ]
        },
        "network-instances": {
            "network-instance": [
                {
                    "name": "default",
                    "config": { "name": "default", "type": "DEFAULT_INSTANCE" },
                    "protocols": {
                        "protocol": [
                            {
                                "identifier": "STATIC",
                                "name": "DEFAULT",
                                "static-routes": {
                                    "static": [
                                        {
                                            "prefix": "0.0.0.0/0",
                                            "next-hops": { "next-hop": [{ "index": "0", "config": { "next-hop": "10.0.0.2", "metric": 10, "tag": 42 } }] }
                                        },
                                        {
                                            "prefix": "198.51.100.0/24",
                                            "next-hops": { "next-hop": [{ "index": "0", "config": { "next-hop": "DROP" } }] }
                                        },
                                        {
                                            "prefix": "2001:db8:2::/48",
                                            "next-hops": { "next-hop": [{ "index": "0", "config": { "next-hop": "2001:db8:1::2" }, "interface-ref": { "config": { "interface": "Ethernet1" } } }] }
                                        }
                                    ]
                                }
                            },
                            {
                                "identifier": "BGP",
                                "name": "BGP",
                                "bgp": {
                                    "global": {
                                        "config": { "as": 65001, "router-id": "10.255.0.1" },
                                        "use-multiple-paths": {
                                            "ebgp": { "config": { "maximum-paths": 4, "allow-multiple-as": true } },
                                            "ibgp": { "config": { "maximum-paths": 2 } }
                                        }
                                    },
                                    "peer-groups": {
                                        "peer-group": [
                                            {
                                                "peer-group-name": "SPINES",
                                                "config": {
                                                    "peer-group-name": "SPINES",
                                                    "peer-as": 65000,
                                                    "send-community": "STANDARD",
                                                    "remove-private-as": "PRIVATE_AS_REMOVE_ALL"
                                                },
                                                "transport": { "config": { "local-address": "Loopback0" } },
                                                "ebgp-multihop": { "config": { "enabled": true, "multihop-ttl": 2 } },
                                                "apply-policy": { "config": { "import-policy": ["SPINE_IN"], "export-policy": ["SPINE_OUT"] } }
                                            },
                                            {
                                                "peer-group-name": "CUSTOMERS",
                                                "config": {
                                                    "peer-group-name": "CUSTOMERS",
                                                    "peer-as": 65500,
                                                    "send-community": "BOTH",
                                                    "remove-private-as": "PRIVATE_AS_REPLACE_ALL"
                                                }
                                            }
                                        ]
                                    },
                                    "neighbors": {
                                        "neighbor": [
                                            {
                                                "neighbor-address": "10.0.0.2",
                                                "config": {
                                                    "neighbor-address": "10.0.0.2",
                                                    "peer-as": 65000,
                                                    "peer-group": "SPINES",
                                                    "description": "spine-1",
                                                    "enabled": true,
                                                    "remove-private-as": "REMOVE_PRIVATE_AS"
                                                },
                                                "afi-safis": {
                                                    "afi-safi": [
                                                        { "afi-safi-name": "IPV4_UNICAST", "config": { "afi-safi-name": "IPV4_UNICAST", "enabled": true } }
                                                    ]
                                                }
                                            },
                                            {
                                                "neighbor-address": "2001:db8:1::2",
                                                "config": { "neighbor-address": "2001:db8:1::2", "peer-as": 65000, "enabled": true },
                                                "afi-safis": {
                                                    "afi-safi": [
                                                        {
                                                            "afi-safi-name": "IPV6_UNICAST",
                                                            "config": { "afi-safi-name": "IPV6_UNICAST", "enabled": true },
                                                            "apply-policy": { "config": { "import-policy": ["SPINE_IN"], "export-policy": ["SPINE_OUT"] } }
                                                        }
                                                    ]
                                                }
                                            }
                                        ]
                                    }
                                }
                            },
                            {
                                "identifier": "OSPF",
                                "name": "1",
                                "ospfv2": {
                                    "global": { "config": { "router-id": "10.255.0.1" } },
                                    "areas": {
                                        "area": [
                                            {
                                                "identifier": "0.0.0.0",
                                                "interfaces": {
                                                    "interface": [
                                                        { "id": "Ethernet1", "config": { "id": "Ethernet1", "metric": 10, "network-type": "POINT_TO_POINT_NETWORK", "passive": false } },
                                                        { "id": "Loopback0", "config": { "id": "Loopback0", "passive": true } }
                                                    ]
                                                }
                                            },
                                            {
                                                "identifier": 10,
                                                "interfaces": {
                                                    "interface": [
                                                        { "id": "Vlan10", "config": { "id": "Vlan10", "metric": 20, "passive": true } }
                                                    ]
                                                }
                                            }
                                        ]
                                    }
                                }
                            }
                        ]
                    }
                },
                {
                    "name": "TENANT_A",
                    "config": { "name": "TENANT_A", "type": "L3VRF", "route-distinguisher": "65001:100" },
                    "inter-instance-policies": {
                        "apply-policy": { "config": {} }
                    },
                    "interfaces": {
                        "interface": [{ "id": "Ethernet1.100", "config": { "id": "Ethernet1.100", "interface": "Ethernet1", "subinterface": 100 } }]
                    },
                    "protocols": {
                        "protocol": [{
                            "identifier": "STATIC",
                            "name": "DEFAULT",
                            "static-routes": {
                                "static": [{
                                    "prefix": "172.16.0.0/16",
                                    "next-hops": { "next-hop": [{ "index": "0", "config": { "next-hop": "10.100.0.2" } }] }
                                }]
                            }
                        }]
                    }
                }
            ]
        },
        "acl": {
            "acl-sets": {
                "acl-set": [
                    {
                        "name": "EDGE_V4",
                        "type": "ACL_IPV4",
                        "acl-entries": {
                            "acl-entry": [
                                {
                                    "sequence-id": 10,
                                    "config": { "sequence-id": 10, "description": "allow-https" },
                                    "ipv4": { "config": { "source-address": "10.0.0.0/8", "destination-address": "192.0.2.0/24", "protocol": "IP_TCP" } },
                                    "transport": { "config": { "source-port": "1024..65535", "destination-port": 443, "tcp-flags": ["TCP_SYN", "TCP_ACK", "TCP_FIN", "TCP_RST", "TCP_PSH", "TCP_URG"] } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT", "log-action": "LOG_SYSLOG" } }
                                },
                                {
                                    "sequence-id": 20,
                                    "ipv4": { "config": { "protocol": "IP_UDP" } },
                                    "transport": { "config": { "destination-port": 53 } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                },
                                {
                                    "sequence-id": 30,
                                    "ipv4": { "config": { "protocol": "IP_ICMP" } },
                                    "icmp": { "config": { "type": 8, "code": 0 } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                },
                                {
                                    "sequence-id": 40,
                                    "ipv4": { "config": { "protocol": "IP_GRE" } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                },
                                {
                                    "sequence-id": 50,
                                    "ipv4": { "config": { "protocol": "IP_ESP" } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                },
                                {
                                    "sequence-id": 60,
                                    "ipv4": { "config": { "protocol": "IP_AUTH" } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                },
                                {
                                    "sequence-id": 65,
                                    "ipv4": { "config": { "protocol": "IP_IGMP" } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                },
                                {
                                    "sequence-id": 70,
                                    "ipv4": { "config": { "protocol": "IP_OSPF" } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                },
                                {
                                    "sequence-id": 80,
                                    "ipv4": { "config": { "protocol": 132 } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                },
                                {
                                    "sequence-id": 90,
                                    "actions": { "config": { "forwarding-action": "DROP" } }
                                }
                            ]
                        }
                    },
                    {
                        "name": "EDGE_V6",
                        "type": "ACL_IPV6",
                        "acl-entries": {
                            "acl-entry": [
                                {
                                    "sequence-id": 10,
                                    "ipv6": { "config": { "source-address": "2001:db8::/32", "destination-address": "2001:db8:1::/48", "protocol": "IP_ICMPV6" } },
                                    "actions": { "config": { "forwarding-action": "ACCEPT" } }
                                }
                            ]
                        }
                    }
                ]
            },
            "interfaces": {
                "interface": [{
                    "id": "Ethernet1",
                    "interface-ref": { "config": { "interface": "Ethernet1", "subinterface": 0 } },
                    "ingress-acl-sets": {
                        "ingress-acl-set": [
                            { "set-name": "EDGE_V4", "type": "ACL_IPV4" },
                            { "set-name": "EDGE_V6", "type": "ACL_IPV6" }
                        ]
                    },
                    "egress-acl-sets": {
                        "egress-acl-set": [
                            { "set-name": "EDGE_V4", "type": "ACL_IPV4" },
                            { "set-name": "EDGE_V6", "type": "ACL_IPV6" }
                        ]
                    }
                }]
            }
        },
        "routing-policy": {
            "defined-sets": {
                "prefix-sets": {
                    "prefix-set": [{
                        "name": "CORP_PFX",
                        "prefixes": {
                            "prefix": [
                                { "ip-prefix": "10.0.0.0/16", "masklength-range": "24..32" },
                                { "ip-prefix": "192.0.2.0/24", "masklength-range": "exact" }
                            ]
                        }
                    }]
                },
                "bgp-defined-sets": {
                    "community-sets": {
                        "community-set": [{ "community-set-name": "GOLD", "config": { "community-set-name": "GOLD", "community-member": ["65001:100"] } }]
                    },
                    "ext-community-sets": {
                        "ext-community-set": [{ "ext-community-set-name": "RT_100", "config": { "ext-community-set-name": "RT_100", "ext-community-member": ["route-target:65001:100"] } }]
                    },
                    "as-path-sets": {
                        "as-path-set": [{ "as-path-set-name": "UPSTREAM_AS", "config": { "as-path-set-name": "UPSTREAM_AS", "as-path-set-member": ["^65000_"] } }]
                    }
                }
            },
            "policy-definitions": {
                "policy-definition": [
                    {
                        "name": "SPINE_IN",
                        "statements": {
                            "statement": [
                                {
                                    "name": "accept-corp",
                                    "conditions": {
                                        "match-prefix-set": { "config": { "prefix-set": "CORP_PFX" } },
                                        "bgp-conditions": {
                                            "config": { "match-community-set": { "community-set": "GOLD" }, "match-as-path-set": { "as-path-set": "UPSTREAM_AS" } }
                                        }
                                    },
                                    "actions": {
                                        "config": { "policy-result": "ACCEPT_ROUTE" },
                                        "bgp-actions": {
                                            "config": { "set-local-pref": 250, "set-med": 50, "set-route-origin": "IGP", "set-next-hop": "10.0.0.2" },
                                            "set-as-path-prepend": { "config": { "asn": 65001, "repeat-n": 2 } },
                                            "set-community": { "config": { "options": "ADD" }, "inline": { "config": { "communities": ["65001:200"] } } }
                                        }
                                    }
                                },
                                {
                                    "name": "replace-comm",
                                    "actions": {
                                        "config": { "policy-result": "ACCEPT_ROUTE" },
                                        "bgp-actions": {
                                            "config": { "set-route-origin": "EGP" },
                                            "set-community": { "config": { "options": "REPLACE" }, "inline": { "config": { "communities": ["65001:300"] } } }
                                        }
                                    }
                                },
                                {
                                    "name": "remove-comm",
                                    "actions": {
                                        "config": { "policy-result": "REJECT_ROUTE" },
                                        "bgp-actions": {
                                            "config": { "set-route-origin": "INCOMPLETE" },
                                            "set-community": { "config": { "options": "REMOVE" }, "inline": { "config": { "communities": ["65001:100"] } } }
                                        }
                                    }
                                }
                            ]
                        }
                    },
                    {
                        "name": "SPINE_OUT",
                        "statements": {
                            "statement": [{ "name": "allow-all", "actions": { "config": { "policy-result": "ACCEPT_ROUTE" } } }]
                        }
                    }
                ]
            }
        }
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

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_minesweeper_wave3_suite_check(_scenario_name: &str) {
    use hier_config_dataplane::minesweeper::{
        AUTO_AS_PLACEHOLDER, AsExpr, BgpSessionContext, PolicyEvalOptions, PolicyVendorSemantics,
        RoutePolicyDirection as MsDir, SearchRoutePolicyQuery, StatementExtension, Uint32Op,
        compare_peer_group_policies, compare_peer_group_policies_with_options,
        compare_route_policies_with_options, search_route_policy_with_options,
    };
    use hier_config_ir::{BgpPeerGroup, BgpProcess, RoutePolicy, RoutePolicyStatement};

    let make_pol = |name: &str, stmts: Vec<RoutePolicyStatement>| RoutePolicy {
        name: name.to_string(),
        statements: stmts,
    };

    // #10108: AutoAs outbound, inbound peer-group remote_as, and fallback without BGP process
    let mut cfg = NeutralConfig::default();
    let mut s_auto = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s_auto.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
    cfg.policy_mut().route_policies.insert(
        "AUTO_PREPEND".into(),
        make_pol("AUTO_PREPEND", vec![s_auto]),
    );

    let out_opts = PolicyEvalOptions::new().with_session_context(
        BgpSessionContext::new(MsDir::Out)
            .with_local_as(65_010)
            .with_remote_as(65_200),
    );
    let out_c = BgpRouteConstraints::new().with_as_path_prefix(vec![65_010]);
    let w_out = search_route_policy_with_options(
        &cfg,
        "AUTO_PREPEND",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_c),
        &out_opts,
    )
    .expect("outbound AutoAs witness");
    assert_eq!(
        w_out.output_route.expect("out").as_path.first().copied(),
        Some(65_010)
    );
    assert!(
        SearchRoutePolicyQuery::new(
            "AUTO_PREPEND",
            BgpRouteConstraints::new(),
            RoutePolicyAction::Permit,
        )
        .with_violated_output(out_c)
        .with_eval_options(out_opts)
        .execute(&cfg)
        .is_none()
    );
    // Fallback without BGP process
    let w_fallback = search_route_policy_with_options(
        &cfg,
        "AUTO_PREPEND",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        None,
        &PolicyEvalOptions::new(),
    );
    assert!(w_fallback.is_some());

    let mut pg_a = BgpPeerGroup::new("PG_A");
    pg_a.remote_as = Some(65_100);
    pg_a.import_policy = Some("AUTO_PREPEND".into());
    pg_a.export_policy = Some("AUTO_PREPEND".into());
    let mut pg_b = BgpPeerGroup::new("PG_B");
    pg_b.remote_as = Some(65_200);
    pg_b.import_policy = Some("AUTO_PREPEND".into());
    pg_b.export_policy = Some("AUTO_PREPEND".into());
    let mut bgp = BgpProcess::new(65_001);
    bgp.peer_groups.insert("PG_A".into(), pg_a);
    bgp.peer_groups.insert("PG_B".into(), pg_b);
    cfg.routing.bgp_processes.push(bgp);

    let in_diff =
        compare_peer_group_policies(&cfg, "PG_A", "PG_B", MsDir::In).expect("inbound diverge");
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
        &BgpRouteConstraints::new(),
        &PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::junos()),
    );

    // #8853: PolicyVendorSemantics (junos ReadIntermediate vs cisco_ios ReadOriginalMatches vs ReadOriginalAll)
    let mut t10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t10.sequence = Some(10);
    t10.add_communities = vec!["65000:100".into()];
    t10.set_local_preference = Some(150);
    t10.continue_seq = Some(20);
    let mut t20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t20.sequence = Some(20);
    t20.match_communities = vec!["65000:100".into()];
    t20.set_local_preference = Some(250);
    let mut t30 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t30.sequence = Some(30);
    cfg.policy_mut()
        .route_policies
        .insert("RMW_POL".into(), make_pol("RMW_POL", vec![t10, t20, t30]));

    let junos_opts = PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::junos());
    let cisco_opts =
        PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::cisco_ios());
    let lp250 = BgpRouteConstraints::new().with_local_preference(250..=250);
    assert!(
        SearchRoutePolicyQuery::new(
            "RMW_POL",
            BgpRouteConstraints::new(),
            RoutePolicyAction::Permit,
        )
        .with_violated_output(lp250.clone())
        .with_eval_options(junos_opts.clone())
        .execute(&cfg)
        .is_none()
    );
    let cisco_cex = SearchRoutePolicyQuery::new(
        "RMW_POL",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(lp250)
    .with_eval_options(cisco_opts.clone())
    .execute(&cfg)
    .expect("cisco_ios counterexample");
    assert_eq!(cisco_cex.output_route.expect("out").local_preference, 150);
    assert!(
        compare_route_policies_with_options(
            &cfg,
            "RMW_POL",
            "RMW_POL",
            &BgpRouteConstraints::new(),
            &junos_opts,
            &cisco_opts,
        )
        .is_some()
    );

    let mut a10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    a10.sequence = Some(10);
    a10.add_communities = vec!["65000:100".into()];
    a10.continue_seq = Some(20);
    let mut a20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    a20.sequence = Some(20);
    a20.add_communities = vec!["65000:200".into()];
    cfg.policy_mut()
        .route_policies
        .insert("ADD_CHAIN".into(), make_pol("ADD_CHAIN", vec![a10, a20]));
    let chain_base = PolicyEvalOptions::new()
        .with_statement_extension(
            "ADD_CHAIN",
            0,
            StatementExtension::new().with_med_op(Uint32Op::Add(20)),
        )
        .with_statement_extension(
            "ADD_CHAIN",
            1,
            StatementExtension::new().with_med_op(Uint32Op::Add(30)),
        );
    let chain_diff = compare_route_policies_with_options(
        &cfg,
        "ADD_CHAIN",
        "ADD_CHAIN",
        &BgpRouteConstraints::new(),
        &chain_base
            .clone()
            .with_vendor_semantics(PolicyVendorSemantics::ReadIntermediate),
        &chain_base.with_vendor_semantics(PolicyVendorSemantics::ReadOriginalAll),
    );
    assert!(chain_diff.is_some());

    // #8173: as-path-prepend literal, AsExpr::LastAs, long regex prefix-stripping, upper-bound violation
    let mut lit_s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    lit_s.set_as_path_prepend = vec![65_001, 65_001];
    cfg.policy_mut()
        .route_policies
        .insert("PREPEND_2X".into(), make_pol("PREPEND_2X", vec![lit_s]));
    cfg.policy_mut().route_policies.insert(
        "POL_LAST_AS".into(),
        make_pol(
            "POL_LAST_AS",
            vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        ),
    );
    let long_re =
        BgpRouteConstraints::new().with_as_path_regex("^65001 65001 65002 65003 65004 65005$");
    let w_re = search_route_policy_with_options(
        &cfg,
        "PREPEND_2X",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&long_re),
        &PolicyEvalOptions::new(),
    )
    .expect("long regex witness");
    assert_eq!(
        w_re.input_route.as_path,
        vec![65_002, 65_003, 65_004, 65_005]
    );
    let len_cex = SearchRoutePolicyQuery::new(
        "PREPEND_2X",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(BgpRouteConstraints::new().with_as_path_length(0..=5))
    .execute(&cfg)
    .expect("length upper-bound violation");
    assert!(len_cex.output_route.expect("out").as_path.len() >= 6);

    let opts_last = PolicyEvalOptions::new().with_statement_extension(
        "POL_LAST_AS",
        0,
        StatementExtension::new().with_as_path_prepend(vec![AsExpr::LastAs, AsExpr::LastAs]),
    );
    assert!(
        compare_route_policies_with_options(
            &cfg,
            "POL_LAST_AS",
            "PREPEND_2X",
            &BgpRouteConstraints::new(),
            &opts_last,
            &PolicyEvalOptions::new(),
        )
        .is_some()
    );
    assert!(
        compare_route_policies_with_options(
            &cfg,
            "POL_LAST_AS",
            "PREPEND_2X",
            &BgpRouteConstraints::new().with_as_path_regex("^65001$"),
            &opts_last,
            &PolicyEvalOptions::new(),
        )
        .is_none()
    );

    // #8172: Relative Uint32Op Add/Subtract/Set on LP and MED
    cfg.policy_mut().route_policies.insert(
        "REL_ARITH".into(),
        make_pol(
            "REL_ARITH",
            vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        ),
    );
    let rel_opts = PolicyEvalOptions::new().with_statement_extension(
        "REL_ARITH",
        0,
        StatementExtension::new()
            .with_local_preference_op(Uint32Op::Add(50))
            .with_med_op(Uint32Op::Subtract(20)),
    );
    let target = BgpRouteConstraints::new()
        .with_local_preference(200..=210)
        .with_med(30..=40);
    let w_rel = search_route_policy_with_options(
        &cfg,
        "REL_ARITH",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&target),
        &rel_opts,
    )
    .expect("relative arithmetic witness");
    let out_rel = w_rel.output_route.expect("out");
    assert_eq!(
        out_rel.local_preference,
        w_rel.input_route.local_preference + 50
    );
    assert_eq!(out_rel.med, w_rel.input_route.med - 20);
    assert!(
        search_route_policy_with_options(
            &cfg,
            "REL_ARITH",
            &BgpRouteConstraints::new(),
            RoutePolicyAction::Permit,
            Some(&BgpRouteConstraints::new().with_local_preference(0..=49)),
            &rel_opts,
        )
        .is_none()
    );
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_igp_wave2_suite_check(_scenario_name: &str) {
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
        DEFAULT_VRF, EigrpKValues, EigrpNetwork, EigrpProcess, NeutralInterface,
        OspfAdvancedConfig, OspfArea, OspfNetwork, OspfProcess, RipProcess, StaticRoute,
        StaticRouteNextHop, ospf_advanced_key,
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
    assert_eq!(neg.tx_local_to_remote_ms, 100);
    assert_eq!(neg.tx_remote_to_local_ms, 200);
    assert_eq!(neg.local_detect_time_ms, 600);
    assert_eq!(neg.remote_detect_time_ms, 500);
    assert!(neg.echo_enabled);
    assert_eq!(
        negotiate_bfd_session(
            BfdTimers::new(0, 50, 3, false),
            BfdProtocolBinding::Ospf,
            None,
            BfdTimers::default(),
            BfdProtocolBinding::Ospf,
            None,
        ),
        Err(BfdCompatibilityError::InvalidLocalTimers)
    );
    assert_eq!(
        negotiate_bfd_session(
            BfdTimers::default(),
            BfdProtocolBinding::Ospf,
            None,
            BfdTimers::new(50, 0, 3, false),
            BfdProtocolBinding::Ospf,
            None,
        ),
        Err(BfdCompatibilityError::InvalidRemoteTimers)
    );
    assert_eq!(
        negotiate_bfd_session(
            BfdTimers::default(),
            BfdProtocolBinding::Ospf,
            None,
            BfdTimers::default(),
            BfdProtocolBinding::Eigrp,
            None,
        ),
        Err(BfdCompatibilityError::ProtocolBindingMismatch)
    );
    assert_eq!(
        negotiate_bfd_session(
            BfdTimers::default(),
            BfdProtocolBinding::Isis,
            Some("k1"),
            BfdTimers::default(),
            BfdProtocolBinding::Isis,
            Some("k2"),
        ),
        Err(BfdCompatibilityError::AuthenticationMismatch)
    );

    // #2070: EIGRP metric match & source-protocol
    let ext_route = EigrpRouteEntry {
        prefix: IpPrefix::V4("10.50.0.0/24".parse().expect("v4")),
        is_external: true,
        admin_distance: 170,
        min_bw_kbps: 100_000,
        total_delay_tens_usec: 100,
        metric: 51_200,
        egress_iface: Some("Gig0/0".into()),
        next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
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
    assert!(exact.matches(51_200, false));
    assert!(!exact.matches(51_201, false));
    let low_dev = EigrpMetricMatch::with_deviation(10, 50, false);
    assert!(low_dev.matches(0, false));
    assert!(!low_dev.matches(61, false));

    // #1946: EIGRP K1-K6 composite metrics & live neighbor K-value mismatch
    assert_eq!(
        eigrp_composite_metric(100_000, 100, EigrpKValues::default()),
        51_200
    );
    assert_eq!(
        eigrp_composite_metric_full(100_000, 100, 128, 200, EigrpKValues::new(1, 1, 1, 1, 255)),
        64_768
    );
    let w0 =
        eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, EigrpKValues::default(), 0);
    let w2 =
        eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, EigrpKValues::default(), 2);
    assert_eq!(w2 - w0, 1_000);
    assert!(eigrp_k_values_compatible(
        EigrpKValues::default(),
        0,
        EigrpKValues::default(),
        0
    ));
    assert!(!eigrp_k_values_compatible(
        EigrpKValues::default(),
        0,
        EigrpKValues::default(),
        1
    ));

    let mk_if = |name: &str, cidr: &str| {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(cidr.parse().expect("v4"));
        iface
    };
    let mut e_r1 = NeutralConfig::new();
    e_r1.system.hostname = Some("r1".into());
    e_r1.interfaces
        .insert("Gig0/0".into(), mk_if("Gig0/0", "192.0.2.1/30"));
    let mut e1 = EigrpProcess::new(100);
    e1.k_values = EigrpKValues::new(1, 1, 1, 0, 0);
    e1.networks
        .push(EigrpNetwork::new("192.0.2.0/30".parse().expect("v4")));
    e_r1.routing.eigrp_processes.push(e1);
    let mut e_r2 = NeutralConfig::new();
    e_r2.system.hostname = Some("r2".into());
    e_r2.interfaces
        .insert("Gig0/0".into(), mk_if("Gig0/0", "192.0.2.2/30"));
    let mut e2 = EigrpProcess::new(100);
    e2.networks
        .push(EigrpNetwork::new("192.0.2.0/30".parse().expect("v4")));
    e_r2.routing.eigrp_processes.push(e2);
    let e_snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(e_r1))
        .with_device("r2", NeutralDeviceConfig::from_model(e_r2));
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
    assert_eq!(
        effective_ospf_max_metric_hop_cost(plain, true, false, false, 10),
        10
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(plain, false, false, false, 10),
        OSPF_MAX_METRIC_COST
    );
    let with_sum = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: true,
        summary_lsa_cost: Some(OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT),
        external_lsa_cost: Some(100_000),
    };
    assert_eq!(
        effective_ospf_max_metric_hop_cost(with_sum, true, false, false, 10),
        OSPF_MAX_METRIC_COST
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(with_sum, false, true, false, 10),
        OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(with_sum, false, false, true, 10),
        100_000
    );

    let mk_ospf = |name: &str, rid: Ipv4Addr, links: &[(&str, &str)], max_m: bool| {
        let mut dev = NeutralConfig::new();
        dev.system.hostname = Some(name.into());
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(rid);
        ospf.areas.insert(
            0,
            OspfArea {
                id: 0,
                stub: false,
                nssa: false,
            },
        );
        for &(ifn, cidr) in links {
            dev.interfaces.insert(ifn.into(), mk_if(ifn, cidr));
            ospf.networks.push(OspfNetwork {
                prefix: cidr.parse().expect("v4"),
                area: 0,
            });
        }
        if max_m {
            ospf.advanced = Some(Box::new(OspfAdvancedConfig {
                max_metric_router_lsa: true,
                ..OspfAdvancedConfig::default()
            }));
        }
        dev.routing.ospf_processes.push(ospf);
        dev
    };
    let ospf_snap = NetworkSnapshot::new()
        .with_device(
            "r1",
            NeutralDeviceConfig::from_model(mk_ospf(
                "r1",
                Ipv4Addr::new(10, 1, 1, 1),
                &[("Gig0/0", "192.0.2.1/30")],
                false,
            )),
        )
        .with_device(
            "r2",
            NeutralDeviceConfig::from_model(mk_ospf(
                "r2",
                Ipv4Addr::new(10, 2, 2, 2),
                &[
                    ("Loopback0", "10.2.2.2/32"),
                    ("Gig0/0", "192.0.2.2/30"),
                    ("Gig0/1", "192.0.2.5/30"),
                ],
                true,
            )),
        )
        .with_device(
            "r3",
            NeutralDeviceConfig::from_model(mk_ospf(
                "r3",
                Ipv4Addr::new(10, 3, 3, 3),
                &[("Gig0/0", "192.0.2.6/30"), ("Gig0/1", "192.0.2.9/30")],
                true,
            )),
        )
        .with_device(
            "r4",
            NeutralDeviceConfig::from_model(mk_ospf(
                "r4",
                Ipv4Addr::new(10, 4, 4, 4),
                &[("Loopback0", "10.4.4.4/32"), ("Gig0/0", "192.0.2.10/30")],
                false,
            )),
        );
    let ospf_dp = Dataplane::from_snapshot(&ospf_snap);
    let r1_rib = ospf_dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    assert!(
        r1_rib.routes()[&IpPrefix::V4("10.2.2.2/32".parse().expect("v4"))][0].metric
            < OSPF_MAX_METRIC_COST
    );
    assert!(
        r1_rib.routes()[&IpPrefix::V4("10.4.4.4/32".parse().expect("v4"))][0].metric
            >= OSPF_MAX_METRIC_COST * 2
    );

    // #7280 & #936: RIP network matching & default-metric redistribution
    assert_eq!(rip_redistribution_seed_hops(None), Some(0));
    assert_eq!(rip_redistribution_seed_hops(Some(5)), Some(4));
    assert_eq!(rip_redistribution_seed_hops(Some(16)), None);
    assert_eq!(rip_redistribution_seed_hops(Some(0)), None);

    let mut rip_r1 = NeutralConfig::new();
    rip_r1.system.hostname = Some("r1".into());
    let mut g0 = mk_if("Gig0/0", "10.1.12.1/30");
    g0.l3_mut()
        .ipv4_addresses
        .push("172.16.5.1/24".parse().expect("v4"));
    rip_r1.interfaces.insert("Gig0/0".into(), g0);
    rip_r1
        .interfaces
        .insert("Loopback0".into(), mk_if("Loopback0", "10.9.9.1/32"));
    rip_r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.into(),
        prefix: IpPrefix::V4("198.51.100.0/24".parse().expect("v4")),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut rip1 = RipProcess::new();
    rip1.networks.push("10.0.0.0/8".parse().expect("v4"));
    rip1.passive_interfaces.insert("Loopback0".into());
    rip1.redistribute_static = true;
    rip_r1.routing.rip_processes.push(rip1.clone());
    assert_eq!(
        rip_matching_interfaces(&rip_r1, &rip1),
        vec!["Gig0/0", "Loopback0"]
    );

    let mut rip_r2 = NeutralConfig::new();
    rip_r2.system.hostname = Some("r2".into());
    rip_r2
        .interfaces
        .insert("Gig0/0".into(), mk_if("Gig0/0", "10.1.12.2/30"));
    let mut rip2 = RipProcess::new();
    rip2.networks.push("10.1.12.0/24".parse().expect("v4"));
    rip_r2.routing.rip_processes.push(rip2);

    let rip_snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(rip_r1))
        .with_device("r2", NeutralDeviceConfig::from_model(rip_r2));
    let rip_topo = rip_snap.synthesize();
    let rip_dp = Dataplane::from_snapshot(&rip_snap);
    let mut ribs = BTreeMap::new();
    for dev in ["r1", "r2"] {
        let mut by_vrf = BTreeMap::new();
        if let Some(vr) = rip_dp.vrf_rib(dev, DEFAULT_VRF) {
            by_vrf.insert(DEFAULT_VRF.to_string(), vr.clone());
        }
        ribs.insert(dev.to_string(), by_vrf);
    }
    let mut def_metrics = BTreeMap::new();
    def_metrics.insert(("r1".to_string(), DEFAULT_VRF.to_string()), 5_u32);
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
    let peer_rip_table = &tables[&("r2".to_string(), DEFAULT_VRF.to_string())];
    assert_eq!(
        peer_rip_table[&IpPrefix::V4("198.51.100.0/24".parse().expect("v4"))][0].hops,
        5
    );
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_dataplane_wave2_security_suite_check(_scenario_name: &str) {
    use hier_config_dataplane::acl::{compile_acl_to_bdds_for_interface, test_filter_on_interface};
    use hier_config_dataplane::firewall::{ZonePolicyBddCache, ZonePolicyIndex, build_return_flow};
    use hier_config_dataplane::header_space::HeaderSpace;
    use hier_config_dataplane::symbolic::{
        PathConstraints, is_singleton_flow, select_representative_flow,
    };
    use hier_config_dataplane::traceroute::{TraceHopStep, UrpfConfig, UrpfMode};
    use hier_config_ir::firewall::{FilterInterfaceMatch, InterfaceFilterContext};
    use hier_config_ir::{
        AclLine, DEFAULT_VRF, IpAccessList, NatDirection, NatKind, NatRule, NeutralInterface,
        SecurityZone, StaticRoute, StaticRouteNextHop, TcpFlags as IrTcpFlags, ZonePolicyRule,
    };

    let mk_if = |name: &str, cidr: &str| {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(cidr.parse().expect("v4"));
        iface
    };
    let tcp_syn = |src: Ipv4Addr, dst: Ipv4Addr, sp: u16, dp: u16| Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port: sp,
        dst_port: dp,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };

    // 1. #8859 & #8904: Bidirectional trace with DNAT + SNAT and TCP SYN -> SYN-ACK/ACK established ACL
    let mut fw = NeutralConfig::new();
    fw.interfaces
        .insert("eth0".into(), mk_if("eth0", "10.0.1.1/24"));
    let mut fw_e1 = mk_if("eth1", "192.168.10.1/24");
    fw_e1.security_mut().ingress_ipv4_acl = Some("ESTABLISHED_ONLY".into());
    fw.interfaces.insert("eth1".into(), fw_e1);
    fw.security_mut().ipv4_acls.insert(
        "ESTABLISHED_ONLY".into(),
        IpAccessList {
            name: "ESTABLISHED_ONLY".into(),
            lines: vec![
                AclLine {
                    name: Some("allow-syn-ack".into()),
                    sequence: Some(10),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    tcp_flags: Some(IrTcpFlags::require_all(IrTcpFlags::ACK)),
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
                    name: Some("deny-rest".into()),
                    sequence: Some(20),
                    action: AclAction::Deny,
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
        },
    );
    fw.security_mut().security_zones.insert(
        "trust".into(),
        SecurityZone::new("trust").with_interface("eth0"),
    );
    fw.security_mut().security_zones.insert(
        "dmz".into(),
        SecurityZone::new("dmz").with_interface("eth1"),
    );
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-vip", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("dmz")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(8443))
            .with_stateful(true),
    ));
    fw.security_mut().nat_rules.push(NatRule {
        name: "dnat-vip".into(),
        vrf: None,
        interface: Some("eth0".into()),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_prefix: Some(IpPrefix::V4("203.0.113.10/32".parse().expect("v4"))),
        match_acl: None,
        translated_prefix: Some(IpPrefix::V4("192.168.10.20/32".parse().expect("v4"))),
        pool_name: None,
        ip_protocol: Some(6),
        match_port: Some(443),
        translated_port: Some(8443),
        overload: false,
        match_route_map: None,
        reversible: false,
    });
    fw.security_mut().nat_rules.push(NatRule {
        name: "snat-dmz".into(),
        vrf: None,
        interface: Some("eth1".into()),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_prefix: Some(IpPrefix::V4("10.0.1.0/24".parse().expect("v4"))),
        match_acl: None,
        translated_prefix: Some(IpPrefix::V4("192.168.10.1/32".parse().expect("v4"))),
        pool_name: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        overload: true,
        match_route_map: None,
        reversible: false,
    });
    let client = HostEndpoint::new("client", "eth0")
        .with_ipv4("10.0.1.10/24".parse().expect("v4"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 1, 1));
    let server = HostEndpoint::new("server", "eth0")
        .with_ipv4("192.168.10.20/24".parse().expect("v4"))
        .with_gateway_ipv4(Ipv4Addr::new(192, 168, 10, 1));
    let nat_snap = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(client)
        .with_host(server);
    let nat_dp = Dataplane::from_snapshot(&nat_snap);
    let nat_engine = TracerouteEngine::new(&nat_dp);
    let syn_flow = tcp_syn(
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(203, 0, 113, 10),
        50000,
        443,
    );
    let bidir =
        nat_engine.trace_bidirectional(&StartLocation::node_vrf("client", DEFAULT_VRF), syn_flow);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(bidir[0].reverse_flow.is_some());
    assert!(
        bidir[0]
            .reverse_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
    let ret = build_return_flow(syn_flow);
    assert_eq!(ret.src_ip, syn_flow.dst_ip);

    // 2. #8078 (Strict & Loose uRPF), #7884 (with_ignore_filters FilterSkipped), #2292 (trace_with_optional_src)
    let mut r1 = NeutralConfig::new();
    let mut r1_e0 = mk_if("eth0", "10.0.1.1/24");
    r1_e0.security_mut().ingress_ipv4_acl = Some("DENY_ALL".into());
    r1.interfaces.insert("eth0".into(), r1_e0);
    r1.interfaces
        .insert("eth1".into(), mk_if("eth1", "10.0.2.1/24"));
    r1.interfaces
        .insert("Loopback0".into(), mk_if("Loopback0", "10.255.0.1/32"));
    r1.security_mut().ipv4_acls.insert(
        "DENY_ALL".into(),
        IpAccessList {
            name: "DENY_ALL".into(),
            lines: vec![AclLine {
                name: Some("deny".into()),
                sequence: Some(10),
                action: AclAction::Deny,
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
            }],
        },
    );
    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.into(),
        prefix: IpPrefix::V4("198.51.100.0/24".parse().expect("v4")),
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
    let mut r2 = NeutralConfig::new();
    r2.interfaces
        .insert("eth0".into(), mk_if("eth0", "10.0.2.2/24"));
    r2.interfaces
        .insert("Loopback0".into(), mk_if("Loopback0", "198.51.100.50/24"));
    let urpf_snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));
    let urpf_dp = Dataplane::from_snapshot(&urpf_snap);
    let strict_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Strict);
    let loose_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Loose);
    let spoof_start = StartLocation::interface("r1", "eth0");
    let spoof_flow = tcp_syn(
        Ipv4Addr::new(10, 0, 2, 99),
        Ipv4Addr::new(198, 51, 100, 50),
        40000,
        443,
    );
    let strict_traces = TracerouteEngine::new(&urpf_dp)
        .with_ignore_filters(true)
        .with_urpf(&strict_cfg)
        .trace(&spoof_start, spoof_flow);
    assert!(
        strict_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::DeniedIn)
    );
    let loose_traces = TracerouteEngine::new(&urpf_dp)
        .with_ignore_filters(true)
        .with_urpf(&loose_cfg)
        .trace(&spoof_start, spoof_flow);
    assert!(
        loose_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert!(loose_traces.iter().any(|t| {
        t.hops.iter().any(|h| {
            h.steps
                .iter()
                .any(|s| matches!(s, TraceHopStep::FilterSkipped { .. }))
        })
    }));
    let mut arena = BddArena::new();
    let sym_strict = SymbolicReachabilityEngine::new(&urpf_dp)
        .with_ignore_filters(true)
        .with_urpf(&strict_cfg)
        .reachability(&mut arena, &spoof_start, BddArena::TRUE)
        .expect("symbolic strict uRPF");
    assert!(!sym_strict.bdd_for(FlowDisposition::DeniedIn).is_false());
    let sym_loose = SymbolicReachabilityEngine::new(&urpf_dp)
        .with_ignore_filters(true)
        .with_urpf(&loose_cfg)
        .reachability(&mut arena, &spoof_start, BddArena::TRUE)
        .expect("symbolic loose uRPF");
    assert!(!sym_loose.bdd_for(FlowDisposition::Accepted).is_false());

    // #2292: trace_with_optional_src(None, ...) infers egress IP
    let (resolved_src, opt_traces) = TracerouteEngine::new(&urpf_dp).trace_with_optional_src(
        &StartLocation::node_vrf("r1", DEFAULT_VRF),
        None,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)),
        6,
        40000,
        443,
    );
    assert!(resolved_src.is_some());
    assert!(
        opt_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );

    // 3. #6186: InterfaceFilterContext concrete & symbolic
    let mut jr = NeutralConfig::new();
    let mut ge0 = mk_if("ge-0/0/0.0", "10.0.0.1/24");
    ge0.security_mut().ingress_ipv4_acl = Some("PROTECT_RE".into());
    let mut ge1 = mk_if("ge-0/0/1.0", "10.0.1.1/24");
    ge1.security_mut().ingress_ipv4_acl = Some("PROTECT_RE".into());
    jr.interfaces.insert("ge-0/0/0.0".into(), ge0);
    jr.interfaces.insert("ge-0/0/1.0".into(), ge1);
    jr.interfaces
        .insert("lo0.0".into(), mk_if("lo0.0", "192.0.2.1/32"));
    let protect_acl = IpAccessList {
        name: "PROTECT_RE".into(),
        lines: vec![
            AclLine {
                name: Some("allow-ssh".into()),
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: vec![PortRange::single(22)],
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
                name: Some("deny-all".into()),
                sequence: Some(20),
                action: AclAction::Deny,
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
    let ssh = tcp_syn(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        45000,
        22,
    );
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
    let jr_snap = NetworkSnapshot::new().with_device("jr1", NeutralDeviceConfig::from_model(jr));
    let jr_dp = Dataplane::from_snapshot(&jr_snap);
    let jr_tr = TracerouteEngine::new(&jr_dp)
        .with_interface_filter_context(&if_ctx)
        .trace(&StartLocation::interface("jr1", "ge-0/0/0.0"), ssh);
    assert!(
        jr_tr
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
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
    let req_fw = PathConstraints::new().with_required_transit_node("fw");
    let forbid_fw = PathConstraints::new().with_forbidden_transit_node("fw");
    let sym_req = SymbolicReachabilityEngine::new(&nat_dp)
        .with_path_constraints(&req_fw)
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("client", DEFAULT_VRF),
            BddArena::TRUE,
        )
        .expect("path constraints required");
    assert!(!sym_req.bdd_for(FlowDisposition::Accepted).is_false());
    let sym_forbid = SymbolicReachabilityEngine::new(&nat_dp)
        .with_path_constraints(&forbid_fw)
        .reachability(
            &mut arena,
            &StartLocation::node_vrf("client", DEFAULT_VRF),
            BddArena::TRUE,
        )
        .expect("path constraints forbidden");
    let dst_server = HeaderSpace::encode_dst_ipv4_prefix(
        &mut arena,
        HsIpv4Prefix::new(Ipv4Addr::new(192, 168, 10, 20), 32).expect("v4"),
    )
    .expect("dst");
    let acc_forbid = arena
        .and(sym_forbid.bdd_for(FlowDisposition::Accepted), dst_server)
        .expect("and");
    assert!(acc_forbid.is_false());

    let pref_tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("tcp");
    let pref_443 =
        HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(443)).expect("443");
    let witness = sym_req
        .witness_with_preferences(&mut arena, FlowDisposition::Accepted, &[pref_tcp, pref_443])
        .expect("witness_with_preferences");
    assert!(witness.is_some());
    let v0 = arena.literal(0, true).expect("v0");
    let v1 = arena.literal(1, false).expect("v1");
    let v2 = arena.literal(2, true).expect("v2");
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
    .expect("select_representative_flow");

    // 5. #8764: Large zone-count ZonePolicyIndex & ZonePolicyBddCache linear scaling
    let mut big_fw = NeutralConfig::new();
    for i in 0..48_u16 {
        let zname = format!("zone_{i}");
        let ifname = format!("eth{i}");
        let mut iface = NeutralInterface::new(&ifname);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(format!("10.{}.0.1/24", i + 1).parse().expect("v4"));
        big_fw.interfaces.insert(ifname.clone(), iface);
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
    assert_eq!(idx.interface_zone("eth0"), Some("zone_0"));
    assert_eq!(idx.interface_zone("eth47"), Some("zone_47"));
    let mut cache = ZonePolicyBddCache::new();
    let compiled = idx
        .compile_zone_policy_cached(&mut arena, &big_fw, "zone_0", "zone_1", None, &mut cache)
        .expect("zone cache compile");
    assert!(!compiled.permit_bdd.is_false());
    let denied = idx
        .compile_zone_policy_cached(&mut arena, &big_fw, "zone_1", "zone_2", None, &mut cache)
        .expect("zone cache default deny");
    assert!(denied.permit_bdd.is_false());
    assert!(denied.deny_bdd.is_true());
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn run_questions_wave3_suite_check(_scenario_name: &str) {
    use hier_config_ir::{
        AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, IpAccessList, NeutralInterface,
        ResidualConfig, StaticRoute, StaticRouteNextHop, StructureId, StructureRef, TunnelConfig,
    };

    let mk_if = |name: &str, ip: Ipv4Addr, plen: u8| {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(ip, plen).expect("v4"));
        iface
    };

    // #5147: DestinationReachabilityQuestion allowlist complement (compliant & violation)
    let mut d_r1 = NeutralConfig::new();
    d_r1.system.hostname = Some("r1".into());
    d_r1.interfaces.insert(
        "GigabitEthernet0/0".into(),
        mk_if("GigabitEthernet0/0", Ipv4Addr::new(10, 0, 0, 1), 30),
    );
    d_r1.interfaces.insert(
        "Loopback0".into(),
        mk_if("Loopback0", Ipv4Addr::new(10, 10, 0, 1), 24),
    );
    d_r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.into(),
        prefix: IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 20, 0, 10), 32).expect("v4")),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut d_r2 = NeutralConfig::new();
    d_r2.system.hostname = Some("r2".into());
    let mut d_r2_g0 = mk_if("GigabitEthernet0/0", Ipv4Addr::new(10, 0, 0, 2), 30);
    d_r2_g0.security_mut().ingress_ipv4_acl = Some("PROTECT_APP".into());
    d_r2.interfaces.insert("GigabitEthernet0/0".into(), d_r2_g0);
    d_r2.interfaces.insert(
        "Loopback0".into(),
        mk_if("Loopback0", Ipv4Addr::new(10, 20, 0, 10), 32),
    );
    d_r2.security_mut().ipv4_acls.insert(
        "PROTECT_APP".into(),
        IpAccessList {
            name: "PROTECT_APP".into(),
            lines: vec![
                AclLine {
                    sequence: Some(10),
                    name: Some("allow-https".into()),
                    action: AclAction::Permit,
                    protocol: IpProtocol::Tcp,
                    src_prefix: Some(Ipv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 24).expect("v4")),
                    dst_prefix: Some(
                        Ipv4Prefix::new(Ipv4Addr::new(10, 20, 0, 10), 32).expect("v4"),
                    ),
                    src_ports: Vec::new(),
                    dst_ports: vec![PortRange::single(443)],
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    icmp_type: None,
                    icmp_code: None,
                    tcp_flags: None,
                    log: false,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
                AclLine {
                    sequence: Some(20),
                    name: Some("deny-all".into()),
                    action: AclAction::Deny,
                    protocol: IpProtocol::Any,
                    src_prefix: None,
                    dst_prefix: None,
                    src_ports: Vec::new(),
                    dst_ports: Vec::new(),
                    src_object_group: None,
                    dst_object_group: None,
                    service_object_group: None,
                    icmp_type: None,
                    icmp_code: None,
                    tcp_flags: None,
                    log: false,
                    dscps: Vec::new(),
                    ttl: None,
                    tracked: false,
                    interface_match: None,
                },
            ],
        },
    );
    let d_snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(d_r1))
        .with_device("r2", NeutralDeviceConfig::from_model(d_r2));
    let d_dp = Dataplane::from_snapshot(&d_snap);
    let mut target = HeaderConstraint::ipv4();
    target
        .dst_prefixes
        .push(hier_config_dataplane::header_space::IpPrefix::V4(
            HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 10), 32).expect("v4"),
        ));
    let mut allowed_https = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(443));
    allowed_https
        .src_prefixes
        .push(hier_config_dataplane::header_space::IpPrefix::V4(
            HsIpv4Prefix::new(Ipv4Addr::new(10, 10, 0, 0), 24).expect("v4"),
        ));
    allowed_https
        .dst_prefixes
        .push(hier_config_dataplane::header_space::IpPrefix::V4(
            HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 10), 32).expect("v4"),
        ));
    let compliant_q = DestinationReachabilityQuestion::new(target.clone())
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_allowed_flow(allowed_https);
    assert!(compliant_q.is_compliant(&d_dp).expect("compliant"));
    let violation_q = DestinationReachabilityQuestion::new(target)
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_allowed_flow(
            HeaderConstraint::ipv4()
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
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        ip_protocol: 0,
        src_port: 0,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    };
    let bad_q = TestFiltersQuestion::new(bad_flow);
    assert!(matches!(
        bad_q.validate(),
        Err(QuestionError::InvalidParameter(_))
    ));
    assert!(bad_q.execute_checked(&d_snap).is_err());
    assert!(!bad_q.execute(&d_snap).is_empty());
    for proto in [6_u8, 17_u8, 132_u8] {
        let ok_q = TestFiltersQuestion::new(Flow {
            ip_protocol: proto,
            ..bad_flow
        });
        assert!(ok_q.execute_checked(&d_snap).is_ok());
    }

    // #2719: FileParseStatusQuestion with AWS/Azure/GCP cloud loaders & SnapshotFileParseStatus
    let mut cloud_snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(NeutralConfig::new()));
    let _ = load_aws_json_into_snapshot(&mut cloud_snap, r#"{"vpcs":[]}"#);
    let _ = load_azure_json_into_snapshot(&mut cloud_snap, r#"{"vnets":[]}"#);
    let _ = load_gcp_json_into_snapshot(&mut cloud_snap, r#"{"vpcs":[]}"#);
    cloud_snap.record_file_parse_status(SnapshotFileParseStatus::passed(
        "aws/us-east-1/vpcs.json",
        "AWS",
        vec!["vpc-1".into()],
    ));
    cloud_snap.record_file_parse_status(SnapshotFileParseStatus::failed(
        "azure/bad.json",
        "AZURE",
        "unexpected EOF",
    ));
    let fps = FileParseStatusQuestion::new().execute(&cloud_snap);
    assert!(fps.len() >= 3);
    let fps_filtered = FileParseStatusQuestion::new()
        .with_nodes(vec!["vpc-1".into()])
        .execute(&cloud_snap);
    assert_eq!(fps_filtered.len(), 1);

    // #4187: BgpRibQuestion best_path indicator with ECMP
    let mut b_r1 = NeutralConfig::new();
    b_r1.system.hostname = Some("r1".into());
    b_r1.interfaces.insert(
        "Gig0/0".into(),
        mk_if("Gig0/0", Ipv4Addr::new(10, 0, 12, 1), 30),
    );
    b_r1.interfaces.insert(
        "Gig0/1".into(),
        mk_if("Gig0/1", Ipv4Addr::new(10, 0, 13, 1), 30),
    );
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp1.maximum_paths = Some(2);
    for peer_ip in [Ipv4Addr::new(10, 0, 12, 2), Ipv4Addr::new(10, 0, 13, 2)] {
        let mut n = BgpNeighbor::new(IpAddr::V4(peer_ip));
        n.remote_as = Some(65002);
        bgp1.neighbors.insert(n.peer_ip, n);
    }
    b_r1.routing.bgp_processes.push(bgp1);
    let mk_peer = |name: &str, ip: Ipv4Addr, rid: Ipv4Addr, peer: Ipv4Addr| {
        let mut c = NeutralConfig::new();
        c.system.hostname = Some(name.into());
        c.interfaces
            .insert("Gig0/0".into(), mk_if("Gig0/0", ip, 30));
        c.interfaces.insert(
            "Loopback0".into(),
            mk_if("Loopback0", Ipv4Addr::new(10, 99, 0, 1), 24),
        );
        let mut b = BgpProcess::new(65002);
        b.router_id = Some(rid);
        b.networks.push(IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 24).expect("v4"),
        ));
        let mut n = BgpNeighbor::new(IpAddr::V4(peer));
        n.remote_as = Some(65001);
        b.neighbors.insert(n.peer_ip, n);
        c.routing.bgp_processes.push(b);
        c
    };
    let b_snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(b_r1))
        .with_device(
            "r2",
            NeutralDeviceConfig::from_model(mk_peer(
                "r2",
                Ipv4Addr::new(10, 0, 12, 2),
                Ipv4Addr::new(2, 2, 2, 2),
                Ipv4Addr::new(10, 0, 12, 1),
            )),
        )
        .with_device(
            "r3",
            NeutralDeviceConfig::from_model(mk_peer(
                "r3",
                Ipv4Addr::new(10, 0, 13, 2),
                Ipv4Addr::new(3, 3, 3, 3),
                Ipv4Addr::new(10, 0, 13, 1),
            )),
        );
    let b_dp = Dataplane::from_snapshot(&b_snap);
    let b_rib = BgpRibQuestion::new()
        .with_nodes(vec!["r1".into()])
        .with_prefix(IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::new(10, 99, 0, 0), 24).expect("v4"),
        ))
        .execute(&b_dp);
    let best_true = b_rib
        .rows()
        .iter()
        .filter(|r| r.get("best_path").and_then(AnswerValue::as_bool) == Some(true))
        .count();
    let best_false = b_rib
        .rows()
        .iter()
        .filter(|r| r.get("best_path").and_then(AnswerValue::as_bool) == Some(false))
        .count();
    assert_eq!(best_true, 1);
    assert_eq!(best_false, 1);

    // #5829 (InterfacePropertiesQuestion interface_type) & #2646 (BgpPeerConfigurationQuestion local_interface)
    let mut sw = NeutralConfig::new();
    sw.system.hostname = Some("sw1".into());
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
            iface
                .l3_mut()
                .ipv4_addresses
                .push(Ipv4Prefix::new(Ipv4Addr::new(1, 1, 1, 1), 32).expect("v4"));
        } else if name == "GigabitEthernet0/0" {
            iface
                .l3_mut()
                .ipv4_addresses
                .push(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 30).expect("v4"));
        } else if name == "Tunnel0" {
            iface.tunnel = Some(Box::new(TunnelConfig::default()));
        }
        sw.interfaces.insert(name.into(), iface);
    }
    let mut sw_bgp = BgpProcess::new(65001);
    let mut exp_n = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)));
    exp_n.remote_as = Some(65001);
    exp_n.update_source = Some("Loopback0".into());
    sw_bgp.neighbors.insert(exp_n.peer_ip, exp_n);
    let mut inf_n = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    inf_n.remote_as = Some(65002);
    sw_bgp.neighbors.insert(inf_n.peer_ip, inf_n);
    sw.routing.bgp_processes.push(sw_bgp);
    let sw_snap = NetworkSnapshot::new().with_device("sw1", NeutralDeviceConfig::from_model(sw));
    let if_props = InterfacePropertiesQuestion::new().execute(&sw_snap);
    assert_eq!(if_props.len(), 11);
    let bgp_peers = BgpPeerConfigurationQuestion::new().execute(&sw_snap);
    assert_eq!(bgp_peers.len(), 2);

    // #8653: Catalyst system-cpp-* CoPP ACLs
    let mut cat = NeutralConfig::new();
    cat.system.hostname = Some("cat9300".into());
    cat.management_mut().copp.host_protect_acl_v4 = Some("system-cpp-police-data".into());
    let mut gi1 = NeutralInterface::new("GigabitEthernet1/0/1");
    gi1.security_mut().ingress_ipv4_acl = Some("MISSING_CUSTOM_ACL".into());
    cat.interfaces.insert(gi1.name.clone(), gi1);
    let cat_snap =
        NetworkSnapshot::new().with_device("cat9300", NeutralDeviceConfig::from_model(cat));
    let cat_undef = UndefinedReferencesQuestion::new().execute(&cat_snap);
    assert_eq!(cat_undef.len(), 1);
    let _ = ReferencedStructuresQuestion::new().execute(&cat_snap);
    let _ = InitIssuesQuestion::new().execute(&cat_snap);

    // #8926: F5 BIG-IP net trunk structure hygiene
    let mut tree = Tree::new(Driver::for_platform(Platform::Generic));
    let t1 = tree
        .add_child(tree.root, "net trunk /Common/trunk1 {", false, false)
        .expect("t1");
    let t1_if = tree
        .add_child(t1, "interfaces {", false, false)
        .expect("t1_if");
    tree.add_child(t1_if, "1.1", false, false).expect("1.1");
    let t2 = tree
        .add_child(tree.root, "net trunk /Common/unused_trunk {", false, false)
        .expect("t2");
    let t2_if = tree
        .add_child(t2, "interfaces {", false, false)
        .expect("t2_if");
    tree.add_child(t2_if, "1.3", false, false).expect("1.3");
    let vlan = tree
        .add_child(tree.root, "net vlan /Common/external {", false, false)
        .expect("vlan");
    let vlan_if = tree
        .add_child(vlan, "interfaces {", false, false)
        .expect("vlan_if");
    tree.add_child(vlan_if, "/Common/trunk1 {", false, false)
        .expect("ref t1");
    tree.add_child(vlan_if, "/Common/ghost_trunk {", false, false)
        .expect("ref ghost");
    tree.add_child(vlan_if, "1.4 {", false, false)
        .expect("phys 1.4");
    let mut f5_model = NeutralConfig::new();
    f5_model.system.hostname = Some("f5-lb1".into());
    let f5_snap = NetworkSnapshot::new().with_device(
        "f5-lb1",
        NeutralDeviceConfig {
            neutral: f5_model,
            vendor_ext: None,
            residual: ResidualConfig {
                source_platform: Some(Platform::Generic),
                tree: Box::new(tree),
                dormant_roots: BTreeSet::new(),
            },
            provenance: None,
        },
    );
    assert!(DefinedStructuresQuestion::new().execute(&f5_snap).len() >= 2);
    assert_eq!(UnusedStructuresQuestion::new().execute(&f5_snap).len(), 1);
    assert_eq!(
        UndefinedReferencesQuestion::new().execute(&f5_snap).len(),
        1
    );
    assert!(ReferencedStructuresQuestion::new().execute(&f5_snap).len() >= 2);
}

fn run_dataplane_fib_arena_bdd_invariants_check(_scenario_name: &str) {
    use hier_config_dataplane::fib::{
        FibAction, SharedFibCache, VrfFib, compile_device_fibs, compile_device_fibs_shared,
        compile_host_fibs, compile_host_fibs_shared,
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

    // ------------------------------------------------------------------
    // 1. VrfRib + VrfFib + SharedFibCache (IPv4 & IPv6, recursive, ECMP,
    //    discard, inter-VRF, local IP, device & host FIB compilers)
    // ------------------------------------------------------------------
    let empty_rib = VrfRib::new("empty");
    assert!(empty_rib.is_empty());
    assert_eq!(empty_rib, VrfRib::new("empty"));
    let empty_fib = VrfFib::new("empty");
    assert_eq!(empty_fib.vrf(), "empty");
    assert!(!empty_fib.has_ecmp());
    assert!(!empty_fib.has_ipv6_entries());

    let rich_ios_cfg = concat!(
        "hostname fib-r1\n",
        "vrf definition TENANT_B\n",
        " address-family ipv4\n",
        " exit-address-family\n",
        "interface GigabitEthernet0/0\n",
        " ip address 10.0.0.1 255.255.255.0\n",
        " ipv6 address 2001:db8:1::1/64\n",
        " no shutdown\n",
        "interface GigabitEthernet0/1\n",
        " ip address 10.0.1.1 255.255.255.0\n",
        " ipv6 address 2001:db8:2::1/64\n",
        " no shutdown\n",
        "ip route 10.10.0.0 255.255.0.0 10.0.0.2\n",
        "ip route 198.51.100.0 255.255.255.0 10.10.0.5\n",
        "ip route 203.0.113.0 255.255.255.0 192.168.250.1\n",
        "ip route 172.16.0.0 255.255.0.0 GigabitEthernet0/0 10.0.0.2\n",
        "ip route 172.16.0.0 255.255.0.0 GigabitEthernet0/1 10.0.1.2\n",
        "ip route 192.0.2.0 255.255.255.0 Null0\n",
        "ipv6 route 2001:db8:10::/48 2001:db8:1::2\n",
        "ipv6 route 2001:db8:20::/48 2001:db8:10::5\n",
        "ipv6 route 2001:db8:30::/48 2001:db8:1::2\n",
        "ipv6 route 2001:db8:30::/48 2001:db8:2::2\n",
        "ipv6 route 2001:db8:dead::/48 Null0\n",
    );
    let rich_tree = Tree::from_str(Platform::CiscoIos, rich_ios_cfg).expect("rich tree");
    let rich_ndc = lower_tree(&rich_tree).expect("rich ndc");
    let dev_ribs = compute_device_ribs(&rich_ndc.neutral);
    let rib = dev_ribs.get("default").expect("default vrf rib");
    assert!(!rib.is_empty());
    assert_ne!(*rib, empty_rib);

    let conn_v4: IpPrefix = "10.0.0.0/24".parse().expect("conn v4");
    let conn_v6: IpPrefix = "2001:db8:1::/64".parse().expect("conn v6");
    let direct_v4: IpPrefix = "10.10.0.0/16".parse().expect("direct v4");
    let ecmp_v4: IpPrefix = "172.16.0.0/16".parse().expect("ecmp v4");

    assert!(
        rib.longest_prefix_match(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
            .is_some()
    );
    assert!(
        rib.longest_prefix_match(IpAddr::V6("2001:db8:20::1".parse().expect("v6 lpm")))
            .is_some()
    );
    let rec_route_v4 = RibRoute {
        prefix: "198.51.100.0/24".parse().expect("rec v4"),
        protocol: RouteProtocol::Ebgp,
        admin_distance: 20,
        metric: 10,
        next_hop: RibNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5)),
        },
        tag: None,
    };
    let unres_route_v4 = RibRoute {
        prefix: "203.0.113.0/24".parse().expect("unres v4"),
        protocol: RouteProtocol::Static,
        admin_distance: 1,
        metric: 0,
        next_hop: RibNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 168, 250, 1)),
        },
        tag: None,
    };
    let rec_route_v6 = RibRoute {
        prefix: "2001:db8:20::/48".parse().expect("rec v6"),
        protocol: RouteProtocol::Ebgp,
        admin_distance: 20,
        metric: 10,
        next_hop: RibNextHop::Ip {
            address: IpAddr::V6("2001:db8:10::5".parse().expect("v6 rec nh")),
        },
        tag: None,
    };
    let res_v4 = rib.resolve_route(&rec_route_v4);
    assert!(
        res_v4
            .iter()
            .any(|h| matches!(h, ResolvedNextHop::Forward { .. }))
    );
    assert!(rib.resolve_route(&unres_route_v4).is_empty());
    let res_v6 = rib.resolve_route(&rec_route_v6);
    assert!(
        res_v6
            .iter()
            .any(|h| matches!(h, ResolvedNextHop::Forward { .. }))
    );

    let local_ips = BTreeSet::from([
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V6("2001:db8:1::1".parse().expect("local v6")),
    ]);
    let fib = VrfFib::from_rib(rib, &local_ips);
    assert!(fib.has_ecmp());
    assert!(fib.has_ipv6_entries());
    let _ = fib.resolved_action_sets();
    let _ = fib.local_v4_overlay_entries().count();
    let _ = fib.local_v6_overlay_entries().count();
    let _ = fib.device_binding();
    let rel = fib.relative_fib();
    let _ = rel.structure_hash();
    let _ = rel.v4_entry_count();
    let _ = rel.v6_entry_count();
    let _ = rel.collect_v4_entries();
    let _ = rel.collect_v6_entries();
    rel.for_each_v4_entry(|_, _| {});
    rel.for_each_v6_entry(|_, _| {});
    let _ = rel.relative_action_sets();
    fib.for_each_shared_v4_entry(|_, _| {});
    fib.for_each_shared_v6_entry(|_, _| {});

    let v4_entries = fib.ipv4_entries_most_specific_first();
    let v6_entries = fib.ipv6_entries_most_specific_first();
    assert!(!v4_entries.is_empty());
    assert!(!v6_entries.is_empty());
    let mut ecmp_v4_cnt = 0usize;
    fib.for_each_ecmp_v4_entry(|_, actions| {
        assert!(actions.len() > 1);
        ecmp_v4_cnt += 1;
    });
    let mut ecmp_v6_cnt = 0usize;
    fib.for_each_ecmp_v6_entry(|_, actions| {
        assert!(actions.len() > 1);
        ecmp_v6_cnt += 1;
    });
    assert!(ecmp_v4_cnt >= 1 && ecmp_v6_cnt >= 1);
    assert!(matches!(
        fib.lookup(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        Some([FibAction::Accept])
    ));
    assert!(matches!(
        fib.lookup(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))),
        Some([FibAction::DropNullRoute])
    ));
    assert!(
        fib.lookup(IpAddr::V6("2001:db8:20::1".parse().expect("v6 dst")))
            .is_some()
    );

    let mut fib_cache = SharedFibCache::new();
    let fib_shared_a = VrfFib::from_rib_shared(rib, &local_ips, &mut fib_cache);
    let fib_shared_b = VrfFib::from_rib_shared(rib, &local_ips, &mut fib_cache);
    assert_eq!(fib_cache.unique_count(), 1);
    let _ = fib_cache.intern_arc(Arc::clone(fib_shared_a.relative_fib()));
    assert_eq!(fib_shared_a.vrf(), fib_shared_b.vrf());

    let compiled_dev = compile_device_fibs(&rich_ndc.neutral, &dev_ribs);
    assert!(compiled_dev.contains_key("default"));
    let compiled_dev_shared =
        compile_device_fibs_shared(&rich_ndc.neutral, &dev_ribs, &mut fib_cache);
    assert!(compiled_dev_shared.contains_key("default"));

    let host = HostEndpoint::new("app-host-1", "eth0")
        .with_ipv4("10.0.0.10/24".parse().expect("host v4"))
        .with_ipv6("2001:db8:1::10/64".parse().expect("host v6"))
        .with_gateway_ipv4(Ipv4Addr::new(10, 0, 0, 1))
        .with_gateway_ipv6("2001:db8:1::1".parse().expect("host gw v6"));
    let host_ribs = compute_host_ribs(&host);
    let host_fibs = compile_host_fibs(&host, &host_ribs);
    assert!(!host_fibs.is_empty());
    let host_fibs_shared = compile_host_fibs_shared(&host, &host_ribs, &mut fib_cache);
    assert!(!host_fibs_shared.is_empty());

    let mut packed_fib_arena = RouteArena::new();
    let packed_rib = rib.to_packed(&mut packed_fib_arena);
    let _packed_fib = VrfFib::from_packed_rib(&packed_rib, &packed_fib_arena, &local_ips);
    let _packed_fib_s =
        VrfFib::from_packed_rib_shared(&packed_rib, &packed_fib_arena, &local_ips, &mut fib_cache);
    let packed_dev_map = BTreeMap::from([("default".to_string(), packed_rib)]);
    let _compiled_packed_dev = hier_config_dataplane::fib::compile_device_fibs_from_packed_shared(
        &rich_ndc.neutral,
        &packed_dev_map,
        &packed_fib_arena,
        &mut fib_cache,
    );
    let packed_host_map: BTreeMap<String, hier_config_dataplane::route_arena::PackedVrfRib> =
        host_ribs
            .iter()
            .map(|(k, v)| (k.clone(), v.to_packed(&mut packed_fib_arena)))
            .collect();
    let _compiled_packed_host = hier_config_dataplane::fib::compile_host_fibs_from_packed_shared(
        &host,
        &packed_host_map,
        &packed_fib_arena,
        &mut fib_cache,
    );

    // HybridBitSet Sparse + Dense matrix
    let mut bs_sparse_a = HybridBitSet::empty(512);
    assert!(bs_sparse_a.is_empty());
    assert_eq!(bs_sparse_a.first_one(), None);
    bs_sparse_a.set(1);
    bs_sparse_a.set(70);
    assert!(bs_sparse_a.contains(1) && bs_sparse_a.contains(70) && !bs_sparse_a.contains(2));
    assert_eq!(bs_sparse_a.first_one(), Some(1));
    assert_eq!(bs_sparse_a.count_ones(), 2);
    assert_eq!(bs_sparse_a.iter_ones().collect::<Vec<_>>(), vec![1, 70]);
    let mut bs_sparse_b = HybridBitSet::empty(512);
    bs_sparse_b.set(70);
    bs_sparse_b.set(200);
    let bs_dense_a = HybridBitSet::all(512);
    let mut bs_dense_b = HybridBitSet::empty(512);
    for i in (0..512).step_by(2) {
        bs_dense_b.set(i);
    }
    assert_eq!(bs_sparse_a.and(&bs_sparse_b).count_ones(), 1);
    assert_eq!(bs_sparse_a.or(&bs_sparse_b).count_ones(), 3);
    assert_eq!(bs_sparse_a.diff(&bs_sparse_b).count_ones(), 1);
    assert_eq!(bs_sparse_a.and(&bs_dense_a).count_ones(), 2);
    assert_eq!(bs_dense_a.and(&bs_sparse_a).count_ones(), 2);
    assert_eq!(bs_dense_a.and(&bs_dense_b).count_ones(), 256);
    assert_eq!(bs_sparse_a.or(&bs_dense_b).count_ones(), 257);
    assert_eq!(bs_dense_b.or(&bs_sparse_a).count_ones(), 257);
    assert_eq!(bs_dense_a.or(&bs_dense_b).count_ones(), 512);
    assert_eq!(bs_dense_a.diff(&bs_sparse_a).count_ones(), 510);
    assert_eq!(bs_sparse_a.diff(&bs_dense_b).count_ones(), 1);
    assert_eq!(bs_dense_a.diff(&bs_dense_b).count_ones(), 256);
    let mut bs_u = bs_sparse_a.clone();
    bs_u.union_with(&bs_sparse_b);
    assert_eq!(bs_u.count_ones(), 3);
    bs_u.union_with(&bs_dense_b);
    assert!(bs_u.count_ones() >= 256);
    assert!(bs_u.heap_bytes() > 0);

    let track_eval = TrackEvaluator::new()
        .with_override(1, false)
        .with_override(2, true);
    assert!(!track_eval.is_track_up(1, &rich_ndc.neutral, &dev_ribs));
    assert!(track_eval.is_track_up(2, &rich_ndc.neutral, &dev_ribs));

    // ------------------------------------------------------------------
    // 2. RouteArena, sub-arena forks, SharedRibCache, PackedVrfRib /
    //    PackedBgpTable merged_sorted_iter PartialEq
    // ------------------------------------------------------------------
    let mut empty_arena = RouteArena::new();
    let _empty_fork = empty_arena.fork();
    let mut pfx_arena = PrefixArena::new();
    assert!(pfx_arena.is_empty());
    let _pfx_empty_fork = pfx_arena.fork();
    let p1 = pfx_arena.intern(conn_v4);
    let p2 = pfx_arena.intern(conn_v6);
    assert_eq!(pfx_arena.len(), 2);
    assert_eq!(pfx_arena.lookup(conn_v4), Some(p1));
    assert!(pfx_arena.v4_len_mask() != 0);
    assert!(pfx_arena.v6_len_mask().iter().any(|&w| w != 0));
    assert!(pfx_arena.approx_bytes() > 0);
    let mut pfx_child = pfx_arena.fork();
    let p3 = pfx_child.intern(direct_v4);
    assert_eq!(pfx_child.get(p1), Some(conn_v4));
    assert_eq!(pfx_child.get(p2), Some(conn_v6));
    assert_eq!(pfx_child.get(p3), Some(direct_v4));
    let pfx_grandchild = pfx_child.fork();
    assert_eq!(pfx_grandchild.get(p3), Some(direct_v4));

    let mut attr_arena = BgpPathAttrArena::new();
    assert!(attr_arena.is_empty());
    let _attr_empty_fork = attr_arena.fork();
    let ext1 = attr_arena.intern_ext_community("RT:65001:100");
    assert_eq!(attr_arena.get_ext_community(ext1), Some("RT:65001:100"));
    assert_eq!(attr_arena.ext_community_len(), 1);
    let attrs_a = BgpPathAttrs {
        weight: 0,
        local_pref: 150,
        med: 10,
        origin: BgpOrigin::Igp,
        is_ebgp: true,
        locally_originated: false,
        tag: None,
        as_path: Box::from([65001u32, 65002u32]),
        confed_as_path: Box::from([]),
        communities: Box::from([pack_community("65001:100").expect("comm")]),
        ext_communities: Box::from([ext1]),
        aggregator: None,
        color: None,
        color2: None,
    };
    let aid1 = attr_arena.intern(attrs_a.clone());
    assert_eq!(attr_arena.lookup(&attrs_a), Some(aid1));
    let mut attr_child = attr_arena.fork();
    let ext2 = attr_child.intern_ext_community("RT:65002:200");
    assert_eq!(attr_child.get_ext_community(ext1), Some("RT:65001:100"));
    assert_eq!(attr_child.get_ext_community(ext2), Some("RT:65002:200"));
    let _attr_grandchild = attr_child.fork();

    let mut nhg_arena = NextHopGroupArena::new();
    assert!(nhg_arena.is_empty());
    let _nhg_empty_fork = nhg_arena.fork();
    let nh1 = nhg_arena.intern(vec![CompactNextHop::Connected {
        iface: IfaceOrdinal(0),
    }]);
    let mut nhg_child = nhg_arena.fork();
    let nh2 = nhg_child.intern(vec![CompactNextHop::Discard]);
    assert_ne!(nh1, nh2);
    let _nhg_grandchild = nhg_child.fork();

    let mut full_arena = RouteArena::new();
    let fp1 = full_arena.prefixes.intern(conn_v4);
    let fp2 = full_arena.prefixes.intern(direct_v4);
    let _fa1 = full_arena.path_attrs.intern(attrs_a);
    let _fnh1 = full_arena
        .next_hop_groups
        .intern(vec![CompactNextHop::Discard]);
    let mut forked_arena = full_arena.fork();
    assert!(forked_arena.arena_bytes() > 0);
    assert_eq!(forked_arena.prefixes.get(fp1), Some(conn_v4));
    assert_eq!(forked_arena.prefixes.get(fp2), Some(direct_v4));

    let mut rib_cache = SharedRibCache::new();
    assert_eq!(rib_cache.unique_rib_count(), 0);
    assert_eq!(rib_cache.unique_bgp_count(), 0);

    let mut packed_a = rib.to_packed(&mut forked_arena);
    let packed_empty = empty_rib.to_packed(&mut forked_arena);
    rib_cache.intern_rib(&mut packed_a);
    assert_eq!(rib_cache.unique_rib_count(), 1);
    assert!(packed_a.packed_bytes() > 0);
    assert_ne!(packed_a, packed_empty);

    let bgp_route_a = BgpRoute {
        prefix: direct_v4,
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        is_ebgp: true,
        weight: 0,
        local_preference: 100,
        as_path: vec![65001],
        confed_as_path: vec![],
        origin: BgpOrigin::Igp,
        med: 0,
        communities: BTreeSet::new(),
        tag: None,
        origin_router_id: Ipv4Addr::new(10, 255, 0, 2),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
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
    assert!(bgp_tbl_a.packed_bytes() > 0);
    assert_ne!(bgp_tbl_a, bgp_tbl_b);

    // ------------------------------------------------------------------
    // 3. BddArena deep operations (default, max_nodes, xor, implies, ite,
    //    restrict, exists_var, forall, is_tautology, eval)
    // ------------------------------------------------------------------
    let mut bdd = BddArena::default();
    let default_limit = bdd.max_nodes();
    bdd.set_max_nodes(default_limit);
    assert_eq!(bdd.max_nodes(), default_limit);
    let v0 = bdd.var(0).expect("v0");
    let v1 = bdd.var(1).expect("v1");
    let v2 = bdd.var(2).expect("v2");
    let x01 = bdd.xor(v0, v1).expect("xor");
    assert_eq!(bdd.xor(v0, v0).expect("xor self"), BddArena::FALSE);
    assert_eq!(bdd.xor(v0, BddArena::FALSE).expect("xor false"), v0);
    assert_eq!(
        bdd.xor(v0, BddArena::TRUE).expect("xor true"),
        bdd.not(v0).expect("not v0")
    );
    let imp = bdd.implies(v0, v1).expect("implies");
    let imp_taut = bdd.implies(v0, v0).expect("implies taut");
    assert!(bdd.is_tautology(imp_taut));
    assert!(!bdd.is_tautology(imp));
    let ite_full = bdd.ite(v0, v1, v2).expect("ite full");
    assert_eq!(bdd.ite(BddArena::TRUE, v1, v2).expect("ite true"), v1);
    assert_eq!(bdd.ite(BddArena::FALSE, v1, v2).expect("ite false"), v2);
    assert_eq!(bdd.ite(v0, v1, v1).expect("ite eq"), v1);
    assert_eq!(
        bdd.ite(v0, BddArena::TRUE, BddArena::FALSE)
            .expect("ite id"),
        v0
    );
    assert_eq!(
        bdd.ite(v0, BddArena::FALSE, BddArena::TRUE)
            .expect("ite not"),
        bdd.not(v0).expect("not v0")
    );
    let restricted_t = bdd.restrict(ite_full, 0, true).expect("restrict t");
    let restricted_f = bdd.restrict(ite_full, 0, false).expect("restrict f");
    assert_eq!(restricted_t, v1);
    assert_eq!(restricted_f, v2);
    let ex = bdd.exists_var(ite_full, 0).expect("exists_var");
    let fa = bdd.forall(ite_full, &[0]).expect("forall");
    assert_eq!(ex, bdd.or(v1, v2).expect("or"));
    assert_eq!(fa, bdd.and(v1, v2).expect("and"));
    assert!(bdd.eval(x01, |v| v == 0));
    assert!(!bdd.eval(x01, |v| v == 0 || v == 1));

    // ------------------------------------------------------------------
    // 4. HeaderSpace: encode_flow, eval_flow, port ranges, TcpFlagsMatch,
    //    contains, HeaderError Display
    // ------------------------------------------------------------------
    assert_eq!(
        HeaderSpace::src_port_var(0),
        HeaderSpace::src_port_vars()[0]
    );
    assert_eq!(
        HeaderSpace::dst_port_var(0),
        HeaderSpace::dst_port_vars()[0]
    );
    let pr_nonaligned = HsPort::new(1025, 4097).expect("nonaligned port range");
    assert!(pr_nonaligned.contains(2048));
    assert!(!pr_nonaligned.contains(80));
    let _src_pr_bdd =
        HeaderSpace::encode_src_port_range(&mut bdd, pr_nonaligned).expect("src port range");
    let dst_pr_bdd =
        HeaderSpace::encode_dst_port_range(&mut bdd, HsPort::new(80, 443).expect("dst range"))
            .expect("dst port range");
    let v4_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)),
        ip_protocol: 6,
        src_port: 2048,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: HsTcpFlags::from_bits(0x02),
    };
    let v6_flow = Flow {
        src_ip: IpAddr::V6("2001:db8:1::10".parse().expect("v6 src")),
        dst_ip: IpAddr::V6("2001:db8:2::20".parse().expect("v6 dst")),
        ip_protocol: 58,
        src_port: 0,
        dst_port: 0,
        icmp_type: 128,
        icmp_code: 0,
        tcp_flags: HsTcpFlags::from_bits(0),
    };
    let v4_flow_bdd = HeaderSpace::encode_flow(&mut bdd, v4_flow).expect("encode v4 flow");
    let v6_flow_bdd = HeaderSpace::encode_flow(&mut bdd, v6_flow).expect("encode v6 flow");
    assert!(HeaderSpace::eval_flow(&bdd, v4_flow_bdd, v4_flow));
    assert!(!HeaderSpace::eval_flow(&bdd, v4_flow_bdd, v6_flow));
    assert!(HeaderSpace::eval_flow(&bdd, v6_flow_bdd, v6_flow));
    assert!(HeaderSpace::eval_flow(&bdd, dst_pr_bdd, v4_flow));

    let exact_syn = HsTcpMatch::exact(HsTcpFlags::from_bits(0x02));
    assert!(exact_syn.matches(HsTcpFlags::from_bits(0x02)));
    assert!(!exact_syn.matches(HsTcpFlags::from_bits(0x12)));
    let pfx_v4_hs = HsV4::new(Ipv4Addr::new(10, 1, 0, 0), 16).expect("hs v4");
    assert!(pfx_v4_hs.contains(Ipv4Addr::new(10, 1, 2, 3)));
    assert!(HsIpPrefix::V4(pfx_v4_hs).contains(v4_flow.src_ip));
    assert!(!HsIpPrefix::V4(pfx_v4_hs).contains(v6_flow.src_ip));
    assert!(!format!("{}", HsV4::new(Ipv4Addr::UNSPECIFIED, 33).unwrap_err()).is_empty());
    assert!(!format!("{}", HsV6::new(Ipv6Addr::UNSPECIFIED, 129).unwrap_err()).is_empty());
    assert!(!format!("{}", HsPort::new(500, 100).unwrap_err()).is_empty());

    // ------------------------------------------------------------------
    // 5. Firewall: ZonePolicyIndex, evaluate_transition, L7 webfilter,
    //    session table return flow, zone_rule_matches_flow_with_groups,
    //    compile_zone_policy_to_bdds, ZonePolicyBddCache
    // ------------------------------------------------------------------
    let mut fw_cfg = NeutralConfig::new();
    fw_cfg.security_mut().firewall_sessions = FirewallSessionConfig {
        enabled: true,
        match_return_flows: true,
        ..Default::default()
    };
    fw_cfg.security_mut().security_zones.insert(
        "trust".to_string(),
        SecurityZone {
            name: "trust".to_string(),
            interfaces: BTreeSet::from(["eth1".to_string()]),
            intra_zone_action: AclAction::Permit,
        },
    );
    fw_cfg.security_mut().security_zones.insert(
        "untrust".to_string(),
        SecurityZone {
            name: "untrust".to_string(),
            interfaces: BTreeSet::from(["eth2".to_string()]),
            intra_zone_action: AclAction::Deny,
        },
    );
    fw_cfg.security_mut().application_groups.insert(
        "web-apps".to_string(),
        ApplicationGroup {
            name: "web-apps".to_string(),
            members: vec!["https".to_string(), "nested-apps".to_string()],
        },
    );
    fw_cfg.security_mut().application_groups.insert(
        "nested-apps".to_string(),
        ApplicationGroup {
            name: "nested-apps".to_string(),
            members: vec!["http".to_string(), "web-apps".to_string()],
        },
    );
    fw_cfg.security_mut().webfilter_profiles.insert(
        "corp-wf".to_string(),
        WebfilterProfile {
            name: "corp-wf".to_string(),
            url_filter_id: Some(1),
            entries: vec![WebfilterUrlEntry {
                url: "blocked.example.com".to_string(),
                match_type: WebfilterUrlMatchType::Simple,
                action: WebfilterUrlAction::Block,
                enabled: true,
            }],
        },
    );
    let mut allow_rule = ZonePolicyRule::new("allow-web", AclAction::Permit);
    allow_rule.src_zones = SharedStrSet::from_iter(["trust".to_string()]);
    allow_rule.dst_zones = SharedStrSet::from_iter(["untrust".to_string()]);
    allow_rule.src_prefixes = vec!["10.1.0.0/16".parse().expect("src pfx")];
    allow_rule.dst_prefixes = vec!["198.51.100.0/24".parse().expect("dst pfx")];
    allow_rule.ip_protocols = vec![IpProtocol::Tcp];
    allow_rule.dst_ports = vec![PortRange::single(443)];
    allow_rule.applications = SharedStrSet::from_iter(["web-apps".to_string()]);
    allow_rule.stateful = true;
    allow_rule.webfilter_profile = Some("corp-wf".to_string());
    let mut wild_deny_rule = ZonePolicyRule::new("wild-deny", AclAction::Deny);
    wild_deny_rule.stateful = false;
    let negated_rule = ZonePolicyRule {
        name: "negated-test".to_string(),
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
    assert!(zone_rule_matches_flow_with_groups(
        &allow_rule,
        v4_flow,
        &fw_cfg.security.as_deref().unwrap().application_groups,
    ));
    assert!(!zone_rule_matches_flow_with_groups(
        &negated_rule,
        v4_flow,
        &fw_cfg.security.as_deref().unwrap().application_groups,
    ));

    let zpi = ZonePolicyIndex::from_config(&fw_cfg);
    let mut sessions = FirewallSessionTable::new();
    assert!(sessions.is_empty());
    let fwd_dec = zpi
        .evaluate_transition(
            "fw1",
            &fw_cfg,
            Some("eth1"),
            "eth2",
            v4_flow,
            Some(&mut sessions),
            None,
            Some(&L7FlowContext {
                tls_sni: Some("allowed.example.com".to_string()),
                http_host: None,
                http_url: None,
            }),
        )
        .expect("fwd dec");
    assert_eq!(fwd_dec.action, AclAction::Permit);
    assert!(!sessions.is_empty());
    assert_eq!(sessions.entries().len(), 1);

    // L7 webfilter block
    let blocked_dec = zpi
        .evaluate_transition(
            "fw1",
            &fw_cfg,
            Some("eth1"),
            "eth2",
            v4_flow,
            None,
            None,
            Some(&L7FlowContext {
                tls_sni: Some("blocked.example.com".to_string()),
                http_host: None,
                http_url: None,
            }),
        )
        .expect("l7 blocked dec");
    assert_eq!(blocked_dec.action, AclAction::Deny);

    // Return flow hits session table
    let ret_flow = hier_config_dataplane::firewall::build_return_flow(v4_flow);
    let ret_dec = zpi
        .evaluate_transition(
            "fw1",
            &fw_cfg,
            Some("eth2"),
            "eth1",
            ret_flow,
            Some(&mut sessions),
            None,
            None,
        )
        .expect("ret dec");
    assert!(ret_dec.matched_session);
    assert_eq!(ret_dec.action, AclAction::Permit);

    let direct_dec = evaluate_zone_transition("fw1", &fw_cfg, Some("eth1"), "eth2", v4_flow, None)
        .expect("direct dec");
    assert_eq!(direct_dec.action, AclAction::Permit);

    let mut zp_cache = ZonePolicyBddCache::new();
    let _compiled_zp =
        compile_zone_policy_to_bdds(&mut bdd, &fw_cfg, "trust", "untrust").expect("compile zp");
    let res = RuntimeResolutions::new();
    let _compiled_zp_res = compile_zone_policy_to_bdds_with_resolutions(
        &mut bdd,
        &fw_cfg,
        "trust",
        "untrust",
        Some(&res),
    )
    .expect("compile zp res");
    let _zp_shadow =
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

fn run_topology_l2_snapshot_invariants_check(_scenario_name: &str) {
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

    // ------------------------------------------------------------------
    // 1. Multi-switch L2 + LAG + SVI + L3 perimeter + IPsec tunnel snapshot
    // ------------------------------------------------------------------
    let sw1_cfg = concat!(
        "hostname sw1\n",
        "vlan 10\n",
        " name USERS\n",
        "vlan 20\n",
        " name SERVERS\n",
        "vlan 30\n",
        " name ORPHAN\n",
        "interface Port-Channel1\n",
        " switchport mode trunk\n",
        " switchport trunk allowed vlan 10,20\n",
        " no shutdown\n",
        "interface GigabitEthernet0/1\n",
        " channel-group 1 mode active\n",
        " no shutdown\n",
        "interface GigabitEthernet0/2\n",
        " switchport mode access\n",
        " switchport access vlan 10\n",
        " no shutdown\n",
        "interface GigabitEthernet0/3\n",
        " no switchport\n",
        " ip address 10.100.0.1 255.255.255.252\n",
        " no shutdown\n",
        "interface GigabitEthernet0/3.100\n",
        " encapsulation dot1Q 100\n",
        " ip address 10.100.1.1 255.255.255.252\n",
        " no shutdown\n",
        "interface Vlan10\n",
        " ip address 10.10.0.1 255.255.255.0\n",
        " no shutdown\n",
        "interface Vlan30\n",
        " ip address 10.30.0.1 255.255.255.0\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 192.0.2.1 255.255.255.255\n",
        " no shutdown\n",
        "crypto isakmp policy 10\n",
        " encr aes 256\n",
        " hash sha256\n",
        " authentication pre-share\n",
        " group 14\n",
        "crypto isakmp key secret123 address 10.100.0.2\n",
        "crypto ipsec transform-set TS1 esp-aes 256 esp-sha256-hmac\n",
        "crypto ipsec profile PROF1\n",
        " set transform-set TS1\n",
        "interface Tunnel0\n",
        " ip address 172.16.0.1 255.255.255.252\n",
        " tunnel source 10.100.0.1\n",
        " tunnel destination 10.100.0.2\n",
        " tunnel mode ipsec ipv4\n",
        " tunnel protection ipsec profile PROF1\n",
        " no shutdown\n",
        "interface Tunnel1\n",
        " ip address 172.16.1.1 255.255.255.252\n",
        " tunnel source 10.100.0.1\n",
        " tunnel destination 198.51.100.99\n",
        " tunnel mode ipsec ipv4\n",
        " tunnel protection ipsec profile PROF1\n",
        " no shutdown\n",
        "ip access-list extended SHARED_V4\n",
        " permit ip 10.0.0.0 0.255.255.255 any\n",
        "ipv6 access-list SHARED_V6\n",
        " permit ipv6 2001:db8::/32 any\n",
        "ip prefix-list SHARED_PL seq 10 permit 10.10.0.0/24\n",
        "route-map SHARED_RM permit 10\n",
        " match ip address prefix-list SHARED_PL\n",
        " set local-preference 200\n",
        "object-group network CORP_NET\n",
        " 10.10.0.0 255.255.255.0\n",
        "object-group service CORP_SVC\n",
        " tcp eq 443\n",
        "ip route 192.0.2.2 255.255.255.255 10.100.0.2\n",
    );
    let sw2_cfg = concat!(
        "hostname sw2\n",
        "vlan 10\n",
        " name USERS\n",
        "vlan 20\n",
        " name SERVERS\n",
        "interface Port-Channel1\n",
        " switchport mode trunk\n",
        " switchport trunk allowed vlan 10,20\n",
        " no shutdown\n",
        "interface GigabitEthernet0/1\n",
        " channel-group 1 mode active\n",
        " no shutdown\n",
        "interface GigabitEthernet0/2\n",
        " switchport mode access\n",
        " switchport access vlan 10\n",
        " no shutdown\n",
        "interface GigabitEthernet0/3\n",
        " no switchport\n",
        " ip address 10.100.0.2 255.255.255.252\n",
        " no shutdown\n",
        "interface Vlan10\n",
        " ip address 10.10.0.2 255.255.255.0\n",
        " no shutdown\n",
        "interface Loopback0\n",
        " ip address 192.0.2.2 255.255.255.255\n",
        " no shutdown\n",
        "crypto isakmp policy 10\n",
        " encr aes 256\n",
        " hash sha256\n",
        " authentication pre-share\n",
        " group 14\n",
        "crypto isakmp key secret123 address 10.100.0.1\n",
        "crypto ipsec transform-set TS1 esp-aes 256 esp-sha256-hmac\n",
        "crypto ipsec profile PROF1\n",
        " set transform-set TS1\n",
        "interface Tunnel0\n",
        " ip address 172.16.0.2 255.255.255.252\n",
        " tunnel source 10.100.0.2\n",
        " tunnel destination 10.100.0.1\n",
        " tunnel mode ipsec ipv4\n",
        " tunnel protection ipsec profile PROF1\n",
        " no shutdown\n",
        "ip access-list extended SHARED_V4\n",
        " permit ip 10.0.0.0 0.255.255.255 any\n",
        "ipv6 access-list SHARED_V6\n",
        " permit ipv6 2001:db8::/32 any\n",
        "ip prefix-list SHARED_PL seq 10 permit 10.10.0.0/24\n",
        "route-map SHARED_RM permit 10\n",
        " match ip address prefix-list SHARED_PL\n",
        " set local-preference 200\n",
        "ip route 192.0.2.1 255.255.255.255 10.100.0.1\n",
    );

    let sw1_tree = Tree::from_str(Platform::CiscoIos, sw1_cfg).expect("sw1 tree");
    let sw2_tree = Tree::from_str(Platform::CiscoIos, sw2_cfg).expect("sw2 tree");
    let sw1_ndc = lower_tree(&sw1_tree).expect("sw1 ndc");
    let sw2_ndc = lower_tree(&sw2_tree).expect("sw2 ndc");

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("sw1", "GigabitEthernet0/1"),
        NodeInterface::new("sw2", "GigabitEthernet0/1"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("sw1", "GigabitEthernet0/3"),
        NodeInterface::new("sw2", "GigabitEthernet0/3"),
    ));

    let mut snap = NetworkSnapshot::new()
        .with_device("sw1", sw1_ndc.clone())
        .with_device("sw2", sw2_ndc)
        .with_layer1(l1);
    snap.set_device_source("sw1", DeviceSource::new(Platform::CiscoIos, "sw1.cfg"));
    assert!(snap.device_source("sw1").is_some());
    assert_eq!(snap.device_sources().len(), 1);
    snap.record_file_parse_status(SnapshotFileParseStatus::passed(
        "sw1.cfg",
        "CISCO_IOS",
        vec!["sw1".to_string()],
    ));
    snap.record_file_parse_status(SnapshotFileParseStatus::failed(
        "bad.cfg",
        "CISCO_IOS",
        "parse error",
    ));
    assert_eq!(snap.file_parse_statuses().len(), 2);

    let snap_clone = snap.clone();
    assert_eq!(snap, snap_clone);
    assert_ne!(snap, NetworkSnapshot::new());

    // ACL & policy interning + stats
    let acl_stats = snap.intern_device_acls();
    assert!(acl_stats.total_bindings >= 4);
    assert!(snap.interned_ipv4_acl("sw1", "SHARED_V4").is_some());
    assert!(snap.interned_ipv6_acl("sw1", "SHARED_V6").is_some());
    assert!(snap.interned_ipv4_acl("sw1", "MISSING").is_none());
    let pol_stats = snap.intern_device_policies();
    let pol_stats_2 = snap.policy_memory_stats();
    assert_eq!(
        pol_stats.total_service_group_bindings,
        pol_stats_2.total_service_group_bindings
    );

    // Interface dependencies, switchport settings, SVI operational state, Layer2 & Layer3
    let deps = snap.interface_dependencies("sw1");
    assert!(!deps.is_empty());
    assert!(snap.interface_dependencies("missing").is_empty());

    let gi01 = NodeInterface::new("sw1", "GigabitEthernet0/1");
    let gi03 = NodeInterface::new("sw1", "GigabitEthernet0/3");
    let vlan10 = NodeInterface::new("sw1", "Vlan10");
    let vlan30 = NodeInterface::new("sw1", "Vlan30");
    assert!(snap.effective_switchport_settings(&gi01).is_some());
    assert!(effective_switchport_settings(&snap, &gi01).is_some());
    assert!(is_l3_boundary_interface(
        snap.interface(&gi03).expect("gi03 iface")
    ));
    assert_eq!(parse_svi_vlan("Vlan10"), Some(10));
    assert_eq!(parse_svi_vlan("GigabitEthernet0/1"), None);

    let l2 = snap.synthesize_layer2();
    let l2_again = Layer2Topology::synthesize(&snap, snap.raw_layer1());
    assert_eq!(l2, l2_again);
    assert_ne!(l2, Layer2Topology::new());
    assert!(l2.logical_interface(&gi01).is_some());
    assert!(!l2.broadcast_domains().is_empty());
    assert_eq!(l2.edges_iter().len(), l2.edges().len());
    let _ = l2.stp();
    let _ = l2.stp_arc();

    let boundaries = l2.broadcast_domain_boundaries(&snap);
    assert!(!boundaries.is_empty());
    assert!(snap.is_svi_operationally_up(Some(&l2), &vlan10));
    assert!(is_svi_operationally_up(&snap, Some(&l2), &vlan10));
    assert!(!is_svi_operationally_up(&snap, Some(&l2), &vlan30));

    let l3 = snap.synthesize_layer3();
    assert!(!l3.is_empty());
    let _cov = snap.modeling_coverage();

    // Advanced: IpOwners, underlay reachability, IPsec operational state & tunnel synthesis
    let owners = IpOwners::synthesize(&snap, &l2);
    assert!(
        owners
            .owners_of("default", IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1)))
            .is_some()
    );
    assert!(is_underlay_ip_reachable_fast(
        &l3,
        &owners,
        "sw1",
        "default",
        IpAddr::V4(Ipv4Addr::new(10, 100, 0, 2)),
    ));
    assert!(!is_underlay_ip_reachable_fast(
        &l3,
        &owners,
        "sw1",
        "default",
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
    ));
    let tunnel_edges_up = synthesize_tunnel_edges_with_reachability(&snap, &l3, &owners);
    assert!(!tunnel_edges_up.is_empty());
    let empty_l3 = hier_config_topology::Layer3Topology::new();
    let tunnel_edges_down = synthesize_tunnel_edges_with_reachability(&snap, &empty_l3, &owners);
    assert!(tunnel_edges_down.is_empty());

    let failed_tunnels = failed_ipsec_tunnel_interfaces(&snap, &tunnel_edges_up);
    assert!(
        failed_tunnels
            .iter()
            .any(|ep| ep.node == "sw1" && ep.interface == "Tunnel1")
    );
    assert!(is_ipsec_tunnel_operationally_up(
        &snap,
        &tunnel_edges_up,
        &NodeInterface::new("sw1", "Tunnel0"),
    ));
    assert!(!is_ipsec_tunnel_operationally_up(
        &snap,
        &tunnel_edges_up,
        &NodeInterface::new("sw1", "Tunnel1"),
    ));

    // ------------------------------------------------------------------
    // 2. ActiveOnly hydration: merge_hydrated_model + merge_catalog_map
    //    AND DeviceSource fallback path
    // ------------------------------------------------------------------
    let active_ndc = lower_tree_with_opts(
        &sw1_tree,
        LoweringOptions {
            mode: LoweringMode::ActiveOnly,
            retain_provenance: false,
        },
    )
    .expect("active-only sw1");
    let mut hyd_snap = NetworkSnapshot::new().with_device("sw1", active_ndc.clone());
    let promoted_cnt = hyd_snap
        .hydrate_device_from_residual_or_source::<_, _, String>(
            "sw1",
            |_dev| Ok(sw1_ndc.clone()),
            |_src| unreachable!("residual path should run"),
        )
        .expect("hydrate from residual");
    assert!(promoted_cnt > 0);
    let noop_cnt = hyd_snap
        .hydrate_device_from_residual_or_source::<_, _, String>(
            "sw1",
            |_| unreachable!(),
            |_| unreachable!(),
        )
        .expect("noop hydrate");
    assert_eq!(noop_cnt, 0);

    // DeviceSource fallback path when residual is empty
    let mut active_no_res = active_ndc;
    active_no_res.residual = ResidualConfig::default();
    let mut src_snap = NetworkSnapshot::new().with_device("sw1", active_no_res);
    src_snap.set_device_source("sw1", DeviceSource::new(Platform::CiscoIos, "sw1.cfg"));
    let src_promoted = src_snap
        .hydrate_device_from_residual_or_source::<_, _, String>(
            "sw1",
            |_| unreachable!("source path should run"),
            |_src| Ok(sw1_ndc),
        )
        .expect("hydrate from source");
    assert!(src_promoted > 0);

    assert!(
        src_snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "nonexistent",
                |_| unreachable!(),
                |_| unreachable!(),
            )
            .is_err()
    );
}

fn run_core_ir_deep_invariants_check(
    _scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) {
    use hier_config_core::Driver;
    use hier_config_ir::firewall::{
        FilterInterfaceMatch, WebfilterProfile, WebfilterUrlAction, WebfilterUrlEntry,
        WebfilterUrlMatchType, ZonePolicyRule,
    };
    use hier_config_ir::nfv_sdwan::{SdWanPathPolicy, SdWanSlaClass, SdWanTopologyMode};
    use hier_config_ir::residual::{ConsumedNodes, ResidualConfig};
    use hier_config_ir::stp::{DeviceRole, StpConfig, StpInterfaceConfig, StpMode};
    use hier_config_questions::disposition_name;
    use std::fmt::Write as _;

    // ------------------------------------------------------------------
    // 1. hier_config_core::Tree deep methods: node_eq, node_equals,
    //    children_eq, from_str_with_callbacks, apply_callback, get_mut,
    //    try_is_object_referenced, cisco_style_text, descendants_sorted
    // ------------------------------------------------------------------
    let cfg_a = concat!(
        "hostname core-r1\n",
        "ip access-list extended ACL_REF\n",
        " permit ip any any\n",
        "interface GigabitEthernet0/0\n",
        " description primary\n",
        " ip access-group ACL_REF in\n",
        " ip address 10.0.0.1 255.255.255.0\n",
    );
    let cfg_b = concat!(
        "hostname core-r1\n",
        "ip access-list extended ACL_REF\n",
        " permit ip any any\n",
        "interface GigabitEthernet0/0\n",
        " description secondary\n",
        " ip access-group ACL_REF in\n",
        " ip address 10.0.0.1 255.255.255.0\n",
    );
    let mut tree_a = Tree::from_str(Platform::CiscoIos, cfg_a).expect("tree_a");
    let tree_a2 = Tree::from_str(Platform::CiscoIos, cfg_a).expect("tree_a2");
    let tree_b = Tree::from_str(Platform::CiscoIos, cfg_b).expect("tree_b");

    let root_a = tree_a.root;
    let root_a2 = tree_a2.root;
    let root_b = tree_b.root;
    assert!(tree_a.node_eq(root_a, &tree_a2, root_a2));
    assert!(tree_a.node_equals(root_a, &tree_a2, root_a2));
    assert!(tree_a.children_eq(root_a, &tree_a2, root_a2));
    assert!(!tree_a.node_eq(root_a, &tree_b, root_b));
    assert!(!tree_a.node_equals(root_a, &tree_b, root_b));
    assert!(!tree_a.children_eq(root_a, &tree_b, root_b));

    let first_child = tree_a.all_children(root_a)[0];
    if let Some(node_mut) = tree_a.get_mut(first_child) {
        node_mut.comments_mut().insert("checked".to_string());
    }
    let _wc_txt = tree_a.cisco_style_text(first_child, TextStyle::WithComments, None);
    let _wo_txt = tree_a.cisco_style_text(first_child, TextStyle::WithoutComments, None);
    let _merged_txt = tree_a.cisco_style_text(first_child, TextStyle::Merged, None);
    let _tagged_txt = tree_a.cisco_style_text(first_child, TextStyle::WithComments, Some("sec"));
    let _neg_res = tree_a.try_compute_negation(first_child);
    let mut desc_iter = tree_a.descendants_sorted(root_a);
    let (_lo, _hi) = desc_iter.size_hint();
    assert!(desc_iter.next().is_some());

    let ref_locs = vec![ReferenceLocation {
        match_rules: vec![MatchRule {
            equals: None,
            startswith: Some(hier_config_core::StringPattern::Single(
                "interface ".to_string(),
            )),
            endswith: None,
            contains: None,
            re_search: None,
        }],
        reference_re: r"ip access-group {name}\b".to_string(),
    }];
    assert!(
        tree_a
            .try_is_object_referenced("ACL_REF", &ref_locs)
            .expect("ref check")
    );
    assert!(
        !tree_a
            .try_is_object_referenced("ACL_UNUSED", &ref_locs)
            .expect("unref check")
    );

    let cb_called = std::cell::Cell::new(false);
    let mut tree_cb = Tree::from_str_with_callbacks(
        Platform::CiscoIos,
        cfg_a,
        [|t: &mut Tree| {
            cb_called.set(!t.is_empty());
        }],
    )
    .expect("from_str_with_callbacks");
    assert!(cb_called.get());
    let mut apply_called = false;
    tree_cb.apply_callback(|t| {
        apply_called = !t.is_empty();
    });
    assert!(apply_called);

    // ------------------------------------------------------------------
    // 2. hier_config_core::formats::xml (valid + namespaces + entities +
    //    malformed error arms)
    // ------------------------------------------------------------------
    let junos_drv = Driver::for_platform(Platform::JuniperJunos);
    let valid_xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<!-- comment -->",
        "<configuration xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
        "<system><host-name>r1 &amp; r2 &lt;ok&gt; &quot;q&quot; &apos;a&apos; &#65; &#x42;</host-name></system>",
        "<interfaces><interface nc:operation=\"merge\"><name>ge-0/0/0</name></interface></interfaces>",
        "</configuration>"
    );
    let xml_tree = from_xml(junos_drv.clone(), valid_xml, None).expect("valid xml");
    let _xml_out = to_xml(&xml_tree);
    let _netconf_out = to_netconf_xml(&xml_tree, None, None);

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

    // ------------------------------------------------------------------
    // 3. hier_config_core::regex_cache & driver (Python syntax, replacement,
    //    negation rules)
    // ------------------------------------------------------------------
    let py_re = regex_cache::regex(r"(?P<iface>GigabitEthernet\S+)\s+(?P<desc>.+)")
        .expect("compile python named group");
    assert!(py_re.is_match("GigabitEthernet0/0 uplink"));
    assert!(regex_cache::python_replacement(&py_re, r"\g<iface>-\g<desc>").is_ok());
    assert!(regex_cache::python_replacement(&py_re, r"\1-\2-\\-$1").is_ok());
    assert!(regex_cache::python_replacement(&py_re, r"\g<1>").is_ok());
    assert!(regex_cache::python_replacement(&py_re, r"\g<missing>").is_err());
    assert!(regex_cache::python_replacement(&py_re, r"\9").is_err());
    assert!(regex_cache::python_replacement(&py_re, r"trailing\").is_err());

    let drv = Driver::for_platform(Platform::CiscoIos);
    let _ = drv.swap_negation("no shutdown");
    let _ = drv.swap_negation("shutdown");

    // ------------------------------------------------------------------
    // 4. hier_config_questions::answer (LazySegmented / Columnar / Rows:
    //    row_at, rows, iter, sort_rows, truncate_rows, push_row, PartialEq,
    //    to_json, to_json_value, AnswerValue accessors)
    // ------------------------------------------------------------------
    let mut routes_tbl = RoutesQuestion::new().execute(dataplane);
    assert!(!routes_tbl.is_empty());
    let first_row = routes_tbl.row_at(0).expect("row_at 0");
    assert!(!first_row.is_empty());
    assert!(first_row.len() >= 4);
    assert_eq!(first_row.values().count(), first_row.len());
    assert!(routes_tbl.row_at(routes_tbl.len() + 10).is_none());

    let manual_rows: Vec<AnswerRow> = routes_tbl
        .iter()
        .map(std::borrow::Cow::into_owned)
        .collect();
    let mut rows_tbl = AnswerTable::new(routes_tbl.question(), routes_tbl.columns().to_vec())
        .with_rows(manual_rows);
    assert_eq!(routes_tbl, rows_tbl);
    assert_eq!(rows_tbl, routes_tbl);

    routes_tbl.sort_rows();
    let _json_str = routes_tbl.to_json().expect("to_json");
    let _json_val = routes_tbl.to_json_value().expect("to_json_value");
    let _slice = routes_tbl.rows();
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
    assert_eq!(AnswerValue::Bool(true).as_bool(), Some(true));
    assert_eq!(AnswerValue::UInt(42).as_u64(), Some(42));
    assert_eq!(AnswerValue::Int(-7).as_i64(), Some(-7));
    assert_eq!(AnswerValue::String("ok".to_string()).as_str(), Some("ok"));
    assert_eq!(
        AnswerValue::List(vec![AnswerValue::UInt(1)])
            .as_list()
            .map(<[_]>::len),
        Some(1)
    );
    assert_eq!(
        AnswerValue::Map(BTreeMap::from([(
            "k".to_string(),
            AnswerValue::Bool(false)
        )]))
        .as_map()
        .map(BTreeMap::len),
        Some(1)
    );

    // ------------------------------------------------------------------
    // 5. hier_config_questions::questions & analysis_questions deep surface:
    //    disposition_name (all variants), TestFiltersQuestion::validate_header_constraint,
    //    DestinationReachabilityQuestion builders, FilterTableQuestion + TablePredicate,
    //    PrefixTracerQuestion, DetectLoopsQuestion, MultipathConsistencyQuestion
    // ------------------------------------------------------------------
    let all_dispositions = [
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
    ];
    for d in all_dispositions {
        assert!(!disposition_name(d).is_empty());
    }

    // TestFiltersQuestion::validate_header_constraint (all 4 branches)
    assert!(TestFiltersQuestion::validate_header_constraint(&HeaderConstraint::default()).is_ok());
    let ports_no_proto = HeaderConstraint {
        dst_ports: vec![HsPortRange::single(443)],
        ..HeaderConstraint::default()
    };
    assert!(TestFiltersQuestion::validate_header_constraint(&ports_no_proto).is_err());
    let ports_icmp = HeaderConstraint {
        dst_ports: vec![HsPortRange::single(443)],
        ip_protocols: vec![1],
        ..HeaderConstraint::default()
    };
    assert!(TestFiltersQuestion::validate_header_constraint(&ports_icmp).is_err());
    let ports_tcp = HeaderConstraint {
        dst_ports: vec![HsPortRange::single(443)],
        ip_protocols: vec![6],
        ..HeaderConstraint::default()
    };
    assert!(TestFiltersQuestion::validate_header_constraint(&ports_tcp).is_ok());

    let _dest_q = DestinationReachabilityQuestion::new(HeaderConstraint::default())
        .with_allowed_flows(vec![HeaderConstraint::default()])
        .with_start_locations(vec![StartLocation::NodeVrf {
            node: snapshot
                .devices()
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| "r1".to_string()),
            vrf: "default".to_string(),
        }])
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
            let _filtered = FilterTableQuestion::new()
                .with_predicate(pred)
                .execute(&routes_tbl);
        }
    }
    assert!(TablePredicate::parse("invalid_no_op").is_err());

    let _pt =
        PrefixTracerQuestion::new("198.51.100.0/24".parse().expect("pt pfx")).execute(dataplane);
    let _loops = DetectLoopsQuestion::new().execute(dataplane);
    let _mp = MultipathConsistencyQuestion::new().execute(dataplane);
    let _vrrp = VrrpPropertiesQuestion::new().execute(snapshot);
    let _vi = ViModelQuestion::new().execute(snapshot);
    let _l3e = Layer3EdgesQuestion::new().execute(snapshot);
    let _ospfe = OspfEdgesQuestion::new().execute(dataplane);
    let _bgpe = BgpEdgesQuestion::new().execute(dataplane);

    // ------------------------------------------------------------------
    // 6. Multi-chunk LazySegmented AnswerTable (> 2,048 rows) exercising
    //    lazy_get_chunk, is_segmented_sorted, materialize_segmented_rows,
    //    SegmentedColumnarRowsSeqSerializer, PartialEq, truncate_rows, push_row
    // ------------------------------------------------------------------
    let mut big_snap = NetworkSnapshot::new();
    for d in 0..4u8 {
        let mut cfg = format!(
            "hostname lazy-r{d}\ninterface GigabitEthernet0/0\n ip address 10.{d}.0.1 255.255.255.0\n no shutdown\n"
        );
        for i in 0..600u16 {
            let b2 = i / 256;
            let b3 = i % 256;
            let _ = writeln!(
                cfg,
                "ip route 172.{}.{b2}.{b3} 255.255.255.255 10.{d}.0.2",
                16 + d
            );
        }
        let t = Tree::from_str(Platform::CiscoIos, &cfg).expect("lazy tree");
        let ndc = lower_tree(&t).expect("lazy ndc");
        big_snap = big_snap.with_device(format!("lazy-r{d}"), ndc);
    }
    let big_dp = Dataplane::from_snapshot(&big_snap);
    let mut lazy_tbl = RoutesQuestion::new().execute(&big_dp);
    assert!(lazy_tbl.len() > 2_048);
    let lazy_first = lazy_tbl.row_at(0).expect("lazy row 0");
    let _lazy_mid = lazy_tbl.row_at(1_500).expect("lazy row 1500");
    let _lazy_last = lazy_tbl.row_at(lazy_tbl.len() - 1).expect("lazy row last");
    assert!(lazy_tbl.row_at(lazy_tbl.len() + 5).is_none());
    assert_eq!(lazy_tbl.iter().count(), lazy_tbl.len());
    let lazy_tbl_2 = RoutesQuestion::new().execute(&big_dp);
    assert_eq!(lazy_tbl, lazy_tbl_2);
    let _lazy_json = lazy_tbl.to_json().expect("lazy to_json");
    let _lazy_json_val = lazy_tbl.to_json_value().expect("lazy to_json_value");
    lazy_tbl.sort_rows();
    let _lazy_mat = lazy_tbl.rows();
    let mut lazy_trunc = RoutesQuestion::new().execute(&big_dp);
    lazy_trunc.truncate_rows(500);
    assert_eq!(lazy_trunc.len(), 500);
    assert_ne!(lazy_trunc, lazy_tbl);
    lazy_trunc.push_row(lazy_first);
    assert_eq!(lazy_trunc.len(), 501);

    // ------------------------------------------------------------------
    // 7. hier_config_ir deep builders, Display, ResidualConfig, STP, SD-WAN
    // ------------------------------------------------------------------

    let fim_empty = FilterInterfaceMatch::default();
    assert!(fim_empty.is_empty());
    let fim = FilterInterfaceMatch::default().with_interface_group_except(1);
    assert!(!fim.is_empty());
    let grp_in = BTreeSet::from([1u8]);
    let grp_other = BTreeSet::from([2u8]);
    assert!(!fim.matches("eth0", Some(&grp_in)));
    assert!(fim.matches("eth1", Some(&grp_other)));

    let _zpr = ZonePolicyRule::new("r", AclAction::Permit)
        .with_enabled(true)
        .with_negate_services(true)
        .with_negate_dst_addresses(true);
    let _wf = WebfilterProfile::new("wf").with_entry(WebfilterUrlEntry {
        url: "example.com".to_string(),
        match_type: WebfilterUrlMatchType::Simple,
        action: WebfilterUrlAction::Block,
        enabled: true,
    });
    assert_eq!(
        PortRange::any(),
        PortRange::new(0, 65535).expect("any port range")
    );
    assert!(!format!("{}", "not-a-prefix".parse::<IpPrefix>().unwrap_err()).is_empty());
    assert!(!format!("{}", "10.0.0.1/33".parse::<Ipv4Prefix>().unwrap_err()).is_empty());
    assert!(!format!("{}", "2001:db8::1/129".parse::<Ipv6Prefix>().unwrap_err()).is_empty());

    let res_empty = ResidualConfig::empty_for_platform(Platform::CiscoIos);
    assert_eq!(res_empty.len(), 0);
    assert!(res_empty.leaf_lineages().is_empty());
    assert!(res_empty.redacted_sample_lineages(5).is_empty());
    let cn = ConsumedNodes::new();
    assert_eq!(cn.consumed_count(), 0);

    let _sdwan = SdWanOverlayConfig::new(1, "10.0.0.1".parse().expect("sys ip"))
        .with_topology_mode(SdWanTopologyMode::FullMesh)
        .with_sla_class(SdWanSlaClass {
            name: "voice".to_string(),
            max_latency_ms: 50,
            max_jitter_ms: 10,
            max_loss_pct_x100: 100,
        })
        .with_path_policy(
            SdWanPathPolicy::new("voice-pol", "voice")
                .with_match_dscp(46)
                .with_match_dst_prefix("10.10.0.0/16".parse().expect("sdwan pfx")),
        );
    let _tbc = TransparentBridgeChain::new("fw", "eth0", "eth1")
        .with_fail_open(true)
        .with_rewrite_dscp(46);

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
        assert!(!role.as_str().is_empty());
        assert!(!format!("{role}").is_empty());
    }
    for mode in [
        StpMode::Pvst,
        StpMode::RapidPvst,
        StpMode::Mstp,
        StpMode::Disabled,
    ] {
        assert!(!format!("{mode}").is_empty());
    }
    let _stp_cfg = StpConfig::default()
        .with_bridge_priority(4096)
        .with_vlan_priority(10, 8192);
    assert!(StpInterfaceConfig::default().is_empty());

    // ------------------------------------------------------------------
    // 8. Panorama HA / multi-vsys & Linux dual-stack ip6tables-save codecs
    // ------------------------------------------------------------------
    let pan_active_json = serde_json::json!({
        "ha_role": "active",
        "device_groups": {
            "Shared": {
                "addresses": [{ "name": "corp-v4", "ip_netmask": "10.0.0.0/8" }],
                "pre_rules": [{
                    "name": "allow-https",
                    "from_zones": ["trust"],
                    "to_zones": ["untrust"],
                    "source_addresses": ["corp-v4"],
                    "destination_addresses": ["any"],
                    "services": ["tcp/443"],
                    "action": "allow"
                }]
            }
        },
        "devices": {
            "pa-ha-1": {
                "device_group": "Shared",
                "zones": ["trust", "untrust"],
                "vsys": {
                    "vsys1": {
                        "device_group": "Shared",
                        "zones": ["trust", "untrust"]
                    }
                }
            }
        }
    });
    let pan_passive_json = serde_json::json!({
        "ha_role": "passive",
        "device_groups": {
            "Shared": {
                "addresses": [{ "name": "backup-v4", "ip_netmask": "10.20.0.0/16" }]
            }
        },
        "devices": {
            "pa-ha-1": {
                "device_group": "Shared",
                "zones": ["trust", "untrust"]
            }
        }
    });
    let pan_active =
        parse_panorama_export_json(&pan_active_json.to_string()).expect("parse active panorama");
    let pan_passive =
        parse_panorama_export_json(&pan_passive_json.to_string()).expect("parse passive panorama");
    let vsys_ndc = hier_config_codecs::firewall_manager::flatten_panorama_device_vsys(
        &pan_active,
        "pa-ha-1",
        "vsys1",
    )
    .expect("flatten vsys");
    assert!(!vsys_ndc.neutral.zone_policies().is_empty());
    assert!(
        hier_config_codecs::firewall_manager::flatten_panorama_device_vsys(
            &pan_active,
            "missing",
            "vsys1",
        )
        .is_err()
    );
    assert!(hier_config_codecs::firewall_manager::merge_panorama_ha_exports(&[]).is_err());
    let ha_devices =
        hier_config_codecs::firewall_manager::flatten_panorama_ha_pair(&[pan_passive, pan_active])
            .expect("flatten ha pair");
    assert!(ha_devices.contains_key("pa-ha-1"));

    let v4_ipt = concat!(
        "*filter\n",
        ":INPUT DROP [0:0]\n",
        "-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\n",
        "COMMIT\n",
    );
    let v6_ipt = concat!(
        "*filter\n",
        ":INPUT DROP [0:0]\n",
        "-A INPUT -s 2001:db8::/32 -p tcp --dport 443 -j ACCEPT\n",
        "-A INPUT -p icmpv6 --icmpv6-type 128 -j ACCEPT\n",
        "COMMIT\n",
    );
    let dual_cfg =
        hier_config_codecs::linux_codecs::parse_linux_dual_stack_iptables(v4_ipt, v6_ipt)
            .expect("dual stack");
    assert!(!dual_cfg.neutral.ipv4_acls_or_empty().is_empty());
    assert!(!dual_cfg.neutral.ipv6_acls_or_empty().is_empty());
    let mut v6_only = NeutralDeviceConfig::from_model(NeutralConfig::new());
    hier_config_codecs::linux_codecs::parse_ip6tables_save_into(v6_ipt, &mut v6_only)
        .expect("ip6tables into");
    assert!(!v6_only.neutral.ipv6_acls_or_empty().is_empty());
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
        aggregator: None,
        color: None,
        color2: None,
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
    assert_eq!(model_ref.neutral, full_ndc.neutral);
    assert_eq!(model_opts.neutral, full_ndc.neutral);
    assert_eq!(model_owned.neutral, full_ndc.neutral);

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

const CORE_REMEDIATION_CASES_JSON: &str = r#####"[
  {
    "name": "core_remediation_formats_views_mcdc",
    "hier_config_core_remediation": {
      "cases": [
        {
          "platform": "cisco_ios",
          "running": "hostname r1\ninterface GigabitEthernet0/0\n description old\n ip address 10.0.0.1 255.255.255.0\n shutdown\n",
          "intended": "hostname r1\ninterface GigabitEthernet0/0\n description new\n ip address 10.0.0.1 255.255.255.0\n"
        },
        {
          "platform": "arista_eos",
          "running": "hostname eos1\ninterface Ethernet1\n description old\n mtu 1500\n",
          "intended": "hostname eos1\ninterface Ethernet1\n description uplink\n mtu 9000\n"
        },
        {
          "platform": "cisco_xr",
          "running": "hostname xr1\ninterface GigabitEthernet0/0/0/0\n description old\n ipv4 address 10.0.0.1 255.255.255.0\n",
          "intended": "hostname xr1\ninterface GigabitEthernet0/0/0/0\n description core\n ipv4 address 10.0.0.1 255.255.255.0\n"
        },
        {
          "platform": "juniper_junos",
          "verify_future": false,
          "running": "set system host-name j1\nset interfaces ge-0/0/0 description old\n",
          "intended": "set system host-name j1\nset interfaces ge-0/0/0 description uplink\n"
        },
        {
          "platform": "fortinet_fortios",
          "running": "config system global\n set hostname \"fg1\"\n set timezone 04\nend\n",
          "intended": "config system global\n set hostname \"fg1\"\n set timezone 05\nend\n"
        },
        {
          "platform": "huawei_vrp",
          "running": "sysname vrp1\ninterface GigabitEthernet0/0/1\n description old\n shutdown\n",
          "intended": "sysname vrp1\ninterface GigabitEthernet0/0/1\n description new\n"
        },
        {
          "platform": "vyos",
          "verify_future": false,
          "running": "set system host-name v1\nset interfaces ethernet eth0 description old\n",
          "intended": "set system host-name v1\nset interfaces ethernet eth0 description wan\n"
        }
      ]
    },
    "hier_config_core_formats": {
      "xml_samples": [
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- header comment -->\n<config xmlns=\"urn:example:cfg\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\">\n  <system nc:operation=\"merge\" note=\"a &amp; b &lt;c&gt; &quot;q&quot; &apos;s&apos;\">\n    <host-name>rtr-1</host-name>\n    <banner><![CDATA[Hello <world> & friends]]></banner>\n    <empty-leaf/>\n  </system>\n</config>",
        "<config><system><users><user><name>alice</name><role>admin</role></user><user><name>bob</name><role>viewer</role></user></users></system></config>"
      ],
      "json_samples": [
        "{\"system\":{\"host-name\":\"rtr-1\",\"enabled\":true,\"disabled\":false,\"retries\":-3,\"ratio\":1.25,\"empty\":null,\"motd\":\"line1\\nline2\\t\\\"quoted\\\"\\\\slash\",\"interfaces\":[{\"name\":\"eth0\",\"mtu\":9000},{\"name\":\"eth1\",\"mtu\":1500}]}}"
      ],
      "set_samples": [
        "system {\n    host-name j1;\n    services {\n        ssh;\n    }\n}\ninterfaces {\n    ge-0/0/0 {\n        description \"uplink\";\n    }\n}\n"
      ]
    },
    "hier_config_core_views": {
      "cases": [
        {
          "platform": "hp_procurve",
          "expected_hostname": "hp-access-1",
          "config": "hostname \"hp-access-1\"\nsnmp-server location \"Bldg1-IDF2\"\nip default-gateway 10.0.0.1\nstacking\n member 1 type \"J9726A\" mac-address 001122-334455\n member 2 type \"J9726A\" mac-address 001122-334456\n exit\ntrunk 1-2 trk1 lacp\ninterface 1\n name \"uplink-1\"\n speed-duplex auto-1000\n exit\ninterface 2\n speed-duplex 100-full\n exit\ninterface 3\n speed-duplex 10-half\n no power-over-ethernet\n exit\ninterface 4\n speed-duplex auto\n disable\n exit\nvlan 10\n name \"DATA\"\n untagged 3-4\n tagged Trk1\n ip address 10.10.0.1 255.255.255.0\n exit\nvlan 20\n name \"VOICE\"\n tagged 3,Trk1\n exit\naaa port-access authenticator 3\naaa port-access authenticator 3 client-limit 4\naaa port-access mac-based 3\naaa port-access mac-based 3 addr-limit 2\naaa port-access 3 controlled-direction in\n"
        },
        {
          "platform": "aruba_aoscx",
          "expected_hostname": "cx-core-1",
          "config": "hostname cx-core-1\nsystem location \"DC-West\"\nvlan 10\n name DATA\nvlan 20\n name MGMT\ninterface lag 1\n no shutdown\n vlan trunk native 10\n vlan trunk allowed 10,20\ninterface 1/1/1\n description uplink-a\n no shutdown\n speed 10000\n lag 1\ninterface 1/1/2\n description access-nac\n no shutdown\n vlan access 10\n aaa authentication port-access auth-precedence mac-auth dot1x\n aaa authentication port-access client-limit 2\ninterface 1/1/3\n no shutdown\n ip address 10.20.0.1/24\ninterface 1/1/3.100\n encapsulation dot1q 100\n ip address 10.20.100.1/24\n"
        },
        {
          "platform": "cisco_ios",
          "expected_hostname": "ios-stack-1",
          "config": "hostname ios-stack-1\nsnmp-server location \"Rack-A4\"\nip default-gateway 10.0.0.254\nswitch 1 provision ws-c3850-48p\nswitch 2 provision ws-c3850-48p\nvlan 10\n name USERS\nvlan 20\n name SERVERS\ninterface Port-channel1\n description core-lag\n switchport mode trunk\n switchport trunk native vlan 10\n switchport trunk allowed vlan 10,20\n no shutdown\ninterface GigabitEthernet1/0/1\n description lag-member\n channel-group 1 mode active\n speed 1000\n duplex full\n no shutdown\ninterface GigabitEthernet1/0/2\n description dot1x-port\n switchport mode access\n switchport access vlan 10\n authentication host-mode multi-domain\n authentication control-direction in\n authentication order mab dot1x\n no shutdown\ninterface GigabitEthernet1/0/3.100\n encapsulation dot1Q 100\n ip address 10.100.0.1 255.255.255.0\n no shutdown\ninterface Vlan10\n ip address 10.10.0.1 255.255.255.0\n no shutdown\n"
        },
        {
          "platform": "cisco_xr",
          "expected_hostname": "xr-edge-1",
          "config": "hostname xr-edge-1\ninterface Bundle-Ether1\n description core-bundle\n ipv4 address 10.30.0.1 255.255.255.252\ninterface GigabitEthernet0/0/0/0\n bundle id 1 mode active\nrouter static\n address-family ipv4 unicast\n  0.0.0.0/0 10.30.0.2\n"
        },
        {
          "platform": "arista_eos",
          "expected_hostname": "eos-leaf-1",
          "config": "hostname eos-leaf-1\nvrf instance prod\ninterface Ethernet1\n vrf prod\n ip address 10.40.0.1/24\n no shutdown\n"
        }
      ]
    }
  },
  {
    "name": "topology_ir_core_w3_mcdc",
    "hier_config_core_remediation": {
      "cases": [
        {
          "platform": "cisco_ios",
          "running": "hostname   r1\nno logging console\ndefault interface GigabitEthernet0/1\nbanner motd ^C\nWelcome caf\u00e9\n^C\nip access-list extended ACL_SEQ\n 10 permit tcp any any eq 443\n 20 deny ip any any\ninterface GigabitEthernet0/0\n description   old   desc\n ip address 10.0.0.1 255.255.255.0\n shutdown\n",
          "intended": "hostname r1\nbanner motd ^C\nWelcome new\n^C\nip access-list extended ACL_SEQ\n 10 permit tcp any any eq 443\n 20 permit icmp any any\n 30 deny ip any any\ninterface GigabitEthernet0/0\n description new desc\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n",
          "verify_future": false
        },
        {
          "platform": "cisco_ios",
          "verify_future": false,
          "running": "hostname r1\u2028interface GigabitEthernet0/0\n description a\n",
          "intended": "hostname r1\ninterface GigabitEthernet0/0\n description a\ninterface GigabitEthernet0/2\n description added-section\n ip address 10.9.9.1 255.255.255.0\n"
        },
        {
          "platform": "cisco_nxos",
          "running": "hostname nx1\nvlan 10\n name OLD\ninterface Ethernet1/1\n description old\n mtu 1500\n shutdown\n",
          "intended": "hostname nx1\nvlan 10\n name NEW\ninterface Ethernet1/1\n description new\n mtu 9216\n no shutdown\n",
          "verify_future": false
        },
        {
          "platform": "aruba_aoscx",
          "running": "hostname cx1\nvlan 10\n name OLD\ninterface 1/1/1\n description old\n shutdown\n",
          "intended": "hostname cx1\nvlan 10\n name NEW\ninterface 1/1/1\n description new\n no shutdown\n",
          "verify_future": false
        },
        {
          "platform": "hp_comware5",
          "running": "sysname cw1\ninterface GigabitEthernet1/0/1\n description old\n shutdown\n",
          "intended": "sysname cw1\ninterface GigabitEthernet1/0/1\n description new\n undo shutdown\n",
          "verify_future": false
        },
        {
          "platform": "hp_procurve",
          "running": "hostname \"hp1\"\nvlan 10\n name \"OLD\"\n untagged Trk1-Trk2\n tagged 1/1-1/2\n exit\n",
          "intended": "hostname \"hp1\"\nvlan 10\n name \"NEW\"\n untagged Trk1-Trk3\n tagged 1/1-1/4,2/A1-2/A2\n exit\n",
          "verify_future": false
        },
        {
          "platform": "nokia_srl",
          "verify_future": false,
          "running": "set / system name host-name srl1\nset / interface ethernet-1/1 description old\n",
          "intended": "set / system name host-name srl1\nset / interface ethernet-1/1 description new\n"
        },
        {
          "platform": "ruckus_fastiron",
          "running": "hostname fi1\nvlan 10 name OLD\ninterface ethernet 1/1/1\n port-name old\n disable\n",
          "intended": "hostname fi1\nvlan 10 name NEW\ninterface ethernet 1/1/1\n port-name new\n enable\n",
          "verify_future": false
        },
        {
          "platform": "huawei_vrp",
          "running": "sysname vrp1\ninterface GigabitEthernet0/0/1\n undo shutdown\n description old\n",
          "intended": "sysname vrp1\ninterface GigabitEthernet0/0/1\n shutdown\n description new\n",
          "verify_future": false
        },
        {
          "platform": "generic",
          "running": "hostname g1\nsection alpha\n key old\n",
          "intended": "hostname g1\nsection alpha\n key new\nsection beta\n child 1\n"
        },
        {
          "platform": "cisco_ios",
          "verify_future": false,
          "running": "hostname r-neg\nlogging console informational\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n",
          "intended": "hostname r-neg\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n"
        },
        {
          "platform": "arista_eos",
          "verify_future": false,
          "running": "hostname eos-neg\ninterface Ethernet1\n logging event link-status\n mtu 1500\n",
          "intended": "hostname eos-neg\ninterface Ethernet1\n mtu 9000\n"
        },
        {
          "platform": "huawei_vrp",
          "verify_future": false,
          "running": "sysname vrp-swap\nalias old-alias\nremark old-remark\nsnmp-agent community read cipher mysecret mib-view all\ninterface GigabitEthernet0/0/1\n description old\n",
          "intended": "sysname vrp-swap\ninterface GigabitEthernet0/0/1\n description new\n"
        },
        {
          "platform": "hp_procurve",
          "verify_future": false,
          "running": "hostname \"hp-neg\"\ninterface 1\n disable\n exit\n",
          "intended": "hostname \"hp-neg\"\ninterface 1\n exit\n"
        }
      ]
    },
    "hier_config_core_formats": {
      "xml_samples": [
        "<root xmlns:xml=\"http://www.w3.org/XML/1998/namespace\" xmlns:h=\"http://www.w3.org/1999/xhtml\" xmlns:r=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" xmlns:w=\"http://schemas.xmlsoap.org/wsdl/\" xmlns:x=\"http://www.w3.org/2001/XMLSchema\" xmlns:i=\"http://www.w3.org/2001/XMLSchema-instance\" xmlns:d=\"http://purl.org/dc/elements/1.1/\"><h:div r:about=\"x\" w:name=\"y\" x:type=\"string\" i:nil=\"false\" d:title=\"doc\">&#65;&#x42;&amp;&lt;&gt;</h:div></root>",
        "<?xml version=\"1.0\"?><?pi target?><config><interfaces><interface><name>eth0</name><mtu>1500</mtu></interface><interface><name>eth1</name><mtu>9000</mtu></interface></interfaces></config>"
      ],
      "json_samples": [
        "{\"system\":{\"host-name\":\"caf\\u00e9-\\ud83d\\ude80\",\"note\":\"r\\u00e9sum\\u00e9 \\ud83d\\udd25 \\b\\f\\n\\r\\t\",\"nums\":[0,-42,3.14159],\"flags\":[true,false,null]}}"
      ],
      "set_samples": [
        "/* block comment */\nsystem {\n    # hash comment\n    host-name \"junos-core\";\n    ntp {\n        server [ 10.0.0.1 10.0.0.2 ];\n    }\n}\ninactive: interfaces {\n    ge-0/0/0 {\n        unit 0 {\n            family inet {\n                address 10.0.0.1/30;\n            }\n        }\n    }\n}\n"
      ]
    },
    "hier_config_core_views": {
      "cases": [
        {
          "platform": "hp_procurve",
          "expected_hostname": "hp-core-ranges",
          "config": "hostname \"hp-core-ranges\"\nsnmp-server location \"DC-East\"\nip default-gateway 10.0.0.1\ntrunk 1/1-1/2 trk1 lacp\ntrunk 1/3-1/4 trk2 lacp\ntrunk 2/A1-2/A2 trk3 lacp\ninterface 1/1\n speed-duplex 10-full\n exit\ninterface 1/2\n speed-duplex 100-half\n exit\ninterface 1/3\n speed-duplex 1000-full\n exit\ninterface 1/4\n speed-duplex auto-10\n exit\ninterface 2/A1\n speed-duplex auto-100\n exit\ninterface 2/A2\n speed-duplex auto-10g\n exit\nvlan 10\n name \"TRK_VLAN\"\n untagged Trk1-Trk3\n tagged 1/1-1/4,2/A1-2/A4,2/B1-2/B2\n exit\ninterface 1/5\n speed-duplex auto-10-100\n exit\n"
        },
        {
          "platform": "cisco_nxos",
          "expected_hostname": "nxos-leaf-1",
          "config": "hostname nxos-leaf-1\nsnmp-server location \"Row3-Cab2\"\nvlan 10\n name APP\nvlan 20\n name DB\ninterface port-channel10\n description vpc-peer\n switchport mode trunk\n switchport trunk native vlan 10\n switchport trunk allowed vlan 10,20\n no shutdown\ninterface Ethernet1/1\n description lag-member\n channel-group 10 mode active\n speed 10000\n duplex full\n no shutdown\ninterface Ethernet1/2\n description access-port\n switchport mode access\n switchport access vlan 10\n no shutdown\ninterface Ethernet1/3.100\n encapsulation dot1q 100\n ip address 10.100.1.1/24\n no shutdown\ninterface Vlan10\n ip address 10.10.1.1/24\n no shutdown\ninterface loopback0\n ip address 192.0.2.99/32\n"
        },
        {
          "platform": "arista_eos",
          "expected_hostname": "eos-agg-1",
          "config": "hostname eos-agg-1\nvlan 10,20\ninterface Port-Channel10\n switchport mode trunk\n switchport trunk native vlan 10\n switchport trunk allowed vlan 10,20,99\n no shutdown\ninterface Ethernet1\n channel-group 10 mode active\n no shutdown\ninterface Ethernet2.100\n encapsulation dot1q vlan 100\n ip address 10.100.2.1/24\ninterface Vlan10\n ip address 10.10.2.1/24\ninterface Loopback0\n ip address 192.0.2.88/32\n"
        }
      ]
    }
  }
]"#####;

#[test]
fn test_answer_and_questions_invariants() {
    let (snap, dp) = minimal_snapshot_and_dataplane();
    let params = serde_json::json!({ "bulk_routes": 2500 });
    run_answer_and_questions_invariants_check("engine_and_api_invariants", &snap, &dp, &params);
}

#[test]
fn test_questions_deep_surface_invariants() {
    let (snap, dp) = minimal_snapshot_and_dataplane();
    let params = serde_json::json!({});
    run_questions_deep_surface_invariants_check("engine_and_api_invariants", &snap, &dp, &params);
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
        run_hier_config_core_tree_driver_check(name, &serde_json::json!({}));
    }
}

#[test]
fn test_bgp_ir_and_nat_acl_deep_invariants() {
    run_bgp_ir_and_nat_acl_deep_invariants_check("engine_and_api_invariants");
}

#[test]
fn test_dataplane_fib_arena_bdd_invariants() {
    run_dataplane_fib_arena_bdd_invariants_check("engine_and_api_invariants");
}

#[test]
fn test_topology_l2_snapshot_invariants() {
    run_topology_l2_snapshot_invariants_check("engine_and_api_invariants");
}

#[test]
fn test_core_ir_deep_invariants() {
    let (snap, dp) = minimal_snapshot_and_dataplane();
    run_core_ir_deep_invariants_check("engine_and_api_invariants", &snap, &dp);
}

#[test]
fn test_engine_primitives_invariants() {
    verify_engine_invariants();
}

#[test]
fn test_wave2_wave3_wave4_rust_api_invariants() {
    run_openconfig_codec_suite_check("engine_and_api_invariants");
    run_minesweeper_wave3_suite_check("engine_and_api_invariants");
    run_igp_wave2_suite_check("engine_and_api_invariants");
    run_dataplane_wave2_security_suite_check("engine_and_api_invariants");
    run_questions_wave3_suite_check("engine_and_api_invariants");
}

#[test]
fn test_regex_cache_and_policy_fork_invariants() {
    // Exercise L1 thread-local regex cache hit, miss, capacity eviction, and helper APIs.
    for i in 0..520 {
        let pat = format!("^probe_regex_evict_{i}$");
        assert!(regex_cache::regex(&pat).is_some());
    }
    assert!(regex_cache::regex("^probe_regex_evict_0$").is_some());
    assert!(regex_cache::regex("(unclosed").is_none());
    assert!(regex_cache::rule_regex("^ok$").is_ok());
    assert!(regex_cache::rule_regex("(unclosed").is_err());
    assert!(regex_cache::compile_uncached(r"^foo\Z").is_some());
    let lin = regex_cache::MatchRegex::cached("^hello").expect("linear");
    assert!(lin.is_match("hello world").expect("match"));
    let bt = regex_cache::MatchRegex::cached(r"^foo(?!bar)").expect("backtracking");
    assert!(bt.is_match("foobaz").expect("match"));
    assert!(!bt.is_match("foobar").expect("no match"));
    assert!(regex_cache::MatchRegex::cached("(unclosed").is_err());
    let cap_re = regex_cache::regex(r"^(?P<head>\w+) (\d+)$").expect("cap");
    assert!(regex_cache::python_replacement(&cap_re, r"\g<head>-\2-$1\n\t\\").is_ok());
    assert!(regex_cache::python_replacement(&cap_re, r"\g<missing>").is_err());
    assert!(regex_cache::python_replacement(&cap_re, r"\9").is_err());
    assert!(regex_cache::python_replacement(&cap_re, r"\").is_err());
    assert!(regex_cache::fancy(r"^foo(?!bar)").is_some());
    assert!(regex_cache::regex_set(["^a", "^b"]).is_some());
    for platform in Platform::ALL {
        let d = Driver::cached_for_platform(platform);
        assert_eq!(d.platform, platform);
    }

    // Exercise CommunityList::matches across 0, 1, and 2+ communities.
    let cl = hier_config_ir::CommunityList {
        name: "CL_EXP".to_string(),
        expanded: true,
        entries: vec![hier_config_ir::CommunityListEntry {
            action: AclAction::Permit,
            communities: vec!["65001:.*".to_string()],
        }],
    };
    assert!(!cl.matches(&BTreeSet::new()));
    assert!(cl.matches(&BTreeSet::from(["65001:100".to_string()])));
    assert!(cl.matches(&BTreeSet::from([
        "65001:100".to_string(),
        "65002:200".to_string()
    ])));

    // Exercise Dataplane::shares_routing_inputs / fork_with_snapshot active policy closure.
    let base_cfg = r#"hostname r1
ip prefix-list PL_ACTIVE seq 10 permit 10.0.0.0/24
ip community-list standard CL_ACT permit 65001:1
ip as-path access-list 10 permit ^65002_
route-map RM_ACT permit 10
  match ip address prefix-list PL_ACTIVE
  match community CL_ACT
  match as-path 10
interface Loopback0
  ip address 10.0.0.1 255.255.255.255
router bgp 65001
  bgp router-id 10.0.0.1
  neighbor 10.0.0.2 remote-as 65002
  neighbor 10.0.0.2 route-map RM_ACT in
"#;
    let build = |cfg: &str| {
        let tree = Tree::from_str(Platform::CiscoIos, cfg).expect("parse");
        let nd = lower_tree(&tree).expect("lower");
        NetworkSnapshot::new().with_device("r1", nd)
    };
    let s0 = build(base_cfg);
    let dp0 = Dataplane::from_snapshot(&s0);
    let s_dormant = build(&format!("{base_cfg}route-map RM_DORMANT permit 10\n"));
    assert!(dp0.shares_routing_inputs(&s_dormant));
    let _ = dp0.fork_with_snapshot(&s_dormant);
    for delta in [
        base_cfg.replace("10.0.0.0/24", "10.0.1.0/24"),
        base_cfg.replace("65001:1", "65001:2"),
        base_cfg.replace("^65002_", "^65003_"),
        base_cfg.replace("route-map RM_ACT permit 10", "route-map RM_ACT deny 10"),
    ] {
        let sd = build(&delta);
        assert!(!dp0.shares_routing_inputs(&sd));
    }

    // Exercise LazySegmented AnswerTable push_row, sort_rows, truncate_rows, row_at, and JSON paths.
    let mut bulk_model = NeutralConfig::new();
    for i in 0..4_200u32 {
        let b = (i >> 8) & 0xff;
        let c = i & 0xff;
        let pfx: Ipv4Prefix = format!("10.{b}.{c}.0/24").parse().expect("pfx");
        bulk_model
            .routing
            .static_routes
            .push(hier_config_ir::StaticRoute {
                vrf: "default".to_string(),
                prefix: IpPrefix::V4(pfx),
                next_hop: hier_config_ir::StaticRouteNextHop::Discard,
                admin_distance: Some(1),
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
    }
    let bulk_snap =
        NetworkSnapshot::new().with_device("r_bulk", NeutralDeviceConfig::from_model(bulk_model));
    let bulk_dp = Dataplane::from_snapshot(&bulk_snap);
    let lazy_tbl = RoutesQuestion::new().execute(&bulk_dp);
    assert!(lazy_tbl.len() >= 4_200);
    assert!(lazy_tbl.row_at(0).is_some());
    assert!(lazy_tbl.row_at(1).is_some());
    assert!(lazy_tbl.row_at(2).is_some());
    assert!(lazy_tbl.row_at(lazy_tbl.len()).is_none());
    let mut lazy_push = lazy_tbl.clone();
    lazy_push.push_row(lazy_tbl.row_at(0).expect("row0"));
    assert_eq!(lazy_push.len(), lazy_tbl.len() + 1);
    let mut lazy_sort = lazy_tbl.clone();
    lazy_sort.sort_rows();
    lazy_sort.truncate_rows(2);
    assert_eq!(lazy_sort.len(), 2);
    assert!(lazy_sort.to_json_value().is_ok());

    // Exercise Columnar & Row AnswerTable deserialization, serde, and helper methods.
    let small_json = lazy_sort.to_json().expect("to_json");
    let roundtrip: AnswerTable = serde_json::from_str(&small_json).expect("from_str");
    assert_eq!(roundtrip.len(), 2);
    assert!(!roundtrip.is_empty());
    assert_eq!(roundtrip.rows().len(), 2);
    let mut row_tbl = roundtrip.clone();
    row_tbl.sort_rows();
    row_tbl.truncate_rows(1);
    assert_eq!(row_tbl.len(), 1);

    // Exercise TableStorage::Columnar (257..4095 rows) via RoutesQuestion: sort, permute_in_place, truncate, push_row.
    let mut med_model = NeutralConfig::new();
    for i in 0..300u32 {
        let b = (i >> 8) & 0xff;
        let c = i & 0xff;
        let pfx: Ipv4Prefix = format!("10.{b}.{c}.0/24").parse().expect("pfx");
        med_model
            .routing
            .static_routes
            .push(hier_config_ir::StaticRoute {
                vrf: if i < 150 {
                    "default".to_string()
                } else {
                    "VRF_B".to_string()
                },
                prefix: IpPrefix::V4(pfx),
                next_hop: hier_config_ir::StaticRouteNextHop::Discard,
                admin_distance: Some(if i % 2 == 0 { 1 } else { 5 }),
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
    }
    let med_snap =
        NetworkSnapshot::new().with_device("r_med", NeutralDeviceConfig::from_model(med_model));
    let med_dp = Dataplane::from_snapshot(&med_snap);
    let mut col_tbl = RoutesQuestion::new().execute(&med_dp);
    assert_eq!(col_tbl.len(), 300);
    assert!(col_tbl.row_at(0).is_some());
    assert!(col_tbl.row_at(299).is_some());
    assert!(col_tbl.row_at(300).is_none());
    col_tbl.sort_rows();
    col_tbl.truncate_rows(200);
    assert_eq!(col_tbl.len(), 200);
    assert!(col_tbl.to_json().is_ok());
    assert_eq!(col_tbl.rows().len(), 200);

    // Exercise DifferentialRoutesQuestion packed prefix/protocol filter paths.
    let diff_q = DifferentialRoutesQuestion::new()
        .with_prefix("10.0.0.0/24".parse().expect("pfx"))
        .with_protocols(vec![RouteProtocol::Static]);
    let _ = diff_q.execute(&bulk_dp, &med_dp);
    let _ = DifferentialRoutesQuestion::new()
        .with_nodes(vec!["r_med".to_string()])
        .with_vrfs(vec!["default".to_string()])
        .execute(&med_dp, &dp0);

    // Exercise custom-driver non-stock parse_into_tree and load_fast paths in hier_config_core.
    let mut custom_drv = Driver::for_platform(Platform::CiscoIos);
    custom_drv
        .rules
        .per_line_sub
        .push(hier_config_core::PerLineSubRule {
            search: "FOO_TOKEN".to_string(),
            replace: "BAR_TOKEN".to_string(),
        });
    custom_drv
        .rules
        .indent_adjust
        .push(hier_config_core::IndentAdjustRule {
            start_expression: "^interface ".to_string(),
            end_expression: "^!$".to_string(),
        });
    let custom_tree = hier_config_core::parse_tree(
        custom_drv.clone(),
        "hostname FOO_TOKEN\ninterface Gi0/0\n description hi\n!\n",
    )
    .expect("custom parse_tree");
    assert!(
        custom_tree
            .dump_simple(false)
            .iter()
            .any(|l| l.contains("BAR_TOKEN"))
    );
    let custom_fast = parse_fast(
        custom_drv,
        &["hostname FOO_TOKEN", "interface Gi0/0", "  description hi"],
        false,
    )
    .expect("custom parse_fast");
    assert!(
        custom_fast
            .dump_simple(false)
            .iter()
            .any(|l| l.contains("BAR_TOKEN"))
    );

    // Exercise Columnar encoding/decoding across mixed AnswerValue variants (Null, Bool, UInt, Int, List, Map).
    let mix_cols = vec![
        AnswerColumn::new("flag", AnswerColumnType::Boolean),
        AnswerColumn::new("score", AnswerColumnType::String),
        AnswerColumn::new("tags", AnswerColumnType::List),
        AnswerColumn::new("meta", AnswerColumnType::Object),
    ];
    let mix_rows: Vec<AnswerRow> = (0..300i64)
        .map(|i| {
            let mut obj = BTreeMap::new();
            obj.insert("k".to_string(), AnswerValue::Int(i));
            let val = match i % 5 {
                0 => AnswerValue::Null,
                1 => AnswerValue::Bool(i % 2 == 0),
                2 => AnswerValue::UInt(i as u64),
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
    assert_eq!(mix_tbl.len(), 300);
    assert!(mix_tbl.row_at(0).is_some());
    assert!(mix_tbl.to_json().is_ok());

    // Exercise Columnar Constant + RLE + Dictionary permute_in_place & truncate_in_place via sort_rows.
    let enc_cols = vec![
        AnswerColumn::new("key", AnswerColumnType::Integer),
        AnswerColumn::new("const_col", AnswerColumnType::String),
        AnswerColumn::new("rle_col", AnswerColumnType::String),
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
    assert_eq!(enc_tbl.len(), 250);
    assert_eq!(enc_tbl.rows().len(), 250);

    // Exercise FleetPolicyStore word-level 128-bit hashing across object/service/zone rules.
    let mut fps = hier_config_topology::FleetPolicyStore::new();
    let mut dev_fp = NeutralConfig::new();
    let mut ng = hier_config_ir::NetworkObjectGroup::new("CORP_NETS");
    ng.prefixes.push("10.0.0.0/24".parse().expect("v4 prefix"));
    ng.ipv6_prefixes
        .push("2001:db8::/32".parse().expect("v6 prefix"));
    dev_fp
        .security_mut()
        .network_object_groups
        .insert("CORP_NETS".to_string(), Arc::new(ng));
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
        .insert("WEB_SVC".to_string(), Arc::new(sg));
    let mut devs = BTreeMap::from([
        (
            "fw1".to_string(),
            NeutralDeviceConfig::from_model(dev_fp.clone()),
        ),
        ("fw2".to_string(), NeutralDeviceConfig::from_model(dev_fp)),
    ]);
    fps.intern_devices_in_place(&mut devs);
    assert_eq!(devs.len(), 2);
}

#[test]
fn test_policy_path_resiliency_symmetry_api_invariants() {
    use hier_config_questions::{
        ControlPlaneSecurityKind, FindingSeverity, PolicyFlowTuple, PolicyHopAction,
        ResiliencyIssueKind, RouteLeakScenario, SiteSymmetryQuestion, extract_config_signature,
        jaccard_similarity,
    };

    // PolicyFlowTuple & PolicyHopAction formatting invariants.
    let tcp_tuple = PolicyFlowTuple {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 10, 50)),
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
    assert_eq!(tcp_tuple.format_src(), "10.1.0.10:50000");
    assert_eq!(tcp_tuple.format_dst(), "172.16.10.50:443");
    assert_eq!(udp_tuple.format_src(), "10.1.0.10:50000");
    assert_eq!(icmp_tuple.format_src(), "10.1.0.10");
    assert_eq!(icmp_tuple.format_dst(), "172.16.10.50");
    for tuple in [tcp_tuple, udp_tuple, icmp_tuple, other_tuple] {
        assert!(!format!("{tuple}").is_empty());
    }
    for action in [
        PolicyHopAction::Permit,
        PolicyHopAction::SessionPermit,
        PolicyHopAction::Deny,
        PolicyHopAction::Skipped,
    ] {
        assert_eq!(format!("{action}"), action.as_str());
    }

    // Resiliency & Control-Plane Security Display/as_str invariants.
    for sev in [
        FindingSeverity::Critical,
        FindingSeverity::High,
        FindingSeverity::Medium,
        FindingSeverity::Low,
    ] {
        assert_eq!(format!("{sev}"), sev.as_str());
    }
    for kind in [
        ResiliencyIssueKind::SinglePointOfFailure,
        ResiliencyIssueKind::MlagOrphanPort,
        ResiliencyIssueKind::UntrackedStaticRoute,
        ResiliencyIssueKind::FhrpStpTrombone,
        ResiliencyIssueKind::AsymmetricStatefulFailover,
        ResiliencyIssueKind::RecoveryTimerViolation,
        ResiliencyIssueKind::PostFailoverCapacityViolation,
    ] {
        assert_eq!(format!("{kind}"), kind.as_str());
    }
    for kind in [
        ControlPlaneSecurityKind::MissingBgpMaxPrefix,
        ControlPlaneSecurityKind::MissingBgpAuth,
        ControlPlaneSecurityKind::MismatchedBgpAuth,
        ControlPlaneSecurityKind::MissingEbgpImportPolicy,
        ControlPlaneSecurityKind::MissingEbgpExportPolicy,
        ControlPlaneSecurityKind::MissingControlPlanePolicy,
    ] {
        assert_eq!(format!("{kind}"), kind.as_str());
    }
    for sc in [
        RouteLeakScenario::DefaultRouteLeak,
        RouteLeakScenario::rfc1918_default(),
        RouteLeakScenario::MoreSpecificHijack {
            prefix: "10.0.0.0/25".parse().expect("pfx"),
        },
        RouteLeakScenario::CustomPrefixes {
            prefixes: vec!["203.0.113.0/24".parse().expect("pfx")],
        },
    ] {
        assert!(!sc.prefixes().is_empty());
    }

    // SiteSymmetry helpers: jaccard_similarity + extract_config_signature + empty snapshot.
    let empty_map: BTreeMap<String, usize> = BTreeMap::new();
    assert!((jaccard_similarity(&empty_map, &empty_map) - 1.0).abs() < f64::EPSILON);
    let m1 = BTreeMap::from([("a".to_string(), 2usize), ("b".to_string(), 1)]);
    let m2 = BTreeMap::from([("a".to_string(), 1usize), ("c".to_string(), 1)]);
    assert!(jaccard_similarity(&m1, &m2) > 0.0 && jaccard_similarity(&m1, &m2) < 1.0);
    let sig = extract_config_signature(&NeutralConfig::new());
    assert!(!sig.fingerprint_hex.is_empty());
    let empty_report = SiteSymmetryQuestion::new().execute(&NetworkSnapshot::new());
    assert_eq!(empty_report.total_sites, 0);
    assert_eq!(empty_report.canonical_cohort_count(), 0);
    assert!(empty_report.site_cohort("none").is_none());
    let empty_table = empty_report.to_answer_table();
    assert_eq!(empty_table.len(), 0);

    // Exercise extract_device_signature and PolicyPathQuestion on a minimal snapshot.
    let mut model = NeutralConfig::new();
    let mut iface = hier_config_ir::NeutralInterface::new("GigabitEthernet0/0");
    iface.protocols_mut().stp = Some(hier_config_ir::StpInterfaceConfig {
        portfast: true,
        bpdu_guard: true,
        root_guard: true,
        loop_guard: true,
        ..hier_config_ir::StpInterfaceConfig::default()
    });
    model
        .interfaces
        .insert("GigabitEthernet0/0".to_string(), iface);
    model
        .routing
        .ospfv3_processes
        .push(hier_config_ir::Ospfv3Process::new("1"));
    let snap = NetworkSnapshot::new().with_device("edge01", NeutralDeviceConfig::from_model(model));
    let dev_sig =
        hier_config_questions::extract_device_signature(snap.device("edge01").expect("edge01"));
    assert!(!dev_sig.features.is_empty());
    let no_delim_report = SiteSymmetryQuestion::new()
        .with_site_delimiter("")
        .execute(&snap);
    assert_eq!(no_delim_report.total_sites, 1);
    let dp = Dataplane::from_snapshot(&snap);
    let empty_pp = hier_config_questions::PolicyPathQuestion::new(
        StartLocation::node_vrf("edge01", "default"),
        Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ip_protocol: 6,
            src_port: 12345,
            dst_port: 443,
            icmp_type: 0,
            icmp_code: 0,
            tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
        },
    )
    .with_max_hops(4)
    .with_bidirectional(false)
    .with_ignore_filters(true)
    .execute(&dp);
    assert!(!empty_pp.to_answer_table().is_empty());

    // Exercise Tier 0 scale optimizations: provenance elision by default,
    // ResidualConfig::empty_for_platform zero-rules driver, parallel initial RIB
    // streaming + parallel BGP AtomicUsize work-stealing (>= 64 devices).
    let ref_dev = NeutralDeviceConfig::from_model(NeutralConfig::new());
    assert!(ref_dev.provenance.is_none());

    let mut par_snap = NetworkSnapshot::new();
    for idx in 0u8..68 {
        let mut m = NeutralConfig::new();
        let mut lo = hier_config_ir::NeutralInterface::new("Loopback0");
        lo.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(10, 200, 0, idx + 1), 32).expect("lo"));
        m.interfaces.insert("Loopback0".to_string(), lo);
        let mut eth = hier_config_ir::NeutralInterface::new("GigabitEthernet0/0");
        eth.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(10, 201, 0, idx + 1), 24).expect("eth"));
        m.interfaces.insert("GigabitEthernet0/0".to_string(), eth);
        let mut bgp = hier_config_ir::BgpProcess::new(65000 + u32::from(idx));
        bgp.networks.push(IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::new(10, 200, 0, idx + 1), 32).expect("net"),
        ));
        if idx > 0 {
            let mut nbr =
                hier_config_ir::BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 201, 0, 1)));
            nbr.remote_as = Some(65000);
            bgp.neighbors.insert(nbr.peer_ip, nbr);
        } else {
            for peer_idx in 1u8..68 {
                let mut nbr = hier_config_ir::BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(
                    10,
                    201,
                    0,
                    peer_idx + 1,
                )));
                nbr.remote_as = Some(65000 + u32::from(peer_idx));
                bgp.neighbors.insert(nbr.peer_ip, nbr);
            }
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
    let par_dp = Dataplane::from_snapshot_lazy(&par_snap);
    assert!(par_dp.ribs().contains_key("par-r0"));

    // Exercise Tier A wins: VlanSet inline/bitmap/serde/remove/clear + RoutePolicy::is_prefix_independent.
    let mut vs = hier_config_ir::VlanSet::new();
    assert!(vs.is_empty());
    for vid in [10u16, 20, 30, 40, 50] {
        assert!(vs.insert(vid));
    }
    assert!(!vs.insert(50));
    assert!(!vs.insert(5000));
    assert!(!vs.contains(&5000));
    assert!(vs.contains(&30));
    assert_eq!(vs.len(), 5);
    assert_eq!(vs, BTreeSet::from([10, 20, 30, 40, 50]));
    assert_eq!(BTreeSet::from([10, 20, 30, 40, 50]), vs);
    let vs_json = serde_json::to_string(&vs).expect("vlan set json");
    let vs_back: hier_config_ir::VlanSet = serde_json::from_str(&vs_json).expect("vlan set deser");
    assert_eq!(vs_back, vs);
    let mut hasher = DefaultHasher::new();
    Hash::hash(&vs, &mut hasher);
    assert!(vs.remove(&30));
    assert!(!vs.remove(&30));
    assert!(!vs.remove(&5000));
    let mut small = hier_config_ir::VlanSet::from([2u16, 1]);
    assert!(small.remove(&1));
    assert!(!small.remove(&99));
    let _ = format!("{small:?} {:?}", small.iter());
    let from_bt = hier_config_ir::VlanSet::from(BTreeSet::from([7u16, 8]));
    assert_eq!(from_bt.into_iter().collect::<Vec<_>>(), vec![7, 8]);
    vs.clear();
    assert!(vs.is_empty());

    let mut indep_pol = hier_config_ir::RoutePolicy {
        name: "SET_LP".to_string(),
        statements: vec![hier_config_ir::RoutePolicyStatement::new(
            RoutePolicyAction::Permit,
        )],
    };
    assert!(indep_pol.is_prefix_independent());
    indep_pol.statements[0]
        .match_prefix_lists
        .push("PL1".to_string());
    assert!(!indep_pol.is_prefix_independent());
}

#[test]
fn test_neutral_v2_merge_diff_builders_and_cohesion_invariants() {
    use hier_config_ir::{
        AclAction, AclEntry, AclLine, BgpIpv6Neighbor, BgpNeighbor, BgpProcess, DEFAULT_VRF,
        DeviceRole, EigrpProcess, FhrpProtocol, FirstHopRedundancyGroup, InterfaceConfig,
        InterfaceServicesConfig, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6AclLine, Ipv6Prefix,
        IsisProcess, MulticastConfig, NeutralConfig, NeutralVlan, NeutralVrf, OspfProcess,
        Ospfv3Process, PimMode, RipProcess, SecretValue, StaticRoute, StaticRouteNextHop,
        SwitchportMode, VrfMulticastConfig,
    };
    use std::net::{IpAddr, Ipv4Addr};

    let mut base_eth = InterfaceConfig::new("Ethernet1")
        .with_description("base")
        .with_enabled(false)
        .with_mtu(1500)
        .with_bandwidth_kbps(10_000_000)
        .with_bundle_id("Port-Channel1")
        .with_vrf("CORP")
        .with_ipv4_address("10.1.0.1/31".parse().expect("v4"))
        .with_ipv6_address("2001:db8::1/64".parse().expect("v6"))
        .with_switchport_mode(SwitchportMode::Trunk)
        .with_access_vlan(10)
        .with_native_vlan(1)
        .with_ingress_ipv4_acl("IN_V4")
        .with_egress_ipv4_acl("OUT_V4");
    base_eth
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::ActiveGateway,
            group_id: 0,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
            priority: 100,
            preempt: false,
            virtual_mac: Some("00:00:5e:00:53:01".to_string()),
            auth: Some(SecretValue::new("secret-key")),
        });
    base_eth.services_mut().speed = Some("10000".to_string());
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
                .with_router_id(Ipv4Addr::new(10, 0, 0, 1))
                .with_neighbor(BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0))))
                .with_network(IpPrefix::V4("10.10.0.0/24".parse().expect("v4")))
                .with_maximum_paths(4),
        )
        .with_ospf_process(OspfProcess::new("1"))
        .with_static_route(StaticRoute::new(
            IpPrefix::V4("192.0.2.0/24".parse().expect("v4")),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0)),
            },
        ))
        .with_vlan(NeutralVlan {
            id: 100,
            name: Some("OLD".to_string()),
            active: Some(false),
            extensions: None,
        });
    base.routing.ospfv3_processes.push(Ospfv3Process::new("1"));
    base.routing.isis_processes.push(IsisProcess::new("CORE"));
    base.routing.eigrp_processes.push(EigrpProcess::new(100));
    base.routing.rip_processes.push(RipProcess::new());
    let mut base_mc = MulticastConfig::default();
    base_mc.vrfs.insert(
        DEFAULT_VRF.to_string(),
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
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::ActiveGateway,
            group_id: 0,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
            priority: 120,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    ov_eth.services = Some(Box::new(InterfaceServicesConfig {
        voice_vlan: Some(200),
        poe_enabled: Some(true),
        ip_redirects: Some(false),
        ipv6_redirects: Some(false),
        sflow_enabled: Some(true),
        cdp_enabled: Some(true),
        udld_mode: Some("aggressive".to_string()),
        service_policy_in: Some("QOS_IN".to_string()),
        service_policy_out: Some("QOS_OUT".to_string()),
        qos_trust: Some("dscp".to_string()),
        loop_protect_vlans: Some("10-20".to_string()),
        switchport_description: Some("sw".to_string()),
        lacp_fallback_mode: Some("individual".to_string()),
        lacp_fallback_timeout: Some(90),
        ..InterfaceServicesConfig::default()
    }));

    let mut overlay = NeutralConfig::new()
        .with_interface(ov_eth)
        .with_bgp_process(
            BgpProcess::new(65001)
                .with_vrf("CORP")
                .with_neighbor(BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)))),
        )
        .with_ospf_process(OspfProcess::new("1"))
        .with_vlan(NeutralVlan {
            id: 100,
            name: Some("NEW".to_string()),
            active: None,
            extensions: None,
        });
    overlay
        .routing
        .ospfv3_processes
        .push(Ospfv3Process::new("1"));
    overlay
        .routing
        .isis_processes
        .push(IsisProcess::new("CORE"));
    overlay.routing.eigrp_processes.push(EigrpProcess::new(100));
    overlay.routing.rip_processes.push(RipProcess::new());
    let mut ov_mc = MulticastConfig::default();
    ov_mc.vrfs.insert(
        DEFAULT_VRF.to_string(),
        VrfMulticastConfig {
            ssm_enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    ov_mc.interface_mut("Ethernet1").igmp_enabled = true;
    ov_mc.interface_mut("Ethernet1").pim_local_interface = Some("Loopback0".to_string());
    overlay.routing.multicast = Some(Box::new(ov_mc));

    let merged = base.merge(&overlay);
    assert!(!merged.interfaces["Ethernet1"].is_enabled());
    assert_eq!(merged.routing.bgp_processes.len(), 1);
    assert_eq!(merged.routing.ospf_processes.len(), 1);
    assert_eq!(merged.routing.ospfv3_processes.len(), 1);
    assert_eq!(merged.routing.isis_processes.len(), 1);
    assert_eq!(merged.routing.eigrp_processes.len(), 1);
    assert_eq!(merged.routing.rip_processes.len(), 1);

    let diff = base.semantic_diff(&merged);
    assert!(!diff.is_empty());
    assert!(base.semantic_diff(&base).is_empty());

    let mut v4: AclEntry<Ipv4Prefix> = AclLine::new(AclAction::Permit);
    v4.protocol = IpProtocol::Tcp;
    let mut v6: AclEntry<Ipv6Prefix> = Ipv6AclLine::new(AclAction::Permit);
    v6.protocol = IpProtocol::Tcp;
    assert_eq!(v4.action, v6.action);

    let mut v6_peer = BgpNeighbor::new("2001:db8::1".parse().expect("ip"));
    v6_peer.route_reflector_client = true;
    v6_peer.send_community = true;
    let converted = BgpIpv6Neighbor::from_bgp_neighbor(&v6_peer).expect("ipv6 peer");
    assert!(converted.route_reflector_client);
}
