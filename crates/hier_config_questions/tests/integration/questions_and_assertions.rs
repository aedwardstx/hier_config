//! Integration tests exercising all Batfish-analogous questions and composable
//! assertions across multi-vendor IOS/EOS/Junos snapshots and `Tree::future()`
//! differential reachability workflows.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, config_from_text};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix,
    PortRange as HsPortRange, RouteProtocol, StartLocation, TcpFlags, TcpFlagsMatch,
};
use hier_config_ir::{
    AclAction, IpPrefix as IrIpPrefix, Ipv4Prefix as IrIpv4Prefix, StructureKind,
};
use hier_config_questions::{
    AnswerTable, AnswerValue, Assertion, BidirectionalTracerouteQuestion,
    DifferentialReachabilityQuestion, EdgeType, EdgesQuestion, FilterLineReachabilityQuestion,
    HeaderConstraint, InterfacePropertiesQuestion, QuestionError, ReachabilityQuestion,
    RoutesQuestion, SearchFiltersQuestion, TestFiltersQuestion, TracerouteQuestion,
    UndefinedReferencesQuestion, UnusedStructuresQuestion, assert_all_flows_accepted,
    assert_disposition_equals, assert_no_flows_accepted, assert_no_shadowed_filter_lines,
    assert_row_count, assert_zero_undefined_references,
};
use hier_config_topology::{HostEndpoint, Layer1Topology, NetworkSnapshot, NodeInterface};
use serde::Deserialize;

fn testdata_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("testdata/batfish")
}

fn detect_platform(text: &str) -> Platform {
    let first_line = text.lines().next().unwrap_or_default().to_ascii_lowercase();
    if first_line.contains("arista") {
        Platform::AristaEos
    } else if first_line.contains("juniper") {
        Platform::JuniperJunos
    } else {
        Platform::CiscoIos
    }
}

fn strip_rancid_header(text: &str) -> String {
    text.lines()
        .filter(|line| !line.trim_start().starts_with("! RANCID-CONTENT-TYPE:"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[derive(Debug, Deserialize)]
struct BatfishL1File {
    edges: Vec<BatfishL1Edge>,
}

#[derive(Debug, Deserialize)]
struct BatfishL1Edge {
    node1: BatfishL1Endpoint,
    node2: BatfishL1Endpoint,
}

#[derive(Debug, Deserialize)]
struct BatfishL1Endpoint {
    hostname: String,
    #[serde(rename = "interfaceName")]
    interface_name: String,
}

#[derive(Debug, Deserialize)]
struct BatfishHostFile {
    hostname: String,
    #[serde(rename = "hostInterfaces")]
    host_interfaces: std::collections::BTreeMap<String, BatfishHostIface>,
}

#[derive(Debug, Deserialize)]
struct BatfishHostIface {
    name: String,
    prefix: String,
    gateway: Option<Ipv4Addr>,
}

fn load_batfish_testrig(name: &str) -> NetworkSnapshot {
    let dir = testdata_root().join(name);
    let mut snapshot = NetworkSnapshot::new();

    let configs_dir = dir.join("configs");
    let mut cfg_paths: Vec<PathBuf> = fs::read_dir(&configs_dir)
        .expect("read configs dir")
        .map(|e| e.expect("entry").path())
        .collect();
    cfg_paths.sort();

    for path in cfg_paths {
        let raw = fs::read_to_string(&path).expect("read config");
        let platform = detect_platform(&raw);
        let cleaned = strip_rancid_header(&raw);
        let tree = config_from_text(platform, &cleaned).expect("parse vendor config");
        let neutral = lower_tree(&tree).expect("lower vendor config");
        let hostname = neutral.neutral.system.hostname.clone().unwrap_or_else(|| {
            path.file_stem()
                .expect("stem")
                .to_string_lossy()
                .into_owned()
        });
        snapshot = snapshot.with_device(hostname, neutral);
    }

    let hosts_dir = dir.join("hosts");
    if hosts_dir.is_dir() {
        let mut host_paths: Vec<PathBuf> = fs::read_dir(&hosts_dir)
            .expect("read hosts dir")
            .map(|e| e.expect("entry").path())
            .collect();
        host_paths.sort();

        for path in host_paths {
            let raw = fs::read_to_string(&path).expect("read host json");
            let parsed: BatfishHostFile = serde_json::from_str(&raw).expect("parse host json");
            for iface in parsed.host_interfaces.values() {
                let prefix: IrIpv4Prefix = iface.prefix.parse().expect("parse host ipv4 prefix");
                let mut host = HostEndpoint::new(&parsed.hostname, &iface.name).with_ipv4(prefix);
                if let Some(gw) = iface.gateway {
                    host = host.with_gateway_ipv4(gw);
                }
                snapshot = snapshot.with_host(host);
            }
        }
    }

    let l1_path = dir.join("batfish/layer1_topology.json");
    if l1_path.is_file() {
        let raw = fs::read_to_string(&l1_path).expect("read layer1 json");
        let parsed: BatfishL1File = serde_json::from_str(&raw).expect("parse layer1 json");
        let mut l1 = Layer1Topology::new();
        for edge in parsed.edges {
            l1.add_edge(hier_config_topology::Layer1Edge::new(
                NodeInterface::new(edge.node1.hostname, edge.node1.interface_name),
                NodeInterface::new(edge.node2.hostname, edge.node2.interface_name),
            ));
        }
        snapshot = snapshot.with_layer1(l1);
    }

    snapshot
}

const fn tcp_v4_flow(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

const fn tcp_v6_flow(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V6(src),
        dst_ip: IpAddr::V6(dst),
        ip_protocol: 6,
        src_port,
        dst_port,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

#[test]
fn static_l3_ios_eos_junos_edges_routes_and_interfaces() {
    let snapshot = load_batfish_testrig("static_l3_ios_eos_junos");
    let dataplane = Dataplane::from_snapshot(&snapshot);

    // 1. EdgesQuestion: Layer1, Layer2, Layer3
    let l1_edges = EdgesQuestion::new(EdgeType::Layer1).execute_dataplane(&dataplane);
    assert!(assert_row_count(&l1_edges, 8).is_passed());

    let l2_edges = EdgesQuestion::new(EdgeType::Layer2)
        .with_nodes(vec!["r2-eos".to_string()])
        .execute(&snapshot);
    assert!(!l2_edges.is_empty());

    let l3_edges = EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(&dataplane);
    assert!(
        Assertion::RowCountAtLeast { min: 8 }
            .evaluate(&l3_edges)
            .is_passed()
    );

    // 2. RoutesQuestion with filters
    let all_routes = RoutesQuestion::new().execute(&dataplane);
    assert!(!all_routes.is_empty());

    let null_prefix = IrIpPrefix::V4("203.0.113.192/26".parse().expect("prefix"));
    let r2_null_routes = RoutesQuestion::new()
        .with_nodes(vec!["r2-eos".to_string()])
        .with_vrfs(vec!["default".to_string()])
        .with_prefix(null_prefix)
        .with_protocols(vec![RouteProtocol::Static])
        .execute(&dataplane);
    assert!(assert_row_count(&r2_null_routes, 1).is_passed());
    assert_eq!(
        r2_null_routes.rows()[0]
            .get("next_hop_type")
            .and_then(AnswerValue::as_str),
        Some("discard")
    );

    // 3. InterfacePropertiesQuestion
    let r1_ifaces = InterfacePropertiesQuestion::new()
        .with_nodes(vec!["r1-ios".to_string()])
        .with_vrfs(vec!["default".to_string()])
        .with_only_active(true)
        .execute(&snapshot);
    assert!(assert_row_count(&r1_ifaces, 3).is_passed());

    let r1_g0 = InterfacePropertiesQuestion::new()
        .with_nodes(vec!["r1-ios".to_string()])
        .with_interfaces(vec!["GigabitEthernet0/0".to_string()])
        .execute(&snapshot);
    assert!(assert_row_count(&r1_g0, 1).is_passed());
}

#[test]
fn static_l3_ios_eos_junos_traceroute_and_reachability() {
    let snapshot = load_batfish_testrig("static_l3_ios_eos_junos");
    let dataplane = Dataplane::from_snapshot(&snapshot);

    // 1. TracerouteQuestion & BidirectionalTracerouteQuestion (host1 -> host2)
    let flow_h1_to_h2 = tcp_v4_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 10),
        49_152,
        443,
    );
    let tr_table =
        TracerouteQuestion::new(StartLocation::node_vrf("host1", "default"), flow_h1_to_h2)
            .with_max_hops(16)
            .execute(&dataplane);
    assert!(assert_all_flows_accepted(&tr_table).is_passed());
    assert!(assert_disposition_equals(&tr_table, FlowDisposition::Accepted).is_passed());
    assert!(assert_no_flows_accepted(&tr_table).is_failed());
    assert_eq!(
        tr_table.rows()[0]
            .get("hop_count")
            .and_then(AnswerValue::as_u64),
        Some(5)
    );

    let bidir_table = BidirectionalTracerouteQuestion::new(
        StartLocation::node_vrf("host1", "default"),
        flow_h1_to_h2,
    )
    .with_max_hops(16)
    .execute(&dataplane);
    assert!(assert_row_count(&bidir_table, 1).is_passed());
    assert_eq!(
        bidir_table.rows()[0]
            .get("bidirectional_success")
            .and_then(AnswerValue::as_bool),
        Some(true)
    );

    // Null-routed flow from host1 -> 203.0.113.200
    let flow_null = tcp_v4_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 200),
        50_000,
        80,
    );
    let null_tr = TracerouteQuestion::new(StartLocation::node_vrf("host1", "default"), flow_null)
        .execute(&dataplane);
    assert!(assert_disposition_equals(&null_tr, FlowDisposition::NullRouted).is_passed());
    assert!(assert_no_flows_accepted(&null_tr).is_passed());

    let null_bidir = BidirectionalTracerouteQuestion::new(
        StartLocation::node_vrf("host1", "default"),
        flow_null,
    )
    .execute(&dataplane);
    assert_eq!(
        null_bidir.rows()[0]
            .get("bidirectional_success")
            .and_then(AnswerValue::as_bool),
        Some(false)
    );
    assert!(
        null_bidir.rows()[0]
            .get("reverse_disposition")
            .is_some_and(AnswerValue::is_null)
    );

    // 2. Symbolic ReachabilityQuestion (host1 -> host2/32)
    let headers = HeaderConstraint::ipv4()
        .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(192, 0, 2, 10), 32).expect("v4"))
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).expect("v4"))
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(443))
        .with_tcp_flags(TcpFlagsMatch::new(TcpFlags::SYN, TcpFlags::SYN));

    let reach = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("host1", "default"))
        .with_headers(headers)
        .with_actions(vec![FlowDisposition::Accepted])
        .with_max_hops(16)
        .execute(&dataplane)
        .expect("reachability");
    assert!(
        Assertion::AllFlowsAccepted
            .and(Assertion::RowCount { expected: 1 })
            .evaluate(&reach)
            .is_passed()
    );

    // JSON round-trip determinism
    let json = reach.to_json().expect("json");
    let decoded: AnswerTable = serde_json::from_str(&json).expect("decode");
    assert_eq!(decoded, reach);
}

#[test]
fn differential_reachability_detects_remediation_breaking_and_fixing_connectivity() {
    let base_snapshot = load_batfish_testrig("static_l3_ios_eos_junos");
    let r2_raw =
        fs::read_to_string(testdata_root().join("static_l3_ios_eos_junos/configs/r2-eos.cfg"))
            .expect("read r2-eos");
    let r2_running =
        config_from_text(Platform::AristaEos, &strip_rancid_header(&r2_raw)).expect("parse r2");

    // Remediation that removes the static route to host2's subnet on r2-eos
    let breaking_remediation = config_from_text(
        Platform::AristaEos,
        "no ip route 203.0.113.0/26 198.51.100.6",
    )
    .expect("parse remediation");
    let r2_broken_future = r2_running
        .future(&breaking_remediation, false)
        .expect("compute future tree");
    let r2_broken_neutral = lower_tree(&r2_broken_future).expect("lower broken future");

    let broken_snapshot = base_snapshot
        .clone()
        .with_device("r2-eos", r2_broken_neutral);

    let dst_host2 = HeaderConstraint::ipv4()
        .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(192, 0, 2, 10), 32).expect("src"))
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).expect("dst"));

    let diff_q = DifferentialReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("host1", "default"))
        .with_headers(dst_host2)
        .with_target_dispositions(vec![FlowDisposition::Accepted])
        .with_max_hops(16);

    // 1. Identical snapshots -> zero diff
    let zero_diff = diff_q
        .execute_snapshots(&base_snapshot, &base_snapshot)
        .expect("identical diff");
    assert!(
        Assertion::NoReachabilityDiff
            .evaluate(&zero_diff)
            .is_passed()
    );

    // 2. Running -> broken future -> decreased reachability detected!
    let break_diff = diff_q
        .execute_snapshots(&base_snapshot, &broken_snapshot)
        .expect("break diff");
    assert!(
        Assertion::NoReachabilityDiff
            .evaluate(&break_diff)
            .is_failed()
    );
    assert!(assert_row_count(&break_diff, 1).is_passed());
    assert_eq!(
        break_diff.rows()[0]
            .get("change")
            .and_then(AnswerValue::as_str),
        Some("decreased")
    );
    assert_eq!(
        break_diff.rows()[0]
            .get("reference_disposition")
            .and_then(AnswerValue::as_str),
        Some("accepted")
    );
    assert_eq!(
        break_diff.rows()[0]
            .get("candidate_disposition")
            .and_then(AnswerValue::as_str),
        Some("no_route")
    );

    // 3. Broken -> fixing remediation future -> increased reachability detected!
    let fixing_remediation =
        config_from_text(Platform::AristaEos, "ip route 203.0.113.0/26 198.51.100.6")
            .expect("parse fixing remediation");
    let r2_fixed_future = r2_broken_future
        .future(&fixing_remediation, false)
        .expect("compute fixed future");
    let fixed_snapshot = broken_snapshot
        .clone()
        .with_device("r2-eos", lower_tree(&r2_fixed_future).expect("lower fixed"));

    let fix_diff = diff_q
        .execute_snapshots(&broken_snapshot, &fixed_snapshot)
        .expect("fix diff");
    assert!(assert_row_count(&fix_diff, 1).is_passed());
    assert_eq!(
        fix_diff.rows()[0]
            .get("change")
            .and_then(AnswerValue::as_str),
        Some("increased")
    );
    assert_eq!(
        fix_diff.rows()[0]
            .get("reference_disposition")
            .and_then(AnswerValue::as_str),
        Some("no_route")
    );
    assert_eq!(
        fix_diff.rows()[0]
            .get("candidate_disposition")
            .and_then(AnswerValue::as_str),
        Some("accepted")
    );
}

#[test]
fn acl_shadowing_ios_filter_line_reachability_and_test_filters() {
    let snapshot = load_batfish_testrig("acl_shadowing_ios");

    // 1. FilterLineReachabilityQuestion detects shadowed IPv4 & IPv6 lines
    let shadowed = FilterLineReachabilityQuestion::new()
        .with_nodes(vec!["fw1-ios".to_string()])
        .execute(&snapshot)
        .expect("filter line reachability");
    assert!(assert_no_shadowed_filter_lines(&shadowed).is_failed());
    // STD_MGMT line 1 (20 deny 192.0.2.10), EXT_EDGE_IN line 2 (30 permit tcp ... eq 80),
    // V6_EDGE_IN line 1 (sequence 20 deny tcp ... eq 443)
    assert!(assert_row_count(&shadowed, 3).is_passed());

    let ext_only = FilterLineReachabilityQuestion::new()
        .with_filters(vec!["EXT_EDGE_IN".to_string()])
        .execute(&snapshot)
        .expect("ext shadowed");
    assert!(assert_row_count(&ext_only, 1).is_passed());
    assert_eq!(
        ext_only.rows()[0]
            .get("unreachable_line_index")
            .and_then(AnswerValue::as_u64),
        Some(2)
    );

    // 2. TestFiltersQuestion (IPv4 HTTPS permit, IPv4 HTTP deny, IPv6 HTTPS permit)
    let https_flow = tcp_v4_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 10),
        50_000,
        443,
    );
    let tf_https = TestFiltersQuestion::new(https_flow)
        .with_nodes(vec!["fw1-ios".to_string()])
        .with_filters(vec!["EXT_EDGE_IN".to_string()])
        .execute(&snapshot);
    assert!(assert_row_count(&tf_https, 1).is_passed());
    assert_eq!(
        tf_https.rows()[0]
            .get("action")
            .and_then(AnswerValue::as_str),
        Some("permit")
    );
    assert_eq!(
        tf_https.rows()[0]
            .get("matched_line")
            .and_then(AnswerValue::as_u64),
        Some(0)
    );

    let plaintext_http_flow = tcp_v4_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(203, 0, 113, 10),
        50_000,
        80,
    );
    let tf_http = TestFiltersQuestion::new(plaintext_http_flow)
        .with_filters(vec!["EXT_EDGE_IN".to_string()])
        .execute(&snapshot);
    assert_eq!(
        tf_http.rows()[0]
            .get("action")
            .and_then(AnswerValue::as_str),
        Some("deny")
    );
    assert_eq!(
        tf_http.rows()[0]
            .get("matched_line")
            .and_then(AnswerValue::as_u64),
        Some(1)
    );

    let v6_https_flow = tcp_v6_flow(
        "2001:db8:1::10".parse().expect("v6"),
        "2001:db8:2::10".parse().expect("v6"),
        50_000,
        443,
    );
    let tf_v6 = TestFiltersQuestion::new(v6_https_flow)
        .with_filters(vec!["V6_EDGE_IN".to_string()])
        .execute(&snapshot);
    assert!(assert_row_count(&tf_v6, 1).is_passed());
    assert_eq!(
        tf_v6.rows()[0].get("action").and_then(AnswerValue::as_str),
        Some("permit")
    );
}

#[test]
fn acl_shadowing_ios_search_filters_and_references() {
    let snapshot = load_batfish_testrig("acl_shadowing_ios");

    // SearchFiltersQuestion (IPv4 & IPv6)
    let search_v4 = SearchFiltersQuestion::new(AclAction::Permit)
        .with_nodes(vec!["fw1-ios".to_string()])
        .with_filters(vec!["EXT_EDGE_IN".to_string()])
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(443)),
        )
        .execute(&snapshot)
        .expect("search v4");
    assert!(assert_row_count(&search_v4, 1).is_passed());
    assert_eq!(
        search_v4.rows()[0]
            .get("action")
            .and_then(AnswerValue::as_str),
        Some("permit")
    );

    let search_v4_http_permit = SearchFiltersQuestion::new(AclAction::Permit)
        .with_filters(vec!["EXT_EDGE_IN".to_string()])
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(80)),
        )
        .execute(&snapshot)
        .expect("search v4 http");
    assert!(assert_row_count(&search_v4_http_permit, 0).is_passed());

    let search_v6 = SearchFiltersQuestion::new(AclAction::Permit)
        .with_filters(vec!["V6_EDGE_IN".to_string()])
        .with_headers(
            HeaderConstraint::ipv6()
                .with_src_ipv6(
                    HsIpv6Prefix::new("2001:db8:1::".parse().expect("v6"), 64).expect("p6"),
                )
                .with_dst_ipv6(
                    HsIpv6Prefix::new("2001:db8:2::".parse().expect("v6"), 64).expect("p6"),
                )
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(443)),
        )
        .execute(&snapshot)
        .expect("search v6");
    assert!(assert_row_count(&search_v6, 1).is_passed());

    // Zero undefined references on clean fw1-ios
    let undef = UndefinedReferencesQuestion::new().execute(&snapshot);
    assert!(assert_zero_undefined_references(&undef).is_passed());
}

#[test]
fn vlan_lag_vrf_isolation_and_routes() {
    let snapshot = load_batfish_testrig("vlan_lag_vrf");
    let dataplane = Dataplane::from_snapshot(&snapshot);

    // L1 and L3 edges synthesized across sw1-eos VLANs and LAG members
    let l1_edges = EdgesQuestion::new(EdgeType::Layer1).execute_dataplane(&dataplane);
    assert!(assert_row_count(&l1_edges, 8).is_passed());

    let l3_edges = EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(&dataplane);
    assert!(
        Assertion::RowCountAtLeast { min: 4 }
            .evaluate(&l3_edges)
            .is_passed()
    );

    // VRF BLUE routes on r2-ios
    let blue_routes = RoutesQuestion::new()
        .with_nodes(vec!["r2-ios".to_string()])
        .with_vrfs(vec!["BLUE".to_string()])
        .execute(&dataplane);
    assert!(
        Assertion::RowCountAtLeast { min: 2 }
            .evaluate(&blue_routes)
            .is_passed()
    );

    // Traceroute in VRF BLUE from r2-ios to sw1-eos Vlan10 SVI (192.0.2.1) across access VLAN 10
    let blue_svi_flow = tcp_v4_flow(
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(192, 0, 2, 1),
        40_000,
        22,
    );
    let tr_blue_svi =
        TracerouteQuestion::new(StartLocation::node_vrf("r2-ios", "BLUE"), blue_svi_flow)
            .execute(&dataplane);
    assert!(assert_all_flows_accepted(&tr_blue_svi).is_passed());

    // VRF isolation: from VRF BLUE on r2-ios, VRF RED loopback (203.0.113.20) is unreachable (NoRoute)
    let cross_vrf = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("r2-ios", "BLUE"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 20), 32).expect("v4")),
        )
        .execute(&dataplane)
        .expect("vrf isolation reachability");
    assert!(assert_no_flows_accepted(&cross_vrf).is_passed());
    assert!(assert_disposition_equals(&cross_vrf, FlowDisposition::NoRoute).is_passed());

    // Without explicit L1, global L3 subnet inference peers r2-ios <-> r1-ios in VRF BLUE
    let mut inferred_snapshot = NetworkSnapshot::new();
    for (name, dev) in snapshot.devices() {
        inferred_snapshot = inferred_snapshot.with_device(name.clone(), dev.clone());
    }
    let inferred_dp = Dataplane::from_snapshot(&inferred_snapshot);
    let blue_lo_flow = tcp_v4_flow(
        Ipv4Addr::new(192, 0, 2, 2),
        Ipv4Addr::new(203, 0, 113, 10),
        40_000,
        22,
    );
    let tr_blue_lo =
        TracerouteQuestion::new(StartLocation::node_vrf("r2-ios", "BLUE"), blue_lo_flow)
            .execute(&inferred_dp);
    assert!(assert_all_flows_accepted(&tr_blue_lo).is_passed());
}

#[test]
fn undefined_references_and_unused_structures_questions() {
    let ios_cfg = "\
hostname r-bad
!
ip access-list extended USED_ACL
 10 permit ip any any
!
ip access-list extended ORPHAN_ACL
 10 permit tcp any any eq 22
!
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip access-group USED_ACL in
 ip access-group MISSING_ACL out
 no shutdown
!
end";
    let tree = config_from_text(Platform::CiscoIos, ios_cfg).expect("parse ios");
    let neutral = lower_tree(&tree).expect("lower ios");
    let snapshot = NetworkSnapshot::new().with_device("r-bad", neutral);

    let undef = UndefinedReferencesQuestion::new()
        .with_nodes(vec!["r-bad".to_string()])
        .with_structure_kinds(vec![StructureKind::Ipv4Acl])
        .execute(&snapshot);
    assert!(assert_zero_undefined_references(&undef).is_failed());
    assert!(assert_row_count(&undef, 1).is_passed());
    assert_eq!(
        undef.rows()[0]
            .get("structure_name")
            .and_then(AnswerValue::as_str),
        Some("MISSING_ACL")
    );

    let unused = UnusedStructuresQuestion::new()
        .with_nodes(vec!["r-bad".to_string()])
        .with_structure_kinds(vec![StructureKind::Ipv4Acl])
        .execute(&snapshot);
    assert!(assert_row_count(&unused, 1).is_passed());
    assert_eq!(
        unused.rows()[0]
            .get("structure_name")
            .and_then(AnswerValue::as_str),
        Some("ORPHAN_ACL")
    );

    // Clean ACL has zero shadowed lines
    let shadowed = FilterLineReachabilityQuestion::new()
        .with_filters(vec!["USED_ACL".to_string()])
        .execute(&snapshot)
        .expect("clean filter");
    assert!(assert_no_shadowed_filter_lines(&shadowed).is_passed());
}

#[test]
fn bdd_budget_exceeded_returns_typed_question_error() {
    let snapshot = load_batfish_testrig("acl_shadowing_ios");
    let err = FilterLineReachabilityQuestion::new()
        .with_max_bdd_nodes(1)
        .execute(&snapshot)
        .expect_err("tiny BDD budget should fail");
    assert!(matches!(err, QuestionError::BddLimit(_)));
    assert!(err.to_string().contains("BDD node limit exceeded"));
}

fn build_dual_stack_dataplane() -> Dataplane {
    let r1_cfg = "\
hostname r1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ipv6 address 2001:db8:ff::1/128
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ipv6 address 2001:db8:12::1/64
 no shutdown
ip route 203.0.113.0 255.255.255.0 198.51.100.2
ipv6 route 2001:db8:20::/64 2001:db8:12::2
ipv6 route 2001:db8:dead::/48 Null0
";
    let r2_cfg = "\
hostname r2
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ipv6 address 2001:db8:12::2/64
 no shutdown
interface GigabitEthernet0/1
 ip address 203.0.113.1 255.255.255.0
 ipv6 address 2001:db8:20::1/64
 no shutdown
";

    let r1_dev = lower_tree(&config_from_text(Platform::CiscoIos, r1_cfg).expect("parse r1"))
        .expect("lower r1");
    let mut r2_dev = lower_tree(&config_from_text(Platform::CiscoIos, r2_cfg).expect("parse r2"))
        .expect("lower r2");
    r2_dev.neutral.security_mut().ipv6_acls.insert(
        "V6_IN".to_owned(),
        hier_config_ir::Ipv6AccessList {
            name: "V6_IN".to_owned(),
            lines: vec![hier_config_ir::Ipv6AclLine {
                name: Some("10".to_owned()),
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: hier_config_ir::IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: vec![hier_config_ir::PortRange::new(443, 443).expect("pr")],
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
    if let Some(iface) = r2_dev.neutral.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().ingress_ipv6_acl = Some("V6_IN".to_owned());
    }

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1_dev)
        .with_device("r2", r2_dev);
    Dataplane::from_snapshot(&snap)
}

#[test]
fn dual_stack_reachability_question_dispatches_ipv6_and_merges_v4_v6_witnesses() {
    let dp = build_dual_stack_dataplane();
    let start = StartLocation::node_vrf("r1", hier_config_ir::DEFAULT_VRF);

    // 1. HeaderConstraint::encode_ipv6_fdd rejects V4 and encodes V6/any.
    let mut fdd_arena = hier_config_dataplane::FddArena::new();
    assert!(
        HeaderConstraint::ipv4()
            .encode_ipv6_fdd(&mut fdd_arena)
            .is_none()
    );
    assert!(
        HeaderConstraint::ipv6()
            .encode_ipv6_fdd(&mut fdd_arena)
            .is_some()
    );
    assert!(
        HeaderConstraint::any()
            .encode_ipv6_fdd(&mut fdd_arena)
            .is_some()
    );

    // 2. Unconstrained IPv6 query dispatches to FactoredReachabilityEngine::reachability_v6.
    let v6_table = ReachabilityQuestion::new()
        .with_start_location(start.clone())
        .with_headers(HeaderConstraint::ipv6())
        .execute(&dp)
        .expect("v6 reachability");
    let v6_disps: std::collections::BTreeSet<String> = v6_table
        .rows()
        .iter()
        .filter_map(|r| {
            r.get("disposition")
                .and_then(AnswerValue::as_str)
                .map(str::to_owned)
        })
        .collect();
    for expected in [
        "accepted",
        "delivered_to_subnet",
        "denied_in",
        "no_route",
        "null_routed",
    ] {
        assert!(
            v6_disps.contains(expected),
            "missing IPv6 disposition {expected}"
        );
    }

    // 3. Unconstrained dual-stack query (`ip_version: None`) runs V4 + V6 and merges witnesses
    //    deterministically (V4-only + V6-only dispositions both present; shared dispositions
    //    prefer IPv4 witnesses).
    let dual_table = ReachabilityQuestion::new()
        .with_start_location(start)
        .with_headers(HeaderConstraint::any())
        .execute(&dp)
        .expect("dual-stack reachability");
    let mut by_disp: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for row in dual_table.rows() {
        let disp = row
            .get("disposition")
            .and_then(AnswerValue::as_str)
            .expect("disp")
            .to_owned();
        let dst_ip = match row.get("witness_flow") {
            Some(AnswerValue::Map(m)) => m
                .get("dst_ip")
                .and_then(AnswerValue::as_str)
                .expect("dst_ip")
                .to_owned(),
            other => panic!("unexpected witness_flow: {other:?}"),
        };
        assert!(
            by_disp.insert(disp.clone(), dst_ip).is_none(),
            "duplicate disposition row for {disp}"
        );
    }

    // V6-only dispositions (`null_routed`, `denied_in`) must carry IPv6 witnesses.
    for v6_only in ["null_routed", "denied_in"] {
        let ip: IpAddr = by_disp
            .get(v6_only)
            .unwrap_or_else(|| panic!("missing {v6_only}"))
            .parse()
            .expect("valid ip");
        assert!(
            ip.is_ipv6(),
            "expected IPv6 witness for {v6_only}, got {ip}"
        );
    }
    // Shared dispositions (`accepted`, `delivered_to_subnet`, `no_route`) prefer IPv4 witnesses.
    for shared in ["accepted", "delivered_to_subnet", "no_route"] {
        let ip: IpAddr = by_disp
            .get(shared)
            .unwrap_or_else(|| panic!("missing {shared}"))
            .parse()
            .expect("valid ip");
        assert!(ip.is_ipv4(), "expected IPv4 witness for {shared}, got {ip}");
    }
}

#[test]
fn edges_execute_with_topology_matches_execute_and_respects_limit() {
    let snapshot = load_batfish_testrig("static_l3_ios_eos_junos");
    let topology = snapshot.synthesize();

    for edge_type in [EdgeType::Layer1, EdgeType::Layer2, EdgeType::Layer3] {
        let q = EdgesQuestion::new(edge_type);
        let direct = q.execute(&snapshot);
        let cached = q.execute_with_topology(&snapshot, &topology);
        assert_eq!(direct, cached, "mismatch for {edge_type:?}");

        let limited = EdgesQuestion::new(edge_type)
            .with_limit(2)
            .execute_with_topology(&snapshot, &topology);
        assert!(
            limited.len() <= 2,
            "limit=2 should cap {edge_type:?} rows, got {}",
            limited.len()
        );
        if direct.len() >= 2 {
            assert_eq!(limited.len(), 2);
        }
    }
}

#[test]
fn edges_layer2_summary_mode_returns_compact_broadcast_domains() {
    use hier_config_ir::{NeutralConfig, NeutralDeviceConfig, NeutralInterface, SwitchportMode};
    use hier_config_topology::{Layer1Topology, NodeInterface};

    let mut sw1 = NeutralConfig::new();
    let mut sw1_g1 = NeutralInterface::new("GigabitEthernet0/1");
    sw1_g1.l2_mut().mode = Some(SwitchportMode::Trunk);
    sw1_g1.l2_mut().allowed_vlans = hier_config_ir::VlanSet::from([10, 20]);
    sw1.interfaces.insert(sw1_g1.name.clone(), sw1_g1);

    let mut sw1_g2 = NeutralInterface::new("GigabitEthernet0/2");
    sw1_g2.l2_mut().mode = Some(SwitchportMode::Access);
    sw1_g2.l2_mut().access_vlan = Some(10);
    sw1.interfaces.insert(sw1_g2.name.clone(), sw1_g2);

    let mut sw2 = NeutralConfig::new();
    let mut sw2_g1 = NeutralInterface::new("GigabitEthernet0/1");
    sw2_g1.l2_mut().mode = Some(SwitchportMode::Trunk);
    sw2_g1.l2_mut().allowed_vlans = hier_config_ir::VlanSet::from([10, 20]);
    sw2.interfaces.insert(sw2_g1.name.clone(), sw2_g1);

    let mut sw2_g2 = NeutralInterface::new("GigabitEthernet0/2");
    sw2_g2.l2_mut().mode = Some(SwitchportMode::Access);
    sw2_g2.l2_mut().access_vlan = Some(20);
    sw2.interfaces.insert(sw2_g2.name.clone(), sw2_g2);

    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("sw1", "GigabitEthernet0/1"),
        NodeInterface::new("sw2", "GigabitEthernet0/1"),
    );

    let snapshot = NetworkSnapshot::new()
        .with_device("sw1", NeutralDeviceConfig::from_model(sw1))
        .with_device("sw2", NeutralDeviceConfig::from_model(sw2))
        .with_layer1(l1);
    let topology = snapshot.synthesize();

    let summary = EdgesQuestion::new(EdgeType::Layer2)
        .with_summary(true)
        .execute_with_topology(&snapshot, &topology);
    assert_eq!(
        summary.len(),
        2,
        "expected 2 broadcast domains (VLAN 10 and VLAN 20)"
    );
    let col_names: Vec<&str> = summary.columns().iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        col_names,
        vec!["Domain_Id", "Vlan", "Endpoint_Count", "Sample_Endpoints"]
    );
    let mut vlans: Vec<Option<u64>> = summary
        .rows()
        .iter()
        .map(|row| row.get("Vlan").and_then(AnswerValue::as_u64))
        .collect();
    vlans.sort_unstable();
    assert_eq!(vlans, vec![Some(10), Some(20)]);
    for row in summary.rows() {
        assert_eq!(
            row.get("Endpoint_Count").and_then(AnswerValue::as_u64),
            Some(3)
        );
        let sample = row
            .get("Sample_Endpoints")
            .and_then(AnswerValue::as_str)
            .expect("sample endpoints");
        assert!(sample.contains("sw1:GigabitEthernet0/1"));
        assert!(sample.contains("sw2:GigabitEthernet0/1"));
    }

    // Limit works on summary mode too.
    let limited_summary = EdgesQuestion::new(EdgeType::Layer2)
        .with_summary(true)
        .with_limit(1)
        .execute_with_topology(&snapshot, &topology);
    assert_eq!(limited_summary.len(), 1);
}
