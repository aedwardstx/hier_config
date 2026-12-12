//! Comprehensive integration tests for the declarative Network Audit & Assertion DSL
//! ([`NetworkAuditSuite`], [`NetworkAssertion`], [`EndpointSelector`], [`AuditReport`]).

use std::net::Ipv4Addr;

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, FlowDisposition, PortRange};
use hier_config_ir::{IpPrefix, Ipv4Prefix, IsisLevel, NeutralDeviceConfig};
use hier_config_questions::{
    AdjacencyProtocol, EndpointSelector, HeaderConstraint, NetworkAuditSuite,
};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse config");
    lower_tree(&tree).expect("lower config")
}

/// Builds a two-router topology with Network A (`192.0.2.0/25`), Network Z (`198.51.100.0/24`),
/// and isolated Network X (`203.0.113.0/24`) using RFC 5737 documentation prefixes.
fn build_reachability_snapshot(acl_block_z: bool, leak_to_x: bool) -> NetworkSnapshot {
    let acl_lines = if acl_block_z {
        " deny ip 192.0.2.0/25 203.0.113.0/24\n deny ip 192.0.2.0/25 198.51.100.0/24\n permit ip any any\n"
    } else if leak_to_x {
        " permit ip 192.0.2.0/25 203.0.113.0/24\n permit ip 192.0.2.0/25 198.51.100.0/24\n deny ip any any\n"
    } else {
        " deny ip 192.0.2.0/25 203.0.113.0/24\n permit ip 192.0.2.0/25 198.51.100.0/24\n deny ip any any\n"
    };

    let r1 = format!(
        "\
hostname r1
interface Ethernet1
 no switchport
 ip address 192.0.2.1/25
 ip access-group EDGE_IN in
interface Ethernet2
 no switchport
 ip address 192.0.2.129/30
ip access-list EDGE_IN
{acl_lines}ip route 198.51.100.0/24 192.0.2.130
ip route 203.0.113.0/24 192.0.2.130
"
    );

    let r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ip address 192.0.2.130/30
interface Ethernet2
 no switchport
 ip address 198.51.100.1/24
interface Ethernet3
 no switchport
 ip address 203.0.113.1/24
ip route 192.0.2.0/25 192.0.2.129
";

    let host_a = HostEndpoint::new("host-a", "eth0")
        .with_ipv4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 10), 25).expect("v4"))
        .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1));
    let host_z = HostEndpoint::new("host-z", "eth0")
        .with_ipv4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 10), 24).expect("v4"))
        .with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1));
    let host_x = HostEndpoint::new("host-x", "eth0")
        .with_ipv4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 24).expect("v4"))
        .with_gateway_ipv4(Ipv4Addr::new(203, 0, 113, 1));

    NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, &r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_host(host_a)
        .with_host(host_z)
        .with_host(host_x)
}

#[test]
fn network_can_reach_passes_with_proof_and_fails_with_diagnostics() {
    let net_a = EndpointSelector::parse_network("192.0.2.0/25").expect("cidr");
    let net_z = EndpointSelector::parse_network("198.51.100.0/24").expect("cidr");

    let suite = NetworkAuditSuite::new()
        .assert_network_can_reach("net_a_to_z_any", net_a.clone(), net_z.clone(), None, false)
        .assert_network_can_reach(
            "net_a_to_z_all_tcp_443",
            net_a,
            net_z,
            Some(
                HeaderConstraint::ipv4()
                    .with_ip_protocol(6)
                    .with_dst_port(PortRange::single(443)),
            ),
            true,
        );
    assert_eq!(suite.len(), 2);
    assert!(!suite.is_empty());

    // Reachable case
    let snap_ok = build_reachability_snapshot(false, false);
    let dp_ok = Dataplane::from_snapshot(&snap_ok);
    let report_ok = suite.evaluate(&snap_ok, &dp_ok);
    assert!(report_ok.all_passed(), "{report_ok}");
    assert_eq!(report_ok.passed_count, 2);
    assert_eq!(report_ok.failed_count, 0);

    let f_any = report_ok.finding("net_a_to_z_any").expect("finding");
    assert!(f_any.witness_flow.is_some());
    assert!(
        f_any
            .witness_trace
            .as_ref()
            .is_some_and(|t| t.disposition.is_successful())
    );
    assert!(
        report_ok
            .to_json()
            .expect("report json")
            .contains("net_a_to_z_any")
    );
    assert!(
        f_any
            .to_json()
            .expect("finding json")
            .contains("witness_flow")
    );
}

#[test]
fn network_can_reach_fails_with_concrete_blocked_diagnostics() {
    let net_a = EndpointSelector::parse_network("192.0.2.0/25").expect("cidr");
    let net_z = EndpointSelector::parse_network("198.51.100.0/24").expect("cidr");
    let suite = NetworkAuditSuite::new()
        .assert_network_can_reach("net_a_to_z_any", net_a.clone(), net_z.clone(), None, false)
        .assert_network_can_reach(
            "net_a_to_z_all_tcp_443",
            net_a,
            net_z,
            Some(
                HeaderConstraint::ipv4()
                    .with_ip_protocol(6)
                    .with_dst_port(PortRange::single(443)),
            ),
            true,
        );

    let snap_blocked = build_reachability_snapshot(true, false);
    let dp_blocked = Dataplane::from_snapshot(&snap_blocked);
    let report_blocked = suite.evaluate(&snap_blocked, &dp_blocked);
    assert!(!report_blocked.all_passed());
    assert_eq!(report_blocked.failed_count, 2);

    let failed_any = report_blocked.finding("net_a_to_z_any").expect("finding");
    assert!(!failed_any.passed);
    assert!(failed_any.witness_flow.is_some());
    assert_eq!(
        failed_any.witness_trace.as_ref().map(|t| t.disposition),
        Some(FlowDisposition::DeniedIn)
    );
    assert!(report_blocked.to_string().contains("[FAIL] net_a_to_z_any"));
}

#[test]
fn network_can_reach_require_all_headers_catches_partial_block() {
    let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 192.0.2.1/24
 ip access-group PARTIAL in
interface Ethernet2
 no switchport
 ip address 198.51.100.1/24
ip access-list PARTIAL
 deny tcp 192.0.2.0/24 198.51.100.0/24 eq 22
 permit ip 192.0.2.0/24 198.51.100.0/24
";
    let snap = NetworkSnapshot::new().with_device("r1", parse_device(Platform::AristaEos, r1));
    let dp = Dataplane::from_snapshot(&snap);

    let net_a = EndpointSelector::parse_network("192.0.2.0/24").expect("cidr");
    let net_z = EndpointSelector::parse_network("198.51.100.0/24").expect("cidr");
    let tcp_only = HeaderConstraint::ipv4().with_ip_protocol(6);

    let report = NetworkAuditSuite::new()
        .assert_network_can_reach(
            "some_tcp_reaches",
            net_a.clone(),
            net_z.clone(),
            Some(tcp_only.clone()),
            false,
        )
        .assert_network_can_reach("all_tcp_reaches", net_a, net_z, Some(tcp_only), true)
        .evaluate(&snap, &dp);

    assert!(report.finding("some_tcp_reaches").expect("f").passed);
    let all_tcp = report.finding("all_tcp_reaches").expect("f");
    assert!(!all_tcp.passed);
    let witness = all_tcp.witness_flow.expect("counterexample flow");
    assert_eq!(witness.ip_protocol, 6);
    assert_eq!(witness.dst_port, 22);
    assert_eq!(
        all_tcp.witness_trace.as_ref().map(|t| t.disposition),
        Some(FlowDisposition::DeniedIn)
    );
}

#[test]
fn network_cannot_reach_passes_when_isolated_and_fails_with_counterexample_on_leak() {
    let net_a = EndpointSelector::parse_network("192.0.2.0/25").expect("cidr");
    let net_x = EndpointSelector::parse_network("203.0.113.0/24").expect("cidr");

    // ACL isolation passes
    let snap_isolated = build_reachability_snapshot(false, false);
    let dp_isolated = Dataplane::from_snapshot(&snap_isolated);
    let suite = NetworkAuditSuite::new().assert_network_cannot_reach(
        "isolate_a_from_x",
        net_a,
        net_x,
        None,
    );
    let rep_isolated = suite.evaluate(&snap_isolated, &dp_isolated);
    assert!(rep_isolated.all_passed(), "{rep_isolated}");

    // VRF isolation also passes
    let vrf_router = "\
hostname vrf-rtr
vrf instance TENANT_A
vrf instance TENANT_X
interface Ethernet1
 no switchport
 vrf TENANT_A
 ip address 192.0.2.1/24
interface Ethernet2
 no switchport
 vrf TENANT_X
 ip address 203.0.113.1/24
";
    let snap_vrf = NetworkSnapshot::new()
        .with_device("vrf-rtr", parse_device(Platform::AristaEos, vrf_router));
    let dp_vrf = Dataplane::from_snapshot(&snap_vrf);
    let rep_vrf = suite.evaluate(&snap_vrf, &dp_vrf);
    assert!(rep_vrf.all_passed(), "{rep_vrf}");

    // Misconfigured ACL leaks traffic -> fails with exact counterexample Flow + Trace
    let snap_leak = build_reachability_snapshot(false, true);
    let dp_leak = Dataplane::from_snapshot(&snap_leak);
    let rep_leak = suite.evaluate(&snap_leak, &dp_leak);
    assert!(!rep_leak.all_passed());
    let finding = rep_leak.finding("isolate_a_from_x").expect("finding");
    assert!(!finding.passed);
    let witness = finding.witness_flow.expect("leaked counterexample flow");
    let src_net: IpPrefix = "192.0.2.0/25".parse().expect("cidr");
    let dst_net: IpPrefix = "203.0.113.0/24".parse().expect("cidr");
    match (src_net, witness.src_ip) {
        (IpPrefix::V4(p), std::net::IpAddr::V4(ip)) => assert!(p.contains(ip)),
        _ => panic!("expected IPv4 witness src"),
    }
    match (dst_net, witness.dst_ip) {
        (IpPrefix::V4(p), std::net::IpAddr::V4(ip)) => assert!(p.contains(ip)),
        _ => panic!("expected IPv4 witness dst"),
    }
    assert!(
        finding
            .witness_trace
            .as_ref()
            .is_some_and(|t| t.disposition.is_successful())
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn bgp_ospf_l3_and_no_protocol_adjacency_assertions() {
    let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
 ip ospf area 0.0.0.0
interface Ethernet2
 no switchport
 ip address 192.0.2.5/30
 ip ospf area 0.0.0.0
interface Ethernet3
 no switchport
 ip address 192.0.2.9/30
 ip ospf area 0.0.0.0
router ospf 1
 router-id 198.51.100.1
 passive-interface Ethernet3
router bgp 65001
 router-id 198.51.100.1
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.6 remote-as 65999
";

    let r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ip address 192.0.2.2/30
 ip ospf area 0.0.0.0
router ospf 1
 router-id 198.51.100.2
router bgp 65002
 router-id 198.51.100.2
 neighbor 192.0.2.1 remote-as 65001
";

    let r3 = "\
hostname r3
interface Ethernet1
 no switchport
 ip address 192.0.2.6/30
 ip ospf area 0.0.0.1
router ospf 1
 router-id 198.51.100.3
router bgp 65003
 router-id 198.51.100.3
 neighbor 192.0.2.5 remote-as 65001
";

    let r4 = "\
hostname r4
interface Ethernet1
 no switchport
 ip address 192.0.2.10/30
 ip ospf area 0.0.0.0
router ospf 1
 router-id 198.51.100.4
";

    let snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_device("r3", parse_device(Platform::AristaEos, r3))
        .with_device("r4", parse_device(Platform::AristaEos, r4));
    let dp = Dataplane::from_snapshot(&snap);

    let report = NetworkAuditSuite::new()
        // Valid adjacencies
        .assert_bgp_adjacency("bgp_r1_r2_ok", "r1", "r2", Some((65001, 65002)))
        .assert_bgp_adjacency("bgp_r1_r2_any_as", "r1", "r2", None)
        .assert_ospf_adjacency("ospf_r1_r2_ok", "r1", "r2", Some(0))
        .assert_ospf_adjacency("ospf_r1_r2_any_area", "r1", "r2", None)
        .assert_l3_adjacency("l3_r1_r2_ok", "r1", "r2")
        // Failing adjacencies
        .assert_bgp_adjacency("bgp_wrong_expected_as", "r1", "r2", Some((65001, 65099)))
        .assert_bgp_adjacency("bgp_mismatch_r1_r3", "r1", "r3", None)
        .assert_bgp_adjacency("bgp_missing_r2_r4", "r2", "r4", None)
        .assert_ospf_adjacency("ospf_wrong_expected_area", "r1", "r2", Some(1))
        .assert_ospf_adjacency("ospf_area_mismatch_r1_r3", "r1", "r3", None)
        .assert_ospf_adjacency("ospf_passive_r1_r4", "r1", "r4", None)
        .assert_ospf_adjacency("ospf_missing_r2_r3", "r2", "r3", None)
        .assert_l3_adjacency("l3_missing_r2_r3", "r2", "r3")
        // NoProtocolAdjacency
        .assert_no_protocol_adjacency("no_bgp_r2_r3", AdjacencyProtocol::Bgp, "r2", "r3")
        .assert_no_protocol_adjacency("no_ospf_r1_r3", AdjacencyProtocol::Ospf, "r1", "r3")
        .assert_no_protocol_adjacency("no_l3_r2_r3", AdjacencyProtocol::L3, "r2", "r3")
        .assert_no_protocol_adjacency("unexpected_bgp_r1_r2", AdjacencyProtocol::Bgp, "r1", "r2")
        .assert_no_protocol_adjacency("unexpected_ospf_r1_r2", AdjacencyProtocol::Ospf, "r1", "r2")
        .assert_no_protocol_adjacency("unexpected_l3_r1_r2", AdjacencyProtocol::L3, "r1", "r2")
        .evaluate(&snap, &dp);

    // Passing checks
    for name in [
        "bgp_r1_r2_ok",
        "bgp_r1_r2_any_as",
        "ospf_r1_r2_ok",
        "ospf_r1_r2_any_area",
        "l3_r1_r2_ok",
        "no_bgp_r2_r3",
        "no_ospf_r1_r3",
        "no_l3_r2_r3",
    ] {
        assert!(
            report.finding(name).expect(name).passed,
            "expected {name} to pass: {:?}",
            report.finding(name)
        );
    }

    // Failing checks with clear reasons
    assert!(
        report
            .finding("bgp_wrong_expected_as")
            .expect("f")
            .summary
            .contains("expected (65001, 65099)")
    );
    assert!(
        report
            .finding("bgp_mismatch_r1_r3")
            .expect("f")
            .summary
            .contains("INCOMPATIBLE")
    );
    assert!(
        report
            .finding("bgp_missing_r2_r4")
            .expect("f")
            .summary
            .contains("no BGP session")
    );
    assert!(
        report
            .finding("ospf_wrong_expected_area")
            .expect("f")
            .summary
            .contains("expected area 1")
    );
    assert!(
        report
            .finding("ospf_area_mismatch_r1_r3")
            .expect("f")
            .summary
            .contains("AREA_MISMATCH")
    );
    assert!(
        report
            .finding("ospf_passive_r1_r4")
            .expect("f")
            .summary
            .contains("PASSIVE")
    );
    assert!(
        report
            .finding("ospf_missing_r2_r3")
            .expect("f")
            .summary
            .contains("no OSPF adjacency")
    );
    assert!(!report.finding("l3_missing_r2_r3").expect("f").passed);
    assert!(!report.finding("unexpected_bgp_r1_r2").expect("f").passed);
    assert!(!report.finding("unexpected_ospf_r1_r2").expect("f").passed);
    assert!(!report.finding("unexpected_l3_r1_r2").expect("f").passed);
}

#[test]
fn multipath_consistency_detects_asymmetric_ecmp_acl() {
    // r1 has ECMP paths to 198.51.100.0/24 via r2a and r2b.
    // When `block_on_r2b` is true, r2b drops TCP/80 while r2a permits it -> inconsistent!
    let build_ecmp = |block_on_r2b: bool| -> (NetworkSnapshot, Dataplane) {
        let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
interface Ethernet2
 no switchport
 ip address 192.0.2.5/30
ip route 198.51.100.0/24 192.0.2.2
ip route 198.51.100.0/24 192.0.2.6
";
        let r2a = "\
hostname r2a
interface Ethernet1
 no switchport
 ip address 192.0.2.2/30
interface Ethernet2
 no switchport
 ip address 198.51.100.1/24
";
        let r2b_acl = if block_on_r2b {
            " ip access-group DROP_HTTP in\nip access-list DROP_HTTP\n deny tcp any 198.51.100.0/24 eq 80\n permit ip any any\n"
        } else {
            ""
        };
        let r2b = format!(
            "\
hostname r2b
interface Ethernet1
 no switchport
 ip address 192.0.2.6/30
{r2b_acl}interface Ethernet2
 no switchport
 ip address 198.51.100.2/24
"
        );
        let snap = NetworkSnapshot::new()
            .with_device("r1", parse_device(Platform::AristaEos, r1))
            .with_device("r2a", parse_device(Platform::AristaEos, r2a))
            .with_device("r2b", parse_device(Platform::AristaEos, &r2b));
        let dp = Dataplane::from_snapshot(&snap);
        (snap, dp)
    };

    let suite = NetworkAuditSuite::new().assert_multipath_consistency(
        "ecmp_consistency",
        EndpointSelector::device("r1"),
        EndpointSelector::parse_network("198.51.100.0/24").expect("cidr"),
        Some(HeaderConstraint::ipv4()),
    );

    let (snap_ok, dp_ok) = build_ecmp(false);
    let rep_ok = suite.evaluate(&snap_ok, &dp_ok);
    assert!(rep_ok.all_passed(), "{rep_ok}");

    let (snap_bad, dp_bad) = build_ecmp(true);
    let rep_bad = suite.evaluate(&snap_bad, &dp_bad);
    assert!(!rep_bad.all_passed());
    let finding = rep_bad.finding("ecmp_consistency").expect("finding");
    assert!(!finding.passed);
    let witness = finding.witness_flow.expect("inconsistent witness flow");
    assert_eq!(witness.ip_protocol, 6);
    assert_eq!(witness.dst_port, 80);
    assert_eq!(
        finding.witness_trace.as_ref().map(|t| t.disposition),
        Some(FlowDisposition::DeniedIn)
    );
}

#[test]
fn no_forwarding_loops_shadowed_acls_and_undefined_references() {
    // Clean snapshot passes all three hygiene checks
    let clean_snap = build_reachability_snapshot(false, false);
    let clean_dp = Dataplane::from_snapshot(&clean_snap);
    let hygiene_suite = NetworkAuditSuite::new()
        .assert_no_forwarding_loops("no_loops")
        .assert_no_shadowed_acls("no_shadowed")
        .assert_zero_undefined_references("no_undef");
    let clean_report = hygiene_suite.evaluate(&clean_snap, &clean_dp);
    assert!(clean_report.all_passed(), "{clean_report}");

    // Broken snapshot with:
    //  1) r1 <-> r2 static route forwarding loop for 203.0.113.0/24
    //  2) Shadowed ACL line on r1 (`permit ip any any` followed by `deny tcp ...`)
    //  3) Undefined ACL reference (`MISSING_ACL`) on r2
    let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
ip access-list SHADOWED_ACL
 permit ip any any
 deny tcp any any eq 23
ip route 203.0.113.0/24 192.0.2.2
";
    let r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ip address 192.0.2.2/30
 ip access-group MISSING_ACL in
ip route 203.0.113.0/24 192.0.2.1
";
    let broken_snap = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2));
    let broken_dp = Dataplane::from_snapshot(&broken_snap);

    let broken_report = hygiene_suite.evaluate(&broken_snap, &broken_dp);
    assert!(!broken_report.all_passed());
    assert_eq!(broken_report.failed_count, 3);

    let loop_finding = broken_report.finding("no_loops").expect("f");
    assert!(!loop_finding.passed);
    assert!(loop_finding.witness_flow.is_some());
    assert_eq!(
        loop_finding.witness_trace.as_ref().map(|t| t.disposition),
        Some(FlowDisposition::Loop)
    );

    let shadowed_finding = broken_report.finding("no_shadowed").expect("f");
    assert!(!shadowed_finding.passed);
    assert!(shadowed_finding.summary.contains("SHADOWED_ACL"));

    let undef_finding = broken_report.finding("no_undef").expect("f");
    assert!(!undef_finding.passed);
    assert!(undef_finding.summary.contains("MISSING_ACL"));
}

#[test]
fn differential_no_connectivity_regression_audit() {
    let ref_snap = build_reachability_snapshot(false, false);
    let ref_dp = Dataplane::from_snapshot(&ref_snap);

    let net_a = EndpointSelector::parse_network("192.0.2.0/25").expect("cidr");
    let net_z = EndpointSelector::parse_network("198.51.100.0/24").expect("cidr");
    let net_x = EndpointSelector::parse_network("203.0.113.0/24").expect("cidr");

    let diff_suite = NetworkAuditSuite::new()
        .assert_no_connectivity_regression(
            "protect_a_to_z",
            vec![(net_a.clone(), net_z, Some(HeaderConstraint::ipv4()))],
        )
        .assert_network_cannot_reach("keep_x_isolated", net_a, net_x, None);

    // Candidate identical to reference -> 0 regressions
    let same_report = diff_suite.evaluate_differential(&ref_dp, &ref_dp);
    assert!(same_report.all_passed(), "{same_report}");

    // Candidate blocks Network A -> Network Z -> regression caught with witness Flow + Trace
    let bad_cand_snap = build_reachability_snapshot(true, false);
    let bad_cand_dp = Dataplane::from_snapshot(&bad_cand_snap);
    let reg_report = diff_suite.evaluate_differential(&ref_dp, &bad_cand_dp);
    assert!(!reg_report.all_passed());

    let reg = reg_report.finding("protect_a_to_z").expect("finding");
    assert!(!reg.passed);
    assert!(reg.witness_flow.is_some());
    assert_eq!(
        reg.witness_trace.as_ref().map(|t| t.disposition),
        Some(FlowDisposition::DeniedIn)
    );
    assert!(reg_report.finding("keep_x_isolated").expect("f").passed);
}

#[test]
fn endpoint_selectors_and_error_edge_cases() {
    let snap = build_reachability_snapshot(false, false);
    let dp = Dataplane::from_snapshot(&snap);

    // Device, DeviceVrf, Interface selectors and Display impls
    let dev_sel = EndpointSelector::device("r1");
    let vrf_sel = EndpointSelector::device_vrf("r1", "default");
    let iface_sel = EndpointSelector::interface("r1", "Ethernet1");
    let host_iface_sel = EndpointSelector::interface("host-a", "eth0");
    let dst_r2_iface = EndpointSelector::interface("r2", "Ethernet2");
    let dst_host_z = EndpointSelector::device("host-z");

    assert_eq!(dev_sel.to_string(), "r1");
    assert_eq!(vrf_sel.to_string(), "r1[vrf=default]");
    assert_eq!(iface_sel.to_string(), "r1[Ethernet1]");
    assert_eq!(host_iface_sel.resolve_start_locations(&snap).len(), 1);
    assert_eq!(dst_r2_iface.resolve_dst_prefixes(&snap).len(), 1);

    let report = NetworkAuditSuite::new()
        .with_max_hops(16)
        .assert_network_can_reach("vrf_to_r2_iface", vrf_sel, dst_r2_iface, None, false)
        .assert_network_can_reach("iface_to_host_z", iface_sel, dst_host_z, None, false)
        // Missing source/destination selectors fail gracefully
        .assert_network_can_reach(
            "missing_src",
            EndpointSelector::device("nonexistent"),
            EndpointSelector::device("r2"),
            None,
            false,
        )
        .assert_network_can_reach(
            "missing_dst",
            EndpointSelector::device("r1"),
            EndpointSelector::device("nonexistent"),
            None,
            false,
        )
        .assert_network_cannot_reach(
            "missing_src_cannot_reach",
            EndpointSelector::device("nonexistent"),
            EndpointSelector::device("r2"),
            None,
        )
        .evaluate(&snap, &dp);

    assert!(report.finding("vrf_to_r2_iface").expect("f").passed);
    assert!(report.finding("iface_to_host_z").expect("f").passed);
    assert!(!report.finding("missing_src").expect("f").passed);
    assert!(!report.finding("missing_dst").expect("f").passed);
    assert!(
        !report
            .finding("missing_src_cannot_reach")
            .expect("f")
            .passed
    );
}

#[allow(clippy::too_many_lines)]
fn build_isis_audit_snapshot() -> NetworkSnapshot {
    // Topology:
    //   r1 (Arista EOS, Area 49.0001, L1/L2):
    //     - Eth1 (198.51.100.1/30) -> r2 (Eth1, Area 49.0001, L1/L2): established L1/L2
    //     - Eth2 (198.51.100.5/30, L1-only) -> r3 (Eth1, Area 49.0001, L1-only): established L1
    //     - Eth3 (198.51.100.9/30, L2-only) -> r4 (Eth1, Area 49.0002, L2-only): established L2
    //     - Eth4 (198.51.100.13/30, L1-only) -> r5 (Eth1, Area 49.0002, L1-only): AREA_MISMATCH
    //     - Eth5 (198.51.100.17/30, L1-only) -> r6 (Eth1, Area 49.0001, L2-only): LEVEL_MISMATCH
    //     - Eth6 (198.51.100.21/30, passive) -> r7 (Eth1, Area 49.0001, L1/L2): PASSIVE
    //   r2 and r7 have no link/IS-IS adjacency -> missing
    let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 198.51.100.1/30
 isis enable CORE
interface Ethernet2
 no switchport
 ip address 198.51.100.5/30
 isis enable CORE
 isis circuit-type level-1
interface Ethernet3
 no switchport
 ip address 198.51.100.9/30
 isis enable CORE
 isis circuit-type level-2
interface Ethernet4
 no switchport
 ip address 198.51.100.13/30
 isis enable CORE
 isis circuit-type level-1
interface Ethernet5
 no switchport
 ip address 198.51.100.17/30
 isis enable CORE
 isis circuit-type level-1
interface Ethernet6
 no switchport
 ip address 198.51.100.21/30
 isis enable CORE
 isis passive
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-1-2
";

    let r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
 isis enable CORE
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-1-2
";

    let r3 = "\
hostname r3
interface Ethernet1
 no switchport
 ip address 198.51.100.6/30
 isis enable CORE
 isis circuit-type level-1
router isis CORE
 net 49.0001.0000.0000.0003.00
 is-type level-1
";

    let r4 = "\
hostname r4
interface Ethernet1
 no switchport
 ip address 198.51.100.10/30
 isis enable CORE
 isis circuit-type level-2
router isis CORE
 net 49.0002.0000.0000.0004.00
 is-type level-2
";

    let r5 = "\
hostname r5
interface Ethernet1
 no switchport
 ip address 198.51.100.14/30
 isis enable CORE
 isis circuit-type level-1
router isis CORE
 net 49.0002.0000.0000.0005.00
 is-type level-1
";

    let r6 = "\
hostname r6
interface Ethernet1
 no switchport
 ip address 198.51.100.18/30
 isis enable CORE
 isis circuit-type level-2
router isis CORE
 net 49.0001.0000.0000.0006.00
 is-type level-2
";

    let r7 = "\
hostname r7
interface Ethernet1
 no switchport
 ip address 198.51.100.22/30
 isis enable CORE
router isis CORE
 net 49.0001.0000.0000.0007.00
 is-type level-1-2
";

    NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_device("r3", parse_device(Platform::AristaEos, r3))
        .with_device("r4", parse_device(Platform::AristaEos, r4))
        .with_device("r5", parse_device(Platform::AristaEos, r5))
        .with_device("r6", parse_device(Platform::AristaEos, r6))
        .with_device("r7", parse_device(Platform::AristaEos, r7))
}

#[test]
fn isis_adjacency_and_no_protocol_adjacency_assertions() {
    let snap = build_isis_audit_snapshot();
    let dp = Dataplane::from_snapshot(&snap);

    assert_eq!(AdjacencyProtocol::Isis.to_string(), "isis");

    let report = NetworkAuditSuite::new()
        // Established IS-IS adjacencies (L1/L2, L1, L2, any level)
        .assert_isis_adjacency("isis_r1_r2_l12", "r1", "r2", Some(IsisLevel::Level1_2))
        .assert_isis_adjacency("isis_r1_r2_any", "r1", "r2", None)
        .assert_isis_adjacency("isis_r1_r3_l1", "r1", "r3", Some(IsisLevel::Level1))
        .assert_isis_adjacency("isis_r1_r4_l2", "r1", "r4", Some(IsisLevel::Level2))
        // Wrong expected level on established adjacency
        .assert_isis_adjacency(
            "isis_r1_r3_wrong_level",
            "r1",
            "r3",
            Some(IsisLevel::Level2),
        )
        // Mismatched / passive / missing adjacencies
        .assert_isis_adjacency("isis_area_mismatch_r1_r5", "r1", "r5", None)
        .assert_isis_adjacency("isis_level_mismatch_r1_r6", "r1", "r6", None)
        .assert_isis_adjacency("isis_passive_r1_r7", "r1", "r7", None)
        .assert_isis_adjacency("isis_missing_r2_r7", "r2", "r7", None)
        // NoProtocolAdjacency for IS-IS
        .assert_no_protocol_adjacency("no_isis_r1_r5", AdjacencyProtocol::Isis, "r1", "r5")
        .assert_no_protocol_adjacency("no_isis_r2_r7", AdjacencyProtocol::Isis, "r2", "r7")
        .assert_no_protocol_adjacency("unexpected_isis_r1_r2", AdjacencyProtocol::Isis, "r1", "r2")
        .evaluate(&snap, &dp);

    for name in [
        "isis_r1_r2_l12",
        "isis_r1_r2_any",
        "isis_r1_r3_l1",
        "isis_r1_r4_l2",
        "no_isis_r1_r5",
        "no_isis_r2_r7",
    ] {
        assert!(
            report.finding(name).expect(name).passed,
            "expected {name} to pass: {:?}",
            report.finding(name)
        );
    }

    for (name, expected_substr) in [
        ("isis_r1_r3_wrong_level", "expected level 'level_2'"),
        ("isis_area_mismatch_r1_r5", "AREA_MISMATCH"),
        ("isis_level_mismatch_r1_r6", "LEVEL_MISMATCH"),
        ("isis_passive_r1_r7", "PASSIVE"),
        ("isis_missing_r2_r7", "no IS-IS adjacency"),
        ("unexpected_isis_r1_r2", "unexpected isis adjacency"),
    ] {
        let finding = report.finding(name).expect(name);
        assert!(!finding.passed, "expected {name} to fail");
        assert!(
            finding.summary.contains(expected_substr),
            "expected {name} summary '{}' to contain '{expected_substr}'",
            finding.summary
        );
    }
}
