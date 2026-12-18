//! Integration tests for Phase 3 Batfish analysis questions:
//! `detectLoops`, `multipathConsistency`, `loopbackMultipathConsistency`,
//! `subnetMultipathConsistency`, `compareFilters`, `findMatchingFilterLines`,
//! `bidirectionalReachability`, `prefixTracer`, and `filterTable`.
//!
//! All test IP addresses strictly use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`,
//! `203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`) documentation ranges.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_dataplane::{
    Dataplane, Ipv4Prefix as HsIpv4Prefix, Ipv6Prefix as HsIpv6Prefix, PortRange as HsPortRange,
    StartLocation,
};
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix, Ipv6AccessList, Ipv6AclLine, Ipv6Prefix, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, PortRange, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, SecurityZone, StaticRoute, StaticRouteNextHop, ZonePolicyRule,
};
use hier_config_questions::{
    AnswerValue, BidirectionalReachabilityQuestion, CompareFiltersQuestion, DetectLoopsQuestion,
    FilterTableQuestion, FindMatchingFilterLinesQuestion, HeaderConstraint,
    LoopbackMultipathConsistencyQuestion, MultipathConsistencyQuestion, PrefixTracerQuestion,
    QuestionError, SubnetMultipathConsistencyQuestion, TableFilterOp, TablePredicate,
};
use hier_config_topology::{HostEndpoint, NetworkSnapshot};

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid ipv4 prefix")
}

fn hs_v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> HsIpv4Prefix {
    HsIpv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid hs ipv4 prefix")
}

fn v6(segments: [u16; 8], len: u8) -> Ipv6Prefix {
    Ipv6Prefix::new(Ipv6Addr::from(segments), len).expect("valid ipv6 prefix")
}

fn hs_v6(segments: [u16; 8], len: u8) -> HsIpv6Prefix {
    HsIpv6Prefix::new(Ipv6Addr::from(segments), len).expect("valid hs ipv6 prefix")
}

const fn ipv4_line(action: AclAction, proto: IpProtocol) -> AclLine {
    AclLine {
        name: None,
        sequence: None,
        action,
        protocol: proto,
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
    }
}

const fn ipv6_line(action: AclAction, proto: IpProtocol) -> Ipv6AclLine {
    Ipv6AclLine {
        name: None,
        sequence: None,
        action,
        protocol: proto,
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
    }
}

// ============================================================================
// 1. DetectLoopsQuestion
// ============================================================================

fn build_loop_snapshot(create_loop: bool) -> NetworkSnapshot {
    let mut r1 = NeutralConfig::new();
    let mut r1_e0 = NeutralInterface::new("GigabitEthernet0/0");
    r1_e0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 1, 30));
    r1.interfaces
        .insert("GigabitEthernet0/0".to_string(), r1_e0);
    r1.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: IpPrefix::V4(v4(203, 0, 113, 0, 24)),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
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
    let mut r2_e0 = NeutralInterface::new("GigabitEthernet0/0");
    r2_e0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 2, 30));
    r2.interfaces
        .insert("GigabitEthernet0/0".to_string(), r2_e0);

    if create_loop {
        r2.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: IpPrefix::V4(v4(203, 0, 113, 0, 24)),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    } else {
        let mut r2_e1 = NeutralInterface::new("GigabitEthernet0/1");
        r2_e1.l3_mut().ipv4_addresses.push(v4(203, 0, 113, 1, 24));
        r2.interfaces
            .insert("GigabitEthernet0/1".to_string(), r2_e1);
    }

    NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
}

#[test]
fn detect_loops_finds_forwarding_loop_and_returns_empty_when_loop_free() {
    let looping_dp = Dataplane::from_snapshot(&build_loop_snapshot(true));
    let table = DetectLoopsQuestion::new()
        .with_headers(HeaderConstraint::ipv4().with_dst_ipv4(hs_v4(203, 0, 113, 0, 24)))
        .with_max_hops(16)
        .with_max_bdd_nodes(500_000)
        .execute(&looping_dp)
        .expect("detectLoops succeeds");

    assert_eq!(table.question(), "detect_loops");
    assert_eq!(table.columns().len(), 3);
    assert_eq!(table.columns()[0].name, "Flow");
    assert_eq!(table.columns()[1].name, "Traces");
    assert_eq!(table.columns()[2].name, "TraceCount");
    assert!(!table.is_empty(), "expected at least one loop witness");

    for row in table.rows() {
        let trace_count = row
            .get("TraceCount")
            .and_then(AnswerValue::as_u64)
            .expect("TraceCount integer");
        assert!(trace_count >= 1);
        let traces = row
            .get("Traces")
            .and_then(AnswerValue::as_list)
            .expect("Traces list");
        assert_eq!(traces.len() as u64, trace_count);
        for trace in traces {
            let disp = trace
                .as_map()
                .and_then(|m| m.get("disposition"))
                .and_then(AnswerValue::as_str);
            assert_eq!(disp, Some("loop"));
        }
    }

    // Specific start location check.
    let r1_only = DetectLoopsQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .execute(&looping_dp)
        .expect("detectLoops r1");
    assert_eq!(r1_only.len(), 1);

    // Negative case: loop-free topology yields 0 rows.
    let clean_dp = Dataplane::from_snapshot(&build_loop_snapshot(false));
    let clean_table = DetectLoopsQuestion::new()
        .execute(&clean_dp)
        .expect("detectLoops clean");
    assert!(clean_table.is_empty());
}

// ============================================================================
// 2. MultipathConsistencyQuestion, LoopbackMultipathConsistencyQuestion,
//    SubnetMultipathConsistencyQuestion
// ============================================================================

/// Diamond topology:
///   r1 --(192.0.2.0/30)--> r2 --(198.51.100.0/30)--> r4 (Loopback0 203.0.113.4/32, Gi0/2 203.0.113.128/25)
///   r1 --(192.0.2.4/30)--> r3 --(198.51.100.4/30)--> r4
/// When `block_on_r3 == true`, r3 drops traffic on ingress ACL, causing ECMP inconsistency.
fn build_diamond_ecmp_snapshot(block_on_r3: bool) -> NetworkSnapshot {
    let mut r1 = NeutralConfig::new();
    let mut r1_e0 = NeutralInterface::new("GigabitEthernet0/0");
    r1_e0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 1, 30));
    r1.interfaces
        .insert("GigabitEthernet0/0".to_string(), r1_e0);

    let mut r1_e1 = NeutralInterface::new("GigabitEthernet0/1");
    r1_e1.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 5, 30));
    r1.interfaces
        .insert("GigabitEthernet0/1".to_string(), r1_e1);

    // Two equal-cost static routes on r1 to r4's loopback and connected subnet.
    for dst in [v4(203, 0, 113, 4, 32), v4(203, 0, 113, 128, 25)] {
        for nh in [Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 6)] {
            r1.routing.static_routes.push(StaticRoute {
                vrf: DEFAULT_VRF.to_string(),
                prefix: IpPrefix::V4(dst),
                next_hop: StaticRouteNextHop::Ip {
                    address: IpAddr::V4(nh),
                },
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
        }
    }

    let mut r2 = NeutralConfig::new();
    let mut r2_e0 = NeutralInterface::new("GigabitEthernet0/0");
    r2_e0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 2, 30));
    r2.interfaces
        .insert("GigabitEthernet0/0".to_string(), r2_e0);
    let mut r2_e1 = NeutralInterface::new("GigabitEthernet0/1");
    r2_e1.l3_mut().ipv4_addresses.push(v4(198, 51, 100, 1, 30));
    r2.interfaces
        .insert("GigabitEthernet0/1".to_string(), r2_e1);
    for dst in [v4(203, 0, 113, 4, 32), v4(203, 0, 113, 128, 25)] {
        r2.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: IpPrefix::V4(dst),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }

    let mut r3 = NeutralConfig::new();
    let mut r3_e0 = NeutralInterface::new("GigabitEthernet0/0");
    r3_e0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 6, 30));
    if block_on_r3 {
        r3_e0.security_mut().ingress_ipv4_acl = Some("BLOCK_DST".to_string());
        let mut deny_line = ipv4_line(AclAction::Deny, IpProtocol::Any);
        deny_line.dst_prefix = Some(v4(203, 0, 113, 0, 24));
        let permit_any = ipv4_line(AclAction::Permit, IpProtocol::Any);
        r3.security_mut().ipv4_acls.insert(
            "BLOCK_DST".to_string(),
            IpAccessList {
                name: "BLOCK_DST".to_string(),
                lines: vec![deny_line, permit_any],
            },
        );
    }
    r3.interfaces
        .insert("GigabitEthernet0/0".to_string(), r3_e0);
    let mut r3_e1 = NeutralInterface::new("GigabitEthernet0/1");
    r3_e1.l3_mut().ipv4_addresses.push(v4(198, 51, 100, 5, 30));
    r3.interfaces
        .insert("GigabitEthernet0/1".to_string(), r3_e1);
    for dst in [v4(203, 0, 113, 4, 32), v4(203, 0, 113, 128, 25)] {
        r3.routing.static_routes.push(StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: IpPrefix::V4(dst),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }

    let mut r4 = NeutralConfig::new();
    let mut r4_e0 = NeutralInterface::new("GigabitEthernet0/0");
    r4_e0.l3_mut().ipv4_addresses.push(v4(198, 51, 100, 2, 30));
    r4.interfaces
        .insert("GigabitEthernet0/0".to_string(), r4_e0);
    let mut r4_e1 = NeutralInterface::new("GigabitEthernet0/1");
    r4_e1.l3_mut().ipv4_addresses.push(v4(198, 51, 100, 6, 30));
    r4.interfaces
        .insert("GigabitEthernet0/1".to_string(), r4_e1);
    let mut r4_lo = NeutralInterface::new("Loopback0");
    r4_lo.l3_mut().ipv4_addresses.push(v4(203, 0, 113, 4, 32));
    r4.interfaces.insert("Loopback0".to_string(), r4_lo);
    let mut r4_e2 = NeutralInterface::new("GigabitEthernet0/2");
    r4_e2.l3_mut().ipv4_addresses.push(v4(203, 0, 113, 129, 25));
    r4.interfaces
        .insert("GigabitEthernet0/2".to_string(), r4_e2);

    NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_device("r4", NeutralDeviceConfig::from_model(r4))
}

#[test]
fn multipath_consistency_questions_detect_asymmetric_ecmp_and_pass_when_consistent() {
    let broken_dp = Dataplane::from_snapshot(&build_diamond_ecmp_snapshot(true));

    // General multipathConsistency
    let mp = MultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_headers(HeaderConstraint::ipv4())
        .with_max_hops(16)
        .with_max_bdd_nodes(500_000)
        .execute(&broken_dp)
        .expect("multipathConsistency");
    assert_eq!(mp.question(), "multipath_consistency");
    assert_eq!(mp.len(), 1);
    let traces = mp.rows()[0]
        .get("Traces")
        .and_then(AnswerValue::as_list)
        .expect("Traces list");
    assert_eq!(traces.len(), 2);
    assert_eq!(
        mp.rows()[0].get("TraceCount").and_then(AnswerValue::as_u64),
        Some(2)
    );
    let disps: Vec<&str> = traces
        .iter()
        .filter_map(|t| {
            t.as_map()
                .and_then(|m| m.get("disposition"))
                .and_then(AnswerValue::as_str)
        })
        .collect();
    assert!(
        disps.contains(&"denied_in"),
        "expected denied_in: {disps:?}"
    );
    assert!(
        disps
            .iter()
            .any(|&d| matches!(d, "accepted" | "delivered_to_subnet" | "exits_network")),
        "expected a successful disposition: {disps:?}"
    );

    // LoopbackMultipathConsistencyQuestion
    let lo = LoopbackMultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_target_nodes(vec!["r4".to_string()])
        .with_max_hops(16)
        .with_max_bdd_nodes(500_000)
        .execute(&broken_dp)
        .expect("loopbackMultipathConsistency");
    assert_eq!(lo.question(), "loopback_multipath_consistency");
    assert_eq!(lo.len(), 1);
    let lo_dst = lo.rows()[0]
        .get("Flow")
        .and_then(AnswerValue::as_map)
        .and_then(|m| m.get("dst_ip"))
        .and_then(AnswerValue::as_str);
    assert_eq!(lo_dst, Some("203.0.113.4"));

    // SubnetMultipathConsistencyQuestion
    let sub = SubnetMultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_target_nodes(vec!["r4".to_string()])
        .with_max_hops(16)
        .with_max_bdd_nodes(500_000)
        .execute(&broken_dp)
        .expect("subnetMultipathConsistency");
    assert_eq!(sub.question(), "subnet_multipath_consistency");
    assert_eq!(sub.len(), 1);
}

#[test]
fn multipath_consistency_questions_pass_when_symmetric_or_no_targets() {
    let healthy_dp = Dataplane::from_snapshot(&build_diamond_ecmp_snapshot(false));
    assert!(
        MultipathConsistencyQuestion::new()
            .execute(&healthy_dp)
            .expect("healthy mp")
            .is_empty()
    );
    assert!(
        LoopbackMultipathConsistencyQuestion::new()
            .execute(&healthy_dp)
            .expect("healthy lo")
            .is_empty()
    );
    assert!(
        SubnetMultipathConsistencyQuestion::new()
            .execute(&healthy_dp)
            .expect("healthy sub")
            .is_empty()
    );

    let broken_dp = Dataplane::from_snapshot(&build_diamond_ecmp_snapshot(true));
    let no_lo = LoopbackMultipathConsistencyQuestion::new()
        .with_target_nodes(vec!["r1".to_string()])
        .execute(&broken_dp)
        .expect("no loopbacks on r1");
    assert!(no_lo.is_empty());
}

// ============================================================================
// 3. CompareFiltersQuestion
// ============================================================================

fn build_acl_snapshot() -> NetworkSnapshot {
    let mut r1 = NeutralConfig::new();

    // Filter V1: permits TCP/443 from 192.0.2.0/24, permits ICMP any.
    let mut permit_https = ipv4_line(AclAction::Permit, IpProtocol::Tcp);
    permit_https.sequence = Some(10);
    permit_https.src_prefix = Some(v4(192, 0, 2, 0, 24));
    permit_https.dst_ports.push(PortRange::single(443));

    let mut permit_icmp = ipv4_line(AclAction::Permit, IpProtocol::Icmp);
    permit_icmp.sequence = Some(20);

    r1.security_mut().ipv4_acls.insert(
        "EDGE_V1".to_string(),
        IpAccessList {
            name: "EDGE_V1".to_string(),
            lines: vec![permit_https.clone(), permit_icmp],
        },
    );

    // Filter V2: permits TCP/443 from 192.0.2.0/24, permits TCP/80 any, denies ICMP.
    let mut permit_http = ipv4_line(AclAction::Permit, IpProtocol::Tcp);
    permit_http.sequence = Some(15);
    permit_http.dst_ports.push(PortRange::single(80));

    let mut deny_icmp = ipv4_line(AclAction::Deny, IpProtocol::Icmp);
    deny_icmp.sequence = Some(20);

    r1.security_mut().ipv4_acls.insert(
        "EDGE_V2".to_string(),
        IpAccessList {
            name: "EDGE_V2".to_string(),
            lines: vec![permit_https, permit_http, deny_icmp],
        },
    );

    NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1))
}

#[test]
fn compare_filters_detects_action_changes_same_snapshot_and_differential() {
    let snap = build_acl_snapshot();

    // Same-snapshot comparison: EDGE_V2 vs EDGE_V1.
    let diff = CompareFiltersQuestion::pair("EDGE_V2", "EDGE_V1")
        .with_nodes(vec!["r1".to_string()])
        .with_max_bdd_nodes(500_000)
        .execute_same_snapshot(&snap)
        .expect("compareFilters same snapshot");

    assert_eq!(diff.question(), "compare_filters");
    let col_names: Vec<&str> = diff.columns().iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        col_names,
        vec![
            "Node",
            "Filter_Name",
            "Line_Index",
            "Line_Content",
            "Reference_Line_Index",
            "Reference_Line_Content",
        ]
    );
    // Line 1 in V2 (permit tcp/80) was implicit deny in V1; Line 2 in V2 (deny icmp) was line 1 (permit icmp) in V1.
    assert_eq!(diff.len(), 2);

    let line_indices: Vec<Option<u64>> = diff
        .rows()
        .iter()
        .map(|r| r.get("Line_Index").and_then(AnswerValue::as_u64))
        .collect();
    assert_eq!(line_indices, vec![Some(1), Some(2)]);

    let ref_contents: Vec<Option<&str>> = diff
        .rows()
        .iter()
        .map(|r| {
            r.get("Reference_Line_Content")
                .and_then(AnswerValue::as_str)
        })
        .collect();
    assert_eq!(ref_contents[0], Some("implicit deny"));
    assert!(ref_contents[1].is_some_and(|s| s.contains("permit icmp")));

    // Negative case: comparing EDGE_V1 against itself yields 0 rows.
    let same = CompareFiltersQuestion::pair("EDGE_V1", "EDGE_V1")
        .execute_same_snapshot(&snap)
        .expect("compareFilters identical");
    assert!(same.is_empty());

    // Parameter validation errors.
    assert!(matches!(
        CompareFiltersQuestion::new().execute_same_snapshot(&snap),
        Err(QuestionError::InvalidParameter(_))
    ));
    assert!(matches!(
        CompareFiltersQuestion::new()
            .with_reference_filter("EDGE_V1")
            .execute_same_snapshot(&snap),
        Err(QuestionError::InvalidParameter(_))
    ));

    // Differential across two snapshots (current has EDGE_V2 renamed to EDGE, reference has EDGE_V1 as EDGE).
    let mut cur_cfg = NeutralConfig::new();
    let mut v2 = snap
        .device("r1")
        .expect("r1")
        .neutral
        .ipv4_acls_or_empty()
        .get("EDGE_V2")
        .expect("v2")
        .clone();
    v2.name = "EDGE".to_string();
    cur_cfg
        .security_mut()
        .ipv4_acls
        .insert("EDGE".to_string(), v2);
    let cur_snap =
        NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(cur_cfg));

    let mut ref_cfg = NeutralConfig::new();
    let mut v1 = snap
        .device("r1")
        .expect("r1")
        .neutral
        .ipv4_acls_or_empty()
        .get("EDGE_V1")
        .expect("v1")
        .clone();
    v1.name = "EDGE".to_string();
    ref_cfg
        .security_mut()
        .ipv4_acls
        .insert("EDGE".to_string(), v1);
    let ref_snap =
        NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(ref_cfg));

    let cross_diff = CompareFiltersQuestion::new()
        .with_filters(vec!["EDGE".to_string()])
        .execute_differential(&cur_snap, &ref_snap)
        .expect("compareFilters differential");
    assert_eq!(cross_diff.len(), 2);

    // Reverse differential also catches implicit deny in V1 that became permit tcp/80 in V2.
    let rev_diff = CompareFiltersQuestion::new()
        .execute_differential(&ref_snap, &cur_snap)
        .expect("compareFilters reverse differential");
    assert!(
        rev_diff
            .rows()
            .iter()
            .any(|r| r.get("Line_Index").is_some_and(AnswerValue::is_null))
    );
}

// ============================================================================
// 4. FindMatchingFilterLinesQuestion
// ============================================================================

#[test]
fn find_matching_filter_lines_matches_ipv4_ipv6_and_action_filters() {
    let mut r1 = NeutralConfig::new();

    let mut l0 = ipv4_line(AclAction::Permit, IpProtocol::Tcp);
    l0.dst_ports.push(PortRange::single(443));
    l0.src_prefix = Some(v4(192, 0, 2, 0, 24));

    let mut l1 = ipv4_line(AclAction::Deny, IpProtocol::Tcp);
    l1.dst_ports.push(PortRange::new(22, 23).expect("range"));

    let mut l2 = ipv4_line(AclAction::Permit, IpProtocol::Udp);
    l2.dst_ports.push(PortRange::single(53));

    r1.security_mut().ipv4_acls.insert(
        "INBOUND_V4".to_string(),
        IpAccessList {
            name: "INBOUND_V4".to_string(),
            lines: vec![l0, l1, l2],
        },
    );

    let mut v6_l0 = ipv6_line(AclAction::Permit, IpProtocol::Tcp);
    v6_l0.name = Some("allow-v6-https".to_string());
    v6_l0.src_prefix = Some(v6([0x2001, 0x0db8, 1, 0, 0, 0, 0, 0], 48));
    v6_l0.dst_ports.push(PortRange::single(443));

    r1.security_mut().ipv6_acls.insert(
        "INBOUND_V6".to_string(),
        Ipv6AccessList {
            name: "INBOUND_V6".to_string(),
            lines: vec![v6_l0],
        },
    );

    let snap = NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(r1));

    // Match IPv4 TCP/443.
    let https_res = FindMatchingFilterLinesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_filters(vec!["INBOUND_V4".to_string()])
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(443)),
        )
        .with_max_bdd_nodes(500_000)
        .execute(&snap)
        .expect("findMatchingFilterLines ipv4");
    assert_eq!(https_res.question(), "find_matching_filter_lines");
    assert_eq!(https_res.len(), 1);
    assert_eq!(
        https_res.rows()[0]
            .get("Line_Index")
            .and_then(AnswerValue::as_u64),
        Some(0)
    );
    assert_eq!(
        https_res.rows()[0]
            .get("Action")
            .and_then(AnswerValue::as_str),
        Some("permit")
    );

    // Filter by Deny action only.
    let deny_res = FindMatchingFilterLinesQuestion::new()
        .with_headers(HeaderConstraint::ipv4().with_ip_protocol(6))
        .with_action(AclAction::Deny)
        .execute(&snap)
        .expect("findMatchingFilterLines deny");
    assert_eq!(deny_res.len(), 1);
    assert_eq!(
        deny_res.rows()[0]
            .get("Line_Index")
            .and_then(AnswerValue::as_u64),
        Some(1)
    );
    assert_eq!(
        deny_res.rows()[0]
            .get("Action")
            .and_then(AnswerValue::as_str),
        Some("deny")
    );

    // Match IPv6 line.
    let v6_res = FindMatchingFilterLinesQuestion::new()
        .with_headers(
            HeaderConstraint::ipv6()
                .with_src_ipv6(hs_v6([0x2001, 0x0db8, 1, 0, 0, 0, 0, 0], 48))
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(443)),
        )
        .execute(&snap)
        .expect("findMatchingFilterLines ipv6");
    assert_eq!(v6_res.len(), 1);
    assert_eq!(
        v6_res.rows()[0].get("Filter").and_then(AnswerValue::as_str),
        Some("INBOUND_V6")
    );

    // Negative case: UDP/9999 matches nothing.
    let none_res = FindMatchingFilterLinesQuestion::new()
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(17)
                .with_dst_port(HsPortRange::single(9999)),
        )
        .execute(&snap)
        .expect("findMatchingFilterLines empty");
    assert!(none_res.is_empty());
}

// ============================================================================
// 5. BidirectionalReachabilityQuestion
// ============================================================================

fn build_stateful_firewall_snapshot(include_return_route: bool) -> NetworkSnapshot {
    let mut fw = NeutralConfig::new();
    let mut p1 = NeutralInterface::new("port1");
    p1.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 1, 24));
    fw.interfaces.insert("port1".to_string(), p1);

    let mut p2 = NeutralInterface::new("port2");
    p2.l3_mut().ipv4_addresses.push(v4(198, 51, 100, 1, 24));
    fw.interfaces.insert("port2".to_string(), p2);

    fw.security_mut().security_zones.insert(
        "trust".to_string(),
        SecurityZone::new("trust").with_interface("port1"),
    );
    fw.security_mut().security_zones.insert(
        "untrust".to_string(),
        SecurityZone::new("untrust").with_interface("port2"),
    );
    fw.security_mut().zone_policies.push(std::sync::Arc::new(
        ZonePolicyRule::new("allow-https", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .with_src_prefix(IpPrefix::V4(v4(192, 0, 2, 0, 24)))
            .with_dst_prefix(IpPrefix::V4(v4(198, 51, 100, 0, 24)))
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(443)),
    ));
    fw.security_mut().zone_policies.push(std::sync::Arc::new(
        ZonePolicyRule::new("deny-untrust", AclAction::Deny)
            .with_src_zone("untrust")
            .with_dst_zone("trust"),
    ));

    let mut server = HostEndpoint::new("server", "eth0").with_ipv4(v4(198, 51, 100, 10, 24));
    if include_return_route {
        server = server.with_gateway_ipv4(Ipv4Addr::new(198, 51, 100, 1));
    }

    NetworkSnapshot::new()
        .with_device("fw1", NeutralDeviceConfig::from_model(fw))
        .with_host(
            HostEndpoint::new("client", "eth0")
                .with_ipv4(v4(192, 0, 2, 10, 24))
                .with_gateway_ipv4(Ipv4Addr::new(192, 0, 2, 1)),
        )
        .with_host(server)
}

#[test]
fn bidirectional_reachability_supports_stateful_firewall_and_detects_return_failure() {
    let ok_dp = Dataplane::from_snapshot(&build_stateful_firewall_snapshot(true));
    let headers = HeaderConstraint::ipv4()
        .with_src_ipv4(hs_v4(192, 0, 2, 10, 32))
        .with_dst_ipv4(hs_v4(198, 51, 100, 10, 32))
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(443));

    let ok_table = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("client", DEFAULT_VRF))
        .with_headers(headers.clone())
        .with_require_return_success(true)
        .with_max_hops(16)
        .with_max_bdd_nodes(500_000)
        .execute(&ok_dp)
        .expect("bidirectionalReachability ok");

    assert_eq!(ok_table.question(), "bidirectional_reachability");
    assert_eq!(ok_table.len(), 1);
    assert_eq!(
        ok_table.rows()[0]
            .get("Bidirectional_Success")
            .and_then(AnswerValue::as_bool),
        Some(true)
    );
    assert_eq!(
        ok_table.rows()[0]
            .get("Forward_Disposition")
            .and_then(AnswerValue::as_str),
        Some("accepted")
    );
    assert_eq!(
        ok_table.rows()[0]
            .get("Reverse_Disposition")
            .and_then(AnswerValue::as_str),
        Some("accepted")
    );
    assert!(
        ok_table.rows()[0]
            .get("Sessions_Created")
            .and_then(AnswerValue::as_u64)
            .unwrap_or(0)
            >= 1
    );

    // Negative / asymmetric case: server lacks a return gateway, so forward succeeds but return fails.
    let asym_dp = Dataplane::from_snapshot(&build_stateful_firewall_snapshot(false));
    let only_success = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("client", DEFAULT_VRF))
        .with_headers(headers.clone())
        .with_require_return_success(true)
        .execute(&asym_dp)
        .expect("bidirectionalReachability asym success filter");
    assert!(only_success.is_empty());

    let only_failures = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("client", DEFAULT_VRF))
        .with_headers(headers)
        .with_require_return_success(false)
        .execute(&asym_dp)
        .expect("bidirectionalReachability asym failure filter");
    assert_eq!(only_failures.len(), 1);
    assert_eq!(
        only_failures.rows()[0]
            .get("Bidirectional_Success")
            .and_then(AnswerValue::as_bool),
        Some(false)
    );
    assert_eq!(
        only_failures.rows()[0]
            .get("Reverse_Disposition")
            .and_then(AnswerValue::as_str),
        Some("no_route")
    );
}

// ============================================================================
// 6. PrefixTracerQuestion
// ============================================================================

fn build_bgp_r1_config(target: IpPrefix) -> NeutralConfig {
    let mut r1 = NeutralConfig::new();
    let mut r1_e0 = NeutralInterface::new("GigabitEthernet0/0");
    r1_e0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 1, 30));
    r1.interfaces
        .insert("GigabitEthernet0/0".to_string(), r1_e0);

    let mut r1_e1 = NeutralInterface::new("GigabitEthernet0/1");
    r1_e1.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 5, 30));
    r1.interfaces
        .insert("GigabitEthernet0/1".to_string(), r1_e1);

    let mut r1_lan = NeutralInterface::new("GigabitEthernet0/2");
    r1_lan.l3_mut().ipv4_addresses.push(v4(203, 0, 113, 1, 24));
    r1.interfaces
        .insert("GigabitEthernet0/2".to_string(), r1_lan);

    r1.policy_mut().prefix_lists.insert(
        "PL_TARGET".to_string(),
        PrefixList {
            name: "PL_TARGET".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: target,
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    r1.policy_mut().route_policies.insert(
        "EXPORT_PERMIT".to_string(),
        RoutePolicy {
            name: "EXPORT_PERMIT".to_string(),
            statements: vec![RoutePolicyStatement {
                sequence: Some(10),
                match_prefix_lists: vec!["PL_TARGET".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        },
    );
    r1.policy_mut().route_policies.insert(
        "EXPORT_DENY".to_string(),
        RoutePolicy {
            name: "EXPORT_DENY".to_string(),
            statements: vec![RoutePolicyStatement {
                sequence: Some(10),
                match_prefix_lists: vec!["PL_TARGET".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Deny)
            }],
        },
    );

    let mut bgp1 = BgpProcess::new(65_001);
    bgp1.router_id = Some(Ipv4Addr::new(192, 0, 2, 1));
    bgp1.networks.push(target);

    let mut n_r2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
    n_r2.remote_as = Some(65_002);
    n_r2.export_policy = Some("EXPORT_PERMIT".to_string());
    bgp1.neighbors.insert(n_r2.peer_ip, n_r2);

    let mut n_r3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 6)));
    n_r3.remote_as = Some(65_003);
    n_r3.export_policy = Some("EXPORT_DENY".to_string());
    bgp1.neighbors.insert(n_r3.peer_ip, n_r3);
    r1.routing.bgp_processes.push(bgp1);
    r1
}

fn build_bgp_prefix_tracer_snapshot() -> NetworkSnapshot {
    let target = IpPrefix::V4(v4(203, 0, 113, 0, 24));
    let r1 = build_bgp_r1_config(target);

    let mut r2 = NeutralConfig::new();
    let mut r2_e0 = NeutralInterface::new("GigabitEthernet0/0");
    r2_e0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 2, 30));
    r2.interfaces
        .insert("GigabitEthernet0/0".to_string(), r2_e0);
    r2.policy_mut().route_policies.insert(
        "IMPORT_ALL".to_string(),
        RoutePolicy {
            name: "IMPORT_ALL".to_string(),
            statements: vec![RoutePolicyStatement {
                sequence: Some(10),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        },
    );
    let mut bgp2 = BgpProcess::new(65_002);
    bgp2.router_id = Some(Ipv4Addr::new(192, 0, 2, 2));
    let mut n_r1_from_r2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    n_r1_from_r2.remote_as = Some(65_001);
    n_r1_from_r2.import_policy = Some("IMPORT_ALL".to_string());
    bgp2.neighbors.insert(n_r1_from_r2.peer_ip, n_r1_from_r2);
    r2.routing.bgp_processes.push(bgp2);

    let mut r3 = NeutralConfig::new();
    let mut r3_e0 = NeutralInterface::new("GigabitEthernet0/0");
    r3_e0.l3_mut().ipv4_addresses.push(v4(192, 0, 2, 6, 30));
    r3.interfaces
        .insert("GigabitEthernet0/0".to_string(), r3_e0);
    // Unresolved static route on r3 (next-hop 198.51.100.254 has no route) -> rejected.
    r3.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: target,
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254)),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut bgp3 = BgpProcess::new(65_003);
    bgp3.router_id = Some(Ipv4Addr::new(192, 0, 2, 6));
    let mut n_r1_from_r3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)));
    n_r1_from_r3.remote_as = Some(65_001);
    bgp3.neighbors.insert(n_r1_from_r3.peer_ip, n_r1_from_r3);
    r3.routing.bgp_processes.push(bgp3);

    NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
}

#[test]
fn prefix_tracer_reports_installed_routes_and_bgp_policy_decisions() {
    let dp = Dataplane::from_snapshot(&build_bgp_prefix_tracer_snapshot());
    let target = IpPrefix::V4(v4(203, 0, 113, 0, 24));

    let table = PrefixTracerQuestion::new(target)
        .with_vrfs(vec![DEFAULT_VRF.to_string()])
        .execute(&dp);

    assert_eq!(table.question(), "prefix_tracer");
    let col_names: Vec<&str> = table.columns().iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        col_names,
        vec![
            "Node", "VRF", "Prefix", "Protocol", "Next_Hop", "Decision", "Reason"
        ]
    );

    // r1 connected route installed.
    assert!(table.rows().iter().any(|r| {
        r.get("Node").and_then(AnswerValue::as_str) == Some("r1")
            && r.get("Protocol").and_then(AnswerValue::as_str) == Some("connected")
            && r.get("Decision").and_then(AnswerValue::as_str) == Some("installed")
    }));
    // r1 export policy permitted to r2 (192.0.2.2) and denied to r3 (192.0.2.6).
    assert!(table.rows().iter().any(|r| {
        r.get("Node").and_then(AnswerValue::as_str) == Some("r1")
            && r.get("Protocol").and_then(AnswerValue::as_str) == Some("bgp_export")
            && r.get("Next_Hop").and_then(AnswerValue::as_str) == Some("192.0.2.2")
            && r.get("Decision").and_then(AnswerValue::as_str) == Some("permitted")
    }));
    assert!(table.rows().iter().any(|r| {
        r.get("Node").and_then(AnswerValue::as_str) == Some("r1")
            && r.get("Protocol").and_then(AnswerValue::as_str) == Some("bgp_export")
            && r.get("Next_Hop").and_then(AnswerValue::as_str) == Some("192.0.2.6")
            && r.get("Decision").and_then(AnswerValue::as_str) == Some("denied")
    }));
    // r2 installed eBGP route and permitted import policy.
    assert!(table.rows().iter().any(|r| {
        r.get("Node").and_then(AnswerValue::as_str) == Some("r2")
            && r.get("Protocol").and_then(AnswerValue::as_str) == Some("ebgp")
            && r.get("Decision").and_then(AnswerValue::as_str) == Some("installed")
    }));
    assert!(table.rows().iter().any(|r| {
        r.get("Node").and_then(AnswerValue::as_str) == Some("r2")
            && r.get("Protocol").and_then(AnswerValue::as_str) == Some("bgp_import")
            && r.get("Decision").and_then(AnswerValue::as_str) == Some("permitted")
    }));
    // r3 rejected unresolved static route.
    assert!(table.rows().iter().any(|r| {
        r.get("Node").and_then(AnswerValue::as_str) == Some("r3")
            && r.get("Protocol").and_then(AnswerValue::as_str) == Some("static")
            && r.get("Decision").and_then(AnswerValue::as_str) == Some("rejected")
    }));

    // Node filter restricts output.
    let r2_only = PrefixTracerQuestion::new(target)
        .with_nodes(vec!["r2".to_string()])
        .execute(&dp);
    assert!(!r2_only.is_empty());
    assert!(
        r2_only
            .rows()
            .iter()
            .all(|r| r.get("Node").and_then(AnswerValue::as_str) == Some("r2"))
    );

    // Negative case: unadvertised prefix yields 0 rows.
    let missing = PrefixTracerQuestion::new(IpPrefix::V4(v4(203, 0, 113, 192, 28))).execute(&dp);
    assert!(missing.is_empty());
}

// ============================================================================
// 7. FilterTableQuestion
// ============================================================================

#[test]
fn filter_table_projects_columns_and_evaluates_eq_ne_regex_predicates() {
    let dp = Dataplane::from_snapshot(&build_bgp_prefix_tracer_snapshot());
    let base = PrefixTracerQuestion::new(IpPrefix::V4(v4(203, 0, 113, 0, 24))).execute(&dp);
    assert!(base.len() >= 4);

    // Filter with `==` and project a subset of columns (filtering on a non-projected column!).
    let eq_table = FilterTableQuestion::new()
        .with_filter("Decision == \"denied\"")
        .with_columns(vec!["Node".to_string(), "Next_Hop".to_string()])
        .execute(&base)
        .expect("filterTable ==");
    assert_eq!(eq_table.columns().len(), 2);
    assert_eq!(eq_table.columns()[0].name, "Node");
    assert_eq!(eq_table.columns()[1].name, "Next_Hop");
    assert_eq!(eq_table.len(), 1);
    assert_eq!(
        eq_table.rows()[0].get("Node").and_then(AnswerValue::as_str),
        Some("r1")
    );
    assert_eq!(
        eq_table.rows()[0]
            .get("Next_Hop")
            .and_then(AnswerValue::as_str),
        Some("192.0.2.6")
    );

    // Filter with `!=` and structured predicate.
    let ne_table = FilterTableQuestion::new()
        .with_filter("Node != r1")
        .with_predicate(TablePredicate::new(
            "Decision",
            TableFilterOp::Equals,
            "installed",
        ))
        .execute(&base)
        .expect("filterTable !=");
    assert!(!ne_table.is_empty());
    assert!(
        ne_table
            .rows()
            .iter()
            .all(|r| r.get("Node").and_then(AnswerValue::as_str) != Some("r1"))
    );

    // Filter with `~=` regex.
    let re_table = FilterTableQuestion::new()
        .with_filter("Protocol ~= '^bgp_(export|import)$'")
        .execute(&base)
        .expect("filterTable ~=");
    assert!(!re_table.is_empty());
    assert!(re_table.rows().iter().all(|r| {
        matches!(
            r.get("Protocol").and_then(AnswerValue::as_str),
            Some("bgp_export" | "bgp_import")
        )
    }));
}

#[test]
fn filter_table_rejects_invalid_predicates_regex_and_columns() {
    let dp = Dataplane::from_snapshot(&build_bgp_prefix_tracer_snapshot());
    let base = PrefixTracerQuestion::new(IpPrefix::V4(v4(203, 0, 113, 0, 24))).execute(&dp);

    assert!(matches!(
        FilterTableQuestion::new()
            .with_filter("Node contains r1")
            .execute(&base),
        Err(QuestionError::InvalidParameter(_))
    ));
    assert!(matches!(
        FilterTableQuestion::new()
            .with_filter("== r1")
            .execute(&base),
        Err(QuestionError::InvalidParameter(_))
    ));
    assert!(matches!(
        FilterTableQuestion::new()
            .with_filter("Node ~= [unclosed")
            .execute(&base),
        Err(QuestionError::InvalidParameter(_))
    ));
    assert!(matches!(
        FilterTableQuestion::new()
            .with_columns(vec!["NonExistent".to_string()])
            .execute(&base),
        Err(QuestionError::InvalidParameter(_))
    ));
}
