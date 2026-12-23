use super::*;

#[test]
fn b91_audit_and_batch_planner_comprehensive() {
    use hier_config_auditors::{
        resiliency_security::RecoverySloPolicy, resiliency_security::ResiliencyIssueKind,
    };
    use hier_config_ir::{
        IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisProcess, SecurityZone,
    };
    use hier_config_questions::audit::{
        AdjacencyProtocol, AssertionExecutionPlan, EndpointSelector, NetworkAssertion,
        NetworkAuditSuite, SharedTableCache, SnapshotQueryIndex,
    };
    use std::collections::BTreeSet;
    use std::net::Ipv6Addr;

    // 1. Clean stateless dual-stack L3 topology (FactoredReachabilityEngine eligible!)
    //    r1 <-> r2 <-> r3, with host h1 on r1 and h2 on r3, plus an isolated subnet 10.99.99.0/24.
    let mut l1_clean = Layer1Topology::new();
    let mut c1 = NeutralConfig::new().with_hostname("c1");
    let mut c1_e0 = NeutralInterface::new("Ethernet0")
        .with_ipv4_address("10.10.12.1/30".parse().expect("c1 e0 v4"))
        .with_ipv6_address("2001:db8:12::1/64".parse().expect("c1 e0 v6"));
    c1_e0.l2_mut().mode = None;
    c1.interfaces.insert("Ethernet0".into(), c1_e0);
    c1.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1")
            .with_ipv4_address("10.10.1.1/24".parse().expect("c1 e1 v4"))
            .with_ipv6_address("2001:db8:1::1/64".parse().expect("c1 e1 v6")),
    );
    // Disabled interface & switchport interface to exercise SnapshotQueryIndex skip branches
    let mut c1_down = NeutralInterface::new("Ethernet2")
        .with_ipv4_address("10.10.99.1/24".parse().expect("down"));
    c1_down.enabled = Some(false);
    c1.interfaces.insert("Ethernet2".into(), c1_down);
    let mut c1_sw = NeutralInterface::new("Ethernet3");
    c1_sw.l2_mut().mode = Some(SwitchportMode::Access);
    c1.interfaces.insert("Ethernet3".into(), c1_sw);
    c1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.10.2.0/24".parse().expect("r v4")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 12, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    c1.routing_mut().static_routes.push(make_static(
        IpPrefix::V6("2001:db8:2::/64".parse().expect("r v6")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:12::2".parse().expect("nh v6")),
        },
        1,
        None,
        "default",
        None,
    ));

    let mut c2 = NeutralConfig::new().with_hostname("c2");
    c2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.10.12.2/30".parse().expect("c2 e0 v4"))
            .with_ipv6_address("2001:db8:12::2/64".parse().expect("c2 e0 v6")),
    );
    c2.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1")
            .with_ipv4_address("10.10.2.1/24".parse().expect("c2 e1 v4"))
            .with_ipv6_address("2001:db8:2::1/64".parse().expect("c2 e1 v6")),
    );
    c2.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.10.1.0/24".parse().expect("c2 r v4")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 10, 12, 1)),
        },
        1,
        None,
        "default",
        None,
    ));
    c2.routing_mut().static_routes.push(make_static(
        IpPrefix::V6("2001:db8:1::/64".parse().expect("c2 r v6")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:12::1".parse().expect("c2 nh v6")),
        },
        1,
        None,
        "default",
        None,
    ));
    add_l1_bidirectional(&mut l1_clean, "c1", "Ethernet0", "c2", "Ethernet0");

    let mut h1 = HostEndpoint::new("h1", "eth0");
    h1.ipv4_addresses
        .push("10.10.1.10/24".parse().expect("h1 v4"));
    h1.ipv6_addresses
        .push("2001:db8:1::10/64".parse().expect("h1 v6"));
    h1.gateway_ipv4 = Some(Ipv4Addr::new(10, 10, 1, 1));
    h1.gateway_ipv6 = Some("2001:db8:1::1".parse::<Ipv6Addr>().expect("gw6"));
    add_l1_bidirectional(&mut l1_clean, "h1", "eth0", "c1", "Ethernet1");

    let mut h_disabled = HostEndpoint::new("h_down", "eth0");
    h_disabled.enabled = false;
    h_disabled
        .ipv4_addresses
        .push("10.10.1.99/24".parse().expect("hd"));

    let snap_clean = NetworkSnapshot::new()
        .with_device("c1", make_dev(c1.clone()))
        .with_device("c2", make_dev(c2.clone()))
        .with_host(h1)
        .with_host(h_disabled)
        .with_layer1(l1_clean);
    let dp_clean = Dataplane::from_snapshot(&snap_clean);

    // Pure L3 snapshot without explicit Layer1Topology so FactoredReachabilityEngine::is_eligible is true!
    let snap_factored = NetworkSnapshot::new()
        .with_device("c1", make_dev(c1))
        .with_device("c2", make_dev(c2));
    let dp_factored = Dataplane::from_snapshot(&snap_factored);
    let q_idx_f = SnapshotQueryIndex::build(&snap_factored, Some(&dp_factored));

    // Exercise SnapshotQueryIndex IPv4/IPv6 CSR prefix tries (Pass 1 subtree + Pass 2 ancestor fallback)
    let q_idx = SnapshotQueryIndex::build(&snap_clean, Some(&dp_clean));
    let v4_pass1 = EndpointSelector::parse_network("10.10.1.0/24").expect("v4 p1");
    let v4_pass2 = EndpointSelector::parse_network("10.10.1.55/32").expect("v4 p2");
    let v6_pass1 = EndpointSelector::parse_network("2001:db8:1::/64").expect("v6 p1");
    let v6_pass2 = EndpointSelector::parse_network("2001:db8:1::99/128").expect("v6 p2");
    assert!(
        !q_idx
            .resolve_start_locations(&snap_clean, &v4_pass1)
            .is_empty()
    );
    assert!(
        !q_idx
            .resolve_start_locations(&snap_clean, &v4_pass2)
            .is_empty()
    );
    assert!(
        !q_idx
            .resolve_start_locations(&snap_clean, &v6_pass1)
            .is_empty()
    );
    assert!(
        !q_idx
            .resolve_start_locations(&snap_clean, &v6_pass2)
            .is_empty()
    );
    // Also exercise EndpointSelector Display & direct resolve_start_locations / resolve_dst_prefixes
    for sel in [
        v4_pass1.clone(),
        v4_pass2.clone(),
        v6_pass1.clone(),
        v6_pass2.clone(),
        EndpointSelector::device("c1"),
        EndpointSelector::device("h1"),
        EndpointSelector::device_vrf("c1", "default"),
        EndpointSelector::interface("c1", "Ethernet1"),
        EndpointSelector::interface("h1", "eth0"),
    ] {
        let _disp = sel.to_string();
        let _starts = sel.resolve_start_locations(&snap_clean);
        let _dsts = sel.resolve_dst_prefixes(&snap_clean);
    }

    // Exercise Layer 2 FactoredReachabilityEngine fast path in batch_planner::try_eval_single_factored
    // (single-member buckets: IPv4 CanReach pass/fail, IPv4 CannotReach pass/fail, IPv6 CanReach/CannotReach)
    let factored_cases = [
        (
            "f_v4_can_pass",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::interface("c1", "Ethernet1"),
                dst: EndpointSelector::parse_network("10.10.2.0/24").expect("d"),
                headers: None,
                require_all_headers: false,
            },
            true,
        ),
        (
            "f_v4_can_fail",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::interface("c1", "Ethernet1"),
                dst: EndpointSelector::parse_network("10.99.99.0/24").expect("d"),
                headers: None,
                require_all_headers: false,
            },
            false,
        ),
        (
            "f_v4_cannot_pass",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::interface("c1", "Ethernet1"),
                dst: EndpointSelector::parse_network("10.99.99.0/24").expect("d"),
                headers: None,
            },
            true,
        ),
        (
            "f_v4_cannot_fail",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::interface("c1", "Ethernet1"),
                dst: EndpointSelector::parse_network("10.10.2.0/24").expect("d"),
                headers: None,
            },
            false,
        ),
        (
            "f_v6_can_pass",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::interface("c1", "Ethernet1"),
                dst: EndpointSelector::parse_network("2001:db8:2::/64").expect("d"),
                headers: None,
                require_all_headers: false,
            },
            true,
        ),
        (
            "f_v6_cannot_fail",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::interface("c1", "Ethernet1"),
                dst: EndpointSelector::parse_network("2001:db8:2::/64").expect("d"),
                headers: None,
            },
            false,
        ),
        (
            "f_v6_cannot_pass",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::interface("c1", "Ethernet1"),
                dst: EndpointSelector::parse_network("2001:db8:dead::/48").expect("d"),
                headers: None,
            },
            true,
        ),
    ];
    for (name, assertion, expect_pass) in factored_cases {
        let suite = NetworkAuditSuite::new().with_assertion(name, assertion);
        let shared = SharedTableCache::new();
        let (rep, metrics) =
            suite.evaluate_with_plan(&snap_factored, &dp_factored, &q_idx_f, &shared);
        assert_eq!(
            rep.findings[0].passed, expect_pass,
            "factored case {name} mismatch: {}",
            rep.findings[0].summary
        );
        assert!(metrics.factored_buckets >= 1);
    }

    // Exercise SharedTableCache direct methods twice (compute + hit)
    let shared_cache = SharedTableCache::new();
    let _rt1 = shared_cache.resiliency_table(&dp_clean);
    let _rt2 = shared_cache.resiliency_table(&dp_clean);
    let _cp1 = shared_cache.cp_security_table(&snap_clean);
    let _cp2 = shared_cache.cp_security_table(&snap_clean);
    let _dl1 = shared_cache.detect_loops(&dp_clean);
    let _dl2 = shared_cache.detect_loops(&dp_clean);
    let _mp1 = shared_cache.multipath_consistency(&dp_clean);
    let _mp2 = shared_cache.multipath_consistency(&dp_clean);
    let _mg1 = shared_cache.management_posture(&snap_clean);
    let _mg2 = shared_cache.management_posture(&snap_clean);
    assert!(shared_cache.hits() >= 5);
    assert!(shared_cache.computes() >= 5);

    // 2. Rich multi-feature topology for ALL NetworkAssertion variants + evaluate_sequential_reference + evaluate_differential
    let mut l1 = Layer1Topology::new();
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    r1.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.1.12.1/30".parse().expect("e0")),
    );
    r1.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.1.13.1/30".parse().expect("e1")),
    );
    r1.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0").with_ipv4_address("10.1.0.1/32".parse().expect("lo")),
    );
    // ECMP to 10.2.0.0/24 via fw (10.1.12.2) and bypass r3 (10.1.13.2)
    r1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.2.0.0/24".parse().expect("dst")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 12, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    r1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.2.0.0/24".parse().expect("dst")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 13, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    // Single path to 10.2.99.0/24 strictly through fw
    r1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.2.99.0/24".parse().expect("dst99")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 12, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    // BGP + OSPF + IS-IS on r1
    let mut bgp1 = BgpProcess::new(65001);
    let mut nbr1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 12, 2)));
    nbr1.remote_as = Some(65002);
    bgp1.neighbors.insert(nbr1.peer_ip, nbr1);
    r1.routing_mut().bgp_processes.push(bgp1);
    let mut ospf1 = OspfProcess::new("1");
    ospf1.router_id = Some(Ipv4Addr::new(10, 1, 0, 1));
    ospf1.networks.push(OspfNetwork {
        prefix: "10.1.12.0/30".parse().expect("on"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(ospf1);
    let mut isis1 = IsisProcess::new("CORE");
    isis1.net_address = IsisNetAddress::parse("49.0001.0100.0000.0001.00");
    isis1.level = IsisLevel::Level2;
    r1.routing_mut().isis_processes.push(isis1);
    r1.interfaces
        .get_mut("Ethernet0")
        .expect("e0")
        .protocols_mut()
        .isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        ..IsisInterfaceConfig::default()
    });
    // Shadowed ACL + undefined reference on r1
    let mut a1 = AclEntry::new(AclAction::Permit);
    a1.protocol = IpProtocol::Any;
    let mut a2 = AclEntry::new(AclAction::Deny);
    a2.protocol = IpProtocol::Tcp;
    r1.security_mut().ipv4_acls.insert(
        "SHADOW_ACL",
        IpAccessList {
            name: "SHADOW_ACL".into(),
            lines: vec![a1, a2],
        },
    );
    r1.interfaces
        .get_mut("Ethernet1")
        .expect("e1")
        .security_mut()
        .ingress_ipv4_acl = Some("MISSING_ACL".into());

    let mut fw = NeutralConfig::new().with_hostname("fw");
    fw.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.1.12.2/30".parse().expect("fw0")),
    );
    fw.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.1.24.1/30".parse().expect("fw1")),
    );
    fw.security_mut().security_zones.insert(
        "IN".into(),
        SecurityZone {
            name: "IN".into(),
            interfaces: BTreeSet::from(["Ethernet0".into()]),
            intra_zone_action: AclAction::Permit,
        },
    );
    fw.security_mut().security_zones.insert(
        "OUT".into(),
        SecurityZone {
            name: "OUT".into(),
            interfaces: BTreeSet::from(["Ethernet1".into()]),
            intra_zone_action: AclAction::Permit,
        },
    );
    let mut zp = ZonePolicyRule::new("ALLOW_HTTPS", AclAction::Permit);
    zp.src_zones.insert("IN");
    zp.dst_zones.insert("OUT");
    zp.extras_mut().ip_protocols.push(IpProtocol::Tcp);
    zp.extras_mut().dst_ports.push(PortRange::single(443));
    zp.stateful = true;
    fw.security_mut().zone_policies.push(zp.into());
    fw.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.2.0.0/16".parse().expect("fw dst")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 24, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    fw.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.1.0.0/24".parse().expect("fw ret")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 12, 1)),
        },
        1,
        None,
        "default",
        None,
    ));
    let mut bgp_fw = BgpProcess::new(65002);
    let mut nbr_fw = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 12, 1)));
    nbr_fw.remote_as = Some(65001);
    bgp_fw.neighbors.insert(nbr_fw.peer_ip, nbr_fw);
    fw.routing_mut().bgp_processes.push(bgp_fw);
    let mut ospf_fw = OspfProcess::new("1");
    ospf_fw.router_id = Some(Ipv4Addr::new(10, 1, 0, 2));
    ospf_fw.networks.push(OspfNetwork {
        prefix: "10.1.12.0/30".parse().expect("on"),
        area: 0,
    });
    fw.routing_mut().ospf_processes.push(ospf_fw);
    let mut isis_fw = IsisProcess::new("CORE");
    isis_fw.net_address = IsisNetAddress::parse("49.0001.0100.0000.0002.00");
    isis_fw.level = IsisLevel::Level2;
    fw.routing_mut().isis_processes.push(isis_fw);
    fw.interfaces
        .get_mut("Ethernet0")
        .expect("fw0")
        .protocols_mut()
        .isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        ..IsisInterfaceConfig::default()
    });

    // Bypass router r3 (permits TCP 80 that fw denies -> multipath inconsistency & waypoint bypass!)
    let mut r3 = NeutralConfig::new().with_hostname("r3");
    r3.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.1.13.2/30".parse().expect("r30")),
    );
    r3.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.1.34.1/30".parse().expect("r31")),
    );
    r3.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.2.0.0/24".parse().expect("r3 dst")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 34, 2)),
        },
        1,
        None,
        "default",
        None,
    ));

    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.1.24.2/30".parse().expect("r20")),
    );
    r2.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.1.34.2/30".parse().expect("r21")),
    );
    r2.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0").with_ipv4_address("10.2.0.1/24".parse().expect("r2lo")),
    );
    r2.interfaces.insert(
        "Loopback99".into(),
        NeutralInterface::new("Loopback99")
            .with_ipv4_address("10.2.99.1/24".parse().expect("r2lo99")),
    );
    r2.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.1.0.0/16".parse().expect("r2 ret")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 24, 1)),
        },
        1,
        None,
        "default",
        None,
    ));

    add_l1_bidirectional(&mut l1, "r1", "Ethernet0", "fw", "Ethernet0");
    add_l1_bidirectional(&mut l1, "r1", "Ethernet1", "r3", "Ethernet0");
    add_l1_bidirectional(&mut l1, "fw", "Ethernet1", "r2", "Ethernet0");
    add_l1_bidirectional(&mut l1, "r3", "Ethernet1", "r2", "Ethernet1");

    let snap_rich = NetworkSnapshot::new()
        .with_device("r1", make_dev(r1.clone()))
        .with_device("fw", make_dev(fw))
        .with_device("r3", make_dev(r3))
        .with_device("r2", make_dev(r2))
        .with_layer1(l1.clone());
    let dp_rich = Dataplane::from_snapshot(&snap_rich);

    let https_hdr = HeaderConstraint::any()
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(443));
    let http_hdr = HeaderConstraint::any()
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(80));
    let suite = NetworkAuditSuite::new()
        .with_assertion(
            "can_reach_any_pass",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.99.0/24").expect("d"),
                headers: Some(https_hdr.clone()),
                require_all_headers: false,
            },
        )
        .with_assertion(
            "can_reach_all_pass",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.99.1/32").expect("d"),
                headers: Some(https_hdr.clone()),
                require_all_headers: true,
            },
        )
        .with_assertion(
            "can_reach_all_fail",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.99.1/32").expect("d"),
                headers: Some(http_hdr.clone()),
                require_all_headers: true,
            },
        )
        .with_assertion(
            "cannot_reach_pass",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.99.1/32").expect("d"),
                headers: Some(http_hdr.clone()),
            },
        )
        .with_assertion(
            "cannot_reach_fail",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.99.1/32").expect("d"),
                headers: Some(https_hdr.clone()),
            },
        )
        .with_assertion(
            "multipath_inconsistent",
            NetworkAssertion::MultipathConsistency {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.0.1/32").expect("d"),
                headers: Some(http_hdr.clone()),
            },
        )
        .with_assertion(
            "multipath_consistent",
            NetworkAssertion::MultipathConsistency {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.99.1/32").expect("d"),
                headers: Some(https_hdr.clone()),
            },
        )
        .with_assertion(
            "bidir_pass",
            NetworkAssertion::BidirectionalReachability {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.99.1/32").expect("d"),
                headers: Some(https_hdr.clone()),
            },
        )
        .with_assertion(
            "bidir_fwd_fail",
            NetworkAssertion::BidirectionalReachability {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.99.1/32").expect("d"),
                headers: Some(http_hdr.clone()),
            },
        )
        .with_assertion(
            "waypoint_pass",
            NetworkAssertion::WaypointRequired {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.99.1/32").expect("d"),
                waypoints: vec!["fw".into()],
                headers: Some(https_hdr.clone()),
            },
        )
        .with_assertion(
            "waypoint_bypass_fail",
            NetworkAssertion::WaypointRequired {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: EndpointSelector::parse_network("10.2.0.1/32").expect("d"),
                waypoints: vec!["fw".into()],
                headers: Some(http_hdr.clone()),
            },
        )
        .with_assertion(
            "bgp_pass",
            NetworkAssertion::BgpAdjacency {
                device_a: "r1".into(),
                device_b: "fw".into(),
                expected_as_pair: Some((65001, 65002)),
            },
        )
        .with_assertion(
            "bgp_as_mismatch",
            NetworkAssertion::BgpAdjacency {
                device_a: "r1".into(),
                device_b: "fw".into(),
                expected_as_pair: Some((65001, 65999)),
            },
        )
        .with_assertion(
            "bgp_none",
            NetworkAssertion::BgpAdjacency {
                device_a: "r1".into(),
                device_b: "r3".into(),
                expected_as_pair: None,
            },
        )
        .with_assertion(
            "ospf_pass",
            NetworkAssertion::OspfAdjacency {
                device_a: "r1".into(),
                device_b: "fw".into(),
                expected_area: Some(0),
            },
        )
        .with_assertion(
            "ospf_area_mismatch",
            NetworkAssertion::OspfAdjacency {
                device_a: "r1".into(),
                device_b: "fw".into(),
                expected_area: Some(99),
            },
        )
        .with_assertion(
            "isis_pass",
            NetworkAssertion::IsisAdjacency {
                device_a: "r1".into(),
                device_b: "fw".into(),
                expected_level: Some(IsisLevel::Level2),
            },
        )
        .with_assertion(
            "isis_level_mismatch",
            NetworkAssertion::IsisAdjacency {
                device_a: "r1".into(),
                device_b: "fw".into(),
                expected_level: Some(IsisLevel::Level1),
            },
        )
        .with_assertion(
            "l3_pass",
            NetworkAssertion::L3Adjacency {
                device_a: "r1".into(),
                device_b: "fw".into(),
            },
        )
        .with_assertion(
            "l3_fail",
            NetworkAssertion::L3Adjacency {
                device_a: "r1".into(),
                device_b: "r2".into(),
            },
        )
        .with_assertion(
            "no_bgp_fail",
            NetworkAssertion::NoProtocolAdjacency {
                protocol: AdjacencyProtocol::Bgp,
                device_a: "r1".into(),
                device_b: "fw".into(),
            },
        )
        .with_assertion(
            "no_ospf_pass",
            NetworkAssertion::NoProtocolAdjacency {
                protocol: AdjacencyProtocol::Ospf,
                device_a: "r1".into(),
                device_b: "r3".into(),
            },
        )
        .with_assertion(
            "no_isis_pass",
            NetworkAssertion::NoProtocolAdjacency {
                protocol: AdjacencyProtocol::Isis,
                device_a: "r1".into(),
                device_b: "r3".into(),
            },
        )
        .with_assertion(
            "no_l3_pass",
            NetworkAssertion::NoProtocolAdjacency {
                protocol: AdjacencyProtocol::L3,
                device_a: "r1".into(),
                device_b: "r2".into(),
            },
        )
        .with_assertion("no_loops", NetworkAssertion::NoForwardingLoops)
        .with_assertion("no_shadowed", NetworkAssertion::NoShadowedAcls)
        .with_assertion("zero_undef", NetworkAssertion::ZeroUndefinedReferences)
        .with_assertion(
            "zero_resiliency",
            NetworkAssertion::ZeroResiliencyIssues {
                nodes: vec!["r1".into()],
                kinds: vec![ResiliencyIssueKind::SinglePointOfFailure],
                recovery_slos: vec![RecoverySloPolicy::new("slo1", 500, 1000)],
            },
        )
        .with_assertion(
            "zero_cp_sec",
            NetworkAssertion::ZeroControlPlaneSecurityIssues {
                nodes: vec!["r1".into()],
            },
        )
        .with_assertion(
            "route_leak_default",
            NetworkAssertion::RouteLeakContained {
                peer_node: "r1".into(),
                leaked_prefix: None,
            },
        )
        .with_assertion(
            "route_leak_0",
            NetworkAssertion::RouteLeakContained {
                peer_node: "r1".into(),
                leaked_prefix: Some(IpPrefix::V4("0.0.0.0/0".parse().expect("def"))),
            },
        )
        .with_assertion(
            "route_leak_missing",
            NetworkAssertion::RouteLeakContained {
                peer_node: "nonexistent".into(),
                leaked_prefix: None,
            },
        )
        .with_assertion(
            "no_regression",
            NetworkAssertion::NoConnectivityRegression {
                protected_flows: vec![(
                    EndpointSelector::device_vrf("r1", "default"),
                    EndpointSelector::parse_network("10.2.99.1/32").expect("d"),
                    Some(https_hdr.clone()),
                )],
            },
        );

    // JSON serde round-trip on NetworkAuditSuite + AuditReport
    let suite_json = suite.to_json().expect("suite to_json");
    let suite_rt = NetworkAuditSuite::from_json(&suite_json).expect("suite from_json");
    assert_eq!(suite_rt.len(), suite.len());

    // Run BOTH DAG batch planner (`evaluate`) and sequential reference oracle (`evaluate_sequential_reference`)
    let rep_dag = suite.evaluate(&snap_rich, &dp_rich);
    let rep_seq = suite.evaluate_sequential_reference(&snap_rich, &dp_rich);
    let _rep_cached = suite.evaluate_with_cached_default_failover(&snap_rich, &dp_rich, None);
    let _rep_json = rep_dag.to_json().expect("report to_json");
    assert_eq!(rep_dag.findings.len(), rep_seq.findings.len());
    for (a, b) in rep_dag.findings.iter().zip(rep_seq.findings.iter()) {
        assert_eq!(a.name, b.name, "deterministic ordering mismatch");
        assert_eq!(a.passed, b.passed, "pass/fail mismatch on {}", a.name);
    }

    // Exercise evaluate_differential (NoConnectivityRegression detects dropped route!)
    let mut r1_broken = r1;
    r1_broken.routing_mut().static_routes.clear();
    let snap_broken = NetworkSnapshot::new()
        .with_device("r1", make_dev(r1_broken))
        .with_device("fw", snap_rich.device("fw").expect("fw").clone())
        .with_device("r3", snap_rich.device("r3").expect("r3").clone())
        .with_device("r2", snap_rich.device("r2").expect("r2").clone())
        .with_layer1(l1);
    let dp_broken = Dataplane::from_snapshot(&snap_broken);
    let rep_diff = suite.evaluate_differential(&dp_rich, &dp_broken);
    let reg_finding = rep_diff
        .findings
        .iter()
        .find(|f| f.name == "no_regression")
        .expect("no_regression");
    assert!(!reg_finding.passed);

    // Direct AssertionExecutionPlan compile + execute check
    let idx_rich = SnapshotQueryIndex::build(&snap_rich, Some(&dp_rich));
    let plan = AssertionExecutionPlan::compile(&suite, &snap_rich, &idx_rich);
    let shared_rich = SharedTableCache::new();
    let (_rep_plan, plan_metrics) = plan.execute(&snap_rich, &dp_rich, &idx_rich, &shared_rich);
    assert_eq!(plan_metrics.total_assertions, suite.len());
}

#[test]
fn b91_analysis_questions_overlays_filters_and_prefix_tracer() {
    use hier_config_ir::{
        LdpConfig, MplsConfig, SecurityZone, Srv6Config, Srv6Locator, Srv6SidFormat, TunnelConfig,
        TunnelMode, VxlanVniConfig,
    };
    use hier_config_questions::LoopbackMultipathConsistencyQuestion;
    use std::collections::BTreeSet;
    use std::net::Ipv6Addr;

    // 1. Overlay topology for DetectLoopsQuestion overlay neighbor pruners:
    //    GRE tunnel + HostEndpoint with v4/v6 gateway + MPLS LDP + SRv6 + EVPN VXLAN
    let mut l1 = Layer1Topology::new();
    let mut o1 = NeutralConfig::new().with_hostname("o1");
    o1.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.50.12.1/30".parse().expect("o1 e0"))
            .with_ipv6_address("2001:db8:50::1/64".parse().expect("o1 e0 v6")),
    );
    o1.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.50.0.1/32".parse().expect("o1 lo")),
    );
    let mut o1_t0 =
        NeutralInterface::new("Tunnel0").with_ipv4_address("10.50.99.1/30".parse().expect("t0"));
    o1_t0.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 50, 12, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 50, 12, 2))),
        mode: Some(TunnelMode::GreIp),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    o1.interfaces.insert("Tunnel0".into(), o1_t0);
    o1.overlays_mut().mpls = Some(Box::new(MplsConfig {
        ldp: Some(LdpConfig {
            enabled: true,
            router_id: Some(Ipv4Addr::new(10, 50, 0, 1)),
            interfaces: BTreeSet::from(["Ethernet0".into()]),
            ..LdpConfig::default()
        }),
        ..MplsConfig::default()
    }));
    let mut srv6_1 = Srv6Config {
        enabled: true,
        ..Srv6Config::default()
    };
    srv6_1.locators.insert(
        "MAIN".into(),
        Srv6Locator {
            name: "MAIN".into(),
            prefix: "fc00:0:1::/48".parse().expect("loc1"),
            algorithm: 0,
            format: Srv6SidFormat::default(),
            anycast: false,
            psp_usd: true,
        },
    );
    o1.overlays_mut().srv6 = Some(Box::new(srv6_1));
    let mut vni = VxlanVniConfig::l3(10000, "default");
    vni.vtep_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)));
    o1.overlays_mut().vxlan_vnis.insert(10000, vni);

    let mut o2 = NeutralConfig::new().with_hostname("o2");
    o2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.50.12.2/30".parse().expect("o2 e0"))
            .with_ipv6_address("2001:db8:50::2/64".parse().expect("o2 e0 v6")),
    );
    o2.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.50.0.2/32".parse().expect("o2 lo")),
    );
    let mut o2_t0 =
        NeutralInterface::new("Tunnel0").with_ipv4_address("10.50.99.2/30".parse().expect("t0"));
    o2_t0.tunnel = Some(Box::new(TunnelConfig {
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 50, 12, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 50, 12, 1))),
        mode: Some(TunnelMode::GreIp),
        tunnel_key: None,
        ipsec_profile: None,
        pre_shared_key: None,
    }));
    o2.interfaces.insert("Tunnel0".into(), o2_t0);
    o2.overlays_mut().mpls = Some(Box::new(MplsConfig {
        ldp: Some(LdpConfig {
            enabled: true,
            router_id: Some(Ipv4Addr::new(10, 50, 0, 2)),
            interfaces: BTreeSet::from(["Ethernet0".into()]),
            ..LdpConfig::default()
        }),
        ..MplsConfig::default()
    }));
    let mut srv6_2 = Srv6Config {
        enabled: true,
        ..Srv6Config::default()
    };
    srv6_2.locators.insert(
        "MAIN".into(),
        Srv6Locator {
            name: "MAIN".into(),
            prefix: "fc00:0:2::/48".parse().expect("loc2"),
            algorithm: 0,
            format: Srv6SidFormat::default(),
            anycast: false,
            psp_usd: true,
        },
    );
    o2.overlays_mut().srv6 = Some(Box::new(srv6_2));

    // Add IPv6 ACLs & zone policies for CompareFiltersQuestion::execute_same_snapshot & execute_differential
    let mut v6_a = AclEntry::new(AclAction::Permit);
    v6_a.protocol = IpProtocol::Tcp;
    v6_a.dst_prefix = Some("2001:db8:50::/64".parse().expect("v6a"));
    let mut v6_b = AclEntry::new(AclAction::Permit);
    v6_b.protocol = IpProtocol::Tcp;
    v6_b.dst_prefix = Some("2001:db8:50::/64".parse().expect("v6b"));
    v6_b.dst_ports.push(PortRange::single(443));
    o1.security_mut().ipv6_acls.insert(
        "V6_A",
        Ipv6AccessList {
            name: "V6_A".into(),
            lines: vec![v6_a],
        },
    );
    o1.security_mut().ipv6_acls.insert(
        "V6_B",
        Ipv6AccessList {
            name: "V6_B".into(),
            lines: vec![v6_b],
        },
    );
    o1.security_mut().security_zones.insert(
        "TRUST".into(),
        SecurityZone {
            name: "TRUST".into(),
            interfaces: BTreeSet::from(["Ethernet0".into()]),
            intra_zone_action: AclAction::Permit,
        },
    );
    o1.security_mut().security_zones.insert(
        "UNTRUST".into(),
        SecurityZone {
            name: "UNTRUST".into(),
            interfaces: BTreeSet::from(["Tunnel0".into()]),
            intra_zone_action: AclAction::Deny,
        },
    );
    let mut zp1 = ZonePolicyRule::new("Z1", AclAction::Permit);
    zp1.src_zones.insert("TRUST");
    zp1.dst_zones.insert("UNTRUST");
    zp1.extras_mut().ip_protocols.push(IpProtocol::Tcp);
    zp1.extras_mut().dst_ports.push(PortRange::single(443));
    o1.security_mut().zone_policies.push(zp1.into());

    add_l1_bidirectional(&mut l1, "o1", "Ethernet0", "o2", "Ethernet0");
    let mut ho = HostEndpoint::new("ho1", "eth0");
    ho.ipv4_addresses
        .push("10.50.12.10/24".parse().expect("ho4"));
    ho.ipv6_addresses
        .push("2001:db8:50::10/64".parse().expect("ho6"));
    ho.gateway_ipv4 = Some(Ipv4Addr::new(10, 50, 12, 1));
    ho.gateway_ipv6 = Some("2001:db8:50::1".parse::<Ipv6Addr>().expect("hogw6"));
    add_l1_bidirectional(&mut l1, "ho1", "eth0", "o1", "Ethernet0");

    let snap_ov = NetworkSnapshot::new()
        .with_device("o1", make_dev(o1))
        .with_device("o2", make_dev(o2))
        .with_host(ho)
        .with_layer1(l1);
    let dp_ov = Dataplane::from_snapshot(&snap_ov);

    let _loops = DetectLoopsQuestion::new()
        .execute(&dp_ov)
        .expect("overlay loops");
    let _lo_mp = LoopbackMultipathConsistencyQuestion::new()
        .execute(&dp_ov)
        .expect("loopback mp");
    let _pt = PrefixTracerQuestion::new(IpPrefix::V4("10.50.12.0/30".parse().expect("pt")))
        .with_nodes(vec!["o1".into()])
        .with_vrfs(vec!["default".into()])
        .execute(&dp_ov);

    // CompareFiltersQuestion: execute_same_snapshot (IPv6 ACLs + zone policies) & execute_differential
    let cmp_v6 = CompareFiltersQuestion::pair("V6_A", "V6_B")
        .with_nodes(vec!["o1".into()])
        .execute_same_snapshot(&snap_ov)
        .expect("cmp v6 same");
    assert!(!cmp_v6.is_empty());
    let _cmp_zp = CompareFiltersQuestion::pair("TRUST->UNTRUST", "TRUST->UNTRUST")
        .with_nodes(vec!["o1".into()])
        .execute_same_snapshot(&snap_ov)
        .expect("cmp zp same");
    let _cmp_diff = CompareFiltersQuestion::new()
        .with_nodes(vec!["o1".into()])
        .execute_differential(&snap_ov, &snap_ov)
        .expect("cmp diff");

    // FilterTableQuestion on a ColumnarTable (>256 rows -> exercises ColumnarTable::filter_by_mask!)
    let mut r_col = NeutralConfig::new().with_hostname("r_col");
    r_col.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.60.0.1/30".parse().expect("e0")),
    );
    for i in 0..300_u32 {
        let pfx: Ipv4Prefix = format!("172.{}.{}.0/24", 16 + (i / 256), i % 256)
            .parse()
            .expect("pfx");
        r_col.routing_mut().static_routes.push(make_static(
            IpPrefix::V4(pfx),
            StaticRouteNextHop::InterfaceAndIp {
                interface: "Ethernet0".into(),
                address: IpAddr::V4(Ipv4Addr::new(10, 60, 0, 2)),
            },
            1,
            Some(i % 4),
            "default",
            None,
        ));
    }
    let snap_col = NetworkSnapshot::new().with_device("r_col", make_dev(r_col));
    let dp_col = Dataplane::from_snapshot(&snap_col);
    let routes_tbl = RoutesQuestion::new().execute(&dp_col);
    assert!(routes_tbl.len() >= 300);
    let filtered = FilterTableQuestion::new()
        .with_filter("protocol == static")
        .execute(&routes_tbl)
        .expect("filter columnar");
    assert_eq!(filtered.len(), 300);
}

#[test]
fn b91_questions_answer_and_citations_coverage() {
    use hier_config_control_plane::BgpRoute;
    use hier_config_ir::BgpOrigin;
    use hier_config_questions_core::{
        answer::AnswerValue, answer::RowSchema, answer::StaticRowPlan,
    };
    use hier_config_questions_core::{assertions::Assertion, assertions::MAX_FAILING_ROWS};
    use hier_config_questions_core::{
        citations::CitationCache, citations::CitationIndex, citations::CitationKind,
        citations::bgp_pair_tie_break_reason_with_context,
    };
    use hier_config_route_arena::RouteProtocol;
    use hier_config_symbolic::{BddArena, FddArena};

    // 1. HeaderConstraint FDD & BDD encoding with dscps, ttl_range, tracked, icmp_types/codes, tcp_flags
    let mut hc = HeaderConstraint::any()
        .with_ip_protocol(6)
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("p4"))
        .with_tcp_flags(HsTcpFlagsMatch::new(TcpFlags::SYN, TcpFlags::SYN));
    hc.dscps = vec![46, 64]; // valid 46 + out-of-range 64
    hc.ttl_range = Some((1, 64));
    hc.tracked = Some(true);
    let mut bdd_arena = BddArena::new();
    let _bdd = hc.encode(&mut bdd_arena).expect("hc bdd");
    let mut fdd_arena = FddArena::new();
    let _fdd = hc.encode_ipv4_fdd(&mut fdd_arena);
    let mut hc_inv = HeaderConstraint::any().with_ip_protocol(1);
    hc_inv.icmp_types = vec![8];
    hc_inv.icmp_codes = vec![0];
    hc_inv.ttl_range = Some((64, 1)); // inverted range -> FddId::FALSE
    hc_inv.tracked = Some(false);
    let _fdd_inv = hc_inv.encode_ipv4_fdd(&mut fdd_arena);

    // 2. DifferentialReachabilityQuestion on factored-eligible dual-stack dataplanes
    //    (IPv4-only, IPv6-only, and unconstrained dual-stack with both increased & decreased flows)
    let mut d1_ref = NeutralConfig::new().with_hostname("d1");
    d1_ref.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.70.12.1/30".parse().expect("d1 e0"))
            .with_ipv6_address("2001:db8:70::1/64".parse().expect("d1 e0 v6")),
    );
    d1_ref.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.70.100.0/24".parse().expect("p100")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 12, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    d1_ref.routing_mut().static_routes.push(make_static(
        IpPrefix::V6("2001:db8:100::/64".parse().expect("p100v6")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:70::2".parse().expect("nh6")),
        },
        1,
        None,
        "default",
        None,
    ));
    let mut d1_cand = d1_ref.clone();
    d1_cand.routing_mut().static_routes.clear();
    d1_cand.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.70.200.0/24".parse().expect("p200")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 12, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    d1_cand.routing_mut().static_routes.push(make_static(
        IpPrefix::V6("2001:db8:200::/64".parse().expect("p200v6")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:70::2".parse().expect("nh6")),
        },
        1,
        None,
        "default",
        None,
    ));

    let mut d2 = NeutralConfig::new().with_hostname("d2");
    d2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.70.12.2/30".parse().expect("d2 e0"))
            .with_ipv6_address("2001:db8:70::2/64".parse().expect("d2 e0 v6")),
    );
    d2.interfaces.insert(
        "Loopback1".into(),
        NeutralInterface::new("Loopback1")
            .with_ipv4_address("10.70.100.1/24".parse().expect("lo1"))
            .with_ipv6_address("2001:db8:100::1/64".parse().expect("lo1v6")),
    );
    d2.interfaces.insert(
        "Loopback2".into(),
        NeutralInterface::new("Loopback2")
            .with_ipv4_address("10.70.200.1/24".parse().expect("lo2"))
            .with_ipv6_address("2001:db8:200::1/64".parse().expect("lo2v6")),
    );
    // Add all StaticRouteNextHop variants on d2 for RoutesQuestion::execute_with_citations
    d2.interfaces.insert(
        "Loopback9".into(),
        NeutralInterface::new("Loopback9")
            .with_vrf("VRF_X")
            .with_ipv4_address("10.70.9.1/32".parse().expect("lo9")),
    );
    d2.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.71.1.0/24".parse().expect("s1")),
        StaticRouteNextHop::Interface {
            interface: "Ethernet0".into(),
        },
        1,
        None,
        "default",
        None,
    ));
    d2.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.71.2.0/24".parse().expect("s2")),
        StaticRouteNextHop::InterfaceAndIp {
            interface: "Ethernet0".into(),
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 12, 1)),
        },
        1,
        Some(42),
        "default",
        None,
    ));
    d2.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.71.3.0/24".parse().expect("s3")),
        StaticRouteNextHop::Discard,
        1,
        None,
        "default",
        None,
    ));
    d2.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.71.4.0/24".parse().expect("s4")),
        StaticRouteNextHop::NextVrf {
            vrf: "VRF_X".into(),
        },
        1,
        None,
        "default",
        None,
    ));
    let snap_ref = NetworkSnapshot::new()
        .with_device("d1", make_dev(d1_ref))
        .with_device("d2", make_dev(d2.clone()));
    let snap_cand = NetworkSnapshot::new()
        .with_device("d1", make_dev(d1_cand))
        .with_device("d2", make_dev(d2));
    let dp_ref = Dataplane::from_snapshot(&snap_ref);
    let dp_cand = Dataplane::from_snapshot(&snap_cand);

    let diff_dual = DifferentialReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("d1", "default"))
        .execute(&dp_ref, &dp_cand)
        .expect("diff dual");
    assert!(!diff_dual.is_empty());
    let _diff_v4 = DifferentialReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("d1", "default"))
        .with_headers(
            HeaderConstraint::any()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 70, 0, 0), 16).expect("v4")),
        )
        .execute(&dp_ref, &dp_cand)
        .expect("diff v4");
    let _diff_v6 =
        DifferentialReachabilityQuestion::new()
            .with_start_location(StartLocation::node_vrf("d1", "default"))
            .with_headers(HeaderConstraint::any().with_dst_ipv6(
                HsIpv6Prefix::new("2001:db8::".parse().expect("v6"), 32).expect("hs6"),
            ))
            .execute(&dp_ref, &dp_cand)
            .expect("diff v6");

    // 3. RoutesQuestion::execute_with_citations (limit=0, full, filtered, limit=2)
    assert!(
        RoutesQuestion::new()
            .with_limit(0)
            .execute_with_citations(&dp_ref)
            .is_empty()
    );
    let cited_all = RoutesQuestion::new().execute_with_citations(&dp_ref);
    assert!(cited_all.len() >= 6);
    let cited_lim = RoutesQuestion::new()
        .with_nodes(vec!["d2".into()])
        .with_vrfs(vec!["default".into()])
        .with_protocols(vec![RouteProtocol::Static])
        .with_limit(2)
        .execute_with_citations(&dp_ref);
    assert_eq!(cited_lim.len(), 2);

    // 4. AnswerRow::from_schema_values / from_static_pairs / StaticRowPlan / slice_iter / Assertion MAX_FAILING_ROWS
    let schema = RowSchema::from_sorted_static(&["a", "b"]);
    let srow = AnswerRow::from_schema_values(
        schema,
        vec![AnswerValue::String("x".into()), AnswerValue::Int(1)].into_boxed_slice(),
    );
    assert!(srow.is_schema_backed());
    let plan = StaticRowPlan::from_static_keys(&["z", "a"]);
    let prow = plan.build_row([AnswerValue::Int(9), AnswerValue::String("hi".into())]);
    assert_eq!(prow.get("a"), Some(&AnswerValue::String("hi".into())));
    let dup_row = AnswerRow::from_static_pairs([
        ("b", AnswerValue::Int(1)),
        ("a", AnswerValue::Int(2)),
        ("b", AnswerValue::Int(3)),
    ]);
    assert_eq!(dup_row.get("b"), Some(&AnswerValue::Int(3)));

    let many_rows: Vec<AnswerRow> = (0..300_i64)
        .map(|i| {
            AnswerRow::from_static_pairs([
                ("disposition", AnswerValue::String("denied_in".into())),
                ("id", AnswerValue::Int(i)),
            ])
        })
        .collect();
    let big_tbl = AnswerTable::new(
        "big",
        vec![
            AnswerColumn::new("id", AnswerColumnType::Integer),
            AnswerColumn::new("disposition", AnswerColumnType::String),
        ],
    )
    .with_rows(many_rows);
    assert_eq!(big_tbl.slice_iter(10, 25).count(), 25);
    let assertion_res = Assertion::DispositionEquals {
        expected: FlowDisposition::Accepted,
    }
    .evaluate(&big_tbl);
    assert!(!assertion_res.passed);
    assert_eq!(assertion_res.failing_rows.len(), MAX_FAILING_ROWS);
    assert_eq!(assertion_res.total_failing_rows, 300);
    assert!(assertion_res.failing_rows_truncated);

    // 5. CitationIndex caching + find_lineage_line + CitationCache + bgp_pair_tie_break_reason_with_context
    let raw_cfg = "\
hostname r1
router bgp 65001
  neighbor 10.0.0.2 remote-as 65002
!
set protocols bgp group EXT neighbor 10.0.0.3 peer-as 65003
";
    let idx = CitationIndex::from_text("r1", Some("r1.cfg".into()), raw_cfg);
    assert_eq!(idx.device(), "r1");
    assert_eq!(idx.source_file(), Some("r1.cfg"));
    assert_eq!(idx.raw_text(), raw_cfg);
    assert!(idx.line_count() >= 5);
    assert!(idx.line(0).is_some());
    // Cache miss + cache hit (both with & without detail)
    let _c1 = idx.resolve(CitationKind::BgpNeighbor, "10.0.0.2", None);
    let _c2 = idx.resolve(CitationKind::BgpNeighbor, "10.0.0.2", None);
    let _c3 = idx.resolve(CitationKind::BgpNeighbor, "10.0.0.2", Some("remote-as"));
    let _c4 = idx.resolve(CitationKind::BgpNeighbor, "10.0.0.2", Some("remote-as"));
    assert!(idx.memo_len() >= 2);
    // find_lineage_line: hierarchical match, flat `set` fallback, empty
    assert_eq!(
        idx.find_lineage_line(&["router bgp 65001", "neighbor 10.0.0.2 remote-as 65002"]),
        Some(3)
    );
    assert_eq!(
        idx.find_lineage_line(&["protocols bgp", "10.0.0.3 peer-as 65003"]),
        Some(5)
    );
    assert_eq!(idx.find_lineage_line(&[]), None);

    let cache = CitationCache::with_allowed_root("/tmp");
    assert_eq!(cache.allowed_root(), Some(std::path::Path::new("/tmp")));
    let _ = cache.index_for(&snap_ref, "d1");
    assert_eq!(cache.device_count(), 1);

    let base_bgp = BgpRoute {
        prefix: IpPrefix::V4("10.0.0.0/24".parse().expect("p")),
        next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        origin_router_id: Ipv4Addr::new(1, 1, 1, 1),
        weight: 0,
        local_preference: 100,
        as_path: vec![65002],
        confed_as_path: Vec::new(),
        origin: BgpOrigin::Igp,
        med: 0,
        communities: std::collections::BTreeSet::new(),
        is_ebgp: true,
        locally_originated: false,
        tag: None,
        aggregator: None,
        color: None,
        color2: None,
    };
    assert_eq!(
        bgp_pair_tie_break_reason_with_context(&base_bgp, &base_bgp, Some(10), Some(20), 0, 0),
        (8, "igp_metric")
    );
    assert_eq!(
        bgp_pair_tie_break_reason_with_context(&base_bgp, &base_bgp, Some(10), None, 0, 0),
        (8, "igp_metric")
    );
    assert_eq!(
        bgp_pair_tie_break_reason_with_context(&base_bgp, &base_bgp, Some(10), Some(10), 1, 2),
        (10, "cluster_list_len")
    );
    let mut diff_peer = base_bgp.clone();
    diff_peer.peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    assert_eq!(
        bgp_pair_tie_break_reason_with_context(&base_bgp, &diff_peer, Some(10), Some(10), 0, 0),
        (11, "peer_address")
    );
    assert_eq!(
        bgp_pair_tie_break_reason_with_context(&base_bgp, &base_bgp, Some(10), Some(10), 0, 0),
        (8, "igp_metric")
    );
}

#[test]
fn b91_network_facade_and_staged_cow() {
    use hier_config_core::Platform;
    use hier_config_ir::LoweringMode;
    use hier_config_questions::audit::{EndpointSelector, NetworkAssertion, NetworkAuditSuite};
    use hier_config_questions::network::{Network, NodeSelector, NodeTarget, Packet, Traffic};
    use hier_config_topology::OperationalFactBundle;
    use std::net::Ipv6Addr;

    // 1. Packet & Traffic & NodeSelector & NodeTarget builders
    let s_ip = String::from("10.80.1.1");
    let pkt_tcp = Packet::tcp(&s_ip, Ipv4Addr::new(10, 80, 2, 1), 443)
        .expect("tcp")
        .with_src_port(12345)
        .with_tcp_flags(TcpFlags::from_bits(TcpFlags::SYN));
    let _f: Flow = pkt_tcp.into_flow();
    let _pkt_udp =
        Packet::udp(IpAddr::V4(Ipv4Addr::new(10, 80, 1, 1)), "10.80.2.1", 53).expect("udp");
    let _pkt_icmp = Packet::icmp(Ipv6Addr::LOCALHOST, "::1").expect("icmp");
    assert!(Packet::tcp("not-an-ip", "10.0.0.1", 80).is_err());

    let _t_any = Traffic::any().into_header_constraint();
    let _t_tcp = Traffic::tcp()
        .src("10.80.1.0/24")
        .expect("s4")
        .dst("10.80.2.1")
        .expect("d4")
        .sport(1024)
        .dport(443)
        .dport_range(8000, 8080)
        .expect("range")
        .into_header_constraint();
    let _t_v6 = Traffic::udp()
        .src("2001:db8:1::/64")
        .expect("s6")
        .dst("2001:db8:2::1")
        .expect("d6")
        .into_header_constraint();
    let _t_icmp: HeaderConstraint = Traffic::icmp().into();
    assert!(Traffic::tcp().dport_range(9000, 8000).is_err());
    assert!(Traffic::tcp().src("bad-cidr").is_err());

    let _ns_all = NodeSelector::all();
    let _ns_range: NodeSelector = (..).into();
    let _ns_str: NodeSelector = "r*".into();
    let _ns_string: NodeSelector = String::from("r?").into();
    let _ns_empty: NodeSelector = Vec::<String>::new().into();
    let _ns_arr: NodeSelector = ["r1", "r2"].into();
    let vec_s = vec![String::from("r1")];
    let _ns_slice: NodeSelector = vec_s.as_slice().into();

    let _nt1: StartLocation = NodeTarget::from("r1").into();
    let _nt2: StartLocation = NodeTarget::from(("r1", "default")).into();
    let _nt3: StartLocation = NodeTarget::interface("r1", "Ethernet0").into();

    // 2. Network::from_configs & from_typed_configs + domain APIs + DeviceHandle + CoW Staging
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.80.12.1 255.255.255.252
 no shutdown
!
interface Loopback0
 ip address 10.80.1.1 255.255.255.255
!
ip route 10.80.2.0 255.255.255.0 10.80.12.2
";
    let r2_cfg = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.80.12.2 255.255.255.252
 no shutdown
!
interface Loopback0
 ip address 10.80.2.1 255.255.255.255
!
ip route 10.80.1.0 255.255.255.0 10.80.12.1
";
    let mut l1 = Layer1Topology::new();
    add_l1_bidirectional(
        &mut l1,
        "r1",
        "GigabitEthernet0/0",
        "r2",
        "GigabitEthernet0/0",
    );

    let net = Network::from_typed_configs([
        ("r1", (Platform::CiscoIos, r1_cfg)),
        ("r2", (Platform::CiscoIos, r2_cfg)),
    ])
    .with_cache_budget_bytes(64 * 1024 * 1024)
    .with_layer1(l1.clone())
    .with_facts(OperationalFactBundle::default())
    .with_lowering_mode(LoweringMode::Full);

    assert_eq!(net.device_names(), vec!["r1", "r2"]);
    assert!(!net.is_hydrated("r1"));
    let _skel = net.skeleton().expect("skeleton");
    let _dev_arc = net.hydrate_single_device("r1").expect("hydrate r1");
    assert!(net.is_hydrated("r1"));
    let _stats = net.stats();
    let _reload = net.reload().expect("reload");

    // DeviceHandle methods
    let h = net.device("r1");
    assert_eq!(h.name(), "r1");
    assert!(h.is_hydrated());
    let _tree = h.hconfig().expect("hconfig");
    let _nc = h.neutral_config().expect("neutral_config");
    let _lpm = h
        .lpm(IpAddr::V4(Ipv4Addr::new(10, 80, 2, 1)), None)
        .expect("lpm");
    let _tr = h
        .trace(Packet::tcp("10.80.1.1", "10.80.2.1", 443).expect("p"))
        .expect("trace");
    let _unk = h.unknowns().expect("unknowns");
    let _ver = h.unknowns_verdict().expect("verdict");
    let _rts = h.routes().expect("routes");
    let _bgp = h.bgp_sessions().expect("bgp");
    let _shd = h.shadowed_rules().expect("shadowed");
    let _ifs = h.interfaces().expect("interfaces");

    // Top-level Network methods + domain namespaces
    let _pp = net
        .policy_path("r1", Packet::tcp("10.80.1.1", "10.80.2.1", 443).expect("p"))
        .expect("policy_path");
    let _rch = net
        .reachability_from("r1", Traffic::tcp().dst("10.80.2.1").expect("d").dport(443))
        .expect("reachability_from");
    let _l3 = net.topology().layer3_links("r*").expect("l3 links");
    let _mp = net.hygiene().management_posture("r1", false).expect("mgmt");
    let _tf = net
        .security()
        .test_filter(
            "r1",
            None,
            Packet::tcp("10.80.1.1", "10.80.2.1", 443).expect("p"),
        )
        .expect("tf");
    let _sf = net
        .security()
        .search_filters("r1", None, AclAction::Permit, Traffic::tcp())
        .expect("sf");
    let _snap = net.preload().expect("preload");

    // StagedNetwork via stage(), stage_cli(), stage_neutral()
    let r1_broken = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.80.12.1 255.255.255.252
 no shutdown
!
interface Loopback0
 ip address 10.80.1.1 255.255.255.255
!
";
    let staged = net.stage([("r1", r1_broken)]).expect("stage");
    assert_eq!(staged.baseline().device_names().len(), 2);
    assert_eq!(staged.candidate().device_names().len(), 2);
    assert_eq!(staged.device_names().len(), 2); // Deref
    let diff = staged
        .diff_reachability(Traffic::tcp().dst("10.80.2.1").expect("d").dport(443))
        .expect("diff_reachability");
    assert!(diff.has_regressions());
    assert!(diff.ensure_no_regressions().is_err());
    assert!(diff.ensure_no_new_exposures().is_ok());
    let _tbl = diff.table();
    let rems = staged.remediations().expect("remediations");
    assert!(rems.contains_key("r1"));
    let audit_suite = NetworkAuditSuite::new().with_assertion(
        "no_reg",
        NetworkAssertion::NoConnectivityRegression {
            protected_flows: vec![(
                EndpointSelector::device_vrf("r1", "default"),
                EndpointSelector::parse_network("10.80.2.1/32").expect("d"),
                None,
            )],
        },
    );
    let _staged_audit = staged.audit(&audit_suite).expect("staged audit");

    let staged_cli = net
        .stage_cli([("r1", "no ip route 10.80.2.0 255.255.255.0 10.80.12.2")])
        .expect("stage_cli");
    let _cli_rems = staged_cli.remediations().expect("cli rems");

    let mut r1_neut = NeutralConfig::new().with_hostname("r1");
    r1_neut.interfaces.insert(
        "GigabitEthernet0/0".into(),
        NeutralInterface::new("GigabitEthernet0/0")
            .with_ipv4_address("10.80.12.1/30".parse().expect("n")),
    );
    let staged_neut = net
        .stage_neutral([("r1", make_dev(r1_neut))])
        .expect("stage_neutral");
    let _neut_diff = staged_neut
        .diff_reachability(Traffic::any())
        .expect("neut diff");

    // Also test Network::from_configs + Network::open + Network::from_files via temp dir
    let _net_auto = Network::from_configs([("r1", r1_cfg)]);
    let tmp_dir = std::env::temp_dir().join("hier_config_b91_net_test");
    let _ = std::fs::create_dir_all(&tmp_dir);
    let cfg_path = tmp_dir.join("r1.cfg");
    std::fs::write(&cfg_path, r1_cfg).expect("write tmp cfg");
    let net_dir = Network::open(&tmp_dir).expect("open dir");
    assert_eq!(net_dir.device_names(), vec!["r1"]);
    let net_files = Network::from_files(std::slice::from_ref(&cfg_path)).expect("from_files");
    assert_eq!(net_files.device_names(), vec!["r1"]);
    let _ = std::fs::remove_file(&cfg_path);
    let _ = std::fs::remove_dir(&tmp_dir);
}

#[test]
fn b92_wave2_deep_coverage() {
    use hier_config_core::Platform;
    use hier_config_ir::{
        IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisProcess, LdpConfig, MplsConfig,
        SecurityZone, Srv6Config, Srv6Locator, Srv6SidFormat, TunnelConfig, TunnelMode,
        VxlanVniConfig,
    };
    use hier_config_questions::audit::{EndpointSelector, NetworkAssertion, NetworkAuditSuite};
    use hier_config_questions::network::{Network, Traffic};
    use hier_config_questions_core::answer::AnswerValue;
    use hier_config_questions_core::{citations::CitationIndex, citations::CitationKind};
    use std::collections::{BTreeMap, BTreeSet};

    // 1. ReachabilityQuestion factored fast path (IPv4, IPv6, unconstrained dual-stack)
    //    No explicit Layer1Topology so FactoredReachabilityEngine::is_eligible == true!
    let mut f1 = NeutralConfig::new().with_hostname("f1");
    f1.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.91.12.1/30".parse().expect("f1 e0"))
            .with_ipv6_address("2001:db8:91::1/64".parse().expect("f1 e0 v6")),
    );
    f1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.91.2.0/24".parse().expect("f1 r4")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 91, 12, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    f1.routing_mut().static_routes.push(make_static(
        IpPrefix::V6("2001:db8:92::/64".parse().expect("f1 r6")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:91::2".parse().expect("f1 nh6")),
        },
        1,
        None,
        "default",
        None,
    ));
    let mut f2 = NeutralConfig::new().with_hostname("f2");
    f2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.91.12.2/30".parse().expect("f2 e0"))
            .with_ipv6_address("2001:db8:91::2/64".parse().expect("f2 e0 v6")),
    );
    f2.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.91.2.1/24".parse().expect("f2 lo4"))
            .with_ipv6_address("2001:db8:92::1/64".parse().expect("f2 lo6")),
    );
    let snap_f = NetworkSnapshot::new()
        .with_device("f1", make_dev(f1))
        .with_device("f2", make_dev(f2));
    let dp_f = Dataplane::from_snapshot(&snap_f);

    let r_v4 = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("f1", "default"))
        .with_headers(
            HeaderConstraint::any()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 91, 2, 0), 24).expect("p4")),
        )
        .execute(&dp_f)
        .expect("factored reach v4");
    assert!(!r_v4.is_empty());
    let r_v6 = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("f1", "default"))
        .with_headers(HeaderConstraint::any().with_dst_ipv6(
            HsIpv6Prefix::new("2001:db8:92::".parse().expect("v6"), 64).expect("p6"),
        ))
        .execute(&dp_f)
        .expect("factored reach v6");
    assert!(!r_v6.is_empty());
    let r_dual = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("f1", "default"))
        .execute(&dp_f)
        .expect("factored reach dual");
    assert!(!r_dual.is_empty());

    // 2. Audit edge cases via evaluate() AND evaluate_sequential_reference():
    //    - NetworkCanReach (require_all_headers=false) FAIL
    //    - Unsatisfiable headers (src_ip 10.0.0.0/24 + dst_ip 10.91.2.1/32 with contradicting ip_protocol)
    //    - 0 start locations / 0 dst prefixes
    //    - ZeroControlPlaneSecurityIssues PASS (clean device with no routing protocols)
    //    - BidirectionalReachability return-drop FAIL (f1 -> f2 succeeds, f2 has NO route back to f1!)
    let mut unsat_hdr = HeaderConstraint::any()
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 91, 2, 1), 32).expect("u1"));
    unsat_hdr.dscps = vec![64]; // invalid DSCP (>63) -> unsatisfiable BDD!
    let edge_suite = NetworkAuditSuite::new()
        .with_assertion(
            "can_reach_any_fail",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device_vrf("f1", "default"),
                dst: EndpointSelector::parse_network("198.51.100.0/24").expect("unreach"),
                headers: None,
                require_all_headers: false,
            },
        )
        .with_assertion(
            "can_reach_unsat",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device_vrf("f1", "default"),
                dst: EndpointSelector::parse_network("10.91.2.1/32").expect("d"),
                headers: Some(unsat_hdr.clone()),
                require_all_headers: false,
            },
        )
        .with_assertion(
            "cannot_reach_unsat",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::device_vrf("f1", "default"),
                dst: EndpointSelector::parse_network("10.91.2.1/32").expect("d"),
                headers: Some(unsat_hdr),
            },
        )
        .with_assertion(
            "zero_starts",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device("no_such_node"),
                dst: EndpointSelector::parse_network("10.91.2.1/32").expect("d"),
                headers: None,
                require_all_headers: false,
            },
        )
        .with_assertion(
            "zero_dsts",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device_vrf("f1", "default"),
                dst: EndpointSelector::device("no_such_node"),
                headers: None,
                require_all_headers: false,
            },
        )
        .with_assertion(
            "cp_sec_pass",
            NetworkAssertion::ZeroControlPlaneSecurityIssues {
                nodes: vec!["f1".into()],
            },
        )
        .with_assertion(
            "bidir_return_fail",
            NetworkAssertion::BidirectionalReachability {
                src: EndpointSelector::device_vrf("f1", "default"),
                dst: EndpointSelector::parse_network("10.91.2.1/32").expect("d"),
                headers: None,
            },
        );
    let rep_edge_dag = edge_suite.evaluate(&snap_f, &dp_f);
    let rep_edge_seq = edge_suite.evaluate_sequential_reference(&snap_f, &dp_f);
    assert_eq!(rep_edge_dag.findings.len(), rep_edge_seq.findings.len());

    // 3. CompareFiltersQuestion: two distinct zone pairs with newly_permitted & newly_denied
    let mut zdev = NeutralConfig::new().with_hostname("zdev");
    zdev.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.92.1.1/24".parse().expect("e0")),
    );
    zdev.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.92.2.1/24".parse().expect("e1")),
    );
    zdev.interfaces.insert(
        "Ethernet2".into(),
        NeutralInterface::new("Ethernet2").with_ipv4_address("10.92.3.1/24".parse().expect("e2")),
    );
    for (zname, ifn) in [
        ("TRUST", "Ethernet0"),
        ("DMZ", "Ethernet1"),
        ("UNTRUST", "Ethernet2"),
    ] {
        zdev.security_mut().security_zones.insert(
            zname.into(),
            SecurityZone {
                name: zname.into(),
                interfaces: BTreeSet::from([ifn.into()]),
                intra_zone_action: AclAction::Deny,
            },
        );
    }
    let mut zp_a = ZonePolicyRule::new("ALLOW_443", AclAction::Permit);
    zp_a.src_zones.insert("TRUST");
    zp_a.dst_zones.insert("UNTRUST");
    zp_a.extras_mut().ip_protocols.push(IpProtocol::Tcp);
    zp_a.extras_mut().dst_ports.push(PortRange::single(443));
    zdev.security_mut().zone_policies.push(zp_a.into());

    let mut zp_b = ZonePolicyRule::new("ALLOW_80", AclAction::Permit);
    zp_b.src_zones.insert("DMZ");
    zp_b.dst_zones.insert("UNTRUST");
    zp_b.extras_mut().ip_protocols.push(IpProtocol::Tcp);
    zp_b.extras_mut().dst_ports.push(PortRange::single(80));
    zdev.security_mut().zone_policies.push(zp_b.into());

    let snap_z = NetworkSnapshot::new().with_device("zdev", make_dev(zdev));
    let cmp_zp_diff = CompareFiltersQuestion::pair("TRUST->UNTRUST", "DMZ->UNTRUST")
        .with_nodes(vec!["zdev".into()])
        .execute_same_snapshot(&snap_z)
        .expect("cmp zp diff");
    assert_eq!(cmp_zp_diff.len(), 2);

    // 4. Overlay topology with active OSPF + IS-IS + LDP + SRv6 + GRE + EVPN for DetectLoopsQuestion
    let mut l1_ov = Layer1Topology::new();
    let make_ov = |name: &str, id: u8, peer_id: u8| {
        let mut c = NeutralConfig::new().with_hostname(name);
        let mut e0 = NeutralInterface::new("Ethernet0")
            .with_ipv4_address(format!("10.93.12.{id}/30").parse().expect("e0"))
            .with_ipv6_address(format!("2001:db8:93::{id}/64").parse().expect("e0v6"));
        e0.protocols_mut().isis = Some(IsisInterfaceConfig {
            process_tag: Some("CORE".into()),
            ..IsisInterfaceConfig::default()
        });
        c.interfaces.insert("Ethernet0".into(), e0);
        c.interfaces.insert(
            "Loopback0".into(),
            NeutralInterface::new("Loopback0")
                .with_ipv4_address(format!("10.93.0.{id}/32").parse().expect("lo"))
                .with_ipv6_address(format!("2001:db8:93:f::{id}/128").parse().expect("lo6")),
        );
        let mut t0 = NeutralInterface::new("Tunnel0")
            .with_ipv4_address(format!("10.93.99.{id}/30").parse().expect("t0"));
        t0.tunnel = Some(Box::new(TunnelConfig {
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 93, 12, id))),
            destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 93, 12, peer_id))),
            mode: Some(TunnelMode::GreIp),
            tunnel_key: None,
            ipsec_profile: None,
            pre_shared_key: None,
        }));
        c.interfaces.insert("Tunnel0".into(), t0);

        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(Ipv4Addr::new(10, 93, 0, id));
        ospf.networks.push(OspfNetwork {
            prefix: "10.93.0.0/16".parse().expect("on"),
            area: 0,
        });
        c.routing_mut().ospf_processes.push(ospf);

        let mut isis = IsisProcess::new("CORE");
        isis.net_address = IsisNetAddress::parse(&format!("49.0001.0100.0000.000{id}.00"));
        isis.level = IsisLevel::Level2;
        c.routing_mut().isis_processes.push(isis);

        c.overlays_mut().mpls = Some(Box::new(MplsConfig {
            ldp: Some(LdpConfig {
                enabled: true,
                router_id: Some(Ipv4Addr::new(10, 93, 0, id)),
                interfaces: BTreeSet::from(["Ethernet0".into()]),
                ..LdpConfig::default()
            }),
            ..MplsConfig::default()
        }));

        let mut srv6 = Srv6Config {
            enabled: true,
            ..Srv6Config::default()
        };
        srv6.locators.insert(
            "LOC".into(),
            Srv6Locator {
                name: "LOC".into(),
                prefix: format!("fc00:0:{id}::/48").parse().expect("loc"),
                algorithm: 0,
                format: Srv6SidFormat::default(),
                anycast: false,
                psp_usd: true,
            },
        );
        c.overlays_mut().srv6 = Some(Box::new(srv6));

        let mut vni = VxlanVniConfig::l3(10000, "default");
        vni.vtep_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 93, 0, id)));
        c.overlays_mut().vxlan_vnis.insert(10000, vni);

        let mut bgp = BgpProcess::new(65093);
        bgp.router_id = Some(Ipv4Addr::new(10, 93, 0, id));
        let mut nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 93, 12, peer_id)));
        nbr.remote_as = Some(65093);
        bgp.neighbors.insert(nbr.peer_ip, nbr);
        c.routing_mut().bgp_processes.push(bgp);
        c
    };
    add_l1_bidirectional(&mut l1_ov, "ov1", "Ethernet0", "ov2", "Ethernet0");
    let snap_ov2 = NetworkSnapshot::new()
        .with_device("ov1", make_dev(make_ov("ov1", 1, 2)))
        .with_device("ov2", make_dev(make_ov("ov2", 2, 1)))
        .with_layer1(l1_ov);
    let dp_ov2 = Dataplane::from_snapshot(&snap_ov2);
    let _ov2_loops = DetectLoopsQuestion::new()
        .execute(&dp_ov2)
        .expect("ov2 loops");

    // 5. FortiOS `config ... end` & `edit ... next` citation block extraction
    let fortios_cfg = "\
config system interface
    edit \"port1\"
        set ip 10.0.0.1 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name \"ALLOW_WEB\"
        set action accept
    next
end
";
    let fidx = CitationIndex::from_text("fgt1", Some("fgt1.conf".into()), fortios_cfg);
    let _fc1 = fidx.resolve(CitationKind::Interface, "port1", None);
    let _fc2 = fidx.resolve(CitationKind::ZonePolicy, "ALLOW_WEB", None);
    assert_eq!(
        fidx.find_lineage_line(&["config system interface", "edit \"port1\""]),
        Some(2)
    );

    // 6. Network::stage introducing a NEW exposure (ensure_no_new_exposures().is_err())
    //    + stage_cli error on unknown device
    let r1_base = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.94.12.1 255.255.255.252
 no shutdown
!
";
    let r1_exposed = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.94.12.1 255.255.255.252
 no shutdown
!
ip route 10.94.2.0 255.255.255.0 10.94.12.2
";
    let r2_base = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.94.12.2 255.255.255.252
 no shutdown
!
interface Loopback0
 ip address 10.94.2.1 255.255.255.255
!
";
    let mut l1_exp = Layer1Topology::new();
    add_l1_bidirectional(
        &mut l1_exp,
        "r1",
        "GigabitEthernet0/0",
        "r2",
        "GigabitEthernet0/0",
    );
    let net_exp = Network::from_typed_configs([
        ("r1", (Platform::CiscoIos, r1_base)),
        ("r2", (Platform::CiscoIos, r2_base)),
    ])
    .with_layer1(l1_exp);
    let staged_exp = net_exp.stage([("r1", r1_exposed)]).expect("stage exp");
    let diff_exp = staged_exp
        .diff_reachability(Traffic::tcp().dst("10.94.2.1").expect("d").dport(443))
        .expect("diff exp");
    assert!(diff_exp.has_new_exposures());
    assert!(diff_exp.ensure_no_new_exposures().is_err());
    assert!(diff_exp.ensure_no_regressions().is_ok());
    assert!(net_exp.stage_cli([("no_such_dev", "hostname x")]).is_err());

    // 7. AnswerValue Display & accessors + Option conversions
    let v_null: AnswerValue = Option::<String>::None.into();
    assert!(v_null.is_null());
    assert_eq!(v_null.to_string(), "null");
    let v_bool: AnswerValue = true.into();
    assert_eq!(v_bool.as_bool(), Some(true));
    assert_eq!(v_bool.to_string(), "true");
    let v_u64: AnswerValue = 42_u64.into();
    assert_eq!(v_u64.as_u64(), Some(42));
    assert_eq!(v_u64.as_i64(), Some(42));
    let v_i64: AnswerValue = (-7_i64).into();
    assert_eq!(v_i64.as_u64(), None);
    assert_eq!(v_i64.as_i64(), Some(-7));
    let v_list = AnswerValue::List(vec![v_bool, v_u64]);
    assert_eq!(v_list.as_list().map(<[AnswerValue]>::len), Some(2));
    assert_eq!(v_list.to_string(), "[true, 42]");
    let mut m = BTreeMap::new();
    m.insert("k1".into(), AnswerValue::String("v1".into()));
    m.insert("k2".into(), v_i64);
    let v_map = AnswerValue::Map(m);
    assert_eq!(v_map.as_map().map(BTreeMap::len), Some(2));
    assert_eq!(v_map.to_string(), "{k1: v1, k2: -7}");
}
