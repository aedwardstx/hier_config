use super::*;

#[test]
fn b90_finish_routing_sessions_specifiers_audit() {
    use hier_config_ir::{DeviceRole, InterfaceBfdConfig, OspfAdvancedConfig, OspfNetworkType};
    use hier_config_questions::{
        BgpSessionCompatibilityQuestion, EndpointSelector, NetworkAssertion, NetworkAuditSuite,
        OspfSessionCompatibilityQuestion,
    };
    use hier_config_questions_core::{
        ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion,
        ResolveIpSpecifierQuestion, ResolveIpsOfLocationSpecifierQuestion,
        ResolveNodeSpecifierQuestion, parse_specifier,
    };

    // 1. BGP & OSPF Session Compatibility incompatibilities
    let mut l1 = Layer1Topology::new();
    let mut a = NeutralConfig::new().with_hostname("a");
    let mut b = NeutralConfig::new().with_hostname("b");
    a.system.device_role = Some(DeviceRole::Router);
    b.system.device_role = Some(DeviceRole::Firewall);

    // Link 0: OSPF BFD one-sided mismatch
    let mut a_e0 =
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.90.0.1/30".parse().expect("a e0"));
    a_e0.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        profile: None,
        timers: None,
    });
    let b_e0 =
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.90.0.2/30".parse().expect("b e0"));
    a.interfaces.insert("Ethernet0".into(), a_e0);
    b.interfaces.insert("Ethernet0".into(), b_e0);
    add_l1_bidirectional(&mut l1, "a", "Ethernet0", "b", "Ethernet0");

    // Link 1: OSPF network type mismatch (P2P vs Broadcast)
    a.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.90.1.1/30".parse().expect("a e1")),
    );
    b.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.90.1.2/30".parse().expect("b e1")),
    );
    add_l1_bidirectional(&mut l1, "a", "Ethernet1", "b", "Ethernet1");

    // Link 2: OSPF subnet mask mismatch (/30 vs /29)
    a.interfaces.insert(
        "Ethernet2".into(),
        NeutralInterface::new("Ethernet2").with_ipv4_address("10.90.2.1/30".parse().expect("a e2")),
    );
    b.interfaces.insert(
        "Ethernet2".into(),
        NeutralInterface::new("Ethernet2").with_ipv4_address("10.90.2.2/29".parse().expect("b e2")),
    );
    add_l1_bidirectional(&mut l1, "a", "Ethernet2", "b", "Ethernet2");

    // Link 3: OSPF hello interval mismatch + both priority 0
    a.interfaces.insert(
        "Ethernet3".into(),
        NeutralInterface::new("Ethernet3").with_ipv4_address("10.90.3.1/30".parse().expect("a e3")),
    );
    b.interfaces.insert(
        "Ethernet3".into(),
        NeutralInterface::new("Ethernet3").with_ipv4_address("10.90.3.2/30".parse().expect("b e3")),
    );
    add_l1_bidirectional(&mut l1, "a", "Ethernet3", "b", "Ethernet3");

    // Loopback + IPv6 ACL for specifiers
    let mut a_lo = NeutralInterface::new("Loopback0")
        .with_ipv4_address("10.90.255.1/32".parse().expect("a lo"))
        .with_ipv6_address("2001:db8:90::1/128".parse().expect("a lo v6"));
    a_lo.security_mut().ingress_ipv6_acl = Some("A_V6_ACL".into());
    a.interfaces.insert("Loopback0".into(), a_lo);
    a.security_mut().ipv6_acls.insert(
        "A_V6_ACL",
        Ipv6AccessList {
            name: "A_V6_ACL".into(),
            lines: vec![AclEntry::new(AclAction::Permit)],
        },
    );

    let mut ospf_a = OspfProcess::new("1");
    ospf_a.router_id = Some(Ipv4Addr::new(10, 90, 255, 1));
    ospf_a.networks.push(OspfNetwork {
        prefix: "10.90.0.0/16".parse().expect("oa"),
        area: 0,
    });
    let mut adv_a = OspfAdvancedConfig::default();
    adv_a
        .ospf_network_type
        .insert("Ethernet1".into(), OspfNetworkType::PointToPoint);
    adv_a.ospf_hello_interval.insert("Ethernet3".into(), 5);
    adv_a.ospf_priority.insert("Ethernet3".into(), 0);
    adv_a
        .ospf_non_broadcast_interfaces
        .insert("Loopback0".into());
    ospf_a.advanced = Some(Box::new(adv_a));
    a.routing_mut().ospf_processes.push(ospf_a);

    let mut ospf_b = OspfProcess::new("1");
    ospf_b.router_id = Some(Ipv4Addr::new(10, 90, 255, 2));
    ospf_b.networks.push(OspfNetwork {
        prefix: "10.90.0.0/16".parse().expect("ob"),
        area: 0,
    });
    let mut adv_b = OspfAdvancedConfig::default();
    adv_b.ospf_priority.insert("Ethernet3".into(), 0);
    ospf_b.advanced = Some(Box::new(adv_b));
    b.routing_mut().ospf_processes.push(ospf_b);

    // BGP sessions covering: local shutdown, remote shutdown, missing remote_as,
    // missing reciprocal neighbor, password presence mismatch, password value mismatch,
    // peer IP unreachable, local_address set
    let mut bgp_a = BgpProcess::new(65301);
    bgp_a.router_id = Some(Ipv4Addr::new(10, 90, 255, 1));
    // Local shutdown
    let mut na_shut = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 90, 0, 2)));
    na_shut.remote_as = Some(65302);
    na_shut.enabled = Some(false);
    bgp_a.neighbors.insert(na_shut.peer_ip, na_shut);
    // Password value mismatch
    let mut na_pw = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 90, 1, 2)));
    na_pw.remote_as = Some(65302);
    na_pw.password = Some("pw1".into());
    na_pw.local_address = Some(IpAddr::V4(Ipv4Addr::new(10, 90, 1, 1)));
    bgp_a.neighbors.insert(na_pw.peer_ip, na_pw);
    // Password presence mismatch
    let mut na_pw_pres = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 90, 2, 2)));
    na_pw_pres.remote_as = Some(65302);
    na_pw_pres.password = Some("only_a".into());
    bgp_a.neighbors.insert(na_pw_pres.peer_ip, na_pw_pres);
    // Remote shutdown + missing reciprocal
    let mut na_rem_shut = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 90, 3, 2)));
    na_rem_shut.remote_as = Some(65302);
    bgp_a.neighbors.insert(na_rem_shut.peer_ip, na_rem_shut);
    // Unreachable peer
    let mut na_unreach = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)));
    na_unreach.remote_as = Some(65399);
    bgp_a.neighbors.insert(na_unreach.peer_ip, na_unreach);
    a.routing_mut().bgp_processes.push(bgp_a);

    let mut bgp_b = BgpProcess::new(65302);
    bgp_b.router_id = Some(Ipv4Addr::new(10, 90, 255, 2));
    let mut nb_pw = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 90, 1, 1)));
    nb_pw.remote_as = Some(65301);
    nb_pw.password = Some("pw2".into());
    bgp_b.neighbors.insert(nb_pw.peer_ip, nb_pw);
    let mut nb_pw_pres = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 90, 2, 1)));
    nb_pw_pres.remote_as = Some(65301);
    bgp_b.neighbors.insert(nb_pw_pres.peer_ip, nb_pw_pres);
    let mut nb_shut = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 90, 3, 1)));
    nb_shut.remote_as = Some(65301);
    nb_shut.enabled = Some(false);
    bgp_b.neighbors.insert(nb_shut.peer_ip, nb_shut);
    b.routing_mut().bgp_processes.push(bgp_b);

    let mut h_spec = HostEndpoint::new("h_spec", "eth0");
    h_spec
        .ipv4_addresses
        .push("10.90.50.10/24".parse().expect("hs v4"));
    h_spec
        .ipv6_addresses
        .push("2001:db8:50::10/64".parse().expect("hs v6"));
    let mut h_dis = HostEndpoint::new("h_dis", "eth0");
    h_dis.enabled = false;

    let snap = NetworkSnapshot::new()
        .with_device("a", make_dev(a))
        .with_device("b", make_dev(b))
        .with_host(h_spec)
        .with_host(h_dis)
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    let bgp_compat = BgpSessionCompatibilityQuestion::new().execute(&dp);
    assert!(bgp_compat.len() >= 4);
    let ospf_compat = OspfSessionCompatibilityQuestion::new().execute(&dp);
    assert!(ospf_compat.len() >= 4);

    // 2. Specifiers: parser errors, regex errors, (?i), Intersection & Difference, *, @role, HostEndpoint, ::/0, IPv6 ACL
    for bad_spec in [
        "",
        "a b",
        "a[Ethernet0",
        r"/abc\",
        "@role",
        "@role(edge",
        "/(?i)a{5,2}/",
        "/a{2/",
        "/a{}/",
        "/a{99999999999999999999999999999}/",
        "/(abc/",
        "/*/",
        r"/[a-z\",
        "/[a-/",
        "/[abc/",
    ] {
        let _ = parse_specifier(bad_spec);
    }
    let _escaped_slash = parse_specifier(r"/a\/b/").expect("escaped slash");
    let _ci_nodes = ResolveNodeSpecifierQuestion::new("/(?i)[A-B]/")
        .execute(&snap)
        .expect("ci nodes");
    let _star_nodes = ResolveNodeSpecifierQuestion::new("*")
        .execute(&snap)
        .expect("star nodes");
    let _diff_nodes = ResolveNodeSpecifierQuestion::new("* \\ b")
        .execute(&snap)
        .expect("diff nodes");
    let _inter_nodes = ResolveNodeSpecifierQuestion::new("* & a")
        .execute(&snap)
        .expect("inter nodes");
    let _role_ifaces = ResolveInterfaceSpecifierQuestion::new("@role(router)")
        .execute(&snap)
        .expect("role ifaces");
    let _star_ifaces = ResolveInterfaceSpecifierQuestion::new("*")
        .execute(&snap)
        .expect("star ifaces");
    let _v6_zero = ResolveIpSpecifierQuestion::new("::/0")
        .execute(&snap)
        .expect("v6 ::/0");
    let _host_ips = ResolveIpsOfLocationSpecifierQuestion::new("h_spec[eth0]")
        .execute(&snap)
        .expect("host ips");
    let _star_filters = ResolveFilterSpecifierQuestion::new("*")
        .execute(&snap)
        .expect("star filters");

    // 3. NetworkAuditSuite: from_json/to_json/len/is_empty/Display + error findings + HostEndpoint + incompatible adjacencies
    let suite = NetworkAuditSuite::new()
        .assert_network_can_reach(
            "missing_src",
            EndpointSelector::device("no_such_device"),
            EndpointSelector::device("b"),
            None,
            false,
        )
        .assert_network_can_reach(
            "missing_dst",
            EndpointSelector::device("a"),
            EndpointSelector::device("no_such_dst"),
            None,
            false,
        )
        .assert_network_can_reach(
            "host_reach",
            EndpointSelector::interface("h_spec", "eth0"),
            EndpointSelector::interface("h_spec", "eth0"),
            None,
            false,
        )
        .assert_network_can_reach(
            "unreachable_dst",
            EndpointSelector::device("a"),
            EndpointSelector::parse_network("198.51.100.0/24").expect("unreach"),
            None,
            false,
        )
        .with_assertion(
            "bgp_adj",
            NetworkAssertion::BgpAdjacency {
                device_a: "a".into(),
                device_b: "b".into(),
                expected_as_pair: Some((65301, 65302)),
            },
        )
        .with_assertion(
            "ospf_adj",
            NetworkAssertion::OspfAdjacency {
                device_a: "a".into(),
                device_b: "b".into(),
                expected_area: Some(0),
            },
        )
        .assert_no_connectivity_regression("single_reg", vec![]);
    assert!(!suite.is_empty());
    assert_eq!(suite.len(), 7);
    let suite_json = suite.to_json().expect("suite to_json");
    let suite_rt = NetworkAuditSuite::from_json(&suite_json).expect("suite from_json");
    assert_eq!(suite_rt.len(), suite.len());

    let report = suite.evaluate(&snap, &dp);
    let report_str = report.to_string();
    assert!(!report_str.is_empty());
    for f in &report.findings {
        let _ = f.to_string();
    }
}

#[test]
fn b90_finish_35_device_shared_ecmp_and_lazy_routes() {
    // 2 spines (sp1, sp2) + 33 dual-homed leaves (l01..l33) running OSPF area 0,
    // WITHOUT explicit Layer1Topology so `is_policy_free_transit_hop` returns true!
    // Triggers:
    //  - shared_remote RIB + relative_fib() across the 33 dual-homed leaves
    //  - MultipathConsistencyQuestion shared_v4_cache + ecmp_reconvergence_node +
    //    resolve_single_policy_free_hop + is_symmetric_ecmp_entry (~115 lines in analysis_questions.rs)
    //  - RoutesQuestion LazySegmented (>2,048 rows) with 1-VRF chunks + PackedRoutesSegmentProvider::row_at
    //    on shared_remote + shadowed count + cmp_tie (~90 lines in questions.rs)
    //  - DetectLoopsQuestion parallel sweep buckets (~15 lines in analysis_questions.rs)
    let mut snap = NetworkSnapshot::new();

    let mut sp1 = NeutralConfig::new().with_hostname("sp1");
    let mut sp2 = NeutralConfig::new().with_hostname("sp2");
    let mut sp1_ospf = OspfProcess::new("1");
    sp1_ospf.router_id = Some(Ipv4Addr::new(10, 250, 0, 1));
    sp1_ospf.redistribute_static = true;
    sp1_ospf.networks.push(OspfNetwork {
        prefix: "10.0.0.0/8".parse().expect("sp1 net"),
        area: 0,
    });
    let mut sp2_ospf = OspfProcess::new("1");
    sp2_ospf.router_id = Some(Ipv4Addr::new(10, 250, 0, 2));
    sp2_ospf.redistribute_static = true;
    sp2_ospf.networks.push(OspfNetwork {
        prefix: "10.0.0.0/8".parse().expect("sp2 net"),
        area: 0,
    });

    // External dst router connected to both sp1 and sp2 so ECMP reconverges at `ext1`!
    let mut ext1 = NeutralConfig::new().with_hostname("ext1");
    ext1.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.200.1.2/30".parse().expect("ext e0")),
    );
    ext1.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1")
            .with_ipv4_address("10.200.2.2/30".parse().expect("ext e1")),
    );
    let mut ext_ospf = OspfProcess::new("1");
    ext_ospf.router_id = Some(Ipv4Addr::new(10, 250, 0, 99));
    ext_ospf.redistribute_static = true;
    ext_ospf.networks.push(OspfNetwork {
        prefix: "10.0.0.0/8".parse().expect("ext net"),
        area: 0,
    });
    // Lexicographically smallest prefix `1.0.0.0/24` with 2 ECMP next-hops on leaves -> triggers cmp_tie at local_idx == 0!
    ext1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("1.0.0.0/24".parse().expect("first pfx")),
        StaticRouteNextHop::Discard,
        1,
        Some(1),
        "default",
        None,
    ));
    // 400 static prefixes -> on each dual-homed leaf, 400 * 2 ECMP next-hops = 800+ rows!
    // Querying 3 leaves (l01, l02, l03) gives >2,400 rows with 1-VRF chunks!
    for i in 0..400_u32 {
        let b2 = (i / 256) as u8;
        let b3 = (i % 256) as u8;
        ext1.routing_mut().static_routes.push(make_static(
            IpPrefix::V4(
                format!("172.{}.{}.0/24", 30 + b2, b3)
                    .parse()
                    .expect("ext pfx"),
            ),
            StaticRouteNextHop::Discard,
            1,
            Some(i % 5),
            "default",
            None,
        ));
    }
    ext1.routing_mut().ospf_processes.push(ext_ospf);

    sp1.interfaces.insert(
        "Ethernet99".into(),
        NeutralInterface::new("Ethernet99")
            .with_ipv4_address("10.200.1.1/30".parse().expect("sp1 ext")),
    );
    sp2.interfaces.insert(
        "Ethernet99".into(),
        NeutralInterface::new("Ethernet99")
            .with_ipv4_address("10.200.2.1/30".parse().expect("sp2 ext")),
    );

    // Asymmetric prefix: sp1 and sp2 both advertise 198.51.100.0/24 to leaves,
    // but sp1 forwards to ext1 while sp2 discards -> asymmetric ECMP!
    sp1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("198.51.100.0/24".parse().expect("asym")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 200, 1, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    sp2.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("198.51.100.0/24".parse().expect("asym2")),
        StaticRouteNextHop::Discard,
        1,
        None,
        "default",
        None,
    ));

    for idx in 1..=33_u8 {
        let leaf_name = format!("l{idx:02}");
        let sp_if = format!("Ethernet{idx}");
        sp1.interfaces.insert(
            sp_if.clone(),
            NeutralInterface::new(&sp_if)
                .with_ipv4_address(format!("10.1.{idx}.1/30").parse().expect("sp1 leaf")),
        );
        sp2.interfaces.insert(
            sp_if.clone(),
            NeutralInterface::new(&sp_if)
                .with_ipv4_address(format!("10.2.{idx}.1/30").parse().expect("sp2 leaf")),
        );

        let mut leaf = NeutralConfig::new().with_hostname(&leaf_name);
        leaf.interfaces.insert(
            "Ethernet0".into(),
            NeutralInterface::new("Ethernet0")
                .with_ipv4_address(format!("10.1.{idx}.2/30").parse().expect("l e0")),
        );
        leaf.interfaces.insert(
            "Ethernet1".into(),
            NeutralInterface::new("Ethernet1")
                .with_ipv4_address(format!("10.2.{idx}.2/30").parse().expect("l e1")),
        );
        leaf.interfaces.insert(
            "Loopback0".into(),
            NeutralInterface::new("Loopback0")
                .with_ipv4_address(format!("10.100.0.{idx}/32").parse().expect("l lo")),
        );
        let mut l_ospf = OspfProcess::new("1");
        l_ospf.router_id = Some(Ipv4Addr::new(10, 100, 0, idx));
        l_ospf.networks.push(OspfNetwork {
            prefix: "10.0.0.0/8".parse().expect("l net"),
            area: 0,
        });
        leaf.routing_mut().ospf_processes.push(l_ospf);

        // Give l01 3 local shadowed overrides on the shared OSPF prefixes
        if idx == 1 {
            for j in 0..3_u8 {
                leaf.routing_mut().static_routes.push(make_static(
                    IpPrefix::V4(format!("172.30.{j}.0/24").parse().expect("sh")),
                    StaticRouteNextHop::Discard,
                    1,
                    Some(u32::from(j)),
                    "default",
                    None,
                ));
            }
        }
        snap = snap.with_device(leaf_name, make_dev(leaf));
    }

    sp1.routing_mut().ospf_processes.push(sp1_ospf);
    sp2.routing_mut().ospf_processes.push(sp2_ospf);
    snap = snap
        .with_device("sp1", make_dev(sp1))
        .with_device("sp2", make_dev(sp2))
        .with_device("ext1", make_dev(ext1));

    let dp = Dataplane::from_snapshot(&snap);

    // 1. MultipathConsistencyQuestion hits shared_v4_cache + ecmp_reconvergence_node!
    let _mp = MultipathConsistencyQuestion::new()
        .execute(&dp)
        .expect("35-dev multipath consistency");

    // 2. RoutesQuestion on 3 leaves (l01, l02, l03) -> >2,048 rows AND 1-VRF chunks!
    //    Hits PackedRoutesSegmentProvider::row_at on shared_remote + shadowed + cmp_tie!
    let leaf_routes = RoutesQuestion::new()
        .with_nodes(vec!["l01".into(), "l02".into(), "l03".into()])
        .execute(&dp);
    assert!(
        leaf_routes.len() > 2_048,
        "expected >2048 routes on 3 leaves, got {}",
        leaf_routes.len()
    );
    // row_at(0) hits chunk 0 (l01 with shadowed routes) at local_idx == 0!
    let _r0 = leaf_routes.row_at(0).expect("l01 row 0");
    // Find exact start of l02 chunk (local_idx == 0) via single-leaf count!
    let l01_cnt = RoutesQuestion::new()
        .with_nodes(vec!["l01".into()])
        .execute(&dp)
        .len();
    let _r_l02 = leaf_routes.row_at(l01_cnt).expect("l02 row 0");
    // Protocol-filtered LazySegmented query (>2,048 rows) bypasses shared_remote fast-path ->
    // hits non-shared select_nth_unstable_by (L2946-L2980) AND cmp_tie (L2775-L2798)!
    let proto_routes = RoutesQuestion::new()
        .with_nodes(vec!["l01".into(), "l02".into(), "l03".into()])
        .with_protocols(vec![hier_config_route_arena::RouteProtocol::OspfE2])
        .execute(&dp);
    assert!(proto_routes.len() > 2_048);
    let _r_proto0 = proto_routes.row_at(0).expect("proto row 0");

    // 3. DetectLoopsQuestion hits parallel sweep buckets
    let _loops = DetectLoopsQuestion::new()
        .execute(&dp)
        .expect("35-dev loops");
}

#[test]
fn b90_finish_factored_v6_bidir_carve_greedy_hitting_and_minesweeper() {
    use hier_config_ir::PbrNextHop;
    use hier_config_minesweeper::BgpRouteConstraints;
    use hier_config_minesweeper::{PolicyEvalOptions, PolicyVendorSemantics};
    use hier_config_questions::{
        BgpSessionCompatibilityQuestion, CompareRoutePoliciesQuestion, PolicyPathQuestion,
        SearchRoutePoliciesQuestion,
    };

    // 1. Clean policy-free 2-node dual-stack topology -> factored reachability v6 & dual-stack!
    let mut l1_clean = Layer1Topology::new();
    let mut ca = NeutralConfig::new().with_hostname("ca");
    ca.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.210.0.1/30".parse().expect("ca v4"))
            .with_ipv6_address("2001:db8:210::1/64".parse().expect("ca v6")),
    );
    ca.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.210.99.0/24".parse().expect("ca sr4")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 210, 0, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    ca.routing_mut().static_routes.push(make_static(
        IpPrefix::V6("2001:db8:2199::/64".parse().expect("ca sr6")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:210::2".parse().expect("nh6")),
        },
        1,
        None,
        "default",
        None,
    ));
    let mut cb = NeutralConfig::new().with_hostname("cb");
    cb.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.210.0.2/30".parse().expect("cb v4"))
            .with_ipv6_address("2001:db8:210::2/64".parse().expect("cb v6")),
    );
    cb.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.210.99.1/32".parse().expect("cb lo4"))
            .with_ipv6_address("2001:db8:2199::1/128".parse().expect("cb lo6")),
    );
    add_l1_bidirectional(&mut l1_clean, "ca", "Ethernet0", "cb", "Ethernet0");
    let snap_clean = NetworkSnapshot::new()
        .with_device("ca", make_dev(ca))
        .with_device("cb", make_dev(cb))
        .with_layer1(l1_clean);
    let dp_clean = Dataplane::from_snapshot(&snap_clean);

    // Explicit IPv6 factored reachability + unconstrained dual-stack factored reachability
    let _v6_factored = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("ca", "default"))
        .with_headers(HeaderConstraint::ipv6())
        .execute(&dp_clean)
        .expect("v6 factored");
    let _dual_factored = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("ca", "default"))
        .with_headers(HeaderConstraint::any())
        .execute(&dp_clean)
        .expect("dual factored");

    // BidirectionalReachabilityQuestion with require_return_success(false) -> hits carve_witness_class!
    // (cb has no route back to ca's src IP when ca originates from 10.210.0.1? Wait: cb has connected
    //  10.210.0.0/30, so let's add a Loopback on ca not routed on cb so return fails!)
    let mut ca2 = snap_clean.device("ca").expect("ca").neutral.clone();
    ca2.interfaces.insert(
        "Loopback1".into(),
        NeutralInterface::new("Loopback1")
            .with_ipv4_address("10.211.1.1/32".parse().expect("ca2 lo1")),
    );
    let snap_asym = NetworkSnapshot::new()
        .with_device("ca", make_dev(ca2))
        .with_device("cb", snap_clean.device("cb").expect("cb").clone())
        .with_layer1(snap_clean.raw_layer1().expect("l1").clone());
    let dp_asym = Dataplane::from_snapshot(&snap_asym);
    let _bidir_carve = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("ca", "default"))
        .with_headers(
            HeaderConstraint::any()
                .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 211, 1, 1), 32).expect("s"))
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 210, 99, 1), 32).expect("d")),
        )
        .with_require_return_success(false)
        .execute(&dp_asym)
        .expect("bidir carve");

    // 2. 27-device wide ECMP fan-out (src -> t00..t24 with ingress ACL -> dst) -> greedy_hitting_set!
    let mut l1_wide = Layer1Topology::new();
    let mut snap_wide = NetworkSnapshot::new();
    let mut w_src = NeutralConfig::new().with_hostname("w_src");
    let mut w_dst = NeutralConfig::new().with_hostname("w_dst");
    w_dst.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.220.99.1/32".parse().expect("wdst lo")),
    );
    for i in 0..25_u8 {
        let tname = format!("t{i:02}");
        let src_if = format!("Ethernet{i}");
        let dst_if = format!("Ethernet{i}");
        w_src.interfaces.insert(
            src_if.clone(),
            NeutralInterface::new(&src_if)
                .with_ipv4_address(format!("10.221.{i}.1/30").parse().expect("ws if")),
        );
        w_src.routing_mut().static_routes.push(make_static(
            IpPrefix::V4("10.220.99.0/24".parse().expect("w pfx")),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 221, i, 2)),
            },
            1,
            None,
            "default",
            None,
        ));
        w_dst.interfaces.insert(
            dst_if.clone(),
            NeutralInterface::new(&dst_if)
                .with_ipv4_address(format!("10.222.{i}.2/30").parse().expect("wd if")),
        );
        let mut t = NeutralConfig::new().with_hostname(&tname);
        let mut t_e0 = NeutralInterface::new("Ethernet0")
            .with_ipv4_address(format!("10.221.{i}.2/30").parse().expect("t e0"));
        t_e0.security_mut().ingress_ipv4_acl = Some("PERMIT_ALL".into());
        t.interfaces.insert("Ethernet0".into(), t_e0);
        t.interfaces.insert(
            "Ethernet1".into(),
            NeutralInterface::new("Ethernet1")
                .with_ipv4_address(format!("10.222.{i}.1/30").parse().expect("t e1")),
        );
        t.security_mut().ipv4_acls.insert(
            "PERMIT_ALL",
            IpAccessList {
                name: "PERMIT_ALL".into(),
                lines: vec![AclEntry::new(AclAction::Permit)],
            },
        );
        t.routing_mut().static_routes.push(make_static(
            IpPrefix::V4("10.220.99.0/24".parse().expect("t pfx")),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 222, i, 2)),
            },
            1,
            None,
            "default",
            None,
        ));
        add_l1_bidirectional(&mut l1_wide, "w_src", &src_if, &tname, "Ethernet0");
        add_l1_bidirectional(&mut l1_wide, &tname, "Ethernet1", "w_dst", &dst_if);
        snap_wide = snap_wide.with_device(tname, make_dev(t));
    }
    snap_wide = snap_wide
        .with_device("w_src", make_dev(w_src))
        .with_device("w_dst", make_dev(w_dst))
        .with_layer1(l1_wide);
    let dp_wide = Dataplane::from_snapshot(&snap_wide);
    let wide_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 221, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 220, 99, 1)),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let wide_pp = PolicyPathQuestion::new(StartLocation::node_vrf("w_src", "default"), wide_flow)
        .execute(&dp_wide);
    assert!(wide_pp.minimal_enforcement_cut_set.len() >= 25);

    // 3. Minesweeper CompareRoutePoliciesQuestion & SearchRoutePoliciesQuestion with eval_options/vendor_semantics
    let mut ms_dev = NeutralConfig::new().with_hostname("ms1");
    let mut stmt_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt_a.set_local_preference = Some(200);
    ms_dev.policy_mut().route_policies.insert(
        "POL_A",
        RoutePolicy {
            name: "POL_A".into(),
            statements: vec![stmt_a],
        },
    );
    let mut stmt_b = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt_b.set_local_preference = Some(300);
    ms_dev.policy_mut().route_policies.insert(
        "POL_B",
        RoutePolicy {
            name: "POL_B".into(),
            statements: vec![stmt_b],
        },
    );
    // Also add unattached dual-stack PBR policy for pbr.rs::infer_entry_afs
    let pbr_dual = PbrEntry {
        sequence: Some(10),
        src_prefixes: vec![
            IpPrefix::V4("10.0.0.0/8".parse().expect("v4")),
            IpPrefix::V6("2001:db8::/32".parse().expect("v6")),
        ],
        next_hops: vec![
            PbrNextHop {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                vrf: None,
                track_id: None,
            },
            PbrNextHop {
                address: IpAddr::V6("2001:db8::1".parse().expect("nh6")),
                vrf: None,
                track_id: None,
            },
        ],
        ..PbrEntry::default()
    };
    ms_dev.overlays_mut().pbr_policies.insert(
        "UNATTACHED_PBR".into(),
        PbrPolicy {
            name: "UNATTACHED_PBR".into(),
            entries: vec![pbr_dual],
        },
    );
    let snap_ms = NetworkSnapshot::new().with_device("ms1", make_dev(ms_dev));
    let _cmp_opts = CompareRoutePoliciesQuestion::new("POL_A", "POL_B")
        .with_eval_options(PolicyEvalOptions::new(), PolicyEvalOptions::new())
        .execute(&snap_ms);
    let _cmp_sem = CompareRoutePoliciesQuestion::new("POL_A", "POL_B")
        .with_vendor_semantics(PolicyVendorSemantics::junos())
        .execute(&snap_ms);
    let _srch_opts =
        SearchRoutePoliciesQuestion::new(BgpRouteConstraints::default(), RoutePolicyAction::Permit)
            .with_eval_options(PolicyEvalOptions::new())
            .execute(&snap_ms);
    let _srch_sem =
        SearchRoutePoliciesQuestion::new(BgpRouteConstraints::default(), RoutePolicyAction::Permit)
            .with_vendor_semantics(PolicyVendorSemantics::junos())
            .execute(&snap_ms);
    let dp_ms = Dataplane::from_snapshot(&snap_ms);
    let _pbr_q = hier_config_questions::PbrPoliciesQuestion::new().execute(&dp_ms);

    // 4. Recursive BGP next-hop without local_address/update_source -> resolve_egress_iface_packed!
    let mut rec_a = NeutralConfig::new().with_hostname("rec_a");
    rec_a.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.230.0.1/30".parse().expect("rec e0")),
    );
    rec_a.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.230.50.0/24".parse().expect("hop1")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 230, 0, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    rec_a.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.230.99.1/32".parse().expect("hop2")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 230, 50, 1)),
        },
        1,
        None,
        "default",
        None,
    ));
    let mut rec_bgp = BgpProcess::new(65401);
    let mut rec_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 230, 99, 1)));
    rec_nbr.remote_as = Some(65402);
    rec_bgp.neighbors.insert(rec_nbr.peer_ip, rec_nbr);
    rec_a.routing_mut().bgp_processes.push(rec_bgp);

    let mut rec_b = NeutralConfig::new().with_hostname("rec_b");
    rec_b.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.230.0.2/30".parse().expect("recb e0")),
    );
    rec_b.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.230.99.1/32".parse().expect("recb lo")),
    );
    let mut rec_l1 = Layer1Topology::new();
    add_l1_bidirectional(&mut rec_l1, "rec_a", "Ethernet0", "rec_b", "Ethernet0");
    let snap_rec = NetworkSnapshot::new()
        .with_device("rec_a", make_dev(rec_a))
        .with_device("rec_b", make_dev(rec_b))
        .with_layer1(rec_l1);
    let dp_rec = Dataplane::from_snapshot(&snap_rec);
    let _rec_bgp_tbl = BgpSessionCompatibilityQuestion::new().execute(&dp_rec);

    // 5. DifferentialRoutesQuestion with protocol filter + SiteSymmetryQuestion with 2 canonical cohorts + snowflake
    let _diff_routes = hier_config_questions_core::DifferentialRoutesQuestion::new()
        .with_protocols(vec![hier_config_route_arena::RouteProtocol::Static])
        .execute(&dp_clean, &dp_asym);

    let mut snap_sym = NetworkSnapshot::new();
    for (name, has_bgp) in [
        ("site1-r1", false),
        ("site2-r1", false),
        ("site3-r1", true),
        ("site4-r1", true),
    ] {
        let mut c = NeutralConfig::new().with_hostname(name);
        c.interfaces.insert(
            "Loopback0".into(),
            NeutralInterface::new("Loopback0")
                .with_ipv4_address("10.1.1.1/32".parse().expect("lo")),
        );
        if has_bgp {
            c.routing_mut().bgp_processes.push(BgpProcess::new(65500));
        } else {
            c.routing_mut().ospf_processes.push(OspfProcess::new("1"));
        }
        snap_sym = snap_sym.with_device(name, make_dev(c));
    }
    let mut snow = NeutralConfig::new().with_hostname("site5-r1");
    snow.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0").with_ipv4_address("10.1.1.1/32".parse().expect("lo")),
    );
    snow.routing_mut()
        .bgp_processes
        .push(BgpProcess::new(65500));
    snow.routing_mut()
        .ospf_processes
        .push(OspfProcess::new("1"));
    snap_sym = snap_sym.with_device("site5-r1", make_dev(snow));
    let _sym = hier_config_auditors::SiteSymmetryQuestion::new().execute(&snap_sym);
}

#[test]
fn b90_finish_wave5_isis_mgmt_fw_qos_policy_path() {
    use hier_config_ir::{
        InterfaceBfdConfig, IsisInterfaceConfig, IsisLevel, IsisNetAddress, IsisNetworkType,
        IsisProcess, SecurityZone, SnmpConfig, SnmpV3Group, SnmpV3SecurityLevel,
    };
    use hier_config_questions::{
        IsisSessionCompatibilityQuestion, ManagementPostureQuestion, NetworkAssertion,
        NetworkAuditSuite, PolicyPathQuestion, assert_qos_class,
        assert_stateful_bidirectional_reachability,
    };
    use std::collections::BTreeSet;

    // 1. IS-IS session compatibility incompatibilities (all branches of isis.rs L189-L256 + audit.rs L1635)
    let mut l1 = Layer1Topology::new();
    let mut ia = NeutralConfig::new().with_hostname("ia");
    let mut ib = NeutralConfig::new().with_hostname("ib");

    let mut isis_a = IsisProcess::new("CORE");
    isis_a.net_address = IsisNetAddress::parse("49.0001.0100.0000.0001.00");
    isis_a.level = IsisLevel::Level1_2;
    ia.routing_mut().isis_processes.push(isis_a);

    let mut isis_b = IsisProcess::new("CORE");
    isis_b.net_address = IsisNetAddress::parse("49.0001.0100.0000.0002.00");
    isis_b.level = IsisLevel::Level1_2;
    ib.routing_mut().isis_processes.push(isis_b);

    // Link 0: local passive, remote no IS-IS -> Passive
    let mut ia0 =
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.240.0.1/30".parse().expect("ia0"));
    ia0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        passive: true,
        ..IsisInterfaceConfig::default()
    });
    ia.interfaces.insert("Ethernet0".into(), ia0);
    ib.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.240.0.2/30".parse().expect("ib0")),
    );
    add_l1_bidirectional(&mut l1, "ia", "Ethernet0", "ib", "Ethernet0");

    // Link 1: local active, remote no IS-IS -> Incompatible
    let mut ia1 =
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.240.1.1/30".parse().expect("ia1"));
    ia1.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        ..IsisInterfaceConfig::default()
    });
    ia.interfaces.insert("Ethernet1".into(), ia1);
    ib.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.240.1.2/30".parse().expect("ib1")),
    );
    add_l1_bidirectional(&mut l1, "ia", "Ethernet1", "ib", "Ethernet1");

    // Link 2: both IS-IS, remote passive -> Passive
    let mut ia2 =
        NeutralInterface::new("Ethernet2").with_ipv4_address("10.240.2.1/30".parse().expect("ia2"));
    ia2.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        ..IsisInterfaceConfig::default()
    });
    let mut ib2 =
        NeutralInterface::new("Ethernet2").with_ipv4_address("10.240.2.2/30".parse().expect("ib2"));
    ib2.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        passive: true,
        ..IsisInterfaceConfig::default()
    });
    ia.interfaces.insert("Ethernet2".into(), ia2);
    ib.interfaces.insert("Ethernet2".into(), ib2);
    add_l1_bidirectional(&mut l1, "ia", "Ethernet2", "ib", "Ethernet2");

    // Link 3: network type mismatch (PointToPoint vs Broadcast)
    let mut ia3 =
        NeutralInterface::new("Ethernet3").with_ipv4_address("10.240.3.1/30".parse().expect("ia3"));
    ia3.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        network_type: Some(IsisNetworkType::PointToPoint),
        ..IsisInterfaceConfig::default()
    });
    let mut ib3 =
        NeutralInterface::new("Ethernet3").with_ipv4_address("10.240.3.2/30".parse().expect("ib3"));
    ib3.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        network_type: Some(IsisNetworkType::Broadcast),
        ..IsisInterfaceConfig::default()
    });
    ia.interfaces.insert("Ethernet3".into(), ia3);
    ib.interfaces.insert("Ethernet3".into(), ib3);
    add_l1_bidirectional(&mut l1, "ia", "Ethernet3", "ib", "Ethernet3");

    // Link 4: authentication mismatch
    let mut ia4 =
        NeutralInterface::new("Ethernet4").with_ipv4_address("10.240.4.1/30".parse().expect("ia4"));
    ia4.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        authentication_key: Some("keyA".into()),
        ..IsisInterfaceConfig::default()
    });
    let mut ib4 =
        NeutralInterface::new("Ethernet4").with_ipv4_address("10.240.4.2/30".parse().expect("ib4"));
    ib4.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        authentication_key: Some("keyB".into()),
        ..IsisInterfaceConfig::default()
    });
    ia.interfaces.insert("Ethernet4".into(), ia4);
    ib.interfaces.insert("Ethernet4".into(), ib4);
    add_l1_bidirectional(&mut l1, "ia", "Ethernet4", "ib", "Ethernet4");

    // Link 5: BFD one-sided mismatch
    let mut ia5 =
        NeutralInterface::new("Ethernet5").with_ipv4_address("10.240.5.1/30".parse().expect("ia5"));
    ia5.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        bfd: Some(InterfaceBfdConfig {
            enabled: true,
            profile: None,
            timers: None,
        }),
        ..IsisInterfaceConfig::default()
    });
    ia5.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        profile: None,
        timers: None,
    });
    let mut ib5 =
        NeutralInterface::new("Ethernet5").with_ipv4_address("10.240.5.2/30".parse().expect("ib5"));
    ib5.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        bfd: None,
        ..IsisInterfaceConfig::default()
    });
    ia.interfaces.insert("Ethernet5".into(), ia5);
    ib.interfaces.insert("Ethernet5".into(), ib5);
    add_l1_bidirectional(&mut l1, "ia", "Ethernet5", "ib", "Ethernet5");

    // Weak SNMPv3 group -> ManagementPostureQuestion (management_questions.rs L156-L167)
    let mut snmp = SnmpConfig::default();
    snmp.v3_groups.push(SnmpV3Group {
        name: "WEAK_GRP".into(),
        security_level: SnmpV3SecurityLevel::NoAuthNoPriv,
        read_view: None,
        write_view: None,
        acl: None,
    });
    ia.management_mut().observability.snmp = snmp;

    // Missing NET address pair (ic <-> id) -> isis.rs L210-L213
    let mut ic = NeutralConfig::new().with_hostname("ic");
    let mut id = NeutralConfig::new().with_hostname("id");
    ic.routing_mut()
        .isis_processes
        .push(IsisProcess::new("NONET"));
    id.routing_mut()
        .isis_processes
        .push(IsisProcess::new("NONET"));
    let mut ic0 =
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.241.0.1/30".parse().expect("ic0"));
    ic0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("NONET".into()),
        ..IsisInterfaceConfig::default()
    });
    let mut id0 =
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.241.0.2/30".parse().expect("id0"));
    id0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("NONET".into()),
        ..IsisInterfaceConfig::default()
    });
    ic.interfaces.insert("Ethernet0".into(), ic0);
    id.interfaces.insert("Ethernet0".into(), id0);
    add_l1_bidirectional(&mut l1, "ic", "Ethernet0", "id", "Ethernet0");

    let snap_isis = NetworkSnapshot::new()
        .with_device("ia", make_dev(ia))
        .with_device("ib", make_dev(ib))
        .with_device("ic", make_dev(ic))
        .with_device("id", make_dev(id))
        .with_layer1(l1);
    let dp_isis = Dataplane::from_snapshot(&snap_isis);

    let isis_tbl = IsisSessionCompatibilityQuestion::new().execute(&dp_isis);
    assert!(isis_tbl.len() >= 6);
    let mgmt_tbl = ManagementPostureQuestion::new().evaluate(&snap_isis);
    assert!(!mgmt_tbl.is_empty());

    // assert_qos_class failing case (linux_tc.rs L154-L163)
    let qos_tbl = AnswerTable::new(
        "qos",
        vec![
            AnswerColumn::new("class_name", AnswerColumnType::String),
            AnswerColumn::new("priority", AnswerColumnType::Integer),
            AnswerColumn::new("rate_bps", AnswerColumnType::Integer),
        ],
    )
    .with_rows(vec![
        AnswerRow::new()
            .with_value("class_name", "BULK")
            .with_value("priority", 5_i64)
            .with_value("rate_bps", 1_000_000_i64),
    ]);
    let qos_res = assert_qos_class(&qos_tbl, Some("VOICE"), Some(1), 10_000_000);
    assert!(!qos_res.passed);

    // NetworkAuditSuite IsisAdjacency on incompatible pair (audit.rs L1635-1639)
    let isis_suite = NetworkAuditSuite::new().with_assertion(
        "isis_adj",
        NetworkAssertion::IsisAdjacency {
            device_a: "ia".into(),
            device_b: "ib".into(),
            expected_level: None,
        },
    );
    let isis_rep = isis_suite.evaluate(&snap_isis, &dp_isis);
    assert!(isis_rep.failed_count > 0);

    // 2. PolicyPathQuestion & assert_stateful_bidirectional_reachability on 3-node stateful firewall
    //    (intrazone permit + interzone deny + stateful session return + failed return)
    let mut l1_z = Layer1Topology::new();
    let mut cli = NeutralConfig::new().with_hostname("cli");
    cli.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.245.1.1/30".parse().expect("cli e0")),
    );
    cli.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.245.0.0/16".parse().expect("cli r")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 245, 1, 2)),
        },
        1,
        None,
        "default",
        None,
    ));

    let mut fw = NeutralConfig::new().with_hostname("fw");
    fw.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.245.1.2/30".parse().expect("fw e0")),
    );
    fw.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1")
            .with_ipv4_address("10.245.2.1/30".parse().expect("fw e1")),
    );
    fw.interfaces.insert(
        "Ethernet2".into(),
        NeutralInterface::new("Ethernet2")
            .with_ipv4_address("10.245.3.1/30".parse().expect("fw e2")),
    );
    fw.security_mut().security_zones.insert(
        "TRUST".into(),
        SecurityZone {
            name: "TRUST".into(),
            interfaces: BTreeSet::from(["Ethernet0".into(), "Ethernet2".into()]),
            intra_zone_action: AclAction::Permit,
        },
    );
    fw.security_mut().security_zones.insert(
        "UNTRUST".into(),
        SecurityZone {
            name: "UNTRUST".into(),
            interfaces: BTreeSet::from(["Ethernet1".into()]),
            intra_zone_action: AclAction::Deny,
        },
    );
    let mut zp_allow = ZonePolicyRule::new("ALLOW_443", AclAction::Permit);
    zp_allow.src_zones.insert("TRUST");
    zp_allow.dst_zones.insert("UNTRUST");
    zp_allow.extras_mut().ip_protocols.push(IpProtocol::Tcp);
    zp_allow.extras_mut().dst_ports.push(PortRange::single(443));
    zp_allow.stateful = true;
    fw.security_mut().zone_policies.push(zp_allow.into());

    let mut srv = NeutralConfig::new().with_hostname("srv");
    srv.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.245.2.2/30".parse().expect("srv e0")),
    );
    srv.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.245.99.1/32".parse().expect("srv lo")),
    );
    // Intentionally NO route back to cli so return fails for firewall.rs L149-L153!
    fw.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.245.99.0/24".parse().expect("fw r")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 245, 2, 2)),
        },
        1,
        None,
        "default",
        None,
    ));

    let mut peer_in = NeutralConfig::new().with_hostname("peer_in");
    peer_in.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.245.3.2/30".parse().expect("pi e0")),
    );

    add_l1_bidirectional(&mut l1_z, "cli", "Ethernet0", "fw", "Ethernet0");
    add_l1_bidirectional(&mut l1_z, "fw", "Ethernet1", "srv", "Ethernet0");
    add_l1_bidirectional(&mut l1_z, "fw", "Ethernet2", "peer_in", "Ethernet0");

    let snap_z = NetworkSnapshot::new()
        .with_device("cli", make_dev(cli))
        .with_device("fw", make_dev(fw))
        .with_device("srv", make_dev(srv))
        .with_device("peer_in", make_dev(peer_in))
        .with_layer1(l1_z);
    let dp_z = Dataplane::from_snapshot(&snap_z);

    // Intrazone permit (TRUST -> TRUST)
    let intra_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 245, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 245, 3, 2)),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 80,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let _pp_intra = PolicyPathQuestion::new(StartLocation::node_vrf("cli", "default"), intra_flow)
        .execute(&dp_z);

    // Interzone implicit deny (TRUST -> UNTRUST port 22)
    let deny_flow = Flow {
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 245, 99, 1)),
        dst_port: 22,
        ..intra_flow
    };
    let _pp_deny = PolicyPathQuestion::new(StartLocation::node_vrf("cli", "default"), deny_flow)
        .execute(&dp_z);

    // Interzone permit forward (port 443), fail return -> hits firewall.rs L149-L153
    let asym_flow = Flow {
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 245, 99, 1)),
        dst_port: 443,
        ..intra_flow
    };
    let fw_fail = assert_stateful_bidirectional_reachability(
        &dp_z,
        &StartLocation::node_vrf("cli", "default"),
        asym_flow,
    );
    assert!(!fw_fail.passed);
    let fw_denied = assert_stateful_bidirectional_reachability(
        &dp_z,
        &StartLocation::node_vrf("cli", "default"),
        deny_flow,
    );
    assert!(!fw_denied.passed);
}
