use super::*;

#[test]
fn b90_finish_answer_and_routes_columnar_lazy_segmented() {
    // 1. AnswerRow Default, PartialOrd/Ord, insert/get/values
    let mut row_a = AnswerRow::default();
    assert!(row_a.is_empty());
    row_a.insert("node", "r1");
    row_a.insert("metric", 10_i64);
    let mut row_b = AnswerRow::new()
        .with_value("node", "r2")
        .with_value("metric", 5_i64);
    assert!(row_b < row_a);
    assert_eq!(row_b.partial_cmp(&row_a), Some(std::cmp::Ordering::Less));
    row_b.insert("metric", 10_i64);
    assert!(row_a < row_b);

    // 2. Single-device Columnar table with >256 distinct prefixes (widens U8 -> U16)
    //    plus ECMP tie-breaking across protocol / AD / metric / next-hop / tag.
    let mut r_big = NeutralConfig::new().with_hostname("r_big");
    r_big.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.0.0.1/30".parse().expect("eth0")),
    );
    r_big.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.0.0.5/30".parse().expect("eth1")),
    );
    for i in 0..270_u32 {
        let b2 = (i / 256) as u8;
        let b3 = (i % 256) as u8;
        let pfx: Ipv4Prefix = format!("172.{}.{}.0/24", 16 + b2, b3)
            .parse()
            .expect("static pfx");
        r_big.routing_mut().static_routes.push(make_static(
            IpPrefix::V4(pfx),
            StaticRouteNextHop::InterfaceAndIp {
                interface: "Ethernet0".into(),
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            },
            1,
            Some(i),
            "default",
            None,
        ));
    }
    // Add ECMP duplicate prefix with two next-hops & tags to exercise cmp_tie
    let ecmp_pfx: Ipv4Prefix = "198.51.100.0/24".parse().expect("ecmp pfx");
    for (iface, ip, tag) in [
        ("Ethernet1", Ipv4Addr::new(10, 0, 0, 6), 200_u32),
        ("Ethernet0", Ipv4Addr::new(10, 0, 0, 2), 100_u32),
    ] {
        r_big.routing_mut().static_routes.push(make_static(
            IpPrefix::V4(ecmp_pfx),
            StaticRouteNextHop::InterfaceAndIp {
                interface: iface.into(),
                address: IpAddr::V4(ip),
            },
            1,
            Some(tag),
            "default",
            None,
        ));
    }
    let snap_col = NetworkSnapshot::new().with_device("r_big", make_dev(r_big));
    let dp_col = Dataplane::from_snapshot(&snap_col);

    // limit=0 and unknown prefix_filter
    let empty_lim = RoutesQuestion::new().with_limit(0).execute(&dp_col);
    assert!(empty_lim.is_empty());
    let empty_pfx = RoutesQuestion::new()
        .with_prefix(IpPrefix::V4("203.0.113.0/24".parse().expect("pfx")))
        .execute(&dp_col);
    assert!(empty_pfx.is_empty());

    // Columnar table with >256 distinct prefixes (U16 indices)
    let mut col_tbl = RoutesQuestion::new().execute(&dp_col);
    assert!(col_tbl.len() > 260);
    let col_tbl_clone = col_tbl.clone();
    assert_eq!(col_tbl, col_tbl_clone);
    // Compare two AnswerRows from the same columnar table and across cloned tables
    let cr0 = col_tbl.row_at(0).expect("row 0");
    let cr1 = col_tbl.row_at(1).expect("row 1");
    let cr0_clone = col_tbl_clone.row_at(0).expect("row 0 clone");
    assert_eq!(cr0, cr0_clone);
    assert_eq!(cr0.cmp(&cr0), std::cmp::Ordering::Equal);
    assert_eq!(cr0.cmp(&cr0_clone), std::cmp::Ordering::Equal);
    assert_ne!(cr0.cmp(&cr1), std::cmp::Ordering::Equal);
    // sort_rows, truncate_rows, push_row, to_json on Columnar
    col_tbl.sort_rows();
    col_tbl.truncate_rows(50);
    assert_eq!(col_tbl.len(), 50);
    let _json = col_tbl.to_json().expect("col json");
    col_tbl.push_row(cr0);
    assert_eq!(col_tbl.len(), 51);

    // 3. LazySegmented table (>2,048 rows across 3 devices, 750 routes each -> 1-VRF chunks!)
    //    Exercises PackedRoutesSegmentProvider::row_at non-shared path (L2946-L2980) + cmp_tie!
    let mut snap_lazy = NetworkSnapshot::new();
    for s in 1..=3_u8 {
        let name = format!("dev{s}");
        let mut dev = NeutralConfig::new().with_hostname(&name);
        dev.interfaces.insert(
            "Ethernet0".into(),
            NeutralInterface::new("Ethernet0")
                .with_ipv4_address(format!("10.0.{s}.1/30").parse().expect("dev if0")),
        );
        dev.interfaces.insert(
            "Ethernet1".into(),
            NeutralInterface::new("Ethernet1")
                .with_ipv4_address(format!("10.0.{s}.5/30").parse().expect("dev if1")),
        );
        for i in 0..750_u32 {
            let b2 = (i / 256) as u8;
            let b3 = (i % 256) as u8;
            let pfx: Ipv4Prefix = format!("172.{}.{}.0/24", 20 + b2, b3)
                .parse()
                .expect("dev static");
            dev.routing_mut().static_routes.push(make_static(
                IpPrefix::V4(pfx),
                StaticRouteNextHop::InterfaceAndIp {
                    interface: "Ethernet0".into(),
                    address: IpAddr::V4(Ipv4Addr::new(10, 0, s, 2)),
                },
                1,
                Some(i % 7),
                "default",
                None,
            ));
        }
        // Duplicate prefix with 2 next-hops to exercise cmp_tie in non-shared row_at
        dev.routing_mut().static_routes.push(make_static(
            IpPrefix::V4("172.20.0.0/24".parse().expect("dup")),
            StaticRouteNextHop::InterfaceAndIp {
                interface: "Ethernet1".into(),
                address: IpAddr::V4(Ipv4Addr::new(10, 0, s, 6)),
            },
            1,
            Some(99),
            "default",
            None,
        ));
        snap_lazy = snap_lazy.with_device(name, make_dev(dev));
    }
    let dp_lazy = Dataplane::from_snapshot(&snap_lazy);
    let lazy_tbl = RoutesQuestion::new().execute(&dp_lazy);
    assert!(
        lazy_tbl.len() > 2_048,
        "expected LazySegmented (>2048 rows), got {}",
        lazy_tbl.len()
    );
    // Exercise Debug on PackedRoutesSegmentProvider + row_at(0) on 1-VRF chunk (non-shared path!)
    let dbg_str = format!("{lazy_tbl:?}");
    assert!(dbg_str.contains("PackedRoutesSegmentProvider"));
    let first_row = lazy_tbl.row_at(0).expect("lazy row 0");
    let mid_row = lazy_tbl.row_at(lazy_tbl.len() / 2).expect("lazy mid");
    let last_row = lazy_tbl.row_at(lazy_tbl.len() - 1).expect("lazy last");
    assert_ne!(first_row, last_row);
    // Repeat row_at in same chunk to exercise cached_chunk hit
    let mid_row_again = lazy_tbl.row_at(lazy_tbl.len() / 2).expect("lazy mid again");
    assert_eq!(mid_row, mid_row_again);
    // Exercise limited query
    let limited_lazy = RoutesQuestion::new().with_limit(2_100).execute(&dp_lazy);
    assert_eq!(limited_lazy.len(), 2_100);
    // Exercise truncate_rows invalidating cached chunk + sort_rows + to_json + push_row
    let mut lazy_clone = lazy_tbl.clone();
    assert_eq!(lazy_tbl, lazy_clone);
    lazy_clone.truncate_rows(100);
    assert_eq!(lazy_clone.len(), 100);
    lazy_clone.sort_rows();
    let _lazy_json = lazy_clone.to_json().expect("lazy json");
    lazy_clone.push_row(first_row);
    assert_eq!(lazy_clone.len(), 101);
}

#[test]
fn b90_finish_questions_errors_headers_filters_edges_structures() {
    // 1. QuestionError Display, Error::source, From<BddLimitError>, From<HeaderError>
    let bdd_err: QuestionError = BddLimitError {
        limit: 10,
        attempted: 11,
    }
    .into();
    assert!(bdd_err.to_string().contains("BDD node limit"));
    assert!(bdd_err.source().is_some());

    let hdr_err: QuestionError = HeaderError::InvalidPortRange {
        start: 100,
        end: 50,
    }
    .into();
    assert!(hdr_err.to_string().contains("invalid header constraint"));
    assert!(hdr_err.source().is_some());

    let param_err = QuestionError::InvalidParameter("bad".into());
    assert!(param_err.to_string().contains("bad"));
    assert!(param_err.source().is_none());

    // 2. Dual-stack 2-node topology + HostEndpoint + zone_policy + service_object_groups +
    //    EIGRP + VLAN broadcast domain + subinterface/virtual/loopback + structures
    let mut l1 = Layer1Topology::new();
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r1_e0 = NeutralInterface::new("Ethernet0")
        .with_ipv4_address("10.1.12.1/30".parse().expect("r1 e0 v4"))
        .with_ipv6_address("2001:db8:12::1/64".parse().expect("r1 e0 v6"));
    r1_e0.security_mut().ingress_ipv6_acl = Some("V6_IN".into());
    r1.interfaces.insert("Ethernet0".into(), r1_e0);
    r1.interfaces.insert(
        "lo0".into(),
        NeutralInterface::new("lo0")
            .with_ipv4_address("10.1.1.1/32".parse().expect("lo0 v4"))
            .with_ipv6_address("2001:db8:1::1/128".parse().expect("lo0 v6")),
    );
    let mut r1_sub = NeutralInterface::new("Ethernet0.10")
        .with_ipv4_address("10.10.10.1/24".parse().expect("sub"));
    r1_sub.l2_mut().mode = Some(SwitchportMode::Routed);
    r1.interfaces.insert("Ethernet0.10".into(), r1_sub);
    let mut r1_tun =
        NeutralInterface::new("Tunnel0").with_ipv4_address("10.99.0.1/30".parse().expect("tun"));
    r1_tun.l2_mut().mode = Some(SwitchportMode::Dot1qTunnel);
    r1.interfaces.insert("Tunnel0".into(), r1_tun);
    let mut r1_sw = NeutralInterface::new("Ethernet2");
    r1_sw.l2_mut().mode = Some(SwitchportMode::Access);
    r1_sw.l2_mut().access_vlan = Some(20);
    r1.interfaces.insert("Ethernet2".into(), r1_sw);

    // IPv4 & IPv6 ACLs for SearchFiltersQuestion (implicit deny, TcpFlags, empty line_ports)
    let mut tcp_syn = AclEntry::new(AclAction::Permit);
    tcp_syn.protocol = IpProtocol::Tcp;
    tcp_syn.dst_prefix = Some("10.2.2.0/24".parse().expect("dst"));
    tcp_syn.tcp_flags = Some(IrTcpFlags {
        mask: TcpFlags::SYN,
        value: TcpFlags::SYN,
    });
    let mut allow_all_udp = AclEntry::new(AclAction::Permit);
    allow_all_udp.protocol = IpProtocol::Udp;
    allow_all_udp.dst_prefix = Some("10.3.3.0/24".parse().expect("udp dst"));
    r1.security_mut().ipv4_acls.insert(
        "SEARCH_V4",
        IpAccessList {
            name: "SEARCH_V4".into(),
            lines: vec![tcp_syn, allow_all_udp],
        },
    );
    let mut v6_permit = AclEntry::new(AclAction::Permit);
    v6_permit.protocol = IpProtocol::Tcp;
    v6_permit.dst_prefix = Some("2001:db8:2::/64".parse().expect("v6 dst"));
    r1.security_mut().ipv6_acls.insert(
        "V6_IN",
        Ipv6AccessList {
            name: "V6_IN".into(),
            lines: vec![v6_permit],
        },
    );

    // Zone policy with shadowed rule, empty zones, "any" zone, and service_object_group in applications
    let mut web_svc = ServiceObjectGroup::new("WEB_SVC");
    web_svc.entries.push(ServiceObjectEntry {
        protocol: IpProtocol::Tcp,
        src_ports: vec![],
        dst_ports: vec![PortRange::single(443)],
        icmp_type: None,
        icmp_code: None,
    });
    r1.security_mut()
        .service_object_groups
        .insert("WEB_SVC", web_svc);

    let mut zp1 = ZonePolicyRule::new("ALLOW_ANY", AclAction::Permit);
    zp1.dst_zones.insert("any");
    zp1.applications.insert("WEB_SVC");
    zp1.applications.insert("custom-app");
    r1.security_mut().zone_policies.push(zp1.into());

    let mut zp2 = ZonePolicyRule::new("SHADOWED_RULE", AclAction::Deny);
    zp2.dst_zones.insert("any");
    zp2.applications.insert("WEB_SVC");
    zp2.applications.insert("custom-app");
    r1.security_mut().zone_policies.push(zp2.into());

    // Unused / defined structures: LoadBalancerPool, VirtualServer, NacUserRole, BfdProfile
    r1.services_mut()
        .lb_pools
        .insert("POOL_A".into(), LoadBalancerPool::new("POOL_A"));
    r1.services_mut().virtual_servers.insert(
        "VS_A".into(),
        VirtualServer {
            name: "VS_A".into(),
            vrf: "default".into(),
            vip: IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)),
            vip_port: Some(443),
            protocol: Some(6),
            pool_name: "MISSING_POOL".into(),
            snat: SnatMode::None,
            snat_pool_ips: Vec::new(),
            source_filter_acl: None,
            deny_self_hairpin: false,
            enabled: true,
        },
    );
    let mut role_guest = NacUserRole::new("ROLE_GUEST");
    role_guest.vlan_id = Some(20);
    role_guest.policy = Some("MISSING_NAC_ACL".into());
    r1.services_mut()
        .nac_user_roles
        .insert("ROLE_GUEST".into(), role_guest);

    r1.routing_mut().bfd_profiles.insert(
        "FAST_BFD".into(),
        hier_config_ir::BfdProfile {
            name: "FAST_BFD".into(),
            timers: hier_config_ir::BfdTimers {
                desired_min_tx_ms: 50,
                required_min_rx_ms: 50,
                detect_multiplier: 3,
                echo_mode: false,
            },
            authentication_key: None,
        },
    );
    r1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.2.2.0/24".parse().expect("r1 v4")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 1, 12, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    r1.routing_mut().static_routes.push(make_static(
        IpPrefix::V6("2001:db8:2::/64".parse().expect("r1 v6")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:12::2".parse().expect("nh v6")),
        },
        1,
        None,
        "default",
        None,
    ));
    let mut eigrp1 = EigrpProcess::new(100);
    eigrp1.networks.push(EigrpNetwork {
        prefix: "10.1.12.0/30".parse().expect("en"),
    });
    r1.routing_mut().eigrp_processes.push(eigrp1);

    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.1.12.2/30".parse().expect("r2 e0 v4"))
            .with_ipv6_address("2001:db8:12::2/64".parse().expect("r2 e0 v6")),
    );
    r2.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1")
            .with_ipv4_address("10.2.2.1/24".parse().expect("r2 e1 v4"))
            .with_ipv6_address("2001:db8:2::1/64".parse().expect("r2 e1 v6")),
    );
    let mut r2_sw = NeutralInterface::new("Ethernet2");
    r2_sw.l2_mut().mode = Some(SwitchportMode::Access);
    r2_sw.l2_mut().access_vlan = Some(20);
    r2.interfaces.insert("Ethernet2".into(), r2_sw);
    let mut eigrp2 = EigrpProcess::new(100);
    eigrp2.networks.push(EigrpNetwork {
        prefix: "10.1.12.0/30".parse().expect("en2"),
    });
    r2.routing_mut().eigrp_processes.push(eigrp2);

    add_l1_bidirectional(&mut l1, "r1", "Ethernet0", "r2", "Ethernet0");
    add_l1_bidirectional(&mut l1, "r1", "Ethernet2", "r2", "Ethernet2");

    let mut host = HostEndpoint::new("h1", "eth0");
    host.ipv4_addresses
        .push("10.2.2.10/24".parse().expect("h1 v4"));
    host.ipv6_addresses
        .push("2001:db8:2::10/64".parse().expect("h1 v6"));
    host.gateway_ipv4 = Some(Ipv4Addr::new(10, 2, 2, 1));
    add_l1_bidirectional(&mut l1, "h1", "eth0", "r2", "Ethernet1");

    let snap = NetworkSnapshot::new()
        .with_device("r1", make_dev(r1))
        .with_device("r2", make_dev(r2))
        .with_host(host)
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    // Reachability: ICMP types/codes, explicitly IPv6, unconstrained dual-stack, transit constraints, host starts
    let mut icmp_hdr = HeaderConstraint::any().with_ip_protocol(1);
    icmp_hdr.icmp_types.push(8);
    icmp_hdr.icmp_codes.push(0);
    let _icmp_tbl = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", "default"))
        .with_headers(icmp_hdr)
        .with_required_transit_node("r2")
        .with_required_transit_nodes(["r2"])
        .with_forbidden_transit_node("r_nonexistent")
        .execute(&dp)
        .expect("icmp reach");

    let v6_hdr = HeaderConstraint::any()
        .with_dst_ipv6(HsIpv6Prefix::new("2001:db8:2::".parse().expect("v6"), 64).expect("hs v6"));
    let _v6_tbl = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", "default"))
        .with_headers(v6_hdr)
        .execute(&dp)
        .expect("v6 reach");

    // Unconstrained dual-stack (exercises is_unconstrained_dual_stack + snapshot.hosts() start locations)
    let _dual_tbl = ReachabilityQuestion::new()
        .execute(&dp)
        .expect("dual reach");

    // DifferentialReachabilityQuestion::execute_snapshots + empty starts
    let _diff_snaps = DifferentialReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", "default"))
        .execute_snapshots(&snap, &snap)
        .expect("diff snapshots");
    let empty_snap = NetworkSnapshot::new();
    let _diff_empty = DifferentialReachabilityQuestion::new()
        .execute_snapshots(&empty_snap, &empty_snap)
        .expect("diff empty");

    // TestFiltersQuestion port-without-port-bearing-protocol diagnostic
    let bad_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 2, 2, 1)),
        ip_protocol: 1,
        src_port: 12345,
        dst_port: 80,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let tf_err = TestFiltersQuestion::new(bad_flow)
        .with_nodes(vec!["r1".into()])
        .validate();
    assert!(tf_err.is_err());

    // FilterLineReachabilityQuestion on zone_policy (shadowed + empty zones + service_object_group)
    let flr_tbl = FilterLineReachabilityQuestion::new()
        .with_nodes(vec!["r1".into()])
        .execute(&snap)
        .expect("flr");
    assert!(!flr_tbl.is_empty());

    // SearchFiltersQuestion: AclAction::Deny hitting implicit deny (v4 & v6), TcpFlags overlap/conflict, empty line_ports
    let sf_v4_deny = SearchFiltersQuestion::new(AclAction::Deny)
        .with_nodes(vec!["r1".into()])
        .with_filters(vec!["SEARCH_V4".into()])
        .with_headers(
            HeaderConstraint::any()
                .with_ip_protocol(6)
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 9, 9, 0), 24).expect("hs")),
        )
        .execute(&snap)
        .expect("sf v4 deny");
    assert!(!sf_v4_deny.is_empty());

    let sf_v4_flags_conflict = SearchFiltersQuestion::new(AclAction::Permit)
        .with_nodes(vec!["r1".into()])
        .with_filters(vec!["SEARCH_V4".into()])
        .with_headers(
            HeaderConstraint::any()
                .with_ip_protocol(6)
                .with_tcp_flags(HsTcpFlagsMatch::new(TcpFlags::SYN, 0)),
        )
        .execute(&snap)
        .expect("sf v4 flags conflict");
    assert!(sf_v4_flags_conflict.is_empty());

    let sf_v4_flags_overlap = SearchFiltersQuestion::new(AclAction::Permit)
        .with_nodes(vec!["r1".into()])
        .with_filters(vec!["SEARCH_V4".into()])
        .with_headers(
            HeaderConstraint::any()
                .with_ip_protocol(6)
                .with_tcp_flags(HsTcpFlagsMatch::new(TcpFlags::SYN, TcpFlags::SYN)),
        )
        .execute(&snap)
        .expect("sf v4 flags overlap");
    assert!(!sf_v4_flags_overlap.is_empty());

    let sf_udp_ports = SearchFiltersQuestion::new(AclAction::Permit)
        .with_nodes(vec!["r1".into()])
        .with_filters(vec!["SEARCH_V4".into()])
        .with_headers(
            HeaderConstraint::any()
                .with_ip_protocol(17)
                .with_dst_port(HsPortRange::single(53)),
        )
        .execute(&snap)
        .expect("sf udp ports");
    assert!(!sf_udp_ports.is_empty());

    let sf_v6_deny = SearchFiltersQuestion::new(AclAction::Deny)
        .with_nodes(vec!["r1".into()])
        .with_filters(vec!["V6_IN".into()])
        .with_headers(HeaderConstraint::any().with_ip_protocol(6).with_dst_ipv6(
            HsIpv6Prefix::new("2001:db8:99::".parse().expect("v6"), 64).expect("hs v6"),
        ))
        .execute(&snap)
        .expect("sf v6 deny");
    assert!(!sf_v6_deny.is_empty());

    // EdgesQuestion with EdgeType::Eigrp (execute & execute_dataplane) + EdgeType::Layer2 with nodes & limit
    let eigrp_edges = EdgesQuestion::new(EdgeType::Eigrp)
        .with_limit(1)
        .execute_dataplane(&dp);
    assert!(eigrp_edges.len() <= 1);
    let _eigrp_snap = EdgesQuestion::new(EdgeType::Eigrp).execute(&snap);
    let _l2_lim = EdgesQuestion::new(EdgeType::Layer2)
        .with_nodes(vec!["r1".into()])
        .with_limit(1)
        .execute_dataplane(&dp);
    let _l2_miss = EdgesQuestion::new(EdgeType::Layer2)
        .with_nodes(vec!["no_such_node".into()])
        .execute_dataplane(&dp);

    // InterfacePropertiesQuestion (lo0, Ethernet0.10, Tunnel0, Routed, Dot1qTunnel)
    let if_props = InterfacePropertiesQuestion::new().execute(&snap);
    assert!(if_props.len() >= 4);

    // UndefinedReferencesQuestion & UnusedStructuresQuestion
    let undef = UndefinedReferencesQuestion::new().execute(&snap);
    assert!(!undef.is_empty());
    let unused = UnusedStructuresQuestion::new().execute(&snap);
    assert!(!unused.is_empty());
}

#[test]
fn b90_finish_analysis_questions_loops_ecmp_bidir_prefix_filter() {
    // 1. DetectLoopsQuestion on empty snapshot + IPv6 NextVrf loop + multi-target ECMP loop + PBR match_acl
    let empty_snap = NetworkSnapshot::new();
    let empty_dp = Dataplane::from_snapshot(&empty_snap);
    let empty_loops = DetectLoopsQuestion::new()
        .execute(&empty_dp)
        .expect("empty loops");
    assert!(empty_loops.is_empty());

    // 3-node loop with IPv6 NextVrf + multi-target ECMP loop
    let mut l1_loop = Layer1Topology::new();
    let mut la = NeutralConfig::new().with_hostname("la");
    la.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.0.1.1/30".parse().expect("la0"))
            .with_ipv6_address("2001:db8:a1::1/64".parse().expect("la0 v6")),
    );
    la.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.0.2.1/30".parse().expect("la1")),
    );
    let la_vrf = NeutralInterface::new("Loopback10")
        .with_vrf("VRF_A")
        .with_ipv6_address("2001:db8:10::1/128".parse().expect("vrf10"));
    la.interfaces.insert("Loopback10".into(), la_vrf);
    // ECMP loop: la -> lb and la -> lc for 198.51.100.0/24; lb -> la and lc -> la
    for nh in [Ipv4Addr::new(10, 0, 1, 2), Ipv4Addr::new(10, 0, 2, 2)] {
        la.routing_mut().static_routes.push(make_static(
            IpPrefix::V4("198.51.100.0/24".parse().expect("lp")),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(nh),
            },
            1,
            None,
            "default",
            None,
        ));
    }
    // IPv6 NextVrf loop: default -> VRF_A -> default
    la.routing_mut().static_routes.push(make_static(
        IpPrefix::V6("2001:db8:dead::/48".parse().expect("v6 lp")),
        StaticRouteNextHop::NextVrf {
            vrf: "VRF_A".into(),
        },
        1,
        None,
        "default",
        None,
    ));
    la.routing_mut().static_routes.push(make_static(
        IpPrefix::V6("2001:db8:dead::/48".parse().expect("v6 lp2")),
        StaticRouteNextHop::NextVrf {
            vrf: "default".into(),
        },
        1,
        None,
        "VRF_A",
        None,
    ));

    let mut lb = NeutralConfig::new().with_hostname("lb");
    lb.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.0.1.2/30".parse().expect("lb0")),
    );
    lb.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("198.51.100.0/24".parse().expect("lp")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        },
        1,
        None,
        "default",
        None,
    ));

    let mut lc = NeutralConfig::new().with_hostname("lc");
    lc.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.0.2.2/30".parse().expect("lc0")),
    );
    lc.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("198.51.100.0/24".parse().expect("lp")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1)),
        },
        1,
        None,
        "default",
        None,
    ));
    add_l1_bidirectional(&mut l1_loop, "la", "Ethernet0", "lb", "Ethernet0");
    add_l1_bidirectional(&mut l1_loop, "la", "Ethernet1", "lc", "Ethernet0");
    let snap_loop = NetworkSnapshot::new()
        .with_device("la", make_dev(la))
        .with_device("lb", make_dev(lb))
        .with_device("lc", make_dev(lc))
        .with_layer1(l1_loop);
    let dp_loop = Dataplane::from_snapshot(&snap_loop);
    let loops_tbl = DetectLoopsQuestion::new()
        .execute(&dp_loop)
        .expect("detect loops");
    assert!(!loops_tbl.is_empty());

    // PBR match_acl fallback in DetectLoopsQuestion
    let mut pbr_dev = NeutralConfig::new().with_hostname("pbr1");
    let mut pbr_e0 = NeutralInterface::new("Ethernet0")
        .with_ipv4_address("10.0.9.1/30".parse().expect("pbr e0"));
    pbr_e0.security_mut().pbr_policy = Some("P1".into());
    pbr_dev.interfaces.insert("Ethernet0".into(), pbr_e0);
    let pbr_entry = PbrEntry {
        sequence: Some(10),
        match_acl: Some("ACL_PBR".into()),
        ..PbrEntry::default()
    };
    pbr_dev.overlays_mut().pbr_policies.insert(
        "P1".into(),
        PbrPolicy {
            name: "P1".into(),
            entries: vec![pbr_entry],
        },
    );
    let pbr_snap = NetworkSnapshot::new().with_device("pbr1", make_dev(pbr_dev));
    let pbr_dp = Dataplane::from_snapshot(&pbr_snap);
    let _pbr_loops = DetectLoopsQuestion::new()
        .execute(&pbr_dp)
        .expect("pbr loops");

    // 2. MultipathConsistencyQuestion: diamond topology (leaf1 -> spine1/spine2 -> leaf2)
    //    with OSPF shared RIB (triggers shared_v4_cache + ecmp_reconvergence_node!)
    //    plus HostEndpoint target_nodes + empty dst_prefixes
    let mut l1_ecmp = Layer1Topology::new();
    let make_ospf_node = |name: &str, rid: Ipv4Addr, ifaces: &[(&str, &str)]| {
        let mut c = NeutralConfig::new().with_hostname(name);
        for &(ifn, cidr) in ifaces {
            c.interfaces.insert(
                ifn.into(),
                NeutralInterface::new(ifn).with_ipv4_address(cidr.parse().expect("if cidr")),
            );
        }
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(rid);
        ospf.networks.push(OspfNetwork {
            prefix: "10.0.0.0/8".parse().expect("ospf net"),
            area: 0,
        });
        c.routing_mut().ospf_processes.push(ospf);
        c
    };
    let leaf1 = make_ospf_node(
        "leaf1",
        Ipv4Addr::new(10, 0, 0, 1),
        &[("Ethernet0", "10.1.1.1/30"), ("Ethernet1", "10.1.2.1/30")],
    );
    let spine1 = make_ospf_node(
        "spine1",
        Ipv4Addr::new(10, 0, 0, 2),
        &[("Ethernet0", "10.1.1.2/30"), ("Ethernet1", "10.2.1.1/30")],
    );
    let spine2 = make_ospf_node(
        "spine2",
        Ipv4Addr::new(10, 0, 0, 3),
        &[("Ethernet0", "10.1.2.2/30"), ("Ethernet1", "10.2.2.1/30")],
    );
    let leaf2 = make_ospf_node(
        "leaf2",
        Ipv4Addr::new(10, 0, 0, 4),
        &[
            ("Ethernet0", "10.2.1.2/30"),
            ("Ethernet1", "10.2.2.2/30"),
            ("Ethernet2", "10.20.0.1/24"),
        ],
    );
    add_l1_bidirectional(&mut l1_ecmp, "leaf1", "Ethernet0", "spine1", "Ethernet0");
    add_l1_bidirectional(&mut l1_ecmp, "leaf1", "Ethernet1", "spine2", "Ethernet0");
    add_l1_bidirectional(&mut l1_ecmp, "spine1", "Ethernet1", "leaf2", "Ethernet0");
    add_l1_bidirectional(&mut l1_ecmp, "spine2", "Ethernet1", "leaf2", "Ethernet1");
    let mut h_ecmp = HostEndpoint::new("srv1", "eth0");
    h_ecmp
        .ipv4_addresses
        .push("10.20.0.10/24".parse().expect("srv1"));
    h_ecmp.gateway_ipv4 = Some(Ipv4Addr::new(10, 20, 0, 1));
    add_l1_bidirectional(&mut l1_ecmp, "srv1", "eth0", "leaf2", "Ethernet2");
    let snap_ecmp = NetworkSnapshot::new()
        .with_device("leaf1", make_dev(leaf1))
        .with_device("spine1", make_dev(spine1))
        .with_device("spine2", make_dev(spine2))
        .with_device("leaf2", make_dev(leaf2))
        .with_host(h_ecmp)
        .with_layer1(l1_ecmp);
    let dp_ecmp = Dataplane::from_snapshot(&snap_ecmp);
    let _mp_all = MultipathConsistencyQuestion::new()
        .execute(&dp_ecmp)
        .expect("mp all");
    let _mp_host = SubnetMultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("leaf1", "default"))
        .with_target_nodes(vec!["srv1".into()])
        .execute(&dp_ecmp)
        .expect("mp host");
    let mp_empty = SubnetMultipathConsistencyQuestion::new()
        .with_target_nodes(vec!["nonexistent_target".into()])
        .execute(&dp_ecmp)
        .expect("mp empty");
    assert!(mp_empty.is_empty());

    // 3. CompareFiltersQuestion: error paths + implicit deny + multi-proto/port formatting
    let mut cf_dev = NeutralConfig::new().with_hostname("cf1");
    let mut acl_a_lines = Vec::new();
    for (idx, proto) in [
        IpProtocol::Igmp,
        IpProtocol::Esp,
        IpProtocol::Ah,
        IpProtocol::Gre,
        IpProtocol::Ospf,
    ]
    .into_iter()
    .enumerate()
    {
        let mut entry = AclEntry::new(AclAction::Permit);
        entry.name = Some(format!("RULE_{idx}"));
        entry.protocol = proto;
        entry.dst_prefix = Some("10.10.0.0/24".parse().expect("dst"));
        acl_a_lines.push(entry);
    }
    let mut tcp_multi = AclEntry::new(AclAction::Permit);
    tcp_multi.name = Some("MULTI_PORT".into());
    tcp_multi.protocol = IpProtocol::Tcp;
    tcp_multi.dst_ports = vec![
        PortRange::single(80),
        PortRange::new(8000, 8080).expect("pr"),
    ];
    acl_a_lines.push(tcp_multi);
    cf_dev.security_mut().ipv4_acls.insert(
        "ACL_A",
        IpAccessList {
            name: "ACL_A".into(),
            lines: acl_a_lines,
        },
    );
    let mut acl_b_line = AclEntry::new(AclAction::Permit);
    acl_b_line.protocol = IpProtocol::Tcp;
    acl_b_line.dst_ports = vec![PortRange::single(443)];
    cf_dev.security_mut().ipv4_acls.insert(
        "ACL_B",
        IpAccessList {
            name: "ACL_B".into(),
            lines: vec![acl_b_line],
        },
    );
    let snap_cf = NetworkSnapshot::new().with_device("cf1", make_dev(cf_dev));
    // Missing reference_filter -> Err
    assert!(
        CompareFiltersQuestion::new()
            .execute_same_snapshot(&snap_cf)
            .is_err()
    );
    // Empty filters -> Err
    assert!(
        CompareFiltersQuestion::new()
            .with_reference_filter("ACL_A")
            .execute_same_snapshot(&snap_cf)
            .is_err()
    );
    // Valid single-snapshot comparison hitting implicit deny + named rules + port ranges + protocols
    let cf_tbl = CompareFiltersQuestion::new()
        .with_reference_filter("ACL_A")
        .with_filters(vec!["ACL_B".into(), "MISSING_ACL".into()])
        .execute_same_snapshot(&snap_cf)
        .expect("compare filters");
    assert!(!cf_tbl.is_empty());
    // Differential compare with missing node/filter
    let _cf_diff = CompareFiltersQuestion::new()
        .with_nodes(vec!["cf1".into(), "missing_node".into()])
        .with_filters(vec!["ACL_A".into()])
        .execute_differential(&snap_cf, &empty_snap)
        .expect("compare diff");

    // 4. BidirectionalReachabilityQuestion: DeliveredToSubnet + non-TCP protocols + carve_witness_class
    let _bidir = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("leaf1", "default"))
        .with_headers(
            HeaderConstraint::any()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 24).expect("hs")),
        )
        .execute(&dp_ecmp)
        .expect("bidir");
    let _bidir_gre = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("leaf1", "default"))
        .with_headers(
            HeaderConstraint::any()
                .with_ip_protocol(47)
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 24).expect("hs")),
        )
        .execute(&dp_ecmp)
        .expect("bidir gre");

    // 5. PrefixTracerQuestion: rejected static routes (all 5 StaticRouteNextHop variants + track_id),
    //    BGP distribute_list (prefix_list + ACL + missing), policy chains, disabled neighbor, EIGRP & RIP
    let mut pt_dev = NeutralConfig::new().with_hostname("pt1");
    pt_dev.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.5.5.1/30".parse().expect("pt e0")),
    );
    let target_pfx: Ipv4Prefix = "198.51.100.0/24".parse().expect("target");
    for (nh, track_id, vrf) in [
        (
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 99, 99, 99)),
            },
            Some(1_u32),
            "default",
        ),
        (
            StaticRouteNextHop::Interface {
                interface: "NoSuchIf0".into(),
            },
            None,
            "default",
        ),
        (
            StaticRouteNextHop::InterfaceAndIp {
                interface: "NoSuchIf1".into(),
                address: IpAddr::V4(Ipv4Addr::new(10, 99, 99, 98)),
            },
            None,
            "default",
        ),
        (StaticRouteNextHop::Discard, Some(2_u32), "VRF_X"),
        (
            StaticRouteNextHop::NextVrf {
                vrf: "NO_SUCH_VRF".into(),
            },
            None,
            "default",
        ),
    ] {
        pt_dev.routing_mut().static_routes.push(make_static(
            IpPrefix::V4(target_pfx),
            nh,
            250,
            None,
            vrf,
            track_id,
        ));
    }
    pt_dev.policy_mut().prefix_lists.insert(
        "DENY_PL",
        PrefixList {
            name: "DENY_PL".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Deny,
                prefix: IpPrefix::V4(target_pfx),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    pt_dev.security_mut().ipv4_acls.insert(
        "DENY_ACL",
        IpAccessList {
            name: "DENY_ACL".into(),
            lines: vec![AclEntry::new(AclAction::Deny)],
        },
    );
    pt_dev.policy_mut().route_policies.insert(
        "ALLOW_ALL",
        RoutePolicy {
            name: "ALLOW_ALL".into(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );
    let mut bgp = BgpProcess::new(65001);
    bgp.router_id = Some(Ipv4Addr::new(10, 5, 5, 1));
    let mut pg = BgpPeerGroup::new("PG1");
    pg.import_policy_chain = vec!["ALLOW_ALL".into()];
    bgp.peer_groups.insert("PG1".into(), pg);

    let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 5, 5, 2)));
    n1.remote_as = Some(65002);
    n1.import_policy_chain = vec!["ALLOW_ALL".into()];
    n1.distribute_list_in = Some("DENY_PL".into());
    bgp.neighbors.insert(n1.peer_ip, n1);

    let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 5, 5, 3)));
    n2.remote_as = Some(65003);
    n2.peer_group = Some("PG1".into());
    n2.distribute_list_in = Some("DENY_ACL".into());
    bgp.neighbors.insert(n2.peer_ip, n2);

    let mut n3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 5, 5, 4)));
    n3.remote_as = Some(65004);
    n3.distribute_list_in = Some("MISSING_DL".into());
    bgp.neighbors.insert(n3.peer_ip, n3);

    let mut n4 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 5, 5, 5)));
    n4.remote_as = Some(65005);
    n4.enabled = Some(false);
    bgp.neighbors.insert(n4.peer_ip, n4);
    pt_dev.routing_mut().bgp_processes.push(bgp);

    // EIGRP + RIP process
    let mut eigrp_pt = EigrpProcess::new(1);
    eigrp_pt.networks.push(EigrpNetwork {
        prefix: "10.5.5.0/30".parse().expect("en"),
    });
    pt_dev.routing_mut().eigrp_processes.push(eigrp_pt);
    let mut rip_pt = RipProcess::new();
    rip_pt.networks.push("10.5.5.0/30".parse().expect("rn"));
    pt_dev.routing_mut().rip_processes.push(rip_pt);

    let snap_pt = NetworkSnapshot::new().with_device("pt1", make_dev(pt_dev));
    let dp_pt = Dataplane::from_snapshot(&snap_pt);
    let pt_tbl = PrefixTracerQuestion::new(IpPrefix::V4(target_pfx)).execute(&dp_pt);
    assert!(!pt_tbl.is_empty());

    // 6. FilterTableQuestion error paths + quoted value
    let sample_tbl = AnswerTable::new(
        "sample",
        vec![AnswerColumn::new("node", AnswerColumnType::String)],
    )
    .with_rows(vec![AnswerRow::new().with_value("node", "r1")]);
    assert!(
        FilterTableQuestion::new()
            .with_filter("no_operator")
            .execute(&sample_tbl)
            .is_err()
    );
    assert!(
        FilterTableQuestion::new()
            .with_filter("==r1")
            .execute(&sample_tbl)
            .is_err()
    );
    assert!(
        FilterTableQuestion::new()
            .with_columns(vec!["missing_col".into()])
            .execute(&sample_tbl)
            .is_err()
    );
    let quoted_ok = FilterTableQuestion::new()
        .with_filter("node=='r1'")
        .execute(&sample_tbl)
        .expect("quoted filter");
    assert_eq!(quoted_ok.len(), 1);

    // 7. DestinationReachabilityQuestion with custom success_dispositions
    let _dr = DestinationReachabilityQuestion::new(
        HeaderConstraint::any()
            .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 0, 0), 24).expect("hs")),
    )
    .with_start_location(StartLocation::node_vrf("leaf1", "default"))
    .with_success_dispositions(vec![
        FlowDisposition::Accepted,
        FlowDisposition::DeliveredToSubnet,
    ])
    .execute(&dp_ecmp)
    .expect("dest reach");
}

#[test]
fn b90_finish_resiliency_security_deep() {
    use hier_config_auditors::{
        ControlPlaneSecurityQuestion, RecoverySloPolicy, ResiliencyProbeFlow,
        ResiliencyScannerQuestion, RouteLeakScenario, RouteLeakSimulationQuestion,
        effective_interface_bandwidth_bps,
    };
    use hier_config_ir::{
        BfdProfile, BfdTimers, EigrpInterfaceConfig, InterfaceBfdConfig, IsisInterfaceConfig,
        IsisProcess, MlagDomain, OspfAdvancedConfig, SecurityZone, TiLfaConfig,
    };
    use std::collections::{BTreeMap, BTreeSet};

    // 1. Single-device snapshot (devices.len() < 2) + disconnected pair (pair_links.is_empty())
    let solo = NeutralConfig::new().with_hostname("solo");
    let snap_solo = NetworkSnapshot::new().with_device("solo", make_dev(solo));
    let dp_solo = Dataplane::from_snapshot(&snap_solo);
    let _solo_issues = ResiliencyScannerQuestion::new().execute(&dp_solo);

    let d1 = NeutralConfig::new().with_hostname("d1");
    let d2 = NeutralConfig::new().with_hostname("d2");
    let snap_disc = NetworkSnapshot::new()
        .with_device("d1", make_dev(d1))
        .with_device("d2", make_dev(d2));
    let dp_disc = Dataplane::from_snapshot(&snap_disc);
    let _disc_issues = ResiliencyScannerQuestion::new().execute(&dp_disc);

    // 2. MLAG orphan ports (missing peer_link/local_interface/peer_address + single-homed L2 port),
    //    static route with track_id skipped, EIGRP bandwidth_kbps + LAG member sum,
    //    TI-LFA enabled, OSPF advanced dead interval, passive IS-IS, disabled BGP neighbor,
    //    MismatchedBgpAuth, resolve_model_bgp_bfd_detection_ms, disabled HostEndpoint
    let mut l1 = Layer1Topology::new();
    let mut sw1 = NeutralConfig::new().with_hostname("sw1");
    sw1.switching_mut().mlag = Some(MlagDomain {
        domain_id: "10".into(),
        local_interface: None,
        peer_address: None,
        peer_link: None,
        member_lags: BTreeMap::from([(1, "Port-Channel1".into())]),
        reload_delay_lacp_standby: false,
        system_mac: None,
        role: None,
        keepalive_source: None,
        keepalive_vrf: None,
        sync_features: Vec::new(),
    });
    // Single-homed L2 access port not bound to MLAG member LAG -> MlagOrphanPort
    let mut sw1_orphan = NeutralInterface::new("Ethernet10");
    sw1_orphan.l2_mut().mode = Some(SwitchportMode::Access);
    sw1_orphan.l2_mut().access_vlan = Some(100);
    sw1.interfaces.insert("Ethernet10".into(), sw1_orphan);

    // LAG + members for effective_interface_bandwidth_bps
    let lag = NeutralInterface::new("Port-Channel1")
        .with_ipv4_address("10.10.0.1/30".parse().expect("lag"));
    sw1.interfaces.insert("Port-Channel1".into(), lag);
    let mut mem1 = NeutralInterface::new("Ethernet1").with_bundle_id("Port-Channel1");
    mem1.protocols_mut().eigrp = Some(EigrpInterfaceConfig {
        bandwidth_kbps: Some(1_000_000),
        ..EigrpInterfaceConfig::default()
    });
    sw1.interfaces.insert("Ethernet1".into(), mem1);
    assert_eq!(
        effective_interface_bandwidth_bps(&sw1.interfaces["Port-Channel1"], &sw1),
        1_000_000_000
    );

    // BFD profile + interface owning BGP peer subnet -> resolve_model_bgp_bfd_detection_ms
    sw1.routing_mut().bfd_profiles.insert(
        "BFD_FAST".into(),
        BfdProfile {
            name: "BFD_FAST".into(),
            timers: BfdTimers {
                desired_min_tx_ms: 50,
                required_min_rx_ms: 50,
                detect_multiplier: 3,
                echo_mode: false,
            },
            authentication_key: None,
        },
    );
    let mut sw1_e0 = NeutralInterface::new("Ethernet0")
        .with_ipv4_address("10.50.0.1/30".parse().expect("sw1 e0"));
    sw1_e0.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        profile: Some("BFD_FAST".into()),
        timers: None,
    });
    sw1_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        passive: true,
        ..IsisInterfaceConfig::default()
    });
    sw1_e0.mpls_mut().ti_lfa = Some(TiLfaConfig {
        enabled: true,
        ..TiLfaConfig::default()
    });
    sw1.interfaces.insert("Ethernet0".into(), sw1_e0);

    // Loopback with ingress ACL -> loopback_filtered = true
    let mut sw1_lo0 = NeutralInterface::new("Loopback0")
        .with_ipv4_address("10.255.1.1/32".parse().expect("sw1 lo0"));
    sw1_lo0.security_mut().ingress_ipv4_acl = Some("LO_PROTECT".into());
    sw1.interfaces.insert("Loopback0".into(), sw1_lo0);

    // OSPF advanced dead interval + IS-IS process
    let mut ospf1 = OspfProcess::new("1");
    ospf1.router_id = Some(Ipv4Addr::new(10, 255, 1, 1));
    ospf1.networks.push(OspfNetwork {
        prefix: "10.50.0.0/30".parse().expect("o1"),
        area: 0,
    });
    let mut ospf_adv = OspfAdvancedConfig::default();
    ospf_adv.ospf_dead_interval.insert("Ethernet0".into(), 12);
    ospf1.advanced = Some(Box::new(ospf_adv));
    sw1.routing_mut().ospf_processes.push(ospf1);
    sw1.routing_mut()
        .isis_processes
        .push(IsisProcess::new("CORE"));

    // Static route with track_id (skipped by untracked static check)
    sw1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("192.0.2.0/24".parse().expect("trk")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)),
        },
        1,
        None,
        "default",
        Some(10),
    ));

    // BGP with password + disabled neighbor -> MismatchedBgpAuth with sw2
    let mut bgp1 = BgpProcess::new(65101);
    bgp1.router_id = Some(Ipv4Addr::new(10, 255, 1, 1));
    let mut nbr1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)));
    nbr1.remote_as = Some(65102);
    nbr1.password = Some("secret1".into());
    bgp1.neighbors.insert(nbr1.peer_ip, nbr1);
    let mut nbr_dis = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 99)));
    nbr_dis.remote_as = Some(65199);
    nbr_dis.enabled = Some(false);
    bgp1.neighbors.insert(nbr_dis.peer_ip, nbr_dis);
    sw1.routing_mut().bgp_processes.push(bgp1);

    // sw2: BGP peer with different password (triggers MismatchedBgpAuth!)
    let mut sw2 = NeutralConfig::new().with_hostname("sw2");
    sw2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.50.0.2/30".parse().expect("sw2 e0")),
    );
    let mut ospf2 = OspfProcess::new("1");
    ospf2.router_id = Some(Ipv4Addr::new(10, 255, 2, 2));
    ospf2.networks.push(OspfNetwork {
        prefix: "10.50.0.0/30".parse().expect("o2"),
        area: 0,
    });
    sw2.routing_mut().ospf_processes.push(ospf2);
    let mut bgp2 = BgpProcess::new(65102);
    bgp2.router_id = Some(Ipv4Addr::new(10, 255, 2, 2));
    let mut nbr2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)));
    nbr2.remote_as = Some(65101);
    nbr2.password = Some("different_secret".into());
    bgp2.neighbors.insert(nbr2.peer_ip, nbr2);
    sw2.routing_mut().bgp_processes.push(bgp2);

    add_l1_bidirectional(&mut l1, "sw1", "Ethernet0", "sw2", "Ethernet0");
    let mut dis_host = HostEndpoint::new("h_disabled", "eth0");
    dis_host.enabled = false;
    dis_host
        .ipv4_addresses
        .push("10.50.0.10/24".parse().expect("dh"));

    // Attach generic residual with BGP BFD + CoPP lines (zero vendor codecs!)
    let res_tree = hier_config_core::Tree::from_str(
        hier_config_core::Platform::Generic,
        "router bgp 65101\n neighbor 10.50.0.2 fall-over bfd\ncontrol-plane\n service-policy input COPP\n",
    )
    .expect("generic tree");
    let sw1_dev = NeutralDeviceConfig::new(
        sw1,
        ResidualConfig::from_unconsumed(&res_tree, &hier_config_ir::ConsumedNodes::default())
            .expect("residual"),
    );

    let snap_res = NetworkSnapshot::new()
        .with_device("sw1", sw1_dev)
        .with_device("sw2", make_dev(sw2))
        .with_host(dis_host)
        .with_layer1(l1);
    let dp_res = Dataplane::from_snapshot(&snap_res);

    let res_issues = ResiliencyScannerQuestion::new()
        .with_recovery_policy(RecoverySloPolicy::new("fast", 500, 1_000))
        .execute(&dp_res);
    assert!(
        res_issues
            .iter()
            .any(|i| i.kind == hier_config_auditors::ResiliencyIssueKind::MlagOrphanPort)
    );
    let cp_findings = ControlPlaneSecurityQuestion::new().execute(&snap_res);
    assert!(
        cp_findings.iter().any(|f| {
            f.kind == hier_config_auditors::ControlPlaneSecurityKind::MismatchedBgpAuth
        })
    );

    // 3. RouteLeakSimulationQuestion: explicit peer_ip, iBGP-only fallback, no-BGP fallback
    let leak_explicit =
        RouteLeakSimulationQuestion::new("sw1", RouteLeakScenario::rfc1918_default())
            .with_peer_ip(IpAddr::V4(Ipv4Addr::new(10, 50, 0, 2)))
            .execute(&dp_res);
    assert_eq!(leak_explicit.target_node, "sw1");

    // iBGP-only node + no-BGP node
    let mut ibgp_only = NeutralConfig::new().with_hostname("ibgp1");
    ibgp_only.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.60.0.1/30".parse().expect("ibgp e0")),
    );
    let mut ibgp_proc = BgpProcess::new(65200);
    let mut ibgp_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 60, 0, 2)));
    ibgp_nbr.remote_as = Some(65200);
    ibgp_proc.neighbors.insert(ibgp_nbr.peer_ip, ibgp_nbr);
    ibgp_only.routing_mut().bgp_processes.push(ibgp_proc);
    let no_bgp = NeutralConfig::new().with_hostname("nobgp1");
    let snap_leak = NetworkSnapshot::new()
        .with_device("ibgp1", make_dev(ibgp_only))
        .with_device("nobgp1", make_dev(no_bgp));
    let dp_leak = Dataplane::from_snapshot(&snap_leak);
    let _ibgp_blast =
        RouteLeakSimulationQuestion::new("ibgp1", RouteLeakScenario::rfc1918_default())
            .execute(&dp_leak);
    let _nobgp_blast =
        RouteLeakSimulationQuestion::new("nobgp1", RouteLeakScenario::rfc1918_default())
            .execute(&dp_leak);

    // 4. AsymmetricStatefulFailover: src -> fw1/fw2 -> dst where failing src-fw1 link
    //    forces forward via fw2 while reverse still prefers fw1!
    let mut l1_fw = Layer1Topology::new();
    let make_fw = |name: &str, left_ip: &str, right_ip: &str| {
        let mut fw = NeutralConfig::new().with_hostname(name);
        let e0 =
            NeutralInterface::new("Ethernet0").with_ipv4_address(left_ip.parse().expect("fw e0"));
        let e1 =
            NeutralInterface::new("Ethernet1").with_ipv4_address(right_ip.parse().expect("fw e1"));
        fw.interfaces.insert("Ethernet0".into(), e0);
        fw.interfaces.insert("Ethernet1".into(), e1);
        fw.security_mut().security_zones.insert(
            "TRUST".into(),
            SecurityZone {
                name: "TRUST".into(),
                interfaces: BTreeSet::from(["Ethernet0".into()]),
                intra_zone_action: AclAction::Permit,
            },
        );
        fw.security_mut().security_zones.insert(
            "UNTRUST".into(),
            SecurityZone {
                name: "UNTRUST".into(),
                interfaces: BTreeSet::from(["Ethernet1".into()]),
                intra_zone_action: AclAction::Permit,
            },
        );
        let mut zp = ZonePolicyRule::new("PERMIT_ALL", AclAction::Permit);
        zp.src_zones.insert("TRUST");
        zp.dst_zones.insert("UNTRUST");
        zp.stateful = true;
        fw.security_mut().zone_policies.push(zp.into());
        fw
    };
    let mut src_r = NeutralConfig::new().with_hostname("src_r");
    src_r.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.70.1.1/30".parse().expect("src e0")),
    );
    src_r.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1")
            .with_ipv4_address("10.70.2.1/30".parse().expect("src e1")),
    );
    src_r.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.70.0.1/32".parse().expect("src lo0")),
    );
    // Primary via fw1 (AD 1), backup via fw2 (AD 10)
    src_r.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.70.99.0/24".parse().expect("dst")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 1, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    src_r.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.70.99.0/24".parse().expect("dst")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 2, 2)),
        },
        10,
        None,
        "default",
        None,
    ));

    let mut fw1 = make_fw("fw1", "10.70.1.2/30", "10.70.11.1/30");
    fw1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.70.99.0/24".parse().expect("dst")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 11, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    fw1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.70.0.0/24".parse().expect("src")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 1, 1)),
        },
        1,
        None,
        "default",
        None,
    ));

    let mut fw2 = make_fw("fw2", "10.70.2.2/30", "10.70.12.1/30");
    fw2.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.70.99.0/24".parse().expect("dst")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 12, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    fw2.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.70.0.0/24".parse().expect("src")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 2, 1)),
        },
        1,
        None,
        "default",
        None,
    ));

    let mut dst_r = NeutralConfig::new().with_hostname("dst_r");
    dst_r.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.70.11.2/30".parse().expect("dst e0")),
    );
    dst_r.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1")
            .with_ipv4_address("10.70.12.2/30".parse().expect("dst e1")),
    );
    dst_r.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.70.99.1/32".parse().expect("dst lo0")),
    );
    // dst_r ALWAYS prefers fw1 for return traffic (no failover to fw2 when src_r<->fw1 fails!)
    dst_r.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.70.0.0/24".parse().expect("src")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 11, 1)),
        },
        1,
        None,
        "default",
        None,
    ));
    add_l1_bidirectional(&mut l1_fw, "src_r", "Ethernet0", "fw1", "Ethernet0");
    add_l1_bidirectional(&mut l1_fw, "src_r", "Ethernet1", "fw2", "Ethernet0");
    add_l1_bidirectional(&mut l1_fw, "fw1", "Ethernet1", "dst_r", "Ethernet0");
    add_l1_bidirectional(&mut l1_fw, "fw2", "Ethernet1", "dst_r", "Ethernet1");

    let snap_fw = NetworkSnapshot::new()
        .with_device("src_r", make_dev(src_r))
        .with_device("fw1", make_dev(fw1))
        .with_device("fw2", make_dev(fw2))
        .with_device("dst_r", make_dev(dst_r))
        .with_layer1(l1_fw);
    let dp_fw = Dataplane::from_snapshot(&snap_fw);
    let probe_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 70, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 70, 99, 1)),
        ip_protocol: 6,
        src_port: 49152,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let fw_issues = ResiliencyScannerQuestion::new()
        .with_probe_flow(ResiliencyProbeFlow::new(
            StartLocation::node_vrf("src_r", "default"),
            probe_flow,
        ))
        .execute(&dp_fw);
    assert!(fw_issues.iter().any(|i| {
        i.kind == hier_config_auditors::ResiliencyIssueKind::AsymmetricStatefulFailover
    }));
}

#[test]
fn b90_finish_lazy_snapshot_and_policy_path() {
    use hier_config_ir::{
        NatDirection, NatKind, NatRule, SecurityZone, UrpfMode, VrfMulticastConfig,
    };
    use hier_config_questions::{
        EndpointSelector, LazySnapshot, NetworkAuditSuite, PolicyFlowTuple, PolicyPathQuestion,
    };
    use std::collections::{BTreeMap, BTreeSet};

    // 1. LazySnapshot::from_map(empty).fork_with_neutral_overrides(...) — 100% vendor-neutral!
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    r1.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.80.0.1/30".parse().expect("r1 e0"))
            .with_ipv6_address("2001:db8:80::1/64".parse().expect("r1 e0 v6")),
    );
    r1.routing_mut().static_routes.push(make_static(
        IpPrefix::V4("10.80.99.0/24".parse().expect("sr")),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 80, 0, 2)),
        },
        1,
        None,
        "default",
        None,
    ));
    r1.multicast_mut()
        .vrfs
        .insert("default".into(), VrfMulticastConfig::default());

    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.80.0.2/30".parse().expect("r2 e0"))
            .with_ipv6_address("2001:db8:80::2/64".parse().expect("r2 e0 v6")),
    );
    r2.interfaces.insert(
        "Loopback0".into(),
        NeutralInterface::new("Loopback0")
            .with_ipv4_address("10.80.99.1/32".parse().expect("r2 lo0")),
    );

    let mut l1 = Layer1Topology::new();
    add_l1_bidirectional(&mut l1, "r1", "Ethernet0", "r2", "Ethernet0");

    let mut overrides = BTreeMap::new();
    overrides.insert("r1".to_string(), make_dev(r1));
    overrides.insert("r2".to_string(), make_dev(r2));

    let mut lazy = LazySnapshot::from_map(BTreeMap::new())
        .with_layer1_topology(l1)
        .fork_with_neutral_overrides(overrides);

    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 80, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 80, 99, 1)),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let _tr = lazy.traceroute("r1", flow).expect("lazy traceroute");
    let _tr_det = lazy
        .traceroute_detailed("r1", flow)
        .expect("lazy traceroute_detailed");
    let _tr_unknown =
        lazy.traceroute_detailed_at(StartLocation::node_vrf("no_such_node", "default"), flow);

    // parse_protocol_name coverage via routes_filtered
    for proto in ["static", "isis", "eigrp", "rip", "ebgp", "ibgp", "evpn"] {
        let _r = lazy
            .routes_filtered(&["r1".into()], &[], None, &[proto.into()])
            .expect("routes_filtered");
    }
    let _lpm = lazy
        .lpm_routes(
            IpAddr::V4(Ipv4Addr::new(10, 80, 99, 1)),
            Some("r1"),
            Some("default"),
        )
        .expect("lpm_routes");
    let _evpn = lazy.evpn_rib(Some("r1")).expect("evpn_rib");
    let _bgp_rib = lazy.bgp_rib(Some("r1"), Some("default")).expect("bgp_rib");
    let _mcast = lazy
        .multicast_tree("r1", "10.80.0.1", "239.1.1.1", None, None)
        .expect("multicast_tree");
    let _unk_all = lazy.unknowns_verdict(&[]).expect("unknowns_verdict all");

    // evaluate_audit with empty cone (NoForwardingLoops) + NoConnectivityRegression + Network(V4/V6)
    let empty_cone_suite = NetworkAuditSuite::new().assert_no_forwarding_loops("no_loops");
    let _empty_rep = lazy
        .evaluate_audit(&empty_cone_suite)
        .expect("empty cone audit");

    let reg_suite = NetworkAuditSuite::new().assert_no_connectivity_regression(
        "no_reg",
        vec![(
            EndpointSelector::parse_network("10.80.0.0/30").expect("v4"),
            EndpointSelector::parse_network("2001:db8:80::/64").expect("v6"),
            None,
        )],
    );
    let _reg_rep = lazy.evaluate_audit(&reg_suite).expect("reg audit");

    // differential_reachability with empty union (unconstrained)
    let mut cand = lazy.fork_with_neutral_overrides(BTreeMap::new());
    let _diff = lazy
        .differential_reachability(&mut cand, &[], HeaderConstraint::any())
        .expect("diff reach empty union");

    // 2. PolicyPathQuestion: PolicyFlowTuple Display (v4 with/without port, v6 with port),
    //    execute_table, PBR Drop (with & without seq), DeniedByZonePolicy, DeniedByUrpf,
    //    FilterSkipped, NAT, greedy_hitting_set
    let t_v4_port = PolicyFlowTuple {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2)),
        ip_protocol: 6,
        src_port: 12345,
        dst_port: 443,
    };
    assert!(t_v4_port.to_string().contains("10.1.1.1:12345"));
    let t_v4_noport = PolicyFlowTuple {
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        ..t_v4_port
    };
    assert!(t_v4_noport.to_string().contains("10.1.1.1 -> 10.2.2.2"));
    let t_v6_port = PolicyFlowTuple {
        src_ip: IpAddr::V6("2001:db8::1".parse().expect("v6")),
        dst_ip: IpAddr::V6("2001:db8::2".parse().expect("v6")),
        ip_protocol: 6,
        src_port: 1000,
        dst_port: 80,
    };
    assert!(t_v6_port.to_string().contains("[2001:db8::1]:1000"));

    // PBR Drop + uRPF + ZonePolicy deny + NAT + FilterSkipped
    let mut pp_dev = NeutralConfig::new().with_hostname("pp1");
    let mut pp_e0 = NeutralInterface::new("Ethernet0")
        .with_ipv4_address("10.81.0.1/30".parse().expect("pp e0"));
    pp_e0.security_mut().pbr_policy = Some("DROP_PBR".into());
    pp_dev.interfaces.insert("Ethernet0".into(), pp_e0);

    let mut pp_e1 = NeutralInterface::new("Ethernet1")
        .with_ipv4_address("10.81.1.1/30".parse().expect("pp e1"));
    pp_e1.l3_mut().urpf_mode = Some(UrpfMode::Strict);
    pp_e1.security_mut().ingress_ipv4_acl = Some("MISSING_ACL".into());
    pp_dev.interfaces.insert("Ethernet1".into(), pp_e1);

    pp_dev.security_mut().security_zones.insert(
        "Z_IN".into(),
        SecurityZone {
            name: "Z_IN".into(),
            interfaces: BTreeSet::from(["Ethernet0".into()]),
            intra_zone_action: AclAction::Permit,
        },
    );
    pp_dev.security_mut().security_zones.insert(
        "Z_OUT".into(),
        SecurityZone {
            name: "Z_OUT".into(),
            interfaces: BTreeSet::from(["Ethernet1".into()]),
            intra_zone_action: AclAction::Permit,
        },
    );

    let pbr_drop = PbrEntry {
        sequence: Some(10),
        drop: true,
        ..PbrEntry::default()
    };
    pp_dev.overlays_mut().pbr_policies.insert(
        "DROP_PBR".into(),
        PbrPolicy {
            name: "DROP_PBR".into(),
            entries: vec![pbr_drop],
        },
    );
    let mut zp_deny = ZonePolicyRule::new("DENY_Z", AclAction::Deny);
    zp_deny.src_zones.insert("Z_IN");
    zp_deny.dst_zones.insert("Z_OUT");
    zp_deny.stateful = true;
    pp_dev.security_mut().zone_policies.push(zp_deny.into());
    pp_dev.security_mut().nat_rules.push(NatRule {
        name: "SNAT1".into(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(IpPrefix::V4("10.81.0.0/24".parse().expect("nat src"))),
        translated_prefix: Some(IpPrefix::V4("198.51.100.1/32".parse().expect("nat tr"))),
        match_port: None,
        translated_port: None,
        ip_protocol: None,
        pool_name: None,
        interface: None,
        overload: false,
        match_route_map: None,
        reversible: false,
        vrf: Some("default".into()),
    });
    let snap_pp = NetworkSnapshot::new().with_device("pp1", make_dev(pp_dev));
    let dp_pp = Dataplane::from_snapshot(&snap_pp);

    let pp_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 81, 0, 2)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 81, 1, 2)),
        ip_protocol: 6,
        src_port: 40000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let _pp_tbl_pbr =
        PolicyPathQuestion::new(StartLocation::interface("pp1", "Ethernet0"), pp_flow)
            .execute_table(&dp_pp);
    let urpf_flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
        ..pp_flow
    };
    let _pp_tbl_urpf =
        PolicyPathQuestion::new(StartLocation::interface("pp1", "Ethernet1"), urpf_flow)
            .execute_table(&dp_pp);
}
