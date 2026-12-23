use super::*;

#[test]
fn b90_batfish_diff_routes_management_and_routing_sessions() {
    use hier_config_auditors::{RecoverySloPolicy, ResiliencyScannerQuestion};
    use hier_config_ir::bfd::{BfdProfile, BfdTimers};
    use hier_config_ir::management::{
        FlowExportProtocol, FlowExporterConfig, ManagementApiConfig, ManagementApiKind,
        SshServiceConfig, TelemetrySubscription,
    };
    use hier_config_questions::{
        BgpSessionCompatibilityQuestion, ManagementPostureQuestion,
        OspfSessionCompatibilityQuestion, TelemetryAndFlowQuestion, VendorExtensionsQuestion,
    };
    use hier_config_questions_core::DifferentialRoutesQuestion;
    use hier_config_route_arena::RouteProtocol;

    let (mut devices, l1) = build_neutral_fleet();

    // 1. Populate ManagementConfig on r1 for management_questions.rs (APIs, flow exporters, telemetry, SSH v1)
    {
        let r1 = &mut devices.get_mut("r1").expect("r1").neutral;
        let mgmt = r1.management_mut();
        mgmt.access.ssh = Some(SshServiceConfig {
            enabled: true,
            version: Some(1),
            ..SshServiceConfig::default()
        });
        mgmt.access.apis.push(ManagementApiConfig {
            kind: ManagementApiKind::Restconf,
            enabled: true,
            port: Some(443),
            vrf: Some("MGMT".into()),
            tls_profile: None,
            acl: None,
        });
        mgmt.access.apis.push(ManagementApiConfig {
            kind: ManagementApiKind::Http,
            enabled: true,
            port: None,
            vrf: None,
            tls_profile: None,
            acl: None,
        });
        mgmt.observability.flow_exporters.push(FlowExporterConfig {
            name: "NF1".into(),
            protocol: FlowExportProtocol::NetFlowV9,
            destination: "10.99.0.10".into(),
            port: Some(2055),
            vrf: None,
            source_iface: None,
            sampling_rate: Some(1000),
        });
        mgmt.observability.flow_exporters.push(FlowExporterConfig {
            name: "SF1".into(),
            protocol: FlowExportProtocol::Sflow,
            destination: "10.99.0.11".into(),
            port: None,
            vrf: Some("MGMT".into()),
            source_iface: None,
            sampling_rate: None,
        });
        mgmt.observability
            .telemetry_subscriptions
            .push(TelemetrySubscription {
                name: "GNMI_INTF".into(),
                sensor_paths: vec!["/interfaces/interface/state".into()],
                destination: Some("10.99.0.20:57400".into()),
                vrf: None,
                sample_interval_ms: Some(10_000),
                encoding: Some("proto".into()),
            });

        // Add BFD profile + interface BFD on r1 Ethernet0 for resiliency_security.rs L1837-1858
        r1.routing_mut().bfd_profiles.insert(
            "FAST".into(),
            BfdProfile {
                name: "FAST".into(),
                timers: BfdTimers {
                    desired_min_tx_ms: 50,
                    required_min_rx_ms: 50,
                    detect_multiplier: 3,
                    echo_mode: false,
                },
                authentication_key: None,
            },
        );
        let eth0 = r1.interfaces.get_mut("Ethernet0").expect("eth0");
        eth0.protocols_mut().bfd = Some(hier_config_ir::InterfaceBfdConfig {
            enabled: true,
            profile: Some("FAST".into()),
            timers: None,
        });

        // Add loopback-peered multi-hop BGP neighbor on r1 -> r3 (10.3.3.3) without update_source
        // to trigger resolve_egress_iface_packed in routing_sessions.rs!
        let mut mh_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)));
        mh_nbr.remote_as = Some(65003);
        r1.routing_mut().bgp_processes[0]
            .neighbors
            .insert(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)), mh_nbr);
    }

    // Add diverse static route next-hop types on r1 for DifferentialRoutesQuestion unpack_packed_prefix_routes
    {
        let r1 = &mut devices.get_mut("r1").expect("r1").neutral;
        r1.routing_mut().static_routes.push(StaticRoute::new(
            "203.0.113.1/32".parse().expect("p"),
            StaticRouteNextHop::Interface {
                interface: "Ethernet0".into(),
            },
        ));
        r1.routing_mut().static_routes.push(StaticRoute::new(
            "203.0.113.2/32".parse().expect("p"),
            StaticRouteNextHop::InterfaceAndIp {
                interface: "Ethernet0".into(),
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
            },
        ));
        r1.routing_mut().static_routes.push(StaticRoute::new(
            "203.0.113.3/32".parse().expect("p"),
            StaticRouteNextHop::Discard,
        ));
        r1.routing_mut().static_routes.push(StaticRoute::new(
            "203.0.113.4/32".parse().expect("p"),
            StaticRouteNextHop::NextVrf {
                vrf: "default".into(),
            },
        ));
    }

    // OSPF mismatch on r2 Ethernet1 (MTU mismatch + area mismatch)
    {
        let r2 = &mut devices.get_mut("r2").expect("r2").neutral;
        r2.interfaces.get_mut("Ethernet1").expect("e1").mtu = Some(1400);
    }

    let mut snap1 = NetworkSnapshot::new().with_layer1(l1.clone());
    for (k, v) in &devices {
        snap1 = snap1.with_device(k, v.clone());
    }
    let dp1 = Dataplane::from_snapshot_lazy(&snap1);

    // Candidate snapshot with modified static routes for DifferentialRoutesQuestion prefix + protocol filters
    let mut devices2 = devices.clone();
    devices2
        .get_mut("r1")
        .expect("r1")
        .neutral
        .routing_mut()
        .static_routes
        .clear();
    let mut snap2 = NetworkSnapshot::new().with_layer1(l1);
    for (k, v) in &devices2 {
        snap2 = snap2.with_device(k, v.clone());
    }
    let dp2 = Dataplane::from_snapshot_lazy(&snap2);

    for pfx_str in [
        "203.0.113.1/32",
        "203.0.113.2/32",
        "203.0.113.3/32",
        "203.0.113.4/32",
        "10.0.12.0/30",
    ] {
        let pfx: hier_config_ir::IpPrefix = pfx_str.parse().expect("pfx");
        let _ = DifferentialRoutesQuestion::new()
            .with_prefix(pfx)
            .execute(&dp1, &dp2);
        let _ = DifferentialRoutesQuestion::new()
            .with_prefix(pfx)
            .with_protocols(vec![RouteProtocol::Static])
            .execute(&dp1, &dp2);
    }

    // Management, telemetry, vendor extensions
    let mgmt_tbl = ManagementPostureQuestion::new().evaluate(&snap1);
    assert!(!mgmt_tbl.is_empty());
    let tel_tbl = TelemetryAndFlowQuestion::new().evaluate(&snap1);
    assert!(tel_tbl.len() >= 5);
    let _ = VendorExtensionsQuestion::new().evaluate(&snap1);

    // Routing sessions & BFD resiliency scanner
    let _ = BgpSessionCompatibilityQuestion::new().execute(&dp1);
    let _ = OspfSessionCompatibilityQuestion::new().execute(&dp1);
    let _ = ResiliencyScannerQuestion::new()
        .with_recovery_policy(RecoverySloPolicy::new("bfd-slo", 200, 500))
        .execute(&dp1);
}

#[test]
fn b90_bidir_return_guided_policy_free_ecmp_and_resiliency_lag() {
    use hier_config_auditors::{
        ControlPlaneSecurityQuestion, ResiliencyProbeFlow, ResiliencyScannerQuestion,
    };
    use hier_config_questions::{
        BidirectionalReachabilityQuestion, EndpointSelector, MultipathConsistencyQuestion,
        NetworkAuditSuite,
    };
    use hier_config_symbolic::PortRange as HsPortRange;

    let make_ospf = |rid: Ipv4Addr| {
        let mut o = OspfProcess::new("1");
        o.router_id = Some(rid);
        o.networks.push(OspfNetwork {
            prefix: "10.0.0.0/8".parse().expect("net"),
            area: 0,
        });
        o
    };

    // Policy-free 4-node diamond (p_src -> {p_m1, p_m2} -> p_dst) + 2-member LAG on p_src
    // so MultipathConsistencyQuestion hits `all_ecmp_policy_free` (`ecmp_reconvergence_node` + `SharedEcmpV4ScanResult`),
    // and ResiliencyScannerQuestion hits LAG degraded capacity + failover path bottleneck!
    let mut p_src = NeutralConfig::new().with_hostname("p_src");
    p_src.interfaces.insert(
        "TenGigabitEthernet0/0".into(),
        NeutralInterface::new("TenGigabitEthernet0/0")
            .with_ipv4_address("10.0.1.1/30".parse().expect("ip")),
    );
    p_src.interfaces.insert(
        "TenGigabitEthernet0/1".into(),
        NeutralInterface::new("TenGigabitEthernet0/1")
            .with_ipv4_address("10.0.2.1/30".parse().expect("ip")),
    );
    let mut lag_m1 = NeutralInterface::new("TenGigabitEthernet0/10");
    lag_m1.bundle_id = Some(Box::new("Port-Channel1".into()));
    p_src
        .interfaces
        .insert("TenGigabitEthernet0/10".into(), lag_m1);
    let mut lag_m2 = NeutralInterface::new("TenGigabitEthernet0/11");
    lag_m2.bundle_id = Some(Box::new("Port-Channel1".into()));
    p_src
        .interfaces
        .insert("TenGigabitEthernet0/11".into(), lag_m2);
    p_src.interfaces.insert(
        "Vlan40".into(),
        NeutralInterface::new("Vlan40").with_ipv4_address("10.40.0.1/24".parse().expect("ip")),
    );
    p_src
        .routing_mut()
        .ospf_processes
        .push(make_ospf(Ipv4Addr::new(10, 0, 0, 1)));

    let mut p_m1 = NeutralConfig::new().with_hostname("p_m1");
    p_m1.interfaces.insert(
        "TenGigabitEthernet0/0".into(),
        NeutralInterface::new("TenGigabitEthernet0/0")
            .with_ipv4_address("10.0.1.2/30".parse().expect("ip")),
    );
    p_m1.interfaces.insert(
        "TenGigabitEthernet0/1".into(),
        NeutralInterface::new("TenGigabitEthernet0/1")
            .with_ipv4_address("10.0.3.1/30".parse().expect("ip")),
    );
    p_m1.routing_mut()
        .ospf_processes
        .push(make_ospf(Ipv4Addr::new(10, 0, 0, 2)));

    let mut p_m2 = NeutralConfig::new().with_hostname("p_m2");
    p_m2.interfaces.insert(
        "TenGigabitEthernet0/0".into(),
        NeutralInterface::new("TenGigabitEthernet0/0")
            .with_ipv4_address("10.0.2.2/30".parse().expect("ip")),
    );
    p_m2.interfaces.insert(
        "TenGigabitEthernet0/1".into(),
        NeutralInterface::new("TenGigabitEthernet0/1")
            .with_ipv4_address("10.0.4.1/30".parse().expect("ip")),
    );
    p_m2.routing_mut()
        .ospf_processes
        .push(make_ospf(Ipv4Addr::new(10, 0, 0, 3)));

    let mut p_dst = NeutralConfig::new().with_hostname("p_dst");
    p_dst.interfaces.insert(
        "TenGigabitEthernet0/0".into(),
        NeutralInterface::new("TenGigabitEthernet0/0")
            .with_ipv4_address("10.0.3.2/30".parse().expect("ip")),
    );
    p_dst.interfaces.insert(
        "TenGigabitEthernet0/1".into(),
        NeutralInterface::new("TenGigabitEthernet0/1")
            .with_ipv4_address("10.0.4.2/30".parse().expect("ip")),
    );
    p_dst.interfaces.insert(
        "Vlan50".into(),
        NeutralInterface::new("Vlan50").with_ipv4_address("10.50.0.1/24".parse().expect("ip")),
    );
    p_dst
        .routing_mut()
        .ospf_processes
        .push(make_ospf(Ipv4Addr::new(10, 0, 0, 4)));

    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("p_src", "TenGigabitEthernet0/0"),
        NodeInterface::new("p_m1", "TenGigabitEthernet0/0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("p_src", "TenGigabitEthernet0/1"),
        NodeInterface::new("p_m2", "TenGigabitEthernet0/0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("p_m1", "TenGigabitEthernet0/1"),
        NodeInterface::new("p_dst", "TenGigabitEthernet0/0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("p_m2", "TenGigabitEthernet0/1"),
        NodeInterface::new("p_dst", "TenGigabitEthernet0/1"),
    );

    let snap = NetworkSnapshot::new()
        .with_layer1(l1.clone())
        .with_device("p_src", NeutralDeviceConfig::from_model(p_src))
        .with_device("p_m1", NeutralDeviceConfig::from_model(p_m1))
        .with_device("p_m2", NeutralDeviceConfig::from_model(p_m2))
        .with_device("p_dst", NeutralDeviceConfig::from_model(p_dst.clone()));
    let dp = Dataplane::from_snapshot_lazy(&snap);

    // 1. Policy-free diamond ECMP -> hits `all_ecmp_policy_free` (`ecmp_reconvergence_node`)
    let mp = MultipathConsistencyQuestion::new()
        .execute(&dp)
        .expect("policy-free multipath");
    assert!(mp.is_empty());

    // 2. ResiliencyScannerQuestion with min_post_failover_bandwidth_bps = 20 Gbps -> hits LAG & failover bottleneck
    let probe = ResiliencyProbeFlow::new(
        StartLocation::node_vrf("p_src", "default"),
        Packet::tcp("10.40.0.1", "10.50.0.1", 443)
            .expect("pkt")
            .into_flow(),
    );
    let res_issues = ResiliencyScannerQuestion::new()
        .with_probe_flow(probe)
        .with_min_bandwidth_bps(20_000_000_000)
        .execute(&dp);
    assert!(!res_issues.is_empty());
    let _ = ControlPlaneSecurityQuestion::new().execute(&snap);

    // 3. BidirectionalReachabilityQuestion with `require_return_success(true)` AND `require_return_success(false)`
    //    on a snapshot where p_dst blocks TCP 443 return but allows UDP/ICMP/TCP 80 return!
    let mut p_dst_ret = p_dst;
    let mut deny_ret = AclEntry::new(AclAction::Deny);
    deny_ret.protocol = IpProtocol::Tcp;
    deny_ret.dst_prefix = Some("10.40.0.0/24".parse().expect("dst"));
    deny_ret.src_ports = vec![PortRange::single(443)];
    p_dst_ret.security_mut().ipv4_acls.insert(
        "RET_BLOCK",
        build_acl("RET_BLOCK", vec![deny_ret, build_permit_any_line()]),
    );
    p_dst_ret
        .interfaces
        .get_mut("TenGigabitEthernet0/0")
        .expect("e0")
        .security_mut()
        .egress_ipv4_acl = Some("RET_BLOCK".into());
    p_dst_ret
        .interfaces
        .get_mut("TenGigabitEthernet0/1")
        .expect("e1")
        .security_mut()
        .egress_ipv4_acl = Some("RET_BLOCK".into());

    let mut snap_ret = snap.clone();
    snap_ret = snap_ret.with_device("p_dst", NeutralDeviceConfig::from_model(p_dst_ret));
    let dp_ret = Dataplane::from_snapshot_lazy(&snap_ret);

    // `require_return_success(false)` forces `find_return_guided_witness(..., false)` + `carve_witness_class`
    let _bidir_iface = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::interface("p_src", "Vlan40"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 50, 0, 1), 32).expect("d")),
        )
        .execute(&dp_ret)
        .expect("bidir iface");

    let _bidir_false = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("p_src", "default"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 40, 0, 1), 32).expect("s"))
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 50, 0, 1), 32).expect("d")),
        )
        .with_require_return_success(false)
        .execute(&dp_ret)
        .expect("bidir false");

    // `require_return_success(true)` with TCP 443 + TCP 80 range forces `find_return_guided_witness(..., true)`
    let bidir_true = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("p_src", "default"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(6)
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 50, 0, 1), 32).expect("d"))
                .with_dst_port(HsPortRange::new(80, 443).expect("pr")),
        )
        .with_require_return_success(true)
        .execute(&dp_ret)
        .expect("bidir true");
    assert!(!bidir_true.is_empty());

    // 4. NetworkAuditSuite builder helpers + `require_all_headers: true` partial-failure counterexample
    let (devices, l1_base) = build_neutral_fleet();
    let mut base_snap = NetworkSnapshot::new().with_layer1(l1_base);
    for (k, v) in devices {
        base_snap = base_snap.with_device(k, v);
    }
    let base_dp = Dataplane::from_snapshot_lazy(&base_snap);
    let suite = NetworkAuditSuite::new()
        .assert_network_can_reach(
            "partial_all_headers_fail",
            EndpointSelector::device("r1"),
            EndpointSelector::device("r3"),
            Some(
                HeaderConstraint::ipv4()
                    .with_ip_protocol(6)
                    .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 1), 32).expect("d")),
            ),
            true,
        )
        .assert_network_cannot_reach(
            "cannot_reach_22",
            EndpointSelector::device("r1"),
            EndpointSelector::device("r3"),
            Some(
                HeaderConstraint::ipv4()
                    .with_ip_protocol(6)
                    .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 1), 32).expect("d"))
                    .with_dst_port(HsPortRange::single(22)),
            ),
        )
        .assert_bgp_adjacency("bgp_ok", "r1", "r2", Some((65001, 65002)))
        .assert_ospf_adjacency("ospf_ok", "r1", "r2", Some(0))
        .assert_no_forwarding_loops("no_loops")
        .assert_no_shadowed_acls("no_shadowed")
        .assert_zero_undefined_references("no_undef");
    let rep = suite.evaluate(&base_snap, &base_dp);
    assert!(!rep.all_passed());
    assert!(rep.passed_count > 0);
    assert!(rep.failed_count > 0);
}

#[test]
fn b90_specifiers_and_domain_assertions_deep() {
    use hier_config_questions::{
        assert_qos_class, assert_stateful_bidirectional_reachability, assert_stp_port_state,
        assert_stp_root_bridge, assert_traffic_traverses_nfv, assert_vip_reaches_backends,
    };
    use hier_config_questions_core::{
        ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion,
        ResolveIpSpecifierQuestion, ResolveIpsOfLocationSpecifierQuestion,
        ResolveLocationSpecifierQuestion, ResolveNodeSpecifierQuestion, parse_specifier,
    };

    let (devices, l1) = build_neutral_fleet();
    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    for (k, v) in devices {
        snap = snap.with_device(k, v);
    }
    let dp = Dataplane::from_snapshot_lazy(&snap);

    // Specifier grammar edge cases: valid & error paths across all 6 resolve questions
    for expr in [
        "\"r1\"",
        "r1, r2 \\ r2",
        "(r1, r2, r3) & /r[12]/",
        "@vrf(default)",
        "@enter(r1[Ethernet0])",
        "@in(EDGE_OUT)",
        "@out(EDGE_OUT)",
        "r1[Ethernet*]",
        "2001:db8::/32",
        "2001:db8::1",
        "10.10.1.1",
        "10.10.1.0/24, 10.20.2.0/24 \\ 10.20.2.1",
    ] {
        let _ = parse_specifier(expr);
        let _ = ResolveNodeSpecifierQuestion::new(expr).execute(&snap);
        let _ = ResolveInterfaceSpecifierQuestion::new(expr).execute(&snap);
        let _ = ResolveFilterSpecifierQuestion::new(expr).execute(&snap);
        let _ = ResolveIpSpecifierQuestion::new(expr).execute(&snap);
        let _ = ResolveLocationSpecifierQuestion::new(expr).execute(&snap);
        let _ = ResolveIpsOfLocationSpecifierQuestion::new(expr).execute(&snap);
    }
    for bad in ["r1[", "@unknown(x)", "r1 &", ", r1"] {
        assert!(parse_specifier(bad).is_err(), "expected error for {bad:?}");
    }

    // Domain assertion helpers (exercise both pass/fail diagnostic formatting paths!)
    let flow443 = Packet::tcp("10.10.1.1", "10.20.2.1", 443)
        .expect("pkt")
        .into_flow();
    let _ = assert_stateful_bidirectional_reachability(
        &dp,
        &StartLocation::node_vrf("r1", "default"),
        flow443,
    );
    let qos_tbl =
        hier_config_questions::LinuxTcQosQuestion::new("r1", "Ethernet0", flow443).execute(&dp);
    let _ = assert_qos_class(&qos_tbl, Some("1:10"), Some(1), 1000);
    let _ = assert_vip_reaches_backends(
        &dp,
        &StartLocation::node_vrf("r1", "default"),
        flow443,
        &[IpAddr::V4(Ipv4Addr::new(10, 20, 2, 1))],
    );
    let _ = assert_traffic_traverses_nfv(
        &dp,
        &StartLocation::node_vrf("r1", "default"),
        flow443,
        "fw1",
    );
    let stp_tbl = hier_config_questions::StpTopologyQuestion::new().execute(&snap);
    let _ = assert_stp_root_bridge(&stp_tbl, 1, "r1");
    let _ = assert_stp_port_state(
        &stp_tbl,
        1,
        "r1",
        "Ethernet0",
        hier_config_topology::StpPortRole::Root,
    );
}

#[test]
fn b90_targeted_deep_blocks() {
    use hier_config_ir::{TunnelConfig, TunnelMode};
    use hier_config_questions::{
        BidirectionalReachabilityQuestion, EndpointSelector, FileParseStatusQuestion,
        IpsecSessionStatusQuestion, LazySnapshot, Network, NetworkAuditSuite,
        OspfSessionCompatibilityQuestion, OutliersQuestion, PolicyPathQuestion,
    };
    use hier_config_questions_core::{
        ResolveNodeSpecifierQuestion, TestFiltersQuestion, parse_specifier,
    };
    use hier_config_topology::{HostEndpoint, SnapshotFileParseStatus};

    // 1. TestFiltersQuestion::validate_header_constraint (all 4 branches!)
    let hc_no_ports = HeaderConstraint::ipv4();
    assert!(TestFiltersQuestion::validate_header_constraint(&hc_no_ports).is_ok());
    let hc_ports_no_proto =
        HeaderConstraint::ipv4().with_dst_port(hier_config_symbolic::PortRange::single(443));
    assert!(TestFiltersQuestion::validate_header_constraint(&hc_ports_no_proto).is_err());
    let hc_ports_icmp = HeaderConstraint::ipv4()
        .with_ip_protocol(1)
        .with_dst_port(hier_config_symbolic::PortRange::single(443));
    assert!(TestFiltersQuestion::validate_header_constraint(&hc_ports_icmp).is_err());
    let hc_ports_tcp = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_port(hier_config_symbolic::PortRange::single(443));
    assert!(TestFiltersQuestion::validate_header_constraint(&hc_ports_tcp).is_ok());

    // 2. Specifier regex escape classes (\d, \D, \w, \W, \s, \S, \.)
    for pat in [
        r"/^r\d+$/",
        r"/^\D+\d$/",
        r"/^\w+$/",
        r"/^\S+$/",
        r"/^r\d\W?$/",
        r"/^r\s*\d\.?$/",
    ] {
        let _ = parse_specifier(pat).expect("regex escape parse");
    }

    // 3. Build snapshot with:
    //    - HostEndpoint (IPv4 + IPv6) for audit.rs L1798, analysis_questions.rs L2892, introspection OutliersQuestion L1655
    //    - SnapshotFileParseStatus for FileParseStatusQuestion L235
    //    - 4 IPsec tunnel mismatch pairs for IpsecSessionStatusQuestion L1269-1299
    //    - OSPF subnet mask mismatch for routing_sessions.rs L749-768
    let (mut devices, mut l1) = build_neutral_fleet();

    // Add 4 tunnel interfaces on r1 & r2 covering shutdown, non-ipsec, psk mismatch, phase2 mismatch
    {
        let make_tun = |name: &str,
                        src: Ipv4Addr,
                        dst: Ipv4Addr,
                        mode: TunnelMode,
                        psk: Option<&str>,
                        enabled: Option<bool>| {
            let mut iface = NeutralInterface::new(name);
            iface.enabled = enabled;
            iface.tunnel = Some(Box::new(TunnelConfig {
                mode: Some(mode),
                source_ip: Some(IpAddr::V4(src)),
                destination_ip: Some(IpAddr::V4(dst)),
                tunnel_key: None,
                pre_shared_key: psk.map(hier_config_ir::SecretValue::from),
                ipsec_profile: None,
            }));
            iface
        };
        {
            let r1 = &mut devices.get_mut("r1").expect("r1").neutral;
            r1.interfaces.insert(
                "Tunnel1".into(),
                make_tun(
                    "Tunnel1",
                    Ipv4Addr::new(10, 1, 1, 1),
                    Ipv4Addr::new(10, 2, 2, 2),
                    TunnelMode::IpsecIpv4,
                    Some("secret"),
                    Some(true),
                ),
            );
            r1.interfaces.insert(
                "Tunnel2".into(),
                make_tun(
                    "Tunnel2",
                    Ipv4Addr::new(10, 1, 1, 2),
                    Ipv4Addr::new(10, 2, 2, 3),
                    TunnelMode::IpsecIpv4,
                    Some("secret"),
                    Some(true),
                ),
            );
            r1.interfaces.insert(
                "Tunnel3".into(),
                make_tun(
                    "Tunnel3",
                    Ipv4Addr::new(10, 1, 1, 3),
                    Ipv4Addr::new(10, 2, 2, 4),
                    TunnelMode::IpsecIpv4,
                    Some("psk-a"),
                    Some(true),
                ),
            );
            r1.interfaces.insert(
                "Ethernet9".into(),
                NeutralInterface::new("Ethernet9")
                    .with_ipv4_address("10.0.99.1/30".parse().expect("m1")),
            );
        }
        {
            let r2 = &mut devices.get_mut("r2").expect("r2").neutral;
            r2.interfaces.insert(
                "Tunnel1".into(),
                make_tun(
                    "Tunnel1",
                    Ipv4Addr::new(10, 2, 2, 2),
                    Ipv4Addr::new(10, 1, 1, 1),
                    TunnelMode::IpsecIpv4,
                    Some("secret"),
                    Some(false),
                ),
            );
            r2.interfaces.insert(
                "Tunnel2".into(),
                make_tun(
                    "Tunnel2",
                    Ipv4Addr::new(10, 2, 2, 3),
                    Ipv4Addr::new(10, 1, 1, 2),
                    TunnelMode::GreIpv6,
                    None,
                    Some(true),
                ),
            );
            r2.interfaces.insert(
                "Tunnel3".into(),
                make_tun(
                    "Tunnel3",
                    Ipv4Addr::new(10, 2, 2, 4),
                    Ipv4Addr::new(10, 1, 1, 3),
                    TunnelMode::IpsecIpv4,
                    Some("psk-b"),
                    Some(true),
                ),
            );
            r2.interfaces.insert(
                "Ethernet9".into(),
                NeutralInterface::new("Ethernet9")
                    .with_ipv4_address("10.0.99.2/29".parse().expect("m2")),
            );
        }
        l1.add_bidirectional_edge(
            NodeInterface::new("r1", "Ethernet9"),
            NodeInterface::new("r2", "Ethernet9"),
        );
    }

    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    for (k, v) in devices {
        snap = snap.with_device(k, v);
    }
    snap.record_file_parse_status(SnapshotFileParseStatus {
        file_name: "r1.json".into(),
        status: "PASSED".into(),
        file_format: "NEUTRAL".into(),
        nodes: vec!["r1".into()],
        error_message: None,
    });
    let mut host = HostEndpoint::new("host1", "eth0");
    host.ipv4_addresses
        .push("10.10.1.50/24".parse().expect("h4"));
    host.ipv6_addresses
        .push("2001:db8:10::50/64".parse().expect("h6"));
    host.gateway_ipv4 = Some(Ipv4Addr::new(10, 10, 1, 1));
    snap = snap.with_host(host);

    let dp = Dataplane::from_snapshot_lazy(&snap);

    // Execute targeted questions
    let _ = IpsecSessionStatusQuestion::new().execute(&dp);
    let _ = FileParseStatusQuestion::new().execute(&snap);
    let _ = FileParseStatusQuestion::new()
        .with_nodes(vec!["r1".into()])
        .execute(&snap);
    let _ = OspfSessionCompatibilityQuestion::new().execute(&dp);
    let _ = ResolveNodeSpecifierQuestion::new(r"/^r\d+$/").execute(&snap);

    let mut out_q = OutliersQuestion::new();
    out_q.hypothesis = Some("sameName".into());
    let _ = out_q.execute(&snap);

    // BidirectionalReachability with StartLocation::Interface on Vlan10 (which has HostEndpoint!)
    let _ = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::interface("r1", "Vlan10"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 1), 32).expect("d")),
        )
        .execute(&dp)
        .expect("bidir host iface");

    // Audit suite with network selector matching HostEndpoint
    let host_audit = NetworkAuditSuite::new()
        .assert_network_can_reach(
            "host_net_to_r3",
            EndpointSelector::parse_network("10.10.1.0/24").expect("net"),
            EndpointSelector::device("r3"),
            None,
            false,
        )
        .evaluate(&snap, &dp);
    assert!(!host_audit.findings.is_empty());

    // PolicyPathReport::to_answer_table() on both normal path and empty-hop path (unknown node)
    let flow = Packet::tcp("10.10.1.1", "10.20.2.1", 443)
        .expect("pkt")
        .into_flow();
    let pp_ok =
        PolicyPathQuestion::new(StartLocation::node_vrf("r1", "default"), flow).execute(&dp);
    let _ = pp_ok.to_answer_table();
    let pp_empty =
        PolicyPathQuestion::new(StartLocation::node_vrf("no_such_node", "default"), flow)
            .execute(&dp);
    let _ = pp_empty.to_answer_table();

    // Zero-codec LazySnapshot / Network directory & file error/empty paths
    let empty_dir = std::env::temp_dir().join("hier_config_b90_empty_neutral_dir");
    let _ = std::fs::create_dir_all(&empty_dir);
    let _ = LazySnapshot::from_dir(&empty_dir).expect("empty dir");
    let _ = Network::open(&empty_dir).expect("open empty dir");
    assert!(LazySnapshot::from_dir(std::path::Path::new("/nonexistent_b90_path_xyz")).is_err());
    assert!(Network::open("/nonexistent_b90_path_xyz").is_err());
    let _ = LazySnapshot::from_files(&[]).expect("empty files");
    let _ = Network::from_files(&[]).expect("net empty files");
    assert!(LazySnapshot::from_files(&[std::path::PathBuf::from("/")]).is_err());
    let _ = std::fs::remove_dir_all(&empty_dir);
}

#[test]
fn audit_taxonomy_and_operator_assertions_behavioral() {
    use hier_config_auditors::{RecoverySloPolicy, ResiliencyIssueKind};
    use hier_config_ir::{
        DeviceRole, IsisLevel, PbrEntry, PbrPolicy, PrefixList, PrefixListEntry, SecurityZone,
        TransparentBridgeChain, VrfConfig, ZonePolicyRule,
    };
    use hier_config_questions::audit::NamedAssertion;
    use hier_config_questions::{AdjacencyProtocol, EndpointSelector};

    let mk_if = |name: &str, cidr: &str| {
        let mut iface = NeutralInterface::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(cidr.parse().expect("v4"));
        iface
    };
    let mk_static = |pfx: &str, nh: &str, track: Option<u32>| {
        let mut sr = StaticRoute::new(
            pfx.parse().expect("pfx"),
            StaticRouteNextHop::Ip {
                address: nh.parse().expect("nh"),
            },
        );
        sr.track_id = track;
        sr
    };

    // 1. Default metadata coverage across all 17 NetworkAssertion variants + NamedAssertion overrides
    let ep = EndpointSelector::parse_network("10.10.1.0/24").expect("ep");
    let variants = [
        NetworkAssertion::NetworkCanReach {
            src: ep.clone(),
            dst: ep.clone(),
            headers: None,
            require_all_headers: false,
        },
        NetworkAssertion::BidirectionalReachability {
            src: ep.clone(),
            dst: ep.clone(),
            headers: None,
        },
        NetworkAssertion::NetworkCannotReach {
            src: ep.clone(),
            dst: ep.clone(),
            headers: None,
        },
        NetworkAssertion::WaypointRequired {
            src: ep.clone(),
            dst: ep.clone(),
            waypoints: vec!["fw1".into()],
            headers: None,
        },
        NetworkAssertion::NoShadowedAcls,
        NetworkAssertion::ZeroControlPlaneSecurityIssues { nodes: Vec::new() },
        NetworkAssertion::BgpAdjacency {
            device_a: "a".into(),
            device_b: "b".into(),
            expected_as_pair: None,
        },
        NetworkAssertion::OspfAdjacency {
            device_a: "a".into(),
            device_b: "b".into(),
            expected_area: None,
        },
        NetworkAssertion::IsisAdjacency {
            device_a: "a".into(),
            device_b: "b".into(),
            expected_level: Some(IsisLevel::Level2),
        },
        NetworkAssertion::L3Adjacency {
            device_a: "a".into(),
            device_b: "b".into(),
        },
        NetworkAssertion::NoProtocolAdjacency {
            protocol: AdjacencyProtocol::Bgp,
            device_a: "a".into(),
            device_b: "b".into(),
        },
        NetworkAssertion::NoProtocolAdjacency {
            protocol: AdjacencyProtocol::Ospf,
            device_a: "a".into(),
            device_b: "b".into(),
        },
        NetworkAssertion::NoForwardingLoops,
        NetworkAssertion::RouteLeakContained {
            peer_node: "a".into(),
            leaked_prefix: None,
        },
        NetworkAssertion::NoConnectivityRegression {
            protected_flows: Vec::new(),
        },
        NetworkAssertion::ZeroResiliencyIssues {
            nodes: Vec::new(),
            kinds: Vec::new(),
            recovery_slos: Vec::new(),
        },
        NetworkAssertion::MultipathConsistency {
            src: ep.clone(),
            dst: ep,
            headers: None,
        },
        NetworkAssertion::ZeroUndefinedReferences,
    ];
    for v in &variants {
        let (cat, sev, tags) = v.default_metadata();
        assert!(!cat.is_empty() && !sev.is_empty() && !tags.is_empty());
    }

    // 2. Build vendor-neutral topology with:
    //    client (10.10.1.10/24) -> r_ing (PBR TCP/443 -> fw1, default -> r_bypass) -> server (10.20.2.10/32)
    //    plus an inline transparent NFV bridge `nfv1` on r_bypass -> server!
    let mut client = NeutralConfig::new().with_hostname("client");
    client.system.device_role = Some(DeviceRole::LinuxHost);
    client
        .interfaces
        .insert("eth0".into(), mk_if("eth0", "10.10.1.10/24"));
    client
        .routing_mut()
        .static_routes
        .push(mk_static("0.0.0.0/0", "10.10.1.1", Some(1)));

    let mut r_ing = NeutralConfig::new().with_hostname("r_ing");
    r_ing.management_mut().copp.host_protect_acl_v4 = Some("COPP_OK".into());
    r_ing.security_mut().ipv4_acls.insert(
        "COPP_OK",
        build_acl("COPP_OK", vec![AclEntry::new(AclAction::Permit)]),
    );
    r_ing.security_mut().ipv4_acls.insert(
        "MATCH_443",
        build_acl(
            "MATCH_443",
            vec![build_permit_tcp_line("10.20.2.0/24", 443)],
        ),
    );
    let pbr_entry = PbrEntry {
        sequence: Some(10),
        match_acl: Some("MATCH_443".into()),
        set_next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2))),
        ..PbrEntry::default()
    };
    r_ing.overlays_mut().pbr_policies.insert(
        "STEER_443".into(),
        PbrPolicy {
            name: "STEER_443".into(),
            entries: vec![pbr_entry],
        },
    );
    let mut r_ing_lan = mk_if("Ethernet1", "10.10.1.1/24");
    r_ing_lan.security_mut().pbr_policy = Some("STEER_443".into());
    r_ing.interfaces.insert("Ethernet1".into(), r_ing_lan);
    r_ing
        .interfaces
        .insert("Ethernet2".into(), mk_if("Ethernet2", "10.0.1.1/30"));
    r_ing
        .interfaces
        .insert("Ethernet3".into(), mk_if("Ethernet3", "10.0.2.1/30"));
    r_ing
        .routing_mut()
        .static_routes
        .push(mk_static("10.20.2.0/24", "10.0.2.2", Some(1)));

    // Stateful zone firewall `fw1` permitting TRUST -> DMZ TCP/443 (stateful=true) and TCP/8443 (return blocked at server)
    let mut fw1 = NeutralConfig::new().with_hostname("fw1");
    fw1.management_mut().copp.host_protect_acl_v4 = Some("COPP_FW".into());
    fw1.security_mut().ipv4_acls.insert(
        "COPP_FW",
        build_acl("COPP_FW", vec![AclEntry::new(AclAction::Permit)]),
    );
    fw1.interfaces
        .insert("Ethernet1".into(), mk_if("Ethernet1", "10.0.1.2/30"));
    fw1.interfaces
        .insert("Ethernet2".into(), mk_if("Ethernet2", "10.0.3.1/30"));
    fw1.security_mut().security_zones.insert(
        "TRUST".into(),
        SecurityZone::new("TRUST").with_interface("Ethernet1"),
    );
    fw1.security_mut().security_zones.insert(
        "DMZ".into(),
        SecurityZone::new("DMZ").with_interface("Ethernet2"),
    );
    let mut allow_https = ZonePolicyRule::new("ALLOW_HTTPS", AclAction::Permit)
        .with_src_zone("TRUST")
        .with_dst_zone("DMZ");
    allow_https.extras_mut().ip_protocols = vec![IpProtocol::Tcp];
    allow_https.extras_mut().dst_ports = vec![PortRange::single(443), PortRange::single(8443)];
    allow_https.stateful = true;
    let deny_rest = ZonePolicyRule::new("DENY_ALL", AclAction::Deny)
        .with_src_zone("TRUST")
        .with_dst_zone("DMZ");
    let deny_unsolicited = ZonePolicyRule::new("DENY_DMZ_INIT", AclAction::Deny)
        .with_src_zone("DMZ")
        .with_dst_zone("TRUST");
    fw1.security_mut().zone_policies.extend([
        std::sync::Arc::new(allow_https),
        std::sync::Arc::new(deny_rest),
        std::sync::Arc::new(deny_unsolicited),
    ]);
    fw1.routing_mut()
        .static_routes
        .push(mk_static("10.10.1.0/24", "10.0.1.1", Some(1)));
    fw1.routing_mut()
        .static_routes
        .push(mk_static("10.20.2.0/24", "10.0.3.2", Some(1)));

    // Bypass router `r_bypass` (untracked static route for ResiliencyScanner fail case!)
    let mut r_bypass = NeutralConfig::new().with_hostname("r_bypass");
    r_bypass
        .interfaces
        .insert("Ethernet1".into(), mk_if("Ethernet1", "10.0.2.2/30"));
    r_bypass
        .interfaces
        .insert("Ethernet2".into(), mk_if("Ethernet2", "10.0.4.1/30"));
    r_bypass
        .routing_mut()
        .static_routes
        .push(mk_static("10.10.1.0/24", "10.0.2.1", None));
    r_bypass
        .routing_mut()
        .static_routes
        .push(mk_static("10.20.2.0/24", "10.0.4.2", None));

    // Inline transparent NFV bridge `nfv1` between r_bypass[Ethernet2] and server[eth1]
    let mut nfv1 = NeutralConfig::new().with_hostname("nfv1");
    let mut nfv_e1 = NeutralInterface::new("eth1");
    let mut nfv_e2 = NeutralInterface::new("eth2");
    nfv_e1.enabled = Some(true);
    nfv_e2.enabled = Some(true);
    nfv1.interfaces.insert("eth1".into(), nfv_e1);
    nfv1.interfaces.insert("eth2".into(), nfv_e2);
    nfv1.switching_mut()
        .transparent_bridges
        .push(TransparentBridgeChain::new("NFV_WIRE", "eth1", "eth2"));

    // Server: routes return traffic via fw1 (`10.0.3.1`), except blocks return from port 8443 via egress ACL!
    let mut server = NeutralConfig::new().with_hostname("server");
    server.system.device_role = Some(DeviceRole::LinuxHost);
    let mut srv_fw_if = mk_if("eth0", "10.0.3.2/30");
    srv_fw_if.security_mut().egress_ipv4_acl = Some("BLOCK_RET_8443".into());
    let mut deny_8443_src = AclEntry::new(AclAction::Deny);
    deny_8443_src.protocol = IpProtocol::Tcp;
    deny_8443_src.src_ports = vec![PortRange::single(8443)];
    server.security_mut().ipv4_acls.insert(
        "BLOCK_RET_8443",
        build_acl(
            "BLOCK_RET_8443",
            vec![deny_8443_src, AclEntry::new(AclAction::Permit)],
        ),
    );
    server.interfaces.insert("eth0".into(), srv_fw_if);
    server
        .interfaces
        .insert("eth1".into(), mk_if("eth1", "10.0.4.2/30"));
    server
        .interfaces
        .insert("lo".into(), mk_if("lo", "10.20.2.10/32"));
    server
        .routing_mut()
        .static_routes
        .push(mk_static("10.10.1.0/24", "10.0.3.1", Some(1)));

    // BGP edge routers: `edge_clean` (default VRF bogon-filtered), `edge_vrf` (named VRF CORP bogon-filtered), `edge_open` (unfiltered)
    let build_bogon_policy = || {
        let pl = PrefixList {
            name: "PL_BOGONS".into(),
            entries: vec![
                PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Deny,
                    prefix: "10.0.0.0/8".parse().expect("p"),
                    min_prefix_len: Some(8),
                    max_prefix_len: Some(32),
                },
                PrefixListEntry {
                    sequence: Some(20),
                    action: AclAction::Deny,
                    prefix: "0.0.0.0/0".parse().expect("p"),
                    min_prefix_len: None,
                    max_prefix_len: None,
                },
                PrefixListEntry {
                    sequence: Some(30),
                    action: AclAction::Permit,
                    prefix: "0.0.0.0/0".parse().expect("p"),
                    min_prefix_len: Some(1),
                    max_prefix_len: Some(32),
                },
            ],
        };
        let mut permit_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        permit_stmt.sequence = Some(10);
        permit_stmt.match_prefix_lists = vec!["PL_BOGONS".into()];
        let mut deny_stmt = RoutePolicyStatement::new(RoutePolicyAction::Deny);
        deny_stmt.sequence = Some(20);
        let rp = RoutePolicy {
            name: "FILTER_BOGONS_IN".into(),
            statements: vec![permit_stmt, deny_stmt],
        };
        (pl, rp)
    };

    let mut edge_clean = NeutralConfig::new().with_hostname("edge_clean");
    edge_clean
        .interfaces
        .insert("Ethernet1".into(), mk_if("Ethernet1", "203.0.113.1/30"));
    let (pl_c, rp_c) = build_bogon_policy();
    edge_clean
        .policy_mut()
        .prefix_lists
        .insert("PL_BOGONS", pl_c);
    edge_clean
        .policy_mut()
        .route_policies
        .insert("FILTER_BOGONS_IN", rp_c);
    let mut bgp_c = BgpProcess::new(65100);
    let mut nbr_c = BgpNeighbor::new("203.0.113.2".parse().expect("ip"));
    nbr_c.remote_as = Some(64555);
    nbr_c.import_policy = Some("FILTER_BOGONS_IN".into());
    bgp_c.neighbors.insert(nbr_c.peer_ip, nbr_c);
    edge_clean.routing_mut().bgp_processes.push(bgp_c);

    let mut edge_vrf = NeutralConfig::new().with_hostname("edge_vrf");
    edge_vrf.vrfs.insert("CORP".into(), VrfConfig::new("CORP"));
    let mut ev_if = mk_if("Ethernet1", "198.51.100.1/30");
    ev_if.l3_mut().vrf = Some("CORP".into());
    edge_vrf.interfaces.insert("Ethernet1".into(), ev_if);
    let (pl_v, rp_v) = build_bogon_policy();
    edge_vrf.policy_mut().prefix_lists.insert("PL_BOGONS", pl_v);
    edge_vrf
        .policy_mut()
        .route_policies
        .insert("FILTER_BOGONS_IN", rp_v);
    let mut bgp_v = BgpProcess::new(65101);
    bgp_v.vrf = "CORP".into();
    let mut nbr_v = BgpNeighbor::new("198.51.100.2".parse().expect("ip"));
    nbr_v.remote_as = Some(64555);
    nbr_v.import_policy = Some("FILTER_BOGONS_IN".into());
    bgp_v.neighbors.insert(nbr_v.peer_ip, nbr_v);
    edge_vrf.routing_mut().bgp_processes.push(bgp_v);

    let mut edge_open = NeutralConfig::new().with_hostname("edge_open");
    edge_open
        .interfaces
        .insert("Ethernet1".into(), mk_if("Ethernet1", "203.0.113.5/30"));
    let mut bgp_o = BgpProcess::new(65102);
    let mut nbr_o = BgpNeighbor::new("203.0.113.6".parse().expect("ip"));
    nbr_o.remote_as = Some(64555);
    bgp_o.neighbors.insert(nbr_o.peer_ip, nbr_o);
    edge_open.routing_mut().bgp_processes.push(bgp_o);

    let mut l1 = Layer1Topology::new();
    for ((n1, i1), (n2, i2)) in [
        (("client", "eth0"), ("r_ing", "Ethernet1")),
        (("r_ing", "Ethernet2"), ("fw1", "Ethernet1")),
        (("r_ing", "Ethernet3"), ("r_bypass", "Ethernet1")),
        (("fw1", "Ethernet2"), ("server", "eth0")),
        (("r_bypass", "Ethernet2"), ("nfv1", "eth1")),
        (("nfv1", "eth2"), ("server", "eth1")),
    ] {
        l1.add_bidirectional_edge(NodeInterface::new(n1, i1), NodeInterface::new(n2, i2));
    }

    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("client", NeutralDeviceConfig::from_model(client))
        .with_device("r_ing", NeutralDeviceConfig::from_model(r_ing))
        .with_device("fw1", NeutralDeviceConfig::from_model(fw1))
        .with_device("r_bypass", NeutralDeviceConfig::from_model(r_bypass))
        .with_device("nfv1", NeutralDeviceConfig::from_model(nfv1))
        .with_device("server", NeutralDeviceConfig::from_model(server))
        .with_device("edge_clean", NeutralDeviceConfig::from_model(edge_clean))
        .with_device("edge_vrf", NeutralDeviceConfig::from_model(edge_vrf))
        .with_device("edge_open", NeutralDeviceConfig::from_model(edge_open));
    let dp = Dataplane::from_snapshot(&snap);

    let hc_443 = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_port(hier_config_symbolic::PortRange::single(443));
    let hc_8443 = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_port(hier_config_symbolic::PortRange::single(8443));
    let hc_80 = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_port(hier_config_symbolic::PortRange::single(80));
    let hc_unsat = HeaderConstraint {
        ip_version: Some(hier_config_questions_core::IpVersion::V6),
        src_prefixes: vec![hier_config_symbolic::IpPrefix::V4(
            HsIpv4Prefix::new(Ipv4Addr::new(10, 10, 1, 0), 24).expect("p"),
        )],
        ..HeaderConstraint::default()
    };

    let dst_srv = EndpointSelector::parse_network("10.20.2.10/32").expect("srv");
    let src_cli = EndpointSelector::device("client");
    let src_if = EndpointSelector::interface("r_ing", "Ethernet1");

    let custom_named = NamedAssertion::new(
        "custom_bidir_443",
        NetworkAssertion::BidirectionalReachability {
            src: src_cli.clone(),
            dst: dst_srv.clone(),
            headers: Some(hc_443.clone()),
        },
    )
    .with_category("reachability")
    .with_severity("critical")
    .with_tags(["enterprise", "zero_trust", "firewall_acl_nat"]);

    let suite = NetworkAuditSuite::new()
        .with_named_assertion(custom_named)
        .assert_bidirectional_reachability(
            "bidir_iface_443",
            src_if,
            dst_srv.clone(),
            Some(hc_443.clone()),
        )
        .assert_bidirectional_reachability(
            "bidir_ret_fail_8443",
            src_cli.clone(),
            dst_srv.clone(),
            Some(hc_8443),
        )
        .assert_bidirectional_reachability(
            "bidir_fwd_fail_ssh",
            EndpointSelector::device("fw1"),
            EndpointSelector::parse_network("198.18.99.0/24").expect("unrouted"),
            None,
        )
        .assert_bidirectional_reachability(
            "bidir_unsat",
            src_cli.clone(),
            dst_srv.clone(),
            Some(hc_unsat.clone()),
        )
        .assert_bidirectional_reachability(
            "bidir_missing_src",
            EndpointSelector::device("ghost"),
            dst_srv.clone(),
            None,
        )
        // WaypointRequired cases:
        .assert_waypoint_required(
            "wp_fw1_443_pass",
            src_cli.clone(),
            dst_srv.clone(),
            vec!["fw1".into()],
            Some(hc_443),
        )
        // Unconstrained TCP includes TCP/80 which bypasses fw1 via r_bypass -> caught by symbolic bypass_engine!
        .assert_waypoint_required(
            "wp_fw1_any_tcp_bypass_fail",
            src_cli.clone(),
            dst_srv.clone(),
            vec!["fw1".into()],
            Some(HeaderConstraint::ipv4().with_ip_protocol(6)),
        )
        // TCP/80 goes via r_bypass -> nfv1 -> server, so nfv1 inline NFV waypoint passes, while ghost_nfv fails!
        .assert_waypoint_required(
            "wp_inline_nfv_pass",
            EndpointSelector::device("r_bypass"),
            dst_srv.clone(),
            vec!["nfv1".into()],
            Some(hc_80.clone()),
        )
        .assert_waypoint_required(
            "wp_inline_nfv_direct_fail",
            src_cli.clone(),
            dst_srv.clone(),
            vec!["ghost_fw".into()],
            Some(hc_80),
        )
        .assert_waypoint_required(
            "wp_empty_fail",
            src_cli.clone(),
            dst_srv.clone(),
            Vec::new(),
            None,
        )
        .assert_waypoint_required(
            "wp_unsat_fail",
            src_cli.clone(),
            dst_srv.clone(),
            vec!["fw1".into()],
            Some(hc_unsat),
        )
        .assert_waypoint_required(
            "wp_unreach_fail",
            EndpointSelector::device("fw1"),
            EndpointSelector::parse_network("198.18.99.0/24").expect("unrouted"),
            vec!["r_ing".into()],
            None,
        )
        // ZeroResiliencyIssues cases:
        .assert_zero_resiliency_issues(
            "res_mlag_clean_pass",
            vec!["r_ing".into(), "fw1".into()],
            vec![
                ResiliencyIssueKind::MlagOrphanPort,
                ResiliencyIssueKind::FhrpStpTrombone,
            ],
            vec![RecoverySloPolicy::new("relaxed-slo", 600_000, 600_000)],
        )
        .assert_zero_resiliency_issues(
            "res_untracked_fail",
            vec!["r_bypass".into()],
            vec![ResiliencyIssueKind::UntrackedStaticRoute],
            Vec::new(),
        )
        .assert_zero_resiliency_issues("res_fleet_fail", Vec::new(), Vec::new(), Vec::new())
        // ZeroControlPlaneSecurityIssues cases:
        .assert_zero_control_plane_security_issues(
            "cps_copp_pass",
            vec!["r_ing".into(), "fw1".into()],
        )
        .assert_zero_control_plane_security_issues("cps_open_fail", vec!["edge_open".into()])
        .assert_zero_control_plane_security_issues("cps_fleet_fail", Vec::new())
        // RouteLeakContained cases:
        .assert_route_leak_contained("leak_rfc1918_pass", "edge_clean", None)
        .assert_route_leak_contained(
            "leak_default_pass",
            "edge_clean",
            Some("0.0.0.0/0".parse().expect("def")),
        )
        .assert_route_leak_contained(
            "leak_vrf_pass",
            "edge_vrf",
            Some("10.99.0.0/16".parse().expect("p")),
        )
        .assert_route_leak_contained("leak_open_fail", "edge_open", None)
        .assert_route_leak_contained("leak_missing_node_fail", "no_such_router", None);

    let report = suite.evaluate(&snap, &dp);

    // Verify explicit NamedAssertion metadata override + inferred defaults
    let custom = report
        .finding("custom_bidir_443")
        .expect("custom_bidir_443");
    assert!(custom.passed, "{custom}");
    assert_eq!(custom.category, "reachability");
    assert_eq!(custom.severity, "critical");
    assert_eq!(
        custom.tags,
        vec!["enterprise", "zero_trust", "firewall_acl_nat"]
    );

    for pass_name in [
        "bidir_iface_443",
        "wp_fw1_443_pass",
        "wp_inline_nfv_pass",
        "res_mlag_clean_pass",
        "cps_copp_pass",
        "leak_rfc1918_pass",
        "leak_default_pass",
        "leak_vrf_pass",
    ] {
        let f = report.finding(pass_name).expect(pass_name);
        assert!(f.passed, "expected {pass_name} to pass, got: {f}");
        assert!(!f.category.is_empty() && !f.severity.is_empty() && !f.tags.is_empty());
    }

    for (fail_name, substr) in [
        ("bidir_ret_fail_8443", "stateful return failed"),
        ("bidir_fwd_fail_ssh", "in forward direction"),
        ("bidir_unsat", "unsatisfiable"),
        ("bidir_missing_src", "resolved to 0 locations"),
        ("wp_fw1_any_tcp_bypass_fail", "bypassed required waypoint"),
        ("wp_inline_nfv_direct_fail", "bypassed required waypoint"),
        ("wp_empty_fail", "at least one waypoint"),
        ("wp_unsat_fail", "unsatisfiable"),
        ("wp_unreach_fail", "no active paths"),
        ("res_untracked_fail", "untracked_static_route"),
        ("res_fleet_fail", "resiliency issue"),
        ("cps_open_fail", "control-plane security issue"),
        ("cps_fleet_fail", "control-plane security issue"),
        ("leak_open_fail", "uncontained eBGP route leak"),
        ("leak_missing_node_fail", "not found in snapshot"),
    ] {
        let f = report.finding(fail_name).expect(fail_name);
        assert!(!f.passed, "expected {fail_name} to fail, got: {f}");
        assert!(
            f.summary.contains(substr),
            "expected {fail_name} summary '{}' to contain '{substr}'",
            f.summary
        );
    }

    // Differential evaluation propagates metadata as well
    let diff_report = suite.evaluate_differential(&dp, &dp);
    assert_eq!(diff_report.findings.len(), report.findings.len());
}
