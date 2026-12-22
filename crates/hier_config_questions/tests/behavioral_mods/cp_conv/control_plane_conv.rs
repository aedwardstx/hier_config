use super::*;

// ============================================================================
// BATCH 4: Strict Convergence (Stage 1 Link Protocols, Pre-filter ACLs,
//          BGP Session Obstructions, Stage 2 Tunnels/MPLS/LDP/RSVP/MSDP/MLAG)
// ============================================================================

#[test]
fn b90_convergence_direct_link_acls_mtu_bfd_fhrp_and_enum_codes() {
    use hier_config_dataplane::convergence::{AdjacencyProtocol, ObstructionCause};
    use hier_config_ir::multicast::InterfaceMulticastConfig;
    use hier_config_ir::{
        AclLine, FhrpProtocol, FirstHopRedundancyGroup, IpAccessList, Ipv6AccessList, Ipv6AclLine,
        MulticastConfig, OspfNetwork, OspfProcess, PimMode, SecurityConfig,
    };

    // Cover every variant of AdjacencyProtocol::as_str() & ObstructionCause::cause_code()
    let protos = [
        AdjacencyProtocol::Bgp,
        AdjacencyProtocol::MpBgp,
        AdjacencyProtocol::Evpn,
        AdjacencyProtocol::Vxlan,
        AdjacencyProtocol::GreTunnel,
        AdjacencyProtocol::IpsecTunnel,
        AdjacencyProtocol::SdWanTunnel,
        AdjacencyProtocol::Ospfv2,
        AdjacencyProtocol::Ospfv3,
        AdjacencyProtocol::Isis,
        AdjacencyProtocol::Eigrp,
        AdjacencyProtocol::Rip,
        AdjacencyProtocol::Ldp,
        AdjacencyProtocol::RsvpTe,
        AdjacencyProtocol::Bfd,
        AdjacencyProtocol::Vrrp,
        AdjacencyProtocol::Hsrp,
        AdjacencyProtocol::Pim,
        AdjacencyProtocol::Msdp,
        AdjacencyProtocol::MlagKeepalive,
    ];
    for p in protos {
        assert!(!p.as_str().is_empty());
    }
    let causes = [
        ObstructionCause::NoUnderlayRoute,
        ObstructionCause::NullRouted,
        ObstructionCause::BlockedByAcl,
        ObstructionCause::BlockedByZonePolicy,
        ObstructionCause::BlockedByCoppOrLo0,
        ObstructionCause::BlockedByParentTunnelDown {
            tunnel_iface: "Tunnel0".into(),
            underlay_cause: "ACL".into(),
        },
        ObstructionCause::TunnelRecursiveRoutingLoop {
            tunnel_iface: "Tunnel0".into(),
        },
        ObstructionCause::TtlExceededMultihop {
            configured_ttl: 1,
            required_hops: 2,
        },
        ObstructionCause::GtsmTtlTooLow {
            min_expected_ttl: 254,
            observed_ttl: 253,
        },
        ObstructionCause::NatCorrupted5Tuple {
            nat_node: "fw".into(),
            rule_name: "snat".into(),
        },
        ObstructionCause::BothPeersPassive,
        ObstructionCause::VxlanUnderlayBlocked {
            vni: 10010,
            detail: "blocked".into(),
        },
        ObstructionCause::LdpSessionBlocked {
            detail: "blocked".into(),
        },
        ObstructionCause::BfdSessionDown {
            detail: "down".into(),
        },
        ObstructionCause::FhrpSplitBrain {
            group_id: 1,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 254)),
        },
        ObstructionCause::MtuMismatch {
            local_mtu: 1500,
            remote_mtu: 1400,
        },
        ObstructionCause::AuthMismatch,
        ObstructionCause::AreaOrStubFlagMismatch {
            detail: "mismatch".into(),
        },
        ObstructionCause::HalfEcmpBlocked {
            permitted_branches: 1,
            total_branches: 2,
        },
        ObstructionCause::ConfigIncompatible {
            detail: "incompat".into(),
        },
    ];
    for c in &causes {
        assert!(!c.cause_code(AdjacencyProtocol::Bgp).is_empty());
        assert!(!c.cause_code(AdjacencyProtocol::IpsecTunnel).is_empty());
    }

    // Build r1 -- r2 (IPv4 ingress ACL denying OSPF/EIGRP/RIP/PIM/BFD/VRRP/HSRP/BGP)
    // and r1 -- r3 (IS-IS MTU mismatch + OSPFv3 blocked by IPv6 ingress ACL)
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    let mut r3 = NeutralConfig::new().with_hostname("r3");

    let mut r1_e0 = make_iface("Eth0", Some("10.0.12.1/24"), None, None);
    r1_e0.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        ..InterfaceBfdConfig::default()
    });
    r1_e0
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 1,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 254)),
            virtual_mac: None,
            priority: 120,
            preempt: true,
            auth: None,
        });
    r1_e0
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 2,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 253)),
            virtual_mac: None,
            priority: 110,
            preempt: true,
            auth: None,
        });
    r1.interfaces.insert("Eth0".into(), r1_e0);
    let mut mc1 = MulticastConfig::default();
    mc1.interfaces.insert(
        "Eth0".into(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
            ..InterfaceMulticastConfig::default()
        },
    );
    r1.routing_mut().multicast = Some(Box::new(mc1));

    let mut r1_e1 = make_iface(
        "Eth1",
        Some("10.0.13.1/24"),
        Some("2001:db8:13::1/64"),
        None,
    );
    r1_e1.mtu = Some(1500);
    r1_e1.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        level: Some(IsisLevel::Level2),
        network_type: Some(IsisNetworkType::PointToPoint),
        ..IsisInterfaceConfig::default()
    });
    r1_e1.protocols_mut().ospfv3 = Some(Ospfv3InterfaceConfig::new("1", 0));
    r1.interfaces.insert("Eth1".into(), r1_e1);

    let mut o1 = OspfProcess::new("1");
    o1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/24"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(o1);
    let mut e1 = EigrpProcess::new(100);
    e1.networks.push(EigrpNetwork::new(v4p("10.0.12.0/24")));
    r1.routing_mut().eigrp_processes.push(e1);
    let mut rip1 = RipProcess::new();
    rip1.networks.push(v4p("10.0.12.0/24"));
    r1.routing_mut().rip_processes.push(rip1);
    let mut isis1 = IsisProcess::new("CORE");
    isis1.net_address = IsisNetAddress::parse("49.0001.0100.0100.1001.00");
    r1.routing_mut().isis_processes.push(isis1);
    let mut o3_1 = Ospfv3Process::new("1");
    o3_1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    r1.routing_mut().ospfv3_processes.push(o3_1);
    let mut b1 = BgpProcess::new(65001);
    let mut n12 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    n12.remote_as = Some(65002);
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)), n12);
    r1.routing_mut().bgp_processes.push(b1);

    // r2: matching protocols + ingress deny-all IPv4 ACL on Eth0
    let mut r2_e0 =
        make_iface("Eth0", Some("10.0.12.2/24"), None, None).with_ingress_ipv4_acl("DENY_CTRL");
    r2_e0.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        ..InterfaceBfdConfig::default()
    });
    r2_e0
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 1,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 254)),
            virtual_mac: None,
            priority: 100,
            preempt: true,
            auth: None,
        });
    r2_e0
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 2,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 253)),
            virtual_mac: None,
            priority: 100,
            preempt: true,
            auth: None,
        });
    r2.interfaces.insert("Eth0".into(), r2_e0);
    let mut mc2 = MulticastConfig::default();
    mc2.interfaces.insert(
        "Eth0".into(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
            ..InterfaceMulticastConfig::default()
        },
    );
    r2.routing_mut().multicast = Some(Box::new(mc2));
    let mut sec2 = SecurityConfig::default();
    sec2.ipv4_acls.insert(
        "DENY_CTRL",
        IpAccessList {
            name: "DENY_CTRL".into(),
            lines: vec![AclLine::new(AclAction::Deny)],
            ..IpAccessList::default()
        },
    );
    r2.security = Some(Arc::new(sec2));
    let mut o2 = OspfProcess::new("1");
    o2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/24"),
        area: 0,
    });
    r2.routing_mut().ospf_processes.push(o2);
    let mut e2 = EigrpProcess::new(100);
    e2.networks.push(EigrpNetwork::new(v4p("10.0.12.0/24")));
    r2.routing_mut().eigrp_processes.push(e2);
    let mut rip2 = RipProcess::new();
    rip2.networks.push(v4p("10.0.12.0/24"));
    r2.routing_mut().rip_processes.push(rip2);
    let mut b2 = BgpProcess::new(65002);
    let mut n21 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
    n21.remote_as = Some(65001);
    b2.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)), n21);
    r2.routing_mut().bgp_processes.push(b2);

    // r3: MTU 1400 on Eth0 (IS-IS MTU mismatch!) + IPv6 deny-all ACL blocking OSPFv3
    let mut r3_e0 = make_iface(
        "Eth0",
        Some("10.0.13.2/24"),
        Some("2001:db8:13::2/64"),
        None,
    );
    r3_e0.security_mut().ingress_ipv6_acl = Some("DENY_V6".into());
    r3_e0.mtu = Some(1400);
    r3_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        level: Some(IsisLevel::Level2),
        network_type: Some(IsisNetworkType::PointToPoint),
        ..IsisInterfaceConfig::default()
    });
    r3_e0.protocols_mut().ospfv3 = Some(Ospfv3InterfaceConfig::new("1", 0));
    r3.interfaces.insert("Eth0".into(), r3_e0);
    let mut sec3 = SecurityConfig::default();
    sec3.ipv6_acls.insert(
        "DENY_V6",
        Ipv6AccessList {
            name: "DENY_V6".into(),
            lines: vec![Ipv6AclLine::new(AclAction::Deny)],
            ..Ipv6AccessList::default()
        },
    );
    r3.security = Some(Arc::new(sec3));
    let mut isis3 = IsisProcess::new("CORE");
    isis3.net_address = IsisNetAddress::parse("49.0001.0300.0300.3003.00");
    r3.routing_mut().isis_processes.push(isis3);
    let mut o3_3 = Ospfv3Process::new("1");
    o3_3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    r3.routing_mut().ospfv3_processes.push(o3_3);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("r1", "Eth0", "r2", "Eth0"));
    l1.add_edge(make_l1_edge("r1", "Eth1", "r3", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(
        !dp.adjacency_obstructions().is_empty(),
        "expected strict convergence obstructions for blocked link protocols & MTU mismatch"
    );
}

#[test]
fn b90_convergence_bgp_multihop_ttl_gtsm_passive_auth_and_verify_api() {
    // 3-router chain r1 -- r2 -- r3:
    // - r1 Loopback0 (10.1.1.1) <-> r3 Loopback0 (10.3.3.3): ebgp_multihop=1 (TTL exceeded!)
    // - r1 Loopback1 (10.1.1.2) <-> r3 Loopback1 (10.3.3.4): both passive + password mismatch
    // - r1 Eth0 <-> r2 Eth0: GTSM ttl_security_hops + BFD + verify_bgp_session API edge cases
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.1.1.1/32"), None, None),
    );
    r1.interfaces.insert(
        "Loopback1".into(),
        make_iface("Loopback1", Some("10.1.1.2/32"), None, None),
    );
    r1.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.12.1/30"), None, None),
    );
    r1.routing_mut().static_routes.push(make_static(
        "10.3.3.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));
    let mut b1 = BgpProcess::new(65001);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    // Multihop with TTL=1 (2 hops away -> TtlExceededMultihop)
    let mut n13_ttl = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)));
    n13_ttl.remote_as = Some(65003);
    n13_ttl.update_source = Some("Loopback0".into());
    n13_ttl.ebgp_multihop = Some(1);
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)), n13_ttl);
    // Password mismatch + passive
    let mut n13_pass = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 4)));
    n13_pass.remote_as = Some(65003);
    n13_pass.update_source = Some("Loopback1".into());
    n13_pass.ebgp_multihop = Some(4);
    n13_pass.password = Some("secret_a".into());
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 4)), n13_pass);
    // Unreachable peer (no route)
    let mut n_unreach = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)));
    n_unreach.remote_as = Some(65999);
    n_unreach.ebgp_multihop = Some(4);
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)), n_unreach);
    r1.routing_mut().bgp_processes.push(b1);

    // r2: transit router
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.12.2/30"), None, None),
    );
    r2.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.0.23.1/30"), None, None),
    );
    r2.routing_mut().static_routes.push(make_static(
        "10.1.1.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        },
    ));
    r2.routing_mut().static_routes.push(make_static(
        "10.3.3.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)),
        },
    ));

    // r3: remote BGP speaker
    let mut r3 = NeutralConfig::new().with_hostname("r3");
    r3.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.3.3.3/32"), None, None),
    );
    r3.interfaces.insert(
        "Loopback1".into(),
        make_iface("Loopback1", Some("10.3.3.4/32"), None, None),
    );
    r3.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.23.2/30"), None, None),
    );
    r3.routing_mut().static_routes.push(make_static(
        "10.1.1.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)),
        },
    ));
    let mut b3 = BgpProcess::new(65003);
    b3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    let mut n31_ttl = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)));
    n31_ttl.remote_as = Some(65001);
    n31_ttl.update_source = Some("Loopback0".into());
    n31_ttl.ebgp_multihop = Some(1);
    b3.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)), n31_ttl);

    let mut n31_pass = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2)));
    n31_pass.remote_as = Some(65001);
    n31_pass.update_source = Some("Loopback1".into());
    n31_pass.ebgp_multihop = Some(4);
    n31_pass.password = Some("secret_b".into());
    b3.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2)), n31_pass);
    r3.routing_mut().bgp_processes.push(b3);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("r1", "Eth0", "r2", "Eth0"));
    l1.add_edge(make_l1_edge("r2", "Eth1", "r3", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(!dp.adjacency_obstructions().is_empty());

    // Exercise `verify_bgp_session` across unknown device, missing BGP process, unconfigured peer, and obstructed peers
    let res_unknown = dp.verify_bgp_session(
        "no_such_node",
        "default",
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    );
    assert!(!res_unknown.established);
    let res_no_bgp = dp.verify_bgp_session("r2", "default", IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)));
    assert!(!res_no_bgp.established);
    let res_no_nbr =
        dp.verify_bgp_session("r1", "default", IpAddr::V4(Ipv4Addr::new(10, 99, 99, 99)));
    assert!(!res_no_nbr.established);
    let res_ttl = dp.verify_bgp_session("r1", "default", IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)));
    assert!(!res_ttl.established);
    let res_pass = dp.verify_bgp_session("r1", "default", IpAddr::V4(Ipv4Addr::new(10, 3, 3, 4)));
    assert!(!res_pass.established);
    let res_unreach =
        dp.verify_bgp_session("r1", "default", IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)));
    assert!(!res_unreach.established);
}

#[test]
fn b90_convergence_stage2_tunnels_mpls_ldp_rsvp_msdp_and_mlag() {
    use hier_config_ir::{
        AclLine, IpAccessList, LdpConfig, MlagDomain, MplsConfig, MplsInterfaceConfig, MsdpPeer,
        MsdpVrfConfig, MulticastConfig, OspfNetwork, OspfProcess, OverlayTeConfig, RsvpTeTunnel,
        SecurityConfig, SwitchingConfig, TunnelConfig, TunnelMode, VrfMulticastConfig,
    };

    // r1 -- r2 (transit ACL blocking GRE/ESP/LDP/RSVP/MSDP/MLAG keepalive) -- r3
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.1.1.1/32"), None, None),
    );
    let mut r1_e0 = make_iface("Eth0", Some("10.0.12.1/30"), None, None);
    r1_e0.protocols_mut().mpls = Some(Box::new(MplsInterfaceConfig {
        ldp_enabled: Some(true),
        rsvp_enabled: true,
        ..MplsInterfaceConfig::default()
    }));
    r1.interfaces.insert("Eth0".into(), r1_e0);
    let mut tun1 = make_iface("Tunnel0", Some("172.16.0.1/30"), None, None);
    tun1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3))),
        ..TunnelConfig::default()
    }));
    r1.interfaces.insert("Tunnel0".into(), tun1);
    r1.routing_mut().static_routes.push(make_static(
        "10.3.3.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));
    let mut o1 = OspfProcess::new("1");
    o1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o1.networks.push(OspfNetwork {
        prefix: v4p("172.16.0.0/30"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(o1);
    let mut b1 = BgpProcess::new(65001);
    let mut nb1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)));
    nb1.remote_as = Some(65003);
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)), nb1);
    r1.routing_mut().bgp_processes.push(b1);

    // MPLS LDP + RSVP-TE + MSDP + MLAG on r1
    let mut mpls1 = MplsConfig::default();
    mpls1.ldp = Some(LdpConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(1, 1, 1, 1)),
        targeted_peers: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3))]),
        ..LdpConfig::default()
    });
    mpls1.rsvp_tunnels.push(
        serde_json::from_value::<RsvpTeTunnel>(serde_json::json!({
            "name": "Tunnel-TE1",
            "destination": "10.3.3.3"
        }))
        .expect("rsvp tunnel"),
    );
    let mut ov1 = OverlayTeConfig::default();
    ov1.mpls = Some(Box::new(mpls1));
    r1.overlays = Some(Box::new(ov1));

    let mut mc1 = MulticastConfig::default();
    let mut vmc1 = VrfMulticastConfig::default();
    vmc1.msdp = Some(MsdpVrfConfig {
        originator_id: Some("1.1.1.1".into()),
        peers: vec![MsdpPeer {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)),
            connect_source: Some("Loopback0".into()),
            mesh_group: None,
            sa_filter_in: None,
            sa_filter_out: None,
            default_peer: false,
            password: None,
        }],
        ..MsdpVrfConfig::default()
    });
    mc1.vrfs.insert("default".into(), vmc1);
    r1.routing_mut().multicast = Some(Box::new(mc1));

    let mut sw1 = SwitchingConfig::default();
    sw1.mlag = Some(MlagDomain {
        domain_id: "10".into(),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3))),
        local_interface: Some("Loopback0".into()),
        peer_link: Some("Eth0".into()),
        ..MlagDomain::default()
    });
    r1.switching = Some(Arc::new(sw1));

    // r2: transit router with ACL denying GRE/LDP/RSVP/MSDP/MLAG
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    let mut r2_e0 =
        make_iface("Eth0", Some("10.0.12.2/30"), None, None).with_ingress_ipv4_acl("DENY_ALL");
    r2_e0.protocols_mut().mpls = Some(Box::new(MplsInterfaceConfig {
        ldp_enabled: Some(true),
        rsvp_enabled: true,
        ..MplsInterfaceConfig::default()
    }));
    r2.interfaces.insert("Eth0".into(), r2_e0);
    r2.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.0.23.1/30"), None, None),
    );
    r2.routing_mut().static_routes.push(make_static(
        "10.1.1.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        },
    ));
    r2.routing_mut().static_routes.push(make_static(
        "10.3.3.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)),
        },
    ));
    let mut sec2 = SecurityConfig::default();
    sec2.ipv4_acls.insert(
        "DENY_ALL",
        IpAccessList {
            name: "DENY_ALL".into(),
            lines: vec![AclLine::new(AclAction::Deny)],
            ..IpAccessList::default()
        },
    );
    r2.security = Some(Arc::new(sec2));
    let mut mpls2 = MplsConfig::default();
    mpls2.ldp = Some(LdpConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(2, 2, 2, 2)),
        ..LdpConfig::default()
    });
    let mut ov2 = OverlayTeConfig::default();
    ov2.mpls = Some(Box::new(mpls2));
    r2.overlays = Some(Box::new(ov2));

    // r3: remote tunnel/MPLS/MSDP/MLAG peer
    let mut r3 = NeutralConfig::new().with_hostname("r3");
    r3.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.3.3.3/32"), None, None),
    );
    r3.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.23.2/30"), None, None),
    );
    let mut tun3 = make_iface("Tunnel0", Some("172.16.0.2/30"), None, None);
    tun3.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        ..TunnelConfig::default()
    }));
    r3.interfaces.insert("Tunnel0".into(), tun3);
    r3.routing_mut().static_routes.push(make_static(
        "10.1.1.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)),
        },
    ));
    let mut o3 = OspfProcess::new("1");
    o3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    o3.networks.push(OspfNetwork {
        prefix: v4p("172.16.0.0/30"),
        area: 0,
    });
    r3.routing_mut().ospf_processes.push(o3);
    let mut b3 = BgpProcess::new(65003);
    let mut nb3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)));
    nb3.remote_as = Some(65001);
    b3.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)), nb3);
    r3.routing_mut().bgp_processes.push(b3);

    let mut mpls3 = MplsConfig::default();
    mpls3.ldp = Some(LdpConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(3, 3, 3, 3)),
        targeted_peers: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))]),
        ..LdpConfig::default()
    });
    let mut ov3 = OverlayTeConfig::default();
    ov3.mpls = Some(Box::new(mpls3));
    r3.overlays = Some(Box::new(ov3));

    let mut mc3 = MulticastConfig::default();
    let mut vmc3 = VrfMulticastConfig::default();
    vmc3.msdp = Some(MsdpVrfConfig {
        originator_id: Some("3.3.3.3".into()),
        peers: vec![MsdpPeer {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)),
            connect_source: Some("Loopback0".into()),
            mesh_group: None,
            sa_filter_in: None,
            sa_filter_out: None,
            default_peer: false,
            password: None,
        }],
        ..MsdpVrfConfig::default()
    });
    mc3.vrfs.insert("default".into(), vmc3);
    r3.routing_mut().multicast = Some(Box::new(mc3));

    let mut sw3 = SwitchingConfig::default();
    sw3.mlag = Some(MlagDomain {
        domain_id: "10".into(),
        peer_address: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        local_interface: Some("Loopback0".into()),
        peer_link: Some("Eth0".into()),
        ..MlagDomain::default()
    });
    r3.switching = Some(Arc::new(sw3));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("r1", "Eth0", "r2", "Eth0"));
    l1.add_edge(make_l1_edge("r2", "Eth1", "r3", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot_with_verified_tunnels(&snap);
    assert!(
        !dp.adjacency_obstructions().is_empty(),
        "expected Stage-2 tunnel, LDP, RSVP, MSDP, and MLAG obstructions"
    );
}

// ============================================================================
// ROUND 2: High-yield surgical behavioral tests for remaining uncovered paths
// ============================================================================

#[test]
fn b90_control_plane_bgp_8peer_simd_bestpath_inject_and_redist() {
    use hier_config_ir::routing::BgpConditionalInjection;
    use hier_config_ir::{OspfNetwork, OspfProcess};

    // 1 core router + 8 eBGP peers advertising the same prefix `198.18.0.0/24`
    // -> triggers `select_single_best_bgp_simd`, `bgp_primary_rank_key`, `rank_bgp_prefix_candidates`,
    // `apply_bgp_conditional_injections`, `collect_inject_map_prefixes`,
    // `redistribute_rib_route_to_bgp`, `connected_prefix_participates_in_eigrp`,
    // `check_and_transform_as_path` (local_as, as_override, maxas_limit).
    let mut l1 = Layer1Topology::new();
    let mut snap = NetworkSnapshot::default();

    let mut core = NeutralConfig::new().with_hostname("core");
    core.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.0.1/32"), None, None),
    );
    core.interfaces.insert(
        "Eth99".into(),
        make_iface("Eth99", Some("172.30.1.1/24"), None, None),
    );
    core.routing_mut().static_routes.push(make_static(
        "172.31.1.0/24",
        StaticRouteNextHop::Interface {
            interface: "Loopback0".into(),
        },
    ));

    // Policies for conditional injection + redistribution + AS-path transforms
    let cpol = Arc::make_mut(&mut core.policy);
    cpol.prefix_lists.insert(
        "PL_AGG_EXIST",
        PrefixList {
            name: "PL_AGG_EXIST".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ipp("198.18.0.0/24"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    cpol.prefix_lists.insert(
        "PL_INJECT_SPEC",
        PrefixList {
            name: "PL_INJECT_SPEC".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ipp("198.18.0.128/25"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    let mut st_ex = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_ex.match_prefix_lists.push("PL_AGG_EXIST".into());
    cpol.route_policies.insert(
        "INJ_EXIST",
        RoutePolicy {
            name: "INJ_EXIST".into(),
            statements: vec![st_ex],
        },
    );
    let mut st_inj = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_inj.match_prefix_lists.push("PL_INJECT_SPEC".into());
    st_inj.set_local_preference = Some(150);
    cpol.route_policies.insert(
        "INJ_MAP",
        RoutePolicy {
            name: "INJ_MAP".into(),
            statements: vec![st_inj],
        },
    );
    let mut st_red = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_red.set_metric = Some(33);
    cpol.route_policies.insert(
        "REDIST_POL",
        RoutePolicy {
            name: "REDIST_POL".into(),
            statements: vec![st_red],
        },
    );

    // EIGRP, RIP, OSPF on core so BGP redistributes all of them!
    let mut eigrp = EigrpProcess::new(100);
    eigrp.networks.push(EigrpNetwork::new(v4p("172.30.1.0/24")));
    core.routing_mut().eigrp_processes.push(eigrp);
    let mut rip = RipProcess::new();
    rip.networks.push(v4p("172.30.1.0/24"));
    core.routing_mut().rip_processes.push(rip);
    let mut ospf = OspfProcess::new("1");
    ospf.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    ospf.networks.push(OspfNetwork {
        prefix: v4p("172.30.1.0/24"),
        area: 0,
    });
    core.routing_mut().ospf_processes.push(ospf);

    let mut cbgp = BgpProcess::new(65000);
    cbgp.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    cbgp.maxas_limit = Some(10);
    cbgp.deterministic_med = true;
    cbgp.always_compare_med = true;
    cbgp.bestpath_med_missing_as_worst = true;
    cbgp.redistribute_connected = true;
    cbgp.redistribute_static = true;
    cbgp.redistribute_ospf = true;
    cbgp.redistribute_eigrp = true;
    cbgp.redistribute_rip = true;
    cbgp.redistribute_connected_policy = Some("REDIST_POL".into());
    cbgp.redistribute_static_policy = Some("REDIST_POL".into());
    cbgp.redistribute_ospf_policy = Some("REDIST_POL".into());
    cbgp.redistribute_eigrp_policy = Some("REDIST_POL".into());
    cbgp.redistribute_rip_policy = Some("REDIST_POL".into());
    cbgp.conditional_injections.push(BgpConditionalInjection {
        inject_map: "INJ_MAP".into(),
        exist_map: "INJ_EXIST".into(),
        copy_attributes: true,
    });

    for i in 1u8..=8 {
        let pname = format!("peer-{i}");
        let cif = format!("Eth{i}");
        let cip = format!("10.10.{i}.1/30");
        let pip = format!("10.10.{i}.2/30");
        core.interfaces
            .insert(cif.clone(), make_iface(&cif, Some(&cip), None, None));

        let peer_as = 65000 + u32::from(i);
        let mut cn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 10, i, 2)));
        cn.remote_as = Some(peer_as);
        if i == 1 {
            cn.local_as = Some(65500);
            cn.local_as_no_prepend = true;
            cn.local_as_replace_as = true;
        }
        if i == 2 {
            cn.as_override = true;
        }
        cbgp.neighbors
            .insert(IpAddr::V4(Ipv4Addr::new(10, 10, i, 2)), cn);

        let mut peer = NeutralConfig::new().with_hostname(&pname);
        peer.interfaces
            .insert("Eth0".into(), make_iface("Eth0", Some(&pip), None, None));
        peer.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some(&format!("10.20.{i}.1/32")), None, None),
        );
        peer.routing_mut().static_routes.push(make_static(
            "198.18.0.0/24",
            StaticRouteNextHop::Interface {
                interface: "Loopback0".into(),
            },
        ));
        let ppol = Arc::make_mut(&mut peer.policy);
        let mut pst = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        pst.set_metric = Some(u32::from(i) * 10);
        if i % 2 == 0 {
            pst.set_as_path_prepend = vec![peer_as];
        }
        if i == 3 {
            pst.set_origin = Some(BgpOrigin::Incomplete);
        }
        ppol.route_policies.insert(
            "OUT",
            RoutePolicy {
                name: "OUT".into(),
                statements: vec![pst],
            },
        );
        let mut pbgp = BgpProcess::new(peer_as);
        pbgp.router_id = Some(Ipv4Addr::new(10, 20, i, 1));
        pbgp.networks.push(ipp("198.18.0.0/24"));
        let mut pn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 10, i, 1)));
        pn.remote_as = Some(if i == 1 { 65500 } else { 65000 });
        pn.export_policy = Some("OUT".into());
        pbgp.neighbors
            .insert(IpAddr::V4(Ipv4Addr::new(10, 10, i, 1)), pn);
        peer.routing_mut().bgp_processes.push(pbgp);

        l1.add_edge(make_l1_edge("core", &cif, &pname, "Eth0"));
        snap = snap.with_device(pname, NeutralDeviceConfig::from_model(peer));
    }

    core.routing_mut().bgp_processes.push(cbgp);
    snap = snap
        .with_device("core", NeutralDeviceConfig::from_model(core))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let core_rib = dp.vrf_rib("core", "default").expect("core rib");
    assert!(core_rib.routes_for_prefix(ipp("198.18.0.0/24")).is_some());
}

#[test]
fn b90_convergence_direct_prefilter_clean_acl_and_vendor_ext_bgp_sham() {
    use hier_config_ir::{AclLine, IpAccessList, OspfNetwork, OspfProcess, SecurityConfig};

    // Part A: Pure direct-link ingress ACL (NO BFD/FHRP/tunnel hazards) so `pre_filter_direct_links`
    // executes its full fast-path across OSPFv2, EIGRP, RIP, and BGP!
    let mut a1 = NeutralConfig::new().with_hostname("a1");
    let mut a2 = NeutralConfig::new().with_hostname("a2");
    a1.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.50.0.1/30"), None, None),
    );
    a2.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.50.0.2/30"), None, None).with_ingress_ipv4_acl("BLOCK_IN"),
    );
    let mut sec_a2 = SecurityConfig::default();
    sec_a2.ipv4_acls.insert(
        "BLOCK_IN",
        IpAccessList {
            name: "BLOCK_IN".into(),
            lines: vec![AclLine::new(AclAction::Deny)],
            ..IpAccessList::default()
        },
    );
    a2.security = Some(Arc::new(sec_a2));

    for (cfg, rid, asn, peer_ip, peer_as) in [
        (
            &mut a1,
            Ipv4Addr::new(1, 1, 1, 1),
            65001,
            Ipv4Addr::new(10, 50, 0, 2),
            65002,
        ),
        (
            &mut a2,
            Ipv4Addr::new(2, 2, 2, 2),
            65002,
            Ipv4Addr::new(10, 50, 0, 1),
            65001,
        ),
    ] {
        let mut o = OspfProcess::new("1");
        o.router_id = Some(rid);
        o.networks.push(OspfNetwork {
            prefix: v4p("10.50.0.0/30"),
            area: 0,
        });
        cfg.routing_mut().ospf_processes.push(o);
        let mut e = EigrpProcess::new(10);
        e.networks.push(EigrpNetwork::new(v4p("10.50.0.0/30")));
        cfg.routing_mut().eigrp_processes.push(e);
        let mut r = RipProcess::new();
        r.networks.push(v4p("10.50.0.0/30"));
        cfg.routing_mut().rip_processes.push(r);
        let mut b = BgpProcess::new(asn);
        let mut n = BgpNeighbor::new(IpAddr::V4(peer_ip));
        n.remote_as = Some(peer_as);
        b.neighbors.insert(IpAddr::V4(peer_ip), n);
        cfg.routing_mut().bgp_processes.push(b);
    }

    let mut l1_a = Layer1Topology::new();
    l1_a.add_edge(make_l1_edge("a1", "Eth0", "a2", "Eth0"));
    let snap_a = NetworkSnapshot::default()
        .with_device("a1", NeutralDeviceConfig::from_model(a1))
        .with_device("a2", NeutralDeviceConfig::from_model(a2))
        .with_layer1(l1_a);
    let dp_a = Dataplane::from_snapshot(&snap_a);
    assert!(!dp_a.adjacency_obstructions().is_empty());

    // Part B: 3-router chain with vendor_ext keys for:
    // - `bgp_passive:<ip>` (both sides passive -> BothPeersPassive)
    // - `bgp_ttl_security:<ip>` (GTSM hops=1 over 2-hop path -> GtsmTtlTooLow)
    // - `bgp_bfd:<ip>` (BGP BFD fate-sharing)
    // - `isis_hello_padding=false` on interface_extra_kv
    // - `ospf_sham_link:default:0` -> triggers `parse_configured_sham_links` + `inject_sham_link_adjacencies`!
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.1.1.1/32"), None, None),
    );
    r1.interfaces.insert(
        "Loopback1".into(),
        make_iface("Loopback1", Some("10.1.1.2/32"), None, None),
    );
    let mut r1_e0 = make_iface("Eth0", Some("10.0.12.1/30"), None, None);
    r1_e0.mtu = Some(1500);
    r1_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        level: Some(IsisLevel::Level2),
        network_type: Some(IsisNetworkType::PointToPoint),
        ..IsisInterfaceConfig::default()
    });
    r1.interfaces.insert("Eth0".into(), r1_e0);
    r1.routing_mut().static_routes.push(make_static(
        "10.3.3.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));
    let mut is1 = IsisProcess::new("CORE");
    is1.net_address = IsisNetAddress::parse("49.0001.0100.0100.1001.00");
    r1.routing_mut().isis_processes.push(is1);
    let mut o1 = OspfProcess::new("1");
    o1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.1.1.1/32"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(o1);
    let mut b1 = BgpProcess::new(65001);
    let mut n1_gtsm = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)));
    n1_gtsm.remote_as = Some(65003);
    n1_gtsm.update_source = Some("Loopback0".into());
    n1_gtsm.ebgp_multihop = Some(4);
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)), n1_gtsm);
    let mut n1_pas = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 4)));
    n1_pas.remote_as = Some(65003);
    n1_pas.update_source = Some("Loopback1".into());
    n1_pas.ebgp_multihop = Some(4);
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 4)), n1_pas);
    r1.routing_mut().bgp_processes.push(b1);

    let mut ve1 = VendorExtension::for_platform(hier_config_core::Platform::Generic);
    ve1.data_mut()
        .extra_attributes
        .insert("bgp_ttl_security:10.3.3.3".into(), "1".into());
    ve1.data_mut()
        .extra_attributes
        .insert("bgp_bfd:10.3.3.3".into(), "true".into());
    ve1.data_mut()
        .extra_attributes
        .insert("bgp_passive:10.3.3.4".into(), "true".into());
    ve1.data_mut().extra_attributes.insert(
        "ospf_sham_link:default:0".into(),
        "10.1.1.1,10.3.3.3,10".into(),
    );
    ve1.data_mut()
        .interface_extra_kv
        .entry("Eth0".into())
        .or_default()
        .insert("isis_hello_padding".into(), "false".into());
    let mut dev1 = NeutralDeviceConfig::from_model(r1);
    dev1.vendor_ext = Some(Arc::new(ve1));

    // r2: transit router
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    let mut r2_e0 = make_iface("Eth0", Some("10.0.12.2/30"), None, None);
    r2_e0.mtu = Some(1400);
    r2_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        level: Some(IsisLevel::Level2),
        network_type: Some(IsisNetworkType::PointToPoint),
        ..IsisInterfaceConfig::default()
    });
    r2.interfaces.insert("Eth0".into(), r2_e0);
    r2.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.0.23.1/30"), None, None),
    );
    r2.routing_mut().static_routes.push(make_static(
        "10.1.1.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        },
    ));
    r2.routing_mut().static_routes.push(make_static(
        "10.3.3.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)),
        },
    ));
    let mut is2 = IsisProcess::new("CORE");
    is2.net_address = IsisNetAddress::parse("49.0001.0200.0200.2002.00");
    r2.routing_mut().isis_processes.push(is2);
    let mut ve2 = VendorExtension::for_platform(hier_config_core::Platform::Generic);
    ve2.data_mut()
        .interface_extra_kv
        .entry("Eth0".into())
        .or_default()
        .insert("isis_hello_padding".into(), "false".into());
    let mut dev2 = NeutralDeviceConfig::from_model(r2);
    dev2.vendor_ext = Some(Arc::new(ve2));

    // r3: remote peer
    let mut r3 = NeutralConfig::new().with_hostname("r3");
    r3.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.3.3.3/32"), None, None),
    );
    r3.interfaces.insert(
        "Loopback1".into(),
        make_iface("Loopback1", Some("10.3.3.4/32"), None, None),
    );
    r3.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.23.2/30"), None, None),
    );
    r3.routing_mut().static_routes.push(make_static(
        "10.1.1.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)),
        },
    ));
    let mut o3 = OspfProcess::new("1");
    o3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    o3.networks.push(OspfNetwork {
        prefix: v4p("10.3.3.3/32"),
        area: 0,
    });
    r3.routing_mut().ospf_processes.push(o3);
    let mut b3 = BgpProcess::new(65003);
    let mut n3_gtsm = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)));
    n3_gtsm.remote_as = Some(65001);
    n3_gtsm.update_source = Some("Loopback0".into());
    n3_gtsm.ebgp_multihop = Some(4);
    b3.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)), n3_gtsm);
    let mut n3_pas = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2)));
    n3_pas.remote_as = Some(65001);
    n3_pas.update_source = Some("Loopback1".into());
    n3_pas.ebgp_multihop = Some(4);
    b3.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 2)), n3_pas);
    r3.routing_mut().bgp_processes.push(b3);

    let mut ve3 = VendorExtension::for_platform(hier_config_core::Platform::Generic);
    ve3.data_mut()
        .extra_attributes
        .insert("bgp_ttl_security:10.1.1.1".into(), "1".into());
    ve3.data_mut()
        .extra_attributes
        .insert("bgp_passive:10.1.1.2".into(), "true".into());
    ve3.data_mut().extra_attributes.insert(
        "ospf_sham_link:default:0".into(),
        "10.3.3.3,10.1.1.1,10".into(),
    );
    let mut dev3 = NeutralDeviceConfig::from_model(r3);
    dev3.vendor_ext = Some(Arc::new(ve3));

    let mut l1_b = Layer1Topology::new();
    l1_b.add_edge(make_l1_edge("r1", "Eth0", "r2", "Eth0"));
    l1_b.add_edge(make_l1_edge("r2", "Eth1", "r3", "Eth0"));
    let snap_b = NetworkSnapshot::default()
        .with_device("r1", dev1)
        .with_device("r2", dev2)
        .with_device("r3", dev3)
        .with_layer1(l1_b);
    let dp_b = Dataplane::from_snapshot(&snap_b);
    assert!(!dp_b.adjacency_obstructions().is_empty());
}

#[test]
fn b90_evpn_vxlan_type2_type5_unpack_and_underlay_acl_block() {
    use hier_config_ir::{AclLine, IpAccessList, OverlayTeConfig, SecurityConfig, VxlanVniConfig};

    // leaf1 -- spine (optional UDP/4789 block) -- leaf2 with L2 VNI + L3 VNI + EVPN BGP
    let make_leaf = |name: &str,
                     lo: &str,
                     eth: &str,
                     peer_lo: &str,
                     tenant_ip: &str,
                     asn: u32,
                     peer_as: u32| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        let mut vrf = VrfConfig::new("TENANT");
        vrf.route_distinguisher = Some(format!("{asn}:50000"));
        vrf.import_route_targets.insert("65000:50000".into());
        vrf.export_route_targets.insert("65000:50000".into());
        cfg.vrfs.insert("TENANT".into(), vrf);

        cfg.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some(lo), None, None),
        );
        cfg.interfaces
            .insert("Eth0".into(), make_iface("Eth0", Some(eth), None, None));
        cfg.interfaces.insert(
            "Vlan10".into(),
            make_iface("Vlan10", Some(tenant_ip), None, Some("TENANT")),
        );

        let mut ov = OverlayTeConfig::default();
        let lo_ip: IpAddr = lo.split('/').next().expect("ip").parse().expect("ip");
        let peer_ip: IpAddr = peer_lo.split('/').next().expect("ip").parse().expect("ip");
        let mut l2_vni = VxlanVniConfig::l2(10010, 10);
        l2_vni.source_interface = Some("Loopback0".into());
        l2_vni.vtep_ip = Some(lo_ip);
        l2_vni.flood_vteps.insert(peer_ip);
        l2_vni.route_distinguisher = Some(format!("{asn}:10010"));
        l2_vni.import_rts.insert("65000:10010".into());
        l2_vni.export_rts.insert("65000:10010".into());
        ov.vxlan_vnis.insert(10010, l2_vni);

        let mut l3_vni = VxlanVniConfig::l3(50000, "TENANT");
        l3_vni.source_interface = Some("Loopback0".into());
        l3_vni.vtep_ip = Some(lo_ip);
        l3_vni.flood_vteps.insert(peer_ip);
        l3_vni.route_distinguisher = Some(format!("{asn}:50000"));
        l3_vni.import_rts.insert("65000:50000".into());
        l3_vni.export_rts.insert("65000:50000".into());
        ov.vxlan_vnis.insert(50000, l3_vni);
        cfg.overlays = Some(Box::new(ov));

        let mut bgp = BgpProcess::new(asn);
        bgp.router_id = Some(lo.split('/').next().expect("ip").parse().expect("v4"));
        let mut n = BgpNeighbor::new(peer_ip);
        n.remote_as = Some(peer_as);
        n.update_source = Some("Loopback0".into());
        n.ebgp_multihop = Some(4);
        bgp.neighbors.insert(peer_ip, n);
        cfg.routing_mut().bgp_processes.push(bgp);
        cfg
    };

    let mut leaf1 = make_leaf(
        "leaf1",
        "10.255.0.1/32",
        "10.0.1.2/30",
        "10.255.0.2/32",
        "192.168.10.1/24",
        65001,
        65002,
    );
    leaf1.routing_mut().static_routes.push(make_static(
        "10.255.0.2/32",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        },
    ));
    let mut leaf2 = make_leaf(
        "leaf2",
        "10.255.0.2/32",
        "10.0.2.2/30",
        "10.255.0.1/32",
        "192.168.20.1/24",
        65002,
        65001,
    );
    leaf2.routing_mut().static_routes.push(make_static(
        "10.255.0.1/32",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1)),
        },
    ));

    let mut spine = NeutralConfig::new().with_hostname("spine");
    spine.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.1.1/30"), None, None),
    );
    spine.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.0.2.1/30"), None, None),
    );
    spine.routing_mut().static_routes.push(make_static(
        "10.255.0.1/32",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        },
    ));
    spine.routing_mut().static_routes.push(make_static(
        "10.255.0.2/32",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)),
        },
    ));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("leaf1", "Eth0", "spine", "Eth0"));
    l1.add_edge(make_l1_edge("spine", "Eth1", "leaf2", "Eth0"));
    let snap_ok = NetworkSnapshot::default()
        .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1.clone()))
        .with_device("spine", NeutralDeviceConfig::from_model(spine.clone()))
        .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2.clone()))
        .with_layer1(l1.clone());

    let dp_ok = Dataplane::from_snapshot(&snap_ok);
    let unpacked = dp_ok.compact_evpn_tables().unpack_all();
    assert!(!unpacked.is_empty());

    // Now block UDP/4789 on spine Eth0 to cover VXLAN underlay ACL block collection
    let mut spine_blk = spine;
    if let Some(e0) = spine_blk.interfaces.get_mut("Eth0") {
        e0.security_mut().ingress_ipv4_acl = Some("BLOCK_VXLAN".into());
    }
    let mut sec = SecurityConfig::default();
    let mut deny_udp = AclLine::new(AclAction::Deny);
    deny_udp.protocol = hier_config_ir::IpProtocol::Udp;
    sec.ipv4_acls.insert(
        "BLOCK_VXLAN",
        IpAccessList {
            name: "BLOCK_VXLAN".into(),
            lines: vec![deny_udp, AclLine::new(AclAction::Permit)],
            ..IpAccessList::default()
        },
    );
    spine_blk.security = Some(Arc::new(sec));

    let snap_blk = NetworkSnapshot::default()
        .with_device("leaf1", NeutralDeviceConfig::from_model(leaf1))
        .with_device("spine", NeutralDeviceConfig::from_model(spine_blk))
        .with_device("leaf2", NeutralDeviceConfig::from_model(leaf2))
        .with_layer1(l1);
    let dp_blk = Dataplane::from_snapshot(&snap_blk);
    assert!(!dp_blk.adjacency_obstructions().is_empty());
}

#[test]
fn b90_isis_inter_process_redist_and_rib_resolution_policy_ecmp_cap() {
    // Part A: Two IS-IS processes (`PROC_A` and `PROC_B`) on r1 redistributing PROC_A -> PROC_B
    // + L2-to-L1 leak with prefix_list!
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    let mut r1_e0 = make_iface("Eth0", Some("10.1.12.1/30"), None, None);
    r1_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("PROC_A".into()),
        level: Some(IsisLevel::Level2),
        network_type: Some(IsisNetworkType::PointToPoint),
        ..IsisInterfaceConfig::default()
    });
    r1.interfaces.insert("Eth0".into(), r1_e0);

    let mut r1_e1 = make_iface("Eth1", Some("10.1.13.1/30"), None, None);
    r1_e1.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("PROC_B".into()),
        level: Some(IsisLevel::Level1_2),
        network_type: Some(IsisNetworkType::PointToPoint),
        ..IsisInterfaceConfig::default()
    });
    r1.interfaces.insert("Eth1".into(), r1_e1);

    let r1_pol = Arc::make_mut(&mut r1.policy);
    r1_pol.prefix_lists.insert(
        "PL_LEAK",
        PrefixList {
            name: "PL_LEAK".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ipp("10.1.12.0/30"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );

    let mut pa = IsisProcess::new("PROC_A");
    pa.net_address = IsisNetAddress::parse("49.0001.0100.0100.1001.00");
    pa.level = IsisLevel::Level2;
    r1.routing_mut().isis_processes.push(pa);

    let mut pb = IsisProcess::new("PROC_B");
    pb.net_address = IsisNetAddress::parse("49.0002.0100.0100.1001.00");
    pb.level = IsisLevel::Level1_2;
    pb.redistributions.push(IsisRedistributeRule {
        protocol: IsisRedistributeProtocol::Isis,
        source_process: Some("PROC_A".into()),
        level: IsisLevel::Level2,
        metric: Some(25),
        route_map: None,
        address_family: IsisAddressFamily::Ipv4,
    });
    pb.l2_to_l1_leaks.push(IsisL2ToL1LeakPolicy {
        route_map: None,
        prefix_list: Some("PL_LEAK".into()),
        acl: None,
        address_family: IsisAddressFamily::Ipv4,
    });
    r1.routing_mut().isis_processes.push(pb);

    let mut r2_e0 = make_iface("Eth0", Some("10.1.13.2/30"), None, None);
    r2_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("PROC_B".into()),
        level: Some(IsisLevel::Level1),
        network_type: Some(IsisNetworkType::PointToPoint),
        ..IsisInterfaceConfig::default()
    });
    r2.interfaces.insert("Eth0".into(), r2_e0);
    let mut pb2 = IsisProcess::new("PROC_B");
    pb2.net_address = IsisNetAddress::parse("49.0002.0200.0200.2002.00");
    pb2.level = IsisLevel::Level1;
    r2.routing_mut().isis_processes.push(pb2);

    // Part B: VRF with max_ecmp_paths=Some(1), leaked static route whose next-hop is connected in source VRF,
    // and BgpProcess::resolution_import_policy
    let mut vrf_src = VrfConfig::new("SRC");
    vrf_src.export_route_targets.insert("65001:77".into());
    vrf_src.max_ecmp_paths = Some(1);
    r1.vrfs.insert("SRC".into(), vrf_src);

    let mut vrf_dst = VrfConfig::new("DST");
    vrf_dst.import_route_targets.insert("65001:77".into());
    vrf_dst.max_ecmp_paths = Some(1);
    r1.vrfs.insert("DST".into(), vrf_dst);

    r1.interfaces.insert(
        "Eth10".into(),
        make_iface("Eth10", Some("10.77.1.1/30"), None, Some("SRC")),
    );
    r1.interfaces.insert(
        "Eth11".into(),
        make_iface("Eth11", Some("10.77.2.1/30"), None, Some("SRC")),
    );
    let mut s1 = make_static(
        "198.51.200.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 77, 1, 2)),
        },
    );
    s1.vrf = "SRC".into();
    let mut s2 = make_static(
        "198.51.200.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 77, 2, 2)),
        },
    );
    s2.vrf = "SRC".into();
    r1.routing_mut().static_routes.push(s1);
    r1.routing_mut().static_routes.push(s2);

    let r1_pol2 = Arc::make_mut(&mut r1.policy);
    r1_pol2.route_policies.insert(
        "RES_POL",
        RoutePolicy {
            name: "RES_POL".into(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );
    let mut b_res = BgpProcess::new(65001);
    b_res.vrf = "SRC".into();
    b_res.resolution_import_policy = Some("RES_POL".into());
    r1.routing_mut().bgp_processes.push(b_res);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("r1", "Eth1", "r2", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let dst_rib = dp.vrf_rib("r1", "DST").expect("DST rib");
    assert!(dst_rib.routes_for_prefix(ipp("198.51.200.0/24")).is_some());
    let src_rib = dp.vrf_rib("r1", "SRC").expect("SRC rib");
    assert!(
        !src_rib
            .routes_for_prefix(ipp("198.51.200.0/24"))
            .expect("ecmp routes")
            .is_empty()
    );
}
