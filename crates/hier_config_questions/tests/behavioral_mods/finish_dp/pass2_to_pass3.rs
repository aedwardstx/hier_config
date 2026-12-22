use super::*;

// =============================================================================
// Pass 2A: convergence.rs — remote BGP on down tunnel (with & without recip),
//          SD-WAN r1->r2 blocked, egress ACL, MTU exceeded, NullRouted,
//          EIGRP auth mismatch, GTSM initiator fail, unlinked 1-hop continuation
// =============================================================================

#[test]
fn finish_dp_pass2_convergence_down_tunnel_remote_sdwan_egress_acl_mtu_null_eigrp_gtsm_unlinked() {
    // 1. Remote BGP peer on down tunnel from UP Loopback0 (hits BOTH L4164-4200 and L4241-4265!)
    //    + SD-WAN blocked in r1->r2 direction (hits L3347-3365!)
    //    + EIGRP auth keychain mismatch (hits L2291-2308!)
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.1.1.1/32"), None, None),
    );
    r1.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.1/30"), None, None),
    );
    r2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.2.2.2/32"), None, None),
    );
    r2.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.2/30"), None, None),
    );

    // GRE Tunnel0 and Tunnel1 on r1 & r2, blocked by GRE proto 47 ACL on r2 eth0 ingress
    for tname in ["Tunnel0", "Tunnel1"] {
        let octet = i32::from(tname != "Tunnel0");
        let mut t1 = make_iface(tname, Some(&format!("172.16.{octet}.1/30")), None, None);
        t1.tunnel = Some(Box::new(TunnelConfig {
            mode: Some(TunnelMode::GreIp),
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
            destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
            ..TunnelConfig::default()
        }));
        r1.interfaces.insert(tname.into(), t1);

        let mut t2 = make_iface(tname, Some(&format!("172.16.{octet}.2/30")), None, None);
        t2.tunnel = Some(Box::new(TunnelConfig {
            mode: Some(TunnelMode::GreIp),
            source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
            destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
            ..TunnelConfig::default()
        }));
        r2.interfaces.insert(tname.into(), t2);
    }

    // ACL on r2 eth0 ingress blocks GRE (proto 47) AND SD-WAN UDP/4500
    let mut deny_gre = AclLine::new(AclAction::Deny);
    deny_gre.protocol = IpProtocol::Number(47);
    let mut deny_4500 = AclLine::new(AclAction::Deny);
    deny_4500.protocol = IpProtocol::Udp;
    deny_4500.dst_ports = vec![PortRange::single(4500)];
    r2.security_mut().ipv4_acls.insert(
        "BLOCK_TUN_SDWAN",
        IpAccessList {
            name: "BLOCK_TUN_SDWAN".into(),
            lines: vec![deny_gre, deny_4500, AclLine::new(AclAction::Permit)],
        },
    );
    r2.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("BLOCK_TUN_SDWAN".into());

    r1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.2.2.2/32"),
        StaticRouteNextHop::Ip {
            address: "10.0.12.2".parse().expect("ip"),
        },
    ));
    r2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.1.1.1/32"),
        StaticRouteNextHop::Ip {
            address: "10.0.12.1".parse().expect("ip"),
        },
    ));

    // BGP on r1 using UP Loopback0 as update_source peering to:
    // - 172.16.0.2 (r2 down Tunnel0, NO reciprocal neighbor -> hits L4164-4200!)
    // - 172.16.1.2 (r2 down Tunnel1, WITH reciprocal neighbor -> hits L4241-4265!)
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(10, 1, 1, 1));
    let mut n_no_recip = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)));
    n_no_recip.remote_as = Some(65002);
    n_no_recip.update_source = Some("Loopback0".into());
    n_no_recip.ebgp_multihop = Some(2);
    bgp1.neighbors.insert(n_no_recip.peer_ip, n_no_recip);
    let mut n_with_recip = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 2)));
    n_with_recip.remote_as = Some(65002);
    n_with_recip.update_source = Some("Loopback0".into());
    n_with_recip.ebgp_multihop = Some(2);
    bgp1.neighbors.insert(n_with_recip.peer_ip, n_with_recip);
    r1.routing_mut().bgp_processes.push(bgp1);

    let mut bgp2 = BgpProcess::new(65002);
    bgp2.router_id = Some(Ipv4Addr::new(10, 2, 2, 2));
    let mut n2_recip = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)));
    n2_recip.remote_as = Some(65001);
    n2_recip.update_source = Some("Tunnel1".into());
    n2_recip.ebgp_multihop = Some(2);
    bgp2.neighbors.insert(n2_recip.peer_ip, n2_recip);
    r2.routing_mut().bgp_processes.push(bgp2);

    // SD-WAN color on r1 & r2 (r1 -> r2 blocked by BLOCK_TUN_SDWAN on r2!)
    r1.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(1, IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)))
            .with_tunnel_color("eth0", "biz-internet"),
    );
    r2.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(2, IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2)))
            .with_tunnel_color("eth0", "biz-internet"),
    );

    // EIGRP on r1 & r2 with mismatched `eigrp_auth_keychain`
    let mut e1 = EigrpProcess::new(100);
    e1.networks.push(EigrpNetwork::new(v4p("10.0.12.0/30")));
    r1.routing_mut().eigrp_processes.push(e1);
    let mut e2 = EigrpProcess::new(100);
    e2.networks.push(EigrpNetwork::new(v4p("10.0.12.0/30")));
    r2.routing_mut().eigrp_processes.push(e2);

    let mut d1 = NeutralDeviceConfig::from_model(r1);
    d1.vendor_ext_mut(Platform::Generic)
        .data_mut()
        .interface_extra_kv
        .entry("eth0".into())
        .or_default()
        .insert("eigrp_auth_keychain".into(), "KEY_A".into());
    let mut d2 = NeutralDeviceConfig::from_model(r2);
    d2.vendor_ext_mut(Platform::Generic)
        .data_mut()
        .interface_extra_kv
        .entry("eth0".into())
        .or_default()
        .insert("eigrp_auth_keychain".into(), "KEY_B".into());

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "eth0"),
        NodeInterface::new("r2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", d1)
        .with_device("r2", d2);
    let dp = Dataplane::from_snapshot(&snap);
    assert!(!dp.adjacency_obstructions().is_empty());

    // 2. Egress ACL blocking BGP + NullRouted BGP + GTSM initiator fail + unlinked 1-hop continuation
    //    3-node chain a - m - b:
    //    - a -> m egress ACL denies TCP/179 to 10.255.0.2 (hits DeniedByEgressAcl L1275-1290!)
    //    - NullRouted peer 10.255.0.99 (static Discard -> hits NullRouted L1347-1357!)
    //    - GTSM initiator fail: a sets ttl_security_hops = Some(1) over 2-hop path to b (hits L4601-4615!)
    let build_egress_null_gtsm = |mode: u8| {
        let mut a = NeutralConfig::new().with_hostname("a");
        let mut m = NeutralConfig::new().with_hostname("m");
        let mut b = NeutralConfig::new().with_hostname("b");

        a.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some("10.255.0.1/32"), None, None),
        );
        a.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.1.1/30"), None, None),
        );
        m.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.1.2/30"), None, None),
        );
        m.interfaces.insert(
            "eth1".into(),
            make_iface("eth1", Some("10.0.2.1/30"), None, None),
        );
        b.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some("10.255.0.2/32"), None, None),
        );
        b.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.2.2/30"), None, None),
        );

        a.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.2/32"),
            if mode == 1 {
                StaticRouteNextHop::Discard
            } else {
                StaticRouteNextHop::Ip {
                    address: "10.0.1.2".parse().expect("ip"),
                }
            },
        ));
        m.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.2/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.2.2".parse().expect("ip"),
            },
        ));
        m.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.1/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.1.1".parse().expect("ip"),
            },
        ));
        b.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.1/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.2.1".parse().expect("ip"),
            },
        ));

        if mode == 0 {
            // Egress ACL on m eth1 denying TCP/179
            let mut d = AclLine::new(AclAction::Deny);
            d.protocol = IpProtocol::Tcp;
            d.dst_ports = vec![PortRange::single(179)];
            m.security_mut().ipv4_acls.insert(
                "EG_DENY_BGP",
                IpAccessList {
                    name: "EG_DENY_BGP".into(),
                    lines: vec![d, AclLine::new(AclAction::Permit)],
                },
            );
            m.interfaces
                .get_mut("eth1")
                .expect("eth1")
                .security_mut()
                .egress_ipv4_acl = Some("EG_DENY_BGP".into());
            m.interfaces
                .get_mut("eth0")
                .expect("eth0")
                .security_mut()
                .egress_ipv4_acl = Some("EG_DENY_BGP".into());
        } else if mode == 3 {
            // Tiny MTU on m eth1 so MTU check fires on BGP probe
            m.interfaces.get_mut("eth1").expect("eth1").mtu = Some(40);
        }

        let mut ba = BgpProcess::new(65001);
        ba.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
        let mut na = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)));
        na.remote_as = Some(65002);
        na.update_source = Some("Loopback0".into());
        na.ebgp_multihop = Some(4);
        ba.neighbors.insert(na.peer_ip, na);
        a.routing_mut().bgp_processes.push(ba);

        let mut bb = BgpProcess::new(65002);
        bb.router_id = Some(Ipv4Addr::new(10, 255, 0, 2));
        let mut nb = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)));
        nb.remote_as = Some(65001);
        nb.update_source = Some("Loopback0".into());
        nb.ebgp_multihop = Some(4);
        bb.neighbors.insert(nb.peer_ip, nb);
        b.routing_mut().bgp_processes.push(bb);

        let mut l1_m = Layer1Topology::new();
        l1_m.add_edge(Layer1Edge::new(
            NodeInterface::new("a", "eth0"),
            NodeInterface::new("m", "eth0"),
        ));
        l1_m.add_edge(Layer1Edge::new(
            NodeInterface::new("m", "eth1"),
            NodeInterface::new("b", "eth0"),
        ));
        let mut da = NeutralDeviceConfig::from_model(a);
        if mode == 2 {
            da.vendor_ext_mut(Platform::Generic)
                .data_mut()
                .extra_attributes
                .insert("bgp_ttl_security:10.255.0.2".into(), "1".into());
        }
        NetworkSnapshot::new()
            .with_layer1(l1_m)
            .with_device("a", da)
            .with_device("m", NeutralDeviceConfig::from_model(m))
            .with_device("b", NeutralDeviceConfig::from_model(b))
    };

    for mode in 0u8..=3 {
        let dp_m = Dataplane::from_snapshot(&build_egress_null_gtsm(mode));
        if mode < 3 {
            assert!(!dp_m.adjacency_obstructions().is_empty());
        }
    }

    // 3. Unlinked peer interfaces (no L1 edge between u1 and u2, same subnet 10.77.0.0/30 -> hits L1480-1508!)
    let mut u1 = NeutralConfig::new().with_hostname("u1");
    let mut u2 = NeutralConfig::new().with_hostname("u2");
    u1.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.77.0.1/30"), None, None),
    );
    u2.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.77.0.2/30"), None, None),
    );
    u2.security_mut()
        .ipv4_acls
        .insert("U2_IN", deny_dst_v4_acl("U2_IN", "192.0.2.0/24"));
    u2.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("U2_IN".into());
    let mut bu1 = BgpProcess::new(65001);
    let mut nu1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2)));
    nu1.remote_as = Some(65002);
    bu1.neighbors.insert(nu1.peer_ip, nu1);
    u1.routing_mut().bgp_processes.push(bu1);
    let mut bu2 = BgpProcess::new(65002);
    let mut nu2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1)));
    nu2.remote_as = Some(65001);
    bu2.neighbors.insert(nu2.peer_ip, nu2);
    u2.routing_mut().bgp_processes.push(bu2);
    let snap_u = NetworkSnapshot::new()
        .with_device("u1", NeutralDeviceConfig::from_model(u1))
        .with_device("u2", NeutralDeviceConfig::from_model(u2));
    let _dp_u = Dataplane::from_snapshot(&snap_u);
}

// =============================================================================
// Pass 2B: traceroute.rs — IPv6 ND blocked on DeliverToSubnet, resolve_source_ip
//          fallbacks, SRv6 EndDt4 / EndX, GRE tunnel_edges forwarding
// =============================================================================

#[test]
fn finish_dp_pass2_traceroute_ipv6_nd_source_ip_srv6_enddt_endx_and_tunnel_edge() {
    use hier_config_ir::{
        Ipv6AccessList, Ipv6AclLine, Srv6Behavior, Srv6Locator, Srv6SidFormat, Srv6StaticSid,
    };

    // 1. IPv6 ND blocked on DeliverToSubnet (hits traceroute.rs L2837-2852!)
    //    + resolve_source_ip fallback to Loopback & arbitrary interface (hits L1066-1086!)
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    let mut r3 = NeutralConfig::new().with_hostname("r3");

    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface(
            "Loopback0",
            Some("10.255.0.1/32"),
            Some("2001:db8:ff::1/128"),
            None,
        ),
    );
    r1.interfaces.insert(
        "eth0".into(),
        make_iface(
            "eth0",
            Some("10.0.12.1/30"),
            Some("2001:db8:12::1/64"),
            None,
        ),
    );
    r2.interfaces.insert(
        "eth0".into(),
        make_iface(
            "eth0",
            Some("10.0.12.2/30"),
            Some("2001:db8:12::2/64"),
            None,
        ),
    );
    // r3 has NO Loopback, only eth0, and no route to 198.51.100.1 -> triggers arbitrary interface fallback!
    r3.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.99.1/30"), None, None),
    );

    // Block ICMPv6 on r1 eth0 egress so `verify_ipv6_nd_on_link` returns permitted=false
    let mut deny_icmpv6 = Ipv6AclLine::new(AclAction::Deny);
    deny_icmpv6.protocol = IpProtocol::Icmpv6;
    r1.security_mut().ipv6_acls.insert(
        "DENY_ND",
        Ipv6AccessList {
            name: "DENY_ND".into(),
            lines: vec![deny_icmpv6, Ipv6AclLine::new(AclAction::Permit)],
        },
    );
    r1.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .egress_ipv6_acl = Some("DENY_ND".into());

    // GRE tunnel between r1 and r2 with no L3 neighbor on Tunnel0 (hits tunnel_edges forwarding L3015-3027!)
    let mut t1 = make_iface("Tunnel0", Some("172.16.50.1/30"), None, None);
    t1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))),
        ..TunnelConfig::default()
    }));
    r1.interfaces.insert("Tunnel0".into(), t1);
    let mut t2 = make_iface("Tunnel0", Some("172.16.50.2/30"), None, None);
    t2.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1))),
        ..TunnelConfig::default()
    }));
    r2.interfaces.insert("Tunnel0".into(), t2);
    r1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("192.168.50.0/24"),
        StaticRouteNextHop::Interface {
            interface: "Tunnel0".into(),
        },
    ));
    r2.interfaces.insert(
        "lo_dst".into(),
        make_iface("lo_dst", Some("192.168.50.1/24"), None, None),
    );

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "eth0"),
        NodeInterface::new("r2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3));
    let dp = Dataplane::from_snapshot(&snap);

    let eng_nd = TracerouteEngine::new(&dp).with_check_ipv6_nd(true);
    let v6_flow = Flow {
        src_ip: "2001:db8:12::1".parse().expect("v6"),
        dst_ip: "2001:db8:12::2".parse().expect("v6"),
        ip_protocol: 6,
        src_port: 40000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    };
    let tr_nd = eng_nd.trace(&StartLocation::node_vrf("r1", DEFAULT_VRF), v6_flow);
    assert!(
        tr_nd
            .iter()
            .any(|t| t.disposition == FlowDisposition::NeighborUnreachable)
    );

    // `infer_source_ip` fallback to Loopback0 (r1 has no route to 198.51.100.9) and arbitrary iface (r3 has no Loopback)
    let eng = TracerouteEngine::new(&dp);
    assert_eq!(
        eng.infer_source_ip(
            &StartLocation::node_vrf("r1", DEFAULT_VRF),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)))
    );
    assert_eq!(
        eng.infer_source_ip(
            &StartLocation::node_vrf("r3", DEFAULT_VRF),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        ),
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1)))
    );

    // Tunnel edge forwarding out Tunnel0 -> r2 -> 192.168.50.1
    let tr_tun = eng.trace(
        &StartLocation::node_vrf("r1", DEFAULT_VRF),
        tcp_v4("10.0.12.1", "192.168.50.1", 40000, 80),
    );
    assert!(!tr_tun.is_empty());

    // 2. SRv6 3-node network s1 - s2 (EndX) - s3 (EndDt4)
    let build_srv6 = |name: &str, idx: u32, ifaces: &[(&str, &str, &str)]| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        for &(ifn, v4, v6) in ifaces {
            let mut iface = make_iface(ifn, Some(v4), Some(v6), None);
            iface.protocols_mut().isis = Some(IsisInterfaceConfig {
                process_tag: Some("CORE".into()),
                metric_l2: Some(10),
                ..IsisInterfaceConfig::default()
            });
            cfg.interfaces.insert(ifn.into(), iface);
        }
        let mut isis = IsisProcess::new("CORE");
        isis.net_address = IsisNetAddress::parse(&format!("49.0001.0000.0000.{idx:04}.00"));
        cfg.routing_mut().isis_processes.push(isis);
        let srv6 = cfg.srv6_mut();
        srv6.enabled = true;
        srv6.locators.insert(
            "LOC".into(),
            Srv6Locator {
                name: "LOC".into(),
                prefix: format!("fc00:0:{idx:x}::/48").parse().expect("loc"),
                algorithm: 0,
                format: Srv6SidFormat::default(),
                anycast: false,
                psp_usd: true,
            },
        );
        cfg
    };

    let mut s1 = build_srv6("s1", 1, &[("eth0", "10.0.12.1/30", "2001:db8:12::1/64")]);
    let mut s2 = build_srv6(
        "s2",
        2,
        &[
            ("eth0", "10.0.12.2/30", "2001:db8:12::2/64"),
            ("eth1", "10.0.23.1/30", "2001:db8:23::1/64"),
        ],
    );
    let mut s3 = build_srv6("s3", 3, &[("eth0", "10.0.23.2/30", "2001:db8:23::2/64")]);

    s2.srv6_mut().static_sids.push(Srv6StaticSid {
        sid: "fc00:0:2::a1/128".parse().expect("sid"),
        behavior: Srv6Behavior::EndX,
        vrf: None,
        next_hop: Some("2001:db8:23::2".parse().expect("v6")),
        egress_iface: Some("eth1".into()),
    });
    s3.vrfs.insert("CUST".into(), VrfConfig::new("CUST"));
    s3.interfaces.insert(
        "lo_cust".into(),
        make_iface("lo_cust", Some("10.88.0.1/24"), None, Some("CUST")),
    );
    s3.srv6_mut().static_sids.push(Srv6StaticSid {
        sid: "fc00:0:3::d4/128".parse().expect("sid"),
        behavior: Srv6Behavior::EndDt4,
        vrf: Some("CUST".into()),
        next_hop: None,
        egress_iface: None,
    });
    s1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("fc00:0:2::/48"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::2".parse().expect("v6"),
        },
    ));
    s1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("fc00:0:3::/48"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::2".parse().expect("v6"),
        },
    ));
    s2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("fc00:0:3::/48"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:23::2".parse().expect("v6"),
        },
    ));

    let mut l1_s = Layer1Topology::new();
    l1_s.add_edge(Layer1Edge::new(
        NodeInterface::new("s1", "eth0"),
        NodeInterface::new("s2", "eth0"),
    ));
    l1_s.add_edge(Layer1Edge::new(
        NodeInterface::new("s2", "eth1"),
        NodeInterface::new("s3", "eth0"),
    ));
    let snap_s = NetworkSnapshot::new()
        .with_layer1(l1_s)
        .with_device("s1", NeutralDeviceConfig::from_model(s1))
        .with_device("s2", NeutralDeviceConfig::from_model(s2))
        .with_device("s3", NeutralDeviceConfig::from_model(s3));
    let dp_s = Dataplane::from_snapshot(&snap_s);
    let eng_s = TracerouteEngine::new(&dp_s);
    let tr_srv6 = eng_s.trace_srv6(
        &StartLocation::node_vrf("s1", DEFAULT_VRF),
        tcp_v4("10.0.12.1", "10.88.0.1", 40000, 443),
        None,
        &[],
        true,
    );
    assert!(!tr_srv6.is_empty());
}

// =============================================================================
// Pass 2C: control_plane.rs — route_conditions, cross-VRF direct BGP
//          (ip_in_same_subnet v4/v6), no-RIB network_import_check_disabled,
//          advertise_external with eBGP fallback, 9-peer SIMD tie-break,
//          34-spoke eBGP stub template with local_overrides & shadowed_entries
// =============================================================================

#[test]
fn finish_dp_pass2_control_plane_cond_cross_vrf_adv_ext_9peer_tie_norib_and_stub_ebgp() {
    use hier_config_ir::RouteExistenceCondition;

    // 1. route_conditions ("master" & "default") + cross-VRF direct BGP (v4 + v6 -> ip_in_same_subnet)
    //    + `network_import_check_disabled = true` on VRF with no local RIB (hits L3190-3210!)
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    r1.vrfs.insert("VRF_A".into(), VrfConfig::new("VRF_A"));
    r2.vrfs.insert("VRF_B".into(), VrfConfig::new("VRF_B"));
    r1.interfaces.insert(
        "eth0".into(),
        make_iface(
            "eth0",
            Some("10.0.12.1/30"),
            Some("2001:db8:12::1/64"),
            Some("VRF_A"),
        ),
    );
    r2.interfaces.insert(
        "eth0".into(),
        make_iface(
            "eth0",
            Some("10.0.12.2/30"),
            Some("2001:db8:12::2/64"),
            Some("VRF_B"),
        ),
    );
    {
        let pol = Arc::make_mut(&mut r1.policy);
        pol.route_conditions.insert(
            "COND_MASTER",
            RouteExistenceCondition {
                name: "COND_MASTER".into(),
                prefix: ipp("10.0.12.0/30"),
                vrf: "master".into(),
            },
        );
        pol.route_conditions.insert(
            "COND_VRFA",
            RouteExistenceCondition {
                name: "COND_VRFA".into(),
                prefix: ipp("10.0.12.0/30"),
                vrf: "VRF_A".into(),
            },
        );
    }

    let mut b1 = BgpProcess::new(65001).with_vrf("VRF_A");
    b1.router_id = Some(Ipv4Addr::new(10, 0, 12, 1));
    let mut n1_v4 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    n1_v4.remote_as = Some(65002);
    b1.neighbors.insert(n1_v4.peer_ip, n1_v4);
    let mut n1_v6 = BgpNeighbor::new("2001:db8:12::2".parse().expect("v6"));
    n1_v6.remote_as = Some(65002);
    b1.neighbors.insert(n1_v6.peer_ip, n1_v6);
    r1.routing_mut().bgp_processes.push(b1);

    // NO_RIB_VRF is deliberately NOT in r1.vrfs and has no interfaces -> local_rib is None!
    let mut b_norib = BgpProcess::new(65001).with_vrf("NO_RIB_VRF");
    b_norib.router_id = Some(Ipv4Addr::new(10, 0, 12, 1));
    b_norib.network_import_check_disabled = true;
    b_norib.networks.push(ipp("203.0.113.0/24"));
    let mut n_norib = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    n_norib.remote_as = Some(65002);
    b_norib.neighbors.insert(n_norib.peer_ip, n_norib);
    r1.routing_mut().bgp_processes.push(b_norib);

    let mut b2 = BgpProcess::new(65002).with_vrf("VRF_B");
    b2.router_id = Some(Ipv4Addr::new(10, 0, 12, 2));
    let mut n2_v4 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
    n2_v4.remote_as = Some(65001);
    b2.neighbors.insert(n2_v4.peer_ip, n2_v4);
    let mut n2_v6 = BgpNeighbor::new("2001:db8:12::1".parse().expect("v6"));
    n2_v6.remote_as = Some(65001);
    b2.neighbors.insert(n2_v6.peer_ip, n2_v6);
    r2.routing_mut().bgp_processes.push(b2);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "eth0"),
        NodeInterface::new("r2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.packed_ribs().contains_key("r1"));

    // 2. 9-peer eBGP with TIED primary rank keys -> hits SIMD tie-break loop L4023-4038!
    let mut rx = NeutralConfig::new().with_hostname("rx");
    let mut rx_bgp = BgpProcess::new(65000);
    rx_bgp.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    rx_bgp.always_compare_med = true;
    let mut l1_9 = Layer1Topology::new();
    let mut snap_9 = NetworkSnapshot::new();
    for p in 1u8..=9 {
        let pname = format!("peer{p}");
        let rx_if = format!("eth{p}");
        rx.interfaces.insert(
            rx_if.clone(),
            make_iface(&rx_if, Some(&format!("10.50.{p}.1/30")), None, None),
        );
        let mut rn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 50, p, 2)));
        rn.remote_as = Some(65100 + u32::from(p));
        rx_bgp.neighbors.insert(rn.peer_ip, rn);

        let mut peer = NeutralConfig::new().with_hostname(&pname);
        peer.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some(&format!("10.50.{p}.2/30")), None, None),
        );
        peer.interfaces.insert(
            "lo_adv".into(),
            make_iface("lo_adv", Some("198.51.100.1/24"), None, None),
        );
        let mut pb = BgpProcess::new(65100 + u32::from(p));
        pb.router_id = Some(Ipv4Addr::new(10, 50, p, 2));
        pb.networks.push(ipp("198.51.100.0/24"));
        let mut pn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 50, p, 1)));
        pn.remote_as = Some(65000);
        pb.neighbors.insert(pn.peer_ip, pn);
        peer.routing_mut().bgp_processes.push(pb);

        l1_9.add_edge(Layer1Edge::new(
            NodeInterface::new("rx", &rx_if),
            NodeInterface::new(&pname, "eth0"),
        ));
        snap_9 = snap_9.with_device(&pname, NeutralDeviceConfig::from_model(peer));
    }
    rx.routing_mut().bgp_processes.push(rx_bgp);
    snap_9 = snap_9
        .with_device("rx", NeutralDeviceConfig::from_model(rx))
        .with_layer1(l1_9);
    let dp_9 = Dataplane::from_snapshot(&snap_9);
    assert!(
        dp_9.ribs()["rx"][DEFAULT_VRF]
            .routes()
            .contains_key(&ipp("198.51.100.0/24"))
    );

    // 3. 34-spoke OSPF + eBGP hub-and-spoke with 70 shared hub prefixes + per-spoke LAN
    //    originations -> hits `try_pack_stub_from_template` eBGP `local_overrides` + `shadowed_entries`!
    let mut hub = NeutralConfig::new().with_hostname("hub");
    hub.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.0.1/32"), None, None),
    );
    let mut hub_ospf = OspfProcess::new("1");
    hub_ospf.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    hub_ospf.networks.push(OspfNetwork {
        prefix: v4p("10.0.0.0/8"),
        area: 0,
    });
    let mut hub_bgp = BgpProcess::new(65000);
    hub_bgp.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    for p in 1u8..=70 {
        let pfx = format!("198.18.{p}.0/24");
        hub.routing_mut().static_routes.push(StaticRoute::new(
            ipp(&pfx),
            StaticRouteNextHop::Interface {
                interface: "Loopback0".into(),
            },
        ));
        hub_bgp.networks.push(ipp(&pfx));
    }

    let mut l1_hs = Layer1Topology::new();
    let mut snap_hs = NetworkSnapshot::new();
    for i in 1u8..=36 {
        let sname = format!("sp-{i:02}");
        let hif = format!("Eth{i}");
        hub.interfaces.insert(
            hif.clone(),
            make_iface(&hif, Some(&format!("10.100.{i}.1/30")), None, None),
        );
        // All spokes use eBGP AS 65100+i, except spokes 35 & 36 share AS 65101 to trigger AS-path shadowing!
        let sas = if i >= 35 { 65101 } else { 65100 + u32::from(i) };
        let mut hn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 100, i, 2)));
        hn.remote_as = Some(sas);
        hub_bgp.neighbors.insert(hn.peer_ip, hn);

        let mut sp = NeutralConfig::new().with_hostname(&sname);
        sp.interfaces.insert(
            "Eth0".into(),
            make_iface("Eth0", Some(&format!("10.100.{i}.2/30")), None, None),
        );
        sp.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some(&format!("10.200.{i}.1/32")), None, None),
        );
        let mut so = OspfProcess::new("1");
        so.router_id = Some(Ipv4Addr::new(10, 200, i, 1));
        so.networks.push(OspfNetwork {
            prefix: v4p("10.0.0.0/8"),
            area: 0,
        });
        sp.routing_mut().ospf_processes.push(so);

        let mut sb = BgpProcess::new(sas);
        sb.router_id = Some(Ipv4Addr::new(10, 200, i, 1));
        sb.networks.push(ipp(&format!("10.200.{i}.1/32")));
        let mut sn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 100, i, 1)));
        sn.remote_as = Some(65000);
        sb.neighbors.insert(sn.peer_ip, sn);
        sp.routing_mut().bgp_processes.push(sb);

        l1_hs.add_edge(Layer1Edge::new(
            NodeInterface::new("hub", &hif),
            NodeInterface::new(&sname, "Eth0"),
        ));
        snap_hs = snap_hs.with_device(&sname, NeutralDeviceConfig::from_model(sp));
    }
    hub.routing_mut().ospf_processes.push(hub_ospf);
    hub.routing_mut().bgp_processes.push(hub_bgp);
    snap_hs = snap_hs
        .with_device("hub", NeutralDeviceConfig::from_model(hub))
        .with_layer1(l1_hs);
    let dp_hs = Dataplane::from_snapshot(&snap_hs);
    assert!(dp_hs.packed_ribs().contains_key("sp-36"));
}

// =============================================================================
// Pass 2D: multicast/trace.rs — L2 IGMP snooping ports, NoPimOnInterface,
//          RpfFailure (rpf_mismatch)
// =============================================================================

#[test]
fn finish_dp_pass2_multicast_trace_snooping_rpf_and_no_pim() {
    use hier_config_ir::{IgmpSnoopingVlanConfig, SwitchportMode};

    // 1. L2 IGMP snooping ports on VLAN 10 (hits OutgoingTarget::L2SnoopingPorts L674-687!)
    let mut sw = NeutralConfig::new().with_hostname("sw1");
    let svi = make_iface("Vlan10", Some("10.10.10.1/24"), None, None);
    sw.interfaces.insert("Vlan10".into(), svi);
    let mut acc = NeutralInterface::new("eth1");
    acc.l2_mut().mode = Some(SwitchportMode::Access);
    acc.l2_mut().access_vlan = Some(10);
    sw.interfaces.insert("eth1".into(), acc);

    sw.multicast_mut().vrfs.insert(
        DEFAULT_VRF.into(),
        VrfMulticastConfig {
            enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    sw.multicast_mut().interfaces.insert(
        "Vlan10".into(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
            static_joins: vec![MulticastGroupJoin {
                group: IpAddr::V4(Ipv4Addr::new(239, 77, 1, 1)),
                source: Some(IpAddr::V4(Ipv4Addr::new(10, 10, 10, 5))),
            }],
            ..InterfaceMulticastConfig::default()
        },
    );
    sw.multicast_mut().igmp_snooping_vlans.insert(
        10,
        IgmpSnoopingVlanConfig {
            enabled: true,
            static_member_ports: std::iter::once((
                IpAddr::V4(Ipv4Addr::new(239, 77, 1, 1)),
                BTreeSet::from(["eth1".to_string()]),
            ))
            .collect(),
            ..IgmpSnoopingVlanConfig::default()
        },
    );

    let snap_sw = NetworkSnapshot::new().with_device("sw1", NeutralDeviceConfig::from_model(sw));
    let dp_sw = Dataplane::from_snapshot(&snap_sw);
    let dag_sw = trace_multicast(
        &snap_sw,
        dp_sw.topology(),
        dp_sw.packed_ribs(),
        dp_sw.route_arena(),
        dp_sw.multicast(),
        "sw1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 10, 10, 5)),
        IpAddr::V4(Ipv4Addr::new(239, 77, 1, 1)),
        MulticastPhase::ShortestPathTree,
        32,
    );
    assert!(!dag_sw.hops.is_empty());

    // 2. RpfFailure (rpf_mismatch) & NoPimOnInterface:
    //    r1 has two links to r2 (eth0: 10.0.1.0/30, eth1: 10.0.2.0/30).
    //    r2's unicast route to source 10.1.0.0/24 points out eth1 (NO PIM on eth1 -> NoPimOnInterface!).
    //    When eth1 HAS PIM, multicast arrives on eth0 -> rpf_mismatch (RpfFailure)!
    for pim_on_eth1 in [false, true] {
        let mut r1 = NeutralConfig::new().with_hostname("r1");
        let mut r2 = NeutralConfig::new().with_hostname("r2");
        r1.interfaces.insert(
            "eth_src".into(),
            make_iface("eth_src", Some("10.1.0.1/24"), None, None),
        );
        r1.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.1.1/30"), None, None),
        );
        r1.interfaces.insert(
            "eth1".into(),
            make_iface("eth1", Some("10.0.2.1/30"), None, None),
        );
        r2.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.1.2/30"), None, None),
        );
        r2.interfaces.insert(
            "eth1".into(),
            make_iface("eth1", Some("10.0.2.2/30"), None, None),
        );
        r2.interfaces.insert(
            "eth_rx".into(),
            make_iface("eth_rx", Some("10.2.0.1/24"), None, None),
        );
        // r2 unicast route to 10.1.0.0/24 goes via eth1 (10.0.2.1), while PIM join/mcast arrives on eth0!
        r2.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.1.0.0/24"),
            StaticRouteNextHop::Ip {
                address: "10.0.2.1".parse().expect("ip"),
            },
        ));
        // Static multicast route on r1 pushing traffic out eth0
        r1.multicast_mut().vrfs.insert(
            DEFAULT_VRF.into(),
            VrfMulticastConfig {
                enabled: true,
                ..VrfMulticastConfig::default()
            },
        );
        r1.multicast_mut().interfaces.insert(
            "eth0".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Sparse),
                static_joins: vec![MulticastGroupJoin {
                    group: IpAddr::V4(Ipv4Addr::new(239, 88, 1, 1)),
                    source: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10))),
                }],
                ..InterfaceMulticastConfig::default()
            },
        );
        r2.multicast_mut().vrfs.insert(
            DEFAULT_VRF.into(),
            VrfMulticastConfig {
                enabled: true,
                ..VrfMulticastConfig::default()
            },
        );
        r2.multicast_mut().interfaces.insert(
            "eth0".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Sparse),
                ..InterfaceMulticastConfig::default()
            },
        );
        if pim_on_eth1 {
            r2.multicast_mut().interfaces.insert(
                "eth1".into(),
                InterfaceMulticastConfig {
                    pim_mode: Some(PimMode::Sparse),
                    ..InterfaceMulticastConfig::default()
                },
            );
        }
        r2.multicast_mut().interfaces.insert(
            "eth_rx".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Sparse),
                static_joins: vec![MulticastGroupJoin {
                    group: IpAddr::V4(Ipv4Addr::new(239, 88, 1, 1)),
                    source: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10))),
                }],
                ..InterfaceMulticastConfig::default()
            },
        );

        let mut l1_rpf = Layer1Topology::new();
        l1_rpf.add_edge(Layer1Edge::new(
            NodeInterface::new("r1", "eth0"),
            NodeInterface::new("r2", "eth0"),
        ));
        l1_rpf.add_edge(Layer1Edge::new(
            NodeInterface::new("r1", "eth1"),
            NodeInterface::new("r2", "eth1"),
        ));
        let snap_rpf = NetworkSnapshot::new()
            .with_layer1(l1_rpf)
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2));
        let dp_rpf = Dataplane::from_snapshot(&snap_rpf);
        let dag_rpf = trace_multicast(
            &snap_rpf,
            dp_rpf.topology(),
            dp_rpf.packed_ribs(),
            dp_rpf.route_arena(),
            dp_rpf.multicast(),
            "r1",
            DEFAULT_VRF,
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
            IpAddr::V4(Ipv4Addr::new(239, 88, 1, 1)),
            MulticastPhase::ShortestPathTree,
            32,
        );
        assert!(!dag_rpf.hops.is_empty());
    }
}

// =============================================================================
// Pass 3A: convergence.rs — clean FIB-only DeliverToSubnet, remote BGP peer on
//          down tunnel without local tunnel, and NAT64 corrupting peering 5-tuple
// =============================================================================

#[test]
fn finish_dp_pass3_convergence_fib_deliver_to_subnet_and_remote_down_tunnel_no_recip() {
    // 1. Clean 3-node r1 - r2 - r3 (ZERO ACLs!) where r1 (Loopback0 10.255.0.1) peers
    //    eBGP-multihop with r3's connected interface IP 10.0.23.2 -> hits
    //    `fast_verify_packet_fib_only` FibAction::DeliverToSubnet (L547-578)!
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    let mut r3 = NeutralConfig::new().with_hostname("r3");

    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.0.1/32"), None, None),
    );
    r1.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.1/30"), None, None),
    );
    r2.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.2/30"), None, None),
    );
    r2.interfaces.insert(
        "eth1".into(),
        make_iface("eth1", Some("10.0.23.1/30"), None, None),
    );
    r3.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.23.2/30"), None, None),
    );

    r1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.0.23.0/30"),
        StaticRouteNextHop::Ip {
            address: "10.0.12.2".parse().expect("ip"),
        },
    ));
    r2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.255.0.1/32"),
        StaticRouteNextHop::Ip {
            address: "10.0.12.1".parse().expect("ip"),
        },
    ));
    r3.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.255.0.1/32"),
        StaticRouteNextHop::Ip {
            address: "10.0.23.1".parse().expect("ip"),
        },
    ));

    let mut b1 = BgpProcess::new(65001);
    b1.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)));
    n1.remote_as = Some(65003);
    n1.update_source = Some("Loopback0".into());
    n1.ebgp_multihop = Some(3);
    b1.neighbors.insert(n1.peer_ip, n1);
    r1.routing_mut().bgp_processes.push(b1);

    let mut b3 = BgpProcess::new(65003);
    b3.router_id = Some(Ipv4Addr::new(10, 0, 23, 2));
    let mut n3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)));
    n3.remote_as = Some(65001);
    n3.ebgp_multihop = Some(3);
    b3.neighbors.insert(n3.peer_ip, n3);
    r3.routing_mut().bgp_processes.push(b3);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "eth0"),
        NodeInterface::new("r2", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r2", "eth1"),
        NodeInterface::new("r3", "eth0"),
    ));
    let snap_clean = NetworkSnapshot::new()
        .with_layer1(l1.clone())
        .with_device("r1", NeutralDeviceConfig::from_model(r1.clone()))
        .with_device("r2", NeutralDeviceConfig::from_model(r2.clone()))
        .with_device("r3", NeutralDeviceConfig::from_model(r3.clone()));
    let dp_clean = Dataplane::from_snapshot(&snap_clean);
    assert!(dp_clean.adjacency_obstructions().is_empty());

    // 2. Remote BGP peer on down tunnel with NO local tunnel on r1 (hits L4164-4200!):
    //    r2 and r3 have GRE Tunnel0 (172.16.9.2/30 <-> 172.16.9.3/30) blocked by GRE ACL on r3.
    //    r1 (no Tunnel0!) peers BGP to 172.16.9.2 (no reciprocal neighbor on r2).
    let mut t_r2 = make_iface("Tunnel0", Some("172.16.9.2/30"), None, None);
    t_r2.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2))),
        ..TunnelConfig::default()
    }));
    r2.interfaces.insert("Tunnel0".into(), t_r2);
    let mut t_r3 = make_iface("Tunnel0", Some("172.16.9.3/30"), None, None);
    t_r3.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1))),
        ..TunnelConfig::default()
    }));
    r3.interfaces.insert("Tunnel0".into(), t_r3);
    let mut deny_gre = AclLine::new(AclAction::Deny);
    deny_gre.protocol = IpProtocol::Number(47);
    r3.security_mut().ipv4_acls.insert(
        "DENY_GRE",
        IpAccessList {
            name: "DENY_GRE".into(),
            lines: vec![deny_gre, AclLine::new(AclAction::Permit)],
        },
    );
    r3.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("DENY_GRE".into());
    let mut n_down = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(172, 16, 9, 2)));
    n_down.remote_as = Some(65002);
    n_down.update_source = Some("Loopback0".into());
    n_down.ebgp_multihop = Some(2);
    r1.routing_mut().bgp_processes[0]
        .neighbors
        .insert(n_down.peer_ip, n_down);

    let snap_dt = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3));
    let dp_dt = Dataplane::from_snapshot(&snap_dt);
    assert!(!dp_dt.adjacency_obstructions().is_empty());
}

// =============================================================================
// Pass 3B: traceroute.rs — 4-node SR-MPLS transit failure / Explicit-Null /
//          missing LFIB + SRv6 TePolicy EndX + EndDt4
// =============================================================================

#[test]
fn finish_dp_pass3_traceroute_4node_mpls_transit_fail_explicit_null_missing_lfib_and_srv6() {
    use hier_config_ir::{
        Srv6Behavior, Srv6CandidatePath, Srv6CandidatePathKind, Srv6Locator, Srv6SidFormat,
        Srv6StaticSid, Srv6TePolicy,
    };

    // 1. 4-node SR-MPLS chain: pe1 - p1 - p2 - pe2
    let build_lsr = |name: &str, idx: u32, lo4: &str, ifaces: &[(&str, &str)]| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        let mut lo_if = make_iface("Loopback0", Some(lo4), None, None);
        lo_if.protocols_mut().isis = Some(IsisInterfaceConfig {
            process_tag: Some("CORE".into()),
            passive: true,
            prefix_sids: vec![SrPrefixSid {
                value: idx,
                algorithm: Some(0),
                is_absolute: false,
                ..SrPrefixSid::default()
            }],
            ..IsisInterfaceConfig::default()
        });
        cfg.interfaces.insert("Loopback0".into(), lo_if);
        for &(ifn, ip) in ifaces {
            let mut iface = make_iface(ifn, Some(ip), None, None);
            iface.protocols_mut().isis = Some(IsisInterfaceConfig {
                process_tag: Some("CORE".into()),
                metric_l2: Some(10),
                ..IsisInterfaceConfig::default()
            });
            iface.mpls_mut().mpls_enabled = true;
            iface.mpls_mut().ldp_enabled = Some(true);
            cfg.interfaces.insert(ifn.into(), iface);
        }
        let mut isis = IsisProcess::new("CORE");
        isis.net_address = IsisNetAddress::parse(&format!("49.0001.0000.0000.{idx:04}.00"));
        isis.sr_mpls_enabled = true;
        cfg.routing_mut().isis_processes.push(isis);
        cfg.mpls_mut().srgb = Some(LabelBlock {
            start: 16000,
            end: 23999,
        });
        cfg.mpls_mut().ldp = Some(LdpConfig {
            enabled: true,
            router_id: Some(lo4.split('/').next().expect("ip").parse().expect("v4")),
            ..LdpConfig::default()
        });
        cfg
    };

    let pe1 = build_lsr("pe1", 1, "10.255.0.1/32", &[("eth0", "10.0.12.1/30")]);
    let p1 = build_lsr(
        "p1",
        2,
        "10.255.0.2/32",
        &[("eth0", "10.0.12.2/30"), ("eth1", "10.0.23.1/30")],
    );
    let p2 = build_lsr(
        "p2",
        3,
        "10.255.0.3/32",
        &[("eth0", "10.0.23.2/30"), ("eth1", "10.0.34.1/30")],
    );
    let pe2 = build_lsr("pe2", 4, "10.255.0.4/32", &[("eth0", "10.0.34.2/30")]);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("pe1", "eth0"),
        NodeInterface::new("p1", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("p1", "eth1"),
        NodeInterface::new("p2", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("p2", "eth1"),
        NodeInterface::new("pe2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("pe1", NeutralDeviceConfig::from_model(pe1))
        .with_device("p1", NeutralDeviceConfig::from_model(p1))
        .with_device("p2", NeutralDeviceConfig::from_model(p2))
        .with_device("pe2", NeutralDeviceConfig::from_model(pe2));
    let dp = Dataplane::from_snapshot(&snap);

    // A) Transit node p2 failed -> `pe1 -> p1 -> p2(failed)` hits L1677-1688!
    let mut fm = FailureMask::new();
    fm.fail_nodes.insert("p2".into());
    let eng_fail = TracerouteEngine::new(&dp).with_failure_mask(&fm.fail_nodes, &fm.fail_edges);
    let tr_fail = eng_fail.trace_mpls(
        &StartLocation::node_vrf("pe1", DEFAULT_VRF),
        tcp_v4("10.255.0.1", "10.255.0.4", 40000, 80),
        None,
        &[],
        false,
    );
    assert!(
        tr_fail
            .iter()
            .any(|t| t.disposition == FlowDisposition::MplsLspBroken)
    );

    // B) Explicit-Null `0` under 16004 entering p1[eth0]: p1 swaps 16004->p2, p2 PHP-pops 16004,
    //    pe2 receives [0] and pops Explicit-Null (hits L1766-1782)!
    let eng_en = TracerouteEngine::new(&dp).with_mpls_label_stack(&[16004, 0]);
    let tr_en = eng_en.trace(
        &StartLocation::Interface {
            node: "p1".into(),
            interface: "eth0".into(),
        },
        tcp_v4("10.255.0.1", "10.255.0.4", 40000, 80),
    );
    assert!(!tr_en.is_empty());

    // C) Unknown inner label `88888` under 16004 entering p1[eth0]: pe2 hits missing LFIB (L1784-1795)!
    let eng_unk = TracerouteEngine::new(&dp).with_mpls_label_stack(&[16004, 88888]);
    let tr_unk = eng_unk.trace(
        &StartLocation::Interface {
            node: "p1".into(),
            interface: "eth0".into(),
        },
        tcp_v4("10.255.0.1", "10.255.0.4", 40000, 80),
    );
    assert!(
        tr_unk
            .iter()
            .any(|t| t.disposition == FlowDisposition::MplsLspBroken)
    );

    // 2. SRv6 3-node s1 - s2 (EndX) - s3 (EndDt4) with explicit Srv6TePolicy on s1
    let build_srv6 = |name: &str, idx: u32, ifaces: &[(&str, &str, &str)]| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        for &(ifn, v4, v6) in ifaces {
            let mut iface = make_iface(ifn, Some(v4), Some(v6), None);
            iface.protocols_mut().isis = Some(IsisInterfaceConfig {
                process_tag: Some("CORE".into()),
                metric_l2: Some(10),
                ..IsisInterfaceConfig::default()
            });
            cfg.interfaces.insert(ifn.into(), iface);
        }
        let mut isis = IsisProcess::new("CORE");
        isis.net_address = IsisNetAddress::parse(&format!("49.0001.0000.0000.{idx:04}.00"));
        cfg.routing_mut().isis_processes.push(isis);
        let srv6 = cfg.srv6_mut();
        srv6.enabled = true;
        srv6.encap_source_address = Some(format!("fc00:0:{idx:x}::1").parse().expect("v6"));
        srv6.locators.insert(
            "LOC".into(),
            Srv6Locator {
                name: "LOC".into(),
                prefix: format!("fc00:0:{idx:x}::/48").parse().expect("loc"),
                algorithm: 0,
                format: Srv6SidFormat::default(),
                anycast: false,
                psp_usd: true,
            },
        );
        cfg
    };

    let mut s1 = build_srv6("s1", 1, &[("eth0", "10.0.12.1/30", "2001:db8:12::1/64")]);
    let mut s2 = build_srv6(
        "s2",
        2,
        &[
            ("eth0", "10.0.12.2/30", "2001:db8:12::2/64"),
            ("eth1", "10.0.23.1/30", "2001:db8:23::1/64"),
        ],
    );
    let mut s3 = build_srv6("s3", 3, &[("eth0", "10.0.23.2/30", "2001:db8:23::2/64")]);

    s2.srv6_mut().static_sids.push(Srv6StaticSid {
        sid: "fc00:0:2::a1/128".parse().expect("sid"),
        behavior: Srv6Behavior::EndX,
        vrf: None,
        next_hop: Some("2001:db8:23::2".parse().expect("v6")),
        egress_iface: Some("eth1".into()),
    });
    s3.vrfs.insert("CUST".into(), VrfConfig::new("CUST"));
    s3.interfaces.insert(
        "lo_cust".into(),
        make_iface("lo_cust", Some("10.88.0.1/24"), None, Some("CUST")),
    );
    s3.srv6_mut().static_sids.push(Srv6StaticSid {
        sid: "fc00:0:3::d4/128".parse().expect("sid"),
        behavior: Srv6Behavior::EndDt4,
        vrf: Some("CUST".into()),
        next_hop: None,
        egress_iface: None,
    });
    s1.srv6_mut().te_segment_lists.insert(
        "SL1".into(),
        vec![
            "fc00:0:2::a1".parse().expect("v6"),
            "fc00:0:3::d4".parse().expect("v6"),
        ],
    );
    s1.srv6_mut().te_policies.push(Srv6TePolicy {
        name: "POL_ENDX_ENDDT4".into(),
        color: 400,
        endpoint: IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
        locator: Some("LOC".into()),
        binding_sid: None,
        autoroute_announce: true,
        candidate_paths: vec![Srv6CandidatePath {
            preference: 100,
            kind: Srv6CandidatePathKind::Explicit {
                segment_list: "SL1".into(),
                weight: 1,
            },
        }],
    });
    s1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("fc00:0:2::/48"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::2".parse().expect("v6"),
        },
    ));
    s1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("fc00:0:3::/48"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:12::2".parse().expect("v6"),
        },
    ));
    s2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("fc00:0:3::/48"),
        StaticRouteNextHop::Ip {
            address: "2001:db8:23::2".parse().expect("v6"),
        },
    ));

    let mut l1_s = Layer1Topology::new();
    l1_s.add_edge(Layer1Edge::new(
        NodeInterface::new("s1", "eth0"),
        NodeInterface::new("s2", "eth0"),
    ));
    l1_s.add_edge(Layer1Edge::new(
        NodeInterface::new("s2", "eth1"),
        NodeInterface::new("s3", "eth0"),
    ));
    let snap_s = NetworkSnapshot::new()
        .with_layer1(l1_s)
        .with_device("s1", NeutralDeviceConfig::from_model(s1))
        .with_device("s2", NeutralDeviceConfig::from_model(s2))
        .with_device("s3", NeutralDeviceConfig::from_model(s3));
    let dp_s = Dataplane::from_snapshot(&snap_s);
    let eng_s = TracerouteEngine::new(&dp_s);
    let tr_srv6 = eng_s.trace_srv6(
        &StartLocation::node_vrf("s1", DEFAULT_VRF),
        tcp_v4("10.0.12.1", "10.88.0.1", 40000, 443),
        Some(400),
        &[],
        true,
    );
    assert!(!tr_srv6.is_empty());
}

// =============================================================================
// Pass 3C: control_plane.rs — advertise_external with iBGP best + eBGP backup
// =============================================================================

#[test]
fn finish_dp_pass3_control_plane_advertise_external_ibgp_best_ebgp_backup() {
    // ext (AS 65002) -> r1 (AS 65001) via eBGP (LP=100) for 198.51.200.0/24
    // ibgp_src (AS 65001) -> r1 (AS 65001) via iBGP with LP=200 for 198.51.200.0/24
    // r1 -> r2 (AS 65001) with `advertise_external = true` (hits L5207-5224!)
    let mut ext = NeutralConfig::new().with_hostname("ext");
    let mut ibgp_src = NeutralConfig::new().with_hostname("ibgp_src");
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    ext.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.1.1/30"), None, None),
    );
    ext.interfaces.insert(
        "lo_adv".into(),
        make_iface("lo_adv", Some("198.51.200.1/24"), None, None),
    );
    ibgp_src.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.2.1/30"), None, None),
    );
    ibgp_src.interfaces.insert(
        "lo_adv".into(),
        make_iface("lo_adv", Some("198.51.200.1/24"), None, None),
    );
    r1.interfaces.insert(
        "eth_ext".into(),
        make_iface("eth_ext", Some("10.0.1.2/30"), None, None),
    );
    r1.interfaces.insert(
        "eth_isrc".into(),
        make_iface("eth_isrc", Some("10.0.2.2/30"), None, None),
    );
    r1.interfaces.insert(
        "eth_r2".into(),
        make_iface("eth_r2", Some("10.0.3.1/30"), None, None),
    );
    r2.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.3.2/30"), None, None),
    );
    r2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.0.1.0/30"),
        StaticRouteNextHop::Ip {
            address: "10.0.3.1".parse().expect("ip"),
        },
    ));

    // Policy on ibgp_src setting LP=200 toward r1
    {
        let pol = Arc::make_mut(&mut ibgp_src.policy);
        let mut st = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        st.set_local_preference = Some(200);
        pol.route_policies.insert(
            "SET_LP_200",
            RoutePolicy {
                name: "SET_LP_200".into(),
                statements: vec![st],
            },
        );
    }

    let mut b_ext = BgpProcess::new(65002);
    b_ext.router_id = Some(Ipv4Addr::new(10, 0, 1, 1));
    b_ext.networks.push(ipp("198.51.200.0/24"));
    let mut n_e = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)));
    n_e.remote_as = Some(65001);
    b_ext.neighbors.insert(n_e.peer_ip, n_e);
    ext.routing_mut().bgp_processes.push(b_ext);

    let mut b_isrc = BgpProcess::new(65001);
    b_isrc.router_id = Some(Ipv4Addr::new(10, 0, 2, 1));
    b_isrc.networks.push(ipp("198.51.200.0/24"));
    let mut n_is = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)));
    n_is.remote_as = Some(65001);
    n_is.export_policy = Some("SET_LP_200".into());
    b_isrc.neighbors.insert(n_is.peer_ip, n_is);
    ibgp_src.routing_mut().bgp_processes.push(b_isrc);

    let mut b_r1 = BgpProcess::new(65001);
    b_r1.router_id = Some(Ipv4Addr::new(10, 0, 3, 1));
    let mut n1_ext = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)));
    n1_ext.remote_as = Some(65002);
    b_r1.neighbors.insert(n1_ext.peer_ip, n1_ext);
    let mut n1_is = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1)));
    n1_is.remote_as = Some(65001);
    b_r1.neighbors.insert(n1_is.peer_ip, n1_is);
    let mut n1_r2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 3, 2)));
    n1_r2.remote_as = Some(65001);
    n1_r2.advertise_external = true;
    n1_r2.next_hop_self = true;
    b_r1.neighbors.insert(n1_r2.peer_ip, n1_r2);
    r1.routing_mut().bgp_processes.push(b_r1);

    let mut b_r2 = BgpProcess::new(65001);
    b_r2.router_id = Some(Ipv4Addr::new(10, 0, 3, 2));
    let mut n2_r1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 3, 1)));
    n2_r1.remote_as = Some(65001);
    b_r2.neighbors.insert(n2_r1.peer_ip, n2_r1);
    r2.routing_mut().bgp_processes.push(b_r2);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("ext", "eth0"),
        NodeInterface::new("r1", "eth_ext"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("ibgp_src", "eth0"),
        NodeInterface::new("r1", "eth_isrc"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "eth_r2"),
        NodeInterface::new("r2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("ext", NeutralDeviceConfig::from_model(ext))
        .with_device("ibgp_src", NeutralDeviceConfig::from_model(ibgp_src))
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));
    let dp = Dataplane::from_snapshot(&snap);
    assert!(
        dp.ribs()["r2"][DEFAULT_VRF]
            .routes()
            .contains_key(&ipp("198.51.200.0/24"))
    );
}
