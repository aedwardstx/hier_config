use super::*;

// ============================================================================
// ROUND 3: Pre-filter direct links (>=32 devices), BGP BFD + Hypothetical,
//          Local-Output ACL, Recursive Tunnel Lockdown, OSPF BFD Fate-Sharing,
//          BGP Add-Path + Aggregate Attribute-Policy + Active-RIB Direct Export
// ============================================================================

#[test]
fn b90_convergence_33_device_prefilter_direct_links_v4_and_v6() {
    use hier_config_ir::{
        AclLine, IpAccessList, Ipv6AccessList, Ipv6AclLine, OspfNetwork, OspfProcess,
        SecurityConfig,
    };

    // >= 32 devices, zero tunnels -> triggers `pre_filter_direct_links` for OSPFv2, OSPFv3,
    // EIGRP, RIP, and BGP across both IPv4 and IPv6 ingress ACLs!
    let mut l1 = Layer1Topology::new();
    let mut snap = NetworkSnapshot::default();

    let mut hub = NeutralConfig::new().with_hostname("hub");
    let mut hub_ospf = OspfProcess::new("1");
    hub_ospf.router_id = Some(Ipv4Addr::new(10, 255, 1, 1));
    hub_ospf.networks.push(OspfNetwork {
        prefix: v4p("10.60.0.0/16"),
        area: 0,
    });
    let mut hub_ospfv3 = Ospfv3Process::new("1");
    hub_ospfv3.router_id = Some(Ipv4Addr::new(10, 255, 1, 1));
    let mut hub_eigrp = EigrpProcess::new(10);
    hub_eigrp
        .networks
        .push(EigrpNetwork::new(v4p("10.60.0.0/16")));
    let mut hub_rip = RipProcess::new();
    hub_rip.networks.push(v4p("10.60.0.0/16"));
    let mut hub_bgp = BgpProcess::new(65000);
    hub_bgp.router_id = Some(Ipv4Addr::new(10, 255, 1, 1));

    for i in 1u8..=32 {
        let sname = format!("sp-{i:02}");
        let hif = format!("Eth{i}");
        let hip4 = format!("10.60.{i}.1/30");
        let sip4 = format!("10.60.{i}.2/30");
        let hip6 = format!("2001:db8:60:{i}::1/64");
        let sip6 = format!("2001:db8:60:{i}::2/64");

        let mut h_iface = make_iface(&hif, Some(&hip4), Some(&hip6), None);
        if i <= 2 {
            h_iface.protocols_mut().ospfv3 = Some(Ospfv3InterfaceConfig::new("1", 0));
        }
        hub.interfaces.insert(hif.clone(), h_iface);

        let mut s_cfg = NeutralConfig::new().with_hostname(&sname);
        let mut s_iface = make_iface("Eth0", Some(&sip4), Some(&sip6), None);
        if i <= 2 {
            s_iface.protocols_mut().ospfv3 = Some(Ospfv3InterfaceConfig::new("1", 0));
            s_iface = s_iface.with_ingress_ipv4_acl("DENY_V4");
            s_iface.security_mut().ingress_ipv6_acl = Some("DENY_V6".into());
            let mut sec = SecurityConfig::default();
            sec.ipv4_acls.insert(
                "DENY_V4",
                IpAccessList {
                    name: "DENY_V4".into(),
                    lines: vec![AclLine::new(AclAction::Deny)],
                    ..IpAccessList::default()
                },
            );
            sec.ipv6_acls.insert(
                "DENY_V6",
                Ipv6AccessList {
                    name: "DENY_V6".into(),
                    lines: vec![Ipv6AclLine::new(AclAction::Deny)],
                    ..Ipv6AccessList::default()
                },
            );
            s_cfg.security = Some(Arc::new(sec));

            let mut so = OspfProcess::new("1");
            so.router_id = Some(Ipv4Addr::new(10, 60, i, 2));
            so.networks.push(OspfNetwork {
                prefix: v4p("10.60.0.0/16"),
                area: 0,
            });
            s_cfg.routing_mut().ospf_processes.push(so);
            let mut so3 = Ospfv3Process::new("1");
            so3.router_id = Some(Ipv4Addr::new(10, 60, i, 2));
            s_cfg.routing_mut().ospfv3_processes.push(so3);
            let mut se = EigrpProcess::new(10);
            se.networks.push(EigrpNetwork::new(v4p("10.60.0.0/16")));
            s_cfg.routing_mut().eigrp_processes.push(se);
            let mut sr = RipProcess::new();
            sr.networks.push(v4p("10.60.0.0/16"));
            s_cfg.routing_mut().rip_processes.push(sr);
            let mut sb = BgpProcess::new(65100 + u32::from(i));
            let mut sn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 60, i, 1)));
            sn.remote_as = Some(65000);
            sb.neighbors
                .insert(IpAddr::V4(Ipv4Addr::new(10, 60, i, 1)), sn);
            s_cfg.routing_mut().bgp_processes.push(sb);

            let mut hn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 60, i, 2)));
            hn.remote_as = Some(65100 + u32::from(i));
            hub_bgp
                .neighbors
                .insert(IpAddr::V4(Ipv4Addr::new(10, 60, i, 2)), hn);
        }
        s_cfg.interfaces.insert("Eth0".into(), s_iface);
        l1.add_edge(make_l1_edge("hub", &hif, &sname, "Eth0"));
        snap = snap.with_device(sname, NeutralDeviceConfig::from_model(s_cfg));
    }

    hub.routing_mut().ospf_processes.push(hub_ospf);
    hub.routing_mut().ospfv3_processes.push(hub_ospfv3);
    hub.routing_mut().eigrp_processes.push(hub_eigrp);
    hub.routing_mut().rip_processes.push(hub_rip);
    hub.routing_mut().bgp_processes.push(hub_bgp);
    snap = snap
        .with_device("hub", NeutralDeviceConfig::from_model(hub))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(!dp.adjacency_obstructions().is_empty());
}

#[test]
fn b90_convergence_bgp_bfd_hypothetical_local_out_acl_recurdown_and_ospf_bfd() {
    use hier_config_ir::vrf_leak::OspfAdvancedConfig;
    use hier_config_ir::{
        AclLine, IpAccessList, IpProtocol, OspfNetwork, OspfProcess, SecurityConfig, TunnelConfig,
        TunnelMode,
    };

    // r1 -- r2:
    // 1. Valid BGP TCP/179 session + `bgp_bfd` enabled, but UDP/3784 blocked by ACL -> BGP BFD fate-sharing!
    // 2. OSPF with `adv.bfd_all_interfaces = true` + reverse BFD blocked by ACL on r1 -> OSPF BFD fate-sharing!
    // 3. `local_output_ipv4_acl` in vendor_ext on r2 -> covers `verify_control_plane_packet` local-out ACL!
    // 4. GRE Tunnel0 whose destination IP routes recursively through Tunnel0 on both r1 and r2 -> `%TUN-5-RECURDOWN`!
    // 5. `dp.verify_hypothetical_bgp_session(...)` -> covers hypothetical remote branch!
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.1.1.1/32"), None, None),
    );
    let mut r1_e0 =
        make_iface("Eth0", Some("10.0.12.1/30"), None, None).with_ingress_ipv4_acl("DENY_UDP");
    r1_e0.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        ..InterfaceBfdConfig::default()
    });
    r1.interfaces.insert("Eth0".into(), r1_e0);
    let mut t1 = make_iface("Tunnel0", Some("172.16.0.1/30"), None, None);
    t1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
        ..TunnelConfig::default()
    }));
    r1.interfaces.insert("Tunnel0".into(), t1);
    // Recursive static route: 10.2.2.2/32 -> Tunnel0!
    r1.routing_mut().static_routes.push(make_static(
        "10.2.2.2/32",
        StaticRouteNextHop::Interface {
            interface: "Tunnel0".into(),
        },
    ));
    let mut sec1 = SecurityConfig::default();
    let mut deny_udp1 = AclLine::new(AclAction::Deny);
    deny_udp1.protocol = IpProtocol::Udp;
    sec1.ipv4_acls.insert(
        "DENY_UDP",
        IpAccessList {
            name: "DENY_UDP".into(),
            lines: vec![deny_udp1, AclLine::new(AclAction::Permit)],
            ..IpAccessList::default()
        },
    );
    r1.security = Some(Arc::new(sec1));
    let mut o1 = OspfProcess::new("1");
    o1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    o1.advanced = Some(Box::new(OspfAdvancedConfig {
        bfd_all_interfaces: true,
        ..OspfAdvancedConfig::default()
    }));
    r1.routing_mut().ospf_processes.push(o1);
    let mut b1 = BgpProcess::new(65001);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    let mut n12 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    n12.remote_as = Some(65002);
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)), n12);
    r1.routing_mut().bgp_processes.push(b1);

    let mut ve1 = VendorExtension::for_platform(hier_config_core::Platform::Generic);
    ve1.data_mut()
        .extra_attributes
        .insert("bgp_bfd:10.0.12.2".into(), "true".into());
    let mut dev1 = NeutralDeviceConfig::from_model(r1);
    dev1.vendor_ext = Some(Arc::new(ve1));

    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.2.2.2/32"), None, None),
    );
    let mut r2_e0 = make_iface("Eth0", Some("10.0.12.2/30"), None, None);
    r2_e0.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        ..InterfaceBfdConfig::default()
    });
    r2.interfaces.insert("Eth0".into(), r2_e0);
    let mut t2 = make_iface("Tunnel0", Some("172.16.0.2/30"), None, None);
    t2.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        ..TunnelConfig::default()
    }));
    r2.interfaces.insert("Tunnel0".into(), t2);
    r2.routing_mut().static_routes.push(make_static(
        "10.1.1.1/32",
        StaticRouteNextHop::Interface {
            interface: "Tunnel0".into(),
        },
    ));
    let mut sec2 = SecurityConfig::default();
    let mut deny_udp2 = AclLine::new(AclAction::Deny);
    deny_udp2.protocol = IpProtocol::Udp;
    sec2.ipv4_acls.insert(
        "LOCAL_OUT",
        IpAccessList {
            name: "LOCAL_OUT".into(),
            lines: vec![deny_udp2, AclLine::new(AclAction::Permit)],
            ..IpAccessList::default()
        },
    );
    r2.security = Some(Arc::new(sec2));
    let mut o2 = OspfProcess::new("1");
    o2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    o2.advanced = Some(Box::new(OspfAdvancedConfig {
        bfd_all_interfaces: true,
        ..OspfAdvancedConfig::default()
    }));
    r2.routing_mut().ospf_processes.push(o2);
    let mut b2 = BgpProcess::new(65002);
    b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    let mut n21 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
    n21.remote_as = Some(65001);
    b2.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)), n21);
    r2.routing_mut().bgp_processes.push(b2);

    let mut ve2 = VendorExtension::for_platform(hier_config_core::Platform::Generic);
    ve2.data_mut()
        .extra_attributes
        .insert("bgp_bfd:10.0.12.1".into(), "true".into());
    ve2.data_mut()
        .extra_attributes
        .insert("local_output_ipv4_acl".into(), "LOCAL_OUT".into());
    let mut dev2 = NeutralDeviceConfig::from_model(r2);
    dev2.vendor_ext = Some(Arc::new(ve2));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("r1", "Eth0", "r2", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("r1", dev1)
        .with_device("r2", dev2)
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot_with_verified_tunnels(&snap);
    assert!(!dp.adjacency_obstructions().is_empty());

    let hyp = dp.verify_hypothetical_bgp_session(
        "r1",
        "default",
        IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        "r2",
        65002,
    );
    assert!(!hyp.checks.is_empty());
}

#[test]
fn b90_control_plane_bgp_add_path_aggregate_attr_policy_and_active_rib_direct() {
    use hier_config_ir::routing::BgpAggregate;

    // 3-router topology:
    // p1 & p2 (AS 65101 & 65102) -> rr (AS 65000, add_path_send + aggregate attribute_policy +
    //   export_active_rib_routes with `match_protocols: ["direct"]` + default_originate conditioned
    //   on BGP-learned route!) -> client (AS 65000, add_path_receive!)
    let mut p1 = NeutralConfig::new().with_hostname("p1");
    p1.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.1.0.1/30"), None, None),
    );
    p1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("192.168.10.1/24"), None, None),
    );
    let mut bp1 = BgpProcess::new(65101);
    bp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bp1.networks.push(ipp("192.168.10.0/24"));
    let mut np1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)));
    np1.remote_as = Some(65000);
    bp1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)), np1);
    p1.routing_mut().bgp_processes.push(bp1);

    let mut p2 = NeutralConfig::new().with_hostname("p2");
    p2.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.2.0.1/30"), None, None),
    );
    p2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("192.168.10.1/24"), None, None),
    );
    let mut bp2 = BgpProcess::new(65102);
    bp2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bp2.networks.push(ipp("192.168.10.0/24"));
    let mut np2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)));
    np2.remote_as = Some(65000);
    bp2.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)), np2);
    p2.routing_mut().bgp_processes.push(bp2);

    let mut rr = NeutralConfig::new().with_hostname("rr");
    rr.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.1.0.2/30"), None, None),
    );
    rr.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.2.0.2/30"), None, None),
    );
    rr.interfaces.insert(
        "Eth2".into(),
        make_iface("Eth2", Some("10.3.0.1/30"), None, None),
    );
    rr.interfaces.insert(
        "Eth3".into(),
        make_iface("Eth3", Some("172.22.0.1/24"), None, None),
    );
    let rr_pol = Arc::make_mut(&mut rr.policy);
    let mut st_agg = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_agg.set_local_preference = Some(250);
    st_agg.set_metric = Some(77);
    st_agg.add_communities.push("65000:777".into());
    rr_pol.route_policies.insert(
        "AGG_ATTR",
        RoutePolicy {
            name: "AGG_ATTR".into(),
            statements: vec![st_agg],
        },
    );
    let mut st_dir = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_dir.match_protocols.push("direct".into());
    rr_pol.route_policies.insert(
        "EXP_DIRECT",
        RoutePolicy {
            name: "EXP_DIRECT".into(),
            statements: vec![st_dir, RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );
    rr_pol.prefix_lists.insert(
        "PL_BGP_LEARNED",
        PrefixList {
            name: "PL_BGP_LEARNED".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ipp("192.168.10.0/24"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    let mut st_def = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_def.match_prefix_lists.push("PL_BGP_LEARNED".into());
    st_def.set_local_preference = Some(180);
    rr_pol.route_policies.insert(
        "DEF_BGP_COND",
        RoutePolicy {
            name: "DEF_BGP_COND".into(),
            statements: vec![st_def],
        },
    );

    let mut brr = BgpProcess::new(65000);
    brr.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    brr.export_active_rib_routes = true;
    brr.aggregates.push(BgpAggregate {
        prefix: ipp("192.168.0.0/16"),
        summary_only: false,
        aggregator: None,
        attribute_policy: Some("AGG_ATTR".into()),
    });
    let mut n_p1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)));
    n_p1.remote_as = Some(65101);
    brr.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)), n_p1);
    let mut n_p2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)));
    n_p2.remote_as = Some(65102);
    brr.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)), n_p2);
    let mut n_cl = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 3, 0, 2)));
    n_cl.remote_as = Some(65000);
    n_cl.route_reflector_client = true;
    n_cl.next_hop_self = true;
    n_cl.add_path_send = true;
    n_cl.export_policy_chain.push("EXP_DIRECT".into());
    n_cl.default_originate = true;
    n_cl.default_originate_route_map = Some("DEF_BGP_COND".into());
    brr.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 3, 0, 2)), n_cl);
    rr.routing_mut().bgp_processes.push(brr);

    let mut client = NeutralConfig::new().with_hostname("client");
    client.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.3.0.2/30"), None, None),
    );
    let mut bcl = BgpProcess::new(65000);
    bcl.router_id = Some(Ipv4Addr::new(4, 4, 4, 4));
    let mut n_rr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1)));
    n_rr.remote_as = Some(65000);
    n_rr.add_path_receive = true;
    bcl.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1)), n_rr);
    client.routing_mut().bgp_processes.push(bcl);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("p1", "Eth0", "rr", "Eth0"));
    l1.add_edge(make_l1_edge("p2", "Eth0", "rr", "Eth1"));
    l1.add_edge(make_l1_edge("rr", "Eth2", "client", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("p1", NeutralDeviceConfig::from_model(p1))
        .with_device("p2", NeutralDeviceConfig::from_model(p2))
        .with_device("rr", NeutralDeviceConfig::from_model(rr))
        .with_device("client", NeutralDeviceConfig::from_model(client))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let cl_rib = dp.vrf_rib("client", "default").expect("client rib");
    assert!(cl_rib.routes_for_prefix(ipp("192.168.0.0/16")).is_some());
    assert!(cl_rib.routes_for_prefix(ipp("0.0.0.0/0")).is_some());
}

// ============================================================================
// ROUND 4: Targeted deep branch coverage across convergence, control_plane,
//          ospf_advanced, rib, evpn, and ipv6_routing
// ============================================================================

#[test]
fn b90_r4_convergence_ipsec_natt_ldp_tcp_isis_bfd_ospf_auth_recurdown_and_fib_only() {
    use hier_config_ir::{
        AclLine, IpAccessList, IpProtocol, LdpConfig, MplsConfig, MplsInterfaceConfig, OspfNetwork,
        OspfProcess, OverlayTeConfig, PortRange, SecurityConfig, TunnelConfig, TunnelMode,
    };

    // Topology 1: r1 -- r2 (filter-free 3-hop chain r1 -- r2 -- r3 for FIB-only multihop TTL check)
    {
        let mut f1 = NeutralConfig::new().with_hostname("f1");
        f1.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some("10.1.1.1/32"), None, None),
        );
        f1.interfaces.insert(
            "Eth0".into(),
            make_iface("Eth0", Some("10.0.12.1/30"), None, None),
        );
        f1.routing_mut().static_routes.push(make_static(
            "10.3.3.3/32",
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
            },
        ));
        let mut bf1 = BgpProcess::new(65001);
        let mut nf1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)));
        nf1.remote_as = Some(65003);
        nf1.update_source = Some("Loopback0".into());
        nf1.ebgp_multihop = Some(1);
        bf1.neighbors
            .insert(IpAddr::V4(Ipv4Addr::new(10, 3, 3, 3)), nf1);
        f1.routing_mut().bgp_processes.push(bf1);

        let mut f2 = NeutralConfig::new().with_hostname("f2");
        f2.interfaces.insert(
            "Eth0".into(),
            make_iface("Eth0", Some("10.0.12.2/30"), None, None),
        );
        f2.interfaces.insert(
            "Eth1".into(),
            make_iface("Eth1", Some("10.0.23.1/30"), None, None),
        );
        f2.routing_mut().static_routes.push(make_static(
            "10.1.1.1/32",
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
            },
        ));
        f2.routing_mut().static_routes.push(make_static(
            "10.3.3.3/32",
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)),
            },
        ));

        let mut f3 = NeutralConfig::new().with_hostname("f3");
        f3.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some("10.3.3.3/32"), None, None),
        );
        f3.interfaces.insert(
            "Eth0".into(),
            make_iface("Eth0", Some("10.0.23.2/30"), None, None),
        );
        f3.routing_mut().static_routes.push(make_static(
            "10.1.1.1/32",
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)),
            },
        ));
        let mut bf3 = BgpProcess::new(65003);
        let mut nf3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)));
        nf3.remote_as = Some(65001);
        nf3.update_source = Some("Loopback0".into());
        nf3.ebgp_multihop = Some(1);
        bf3.neighbors
            .insert(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)), nf3);
        f3.routing_mut().bgp_processes.push(bf3);

        let mut l1 = Layer1Topology::new();
        l1.add_edge(make_l1_edge("f1", "Eth0", "f2", "Eth0"));
        l1.add_edge(make_l1_edge("f2", "Eth1", "f3", "Eth0"));
        let snap = NetworkSnapshot::default()
            .with_device("f1", NeutralDeviceConfig::from_model(f1))
            .with_device("f2", NeutralDeviceConfig::from_model(f2))
            .with_device("f3", NeutralDeviceConfig::from_model(f3))
            .with_layer1(l1);
        let dp = Dataplane::from_snapshot(&snap);
        assert!(!dp.adjacency_obstructions().is_empty());

        // Hypothetical remote BGP session where peer IP is NOT configured on f2 -> covers L4155-L4200!
        let hyp = dp.verify_hypothetical_bgp_session(
            "f1",
            "default",
            IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
            "f2",
            65002,
        );
        assert!(!hyp.checks.is_empty());
    }

    // Topology 2: r1 -- r2 with:
    // - OSPF auth mismatch (`ospf_auth` mismatch on Eth0)
    // - IS-IS with BFD enabled + UDP/3784 blocked -> IS-IS BFD fate-sharing
    // - Link LDP where UDP/646 passes but TCP/646 is denied -> LDP TCP blocked
    // - IPsec tunnel where ESP (proto 50) is denied -> NAT-T UDP/4500 fallback
    // - GRE Tunnel0 with underlay `/24` + recursive `/32` through Tunnel0 -> `%TUN-5-RECURDOWN`!
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.1.1.1/32"), None, None),
    );
    let mut r1_e0 = make_iface("Eth0", Some("10.0.12.1/30"), None, None);
    r1_e0.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        ..InterfaceBfdConfig::default()
    });
    r1_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        level: Some(IsisLevel::Level2),
        network_type: Some(IsisNetworkType::PointToPoint),
        bfd: Some(InterfaceBfdConfig {
            enabled: true,
            ..InterfaceBfdConfig::default()
        }),
        ..IsisInterfaceConfig::default()
    });
    r1_e0.protocols_mut().mpls = Some(Box::new(MplsInterfaceConfig {
        ldp_enabled: Some(true),
        ..MplsInterfaceConfig::default()
    }));
    r1.interfaces.insert("Eth0".into(), r1_e0);

    // GRE Tunnel0 (recursive lockdown: /24 underlay via Eth0 + /32 via Tunnel0!)
    let mut gre1 = make_iface("Tunnel0", Some("172.16.0.1/30"), None, None);
    gre1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
        ..TunnelConfig::default()
    }));
    r1.interfaces.insert("Tunnel0".into(), gre1);

    // IPsec Tunnel1 (ESP blocked -> NAT-T UDP/4500 check!)
    let mut ipsec1 = make_iface("Tunnel1", Some("172.16.1.1/30"), None, None);
    ipsec1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::IpsecIpv4),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 3))),
        ..TunnelConfig::default()
    }));
    r1.interfaces.insert("Tunnel1".into(), ipsec1);

    r1.routing_mut().static_routes.push(make_static(
        "10.2.2.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    ));
    r1.routing_mut().static_routes.push(make_static(
        "10.2.2.2/32",
        StaticRouteNextHop::Interface {
            interface: "Tunnel0".into(),
        },
    ));

    let mut o1 = OspfProcess::new("1");
    o1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(o1);

    let mut is1 = IsisProcess::new("CORE");
    is1.net_address = IsisNetAddress::parse("49.0001.0100.0100.1001.00");
    r1.routing_mut().isis_processes.push(is1);

    let mut mpls1 = MplsConfig::default();
    mpls1.ldp = Some(LdpConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(1, 1, 1, 1)),
        ..LdpConfig::default()
    });
    let mut ov1 = OverlayTeConfig::default();
    ov1.mpls = Some(Box::new(mpls1));
    r1.overlays = Some(Box::new(ov1));

    // r2: matching protocols with mismatched OSPF auth + ACL denying ESP (50), TCP/646, and UDP/3784
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.2.2.2/32"), None, None),
    );
    r2.interfaces.insert(
        "Loopback1".into(),
        make_iface("Loopback1", Some("10.2.2.3/32"), None, None),
    );
    let mut r2_e0 =
        make_iface("Eth0", Some("10.0.12.2/30"), None, None).with_ingress_ipv4_acl("SURGICAL_ACL");
    r2_e0.protocols_mut().bfd = Some(InterfaceBfdConfig {
        enabled: true,
        ..InterfaceBfdConfig::default()
    });
    r2_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        level: Some(IsisLevel::Level2),
        network_type: Some(IsisNetworkType::PointToPoint),
        bfd: Some(InterfaceBfdConfig {
            enabled: true,
            ..InterfaceBfdConfig::default()
        }),
        ..IsisInterfaceConfig::default()
    });
    r2_e0.protocols_mut().mpls = Some(Box::new(MplsInterfaceConfig {
        ldp_enabled: Some(true),
        ..MplsInterfaceConfig::default()
    }));
    r2.interfaces.insert("Eth0".into(), r2_e0);

    let mut gre2 = make_iface("Tunnel0", Some("172.16.0.2/30"), None, None);
    gre2.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        ..TunnelConfig::default()
    }));
    r2.interfaces.insert("Tunnel0".into(), gre2);

    let mut ipsec2 = make_iface("Tunnel1", Some("172.16.1.2/30"), None, None);
    ipsec2.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::IpsecIpv4),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 3))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        ..TunnelConfig::default()
    }));
    r2.interfaces.insert("Tunnel1".into(), ipsec2);

    r2.routing_mut().static_routes.push(make_static(
        "10.1.1.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
        },
    ));
    r2.routing_mut().static_routes.push(make_static(
        "10.1.1.1/32",
        StaticRouteNextHop::Interface {
            interface: "Tunnel0".into(),
        },
    ));

    let mut sec2 = SecurityConfig::default();
    let mut deny_esp = AclLine::new(AclAction::Deny);
    deny_esp.protocol = IpProtocol::Esp;
    let mut deny_ldp_tcp = AclLine::new(AclAction::Deny);
    deny_ldp_tcp.protocol = IpProtocol::Tcp;
    deny_ldp_tcp.dst_ports = vec![PortRange::single(646)];
    let mut deny_bfd = AclLine::new(AclAction::Deny);
    deny_bfd.protocol = IpProtocol::Udp;
    deny_bfd.dst_ports = vec![PortRange::single(3784)];
    sec2.ipv4_acls.insert(
        "SURGICAL_ACL",
        IpAccessList {
            name: "SURGICAL_ACL".into(),
            lines: vec![
                deny_esp,
                deny_ldp_tcp,
                deny_bfd,
                AclLine::new(AclAction::Permit),
            ],
            ..IpAccessList::default()
        },
    );
    r2.security = Some(Arc::new(sec2));

    let mut o2 = OspfProcess::new("1");
    o2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    r2.routing_mut().ospf_processes.push(o2);

    let mut is2 = IsisProcess::new("CORE");
    is2.net_address = IsisNetAddress::parse("49.0001.0200.0200.2002.00");
    r2.routing_mut().isis_processes.push(is2);

    let mut mpls2 = MplsConfig::default();
    mpls2.ldp = Some(LdpConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(2, 2, 2, 2)),
        ..LdpConfig::default()
    });
    let mut ov2 = OverlayTeConfig::default();
    ov2.mpls = Some(Box::new(mpls2));
    r2.overlays = Some(Box::new(ov2));

    let mut ve1 = VendorExtension::for_platform(hier_config_core::Platform::Generic);
    ve1.data_mut()
        .interface_extra_kv
        .entry("Eth0".into())
        .or_default()
        .insert("ospf_auth_key".into(), "key_one".into());
    let mut dev1 = NeutralDeviceConfig::from_model(r1);
    dev1.vendor_ext = Some(Arc::new(ve1));

    let mut ve2 = VendorExtension::for_platform(hier_config_core::Platform::Generic);
    ve2.data_mut()
        .interface_extra_kv
        .entry("Eth0".into())
        .or_default()
        .insert("ospf_auth_key".into(), "key_two".into());
    let mut dev2 = NeutralDeviceConfig::from_model(r2);
    dev2.vendor_ext = Some(Arc::new(ve2));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("r1", "Eth0", "r2", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("r1", dev1)
        .with_device("r2", dev2)
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot_with_verified_tunnels(&snap);
    assert!(!dp.adjacency_obstructions().is_empty());
}

#[test]
fn b90_r4_control_plane_deterministic_med_eigrp_connected_advertise_ext_and_import_check() {
    // 1. `deterministic_med = true` with `always_compare_med = false` and 2 peers in AS 65001 + 2 peers in AS 65002
    // 2. `redistribute_eigrp = true`, `redistribute_connected = false` -> hits `connected_prefix_participates_in_eigrp`!
    // 3. `advertise_external = true` on iBGP peer!
    // 4. `network_import_check_disabled = true` on a VRF with no matching RIB route!
    // 5. `default_originate_route_map` with `match_communities` (hits `policy_has_match_clauses`!)
    let mut l1 = Layer1Topology::new();
    let mut snap = NetworkSnapshot::default();

    let mut core = NeutralConfig::new().with_hostname("core");
    core.vrfs
        .insert("EMPTY_VRF".into(), VrfConfig::new("EMPTY_VRF"));
    core.interfaces.insert(
        "Eth99".into(),
        make_iface("Eth99", Some("172.25.0.1/24"), None, None),
    );
    let mut eigrp = EigrpProcess::new(100);
    eigrp.networks.push(EigrpNetwork::new(v4p("172.25.0.0/24")));
    core.routing_mut().eigrp_processes.push(eigrp);

    let cpol = Arc::make_mut(&mut core.policy);
    let mut st_comm = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_comm.match_communities.push("65001:100".into());
    cpol.route_policies.insert(
        "MATCH_COMM",
        RoutePolicy {
            name: "MATCH_COMM".into(),
            statements: vec![st_comm],
        },
    );

    let mut cbgp = BgpProcess::new(65000);
    cbgp.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    cbgp.deterministic_med = true;
    cbgp.always_compare_med = false;
    cbgp.redistribute_eigrp = true;
    cbgp.redistribute_connected = false;

    for (idx, (asn, med)) in [(65001u32, 10u32), (65001, 50), (65002, 5), (65002, 20)]
        .iter()
        .enumerate()
    {
        let i = (idx as u8) + 1;
        let pname = format!("ep-{i}");
        let cif = format!("Eth{i}");
        core.interfaces.insert(
            cif.clone(),
            make_iface(&cif, Some(&format!("10.30.{i}.1/30")), None, None),
        );
        let mut cn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 30, i, 2)));
        cn.remote_as = Some(*asn);
        cbgp.neighbors
            .insert(IpAddr::V4(Ipv4Addr::new(10, 30, i, 2)), cn);

        let mut peer = NeutralConfig::new().with_hostname(&pname);
        peer.interfaces.insert(
            "Eth0".into(),
            make_iface("Eth0", Some(&format!("10.30.{i}.2/30")), None, None),
        );
        peer.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some("203.0.113.1/24"), None, None),
        );
        let ppol = Arc::make_mut(&mut peer.policy);
        let mut pst = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        pst.set_metric = Some(*med);
        pst.add_communities.push("65001:100".into());
        ppol.route_policies.insert(
            "OUT",
            RoutePolicy {
                name: "OUT".into(),
                statements: vec![pst],
            },
        );
        let mut pbgp = BgpProcess::new(*asn);
        pbgp.router_id = Some(Ipv4Addr::new(10, 30, i, 2));
        pbgp.networks.push(ipp("203.0.113.0/24"));
        let mut pn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 30, i, 1)));
        pn.remote_as = Some(65000);
        pn.export_policy = Some("OUT".into());
        pbgp.neighbors
            .insert(IpAddr::V4(Ipv4Addr::new(10, 30, i, 1)), pn);
        peer.routing_mut().bgp_processes.push(pbgp);

        l1.add_edge(make_l1_edge("core", &cif, &pname, "Eth0"));
        snap = snap.with_device(pname, NeutralDeviceConfig::from_model(peer));
    }

    // iBGP peer with `advertise_external = true` and community-conditioned `default_originate`
    core.interfaces.insert(
        "Eth10".into(),
        make_iface("Eth10", Some("10.30.10.1/30"), None, None),
    );
    let mut ibgp_n = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 30, 10, 2)));
    ibgp_n.remote_as = Some(65000);
    ibgp_n.next_hop_self = true;
    ibgp_n.advertise_external = true;
    ibgp_n.default_originate = true;
    ibgp_n.default_originate_route_map = Some("MATCH_COMM".into());
    cbgp.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 30, 10, 2)), ibgp_n);
    core.routing_mut().bgp_processes.push(cbgp);

    // Second BGP process in EMPTY_VRF with `network_import_check_disabled = true`
    let mut empty_bgp = BgpProcess::new(65000);
    empty_bgp.vrf = "EMPTY_VRF".into();
    empty_bgp.network_import_check_disabled = true;
    empty_bgp.networks.push(ipp("198.51.250.0/24"));
    core.routing_mut().bgp_processes.push(empty_bgp);

    let mut ibgp_peer = NeutralConfig::new().with_hostname("ibgp1");
    ibgp_peer.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.30.10.2/30"), None, None),
    );
    let mut ibgp_p = BgpProcess::new(65000);
    ibgp_p.router_id = Some(Ipv4Addr::new(10, 30, 10, 2));
    let mut inbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 30, 10, 1)));
    inbr.remote_as = Some(65000);
    ibgp_p
        .neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 30, 10, 1)), inbr);
    ibgp_peer.routing_mut().bgp_processes.push(ibgp_p);

    l1.add_edge(make_l1_edge("core", "Eth10", "ibgp1", "Eth0"));
    snap = snap
        .with_device("core", NeutralDeviceConfig::from_model(core))
        .with_device("ibgp1", NeutralDeviceConfig::from_model(ibgp_peer))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let ibgp_rib = dp.vrf_rib("ibgp1", "default").expect("ibgp1 rib");
    assert!(ibgp_rib.routes_for_prefix(ipp("203.0.113.0/24")).is_some());
    assert!(ibgp_rib.routes_for_prefix(ipp("172.25.0.0/24")).is_some());
}

#[test]
fn b90_r4_ospf_lag_cost_nssa_tiebreak_rib_serde_no_resolve_and_ospfv3_multi_area() {
    use hier_config_ir::{OspfArea, OspfNetwork, OspfProcess};

    // Part A: OSPF LAG bundle cost calculation (active + down member) + 2 ABRs in same NSSA area
    // (tie-breaker in `elect_nssa_translators`) + `OspfArea { stub: true / nssa: true }` fallback!
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let po1 = make_iface("Port-Channel1", Some("10.0.12.1/30"), None, None);
    r1.interfaces.insert("Port-Channel1".into(), po1);
    let mut m1 = NeutralInterface::new("Eth0");
    m1.bundle_id = Some(Box::new("Port-Channel1".to_string()));
    m1.bandwidth_kbps = Some(10_000_000);
    r1.interfaces.insert("Eth0".into(), m1);
    let mut m2 = NeutralInterface::new("Eth1");
    m2.bundle_id = Some(Box::new("Port-Channel1".to_string()));
    m2.bandwidth_kbps = Some(10_000_000);
    m2.enabled = Some(false);
    r1.interfaces.insert("Eth1".into(), m2);

    r1.interfaces.insert(
        "Eth2".into(),
        make_iface("Eth2", Some("10.0.13.1/30"), None, None),
    );
    let mut o1 = OspfProcess::new("1");
    o1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o1.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: true,
            ..OspfArea::default()
        },
    );
    o1.areas.insert(
        20,
        OspfArea {
            id: 20,
            nssa: true,
            ..OspfArea::default()
        },
    );
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.0.13.0/30"),
        area: 20,
    });
    r1.routing_mut().ospf_processes.push(o1);

    // r2: second ABR (higher router-id 2.2.2.2) attached to Area 0 & Area 20 (NSSA)
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Port-Channel1".into(),
        make_iface("Port-Channel1", Some("10.0.12.2/30"), None, None),
    );
    r2.interfaces.insert(
        "Eth2".into(),
        make_iface("Eth2", Some("10.0.23.1/30"), None, None),
    );
    let mut o2 = OspfProcess::new("1");
    o2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    o2.areas.insert(
        20,
        OspfArea {
            id: 20,
            nssa: true,
            ..OspfArea::default()
        },
    );
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.0.23.0/30"),
        area: 20,
    });
    r2.routing_mut().ospf_processes.push(o2);

    // r3: Area 20 NSSA router + OSPFv3 multi-area ABR test
    let mut r3 = NeutralConfig::new().with_hostname("r3");
    r3.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.13.2/30"), None, None),
    );
    r3.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.0.23.2/30"), None, None),
    );
    let mut o3 = OspfProcess::new("1");
    o3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    o3.areas.insert(
        20,
        OspfArea {
            id: 20,
            nssa: true,
            ..OspfArea::default()
        },
    );
    o3.networks.push(OspfNetwork {
        prefix: v4p("10.0.13.0/30"),
        area: 20,
    });
    o3.networks.push(OspfNetwork {
        prefix: v4p("10.0.23.0/30"),
        area: 20,
    });
    r3.routing_mut().ospf_processes.push(o3);

    // Also test `no_resolve: true` static route + serde-deserialized `VrfRib::longest_prefix_match` fallback!
    let mut nr_sr = make_static(
        "198.51.199.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
        },
    );
    nr_sr.no_resolve = true;
    r1.routing_mut().static_routes.push(nr_sr);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("r1", "Port-Channel1", "r2", "Port-Channel1"));
    l1.add_edge(make_l1_edge("r1", "Eth2", "r3", "Eth0"));
    l1.add_edge(make_l1_edge("r2", "Eth2", "r3", "Eth1"));
    let snap = NetworkSnapshot::default()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let r1_rib = dp.vrf_rib("r1", "default").expect("r1 rib");
    let json = serde_json::to_string(r1_rib).expect("ser rib");
    let deser: VrfRib = serde_json::from_str(&json).expect("deser rib");
    assert!(
        deser
            .longest_prefix_match(IpAddr::V4(Ipv4Addr::new(198, 51, 199, 5)))
            .is_some()
    );

    // Part B: 3-router OSPFv3 multi-area (Area 0 + Area 1) with link-local + GUA + BGPv6 import_policy!
    let mut v1 = NeutralConfig::new().with_hostname("v1");
    let mut v1_e0 = make_iface("Eth0", None, Some("2001:db8:12::1/64"), None)
        .with_ipv6_address(v6p("fe80::1/64"));
    v1_e0.protocols_mut().ospfv3 = Some(Ospfv3InterfaceConfig::new("1", 0));
    v1.interfaces.insert("Eth0".into(), v1_e0);
    let mut vo1 = Ospfv3Process::new("1");
    vo1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    v1.routing_mut().ospfv3_processes.push(vo1);

    let mut v2 = NeutralConfig::new().with_hostname("v2");
    let mut v2_e0 = make_iface("Eth0", None, Some("2001:db8:12::2/64"), None)
        .with_ipv6_address(v6p("fe80::2/64"));
    v2_e0.protocols_mut().ospfv3 = Some(Ospfv3InterfaceConfig::new("1", 0));
    v2.interfaces.insert("Eth0".into(), v2_e0);
    let mut v2_e1 = make_iface("Eth1", None, Some("2001:db8:23::1/64"), None)
        .with_ipv6_address(v6p("fe80::2/64"));
    v2_e1.protocols_mut().ospfv3 = Some(Ospfv3InterfaceConfig::new("1", 1));
    v2.interfaces.insert("Eth1".into(), v2_e1);
    let mut vo2 = Ospfv3Process::new("1");
    vo2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    v2.routing_mut().ospfv3_processes.push(vo2);

    let mut v3 = NeutralConfig::new().with_hostname("v3");
    let mut v3_e0 = make_iface("Eth0", None, Some("2001:db8:23::2/64"), None)
        .with_ipv6_address(v6p("fe80::3/64"));
    v3_e0.protocols_mut().ospfv3 = Some(Ospfv3InterfaceConfig::new("1", 1));
    v3.interfaces.insert("Eth0".into(), v3_e0);
    let mut vo3 = Ospfv3Process::new("1");
    vo3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    v3.routing_mut().ospfv3_processes.push(vo3);

    let mut l1_v6 = Layer1Topology::new();
    l1_v6.add_edge(make_l1_edge("v1", "Eth0", "v2", "Eth0"));
    l1_v6.add_edge(make_l1_edge("v2", "Eth1", "v3", "Eth0"));
    let snap_v6 = NetworkSnapshot::default()
        .with_device("v1", NeutralDeviceConfig::from_model(v1))
        .with_device("v2", NeutralDeviceConfig::from_model(v2))
        .with_device("v3", NeutralDeviceConfig::from_model(v3))
        .with_layer1(l1_v6);
    let dp_v6 = Dataplane::from_snapshot(&snap_v6);
    let v3_rib = dp_v6.vrf_rib("v3", "default").expect("v3 rib");
    assert!(
        v3_rib.routes_for_prefix(ipp("2001:db8:12::/64")).is_some(),
        "v3 in Area 1 should learn Area 0 summary from ABR v2"
    );
}

// ============================================================================
// Wave 5A: convergence.rs — Multi-hop BFD (UDP/4784), CS6 PacketMeta,
//          symmetric cross-VRF session blocking, EpochStateDigest cycle guard
// ============================================================================

#[test]
fn b90_wave5_convergence_multihop_bfd_cs6_cross_vrf_and_epoch_cycle() {
    use hier_config_ir::{AclLine, IpAccessList, IpProtocol, PortRange};

    // Part A: Multi-hop eBGP + BFD (UDP/4784 blocked by transit ACL) + CS6 DSCP ACL drop
    let mut r1 = NeutralConfig::new().with_hostname("mh-r1");
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.50.1/32"), None, None),
    );
    r1.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.50.1.1/30"), None, None),
    );
    r1.routing_mut().static_routes.push(make_static(
        "10.255.50.2/32",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 50, 1, 2)),
        },
    ));
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(10, 255, 50, 1));
    let mut n12 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 50, 2)));
    n12.remote_as = Some(65002);
    n12.update_source = Some("Loopback0".into());
    n12.ebgp_multihop = Some(4);
    bgp1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 255, 50, 2)), n12);
    r1.routing_mut().bgp_processes.push(bgp1);

    let mut mid = NeutralConfig::new().with_hostname("mh-mid");
    mid.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.50.1.2/30"), None, None),
    );
    mid.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.50.2.1/30"), None, None),
    );
    mid.routing_mut().static_routes.push(make_static(
        "10.255.50.1/32",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 50, 1, 1)),
        },
    ));
    mid.routing_mut().static_routes.push(make_static(
        "10.255.50.2/32",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 50, 2, 2)),
        },
    ));
    // Block multi-hop BFD UDP/4784 on mid:Eth0 ingress
    let mut deny_mh_bfd = AclLine::new(AclAction::Deny);
    deny_mh_bfd.protocol = IpProtocol::Udp;
    deny_mh_bfd.dst_ports = vec![PortRange::single(4784)];
    mid.security_mut().ipv4_acls.insert(
        "DROP_MH_BFD",
        IpAccessList {
            name: "DROP_MH_BFD".into(),
            lines: vec![deny_mh_bfd, AclLine::new(AclAction::Permit)],
        },
    );
    mid.interfaces
        .get_mut("Eth0")
        .expect("Eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("DROP_MH_BFD".into());

    let mut r2 = NeutralConfig::new().with_hostname("mh-r2");
    r2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.50.2/32"), None, None),
    );
    r2.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.50.2.2/30"), None, None),
    );
    r2.routing_mut().static_routes.push(make_static(
        "10.255.50.1/32",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 50, 2, 1)),
        },
    ));
    let mut bgp2 = BgpProcess::new(65002);
    bgp2.router_id = Some(Ipv4Addr::new(10, 255, 50, 2));
    let mut n21 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 50, 1)));
    n21.remote_as = Some(65001);
    n21.update_source = Some("Loopback0".into());
    n21.ebgp_multihop = Some(4);
    bgp2.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 255, 50, 1)), n21);
    r2.routing_mut().bgp_processes.push(bgp2);

    // Also add non-default VRF_X cross-VRF BGP session blocked in one direction
    for (cfg, local_ip, peer_ip, local_as, remote_as, add_acl) in [
        (
            &mut r1,
            "10.60.0.1/30",
            "10.60.0.2",
            65011u32,
            65012u32,
            true,
        ),
        (
            &mut r2,
            "10.60.0.2/30",
            "10.60.0.1",
            65012u32,
            65011u32,
            false,
        ),
    ] {
        cfg.vrfs.insert("VRF_X".into(), VrfConfig::new("VRF_X"));
        let mut if_x = make_iface("Eth2", Some(local_ip), None, Some("VRF_X"));
        if add_acl {
            let mut deny_cs6 = AclLine::new(AclAction::Deny);
            deny_cs6.protocol = IpProtocol::Tcp;
            deny_cs6.dst_ports = vec![PortRange::single(179)];
            deny_cs6.dscps = vec![48]; // CS6
            cfg.security_mut().ipv4_acls.insert(
                "DROP_CS6_BGP",
                IpAccessList {
                    name: "DROP_CS6_BGP".into(),
                    lines: vec![deny_cs6, AclLine::new(AclAction::Permit)],
                },
            );
            if_x.security_mut().egress_ipv4_acl = Some("DROP_CS6_BGP".into());
        }
        cfg.interfaces.insert("Eth2".into(), if_x);
        let mut vrf_bgp = BgpProcess::new(local_as);
        vrf_bgp.vrf = "VRF_X".into();
        let mut vn = BgpNeighbor::new(IpAddr::V4(peer_ip.parse().expect("ip")));
        vn.remote_as = Some(remote_as);
        vrf_bgp
            .neighbors
            .insert(IpAddr::V4(peer_ip.parse().expect("ip")), vn);
        cfg.routing_mut().bgp_processes.push(vrf_bgp);
    }

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("mh-r1", "Eth0", "mh-mid", "Eth0"));
    l1.add_edge(make_l1_edge("mh-mid", "Eth1", "mh-r2", "Eth0"));
    l1.add_edge(make_l1_edge("mh-r1", "Eth2", "mh-r2", "Eth2"));
    let mut r1_dev = NeutralDeviceConfig::from_model(r1);
    r1_dev
        .vendor_ext_mut(hier_config_core::Platform::CiscoIos)
        .data_mut()
        .extra_attributes
        .insert("bgp_bfd:10.255.50.2".into(), "true".into());
    let mut r2_dev = NeutralDeviceConfig::from_model(r2);
    r2_dev
        .vendor_ext_mut(hier_config_core::Platform::CiscoIos)
        .data_mut()
        .extra_attributes
        .insert("bgp_bfd:10.255.50.1".into(), "true".into());
    let snap = NetworkSnapshot::default()
        .with_device("mh-r1", r1_dev)
        .with_device("mh-mid", NeutralDeviceConfig::from_model(mid))
        .with_device("mh-r2", r2_dev)
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);
    assert!(
        !dp.adjacency_obstructions().is_empty(),
        "multi-hop BFD UDP/4784 and CS6 cross-VRF BGP should emit obstructions"
    );

    // Part B: 2-epoch BGP route oscillation triggering EpochStateDigest cycle guard
    let mut c1 = NeutralConfig::new().with_hostname("cyc-r1");
    c1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.70.1/32"), None, None),
    );
    c1.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.70.1.1/30"), None, None),
    );
    c1.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.70.2.1/30"), None, None),
    );
    // Static route (AD 100) to 10.255.70.0/24 via Eth0 (permitted path);
    // when eBGP comes up, cyc-r2 advertises more-specific 10.255.70.2/32 via ACL-blocked Eth1!
    let mut sr_ok = make_static(
        "10.255.70.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 1, 2)),
        },
    );
    sr_ok.admin_distance = Some(100);
    c1.routing_mut().static_routes.push(sr_ok);
    // Egress ACL on Eth1 denies TCP/179
    let mut deny_bgp = AclLine::new(AclAction::Deny);
    deny_bgp.protocol = IpProtocol::Tcp;
    deny_bgp.dst_ports = vec![PortRange::single(179)];
    c1.security_mut().ipv4_acls.insert(
        "DENY_BGP_E1",
        IpAccessList {
            name: "DENY_BGP_E1".into(),
            lines: vec![deny_bgp, AclLine::new(AclAction::Permit)],
        },
    );
    c1.interfaces
        .get_mut("Eth1")
        .expect("Eth1")
        .security_mut()
        .egress_ipv4_acl = Some("DENY_BGP_E1".into());
    let mut set_nh_pol = RoutePolicy {
        name: "SET_NH_E1".into(),
        ..RoutePolicy::default()
    };
    let mut st = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st.set_next_hop = Some(IpAddr::V4(Ipv4Addr::new(10, 70, 2, 2)));
    set_nh_pol.statements.push(st);
    c1.policy_mut()
        .route_policies
        .insert("SET_NH_E1", set_nh_pol);
    let mut cb1 = BgpProcess::new(65071);
    cb1.router_id = Some(Ipv4Addr::new(10, 255, 70, 1));
    let mut cn1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 70, 2)));
    cn1.remote_as = Some(65072);
    cn1.update_source = Some("Loopback0".into());
    cn1.ebgp_multihop = Some(4);
    cn1.import_policy = Some("SET_NH_E1".into());
    cb1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 255, 70, 2)), cn1);
    c1.routing_mut().bgp_processes.push(cb1);

    let mut c2 = NeutralConfig::new().with_hostname("cyc-r2");
    c2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.70.2/32"), None, None),
    );
    c2.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.70.1.2/30"), None, None),
    );
    c2.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.70.2.2/30"), None, None),
    );
    c2.routing_mut().static_routes.push(make_static(
        "10.255.70.1/32",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 70, 1, 1)),
        },
    ));
    let mut cb2 = BgpProcess::new(65072);
    cb2.router_id = Some(Ipv4Addr::new(10, 255, 70, 2));
    // Advertise 10.255.70.2/32 via eBGP (cyc-r1's import_policy redirects it to ACL-blocked Eth1!)
    cb2.networks.push(ipp("10.255.70.2/32"));
    let mut cn2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 70, 1)));
    cn2.remote_as = Some(65071);
    cn2.update_source = Some("Loopback0".into());
    cn2.ebgp_multihop = Some(4);
    cb2.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 255, 70, 1)), cn2);
    c2.routing_mut().bgp_processes.push(cb2);

    let mut l1_cyc = Layer1Topology::new();
    l1_cyc.add_edge(make_l1_edge("cyc-r1", "Eth0", "cyc-r2", "Eth0"));
    l1_cyc.add_edge(make_l1_edge("cyc-r1", "Eth1", "cyc-r2", "Eth1"));
    let snap_cyc = NetworkSnapshot::default()
        .with_device("cyc-r1", NeutralDeviceConfig::from_model(c1))
        .with_device("cyc-r2", NeutralDeviceConfig::from_model(c2))
        .with_layer1(l1_cyc);
    let dp_cyc = Dataplane::from_snapshot(&snap_cyc);
    let rep = dp_cyc.report();
    assert!(rep.iterations > 0);
}

// ============================================================================
// Wave 5B: Unified IPv6 BGP (confed, allowas-in, as-override, remove-private-as,
//          multipath, aggregate, step-8 IGP tie-break, redistribute_isis) +
//          ipv6_routing.rs multihop & tie-break
// ============================================================================

#[test]
fn b90_wave5_unified_ipv6_bgp_features_redist_isis_and_compiled_policy() {
    use hier_config_ir::{
        AsPathAccessList, AsPathAccessListEntry, BgpAggregate, CommunityList, CommunityListEntry,
        RoutePolicyStatement,
    };

    // 3-router IPv6 + IPv4 BGP + IS-IS topology: u1 -> u2 -> u3
    let mut u1 = NeutralConfig::new().with_hostname("u1");
    let mut u1_lo = make_iface(
        "Loopback0",
        Some("10.255.80.1/32"),
        Some("2001:db8:80::1/128"),
        None,
    );
    u1_lo.protocols_mut().isis = Some(IsisInterfaceConfig::new(Some("CORE".into())));
    u1.interfaces.insert("Loopback0".into(), u1_lo);
    let mut u1_e0 = make_iface(
        "Eth0",
        Some("10.80.12.1/30"),
        Some("2001:db8:8012::1/64"),
        None,
    );
    u1_e0.protocols_mut().isis = Some(IsisInterfaceConfig::new(Some("CORE".into())));
    u1.interfaces.insert("Eth0".into(), u1_e0);
    let mut is1 = IsisProcess::new("CORE");
    is1.level = IsisLevel::Level2;
    is1.net_address = Some(IsisNetAddress::parse("49.0001.0000.0000.0081.00").expect("net"));
    u1.routing_mut().isis_processes.push(is1);

    // Policies exercising CompiledPolicyStore well-known communities & match predicates
    let mut cl = CommunityList {
        name: "WK_COMMS".into(),
        expanded: false,
        entries: Vec::new(),
    };
    for c in ["65535:65282", "65535:65283", "65535:65284", "65535:0"] {
        cl.entries.push(CommunityListEntry {
            action: AclAction::Permit,
            communities: vec![c.into()],
        });
    }
    u1.policy_mut().community_lists.insert("WK_COMMS", cl);
    u1.policy_mut().as_path_lists.insert(
        "ALLOW_ALL_AS",
        AsPathAccessList {
            name: "ALLOW_ALL_AS".into(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: ".*".into(),
            }],
        },
    );
    let mut exp_pol = RoutePolicy {
        name: "EXP_RICH".into(),
        ..RoutePolicy::default()
    };
    let mut s1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s1.match_as_path_length_ge = Some(0);
    s1.match_as_path_length_le = Some(10);
    s1.match_instances.push("default".into());
    s1.match_protocols.push("connected".into());
    s1.set_communities.push("65535:0".into()); // graceful-shutdown
    s1.set_communities.push("target:65000:99".into()); // extended community
    s1.set_color = Some(100);
    exp_pol.statements.push(s1);
    let mut s2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s2.set_communities.push("65535:65283".into()); // no-export-subconfed
    s2.set_communities.push("65000:42".into());
    s2.set_communities.push("target:65000:42".into());
    exp_pol.statements.push(s2);
    u1.policy_mut().route_policies.insert("EXP_RICH", exp_pol);

    let mut bgp1 = BgpProcess::new(65501);
    bgp1.router_id = Some(Ipv4Addr::new(10, 255, 80, 1));
    bgp1.confederation_id = Some(65000);
    bgp1.confederation_peers.push(65502);
    bgp1.redistribute_isis = true;
    bgp1.maximum_paths = Some(4);
    bgp1.networks.push(ipp("2001:db8:8100::/48"));
    bgp1.networks.push(ipp("2001:db8:8101::/48"));
    bgp1.aggregates.push(BgpAggregate {
        prefix: ipp("2001:db8:8100::/47"),
        summary_only: true,
        aggregator: None,
        attribute_policy: None,
    });
    u1.routing_mut().static_routes.push(make_static(
        "2001:db8:8100::/48",
        StaticRouteNextHop::Discard,
    ));
    u1.routing_mut().static_routes.push(make_static(
        "2001:db8:8101::/48",
        StaticRouteNextHop::Discard,
    ));
    let mut n12_v6 = BgpNeighbor::new("2001:db8:8012::2".parse().expect("v6"));
    n12_v6.remote_as = Some(65502);
    n12_v6.send_community = true;
    n12_v6.send_extended_community = true;
    n12_v6.remove_private_as = true;
    n12_v6.default_originate = true;
    bgp1.neighbors
        .insert("2001:db8:8012::2".parse().expect("v6"), n12_v6);
    let mut v6_af1 = BgpIpv6UnicastConfig::default();
    let mut af1_n = BgpIpv6Neighbor::new("2001:db8:8012::2".parse().expect("v6"));
    af1_n.export_policy = Some("EXP_RICH".into());
    af1_n.export_policy_chain = vec!["EXP_RICH".into()];
    af1_n.filter_list_out = Some("ALLOW_ALL_AS".into());
    af1_n.send_community = true;
    af1_n.send_extended_community = true;
    af1_n.next_hop_self = true;
    af1_n.default_originate = true;
    v6_af1.activated_neighbors.push(af1_n);
    bgp1.ipv6_unicast = Some(v6_af1);
    u1.routing_mut().bgp_processes.push(bgp1);

    let mut u2 = NeutralConfig::new().with_hostname("u2");
    let mut u2_lo = make_iface(
        "Loopback0",
        Some("10.255.80.2/32"),
        Some("2001:db8:80::2/128"),
        None,
    );
    u2_lo.protocols_mut().isis = Some(IsisInterfaceConfig::new(Some("CORE".into())));
    u2.interfaces.insert("Loopback0".into(), u2_lo);
    let mut u2_e0 = make_iface(
        "Eth0",
        Some("10.80.12.2/30"),
        Some("2001:db8:8012::2/64"),
        None,
    );
    u2_e0.protocols_mut().isis = Some(IsisInterfaceConfig::new(Some("CORE".into())));
    u2.interfaces.insert("Eth0".into(), u2_e0);
    let mut u2_e1 = make_iface(
        "Eth1",
        Some("10.80.23.1/30"),
        Some("2001:db8:8023::1/64"),
        None,
    );
    u2_e1.protocols_mut().isis = Some(IsisInterfaceConfig::new(Some("CORE".into())));
    u2.interfaces.insert("Eth1".into(), u2_e1);
    let mut is2 = IsisProcess::new("CORE");
    is2.level = IsisLevel::Level2;
    is2.net_address = Some(IsisNetAddress::parse("49.0001.0000.0000.0082.00").expect("net"));
    u2.routing_mut().isis_processes.push(is2);

    // Import policy on u2 exercising match_color, match_color2, match_conditions (negated),
    // and delete_communities (List, Literal, All)
    u2.policy_mut().community_lists.insert(
        "DEL_LIST",
        CommunityList {
            name: "DEL_LIST".into(),
            expanded: false,
            entries: vec![
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65000:42".into()],
                },
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["target:65000:42".into()],
                },
                CommunityListEntry {
                    action: AclAction::Permit,
                    communities: vec!["65535:65283".into()],
                },
            ],
        },
    );
    let mut imp_pol = RoutePolicy {
        name: "IMP_RICH".into(),
        ..RoutePolicy::default()
    };
    let mut is_st1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    is_st1.match_color = Some(100);
    is_st1.match_color2 = None;
    is_st1.match_conditions.push("!NON_EXISTENT_COND".into());
    is_st1.delete_communities.push("DEL_LIST".into());
    is_st1.delete_communities.push("65535:0".into());
    imp_pol.statements.push(is_st1);
    let mut is_st2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    is_st2.delete_communities.push("DEL_LIST".into());
    is_st2.delete_communities.push("all".into());
    imp_pol.statements.push(is_st2);
    u2.policy_mut().route_policies.insert("IMP_RICH", imp_pol);
    u2.policy_mut().as_path_lists.insert(
        "ALLOW_ALL_AS",
        AsPathAccessList {
            name: "ALLOW_ALL_AS".into(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: ".*".into(),
            }],
        },
    );

    let mut bgp2 = BgpProcess::new(65502);
    bgp2.router_id = Some(Ipv4Addr::new(10, 255, 80, 2));
    bgp2.confederation_id = Some(65000);
    bgp2.confederation_peers.push(65501);
    bgp2.redistribute_isis = true;
    bgp2.maximum_paths = Some(4);
    let mut n21_v6 = BgpNeighbor::new("2001:db8:8012::1".parse().expect("v6"));
    n21_v6.remote_as = Some(65501);
    n21_v6.allowas_in = Some(2);
    bgp2.neighbors
        .insert("2001:db8:8012::1".parse().expect("v6"), n21_v6);
    let mut n23_v6 = BgpNeighbor::new("2001:db8:8023::2".parse().expect("v6"));
    n23_v6.remote_as = Some(65003);
    n23_v6.as_override = true;
    n23_v6.send_community = true;
    bgp2.neighbors
        .insert("2001:db8:8023::2".parse().expect("v6"), n23_v6);
    let mut v6_af2 = BgpIpv6UnicastConfig::default();
    let mut af2_n1 = BgpIpv6Neighbor::new("2001:db8:8012::1".parse().expect("v6"));
    af2_n1.import_policy = Some("IMP_RICH".into());
    af2_n1.import_policy_chain = vec!["IMP_RICH".into()];
    af2_n1.filter_list_in = Some("ALLOW_ALL_AS".into());
    af2_n1.route_reflector_client = true;
    af2_n1.soft_reconfiguration_inbound = true;
    v6_af2.activated_neighbors.push(af2_n1);
    let af2_n3 = BgpIpv6Neighbor::new("2001:db8:8023::2".parse().expect("v6"));
    v6_af2.activated_neighbors.push(af2_n3);
    bgp2.ipv6_unicast = Some(v6_af2);
    u2.routing_mut().bgp_processes.push(bgp2);

    let mut u3 = NeutralConfig::new().with_hostname("u3");
    u3.interfaces.insert(
        "Loopback0".into(),
        make_iface(
            "Loopback0",
            Some("10.255.80.3/32"),
            Some("2001:db8:80::3/128"),
            None,
        ),
    );
    u3.interfaces.insert(
        "Eth0".into(),
        make_iface(
            "Eth0",
            Some("10.80.23.2/30"),
            Some("2001:db8:8023::2/64"),
            None,
        ),
    );
    let mut bgp3 = BgpProcess::new(65003);
    bgp3.router_id = Some(Ipv4Addr::new(10, 255, 80, 3));
    let mut n32_v6 = BgpNeighbor::new("2001:db8:8023::1".parse().expect("v6"));
    n32_v6.remote_as = Some(65000);
    bgp3.neighbors
        .insert("2001:db8:8023::1".parse().expect("v6"), n32_v6);
    let mut v6_af3 = BgpIpv6UnicastConfig::default();
    let af3_n2 = BgpIpv6Neighbor::new("2001:db8:8023::1".parse().expect("v6"));
    v6_af3.activated_neighbors.push(af3_n2);
    bgp3.ipv6_unicast = Some(v6_af3);
    u3.routing_mut().bgp_processes.push(bgp3);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("u1", "Eth0", "u2", "Eth0"));
    l1.add_edge(make_l1_edge("u2", "Eth1", "u3", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("u1", NeutralDeviceConfig::from_model(u1))
        .with_device("u2", NeutralDeviceConfig::from_model(u2))
        .with_device("u3", NeutralDeviceConfig::from_model(u3))
        .with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);
    let u2_rib = dp.vrf_rib("u2", "default").expect("u2 rib");
    assert!(
        u2_rib
            .routes_for_prefix(ipp("2001:db8:8100::/47"))
            .is_some()
    );

    // Also exercise direct `compute_next_bgp_v6_tables` with multihop IPv6 peers (local_address + update_source)
    let mut mv1 = NeutralConfig::new().with_hostname("mv1");
    mv1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", None, Some("2001:db8:90::1/128"), None),
    );
    mv1.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", None, Some("2001:db8:9012::1/64"), None),
    );
    mv1.routing_mut().static_routes.push(make_static(
        "2001:db8:90::2/128",
        StaticRouteNextHop::Ip {
            address: "2001:db8:9012::2".parse().expect("v6"),
        },
    ));
    mv1.routing_mut().static_routes.push(make_static(
        "2001:db8:9900::/48",
        StaticRouteNextHop::Discard,
    ));
    let mut mb1 = BgpProcess::new(65090);
    mb1.router_id = Some(Ipv4Addr::new(10, 90, 0, 1));
    mb1.networks.push(ipp("2001:db8:9900::/48"));
    let mut mn1 = BgpNeighbor::new("2001:db8:90::2".parse().expect("v6"));
    mn1.remote_as = Some(65090);
    mn1.update_source = Some("Loopback0".into());
    mb1.neighbors
        .insert("2001:db8:90::2".parse().expect("v6"), mn1);
    let mut mv1_af = BgpIpv6UnicastConfig::default();
    mv1_af.networks.push(v6p("2001:db8:9900::/48"));
    mv1_af
        .activated_neighbors
        .push(BgpIpv6Neighbor::new("2001:db8:90::2".parse().expect("v6")));
    mb1.ipv6_unicast = Some(mv1_af);
    mv1.routing_mut().bgp_processes.push(mb1);

    let mut mv2 = NeutralConfig::new().with_hostname("mv2");
    mv2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", None, Some("2001:db8:90::2/128"), None),
    );
    mv2.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", None, Some("2001:db8:9012::2/64"), None),
    );
    mv2.routing_mut().static_routes.push(make_static(
        "2001:db8:90::1/128",
        StaticRouteNextHop::Ip {
            address: "2001:db8:9012::1".parse().expect("v6"),
        },
    ));
    mv2.routing_mut().static_routes.push(make_static(
        "2001:db8:9900::/48",
        StaticRouteNextHop::Discard,
    ));
    let mut mb2 = BgpProcess::new(65090);
    mb2.router_id = Some(Ipv4Addr::new(10, 90, 0, 2));
    mb2.networks.push(ipp("2001:db8:9900::/48"));
    let mut mn2 = BgpNeighbor::new("2001:db8:90::1".parse().expect("v6"));
    mn2.remote_as = Some(65090);
    mn2.local_address = Some("2001:db8:90::2".parse().expect("v6"));
    mb2.neighbors
        .insert("2001:db8:90::1".parse().expect("v6"), mn2);
    let mut mv2_af = BgpIpv6UnicastConfig::default();
    mv2_af.networks.push(v6p("2001:db8:9900::/48"));
    mv2_af
        .activated_neighbors
        .push(BgpIpv6Neighbor::new("2001:db8:90::1".parse().expect("v6")));
    mb2.ipv6_unicast = Some(mv2_af);
    mv2.routing_mut().bgp_processes.push(mb2);

    let mut l1_mv = Layer1Topology::new();
    l1_mv.add_edge(make_l1_edge("mv1", "Eth0", "mv2", "Eth0"));
    let snap_mv = NetworkSnapshot::default()
        .with_device("mv1", NeutralDeviceConfig::from_model(mv1))
        .with_device("mv2", NeutralDeviceConfig::from_model(mv2))
        .with_layer1(l1_mv);
    let dp_mv = Dataplane::from_snapshot(&snap_mv);
    let mut prev_v6 = BTreeMap::new();
    let next1 = compute_next_bgp_v6_tables(&snap_mv, dp_mv.topology(), dp_mv.ribs(), &prev_v6);
    prev_v6 = next1;
    let next2 = compute_next_bgp_v6_tables(&snap_mv, dp_mv.topology(), dp_mv.ribs(), &prev_v6);
    assert!(!next2.is_empty());
}
