use super::*;

// =============================================================================
// Wave 1A: rib.rs — leaked connected pinning, resolution_import_policy,
//          recursive InterfaceAndIp / Discard / NextVrf resolution
// =============================================================================

#[test]
fn finish_dp_rib_leaked_connected_pinning_resolution_policy_and_next_hops() {
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    for v in ["SRC_VRF", "DST_VRF", "RES_OK", "RES_MISS", "CHAIN_VRF"] {
        let mut vc = VrfConfig::new(v);
        vc.route_distinguisher = Some(format!("65000:{v}"));
        if v == "SRC_VRF" {
            vc.export_route_targets.insert("65000:100".into());
        }
        if v == "DST_VRF" {
            vc.import_route_targets.insert("65000:100".into());
        }
        r1.vrfs.insert(v.into(), vc);
    }

    // Connected interfaces in SRC_VRF (both IPv4 and IPv6)
    r1.interfaces.insert(
        "eth0".into(),
        make_iface(
            "eth0",
            Some("10.10.1.1/24"),
            Some("2001:db8:10::1/64"),
            Some("SRC_VRF"),
        ),
    );
    r1.interfaces.insert(
        "eth1".into(),
        make_iface(
            "eth1",
            Some("10.20.1.1/24"),
            Some("2001:db8:20::1/64"),
            Some("DST_VRF"),
        ),
    );
    // Static routes in DST_VRF with IP next-hops inside SRC_VRF's leaked connected subnets
    r1.routing_mut().static_routes.push(make_vrf_static(
        "192.168.100.0/24",
        StaticRouteNextHop::Ip {
            address: "10.10.1.2".parse().expect("ip"),
        },
        "DST_VRF",
    ));
    r1.routing_mut().static_routes.push(make_vrf_static(
        "2001:db8:100::/48",
        StaticRouteNextHop::Ip {
            address: "2001:db8:10::2".parse().expect("ip6"),
        },
        "DST_VRF",
    ));

    // Recursive chains in CHAIN_VRF hitting InterfaceAndIp, Discard, NextVrf
    r1.interfaces.insert(
        "eth_chain".into(),
        make_iface("eth_chain", Some("10.30.1.1/24"), None, Some("CHAIN_VRF")),
    );
    r1.routing_mut().static_routes.push(make_vrf_static(
        "10.31.0.0/24",
        StaticRouteNextHop::InterfaceAndIp {
            interface: "eth_chain".into(),
            address: "10.30.1.2".parse().expect("ip"),
        },
        "CHAIN_VRF",
    ));
    r1.routing_mut().static_routes.push(make_vrf_static(
        "10.31.10.0/24",
        StaticRouteNextHop::Ip {
            address: "10.31.0.5".parse().expect("ip"),
        },
        "CHAIN_VRF",
    ));
    r1.routing_mut().static_routes.push(make_vrf_static(
        "10.32.0.0/24",
        StaticRouteNextHop::Discard,
        "CHAIN_VRF",
    ));
    r1.routing_mut().static_routes.push(make_vrf_static(
        "10.32.10.0/24",
        StaticRouteNextHop::Ip {
            address: "10.32.0.5".parse().expect("ip"),
        },
        "CHAIN_VRF",
    ));
    r1.routing_mut().static_routes.push(make_vrf_static(
        "10.33.0.0/24",
        StaticRouteNextHop::NextVrf {
            vrf: "SRC_VRF".into(),
        },
        "CHAIN_VRF",
    ));
    r1.routing_mut().static_routes.push(make_vrf_static(
        "10.33.10.0/24",
        StaticRouteNextHop::Ip {
            address: "10.33.0.5".parse().expect("ip"),
        },
        "CHAIN_VRF",
    ));

    // Default VRF link between r1 and r2 running OSPF, IS-IS, EIGRP, RIP, and BGP with resolution_import_policy
    let mut r1_core = make_iface("eth_core", Some("10.0.12.1/30"), None, None);
    r1_core.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        metric_l2: Some(10),
        ..IsisInterfaceConfig::default()
    });
    r1.interfaces.insert("eth_core".into(), r1_core);
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.0.1/32"), None, None),
    );

    let mut r2_core = make_iface("eth_core", Some("10.0.12.2/30"), None, None);
    r2_core.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        metric_l2: Some(10),
        ..IsisInterfaceConfig::default()
    });
    r2.interfaces.insert("eth_core".into(), r2_core);
    r2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.0.2/32"), None, None),
    );
    r2.interfaces.insert(
        "Loopback1".into(),
        make_iface("Loopback1", Some("10.255.1.2/32"), None, None),
    );
    r2.interfaces.insert(
        "Loopback2".into(),
        make_iface("Loopback2", Some("10.255.2.2/32"), None, None),
    );
    r2.interfaces.insert(
        "Loopback3".into(),
        make_iface("Loopback3", Some("10.255.3.2/32"), None, None),
    );

    // OSPF between r1 & r2 (advertises 10.255.0.2/32)
    let mut ospf1 = OspfProcess::new("1");
    ospf1.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    ospf1.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    r1.routing_mut().ospf_processes.push(ospf1);

    let mut ospf2 = OspfProcess::new("1");
    ospf2.router_id = Some(Ipv4Addr::new(10, 255, 0, 2));
    ospf2.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    ospf2.networks.push(OspfNetwork {
        prefix: v4p("10.255.0.2/32"),
        area: 0,
    });
    r2.routing_mut().ospf_processes.push(ospf2);

    // IS-IS between r1 & r2 (advertises 10.255.1.2/32)
    let mut isis1 = IsisProcess::new("CORE");
    isis1.net_address = IsisNetAddress::parse("49.0001.0000.0000.0001.00");
    r1.routing_mut().isis_processes.push(isis1);
    let mut isis2 = IsisProcess::new("CORE");
    isis2.net_address = IsisNetAddress::parse("49.0001.0000.0000.0002.00");
    r2.routing_mut().isis_processes.push(isis2);
    r2.interfaces
        .get_mut("Loopback1")
        .expect("lo1")
        .protocols_mut()
        .isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        passive: true,
        ..IsisInterfaceConfig::default()
    });

    // EIGRP between r1 & r2 (advertises 10.255.2.2/32)
    let mut eigrp1 = EigrpProcess::new(100);
    eigrp1.networks.push(EigrpNetwork::new(v4p("10.0.12.0/30")));
    r1.routing_mut().eigrp_processes.push(eigrp1);
    let mut eigrp2 = EigrpProcess::new(100);
    eigrp2.networks.push(EigrpNetwork::new(v4p("10.0.12.0/30")));
    eigrp2
        .networks
        .push(EigrpNetwork::new(v4p("10.255.2.2/32")));
    r2.routing_mut().eigrp_processes.push(eigrp2);

    // RIP between r1 & r2 (advertises 10.255.3.2/32)
    let mut rip1 = RipProcess::default();
    rip1.networks.push(v4p("10.0.12.0/30"));
    r1.routing_mut().rip_processes.push(rip1);
    let mut rip2 = RipProcess::default();
    rip2.networks.push(v4p("10.0.12.0/30"));
    rip2.networks.push(v4p("10.255.3.2/32"));
    r2.routing_mut().rip_processes.push(rip2);

    // Resolution import policy on r1 default VRF BGP
    {
        let pol = Arc::make_mut(&mut r1.policy);
        pol.prefix_lists.insert(
            "RES_PFX",
            PrefixList {
                name: "RES_PFX".into(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: ipp("10.255.0.0/16"),
                    min_prefix_len: None,
                    max_prefix_len: Some(32),
                }],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.match_prefix_lists.push("RES_PFX".into());
        pol.route_policies.insert(
            "ALLOW_RES",
            RoutePolicy {
                name: "ALLOW_RES".into(),
                statements: vec![stmt],
            },
        );
    }

    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    bgp1.resolution_import_policy = Some("ALLOW_RES".into());
    let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)));
    n1.remote_as = Some(65002);
    n1.update_source = Some("Loopback0".into());
    n1.ebgp_multihop = Some(2);
    bgp1.neighbors.insert(n1.peer_ip, n1);
    r1.routing_mut().bgp_processes.push(bgp1);

    let mut bgp2 = BgpProcess::new(65002);
    bgp2.router_id = Some(Ipv4Addr::new(10, 255, 0, 2));
    bgp2.networks.push(ipp("172.16.200.0/24"));
    let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)));
    n2.remote_as = Some(65001);
    n2.update_source = Some("Loopback0".into());
    n2.ebgp_multihop = Some(2);
    bgp2.neighbors.insert(n2.peer_ip, n2);
    r2.routing_mut().bgp_processes.push(bgp2);
    r2.interfaces.insert(
        "lo_adv".into(),
        make_iface("lo_adv", Some("172.16.200.1/24"), None, None),
    );
    r2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.255.0.1/32"),
        StaticRouteNextHop::Ip {
            address: "10.0.12.1".parse().expect("ip"),
        },
    ));

    // Recursive static routes on r1 resolving via OSPF, IS-IS, EIGRP, RIP
    r1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("198.51.100.0/24"),
        StaticRouteNextHop::Ip {
            address: "10.255.0.2".parse().expect("ip"),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("198.51.101.0/24"),
        StaticRouteNextHop::Ip {
            address: "10.255.1.2".parse().expect("ip"),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("198.51.102.0/24"),
        StaticRouteNextHop::Ip {
            address: "10.255.2.2".parse().expect("ip"),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("198.51.103.0/24"),
        StaticRouteNextHop::Ip {
            address: "10.255.3.2".parse().expect("ip"),
        },
    ));

    // VRF RES_MISS with missing resolution_import_policy
    r1.interfaces.insert(
        "eth_rm".into(),
        make_iface("eth_rm", Some("10.40.1.1/24"), None, Some("RES_MISS")),
    );
    let mut bgp_rm = BgpProcess::new(65001).with_vrf("RES_MISS");
    bgp_rm.resolution_import_policy = Some("NO_SUCH_POL".into());
    r1.routing_mut().bgp_processes.push(bgp_rm);
    r1.routing_mut().static_routes.push(make_vrf_static(
        "10.41.0.0/24",
        StaticRouteNextHop::Ip {
            address: "10.40.1.2".parse().expect("ip"),
        },
        "RES_MISS",
    ));
    r1.routing_mut().static_routes.push(make_vrf_static(
        "10.42.0.0/24",
        StaticRouteNextHop::Ip {
            address: "10.41.0.5".parse().expect("ip"),
        },
        "RES_MISS",
    ));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "eth_core"),
        NodeInterface::new("r2", "eth_core"),
    ));
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));
    let dp = Dataplane::from_snapshot(&snap);

    let ribs = dp.ribs();
    let dst_rib = &ribs["r1"]["DST_VRF"];
    assert!(dst_rib.routes().contains_key(&ipp("192.168.100.0/24")));
    assert!(dst_rib.routes().contains_key(&ipp("2001:db8:100::/48")));
    let def_rib = &ribs["r1"][DEFAULT_VRF];
    assert!(def_rib.routes().contains_key(&ipp("198.51.100.0/24")));
    let rm_rib = &ribs["r1"]["RES_MISS"];
    assert!(rm_rib.routes().contains_key(&ipp("10.41.0.0/24")));
    assert!(!rm_rib.routes().contains_key(&ipp("10.42.0.0/24")));
}

// =============================================================================
// Wave 1B: evpn.rs — dynamic RIB Type-5 append, VRF RT fallback, asymmetric
//          L3 VNI remote VTEP VRF resolution, and parallel `unpack_all`
// =============================================================================

#[test]
fn finish_dp_evpn_type5_dynamic_rib_vrf_rts_asymmetric_vni_and_parallel_unpack() {
    let build_vtep = |name: &str,
                      lo_ip: &str,
                      link_ip: &str,
                      peer_lo: &str,
                      vrf_name: &str,
                      l3_vni: u32,
                      lan_ip: &str,
                      as_num: u32,
                      peer_as: u32| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        cfg.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some(lo_ip), None, None),
        );
        cfg.interfaces
            .insert("eth0".into(), make_iface("eth0", Some(link_ip), None, None));
        cfg.interfaces.insert(
            "Vlan100".into(),
            make_iface("Vlan100", Some(lan_ip), None, Some(vrf_name)),
        );
        let mut vc = VrfConfig::new(vrf_name);
        vc.route_distinguisher = Some(format!("{as_num}:{l3_vni}"));
        vc.export_route_targets.insert("65000:5000".into());
        vc.import_route_targets.insert("65000:5000".into());
        vc.import_route_targets.insert("65000:9999".into());
        cfg.vrfs.insert(vrf_name.into(), vc);

        let mut extra = VrfConfig::new("EXTRA");
        extra.route_distinguisher = Some(format!("{as_num}:9999"));
        extra.export_route_targets.insert("65000:9999".into());
        cfg.vrfs.insert("EXTRA".into(), extra);
        cfg.interfaces.insert(
            "lo_extra".into(),
            make_iface("lo_extra", Some("10.99.99.1/32"), None, Some("EXTRA")),
        );

        let mut ov = OverlayTeConfig::default();
        let mut vni = VxlanVniConfig::l3(l3_vni, vrf_name);
        vni.source_interface = Some("Loopback0".into());
        vni.vtep_ip = Some(lo_ip.split('/').next().expect("ip").parse().expect("ip"));
        vni.flood_vteps.insert(peer_lo.parse().expect("ip"));
        ov.vxlan_vnis.insert(l3_vni, vni);
        cfg.overlays = Some(Box::new(ov));

        let mut ospf = OspfProcess::new("1");
        ospf.networks.push(OspfNetwork {
            prefix: v4p("10.0.0.0/30"),
            area: 0,
        });
        ospf.networks.push(OspfNetwork {
            prefix: v4p(lo_ip),
            area: 0,
        });
        cfg.routing_mut().ospf_processes.push(ospf);

        let mut bgp = BgpProcess::new(as_num);
        bgp.router_id = Some(lo_ip.split('/').next().expect("ip").parse().expect("v4"));
        let mut nbr = BgpNeighbor::new(IpAddr::V4(peer_lo.parse().expect("v4")));
        nbr.remote_as = Some(peer_as);
        nbr.update_source = Some("Loopback0".into());
        nbr.ebgp_multihop = Some(2);
        bgp.neighbors.insert(nbr.peer_ip, nbr);
        cfg.routing_mut().bgp_processes.push(bgp);

        let mut vrf_bgp = BgpProcess::new(as_num).with_vrf(vrf_name);
        vrf_bgp.redistribute_connected = true;
        cfg.routing_mut().bgp_processes.push(vrf_bgp);
        cfg
    };

    let vtep1 = build_vtep(
        "vtep1",
        "10.255.0.1/32",
        "10.0.0.1/30",
        "10.255.0.2",
        "TENANT_A",
        50001,
        "192.168.10.1/24",
        65001,
        65002,
    );
    let vtep2 = build_vtep(
        "vtep2",
        "10.255.0.2/32",
        "10.0.0.2/30",
        "10.255.0.1",
        "TENANT_B",
        50002,
        "192.168.20.1/24",
        65002,
        65001,
    );

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("vtep1", "eth0"),
        NodeInterface::new("vtep2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("vtep1", NeutralDeviceConfig::from_model(vtep1))
        .with_device("vtep2", NeutralDeviceConfig::from_model(vtep2));
    let dp = Dataplane::from_snapshot(&snap);

    set_test_parallel_threshold(1);
    let unpacked = dp.compact_evpn_tables().unpack_all();
    set_test_parallel_threshold(0);
    assert!(unpacked.contains_key("vtep1"));
    assert!(unpacked.contains_key("vtep2"));

    let eng = TracerouteEngine::new(&dp);
    let traces = eng.trace(
        &StartLocation::node_vrf("vtep1", "TENANT_A"),
        tcp_v4("192.168.10.5", "192.168.20.1", 40000, 443),
    );
    assert!(!traces.is_empty());
}

// =============================================================================
// Wave 1C: multicast/trace.rs — RP unreachable, ingress/egress ACL deny,
//          TTL threshold, boundary ACL, BIER collision / BSL mismatch
// =============================================================================

#[test]
fn finish_dp_multicast_trace_rp_rpf_acl_ttl_boundary_and_bier_errors() {
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    r1.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.1/30"), None, None),
    );
    r1.interfaces.insert(
        "eth_src".into(),
        make_iface("eth_src", Some("10.1.0.1/24"), None, None),
    );
    r2.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.2/30"), None, None),
    );
    r2.interfaces.insert(
        "eth_rx".into(),
        make_iface("eth_rx", Some("10.2.0.1/24"), None, None),
    );

    // 1. Static RP 198.51.100.99 is unreachable
    let mut mc1 = VrfMulticastConfig {
        enabled: true,
        ..VrfMulticastConfig::default()
    };
    mc1.rp_config.static_rps.push(StaticRpEntry {
        rp_addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
        group_acl: None,
        group_prefixes: vec![ipp("239.99.0.0/16")],
        override_dynamic: false,
        bidir: false,
    });
    r1.multicast_mut().vrfs.insert(DEFAULT_VRF.into(), mc1);
    r1.multicast_mut().interfaces.insert(
        "eth0".into(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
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

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "eth0"),
        NodeInterface::new("r2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_layer1(l1.clone())
        .with_device("r1", NeutralDeviceConfig::from_model(r1.clone()))
        .with_device("r2", NeutralDeviceConfig::from_model(r2.clone()));
    let dp = Dataplane::from_snapshot(&snap);
    let dag_rp = trace_multicast(
        &snap,
        dp.topology(),
        dp.packed_ribs(),
        dp.route_arena(),
        dp.multicast(),
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 99, 1, 1)),
        MulticastPhase::SharedTree,
        32,
    );
    assert!(
        dag_rp
            .hops
            .iter()
            .any(|h| h.disposition == MulticastDisposition::RpUnreachable)
    );

    // 2. Boundary ACL denied + TTL threshold exceeded + Egress ACL denied + Ingress ACL denied
    let mut r1_b = r1;
    let mut r2_b = r2;
    let mut ospf1 = OspfProcess::new("1");
    ospf1.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    ospf1.networks.push(OspfNetwork {
        prefix: v4p("10.1.0.0/24"),
        area: 0,
    });
    r1_b.routing_mut().ospf_processes.push(ospf1);
    let mut ospf2 = OspfProcess::new("1");
    ospf2.networks.push(OspfNetwork {
        prefix: v4p("10.0.12.0/30"),
        area: 0,
    });
    ospf2.networks.push(OspfNetwork {
        prefix: v4p("10.2.0.0/24"),
        area: 0,
    });
    r2_b.routing_mut().ospf_processes.push(ospf2);

    for cfg in [&mut r1_b, &mut r2_b] {
        let vrf_mc = cfg
            .multicast_mut()
            .vrfs
            .entry(DEFAULT_VRF.into())
            .or_default();
        vrf_mc.enabled = true;
        vrf_mc.rp_config.static_rps.clear();
        vrf_mc.rp_config.static_rps.push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
            group_acl: None,
            group_prefixes: vec![ipp("239.10.0.0/16")],
            override_dynamic: false,
            bidir: false,
        });
    }
    r2_b.multicast_mut().interfaces.insert(
        "eth_rx".into(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
            ttl_threshold: 20,
            boundary_acl: Some("BOUNDARY_DENY".into()),
            static_joins: vec![
                MulticastGroupJoin {
                    group: IpAddr::V4(Ipv4Addr::new(239, 10, 1, 1)),
                    source: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10))),
                },
                MulticastGroupJoin {
                    group: IpAddr::V4(Ipv4Addr::new(239, 10, 2, 2)),
                    source: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10))),
                },
            ],
            ..InterfaceMulticastConfig::default()
        },
    );
    r2_b.security_mut().ipv4_acls.insert(
        "BOUNDARY_DENY",
        deny_dst_v4_acl("BOUNDARY_DENY", "239.10.1.0/24"),
    );

    let snap_b = NetworkSnapshot::new()
        .with_layer1(l1.clone())
        .with_device("r1", NeutralDeviceConfig::from_model(r1_b.clone()))
        .with_device("r2", NeutralDeviceConfig::from_model(r2_b.clone()));
    let dp_b = Dataplane::from_snapshot(&snap_b);

    let dag_bacl = trace_multicast(
        &snap_b,
        dp_b.topology(),
        dp_b.packed_ribs(),
        dp_b.route_arena(),
        dp_b.multicast(),
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 10, 1, 1)),
        MulticastPhase::ShortestPathTree,
        32,
    );
    assert!(
        dag_bacl
            .hops
            .iter()
            .any(|h| h.disposition == MulticastDisposition::BoundaryAclDenied)
    );

    let dag_ttl = trace_multicast(
        &snap_b,
        dp_b.topology(),
        dp_b.packed_ribs(),
        dp_b.route_arena(),
        dp_b.multicast(),
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 10, 2, 2)),
        MulticastPhase::ShortestPathTree,
        5,
    );
    assert!(
        dag_ttl
            .hops
            .iter()
            .any(|h| h.disposition == MulticastDisposition::TtlThresholdExceeded)
    );

    // Egress ACL deny on r1 eth0
    let mut r1_eacl = r1_b.clone();
    let deny_mc = deny_dst_v4_acl("DENY_MC", "239.10.0.0/16");
    r1_eacl
        .security_mut()
        .ipv4_acls
        .insert("DENY_MC", deny_mc.clone());
    r1_eacl
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .egress_ipv4_acl = Some("DENY_MC".into());
    let snap_eacl = NetworkSnapshot::new()
        .with_layer1(l1.clone())
        .with_device("r1", NeutralDeviceConfig::from_model(r1_eacl))
        .with_device("r2", NeutralDeviceConfig::from_model(r2_b.clone()));
    let dp_eacl = Dataplane::from_snapshot(&snap_eacl);
    let dag_eacl = trace_multicast(
        &snap_eacl,
        dp_eacl.topology(),
        dp_eacl.packed_ribs(),
        dp_eacl.route_arena(),
        dp_eacl.multicast(),
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 10, 2, 2)),
        MulticastPhase::ShortestPathTree,
        32,
    );
    assert!(
        dag_eacl
            .hops
            .iter()
            .any(|h| h.disposition == MulticastDisposition::DeniedByAcl)
    );

    // Ingress ACL deny on r2 eth0
    let mut r2_iacl = r2_b;
    r2_iacl.security_mut().ipv4_acls.insert("DENY_MC", deny_mc);
    r2_iacl
        .interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("DENY_MC".into());
    let snap_iacl = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", NeutralDeviceConfig::from_model(r1_b))
        .with_device("r2", NeutralDeviceConfig::from_model(r2_iacl));
    let dp_iacl = Dataplane::from_snapshot(&snap_iacl);
    let dag_iacl = trace_multicast(
        &snap_iacl,
        dp_iacl.topology(),
        dp_iacl.packed_ribs(),
        dp_iacl.route_arena(),
        dp_iacl.multicast(),
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 10, 2, 2)),
        MulticastPhase::ShortestPathTree,
        32,
    );
    assert!(
        dag_iacl
            .hops
            .iter()
            .any(|h| h.disposition == MulticastDisposition::DeniedByAcl)
    );

    // 3. BIER duplicate BFR-ID collision + BSL mismatch in MVPN BIER trace
    let build_bier_pe = |name: &str, idx: u32, bfr_id: u16, bsl: BitStringLength, is_rx: bool| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        let lo = format!("10.255.0.{idx}/32");
        let link = format!("10.0.12.{idx}/30");
        let mut lo_if = make_iface("Loopback0", Some(&lo), None, None);
        lo_if.protocols_mut().isis = Some(IsisInterfaceConfig {
            process_tag: Some("CORE".into()),
            passive: true,
            ..IsisInterfaceConfig::default()
        });
        cfg.interfaces.insert("Loopback0".into(), lo_if);
        let mut eth0 = make_iface("eth0", Some(&link), None, None);
        eth0.protocols_mut().isis = Some(IsisInterfaceConfig {
            process_tag: Some("CORE".into()),
            metric_l2: Some(10),
            ..IsisInterfaceConfig::default()
        });
        eth0.mpls_mut().mpls_enabled = true;
        eth0.mpls_mut().ldp_enabled = Some(true);
        cfg.interfaces.insert("eth0".into(), eth0);
        cfg.interfaces.insert(
            "eth_cust".into(),
            make_iface(
                "eth_cust",
                Some(&format!("10.100.{idx}.1/24")),
                None,
                Some("CUST"),
            ),
        );
        let mut cust_vrf = VrfConfig::new("CUST");
        cust_vrf.route_distinguisher = Some(format!("65000:{idx}"));
        cust_vrf.export_route_targets.insert("65000:900".into());
        cust_vrf.import_route_targets.insert("65000:900".into());
        cfg.vrfs.insert("CUST".into(), cust_vrf);

        let mut isis = IsisProcess::new("CORE");
        isis.net_address = IsisNetAddress::parse(&format!("49.0001.0000.0000.{idx:04}.00"));
        cfg.routing_mut().isis_processes.push(isis);
        cfg.mpls_mut().srgb = Some(LabelBlock {
            start: 16000,
            end: 23999,
        });
        cfg.mpls_mut().ldp = Some(LdpConfig {
            enabled: true,
            router_id: Some(Ipv4Addr::new(10, 255, 0, idx as u8)),
            ..LdpConfig::default()
        });
        let mut mm = MplsMulticastConfig {
            mldp_enabled: true,
            ..MplsMulticastConfig::default()
        };
        mm.bier_domains.insert(
            0,
            BierSubDomainConfig {
                sub_domain_id: 0,
                bfr_id,
                bfr_prefix: lo.parse().expect("lo"),
                bsl,
                encap: BierEncap::Mpls {
                    label_block: LabelBlock {
                        start: 50000 + idx * 100,
                        end: 50000 + idx * 100 + 99,
                    },
                },
                underlay_igp: BierUnderlay::Isis,
            },
        );
        cfg.multicast_mut().mpls = Some(mm);

        let mut cust_mc = VrfMulticastConfig {
            enabled: true,
            mvpn: Some(MvpnVrfConfig {
                default_mdt_or_ipmsi: Some(PmsiTunnelSpec::Bier {
                    sub_domain_id: 0,
                    bsl,
                }),
                ..MvpnVrfConfig::default()
            }),
            ..VrfMulticastConfig::default()
        };
        cust_mc.rp_config.static_rps.push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 100, 1, 1)),
            group_acl: None,
            group_prefixes: vec![ipp("239.50.0.0/16")],
            override_dynamic: false,
            bidir: false,
        });
        cfg.multicast_mut().vrfs.insert("CUST".into(), cust_mc);
        cfg.multicast_mut().interfaces.insert(
            "eth_cust".into(),
            InterfaceMulticastConfig {
                pim_mode: Some(PimMode::Sparse),
                static_joins: if is_rx {
                    vec![MulticastGroupJoin {
                        group: IpAddr::V4(Ipv4Addr::new(239, 50, 1, 1)),
                        source: Some(IpAddr::V4(Ipv4Addr::new(10, 100, 1, 10))),
                    }]
                } else {
                    vec![]
                },
                ..InterfaceMulticastConfig::default()
            },
        );
        cfg
    };

    let mut l1_bier = Layer1Topology::new();
    l1_bier.add_edge(Layer1Edge::new(
        NodeInterface::new("pe1", "eth0"),
        NodeInterface::new("pe2", "eth0"),
    ));

    // Case A: Duplicate BFR-ID collision (both use bfr_id = 1)
    let snap_col = NetworkSnapshot::new()
        .with_layer1(l1_bier.clone())
        .with_device(
            "pe1",
            NeutralDeviceConfig::from_model(build_bier_pe(
                "pe1",
                1,
                1,
                BitStringLength::Bsl256,
                false,
            )),
        )
        .with_device(
            "pe2",
            NeutralDeviceConfig::from_model(build_bier_pe(
                "pe2",
                2,
                1,
                BitStringLength::Bsl256,
                true,
            )),
        );
    let dp_col = Dataplane::from_snapshot(&snap_col);
    let dag_col = trace_multicast(
        &snap_col,
        dp_col.topology(),
        dp_col.packed_ribs(),
        dp_col.route_arena(),
        dp_col.multicast(),
        "pe1",
        "CUST",
        IpAddr::V4(Ipv4Addr::new(10, 100, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 50, 1, 1)),
        MulticastPhase::ShortestPathTree,
        32,
    );
    assert!(
        dag_col
            .hops
            .iter()
            .any(|h| h.disposition == MulticastDisposition::BierBfrUnknown)
    );

    // Case B: BSL mismatch (pe1=256 vs pe2=128)
    let snap_bsl = NetworkSnapshot::new()
        .with_layer1(l1_bier)
        .with_device(
            "pe1",
            NeutralDeviceConfig::from_model(build_bier_pe(
                "pe1",
                1,
                1,
                BitStringLength::Bsl256,
                false,
            )),
        )
        .with_device(
            "pe2",
            NeutralDeviceConfig::from_model(build_bier_pe(
                "pe2",
                2,
                2,
                BitStringLength::Bsl128,
                true,
            )),
        );
    let dp_bsl = Dataplane::from_snapshot(&snap_bsl);
    let dag_bsl = trace_multicast(
        &snap_bsl,
        dp_bsl.topology(),
        dp_bsl.packed_ribs(),
        dp_bsl.route_arena(),
        dp_bsl.multicast(),
        "pe1",
        "CUST",
        IpAddr::V4(Ipv4Addr::new(10, 100, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 50, 1, 1)),
        MulticastPhase::ShortestPathTree,
        32,
    );
    assert!(
        dag_bsl
            .hops
            .iter()
            .any(|h| h.disposition == MulticastDisposition::BierBfrUnknown)
    );
}

// =============================================================================
// Wave 2A: convergence.rs — Half-ECMP blocked BGP (forward & return),
//          NAT & LoadBalancer VIP corrupting peering 5-tuple
// =============================================================================

#[test]
fn finish_dp_convergence_half_ecmp_bgp_and_nat_lb_corrupted_5tuple() {
    // 1. Half-ECMP blocked BGP (diamond r1 -> {t1, t2} -> r2):
    //    Case A: ACL on t1 denies TCP/179 in forward direction (!syn_res.all_permitted)
    //    Case B: ACL on t2 denies TCP sport=179 in return direction (!ack_res.all_permitted)
    let build_diamond = |block_fwd: bool, block_ret: bool| {
        let mut r1 = NeutralConfig::new().with_hostname("r1");
        let mut t1 = NeutralConfig::new().with_hostname("t1");
        let mut t2 = NeutralConfig::new().with_hostname("t2");
        let mut r2 = NeutralConfig::new().with_hostname("r2");

        r1.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some("10.255.0.1/32"), None, None),
        );
        r1.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.1.1/30"), None, None),
        );
        r1.interfaces.insert(
            "eth1".into(),
            make_iface("eth1", Some("10.0.2.1/30"), None, None),
        );

        t1.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.1.2/30"), None, None),
        );
        t1.interfaces.insert(
            "eth1".into(),
            make_iface("eth1", Some("10.0.3.1/30"), None, None),
        );

        t2.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.2.2/30"), None, None),
        );
        t2.interfaces.insert(
            "eth1".into(),
            make_iface("eth1", Some("10.0.4.1/30"), None, None),
        );

        r2.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some("10.255.0.2/32"), None, None),
        );
        r2.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.3.2/30"), None, None),
        );
        r2.interfaces.insert(
            "eth1".into(),
            make_iface("eth1", Some("10.0.4.2/30"), None, None),
        );

        // Equal-cost static routes on r1, t1, t2, r2
        r1.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.2/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.1.2".parse().expect("ip"),
            },
        ));
        r1.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.2/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.2.2".parse().expect("ip"),
            },
        ));
        r2.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.1/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.3.1".parse().expect("ip"),
            },
        ));
        r2.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.1/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.4.1".parse().expect("ip"),
            },
        ));
        t1.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.2/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.3.2".parse().expect("ip"),
            },
        ));
        t1.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.1/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.1.1".parse().expect("ip"),
            },
        ));
        t2.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.2/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.4.2".parse().expect("ip"),
            },
        ));
        t2.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.1/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.2.1".parse().expect("ip"),
            },
        ));

        if block_fwd {
            let mut deny_bgp = AclLine::new(AclAction::Deny);
            deny_bgp.protocol = IpProtocol::Tcp;
            deny_bgp.dst_ports = vec![PortRange::single(179)];
            t1.security_mut().ipv4_acls.insert(
                "DENY_BGP_FWD",
                IpAccessList {
                    name: "DENY_BGP_FWD".into(),
                    lines: vec![deny_bgp, AclLine::new(AclAction::Permit)],
                },
            );
            t1.interfaces
                .get_mut("eth0")
                .expect("eth0")
                .security_mut()
                .ingress_ipv4_acl = Some("DENY_BGP_FWD".into());
        }
        if block_ret {
            let mut deny_ret = AclLine::new(AclAction::Deny);
            deny_ret.protocol = IpProtocol::Tcp;
            deny_ret.src_ports = vec![PortRange::single(179)];
            t2.security_mut().ipv4_acls.insert(
                "DENY_BGP_RET",
                IpAccessList {
                    name: "DENY_BGP_RET".into(),
                    lines: vec![deny_ret, AclLine::new(AclAction::Permit)],
                },
            );
            t2.interfaces
                .get_mut("eth1")
                .expect("eth1")
                .security_mut()
                .ingress_ipv4_acl = Some("DENY_BGP_RET".into());
        }

        let mut bgp1 = BgpProcess::new(65001);
        bgp1.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
        let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)));
        n1.remote_as = Some(65002);
        n1.update_source = Some("Loopback0".into());
        n1.ebgp_multihop = Some(4);
        bgp1.neighbors.insert(n1.peer_ip, n1);
        r1.routing_mut().bgp_processes.push(bgp1);

        let mut bgp2 = BgpProcess::new(65002);
        bgp2.router_id = Some(Ipv4Addr::new(10, 255, 0, 2));
        let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)));
        n2.remote_as = Some(65001);
        n2.update_source = Some("Loopback0".into());
        n2.ebgp_multihop = Some(4);
        bgp2.neighbors.insert(n2.peer_ip, n2);
        r2.routing_mut().bgp_processes.push(bgp2);

        let mut l1 = Layer1Topology::new();
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("r1", "eth0"),
            NodeInterface::new("t1", "eth0"),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("r1", "eth1"),
            NodeInterface::new("t2", "eth0"),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("t1", "eth1"),
            NodeInterface::new("r2", "eth0"),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("t2", "eth1"),
            NodeInterface::new("r2", "eth1"),
        ));
        NetworkSnapshot::new()
            .with_layer1(l1)
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("t1", NeutralDeviceConfig::from_model(t1))
            .with_device("t2", NeutralDeviceConfig::from_model(t2))
            .with_device("r2", NeutralDeviceConfig::from_model(r2))
    };

    let snap_fwd = build_diamond(true, false);
    let dp_fwd = Dataplane::from_snapshot(&snap_fwd);
    assert!(!dp_fwd.adjacency_obstructions().is_empty());

    let snap_ret = build_diamond(false, true);
    let dp_ret = Dataplane::from_snapshot(&snap_ret);
    assert!(!dp_ret.adjacency_obstructions().is_empty());

    // 2. NAT corrupting BGP peering 5-tuple & LoadBalancer VIP corrupting BGP peering 5-tuple
    let build_middlebox = |use_lb: bool| {
        let mut r1 = NeutralConfig::new().with_hostname("r1");
        let mut mb = NeutralConfig::new().with_hostname("mb");
        let mut r2 = NeutralConfig::new().with_hostname("r2");

        r1.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some("10.255.0.1/32"), None, None),
        );
        r1.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.1.1/30"), None, None),
        );
        mb.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.1.2/30"), None, None),
        );
        mb.interfaces.insert(
            "eth1".into(),
            make_iface("eth1", Some("10.0.2.1/30"), None, None),
        );
        r2.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some("10.255.0.2/32"), None, None),
        );
        r2.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some("10.0.2.2/30"), None, None),
        );

        r1.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.2/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.1.2".parse().expect("ip"),
            },
        ));
        r2.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.1/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.2.1".parse().expect("ip"),
            },
        ));
        mb.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.1/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.1.1".parse().expect("ip"),
            },
        ));
        mb.routing_mut().static_routes.push(StaticRoute::new(
            ipp("10.255.0.2/32"),
            StaticRouteNextHop::Ip {
                address: "10.0.2.2".parse().expect("ip"),
            },
        ));

        if use_lb {
            let mut pool = LoadBalancerPool::new("BGP_POOL");
            pool.members.push(
                PoolMember::new(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)), 179).with_enabled(true),
            );
            mb.services_mut().lb_pools.insert("BGP_POOL".into(), pool);
            let mut vs = VirtualServer::new(
                "BGP_VIP",
                IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
                "BGP_POOL",
            );
            vs.vip_port = Some(179);
            vs.protocol = Some(6);
            mb.services_mut()
                .virtual_servers
                .insert(vs.name.clone(), vs);
            let mut vs_rev = VirtualServer::new(
                "BGP_VIP_REV",
                IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
                "BGP_POOL",
            );
            vs_rev.vip_port = Some(179);
            vs_rev.protocol = Some(6);
            mb.services_mut()
                .virtual_servers
                .insert(vs_rev.name.clone(), vs_rev);
            // Non-matching NAT rule disables FIB-only fast path so TracerouteEngine runs `eval_concrete_lb`!
            mb.security_mut().nat_rules.push(NatRule {
                name: "NOOP_NAT".into(),
                direction: NatDirection::Source,
                kind: NatKind::Static,
                match_acl: None,
                match_prefix: Some(ipp("192.0.2.1/32")),
                translated_prefix: Some(ipp("192.0.2.2/32")),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: None,
                vrf: None,
                overload: false,
                match_route_map: None,
                reversible: false,
            });
        } else {
            mb.security_mut().nat_rules.push(NatRule {
                name: "CORRUPT_BGP_SNAT".into(),
                direction: NatDirection::Source,
                kind: NatKind::Static,
                match_acl: None,
                match_prefix: Some(ipp("10.255.0.1/32")),
                translated_prefix: Some(ipp("198.51.100.1/32")),
                ip_protocol: None,
                match_port: None,
                translated_port: None,
                pool_name: None,
                interface: None,
                vrf: None,
                overload: false,
                match_route_map: None,
                reversible: false,
            });
        }

        let mut bgp1 = BgpProcess::new(65001);
        bgp1.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
        let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)));
        n1.remote_as = Some(65002);
        n1.update_source = Some("Loopback0".into());
        n1.ebgp_multihop = Some(4);
        bgp1.neighbors.insert(n1.peer_ip, n1);
        r1.routing_mut().bgp_processes.push(bgp1);

        let mut bgp2 = BgpProcess::new(65002);
        bgp2.router_id = Some(Ipv4Addr::new(10, 255, 0, 2));
        let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)));
        n2.remote_as = Some(65001);
        n2.update_source = Some("Loopback0".into());
        n2.ebgp_multihop = Some(4);
        bgp2.neighbors.insert(n2.peer_ip, n2);
        r2.routing_mut().bgp_processes.push(bgp2);

        let mut l1 = Layer1Topology::new();
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("r1", "eth0"),
            NodeInterface::new("mb", "eth0"),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("mb", "eth1"),
            NodeInterface::new("r2", "eth0"),
        ));
        NetworkSnapshot::new()
            .with_layer1(l1)
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("mb", NeutralDeviceConfig::from_model(mb))
            .with_device("r2", NeutralDeviceConfig::from_model(r2))
    };

    let dp_nat = Dataplane::from_snapshot(&build_middlebox(false));
    assert!(!dp_nat.adjacency_obstructions().is_empty());

    let dp_lb = Dataplane::from_snapshot(&build_middlebox(true));
    assert!(!dp_lb.adjacency_obstructions().is_empty());
}

// =============================================================================
// Wave 2B: convergence.rs — node2 tunnel RECURDOWN, IPsec reverse NAT-T / fail,
//          remote BGP peer on down tunnel, OSPF vlink blocked, SD-WAN blocked,
//          LDP MD5 password mismatch, link-local IPv6 BGP
// =============================================================================

#[test]
fn finish_dp_convergence_tunnels_recurdown_node2_ipsec_rev_parent_down_vlink_sdwan_ldp_auth() {
    // 1. node2 RECURDOWN + BGP peer on down tunnel (with & without reciprocal neighbor)
    //    + IPsec reverse ESP blocked (NAT-T reverse fallback + reverse fail)
    //    + SD-WAN color UDP/4500 blocked + LDP MD5 auth mismatch
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.1.1.1/32"), None, None),
    );
    r1.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.1/30"), Some("fe80::1/64"), None),
    );
    r1.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .mpls_mut()
        .mpls_enabled = true;
    r1.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .mpls_mut()
        .ldp_enabled = Some(true);

    r2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.2.2.2/32"), None, None),
    );
    r2.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.2/30"), Some("fe80::2/64"), None),
    );
    r2.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .mpls_mut()
        .mpls_enabled = true;
    r2.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .mpls_mut()
        .ldp_enabled = Some(true);

    // GRE Tunnel0: r2 recursively routes r1's tunnel endpoint 10.1.1.1/32 via Tunnel0! (node2 RECURDOWN!)
    let mut gre1 = make_iface("Tunnel0", Some("172.16.0.1/30"), None, None);
    gre1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
        ..TunnelConfig::default()
    }));
    r1.interfaces.insert("Tunnel0".into(), gre1);

    let mut gre2 = make_iface("Tunnel0", Some("172.16.0.2/30"), None, None);
    gre2.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        ..TunnelConfig::default()
    }));
    r2.interfaces.insert("Tunnel0".into(), gre2);

    // IPsec Tunnel1: forward ESP/IKE allowed, reverse ESP + UDP/4500 blocked on r1 eth0!
    let mut ipsec1 = make_iface("Tunnel1", Some("172.16.1.1/30"), None, None);
    ipsec1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::IpsecIpv4),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
        ..TunnelConfig::default()
    }));
    r1.interfaces.insert("Tunnel1".into(), ipsec1);

    let mut ipsec2 = make_iface("Tunnel1", Some("172.16.1.2/30"), None, None);
    ipsec2.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::IpsecIpv4),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1))),
        ..TunnelConfig::default()
    }));
    r2.interfaces.insert("Tunnel1".into(), ipsec2);

    // Ingress ACL on r1 eth0 blocks reverse ESP (proto 50) AND UDP/4500 (hits IPsec rev fail + SD-WAN block!)
    let mut deny_esp = AclLine::new(AclAction::Deny);
    deny_esp.protocol = IpProtocol::Number(50);
    let mut deny_4500 = AclLine::new(AclAction::Deny);
    deny_4500.protocol = IpProtocol::Udp;
    deny_4500.dst_ports = vec![PortRange::single(4500)];
    r1.security_mut().ipv4_acls.insert(
        "BLOCK_REV_IPSEC",
        IpAccessList {
            name: "BLOCK_REV_IPSEC".into(),
            lines: vec![deny_esp, deny_4500, AclLine::new(AclAction::Permit)],
        },
    );
    r1.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("BLOCK_REV_IPSEC".into());

    // Underlay static routes + recursive /32 on r2 via Tunnel0
    r1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.2.2.0/24"),
        StaticRouteNextHop::Ip {
            address: "10.0.12.2".parse().expect("ip"),
        },
    ));
    r2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.1.1.0/24"),
        StaticRouteNextHop::Ip {
            address: "10.0.12.1".parse().expect("ip"),
        },
    ));
    r2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.1.1.1/32"),
        StaticRouteNextHop::Interface {
            interface: "Tunnel0".into(),
        },
    ));

    // BGP on r1 peering to r2's down Tunnel0 (NO reciprocal neighbor -> L4164-4200!)
    // AND peering to r2's down Tunnel1 (WITH reciprocal neighbor -> L4241-4265!)
    // AND link-local IPv6 BGP peer fe80::2 (L3680-3707!)
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(10, 1, 1, 1));
    let mut n_t0 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)));
    n_t0.remote_as = Some(65002);
    bgp1.neighbors.insert(n_t0.peer_ip, n_t0);
    let mut n_t1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 2)));
    n_t1.remote_as = Some(65002);
    bgp1.neighbors.insert(n_t1.peer_ip, n_t1);
    let mut n_ll = BgpNeighbor::new("fe80::2".parse().expect("v6"));
    n_ll.remote_as = Some(65002);
    bgp1.neighbors.insert(n_ll.peer_ip, n_ll);
    r1.routing_mut().bgp_processes.push(bgp1);

    let mut bgp2 = BgpProcess::new(65002);
    bgp2.router_id = Some(Ipv4Addr::new(10, 2, 2, 2));
    let mut n2_t1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1)));
    n2_t1.remote_as = Some(65001);
    bgp2.neighbors.insert(n2_t1.peer_ip, n2_t1);
    let mut n2_ll = BgpNeighbor::new("fe80::1".parse().expect("v6"));
    n2_ll.remote_as = Some(65001);
    bgp2.neighbors.insert(n2_ll.peer_ip, n2_ll);
    r2.routing_mut().bgp_processes.push(bgp2);

    // MPLS LDP on r1 & r2 with mismatched `ldp_password`
    r1.mpls_mut().ldp = Some(LdpConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(10, 1, 1, 1)),
        ..LdpConfig::default()
    });
    r2.mpls_mut().ldp = Some(LdpConfig {
        enabled: true,
        router_id: Some(Ipv4Addr::new(10, 2, 2, 2)),
        ..LdpConfig::default()
    });

    // SD-WAN color "biz-internet" on r1 & r2 (UDP/4500 blocked by BLOCK_REV_IPSEC!)
    r1.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(1, IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)))
            .with_tunnel_color("eth0", "biz-internet"),
    );
    r2.overlays_mut().sdwan_overlay = Some(
        SdWanOverlayConfig::new(2, IpAddr::V4(Ipv4Addr::new(10, 2, 2, 2)))
            .with_tunnel_color("eth0", "biz-internet"),
    );

    let mut d1 = NeutralDeviceConfig::from_model(r1);
    d1.vendor_ext_mut(Platform::Generic)
        .data_mut()
        .extra_attributes
        .insert("ldp_password".into(), "secretA".into());
    let mut d2 = NeutralDeviceConfig::from_model(r2);
    d2.vendor_ext_mut(Platform::Generic)
        .data_mut()
        .extra_attributes
        .insert("ldp_password".into(), "secretB".into());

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

    // 2. OSPF virtual-link unicast proto 89 blocked across transit router r2 (L2631-2657)
    let mut v1 = NeutralConfig::new().with_hostname("v1");
    let mut v2 = NeutralConfig::new().with_hostname("v2");
    let mut v3 = NeutralConfig::new().with_hostname("v3");
    v1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("1.1.1.1/32"), None, None),
    );
    v1.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.1.12.1/30"), None, None),
    );
    v2.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.1.12.2/30"), None, None),
    );
    v2.interfaces.insert(
        "eth1".into(),
        make_iface("eth1", Some("10.1.23.1/30"), None, None),
    );
    v3.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("3.3.3.3/32"), None, None),
    );
    v3.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.1.23.2/30"), None, None),
    );

    let mut o1 = OspfProcess::new("1");
    o1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o1.networks.push(OspfNetwork {
        prefix: v4p("1.1.1.1/32"),
        area: 0,
    });
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.1.12.0/30"),
        area: 1,
    });
    let mut adv1 = OspfAdvancedConfig::default();
    adv1.virtual_links.push(OspfVirtualLink {
        transit_area: OspfArea {
            id: 1,
            ..OspfArea::default()
        },
        peer_router_id: Ipv4Addr::new(3, 3, 3, 3),
    });
    o1.advanced = Some(Box::new(adv1));
    v1.routing_mut().ospf_processes.push(o1);

    let mut o2 = OspfProcess::new("1");
    o2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.1.12.0/30"),
        area: 1,
    });
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.1.23.0/30"),
        area: 1,
    });
    v2.routing_mut().ospf_processes.push(o2);

    let mut o3 = OspfProcess::new("1");
    o3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    o3.networks.push(OspfNetwork {
        prefix: v4p("3.3.3.3/32"),
        area: 0,
    });
    o3.networks.push(OspfNetwork {
        prefix: v4p("10.1.23.0/30"),
        area: 1,
    });
    let mut adv3 = OspfAdvancedConfig::default();
    adv3.virtual_links.push(OspfVirtualLink {
        transit_area: OspfArea {
            id: 1,
            ..OspfArea::default()
        },
        peer_router_id: Ipv4Addr::new(1, 1, 1, 1),
    });
    o3.advanced = Some(Box::new(adv3));
    v3.routing_mut().ospf_processes.push(o3);

    // Block unicast OSPF proto 89 between v1 and v3 on v2 eth0 (while allowing multicast 224.0.0.5!)
    let mut deny_vlink = AclLine::new(AclAction::Deny);
    deny_vlink.protocol = IpProtocol::Number(89);
    deny_vlink.dst_prefix = Some(v4p("3.3.3.3/32"));
    v2.security_mut().ipv4_acls.insert(
        "DENY_VLINK",
        IpAccessList {
            name: "DENY_VLINK".into(),
            lines: vec![deny_vlink, AclLine::new(AclAction::Permit)],
        },
    );
    v2.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("DENY_VLINK".into());

    let mut l1_v = Layer1Topology::new();
    l1_v.add_edge(Layer1Edge::new(
        NodeInterface::new("v1", "eth0"),
        NodeInterface::new("v2", "eth0"),
    ));
    l1_v.add_edge(Layer1Edge::new(
        NodeInterface::new("v2", "eth1"),
        NodeInterface::new("v3", "eth0"),
    ));
    let snap_v = NetworkSnapshot::new()
        .with_layer1(l1_v)
        .with_device("v1", NeutralDeviceConfig::from_model(v1))
        .with_device("v2", NeutralDeviceConfig::from_model(v2))
        .with_device("v3", NeutralDeviceConfig::from_model(v3));
    let dp_v = Dataplane::from_snapshot(&snap_v);
    assert!(!dp_v.adjacency_obstructions().is_empty());
}

// =============================================================================
// Wave 3A: traceroute.rs — MPLS transit node failed, Explicit-Null, missing
//          LFIB, `with_mpls_label_stack` + bypassed ACL, CBAC session capture,
//          stateful FW NAT return-session match, tunnel edge & ExitsNetwork
// =============================================================================

#[test]
fn finish_dp_traceroute_mpls_failed_explicit_null_label_stack_cbac_and_fw_nat_return() {
    // 1. 3-node SR-MPLS network pe1 - p1 - pe2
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
    let mut p1 = build_lsr(
        "p1",
        2,
        "10.255.0.2/32",
        &[("eth0", "10.0.12.2/30"), ("eth1", "10.0.23.1/30")],
    );
    // Attach an IPv4 ingress ACL on p1 eth0 so MPLS label-switched traffic hits `collect_mpls_bypassed_acl_steps`!
    p1.security_mut()
        .ipv4_acls
        .insert("P1_IN", deny_dst_v4_acl("P1_IN", "10.255.0.3/32"));
    p1.interfaces
        .get_mut("eth0")
        .expect("eth0")
        .security_mut()
        .ingress_ipv4_acl = Some("P1_IN".into());

    let mut pe2 = build_lsr("pe2", 3, "10.255.0.3/32", &[("eth0", "10.0.23.2/30")]);
    // Unconnected interface on pe2 for ExitsNetwork
    pe2.interfaces.insert(
        "eth_ext".into(),
        make_iface("eth_ext", Some("198.51.100.1/24"), None, None),
    );
    pe2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("203.0.113.0/24"),
        StaticRouteNextHop::Interface {
            interface: "eth_ext".into(),
        },
    ));

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("pe1", "eth0"),
        NodeInterface::new("p1", "eth0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("p1", "eth1"),
        NodeInterface::new("pe2", "eth0"),
    ));
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("pe1", NeutralDeviceConfig::from_model(pe1))
        .with_device("p1", NeutralDeviceConfig::from_model(p1))
        .with_device("pe2", NeutralDeviceConfig::from_model(pe2));
    let dp = Dataplane::from_snapshot(&snap);

    // A) Transit MPLS node failed (`p1`)
    let mut fm = FailureMask::new();
    fm.fail_nodes.insert("p1".into());
    let eng_fail = TracerouteEngine::new(&dp).with_failure_mask(&fm.fail_nodes, &fm.fail_edges);
    let tr_fail = eng_fail.trace(
        &StartLocation::node_vrf("pe1", DEFAULT_VRF),
        tcp_v4("10.255.0.1", "10.255.0.3", 12345, 80),
    );
    assert!(!tr_fail.is_empty());

    // B) `with_mpls_label_stack` missing LFIB at ingress interface
    let eng_miss = TracerouteEngine::new(&dp).with_mpls_label_stack(&[99999]);
    let tr_miss = eng_miss.trace(
        &StartLocation::Interface {
            node: "p1".into(),
            interface: "eth0".into(),
        },
        tcp_v4("10.255.0.1", "10.255.0.3", 12345, 80),
    );
    assert!(
        tr_miss
            .iter()
            .any(|t| t.disposition == FlowDisposition::MplsLspBroken)
    );

    // C) `with_mpls_label_stack` valid SR label (16003) entering p1[eth0] with bypassed ACL
    let eng_lbl = TracerouteEngine::new(&dp).with_mpls_label_stack(&[16003]);
    let tr_lbl = eng_lbl.trace(
        &StartLocation::Interface {
            node: "p1".into(),
            interface: "eth0".into(),
        },
        tcp_v4("10.255.0.1", "10.255.0.3", 12345, 80),
    );
    assert!(!tr_lbl.is_empty());

    // D) Explicit-Null (0) stacked under 16003
    let eng_en = TracerouteEngine::new(&dp).with_mpls_label_stack(&[16003, 0]);
    let tr_en = eng_en.trace(
        &StartLocation::Interface {
            node: "p1".into(),
            interface: "eth0".into(),
        },
        tcp_v4("10.255.0.1", "10.255.0.3", 12345, 80),
    );
    assert!(!tr_en.is_empty());

    // E) ExitsNetwork out eth_ext
    let eng = TracerouteEngine::new(&dp);
    let tr_exit = eng.trace(
        &StartLocation::node_vrf("pe2", DEFAULT_VRF),
        tcp_v4("10.255.0.3", "203.0.113.5", 12345, 443),
    );
    assert!(
        tr_exit
            .iter()
            .any(|t| t.disposition == FlowDisposition::ExitsNetwork)
    );

    // 2. CBAC session capture (`interface_cbac_in` / `interface_cbac_out`) + Stateful FW NAT return-session match
    let mut fw = NeutralConfig::new().with_hostname("fw");
    let mut h_in = NeutralConfig::new().with_hostname("h_in");
    let mut h_out = NeutralConfig::new().with_hostname("h_out");
    fw.interfaces.insert(
        "eth_in".into(),
        make_iface("eth_in", Some("10.1.0.1/24"), None, None),
    );
    fw.interfaces.insert(
        "eth_out".into(),
        make_iface("eth_out", Some("10.2.0.1/24"), None, None),
    );
    h_in.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.1.0.10/24"), None, None),
    );
    h_out.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.2.0.10/24"), None, None),
    );
    h_in.routing_mut().static_routes.push(StaticRoute::new(
        ipp("0.0.0.0/0"),
        StaticRouteNextHop::Ip {
            address: "10.1.0.1".parse().expect("ip"),
        },
    ));
    h_out.routing_mut().static_routes.push(StaticRoute::new(
        ipp("0.0.0.0/0"),
        StaticRouteNextHop::Ip {
            address: "10.2.0.1".parse().expect("ip"),
        },
    ));

    // Zones: INSIDE -> OUTSIDE permitted; OUTSIDE -> INSIDE denied by default; SNAT rewrites 10.1.0.10 -> 10.2.0.99
    let mut z_in = SecurityZone::new("INSIDE");
    z_in.interfaces.insert("eth_in".into());
    fw.security_mut()
        .security_zones
        .insert("INSIDE".into(), z_in);
    let mut z_out = SecurityZone::new("OUTSIDE");
    z_out.interfaces.insert("eth_out".into());
    fw.security_mut()
        .security_zones
        .insert("OUTSIDE".into(), z_out);
    let mut zp = ZonePolicyRule::new("ALLOW_OUT", AclAction::Permit);
    zp.src_zones = std::iter::once("INSIDE".to_string()).collect();
    zp.dst_zones = std::iter::once("OUTSIDE".to_string()).collect();
    fw.security_mut().zone_policies.push(Arc::new(zp));
    fw.security_mut().firewall_sessions.enabled = true;
    fw.security_mut().firewall_sessions.match_return_flows = true;
    fw.security_mut().nat_rules.push(NatRule {
        name: "SNAT_OUT".into(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(ipp("10.1.0.10/32")),
        translated_prefix: Some(ipp("10.2.0.99/32")),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: None,
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: true,
    });

    let mut fw_dev = NeutralDeviceConfig::from_model(fw);
    {
        let ext = fw_dev.vendor_ext_mut(Platform::Generic).data_mut();
        ext.cbac_groups.insert(
            "CBAC_TCP".into(),
            CbacInspectGroup {
                name: "CBAC_TCP".into(),
                protocols: BTreeSet::from(["tcp".to_string()]),
            },
        );
        ext.interface_cbac_in
            .insert("eth_in".into(), "CBAC_TCP".into());
        ext.interface_cbac_out
            .insert("eth_out".into(), "CBAC_TCP".into());
    }

    let mut l1_fw = Layer1Topology::new();
    l1_fw.add_edge(Layer1Edge::new(
        NodeInterface::new("h_in", "eth0"),
        NodeInterface::new("fw", "eth_in"),
    ));
    l1_fw.add_edge(Layer1Edge::new(
        NodeInterface::new("fw", "eth_out"),
        NodeInterface::new("h_out", "eth0"),
    ));
    let snap_fw = NetworkSnapshot::new()
        .with_layer1(l1_fw)
        .with_device("fw", fw_dev)
        .with_device("h_in", NeutralDeviceConfig::from_model(h_in))
        .with_device("h_out", NeutralDeviceConfig::from_model(h_out));
    let dp_fw = Dataplane::from_snapshot(&snap_fw);
    let eng_fw = TracerouteEngine::new(&dp_fw);
    let mut sessions = FirewallSessionTable::new();

    // Forward flow installs both CBAC session and stateful firewall session
    let fwd_traces = eng_fw.trace_with_sessions(
        &StartLocation::node_vrf("h_in", DEFAULT_VRF),
        tcp_v4("10.1.0.10", "10.2.0.10", 50000, 443),
        &mut sessions,
    );
    assert!(!fwd_traces.is_empty());

    // Return flow from h_out -> 10.2.0.99 (post-NAT IP, reverse-translated back to 10.1.0.10!)
    let mut ret_flow = tcp_v4("10.2.0.10", "10.2.0.99", 443, 50000);
    ret_flow.tcp_flags = TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK);
    let ret_traces = eng_fw.trace_with_sessions(
        &StartLocation::node_vrf("h_out", DEFAULT_VRF),
        ret_flow,
        &mut sessions,
    );
    assert!(!ret_traces.is_empty());
}

// =============================================================================
// Wave 3B: control_plane.rs — Junos `[Local/0]` export, `network_import_check_disabled`
//          on empty VRF, `default_originate` with policy match clauses, and
//          34-spoke OSPF+eBGP stub template with `local_overrides` & `shadowed_entries`
// =============================================================================

#[test]
fn finish_dp_control_plane_junos_local_export_import_check_default_orig_and_stub_ebgp() {
    // 1. Junos `[Local/0]` /32 export + `network_import_check_disabled` on empty VRF + `default_originate_policy`
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    r1.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.1/30"), None, None),
    );
    r1.interfaces.insert(
        "eth_lan".into(),
        make_iface("eth_lan", Some("10.10.0.1/24"), None, None),
    );
    r2.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.12.2/30"), None, None),
    );

    // Export policy matching `RouteSourceProtocol::Local` + default_originate_policy with match clauses
    {
        let pol = Arc::make_mut(&mut r1.policy);
        let mut local_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        local_stmt.match_protocols.push("local".to_string());
        pol.route_policies.insert(
            "EXP_LOCAL",
            RoutePolicy {
                name: "EXP_LOCAL".into(),
                statements: vec![local_stmt],
            },
        );
        pol.prefix_lists.insert(
            "DEF_COND_PFX",
            PrefixList {
                name: "DEF_COND_PFX".into(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: ipp("10.10.0.0/24"),
                    min_prefix_len: None,
                    max_prefix_len: None,
                }],
            },
        );
        let mut def_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        def_stmt.match_prefix_lists.push("DEF_COND_PFX".into());
        pol.route_policies.insert(
            "DEF_ORIG_POL",
            RoutePolicy {
                name: "DEF_ORIG_POL".into(),
                statements: vec![def_stmt],
            },
        );
    }

    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(10, 0, 12, 1));
    bgp1.export_active_rib_routes = true;
    let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    n1.remote_as = Some(65002);
    n1.export_policy = Some("EXP_LOCAL".into());
    n1.default_originate = true;
    n1.default_originate_route_map = Some("DEF_ORIG_POL".into());
    bgp1.neighbors.insert(n1.peer_ip, n1);
    r1.routing_mut().bgp_processes.push(bgp1);

    // Empty VRF with `network_import_check_disabled = true` and `networks` (L3190-3210!)
    r1.vrfs
        .insert("EMPTY_VRF".into(), VrfConfig::new("EMPTY_VRF"));
    let mut bgp_empty = BgpProcess::new(65001).with_vrf("EMPTY_VRF");
    bgp_empty.router_id = Some(Ipv4Addr::new(10, 0, 12, 1));
    bgp_empty.network_import_check_disabled = true;
    bgp_empty.networks.push(ipp("203.0.113.0/24"));
    r1.routing_mut().bgp_processes.push(bgp_empty);

    let mut bgp2 = BgpProcess::new(65002);
    bgp2.router_id = Some(Ipv4Addr::new(10, 0, 12, 2));
    let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
    n2.remote_as = Some(65001);
    bgp2.neighbors.insert(n2.peer_ip, n2);
    r2.routing_mut().bgp_processes.push(bgp2);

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
    let r2_rib = &dp.ribs()["r2"][DEFAULT_VRF];
    assert!(r2_rib.routes().contains_key(&ipp("0.0.0.0/0")));
    assert!(r2_rib.routes().contains_key(&ipp("10.10.0.1/32")));

    // 2. 34-spoke OSPF + eBGP hub-and-spoke exercising `try_pack_stub_from_template`
    //    with eBGP `local_overrides` AND AS-path loop `shadowed_entries` (L9833-10008!)
    let mut hub = NeutralConfig::new().with_hostname("hub");
    hub.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.0.1/32"), None, None),
    );
    let mut hub_ospf = OspfProcess::new("1");
    hub_ospf.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));
    hub_ospf.networks.push(OspfNetwork {
        prefix: v4p("10.255.0.1/32"),
        area: 0,
    });
    let mut hub_bgp = BgpProcess::new(65000);
    hub_bgp.router_id = Some(Ipv4Addr::new(10, 255, 0, 1));

    let mut l1_hs = Layer1Topology::new();
    let mut snap_hs = NetworkSnapshot::new();

    for i in 1u32..=34 {
        let spoke_name = format!("spoke-{i:02}");
        let hub_if = format!("eth{i}");
        let link_pfx = format!("10.100.{i}.0/30");
        let hub_ip = format!("10.100.{i}.1/30");
        let spoke_ip = format!("10.100.{i}.2/30");
        let lan_pfx = format!("172.20.{i}.0/24");
        let lan_ip = format!("172.20.{i}.1/24");
        // Spokes 1..=33 use unique AS 65100+i; spoke 34 reuses AS 65101 to trigger AS-path loop shadowing!
        let spoke_as = if i == 34 { 65101 } else { 65100 + i };

        hub.interfaces.insert(
            hub_if.clone(),
            make_iface(&hub_if, Some(&hub_ip), None, None),
        );
        hub_ospf.networks.push(OspfNetwork {
            prefix: v4p(&link_pfx),
            area: 0,
        });
        let mut hn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 100, i as u8, 2)));
        hn.remote_as = Some(spoke_as);
        hub_bgp.neighbors.insert(hn.peer_ip, hn);

        let mut sp = NeutralConfig::new().with_hostname(&spoke_name);
        sp.interfaces.insert(
            "eth0".into(),
            make_iface("eth0", Some(&spoke_ip), None, None),
        );
        sp.interfaces.insert(
            "eth_lan".into(),
            make_iface("eth_lan", Some(&lan_ip), None, None),
        );
        let mut sp_ospf = OspfProcess::new("1");
        sp_ospf.router_id = Some(Ipv4Addr::new(10, 100, i as u8, 2));
        sp_ospf.networks.push(OspfNetwork {
            prefix: v4p(&link_pfx),
            area: 0,
        });
        sp_ospf.networks.push(OspfNetwork {
            prefix: v4p(&lan_pfx),
            area: 0,
        });
        sp.routing_mut().ospf_processes.push(sp_ospf);

        let mut sp_bgp = BgpProcess::new(spoke_as);
        sp_bgp.router_id = Some(Ipv4Addr::new(10, 100, i as u8, 2));
        sp_bgp.networks.push(ipp(&lan_pfx));
        let mut sn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 100, i as u8, 1)));
        sn.remote_as = Some(65000);
        sp_bgp.neighbors.insert(sn.peer_ip, sn);
        sp.routing_mut().bgp_processes.push(sp_bgp);

        l1_hs.add_edge(Layer1Edge::new(
            NodeInterface::new("hub", &hub_if),
            NodeInterface::new(&spoke_name, "eth0"),
        ));
        snap_hs = snap_hs.with_device(&spoke_name, NeutralDeviceConfig::from_model(sp));
    }

    hub.routing_mut().ospf_processes.push(hub_ospf);
    hub.routing_mut().bgp_processes.push(hub_bgp);
    snap_hs = snap_hs
        .with_device("hub", NeutralDeviceConfig::from_model(hub))
        .with_layer1(l1_hs);
    let dp_hs = Dataplane::from_snapshot(&snap_hs);
    assert!(dp_hs.packed_ribs().contains_key("spoke-34"));
}
