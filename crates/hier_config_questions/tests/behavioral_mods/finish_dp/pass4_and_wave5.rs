use super::*;

// =============================================================================
// Pass 4A: ospf_advanced.rs — `ospf_cost_fallback` on LAG bundles & standalone
// =============================================================================

#[test]
fn finish_dp_pass4_ospf_cost_fallback_lag_and_standalone() {
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    // Port-Channel1 with 2 members: eth1 (up, 1_000_000 kbps) + eth2 (down) -> triggers fallback with None & Some(2000)
    r1.interfaces.insert(
        "Port-Channel1".into(),
        make_iface("Port-Channel1", Some("10.0.1.1/30"), None, None),
    );
    let mut m1 = NeutralInterface::new("eth1").with_bundle_id("Port-Channel1");
    m1.protocols_mut().eigrp = Some(hier_config_ir::EigrpInterfaceConfig {
        bandwidth_kbps: Some(1_000_000),
        ..hier_config_ir::EigrpInterfaceConfig::default()
    });
    r1.interfaces.insert("eth1".into(), m1);
    let mut m2 = NeutralInterface::new("eth2").with_bundle_id("Port-Channel1");
    m2.enabled = Some(false);
    r1.interfaces.insert("eth2".into(), m2);

    // Port-Channel2 with 1 up member (10_000_000 kbps) > threshold 1000 -> stays at base_cost
    r1.interfaces.insert(
        "Port-Channel2".into(),
        make_iface("Port-Channel2", Some("10.0.2.1/30"), None, None),
    );
    let mut m3 = NeutralInterface::new("eth3").with_bundle_id("Port-Channel2");
    m3.protocols_mut().eigrp = Some(hier_config_ir::EigrpInterfaceConfig {
        bandwidth_kbps: Some(10_000_000),
        ..hier_config_ir::EigrpInterfaceConfig::default()
    });
    r1.interfaces.insert("eth3".into(), m3);

    // Standalone eth4 (up, 500_000 kbps <= threshold 1000 -> fallback_cost)
    let mut eth4 = make_iface("eth4", Some("10.0.4.1/30"), None, None);
    eth4.protocols_mut().eigrp = Some(hier_config_ir::EigrpInterfaceConfig {
        bandwidth_kbps: Some(500_000),
        ..hier_config_ir::EigrpInterfaceConfig::default()
    });
    r1.interfaces.insert("eth4".into(), eth4);

    r2.interfaces.insert(
        "Port-Channel1".into(),
        make_iface("Port-Channel1", Some("10.0.1.2/30"), None, None),
    );
    r2.interfaces.insert(
        "Port-Channel2".into(),
        make_iface("Port-Channel2", Some("10.0.2.2/30"), None, None),
    );
    r2.interfaces.insert(
        "eth4".into(),
        make_iface("eth4", Some("10.0.4.2/30"), None, None),
    );
    r2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.0.2/32"), None, None),
    );

    let mut o1 = OspfProcess::new("1");
    o1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.0.0.0/16"),
        area: 0,
    });
    let mut adv1 = OspfAdvancedConfig::default();
    adv1.ospf_cost_fallback
        .insert("Port-Channel1".into(), (500, None));
    adv1.ospf_cost_fallback
        .insert("Port-Channel2".into(), (500, Some(1000)));
    adv1.ospf_cost_fallback
        .insert("eth4".into(), (800, Some(1000)));
    o1.advanced = Some(Box::new(adv1));
    r1.routing_mut().ospf_processes.push(o1);

    let mut o2 = OspfProcess::new("1");
    o2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.0.0.0/16"),
        area: 0,
    });
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.255.0.2/32"),
        area: 0,
    });
    r2.routing_mut().ospf_processes.push(o2);

    let mut l1 = Layer1Topology::new();
    for ifn in ["Port-Channel1", "Port-Channel2", "eth4"] {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("r1", ifn),
            NodeInterface::new("r2", ifn),
        ));
    }
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2));
    let dp = Dataplane::from_snapshot(&snap);
    assert!(
        dp.ribs()["r1"][DEFAULT_VRF]
            .routes()
            .contains_key(&ipp("10.255.0.2/32"))
    );
}

// =============================================================================
// Pass 4B: multicast/rpf.rs & multicast/mfib.rs — MBGP policy evaluation,
//          recursive RPF (Ip -> InterfaceAndIp / NextVrf), BIDIR active_sources
//          walk to RPA, and PIM-SM spt_threshold Infinity staying on RPT
// =============================================================================

#[test]
fn finish_dp_pass4_mcast_rpf_mbgp_policy_recursive_bidir_active_src_and_spt_infinity() {
    use hier_config_ir::{MbgpNeighbor, MulticastActiveSource, SptThreshold};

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
    r2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.255.0.2/32"), None, None),
    );

    // Recursive static route on r2 for 10.1.0.0/24 -> 10.90.0.2 -> InterfaceAndIp eth0 10.0.12.1
    // (hits `resolve_nh_recursive` in multicast/rpf.rs L540-587!)
    r2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.90.0.0/24"),
        StaticRouteNextHop::InterfaceAndIp {
            interface: "eth0".into(),
            address: "10.0.12.1".parse().expect("ip"),
        },
    ));
    r2.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.1.0.0/24"),
        StaticRouteNextHop::Ip {
            address: "10.90.0.2".parse().expect("ip"),
        },
    ));
    r1.routing_mut().static_routes.push(StaticRoute::new(
        ipp("10.255.0.2/32"),
        StaticRouteNextHop::Ip {
            address: "10.0.12.2".parse().expect("ip"),
        },
    ));

    // MBGP with import/export policies (hits `eval_mbgp_policy` in multicast/rpf.rs L191-218!)
    for cfg in [&mut r1, &mut r2] {
        let pol = Arc::make_mut(&mut cfg.policy);
        let mut st = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        st.set_local_preference = Some(150);
        pol.route_policies.insert(
            "MBGP_POL",
            RoutePolicy {
                name: "MBGP_POL".into(),
                statements: vec![st],
            },
        );
    }
    let mut b1 = BgpProcess::new(65001);
    b1.router_id = Some(Ipv4Addr::new(10, 0, 12, 1));
    b1.networks.push(ipp("10.1.0.0/24"));
    let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    n1.remote_as = Some(65002);
    b1.neighbors.insert(n1.peer_ip, n1);
    r1.routing_mut().bgp_processes.push(b1);

    let mut b2 = BgpProcess::new(65002);
    b2.router_id = Some(Ipv4Addr::new(10, 0, 12, 2));
    let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
    n2.remote_as = Some(65001);
    b2.neighbors.insert(n2.peer_ip, n2);
    r2.routing_mut().bgp_processes.push(b2);

    r1.multicast_mut()
        .mbgp
        .get_or_insert_with(Default::default)
        .neighbors
        .push(MbgpNeighbor {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)),
            remote_as: Some(65002),
            activate_v4: true,
            activate_v6: false,
            import_policy: Some("MBGP_POL".into()),
            export_policy: Some("MBGP_POL".into()),
            password: None,
        });
    r2.multicast_mut()
        .mbgp
        .get_or_insert_with(Default::default)
        .neighbors
        .push(MbgpNeighbor {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)),
            remote_as: Some(65001),
            activate_v4: true,
            activate_v6: false,
            import_policy: Some("MBGP_POL".into()),
            export_policy: Some("MBGP_POL".into()),
            password: None,
        });

    // PIM-SM (239.20.1.1, spt_switchover = Infinity -> stays on RPT!) + BIDIR-PIM (239.21.1.1)
    // with `active_sources` on r1 (fhr_node) -> hits `walk_bidir_source_to_rpa` & `!should_switch_to_spt`!
    let mut mc1 = VrfMulticastConfig {
        enabled: true,
        spt_switchover: SptThreshold::Infinity,
        active_sources: vec![
            MulticastActiveSource {
                source: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
                group: IpAddr::V4(Ipv4Addr::new(239, 20, 1, 1)),
                ingress_iface: Some("eth_src".into()),
                rate_kbps: Some(100),
            },
            MulticastActiveSource {
                source: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
                group: IpAddr::V4(Ipv4Addr::new(239, 21, 1, 1)),
                ingress_iface: Some("eth_src".into()),
                rate_kbps: Some(100),
            },
        ],
        ..VrfMulticastConfig::default()
    };
    mc1.rp_config.static_rps.push(StaticRpEntry {
        rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        group_acl: None,
        group_prefixes: vec![ipp("239.20.0.0/16")],
        override_dynamic: false,
        bidir: false,
    });
    mc1.rp_config.static_rps.push(StaticRpEntry {
        rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        group_acl: None,
        group_prefixes: vec![ipp("239.21.0.0/16")],
        override_dynamic: false,
        bidir: true,
    });
    r1.multicast_mut().vrfs.insert(DEFAULT_VRF.into(), mc1);
    r1.multicast_mut().interfaces.insert(
        "eth0".into(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
            ..InterfaceMulticastConfig::default()
        },
    );

    let mut mc2 = VrfMulticastConfig {
        enabled: true,
        spt_switchover: SptThreshold::Infinity,
        ..VrfMulticastConfig::default()
    };
    mc2.rp_config.static_rps.push(StaticRpEntry {
        rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        group_acl: None,
        group_prefixes: vec![ipp("239.20.0.0/16")],
        override_dynamic: false,
        bidir: false,
    });
    mc2.rp_config.static_rps.push(StaticRpEntry {
        rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        group_acl: None,
        group_prefixes: vec![ipp("239.21.0.0/16")],
        override_dynamic: false,
        bidir: true,
    });
    r2.multicast_mut().vrfs.insert(DEFAULT_VRF.into(), mc2);
    r2.multicast_mut().interfaces.insert(
        "eth0".into(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
            ..InterfaceMulticastConfig::default()
        },
    );
    r2.multicast_mut().interfaces.insert(
        "eth_rx".into(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
            static_joins: vec![
                MulticastGroupJoin {
                    group: IpAddr::V4(Ipv4Addr::new(239, 20, 1, 1)),
                    source: None,
                },
                MulticastGroupJoin {
                    group: IpAddr::V4(Ipv4Addr::new(239, 21, 1, 1)),
                    source: None,
                },
            ],
            ..InterfaceMulticastConfig::default()
        },
    );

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
    let dag_sm = trace_multicast(
        &snap,
        dp.topology(),
        dp.packed_ribs(),
        dp.route_arena(),
        dp.multicast(),
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 20, 1, 1)),
        MulticastPhase::ShortestPathTree,
        32,
    );
    assert!(!dag_sm.hops.is_empty());
    let dag_bidir = trace_multicast(
        &snap,
        dp.topology(),
        dp.packed_ribs(),
        dp.route_arena(),
        dp.multicast(),
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(239, 21, 1, 1)),
        MulticastPhase::SharedTree,
        32,
    );
    assert!(!dag_bidir.hops.is_empty());
}

// =============================================================================
// Pass 4C: fib.rs — SharedFibCache relativize (Forward, DeliverToSubnet,
//          Accept, DropNullRoute, NextVrf, ECMP dedup)
// =============================================================================

#[test]
fn finish_dp_pass4_fib_shared_cache_relativize_all_actions() {
    use hier_config_route_arena::rib::compute_device_ribs;
    use hier_config_route_arena::{fib::SharedFibCache, fib::compile_device_fibs_shared};

    let mut cfg = NeutralConfig::new().with_hostname("fib1");
    cfg.vrfs.insert("V2".into(), VrfConfig::new("V2"));
    cfg.interfaces.insert(
        "eth0".into(),
        make_iface("eth0", Some("10.0.1.1/24"), None, None),
    );
    cfg.interfaces.insert(
        "eth1".into(),
        make_iface("eth1", Some("10.0.2.1/24"), None, None),
    );
    // ECMP forward, Discard, and NextVrf
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        ipp("192.168.1.0/24"),
        StaticRouteNextHop::Ip {
            address: "10.0.1.2".parse().expect("ip"),
        },
    ));
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        ipp("192.168.1.0/24"),
        StaticRouteNextHop::Ip {
            address: "10.0.2.2".parse().expect("ip"),
        },
    ));
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        ipp("192.168.2.0/24"),
        StaticRouteNextHop::Discard,
    ));
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        ipp("192.168.3.0/24"),
        StaticRouteNextHop::NextVrf { vrf: "V2".into() },
    ));

    let ribs = compute_device_ribs(&cfg);
    let mut cache = SharedFibCache::new();
    let fibs = compile_device_fibs_shared(&cfg, &ribs, &mut cache);
    assert!(fibs.contains_key(DEFAULT_VRF));
}

// =============================================================================
// Wave 5A: bmp_store.rs + vpn_route.rs — WinnerSlot, BmpOracleDiff, PackedVpnTable
// =============================================================================

#[test]
fn finish_dp_wave5_bmp_store_and_packed_vpn_table() {
    use std::collections::BTreeMap;
    use std::net::Ipv6Addr;

    use hier_config_control_plane::control_plane::BgpRoute;
    use hier_config_ir::BgpOrigin;
    use hier_config_ir::evpn::EvpnType5Route;
    use hier_config_route_arena::{
        bmp_store::BmpFeedIngestor, bmp_store::BmpOracleDiff, bmp_store::BmpStoreConfig,
        bmp_store::BmpStoreError,
    };
    use hier_config_route_arena::{route_arena::BgpPathAttrs, route_arena::RouteArena};
    use hier_config_route_arena::{
        vpn_route::PackedVpnTable, vpn_route::RouteDistinguisher, vpn_route::RouteTarget,
    };

    // 1. Default config & error Display
    let def_cfg = BmpStoreConfig::default();
    assert!(def_cfg.allow_multipath);
    let err = BmpStoreError::RouteBudgetExceeded { limit: 2 };
    assert!(err.to_string().contains("limit: 2"));

    let make_attrs =
        |weight: u32, lp: u32, as_path: Vec<u32>, origin: BgpOrigin, med: u32, is_ebgp: bool| {
            BgpPathAttrs {
                as_path: as_path.into_boxed_slice(),
                confed_as_path: Box::new([]),
                communities: Box::new([]),
                ext_communities: Box::new([]),
                local_pref: lp,
                med,
                weight,
                origin,
                is_ebgp,
                locally_originated: false,
                tag: None,
                aggregator: None,
                color: None,
                color2: None,
            }
        };

    // 2. Multipath ingestor exercising compare_bgp_preference (Greater, Equal -> WinnerSlot::Many, Less)
    let mut ing = BmpFeedIngestor::new(BmpStoreConfig {
        max_bmp_routes: 32,
        page_capacity: 2,
        allow_multipath: true,
    });
    let p1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let p2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let p3 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
    let p6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));

    let pfx_a = ipp("198.51.100.0/24");
    let pfx_b = ipp("198.51.101.0/24");
    let pfx_c = ipp("198.51.102.0/24");
    let pfx_d = ipp("2001:db8:cafe::/48");

    // Ingest worse route first (Incomplete origin, longer AS-path), then better (Egp), then best (Igp)
    ing.ingest(
        p1,
        pfx_a,
        make_attrs(0, 100, vec![65001, 65002], BgpOrigin::Incomplete, 50, false),
    )
    .expect("ok");
    ing.ingest(
        p2,
        pfx_a,
        make_attrs(0, 100, vec![65001], BgpOrigin::Egp, 50, true),
    )
    .expect("ok");
    ing.ingest(
        p3,
        pfx_a,
        make_attrs(0, 100, vec![65001], BgpOrigin::Igp, 20, true),
    )
    .expect("ok");
    // Worse candidate (Ordering::Less) ignored
    ing.ingest(
        p1,
        pfx_a,
        make_attrs(0, 90, vec![65001], BgpOrigin::Igp, 10, true),
    )
    .expect("ok");
    // Equal-cost candidate triggers WinnerSlot::Many multipath
    ing.ingest(
        p2,
        pfx_a,
        make_attrs(0, 100, vec![65001], BgpOrigin::Igp, 20, true),
    )
    .expect("ok");
    // Duplicate peer update in WinnerSlot::Many
    ing.ingest(
        p2,
        pfx_a,
        make_attrs(0, 100, vec![65001], BgpOrigin::Igp, 20, true),
    )
    .expect("ok");

    // Additional prefixes for oracle diffing + IPv6 peer
    ing.ingest(
        p1,
        pfx_b,
        make_attrs(10, 120, vec![65010], BgpOrigin::Igp, 10, true),
    )
    .expect("ok");
    ing.ingest(
        p1,
        pfx_c,
        make_attrs(0, 100, vec![65020], BgpOrigin::Igp, 5, true),
    )
    .expect("ok");
    ing.ingest(
        p6,
        pfx_d,
        make_attrs(0, 100, vec![65030], BgpOrigin::Igp, 0, true),
    )
    .expect("ok");
    ing.flush();

    let live_rib = ing.to_bgp_loc_rib();
    assert!(live_rib.contains_key(&pfx_a));
    assert!(live_rib.contains_key(&pfx_d));

    // 3. Non-multipath tie-break by peer IP + budget exceeded
    let mut ing_no_mp = BmpFeedIngestor::new(BmpStoreConfig {
        max_bmp_routes: 2,
        page_capacity: 4,
        allow_multipath: false,
    });
    ing_no_mp
        .ingest(
            p3,
            pfx_a,
            make_attrs(0, 100, vec![65001], BgpOrigin::Igp, 10, true),
        )
        .expect("ok");
    ing_no_mp
        .ingest(
            p1,
            pfx_a,
            make_attrs(0, 100, vec![65001], BgpOrigin::Igp, 10, true),
        )
        .expect("ok");
    assert_eq!(
        ing_no_mp.ingest(
            p2,
            pfx_b,
            make_attrs(0, 100, vec![65001], BgpOrigin::Igp, 10, true)
        ),
        Err(BmpStoreError::RouteBudgetExceeded { limit: 2 })
    );
    let no_mp_rib = ing_no_mp.to_bgp_loc_rib();
    assert_eq!(no_mp_rib[&pfx_a].next_hop, p1);

    // 4. BmpOracleDiff::compare covering ExternalVariance, OperationalDrift, ModelDiscrepancy, and match
    let mut modeled: BTreeMap<IpPrefix, BgpRoute> = BTreeMap::new();
    // Exact match on pfx_d
    modeled.insert(pfx_d, live_rib[&pfx_d].clone());
    // ExternalVariance on pfx_a (different as_path)
    let mut ext_var = live_rib[&pfx_a].clone();
    ext_var.as_path = vec![65999];
    modeled.insert(pfx_a, ext_var);
    // OperationalDrift on pfx_b (different peer_ip)
    let mut op_drift = live_rib[&pfx_b].clone();
    op_drift.peer_ip = p3;
    modeled.insert(pfx_b, op_drift);
    // ModelDiscrepancy on pfx_c (different local_preference)
    let mut mod_disc = live_rib[&pfx_c].clone();
    mod_disc.local_preference = 250;
    modeled.insert(pfx_c, mod_disc);
    // Missing from live -> OperationalDrift
    let mut missing = live_rib[&pfx_c].clone();
    missing.prefix = ipp("198.51.199.0/24");
    modeled.insert(ipp("198.51.199.0/24"), missing);

    let diff = BmpOracleDiff::compare(&modeled, &live_rib);
    assert!(!diff.external_variance.is_empty());
    assert!(diff.operational_drift.len() >= 2);
    assert!(!diff.model_discrepancies.is_empty());

    // 5. PackedVpnTable + RouteDistinguisher + RouteTarget
    let rd0 = RouteDistinguisher::parse("65000:100").expect("type0");
    let rd1 = RouteDistinguisher::parse("10.0.0.1:200").expect("type1");
    let rd2 = RouteDistinguisher::parse("4200000001:5").expect("type2");
    assert!(RouteDistinguisher::parse("invalid").is_none());
    assert_eq!(rd0.to_string(), "65000:100");
    assert_eq!(rd1.to_string(), "10.0.0.1:200");
    assert_eq!(rd2.to_string(), "4200000001:5");

    let rt0 = RouteTarget::parse("65000:100").expect("rt0");
    let rt1 = RouteTarget::parse("10.0.0.1:10").expect("rt1");
    let rt2 = RouteTarget::parse("4200000001:10").expect("rt2");
    assert!(RouteTarget::parse("bad-rt").is_none());
    assert_eq!(rt0.to_string(), "65000:100");
    assert_eq!(rt1.to_string(), "10.0.0.1:10");
    assert_eq!(rt2.to_string(), "4200000001:10");

    let mut arena = RouteArena::new();
    let attr_id = arena
        .path_attrs
        .intern(make_attrs(0, 100, vec![65001], BgpOrigin::Igp, 0, true));
    let mut vpn = PackedVpnTable::new();
    assert!(vpn.is_empty());
    // Insert out-of-order to exercise binary-search insertion path
    vpn.insert_route(rd1, ipp("10.20.0.0/24"), 10020, attr_id, p2, p2, &mut arena);
    vpn.insert_route(rd0, ipp("10.10.0.0/24"), 10010, attr_id, p1, p1, &mut arena);
    vpn.insert_route(rd2, ipp("10.10.0.0/24"), 10011, attr_id, p3, p3, &mut arena);
    assert_eq!(vpn.len(), 3);
    assert_eq!(vpn.unique_rd_count(), 3);
    assert_eq!(vpn.entries().len(), 3);

    // Pack from EvpnType5Route to build inverted RT index and test lookups
    let mut rts = BTreeSet::new();
    rts.insert("65000:100".to_string());
    let evpn_routes = vec![
        EvpnType5Route {
            prefix: ipp("10.50.0.0/24"),
            vni: 5000,
            vrf: "TENANT_A".into(),
            route_distinguisher: "65000:100".into(),
            route_targets: rts.clone(),
            vtep_ip: p1,
            origin_node: "leaf1".into(),
            as_path: vec![65001],
            metric: 0,
            origin: BgpOrigin::Igp,
        },
        EvpnType5Route {
            prefix: ipp("2001:db8:50::/48"),
            vni: 5000,
            vrf: "TENANT_A".into(),
            route_distinguisher: "bad-rd".into(),
            route_targets: rts,
            vtep_ip: p2,
            origin_node: "leaf2".into(),
            as_path: vec![65002],
            metric: 0,
            origin: BgpOrigin::Igp,
        },
    ];
    let packed_evpn = PackedVpnTable::from_evpn_type5_routes(&evpn_routes, &mut arena);
    assert_eq!(packed_evpn.len(), 2);
    assert!(!packed_evpn.lookup_by_rt(rt0).is_empty());
    assert!(packed_evpn.lookup_by_rt(rt1).is_empty());
}

// =============================================================================
// Wave 5B: route_arena.rs — RouteArenaLimits, ArenaLimitError, LayeredArena
//          compaction (> MAX_LAYER_DEPTH), fork_from_arc, approx_bytes
// =============================================================================

#[test]
fn finish_dp_wave5_route_arena_limits_and_layered_compaction() {
    use std::sync::Arc;

    use hier_config_ir::BgpOrigin;
    use hier_config_route_arena::{
        route_arena::ArenaKind, route_arena::BgpPathAttrs, route_arena::CompactNextHop,
        route_arena::IfaceOrdinal, route_arena::RouteArena, route_arena::RouteArenaLimits,
    };

    // 1. RouteArenaLimits + ArenaLimitError across all 4 ArenaKind variants
    let def_lim = RouteArenaLimits::default();
    let mut lim_arena = RouteArena::with_limits(RouteArenaLimits {
        max_prefixes: 1,
        max_path_attrs: 1,
        max_nh_groups: 1,
        max_ext_communities: 1,
    });
    assert_eq!(lim_arena.limits().max_prefixes, 1);

    let p0 = lim_arena.try_intern_prefix(ipp("10.0.0.0/24")).expect("p0");
    assert_eq!(
        lim_arena
            .try_intern_prefix(ipp("10.0.0.0/24"))
            .expect("dedup"),
        p0
    );
    let err_p = lim_arena
        .try_intern_prefix(ipp("10.0.1.0/24"))
        .expect_err("prefix limit");
    assert_eq!(err_p.kind, ArenaKind::Prefixes);
    assert!(err_p.to_string().contains("prefixes"));

    let pa0 = BgpPathAttrs {
        as_path: Box::new([65001]),
        confed_as_path: Box::new([]),
        communities: Box::new([]),
        ext_communities: Box::new([]),
        local_pref: 100,
        med: 0,
        weight: 0,
        origin: BgpOrigin::Igp,
        is_ebgp: true,
        locally_originated: false,
        tag: None,
        aggregator: None,
        color: None,
        color2: None,
    };
    let mut pa1 = pa0.clone();
    pa1.local_pref = 200;
    let _ = lim_arena.try_intern_path_attrs(pa0).expect("pa0");
    let err_pa = lim_arena
        .try_intern_path_attrs(pa1)
        .expect_err("path attr limit");
    assert_eq!(err_pa.kind, ArenaKind::PathAttrs);
    assert!(err_pa.to_string().contains("path attributes"));

    let _ = lim_arena
        .try_intern_ext_community("target:65000:1")
        .expect("ext0");
    let err_ext = lim_arena
        .try_intern_ext_community("target:65000:2")
        .expect_err("ext limit");
    assert_eq!(err_ext.kind, ArenaKind::ExtCommunities);
    assert!(err_ext.to_string().contains("extended communities"));

    let nh0 = vec![CompactNextHop::Discard];
    let nh1 = vec![CompactNextHop::Connected {
        iface: IfaceOrdinal(0),
    }];
    let _ = lim_arena.try_intern_nh_group(nh0).expect("nh0");
    let err_nh = lim_arena.try_intern_nh_group(nh1).expect_err("nh limit");
    assert_eq!(err_nh.kind, ArenaKind::NextHopGroups);
    assert!(err_nh.to_string().contains("next-hop groups"));

    // Raise limits and confirm subsequent interning succeeds
    lim_arena.set_limits(def_lim);
    assert_eq!(lim_arena.limits(), def_lim);
    assert!(lim_arena.try_intern_prefix(ipp("10.0.1.0/24")).is_ok());

    // 2. Deeply fork (> MAX_LAYER_DEPTH = 8) to trigger LayeredArena::compact_to_arc
    //    and LayeredU64Map::compact_to_arc!
    let mut arena = RouteArena::new();
    for depth in 0u32..11 {
        let v4 = format!("10.{depth}.0.0/24");
        let v6 = format!("2001:db8:{depth:x}::/48");
        let id4 = arena.prefixes.intern(ipp(&v4));
        let id6 = arena.prefixes.intern(ipp(&v6));
        assert_eq!(arena.prefixes.get(id4), Some(ipp(&v4)));
        assert_eq!(arena.prefixes.get(id6), Some(ipp(&v6)));
        let _ = arena.path_attrs.intern(BgpPathAttrs {
            as_path: Box::new([65000 + depth]),
            confed_as_path: Box::new([]),
            communities: Box::new([]),
            ext_communities: Box::new([]),
            local_pref: 100 + depth,
            med: 0,
            weight: 0,
            origin: BgpOrigin::Igp,
            is_ebgp: true,
            locally_originated: false,
            tag: None,
            aggregator: None,
            color: None,
            color2: None,
        });
        let _ = arena
            .next_hop_groups
            .intern(vec![CompactNextHop::Connected {
                iface: IfaceOrdinal(depth as u16),
            }]);
        arena = arena.fork();
    }
    // Verify all entries across compacted chain are still resolvable + fork_from_arc
    assert!(arena.prefixes.len() >= 22);
    assert!(arena.prefixes.approx_bytes() > 0);
    assert!(arena.path_attrs.approx_bytes() > 0);
    assert!(arena.next_hop_groups.approx_bytes() > 0);
    let shared = Arc::new(arena);
    let mut child = RouteArena::fork_from_arc(&shared);
    let extra = child.prefixes.intern(ipp("10.99.0.0/24"));
    assert_eq!(child.prefixes.get(extra), Some(ipp("10.99.0.0/24")));
}

// =============================================================================
// Wave 5C: 10-leaf multi-VRF EVPN Clos pod + RelativeVrfFib template sharing +
//          CSR lookup_bound + BDD partitions + lazy forks + route provenance
// =============================================================================

#[test]
fn finish_dp_wave5_clos_pod_relative_fib_bdd_and_lazy_forks() {
    use hier_config_route_arena::FibAction;
    use hier_config_symbolic::BddArena;

    // Build a 2-spine, 10-leaf Clos pod with 2 tenant VRFs (VRF_A, VRF_B) and dual-stack underlay
    let mut snap = NetworkSnapshot::new();
    let mut l1 = Layer1Topology::new();

    for s in 1u8..=2 {
        let s_name = format!("spine{s}");
        let mut sc = NeutralConfig::new().with_hostname(&s_name);
        sc.interfaces.insert(
            "Loopback0".into(),
            make_iface(
                "Loopback0",
                Some(&format!("10.255.0.{s}/32")),
                Some(&format!("2001:db8:255::{s}/128")),
                None,
            ),
        );
        let mut bgp = BgpProcess::new(65000);
        bgp.router_id = Some(Ipv4Addr::new(10, 255, 0, s));
        for l in 1u8..=10 {
            let if_name = format!("Eth{l}");
            let v4_s = format!("10.{s}.{l}.1/30");
            let v6_s = format!("2001:db8:{s}:{l}::1/64");
            sc.interfaces.insert(
                if_name.clone(),
                make_iface(&if_name, Some(&v4_s), Some(&v6_s), None),
            );
            let peer_ip = Ipv4Addr::new(10, s, l, 2);
            let mut nbr = BgpNeighbor::new(IpAddr::V4(peer_ip));
            nbr.remote_as = Some(65100 + u32::from(l));
            nbr.send_community = true;
            bgp.neighbors.insert(IpAddr::V4(peer_ip), nbr);
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(&s_name, &if_name),
                NodeInterface::new(format!("leaf{l}"), format!("Eth{s}")),
            ));
        }
        // Advertise shared remote prefixes from spines so all 10 leaves receive identical remote RIB/FIB
        for r in 1u8..=4 {
            let pfx = format!("198.51.{r}.0/24");
            bgp.networks.push(ipp(&pfx));
            sc.routing_mut()
                .static_routes
                .push(StaticRoute::new(ipp(&pfx), StaticRouteNextHop::Discard));
        }
        sc.routing_mut().bgp_processes.push(bgp);
        snap = snap.with_device(&s_name, NeutralDeviceConfig::from_model(sc));
    }

    for l in 1u8..=10 {
        let l_name = format!("leaf{l}");
        let mut lc = NeutralConfig::new().with_hostname(&l_name);
        lc.vrfs.insert("VRF_A".into(), VrfConfig::new("VRF_A"));
        lc.vrfs.insert("VRF_B".into(), VrfConfig::new("VRF_B"));
        lc.interfaces.insert(
            "Loopback0".into(),
            make_iface(
                "Loopback0",
                Some(&format!("10.255.1.{l}/32")),
                Some(&format!("2001:db8:255:1::{l}/128")),
                None,
            ),
        );
        lc.interfaces.insert(
            "Eth1".into(),
            make_iface(
                "Eth1",
                Some(&format!("10.1.{l}.2/30")),
                Some(&format!("2001:db8:1:{l}::2/64")),
                None,
            ),
        );
        lc.interfaces.insert(
            "Eth2".into(),
            make_iface(
                "Eth2",
                Some(&format!("10.2.{l}.2/30")),
                Some(&format!("2001:db8:2:{l}::2/64")),
                None,
            ),
        );
        lc.interfaces.insert(
            "Vlan100".into(),
            make_iface(
                "Vlan100",
                Some(&format!("172.16.{l}.1/24")),
                Some(&format!("2001:db8:a:{l}::1/64")),
                Some("VRF_A"),
            ),
        );
        lc.interfaces.insert(
            "Vlan200".into(),
            make_iface(
                "Vlan200",
                Some(&format!("172.18.{l}.1/24")),
                Some(&format!("2001:db8:b:{l}::1/64")),
                Some("VRF_B"),
            ),
        );
        // Shared IPv6 static routes via Eth1/Eth2 so IPv6 RelativeVrfFib & BDD partitions are populated
        lc.routing_mut().static_routes.push(StaticRoute::new(
            ipp("2001:db8:99::/48"),
            StaticRouteNextHop::Ip {
                address: format!("2001:db8:1:{l}::1").parse().expect("v6"),
            },
        ));
        lc.routing_mut().static_routes.push(make_vrf_static(
            "192.0.2.0/24",
            StaticRouteNextHop::Discard,
            "VRF_A",
        ));
        let mut bgp = BgpProcess::new(65100 + u32::from(l));
        bgp.router_id = Some(Ipv4Addr::new(10, 255, 1, l));
        bgp.maximum_paths = Some(2);
        bgp.networks.push(ipp(&format!("10.255.1.{l}/32")));
        for s in 1u8..=2 {
            let peer_ip = Ipv4Addr::new(10, s, l, 1);
            let mut nbr = BgpNeighbor::new(IpAddr::V4(peer_ip));
            nbr.remote_as = Some(65000);
            bgp.neighbors.insert(IpAddr::V4(peer_ip), nbr);
        }
        lc.routing_mut().bgp_processes.push(bgp);
        snap = snap.with_device(&l_name, NeutralDeviceConfig::from_model(lc));
    }
    snap = snap.with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let stats = dp.memory_stats();
    assert!(stats.unique_prefixes > 0);

    // Exercise RelativeVrfFib methods, FibDeviceBinding::resolve_action, CSR lookup_bound, BDD partitions
    let leaf1_fib = dp.vrf_fib("leaf1", DEFAULT_VRF).expect("leaf1 fib");
    let rel = leaf1_fib.relative_fib();
    assert!(rel.structure_hash() != 0);
    assert!(rel.v4_entry_count() > 0);
    let v4_entries = rel.collect_v4_entries();
    let v6_entries = rel.collect_v6_entries();
    assert!(!v4_entries.is_empty());
    let mut visited_v4 = 0usize;
    rel.for_each_v4_entry(|_, _| visited_v4 += 1);
    assert_eq!(visited_v4, v4_entries.len());
    let mut visited_v6 = 0usize;
    rel.for_each_v6_entry(|_, _| visited_v6 += 1);
    assert_eq!(visited_v6, v6_entries.len());
    for set in rel.relative_action_sets() {
        for ra in set {
            let _resolved: FibAction = leaf1_fib.device_binding().resolve_action(*ra);
        }
    }

    // CSR zero-allocation lookup_bound (local IP, local connected, shared remote, miss) for v4 + v6
    assert!(
        leaf1_fib
            .lookup_bound(IpAddr::V4(Ipv4Addr::new(10, 255, 1, 1)))
            .is_some()
    );
    assert!(
        leaf1_fib
            .lookup_bound(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)))
            .is_some()
    );
    assert!(
        leaf1_fib
            .lookup_bound(IpAddr::V4(Ipv4Addr::new(198, 51, 1, 5)))
            .is_some()
    );
    assert!(
        leaf1_fib
            .lookup_bound(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)))
            .is_none()
    );
    assert!(
        leaf1_fib
            .lookup_bound("2001:db8:255:1::1".parse().expect("v6"))
            .is_some()
    );
    assert!(
        leaf1_fib
            .lookup_bound("2001:db8:99::1".parse().expect("v6"))
            .is_some()
    );
    assert!(
        leaf1_fib
            .lookup_bound("2001:db8:dead::1".parse().expect("v6"))
            .is_none()
    );

    // Zero-clone BDD partitions (IPv4 + IPv6)
    let mut bdd_arena = BddArena::new();
    let (v4_part, _v4_miss) = leaf1_fib
        .compile_ipv4_bdd_partition(&mut bdd_arena)
        .expect("v4 bdd");
    assert!(!v4_part.is_empty());
    let (v6_part, _v6_miss) = leaf1_fib
        .compile_ipv6_bdd_partition(&mut bdd_arena)
        .expect("v6 bdd");
    assert!(!v6_part.is_empty());

    // lookup_lpm_route_provenance without unpacking VrfRib
    let prov = dp
        .lookup_lpm_route_provenance(
            "leaf1",
            DEFAULT_VRF,
            IpAddr::V4(Ipv4Addr::new(198, 51, 1, 5)),
        )
        .expect("provenance");
    assert_eq!(prov.0, ipp("198.51.1.0/24"));

    // Lazy forks: fork_with_link_down_lazy, fork_with_snapshot_link_down_lazy,
    // and fork_with_snapshot_unicast_lazy (fast single-pass + security-delta fallback)
    let forked_link = dp
        .fork_with_link_down_lazy("spine1", "Eth1", "leaf1", "Eth1")
        .expect("link down fork");
    assert!(
        forked_link
            .lookup_lpm_route_provenance(
                "leaf1",
                DEFAULT_VRF,
                IpAddr::V4(Ipv4Addr::new(198, 51, 1, 5)),
            )
            .is_some()
    );

    let mut delta_snap = snap;
    if let Some(d) = delta_snap.devices_mut().get_mut("leaf2")
        && let Some(iface) = d.neutral.interfaces.get_mut("Eth1")
    {
        iface.enabled = Some(false);
    }
    let forked_snap_ld = dp.fork_with_snapshot_link_down_lazy(&delta_snap);
    assert!(forked_snap_ld.vrf_fib("leaf2", DEFAULT_VRF).is_some());

    let forked_unicast_fast = dp.fork_with_snapshot_unicast_lazy(&delta_snap);
    assert!(forked_unicast_fast.vrf_fib("leaf2", DEFAULT_VRF).is_some());

    // Security delta triggers fallback path in fork_with_snapshot_unicast_lazy
    let mut sec_delta = delta_snap.clone();
    if let Some(d) = sec_delta.devices_mut().get_mut("leaf2") {
        d.neutral
            .security_mut()
            .ipv4_acls
            .insert("DELTA_ACL", deny_dst_v4_acl("DELTA_ACL", "198.51.1.0/24"));
    }
    let forked_unicast_sec = dp.fork_with_snapshot_unicast_lazy(&sec_delta);
    assert!(forked_unicast_sec.vrf_fib("leaf2", DEFAULT_VRF).is_some());
}
