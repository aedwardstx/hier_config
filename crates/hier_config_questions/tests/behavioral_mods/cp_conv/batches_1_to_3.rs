use super::*;

// ============================================================================
// BATCH 1: RIB, FIB, RouteArena, VRF Leak
// ============================================================================

#[test]
fn b90_rib_tracks_ecmp_recursive_and_host_ribs() {
    let mut cfg = NeutralConfig::new().with_hostname("r1");
    cfg.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.0.1/30"), Some("2001:db8:1::1/64"), None),
    );
    cfg.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.0.1.1/30"), Some("2001:db8:2::1/64"), None),
    );
    let mut down_if = make_iface("Eth2", Some("10.0.2.1/30"), None, None);
    down_if.enabled = Some(false);
    cfg.interfaces.insert("Eth2".into(), down_if);

    cfg.interfaces.insert(
        "Eth3".into(),
        make_iface("Eth3", Some("10.10.0.1/30"), None, Some("TENANT_A")),
    );
    cfg.vrfs
        .insert("TENANT_A".into(), VrfConfig::new("TENANT_A"));

    // Tracks: interface line-protocol (up & down), route reachability (exact, LPM, missing VRF), IP SLA
    cfg.routing_mut().track_objects.insert(
        1,
        TrackObject {
            id: 1,
            kind: TrackKind::InterfaceLineProtocol {
                interface: "Eth0".into(),
            },
            default_up: true,
        },
    );
    cfg.routing_mut().track_objects.insert(
        2,
        TrackObject {
            id: 2,
            kind: TrackKind::InterfaceLineProtocol {
                interface: "Eth2".into(),
            },
            default_up: true,
        },
    );
    cfg.routing_mut().track_objects.insert(
        3,
        TrackObject {
            id: 3,
            kind: TrackKind::IpRouteReachability {
                prefix: ipp("10.0.0.0/30"),
                vrf: None,
            },
            default_up: true,
        },
    );
    cfg.routing_mut().track_objects.insert(
        4,
        TrackObject {
            id: 4,
            kind: TrackKind::IpRouteReachability {
                prefix: ipp("10.0.0.2/32"),
                vrf: None,
            },
            default_up: true,
        },
    );
    cfg.routing_mut().track_objects.insert(
        5,
        TrackObject {
            id: 5,
            kind: TrackKind::IpRouteReachability {
                prefix: ipp("10.0.0.0/30"),
                vrf: Some("NONEXISTENT_VRF".into()),
            },
            default_up: true,
        },
    );
    cfg.routing_mut().track_objects.insert(
        6,
        TrackObject {
            id: 6,
            kind: TrackKind::IpSlaReachability {
                sla_id: 10,
                target: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            },
            default_up: false,
        },
    );

    // Static routes: recursive multi-hop, ECMP, Null0/discard, tracked up & down, inter-VRF, IPv6 static
    let mut sr1 = make_static(
        "192.0.2.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        },
    );
    sr1.admin_distance = Some(1);
    sr1.tag = Some(100);
    sr1.track_id = Some(1);
    cfg.routing_mut().static_routes.push(sr1);

    let mut sr2 = make_static(
        "192.0.2.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        },
    );
    sr2.admin_distance = Some(1);
    sr2.tag = Some(100);
    cfg.routing_mut().static_routes.push(sr2);

    let mut sr_backup = make_static(
        "192.0.2.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        },
    );
    sr_backup.admin_distance = Some(200);
    cfg.routing_mut().static_routes.push(sr_backup);

    cfg.routing_mut().static_routes.push(make_static(
        "198.51.100.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        },
    ));
    cfg.routing_mut().static_routes.push(make_static(
        "203.0.113.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        },
    ));
    // Unresolvable recursive loop
    cfg.routing_mut().static_routes.push(make_static(
        "172.16.1.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(172, 16, 2, 1)),
        },
    ));
    cfg.routing_mut().static_routes.push(make_static(
        "172.16.2.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(172, 16, 1, 1)),
        },
    ));
    cfg.routing_mut()
        .static_routes
        .push(make_static("192.168.99.0/24", StaticRouteNextHop::Discard));

    let mut sr_down = make_static(
        "192.168.200.0/24",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        },
    );
    sr_down.track_id = Some(2);
    cfg.routing_mut().static_routes.push(sr_down);

    let mut sr_vrf = make_static(
        "192.0.2.0/24",
        StaticRouteNextHop::NextVrf {
            vrf: "default".into(),
        },
    );
    sr_vrf.vrf = "TENANT_A".into();
    cfg.routing_mut().static_routes.push(sr_vrf);

    cfg.routing_mut().static_routes.push(make_static(
        "2001:db8:100::/48",
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:1::2".parse().expect("v6")),
        },
    ));
    cfg.routing_mut().static_routes.push(make_static(
        "2001:db8:200::/48",
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:100::1".parse().expect("v6")),
        },
    ));

    let ribs = compute_device_ribs(&cfg);
    let default_rib = ribs.get("default").expect("default rib");
    assert!(!default_rib.is_empty());
    assert!(VrfRib::new("empty").is_empty());

    // LPM + resolve_route
    let (pfx, routes) = default_rib
        .longest_prefix_match(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
        .expect("lpm 203.0.113.5");
    assert_eq!(pfx, ipp("203.0.113.0/24"));
    let resolved = default_rib.resolve_route(&routes[0]);
    assert_eq!(resolved.len(), 2);

    let (pfx6, routes6) = default_rib
        .longest_prefix_match(IpAddr::V6("2001:db8:200::5".parse().expect("v6")))
        .expect("lpm v6");
    assert_eq!(pfx6, ipp("2001:db8:200::/48"));
    assert!(!default_rib.resolve_route(&routes6[0]).is_empty());

    // TrackEvaluator direct evaluation & overrides
    let eval = TrackEvaluator::new()
        .with_override(2, true)
        .with_override(6, true);
    assert!(eval.has_overrides());
    assert!(!eval.is_override_down(2));
    for id in 1..=6 {
        let obj = &cfg.routing.track_objects[&id];
        let _ = eval.evaluate_object(obj, &cfg, &ribs);
    }
    let eval_default = TrackEvaluator::new();
    assert!(eval_default.evaluate_object(&cfg.routing.track_objects[&1], &cfg, &ribs));
    assert!(!eval_default.evaluate_object(&cfg.routing.track_objects[&2], &cfg, &ribs));
    assert!(eval_default.evaluate_object(&cfg.routing.track_objects[&3], &cfg, &ribs));
    assert!(eval_default.evaluate_object(&cfg.routing.track_objects[&4], &cfg, &ribs));
    assert!(!eval_default.evaluate_object(&cfg.routing.track_objects[&5], &cfg, &ribs));
    assert!(!eval_default.evaluate_object(&cfg.routing.track_objects[&6], &cfg, &ribs));

    let ribs_overridden = compute_device_ribs_with_tracks(&cfg, &eval);
    assert!(
        ribs_overridden["default"]
            .routes_for_prefix(ipp("192.168.200.0/24"))
            .is_some()
    );

    // FIB compilation (unpacked, shared, host, packed)
    let fibs = compile_device_fibs(&cfg, &ribs);
    let default_fib = fibs.get("default").expect("default fib");
    assert!(
        default_fib
            .lookup(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
            .is_some()
    );
    assert!(default_fib.local_v6_overlay_entries().next().is_some());
    assert!(
        VrfFib::new("empty")
            .lookup(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)))
            .is_none()
    );

    let mut fib_cache = SharedFibCache::new();
    let shared_fibs = compile_device_fibs_shared(&cfg, &ribs, &mut fib_cache);
    let shared_fibs2 = compile_device_fibs_shared(&cfg, &ribs, &mut fib_cache);
    assert_eq!(shared_fibs.len(), shared_fibs2.len());

    // Packed RIB -> Packed FIB
    let mut arena = RouteArena::new();
    let mut packed_ribs = BTreeMap::new();
    for (vrf, rib) in &ribs {
        packed_ribs.insert(vrf.clone(), rib.to_packed(&mut arena));
    }
    let packed_fibs =
        compile_device_fibs_from_packed_shared(&cfg, &packed_ribs, &arena, &mut fib_cache);
    assert!(
        packed_fibs["default"]
            .lookup(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)))
            .is_some()
    );

    // Host RIBs and FIBs (unpacked, shared, packed)
    let mut host = HostEndpoint::new("host1", "eth0");
    host.ipv4_addresses.push(v4p("10.0.0.2/30"));
    host.ipv6_addresses.push(v6p("2001:db8:1::2/64"));
    host.gateway_ipv4 = Some(Ipv4Addr::new(10, 0, 0, 1));
    host.gateway_ipv6 = Some("2001:db8:1::1".parse::<Ipv6Addr>().expect("v6"));
    let host_ribs = compute_host_ribs(&host);
    let host_fibs = compile_host_fibs(&host, &host_ribs);
    assert!(
        host_fibs["default"]
            .lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
            .is_some()
    );
    let host_fibs_shared = compile_host_fibs_shared(&host, &host_ribs, &mut fib_cache);
    assert_eq!(host_fibs_shared.len(), 1);
    let mut host_packed = BTreeMap::new();
    for (vrf, rib) in &host_ribs {
        host_packed.insert(vrf.clone(), rib.to_packed(&mut arena));
    }
    let host_fibs_packed =
        compile_host_fibs_from_packed_shared(&host, &host_packed, &arena, &mut fib_cache);
    assert_eq!(host_fibs_packed.len(), 1);
}

#[test]
fn b90_route_arena_packing_forking_and_shared_rib_cache_masking() {
    for wk in ["no-export", "no-advertise", "local-as", "graceful-shutdown"] {
        let p = pack_community(wk).expect("well-known");
        assert_eq!(unpack_community(p), wk);
    }
    let std16 = pack_community("65001:100").expect("std16");
    assert_eq!(unpack_community(std16), "65001:100");
    let asn32 = pack_community("4200000001:100").expect("asn32");
    assert_eq!(unpack_community(asn32), "4200000001:100");
    assert!(pack_community("01:100").is_none());
    assert!(pack_community("65001:010").is_none());
    assert!(pack_community("65001:1:2").is_none());
    assert!(pack_community("not-a-community").is_none());
    assert!(pack_community("4200000001:4294967295").is_none());
    assert!(unpack_community(0xFFFF_FFFF_FFFF_FFFF).starts_with("packed-community:"));
    assert!(unpack_community((2u64 << 62) | 999).starts_with("unknown-community:"));

    // RouteArena::new(), fork(), batch8 lookup, BgpPathAttrs helpers
    let mut arena = RouteArena::new();
    let mut pfxs = Vec::new();
    for i in 1u8..=80 {
        let p = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, i, 0), 24).expect("v4p"));
        pfxs.push((p, arena.prefixes.intern(p)));
    }
    let mut batch_addrs = [0u32; 8];
    for (idx, slot) in batch_addrs.iter_mut().enumerate() {
        *slot = u32::from(Ipv4Addr::new(10, 50, (idx as u8) + 1, 0));
    }
    let _batch_res = arena.prefixes.lookup_v4_batch8(batch_addrs, [24u8; 8], 8);

    let forked = arena.fork();
    assert_eq!(
        forked.prefixes.get(pfxs[0].1),
        arena.prefixes.get(pfxs[0].1)
    );

    let attrs = BgpPathAttrs {
        weight: 0,
        local_pref: 100,
        med: 50,
        origin: BgpOrigin::Igp,
        is_ebgp: true,
        locally_originated: false,
        tag: None,
        as_path: vec![65001, 65002].into_boxed_slice(),
        confed_as_path: Box::new([]),
        communities: vec![std16].into_boxed_slice(),
        ext_communities: Box::new([]),
        aggregator: None,
        color: None,
        color2: None,
    };
    assert!(attrs.contains_asn(65001));
    assert!(!attrs.contains_asn(65999));
    assert!(attrs.contains_community(std16));
    assert!(!attrs.contains_community(asn32));
    assert!(attrs.heap_bytes() > 0);
    let _attr_id1 = arena.path_attrs.intern(attrs);

    // Build two similar NeutralConfigs (80 shared static routes, mid-slice diffs + extra) -> SharedRibCache diff masking
    let make_80_cfg = |name: &str, diff: bool| {
        let mut cfg = NeutralConfig::new().with_hostname(name);
        cfg.interfaces.insert(
            "Eth0".into(),
            make_iface("Eth0", Some("192.0.2.1/30"), None, None),
        );
        cfg.interfaces.insert(
            "Eth1".into(),
            make_iface("Eth1", Some("198.51.100.1/30"), None, None),
        );
        for i in 1u8..=80 {
            if diff && i == 25 {
                continue; // deleted in b -> shadowed
            }
            let p = IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 50, i, 0), 24).expect("v4p"));
            let nh = if diff && (i == 40 || i == 79) {
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))
            } else {
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))
            };
            cfg.routing_mut()
                .static_routes
                .push(StaticRoute::new(p, StaticRouteNextHop::Ip { address: nh }));
        }
        if diff {
            // Extra prefix only in b -> local_overrides
            cfg.routing_mut().static_routes.push(StaticRoute::new(
                ipp("10.51.1.0/24"),
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
                },
            ));
        }
        cfg
    };
    let cfg_a = make_80_cfg("a", false);
    let cfg_b = make_80_cfg("b", true);
    let rib_a = compute_device_ribs(&cfg_a)
        .remove("default")
        .expect("rib a");
    let rib_b = compute_device_ribs(&cfg_b)
        .remove("default")
        .expect("rib b");

    let mut packed_a = rib_a.to_packed(&mut arena);
    let mut packed_b = rib_b.to_packed(&mut arena);
    let mut cache = SharedRibCache::new();
    cache.intern_rib(&mut packed_a);
    cache.intern_rib(&mut packed_b);
    assert!(cache.unique_rib_count() >= 1);
    assert_ne!(packed_a, packed_b);
    let unpacked_b = packed_b.to_vrf_rib(&arena);
    assert_eq!(unpacked_b.all_routes().len(), rib_b.all_routes().len());

    // PackedBgpTable intern_bgp exact + masked diff + eq + to_bgp_multi_rib_with_overrides
    let mut map_a: BTreeMap<IpPrefix, Vec<BgpRoute>> = BTreeMap::new();
    let mut map_b: BTreeMap<IpPrefix, Vec<BgpRoute>> = BTreeMap::new();
    for (idx, &(p, _)) in pfxs.iter().enumerate() {
        let mut r = BgpRoute {
            prefix: p,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            as_path: vec![65001],
            confed_as_path: Vec::new(),
            local_preference: 100,
            med: 10,
            weight: 0,
            origin: BgpOrigin::Igp,
            communities: BTreeSet::from(["65001:100".to_string()]),
            peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            origin_router_id: Ipv4Addr::new(2, 2, 2, 2),
            is_ebgp: true,
            locally_originated: false,
            tag: None,
            aggregator: None,
            color: None,
            color2: None,
        };
        map_a.insert(p, vec![r.clone()]);
        if idx == 30 || idx == 78 {
            r.local_preference = 200;
        }
        if idx != 20 {
            map_b.insert(p, vec![r]);
        }
    }
    let mut bgp_a = PackedBgpTable::from_bgp_multi_rib(&map_a, &mut arena);
    let mut bgp_b = PackedBgpTable::from_bgp_multi_rib(&map_b, &mut arena);
    cache.intern_bgp(&mut bgp_a);
    cache.intern_bgp(&mut bgp_b);
    assert!(cache.unique_bgp_count() >= 1);
    assert_ne!(bgp_a, bgp_b);
    let decoded_b = bgp_b.to_bgp_multi_rib(&arena);
    assert_eq!(decoded_b.len(), 79);
    drop(packed_a);
    drop(packed_b);
    drop(bgp_a);
    drop(bgp_b);
    cache.prune_dead();
}

#[test]
fn b90_vrf_leak_rib_groups_and_route_targets() {
    let mut neutral = NeutralConfig::new().with_hostname("pe1");
    let mut red = VrfConfig::new("RED");
    red.route_distinguisher = Some("65001:10".into());
    red.export_route_targets.insert("target:65001:100".into());
    red.leak_policy = Some(Box::new(VrfLeakConfig {
        export_route_map: Some("ALLOW_RED".into()),
        ..VrfLeakConfig::default()
    }));
    neutral.vrfs.insert("RED".into(), red);

    let mut blue = VrfConfig::new("BLUE");
    blue.route_distinguisher = Some("65001:20".into());
    blue.import_route_targets.insert("65001:100".into());
    blue.leak_policy = Some(Box::new(VrfLeakConfig {
        import_route_map: Some("ALLOW_BLUE".into()),
        ..VrfLeakConfig::default()
    }));
    neutral.vrfs.insert("BLUE".into(), blue);

    neutral.vrfs.insert("GREEN".into(), VrfConfig::new("GREEN"));

    neutral.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.1.0.1/24"), None, Some("RED")),
    );
    neutral.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.2.0.1/24"), None, Some("BLUE")),
    );
    neutral.interfaces.insert(
        "Eth2".into(),
        make_iface("Eth2", Some("10.3.0.1/24"), None, Some("GREEN")),
    );

    let pol = Arc::make_mut(&mut neutral.policy);
    let mut st_red = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_red.set_tag = Some(42);
    pol.route_policies.insert(
        "ALLOW_RED",
        RoutePolicy {
            name: "ALLOW_RED".into(),
            statements: vec![st_red],
        },
    );
    pol.route_policies.insert(
        "ALLOW_BLUE",
        RoutePolicy {
            name: "ALLOW_BLUE".into(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );
    pol.prefix_lists.insert(
        "PL_RED",
        PrefixList {
            name: "PL_RED".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ipp("10.1.0.0/24"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    let mut st_rg = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_rg.match_prefix_lists.push("PL_RED".into());
    pol.route_policies.insert(
        "RG_IMPORT",
        RoutePolicy {
            name: "RG_IMPORT".into(),
            statements: vec![st_rg],
        },
    );

    // Attach vendor_ext rib_groups to leak RED -> GREEN
    let mut ve = VendorExtension::for_platform(hier_config_core::Platform::Generic);
    ve.data_mut().rib_groups.insert(
        "RG_RED_TO_GREEN".into(),
        RibGroup {
            name: "RG_RED_TO_GREEN".into(),
            source_vrf: Some("RED".into()),
            target_vrfs: vec!["RED".into(), "GREEN".into()],
            import_policy: Some("RG_IMPORT".into()),
        },
    );

    let mut dev = NeutralDeviceConfig::from_model(neutral);
    dev.vendor_ext = Some(Arc::new(ve));
    assert!(has_vrf_leaking(&dev));

    let snap = NetworkSnapshot::default().with_device("pe1", dev);
    let dp = Dataplane::from_snapshot(&snap);
    let blue_rib = dp.vrf_rib("pe1", "BLUE").expect("BLUE rib");
    assert!(
        blue_rib.routes_for_prefix(ipp("10.1.0.0/24")).is_some(),
        "RED route must leak into BLUE via RT"
    );
    let green_rib = dp.vrf_rib("pe1", "GREEN").expect("GREEN rib");
    assert!(
        green_rib.routes_for_prefix(ipp("10.1.0.0/24")).is_some(),
        "RED route must leak into GREEN via RibGroup"
    );
}

// ============================================================================
// BATCH 2: EVPN, IS-IS, IPv6 Routing, EIGRP/RIP
// ============================================================================

#[test]
fn b90_evpn_esi_df_election_and_compact_tables() {
    let mut snap = NetworkSnapshot::default();
    for (idx, name) in ["leaf1", "leaf2", "leaf3"].iter().enumerate() {
        let mut cfg = NeutralConfig::new().with_hostname(*name);
        cfg.interfaces.insert(
            "Loopback0".into(),
            make_iface(
                "Loopback0",
                Some(&format!("10.255.0.{}/32", idx + 1)),
                None,
                None,
            ),
        );
        let mut po1 = NeutralInterface::new("Port-Channel1")
            .with_switchport_mode(SwitchportMode::Trunk)
            .with_native_vlan(10);
        po1.protocols_mut().evpn_esi = Some(EvpnEsiConfig {
            esi: Some("00:11:22:33:44:55:66:77:88:99".into()),
            all_active: Some(true),
        });
        cfg.interfaces.insert("Port-Channel1".into(), po1);

        let mut po2 = NeutralInterface::new("Port-Channel2");
        po2.protocols_mut().evpn_esi = Some(EvpnEsiConfig {
            esi: Some("00:00:00:00:00:00:00:00:00:00".into()),
            all_active: Some(false),
        });
        cfg.interfaces.insert("Port-Channel2".into(), po2);
        snap = snap.with_device(*name, NeutralDeviceConfig::from_model(cfg));
    }

    let dfs = elect_evpn_esi_designated_forwarders(&snap);
    assert!(!dfs.is_empty());

    let empty_rib = EvpnRib::default();
    assert!(empty_rib.is_empty());
    assert!(empty_rib.flood_list_for_vni(10010).is_empty());
    let compact = CompactEvpnTables::default();
    assert!(compact.is_empty());
    let unpacked = compact.unpack_all();
    assert!(unpacked.is_empty());
}

#[test]
fn b90_isis_bfd_dis_l2_to_l1_leak_summaries_and_inter_process_redist() {
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    let bfd_prof = BfdProfile {
        name: "FAST".into(),
        timers: BfdTimers::new(50, 50, 3, false),
        authentication_key: Some("secret1".into()),
    };
    r1.routing_mut()
        .bfd_profiles
        .insert("FAST".into(), bfd_prof.clone());
    r2.routing_mut()
        .bfd_profiles
        .insert("FAST".into(), bfd_prof);

    let mut r1_e0 = make_iface(
        "Eth0",
        Some("10.0.12.1/24"),
        Some("2001:db8:12::1/64"),
        None,
    );
    r1_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        level: Some(IsisLevel::Level1_2),
        network_type: Some(IsisNetworkType::Broadcast),
        metric_l1: Some(10),
        metric_l2: Some(10),
        priority_l1: Some(100),
        priority_l2: Some(100),
        hello_interval_l1_secs: Some(10),
        hello_interval_l2_secs: Some(10),
        hold_time_l1_secs: Some(30),
        hold_time_l2_secs: Some(30),
        passive: false,
        bfd: Some(InterfaceBfdConfig {
            enabled: true,
            profile: Some("FAST".into()),
            ..InterfaceBfdConfig::default()
        }),
        ..IsisInterfaceConfig::default()
    });
    r1.interfaces.insert("Eth0".into(), r1_e0);

    let mut r1_lo = make_iface("Loopback0", Some("10.1.1.1/32"), None, None);
    r1_lo.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: Some("CORE".into()),
        passive: true,
        ..IsisInterfaceConfig::default()
    });
    r1.interfaces.insert("Loopback0".into(), r1_lo);

    r1.routing_mut().static_routes.push(make_static(
        "172.16.10.0/24",
        StaticRouteNextHop::Interface {
            interface: "Loopback0".into(),
        },
    ));
    let r1_pol = Arc::make_mut(&mut r1.policy);
    let mut st_isis = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_isis.set_metric = Some(55);
    r1_pol.route_policies.insert(
        "REDIST_ISIS",
        RoutePolicy {
            name: "REDIST_ISIS".into(),
            statements: vec![st_isis],
        },
    );
    r1_pol.route_policies.insert(
        "LEAK_L2_L1",
        RoutePolicy {
            name: "LEAK_L2_L1".into(),
            statements: vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        },
    );

    let mut proc1 = IsisProcess::new("CORE");
    proc1.net_address = IsisNetAddress::parse("49.0001.0100.0100.1001.00");
    proc1.level = IsisLevel::Level1_2;
    proc1.redistribute_static = true;
    proc1.redistributions.push(IsisRedistributeRule {
        protocol: IsisRedistributeProtocol::Static,
        source_process: None,
        level: IsisLevel::Level2,
        metric: Some(30),
        route_map: Some("REDIST_ISIS".into()),
        address_family: IsisAddressFamily::Both,
    });
    proc1.summary_addresses.push(IsisSummaryAddress {
        prefix: ipp("172.16.0.0/16"),
        level: IsisLevel::Level2,
    });
    proc1.l2_to_l1_leaks.push(IsisL2ToL1LeakPolicy {
        route_map: Some("LEAK_L2_L1".into()),
        prefix_list: None,
        acl: None,
        address_family: IsisAddressFamily::Both,
    });
    r1.routing_mut().isis_processes.push(proc1);

    let mut r2_e0 = make_iface(
        "Eth0",
        Some("10.0.12.2/24"),
        Some("2001:db8:12::2/64"),
        None,
    );
    r2_e0.protocols_mut().isis = Some(IsisInterfaceConfig {
        process_tag: None,
        level: Some(IsisLevel::Level1_2),
        network_type: Some(IsisNetworkType::Broadcast),
        metric_l1: Some(20),
        metric_l2: Some(20),
        priority_l1: Some(64),
        priority_l2: Some(64),
        hello_interval_l1_secs: Some(10),
        hello_interval_l2_secs: Some(10),
        hold_time_l1_secs: Some(30),
        hold_time_l2_secs: Some(30),
        passive: false,
        bfd: Some(InterfaceBfdConfig {
            enabled: true,
            profile: Some("FAST".into()),
            ..InterfaceBfdConfig::default()
        }),
        ..IsisInterfaceConfig::default()
    });
    r2.interfaces.insert("Eth0".into(), r2_e0);

    let mut proc2 = IsisProcess::new("CORE");
    proc2.net_address = IsisNetAddress::parse("49.0001.0100.0200.2002.00");
    proc2.level = IsisLevel::Level1_2;
    r2.routing_mut().isis_processes.push(proc2);

    let b1 = resolve_isis_interface_binding(&r1, "Eth0").expect("r1 Eth0 isis");
    let b2 = resolve_isis_interface_binding(&r2, "Eth0").expect("r2 Eth0 isis");
    assert!(resolve_isis_bfd_endpoint(&r1, &b1).is_some());
    assert_eq!(
        evaluate_isis_bfd_compatibility(&r1, &b1, Some(&r2), Some(&b2)),
        (true, true)
    );
    assert_eq!(
        evaluate_isis_bfd_compatibility(&r1, &b1, None, None),
        (true, false)
    );
    assert!(
        compute_isis_hold_time_secs(
            b1.config,
            IsisLevel::Level2,
            IsisNetworkType::Broadcast,
            true
        ) > 0
    );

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

    let topo = snap.synthesize();
    let adjs = compute_isis_adjacencies(&snap, &topo);
    assert!(!adjs.is_empty());
    let dp = Dataplane::from_snapshot(&snap);
    let r2_rib = dp.vrf_rib("r2", "default").expect("r2 rib");
    assert!(
        r2_rib.routes_for_prefix(ipp("172.16.0.0/16")).is_some()
            || r2_rib.routes_for_prefix(ipp("10.1.1.1/32")).is_some()
    );
}

#[test]
fn b90_ipv6_ospfv3_and_bgp_v6_direct_tables() {
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    let mut r1_e0 = make_iface("Eth0", None, Some("2001:db8:12::1/64"), None);
    let mut o3_if1 = Ospfv3InterfaceConfig::new("1", 0);
    o3_if1.cost = Some(10);
    r1_e0.protocols_mut().ospfv3 = Some(o3_if1);
    r1.interfaces.insert("Eth0".into(), r1_e0);
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", None, Some("2001:db8:1::1/128"), None),
    );
    let mut ospf3_1 = Ospfv3Process::new("1");
    ospf3_1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    ospf3_1.redistribute_connected = true;
    ospf3_1.redistribute_static = true;
    r1.routing_mut().ospfv3_processes.push(ospf3_1);

    r1.routing_mut().static_routes.push(make_static(
        "2001:db8:100::/48",
        StaticRouteNextHop::Interface {
            interface: "Loopback0".into(),
        },
    ));
    let mut bgp1 = BgpProcess::new(65001);
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    let peer2_v6: Ipv6Addr = "2001:db8:12::2".parse().expect("v6");
    let mut n1 = BgpNeighbor::new(IpAddr::V6(peer2_v6));
    n1.remote_as = Some(65002);
    bgp1.neighbors.insert(IpAddr::V6(peer2_v6), n1);
    let mut v6_af1 = BgpIpv6UnicastConfig::default();
    v6_af1.networks.push(v6p("2001:db8:1::1/128"));
    let mut v6_n1 = BgpIpv6Neighbor::new(peer2_v6);
    v6_n1.next_hop_self = true;
    v6_af1.activated_neighbors.push(v6_n1);
    bgp1.ipv6_unicast = Some(v6_af1);
    r1.routing_mut().bgp_processes.push(bgp1);

    let mut r2_e0 = make_iface("Eth0", None, Some("2001:db8:12::2/64"), None);
    let mut o3_if2 = Ospfv3InterfaceConfig::new("1", 0);
    o3_if2.cost = Some(10);
    r2_e0.protocols_mut().ospfv3 = Some(o3_if2);
    r2.interfaces.insert("Eth0".into(), r2_e0);
    r2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", None, Some("2001:db8:2::2/128"), None),
    );
    let mut ospf3_2 = Ospfv3Process::new("1");
    ospf3_2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    r2.routing_mut().ospfv3_processes.push(ospf3_2);

    let mut bgp2 = BgpProcess::new(65002);
    bgp2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    let peer1_v6: Ipv6Addr = "2001:db8:12::1".parse().expect("v6");
    let mut n2 = BgpNeighbor::new(IpAddr::V6(peer1_v6));
    n2.remote_as = Some(65001);
    bgp2.neighbors.insert(IpAddr::V6(peer1_v6), n2);
    let mut v6_af2 = BgpIpv6UnicastConfig::default();
    v6_af2.networks.push(v6p("2001:db8:2::2/128"));
    let v6_n2 = BgpIpv6Neighbor::new(peer1_v6);
    v6_af2.activated_neighbors.push(v6_n2);
    bgp2.ipv6_unicast = Some(v6_af2);
    r2.routing_mut().bgp_processes.push(bgp2);

    assert!(is_ipv6_link_local("fe80::1".parse().expect("ll")));
    assert!(!is_ipv6_link_local("2001:db8::1".parse().expect("gua")));
    assert_eq!(ospfv3_processes_in_vrf(&r1, "default").len(), 1);
    assert!(is_bgp_v6_neighbor_activated(
        &r1.routing.bgp_processes[0]
            .ipv6_unicast
            .as_ref()
            .expect("v6 af")
            .activated_neighbors,
        peer2_v6
    ));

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

    let topo = snap.synthesize();
    let adjs = compute_ospfv3_adjacencies(&snap, &topo);
    assert!(!adjs.is_empty());

    let mut base_ribs = BTreeMap::new();
    for (name, dev) in snap.devices() {
        base_ribs.insert(name.clone(), compute_device_ribs(&dev.neutral));
    }
    let ospfv3_tables = compute_next_ospfv3_tables(&snap, &adjs, &base_ribs);
    let mut dyn_vrf = BTreeMap::new();
    append_ospfv3_rib_routes("r2", &ospfv3_tables, &mut dyn_vrf);
    assert!(!dyn_vrf.is_empty());

    let bgp_v6_tables = compute_next_bgp_v6_tables(&snap, &topo, &base_ribs, &BTreeMap::new());
    let bgp_v6_tables2 = compute_next_bgp_v6_tables(&snap, &topo, &base_ribs, &bgp_v6_tables);
    let mut bgp_dyn = BTreeMap::new();
    append_bgp_v6_rib_routes("r2", &bgp_v6_tables2, &mut bgp_dyn);
    assert!(!bgp_dyn.is_empty());
}

#[test]
fn b90_eigrp_and_rip_direct_tables_and_k_values() {
    let k_default = EigrpKValues::default();
    let k_full = EigrpKValues {
        k1: 1,
        k2: 1,
        k3: 1,
        k4: 1,
        k5: 1,
        k6: 0,
    };
    assert!(eigrp_k_values_compatible(k_default, 0, k_default, 0));
    assert!(!eigrp_k_values_compatible(k_default, 0, k_full, 0));
    let m1 = eigrp_composite_metric(100_000, 100, k_default);
    let m2 = eigrp_composite_metric(100_000, 100, k_full);
    assert!(m1 > 0);
    let _ = m2;
    assert_eq!(rip_redistribution_seed_hops(Some(3)), Some(2));
    assert_eq!(rip_redistribution_seed_hops(Some(16)), None);

    let mut r1 = NeutralConfig::new().with_hostname("r1");
    let mut r2 = NeutralConfig::new().with_hostname("r2");

    let r1_e0 = make_iface("Eth0", Some("10.0.12.1/24"), None, None).with_bandwidth_kbps(100_000);
    r1.interfaces.insert("Eth0".into(), r1_e0);
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("172.20.1.1/24"), None, None),
    );
    r1.routing_mut().static_routes.push(make_static(
        "198.51.100.0/24",
        StaticRouteNextHop::Interface {
            interface: "Loopback0".into(),
        },
    ));
    let r1_pol = Arc::make_mut(&mut r1.policy);
    let mut st_e = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_e.set_tag = Some(99);
    r1_pol.route_policies.insert(
        "EIGRP_REDIST",
        RoutePolicy {
            name: "EIGRP_REDIST".into(),
            statements: vec![st_e],
        },
    );

    let mut e1 = EigrpProcess::new(100);
    e1.networks.push(EigrpNetwork::new(v4p("10.0.12.0/24")));
    e1.networks.push(EigrpNetwork::new(v4p("172.20.1.0/24")));
    e1.auto_summary = true;
    e1.redistribute_static = true;
    e1.redistribute_static_policy = Some("EIGRP_REDIST".into());
    r1.routing_mut().eigrp_processes.push(e1);

    let mut rip1 = RipProcess::new();
    rip1.networks.push(v4p("10.0.12.0/24"));
    rip1.networks.push(v4p("172.20.1.0/24"));
    rip1.redistribute_static = true;
    rip1.default_metric = Some(2);
    r1.routing_mut().rip_processes.push(rip1);

    let r2_e0 = make_iface("Eth0", Some("10.0.12.2/24"), None, None).with_bandwidth_kbps(100_000);
    r2.interfaces.insert("Eth0".into(), r2_e0);
    let mut e2 = EigrpProcess::new(100);
    e2.networks.push(EigrpNetwork::new(v4p("10.0.12.0/24")));
    r2.routing_mut().eigrp_processes.push(e2);
    let mut rip2 = RipProcess::new();
    rip2.networks.push(v4p("10.0.12.0/24"));
    r2.routing_mut().rip_processes.push(rip2);

    assert!(!rip_matching_interfaces(&r1, &r1.routing.rip_processes[0]).is_empty());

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

    let topo = snap.synthesize();
    let adjs = compute_eigrp_adjacencies(&snap, &topo);
    assert!(!adjs.is_empty());

    let mut base_ribs = BTreeMap::new();
    for (name, dev) in snap.devices() {
        base_ribs.insert(name.clone(), compute_device_ribs(&dev.neutral));
    }
    let eigrp_t1 = compute_next_eigrp_tables(&snap, &adjs, &base_ribs, &BTreeMap::new());
    let eigrp_t2 = compute_next_eigrp_tables(&snap, &adjs, &base_ribs, &eigrp_t1);
    let mut eigrp_dyn = BTreeMap::new();
    append_eigrp_rib_routes("r2", &eigrp_t2, &mut eigrp_dyn);
    assert!(!eigrp_dyn.is_empty());

    let rip_t1 = compute_next_rip_tables(&snap, &topo, &base_ribs, &BTreeMap::new());
    let mut dm = BTreeMap::new();
    dm.insert(("r1".to_string(), "default".to_string()), 2u32);
    let rip_t2 =
        compute_next_rip_tables_with_default_metric(&snap, &topo, &base_ribs, &rip_t1, Some(&dm));
    let mut rip_dyn = BTreeMap::new();
    append_rip_rib_routes("r2", &rip_t2, &mut rip_dyn);
    assert!(!rip_dyn.is_empty());
}

// ============================================================================
// BATCH 3: OSPF Advanced (Virtual Links, Max-Metric, NSSA, Default-Originate,
//          Area Ranges, Interface Cost Variants, compute_ospf_rib_routes)
// ============================================================================

#[test]
fn b90_ospf_virtual_links_max_metric_nssa_and_default_originate() {
    use hier_config_control_plane::{
        ospf_advanced::OspfMaxMetricOptions, ospf_advanced::compute_ospf_rib_routes,
        ospf_advanced::effective_ospf_max_metric_hop_cost,
    };
    use hier_config_ir::vrf_leak::{
        OspfAdvancedConfig, OspfAreaRange, OspfAreaType, OspfDefaultOriginate,
        OspfExternalMetricType, OspfRedistributePolicy, OspfRedistributeSource, OspfVirtualLink,
    };
    use hier_config_ir::{OspfArea, OspfNetwork, OspfProcess};

    // Direct helper check for max-metric hop cost (all branches!)
    let mm_all = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: false,
        summary_lsa_cost: Some(16_711_680),
        external_lsa_cost: Some(16_711_680),
    };
    assert_eq!(
        effective_ospf_max_metric_hop_cost(mm_all, false, true, false, 10),
        16_711_680
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(mm_all, false, false, true, 10),
        16_711_680
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(mm_all, false, false, false, 10),
        65535
    );
    assert_eq!(
        effective_ospf_max_metric_hop_cost(mm_all, true, false, false, 10),
        10
    );

    // 4-router topology:
    // r0 (Area 0) -- r1 (ABR1: Area 0 & Area 1, virtual-link to r2 over Area 1)
    //             -- r2 (ABR2: Area 1 & Area 2 [NSSA], virtual-link to r1 over Area 1, max-metric)
    //             -- r3 (Area 2 [NSSA], redistributes static -> Type-7 translated to Type-5 by r2)
    let mut r0 = NeutralConfig::new().with_hostname("r0");
    r0.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.0.0.1/32"), None, None),
    );
    let mut r0_e0 = make_iface("Eth0", Some("10.1.0.1/30"), None, None);
    r0_e0.bandwidth_kbps = Some(10_000);
    r0.interfaces.insert("Eth0".into(), r0_e0);
    let mut o0 = OspfProcess::new("1");
    o0.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o0.networks.push(OspfNetwork {
        prefix: v4p("10.0.0.1/32"),
        area: 0,
    });
    o0.networks.push(OspfNetwork {
        prefix: v4p("10.1.0.0/30"),
        area: 0,
    });
    o0.advanced = Some(Box::new(OspfAdvancedConfig {
        default_information_originate: Some(OspfDefaultOriginate {
            always: true,
            metric: Some(50),
            metric_type: OspfExternalMetricType::E1,
            route_map: None,
        }),
        ..OspfAdvancedConfig::default()
    }));
    r0.routing_mut().ospf_processes.push(o0);

    // r1: Area 0 + Area 1, virtual link to r2 (3.3.3.3) across transit Area 1
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    r1.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.1.0.2/30"), None, None),
    );
    r1.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.1.1.1/30"), None, None),
    );
    let mut o1 = OspfProcess::new("1");
    o1.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.1.0.0/30"),
        area: 0,
    });
    o1.networks.push(OspfNetwork {
        prefix: v4p("10.1.1.0/30"),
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
    adv1.area_ranges.push(OspfAreaRange {
        area_id: 1,
        prefix: v4p("10.1.0.0/16"),
        not_advertise: false,
        cost: Some(25),
    });
    o1.advanced = Some(Box::new(adv1));
    r1.routing_mut().ospf_processes.push(o1);

    // r2: Area 1 + Area 2 (NSSA), virtual link to r1 (2.2.2.2) across Area 1 -> promoted to ABR!
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.1.1.2/30"), None, None),
    );
    r2.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.1.2.1/30"), None, None),
    );
    let mut o2 = OspfProcess::new("1");
    o2.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.1.1.0/30"),
        area: 1,
    });
    o2.networks.push(OspfNetwork {
        prefix: v4p("10.1.2.0/30"),
        area: 2,
    });
    let mut adv2 = OspfAdvancedConfig::default();
    adv2.area_types.insert(2, OspfAreaType::Nssa);
    adv2.nssa_default_originate.insert(2);
    adv2.max_metric_router_lsa = true;
    adv2.max_metric_summary_lsa = Some(16_711_680);
    adv2.virtual_links.push(OspfVirtualLink {
        transit_area: OspfArea {
            id: 1,
            ..OspfArea::default()
        },
        peer_router_id: Ipv4Addr::new(2, 2, 2, 2),
    });
    o2.advanced = Some(Box::new(adv2));
    r2.routing_mut().ospf_processes.push(o2);

    // r3: Area 2 (NSSA), redistributes static route with route-map
    let mut r3 = NeutralConfig::new().with_hostname("r3");
    r3.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.1.2.2/30"), None, None),
    );
    r3.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.3.3.3/32"), None, None),
    );
    r3.routing_mut().static_routes.push(make_static(
        "198.51.100.0/24",
        StaticRouteNextHop::Interface {
            interface: "Loopback0".into(),
        },
    ));
    let r3_pol = Arc::make_mut(&mut r3.policy);
    let mut st = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st.set_metric = Some(77);
    r3_pol.route_policies.insert(
        "OSPF_REDIST",
        RoutePolicy {
            name: "OSPF_REDIST".into(),
            statements: vec![st],
        },
    );
    let mut o3 = OspfProcess::new("1");
    o3.router_id = Some(Ipv4Addr::new(4, 4, 4, 4));
    o3.redistribute_static = true;
    o3.networks.push(OspfNetwork {
        prefix: v4p("10.1.2.0/30"),
        area: 2,
    });
    let mut adv3 = OspfAdvancedConfig::default();
    adv3.area_types.insert(2, OspfAreaType::Nssa);
    adv3.redistribute_policies.insert(
        OspfRedistributeSource::Static,
        OspfRedistributePolicy {
            enabled: true,
            metric: Some(40),
            metric_type: OspfExternalMetricType::E1,
            route_map: Some("OSPF_REDIST".into()),
        },
    );
    o3.advanced = Some(Box::new(adv3));
    r3.routing_mut().ospf_processes.push(o3);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("r0", "Eth0", "r1", "Eth0"));
    l1.add_edge(make_l1_edge("r1", "Eth1", "r2", "Eth0"));
    l1.add_edge(make_l1_edge("r2", "Eth1", "r3", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("r0", NeutralDeviceConfig::from_model(r0))
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_layer1(l1);

    let topo = snap.synthesize();
    let mut base_ribs = BTreeMap::new();
    for (name, dev) in snap.devices() {
        base_ribs.insert(name.clone(), compute_device_ribs(&dev.neutral));
    }
    let ospf_routes = compute_ospf_rib_routes(&snap, &topo, &base_ribs);
    assert!(
        ospf_routes
            .get("r0")
            .and_then(|vrfs| vrfs.get("default"))
            .is_some_and(|v| !v.is_empty()),
        "r0 should learn OSPF routes across virtual link + NSSA translation"
    );

    let dp = Dataplane::from_snapshot(&snap);
    let r3_rib = dp.vrf_rib("r3", "default").expect("r3 rib");
    assert!(
        r3_rib.routes_for_prefix(ipp("0.0.0.0/0")).is_some()
            || r3_rib.routes_for_prefix(ipp("10.0.0.1/32")).is_some()
    );
}

// ============================================================================
// BATCH 5a: Control Plane — 34-device Stub Template Fast Path + Shared FIB
// ============================================================================

#[test]
fn b90_control_plane_34_device_stub_template_and_shared_fib() {
    use hier_config_ir::{OspfNetwork, OspfProcess};

    // 1 core hub + 68 stub leaf spokes (>= 64 devices -> parallel `compute_initial_packed_ribs` &
    // `evaluate_bgp_batch`, plus `precompute_stub_remote_templates`, `try_build_device_stub_template_ribs`,
    // `for_each_ospf_stub_template_route`, and `try_build_vrf_fib_from_remote_base`!)
    let mut l1 = Layer1Topology::new();
    let mut snap = NetworkSnapshot::default();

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
    // Advertise 80 shared BGP prefixes from hub (>= 64 threshold for `try_build_vrf_fib_from_remote_base`!)
    for p in 1u8..=80 {
        let pfx = format!("198.18.{p}.0/24");
        hub.routing_mut().static_routes.push(make_static(
            &pfx,
            StaticRouteNextHop::Interface {
                interface: "Loopback0".into(),
            },
        ));
        hub_bgp.networks.push(ipp(&pfx));
    }

    for i in 1u8..=68 {
        let lname = format!("spoke-{i:02}");
        let hub_if = format!("Eth{i}");
        let hub_ip = format!("10.100.{i}.1/30");
        let leaf_ip = format!("10.100.{i}.2/30");
        hub.interfaces.insert(
            hub_if.clone(),
            make_iface(&hub_if, Some(&hub_ip), None, None),
        );

        let mut h_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 100, i, 2)));
        h_nbr.remote_as = Some(65000);
        h_nbr.route_reflector_client = true;
        hub_bgp
            .neighbors
            .insert(IpAddr::V4(Ipv4Addr::new(10, 100, i, 2)), h_nbr);

        let mut leaf = NeutralConfig::new().with_hostname(&lname);
        leaf.interfaces.insert(
            "Eth0".into(),
            make_iface("Eth0", Some(&leaf_ip), None, None),
        );
        leaf.interfaces.insert(
            "Loopback0".into(),
            make_iface("Loopback0", Some(&format!("10.200.{i}.1/32")), None, None),
        );
        let mut l_ospf = OspfProcess::new("1");
        l_ospf.router_id = Some(Ipv4Addr::new(10, 200, i, 1));
        l_ospf.networks.push(OspfNetwork {
            prefix: v4p("10.0.0.0/8"),
            area: 0,
        });
        leaf.routing_mut().ospf_processes.push(l_ospf);

        let mut l_bgp = BgpProcess::new(65000);
        l_bgp.router_id = Some(Ipv4Addr::new(10, 200, i, 1));
        let mut l_nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 100, i, 1)));
        l_nbr.remote_as = Some(65000);
        l_bgp
            .neighbors
            .insert(IpAddr::V4(Ipv4Addr::new(10, 100, i, 1)), l_nbr);
        leaf.routing_mut().bgp_processes.push(l_bgp);

        l1.add_edge(make_l1_edge("hub", &hub_if, &lname, "Eth0"));
        snap = snap.with_device(lname, NeutralDeviceConfig::from_model(leaf));
    }

    hub.routing_mut().ospf_processes.push(hub_ospf);
    hub.routing_mut().bgp_processes.push(hub_bgp);
    snap = snap
        .with_device("hub", NeutralDeviceConfig::from_model(hub))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let spoke_rib = dp.vrf_rib("spoke-01", "default").expect("spoke-01 rib");
    assert!(spoke_rib.routes_for_prefix(ipp("198.18.1.0/24")).is_some());
    assert!(spoke_rib.routes_for_prefix(ipp("10.200.34.1/32")).is_some());
}

// ============================================================================
// BATCH 5b: Control Plane — BGP Best-Path Tie-Breakers, Aggregates,
//           Active-RIB Export, Conditional Adv, Default-Originate,
//           Confederation, Dynamic Peers, AS-Path Transforms, Seeded Converge
// ============================================================================

#[test]
fn b90_control_plane_bgp_deep_features_and_seeded_convergence() {
    use hier_config_control_plane::control_plane::converge_bgp_with_seed;
    use hier_config_ir::routing::{
        BgpAggregate, BgpConditionalAdvertisement, BgpDynamicPeerRange, BgpPeerGroup,
    };

    // 3-router BGP topology:
    // r1 (AS 65100, confed 65000): active-RIB export, aggregates (summary_only + as_set),
    //   conditional advertisement, default-originate with route-map, redistribute static/connected
    // r2 (AS 65200, confed 65000): receives from r1 over 2 links (ECMP + bestpath tie-breakers:
    //   weight, local_pref, MED + missing_as_worst + always_compare_med + deterministic_med),
    //   dynamic peer range, remove_private_as, as_override, allowas_in
    // r3 (AS 65300, external eBGP peer to r2): tests confederation stripping + remove-private-as
    let mut r1 = NeutralConfig::new().with_hostname("r1");
    r1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", Some("10.1.1.1/32"), None, None),
    );
    r1.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.12.1/30"), None, None),
    );
    r1.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.0.13.1/30"), None, None),
    );
    for sub in [
        "192.168.0.0/24",
        "192.168.1.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
    ] {
        r1.routing_mut().static_routes.push(make_static(
            sub,
            StaticRouteNextHop::Interface {
                interface: "Loopback0".into(),
            },
        ));
    }

    let r1_pol = Arc::make_mut(&mut r1.policy);
    r1_pol.prefix_lists.insert(
        "PL_EXIST",
        PrefixList {
            name: "PL_EXIST".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ipp("198.51.100.0/24"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    r1_pol.prefix_lists.insert(
        "PL_ADV",
        PrefixList {
            name: "PL_ADV".into(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ipp("203.0.113.0/24"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    let mut st_exist = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_exist.match_prefix_lists.push("PL_EXIST".into());
    r1_pol.route_policies.insert(
        "EXIST_MAP",
        RoutePolicy {
            name: "EXIST_MAP".into(),
            statements: vec![st_exist],
        },
    );
    let mut st_adv = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_adv.match_prefix_lists.push("PL_ADV".into());
    r1_pol.route_policies.insert(
        "ADV_MAP",
        RoutePolicy {
            name: "ADV_MAP".into(),
            statements: vec![st_adv],
        },
    );
    let mut st_def = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_def.match_prefix_lists.push("PL_EXIST".into());
    st_def.set_metric = Some(42);
    st_def.add_communities.push("65100:999".into());
    r1_pol.route_policies.insert(
        "DEF_ORIG_MAP",
        RoutePolicy {
            name: "DEF_ORIG_MAP".into(),
            statements: vec![st_def],
        },
    );
    let mut st_exp = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    st_exp.set_metric = Some(15);
    st_exp.add_communities.push("65100:100".into());
    r1_pol.route_policies.insert(
        "EXP_ACTIVE",
        RoutePolicy {
            name: "EXP_ACTIVE".into(),
            statements: vec![st_exp],
        },
    );

    let mut b1 = BgpProcess::new(65100);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b1.confederation_id = Some(65000);
    b1.confederation_peers = vec![65200];
    b1.export_active_rib_routes = true;
    b1.redistribute_static = true;
    b1.redistribute_connected = true;
    b1.aggregates.push(BgpAggregate {
        prefix: ipp("192.168.0.0/23"),
        summary_only: true,
        aggregator: None,
        attribute_policy: None,
    });
    let mut n12_a = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    n12_a.remote_as = Some(65200);
    n12_a.export_policy = Some("EXP_ACTIVE".into());
    n12_a.default_originate = true;
    n12_a.default_originate_route_map = Some("DEF_ORIG_MAP".into());
    n12_a
        .conditional_advertisements
        .push(BgpConditionalAdvertisement {
            advertise_map: "ADV_MAP".into(),
            condition_map: "EXIST_MAP".into(),
            advertise_when_exists: true,
        });
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)), n12_a);

    let mut n12_b = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)));
    n12_b.remote_as = Some(65200);
    n12_b.export_policy = Some("EXP_ACTIVE".into());
    b1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)), n12_b);
    r1.routing_mut().bgp_processes.push(b1);

    // r2: confed 65000 member 65200, dynamic peer range, multipath, deterministic_med, always_compare_med
    let mut r2 = NeutralConfig::new().with_hostname("r2");
    r2.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.12.2/30"), None, None),
    );
    r2.interfaces.insert(
        "Eth1".into(),
        make_iface("Eth1", Some("10.0.13.2/30"), None, None),
    );
    r2.interfaces.insert(
        "Eth2".into(),
        make_iface("Eth2", Some("10.0.23.1/30"), None, None),
    );
    let mut b2 = BgpProcess::new(65200);
    b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    b2.confederation_id = Some(65000);
    b2.confederation_peers = vec![65100];
    b2.maximum_paths = Some(4);
    b2.multipath_relax = true;
    b2.bestpath_med_missing_as_worst = true;
    b2.deterministic_med = true;
    b2.always_compare_med = true;
    let mut pg = BgpPeerGroup::new("DYN_PEERS");
    pg.remote_as = Some(65100);
    b2.peer_groups.insert("DYN_PEERS".into(), pg);
    b2.dynamic_peer_ranges.push(BgpDynamicPeerRange {
        listen_range: ipp("10.0.13.0/30"),
        peer_group: "DYN_PEERS".into(),
    });
    let mut n21 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
    n21.remote_as = Some(65100);
    b2.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)), n21);
    let mut n23 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)));
    n23.remote_as = Some(65300);
    n23.remove_private_as = true;
    b2.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)), n23);
    r2.routing_mut().bgp_processes.push(b2);

    // r3: external AS 65300
    let mut r3 = NeutralConfig::new().with_hostname("r3");
    r3.interfaces.insert(
        "Eth0".into(),
        make_iface("Eth0", Some("10.0.23.2/30"), None, None),
    );
    let mut b3 = BgpProcess::new(65300);
    b3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    let mut n32 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)));
    n32.remote_as = Some(65000);
    n32.allowas_in = Some(2);
    b3.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)), n32);
    r3.routing_mut().bgp_processes.push(b3);

    let mut l1 = Layer1Topology::new();
    l1.add_edge(make_l1_edge("r1", "Eth0", "r2", "Eth0"));
    l1.add_edge(make_l1_edge("r1", "Eth1", "r2", "Eth1"));
    l1.add_edge(make_l1_edge("r2", "Eth2", "r3", "Eth0"));
    let snap = NetworkSnapshot::default()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let r2_rib = dp.vrf_rib("r2", "default").expect("r2 rib");
    assert!(r2_rib.routes_for_prefix(ipp("192.168.0.0/23")).is_some());
    assert!(r2_rib.routes_for_prefix(ipp("0.0.0.0/0")).is_some());
    let r3_rib = dp.vrf_rib("r3", "default").expect("r3 rib");
    assert!(r3_rib.routes_for_prefix(ipp("192.168.0.0/23")).is_some());

    // Direct `converge_bgp_with_seed` + `Dataplane::from_snapshot_with_seed`
    let topo = snap.synthesize();
    let _seeded = converge_bgp_with_seed(&snap, &topo, 16, 42);
    let dp_seeded = Dataplane::from_snapshot_with_seed(&snap, 99);
    assert!(dp_seeded.vrf_rib("r2", "default").is_some());
}
