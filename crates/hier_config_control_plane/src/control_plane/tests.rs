mod direct_rib_parity_tests {
    use super::super::engine::{
        EvaluatedDeviceRibs, MutableProtocolTables, converge_control_plane_with_tracks_and_opts,
        evaluate_device_iteration, pack_device_vrfs,
    };
    use super::super::*;
    use hier_config_ir::{
        BgpAggregate, Ipv6Prefix, NeutralDeviceConfig, NeutralInterface, OspfProcess,
        ResidualConfig, StaticRoute,
    };
    use hier_config_topology::NetworkSnapshot;

    fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
        IpPrefix::V4(v4_prefix(a, b, c, d, len))
    }

    fn v4_prefix(a: u8, b: u8, c: u8, d: u8, len: u8) -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix")
    }

    fn v6(addr: &str, len: u8) -> IpPrefix {
        IpPrefix::V6(Ipv6Prefix::new(addr.parse().expect("v6"), len).expect("valid v6 prefix"))
    }

    fn make_iface(name: &str, ips: Vec<Ipv4Prefix>) -> NeutralInterface {
        let mut iface = NeutralInterface::new(name);
        iface.enabled = None;
        iface.l3_mut().ipv4_addresses = ips;
        iface
    }

    fn add_iface(cfg: &mut NeutralConfig, name: &str, cidr: &str) {
        cfg.interfaces.insert(
            name.into(),
            make_iface(name, vec![cidr.parse().expect("valid ipv4")]),
        );
    }

    fn add_ifaces(cfg: &mut NeutralConfig, specs: &[(&str, &str)]) {
        for &(name, cidr) in specs {
            add_iface(cfg, name, cidr);
        }
    }

    fn add_ospf(cfg: &mut NeutralConfig, rid: Ipv4Addr, areas: &[(&str, u32)], passive: &[&str]) {
        let mut ospf = OspfProcess::new("1");
        ospf.router_id = Some(rid);
        for &(name, area) in areas {
            ospf.interface_areas.insert(name.into(), area);
        }
        for &name in passive {
            ospf.passive_interfaces.insert(name.into());
        }
        cfg.routing_mut().ospf_processes.push(ospf);
    }

    fn make_static(
        prefix: IpPrefix,
        next_hop: StaticRouteNextHop,
        admin_distance: Option<u8>,
        tag: Option<u32>,
    ) -> StaticRoute {
        StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix,
            next_hop,
            admin_distance,
            tag,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_bgp_route(
        prefix: IpPrefix,
        nh: Ipv4Addr,
        is_ebgp: bool,
        as_path: Vec<u32>,
        med: u32,
        tag: Option<u32>,
        origin_router_id: Ipv4Addr,
        locally_originated: bool,
    ) -> BgpRoute {
        BgpRoute {
            prefix,
            next_hop: IpAddr::V4(nh),
            is_ebgp,
            weight: if locally_originated {
                LOCAL_BGP_WEIGHT
            } else {
                0
            },
            local_preference: 100,
            as_path,
            confed_as_path: Vec::new(),
            origin: BgpOrigin::Igp,
            med,
            communities: BTreeSet::new(),
            tag,
            origin_router_id,
            peer_ip: IpAddr::V4(nh),
            locally_originated,
            aggregator: None,
            color: None,
            color2: None,
        }
    }

    fn assert_direct_matches_ref(
        direct_vrfs: BTreeMap<String, DirectVrfRib>,
        ref_vrf_ribs: &BTreeMap<String, VrfRib>,
        seed_arena: RouteArena,
    ) {
        let (mut ref_arena, mut ref_cache) = (seed_arena.clone(), SharedRibCache::new());
        let ref_packed = pack_device_vrfs(ref_vrf_ribs, &mut ref_arena, &mut ref_cache);
        let (mut direct_arena, mut direct_cache) = (seed_arena, SharedRibCache::new());
        let direct_packed =
            pack_device_direct_vrfs_opt(direct_vrfs, &mut direct_arena, Some(&mut direct_cache));
        assert_eq!(direct_packed, ref_packed);
        for (vrf, expected_rib) in ref_vrf_ribs {
            assert_eq!(direct_packed[vrf].to_vrf_rib(&direct_arena), *expected_rib);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn direct_packed_vrf_rib_matches_from_vrf_rib_bit_for_bit() {
        // 2-router ECMP topology: r1 --(2 OSPF links)-- r2 (ABR Area 0 + Area 1).
        let mut r1 = NeutralConfig::default();
        add_ifaces(
            &mut r1,
            &[
                ("Loopback0", "1.1.1.1/32"),
                ("Ethernet1", "10.0.12.1/30"),
                ("Ethernet2", "10.0.13.1/30"),
            ],
        );
        add_ospf(
            &mut r1,
            Ipv4Addr::new(1, 1, 1, 1),
            &[("Loopback0", 0), ("Ethernet1", 0), ("Ethernet2", 0)],
            &["Loopback0"],
        );
        r1.routing_mut().static_routes.extend([
            make_static(
                v4(198, 51, 100, 0, 24),
                StaticRouteNextHop::Interface {
                    interface: "Ethernet1".into(),
                },
                None,
                Some(42),
            ),
            make_static(
                v4(198, 51, 101, 0, 24),
                StaticRouteNextHop::InterfaceAndIp {
                    interface: "Ethernet2".into(),
                    address: IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)),
                },
                Some(5),
                None,
            ),
            make_static(
                v4(198, 51, 102, 0, 24),
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
                },
                None,
                None,
            ),
            make_static(
                v4(198, 51, 103, 0, 24),
                StaticRouteNextHop::Discard,
                None,
                Some(99),
            ),
            make_static(
                v4(203, 0, 113, 0, 24),
                StaticRouteNextHop::Discard,
                Some(210),
                None,
            ),
        ]);
        let mut bgp_r1 = BgpProcess::new(65001);
        bgp_r1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        bgp_r1.aggregates.push(BgpAggregate {
            prefix: v4(172, 16, 0, 0, 16),
            summary_only: false,
            aggregator: None,
            attribute_policy: None,
        });
        r1.routing_mut().bgp_processes.push(bgp_r1);

        let mut r2 = NeutralConfig::default();
        add_ifaces(
            &mut r2,
            &[
                ("Loopback0", "2.2.2.2/32"),
                ("Ethernet1", "10.0.12.2/30"),
                ("Ethernet2", "10.0.13.2/30"),
                ("Loopback1", "10.20.0.0/24"),
            ],
        );
        add_ospf(
            &mut r2,
            Ipv4Addr::new(2, 2, 2, 2),
            &[
                ("Loopback0", 0),
                ("Ethernet1", 0),
                ("Ethernet2", 0),
                ("Loopback1", 1),
            ],
            &["Loopback0", "Loopback1"],
        );

        let snapshot = NetworkSnapshot::new()
            .with_device(
                "r1",
                NeutralDeviceConfig::new(r1.clone(), ResidualConfig::default()),
            )
            .with_device(
                "r2",
                NeutralDeviceConfig::new(r2, ResidualConfig::default()),
            );
        let topology = snapshot.synthesize();
        let ospf_ctx = OspfContext::build(&snapshot, &topology);
        let mut ospf_state = OspfState::empty(&ospf_ctx);
        crate::ospf_advanced::step_ospf_state_in_place(
            1,
            16,
            &ospf_ctx,
            &snapshot,
            &BTreeMap::new(),
            &mut ospf_state,
            None,
        );

        // Seed BGP tables for r1: eBGP ECMP, iBGP recursive via 2.2.2.2, and local aggregate 172.16.0.0/16
        let mut seed_arena = RouteArena::new();
        let ebgp_1 = make_bgp_route(
            v4(192, 0, 2, 0, 24),
            Ipv4Addr::new(10, 0, 12, 2),
            true,
            vec![65002],
            10,
            Some(7),
            Ipv4Addr::new(2, 2, 2, 2),
            false,
        );
        let ebgp_2 = BgpRoute {
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)),
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)),
            ..ebgp_1.clone()
        };
        let ibgp_route = make_bgp_route(
            v4(203, 0, 113, 0, 24),
            Ipv4Addr::new(2, 2, 2, 2),
            false,
            vec![65003],
            50,
            None,
            Ipv4Addr::new(2, 2, 2, 2),
            false,
        );
        let agg_route = make_bgp_route(
            v4(172, 16, 0, 0, 16),
            Ipv4Addr::new(1, 1, 1, 1),
            false,
            Vec::new(),
            0,
            None,
            Ipv4Addr::new(1, 1, 1, 1),
            true,
        );
        let loc_map = BTreeMap::from([
            (ebgp_1.prefix, ebgp_1.clone()),
            (ibgp_route.prefix, ibgp_route),
            (agg_route.prefix, agg_route),
        ]);
        let mp_map = BTreeMap::from([(ebgp_1.prefix, vec![ebgp_1, ebgp_2])]);

        let mut tables = MutableProtocolTables {
            ospf_state: Some(ospf_state),
            ..Default::default()
        };
        bgp_table_insert(
            &mut tables.bgp_tables,
            "r1".into(),
            DEFAULT_VRF.into(),
            PackedBgpTable::from_bgp_loc_rib(&loc_map, &mut seed_arena),
        );
        bgp_table_insert(
            &mut tables.bgp_multipath_overrides,
            "r1".into(),
            DEFAULT_VRF.into(),
            PackedBgpTable::from_bgp_multi_rib(&mp_map, &mut seed_arena),
        );

        // Verify initial Connected+Static DirectVrfRib matches compute_device_ribs_with_tracks bit-for-bit!
        let init_ref_ribs = compute_device_ribs_with_tracks(&r1, &TrackEvaluator::new());
        assert_direct_matches_ref(
            build_initial_device_direct_ribs(&r1),
            &init_ref_ribs,
            RouteArena::new(),
        );

        // Reference path vs Direct path:
        let dyn_routes = collect_dynamic_rib_routes(
            "r1",
            &r1,
            None,
            Some(&ospf_ctx),
            tables.ospf_state.as_ref(),
            &tables.isis_tables,
            &tables.bgp_tables,
            &tables.bgp_multipath_overrides,
            &seed_arena,
        );
        let ref_vrf_ribs =
            compute_device_ribs_with_dynamic_and_tracks(&r1, dyn_routes, &TrackEvaluator::new());
        let flags = ActiveProtocolFlags::detect(&snapshot);
        let empty_changed = DenseBitSet::new(0);
        let iter_tables = IterationTables::from_tables(
            1,
            None,
            None,
            &empty_changed,
            &empty_changed,
            Some(&ospf_ctx),
            &tables,
        );
        let direct_vrfs =
            build_device_direct_ribs("r1", &r1, &flags, &iter_tables, None, &seed_arena);
        assert_direct_matches_ref(direct_vrfs, &ref_vrf_ribs, seed_arena);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn evaluate_device_iteration_uses_direct_rib_for_eigrp_isis_rip_v6_and_matches_fallback() {
        use crate::eigrp_rip::{EigrpRouteEntry, RipRouteEntry};
        use crate::ipv6_routing::Ospfv3RouteEntry;
        use crate::isis::IsisRoute;
        use hier_config_ir::{EigrpProcess, IsisLevel, IsisProcess, Ospfv3Process, RipProcess};

        let mut r1 = NeutralConfig::default();
        for (name, v4_p, v6_s) in [
            ("Ethernet1", v4_prefix(10, 0, 12, 1, 30), "2001:db8:12::1"),
            ("Ethernet2", v4_prefix(10, 0, 13, 1, 30), "2001:db8:13::1"),
        ] {
            let mut iface = make_iface(name, vec![v4_p]);
            iface
                .l3_mut()
                .ipv6_addresses
                .push(Ipv6Prefix::new(v6_s.parse().expect("v6"), 64).expect("valid v6 prefix"));
            r1.interfaces.insert(name.into(), iface);
        }
        r1.routing_mut()
            .eigrp_processes
            .push(EigrpProcess::new(100));
        r1.routing_mut()
            .isis_processes
            .push(IsisProcess::new("CORE"));
        r1.routing_mut().rip_processes.push(RipProcess::default());
        r1.routing_mut()
            .ospfv3_processes
            .push(Ospfv3Process::new("1"));
        let mut bgp = BgpProcess::new(65001);
        bgp.ipv6_unicast = Some(hier_config_ir::BgpIpv6UnicastConfig {
            redistribute_connected: true,
            ..Default::default()
        });
        r1.routing_mut().bgp_processes.push(bgp);

        let snapshot = NetworkSnapshot::new().with_device(
            "r1",
            NeutralDeviceConfig::new(r1.clone(), ResidualConfig::default()),
        );
        let flags = ActiveProtocolFlags::detect(&snapshot);

        let mk_eigrp =
            |prefix, is_external, ad, delay, metric, nh: Option<(&str, Ipv4Addr, &str)>| {
                EigrpRouteEntry {
                    prefix,
                    is_external,
                    admin_distance: ad,
                    min_bw_kbps: 100_000,
                    total_delay_tens_usec: delay,
                    metric,
                    egress_iface: nh.map(|(i, _, _)| i.into()),
                    next_hop_ip: nh.map(|(_, ip, _)| IpAddr::V4(ip)),
                    advertiser_node: nh.map(|(_, _, n)| n.into()),
                }
            };
        let mk_isis = |prefix, level, metric, iface: &str, ip| IsisRoute {
            prefix,
            level,
            metric,
            next_hop: RibNextHop::InterfaceAndIp {
                interface: iface.into(),
                address: IpAddr::V4(ip),
            },
            locally_originated: false,
        };

        let mut tables = MutableProtocolTables::default();
        let key = ("r1".to_string(), DEFAULT_VRF.to_string());
        tables.eigrp_tables.insert(
            key.clone(),
            BTreeMap::from([
                (
                    (100, v4(10, 0, 12, 0, 30)),
                    vec![mk_eigrp(v4(10, 0, 12, 0, 30), false, 90, 10, 28160, None)],
                ),
                (
                    (100, v4(10, 50, 0, 0, 24)),
                    vec![
                        mk_eigrp(
                            v4(10, 50, 0, 0, 24),
                            false,
                            90,
                            20,
                            30720,
                            Some(("Ethernet1", Ipv4Addr::new(10, 0, 12, 2), "r2")),
                        ),
                        mk_eigrp(
                            v4(10, 50, 0, 0, 24),
                            false,
                            90,
                            20,
                            30720,
                            Some(("Ethernet2", Ipv4Addr::new(10, 0, 13, 2), "r3")),
                        ),
                    ],
                ),
                (
                    (100, v4(10, 51, 0, 0, 24)),
                    vec![mk_eigrp(
                        v4(10, 51, 0, 0, 24),
                        true,
                        170,
                        20,
                        51200,
                        Some(("Ethernet1", Ipv4Addr::new(10, 0, 12, 2), "r2")),
                    )],
                ),
            ]),
        );
        tables.isis_tables.insert(
            key.clone(),
            BTreeMap::from([
                (
                    (v4(10, 60, 0, 0, 24), IsisLevel::Level2),
                    vec![mk_isis(
                        v4(10, 60, 0, 0, 24),
                        IsisLevel::Level2,
                        5,
                        "Ethernet1",
                        Ipv4Addr::new(10, 0, 12, 2),
                    )],
                ),
                (
                    (v4(10, 60, 0, 0, 24), IsisLevel::Level1),
                    vec![mk_isis(
                        v4(10, 60, 0, 0, 24),
                        IsisLevel::Level1,
                        20,
                        "Ethernet2",
                        Ipv4Addr::new(10, 0, 13, 2),
                    )],
                ),
            ]),
        );
        tables.rip_tables.insert(
            key.clone(),
            BTreeMap::from([(
                v4(10, 70, 0, 0, 24),
                vec![RipRouteEntry {
                    prefix: v4(10, 70, 0, 0, 24),
                    admin_distance: 120,
                    hops: 2,
                    egress_iface: Some("Ethernet1".into()),
                    next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2))),
                    advertiser_node: Some("r2".into()),
                }],
            )]),
        );
        let v6_peer_lo = v6("2001:db8:ff::2", 128);
        tables.ospfv3_tables.insert(
            key.clone(),
            BTreeMap::from([(
                v6_peer_lo,
                vec![Ospfv3RouteEntry {
                    prefix: v6_peer_lo,
                    protocol: RouteProtocol::Ospf,
                    cost: 10,
                    forwarder_cost: 0,
                    next_hop: RibNextHop::InterfaceAndIp {
                        interface: "Ethernet1".into(),
                        address: IpAddr::V6("fe80::2".parse().expect("ll")),
                    },
                }],
            )]),
        );
        let mut arena = RouteArena::new();
        let v6_bgp_pfx = v6("2001:db8:200::", 48);
        let v6_bgp_loc = BTreeMap::from([(
            v6_bgp_pfx,
            BgpRoute {
                prefix: v6_bgp_pfx,
                next_hop: IpAddr::V6("2001:db8:ff::2".parse().expect("v6")),
                is_ebgp: false,
                weight: 0,
                local_preference: 100,
                as_path: vec![65002],
                confed_as_path: Vec::new(),
                origin: BgpOrigin::Igp,
                med: 15,
                communities: BTreeSet::new(),
                tag: Some(33),
                aggregator: None,
                color: None,
                color2: None,
                origin_router_id: Ipv4Addr::new(2, 2, 2, 2),
                peer_ip: IpAddr::V6("2001:db8:ff::2".parse().expect("v6")),
                locally_originated: false,
            },
        )]);
        bgp_table_insert(
            &mut tables.bgp_tables,
            key.0,
            key.1,
            PackedBgpTable::from_bgp_loc_rib(&v6_bgp_loc, &mut arena),
        );

        let topo = snapshot.synthesize();
        let interner = crate::DataplaneInterner::from_parts(&snapshot, &topo, &BTreeMap::new());
        let mut changed_devs = DenseBitSet::new(interner.node_count());
        if let Some(nid) = interner.node_id("r1") {
            changed_devs.insert(nid.0 as usize);
        }
        let empty_dirty = DenseBitSet::new(interner.node_count());
        let iter_tables = IterationTables::from_tables(
            1,
            None,
            Some(&interner),
            &changed_devs,
            &empty_dirty,
            None,
            &tables,
        );
        let r1_dev = hier_config_ir::DeviceConfig::from_model(r1);
        let outcome = evaluate_device_iteration(
            "r1",
            &r1_dev,
            &flags,
            &TrackEvaluator::new(),
            &iter_tables,
            &BTreeMap::new(),
            &arena,
            &FxHashMap::default(),
            false,
        );
        let EvaluatedDeviceRibs::Direct(direct_vrfs) = outcome.updated_ribs else {
            panic!(
                "expected DirectVrfRib path for multi-protocol EIGRP/IS-IS/RIP/OSPFv3/BGPv6 device"
            );
        };

        // Compare bit-for-bit against Fallback VrfRib path!
        let mut dyn_routes = collect_dynamic_rib_routes(
            "r1",
            &r1_dev.neutral,
            None,
            None,
            None,
            &tables.isis_tables,
            &tables.bgp_tables,
            &tables.bgp_multipath_overrides,
            &arena,
        );
        append_eigrp_rib_routes("r1", &tables.eigrp_tables, &mut dyn_routes);
        append_rip_rib_routes("r1", &tables.rip_tables, &mut dyn_routes);
        append_ospfv3_rib_routes("r1", &tables.ospfv3_tables, &mut dyn_routes);
        let ref_vrf_ribs = compute_device_ribs_with_dynamic_and_tracks(
            &r1_dev.neutral,
            dyn_routes,
            &TrackEvaluator::new(),
        );
        assert_direct_matches_ref(direct_vrfs, &ref_vrf_ribs, RouteArena::new());
    }

    fn add_bgp_nbr(bgp: &mut BgpProcess, peer: Ipv4Addr, remote_as: u32) -> &mut BgpNeighbor {
        let mut nbr = BgpNeighbor::new(IpAddr::V4(peer));
        nbr.remote_as = Some(remote_as);
        bgp.neighbors.entry(nbr.peer_ip).or_insert(nbr)
    }

    fn insert_permit_policy(
        cfg: &mut NeutralConfig,
        name: &str,
        configure: impl FnOnce(&mut hier_config_ir::RoutePolicyStatement),
    ) {
        let mut stmt = hier_config_ir::RoutePolicyStatement::new(RoutePolicyAction::Permit);
        configure(&mut stmt);
        cfg.policy_mut().route_policies.insert_val(
            name,
            RoutePolicy {
                name: name.into(),
                statements: vec![stmt],
            },
        );
    }

    #[test]
    fn bgp_resolution_loop_rejects_self_recursive_ibgp_and_falls_back_to_ebgp() {
        // r1 (AS 65001): iBGP default-originate -> r2 (12.12.12.1)
        let mut r1 = NeutralConfig::new();
        add_iface(&mut r1, "Ethernet1/2", "12.12.12.2/30");
        add_iface(&mut r1, "Loopback0", "1.1.1.1/32");
        let mut r1_bgp = BgpProcess::new(65001);
        r1_bgp.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        add_bgp_nbr(&mut r1_bgp, Ipv4Addr::new(12, 12, 12, 1), 65001).default_originate = true;
        r1.routing_mut().bgp_processes.push(r1_bgp);

        // r2 (AS 65001): iBGP from r1 with IBGP_IN (set ip next-hop 5.5.5.5, local-pref 300),
        // eBGP from r3 (10.10.10.2).
        let mut r2 = NeutralConfig::new();
        add_iface(&mut r2, "Ethernet1/1", "10.10.10.1/30");
        add_iface(&mut r2, "Ethernet1/2", "12.12.12.1/30");
        add_iface(&mut r2, "Loopback0", "2.2.2.2/32");
        insert_permit_policy(&mut r2, "IBGP_IN", |s| {
            s.set_next_hop = Some(IpAddr::V4(Ipv4Addr::new(5, 5, 5, 5)));
            s.set_local_preference = Some(300);
        });
        let mut r2_bgp = BgpProcess::new(65001);
        r2_bgp.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        add_bgp_nbr(&mut r2_bgp, Ipv4Addr::new(12, 12, 12, 2), 65001).import_policy =
            Some("IBGP_IN".into());
        add_bgp_nbr(&mut r2_bgp, Ipv4Addr::new(10, 10, 10, 2), 65002);
        r2.routing_mut().bgp_processes.push(r2_bgp);

        // r3 (AS 65002): eBGP default-originate -> r2 (10.10.10.1)
        let mut r3 = NeutralConfig::new();
        add_iface(&mut r3, "Ethernet1/1", "10.10.10.2/30");
        add_iface(&mut r3, "Loopback0", "3.3.3.3/32");
        let mut r3_bgp = BgpProcess::new(65002);
        r3_bgp.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
        add_bgp_nbr(&mut r3_bgp, Ipv4Addr::new(10, 10, 10, 1), 65001).default_originate = true;
        r3.routing_mut().bgp_processes.push(r3_bgp);

        let snapshot = NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_model(r1))
            .with_device("r2", NeutralDeviceConfig::from_model(r2))
            .with_device("r3", NeutralDeviceConfig::from_model(r3));

        let topo = snapshot.synthesize();
        let out = converge_control_plane_with_tracks(
            &snapshot,
            &topo,
            MAX_CONTROL_PLANE_ITERATIONS,
            &TrackEvaluator::new(),
        );
        assert!(
            out.report.converged,
            "bgp-resolution-loop must converge without oscillating: {:?}",
            out.report
        );
        let default_pfx: IpPrefix = "0.0.0.0/0".parse().expect("valid default prefix");
        let r2_rib = out
            .packed_ribs
            .get("r2")
            .and_then(|vrfs| vrfs.get(DEFAULT_VRF))
            .map(|packed| packed.to_vrf_rib(&out.route_arena))
            .expect("r2 default VRF RIB");
        let r2_default = r2_rib
            .routes_for_prefix(default_pfx)
            .expect("r2 must install fallback eBGP default route");
        assert!(
            r2_default.iter().any(|r| r.protocol == RouteProtocol::Ebgp),
            "r2 must install eBGP 0.0.0.0/0 from r3 after rejecting self-recursive iBGP route, got: {r2_default:?}"
        );
        assert!(
            !r2_default.iter().any(|r| r.protocol == RouteProtocol::Ibgp),
            "r2 must NOT install self-recursive iBGP 0.0.0.0/0 via 5.5.5.5, got: {r2_default:?}"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn bgp_multihop_ring_export_cache_and_stub_deferral_bit_for_bit_parity() {
        let num_cores: u8 = 6;
        let stubs_per_core: u8 = 3;
        let mut snapshot = NetworkSnapshot::new();

        for c in 0..num_cores {
            let (next_c, prev_c) = ((c + 1) % num_cores, (c + num_cores - 1) % num_cores);
            let core_as = 65000 + u32::from(c);
            let mut cfg = NeutralConfig::new();
            let lo_ip = format!("10.255.0.{}/32", c + 1);
            add_iface(&mut cfg, "Loopback0", &lo_ip);
            add_iface(&mut cfg, "Ethernet1", &format!("10.10.{c}.1/30"));
            add_iface(&mut cfg, "Ethernet2", &format!("10.10.{prev_c}.2/30"));
            insert_permit_policy(&mut cfg, "RM_ENT_CORE", |s| {
                s.set_communities = vec!["65000:100".into(), format!("65000:{}", 10 + c)];
                s.set_local_preference = Some(150);
            });

            let mut bgp = BgpProcess::new(core_as);
            bgp.router_id = Some(Ipv4Addr::new(10, 255, 0, c + 1));
            bgp.networks.push(lo_ip.parse().expect("valid prefix"));
            add_bgp_nbr(
                &mut bgp,
                Ipv4Addr::new(10, 10, c, 2),
                65000 + u32::from(next_c),
            );
            add_bgp_nbr(
                &mut bgp,
                Ipv4Addr::new(10, 10, prev_c, 1),
                65000 + u32::from(prev_c),
            );

            for s in 0..stubs_per_core {
                let link_third = 100 + c * stubs_per_core + s;
                add_iface(
                    &mut cfg,
                    &format!("Ethernet{}", 10 + s),
                    &format!("10.20.{link_third}.1/30"),
                );
                let stub_as = 65100 + u32::from(c) * 10 + u32::from(s);
                add_bgp_nbr(&mut bgp, Ipv4Addr::new(10, 20, link_third, 2), stub_as)
                    .export_policy = Some("RM_ENT_CORE".into());

                let mut stub_cfg = NeutralConfig::new();
                let stub_lo = format!("10.200.{c}.{}/32", s + 1);
                add_iface(&mut stub_cfg, "Loopback0", &stub_lo);
                add_iface(
                    &mut stub_cfg,
                    "Ethernet1",
                    &format!("10.20.{link_third}.2/30"),
                );
                let mut stub_bgp = BgpProcess::new(stub_as);
                stub_bgp.router_id = Some(Ipv4Addr::new(10, 200, c, s + 1));
                stub_bgp
                    .networks
                    .push(stub_lo.parse().expect("valid prefix"));
                let nbr_core =
                    add_bgp_nbr(&mut stub_bgp, Ipv4Addr::new(10, 20, link_third, 1), core_as);
                if s == 0 {
                    insert_permit_policy(&mut stub_cfg, "RM_STUB_IN", |st| {
                        st.set_local_preference = Some(220);
                        st.set_metric = Some(42);
                    });
                    nbr_core.import_policy = Some("RM_STUB_IN".into());
                }
                stub_cfg.routing_mut().bgp_processes.push(stub_bgp);
                snapshot = snapshot.with_device(
                    format!("stub-{c}-{s}"),
                    NeutralDeviceConfig::from_model(stub_cfg),
                );
            }

            cfg.routing_mut().bgp_processes.push(bgp);
            snapshot =
                snapshot.with_device(format!("core-{c}"), NeutralDeviceConfig::from_model(cfg));
        }

        let topology = snapshot.synthesize();
        let flags = ActiveProtocolFlags::detect(&snapshot);
        let bctx = BgpPrecomputedContext::build(&snapshot, &topology, &flags);
        assert_eq!(
            bctx.processes.iter().filter(|p| p.is_pure_stub).count(),
            usize::from(num_cores) * usize::from(stubs_per_core),
            "every degree-1 stub must be classified as a pure stub"
        );
        assert_eq!(
            bctx.processes.iter().filter(|p| !p.is_pure_stub).count(),
            usize::from(num_cores),
            "every core ring router must be classified as non-stub"
        );
        assert_eq!(
            bctx.shared_export_specs.len(),
            usize::from(num_cores),
            "every core must register its shared RM_ENT_CORE export spec"
        );

        let tracks = TrackEvaluator::new();
        let fast_out = converge_control_plane_with_tracks_and_opts(
            &snapshot,
            &topology,
            MAX_CONTROL_PLANE_ITERATIONS,
            &tracks,
            true,
        );
        let direct_out = converge_control_plane_with_tracks_and_opts(
            &snapshot,
            &topology,
            MAX_CONTROL_PLANE_ITERATIONS,
            &tracks,
            false,
        );
        assert!(
            fast_out.report.converged,
            "fast path must converge: {:?}",
            fast_out.report
        );
        assert!(
            direct_out.report.converged,
            "direct path must converge: {:?}",
            direct_out.report
        );

        let bgp_loc = |out: &ControlPlaneOutput, dev: &str| {
            out.packed_bgp_loc
                .get(dev)
                .and_then(|m| m.get(DEFAULT_VRF))
                .map(|t| t.to_bgp_loc_rib(&out.route_arena))
        };
        let vrf_rib = |out: &ControlPlaneOutput, dev: &str| {
            out.packed_ribs
                .get(dev)
                .and_then(|m| m.get(DEFAULT_VRF))
                .map(|t| t.to_vrf_rib(&out.route_arena))
        };
        for device_name in snapshot.devices().keys() {
            assert_eq!(
                bgp_loc(&fast_out, device_name),
                bgp_loc(&direct_out, device_name),
                "BGP Loc-RIB mismatch on {device_name}"
            );
            assert_eq!(
                vrf_rib(&fast_out, device_name),
                vrf_rib(&direct_out, device_name),
                "VRF RIB mismatch on {device_name}"
            );
        }

        // Spot-check that remote prefixes, export communities, and stub import policies applied.
        let expected_total_loopbacks =
            usize::from(num_cores) + usize::from(num_cores) * usize::from(stubs_per_core);
        let remote_pfx: IpPrefix = "10.200.4.2/32".parse().expect("valid prefix");
        for (dev, expected_lp, expected_med) in [
            ("stub-0-0", 220, Some(42)),
            ("stub-0-1", DEFAULT_BGP_LOCAL_PREFERENCE, None),
        ] {
            let table = bgp_loc(&fast_out, dev).expect("stub BGP table");
            assert_eq!(table.len(), expected_total_loopbacks);
            let r = table.get(&remote_pfx).expect("remote stub loopback");
            assert!(r.communities.contains("65000:100"));
            assert!(r.communities.contains("65000:10"));
            assert_eq!(r.local_preference, expected_lp);
            if let Some(med) = expected_med {
                assert_eq!(r.med, med);
            }
        }
    }
}
