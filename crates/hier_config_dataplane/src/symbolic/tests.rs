use super::diff::{compile_partition_from_shared_relative, dst_ipv6_prefix};
use super::*;
use crate::fib::SharedFibCache;
use crate::rib::{RibNextHop, RibRoute, RouteProtocol, VrfRib};
use hier_config_ir::DEFAULT_VRF;
use hier_config_ir::{IpPrefix, Ipv4Prefix, Ipv6Prefix};

fn v4_pfx(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("v4 prefix"))
}

fn v6_pfx(s: &str, len: u8) -> IpPrefix {
    IpPrefix::V6(Ipv6Prefix::new(s.parse().expect("v6 addr"), len).expect("v6 prefix"))
}

fn route(prefix: IpPrefix, proto: RouteProtocol, next_hop: RibNextHop) -> RibRoute {
    RibRoute {
        prefix,
        protocol: proto,
        admin_distance: 1,
        metric: 0,
        next_hop,
        tag: None,
    }
}

fn assert_constrained_matches_full<F: SymbolicFamily>(
    arena: &mut BddArena,
    fib: &VrfFib,
    query: F::Prefix,
    expect_uniform: bool,
) {
    let query_bdd = F::encode_dst_prefix_bdd(arena, query).expect("query bdd");
    let (full_actions, full_no_route) =
        F::compile_full_bdd_partition(fib, arena).expect("full partition");
    let mut expected_actions: BTreeMap<FibAction, BddId> = BTreeMap::new();
    for (act, bdd) in full_actions {
        let restricted = arena.and(bdd, query_bdd).expect("and");
        if !restricted.is_false() {
            expected_actions.insert(act, restricted);
        }
    }
    let expected_no_route = arena.and(full_no_route, query_bdd).expect("and");

    let _caches = SymbolicCaches::new(arena, query_bdd).expect("caches");
    let nodes_before = arena.node_count();
    let plan = F::build_constrained_plan(arena, fib, query).expect("plan");

    let mut actual_actions: BTreeMap<FibAction, BddId> = BTreeMap::new();
    let actual_no_route = match plan {
        ConstrainedFibPlan::Uniform(actions) => {
            assert!(expect_uniform, "unexpected Uniform plan for {query:?}");
            assert_eq!(
                arena.node_count(),
                nodes_before,
                "Uniform plan must allocate zero BDD nodes"
            );
            if actions.is_empty() {
                query_bdd
            } else {
                for act in actions.iter() {
                    actual_actions.insert(act.clone(), query_bdd);
                }
                BddId::FALSE
            }
        }
        ConstrainedFibPlan::Partition(part) => {
            assert!(!expect_uniform, "expected Uniform plan for {query:?}");
            for (act, bdd) in &part.0 {
                let restricted = arena.and(*bdd, query_bdd).expect("and");
                if !restricted.is_false() {
                    actual_actions.insert(act.clone(), restricted);
                }
            }
            arena.and(part.1, query_bdd).expect("and")
        }
        ConstrainedFibPlan::FallbackFull => {
            panic!("unexpected FallbackFull for small test FIB");
        }
    };

    assert_eq!(actual_actions, expected_actions, "mismatch for {query:?}");
    assert_eq!(
        actual_no_route, expected_no_route,
        "no_route mismatch for {query:?}"
    );
}

#[test]
fn constrained_dst_prefix_matches_full_partition_with_and_without_overrides() {
    let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
    for (pfx, proto, nh) in [
        (
            v4_pfx(172, 16, 0, 0, 16),
            RouteProtocol::Ospf,
            RibNextHop::InterfaceAndIp {
                interface: "Eth1".to_string(),
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
            },
        ),
        (
            v4_pfx(172, 16, 10, 0, 24),
            RouteProtocol::Connected,
            RibNextHop::Connected {
                interface: "Eth2".to_string(),
            },
        ),
        (
            v4_pfx(172, 16, 10, 16, 28),
            RouteProtocol::Static,
            RibNextHop::Discard,
        ),
        (
            v6_pfx("2001:db8::", 48),
            RouteProtocol::Ospf,
            RibNextHop::InterfaceAndIp {
                interface: "Eth1".to_string(),
                address: IpAddr::V6("fe80::1".parse().expect("v6")),
            },
        ),
        (
            v6_pfx("2001:db8:0:10::", 64),
            RouteProtocol::Static,
            RibNextHop::Discard,
        ),
    ] {
        routes.insert(pfx, vec![route(pfx, proto, nh)]);
    }

    let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
    let local_ips = BTreeSet::from([
        IpAddr::V4(Ipv4Addr::new(172, 16, 10, 1)),
        IpAddr::V6("2001:db8:0:10::1".parse().expect("v6")),
    ]);
    let fib = VrfFib::from_rib(&rib, &local_ips);

    let mut arena = BddArena::new();
    for (addr, len, expect_uniform) in [
        (Ipv4Addr::new(172, 16, 20, 0), 24, true),
        (Ipv4Addr::new(198, 51, 100, 0), 24, true),
        (Ipv4Addr::new(172, 16, 10, 0), 24, false),
        (Ipv4Addr::new(172, 16, 0, 0), 16, false),
    ] {
        assert_constrained_matches_full::<Ipv4>(
            &mut arena,
            &fib,
            HsIpv4Prefix::new(addr, len).expect("v4"),
            expect_uniform,
        );
    }

    // IPv6 /48 with /64 Discard and /128 Accept overrides.
    let q6 = HsIpv6Prefix::new("2001:db8::".parse().expect("v6"), 48).expect("v6");
    let q6_bdd = HeaderSpace::encode_dst_ipv6_prefix(&mut arena, q6).expect("q6 bdd");
    assert_eq!(dst_ipv6_prefix(&arena, q6_bdd), Some(q6));
    assert_constrained_matches_full::<Ipv6>(&mut arena, &fib, q6, false);
}

#[test]
fn shared_relative_fib_partition_matches_full_partition_across_devices() {
    let mut shared_cache = SharedFibCache::new();
    let mut fibs = Vec::new();

    // Build 3 leaves sharing the exact same RelativeVrfFib (including a /32 remote route
    // inside leaf 0's local /24 connected subnet to exercise strictly-more-specific LPM).
    for leaf_idx in 0u8..3 {
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        let uplink_nh = RibNextHop::InterfaceAndIp {
            interface: format!("Eth{leaf_idx}"),
            address: IpAddr::V4(Ipv4Addr::new(10, 0, leaf_idx, 1)),
        };
        let uplink_nh_v6 = RibNextHop::InterfaceAndIp {
            interface: format!("Eth{leaf_idx}"),
            address: IpAddr::V6(format!("fe80::{leaf_idx}:1").parse().expect("v6")),
        };

        for (pfx, nh) in [
            (v4_pfx(0, 0, 0, 0, 0), uplink_nh.clone()),
            (v4_pfx(10, 100, 0, 0, 16), uplink_nh.clone()),
            // Strictly more specific /32 inside 192.168.0.0/24!
            (v4_pfx(192, 168, 0, 99, 32), uplink_nh.clone()),
            (v6_pfx("2001:db8::", 32), uplink_nh_v6.clone()),
            (v6_pfx("2001:db8:1::99", 128), uplink_nh_v6.clone()),
        ] {
            routes.insert(pfx, vec![route(pfx, RouteProtocol::Ospf, nh)]);
        }
        // Peer leaves' advertised /24 and /64 subnets learned via OSPF.
        for peer_idx in 0u8..3 {
            if peer_idx != leaf_idx {
                let peer_v4 = v4_pfx(192, 168, peer_idx, 0, 24);
                routes.insert(
                    peer_v4,
                    vec![route(peer_v4, RouteProtocol::Ospf, uplink_nh.clone())],
                );
                let peer_v6 = v6_pfx(&format!("2001:db8:{}::", peer_idx + 1), 64);
                routes.insert(
                    peer_v6,
                    vec![route(peer_v6, RouteProtocol::Ospf, uplink_nh_v6.clone())],
                );
            }
        }

        // Distinct local Connected /24 and /64 per leaf.
        for pfx in [
            v4_pfx(192, 168, leaf_idx, 0, 24),
            v6_pfx(&format!("2001:db8:{}::", leaf_idx + 1), 64),
        ] {
            routes.insert(
                pfx,
                vec![route(
                    pfx,
                    RouteProtocol::Connected,
                    RibNextHop::Connected {
                        interface: format!("Vlan{}", 10 + leaf_idx),
                    },
                )],
            );
        }

        let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
        let local_ips = BTreeSet::from([
            IpAddr::V4(Ipv4Addr::new(192, 168, leaf_idx, 1)),
            IpAddr::V6(format!("2001:db8:{}::1", leaf_idx + 1).parse().expect("v6")),
        ]);
        fibs.push(VrfFib::from_rib_shared(&rib, &local_ips, &mut shared_cache));
    }

    // All 3 leaves MUST share 1 single Arc<RelativeVrfFib>.
    assert_eq!(shared_cache.unique_count(), 1);
    assert!(Arc::ptr_eq(fibs[0].relative_fib(), fibs[1].relative_fib()));
    assert!(Arc::ptr_eq(fibs[0].relative_fib(), fibs[2].relative_fib()));

    let mut arena = BddArena::new();
    let mut caches = SymbolicCaches::new(&mut arena, BddId::TRUE).expect("caches");

    #[allow(clippy::items_after_statements)]
    fn assert_shared_eq_direct<F: SymbolicFamily>(
        arena: &mut BddArena,
        fib: &VrfFib,
        caches: &mut SymbolicCaches,
        idx: usize,
    ) {
        let shared =
            compile_partition_from_shared_relative::<F>(arena, fib, caches).expect("shared");
        let direct = F::compile_full_bdd_partition(fib, arena).expect("direct");
        assert_eq!(
            shared.as_ref(),
            &direct,
            "shared partition mismatch on leaf {idx}"
        );
    }

    for (idx, fib) in fibs.iter().enumerate() {
        assert_shared_eq_direct::<Ipv4>(&mut arena, fib, &mut caches, idx);
        assert_shared_eq_direct::<Ipv6>(&mut arena, fib, &mut caches, idx);
    }

    // Shared RelativeVrfFib partition was compiled ONCE for all 3 leaves!
    assert_eq!(caches.v4.relative_fib.len(), 1);
    assert_eq!(caches.v6.relative_fib.len(), 1);
}

#[test]
fn symbolic_bdd_seed_shared_across_workers_matches_unseeded_and_reports_memory() {
    use hier_config_ir::{
        AclLine, IpAccessList, IpProtocol, Ipv4Prefix as IrIpv4Prefix, NeutralConfig,
        NeutralDeviceConfig, NeutralInterface, ResidualConfig,
    };
    use hier_config_topology::NetworkSnapshot;

    let mut cfg = NeutralConfig::new();
    let mut line = AclLine::new(AclAction::Permit);
    line.protocol = IpProtocol::Tcp;
    line.src_prefix = Some(IrIpv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("pfx"));
    let acl = IpAccessList {
        name: "IN_ACL".to_string(),
        lines: vec![line],
    };
    cfg.security_mut()
        .ipv4_acls
        .insert("IN_ACL".to_string(), acl);
    let mut eth0 = NeutralInterface::new("Ethernet0");
    eth0.l3_mut()
        .ipv4_addresses
        .push(IrIpv4Prefix::new(Ipv4Addr::new(10, 1, 1, 1), 24).expect("ip"));
    eth0.security_mut().ingress_ipv4_acl = Some("IN_ACL".to_string());
    cfg.interfaces.insert("Ethernet0".to_string(), eth0);

    let mut snapshot = NetworkSnapshot::new();
    snapshot.insert_devices([(
        "r1".to_string(),
        NeutralDeviceConfig::new(cfg, ResidualConfig::default()),
    )]);
    let dp = Dataplane::from_snapshot(&snapshot);

    assert_eq!(dp.memory_stats().bdd_seed_bytes, 0);
    let seed = dp
        .symbolic_bdd_seed(hier_config_symbolic::DEFAULT_MAX_BDD_NODES)
        .expect("compile seed");
    assert!(seed.byte_size() > 0);
    assert_eq!(dp.memory_stats().bdd_seed_bytes, seed.byte_size());

    let start = StartLocation::Interface {
        node: "r1".to_string(),
        interface: "Ethernet0".to_string(),
    };

    // Baseline unseeded result.
    let mut unseeded_arena = BddArena::new();
    let unseeded = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut unseeded_arena, &start, BddId::TRUE)
        .expect("unseeded");
    let expected_disps: BTreeSet<FlowDisposition> =
        unseeded.dispositions().keys().copied().collect();

    // Concurrent seeded workers sharing the immutable Arc<SymbolicBddSeed>.
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..4 {
            let seed_ref = Arc::clone(&seed);
            let dp_ref = &dp;
            let start_ref = &start;
            let expected_ref = &expected_disps;
            handles.push(scope.spawn(move || {
                let mut worker_arena = BddArena::with_seed(Arc::clone(seed_ref.bdd_seed()));
                let res = SymbolicReachabilityEngine::new(dp_ref)
                    .with_bdd_seed(&seed_ref)
                    .reachability(&mut worker_arena, start_ref, BddId::TRUE)
                    .expect("seeded");
                let got_disps: BTreeSet<FlowDisposition> =
                    res.dispositions().keys().copied().collect();
                assert_eq!(&got_disps, expected_ref);
            }));
        }
        for h in handles {
            h.join().expect("worker panicked");
        }
    });
}
