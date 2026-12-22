use super::*;
use crate::rib::{RibRoute, RouteProtocol};

fn assert_trie_dfs<F: IpFamily>(inputs: &[(F::IrPrefix, u32)]) {
    let mut trie = PrefixTrie::new();
    let mut expected: BTreeMap<F::IrPrefix, u32> = BTreeMap::new();
    for &(pfx, val) in inputs {
        let bits = F::ir_prefix_to_bits(pfx);
        let plen = F::ir_prefix_len(pfx);
        trie.insert::<F>(bits, plen, val);
        let canon = F::ir_prefix_from_bits(bits, plen).expect("valid canon");
        expected.insert(canon, val);
    }
    assert_eq!(trie.len, expected.len());
    let mut collected = trie.collect_entries::<F>();
    collected.sort();
    assert_eq!(collected, expected.into_iter().collect::<Vec<_>>());
}

#[test]
fn prefix_trie_dfs_matches_exact_v4_and_v6_entries() {
    let v4_inputs: Vec<_> = [
        (Ipv4Addr::UNSPECIFIED, 0u8, 1u32),
        (Ipv4Addr::new(10, 0, 0, 0), 8, 2),
        (Ipv4Addr::new(10, 1, 0, 0), 16, 3),
        (Ipv4Addr::new(10, 1, 2, 0), 24, 4),
        (Ipv4Addr::new(10, 1, 2, 4), 30, 5),
        (Ipv4Addr::new(192, 168, 1, 1), 32, 6),
        (Ipv4Addr::BROADCAST, 32, 7),
        // Overwrite existing prefix to ensure len does not double-count.
        (Ipv4Addr::new(10, 1, 2, 0), 24, 40),
    ]
    .into_iter()
    .map(|(a, len, v)| (Ipv4Prefix::new(a, len).expect("valid v4"), v))
    .collect();
    assert_trie_dfs::<Ipv4>(&v4_inputs);

    let v6_inputs: Vec<_> = [
        ("::", 0u8, 10u32),
        ("2001:db8::", 32, 11),
        ("2001:db8:1::", 48, 12),
        ("2001:db8:1::1", 128, 13),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128, 14),
        // Overwrite existing prefix.
        ("2001:db8:1::", 48, 120),
    ]
    .into_iter()
    .map(|(s, len, v)| {
        (
            Ipv6Prefix::new(s.parse().expect("valid v6"), len).expect("valid v6"),
            v,
        )
    })
    .collect();
    assert_trie_dfs::<Ipv6>(&v6_inputs);
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn vrf_fib_entries_most_specific_first_matches_trie_dfs() {
    let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
    let nh = nh_iface_ip("Ethernet0", v4_ip(198, 51, 100, 1));
    add_static(&mut routes, v4_pfx(0, 0, 0, 0, 0), nh.clone());
    add_route(
        &mut routes,
        v4_pfx(10, 0, 0, 0, 16),
        RouteProtocol::Ospf,
        1,
        0,
        nh,
    );
    add_conn(&mut routes, v4_pfx(198, 51, 100, 0, 30), "Ethernet0");
    add_static(
        &mut routes,
        v6_pfx("2001:db8:10::", 48),
        RibNextHop::Discard,
    );

    let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
    let local_ips = BTreeSet::from([
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        IpAddr::V6("2001:db8::1".parse().expect("v6")),
    ]);
    let fib = VrfFib::from_rib(&rib, &local_ips);

    // Dominant-remote shadowing inserts Connected 198.51.100.0/30 into the shared v4 trie
    // (alongside 0.0.0.0/0 and 10.0.0.0/16) while local_connected_v4 overrides it losslessly.
    // Static-only IPv6 routes are kept in the per-VRF local overlay so they never defeat
    // SharedFibCache deduplication of the shared IPv4 trie.
    assert_eq!(fib.relative_fib().v4_entry_count(), 3);
    assert_eq!(fib.relative_fib().v6_entry_count(), 0);
    assert_eq!(fib.relative_fib().collect_v4_entries().len(), 3);
    assert_eq!(fib.relative_fib().collect_v6_entries().len(), 0);

    let v4_entries = fib.ipv4_entries_most_specific_first();
    assert_eq!(v4_entries.len(), 4);
    assert_eq!(v4_entries[0].0.prefix_len(), 32);
    assert_eq!(v4_entries[0].1, &[FibAction::Accept]);
    assert_eq!(v4_entries[1].0.prefix_len(), 30);
    assert_eq!(v4_entries[2].0.prefix_len(), 16);
    assert_eq!(v4_entries[3].0.prefix_len(), 0);

    let v6_entries = fib.ipv6_entries_most_specific_first();
    assert_eq!(v6_entries.len(), 2);
    assert_eq!(v6_entries[0].0.prefix_len(), 128);
    assert_eq!(v6_entries[0].1, &[FibAction::Accept]);
    assert_eq!(v6_entries[1].0.prefix_len(), 48);
    assert_eq!(v6_entries[1].1, &[FibAction::DropNullRoute]);
}

fn v4_ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v4_pfx(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
}

fn v6_pfx(s: &str, len: u8) -> IpPrefix {
    IpPrefix::V6(Ipv6Prefix::new(s.parse().expect("valid v6"), len).expect("valid v6 prefix"))
}

fn make_route(
    prefix: IpPrefix,
    protocol: RouteProtocol,
    ad: u8,
    metric: u32,
    next_hop: RibNextHop,
    tag: Option<u32>,
) -> RibRoute {
    RibRoute {
        prefix,
        protocol,
        admin_distance: ad,
        metric,
        next_hop,
        tag,
    }
}

fn add_route(
    routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>,
    prefix: IpPrefix,
    protocol: RouteProtocol,
    ad: u8,
    metric: u32,
    next_hop: RibNextHop,
) {
    routes
        .entry(prefix)
        .or_default()
        .push(make_route(prefix, protocol, ad, metric, next_hop, None));
}

fn add_conn(routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>, prefix: IpPrefix, iface: &str) {
    add_route(
        routes,
        prefix,
        RouteProtocol::Connected,
        0,
        0,
        RibNextHop::Connected {
            interface: iface.to_string(),
        },
    );
}

fn add_static(
    routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>,
    prefix: IpPrefix,
    next_hop: RibNextHop,
) {
    add_route(routes, prefix, RouteProtocol::Static, 1, 0, next_hop);
}

fn nh_iface_ip(iface: &str, address: IpAddr) -> RibNextHop {
    RibNextHop::InterfaceAndIp {
        interface: iface.to_string(),
        address,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn from_packed_rib_shared_matches_from_rib_shared_all_variants() {
    let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();

    // Connected IPv4 & IPv6 subnets + local /32 and /128 overridden by local_ips
    for (pfx, iface) in [
        (v4_pfx(192, 0, 2, 0, 30), "Ethernet0"),
        (v4_pfx(198, 51, 100, 0, 30), "Ethernet1"),
        (v6_pfx("2001:db8:1::", 64), "Ethernet0"),
        (v4_pfx(10, 255, 0, 1, 32), "Loopback0"),
        (v6_pfx("2001:db8::1", 128), "Loopback0"),
    ] {
        add_conn(&mut routes, pfx, iface);
    }

    // Static Interface-only, InterfaceAndIp, Discard, NextVrf (IPv4 + IPv6)
    add_static(
        &mut routes,
        v4_pfx(10, 1, 0, 0, 24),
        RibNextHop::Interface {
            interface: "Tunnel0".to_string(),
        },
    );
    add_static(
        &mut routes,
        v4_pfx(10, 2, 0, 0, 24),
        nh_iface_ip("Ethernet0", v4_ip(192, 0, 2, 2)),
    );
    add_static(&mut routes, v4_pfx(10, 99, 0, 0, 16), RibNextHop::Discard);
    add_static(
        &mut routes,
        v6_pfx("2001:db8:dead::", 48),
        RibNextHop::Discard,
    );
    add_static(
        &mut routes,
        v4_pfx(172, 16, 0, 0, 16),
        RibNextHop::NextVrf {
            vrf: "TENANT_A".to_string(),
        },
    );
    add_static(
        &mut routes,
        v6_pfx("2001:db8:cafe::", 48),
        RibNextHop::NextVrf {
            vrf: "TENANT_B".to_string(),
        },
    );

    // ECMP: same metadata (single PackedRibEntry with multi-NH group)
    let p_ecmp_same_meta = v4_pfx(10, 10, 0, 0, 16);
    add_route(
        &mut routes,
        p_ecmp_same_meta,
        RouteProtocol::Ospf,
        110,
        20,
        nh_iface_ip("Ethernet1", v4_ip(198, 51, 100, 2)),
    );
    add_route(
        &mut routes,
        p_ecmp_same_meta,
        RouteProtocol::Ospf,
        110,
        20,
        nh_iface_ip("Ethernet0", v4_ip(192, 0, 2, 2)),
    );

    // ECMP: distinct metadata (multiple PackedRibEntry rows for the SAME PrefixId)
    let p_ecmp_multi_entry = v4_pfx(10, 11, 0, 0, 16);
    routes.insert(
        p_ecmp_multi_entry,
        vec![
            make_route(
                p_ecmp_multi_entry,
                RouteProtocol::Static,
                1,
                10,
                nh_iface_ip("Ethernet0", v4_ip(192, 0, 2, 2)),
                Some(100),
            ),
            make_route(
                p_ecmp_multi_entry,
                RouteProtocol::Static,
                1,
                10,
                nh_iface_ip("Ethernet1", v4_ip(198, 51, 100, 2)),
                Some(200),
            ),
        ],
    );

    // Recursive IPv4/IPv6 (1-hop, multi-hop, ECMP, cycles, unresolvable)
    let (ibgp, stat) = (RouteProtocol::Ibgp, RouteProtocol::Static);
    for (o2, proto, ad, nh) in [
        (20, ibgp, 200, (192, 0, 2, 2)),
        (21, stat, 1, (10, 1, 0, 5)),
        (22, stat, 1, (10, 99, 1, 1)),
        (23, stat, 1, (172, 16, 5, 5)),
        (30, ibgp, 200, (10, 20, 0, 1)),
        (31, ibgp, 200, (10, 10, 5, 5)),
        (40, stat, 1, (10, 41, 0, 1)),
        (41, stat, 1, (10, 40, 0, 1)),
        (42, stat, 1, (10, 42, 0, 1)),
        (50, stat, 1, (203, 0, 113, 99)),
    ] {
        let nh_ip = v4_ip(nh.0, nh.1, nh.2, nh.3);
        add_route(
            &mut routes,
            v4_pfx(10, o2, 0, 0, 24),
            proto,
            ad,
            0,
            RibNextHop::Ip { address: nh_ip },
        );
    }
    add_route(
        &mut routes,
        v6_pfx("2001:db8:20::", 48),
        ibgp,
        200,
        0,
        RibNextHop::Ip {
            address: "2001:db8:1::2".parse().expect("valid v6"),
        },
    );

    // Depth-limit guard chain exceeding MAX_RECURSION_DEPTH (18 hops)
    for hop in 0u8..18 {
        let next_ip = if hop == 17 {
            v4_ip(192, 0, 2, 2)
        } else {
            v4_ip(10, 60, hop + 1, 1)
        };
        add_static(
            &mut routes,
            v4_pfx(10, 60, hop, 0, 24),
            RibNextHop::Ip { address: next_ip },
        );
    }

    let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
    let mut arena = RouteArena::new();
    let packed = rib.to_packed(&mut arena);
    let unpacked_rib = packed.to_vrf_rib(&arena);

    let local_ips = BTreeSet::from([
        v4_ip(10, 255, 0, 1),
        v4_ip(192, 0, 2, 1),
        "2001:db8::1".parse().expect("valid v6"),
    ]);

    let mut cache_rib = SharedFibCache::new();
    let mut cache_packed = SharedFibCache::new();
    let fib_from_rib = VrfFib::from_rib_shared(&unpacked_rib, &local_ips, &mut cache_rib);
    let fib_from_packed =
        VrfFib::from_packed_rib_shared(&packed, &arena, &local_ips, &mut cache_packed);
    assert_eq!(fib_from_packed, fib_from_rib);

    // Also verify unshared constructors produce identical FIBs.
    let fib_unshared_rib = VrfFib::from_rib(&unpacked_rib, &local_ips);
    let fib_unshared_packed = VrfFib::from_packed_rib(&packed, &arena, &local_ips);
    assert_eq!(fib_unshared_packed, fib_unshared_rib);

    // Verify both share the exact same Arc<RelativeVrfFib> when interned into one cache.
    let mut shared_cache = SharedFibCache::new();
    let a = VrfFib::from_rib_shared(&unpacked_rib, &local_ips, &mut shared_cache);
    let b = VrfFib::from_packed_rib_shared(&packed, &arena, &local_ips, &mut shared_cache);
    assert_eq!(a, b);
    assert!(Arc::ptr_eq(a.relative_fib(), b.relative_fib()));
    assert_eq!(shared_cache.unique_count(), 1);

    // Spot-check key lookups.
    let fwd_eth0 = [FibAction::Forward {
        egress_iface: "Ethernet0".to_string(),
        arp_ip: Some(v4_ip(192, 0, 2, 2)),
    }];
    assert_eq!(
        fib_from_packed.lookup(v4_ip(10, 30, 0, 5)),
        Some(&fwd_eth0[..])
    );
    assert_eq!(fib_from_packed.lookup(v4_ip(10, 40, 0, 5)), None);
    assert_eq!(fib_from_packed.lookup(v4_ip(10, 60, 0, 5)), None);
    assert_eq!(
        fib_from_packed.lookup(v4_ip(10, 60, 2, 5)),
        Some(&fwd_eth0[..])
    );
    assert_eq!(
        fib_from_packed.lookup("2001:db8:20::1".parse().expect("valid v6")),
        Some(
            &[FibAction::Forward {
                egress_iface: "Ethernet0".to_string(),
                arp_ip: Some("2001:db8:1::2".parse().expect("valid v6")),
            }][..]
        )
    );
}

#[test]
fn compile_device_and_host_fibs_from_packed_shared_match_unpacked() {
    let mut config = NeutralConfig::new();
    let mut eth0 = hier_config_ir::NeutralInterface::new("Ethernet0");
    eth0.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 30).expect("v4"));
    config.interfaces.insert("Ethernet0".to_string(), eth0);

    let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
    add_conn(&mut routes, v4_pfx(192, 0, 2, 0, 30), "Ethernet0");
    add_static(
        &mut routes,
        v4_pfx(0, 0, 0, 0, 0),
        nh_iface_ip("Ethernet0", v4_ip(192, 0, 2, 2)),
    );

    let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
    let mut arena = RouteArena::new();
    let packed = rib.to_packed(&mut arena);

    let ribs = BTreeMap::from([(DEFAULT_VRF.to_string(), rib)]);
    let packed_ribs = BTreeMap::from([(DEFAULT_VRF.to_string(), packed)]);

    let mut cache_a = SharedFibCache::new();
    let mut cache_b = SharedFibCache::new();
    let dev_expected = compile_device_fibs_shared(&config, &ribs, &mut cache_a);
    let dev_actual =
        compile_device_fibs_from_packed_shared(&config, &packed_ribs, &arena, &mut cache_b);
    assert_eq!(dev_actual, dev_expected);

    let mut host = HostEndpoint::new("host-1", "eth0");
    host.ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 2), 30).expect("v4"));
    host.gateway_ipv4 = Some(Ipv4Addr::new(192, 0, 2, 1));
    let host_expected = compile_host_fibs_shared(&host, &ribs, &mut cache_a);
    let host_actual =
        compile_host_fibs_from_packed_shared(&host, &packed_ribs, &arena, &mut cache_b);
    assert_eq!(host_actual, host_expected);
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn symmetric_leaves_share_single_relative_fib_with_local_shadowing() {
    const LEAF_COUNT: u8 = 10;
    let mut arena = RouteArena::new();
    let mut cache = SharedFibCache::new();
    let mut fibs_from_rib: Vec<VrfFib> = Vec::with_capacity(usize::from(LEAF_COUNT));
    let mut fibs_from_packed: Vec<VrfFib> = Vec::with_capacity(usize::from(LEAF_COUNT));

    let add_remote_leaf_routes = |routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>,
                                  skip: Option<u8>,
                                  iface: &str,
                                  nh: IpAddr| {
        for j in 1..=LEAF_COUNT {
            if skip == Some(j) {
                continue;
            }
            for (pfx, proto, ad) in [
                (v4_pfx(172, 16, j, 0, 24), RouteProtocol::Ebgp, 20),
                (v4_pfx(10, 100, j, 0, 30), RouteProtocol::Ospf, 110),
                (v4_pfx(10, 254, 0, j, 32), RouteProtocol::Ospf, 110),
            ] {
                add_route(routes, pfx, proto, ad, 20, nh_iface_ip(iface, nh));
            }
        }
    };

    for i in 1..=LEAF_COUNT {
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        let spine_ip = v4_ip(10, 100, i, 1);
        let lan_gw = v4_ip(172, 16, i, 254);

        for (pfx, iface) in [
            (v4_pfx(172, 16, i, 0, 24), "eth1"),
            (v4_pfx(10, 100, i, 0, 30), "eth0"),
            (v4_pfx(10, 254, 0, i, 32), "lo0"),
        ] {
            add_conn(&mut routes, pfx, iface);
        }

        // 10 device-specific local static /28 routes via LAN next-hop + 1 Null0 /24
        for r in 1u8..=10 {
            add_static(
                &mut routes,
                v4_pfx(192, 168, i, r * 16, 28),
                RibNextHop::Ip { address: lan_gw },
            );
        }
        add_static(&mut routes, v4_pfx(100, 64, i, 0, 24), RibNextHop::Discard);
        add_remote_leaf_routes(&mut routes, Some(i), "eth0", spine_ip);

        let local_ips = BTreeSet::from([
            v4_ip(172, 16, i, 1),
            v4_ip(10, 100, i, 2),
            v4_ip(10, 254, 0, i),
        ]);
        let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
        let packed = rib.to_packed(&mut arena);

        let fib_rib = VrfFib::from_rib_shared(&rib, &local_ips, &mut cache);
        let fib_packed = VrfFib::from_packed_rib_shared(&packed, &arena, &local_ips, &mut cache);
        assert_eq!(fib_packed, fib_rib);
        fibs_from_rib.push(fib_rib);
        fibs_from_packed.push(fib_packed);
    }

    // A branch/edge router with an UNADVERTISED /32 loopback (no peer /32s in 10.253.0.0/16)
    // must also share the EXACT SAME Arc<RelativeVrfFib> as the 10 leaves!
    {
        let mut branch_routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        add_conn(&mut branch_routes, v4_pfx(10, 253, 0, 1, 32), "Loopback0");
        add_remote_leaf_routes(
            &mut branch_routes,
            None,
            "GigabitEthernet0/0",
            v4_ip(10, 100, 1, 1),
        );
        let branch_local_ips = BTreeSet::from([v4_ip(10, 253, 0, 1)]);
        let branch_rib = VrfRib::from_routes_map(DEFAULT_VRF, branch_routes);
        let branch_packed = branch_rib.to_packed(&mut arena);
        let branch_vrf_fib =
            VrfFib::from_packed_rib_shared(&branch_packed, &arena, &branch_local_ips, &mut cache);
        assert!(Arc::ptr_eq(
            fibs_from_rib[0].relative_fib(),
            branch_vrf_fib.relative_fib()
        ));
        assert_eq!(
            branch_vrf_fib.lookup(v4_ip(10, 253, 0, 1)),
            Some(&[FibAction::Accept][..])
        );
    }

    // All 10 leaves + branch (from both from_rib_shared and from_packed_rib_shared) share ONE trie!
    assert_eq!(cache.unique_count(), 1);
    for fib in fibs_from_rib.iter().chain(fibs_from_packed.iter()) {
        assert!(Arc::ptr_eq(
            fibs_from_rib[0].relative_fib(),
            fib.relative_fib()
        ));
    }

    // Verify exact lookups, deduplicated entry listing, and BDD partition for every leaf.
    for (idx, fib) in fibs_from_packed.iter().enumerate() {
        let i = u8::try_from(idx + 1).expect("fits u8");
        let fwd_uplink = FibAction::Forward {
            egress_iface: "eth0".to_string(),
            arp_ip: Some(v4_ip(10, 100, i, 1)),
        };
        let fwd_lan = FibAction::Forward {
            egress_iface: "eth1".to_string(),
            arp_ip: Some(v4_ip(172, 16, i, 254)),
        };

        // Own local Accept IPs
        for ip in [
            v4_ip(172, 16, i, 1),
            v4_ip(10, 100, i, 2),
            v4_ip(10, 254, 0, i),
        ] {
            assert_eq!(fib.lookup(ip), Some(&[FibAction::Accept][..]));
        }
        // Own Connected subnets
        assert_eq!(
            fib.lookup(v4_ip(172, 16, i, 50)),
            Some(
                &[FibAction::DeliverToSubnet {
                    iface: "eth1".to_string()
                }][..]
            )
        );
        assert_eq!(
            fib.lookup(v4_ip(10, 100, i, 1)),
            Some(
                &[FibAction::DeliverToSubnet {
                    iface: "eth0".to_string()
                }][..]
            )
        );
        // Own 10 local static /28s + Null0 /24
        for r in 1u8..=10 {
            assert_eq!(
                fib.lookup(v4_ip(192, 168, i, r * 16 + 5)),
                Some(std::slice::from_ref(&fwd_lan))
            );
        }
        assert_eq!(
            fib.lookup(v4_ip(100, 64, i, 42)),
            Some(&[FibAction::DropNullRoute][..])
        );
        // Other leaves' /24, /30, /32 -> Forward(eth0, spine_ip); their local statics -> None
        for j in 1..=LEAF_COUNT {
            if j == i {
                continue;
            }
            for ip in [
                v4_ip(172, 16, j, 50),
                v4_ip(10, 100, j, 2),
                v4_ip(10, 254, 0, j),
            ] {
                assert_eq!(fib.lookup(ip), Some(std::slice::from_ref(&fwd_uplink)));
            }
            assert_eq!(fib.lookup(v4_ip(192, 168, j, 21)), None);
        }
        // Unrouted IP -> None
        assert_eq!(fib.lookup(v4_ip(203, 0, 113, 5)), None);

        // ipv4_entries_most_specific_first must have zero shadowed duplicates:
        // 9*3 remote + 2 connected (/24, /30) + 10 static /28 + 1 Null0 /24 + 3 local /32 = 43
        let entries = fib.ipv4_entries_most_specific_first();
        assert_eq!(entries.len(), 43);
        let unique_pfxs: BTreeSet<Ipv4Prefix> = entries.iter().map(|&(p, _)| p).collect();
        assert_eq!(unique_pfxs.len(), entries.len());

        // BDD partition must be pairwise disjoint and match lookup() for every sample IP.
        let mut bdd_arena = BddArena::new();
        let (partition, no_route) = fib
            .compile_ipv4_bdd_partition(&mut bdd_arena)
            .expect("BDD partition");
        for a_idx in 0..partition.len() {
            assert!(
                bdd_arena
                    .and(partition[a_idx].1, no_route)
                    .expect("bdd and")
                    .is_false()
            );
            for b_idx in (a_idx + 1)..partition.len() {
                assert!(
                    bdd_arena
                        .and(partition[a_idx].1, partition[b_idx].1)
                        .expect("bdd and")
                        .is_false()
                );
            }
        }
        let sample_ips = [
            Ipv4Addr::new(172, 16, i, 1),
            Ipv4Addr::new(172, 16, i, 50),
            Ipv4Addr::new(10, 100, i, 1),
            Ipv4Addr::new(10, 100, i, 2),
            Ipv4Addr::new(10, 254, 0, i),
            Ipv4Addr::new(192, 168, i, 21),
            Ipv4Addr::new(100, 64, i, 42),
            Ipv4Addr::new(172, 16, (i % LEAF_COUNT) + 1, 50),
            Ipv4Addr::new(10, 254, 0, (i % LEAF_COUNT) + 1),
            Ipv4Addr::new(203, 0, 113, 5),
        ];
        for ip in sample_ips {
            let dst_bdd = HeaderSpace::encode_dst_ipv4_prefix(
                &mut bdd_arena,
                crate::header_space::Ipv4Prefix::new(ip, 32).expect("valid v4 /32"),
            )
            .expect("ip bdd");
            let matched_actions: Vec<FibAction> = partition
                .iter()
                .filter(|&&(_, bdd)| !bdd_arena.and(bdd, dst_bdd).expect("and").is_false())
                .map(|(act, _)| act.clone())
                .collect();
            let is_no_route = !bdd_arena.and(no_route, dst_bdd).expect("and").is_false();
            if let Some(expected) = fib.lookup(IpAddr::V4(ip)) {
                assert!(!is_no_route, "unexpected no_route for {ip}");
                assert_eq!(matched_actions.as_slice(), expected);
            } else {
                assert!(is_no_route, "expected no_route for {ip}");
                assert_eq!(matched_actions.len(), 0);
            }
        }
    }
}

#[test]
fn vrf_fib_zero_alloc_helpers_and_ecmp_ipv6_predicates() {
    let mut cache = SharedFibCache::new();
    let mut routes = BTreeMap::new();
    let remote_v4 = v4_pfx(192, 168, 0, 0, 16);
    let ecmp_v4 = v4_pfx(172, 16, 0, 0, 16);
    let v6_remote = v6_pfx("2001:db8:1::", 48);

    add_conn(&mut routes, v4_pfx(10, 0, 1, 0, 24), "eth0");
    add_route(
        &mut routes,
        remote_v4,
        RouteProtocol::Ospf,
        110,
        10,
        nh_iface_ip("eth0", v4_ip(10, 0, 1, 2)),
    );

    let local_v4_only = BTreeSet::from([v4_ip(10, 0, 1, 1)]);
    let rib_single = VrfRib::from_routes_map(DEFAULT_VRF, routes.clone());
    let fib_single = VrfFib::from_rib_shared(&rib_single, &local_v4_only, &mut cache);

    assert!(!fib_single.has_ecmp());
    assert!(!fib_single.has_ipv6_entries());

    let mut shared_v4 = Vec::new();
    fib_single.for_each_shared_v4_entry(|pfx, id| {
        shared_v4.push((pfx, fib_single.resolved_action_sets()[id as usize].clone()));
    });
    assert!(shared_v4.iter().any(|(p, _)| IpPrefix::V4(*p) == remote_v4));

    let local_v4: Vec<(Ipv4Prefix, Vec<FibAction>)> = fib_single
        .local_v4_overlay_entries()
        .map(|(p, acts)| (p, acts.to_vec()))
        .collect();
    assert_eq!(local_v4.len(), 2);
    assert!(local_v4.iter().any(|(p, acts)| {
        *p == Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 1), 32).expect("v4")
            && acts == &[FibAction::Accept]
    }));

    // Add ECMP route and IPv6 route + local IPv6 address
    for nh in [v4_ip(10, 0, 1, 2), v4_ip(10, 0, 1, 3)] {
        add_route(
            &mut routes,
            ecmp_v4,
            RouteProtocol::Ospf,
            110,
            10,
            nh_iface_ip("eth0", nh),
        );
    }
    add_static(
        &mut routes,
        v6_remote,
        RibNextHop::Interface {
            interface: "eth0".to_string(),
        },
    );
    let local_dual = BTreeSet::from([
        v4_ip(10, 0, 1, 1),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
    ]);
    let rib_ecmp = VrfRib::from_routes_map(DEFAULT_VRF, routes);
    let fib_ecmp = VrfFib::from_rib_shared(&rib_ecmp, &local_dual, &mut cache);

    assert!(fib_ecmp.has_ecmp());
    assert!(fib_ecmp.has_ipv6_entries());

    let mut shared_v6 = Vec::new();
    fib_ecmp.for_each_shared_v6_entry(|pfx, _| shared_v6.push(pfx));
    assert_eq!(shared_v6.len(), 0);

    let local_v6: Vec<(Ipv6Prefix, Vec<FibAction>)> = fib_ecmp
        .local_v6_overlay_entries()
        .map(|(p, acts)| (p, acts.to_vec()))
        .collect();
    assert_eq!(local_v6.len(), 2);
    assert!(local_v6.iter().any(|(p, _)| IpPrefix::V6(*p) == v6_remote));
    assert!(
        local_v6
            .iter()
            .any(|(_, acts)| acts == &[FibAction::Accept])
    );
}

#[test]
fn dual_stack_static_only_ipv6_preserves_shared_ipv4_fib_dedup() {
    let mut cache = SharedFibCache::new();
    let build_leaf = |leaf_id: u8, fib_cache: &mut SharedFibCache| -> VrfFib {
        let mut routes: BTreeMap<IpPrefix, Vec<RibRoute>> = BTreeMap::new();
        let uplink = nh_iface_ip("Eth1", v4_ip(10, 0, leaf_id, 1));
        add_conn(&mut routes, v4_pfx(10, 0, leaf_id, 0, 30), "Eth1");
        // Peer leaf's link subnet learned via OSPF (symmetric across the OSPF fabric).
        let other_id = if leaf_id == 1 { 2 } else { 1 };
        add_route(
            &mut routes,
            v4_pfx(10, 0, other_id, 0, 30),
            RouteProtocol::Ospf,
            110,
            20,
            uplink.clone(),
        );
        // Identical dynamic IPv4 routes pointing at leaf's uplink peer.
        for net_b in 1u8..=8 {
            add_route(
                &mut routes,
                v4_pfx(172, 16, net_b, 0, 24),
                RouteProtocol::Ospf,
                110,
                10,
                uplink.clone(),
            );
        }
        // Unique per-leaf IPv6 static routes (no dynamic IPv6 routes).
        add_conn(
            &mut routes,
            v6_pfx(&format!("2001:db8:a:{leaf_id:x}::"), 64),
            "Eth2",
        );
        let v6_nh = IpAddr::V6(
            format!("2001:db8:a:{leaf_id:x}::fe")
                .parse()
                .expect("valid v6 nh"),
        );
        add_static(
            &mut routes,
            v6_pfx(&format!("2001:db8:100:{leaf_id:x}::"), 64),
            RibNextHop::Ip { address: v6_nh },
        );
        let local_ips = BTreeSet::from([
            v4_ip(10, 0, leaf_id, 2),
            IpAddr::V6(
                format!("2001:db8:a:{leaf_id:x}::1")
                    .parse()
                    .expect("valid v6 local"),
            ),
        ]);
        let rib = VrfRib::from_routes_map(DEFAULT_VRF, routes);
        VrfFib::from_rib_shared(&rib, &local_ips, fib_cache)
    };

    let fib1 = build_leaf(1, &mut cache);
    let fib2 = build_leaf(2, &mut cache);
    assert!(
        Arc::ptr_eq(fib1.relative_fib(), fib2.relative_fib()),
        "static-only per-device IPv6 routes must not defeat SharedFibCache deduplication"
    );
    // Verify IPv6 static LPM lookup still resolves accurately on both leaves.
    let dst1: IpAddr = "2001:db8:100:1::42".parse().expect("v6");
    let dst2: IpAddr = "2001:db8:100:2::42".parse().expect("v6");
    assert!(fib1.lookup(dst1).is_some());
    assert!(fib1.lookup(dst2).is_none());
    assert!(fib2.lookup(dst2).is_some());
    assert!(fib2.lookup(dst1).is_none());
}
