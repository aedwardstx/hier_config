//! Integration and scale tests for Phases 5, 6, and 7:
//! - Phase 5: `RouteArena` (`PrefixArena`, `BgpPathAttrArena`, `NextHopGroupArena`),
//!   `Arc`-inheritable `fork()`, `PackedRibEntry`/`PackedBgpEntry` (`<= 12 B`), and
//!   lossless `VrfRib::to_packed` / `PackedVrfRib::to_vrf_rib` round-trips.
//! - Phase 6: Relative-slot `Arc<RelativeVrfFib>` sharing across 50 structurally identical
//!   leaf routers with distinct `/30` uplink IPs and lazy `OnceLock` FIB compilation.
//! - Phase 7: Streaming 200k-route BMP `Adj-RIB-In` ingestion into `0700` RAII cold `SoA`
//!   segments, exact per-peer cold lookup, RAII cleanup on drop, and 3-bucket `BmpOracleDiff`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_dataplane::{
    BgpPathAttrs, BgpRoute, BmpDiscrepancyKind, BmpFeedIngestor, BmpOracleDiff, BmpStoreConfig,
    BmpStoreError, CompactNextHop, Dataplane, FibAction, IfaceOrdinal, NeighborSlot,
    PackedBgpEntry, PackedBgpTable, PackedRibEntry, RouteArena, VrfFib, VrfId, compute_device_ribs,
    pack_community, unpack_community,
};
use hier_config_ir::{
    BgpOrigin, DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::NetworkSnapshot;

const _: () = assert!(size_of::<PackedRibEntry>() <= 12);
const _: () = assert!(size_of::<PackedBgpEntry>() <= 12);

fn v4_prefix(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
}

fn v6_prefix(addr: Ipv6Addr, len: u8) -> IpPrefix {
    IpPrefix::V6(Ipv6Prefix::new(addr, len).expect("valid v6 prefix"))
}

fn sample_attrs(local_pref: u32, med: u32, as_path: &[u32]) -> BgpPathAttrs {
    BgpPathAttrs {
        weight: 0,
        local_pref,
        med,
        origin: BgpOrigin::Igp,
        is_ebgp: true,
        locally_originated: false,
        tag: None,
        as_path: as_path.to_vec().into_boxed_slice(),
        confed_as_path: Box::new([]),
        communities: vec![pack_community("65000:100").expect("std comm")].into_boxed_slice(),
        ext_communities: Box::new([]),
        aggregator: None,
        color: None,
        color2: None,
    }
}

#[test]
fn packed_entry_sizes_and_community_packing() {
    assert!(size_of::<PackedRibEntry>() <= 12);
    assert!(size_of::<PackedBgpEntry>() <= 12);

    for comm in [
        "65000:100",
        "0:0",
        "4200000001:500",
        "no-export",
        "blackhole",
    ] {
        let packed = pack_community(comm).expect("should pack into u64");
        assert_eq!(unpack_community(packed), comm);
    }
    assert!(pack_community("rt:65000:100").is_none());
    assert!(pack_community("65000:1:2").is_none());
    assert!(pack_community("065000:100").is_none());
}

#[test]
fn route_arena_fork_preserves_parent_ids() {
    let mut parent = RouteArena::new();
    let p0 = parent.prefixes.intern(v4_prefix(192, 0, 2, 0, 24));
    let v6_p = v6_prefix("2001:db8:1::".parse().expect("v6"), 48);
    let p1 = parent.prefixes.intern(v6_p);
    let ext0 = parent.path_attrs.intern_ext_community("rt:65000:100");
    let mut attrs0 = sample_attrs(150, 10, &[65001, 65002]);
    attrs0.ext_communities = vec![ext0].into_boxed_slice();
    let a0 = parent.path_attrs.intern(attrs0.clone());
    let nh0 = parent.next_hop_groups.intern(vec![
        CompactNextHop::Forward {
            iface: IfaceOrdinal(0),
            neighbor: NeighborSlot(0),
        },
        CompactNextHop::Forward {
            iface: IfaceOrdinal(1),
            neighbor: NeighborSlot(1),
        },
    ]);

    let mut left_branch = parent.fork();
    let mut right_branch = parent.fork();

    assert_eq!(left_branch.prefixes.intern(v4_prefix(192, 0, 2, 0, 24)), p0);
    assert_eq!(right_branch.prefixes.intern(v6_p), p1);
    assert_eq!(left_branch.path_attrs.intern(attrs0.clone()), a0);
    assert_eq!(right_branch.path_attrs.intern(attrs0), a0);
    assert_eq!(
        left_branch.path_attrs.get_ext_community(ext0),
        Some("rt:65000:100")
    );
    assert_eq!(
        right_branch.next_hop_groups.get(nh0).map(<[_]>::len),
        Some(2)
    );

    let left_id = left_branch.prefixes.intern(v4_prefix(198, 51, 100, 0, 24));
    let right_id = right_branch.prefixes.intern(v4_prefix(203, 0, 113, 0, 24));
    assert_eq!(left_id.0, 2);
    assert_eq!(right_id.0, 2);
    assert_eq!(
        left_branch.prefixes.get(left_id),
        Some(v4_prefix(198, 51, 100, 0, 24))
    );
    assert_eq!(
        right_branch.prefixes.get(right_id),
        Some(v4_prefix(203, 0, 113, 0, 24))
    );
    assert_eq!(parent.prefixes.len(), 2);
    assert!(left_branch.arena_bytes() > 0);
}

#[test]
fn packed_vrf_rib_and_bgp_table_round_trip_losslessly() {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some("r1".to_string());
    let mut eth0 = NeutralInterface::new("Ethernet0");
    eth0.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 24).expect("v4"));
    eth0.l3_mut()
        .ipv6_addresses
        .push(Ipv6Prefix::new("2001:db8:1::1".parse().expect("v6"), 64).expect("v6"));
    cfg.interfaces.insert(eth0.name.clone(), eth0);

    cfg.routing.static_routes.push(StaticRoute {
        prefix: v4_prefix(203, 0, 113, 0, 24),
        next_hop: StaticRouteNextHop::InterfaceAndIp {
            interface: "Ethernet0".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        },
        vrf: DEFAULT_VRF.to_string(),
        admin_distance: Some(5),
        tag: Some(42),
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    cfg.routing.static_routes.push(StaticRoute {
        prefix: v4_prefix(198, 51, 100, 0, 24),
        next_hop: StaticRouteNextHop::Discard,
        vrf: DEFAULT_VRF.to_string(),
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    cfg.routing.static_routes.push(StaticRoute {
        prefix: v6_prefix("2001:db8:2::".parse().expect("v6"), 48),
        next_hop: StaticRouteNextHop::InterfaceAndIp {
            interface: "Ethernet0".to_string(),
            address: IpAddr::V6("2001:db8:1::2".parse().expect("v6")),
        },
        vrf: DEFAULT_VRF.to_string(),
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    let ribs = compute_device_ribs(&cfg);
    let rib = ribs.get(DEFAULT_VRF).expect("default vrf");

    let mut arena = RouteArena::new();
    let packed = rib.to_packed(&mut arena);
    assert_eq!(packed.to_vrf_rib(&arena), *rib);
    assert_eq!(packed.vrf(), DEFAULT_VRF);
    assert!(!packed.is_empty());
    assert!(packed.packed_bytes() > 0);

    let mut loc_rib = BTreeMap::new();
    let p = v4_prefix(203, 0, 113, 0, 24);
    let comms = BTreeSet::from([
        "65000:100".to_string(),
        "4200000001:200".to_string(),
        "no-export".to_string(),
        "rt:65000:100".to_string(),
    ]);
    loc_rib.insert(
        p,
        BgpRoute {
            prefix: p,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            is_ebgp: true,
            weight: 100,
            local_preference: 200,
            as_path: vec![65001, 65002],
            confed_as_path: vec![65100],
            origin: BgpOrigin::Igp,
            med: 25,
            communities: comms,
            tag: Some(7),
            origin_router_id: Ipv4Addr::new(192, 0, 2, 2),
            peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            locally_originated: false,
            aggregator: None,
            color: None,
            color2: None,
        },
    );
    let packed_bgp = PackedBgpTable::from_bgp_loc_rib(&loc_rib, &mut arena);
    assert_eq!(packed_bgp.len(), 1);
    assert_eq!(packed_bgp.to_bgp_loc_rib(&arena), loc_rib);
    assert_eq!(arena.path_attrs.ext_community_len(), 1);
    let _ = VrfId(0);
}

fn build_fifty_leaf_snapshot() -> NetworkSnapshot {
    let mut snapshot = NetworkSnapshot::new();
    for i in 0u8..50 {
        let name = format!("leaf-{i:02}");
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(name.clone());

        let base_octet = i * 4;
        let spine_ip = Ipv4Addr::new(198, 51, 100, base_octet + 1);
        let leaf_ip = Ipv4Addr::new(198, 51, 100, base_octet + 2);
        let mut eth1 = NeutralInterface::new("Ethernet1");
        eth1.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(leaf_ip, 30).expect("valid /30"));
        cfg.interfaces.insert(eth1.name.clone(), eth1);

        let lo_ip = Ipv4Addr::new(192, 0, 2, i + 1);
        let mut lo0 = NeutralInterface::new("Loopback0");
        lo0.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(lo_ip, 32).expect("valid /32"));
        cfg.interfaces.insert(lo0.name.clone(), lo0);

        cfg.routing.static_routes.push(StaticRoute {
            prefix: v4_prefix(0, 0, 0, 0, 0),
            next_hop: StaticRouteNextHop::InterfaceAndIp {
                interface: "Ethernet1".to_string(),
                address: IpAddr::V4(spine_ip),
            },
            vrf: DEFAULT_VRF.to_string(),
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        for j in 0u8..16 {
            cfg.routing.static_routes.push(StaticRoute {
                prefix: v4_prefix(203, 0, 113, j * 16, 28),
                next_hop: StaticRouteNextHop::InterfaceAndIp {
                    interface: "Ethernet1".to_string(),
                    address: IpAddr::V4(spine_ip),
                },
                vrf: DEFAULT_VRF.to_string(),
                admin_distance: None,
                tag: None,
                track_id: None,
                as_path: Vec::new(),
                color: None,
                color2: None,
                no_resolve: false,
            });
        }
        cfg.routing.static_routes.push(StaticRoute {
            prefix: v4_prefix(203, 0, 113, 240, 28),
            next_hop: StaticRouteNextHop::Discard,
            vrf: DEFAULT_VRF.to_string(),
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });

        snapshot = snapshot.with_device(name, NeutralDeviceConfig::from_model(cfg));
    }
    snapshot
}

fn verify_leaf_lookups(dp: &Dataplane, leaf0: &VrfFib, i: u8) {
    let name = format!("leaf-{i:02}");
    let fib = dp.vrf_fib(&name, DEFAULT_VRF).expect("leaf fib");
    assert!(Arc::ptr_eq(leaf0.relative_fib(), fib.relative_fib()));

    let base_octet = i * 4;
    let spine_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, base_octet + 1));
    let leaf_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, base_octet + 2));
    let lo_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, i + 1));

    let rib = dp.vrf_rib(&name, DEFAULT_VRF).expect("leaf rib");
    let local_ips = BTreeSet::from([leaf_ip, lo_ip]);
    let unshared = VrfFib::from_rib(rib, &local_ips);

    for dst in [
        lo_ip,
        leaf_ip,
        spine_ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 245)),
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 250)),
    ] {
        assert_eq!(fib.lookup(dst), unshared.lookup(dst));
    }

    assert_eq!(fib.lookup(lo_ip), Some([FibAction::Accept].as_slice()));
    assert_eq!(
        fib.lookup(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
        Some(
            [FibAction::Forward {
                egress_iface: "Ethernet1".to_string(),
                arp_ip: Some(spine_ip),
            }]
            .as_slice()
        )
    );
}

#[test]
fn fifty_identical_leaves_share_one_relative_fib() {
    let snapshot = build_fifty_leaf_snapshot();
    let dp = Dataplane::from_snapshot(&snapshot);

    let leaf0 = dp.vrf_fib("leaf-00", DEFAULT_VRF).expect("leaf-00 fib");
    assert_eq!(Arc::strong_count(leaf0.relative_fib()), 50);
    assert_eq!(dp.compiled_fib_count(), 50);
    assert_eq!(dp.unique_shared_fib_count(), 1);

    for i in 0u8..50 {
        verify_leaf_lookups(&dp, leaf0, i);
    }

    let stats = dp.memory_stats();
    assert_eq!(stats.compiled_vrf_fibs, 50);
    assert_eq!(stats.unique_shared_fibs, 1);
    assert!(stats.unique_prefixes >= 18);
    assert!(stats.packed_route_bytes > 0);
    assert!(stats.arena_bytes > 0);
}

#[test]
fn lazy_fib_compilation_skips_unqueried_vrfs() {
    let snapshot = build_fifty_leaf_snapshot();
    let eager_dp = Dataplane::from_snapshot(&snapshot);
    let lazy_dp = Dataplane::from_snapshot_lazy(&snapshot);

    assert_eq!(lazy_dp.compiled_fib_count(), 0);
    let lazy_leaf0 = lazy_dp
        .vrf_fib("leaf-00", DEFAULT_VRF)
        .expect("lazy leaf-00");
    assert_eq!(lazy_dp.compiled_fib_count(), 1);

    let eager_leaf0 = eager_dp
        .vrf_fib("leaf-00", DEFAULT_VRF)
        .expect("eager leaf-00");
    let probe = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    assert_eq!(lazy_leaf0.lookup(probe), eager_leaf0.lookup(probe));
}

fn mixed_bmp_prefix(p_idx: u32) -> IpPrefix {
    let q = p_idx / 6;
    let hi = u8::try_from((q / 64) % 256).expect("u8");
    let lo = u8::try_from((q % 64) * 4).expect("u8");
    let q_hi = u8::try_from((q / 256) % 256).expect("u8");
    let q_lo = u8::try_from(q % 256).expect("u8");
    match p_idx % 6 {
        0 => v4_prefix(10, q_hi, q_lo, 0, 24),
        1 => v4_prefix(172, 16 + hi, lo, 0, 22),
        2 => v4_prefix(198, 18 + (q_hi / 64), (q_hi % 64) * 4, q_lo, 32),
        3 => v4_prefix(100, 64 + (q_hi % 64), q_lo, 0, 28),
        4 => v6_prefix(
            Ipv6Addr::new(
                0x2001,
                0x0db8,
                u16::try_from(q).expect("u16"),
                0,
                0,
                0,
                0,
                0,
            ),
            48,
        ),
        _ => v6_prefix(
            Ipv6Addr::new(
                0x2001,
                0x0db8,
                0x8000 | u16::from(q_hi),
                u16::from(q_lo),
                0,
                0,
                0,
                0,
            ),
            64,
        ),
    }
}

fn ingest_synthetic_bmp_feed(ingestor: &mut BmpFeedIngestor, peers: u32, prefixes: u32) {
    for peer_idx in 0..peers {
        let peer_ip = IpAddr::V4(Ipv4Addr::new(
            192,
            0,
            2,
            u8::try_from(peer_idx + 1).expect("u8"),
        ));
        let attrs = sample_attrs(200 - peer_idx, peer_idx * 5, &[65000 + peer_idx, 65500]);
        for p_idx in 0..prefixes {
            let prefix = mixed_bmp_prefix(p_idx);
            ingestor
                .ingest(peer_ip, prefix, attrs.clone())
                .expect("ingest route");
        }
    }
    ingestor.flush();
}

fn verify_in_memory_bmp_lookups(ingestor: &BmpFeedIngestor) {
    let probe_prefix = mixed_bmp_prefix(42);
    let attr0 = ingestor
        .lookup_peer_adj_rib_in(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), probe_prefix)
        .expect("peer0 entry");
    let attr19 = ingestor
        .lookup_peer_adj_rib_in(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)), probe_prefix)
        .expect("peer19 entry");
    assert_eq!(
        ingestor.arena().path_attrs.get(attr0).map(|a| a.local_pref),
        Some(200)
    );
    assert_eq!(
        ingestor
            .arena()
            .path_attrs
            .get(attr19)
            .map(|a| a.local_pref),
        Some(181)
    );
    let stats = ingestor.memory_stats();
    assert_eq!(stats.unique_prefixes, 10_000);
    assert_eq!(stats.unique_path_attrs, 20);
    assert_eq!(stats.total_bmp_routes, 200_000);
    assert_eq!(stats.packed_route_bytes, 10_000 * 12);
    assert_eq!(stats.adj_rib_in_bytes, 200_000 * 12);
}

#[test]
fn streaming_bmp_200k_mixed_prefix_in_memory_lookup_and_budget() {
    let config = BmpStoreConfig {
        max_bmp_routes: 200_000,
        page_capacity: 25_000,
        allow_multipath: false,
    };

    let mut ingestor = BmpFeedIngestor::new(config);
    ingest_synthetic_bmp_feed(&mut ingestor, 20, 10_000);

    assert_eq!(ingestor.total_ingested_routes(), 200_000);
    assert_eq!(ingestor.peer_count(), 20);
    assert_eq!(ingestor.segment_count(), 8);
    assert_eq!(ingestor.adj_rib_in_bytes(), 200_000 * 12);
    assert_eq!(ingestor.hot_loc_rib().len(), 10_000);

    verify_in_memory_bmp_lookups(&ingestor);

    // Budget enforcement rejects routes past `max_bmp_routes`.
    let over = ingestor.ingest(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        v4_prefix(203, 0, 113, 0, 24),
        sample_attrs(100, 0, &[65001]),
    );
    assert!(matches!(
        over,
        Err(BmpStoreError::RouteBudgetExceeded { limit: 200_000 })
    ));
}

fn make_bgp_route(prefix: IpPrefix, peer_octet: u8, lp: u32, as_path: Vec<u32>) -> BgpRoute {
    BgpRoute {
        prefix,
        next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer_octet)),
        is_ebgp: true,
        weight: 0,
        local_preference: lp,
        as_path,
        confed_as_path: Vec::new(),
        origin: BgpOrigin::Igp,
        med: 10,
        communities: BTreeSet::from(["65000:100".to_string()]),
        tag: None,
        origin_router_id: Ipv4Addr::new(192, 0, 2, peer_octet),
        peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, peer_octet)),
        locally_originated: false,
        aggregator: None,
        color: None,
        color2: None,
    }
}

#[test]
fn bmp_oracle_diff_classifies_three_discrepancy_buckets() {
    let p_match = v4_prefix(203, 0, 113, 0, 24);
    let p_model = v4_prefix(203, 0, 113, 1, 32);
    let p_missing = v4_prefix(203, 0, 113, 2, 32);
    let p_failover = v4_prefix(203, 0, 113, 3, 32);
    let p_as_change = v4_prefix(203, 0, 113, 4, 32);
    let p_ext_only = v4_prefix(203, 0, 113, 5, 32);

    let modeled = BTreeMap::from([
        (p_match, make_bgp_route(p_match, 1, 100, vec![65001])),
        (p_model, make_bgp_route(p_model, 1, 200, vec![65001])),
        (p_missing, make_bgp_route(p_missing, 1, 100, vec![65001])),
        (p_failover, make_bgp_route(p_failover, 1, 100, vec![65001])),
        (
            p_as_change,
            make_bgp_route(p_as_change, 1, 100, vec![65001]),
        ),
    ]);

    let clean = BmpOracleDiff::compare(&modeled, &modeled);
    assert!(clean.is_clean());
    assert_eq!(clean.matched_prefixes, 5);
    assert_eq!(clean.total_discrepancies(), 0);

    let live = BTreeMap::from([
        (p_match, make_bgp_route(p_match, 1, 100, vec![65001])),
        (p_model, make_bgp_route(p_model, 1, 150, vec![65001])),
        (p_failover, make_bgp_route(p_failover, 2, 100, vec![65001])),
        (
            p_as_change,
            make_bgp_route(p_as_change, 1, 100, vec![65001, 65099]),
        ),
        (p_ext_only, make_bgp_route(p_ext_only, 3, 100, vec![65003])),
    ]);

    let diff = BmpOracleDiff::compare(&modeled, &live);
    assert!(!diff.is_clean());
    assert_eq!(diff.matched_prefixes, 1);
    assert_eq!(diff.model_discrepancies.len(), 1);
    assert_eq!(
        diff.model_discrepancies[0].kind,
        BmpDiscrepancyKind::ModelDiscrepancy
    );
    assert_eq!(diff.operational_drift.len(), 2);
    assert!(
        diff.operational_drift
            .iter()
            .all(|d| d.kind == BmpDiscrepancyKind::OperationalDrift)
    );
    assert_eq!(diff.external_variance.len(), 2);
    assert!(
        diff.external_variance
            .iter()
            .all(|d| d.kind == BmpDiscrepancyKind::ExternalVariance)
    );
    assert_eq!(diff.total_discrepancies(), 5);
}

#[test]
fn simd_packed_rib_lookup_and_bgp_attr_membership() {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some("r-simd".to_string());
    let mut eth0 = NeutralInterface::new("Ethernet0");
    eth0.l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 24).expect("v4"));
    cfg.interfaces.insert(eth0.name.clone(), eth0);

    for i in 0u8..32 {
        cfg.routing.static_routes.push(StaticRoute {
            prefix: v4_prefix(198, 51, i, 0, 24),
            next_hop: StaticRouteNextHop::Discard,
            vrf: DEFAULT_VRF.to_string(),
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
    }

    let ribs = compute_device_ribs(&cfg);
    let rib = ribs.get(DEFAULT_VRF).expect("default vrf");
    let mut arena = RouteArena::new();
    let packed = rib.to_packed(&mut arena);

    for i in 0u8..32 {
        let p = v4_prefix(198, 51, i, 0, 24);
        let hits = packed.lookup_prefix(p, &arena);
        assert_eq!(hits.len(), 1, "expected 1 entry for {p:?}");
    }
    assert_eq!(
        packed.lookup_prefix(v4_prefix(203, 0, 113, 0, 24), &arena),
        []
    );

    let mut attrs = sample_attrs(
        100,
        0,
        &[
            65001, 65002, 65003, 65004, 65005, 65006, 65007, 65008, 65009,
        ],
    );
    let c1 = pack_community("65000:100").expect("c1");
    let c2 = pack_community("65000:200").expect("c2");
    let c3 = pack_community("no-export").expect("c3");
    let c4 = pack_community("blackhole").expect("c4");
    let c5 = pack_community("4200000001:500").expect("c5");
    attrs.communities = vec![c1, c2, c3, c4, c5].into_boxed_slice();

    assert!(attrs.contains_asn(65001));
    assert!(attrs.contains_asn(65009));
    assert!(!attrs.contains_asn(65999));
    assert!(attrs.contains_community(c1));
    assert!(attrs.contains_community(c5));
    assert!(!attrs.contains_community(pack_community("65000:999").expect("absent")));
}
