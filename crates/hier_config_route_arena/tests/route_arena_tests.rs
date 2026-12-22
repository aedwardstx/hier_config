#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_ir::{BgpOrigin, IpPrefix};
use hier_config_ir::{DEFAULT_VRF, Ipv4Prefix};
use hier_config_route_arena::bgp_route::BgpRoute;
use hier_config_route_arena::rib::{RibNextHop, RibRoute, RouteProtocol, VrfRib};
#[allow(clippy::wildcard_imports)]
use hier_config_route_arena::route_arena::*;

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
}

fn insert_rib(
    routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>,
    prefix: IpPrefix,
    protocol: RouteProtocol,
    ad: u8,
    metric: u32,
    next_hop: RibNextHop,
    tag: Option<u32>,
) {
    routes.insert(
        prefix,
        vec![RibRoute {
            prefix,
            protocol,
            admin_distance: ad,
            metric,
            next_hop,
            tag,
        }],
    );
}

fn add_conn(routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>, prefix: IpPrefix, iface: &str) {
    insert_rib(
        routes,
        prefix,
        RouteProtocol::Connected,
        0,
        0,
        RibNextHop::Connected {
            interface: iface.to_string(),
        },
        None,
    );
}

fn add_ospf(
    routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>,
    prefix: IpPrefix,
    metric: u32,
    spine_ip: Ipv4Addr,
) {
    insert_rib(
        routes,
        prefix,
        RouteProtocol::Ospf,
        110,
        metric,
        eth1_nh(spine_ip),
        None,
    );
}

fn add_discard(routes: &mut BTreeMap<IpPrefix, Vec<RibRoute>>, prefix: IpPrefix) {
    insert_rib(
        routes,
        prefix,
        RouteProtocol::Static,
        1,
        0,
        RibNextHop::Discard,
        None,
    );
}

fn eth1_nh(spine_ip: Ipv4Addr) -> RibNextHop {
    RibNextHop::InterfaceAndIp {
        interface: "Ethernet1".to_string(),
        address: IpAddr::V4(spine_ip),
    }
}

fn make_bgp(
    prefix: IpPrefix,
    nh: IpAddr,
    as_path: &[u32],
    comms: &[&str],
    origin_router_id: Ipv4Addr,
    locally_originated: bool,
) -> BgpRoute {
    BgpRoute {
        prefix,
        next_hop: nh,
        is_ebgp: !locally_originated,
        weight: if locally_originated { 32768 } else { 0 },
        local_preference: 100,
        as_path: as_path.to_vec(),
        confed_as_path: Vec::new(),
        origin: BgpOrigin::Igp,
        med: 0,
        communities: comms.iter().map(|&s| s.to_string()).collect(),
        tag: None,
        origin_router_id,
        peer_ip: nh,
        locally_originated,
        aggregator: None,
        color: None,
        color2: None,
    }
}

fn build_symmetric_leaf_rib(
    local_lan: IpPrefix,
    loopback: IpPrefix,
    uplink_subnet: IpPrefix,
    spine_ip: Ipv4Addr,
    extra_remote: Option<IpPrefix>,
) -> VrfRib {
    let mut routes = BTreeMap::new();
    for (pfx, iface) in [
        (local_lan, "Ethernet2"),
        (loopback, "Loopback0"),
        (uplink_subnet, "Ethernet1"),
    ] {
        add_conn(&mut routes, pfx, iface);
    }
    for i in 0u8..16 {
        add_ospf(
            &mut routes,
            v4(10, 10, i, 0, 24),
            u32::from(i) * 10 + 20,
            spine_ip,
        );
    }
    insert_rib(
        &mut routes,
        v4(172, 16, 0, 0, 16),
        RouteProtocol::Ebgp,
        20,
        50_000,
        eth1_nh(spine_ip),
        Some(42),
    );
    add_discard(&mut routes, v4(192, 0, 2, 0, 24));
    if let Some(pfx) = extra_remote {
        add_ospf(&mut routes, pfx, 30, spine_ip);
    }
    VrfRib::from_routes_map(DEFAULT_VRF, routes)
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn shared_rib_cache_shares_remote_entries_across_symmetric_routers() {
    // leaf-1 has a local connected prefix that sorts BEFORE remote 10.10.0.0/24,
    // while leaf-2 has one that sorts AFTER; remote ordinals must still match.
    let rib1 = build_symmetric_leaf_rib(
        v4(10, 0, 0, 0, 30),
        v4(192, 0, 2, 1, 32),
        v4(198, 51, 100, 0, 30),
        Ipv4Addr::new(198, 51, 100, 1),
        None,
    );
    let rib2 = build_symmetric_leaf_rib(
        v4(10, 250, 0, 0, 30),
        v4(192, 0, 2, 2, 32),
        v4(198, 51, 100, 4, 30),
        Ipv4Addr::new(198, 51, 100, 5),
        None,
    );
    let rib3 = build_symmetric_leaf_rib(
        v4(10, 251, 0, 0, 30),
        v4(192, 0, 2, 3, 32),
        v4(198, 51, 100, 8, 30),
        Ipv4Addr::new(198, 51, 100, 9),
        Some(v4(203, 0, 113, 0, 24)),
    );

    let mut arena = RouteArena::new();
    let mut packed1 = PackedVrfRib::from_vrf_rib(&rib1, &mut arena);
    let mut packed2 = PackedVrfRib::from_vrf_rib(&rib2, &mut arena);
    let mut packed3 = PackedVrfRib::from_vrf_rib(&rib3, &mut arena);

    let mut cache = SharedRibCache::new();
    cache.intern_rib(&mut packed1);
    cache.intern_rib(&mut packed2);

    assert!(
        Arc::ptr_eq(packed1.shared_remote(), packed2.shared_remote()),
        "symmetric leaves must share the exact same Arc<[PackedRibEntry]> for remote routes"
    );
    assert_eq!(cache.unique_rib_count(), 1);
    assert_eq!(packed1.local_entries().len(), 4);
    assert_eq!(packed2.local_entries().len(), 4);
    assert_ne!(packed1.local_entries(), packed2.local_entries());
    assert_eq!(packed1.len(), 21);
    assert_eq!(packed1.iter().count(), packed1.len());

    // Exact lossless round-trip with each leaf's concrete spine IP and local routes.
    assert_eq!(packed1.to_vrf_rib(&arena), rib1);
    assert_eq!(packed2.to_vrf_rib(&arena), rib2);

    // Read-only binding getters and metric/tag decoder match per-device concrete state.
    assert_eq!(
        packed1.ifaces().first().map(String::as_str),
        Some("Ethernet1")
    );
    assert_eq!(
        packed1.neighbors(),
        &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))]
    );
    assert_eq!(
        packed2.neighbors(),
        &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))]
    );
    assert_eq!(packed1.next_vrfs().len(), 0);
    let tagged_hit = packed1.lookup_prefix(v4(172, 16, 0, 0, 16), &arena);
    assert_eq!(tagged_hit.len(), 1);
    assert_eq!(packed1.decode_metric_tag(tagged_hit[0]), (50_000, Some(42)));

    // Lookup works for both local connected prefixes and shared remote prefixes.
    assert_eq!(packed1.lookup_prefix(v4(10, 0, 0, 0, 30), &arena).len(), 1);
    assert_eq!(packed1.lookup_prefix(v4(10, 10, 5, 0, 24), &arena).len(), 1);
    assert_eq!(
        packed1.lookup_prefix(v4(10, 250, 0, 0, 30), &arena).len(),
        0
    );
    assert_eq!(
        packed2.lookup_prefix(v4(10, 250, 0, 0, 30), &arena).len(),
        1
    );
    assert_eq!(packed2.lookup_prefix(v4(10, 10, 5, 0, 24), &arena).len(), 1);

    // Divergent remote routes do not share the Arc.
    cache.intern_rib(&mut packed3);
    assert!(!Arc::ptr_eq(
        packed1.shared_remote(),
        packed3.shared_remote()
    ));
    assert_eq!(cache.unique_rib_count(), 2);
    assert_eq!(packed3.to_vrf_rib(&arena), rib3);
}

#[test]
fn shared_rib_cache_shares_identical_bgp_tables() {
    let comms = ["65000:100", "no-export"];
    let mk_loc = |peer_octet, rid_octet| -> BTreeMap<IpPrefix, BgpRoute> {
        (0u8..8)
            .map(|i| {
                let pfx = v4(10, 20, i, 0, 24);
                let mut r = make_bgp(
                    pfx,
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, peer_octet)),
                    &[65001, 65002],
                    &comms,
                    Ipv4Addr::new(192, 0, 2, rid_octet),
                    false,
                );
                r.med = 10;
                (pfx, r)
            })
            .collect()
    };
    let loc1 = mk_loc(1, 10);
    let loc2 = mk_loc(5, 20);
    let mut loc3 = loc1.clone();
    let extra = v4(203, 0, 113, 0, 24);
    let mut extra_r = make_bgp(
        extra,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        &[65001],
        &[],
        Ipv4Addr::new(192, 0, 2, 10),
        false,
    );
    extra_r.local_preference = 150;
    loc3.insert(extra, extra_r);

    let mut arena = RouteArena::new();
    let mut bgp1 = PackedBgpTable::from_bgp_loc_rib(&loc1, &mut arena);
    let mut bgp2 = PackedBgpTable::from_bgp_loc_rib(&loc2, &mut arena);
    let mut bgp3 = PackedBgpTable::from_bgp_loc_rib(&loc3, &mut arena);

    let mut cache = SharedRibCache::new();
    cache.intern_bgp(&mut bgp1);
    cache.intern_bgp(&mut bgp2);
    assert!(
        Arc::ptr_eq(bgp1.entries(), bgp2.entries()),
        "symmetric BGP tables must share the exact same Arc<[PackedBgpEntry]>"
    );
    assert_eq!(cache.unique_bgp_count(), 1);
    assert_eq!(bgp1.to_bgp_loc_rib(&arena), loc1);
    assert_eq!(bgp2.to_bgp_loc_rib(&arena), loc2);

    cache.intern_bgp(&mut bgp3);
    assert!(!Arc::ptr_eq(bgp1.entries(), bgp3.entries()));
    assert_eq!(cache.unique_bgp_count(), 2);
    assert_eq!(bgp3.to_bgp_loc_rib(&arena), loc3);
}

fn build_test_bgp_loc_rib(peer_octet: u8, router_id_octet: u8) -> BTreeMap<IpPrefix, BgpRoute> {
    (0u8..4)
        .map(|i| {
            let pfx = v4(10, 30, i, 0, 24);
            (
                pfx,
                make_bgp(
                    pfx,
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, peer_octet)),
                    &[65001],
                    &["65000:200"],
                    Ipv4Addr::new(192, 0, 2, router_id_octet),
                    false,
                ),
            )
        })
        .collect()
}

fn assert_weak_cache_lifecycle<T, E>(
    cache: &mut SharedRibCache,
    mut make_pair: impl FnMut() -> (T, T, T),
    mut intern: impl FnMut(&mut SharedRibCache, &mut T),
    shared_arc: impl Fn(&T) -> &Arc<[E]>,
    unique_count: impl Fn(&SharedRibCache) -> usize,
) {
    let (mut a, mut b, mut c) = make_pair();
    intern(cache, &mut a);
    intern(cache, &mut b);
    assert!(Arc::ptr_eq(shared_arc(&a), shared_arc(&b)));
    assert_eq!(unique_count(cache), 1);

    drop(a);
    assert_eq!(unique_count(cache), 1);
    drop(b);
    assert_eq!(unique_count(cache), 0);

    intern(cache, &mut c);
    assert_eq!(unique_count(cache), 1);
    drop(c);
    assert_eq!(unique_count(cache), 0);
    cache.prune_dead();
}

#[test]
fn shared_rib_cache_weak_releases_superseded_slices() {
    let rib1 = build_symmetric_leaf_rib(
        v4(10, 0, 0, 0, 30),
        v4(192, 0, 2, 1, 32),
        v4(198, 51, 100, 0, 30),
        Ipv4Addr::new(198, 51, 100, 1),
        None,
    );
    let rib2 = build_symmetric_leaf_rib(
        v4(10, 250, 0, 0, 30),
        v4(192, 0, 2, 2, 32),
        v4(198, 51, 100, 4, 30),
        Ipv4Addr::new(198, 51, 100, 5),
        None,
    );

    let mut arena = RouteArena::new();
    let mut cache = SharedRibCache::new();

    // PackedVrfRib deduplication and release on drop.
    assert_weak_cache_lifecycle(
        &mut cache,
        || {
            (
                PackedVrfRib::from_vrf_rib(&rib1, &mut arena),
                PackedVrfRib::from_vrf_rib(&rib2, &mut arena),
                PackedVrfRib::from_vrf_rib(&rib1, &mut arena),
            )
        },
        SharedRibCache::intern_rib,
        PackedVrfRib::shared_remote,
        SharedRibCache::unique_rib_count,
    );
    assert!(cache.internal_tables_empty().0);

    // PackedBgpTable deduplication and release on drop.
    let loc1 = build_test_bgp_loc_rib(1, 10);
    let loc2 = build_test_bgp_loc_rib(5, 20);
    assert_weak_cache_lifecycle(
        &mut cache,
        || {
            (
                PackedBgpTable::from_bgp_loc_rib(&loc1, &mut arena),
                PackedBgpTable::from_bgp_loc_rib(&loc2, &mut arena),
                PackedBgpTable::from_bgp_loc_rib(&loc1, &mut arena),
            )
        },
        SharedRibCache::intern_bgp,
        PackedBgpTable::entries,
        SharedRibCache::unique_bgp_count,
    );
    assert_eq!(cache.internal_tables_empty(), (true, true, true, true));
}

fn build_sibling_leaf_rib(leaf: u8, leaf_count: u8, extra_remote: Option<IpPrefix>) -> VrfRib {
    let spine_ip = Ipv4Addr::new(198, 51, 100, leaf.wrapping_mul(2).wrapping_add(1));
    let mut routes = BTreeMap::new();
    for (pfx, iface) in [
        (v4(10, 1, leaf, 0, 24), "Ethernet2"),
        (v4(192, 0, 2, leaf, 32), "Loopback0"),
        (v4(198, 51, 100, leaf.wrapping_mul(2), 31), "Ethernet1"),
    ] {
        add_conn(&mut routes, pfx, iface);
    }
    for s in 0u8..10 {
        add_discard(&mut routes, v4(10, 2, leaf, s * 16, 28));
    }
    for peer in (0..leaf_count).filter(|&p| p != leaf) {
        insert_rib(
            &mut routes,
            v4(10, 1, peer, 0, 24),
            RouteProtocol::Ebgp,
            20,
            0,
            eth1_nh(spine_ip),
            None,
        );
    }
    for r in 0u8..80 {
        add_ospf(
            &mut routes,
            v4(172, 16, r, 0, 24),
            20 + u32::from(r),
            spine_ip,
        );
    }
    if let Some(pfx) = extra_remote {
        add_ospf(&mut routes, pfx, 50, spine_ip);
    }
    VrfRib::from_routes_map(DEFAULT_VRF, routes)
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn masked_rib_base_sharing_collapses_100_sibling_leaves_to_one_arc() {
    const LEAF_COUNT: u8 = 100;
    let mut arena = RouteArena::new();
    let mut cache = SharedRibCache::new();
    let extra_only_on_leaf0 = v4(198, 18, 255, 0, 24);
    let mut orig_ribs = Vec::with_capacity(usize::from(LEAF_COUNT));
    let mut unshared_packed = Vec::with_capacity(usize::from(LEAF_COUNT));
    let mut packed_ribs = Vec::with_capacity(usize::from(LEAF_COUNT));

    for leaf in 0..LEAF_COUNT {
        let extra = (leaf == 0).then_some(extra_only_on_leaf0);
        let rib = build_sibling_leaf_rib(leaf, LEAF_COUNT, extra);
        let mut packed = PackedVrfRib::from_vrf_rib(&rib, &mut arena);
        let unshared = packed.clone();
        cache.intern_rib(&mut packed);
        orig_ribs.push(rib);
        unshared_packed.push(unshared);
        packed_ribs.push(packed);
    }

    assert_eq!(cache.unique_rib_count(), 1);
    for leaf in 0..usize::from(LEAF_COUNT) {
        assert!(Arc::ptr_eq(
            packed_ribs[0].shared_remote(),
            packed_ribs[leaf].shared_remote()
        ));
        assert_eq!(packed_ribs[leaf].to_vrf_rib(&arena), orig_ribs[leaf]);
        assert_eq!(packed_ribs[leaf].iter().count(), packed_ribs[leaf].len());
        assert_eq!(packed_ribs[leaf], unshared_packed[leaf]);

        let leaf_u8 = u8::try_from(leaf).expect("leaf fits in u8");
        let own_hits = packed_ribs[leaf].lookup_prefix(v4(10, 1, leaf_u8, 0, 24), &arena);
        assert_eq!(own_hits.len(), 1);
        assert_eq!(own_hits[0].protocol(), RouteProtocol::Connected);

        let peer_lan = v4(10, 1, (leaf_u8 + 1) % LEAF_COUNT, 0, 24);
        let peer_hits = packed_ribs[leaf].lookup_prefix(peer_lan, &arena);
        assert_eq!(peer_hits.len(), 1);
        assert_eq!(peer_hits[0].protocol(), RouteProtocol::Ebgp);

        let extra_hits = packed_ribs[leaf].lookup_prefix(extra_only_on_leaf0, &arena);
        assert_eq!(extra_hits.len(), usize::from(leaf == 0));
    }

    drop(packed_ribs);
    drop(unshared_packed);
    cache.prune_dead();
    assert_eq!(cache.unique_rib_count(), 0);
    assert!(cache.internal_tables_empty().0);
    assert!(cache.internal_tables_empty().2);
}

fn build_sibling_leaf_bgp_loc(
    leaf: u8,
    leaf_count: u8,
    extra_remote: Option<IpPrefix>,
) -> BTreeMap<IpPrefix, BgpRoute> {
    let spine_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, leaf + 1));
    let router_id = Ipv4Addr::new(192, 0, 2, leaf + 1);
    let mut loc: BTreeMap<IpPrefix, BgpRoute> = (0..leaf_count)
        .map(|peer| {
            let pfx = v4(10, 20, peer, 0, 24);
            let is_self = peer == leaf;
            let nh = if is_self {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                spine_ip
            };
            let as_path: &[u32] = if is_self { &[] } else { &[65000, 65100] };
            (
                pfx,
                make_bgp(pfx, nh, as_path, &["65000:100"], router_id, is_self),
            )
        })
        .collect();
    if let Some(pfx) = extra_remote {
        let mut r = make_bgp(pfx, spine_ip, &[65000], &[], router_id, false);
        r.med = 5;
        loc.insert(pfx, r);
    }
    loc
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn masked_bgp_base_sharing_collapses_100_sibling_leaves_to_one_arc() {
    const LEAF_COUNT: u8 = 100;
    let mut arena = RouteArena::new();
    let mut cache = SharedRibCache::new();
    let extra_only_on_leaf0 = v4(198, 18, 254, 0, 24);

    let mut orig_locs = Vec::with_capacity(usize::from(LEAF_COUNT));
    let mut unshared_tables = Vec::with_capacity(usize::from(LEAF_COUNT));
    let mut packed_tables = Vec::with_capacity(usize::from(LEAF_COUNT));

    for leaf in 0..LEAF_COUNT {
        let extra = (leaf == 0).then_some(extra_only_on_leaf0);
        let loc = build_sibling_leaf_bgp_loc(leaf, LEAF_COUNT, extra);
        let mut packed = PackedBgpTable::from_bgp_loc_rib(&loc, &mut arena);
        let unshared = packed.clone();
        cache.intern_bgp(&mut packed);
        orig_locs.push(loc);
        unshared_tables.push(unshared);
        packed_tables.push(packed);
    }

    assert_eq!(cache.unique_bgp_count(), 1);
    for leaf in 0..usize::from(LEAF_COUNT) {
        assert!(Arc::ptr_eq(
            packed_tables[0].entries(),
            packed_tables[leaf].entries()
        ));
        assert_eq!(packed_tables[leaf].to_bgp_loc_rib(&arena), orig_locs[leaf]);
        assert_eq!(
            packed_tables[leaf].iter().count(),
            packed_tables[leaf].len()
        );
        assert_eq!(packed_tables[leaf], unshared_tables[leaf]);

        let expected_multi: BTreeMap<IpPrefix, Vec<BgpRoute>> = orig_locs[leaf]
            .iter()
            .map(|(&p, r)| (p, vec![r.clone()]))
            .collect();
        assert_eq!(packed_tables[leaf].to_bgp_multi_rib(&arena), expected_multi);

        let leaf_u8 = u8::try_from(leaf).expect("leaf fits in u8");
        let own_hits = packed_tables[leaf].lookup_prefix(v4(10, 20, leaf_u8, 0, 24), &arena);
        assert_eq!(own_hits.len(), 1);
        assert!(
            arena
                .path_attrs
                .get(own_hits[0].attr)
                .expect("valid attr")
                .locally_originated
        );

        let peer_pfx = v4(10, 20, (leaf_u8 + 1) % LEAF_COUNT, 0, 24);
        let peer_hits = packed_tables[leaf].lookup_prefix(peer_pfx, &arena);
        assert_eq!(peer_hits.len(), 1);
        assert!(
            !arena
                .path_attrs
                .get(peer_hits[0].attr)
                .expect("valid attr")
                .locally_originated
        );

        let extra_hits = packed_tables[leaf].lookup_prefix(extra_only_on_leaf0, &arena);
        assert_eq!(extra_hits.len(), usize::from(leaf == 0));
    }

    drop(packed_tables);
    drop(unshared_tables);
    cache.prune_dead();
    assert_eq!(cache.unique_bgp_count(), 0);
    assert!(cache.internal_tables_empty().1);
    assert!(cache.internal_tables_empty().3);
}

fn make_test_path_attrs(med: u32, as_path: &[u32]) -> BgpPathAttrs {
    BgpPathAttrs {
        weight: 0,
        local_pref: 100,
        med,
        origin: BgpOrigin::Igp,
        is_ebgp: true,
        locally_originated: false,
        tag: None,
        as_path: as_path.into(),
        confed_as_path: Box::new([]),
        communities: Box::new([]),
        ext_communities: Box::new([]),
        aggregator: None,
        color: None,
        color2: None,
    }
}

#[test]
fn layered_arena_swisstable_resize_and_lookup_parity() {
    let mut arena = RouteArena::new();

    // Insert 1,024 distinct IPv4 prefixes across multiple SwissTable resizes.
    let mut expected_prefixes = Vec::with_capacity(1024);
    for i in 0u16..1024 {
        let pfx = v4(10, (i >> 8) as u8, (i & 0xFF) as u8, 0, 24);
        let id = arena.prefixes.intern(pfx);
        assert_eq!(id, PrefixId(u32::from(i)));
        expected_prefixes.push((pfx, id));
    }
    for &(pfx, id) in &expected_prefixes {
        assert_eq!(arena.prefixes.lookup(pfx), Some(id));
        assert_eq!(arena.prefixes.get(id), Some(pfx));
        assert_eq!(arena.prefixes.intern(pfx), id);
        if let IpPrefix::V4(ipv4) = pfx {
            assert_eq!(
                arena
                    .prefixes
                    .lookup_v4_bits(ipv4.addr().to_bits(), ipv4.prefix_len()),
                Some(id)
            );
        }
    }
    assert_eq!(arena.prefixes.len(), 1024);
}

#[test]
fn layered_arena_swisstable_single_copy_bytes_and_nh_groups() {
    let mut arena = RouteArena::new();

    // Insert 300 distinct BgpPathAttrs and verify SwissTable single-copy memory savings:
    // entries are NOT duplicated in the hash index (index uses ~5 B/slot, not size_of::<BgpPathAttrs>()).
    for i in 0u32..300 {
        let attrs = make_test_path_attrs(i, &[65000 + i]);
        let id = arena.path_attrs.intern(attrs.clone());
        assert_eq!(id, PathAttrId(i));
        assert_eq!(arena.path_attrs.lookup(&attrs), Some(id));
        assert_eq!(arena.path_attrs.get(id), Some(&attrs));
    }
    assert_eq!(arena.path_attrs.len(), 300);
    let duplicate_fxhashmap_lower_bound =
        arena.path_attrs.entries_capacity() * size_of::<BgpPathAttrs>() * 2;
    assert!(
        arena.path_attrs.approx_bytes() < duplicate_fxhashmap_lower_bound,
        "SwissTable index must not duplicate BgpPathAttrs entries"
    );

    // Insert 300 distinct NextHopGroups and verify lookup/get parity.
    for i in 0u16..300 {
        let nh = vec![CompactNextHop::Forward {
            iface: IfaceOrdinal(i),
            neighbor: NeighborSlot(i),
        }];
        let id = arena.next_hop_groups.intern(nh.clone());
        assert_eq!(id, NextHopGroupId(u32::from(i)));
        assert_eq!(arena.next_hop_groups.lookup(&nh), Some(id));
        assert_eq!(arena.next_hop_groups.get(id), Some(nh.as_slice()));
    }
    assert_eq!(arena.next_hop_groups.len(), 300);
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn prefix_arena_chained_forks_are_o1_and_preserve_id_stability() {
    let mut root = RouteArena::new();
    let mut history: Vec<(
        IpPrefix,
        PrefixId,
        BgpPathAttrs,
        PathAttrId,
        Vec<CompactNextHop>,
        NextHopGroupId,
    )> = Vec::new();

    // Seed root with initial entries.
    for i in 0u8..8 {
        let pfx = v4(10, 0, i, 0, 24);
        let pid = root.prefixes.intern(pfx);
        let attrs = make_test_path_attrs(u32::from(i), &[65000, u32::from(i)]);
        let aid = root.path_attrs.intern(attrs.clone());
        let nh = vec![CompactNextHop::Connected {
            iface: IfaceOrdinal(u16::from(i)),
        }];
        let nid = root.next_hop_groups.intern(nh.clone());
        history.push((pfx, pid, attrs, aid, nh, nid));
    }

    // First fork: verify v4_index parent Arc is shared in O(1) without deep cloning.
    let mut current = root.fork();
    assert!(
        root.prefixes.shares_v4_parent_with(&current.prefixes),
        "PrefixArena::fork must share frozen v4 parent Arc in O(1)"
    );

    // Chain 16 forks deep (> MAX_LAYER_DEPTH = 8 to exercise depth-bounded compaction),
    // also spawning an independent sibling branch at depth 4.
    let mut sibling_branch: Option<(RouteArena, IpPrefix, PrefixId)> = None;
    for depth in 1u8..=16 {
        let pfx = v4(10, depth, 1, 0, 24);
        let pid = current.prefixes.intern(pfx);
        let attrs = make_test_path_attrs(1000 + u32::from(depth), &[65100 + u32::from(depth)]);
        let aid = current.path_attrs.intern(attrs.clone());
        let nh = vec![CompactNextHop::Forward {
            iface: IfaceOrdinal(u16::from(depth)),
            neighbor: NeighborSlot(u16::from(depth)),
        }];
        let nid = current.next_hop_groups.intern(nh.clone());
        history.push((pfx, pid, attrs, aid, nh, nid));

        if depth == 4 {
            let mut sib = current.fork();
            let sib_pfx = v4(198, 18, 99, 0, 24);
            let sib_id = sib.prefixes.intern(sib_pfx);
            sibling_branch = Some((sib, sib_pfx, sib_id));
        }

        let next = current.fork();
        // Verify strict parent/child ID stability for every ancestor entry.
        for (h_pfx, h_pid, h_attrs, h_aid, h_nh, h_nid) in &history {
            assert_eq!(next.prefixes.get(*h_pid), current.prefixes.get(*h_pid));
            assert_eq!(next.prefixes.get(*h_pid), Some(*h_pfx));
            assert_eq!(next.prefixes.lookup(*h_pfx), Some(*h_pid));
            if let IpPrefix::V4(ipv4) = *h_pfx {
                assert_eq!(
                    next.prefixes
                        .lookup_v4_bits(ipv4.addr().to_bits(), ipv4.prefix_len()),
                    Some(*h_pid)
                );
            }
            assert_eq!(next.path_attrs.get(*h_aid), Some(h_attrs));
            assert_eq!(next.path_attrs.lookup(h_attrs), Some(*h_aid));
            assert_eq!(next.next_hop_groups.get(*h_nid), Some(h_nh.as_slice()));
            assert_eq!(next.next_hop_groups.lookup(h_nh), Some(*h_nid));
        }

        // Depth-bounded compaction keeps chain depth <= MAX_LAYER_DEPTH.
        let (v4_depth, inner_depth, max_depth) = next.prefixes.layer_depths();
        assert!(
            v4_depth <= max_depth,
            "v4_index depth {v4_depth} exceeded bound {max_depth}",
        );
        assert!(
            inner_depth <= max_depth,
            "prefix LayeredArena depth {inner_depth} exceeded bound {max_depth}",
        );

        current = next;
    }

    // Re-interning any ancestor entry in the deepest child returns the exact ancestor ID.
    let len_before = current.prefixes.len();
    for (h_pfx, h_pid, h_attrs, h_aid, h_nh, h_nid) in &history {
        assert_eq!(current.prefixes.intern(*h_pfx), *h_pid);
        assert_eq!(current.path_attrs.intern(h_attrs.clone()), *h_aid);
        assert_eq!(current.next_hop_groups.intern(h_nh.clone()), *h_nid);
    }
    assert_eq!(current.prefixes.len(), len_before);

    // Sibling branch stayed isolated from main chain and preserved its own entry.
    let (sib, sib_pfx, sib_id) = sibling_branch.expect("sibling branch created");
    assert_eq!(sib.prefixes.lookup(sib_pfx), Some(sib_id));
    assert_eq!(sib.prefixes.get(sib_id), Some(sib_pfx));
    assert_eq!(current.prefixes.lookup(sib_pfx), None);
}

#[test]
fn route_arena_limits_enforces_prefix_and_nh_caps() {
    let defaults = RouteArenaLimits::default();
    assert_eq!(defaults.max_prefixes, 4_000_000);
    assert_eq!(defaults.max_path_attrs, 2_000_000);
    assert_eq!(defaults.max_nh_groups, 1_000_000);
    assert_eq!(defaults.max_ext_communities, 500_000);

    let limits = RouteArenaLimits {
        max_prefixes: 2,
        max_path_attrs: 2,
        max_nh_groups: 2,
        max_ext_communities: 2,
    };
    let mut arena = RouteArena::with_limits(limits);
    assert_eq!(arena.limits(), limits);

    let p0 = arena.try_intern_prefix(v4(10, 0, 0, 0, 24)).expect("p0");
    let p1 = arena.try_intern_prefix(v4(10, 0, 1, 0, 24)).expect("p1");
    assert_eq!(arena.try_intern_prefix(v4(10, 0, 0, 0, 24)), Ok(p0));
    assert_eq!(
        arena.try_intern_prefix(v4(10, 0, 2, 0, 24)),
        Err(ArenaLimitError {
            kind: ArenaKind::Prefixes,
            limit: 2,
            attempted: 3,
        })
    );
    assert_eq!(p1, PrefixId(1));

    let n0 = arena
        .try_intern_nh_group(vec![CompactNextHop::Discard])
        .expect("n0");
    let _n1 = arena
        .try_intern_nh_group(vec![CompactNextHop::Connected {
            iface: IfaceOrdinal(0),
        }])
        .expect("n1");
    assert_eq!(
        arena.try_intern_nh_group(vec![CompactNextHop::Discard]),
        Ok(n0)
    );
    assert_eq!(
        arena.try_intern_nh_group(vec![CompactNextHop::Connected {
            iface: IfaceOrdinal(1),
        }]),
        Err(ArenaLimitError {
            kind: ArenaKind::NextHopGroups,
            limit: 2,
            attempted: 3,
        })
    );

    // Forked child inherits limits and counts parent entries toward the ceiling.
    let mut child = arena.fork();
    assert_eq!(child.limits(), limits);
    assert_eq!(child.try_intern_prefix(v4(10, 0, 0, 0, 24)), Ok(p0));
    assert_eq!(
        child.try_intern_prefix(v4(10, 9, 9, 0, 24)),
        Err(ArenaLimitError {
            kind: ArenaKind::Prefixes,
            limit: 2,
            attempted: 3,
        })
    );
}

#[test]
fn route_arena_limits_enforces_path_attr_and_ext_community_caps() {
    let mut arena = RouteArena::with_limits(RouteArenaLimits {
        max_prefixes: 2,
        max_path_attrs: 2,
        max_nh_groups: 2,
        max_ext_communities: 2,
    });

    let e0 = arena.try_intern_ext_community("rt:65000:1").expect("ext0");
    let _e1 = arena.try_intern_ext_community("rt:65000:2").expect("ext1");
    assert_eq!(arena.try_intern_ext_community("rt:65000:1"), Ok(e0));
    let ext_err = arena
        .try_intern_ext_community("rt:65000:3")
        .expect_err("ext limit hit");
    assert_eq!(
        ext_err,
        ArenaLimitError {
            kind: ArenaKind::ExtCommunities,
            limit: 2,
            attempted: 3,
        }
    );
    assert!(ext_err.to_string().contains("extended communities"));

    let a0 = arena
        .try_intern_path_attrs(make_test_path_attrs(10, &[65001]))
        .expect("a0");
    let _a1 = arena
        .try_intern_path_attrs(make_test_path_attrs(20, &[65002]))
        .expect("a1");
    assert_eq!(
        arena.try_intern_path_attrs(make_test_path_attrs(10, &[65001])),
        Ok(a0)
    );
    assert_eq!(
        arena.try_intern_path_attrs(make_test_path_attrs(30, &[65003])),
        Err(ArenaLimitError {
            kind: ArenaKind::PathAttrs,
            limit: 2,
            attempted: 3,
        })
    );

    let route_with_new_ext = make_bgp(
        v4(10, 0, 0, 0, 24),
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        &[65001],
        &["rt:65000:999"],
        Ipv4Addr::new(192, 0, 2, 1),
        false,
    );
    assert_eq!(
        arena
            .path_attrs
            .try_intern_from_bgp_route(&route_with_new_ext),
        Err(ArenaLimitError {
            kind: ArenaKind::ExtCommunities,
            limit: 2,
            attempted: 3,
        })
    );
}
