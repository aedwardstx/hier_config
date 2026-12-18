//! Unit and integration tests for Recommendations #4 and #5:
//! - `Dataplane::from_snapshot_with_topology` & `from_snapshot_arc_with_topology`
//! - Parallel initial RIB computation equivalence across >= 32 devices
//! - Dirty-set control-plane convergence equivalence (oscillating nodes isolated from 50 clean nodes)
//! - Compact `RouteArena` + `PackedVrfRib` / `PackedBgpTable` storage & `memory_stats()`

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    BgpRoute, Dataplane, PackedBgpTable, RouteArena, TrackEvaluator,
    compute_device_ribs_with_tracks,
};
use hier_config_ir::{
    BgpOrigin, DEFAULT_VRF, IpPrefix, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::NetworkSnapshot;

fn parse_device(platform: Platform, text: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, text).expect("parse vendor config");
    lower_tree(&tree).expect("config should lower cleanly")
}

fn v4_prefix(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
}

fn build_bgp_ospf_pair_snapshot() -> NetworkSnapshot {
    let r1 = "\
hostname r1
interface Loopback0
 ip address 192.0.2.1/32
interface Ethernet1
 no switchport
 ip address 198.51.100.1/30
router bgp 65001
 router-id 192.0.2.1
 neighbor 198.51.100.2 remote-as 65002
 network 192.0.2.1/32
";
    let r2 = "\
hostname r2
interface Loopback0
 ip address 192.0.2.2/32
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
router bgp 65002
 router-id 192.0.2.2
 neighbor 198.51.100.1 remote-as 65001
 network 192.0.2.2/32
";
    NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
}

fn assert_dataplanes_equivalent(expected: &Dataplane, actual: &Dataplane) {
    let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    for node in ["r1", "r2"] {
        assert_eq!(
            expected.vrf_rib(node, DEFAULT_VRF),
            actual.vrf_rib(node, DEFAULT_VRF)
        );
        assert_eq!(
            expected.bgp_routes(node, DEFAULT_VRF),
            actual.bgp_routes(node, DEFAULT_VRF)
        );
        assert_eq!(
            expected.bgp_multipath_routes(node, DEFAULT_VRF),
            actual.bgp_multipath_routes(node, DEFAULT_VRF)
        );
        assert_eq!(
            expected.backup_bgp_routes(node, DEFAULT_VRF),
            actual.backup_bgp_routes(node, DEFAULT_VRF)
        );
        assert_eq!(
            expected
                .vrf_fib(node, DEFAULT_VRF)
                .expect("expected fib")
                .lookup(dst),
            actual
                .vrf_fib(node, DEFAULT_VRF)
                .expect("actual fib")
                .lookup(dst)
        );
    }
    assert_eq!(expected.ribs(), actual.ribs());
    assert_eq!(
        expected.memory_stats().total_rib_routes,
        actual.memory_stats().total_rib_routes
    );
    assert_eq!(
        expected.memory_stats().unique_prefixes,
        actual.memory_stats().unique_prefixes
    );
}

#[test]
fn from_snapshot_with_topology_and_arc_reuse_and_equivalence() {
    let snap = build_bgp_ospf_pair_snapshot();
    let snap_arc = Arc::new(snap.clone());
    let topo_arc = Arc::new(snap.synthesize());

    let dp_default = Dataplane::from_snapshot(&snap);
    let dp_with_topo_eager =
        Dataplane::from_snapshot_with_topology(&snap, Arc::clone(&topo_arc), false);
    let dp_with_topo_lazy =
        Dataplane::from_snapshot_with_topology(&snap, Arc::clone(&topo_arc), true);
    let dp_arc_lazy = Dataplane::from_snapshot_arc_with_topology(
        Arc::clone(&snap_arc),
        Arc::clone(&topo_arc),
        true,
    );

    // Zero re-synthesis of topology and zero deep-clone of snapshot when Arc handles are passed.
    assert!(std::ptr::eq(
        dp_with_topo_eager.topology(),
        topo_arc.as_ref()
    ));
    assert!(std::ptr::eq(
        dp_with_topo_lazy.topology(),
        topo_arc.as_ref()
    ));
    assert!(std::ptr::eq(dp_arc_lazy.topology(), topo_arc.as_ref()));
    assert!(std::ptr::eq(dp_arc_lazy.snapshot(), snap_arc.as_ref()));

    // Lazy constructors defer FIB compilation until queried.
    assert_eq!(dp_with_topo_lazy.compiled_fib_count(), 0);
    assert_eq!(dp_arc_lazy.compiled_fib_count(), 0);
    assert_eq!(dp_with_topo_eager.compiled_fib_count(), 2);

    assert_dataplanes_equivalent(&dp_default, &dp_with_topo_eager);
    assert_dataplanes_equivalent(&dp_default, &dp_with_topo_lazy);
    assert_dataplanes_equivalent(&dp_default, &dp_arc_lazy);
}

#[test]
fn parallel_initial_ribs_match_serial_across_32_devices() {
    let mut snap = NetworkSnapshot::new();
    for i in 0u8..32 {
        let name = format!("dev-{i:02}");
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(name.clone());

        let mut eth0 = NeutralInterface::new("Ethernet0");
        eth0.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(10, i, 0, 1), 24).expect("v4"));
        cfg.interfaces.insert(eth0.name.clone(), eth0);

        let mut lo0 = NeutralInterface::new("Loopback0");
        lo0.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, i + 1), 32).expect("lo"));
        cfg.interfaces.insert(lo0.name.clone(), lo0);

        cfg.routing.static_routes.push(StaticRoute {
            prefix: v4_prefix(203, 0, 113, i.wrapping_mul(4), 30),
            next_hop: StaticRouteNextHop::InterfaceAndIp {
                interface: "Ethernet0".to_string(),
                address: IpAddr::V4(Ipv4Addr::new(10, i, 0, 2)),
            },
            vrf: DEFAULT_VRF.to_string(),
            admin_distance: None,
            tag: Some(u32::from(i)),
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });
        cfg.routing.static_routes.push(StaticRoute {
            prefix: v4_prefix(198, 51, 100, i.wrapping_mul(4), 30),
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

        snap = snap.with_device(name, NeutralDeviceConfig::from_model(cfg));
    }

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    assert_eq!(dp.report().iterations, 1);

    let tracks = TrackEvaluator::new();
    for (name, dev) in snap.devices() {
        let expected = compute_device_ribs_with_tracks(&dev.neutral, &tracks);
        assert_eq!(dp.device_ribs(name), Some(&expected));
        assert_eq!(
            dp.vrf_rib(name, DEFAULT_VRF),
            expected.get(DEFAULT_VRF),
            "vrf_rib mismatch for {name}"
        );
    }
}

fn add_50_clean_bgp_devices(mut snap: NetworkSnapshot) -> NetworkSnapshot {
    // 25 independent clean eBGP pairs (50 devices total) with distinct /30 links and loopbacks.
    for pair in 0u8..25 {
        let a_name = format!("clean-{pair:02}-a");
        let b_name = format!("clean-{pair:02}-b");
        let a_as = 65100u32 + u32::from(pair) * 2;
        let b_as = a_as + 1;
        let a_ip = format!("10.200.{pair}.1");
        let b_ip = format!("10.200.{pair}.2");
        let a_lo = format!("10.210.{pair}.1");
        let b_lo = format!("10.210.{pair}.2");

        let cfg_a = format!(
            "\
hostname {a_name}
interface Loopback0
 ip address {a_lo}/32
interface Ethernet1
 no switchport
 ip address {a_ip}/30
router bgp {a_as}
 router-id {a_lo}
 neighbor {b_ip} remote-as {b_as}
 network {a_lo}/32
"
        );
        let cfg_b = format!(
            "\
hostname {b_name}
interface Loopback0
 ip address {b_lo}/32
interface Ethernet1
 no switchport
 ip address {b_ip}/30
router bgp {b_as}
 router-id {b_lo}
 neighbor {a_ip} remote-as {a_as}
 network {b_lo}/32
"
        );
        snap = snap
            .with_device(a_name, parse_device(Platform::AristaEos, &cfg_a))
            .with_device(b_name, parse_device(Platform::AristaEos, &cfg_b));
    }
    snap
}

#[test]
#[allow(clippy::too_many_lines)]
fn dirty_set_convergence_isolates_oscillating_gadget_from_50_clean_nodes() {
    // Classic 3-router BGP Bad Gadget (osc1, osc2, osc3) anchored at origin osc0,
    // running alongside 50 completely clean eBGP nodes.
    let osc0 = "\
hostname osc0
interface Loopback0
 ip address 192.0.2.100/32
interface Ethernet1
 no switchport
 ip address 10.10.1.1/30
interface Ethernet2
 no switchport
 ip address 10.10.2.1/30
interface Ethernet3
 no switchport
 ip address 10.10.3.1/30
router bgp 65000
 router-id 10.10.0.0
 network 192.0.2.100/32
 neighbor 10.10.1.2 remote-as 65001
 neighbor 10.10.2.2 remote-as 65002
 neighbor 10.10.3.2 remote-as 65003
";
    let osc1 = "\
hostname osc1
interface Ethernet1
 no switchport
 ip address 10.10.1.2/30
interface Ethernet2
 no switchport
 ip address 10.11.12.1/30
interface Ethernet3
 no switchport
 ip address 10.11.31.2/30
route-map PREF_HIGH permit 10
 set local-preference 200
router bgp 65001
 router-id 10.10.0.1
 neighbor 10.10.1.1 remote-as 65000
 neighbor 10.11.12.2 remote-as 65002
 neighbor 10.11.12.2 route-map PREF_HIGH in
 neighbor 10.11.31.1 remote-as 65003
";
    let osc2 = "\
hostname osc2
interface Ethernet1
 no switchport
 ip address 10.10.2.2/30
interface Ethernet2
 no switchport
 ip address 10.11.12.2/30
interface Ethernet3
 no switchport
 ip address 10.11.23.1/30
route-map PREF_HIGH permit 10
 set local-preference 200
router bgp 65002
 router-id 10.10.0.2
 neighbor 10.10.2.1 remote-as 65000
 neighbor 10.11.12.1 remote-as 65001
 neighbor 10.11.23.2 remote-as 65003
 neighbor 10.11.23.2 route-map PREF_HIGH in
";
    let osc3 = "\
hostname osc3
interface Ethernet1
 no switchport
 ip address 10.10.3.2/30
interface Ethernet2
 no switchport
 ip address 10.11.23.2/30
interface Ethernet3
 no switchport
 ip address 10.11.31.1/30
route-map PREF_HIGH permit 10
 set local-preference 200
router bgp 65003
 router-id 10.10.0.3
 neighbor 10.10.3.1 remote-as 65000
 neighbor 10.11.23.1 remote-as 65002
 neighbor 10.11.31.2 remote-as 65001
 neighbor 10.11.31.2 route-map PREF_HIGH in
";

    let clean_only_snap = add_50_clean_bgp_devices(NetworkSnapshot::new());
    let clean_dp = Dataplane::from_snapshot(&clean_only_snap);
    assert!(clean_dp.report().converged);

    let combined_snap = add_50_clean_bgp_devices(
        NetworkSnapshot::new()
            .with_device("osc0", parse_device(Platform::AristaEos, osc0))
            .with_device("osc1", parse_device(Platform::AristaEos, osc1))
            .with_device("osc2", parse_device(Platform::AristaEos, osc2))
            .with_device("osc3", parse_device(Platform::AristaEos, osc3)),
    );

    let combined_dp = Dataplane::from_snapshot_with_max_iterations(&combined_snap, 24);
    assert!(!combined_dp.report().converged);
    assert_eq!(combined_dp.report().iterations, 24);
    assert_eq!(
        combined_dp.report().non_convergent_nodes,
        vec!["osc1".to_string(), "osc2".to_string(), "osc3".to_string()]
    );

    // Every one of the 50 clean nodes converged identically to the clean-only snapshot.
    for pair in 0u8..25 {
        for suffix in ["a", "b"] {
            let name = format!("clean-{pair:02}-{suffix}");
            assert_eq!(
                combined_dp.vrf_rib(&name, DEFAULT_VRF),
                clean_dp.vrf_rib(&name, DEFAULT_VRF),
                "RIB mismatch on clean node {name}"
            );
            assert_eq!(
                combined_dp.bgp_routes(&name, DEFAULT_VRF),
                clean_dp.bgp_routes(&name, DEFAULT_VRF),
                "BGP Loc-RIB mismatch on clean node {name}"
            );
        }
    }
}

#[test]
fn packed_bgp_multi_rib_preserves_rank_order_and_memory_stats_dedup() {
    let mut arena = RouteArena::new();
    let p = v4_prefix(203, 0, 113, 0, 24);

    let best = BgpRoute {
        prefix: p,
        next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        is_ebgp: true,
        weight: 0,
        local_preference: 200,
        as_path: vec![65001],
        confed_as_path: Vec::new(),
        origin: BgpOrigin::Igp,
        med: 10,
        communities: BTreeSet::from(["65001:100".to_string()]),
        tag: None,
        origin_router_id: Ipv4Addr::new(192, 0, 2, 1),
        peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        locally_originated: false,
        aggregator: None,
        color: None,
        color2: None,
    };
    let backup = BgpRoute {
        prefix: p,
        next_hop: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
        is_ebgp: true,
        weight: 0,
        local_preference: 100,
        as_path: vec![65002, 65001],
        confed_as_path: Vec::new(),
        origin: BgpOrigin::Igp,
        med: 50,
        communities: BTreeSet::from(["rt:65002:200".to_string()]),
        tag: Some(9),
        origin_router_id: Ipv4Addr::new(192, 0, 2, 2),
        peer_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
        locally_originated: false,
        aggregator: None,
        color: None,
        color2: None,
    };

    let mut multi = BTreeMap::new();
    multi.insert(p, vec![best.clone(), backup.clone()]);

    let packed = PackedBgpTable::from_bgp_multi_rib(&multi, &mut arena);
    assert_eq!(packed.len(), 2);
    let unpacked = packed.to_bgp_multi_rib(&arena);
    assert_eq!(unpacked, multi);
    assert_eq!(unpacked[&p][0], best);
    assert_eq!(unpacked[&p][1], backup);

    // Verify Dataplane memory_stats() is deterministic and reads packed storage directly.
    let snap = build_bgp_ospf_pair_snapshot();
    let dp = Dataplane::from_snapshot_lazy(&snap);
    let s1 = dp.memory_stats();
    let s2 = dp.memory_stats();
    assert_eq!(s1, s2);
    assert!(s1.unique_prefixes > 0);
    assert!(s1.unique_path_attrs > 0);
    assert!(s1.packed_route_bytes > 0);
    assert!(dp.packed_vrf_rib("r1", DEFAULT_VRF).is_some());
    assert!(dp.packed_bgp_routes("r1", DEFAULT_VRF).is_some());
    assert_eq!(dp.route_arena().prefixes.len(), s1.unique_prefixes);
}
