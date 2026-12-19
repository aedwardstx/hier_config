//! Unit and integration tests for Recommendations #4 and #5:
//! - `Dataplane::from_snapshot_with_topology` & `from_snapshot_arc_with_topology`
//! - Parallel initial RIB computation equivalence across >= 32 devices
//! - Dirty-set control-plane convergence equivalence (oscillating nodes isolated from 50 clean nodes)
//! - Compact `RouteArena` + `PackedVrfRib` / `PackedBgpTable` storage & `memory_stats()`

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_dataplane::{
    BgpRoute, Dataplane, PackedBgpTable, RouteArena, TrackEvaluator,
    compute_device_ribs_with_tracks,
};
use hier_config_ir::{BgpOrigin, DEFAULT_VRF, StaticRouteNextHop};
use hier_config_topology::NetworkSnapshot;

use crate::common::{
    from_model, ip4, model_with_ifaces, parse_device, static_route, v4_cidr as v4_prefix,
};

fn eos_ebgp_node(
    name: &str,
    lo: &str,
    eth_ip: &str,
    local_as: u32,
    peer_ip: &str,
    peer_as: u32,
) -> String {
    format!(
        "\
hostname {name}
interface Loopback0
 ip address {lo}/32
interface Ethernet1
 no switchport
 ip address {eth_ip}/30
router bgp {local_as}
 router-id {lo}
 neighbor {peer_ip} remote-as {peer_as}
 network {lo}/32
"
    )
}

fn build_bgp_ospf_pair_snapshot() -> NetworkSnapshot {
    NetworkSnapshot::new()
        .with_device(
            "r1",
            parse_device(
                Platform::AristaEos,
                &eos_ebgp_node(
                    "r1",
                    "192.0.2.1",
                    "198.51.100.1",
                    65001,
                    "198.51.100.2",
                    65002,
                ),
            ),
        )
        .with_device(
            "r2",
            parse_device(
                Platform::AristaEos,
                &eos_ebgp_node(
                    "r2",
                    "192.0.2.2",
                    "198.51.100.2",
                    65002,
                    "198.51.100.1",
                    65001,
                ),
            ),
        )
}

fn assert_dataplanes_equivalent(expected: &Dataplane, actual: &Dataplane) {
    let dst = ip4(192, 0, 2, 2);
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
        let mut cfg = model_with_ifaces(
            &name,
            &[
                ("Ethernet0", &format!("10.{i}.0.1/24")),
                ("Loopback0", &format!("192.0.2.{}/32", i + 1)),
            ],
        );

        let mut sr1 = static_route(
            DEFAULT_VRF,
            &format!("203.0.113.{}/30", i.wrapping_mul(4)),
            StaticRouteNextHop::InterfaceAndIp {
                interface: "Ethernet0".to_string(),
                address: ip4(10, i, 0, 2),
            },
        );
        sr1.tag = Some(u32::from(i));
        let sr2 = static_route(
            DEFAULT_VRF,
            &format!("198.51.100.{}/30", i.wrapping_mul(4)),
            StaticRouteNextHop::Discard,
        );
        cfg.routing.static_routes.extend([sr1, sr2]);
        snap = snap.with_device(name, from_model(cfg));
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
    for pair in 0u8..25 {
        let (a_name, b_name) = (format!("clean-{pair:02}-a"), format!("clean-{pair:02}-b"));
        let a_as = 65100u32 + u32::from(pair) * 2;
        let b_as = a_as + 1;
        let (a_ip, b_ip) = (format!("10.200.{pair}.1"), format!("10.200.{pair}.2"));
        let (a_lo, b_lo) = (format!("10.210.{pair}.1"), format!("10.210.{pair}.2"));
        snap = snap
            .with_device(
                a_name.clone(),
                parse_device(
                    Platform::AristaEos,
                    &eos_ebgp_node(&a_name, &a_lo, &a_ip, a_as, &b_ip, b_as),
                ),
            )
            .with_device(
                b_name.clone(),
                parse_device(
                    Platform::AristaEos,
                    &eos_ebgp_node(&b_name, &b_lo, &b_ip, b_as, &a_ip, a_as),
                ),
            );
    }
    snap
}

#[test]
fn dirty_set_convergence_isolates_oscillating_gadget_from_50_clean_nodes() {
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
    let osc = |idx, e2, e3, hi_p, hi_as, lo_p, lo_as| {
        format!(
            "\
hostname osc{idx}
interface Ethernet1
 no switchport
 ip address 10.10.{idx}.2/30
interface Ethernet2
 no switchport
 ip address {e2}
interface Ethernet3
 no switchport
 ip address {e3}
route-map PREF_HIGH permit 10
 set local-preference 200
router bgp {}
 router-id 10.10.0.{idx}
 neighbor 10.10.{idx}.1 remote-as 65000
 neighbor {hi_p} remote-as {hi_as}
 neighbor {hi_p} route-map PREF_HIGH in
 neighbor {lo_p} remote-as {lo_as}
",
            65000 + idx
        )
    };

    let clean_dp = Dataplane::from_snapshot(&add_50_clean_bgp_devices(NetworkSnapshot::new()));
    assert!(clean_dp.report().converged);

    let combined_snap = add_50_clean_bgp_devices(
        NetworkSnapshot::new()
            .with_device("osc0", parse_device(Platform::AristaEos, osc0))
            .with_device(
                "osc1",
                parse_device(
                    Platform::AristaEos,
                    &osc(
                        1,
                        "10.11.12.1/30",
                        "10.11.31.2/30",
                        "10.11.12.2",
                        65002,
                        "10.11.31.1",
                        65003,
                    ),
                ),
            )
            .with_device(
                "osc2",
                parse_device(
                    Platform::AristaEos,
                    &osc(
                        2,
                        "10.11.12.2/30",
                        "10.11.23.1/30",
                        "10.11.23.2",
                        65003,
                        "10.11.12.1",
                        65001,
                    ),
                ),
            )
            .with_device(
                "osc3",
                parse_device(
                    Platform::AristaEos,
                    &osc(
                        3,
                        "10.11.23.2/30",
                        "10.11.31.1/30",
                        "10.11.31.2",
                        65001,
                        "10.11.23.1",
                        65002,
                    ),
                ),
            ),
    );

    let combined_dp = Dataplane::from_snapshot_with_max_iterations(&combined_snap, 24);
    assert!(!combined_dp.report().converged);
    assert_eq!(combined_dp.report().iterations, 24);
    assert_eq!(
        combined_dp.report().non_convergent_nodes,
        vec!["osc1".to_string(), "osc2".to_string(), "osc3".to_string()]
    );

    for pair in 0u8..25 {
        for suffix in ["a", "b"] {
            let name = format!("clean-{pair:02}-{suffix}");
            assert_eq!(
                combined_dp.vrf_rib(&name, DEFAULT_VRF),
                clean_dp.vrf_rib(&name, DEFAULT_VRF)
            );
            assert_eq!(
                combined_dp.bgp_routes(&name, DEFAULT_VRF),
                clean_dp.bgp_routes(&name, DEFAULT_VRF)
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
        next_hop: ip4(198, 51, 100, 1),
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
        peer_ip: ip4(198, 51, 100, 1),
        locally_originated: false,
        aggregator: None,
        color: None,
        color2: None,
    };
    let backup = BgpRoute {
        next_hop: ip4(198, 51, 100, 5),
        local_preference: 100,
        as_path: vec![65002, 65001],
        med: 50,
        communities: BTreeSet::from(["rt:65002:200".to_string()]),
        tag: Some(9),
        origin_router_id: Ipv4Addr::new(192, 0, 2, 2),
        peer_ip: ip4(198, 51, 100, 5),
        ..best.clone()
    };

    let multi = BTreeMap::from([(p, vec![best.clone(), backup.clone()])]);
    let packed = PackedBgpTable::from_bgp_multi_rib(&multi, &mut arena);
    assert_eq!(packed.len(), 2);
    let unpacked = packed.to_bgp_multi_rib(&arena);
    assert_eq!(unpacked, multi);
    assert_eq!(unpacked[&p][0], best);
    assert_eq!(unpacked[&p][1], backup);

    let dp = Dataplane::from_snapshot_lazy(&build_bgp_ospf_pair_snapshot());
    let s1 = dp.memory_stats();
    assert_eq!(s1, dp.memory_stats());
    assert!(s1.unique_prefixes > 0);
    assert!(s1.unique_path_attrs > 0);
    assert!(s1.packed_route_bytes > 0);
    assert!(dp.packed_vrf_rib("r1", DEFAULT_VRF).is_some());
    assert!(dp.packed_bgp_routes("r1", DEFAULT_VRF).is_some());
    assert_eq!(dp.route_arena().prefixes.len(), s1.unique_prefixes);
}
