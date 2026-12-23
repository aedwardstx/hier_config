//! Phase 8 (Wave B) integration tests:
//! 1. What-if `RouteArena::fork_from_arc` + dirty-cone delta convergence parity & outside-cone
//!    `Arc::ptr_eq` RIB sharing (`fork_with_link_down_lazy`, `fork_with_snapshot_link_down_lazy`,
//!    `fork_with_snapshot_unicast_lazy`).
//! 2. Pod-normalized multi-VRF `RelativeVrfFib` (`K <= 64` canonical slots) on a 64-leaf x 20-VRF
//!    EVPN Clos pod (`unique_shared_fibs <= 25`), CSR `VrfFib` with lazy `OnceLock`, fail-closed
//!    asymmetry handling, and zero-clone overlay BDD partition parity.
//! 3. `DataplaneMemoryStats` Phase 8 observability fields and serde backward compatibility.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use hier_config_dataplane::Dataplane;
use hier_config_ir::BgpOrigin;
use hier_config_ir::{
    BgpNeighbor, BgpProcess, DEFAULT_VRF, IpPrefix, Ipv6Prefix, NeutralConfig, NeutralInterface,
    OspfNetwork, OspfProcess, StaticRoute, StaticRouteNextHop, SwitchportMode, VxlanVniConfig,
};
use hier_config_route_arena::{CompactBoundAction, DataplaneMemoryStats, FibAction};
use hier_config_symbolic::{BddArena, HeaderSpace};
use hier_config_topology::{ExternalBgpAnnouncement, NetworkSnapshot};

use crate::common::{from_model, v4_pfx, vpn_vrf};

fn parse_v4(s: &str) -> Ipv4Addr {
    s.parse().expect("valid ipv4")
}

fn routed_iface(name: &str, ipv4: &str, vrf: Option<&str>) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l2_mut().mode = Some(SwitchportMode::Routed);
    iface.l3_mut().vrf = vrf.map(str::to_string);
    iface.l3_mut().ipv4_addresses.push(v4_pfx(ipv4));
    iface
}

const fn bgp_nbr(ip: IpAddr, remote_as: u32) -> BgpNeighbor {
    let mut nbr = BgpNeighbor::new(ip);
    nbr.remote_as = Some(remote_as);
    nbr
}

fn ospf_process(router_id: &str, nets: &[&str]) -> OspfProcess {
    let mut ospf = OspfProcess::new("1");
    ospf.router_id = Some(parse_v4(router_id));
    for net in nets {
        ospf.networks.push(OspfNetwork {
            prefix: v4_pfx(net),
            area: 0,
        });
    }
    ospf
}

fn null_static(prefix: &str) -> StaticRoute {
    StaticRoute::new(IpPrefix::V4(v4_pfx(prefix)), StaticRouteNextHop::Discard)
}

/// Builds a two-pod snapshot:
/// - Pod A (`a1`, `a2`, `a3`): redundant OSPF + eBGP triangle where failing `a1:Ethernet1 <-> a2:Ethernet1`
///   reroutes traffic via `a3`.
/// - Pod B (`b1`, `b2`): completely disconnected OSPF + BGP pod whose RIBs must remain
///   `Arc::ptr_eq`-shared and untouched by any Pod A fork.
fn build_two_pod_snapshot() -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();

    // Pod A: a1, a2, a3
    let mut a1 = NeutralConfig::new();
    a1.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "10.0.0.1/32", None),
    );
    a1.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "10.1.12.1/30", None),
    );
    a1.interfaces.insert(
        "Ethernet2".to_string(),
        routed_iface("Ethernet2", "10.1.13.1/30", None),
    );
    a1.routing_mut().ospf_processes.push(ospf_process(
        "10.0.0.1",
        &["10.0.0.1/32", "10.1.12.0/30", "10.1.13.0/30"],
    ));
    let mut bgp_a1 = BgpProcess::new(65101);
    bgp_a1.router_id = Some(parse_v4("10.0.0.1"));
    bgp_a1.networks.push(IpPrefix::V4(v4_pfx("10.100.1.0/24")));
    bgp_a1.redistribute_ospf = true;
    bgp_a1.neighbors.insert(
        IpAddr::V4(parse_v4("10.1.12.2")),
        bgp_nbr(IpAddr::V4(parse_v4("10.1.12.2")), 65102),
    );
    bgp_a1.neighbors.insert(
        IpAddr::V4(parse_v4("10.1.13.2")),
        bgp_nbr(IpAddr::V4(parse_v4("10.1.13.2")), 65103),
    );
    a1.routing_mut().bgp_processes.push(bgp_a1);
    a1.routing_mut()
        .static_routes
        .push(null_static("10.100.1.0/24"));

    let mut a2 = NeutralConfig::new();
    a2.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "10.0.0.2/32", None),
    );
    a2.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "10.1.12.2/30", None),
    );
    a2.interfaces.insert(
        "Ethernet2".to_string(),
        routed_iface("Ethernet2", "10.1.23.1/30", None),
    );
    a2.routing_mut().ospf_processes.push(ospf_process(
        "10.0.0.2",
        &["10.0.0.2/32", "10.1.12.0/30", "10.1.23.0/30"],
    ));
    let mut bgp_a2 = BgpProcess::new(65102);
    bgp_a2.router_id = Some(parse_v4("10.0.0.2"));
    bgp_a2.networks.push(IpPrefix::V4(v4_pfx("10.100.2.0/24")));
    bgp_a2.redistribute_ospf = true;
    bgp_a2.neighbors.insert(
        IpAddr::V4(parse_v4("10.1.12.1")),
        bgp_nbr(IpAddr::V4(parse_v4("10.1.12.1")), 65101),
    );
    bgp_a2.neighbors.insert(
        IpAddr::V4(parse_v4("10.1.23.2")),
        bgp_nbr(IpAddr::V4(parse_v4("10.1.23.2")), 65103),
    );
    a2.routing_mut().bgp_processes.push(bgp_a2);
    a2.routing_mut()
        .static_routes
        .push(null_static("10.100.2.0/24"));

    let mut a3 = NeutralConfig::new();
    a3.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "10.0.0.3/32", None),
    );
    a3.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "10.1.13.2/30", None),
    );
    a3.interfaces.insert(
        "Ethernet2".to_string(),
        routed_iface("Ethernet2", "10.1.23.2/30", None),
    );
    a3.routing_mut().ospf_processes.push(ospf_process(
        "10.0.0.3",
        &["10.0.0.3/32", "10.1.13.0/30", "10.1.23.0/30"],
    ));
    let mut bgp_a3 = BgpProcess::new(65103);
    bgp_a3.router_id = Some(parse_v4("10.0.0.3"));
    bgp_a3.networks.push(IpPrefix::V4(v4_pfx("10.100.3.0/24")));
    bgp_a3.redistribute_ospf = true;
    bgp_a3.neighbors.insert(
        IpAddr::V4(parse_v4("10.1.13.1")),
        bgp_nbr(IpAddr::V4(parse_v4("10.1.13.1")), 65101),
    );
    bgp_a3.neighbors.insert(
        IpAddr::V4(parse_v4("10.1.23.1")),
        bgp_nbr(IpAddr::V4(parse_v4("10.1.23.1")), 65102),
    );
    a3.routing_mut().bgp_processes.push(bgp_a3);
    a3.routing_mut()
        .static_routes
        .push(null_static("10.100.3.0/24"));

    // Pod B: b1, b2 (completely disconnected from Pod A)
    let mut b1 = NeutralConfig::new();
    b1.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "10.2.0.1/32", None),
    );
    b1.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "10.2.12.1/30", None),
    );
    b1.routing_mut()
        .ospf_processes
        .push(ospf_process("10.2.0.1", &["10.2.0.1/32", "10.2.12.0/30"]));
    let mut pod_b_proc1 = BgpProcess::new(65201);
    pod_b_proc1.router_id = Some(parse_v4("10.2.0.1"));
    pod_b_proc1
        .networks
        .push(IpPrefix::V4(v4_pfx("10.200.1.0/24")));
    pod_b_proc1.neighbors.insert(
        IpAddr::V4(parse_v4("10.2.12.2")),
        bgp_nbr(IpAddr::V4(parse_v4("10.2.12.2")), 65202),
    );
    b1.routing_mut().bgp_processes.push(pod_b_proc1);
    b1.routing_mut()
        .static_routes
        .push(null_static("10.200.1.0/24"));

    let mut b2 = NeutralConfig::new();
    b2.interfaces.insert(
        "Loopback0".to_string(),
        routed_iface("Loopback0", "10.2.0.2/32", None),
    );
    b2.interfaces.insert(
        "Ethernet1".to_string(),
        routed_iface("Ethernet1", "10.2.12.2/30", None),
    );
    b2.routing_mut()
        .ospf_processes
        .push(ospf_process("10.2.0.2", &["10.2.0.2/32", "10.2.12.0/30"]));
    let mut pod_b_proc2 = BgpProcess::new(65202);
    pod_b_proc2.router_id = Some(parse_v4("10.2.0.2"));
    pod_b_proc2
        .networks
        .push(IpPrefix::V4(v4_pfx("10.200.2.0/24")));
    pod_b_proc2.neighbors.insert(
        IpAddr::V4(parse_v4("10.2.12.1")),
        bgp_nbr(IpAddr::V4(parse_v4("10.2.12.1")), 65201),
    );
    b2.routing_mut().bgp_processes.push(pod_b_proc2);
    b2.routing_mut()
        .static_routes
        .push(null_static("10.200.2.0/24"));

    snap = snap
        .with_device("a1", from_model(a1))
        .with_device("a2", from_model(a2))
        .with_device("a3", from_model(a3))
        .with_device("b1", from_model(b1))
        .with_device("b2", from_model(b2));
    snap
}

fn assert_dataplanes_rib_fib_bit_exact(actual: &Dataplane, expected: &Dataplane) {
    assert_eq!(
        actual.ribs(),
        expected.ribs(),
        "RIB mismatch vs fresh dataplane"
    );
    for (node, vrfs) in expected.ribs() {
        for vrf in vrfs.keys() {
            let act_fib = actual.vrf_fib(node, vrf).expect("actual fib");
            let exp_fib = expected.vrf_fib(node, vrf).expect("expected fib");
            assert_eq!(
                act_fib.ipv4_entries_most_specific_first(),
                exp_fib.ipv4_entries_most_specific_first(),
                "IPv4 FIB mismatch on ({node}, {vrf})"
            );
            assert_eq!(
                act_fib.ipv6_entries_most_specific_first(),
                exp_fib.ipv6_entries_most_specific_first(),
                "IPv6 FIB mismatch on ({node}, {vrf})"
            );
        }
    }
}

#[test]
fn fork_with_link_down_lazy_matches_fresh_and_inherits_arena_and_shares_outside_cone() {
    let base_snap = build_two_pod_snapshot();
    let base_dp = Dataplane::from_snapshot_lazy(&base_snap);
    let base_stats = base_dp.memory_stats();
    assert_eq!(base_stats.fork_inherited_prefixes, 0);

    let forked = base_dp
        .fork_with_link_down_lazy("a1", "Ethernet1", "a2", "Ethernet1")
        .expect("link-down fork succeeds");

    // Fresh reference on identical link-down snapshot
    let mut link_down_snap = base_snap;
    link_down_snap
        .devices_mut()
        .get_mut("a1")
        .unwrap()
        .neutral
        .interfaces
        .get_mut("Ethernet1")
        .unwrap()
        .enabled = Some(false);
    link_down_snap
        .devices_mut()
        .get_mut("a2")
        .unwrap()
        .neutral
        .interfaces
        .get_mut("Ethernet1")
        .unwrap()
        .enabled = Some(false);
    let fresh = Dataplane::from_snapshot_lazy(&link_down_snap);

    assert_dataplanes_rib_fib_bit_exact(&forked, &fresh);

    let fork_stats = forked.memory_stats();
    assert!(
        fork_stats.fork_inherited_prefixes > 0,
        "fork_with_link_down_lazy must inherit parent RouteArena prefixes"
    );
    assert_eq!(
        fork_stats.fork_inherited_prefixes, base_stats.unique_prefixes,
        "fork must inherit all parent prefixes"
    );
    assert!(
        fork_stats.epoch_dirty_recomputations > 0 && fork_stats.epoch_dirty_recomputations < 5,
        "only Pod A dirty-cone nodes should be recomputed (got {})",
        fork_stats.epoch_dirty_recomputations
    );

    // Outside-cone Pod B devices MUST share the exact parent Arc<[PackedRibEntry]>
    for outside_node in ["b1", "b2"] {
        let base_rib = base_dp
            .packed_vrf_rib(outside_node, DEFAULT_VRF)
            .expect("base outside rib");
        let fork_rib = forked
            .packed_vrf_rib(outside_node, DEFAULT_VRF)
            .expect("fork outside rib");
        assert!(
            Arc::ptr_eq(base_rib.shared_remote(), fork_rib.shared_remote()),
            "outside-cone node {outside_node} must share parent shared_remote Arc"
        );
    }
}

#[test]
fn fork_with_snapshot_link_down_lazy_and_unicast_lazy_parity_and_arena_inheritance() {
    let base_snap = build_two_pod_snapshot();
    let base_dp = Dataplane::from_snapshot_lazy(&base_snap);
    let base_prefixes = base_dp.memory_stats().unique_prefixes;

    // 1. fork_with_snapshot_link_down_lazy
    let mut link_down_snap = base_snap.clone();
    link_down_snap
        .devices_mut()
        .get_mut("a1")
        .unwrap()
        .neutral
        .interfaces
        .get_mut("Ethernet1")
        .unwrap()
        .enabled = Some(false);
    link_down_snap
        .devices_mut()
        .get_mut("a2")
        .unwrap()
        .neutral
        .interfaces
        .get_mut("Ethernet1")
        .unwrap()
        .enabled = Some(false);

    let forked_ld = base_dp.fork_with_snapshot_link_down_lazy(&link_down_snap);
    let fresh_ld = Dataplane::from_snapshot_lazy(&link_down_snap);
    assert_dataplanes_rib_fib_bit_exact(&forked_ld, &fresh_ld);
    assert_eq!(
        forked_ld.memory_stats().fork_inherited_prefixes,
        base_prefixes
    );
    assert!(Arc::ptr_eq(
        base_dp
            .packed_vrf_rib("b1", DEFAULT_VRF)
            .unwrap()
            .shared_remote(),
        forked_ld
            .packed_vrf_rib("b1", DEFAULT_VRF)
            .unwrap()
            .shared_remote(),
    ));

    // 2. fork_with_snapshot_unicast_lazy with external BGP announcement in Pod A
    let mut ext_snap = base_snap.clone();
    ext_snap = ext_snap.with_external_bgp_announcement(ExternalBgpAnnouncement {
        dst_node: "a1".to_string(),
        dst_vrf: DEFAULT_VRF.to_string(),
        network: IpPrefix::V4(v4_pfx("203.0.113.0/24")),
        next_hop_ip: IpAddr::V4(parse_v4("10.1.12.2")),
        src_ip: Some(IpAddr::V4(parse_v4("10.1.12.2"))),
        as_path: vec![65500],
        local_preference: 150,
        med: 0,
        origin: BgpOrigin::Igp,
        communities: BTreeSet::new(),
        tag: None,
        originator_ip: parse_v4("10.0.0.2"),
        is_ebgp: true,
    });
    let forked_ext = base_dp.fork_with_snapshot_unicast_lazy(&ext_snap);
    let fresh_ext = Dataplane::from_snapshot_lazy(&ext_snap);
    assert_dataplanes_rib_fib_bit_exact(&forked_ext, &fresh_ext);
    assert_eq!(
        forked_ext.memory_stats().fork_inherited_prefixes,
        base_prefixes
    );
    assert!(Arc::ptr_eq(
        base_dp
            .packed_vrf_rib("b2", DEFAULT_VRF)
            .unwrap()
            .shared_remote(),
        forked_ext
            .packed_vrf_rib("b2", DEFAULT_VRF)
            .unwrap()
            .shared_remote(),
    ));

    // 3. fork_with_snapshot_unicast_lazy with device static-route change in Pod A
    let mut static_snap = base_snap;
    static_snap
        .devices_mut()
        .get_mut("a1")
        .unwrap()
        .neutral
        .routing_mut()
        .static_routes
        .push(null_static("198.51.100.0/24"));
    let forked_static = base_dp.fork_with_snapshot_unicast_lazy(&static_snap);
    let fresh_static = Dataplane::from_snapshot_lazy(&static_snap);
    assert_dataplanes_rib_fib_bit_exact(&forked_static, &fresh_static);
    assert_eq!(
        forked_static.memory_stats().fork_inherited_prefixes,
        base_prefixes
    );
    assert!(Arc::ptr_eq(
        base_dp
            .packed_vrf_rib("b1", DEFAULT_VRF)
            .unwrap()
            .shared_remote(),
        forked_static
            .packed_vrf_rib("b1", DEFAULT_VRF)
            .unwrap()
            .shared_remote(),
    ));
}

/// Builds a 64-leaf x 20-tenant-VRF EVPN Clos pod with 2 spines (ECMP underlay).
fn build_evpn_clos_pod(
    num_leaves: usize,
    num_vrfs: usize,
    asymmetric_last_leaf: bool,
) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();

    // 2 Spines
    for s in 0..2usize {
        let mut spine = NeutralConfig::new();
        let lo_ip = format!("192.0.2.{}/32", s + 1);
        spine.interfaces.insert(
            "Loopback0".to_string(),
            routed_iface("Loopback0", &lo_ip, None),
        );
        let mut bgp = BgpProcess::new(65000);
        bgp.router_id = Some(Ipv4Addr::new(192, 0, 2, u8::try_from(s + 1).unwrap()));
        bgp.maximum_paths = Some(4);
        bgp.networks.push(IpPrefix::V4(v4_pfx(&lo_ip)));

        for l in 0..num_leaves {
            let iface_name = format!("Ethernet{}", l + 1);
            let octet3 = u8::try_from(l).unwrap();
            let s_ip = Ipv4Addr::new(172, u8::try_from(16 + s).unwrap(), octet3, 1);
            let leaf_ip = Ipv4Addr::new(172, u8::try_from(16 + s).unwrap(), octet3, 2);
            spine.interfaces.insert(
                iface_name.clone(),
                routed_iface(&iface_name, &format!("{s_ip}/30"), None),
            );
            bgp.neighbors.insert(
                IpAddr::V4(leaf_ip),
                bgp_nbr(IpAddr::V4(leaf_ip), 65100 + u32::try_from(l).unwrap()),
            );
        }
        spine.routing_mut().bgp_processes.push(bgp);
        snap = snap.with_device(format!("spine{}", s + 1), from_model(spine));
    }

    // 64 Leaves x 20 tenant VRFs
    for l in 0..num_leaves {
        let mut leaf = NeutralConfig::new();
        let octet3 = u8::try_from(l).unwrap();
        let vtep_ip = Ipv4Addr::new(192, 0, 2, u8::try_from(10 + l).unwrap());
        let vtep_lo = format!("{vtep_ip}/32");
        leaf.interfaces.insert(
            "Loopback0".to_string(),
            routed_iface("Loopback0", &vtep_lo, None),
        );

        let mut bgp = BgpProcess::new(65100 + u32::try_from(l).unwrap());
        bgp.router_id = Some(vtep_ip);
        bgp.maximum_paths = Some(4);
        bgp.networks.push(IpPrefix::V4(v4_pfx(&vtep_lo)));

        let num_uplinks = if asymmetric_last_leaf && l == num_leaves - 1 {
            1
        } else {
            2
        };
        for s in 0..num_uplinks {
            let iface_name = format!("Ethernet{}", s + 1);
            let s_ip = Ipv4Addr::new(172, u8::try_from(16 + s).unwrap(), octet3, 1);
            let l_ip = Ipv4Addr::new(172, u8::try_from(16 + s).unwrap(), octet3, 2);
            leaf.interfaces.insert(
                iface_name.clone(),
                routed_iface(&iface_name, &format!("{l_ip}/30"), None),
            );
            bgp.neighbors
                .insert(IpAddr::V4(s_ip), bgp_nbr(IpAddr::V4(s_ip), 65000));
        }
        leaf.routing_mut().bgp_processes.push(bgp);

        for t in 0..num_vrfs {
            let vrf_name = format!("TENANT_{t:02}");
            let vni_id = 50_000 + u32::try_from(t).unwrap();
            let rt = format!("65000:{vni_id}");
            leaf.vrfs.insert(
                vrf_name.clone(),
                vpn_vrf(&vrf_name, &format!("{vtep_ip}:{vni_id}"), &rt),
            );

            let vlan_if = format!("Vlan{}", 100 + t);
            let tenant_cidr = format!("10.{}.{}.1/24", 10 + t, l);
            leaf.interfaces.insert(
                vlan_if.clone(),
                routed_iface(&vlan_if, &tenant_cidr, Some(&vrf_name)),
            );

            let mut vni = VxlanVniConfig::l3(vni_id, &vrf_name);
            vni.source_interface = Some("Loopback0".to_string());
            vni.import_rts.insert(rt.clone());
            vni.export_rts.insert(rt);
            leaf.overlays_mut().vxlan_vnis.insert(vni_id, vni);
        }

        snap = snap.with_device(format!("leaf{l:02}"), from_model(leaf));
    }

    snap
}

#[test]
fn evpn_clos_64_leaf_20_vrf_pod_fib_sharing_and_lazy_oncelock() {
    let snap = build_evpn_clos_pod(64, 20, false);
    let dp = Dataplane::from_snapshot(&snap);

    let unique_fibs = dp.unique_shared_fib_count();
    let stats = dp.memory_stats();

    assert!(
        unique_fibs <= 25,
        "64-leaf x 20-VRF EVPN Clos pod must share FIBs to <= 25 unique tries (got {unique_fibs}, compiled={})",
        stats.compiled_vrf_fibs
    );
    assert!(
        stats.pod_template_fib_hits > 0,
        "pod_template_fib_hits must be > 0 for symmetric EVPN Clos pod"
    );

    // Verify lazy OnceLock is uninitialized BEFORE public &[FibAction] access
    let leaf0_vrf0 = dp.vrf_fib("leaf00", "TENANT_00").expect("leaf00 TENANT_00");
    assert!(
        !leaf0_vrf0.resolved_action_sets_initialized(),
        "resolved_action_sets OnceLock must stay uninitialized until public &[FibAction] access"
    );
    assert!(
        !leaf0_vrf0.local_action_sets_initialized(),
        "local_action_sets OnceLock must stay uninitialized until public &[FibAction] access"
    );

    // Internal CSR hot-path lookup_bound MUST work without initializing OnceLock
    let (plen, bound) = leaf0_vrf0
        .lookup_bound(IpAddr::V4(Ipv4Addr::new(10, 10, 5, 42)))
        .expect("remote leaf05 subnet route");
    assert_eq!(plen, 24);
    assert_eq!(
        bound.len(),
        1,
        "remote EVPN Type-5 route resolves to remote VTEP"
    );
    assert!(
        bound
            .iter()
            .all(|a| matches!(a, CompactBoundAction::Forward { .. })),
        "bound actions must be Forward"
    );
    assert!(
        !leaf0_vrf0.resolved_action_sets_initialized(),
        "lookup_bound must NOT initialize resolved_action_sets OnceLock"
    );

    // Underlay default VRF must ECMP across both spines without initializing OnceLock
    let leaf0_default = dp.vrf_fib("leaf00", DEFAULT_VRF).expect("leaf00 default");
    let (_, underlay_bound) = leaf0_default
        .lookup_bound(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 15)))
        .expect("underlay route to leaf05 VTEP");
    assert_eq!(
        underlay_bound.len(),
        2,
        "underlay VTEP route must ECMP across 2 spines"
    );
    assert!(!leaf0_default.resolved_action_sets_initialized());

    // Public &[FibAction] access lazily initializes OnceLock and returns exact forwarding actions
    let remote_acts = leaf0_vrf0
        .lookup(IpAddr::V4(Ipv4Addr::new(10, 10, 5, 42)))
        .expect("public lookup for remote leaf05");
    assert!(leaf0_vrf0.resolved_action_sets_initialized());
    assert_eq!(remote_acts.len(), 1);

    // Local connected subnet on leaf00 MUST still deliver locally (shadowed in shared trie)
    let local_acts = leaf0_vrf0
        .lookup(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 99)))
        .expect("local connected subnet on leaf00");
    assert_eq!(
        local_acts,
        &[FibAction::DeliverToSubnet {
            iface: "Vlan100".to_string()
        }]
    );
    assert!(leaf0_vrf0.local_action_sets_initialized());

    // Local interface IP on leaf00 MUST Accept
    let accept_acts = leaf0_vrf0
        .lookup(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 1)))
        .expect("local IP accept on leaf00");
    assert_eq!(accept_acts, &[FibAction::Accept]);

    // Cross-check leaf63 TENANT_19
    let leaf63_vrf19 = dp.vrf_fib("leaf63", "TENANT_19").expect("leaf63 TENANT_19");
    assert_eq!(
        leaf63_vrf19.lookup(IpAddr::V4(Ipv4Addr::new(10, 29, 63, 77))),
        Some(
            &[FibAction::DeliverToSubnet {
                iface: "Vlan119".to_string()
            }][..]
        )
    );
    assert_eq!(
        leaf63_vrf19
            .lookup(IpAddr::V4(Ipv4Addr::new(10, 29, 0, 77)))
            .map(<[FibAction]>::len),
        Some(1)
    );
}

#[test]
fn pod_fib_fail_closed_on_asymmetric_leaf_and_bdd_zero_clone_parity() {
    // 1. Asymmetric leaf (only 1 spine uplink on last leaf) must fail closed and produce exact LPM
    let snap = build_evpn_clos_pod(8, 4, true);
    let dp = Dataplane::from_snapshot(&snap);
    let asym_fib = dp.vrf_fib("leaf07", "TENANT_00").expect("leaf07 TENANT_00");
    let asym_remote = asym_fib
        .lookup(IpAddr::V4(Ipv4Addr::new(10, 10, 0, 50)))
        .expect("leaf07 remote route");
    assert_eq!(
        asym_remote.len(),
        1,
        "asymmetric single-uplink leaf07 must fail closed to 1 uplink (not share 2-uplink ECMP)"
    );

    // 2. Zero-clone overlay BDD partition parity for both IPv4 and IPv6
    let mut cfg = NeutralConfig::new();
    let mut eth1 = routed_iface("Ethernet1", "192.0.2.2/30", None);
    eth1.l3_mut()
        .ipv6_addresses
        .push(Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 64).unwrap());
    let mut vlan10 = routed_iface("Vlan10", "10.0.1.1/24", None);
    vlan10
        .l3_mut()
        .ipv6_addresses
        .push(Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1), 48).unwrap());
    cfg.interfaces.insert("Ethernet1".to_string(), eth1);
    cfg.interfaces.insert("Vlan10".to_string(), vlan10);
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        IpPrefix::V4(v4_pfx("0.0.0.0/0")),
        StaticRouteNextHop::InterfaceAndIp {
            interface: "Ethernet1".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        },
    ));
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        IpPrefix::V4(v4_pfx("10.0.0.0/16")),
        StaticRouteNextHop::Discard,
    ));
    cfg.routing_mut().static_routes.push(StaticRoute::new(
        IpPrefix::V6(Ipv6Prefix::new(Ipv6Addr::UNSPECIFIED, 0).unwrap()),
        StaticRouteNextHop::InterfaceAndIp {
            interface: "Ethernet1".to_string(),
            address: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        },
    ));
    let bdd_snap = NetworkSnapshot::new().with_device("r1", from_model(cfg));
    let bdd_dp = Dataplane::from_snapshot(&bdd_snap);
    let fib = bdd_dp.vrf_fib("r1", DEFAULT_VRF).expect("r1 fib");

    let mut arena = BddArena::new();
    let (v4_part, v4_no_route) = fib.compile_ipv4_bdd_partition(&mut arena).unwrap();
    assert!(v4_no_route.is_false(), "0.0.0.0/0 covers all IPv4 space");
    let v4_map: BTreeMap<FibAction, _> = v4_part.into_iter().collect();

    // Sample IPs across Accept (/32), Connected (/24), OSPF (/16), Default (/0)
    for sample_v4 in [
        Ipv4Addr::new(10, 0, 1, 1),
        Ipv4Addr::new(10, 0, 1, 42),
        Ipv4Addr::new(10, 0, 2, 42),
        Ipv4Addr::new(8, 8, 8, 8),
    ] {
        let expected = fib.lookup(IpAddr::V4(sample_v4)).unwrap();
        let pkt = HeaderSpace::encode_dst_ipv4_prefix(
            &mut arena,
            hier_config_symbolic::Ipv4Prefix::new(sample_v4, 32).unwrap(),
        )
        .unwrap();
        let matched: Vec<FibAction> = v4_map
            .iter()
            .filter(|(_, bdd)| !arena.and(pkt, **bdd).unwrap().is_false())
            .map(|(act, _)| act.clone())
            .collect();
        assert_eq!(
            matched.as_slice(),
            expected,
            "IPv4 BDD parity failed for {sample_v4}"
        );
    }

    let (v6_part, v6_no_route) = fib.compile_ipv6_bdd_partition(&mut arena).unwrap();
    assert!(v6_no_route.is_false(), "::/0 covers all IPv6 space");
    let v6_map: BTreeMap<FibAction, _> = v6_part.into_iter().collect();
    for sample_v6 in [
        Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 99),
        Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 1),
    ] {
        let expected = fib.lookup(IpAddr::V6(sample_v6)).unwrap();
        let pkt = HeaderSpace::encode_dst_ipv6_prefix(
            &mut arena,
            hier_config_symbolic::Ipv6Prefix::new(sample_v6, 128).unwrap(),
        )
        .unwrap();
        let matched: Vec<FibAction> = v6_map
            .iter()
            .filter(|(_, bdd)| !arena.and(pkt, **bdd).unwrap().is_false())
            .map(|(act, _)| act.clone())
            .collect();
        assert_eq!(
            matched.as_slice(),
            expected,
            "IPv6 BDD parity failed for {sample_v6}"
        );
    }
}

#[test]
fn dataplane_memory_stats_serde_and_observability_fields() {
    let legacy_json = r#"{
        "unique_prefixes": 10,
        "unique_path_attrs": 4,
        "unique_next_hop_groups": 3,
        "total_rib_routes": 20,
        "total_bmp_routes": 0,
        "packed_route_bytes": 240,
        "arena_bytes": 1024,
        "compiled_vrf_fibs": 2,
        "unique_shared_fibs": 1,
        "adj_rib_in_bytes": 0
    }"#;
    let parsed: DataplaneMemoryStats =
        serde_json::from_str(legacy_json).expect("backward-compatible serde(default) parse");
    assert_eq!(parsed.unique_prefixes, 10);
    assert_eq!(parsed.interner_bytes, 0);
    assert_eq!(parsed.compiled_policy_bytes, 0);
    assert_eq!(parsed.fork_inherited_prefixes, 0);
    assert_eq!(parsed.epoch_dirty_recomputations, 0);
    assert_eq!(parsed.pod_template_fib_hits, 0);

    let snap = build_two_pod_snapshot();
    let dp = Dataplane::from_snapshot(&snap);
    let _ = dp.interner();
    let stats = dp.memory_stats();
    assert!(
        stats.interner_bytes > 0,
        "interner_bytes must report non-zero bytes once interner is initialized"
    );
}
