//! Regression tests for Wave 2 Batfish BGP Control Plane & Route Policy issues.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_dataplane::Dataplane;
use hier_config_dataplane::control_plane::{MAX_CONTROL_PLANE_ITERATIONS, converge_bgp_with_seed};
use hier_config_dataplane::rib::RibNextHop;
use hier_config_ir::routing::{BgpConditionalAdvertisement, BgpConditionalInjection};
use hier_config_ir::{
    AclAction, BgpAggregate, BgpNeighbor, BgpProcess, CommunityList, CommunityListEntry,
    DEFAULT_VRF, IpPrefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, PrefixList,
    PrefixListEntry, ResidualConfig, RoutePolicy, RoutePolicyAction, RoutePolicyContext,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop, evaluate_policy_chain,
    evaluate_route_policy_full,
};
use hier_config_topology::NetworkSnapshot;

const fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid prefix")
}

fn make_device(name: &str) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::default();
    cfg.system.hostname = Some(name.to_string());
    NeutralDeviceConfig::new(cfg, ResidualConfig::default())
}

fn add_iface(dev: &mut NeutralDeviceConfig, name: &str, cidr: &str) {
    let mut iface = NeutralInterface::new(name);
    let parsed: IpPrefix = cidr.parse().expect("valid cidr");
    match parsed {
        IpPrefix::V4(v4) => iface.l3_mut().ipv4_addresses.push(v4),
        IpPrefix::V6(v6) => iface.l3_mut().ipv6_addresses.push(v6),
    }
    dev.neutral.interfaces.insert(name.to_string(), iface);
}

const fn make_nbr(peer: IpAddr, remote_as: u32) -> BgpNeighbor {
    let mut n = BgpNeighbor::new(peer);
    n.remote_as = Some(remote_as);
    n
}

fn make_pl(name: &str, prefix: &str) -> PrefixList {
    PrefixList {
        name: name.to_string(),
        entries: vec![PrefixListEntry {
            sequence: Some(10),
            action: AclAction::Permit,
            prefix: pfx(prefix),
            min_prefix_len: None,
            max_prefix_len: None,
        }],
    }
}

fn make_policy(name: &str, statements: Vec<RoutePolicyStatement>) -> RoutePolicy {
    RoutePolicy {
        name: name.to_string(),
        statements,
    }
}

// ---------------------------------------------------------------------------
// #6147 & #10422: BGP local-as ingress/egress prepending (with/without no-prepend)
// and re-advertisement to other peers
// ---------------------------------------------------------------------------

#[test]
fn bf_6147_10422_local_as_ingress_egress_no_prepend_and_readvertise() {
    let run = |ingress_no_prepend: bool, egress_replace_as: bool| {
        // r1 (AS 65001) --eBGP--> r2 (AS 65002, local-as 65099 toward r1) --eBGP--> r3 (AS 65003)
        let mut r1 = make_device("r1");
        add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
        add_iface(&mut r1, "Loopback0", "198.51.100.1/24");
        let mut b1 = BgpProcess::new(65001);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        b1.networks.push(pfx("198.51.100.0/24"));
        let mut n12 = make_nbr(ip4(10, 0, 12, 2), 65099);
        n12.local_as = Some(65088);
        n12.local_as_replace_as = egress_replace_as;
        b1.neighbors.insert(ip4(10, 0, 12, 2), n12);
        r1.neutral.routing.bgp_processes.push(b1);

        let mut r2 = make_device("r2");
        add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
        add_iface(&mut r2, "GigabitEthernet0/1", "10.0.23.1/30");
        let mut b2 = BgpProcess::new(65002);
        b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        let mut n21 = make_nbr(ip4(10, 0, 12, 1), 65088);
        n21.local_as = Some(65099);
        n21.local_as_no_prepend = ingress_no_prepend;
        b2.neighbors.insert(ip4(10, 0, 12, 1), n21);
        b2.neighbors
            .insert(ip4(10, 0, 23, 2), make_nbr(ip4(10, 0, 23, 2), 65003));
        r2.neutral.routing.bgp_processes.push(b2);

        let mut r3 = make_device("r3");
        add_iface(&mut r3, "GigabitEthernet0/0", "10.0.23.2/30");
        let mut b3 = BgpProcess::new(65003);
        b3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
        b3.neighbors
            .insert(ip4(10, 0, 23, 1), make_nbr(ip4(10, 0, 23, 1), 65002));
        r3.neutral.routing.bgp_processes.push(b3);

        let snap = NetworkSnapshot::new()
            .with_device("r1", r1)
            .with_device("r2", r2)
            .with_device("r3", r3);
        let dp = Dataplane::from_snapshot(&snap);
        assert!(dp.report().converged);
        let r2_path = dp
            .bgp_routes("r2", DEFAULT_VRF)
            .expect("r2 bgp")
            .get(&pfx("198.51.100.0/24"))
            .expect("r2 route")
            .as_path
            .clone();
        let r3_path = dp
            .bgp_routes("r3", DEFAULT_VRF)
            .expect("r3 bgp")
            .get(&pfx("198.51.100.0/24"))
            .expect("r3 route")
            .as_path
            .clone();
        (r2_path, r3_path)
    };

    // Without no-prepend and without replace-as: r1 sends [65088, 65001],
    // r2 prepends its local-as 65099 on ingress -> [65099, 65088, 65001],
    // and re-advertises to r3 with 65002 -> [65002, 65099, 65088, 65001].
    let (r2_default, r3_default) = run(false, false);
    assert_eq!(r2_default, vec![65099, 65088, 65001]);
    assert_eq!(r3_default, vec![65002, 65099, 65088, 65001]);

    // With ingress no-prepend and egress replace-as: r1 sends [65088],
    // r2 does NOT prepend 65099 on ingress -> [65088], r3 sees [65002, 65088].
    let (r2_np, r3_np) = run(true, true);
    assert_eq!(r2_np, vec![65088]);
    assert_eq!(r3_np, vec![65002, 65088]);
}

// ---------------------------------------------------------------------------
// #10535 & #10544: deterministic-med grouping by neighbor AS & non-transitive MED
// ---------------------------------------------------------------------------

#[test]
fn bf_10535_10544_deterministic_med_and_always_compare_med() {
    let run = |deterministic_med: bool, always_compare_med: bool| {
        let mut dst = make_device("dst");
        add_iface(&mut dst, "GigabitEthernet0/0", "10.0.1.1/30");
        add_iface(&mut dst, "GigabitEthernet0/1", "10.0.2.1/30");
        add_iface(&mut dst, "GigabitEthernet0/2", "10.0.3.1/30");
        let mut b_dst = BgpProcess::new(65000);
        b_dst.router_id = Some(Ipv4Addr::new(9, 9, 9, 9));
        b_dst.deterministic_med = deterministic_med;
        b_dst.always_compare_med = always_compare_med;
        b_dst
            .neighbors
            .insert(ip4(10, 0, 1, 2), make_nbr(ip4(10, 0, 1, 2), 65001));
        b_dst
            .neighbors
            .insert(ip4(10, 0, 2, 2), make_nbr(ip4(10, 0, 2, 2), 65002));
        b_dst
            .neighbors
            .insert(ip4(10, 0, 3, 2), make_nbr(ip4(10, 0, 3, 2), 65001));
        dst.neutral.routing.bgp_processes.push(b_dst);

        let make_peer =
            |name: &str, cidr: &str, dst_ip: IpAddr, asn: u32, rid: Ipv4Addr, med: u32| {
                let mut d = make_device(name);
                add_iface(&mut d, "GigabitEthernet0/0", cidr);
                add_iface(&mut d, "Loopback0", "198.51.100.1/24");
                d.neutral.policy_mut().route_policies.insert(
                    "SET_MED".to_string(),
                    make_policy(
                        "SET_MED",
                        vec![RoutePolicyStatement {
                            set_metric: Some(med),
                            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                        }],
                    ),
                );
                let mut b = BgpProcess::new(asn);
                b.router_id = Some(rid);
                b.networks.push(pfx("198.51.100.0/24"));
                let mut n = make_nbr(dst_ip, 65000);
                n.export_policy = Some("SET_MED".to_string());
                b.neighbors.insert(dst_ip, n);
                d.neutral.routing.bgp_processes.push(b);
                d
            };

        // Peer A: AS 65001, MED 100, lowest RID 1.1.1.1
        let pa = make_peer(
            "pa",
            "10.0.1.2/30",
            ip4(10, 0, 1, 1),
            65001,
            Ipv4Addr::new(1, 1, 1, 1),
            100,
        );
        // Peer B: AS 65002, MED 50, middle RID 2.2.2.2
        let pb = make_peer(
            "pb",
            "10.0.2.2/30",
            ip4(10, 0, 2, 1),
            65002,
            Ipv4Addr::new(2, 2, 2, 2),
            50,
        );
        // Peer C: AS 65001, MED 10, highest RID 3.3.3.3
        let pc = make_peer(
            "pc",
            "10.0.3.2/30",
            ip4(10, 0, 3, 1),
            65001,
            Ipv4Addr::new(3, 3, 3, 3),
            10,
        );

        let snap = NetworkSnapshot::new()
            .with_device("dst", dst)
            .with_device("pa", pa)
            .with_device("pb", pb)
            .with_device("pc", pc);
        let dp = Dataplane::from_snapshot(&snap);
        assert!(dp.report().converged);
        dp.bgp_routes("dst", DEFAULT_VRF)
            .expect("dst bgp")
            .get(&pfx("198.51.100.0/24"))
            .expect("route")
            .next_hop
    };

    // deterministic-med: AS 65001 picks C (MED 10 < 100, RID 3.3.3.3); AS 65002 picks B (RID 2.2.2.2);
    // cross-AS ignores MED so B (RID 2.2.2.2 < 3.3.3.3) wins!
    assert_eq!(run(true, false), ip4(10, 0, 2, 2));

    // always-compare-med: MED compared across all ASes so C (MED 10) wins!
    assert_eq!(run(false, true), ip4(10, 0, 3, 2));
}

// ---------------------------------------------------------------------------
// #10536 & #5586: Deterministic multipath tie-breaking & seeded convergence
// ---------------------------------------------------------------------------

#[test]
fn bf_10536_5586_multipath_tiebreak_and_seeded_determinism() {
    let mut dst = make_device("dst");
    add_iface(&mut dst, "GigabitEthernet0/0", "10.0.1.1/30");
    add_iface(&mut dst, "GigabitEthernet0/1", "10.0.2.1/30");
    add_iface(&mut dst, "GigabitEthernet0/2", "10.0.3.1/30");
    let mut b_dst = BgpProcess::new(65000);
    b_dst.router_id = Some(Ipv4Addr::new(9, 9, 9, 9));
    b_dst.maximum_paths = Some(2);
    b_dst.multipath_relax = true;
    b_dst.deterministic_med = true;
    b_dst
        .neighbors
        .insert(ip4(10, 0, 1, 2), make_nbr(ip4(10, 0, 1, 2), 65001));
    b_dst
        .neighbors
        .insert(ip4(10, 0, 2, 2), make_nbr(ip4(10, 0, 2, 2), 65002));
    b_dst
        .neighbors
        .insert(ip4(10, 0, 3, 2), make_nbr(ip4(10, 0, 3, 2), 65003));
    dst.neutral.routing.bgp_processes.push(b_dst);

    let mut snap = NetworkSnapshot::new().with_device("dst", dst);
    for (idx, (asn, rid)) in [
        (65001u32, Ipv4Addr::new(1, 1, 1, 1)),
        (65002, Ipv4Addr::new(2, 2, 2, 2)),
        (65003, Ipv4Addr::new(3, 3, 3, 3)),
    ]
    .into_iter()
    .enumerate()
    {
        let oct = u8::try_from(idx + 1).expect("idx");
        let name = format!("p{oct}");
        let mut p = make_device(&name);
        add_iface(&mut p, "GigabitEthernet0/0", &format!("10.0.{oct}.2/30"));
        add_iface(&mut p, "Loopback0", "203.0.113.1/24");
        let mut b = BgpProcess::new(asn);
        b.router_id = Some(rid);
        b.networks.push(pfx("203.0.113.0/24"));
        b.neighbors
            .insert(ip4(10, 0, oct, 1), make_nbr(ip4(10, 0, oct, 1), 65000));
        p.neutral.routing.bgp_processes.push(b);
        snap = snap.with_device(name, p);
    }

    let topo = snap.synthesize();
    let baseline = converge_bgp_with_seed(&snap, &topo, MAX_CONTROL_PLANE_ITERATIONS, 0);
    assert!(baseline.report.converged);
    let mp = baseline
        .bgp_multipath_ribs
        .get(&("dst".to_string(), DEFAULT_VRF.to_string()))
        .and_then(|m| m.get(&pfx("203.0.113.0/24")))
        .expect("multipath routes");
    assert_eq!(mp.len(), 2);

    for seed in [1u64, 42, 1337, 999_999, u64::MAX] {
        let res = converge_bgp_with_seed(&snap, &topo, MAX_CONTROL_PLANE_ITERATIONS, seed);
        assert_eq!(
            res.bgp_ribs, baseline.bgp_ribs,
            "seed {seed} diverged on best-path"
        );
        assert_eq!(
            res.bgp_multipath_ribs, baseline.bgp_multipath_ribs,
            "seed {seed} diverged on multipath"
        );
    }
}

// ---------------------------------------------------------------------------
// #10482: Junos eBGP export peer-AS suppression post remove-private-as
// ---------------------------------------------------------------------------

#[test]
fn bf_10482_peer_as_suppression_evaluated_post_remove_private() {
    let run = |remove_private: bool, advertise_peer_as: bool| {
        // r1 (AS 65003, private) -> r2 (AS 100, public) -> r3 (AS 65003, private)
        let mut r1 = make_device("r1");
        add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
        add_iface(&mut r1, "Loopback0", "198.51.100.1/24");
        let mut b1 = BgpProcess::new(65003);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        b1.networks.push(pfx("198.51.100.0/24"));
        b1.neighbors
            .insert(ip4(10, 0, 12, 2), make_nbr(ip4(10, 0, 12, 2), 100));
        r1.neutral.routing.bgp_processes.push(b1);

        let mut r2 = make_device("r2");
        add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
        add_iface(&mut r2, "GigabitEthernet0/1", "10.0.23.1/30");
        let mut b2 = BgpProcess::new(100);
        b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        b2.neighbors
            .insert(ip4(10, 0, 12, 1), make_nbr(ip4(10, 0, 12, 1), 65003));
        let mut n23 = make_nbr(ip4(10, 0, 23, 2), 65003);
        n23.suppress_peer_as_on_export = true;
        n23.remove_private_as = remove_private;
        n23.advertise_peer_as = advertise_peer_as;
        b2.neighbors.insert(ip4(10, 0, 23, 2), n23);
        r2.neutral.routing.bgp_processes.push(b2);

        let mut r3 = make_device("r3");
        add_iface(&mut r3, "GigabitEthernet0/0", "10.0.23.2/30");
        let mut b3 = BgpProcess::new(65003);
        b3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
        let mut n32 = make_nbr(ip4(10, 0, 23, 1), 100);
        n32.allowas_in = Some(1);
        b3.neighbors.insert(ip4(10, 0, 23, 1), n32);
        r3.neutral.routing.bgp_processes.push(b3);

        let snap = NetworkSnapshot::new()
            .with_device("r1", r1)
            .with_device("r2", r2)
            .with_device("r3", r3);
        let dp = Dataplane::from_snapshot(&snap);
        dp.bgp_routes("r3", DEFAULT_VRF)
            .and_then(|m| m.get(&pfx("198.51.100.0/24")))
            .map(|r| r.as_path.clone())
    };

    // Without remove-private-as and without advertise-peer-as: suppressed on export!
    assert_eq!(run(false, false), None);
    // With remove-private-as: 65003 is stripped BEFORE suppression check -> advertised as [100]!
    assert_eq!(run(true, false), Some(vec![100]));
    // With advertise-peer-as: suppression disabled -> advertised as [100, 65003]!
    assert_eq!(run(false, true), Some(vec![100, 65003]));
}

// ---------------------------------------------------------------------------
// #10421 & #10420: Confederation segment stripping via local-as & loop detection
// ---------------------------------------------------------------------------

#[test]
fn bf_10421_10420_confed_strip_on_local_as_exit_and_confed_id_loop_check() {
    // r1 (member 65101, confed 65000) --intra-confed--> r2 (member 65102, confed 65000,
    //   local-as 65000 toward r3) --eBGP--> r3 (AS 65003)
    let mut r1 = make_device("r1");
    add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
    add_iface(&mut r1, "Loopback0", "198.51.100.1/24");
    let mut b1 = BgpProcess::new(65101);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b1.confederation_id = Some(65000);
    b1.confederation_peers.push(65102);
    b1.networks.push(pfx("198.51.100.0/24"));
    b1.neighbors
        .insert(ip4(10, 0, 12, 2), make_nbr(ip4(10, 0, 12, 2), 65102));
    r1.neutral.routing.bgp_processes.push(b1);

    let mut r2 = make_device("r2");
    add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
    add_iface(&mut r2, "GigabitEthernet0/1", "10.0.23.1/30");
    let mut b2 = BgpProcess::new(65102);
    b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    b2.confederation_id = Some(65000);
    b2.confederation_peers.push(65101);
    b2.neighbors
        .insert(ip4(10, 0, 12, 1), make_nbr(ip4(10, 0, 12, 1), 65101));
    let mut n23 = make_nbr(ip4(10, 0, 23, 2), 65003);
    n23.local_as = Some(65000);
    b2.neighbors.insert(ip4(10, 0, 23, 2), n23);
    r2.neutral.routing.bgp_processes.push(b2);

    let mut r3 = make_device("r3");
    add_iface(&mut r3, "GigabitEthernet0/0", "10.0.23.2/30");
    let mut b3 = BgpProcess::new(65003);
    b3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    b3.neighbors
        .insert(ip4(10, 0, 23, 1), make_nbr(ip4(10, 0, 23, 1), 65000));
    r3.neutral.routing.bgp_processes.push(b3);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", r3);
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    let r3_route = dp
        .bgp_routes("r3", DEFAULT_VRF)
        .expect("r3 bgp")
        .get(&pfx("198.51.100.0/24"))
        .expect("r3 route");
    // #10421: confed_as_path stripped and member AS 65102 must NOT leak into as_path!
    assert_eq!(r3_route.confed_as_path, Vec::<u32>::new());
    assert_eq!(r3_route.as_path, vec![65000]);

    // #10420: Inbound loop detection includes BOTH global AS and confed-id when local-as is set.
    // Peer advertises 203.0.113.0/24 with confed-id 65000 prepended to receiver (global 65102,
    // confed-id 65000, neighbor local-as 65999). Must be rejected!
    let mut tx = make_device("tx");
    add_iface(&mut tx, "GigabitEthernet0/0", "10.0.1.1/30");
    add_iface(&mut tx, "Loopback0", "203.0.113.1/24");
    tx.neutral.policy_mut().route_policies.insert(
        "PREPEND_CONFED".to_string(),
        make_policy(
            "PREPEND_CONFED",
            vec![RoutePolicyStatement {
                set_as_path_prepend: vec![65000],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        ),
    );
    let mut b_tx = BgpProcess::new(65003);
    b_tx.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b_tx.networks.push(pfx("203.0.113.0/24"));
    let mut n_tx = make_nbr(ip4(10, 0, 1, 2), 65999);
    n_tx.export_policy = Some("PREPEND_CONFED".to_string());
    b_tx.neighbors.insert(ip4(10, 0, 1, 2), n_tx);
    tx.neutral.routing.bgp_processes.push(b_tx);

    let mut rx = make_device("rx");
    add_iface(&mut rx, "GigabitEthernet0/0", "10.0.1.2/30");
    let mut b_rx = BgpProcess::new(65102);
    b_rx.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    b_rx.confederation_id = Some(65000);
    let mut n_rx = make_nbr(ip4(10, 0, 1, 1), 65003);
    n_rx.local_as = Some(65999);
    b_rx.neighbors.insert(ip4(10, 0, 1, 1), n_rx);
    rx.neutral.routing.bgp_processes.push(b_rx);

    let snap_loop = NetworkSnapshot::new()
        .with_device("tx", tx)
        .with_device("rx", rx);
    let dp_loop = Dataplane::from_snapshot(&snap_loop);
    assert!(
        dp_loop
            .bgp_routes("rx", DEFAULT_VRF)
            .and_then(|m| m.get(&pfx("203.0.113.0/24")))
            .is_none(),
        "route containing confed-id 65000 must be dropped by inbound loop check even when local-as is 65999"
    );
}

// ---------------------------------------------------------------------------
// #7611: Junos active main-RIB BGP export semantics
// ---------------------------------------------------------------------------

#[test]
fn bf_7611_junos_export_active_main_rib_routes() {
    let mut r1 = make_device("r1");
    add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
    add_iface(&mut r1, "Loopback0", "198.51.100.1/24");
    add_iface(&mut r1, "Loopback1", "203.0.113.1/24");
    r1.neutral.policy_mut().prefix_lists.insert(
        "ALLOW_198".to_string(),
        make_pl("ALLOW_198", "198.51.100.0/24"),
    );
    r1.neutral.policy_mut().route_policies.insert(
        "JUNOS_EXP".to_string(),
        make_policy(
            "JUNOS_EXP",
            vec![RoutePolicyStatement {
                match_prefix_lists: vec!["ALLOW_198".to_string()],
                set_metric: Some(42),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        ),
    );
    let mut b1 = BgpProcess::new(65001);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b1.export_active_rib_routes = true;
    let mut n12 = make_nbr(ip4(10, 0, 12, 2), 65002);
    n12.export_policy = Some("JUNOS_EXP".to_string());
    b1.neighbors.insert(ip4(10, 0, 12, 2), n12);
    r1.neutral.routing.bgp_processes.push(b1);

    let mut r2 = make_device("r2");
    add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
    let mut b2 = BgpProcess::new(65002);
    b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    b2.neighbors
        .insert(ip4(10, 0, 12, 1), make_nbr(ip4(10, 0, 12, 1), 65001));
    r2.neutral.routing.bgp_processes.push(b2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp");
    let learned = r2_bgp
        .get(&pfx("198.51.100.0/24"))
        .expect("active RIB route exported via Junos export policy");
    assert_eq!(learned.med, 42);
    assert!(!r2_bgp.contains_key(&pfx("203.0.113.0/24")));
}

// ---------------------------------------------------------------------------
// #5631: Negated Junos policy expressions (`! P1`)
// ---------------------------------------------------------------------------

#[test]
fn bf_5631_negated_junos_policy_expressions() {
    let mut prefix_lists = BTreeMap::new();
    prefix_lists.insert("BLOCKED".to_string(), make_pl("BLOCKED", "192.0.2.0/24"));
    let mut policies = BTreeMap::new();
    policies.insert(
        "P_BLOCKED".to_string(),
        make_policy(
            "P_BLOCKED",
            vec![RoutePolicyStatement {
                match_prefix_lists: vec!["BLOCKED".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        ),
    );
    policies.insert(
        "P_CALLER".to_string(),
        make_policy(
            "P_CALLER",
            vec![RoutePolicyStatement {
                call_policy: Some("! P_BLOCKED".to_string()),
                set_local_preference: Some(222),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        ),
    );
    let empty_comm = BTreeMap::new();
    let empty_ap = BTreeMap::new();
    let empty_ipv4_acls = BTreeMap::new();

    let mut blocked_ctx = RoutePolicyContext::new(pfx("192.0.2.0/24"));
    assert!(!evaluate_policy_chain(
        &["!P_BLOCKED".to_string()],
        &mut blocked_ctx,
        &prefix_lists,
        &empty_comm,
        &empty_ap,
        &empty_ipv4_acls,
        &policies,
    ));
    assert!(!evaluate_route_policy_full(
        policies.get("P_CALLER").expect("caller"),
        &mut blocked_ctx,
        &prefix_lists,
        &empty_comm,
        &empty_ap,
        &empty_ipv4_acls,
        &policies,
    ));

    let mut allowed_ctx = RoutePolicyContext::new(pfx("198.51.100.0/24"));
    assert!(evaluate_policy_chain(
        &["! P_BLOCKED".to_string()],
        &mut allowed_ctx,
        &prefix_lists,
        &empty_comm,
        &empty_ap,
        &empty_ipv4_acls,
        &policies,
    ));
    assert!(evaluate_route_policy_full(
        policies.get("P_CALLER").expect("caller"),
        &mut allowed_ctx,
        &prefix_lists,
        &empty_comm,
        &empty_ap,
        &empty_ipv4_acls,
        &policies,
    ));
    assert_eq!(allowed_ctx.local_preference, 222);
}

// ---------------------------------------------------------------------------
// #5375: Unified BGP default-originate with conditional route-map gating & mutations
// ---------------------------------------------------------------------------

#[test]
fn bf_5375_unified_default_originate_gating_and_mutations() {
    let run = |has_trigger_route: bool| {
        let mut r1 = make_device("r1");
        add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
        if has_trigger_route {
            add_iface(&mut r1, "Loopback0", "198.51.100.1/24");
        }
        r1.neutral
            .policy_mut()
            .prefix_lists
            .insert("TRIG".to_string(), make_pl("TRIG", "198.51.100.0/24"));
        r1.neutral.policy_mut().route_policies.insert(
            "DEF_GATE".to_string(),
            make_policy(
                "DEF_GATE",
                vec![RoutePolicyStatement {
                    match_prefix_lists: vec!["TRIG".to_string()],
                    set_metric: Some(77),
                    add_communities: vec!["65001:999".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                }],
            ),
        );
        let mut b1 = BgpProcess::new(65001);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        let mut n12 = make_nbr(ip4(10, 0, 12, 2), 65002);
        n12.default_originate = true;
        n12.default_originate_route_map = Some("DEF_GATE".to_string());
        n12.send_community = true;
        b1.neighbors.insert(ip4(10, 0, 12, 2), n12);
        r1.neutral.routing.bgp_processes.push(b1);

        let mut r2 = make_device("r2");
        add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
        let mut b2 = BgpProcess::new(65002);
        b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        b2.neighbors
            .insert(ip4(10, 0, 12, 1), make_nbr(ip4(10, 0, 12, 1), 65001));
        r2.neutral.routing.bgp_processes.push(b2);

        let snap = NetworkSnapshot::new()
            .with_device("r1", r1)
            .with_device("r2", r2);
        let dp = Dataplane::from_snapshot(&snap);
        dp.bgp_routes("r2", DEFAULT_VRF)
            .and_then(|m| m.get(&pfx("0.0.0.0/0")))
            .cloned()
    };

    assert!(run(false).is_none());
    let def = run(true).expect("default route originated when trigger present");
    assert_eq!(def.med, 77);
    assert!(def.communities.contains("65001:999"));
}

// ---------------------------------------------------------------------------
// #2926: BGP RFC 5549 (IPv4 NLRI advertised with IPv6 next-hop / extended-nexthop)
// ---------------------------------------------------------------------------

#[test]
fn bf_2926_rfc5549_ipv4_nlri_with_ipv6_next_hop() {
    let run = |extended_nexthop: bool| {
        let ip6_1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1));
        let ip6_2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 2));

        let mut r1 = make_device("r1");
        add_iface(&mut r1, "GigabitEthernet0/0", "2001:db8:0:1::1/64");
        add_iface(&mut r1, "Loopback0", "198.51.100.1/24");
        let mut b1 = BgpProcess::new(65001);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        b1.networks.push(pfx("198.51.100.0/24"));
        let mut n12 = make_nbr(ip6_2, 65002);
        n12.extended_nexthop = extended_nexthop;
        b1.neighbors.insert(ip6_2, n12);
        r1.neutral.routing.bgp_processes.push(b1);

        let mut r2 = make_device("r2");
        add_iface(&mut r2, "GigabitEthernet0/0", "2001:db8:0:1::2/64");
        let mut b2 = BgpProcess::new(65002);
        b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        let mut n21 = make_nbr(ip6_1, 65001);
        n21.extended_nexthop = extended_nexthop;
        b2.neighbors.insert(ip6_1, n21);
        r2.neutral.routing.bgp_processes.push(b2);

        let snap = NetworkSnapshot::new()
            .with_device("r1", r1)
            .with_device("r2", r2);
        let dp = Dataplane::from_snapshot(&snap);
        dp.bgp_routes("r2", DEFAULT_VRF)
            .and_then(|m| m.get(&pfx("198.51.100.0/24")))
            .map(|r| r.next_hop)
    };

    assert_eq!(run(false), None);
    assert_eq!(
        run(true),
        Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1)))
    );
}

// ---------------------------------------------------------------------------
// #8719: Both space and Cisco underscore `_` delimiters in expanded community-list
// ---------------------------------------------------------------------------

#[test]
fn bf_8719_expanded_community_list_space_and_underscore_delimiters() {
    let cl_paren_space = CommunityList {
        name: "PAREN_SPACE".to_string(),
        expanded: true,
        entries: vec![CommunityListEntry {
            action: AclAction::Permit,
            communities: vec!["(^| )65001:100( |$)".to_string()],
        }],
    };
    let cl_anchored_space = CommunityList {
        name: "ANCHORED_SPACE".to_string(),
        expanded: true,
        entries: vec![CommunityListEntry {
            action: AclAction::Permit,
            communities: vec!["^65001:100 65002:200$".to_string()],
        }],
    };
    let cl_underscore = CommunityList {
        name: "UNDERSCORE".to_string(),
        expanded: true,
        entries: vec![CommunityListEntry {
            action: AclAction::Permit,
            communities: vec!["_65001:100_".to_string()],
        }],
    };

    let pair: BTreeSet<String> = ["65001:100", "65002:200"]
        .into_iter()
        .map(String::from)
        .collect();
    let triple: BTreeSet<String> = ["65001:100", "65001:500", "65002:200"]
        .into_iter()
        .map(String::from)
        .collect();
    let superstr: BTreeSet<String> = BTreeSet::from(["65001:1000".to_string()]);

    assert!(cl_paren_space.matches(&pair));
    assert!(cl_paren_space.matches(&triple));
    assert!(!cl_paren_space.matches(&superstr));

    assert!(cl_anchored_space.matches(&pair));
    assert!(!cl_anchored_space.matches(&triple));

    assert!(cl_underscore.matches(&pair));
    assert!(!cl_underscore.matches(&superstr));
}

// ---------------------------------------------------------------------------
// #6333: Cisco IOS BGP redistribution route-map ignores BGP-only match clauses on non-BGP
// ---------------------------------------------------------------------------

#[test]
fn bf_6333_redistribution_bgp_only_match_clauses_fail_on_static() {
    let mut r1 = make_device("r1");
    add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
    r1.neutral.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: pfx("198.51.100.0/24"),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    r1.neutral.policy_mut().prefix_lists.insert(
        "PL_STATIC".to_string(),
        make_pl("PL_STATIC", "198.51.100.0/24"),
    );
    r1.neutral.policy_mut().route_policies.insert(
        "REDIST_MAP".to_string(),
        make_policy(
            "REDIST_MAP",
            vec![
                RoutePolicyStatement {
                    sequence: Some(10),
                    match_as_path_regex: Some(".*".to_string()),
                    set_metric: Some(10),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
                RoutePolicyStatement {
                    sequence: Some(20),
                    match_communities: vec!["65001:100".to_string()],
                    set_metric: Some(20),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
                RoutePolicyStatement {
                    sequence: Some(30),
                    match_prefix_lists: vec!["PL_STATIC".to_string()],
                    set_metric: Some(30),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
            ],
        ),
    );
    let mut b1 = BgpProcess::new(65001);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b1.redistribute_static = true;
    b1.redistribute_static_policy = Some("REDIST_MAP".to_string());
    r1.neutral.routing.bgp_processes.push(b1);

    let snap = NetworkSnapshot::new().with_device("r1", r1);
    let dp = Dataplane::from_snapshot(&snap);
    let route = dp
        .bgp_routes("r1", DEFAULT_VRF)
        .expect("r1 bgp")
        .get(&pfx("198.51.100.0/24"))
        .expect("redistributed static");
    assert_eq!(
        route.med, 30,
        "seq 10 (match as-path .*) and seq 20 (match community) must not match static route"
    );
}

// ---------------------------------------------------------------------------
// #6072: Cisco IOS BGP auto-summary classful route origination
// ---------------------------------------------------------------------------

#[test]
fn bf_6072_ios_auto_summary_classful_network_origination() {
    let run = |auto_summary: bool| {
        let mut r1 = make_device("r1");
        add_iface(&mut r1, "Loopback0", "10.1.2.1/24");
        let mut b1 = BgpProcess::new(65001);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        b1.auto_summary = auto_summary;
        b1.networks.push(pfx("10.0.0.0/8"));
        r1.neutral.routing.bgp_processes.push(b1);

        let snap = NetworkSnapshot::new().with_device("r1", r1);
        let dp = Dataplane::from_snapshot(&snap);
        dp.bgp_routes("r1", DEFAULT_VRF)
            .is_some_and(|m| m.contains_key(&pfx("10.0.0.0/8")))
    };

    assert!(!run(false));
    assert!(run(true));
}

// ---------------------------------------------------------------------------
// #6301: Cisco IOS conditional route injection (`bgp inject-map ... exist-map ...`)
// ---------------------------------------------------------------------------

#[test]
fn bf_6301_ios_conditional_route_injection_copy_attributes() {
    let run = |has_aggregate: bool, copy_attributes: bool| {
        let mut r1 = make_device("r1");
        add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
        if has_aggregate {
            add_iface(&mut r1, "Loopback0", "10.0.0.1/16");
        }
        r1.neutral.policy_mut().route_policies.insert(
            "TAG_AGG".to_string(),
            make_policy(
                "TAG_AGG",
                vec![RoutePolicyStatement {
                    set_metric: Some(55),
                    add_communities: vec!["65001:42".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                }],
            ),
        );
        let mut b1 = BgpProcess::new(65001);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        if has_aggregate {
            b1.networks.push(pfx("10.0.0.0/16"));
        }
        let mut n12 = make_nbr(ip4(10, 0, 12, 2), 65002);
        n12.export_policy = Some("TAG_AGG".to_string());
        n12.send_community = true;
        b1.neighbors.insert(ip4(10, 0, 12, 2), n12);
        r1.neutral.routing.bgp_processes.push(b1);

        let mut r2 = make_device("r2");
        add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
        r2.neutral
            .policy_mut()
            .prefix_lists
            .insert("EXIST_PL".to_string(), make_pl("EXIST_PL", "10.0.0.0/16"));
        r2.neutral
            .policy_mut()
            .prefix_lists
            .insert("INJ_PL".to_string(), make_pl("INJ_PL", "10.0.1.0/24"));
        r2.neutral.policy_mut().route_policies.insert(
            "EXIST_MAP".to_string(),
            make_policy(
                "EXIST_MAP",
                vec![RoutePolicyStatement {
                    match_prefix_lists: vec!["EXIST_PL".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                }],
            ),
        );
        r2.neutral.policy_mut().route_policies.insert(
            "INJECT_MAP".to_string(),
            make_policy(
                "INJECT_MAP",
                vec![RoutePolicyStatement {
                    match_prefix_lists: vec!["INJ_PL".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                }],
            ),
        );
        let mut b2 = BgpProcess::new(65002);
        b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        b2.neighbors
            .insert(ip4(10, 0, 12, 1), make_nbr(ip4(10, 0, 12, 1), 65001));
        b2.conditional_injections.push(BgpConditionalInjection {
            inject_map: "INJECT_MAP".to_string(),
            exist_map: "EXIST_MAP".to_string(),
            copy_attributes,
        });
        r2.neutral.routing.bgp_processes.push(b2);

        let snap = NetworkSnapshot::new()
            .with_device("r1", r1)
            .with_device("r2", r2);
        let dp = Dataplane::from_snapshot(&snap);
        dp.bgp_routes("r2", DEFAULT_VRF)
            .and_then(|m| m.get(&pfx("10.0.1.0/24")))
            .cloned()
    };

    assert!(run(false, true).is_none());
    let injected = run(true, true).expect("injected more-specific route");
    assert_eq!(injected.med, 55);
    assert!(injected.communities.contains("65001:42"));

    let injected_no_copy = run(true, false).expect("injected without copy-attributes");
    assert_eq!(injected_no_copy.med, 0);
    assert!(injected_no_copy.communities.is_empty());
}

// ---------------------------------------------------------------------------
// #4297: Junos `routing-options resolution rib <rib> import <policy>`
// ---------------------------------------------------------------------------

#[test]
fn bf_4297_junos_resolution_import_policy_constrains_nexthop() {
    let run = |permit_resolution: bool| {
        let mut r1 = make_device("r1");
        add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
        add_iface(&mut r1, "Loopback0", "198.51.100.1/24");
        let mut b1 = BgpProcess::new(65001);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        b1.networks.push(pfx("198.51.100.0/24"));
        b1.neighbors
            .insert(ip4(10, 0, 12, 2), make_nbr(ip4(10, 0, 12, 2), 65002));
        r1.neutral.routing.bgp_processes.push(b1);

        let mut r2 = make_device("r2");
        add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
        r2.neutral
            .policy_mut()
            .prefix_lists
            .insert("RES_PL".to_string(), make_pl("RES_PL", "10.0.12.0/30"));
        r2.neutral.policy_mut().route_policies.insert(
            "RES_POL".to_string(),
            make_policy(
                "RES_POL",
                vec![RoutePolicyStatement {
                    match_prefix_lists: vec!["RES_PL".to_string()],
                    ..RoutePolicyStatement::new(if permit_resolution {
                        RoutePolicyAction::Permit
                    } else {
                        RoutePolicyAction::Deny
                    })
                }],
            ),
        );
        let mut b2 = BgpProcess::new(65002);
        b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        b2.resolution_import_policy = Some("RES_POL".to_string());
        b2.neighbors
            .insert(ip4(10, 0, 12, 1), make_nbr(ip4(10, 0, 12, 1), 65001));
        r2.neutral.routing.bgp_processes.push(b2);

        let snap = NetworkSnapshot::new()
            .with_device("r1", r1)
            .with_device("r2", r2);
        let dp = Dataplane::from_snapshot(&snap);
        dp.bgp_routes("r2", DEFAULT_VRF)
            .is_some_and(|m| m.contains_key(&pfx("198.51.100.0/24")))
    };

    assert!(run(true));
    assert!(!run(false));
}

// ---------------------------------------------------------------------------
// #1836: Cisco IOS conditional BGP advertisement (`advertise-map` + `exist-map`/`non-exist-map`)
// ---------------------------------------------------------------------------

#[test]
fn bf_1836_ios_conditional_bgp_advertisement_exist_and_non_exist() {
    let run = |has_condition_prefix: bool, advertise_when_exists: bool| {
        let mut r1 = make_device("r1");
        add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
        add_iface(&mut r1, "Loopback0", "203.0.113.1/24");
        if has_condition_prefix {
            add_iface(&mut r1, "Loopback1", "198.51.100.1/24");
        }
        r1.neutral
            .policy_mut()
            .prefix_lists
            .insert("ADV_PL".to_string(), make_pl("ADV_PL", "203.0.113.0/24"));
        r1.neutral
            .policy_mut()
            .prefix_lists
            .insert("COND_PL".to_string(), make_pl("COND_PL", "198.51.100.0/24"));
        r1.neutral.policy_mut().route_policies.insert(
            "ADV_MAP".to_string(),
            make_policy(
                "ADV_MAP",
                vec![RoutePolicyStatement {
                    match_prefix_lists: vec!["ADV_PL".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                }],
            ),
        );
        r1.neutral.policy_mut().route_policies.insert(
            "COND_MAP".to_string(),
            make_policy(
                "COND_MAP",
                vec![RoutePolicyStatement {
                    match_prefix_lists: vec!["COND_PL".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                }],
            ),
        );
        let mut b1 = BgpProcess::new(65001);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        b1.networks.push(pfx("203.0.113.0/24"));
        if has_condition_prefix {
            b1.networks.push(pfx("198.51.100.0/24"));
        }
        let mut n12 = make_nbr(ip4(10, 0, 12, 2), 65002);
        n12.conditional_advertisements
            .push(BgpConditionalAdvertisement {
                advertise_map: "ADV_MAP".to_string(),
                condition_map: "COND_MAP".to_string(),
                advertise_when_exists,
            });
        b1.neighbors.insert(ip4(10, 0, 12, 2), n12);
        r1.neutral.routing.bgp_processes.push(b1);

        let mut r2 = make_device("r2");
        add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
        let mut b2 = BgpProcess::new(65002);
        b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        b2.neighbors
            .insert(ip4(10, 0, 12, 1), make_nbr(ip4(10, 0, 12, 1), 65001));
        r2.neutral.routing.bgp_processes.push(b2);

        let snap = NetworkSnapshot::new()
            .with_device("r1", r1)
            .with_device("r2", r2);
        let dp = Dataplane::from_snapshot(&snap);
        dp.bgp_routes("r2", DEFAULT_VRF)
            .is_some_and(|m| m.contains_key(&pfx("203.0.113.0/24")))
    };

    // exist-map: advertised iff 198.51.100.0/24 exists
    assert!(run(true, true));
    assert!(!run(false, true));
    // non-exist-map: advertised iff 198.51.100.0/24 is absent
    assert!(!run(true, false));
    assert!(run(false, false));
}

// ---------------------------------------------------------------------------
// #1810: Aggregate discard route & AD driven by explicit IR fields
// ---------------------------------------------------------------------------

#[test]
fn bf_1810_aggregate_discard_route_and_ad_from_explicit_ir_fields() {
    let run = |distance_aggregate: Option<u8>, install_discard: Option<bool>| {
        let mut r1 = make_device("r1");
        add_iface(&mut r1, "Loopback0", "10.1.0.1/24");
        let mut b1 = BgpProcess::new(65001);
        b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        b1.networks.push(pfx("10.1.0.0/24"));
        b1.aggregates.push(BgpAggregate {
            prefix: pfx("10.1.0.0/16"),
            summary_only: true,
            aggregator: None,
            attribute_policy: None,
        });
        b1.distance_aggregate = distance_aggregate;
        b1.install_aggregate_discard_route = install_discard;
        r1.neutral.routing.bgp_processes.push(b1);

        let snap = NetworkSnapshot::new().with_device("r1", r1);
        let dp = Dataplane::from_snapshot(&snap);
        let in_bgp = dp
            .bgp_routes("r1", DEFAULT_VRF)
            .is_some_and(|m| m.contains_key(&pfx("10.1.0.0/16")));
        let rib_ad = dp
            .ribs()
            .get("r1")
            .and_then(|m| m.get(DEFAULT_VRF))
            .and_then(|rib| rib.routes().get(&pfx("10.1.0.0/16")))
            .and_then(|routes| {
                routes
                    .iter()
                    .find(|r| matches!(r.next_hop, RibNextHop::Discard))
                    .map(|r| r.admin_distance)
            });
        (in_bgp, rib_ad)
    };

    assert_eq!(run(Some(130), Some(true)), (true, Some(130)));
    assert_eq!(run(Some(130), Some(false)), (true, None));
}

// ---------------------------------------------------------------------------
// #10557: RFC 8326 GRACEFUL_SHUTDOWN (65535:0) lowers eBGP local-pref to 0
// ---------------------------------------------------------------------------

#[test]
fn bf_10557_rfc8326_graceful_shutdown_lowers_ebgp_local_pref_post_import() {
    // r_gshut (AS 65001) advertises 198.51.100.0/24 tagged with 65535:0 (GRACEFUL_SHUTDOWN).
    // r_norm  (AS 65002) advertises 198.51.100.0/24 without 65535:0.
    // r_rx    (AS 65003) has an inbound route-map on r_gshut that sets local-pref 250 without
    //                    stripping 65535:0; RFC 8326 must still lower local-pref to 0 post-policy,
    //                    so r_rx selects r_norm (local-pref 100) over r_gshut (local-pref 0).
    let mut r_gshut = make_device("r_gshut");
    add_iface(&mut r_gshut, "GigabitEthernet0/0", "10.0.13.1/30");
    add_iface(&mut r_gshut, "Loopback0", "198.51.100.1/24");
    r_gshut.neutral.policy_mut().route_policies.insert(
        "TAG_GSHUT".to_string(),
        make_policy(
            "TAG_GSHUT",
            vec![RoutePolicyStatement {
                add_communities: vec!["65535:0".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        ),
    );
    let mut b_g = BgpProcess::new(65001);
    b_g.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b_g.networks.push(pfx("198.51.100.0/24"));
    let mut ng = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)));
    ng.remote_as = Some(65003);
    ng.send_community = true;
    ng.export_policy = Some("TAG_GSHUT".to_string());
    b_g.neighbors.insert(ng.peer_ip, ng);
    r_gshut.neutral.routing.bgp_processes.push(b_g);

    let mut r_norm = make_device("r_norm");
    add_iface(&mut r_norm, "GigabitEthernet0/0", "10.0.23.1/30");
    add_iface(&mut r_norm, "Loopback0", "198.51.100.1/24");
    let mut b_n = BgpProcess::new(65002);
    b_n.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    b_n.networks.push(pfx("198.51.100.0/24"));
    let mut nn = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)));
    nn.remote_as = Some(65003);
    nn.send_community = true;
    b_n.neighbors.insert(nn.peer_ip, nn);
    r_norm.neutral.routing.bgp_processes.push(b_n);

    let mut r_rx = make_device("r_rx");
    add_iface(&mut r_rx, "GigabitEthernet0/0", "10.0.13.2/30");
    add_iface(&mut r_rx, "GigabitEthernet0/1", "10.0.23.2/30");
    r_rx.neutral.policy_mut().route_policies.insert(
        "BOOST_LP".to_string(),
        make_policy(
            "BOOST_LP",
            vec![RoutePolicyStatement {
                set_local_preference: Some(250),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        ),
    );
    let mut b_rx = BgpProcess::new(65003);
    b_rx.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 1)));
    n1.remote_as = Some(65001);
    n1.import_policy = Some("BOOST_LP".to_string());
    b_rx.neighbors.insert(n1.peer_ip, n1);
    let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)));
    n2.remote_as = Some(65002);
    b_rx.neighbors.insert(n2.peer_ip, n2);
    r_rx.neutral.routing.bgp_processes.push(b_rx);

    // When only r_gshut is present, r_rx installs the route with local_preference == 0 post-policy.
    let single_snap = NetworkSnapshot::new()
        .with_device("r_gshut", r_gshut.clone())
        .with_device("r_rx", r_rx.clone());
    let single_dp = Dataplane::from_snapshot(&single_snap);
    let gshut_only = single_dp
        .bgp_routes("r_rx", DEFAULT_VRF)
        .and_then(|t| t.get(&pfx("198.51.100.0/24")))
        .expect("gshut route on r_rx");
    assert_eq!(gshut_only.local_preference, 0);

    let snap = NetworkSnapshot::new()
        .with_device("r_gshut", r_gshut)
        .with_device("r_norm", r_norm)
        .with_device("r_rx", r_rx);
    let dp = Dataplane::from_snapshot(&snap);
    let best = dp
        .bgp_routes("r_rx", DEFAULT_VRF)
        .and_then(|t| t.get(&pfx("198.51.100.0/24")))
        .expect("route on r_rx");
    assert_eq!(
        best.next_hop,
        IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)),
        "r_rx must prefer non-gshut peer over GRACEFUL_SHUTDOWN peer"
    );
    assert_eq!(best.local_preference, 100);
}
