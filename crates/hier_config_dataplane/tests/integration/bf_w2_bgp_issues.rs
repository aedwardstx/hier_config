//! Regression tests for Wave 2 Batfish BGP Control Plane & Route Policy issues.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_dataplane::control_plane::{MAX_CONTROL_PLANE_ITERATIONS, converge_bgp_with_seed};
use hier_config_dataplane::rib::RibNextHop;
use hier_config_ir::routing::{BgpConditionalAdvertisement, BgpConditionalInjection};
use hier_config_ir::{
    AclAction, BgpAggregate, CommunityList, CommunityListEntry, DEFAULT_VRF, NeutralDeviceConfig,
    RoutePolicyAction, RoutePolicyContext, RoutePolicyStatement, StaticRouteNextHop,
    evaluate_policy_chain, evaluate_route_policy_full,
};
use hier_config_topology::NetworkSnapshot;

use crate::common::{
    dataplane_from_devices, insert_policy, insert_prefix_list, ip_pfx as pfx, ip4, make_bgp_device,
    make_policy, make_prefix_list as make_pl, pl_entry, static_route,
};

fn bgp_dev(
    name: &str,
    asn: u32,
    rid: u8,
    ifaces: &[(&str, &str)],
    nets: &[&str],
    nbrs: &[(IpAddr, u32)],
) -> NeutralDeviceConfig {
    make_bgp_device(
        name,
        ifaces,
        asn,
        Ipv4Addr::new(rid, rid, rid, rid),
        nets,
        nbrs,
        false,
    )
}

fn pl_match_policy(dev: &mut NeutralDeviceConfig, pl_name: &str, cidr: &str, policy_name: &str) {
    insert_prefix_list(&mut dev.neutral, pl_name, vec![pl_entry(10, cidr, None)]);
    insert_policy(
        &mut dev.neutral,
        policy_name,
        vec![RoutePolicyStatement {
            match_prefix_lists: vec![pl_name.to_string()],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
}

// ---------------------------------------------------------------------------
// #6147 & #10422: BGP local-as ingress/egress prepending (with/without no-prepend)
// and re-advertisement to other peers
// ---------------------------------------------------------------------------

#[test]
fn bf_6147_10422_local_as_ingress_egress_no_prepend_and_readvertise() {
    let run = |ingress_no_prepend: bool, egress_replace_as: bool| {
        let mut r1 = bgp_dev(
            "r1",
            65001,
            1,
            &[
                ("GigabitEthernet0/0", "10.0.12.1/30"),
                ("Loopback0", "198.51.100.1/24"),
            ],
            &["198.51.100.0/24"],
            &[(ip4(10, 0, 12, 2), 65099)],
        );
        let n12 = r1.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip4(10, 0, 12, 2))
            .expect("n12");
        n12.local_as = Some(65088);
        n12.local_as_replace_as = egress_replace_as;

        let mut r2 = bgp_dev(
            "r2",
            65002,
            2,
            &[
                ("GigabitEthernet0/0", "10.0.12.2/30"),
                ("GigabitEthernet0/1", "10.0.23.1/30"),
            ],
            &[],
            &[(ip4(10, 0, 12, 1), 65088), (ip4(10, 0, 23, 2), 65003)],
        );
        let n21 = r2.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip4(10, 0, 12, 1))
            .expect("n21");
        n21.local_as = Some(65099);
        n21.local_as_no_prepend = ingress_no_prepend;

        let r3 = bgp_dev(
            "r3",
            65003,
            3,
            &[("GigabitEthernet0/0", "10.0.23.2/30")],
            &[],
            &[(ip4(10, 0, 23, 1), 65002)],
        );

        let dp = dataplane_from_devices([("r1", r1), ("r2", r2), ("r3", r3)]);
        assert!(dp.report().converged);
        let get = |node| {
            dp.bgp_routes(node, DEFAULT_VRF)
                .expect("bgp")
                .get(&pfx("198.51.100.0/24"))
                .expect("route")
                .as_path
                .clone()
        };
        (get("r2"), get("r3"))
    };

    assert_eq!(
        run(false, false),
        (vec![65099, 65088, 65001], vec![65002, 65099, 65088, 65001])
    );
    assert_eq!(run(true, true), (vec![65088], vec![65002, 65088]));
}

// ---------------------------------------------------------------------------
// #10535 & #10544: deterministic-med grouping by neighbor AS & non-transitive MED
// ---------------------------------------------------------------------------

#[test]
fn bf_10535_10544_deterministic_med_and_always_compare_med() {
    let run = |deterministic_med: bool, always_compare_med: bool| {
        let mut dst = bgp_dev(
            "dst",
            65000,
            9,
            &[
                ("GigabitEthernet0/0", "10.0.1.1/30"),
                ("GigabitEthernet0/1", "10.0.2.1/30"),
                ("GigabitEthernet0/2", "10.0.3.1/30"),
            ],
            &[],
            &[
                (ip4(10, 0, 1, 2), 65001),
                (ip4(10, 0, 2, 2), 65002),
                (ip4(10, 0, 3, 2), 65001),
            ],
        );
        dst.neutral.routing.bgp_processes[0].deterministic_med = deterministic_med;
        dst.neutral.routing.bgp_processes[0].always_compare_med = always_compare_med;

        let peers = [
            ("pa", "10.0.1.2/30", ip4(10, 0, 1, 1), 65001, 1, 100),
            ("pb", "10.0.2.2/30", ip4(10, 0, 2, 1), 65002, 2, 50),
            ("pc", "10.0.3.2/30", ip4(10, 0, 3, 1), 65001, 3, 10),
        ];
        let mut devs = vec![("dst", dst)];
        for (name, cidr, dst_ip, asn, rid, med) in peers {
            let mut d = bgp_dev(
                name,
                asn,
                rid,
                &[
                    ("GigabitEthernet0/0", cidr),
                    ("Loopback0", "198.51.100.1/24"),
                ],
                &["198.51.100.0/24"],
                &[(dst_ip, 65000)],
            );
            insert_policy(
                &mut d.neutral,
                "SET_MED",
                vec![RoutePolicyStatement {
                    set_metric: Some(med),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                }],
            );
            d.neutral.routing.bgp_processes[0]
                .neighbors
                .get_mut(&dst_ip)
                .expect("n")
                .export_policy = Some("SET_MED".to_string());
            devs.push((name, d));
        }

        let dp = dataplane_from_devices(devs);
        assert!(dp.report().converged);
        dp.bgp_routes("dst", DEFAULT_VRF)
            .expect("dst bgp")
            .get(&pfx("198.51.100.0/24"))
            .expect("route")
            .next_hop
    };

    assert_eq!(run(true, false), ip4(10, 0, 2, 2));
    assert_eq!(run(false, true), ip4(10, 0, 3, 2));
}

// ---------------------------------------------------------------------------
// #10536 & #5586: Deterministic multipath tie-breaking & seeded convergence
// ---------------------------------------------------------------------------

#[test]
fn bf_10536_5586_multipath_tiebreak_and_seeded_determinism() {
    let mut dst = bgp_dev(
        "dst",
        65000,
        9,
        &[
            ("GigabitEthernet0/0", "10.0.1.1/30"),
            ("GigabitEthernet0/1", "10.0.2.1/30"),
            ("GigabitEthernet0/2", "10.0.3.1/30"),
        ],
        &[],
        &[
            (ip4(10, 0, 1, 2), 65001),
            (ip4(10, 0, 2, 2), 65002),
            (ip4(10, 0, 3, 2), 65003),
        ],
    );
    let b_dst = &mut dst.neutral.routing.bgp_processes[0];
    b_dst.maximum_paths = Some(2);
    b_dst.multipath_relax = true;
    b_dst.deterministic_med = true;

    let mut snap = NetworkSnapshot::new().with_device("dst", dst);
    for (oct, asn) in [(1u8, 65001u32), (2, 65002), (3, 65003)] {
        let name = format!("p{oct}");
        let link = format!("10.0.{oct}.2/30");
        let p = bgp_dev(
            &name,
            asn,
            oct,
            &[
                ("GigabitEthernet0/0", &link),
                ("Loopback0", "203.0.113.1/24"),
            ],
            &["203.0.113.0/24"],
            &[(ip4(10, 0, oct, 1), 65000)],
        );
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
        let r1 = bgp_dev(
            "r1",
            65003,
            1,
            &[
                ("GigabitEthernet0/0", "10.0.12.1/30"),
                ("Loopback0", "198.51.100.1/24"),
            ],
            &["198.51.100.0/24"],
            &[(ip4(10, 0, 12, 2), 100)],
        );
        let mut r2 = bgp_dev(
            "r2",
            100,
            2,
            &[
                ("GigabitEthernet0/0", "10.0.12.2/30"),
                ("GigabitEthernet0/1", "10.0.23.1/30"),
            ],
            &[],
            &[(ip4(10, 0, 12, 1), 65003), (ip4(10, 0, 23, 2), 65003)],
        );
        let n23 = r2.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip4(10, 0, 23, 2))
            .expect("n23");
        n23.suppress_peer_as_on_export = true;
        n23.remove_private_as = remove_private;
        n23.advertise_peer_as = advertise_peer_as;

        let mut r3 = bgp_dev(
            "r3",
            65003,
            3,
            &[("GigabitEthernet0/0", "10.0.23.2/30")],
            &[],
            &[(ip4(10, 0, 23, 1), 100)],
        );
        r3.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip4(10, 0, 23, 1))
            .expect("n32")
            .allowas_in = Some(1);

        let dp = dataplane_from_devices([("r1", r1), ("r2", r2), ("r3", r3)]);
        dp.bgp_routes("r3", DEFAULT_VRF)
            .and_then(|m| m.get(&pfx("198.51.100.0/24")))
            .map(|r| r.as_path.clone())
    };

    assert_eq!(run(false, false), None);
    assert_eq!(run(true, false), Some(vec![100]));
    assert_eq!(run(false, true), Some(vec![100, 65003]));
}

// ---------------------------------------------------------------------------
// #10421 & #10420: Confederation segment stripping via local-as & loop detection
// ---------------------------------------------------------------------------

#[test]
fn bf_10421_10420_confed_strip_on_local_as_exit_and_confed_id_loop_check() {
    let mut r1 = bgp_dev(
        "r1",
        65101,
        1,
        &[
            ("GigabitEthernet0/0", "10.0.12.1/30"),
            ("Loopback0", "198.51.100.1/24"),
        ],
        &["198.51.100.0/24"],
        &[(ip4(10, 0, 12, 2), 65102)],
    );
    r1.neutral.routing.bgp_processes[0].confederation_id = Some(65000);
    r1.neutral.routing.bgp_processes[0]
        .confederation_peers
        .push(65102);

    let mut r2 = bgp_dev(
        "r2",
        65102,
        2,
        &[
            ("GigabitEthernet0/0", "10.0.12.2/30"),
            ("GigabitEthernet0/1", "10.0.23.1/30"),
        ],
        &[],
        &[(ip4(10, 0, 12, 1), 65101), (ip4(10, 0, 23, 2), 65003)],
    );
    let b2 = &mut r2.neutral.routing.bgp_processes[0];
    b2.confederation_id = Some(65000);
    b2.confederation_peers.push(65101);
    b2.neighbors
        .get_mut(&ip4(10, 0, 23, 2))
        .expect("n23")
        .local_as = Some(65000);

    let r3 = bgp_dev(
        "r3",
        65003,
        3,
        &[("GigabitEthernet0/0", "10.0.23.2/30")],
        &[],
        &[(ip4(10, 0, 23, 1), 65000)],
    );

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2), ("r3", r3)]);
    assert!(dp.report().converged);
    let r3_route = dp
        .bgp_routes("r3", DEFAULT_VRF)
        .expect("r3 bgp")
        .get(&pfx("198.51.100.0/24"))
        .expect("r3 route");
    assert_eq!(r3_route.confed_as_path, Vec::<u32>::new());
    assert_eq!(r3_route.as_path, vec![65000]);

    // #10420: Inbound loop detection includes BOTH global AS and confed-id when local-as is set.
    let mut tx = bgp_dev(
        "tx",
        65003,
        1,
        &[
            ("GigabitEthernet0/0", "10.0.1.1/30"),
            ("Loopback0", "203.0.113.1/24"),
        ],
        &["203.0.113.0/24"],
        &[(ip4(10, 0, 1, 2), 65999)],
    );
    insert_policy(
        &mut tx.neutral,
        "PREPEND_CONFED",
        vec![RoutePolicyStatement {
            set_as_path_prepend: vec![65000],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
    tx.neutral.routing.bgp_processes[0]
        .neighbors
        .get_mut(&ip4(10, 0, 1, 2))
        .expect("n_tx")
        .export_policy = Some("PREPEND_CONFED".to_string());

    let mut rx = bgp_dev(
        "rx",
        65102,
        2,
        &[("GigabitEthernet0/0", "10.0.1.2/30")],
        &[],
        &[(ip4(10, 0, 1, 1), 65003)],
    );
    rx.neutral.routing.bgp_processes[0].confederation_id = Some(65000);
    rx.neutral.routing.bgp_processes[0]
        .neighbors
        .get_mut(&ip4(10, 0, 1, 1))
        .expect("n_rx")
        .local_as = Some(65999);

    let dp_loop = dataplane_from_devices([("tx", tx), ("rx", rx)]);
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
    let mut r1 = bgp_dev(
        "r1",
        65001,
        1,
        &[
            ("GigabitEthernet0/0", "10.0.12.1/30"),
            ("Loopback0", "198.51.100.1/24"),
            ("Loopback1", "203.0.113.1/24"),
        ],
        &[],
        &[(ip4(10, 0, 12, 2), 65002)],
    );
    insert_prefix_list(
        &mut r1.neutral,
        "ALLOW_198",
        vec![pl_entry(10, "198.51.100.0/24", None)],
    );
    insert_policy(
        &mut r1.neutral,
        "JUNOS_EXP",
        vec![RoutePolicyStatement {
            match_prefix_lists: vec!["ALLOW_198".to_string()],
            set_metric: Some(42),
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
    let b1 = &mut r1.neutral.routing.bgp_processes[0];
    b1.export_active_rib_routes = true;
    b1.neighbors
        .get_mut(&ip4(10, 0, 12, 2))
        .expect("n12")
        .export_policy = Some("JUNOS_EXP".to_string());

    let r2 = bgp_dev(
        "r2",
        65002,
        2,
        &[("GigabitEthernet0/0", "10.0.12.2/30")],
        &[],
        &[(ip4(10, 0, 12, 1), 65001)],
    );
    let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
    assert!(dp.report().converged);
    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp");
    assert_eq!(
        r2_bgp.get(&pfx("198.51.100.0/24")).expect("exported").med,
        42
    );
    assert!(!r2_bgp.contains_key(&pfx("203.0.113.0/24")));
}

// ---------------------------------------------------------------------------
// #5631: Negated Junos policy expressions (`! P1`)
// ---------------------------------------------------------------------------

#[test]
fn bf_5631_negated_junos_policy_expressions() {
    let prefix_lists =
        BTreeMap::from([("BLOCKED".to_string(), make_pl("BLOCKED", "192.0.2.0/24"))]);
    let policies = BTreeMap::from([
        (
            "P_BLOCKED".to_string(),
            make_policy(
                "P_BLOCKED",
                vec![RoutePolicyStatement {
                    match_prefix_lists: vec!["BLOCKED".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                }],
            ),
        ),
        (
            "P_CALLER".to_string(),
            make_policy(
                "P_CALLER",
                vec![RoutePolicyStatement {
                    call_policy: Some("! P_BLOCKED".to_string()),
                    set_local_preference: Some(222),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                }],
            ),
        ),
    ]);
    let (ec, ea, eacl) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());

    let mut blocked = RoutePolicyContext::new(pfx("192.0.2.0/24"));
    assert!(!evaluate_policy_chain(
        &["!P_BLOCKED".to_string()],
        &mut blocked,
        &prefix_lists,
        &ec,
        &ea,
        &eacl,
        &policies
    ));
    assert!(!evaluate_route_policy_full(
        &policies["P_CALLER"],
        &mut blocked,
        &prefix_lists,
        &ec,
        &ea,
        &eacl,
        &policies
    ));

    let mut allowed = RoutePolicyContext::new(pfx("198.51.100.0/24"));
    assert!(evaluate_policy_chain(
        &["! P_BLOCKED".to_string()],
        &mut allowed,
        &prefix_lists,
        &ec,
        &ea,
        &eacl,
        &policies
    ));
    assert!(evaluate_route_policy_full(
        &policies["P_CALLER"],
        &mut allowed,
        &prefix_lists,
        &ec,
        &ea,
        &eacl,
        &policies
    ));
    assert_eq!(allowed.local_preference, 222);
}

// ---------------------------------------------------------------------------
// #5375: Unified BGP default-originate with conditional route-map gating & mutations
// ---------------------------------------------------------------------------

#[test]
fn bf_5375_unified_default_originate_gating_and_mutations() {
    let run = |has_trigger_route: bool| {
        let ifaces: Vec<_> = if has_trigger_route {
            vec![
                ("GigabitEthernet0/0", "10.0.12.1/30"),
                ("Loopback0", "198.51.100.1/24"),
            ]
        } else {
            vec![("GigabitEthernet0/0", "10.0.12.1/30")]
        };
        let mut r1 = bgp_dev("r1", 65001, 1, &ifaces, &[], &[(ip4(10, 0, 12, 2), 65002)]);
        insert_prefix_list(
            &mut r1.neutral,
            "TRIG",
            vec![pl_entry(10, "198.51.100.0/24", None)],
        );
        insert_policy(
            &mut r1.neutral,
            "DEF_GATE",
            vec![RoutePolicyStatement {
                match_prefix_lists: vec!["TRIG".to_string()],
                set_metric: Some(77),
                add_communities: vec!["65001:999".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        );
        let n12 = r1.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip4(10, 0, 12, 2))
            .expect("n12");
        n12.default_originate = true;
        n12.default_originate_route_map = Some("DEF_GATE".to_string());
        n12.send_community = true;

        let r2 = bgp_dev(
            "r2",
            65002,
            2,
            &[("GigabitEthernet0/0", "10.0.12.2/30")],
            &[],
            &[(ip4(10, 0, 12, 1), 65001)],
        );
        let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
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
    let ip6_1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1));
    let ip6_2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 2));
    let run = |extended_nexthop: bool| {
        let mut r1 = bgp_dev(
            "r1",
            65001,
            1,
            &[
                ("GigabitEthernet0/0", "2001:db8:0:1::1/64"),
                ("Loopback0", "198.51.100.1/24"),
            ],
            &["198.51.100.0/24"],
            &[(ip6_2, 65002)],
        );
        r1.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip6_2)
            .expect("n12")
            .extended_nexthop = extended_nexthop;

        let mut r2 = bgp_dev(
            "r2",
            65002,
            2,
            &[("GigabitEthernet0/0", "2001:db8:0:1::2/64")],
            &[],
            &[(ip6_1, 65001)],
        );
        r2.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip6_1)
            .expect("n21")
            .extended_nexthop = extended_nexthop;

        let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
        dp.bgp_routes("r2", DEFAULT_VRF)
            .and_then(|m| m.get(&pfx("198.51.100.0/24")))
            .map(|r| r.next_hop)
    };

    assert_eq!(run(false), None);
    assert_eq!(run(true), Some(ip6_1));
}

// ---------------------------------------------------------------------------
// #8719: Both space and Cisco underscore `_` delimiters in expanded community-list
// ---------------------------------------------------------------------------

#[test]
fn bf_8719_expanded_community_list_space_and_underscore_delimiters() {
    let mk = |name: &str, expr: &str| CommunityList {
        name: name.to_string(),
        expanded: true,
        entries: vec![CommunityListEntry {
            action: AclAction::Permit,
            communities: vec![expr.to_string()],
        }],
    };
    let cl_paren_space = mk("PAREN_SPACE", "(^| )65001:100( |$)");
    let cl_anchored_space = mk("ANCHORED_SPACE", "^65001:100 65002:200$");
    let cl_underscore = mk("UNDERSCORE", "_65001:100_");

    let pair: BTreeSet<String> = ["65001:100", "65002:200"]
        .into_iter()
        .map(String::from)
        .collect();
    let triple: BTreeSet<String> = ["65001:100", "65001:500", "65002:200"]
        .into_iter()
        .map(String::from)
        .collect();
    let superstr = BTreeSet::from(["65001:1000".to_string()]);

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
    let mut r1 = bgp_dev(
        "r1",
        65001,
        1,
        &[("GigabitEthernet0/0", "10.0.12.1/30")],
        &[],
        &[],
    );
    r1.neutral.routing.static_routes.push(static_route(
        DEFAULT_VRF,
        "198.51.100.0/24",
        StaticRouteNextHop::Discard,
    ));
    insert_prefix_list(
        &mut r1.neutral,
        "PL_STATIC",
        vec![pl_entry(10, "198.51.100.0/24", None)],
    );
    insert_policy(
        &mut r1.neutral,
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
    );
    r1.neutral.routing.bgp_processes[0].redistribute_static = true;
    r1.neutral.routing.bgp_processes[0].redistribute_static_policy = Some("REDIST_MAP".to_string());

    let dp = dataplane_from_devices([("r1", r1)]);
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
        let mut r1 = bgp_dev(
            "r1",
            65001,
            1,
            &[("Loopback0", "10.1.2.1/24")],
            &["10.0.0.0/8"],
            &[],
        );
        r1.neutral.routing.bgp_processes[0].auto_summary = auto_summary;
        dataplane_from_devices([("r1", r1)])
            .bgp_routes("r1", DEFAULT_VRF)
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
        let ifaces: Vec<_> = if has_aggregate {
            vec![
                ("GigabitEthernet0/0", "10.0.12.1/30"),
                ("Loopback0", "10.0.0.1/16"),
            ]
        } else {
            vec![("GigabitEthernet0/0", "10.0.12.1/30")]
        };
        let nets: &[&str] = if has_aggregate { &["10.0.0.0/16"] } else { &[] };
        let mut r1 = bgp_dev("r1", 65001, 1, &ifaces, nets, &[(ip4(10, 0, 12, 2), 65002)]);
        insert_policy(
            &mut r1.neutral,
            "TAG_AGG",
            vec![RoutePolicyStatement {
                set_metric: Some(55),
                add_communities: vec!["65001:42".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        );
        let n12 = r1.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip4(10, 0, 12, 2))
            .expect("n12");
        n12.export_policy = Some("TAG_AGG".to_string());
        n12.send_community = true;

        let mut r2 = bgp_dev(
            "r2",
            65002,
            2,
            &[("GigabitEthernet0/0", "10.0.12.2/30")],
            &[],
            &[(ip4(10, 0, 12, 1), 65001)],
        );
        pl_match_policy(&mut r2, "EXIST_PL", "10.0.0.0/16", "EXIST_MAP");
        pl_match_policy(&mut r2, "INJ_PL", "10.0.1.0/24", "INJECT_MAP");
        r2.neutral.routing.bgp_processes[0]
            .conditional_injections
            .push(BgpConditionalInjection {
                inject_map: "INJECT_MAP".to_string(),
                exist_map: "EXIST_MAP".to_string(),
                copy_attributes,
            });

        dataplane_from_devices([("r1", r1), ("r2", r2)])
            .bgp_routes("r2", DEFAULT_VRF)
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
        let r1 = bgp_dev(
            "r1",
            65001,
            1,
            &[
                ("GigabitEthernet0/0", "10.0.12.1/30"),
                ("Loopback0", "198.51.100.1/24"),
            ],
            &["198.51.100.0/24"],
            &[(ip4(10, 0, 12, 2), 65002)],
        );
        let mut r2 = bgp_dev(
            "r2",
            65002,
            2,
            &[("GigabitEthernet0/0", "10.0.12.2/30")],
            &[],
            &[(ip4(10, 0, 12, 1), 65001)],
        );
        insert_prefix_list(
            &mut r2.neutral,
            "RES_PL",
            vec![pl_entry(10, "10.0.12.0/30", None)],
        );
        insert_policy(
            &mut r2.neutral,
            "RES_POL",
            vec![RoutePolicyStatement {
                match_prefix_lists: vec!["RES_PL".to_string()],
                ..RoutePolicyStatement::new(if permit_resolution {
                    RoutePolicyAction::Permit
                } else {
                    RoutePolicyAction::Deny
                })
            }],
        );
        r2.neutral.routing.bgp_processes[0].resolution_import_policy = Some("RES_POL".to_string());

        dataplane_from_devices([("r1", r1), ("r2", r2)])
            .bgp_routes("r2", DEFAULT_VRF)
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
        let mut ifaces = vec![
            ("GigabitEthernet0/0", "10.0.12.1/30"),
            ("Loopback0", "203.0.113.1/24"),
        ];
        let mut nets = vec!["203.0.113.0/24"];
        if has_condition_prefix {
            ifaces.push(("Loopback1", "198.51.100.1/24"));
            nets.push("198.51.100.0/24");
        }
        let mut r1 = bgp_dev(
            "r1",
            65001,
            1,
            &ifaces,
            &nets,
            &[(ip4(10, 0, 12, 2), 65002)],
        );
        pl_match_policy(&mut r1, "ADV_PL", "203.0.113.0/24", "ADV_MAP");
        pl_match_policy(&mut r1, "COND_PL", "198.51.100.0/24", "COND_MAP");
        r1.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip4(10, 0, 12, 2))
            .expect("n12")
            .conditional_advertisements
            .push(BgpConditionalAdvertisement {
                advertise_map: "ADV_MAP".to_string(),
                condition_map: "COND_MAP".to_string(),
                advertise_when_exists,
            });

        let r2 = bgp_dev(
            "r2",
            65002,
            2,
            &[("GigabitEthernet0/0", "10.0.12.2/30")],
            &[],
            &[(ip4(10, 0, 12, 1), 65001)],
        );
        dataplane_from_devices([("r1", r1), ("r2", r2)])
            .bgp_routes("r2", DEFAULT_VRF)
            .is_some_and(|m| m.contains_key(&pfx("203.0.113.0/24")))
    };

    assert!(run(true, true));
    assert!(!run(false, true));
    assert!(!run(true, false));
    assert!(run(false, false));
}

// ---------------------------------------------------------------------------
// #1810: Aggregate discard route & AD driven by explicit IR fields
// ---------------------------------------------------------------------------

#[test]
fn bf_1810_aggregate_discard_route_and_ad_from_explicit_ir_fields() {
    let run = |distance_aggregate: Option<u8>, install_discard: Option<bool>| {
        let mut r1 = bgp_dev(
            "r1",
            65001,
            1,
            &[("Loopback0", "10.1.0.1/24")],
            &["10.1.0.0/24"],
            &[],
        );
        let b1 = &mut r1.neutral.routing.bgp_processes[0];
        b1.aggregates.push(BgpAggregate {
            prefix: pfx("10.1.0.0/16"),
            summary_only: true,
            aggregator: None,
            attribute_policy: None,
        });
        b1.distance_aggregate = distance_aggregate;
        b1.install_aggregate_discard_route = install_discard;

        let dp = dataplane_from_devices([("r1", r1)]);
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
    let mut r_gshut = bgp_dev(
        "r_gshut",
        65001,
        1,
        &[
            ("GigabitEthernet0/0", "10.0.13.1/30"),
            ("Loopback0", "198.51.100.1/24"),
        ],
        &["198.51.100.0/24"],
        &[(ip4(10, 0, 13, 2), 65003)],
    );
    insert_policy(
        &mut r_gshut.neutral,
        "TAG_GSHUT",
        vec![RoutePolicyStatement {
            add_communities: vec!["65535:0".to_string()],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
    let ng = r_gshut.neutral.routing.bgp_processes[0]
        .neighbors
        .get_mut(&ip4(10, 0, 13, 2))
        .expect("ng");
    ng.send_community = true;
    ng.export_policy = Some("TAG_GSHUT".to_string());

    let mut r_norm = bgp_dev(
        "r_norm",
        65002,
        2,
        &[
            ("GigabitEthernet0/0", "10.0.23.1/30"),
            ("Loopback0", "198.51.100.1/24"),
        ],
        &["198.51.100.0/24"],
        &[(ip4(10, 0, 23, 2), 65003)],
    );
    r_norm.neutral.routing.bgp_processes[0]
        .neighbors
        .get_mut(&ip4(10, 0, 23, 2))
        .expect("nn")
        .send_community = true;

    let mut r_rx = bgp_dev(
        "r_rx",
        65003,
        3,
        &[
            ("GigabitEthernet0/0", "10.0.13.2/30"),
            ("GigabitEthernet0/1", "10.0.23.2/30"),
        ],
        &[],
        &[(ip4(10, 0, 13, 1), 65001), (ip4(10, 0, 23, 1), 65002)],
    );
    insert_policy(
        &mut r_rx.neutral,
        "BOOST_LP",
        vec![RoutePolicyStatement {
            set_local_preference: Some(250),
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
    r_rx.neutral.routing.bgp_processes[0]
        .neighbors
        .get_mut(&ip4(10, 0, 13, 1))
        .expect("n1")
        .import_policy = Some("BOOST_LP".to_string());

    let single_dp = dataplane_from_devices([("r_gshut", r_gshut.clone()), ("r_rx", r_rx.clone())]);
    let gshut_only = single_dp
        .bgp_routes("r_rx", DEFAULT_VRF)
        .and_then(|t| t.get(&pfx("198.51.100.0/24")))
        .expect("gshut route on r_rx");
    assert_eq!(gshut_only.local_preference, 0);

    let dp = dataplane_from_devices([("r_gshut", r_gshut), ("r_norm", r_norm), ("r_rx", r_rx)]);
    let best = dp
        .bgp_routes("r_rx", DEFAULT_VRF)
        .and_then(|t| t.get(&pfx("198.51.100.0/24")))
        .expect("route on r_rx");
    assert_eq!(
        best.next_hop,
        ip4(10, 0, 23, 1),
        "r_rx must prefer non-gshut peer over GRACEFUL_SHUTDOWN peer"
    );
    assert_eq!(best.local_preference, 100);
}
