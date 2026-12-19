//! Integration and unit tests for Direct P0/P1 High-Ease BGP & IGP-to-BGP
//! control-plane semantics (#10574, #10573, #6330, #10541, #8990, #6331, #6074,
//! #6073, #6069, #3230, #8848, #8847, #8202, #6397, #6334, #1993, #9876, #8966,
//! #8554, #8263, #6502).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_ir::{
    AclAction, AsPathAccessList, AsPathAccessListEntry, BgpAggregate, BgpNeighbor, BgpOrigin,
    BgpPeerGroup, BgpProcess, CommunityList, CommunityListEntry, DEFAULT_VRF, EigrpProcess,
    EigrpRedistributeEntry, EigrpSeedMetric, NeutralDeviceConfig, OspfAdvancedConfig,
    OspfExternalMetricType, OspfRedistributePolicy, OspfRedistributeSource, RoutePolicy,
    RoutePolicyAction, RoutePolicyContext, RoutePolicyStatement, StaticRouteNextHop,
    evaluate_route_policy,
};
use hier_config_topology::{ExternalBgpAnnouncement, NetworkSnapshot};

use crate::common::{
    add_iface, add_vrf, add_vrf_iface, dataplane_from_devices, insert_policy, insert_prefix_list,
    ip_pfx, ip4, make_bgp_device, make_bgp_neighbor_comm, make_device, make_eigrp, make_ospf,
    make_policy, pl_entry, static_ip, static_route,
};

fn bgp_dev(
    name: &str,
    ifaces: &[(&str, &str)],
    asn: u32,
    rid: Ipv4Addr,
    networks: &[&str],
    neighbors: &[(IpAddr, u32)],
) -> NeutralDeviceConfig {
    make_bgp_device(name, ifaces, asn, rid, networks, neighbors, true)
}

fn ext_bgp_ann(
    dst_vrf: &str,
    network: &str,
    next_hop_ip: IpAddr,
    src_ip: IpAddr,
) -> ExternalBgpAnnouncement {
    ExternalBgpAnnouncement {
        dst_node: "r2".to_string(),
        dst_vrf: dst_vrf.to_string(),
        network: ip_pfx(network),
        next_hop_ip,
        src_ip: Some(src_ip),
        as_path: vec![65_001],
        local_preference: 100,
        med: 0,
        origin: BgpOrigin::Igp,
        communities: BTreeSet::new(),
        tag: None,
        originator_ip: Ipv4Addr::new(1, 1, 1, 1),
        is_ebgp: true,
    }
}

fn add_as_path_list(dev: &mut NeutralDeviceConfig, name: &str, regex: &str) {
    dev.neutral.policy_mut().as_path_lists.insert(
        name.to_string(),
        AsPathAccessList {
            name: name.to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: regex.to_string(),
            }],
        },
    );
}

// ---------------------------------------------------------------------------
// [P0] #10574: Reject BGP routes whose NEXT_HOP matches any local active IP
// ---------------------------------------------------------------------------

#[test]
fn bgp_rejects_routes_whose_next_hop_is_local_active_interface_ip() {
    let mut r1 = bgp_dev(
        "r1",
        &[
            ("GigabitEthernet0/0", "10.0.12.1/30"),
            ("Loopback0", "192.0.2.1/32"),
        ],
        65_001,
        Ipv4Addr::new(1, 1, 1, 1),
        &["192.0.2.1/32"],
        &[(ip4(10, 0, 12, 2), 65_002)],
    );
    // Export policy rewrites next-hop to r2's own active Loopback0 IP (2.2.2.2)
    r1.neutral.routing.bgp_processes[0]
        .neighbors
        .get_mut(&ip4(10, 0, 12, 2))
        .expect("n12")
        .export_policy = Some("SET_NH_TO_R2".to_string());
    insert_policy(
        &mut r1.neutral,
        "SET_NH_TO_R2",
        vec![RoutePolicyStatement {
            set_next_hop: Some(ip4(2, 2, 2, 2)),
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );

    let r2 = bgp_dev(
        "r2",
        &[
            ("GigabitEthernet0/0", "10.0.12.2/30"),
            ("Loopback0", "2.2.2.2/32"),
        ],
        65_002,
        Ipv4Addr::new(2, 2, 2, 2),
        &[],
        &[(ip4(10, 0, 12, 1), 65_001)],
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        // Also inject an external BGP announcement whose next_hop_ip equals r2's active link IP
        .with_external_bgp_announcement(ext_bgp_ann(
            DEFAULT_VRF,
            "198.51.100.0/24",
            ip4(10, 0, 12, 2),
            ip4(10, 0, 12, 1),
        ));

    let dp = Dataplane::from_snapshot(&snap);
    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF);
    assert!(
        r2_bgp.is_none_or(|t| !t.contains_key(&ip_pfx("192.0.2.1/32"))),
        "route with NEXT_HOP matching r2's local Loopback0 IP must be rejected"
    );
    assert!(
        r2_bgp.is_none_or(|t| !t.contains_key(&ip_pfx("198.51.100.0/24"))),
        "external announcement with NEXT_HOP matching r2's local interface IP must be rejected"
    );
}

#[test]
fn bgp_next_hop_local_ip_rejection_is_strictly_vrf_scoped() {
    // r1 (AS 65001) peers with r2 (AS 65002) inside VRF_A over 10.10.0.0/30.
    //   - 198.51.100.0/24: normal NEXT_HOP 10.10.0.1 (matches r2's VRF_B Loopback20 IP, NOT VRF_A)
    //   - 198.51.101.0/24: rewritten NEXT_HOP 10.99.99.1 (matches r2's VRF_A Loopback10 IP)
    let mut r1 = make_device("r1");
    add_vrf(&mut r1, "VRF_A");
    add_vrf_iface(&mut r1, "GigabitEthernet0/0", "VRF_A", "10.10.0.1/30");
    add_vrf_iface(&mut r1, "Loopback1", "VRF_A", "198.51.100.1/24");
    add_vrf_iface(&mut r1, "Loopback2", "VRF_A", "198.51.101.1/24");
    insert_prefix_list(
        &mut r1.neutral,
        "PL_SAME_VRF_NH",
        vec![pl_entry(10, "198.51.101.0/24", None)],
    );
    insert_policy(
        &mut r1.neutral,
        "EXPORT_VRF_A",
        vec![
            RoutePolicyStatement {
                match_prefix_lists: vec!["PL_SAME_VRF_NH".to_string()],
                set_next_hop: Some(ip4(10, 99, 99, 1)),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
            RoutePolicyStatement::new(RoutePolicyAction::Permit),
        ],
    );
    let mut bgp1 = BgpProcess::new(65_001);
    bgp1.vrf = "VRF_A".to_string();
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp1.networks
        .extend([ip_pfx("198.51.100.0/24"), ip_pfx("198.51.101.0/24")]);
    let mut n12 = make_bgp_neighbor_comm(ip4(10, 10, 0, 2), 65_002);
    n12.export_policy = Some("EXPORT_VRF_A".to_string());
    bgp1.neighbors.insert(ip4(10, 10, 0, 2), n12);
    r1.neutral.routing.bgp_processes.push(bgp1);

    // r2 has VRF_A (peering VRF) and VRF_B (unrelated VRF with overlapping RFC 1918 IPs).
    let mut r2 = make_device("r2");
    add_vrf(&mut r2, "VRF_A");
    add_vrf(&mut r2, "VRF_B");
    add_vrf_iface(&mut r2, "GigabitEthernet0/0", "VRF_A", "10.10.0.2/30");
    add_vrf_iface(&mut r2, "Loopback10", "VRF_A", "10.99.99.1/32");
    // Overlapping IPs owned by VRF_B must NOT cause false NEXT_HOP rejections in VRF_A.
    add_vrf_iface(&mut r2, "Loopback20", "VRF_B", "10.10.0.1/32");
    add_vrf_iface(&mut r2, "Loopback21", "VRF_B", "192.168.50.1/32");
    r2.neutral.routing.static_routes.push(static_ip(
        "VRF_A",
        "192.168.50.1/32",
        Ipv4Addr::new(10, 10, 0, 1),
    ));
    let mut bgp2 = BgpProcess::new(65_002);
    bgp2.vrf = "VRF_A".to_string();
    bgp2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bgp2.neighbors.insert(
        ip4(10, 10, 0, 1),
        make_bgp_neighbor_comm(ip4(10, 10, 0, 1), 65_001),
    );
    r2.neutral.routing.bgp_processes.push(bgp2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        // External announcement in VRF_A whose next_hop matches VRF_B's Loopback21 IP -> ACCEPTED
        .with_external_bgp_announcement(ext_bgp_ann(
            "VRF_A",
            "198.51.102.0/24",
            ip4(192, 168, 50, 1),
            ip4(10, 10, 0, 1),
        ))
        // External announcement in VRF_A whose next_hop matches VRF_A's Loopback10 IP -> REJECTED
        .with_external_bgp_announcement(ext_bgp_ann(
            "VRF_A",
            "198.51.103.0/24",
            ip4(10, 99, 99, 1),
            ip4(10, 10, 0, 1),
        ));

    let dp = Dataplane::from_snapshot(&snap);
    let r2_bgp = dp.bgp_routes("r2", "VRF_A").expect("r2 VRF_A bgp rib");

    // (a) Same-VRF local active interface IP NEXT_HOP must be rejected.
    assert!(
        !r2_bgp.contains_key(&ip_pfx("198.51.101.0/24")),
        "peer route with NEXT_HOP matching same-VRF Loopback10 IP must be rejected"
    );
    assert!(
        !r2_bgp.contains_key(&ip_pfx("198.51.103.0/24")),
        "external announcement with NEXT_HOP matching same-VRF Loopback10 IP must be rejected"
    );
    // (b) Different-VRF interface with the same IP must NOT reject the BGP route in VRF_A.
    assert!(
        r2_bgp.contains_key(&ip_pfx("198.51.100.0/24")),
        "peer route with NEXT_HOP overlapping only VRF_B Loopback20 IP must be accepted in VRF_A"
    );
    assert!(
        r2_bgp.contains_key(&ip_pfx("198.51.102.0/24")),
        "external announcement with NEXT_HOP overlapping only VRF_B Loopback21 IP must be accepted in VRF_A"
    );
}

// ---------------------------------------------------------------------------
// [P0] #10573 & #6330: RFC 1997 well-known BGP community suppression on export
// ---------------------------------------------------------------------------

#[test]
fn bgp_enforces_rfc1997_well_known_community_suppression() {
    let mut r_src = bgp_dev(
        "r_src",
        &[
            ("GigabitEthernet0/0", "10.0.12.1/30"),
            ("GigabitEthernet0/1", "10.0.13.1/30"),
            ("GigabitEthernet0/2", "10.0.14.1/30"),
            ("Loopback10", "198.51.100.1/24"),
            ("Loopback11", "198.51.101.1/24"),
            ("Loopback12", "198.51.102.1/24"),
            ("Loopback13", "198.51.103.1/24"),
        ],
        65_001,
        Ipv4Addr::new(1, 1, 1, 1),
        &[],
        &[
            (ip4(10, 0, 12, 2), 65_001),
            (ip4(10, 0, 13, 2), 65_002),
            (ip4(10, 0, 14, 2), 65_100),
        ],
    );
    insert_policy(
        &mut r_src.neutral,
        "TAG_COMM",
        [
            ("Loopback10", "65535:65282"), // NO_ADVERTISE
            ("Loopback11", "no-export"),   // NO_EXPORT
            ("Loopback12", "local-AS"),    // NO_EXPORT_SUBCONFED
            ("Loopback13", "65000:100"),
        ]
        .into_iter()
        .map(|(lo, comm)| RoutePolicyStatement {
            match_interfaces: vec![lo.to_string()],
            set_communities: vec![comm.to_string()],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        })
        .collect(),
    );
    let bgp_src = &mut r_src.neutral.routing.bgp_processes[0];
    bgp_src.confederation_id = Some(65_000);
    bgp_src.confederation_peers = vec![65_002];
    bgp_src.redistribute_connected = true;
    bgp_src.redistribute_connected_policy = Some("TAG_COMM".to_string());

    let mut r_ibgp = bgp_dev(
        "r_ibgp",
        &[("GigabitEthernet0/0", "10.0.12.2/30")],
        65_001,
        Ipv4Addr::new(2, 2, 2, 2),
        &[],
        &[(ip4(10, 0, 12, 1), 65_001)],
    );
    r_ibgp.neutral.routing.bgp_processes[0].confederation_id = Some(65_000);
    r_ibgp.neutral.routing.bgp_processes[0].confederation_peers = vec![65_002];

    let mut r_confed = bgp_dev(
        "r_confed",
        &[("GigabitEthernet0/0", "10.0.13.2/30")],
        65_002,
        Ipv4Addr::new(3, 3, 3, 3),
        &[],
        &[(ip4(10, 0, 13, 1), 65_001)],
    );
    r_confed.neutral.routing.bgp_processes[0].confederation_id = Some(65_000);
    r_confed.neutral.routing.bgp_processes[0].confederation_peers = vec![65_001];

    let r_ext = bgp_dev(
        "r_ext",
        &[("GigabitEthernet0/0", "10.0.14.2/30")],
        65_100,
        Ipv4Addr::new(4, 4, 4, 4),
        &[],
        &[(ip4(10, 0, 14, 1), 65_000)],
    );

    let dp = dataplane_from_devices([
        ("r_src", r_src),
        ("r_ibgp", r_ibgp),
        ("r_confed", r_confed),
        ("r_ext", r_ext),
    ]);

    let prefixes = [
        ip_pfx("198.51.100.0/24"), // NO_ADVERTISE
        ip_pfx("198.51.101.0/24"), // NO_EXPORT
        ip_pfx("198.51.102.0/24"), // NO_EXPORT_SUBCONFED
        ip_pfx("198.51.103.0/24"), // normal
    ];
    for (node, expected) in [
        ("r_ibgp", [false, true, true, true]),
        ("r_confed", [false, true, false, true]),
        ("r_ext", [false, false, false, true]),
    ] {
        let tbl = dp.bgp_routes(node, DEFAULT_VRF).expect("bgp rib");
        for (pfx, want) in prefixes.iter().zip(expected) {
            assert_eq!(
                tbl.contains_key(pfx),
                want,
                "mismatch for {node} prefix {pfx}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// [P1] #10541: Confederation peer routes classified as internal (iBGP AD 200)
// ---------------------------------------------------------------------------

#[test]
fn bgp_confederation_routes_classified_as_internal_ibgp() {
    let mut r1 = bgp_dev(
        "r1",
        &[
            ("GigabitEthernet0/0", "10.0.12.1/30"),
            ("Loopback0", "192.0.2.1/32"),
        ],
        65_001,
        Ipv4Addr::new(1, 1, 1, 1),
        &["192.0.2.1/32"],
        &[(ip4(10, 0, 12, 2), 65_002)],
    );
    let b1 = &mut r1.neutral.routing.bgp_processes[0];
    b1.confederation_id = Some(65_000);
    b1.confederation_peers = vec![65_002];
    b1.neighbors
        .get_mut(&ip4(10, 0, 12, 2))
        .expect("n12")
        .default_originate = true;

    let mut r2 = bgp_dev(
        "r2",
        &[
            ("GigabitEthernet0/0", "10.0.12.2/30"),
            ("GigabitEthernet0/1", "10.0.23.1/30"),
        ],
        65_002,
        Ipv4Addr::new(2, 2, 2, 2),
        &[],
        &[(ip4(10, 0, 12, 1), 65_001), (ip4(10, 0, 23, 2), 65_002)],
    );
    let b2 = &mut r2.neutral.routing.bgp_processes[0];
    b2.confederation_id = Some(65_000);
    b2.confederation_peers = vec![65_001];
    b2.neighbors
        .get_mut(&ip4(10, 0, 23, 2))
        .expect("n23")
        .next_hop_self = true;

    let mut r3 = bgp_dev(
        "r3",
        &[("GigabitEthernet0/0", "10.0.23.2/30")],
        65_002,
        Ipv4Addr::new(3, 3, 3, 3),
        &[],
        &[(ip4(10, 0, 23, 1), 65_002)],
    );
    r3.neutral.routing.bgp_processes[0].confederation_id = Some(65_000);
    r3.neutral.routing.bgp_processes[0].confederation_peers = vec![65_001];

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2), ("r3", r3)]);

    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    for pfx in ["192.0.2.1/32", "0.0.0.0/0"] {
        let routes = r2_rib.routes_for_prefix(ip_pfx(pfx)).expect("r2 route");
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].protocol, RouteProtocol::Ibgp);
        assert_eq!(routes[0].admin_distance, 200);
    }

    // r2 must re-advertise confederation-learned route to its own sub-AS iBGP peer r3
    let r3_host = dp
        .vrf_rib("r3", DEFAULT_VRF)
        .expect("r3 rib")
        .routes_for_prefix(ip_pfx("192.0.2.1/32"))
        .expect("r3 host route");
    assert_eq!(r3_host.len(), 1);
    assert_eq!(r3_host[0].protocol, RouteProtocol::Ibgp);
}

// ---------------------------------------------------------------------------
// [P1] #8990: Independent eBGP and iBGP multipath limits
// ---------------------------------------------------------------------------

#[test]
fn bgp_ebgp_and_ibgp_multipath_limits_are_independent() {
    let build = |mp_ebgp: Option<u32>, mp_ibgp: Option<u32>| {
        let mut r_dst = bgp_dev(
            "r_dst",
            &[
                ("GigabitEthernet0/0", "10.0.1.1/30"),
                ("GigabitEthernet0/1", "10.0.2.1/30"),
                ("GigabitEthernet0/2", "10.0.3.1/30"),
                ("GigabitEthernet0/3", "10.0.4.1/30"),
            ],
            65_001,
            Ipv4Addr::new(1, 1, 1, 1),
            &[],
            &[
                (ip4(10, 0, 1, 2), 65_002),
                (ip4(10, 0, 2, 2), 65_003),
                (ip4(10, 0, 3, 2), 65_001),
                (ip4(10, 0, 4, 2), 65_001),
            ],
        );
        let bgp = &mut r_dst.neutral.routing.bgp_processes[0];
        bgp.maximum_paths_ebgp = mp_ebgp;
        bgp.maximum_paths_ibgp = mp_ibgp;
        bgp.multipath_relax = true;

        let peers = [
            (
                "e1",
                "10.0.1.2/30",
                ip4(10, 0, 1, 1),
                65_002,
                Ipv4Addr::new(2, 2, 2, 2),
                "198.51.100.1/24",
            ),
            (
                "e2",
                "10.0.2.2/30",
                ip4(10, 0, 2, 1),
                65_003,
                Ipv4Addr::new(3, 3, 3, 3),
                "198.51.100.2/24",
            ),
            (
                "i1",
                "10.0.3.2/30",
                ip4(10, 0, 3, 1),
                65_001,
                Ipv4Addr::new(4, 4, 4, 4),
                "198.51.101.1/24",
            ),
            (
                "i2",
                "10.0.4.2/30",
                ip4(10, 0, 4, 1),
                65_001,
                Ipv4Addr::new(5, 5, 5, 5),
                "198.51.101.2/24",
            ),
        ];
        let mut devs = vec![("r_dst", r_dst)];
        for (name, link, peer_ip, asn, rid, net) in peers {
            devs.push((
                name,
                bgp_dev(
                    name,
                    &[("GigabitEthernet0/0", link), ("Loopback0", net)],
                    asn,
                    rid,
                    &[net],
                    &[(peer_ip, 65_001)],
                ),
            ));
        }
        dataplane_from_devices(devs)
    };

    for (mp_ebgp, mp_ibgp, want_ebgp, want_ibgp) in [(None, Some(2), 1, 2), (Some(2), None, 2, 1)] {
        let dp = build(mp_ebgp, mp_ibgp);
        let rib = dp.vrf_rib("r_dst", DEFAULT_VRF).expect("rib");
        assert_eq!(
            rib.routes_for_prefix(ip_pfx("198.51.100.0/24"))
                .expect("ebgp")
                .len(),
            want_ebgp
        );
        assert_eq!(
            rib.routes_for_prefix(ip_pfx("198.51.101.0/24"))
                .expect("ibgp")
                .len(),
            want_ibgp
        );
    }
}

// ---------------------------------------------------------------------------
// [P1] #6331: distance_ebgp / distance_ibgp / distance_local applied to RIB
// ---------------------------------------------------------------------------

#[test]
fn bgp_custom_admin_distances_applied_in_main_rib() {
    let mut r1 = bgp_dev(
        "r1",
        &[
            ("GigabitEthernet0/0", "10.0.12.1/30"),
            ("GigabitEthernet0/1", "10.0.13.1/30"),
            ("Loopback0", "10.10.1.1/24"),
        ],
        65_001,
        Ipv4Addr::new(1, 1, 1, 1),
        &["10.10.1.0/24"],
        &[(ip4(10, 0, 12, 2), 65_002), (ip4(10, 0, 13, 2), 65_001)],
    );
    let b1 = &mut r1.neutral.routing.bgp_processes[0];
    b1.distance_ebgp = Some(35);
    b1.distance_ibgp = Some(180);
    b1.distance_local = Some(190);
    b1.aggregates.push(BgpAggregate {
        prefix: ip_pfx("10.10.0.0/16"),
        summary_only: false,
        aggregator: None,
        attribute_policy: None,
    });

    let r2 = bgp_dev(
        "r2",
        &[
            ("GigabitEthernet0/0", "10.0.12.2/30"),
            ("Loopback0", "198.51.100.1/24"),
        ],
        65_002,
        Ipv4Addr::new(2, 2, 2, 2),
        &["198.51.100.0/24"],
        &[(ip4(10, 0, 12, 1), 65_001)],
    );
    let r3 = bgp_dev(
        "r3",
        &[
            ("GigabitEthernet0/0", "10.0.13.2/30"),
            ("Loopback0", "198.51.101.1/24"),
        ],
        65_001,
        Ipv4Addr::new(3, 3, 3, 3),
        &["198.51.101.0/24"],
        &[(ip4(10, 0, 13, 1), 65_001)],
    );

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2), ("r3", r3)]);
    let rib1 = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    for (pfx, ad) in [
        ("198.51.100.0/24", 35),
        ("198.51.101.0/24", 180),
        ("10.10.0.0/16", 190),
    ] {
        assert_eq!(
            rib1.routes_for_prefix(ip_pfx(pfx)).expect("route")[0].admin_distance,
            ad
        );
    }
}

// ---------------------------------------------------------------------------
// [P1] #6074: maxas_limit rejects routes exceeding AS_PATH length
// ---------------------------------------------------------------------------

#[test]
fn bgp_maxas_limit_rejects_excessive_as_path_length() {
    let mut r1 = bgp_dev(
        "r1",
        &[
            ("GigabitEthernet0/0", "10.0.12.1/30"),
            ("Loopback1", "198.51.100.1/24"),
            ("Loopback2", "198.51.101.1/24"),
        ],
        65_001,
        Ipv4Addr::new(1, 1, 1, 1),
        &[],
        &[(ip4(10, 0, 12, 2), 65_002)],
    );
    insert_policy(
        &mut r1.neutral,
        "PREPEND_LONG",
        vec![
            RoutePolicyStatement {
                match_interfaces: vec!["Loopback1".to_string()],
                set_as_path_prepend: vec![65_001, 65_001, 65_001], // +1 on eBGP = len 4
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
            RoutePolicyStatement {
                match_interfaces: vec!["Loopback2".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit) // len 1 on eBGP
            },
        ],
    );
    r1.neutral.routing.bgp_processes[0].redistribute_connected = true;
    r1.neutral.routing.bgp_processes[0].redistribute_connected_policy =
        Some("PREPEND_LONG".to_string());

    let mut r2 = bgp_dev(
        "r2",
        &[("GigabitEthernet0/0", "10.0.12.2/30")],
        65_002,
        Ipv4Addr::new(2, 2, 2, 2),
        &[],
        &[(ip4(10, 0, 12, 1), 65_001)],
    );
    r2.neutral.routing.bgp_processes[0].maxas_limit = Some(2);

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
    let bgp_rib = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp rib");
    assert!(
        !bgp_rib.contains_key(&ip_pfx("198.51.100.0/24")),
        "AS_PATH len 4 must be rejected by maxas_limit 2"
    );
    assert!(
        bgp_rib.contains_key(&ip_pfx("198.51.101.0/24")),
        "AS_PATH len 1 must be accepted by maxas_limit 2"
    );
}

// ---------------------------------------------------------------------------
// [P1] #6073: bestpath_med_missing_as_worst treats missing MED as u32::MAX
// ---------------------------------------------------------------------------

#[test]
fn bgp_bestpath_med_missing_as_worst_prefers_explicit_med_over_missing() {
    let run = |missing_as_worst: bool| {
        let mut r_dst = bgp_dev(
            "r_dst",
            &[
                ("GigabitEthernet0/0", "10.0.1.1/30"),
                ("GigabitEthernet0/1", "10.0.2.1/30"),
            ],
            65_001,
            Ipv4Addr::new(1, 1, 1, 1),
            &[],
            &[(ip4(10, 0, 1, 2), 65_002), (ip4(10, 0, 2, 2), 65_002)],
        );
        r_dst.neutral.routing.bgp_processes[0].bestpath_med_missing_as_worst = missing_as_worst;

        let p1 = bgp_dev(
            "p1",
            &[
                ("GigabitEthernet0/0", "10.0.1.2/30"),
                ("Loopback0", "198.51.100.1/24"),
            ],
            65_002,
            Ipv4Addr::new(2, 2, 2, 2),
            &["198.51.100.0/24"],
            &[(ip4(10, 0, 1, 1), 65_001)],
        );
        let mut p2 = bgp_dev(
            "p2",
            &[
                ("GigabitEthernet0/0", "10.0.2.2/30"),
                ("Loopback0", "198.51.100.2/24"),
            ],
            65_002,
            Ipv4Addr::new(3, 3, 3, 3),
            &["198.51.100.0/24"],
            &[(ip4(10, 0, 2, 1), 65_001)],
        );
        insert_policy(
            &mut p2.neutral,
            "SET_MED_50",
            vec![RoutePolicyStatement {
                set_metric: Some(50),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        );
        p2.neutral.routing.bgp_processes[0]
            .neighbors
            .get_mut(&ip4(10, 0, 2, 1))
            .expect("n2")
            .export_policy = Some("SET_MED_50".to_string());

        let dp = dataplane_from_devices([("r_dst", r_dst), ("p1", p1), ("p2", p2)]);
        dp.bgp_routes("r_dst", DEFAULT_VRF)
            .expect("bgp rib")
            .get(&ip_pfx("198.51.100.0/24"))
            .expect("route")
            .next_hop
    };

    assert_eq!(
        run(false),
        ip4(10, 0, 1, 2),
        "default treats missing MED as 0"
    );
    assert_eq!(
        run(true),
        ip4(10, 0, 2, 2),
        "missing-as-worst treats missing MED as u32::MAX so MED 50 wins"
    );
}

// ---------------------------------------------------------------------------
// [P1] #6069: Final tie-breaker order (lowest origin router-ID, then peer IP)
// ---------------------------------------------------------------------------

#[test]
fn bgp_final_tie_breakers_lowest_router_id_then_lowest_peer_ip() {
    // Part A: Lower origin router-ID (2.2.2.2) beats higher origin router-ID (9.9.9.9)
    // even though peer 2.2.2.2 has a HIGHER peer IP (10.0.2.2 vs 10.0.1.2).
    let r_dst = bgp_dev(
        "r_dst",
        &[
            ("GigabitEthernet0/0", "10.0.1.1/30"),
            ("GigabitEthernet0/1", "10.0.2.1/30"),
        ],
        65_001,
        Ipv4Addr::new(1, 1, 1, 1),
        &[],
        &[(ip4(10, 0, 1, 2), 65_002), (ip4(10, 0, 2, 2), 65_003)],
    );
    let p_high = bgp_dev(
        "p_high_rid",
        &[
            ("GigabitEthernet0/0", "10.0.1.2/30"),
            ("Loopback0", "198.51.100.1/24"),
        ],
        65_002,
        Ipv4Addr::new(9, 9, 9, 9),
        &["198.51.100.0/24"],
        &[(ip4(10, 0, 1, 1), 65_001)],
    );
    let p_low = bgp_dev(
        "p_low_rid",
        &[
            ("GigabitEthernet0/0", "10.0.2.2/30"),
            ("Loopback0", "198.51.100.2/24"),
        ],
        65_003,
        Ipv4Addr::new(2, 2, 2, 2),
        &["198.51.100.0/24"],
        &[(ip4(10, 0, 2, 1), 65_001)],
    );
    let dp = dataplane_from_devices([
        ("r_dst", r_dst),
        ("p_high_rid", p_high),
        ("p_low_rid", p_low),
    ]);
    let best = dp
        .bgp_routes("r_dst", DEFAULT_VRF)
        .expect("bgp rib")
        .get(&ip_pfx("198.51.100.0/24"))
        .expect("route");
    assert_eq!(best.origin_router_id, Ipv4Addr::new(2, 2, 2, 2));
    assert_eq!(best.peer_ip, ip4(10, 0, 2, 2));

    // Part B: Parallel sessions to the SAME router (identical router-ID 5.5.5.5) -> lowest peer IP wins.
    let r_a = bgp_dev(
        "r_a",
        &[
            ("GigabitEthernet0/0", "10.1.1.1/30"),
            ("GigabitEthernet0/1", "10.1.2.1/30"),
        ],
        65_001,
        Ipv4Addr::new(1, 1, 1, 1),
        &[],
        &[(ip4(10, 1, 1, 2), 65_002), (ip4(10, 1, 2, 2), 65_002)],
    );
    let r_b = bgp_dev(
        "r_b",
        &[
            ("GigabitEthernet0/0", "10.1.1.2/30"),
            ("GigabitEthernet0/1", "10.1.2.2/30"),
            ("Loopback0", "198.51.102.1/24"),
        ],
        65_002,
        Ipv4Addr::new(5, 5, 5, 5),
        &["198.51.102.0/24"],
        &[(ip4(10, 1, 1, 1), 65_001), (ip4(10, 1, 2, 1), 65_001)],
    );
    let dp2 = dataplane_from_devices([("r_a", r_a), ("r_b", r_b)]);
    let best2 = dp2
        .bgp_routes("r_a", DEFAULT_VRF)
        .expect("bgp rib")
        .get(&ip_pfx("198.51.102.0/24"))
        .expect("route");
    assert_eq!(best2.origin_router_id, Ipv4Addr::new(5, 5, 5, 5));
    assert_eq!(best2.peer_ip, ip4(10, 1, 1, 2));
}

// ---------------------------------------------------------------------------
// [P1] #3230 & #8848 & #8847 & #8202: redistribute_internal + EIGRP<->BGP
// ---------------------------------------------------------------------------

#[test]
fn bgp_redistribute_internal_gates_ibgp_to_eigrp_and_eigrp_to_bgp_advertises_to_ibgp() {
    let run = |redistribute_internal: bool| {
        let r_ext = bgp_dev(
            "r_ext",
            &[
                ("GigabitEthernet0/0", "10.0.1.2/30"),
                ("Loopback0", "198.51.100.1/24"),
            ],
            65_002,
            Ipv4Addr::new(10, 0, 0, 1),
            &["198.51.100.0/24"],
            &[(ip4(10, 0, 1, 1), 65_001)],
        );
        let r_ibgp = bgp_dev(
            "r_ibgp",
            &[
                ("GigabitEthernet0/0", "10.0.2.2/30"),
                ("Loopback0", "198.51.101.1/24"),
            ],
            65_001,
            Ipv4Addr::new(10, 0, 0, 2),
            &["198.51.101.0/24"],
            &[(ip4(10, 0, 2, 1), 65_001)],
        );
        let mut r_mid = bgp_dev(
            "r_mid",
            &[
                ("GigabitEthernet0/0", "10.0.1.1/30"),
                ("GigabitEthernet0/1", "10.0.2.1/30"),
                ("GigabitEthernet0/2", "10.0.3.1/30"),
            ],
            65_001,
            Ipv4Addr::new(10, 0, 0, 3),
            &[],
            &[(ip4(10, 0, 1, 2), 65_002), (ip4(10, 0, 2, 2), 65_001)],
        );
        insert_policy(
            &mut r_mid.neutral,
            "EIGRP_TO_BGP",
            vec![RoutePolicyStatement {
                set_metric: Some(77),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        );
        let b_mid = &mut r_mid.neutral.routing.bgp_processes[0];
        b_mid.redistribute_internal = redistribute_internal;
        b_mid.redistribute_eigrp = true;
        b_mid.redistribute_eigrp_policy = Some("EIGRP_TO_BGP".to_string());
        let mut e_mid = make_eigrp(100, &["10.0.3.0/30"]);
        e_mid.redistribute_bgp = true;
        r_mid.neutral.routing.eigrp_processes.push(e_mid);

        let mut r_eigrp = make_device("r_eigrp");
        add_iface(&mut r_eigrp, "GigabitEthernet0/0", "10.0.3.2/30");
        add_iface(&mut r_eigrp, "Loopback0", "172.16.50.1/24");
        r_eigrp
            .neutral
            .routing
            .eigrp_processes
            .push(make_eigrp(100, &["10.0.3.0/30", "172.16.50.0/24"]));

        dataplane_from_devices([
            ("r_ext", r_ext),
            ("r_ibgp", r_ibgp),
            ("r_mid", r_mid),
            ("r_eigrp", r_eigrp),
        ])
    };

    // Without redistribute_internal: eBGP route reaches r_eigrp, iBGP route does NOT.
    let dp_off = run(false);
    let eigrp_rib_off = dp_off.vrf_rib("r_eigrp", DEFAULT_VRF).expect("r_eigrp rib");
    assert!(
        eigrp_rib_off
            .routes_for_prefix(ip_pfx("198.51.100.0/24"))
            .is_some_and(|r| !r.is_empty()),
        "eBGP route should redistribute into EIGRP"
    );
    assert!(
        eigrp_rib_off
            .routes_for_prefix(ip_pfx("198.51.101.0/24"))
            .is_none_or(<[_]>::is_empty),
        "iBGP route must NOT redistribute into EIGRP when redistribute_internal is false"
    );
    // EIGRP route 172.16.50.0/24 redistributed into BGP on r_mid must advertise to iBGP peer r_ibgp with MED 77
    assert_eq!(
        dp_off
            .bgp_routes("r_ibgp", DEFAULT_VRF)
            .expect("r_ibgp bgp rib")
            .get(&ip_pfx("172.16.50.0/24"))
            .expect("EIGRP-to-BGP route advertised to iBGP peer")
            .med,
        77
    );

    // With redistribute_internal: BOTH eBGP and iBGP routes reach r_eigrp.
    let dp_on = run(true);
    assert!(
        dp_on
            .vrf_rib("r_eigrp", DEFAULT_VRF)
            .expect("r_eigrp rib")
            .routes_for_prefix(ip_pfx("198.51.101.0/24"))
            .is_some_and(|r| !r.is_empty()),
        "iBGP route must redistribute into EIGRP when redistribute_internal is true"
    );
}

// ---------------------------------------------------------------------------
// [P1] #6397 & #6334: All OSPF route types -> BGP & connected/static prepend
// ---------------------------------------------------------------------------

#[test]
fn bgp_redistributes_all_ospf_route_types_and_connected_static_with_as_path_prepend() {
    let mut r_asbr = make_device("r_asbr");
    add_iface(&mut r_asbr, "GigabitEthernet0/0", "10.0.1.1/30");
    add_iface(&mut r_asbr, "Loopback1", "172.20.1.1/32"); // Area 1 intra -> InterArea on r_bgp
    add_iface(&mut r_asbr, "Loopback2", "172.20.2.1/24"); // Redistributed as E2
    r_asbr.neutral.routing.static_routes.push(static_route(
        DEFAULT_VRF,
        "172.20.3.0/24",
        StaticRouteNextHop::Discard,
    ));
    let mut o_asbr = make_ospf(
        Ipv4Addr::new(1, 1, 1, 1),
        &[1],
        &[("10.0.1.0/30", 1), ("172.20.1.1/32", 1)],
    );
    o_asbr.passive_interfaces.insert("Loopback1".to_string());
    let mut adv_asbr = OspfAdvancedConfig::default();
    for (src, metric, mtype) in [
        (
            OspfRedistributeSource::Connected,
            20,
            OspfExternalMetricType::E2,
        ),
        (
            OspfRedistributeSource::Static,
            30,
            OspfExternalMetricType::E1,
        ),
    ] {
        adv_asbr.redistribute_policies.insert(
            src,
            OspfRedistributePolicy {
                enabled: true,
                metric: Some(metric),
                metric_type: mtype,
                route_map: None,
            },
        );
    }
    o_asbr.advanced = Some(Box::new(adv_asbr));
    r_asbr.neutral.routing.ospf_processes.push(o_asbr);

    let mut r_border = make_device("r_abr");
    add_iface(&mut r_border, "GigabitEthernet0/0", "10.0.1.2/30");
    add_iface(&mut r_border, "GigabitEthernet0/1", "10.0.2.1/30");
    add_iface(&mut r_border, "Loopback0", "172.20.0.1/32"); // Area 0 intra -> Ospf on r_bgp
    let mut o_border = make_ospf(
        Ipv4Addr::new(2, 2, 2, 2),
        &[0, 1],
        &[("10.0.1.0/30", 1), ("10.0.2.0/30", 0), ("172.20.0.1/32", 0)],
    );
    o_border.passive_interfaces.insert("Loopback0".to_string());
    r_border.neutral.routing.ospf_processes.push(o_border);

    let mut r_bgp = bgp_dev(
        "r_bgp",
        &[
            ("GigabitEthernet0/0", "10.0.2.2/30"),
            ("GigabitEthernet0/1", "10.0.3.1/30"),
            ("Loopback9", "198.51.200.1/24"), // Connected with AS-path prepend
        ],
        65_001,
        Ipv4Addr::new(3, 3, 3, 3),
        &[],
        &[(ip4(10, 0, 3, 2), 65_002)],
    );
    r_bgp.neutral.routing.static_routes.push(static_route(
        DEFAULT_VRF,
        "198.51.201.0/24",
        StaticRouteNextHop::Discard,
    ));
    r_bgp.neutral.routing.ospf_processes.push(make_ospf(
        Ipv4Addr::new(3, 3, 3, 3),
        &[0],
        &[("10.0.2.0/30", 0)],
    ));
    insert_policy(
        &mut r_bgp.neutral,
        "PREPEND_65001",
        vec![RoutePolicyStatement {
            set_as_path_prepend: vec![65_001, 65_001],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
    let b_bgp = &mut r_bgp.neutral.routing.bgp_processes[0];
    b_bgp.redistribute_ospf = true;
    b_bgp.redistribute_connected = true;
    b_bgp.redistribute_connected_policy = Some("PREPEND_65001".to_string());
    b_bgp.redistribute_static = true;
    b_bgp.redistribute_static_policy = Some("PREPEND_65001".to_string());

    let r_peer = bgp_dev(
        "r_peer",
        &[("GigabitEthernet0/0", "10.0.3.2/30")],
        65_002,
        Ipv4Addr::new(4, 4, 4, 4),
        &[],
        &[(ip4(10, 0, 3, 1), 65_001)],
    );

    let dp = dataplane_from_devices([
        ("r_asbr", r_asbr),
        ("r_abr", r_border),
        ("r_bgp", r_bgp),
        ("r_peer", r_peer),
    ]);

    // Verify all 4 OSPF route types exist on r_bgp RIB and are redistributed into BGP & received by r_peer
    let r_bgp_rib = dp.vrf_rib("r_bgp", DEFAULT_VRF).expect("r_bgp rib");
    let peer_bgp = dp
        .bgp_routes("r_peer", DEFAULT_VRF)
        .expect("r_peer bgp rib");
    for (pfx, proto) in [
        ("172.20.0.1/32", RouteProtocol::Ospf),
        ("172.20.1.1/32", RouteProtocol::OspfInterArea),
        ("172.20.2.0/24", RouteProtocol::OspfE2),
        ("172.20.3.0/24", RouteProtocol::OspfE1),
    ] {
        assert_eq!(
            r_bgp_rib.routes_for_prefix(ip_pfx(pfx)).expect("ospf")[0].protocol,
            proto
        );
        assert!(
            peer_bgp.contains_key(&ip_pfx(pfx)),
            "OSPF prefix {pfx} must be redistributed into BGP and learned by peer"
        );
    }

    // Connected and static routes redistributed with `set as-path prepend 65001 65001` succeed (not dropped)
    for pfx in ["198.51.200.0/24", "198.51.201.0/24"] {
        assert_eq!(
            peer_bgp
                .get(&ip_pfx(pfx))
                .expect("redistributed route with as-path prepend must not be dropped")
                .as_path,
            vec![65_001, 65_001, 65_001]
        );
    }
}

// ---------------------------------------------------------------------------
// [P1] #1993: Expanded community-list space-separated terms evaluated as AND
// ---------------------------------------------------------------------------

#[test]
fn expanded_community_list_evaluates_space_separated_terms_as_conjunction() {
    let cl_multi_vec = CommunityList {
        name: "EXP_AND".to_string(),
        expanded: true,
        entries: vec![CommunityListEntry {
            action: AclAction::Permit,
            communities: vec!["_65002:100_".to_string(), "_65001:200_".to_string()],
        }],
    };
    let cl_single_str = CommunityList {
        name: "EXP_AND_SINGLE".to_string(),
        expanded: true,
        entries: vec![CommunityListEntry {
            action: AclAction::Permit,
            communities: vec!["_65002:100_ _65001:200_".to_string()],
        }],
    };

    let both: BTreeSet<String> = ["65001:200", "65001:500", "65002:100"]
        .into_iter()
        .map(String::from)
        .collect();
    let only_one: BTreeSet<String> = BTreeSet::from(["65002:100".to_string()]);

    assert!(cl_multi_vec.matches(&both));
    assert!(cl_single_str.matches(&both));
    assert!(!cl_multi_vec.matches(&only_one));
    assert!(!cl_single_str.matches(&only_one));
}

// ---------------------------------------------------------------------------
// [P1] #9876, #8966, #8554, #8263, #6502: remove-private-as all/replace-as,
// filter-list in/out, set as-path replace all, default_local_preference,
// match_interfaces, and serde backward compatibility
// ---------------------------------------------------------------------------

#[test]
fn bgp_remove_private_as_all_and_replace_as() {
    let mut r_orig = bgp_dev(
        "r_orig",
        &[
            ("GigabitEthernet0/0", "10.0.1.1/30"),
            ("Loopback0", "198.51.100.1/24"),
        ],
        65_001,
        Ipv4Addr::new(1, 1, 1, 1),
        &["198.51.100.0/24"],
        &[(ip4(10, 0, 1, 2), 100)],
    );
    insert_policy(
        &mut r_orig.neutral,
        "PREPEND_PUB",
        vec![RoutePolicyStatement {
            set_as_path_prepend: vec![400],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
    r_orig.neutral.routing.bgp_processes[0]
        .neighbors
        .get_mut(&ip4(10, 0, 1, 2))
        .expect("n_orig")
        .export_policy = Some("PREPEND_PUB".to_string());

    let mut r_mid = bgp_dev(
        "r_mid",
        &[
            ("GigabitEthernet0/0", "10.0.1.2/30"),
            ("GigabitEthernet0/1", "10.0.2.1/30"),
            ("GigabitEthernet0/2", "10.0.3.1/30"),
        ],
        100,
        Ipv4Addr::new(2, 2, 2, 2),
        &[],
        &[
            (ip4(10, 0, 1, 1), 65_001),
            (ip4(10, 0, 2, 2), 200),
            (ip4(10, 0, 3, 2), 300),
        ],
    );
    let b_mid = &mut r_mid.neutral.routing.bgp_processes[0];
    let mut pg_all = BgpPeerGroup::new("PG_ALL");
    pg_all.remove_private_as_all = true;
    b_mid.peer_groups.insert("PG_ALL".to_string(), pg_all);
    b_mid
        .neighbors
        .get_mut(&ip4(10, 0, 2, 2))
        .expect("n_all")
        .peer_group = Some("PG_ALL".to_string());
    let n_rep = b_mid.neighbors.get_mut(&ip4(10, 0, 3, 2)).expect("n_rep");
    n_rep.remove_private_as_all = true;
    n_rep.remove_private_as_replace_as = true;

    let r_dst_all = bgp_dev(
        "r_dst_all",
        &[("GigabitEthernet0/0", "10.0.2.2/30")],
        200,
        Ipv4Addr::new(3, 3, 3, 3),
        &[],
        &[(ip4(10, 0, 2, 1), 100)],
    );
    let r_dst_rep = bgp_dev(
        "r_dst_rep",
        &[("GigabitEthernet0/0", "10.0.3.2/30")],
        300,
        Ipv4Addr::new(4, 4, 4, 4),
        &[],
        &[(ip4(10, 0, 3, 1), 100)],
    );

    let dp = dataplane_from_devices([
        ("r_orig", r_orig),
        ("r_mid", r_mid),
        ("r_dst_all", r_dst_all),
        ("r_dst_rep", r_dst_rep),
    ]);

    assert_eq!(
        dp.bgp_routes("r_dst_all", DEFAULT_VRF)
            .expect("r_dst_all bgp")
            .get(&ip_pfx("198.51.100.0/24"))
            .expect("route")
            .as_path,
        vec![100, 400],
        "remove_private_as_all strips private AS 65001 even when mixed with public AS 400"
    );
    assert_eq!(
        dp.bgp_routes("r_dst_rep", DEFAULT_VRF)
            .expect("r_dst_rep bgp")
            .get(&ip_pfx("198.51.100.0/24"))
            .expect("route")
            .as_path,
        vec![100, 100, 400],
        "remove_private_as_replace_as replaces private AS 65001 with sender AS 100"
    );
}

#[test]
fn bgp_filter_list_default_lp_replace_all_and_match_interfaces() {
    let mut r1 = bgp_dev(
        "r1",
        &[
            ("GigabitEthernet0/0", "10.0.12.1/30"),
            ("Loopback1", "198.51.100.1/24"),
            ("Loopback2", "198.51.101.1/24"),
        ],
        65_001,
        Ipv4Addr::new(1, 1, 1, 1),
        &[],
        &[(ip4(10, 0, 12, 2), 65_002)],
    );
    insert_policy(
        &mut r1.neutral,
        "ONLY_LO1",
        vec![RoutePolicyStatement {
            match_interfaces: vec!["Loopback1".to_string()],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
    add_as_path_list(&mut r1, "LOCAL_ONLY", "^$");
    let b1 = &mut r1.neutral.routing.bgp_processes[0];
    b1.redistribute_connected = true;
    b1.redistribute_connected_policy = Some("ONLY_LO1".to_string());
    b1.neighbors
        .get_mut(&ip4(10, 0, 12, 2))
        .expect("n12")
        .filter_list_out = Some("LOCAL_ONLY".to_string());

    let mut r2 = bgp_dev(
        "r2",
        &[("GigabitEthernet0/0", "10.0.12.2/30")],
        65_002,
        Ipv4Addr::new(2, 2, 2, 2),
        &[],
        &[(ip4(10, 0, 12, 1), 65_001)],
    );
    add_as_path_list(&mut r2, "FROM_65001", "^65001$");
    let b2 = &mut r2.neutral.routing.bgp_processes[0];
    b2.default_local_preference = Some(150);
    b2.neighbors
        .get_mut(&ip4(10, 0, 12, 1))
        .expect("n21")
        .filter_list_in = Some("FROM_65001".to_string());

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp rib");
    let lo1 = r2_bgp
        .get(&ip_pfx("198.51.100.0/24"))
        .expect("Loopback1 matched match_interfaces and filter_list_in/out");
    assert_eq!(
        lo1.local_preference, 150,
        "default_local_preference applied"
    );
    assert!(
        !r2_bgp.contains_key(&ip_pfx("198.51.101.0/24")),
        "Loopback2 filtered out by match_interfaces"
    );

    // Direct policy test for set_as_path_replace_all (#8554)
    let pol: RoutePolicy = make_policy(
        "REPLACE_ALL",
        vec![RoutePolicyStatement {
            set_as_path_replace_all: Some(65_999),
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
    let mut ctx = RoutePolicyContext::new(ip_pfx("198.51.100.0/24"));
    ctx.as_path = vec![65_001, 65_002, 65_003];
    assert!(evaluate_route_policy(
        &pol,
        &mut ctx,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new()
    ));
    assert_eq!(ctx.as_path, vec![65_999, 65_999, 65_999]);
}

#[test]
fn new_ir_fields_are_serde_backward_compatible() {
    let bgp: BgpProcess = serde_json::from_str(r#"{"local_as": 65001}"#).expect("bgp deser");
    assert_eq!(bgp.maximum_paths_ebgp, None);
    assert_eq!(bgp.maximum_paths_ibgp, None);
    assert_eq!(bgp.distance_ebgp, None);
    assert_eq!(bgp.distance_ibgp, None);
    assert_eq!(bgp.distance_local, None);
    assert_eq!(bgp.maxas_limit, None);
    assert!(!bgp.bestpath_med_missing_as_worst);
    assert!(!bgp.redistribute_internal);
    assert_eq!(bgp.default_local_preference, None);
    assert!(!bgp.redistribute_eigrp);
    assert_eq!(bgp.redistribute_eigrp_policy, None);

    let nbr: BgpNeighbor = serde_json::from_str(r#"{"peer_ip": "10.0.0.1"}"#).expect("nbr deser");
    assert!(!nbr.remove_private_as_all);
    assert!(!nbr.remove_private_as_replace_as);
    assert_eq!(nbr.filter_list_in, None);
    assert_eq!(nbr.filter_list_out, None);

    let pg: BgpPeerGroup = serde_json::from_str(r#"{"name": "g1"}"#).expect("pg deser");
    assert!(!pg.remove_private_as_all);
    assert!(!pg.remove_private_as_replace_as);
    assert_eq!(pg.filter_list_in, None);
    assert_eq!(pg.filter_list_out, None);

    let stmt: RoutePolicyStatement =
        serde_json::from_str(r#"{"action": "permit"}"#).expect("stmt deser");
    assert_eq!(stmt.set_as_path_replace_all, None);
    assert_eq!(stmt.match_interfaces, Vec::<String>::new());

    let eigrp: EigrpProcess = serde_json::from_str(r#"{"asn": 100}"#).expect("eigrp deser");
    assert!(!eigrp.redistribute_bgp);
}

#[test]
fn eigrp_combined_multi_asn_redistribute_eigrp_and_redistribute_bgp() {
    let run = |redistribute_internal: bool| {
        let r_ext = bgp_dev(
            "r_ext",
            &[
                ("GigabitEthernet0/0", "10.0.1.2/30"),
                ("Loopback0", "198.51.100.1/24"),
            ],
            65_002,
            Ipv4Addr::new(10, 0, 0, 1),
            &["198.51.100.0/24"],
            &[(ip4(10, 0, 1, 1), 65_001)],
        );
        let r_ibgp = bgp_dev(
            "r_ibgp",
            &[
                ("GigabitEthernet0/0", "10.0.2.2/30"),
                ("Loopback0", "198.51.101.1/24"),
            ],
            65_001,
            Ipv4Addr::new(10, 0, 0, 2),
            &["198.51.101.0/24"],
            &[(ip4(10, 0, 2, 1), 65_001)],
        );
        let mk_eigrp_leaf = |name: &str, link: &str, lo: &str, asn: u32, nets: &[&str]| {
            let mut d = make_device(name);
            add_iface(&mut d, "GigabitEthernet0/0", link);
            add_iface(&mut d, "Loopback0", lo);
            d.neutral
                .routing
                .eigrp_processes
                .push(make_eigrp(asn, nets));
            d
        };
        let r_as10 = mk_eigrp_leaf(
            "r_as10",
            "10.0.10.2/30",
            "172.16.10.1/24",
            10,
            &["10.0.10.0/30", "172.16.10.0/24"],
        );
        let r_as20 = mk_eigrp_leaf(
            "r_as20",
            "10.0.20.2/30",
            "172.16.20.1/24",
            20,
            &["10.0.20.0/30", "172.16.20.0/24"],
        );
        let r_eigrp = mk_eigrp_leaf(
            "r_eigrp",
            "10.0.3.2/30",
            "172.16.100.1/24",
            100,
            &["10.0.3.0/30", "172.16.100.0/24"],
        );

        let mut r_mid = bgp_dev(
            "r_mid",
            &[
                ("GigabitEthernet0/0", "10.0.1.1/30"),
                ("GigabitEthernet0/1", "10.0.2.1/30"),
                ("GigabitEthernet0/2", "10.0.3.1/30"),
                ("GigabitEthernet0/3", "10.0.10.1/30"),
                ("GigabitEthernet0/4", "10.0.20.1/30"),
            ],
            65_001,
            Ipv4Addr::new(10, 0, 0, 3),
            &[],
            &[(ip4(10, 0, 1, 2), 65_002), (ip4(10, 0, 2, 2), 65_001)],
        );
        r_mid.neutral.routing.bgp_processes[0].redistribute_internal = redistribute_internal;
        r_mid
            .neutral
            .routing
            .eigrp_processes
            .push(make_eigrp(10, &["10.0.10.0/30"]));
        r_mid
            .neutral
            .routing
            .eigrp_processes
            .push(make_eigrp(20, &["10.0.20.0/30"]));

        let default_seed = EigrpSeedMetric {
            bandwidth_kbps: 10_000,
            delay_tens_usec: 100,
            ..EigrpSeedMetric::default()
        };
        let explicit_as20_seed = EigrpSeedMetric {
            bandwidth_kbps: 100_000,
            delay_tens_usec: 10,
            ..EigrpSeedMetric::default()
        };
        let mut e100_mid = make_eigrp(100, &["10.0.3.0/30"]);
        e100_mid.default_metric = Some(default_seed);
        e100_mid.add_redistribute_eigrp(10, EigrpRedistributeEntry::default());
        e100_mid.add_redistribute_eigrp(
            20,
            EigrpRedistributeEntry {
                metric: Some(explicit_as20_seed),
                route_map: Some("RM_AS20".to_string()),
            },
        );
        e100_mid.add_redistribute_eigrp(30, EigrpRedistributeEntry::default());
        e100_mid.redistribute_bgp = true;

        // Verify distinct redistribute_eigrp ASNs and redistribute_bgp coexist without clobbering
        // and survive JSON round-trip.
        let round_tripped: EigrpProcess =
            serde_json::from_str(&serde_json::to_string(&e100_mid).expect("serialize eigrp"))
                .expect("deserialize eigrp");
        assert!(round_tripped.redistribute_bgp);
        assert_eq!(round_tripped.redistribute_eigrp.len(), 3);
        assert_eq!(
            round_tripped.effective_seed_metric(round_tripped.redistribute_eigrp[&10].metric),
            default_seed
        );
        assert_eq!(
            round_tripped.effective_seed_metric(round_tripped.redistribute_eigrp[&20].metric),
            explicit_as20_seed
        );
        assert_eq!(
            round_tripped.redistribute_eigrp[&20].route_map.as_deref(),
            Some("RM_AS20")
        );
        assert_eq!(
            round_tripped.effective_seed_metric(round_tripped.redistribute_eigrp[&30].metric),
            default_seed
        );
        r_mid.neutral.routing.eigrp_processes.push(e100_mid);

        dataplane_from_devices([
            ("r_ext", r_ext),
            ("r_ibgp", r_ibgp),
            ("r_as10", r_as10),
            ("r_as20", r_as20),
            ("r_mid", r_mid),
            ("r_eigrp", r_eigrp),
        ])
    };

    // Case 1: bgp.redistribute_internal = false
    let dp_off = run(false);
    let mid_rib_off = dp_off.vrf_rib("r_mid", DEFAULT_VRF).expect("r_mid rib");
    for expected in [
        "172.16.10.0/24",
        "172.16.20.0/24",
        "172.16.100.0/24",
        "198.51.100.0/24",
        "198.51.101.0/24",
    ] {
        assert!(
            mid_rib_off
                .routes_for_prefix(ip_pfx(expected))
                .is_some_and(|r| !r.is_empty()),
            "r_mid must install {expected} without clobbering sibling EIGRP/BGP routes"
        );
    }

    let leaf_rib_off = dp_off.vrf_rib("r_eigrp", DEFAULT_VRF).expect("r_eigrp rib");
    let ebgp_ext = leaf_rib_off
        .routes_for_prefix(ip_pfx("198.51.100.0/24"))
        .expect("eBGP route redistributed into EIGRP 100");
    assert_eq!(ebgp_ext[0].protocol, RouteProtocol::EigrpExternal);
    assert_eq!(ebgp_ext[0].admin_distance, 170);
    assert!(
        leaf_rib_off
            .routes_for_prefix(ip_pfx("198.51.101.0/24"))
            .is_none_or(<[_]>::is_empty),
        "iBGP route must stay blocked when bgp.redistribute_internal is false"
    );

    // Case 2: bgp.redistribute_internal = true
    let dp_on = run(true);
    let leaf_rib_on = dp_on.vrf_rib("r_eigrp", DEFAULT_VRF).expect("r_eigrp rib");
    for pfx in ["198.51.100.0/24", "198.51.101.0/24"] {
        let routes = leaf_rib_on
            .routes_for_prefix(ip_pfx(pfx))
            .expect("BGP route redistributed into EIGRP 100");
        assert_eq!(routes[0].protocol, RouteProtocol::EigrpExternal);
        assert_eq!(routes[0].admin_distance, 170);
    }
}
