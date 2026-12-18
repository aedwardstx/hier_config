//! Integration and unit tests for Direct P0/P1 High-Ease BGP & IGP-to-BGP
//! control-plane semantics (#10574, #10573, #6330, #10541, #8990, #6331, #6074,
//! #6073, #6069, #3230, #8848, #8847, #8202, #6397, #6334, #1993, #9876, #8966,
//! #8554, #8263, #6502).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{Dataplane, RouteProtocol};
use hier_config_ir::{
    AclAction, AsPathAccessList, AsPathAccessListEntry, BgpAggregate, BgpNeighbor, BgpOrigin,
    BgpPeerGroup, BgpProcess, CommunityList, CommunityListEntry, DEFAULT_VRF, EigrpNetwork,
    EigrpProcess, EigrpRedistributeEntry, EigrpSeedMetric, IpPrefix, Ipv4Prefix, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, NeutralVrf, OspfAdvancedConfig, OspfArea,
    OspfExternalMetricType, OspfNetwork, OspfProcess, OspfRedistributePolicy,
    OspfRedistributeSource, ResidualConfig, RoutePolicy, RoutePolicyAction, RoutePolicyContext,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop, evaluate_route_policy,
};
use hier_config_topology::{ExternalBgpAnnouncement, NetworkSnapshot};

fn v4_pfx(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn ip_pfx(s: &str) -> IpPrefix {
    IpPrefix::V4(v4_pfx(s))
}

fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn make_device(hostname: &str) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some(hostname.to_string());
    NeutralDeviceConfig::new(cfg, ResidualConfig::default())
}

fn add_device(snap: NetworkSnapshot, dev: NeutralDeviceConfig) -> NetworkSnapshot {
    let name = dev.neutral.system.hostname.clone().expect("hostname");
    snap.with_device(name, dev)
}

fn add_iface(dev: &mut NeutralDeviceConfig, name: &str, cidr: &str) {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4_pfx(cidr));
    dev.neutral.interfaces.insert(name.to_string(), iface);
}

fn make_neighbor(peer: IpAddr, remote_as: u32) -> BgpNeighbor {
    let mut nbr = BgpNeighbor::new(peer);
    nbr.remote_as = Some(remote_as);
    nbr.send_community = true;
    nbr
}

fn make_permit_policy(name: &str, stmt: RoutePolicyStatement) -> RoutePolicy {
    RoutePolicy {
        name: name.to_string(),
        statements: vec![stmt],
    }
}

// ---------------------------------------------------------------------------
// [P0] #10574: Reject BGP routes whose NEXT_HOP matches any local active IP
// ---------------------------------------------------------------------------

#[test]
fn bgp_rejects_routes_whose_next_hop_is_local_active_interface_ip() {
    let mut r1 = make_device("r1");
    add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
    add_iface(&mut r1, "Loopback0", "192.0.2.1/32");
    let mut bgp1 = BgpProcess::new(65_001);
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp1.networks.push(ip_pfx("192.0.2.1/32"));
    let mut n12 = make_neighbor(ip4(10, 0, 12, 2), 65_002);
    // Export policy rewrites next-hop to r2's own active Loopback0 IP (2.2.2.2)
    n12.export_policy = Some("SET_NH_TO_R2".to_string());
    bgp1.neighbors.insert(ip4(10, 0, 12, 2), n12);
    r1.neutral.routing.bgp_processes.push(bgp1);
    r1.neutral.policy_mut().route_policies.insert(
        "SET_NH_TO_R2".to_string(),
        make_permit_policy(
            "SET_NH_TO_R2",
            RoutePolicyStatement {
                set_next_hop: Some(ip4(2, 2, 2, 2)),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
        ),
    );

    let mut r2 = make_device("r2");
    add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
    add_iface(&mut r2, "Loopback0", "2.2.2.2/32");
    let mut bgp2 = BgpProcess::new(65_002);
    bgp2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bgp2.neighbors
        .insert(ip4(10, 0, 12, 1), make_neighbor(ip4(10, 0, 12, 1), 65_001));
    r2.neutral.routing.bgp_processes.push(bgp2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        // Also inject an external BGP announcement whose next_hop_ip equals r2's active link IP
        .with_external_bgp_announcement(ExternalBgpAnnouncement {
            dst_node: "r2".to_string(),
            dst_vrf: DEFAULT_VRF.to_string(),
            network: ip_pfx("198.51.100.0/24"),
            next_hop_ip: ip4(10, 0, 12, 2),
            src_ip: Some(ip4(10, 0, 12, 1)),
            as_path: vec![65_001],
            local_preference: 100,
            med: 0,
            origin: BgpOrigin::Igp,
            communities: BTreeSet::new(),
            tag: None,
            originator_ip: Ipv4Addr::new(1, 1, 1, 1),
            is_ebgp: true,
        });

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
    let add_vrf_iface = |dev: &mut NeutralDeviceConfig, name: &str, vrf: &str, cidr: &str| {
        let mut iface = NeutralInterface::new(name);
        iface.l3_mut().vrf = Some(vrf.to_string());
        iface.l3_mut().ipv4_addresses.push(v4_pfx(cidr));
        dev.neutral.interfaces.insert(name.to_string(), iface);
    };

    // r1 (AS 65001) peers with r2 (AS 65002) inside VRF_A over 10.10.0.0/30.
    //   - 198.51.100.0/24: normal NEXT_HOP 10.10.0.1 (matches r2's VRF_B Loopback20 IP, NOT VRF_A)
    //   - 198.51.101.0/24: rewritten NEXT_HOP 10.99.99.1 (matches r2's VRF_A Loopback10 IP)
    let mut r1 = make_device("r1");
    r1.neutral.vrfs.insert(
        "VRF_A".to_string(),
        NeutralVrf {
            name: "VRF_A".to_string(),
            ..NeutralVrf::default()
        },
    );
    add_vrf_iface(&mut r1, "GigabitEthernet0/0", "VRF_A", "10.10.0.1/30");
    add_vrf_iface(&mut r1, "Loopback1", "VRF_A", "198.51.100.1/24");
    add_vrf_iface(&mut r1, "Loopback2", "VRF_A", "198.51.101.1/24");
    r1.neutral.policy_mut().prefix_lists.insert(
        "PL_SAME_VRF_NH".to_string(),
        hier_config_ir::PrefixList {
            name: "PL_SAME_VRF_NH".to_string(),
            entries: vec![hier_config_ir::PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ip_pfx("198.51.101.0/24"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );
    r1.neutral.policy_mut().route_policies.insert(
        "EXPORT_VRF_A".to_string(),
        RoutePolicy {
            name: "EXPORT_VRF_A".to_string(),
            statements: vec![
                RoutePolicyStatement {
                    match_prefix_lists: vec!["PL_SAME_VRF_NH".to_string()],
                    set_next_hop: Some(ip4(10, 99, 99, 1)),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
                RoutePolicyStatement::new(RoutePolicyAction::Permit),
            ],
        },
    );
    let mut bgp1 = BgpProcess::new(65_001);
    bgp1.vrf = "VRF_A".to_string();
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp1.networks.push(ip_pfx("198.51.100.0/24"));
    bgp1.networks.push(ip_pfx("198.51.101.0/24"));
    let mut n12 = make_neighbor(ip4(10, 10, 0, 2), 65_002);
    n12.export_policy = Some("EXPORT_VRF_A".to_string());
    bgp1.neighbors.insert(ip4(10, 10, 0, 2), n12);
    r1.neutral.routing.bgp_processes.push(bgp1);

    // r2 has VRF_A (peering VRF) and VRF_B (unrelated VRF with overlapping RFC 1918 IPs).
    let mut r2 = make_device("r2");
    r2.neutral.vrfs.insert(
        "VRF_A".to_string(),
        NeutralVrf {
            name: "VRF_A".to_string(),
            ..NeutralVrf::default()
        },
    );
    r2.neutral.vrfs.insert(
        "VRF_B".to_string(),
        NeutralVrf {
            name: "VRF_B".to_string(),
            ..NeutralVrf::default()
        },
    );
    add_vrf_iface(&mut r2, "GigabitEthernet0/0", "VRF_A", "10.10.0.2/30");
    add_vrf_iface(&mut r2, "Loopback10", "VRF_A", "10.99.99.1/32");
    // Overlapping IPs owned by VRF_B must NOT cause false NEXT_HOP rejections in VRF_A.
    add_vrf_iface(&mut r2, "Loopback20", "VRF_B", "10.10.0.1/32");
    add_vrf_iface(&mut r2, "Loopback21", "VRF_B", "192.168.50.1/32");
    r2.neutral.routing.static_routes.push(StaticRoute {
        vrf: "VRF_A".to_string(),
        prefix: ip_pfx("192.168.50.1/32"),
        next_hop: StaticRouteNextHop::Ip {
            address: ip4(10, 10, 0, 1),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut bgp2 = BgpProcess::new(65_002);
    bgp2.vrf = "VRF_A".to_string();
    bgp2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bgp2.neighbors
        .insert(ip4(10, 10, 0, 1), make_neighbor(ip4(10, 10, 0, 1), 65_001));
    r2.neutral.routing.bgp_processes.push(bgp2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        // External announcement in VRF_A whose next_hop matches VRF_B's Loopback21 IP -> ACCEPTED
        .with_external_bgp_announcement(ExternalBgpAnnouncement {
            dst_node: "r2".to_string(),
            dst_vrf: "VRF_A".to_string(),
            network: ip_pfx("198.51.102.0/24"),
            next_hop_ip: ip4(192, 168, 50, 1),
            src_ip: Some(ip4(10, 10, 0, 1)),
            as_path: vec![65_001],
            local_preference: 100,
            med: 0,
            origin: BgpOrigin::Igp,
            communities: BTreeSet::new(),
            tag: None,
            originator_ip: Ipv4Addr::new(1, 1, 1, 1),
            is_ebgp: true,
        })
        // External announcement in VRF_A whose next_hop matches VRF_A's Loopback10 IP -> REJECTED
        .with_external_bgp_announcement(ExternalBgpAnnouncement {
            dst_node: "r2".to_string(),
            dst_vrf: "VRF_A".to_string(),
            network: ip_pfx("198.51.103.0/24"),
            next_hop_ip: ip4(10, 99, 99, 1),
            src_ip: Some(ip4(10, 10, 0, 1)),
            as_path: vec![65_001],
            local_preference: 100,
            med: 0,
            origin: BgpOrigin::Igp,
            communities: BTreeSet::new(),
            tag: None,
            originator_ip: Ipv4Addr::new(1, 1, 1, 1),
            is_ebgp: true,
        });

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
    // Topology:
    //   r_src (sub-AS 65001, confed 65000)
    //     |-- iBGP (10.0.12.0/30)       --> r_ibgp (sub-AS 65001, confed 65000)
    //     |-- confed-eBGP (10.0.13.0/30) --> r_confed (sub-AS 65002, confed 65000)
    //     |-- external-eBGP (10.0.14.0/30) --> r_ext (AS 65100)
    //
    // r_src originates 4 prefixes via connected redistribution with route-map tagging:
    //   198.51.100.0/24 -> no-advertise (65535:65282): suppressed to ALL peers
    //   198.51.101.0/24 -> no-export (65535:65281): allowed to iBGP & confed-eBGP, suppressed to external eBGP
    //   198.51.102.0/24 -> local-AS / NO_EXPORT_SUBCONFED (65535:65283): allowed to iBGP only, suppressed to confed-eBGP & external eBGP
    //   198.51.103.0/24 -> normal (65000:100): advertised to all 3 peers
    let mut r_src = make_device("r_src");
    add_iface(&mut r_src, "GigabitEthernet0/0", "10.0.12.1/30");
    add_iface(&mut r_src, "GigabitEthernet0/1", "10.0.13.1/30");
    add_iface(&mut r_src, "GigabitEthernet0/2", "10.0.14.1/30");
    add_iface(&mut r_src, "Loopback10", "198.51.100.1/24");
    add_iface(&mut r_src, "Loopback11", "198.51.101.1/24");
    add_iface(&mut r_src, "Loopback12", "198.51.102.1/24");
    add_iface(&mut r_src, "Loopback13", "198.51.103.1/24");

    r_src.neutral.policy_mut().route_policies.insert(
        "TAG_COMM".to_string(),
        RoutePolicy {
            name: "TAG_COMM".to_string(),
            statements: vec![
                RoutePolicyStatement {
                    match_interfaces: vec!["Loopback10".to_string()],
                    set_communities: vec!["65535:65282".to_string()], // NO_ADVERTISE
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
                RoutePolicyStatement {
                    match_interfaces: vec!["Loopback11".to_string()],
                    set_communities: vec!["no-export".to_string()], // NO_EXPORT
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
                RoutePolicyStatement {
                    match_interfaces: vec!["Loopback12".to_string()],
                    set_communities: vec!["local-AS".to_string()], // NO_EXPORT_SUBCONFED
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
                RoutePolicyStatement {
                    match_interfaces: vec!["Loopback13".to_string()],
                    set_communities: vec!["65000:100".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
            ],
        },
    );

    let mut bgp_src = BgpProcess::new(65_001);
    bgp_src.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp_src.confederation_id = Some(65_000);
    bgp_src.confederation_peers = vec![65_002];
    bgp_src.redistribute_connected = true;
    bgp_src.redistribute_connected_policy = Some("TAG_COMM".to_string());
    bgp_src
        .neighbors
        .insert(ip4(10, 0, 12, 2), make_neighbor(ip4(10, 0, 12, 2), 65_001));
    bgp_src
        .neighbors
        .insert(ip4(10, 0, 13, 2), make_neighbor(ip4(10, 0, 13, 2), 65_002));
    bgp_src
        .neighbors
        .insert(ip4(10, 0, 14, 2), make_neighbor(ip4(10, 0, 14, 2), 65_100));
    r_src.neutral.routing.bgp_processes.push(bgp_src);

    let mut r_ibgp = make_device("r_ibgp");
    add_iface(&mut r_ibgp, "GigabitEthernet0/0", "10.0.12.2/30");
    let mut bgp_ibgp = BgpProcess::new(65_001);
    bgp_ibgp.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bgp_ibgp.confederation_id = Some(65_000);
    bgp_ibgp.confederation_peers = vec![65_002];
    bgp_ibgp
        .neighbors
        .insert(ip4(10, 0, 12, 1), make_neighbor(ip4(10, 0, 12, 1), 65_001));
    r_ibgp.neutral.routing.bgp_processes.push(bgp_ibgp);

    let mut r_confed = make_device("r_confed");
    add_iface(&mut r_confed, "GigabitEthernet0/0", "10.0.13.2/30");
    let mut bgp_confed = BgpProcess::new(65_002);
    bgp_confed.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    bgp_confed.confederation_id = Some(65_000);
    bgp_confed.confederation_peers = vec![65_001];
    bgp_confed
        .neighbors
        .insert(ip4(10, 0, 13, 1), make_neighbor(ip4(10, 0, 13, 1), 65_001));
    r_confed.neutral.routing.bgp_processes.push(bgp_confed);

    let mut r_ext = make_device("r_ext");
    add_iface(&mut r_ext, "GigabitEthernet0/0", "10.0.14.2/30");
    let mut bgp_ext = BgpProcess::new(65_100);
    bgp_ext.router_id = Some(Ipv4Addr::new(4, 4, 4, 4));
    bgp_ext
        .neighbors
        .insert(ip4(10, 0, 14, 1), make_neighbor(ip4(10, 0, 14, 1), 65_000));
    r_ext.neutral.routing.bgp_processes.push(bgp_ext);

    let snap = NetworkSnapshot::new();
    let snap = add_device(snap, r_src);
    let snap = add_device(snap, r_ibgp);
    let snap = add_device(snap, r_confed);
    let snap = add_device(snap, r_ext);
    let dp = Dataplane::from_snapshot(&snap);

    let p_noadv = ip_pfx("198.51.100.0/24");
    let p_noexp = ip_pfx("198.51.101.0/24");
    let p_subconfed = ip_pfx("198.51.102.0/24");
    let p_norm = ip_pfx("198.51.103.0/24");

    let ibgp_tbl = dp
        .bgp_routes("r_ibgp", DEFAULT_VRF)
        .expect("r_ibgp bgp rib");
    assert!(
        !ibgp_tbl.contains_key(&p_noadv),
        "NO_ADVERTISE blocked on iBGP"
    );
    assert!(ibgp_tbl.contains_key(&p_noexp), "NO_EXPORT allowed on iBGP");
    assert!(
        ibgp_tbl.contains_key(&p_subconfed),
        "NO_EXPORT_SUBCONFED allowed on iBGP"
    );
    assert!(ibgp_tbl.contains_key(&p_norm));

    let confed_tbl = dp
        .bgp_routes("r_confed", DEFAULT_VRF)
        .expect("r_confed bgp rib");
    assert!(
        !confed_tbl.contains_key(&p_noadv),
        "NO_ADVERTISE blocked on confed-eBGP"
    );
    assert!(
        confed_tbl.contains_key(&p_noexp),
        "NO_EXPORT allowed inside confederation"
    );
    assert!(
        !confed_tbl.contains_key(&p_subconfed),
        "NO_EXPORT_SUBCONFED blocked on confed-eBGP"
    );
    assert!(confed_tbl.contains_key(&p_norm));

    let ext_tbl = dp.bgp_routes("r_ext", DEFAULT_VRF).expect("r_ext bgp rib");
    assert!(
        !ext_tbl.contains_key(&p_noadv),
        "NO_ADVERTISE blocked on external eBGP"
    );
    assert!(
        !ext_tbl.contains_key(&p_noexp),
        "NO_EXPORT blocked on external eBGP"
    );
    assert!(
        !ext_tbl.contains_key(&p_subconfed),
        "NO_EXPORT_SUBCONFED blocked on external eBGP"
    );
    assert!(ext_tbl.contains_key(&p_norm));
}

// ---------------------------------------------------------------------------
// [P1] #10541: Confederation peer routes classified as internal (iBGP AD 200)
// ---------------------------------------------------------------------------

#[test]
fn bgp_confederation_routes_classified_as_internal_ibgp() {
    // r1 (sub-AS 65001, confed 65000) --confed-eBGP--> r2 (sub-AS 65002, confed 65000) --iBGP--> r3 (sub-AS 65002)
    // r1 also sets default-originate toward r2.
    let mut r1 = make_device("r1");
    add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
    add_iface(&mut r1, "Loopback0", "192.0.2.1/32");
    let mut bgp1 = BgpProcess::new(65_001);
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp1.confederation_id = Some(65_000);
    bgp1.confederation_peers = vec![65_002];
    bgp1.networks.push(ip_pfx("192.0.2.1/32"));
    let mut n12 = make_neighbor(ip4(10, 0, 12, 2), 65_002);
    n12.default_originate = true;
    bgp1.neighbors.insert(ip4(10, 0, 12, 2), n12);
    r1.neutral.routing.bgp_processes.push(bgp1);

    let mut r2 = make_device("r2");
    add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
    add_iface(&mut r2, "GigabitEthernet0/1", "10.0.23.1/30");
    let mut bgp2 = BgpProcess::new(65_002);
    bgp2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bgp2.confederation_id = Some(65_000);
    bgp2.confederation_peers = vec![65_001];
    bgp2.neighbors
        .insert(ip4(10, 0, 12, 1), make_neighbor(ip4(10, 0, 12, 1), 65_001));
    let mut n23 = make_neighbor(ip4(10, 0, 23, 2), 65_002);
    n23.next_hop_self = true;
    bgp2.neighbors.insert(ip4(10, 0, 23, 2), n23);
    r2.neutral.routing.bgp_processes.push(bgp2);

    let mut r3 = make_device("r3");
    add_iface(&mut r3, "GigabitEthernet0/0", "10.0.23.2/30");
    let mut bgp3 = BgpProcess::new(65_002);
    bgp3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    bgp3.confederation_id = Some(65_000);
    bgp3.confederation_peers = vec![65_001];
    bgp3.neighbors
        .insert(ip4(10, 0, 23, 1), make_neighbor(ip4(10, 0, 23, 1), 65_002));
    r3.neutral.routing.bgp_processes.push(bgp3);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", r3);
    let dp = Dataplane::from_snapshot(&snap);

    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    let r2_host = r2_rib
        .routes_for_prefix(ip_pfx("192.0.2.1/32"))
        .expect("r2 host route");
    assert_eq!(r2_host.len(), 1);
    assert_eq!(r2_host[0].protocol, RouteProtocol::Ibgp);
    assert_eq!(r2_host[0].admin_distance, 200);

    let r2_default = r2_rib
        .routes_for_prefix(ip_pfx("0.0.0.0/0"))
        .expect("r2 default route");
    assert_eq!(r2_default.len(), 1);
    assert_eq!(
        r2_default[0].protocol,
        RouteProtocol::Ibgp,
        "confederation default-originate must also be classified as internal iBGP"
    );
    assert_eq!(r2_default[0].admin_distance, 200);

    // r2 must re-advertise confederation-learned route to its own sub-AS iBGP peer r3
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    let r3_host = r3_rib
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
    // r_dst has two equal-cost eBGP paths (via e1, e2) to 198.51.100.0/24
    // and two equal-cost iBGP paths (via i1, i2) to 198.51.101.0/24.
    let build = |mp_ebgp: Option<u32>, mp_ibgp: Option<u32>| {
        let mut r_dst = make_device("r_dst");
        add_iface(&mut r_dst, "GigabitEthernet0/0", "10.0.1.1/30");
        add_iface(&mut r_dst, "GigabitEthernet0/1", "10.0.2.1/30");
        add_iface(&mut r_dst, "GigabitEthernet0/2", "10.0.3.1/30");
        add_iface(&mut r_dst, "GigabitEthernet0/3", "10.0.4.1/30");
        let mut bgp = BgpProcess::new(65_001);
        bgp.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        bgp.maximum_paths_ebgp = mp_ebgp;
        bgp.maximum_paths_ibgp = mp_ibgp;
        bgp.multipath_relax = true;
        bgp.neighbors
            .insert(ip4(10, 0, 1, 2), make_neighbor(ip4(10, 0, 1, 2), 65_002));
        bgp.neighbors
            .insert(ip4(10, 0, 2, 2), make_neighbor(ip4(10, 0, 2, 2), 65_003));
        bgp.neighbors
            .insert(ip4(10, 0, 3, 2), make_neighbor(ip4(10, 0, 3, 2), 65_001));
        bgp.neighbors
            .insert(ip4(10, 0, 4, 2), make_neighbor(ip4(10, 0, 4, 2), 65_001));
        r_dst.neutral.routing.bgp_processes.push(bgp);

        let mk_peer =
            |name: &str, link_cidr: &str, peer_ip: IpAddr, asn: u32, rid: Ipv4Addr, net: &str| {
                let mut dev = make_device(name);
                add_iface(&mut dev, "GigabitEthernet0/0", link_cidr);
                add_iface(&mut dev, "Loopback0", net);
                let mut b = BgpProcess::new(asn);
                b.router_id = Some(rid);
                b.networks.push(ip_pfx(net));
                b.neighbors.insert(peer_ip, make_neighbor(peer_ip, 65_001));
                dev.neutral.routing.bgp_processes.push(b);
                dev
            };

        let snap = NetworkSnapshot::new();
        let snap = add_device(snap, r_dst);
        let snap = add_device(
            snap,
            mk_peer(
                "e1",
                "10.0.1.2/30",
                ip4(10, 0, 1, 1),
                65_002,
                Ipv4Addr::new(2, 2, 2, 2),
                "198.51.100.1/24",
            ),
        );
        let snap = add_device(
            snap,
            mk_peer(
                "e2",
                "10.0.2.2/30",
                ip4(10, 0, 2, 1),
                65_003,
                Ipv4Addr::new(3, 3, 3, 3),
                "198.51.100.2/24",
            ),
        );
        let snap = add_device(
            snap,
            mk_peer(
                "i1",
                "10.0.3.2/30",
                ip4(10, 0, 3, 1),
                65_001,
                Ipv4Addr::new(4, 4, 4, 4),
                "198.51.101.1/24",
            ),
        );
        let snap = add_device(
            snap,
            mk_peer(
                "i2",
                "10.0.4.2/30",
                ip4(10, 0, 4, 1),
                65_001,
                Ipv4Addr::new(5, 5, 5, 5),
                "198.51.101.2/24",
            ),
        );
        Dataplane::from_snapshot(&snap)
    };

    // iBGP multipath only: iBGP gets 2 paths, eBGP stays single-path (1)
    let dp_ibgp = build(None, Some(2));
    let rib_ibgp = dp_ibgp.vrf_rib("r_dst", DEFAULT_VRF).expect("rib");
    assert_eq!(
        rib_ibgp
            .routes_for_prefix(ip_pfx("198.51.100.0/24"))
            .expect("ebgp route")
            .len(),
        1
    );
    assert_eq!(
        rib_ibgp
            .routes_for_prefix(ip_pfx("198.51.101.0/24"))
            .expect("ibgp route")
            .len(),
        2
    );

    // eBGP multipath only: eBGP gets 2 paths, iBGP stays single-path (1)
    let dp_ebgp = build(Some(2), None);
    let rib_ebgp = dp_ebgp.vrf_rib("r_dst", DEFAULT_VRF).expect("rib");
    assert_eq!(
        rib_ebgp
            .routes_for_prefix(ip_pfx("198.51.100.0/24"))
            .expect("ebgp route")
            .len(),
        2
    );
    assert_eq!(
        rib_ebgp
            .routes_for_prefix(ip_pfx("198.51.101.0/24"))
            .expect("ibgp route")
            .len(),
        1
    );
}

// ---------------------------------------------------------------------------
// [P1] #6331: distance_ebgp / distance_ibgp / distance_local applied to RIB
// ---------------------------------------------------------------------------

#[test]
fn bgp_custom_admin_distances_applied_in_main_rib() {
    let mut r1 = make_device("r1");
    add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
    add_iface(&mut r1, "GigabitEthernet0/1", "10.0.13.1/30");
    add_iface(&mut r1, "Loopback0", "10.10.1.1/24");
    let mut bgp1 = BgpProcess::new(65_001);
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp1.distance_ebgp = Some(35);
    bgp1.distance_ibgp = Some(180);
    bgp1.distance_local = Some(190);
    bgp1.networks.push(ip_pfx("10.10.1.0/24"));
    bgp1.aggregates.push(BgpAggregate {
        prefix: ip_pfx("10.10.0.0/16"),
        summary_only: false,
        aggregator: None,
        attribute_policy: None,
    });
    bgp1.neighbors
        .insert(ip4(10, 0, 12, 2), make_neighbor(ip4(10, 0, 12, 2), 65_002));
    bgp1.neighbors
        .insert(ip4(10, 0, 13, 2), make_neighbor(ip4(10, 0, 13, 2), 65_001));
    r1.neutral.routing.bgp_processes.push(bgp1);

    let mut r2 = make_device("r2");
    add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
    add_iface(&mut r2, "Loopback0", "198.51.100.1/24");
    let mut bgp2 = BgpProcess::new(65_002);
    bgp2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bgp2.networks.push(ip_pfx("198.51.100.0/24"));
    bgp2.neighbors
        .insert(ip4(10, 0, 12, 1), make_neighbor(ip4(10, 0, 12, 1), 65_001));
    r2.neutral.routing.bgp_processes.push(bgp2);

    let mut r3 = make_device("r3");
    add_iface(&mut r3, "GigabitEthernet0/0", "10.0.13.2/30");
    add_iface(&mut r3, "Loopback0", "198.51.101.1/24");
    let mut bgp3 = BgpProcess::new(65_001);
    bgp3.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    bgp3.networks.push(ip_pfx("198.51.101.0/24"));
    bgp3.neighbors
        .insert(ip4(10, 0, 13, 1), make_neighbor(ip4(10, 0, 13, 1), 65_001));
    r3.neutral.routing.bgp_processes.push(bgp3);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", r3);
    let dp = Dataplane::from_snapshot(&snap);

    let rib1 = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    assert_eq!(
        rib1.routes_for_prefix(ip_pfx("198.51.100.0/24"))
            .expect("ebgp route")[0]
            .admin_distance,
        35
    );
    assert_eq!(
        rib1.routes_for_prefix(ip_pfx("198.51.101.0/24"))
            .expect("ibgp route")[0]
            .admin_distance,
        180
    );
    assert_eq!(
        rib1.routes_for_prefix(ip_pfx("10.10.0.0/16"))
            .expect("aggregate route")[0]
            .admin_distance,
        190
    );
}

// ---------------------------------------------------------------------------
// [P1] #6074: maxas_limit rejects routes exceeding AS_PATH length
// ---------------------------------------------------------------------------

#[test]
fn bgp_maxas_limit_rejects_excessive_as_path_length() {
    let mut r1 = make_device("r1");
    add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
    add_iface(&mut r1, "Loopback1", "198.51.100.1/24");
    add_iface(&mut r1, "Loopback2", "198.51.101.1/24");
    r1.neutral.policy_mut().route_policies.insert(
        "PREPEND_LONG".to_string(),
        RoutePolicy {
            name: "PREPEND_LONG".to_string(),
            statements: vec![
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
        },
    );
    let mut bgp1 = BgpProcess::new(65_001);
    bgp1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp1.redistribute_connected = true;
    bgp1.redistribute_connected_policy = Some("PREPEND_LONG".to_string());
    bgp1.neighbors
        .insert(ip4(10, 0, 12, 2), make_neighbor(ip4(10, 0, 12, 2), 65_002));
    r1.neutral.routing.bgp_processes.push(bgp1);

    let mut r2 = make_device("r2");
    add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
    let mut bgp2 = BgpProcess::new(65_002);
    bgp2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    bgp2.maxas_limit = Some(2);
    bgp2.neighbors
        .insert(ip4(10, 0, 12, 1), make_neighbor(ip4(10, 0, 12, 1), 65_001));
    r2.neutral.routing.bgp_processes.push(bgp2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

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
        let mut r_dst = make_device("r_dst");
        add_iface(&mut r_dst, "GigabitEthernet0/0", "10.0.1.1/30");
        add_iface(&mut r_dst, "GigabitEthernet0/1", "10.0.2.1/30");
        let mut bgp = BgpProcess::new(65_001);
        bgp.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
        bgp.bestpath_med_missing_as_worst = missing_as_worst;
        bgp.neighbors
            .insert(ip4(10, 0, 1, 2), make_neighbor(ip4(10, 0, 1, 2), 65_002));
        bgp.neighbors
            .insert(ip4(10, 0, 2, 2), make_neighbor(ip4(10, 0, 2, 2), 65_002));
        r_dst.neutral.routing.bgp_processes.push(bgp);

        // Peer 1: no MED (0)
        let mut p1 = make_device("p1");
        add_iface(&mut p1, "GigabitEthernet0/0", "10.0.1.2/30");
        add_iface(&mut p1, "Loopback0", "198.51.100.1/24");
        let mut b1 = BgpProcess::new(65_002);
        b1.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
        b1.networks.push(ip_pfx("198.51.100.0/24"));
        b1.neighbors
            .insert(ip4(10, 0, 1, 1), make_neighbor(ip4(10, 0, 1, 1), 65_001));
        p1.neutral.routing.bgp_processes.push(b1);

        // Peer 2: explicit MED 50
        let mut p2 = make_device("p2");
        add_iface(&mut p2, "GigabitEthernet0/0", "10.0.2.2/30");
        add_iface(&mut p2, "Loopback0", "198.51.100.2/24");
        p2.neutral.policy_mut().route_policies.insert(
            "SET_MED_50".to_string(),
            make_permit_policy(
                "SET_MED_50",
                RoutePolicyStatement {
                    set_metric: Some(50),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
            ),
        );
        let mut b2 = BgpProcess::new(65_002);
        b2.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
        b2.networks.push(ip_pfx("198.51.100.0/24"));
        let mut n2 = make_neighbor(ip4(10, 0, 2, 1), 65_001);
        n2.export_policy = Some("SET_MED_50".to_string());
        b2.neighbors.insert(ip4(10, 0, 2, 1), n2);
        p2.neutral.routing.bgp_processes.push(b2);

        let snap = NetworkSnapshot::new()
            .with_device("r_dst", r_dst)
            .with_device("p1", p1)
            .with_device("p2", p2);
        let dp = Dataplane::from_snapshot(&snap);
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
    let mut r_dst = make_device("r_dst");
    add_iface(&mut r_dst, "GigabitEthernet0/0", "10.0.1.1/30");
    add_iface(&mut r_dst, "GigabitEthernet0/1", "10.0.2.1/30");
    let mut bgp = BgpProcess::new(65_001);
    bgp.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    bgp.neighbors
        .insert(ip4(10, 0, 1, 2), make_neighbor(ip4(10, 0, 1, 2), 65_002));
    bgp.neighbors
        .insert(ip4(10, 0, 2, 2), make_neighbor(ip4(10, 0, 2, 2), 65_003));
    r_dst.neutral.routing.bgp_processes.push(bgp);

    let mut p_high_rid = make_device("p_high_rid");
    add_iface(&mut p_high_rid, "GigabitEthernet0/0", "10.0.1.2/30");
    add_iface(&mut p_high_rid, "Loopback0", "198.51.100.1/24");
    let mut b1 = BgpProcess::new(65_002);
    b1.router_id = Some(Ipv4Addr::new(9, 9, 9, 9));
    b1.networks.push(ip_pfx("198.51.100.0/24"));
    b1.neighbors
        .insert(ip4(10, 0, 1, 1), make_neighbor(ip4(10, 0, 1, 1), 65_001));
    p_high_rid.neutral.routing.bgp_processes.push(b1);

    let mut p_low_rid = make_device("p_low_rid");
    add_iface(&mut p_low_rid, "GigabitEthernet0/0", "10.0.2.2/30");
    add_iface(&mut p_low_rid, "Loopback0", "198.51.100.2/24");
    let mut b2 = BgpProcess::new(65_003);
    b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    b2.networks.push(ip_pfx("198.51.100.0/24"));
    b2.neighbors
        .insert(ip4(10, 0, 2, 1), make_neighbor(ip4(10, 0, 2, 1), 65_001));
    p_low_rid.neutral.routing.bgp_processes.push(b2);

    let snap = NetworkSnapshot::new()
        .with_device("r_dst", r_dst)
        .with_device("p_high_rid", p_high_rid)
        .with_device("p_low_rid", p_low_rid);
    let dp = Dataplane::from_snapshot(&snap);
    let best = dp
        .bgp_routes("r_dst", DEFAULT_VRF)
        .expect("bgp rib")
        .get(&ip_pfx("198.51.100.0/24"))
        .expect("route");
    assert_eq!(best.origin_router_id, Ipv4Addr::new(2, 2, 2, 2));
    assert_eq!(best.peer_ip, ip4(10, 0, 2, 2));

    // Part B: Parallel sessions to the SAME router (identical router-ID 5.5.5.5) -> lowest peer IP wins.
    let mut r_a = make_device("r_a");
    add_iface(&mut r_a, "GigabitEthernet0/0", "10.1.1.1/30");
    add_iface(&mut r_a, "GigabitEthernet0/1", "10.1.2.1/30");
    let mut ba = BgpProcess::new(65_001);
    ba.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    ba.neighbors
        .insert(ip4(10, 1, 1, 2), make_neighbor(ip4(10, 1, 1, 2), 65_002));
    ba.neighbors
        .insert(ip4(10, 1, 2, 2), make_neighbor(ip4(10, 1, 2, 2), 65_002));
    r_a.neutral.routing.bgp_processes.push(ba);

    let mut r_b = make_device("r_b");
    add_iface(&mut r_b, "GigabitEthernet0/0", "10.1.1.2/30");
    add_iface(&mut r_b, "GigabitEthernet0/1", "10.1.2.2/30");
    add_iface(&mut r_b, "Loopback0", "198.51.102.1/24");
    let mut bb = BgpProcess::new(65_002);
    bb.router_id = Some(Ipv4Addr::new(5, 5, 5, 5));
    bb.networks.push(ip_pfx("198.51.102.0/24"));
    bb.neighbors
        .insert(ip4(10, 1, 1, 1), make_neighbor(ip4(10, 1, 1, 1), 65_001));
    bb.neighbors
        .insert(ip4(10, 1, 2, 1), make_neighbor(ip4(10, 1, 2, 1), 65_001));
    r_b.neutral.routing.bgp_processes.push(bb);

    let snap2 = NetworkSnapshot::new()
        .with_device("r_a", r_a)
        .with_device("r_b", r_b);
    let dp2 = Dataplane::from_snapshot(&snap2);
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
        // Topology:
        //   r_ext (AS 65002) --eBGP--> r_mid (AS 65001, EIGRP 100) --EIGRP 100--> r_eigrp
        //   r_ibgp (AS 65001) --iBGP--> r_mid
        //
        //   - r_ext advertises 198.51.100.0/24 (eBGP on r_mid)
        //   - r_ibgp advertises 198.51.101.0/24 (iBGP on r_mid)
        //   - r_eigrp advertises 172.16.50.0/24 in EIGRP 100 -> r_mid redistributes EIGRP into BGP
        //     with route-map setting metric 77 -> r_ibgp learns 172.16.50.0/24 via iBGP with MED 77!
        let mut r_ext = make_device("r_ext");
        add_iface(&mut r_ext, "GigabitEthernet0/0", "10.0.1.2/30");
        add_iface(&mut r_ext, "Loopback0", "198.51.100.1/24");
        let mut b_ext = BgpProcess::new(65_002);
        b_ext.router_id = Some(Ipv4Addr::new(10, 0, 0, 1));
        b_ext.networks.push(ip_pfx("198.51.100.0/24"));
        b_ext
            .neighbors
            .insert(ip4(10, 0, 1, 1), make_neighbor(ip4(10, 0, 1, 1), 65_001));
        r_ext.neutral.routing.bgp_processes.push(b_ext);

        let mut r_ibgp = make_device("r_ibgp");
        add_iface(&mut r_ibgp, "GigabitEthernet0/0", "10.0.2.2/30");
        add_iface(&mut r_ibgp, "Loopback0", "198.51.101.1/24");
        let mut b_ibgp = BgpProcess::new(65_001);
        b_ibgp.router_id = Some(Ipv4Addr::new(10, 0, 0, 2));
        b_ibgp.networks.push(ip_pfx("198.51.101.0/24"));
        b_ibgp
            .neighbors
            .insert(ip4(10, 0, 2, 1), make_neighbor(ip4(10, 0, 2, 1), 65_001));
        r_ibgp.neutral.routing.bgp_processes.push(b_ibgp);

        let mut r_mid = make_device("r_mid");
        add_iface(&mut r_mid, "GigabitEthernet0/0", "10.0.1.1/30");
        add_iface(&mut r_mid, "GigabitEthernet0/1", "10.0.2.1/30");
        add_iface(&mut r_mid, "GigabitEthernet0/2", "10.0.3.1/30");
        r_mid.neutral.policy_mut().route_policies.insert(
            "EIGRP_TO_BGP".to_string(),
            make_permit_policy(
                "EIGRP_TO_BGP",
                RoutePolicyStatement {
                    set_metric: Some(77),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
            ),
        );
        let mut b_mid = BgpProcess::new(65_001);
        b_mid.router_id = Some(Ipv4Addr::new(10, 0, 0, 3));
        b_mid.redistribute_internal = redistribute_internal;
        b_mid.redistribute_eigrp = true;
        b_mid.redistribute_eigrp_policy = Some("EIGRP_TO_BGP".to_string());
        b_mid
            .neighbors
            .insert(ip4(10, 0, 1, 2), make_neighbor(ip4(10, 0, 1, 2), 65_002));
        b_mid
            .neighbors
            .insert(ip4(10, 0, 2, 2), make_neighbor(ip4(10, 0, 2, 2), 65_001));
        r_mid.neutral.routing.bgp_processes.push(b_mid);

        let mut e_mid = EigrpProcess::new(100);
        e_mid
            .networks
            .push(EigrpNetwork::new(v4_pfx("10.0.3.0/30")));
        e_mid.redistribute_bgp = true;
        r_mid.neutral.routing.eigrp_processes.push(e_mid);

        let mut r_eigrp = make_device("r_eigrp");
        add_iface(&mut r_eigrp, "GigabitEthernet0/0", "10.0.3.2/30");
        add_iface(&mut r_eigrp, "Loopback0", "172.16.50.1/24");
        let mut e_leaf = EigrpProcess::new(100);
        e_leaf
            .networks
            .push(EigrpNetwork::new(v4_pfx("10.0.3.0/30")));
        e_leaf
            .networks
            .push(EigrpNetwork::new(v4_pfx("172.16.50.0/24")));
        r_eigrp.neutral.routing.eigrp_processes.push(e_leaf);

        let snap = NetworkSnapshot::new()
            .with_device("r_ext", r_ext)
            .with_device("r_ibgp", r_ibgp)
            .with_device("r_mid", r_mid)
            .with_device("r_eigrp", r_eigrp);
        Dataplane::from_snapshot(&snap)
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
    let ibgp_bgp_route = dp_off
        .bgp_routes("r_ibgp", DEFAULT_VRF)
        .expect("r_ibgp bgp rib")
        .get(&ip_pfx("172.16.50.0/24"))
        .expect("EIGRP-to-BGP route advertised to iBGP peer")
        .clone();
    assert_eq!(ibgp_bgp_route.med, 77);

    // With redistribute_internal: BOTH eBGP and iBGP routes reach r_eigrp.
    let dp_on = run(true);
    let eigrp_rib_on = dp_on.vrf_rib("r_eigrp", DEFAULT_VRF).expect("r_eigrp rib");
    assert!(
        eigrp_rib_on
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
    // OSPF topology:
    //   r_asbr (Area 1, redistributes static as E1 and connected as E2)
    //     -- Area 1 -- r_abr (ABR Area 1 + Area 0, has Area 0 loopback)
    //     -- Area 0 -- r_bgp (Area 0, redistributes OSPF + connected + static into BGP)
    //     -- eBGP   -- r_peer (AS 65002)
    let mut r_asbr = make_device("r_asbr");
    add_iface(&mut r_asbr, "GigabitEthernet0/0", "10.0.1.1/30");
    add_iface(&mut r_asbr, "Loopback1", "172.20.1.1/32"); // Area 1 intra -> InterArea on r_bgp
    add_iface(&mut r_asbr, "Loopback2", "172.20.2.1/24"); // Redistributed as E2
    r_asbr.neutral.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: ip_pfx("172.20.3.0/24"),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut o_asbr = OspfProcess::new("1");
    o_asbr.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    o_asbr.areas.insert(
        1,
        OspfArea {
            id: 1,
            stub: false,
            nssa: false,
        },
    );
    o_asbr.networks.push(OspfNetwork {
        prefix: v4_pfx("10.0.1.0/30"),
        area: 1,
    });
    o_asbr.networks.push(OspfNetwork {
        prefix: v4_pfx("172.20.1.1/32"),
        area: 1,
    });
    o_asbr.passive_interfaces.insert("Loopback1".to_string());
    let mut adv_asbr = OspfAdvancedConfig::default();
    adv_asbr.redistribute_policies.insert(
        OspfRedistributeSource::Connected,
        OspfRedistributePolicy {
            enabled: true,
            metric: Some(20),
            metric_type: OspfExternalMetricType::E2,
            route_map: None,
        },
    );
    adv_asbr.redistribute_policies.insert(
        OspfRedistributeSource::Static,
        OspfRedistributePolicy {
            enabled: true,
            metric: Some(30),
            metric_type: OspfExternalMetricType::E1,
            route_map: None,
        },
    );
    o_asbr.advanced = Some(Box::new(adv_asbr));
    r_asbr.neutral.routing.ospf_processes.push(o_asbr);

    let mut r_abr = make_device("r_abr");
    add_iface(&mut r_abr, "GigabitEthernet0/0", "10.0.1.2/30");
    add_iface(&mut r_abr, "GigabitEthernet0/1", "10.0.2.1/30");
    add_iface(&mut r_abr, "Loopback0", "172.20.0.1/32"); // Area 0 intra -> Ospf on r_bgp
    let mut o_abr = OspfProcess::new("1");
    o_abr.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    o_abr.areas.insert(
        0,
        OspfArea {
            id: 0,
            stub: false,
            nssa: false,
        },
    );
    o_abr.areas.insert(
        1,
        OspfArea {
            id: 1,
            stub: false,
            nssa: false,
        },
    );
    o_abr.networks.push(OspfNetwork {
        prefix: v4_pfx("10.0.1.0/30"),
        area: 1,
    });
    o_abr.networks.push(OspfNetwork {
        prefix: v4_pfx("10.0.2.0/30"),
        area: 0,
    });
    o_abr.networks.push(OspfNetwork {
        prefix: v4_pfx("172.20.0.1/32"),
        area: 0,
    });
    o_abr.passive_interfaces.insert("Loopback0".to_string());
    r_abr.neutral.routing.ospf_processes.push(o_abr);

    let mut r_bgp = make_device("r_bgp");
    add_iface(&mut r_bgp, "GigabitEthernet0/0", "10.0.2.2/30");
    add_iface(&mut r_bgp, "GigabitEthernet0/1", "10.0.3.1/30");
    add_iface(&mut r_bgp, "Loopback9", "198.51.200.1/24"); // Connected with AS-path prepend
    r_bgp.neutral.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: ip_pfx("198.51.201.0/24"),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let mut o_bgp = OspfProcess::new("1");
    o_bgp.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    o_bgp.areas.insert(
        0,
        OspfArea {
            id: 0,
            stub: false,
            nssa: false,
        },
    );
    o_bgp.networks.push(OspfNetwork {
        prefix: v4_pfx("10.0.2.0/30"),
        area: 0,
    });
    r_bgp.neutral.routing.ospf_processes.push(o_bgp);

    r_bgp.neutral.policy_mut().route_policies.insert(
        "PREPEND_65001".to_string(),
        make_permit_policy(
            "PREPEND_65001",
            RoutePolicyStatement {
                set_as_path_prepend: vec![65_001, 65_001],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
        ),
    );
    let mut b_bgp = BgpProcess::new(65_001);
    b_bgp.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    b_bgp.redistribute_ospf = true;
    b_bgp.redistribute_connected = true;
    b_bgp.redistribute_connected_policy = Some("PREPEND_65001".to_string());
    b_bgp.redistribute_static = true;
    b_bgp.redistribute_static_policy = Some("PREPEND_65001".to_string());
    b_bgp
        .neighbors
        .insert(ip4(10, 0, 3, 2), make_neighbor(ip4(10, 0, 3, 2), 65_002));
    r_bgp.neutral.routing.bgp_processes.push(b_bgp);

    let mut r_peer = make_device("r_peer");
    add_iface(&mut r_peer, "GigabitEthernet0/0", "10.0.3.2/30");
    let mut b_peer = BgpProcess::new(65_002);
    b_peer.router_id = Some(Ipv4Addr::new(4, 4, 4, 4));
    b_peer
        .neighbors
        .insert(ip4(10, 0, 3, 1), make_neighbor(ip4(10, 0, 3, 1), 65_001));
    r_peer.neutral.routing.bgp_processes.push(b_peer);

    let snap = NetworkSnapshot::new()
        .with_device("r_asbr", r_asbr)
        .with_device("r_abr", r_abr)
        .with_device("r_bgp", r_bgp)
        .with_device("r_peer", r_peer);
    let dp = Dataplane::from_snapshot(&snap);

    // Verify all 4 OSPF route types exist on r_bgp RIB and are redistributed into BGP & received by r_peer
    let r_bgp_rib = dp.vrf_rib("r_bgp", DEFAULT_VRF).expect("r_bgp rib");
    assert_eq!(
        r_bgp_rib
            .routes_for_prefix(ip_pfx("172.20.0.1/32"))
            .expect("ospf intra")[0]
            .protocol,
        RouteProtocol::Ospf
    );
    assert_eq!(
        r_bgp_rib
            .routes_for_prefix(ip_pfx("172.20.1.1/32"))
            .expect("ospf ia")[0]
            .protocol,
        RouteProtocol::OspfInterArea
    );
    assert_eq!(
        r_bgp_rib
            .routes_for_prefix(ip_pfx("172.20.2.0/24"))
            .expect("ospf e2")[0]
            .protocol,
        RouteProtocol::OspfE2
    );
    assert_eq!(
        r_bgp_rib
            .routes_for_prefix(ip_pfx("172.20.3.0/24"))
            .expect("ospf e1")[0]
            .protocol,
        RouteProtocol::OspfE1
    );

    let peer_bgp = dp
        .bgp_routes("r_peer", DEFAULT_VRF)
        .expect("r_peer bgp rib");
    for pfx in [
        "172.20.0.1/32",
        "172.20.1.1/32",
        "172.20.2.0/24",
        "172.20.3.0/24",
    ] {
        assert!(
            peer_bgp.contains_key(&ip_pfx(pfx)),
            "OSPF prefix {pfx} must be redistributed into BGP and learned by peer"
        );
    }

    // Connected and static routes redistributed with `set as-path prepend 65001 65001` succeed (not dropped)
    let conn_route = peer_bgp
        .get(&ip_pfx("198.51.200.0/24"))
        .expect("connected route with as-path prepend must not be dropped");
    assert_eq!(conn_route.as_path, vec![65_001, 65_001, 65_001]);

    let static_route = peer_bgp
        .get(&ip_pfx("198.51.201.0/24"))
        .expect("static route with as-path prepend must not be dropped");
    assert_eq!(static_route.as_path, vec![65_001, 65_001, 65_001]);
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
            // Order reversed vs sorted BTreeSet and with intervening community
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
    let only_one: BTreeSet<String> = ["65002:100"].into_iter().map(String::from).collect();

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
    // r_orig (AS 65001, private) -> r_mid (AS 100, public) -> r_dst_all (AS 200) & r_dst_rep (AS 300)
    // r_orig also prepends public AS 400 so r_mid has mixed AS_PATH [65001, 400].
    let mut r_orig = make_device("r_orig");
    add_iface(&mut r_orig, "GigabitEthernet0/0", "10.0.1.1/30");
    add_iface(&mut r_orig, "Loopback0", "198.51.100.1/24");
    r_orig.neutral.policy_mut().route_policies.insert(
        "PREPEND_PUB".to_string(),
        make_permit_policy(
            "PREPEND_PUB",
            RoutePolicyStatement {
                set_as_path_prepend: vec![400],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
        ),
    );
    let mut b_orig = BgpProcess::new(65_001);
    b_orig.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b_orig.networks.push(ip_pfx("198.51.100.0/24"));
    let mut n_orig = make_neighbor(ip4(10, 0, 1, 2), 100);
    n_orig.export_policy = Some("PREPEND_PUB".to_string());
    b_orig.neighbors.insert(ip4(10, 0, 1, 2), n_orig);
    r_orig.neutral.routing.bgp_processes.push(b_orig);

    let mut r_mid = make_device("r_mid");
    add_iface(&mut r_mid, "GigabitEthernet0/0", "10.0.1.2/30");
    add_iface(&mut r_mid, "GigabitEthernet0/1", "10.0.2.1/30");
    add_iface(&mut r_mid, "GigabitEthernet0/2", "10.0.3.1/30");
    let mut b_mid = BgpProcess::new(100);
    b_mid.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    b_mid
        .neighbors
        .insert(ip4(10, 0, 1, 1), make_neighbor(ip4(10, 0, 1, 1), 65_001));

    // Peer-group with remove_private_as_all
    let mut pg_all = BgpPeerGroup::new("PG_ALL");
    pg_all.remove_private_as_all = true;
    b_mid.peer_groups.insert("PG_ALL".to_string(), pg_all);
    let mut n_all = make_neighbor(ip4(10, 0, 2, 2), 200);
    n_all.peer_group = Some("PG_ALL".to_string());
    b_mid.neighbors.insert(ip4(10, 0, 2, 2), n_all);

    // Peer with remove_private_as_replace_as
    let mut n_rep = make_neighbor(ip4(10, 0, 3, 2), 300);
    n_rep.remove_private_as_all = true;
    n_rep.remove_private_as_replace_as = true;
    b_mid.neighbors.insert(ip4(10, 0, 3, 2), n_rep);
    r_mid.neutral.routing.bgp_processes.push(b_mid);

    let mut r_dst_all = make_device("r_dst_all");
    add_iface(&mut r_dst_all, "GigabitEthernet0/0", "10.0.2.2/30");
    let mut b_all = BgpProcess::new(200);
    b_all.router_id = Some(Ipv4Addr::new(3, 3, 3, 3));
    b_all
        .neighbors
        .insert(ip4(10, 0, 2, 1), make_neighbor(ip4(10, 0, 2, 1), 100));
    r_dst_all.neutral.routing.bgp_processes.push(b_all);

    let mut r_dst_rep = make_device("r_dst_rep");
    add_iface(&mut r_dst_rep, "GigabitEthernet0/0", "10.0.3.2/30");
    let mut b_rep = BgpProcess::new(300);
    b_rep.router_id = Some(Ipv4Addr::new(4, 4, 4, 4));
    b_rep
        .neighbors
        .insert(ip4(10, 0, 3, 1), make_neighbor(ip4(10, 0, 3, 1), 100));
    r_dst_rep.neutral.routing.bgp_processes.push(b_rep);

    let snap = NetworkSnapshot::new()
        .with_device("r_orig", r_orig)
        .with_device("r_mid", r_mid)
        .with_device("r_dst_all", r_dst_all)
        .with_device("r_dst_rep", r_dst_rep);
    let dp = Dataplane::from_snapshot(&snap);

    let route_all = dp
        .bgp_routes("r_dst_all", DEFAULT_VRF)
        .expect("r_dst_all bgp")
        .get(&ip_pfx("198.51.100.0/24"))
        .expect("route")
        .clone();
    assert_eq!(
        route_all.as_path,
        vec![100, 400],
        "remove_private_as_all strips private AS 65001 even when mixed with public AS 400"
    );

    let route_rep = dp
        .bgp_routes("r_dst_rep", DEFAULT_VRF)
        .expect("r_dst_rep bgp")
        .get(&ip_pfx("198.51.100.0/24"))
        .expect("route")
        .clone();
    assert_eq!(
        route_rep.as_path,
        vec![100, 100, 400],
        "remove_private_as_replace_as replaces private AS 65001 with sender AS 100"
    );
}

#[test]
fn bgp_filter_list_default_lp_replace_all_and_match_interfaces() {
    // r1 (AS 65001) originates:
    //   Loopback1 (198.51.100.0/24) -> matched by match_interfaces, allowed, empty AS_PATH
    //   Loopback2 (198.51.101.0/24) -> NOT matched by match_interfaces -> denied on redistribution
    // r1 exports to r2 (AS 65002) with filter_list_out allowing ^$ (locally originated only).
    // r2 has default_local_preference = Some(150) and filter_list_in permitting ^65001$.
    let mut r1 = make_device("r1");
    add_iface(&mut r1, "GigabitEthernet0/0", "10.0.12.1/30");
    add_iface(&mut r1, "Loopback1", "198.51.100.1/24");
    add_iface(&mut r1, "Loopback2", "198.51.101.1/24");
    r1.neutral.policy_mut().route_policies.insert(
        "ONLY_LO1".to_string(),
        make_permit_policy(
            "ONLY_LO1",
            RoutePolicyStatement {
                match_interfaces: vec!["Loopback1".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
        ),
    );
    r1.neutral.policy_mut().as_path_lists.insert(
        "LOCAL_ONLY".to_string(),
        AsPathAccessList {
            name: "LOCAL_ONLY".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "^$".to_string(),
            }],
        },
    );
    let mut b1 = BgpProcess::new(65_001);
    b1.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    b1.redistribute_connected = true;
    b1.redistribute_connected_policy = Some("ONLY_LO1".to_string());
    let mut n12 = make_neighbor(ip4(10, 0, 12, 2), 65_002);
    n12.filter_list_out = Some("LOCAL_ONLY".to_string());
    b1.neighbors.insert(ip4(10, 0, 12, 2), n12);
    r1.neutral.routing.bgp_processes.push(b1);

    let mut r2 = make_device("r2");
    add_iface(&mut r2, "GigabitEthernet0/0", "10.0.12.2/30");
    r2.neutral.policy_mut().as_path_lists.insert(
        "FROM_65001".to_string(),
        AsPathAccessList {
            name: "FROM_65001".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "^65001$".to_string(),
            }],
        },
    );
    let mut b2 = BgpProcess::new(65_002);
    b2.router_id = Some(Ipv4Addr::new(2, 2, 2, 2));
    b2.default_local_preference = Some(150);
    let mut n21 = make_neighbor(ip4(10, 0, 12, 1), 65_001);
    n21.filter_list_in = Some("FROM_65001".to_string());
    b2.neighbors.insert(ip4(10, 0, 12, 1), n21);
    r2.neutral.routing.bgp_processes.push(b2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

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
    let pol = make_permit_policy(
        "REPLACE_ALL",
        RoutePolicyStatement {
            set_as_path_replace_all: Some(65_999),
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        },
    );
    let mut ctx = RoutePolicyContext::new(ip_pfx("198.51.100.0/24"));
    ctx.as_path = vec![65_001, 65_002, 65_003];
    assert!(evaluate_route_policy(
        &pol,
        &mut ctx,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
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
    assert!(stmt.match_interfaces.is_empty());

    let eigrp: EigrpProcess = serde_json::from_str(r#"{"asn": 100}"#).expect("eigrp deser");
    assert!(!eigrp.redistribute_bgp);
}

#[test]
fn eigrp_combined_multi_asn_redistribute_eigrp_and_redistribute_bgp() {
    let run = |redistribute_internal: bool| {
        // Topology:
        //   r_ext  (AS 65002) --eBGP--> r_mid (AS 65001, EIGRP 10/20/100) --EIGRP 100--> r_eigrp
        //   r_ibgp (AS 65001) --iBGP--> r_mid
        //   r_as10 (EIGRP 10) --------> r_mid
        //   r_as20 (EIGRP 20) --------> r_mid
        let mut r_ext = make_device("r_ext");
        add_iface(&mut r_ext, "GigabitEthernet0/0", "10.0.1.2/30");
        add_iface(&mut r_ext, "Loopback0", "198.51.100.1/24");
        let mut b_ext = BgpProcess::new(65_002);
        b_ext.router_id = Some(Ipv4Addr::new(10, 0, 0, 1));
        b_ext.networks.push(ip_pfx("198.51.100.0/24"));
        b_ext
            .neighbors
            .insert(ip4(10, 0, 1, 1), make_neighbor(ip4(10, 0, 1, 1), 65_001));
        r_ext.neutral.routing.bgp_processes.push(b_ext);

        let mut r_ibgp = make_device("r_ibgp");
        add_iface(&mut r_ibgp, "GigabitEthernet0/0", "10.0.2.2/30");
        add_iface(&mut r_ibgp, "Loopback0", "198.51.101.1/24");
        let mut b_ibgp = BgpProcess::new(65_001);
        b_ibgp.router_id = Some(Ipv4Addr::new(10, 0, 0, 2));
        b_ibgp.networks.push(ip_pfx("198.51.101.0/24"));
        b_ibgp
            .neighbors
            .insert(ip4(10, 0, 2, 1), make_neighbor(ip4(10, 0, 2, 1), 65_001));
        r_ibgp.neutral.routing.bgp_processes.push(b_ibgp);

        let mut r_as10 = make_device("r_as10");
        add_iface(&mut r_as10, "GigabitEthernet0/0", "10.0.10.2/30");
        add_iface(&mut r_as10, "Loopback0", "172.16.10.1/24");
        let mut e10_leaf = EigrpProcess::new(10);
        e10_leaf
            .networks
            .push(EigrpNetwork::new(v4_pfx("10.0.10.0/30")));
        e10_leaf
            .networks
            .push(EigrpNetwork::new(v4_pfx("172.16.10.0/24")));
        r_as10.neutral.routing.eigrp_processes.push(e10_leaf);

        let mut r_as20 = make_device("r_as20");
        add_iface(&mut r_as20, "GigabitEthernet0/0", "10.0.20.2/30");
        add_iface(&mut r_as20, "Loopback0", "172.16.20.1/24");
        let mut e20_leaf = EigrpProcess::new(20);
        e20_leaf
            .networks
            .push(EigrpNetwork::new(v4_pfx("10.0.20.0/30")));
        e20_leaf
            .networks
            .push(EigrpNetwork::new(v4_pfx("172.16.20.0/24")));
        r_as20.neutral.routing.eigrp_processes.push(e20_leaf);

        let mut r_mid = make_device("r_mid");
        add_iface(&mut r_mid, "GigabitEthernet0/0", "10.0.1.1/30");
        add_iface(&mut r_mid, "GigabitEthernet0/1", "10.0.2.1/30");
        add_iface(&mut r_mid, "GigabitEthernet0/2", "10.0.3.1/30");
        add_iface(&mut r_mid, "GigabitEthernet0/3", "10.0.10.1/30");
        add_iface(&mut r_mid, "GigabitEthernet0/4", "10.0.20.1/30");

        let mut b_mid = BgpProcess::new(65_001);
        b_mid.router_id = Some(Ipv4Addr::new(10, 0, 0, 3));
        b_mid.redistribute_internal = redistribute_internal;
        b_mid
            .neighbors
            .insert(ip4(10, 0, 1, 2), make_neighbor(ip4(10, 0, 1, 2), 65_002));
        b_mid
            .neighbors
            .insert(ip4(10, 0, 2, 2), make_neighbor(ip4(10, 0, 2, 2), 65_001));
        r_mid.neutral.routing.bgp_processes.push(b_mid);

        let mut e10_mid = EigrpProcess::new(10);
        e10_mid
            .networks
            .push(EigrpNetwork::new(v4_pfx("10.0.10.0/30")));
        r_mid.neutral.routing.eigrp_processes.push(e10_mid);

        let mut e20_mid = EigrpProcess::new(20);
        e20_mid
            .networks
            .push(EigrpNetwork::new(v4_pfx("10.0.20.0/30")));
        r_mid.neutral.routing.eigrp_processes.push(e20_mid);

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
        let mut e100_mid = EigrpProcess::new(100);
        e100_mid
            .networks
            .push(EigrpNetwork::new(v4_pfx("10.0.3.0/30")));
        e100_mid.default_metric = Some(default_seed);
        // Configure multiple distinct redistribute_eigrp source ASNs (with & without explicit metric)
        // alongside redistribute_bgp = true.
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
            default_seed,
            "AS 10 without explicit seed metric must fall back to process default_metric"
        );
        assert_eq!(
            round_tripped.effective_seed_metric(round_tripped.redistribute_eigrp[&20].metric),
            explicit_as20_seed,
            "AS 20 with explicit seed metric must preserve its explicit metric"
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

        let mut r_eigrp = make_device("r_eigrp");
        add_iface(&mut r_eigrp, "GigabitEthernet0/0", "10.0.3.2/30");
        add_iface(&mut r_eigrp, "Loopback0", "172.16.100.1/24");
        let mut e100_leaf = EigrpProcess::new(100);
        e100_leaf
            .networks
            .push(EigrpNetwork::new(v4_pfx("10.0.3.0/30")));
        e100_leaf
            .networks
            .push(EigrpNetwork::new(v4_pfx("172.16.100.0/24")));
        r_eigrp.neutral.routing.eigrp_processes.push(e100_leaf);

        let snap = NetworkSnapshot::new()
            .with_device("r_ext", r_ext)
            .with_device("r_ibgp", r_ibgp)
            .with_device("r_as10", r_as10)
            .with_device("r_as20", r_as20)
            .with_device("r_mid", r_mid)
            .with_device("r_eigrp", r_eigrp);
        Dataplane::from_snapshot(&snap)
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
