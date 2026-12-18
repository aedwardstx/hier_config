//! Fidelity tests for route and control-plane verification questions:
//! 1. `RoutesQuestion` unfiltered and filtered (`.with_nodes`, `.with_vrfs`,
//!    `.with_prefix`, `.with_protocols`) — exact row counts, canonical sorted order,
//!    and exact values across all 11 columns.
//! 2. `LpmRoutesQuestion`, `BgpRibQuestion`, `MultipathConsistencyQuestion`,
//!    and `PrefixTracerQuestion`.
//! 3. `AnswerTable` accessors (`len()`, `is_empty()`, `rows()`, `row.get(...)`,
//!    `row.values()`, `to_json()`).
//!
//! All IP addresses strictly use RFC 1918, RFC 5737, and RFC 3849 documentation ranges.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{
    CONNECTED_ADMIN_DISTANCE, DEFAULT_STATIC_ADMIN_DISTANCE, Dataplane, EBGP_ADMIN_DISTANCE,
    OSPF_ADMIN_DISTANCE, RouteProtocol, StartLocation,
};
use hier_config_ir::{
    AclAction, AclLine, BgpNeighbor, BgpOrigin, BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix,
    IpProtocol, Ipv4Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVrf,
    OspfNetwork, OspfProcess, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, StaticRoute, StaticRouteNextHop,
};
use hier_config_questions::{
    AnswerTable, AnswerValue, BgpRibQuestion, BgpSessionCompatibilityQuestion, BgpSessionStatus,
    HeaderConstraint, LpmRoutesQuestion, MultipathConsistencyQuestion, PrefixTracerQuestion,
    RoutesQuestion,
};
use hier_config_topology::NetworkSnapshot;

const BLUE_VRF: &str = "BLUE";

const EXPECTED_ROUTE_COLUMNS: &[&str] = &[
    "node",
    "vrf",
    "network",
    "protocol",
    "admin_distance",
    "metric",
    "next_hop_type",
    "next_hop_ip",
    "next_hop_interface",
    "next_vrf",
    "tag",
];

fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn ip_pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IP prefix")
}

fn make_iface(name: &str, addr: &str) -> NeutralInterface {
    let mut iface = NeutralInterface::new(name);
    iface.l3_mut().ipv4_addresses.push(v4(addr));
    iface
}

fn make_static(
    vrf: &str,
    prefix: &str,
    next_hop: StaticRouteNextHop,
    tag: Option<u32>,
) -> StaticRoute {
    StaticRoute {
        vrf: vrf.to_string(),
        prefix: ip_pfx(prefix),
        next_hop,
        admin_distance: None,
        tag,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

fn permit_pl(name: &str, prefix: &str) -> PrefixList {
    PrefixList {
        name: name.to_string(),
        entries: vec![PrefixListEntry {
            sequence: Some(10),
            action: AclAction::Permit,
            prefix: ip_pfx(prefix),
            min_prefix_len: None,
            max_prefix_len: None,
        }],
    }
}

/// Builds a 4-router diamond topology:
/// - `r1` (AS 65001) -- `r2` (AS 65002) -- `r4` (AS 65004)
/// - `r1` (AS 65001) -- `r3` (AS 65002) -- `r4` (AS 65004)
///
/// Features:
/// - OSPF Area 0 between `r1`, `r2`, and `r3` (sharing `192.0.2.1/32` and `192.0.2.2/32`).
/// - eBGP between `r1` <-> `{r2, r3}` <-> `r4`:
///   - `203.0.113.0/24` originated by `r4` -> 2-way eBGP ECMP on `r1` via `r2` and `r3`.
///   - `198.51.100.128/25` originated by `r4` -> preferred via `r2` (MED 10, community `65004:100`),
///     backup via `r3` (AS-path prepend `[65004, 65004]`, MED 50, origin Incomplete).
///   - `192.0.2.1/32` on `r1` exported to `r2` (permitted) and denied to `r3` (for `PrefixTracerQuestion`).
/// - Multi-VRF `default` + `BLUE` on `r1`:
///   - `r1` `default`: static `Null0` discard `198.51.100.0/25` (`tag = 666`).
///   - `r1` `BLUE`: connected `10.50.0.0/24` + static `NextVrf("default")` leak for `203.0.113.0/24` (`tag = 42`).
#[allow(clippy::too_many_lines)]
fn build_route_questions_snapshot(block_on_r3: bool) -> NetworkSnapshot {
    // --- r1 (AS 65001) ---
    let mut r1 = NeutralConfig::new();
    r1.system.hostname = Some("r1".to_string());
    r1.vrfs.insert(
        BLUE_VRF.to_string(),
        NeutralVrf {
            name: BLUE_VRF.to_string(),
            ..NeutralVrf::default()
        },
    );
    r1.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", "192.0.2.1/32"),
    );
    r1.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", "10.0.12.1/30"),
    );
    r1.interfaces.insert(
        "Ethernet2".to_string(),
        make_iface("Ethernet2", "10.0.13.1/30"),
    );
    let mut r1_blue = make_iface("Ethernet3", "10.50.0.1/24");
    r1_blue.l3_mut().vrf = Some(BLUE_VRF.to_string());
    r1.interfaces.insert("Ethernet3".to_string(), r1_blue);

    r1.routing.static_routes.push(make_static(
        DEFAULT_VRF,
        "198.51.100.0/25",
        StaticRouteNextHop::Discard,
        Some(666),
    ));
    r1.routing.static_routes.push(make_static(
        BLUE_VRF,
        "203.0.113.0/24",
        StaticRouteNextHop::NextVrf {
            vrf: DEFAULT_VRF.to_string(),
        },
        Some(42),
    ));

    let mut ospf1 = OspfProcess::new("1");
    ospf1.router_id = Some(Ipv4Addr::new(192, 0, 2, 1));
    ospf1.networks.push(OspfNetwork {
        prefix: v4("10.0.12.0/30"),
        area: 0,
    });
    ospf1.networks.push(OspfNetwork {
        prefix: v4("10.0.13.0/30"),
        area: 0,
    });
    r1.routing.ospf_processes.push(ospf1);

    r1.policy_mut().prefix_lists.insert(
        "PL_R1_LO".to_string(),
        permit_pl("PL_R1_LO", "192.0.2.1/32"),
    );
    r1.policy_mut().route_policies.insert(
        "EXP_TO_R2".to_string(),
        RoutePolicy {
            name: "EXP_TO_R2".to_string(),
            statements: vec![RoutePolicyStatement {
                sequence: Some(10),
                match_prefix_lists: vec!["PL_R1_LO".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        },
    );
    r1.policy_mut().route_policies.insert(
        "EXP_TO_R3".to_string(),
        RoutePolicy {
            name: "EXP_TO_R3".to_string(),
            statements: vec![RoutePolicyStatement {
                sequence: Some(10),
                match_prefix_lists: vec!["PL_R1_LO".to_string()],
                ..RoutePolicyStatement::new(RoutePolicyAction::Deny)
            }],
        },
    );

    let mut bgp1 = BgpProcess::new(65_001);
    bgp1.router_id = Some(Ipv4Addr::new(192, 0, 2, 1));
    bgp1.maximum_paths = Some(2);
    bgp1.networks.push(ip_pfx("192.0.2.1/32"));

    let mut n12 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)));
    n12.remote_as = Some(65_002);
    n12.send_community = true;
    n12.export_policy = Some("EXP_TO_R2".to_string());
    bgp1.neighbors.insert(n12.peer_ip, n12);

    let mut n13 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 2)));
    n13.remote_as = Some(65_002);
    n13.send_community = true;
    n13.export_policy = Some("EXP_TO_R3".to_string());
    bgp1.neighbors.insert(n13.peer_ip, n13);
    r1.routing.bgp_processes.push(bgp1);

    // --- r2 (AS 65002) ---
    let mut r2 = NeutralConfig::new();
    r2.system.hostname = Some("r2".to_string());
    r2.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", "192.0.2.2/32"),
    );
    r2.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", "10.0.12.2/30"),
    );
    r2.interfaces.insert(
        "Ethernet2".to_string(),
        make_iface("Ethernet2", "10.0.24.1/30"),
    );

    let mut ospf2 = OspfProcess::new("1");
    ospf2.router_id = Some(Ipv4Addr::new(192, 0, 2, 2));
    ospf2.networks.push(OspfNetwork {
        prefix: v4("192.0.2.2/32"),
        area: 0,
    });
    ospf2.networks.push(OspfNetwork {
        prefix: v4("10.0.12.0/30"),
        area: 0,
    });
    r2.routing.ospf_processes.push(ospf2);

    let mut bgp2 = BgpProcess::new(65_002);
    bgp2.router_id = Some(Ipv4Addr::new(192, 0, 2, 2));
    let mut n21 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1)));
    n21.remote_as = Some(65_001);
    n21.send_community = true;
    bgp2.neighbors.insert(n21.peer_ip, n21);
    let mut n24 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 24, 2)));
    n24.remote_as = Some(65_004);
    n24.send_community = true;
    bgp2.neighbors.insert(n24.peer_ip, n24);
    r2.routing.bgp_processes.push(bgp2);

    // --- r3 (AS 65002) ---
    let mut r3 = NeutralConfig::new();
    r3.system.hostname = Some("r3".to_string());
    r3.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", "192.0.2.3/32"),
    );
    let mut r3_e1 = make_iface("Ethernet1", "10.0.13.2/30");
    if block_on_r3 {
        r3_e1.security_mut().ingress_ipv4_acl = Some("BLOCK_203".to_string());
        r3.security_mut().ipv4_acls.insert(
            "BLOCK_203".to_string(),
            IpAccessList {
                name: "BLOCK_203".to_string(),
                lines: vec![
                    AclLine {
                        name: Some("deny-203".to_string()),
                        sequence: Some(10),
                        action: AclAction::Deny,
                        protocol: IpProtocol::Any,
                        src_prefix: None,
                        dst_prefix: Some(v4("203.0.113.0/24")),
                        src_ports: Vec::new(),
                        dst_ports: Vec::new(),
                        tcp_flags: None,
                        icmp_type: None,
                        icmp_code: None,
                        log: false,
                        src_object_group: None,
                        dst_object_group: None,
                        service_object_group: None,
                        dscps: Vec::new(),
                        ttl: None,
                        tracked: false,
                        interface_match: None,
                    },
                    AclLine {
                        name: Some("permit-any".to_string()),
                        sequence: Some(20),
                        action: AclAction::Permit,
                        protocol: IpProtocol::Any,
                        src_prefix: None,
                        dst_prefix: None,
                        src_ports: Vec::new(),
                        dst_ports: Vec::new(),
                        tcp_flags: None,
                        icmp_type: None,
                        icmp_code: None,
                        log: false,
                        src_object_group: None,
                        dst_object_group: None,
                        service_object_group: None,
                        dscps: Vec::new(),
                        ttl: None,
                        tracked: false,
                        interface_match: None,
                    },
                ],
            },
        );
    }
    r3.interfaces.insert("Ethernet1".to_string(), r3_e1);
    r3.interfaces.insert(
        "Ethernet2".to_string(),
        make_iface("Ethernet2", "10.0.34.1/30"),
    );

    let mut ospf3 = OspfProcess::new("1");
    ospf3.router_id = Some(Ipv4Addr::new(192, 0, 2, 3));
    ospf3.networks.push(OspfNetwork {
        prefix: v4("192.0.2.3/32"),
        area: 0,
    });
    ospf3.networks.push(OspfNetwork {
        prefix: v4("10.0.13.0/30"),
        area: 0,
    });
    r3.routing.ospf_processes.push(ospf3);

    let mut bgp3 = BgpProcess::new(65_002);
    bgp3.router_id = Some(Ipv4Addr::new(192, 0, 2, 3));
    let mut n31 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 13, 1)));
    n31.remote_as = Some(65_001);
    n31.send_community = true;
    bgp3.neighbors.insert(n31.peer_ip, n31);
    let mut n34 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 34, 2)));
    n34.remote_as = Some(65_004);
    n34.send_community = true;
    bgp3.neighbors.insert(n34.peer_ip, n34);
    r3.routing.bgp_processes.push(bgp3);

    // --- r4 (AS 65004) ---
    let mut r4 = NeutralConfig::new();
    r4.system.hostname = Some("r4".to_string());
    r4.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", "10.0.24.2/30"),
    );
    r4.interfaces.insert(
        "Ethernet2".to_string(),
        make_iface("Ethernet2", "10.0.34.2/30"),
    );
    r4.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", "203.0.113.4/24"),
    );
    r4.interfaces.insert(
        "Loopback1".to_string(),
        make_iface("Loopback1", "198.51.100.129/25"),
    );

    r4.policy_mut().prefix_lists.insert(
        "PL_BACKUP".to_string(),
        permit_pl("PL_BACKUP", "198.51.100.128/25"),
    );
    r4.policy_mut().route_policies.insert(
        "TO_R2".to_string(),
        RoutePolicy {
            name: "TO_R2".to_string(),
            statements: vec![
                RoutePolicyStatement {
                    sequence: Some(10),
                    match_prefix_lists: vec!["PL_BACKUP".to_string()],
                    set_metric: Some(10),
                    set_origin: Some(BgpOrigin::Igp),
                    set_communities: vec!["65004:100".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
                RoutePolicyStatement {
                    sequence: Some(20),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
            ],
        },
    );
    r4.policy_mut().route_policies.insert(
        "TO_R3".to_string(),
        RoutePolicy {
            name: "TO_R3".to_string(),
            statements: vec![
                RoutePolicyStatement {
                    sequence: Some(10),
                    match_prefix_lists: vec!["PL_BACKUP".to_string()],
                    set_metric: Some(50),
                    set_origin: Some(BgpOrigin::Incomplete),
                    set_as_path_prepend: vec![65_004, 65_004],
                    set_communities: vec!["65004:200".to_string()],
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
                RoutePolicyStatement {
                    sequence: Some(20),
                    ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
                },
            ],
        },
    );

    let mut bgp4 = BgpProcess::new(65_004);
    bgp4.router_id = Some(Ipv4Addr::new(203, 0, 113, 4));
    bgp4.networks.push(ip_pfx("203.0.113.0/24"));
    bgp4.networks.push(ip_pfx("198.51.100.128/25"));

    let mut n42 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 24, 1)));
    n42.remote_as = Some(65_002);
    n42.send_community = true;
    n42.export_policy = Some("TO_R2".to_string());
    bgp4.neighbors.insert(n42.peer_ip, n42);

    let mut n43 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 34, 1)));
    n43.remote_as = Some(65_002);
    n43.send_community = true;
    n43.export_policy = Some("TO_R3".to_string());
    bgp4.neighbors.insert(n43.peer_ip, n43);
    r4.routing.bgp_processes.push(bgp4);

    NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3))
        .with_device("r4", NeutralDeviceConfig::from_model(r4))
}

fn assert_canonically_sorted(table: &AnswerTable) {
    let mut resort = table.clone();
    resort.sort_rows();
    assert_eq!(
        table.rows(),
        resort.rows(),
        "table `{}` rows must already be in canonical sorted order",
        table.question()
    );
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn routes_question_filters_sorting_all_11_columns_and_answer_table_accessors() {
    let snap = build_route_questions_snapshot(false);
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    // 1a. Unfiltered RoutesQuestion across all nodes and VRFs.
    let all = RoutesQuestion::new().execute(&dp);
    assert!(
        !dp.has_unpacked_ribs(),
        "RoutesQuestion must not unpack full VrfRib cache"
    );
    assert_eq!(all.question(), "routes");
    assert!(!all.is_empty());
    let col_names: Vec<&str> = all.columns().iter().map(|c| c.name.as_str()).collect();
    assert_eq!(col_names, EXPECTED_ROUTE_COLUMNS);
    assert_canonically_sorted(&all);

    // Verify streaming `.iter()` and `.row_at(i)` match `.rows()` before `.with_limit()`.
    let top5 = RoutesQuestion::new().with_limit(5).execute(&dp);
    assert!(
        !dp.has_unpacked_ribs(),
        "RoutesQuestion::with_limit must not unpack full VrfRib cache"
    );
    assert_eq!(top5.len(), 5);
    assert_canonically_sorted(&top5);
    assert_eq!(top5.rows(), &all.rows()[..5]);
    for (idx, row) in top5.iter().enumerate() {
        assert_eq!(Some(row.into_owned()), all.row_at(idx));
    }

    let zero_limit = RoutesQuestion::new().with_limit(0).execute(&dp);
    assert!(zero_limit.is_empty());
    assert_eq!(zero_limit.len(), 0);
    assert!(!dp.has_unpacked_ribs());

    // Exact total row count matches sum of all installed RIB routes across all (node, vrf).
    let expected_total: usize = dp
        .ribs()
        .values()
        .flat_map(BTreeMap::values)
        .map(|rib| rib.all_routes().len())
        .sum();
    assert_eq!(all.len(), expected_total);
    assert_eq!(all.rows().len(), expected_total);

    // 1b. Filter by `.with_nodes(["r1"])` and `.with_vrfs(["BLUE"])`:
    // r1 BLUE VRF has exactly 2 routes: connected 10.50.0.0/24 and static NextVrf 203.0.113.0/24.
    let r1_blue = RoutesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_vrfs(vec![BLUE_VRF.to_string()])
        .execute(&dp);
    assert_eq!(r1_blue.len(), 2);
    assert!(!r1_blue.is_empty());
    assert_canonically_sorted(&r1_blue);

    // Verify all 11 columns on row 0 (connected 10.50.0.0/24).
    let row0 = &r1_blue.rows()[0];
    assert_eq!(row0.get("node"), Some(&AnswerValue::from("r1")));
    assert_eq!(row0.get("vrf"), Some(&AnswerValue::from(BLUE_VRF)));
    assert_eq!(
        row0.get("network"),
        Some(&AnswerValue::from("10.50.0.0/24"))
    );
    assert_eq!(row0.get("protocol"), Some(&AnswerValue::from("connected")));
    assert_eq!(
        row0.get("admin_distance").and_then(AnswerValue::as_u64),
        Some(u64::from(CONNECTED_ADMIN_DISTANCE))
    );
    assert_eq!(row0.get("metric").and_then(AnswerValue::as_u64), Some(0));
    assert_eq!(
        row0.get("next_hop_type"),
        Some(&AnswerValue::from("connected"))
    );
    assert_eq!(row0.get("next_hop_ip"), Some(&AnswerValue::Null));
    assert_eq!(
        row0.get("next_hop_interface"),
        Some(&AnswerValue::from("Ethernet3"))
    );
    assert_eq!(row0.get("next_vrf"), Some(&AnswerValue::Null));
    assert_eq!(row0.get("tag"), Some(&AnswerValue::Null));

    // Verify all 11 columns on row 1 (static NextVrf 203.0.113.0/24, tag 42).
    let row1 = &r1_blue.rows()[1];
    assert_eq!(row1.get("node"), Some(&AnswerValue::from("r1")));
    assert_eq!(row1.get("vrf"), Some(&AnswerValue::from(BLUE_VRF)));
    assert_eq!(
        row1.get("network"),
        Some(&AnswerValue::from("203.0.113.0/24"))
    );
    assert_eq!(row1.get("protocol"), Some(&AnswerValue::from("static")));
    assert_eq!(
        row1.get("admin_distance").and_then(AnswerValue::as_u64),
        Some(u64::from(DEFAULT_STATIC_ADMIN_DISTANCE))
    );
    assert_eq!(row1.get("metric").and_then(AnswerValue::as_u64), Some(0));
    assert_eq!(
        row1.get("next_hop_type"),
        Some(&AnswerValue::from("next_vrf"))
    );
    assert_eq!(row1.get("next_hop_ip"), Some(&AnswerValue::Null));
    assert_eq!(row1.get("next_hop_interface"), Some(&AnswerValue::Null));
    assert_eq!(row1.get("next_vrf"), Some(&AnswerValue::from(DEFAULT_VRF)));
    assert_eq!(row1.get("tag").and_then(AnswerValue::as_u64), Some(42));

    // 1c. Filter by `.with_prefix` + `.with_protocols`:
    // Null0 static route on r1 default VRF (198.51.100.0/25, tag 666).
    let null_route = RoutesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_vrfs(vec![DEFAULT_VRF.to_string()])
        .with_prefix(ip_pfx("198.51.100.0/25"))
        .with_protocols(vec![RouteProtocol::Static])
        .execute(&dp);
    assert_eq!(null_route.len(), 1);
    let nr = &null_route.rows()[0];
    assert_eq!(nr.get("next_hop_type"), Some(&AnswerValue::from("discard")));
    assert_eq!(nr.get("next_hop_ip"), Some(&AnswerValue::Null));
    assert_eq!(nr.get("next_hop_interface"), Some(&AnswerValue::Null));
    assert_eq!(nr.get("next_vrf"), Some(&AnswerValue::Null));
    assert_eq!(nr.get("tag").and_then(AnswerValue::as_u64), Some(666));

    // eBGP ECMP routes on r1 default VRF for 203.0.113.0/24 -> exactly 2 rows (via r2 and r3).
    let ebgp_ecmp = RoutesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_vrfs(vec![DEFAULT_VRF.to_string()])
        .with_prefix(ip_pfx("203.0.113.0/24"))
        .with_protocols(vec![RouteProtocol::Ebgp])
        .execute(&dp);
    assert_eq!(ebgp_ecmp.len(), 2);
    assert_canonically_sorted(&ebgp_ecmp);
    assert_eq!(
        ebgp_ecmp.rows()[0]
            .get("admin_distance")
            .and_then(AnswerValue::as_u64),
        Some(u64::from(EBGP_ADMIN_DISTANCE))
    );
    assert_eq!(
        ebgp_ecmp.rows()[0]
            .get("next_hop_ip")
            .and_then(AnswerValue::as_str),
        Some("10.0.12.2")
    );
    assert_eq!(
        ebgp_ecmp.rows()[1]
            .get("next_hop_ip")
            .and_then(AnswerValue::as_str),
        Some("10.0.13.2")
    );

    // OSPF routes on r1 default VRF -> 192.0.2.2/32 (from r2) and 192.0.2.3/32 (from r3).
    let ospf_r1 = RoutesQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_protocols(vec![RouteProtocol::Ospf])
        .execute(&dp);
    assert_eq!(ospf_r1.len(), 2);
    for row in ospf_r1.rows() {
        assert_eq!(row.get("protocol"), Some(&AnswerValue::from("ospf")));
        assert_eq!(
            row.get("admin_distance").and_then(AnswerValue::as_u64),
            Some(u64::from(OSPF_ADMIN_DISTANCE))
        );
    }

    // Empty filter result check (`is_empty()` == true).
    let empty = RoutesQuestion::new()
        .with_nodes(vec!["nonexistent-node".to_string()])
        .execute(&dp);
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);

    // 3. AnswerTable & AnswerRow accessors: `row.values()` and `to_json()`.
    let values_map: BTreeMap<&str, &AnswerValue> = row1.values().collect();
    assert_eq!(values_map.len(), 11);
    for &col in EXPECTED_ROUTE_COLUMNS {
        assert_eq!(values_map.get(col).copied(), row1.get(col));
    }

    let json = r1_blue.to_json().expect("AnswerTable::to_json succeeds");
    let roundtrip: AnswerTable = serde_json::from_str(&json).expect("valid JSON roundtrip");
    assert_eq!(roundtrip, r1_blue);
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn lpm_bgp_rib_multipath_consistency_and_prefix_tracer_questions() {
    let snap = build_route_questions_snapshot(false);
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    // 2a. LpmRoutesQuestion: lookup 203.0.113.42 on r1 across both VRFs (default ECMP + BLUE NextVrf).
    let lpm = LpmRoutesQuestion::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)))
        .with_nodes(vec!["r1".to_string()])
        .execute(&dp);
    assert_eq!(lpm.question(), "lpm_routes");
    assert_eq!(
        lpm.len(),
        3,
        "expected 1 BLUE NextVrf + 2 default eBGP ECMP rows"
    );
    assert_canonically_sorted(&lpm);
    assert!(lpm.rows().iter().any(|r| {
        r.get("vrf").and_then(AnswerValue::as_str) == Some(BLUE_VRF)
            && r.get("next_hop_type").and_then(AnswerValue::as_str) == Some("next_vrf")
    }));
    let default_lpm_count = lpm
        .rows()
        .iter()
        .filter(|r| {
            r.get("vrf").and_then(AnswerValue::as_str) == Some(DEFAULT_VRF)
                && r.get("protocol").and_then(AnswerValue::as_str) == Some("ebgp")
        })
        .count();
    assert_eq!(default_lpm_count, 2);

    // 2b. BgpRibQuestion: verify BEST + BACKUP on r1 for 198.51.100.128/25, and include_backup=false.
    let bgp_with_backup = BgpRibQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_vrfs(vec![DEFAULT_VRF.to_string()])
        .with_prefix(ip_pfx("198.51.100.128/25"))
        .with_include_backup(true)
        .execute(&dp);
    assert_eq!(bgp_with_backup.question(), "bgp_rib");
    assert_eq!(
        bgp_with_backup.len(),
        2,
        "expected 1 BEST + 1 BACKUP row on r1"
    );
    assert_canonically_sorted(&bgp_with_backup);

    let best_row = bgp_with_backup
        .rows()
        .iter()
        .find(|r| r.get("status").and_then(AnswerValue::as_str) == Some("BEST"))
        .expect("BEST row");
    assert_eq!(
        best_row.get("next_hop_ip").and_then(AnswerValue::as_str),
        Some("10.0.12.2")
    );
    assert_eq!(
        best_row.get("origin_type").and_then(AnswerValue::as_str),
        Some("igp")
    );
    assert_eq!(
        best_row.get("communities").and_then(AnswerValue::as_list),
        Some(&[AnswerValue::from("65004:100")][..])
    );

    let backup_row = bgp_with_backup
        .rows()
        .iter()
        .find(|r| r.get("status").and_then(AnswerValue::as_str) == Some("BACKUP"))
        .expect("BACKUP row");
    assert_eq!(
        backup_row.get("next_hop_ip").and_then(AnswerValue::as_str),
        Some("10.0.13.2")
    );
    assert_eq!(
        backup_row.get("origin_type").and_then(AnswerValue::as_str),
        Some("incomplete")
    );
    let backup_as_path = backup_row
        .get("as_path")
        .and_then(AnswerValue::as_list)
        .expect("as_path list");
    assert_eq!(
        backup_as_path.len(),
        4,
        "expected [65002, 65004, 65004, 65004]"
    );

    let bgp_best_only = BgpRibQuestion::new()
        .with_nodes(vec!["r1".to_string()])
        .with_vrfs(vec![DEFAULT_VRF.to_string()])
        .with_prefix(ip_pfx("198.51.100.128/25"))
        .with_include_backup(false)
        .execute(&dp);
    assert_eq!(bgp_best_only.len(), 1);
    assert_eq!(
        bgp_best_only.rows()[0]
            .get("status")
            .and_then(AnswerValue::as_str),
        Some("BEST")
    );

    // 2c. MultipathConsistencyQuestion: consistent on baseline (0 rows), inconsistent when r3 blocks 203.0.113.0/24.
    let mp_clean = MultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_headers(HeaderConstraint::ipv4())
        .with_max_hops(16)
        .with_max_bdd_nodes(500_000)
        .execute(&dp)
        .expect("multipathConsistency clean");
    assert_eq!(mp_clean.question(), "multipath_consistency");
    assert!(mp_clean.is_empty(), "baseline ECMP should be consistent");

    let dp_broken = Dataplane::from_snapshot(&build_route_questions_snapshot(true));
    let mp_broken = MultipathConsistencyQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", DEFAULT_VRF))
        .with_headers(HeaderConstraint::ipv4())
        .with_max_hops(16)
        .with_max_bdd_nodes(500_000)
        .execute(&dp_broken)
        .expect("multipathConsistency broken");
    assert_eq!(mp_broken.len(), 1);
    assert_eq!(
        mp_broken.rows()[0]
            .get("TraceCount")
            .and_then(AnswerValue::as_u64),
        Some(2)
    );

    // 2d. PrefixTracerQuestion: trace 192.0.2.1/32 (connected on r1, permitted to r2, denied to r3).
    let pt = PrefixTracerQuestion::new(ip_pfx("192.0.2.1/32"))
        .with_vrfs(vec![DEFAULT_VRF.to_string()])
        .execute(&dp);
    assert_eq!(pt.question(), "prefix_tracer");
    assert!(!pt.is_empty());
    assert_canonically_sorted(&pt);
    assert!(pt.rows().iter().any(|r| {
        r.get("Node").and_then(AnswerValue::as_str) == Some("r1")
            && r.get("Protocol").and_then(AnswerValue::as_str) == Some("connected")
            && r.get("Decision").and_then(AnswerValue::as_str) == Some("installed")
    }));
    assert!(pt.rows().iter().any(|r| {
        r.get("Node").and_then(AnswerValue::as_str) == Some("r1")
            && r.get("Protocol").and_then(AnswerValue::as_str) == Some("bgp_export")
            && r.get("Next_Hop").and_then(AnswerValue::as_str) == Some("10.0.12.2")
            && r.get("Decision").and_then(AnswerValue::as_str) == Some("permitted")
    }));
    assert!(pt.rows().iter().any(|r| {
        r.get("Node").and_then(AnswerValue::as_str) == Some("r1")
            && r.get("Protocol").and_then(AnswerValue::as_str) == Some("bgp_export")
            && r.get("Next_Hop").and_then(AnswerValue::as_str) == Some("10.0.13.2")
            && r.get("Decision").and_then(AnswerValue::as_str) == Some("denied")
    }));

    // Verify zero-unpack across all secondary route questions as well.
    assert!(
        !dp.has_unpacked_ribs(),
        "LpmRoutesQuestion, BgpRibQuestion, MultipathConsistencyQuestion, and PrefixTracerQuestion must not unpack full VrfRib cache"
    );

    // Verify JSON serialization on all secondary question tables as well.
    for table in [&lpm, &bgp_with_backup, &mp_broken, &pt] {
        let serialized = table.to_json().expect("to_json succeeds");
        let parsed: AnswerTable = serde_json::from_str(&serialized).expect("from_str succeeds");
        assert_eq!(parsed.question(), table.question());
        assert_eq!(parsed.columns(), table.columns());
        assert_eq!(parsed.len(), table.len());
        assert_eq!(parsed.to_json().expect("re-serialize"), serialized);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn bgp_session_compatibility_does_not_unpack_vrf_ribs() {
    // r1 (AS 65001) --[direct eBGP]-- r2 (AS 65002) --[OSPF + multihop iBGP]-- r3 (AS 65002)
    // Plus r1 <-> r3 multihop eBGP where r1 has only a Discard route to r3's Loopback0 (INCOMPATIBLE).
    let mut r1 = NeutralConfig::new();
    r1.system.hostname = Some("r1".to_string());
    r1.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", "192.0.2.1/32"),
    );
    r1.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", "10.10.12.1/30"),
    );
    r1.routing.static_routes.push(make_static(
        DEFAULT_VRF,
        "192.0.2.3/32",
        StaticRouteNextHop::Discard,
        None,
    ));
    let mut bgp1 = BgpProcess::new(65_001);
    bgp1.router_id = Some(Ipv4Addr::new(192, 0, 2, 1));
    let mut n12 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 10, 12, 2)));
    n12.remote_as = Some(65_002);
    bgp1.neighbors.insert(n12.peer_ip, n12);
    let mut n13 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)));
    n13.remote_as = Some(65_002);
    n13.update_source = Some("Loopback0".to_string());
    n13.ebgp_multihop = Some(2);
    bgp1.neighbors.insert(n13.peer_ip, n13);
    r1.routing.bgp_processes.push(bgp1);

    let mut r2 = NeutralConfig::new();
    r2.system.hostname = Some("r2".to_string());
    r2.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", "192.0.2.2/32"),
    );
    r2.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", "10.10.12.2/30"),
    );
    r2.interfaces.insert(
        "Ethernet2".to_string(),
        make_iface("Ethernet2", "10.10.23.1/30"),
    );
    let mut ospf2 = OspfProcess::new("1");
    ospf2.router_id = Some(Ipv4Addr::new(192, 0, 2, 2));
    ospf2.networks.push(OspfNetwork {
        prefix: v4("192.0.2.2/32"),
        area: 0,
    });
    ospf2.networks.push(OspfNetwork {
        prefix: v4("10.10.23.0/30"),
        area: 0,
    });
    r2.routing.ospf_processes.push(ospf2);
    let mut bgp2 = BgpProcess::new(65_002);
    bgp2.router_id = Some(Ipv4Addr::new(192, 0, 2, 2));
    let mut n21 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 10, 12, 1)));
    n21.remote_as = Some(65_001);
    bgp2.neighbors.insert(n21.peer_ip, n21);
    let mut n23 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)));
    n23.remote_as = Some(65_002);
    n23.update_source = Some("Loopback0".to_string());
    bgp2.neighbors.insert(n23.peer_ip, n23);
    r2.routing.bgp_processes.push(bgp2);

    let mut r3 = NeutralConfig::new();
    r3.system.hostname = Some("r3".to_string());
    r3.interfaces.insert(
        "Loopback0".to_string(),
        make_iface("Loopback0", "192.0.2.3/32"),
    );
    r3.interfaces.insert(
        "Ethernet1".to_string(),
        make_iface("Ethernet1", "10.10.23.2/30"),
    );
    let mut ospf3 = OspfProcess::new("1");
    ospf3.router_id = Some(Ipv4Addr::new(192, 0, 2, 3));
    ospf3.networks.push(OspfNetwork {
        prefix: v4("192.0.2.3/32"),
        area: 0,
    });
    ospf3.networks.push(OspfNetwork {
        prefix: v4("10.10.23.0/30"),
        area: 0,
    });
    r3.routing.ospf_processes.push(ospf3);
    let mut bgp3 = BgpProcess::new(65_002);
    bgp3.router_id = Some(Ipv4Addr::new(192, 0, 2, 3));
    let mut n32 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
    n32.remote_as = Some(65_002);
    n32.update_source = Some("Loopback0".to_string());
    bgp3.neighbors.insert(n32.peer_ip, n32);
    let mut n31 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    n31.remote_as = Some(65_001);
    n31.update_source = Some("Loopback0".to_string());
    n31.ebgp_multihop = Some(2);
    bgp3.neighbors.insert(n31.peer_ip, n31);
    r3.routing.bgp_processes.push(bgp3);

    let snap = NetworkSnapshot::new()
        .with_device("r1", NeutralDeviceConfig::from_model(r1))
        .with_device("r2", NeutralDeviceConfig::from_model(r2))
        .with_device("r3", NeutralDeviceConfig::from_model(r3));
    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);
    assert!(!dp.has_unpacked_ribs());

    let table = BgpSessionCompatibilityQuestion::new().execute(&dp);
    assert!(
        !dp.has_unpacked_ribs(),
        "BgpSessionCompatibilityQuestion must not unpack full VrfRib cache"
    );
    assert_eq!(table.len(), 6);

    let status_of = |node: &str, remote_ip: &str| -> Option<&str> {
        table
            .rows()
            .iter()
            .find(|r| {
                r.get("node").and_then(AnswerValue::as_str) == Some(node)
                    && r.get("remote_ip").and_then(AnswerValue::as_str) == Some(remote_ip)
            })
            .and_then(|r| r.get("status"))
            .and_then(AnswerValue::as_str)
    };

    // Direct eBGP: r1 <-> r2
    assert_eq!(
        status_of("r1", "10.10.12.2"),
        Some(BgpSessionStatus::UniqueMatch.as_str())
    );
    assert_eq!(
        status_of("r2", "10.10.12.1"),
        Some(BgpSessionStatus::UniqueMatch.as_str())
    );

    // Multihop iBGP over OSPF: r2 <-> r3
    assert_eq!(
        status_of("r2", "192.0.2.3"),
        Some(BgpSessionStatus::UniqueMatch.as_str())
    );
    assert_eq!(
        status_of("r3", "192.0.2.2"),
        Some(BgpSessionStatus::UniqueMatch.as_str())
    );

    // Multihop eBGP with Discard route: r1 <-> r3
    assert_eq!(
        status_of("r1", "192.0.2.3"),
        Some(BgpSessionStatus::Incompatible.as_str())
    );
    assert_eq!(
        status_of("r3", "192.0.2.1"),
        Some(BgpSessionStatus::Incompatible.as_str())
    );
}
