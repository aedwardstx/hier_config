//! Integration tests for IS-IS L1/L2 adjacency discovery, SPF convergence,
//! multi-vendor (Cisco IOS, Arista EOS, Juniper Junos) topologies, L1 area
//! isolation, L2 backbone transit, L1-over-L2 preference, cumulative metric,
//! and ECMP tie-breaking.

use std::net::IpAddr;

use hier_config_core::Platform;
use hier_config_dataplane::Dataplane;
use hier_config_ir::IsisLevel;
use hier_config_route_arena::{ISIS_ADMIN_DISTANCE, RibNextHop, RouteProtocol};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    assert_rib_proto, assert_rib_proto_metric, assert_trace_hops, dataplane_from_configs,
    dataplane_from_devices, icmp_flow_v4, ios_isis, ip4, parse_device, rib_has, rib_routes, v4a,
};

#[test]
fn multi_vendor_ios_eos_junos_l2_backbone_transit_and_l1_to_l2_leaking() {
    let r1 = ios_isis(
        "r1",
        "CORE",
        "49.0001.0000.0000.0001.00",
        "level-1",
        "Lo0 192.0.2.1/32!; Gi0/0 198.51.100.1/30@10",
        "",
    );
    let r2 = "hostname r2\ninterface Loopback0\n ip address 192.0.2.2/32\n isis enable CORE\n isis passive\n\
        interface Ethernet1\n no switchport\n ip address 198.51.100.2/30\n isis enable CORE\n isis network point-to-point\n isis metric 10\n\
        interface Ethernet2\n no switchport\n ip address 198.51.100.5/30\n isis enable CORE\n isis network point-to-point\n isis metric 15\n\
        router isis CORE\n net 49.0001.0000.0000.0002.00\n is-type level-1-2\n";
    let r3 = "set system host-name r3\nset interfaces lo0 unit 0 family inet address 192.0.2.3/32\n\
        set interfaces lo0 unit 0 family iso address 49.0002.0000.0000.0003.00\n\
        set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.6/30\nset interfaces ge-0/0/0 unit 0 family iso\n\
        set protocols isis level 1 disable\nset protocols isis interface lo0.0 passive\n\
        set protocols isis interface ge-0/0/0.0 point-to-point\nset protocols isis interface ge-0/0/0.0 level 2 metric 20\n";

    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::CiscoIos, &r1)),
        ("r2", parse_device(Platform::AristaEos, r2)),
        ("r3", parse_device(Platform::JuniperJunos, r3)),
    ]);
    assert!(dp.report().converged);

    let adjs = dp.isis_adjacencies();
    assert_eq!(adjs.len(), 4);
    assert!(
        adjs.iter()
            .any(|a| a.node == "r1" && a.remote_node == "r2" && a.level == IsisLevel::Level1)
    );
    assert!(
        adjs.iter()
            .any(|a| a.node == "r2" && a.remote_node == "r3" && a.level == IsisLevel::Level2)
    );

    let r3_to_r1 = rib_routes(&dp, "r3", "192.0.2.1/32");
    assert_eq!(r3_to_r1.len(), 1);
    assert_rib_proto_metric(&dp, "r3", "192.0.2.1/32", RouteProtocol::IsisL2, 30);
    assert_eq!(r3_to_r1[0].admin_distance, ISIS_ADMIN_DISTANCE);
    assert!(!rib_has(&dp, "r1", "192.0.2.3/32"));
    assert_trace_hops(
        &dp,
        "r3",
        icmp_flow_v4(v4a(192, 0, 2, 3), v4a(192, 0, 2, 1)),
        &["r3", "r2", "r1"],
    );
}

#[test]
fn isis_l1_area_isolation_blocks_different_areas() {
    let r1 = ios_isis(
        "r1",
        "",
        "49.0001.0000.0000.0001.00",
        "level-1",
        "Lo0 192.0.2.1/32!; Gi0/0 198.51.100.1/30~",
        "",
    );
    let r2 = ios_isis(
        "r2",
        "",
        "49.0002.0000.0000.0002.00",
        "level-1",
        "Lo0 192.0.2.2/32!; Gi0/0 198.51.100.2/30~",
        "",
    );
    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [("r1", r1.as_str()), ("r2", r2.as_str())],
    );
    assert_eq!(dp.isis_adjacencies(), []);
    assert!(!rib_has(&dp, "r1", "192.0.2.2/32"));
}

#[test]
fn isis_l1_preferred_over_l2_even_with_higher_metric() {
    let l12_node = |idx, lo, ip0, ip1| {
        format!(
            "hostname r{idx}\n{lo}interface GigabitEthernet0/0\n ip address {ip0} 255.255.255.252\n ip router isis\n isis circuit-type level-1\n isis metric 50 level-1\n\
             interface GigabitEthernet0/1\n ip address {ip1} 255.255.255.252\n ip router isis\n isis circuit-type level-2-only\n isis metric 5 level-2\n\
             router isis\n net 49.0001.0000.0000.000{idx}.00\n is-type level-1-2\n"
        )
    };
    let lo2 = "interface Loopback0\n ip address 192.0.2.2 255.255.255.255\n ip router isis\n isis passive\n";
    let r1 = l12_node(1, "", "198.51.100.1", "198.51.100.5");
    let r2 = l12_node(2, lo2, "198.51.100.2", "198.51.100.6");
    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [("r1", r1.as_str()), ("r2", r2.as_str())],
    );
    let routes = rib_routes(&dp, "r1", "192.0.2.2/32");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::IsisL1);
    assert_eq!(routes[0].metric, 50);
}

#[test]
fn isis_ecmp_and_static_redistribution() {
    let eos_isis = |idx, e1, e2, extra| {
        format!(
            "hostname r{idx}\ninterface Ethernet1\n no switchport\n ip address {e1}/30\n isis enable CORE\n isis metric 10\n\
             interface Ethernet2\n no switchport\n ip address {e2}/30\n isis enable CORE\n isis metric 10\n\
             router isis CORE\n net 49.0001.0000.0000.000{idx}.00\n is-type level-2\n{extra}"
        )
    };
    let r1 = eos_isis(1, "198.51.100.1", "198.51.100.5", "");
    let r2 = eos_isis(2, "198.51.100.2", "198.51.100.9", "");
    let r3 = eos_isis(3, "198.51.100.6", "198.51.100.13", "");
    let r4 = eos_isis(
        4,
        "198.51.100.10",
        "198.51.100.14",
        " redistribute static\nip route 203.0.113.0/24 Null0\n",
    );
    let dp = dataplane_from_configs(
        Platform::AristaEos,
        [
            ("r1", r1.as_str()),
            ("r2", r2.as_str()),
            ("r3", r3.as_str()),
            ("r4", r4.as_str()),
        ],
    );
    assert!(dp.report().converged);

    let routes = rib_routes(&dp, "r1", "203.0.113.0/24");
    assert_eq!(routes.len(), 2);
    assert!(routes.iter().all(|r| r.protocol == RouteProtocol::IsisL2));
    assert!(routes.iter().all(|r| r.metric == 20));
    assert!(
        routes
            .iter()
            .all(|r| r.admin_distance == ISIS_ADMIN_DISTANCE)
    );

    let nh_ips: Vec<IpAddr> = routes
        .iter()
        .filter_map(|r| match r.next_hop {
            RibNextHop::InterfaceAndIp { address, .. } => Some(address),
            _ => None,
        })
        .collect();
    assert!(nh_ips.contains(&ip4(198, 51, 100, 2)));
    assert!(nh_ips.contains(&ip4(198, 51, 100, 6)));
}

#[test]
fn isis_l1_topology_ipv6_redistribution_and_duplicate_system_id_guard() {
    let r1 = ios_isis(
        "r1",
        "",
        "49.0001.0000.0000.0001.00",
        "",
        "Lo0 2001:db8:1::1/128!; Gi0/0 -; Gi0/1 198.51.100.17/30~",
        " redistribute connected\ninterface Loopback1\n ip address 192.0.2.11 255.255.255.255\n",
    );
    let r2 = ios_isis(
        "r2",
        "",
        "49.0001.0000.0000.0002.00",
        "",
        "Lo0 2001:db8:2::2/128!; Gi0/0 -",
        "",
    );
    let r3 = ios_isis(
        "r3",
        "",
        "49.0001.0000.0000.0001.00",
        "",
        "Gi0/1 198.51.100.18/30~",
        "",
    );

    let mut l1 = Layer1Topology::new();
    for (ifn, peer) in [("GigabitEthernet0/0", "r2"), ("GigabitEthernet0/1", "r3")] {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("r1", ifn),
            NodeInterface::new(peer, ifn),
        ));
    }
    let snapshot = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, &r1))
        .with_device("r2", parse_device(Platform::CiscoIos, &r2))
        .with_device("r3", parse_device(Platform::CiscoIos, &r3))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);
    assert_eq!(dp.isis_adjacencies().len(), 2);
    assert!(
        dp.isis_adjacencies()
            .iter()
            .all(|a| a.node != "r3" && a.remote_node != "r3")
    );
    assert_rib_proto(&dp, "r2", "2001:db8:1::1/128", RouteProtocol::IsisL1);
    assert_rib_proto(&dp, "r2", "192.0.2.11/32", RouteProtocol::IsisL1);
}
