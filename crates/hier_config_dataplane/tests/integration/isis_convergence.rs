//! Integration tests for IS-IS L1/L2 adjacency discovery, SPF convergence,
//! multi-vendor (Cisco IOS, Arista EOS, Juniper Junos) topologies, L1 area
//! isolation, L2 backbone transit, L1-over-L2 preference, cumulative metric,
//! and ECMP tie-breaking.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_core::Platform;
use hier_config_dataplane::{
    Dataplane, FlowDisposition, ISIS_ADMIN_DISTANCE, RibNextHop, RouteProtocol, StartLocation,
    TracerouteEngine,
};
use hier_config_ir::{DEFAULT_VRF, IsisLevel};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{dataplane_from_devices, icmp_flow_v4, ip_pfx, ip4, parse_device};

#[test]
fn multi_vendor_ios_eos_junos_l2_backbone_transit_and_l1_to_l2_leaking() {
    let r1 = "\
hostname r1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip router isis CORE
 isis passive
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-1
";
    let r2 = "\
hostname r2
interface Loopback0
 ip address 192.0.2.2/32
 isis enable CORE
 isis passive
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
 isis enable CORE
 isis network point-to-point
 isis metric 10
interface Ethernet2
 no switchport
 ip address 198.51.100.5/30
 isis enable CORE
 isis network point-to-point
 isis metric 15
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-1-2
";
    let r3 = "\
set system host-name r3
set interfaces lo0 unit 0 family inet address 192.0.2.3/32
set interfaces lo0 unit 0 family iso address 49.0002.0000.0000.0003.00
set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.6/30
set interfaces ge-0/0/0 unit 0 family iso
set protocols isis level 1 disable
set protocols isis interface lo0.0 passive
set protocols isis interface ge-0/0/0.0 point-to-point
set protocols isis interface ge-0/0/0.0 level 2 metric 20
";

    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::CiscoIos, r1)),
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

    let r3_to_r1 = dp
        .vrf_rib("r3", DEFAULT_VRF)
        .expect("r3 rib")
        .routes_for_prefix(ip_pfx("192.0.2.1/32"))
        .expect("r3 route to r1");
    assert_eq!(r3_to_r1.len(), 1);
    assert_eq!(r3_to_r1[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(r3_to_r1[0].admin_distance, ISIS_ADMIN_DISTANCE);
    assert_eq!(r3_to_r1[0].metric, 30);

    assert!(
        dp.vrf_rib("r1", DEFAULT_VRF)
            .expect("r1 rib")
            .routes_for_prefix(ip_pfx("192.0.2.3/32"))
            .is_none()
    );

    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("r3", DEFAULT_VRF),
        icmp_flow_v4(Ipv4Addr::new(192, 0, 2, 3), Ipv4Addr::new(192, 0, 2, 1)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hops: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(hops, vec!["r3", "r2", "r1"]);
}

#[test]
fn isis_l1_area_isolation_blocks_different_areas() {
    let l1_node = |idx| {
        format!(
            "\
hostname r{idx}
interface Loopback0
 ip address 192.0.2.{idx} 255.255.255.255
 ip router isis
 isis passive
interface GigabitEthernet0/0
 ip address 198.51.100.{idx} 255.255.255.252
 ip router isis
router isis
 net 49.000{idx}.0000.0000.000{idx}.00
 is-type level-1
"
        )
    };
    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::CiscoIos, &l1_node(1))),
        ("r2", parse_device(Platform::CiscoIos, &l1_node(2))),
    ]);
    assert_eq!(dp.isis_adjacencies(), []);
    assert!(
        dp.vrf_rib("r1", DEFAULT_VRF)
            .expect("r1 rib")
            .routes_for_prefix(ip_pfx("192.0.2.2/32"))
            .is_none()
    );
}

#[test]
fn isis_l1_preferred_over_l2_even_with_higher_metric() {
    let l12_node = |idx, lo, ip0, ip1| {
        format!(
            "\
hostname r{idx}
{lo}interface GigabitEthernet0/0
 ip address {ip0} 255.255.255.252
 ip router isis
 isis circuit-type level-1
 isis metric 50 level-1
interface GigabitEthernet0/1
 ip address {ip1} 255.255.255.252
 ip router isis
 isis circuit-type level-2-only
 isis metric 5 level-2
router isis
 net 49.0001.0000.0000.000{idx}.00
 is-type level-1-2
"
        )
    };
    let lo2 = "interface Loopback0\n ip address 192.0.2.2 255.255.255.255\n ip router isis\n isis passive\n";
    let dp = dataplane_from_devices([
        (
            "r1",
            parse_device(
                Platform::CiscoIos,
                &l12_node(1, "", "198.51.100.1", "198.51.100.5"),
            ),
        ),
        (
            "r2",
            parse_device(
                Platform::CiscoIos,
                &l12_node(2, lo2, "198.51.100.2", "198.51.100.6"),
            ),
        ),
    ]);
    let routes = dp
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1 rib")
        .routes_for_prefix(ip_pfx("192.0.2.2/32"))
        .expect("route to r2 loopback");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::IsisL1);
    assert_eq!(routes[0].metric, 50);
}

#[test]
fn isis_ecmp_and_static_redistribution() {
    let eos_isis = |idx, e1, e2, extra| {
        format!(
            "\
hostname r{idx}
interface Ethernet1
 no switchport
 ip address {e1}/30
 isis enable CORE
 isis metric 10
interface Ethernet2
 no switchport
 ip address {e2}/30
 isis enable CORE
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.000{idx}.00
 is-type level-2
{extra}"
        )
    };
    let dp = dataplane_from_devices([
        (
            "r1",
            parse_device(
                Platform::AristaEos,
                &eos_isis(1, "198.51.100.1", "198.51.100.5", ""),
            ),
        ),
        (
            "r2",
            parse_device(
                Platform::AristaEos,
                &eos_isis(2, "198.51.100.2", "198.51.100.9", ""),
            ),
        ),
        (
            "r3",
            parse_device(
                Platform::AristaEos,
                &eos_isis(3, "198.51.100.6", "198.51.100.13", ""),
            ),
        ),
        (
            "r4",
            parse_device(
                Platform::AristaEos,
                &eos_isis(
                    4,
                    "198.51.100.10",
                    "198.51.100.14",
                    " redistribute static\nip route 203.0.113.0/24 Null0\n",
                ),
            ),
        ),
    ]);
    assert!(dp.report().converged);

    let routes = dp
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1 rib")
        .routes_for_prefix(ip_pfx("203.0.113.0/24"))
        .expect("ecmp routes");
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
    let r1 = "\
hostname r1
interface Loopback0
 ipv6 address 2001:db8:1::1/128
 ip router isis
 isis passive
interface Loopback1
 ip address 192.0.2.11 255.255.255.255
interface GigabitEthernet0/0
 ip router isis
 isis network point-to-point
interface GigabitEthernet0/1
 ip address 198.51.100.17 255.255.255.252
 ip router isis
router isis
 net 49.0001.0000.0000.0001.00
 redistribute connected
";
    let r2 = "\
hostname r2
interface Loopback0
 ipv6 address 2001:db8:2::2/128
 ip router isis
 isis passive
interface GigabitEthernet0/0
 ip router isis
 isis network point-to-point
router isis
 net 49.0001.0000.0000.0002.00
";
    let r3 = "\
hostname r3
interface GigabitEthernet0/1
 ip address 198.51.100.18 255.255.255.252
 ip router isis
router isis
 net 49.0001.0000.0000.0001.00
";

    let mut l1 = Layer1Topology::new();
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "GigabitEthernet0/0"),
        NodeInterface::new("r2", "GigabitEthernet0/0"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("r1", "GigabitEthernet0/1"),
        NodeInterface::new("r3", "GigabitEthernet0/1"),
    ));

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("r2", parse_device(Platform::CiscoIos, r2))
        .with_device("r3", parse_device(Platform::CiscoIos, r3))
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);
    assert_eq!(dp.isis_adjacencies().len(), 2);
    assert!(
        dp.isis_adjacencies()
            .iter()
            .all(|a| a.node != "r3" && a.remote_node != "r3")
    );

    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    assert_eq!(
        r2_rib
            .routes_for_prefix(ip_pfx("2001:db8:1::1/128"))
            .expect("v6")[0]
            .protocol,
        RouteProtocol::IsisL1
    );
    assert_eq!(
        r2_rib
            .routes_for_prefix(ip_pfx("192.0.2.11/32"))
            .expect("v4")[0]
            .protocol,
        RouteProtocol::IsisL1
    );
}
