//! Integration tests for IS-IS L1/L2 adjacency discovery, SPF convergence,
//! multi-vendor (Cisco IOS, Arista EOS, Juniper Junos) topologies, L1 area
//! isolation, L2 backbone transit, L1-over-L2 preference, cumulative metric,
//! and ECMP tie-breaking.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, ISIS_ADMIN_DISTANCE, RouteProtocol, StartLocation, TcpFlags,
    TracerouteEngine,
};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, IsisLevel, NeutralDeviceConfig};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

#[test]
#[allow(clippy::too_many_lines)]
fn multi_vendor_ios_eos_junos_l2_backbone_transit_and_l1_to_l2_leaking() {
    // Topology:
    //   r1 (Cisco IOS, Area 49.0001, L1-only)
    //     -- 198.51.100.0/30 (L1) --
    //   r2 (Arista EOS, Area 49.0001, L1/L2 border)
    //     -- 198.51.100.4/30 (L2 across areas) --
    //   r3 (Juniper Junos, Area 49.0002, L2-only)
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

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_device("r3", parse_device(Platform::JuniperJunos, r3));

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    // Adjacencies: r1<->r2 (L1), r2<->r3 (L2)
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

    // r3 (Area 49.0002, L2) learns r1's loopback (Area 49.0001, L1) via r2 L1->L2 leaking!
    let r1_lo: IpPrefix = "192.0.2.1/32".parse().expect("prefix");
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    let r3_to_r1 = r3_rib.routes_for_prefix(r1_lo).expect("r3 route to r1");
    assert_eq!(r3_to_r1.len(), 1);
    assert_eq!(r3_to_r1[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(r3_to_r1[0].admin_distance, ISIS_ADMIN_DISTANCE);
    assert_eq!(r3_to_r1[0].metric, 30); // r2->r1 (10) + r3->r2 (20)

    // r1 (L1-only) does NOT receive r3's L2 loopback (strict L1 area isolation!)
    let r3_lo: IpPrefix = "192.0.2.3/32".parse().expect("prefix");
    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    assert!(r1_rib.routes_for_prefix(r3_lo).is_none());

    // Traceroute from r3 to r1's loopback succeeds across Junos -> EOS -> IOS!
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let traces =
        TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("r3", DEFAULT_VRF), flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hops: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(hops, vec!["r3", "r2", "r1"]);
}

#[test]
fn isis_l1_area_isolation_blocks_different_areas() {
    let r1 = "\
hostname r1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip router isis
 isis passive
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip router isis
router isis
 net 49.0001.0000.0000.0001.00
 is-type level-1
";

    let r2 = "\
hostname r2
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
 ip router isis
 isis passive
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip router isis
router isis
 net 49.0002.0000.0000.0002.00
 is-type level-1
";

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("r2", parse_device(Platform::CiscoIos, r2));

    let dp = Dataplane::from_snapshot(&snapshot);
    assert_eq!(dp.isis_adjacencies(), []);

    let r2_lo: IpPrefix = "192.0.2.2/32".parse().expect("prefix");
    assert!(
        dp.vrf_rib("r1", DEFAULT_VRF)
            .expect("r1 rib")
            .routes_for_prefix(r2_lo)
            .is_none()
    );
}

#[test]
fn isis_l1_preferred_over_l2_even_with_higher_metric() {
    // r1 and r2 are both L1/L2 in Area 49.0001 with two links:
    //   - Gi0/0: L1-only, metric 50
    //   - Gi0/1: L2-only, metric 5
    // r1 must prefer the L1 route (metric 50) over the L2 route (metric 5)!
    let r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip router isis
 isis circuit-type level-1
 isis metric 50 level-1
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 ip router isis
 isis circuit-type level-2-only
 isis metric 5 level-2
router isis
 net 49.0001.0000.0000.0001.00
 is-type level-1-2
";

    let r2 = "\
hostname r2
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
 ip router isis
 isis passive
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip router isis
 isis circuit-type level-1
 isis metric 50 level-1
interface GigabitEthernet0/1
 ip address 198.51.100.6 255.255.255.252
 ip router isis
 isis circuit-type level-2-only
 isis metric 5 level-2
router isis
 net 49.0001.0000.0000.0002.00
 is-type level-1-2
";

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::CiscoIos, r1))
        .with_device("r2", parse_device(Platform::CiscoIos, r2));

    let dp = Dataplane::from_snapshot(&snapshot);
    let target: IpPrefix = "192.0.2.2/32".parse().expect("prefix");
    let routes = dp
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1 rib")
        .routes_for_prefix(target)
        .expect("route to r2 loopback");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::IsisL1);
    assert_eq!(routes[0].metric, 50);
}

#[test]
fn isis_ecmp_and_static_redistribution() {
    // Diamond topology: r1 --(metric 10)-- r2 --(metric 10)-- r4
    //                   r1 --(metric 10)-- r3 --(metric 10)-- r4
    // r4 redistributes static 203.0.113.0/24 into IS-IS -> r1 gets 2 ECMP next-hops at metric 20.
    let r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 198.51.100.1/30
 isis enable CORE
 isis metric 10
interface Ethernet2
 no switchport
 ip address 198.51.100.5/30
 isis enable CORE
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-2
";

    let r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ip address 198.51.100.2/30
 isis enable CORE
 isis metric 10
interface Ethernet2
 no switchport
 ip address 198.51.100.9/30
 isis enable CORE
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-2
";

    let r3 = "\
hostname r3
interface Ethernet1
 no switchport
 ip address 198.51.100.6/30
 isis enable CORE
 isis metric 10
interface Ethernet2
 no switchport
 ip address 198.51.100.13/30
 isis enable CORE
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.0003.00
 is-type level-2
";

    let r4 = "\
hostname r4
interface Ethernet1
 no switchport
 ip address 198.51.100.10/30
 isis enable CORE
 isis metric 10
interface Ethernet2
 no switchport
 ip address 198.51.100.14/30
 isis enable CORE
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.0004.00
 is-type level-2
 redistribute static
ip route 203.0.113.0/24 Null0
";

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", parse_device(Platform::AristaEos, r1))
        .with_device("r2", parse_device(Platform::AristaEos, r2))
        .with_device("r3", parse_device(Platform::AristaEos, r3))
        .with_device("r4", parse_device(Platform::AristaEos, r4));

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    let ext: IpPrefix = "203.0.113.0/24".parse().expect("prefix");
    let routes = dp
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1 rib")
        .routes_for_prefix(ext)
        .expect("ecmp routes");
    assert_eq!(routes.len(), 2);
    assert!(routes.iter().all(|r| r.protocol == RouteProtocol::IsisL2));
    assert!(routes.iter().all(|r| r.metric == 20));
    assert!(
        routes
            .iter()
            .all(|r| r.admin_distance == ISIS_ADMIN_DISTANCE)
    );

    // Verify both next-hop IPs are present
    let nh_ips: Vec<IpAddr> = routes
        .iter()
        .filter_map(|r| match r.next_hop {
            hier_config_dataplane::RibNextHop::InterfaceAndIp { address, .. } => Some(address),
            _ => None,
        })
        .collect();
    assert!(nh_ips.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))));
    assert!(nh_ips.contains(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6))));
}

#[test]
fn isis_l1_topology_ipv6_redistribution_and_duplicate_system_id_guard() {
    // Explicit L1 link between r1 and r2 with IPv6 loopbacks + connected redistribution;
    // r3 has duplicate system_id with r1 and must NOT form adjacency.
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

    // Only r1 <-> r2 forms adjacency (r3 has duplicate system_id 0000.0000.0001).
    assert_eq!(dp.isis_adjacencies().len(), 2);
    assert!(
        dp.isis_adjacencies()
            .iter()
            .all(|a| a.node != "r3" && a.remote_node != "r3")
    );

    // r2 learns r1's IPv6 loopback and redistributed Loopback1 via unnumbered L1 link!
    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    let v6_lo: IpPrefix = "2001:db8:1::1/128".parse().expect("v6");
    let v4_redist: IpPrefix = "192.0.2.11/32".parse().expect("v4");
    assert_eq!(
        r2_rib.routes_for_prefix(v6_lo).expect("v6 route")[0].protocol,
        RouteProtocol::IsisL1
    );
    assert_eq!(
        r2_rib.routes_for_prefix(v4_redist).expect("v4 redist")[0].protocol,
        RouteProtocol::IsisL1
    );
}
