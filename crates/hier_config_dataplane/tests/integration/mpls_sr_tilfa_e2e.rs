//! End-to-end MPLS SR-MPLS, heterogeneous SRGB, SR-TE, and RFC 9855 TI-LFA fast-reroute
//! traceroute integration tests.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine,
};
use hier_config_topology::NetworkSnapshot;

fn parse_xr(raw: &str) -> hier_config_ir::NeutralDeviceConfig {
    let tree = Tree::from_str(Platform::CiscoXr, raw).expect("parse xr");
    lower_tree(&tree).expect("lower xr")
}

#[test]
fn ios_xr_sr_mpls_heterogeneous_srgb_and_tilfa_cutover_traceroute() {
    // Asymmetric 5-router IOS-XR SR-MPLS ring:
    //   PE1 (10.0.0.1, SRGB 16000) --10-- P1 (10.0.0.2, SRGB 16000) --10-- PE2 (10.0.0.3, SRGB 16000)
    //    |                                                                   |
    //   10                                                                 100
    //    |                                                                   |
    //   N1 (10.0.0.4, SRGB 20000) ------------10------------ N2 (10.0.0.5, SRGB 30000)
    let pe1 = parse_xr(
        "\
hostname PE1
interface Loopback0
 ipv4 address 10.0.0.1 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address 10.1.12.1 255.255.255.252
interface GigabitEthernet0/0/0/1
 ipv4 address 10.1.14.1 255.255.255.252
segment-routing
 global-block 16000 23999
 traffic-eng
  maximum-sid-depth 6
router isis CORE
 net 49.0001.0010.0000.0001.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 1
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
   fast-reroute per-prefix
   fast-reroute per-prefix ti-lfa
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 10
",
    );
    let p1 = parse_xr(
        "\
hostname P1
interface Loopback0
 ipv4 address 10.0.0.2 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address 10.1.12.2 255.255.255.252
interface GigabitEthernet0/0/0/1
 ipv4 address 10.1.23.1 255.255.255.252
segment-routing
 global-block 16000 23999
router isis CORE
 net 49.0001.0010.0000.0002.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 2
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 10
",
    );
    let pe2 = parse_xr(
        "\
hostname PE2
interface Loopback0
 ipv4 address 10.0.0.3 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address 10.1.23.2 255.255.255.252
interface GigabitEthernet0/0/0/1
 ipv4 address 10.1.35.2 255.255.255.252
segment-routing
 global-block 16000 23999
router isis CORE
 net 49.0001.0010.0000.0003.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 3
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 100
",
    );
    let n1 = parse_xr(
        "\
hostname N1
interface Loopback0
 ipv4 address 10.0.0.4 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address 10.1.14.2 255.255.255.252
interface GigabitEthernet0/0/0/1
 ipv4 address 10.1.45.1 255.255.255.252
segment-routing
 global-block 20000 27999
router isis CORE
 net 49.0001.0010.0000.0004.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 4
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 10
",
    );
    let n2 = parse_xr(
        "\
hostname N2
interface Loopback0
 ipv4 address 10.0.0.5 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address 10.1.45.2 255.255.255.252
interface GigabitEthernet0/0/0/1
 ipv4 address 10.1.35.1 255.255.255.252
segment-routing
 global-block 30000 37999
router isis CORE
 net 49.0001.0010.0000.0005.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 5
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 100
",
    );

    let mut snap = NetworkSnapshot::new();
    snap.insert_devices([
        ("PE1".into(), pe1),
        ("P1".into(), p1),
        ("PE2".into(), pe2),
        ("N1".into(), n1),
        ("N2".into(), n2),
    ]);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.mpls().is_active);

    let engine = TracerouteEngine::new(&dp);
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: hier_config_dataplane::TcpFlags::default(),
    };
    let start = StartLocation::node_vrf("PE1", "default");

    // 1. Steady-state primary SR-MPLS path: PE1 (push 16003) -> P1 (PHP pop) -> PE2 (Accepted).
    let primary = engine.trace_mpls(&start, flow, None, &[], false);
    assert_eq!(primary.len(), 1);
    assert_eq!(primary[0].disposition, FlowDisposition::Accepted);
    let nodes: Vec<&str> = primary[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(nodes, vec!["PE1", "P1", "PE2"]);

    // 2. Link failure on PE1 Gi0/0/0/0 with TI-LFA fast-reroute:
    //    PE1 invokes 2-SID TI-LFA repair (20005 + Adj-SID(N2->PE2)) -> N1 -> N2 -> PE2 (Accepted)!
    let failed = vec![("PE1".to_string(), "GigabitEthernet0/0/0/0".to_string())];
    let frr = engine.trace_mpls(&start, flow, None, &failed, true);
    assert_eq!(frr.len(), 1);
    assert_eq!(frr[0].disposition, FlowDisposition::Accepted);
    let frr_nodes: Vec<&str> = frr[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(frr_nodes, vec!["PE1", "N1", "N2", "PE2"]);
    assert!(frr[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::MplsFastRerouted {
            backup_iface,
            repair_labels,
            ..
        } if backup_iface == "GigabitEthernet0/0/0/1" && repair_labels.first() == Some(&20005)
    )));
}
