//! End-to-end SRv6 uSID (`F3216`), RFC 9252 BGP L3VPN (`uDT46`), and RFC 9855 SRv6 TI-LFA
//! fast-reroute cutover traceroute integration tests.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, StartLocation, TcpFlags, TraceHopStep, TracerouteEngine,
};
use hier_config_topology::NetworkSnapshot;

fn parse_xr(raw: &str) -> hier_config_ir::NeutralDeviceConfig {
    let tree = Tree::from_str(Platform::CiscoXr, raw).expect("parse xr");
    lower_tree(&tree).expect("lower xr")
}

#[test]
fn ios_xr_srv6_usid_l3vpn_and_tilfa_cutover_traceroute() {
    // 4-router SRv6 uSID F3216 diamond:
    //   PE1 (fc00:0:1::/48) --10-- P1 (fc00:0:2::/48) --10-- PE2 (fc00:0:3::/48, VRF CUST_A 192.168.20.1/32)
    //    |                                                    |
    //   50                                                   50
    //    +------------------- P2 (fc00:0:4::/48) -------------+
    let pe1 = parse_xr(
        "\
hostname PE1
vrf CUST_A
interface Loopback0
 ipv6 address fc00:0:1::1/128
interface Loopback10
 vrf CUST_A
 ipv4 address 192.168.10.1 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv6 address 2001:db8:12::1/64
interface GigabitEthernet0/0/0/1
 ipv6 address 2001:db8:14::1/64
segment-routing
 srv6
  encapsulation
   source-address fc00:0:1::1
  formats
   format usid-f3216
  locators
   locator MAIN
    micro-segment behavior unode psp-usd
    prefix fc00:0:1::/48
router isis CORE
 net 49.0001.0010.0000.0001.00
 address-family ipv6 unicast
  metric-style wide
  segment-routing srv6
   locator MAIN
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
   fast-reroute per-prefix
   fast-reroute per-prefix ti-lfa
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 50
router bgp 65000
 bgp router-id 10.0.0.1
 vrf CUST_A
  address-family ipv4 unicast
   segment-routing srv6
    locator MAIN
    alloc mode per-vrf
",
    );
    let p1 = parse_xr(
        "\
hostname P1
interface Loopback0
 ipv6 address fc00:0:2::1/128
interface GigabitEthernet0/0/0/0
 ipv6 address 2001:db8:12::2/64
interface GigabitEthernet0/0/0/1
 ipv6 address 2001:db8:23::1/64
segment-routing
 srv6
  encapsulation
   source-address fc00:0:2::1
  locators
   locator MAIN
    micro-segment behavior unode psp-usd
    prefix fc00:0:2::/48
router isis CORE
 net 49.0001.0010.0000.0002.00
 address-family ipv6 unicast
  metric-style wide
  segment-routing srv6
   locator MAIN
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
vrf CUST_A
interface Loopback0
 ipv6 address fc00:0:3::1/128
interface Loopback10
 vrf CUST_A
 ipv4 address 192.168.20.1 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv6 address 2001:db8:23::2/64
interface GigabitEthernet0/0/0/1
 ipv6 address 2001:db8:34::2/64
segment-routing
 srv6
  encapsulation
   source-address fc00:0:3::1
  locators
   locator MAIN
    micro-segment behavior unode psp-usd
    prefix fc00:0:3::/48
router isis CORE
 net 49.0001.0010.0000.0003.00
 address-family ipv6 unicast
  metric-style wide
  segment-routing srv6
   locator MAIN
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 50
router bgp 65000
 bgp router-id 10.0.0.3
 vrf CUST_A
  address-family ipv4 unicast
   segment-routing srv6
    locator MAIN
    alloc mode per-vrf
",
    );
    let p2 = parse_xr(
        "\
hostname P2
interface Loopback0
 ipv6 address fc00:0:4::1/128
interface GigabitEthernet0/0/0/0
 ipv6 address 2001:db8:14::2/64
interface GigabitEthernet0/0/0/1
 ipv6 address 2001:db8:34::1/64
segment-routing
 srv6
  encapsulation
   source-address fc00:0:4::1
  locators
   locator MAIN
    micro-segment behavior unode psp-usd
    prefix fc00:0:4::/48
router isis CORE
 net 49.0001.0010.0000.0004.00
 address-family ipv6 unicast
  metric-style wide
  segment-routing srv6
   locator MAIN
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 50
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric 50
",
    );

    let mut snap = NetworkSnapshot::new();
    snap.insert_devices([
        ("PE1".into(), pe1),
        ("P1".into(), p1),
        ("PE2".into(), pe2),
        ("P2".into(), p2),
    ]);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.srv6().is_active);
    assert!(!dp.srv6().ti_lfa_backups.is_empty());

    let engine = TracerouteEngine::new(&dp);
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 20, 1)),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    };
    let start = StartLocation::node_vrf("PE1", "CUST_A");

    // 1. Steady-state IPv4 L3VPN over IPv6-only SRv6 core:
    //    PE1 (H.Encaps.Red -> fc00:0:3:e001::) -> P1 (native IPv6) -> PE2 (uDT46 decapsulate -> Accepted!)
    let primary = engine.trace_srv6(&start, flow, None, &[], false);
    assert_eq!(primary.len(), 1);
    assert_eq!(primary[0].disposition, FlowDisposition::Accepted);
    let nodes: Vec<&str> = primary[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(nodes, vec!["PE1", "P1", "PE2"]);
    assert!(primary[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Srv6Encapsulated { behavior, .. } if behavior == "H.Encaps.Red"
    )));
    assert!(primary[0].hops[2].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Srv6Decapsulated { vrf, .. } if vrf == "CUST_A"
    )));

    // 2. Link failure on PE1 Gi0/0/0/0 with SRv6 TI-LFA fast-reroute:
    //    PE1 invokes SRv6 TI-LFA -> P2 -> PE2 (uDT46 decapsulate -> Accepted)!
    let failed = vec![("PE1".to_string(), "GigabitEthernet0/0/0/0".to_string())];
    let frr = engine.trace_srv6(&start, flow, None, &failed, true);
    assert_eq!(frr.len(), 1);
    assert_eq!(frr[0].disposition, FlowDisposition::Accepted);
    let mut frr_nodes: Vec<&str> = frr[0].hops.iter().map(|h| h.node.as_str()).collect();
    frr_nodes.dedup();
    assert_eq!(frr_nodes, vec!["PE1", "P2", "PE2"]);
    assert!(frr[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Srv6FastRerouted { backup_iface, .. } if backup_iface == "GigabitEthernet0/0/0/1"
    )));
}
