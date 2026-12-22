//! End-to-end `SRv6` uSID (`F3216`), RFC 9252 BGP L3VPN (`uDT46`), and RFC 9855 `SRv6` TI-LFA
//! fast-reroute cutover traceroute integration tests.

use std::net::Ipv4Addr;

use hier_config_core::Platform;
use hier_config_dataplane::{FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine};

use crate::common::{dataplane_from_devices, icmp_flow_v4, parse_device};

#[allow(clippy::too_many_arguments)]
fn srv6_xr_node(
    name: &str,
    idx: u8,
    g0: &str,
    g1: &str,
    m0: u32,
    m1: u32,
    vrf_lo_ip: Option<&str>,
    ti_lfa_g0: bool,
    with_format: bool,
) -> hier_config_ir::NeutralDeviceConfig {
    let vrf_hdr = if vrf_lo_ip.is_some() {
        "vrf CUST_A\n"
    } else {
        ""
    };
    let vrf_lo = vrf_lo_ip.map_or(String::new(), |ip| {
        format!("interface Loopback10\n vrf CUST_A\n ipv4 address {ip} 255.255.255.255\n")
    });
    let fmt = if with_format {
        "  formats\n   format usid-f3216\n"
    } else {
        ""
    };
    let frr = if ti_lfa_g0 {
        "   fast-reroute per-prefix\n   fast-reroute per-prefix ti-lfa\n"
    } else {
        ""
    };
    let bgp = if vrf_lo_ip.is_some() {
        format!(
            "router bgp 65000\n bgp router-id 10.0.0.{idx}\n vrf CUST_A\n  address-family ipv4 unicast\n   segment-routing srv6\n    locator MAIN\n    alloc mode per-vrf\n"
        )
    } else {
        String::new()
    };
    let raw = format!(
        "hostname {name}\n{vrf_hdr}interface Loopback0\n ipv6 address fc00:0:{idx}::1/128\n\
         {vrf_lo}interface GigabitEthernet0/0/0/0\n ipv6 address {g0}\n\
         interface GigabitEthernet0/0/0/1\n ipv6 address {g1}\n\
         segment-routing\n srv6\n  encapsulation\n   source-address fc00:0:{idx}::1\n\
         {fmt}  locators\n   locator MAIN\n    micro-segment behavior unode psp-usd\n    prefix fc00:0:{idx}::/48\n\
         router isis CORE\n net 49.0001.0010.0000.000{idx}.00\n address-family ipv6 unicast\n  metric-style wide\n  segment-routing srv6\n   locator MAIN\n\
         \x20interface GigabitEthernet0/0/0/0\n  point-to-point\n  address-family ipv4 unicast\n   metric {m0}\n\
         {frr} interface GigabitEthernet0/0/0/1\n  point-to-point\n  address-family ipv4 unicast\n   metric {m1}\n{bgp}"
    );
    parse_device(Platform::CiscoXr, &raw)
}

#[test]
fn ios_xr_srv6_usid_l3vpn_and_tilfa_cutover_traceroute() {
    let dp = dataplane_from_devices([
        (
            "PE1",
            srv6_xr_node(
                "PE1",
                1,
                "2001:db8:12::1/64",
                "2001:db8:14::1/64",
                10,
                50,
                Some("192.168.10.1"),
                true,
                true,
            ),
        ),
        (
            "P1",
            srv6_xr_node(
                "P1",
                2,
                "2001:db8:12::2/64",
                "2001:db8:23::1/64",
                10,
                10,
                None,
                false,
                false,
            ),
        ),
        (
            "PE2",
            srv6_xr_node(
                "PE2",
                3,
                "2001:db8:23::2/64",
                "2001:db8:34::2/64",
                10,
                50,
                Some("192.168.20.1"),
                false,
                false,
            ),
        ),
        (
            "P2",
            srv6_xr_node(
                "P2",
                4,
                "2001:db8:14::2/64",
                "2001:db8:34::1/64",
                50,
                50,
                None,
                false,
                false,
            ),
        ),
    ]);
    assert!(dp.srv6().is_active);
    assert_ne!(dp.srv6().ti_lfa_backups, Vec::new());

    let engine = TracerouteEngine::new(&dp);
    let flow = icmp_flow_v4(
        Ipv4Addr::new(192, 168, 10, 1),
        Ipv4Addr::new(192, 168, 20, 1),
    );
    let start = StartLocation::node_vrf("PE1", "CUST_A");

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

#[test]
fn ios_xr_srv6_ecmp_locator_and_headend_next_hops_e2e() {
    // Symmetric diamond (all metrics = 10) produces 2 deterministic ECMP next-hops on PE1!
    let dp = dataplane_from_devices([
        (
            "PE1",
            srv6_xr_node(
                "PE1",
                1,
                "2001:db8:12::1/64",
                "2001:db8:14::1/64",
                10,
                10,
                Some("192.168.10.1"),
                false,
                true,
            ),
        ),
        (
            "P1",
            srv6_xr_node(
                "P1",
                2,
                "2001:db8:12::2/64",
                "2001:db8:23::1/64",
                10,
                10,
                None,
                false,
                false,
            ),
        ),
        (
            "PE2",
            srv6_xr_node(
                "PE2",
                3,
                "2001:db8:23::2/64",
                "2001:db8:34::2/64",
                10,
                10,
                Some("192.168.20.1"),
                false,
                false,
            ),
        ),
        (
            "P2",
            srv6_xr_node(
                "P2",
                4,
                "2001:db8:14::2/64",
                "2001:db8:34::1/64",
                10,
                10,
                None,
                false,
                false,
            ),
        ),
    ]);

    let loc_route = dp
        .srv6()
        .lookup_locator_route("PE1", "fc00:0:3::".parse().expect("v6"))
        .expect("PE1 locator route for PE2");
    assert_eq!(loc_route.next_hops.len(), 2);
    assert_eq!(loc_route.egress_iface, loc_route.next_hops[0].egress_iface);
    assert_eq!(
        loc_route.next_hop_node,
        loc_route.next_hops[0].next_hop_node
    );

    let headend = dp
        .srv6()
        .lookup_headend(
            "PE1",
            "CUST_A",
            std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 20, 1)),
            None,
        )
        .expect("PE1 CUST_A headend");
    assert_eq!(headend.next_hops.len(), 2);
    assert_eq!(headend.first_hop_iface, headend.next_hops[0].egress_iface);
    assert_eq!(headend.first_hop_node, headend.next_hops[0].next_hop_node);
}
