//! End-to-end MPLS SR-MPLS, heterogeneous SRGB, SR-TE, and RFC 9855 TI-LFA fast-reroute
//! traceroute integration tests.

use std::net::Ipv4Addr;

use hier_config_core::Platform;
use hier_config_dataplane::{FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine};

use crate::common::{dataplane_from_devices, icmp_flow_v4, parse_device};

#[allow(clippy::too_many_arguments)]
fn sr_mpls_xr_node(
    name: &str,
    idx: u8,
    g0: &str,
    g1: &str,
    srgb_lo: u32,
    m1: u32,
    ti_lfa_g0: bool,
) -> hier_config_ir::NeutralDeviceConfig {
    let te = if ti_lfa_g0 {
        " traffic-eng\n  maximum-sid-depth 6\n"
    } else {
        ""
    };
    let frr = if ti_lfa_g0 {
        "   fast-reroute per-prefix\n   fast-reroute per-prefix ti-lfa\n"
    } else {
        ""
    };
    let raw = format!(
        "\
hostname {name}
interface Loopback0
 ipv4 address 10.0.0.{idx} 255.255.255.255
interface GigabitEthernet0/0/0/0
 ipv4 address {g0} 255.255.255.252
interface GigabitEthernet0/0/0/1
 ipv4 address {g1} 255.255.255.252
segment-routing
 global-block {srgb_lo} {}
{te}router isis CORE
 net 49.0001.0010.0000.000{idx}.00
 address-family ipv4 unicast
  metric-style wide
  segment-routing mpls
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index {idx}
 interface GigabitEthernet0/0/0/0
  point-to-point
  address-family ipv4 unicast
   metric 10
{frr} interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric {m1}
",
        srgb_lo + 7999
    );
    parse_device(Platform::CiscoXr, &raw)
}

#[test]
fn ios_xr_sr_mpls_heterogeneous_srgb_and_tilfa_cutover_traceroute() {
    let dp = dataplane_from_devices([
        (
            "PE1",
            sr_mpls_xr_node("PE1", 1, "10.1.12.1", "10.1.14.1", 16000, 10, true),
        ),
        (
            "P1",
            sr_mpls_xr_node("P1", 2, "10.1.12.2", "10.1.23.1", 16000, 10, false),
        ),
        (
            "PE2",
            sr_mpls_xr_node("PE2", 3, "10.1.23.2", "10.1.35.2", 16000, 100, false),
        ),
        (
            "N1",
            sr_mpls_xr_node("N1", 4, "10.1.14.2", "10.1.45.1", 20000, 10, false),
        ),
        (
            "N2",
            sr_mpls_xr_node("N2", 5, "10.1.45.2", "10.1.35.1", 30000, 100, false),
        ),
    ]);
    assert!(dp.mpls().is_active);

    let engine = TracerouteEngine::new(&dp);
    let flow = icmp_flow_v4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 3));
    let start = StartLocation::node_vrf("PE1", "default");

    let primary = engine.trace_mpls(&start, flow, None, &[], false);
    assert_eq!(primary.len(), 1);
    assert_eq!(primary[0].disposition, FlowDisposition::Accepted);
    let nodes: Vec<&str> = primary[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(nodes, vec!["PE1", "P1", "PE2"]);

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
