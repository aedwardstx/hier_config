//! End-to-end MPLS SR-MPLS, heterogeneous SRGB, SR-TE, and RFC 9855 TI-LFA fast-reroute
//! traceroute integration tests.

use std::net::Ipv4Addr;

use hier_config_core::Platform;
use hier_config_dataplane::{FlowDisposition, StartLocation, TraceHopStep, TracerouteEngine};

use crate::common::{dataplane_from_devices, hop_nodes, icmp_flow_v4, parse_device};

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
    assert_eq!(hop_nodes(&primary[0]), vec!["PE1", "P1", "PE2"]);

    let failed = vec![("PE1".to_string(), "GigabitEthernet0/0/0/0".to_string())];
    let frr = engine.trace_mpls(&start, flow, None, &failed, true);
    assert_eq!(frr.len(), 1);
    assert_eq!(frr[0].disposition, FlowDisposition::Accepted);
    assert_eq!(hop_nodes(&frr[0]), vec!["PE1", "N1", "N2", "PE2"]);
    assert!(frr[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::MplsFastRerouted {
            backup_iface,
            repair_labels,
            ..
        } if backup_iface == "GigabitEthernet0/0/0/1" && repair_labels.first() == Some(&20005)
    )));
}

#[test]
fn static_mpls_lsp_end_to_end_dataplane_and_traceroute() {
    use hier_config_forwarding::{mpls::MplsProtocol, mpls::NhlfeAction};
    use hier_config_ir::{
        IpPrefix, Ipv4Prefix, MplsConfig, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
        StaticMplsLsp,
    };
    use std::net::IpAddr;

    let mut r1 = NeutralConfig::new();
    r1.system.hostname = Some("R1".into());
    let mut r1_lo = NeutralInterface::new("Loopback0");
    r1_lo
        .l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 32).expect("v4"));
    r1.interfaces.insert("Loopback0".into(), r1_lo);
    let mut r1_g0 = NeutralInterface::new("GigabitEthernet0/0");
    r1_g0
        .l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 12, 1), 30).expect("v4"));
    r1.interfaces.insert("GigabitEthernet0/0".into(), r1_g0);
    *r1.mpls_mut() = MplsConfig {
        static_lsps: vec![StaticMplsLsp {
            fec: Some(IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 3), 32).expect("v4"),
            )),
            in_label: None,
            out_labels: vec![900],
            egress_interface: "GigabitEthernet0/0".into(),
            next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 12, 2))),
        }],
        ..MplsConfig::default()
    };

    let mut r2 = NeutralConfig::new();
    r2.system.hostname = Some("R2".into());
    let mut r2_g0 = NeutralInterface::new("GigabitEthernet0/0");
    r2_g0
        .l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 12, 2), 30).expect("v4"));
    r2.interfaces.insert("GigabitEthernet0/0".into(), r2_g0);
    let mut r2_g1 = NeutralInterface::new("GigabitEthernet0/1");
    r2_g1
        .l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 23, 1), 30).expect("v4"));
    r2.interfaces.insert("GigabitEthernet0/1".into(), r2_g1);
    *r2.mpls_mut() = MplsConfig {
        static_lsps: vec![StaticMplsLsp {
            fec: None,
            in_label: Some(900),
            out_labels: Vec::new(),
            egress_interface: "GigabitEthernet0/1".into(),
            next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 23, 2))),
        }],
        ..MplsConfig::default()
    };

    let mut r3 = NeutralConfig::new();
    r3.system.hostname = Some("R3".into());
    let mut r3_lo = NeutralInterface::new("Loopback0");
    r3_lo
        .l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 3), 32).expect("v4"));
    r3.interfaces.insert("Loopback0".into(), r3_lo);
    let mut r3_g0 = NeutralInterface::new("GigabitEthernet0/0");
    r3_g0
        .l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 23, 2), 30).expect("v4"));
    r3.interfaces.insert("GigabitEthernet0/0".into(), r3_g0);

    let dp = dataplane_from_devices([
        ("R1", NeutralDeviceConfig::from_model(r1)),
        ("R2", NeutralDeviceConfig::from_model(r2)),
        ("R3", NeutralDeviceConfig::from_model(r3)),
    ]);

    assert!(dp.mpls().is_active);
    let ftn = dp
        .mpls()
        .lookup_ftn(
            "R1",
            "default",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
            None,
        )
        .expect("R1 static FTN");
    assert_eq!(ftn.protocol, MplsProtocol::Static);
    assert!(matches!(
        &ftn.primary[0],
        NhlfeAction::Push { labels, .. } if labels == &vec![900]
    ));

    let engine = TracerouteEngine::new(&dp);
    let flow = icmp_flow_v4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 3));
    let traces = engine.trace_mpls(
        &StartLocation::node_vrf("R1", "default"),
        flow,
        None,
        &[],
        false,
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(hop_nodes(&traces[0]), vec!["R1", "R2", "R3"]);
}
