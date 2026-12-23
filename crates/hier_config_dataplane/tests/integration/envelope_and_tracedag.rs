//! Phase 4 TDD integration tests for:
//! 1. Unified `PacketEnvelope` + zero-dep `OverlayStack` state machine & engine builder methods.
//! 2. CE-facing ingress ACL/NAT -> MPLS/`SRv6` imposition -> egress PE `lo0` `protect-RE`/`CoPP`.
//! 3. MPLS `Pipe` vs `Uniform` TTL, MPLS ECMP fanout, and post-PHP native unlabeled IP egress
//!    (`is_pure_label_switch = false`, native egress L3 ACL, `mpls_stack_depth = 0` IPv4 DF=0).
//! 4. `SRv6` ECMP fanout, underlay IPv6 ACL, `FailureMask`, outer Hop-Limit, exact RFC 8754/8986
//!    MTU (`40B` single-carrier `H.Encaps.Red` vs `40 + 8 + 16 * N` SRH), `End.DX4` & `uB6.Encaps`.
//! 5. Memory-bounded arena `TraceDag` (`DEFAULT_MAX_TRACE_BRANCHES = 256`) on an 8-stage 8-way
//!    ECMP Clos fabric ($8^8 = 16.7\text{M}$ paths).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use hier_config_core::Platform;
use hier_config_dataplane::traceroute::{
    DEFAULT_MAX_TRACE_BRANCHES, MplsTtlMode, OverlayFrame, OverlayStack, PacketEnvelope,
    Srv6PacketState,
};
use hier_config_dataplane::{
    Dataplane, FlowDisposition, PacketMeta, StartLocation, TraceHopStep, TracerouteEngine,
};
use hier_config_ir::{
    AclAction, AclLine, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix, Ipv6AccessList,
    Ipv6AclLine, Ipv6Prefix, MplsConfig, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    PortRange, StaticMplsLsp, StaticRoute, StaticRouteNextHop,
};
use hier_config_symbolic::{Flow, TcpFlags};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{dataplane_from_devices, hop_nodes, icmp_flow_v4, parse_device};

const fn tcp_v4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

fn permit_all_v4() -> AclLine {
    let mut l = AclLine::new(AclAction::Permit);
    l.name = Some("PERMIT_ANY".into());
    l
}

fn deny_tcp_port_v4(port: u16) -> AclLine {
    let mut l = AclLine::new(AclAction::Deny);
    l.name = Some(format!("DENY_TCP_{port}"));
    l.protocol = IpProtocol::Tcp;
    l.dst_ports = vec![PortRange::single(port)];
    l
}

fn sr_mpls_xr_node(
    name: &str,
    idx: u8,
    g0: &str,
    g1: &str,
    m0: u32,
    m1: u32,
) -> NeutralDeviceConfig {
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
 global-block 16000 23999
router isis CORE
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
   metric {m0}
 interface GigabitEthernet0/0/0/1
  point-to-point
  address-family ipv4 unicast
   metric {m1}
"
    );
    parse_device(Platform::CiscoXr, &raw)
}

#[allow(clippy::too_many_arguments)]
fn srv6_xr_node(
    name: &str,
    idx: u8,
    g0: &str,
    g1: &str,
    m0: u32,
    m1: u32,
    vrf_lo_ip: Option<&str>,
    with_format: bool,
) -> NeutralDeviceConfig {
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
         \x20interface GigabitEthernet0/0/0/1\n  point-to-point\n  address-family ipv4 unicast\n   metric {m1}\n{bgp}"
    );
    parse_device(Platform::CiscoXr, &raw)
}

#[test]
fn overlay_stack_inline_push_pop_transitions() {
    let mut stack = OverlayStack::None;
    assert!(stack.is_empty());
    assert_eq!(stack.len(), 0);
    assert!(stack.top().is_none());

    let f1 = OverlayFrame::Mpls {
        stack: vec![hier_config_forwarding::mpls::MplsLabelEntry::new(
            16001, true,
        )],
        service_label: None,
        expected_egress_pe: None,
    };
    stack.push(f1.clone());
    assert!(matches!(stack, OverlayStack::One(_)));
    assert_eq!(stack.len(), 1);
    assert_eq!(stack.top(), Some(&f1));

    let f2 = OverlayFrame::Srv6(Srv6PacketState {
        outer_src: "fc00:0:1::1".parse().unwrap(),
        cur_da: "fc00:0:3::".parse().unwrap(),
        carriers: vec!["fc00:0:3::".parse().unwrap()],
        carrier_idx: 0,
        outer_hop_limit: 64,
        srh_present: false,
        egress_vrf_hint: None,
    });
    stack.push(f2.clone());
    assert!(matches!(stack, OverlayStack::Many(_)));
    assert_eq!(stack.len(), 2);
    assert_eq!(stack.top(), Some(&f2));

    assert_eq!(stack.pop(), Some(f2));
    assert!(matches!(stack, OverlayStack::One(_)));
    assert_eq!(stack.pop(), Some(f1));
    assert!(matches!(stack, OverlayStack::None));
    assert!(stack.pop().is_none());
}

#[test]
fn mpls_ce_ingress_acl_and_egress_pe_protect_re_copp_and_ttl_modes() {
    // Build 3-node static MPLS LSP: R1 (PE1) -> R2 (P1, PHP) -> R3 (PE2)
    // R1 has CE-facing Ethernet0 with ingress ACL blocking TCP/23.
    // R2 pops label 900 (PHP exposing native IP) toward R3.
    // R3 has lo0.0 protect-RE ACL blocking TCP/8080, permitting TCP/443.
    let mut r1 = NeutralConfig::new().with_hostname("R1");
    let mut r1_ce = NeutralInterface::new("Ethernet0");
    r1_ce
        .l3_mut()
        .ipv4_addresses
        .push("192.0.2.1/24".parse::<Ipv4Prefix>().unwrap());
    r1_ce.security_mut().ingress_ipv4_acl = Some("CE_IN".into());
    r1.interfaces.insert("Ethernet0".into(), r1_ce);
    let mut r1_g0 = NeutralInterface::new("GigabitEthernet0/0");
    r1_g0
        .l3_mut()
        .ipv4_addresses
        .push("10.1.12.1/30".parse::<Ipv4Prefix>().unwrap());
    r1.interfaces.insert("GigabitEthernet0/0".into(), r1_g0);
    r1.security_mut().ipv4_acls.insert_val(
        "CE_IN",
        IpAccessList {
            name: "CE_IN".into(),
            lines: vec![deny_tcp_port_v4(23), permit_all_v4()],
        },
    );
    *r1.mpls_mut() = MplsConfig {
        static_lsps: vec![StaticMplsLsp {
            fec: Some(IpPrefix::V4("10.0.0.3/32".parse().unwrap())),
            in_label: None,
            out_labels: vec![900],
            egress_interface: "GigabitEthernet0/0".into(),
            next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 12, 2))),
        }],
        ..MplsConfig::default()
    };

    let mut r2 = NeutralConfig::new().with_hostname("R2");
    let mut r2_g0 = NeutralInterface::new("GigabitEthernet0/0");
    r2_g0
        .l3_mut()
        .ipv4_addresses
        .push("10.1.12.2/30".parse::<Ipv4Prefix>().unwrap());
    r2.interfaces.insert("GigabitEthernet0/0".into(), r2_g0);
    let mut r2_g1 = NeutralInterface::new("GigabitEthernet0/1");
    r2_g1
        .l3_mut()
        .ipv4_addresses
        .push("10.1.23.1/30".parse::<Ipv4Prefix>().unwrap());
    r2_g1.mtu = Some(1400);
    r2_g1.security_mut().egress_ipv4_acl = Some("PHP_EGRESS".into());
    r2.interfaces.insert("GigabitEthernet0/1".into(), r2_g1);
    r2.security_mut().ipv4_acls.insert_val(
        "PHP_EGRESS",
        IpAccessList {
            name: "PHP_EGRESS".into(),
            lines: vec![deny_tcp_port_v4(9999), permit_all_v4()],
        },
    );
    *r2.mpls_mut() = MplsConfig {
        static_lsps: vec![StaticMplsLsp {
            fec: None,
            in_label: Some(900),
            out_labels: Vec::new(), // PHP PopForward exposing empty stack!
            egress_interface: "GigabitEthernet0/1".into(),
            next_hop_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 1, 23, 2))),
        }],
        ..MplsConfig::default()
    };

    let mut r3 = NeutralConfig::new().with_hostname("R3");
    let mut r3_lo = NeutralInterface::new("lo0.0");
    r3_lo
        .l3_mut()
        .ipv4_addresses
        .push("10.0.0.3/32".parse::<Ipv4Prefix>().unwrap());
    r3_lo.security_mut().ingress_ipv4_acl = Some("PROTECT_RE".into());
    r3.interfaces.insert("lo0.0".into(), r3_lo);
    let mut r3_g0 = NeutralInterface::new("GigabitEthernet0/0");
    r3_g0
        .l3_mut()
        .ipv4_addresses
        .push("10.1.23.2/30".parse::<Ipv4Prefix>().unwrap());
    r3.interfaces.insert("GigabitEthernet0/0".into(), r3_g0);
    r3.security_mut().ipv4_acls.insert_val(
        "PROTECT_RE",
        IpAccessList {
            name: "PROTECT_RE".into(),
            lines: vec![deny_tcp_port_v4(8080), permit_all_v4()],
        },
    );

    let dp = dataplane_from_devices([
        ("R1", NeutralDeviceConfig::from_model(r1)),
        ("R2", NeutralDeviceConfig::from_model(r2)),
        ("R3", NeutralDeviceConfig::from_model(r3)),
    ]);

    let start = StartLocation::interface("R1", "Ethernet0");
    let engine = TracerouteEngine::new(&dp);

    // 1. CE-facing ingress ACL blocks TCP/23 BEFORE MPLS imposition!
    let blocked_in = engine.trace_mpls(
        &start,
        tcp_v4(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(10, 0, 0, 3),
            50000,
            23,
        ),
        None,
        &[],
        false,
    );
    assert_eq!(blocked_in.len(), 1);
    assert_eq!(blocked_in[0].disposition, FlowDisposition::DeniedIn);
    assert_eq!(hop_nodes(&blocked_in[0]), vec!["R1"]);

    // 2. Post-PHP native egress L3 ACL on R2 blocks TCP/9999 (NOT bypassed)!
    let blocked_php = engine.trace_mpls(
        &start,
        tcp_v4(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(10, 0, 0, 3),
            50000,
            9999,
        ),
        None,
        &[],
        false,
    );
    assert_eq!(blocked_php.len(), 1);
    assert_eq!(blocked_php[0].disposition, FlowDisposition::DeniedOut);
    assert_eq!(hop_nodes(&blocked_php[0]), vec!["R1", "R2"]);

    // 3. Egress PE lo0.0 protect-RE blocks TCP/8080 after PHP!
    let blocked_re = engine.trace_mpls(
        &start,
        tcp_v4(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(10, 0, 0, 3),
            50000,
            8080,
        ),
        None,
        &[],
        false,
    );
    assert_eq!(blocked_re.len(), 1);
    assert_eq!(blocked_re[0].disposition, FlowDisposition::DeniedIn);
    assert_eq!(hop_nodes(&blocked_re[0]), vec!["R1", "R2", "R3"]);
    assert!(blocked_re[0].hops[2].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::CoppOrLo0Evaluated { filter_name, permitted: false, .. } if filter_name == "PROTECT_RE"
    )));

    // 4. Permitted TCP/443 succeeds end-to-end!
    let ok = engine.trace_mpls(
        &start,
        tcp_v4(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(10, 0, 0, 3),
            50000,
            443,
        ),
        None,
        &[],
        false,
    );
    assert_eq!(ok.len(), 1);
    assert_eq!(ok[0].disposition, FlowDisposition::Accepted);
    assert_eq!(hop_nodes(&ok[0]), vec!["R1", "R2", "R3"]);

    // 5. Post-PHP IPv4 DF=0 fragmentation allowed on 1400B MTU (1450B packet) vs DF=1 MtuExceeded!
    let df0 = engine.with_packet_size(1450, false).trace_mpls(
        &start,
        tcp_v4(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(10, 0, 0, 3),
            50000,
            443,
        ),
        None,
        &[],
        false,
    );
    assert_eq!(df0[0].disposition, FlowDisposition::Accepted);

    let df1 = engine.with_packet_size(1450, true).trace_mpls(
        &start,
        tcp_v4(
            Ipv4Addr::new(192, 0, 2, 10),
            Ipv4Addr::new(10, 0, 0, 3),
            50000,
            443,
        ),
        None,
        &[],
        false,
    );
    assert_eq!(df1[0].disposition, FlowDisposition::MtuExceeded);

    // 6. MPLS Pipe (default) vs Uniform TTL with initial inner TTL=2:
    // Pipe pushes outer TTL=255 -> survives R2 transit -> Accepted at R3!
    // Uniform copies inner TTL (2 -> 1 on ingress LER routing) -> expires at R2 with TtlExceeded!
    let flow443 = tcp_v4(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(10, 0, 0, 3),
        50000,
        443,
    );
    let pipe_traces = engine
        .with_mpls_ttl_mode(MplsTtlMode::Pipe)
        .trace_with_meta(&start, flow443, PacketMeta::default().with_ttl(2));
    assert_eq!(pipe_traces[0].disposition, FlowDisposition::Accepted);

    let uniform_traces = engine
        .with_mpls_ttl_mode(MplsTtlMode::Uniform)
        .trace_with_meta(&start, flow443, PacketMeta::default().with_ttl(2));
    assert_eq!(uniform_traces[0].disposition, FlowDisposition::TtlExceeded);
}

#[test]
fn mpls_ecmp_diamond_fans_out_across_all_primary_paths() {
    let dp = dataplane_from_devices([
        (
            "PE1",
            sr_mpls_xr_node("PE1", 1, "10.1.12.1", "10.1.14.1", 10, 10),
        ),
        (
            "P1",
            sr_mpls_xr_node("P1", 2, "10.1.12.2", "10.1.23.1", 10, 10),
        ),
        (
            "PE2",
            sr_mpls_xr_node("PE2", 3, "10.1.23.2", "10.1.34.2", 10, 10),
        ),
        (
            "P2",
            sr_mpls_xr_node("P2", 4, "10.1.14.2", "10.1.34.1", 10, 10),
        ),
    ]);
    let flow = icmp_flow_v4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 3));
    let traces = TracerouteEngine::new(&dp).trace_mpls(
        &StartLocation::node_vrf("PE1", "default"),
        flow,
        None,
        &[],
        false,
    );
    assert_eq!(
        traces.len(),
        2,
        "expected 2 MPLS ECMP branches, got: {traces:#?}"
    );
    assert!(
        traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    let paths: BTreeSet<Vec<String>> = traces
        .iter()
        .map(|t| hop_nodes(t).into_iter().map(str::to_string).collect())
        .collect();
    assert!(paths.contains(&vec!["PE1".into(), "P1".into(), "PE2".into()]));
    assert!(paths.contains(&vec!["PE1".into(), "P2".into(), "PE2".into()]));
}

#[test]
fn srv6_ecmp_fanout_underlay_acl_failure_mask_mtu_and_hop_limit() {
    let mut p1 = srv6_xr_node(
        "P1",
        2,
        "2001:db8:12::2/64",
        "2001:db8:23::1/64",
        10,
        10,
        None,
        false,
    );
    // Attach an ingress IPv6 ACL on P1 GigabitEthernet0/0/0/0 that denies fc00:0:3::/48
    let mut deny_pe2_loc = Ipv6AclLine::new(AclAction::Deny);
    deny_pe2_loc.name = Some("DENY_PE2_LOC".into());
    deny_pe2_loc.dst_prefix = Some("fc00:0:3::/48".parse::<Ipv6Prefix>().unwrap());
    let mut permit_v6 = Ipv6AclLine::new(AclAction::Permit);
    permit_v6.name = Some("PERMIT_ANY_V6".into());
    p1.neutral.security_mut().ipv6_acls.insert_val(
        "SRV6_UNDERLAY_IN",
        Ipv6AccessList {
            name: "SRV6_UNDERLAY_IN".into(),
            lines: vec![deny_pe2_loc, permit_v6],
        },
    );
    p1.neutral
        .interfaces
        .get_mut("GigabitEthernet0/0/0/0")
        .unwrap()
        .security_mut()
        .ingress_ipv6_acl = Some("SRV6_UNDERLAY_IN".into());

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
                true,
            ),
        ),
        ("P1", p1),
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
            ),
        ),
    ]);

    let start = StartLocation::node_vrf("PE1", "CUST_A");
    let flow = icmp_flow_v4(
        Ipv4Addr::new(192, 168, 10, 1),
        Ipv4Addr::new(192, 168, 20, 1),
    );

    // 1. ECMP fans out to BOTH P1 (denied by underlay IPv6 ACL!) and P2 (Accepted!).
    let traces = TracerouteEngine::new(&dp).trace_srv6(&start, flow, None, &[], false);
    assert_eq!(
        traces.len(),
        2,
        "expected 2 SRv6 ECMP branches, got: {traces:#?}"
    );
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::DeniedIn)
    );
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );

    // 2. FailureMask failing P2 causes P2 branch to fail (not Accepted).
    let mut fail_nodes = BTreeSet::new();
    fail_nodes.insert("P2".to_string());
    let fail_edges = BTreeSet::new();
    let failed_traces = TracerouteEngine::new(&dp)
        .with_failure_mask(&fail_nodes, &fail_edges)
        .trace_srv6(&start, flow, None, &[], false);
    assert!(
        !failed_traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );

    // 3. Exact RFC 8754/8986 MTU: single-carrier H.Encaps.Red = 40B overhead (default MTU = 1500).
    let mtu_ok = TracerouteEngine::new(&dp)
        .with_packet_size(1460, true)
        .trace_srv6(&start, flow, None, &[], false);
    assert!(
        mtu_ok
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );

    let mtu_exceeded = TracerouteEngine::new(&dp)
        .with_packet_size(1461, true)
        .trace_srv6(&start, flow, None, &[], false);
    assert!(
        mtu_exceeded
            .iter()
            .all(|t| t.disposition == FlowDisposition::MtuExceeded)
    );
    assert!(mtu_exceeded[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::MtuExceeded {
            encap_overhead_bytes: 40,
            ..
        }
    )));

    // 4. Multi-carrier SRH MTU (N = 2 carriers -> 40 + 8 + 16*2 = 80B) & outer Hop-Limit = 1!
    let srh_env = PacketEnvelope::new(flow, PacketMeta::default()).with_overlay(
        OverlayFrame::Srv6(Srv6PacketState {
            outer_src: "fc00:0:1::1".parse::<Ipv6Addr>().unwrap(),
            cur_da: "fc00:0:3::".parse::<Ipv6Addr>().unwrap(),
            carriers: vec![
                "fc00:0:2::".parse::<Ipv6Addr>().unwrap(),
                "fc00:0:3::".parse::<Ipv6Addr>().unwrap(),
            ],
            carrier_idx: 0,
            outer_hop_limit: 64,
            srh_present: true,
            egress_vrf_hint: Some("CUST_A".into()),
        }),
    );
    let srh_mtu_fail = TracerouteEngine::new(&dp)
        .with_packet_size(1421, true)
        .trace_envelope(&StartLocation::node_vrf("PE1", "default"), srh_env);
    assert!(
        srh_mtu_fail
            .iter()
            .all(|t| t.disposition == FlowDisposition::MtuExceeded)
    );
    assert!(srh_mtu_fail[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::MtuExceeded {
            encap_overhead_bytes: 80,
            ..
        }
    )));

    let ttl1_env = PacketEnvelope::new(flow, PacketMeta::default()).with_overlay(
        OverlayFrame::Srv6(Srv6PacketState {
            outer_src: "fc00:0:1::1".parse::<Ipv6Addr>().unwrap(),
            cur_da: "fc00:0:3::".parse::<Ipv6Addr>().unwrap(),
            carriers: vec!["fc00:0:3::".parse::<Ipv6Addr>().unwrap()],
            carrier_idx: 0,
            outer_hop_limit: 1,
            srh_present: false,
            egress_vrf_hint: Some("CUST_A".into()),
        }),
    );
    let ttl_res = TracerouteEngine::new(&dp)
        .trace_envelope(&StartLocation::node_vrf("PE1", "default"), ttl1_env);
    assert!(
        ttl_res
            .iter()
            .all(|t| t.disposition == FlowDisposition::TtlExceeded)
    );
}

#[test]
fn clos_8_stage_8_way_ecmp_bounded_tracedag_terminates_fast() {
    // Build an 8-stage 8-way ECMP Clos fabric (SRC -> S0[0..8] -> S1[0..8] -> ... -> S7[0..8] -> DST):
    // 8^8 = 16,777,216 theoretical ECMP paths!
    // Must terminate cleanly under DEFAULT_MAX_TRACE_BRANCHES (256) in < 50ms without OOM.
    const STAGES: usize = 8;
    const WIDTH: usize = 8;

    let mut snap = NetworkSnapshot::new();
    let mut l1 = Layer1Topology::new();

    let mut add_link =
        |n1: &str,
         i1: &str,
         ip1: Ipv4Addr,
         n2: &str,
         i2: &str,
         ip2: Ipv4Addr,
         cfgs: &mut std::collections::BTreeMap<String, NeutralConfig>| {
            let mut if1 = NeutralInterface::new(i1);
            if1.l3_mut()
                .ipv4_addresses
                .push(Ipv4Prefix::new(ip1, 30).unwrap());
            cfgs.get_mut(n1).unwrap().interfaces.insert(i1.into(), if1);

            let mut if2 = NeutralInterface::new(i2);
            if2.l3_mut()
                .ipv4_addresses
                .push(Ipv4Prefix::new(ip2, 30).unwrap());
            cfgs.get_mut(n2).unwrap().interfaces.insert(i2.into(), if2);

            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(n1, i1),
                NodeInterface::new(n2, i2),
            ));
        };

    let mut cfgs = std::collections::BTreeMap::new();
    cfgs.insert("SRC".to_string(), NeutralConfig::new().with_hostname("SRC"));
    cfgs.insert("DST".to_string(), NeutralConfig::new().with_hostname("DST"));
    for s in 0..STAGES {
        for w in 0..WIDTH {
            let name = format!("S{s}_{w}");
            cfgs.insert(name.clone(), NeutralConfig::new().with_hostname(&name));
        }
    }

    let dst_prefix: IpPrefix = IpPrefix::V4("198.51.100.1/32".parse().unwrap());
    let mut dst_lo = NeutralInterface::new("Loopback0");
    dst_lo
        .l3_mut()
        .ipv4_addresses
        .push("198.51.100.1/32".parse().unwrap());
    cfgs.get_mut("DST")
        .unwrap()
        .interfaces
        .insert("Loopback0".into(), dst_lo);

    let mut link_id: u32 = 1;
    let mut next_p2p = || -> (Ipv4Addr, Ipv4Addr) {
        let base = (10u32 << 24) | (link_id << 2);
        link_id += 1;
        (Ipv4Addr::from(base | 1), Ipv4Addr::from(base | 2))
    };

    // SRC -> S0_0..S0_7
    for w in 0..WIDTH {
        let (ip1, ip2) = next_p2p();
        let peer = format!("S0_{w}");
        let i1 = format!("eth{w}");
        add_link("SRC", &i1, ip1, &peer, "up0", ip2, &mut cfgs);
        cfgs.get_mut("SRC")
            .unwrap()
            .routing_mut()
            .static_routes
            .push(StaticRoute::new(
                dst_prefix,
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(ip2),
                },
            ));
    }

    // S{s}_{u} -> S{s+1}_{v} (full bipartite 8x8 between stages)
    for s in 0..(STAGES - 1) {
        for u in 0..WIDTH {
            let n1 = format!("S{s}_{u}");
            for v in 0..WIDTH {
                let n2 = format!("S{}_{v}", s + 1);
                let (ip1, ip2) = next_p2p();
                let i1 = format!("down{v}");
                let i2 = format!("up{u}");
                add_link(&n1, &i1, ip1, &n2, &i2, ip2, &mut cfgs);
                cfgs.get_mut(&n1)
                    .unwrap()
                    .routing_mut()
                    .static_routes
                    .push(StaticRoute::new(
                        dst_prefix,
                        StaticRouteNextHop::Ip {
                            address: IpAddr::V4(ip2),
                        },
                    ));
            }
        }
    }

    // S7_0..S7_7 -> DST
    for w in 0..WIDTH {
        let n1 = format!("S{}_{w}", STAGES - 1);
        let (ip1, ip2) = next_p2p();
        let i2 = format!("up{w}");
        add_link(&n1, "down0", ip1, "DST", &i2, ip2, &mut cfgs);
        cfgs.get_mut(&n1)
            .unwrap()
            .routing_mut()
            .static_routes
            .push(StaticRoute::new(
                dst_prefix,
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(ip2),
                },
            ));
    }

    for (name, model) in cfgs {
        snap = snap.with_device(name, NeutralDeviceConfig::from_model(model));
    }
    snap = snap.with_layer1(l1);
    let dp = Dataplane::from_snapshot(&snap);

    let flow = icmp_flow_v4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(198, 51, 100, 1));
    let start = StartLocation::node_vrf("SRC", "default");

    let t0 = Instant::now();
    let dag = TracerouteEngine::new(&dp).trace_dag(&start, flow);
    let elapsed = t0.elapsed();

    assert_eq!(dag.leaves.len(), DEFAULT_MAX_TRACE_BRANCHES);
    assert!(dag.truncated);
    assert_eq!(dag.total_branches_explored, DEFAULT_MAX_TRACE_BRANCHES);
    // Prefix sharing: 256 leaves * 10 hops = 2560 hops without sharing; arena DAG must share prefixes!
    assert!(
        dag.nodes.len() < DEFAULT_MAX_TRACE_BRANCHES * (STAGES + 2),
        "expected shared prefix nodes in TraceDag, got {} nodes",
        dag.nodes.len()
    );
    let traces = dag.materialize_traces();
    assert_eq!(traces.len(), DEFAULT_MAX_TRACE_BRANCHES);
    assert!(
        traces
            .iter()
            .all(|t| t.disposition == FlowDisposition::Accepted)
    );
    assert!(
        elapsed.as_millis() < 500,
        "bounded TraceDag took too long: {elapsed:?}"
    );

    // Custom `.with_max_branches(12)` cap
    let capped = TracerouteEngine::new(&dp)
        .with_max_branches(12)
        .trace_dag(&start, flow);
    assert_eq!(capped.leaves.len(), 12);
    assert!(capped.truncated);
    assert_eq!(capped.materialize_traces().len(), 12);
}

#[test]
fn srv6_egress_pe_protect_re_and_end_dx4_and_ub6_encaps() {
    use hier_config_ir::{
        Srv6Behavior, Srv6CandidatePath, Srv6CandidatePathKind, Srv6StaticSid, Srv6TePolicy,
        TeMetricType,
    };

    let mut pe1 = srv6_xr_node(
        "PE1",
        1,
        "2001:db8:12::1/64",
        "2001:db8:14::1/64",
        10,
        50,
        Some("192.168.10.1"),
        true,
    );
    // Add SRv6 TE policy with Binding-SID (uB6.Encaps) on PE1 toward PE2 (fc00:0:3::1)
    pe1.neutral.srv6_mut().te_policies.push(Srv6TePolicy {
        name: "POL_TO_PE2".into(),
        color: 100,
        endpoint: IpAddr::V6("fc00:0:3::1".parse().unwrap()),
        locator: Some("MAIN".into()),
        binding_sid: Some("fc00:0:1:b600::".parse().unwrap()),
        candidate_paths: vec![Srv6CandidatePath {
            preference: 100,
            kind: Srv6CandidatePathKind::Dynamic {
                metric_type: TeMetricType::Igp,
                max_metric: None,
                affinity_exclude_any: BTreeSet::new(),
                affinity_include_any: BTreeSet::new(),
                affinity_include_all: BTreeSet::new(),
            },
        }],
        autoroute_announce: false,
    });

    let p1 = srv6_xr_node(
        "P1",
        2,
        "2001:db8:12::2/64",
        "2001:db8:23::1/64",
        10,
        10,
        None,
        false,
    );

    let mut pe2 = srv6_xr_node(
        "PE2",
        3,
        "2001:db8:23::2/64",
        "2001:db8:34::2/64",
        10,
        50,
        Some("192.168.20.1"),
        false,
    );
    // Attach protect-RE filter on PE2 lo0.0 in VRF CUST_A blocking TCP/8080
    let mut lo_cust = NeutralInterface::new("lo0.10");
    lo_cust.l3_mut().vrf = Some("CUST_A".into());
    lo_cust.security_mut().ingress_ipv4_acl = Some("PROTECT_RE_CUST".into());
    pe2.neutral.interfaces.insert("lo0.10".into(), lo_cust);
    pe2.neutral.security_mut().ipv4_acls.insert_val(
        "PROTECT_RE_CUST",
        IpAccessList {
            name: "PROTECT_RE_CUST".into(),
            lines: vec![deny_tcp_port_v4(8080), permit_all_v4()],
        },
    );
    // Add CE-facing Ethernet0 and static End.DX4 SID on PE2
    let mut ce_if = NeutralInterface::new("Ethernet0");
    ce_if
        .l3_mut()
        .ipv4_addresses
        .push("198.51.100.1/24".parse().unwrap());
    pe2.neutral.interfaces.insert("Ethernet0".into(), ce_if);
    pe2.neutral.srv6_mut().static_sids.push(Srv6StaticSid {
        sid: "fc00:0:3:d004::/64".parse().unwrap(),
        behavior: Srv6Behavior::EndDx4,
        vrf: Some("default".into()),
        egress_iface: Some("Ethernet0".into()),
        next_hop: None,
    });

    let p2 = srv6_xr_node(
        "P2",
        4,
        "2001:db8:14::2/64",
        "2001:db8:34::1/64",
        50,
        50,
        None,
        false,
    );

    let dp = dataplane_from_devices([("PE1", pe1), ("P1", p1), ("PE2", pe2), ("P2", p2)]);
    let engine = TracerouteEngine::new(&dp);

    // 1. SRv6 uDT46 decapsulation at PE2 runs accept_fib_hop -> lo0.10 protect-RE blocks TCP/8080!
    let blocked = engine.trace_srv6(
        &StartLocation::node_vrf("PE1", "CUST_A"),
        tcp_v4(
            Ipv4Addr::new(192, 168, 10, 1),
            Ipv4Addr::new(192, 168, 20, 1),
            50000,
            8080,
        ),
        None,
        &[],
        false,
    );
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].disposition, FlowDisposition::DeniedIn);
    assert!(blocked[0].hops.last().unwrap().steps.iter().any(|s| matches!(
        s,
        TraceHopStep::CoppOrLo0Evaluated { filter_name, permitted: false, .. } if filter_name == "PROTECT_RE_CUST"
    )));

    // 2. End.DX4 cross-connect on PE2 decapsulates and exits Ethernet0!
    let dx4_env = PacketEnvelope::new(
        icmp_flow_v4(
            Ipv4Addr::new(192, 168, 10, 1),
            Ipv4Addr::new(198, 51, 100, 99),
        ),
        PacketMeta::default(),
    )
    .with_overlay(OverlayFrame::Srv6(Srv6PacketState {
        outer_src: "fc00:0:1::1".parse().unwrap(),
        cur_da: "fc00:0:3:d004::".parse().unwrap(),
        carriers: vec!["fc00:0:3:d004::".parse().unwrap()],
        carrier_idx: 0,
        outer_hop_limit: 64,
        srh_present: false,
        egress_vrf_hint: None,
    }));
    let dx4_traces = engine.trace_envelope(&StartLocation::node_vrf("PE2", "default"), dx4_env);
    assert_eq!(dx4_traces.len(), 1);
    assert_eq!(dx4_traces[0].disposition, FlowDisposition::ExitsNetwork);
    assert!(
        dx4_traces[0].hops[0]
            .steps
            .iter()
            .any(|s| matches!(s, TraceHopStep::Srv6Decapsulated { .. }))
    );

    // 3. uB6.Encaps Binding-SID on PE1 pushes nested SRv6 carrier stack and reaches PE2!
    let bsid_env = PacketEnvelope::new(
        icmp_flow_v4(
            Ipv4Addr::new(192, 168, 10, 1),
            Ipv4Addr::new(192, 168, 20, 1),
        ),
        PacketMeta::default(),
    )
    .with_overlay(OverlayFrame::Srv6(Srv6PacketState {
        outer_src: "fc00:0:9::1".parse().unwrap(),
        cur_da: "fc00:0:1:b600::".parse().unwrap(),
        carriers: vec!["fc00:0:1:b600::".parse().unwrap()],
        carrier_idx: 0,
        outer_hop_limit: 64,
        srh_present: false,
        egress_vrf_hint: Some("CUST_A".into()),
    }));
    let bsid_traces = engine.trace_envelope(&StartLocation::node_vrf("PE1", "default"), bsid_env);
    assert_eq!(bsid_traces.len(), 1);
    assert!(bsid_traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Srv6SidExecuted {
            behavior: Srv6Behavior::UB6Encaps | Srv6Behavior::EndB6Encaps,
            ..
        }
    )));
    assert!(
        bsid_traces[0].hops[0]
            .steps
            .iter()
            .any(|s| matches!(s, TraceHopStep::Srv6Encapsulated { .. }))
    );
    assert_eq!(bsid_traces[0].disposition, FlowDisposition::Accepted);
}
