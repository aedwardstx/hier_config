//! Integration tests for `OSPFv2` Virtual Links (RFC 2328 §15), Multi-ABR NSSA
//! Type-7 -> Type-5 translator election (RFC 3101 §3.1), ABR Type-3
//! `area_ranges` summary & `not-advertise` filtering, Type-4 ASBR forwarder
//! cost propagation, and IOS / EOS / NX-OS / Junos codec round-trips.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, RibNextHop, RouteProtocol, StartLocation, TcpFlags,
    TracerouteEngine,
};
use hier_config_ir::vrf_leak::{OspfAreaRange, OspfVirtualLink};
use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, NeutralDeviceConfig, OspfArea, RenderMode, ospf_advanced_key,
};
use hier_config_topology::NetworkSnapshot;

fn parse_device(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

const fn icmp_flow(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

fn assert_trace_accepted(
    engine: &TracerouteEngine<'_>,
    start_node: &str,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    expected_hops: &[&str],
) {
    let traces = engine.trace(
        &StartLocation::node_vrf(start_node, DEFAULT_VRF),
        icmp_flow(src, dst),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hops: Vec<&str> = traces[0].hops.iter().map(|h| h.node.as_str()).collect();
    assert_eq!(hops, expected_hops);
}

#[test]
#[allow(clippy::too_many_lines)]
fn ospf_virtual_link_bridges_detached_area2_over_transit_area1_end_to_end() {
    // Topology:
    //   r_core (Area 0) --[cost 10]-- r_abr1 (Area 0, Area 1)
    //     --[cost 10]-- r_transit (Area 1) --[cost 15]-- r_abr2 (Area 1, Area 2)
    //     --[cost 10]-- r_area2 (Area 2)
    //
    // Without a virtual link between r_abr1 (192.0.2.2) and r_abr2 (192.0.2.4)
    // across transit Area 1, r_abr2 is NOT attached to Area 0, so Area 2 is
    // isolated from Area 0 and external routes. With reciprocal virtual links,
    // Area 0 spans across Area 1 (SPF transit cost = 10 + 15 = 25), and
    // bidirectional traceroutes succeed end-to-end.
    let r_core = "\
hostname r_core
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.1
 network 192.0.2.1 0.0.0.0 area 0
 network 198.51.100.0 0.0.0.3 area 0
 redistribute static subnets metric 20 metric-type 2
ip route 203.0.113.0 255.255.255.0 Null0
";

    let r_abr1_base = "\
hostname r_abr1
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip ospf cost 10
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 1
";

    let r_transit = "\
hostname r_transit
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 ip ospf cost 10
interface GigabitEthernet0/1
 ip address 198.51.100.9 255.255.255.252
 ip ospf cost 15
router ospf 1
 router-id 192.0.2.3
 network 198.51.100.4 0.0.0.3 area 1
 network 198.51.100.8 0.0.0.3 area 1
";

    let r_abr2_base = "\
hostname r_abr2
interface GigabitEthernet0/0
 ip address 198.51.100.10 255.255.255.252
 ip ospf cost 15
interface GigabitEthernet0/1
 ip address 198.51.100.13 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.4
 network 198.51.100.8 0.0.0.3 area 1
 network 198.51.100.12 0.0.0.3 area 2
";

    let r_area2 = "\
hostname r_area2
interface Loopback0
 ip address 10.2.0.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.14 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.5
 network 10.2.0.1 0.0.0.0 area 2
 network 198.51.100.12 0.0.0.3 area 2
";

    let core_lo: IpPrefix = "192.0.2.1/32".parse().expect("prefix");
    let ext_pfx: IpPrefix = "203.0.113.0/24".parse().expect("prefix");
    let area2_lo: IpPrefix = "10.2.0.1/32".parse().expect("prefix");

    // 1. Without virtual link: detached Area 2 is isolated from Area 0.
    let snap_no_vl = NetworkSnapshot::new()
        .with_device("r_core", parse_device(Platform::CiscoIos, r_core))
        .with_device("r_abr1", parse_device(Platform::CiscoIos, r_abr1_base))
        .with_device("r_transit", parse_device(Platform::CiscoIos, r_transit))
        .with_device("r_abr2", parse_device(Platform::CiscoIos, r_abr2_base))
        .with_device("r_area2", parse_device(Platform::CiscoIos, r_area2));
    let dp_no_vl = Dataplane::from_snapshot(&snap_no_vl);
    assert!(dp_no_vl.report().converged);
    assert!(
        dp_no_vl
            .vrf_rib("r_area2", DEFAULT_VRF)
            .expect("r_area2 rib")
            .routes_for_prefix(core_lo)
            .is_none()
    );
    assert!(
        dp_no_vl
            .vrf_rib("r_core", DEFAULT_VRF)
            .expect("r_core rib")
            .routes_for_prefix(area2_lo)
            .is_none()
    );

    // 2. With reciprocal virtual links across transit Area 1.
    let r_abr1_vl = format!("{r_abr1_base} area 1 virtual-link 192.0.2.4\n");
    let r_abr2_vl = format!("{r_abr2_base} area 1 virtual-link 192.0.2.2\n");

    let snap_vl = NetworkSnapshot::new()
        .with_device("r_core", parse_device(Platform::CiscoIos, r_core))
        .with_device("r_abr1", parse_device(Platform::CiscoIos, &r_abr1_vl))
        .with_device("r_transit", parse_device(Platform::CiscoIos, r_transit))
        .with_device("r_abr2", parse_device(Platform::CiscoIos, &r_abr2_vl))
        .with_device("r_area2", parse_device(Platform::CiscoIos, r_area2));

    let dp_vl = Dataplane::from_snapshot(&snap_vl);
    assert!(dp_vl.report().converged);

    // r_area2 learns r_core's loopback (Inter-Area) and external Type-5 route!
    // Cost to 192.0.2.1/32: 1 (lo0) + 10 (abr1<-core) + 25 (VL transit 15+10) + 10 (area2<-abr2) = 46.
    let a2_rib = dp_vl.vrf_rib("r_area2", DEFAULT_VRF).expect("r_area2 rib");
    let a2_to_core = a2_rib
        .routes_for_prefix(core_lo)
        .expect("r_area2 learns core loopback via virtual link");
    assert_eq!(a2_to_core[0].protocol, RouteProtocol::OspfInterArea);
    assert_eq!(a2_to_core[0].metric, 46);

    let a2_ext = a2_rib
        .routes_for_prefix(ext_pfx)
        .expect("r_area2 learns Type-5 external via virtual link");
    assert_eq!(a2_ext[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(a2_ext[0].metric, 20);

    // r_core learns r_area2's loopback (Inter-Area) via r_abr1!
    let core_rib = dp_vl.vrf_rib("r_core", DEFAULT_VRF).expect("r_core rib");
    let core_to_a2 = core_rib
        .routes_for_prefix(area2_lo)
        .expect("r_core learns Area 2 loopback via virtual link");
    assert_eq!(core_to_a2[0].protocol, RouteProtocol::OspfInterArea);
    assert_eq!(core_to_a2[0].metric, 46);

    // End-to-end TracerouteEngine verification in BOTH directions!
    let engine = TracerouteEngine::new(&dp_vl);
    assert_trace_accepted(
        &engine,
        "r_area2",
        Ipv4Addr::new(10, 2, 0, 1),
        Ipv4Addr::new(192, 0, 2, 1),
        &["r_area2", "r_abr2", "r_transit", "r_abr1", "r_core"],
    );
    assert_trace_accepted(
        &engine,
        "r_core",
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(10, 2, 0, 1),
        &["r_core", "r_abr1", "r_transit", "r_abr2", "r_area2"],
    );
}

#[test]
fn ospf_virtual_link_heals_disconnected_area0_partitions() {
    let r_bb1 = "\
hostname r_bb1
interface Loopback0
 ip address 10.0.1.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip ospf cost 5
router ospf 1
 router-id 10.0.1.1
 network 10.0.1.1 0.0.0.0 area 0
 network 198.51.100.0 0.0.0.3 area 0
";
    let r_abr1 = "\
hostname r_abr1
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip ospf cost 5
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 ip ospf cost 12
router ospf 1
 router-id 10.0.1.2
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 1
 area 1 virtual-link 10.0.2.2
";
    let r_abr2 = "\
hostname r_abr2
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 ip ospf cost 12
interface GigabitEthernet0/1
 ip address 198.51.100.9 255.255.255.252
 ip ospf cost 5
router ospf 1
 router-id 10.0.2.2
 network 198.51.100.4 0.0.0.3 area 1
 network 198.51.100.8 0.0.0.3 area 0
 area 1 virtual-link 10.0.1.2
";
    let r_bb2 = "\
hostname r_bb2
interface Loopback0
 ip address 10.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.10 255.255.255.252
 ip ospf cost 5
router ospf 1
 router-id 10.0.2.1
 network 10.0.2.1 0.0.0.0 area 0
 network 198.51.100.8 0.0.0.3 area 0
";

    let snap = NetworkSnapshot::new()
        .with_device("r_bb1", parse_device(Platform::CiscoIos, r_bb1))
        .with_device("r_abr1", parse_device(Platform::CiscoIos, r_abr1))
        .with_device("r_abr2", parse_device(Platform::CiscoIos, r_abr2))
        .with_device("r_bb2", parse_device(Platform::CiscoIos, r_bb2));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let bb1_lo: IpPrefix = "10.0.1.1/32".parse().expect("prefix");
    let bb2_rib = dp.vrf_rib("r_bb2", DEFAULT_VRF).expect("r_bb2 rib");
    let route = bb2_rib
        .routes_for_prefix(bb1_lo)
        .expect("r_bb2 learns r_bb1 loopback across virtual link");
    // Bridged across Area 0 virtual link -> Intra-Area OSPF route (cost 1 + 5 + 12 + 5 = 23).
    assert_eq!(route[0].protocol, RouteProtocol::Ospf);
    assert_eq!(route[0].metric, 23);

    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("r_bb2", DEFAULT_VRF),
        icmp_flow(Ipv4Addr::new(10, 0, 2, 1), Ipv4Addr::new(10, 0, 1, 1)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
}

#[test]
#[allow(clippy::too_many_lines)]
fn ospf_multi_abr_nssa_elects_highest_router_id_translator() {
    // r_core (Area 0) connects to two NSSA Area 1 ABRs:
    //   - r_abr_low  (router-id 192.0.2.10, Area 0 link cost 5)
    //   - r_abr_high (router-id 192.0.2.20, Area 0 link cost 20)
    // Both ABRs connect to r_nssa (NSSA Area 1), which redistributes 203.0.113.0/24
    // as a Type-7 external LSA.
    //
    // Per RFC 3101 §3.1, ONLY r_abr_high (highest router-id 192.0.2.20) translates
    // Type-7 -> Type-5 into Area 0; r_abr_low does NOT duplicate translation.
    // Therefore r_core learns 203.0.113.0/24 via r_abr_high ONLY (198.51.100.6),
    // even though r_abr_low has a lower Area 0 link cost!
    let r_core = "\
hostname r_core
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip ospf cost 5
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 ip ospf cost 20
router ospf 1
 router-id 192.0.2.1
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 0
";

    let r_abr_low = "\
hostname r_abr_low
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip ospf cost 5
interface GigabitEthernet0/1
 ip address 198.51.100.9 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.10
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.8 0.0.0.3 area 1
 area 1 nssa
";

    let r_abr_high = "\
hostname r_abr_high
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 ip ospf cost 20
interface GigabitEthernet0/1
 ip address 198.51.100.13 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.20
 network 198.51.100.4 0.0.0.3 area 0
 network 198.51.100.12 0.0.0.3 area 1
 area 1 nssa
";

    let r_nssa = "\
hostname r_nssa
interface GigabitEthernet0/0
 ip address 198.51.100.10 255.255.255.252
 ip ospf cost 10
interface GigabitEthernet0/1
 ip address 198.51.100.14 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.30
 network 198.51.100.8 0.0.0.3 area 1
 network 198.51.100.12 0.0.0.3 area 1
 area 1 nssa
 redistribute static subnets metric 25 metric-type 2
ip route 203.0.113.0 255.255.255.0 Null0
";

    let snap = NetworkSnapshot::new()
        .with_device("r_core", parse_device(Platform::CiscoIos, r_core))
        .with_device("r_abr_low", parse_device(Platform::CiscoIos, r_abr_low))
        .with_device("r_abr_high", parse_device(Platform::CiscoIos, r_abr_high))
        .with_device("r_nssa", parse_device(Platform::CiscoIos, r_nssa));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let ext_pfx: IpPrefix = "203.0.113.0/24".parse().expect("prefix");
    let core_rib = dp.vrf_rib("r_core", DEFAULT_VRF).expect("r_core rib");
    let routes = core_rib
        .routes_for_prefix(ext_pfx)
        .expect("r_core learns translated Type-5 external route");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(routes[0].metric, 25);
    assert_eq!(
        routes[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/1".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6)),
        }
    );
}

#[test]
fn ospf_abr_area_ranges_summary_and_not_advertise_suppression() {
    let r_core = "\
hostname r_core
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.1
 network 192.0.2.1 0.0.0.0 area 0
 network 198.51.100.0 0.0.0.3 area 0
";

    let r_abr = "\
hostname r_abr
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip ospf cost 10
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 1
 area 1 range 10.1.0.0 255.255.0.0
 area 1 range 10.2.0.0 255.255.0.0 not-advertise
 area 1 range 10.9.0.0 255.255.0.0
";

    let r_a1 = "\
hostname r_a1
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 ip ospf cost 10
interface Loopback1
 ip address 10.1.1.1 255.255.255.0
 ip ospf network point-to-point
interface Loopback2
 ip address 10.1.2.1 255.255.255.0
 ip ospf network point-to-point
interface Loopback3
 ip address 10.2.1.1 255.255.255.0
 ip ospf network point-to-point
interface Loopback4
 ip address 10.3.1.1 255.255.255.0
 ip ospf network point-to-point
router ospf 1
 router-id 192.0.2.3
 network 198.51.100.4 0.0.0.3 area 1
 network 10.1.0.0 0.0.255.255 area 1
 network 10.2.0.0 0.0.255.255 area 1
 network 10.3.0.0 0.0.255.255 area 1
";

    let snap = NetworkSnapshot::new()
        .with_device("r_core", parse_device(Platform::CiscoIos, r_core))
        .with_device("r_abr", parse_device(Platform::CiscoIos, r_abr))
        .with_device("r_a1", parse_device(Platform::CiscoIos, r_a1));

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.report().converged);

    let core_rib = dp.vrf_rib("r_core", DEFAULT_VRF).expect("r_core rib");

    // 10.1.0.0/16 summary IS advertised as Type-3 Inter-Area; component /24s are suppressed.
    let summary_10_1: IpPrefix = "10.1.0.0/16".parse().expect("prefix");
    let sum_routes = core_rib
        .routes_for_prefix(summary_10_1)
        .expect("10.1.0.0/16 Type-3 summary");
    assert_eq!(sum_routes[0].protocol, RouteProtocol::OspfInterArea);
    assert!(
        core_rib
            .routes_for_prefix("10.1.1.0/24".parse().expect("prefix"))
            .is_none()
    );
    assert!(
        core_rib
            .routes_for_prefix("10.1.2.0/24".parse().expect("prefix"))
            .is_none()
    );

    // 10.2.0.0/16 has `not-advertise`: neither summary nor component /24 enters Area 0.
    assert!(
        core_rib
            .routes_for_prefix("10.2.0.0/16".parse().expect("prefix"))
            .is_none()
    );
    assert!(
        core_rib
            .routes_for_prefix("10.2.1.0/24".parse().expect("prefix"))
            .is_none()
    );

    // 10.3.1.0/24 is outside all configured ranges and enters Area 0 normally.
    let pass_through = core_rib
        .routes_for_prefix("10.3.1.0/24".parse().expect("prefix"))
        .expect("10.3.1.0/24 passes through");
    assert_eq!(pass_through[0].protocol, RouteProtocol::OspfInterArea);

    // 10.9.0.0/16 has no active component routes in Area 1, so it is NOT originated.
    assert!(
        core_rib
            .routes_for_prefix("10.9.0.0/16".parse().expect("prefix"))
            .is_none()
    );

    // Traceroute from r_core -> 10.1.1.1 succeeds via the 10.1.0.0/16 Type-3 summary!
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("r_core", DEFAULT_VRF),
        icmp_flow(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(10, 1, 1, 1)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
}

fn assert_ospf_advanced_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let dev = parse_device(platform, raw);
    let rendered = render_tree(&dev, platform, RenderMode::Strict).expect("render strict");
    let relowered = lower_tree(&rendered.tree).expect("relower");
    assert_eq!(dev.model.ospf_advanced, relowered.model.ospf_advanced);
    dev
}

#[test]
fn ospf_virtual_link_and_area_range_codecs_roundtrip_ios_eos_nxos() {
    let key = ospf_advanced_key(DEFAULT_VRF, "1");

    // 1. Cisco IOS lowering + Strict round-trip.
    let ios_dev = assert_ospf_advanced_roundtrip(
        Platform::CiscoIos,
        "\
hostname r_ios
router ospf 1
 router-id 192.0.2.1
 area 1 virtual-link 192.0.2.2
 area 1 range 10.1.0.0 255.255.0.0
 area 1 range 10.2.0.0 255.255.0.0 not-advertise
",
    );
    let ios_adv = ios_dev
        .model
        .ospf_advanced
        .get(&key)
        .expect("ios ospf_advanced");
    assert!(!ios_adv.is_empty());
    assert_eq!(
        ios_adv.virtual_links,
        vec![OspfVirtualLink {
            transit_area: OspfArea {
                id: 1,
                stub: false,
                nssa: false,
            },
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
        }]
    );
    assert_eq!(
        ios_adv.area_ranges,
        vec![
            OspfAreaRange {
                area_id: 1,
                prefix: "10.1.0.0/16".parse::<Ipv4Prefix>().expect("prefix"),
                not_advertise: false,
                cost: None,
            },
            OspfAreaRange {
                area_id: 1,
                prefix: "10.2.0.0/16".parse::<Ipv4Prefix>().expect("prefix"),
                not_advertise: true,
                cost: None,
            },
        ]
    );

    // 2. Arista EOS lowering + Strict round-trip (CIDR range form).
    let eos_dev = assert_ospf_advanced_roundtrip(
        Platform::AristaEos,
        "\
hostname r_eos
router ospf 1
 router-id 192.0.2.3
 area 1 virtual-link 192.0.2.4
 area 1 range 10.10.0.0/16 not-advertise
",
    );
    let eos_adv = eos_dev
        .model
        .ospf_advanced
        .get(&key)
        .expect("eos ospf_advanced");
    assert_eq!(eos_adv.virtual_links.len(), 1);
    assert_eq!(eos_adv.area_ranges.len(), 1);
    assert!(eos_adv.area_ranges[0].not_advertise);

    // 3. Cisco NX-OS lowering + Strict round-trip.
    let nxos_dev = assert_ospf_advanced_roundtrip(
        Platform::CiscoNxos,
        "\
hostname r_nxos
router ospf 1
 router-id 192.0.2.5
 area 0.0.0.1 virtual-link 192.0.2.6
 area 0.0.0.1 range 10.20.0.0/16 not-advertise
",
    );
    let nxos_adv = nxos_dev
        .model
        .ospf_advanced
        .get(&key)
        .expect("nxos ospf_advanced");
    assert_eq!(nxos_adv.virtual_links.len(), 1);
    assert_eq!(nxos_adv.virtual_links[0].transit_area.id, 1);
    assert_eq!(
        nxos_adv.virtual_links[0].peer_router_id,
        Ipv4Addr::new(192, 0, 2, 6)
    );
    assert_eq!(nxos_adv.area_ranges.len(), 1);
}

#[test]
fn ospf_virtual_link_and_area_range_codecs_roundtrip_junos() {
    let junos_dev = assert_ospf_advanced_roundtrip(
        Platform::JuniperJunos,
        "\
set system host-name r_junos
set protocols ospf area 0.0.0.1 virtual-link neighbor-id 192.0.2.8
set protocols ospf area 0.0.0.1 area-range 10.30.0.0/16
set protocols ospf area 0.0.0.1 area-range 10.31.0.0/16 restrict
",
    );
    let junos_key = ospf_advanced_key(DEFAULT_VRF, "default");
    let junos_adv = junos_dev
        .model
        .ospf_advanced
        .get(&junos_key)
        .expect("junos ospf_advanced");
    assert_eq!(
        junos_adv.virtual_links,
        vec![OspfVirtualLink {
            transit_area: OspfArea {
                id: 1,
                stub: false,
                nssa: false,
            },
            peer_router_id: Ipv4Addr::new(192, 0, 2, 8),
        }]
    );
    assert_eq!(junos_adv.area_ranges.len(), 2);
    assert!(!junos_adv.area_ranges[0].not_advertise);
    assert!(junos_adv.area_ranges[1].not_advertise);
}
