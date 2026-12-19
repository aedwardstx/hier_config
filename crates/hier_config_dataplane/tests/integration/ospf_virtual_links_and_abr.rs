//! Integration tests for `OSPFv2` Virtual Links (RFC 2328 §15), Multi-ABR NSSA
//! Type-7 -> Type-5 translator election (RFC 3101 §3.1), ABR Type-3
//! `area_ranges` summary & `not-advertise` filtering, Type-4 ASBR forwarder
//! cost propagation, and IOS / EOS / NX-OS / Junos codec round-trips.

use std::net::Ipv4Addr;

use hier_config_core::Platform;
use hier_config_dataplane::{
    FlowDisposition, RibNextHop, RouteProtocol, StartLocation, TracerouteEngine,
};
use hier_config_ir::vrf_leak::{OspfAreaRange, OspfVirtualLink};
use hier_config_ir::{DEFAULT_VRF, NeutralDeviceConfig, OspfArea};

use crate::common::{
    dataplane_from_devices, icmp_flow_v4 as icmp_flow, ip_pfx, ip4, parse_device, render_platform,
    v4_pfx,
};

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
fn ospf_virtual_link_bridges_detached_area2_over_transit_area1_end_to_end() {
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
    let two_if_ospf = |host, ip0, c0, ip1, c1, rid, n0, a0, n1, a1| {
        format!(
            "\
hostname {host}
interface GigabitEthernet0/0
 ip address {ip0} 255.255.255.252
 ip ospf cost {c0}
interface GigabitEthernet0/1
 ip address {ip1} 255.255.255.252
 ip ospf cost {c1}
router ospf 1
 router-id {rid}
 network {n0} 0.0.0.3 area {a0}
 network {n1} 0.0.0.3 area {a1}
"
        )
    };
    let r_abr1_base = two_if_ospf(
        "r_abr1",
        "198.51.100.2",
        10,
        "198.51.100.5",
        10,
        "192.0.2.2",
        "198.51.100.0",
        0,
        "198.51.100.4",
        1,
    );
    let r_transit = two_if_ospf(
        "r_transit",
        "198.51.100.6",
        10,
        "198.51.100.9",
        15,
        "192.0.2.3",
        "198.51.100.4",
        1,
        "198.51.100.8",
        1,
    );
    let r_abr2_base = two_if_ospf(
        "r_abr2",
        "198.51.100.10",
        15,
        "198.51.100.13",
        10,
        "192.0.2.4",
        "198.51.100.8",
        1,
        "198.51.100.12",
        2,
    );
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

    let (core_lo, ext_pfx, area2_lo) = (
        ip_pfx("192.0.2.1/32"),
        ip_pfx("203.0.113.0/24"),
        ip_pfx("10.2.0.1/32"),
    );

    let dp_no_vl = dataplane_from_devices([
        ("r_core", parse_device(Platform::CiscoIos, r_core)),
        ("r_abr1", parse_device(Platform::CiscoIos, &r_abr1_base)),
        ("r_transit", parse_device(Platform::CiscoIos, &r_transit)),
        ("r_abr2", parse_device(Platform::CiscoIos, &r_abr2_base)),
        ("r_area2", parse_device(Platform::CiscoIos, r_area2)),
    ]);
    assert!(dp_no_vl.report().converged);
    assert!(
        dp_no_vl
            .vrf_rib("r_area2", DEFAULT_VRF)
            .expect("a2")
            .routes_for_prefix(core_lo)
            .is_none()
    );
    assert!(
        dp_no_vl
            .vrf_rib("r_core", DEFAULT_VRF)
            .expect("core")
            .routes_for_prefix(area2_lo)
            .is_none()
    );

    let r_abr1_vl = format!("{r_abr1_base} area 1 virtual-link 192.0.2.4\n");
    let r_abr2_vl = format!("{r_abr2_base} area 1 virtual-link 192.0.2.2\n");
    let dp_vl = dataplane_from_devices([
        ("r_core", parse_device(Platform::CiscoIos, r_core)),
        ("r_abr1", parse_device(Platform::CiscoIos, &r_abr1_vl)),
        ("r_transit", parse_device(Platform::CiscoIos, &r_transit)),
        ("r_abr2", parse_device(Platform::CiscoIos, &r_abr2_vl)),
        ("r_area2", parse_device(Platform::CiscoIos, r_area2)),
    ]);
    assert!(dp_vl.report().converged);

    let a2_rib = dp_vl.vrf_rib("r_area2", DEFAULT_VRF).expect("r_area2 rib");
    let a2_to_core = a2_rib.routes_for_prefix(core_lo).expect("a2 -> core");
    assert_eq!(a2_to_core[0].protocol, RouteProtocol::OspfInterArea);
    assert_eq!(a2_to_core[0].metric, 46);

    let a2_ext = a2_rib.routes_for_prefix(ext_pfx).expect("a2 -> ext");
    assert_eq!(a2_ext[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(a2_ext[0].metric, 20);

    let core_to_a2 = dp_vl
        .vrf_rib("r_core", DEFAULT_VRF)
        .expect("core")
        .routes_for_prefix(area2_lo)
        .expect("core -> a2");
    assert_eq!(core_to_a2[0].protocol, RouteProtocol::OspfInterArea);
    assert_eq!(core_to_a2[0].metric, 46);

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
    let bb = |idx, ip, net| {
        format!(
            "\
hostname r_bb{idx}
interface Loopback0
 ip address 10.0.{idx}.1 255.255.255.255
interface GigabitEthernet0/0
 ip address {ip} 255.255.255.252
 ip ospf cost 5
router ospf 1
 router-id 10.0.{idx}.1
 network 10.0.{idx}.1 0.0.0.0 area 0
 network {net} 0.0.0.3 area 0
"
        )
    };
    let abr = |idx, ip0, c0, ip1, c1, n0, a0, n1, a1, peer| {
        format!(
            "\
hostname r_abr{idx}
interface GigabitEthernet0/0
 ip address {ip0} 255.255.255.252
 ip ospf cost {c0}
interface GigabitEthernet0/1
 ip address {ip1} 255.255.255.252
 ip ospf cost {c1}
router ospf 1
 router-id 10.0.{idx}.2
 network {n0} 0.0.0.3 area {a0}
 network {n1} 0.0.0.3 area {a1}
 area 1 virtual-link {peer}
"
        )
    };

    let dp = dataplane_from_devices([
        (
            "r_bb1",
            parse_device(Platform::CiscoIos, &bb(1, "198.51.100.1", "198.51.100.0")),
        ),
        (
            "r_abr1",
            parse_device(
                Platform::CiscoIos,
                &abr(
                    1,
                    "198.51.100.2",
                    5,
                    "198.51.100.5",
                    12,
                    "198.51.100.0",
                    0,
                    "198.51.100.4",
                    1,
                    "10.0.2.2",
                ),
            ),
        ),
        (
            "r_abr2",
            parse_device(
                Platform::CiscoIos,
                &abr(
                    2,
                    "198.51.100.6",
                    12,
                    "198.51.100.9",
                    5,
                    "198.51.100.4",
                    1,
                    "198.51.100.8",
                    0,
                    "10.0.1.2",
                ),
            ),
        ),
        (
            "r_bb2",
            parse_device(Platform::CiscoIos, &bb(2, "198.51.100.10", "198.51.100.8")),
        ),
    ]);
    assert!(dp.report().converged);

    let route = dp
        .vrf_rib("r_bb2", DEFAULT_VRF)
        .expect("r_bb2 rib")
        .routes_for_prefix(ip_pfx("10.0.1.1/32"))
        .expect("r_bb2 learns r_bb1 loopback across virtual link");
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
fn ospf_multi_abr_nssa_elects_highest_router_id_translator() {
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
    let nssa_abr = |name, ip0, c0, ip1, rid, n0, n1| {
        format!(
            "\
hostname {name}
interface GigabitEthernet0/0
 ip address {ip0} 255.255.255.252
 ip ospf cost {c0}
interface GigabitEthernet0/1
 ip address {ip1} 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id {rid}
 network {n0} 0.0.0.3 area 0
 network {n1} 0.0.0.3 area 1
 area 1 nssa
"
        )
    };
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

    let dp = dataplane_from_devices([
        ("r_core", parse_device(Platform::CiscoIos, r_core)),
        (
            "r_abr_low",
            parse_device(
                Platform::CiscoIos,
                &nssa_abr(
                    "r_abr_low",
                    "198.51.100.2",
                    5,
                    "198.51.100.9",
                    "192.0.2.10",
                    "198.51.100.0",
                    "198.51.100.8",
                ),
            ),
        ),
        (
            "r_abr_high",
            parse_device(
                Platform::CiscoIos,
                &nssa_abr(
                    "r_abr_high",
                    "198.51.100.6",
                    20,
                    "198.51.100.13",
                    "192.0.2.20",
                    "198.51.100.4",
                    "198.51.100.12",
                ),
            ),
        ),
        ("r_nssa", parse_device(Platform::CiscoIos, r_nssa)),
    ]);
    assert!(dp.report().converged);

    let routes = dp
        .vrf_rib("r_core", DEFAULT_VRF)
        .expect("r_core rib")
        .routes_for_prefix(ip_pfx("203.0.113.0/24"))
        .expect("r_core learns translated Type-5 external route");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(routes[0].metric, 25);
    assert_eq!(
        routes[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/1".to_string(),
            address: ip4(198, 51, 100, 6),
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

    let dp = dataplane_from_devices([
        ("r_core", parse_device(Platform::CiscoIos, r_core)),
        ("r_abr", parse_device(Platform::CiscoIos, r_abr)),
        ("r_a1", parse_device(Platform::CiscoIos, r_a1)),
    ]);
    assert!(dp.report().converged);

    let core_rib = dp.vrf_rib("r_core", DEFAULT_VRF).expect("r_core rib");
    assert_eq!(
        core_rib
            .routes_for_prefix(ip_pfx("10.1.0.0/16"))
            .expect("summary")[0]
            .protocol,
        RouteProtocol::OspfInterArea
    );
    assert_eq!(
        core_rib
            .routes_for_prefix(ip_pfx("10.3.1.0/24"))
            .expect("pass")[0]
            .protocol,
        RouteProtocol::OspfInterArea
    );
    for absent in [
        "10.1.1.0/24",
        "10.1.2.0/24",
        "10.2.0.0/16",
        "10.2.1.0/24",
        "10.9.0.0/16",
    ] {
        assert!(core_rib.routes_for_prefix(ip_pfx(absent)).is_none());
    }

    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("r_core", DEFAULT_VRF),
        icmp_flow(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(10, 1, 1, 1)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
}

fn assert_ospf_advanced_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let dev = parse_device(platform, raw);
    let relowered = parse_device(platform, &render_platform(&dev, platform));
    assert_eq!(
        dev.neutral.routing.ospf_processes,
        relowered.neutral.routing.ospf_processes
    );
    dev
}

#[test]
fn ospf_virtual_link_and_area_range_codecs_roundtrip_ios_eos_nxos() {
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
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "1")
        .expect("ios adv");
    assert!(!ios_adv.is_empty());
    assert_eq!(
        ios_adv.virtual_links,
        vec![OspfVirtualLink {
            transit_area: OspfArea {
                id: 1,
                stub: false,
                nssa: false
            },
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
        }]
    );
    assert_eq!(
        ios_adv.area_ranges,
        vec![
            OspfAreaRange {
                area_id: 1,
                prefix: v4_pfx("10.1.0.0/16"),
                not_advertise: false,
                cost: None
            },
            OspfAreaRange {
                area_id: 1,
                prefix: v4_pfx("10.2.0.0/16"),
                not_advertise: true,
                cost: None
            },
        ]
    );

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
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "1")
        .expect("eos adv");
    assert_eq!(eos_adv.virtual_links.len(), 1);
    assert_eq!(eos_adv.area_ranges.len(), 1);
    assert!(eos_adv.area_ranges[0].not_advertise);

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
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "1")
        .expect("nxos adv");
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
    let junos_adv = junos_dev
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "default")
        .expect("junos adv");
    assert_eq!(
        junos_adv.virtual_links,
        vec![OspfVirtualLink {
            transit_area: OspfArea {
                id: 1,
                stub: false,
                nssa: false
            },
            peer_router_id: Ipv4Addr::new(192, 0, 2, 8),
        }]
    );
    assert_eq!(junos_adv.area_ranges.len(), 2);
    assert!(!junos_adv.area_ranges[0].not_advertise);
    assert!(junos_adv.area_ranges[1].not_advertise);
}
