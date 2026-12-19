//! Integration tests for `OSPFv2` Virtual Links (RFC 2328 §15), Multi-ABR NSSA
//! Type-7 -> Type-5 translator election (RFC 3101 §3.1), ABR Type-3
//! `area_ranges` summary & `not-advertise` filtering, Type-4 ASBR forwarder
//! cost propagation, and IOS / EOS / NX-OS / Junos codec round-trips.

use hier_config_core::Platform;
use hier_config_dataplane::{FlowDisposition, RibNextHop, RouteProtocol};
use hier_config_ir::vrf_leak::{OspfAreaRange, OspfVirtualLink};
use hier_config_ir::{DEFAULT_VRF, NeutralDeviceConfig, OspfArea};

use crate::common::{
    assert_rib_proto, assert_rib_proto_metric, assert_trace_disp, assert_trace_hops,
    dataplane_from_configs, icmp_flow_v4 as icmp_flow, ios_ospf, ip4, parse_device,
    render_platform, rib_has, rib_routes, v4_pfx, v4a,
};

#[test]
fn ospf_virtual_link_bridges_detached_area2_over_transit_area1_end_to_end() {
    let r_core = ios_ospf(
        "r_core",
        "192.0.2.1",
        "Lo0 192.0.2.1/32@0; Gi0/0 198.51.100.1/30:10@0",
        " redistribute static subnets metric 20 metric-type 2\nip route 203.0.113.0 255.255.255.0 Null0\n",
    );
    let r_abr1 = ios_ospf(
        "r_abr1",
        "192.0.2.2",
        "Gi0/0 198.51.100.2/30:10@0; Gi0/1 198.51.100.5/30:10@1",
        "",
    );
    let r_transit = ios_ospf(
        "r_transit",
        "192.0.2.3",
        "Gi0/0 198.51.100.6/30:10@1; Gi0/1 198.51.100.9/30:15@1",
        "",
    );
    let r_abr2 = ios_ospf(
        "r_abr2",
        "192.0.2.4",
        "Gi0/0 198.51.100.10/30:15@1; Gi0/1 198.51.100.13/30:10@2",
        "",
    );
    let r_area2 = ios_ospf(
        "r_area2",
        "192.0.2.5",
        "Lo0 10.2.0.1/32@2; Gi0/0 198.51.100.14/30:10@2",
        "",
    );

    let dp_no_vl = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("r_core", &*r_core),
            ("r_abr1", &*r_abr1),
            ("r_transit", &*r_transit),
            ("r_abr2", &*r_abr2),
            ("r_area2", &*r_area2),
        ],
    );
    assert!(dp_no_vl.report().converged);
    assert!(
        !rib_has(&dp_no_vl, "r_area2", "192.0.2.1/32")
            && !rib_has(&dp_no_vl, "r_core", "10.2.0.1/32")
    );

    let r_abr1_vl = format!("{r_abr1} area 1 virtual-link 192.0.2.4\n");
    let r_abr2_vl = format!("{r_abr2} area 1 virtual-link 192.0.2.2\n");
    let dp_vl = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("r_core", &*r_core),
            ("r_abr1", &*r_abr1_vl),
            ("r_transit", &*r_transit),
            ("r_abr2", &*r_abr2_vl),
            ("r_area2", &*r_area2),
        ],
    );
    assert!(dp_vl.report().converged);
    for (node, pfx, proto, metric) in [
        ("r_area2", "192.0.2.1/32", RouteProtocol::OspfInterArea, 46),
        ("r_area2", "203.0.113.0/24", RouteProtocol::OspfE2, 20),
        ("r_core", "10.2.0.1/32", RouteProtocol::OspfInterArea, 46),
    ] {
        assert_rib_proto_metric(&dp_vl, node, pfx, proto, metric);
    }
    assert_trace_hops(
        &dp_vl,
        "r_area2",
        icmp_flow(v4a(10, 2, 0, 1), v4a(192, 0, 2, 1)),
        &["r_area2", "r_abr2", "r_transit", "r_abr1", "r_core"],
    );
    assert_trace_hops(
        &dp_vl,
        "r_core",
        icmp_flow(v4a(192, 0, 2, 1), v4a(10, 2, 0, 1)),
        &["r_core", "r_abr1", "r_transit", "r_abr2", "r_area2"],
    );
}

#[test]
fn ospf_virtual_link_heals_disconnected_area0_partitions() {
    let bb1 = ios_ospf(
        "r_bb1",
        "10.0.1.1",
        "Lo0 10.0.1.1/32@0; Gi0/0 198.51.100.1/30:5@0",
        "",
    );
    let abr1 = ios_ospf(
        "r_abr1",
        "10.0.1.2",
        "Gi0/0 198.51.100.2/30:5@0; Gi0/1 198.51.100.5/30:12@1",
        " area 1 virtual-link 10.0.2.2\n",
    );
    let abr2 = ios_ospf(
        "r_abr2",
        "10.0.2.2",
        "Gi0/0 198.51.100.6/30:12@1; Gi0/1 198.51.100.9/30:5@0",
        " area 1 virtual-link 10.0.1.2\n",
    );
    let bb2 = ios_ospf(
        "r_bb2",
        "10.0.2.1",
        "Lo0 10.0.2.1/32@0; Gi0/0 198.51.100.10/30:5@0",
        "",
    );
    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("r_bb1", &*bb1),
            ("r_abr1", &*abr1),
            ("r_abr2", &*abr2),
            ("r_bb2", &*bb2),
        ],
    );
    assert!(dp.report().converged);
    assert_rib_proto_metric(&dp, "r_bb2", "10.0.1.1/32", RouteProtocol::Ospf, 23);
    assert_trace_disp(
        &dp,
        "r_bb2",
        icmp_flow(v4a(10, 0, 2, 1), v4a(10, 0, 1, 1)),
        FlowDisposition::Accepted,
    );
}

#[test]
fn ospf_multi_abr_nssa_elects_highest_router_id_translator() {
    let r_core = ios_ospf(
        "r_core",
        "192.0.2.1",
        "Gi0/0 198.51.100.1/30:5@0; Gi0/1 198.51.100.5/30:20@0",
        "",
    );
    let r_nssa = ios_ospf(
        "r_nssa",
        "192.0.2.30",
        "Gi0/0 198.51.100.10/30:10@1; Gi0/1 198.51.100.14/30:10@1",
        " area 1 nssa\n redistribute static subnets metric 25 metric-type 2\nip route 203.0.113.0 255.255.255.0 Null0\n",
    );
    let low = ios_ospf(
        "r_abr_low",
        "192.0.2.10",
        "Gi0/0 198.51.100.2/30:5@0; Gi0/1 198.51.100.9/30:10@1",
        " area 1 nssa\n",
    );
    let high = ios_ospf(
        "r_abr_high",
        "192.0.2.20",
        "Gi0/0 198.51.100.6/30:20@0; Gi0/1 198.51.100.13/30:10@1",
        " area 1 nssa\n",
    );
    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("r_core", &*r_core),
            ("r_abr_low", &*low),
            ("r_abr_high", &*high),
            ("r_nssa", &*r_nssa),
        ],
    );
    assert!(dp.report().converged);
    let routes = rib_routes(&dp, "r_core", "203.0.113.0/24");
    assert_eq!(
        (routes.len(), routes[0].protocol, routes[0].metric),
        (1, RouteProtocol::OspfE2, 25)
    );
    assert_eq!(
        routes[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/1".to_string(),
            address: ip4(198, 51, 100, 6)
        }
    );
}

#[test]
fn ospf_abr_area_ranges_summary_and_not_advertise_suppression() {
    let r_core = ios_ospf(
        "r_core",
        "192.0.2.1",
        "Lo0 192.0.2.1/32@0; Gi0/0 198.51.100.1/30:10@0",
        "",
    );
    let r_abr = ios_ospf(
        "r_abr",
        "192.0.2.2",
        "Gi0/0 198.51.100.2/30:10@0; Gi0/1 198.51.100.5/30:10@1",
        " area 1 range 10.1.0.0 255.255.0.0\n area 1 range 10.2.0.0 255.255.0.0 not-advertise\n area 1 range 10.9.0.0 255.255.0.0\n",
    );
    let mut r_a1 = String::from(
        "hostname r_a1\ninterface GigabitEthernet0/0\n ip address 198.51.100.6 255.255.255.252\n ip ospf cost 10\n",
    );
    for (n, ip) in [
        (1, "10.1.1.1"),
        (2, "10.1.2.1"),
        (3, "10.2.1.1"),
        (4, "10.3.1.1"),
    ] {
        use std::fmt::Write as _;
        let _ = writeln!(
            r_a1,
            "interface Loopback{n}\n ip address {ip} 255.255.255.0\n ip ospf network point-to-point"
        );
    }
    r_a1.push_str(concat!(
        "router ospf 1\n router-id 192.0.2.3\n network 198.51.100.4 0.0.0.3 area 1\n",
        " network 10.1.0.0 0.0.255.255 area 1\n",
        " network 10.2.0.0 0.0.255.255 area 1\n",
        " network 10.3.0.0 0.0.255.255 area 1\n",
    ));

    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("r_core", r_core.as_str()),
            ("r_abr", r_abr.as_str()),
            ("r_a1", r_a1.as_str()),
        ],
    );
    assert!(dp.report().converged);

    assert_rib_proto(&dp, "r_core", "10.1.0.0/16", RouteProtocol::OspfInterArea);
    assert_rib_proto(&dp, "r_core", "10.3.1.0/24", RouteProtocol::OspfInterArea);
    for absent in [
        "10.1.1.0/24",
        "10.1.2.0/24",
        "10.2.0.0/16",
        "10.2.1.0/24",
        "10.9.0.0/16",
    ] {
        assert!(!rib_has(&dp, "r_core", absent));
    }

    assert_trace_disp(
        &dp,
        "r_core",
        icmp_flow(v4a(192, 0, 2, 1), v4a(10, 1, 1, 1)),
        FlowDisposition::Accepted,
    );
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
            peer_router_id: v4a(192, 0, 2, 2),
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
    assert_eq!(nxos_adv.virtual_links[0].peer_router_id, v4a(192, 0, 2, 6));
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
            peer_router_id: v4a(192, 0, 2, 8),
        }]
    );
    assert_eq!(junos_adv.area_ranges.len(), 2);
    assert!(!junos_adv.area_ranges[0].not_advertise);
    assert!(junos_adv.area_ranges[1].not_advertise);
}
