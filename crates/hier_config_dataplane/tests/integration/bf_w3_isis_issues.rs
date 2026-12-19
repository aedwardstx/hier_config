//! Regression tests for Wave 3 IS-IS Engine Batfish issues:
//! - `#1703`: IS-IS L2-to-L1 route leaking (route-map/prefix-list filter + RFC 5302 UP/DOWN
//!   bit loop prevention), external route redistribution (connected/static/BGP/OSPF), wide vs
//!   narrow metric semantics (`metric-style wide` vs `narrow` 63-cap / 1023-path-cap), and
//!   route summarization (`summary-address`).
//! - `#8759`: Cisco IOS multi-process IS-IS (`router isis <tag> vrf <vrf>`) with
//!   `address-family ipv6`, VRF-scoped isolation, and inter-process redistribution.

use hier_config_core::Platform;
use hier_config_dataplane::{RibNextHop, RouteProtocol};
use hier_config_ir::NeutralDeviceConfig;
use hier_config_ir::isis::IsisMetricStyle;

use crate::common::{
    dataplane_from_configs, dataplane_from_devices, parse_device, render_platform, rib_has,
    rib_has_vrf, rib_routes, rib_routes_vrf,
};

fn parse_ios(raw: &str) -> NeutralDeviceConfig {
    parse_device(Platform::CiscoIos, raw)
}

// ============================================================================
// #1703 — L2-to-L1 route leaking with route-map filter
// ============================================================================

#[test]
fn issue_1703_l2_to_l1_leaking_respects_route_map_filter() {
    let r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-1
";
    let r2 = "\
hostname r2
ip prefix-list ALLOW_LEAK seq 10 permit 10.200.1.0/24
route-map LEAK_L2_TO_L1 permit 10
 match ip address prefix-list ALLOW_LEAK
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 10
interface GigabitEthernet0/1
 ip address 10.0.23.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 15
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-1-2
 redistribute isis ip level-2 into level-1 route-map LEAK_L2_TO_L1
";
    let r3 = "\
hostname r3
interface Loopback1
 ip address 10.200.1.1 255.255.255.0
 ip router isis CORE
 isis passive
interface Loopback2
 ip address 10.200.2.1 255.255.255.0
 ip router isis CORE
 isis passive
interface GigabitEthernet0/0
 ip address 10.0.23.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 15
router isis CORE
 net 49.0002.0000.0000.0003.00
 is-type level-2-only
";

    let dp = dataplane_from_configs(Platform::CiscoIos, [("r1", r1), ("r2", r2), ("r3", r3)]);
    assert!(dp.report().converged);

    let routes = rib_routes(&dp, "r1", "10.200.1.0/24");
    assert_eq!(routes.len(), 1);
    assert_eq!(
        (routes[0].protocol, routes[0].metric),
        (RouteProtocol::IsisL1, 25)
    );
    assert!(!rib_has(&dp, "r1", "10.200.2.0/24"));
}

// ============================================================================
// #1703 — L2-to-L1 RFC 5302 UP/DOWN bit loop prevention
// ============================================================================

#[test]
fn issue_1703_l2_to_l1_down_bit_prevents_readvertising_into_l2() {
    let isis_node = |host, lo_opt: Option<&str>, ifaces: &[(&str, &str)], net, is_type, extra| {
        use std::fmt::Write as _;
        let mut s = format!("hostname {host}\n");
        if let Some(lo) = lo_opt {
            let _ = writeln!(
                s,
                "interface Loopback0\n ip address {lo}\n ip router isis CORE\n isis passive"
            );
        }
        for &(ifn, ip) in ifaces {
            let _ = writeln!(
                s,
                "interface {ifn}\n ip address {ip} 255.255.255.252\n ip router isis CORE\n isis network point-to-point"
            );
        }
        let _ = write!(
            s,
            "router isis CORE\n net {net}\n is-type {is_type}\n{extra}"
        );
        parse_ios(&s)
    };

    let dp = dataplane_from_devices(
        [
            (
                "r3",
                Some("10.99.0.1 255.255.255.0"),
                &[("GigabitEthernet0/0", "10.0.1.1")][..],
                "49.0002.0000.0000.0003.00",
                "level-2-only",
                "",
            ),
            (
                "b1",
                None,
                &[
                    ("GigabitEthernet0/0", "10.0.1.2"),
                    ("GigabitEthernet0/1", "10.0.2.1"),
                ],
                "49.0001.0000.0000.0011.00",
                "level-1-2",
                " redistribute isis ip level-2 into level-1\n",
            ),
            (
                "r1",
                Some("192.0.2.1 255.255.255.255"),
                &[
                    ("GigabitEthernet0/0", "10.0.2.2"),
                    ("GigabitEthernet0/1", "10.0.3.1"),
                ],
                "49.0001.0000.0000.0001.00",
                "level-1",
                "",
            ),
            (
                "b2",
                None,
                &[
                    ("GigabitEthernet0/0", "10.0.3.2"),
                    ("GigabitEthernet0/1", "10.0.4.1"),
                ],
                "49.0001.0000.0000.0012.00",
                "level-1-2",
                "",
            ),
            (
                "r4",
                None,
                &[("GigabitEthernet0/0", "10.0.4.2")],
                "49.0003.0000.0000.0004.00",
                "level-2-only",
                "",
            ),
        ]
        .into_iter()
        .map(|(h, lo, ifs, net, ty, ex)| (h, isis_node(h, lo, ifs, net, ty, ex))),
    );
    assert!(dp.report().converged);

    assert!(rib_has(&dp, "r1", "10.99.0.0/24"));
    assert!(rib_has(&dp, "b2", "10.99.0.0/24"));
    assert!(rib_has(&dp, "r4", "192.0.2.1/32"));
    assert!(!rib_has(&dp, "r4", "10.99.0.0/24"));
}

// ============================================================================
// #1703 — External route redistribution (BGP, OSPF, static) with metrics/policy
// ============================================================================

#[test]
fn issue_1703_external_redistribution_bgp_ospf_and_static() {
    let ext_bgp = "\
hostname ext_bgp
interface Loopback0
 ip address 203.0.113.1 255.255.255.0
interface GigabitEthernet0/0
 ip address 10.1.0.1 255.255.255.252
router bgp 65002
 bgp router-id 2.2.2.2
 network 203.0.113.0 mask 255.255.255.0
 neighbor 10.1.0.2 remote-as 65001
";
    let ext_ospf = "\
hostname ext_ospf
interface Loopback0
 ip address 198.51.100.129 255.255.255.128
 ip ospf network point-to-point
interface GigabitEthernet0/0
 ip address 10.2.0.1 255.255.255.252
router ospf 1
 router-id 3.3.3.3
 network 10.2.0.0 0.0.0.3 area 0
 network 198.51.100.128 0.0.0.127 area 0
";
    let r2 = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.1.0.2 255.255.255.252
interface GigabitEthernet0/1
 ip address 10.2.0.2 255.255.255.252
interface GigabitEthernet0/2
 ip address 10.3.0.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 10
ip route 10.88.0.0 255.255.255.0 Null0
router bgp 65001
 bgp router-id 1.1.1.2
 neighbor 10.1.0.1 remote-as 65002
router ospf 1
 router-id 1.1.1.2
 network 10.2.0.0 0.0.0.3 area 0
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-2-only
 redistribute bgp 65001 level-2 metric 40
 redistribute ospf 1 level-2 metric 25
 redistribute static level-2 metric 15
";
    let r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.3.0.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-2-only
";

    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("ext_bgp", ext_bgp),
            ("ext_ospf", ext_ospf),
            ("r2", r2),
            ("r1", r1),
        ],
    );
    assert!(dp.report().converged);

    for (cidr, expected_metric) in [
        ("203.0.113.0/24", 50u32),
        ("198.51.100.128/25", 35),
        ("10.88.0.0/24", 25),
    ] {
        let routes = rib_routes(&dp, "r1", cidr);
        assert_eq!(
            (routes[0].protocol, routes[0].metric),
            (RouteProtocol::IsisL2, expected_metric)
        );
    }
}

// ============================================================================
// #1703 — Wide vs Narrow metric semantics (63 interface cap / 1023 path cap)
// ============================================================================

#[test]
fn issue_1703_narrow_metric_caps_interface_at_63_while_wide_preserves_200() {
    let make_node = |idx, lo, style_line| {
        format!(
            "\
hostname r{idx}
{lo}interface GigabitEthernet0/0
 ip address 10.0.12.{idx} 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 200
router isis CORE
 net 49.0001.0000.0000.000{idx}.00
 is-type level-2-only
 {style_line}
"
        )
    };
    let lo2 = "interface Loopback0\n ip address 192.0.2.2 255.255.255.255\n ip router isis CORE\n isis passive\n";

    for (style, expected) in [("metric-style narrow", 63u32), ("metric-style wide", 200)] {
        let dp = dataplane_from_devices([
            ("r1", parse_ios(&make_node(1, "", style))),
            ("r2", parse_ios(&make_node(2, lo2, style))),
        ]);
        let adj = dp
            .isis_adjacencies()
            .iter()
            .find(|a| a.node == "r1")
            .expect("r1 adj");
        assert_eq!(adj.metric_l2, expected);
        assert_eq!(rib_routes(&dp, "r1", "192.0.2.2/32")[0].metric, expected);
    }

    assert_eq!(IsisMetricStyle::Narrow.add_path_metric(1000, 63), 1023);
    assert_eq!(IsisMetricStyle::Wide.add_path_metric(1000, 200), 1200);
}

// ============================================================================
// #1703 — Route summarization (`summary-address`)
// ============================================================================

#[test]
fn issue_1703_summary_address_aggregates_suppresses_specifics_and_installs_discard() {
    let r1 = "\
hostname r1
interface Loopback1
 ip address 10.10.1.1 255.255.255.0
 ip router isis CORE
 isis passive
 isis metric 5
interface Loopback2
 ip address 10.10.2.1 255.255.255.0
 ip router isis CORE
 isis passive
 isis metric 20
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-1
";
    let r2 = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 10
interface GigabitEthernet0/1
 ip address 10.0.23.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 10
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-1-2
 summary-address 10.10.0.0 255.255.0.0 level-2
 summary-address 10.20.0.0 255.255.0.0 level-2
";
    let r3 = "\
hostname r3
interface GigabitEthernet0/0
 ip address 10.0.23.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 10
router isis CORE
 net 49.0002.0000.0000.0003.00
 is-type level-2-only
";

    let dp = dataplane_from_configs(Platform::CiscoIos, [("r1", r1), ("r2", r2), ("r3", r3)]);
    assert!(dp.report().converged);

    let r2_sum = rib_routes(&dp, "r2", "10.10.0.0/16");
    assert_eq!(r2_sum[0].next_hop, RibNextHop::Discard);
    assert_eq!(r2_sum[0].metric, 15);
    assert!(!rib_has(&dp, "r2", "10.20.0.0/16"));

    let r3_sum = rib_routes(&dp, "r3", "10.10.0.0/16");
    assert_eq!(
        (r3_sum[0].protocol, r3_sum[0].metric),
        (RouteProtocol::IsisL2, 25)
    );
    for absent in ["10.10.1.0/24", "10.10.2.0/24", "10.20.0.0/16"] {
        assert!(!rib_has(&dp, "r3", absent));
    }
}

// ============================================================================
// #8759 — Cisco IOS multi-process IS-IS (`router isis <tag> vrf <vrf>`) + IPv6 AF
// ============================================================================

#[test]
fn issue_8759_ios_multi_process_vrf_inline_and_ipv6_address_family() {
    let make_r = |idx, extra_if, extra_blue| {
        format!(
            "\
hostname r{idx}
vrf definition BLUE
 rd 65001:10
vrf definition GREEN
 rd 65001:20
{extra_if}interface GigabitEthernet0/0
 vrf forwarding BLUE
 ipv6 address 2001:db8:1::{idx}/64
 ipv6 router isis BLUE_P
 isis network point-to-point
 isis metric 10
interface GigabitEthernet0/1
 vrf forwarding GREEN
 ipv6 address 2001:db8:2::{idx}/64
 ipv6 router isis GREEN_P
 isis network point-to-point
 isis metric 10
router isis BLUE_P vrf BLUE
 net 49.0001.0000.0000.000{idx}.00
 is-type level-2-only
 address-family ipv6
  multi-topology
{extra_blue} exit-address-family
router isis GREEN_P vrf GREEN
 net 49.0002.0000.0000.000{idx}.00
 is-type level-2-only
 address-family ipv6
 exit-address-family
"
        )
    };
    let r1 = parse_ios(&make_r(
        1,
        "interface Loopback10\n vrf forwarding BLUE\n ipv6 address 2001:db8:10::1/128\n ipv6 router isis BLUE_P\n isis passive\nipv6 route vrf BLUE 2001:db8:99::/48 Null0\n",
        "  redistribute static level-2 metric 30\n",
    ));
    assert_eq!(r1.neutral.routing.isis_processes.len(), 2);
    assert_eq!(r1.neutral.routing.isis_processes[0].tag, "BLUE_P");
    assert_eq!(r1.neutral.routing.isis_processes[0].vrf, "BLUE");
    assert!(r1.neutral.routing.isis_processes[0].ipv6_enabled);
    assert!(r1.neutral.routing.isis_processes[0].ipv6_multi_topology);
    assert_eq!(r1.neutral.routing.isis_processes[1].tag, "GREEN_P");
    assert_eq!(r1.neutral.routing.isis_processes[1].vrf, "GREEN");
    assert!(r1.neutral.routing.isis_processes[1].ipv6_enabled);

    let relowered = parse_ios(&render_platform(&r1, Platform::CiscoIos));
    assert_eq!(
        relowered.neutral.routing.isis_processes,
        r1.neutral.routing.isis_processes
    );

    let dp = dataplane_from_devices([("r1", r1), ("r2", parse_ios(&make_r(2, "", "")))]);
    assert!(dp.report().converged);

    assert!(rib_has_vrf(&dp, "r2", "BLUE", "2001:db8:10::1/128"));
    let static_r = rib_routes_vrf(&dp, "r2", "BLUE", "2001:db8:99::/48");
    assert_eq!(
        (static_r[0].protocol, static_r[0].metric),
        (RouteProtocol::IsisL2, 40)
    );

    assert!(!rib_has_vrf(&dp, "r2", "GREEN", "2001:db8:10::1/128"));
    assert!(!rib_has_vrf(&dp, "r2", "GREEN", "2001:db8:99::/48"));
}

#[test]
fn issue_8759_same_vrf_multi_process_isolation_and_inter_process_redistribution() {
    let r1 = "\
hostname r1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip router isis PROC_A
 isis passive
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 ip router isis PROC_A
 isis network point-to-point
 isis metric 10
router isis PROC_A
 net 49.0001.0000.0000.0001.00
 is-type level-2-only
";
    let r3 = "\
hostname r3
interface GigabitEthernet0/0
 ip address 10.0.23.2 255.255.255.252
 ip router isis PROC_B
 isis network point-to-point
 isis metric 10
router isis PROC_B
 net 49.0002.0000.0000.0003.00
 is-type level-2-only
";
    let build_r2 = |redist_line: &str| {
        format!(
            "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 ip router isis PROC_A
 isis network point-to-point
 isis metric 10
interface GigabitEthernet0/1
 ip address 10.0.23.1 255.255.255.252
 ip router isis PROC_B
 isis network point-to-point
 isis metric 10
router isis PROC_A
 net 49.0001.0000.0000.0002.00
 is-type level-2-only
router isis PROC_B
 net 49.0002.0000.0000.0002.00
 is-type level-2-only
 {redist_line}
"
        )
    };
    let r2_iso = build_r2("");
    let dp_iso = dataplane_from_configs(
        Platform::CiscoIos,
        [("r1", r1), ("r2", r2_iso.as_str()), ("r3", r3)],
    );
    assert!(!rib_has(&dp_iso, "r3", "192.0.2.1/32"));

    let r2_red = build_r2("redistribute isis PROC_A level-2 metric 50");
    let dp_redist = dataplane_from_configs(
        Platform::CiscoIos,
        [("r1", r1), ("r2", r2_red.as_str()), ("r3", r3)],
    );
    let r3_routes = rib_routes(&dp_redist, "r3", "192.0.2.1/32");
    assert_eq!(
        (r3_routes[0].protocol, r3_routes[0].metric),
        (RouteProtocol::IsisL2, 60)
    );
}
