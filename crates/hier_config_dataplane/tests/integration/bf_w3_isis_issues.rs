//! Regression tests for Wave 3 IS-IS Engine Batfish issues:
//! - `#1703`: IS-IS L2-to-L1 route leaking (route-map/prefix-list filter + RFC 5302 UP/DOWN
//!   bit loop prevention), external route redistribution (connected/static/BGP/OSPF), wide vs
//!   narrow metric semantics (`metric-style wide` vs `narrow` 63-cap / 1023-path-cap), and
//!   route summarization (`summary-address`).
//! - `#8759`: Cisco IOS multi-process IS-IS (`router isis <tag> vrf <vrf>`) with
//!   `address-family ipv6`, VRF-scoped isolation, and inter-process redistribution.

use hier_config_core::Platform;
use hier_config_dataplane::{RibNextHop, RouteProtocol};
use hier_config_ir::isis::IsisMetricStyle;
use hier_config_ir::{DEFAULT_VRF, NeutralDeviceConfig};

use crate::common::{dataplane_from_devices, ip_pfx, parse_device, render_platform};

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

    let dp = dataplane_from_devices([
        ("r1", parse_ios(r1)),
        ("r2", parse_ios(r2)),
        ("r3", parse_ios(r3)),
    ]);
    assert!(dp.report().converged);

    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    let routes = r1_rib
        .routes_for_prefix(ip_pfx("10.200.1.0/24"))
        .expect("r1 should learn permitted L2->L1 leaked prefix");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::IsisL1);
    assert_eq!(routes[0].metric, 25);
    assert!(r1_rib.routes_for_prefix(ip_pfx("10.200.2.0/24")).is_none());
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

    let dp = dataplane_from_devices([
        (
            "r3",
            isis_node(
                "r3",
                Some("10.99.0.1 255.255.255.0"),
                &[("GigabitEthernet0/0", "10.0.1.1")],
                "49.0002.0000.0000.0003.00",
                "level-2-only",
                "",
            ),
        ),
        (
            "b1",
            isis_node(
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
        ),
        (
            "r1",
            isis_node(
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
        ),
        (
            "b2",
            isis_node(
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
        ),
        (
            "r4",
            isis_node(
                "r4",
                None,
                &[("GigabitEthernet0/0", "10.0.4.2")],
                "49.0003.0000.0000.0004.00",
                "level-2-only",
                "",
            ),
        ),
    ]);
    assert!(dp.report().converged);

    let (leaked_pfx, native_l1_pfx) = (ip_pfx("10.99.0.0/24"), ip_pfx("192.0.2.1/32"));
    assert!(
        dp.vrf_rib("r1", DEFAULT_VRF)
            .expect("r1")
            .routes_for_prefix(leaked_pfx)
            .is_some()
    );
    assert!(
        dp.vrf_rib("b2", DEFAULT_VRF)
            .expect("b2")
            .routes_for_prefix(leaked_pfx)
            .is_some()
    );

    let r4_rib = dp.vrf_rib("r4", DEFAULT_VRF).expect("r4 rib");
    assert!(r4_rib.routes_for_prefix(native_l1_pfx).is_some());
    assert!(r4_rib.routes_for_prefix(leaked_pfx).is_none());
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

    let dp = dataplane_from_devices([
        ("ext_bgp", parse_ios(ext_bgp)),
        ("ext_ospf", parse_ios(ext_ospf)),
        ("r2", parse_ios(r2)),
        ("r1", parse_ios(r1)),
    ]);
    assert!(dp.report().converged);

    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    for (cidr, expected_metric) in [
        ("203.0.113.0/24", 50u32),
        ("198.51.100.128/25", 35),
        ("10.88.0.0/24", 25),
    ] {
        let routes = r1_rib
            .routes_for_prefix(ip_pfx(cidr))
            .expect("redist route");
        assert_eq!(routes[0].protocol, RouteProtocol::IsisL2);
        assert_eq!(routes[0].metric, expected_metric);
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
    let target = ip_pfx("192.0.2.2/32");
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
        let route = dp
            .vrf_rib("r1", DEFAULT_VRF)
            .expect("r1")
            .routes_for_prefix(target)
            .expect("route");
        assert_eq!(route[0].metric, expected);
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

    let dp = dataplane_from_devices([
        ("r1", parse_ios(r1)),
        ("r2", parse_ios(r2)),
        ("r3", parse_ios(r3)),
    ]);
    assert!(dp.report().converged);

    let (summary_pfx, unbacked_pfx) = (ip_pfx("10.10.0.0/16"), ip_pfx("10.20.0.0/16"));
    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    let r2_sum = r2_rib
        .routes_for_prefix(summary_pfx)
        .expect("r2 discard summary");
    assert_eq!(r2_sum[0].next_hop, RibNextHop::Discard);
    assert_eq!(r2_sum[0].metric, 15);
    assert!(r2_rib.routes_for_prefix(unbacked_pfx).is_none());

    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    let r3_sum = r3_rib
        .routes_for_prefix(summary_pfx)
        .expect("r3 should learn summary");
    assert_eq!(r3_sum[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(r3_sum[0].metric, 25);
    for absent in [ip_pfx("10.10.1.0/24"), ip_pfx("10.10.2.0/24"), unbacked_pfx] {
        assert!(r3_rib.routes_for_prefix(absent).is_none());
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

    let (v6_lo, v6_static) = (ip_pfx("2001:db8:10::1/128"), ip_pfx("2001:db8:99::/48"));
    let r2_blue = dp.vrf_rib("r2", "BLUE").expect("r2 BLUE rib");
    assert!(r2_blue.routes_for_prefix(v6_lo).is_some());
    let static_r = r2_blue
        .routes_for_prefix(v6_static)
        .expect("r2 BLUE v6 static");
    assert_eq!(static_r[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(static_r[0].metric, 40);

    let r2_green = dp.vrf_rib("r2", "GREEN").expect("r2 GREEN rib");
    assert!(r2_green.routes_for_prefix(v6_lo).is_none());
    assert!(r2_green.routes_for_prefix(v6_static).is_none());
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
    let target = ip_pfx("192.0.2.1/32");

    let dp_iso = dataplane_from_devices([
        ("r1", parse_ios(r1)),
        ("r2", parse_ios(&build_r2(""))),
        ("r3", parse_ios(r3)),
    ]);
    assert!(
        dp_iso
            .vrf_rib("r3", DEFAULT_VRF)
            .expect("r3")
            .routes_for_prefix(target)
            .is_none()
    );

    let dp_redist = dataplane_from_devices([
        ("r1", parse_ios(r1)),
        (
            "r2",
            parse_ios(&build_r2("redistribute isis PROC_A level-2 metric 50")),
        ),
        ("r3", parse_ios(r3)),
    ]);
    let r3_routes = dp_redist
        .vrf_rib("r3", DEFAULT_VRF)
        .expect("r3")
        .routes_for_prefix(target)
        .expect("r3");
    assert_eq!(r3_routes[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(r3_routes[0].metric, 60);
}
