//! Regression tests for Wave 3 IS-IS Engine Batfish issues:
//! - `#1703`: IS-IS L2-to-L1 route leaking (route-map/prefix-list filter + RFC 5302 UP/DOWN
//!   bit loop prevention), external route redistribution (connected/static/BGP/OSPF), wide vs
//!   narrow metric semantics (`metric-style wide` vs `narrow` 63-cap / 1023-path-cap), and
//!   route summarization (`summary-address`).
//! - `#8759`: Cisco IOS multi-process IS-IS (`router isis <tag> vrf <vrf>`) with
//!   `address-family ipv6`, VRF-scoped isolation, and inter-process redistribution.

use hier_config_core::Platform;
use hier_config_ir::NeutralDeviceConfig;
use hier_config_ir::isis::IsisMetricStyle;
use hier_config_route_arena::{RibNextHop, RouteProtocol};

use crate::common::{
    assert_rib_proto_metric, dataplane_from_configs, dataplane_from_devices, ios_isis,
    parse_device, render_platform, rib_has, rib_has_vrf, rib_routes, rib_routes_vrf,
};

fn parse_ios(raw: &str) -> NeutralDeviceConfig {
    parse_device(Platform::CiscoIos, raw)
}

fn core(host: &str, area: u8, id: u8, lvl: &str, spec: &str, extra: &str) -> NeutralDeviceConfig {
    let net = format!("49.000{area}.0000.0000.00{id:02}.00");
    let ty = match lvl {
        "1" => "level-1",
        "2" => "level-2-only",
        _ => "level-1-2",
    };
    parse_ios(&ios_isis(host, "CORE", &net, ty, spec, extra))
}

#[test]
fn issue_1703_l2_to_l1_leaking_respects_route_map_filter() {
    let r2_ex = " redistribute isis ip level-2 into level-1 route-map LEAK_L2_TO_L1\n\
        ip prefix-list ALLOW_LEAK seq 10 permit 10.200.1.0/24\n\
        route-map LEAK_L2_TO_L1 permit 10\n match ip address prefix-list ALLOW_LEAK\n";
    let r2_ifs = "Gi0/0 10.0.12.2/30@10; Gi0/1 10.0.23.1/30@15";
    let r3_ifs = "Lo1 10.200.1.1/24!; Lo2 10.200.2.1/24!; Gi0/0 10.0.23.2/30@15";
    let dp = dataplane_from_devices([
        ("r1", core("r1", 1, 1, "1", "Gi0/0 10.0.12.1/30@10", "")),
        ("r2", core("r2", 1, 2, "12", r2_ifs, r2_ex)),
        ("r3", core("r3", 2, 3, "2", r3_ifs, "")),
    ]);
    assert!(dp.report().converged);
    assert_eq!(rib_routes(&dp, "r1", "10.200.1.0/24").len(), 1);
    assert_rib_proto_metric(&dp, "r1", "10.200.1.0/24", RouteProtocol::IsisL1, 25);
    assert!(!rib_has(&dp, "r1", "10.200.2.0/24"));
}

#[test]
fn issue_1703_l2_to_l1_down_bit_prevents_readvertising_into_l2() {
    let leak = " redistribute isis ip level-2 into level-1\n";
    let r1_ifs = "Lo0 192.0.2.1/32!; Gi0/0 10.0.2.2/30; Gi0/1 10.0.3.1/30";
    let dp = dataplane_from_devices([
        (
            "r3",
            core("r3", 2, 3, "2", "Lo0 10.99.0.1/24!; Gi0/0 10.0.1.1/30", ""),
        ),
        (
            "b1",
            core(
                "b1",
                1,
                11,
                "12",
                "Gi0/0 10.0.1.2/30; Gi0/1 10.0.2.1/30",
                leak,
            ),
        ),
        ("r1", core("r1", 1, 1, "1", r1_ifs, "")),
        (
            "b2",
            core(
                "b2",
                1,
                12,
                "12",
                "Gi0/0 10.0.3.2/30; Gi0/1 10.0.4.1/30",
                "",
            ),
        ),
        ("r4", core("r4", 3, 4, "2", "Gi0/0 10.0.4.2/30", "")),
    ]);
    assert!(dp.report().converged);
    assert!(rib_has(&dp, "r1", "10.99.0.0/24"));
    assert!(rib_has(&dp, "b2", "10.99.0.0/24"));
    assert!(rib_has(&dp, "r4", "192.0.2.1/32"));
    assert!(!rib_has(&dp, "r4", "10.99.0.0/24"));
}

// #1703 — External route redistribution (BGP, OSPF, static) with metrics/policy

#[test]
fn issue_1703_external_redistribution_bgp_ospf_and_static() {
    let ext_bgp = "hostname ext_bgp\ninterface Loopback0\n ip address 203.0.113.1 255.255.255.0\n\
        interface GigabitEthernet0/0\n ip address 10.1.0.1 255.255.255.252\n\
        router bgp 65002\n bgp router-id 2.2.2.2\n network 203.0.113.0 mask 255.255.255.0\n neighbor 10.1.0.2 remote-as 65001\n";
    let ext_ospf = "hostname ext_ospf\ninterface Loopback0\n ip address 198.51.100.129 255.255.255.128\n ip ospf network point-to-point\n\
        interface GigabitEthernet0/0\n ip address 10.2.0.1 255.255.255.252\n\
        router ospf 1\n router-id 3.3.3.3\n network 10.2.0.0 0.0.0.3 area 0\n network 198.51.100.128 0.0.0.127 area 0\n";
    let r2 = "hostname r2\ninterface GigabitEthernet0/0\n ip address 10.1.0.2 255.255.255.252\n\
        interface GigabitEthernet0/1\n ip address 10.2.0.2 255.255.255.252\n\
        interface GigabitEthernet0/2\n ip address 10.3.0.1 255.255.255.252\n ip router isis CORE\n isis network point-to-point\n isis metric 10\n\
        ip route 10.88.0.0 255.255.255.0 Null0\nrouter bgp 65001\n bgp router-id 1.1.1.2\n neighbor 10.1.0.1 remote-as 65002\n\
        router ospf 1\n router-id 1.1.1.2\n network 10.2.0.0 0.0.0.3 area 0\n\
        router isis CORE\n net 49.0001.0000.0000.0002.00\n is-type level-2-only\n\
        \x20redistribute bgp 65001 level-2 metric 40\n redistribute ospf 1 level-2 metric 25\n redistribute static level-2 metric 15\n";
    let r1 = ios_isis(
        "r1",
        "CORE",
        "49.0001.0000.0000.0001.00",
        "level-2-only",
        "Gi0/0 10.3.0.2/30@10",
        "",
    );
    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("ext_bgp", ext_bgp),
            ("ext_ospf", ext_ospf),
            ("r2", r2),
            ("r1", r1.as_str()),
        ],
    );
    assert!(dp.report().converged);
    for (cidr, metric) in [
        ("203.0.113.0/24", 50),
        ("198.51.100.128/25", 35),
        ("10.88.0.0/24", 25),
    ] {
        assert_rib_proto_metric(&dp, "r1", cidr, RouteProtocol::IsisL2, metric);
    }
}

#[test]
fn issue_1703_narrow_metric_caps_interface_at_63_while_wide_preserves_200() {
    let r2_ifs = "Lo0 192.0.2.2/32!; Gi0/0 10.0.12.2/30@200";
    for (style, expected) in [
        (" metric-style narrow\n", 63u32),
        (" metric-style wide\n", 200),
    ] {
        let dp = dataplane_from_devices([
            ("r1", core("r1", 1, 1, "2", "Gi0/0 10.0.12.1/30@200", style)),
            ("r2", core("r2", 1, 2, "2", r2_ifs, style)),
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

#[test]
fn issue_1703_summary_address_aggregates_suppresses_specifics_and_installs_discard() {
    let sum = " summary-address 10.10.0.0 255.255.0.0 level-2\n summary-address 10.20.0.0 255.255.0.0 level-2\n";
    let r1_ifs = "Lo1 10.10.1.1/24@5!; Lo2 10.10.2.1/24@20!; Gi0/0 10.0.12.1/30@10";
    let r2_ifs = "Gi0/0 10.0.12.2/30@10; Gi0/1 10.0.23.1/30@10";
    let dp = dataplane_from_devices([
        ("r1", core("r1", 1, 1, "1", r1_ifs, "")),
        ("r2", core("r2", 1, 2, "12", r2_ifs, sum)),
        ("r3", core("r3", 2, 3, "2", "Gi0/0 10.0.23.2/30@10", "")),
    ]);
    assert!(dp.report().converged);
    let r2_sum = rib_routes(&dp, "r2", "10.10.0.0/16");
    assert_eq!(r2_sum[0].next_hop, RibNextHop::Discard);
    assert_eq!(r2_sum[0].metric, 15);
    assert!(!rib_has(&dp, "r2", "10.20.0.0/16"));
    assert_rib_proto_metric(&dp, "r3", "10.10.0.0/16", RouteProtocol::IsisL2, 25);
    for absent in ["10.10.1.0/24", "10.10.2.0/24", "10.20.0.0/16"] {
        assert!(!rib_has(&dp, "r3", absent));
    }
}

// #8759 — Cisco IOS multi-process IS-IS (`router isis <tag> vrf <vrf>`) + IPv6 AF

#[test]
fn issue_8759_ios_multi_process_vrf_inline_and_ipv6_address_family() {
    let make_r = |idx, extra_if, extra_blue| {
        format!(
            "hostname r{idx}\nvrf definition BLUE\n rd 65001:10\nvrf definition GREEN\n rd 65001:20\n\
             {extra_if}interface GigabitEthernet0/0\n vrf forwarding BLUE\n ipv6 address 2001:db8:1::{idx}/64\n ipv6 router isis BLUE_P\n isis network point-to-point\n isis metric 10\n\
             interface GigabitEthernet0/1\n vrf forwarding GREEN\n ipv6 address 2001:db8:2::{idx}/64\n ipv6 router isis GREEN_P\n isis network point-to-point\n isis metric 10\n\
             router isis BLUE_P vrf BLUE\n net 49.0001.0000.0000.000{idx}.00\n is-type level-2-only\n address-family ipv6\n  multi-topology\n{extra_blue} exit-address-family\n\
             router isis GREEN_P vrf GREEN\n net 49.0002.0000.0000.000{idx}.00\n is-type level-2-only\n address-family ipv6\n exit-address-family\n"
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
    let r1 = ios_isis(
        "r1",
        "PROC_A",
        "49.0001.0000.0000.0001.00",
        "level-2-only",
        "Lo0 192.0.2.1/32!; Gi0/0 10.0.12.1/30@10",
        "",
    );
    let r3 = ios_isis(
        "r3",
        "PROC_B",
        "49.0002.0000.0000.0003.00",
        "level-2-only",
        "Gi0/0 10.0.23.2/30@10",
        "",
    );
    let build_r2 = |redist_line: &str| {
        format!(
            "hostname r2\ninterface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n ip router isis PROC_A\n isis network point-to-point\n isis metric 10\n\
             interface GigabitEthernet0/1\n ip address 10.0.23.1 255.255.255.252\n ip router isis PROC_B\n isis network point-to-point\n isis metric 10\n\
             router isis PROC_A\n net 49.0001.0000.0000.0002.00\n is-type level-2-only\n\
             router isis PROC_B\n net 49.0002.0000.0000.0002.00\n is-type level-2-only\n {redist_line}\n"
        )
    };
    let r2_iso = build_r2("");
    let dp_iso = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("r1", r1.as_str()),
            ("r2", r2_iso.as_str()),
            ("r3", r3.as_str()),
        ],
    );
    assert!(!rib_has(&dp_iso, "r3", "192.0.2.1/32"));

    let r2_red = build_r2("redistribute isis PROC_A level-2 metric 50");
    let dp_redist = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("r1", r1.as_str()),
            ("r2", r2_red.as_str()),
            ("r3", r3.as_str()),
        ],
    );
    assert_rib_proto_metric(&dp_redist, "r3", "192.0.2.1/32", RouteProtocol::IsisL2, 60);
}
