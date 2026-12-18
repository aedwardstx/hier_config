//! Regression tests for Wave 3 IS-IS Engine Batfish issues:
//! - `#1703`: IS-IS L2-to-L1 route leaking (route-map/prefix-list filter + RFC 5302 UP/DOWN
//!   bit loop prevention), external route redistribution (connected/static/BGP/OSPF), wide vs
//!   narrow metric semantics (`metric-style wide` vs `narrow` 63-cap / 1023-path-cap), and
//!   route summarization (`summary-address`).
//! - `#8759`: Cisco IOS multi-process IS-IS (`router isis <tag> vrf <vrf>`) with
//!   `address-family ipv6`, VRF-scoped isolation, and inter-process redistribution.

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Dataplane, RibNextHop, RouteProtocol};
use hier_config_ir::isis::IsisMetricStyle;
use hier_config_ir::{DEFAULT_VRF, IpPrefix, NeutralDeviceConfig, RenderMode};
use hier_config_topology::NetworkSnapshot;

fn parse_ios(raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(Platform::CiscoIos, raw).expect("parse Cisco IOS config");
    lower_tree(&tree).expect("lower Cisco IOS config")
}

// ============================================================================
// #1703 — L2-to-L1 route leaking with route-map filter
// ============================================================================

#[test]
fn issue_1703_l2_to_l1_leaking_respects_route_map_filter() {
    // r1 (L1, Area 49.0001) -- r2 (L1/L2 border, Area 49.0001) -- r3 (L2, Area 49.0002)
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

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", parse_ios(r1))
        .with_device("r2", parse_ios(r2))
        .with_device("r3", parse_ios(r3));

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    let leaked: IpPrefix = "10.200.1.0/24".parse().expect("prefix");
    let blocked: IpPrefix = "10.200.2.0/24".parse().expect("prefix");

    let routes = r1_rib
        .routes_for_prefix(leaked)
        .expect("r1 should learn permitted L2->L1 leaked prefix");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].protocol, RouteProtocol::IsisL1);
    assert_eq!(routes[0].metric, 25); // r2->r3 (15) + r1->r2 (10)

    assert!(
        r1_rib.routes_for_prefix(blocked).is_none(),
        "r1 must not learn L2 prefix rejected by leak route-map"
    );
}

// ============================================================================
// #1703 — L2-to-L1 RFC 5302 UP/DOWN bit loop prevention
// ============================================================================

#[test]
fn issue_1703_l2_to_l1_down_bit_prevents_readvertising_into_l2() {
    // Topology:
    //   r3 (L2, Area 49.0002, owns 10.99.0.0/24)
    //     -- L2 --
    //   b1 (L1/L2, Area 49.0001, leaks L2->L1)
    //     -- L1 --
    //   r1 (L1, Area 49.0001, owns native L1 192.0.2.1/32)
    //     -- L1 --
    //   b2 (L1/L2, Area 49.0001)
    //     -- L2 --
    //   r4 (L2, Area 49.0003)
    //
    // r4 MUST learn r1's native L1 prefix (UP bit),
    // but MUST NOT learn 10.99.0.0/24 from b2 (DOWN bit prevents L1->L2 re-advertisement!).
    let r3 = "\
hostname r3
interface Loopback0
 ip address 10.99.0.1 255.255.255.0
 ip router isis CORE
 isis passive
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
router isis CORE
 net 49.0002.0000.0000.0003.00
 is-type level-2-only
";

    let b1 = "\
hostname b1
interface GigabitEthernet0/0
 ip address 10.0.1.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
interface GigabitEthernet0/1
 ip address 10.0.2.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
router isis CORE
 net 49.0001.0000.0000.0011.00
 is-type level-1-2
 redistribute isis ip level-2 into level-1
";

    let r1 = "\
hostname r1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip router isis CORE
 isis passive
interface GigabitEthernet0/0
 ip address 10.0.2.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
interface GigabitEthernet0/1
 ip address 10.0.3.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-1
";

    let b2 = "\
hostname b2
interface GigabitEthernet0/0
 ip address 10.0.3.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
interface GigabitEthernet0/1
 ip address 10.0.4.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
router isis CORE
 net 49.0001.0000.0000.0012.00
 is-type level-1-2
";

    let r4 = "\
hostname r4
interface GigabitEthernet0/0
 ip address 10.0.4.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
router isis CORE
 net 49.0003.0000.0000.0004.00
 is-type level-2-only
";

    let snapshot = NetworkSnapshot::new()
        .with_device("r3", parse_ios(r3))
        .with_device("b1", parse_ios(b1))
        .with_device("r1", parse_ios(r1))
        .with_device("b2", parse_ios(b2))
        .with_device("r4", parse_ios(r4));

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    let leaked_pfx: IpPrefix = "10.99.0.0/24".parse().expect("prefix");
    let native_l1_pfx: IpPrefix = "192.0.2.1/32".parse().expect("prefix");

    // r1 and b2 receive 10.99.0.0/24 via L1 (leaked from b1).
    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    assert!(r1_rib.routes_for_prefix(leaked_pfx).is_some());
    let b2_rib = dp.vrf_rib("b2", DEFAULT_VRF).expect("b2 rib");
    assert!(b2_rib.routes_for_prefix(leaked_pfx).is_some());

    // r4 learns native L1 prefix 192.0.2.1/32 via b2, but NOT DOWN-bit leaked 10.99.0.0/24!
    let r4_rib = dp.vrf_rib("r4", DEFAULT_VRF).expect("r4 rib");
    assert!(
        r4_rib.routes_for_prefix(native_l1_pfx).is_some(),
        "r4 should learn native L1-UP prefix from b2"
    );
    assert!(
        r4_rib.routes_for_prefix(leaked_pfx).is_none(),
        "b2 must not re-advertise L2->L1 leaked DOWN-bit route back into L2"
    );
}

// ============================================================================
// #1703 — External route redistribution (BGP, OSPF, static) with metrics/policy
// ============================================================================

#[test]
fn issue_1703_external_redistribution_bgp_ospf_and_static() {
    // ext_bgp (BGP AS 65002) -- r2 (BGP AS 65001 + OSPF 1 + IS-IS CORE) -- r1 (IS-IS CORE)
    // ext_ospf (OSPF 1)      -- r2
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

    let snapshot = NetworkSnapshot::new()
        .with_device("ext_bgp", parse_ios(ext_bgp))
        .with_device("ext_ospf", parse_ios(ext_ospf))
        .with_device("r2", parse_ios(r2))
        .with_device("r1", parse_ios(r1));

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");

    let bgp_pfx: IpPrefix = "203.0.113.0/24".parse().expect("prefix");
    let bgp_routes = r1_rib
        .routes_for_prefix(bgp_pfx)
        .expect("r1 should learn redistributed BGP route");
    assert_eq!(bgp_routes[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(bgp_routes[0].metric, 50); // seed 40 + link 10

    let ospf_pfx: IpPrefix = "198.51.100.128/25".parse().expect("prefix");
    let ospf_routes = r1_rib
        .routes_for_prefix(ospf_pfx)
        .expect("r1 should learn redistributed OSPF route");
    assert_eq!(ospf_routes[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(ospf_routes[0].metric, 35); // seed 25 + link 10

    let static_pfx: IpPrefix = "10.88.0.0/24".parse().expect("prefix");
    let static_routes = r1_rib
        .routes_for_prefix(static_pfx)
        .expect("r1 should learn redistributed static route");
    assert_eq!(static_routes[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(static_routes[0].metric, 25); // seed 15 + link 10
}

// ============================================================================
// #1703 — Wide vs Narrow metric semantics (63 interface cap / 1023 path cap)
// ============================================================================

#[test]
fn issue_1703_narrow_metric_caps_interface_at_63_while_wide_preserves_200() {
    let build_pair = |style_line: &str| {
        let r1 = format!(
            "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 200
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-2-only
 {style_line}
"
        );
        let r2 = format!(
            "\
hostname r2
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
 ip router isis CORE
 isis passive
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 ip router isis CORE
 isis network point-to-point
 isis metric 200
router isis CORE
 net 49.0001.0000.0000.0002.00
 is-type level-2-only
 {style_line}
"
        );
        let snapshot = NetworkSnapshot::new()
            .with_device("r1", parse_ios(&r1))
            .with_device("r2", parse_ios(&r2));
        Dataplane::from_snapshot(&snapshot)
    };

    let target: IpPrefix = "192.0.2.2/32".parse().expect("prefix");

    let dp_narrow = build_pair("metric-style narrow");
    let narrow_adj = dp_narrow
        .isis_adjacencies()
        .iter()
        .find(|a| a.node == "r1")
        .expect("r1 narrow adj");
    assert_eq!(narrow_adj.metric_l2, 63);
    let narrow_route = dp_narrow
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1 rib")
        .routes_for_prefix(target)
        .expect("narrow route");
    assert_eq!(narrow_route[0].metric, 63);

    let dp_wide = build_pair("metric-style wide");
    let wide_adj = dp_wide
        .isis_adjacencies()
        .iter()
        .find(|a| a.node == "r1")
        .expect("r1 wide adj");
    assert_eq!(wide_adj.metric_l2, 200);
    let wide_route = dp_wide
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1 rib")
        .routes_for_prefix(target)
        .expect("wide route");
    assert_eq!(wide_route[0].metric, 200);

    // Path metric cap under narrow style (RFC 1195 10-bit max 1023)
    assert_eq!(IsisMetricStyle::Narrow.add_path_metric(1000, 63), 1023);
    assert_eq!(IsisMetricStyle::Wide.add_path_metric(1000, 200), 1200);
}

// ============================================================================
// #1703 — Route summarization (`summary-address`)
// ============================================================================

#[test]
fn issue_1703_summary_address_aggregates_suppresses_specifics_and_installs_discard() {
    // r1 (L1, Area 49.0001) advertises 10.10.1.0/24 and 10.10.2.0/24
    // r2 (L1/L2, Area 49.0001) summarizes 10.10.0.0/16 level-2 (and unbacked 10.20.0.0/16)
    // r3 (L2, Area 49.0002) should receive 10.10.0.0/16 only (not /24s, not 10.20.0.0/16)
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

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", parse_ios(r1))
        .with_device("r2", parse_ios(r2))
        .with_device("r3", parse_ios(r3));

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    let summary_pfx: IpPrefix = "10.10.0.0/16".parse().expect("prefix");
    let unbacked_pfx: IpPrefix = "10.20.0.0/16".parse().expect("prefix");
    let sub1: IpPrefix = "10.10.1.0/24".parse().expect("prefix");
    let sub2: IpPrefix = "10.10.2.0/24".parse().expect("prefix");

    // r2 installs Discard route for 10.10.0.0/16 (min contributing metric = 5 + 10 = 15), not 10.20.0.0/16
    let r2_rib = dp.vrf_rib("r2", DEFAULT_VRF).expect("r2 rib");
    let r2_sum = r2_rib
        .routes_for_prefix(summary_pfx)
        .expect("r2 discard summary");
    assert_eq!(r2_sum[0].next_hop, RibNextHop::Discard);
    assert_eq!(r2_sum[0].metric, 15);
    assert!(r2_rib.routes_for_prefix(unbacked_pfx).is_none());

    // r3 receives 10.10.0.0/16 (metric 15 + 10 = 25), and specifics are suppressed!
    let r3_rib = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    let r3_sum = r3_rib
        .routes_for_prefix(summary_pfx)
        .expect("r3 should learn summary");
    assert_eq!(r3_sum[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(r3_sum[0].metric, 25);
    assert!(r3_rib.routes_for_prefix(sub1).is_none());
    assert!(r3_rib.routes_for_prefix(sub2).is_none());
    assert!(r3_rib.routes_for_prefix(unbacked_pfx).is_none());
}

// ============================================================================
// #8759 — Cisco IOS multi-process IS-IS (`router isis <tag> vrf <vrf>`) + IPv6 AF
// ============================================================================

#[test]
#[allow(clippy::cognitive_complexity)]
fn issue_8759_ios_multi_process_vrf_inline_and_ipv6_address_family() {
    let r1_raw = "\
hostname r1
vrf definition BLUE
 rd 65001:10
vrf definition GREEN
 rd 65001:20
interface Loopback10
 vrf forwarding BLUE
 ipv6 address 2001:db8:10::1/128
 ipv6 router isis BLUE_P
 isis passive
interface GigabitEthernet0/0
 vrf forwarding BLUE
 ipv6 address 2001:db8:1::1/64
 ipv6 router isis BLUE_P
 isis network point-to-point
 isis metric 10
interface GigabitEthernet0/1
 vrf forwarding GREEN
 ipv6 address 2001:db8:2::1/64
 ipv6 router isis GREEN_P
 isis network point-to-point
 isis metric 10
ipv6 route vrf BLUE 2001:db8:99::/48 Null0
router isis BLUE_P vrf BLUE
 net 49.0001.0000.0000.0001.00
 is-type level-2-only
 address-family ipv6
  multi-topology
  redistribute static level-2 metric 30
 exit-address-family
router isis GREEN_P vrf GREEN
 net 49.0002.0000.0000.0001.00
 is-type level-2-only
 address-family ipv6
 exit-address-family
";

    let r2_raw = "\
hostname r2
vrf definition BLUE
 rd 65001:10
vrf definition GREEN
 rd 65001:20
interface GigabitEthernet0/0
 vrf forwarding BLUE
 ipv6 address 2001:db8:1::2/64
 ipv6 router isis BLUE_P
 isis network point-to-point
 isis metric 10
interface GigabitEthernet0/1
 vrf forwarding GREEN
 ipv6 address 2001:db8:2::2/64
 ipv6 router isis GREEN_P
 isis network point-to-point
 isis metric 10
router isis BLUE_P vrf BLUE
 net 49.0001.0000.0000.0002.00
 is-type level-2-only
 address-family ipv6
  multi-topology
 exit-address-family
router isis GREEN_P vrf GREEN
 net 49.0002.0000.0000.0002.00
 is-type level-2-only
 address-family ipv6
 exit-address-family
";

    let r1 = parse_ios(r1_raw);
    assert_eq!(r1.neutral.routing.isis_processes.len(), 2);
    assert_eq!(r1.neutral.routing.isis_processes[0].tag, "BLUE_P");
    assert_eq!(r1.neutral.routing.isis_processes[0].vrf, "BLUE");
    assert!(r1.neutral.routing.isis_processes[0].ipv6_enabled);
    assert!(r1.neutral.routing.isis_processes[0].ipv6_multi_topology);
    assert_eq!(r1.neutral.routing.isis_processes[1].tag, "GREEN_P");
    assert_eq!(r1.neutral.routing.isis_processes[1].vrf, "GREEN");
    assert!(r1.neutral.routing.isis_processes[1].ipv6_enabled);

    // Codec render round-trip preserves both processes cleanly
    let rendered = render_tree(&r1, Platform::CiscoIos, RenderMode::Strict).expect("render r1");
    let relowered = lower_tree(&rendered.tree).expect("relower r1");
    assert_eq!(
        relowered.neutral.routing.isis_processes,
        r1.neutral.routing.isis_processes
    );

    let snapshot = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", parse_ios(r2_raw));

    let dp = Dataplane::from_snapshot(&snapshot);
    assert!(dp.report().converged);

    let v6_lo: IpPrefix = "2001:db8:10::1/128".parse().expect("v6 prefix");
    let v6_static: IpPrefix = "2001:db8:99::/48".parse().expect("v6 prefix");

    // r2 VRF BLUE learns r1's IPv6 loopback and redistributed IPv6 static route
    let r2_blue = dp.vrf_rib("r2", "BLUE").expect("r2 BLUE rib");
    assert!(r2_blue.routes_for_prefix(v6_lo).is_some());
    let static_r = r2_blue
        .routes_for_prefix(v6_static)
        .expect("r2 BLUE should learn redistributed IPv6 static");
    assert_eq!(static_r[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(static_r[0].metric, 40); // seed 30 + link 10

    // r2 VRF GREEN does NOT see VRF BLUE's IPv6 routes (VRF isolation)
    let r2_green = dp.vrf_rib("r2", "GREEN").expect("r2 GREEN rib");
    assert!(r2_green.routes_for_prefix(v6_lo).is_none());
    assert!(r2_green.routes_for_prefix(v6_static).is_none());
}

#[test]
fn issue_8759_same_vrf_multi_process_isolation_and_inter_process_redistribution() {
    // r1 (PROC_A) -- r2 (PROC_A + PROC_B in default VRF) -- r3 (PROC_B)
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

    let target: IpPrefix = "192.0.2.1/32".parse().expect("prefix");

    // Without inter-process redistribution, PROC_A routes do NOT leak into PROC_B
    let snap_isolated = NetworkSnapshot::new()
        .with_device("r1", parse_ios(r1))
        .with_device("r2", parse_ios(&build_r2("")))
        .with_device("r3", parse_ios(r3));
    let dp_isolated = Dataplane::from_snapshot(&snap_isolated);
    assert!(
        dp_isolated
            .vrf_rib("r3", DEFAULT_VRF)
            .expect("r3 rib")
            .routes_for_prefix(target)
            .is_none(),
        "PROC_A routes must not leak into PROC_B without redistribute isis PROC_A"
    );

    // With explicit `redistribute isis PROC_A level-2 metric 50`, r3 learns 192.0.2.1/32
    let snap_redist = NetworkSnapshot::new()
        .with_device("r1", parse_ios(r1))
        .with_device(
            "r2",
            parse_ios(&build_r2("redistribute isis PROC_A level-2 metric 50")),
        )
        .with_device("r3", parse_ios(r3));
    let dp_redist = Dataplane::from_snapshot(&snap_redist);
    let r3_routes = dp_redist
        .vrf_rib("r3", DEFAULT_VRF)
        .expect("r3 rib")
        .routes_for_prefix(target)
        .expect("r3 should learn PROC_A route via inter-process redistribution");
    assert_eq!(r3_routes[0].protocol, RouteProtocol::IsisL2);
    assert_eq!(r3_routes[0].metric, 60); // seed 50 + link 10
}
