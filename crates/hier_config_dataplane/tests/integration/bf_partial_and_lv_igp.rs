//! End-to-end integration tests for Wave 2:
//! - Part A (`batfish/batfish` partial & low issues):
//!   `#9736`, `#1607`, `#1606`, `#2070`, `#8321`, `#7868`, `#6071`, `#6070`, `#10136`
//! - Part B (`batfish/lab-validation` IGP, BFD, EVPN/VPNv4, SR-OS & `SONiC` issues):
//!   `LV#39`, `LV#51`, `LV#27`, `LV#26`, `LV#24`, `LV#15`, `LV#18`, `LV#45`, `LV#46`,
//!   `LV#156`, `LV#118`, `LV#114`, `LV#117`, `LV#115`, `LV#69`, `LV#232`, `LV#203`,
//!   `LV#200`, `LV#194`.

#![allow(clippy::cognitive_complexity, clippy::too_many_lines)]

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{
    lower_tree, parse_frr_cumulus_sonic_config, parse_nokia_sros_config, render_tree,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::traceroute::{FlowDisposition, StartLocation, TracerouteEngine};
use hier_config_dataplane::{
    BgpOrigin, Dataplane, Flow, OSPFV3_DEFAULT_REDISTRIBUTE_METRIC, RouteProtocol, TcpFlags,
};
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, IpPrefix, NeutralDeviceConfig, Ospfv3AddressFamily, RenderMode,
    ResidualConfig, RouterIdSelectionOrder, StructureId, StructureKind,
    infer_ospf_router_id_for_process,
};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

fn parse_dev(platform: Platform, text: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, text).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

fn pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IpPrefix")
}

// ===========================================================================
// 1. #1607 & #9736: Junos IS-IS BFD + IOS/EOS BFD Templates & Session Validation
// ===========================================================================

#[test]
fn bf_1607_and_9736_isis_and_ospf_bfd_roundtrip_and_session_validation() {
    let junos_r1 = "\
set system host-name r1
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/0 unit 0 family iso
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00
set protocols isis interface ge-0/0/0.0 point-to-point
set protocols isis interface ge-0/0/0.0 bfd-liveness-detection minimum-interval 100
set protocols isis interface ge-0/0/0.0 bfd-liveness-detection multiplier 4
";
    let junos_r2 = "\
set system host-name r2
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30
set interfaces ge-0/0/0 unit 0 family iso
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00
set protocols isis interface ge-0/0/0.0 point-to-point
set protocols isis interface ge-0/0/0.0 bfd-liveness-detection minimum-receive-interval 150
set protocols isis interface ge-0/0/0.0 bfd-liveness-detection transmit-interval minimum-interval 200
";

    let d1 = parse_dev(Platform::JuniperJunos, junos_r1);
    let d2 = parse_dev(Platform::JuniperJunos, junos_r2);
    assert!(
        d1.residual.is_empty(),
        "r1 residual: {:?}",
        d1.residual.leaf_lineages()
    );
    assert!(
        d2.residual.is_empty(),
        "r2 residual: {:?}",
        d2.residual.leaf_lineages()
    );

    let bfd1 = d1.neutral.interfaces["ge-0/0/0.0"]
        .isis()
        .and_then(|i| i.bfd.as_ref())
        .expect("r1 isis bfd");
    assert!(bfd1.enabled);
    let t1 = bfd1.timers.expect("r1 timers");
    assert_eq!(t1.desired_min_tx_ms, 100);
    assert_eq!(t1.required_min_rx_ms, 100);
    assert_eq!(t1.detect_multiplier, 4);

    let bfd2 = d2.neutral.interfaces["ge-0/0/0.0"]
        .isis()
        .and_then(|i| i.bfd.as_ref())
        .expect("r2 isis bfd");
    let t2 = bfd2.timers.expect("r2 timers");
    assert_eq!(t2.required_min_rx_ms, 150);
    assert_eq!(t2.desired_min_tx_ms, 200);
    assert_eq!(t2.detect_multiplier, 3); // Junos default multiplier = 3

    // Verify lossless Junos round-trip.
    let rt1 = render_tree(&d1, Platform::JuniperJunos, RenderMode::Strict).expect("render r1");
    let d1_re = lower_tree(&rt1.tree).expect("relower r1");
    assert_eq!(d1_re.neutral, d1.neutral);

    // Compatible BFD timers form IS-IS adjacency.
    let snap_ok = NetworkSnapshot::new()
        .with_device("r1", d1.clone())
        .with_device("r2", d2);
    let dp_ok = Dataplane::from_snapshot(&snap_ok);
    assert_eq!(dp_ok.isis_adjacencies().len(), 2);

    // Asymmetric BFD (enabled on r1, disabled on r3) blocks IS-IS adjacency (#9736).
    let junos_r3_no_bfd = "\
set system host-name r3
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30
set interfaces ge-0/0/0 unit 0 family iso
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0003.00
set protocols isis interface ge-0/0/0.0 point-to-point
";
    let d3 = parse_dev(Platform::JuniperJunos, junos_r3_no_bfd);
    let snap_bad = NetworkSnapshot::new()
        .with_device("r1", d1)
        .with_device("r3", d3);
    let dp_bad = Dataplane::from_snapshot(&snap_bad);
    assert!(dp_bad.isis_adjacencies().is_empty());

    // IOS bfd-template + OSPF BFD round-trip & session validation (#9736).
    let ios_a = "\
hostname ios-a
bfd-template single-hop FAST_BFD
 interval min-tx 50 min-rx 50 multiplier 3
!
interface GigabitEthernet0/0
 ip address 10.10.0.1 255.255.255.252
 bfd template FAST_BFD
 ip ospf bfd
!
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip ospf bfd disable
!
router ospf 1
 bfd all-interfaces
 network 10.10.0.0 0.0.0.3 area 0
 network 192.0.2.1 0.0.0.0 area 0
!
";
    let ios_b = "\
hostname ios-b
interface GigabitEthernet0/0
 ip address 10.10.0.2 255.255.255.252
 bfd interval 100 min_rx 100 multiplier 3
 ip ospf bfd
!
interface Loopback0
 ip address 192.0.2.2 255.255.255.255
!
router ospf 1
 network 10.10.0.0 0.0.0.3 area 0
 network 192.0.2.2 0.0.0.0 area 0
!
";
    let da = parse_dev(Platform::CiscoIos, ios_a);
    let db = parse_dev(Platform::CiscoIos, ios_b);
    assert!(
        da.residual.is_empty(),
        "ios-a residual: {:?}",
        da.residual.leaf_lineages()
    );
    assert!(
        hier_config_ir::StructureGraph::from_model(&da.neutral)
            .defined
            .contains(&StructureId::new(StructureKind::BfdProfile, "FAST_BFD"))
    );
    let rt_a = render_tree(&da, Platform::CiscoIos, RenderMode::Strict).expect("render ios-a");
    assert_eq!(
        lower_tree(&rt_a.tree).expect("relower ios-a").neutral,
        da.neutral
    );

    let dp_ospf = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("ios-a", da)
            .with_device("ios-b", db),
    );
    let rib_a = dp_ospf.vrf_rib("ios-a", DEFAULT_VRF).expect("ios-a rib");
    assert!(rib_a.routes_for_prefix(pfx("192.0.2.2/32")).is_some());
}

// ===========================================================================
// 2. #1606: Junos IS-IS Hold-Time Defaults (9s DIS / 27s non-DIS) & DIS Election
// ===========================================================================

#[test]
fn bf_1606_junos_isis_hold_time_defaults_and_dis_election() {
    let j1 = "\
set system host-name j1
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24
set interfaces ge-0/0/0 unit 0 family iso
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00
set protocols isis interface ge-0/0/0.0 level 2 priority 100
";
    let j2 = "\
set system host-name j2
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/24
set interfaces ge-0/0/0 unit 0 family iso
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0002.00
set protocols isis interface ge-0/0/0.0 level 2 priority 64
";
    let d1 = parse_dev(Platform::JuniperJunos, j1);
    let d2 = parse_dev(Platform::JuniperJunos, j2);
    assert!(d1.residual.is_empty());
    assert!(d2.residual.is_empty());

    // Round-trip must NOT emit silent default hold-times (9 / 27).
    let rendered = render_tree(&d1, Platform::JuniperJunos, RenderMode::Strict).expect("render j1");
    let text = rendered.tree.lines(rendered.tree.root, false).join("\n");
    assert!(!text.contains("hold-time"));
    assert!(text.contains("priority 100"));

    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("j1", d1)
            .with_device("j2", d2),
    );
    let adjs = dp.isis_adjacencies();
    assert_eq!(adjs.len(), 2);

    let adj_j1 = adjs.iter().find(|a| a.node == "j1").expect("j1 adj");
    let adj_j2 = adjs.iter().find(|a| a.node == "j2").expect("j2 adj");
    assert!(adj_j1.is_dis, "j1 (priority 100) must be elected DIS");
    assert!(!adj_j2.is_dis, "j2 (priority 64) must not be DIS");
    assert_eq!(
        adj_j1.hold_time_secs, 9,
        "Junos DIS hold-time default is 9s"
    );
    assert_eq!(
        adj_j2.hold_time_secs, 27,
        "Junos non-DIS hold-time default is 27s"
    );
}

// ===========================================================================
// 3. #2070: EIGRP Route-Map `match metric [external] <val> [+- dev]` & `match source-protocol`
// ===========================================================================

#[test]
fn bf_2070_eigrp_route_map_match_metric_deviation_and_source_protocol() {
    // r1 (AS 10) originates internal 10.1.1.0/24 and redistributes static 10.99.1.0/24 (external).
    // r2 runs AS 10 & AS 20, redistributing AS 10 -> AS 20 through route-map ONLY_EXT_METRIC
    // (`match metric external 2560000 +- 500000`), and redistributing connected/static into AS 20
    // through `match source-protocol static`.
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
!
interface Loopback0
 ip address 10.1.1.1 255.255.255.0
!
ip route 10.99.1.0 255.255.255.0 Null0
!
router eigrp 10
 network 10.0.12.0 0.0.0.3
 network 10.1.1.0 0.0.0.255
 default-metric 10000 100 255 1 1500
 redistribute static
!
";
    let r2_cfg = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
!
interface GigabitEthernet0/1
 ip address 10.0.23.1 255.255.255.252
!
interface Loopback20
 ip address 10.2.20.1 255.255.255.0
!
ip route 10.88.1.0 255.255.255.0 Null0
!
route-map ONLY_EXT permit 10
 match metric external 280000 +- 10000
!
route-map ONLY_STATIC permit 10
 match source-protocol static
!
router eigrp 10
 network 10.0.12.0 0.0.0.3
!
router eigrp 20
 network 10.0.23.0 0.0.0.3
 default-metric 10000 100 255 1 1500
 redistribute eigrp 10 metric 10000 100 255 1 1500 route-map ONLY_EXT
 redistribute connected route-map ONLY_STATIC
 redistribute static route-map ONLY_STATIC
!
";
    let r3_cfg = "\
hostname r3
interface GigabitEthernet0/0
 ip address 10.0.23.2 255.255.255.252
!
router eigrp 20
 network 10.0.23.0 0.0.0.3
!
";
    let d1 = parse_dev(Platform::CiscoIos, r1_cfg);
    let d2 = parse_dev(Platform::CiscoIos, r2_cfg);
    let d3 = parse_dev(Platform::CiscoIos, r3_cfg);
    assert!(
        d2.residual.is_empty(),
        "r2 residual: {:?}",
        d2.residual.leaf_lineages()
    );
    let d2_rt = render_tree(&d2, Platform::CiscoIos, RenderMode::Strict).expect("render r2");
    assert_eq!(
        lower_tree(&d2_rt.tree).expect("relower r2").neutral,
        d2.neutral
    );

    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("r1", d1)
            .with_device("r2", d2)
            .with_device("r3", d3),
    );
    let rib3 = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    // 10.99.1.0/24 is external in AS 10 with metric ~537600 (within 550000 +- 100000) -> permitted!
    assert!(rib3.routes_for_prefix(pfx("10.99.1.0/24")).is_some());
    // 10.1.1.0/24 is internal in AS 10 -> rejected by `match metric external`!
    assert!(rib3.routes_for_prefix(pfx("10.1.1.0/24")).is_none());
    // 10.88.1.0/24 is static on r2 -> permitted by `match source-protocol static`!
    assert!(rib3.routes_for_prefix(pfx("10.88.1.0/24")).is_some());
    // 10.2.20.0/24 is connected on r2 -> rejected by `match source-protocol static`!
    assert!(rib3.routes_for_prefix(pfx("10.2.20.0/24")).is_none());
}

// ===========================================================================
// 4. #8321: Multi-AF OSPFv3 `realm ipv4-unicast` Computing IPv4 RIB Routes
// ===========================================================================

#[test]
fn bf_8321_junos_ospfv3_realm_ipv4_unicast_installs_ipv4_routes() {
    let r1 = "\
set system host-name r1
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/0 unit 0 family inet6 address fe80::1/64
set interfaces lo0 unit 0 family inet address 192.0.2.1/32
set protocols ospf3 realm ipv4-unicast area 0.0.0.0 interface ge-0/0/0.0 metric 5
set protocols ospf3 realm ipv4-unicast area 0.0.0.0 interface lo0.0 passive
";
    let r2 = "\
set system host-name r2
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30
set interfaces ge-0/0/0 unit 0 family inet6 address fe80::2/64
set interfaces lo0 unit 0 family inet address 192.0.2.2/32
set protocols ospf3 realm ipv4-unicast area 0.0.0.0 interface ge-0/0/0.0 metric 5
set protocols ospf3 realm ipv4-unicast area 0.0.0.0 interface lo0.0 passive
";
    let d1 = parse_dev(Platform::JuniperJunos, r1);
    let d2 = parse_dev(Platform::JuniperJunos, r2);
    assert!(d1.residual.is_empty());
    assert!(
        d1.neutral
            .routing
            .ospfv3_processes
            .iter()
            .any(|p| p.address_family == Ospfv3AddressFamily::Ipv4Unicast)
    );
    let rt1 = render_tree(&d1, Platform::JuniperJunos, RenderMode::Strict).expect("render r1");
    assert_eq!(
        lower_tree(&rt1.tree).expect("relower r1").neutral,
        d1.neutral
    );

    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("r1", d1)
            .with_device("r2", d2),
    );
    let rib1 = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    let routes = rib1
        .routes_for_prefix(pfx("192.0.2.2/32"))
        .expect("OSPFv3 ipv4-unicast route learned");
    assert_eq!(routes[0].protocol, RouteProtocol::Ospf);
    assert_eq!(routes[0].metric, 6);
    let _ = OSPFV3_DEFAULT_REDISTRIBUTE_METRIC;
}

// ===========================================================================
// 5. #7868 & LV#51: IOS-XR OSPF Lowest-Loopback Router-ID & `cost-fallback`
// ===========================================================================

#[test]
fn bf_7868_and_lv_51_ios_xr_ospf_lowest_loopback_router_id_and_cost_fallback() {
    let xr1 = "\
hostname xr1
interface Loopback0
 ipv4 address 10.0.0.1 255.255.255.255
!
interface Loopback10
 ipv4 address 10.255.0.1 255.255.255.255
!
interface Bundle-Ether1
 ipv4 address 10.0.12.1 255.255.255.252
!
interface TenGigE0/0/0/0
 bundle id 1 mode active
!
interface TenGigE0/0/0/1
 bundle id 1 mode active
 shutdown
!
interface GigabitEthernet0/0/0/2
 ipv4 address 10.0.13.1 255.255.255.252
!
router ospf CORE
 area 0
  interface Loopback0
   passive enable
  !
  interface Bundle-Ether1
   cost 10
   cost-fallback 500 threshold-bandwidth 1500
  !
  interface GigabitEthernet0/0/0/2
   cost 50
  !
 !
!
";
    let xr2 = "\
hostname xr2
interface Loopback0
 ipv4 address 10.0.0.2 255.255.255.255
!
interface Bundle-Ether1
 ipv4 address 10.0.12.2 255.255.255.252
!
interface TenGigE0/0/0/0
 bundle id 1 mode active
!
interface GigabitEthernet0/0/0/2
 ipv4 address 10.0.13.2 255.255.255.252
!
router ospf CORE
 area 0
  interface Loopback0
   passive enable
  !
  interface Bundle-Ether1
   cost 10
  !
  interface GigabitEthernet0/0/0/2
   cost 50
  !
 !
!
";
    let d1 = parse_dev(Platform::CiscoXr, xr1);
    let d2 = parse_dev(Platform::CiscoXr, xr2);
    assert!(
        d1.residual.is_empty(),
        "xr1 residual: {:?}",
        d1.residual.leaf_lineages()
    );
    let ospf1 = &d1.neutral.routing.ospf_processes[0];
    assert_eq!(
        ospf1.router_id_selection,
        RouterIdSelectionOrder::LowestLoopbackIndex
    );
    // #7868: Loopback0 (10.0.0.1) beats Loopback10 (10.255.0.1) under LowestLoopbackIndex!
    assert_eq!(
        infer_ospf_router_id_for_process(&d1.neutral, ospf1),
        Some(Ipv4Addr::new(10, 0, 0, 1))
    );

    let rt1 = render_tree(&d1, Platform::CiscoXr, RenderMode::Strict).expect("render xr1");
    assert_eq!(
        lower_tree(&rt1.tree).expect("relower xr1").neutral,
        d1.neutral
    );

    // LV#51: Bundle-Ether1 on xr1 has 1 active member (1000 Mbps <= 1500 Mbps threshold),
    // so cost-fallback 500 triggers and xr1 prefers GigabitEthernet0/0/0/2 (cost 50 + 1 = 51)!
    let l1 = Layer1Topology::from_edges(vec![
        Layer1Edge::new(
            NodeInterface::new("xr1", "TenGigE0/0/0/0"),
            NodeInterface::new("xr2", "TenGigE0/0/0/0"),
        ),
        Layer1Edge::new(
            NodeInterface::new("xr1", "GigabitEthernet0/0/0/2"),
            NodeInterface::new("xr2", "GigabitEthernet0/0/0/2"),
        ),
    ]);
    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("xr1", d1)
            .with_device("xr2", d2)
            .with_layer1(l1),
    );
    let rib1 = dp.vrf_rib("xr1", DEFAULT_VRF).expect("xr1 rib");
    let r_lo2 = rib1
        .routes_for_prefix(pfx("10.0.0.2/32"))
        .expect("route to xr2 lo0");
    assert_eq!(r_lo2[0].metric, 51);
}

// ===========================================================================
// 6. #6070 & #6071: OSPF `max-metric` `include-stub` & `summary-lsa` in Live SPF
// ===========================================================================

#[test]
fn bf_6070_and_6071_ospf_max_metric_include_stub_and_summary_lsa() {
    // r_stub (Area 1, max-metric router-lsa include-stub) -- abr (Area 1 & Area 0, max-metric router-lsa summary-lsa) -- r_core (Area 0)
    let r_stub = "\
hostname r-stub
interface GigabitEthernet0/0
 ip address 10.1.12.1 255.255.255.252
 ip ospf cost 10
!
interface Loopback0
 ip address 10.1.99.1 255.255.255.255
!
router ospf 1
 max-metric router-lsa include-stub
 network 10.1.12.0 0.0.0.3 area 1
 network 10.1.99.1 0.0.0.0 area 1
!
";
    let abr = "\
hostname abr
interface GigabitEthernet0/0
 ip address 10.1.12.2 255.255.255.252
 ip ospf cost 10
!
interface GigabitEthernet0/1
 ip address 10.0.23.1 255.255.255.252
 ip ospf cost 10
!
router ospf 1
 max-metric router-lsa summary-lsa
 network 10.1.12.0 0.0.0.3 area 1
 network 10.0.23.0 0.0.0.3 area 0
!
";
    let r_core = "\
hostname r-core
interface GigabitEthernet0/0
 ip address 10.0.23.2 255.255.255.252
 ip ospf cost 10
!
router ospf 1
 network 10.0.23.0 0.0.0.3 area 0
!
";
    let d_stub = parse_dev(Platform::CiscoIos, r_stub);
    let d_abr = parse_dev(Platform::CiscoIos, abr);
    let d_core = parse_dev(Platform::CiscoIos, r_core);
    assert!(d_stub.residual.is_empty());
    assert!(d_abr.residual.is_empty());

    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("r-stub", d_stub)
            .with_device("abr", d_abr)
            .with_device("r-core", d_core),
    );
    // #6070: On `abr`, `10.1.99.1/32` from `r-stub` has stub cost 65535 + link cost 10 = 65545.
    let rib_abr = dp.vrf_rib("abr", DEFAULT_VRF).expect("abr rib");
    let stub_r = rib_abr
        .routes_for_prefix(pfx("10.1.99.1/32"))
        .expect("stub route on abr");
    assert_eq!(stub_r[0].metric, 65_545);

    // #6071: On `r-core`, `abr` advertises Type-3 summary LSA with bare default 16_711_680 + 10 = 16_711_690.
    let rib_core = dp.vrf_rib("r-core", DEFAULT_VRF).expect("r-core rib");
    let sum_r = rib_core
        .routes_for_prefix(pfx("10.1.99.1/32"))
        .expect("inter-area summary route on r-core");
    assert_eq!(sum_r[0].protocol, RouteProtocol::OspfInterArea);
    assert_eq!(sum_r[0].metric, 16_711_690);
}

// ===========================================================================
// 7. #10136: IOS-XR IS-IS SR-MPLS / Flex-Algo / Prefix-SID / TI-LFA Zero Residual
// ===========================================================================

#[test]
fn bf_10136_ios_xr_isis_sr_mpls_flex_algo_tilfa_zero_residual_roundtrip() {
    let xr_isis = "\
hostname xr-sr
router isis CORE
 is-type level-2-only
 net 49.0001.0000.0000.0001.00
 distribute link-state
 nsf ietf
 log adjacency changes
 affinity-map
  name RED bit-position 1
 flex-algo 128
  metric-type delay
  priority 128
  advertise-definition
  affinity exclude-any RED
 address-family ipv4 unicast
  metric-style wide
  microloop avoidance segment-routing
  segment-routing mpls
  segment-routing mpls sr-prefer
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 1
   prefix-sid algorithm 128 index 101
 interface TenGigE0/0/0/0
  point-to-point
  hello-padding disable
  address-family ipv4 unicast
   fast-reroute per-prefix
   fast-reroute per-prefix ti-lfa
   fast-reroute per-prefix tiebreaker node-protecting index 100
   metric 10
";
    let dev = parse_dev(Platform::CiscoXr, xr_isis);
    assert!(
        dev.residual.is_empty(),
        "unexpected residual lines: {:?}",
        dev.residual.leaf_lineages()
    );
    let isis = &dev.neutral.routing.isis_processes[0];
    assert!(isis.distribute_link_state);
    assert_eq!(isis.nsf_mode.as_deref(), Some("ietf"));
    assert_eq!(isis.affinity_map.get("RED"), Some(&1));
    assert!(isis.sr_mpls_enabled);
    assert!(isis.sr_mpls_prefer);
    assert!(isis.microloop_avoidance_sr);
    assert!(isis.flex_algos.contains_key(&128));
    let lo_isis = dev.neutral.interfaces["Loopback0"]
        .isis()
        .expect("lo0 isis");
    assert_eq!(lo_isis.prefix_sids.len(), 2);
    let tengige_isis = dev.neutral.interfaces["TenGigE0/0/0/0"]
        .isis()
        .expect("xe isis");
    assert!(tengige_isis.frr_per_prefix);
    assert!(tengige_isis.frr_ti_lfa);
    assert_eq!(tengige_isis.frr_tiebreaker_node_protecting, Some(100));

    let rendered = render_tree(&dev, Platform::CiscoXr, RenderMode::Strict).expect("render xr");
    let relowered = lower_tree(&rendered.tree).expect("relower xr");
    assert!(relowered.residual.is_empty());
    assert_eq!(relowered.neutral, dev.neutral);
}

// ===========================================================================
// 8. LV#39: OSPF Neighbor MTU Mismatch & Asymmetric `ip ospf mtu-ignore`
// ===========================================================================

#[test]
fn lv_39_ospf_mtu_mismatch_and_asymmetric_mtu_ignore() {
    let r1_no_ignore = "\
hostname r1
interface Ethernet1
 no switchport
 mtu 1500
 ip address 10.0.12.1/30
!
interface Loopback0
 ip address 192.0.2.1/32
!
router ospf 1
 network 10.0.12.0/30 area 0
 network 192.0.2.1/32 area 0
!
";
    let r2_jumbo_ignore = "\
hostname r2
interface Ethernet1
 no switchport
 mtu 9000
 ip address 10.0.12.2/30
 ip ospf mtu-ignore
!
interface Loopback0
 ip address 192.0.2.2/32
!
router ospf 1
 network 10.0.12.0/30 area 0
 network 192.0.2.2/32 area 0
!
";
    // r1 (1500, no mtu-ignore) rejects r2's DBD (9000 > 1500)!
    let dp_fail = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("r1", parse_dev(Platform::AristaEos, r1_no_ignore))
            .with_device("r2", parse_dev(Platform::AristaEos, r2_jumbo_ignore)),
    );
    assert!(
        dp_fail
            .vrf_rib("r1", DEFAULT_VRF)
            .expect("r1 rib")
            .routes_for_prefix(pfx("192.0.2.2/32"))
            .is_none()
    );

    // Adding `ip ospf mtu-ignore` on the smaller-MTU side (r1, 1500) allows FULL adjacency
    // even when r2 (9000) does NOT configure `mtu-ignore` (1500 <= 9000)!
    let r1_with_ignore = "\
hostname r1
interface Ethernet1
 no switchport
 mtu 1500
 ip address 10.0.12.1/30
 ip ospf mtu-ignore
!
interface Loopback0
 ip address 192.0.2.1/32
!
router ospf 1
 network 10.0.12.0/30 area 0
 network 192.0.2.1/32 area 0
!
";
    let r2_jumbo_plain = "\
hostname r2
interface Ethernet1
 no switchport
 mtu 9000
 ip address 10.0.12.2/30
!
interface Loopback0
 ip address 192.0.2.2/32
!
router ospf 1
 network 10.0.12.0/30 area 0
 network 192.0.2.2/32 area 0
!
";
    let d1_with_ignore = parse_dev(Platform::AristaEos, r1_with_ignore);
    assert!(d1_with_ignore.residual.is_empty());
    let dp_converged = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("r1", d1_with_ignore)
            .with_device("r2", parse_dev(Platform::AristaEos, r2_jumbo_plain)),
    );
    assert!(
        dp_converged
            .vrf_rib("r1", DEFAULT_VRF)
            .expect("r1 rib")
            .routes_for_prefix(pfx("192.0.2.2/32"))
            .is_some()
    );
}

// ===========================================================================
// 9. LV#27, LV#26, LV#24, LV#15: NX-OS OSPF VRF + Mutual OSPF<->EIGRP Redist + Wide Metrics
// ===========================================================================

#[test]
fn lv_27_26_24_15_nxos_ospf_vrf_mutual_eigrp_redistribution_and_wide_metrics() {
    // LV#27: NX-OS OSPF VRF block must preserve `proc.vrf == "TENANT"` and `redistribute direct`.
    let nx1 = "\
hostname nx1
vrf context TENANT
interface Ethernet1/1
 no switchport
 vrf member TENANT
 ip address 10.50.12.1/30
 ip router ospf 1 area 0.0.0.0
!
interface loopback10
 vrf member TENANT
 ip address 10.50.99.1/32
!
route-map PERMIT_ALL permit 10
!
router ospf 1
 vrf TENANT
  address-family ipv4 unicast
   redistribute direct route-map PERMIT_ALL
!
";
    let nx2 = "\
hostname nx2
vrf context TENANT
interface Ethernet1/1
 no switchport
 vrf member TENANT
 ip address 10.50.12.2/30
 ip router ospf 1 area 0.0.0.0
!
router ospf 1
 vrf TENANT
!
";
    let dn1 = parse_dev(Platform::CiscoNxos, nx1);
    let dn2 = parse_dev(Platform::CiscoNxos, nx2);
    assert!(
        dn1.neutral
            .routing
            .ospf_processes
            .iter()
            .any(|p| p.vrf == "TENANT")
    );
    let dp_nx = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("nx1", dn1)
            .with_device("nx2", dn2),
    );
    assert!(
        dp_nx
            .vrf_rib("nx2", "TENANT")
            .expect("nx2 TENANT rib")
            .routes_for_prefix(pfx("10.50.99.1/32"))
            .is_some()
    );

    // LV#26 & LV#24: Mutual EIGRP <-> OSPF redistribution (including EIGRP connected interface subnet).
    let r_eigrp = "\
hostname r-eigrp
interface GigabitEthernet0/0
 ip address 10.10.12.1 255.255.255.252
!
interface Loopback0
 ip address 10.10.1.1 255.255.255.0
!
router eigrp 100
 network 10.10.0.0 0.0.255.255
!
";
    let r_border = "\
hostname r-border
interface GigabitEthernet0/0
 ip address 10.10.12.2 255.255.255.252
!
interface GigabitEthernet0/1
 ip address 10.20.23.1 255.255.255.252
!
interface Loopback100
 ip address 10.10.200.1 255.255.255.0
!
router eigrp 100
 network 10.10.12.0 0.0.0.3
 network 10.10.200.0 0.0.0.255
 redistribute ospf 1 metric 10000 100 255 1 1500
!
router ospf 1
 network 10.20.23.0 0.0.0.3 area 0
 redistribute eigrp 100 subnets
!
";
    let r_ospf = "\
hostname r-ospf
interface GigabitEthernet0/0
 ip address 10.20.23.2 255.255.255.252
!
interface Loopback0
 ip address 10.20.3.1 255.255.255.255
!
router ospf 1
 network 10.20.23.0 0.0.0.3 area 0
 network 10.20.3.1 0.0.0.0 area 0
!
";
    let dp_mut = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("r-eigrp", parse_dev(Platform::CiscoIos, r_eigrp))
            .with_device("r-border", parse_dev(Platform::CiscoIos, r_border))
            .with_device("r-ospf", parse_dev(Platform::CiscoIos, r_ospf)),
    );
    // LV#26: r-ospf learns BOTH r-eigrp's 10.10.1.0/24 AND r-border's EIGRP-connected 10.10.200.0/24!
    let rib_ospf = dp_mut.vrf_rib("r-ospf", DEFAULT_VRF).expect("r-ospf rib");
    assert!(rib_ospf.routes_for_prefix(pfx("10.10.1.0/24")).is_some());
    assert!(rib_ospf.routes_for_prefix(pfx("10.10.200.0/24")).is_some());
    // LV#24: r-eigrp learns r-ospf's 10.20.3.1/32 redistributed from OSPF into EIGRP!
    let rib_eigrp = dp_mut.vrf_rib("r-eigrp", DEFAULT_VRF).expect("r-eigrp rib");
    assert!(rib_eigrp.routes_for_prefix(pfx("10.20.3.1/32")).is_some());

    // LV#15: Named-mode EIGRP wide metrics differentiates 100G vs 10G vs 1G links!
    let w1 = "\
hostname w1
interface HundredGigE0/0
 bandwidth 100000000
 ip address 10.90.1.1 255.255.255.252
!
interface TenGigabitEthernet0/1
 bandwidth 10000000
 ip address 10.90.2.1 255.255.255.252
!
router eigrp FABRIC
 address-family ipv4 unicast autonomous-system 500
  network 10.90.0.0 0.0.255.255
 exit-address-family
!
";
    let w2 = "\
hostname w2
interface HundredGigE0/0
 bandwidth 100000000
 ip address 10.90.1.2 255.255.255.252
!
interface TenGigabitEthernet0/1
 bandwidth 10000000
 ip address 10.90.2.2 255.255.255.252
!
interface Loopback0
 bandwidth 100000000
 ip address 192.0.2.99 255.255.255.255
!
router eigrp FABRIC
 address-family ipv4 unicast autonomous-system 500
  network 10.90.0.0 0.0.255.255
  network 192.0.2.99 0.0.0.0
 exit-address-family
!
";
    let dw1 = parse_dev(Platform::CiscoIos, w1);
    let dw2 = parse_dev(Platform::CiscoIos, w2);
    assert!(dw1.neutral.routing.eigrp_processes[0].wide_metrics);
    let dp_wide = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("w1", dw1)
            .with_device("w2", dw2),
    );
    let wide_routes = dp_wide
        .vrf_rib("w1", DEFAULT_VRF)
        .expect("w1 rib")
        .routes_for_prefix(pfx("192.0.2.99/32"))
        .expect("wide eigrp route");
    // 100G path strictly beats 10G path (single winner, no false ECMP)!
    assert_eq!(wide_routes.len(), 1);
    assert!(format!("{:?}", wide_routes[0].next_hop).contains("HundredGigE0/0"));
}

// ===========================================================================
// 10. LV#18, LV#45, LV#46, LV#117, LV#115: Junos VRF Leak AD 0, Static `no-resolve`,
//     `resolution rib`, `auto-export`, & `virtual-gateway-address`
// ===========================================================================

#[test]
fn lv_18_45_46_117_115_junos_static_no_resolve_resolution_rib_vrf_leak_and_vga() {
    let junos_cfg = "\
set system host-name junos-edge
set interfaces irb unit 10 family inet address 10.10.10.2/24 virtual-gateway-address 10.10.10.1
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30
set interfaces ge-0/0/1 unit 0 family inet address 172.16.1.1/24
set interfaces ge-0/0/2 unit 0 family inet address 172.16.2.1/24
set routing-options static route 10.200.0.0/24 next-hop 10.0.0.2
set routing-options static route 198.51.100.0/24 next-hop 10.200.0.9
set routing-options static route 198.51.101.0/24 next-hop 10.200.0.9 resolve
set routing-options static route 198.51.102.0/24 next-hop 10.200.0.99 resolve
set routing-options static route 10.200.0.99/32 next-hop 10.0.0.2
set policy-options prefix-list ALLOW_RES 10.200.0.0/24
set policy-options policy-statement RES_POL term OK from prefix-list ALLOW_RES
set policy-options policy-statement RES_POL term OK then accept
set policy-options policy-statement RES_POL term DENY then reject
set routing-options resolution rib inet.0 import RES_POL
set policy-options community SHARED_RT members target:65000:777
set policy-options policy-statement VRF_A_EXP term T1 then community add SHARED_RT
set policy-options policy-statement VRF_A_EXP term T1 then accept
set policy-options policy-statement VRF_B_IMP term T1 from community SHARED_RT
set policy-options policy-statement VRF_B_IMP term T1 then accept
set policy-options policy-statement VRF_B_IMP term T2 then reject
set routing-instances VRF_A instance-type vrf
set routing-instances VRF_A interface ge-0/0/1.0
set routing-instances VRF_A vrf-export VRF_A_EXP
set routing-instances VRF_A routing-options auto-export
set routing-instances VRF_B instance-type vrf
set routing-instances VRF_B interface ge-0/0/2.0
set routing-instances VRF_B vrf-import VRF_B_IMP
set routing-instances VRF_B routing-options auto-export
";
    let dev = parse_dev(Platform::JuniperJunos, junos_cfg);
    assert!(
        dev.residual.is_empty(),
        "junos-edge residual: {:?}",
        dev.residual.leaf_lineages()
    );

    // LV#115: virtual-gateway-address registers active FHRP group.
    let irb = &dev.neutral.interfaces["irb.10"];
    assert_eq!(irb.fhrp_groups().len(), 1);
    assert_eq!(irb.fhrp_groups()[0].protocol, FhrpProtocol::Vrrp);
    assert_eq!(
        irb.fhrp_groups()[0].virtual_ip,
        IpAddr::V4(Ipv4Addr::new(10, 10, 10, 1))
    );

    let dp = Dataplane::from_snapshot(&NetworkSnapshot::new().with_device("junos-edge", dev));
    let rib0 = dp.vrf_rib("junos-edge", DEFAULT_VRF).expect("inet.0");

    // LV#45: 198.51.100.0/24 lacks `resolve` (`no_resolve = true`) and next-hop 10.200.0.9 is NOT Connected -> inactive!
    assert!(rib0.routes_for_prefix(pfx("198.51.100.0/24")).is_none());
    // LV#45 + LV#46: 198.51.101.0/24 has `resolve` AND its resolving prefix 10.200.0.0/24 is permitted by RES_POL -> active!
    assert!(rib0.routes_for_prefix(pfx("198.51.101.0/24")).is_some());
    // LV#46: 198.51.102.0/24 has `resolve` via 10.200.0.99/32, which is DENIED by RES_POL -> inactive!
    assert!(rib0.routes_for_prefix(pfx("198.51.102.0/24")).is_none());

    // LV#117 & LV#18: VRF_A's Connected 172.16.1.0/24 leaks into VRF_B via VRF_A_EXP -> VRF_B_IMP + auto-export
    // and preserves `admin_distance == 0`!
    let rib_b = dp.vrf_rib("junos-edge", "VRF_B").expect("VRF_B rib");
    let leaked = rib_b
        .routes_for_prefix(pfx("172.16.1.0/24"))
        .expect("leaked Connected route in VRF_B");
    assert_eq!(leaked[0].protocol, RouteProtocol::Connected);
    assert_eq!(leaked[0].admin_distance, 0);
}

// ===========================================================================
// 11. LV#156, LV#118, LV#114, LV#69: EVPN Type-3 Local-RD, Type-5 Origin/AS-Path & MPLS VPNv4
// ===========================================================================

#[test]
fn lv_156_118_114_evpn_type3_local_rd_and_type5_origin_as_path() {
    let ce1 = "\
hostname ce1
interface Ethernet1
 no switchport
 ip address 10.100.12.1/30
!
interface Loopback0
 ip address 172.20.1.1/24
!
router bgp 65100
 router-id 172.20.1.1
 neighbor 10.100.12.2 remote-as 65001
 network 172.20.1.0/24
!
";
    let leaf1 = "\
hostname leaf1
vrf instance TENANT
ip routing vrf TENANT
vlan 10
!
interface Loopback0
 ip address 10.255.0.1/32
!
interface Loopback1
 ip address 10.255.1.1/32
!
interface Ethernet1
 no switchport
 ip address 10.0.12.1/30
!
interface Ethernet2
 no switchport
 vrf TENANT
 ip address 10.100.12.2/30
!
interface Vlan10
 vrf TENANT
 ip address 10.10.10.1/24
!
interface Vxlan1
 vxlan source-interface Loopback1
 vxlan vlan 10 vni 10010
 vxlan vrf TENANT vni 50001
!
ip route vrf TENANT 172.30.1.0/24 Null0
ip route 10.255.1.2/32 10.0.12.2
!
router bgp 65001
 router-id 10.255.0.1
 neighbor 10.0.12.2 remote-as 65002
 vlan 10
  rd 10.255.0.1:10010
  route-target both 65000:10010
 !
 vrf TENANT
  rd 10.255.0.1:50001
  route-target both 65000:50001
  neighbor 10.100.12.1 remote-as 65100
  redistribute connected
 !
!
";
    let leaf2 = "\
hostname leaf2
vrf instance TENANT
ip routing vrf TENANT
vlan 10
!
interface Loopback0
 ip address 10.255.0.2/32
!
interface Loopback1
 ip address 10.255.1.2/32
!
interface Ethernet1
 no switchport
 ip address 10.0.12.2/30
!
interface Vlan10
 vrf TENANT
 ip address 10.10.20.1/24
!
interface Vxlan1
 vxlan source-interface Loopback1
 vxlan vlan 10 vni 10010
 vxlan vrf TENANT vni 50001
!
ip route 10.255.1.1/32 10.0.12.1
!
router bgp 65002
 router-id 10.255.0.2
 neighbor 10.0.12.1 remote-as 65001
 vlan 10
  rd 10.255.0.2:10010
  route-target both 65000:10010
 !
 vrf TENANT
  rd 10.255.0.2:50001
  route-target both 65000:50001
  redistribute connected
 !
!
";
    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("ce1", parse_dev(Platform::AristaEos, ce1))
            .with_device("leaf1", parse_dev(Platform::AristaEos, leaf1))
            .with_device("leaf2", parse_dev(Platform::AristaEos, leaf2)),
    );
    let evpn2 = dp.evpn_rib("leaf2").expect("leaf2 evpn rib");

    // LV#156: leaf2's EVPN Type-3 table contains BOTH originator-RD (`10.255.0.1:10010`)
    // AND local-RD projected (`10.255.0.2:10010`) IMET entries for remote VTEP 10.255.1.1!
    let remote_imet_rds: Vec<&str> = evpn2
        .type3_routes
        .iter()
        .filter(|r| r.origin_node == "leaf1")
        .map(|r| r.route_distinguisher.as_str())
        .collect();
    assert!(remote_imet_rds.contains(&"10.255.0.1:10010"));
    assert!(remote_imet_rds.contains(&"10.255.0.2:10010"));

    // LV#118: Connected route `10.10.10.0/24` originated as EVPN Type-5 has `origin == BgpOrigin::Igp`!
    let t5_conn = evpn2
        .type5_routes
        .iter()
        .find(|r| r.origin_node == "leaf1" && r.prefix == pfx("10.10.10.0/24"))
        .expect("connected type-5 route");
    assert_eq!(t5_conn.origin, BgpOrigin::Igp);

    // LV#114: CE1 eBGP route `172.20.1.0/24` preserves CE AS 65100 and prepends Leaf1 AS 65001!
    let t5_ce = evpn2
        .type5_routes
        .iter()
        .find(|r| r.origin_node == "leaf1" && r.prefix == pfx("172.20.1.0/24"))
        .expect("CE eBGP type-5 route");
    assert_eq!(t5_ce.as_path, vec![65001, 65100]);
}

#[test]
fn lv_69_mpls_vpnv4_synthesizes_l3vpn_overlay_without_vxlan_vnis() {
    let pe1 = "\
hostname pe1
ip vrf CUST
 rd 65000:100
 route-target export 65000:100
 route-target import 65000:100
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
!
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
!
interface GigabitEthernet0/1
 ip vrf forwarding CUST
 ip address 192.168.1.1 255.255.255.0
!
router ospf 1
 network 10.0.12.0 0.0.0.3 area 0
 network 10.255.0.1 0.0.0.0 area 0
!
router bgp 65000
 neighbor 10.255.0.2 remote-as 65000
 neighbor 10.255.0.2 update-source Loopback0
 address-family vpnv4
  neighbor 10.255.0.2 activate
 exit-address-family
 address-family ipv4 vrf CUST
  redistribute connected
 exit-address-family
!
";
    let pe2 = "\
hostname pe2
vrf CUST
 address-family ipv4 unicast
  import route-target
   65000:100
  !
  export route-target
   65000:100
  !
 !
!
interface Loopback0
 ipv4 address 10.255.0.2 255.255.255.255
!
interface GigabitEthernet0/0/0/0
 ipv4 address 10.0.12.2 255.255.255.252
!
interface GigabitEthernet0/0/0/1
 vrf CUST
 ipv4 address 192.168.2.1 255.255.255.0
!
router ospf 1
 area 0
  interface Loopback0
   passive enable
  !
  interface GigabitEthernet0/0/0/0
  !
 !
!
router bgp 65000
 bgp router-id 10.255.0.2
 address-family vpnv4 unicast
 !
 neighbor 10.255.0.1
  remote-as 65000
  update-source Loopback0
  address-family vpnv4 unicast
  !
 !
 vrf CUST
  rd 65000:100
  address-family ipv4 unicast
   redistribute connected
  !
 !
!
";
    let d_pe1 = parse_dev(Platform::CiscoIos, pe1);
    let d_pe2 = parse_dev(Platform::CiscoXr, pe2);
    assert!(
        d_pe1
            .neutral
            .vxlan_vnis()
            .is_none_or(std::collections::BTreeMap::is_empty)
    );
    assert!(
        d_pe2
            .neutral
            .vxlan_vnis()
            .is_none_or(std::collections::BTreeMap::is_empty)
    );

    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("pe1", d_pe1)
            .with_device("pe2", d_pe2),
    );
    let rib_pe1 = dp.vrf_rib("pe1", "CUST").expect("pe1 CUST rib");
    let rib_pe2 = dp.vrf_rib("pe2", "CUST").expect("pe2 CUST rib");
    assert!(rib_pe1.routes_for_prefix(pfx("192.168.2.0/24")).is_some());
    assert!(rib_pe2.routes_for_prefix(pfx("192.168.1.0/24")).is_some());

    // End-to-end traceroute from pe1 CUST -> pe2 CUST 192.168.2.1 succeeds!
    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1)),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(0),
    };
    let traces = TracerouteEngine::new(&dp).trace(&StartLocation::node_vrf("pe1", "CUST"), flow);
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
}

// ===========================================================================
// 12. LV#232, LV#203, LV#200, LV#194: SONiC `PORT` Table & Nokia SR-OS VPRN / ECMP / Policy
// ===========================================================================

#[test]
fn lv_232_sonic_config_db_port_speed_mtu_admin_status_and_description() {
    let sonic_json = r#"{
  "DEVICE_METADATA": {
    "localhost": { "hostname": "sonic-leaf1" }
  },
  "PORT": {
    "Ethernet0": {
      "speed": "100000",
      "mtu": "9100",
      "admin_status": "up",
      "description": "Spine-1 Uplink"
    },
    "Ethernet4": {
      "speed": "25000",
      "admin_status": "down"
    }
  },
  "INTERFACE": {
    "Ethernet0|10.0.0.1/31": {},
    "Ethernet4|10.0.0.3/31": {}
  }
}"#;
    let dev = parse_frr_cumulus_sonic_config(sonic_json);
    let eth0 = &dev.interfaces["Ethernet0"];
    assert!(eth0.is_enabled());
    assert_eq!(eth0.mtu, Some(9100));
    assert_eq!(eth0.description(), Some("Spine-1 Uplink"));
    assert_eq!(
        eth0.eigrp().and_then(|e| e.bandwidth_kbps),
        Some(100_000_000)
    );
    assert!(!dev.interfaces["Ethernet4"].is_enabled());
}

#[test]
fn lv_203_200_194_nokia_sros_vprn_colliding_ifaces_ecmp_limit_and_bgp_export_policy() {
    // LV#203 (colliding interface name "to-ce" in two distinct VPRNs + MD-CLI flat syntax),
    // LV#200 (default max_ecmp_paths = 1 on sros1 vs `ecmp 2` on sros2),
    // LV#194 (`policy-options` exporting active Static/Connected routes & recording in `bgp_loc_tables`).
    let sros1 = "\
/configure system name \"sros1\"
/configure router interface \"system\" ipv4 primary address 10.255.0.1 prefix-length 32
/configure router interface \"p1\" ipv4 primary address 10.0.1.1 prefix-length 30
/configure router interface \"p2\" ipv4 primary address 10.0.2.1 prefix-length 30
/configure router static-route-entry 198.51.100.0/24 next-hop 10.0.1.2
/configure router ospf 0 area 0.0.0.0 interface \"p1\" metric 10
/configure router ospf 0 area 0.0.0.0 interface \"p2\" metric 10
/configure router policy-options prefix-list \"EXPORT_PFX\" prefix 198.51.100.0/24 exact
/configure router policy-options policy-statement \"BGP_EXP\" entry 10 from protocol static
/configure router policy-options policy-statement \"BGP_EXP\" entry 10 from prefix-list \"EXPORT_PFX\"
/configure router policy-options policy-statement \"BGP_EXP\" entry 10 action accept
/configure router policy-options policy-statement \"BGP_EXP\" default-action reject
/configure router bgp autonomous-system 65001
/configure router bgp group \"EBGP\" peer-as 65002
/configure router bgp group \"EBGP\" export \"BGP_EXP\"
/configure router bgp group \"EBGP\" neighbor 10.0.1.2
/configure service vprn \"CUST_A\" customer 1
/configure service vprn \"CUST_A\" route-distinguisher 65001:10
/configure service vprn \"CUST_A\" interface \"to-ce\" ipv4 primary address 172.16.1.1 prefix-length 24
/configure service vprn \"CUST_B\" customer 1
/configure service vprn \"CUST_B\" route-distinguisher 65001:20
/configure service vprn \"CUST_B\" interface \"to-ce\" ipv4 primary address 172.16.2.1 prefix-length 24
";
    let sros2 = "\
configure
    system
        name \"sros2\"
    exit
    router
        ecmp 2
        interface \"system\"
            address 10.255.0.2/32
        exit
        interface \"p1\"
            address 10.0.1.2/30
        exit
        interface \"p2\"
            address 10.0.2.2/30
        exit
        ospf 0
            area 0.0.0.0
                interface \"system\"
                    passive
                exit
                interface \"p1\"
                    metric 10
                exit
                interface \"p2\"
                    metric 10
                exit
            exit
        exit
        bgp
            autonomous-system 65002
            group \"EBGP\"
                peer-as 65001
                neighbor 10.0.1.1
                exit
            exit
        exit
    exit
exit
";
    let d1 = parse_nokia_sros_config(sros1);
    let d2 = parse_nokia_sros_config(sros2);

    // LV#203: Both colliding "to-ce" interfaces exist under VRF-scoped keys!
    assert!(d1.interfaces.contains_key("CUST_A/to-ce"));
    assert!(d1.interfaces.contains_key("CUST_B/to-ce"));
    assert_eq!(d1.interfaces["CUST_A/to-ce"].vrf(), Some("CUST_A"));
    assert_eq!(d1.interfaces["CUST_B/to-ce"].vrf(), Some("CUST_B"));

    // LV#200: sros1 defaults to `max_ecmp_paths == Some(1)`; sros2 has `ecmp 2`.
    assert_eq!(d1.vrfs[DEFAULT_VRF].max_ecmp_paths, Some(1));
    assert_eq!(d2.vrfs[DEFAULT_VRF].max_ecmp_paths, Some(2));

    let dp = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device(
                "sros1",
                NeutralDeviceConfig::new(d1, ResidualConfig::default()),
            )
            .with_device(
                "sros2",
                NeutralDeviceConfig::new(d2, ResidualConfig::default()),
            ),
    );
    // LV#200: Despite 2 equal-cost OSPF links (p1 & p2) to 10.255.0.2/32, sros1 installs only 1 path!
    let r_sys2 = dp
        .vrf_rib("sros1", DEFAULT_VRF)
        .expect("sros1 rib")
        .routes_for_prefix(pfx("10.255.0.2/32"))
        .expect("ospf route to sros2 system");
    assert_eq!(r_sys2.len(), 1);

    // LV#194: sros1 exports static route 198.51.100.0/24 via `BGP_EXP` to sros2 AND records it in sros1's bgp_routes!
    let bgp_sros1 = dp
        .bgp_routes("sros1", DEFAULT_VRF)
        .expect("sros1 bgp_routes");
    assert!(
        bgp_sros1.contains_key(&pfx("198.51.100.0/24")),
        "active-RIB exported route must be recorded in sros1 bgp_loc_tables"
    );
    let bgp_sros2 = dp
        .bgp_routes("sros2", DEFAULT_VRF)
        .expect("sros2 bgp_routes");
    assert!(
        bgp_sros2.contains_key(&pfx("198.51.100.0/24")),
        "sros2 must receive 198.51.100.0/24 via eBGP from sros1"
    );
}
