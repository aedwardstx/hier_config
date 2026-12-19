//! End-to-end integration tests for Wave 2:
//! - Part A (`batfish/batfish` partial & low issues):
//!   `#9736`, `#1607`, `#1606`, `#2070`, `#8321`, `#7868`, `#6071`, `#6070`, `#10136`
//! - Part B (`batfish/lab-validation` IGP, BFD, EVPN/VPNv4, SR-OS & `SONiC` issues):
//!   `LV#39`, `LV#51`, `LV#27`, `LV#26`, `LV#24`, `LV#15`, `LV#18`, `LV#45`, `LV#46`,
//!   `LV#156`, `LV#118`, `LV#114`, `LV#117`, `LV#115`, `LV#69`, `LV#232`, `LV#203`,
//!   `LV#200`, `LV#194`.

#![allow(clippy::cognitive_complexity, clippy::too_many_lines)]

use std::net::Ipv4Addr;

use hier_config_codecs::{parse_frr_cumulus_sonic_config, parse_nokia_sros_config};
use hier_config_core::Platform;
use hier_config_dataplane::traceroute::{FlowDisposition, StartLocation, TracerouteEngine};
use hier_config_dataplane::{
    BgpOrigin, Dataplane, OSPFV3_DEFAULT_REDISTRIBUTE_METRIC, RouteProtocol,
};
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, NeutralDeviceConfig, Ospfv3AddressFamily, RouterIdSelectionOrder,
    StructureId, StructureKind, infer_ospf_router_id_for_process,
};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    dataplane_from_devices, from_model, icmp_flow_v4, ip_pfx as pfx, ip4,
    parse_device as parse_dev, render_platform,
};

fn assert_neutral_roundtrip(dev: &NeutralDeviceConfig, platform: Platform) {
    let re = parse_dev(platform, &render_platform(dev, platform));
    assert_eq!(re.neutral, dev.neutral);
}

// ===========================================================================
// 1. #1607 & #9736: Junos IS-IS BFD + IOS/EOS BFD Templates & Session Validation
// ===========================================================================

#[test]
fn bf_1607_and_9736_isis_and_ospf_bfd_roundtrip_and_session_validation() {
    let junos_isis = |host, ip, net_last, bfd_lines| {
        format!(
            "\
set system host-name {host}
set interfaces ge-0/0/0 unit 0 family inet address {ip}
set interfaces ge-0/0/0 unit 0 family iso
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.000{net_last}.00
set protocols isis interface ge-0/0/0.0 point-to-point
{bfd_lines}"
        )
    };
    let d1 = parse_dev(
        Platform::JuniperJunos,
        &junos_isis(
            "r1",
            "10.0.12.1/30",
            1,
            "set protocols isis interface ge-0/0/0.0 bfd-liveness-detection minimum-interval 100\n\
             set protocols isis interface ge-0/0/0.0 bfd-liveness-detection multiplier 4\n",
        ),
    );
    let d2 = parse_dev(
        Platform::JuniperJunos,
        &junos_isis(
            "r2",
            "10.0.12.2/30",
            2,
            "set protocols isis interface ge-0/0/0.0 bfd-liveness-detection minimum-receive-interval 150\n\
             set protocols isis interface ge-0/0/0.0 bfd-liveness-detection transmit-interval minimum-interval 200\n",
        ),
    );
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
        .expect("r1 bfd");
    assert!(bfd1.enabled);
    let t1 = bfd1.timers.expect("r1 timers");
    assert_eq!(
        (
            t1.desired_min_tx_ms,
            t1.required_min_rx_ms,
            t1.detect_multiplier
        ),
        (100, 100, 4)
    );

    let t2 = d2.neutral.interfaces["ge-0/0/0.0"]
        .isis()
        .and_then(|i| i.bfd.as_ref())
        .and_then(|b| b.timers)
        .expect("r2 timers");
    assert_eq!(
        (
            t2.required_min_rx_ms,
            t2.desired_min_tx_ms,
            t2.detect_multiplier
        ),
        (150, 200, 3)
    );

    assert_neutral_roundtrip(&d1, Platform::JuniperJunos);

    assert_eq!(
        dataplane_from_devices([("r1", d1.clone()), ("r2", d2)])
            .isis_adjacencies()
            .len(),
        2
    );

    let d3 = parse_dev(
        Platform::JuniperJunos,
        &junos_isis("r3", "10.0.12.2/30", 3, ""),
    );
    assert_eq!(
        dataplane_from_devices([("r1", d1), ("r3", d3)]).isis_adjacencies(),
        []
    );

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
        da.neutral
            .defined_structures
            .as_deref()
            .is_some_and(|s| s.contains(&StructureId::new(StructureKind::BfdProfile, "FAST_BFD")))
    );
    assert_neutral_roundtrip(&da, Platform::CiscoIos);

    let dp_ospf = dataplane_from_devices([("ios-a", da), ("ios-b", db)]);
    assert!(
        dp_ospf
            .vrf_rib("ios-a", DEFAULT_VRF)
            .expect("ios-a rib")
            .routes_for_prefix(pfx("192.0.2.2/32"))
            .is_some()
    );
}

// ===========================================================================
// 2. #1606: Junos IS-IS Hold-Time Defaults (9s DIS / 27s non-DIS) & DIS Election
// ===========================================================================

#[test]
fn bf_1606_junos_isis_hold_time_defaults_and_dis_election() {
    let make_j = |idx, prio| {
        format!(
            "\
set system host-name j{idx}
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.{idx}/24
set interfaces ge-0/0/0 unit 0 family iso
set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.000{idx}.00
set protocols isis interface ge-0/0/0.0 level 2 priority {prio}
"
        )
    };
    let d1 = parse_dev(Platform::JuniperJunos, &make_j(1, 100));
    let d2 = parse_dev(Platform::JuniperJunos, &make_j(2, 64));
    assert!(d1.residual.is_empty() && d2.residual.is_empty());

    let text = render_platform(&d1, Platform::JuniperJunos);
    assert!(!text.contains("hold-time"));
    assert!(text.contains("priority 100"));

    let dp = dataplane_from_devices([("j1", d1), ("j2", d2)]);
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
    assert_neutral_roundtrip(&d2, Platform::CiscoIos);

    let dp = dataplane_from_devices([("r1", d1), ("r2", d2), ("r3", d3)]);
    let rib3 = dp.vrf_rib("r3", DEFAULT_VRF).expect("r3 rib");
    for (cidr, expected) in [
        ("10.99.1.0/24", true),
        ("10.1.1.0/24", false),
        ("10.88.1.0/24", true),
        ("10.2.20.0/24", false),
    ] {
        assert_eq!(rib3.routes_for_prefix(pfx(cidr)).is_some(), expected);
    }
}

// ===========================================================================
// 4. #8321: Multi-AF OSPFv3 `realm ipv4-unicast` Computing IPv4 RIB Routes
// ===========================================================================

#[test]
fn bf_8321_junos_ospfv3_realm_ipv4_unicast_installs_ipv4_routes() {
    let make_r = |idx| {
        format!(
            "\
set system host-name r{idx}
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.{idx}/30
set interfaces ge-0/0/0 unit 0 family inet6 address fe80::{idx}/64
set interfaces lo0 unit 0 family inet address 192.0.2.{idx}/32
set protocols ospf3 realm ipv4-unicast area 0.0.0.0 interface ge-0/0/0.0 metric 5
set protocols ospf3 realm ipv4-unicast area 0.0.0.0 interface lo0.0 passive
"
        )
    };
    let d1 = parse_dev(Platform::JuniperJunos, &make_r(1));
    let d2 = parse_dev(Platform::JuniperJunos, &make_r(2));
    assert!(d1.residual.is_empty());
    assert!(
        d1.neutral
            .routing
            .ospfv3_processes
            .iter()
            .any(|p| p.address_family == Ospfv3AddressFamily::Ipv4Unicast)
    );
    assert_neutral_roundtrip(&d1, Platform::JuniperJunos);

    let dp = dataplane_from_devices([("r1", d1), ("r2", d2)]);
    let routes = dp
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1 rib")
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
    assert_eq!(
        infer_ospf_router_id_for_process(&d1.neutral, ospf1),
        Some(Ipv4Addr::new(10, 0, 0, 1))
    );
    assert_neutral_roundtrip(&d1, Platform::CiscoXr);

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
    let r_lo2 = dp
        .vrf_rib("xr1", DEFAULT_VRF)
        .expect("xr1 rib")
        .routes_for_prefix(pfx("10.0.0.2/32"))
        .expect("route to xr2 lo0");
    assert_eq!(r_lo2[0].metric, 51);
}

// ===========================================================================
// 6. #6070 & #6071: OSPF `max-metric` `include-stub` & `summary-lsa` in Live SPF
// ===========================================================================

#[test]
fn bf_6070_and_6071_ospf_max_metric_include_stub_and_summary_lsa() {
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
    assert!(d_stub.residual.is_empty() && d_abr.residual.is_empty());

    let dp = dataplane_from_devices([("r-stub", d_stub), ("abr", d_abr), ("r-core", d_core)]);
    let stub_r = dp
        .vrf_rib("abr", DEFAULT_VRF)
        .expect("abr rib")
        .routes_for_prefix(pfx("10.1.99.1/32"))
        .expect("stub route on abr");
    assert_eq!(stub_r[0].metric, 65_545);

    let sum_r = dp
        .vrf_rib("r-core", DEFAULT_VRF)
        .expect("r-core rib")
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
        "unexpected residual: {:?}",
        dev.residual.leaf_lineages()
    );
    let isis = &dev.neutral.routing.isis_processes[0];
    assert!(isis.distribute_link_state);
    assert_eq!(isis.nsf_mode.as_deref(), Some("ietf"));
    assert_eq!(isis.affinity_map.get("RED"), Some(&1));
    assert!(isis.sr_mpls_enabled && isis.sr_mpls_prefer && isis.microloop_avoidance_sr);
    assert!(isis.flex_algos.contains_key(&128));
    assert_eq!(
        dev.neutral.interfaces["Loopback0"]
            .isis()
            .expect("lo0 isis")
            .prefix_sids
            .len(),
        2
    );
    let tengige_isis = dev.neutral.interfaces["TenGigE0/0/0/0"]
        .isis()
        .expect("xe isis");
    assert!(tengige_isis.frr_per_prefix && tengige_isis.frr_ti_lfa);
    assert_eq!(tengige_isis.frr_tiebreaker_node_protecting, Some(100));

    let relowered = parse_dev(Platform::CiscoXr, &render_platform(&dev, Platform::CiscoXr));
    assert!(relowered.residual.is_empty());
    assert_eq!(relowered.neutral, dev.neutral);
}

// ===========================================================================
// 8. LV#39: OSPF Neighbor MTU Mismatch & Asymmetric `ip ospf mtu-ignore`
// ===========================================================================

#[test]
fn lv_39_ospf_mtu_mismatch_and_asymmetric_mtu_ignore() {
    let eos_node = |idx, mtu, ignore| {
        let ign = if ignore { " ip ospf mtu-ignore\n" } else { "" };
        format!(
            "\
hostname r{idx}
interface Ethernet1
 no switchport
 mtu {mtu}
 ip address 10.0.12.{idx}/30
{ign}!
interface Loopback0
 ip address 192.0.2.{idx}/32
!
router ospf 1
 network 10.0.12.0/30 area 0
 network 192.0.2.{idx}/32 area 0
!
"
        )
    };
    let dp_fail = dataplane_from_devices([
        (
            "r1",
            parse_dev(Platform::AristaEos, &eos_node(1, 1500, false)),
        ),
        (
            "r2",
            parse_dev(Platform::AristaEos, &eos_node(2, 9000, true)),
        ),
    ]);
    assert!(
        dp_fail
            .vrf_rib("r1", DEFAULT_VRF)
            .expect("r1 rib")
            .routes_for_prefix(pfx("192.0.2.2/32"))
            .is_none()
    );

    let d1_with_ignore = parse_dev(Platform::AristaEos, &eos_node(1, 1500, true));
    assert!(d1_with_ignore.residual.is_empty());
    let dp_ok = dataplane_from_devices([
        ("r1", d1_with_ignore),
        (
            "r2",
            parse_dev(Platform::AristaEos, &eos_node(2, 9000, false)),
        ),
    ]);
    assert!(
        dp_ok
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
    let dp_nx = dataplane_from_devices([("nx1", dn1), ("nx2", dn2)]);
    assert!(
        dp_nx
            .vrf_rib("nx2", "TENANT")
            .expect("nx2 TENANT rib")
            .routes_for_prefix(pfx("10.50.99.1/32"))
            .is_some()
    );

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
    let dp_mut = dataplane_from_devices([
        ("r-eigrp", parse_dev(Platform::CiscoIos, r_eigrp)),
        ("r-border", parse_dev(Platform::CiscoIos, r_border)),
        ("r-ospf", parse_dev(Platform::CiscoIos, r_ospf)),
    ]);
    let rib_ospf = dp_mut.vrf_rib("r-ospf", DEFAULT_VRF).expect("r-ospf rib");
    assert!(rib_ospf.routes_for_prefix(pfx("10.10.1.0/24")).is_some());
    assert!(rib_ospf.routes_for_prefix(pfx("10.10.200.0/24")).is_some());
    assert!(
        dp_mut
            .vrf_rib("r-eigrp", DEFAULT_VRF)
            .expect("r-eigrp rib")
            .routes_for_prefix(pfx("10.20.3.1/32"))
            .is_some()
    );

    let wide_node = |idx, extra_if, extra_net| {
        format!(
            "\
hostname w{idx}
interface HundredGigE0/0
 bandwidth 100000000
 ip address 10.90.1.{idx} 255.255.255.252
!
interface TenGigabitEthernet0/1
 bandwidth 10000000
 ip address 10.90.2.{idx} 255.255.255.252
!
{extra_if}router eigrp FABRIC
 address-family ipv4 unicast autonomous-system 500
  network 10.90.0.0 0.0.255.255
{extra_net} exit-address-family
!
"
        )
    };
    let dw1 = parse_dev(Platform::CiscoIos, &wide_node(1, "", ""));
    let dw2 = parse_dev(
        Platform::CiscoIos,
        &wide_node(
            2,
            "interface Loopback0\n bandwidth 100000000\n ip address 192.0.2.99 255.255.255.255\n!\n",
            "  network 192.0.2.99 0.0.0.0\n",
        ),
    );
    assert!(dw1.neutral.routing.eigrp_processes[0].wide_metrics);
    let dp_wide = dataplane_from_devices([("w1", dw1), ("w2", dw2)]);
    let wide_routes = dp_wide
        .vrf_rib("w1", DEFAULT_VRF)
        .expect("w1 rib")
        .routes_for_prefix(pfx("192.0.2.99/32"))
        .expect("wide eigrp route");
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

    let irb = &dev.neutral.interfaces["irb.10"];
    assert_eq!(irb.fhrp_groups().len(), 1);
    assert_eq!(irb.fhrp_groups()[0].protocol, FhrpProtocol::Vrrp);
    assert_eq!(irb.fhrp_groups()[0].virtual_ip, ip4(10, 10, 10, 1));

    let dp = dataplane_from_devices([("junos-edge", dev)]);
    let rib0 = dp.vrf_rib("junos-edge", DEFAULT_VRF).expect("inet.0");
    assert!(rib0.routes_for_prefix(pfx("198.51.100.0/24")).is_none());
    assert!(rib0.routes_for_prefix(pfx("198.51.101.0/24")).is_some());
    assert!(rib0.routes_for_prefix(pfx("198.51.102.0/24")).is_none());

    let leaked = dp
        .vrf_rib("junos-edge", "VRF_B")
        .expect("VRF_B rib")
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
    let dp = dataplane_from_devices([
        ("ce1", parse_dev(Platform::AristaEos, ce1)),
        ("leaf1", parse_dev(Platform::AristaEos, leaf1)),
        ("leaf2", parse_dev(Platform::AristaEos, leaf2)),
    ]);
    let evpn2 = dp.evpn_rib("leaf2").expect("leaf2 evpn rib");

    let remote_imet_rds: Vec<&str> = evpn2
        .type3_routes
        .iter()
        .filter(|r| r.origin_node == "leaf1")
        .map(|r| r.route_distinguisher.as_str())
        .collect();
    assert!(remote_imet_rds.contains(&"10.255.0.1:10010"));
    assert!(remote_imet_rds.contains(&"10.255.0.2:10010"));

    let t5_conn = evpn2
        .type5_routes
        .iter()
        .find(|r| r.origin_node == "leaf1" && r.prefix == pfx("10.10.10.0/24"))
        .expect("connected type-5 route");
    assert_eq!(t5_conn.origin, BgpOrigin::Igp);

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

    let dp = dataplane_from_devices([("pe1", d_pe1), ("pe2", d_pe2)]);
    assert!(
        dp.vrf_rib("pe1", "CUST")
            .expect("pe1")
            .routes_for_prefix(pfx("192.168.2.0/24"))
            .is_some()
    );
    assert!(
        dp.vrf_rib("pe2", "CUST")
            .expect("pe2")
            .routes_for_prefix(pfx("192.168.1.0/24"))
            .is_some()
    );

    let flow = icmp_flow_v4(Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 2, 1));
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
    assert!(eth0.enabled);
    assert_eq!(eth0.mtu, Some(9100));
    assert_eq!(eth0.description(), Some("Spine-1 Uplink"));
    assert_eq!(
        eth0.eigrp().and_then(|e| e.bandwidth_kbps),
        Some(100_000_000)
    );
    assert!(!dev.interfaces["Ethernet4"].enabled);
}

#[test]
fn lv_203_200_194_nokia_sros_vprn_colliding_ifaces_ecmp_limit_and_bgp_export_policy() {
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

    assert_eq!(d1.interfaces["CUST_A/to-ce"].vrf(), Some("CUST_A"));
    assert_eq!(d1.interfaces["CUST_B/to-ce"].vrf(), Some("CUST_B"));
    assert_eq!(d1.vrfs[DEFAULT_VRF].max_ecmp_paths, Some(1));
    assert_eq!(d2.vrfs[DEFAULT_VRF].max_ecmp_paths, Some(2));

    let dp = dataplane_from_devices([("sros1", from_model(d1)), ("sros2", from_model(d2))]);
    let r_sys2 = dp
        .vrf_rib("sros1", DEFAULT_VRF)
        .expect("sros1 rib")
        .routes_for_prefix(pfx("10.255.0.2/32"))
        .expect("ospf route to sros2 system");
    assert_eq!(r_sys2.len(), 1);

    assert!(
        dp.bgp_routes("sros1", DEFAULT_VRF)
            .expect("sros1")
            .contains_key(&pfx("198.51.100.0/24"))
    );
    assert!(
        dp.bgp_routes("sros2", DEFAULT_VRF)
            .expect("sros2")
            .contains_key(&pfx("198.51.100.0/24"))
    );
}
