//! End-to-end integration tests for Wave 2:
//! - Part A (`batfish/batfish` partial & low issues):
//!   `#9736`, `#1607`, `#1606`, `#2070`, `#8321`, `#7868`, `#6071`, `#6070`, `#10136`
//! - Part B (`batfish/lab-validation` IGP, BFD, EVPN/VPNv4, SR-OS & `SONiC` issues):
//!   `LV#39`, `LV#51`, `LV#27`, `LV#26`, `LV#24`, `LV#15`, `LV#18`, `LV#45`, `LV#46`,
//!   `LV#156`, `LV#118`, `LV#114`, `LV#117`, `LV#115`, `LV#69`, `LV#232`, `LV#203`,
//!   `LV#200`, `LV#194`.

#![allow(clippy::cognitive_complexity, clippy::too_many_lines)]

use hier_config_codecs::{parse_frr_cumulus_sonic_config, parse_nokia_sros_config};
use hier_config_control_plane::OSPFV3_DEFAULT_REDISTRIBUTE_METRIC;
use hier_config_core::Platform;
use hier_config_dataplane::Dataplane;
use hier_config_dataplane::traceroute::FlowDisposition;
use hier_config_ir::BgpOrigin;
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, Ospfv3AddressFamily, RouterIdSelectionOrder, StructureId,
    StructureKind, infer_ospf_router_id_for_process,
};
use hier_config_route_arena::RouteProtocol;
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};

use crate::common::{
    assert_empty_residual, assert_neutral_roundtrip, assert_rib_proto_metric, bgp_has,
    dataplane_from_configs, dataplane_from_devices, from_model, icmp_flow_v4, ios_ospf,
    ip_pfx as pfx, ip4, junos_set, parse_device as parse_dev, render_platform, rib_has,
    rib_has_vrf, rib_routes, rib_routes_vrf, trace_vrf, v4a,
};

// 1. #1607 & #9736: Junos IS-IS BFD + IOS/EOS BFD Templates & Session Validation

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
    assert_empty_residual(&d1, "r1");
    assert_empty_residual(&d2, "r2");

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

    let ios_a = "hostname ios-a\nbfd-template single-hop FAST_BFD\n interval min-tx 50 min-rx 50 multiplier 3\n\
        interface GigabitEthernet0/0\n ip address 10.10.0.1 255.255.255.252\n bfd template FAST_BFD\n ip ospf bfd\n\
        interface Loopback0\n ip address 192.0.2.1 255.255.255.255\n ip ospf bfd disable\n\
        router ospf 1\n bfd all-interfaces\n network 10.10.0.0 0.0.0.3 area 0\n network 192.0.2.1 0.0.0.0 area 0\n";
    let ios_b = "hostname ios-b\ninterface GigabitEthernet0/0\n ip address 10.10.0.2 255.255.255.252\n bfd interval 100 min_rx 100 multiplier 3\n ip ospf bfd\n\
        interface Loopback0\n ip address 192.0.2.2 255.255.255.255\n\
        router ospf 1\n network 10.10.0.0 0.0.0.3 area 0\n network 192.0.2.2 0.0.0.0 area 0\n";
    let da = parse_dev(Platform::CiscoIos, ios_a);
    let db = parse_dev(Platform::CiscoIos, ios_b);
    assert_empty_residual(&da, "ios-a");
    assert!(
        hier_config_ir::StructureGraph::from_model(&da.neutral)
            .defined
            .contains(&StructureId::new(StructureKind::BfdProfile, "FAST_BFD"))
    );
    assert_neutral_roundtrip(&da, Platform::CiscoIos);

    let dp_ospf = dataplane_from_devices([("ios-a", da), ("ios-b", db)]);
    assert!(rib_has(&dp_ospf, "ios-a", "192.0.2.2/32"));
}

// 2. #1606: Junos IS-IS Hold-Time Defaults (9s DIS / 27s non-DIS) & DIS Election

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

// 3. #2070: EIGRP Route-Map `match metric [external] <val> [+- dev]` & `match source-protocol`

#[test]
fn bf_2070_eigrp_route_map_match_metric_deviation_and_source_protocol() {
    let r1_cfg = "hostname r1\ninterface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n\
        interface Loopback0\n ip address 10.1.1.1 255.255.255.0\nip route 10.99.1.0 255.255.255.0 Null0\n\
        router eigrp 10\n network 10.0.12.0 0.0.0.3\n network 10.1.1.0 0.0.0.255\n default-metric 10000 100 255 1 1500\n redistribute static\n";
    let r2_cfg = "hostname r2\ninterface GigabitEthernet0/0\n ip address 10.0.12.2 255.255.255.252\n\
        interface GigabitEthernet0/1\n ip address 10.0.23.1 255.255.255.252\n\
        interface Loopback20\n ip address 10.2.20.1 255.255.255.0\nip route 10.88.1.0 255.255.255.0 Null0\n\
        route-map ONLY_EXT permit 10\n match metric external 280000 +- 10000\n\
        route-map ONLY_STATIC permit 10\n match source-protocol static\n\
        router eigrp 10\n network 10.0.12.0 0.0.0.3\n\
        router eigrp 20\n network 10.0.23.0 0.0.0.3\n default-metric 10000 100 255 1 1500\n\
        \x20redistribute eigrp 10 metric 10000 100 255 1 1500 route-map ONLY_EXT\n\
        \x20redistribute connected route-map ONLY_STATIC\n redistribute static route-map ONLY_STATIC\n";
    let r3_cfg = "hostname r3\ninterface GigabitEthernet0/0\n ip address 10.0.23.2 255.255.255.252\nrouter eigrp 20\n network 10.0.23.0 0.0.0.3\n";
    let d1 = parse_dev(Platform::CiscoIos, r1_cfg);
    let d2 = parse_dev(Platform::CiscoIos, r2_cfg);
    let d3 = parse_dev(Platform::CiscoIos, r3_cfg);
    assert_empty_residual(&d2, "r2");
    assert_neutral_roundtrip(&d2, Platform::CiscoIos);

    let dp = dataplane_from_devices([("r1", d1), ("r2", d2), ("r3", d3)]);
    for (cidr, expected) in [
        ("10.99.1.0/24", true),
        ("10.1.1.0/24", false),
        ("10.88.1.0/24", true),
        ("10.2.20.0/24", false),
    ] {
        assert_eq!(rib_has(&dp, "r3", cidr), expected);
    }
}

// 4. #8321: Multi-AF OSPFv3 `realm ipv4-unicast` Computing IPv4 RIB Routes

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
    assert_rib_proto_metric(&dp, "r1", "192.0.2.2/32", RouteProtocol::Ospf, 6);
    let _ = OSPFV3_DEFAULT_REDISTRIBUTE_METRIC;
}

#[test]
fn bf_7868_and_lv_51_ios_xr_ospf_lowest_loopback_router_id_and_cost_fallback() {
    let make_xr = |idx, extra_if, fb| {
        format!(
            "hostname xr{idx}\ninterface Loopback0\n ipv4 address 10.0.0.{idx} 255.255.255.255\n{extra_if}\
             interface Bundle-Ether1\n ipv4 address 10.0.12.{idx} 255.255.255.252\n\
             interface TenGigE0/0/0/0\n bundle id 1 mode active\n\
             interface GigabitEthernet0/0/0/2\n ipv4 address 10.0.13.{idx} 255.255.255.252\n\
             router ospf CORE\n area 0\n  interface Loopback0\n   passive enable\n  !\n\
             \x20 interface Bundle-Ether1\n   cost 10\n{fb}  !\n  interface GigabitEthernet0/0/0/2\n   cost 50\n  !\n !\n!\n"
        )
    };
    let d1 = parse_dev(
        Platform::CiscoXr,
        &make_xr(
            1,
            "interface Loopback10\n ipv4 address 10.255.0.1 255.255.255.255\n\
             interface TenGigE0/0/0/1\n bundle id 1 mode active\n shutdown\n",
            "   cost-fallback 500 threshold-bandwidth 1500\n",
        ),
    );
    let d2 = parse_dev(Platform::CiscoXr, &make_xr(2, "", ""));
    assert_empty_residual(&d1, "xr1");
    let ospf1 = &d1.neutral.routing.ospf_processes[0];
    assert_eq!(
        ospf1.router_id_selection,
        RouterIdSelectionOrder::LowestLoopbackIndex
    );
    assert_eq!(
        infer_ospf_router_id_for_process(&d1.neutral, ospf1),
        Some(v4a(10, 0, 0, 1))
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
    assert_eq!(rib_routes(&dp, "xr1", "10.0.0.2/32")[0].metric, 51);
}

#[test]
fn bf_6070_and_6071_ospf_max_metric_include_stub_and_summary_lsa() {
    let r_stub = ios_ospf(
        "r-stub",
        "10.1.99.1",
        "Gi0/0 10.1.12.1/30:10@1; Lo0 10.1.99.1/32@1",
        " max-metric router-lsa include-stub\n",
    );
    let abr = ios_ospf(
        "abr",
        "10.1.12.2",
        "Gi0/0 10.1.12.2/30:10@1; Gi0/1 10.0.23.1/30:10@0",
        " max-metric router-lsa summary-lsa\n",
    );
    let r_core = ios_ospf("r-core", "10.0.23.2", "Gi0/0 10.0.23.2/30:10@0", "");
    let d_stub = parse_dev(Platform::CiscoIos, &r_stub);
    let d_abr = parse_dev(Platform::CiscoIos, &abr);
    let d_core = parse_dev(Platform::CiscoIos, &r_core);
    assert!(d_stub.residual.is_empty() && d_abr.residual.is_empty());

    let dp = dataplane_from_devices([("r-stub", d_stub), ("abr", d_abr), ("r-core", d_core)]);
    assert_eq!(rib_routes(&dp, "abr", "10.1.99.1/32")[0].metric, 65_545);
    assert_rib_proto_metric(
        &dp,
        "r-core",
        "10.1.99.1/32",
        RouteProtocol::OspfInterArea,
        16_711_690,
    );
}

// 7. #10136: IOS-XR IS-IS SR-MPLS / Flex-Algo / Prefix-SID / TI-LFA Zero Residual

#[test]
fn bf_10136_ios_xr_isis_sr_mpls_flex_algo_tilfa_zero_residual_roundtrip() {
    let xr_isis = "hostname xr-sr\nrouter isis CORE\n is-type level-2-only\n net 49.0001.0000.0000.0001.00\n\
        \x20distribute link-state\n nsf ietf\n log adjacency changes\n affinity-map\n  name RED bit-position 1\n\
        \x20flex-algo 128\n  metric-type delay\n  priority 128\n  advertise-definition\n  affinity exclude-any RED\n\
        \x20address-family ipv4 unicast\n  metric-style wide\n  microloop avoidance segment-routing\n\
        \x20 segment-routing mpls\n  segment-routing mpls sr-prefer\n\
        \x20interface Loopback0\n  passive\n  address-family ipv4 unicast\n   prefix-sid index 1\n   prefix-sid algorithm 128 index 101\n\
        \x20interface TenGigE0/0/0/0\n  point-to-point\n  hello-padding disable\n  address-family ipv4 unicast\n\
        \x20  fast-reroute per-prefix\n   fast-reroute per-prefix ti-lfa\n   fast-reroute per-prefix tiebreaker node-protecting index 100\n   metric 10\n";
    let dev = parse_dev(Platform::CiscoXr, xr_isis);
    assert_empty_residual(&dev, "xr-sr");
    let isis = &dev.neutral.routing.isis_processes[0];
    assert!(isis.distribute_link_state);
    assert_eq!(isis.nsf_mode.as_deref(), Some("ietf"));
    assert_eq!(isis.affinity_map.get("RED"), Some(&1));
    assert!(isis.sr_mpls_enabled && isis.sr_mpls_prefer && isis.microloop_avoidance_sr);
    assert!(isis.flex_algos.contains_key(&128));
    assert_eq!(
        dev.neutral.interfaces["Loopback0"]
            .isis()
            .expect("lo0")
            .prefix_sids
            .len(),
        2
    );
    let tengige_isis = dev.neutral.interfaces["TenGigE0/0/0/0"].isis().expect("xe");
    assert!(tengige_isis.frr_per_prefix && tengige_isis.frr_ti_lfa);
    assert_eq!(tengige_isis.frr_tiebreaker_node_protecting, Some(100));

    let relowered = parse_dev(Platform::CiscoXr, &render_platform(&dev, Platform::CiscoXr));
    assert_empty_residual(&relowered, "xr-sr-rt");
    assert_eq!(relowered.neutral, dev.neutral);
}

// 8. LV#39: OSPF Neighbor MTU Mismatch & Asymmetric `ip ospf mtu-ignore`

#[test]
fn lv_39_ospf_mtu_mismatch_and_asymmetric_mtu_ignore() {
    let eos_node = |idx, mtu, ignore| {
        let ign = if ignore { " ip ospf mtu-ignore\n" } else { "" };
        format!(
            "hostname r{idx}\ninterface Ethernet1\n no switchport\n mtu {mtu}\n \
             ip address 10.0.12.{idx}/30\n{ign}interface Loopback0\n ip address 192.0.2.{idx}/32\n\
             router ospf 1\n network 10.0.12.0/30 area 0\n network 192.0.2.{idx}/32 area 0\n"
        )
    };
    let dp_fail = dataplane_from_configs(
        Platform::AristaEos,
        [
            ("r1", eos_node(1, 1500, false).as_str()),
            ("r2", eos_node(2, 9000, true).as_str()),
        ],
    );
    assert!(!rib_has(&dp_fail, "r1", "192.0.2.2/32"));

    let d1_with_ignore = parse_dev(Platform::AristaEos, &eos_node(1, 1500, true));
    assert!(d1_with_ignore.residual.is_empty());
    let dp_ok = dataplane_from_devices([
        ("r1", d1_with_ignore),
        (
            "r2",
            parse_dev(Platform::AristaEos, &eos_node(2, 9000, false)),
        ),
    ]);
    assert!(rib_has(&dp_ok, "r1", "192.0.2.2/32"));
}

// 9. LV#27, LV#26, LV#24, LV#15: NX-OS OSPF VRF + Mutual OSPF<->EIGRP Redist + Wide Metrics

#[test]
fn lv_27_26_24_15_nxos_ospf_vrf_mutual_eigrp_redistribution_and_wide_metrics() {
    let nx1 = "hostname nx1\nvrf context TENANT\ninterface Ethernet1/1\n no switchport\n vrf member TENANT\n\
        \x20ip address 10.50.12.1/30\n ip router ospf 1 area 0.0.0.0\ninterface loopback10\n vrf member TENANT\n\
        \x20ip address 10.50.99.1/32\nroute-map PERMIT_ALL permit 10\nrouter ospf 1\n vrf TENANT\n\
        \x20 address-family ipv4 unicast\n   redistribute direct route-map PERMIT_ALL\n";
    let nx2 = "hostname nx2\nvrf context TENANT\ninterface Ethernet1/1\n no switchport\n vrf member TENANT\n\
        \x20ip address 10.50.12.2/30\n ip router ospf 1 area 0.0.0.0\nrouter ospf 1\n vrf TENANT\n";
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
    assert!(rib_has_vrf(&dp_nx, "nx2", "TENANT", "10.50.99.1/32"));

    let r_eigrp = "hostname r-eigrp\ninterface GigabitEthernet0/0\n ip address 10.10.12.1 255.255.255.252\n\
        interface Loopback0\n ip address 10.10.1.1 255.255.255.0\nrouter eigrp 100\n network 10.10.0.0 0.0.255.255\n";
    let r_border = "hostname r-border\ninterface GigabitEthernet0/0\n ip address 10.10.12.2 255.255.255.252\n\
        interface GigabitEthernet0/1\n ip address 10.20.23.1 255.255.255.252\ninterface Loopback100\n ip address 10.10.200.1 255.255.255.0\n\
        router eigrp 100\n network 10.10.12.0 0.0.0.3\n network 10.10.200.0 0.0.0.255\n redistribute ospf 1 metric 10000 100 255 1 1500\n\
        router ospf 1\n network 10.20.23.0 0.0.0.3 area 0\n redistribute eigrp 100 subnets\n";
    let r_ospf = ios_ospf(
        "r-ospf",
        "10.20.3.1",
        "Gi0/0 10.20.23.2/30@0; Lo0 10.20.3.1/32@0",
        "",
    );
    let dp_mut = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("r-eigrp", r_eigrp),
            ("r-border", r_border),
            ("r-ospf", r_ospf.as_str()),
        ],
    );
    assert!(
        rib_has(&dp_mut, "r-ospf", "10.10.1.0/24") && rib_has(&dp_mut, "r-ospf", "10.10.200.0/24")
    );
    assert!(rib_has(&dp_mut, "r-eigrp", "10.20.3.1/32"));

    let wide_node = |idx, extra_if, extra_net| {
        format!(
            "hostname w{idx}\ninterface HundredGigE0/0\n bandwidth 100000000\n ip address 10.90.1.{idx} 255.255.255.252\n!\n\
             interface TenGigabitEthernet0/1\n bandwidth 10000000\n ip address 10.90.2.{idx} 255.255.255.252\n!\n\
             {extra_if}router eigrp FABRIC\n address-family ipv4 unicast autonomous-system 500\n  network 10.90.0.0 0.0.255.255\n{extra_net} exit-address-family\n!\n"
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
    let wide_routes = rib_routes(&dp_wide, "w1", "192.0.2.99/32");
    assert_eq!(wide_routes.len(), 1);
    assert!(format!("{:?}", wide_routes[0].next_hop).contains("HundredGigE0/0"));
}

// 10. LV#18, LV#45, LV#46, LV#117, LV#115: Junos VRF Leak AD 0, Static `no-resolve`,
//     `resolution rib`, `auto-export`, & `virtual-gateway-address`

#[test]
fn lv_18_45_46_117_115_junos_static_no_resolve_resolution_rib_vrf_leak_and_vga() {
    let junos_cfg = format!(
        "set system host-name junos-edge\n{}{}{}{}{}",
        junos_set(
            "interfaces",
            "irb unit 10 family inet address 10.10.10.2/24 virtual-gateway-address 10.10.10.1; ge-0/0/0 unit 0 family inet address 10.0.0.1/30; ge-0/0/1 unit 0 family inet address 172.16.1.1/24; ge-0/0/2 unit 0 family inet address 172.16.2.1/24"
        ),
        junos_set(
            "routing-options static route",
            "10.200.0.0/24 next-hop 10.0.0.2; 198.51.100.0/24 next-hop 10.200.0.9; 198.51.101.0/24 next-hop 10.200.0.9 resolve; 198.51.102.0/24 next-hop 10.200.0.99 resolve; 10.200.0.99/32 next-hop 10.0.0.2"
        ),
        "set policy-options prefix-list ALLOW_RES 10.200.0.0/24\nset routing-options resolution rib inet.0 import RES_POL\nset policy-options community SHARED_RT members target:65000:777\n",
        junos_set(
            "policy-options policy-statement",
            "RES_POL term OK from prefix-list ALLOW_RES; RES_POL term OK then accept; RES_POL term DENY then reject; VRF_A_EXP term T1 then community add SHARED_RT; VRF_A_EXP term T1 then accept; VRF_B_IMP term T1 from community SHARED_RT; VRF_B_IMP term T1 then accept; VRF_B_IMP term T2 then reject"
        ),
        junos_set(
            "routing-instances",
            "VRF_A instance-type vrf; VRF_A interface ge-0/0/1.0; VRF_A vrf-export VRF_A_EXP; VRF_A routing-options auto-export; VRF_B instance-type vrf; VRF_B interface ge-0/0/2.0; VRF_B vrf-import VRF_B_IMP; VRF_B routing-options auto-export"
        ),
    );
    let dev = parse_dev(Platform::JuniperJunos, &junos_cfg);
    assert_empty_residual(&dev, "junos-edge");

    let irb = &dev.neutral.interfaces["irb.10"];
    assert_eq!(irb.fhrp_groups().len(), 1);
    assert_eq!(irb.fhrp_groups()[0].protocol, FhrpProtocol::Vrrp);
    assert_eq!(irb.fhrp_groups()[0].virtual_ip, ip4(10, 10, 10, 1));

    let dp = dataplane_from_devices([("junos-edge", dev)]);
    assert!(!rib_has(&dp, "junos-edge", "198.51.100.0/24"));
    assert!(rib_has(&dp, "junos-edge", "198.51.101.0/24"));
    assert!(!rib_has(&dp, "junos-edge", "198.51.102.0/24"));

    let leaked = rib_routes_vrf(&dp, "junos-edge", "VRF_B", "172.16.1.0/24");
    assert_eq!(leaked[0].protocol, RouteProtocol::Connected);
    assert_eq!(leaked[0].admin_distance, 0);
}

// 11. LV#156, LV#118, LV#114, LV#69: EVPN Type-3 Local-RD, Type-5 Origin/AS-Path & MPLS VPNv4

#[test]
fn lv_156_118_114_evpn_type3_local_rd_and_type5_origin_as_path() {
    let ce1 = "\
hostname ce1
interface Ethernet1
 no switchport
 ip address 10.100.12.1/30
interface Loopback0
 ip address 172.20.1.1/24
router bgp 65100
 router-id 172.20.1.1
 neighbor 10.100.12.2 remote-as 65001
 network 172.20.1.0/24
";
    let evpn_leaf =
        |idx: u8, peer: u8, vlan_oct: u8, extra_if: &str, extra_route: &str, extra_vrf: &str| {
            format!(
                "\
hostname leaf{idx}
vrf instance TENANT
ip routing vrf TENANT
vlan 10
interface Loopback0
 ip address 10.255.0.{idx}/32
interface Loopback1
 ip address 10.255.1.{idx}/32
interface Ethernet1
 no switchport
 ip address 10.0.12.{idx}/30
{extra_if}interface Vlan10
 vrf TENANT
 ip address 10.10.{vlan_oct}.1/24
interface Vxlan1
 vxlan source-interface Loopback1
 vxlan vlan 10 vni 10010
 vxlan vrf TENANT vni 50001
{extra_route}ip route 10.255.1.{peer}/32 10.0.12.{peer}
router bgp {}
 router-id 10.255.0.{idx}
 neighbor 10.0.12.{peer} remote-as {}
 vlan 10
  rd 10.255.0.{idx}:10010
  route-target both 65000:10010
 vrf TENANT
  rd 10.255.0.{idx}:50001
  route-target both 65000:50001
{extra_vrf}  redistribute connected
",
                65000 + u32::from(idx),
                65000 + u32::from(peer),
            )
        };
    let leaf1 = evpn_leaf(
        1,
        2,
        10,
        "interface Ethernet2\n no switchport\n vrf TENANT\n ip address 10.100.12.2/30\n!\n",
        "ip route vrf TENANT 172.30.1.0/24 Null0\n",
        "  neighbor 10.100.12.1 remote-as 65100\n",
    );
    let leaf2 = evpn_leaf(2, 1, 20, "", "", "");
    let dp = dataplane_from_configs(
        Platform::AristaEos,
        [
            ("ce1", ce1),
            ("leaf1", leaf1.as_str()),
            ("leaf2", leaf2.as_str()),
        ],
    );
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
    let pe1 = "hostname pe1\nip vrf CUST\n rd 65000:100\n route-target export 65000:100\n route-target import 65000:100\n\
        interface Loopback0\n ip address 10.255.0.1 255.255.255.255\n\
        interface GigabitEthernet0/0\n ip address 10.0.12.1 255.255.255.252\n\
        interface GigabitEthernet0/1\n ip vrf forwarding CUST\n ip address 192.168.1.1 255.255.255.0\n\
        router ospf 1\n network 10.0.12.0 0.0.0.3 area 0\n network 10.255.0.1 0.0.0.0 area 0\n\
        router bgp 65000\n neighbor 10.255.0.2 remote-as 65000\n neighbor 10.255.0.2 update-source Loopback0\n\
        \x20address-family vpnv4\n  neighbor 10.255.0.2 activate\n exit-address-family\n\
        \x20address-family ipv4 vrf CUST\n  redistribute connected\n exit-address-family\n";
    let pe2 = "hostname pe2\nvrf CUST\n address-family ipv4 unicast\n  import route-target\n   65000:100\n  !\n  export route-target\n   65000:100\n  !\n !\n!\n\
        interface Loopback0\n ipv4 address 10.255.0.2 255.255.255.255\n!\n\
        interface GigabitEthernet0/0/0/0\n ipv4 address 10.0.12.2 255.255.255.252\n!\n\
        interface GigabitEthernet0/0/0/1\n vrf CUST\n ipv4 address 192.168.2.1 255.255.255.0\n!\n\
        router ospf 1\n area 0\n  interface Loopback0\n   passive enable\n  !\n  interface GigabitEthernet0/0/0/0\n  !\n !\n!\n\
        router bgp 65000\n bgp router-id 10.255.0.2\n address-family vpnv4 unicast\n !\n\
        \x20neighbor 10.255.0.1\n  remote-as 65000\n  update-source Loopback0\n  address-family vpnv4 unicast\n  !\n !\n\
        \x20vrf CUST\n  rd 65000:100\n  address-family ipv4 unicast\n   redistribute connected\n  !\n !\n!\n";
    let d_pe1 = parse_dev(Platform::CiscoIos, pe1);
    let d_pe2 = parse_dev(Platform::CiscoXr, pe2);
    for d in [&d_pe1, &d_pe2] {
        assert!(
            d.neutral
                .vxlan_vnis()
                .is_none_or(std::collections::BTreeMap::is_empty)
        );
    }

    let dp = dataplane_from_devices([("pe1", d_pe1), ("pe2", d_pe2)]);
    assert!(rib_has_vrf(&dp, "pe1", "CUST", "192.168.2.0/24"));
    assert!(rib_has_vrf(&dp, "pe2", "CUST", "192.168.1.0/24"));

    let flow = icmp_flow_v4(v4a(192, 168, 1, 1), v4a(192, 168, 2, 1));
    let traces = trace_vrf(&dp, "pe1", "CUST", flow);
    assert!(
        traces
            .iter()
            .any(|t| t.disposition == FlowDisposition::Accepted)
    );
}

// 12. LV#232, LV#203, LV#200, LV#194: SONiC `PORT` Table & Nokia SR-OS VPRN / ECMP / Policy

#[test]
fn lv_232_sonic_config_db_port_speed_mtu_admin_status_and_description() {
    let sonic_json = r#"{
  "DEVICE_METADATA": { "localhost": { "hostname": "sonic-leaf1" } },
  "PORT": {
    "Ethernet0": { "speed": "100000", "mtu": "9100", "admin_status": "up", "description": "Spine-1 Uplink" },
    "Ethernet4": { "speed": "25000", "admin_status": "down" }
  },
  "INTERFACE": { "Ethernet0|10.0.0.1/31": {}, "Ethernet4|10.0.0.3/31": {} }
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
    let sros2 = "configure\n    system\n        name \"sros2\"\n    exit\n    router\n        ecmp 2\n\
        \x20       interface \"system\"\n            address 10.255.0.2/32\n        exit\n\
        \x20       interface \"p1\"\n            address 10.0.1.2/30\n        exit\n\
        \x20       interface \"p2\"\n            address 10.0.2.2/30\n        exit\n\
        \x20       ospf 0\n            area 0.0.0.0\n                interface \"system\"\n                    passive\n                exit\n\
        \x20               interface \"p1\"\n                    metric 10\n                exit\n\
        \x20               interface \"p2\"\n                    metric 10\n                exit\n            exit\n        exit\n\
        \x20       bgp\n            autonomous-system 65002\n            group \"EBGP\"\n                peer-as 65001\n                neighbor 10.0.1.1\n                exit\n            exit\n        exit\n    exit\nexit\n";
    let d1 = parse_nokia_sros_config(sros1);
    let d2 = parse_nokia_sros_config(sros2);

    assert_eq!(d1.interfaces["CUST_A/to-ce"].vrf(), Some("CUST_A"));
    assert_eq!(d1.interfaces["CUST_B/to-ce"].vrf(), Some("CUST_B"));
    assert_eq!(d1.vrfs[DEFAULT_VRF].max_ecmp_paths, Some(1));
    assert_eq!(d2.vrfs[DEFAULT_VRF].max_ecmp_paths, Some(2));

    let dp = dataplane_from_devices([("sros1", from_model(d1)), ("sros2", from_model(d2))]);
    assert_eq!(rib_routes(&dp, "sros1", "10.255.0.2/32").len(), 1);
    assert!(bgp_has(&dp, "sros1", "198.51.100.0/24"));
    assert!(bgp_has(&dp, "sros2", "198.51.100.0/24"));
}
