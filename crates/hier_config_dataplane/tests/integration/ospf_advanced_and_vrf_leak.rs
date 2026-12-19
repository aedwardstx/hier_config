//! Integration tests for OSPF advanced semantics (stub/totally-stubby/NSSA/totally-NSSA,
//! E1 vs E2 preference & forwarder-cost tie-breaker, `default-information originate`,
//! `max-metric router-lsa`, `/32` loopback vs `point-to-point`, redistribution route-maps)
//! and cross-VRF route leaking (automatic BGP Route-Target leaking, Junos `rib-groups`,
//! cross-VRF FIB/traceroute resolution), plus `#[ignore]` upstream Batfish corpus tests.

use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use hier_config_codecs::ospf_vrf_codecs::{junos_rib_name_to_vrf, vrf_to_junos_rib_name};
use hier_config_core::Platform;
use hier_config_dataplane::{
    Dataplane, FlowDisposition, OSPF_ADMIN_DISTANCE, RibNextHop, RouteProtocol, StartLocation,
    TracerouteEngine,
};
use hier_config_ir::{
    DEFAULT_VRF, NeutralDeviceConfig, OspfAdvancedConfig, OspfArea, OspfAreaType, OspfNetworkType,
    OspfRedistributeSource, RibGroup, VrfLeakMechanism,
};

use crate::common::{
    dataplane_from_devices, find_upstream_batfish_corpus, icmp_flow_v4 as icmp_flow, ip_pfx, ip4,
    parse_device, render_platform,
};

fn load_ios_config_file(path: &Path) -> NeutralDeviceConfig {
    let raw = fs::read_to_string(path).expect("read upstream IOS config");
    parse_device(Platform::CiscoIos, &raw)
}

fn ios_corpus_dp(dir: &Path, names: &[&str]) -> Dataplane {
    dataplane_from_devices(
        names
            .iter()
            .map(|&n| (n, load_ios_config_file(&dir.join(n)))),
    )
}

#[test]
fn ospf_stub_and_totally_stubby_filtering_and_abr_default_origination() {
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
 redistribute static subnets
ip route 203.0.113.0 255.255.255.0 Null0
";
    let r_stub = "\
hostname r_stub
interface Loopback0
 ip address 192.0.2.3 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
 ip ospf cost 10
router ospf 1
 router-id 192.0.2.3
 network 192.0.2.3 0.0.0.0 area 1
 network 198.51.100.4 0.0.0.3 area 1
 area 1 stub
";
    let r_abr_stub = "\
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
 area 1 stub
";
    let (ext_pfx, core_lo, default_pfx) = (
        ip_pfx("203.0.113.0/24"),
        ip_pfx("192.0.2.1/32"),
        ip_pfx("0.0.0.0/0"),
    );

    // Case 1: Regular Stub area
    let dp_stub = dataplane_from_devices([
        ("r_core", parse_device(Platform::CiscoIos, r_core)),
        ("r_abr", parse_device(Platform::CiscoIos, r_abr_stub)),
        ("r_stub", parse_device(Platform::CiscoIos, r_stub)),
    ]);
    assert!(dp_stub.report().converged);
    let stub_rib = dp_stub.vrf_rib("r_stub", DEFAULT_VRF).expect("r_stub rib");
    assert!(stub_rib.routes_for_prefix(ext_pfx).is_none());
    assert_eq!(
        stub_rib.routes_for_prefix(core_lo).expect("summary")[0].protocol,
        RouteProtocol::OspfInterArea
    );
    assert_eq!(
        stub_rib.routes_for_prefix(default_pfx).expect("default")[0].protocol,
        RouteProtocol::OspfInterArea
    );

    // Case 2: Totally Stubby area
    let r_abr_ts = r_abr_stub.replace("area 1 stub", "area 1 stub no-summary");
    let dp_ts = dataplane_from_devices([
        ("r_core", parse_device(Platform::CiscoIos, r_core)),
        ("r_abr", parse_device(Platform::CiscoIos, &r_abr_ts)),
        ("r_stub", parse_device(Platform::CiscoIos, r_stub)),
    ]);
    assert!(dp_ts.report().converged);
    let ts_rib = dp_ts.vrf_rib("r_stub", DEFAULT_VRF).expect("r_stub rib");
    assert!(ts_rib.routes_for_prefix(ext_pfx).is_none());
    assert!(ts_rib.routes_for_prefix(core_lo).is_none());
    assert_eq!(
        ts_rib.routes_for_prefix(default_pfx).expect("default")[0].protocol,
        RouteProtocol::OspfInterArea
    );

    let traces = TracerouteEngine::new(&dp_ts).trace(
        &StartLocation::node_vrf("r_stub", DEFAULT_VRF),
        icmp_flow(Ipv4Addr::new(192, 0, 2, 3), Ipv4Addr::new(192, 0, 2, 1)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
}

#[test]
fn ospf_nssa_type7_to_type5_translation_totally_nssa_and_no_redistribution() {
    let r_core = "\
hostname r_core
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
router ospf 1
 router-id 192.0.2.1
 network 192.0.2.1 0.0.0.0 area 0
 network 198.51.100.0 0.0.0.3 area 0
 redistribute static subnets
ip route 198.51.100.128 255.255.255.128 Null0
";
    let r_abr = "\
hostname r_abr
interface Loopback1
 ip address 192.0.2.2 255.255.255.255
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 1
 area 1 nssa no-redistribution no-summary
 redistribute connected subnets
";
    let r_nssa = "\
hostname r_nssa
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
router ospf 1
 router-id 192.0.2.3
 network 198.51.100.4 0.0.0.3 area 1
 area 1 nssa
 redistribute static subnets
ip route 203.0.113.0 255.255.255.0 Null0
";
    let dp = dataplane_from_devices([
        ("r_core", parse_device(Platform::CiscoIos, r_core)),
        ("r_abr", parse_device(Platform::CiscoIos, r_abr)),
        ("r_nssa", parse_device(Platform::CiscoIos, r_nssa)),
    ]);
    assert!(dp.report().converged);

    let core_rib = dp.vrf_rib("r_core", DEFAULT_VRF).expect("r_core rib");
    assert_eq!(
        core_rib
            .routes_for_prefix(ip_pfx("203.0.113.0/24"))
            .expect("Type-7->5")[0]
            .protocol,
        RouteProtocol::OspfE2
    );
    let abr_lo = ip_pfx("192.0.2.2/32");
    assert!(core_rib.routes_for_prefix(abr_lo).is_some());

    let nssa_rib = dp.vrf_rib("r_nssa", DEFAULT_VRF).expect("r_nssa rib");
    for absent in [ip_pfx("198.51.100.128/25"), ip_pfx("192.0.2.1/32"), abr_lo] {
        assert!(nssa_rib.routes_for_prefix(absent).is_none());
    }
    assert_eq!(
        nssa_rib
            .routes_for_prefix(ip_pfx("0.0.0.0/0"))
            .expect("NSSA default")[0]
            .protocol,
        RouteProtocol::OspfInterArea
    );
}

#[test]
fn ospf_e1_preferred_over_e2_and_e2_forwarder_cost_tie_breaker() {
    let r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip ospf cost 10
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
 ip ospf cost 30
router ospf 1
 router-id 192.0.2.1
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 0
";
    let asbr1 = "\
hostname asbr1
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
 ip ospf cost 10
ip prefix-list P_E1 seq 10 permit 203.0.113.0/24
ip prefix-list P_E2 seq 10 permit 192.0.2.128/25
route-map RM_STATIC permit 10
 match ip address prefix-list P_E1
 set metric 50
route-map RM_STATIC permit 20
 match ip address prefix-list P_E2
 set metric 20
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
 redistribute static subnets metric-type 1 route-map RM_STATIC
ip route 203.0.113.0 255.255.255.0 Null0
ip route 192.0.2.128 255.255.255.128 Null0
";
    let make_e2_asbr = |name, ip, net, cost, rid, metric| {
        format!(
            "\
hostname {name}
interface GigabitEthernet0/0
 ip address {ip} 255.255.255.252
 ip ospf cost {cost}
router ospf 1
 router-id {rid}
 network {net} 0.0.0.3 area 0
 redistribute static subnets metric {metric} metric-type 2
ip route 203.0.113.0 255.255.255.0 Null0
"
        )
    };

    let p_e1 = ip_pfx("203.0.113.0/24");
    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::CiscoIos, r1)),
        ("asbr1", parse_device(Platform::CiscoIos, asbr1)),
        (
            "asbr2",
            parse_device(
                Platform::CiscoIos,
                &make_e2_asbr("asbr2", "198.51.100.6", "198.51.100.4", 30, "192.0.2.3", 5),
            ),
        ),
    ]);
    assert!(dp.report().converged);
    let win_e1 = dp
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1")
        .routes_for_prefix(p_e1)
        .expect("E1");
    assert_eq!(win_e1.len(), 1);
    assert_eq!(win_e1[0].protocol, RouteProtocol::OspfE1);
    assert_eq!(win_e1[0].admin_distance, OSPF_ADMIN_DISTANCE);
    assert_eq!(win_e1[0].metric, 60);

    let dp_e2 = dataplane_from_devices([
        ("r1", parse_device(Platform::CiscoIos, r1)),
        (
            "asbr1",
            parse_device(
                Platform::CiscoIos,
                &make_e2_asbr("asbr1", "198.51.100.2", "198.51.100.0", 10, "192.0.2.2", 20),
            ),
        ),
        (
            "asbr2",
            parse_device(
                Platform::CiscoIos,
                &make_e2_asbr("asbr2", "198.51.100.6", "198.51.100.4", 30, "192.0.2.3", 20),
            ),
        ),
    ]);
    let r1_e2 = dp_e2
        .vrf_rib("r1", DEFAULT_VRF)
        .expect("r1")
        .routes_for_prefix(p_e1)
        .expect("E2");
    assert_eq!(r1_e2.len(), 1);
    assert_eq!(r1_e2[0].protocol, RouteProtocol::OspfE2);
    assert_eq!(r1_e2[0].metric, 20);
    assert_eq!(
        r1_e2[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/0".to_string(),
            address: ip4(198, 51, 100, 2),
        }
    );
}

#[test]
fn ospf_default_originate_max_metric_and_loopback_network_types() {
    let eos_node = |idx, e1, c1, e2, c2, n1, n2, extra_if, extra_ospf| {
        format!(
            "\
hostname r{idx}
{extra_if}interface Ethernet1
 no switchport
 ip address {e1}/30
 ip ospf cost {c1}
interface Ethernet2
 no switchport
 ip address {e2}/30
 ip ospf cost {c2}
router ospf 1
 router-id 192.0.2.{idx}
{extra_ospf} network {n1}/30 area 0
 network {n2}/30 area 0
"
        )
    };
    let r1 = eos_node(
        1,
        "198.51.100.1",
        5,
        "198.51.100.5",
        20,
        "198.51.100.0",
        "198.51.100.4",
        "",
        "",
    );
    let r2 = eos_node(
        2,
        "198.51.100.2",
        5,
        "198.51.100.9",
        5,
        "198.51.100.0",
        "198.51.100.8",
        "",
        " max-metric router-lsa\n",
    );
    let r3 = eos_node(
        3,
        "198.51.100.6",
        20,
        "198.51.100.13",
        20,
        "198.51.100.4",
        "198.51.100.12",
        "",
        "",
    );
    let r4 = eos_node(
        4,
        "198.51.100.10",
        5,
        "198.51.100.14",
        20,
        "198.51.100.8",
        "198.51.100.12",
        "interface Loopback0\n ip address 192.0.2.4/24\ninterface Loopback1\n ip address 203.0.113.1/24\n ip ospf network point-to-point\n",
        " default-information originate always metric 15 metric-type 1\n network 192.0.2.0/24 area 0\n network 203.0.113.0/24 area 0\n",
    );

    let dp = dataplane_from_devices([
        ("r1", parse_device(Platform::AristaEos, &r1)),
        ("r2", parse_device(Platform::AristaEos, &r2)),
        ("r3", parse_device(Platform::AristaEos, &r3)),
        ("r4", parse_device(Platform::AristaEos, &r4)),
    ]);
    assert!(dp.report().converged);

    let r1_rib = dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    let r1_to_lo0 = r1_rib
        .routes_for_prefix(ip_pfx("192.0.2.4/32"))
        .expect("Loopback0 /32");
    assert!(r1_rib.routes_for_prefix(ip_pfx("192.0.2.0/24")).is_none());
    assert_eq!(
        r1_to_lo0[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "Ethernet2".to_string(),
            address: ip4(198, 51, 100, 6),
        }
    );
    assert!(r1_rib.routes_for_prefix(ip_pfx("203.0.113.0/24")).is_some());

    let r1_def = r1_rib
        .routes_for_prefix(ip_pfx("0.0.0.0/0"))
        .expect("default");
    assert_eq!(r1_def[0].protocol, RouteProtocol::OspfE1);
    assert_eq!(r1_def[0].metric, 55);
}

#[test]
fn bgp_rt_vrf_leaking_with_route_map_and_cross_vrf_traceroute() {
    let pe1 = "\
hostname pe1
vrf definition VRF_A
 rd 65001:1
 route-target export 65001:100
 route-target import 65001:200
 import map ALLOW_B
vrf definition VRF_B
 rd 65001:2
 route-target export 65001:200
 route-target import 65001:100
ip prefix-list PL_B seq 10 permit 198.51.100.0/24 le 30
route-map ALLOW_B permit 10
 match ip address prefix-list PL_B
interface GigabitEthernet0/0
 vrf forwarding VRF_A
 ip address 192.0.2.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 vrf forwarding VRF_B
 ip address 198.51.100.1 255.255.255.252
 no shutdown
interface Loopback20
 vrf forwarding VRF_B
 ip address 203.0.113.1 255.255.255.0
";
    let ce = |name, vrf, ip, gw| {
        format!(
            "\
hostname {name}
vrf definition {vrf}
interface GigabitEthernet0/0
 vrf forwarding {vrf}
 ip address {ip} 255.255.255.252
 no shutdown
ip route vrf {vrf} 0.0.0.0 0.0.0.0 {gw}
"
        )
    };

    let dp = dataplane_from_devices([
        ("pe1", parse_device(Platform::CiscoIos, pe1)),
        (
            "ce_a",
            parse_device(
                Platform::CiscoIos,
                &ce("ce_a", "VRF_A", "192.0.2.2", "192.0.2.1"),
            ),
        ),
        (
            "ce_b",
            parse_device(
                Platform::CiscoIos,
                &ce("ce_b", "VRF_B", "198.51.100.2", "198.51.100.1"),
            ),
        ),
    ]);
    assert!(dp.report().converged);

    let vrf_a_rib = dp.vrf_rib("pe1", "VRF_A").expect("VRF_A rib");
    let b_net = ip_pfx("198.51.100.0/30");
    let leaked = vrf_a_rib
        .routes_for_prefix(b_net)
        .expect("leaked into VRF_A");
    assert_eq!(
        leaked[0].next_hop,
        RibNextHop::NextVrf {
            vrf: "VRF_B".to_string()
        }
    );
    assert!(
        vrf_a_rib
            .routes_for_prefix(ip_pfx("203.0.113.0/24"))
            .is_none()
    );

    assert!(dp.vrf_leak_provenance("pe1").iter().any(|p| {
        p.source_vrf == "VRF_B"
            && p.target_vrf == "VRF_A"
            && p.prefix == b_net
            && p.mechanism
                == VrfLeakMechanism::BgpRouteTarget {
                    route_target: "65001:200".to_string(),
                }
    }));

    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("ce_a", "VRF_A"),
        icmp_flow(Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(198, 51, 100, 2)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let hop_pairs: Vec<(&str, &str)> = traces[0]
        .hops
        .iter()
        .map(|h| (h.node.as_str(), h.vrf.as_str()))
        .collect();
    assert_eq!(
        hop_pairs,
        vec![
            ("ce_a", "VRF_A"),
            ("pe1", "VRF_A"),
            ("pe1", "VRF_B"),
            ("ce_b", "VRF_B")
        ]
    );
}

#[test]
fn junos_rib_groups_cross_vrf_leaking_and_traceroute() {
    let junos_pe = "\
set system host-name pe_junos
set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24
set interfaces ge-0/0/1 unit 0 family inet address 198.51.100.1/24
set interfaces lo0 unit 1 family inet address 203.0.113.1/32
set routing-instances VRF_A instance-type virtual-router
set routing-instances VRF_A interface ge-0/0/0.0
set routing-instances VRF_A interface lo0.1
set routing-instances VRF_B instance-type virtual-router
set routing-instances VRF_B interface ge-0/0/1.0
set policy-options prefix-list PL_192 192.0.2.0/24
set policy-options policy-statement ONLY_192 term t1 from prefix-list PL_192
set policy-options policy-statement ONLY_192 term t1 then accept
set routing-options rib-groups LEAK_A_TO_B export-rib VRF_A.inet.0
set routing-options rib-groups LEAK_A_TO_B import-rib [ VRF_A.inet.0 VRF_B.inet.0 ]
set routing-options rib-groups LEAK_A_TO_B import-policy ONLY_192
";
    let dp = dataplane_from_devices([("pe_junos", parse_device(Platform::JuniperJunos, junos_pe))]);
    assert!(dp.report().converged);

    let vrf_b_rib = dp.vrf_rib("pe_junos", "VRF_B").expect("VRF_B rib");
    let p_192 = ip_pfx("192.0.2.0/24");
    assert_eq!(
        vrf_b_rib.routes_for_prefix(p_192).expect("leaked")[0].next_hop,
        RibNextHop::NextVrf {
            vrf: "VRF_A".to_string()
        }
    );
    assert!(
        vrf_b_rib
            .routes_for_prefix(ip_pfx("203.0.113.1/32"))
            .is_none()
    );

    assert!(dp.vrf_leak_provenance("pe_junos").iter().any(|p| {
        p.source_vrf == "VRF_A"
            && p.target_vrf == "VRF_B"
            && p.prefix == p_192
            && p.mechanism
                == VrfLeakMechanism::RibGroup {
                    rib_group: "LEAK_A_TO_B".to_string(),
                }
    }));

    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("pe_junos", "VRF_B"),
        icmp_flow(Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(192, 0, 2, 1)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let vrfs: Vec<&str> = traces[0].hops.iter().map(|h| h.vrf.as_str()).collect();
    assert_eq!(vrfs, vec!["VRF_B", "VRF_A"]);
}

#[test]
fn ospf_and_vrf_codecs_roundtrip_ios_eos_junos_xr() {
    let ios_raw = "\
hostname r_ios
vrf definition CUST_A
 rd 65001:1
 route-target import 65001:100
 route-target export 65001:100
 import map IMP_A
 export map EXP_A
interface Loopback0
 ip address 192.0.2.1 255.255.255.0
 ip ospf network point-to-point
router ospf 1
 router-id 192.0.2.1
 network 192.0.2.0 0.0.0.255 area 1
 area 1 stub no-summary
 default-information originate always metric 10 metric-type 1
 max-metric router-lsa
 redistribute bgp 65001 subnets metric 25 metric-type 1 route-map BGP_TO_OSPF
";
    let ios_dev = parse_device(Platform::CiscoIos, ios_raw);
    let adv = ios_dev
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "1")
        .expect("ios ospf_advanced");
    assert_eq!(adv.area_types.get(&1), Some(&OspfAreaType::TotallyStubby));
    assert!(adv.max_metric_router_lsa);
    assert_eq!(
        adv.ospf_network_type.get("Loopback0"),
        Some(&OspfNetworkType::PointToPoint)
    );
    let ios_re = parse_device(
        Platform::CiscoIos,
        &render_platform(&ios_dev, Platform::CiscoIos),
    );
    assert_eq!(ios_dev.neutral.vrfs, ios_re.neutral.vrfs);
    assert_eq!(
        ios_dev.neutral.routing.ospf_processes,
        ios_re.neutral.routing.ospf_processes
    );

    let xr_raw = "\
hostname r_xr
vrf CUST_X
 description Customer X
 address-family ipv4 unicast
  import route-target
   65001:10
  export route-target
   65001:20
  import route-policy RP_IN
  export route-policy RP_OUT
";
    let xr_dev = parse_device(Platform::CiscoXr, xr_raw);
    let xr_vrf = xr_dev.neutral.vrfs.get("CUST_X").expect("CUST_X");
    assert!(xr_vrf.import_route_targets.contains("65001:10"));
    assert!(xr_vrf.export_route_targets.contains("65001:20"));
    let xr_re = parse_device(
        Platform::CiscoXr,
        &render_platform(&xr_dev, Platform::CiscoXr),
    );
    assert_eq!(xr_dev.neutral, xr_re.neutral);

    let junos_raw = "\
set system host-name r_junos
set routing-options rib-groups RG1 export-rib inet.0
set routing-options rib-groups RG1 import-rib inet.0
set routing-options rib-groups RG1 import-rib VRF_A.inet.0
set routing-options rib-groups RG1 import-policy POL1
set protocols ospf area 0.0.0.1 stub no-summaries
set protocols ospf area 0.0.0.1 interface ge-0/0/0.0 interface-type p2p
set protocols ospf overload
";
    let junos_dev = parse_device(Platform::JuniperJunos, junos_raw);
    assert!(
        junos_dev
            .vendor_ext
            .as_deref()
            .is_some_and(|e| e.data().rib_groups.contains_key("RG1"))
    );
    let junos_re = parse_device(
        Platform::JuniperJunos,
        &render_platform(&junos_dev, Platform::JuniperJunos),
    );
    assert_eq!(
        junos_dev
            .vendor_ext
            .as_deref()
            .map(|e| &e.data().rib_groups),
        junos_re.vendor_ext.as_deref().map(|e| &e.data().rib_groups)
    );
    assert_eq!(
        junos_dev.neutral.routing.ospf_processes,
        junos_re.neutral.routing.ospf_processes
    );
}

#[test]
fn ospf_vrf_ir_helpers_coverage() {
    let empty_adv = OspfAdvancedConfig::default();
    assert!(empty_adv.is_empty());
    assert_eq!(
        empty_adv.effective_area_type(
            1,
            Some(&OspfArea {
                id: 1,
                stub: true,
                nssa: false
            })
        ),
        OspfAreaType::Stub
    );
    assert_eq!(
        empty_adv.effective_area_type(
            2,
            Some(&OspfArea {
                id: 2,
                stub: false,
                nssa: true
            })
        ),
        OspfAreaType::Nssa
    );
    assert_eq!(empty_adv.effective_area_type(0, None), OspfAreaType::Normal);
    assert_eq!(
        empty_adv.effective_network_type("Loopback0"),
        OspfNetworkType::Loopback
    );
    assert_eq!(
        empty_adv.effective_network_type("GigabitEthernet0/0"),
        OspfNetworkType::Broadcast
    );
    assert_eq!(
        empty_adv.redistribute_route_map(OspfRedistributeSource::Connected),
        None
    );
}

#[test]
fn junos_rib_group_helpers_coverage() {
    for (rib, vrf) in [
        ("inet.0", DEFAULT_VRF),
        ("inet6.0", DEFAULT_VRF),
        ("VRF_A.inet.0", "VRF_A"),
        ("VRF_B.inet6.0", "VRF_B"),
    ] {
        assert_eq!(junos_rib_name_to_vrf(rib), vrf);
    }
    assert_eq!(vrf_to_junos_rib_name(DEFAULT_VRF), "inet.0");
    assert_eq!(vrf_to_junos_rib_name("VRF_A"), "VRF_A.inet.0");
    let empty_rg = RibGroup::default();
    assert_eq!(empty_rg.source_vrf(), None);
    assert_eq!(empty_rg.target_vrfs(), Vec::<&str>::new());
}

#[test]
fn ospf_vrf_codec_variants_ios_eos_xr_junos() {
    let ios_raw = "\
hostname r_ios_var
vrf definition V1
 address-family ipv4
  route-target import 65001:1
  route-target export 65001:2
  route-target both 65001:3
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
 ip ospf network broadcast
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
 ip ospf network loopback
router ospf 1
 router-id 192.0.2.1
 passive-interface default
 no passive-interface default
 network 198.51.100.0 0.0.0.3 area 2
 area 2 nssa no-redistribution no-summary default-information-originate
 default-information originate metric 5 metric-type 2 route-map RM_DEF
 redistribute connected subnets metric 10 metric-type 1 route-map RM_CONN
";
    let ios_dev = parse_device(Platform::CiscoIos, ios_raw);
    let adv = ios_dev
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "1")
        .expect("adv");
    assert!(!adv.is_empty());
    assert_eq!(
        adv.redistribute_route_map(OspfRedistributeSource::Connected),
        Some("RM_CONN")
    );
    assert_ne!(render_platform(&ios_dev, Platform::CiscoIos), "");

    let eos_raw = "\
hostname r_eos_var
vrf instance CUST_E
router bgp 65001
 vrf CUST_E
  route-target import ipv4 65001:10
  route-target export evpn 65001:20
  route-target both 65001:30
router ospf 1
 area 1 stub
 area 2 nssa default-information-originate
";
    let eos_dev = parse_device(Platform::AristaEos, eos_raw);
    let cust_e = eos_dev.neutral.vrfs.get("CUST_E").expect("CUST_E");
    assert!(cust_e.import_route_targets.contains("65001:10"));
    assert!(cust_e.export_route_targets.contains("65001:20"));
    assert!(cust_e.import_route_targets.contains("65001:30"));
    assert!(cust_e.export_route_targets.contains("65001:30"));
    assert_ne!(render_platform(&eos_dev, Platform::AristaEos), "");

    let xr_raw = "\
hostname r_xr_var
vrf CUST_XR
 address-family ipv4 unicast
  import route-target 65001:41
  export route-target 65001:42
";
    let xr_dev = parse_device(Platform::CiscoXr, xr_raw);
    let cust_xr = xr_dev.neutral.vrfs.get("CUST_XR").expect("CUST_XR");
    assert!(cust_xr.import_route_targets.contains("65001:41"));
    assert!(cust_xr.export_route_targets.contains("65001:42"));

    let junos_raw = "\
set system host-name r_junos_var
set routing-instances VRF_J instance-type vrf
set routing-instances VRF_J vrf-target target:65001:9
set routing-instances VRF_J vrf-target import target:65001:10
set routing-instances VRF_J vrf-target export target:65001:11
set routing-options interface-routes rib-group inet RG_J
set protocols ospf area 0.0.0.2 nssa no-summaries
set protocols ospf area 0.0.0.2 nssa default-lsa default-metric 1
set protocols ospf area 0.0.0.2 interface ge-0/0/1.0 interface-type broadcast
";
    let junos_dev = parse_device(Platform::JuniperJunos, junos_raw);
    let vrf_j = junos_dev.neutral.vrfs.get("VRF_J").expect("VRF_J");
    assert!(vrf_j.import_route_targets.contains("65001:9"));
    assert!(vrf_j.import_route_targets.contains("65001:10"));
    assert!(vrf_j.export_route_targets.contains("65001:11"));
    assert_ne!(render_platform(&junos_dev, Platform::JuniperJunos), "");
}

#[test]
fn ospf_nssa_default_originate_and_default_route_map_gating() {
    let r_abr = "\
hostname r_abr
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.252
interface GigabitEthernet0/1
 ip address 198.51.100.5 255.255.255.252
ip prefix-list PL_DEF seq 10 permit 0.0.0.0/0
route-map PERMIT_DEF permit 10
 match ip address prefix-list PL_DEF
router ospf 1
 router-id 192.0.2.1
 network 198.51.100.0 0.0.0.3 area 0
 network 198.51.100.4 0.0.0.3 area 1
 area 1 nssa default-information-originate
 default-information originate always metric 7 route-map PERMIT_DEF
";
    let r_area0 = "\
hostname r_area0
interface GigabitEthernet0/0
 ip address 198.51.100.2 255.255.255.252
router ospf 1
 router-id 192.0.2.2
 network 198.51.100.0 0.0.0.3 area 0
";
    let r_nssa = "\
hostname r_nssa
interface GigabitEthernet0/0
 ip address 198.51.100.6 255.255.255.252
router ospf 1
 router-id 192.0.2.3
 network 198.51.100.4 0.0.0.3 area 1
 area 1 nssa
";

    let dp = dataplane_from_devices([
        ("r_abr", parse_device(Platform::CiscoIos, r_abr)),
        ("r_area0", parse_device(Platform::CiscoIos, r_area0)),
        ("r_nssa", parse_device(Platform::CiscoIos, r_nssa)),
    ]);
    assert!(dp.report().converged);
    let def_pfx = ip_pfx("0.0.0.0/0");

    for (node, expected_metric) in [("r_area0", 7u32), ("r_nssa", 1)] {
        let def = dp
            .vrf_rib(node, DEFAULT_VRF)
            .expect("rib")
            .routes_for_prefix(def_pfx)
            .expect("def");
        assert_eq!(def[0].protocol, RouteProtocol::OspfE2);
        assert_eq!(def[0].metric, expected_metric);
    }
}

// ---------------------------------------------------------------------------
// Upstream Batfish corpus parity tests (require `.cache/batfish-corpus/`)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_edge() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping upstream_batfish_ospf_edge: .cache/batfish-corpus not found");
        return;
    };
    let dir = corpus
        .join("projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-edge/configs");
    let dp = ios_corpus_dp(&dir, &["A1", "A2", "FWL"]);
    assert!(dp.report().converged);

    for node in ["A1", "A2"] {
        let routes = dp
            .vrf_rib(node, DEFAULT_VRF)
            .expect("node rib")
            .routes_for_prefix(ip_pfx("0.0.0.0/0"))
            .expect("default route originated by FWL");
        assert_eq!(routes[0].protocol, RouteProtocol::OspfE2);
        assert_eq!(routes[0].metric, 1);
    }
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_loopback_routes() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping upstream_batfish_ospf_loopback_routes: .cache/batfish-corpus not found"
        );
        return;
    };
    let dir = corpus.join(
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-loopback-routes/configs",
    );
    let dp = ios_corpus_dp(&dir, &["advertiser", "listener"]);
    assert!(dp.report().converged);

    let listener_rib = dp.vrf_rib("listener", DEFAULT_VRF).expect("listener rib");
    assert!(
        listener_rib
            .routes_for_prefix(ip_pfx("192.168.61.4/32"))
            .is_some()
    );
    assert!(
        listener_rib
            .routes_for_prefix(ip_pfx("192.168.61.0/24"))
            .is_none()
    );
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ios_ospf_passive() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!("skipping upstream_batfish_ios_ospf_passive: .cache/batfish-corpus not found");
        return;
    };
    let dir = corpus.join(
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-ospf-passive/configs",
    );
    let p1 = load_ios_config_file(&dir.join("ios-ospf-passive1"));
    let p2 = load_ios_config_file(&dir.join("ios-ospf-passive2"));

    let ospf1 = &p1.neutral.routing.ospf_processes[0];
    let ospf2 = &p2.neutral.routing.ospf_processes[0];
    assert!(ospf1.is_interface_passive("Ethernet1"));
    assert!(!ospf1.is_interface_passive("Ethernet2"));
    assert!(!ospf2.is_interface_passive("Ethernet1"));
    assert!(ospf2.is_interface_passive("Ethernet2"));
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_default_originate() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping upstream_batfish_ospf_default_originate: .cache/batfish-corpus not found"
        );
        return;
    };
    let dir = corpus.join(
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-default-originate/configs",
    );
    let default_pfx = ip_pfx("0.0.0.0/0");

    for (orig, a0_has, nssa_has) in [
        ("originator-always", true, Some(false)),
        ("originator-static-route", true, None),
        ("originator-no-route", false, None),
    ] {
        let dp = ios_corpus_dp(&dir, &["ios-area-0", "ios-area-1-nssa", orig]);
        assert_eq!(
            dp.vrf_rib("ios-area-0", DEFAULT_VRF)
                .expect("rib")
                .routes_for_prefix(default_pfx)
                .is_some(),
            a0_has
        );
        if let Some(expect_nssa) = nssa_has {
            assert_eq!(
                dp.vrf_rib("ios-area-1-nssa", DEFAULT_VRF)
                    .expect("rib")
                    .routes_for_prefix(default_pfx)
                    .is_some(),
                expect_nssa
            );
        }
    }
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_no_redistribution() {
    let Some(corpus) = find_upstream_batfish_corpus() else {
        eprintln!(
            "skipping upstream_batfish_ospf_no_redistribution: .cache/batfish-corpus not found"
        );
        return;
    };
    let dir = corpus.join(
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-no-redistribution/configs",
    );
    let abr_lo = ip_pfx("10.10.10.10/32");

    for (abr, expect_nssa) in [("ios-abr", true), ("ios-abr-no-redistribution", false)] {
        let dp = ios_corpus_dp(&dir, &["ios-area-0", "ios-area-1-nssa", abr]);
        assert!(
            dp.vrf_rib("ios-area-0", DEFAULT_VRF)
                .expect("rib")
                .routes_for_prefix(abr_lo)
                .is_some()
        );
        assert_eq!(
            dp.vrf_rib("ios-area-1-nssa", DEFAULT_VRF)
                .expect("rib")
                .routes_for_prefix(abr_lo)
                .is_some(),
            expect_nssa
        );
    }
}
