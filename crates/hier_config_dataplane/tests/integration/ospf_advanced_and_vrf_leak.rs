//! Integration tests for OSPF advanced semantics (stub/totally-stubby/NSSA/totally-NSSA,
//! E1 vs E2 preference & forwarder-cost tie-breaker, `default-information originate`,
//! `max-metric router-lsa`, `/32` loopback vs `point-to-point`, redistribution route-maps)
//! and cross-VRF route leaking (automatic BGP Route-Target leaking, Junos `rib-groups`,
//! cross-VRF FIB/traceroute resolution), plus `#[ignore]` upstream Batfish corpus tests.

use std::fs;
use std::path::Path;

use hier_config_codecs::ospf_vrf_codecs::{junos_rib_name_to_vrf, vrf_to_junos_rib_name};
use hier_config_core::Platform;
use hier_config_dataplane::{Dataplane, FlowDisposition};
use hier_config_ir::{
    DEFAULT_VRF, NeutralDeviceConfig, OspfAdvancedConfig, OspfArea, OspfAreaType, OspfNetworkType,
    OspfRedistributeSource, RibGroup, VrfLeakMechanism,
};
use hier_config_route_arena::{OSPF_ADMIN_DISTANCE, RibNextHop, RouteProtocol};

use crate::common::{
    assert_neutral_roundtrip, assert_rib_proto, assert_rib_proto_metric, assert_trace_disp,
    corpus_dir, dataplane_from_configs, dataplane_from_devices, icmp_flow_v4 as icmp_flow,
    ios_ospf, ip_pfx, ip4, parse_device, render_platform, rib_has, rib_has_vrf, rib_routes,
    rib_routes_vrf, trace_vrf, v4a,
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

fn ios_dp(nodes: &[(&str, &str)]) -> Dataplane {
    let dp = dataplane_from_configs(Platform::CiscoIos, nodes.iter().copied());
    assert!(dp.report().converged);
    dp
}

#[test]
fn ospf_stub_and_totally_stubby_filtering_and_abr_default_origination() {
    let r_core = ios_ospf(
        "r_core",
        "192.0.2.1",
        "Lo0 192.0.2.1/32@0; Gi0/0 198.51.100.1/30:10@0",
        " redistribute static subnets\nip route 203.0.113.0 255.255.255.0 Null0\n",
    );
    let r_stub = ios_ospf(
        "r_stub",
        "192.0.2.3",
        "Lo0 192.0.2.3/32@1; Gi0/0 198.51.100.6/30:10@1",
        " area 1 stub\n",
    );
    let r_abr_stub = ios_ospf(
        "r_abr",
        "192.0.2.2",
        "Gi0/0 198.51.100.2/30:10@0; Gi0/1 198.51.100.5/30:10@1",
        " area 1 stub\n",
    );
    let dp_stub = ios_dp(&[
        ("r_core", &r_core),
        ("r_abr", &r_abr_stub),
        ("r_stub", &r_stub),
    ]);
    assert!(!rib_has(&dp_stub, "r_stub", "203.0.113.0/24"));
    assert_rib_proto(
        &dp_stub,
        "r_stub",
        "192.0.2.1/32",
        RouteProtocol::OspfInterArea,
    );
    assert_rib_proto(
        &dp_stub,
        "r_stub",
        "0.0.0.0/0",
        RouteProtocol::OspfInterArea,
    );

    let r_abr_ts = r_abr_stub.replace("area 1 stub", "area 1 stub no-summary");
    let dp_ts = ios_dp(&[
        ("r_core", &r_core),
        ("r_abr", &r_abr_ts),
        ("r_stub", &r_stub),
    ]);
    assert!(
        !rib_has(&dp_ts, "r_stub", "203.0.113.0/24") && !rib_has(&dp_ts, "r_stub", "192.0.2.1/32")
    );
    assert_rib_proto(&dp_ts, "r_stub", "0.0.0.0/0", RouteProtocol::OspfInterArea);
    assert_trace_disp(
        &dp_ts,
        "r_stub",
        icmp_flow(v4a(192, 0, 2, 3), v4a(192, 0, 2, 1)),
        FlowDisposition::Accepted,
    );
}

#[test]
fn ospf_nssa_type7_to_type5_translation_totally_nssa_and_no_redistribution() {
    let r_core = ios_ospf(
        "r_core",
        "192.0.2.1",
        "Lo0 192.0.2.1/32@0; Gi0/0 198.51.100.1/30@0",
        " redistribute static subnets\nip route 198.51.100.128 255.255.255.128 Null0\n",
    );
    let r_abr = ios_ospf(
        "r_abr",
        "192.0.2.2",
        "Lo1 192.0.2.2/32; Gi0/0 198.51.100.2/30@0; Gi0/1 198.51.100.5/30@1",
        " area 1 nssa no-redistribution no-summary\n redistribute connected subnets\n",
    );
    let r_nssa = ios_ospf(
        "r_nssa",
        "192.0.2.3",
        "Gi0/0 198.51.100.6/30@1",
        " area 1 nssa\n redistribute static subnets\nip route 203.0.113.0 255.255.255.0 Null0\n",
    );
    let dp = ios_dp(&[("r_core", &r_core), ("r_abr", &r_abr), ("r_nssa", &r_nssa)]);
    assert_rib_proto(&dp, "r_core", "203.0.113.0/24", RouteProtocol::OspfE2);
    assert!(rib_has(&dp, "r_core", "192.0.2.2/32"));
    for absent in ["198.51.100.128/25", "192.0.2.1/32", "192.0.2.2/32"] {
        assert!(!rib_has(&dp, "r_nssa", absent));
    }
    assert_rib_proto(&dp, "r_nssa", "0.0.0.0/0", RouteProtocol::OspfInterArea);
}

#[test]
fn ospf_e1_preferred_over_e2_and_e2_forwarder_cost_tie_breaker() {
    let r1 = ios_ospf(
        "r1",
        "192.0.2.1",
        "Gi0/0 198.51.100.1/30:10@0; Gi0/1 198.51.100.5/30:30@0",
        "",
    );
    let asbr1 = ios_ospf(
        "asbr1",
        "192.0.2.2",
        "Gi0/0 198.51.100.2/30:10@0",
        concat!(
            " redistribute static subnets metric-type 1 route-map RM_STATIC\n",
            "ip prefix-list P_E1 seq 10 permit 203.0.113.0/24\n",
            "ip prefix-list P_E2 seq 10 permit 192.0.2.128/25\n",
            "route-map RM_STATIC permit 10\n match ip address prefix-list P_E1\n set metric 50\n",
            "route-map RM_STATIC permit 20\n match ip address prefix-list P_E2\n set metric 20\n",
            "ip route 203.0.113.0 255.255.255.0 Null0\nip route 192.0.2.128 255.255.255.128 Null0\n",
        ),
    );
    let e2_asbr = |name, rid, ip, cost, metric| {
        ios_ospf(
            name,
            rid,
            &format!("Gi0/0 {ip}/30:{cost}@0"),
            &format!(
                " redistribute static subnets metric {metric} metric-type 2\nip route 203.0.113.0 255.255.255.0 Null0\n"
            ),
        )
    };

    let asbr2_e1 = e2_asbr("asbr2", "192.0.2.3", "198.51.100.6", 30, 5);
    let dp = ios_dp(&[("r1", &r1), ("asbr1", &asbr1), ("asbr2", &asbr2_e1)]);
    let win_e1 = rib_routes(&dp, "r1", "203.0.113.0/24");
    assert_eq!(win_e1.len(), 1);
    assert_eq!(
        (
            win_e1[0].protocol,
            win_e1[0].admin_distance,
            win_e1[0].metric
        ),
        (RouteProtocol::OspfE1, OSPF_ADMIN_DISTANCE, 60)
    );

    let asbr1_e2 = e2_asbr("asbr1", "192.0.2.2", "198.51.100.2", 10, 20);
    let asbr2_e2 = e2_asbr("asbr2", "192.0.2.3", "198.51.100.6", 30, 20);
    let dp_e2 = ios_dp(&[("r1", &r1), ("asbr1", &asbr1_e2), ("asbr2", &asbr2_e2)]);
    let r1_e2 = rib_routes(&dp_e2, "r1", "203.0.113.0/24");
    assert_eq!(
        (r1_e2.len(), r1_e2[0].protocol, r1_e2[0].metric),
        (1, RouteProtocol::OspfE2, 20)
    );
    assert_eq!(
        r1_e2[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/0".to_string(),
            address: ip4(198, 51, 100, 2)
        }
    );
}

#[test]
fn ospf_default_originate_max_metric_and_loopback_network_types() {
    let eos_node = |idx, e1, c1, e2, c2, n1, n2, ex_if, ex_o| {
        format!(
            "hostname r{idx}\n{ex_if}interface Ethernet1\n no switchport\n ip address {e1}/30\n ip ospf cost {c1}\n\
             interface Ethernet2\n no switchport\n ip address {e2}/30\n ip ospf cost {c2}\n\
             router ospf 1\n router-id 192.0.2.{idx}\n{ex_o} network {n1}/30 area 0\n network {n2}/30 area 0\n"
        )
    };
    let r4_if = "interface Loopback0\n ip address 192.0.2.4/24\ninterface Loopback1\n ip address 203.0.113.1/24\n ip ospf network point-to-point\n";
    let r4_o = " default-information originate always metric 15 metric-type 1\n network 192.0.2.0/24 area 0\n network 203.0.113.0/24 area 0\n";
    let cfgs = [
        (
            "r1",
            eos_node(
                1,
                "198.51.100.1",
                5,
                "198.51.100.5",
                20,
                "198.51.100.0",
                "198.51.100.4",
                "",
                "",
            ),
        ),
        (
            "r2",
            eos_node(
                2,
                "198.51.100.2",
                5,
                "198.51.100.9",
                5,
                "198.51.100.0",
                "198.51.100.8",
                "",
                " max-metric router-lsa\n",
            ),
        ),
        (
            "r3",
            eos_node(
                3,
                "198.51.100.6",
                20,
                "198.51.100.13",
                20,
                "198.51.100.4",
                "198.51.100.12",
                "",
                "",
            ),
        ),
        (
            "r4",
            eos_node(
                4,
                "198.51.100.10",
                5,
                "198.51.100.14",
                20,
                "198.51.100.8",
                "198.51.100.12",
                r4_if,
                r4_o,
            ),
        ),
    ];
    let dp = dataplane_from_configs(
        Platform::AristaEos,
        cfgs.iter().map(|(n, c)| (*n, c.as_str())),
    );
    assert!(dp.report().converged);

    let r1_to_lo0 = rib_routes(&dp, "r1", "192.0.2.4/32");
    assert!(!rib_has(&dp, "r1", "192.0.2.0/24"));
    assert_eq!(
        r1_to_lo0[0].next_hop,
        RibNextHop::InterfaceAndIp {
            interface: "Ethernet2".to_string(),
            address: ip4(198, 51, 100, 6),
        }
    );
    assert!(rib_has(&dp, "r1", "203.0.113.0/24"));

    assert_rib_proto_metric(&dp, "r1", "0.0.0.0/0", RouteProtocol::OspfE1, 55);
}

#[test]
fn bgp_rt_vrf_leaking_with_route_map_and_cross_vrf_traceroute() {
    let pe1 = "hostname pe1\nvrf definition VRF_A\n rd 65001:1\n route-target export 65001:100\n route-target import 65001:200\n import map ALLOW_B\n\
        vrf definition VRF_B\n rd 65001:2\n route-target export 65001:200\n route-target import 65001:100\n\
        ip prefix-list PL_B seq 10 permit 198.51.100.0/24 le 30\nroute-map ALLOW_B permit 10\n match ip address prefix-list PL_B\n\
        interface GigabitEthernet0/0\n vrf forwarding VRF_A\n ip address 192.0.2.1 255.255.255.252\n no shutdown\n\
        interface GigabitEthernet0/1\n vrf forwarding VRF_B\n ip address 198.51.100.1 255.255.255.252\n no shutdown\n\
        interface Loopback20\n vrf forwarding VRF_B\n ip address 203.0.113.1 255.255.255.0\n";
    let ce = |name, vrf, ip, gw| {
        format!(
            "hostname {name}\nvrf definition {vrf}\ninterface GigabitEthernet0/0\n vrf forwarding {vrf}\n\
             \x20ip address {ip} 255.255.255.252\n no shutdown\nip route vrf {vrf} 0.0.0.0 0.0.0.0 {gw}\n"
        )
    };

    let ce_a = ce("ce_a", "VRF_A", "192.0.2.2", "192.0.2.1");
    let ce_b = ce("ce_b", "VRF_B", "198.51.100.2", "198.51.100.1");
    let dp = dataplane_from_configs(
        Platform::CiscoIos,
        [
            ("pe1", pe1),
            ("ce_a", ce_a.as_str()),
            ("ce_b", ce_b.as_str()),
        ],
    );
    assert!(dp.report().converged);

    assert_eq!(
        rib_routes_vrf(&dp, "pe1", "VRF_A", "198.51.100.0/30")[0].next_hop,
        RibNextHop::NextVrf {
            vrf: "VRF_B".to_string()
        }
    );
    assert!(!rib_has_vrf(&dp, "pe1", "VRF_A", "203.0.113.0/24"));

    assert!(dp.vrf_leak_provenance("pe1").iter().any(|p| {
        p.source_vrf == "VRF_B"
            && p.target_vrf == "VRF_A"
            && p.prefix == ip_pfx("198.51.100.0/30")
            && p.mechanism
                == VrfLeakMechanism::BgpRouteTarget {
                    route_target: "65001:200".to_string(),
                }
    }));

    let traces = trace_vrf(
        &dp,
        "ce_a",
        "VRF_A",
        icmp_flow(v4a(192, 0, 2, 2), v4a(198, 51, 100, 2)),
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
    let junos_pe = format!(
        "set system host-name pe_junos\n{}{}{}{}{}",
        crate::common::junos_set(
            "interfaces",
            "ge-0/0/0 unit 0 family inet address 192.0.2.1/24; ge-0/0/1 unit 0 family inet address 198.51.100.1/24; lo0 unit 1 family inet address 203.0.113.1/32"
        ),
        crate::common::junos_set(
            "routing-instances",
            "VRF_A instance-type virtual-router; VRF_A interface ge-0/0/0.0; VRF_A interface lo0.1; VRF_B instance-type virtual-router; VRF_B interface ge-0/0/1.0"
        ),
        "set policy-options prefix-list PL_192 192.0.2.0/24\n",
        crate::common::junos_set(
            "policy-options policy-statement ONLY_192 term t1",
            "from prefix-list PL_192; then accept"
        ),
        crate::common::junos_set(
            "routing-options rib-groups LEAK_A_TO_B",
            "export-rib VRF_A.inet.0; import-rib [ VRF_A.inet.0 VRF_B.inet.0 ]; import-policy ONLY_192"
        ),
    );
    let dp = dataplane_from_configs(Platform::JuniperJunos, [("pe_junos", junos_pe.as_str())]);
    assert!(dp.report().converged);

    assert_eq!(
        rib_routes_vrf(&dp, "pe_junos", "VRF_B", "192.0.2.0/24")[0].next_hop,
        RibNextHop::NextVrf {
            vrf: "VRF_A".to_string()
        }
    );
    assert!(!rib_has_vrf(&dp, "pe_junos", "VRF_B", "203.0.113.1/32"));

    assert!(dp.vrf_leak_provenance("pe_junos").iter().any(|p| {
        p.source_vrf == "VRF_A"
            && p.target_vrf == "VRF_B"
            && p.prefix == ip_pfx("192.0.2.0/24")
            && p.mechanism
                == VrfLeakMechanism::RibGroup {
                    rib_group: "LEAK_A_TO_B".to_string(),
                }
    }));

    let traces = trace_vrf(
        &dp,
        "pe_junos",
        "VRF_B",
        icmp_flow(v4a(198, 51, 100, 1), v4a(192, 0, 2, 1)),
    );
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    let vrfs: Vec<&str> = traces[0].hops.iter().map(|h| h.vrf.as_str()).collect();
    assert_eq!(vrfs, vec!["VRF_B", "VRF_A"]);
}

#[test]
fn ospf_and_vrf_codecs_roundtrip_ios_eos_junos_xr() {
    let ios_raw = "hostname r_ios\nvrf definition CUST_A\n rd 65001:1\n route-target import 65001:100\n route-target export 65001:100\n import map IMP_A\n export map EXP_A\n\
        interface Loopback0\n ip address 192.0.2.1 255.255.255.0\n ip ospf network point-to-point\n\
        router ospf 1\n router-id 192.0.2.1\n network 192.0.2.0 0.0.0.255 area 1\n area 1 stub no-summary\n\
        \x20default-information originate always metric 10 metric-type 1\n max-metric router-lsa\n\
        \x20redistribute bgp 65001 subnets metric 25 metric-type 1 route-map BGP_TO_OSPF\n";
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

    let xr_raw = "hostname r_xr\nvrf CUST_X\n description Customer X\n address-family ipv4 unicast\n  import route-target\n   65001:10\n  export route-target\n   65001:20\n  import route-policy RP_IN\n  export route-policy RP_OUT\n";
    let xr_dev = parse_device(Platform::CiscoXr, xr_raw);
    let xr_vrf = &xr_dev.neutral.vrfs["CUST_X"];
    assert!(
        xr_vrf.import_route_targets.contains("65001:10")
            && xr_vrf.export_route_targets.contains("65001:20")
    );
    assert_neutral_roundtrip(&xr_dev, Platform::CiscoXr);

    let junos_raw = "set system host-name r_junos\nset routing-options rib-groups RG1 export-rib inet.0\n\
        set routing-options rib-groups RG1 import-rib inet.0\nset routing-options rib-groups RG1 import-rib VRF_A.inet.0\n\
        set routing-options rib-groups RG1 import-policy POL1\nset protocols ospf area 0.0.0.1 stub no-summaries\n\
        set protocols ospf area 0.0.0.1 interface ge-0/0/0.0 interface-type p2p\nset protocols ospf overload\n";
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
    let ios_raw = "hostname r_ios_var\nvrf definition V1\n address-family ipv4\n  route-target import 65001:1\n  route-target export 65001:2\n  route-target both 65001:3\n\
        interface GigabitEthernet0/0\n ip address 198.51.100.1 255.255.255.252\n ip ospf network broadcast\n\
        interface Loopback0\n ip address 192.0.2.1 255.255.255.255\n ip ospf network loopback\n\
        router ospf 1\n router-id 192.0.2.1\n passive-interface default\n no passive-interface default\n\
        \x20network 198.51.100.0 0.0.0.3 area 2\n area 2 nssa no-redistribution no-summary default-information-originate\n\
        \x20default-information originate metric 5 metric-type 2 route-map RM_DEF\n\
        \x20redistribute connected subnets metric 10 metric-type 1 route-map RM_CONN\n";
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

    let eos_raw = "hostname r_eos_var\nvrf instance CUST_E\nrouter bgp 65001\n vrf CUST_E\n  route-target import ipv4 65001:10\n  route-target export evpn 65001:20\n  route-target both 65001:30\nrouter ospf 1\n area 1 stub\n area 2 nssa default-information-originate\n";
    let eos_dev = parse_device(Platform::AristaEos, eos_raw);
    let cust_e = &eos_dev.neutral.vrfs["CUST_E"];
    assert!(
        cust_e.import_route_targets.contains("65001:10")
            && cust_e.import_route_targets.contains("65001:30")
    );
    assert!(
        cust_e.export_route_targets.contains("65001:20")
            && cust_e.export_route_targets.contains("65001:30")
    );
    assert_ne!(render_platform(&eos_dev, Platform::AristaEos), "");

    let xr_raw = "hostname r_xr_var\nvrf CUST_XR\n address-family ipv4 unicast\n  import route-target 65001:41\n  export route-target 65001:42\n";
    let xr_dev = parse_device(Platform::CiscoXr, xr_raw);
    let cust_xr = &xr_dev.neutral.vrfs["CUST_XR"];
    assert!(
        cust_xr.import_route_targets.contains("65001:41")
            && cust_xr.export_route_targets.contains("65001:42")
    );

    let junos_raw = "set system host-name r_junos_var\nset routing-instances VRF_J instance-type vrf\n\
        set routing-instances VRF_J vrf-target target:65001:9\nset routing-instances VRF_J vrf-target import target:65001:10\n\
        set routing-instances VRF_J vrf-target export target:65001:11\nset routing-options interface-routes rib-group inet RG_J\n\
        set protocols ospf area 0.0.0.2 nssa no-summaries\nset protocols ospf area 0.0.0.2 nssa default-lsa default-metric 1\n\
        set protocols ospf area 0.0.0.2 interface ge-0/0/1.0 interface-type broadcast\n";
    let junos_dev = parse_device(Platform::JuniperJunos, junos_raw);
    let vrf_j = &junos_dev.neutral.vrfs["VRF_J"];
    assert!(
        vrf_j.import_route_targets.contains("65001:9")
            && vrf_j.import_route_targets.contains("65001:10")
    );
    assert!(vrf_j.export_route_targets.contains("65001:11"));
    assert_ne!(render_platform(&junos_dev, Platform::JuniperJunos), "");
}

#[test]
fn ospf_nssa_default_originate_and_default_route_map_gating() {
    let r_abr = ios_ospf(
        "r_abr",
        "192.0.2.1",
        "Gi0/0 198.51.100.1/30@0; Gi0/1 198.51.100.5/30@1",
        concat!(
            " area 1 nssa default-information-originate\n",
            " default-information originate always metric 7 route-map PERMIT_DEF\n",
            "ip prefix-list PL_DEF seq 10 permit 0.0.0.0/0\n",
            "route-map PERMIT_DEF permit 10\n match ip address prefix-list PL_DEF\n",
        ),
    );
    let r_area0 = ios_ospf("r_area0", "192.0.2.2", "Gi0/0 198.51.100.2/30@0", "");
    let r_nssa = ios_ospf(
        "r_nssa",
        "192.0.2.3",
        "Gi0/0 198.51.100.6/30@1",
        " area 1 nssa\n",
    );
    let dp = ios_dp(&[
        ("r_abr", &r_abr),
        ("r_area0", &r_area0),
        ("r_nssa", &r_nssa),
    ]);
    for (node, expected_metric) in [("r_area0", 7u32), ("r_nssa", 1)] {
        assert_rib_proto_metric(
            &dp,
            node,
            "0.0.0.0/0",
            RouteProtocol::OspfE2,
            expected_metric,
        );
    }
}

// Upstream Batfish corpus parity tests (require `.cache/batfish-corpus/`)

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_edge() {
    let Some(dir) = corpus_dir(
        "upstream_batfish_ospf_edge",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-edge/configs",
    ) else {
        return;
    };
    let dp = ios_corpus_dp(&dir, &["A1", "A2", "FWL"]);
    assert!(dp.report().converged);
    for node in ["A1", "A2"] {
        assert_rib_proto_metric(&dp, node, "0.0.0.0/0", RouteProtocol::OspfE2, 1);
    }
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_loopback_routes() {
    let Some(dir) = corpus_dir(
        "upstream_batfish_ospf_loopback_routes",
        "projects/batfish/src/test/resources/org/batfish/dataplane/ibdp/ospf-loopback-routes/configs",
    ) else {
        return;
    };
    let dp = ios_corpus_dp(&dir, &["advertiser", "listener"]);
    assert!(dp.report().converged);
    assert!(rib_has(&dp, "listener", "192.168.61.4/32"));
    assert!(!rib_has(&dp, "listener", "192.168.61.0/24"));
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ios_ospf_passive() {
    let Some(dir) = corpus_dir(
        "upstream_batfish_ios_ospf_passive",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ios-ospf-passive/configs",
    ) else {
        return;
    };
    let p1 = load_ios_config_file(&dir.join("ios-ospf-passive1"));
    let p2 = load_ios_config_file(&dir.join("ios-ospf-passive2"));
    let (ospf1, ospf2) = (
        &p1.neutral.routing.ospf_processes[0],
        &p2.neutral.routing.ospf_processes[0],
    );
    assert!(ospf1.is_interface_passive("Ethernet1") && !ospf1.is_interface_passive("Ethernet2"));
    assert!(!ospf2.is_interface_passive("Ethernet1") && ospf2.is_interface_passive("Ethernet2"));
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_default_originate() {
    let Some(dir) = corpus_dir(
        "upstream_batfish_ospf_default_originate",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-default-originate/configs",
    ) else {
        return;
    };
    for (orig, a0_has, nssa_has) in [
        ("originator-always", true, Some(false)),
        ("originator-static-route", true, None),
        ("originator-no-route", false, None),
    ] {
        let dp = ios_corpus_dp(&dir, &["ios-area-0", "ios-area-1-nssa", orig]);
        assert_eq!(rib_has(&dp, "ios-area-0", "0.0.0.0/0"), a0_has);
        if let Some(expect_nssa) = nssa_has {
            assert_eq!(rib_has(&dp, "ios-area-1-nssa", "0.0.0.0/0"), expect_nssa);
        }
    }
}

#[test]
#[ignore = "requires upstream Batfish corpus in .cache/batfish-corpus/"]
fn upstream_batfish_ospf_no_redistribution() {
    let Some(dir) = corpus_dir(
        "upstream_batfish_ospf_no_redistribution",
        "projects/batfish/src/test/resources/org/batfish/grammar/cisco/testrigs/ospf-no-redistribution/configs",
    ) else {
        return;
    };
    for (abr, expect_nssa) in [("ios-abr", true), ("ios-abr-no-redistribution", false)] {
        let dp = ios_corpus_dp(&dir, &["ios-area-0", "ios-area-1-nssa", abr]);
        assert!(rib_has(&dp, "ios-area-0", "10.10.10.10/32"));
        assert_eq!(
            rib_has(&dp, "ios-area-1-nssa", "10.10.10.10/32"),
            expect_nssa
        );
    }
}
