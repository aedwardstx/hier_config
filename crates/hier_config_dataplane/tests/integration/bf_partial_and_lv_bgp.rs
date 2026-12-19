//! End-to-end integration tests for Wave 1:
//! - Part A (8 `batfish/batfish` issues): `#7001`, `#1238`, `#10488`, `#10576`,
//!   `#6338`, `#6765`, `#2926`, `#6398`.
//! - Part B (19 `batfish/lab-validation` BGP issues): `LV#265`, `LV#264`, `LV#263`,
//!   `LV#189`, `LV#188`, `LV#185`, `LV#184`, `LV#183`, `LV#129`, `LV#116`, `LV#44`,
//!   `LV#152`, `LV#7`, `LV#6`, `LV#141`, `LV#50`, `LV#47`, `LV#21`, `LV#19`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{
    emit_palo_alto_set, lower_tree_with_opts, parse_frr_cumulus_sonic_config,
    parse_palo_alto_config,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    BddArena, BgpOrigin, BgpRouteConstraints, FactoredReachabilityEngine, FddArena,
    FlowDisposition, HeaderSpace, LOCAL_BGP_WEIGHT, RouteArena, StartLocation,
    SymbolicReachabilityEngine, TcpFlags,
};
use hier_config_ir::{
    BgpAggregator, DEFAULT_VRF, LoweringMode, LoweringOptions, NeutralConfig, NeutralDeviceConfig,
    NeutralVrf, RoutePolicyAction, StructureId, StructureKind, VxlanVniConfig,
};

use crate::common::{
    assert_trace_hops, bgp_has, bgp_route, dataplane_from_devices, flow_with, from_model, ip4,
    junos_set, lower_and_roundtrip, make_iface, model_with_ifaces, permit_rp, static_ip, v4a,
};

fn junos_node(host: &str, rid: &str, asn: u32, ge0: &str, body: &str) -> NeutralDeviceConfig {
    let raw = format!(
        "\
set system host-name {host}
set routing-options router-id {rid}
set routing-options autonomous-system {asn}
set interfaces ge-0/0/0 unit 0 family inet address {ge0}
{body}"
    );
    lower_and_roundtrip(Platform::JuniperJunos, &raw)
}

fn junos_r1(body: &str) -> NeutralDeviceConfig {
    junos_node("r1", "192.0.2.1", 65001, "10.0.12.1/30", body)
}

fn junos_r1_ebgp(export: &str, body: &str) -> NeutralDeviceConfig {
    junos_r1(&format!(
        "{body}\
set protocols bgp group EBGP type external
set protocols bgp group EBGP export {export}
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
"
    ))
}

fn junos_r2() -> NeutralDeviceConfig {
    make_junos_peer("r2", "10.0.12.2/30", "10.0.12.1", 65002, 65001)
}

fn make_junos_peer(
    hostname: &str,
    iface_cidr: &str,
    peer_ip: &str,
    local_as: u32,
    peer_as: u32,
) -> NeutralDeviceConfig {
    junos_node(
        hostname,
        "192.0.2.250",
        local_as,
        iface_cidr,
        &format!(
            "\
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor {peer_ip} peer-as {peer_as}
"
        ),
    )
}

fn frr_peer(spec: &str, lo_net: Option<(&str, &str)>) -> NeutralDeviceConfig {
    let p: Vec<&str> = spec.split_whitespace().collect();
    let (cidr, rest) = p[3].split_once("->").expect("cidr->peer@as");
    let (peer, pas) = rest.split_once('@').expect("peer@as");
    let (lo_if, af) = lo_net.map_or((String::new(), String::new()), |(lo, net)| {
        (
            format!("interface lo\n ip address {lo}\n"),
            format!(" address-family ipv4 unicast\n  network {net}\n exit-address-family\n"),
        )
    });
    let raw = format!(
        "hostname {}\ninterface eth0\n ip address {cidr}\n{lo_if}\
         router bgp {}\n bgp router-id {}\n neighbor {peer} remote-as {pas}\n{af}",
        p[0], p[1], p[2]
    );
    from_model(parse_frr_cumulus_sonic_config(&raw))
}

fn ios_bgp_rt(spec: &str, extra: &str) -> NeutralDeviceConfig {
    let p: Vec<&str> = spec.split_whitespace().collect();
    let (g0, rest) = p[3].split_once("->").expect("g0->peer@as");
    let (peer, pas) = rest.split_once('@').expect("peer@as");
    let raw = format!(
        "hostname {}\ninterface GigabitEthernet0/0\n ip address {g0} 255.255.255.252\n\
         router bgp {}\n bgp router-id {}\n neighbor {peer} remote-as {pas}\n{extra}",
        p[0], p[1], p[2]
    );
    lower_and_roundtrip(Platform::CiscoIos, &raw)
}

fn configure_l3_vtep(cfg: &mut NeutralConfig, rd: &str, remote_lo: &str, nh: Ipv4Addr) {
    cfg.vrfs.insert(
        DEFAULT_VRF.to_string(),
        NeutralVrf {
            name: DEFAULT_VRF.to_string(),
            route_distinguisher: Some(rd.to_string()),
            import_route_targets: BTreeSet::from(["65001:50001".to_string()]),
            export_route_targets: BTreeSet::from(["65001:50001".to_string()]),
            ..NeutralVrf::default()
        },
    );
    let mut vni = VxlanVniConfig::l3(50001, DEFAULT_VRF);
    vni.source_interface = Some("lo0.0".to_string());
    vni.import_rts.insert("65001:50001".to_string());
    vni.export_rts.insert("65001:50001".to_string());
    cfg.overlays_mut().vxlan_vnis.insert(50001, vni);
    cfg.routing
        .static_routes
        .push(static_ip(DEFAULT_VRF, remote_lo, nh));
}

// Part A.1 — #7001: Junos `static route ... as-path`

#[test]
fn bf_7001_junos_static_route_as_path_export_and_redistribution() {
    let r1 = junos_r1_ebgp(
        "EXP_STATIC",
        &format!(
            "{}{}{}{}",
            "set interfaces ge-0/0/1 unit 0 family inet address 10.0.13.1/30\n",
            junos_set(
                "routing-options static route",
                "198.51.100.0/24 next-hop 10.0.13.2; 198.51.100.0/24 as-path path \"65100 65200\"; 203.0.113.0/24 next-hop 10.0.13.2; 203.0.113.0/24 as-path path \"65999\""
            ),
            "set policy-options as-path AP_65100 \"65100 .*\"\n",
            junos_set(
                "policy-options policy-statement EXP_STATIC",
                "term T1 from protocol static; term T1 from as-path AP_65100; term T1 then accept; term T2 then reject"
            ),
        ),
    );
    let r3 = from_model(model_with_ifaces("r3", &[("eth0", "10.0.13.2/30")]));
    let dp = dataplane_from_devices([("r1", r1.clone()), ("r2", junos_r2()), ("r3", r3.clone())]);

    assert_eq!(
        bgp_route(&dp, "r2", "198.51.100.0/24").as_path,
        vec![65001, 65100, 65200]
    );
    assert!(
        !bgp_has(&dp, "r2", "203.0.113.0/24"),
        "static route with non-matching AS-path 65999 must be rejected by EXP_STATIC"
    );

    // Also verify `redistribute_static` into BGP preserves `StaticRoute::as_path`.
    let mut r_redist = r1;
    r_redist.neutral.routing.bgp_processes[0].redistribute_static = true;
    let dp2 = dataplane_from_devices([("r1", r_redist), ("r3", r3)]);
    assert_eq!(
        bgp_route(&dp2, "r1", "198.51.100.0/24").as_path,
        vec![65100, 65200]
    );
}

// Part A.2 — #1238: Junos `aggregate route ... as-path aggregator <asn> <ip>`

#[test]
fn bf_1238_junos_aggregate_route_aggregator_and_attribute_policy() {
    let r1 = junos_r1_ebgp(
        "EXP_AGG",
        &format!(
            "{}{}{}{}",
            "set interfaces lo0 unit 0 family inet address 10.20.1.1/24\nset policy-options community C_AGG members 65001:999\n",
            junos_set(
                "policy-options policy-statement AGG_POL term T1 then",
                "community add C_AGG; local-preference 220; accept"
            ),
            junos_set(
                "routing-options aggregate route 10.20.0.0/16",
                "policy AGG_POL; as-path aggregator 65001 192.0.2.1"
            ),
            junos_set(
                "policy-options policy-statement EXP_AGG",
                "term T1 from protocol aggregate; term T1 then accept; term T2 then reject"
            ),
        ),
    );
    let dp = dataplane_from_devices([("r1", r1), ("r2", junos_r2())]);

    let expected_agg = BgpAggregator {
        asn: 65001,
        router_id: v4a(192, 0, 2, 1),
    };
    let r1_agg = bgp_route(&dp, "r1", "10.20.0.0/16");
    assert_eq!(r1_agg.aggregator, Some(expected_agg));
    assert_eq!(r1_agg.local_preference, 220);
    assert!(r1_agg.communities.contains("65001:999"));

    let r2_agg = bgp_route(&dp, "r2", "10.20.0.0/16");
    assert_eq!(r2_agg.aggregator, Some(expected_agg));
    assert!(r2_agg.communities.contains("65001:999"));
}

// Part A.3 — #10488: Junos route `color` & `color2`

#[test]
fn bf_10488_junos_route_color_and_color2_match_set_and_propagation() {
    let r1 = junos_r1(&format!(
        "{}{}{}{}{}",
        "set interfaces ge-0/0/1 unit 0 family inet address 10.0.13.1/30\n",
        junos_set(
            "routing-options static route",
            "198.51.100.0/24 next-hop 10.0.13.2; 198.51.100.0/24 color 100; 198.51.100.0/24 color2 200; 203.0.113.0/24 next-hop 10.0.13.2; 203.0.113.0/24 color 999"
        ),
        junos_set(
            "policy-options policy-statement MUTATE_COLOR term T1",
            "from protocol static; from color 100; from color2 200; then color 300; then color2 400"
        ),
        junos_set(
            "policy-options policy-statement EXP_COLOR",
            "term T1 from color 300; term T1 from color2 400; term T1 then accept; term T2 then reject"
        ),
        junos_set(
            "protocols bgp group EBGP",
            "type external; export MUTATE_COLOR; export EXP_COLOR; neighbor 10.0.12.2 peer-as 65002"
        ),
    ));
    let r2 = junos_node(
        "r2",
        "192.0.2.2",
        65002,
        "10.0.12.2/30",
        &format!(
            "{}{}",
            junos_set(
                "policy-options policy-statement IMP_COLOR",
                "term REJECT_WIRE_LEAK from color 300; term REJECT_WIRE_LEAK then reject; term T1 then color 500; term T1 then color2 600; term T1 then local-preference 250; term T1 then accept"
            ),
            junos_set(
                "protocols bgp group EBGP",
                "type external; import IMP_COLOR; neighbor 10.0.12.1 peer-as 65001"
            ),
        ),
    );
    let dp = dataplane_from_devices([
        ("r1", r1),
        ("r2", r2),
        (
            "r3",
            from_model(model_with_ifaces("r3", &[("eth0", "10.0.13.2/30")])),
        ),
    ]);

    let route = bgp_route(&dp, "r2", "198.51.100.0/24");
    assert_eq!(route.color, Some(500));
    assert_eq!(route.color2, Some(600));
    assert_eq!(route.local_preference, 250);
    assert!(!bgp_has(&dp, "r2", "203.0.113.0/24"));
}

// Part A.4 — #10576: Junos `then default-action accept|reject` & `from policy`

#[test]
fn bf_10576_junos_default_action_and_subroutine_from_policy() {
    let r1 = junos_r1(&format!(
        "{}{}{}{}{}{}",
        junos_set(
            "interfaces lo0 unit 0 family inet address",
            "10.88.0.1/24; 10.99.0.1/24; 10.77.0.1/24"
        ),
        junos_set(
            "policy-options prefix-list",
            "PL_88 10.88.0.0/24; PL_99 10.99.0.0/24; PL_77 10.77.0.0/24"
        ),
        junos_set(
            "policy-options policy-statement SUB_CHECK",
            "term S1 from prefix-list PL_88; term S1 then accept; term S2 from prefix-list PL_99; term S2 then reject; then reject"
        ),
        junos_set(
            "policy-options policy-statement OUTER_1",
            "term O1 from protocol [ direct bgp ]; term O1 from policy SUB_CHECK; term O1 then metric 111; term O1 then accept; term O2 from protocol [ direct bgp ]; term O2 from prefix-list PL_99; term O2 then metric 222; term O2 then default-action accept"
        ),
        junos_set(
            "policy-options policy-statement OUTER_2 term P1",
            "from prefix-list PL_77; then default-action reject"
        ),
        junos_set(
            "protocols bgp group EBGP",
            "type external; export OUTER_1; export OUTER_2; neighbor 10.0.12.2 peer-as 65002"
        ),
    ));
    let dp = dataplane_from_devices([("r1", r1.clone()), ("r2", junos_r2())]);

    assert_eq!(bgp_route(&dp, "r2", "10.88.0.0/24").med, 111);
    assert_eq!(bgp_route(&dp, "r2", "10.99.0.0/24").med, 222);
    assert!(!bgp_has(&dp, "r2", "10.77.0.0/24"));

    let witness = permit_rp(&r1.neutral, "OUTER_1", &BgpRouteConstraints::new(), None)
        .expect("Minesweeper must find permitted witness for OUTER_1");
    assert_eq!(witness.action, RoutePolicyAction::Permit);
}

// Part A.5 — #6338: Cisco IOS / EOS / NX-OS signed `set metric +/-<val>`

#[test]
fn bf_6338_signed_set_metric_delta_ios_eos_nxos_and_minesweeper() {
    let r1 = ios_bgp_rt(
        "r1 65001 192.0.2.1 10.0.12.1->10.0.12.2@65002",
        concat!(
            " network 198.51.100.0 mask 255.255.255.0\n neighbor 10.0.12.2 route-map RM_OUT out\n",
            "interface Loopback0\n ip address 198.51.100.1 255.255.255.0\n",
            "ip prefix-list PL_100 seq 10 permit 198.51.100.0/24\n",
            "route-map RM_OUT permit 10\n match ip address prefix-list PL_100\n set metric +50\n",
        ),
    );
    let nxos_r2 = "hostname r2\ninterface Ethernet1/1\n no switchport\n ip address 10.0.12.2/30\n\
        ip prefix-list PL_100 seq 10 permit 198.51.100.0/24\n\
        route-map RM_IN permit 10\n match ip address prefix-list PL_100\n set metric -15\n\
        router bgp 65002\n router-id 192.0.2.2\n neighbor 10.0.12.1\n  remote-as 65001\n  address-family ipv4 unicast\n   route-map RM_IN in\n";
    let eos_sample = "hostname eos-check\nroute-map RM_EOS permit 10\n set metric +100\nroute-map RM_EOS permit 20\n set metric -40\n";
    let r2 = lower_and_roundtrip(Platform::CiscoNxos, nxos_r2);
    let _eos = lower_and_roundtrip(Platform::AristaEos, eos_sample);

    let dp = dataplane_from_devices([("r1", r1.clone()), ("r2", r2)]);

    // Originated MED 0 -> RM_OUT (+50) = 50 -> RM_IN (-15) = 35.
    assert_eq!(bgp_route(&dp, "r2", "198.51.100.0/24").med, 35);

    let out_c = BgpRouteConstraints::new().with_med(150..=150);
    let witness = permit_rp(
        &r1.neutral,
        "RM_OUT",
        &BgpRouteConstraints::new(),
        Some(&out_c),
    )
    .expect("witness for +50 MED");
    assert_eq!(witness.input_route.med, 100);
    assert_eq!(witness.output_route.expect("out").med, 150);
}

// Part A.6 — #6765: Junos `policy-options condition ... if-route-exists`

#[test]
fn bf_6765_junos_condition_if_route_exists_and_from_condition() {
    let build_r1 = |include_trigger_route: bool| {
        let trigger = if include_trigger_route {
            "set interfaces lo0 unit 0 family inet address 192.0.2.99/32\n"
        } else {
            ""
        };
        let cfg = format!(
            "set system host-name r1\nset routing-options router-id 192.0.2.1\n\
             set routing-options autonomous-system 65001\n\
             set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30\n\
             set interfaces lo0 unit 0 family inet address 203.0.113.1/24\n{trigger}\
             set policy-options prefix-list PL_ADV 203.0.113.0/24\n\
             set policy-options condition HAS_TRIGGER if-route-exists address-family inet 192.0.2.99/32 table inet.0\n\
             set policy-options policy-statement COND_EXP term T1 from protocol direct\n\
             set policy-options policy-statement COND_EXP term T1 from prefix-list PL_ADV\n\
             set policy-options policy-statement COND_EXP term T1 from condition HAS_TRIGGER\n\
             set policy-options policy-statement COND_EXP term T1 then accept\n\
             set policy-options policy-statement COND_EXP term T2 then reject\n\
             set protocols bgp group EBGP type external\n\
             set protocols bgp group EBGP export COND_EXP\n\
             set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002\n"
        );
        let dev = lower_and_roundtrip(Platform::JuniperJunos, &cfg);
        let tree = Tree::from_str(Platform::JuniperJunos, &cfg).expect("parse");
        let active_dev = lower_tree_with_opts(
            &tree,
            LoweringOptions {
                mode: LoweringMode::ActiveOnly,
                ..LoweringOptions::default()
            },
        )
        .expect("active_only lower");
        assert!(
            active_dev
                .neutral
                .policy
                .route_conditions
                .contains_key("HAS_TRIGGER")
        );
        assert!(
            active_dev
                .neutral
                .compute_active_structure_closure()
                .contains(&StructureId::new(
                    StructureKind::RouteCondition,
                    "HAS_TRIGGER"
                ))
        );
        dev
    };

    let r2 = junos_r2();
    for (present, expected) in [(true, true), (false, false)] {
        let dp = dataplane_from_devices([("r1", build_r1(present)), ("r2", r2.clone())]);
        assert_eq!(bgp_has(&dp, "r2", "203.0.113.0/24"), expected);
    }
}

// Part A.7 — #2926: RFC 8950 `extended-nexthop` codecs + IPv4-over-IPv6 Traceroute

#[test]
fn bf_2926_rfc8950_extended_nexthop_all_vendors_and_ipv4_over_ipv6_traceroute() {
    let nxos_r1 = "hostname r1\ninterface Ethernet1/1\n no switchport\n ip forward\n ipv6 address 2001:db8:12::1/64\n\
        interface loopback0\n ip address 192.0.2.1/32\n\
        router bgp 65001\n router-id 192.0.2.1\n address-family ipv4 unicast\n  network 192.0.2.1/32\n\
        \x20neighbor 2001:db8:12::2\n  remote-as 65002\n  capability extended-nexthop\n  address-family ipv4 unicast\n";
    let eos_r2 = "hostname r2\ninterface Ethernet1\n no switchport\n ipv6 address 2001:db8:12::2/64\n\
        interface Loopback0\n ip address 198.51.100.1/24\n\
        router bgp 65002\n router-id 198.51.100.1\n neighbor 2001:db8:12::1 remote-as 65001\n\
        \x20neighbor 2001:db8:12::1 capability extended-nexthop\n address-family ipv4\n  neighbor 2001:db8:12::1 activate\n  network 198.51.100.0/24\n";
    let ios_enh = "hostname ios-enh\nrouter bgp 65010\n neighbor 2001:db8::2 remote-as 65020\n neighbor 2001:db8::2 capability extended-nexthop\n";
    let xr_enh = "hostname xr-enh\nrouter bgp 65010\n neighbor-group NG_V6\n  remote-as 65020\n  address-family ipv4 unicast\n   extended-nexthop-encoding\n  !\n !\n neighbor 2001:db8::2\n  use neighbor-group NG_V6\n !\n!\n";
    let junos_enh = "set system host-name junos-enh\nset routing-options autonomous-system 65010\n\
        set protocols bgp group V6 family inet unicast extended-nexthop\nset protocols bgp group V6 neighbor 2001:db8::2 peer-as 65020\n";
    let frr_enh = "hostname frr-enh\nrouter bgp 65010\n neighbor PG_V6 peer-group\n neighbor PG_V6 remote-as 65020\n\
        \x20neighbor PG_V6 capability extended-nexthop\n neighbor 2001:db8::2 peer-group PG_V6\n";

    let r1 = lower_and_roundtrip(Platform::CiscoNxos, nxos_r1);
    assert!(
        r1.neutral
            .interfaces
            .get("Ethernet1/1")
            .is_some_and(hier_config_ir::InterfaceConfig::ipv4_forwarding_enabled)
    );
    let r2 = lower_and_roundtrip(Platform::AristaEos, eos_r2);
    let _ = lower_and_roundtrip(Platform::CiscoIos, ios_enh);
    let xr_dev = lower_and_roundtrip(Platform::CiscoXr, xr_enh);
    assert!(
        xr_dev.neutral.routing.bgp_processes[0]
            .peer_groups
            .get("NG_V6")
            .is_some_and(|pg| pg.extended_nexthop)
    );
    let _ = lower_and_roundtrip(Platform::JuniperJunos, junos_enh);
    let frr_model = parse_frr_cumulus_sonic_config(frr_enh);
    assert!(
        frr_model.routing.bgp_processes[0]
            .neighbors
            .values()
            .next()
            .is_some_and(|n| n.extended_nexthop)
    );

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
    assert_eq!(
        bgp_route(&dp, "r1", "198.51.100.0/24").next_hop,
        "2001:db8:12::2".parse::<IpAddr>().expect("v6")
    );

    let flow = flow_with(
        ip4(192, 0, 2, 1),
        ip4(198, 51, 100, 1),
        6,
        50000,
        443,
        TcpFlags::NONE,
    );
    assert_trace_hops(&dp, "r1", flow, &["r1", "r2"]);
    let start = StartLocation::node_vrf("r1", DEFAULT_VRF);

    let mut bdd = BddArena::new();
    let header_bdd = HeaderSpace::encode_flow(&mut bdd, flow).expect("encode flow");
    let sym = SymbolicReachabilityEngine::new(&dp)
        .reachability(&mut bdd, &start, header_bdd)
        .expect("symbolic reachability");
    assert!(
        sym.dispositions()
            .get(&FlowDisposition::Accepted)
            .is_some_and(|b| !b.is_false())
    );

    let ap_engine = FactoredReachabilityEngine::new(&dp);
    let mut fdd = FddArena::new();
    let v4_only = fdd.encode_ipv4_only();
    let dst_fdd = fdd.encode_ipv4_prefix(
        hier_config_dataplane::FddField::DstIp,
        "198.51.100.1/32".parse().expect("v4 prefix"),
    );
    let fdd_query = fdd.and(v4_only, dst_fdd);
    let ap_res = ap_engine.reachability(&start, fdd, fdd_query);
    assert!(ap_res.witnesses.contains_key(&FlowDisposition::Accepted));
}

// Part A.8 — #6398: Junos `from instance master` / VRF matching

#[test]
fn bf_6398_junos_from_instance_master_and_vrf_matching() {
    let r1 = junos_r1_ebgp(
        "ONLY_MASTER",
        &format!(
            "{}{}{}",
            junos_set(
                "interfaces",
                "lo0 unit 0 family inet address 10.63.0.1/24; ge-0/0/2 unit 0 family inet address 10.64.0.1/24"
            ),
            junos_set(
                "routing-instances CUST_A",
                "instance-type vrf; interface ge-0/0/2.0; route-distinguisher 65001:10; vrf-target target:65001:10"
            ),
            junos_set(
                "policy-options policy-statement ONLY_MASTER",
                "term T1 from instance master; term T1 from protocol direct; term T1 then accept; term T2 then reject"
            ),
        ),
    );
    let dp = dataplane_from_devices([("r1", r1), ("r2", junos_r2())]);

    assert!(bgp_has(&dp, "r2", "10.63.0.0/24"));
    assert!(!bgp_has(&dp, "r2", "10.64.0.0/24"));
}

// Part B.9 — LV#265, LV#264, LV#263: FRR `remove-private-AS` & `local-as`

#[test]
fn lv_265_264_263_frr_remove_private_as_and_local_as() {
    let r_priv = parse_frr_cumulus_sonic_config(concat!(
        "hostname r-priv\ninterface eth0\n ip address 10.0.1.2/30\n",
        "interface eth1\n ip address 10.0.2.1/30\ninterface lo\n ip address 203.0.113.1/24\n",
        "router bgp 65001\n bgp router-id 192.0.2.11\n",
        " neighbor 10.0.1.1 remote-as 200\n neighbor 10.0.2.2 remote-as 65000\n",
        " address-family ipv4 unicast\n  network 203.0.113.0/24\n exit-address-family\n",
    ));
    let central_hub = parse_frr_cumulus_sonic_config(concat!(
        "hostname r-hub\ninterface eth0\n ip address 10.0.2.2/30\n",
        "interface eth1\n ip address 10.0.3.1/30\ninterface eth2\n ip address 10.0.4.1/30\n",
        "interface eth3\n ip address 10.0.5.1/30\ninterface eth4\n ip address 10.0.6.1/30\n",
        "router bgp 65000\n bgp router-id 192.0.2.12\n neighbor 10.0.2.1 remote-as 65001\n",
        " neighbor 10.0.3.2 remote-as 300\n neighbor 10.0.3.2 remove-private-AS replace-AS\n",
        " neighbor 10.0.4.2 remote-as 301\n neighbor 10.0.4.2 remove-private-AS all replace-AS\n",
        " neighbor 10.0.5.2 remote-as 65001\n neighbor 10.0.5.2 remove-private-AS all\n",
        " neighbor 10.0.6.2 remote-as 400\n neighbor 10.0.6.2 local-as 65100 no-prepend replace-as\n",
    ));

    let mut devs = vec![
        ("r-priv", from_model(r_priv)),
        ("r-hub", from_model(central_hub)),
    ];
    for (name, spec, lo) in [
        (
            "r-pub",
            "r-pub 200 192.0.2.10 10.0.1.1/30->10.0.1.2@65001",
            Some(("198.51.100.1/24", "198.51.100.0/24")),
        ),
        (
            "r-rep-only",
            "r-rep-only 300 192.0.2.13 10.0.3.2/30->10.0.3.1@65000",
            None,
        ),
        (
            "r-all-rep",
            "r-all-rep 301 192.0.2.14 10.0.4.2/30->10.0.4.1@65000",
            None,
        ),
        (
            "r-loop-peer",
            "r-loop-peer 65001 192.0.2.15 10.0.5.2/30->10.0.5.1@65000",
            None,
        ),
        (
            "r-las-peer",
            "r-las-peer 400 192.0.2.16 10.0.6.2/30->10.0.6.1@65100",
            Some(("192.0.2.200/32", "192.0.2.200/32")),
        ),
    ] {
        devs.push((name, frr_peer(spec, lo)));
    }
    let dp = dataplane_from_devices(devs);

    for (node, pfx, expected) in [
        ("r-rep-only", "198.51.100.0/24", vec![65000, 65001, 200]),
        ("r-rep-only", "203.0.113.0/24", vec![65000, 65000]),
        ("r-all-rep", "198.51.100.0/24", vec![65000, 65000, 200]),
        ("r-las-peer", "203.0.113.0/24", vec![65100, 65001]),
        ("r-hub", "192.0.2.200/32", vec![400]),
    ] {
        assert_eq!(bgp_route(&dp, node, pfx).as_path, expected);
    }
    assert!(
        !bgp_has(&dp, "r-loop-peer", "198.51.100.0/24")
            && !bgp_has(&dp, "r-loop-peer", "203.0.113.0/24")
    );
}

// Part B.10 — LV#189: Junos `then next-hop self` (export rewrites, import no-op)

#[test]
fn lv_189_junos_next_hop_self_export_rewrites_import_is_noop() {
    let e1 = junos_node(
        "e1",
        "192.0.2.10",
        65001,
        "10.0.0.1/24",
        "\
set interfaces lo0 unit 0 family inet address 198.51.100.1/24
set policy-options policy-statement EXP term T1 from protocol direct
set policy-options policy-statement EXP term T1 then accept
set protocols bgp group EBGP type external
set protocols bgp group EBGP export EXP
set protocols bgp group EBGP neighbor 10.0.0.2 peer-as 65002
",
    );
    let r1 = junos_node(
        "r1",
        "192.0.2.1",
        65002,
        "10.0.0.2/24",
        &format!(
            "{}{}{}{}{}",
            junos_set(
                "interfaces",
                "ge-0/0/1 unit 0 family inet address 10.0.12.1/30; ge-0/0/2 unit 0 family inet address 10.0.13.1/30"
            ),
            junos_set(
                "policy-options policy-statement NHS_EXP term T1 then",
                "next-hop self; accept"
            ),
            junos_set(
                "protocols bgp group EBGP",
                "type external; neighbor 10.0.0.1 peer-as 65001"
            ),
            junos_set(
                "protocols bgp group IBGP_NHS",
                "type internal; local-address 10.0.12.1; export NHS_EXP; neighbor 10.0.12.2 peer-as 65002"
            ),
            junos_set(
                "protocols bgp group IBGP_RAW",
                "type internal; local-address 10.0.13.1; neighbor 10.0.13.2 peer-as 65002"
            ),
        ),
    );
    let r2 = junos_node(
        "r2",
        "192.0.2.2",
        65002,
        "10.0.12.2/30",
        &junos_set(
            "protocols bgp group IBGP",
            "type internal; local-address 10.0.12.2; neighbor 10.0.12.1 peer-as 65002",
        ),
    );
    let r3 = junos_node(
        "r3",
        "192.0.2.3",
        65002,
        "10.0.13.2/30",
        &format!(
            "set routing-options static route 10.0.0.0/24 next-hop 10.0.13.1\n{}{}",
            junos_set(
                "policy-options policy-statement NHS_IMP term T1 then",
                "next-hop self; accept"
            ),
            junos_set(
                "protocols bgp group IBGP",
                "type internal; local-address 10.0.13.2; import NHS_IMP; neighbor 10.0.13.1 peer-as 65002"
            ),
        ),
    );
    let dp = dataplane_from_devices([("e1", e1), ("r1", r1), ("r2", r2), ("r3", r3)]);

    assert_eq!(
        bgp_route(&dp, "r2", "198.51.100.0/24").next_hop,
        ip4(10, 0, 12, 1)
    );
    assert_eq!(
        bgp_route(&dp, "r3", "198.51.100.0/24").next_hop,
        ip4(10, 0, 0, 1),
        "Junos `then next-hop self` in import policy must NOT overwrite next-hop"
    );
}

// Part B.11 — LV#188, LV#185, LV#184, LV#183, LV#44: Junos Policy & BGP Loops

#[test]
fn lv_188_185_184_183_44_junos_policy_communities_fallthrough_metric_and_loops() {
    let r1 = junos_r1(&format!(
        "{}{}{}{}{}",
        junos_set(
            "interfaces lo0 unit 0 family inet address",
            "10.1.0.1/24; 10.2.0.1/24"
        ),
        junos_set(
            "policy-options prefix-list",
            "PL_1 10.1.0.0/24; PL_2 10.2.0.0/24"
        ),
        junos_set(
            "policy-options community",
            "C_OLD members 65001:10; C_SET members 65001:20; C_SET members target:10.0.0.1:200; C_ADD members 65001:30; C_DEL members 65001:20"
        ),
        junos_set(
            "policy-options policy-statement EXP_COMPLEX",
            "term T1 from protocol direct; term T1 then community add C_OLD; term T1 then metric 100; term T1 then accept; term T1 then next term; term T2 then community set C_SET; term T2 then community add C_ADD; term T2 then community delete C_DEL; term T2 then metric expression metric multiplier 3 offset -20; term T3 from prefix-list PL_2; term T3 then reject; term T4 from prefix-list PL_1; term T4 then as-path-prepend \"65002\"; term T4 then accept; term T5 then reject"
        ),
        junos_set(
            "protocols bgp group EBGP",
            "type external; advertise-peer-as; export EXP_COMPLEX; neighbor 10.0.12.2 peer-as 65002"
        ),
    ));
    let r2 = junos_node(
        "r2",
        "192.0.2.2",
        65002,
        "10.0.12.2/30",
        "\
set protocols bgp group EBGP type external
set protocols bgp group EBGP loops 2
set protocols bgp group EBGP neighbor 10.0.12.1 peer-as 65001
",
    );
    assert_eq!(
        r2.neutral.routing.bgp_processes[0]
            .neighbors
            .values()
            .next()
            .and_then(|n| n.allowas_in),
        Some(1)
    );

    let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);
    assert!(!bgp_has(&dp, "r2", "10.2.0.0/24"));

    let route = bgp_route(&dp, "r2", "10.1.0.0/24");
    assert_eq!(route.med, 280);
    assert_eq!(route.as_path, vec![65001, 65002]);
    assert_eq!(
        route.communities,
        BTreeSet::from(["65001:30".to_string(), "target:10.0.0.1:200".to_string()])
    );
}

// Part B.12 — LV#129 & LV#116: Junos `from protocol local` & `from protocol evpn`

#[test]
fn lv_129_116_junos_from_protocol_local_and_evpn_type5_export() {
    let mut r1 = junos_r1_ebgp(
        "EXP_LOCAL_EVPN",
        &format!(
            "set interfaces ge-0/0/1 unit 0 family inet address 10.55.0.1/24\n{}",
            junos_set(
                "policy-options policy-statement EXP_LOCAL_EVPN",
                "term T1 from protocol local; term T1 then accept; term T2 from protocol evpn; term T2 then accept; term T3 then reject"
            )
        ),
    );
    r1.neutral
        .interfaces
        .insert("lo0.0".to_string(), make_iface("lo0.0", &["192.0.2.1/32"]));
    r1.neutral.interfaces.insert(
        "ge-0/0/2.0".to_string(),
        make_iface("ge-0/0/2.0", &["10.0.19.1/30"]),
    );
    configure_l3_vtep(
        &mut r1.neutral,
        "65001:1",
        "192.0.2.19/32",
        Ipv4Addr::new(10, 0, 19, 2),
    );

    let mut r_vtep = model_with_ifaces(
        "r-vtep",
        &[
            ("lo0.0", "192.0.2.19/32"),
            ("eth0", "10.0.19.2/30"),
            ("eth1", "172.30.0.1/24"),
        ],
    );
    configure_l3_vtep(
        &mut r_vtep,
        "65009:1",
        "192.0.2.1/32",
        Ipv4Addr::new(10, 0, 19, 1),
    );

    let dp = dataplane_from_devices([
        ("r1", r1),
        ("r-vtep", from_model(r_vtep)),
        ("r2", junos_r2()),
    ]);

    assert!(bgp_has(&dp, "r2", "10.55.0.1/32"));
    assert!(!bgp_has(&dp, "r2", "10.55.0.0/24"));
    assert!(bgp_has(&dp, "r2", "172.30.0.0/24"));
}

// Part B.13 — LV#152, LV#7, LV#6, LV#141: Arista EOS Local Weight `0` & Aggregate Origin

#[test]
fn lv_152_7_6_141_eos_local_weight_zero_set_weight_network_route_map_and_aggregate_origin() {
    let eos_r1 = "hostname r1\ninterface Ethernet1\n no switchport\n ip address 10.0.12.1/30\n\
        interface Ethernet2\n no switchport\n ip address 10.0.99.1/30\n\
        interface Loopback1\n ip address 10.60.1.1/24\n\
        ip route 10.50.0.0/24 10.0.99.2 250\n\
        route-map RM_IN permit 10\n set local-preference 200\n\
        route-map RM_NET permit 10\n set weight 500\n set community 65001:60\n\
        router bgp 65001\n router-id 192.0.2.1\n aggregate-address 10.60.0.0/16\n\
        \x20network 10.50.0.0/24\n network 10.60.1.0/24 route-map RM_NET\n\
        \x20neighbor 10.0.12.2 remote-as 65002\n neighbor 10.0.12.2 route-map RM_IN in\n";
    let r2 = ios_bgp_rt(
        "r2 65002 192.0.2.2 10.0.12.2->10.0.12.1@65001",
        " aggregate-address 10.50.0.0 255.255.0.0\n network 10.50.0.0 mask 255.255.255.0\n\
         interface Loopback0\n ip address 10.50.0.1 255.255.255.0\n",
    );
    let dp = dataplane_from_devices([
        ("r1", lower_and_roundtrip(Platform::AristaEos, eos_r1)),
        ("r2", r2),
        (
            "sink",
            from_model(model_with_ifaces("sink", &[("eth0", "10.0.99.2/30")])),
        ),
    ]);

    let r50 = bgp_route(&dp, "r1", "10.50.0.0/24");
    assert!(!r50.locally_originated);
    assert_eq!(r50.local_preference, 200);
    assert_eq!(r50.as_path, vec![65002]);

    let r60 = bgp_route(&dp, "r1", "10.60.1.0/24");
    assert_eq!(r60.weight, 500);
    assert!(r60.communities.contains("65001:60"));

    assert_eq!(
        bgp_route(&dp, "r1", "10.60.0.0/16").origin,
        BgpOrigin::Incomplete
    );
    assert_eq!(bgp_route(&dp, "r2", "10.50.0.0/16").origin, BgpOrigin::Igp);
}

// Part B.14 — LV#50 & LV#47: PAN-OS Default `remove-private-as` & Host Redistribution

#[test]
fn lv_50_47_panos_default_remove_private_as_and_interface_host_redistribution() {
    let panos_fw = format!(
        "set deviceconfig system hostname fw1\n{}{}{}",
        junos_set(
            "network interface ethernet",
            "ethernet1/1 layer3 ip 10.0.1.2/30; ethernet1/2 layer3 ip 10.0.2.1/30; ethernet1/3 layer3 ip 10.0.3.1/30; ethernet1/4 layer3 ip 10.77.0.1/24; ethernet1/5 layer3 ip 10.88.0.1/24"
        ),
        "set network virtual-router default interface [ ethernet1/1 ethernet1/2 ethernet1/3 ethernet1/4 ethernet1/5 ]\n",
        junos_set(
            "network virtual-router default protocol bgp",
            "enable yes; router-id 192.0.2.1; local-as 65000; peer-group PG_PRIV peer P_PRIV peer-as 65099; peer-group PG_PRIV peer P_PRIV peer-address ip 10.0.1.1; peer-group PG_DEFAULT_STRIP peer P_E1 peer-as 65101; peer-group PG_DEFAULT_STRIP peer P_E1 peer-address ip 10.0.2.2; peer-group PG_KEEP_PRIV export-options remove-private-as no; peer-group PG_KEEP_PRIV peer P_E2 peer-as 65102; peer-group PG_KEEP_PRIV peer P_E2 peer-address ip 10.0.3.2; redist-rules 10.77.0.1/32 enable yes; redist-rules ethernet1/5 enable yes"
        ),
    );
    let fw_model = parse_palo_alto_config(&panos_fw);
    assert!(emit_palo_alto_set(&fw_model).contains("set deviceconfig system hostname fw1"));
    assert_eq!(
        fw_model.routing.bgp_processes[0]
            .peer_groups
            .get("PG_DEFAULT_STRIP")
            .map(|g| g.remove_private_as),
        Some(true)
    );
    assert_eq!(
        fw_model.routing.bgp_processes[0]
            .peer_groups
            .get("PG_KEEP_PRIV")
            .map(|g| g.remove_private_as),
        Some(false)
    );

    let priv_ex = " network 198.51.100.0 mask 255.255.255.0\ninterface Loopback0\n ip address 198.51.100.1 255.255.255.0\n";
    let dp = dataplane_from_devices([
        ("fw1", from_model(fw_model)),
        (
            "r-priv",
            ios_bgp_rt("r-priv 65099 192.0.2.99 10.0.1.1->10.0.1.2@65000", priv_ex),
        ),
        (
            "r-e1",
            ios_bgp_rt("r-e1 65101 192.0.2.101 10.0.2.2->10.0.2.1@65000", ""),
        ),
        (
            "r-e2",
            ios_bgp_rt("r-e2 65102 192.0.2.102 10.0.3.2->10.0.3.1@65000", ""),
        ),
    ]);

    assert_eq!(
        bgp_route(&dp, "r-e1", "198.51.100.0/24").as_path,
        vec![65000]
    );
    assert_eq!(
        bgp_route(&dp, "r-e2", "198.51.100.0/24").as_path,
        vec![65000, 65099]
    );
    assert!(bgp_has(&dp, "r-e1", "10.77.0.0/24"));
    assert!(bgp_has(&dp, "r-e1", "10.88.0.0/24"));
}

// Part B.15 — LV#21: IOS / NX-OS / EOS Extended Communities

#[test]
fn lv_21_ios_nxos_eos_extcommunity_list_match_and_set_additive() {
    let r1 = ios_bgp_rt(
        "r1 65001 192.0.2.1 10.0.12.1->10.0.12.2@65002",
        concat!(
            " network 198.51.100.0 mask 255.255.255.0\n neighbor 10.0.12.2 send-community both\n",
            " neighbor 10.0.12.2 route-map RM_OUT out\n",
            "interface Loopback0\n ip address 198.51.100.1 255.255.255.0\n",
            "route-map RM_OUT permit 10\n set community 65001:10\n",
            " set extcommunity rt 65001:100\n set extcommunity soo 65001:200 additive\n",
        ),
    );
    let nxos_r2 = "hostname r2\ninterface Ethernet1/1\n no switchport\n ip address 10.0.12.2/30\n\
        interface Ethernet1/2\n no switchport\n ip address 10.0.23.1/30\n\
        ip extcommunity-list standard EXT_RT permit rt 65001:100\n\
        route-map RM_IN permit 10\n match extcommunity EXT_RT\n set extcommunity rt 65002:300 additive\n\
        router bgp 65002\n router-id 192.0.2.2\n\
        \x20neighbor 10.0.12.1\n  remote-as 65001\n  address-family ipv4 unicast\n   send-community extended\n   route-map RM_IN in\n\
        \x20neighbor 10.0.23.2\n  remote-as 65003\n  address-family ipv4 unicast\n   send-community both\n";
    let eos_r3 = "hostname r3\ninterface Ethernet1\n no switchport\n ip address 10.0.23.2/30\n\
        ip extcommunity-list expanded EXT_REGEX permit _65002:300_\n\
        route-map RM_EOS_IN permit 10\n match extcommunity EXT_REGEX\n set local-preference 333\n\
        route-map RM_EOS_IN deny 20\n\
        router bgp 65003\n router-id 192.0.2.3\n neighbor 10.0.23.1 remote-as 65002\n neighbor 10.0.23.1 route-map RM_EOS_IN in\n";
    let dp = dataplane_from_devices([
        ("r1", r1),
        ("r2", lower_and_roundtrip(Platform::CiscoNxos, nxos_r2)),
        ("r3", lower_and_roundtrip(Platform::AristaEos, eos_r3)),
    ]);

    let r3_route = bgp_route(&dp, "r3", "198.51.100.0/24");
    assert_eq!(r3_route.local_preference, 333);
    for comm in ["65001:10", "rt:65001:100", "soo:65001:200", "rt:65002:300"] {
        assert!(r3_route.communities.contains(comm));
    }
}

// Part B.16 — LV#19: EIGRP-to-BGP Redistribution Includes EIGRP Connected Subnets

#[test]
fn lv_19_ios_bgp_redistribute_eigrp_includes_eigrp_connected_interfaces() {
    let r1 = ios_bgp_rt(
        "r1 65001 192.0.2.1 10.0.12.1->10.0.12.2@65002",
        concat!(
            " redistribute eigrp 10\n",
            "interface GigabitEthernet0/1\n ip address 10.19.0.1 255.255.255.0\n",
            "interface GigabitEthernet0/2\n ip address 10.29.0.1 255.255.255.0\n",
            "router eigrp 10\n network 10.19.0.0 0.0.0.255\n",
        ),
    );
    let r2 = ios_bgp_rt("r2 65002 192.0.2.2 10.0.12.2->10.0.12.1@65001", "");
    let dp = dataplane_from_devices([("r1", r1), ("r2", r2)]);

    assert!(size_of::<hier_config_dataplane::PackedRibEntry>() <= 12);
    assert!(size_of::<hier_config_dataplane::PackedBgpEntry>() <= 12);
    assert_eq!(
        bgp_route(&dp, "r1", "10.19.0.0/24").weight,
        LOCAL_BGP_WEIGHT
    );
    let _ = RouteArena::new();

    assert!(
        bgp_has(&dp, "r2", "10.19.0.0/24"),
        "EIGRP-participating connected subnet 10.19.0.0/24 must be redistributed into BGP"
    );
    assert!(
        !bgp_has(&dp, "r2", "10.29.0.0/24"),
        "non-EIGRP connected subnet 10.29.0.0/24 must NOT be redistributed"
    );
}
