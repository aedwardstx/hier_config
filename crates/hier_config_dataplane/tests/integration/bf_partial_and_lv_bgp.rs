//! End-to-end integration tests for Wave 1:
//! - Part A (8 `batfish/batfish` issues): `#7001`, `#1238`, `#10488`, `#10576`,
//!   `#6338`, `#6765`, `#2926`, `#6398`.
//! - Part B (19 `batfish/lab-validation` BGP issues): `LV#265`, `LV#264`, `LV#263`,
//!   `LV#189`, `LV#188`, `LV#185`, `LV#184`, `LV#183`, `LV#129`, `LV#116`, `LV#44`,
//!   `LV#152`, `LV#7`, `LV#6`, `LV#141`, `LV#50`, `LV#47`, `LV#21`, `LV#19`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{
    emit_palo_alto_set, lower_tree, lower_tree_with_opts, parse_frr_cumulus_sonic_config,
    parse_palo_alto_config, render_tree,
};
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    BddArena, BgpOrigin, BgpRouteConstraints, Dataplane, FactoredReachabilityEngine, FddArena,
    Flow, FlowDisposition, HeaderSpace, LOCAL_BGP_WEIGHT, RouteArena, StartLocation,
    SymbolicReachabilityEngine, TcpFlags, TracerouteEngine, search_route_policy,
};
use hier_config_ir::{
    BgpAggregator, DEFAULT_VRF, IpPrefix, LoweringMode, LoweringOptions, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, NeutralVrf, RenderMode, ResidualConfig,
    RoutePolicyAction, StructureId, StructureKind, VxlanVniConfig,
};
use hier_config_topology::NetworkSnapshot;

fn pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IP prefix")
}

fn lower_and_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    let dev = lower_tree(&tree).expect("lower vendor config");
    assert!(
        dev.residual
            .tree
            .lines(dev.residual.tree.root, false)
            .is_empty(),
        "expected zero residual nodes for {platform:?}, got: {:?}",
        dev.residual.tree.lines(dev.residual.tree.root, false)
    );
    let rendered = render_tree(&dev, platform, RenderMode::Strict).expect("render strict");
    let mut re_lowered = lower_tree(&rendered.tree).expect("re-lower rendered config");
    let lhs_targets: BTreeSet<_> = dev
        .neutral
        .structure_references
        .as_deref()
        .into_iter()
        .flatten()
        .map(|r| r.target.clone())
        .collect();
    let rhs_targets: BTreeSet<_> = re_lowered
        .neutral
        .structure_references
        .as_deref()
        .into_iter()
        .flatten()
        .map(|r| r.target.clone())
        .collect();
    assert_eq!(lhs_targets, rhs_targets, "referenced structures mismatch");
    let mut lhs = dev.neutral.clone();
    lhs.structure_references_mut().clear();
    re_lowered.neutral.structure_references_mut().clear();
    assert_eq!(
        lhs, re_lowered.neutral,
        "lossless Vendor -> Neutral -> Vendor model round-trip mismatch on {platform:?}"
    );
    dev
}

fn from_model(model: NeutralConfig) -> NeutralDeviceConfig {
    NeutralDeviceConfig::new(model, ResidualConfig::default())
}

fn make_junos_peer(
    hostname: &str,
    iface_cidr: &str,
    peer_ip: &str,
    local_as: u32,
    peer_as: u32,
) -> String {
    format!(
        "\
set system host-name {hostname}
set routing-options router-id 192.0.2.250
set routing-options autonomous-system {local_as}
set interfaces ge-0/0/0 unit 0 family inet address {iface_cidr}
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor {peer_ip} peer-as {peer_as}
"
    )
}

// ===========================================================================
// Part A.1 — #7001: Junos `static route ... as-path`
// ===========================================================================

#[test]
fn bf_7001_junos_static_route_as_path_export_and_redistribution() {
    let r1_cfg = "\
set system host-name r1
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65001
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/1 unit 0 family inet address 10.0.13.1/30
set routing-options static route 198.51.100.0/24 next-hop 10.0.13.2
set routing-options static route 198.51.100.0/24 as-path path \"65100 65200\"
set routing-options static route 203.0.113.0/24 next-hop 10.0.13.2
set routing-options static route 203.0.113.0/24 as-path path \"65999\"
set policy-options as-path AP_65100 \"65100 .*\"
set policy-options policy-statement EXP_STATIC term T1 from protocol static
set policy-options policy-statement EXP_STATIC term T1 from as-path AP_65100
set policy-options policy-statement EXP_STATIC term T1 then accept
set policy-options policy-statement EXP_STATIC term T2 then reject
set protocols bgp group EBGP type external
set protocols bgp group EBGP export EXP_STATIC
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
";
    let r1 = lower_and_roundtrip(Platform::JuniperJunos, r1_cfg);
    let r2 = lower_and_roundtrip(
        Platform::JuniperJunos,
        &make_junos_peer("r2", "10.0.12.2/30", "10.0.12.1", 65002, 65001),
    );
    let mut r3_model = NeutralConfig::default();
    r3_model.system.hostname = Some("r3".to_string());
    let mut r3_if = NeutralInterface::new("eth0");
    r3_if
        .l3_mut()
        .ipv4_addresses
        .push("10.0.13.2/30".parse().expect("cidr"));
    r3_model.interfaces.insert("eth0".to_string(), r3_if);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", from_model(r3_model));
    let dp = Dataplane::from_snapshot(&snap);

    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp rib");
    let learned = r2_bgp
        .get(&pfx("198.51.100.0/24"))
        .expect("198.51.100.0/24 exported with matching static AS-path");
    assert_eq!(learned.as_path, vec![65001, 65100, 65200]);
    assert!(
        !r2_bgp.contains_key(&pfx("203.0.113.0/24")),
        "static route with non-matching AS-path 65999 must be rejected by EXP_STATIC"
    );

    // Also verify `redistribute_static` into BGP preserves `StaticRoute::as_path`.
    let mut r_redist = lower_and_roundtrip(Platform::JuniperJunos, r1_cfg);
    r_redist.neutral.routing.bgp_processes[0].redistribute_static = true;
    let snap2 = NetworkSnapshot::new()
        .with_device("r1", r_redist)
        .with_device(
            "r3",
            from_model({
                let mut m = NeutralConfig::default();
                let mut i = NeutralInterface::new("eth0");
                i.l3_mut()
                    .ipv4_addresses
                    .push("10.0.13.2/30".parse().expect("cidr"));
                m.interfaces.insert("eth0".to_string(), i);
                m
            }),
        );
    let dp2 = Dataplane::from_snapshot(&snap2);
    let r1_loc = dp2.bgp_routes("r1", DEFAULT_VRF).expect("r1 loc rib");
    assert_eq!(
        r1_loc
            .get(&pfx("198.51.100.0/24"))
            .map(|r| r.as_path.as_slice()),
        Some(&[65100, 65200][..])
    );
}

// ===========================================================================
// Part A.2 — #1238: Junos `aggregate route ... as-path aggregator <asn> <ip>`
// ===========================================================================

#[test]
fn bf_1238_junos_aggregate_route_aggregator_and_attribute_policy() {
    let r1_cfg = "\
set system host-name r1
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65001
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces lo0 unit 0 family inet address 10.20.1.1/24
set policy-options community C_AGG members 65001:999
set policy-options policy-statement AGG_POL term T1 then community add C_AGG
set policy-options policy-statement AGG_POL term T1 then local-preference 220
set policy-options policy-statement AGG_POL term T1 then accept
set routing-options aggregate route 10.20.0.0/16 policy AGG_POL
set routing-options aggregate route 10.20.0.0/16 as-path aggregator 65001 192.0.2.1
set policy-options policy-statement EXP_AGG term T1 from protocol aggregate
set policy-options policy-statement EXP_AGG term T1 then accept
set policy-options policy-statement EXP_AGG term T2 then reject
set protocols bgp group EBGP type external
set protocols bgp group EBGP export EXP_AGG
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
";
    let r1 = lower_and_roundtrip(Platform::JuniperJunos, r1_cfg);
    let r2 = lower_and_roundtrip(
        Platform::JuniperJunos,
        &make_junos_peer("r2", "10.0.12.2/30", "10.0.12.1", 65002, 65001),
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    let expected_agg = BgpAggregator {
        asn: 65001,
        router_id: Ipv4Addr::new(192, 0, 2, 1),
    };
    let r1_agg = dp
        .bgp_routes("r1", DEFAULT_VRF)
        .and_then(|m| m.get(&pfx("10.20.0.0/16")))
        .expect("r1 originated aggregate");
    assert_eq!(r1_agg.aggregator, Some(expected_agg));
    assert_eq!(r1_agg.local_preference, 220);
    assert!(r1_agg.communities.contains("65001:999"));

    let r2_agg = dp
        .bgp_routes("r2", DEFAULT_VRF)
        .and_then(|m| m.get(&pfx("10.20.0.0/16")))
        .expect("r2 received aggregate");
    assert_eq!(r2_agg.aggregator, Some(expected_agg));
    assert!(r2_agg.communities.contains("65001:999"));
}

// ===========================================================================
// Part A.3 — #10488: Junos route `color` & `color2`
// ===========================================================================

#[test]
fn bf_10488_junos_route_color_and_color2_match_set_and_propagation() {
    let r1_cfg = "\
set system host-name r1
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65001
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/1 unit 0 family inet address 10.0.13.1/30
set routing-options static route 198.51.100.0/24 next-hop 10.0.13.2
set routing-options static route 198.51.100.0/24 color 100
set routing-options static route 198.51.100.0/24 color2 200
set routing-options static route 203.0.113.0/24 next-hop 10.0.13.2
set routing-options static route 203.0.113.0/24 color 999
set policy-options policy-statement MUTATE_COLOR term T1 from protocol static
set policy-options policy-statement MUTATE_COLOR term T1 from color 100
set policy-options policy-statement MUTATE_COLOR term T1 from color2 200
set policy-options policy-statement MUTATE_COLOR term T1 then color 300
set policy-options policy-statement MUTATE_COLOR term T1 then color2 400
set policy-options policy-statement EXP_COLOR term T1 from color 300
set policy-options policy-statement EXP_COLOR term T1 from color2 400
set policy-options policy-statement EXP_COLOR term T1 then accept
set policy-options policy-statement EXP_COLOR term T2 then reject
set protocols bgp group EBGP type external
set protocols bgp group EBGP export MUTATE_COLOR
set protocols bgp group EBGP export EXP_COLOR
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
";
    let r2_cfg = "\
set system host-name r2
set routing-options router-id 192.0.2.2
set routing-options autonomous-system 65002
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30
set policy-options policy-statement IMP_COLOR term REJECT_WIRE_LEAK from color 300
set policy-options policy-statement IMP_COLOR term REJECT_WIRE_LEAK then reject
set policy-options policy-statement IMP_COLOR term T1 then color 500
set policy-options policy-statement IMP_COLOR term T1 then color2 600
set policy-options policy-statement IMP_COLOR term T1 then local-preference 250
set policy-options policy-statement IMP_COLOR term T1 then accept
set protocols bgp group EBGP type external
set protocols bgp group EBGP import IMP_COLOR
set protocols bgp group EBGP neighbor 10.0.12.1 peer-as 65001
";
    let r1 = lower_and_roundtrip(Platform::JuniperJunos, r1_cfg);
    let r2 = lower_and_roundtrip(Platform::JuniperJunos, r2_cfg);
    let mut r3_model = NeutralConfig::default();
    let mut r3_if = NeutralInterface::new("eth0");
    r3_if
        .l3_mut()
        .ipv4_addresses
        .push("10.0.13.2/30".parse().expect("cidr"));
    r3_model.interfaces.insert("eth0".to_string(), r3_if);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", from_model(r3_model));
    let dp = Dataplane::from_snapshot(&snap);

    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp");
    let route = r2_bgp.get(&pfx("198.51.100.0/24")).expect(
        "198.51.100.0/24 mutated to 300/400 across r1 export chain and stayed node-local on wire",
    );
    assert_eq!(route.color, Some(500));
    assert_eq!(route.color2, Some(600));
    assert_eq!(route.local_preference, 250);
    assert!(!r2_bgp.contains_key(&pfx("203.0.113.0/24")));
}

// ===========================================================================
// Part A.4 — #10576: Junos `then default-action accept|reject` & `from policy`
// ===========================================================================

#[test]
fn bf_10576_junos_default_action_and_subroutine_from_policy() {
    let r1_cfg = "\
set system host-name r1
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65001
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces lo0 unit 0 family inet address 10.88.0.1/24
set interfaces lo0 unit 0 family inet address 10.99.0.1/24
set interfaces lo0 unit 0 family inet address 10.77.0.1/24
set policy-options prefix-list PL_88 10.88.0.0/24
set policy-options prefix-list PL_99 10.99.0.0/24
set policy-options prefix-list PL_77 10.77.0.0/24
set policy-options policy-statement SUB_CHECK term S1 from prefix-list PL_88
set policy-options policy-statement SUB_CHECK term S1 then accept
set policy-options policy-statement SUB_CHECK term S2 from prefix-list PL_99
set policy-options policy-statement SUB_CHECK term S2 then reject
set policy-options policy-statement SUB_CHECK then reject
set policy-options policy-statement OUTER_1 term O1 from protocol [ direct bgp ]
set policy-options policy-statement OUTER_1 term O1 from policy SUB_CHECK
set policy-options policy-statement OUTER_1 term O1 then metric 111
set policy-options policy-statement OUTER_1 term O1 then accept
set policy-options policy-statement OUTER_1 term O2 from protocol [ direct bgp ]
set policy-options policy-statement OUTER_1 term O2 from prefix-list PL_99
set policy-options policy-statement OUTER_1 term O2 then metric 222
set policy-options policy-statement OUTER_1 term O2 then default-action accept
set policy-options policy-statement OUTER_2 term P1 from prefix-list PL_77
set policy-options policy-statement OUTER_2 term P1 then default-action reject
set protocols bgp group EBGP type external
set protocols bgp group EBGP export OUTER_1
set protocols bgp group EBGP export OUTER_2
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
";
    let r1 = lower_and_roundtrip(Platform::JuniperJunos, r1_cfg);
    let r2 = lower_and_roundtrip(
        Platform::JuniperJunos,
        &make_junos_peer("r2", "10.0.12.2/30", "10.0.12.1", 65002, 65001),
    );
    let snap = NetworkSnapshot::new()
        .with_device("r1", r1.clone())
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp");
    // 10.88.0.0/24 matched `from policy SUB_CHECK` in O1 -> metric 111.
    assert_eq!(r2_bgp.get(&pfx("10.88.0.0/24")).map(|r| r.med), Some(111));
    // 10.99.0.0/24 failed `from policy SUB_CHECK` (subroutine reject only failed term O1!),
    // advanced to term O2 which set `metric 222` + `default-action accept`, fell through OUTER_2,
    // and was accepted by `chain_default_action = Permit`!
    assert_eq!(r2_bgp.get(&pfx("10.99.0.0/24")).map(|r| r.med), Some(222));
    // 10.77.0.0/24 hit `default-action reject` in OUTER_2 -> denied!
    assert!(!r2_bgp.contains_key(&pfx("10.77.0.0/24")));

    // Verify Minesweeper symbolic search also handles `from policy` + `default-action accept`.
    let witness = search_route_policy(
        &r1.neutral,
        "OUTER_1",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        None,
    )
    .expect("Minesweeper must find permitted witness for OUTER_1");
    assert_eq!(witness.action, RoutePolicyAction::Permit);
}

// ===========================================================================
// Part A.5 — #6338: Cisco IOS / EOS / NX-OS signed `set metric +/-<val>`
// ===========================================================================

#[test]
fn bf_6338_signed_set_metric_delta_ios_eos_nxos_and_minesweeper() {
    let ios_r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
interface Loopback0
 ip address 198.51.100.1 255.255.255.0
ip prefix-list PL_100 seq 10 permit 198.51.100.0/24
route-map RM_OUT permit 10
 match ip address prefix-list PL_100
 set metric +50
router bgp 65001
 bgp router-id 192.0.2.1
 network 198.51.100.0 mask 255.255.255.0
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.0.12.2 route-map RM_OUT out
";
    let nxos_r2 = "\
hostname r2
interface Ethernet1/1
 no switchport
 ip address 10.0.12.2/30
ip prefix-list PL_100 seq 10 permit 198.51.100.0/24
route-map RM_IN permit 10
 match ip address prefix-list PL_100
 set metric -15
router bgp 65002
 router-id 192.0.2.2
 neighbor 10.0.12.1
  remote-as 65001
  address-family ipv4 unicast
   route-map RM_IN in
";
    let eos_sample = "\
hostname eos-check
route-map RM_EOS permit 10
 set metric +100
route-map RM_EOS permit 20
 set metric -40
";
    let r1 = lower_and_roundtrip(Platform::CiscoIos, ios_r1);
    let r2 = lower_and_roundtrip(Platform::CiscoNxos, nxos_r2);
    let _eos = lower_and_roundtrip(Platform::AristaEos, eos_sample);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1.clone())
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    // Originated MED 0 -> RM_OUT (+50) = 50 -> RM_IN (-15) = 35.
    let r2_route = dp
        .bgp_routes("r2", DEFAULT_VRF)
        .and_then(|m| m.get(&pfx("198.51.100.0/24")))
        .expect("r2 learned 198.51.100.0/24");
    assert_eq!(r2_route.med, 35);

    // Verify Minesweeper exact preimage solving for `set metric +50` -> output MED in 150..=150 => input MED == 100!
    let out_c = BgpRouteConstraints::new().with_med(150..=150);
    let witness = search_route_policy(
        &r1.neutral,
        "RM_OUT",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_c),
    )
    .expect("witness for +50 MED");
    assert_eq!(witness.input_route.med, 100);
    assert_eq!(witness.output_route.expect("out").med, 150);
}

// ===========================================================================
// Part A.6 — #6765: Junos `policy-options condition ... if-route-exists`
// ===========================================================================

#[test]
fn bf_6765_junos_condition_if_route_exists_and_from_condition() {
    let build_r1 = |include_trigger_route: bool| {
        let trigger_line = if include_trigger_route {
            "set interfaces lo0 unit 0 family inet address 192.0.2.99/32\n"
        } else {
            ""
        };
        let cfg = format!(
            "\
set system host-name r1
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65001
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces lo0 unit 0 family inet address 203.0.113.1/24
{trigger_line}set policy-options prefix-list PL_ADV 203.0.113.0/24
set policy-options condition HAS_TRIGGER if-route-exists address-family inet 192.0.2.99/32 table inet.0
set policy-options policy-statement COND_EXP term T1 from protocol direct
set policy-options policy-statement COND_EXP term T1 from prefix-list PL_ADV
set policy-options policy-statement COND_EXP term T1 from condition HAS_TRIGGER
set policy-options policy-statement COND_EXP term T1 then accept
set policy-options policy-statement COND_EXP term T2 then reject
set protocols bgp group EBGP type external
set protocols bgp group EBGP export COND_EXP
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
"
        );
        let dev = lower_and_roundtrip(Platform::JuniperJunos, &cfg);
        // Verify active_only structure closure retains `StructureKind::RouteCondition`.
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
        let closure = active_dev.neutral.compute_active_structure_closure();
        assert!(closure.contains(&StructureId::new(
            StructureKind::RouteCondition,
            "HAS_TRIGGER"
        )));
        dev
    };

    let r2 = lower_and_roundtrip(
        Platform::JuniperJunos,
        &make_junos_peer("r2", "10.0.12.2/30", "10.0.12.1", 65002, 65001),
    );

    let dp_present = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("r1", build_r1(true))
            .with_device("r2", r2.clone()),
    );
    assert!(
        dp_present
            .bgp_routes("r2", DEFAULT_VRF)
            .is_some_and(|m| m.contains_key(&pfx("203.0.113.0/24"))),
        "203.0.113.0/24 must be exported when 192.0.2.99/32 exists in inet.0"
    );

    let dp_absent = Dataplane::from_snapshot(
        &NetworkSnapshot::new()
            .with_device("r1", build_r1(false))
            .with_device("r2", r2),
    );
    assert!(
        !dp_absent
            .bgp_routes("r2", DEFAULT_VRF)
            .is_some_and(|m| m.contains_key(&pfx("203.0.113.0/24"))),
        "203.0.113.0/24 must NOT be exported when 192.0.2.99/32 is absent"
    );
}

// ===========================================================================
// Part A.7 — #2926: RFC 8950 `extended-nexthop` codecs + IPv4-over-IPv6 Traceroute
// ===========================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn bf_2926_rfc8950_extended_nexthop_all_vendors_and_ipv4_over_ipv6_traceroute() {
    // 1. Verify lossless round-trip across NX-OS (+ `ip forward`), EOS, IOS, IOS-XR, Junos, and FRR parse.
    let nxos_r1 = "\
hostname r1
interface Ethernet1/1
 no switchport
 ip forward
 ipv6 address 2001:db8:12::1/64
interface loopback0
 ip address 192.0.2.1/32
router bgp 65001
 router-id 192.0.2.1
 address-family ipv4 unicast
  network 192.0.2.1/32
 neighbor 2001:db8:12::2
  remote-as 65002
  capability extended-nexthop
  address-family ipv4 unicast
";
    let eos_r2 = "\
hostname r2
interface Ethernet1
 no switchport
 ipv6 address 2001:db8:12::2/64
interface Loopback0
 ip address 198.51.100.1/24
router bgp 65002
 router-id 198.51.100.1
 neighbor 2001:db8:12::1 remote-as 65001
 neighbor 2001:db8:12::1 capability extended-nexthop
 address-family ipv4
  neighbor 2001:db8:12::1 activate
  network 198.51.100.0/24
";
    let ios_enh = "\
hostname ios-enh
router bgp 65010
 neighbor 2001:db8::2 remote-as 65020
 neighbor 2001:db8::2 capability extended-nexthop
";
    let xr_enh = "\
hostname xr-enh
router bgp 65010
 neighbor-group NG_V6
  remote-as 65020
  address-family ipv4 unicast
   extended-nexthop-encoding
  !
 !
 neighbor 2001:db8::2
  use neighbor-group NG_V6
 !
!
";
    let junos_enh = "\
set system host-name junos-enh
set routing-options autonomous-system 65010
set protocols bgp group V6 family inet unicast extended-nexthop
set protocols bgp group V6 neighbor 2001:db8::2 peer-as 65020
";
    let frr_enh = "\
hostname frr-enh
router bgp 65010
 neighbor PG_V6 peer-group
 neighbor PG_V6 remote-as 65020
 neighbor PG_V6 capability extended-nexthop
 neighbor 2001:db8::2 peer-group PG_V6
";

    let r1 = lower_and_roundtrip(Platform::CiscoNxos, nxos_r1);
    assert!(
        r1.neutral
            .interfaces
            .get("Ethernet1/1")
            .is_some_and(|i| i.ipv4_forwarding_enabled())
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

    // 2. Converge RFC 8950 IPv4-over-IPv6 BGP session and verify Traceroute, Symbolic BDD, and Atomic Predicates!
    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    let r1_route = dp
        .bgp_routes("r1", DEFAULT_VRF)
        .and_then(|m| m.get(&pfx("198.51.100.0/24")))
        .expect("r1 must learn IPv4 198.51.100.0/24 over IPv6 next-hop");
    assert_eq!(
        r1_route.next_hop,
        "2001:db8:12::2".parse::<IpAddr>().expect("v6")
    );

    let flow = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    };
    let start = StartLocation::NodeVrf {
        node: "r1".to_string(),
        vrf: DEFAULT_VRF.to_string(),
    };
    let traces = TracerouteEngine::new(&dp).trace(&start, flow);
    assert_eq!(traces.len(), 1);
    assert_eq!(traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(traces[0].hops.len(), 2);
    assert_eq!(traces[0].hops[1].node, "r2");

    // Verify Symbolic BDD reachability also forwards IPv4 over RFC 8950 IPv6 L3 edge.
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

    // Verify Factored Atomic Predicates engine also agrees.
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

// ===========================================================================
// Part A.8 — #6398: Junos `from instance master` / VRF matching
// ===========================================================================

#[test]
fn bf_6398_junos_from_instance_master_and_vrf_matching() {
    let r1_cfg = "\
set system host-name r1
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65001
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces lo0 unit 0 family inet address 10.63.0.1/24
set interfaces ge-0/0/2 unit 0 family inet address 10.64.0.1/24
set routing-instances CUST_A instance-type vrf
set routing-instances CUST_A interface ge-0/0/2.0
set routing-instances CUST_A route-distinguisher 65001:10
set routing-instances CUST_A vrf-target target:65001:10
set policy-options policy-statement ONLY_MASTER term T1 from instance master
set policy-options policy-statement ONLY_MASTER term T1 from protocol direct
set policy-options policy-statement ONLY_MASTER term T1 then accept
set policy-options policy-statement ONLY_MASTER term T2 then reject
set protocols bgp group EBGP type external
set protocols bgp group EBGP export ONLY_MASTER
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
";
    let r1 = lower_and_roundtrip(Platform::JuniperJunos, r1_cfg);
    let r2 = lower_and_roundtrip(
        Platform::JuniperJunos,
        &make_junos_peer("r2", "10.0.12.2/30", "10.0.12.1", 65002, 65001),
    );
    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp");
    assert!(r2_bgp.contains_key(&pfx("10.63.0.0/24")));
    assert!(!r2_bgp.contains_key(&pfx("10.64.0.0/24")));
}

// ===========================================================================
// Part B.9 — LV#265, LV#264, LV#263: FRR `remove-private-AS` & `local-as`
// ===========================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn lv_265_264_263_frr_remove_private_as_and_local_as() {
    // Topology:
    // r_priv (AS 65001) & r_pub (AS 200 -> r_priv2 AS 65001) -> r_hub (AS 65000)
    // r_hub peers with:
    // - r_rep_only (AS 300): `remove-private-AS replace-AS` (LV#263: only replaces when ALL private!)
    // - r_all_rep  (AS 301): `remove-private-AS all replace-AS` (LV#263: replaces even mixed!)
    // - r_loop_peer(AS 65001): `remove-private-AS all` without replace-AS (LV#265: retains 65001 -> loop rejected!)
    // - r_las_peer (AS 400): `local-as 65100 no-prepend replace-as` (LV#264)
    let r_pub = parse_frr_cumulus_sonic_config(
        "\
hostname r-pub
interface eth0
 ip address 10.0.1.1/30
interface lo
 ip address 198.51.100.1/24
router bgp 200
 bgp router-id 192.0.2.10
 neighbor 10.0.1.2 remote-as 65001
 address-family ipv4 unicast
  network 198.51.100.0/24
 exit-address-family
",
    );
    let r_priv = parse_frr_cumulus_sonic_config(
        "\
hostname r-priv
interface eth0
 ip address 10.0.1.2/30
interface eth1
 ip address 10.0.2.1/30
interface lo
 ip address 203.0.113.1/24
router bgp 65001
 bgp router-id 192.0.2.11
 neighbor 10.0.1.1 remote-as 200
 neighbor 10.0.2.2 remote-as 65000
 address-family ipv4 unicast
  network 203.0.113.0/24
 exit-address-family
",
    );
    let central_hub = parse_frr_cumulus_sonic_config(
        "\
hostname r-hub
interface eth0
 ip address 10.0.2.2/30
interface eth1
 ip address 10.0.3.1/30
interface eth2
 ip address 10.0.4.1/30
interface eth3
 ip address 10.0.5.1/30
interface eth4
 ip address 10.0.6.1/30
router bgp 65000
 bgp router-id 192.0.2.12
 neighbor 10.0.2.1 remote-as 65001
 neighbor 10.0.3.2 remote-as 300
 neighbor 10.0.3.2 remove-private-AS replace-AS
 neighbor 10.0.4.2 remote-as 301
 neighbor 10.0.4.2 remove-private-AS all replace-AS
 neighbor 10.0.5.2 remote-as 65001
 neighbor 10.0.5.2 remove-private-AS all
 neighbor 10.0.6.2 remote-as 400
 neighbor 10.0.6.2 local-as 65100 no-prepend replace-as
",
    );
    let r_rep_only = parse_frr_cumulus_sonic_config(
        "\
hostname r-rep-only
interface eth0
 ip address 10.0.3.2/30
router bgp 300
 bgp router-id 192.0.2.13
 neighbor 10.0.3.1 remote-as 65000
",
    );
    let r_all_rep = parse_frr_cumulus_sonic_config(
        "\
hostname r-all-rep
interface eth0
 ip address 10.0.4.2/30
router bgp 301
 bgp router-id 192.0.2.14
 neighbor 10.0.4.1 remote-as 65000
",
    );
    let r_loop_peer = parse_frr_cumulus_sonic_config(
        "\
hostname r-loop-peer
interface eth0
 ip address 10.0.5.2/30
router bgp 65001
 bgp router-id 192.0.2.15
 neighbor 10.0.5.1 remote-as 65000
",
    );
    let r_las_peer = parse_frr_cumulus_sonic_config(
        "\
hostname r-las-peer
interface eth0
 ip address 10.0.6.2/30
interface lo
 ip address 192.0.2.200/32
router bgp 400
 bgp router-id 192.0.2.16
 neighbor 10.0.6.1 remote-as 65100
 address-family ipv4 unicast
  network 192.0.2.200/32
 exit-address-family
",
    );

    let snap = NetworkSnapshot::new()
        .with_device("r-pub", from_model(r_pub))
        .with_device("r-priv", from_model(r_priv))
        .with_device("r-hub", from_model(central_hub))
        .with_device("r-rep-only", from_model(r_rep_only))
        .with_device("r-all-rep", from_model(r_all_rep))
        .with_device("r-loop-peer", from_model(r_loop_peer))
        .with_device("r-las-peer", from_model(r_las_peer));
    let dp = Dataplane::from_snapshot(&snap);

    // LV#263: `remove-private-AS replace-AS` (without `all`):
    // - Mixed path `[65001, 200]` for 198.51.100.0/24 -> NOT replaced (`[65000, 65001, 200]`)!
    // - All-private path `[65001]` for 203.0.113.0/24 -> replaced (`[65000, 65000]`)!
    let rep_only_bgp = dp.bgp_routes("r-rep-only", DEFAULT_VRF).expect("rep-only");
    assert_eq!(
        rep_only_bgp
            .get(&pfx("198.51.100.0/24"))
            .map(|r| r.as_path.as_slice()),
        Some(&[65000, 65001, 200][..])
    );
    assert_eq!(
        rep_only_bgp
            .get(&pfx("203.0.113.0/24"))
            .map(|r| r.as_path.as_slice()),
        Some(&[65000, 65000][..])
    );

    // LV#263: `remove-private-AS all replace-AS`:
    // - Mixed path `[65001, 200]` -> private AS replaced (`[65000, 65000, 200]`)!
    let all_rep_bgp = dp.bgp_routes("r-all-rep", DEFAULT_VRF).expect("all-rep");
    assert_eq!(
        all_rep_bgp
            .get(&pfx("198.51.100.0/24"))
            .map(|r| r.as_path.as_slice()),
        Some(&[65000, 65000, 200][..])
    );

    // LV#265: `remove-private-AS all` without `replace-AS` retains receiving peer AS `65001`,
    // so `r-loop-peer` (AS 65001) rejects BOTH routes due to BGP loop prevention!
    assert!(dp.bgp_routes("r-loop-peer", DEFAULT_VRF).is_none_or(|m| {
        !m.contains_key(&pfx("198.51.100.0/24")) && !m.contains_key(&pfx("203.0.113.0/24"))
    }));

    // LV#264: `local-as 65100 no-prepend replace-as`:
    // - Egress to `r-las-peer`: real AS 65000 replaced by 65100 (`[65100, 65001]`).
    // - Ingress from `r-las-peer`: `no-prepend` omits 65100 -> `r-hub` sees `[400]`.
    let las_bgp = dp.bgp_routes("r-las-peer", DEFAULT_VRF).expect("las-peer");
    assert_eq!(
        las_bgp
            .get(&pfx("203.0.113.0/24"))
            .map(|r| r.as_path.as_slice()),
        Some(&[65100, 65001][..])
    );
    let hub_bgp = dp.bgp_routes("r-hub", DEFAULT_VRF).expect("hub");
    assert_eq!(
        hub_bgp
            .get(&pfx("192.0.2.200/32"))
            .map(|r| r.as_path.as_slice()),
        Some(&[400][..])
    );
}

// ===========================================================================
// Part B.10 — LV#189: Junos `then next-hop self` (export rewrites, import no-op)
// ===========================================================================

#[test]
fn lv_189_junos_next_hop_self_export_rewrites_import_is_noop() {
    // e1 (AS 65001, 10.0.0.1) --eBGP--> r1 (AS 65002, 10.0.0.2 / lo 192.0.2.1, RR)
    //   --iBGP--> r2 (export NHS on r1 -> next_hop becomes 192.0.2.1!)
    //   --iBGP--> r3 (NO export NHS on r1, import NHS on r3 -> next_hop stays 10.0.0.1!)
    let e1_cfg = "\
set system host-name e1
set routing-options router-id 192.0.2.10
set routing-options autonomous-system 65001
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24
set interfaces lo0 unit 0 family inet address 198.51.100.1/24
set policy-options policy-statement EXP term T1 from protocol direct
set policy-options policy-statement EXP term T1 then accept
set protocols bgp group EBGP type external
set protocols bgp group EBGP export EXP
set protocols bgp group EBGP neighbor 10.0.0.2 peer-as 65002
";
    let r1_cfg = "\
set system host-name r1
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65002
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.2/24
set interfaces ge-0/0/1 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/2 unit 0 family inet address 10.0.13.1/30
set policy-options policy-statement NHS_EXP term T1 then next-hop self
set policy-options policy-statement NHS_EXP term T1 then accept
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor 10.0.0.1 peer-as 65001
set protocols bgp group IBGP_NHS type internal
set protocols bgp group IBGP_NHS local-address 10.0.12.1
set protocols bgp group IBGP_NHS export NHS_EXP
set protocols bgp group IBGP_NHS neighbor 10.0.12.2 peer-as 65002
set protocols bgp group IBGP_RAW type internal
set protocols bgp group IBGP_RAW local-address 10.0.13.1
set protocols bgp group IBGP_RAW neighbor 10.0.13.2 peer-as 65002
";
    let r2_cfg = "\
set system host-name r2
set routing-options router-id 192.0.2.2
set routing-options autonomous-system 65002
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30
set protocols bgp group IBGP type internal
set protocols bgp group IBGP local-address 10.0.12.2
set protocols bgp group IBGP neighbor 10.0.12.1 peer-as 65002
";
    let r3_cfg = "\
set system host-name r3
set routing-options router-id 192.0.2.3
set routing-options autonomous-system 65002
set interfaces ge-0/0/0 unit 0 family inet address 10.0.13.2/30
set routing-options static route 10.0.0.0/24 next-hop 10.0.13.1
set policy-options policy-statement NHS_IMP term T1 then next-hop self
set policy-options policy-statement NHS_IMP term T1 then accept
set protocols bgp group IBGP type internal
set protocols bgp group IBGP local-address 10.0.13.2
set protocols bgp group IBGP import NHS_IMP
set protocols bgp group IBGP neighbor 10.0.13.1 peer-as 65002
";
    let snap = NetworkSnapshot::new()
        .with_device("e1", lower_and_roundtrip(Platform::JuniperJunos, e1_cfg))
        .with_device("r1", lower_and_roundtrip(Platform::JuniperJunos, r1_cfg))
        .with_device("r2", lower_and_roundtrip(Platform::JuniperJunos, r2_cfg))
        .with_device("r3", lower_and_roundtrip(Platform::JuniperJunos, r3_cfg));
    let dp = Dataplane::from_snapshot(&snap);

    let r2_nh = dp
        .bgp_routes("r2", DEFAULT_VRF)
        .and_then(|m| m.get(&pfx("198.51.100.0/24")))
        .map(|r| r.next_hop);
    assert_eq!(r2_nh, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 1))));

    let r3_nh = dp
        .bgp_routes("r3", DEFAULT_VRF)
        .and_then(|m| m.get(&pfx("198.51.100.0/24")))
        .map(|r| r.next_hop);
    assert_eq!(
        r3_nh,
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        "Junos `then next-hop self` in import policy must NOT overwrite next-hop"
    );
}

// ===========================================================================
// Part B.11 — LV#188, LV#185, LV#184, LV#183, LV#44: Junos Policy & BGP Loops
// ===========================================================================

#[test]
fn lv_188_185_184_183_44_junos_policy_communities_fallthrough_metric_and_loops() {
    let r1_cfg = "\
set system host-name r1
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65001
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces lo0 unit 0 family inet address 10.1.0.1/24
set interfaces lo0 unit 0 family inet address 10.2.0.1/24
set policy-options prefix-list PL_1 10.1.0.0/24
set policy-options prefix-list PL_2 10.2.0.0/24
set policy-options community C_OLD members 65001:10
set policy-options community C_SET members 65001:20
set policy-options community C_SET members target:10.0.0.1:200
set policy-options community C_ADD members 65001:30
set policy-options community C_DEL members 65001:20
set policy-options policy-statement EXP_COMPLEX term T1 from protocol direct
set policy-options policy-statement EXP_COMPLEX term T1 then community add C_OLD
set policy-options policy-statement EXP_COMPLEX term T1 then metric 100
set policy-options policy-statement EXP_COMPLEX term T1 then accept
set policy-options policy-statement EXP_COMPLEX term T1 then next term
set policy-options policy-statement EXP_COMPLEX term T2 then community set C_SET
set policy-options policy-statement EXP_COMPLEX term T2 then community add C_ADD
set policy-options policy-statement EXP_COMPLEX term T2 then community delete C_DEL
set policy-options policy-statement EXP_COMPLEX term T2 then metric expression metric multiplier 3 offset -20
set policy-options policy-statement EXP_COMPLEX term T3 from prefix-list PL_2
set policy-options policy-statement EXP_COMPLEX term T3 then reject
set policy-options policy-statement EXP_COMPLEX term T4 from prefix-list PL_1
set policy-options policy-statement EXP_COMPLEX term T4 then as-path-prepend \"65002\"
set policy-options policy-statement EXP_COMPLEX term T4 then accept
set policy-options policy-statement EXP_COMPLEX term T5 then reject
set protocols bgp group EBGP type external
set protocols bgp group EBGP advertise-peer-as
set protocols bgp group EBGP export EXP_COMPLEX
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
";
    let r2_cfg = "\
set system host-name r2
set routing-options router-id 192.0.2.2
set routing-options autonomous-system 65002
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.2/30
set protocols bgp group EBGP type external
set protocols bgp group EBGP loops 2
set protocols bgp group EBGP neighbor 10.0.12.1 peer-as 65001
";
    let r1 = lower_and_roundtrip(Platform::JuniperJunos, r1_cfg);
    let r2 = lower_and_roundtrip(Platform::JuniperJunos, r2_cfg);
    assert_eq!(
        r2.neutral.routing.bgp_processes[0]
            .neighbors
            .values()
            .next()
            .and_then(|n| n.allowas_in),
        Some(1)
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp");
    // LV#184: T1 had `accept` + `next term`, T2 was attribute-only (implicit fallthrough),
    // and T3 rejected PL_2 -> 10.2.0.0/24 MUST be rejected!
    assert!(!r2_bgp.contains_key(&pfx("10.2.0.0/24")));

    // LV#188, LV#185, LV#183, LV#44:
    // 10.1.0.0/24 got:
    // - T1: community C_OLD (65001:10), metric 100
    // - T2: community set C_SET (65001:20 + target:10.0.0.1:200, wiping 65001:10),
    //       community add C_ADD (65001:30), community delete C_DEL (removes 65001:20),
    //       metric = 100 * 3 - 20 = 280!
    // - T4: prepends 65002 (r2's own AS), accepted on r2 because `loops 2` -> `allowas_in = 1`!
    let route = r2_bgp
        .get(&pfx("10.1.0.0/24"))
        .expect("10.1.0.0/24 must be accepted via loops 2");
    assert_eq!(route.med, 280);
    assert_eq!(route.as_path, vec![65001, 65002]);
    assert_eq!(
        route.communities,
        BTreeSet::from(["65001:30".to_string(), "target:10.0.0.1:200".to_string()])
    );
}

// ===========================================================================
// Part B.12 — LV#129 & LV#116: Junos `from protocol local` & `from protocol evpn`
// ===========================================================================

#[test]
#[allow(clippy::too_many_lines)]
fn lv_129_116_junos_from_protocol_local_and_evpn_type5_export() {
    let r1_cfg = "\
set system host-name r1
set routing-options router-id 192.0.2.1
set routing-options autonomous-system 65001
set interfaces ge-0/0/0 unit 0 family inet address 10.0.12.1/30
set interfaces ge-0/0/1 unit 0 family inet address 10.55.0.1/24
set policy-options policy-statement EXP_LOCAL_EVPN term T1 from protocol local
set policy-options policy-statement EXP_LOCAL_EVPN term T1 then accept
set policy-options policy-statement EXP_LOCAL_EVPN term T2 from protocol evpn
set policy-options policy-statement EXP_LOCAL_EVPN term T2 then accept
set policy-options policy-statement EXP_LOCAL_EVPN term T3 then reject
set protocols bgp group EBGP type external
set protocols bgp group EBGP export EXP_LOCAL_EVPN
set protocols bgp group EBGP neighbor 10.0.12.2 peer-as 65002
";
    // Add a remote VTEP `r-vtep` originating EVPN Type-5 route 172.30.0.0/24 into L3 VNI 50001
    // for VRF `DEFAULT_VRF` (or symmetric IRB), imported by `r1` as `RouteProtocol::EvpnType5`.
    let mut r1 = lower_and_roundtrip(Platform::JuniperJunos, r1_cfg);
    let mut lo_vtep = NeutralInterface::new("lo0.0");
    lo_vtep
        .l3_mut()
        .ipv4_addresses
        .push("192.0.2.1/32".parse().expect("lo"));
    r1.neutral.interfaces.insert("lo0.0".to_string(), lo_vtep);
    let mut g2 = NeutralInterface::new("ge-0/0/2.0");
    g2.l3_mut()
        .ipv4_addresses
        .push("10.0.19.1/30".parse().expect("vtep link"));
    r1.neutral.interfaces.insert("ge-0/0/2.0".to_string(), g2);
    r1.neutral.vrfs.insert(
        DEFAULT_VRF.to_string(),
        NeutralVrf {
            name: DEFAULT_VRF.to_string(),
            route_distinguisher: Some("65001:1".to_string()),
            import_route_targets: BTreeSet::from(["65001:50001".to_string()]),
            export_route_targets: BTreeSet::from(["65001:50001".to_string()]),
            description: None,
            max_ecmp_paths: None,
            leak_policy: None,
        },
    );
    let mut r1_l3_vni = VxlanVniConfig::l3(50001, DEFAULT_VRF);
    r1_l3_vni.source_interface = Some("lo0.0".to_string());
    r1_l3_vni.import_rts.insert("65001:50001".to_string());
    r1_l3_vni.export_rts.insert("65001:50001".to_string());
    r1.neutral
        .overlays_mut()
        .vxlan_vnis
        .insert(50001, r1_l3_vni);
    r1.neutral
        .routing
        .static_routes
        .push(hier_config_ir::StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: pfx("192.0.2.19/32"),
            next_hop: hier_config_ir::StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 19, 2)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });

    let mut r_vtep = NeutralConfig::default();
    r_vtep.system.hostname = Some("r-vtep".to_string());
    let mut v_lo = NeutralInterface::new("lo0.0");
    v_lo.l3_mut()
        .ipv4_addresses
        .push("192.0.2.19/32".parse().expect("vtep lo"));
    r_vtep.interfaces.insert("lo0.0".to_string(), v_lo);
    let mut v_link = NeutralInterface::new("eth0");
    v_link
        .l3_mut()
        .ipv4_addresses
        .push("10.0.19.2/30".parse().expect("vtep link"));
    r_vtep.interfaces.insert("eth0".to_string(), v_link);
    let mut v_lan = NeutralInterface::new("eth1");
    v_lan
        .l3_mut()
        .ipv4_addresses
        .push("172.30.0.1/24".parse().expect("evpn subnet"));
    r_vtep.interfaces.insert("eth1".to_string(), v_lan);
    r_vtep.vrfs.insert(
        DEFAULT_VRF.to_string(),
        NeutralVrf {
            name: DEFAULT_VRF.to_string(),
            route_distinguisher: Some("65009:1".to_string()),
            import_route_targets: BTreeSet::from(["65001:50001".to_string()]),
            export_route_targets: BTreeSet::from(["65001:50001".to_string()]),
            description: None,
            max_ecmp_paths: None,
            leak_policy: None,
        },
    );
    let mut v_l3_vni = VxlanVniConfig::l3(50001, DEFAULT_VRF);
    v_l3_vni.source_interface = Some("lo0.0".to_string());
    v_l3_vni.import_rts.insert("65001:50001".to_string());
    v_l3_vni.export_rts.insert("65001:50001".to_string());
    r_vtep.overlays_mut().vxlan_vnis.insert(50001, v_l3_vni);
    r_vtep
        .routing
        .static_routes
        .push(hier_config_ir::StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: pfx("192.0.2.1/32"),
            next_hop: hier_config_ir::StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 19, 1)),
            },
            admin_distance: None,
            tag: None,
            track_id: None,
            as_path: Vec::new(),
            color: None,
            color2: None,
            no_resolve: false,
        });

    let r2 = lower_and_roundtrip(
        Platform::JuniperJunos,
        &make_junos_peer("r2", "10.0.12.2/30", "10.0.12.1", 65002, 65001),
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r-vtep", from_model(r_vtep))
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp");
    // LV#129: `from protocol local` exports `/32` interface host address `10.55.0.1/32`, NOT `10.55.0.0/24`!
    assert!(r2_bgp.contains_key(&pfx("10.55.0.1/32")));
    assert!(!r2_bgp.contains_key(&pfx("10.55.0.0/24")));
    // LV#116: `from protocol evpn` exports EVPN Type-5 route `172.30.0.0/24`!
    assert!(r2_bgp.contains_key(&pfx("172.30.0.0/24")));
}

// ===========================================================================
// Part B.13 — LV#152, LV#7, LV#6, LV#141: Arista EOS Local Weight `0` & Aggregate Origin
// ===========================================================================

#[test]
fn lv_152_7_6_141_eos_local_weight_zero_set_weight_network_route_map_and_aggregate_origin() {
    // r1 is Arista EOS:
    // - `ip route 10.50.0.0/24 10.0.99.2 250` + `network 10.50.0.0/24` -> local weight 0, LP 100!
    // - Peer r2 advertises `10.50.0.0/24` and r1's import route-map sets `local-preference 200`
    //   -> on EOS, learned route (weight 0, LP 200) BEATS locally originated route (weight 0, LP 100)!
    // - `network 10.60.0.0/24 route-map RM_NET` sets `weight 500` & `community 65001:60`.
    // - `aggregate-address 10.60.0.0/16` originates with `BgpOrigin::Incomplete` (LV#141)!
    let eos_r1 = "\
hostname r1
interface Ethernet1
 no switchport
 ip address 10.0.12.1/30
interface Ethernet2
 no switchport
 ip address 10.0.99.1/30
interface Loopback1
 ip address 10.60.1.1/24
ip route 10.50.0.0/24 10.0.99.2 250
route-map RM_IN permit 10
 set local-preference 200
route-map RM_NET permit 10
 set weight 500
 set community 65001:60
router bgp 65001
 router-id 192.0.2.1
 aggregate-address 10.60.0.0/16
 network 10.50.0.0/24
 network 10.60.1.0/24 route-map RM_NET
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.0.12.2 route-map RM_IN in
";
    let ios_r2 = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
interface Loopback0
 ip address 10.50.0.1 255.255.255.0
router bgp 65002
 bgp router-id 192.0.2.2
 aggregate-address 10.50.0.0 255.255.0.0
 network 10.50.0.0 mask 255.255.255.0
 neighbor 10.0.12.1 remote-as 65001
";
    let r1 = lower_and_roundtrip(Platform::AristaEos, eos_r1);
    let r2 = lower_and_roundtrip(Platform::CiscoIos, ios_r2);
    let mut sink = NeutralConfig::default();
    let mut sink_if = NeutralInterface::new("eth0");
    sink_if
        .l3_mut()
        .ipv4_addresses
        .push("10.0.99.2/30".parse().expect("cidr"));
    sink.interfaces.insert("eth0".to_string(), sink_if);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("sink", from_model(sink));
    let dp = Dataplane::from_snapshot(&snap);

    let r1_bgp = dp.bgp_routes("r1", DEFAULT_VRF).expect("r1 bgp");
    // LV#152 / LV#7 / LV#6: learned route from r2 (LP 200, weight 0) beat local EOS network (LP 100, weight 0)!
    let r50 = r1_bgp.get(&pfx("10.50.0.0/24")).expect("10.50.0.0/24");
    assert!(!r50.locally_originated);
    assert_eq!(r50.local_preference, 200);
    assert_eq!(r50.as_path, vec![65002]);

    // `network 10.60.1.0/24 route-map RM_NET` set weight 500 + community 65001:60.
    let r60 = r1_bgp.get(&pfx("10.60.1.0/24")).expect("10.60.1.0/24");
    assert_eq!(r60.weight, 500);
    assert!(r60.communities.contains("65001:60"));

    // LV#141: EOS aggregate-address defaults to `Incomplete`, while IOS defaults to `Igp`!
    let eos_agg = r1_bgp.get(&pfx("10.60.0.0/16")).expect("eos agg");
    assert_eq!(eos_agg.origin, BgpOrigin::Incomplete);
    let ios_agg = dp
        .bgp_routes("r2", DEFAULT_VRF)
        .and_then(|m| m.get(&pfx("10.50.0.0/16")))
        .expect("ios agg");
    assert_eq!(ios_agg.origin, BgpOrigin::Igp);
}

// ===========================================================================
// Part B.14 — LV#50 & LV#47: PAN-OS Default `remove-private-as` & Host Redistribution
// ===========================================================================

#[test]
fn lv_50_47_panos_default_remove_private_as_and_interface_host_redistribution() {
    let panos_fw = "\
set deviceconfig system hostname fw1
set network interface ethernet ethernet1/1 layer3 ip 10.0.1.2/30
set network interface ethernet ethernet1/2 layer3 ip 10.0.2.1/30
set network interface ethernet ethernet1/3 layer3 ip 10.0.3.1/30
set network interface ethernet ethernet1/4 layer3 ip 10.77.0.1/24
set network interface ethernet ethernet1/5 layer3 ip 10.88.0.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ethernet1/3 ethernet1/4 ethernet1/5 ]
set network virtual-router default protocol bgp enable yes
set network virtual-router default protocol bgp router-id 192.0.2.1
set network virtual-router default protocol bgp local-as 65000
set network virtual-router default protocol bgp peer-group PG_PRIV peer P_PRIV peer-as 65099
set network virtual-router default protocol bgp peer-group PG_PRIV peer P_PRIV peer-address ip 10.0.1.1
set network virtual-router default protocol bgp peer-group PG_DEFAULT_STRIP peer P_E1 peer-as 65101
set network virtual-router default protocol bgp peer-group PG_DEFAULT_STRIP peer P_E1 peer-address ip 10.0.2.2
set network virtual-router default protocol bgp peer-group PG_KEEP_PRIV export-options remove-private-as no
set network virtual-router default protocol bgp peer-group PG_KEEP_PRIV peer P_E2 peer-as 65102
set network virtual-router default protocol bgp peer-group PG_KEEP_PRIV peer P_E2 peer-address ip 10.0.3.2
set network virtual-router default protocol bgp redist-rules 10.77.0.1/32 enable yes
set network virtual-router default protocol bgp redist-rules ethernet1/5 enable yes
";
    let fw_model = parse_palo_alto_config(panos_fw);
    let emitted = emit_palo_alto_set(&fw_model);
    assert!(emitted.contains("set deviceconfig system hostname fw1"));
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

    let r_priv = lower_and_roundtrip(
        Platform::CiscoIos,
        "\
hostname r-priv
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.252
interface Loopback0
 ip address 198.51.100.1 255.255.255.0
router bgp 65099
 bgp router-id 192.0.2.99
 network 198.51.100.0 mask 255.255.255.0
 neighbor 10.0.1.2 remote-as 65000
",
    );
    let r_e1 = lower_and_roundtrip(
        Platform::CiscoIos,
        "\
hostname r-e1
interface GigabitEthernet0/0
 ip address 10.0.2.2 255.255.255.252
router bgp 65101
 bgp router-id 192.0.2.101
 neighbor 10.0.2.1 remote-as 65000
",
    );
    let r_e2 = lower_and_roundtrip(
        Platform::CiscoIos,
        "\
hostname r-e2
interface GigabitEthernet0/0
 ip address 10.0.3.2 255.255.255.252
router bgp 65102
 bgp router-id 192.0.2.102
 neighbor 10.0.3.1 remote-as 65000
",
    );

    let snap = NetworkSnapshot::new()
        .with_device("fw1", from_model(fw_model))
        .with_device("r-priv", r_priv)
        .with_device("r-e1", r_e1)
        .with_device("r-e2", r_e2);
    let dp = Dataplane::from_snapshot(&snap);

    // LV#50: `PG_DEFAULT_STRIP` stripped private AS 65099 -> `[65000]`,
    // while `PG_KEEP_PRIV` (`remove-private-as no`) preserved `[65000, 65099]`!
    let e1_bgp = dp.bgp_routes("r-e1", DEFAULT_VRF).expect("e1 bgp");
    assert_eq!(
        e1_bgp
            .get(&pfx("198.51.100.0/24"))
            .map(|r| r.as_path.as_slice()),
        Some(&[65000][..])
    );
    let e2_bgp = dp.bgp_routes("r-e2", DEFAULT_VRF).expect("e2 bgp");
    assert_eq!(
        e2_bgp
            .get(&pfx("198.51.100.0/24"))
            .map(|r| r.as_path.as_slice()),
        Some(&[65000, 65099][..])
    );

    // LV#47: both `10.77.0.1/32` (host IP on `/24` interface) and `ethernet1/5` (interface name)
    // resolved to connected `/24` subnets `10.77.0.0/24` and `10.88.0.0/24`!
    assert!(e1_bgp.contains_key(&pfx("10.77.0.0/24")));
    assert!(e1_bgp.contains_key(&pfx("10.88.0.0/24")));
}

// ===========================================================================
// Part B.15 — LV#21: IOS / NX-OS / EOS Extended Communities
// ===========================================================================

#[test]
fn lv_21_ios_nxos_eos_extcommunity_list_match_and_set_additive() {
    let ios_r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
interface Loopback0
 ip address 198.51.100.1 255.255.255.0
route-map RM_OUT permit 10
 set community 65001:10
 set extcommunity rt 65001:100
 set extcommunity soo 65001:200 additive
router bgp 65001
 bgp router-id 192.0.2.1
 network 198.51.100.0 mask 255.255.255.0
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.0.12.2 send-community both
 neighbor 10.0.12.2 route-map RM_OUT out
";
    let nxos_r2 = "\
hostname r2
interface Ethernet1/1
 no switchport
 ip address 10.0.12.2/30
interface Ethernet1/2
 no switchport
 ip address 10.0.23.1/30
ip extcommunity-list standard EXT_RT permit rt 65001:100
route-map RM_IN permit 10
 match extcommunity EXT_RT
 set extcommunity rt 65002:300 additive
router bgp 65002
 router-id 192.0.2.2
 neighbor 10.0.12.1
  remote-as 65001
  address-family ipv4 unicast
   send-community extended
   route-map RM_IN in
 neighbor 10.0.23.2
  remote-as 65003
  address-family ipv4 unicast
   send-community both
";
    let eos_r3 = "\
hostname r3
interface Ethernet1
 no switchport
 ip address 10.0.23.2/30
ip extcommunity-list expanded EXT_REGEX permit _65002:300_
route-map RM_EOS_IN permit 10
 match extcommunity EXT_REGEX
 set local-preference 333
route-map RM_EOS_IN deny 20
router bgp 65003
 router-id 192.0.2.3
 neighbor 10.0.23.1 remote-as 65002
 neighbor 10.0.23.1 route-map RM_EOS_IN in
";
    let r1 = lower_and_roundtrip(Platform::CiscoIos, ios_r1);
    let r2 = lower_and_roundtrip(Platform::CiscoNxos, nxos_r2);
    let r3 = lower_and_roundtrip(Platform::AristaEos, eos_r3);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2)
        .with_device("r3", r3);
    let dp = Dataplane::from_snapshot(&snap);

    let r3_route = dp
        .bgp_routes("r3", DEFAULT_VRF)
        .and_then(|m| m.get(&pfx("198.51.100.0/24")))
        .expect("r3 matched expanded extcommunity regex and permitted route");
    assert_eq!(r3_route.local_preference, 333);
    assert!(r3_route.communities.contains("65001:10"));
    assert!(r3_route.communities.contains("rt:65001:100"));
    assert!(r3_route.communities.contains("soo:65001:200"));
    assert!(r3_route.communities.contains("rt:65002:300"));
}

// ===========================================================================
// Part B.16 — LV#19: EIGRP-to-BGP Redistribution Includes EIGRP Connected Subnets
// ===========================================================================

#[test]
fn lv_19_ios_bgp_redistribute_eigrp_includes_eigrp_connected_interfaces() {
    let ios_r1 = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.0.12.1 255.255.255.252
interface GigabitEthernet0/1
 ip address 10.19.0.1 255.255.255.0
interface GigabitEthernet0/2
 ip address 10.29.0.1 255.255.255.0
router eigrp 10
 network 10.19.0.0 0.0.0.255
router bgp 65001
 bgp router-id 192.0.2.1
 redistribute eigrp 10
 neighbor 10.0.12.2 remote-as 65002
";
    let ios_r2 = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
router bgp 65002
 bgp router-id 192.0.2.2
 neighbor 10.0.12.1 remote-as 65001
";
    let r1 = lower_and_roundtrip(Platform::CiscoIos, ios_r1);
    let r2 = lower_and_roundtrip(Platform::CiscoIos, ios_r2);

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);

    // Confirm packed entry size ceilings and non-EOS local weight remain intact.
    assert!(size_of::<hier_config_dataplane::PackedRibEntry>() <= 12);
    assert!(size_of::<hier_config_dataplane::PackedBgpEntry>() <= 12);
    let r1_loc = dp.bgp_routes("r1", DEFAULT_VRF).expect("r1 bgp");
    assert_eq!(
        r1_loc.get(&pfx("10.19.0.0/24")).map(|r| r.weight),
        Some(LOCAL_BGP_WEIGHT)
    );
    let _ = RouteArena::new();

    let r2_bgp = dp.bgp_routes("r2", DEFAULT_VRF).expect("r2 bgp");
    assert!(
        r2_bgp.contains_key(&pfx("10.19.0.0/24")),
        "EIGRP-participating connected subnet 10.19.0.0/24 must be redistributed into BGP"
    );
    assert!(
        !r2_bgp.contains_key(&pfx("10.29.0.0/24")),
        "non-EIGRP connected subnet 10.29.0.0/24 must NOT be redistributed"
    );
}
