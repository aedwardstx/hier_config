//! End-to-end CLI-to-IR wiring, lossless round-trip reversibility, and
//! multi-vendor IR-to-CLI coverage guardrail tests.

use hier_config_codecs::{lower_tree, parse_cisco_asa_config, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    DEFAULT_VRF, EigrpSeedMetric, NeutralConfig, NeutralDeviceConfig, RenderMode, RenderOutput,
    StructureId, StructureKind,
};
use std::net::{IpAddr, Ipv4Addr};

fn lower_text(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw)
        .unwrap_or_else(|err| panic!("parse {platform:?} config failed: {err}"));
    lower_tree(&tree).unwrap_or_else(|err| panic!("lower {platform:?} config failed: {err}"))
}

fn render_config(cfg: &NeutralDeviceConfig, target: Platform, mode: RenderMode) -> RenderOutput {
    render_tree(cfg, target, mode)
        .unwrap_or_else(|err| panic!("render {target:?} ({mode:?}) failed: {err}"))
}

fn assert_lossless_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let lowered = lower_text(platform, raw);
    assert!(
        lowered.residual.is_empty(),
        "{platform:?} initial lowering left unexpected residual lines: {:?}",
        lowered
            .residual
            .tree
            .lines(lowered.residual.tree.root, false)
    );
    let rendered = render_config(&lowered, platform, RenderMode::Strict);
    let relowered = lower_tree(&rendered.tree)
        .unwrap_or_else(|err| panic!("re-lower {platform:?} rendered tree failed: {err}"));
    assert!(
        relowered.residual.is_empty(),
        "{platform:?} re-lowering left unexpected residual lines: {:?}",
        relowered
            .residual
            .tree
            .lines(relowered.residual.tree.root, false)
    );
    assert_eq!(
        relowered.neutral, lowered.neutral,
        "{platform:?} round-trip model mismatch"
    );
    lowered
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn cisco_ios_bgp_new_ir_fields_roundtrip() {
    let cfg = "\
ip as-path access-list 10 permit ^65100_
ip as-path access-list 20 permit ^$
router bgp 65001
 bgp router-id 192.0.2.1
 bgp maxas-limit 75
 bgp bestpath med missing-as-worst
 bgp redistribute-internal
 bgp default local-preference 250
 distance bgp 25 190 210
 maximum-paths 4
 maximum-paths ibgp 8
 neighbor EBGP peer-group
 neighbor EBGP remote-as 65100
 neighbor EBGP remove-private-as all replace-as
 neighbor EBGP filter-list 10 in
 neighbor EBGP filter-list 20 out
 neighbor 198.51.100.1 peer-group EBGP
 neighbor 198.51.100.2 remote-as 65200
 neighbor 198.51.100.2 remove-private-as all
 neighbor 198.51.100.2 filter-list 10 in
 neighbor 198.51.100.2 filter-list 20 out
";
    let lowered = assert_lossless_roundtrip(Platform::CiscoIos, cfg);
    let bgp = lowered
        .neutral
        .routing
        .bgp_processes
        .first()
        .expect("IOS BGP process");
    assert_eq!(bgp.distance_ebgp, Some(25));
    assert_eq!(bgp.distance_ibgp, Some(190));
    assert_eq!(bgp.distance_local, Some(210));
    assert_eq!(bgp.maxas_limit, Some(75));
    assert!(bgp.bestpath_med_missing_as_worst);
    assert!(bgp.redistribute_internal);
    assert_eq!(bgp.default_local_preference, Some(250));
    assert_eq!(bgp.maximum_paths, Some(4));
    assert_eq!(bgp.maximum_paths_ibgp, Some(8));

    let pg = bgp.peer_groups.get("EBGP").expect("EBGP peer-group");
    assert!(pg.remove_private_as);
    assert!(pg.remove_private_as_all);
    assert!(pg.remove_private_as_replace_as);
    assert_eq!(pg.filter_list_in.as_deref(), Some("10"));
    assert_eq!(pg.filter_list_out.as_deref(), Some("20"));

    let nbr2 = bgp
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
        .expect("neighbor 198.51.100.2");
    assert!(nbr2.remove_private_as);
    assert!(nbr2.remove_private_as_all);
    assert!(!nbr2.remove_private_as_replace_as);
    assert_eq!(nbr2.filter_list_in.as_deref(), Some("10"));
    assert_eq!(nbr2.filter_list_out.as_deref(), Some("20"));

    assert!(
        lowered
            .neutral
            .structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| r.target == StructureId::new(StructureKind::AsPathAccessList, "10")),
        "filter-list 10 must record an AsPathAccessList structure reference"
    );
}

#[test]
fn cisco_ios_ospf_distance_roundtrip() {
    let cfg = "\
router ospf 1
 router-id 192.0.2.10
 distance 95
router ospf 2
 router-id 192.0.2.20
 distance ospf intra-area 105 inter-area 105 external 130
router ospf 3
 router-id 192.0.2.30
 distance ospf external 140
";
    let lowered = assert_lossless_roundtrip(Platform::CiscoIos, cfg);

    let adv1 = lowered
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "1")
        .expect("ospf 1 advanced");
    assert_eq!(adv1.admin_distance, Some(95));
    assert_eq!(adv1.external_admin_distance, None);

    let adv2 = lowered
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "2")
        .expect("ospf 2 advanced");
    assert_eq!(adv2.admin_distance, Some(105));
    assert_eq!(adv2.external_admin_distance, Some(130));

    let adv3 = lowered
        .neutral
        .ospf_advanced_for(DEFAULT_VRF, "3")
        .expect("ospf 3 advanced");
    assert_eq!(adv3.admin_distance, None);
    assert_eq!(adv3.external_admin_distance, Some(140));
}

#[test]
fn cisco_ios_eigrp_multi_as_redistribute_default_metric_and_bgp_roundtrip() {
    let cfg = "\
route-map EIGRP_200_IN permit 10
 set tag 200
router bgp 65001
 bgp router-id 192.0.2.1
 bgp redistribute-internal
router eigrp 100
 eigrp router-id 192.0.2.1
 default-metric 10000 100 255 1 1500
 redistribute bgp 65001
 redistribute eigrp 200 metric 100000 10 255 1 1500 route-map EIGRP_200_IN
 redistribute eigrp 300
";
    let lowered = assert_lossless_roundtrip(Platform::CiscoIos, cfg);
    let eigrp = lowered
        .neutral
        .routing
        .eigrp_processes
        .first()
        .expect("IOS EIGRP 100");
    assert_eq!(
        eigrp.default_metric,
        Some(EigrpSeedMetric {
            bandwidth_kbps: 10_000,
            delay_tens_usec: 100,
            reliability: 255,
            load: 1,
            mtu: 1500,
        })
    );
    assert!(eigrp.redistribute_bgp);
    assert_eq!(eigrp.redistribute_eigrp.len(), 2);

    let e200 = eigrp
        .redistribute_eigrp
        .get(&200)
        .expect("redistribute eigrp 200");
    assert_eq!(
        e200.metric,
        Some(EigrpSeedMetric {
            bandwidth_kbps: 100_000,
            delay_tens_usec: 10,
            reliability: 255,
            load: 1,
            mtu: 1500,
        })
    );
    assert_eq!(e200.route_map.as_deref(), Some("EIGRP_200_IN"));

    let e300 = eigrp
        .redistribute_eigrp
        .get(&300)
        .expect("redistribute eigrp 300");
    assert_eq!(e300.metric, None);
    assert_eq!(e300.route_map, None);
}

#[test]
fn cisco_nxos_route_map_match_interface_and_bgp_knobs_roundtrip() {
    let cfg = "\
route-map RM_IFACE permit 10
 match interface Ethernet1/1 Ethernet1/2
 set local-preference 180
router bgp 65002
 router-id 192.0.2.2
 bestpath med missing-as-worst
 default-local-preference 220
 address-family ipv4 unicast
  maximum-paths 4
  maximum-paths ibgp 6
  distance 25 190 210
";
    let lowered = assert_lossless_roundtrip(Platform::CiscoNxos, cfg);
    let rm = lowered
        .neutral
        .policy
        .route_policies
        .get("RM_IFACE")
        .expect("RM_IFACE");
    assert_eq!(
        rm.statements[0].match_interfaces,
        vec!["Ethernet1/1".to_string(), "Ethernet1/2".to_string()]
    );

    let bgp = lowered
        .neutral
        .routing
        .bgp_processes
        .first()
        .expect("NX-OS BGP process");
    assert!(bgp.bestpath_med_missing_as_worst);
    assert_eq!(bgp.default_local_preference, Some(220));
    assert_eq!(bgp.maximum_paths, Some(4));
    assert_eq!(bgp.maximum_paths_ibgp, Some(6));
    assert_eq!(bgp.distance_ebgp, Some(25));
    assert_eq!(bgp.distance_ibgp, Some(190));
    assert_eq!(bgp.distance_local, Some(210));
}

#[test]
fn arista_eos_route_map_as_path_replace_all_and_bgp_knobs_roundtrip() {
    let cfg = "\
route-map RM_REPLACE permit 10
 set as-path match all replacement 65100
 set local-preference 150
router bgp 65003
 router-id 192.0.2.3
 bgp bestpath med missing-as-worst
 bgp default local-preference 200
 distance bgp 25 190 210
 maximum-paths 4
 maximum-paths ibgp 8
";
    let lowered = assert_lossless_roundtrip(Platform::AristaEos, cfg);
    let rm = lowered
        .neutral
        .policy
        .route_policies
        .get("RM_REPLACE")
        .expect("RM_REPLACE");
    assert_eq!(rm.statements[0].set_as_path_replace_all, Some(65100));

    let bgp = lowered
        .neutral
        .routing
        .bgp_processes
        .first()
        .expect("EOS BGP process");
    assert!(bgp.bestpath_med_missing_as_worst);
    assert_eq!(bgp.default_local_preference, Some(200));
    assert_eq!(bgp.distance_ebgp, Some(25));
    assert_eq!(bgp.distance_ibgp, Some(190));
    assert_eq!(bgp.distance_local, Some(210));
    assert_eq!(bgp.maximum_paths, Some(4));
    assert_eq!(bgp.maximum_paths_ibgp, Some(8));
}

#[test]
fn juniper_junos_ospf_external_preference_and_area_range_override_metric_roundtrip() {
    let cfg = "\
set protocols ospf preference 15
set protocols ospf external-preference 155
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0
set protocols ospf area 0.0.0.0 area-range 10.10.0.0/16 override-metric 42
";
    let lowered = assert_lossless_roundtrip(Platform::JuniperJunos, cfg);
    let ospf = lowered
        .neutral
        .routing
        .ospf_processes
        .first()
        .expect("Junos OSPF process");
    let adv = ospf.advanced.as_deref().expect("Junos OSPF advanced");
    assert_eq!(adv.admin_distance, Some(15));
    assert_eq!(adv.external_admin_distance, Some(155));
    assert_eq!(adv.area_ranges.len(), 1);
    assert_eq!(adv.area_ranges[0].override_metric(), Some(42));
}

#[test]
fn juniper_junos_1237_srx_address_excluded_zero_residual_and_strict_cross_vendor() {
    let junos_cfg = "\
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust interfaces ge-0/0/1.0
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match source-address 10.0.0.0/8
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match source-address-excluded
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match destination-address 203.0.113.0/24
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match destination-address-excluded
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match application any
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE then permit
";
    let lowered = assert_lossless_roundtrip(Platform::JuniperJunos, junos_cfg);
    let rule = lowered
        .neutral
        .zone_policies()
        .iter()
        .find(|r| r.name == "EXCLUDE_RULE")
        .expect("EXCLUDE_RULE");
    assert!(rule.negate_src_addresses);
    assert!(rule.negate_dst_addresses);

    // Strict cross-vendor render from FortiOS negation policy -> Junos SRX must succeed
    // with zero residual flags and emit native `source-address-excluded` / `destination-address-excluded`.
    let fortios_cfg = "\
config firewall address
    edit \"INTERNAL\"
        set subnet 10.0.0.0 255.0.0.0
    next
    edit \"BLOCKED\"
        set subnet 203.0.113.0 255.255.255.0
    next
end
config firewall policy
    edit 1
        set name \"NEGATED_XFORM\"
        set srcintf \"port1\"
        set dstintf \"port2\"
        set srcaddr \"INTERNAL\"
        set dstaddr \"BLOCKED\"
        set srcaddr-negate enable
        set dstaddr-negate enable
        set action accept
        set service \"ALL\"
    next
end
";
    let fortios_lowered = lower_text(Platform::FortinetFortios, fortios_cfg);
    let f_rule = fortios_lowered
        .neutral
        .zone_policies()
        .first()
        .expect("FortiOS zone policy");
    assert!(f_rule.negate_src_addresses);
    assert!(f_rule.negate_dst_addresses);

    let xvendor_junos = render_config(&fortios_lowered, Platform::JuniperJunos, RenderMode::Strict);
    let junos_lines = xvendor_junos.tree.lines(xvendor_junos.tree.root, false);
    assert!(
        junos_lines
            .iter()
            .any(|l| l.contains("match source-address-excluded")),
        "cross-vendor strict Junos emit must include source-address-excluded: {junos_lines:?}"
    );
    assert!(
        junos_lines
            .iter()
            .any(|l| l.contains("match destination-address-excluded")),
        "cross-vendor strict Junos emit must include destination-address-excluded: {junos_lines:?}"
    );

    let relowered_junos = lower_tree(&xvendor_junos.tree).expect("re-lower cross-vendor Junos");
    assert!(relowered_junos.residual.is_empty());
    let j_rule = relowered_junos
        .neutral
        .zone_policies()
        .first()
        .expect("relowered Junos rule");
    assert!(j_rule.negate_src_addresses);
    assert!(j_rule.negate_dst_addresses);
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn ir_to_cli_coverage_guardrail() {
    let ios = lower_text(
        Platform::CiscoIos,
        "\
hostname ios-core
ip as-path access-list 10 permit ^65100_
route-map RM_EIGRP permit 10
 set tag 100
router ospf 1
 router-id 192.0.2.1
 distance ospf intra-area 105 inter-area 105 external 130
router eigrp 100
 eigrp router-id 192.0.2.1
 default-metric 10000 100 255 1 1500
 redistribute bgp 65001
 redistribute eigrp 200 metric 100000 10 255 1 1500 route-map RM_EIGRP
 redistribute eigrp 300
router bgp 65001
 bgp router-id 192.0.2.1
 bgp maxas-limit 50
 bgp bestpath med missing-as-worst
 bgp redistribute-internal
 bgp default local-preference 200
 distance bgp 25 190 210
 maximum-paths 4
 maximum-paths ibgp 6
 neighbor 198.51.100.1 remote-as 65100
 neighbor 198.51.100.1 remove-private-as all replace-as
 neighbor 198.51.100.1 filter-list 10 in
 neighbor 198.51.100.1 filter-list 10 out
",
    );

    let nxos = lower_text(
        Platform::CiscoNxos,
        "\
hostname nxos-leaf
route-map RM_NX permit 10
 match interface Ethernet1/1
 set local-preference 160
router bgp 65002
 router-id 192.0.2.2
 bestpath med missing-as-worst
 default-local-preference 210
 address-family ipv4 unicast
  maximum-paths 4
  maximum-paths ibgp 4
  distance 20 200 200
",
    );

    let xr = lower_text(
        Platform::CiscoXr,
        "\
hostname xr-edge
interface GigabitEthernet0/0/0/0
 ipv4 address 192.0.2.3/30
router bgp 65003
 bgp router-id 192.0.2.3
 neighbor 192.0.2.4
  remote-as 65004
",
    );

    let eos = lower_text(
        Platform::AristaEos,
        "\
hostname eos-spine
route-map RM_EOS permit 10
 set as-path match all replacement 65100
router bgp 65004
 router-id 192.0.2.4
 bgp bestpath med missing-as-worst
 bgp default local-preference 190
 distance bgp 20 200 200
 maximum-paths 8
 maximum-paths ibgp 8
",
    );

    let junos = lower_text(
        Platform::JuniperJunos,
        "\
set system host-name junos-srx
set protocols ospf external-preference 155
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0
set protocols ospf area 0.0.0.0 area-range 10.10.0.0/16 override-metric 42
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust interfaces ge-0/0/1.0
set security policies from-zone trust to-zone untrust policy P1 match source-address 10.0.0.0/8
set security policies from-zone trust to-zone untrust policy P1 match source-address-excluded
set security policies from-zone trust to-zone untrust policy P1 match destination-address 203.0.113.0/24
set security policies from-zone trust to-zone untrust policy P1 match destination-address-excluded
set security policies from-zone trust to-zone untrust policy P1 match application any
set security policies from-zone trust to-zone untrust policy P1 then permit
",
    );

    let fortios = lower_text(
        Platform::FortinetFortios,
        "\
config system global
    set hostname \"fgt-fw\"
end
config firewall address
    edit \"NET_A\"
        set subnet 10.1.0.0 255.255.0.0
    next
end
config firewall policy
    edit 1
        set name \"ALLOW_A\"
        set srcintf \"port1\"
        set dstintf \"port2\"
        set srcaddr \"NET_A\"
        set dstaddr \"all\"
        set srcaddr-negate enable
        set action accept
        set service \"ALL\"
    next
end
",
    );

    let asa_model = parse_cisco_asa_config(
        "\
hostname asa-fw
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 198.51.100.10 255.255.255.0
 no shutdown
access-list OUTSIDE_IN extended permit tcp any host 198.51.100.20 eq 443
access-group OUTSIDE_IN in interface outside
",
    );

    let corpus: Vec<&NeutralConfig> = vec![
        &ios.neutral,
        &nxos.neutral,
        &xr.neutral,
        &eos.neutral,
        &junos.neutral,
        &fortios.neutral,
        &asa_model,
    ];

    // Guardrail assertions: every newly wired routing/firewall IR knob MUST be
    // populated from real vendor CLI parsing across the multi-vendor corpus.
    assert!(
        corpus.iter().any(|m| m
            .routing
            .bgp_processes
            .iter()
            .any(|b| b.distance_ebgp.is_some()
                && b.distance_ibgp.is_some()
                && b.distance_local.is_some())),
        "BgpProcess.distance_{{ebgp,ibgp,local}} not exercised by CLI corpus"
    );
    assert!(
        corpus.iter().any(|m| m
            .routing
            .bgp_processes
            .iter()
            .any(|b| b.maxas_limit.is_some())),
        "BgpProcess.maxas_limit not exercised by CLI corpus"
    );
    assert!(
        corpus.iter().any(|m| m
            .routing
            .bgp_processes
            .iter()
            .any(|b| b.bestpath_med_missing_as_worst)),
        "BgpProcess.bestpath_med_missing_as_worst not exercised by CLI corpus"
    );
    assert!(
        corpus.iter().any(|m| m
            .routing
            .bgp_processes
            .iter()
            .any(|b| b.redistribute_internal)),
        "BgpProcess.redistribute_internal not exercised by CLI corpus"
    );
    assert!(
        corpus.iter().any(|m| m
            .routing
            .bgp_processes
            .iter()
            .any(|b| b.default_local_preference.is_some())),
        "BgpProcess.default_local_preference not exercised by CLI corpus"
    );
    assert!(
        corpus.iter().any(|m| m
            .routing
            .bgp_processes
            .iter()
            .any(|b| b.maximum_paths.is_some() && b.maximum_paths_ibgp.is_some())),
        "BgpProcess.maximum_paths / maximum_paths_ibgp not exercised by CLI corpus"
    );
    assert!(
        corpus
            .iter()
            .any(|m| m.routing.bgp_processes.iter().any(|b| {
                b.neighbors.values().any(|n| {
                    n.remove_private_as && n.remove_private_as_all && n.remove_private_as_replace_as
                })
            })),
        "BgpNeighbor.remove_private_as{{,_all,_replace_as}} not exercised by CLI corpus"
    );
    assert!(
        corpus
            .iter()
            .any(|m| m.routing.bgp_processes.iter().any(|b| {
                b.neighbors
                    .values()
                    .any(|n| n.filter_list_in.is_some() && n.filter_list_out.is_some())
            })),
        "BgpNeighbor.filter_list_{{in,out}} not exercised by CLI corpus"
    );
    assert!(
        corpus.iter().any(|m| m
            .routing
            .ospf_processes
            .iter()
            .filter_map(|p| p.advanced.as_deref())
            .any(|a| a.admin_distance.is_some() && a.external_admin_distance.is_some())),
        "OspfAdvancedConfig.{{admin_distance,external_admin_distance}} not exercised by CLI corpus"
    );
    assert!(
        corpus.iter().any(|m| m
            .routing
            .ospf_processes
            .iter()
            .filter_map(|p| p.advanced.as_deref())
            .any(|a| a.area_ranges.iter().any(|r| r.override_metric().is_some()))),
        "OspfAreaRange.override_metric not exercised by CLI corpus"
    );
    assert!(
        corpus
            .iter()
            .any(|m| m.routing.eigrp_processes.iter().any(|e| {
                e.default_metric.is_some() && e.redistribute_bgp && e.redistribute_eigrp.len() >= 2
            })),
        "EigrpProcess.{{default_metric,redistribute_bgp,redistribute_eigrp}} not exercised by CLI corpus"
    );
    assert!(
        corpus.iter().any(|m| m
            .policy
            .route_policies
            .values()
            .any(|rp| { rp.statements.iter().any(|s| !s.match_interfaces.is_empty()) })),
        "RoutePolicyStatement.match_interfaces not exercised by CLI corpus"
    );
    assert!(
        corpus
            .iter()
            .any(|m| m.policy.route_policies.values().any(|rp| {
                rp.statements
                    .iter()
                    .any(|s| s.set_as_path_replace_all.is_some())
            })),
        "RoutePolicyStatement.set_as_path_replace_all not exercised by CLI corpus"
    );
    assert!(
        corpus.iter().any(|m| m
            .zone_policies()
            .iter()
            .any(|z| z.negate_src_addresses && z.negate_dst_addresses)),
        "ZonePolicyRule.{{negate_src_addresses,negate_dst_addresses}} not exercised by CLI corpus"
    );
    assert!(
        !asa_model
            .ipv4_acls()
            .is_none_or(std::collections::BTreeMap::is_empty)
            && !xr.neutral.routing.bgp_processes.is_empty(),
        "ASA and XR corpus entries must populate modeled IR structures"
    );
}
