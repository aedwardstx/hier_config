//! End-to-end CLI-to-IR wiring, lossless round-trip reversibility, and
//! multi-vendor IR-to-CLI coverage guardrail tests.

use crate::common::{
    assert_all, assert_eqs, assert_zero_residual_roundtrip as assert_lossless_roundtrip, bgp0,
    has_ref, ip4, lower_raw as lower_text, ospf0, render_config, strs, tree_lines,
};
use hier_config_codecs::{lower_tree, parse_cisco_asa_config};
use hier_config_core::Platform;
use hier_config_ir::{DEFAULT_VRF, EigrpSeedMetric, NeutralConfig, RenderMode, StructureKind};

type CorpusCheck = (&'static str, fn(&NeutralConfig) -> bool);

const IOS_BGP_CFG: &str = "\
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

const IOS_OSPF_CFG: &str = "\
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

const IOS_EIGRP_CFG: &str = "\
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

const NXOS_BGP_CFG: &str = "\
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

const EOS_BGP_CFG: &str = "\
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

const JUNOS_OSPF_CFG: &str = "\
set protocols ospf preference 15
set protocols ospf external-preference 155
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0
set protocols ospf area 0.0.0.0 area-range 10.10.0.0/16 override-metric 42
";

const JUNOS_SRX_CFG: &str = "\
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust interfaces ge-0/0/1.0
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match source-address 10.0.0.0/8
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match source-address-excluded
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match destination-address 203.0.113.0/24
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match destination-address-excluded
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match application any
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE then permit
";

const FORTIOS_NEG_CFG: &str = "\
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

#[test]
#[allow(clippy::cognitive_complexity)]
fn cisco_ios_bgp_new_ir_fields_roundtrip() {
    let lowered = assert_lossless_roundtrip(Platform::CiscoIos, IOS_BGP_CFG);
    let bgp = bgp0(&lowered.neutral);
    let pg = &bgp.peer_groups["EBGP"];
    let nbr2 = &bgp.neighbors[&ip4(198, 51, 100, 2)];
    assert_all!(
        bgp.bestpath_med_missing_as_worst; bgp.redistribute_internal;
        pg.remove_private_as; pg.remove_private_as_all; pg.remove_private_as_replace_as;
        nbr2.remove_private_as; nbr2.remove_private_as_all; !nbr2.remove_private_as_replace_as;
        has_ref(&lowered.neutral, StructureKind::AsPathAccessList, "10");
    );
    assert_eqs!(
        bgp.distance_ebgp => Some(25); bgp.distance_ibgp => Some(190); bgp.distance_local => Some(210);
        bgp.maxas_limit => Some(75); bgp.default_local_preference => Some(250);
        bgp.maximum_paths => Some(4); bgp.maximum_paths_ibgp => Some(8);
        pg.filter_list_in.as_deref() => Some("10"); pg.filter_list_out.as_deref() => Some("20");
        nbr2.filter_list_in.as_deref() => Some("10"); nbr2.filter_list_out.as_deref() => Some("20");
    );
}

#[test]
fn cisco_ios_ospf_distance_roundtrip() {
    let lowered = assert_lossless_roundtrip(Platform::CiscoIos, IOS_OSPF_CFG);
    for (pid, ad, ext) in [
        ("1", Some(95), None),
        ("2", Some(105), Some(130)),
        ("3", None, Some(140)),
    ] {
        let adv = lowered
            .neutral
            .ospf_advanced_for(DEFAULT_VRF, pid)
            .expect(pid);
        assert_eqs!(adv.admin_distance => ad; adv.external_admin_distance => ext);
    }
}

#[test]
fn cisco_ios_eigrp_multi_as_redistribute_default_metric_and_bgp_roundtrip() {
    let lowered = assert_lossless_roundtrip(Platform::CiscoIos, IOS_EIGRP_CFG);
    let eigrp = &lowered.neutral.routing.eigrp_processes[0];
    let metric = |bw, dly| EigrpSeedMetric {
        bandwidth_kbps: bw,
        delay_tens_usec: dly,
        reliability: 255,
        load: 1,
        mtu: 1500,
    };
    let (e200, e300) = (
        &eigrp.redistribute_eigrp[&200],
        &eigrp.redistribute_eigrp[&300],
    );
    assert!(eigrp.redistribute_bgp);
    assert_eqs!(
        eigrp.default_metric => Some(metric(10_000, 100));
        eigrp.redistribute_eigrp.len() => 2;
        e200.metric => Some(metric(100_000, 10));
        e200.route_map.as_deref() => Some("EIGRP_200_IN");
        e300.metric => None; e300.route_map => None;
    );
}

#[test]
fn cisco_nxos_route_map_match_interface_and_bgp_knobs_roundtrip() {
    let lowered = assert_lossless_roundtrip(Platform::CiscoNxos, NXOS_BGP_CFG);
    let bgp = bgp0(&lowered.neutral);
    assert!(bgp.bestpath_med_missing_as_worst);
    assert_eqs!(
        lowered.neutral.policy.route_policies["RM_IFACE"].statements[0].match_interfaces => strs(&["Ethernet1/1", "Ethernet1/2"]);
        bgp.default_local_preference => Some(220);
        bgp.maximum_paths => Some(4); bgp.maximum_paths_ibgp => Some(6);
        bgp.distance_ebgp => Some(25); bgp.distance_ibgp => Some(190); bgp.distance_local => Some(210);
    );
}

#[test]
fn arista_eos_route_map_as_path_replace_all_and_bgp_knobs_roundtrip() {
    let lowered = assert_lossless_roundtrip(Platform::AristaEos, EOS_BGP_CFG);
    let bgp = bgp0(&lowered.neutral);
    assert!(bgp.bestpath_med_missing_as_worst);
    assert_eqs!(
        lowered.neutral.policy.route_policies["RM_REPLACE"].statements[0].set_as_path_replace_all => Some(65100);
        bgp.default_local_preference => Some(200);
        bgp.distance_ebgp => Some(25); bgp.distance_ibgp => Some(190); bgp.distance_local => Some(210);
        bgp.maximum_paths => Some(4); bgp.maximum_paths_ibgp => Some(8);
    );
}

#[test]
fn juniper_junos_ospf_external_preference_and_area_range_override_metric_roundtrip() {
    let lowered = assert_lossless_roundtrip(Platform::JuniperJunos, JUNOS_OSPF_CFG);
    let adv = ospf0(&lowered.neutral)
        .advanced
        .as_deref()
        .expect("Junos OSPF advanced");
    assert_eqs!(
        adv.admin_distance => Some(15); adv.external_admin_distance => Some(155);
        adv.area_ranges.len() => 1; adv.area_ranges[0].override_metric() => Some(42);
    );
}

#[test]
fn juniper_junos_1237_srx_address_excluded_zero_residual_and_strict_cross_vendor() {
    let lowered = assert_lossless_roundtrip(Platform::JuniperJunos, JUNOS_SRX_CFG);
    let rule = lowered
        .neutral
        .zone_policies()
        .iter()
        .find(|r| r.name == "EXCLUDE_RULE")
        .expect("EXCLUDE_RULE");
    let fortios_lowered = lower_text(Platform::FortinetFortios, FORTIOS_NEG_CFG);
    let f_rule = &fortios_lowered.neutral.zone_policies()[0];
    let xvendor_junos = render_config(&fortios_lowered, Platform::JuniperJunos, RenderMode::Strict);
    let junos_lines = tree_lines(&xvendor_junos.tree);
    let relowered_junos = lower_tree(&xvendor_junos.tree).expect("re-lower cross-vendor Junos");
    let j_rule = &relowered_junos.neutral.zone_policies()[0];
    assert_all!(
        rule.negate_src_addresses; rule.negate_dst_addresses;
        f_rule.negate_src_addresses; f_rule.negate_dst_addresses;
        junos_lines.iter().any(|l| l.contains("match source-address-excluded"));
        junos_lines.iter().any(|l| l.contains("match destination-address-excluded"));
        relowered_junos.residual.is_empty();
        j_rule.negate_src_addresses; j_rule.negate_dst_addresses;
    );
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn ir_to_cli_coverage_guardrail() {
    let ios_bgp = lower_text(Platform::CiscoIos, IOS_BGP_CFG);
    let ios_ospf = lower_text(Platform::CiscoIos, IOS_OSPF_CFG);
    let ios_eigrp = lower_text(Platform::CiscoIos, IOS_EIGRP_CFG);
    let nxos = lower_text(Platform::CiscoNxos, NXOS_BGP_CFG);
    let xr = lower_text(
        Platform::CiscoXr,
        "hostname xr-edge\ninterface GigabitEthernet0/0/0/0\n ipv4 address 192.0.2.3/30\nrouter bgp 65003\n bgp router-id 192.0.2.3\n neighbor 192.0.2.4\n  remote-as 65004\n",
    );
    let eos = lower_text(Platform::AristaEos, EOS_BGP_CFG);
    let junos_ospf = lower_text(Platform::JuniperJunos, JUNOS_OSPF_CFG);
    let junos_srx = lower_text(Platform::JuniperJunos, JUNOS_SRX_CFG);
    let fortios = lower_text(Platform::FortinetFortios, FORTIOS_NEG_CFG);
    let asa_model = parse_cisco_asa_config(
        "hostname asa-fw\ninterface GigabitEthernet0/0\n nameif outside\n security-level 0\n ip address 198.51.100.10 255.255.255.0\n no shutdown\naccess-list OUTSIDE_IN extended permit tcp any host 198.51.100.20 eq 443\naccess-group OUTSIDE_IN in interface outside\n",
    );
    let corpus: Vec<&NeutralConfig> = vec![
        &ios_bgp.neutral,
        &ios_ospf.neutral,
        &ios_eigrp.neutral,
        &nxos.neutral,
        &xr.neutral,
        &eos.neutral,
        &junos_ospf.neutral,
        &junos_srx.neutral,
        &fortios.neutral,
        &asa_model,
    ];
    let checks: &[CorpusCheck] = &[
        ("BgpProcess.distance_{ebgp,ibgp,local}", |m| {
            m.routing.bgp_processes.iter().any(|b| {
                b.distance_ebgp.is_some() && b.distance_ibgp.is_some() && b.distance_local.is_some()
            })
        }),
        ("BgpProcess.maxas_limit", |m| {
            m.routing
                .bgp_processes
                .iter()
                .any(|b| b.maxas_limit.is_some())
        }),
        ("BgpProcess.bestpath_med_missing_as_worst", |m| {
            m.routing
                .bgp_processes
                .iter()
                .any(|b| b.bestpath_med_missing_as_worst)
        }),
        ("BgpProcess.redistribute_internal", |m| {
            m.routing
                .bgp_processes
                .iter()
                .any(|b| b.redistribute_internal)
        }),
        ("BgpProcess.default_local_preference", |m| {
            m.routing
                .bgp_processes
                .iter()
                .any(|b| b.default_local_preference.is_some())
        }),
        ("BgpProcess.maximum_paths{_ibgp}", |m| {
            m.routing
                .bgp_processes
                .iter()
                .any(|b| b.maximum_paths.is_some() && b.maximum_paths_ibgp.is_some())
        }),
        ("BgpNeighbor.remove_private_as*", |m| {
            m.routing.bgp_processes.iter().any(|b| {
                b.neighbors.values().any(|n| {
                    n.remove_private_as && n.remove_private_as_all && n.remove_private_as_replace_as
                })
            })
        }),
        ("BgpNeighbor.filter_list_{in,out}", |m| {
            m.routing.bgp_processes.iter().any(|b| {
                b.neighbors
                    .values()
                    .any(|n| n.filter_list_in.is_some() && n.filter_list_out.is_some())
            })
        }),
        ("OspfAdvancedConfig.admin_distance*", |m| {
            m.routing
                .ospf_processes
                .iter()
                .filter_map(|p| p.advanced.as_deref())
                .any(|a| a.admin_distance.is_some() && a.external_admin_distance.is_some())
        }),
        ("OspfAreaRange.override_metric", |m| {
            m.routing
                .ospf_processes
                .iter()
                .filter_map(|p| p.advanced.as_deref())
                .any(|a| a.area_ranges.iter().any(|r| r.override_metric().is_some()))
        }),
        ("EigrpProcess.{default_metric,redistribute_*}", |m| {
            m.routing.eigrp_processes.iter().any(|e| {
                e.default_metric.is_some() && e.redistribute_bgp && e.redistribute_eigrp.len() >= 2
            })
        }),
        ("RoutePolicyStatement.match_interfaces", |m| {
            m.policy
                .route_policies
                .values()
                .any(|rp| rp.statements.iter().any(|s| !s.match_interfaces.is_empty()))
        }),
        ("RoutePolicyStatement.set_as_path_replace_all", |m| {
            m.policy.route_policies.values().any(|rp| {
                rp.statements
                    .iter()
                    .any(|s| s.set_as_path_replace_all.is_some())
            })
        }),
        ("ZonePolicyRule.negate_*_addresses", |m| {
            m.zone_policies()
                .iter()
                .any(|z| z.negate_src_addresses && z.negate_dst_addresses)
        }),
    ];
    for &(label, pred) in checks {
        assert!(
            corpus.iter().any(|m| pred(m)),
            "{label} not exercised by CLI corpus"
        );
    }
    assert!(
        !asa_model
            .ipv4_acls()
            .is_none_or(hier_config_ir::CatalogMap::is_empty)
            && !xr.neutral.routing.bgp_processes.is_empty()
    );
}
