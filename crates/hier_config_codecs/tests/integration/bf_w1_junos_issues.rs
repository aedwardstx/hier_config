//! Batfish Wave 1 Juniper Junos codec regression tests (22 issues).
//!
//! Covers:
//! - P0: #6187
//! - P1: #8577, #4849, #3437, #5036, #2972, #1792
//! - P2 High: #10400, #6411, #3636, #5986, #6185, #8321, #1607, #1606, #1238, #5686
//! - P2 Medium: #10488, #6576, #4850, #7950, #2837

use hier_config_codecs::platforms::juniper_junos::{
    JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER, JUNOS_ISIS_DEFAULT_PRIORITY,
    junos_isis_default_hold_time_secs, junos_wildcard_matches, parse_junos_dscp,
    translate_junos_community_regex,
};
use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, IpPrefix, IpProtocol, Ipv4Prefix, NeutralDeviceConfig, PortRange, RenderMode,
    RoutePolicyAction, StpMode, StructureId, StructureKind, SwitchportMode, VlanRewrite,
    prefix_list_matches,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

fn lower_junos(raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(Platform::JuniperJunos, raw).expect("parse Junos config");
    hier_config_codecs::lower_tree_with_opts(
        &tree,
        hier_config_ir::LoweringOptions::full().with_retain_provenance(true),
    )
    .expect("lower Junos config")
}

fn render_lines(lowered: &NeutralDeviceConfig) -> Vec<String> {
    let rendered =
        render_tree(lowered, Platform::JuniperJunos, RenderMode::Strict).expect("strict render");
    rendered.tree.lines(rendered.tree.root, false)
}

#[test]
fn test_junos_6187_deactivate_excludes_interfaces_and_policy_actions() {
    let cfg = "\
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30
set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/30
deactivate interfaces ge-0/0/1
set policy-options policy-statement EXPORT term T1 from prefix-list PL1
set policy-options policy-statement EXPORT term T1 then accept
set policy-options policy-statement EXPORT term T2 then reject
deactivate policy-options policy-statement EXPORT term T1 then accept
";
    let lowered = lower_junos(cfg);
    assert!(lowered.neutral.interfaces.contains_key("ge-0/0/0.0"));
    assert!(
        !lowered.neutral.interfaces.contains_key("ge-0/0/1.0"),
        "deactivated interface ge-0/0/1 must be excluded from active modeling"
    );

    let pol = lowered
        .neutral
        .policy
        .route_policies
        .get("EXPORT")
        .expect("EXPORT policy");
    // T1's `then accept` was deactivated, so only T2 has an active action.
    assert_eq!(pol.statements.len(), 1);
    assert_eq!(pol.statements[0].name.as_deref(), Some("T2"));
    assert_eq!(pol.statements[0].action, RoutePolicyAction::Deny);

    // Lossless round-trip preserves deactivate statement and deactivated lines in residual.
    let lines = render_lines(&lowered);
    assert!(lines.iter().any(|l| l == "deactivate interfaces ge-0/0/1"));
    assert!(
        lines
            .iter()
            .any(|l| l == "deactivate policy-options policy-statement EXPORT term T1 then accept")
    );
}

#[test]
fn test_junos_8577_prefix_list_apply_path_expansion() {
    let cfg = "\
set routing-options autonomous-system 65001
set protocols bgp group EBGP neighbor 192.0.2.1 peer-as 65002
set protocols bgp group EBGP neighbor 192.0.2.5 peer-as 65003
set protocols bgp group IBGP neighbor 10.0.0.2 peer-as 65001
set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.1/24
set policy-options prefix-list BGP_PEERS apply-path \"protocols bgp group <*> neighbor <*>\"
set policy-options prefix-list LOCAL_IFACES apply-path \"interfaces <*> unit <*> family inet address <*>\"
";
    let lowered = lower_junos(cfg);

    let bgp_pl = lowered
        .neutral
        .policy
        .prefix_lists
        .get("BGP_PEERS")
        .expect("BGP_PEERS prefix-list");
    let bgp_prefixes: BTreeSet<String> = bgp_pl
        .entries
        .iter()
        .map(|e| e.prefix.to_string())
        .collect();
    assert_eq!(
        bgp_prefixes,
        BTreeSet::from([
            "10.0.0.2/32".to_string(),
            "192.0.2.1/32".to_string(),
            "192.0.2.5/32".to_string(),
        ])
    );

    let iface_pl = lowered
        .neutral
        .policy
        .prefix_lists
        .get("LOCAL_IFACES")
        .expect("LOCAL_IFACES prefix-list");
    assert_eq!(iface_pl.entries.len(), 1);
    assert_eq!(iface_pl.entries[0].prefix.to_string(), "172.16.1.1/24");

    let lines = render_lines(&lowered);
    assert!(lines.iter().any(|l| l.contains("apply-path")));
}

#[test]
fn test_junos_4849_interface_range_wildcards_and_char_classes() {
    assert!(junos_wildcard_matches("xe-*/0/*", "xe-0/0/1"));
    assert!(junos_wildcard_matches("xe-*/0/*", "xe-2/0/47"));
    assert!(!junos_wildcard_matches("xe-*/0/*", "xe-0/1/1"));
    assert!(junos_wildcard_matches("ge-0/0/[0-47]", "ge-0/0/0"));
    assert!(junos_wildcard_matches("ge-0/0/[0-47]", "ge-0/0/4"));
    assert!(junos_wildcard_matches("ge-0/0/[0-47]", "ge-0/0/7"));
    assert!(!junos_wildcard_matches("ge-0/0/[0-47]", "ge-0/0/5"));

    let cfg = "\
set vlans ACCESS vlan-id 100
set interfaces xe-0/0/1 description Uplink1
set interfaces xe-1/0/2 description Uplink2
set interfaces xe-0/1/3 description OtherFpc
set interfaces interface-range UPLINKS member \"xe-*/0/*\"
set interfaces interface-range UPLINKS mtu 9000
set interfaces interface-range EDGE member \"ge-0/0/[0-27]\"
set interfaces interface-range EDGE unit 0 family ethernet-switching interface-mode access
set interfaces interface-range EDGE unit 0 family ethernet-switching vlan members ACCESS
";
    let lowered = lower_junos(cfg);
    assert_eq!(
        lowered
            .neutral
            .interfaces
            .get("xe-0/0/1")
            .and_then(|i| i.mtu),
        Some(9000)
    );
    assert_eq!(
        lowered
            .neutral
            .interfaces
            .get("xe-1/0/2")
            .and_then(|i| i.mtu),
        Some(9000)
    );
    assert_eq!(
        lowered
            .neutral
            .interfaces
            .get("xe-0/1/3")
            .and_then(|i| i.mtu),
        None
    );

    for port in ["ge-0/0/0.0", "ge-0/0/1.0", "ge-0/0/2.0", "ge-0/0/7.0"] {
        let iface = lowered
            .neutral
            .interfaces
            .get(port)
            .unwrap_or_else(|| panic!("expected expanded member {port}"));
        assert_eq!(iface.switchport_mode(), Some(SwitchportMode::Access));
        assert_eq!(iface.access_vlan(), Some(100));
    }
    assert!(!lowered.neutral.interfaces.contains_key("ge-0/0/5.0"));
}

#[test]
fn test_junos_3437_apply_groups_mtu_and_disable_physical_and_logical() {
    let cfg = "\
set groups IFACE_DEFAULTS interfaces <*> mtu 9192
set groups IFACE_DEFAULTS interfaces <ge-*> disable
set apply-groups IFACE_DEFAULTS
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30
set interfaces xe-0/0/0 unit 0 family inet address 10.0.1.1/30
set interfaces xe-0/0/1 mtu 1500
set interfaces xe-0/0/1 unit 0 family inet address 10.0.2.1/30
";
    let lowered = lower_junos(cfg);

    let ge0 = lowered
        .neutral
        .interfaces
        .get("ge-0/0/0.0")
        .expect("ge-0/0/0.0");
    assert_eq!(ge0.mtu, Some(9192));
    assert!(
        !ge0.is_enabled(),
        "ge-* disable must propagate to logical unit"
    );

    let xe0 = lowered
        .neutral
        .interfaces
        .get("xe-0/0/0.0")
        .expect("xe-0/0/0.0");
    assert_eq!(xe0.mtu, Some(9192));
    assert!(xe0.is_enabled());

    // Explicit MTU on xe-0/0/1 must not be overwritten by apply-groups (nor on its logical unit).
    let xe1_phys = lowered
        .neutral
        .interfaces
        .get("xe-0/0/1")
        .expect("xe-0/0/1");
    assert_eq!(xe1_phys.mtu, Some(1500));
    let xe1_unit = lowered
        .neutral
        .interfaces
        .get("xe-0/0/1.0")
        .expect("xe-0/0/1.0");
    assert_ne!(
        xe1_unit.mtu,
        Some(9192),
        "apply-groups physical MTU must not override explicit physical MTU on logical unit"
    );
}

#[test]
fn test_junos_5036_evpn_vxlan_vtep_vni_encapsulate_inner_vlan() {
    let cfg = "\
set interfaces lo0 unit 0 family inet address 192.0.2.10/32
set switch-options vtep-source-interface lo0.0
set vlans V100 vlan-id 100
set vlans V100 vxlan vni 10100
set vlans V100 vxlan encapsulate-inner-vlan
set protocols evpn encapsulation vxlan
set protocols evpn vni-options vni 10100 vrf-target target:65001:10100
set routing-instances TENANT1 instance-type vrf
set routing-instances TENANT1 vtep-source-interface lo0.0
set routing-instances TENANT1 protocols evpn ip-prefix-routes vni 50001
";
    let lowered = lower_junos(cfg);

    let l2 = lowered
        .neutral
        .vxlan_vnis()
        .and_then(|m| m.get(&10100))
        .expect("L2 VNI 10100");
    assert!(!l2.is_l3);
    assert_eq!(l2.vlan, Some(100));
    assert_eq!(l2.source_interface.as_deref(), Some("lo0.0"));
    assert_eq!(l2.vtep_ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))));
    assert!(l2.import_rts.contains("65001:10100"));
    assert!(l2.export_rts.contains("65001:10100"));

    let l3 = lowered
        .neutral
        .vxlan_vnis()
        .and_then(|m| m.get(&50001))
        .expect("L3 VNI 50001");
    assert!(l3.is_l3);
    assert_eq!(l3.vrf.as_deref(), Some("TENANT1"));
    assert_eq!(l3.source_interface.as_deref(), Some("lo0.0"));

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l == "set vlans V100 vxlan encapsulate-inner-vlan")
    );
}

#[test]
fn test_junos_2972_route_filter_per_line_actions_and_longest_match() {
    let cfg = "\
set policy-options policy-statement FILTER_IN term T1 from route-filter 10.0.0.0/8 orlonger accept
set policy-options policy-statement FILTER_IN term T1 from route-filter 10.1.0.0/16 exact reject
set policy-options policy-statement FILTER_IN term T1 from route-filter 10.1.2.0/24 exact accept
";
    let lowered = lower_junos(cfg);
    let pol = lowered
        .neutral
        .policy
        .route_policies
        .get("FILTER_IN")
        .expect("FILTER_IN policy");
    // Longest-match order: /24 (Permit) -> /16 (Deny) -> /8 (Permit).
    assert_eq!(pol.statements.len(), 3);
    assert_eq!(pol.statements[0].action, RoutePolicyAction::Permit);
    assert_eq!(pol.statements[1].action, RoutePolicyAction::Deny);
    assert_eq!(pol.statements[2].action, RoutePolicyAction::Permit);

    let p24: IpPrefix = "10.1.2.0/24".parse().unwrap();
    let p16: IpPrefix = "10.1.0.0/16".parse().unwrap();
    let p24_other: IpPrefix = "10.2.0.0/24".parse().unwrap();

    // Evaluate statements in order (first match wins, matching Junos longest-match).
    let eval = |cand: IpPrefix| -> Option<RoutePolicyAction> {
        for stmt in &pol.statements {
            let pl = lowered
                .neutral
                .policy
                .prefix_lists
                .get(&stmt.match_prefix_lists[0])?;
            if prefix_list_matches(pl, cand) {
                return Some(stmt.action);
            }
        }
        None
    };

    assert_eq!(eval(p24), Some(RoutePolicyAction::Permit));
    assert_eq!(eval(p16), Some(RoutePolicyAction::Deny));
    assert_eq!(eval(p24_other), Some(RoutePolicyAction::Permit));

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("route-filter 10.1.0.0/16 exact reject"))
    );
}

#[test]
fn test_junos_1792_community_regex_translation() {
    let re_wild = translate_junos_community_regex("65001:*");
    assert!(!re_wild.contains(' '), "must not contain literal spaces");

    let cfg = "\
set policy-options community WILD members 65001:*
set policy-options community CHAR_CLASS members ^6500[1-3]:(100|200)$
set policy-options community UNDERSCORE members _65009:900_
";
    let lowered = lower_junos(cfg);

    let wild = lowered
        .neutral
        .policy
        .community_lists
        .get("WILD")
        .expect("WILD");
    assert!(wild.expanded);
    assert!(wild.matches(&BTreeSet::from(["65001:42".to_string()])));
    assert!(!wild.matches(&BTreeSet::from(["65002:42".to_string()])));
    assert!(!wild.matches(&BTreeSet::from(["165001:42".to_string()])));

    let cc = lowered
        .neutral
        .policy
        .community_lists
        .get("CHAR_CLASS")
        .expect("CHAR_CLASS");
    assert!(cc.expanded);
    assert!(cc.matches(&BTreeSet::from(["65002:200".to_string()])));
    assert!(!cc.matches(&BTreeSet::from(["65005:200".to_string()])));

    let us = lowered
        .neutral
        .policy
        .community_lists
        .get("UNDERSCORE")
        .expect("UNDERSCORE");
    assert!(us.expanded);
    assert!(us.matches(&BTreeSet::from([
        "65000:1".to_string(),
        "65009:900".to_string(),
    ])));
    assert!(!us.matches(&BTreeSet::from(["65009:9001".to_string()])));
}

#[test]
fn test_junos_10400_chassis_fabric_redundancy_and_reth() {
    let cfg = "\
set chassis fabric redundancy-mode increased-bandwidth
set interfaces ge-0/0/0 gigether-options redundant-parent reth0
set interfaces ge-5/0/0 gigether-options redundant-parent reth0
set interfaces reth0 unit 0 family inet address 10.10.0.1/24
";
    let lowered = lower_junos(cfg);
    assert_eq!(
        lowered
            .neutral
            .interfaces
            .get("ge-0/0/0")
            .and_then(|i| i.bundle_id()),
        Some("reth0")
    );
    assert_eq!(
        lowered
            .neutral
            .interfaces
            .get("ge-5/0/0")
            .and_then(|i| i.bundle_id()),
        Some("reth0")
    );

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l == "set chassis fabric redundancy-mode increased-bandwidth")
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "set interfaces ge-0/0/0 gigether-options redundant-parent reth0")
    );
}

#[test]
fn test_junos_6411_apply_groups_precedence_global_then_group_order() {
    let cfg_group_order = "\
set groups G1 system host-name from-g1
set groups G2 system host-name from-g2
set apply-groups [ G1 G2 ]
";
    let lowered1 = lower_junos(cfg_group_order);
    assert_eq!(lowered1.neutral.system.hostname.as_deref(), Some("from-g1"));

    let cfg_global_wins = "\
set system host-name global-host
set groups G1 system host-name from-g1
set apply-groups G1
";
    let lowered2 = lower_junos(cfg_global_wins);
    assert_eq!(
        lowered2.neutral.system.hostname.as_deref(),
        Some("global-host")
    );
}

#[test]
fn test_junos_3636_unquoted_pipes_and_smart_quotes_in_descriptions() {
    let cfg = "\
set interfaces ge-0/0/0 description Core | Link 1
set interfaces ge-0/0/1 unit 0 description \u{201C}Smart Quoted | Peer\u{201D}
";
    let lowered = lower_junos(cfg);
    assert_eq!(
        lowered
            .neutral
            .interfaces
            .get("ge-0/0/0")
            .and_then(|i| i.description.as_deref()),
        Some("Core | Link 1")
    );
    assert_eq!(
        lowered
            .neutral
            .interfaces
            .get("ge-0/0/1.0")
            .and_then(|i| i.description.as_deref()),
        Some("Smart Quoted | Peer")
    );
}

#[test]
fn test_junos_5986_rstp_interface_edge_and_all() {
    let cfg = "\
set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access
set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode access
set protocols rstp interface ge-0/0/1.0 edge
set protocols rstp interface all edge
";
    let lowered = lower_junos(cfg);
    assert_eq!(
        lowered.neutral.stp().map(|s| s.mode),
        Some(StpMode::RapidPvst)
    );
    assert!(
        lowered
            .neutral
            .interfaces
            .get("ge-0/0/1.0")
            .and_then(|i| i.stp())
            .is_some_and(|s| s.portfast)
    );
    assert!(
        lowered
            .neutral
            .interfaces
            .get("ge-0/0/2.0")
            .and_then(|i| i.stp())
            .is_some_and(|s| s.portfast)
    );
}

#[test]
fn test_junos_6185_static_arp_l2_interface_on_irb() {
    let cfg = "\
set interfaces irb unit 10 family inet address 10.10.10.1/24 arp 10.10.10.50 l2-interface xe-0/0/1.0 mac 00:11:22:33:44:55
";
    let lowered = lower_junos(cfg);
    let irb = lowered.neutral.interfaces.get("irb.10").expect("irb.10");
    assert_eq!(
        irb.ipv4_addresses(),
        vec!["10.10.10.1/24".parse::<Ipv4Prefix>().unwrap()]
    );
    assert_eq!(irb.static_arp_entries().len(), 1);
    assert_eq!(
        irb.static_arp_entries()[0].ip,
        IpAddr::V4(Ipv4Addr::new(10, 10, 10, 50))
    );
    assert_eq!(
        irb.static_arp_entries()[0].mac.as_deref(),
        Some("00:11:22:33:44:55")
    );
    assert_eq!(
        irb.static_arp_entries()[0].l2_interface.as_deref(),
        Some("xe-0/0/1.0")
    );
    assert!(
        hier_config_ir::StructureGraph::from_device(&lowered)
            .references
            .iter()
            .any(|r| { r.target == StructureId::new(StructureKind::Interface, "xe-0/0/1.0") })
    );

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("arp 10.10.10.50 l2-interface xe-0/0/1.0"))
    );
}

#[test]
fn test_junos_8321_ospf3_realm_ipv4_unicast_and_ipv6_multicast() {
    let cfg = "\
set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0
set protocols ospf3 realm ipv4-unicast area 0.0.0.0 interface ge-0/0/1.0
set protocols ospf3 realm ipv6-multicast area 0.0.0.1 interface ge-0/0/2.0 passive
";
    let lowered = lower_junos(cfg);
    assert!(
        lowered
            .neutral
            .routing
            .ospfv3_processes
            .iter()
            .any(|p| p.process_id == "default")
    );
    assert!(
        lowered
            .neutral
            .routing
            .ospfv3_processes
            .iter()
            .any(|p| p.process_id == "default:ipv4-unicast")
    );
    let mcast = lowered
        .neutral
        .routing
        .ospfv3_processes
        .iter()
        .find(|p| p.process_id == "default:ipv6-multicast")
        .expect("ipv6-multicast realm process");
    assert!(mcast.passive_interfaces.contains("ge-0/0/2.0"));

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("protocols ospf3 realm ipv4-unicast"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("protocols ospf3 realm ipv6-multicast"))
    );
}

#[test]
fn test_junos_1607_and_1606_isis_bfd_and_hold_time_defaults() {
    assert_eq!(JUNOS_ISIS_DEFAULT_BFD_MULTIPLIER, 3);
    assert_eq!(JUNOS_ISIS_DEFAULT_PRIORITY, 64);
    assert_eq!(junos_isis_default_hold_time_secs(false), 27);
    assert_eq!(junos_isis_default_hold_time_secs(true), 9);

    let cfg = "\
set interfaces lo0 unit 0 family iso address 49.0001.0100.0000.0001.00
set protocols isis interface ge-0/0/0.0 point-to-point
set protocols isis interface ge-0/0/0.0 level 2 bfd-liveness-detection minimum-interval 100
set protocols isis interface ge-0/0/1.0 level 2 hold-time 30
set protocols isis interface ge-0/0/1.0 level 2 priority 100
";
    let lowered = lower_junos(cfg);
    assert!(
        lowered
            .neutral
            .interfaces
            .get("ge-0/0/0.0")
            .and_then(|i| i.isis())
            .is_some()
    );
    assert!(
        lowered
            .neutral
            .interfaces
            .get("ge-0/0/1.0")
            .and_then(|i| i.isis())
            .is_some()
    );

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("bfd-liveness-detection minimum-interval 100"))
    );
    assert!(lines.iter().any(|l| l.contains("hold-time 30")));
    assert!(lines.iter().any(|l| l.contains("priority 100")));
}

#[test]
fn test_junos_1238_aggregate_route_as_path_aggregator() {
    let cfg = "\
set routing-options autonomous-system 65001
set routing-options aggregate route 10.0.0.0/16 as-path aggregator 65001 192.0.2.1
set routing-options aggregate route 10.0.0.0/16 discard
set routing-options aggregate route 10.0.0.0/16 policy AGG_POL
set policy-options policy-statement AGG_POL term T1 then accept
";
    let lowered = lower_junos(cfg);
    let bgp = lowered
        .neutral
        .routing
        .bgp_processes
        .first()
        .expect("BGP process");
    assert_eq!(bgp.aggregates.len(), 1);
    assert_eq!(bgp.aggregates[0].prefix.to_string(), "10.0.0.0/16");
    assert!(bgp.aggregates[0].summary_only);
    assert!(
        hier_config_ir::StructureGraph::from_device(&lowered)
            .references
            .iter()
            .any(|r| { r.target == StructureId::new(StructureKind::RoutePolicy, "AGG_POL") })
    );

    let lines = render_lines(&lowered);
    assert!(lines.iter().any(|l| l
        == "set routing-options aggregate route 10.0.0.0/16 as-path aggregator 65001 192.0.2.1"));
}

#[test]
fn test_junos_5686_interface_no_traps() {
    let cfg = "\
set interfaces ge-0/0/0 no-traps
set interfaces ge-0/0/0 unit 0 no-traps
";
    let lowered = lower_junos(cfg);
    assert!(lowered.neutral.interfaces.contains_key("ge-0/0/0"));
    assert!(lowered.neutral.interfaces.contains_key("ge-0/0/0.0"));

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l == "set interfaces ge-0/0/0 no-traps")
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "set interfaces ge-0/0/0 unit 0 no-traps")
    );
}

#[test]
fn test_junos_10488_route_color_and_color2_attributes() {
    let cfg = "\
set routing-options static route 10.99.0.0/16 next-hop 192.0.2.1
set routing-options static route 10.99.0.0/16 color 100
set routing-options static route 10.99.0.0/16 color2 200
set policy-options policy-statement COLOR_POL term T1 from color 100
set policy-options policy-statement COLOR_POL term T1 then color2 300
set policy-options policy-statement COLOR_POL term T1 then accept
";
    let lowered = lower_junos(cfg);
    assert_eq!(lowered.neutral.routing.static_routes.len(), 1);
    assert!(
        lowered
            .neutral
            .policy
            .route_policies
            .contains_key("COLOR_POL")
    );

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("static route 10.99.0.0/16 color 100"))
    );
    assert!(lines.iter().any(|l| l.contains("from color 100")));
    assert!(lines.iter().any(|l| l.contains("then color2 300")));
}

#[test]
fn test_junos_6576_vlan_rewrite_translate() {
    let cfg = "\
set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan-rewrite translate 100 200
";
    let lowered = lower_junos(cfg);
    let iface = lowered
        .neutral
        .interfaces
        .get("ge-0/0/1.0")
        .expect("ge-0/0/1.0");
    assert_eq!(iface.vlan_rewrite(), Some(&VlanRewrite::Swap(100, 200)));

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("vlan-rewrite translate 100 200"))
    );
}

#[test]
fn test_junos_4850_logical_tunnel_and_protocols_connections() {
    let cfg = "\
set interfaces lt-0/0/0 unit 0 encapsulation ethernet
set interfaces lt-0/0/0 unit 0 peer-unit 1
set interfaces lt-0/0/0 unit 0 family inet address 10.0.0.1/30
set interfaces lt-0/0/0 unit 1 encapsulation ethernet
set interfaces lt-0/0/0 unit 1 peer-unit 0
set interfaces lt-0/0/0 unit 1 family inet address 10.0.0.2/30
set protocols connections interface-switch XC1 interface ge-0/0/1.0
set protocols connections interface-switch XC1 interface ge-0/0/2.0
";
    let lowered = lower_junos(cfg);
    let peers = &lowered
        .vendor_ext
        .as_deref()
        .expect("vendor_ext")
        .data()
        .interface_peers;
    assert_eq!(
        peers.get("lt-0/0/0.0").map(String::as_str),
        Some("lt-0/0/0.1")
    );
    assert_eq!(
        peers.get("lt-0/0/0.1").map(String::as_str),
        Some("lt-0/0/0.0")
    );
    assert!(
        hier_config_ir::StructureGraph::from_device(&lowered)
            .references
            .iter()
            .any(|r| { r.target == StructureId::new(StructureKind::Interface, "lt-0/0/0.1") })
    );
    assert_eq!(
        lowered
            .neutral
            .switching
            .as_deref()
            .map_or(0, |s| s.transparent_bridges.len()),
        1
    );
    assert_eq!(
        lowered
            .neutral
            .switching
            .as_deref()
            .unwrap()
            .transparent_bridges[0]
            .name,
        "XC1"
    );
    assert_eq!(
        lowered
            .neutral
            .switching
            .as_deref()
            .unwrap()
            .transparent_bridges[0]
            .ingress_iface,
        "ge-0/0/1.0"
    );
    assert_eq!(
        lowered
            .neutral
            .switching
            .as_deref()
            .unwrap()
            .transparent_bridges[0]
            .egress_iface,
        "ge-0/0/2.0"
    );

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("lt-0/0/0 unit 0 peer-unit 1"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("protocols connections interface-switch XC1"))
    );
}

#[test]
fn test_junos_7950_firewall_filter_from_dscp() {
    assert_eq!(parse_junos_dscp("ef"), Some(46));
    assert_eq!(parse_junos_dscp("af41"), Some(34));
    assert_eq!(parse_junos_dscp("cs6"), Some(48));
    assert_eq!(parse_junos_dscp("be"), Some(0));
    assert_eq!(parse_junos_dscp("46"), Some(46));
    assert_eq!(parse_junos_dscp("64"), None);

    let cfg = "\
set firewall family inet filter QOS_IN term VOICE from dscp ef
set firewall family inet filter QOS_IN term VOICE then accept
set firewall family inet filter QOS_IN term DATA from dscp [ af11 af21 ]
set firewall family inet filter QOS_IN term DATA then accept
";
    let lowered = lower_junos(cfg);
    let acl = lowered
        .neutral
        .ipv4_acls()
        .and_then(|m| m.get("QOS_IN"))
        .expect("QOS_IN filter");
    assert_eq!(acl.lines.len(), 2);
    assert_eq!(acl.lines[0].action, AclAction::Permit);

    let lines = render_lines(&lowered);
    assert!(lines.iter().any(|l| l.contains("from dscp ef")));
    assert!(lines.iter().any(|l| l.contains("from dscp [ af11 af21 ]")));
}

#[test]
fn test_junos_2837_applications_and_application_sets_in_ir() {
    let cfg = "\
set applications application CUSTOM_HTTPS protocol tcp
set applications application CUSTOM_HTTPS destination-port 8443
set applications application CUSTOM_DNS protocol udp
set applications application CUSTOM_DNS destination-port 53
set applications application-set WEB_APPS application CUSTOM_HTTPS
set applications application-set WEB_APPS application CUSTOM_DNS
";
    let lowered = lower_junos(cfg);

    let https = lowered
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.service_object_groups.get("CUSTOM_HTTPS"))
        .expect("CUSTOM_HTTPS service object group");
    assert_eq!(https.entries.len(), 1);
    assert_eq!(https.entries[0].protocol, IpProtocol::Tcp);
    assert_eq!(https.entries[0].dst_ports, vec![PortRange::single(8443)]);

    let app_set = lowered
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.application_groups.get("WEB_APPS"))
        .expect("WEB_APPS application group");
    assert_eq!(
        app_set.members,
        vec!["CUSTOM_HTTPS".to_string(), "CUSTOM_DNS".to_string()]
    );
    assert!(
        hier_config_ir::StructureGraph::from_device(&lowered)
            .defined
            .contains(&StructureId::new(
                StructureKind::ServiceObjectGroup,
                "CUSTOM_HTTPS"
            ))
    );
    assert!(
        hier_config_ir::StructureGraph::from_device(&lowered)
            .defined
            .contains(&StructureId::new(
                StructureKind::ServiceObjectGroup,
                "WEB_APPS"
            ))
    );

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l == "set applications application CUSTOM_HTTPS protocol tcp")
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "set applications application-set WEB_APPS application CUSTOM_HTTPS")
    );
}

#[test]
fn test_junos_bgp_10535_7611_10482_4297_5631_codec_wiring_and_roundtrip() {
    let cfg = "\
set routing-options autonomous-system 65001
set routing-options router-id 10.0.0.1
set routing-options resolution rib inet.0 import RES_POL
set policy-options policy-statement P_BLOCK term T1 then reject
set policy-options policy-statement P_CALLER term T1 from policy ( ! P_BLOCK )
set policy-options policy-statement P_CALLER term T1 then accept
set policy-options policy-statement RES_POL term T1 then accept
set protocols bgp group EBGP type external
set protocols bgp group EBGP peer-as 65002
set protocols bgp group EBGP neighbor 192.0.2.2 peer-as 65002
set protocols bgp group EBGP neighbor 192.0.2.3 advertise-peer-as
";
    let lowered = lower_junos(cfg);
    assert!(
        lowered.residual.is_empty(),
        "expected zero residual, got: {:?}",
        lowered.residual
    );
    let bgp = &lowered.neutral.routing.bgp_processes[0];
    assert!(bgp.deterministic_med);
    assert!(bgp.export_active_rib_routes);
    assert_eq!(bgp.resolution_import_policy.as_deref(), Some("RES_POL"));

    let n2 = &bgp.neighbors[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))];
    assert!(!n2.advertise_peer_as);
    assert!(n2.suppress_peer_as_on_export);

    let n3 = &bgp.neighbors[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))];
    assert!(n3.advertise_peer_as);
    assert!(!n3.suppress_peer_as_on_export);

    let caller = &lowered.neutral.policy.route_policies["P_CALLER"];
    assert_eq!(caller.statements[0].match_policies, vec!["! P_BLOCK"]);

    let lines = render_lines(&lowered);
    assert!(
        lines
            .iter()
            .any(|l| l == "set routing-options resolution rib inet.0 import RES_POL")
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("from policy ( ! P_BLOCK )"))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("neighbor 192.0.2.3 advertise-peer-as"))
    );

    let rendered =
        render_tree(&lowered, Platform::JuniperJunos, RenderMode::Strict).expect("strict render");
    let re_lowered = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        lowered.neutral.routing.bgp_processes,
        re_lowered.neutral.routing.bgp_processes
    );
    assert_eq!(
        lowered.neutral.policy.route_policies["P_CALLER"],
        re_lowered.neutral.policy.route_policies["P_CALLER"]
    );
}
