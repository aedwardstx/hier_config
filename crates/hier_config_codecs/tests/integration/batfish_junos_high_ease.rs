//! Batfish P1 high-ease Juniper Junos codec regression tests.
//!
//! Covers issues #9348, #1237, #7289, #7061, #6306, #6304, #6303,
//! #5869, #6399, #6398, #6579, and #7001.

use hier_config_codecs::{lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, DEFAULT_VRF, IpPrefix, Ipv4Prefix, NeutralDeviceConfig, RenderMode,
    StaticRouteNextHop, StructureId, StructureKind, SwitchportMode,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

fn lower_junos(raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(Platform::JuniperJunos, raw).expect("parse Junos config");
    lower_tree(&tree).expect("lower Junos config")
}

#[test]
fn test_junos_9348_srx_policy_modifiers_and_global() {
    let cfg = "\
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust interfaces ge-0/0/1.0
set security address-book global address WEB_SERVERS 10.10.0.0/24
set security policies from-zone trust to-zone untrust policy ALLOW_NO_OFFLOAD match source-address any
set security policies from-zone trust to-zone untrust policy ALLOW_NO_OFFLOAD match destination-address any
set security policies from-zone trust to-zone untrust policy ALLOW_NO_OFFLOAD match application junos-https
set security policies from-zone trust to-zone untrust policy ALLOW_NO_OFFLOAD then permit no-services-offload
set security policies from-zone trust to-zone untrust policy ALLOW_NO_OFFLOAD then count
set security policies global policy GLOBAL_WEB match source-address any
set security policies global policy GLOBAL_WEB match destination-address WEB_SERVERS
set security policies global policy GLOBAL_WEB match application junos-http
set security policies global policy GLOBAL_WEB then permit no-services-offload
set security policies global policy GLOBAL_WEB then log session-init
";
    let lowered = lower_junos(cfg);
    assert_eq!(lowered.neutral.zone_policies().len(), 2);

    let zone_rule = lowered
        .neutral
        .zone_policies()
        .iter()
        .find(|r| r.name == "ALLOW_NO_OFFLOAD")
        .expect("zone policy ALLOW_NO_OFFLOAD");
    assert_eq!(zone_rule.action, AclAction::Permit);
    assert!(zone_rule.src_zones.contains("trust"));
    assert!(zone_rule.dst_zones.contains("untrust"));
    assert!(zone_rule.applications.contains("junos-https"));

    let global_rule = lowered
        .neutral
        .zone_policies()
        .iter()
        .find(|r| r.name == "GLOBAL_WEB")
        .expect("global policy GLOBAL_WEB");
    assert_eq!(global_rule.action, AclAction::Permit);
    assert!(global_rule.src_zones.is_empty());
    assert!(global_rule.dst_zones.is_empty());
    assert!(global_rule.log);
    assert_eq!(
        global_rule.dst_prefixes,
        vec![IpPrefix::V4("10.10.0.0/24".parse::<Ipv4Prefix>().unwrap())]
    );
    assert!(global_rule.applications.contains("junos-http"));

    // Lossless round-trip must preserve `no-services-offload` and `then count` (no silent drop).
    let rendered =
        render_tree(&lowered, Platform::JuniperJunos, RenderMode::Strict).expect("render");
    let lines = rendered.tree.lines(rendered.tree.root, false);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("permit no-services-offload")),
        "SRX `permit no-services-offload` must not be silently dropped on round-trip"
    );
    assert!(
        lines.iter().any(|l| l.ends_with("then count")),
        "SRX `then count` must not be silently dropped on round-trip"
    );
}

#[test]
fn test_junos_1237_srx_address_excluded_negation() {
    let cfg = "\
set security zones security-zone trust address-book address INTERNAL 10.0.0.0/8
set security zones security-zone untrust address-book address BLOCKED 203.0.113.0/24
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match source-address INTERNAL
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match source-address-excluded
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match destination-address BLOCKED
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match destination-address-excluded
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE match application any
set security policies from-zone trust to-zone untrust policy EXCLUDE_RULE then permit
";
    let lowered = lower_junos(cfg);
    let rule = lowered
        .neutral
        .zone_policies()
        .iter()
        .find(|r| r.name == "EXCLUDE_RULE")
        .expect("policy EXCLUDE_RULE");
    assert_eq!(rule.action, AclAction::Permit);
    assert_eq!(
        rule.src_prefixes,
        vec![IpPrefix::V4("10.0.0.0/8".parse::<Ipv4Prefix>().unwrap())]
    );
    assert_eq!(
        rule.dst_prefixes,
        vec![IpPrefix::V4(
            "203.0.113.0/24".parse::<Ipv4Prefix>().unwrap()
        )]
    );

    // Address-excluded lines are preserved losslessly in residual until IR negation fields land.
    let rendered =
        render_tree(&lowered, Platform::JuniperJunos, RenderMode::Strict).expect("strict render");
    let lines = rendered.tree.lines(rendered.tree.root, false);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("match source-address-excluded")),
        "source-address-excluded must not be dropped: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("match destination-address-excluded")),
        "destination-address-excluded must not be dropped: {lines:?}"
    );
}

#[test]
fn test_junos_7289_ethernet_switching_vlan_membership() {
    let cfg = "\
set vlans CORP vlan-id 10
set vlans VOICE vlan-id 20
set vlans MGMT vlan-id 30
set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members CORP
set interfaces ge-0/0/2 native-vlan-id CORP
set interfaces ge-0/0/2 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/2 unit 0 family ethernet-switching vlan members [ CORP VOICE 30 ]
set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members 10-12
set interfaces ge-0/0/4 unit 0 family ethernet-switching interface-mode trunk
set interfaces ge-0/0/4 unit 0 family ethernet-switching vlan members all
";
    let lowered = lower_junos(cfg);

    // Default mode when `interface-mode` is omitted on a single-VLAN port is Access.
    let ge1 = lowered
        .neutral
        .interfaces
        .get("ge-0/0/1.0")
        .expect("ge-0/0/1.0");
    assert_eq!(ge1.switchport_mode(), Some(SwitchportMode::Access));
    assert_eq!(ge1.access_vlan(), Some(10));

    // ELS physical `native-vlan-id CORP` propagates to `ge-0/0/2.0` + bracketed members.
    let ge2 = lowered
        .neutral
        .interfaces
        .get("ge-0/0/2.0")
        .expect("ge-0/0/2.0");
    assert_eq!(ge2.switchport_mode(), Some(SwitchportMode::Trunk));
    assert_eq!(ge2.native_vlan(), Some(10));
    assert_eq!(
        ge2.allowed_vlans()
            .map(|v| v.iter().collect::<BTreeSet<_>>()),
        Some(BTreeSet::from([10, 20, 30]))
    );

    // Numeric range `10-12`.
    let ge3 = lowered
        .neutral
        .interfaces
        .get("ge-0/0/3.0")
        .expect("ge-0/0/3.0");
    assert_eq!(
        ge3.allowed_vlans()
            .map(|v| v.iter().collect::<BTreeSet<_>>()),
        Some(BTreeSet::from([10, 11, 12]))
    );

    // Keyword `all` expands to all defined VLANs.
    let ge4 = lowered
        .neutral
        .interfaces
        .get("ge-0/0/4.0")
        .expect("ge-0/0/4.0");
    assert_eq!(
        ge4.allowed_vlans()
            .map(|v| v.iter().collect::<BTreeSet<_>>()),
        Some(BTreeSet::from([10, 20, 30]))
    );
}

#[test]
fn test_junos_7061_gre_tunnel_gr_interface() {
    let cfg = "\
set interfaces gr-0/0/0 unit 0 tunnel source 192.0.2.1
set interfaces gr-0/0/0 unit 0 tunnel destination 192.0.2.2
set interfaces gr-0/0/0 unit 0 tunnel key 42
set interfaces gr-0/0/0 unit 0 family inet address 10.255.0.1/30
";
    let lowered = lower_junos(cfg);
    let gr0 = lowered
        .neutral
        .interfaces
        .get("gr-0/0/0.0")
        .expect("gr-0/0/0.0");
    let tun = gr0.tunnel.as_deref().expect("GRE tunnel config");
    assert_eq!(tun.source_ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    assert_eq!(
        tun.destination_ip,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
    );
    assert_eq!(tun.tunnel_key, Some(42));
    assert_eq!(
        gr0.ipv4_addresses(),
        vec!["10.255.0.1/30".parse::<Ipv4Prefix>().unwrap()]
    );

    let rendered =
        render_tree(&lowered, Platform::JuniperJunos, RenderMode::Strict).expect("strict render");
    let lines = rendered.tree.lines(rendered.tree.root, false);
    assert!(
        lines
            .iter()
            .any(|l| l == "set interfaces gr-0/0/0 unit 0 tunnel source 192.0.2.1")
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "set interfaces gr-0/0/0 unit 0 tunnel destination 192.0.2.2")
    );
}

#[test]
fn test_junos_6306_vlan_references_from_vlan_bridge_and_vxlan_vni() {
    let cfg = "\
set vlans V100 vlan-id 100
set vlans V100 vxlan vni 10100
set vlans V200 vlan-id 200
set vlans V200 interface xe-0/0/1.200
set vlans V300 vlan-id 300
set vlans V300 l3-interface irb.300
set interfaces xe-0/0/1 unit 200 encapsulation vlan-bridge
set interfaces irb unit 300 family inet address 10.30.0.1/24
";
    let lowered = lower_junos(cfg);
    assert!(
        lowered
            .neutral
            .vxlan_vnis()
            .is_some_and(|m| m.contains_key(&10100))
    );

    let referenced_vlans: BTreeSet<&str> = lowered
        .neutral
        .structure_references
        .iter()
        .flat_map(|v| v.iter())
        .filter(|r| r.target.kind == StructureKind::Vlan)
        .map(|r| r.target.name.as_str())
        .collect();
    assert!(
        referenced_vlans.contains("100"),
        "VXLAN VNI VLAN 100 must be referenced"
    );
    assert!(
        referenced_vlans.contains("200"),
        "vlan-bridge VLAN 200 must be referenced"
    );
    assert!(
        referenced_vlans.contains("300"),
        "IRB VLAN 300 must be referenced"
    );

    let unused: BTreeSet<&StructureId> = lowered
        .neutral
        .defined_structures
        .iter()
        .flat_map(|s| s.iter())
        .filter(|id| {
            id.kind == StructureKind::Vlan
                && !lowered
                    .neutral
                    .structure_references
                    .iter()
                    .flat_map(|v| v.iter())
                    .any(|r| &r.target == *id)
        })
        .collect();
    assert!(
        unused.is_empty(),
        "active VLANs must not be unused: {unused:?}"
    );
}

#[test]
fn test_junos_6304_inet6_filter_references_not_unused() {
    let cfg = "\
set firewall family inet6 filter V6_IN term ALLOW then accept
set firewall family inet6 filter V6_OUT term ALLOW then accept
set firewall family inet6 filter V6_CHAIN1 term ALLOW then accept
set firewall family inet6 filter V6_CHAIN2 term ALLOW then accept
set interfaces ge-0/0/0 unit 0 family inet6 filter input V6_IN
set interfaces ge-0/0/0 unit 0 family inet6 filter output filter-name V6_OUT
set interfaces ge-0/0/1 unit 0 family inet6 filter input-list [ V6_CHAIN1 V6_CHAIN2 ]
";
    let lowered = lower_junos(cfg);
    let ge0 = lowered
        .neutral
        .interfaces
        .get("ge-0/0/0.0")
        .expect("ge-0/0/0.0");
    assert_eq!(ge0.ingress_ipv6_acl(), Some("V6_IN"));
    assert_eq!(ge0.egress_ipv6_acl(), Some("V6_OUT"));

    let referenced_v6: BTreeSet<&str> = lowered
        .neutral
        .structure_references
        .iter()
        .flat_map(|v| v.iter())
        .filter(|r| r.target.kind == StructureKind::Ipv6Acl)
        .map(|r| r.target.name.as_str())
        .collect();
    assert_eq!(
        referenced_v6,
        BTreeSet::from(["V6_IN", "V6_OUT", "V6_CHAIN1", "V6_CHAIN2"])
    );
}

#[test]
fn test_junos_6303_evpn_esi_on_ae_interface() {
    let cfg = "\
set interfaces ge-0/0/1 ether-options 802.3ad ae0
set interfaces ae0 esi 00:11:22:33:44:55:66:77:88:99
set interfaces ae0 esi all-active
set interfaces ae0 aggregated-ether-options lacp active
set interfaces ae0 unit 0 family ethernet-switching interface-mode trunk
";
    let lowered = lower_junos(cfg);
    let ae0 = lowered
        .neutral
        .interfaces
        .get("ae0")
        .expect("ae0 must be defined in model.interfaces");
    let esi = ae0.evpn_esi().expect("ae0 EVPN ESI must be parsed");
    assert_eq!(esi.esi.as_deref(), Some("00:11:22:33:44:55:66:77:88:99"));
    assert_eq!(esi.all_active, Some(true));
    assert!(
        lowered
            .neutral
            .defined_structures
            .as_deref()
            .is_some_and(|s| s.contains(&StructureId::new(StructureKind::Interface, "ae0")))
    );

    let rendered =
        render_tree(&lowered, Platform::JuniperJunos, RenderMode::Strict).expect("strict render");
    let lines = rendered.tree.lines(rendered.tree.root, false);
    assert!(
        lines
            .iter()
            .any(|l| l == "set interfaces ae0 esi 00:11:22:33:44:55:66:77:88:99"),
        "EVPN ESI line must be preserved losslessly: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l == "set interfaces ae0 esi all-active"),
        "EVPN ESI mode line must be preserved losslessly: {lines:?}"
    );
}

#[test]
fn test_junos_5869_interface_range_ethernet_switching_expansion() {
    let cfg = "\
set vlans USERS vlan-id 100
set vlans SERVERS vlan-id 200
set interfaces interface-range ACCESS_PORTS member ge-0/0/1
set interfaces interface-range ACCESS_PORTS member-range ge-0/0/10 to ge-0/0/12
set interfaces interface-range ACCESS_PORTS unit 0 family ethernet-switching interface-mode access
set interfaces interface-range ACCESS_PORTS unit 0 family ethernet-switching vlan members USERS
set interfaces interface-range TRUNK_PORTS member ge-0/0/20
set interfaces interface-range TRUNK_PORTS unit 0 family ethernet-switching interface-mode trunk
set interfaces interface-range TRUNK_PORTS unit 0 family ethernet-switching native-vlan-id USERS
set interfaces interface-range TRUNK_PORTS unit 0 family ethernet-switching vlan members [ USERS SERVERS ]
";
    let lowered = lower_junos(cfg);
    for iface_name in ["ge-0/0/1.0", "ge-0/0/10.0", "ge-0/0/11.0", "ge-0/0/12.0"] {
        let iface = lowered
            .neutral
            .interfaces
            .get(iface_name)
            .unwrap_or_else(|| panic!("expected expanded member {iface_name}"));
        assert_eq!(iface.switchport_mode(), Some(SwitchportMode::Access));
        assert_eq!(iface.access_vlan(), Some(100));
    }

    let trunk = lowered
        .neutral
        .interfaces
        .get("ge-0/0/20.0")
        .expect("ge-0/0/20.0");
    assert_eq!(trunk.switchport_mode(), Some(SwitchportMode::Trunk));
    assert_eq!(trunk.native_vlan(), Some(100));
    assert_eq!(
        trunk
            .allowed_vlans()
            .map(|v| v.iter().collect::<BTreeSet<_>>()),
        Some(BTreeSet::from([100, 200]))
    );
}

#[test]
fn test_junos_6399_ospf_interface_all_expansion() {
    let cfg = "\
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30
set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/30
set interfaces fxp0 unit 0 family inet address 192.168.1.1/24
set interfaces lo0 unit 0 family inet address 192.0.2.1/32
set interfaces ge-0/0/2 unit 0 disable
set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/30
set protocols ospf area 0.0.0.0 interface all
set protocols ospf area 0.0.0.0 interface all passive
set protocols ospf area 0.0.0.0 interface all metric 15
set protocols ospf area 0.0.0.0 interface fxp0.0 disable
set protocols ospf area 0.0.0.1 interface ge-0/0/1.0
";
    let lowered = lower_junos(cfg);
    let ospf = lowered
        .neutral
        .routing
        .ospf_processes
        .iter()
        .find(|p| p.vrf == DEFAULT_VRF)
        .expect("default OSPF process");

    assert!(!ospf.interface_areas.contains_key("all"));
    assert_eq!(ospf.interface_areas.get("ge-0/0/0.0"), Some(&0));
    assert_eq!(ospf.interface_areas.get("lo0.0"), Some(&0));
    // Explicit per-interface area wins over `interface all`.
    assert_eq!(ospf.interface_areas.get("ge-0/0/1.0"), Some(&1));
    // Explicitly disabled OSPF interface and admin-down interface are excluded.
    assert!(!ospf.interface_areas.contains_key("fxp0.0"));
    assert!(!ospf.interface_areas.contains_key("ge-0/0/2.0"));
    // Inherited passive + metric parameters from `interface all`.
    assert!(ospf.passive_interfaces.contains("ge-0/0/0.0"));
    assert!(ospf.passive_interfaces.contains("lo0.0"));
    assert_eq!(ospf.interface_costs.get("ge-0/0/0.0"), Some(&15));
}

#[test]
fn test_junos_6398_master_routing_instance_alias() {
    let cfg = "\
set routing-instances VRF_A instance-type vrf
set policy-options policy-statement LEAK_FROM_MASTER term T1 from instance master
set policy-options policy-statement LEAK_FROM_MASTER term T1 then accept
set policy-options policy-statement LEAK_FROM_VRF term T1 from instance VRF_A
set policy-options policy-statement LEAK_FROM_VRF term T1 then accept
";
    let lowered = lower_junos(cfg);
    assert!(
        lowered
            .neutral
            .policy
            .route_policies
            .contains_key("LEAK_FROM_MASTER")
    );
    assert!(
        lowered
            .neutral
            .policy
            .route_policies
            .contains_key("LEAK_FROM_VRF")
    );

    // `master` aliases DEFAULT_VRF and must NOT produce an undefined VRF reference.
    assert!(
        !lowered
            .neutral
            .structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| r.target == StructureId::new(StructureKind::Vrf, "master")),
        "master must alias DEFAULT_VRF, not reference an undefined VRF"
    );
    // Non-default VRF_A IS tracked as a VRF reference.
    assert!(
        lowered
            .neutral
            .structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| r.target == StructureId::new(StructureKind::Vrf, "VRF_A"))
    );
}

#[test]
fn test_junos_6579_rib_groups_defensive_parsing() {
    let cfg = "\
set routing-options rib-groups EMPTY_RG
set routing-options rib-groups PARTIAL_RG export-rib
set routing-options rib-groups PARTIAL_RG import-rib [ ]
set routing-options rib-groups PARTIAL_RG import-policy
set routing-options rib-groups MASTER_RG export-rib master.inet.0
set routing-options rib-groups MASTER_RG import-rib [ master.inet.0 VRF_A.inet.0 ]
set routing-options rib-groups MASTER_RG import-policy [ POL1 POL2 ]
set routing-options interface-routes rib-group inet MASTER_RG
";
    let lowered = lower_junos(cfg);
    let rib_groups = &lowered
        .vendor_ext
        .as_deref()
        .expect("vendor_ext")
        .data()
        .rib_groups;
    assert!(rib_groups.contains_key("EMPTY_RG"));
    assert!(rib_groups.contains_key("PARTIAL_RG"));

    let master_rg = rib_groups.get("MASTER_RG").expect("MASTER_RG");
    assert_eq!(master_rg.source_vrf(), Some(DEFAULT_VRF));
    assert_eq!(master_rg.target_vrfs(), vec!["VRF_A"]);
    assert_eq!(master_rg.import_policy.as_deref(), Some("POL1"));
}

#[test]
fn test_junos_7001_static_route_as_path_preserved() {
    let cfg = "\
set routing-options static route 10.200.0.0/16 next-hop 192.0.2.1
set routing-options static route 10.200.0.0/16 as-path path \"65001 65002\"
set routing-options static route 10.200.0.0/16 as-path origin igp
";
    let lowered = lower_junos(cfg);
    assert_eq!(lowered.neutral.routing.static_routes.len(), 1);
    let route = &lowered.neutral.routing.static_routes[0];
    assert_eq!(
        route.prefix,
        IpPrefix::V4("10.200.0.0/16".parse::<Ipv4Prefix>().unwrap())
    );
    assert_eq!(
        route.next_hop,
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        }
    );

    let rendered =
        render_tree(&lowered, Platform::JuniperJunos, RenderMode::Strict).expect("strict render");
    let lines = rendered.tree.lines(rendered.tree.root, false);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("as-path path \"65001 65002\"")),
        "static route as-path must not be lost: {lines:?}"
    );
}
