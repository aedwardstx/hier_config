//! Regression tests for Wave 1 Cisco IOS / IOS-XE / IOS-XR / ASA Batfish issues:
//! - P1: #5858, #4228, #10136, #6993, #3086
//! - P2 High: #9385, #8761, #6350, #5814, #6128, #8104, #1835, #5339, #6421, #5686
//! - P2 Medium: #8816, #8962, #1260, #1296

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{lower_tree, parse_cisco_asa_config, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, EigrpKValues, IpPrefix, IpProtocol, Ipv4Prefix, IsisLevel, IsisNetworkType,
    NatDirection, NatKind, PortRange, RenderMode, StructureId, StructureKind, SwitchportMode,
};

fn lower_raw(platform: Platform, raw: &str) -> hier_config_ir::NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    hier_config_codecs::lower_tree_with_opts(
        &tree,
        hier_config_ir::LoweringOptions::full().with_retain_provenance(true),
    )
    .expect("lower vendor config")
}

fn assert_strict_roundtrip(platform: Platform, ir1: &hier_config_ir::NeutralDeviceConfig) {
    let rendered = render_tree(ir1, platform, RenderMode::Strict).expect("render strict");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower strict");
    assert_eq!(ir1.neutral, ir2.neutral, "strict round-trip model mismatch");
    let mut r1 = ir1.residual.tree.lines(ir1.residual.tree.root, false);
    let mut r2 = ir2.residual.tree.lines(ir2.residual.tree.root, false);
    r1.sort();
    r2.sort();
    assert_eq!(r1, r2, "strict round-trip residual line-set mismatch");
    // Second pass must be byte-for-byte idempotent.
    let rendered2 = render_tree(&ir2, platform, RenderMode::Strict).expect("re-render strict");
    let ir3 = lower_tree(&rendered2.tree).expect("re-lower strict 2");
    assert_eq!(
        ir2.residual.tree.lines(ir2.residual.tree.root, false),
        ir3.residual.tree.lines(ir3.residual.tree.root, false),
        "strict round-trip must be idempotent on pass 2"
    );
}

// ---------------------------------------------------------------------------
// Cisco IOS / IOS-XE (#5858, #9385, #8761, #6350, #5814, #6128, #8104, #5686, #8816, #1260, #1296)
// ---------------------------------------------------------------------------

#[test]
fn ios_5858_interface_template_inheritance_and_local_override() {
    let cfg = "\
hostname iosxe-sw1
vlan 100
vlan 200
template ACCESS_PORT
 description Corp access port
 switchport mode access
 switchport access vlan 100
 spanning-tree portfast
 spanning-tree bpduguard enable
!
interface GigabitEthernet1/0/1
 source template ACCESS_PORT
!
interface GigabitEthernet1/0/2
 source template ACCESS_PORT
 description Custom override
 switchport access vlan 200
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(ir.residual.is_empty(), "expected zero residual for #5858");

    let gi1 = &ir.neutral.interfaces["GigabitEthernet1/0/1"];
    assert_eq!(gi1.description.as_deref(), Some("Corp access port"));
    assert_eq!(gi1.switchport_mode(), Some(SwitchportMode::Access));
    assert_eq!(gi1.access_vlan(), Some(100));
    assert!(gi1.stp().is_some_and(|s| s.portfast && s.bpdu_guard));

    let gi2 = &ir.neutral.interfaces["GigabitEthernet1/0/2"];
    assert_eq!(gi2.description.as_deref(), Some("Custom override"));
    assert_eq!(gi2.switchport_mode(), Some(SwitchportMode::Access));
    assert_eq!(gi2.access_vlan(), Some(200));

    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}

#[test]
fn ios_9385_sso_redundancy_and_standby_header_do_not_corrupt_hostname() {
    let cfg = "\
hostname WLC-PRIMARY
redundancy
 mode sso
 main-cpu
  auto-sync running-config
!
interface GigabitEthernet1/0/1
 ip address 10.10.10.1 255.255.255.0
!
Standby configuration:
hostname WLC-STANDBY
interface GigabitEthernet2/0/1
 ip address 10.99.99.99 255.255.255.0
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert_eq!(ir.neutral.system.hostname.as_deref(), Some("WLC-PRIMARY"));
    assert!(!ir.neutral.interfaces.contains_key("GigabitEthernet2/0/1"));
    let gi1 = &ir.neutral.interfaces["GigabitEthernet1/0/1"];
    assert_eq!(
        gi1.ipv4_addresses(),
        vec![Ipv4Prefix::new(Ipv4Addr::new(10, 10, 10, 1), 24).unwrap()]
    );
}

#[test]
fn ios_8761_ip_policy_list_and_prefix_list_structure_refs() {
    let cfg = "\
hostname ios-pbr-1
ip prefix-list CUST_PFX seq 10 permit 10.20.0.0/16
ip policy-list CUST_MATCH permit
 match ip address prefix-list CUST_PFX
!
route-map BGP_IN permit 10
 match policy-list CUST_MATCH
 set local-preference 200
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(ir.residual.is_empty(), "expected zero residual for #8761");
    assert!(ir.neutral.policy.route_policies.contains_key("CUST_MATCH"));
    assert_eq!(
        ir.neutral.policy.route_policies["BGP_IN"].statements[0]
            .call_policy
            .as_deref(),
        Some("CUST_MATCH")
    );
    assert!(
        hier_config_ir::StructureGraph::from_device(&ir)
            .references
            .iter()
            .any(|r| r.target == StructureId::new(StructureKind::PrefixList, "CUST_PFX"))
    );
    assert!(
        hier_config_ir::StructureGraph::from_device(&ir)
            .references
            .iter()
            .any(|r| r.target == StructureId::new(StructureKind::RoutePolicy, "CUST_MATCH"))
    );
    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}

#[test]
fn ios_6350_appgigabitethernet_eigrp_stub_and_inbound_distribute_list() {
    let cfg = "\
hostname cat9k-1
ip prefix-list EIGRP_IN_PFX seq 10 permit 10.0.0.0/8
interface AppGi1/0/1
 description App hosting port
 no switchport
 ip address 192.168.100.1 255.255.255.0
!
router eigrp 100
 network 192.168.100.0 0.0.0.255
 eigrp stub connected summary
 distribute-list prefix EIGRP_IN_PFX in AppGigabitEthernet1/0/1
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(
        ir.neutral
            .interfaces
            .contains_key("AppGigabitEthernet1/0/1")
    );
    assert_eq!(ir.neutral.routing.eigrp_processes.len(), 1);
    assert!(
        hier_config_ir::StructureGraph::from_device(&ir)
            .references
            .iter()
            .any(|r| r.target == StructureId::new(StructureKind::PrefixList, "EIGRP_IN_PFX"))
    );
    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}

#[test]
fn ios_5814_ip_local_policy_route_map_reference_tracked() {
    let cfg = "\
hostname ios-local-pbr
ip access-list extended LOCAL_MATCH
 permit ip any 10.0.0.0 0.0.0.255
route-map LOCAL_PBR permit 10
 match ip address LOCAL_MATCH
 set ip next-hop 192.0.2.2
ip local policy route-map LOCAL_PBR
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(
        hier_config_ir::StructureGraph::from_device(&ir)
            .references
            .iter()
            .any(|r| r.target == StructureId::new(StructureKind::RoutePolicy, "LOCAL_PBR"))
    );
    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}

#[test]
fn ios_6128_interface_ip_local_proxy_arp_parsed_cleanly() {
    let cfg = "\
hostname ios-arp-1
interface Vlan10
 ip address 10.10.10.1 255.255.255.0
 ip local-proxy-arp
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(
        ir.neutral.interfaces["Vlan10"].local_proxy_arp(),
        "ip local-proxy-arp must be modeled in NeutralInterface.local_proxy_arp()"
    );
    let out = render_tree(&ir, Platform::CiscoIos, RenderMode::Strict).expect("render");
    let rendered = out.tree.lines(out.tree.root, false).join("\n");
    assert!(
        rendered.contains("ip local-proxy-arp"),
        "must preserve ip local-proxy-arp losslessly:\n{rendered}"
    );
    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}

#[test]
fn ios_8104_vrf_scoped_crypto_keyring_and_isakmp_profile_refs() {
    let cfg = "\
hostname ios-vpn-1
vrf definition CUST_A
 rd 65001:10
!
crypto keyring VPN_KEYS vrf CUST_A
 pre-shared-key address 198.51.100.2 key SuperSecret1
!
crypto isakmp profile VPN_PROF
 vrf CUST_A
 keyring VPN_KEYS
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(
        hier_config_ir::StructureGraph::from_device(&ir)
            .references
            .iter()
            .any(|r| {
                r.target == StructureId::new(StructureKind::Vrf, "CUST_A")
                    && r.context == "crypto keyring VPN_KEYS vrf"
            })
    );
    assert!(
        hier_config_ir::StructureGraph::from_device(&ir)
            .references
            .iter()
            .any(|r| {
                r.target == StructureId::new(StructureKind::Vrf, "CUST_A")
                    && r.context == "crypto isakmp profile VPN_PROF keyring VPN_KEYS"
            })
    );
    assert_eq!(
        ir.neutral
            .secrets
            .as_deref()
            .and_then(|s| s.get("crypto-keyring:VPN_KEYS:CUST_A:psk"))
            .map(hier_config_ir::SecretValue::reveal),
        Some("SuperSecret1")
    );
    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}

#[test]
fn ios_5686_interface_no_snmp_trap_link_status() {
    let cfg = "\
hostname ios-snmp-1
interface GigabitEthernet0/1
 description Access port
 no snmp trap link-status
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    let out = render_tree(&ir, Platform::CiscoIos, RenderMode::Strict).expect("render");
    let rendered = out.tree.lines(out.tree.root, false).join("\n");
    assert!(
        rendered.contains("no snmp trap link-status"),
        "must preserve no snmp trap link-status losslessly:\n{rendered}"
    );
    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}

#[test]
fn ios_8816_evpn_vrf_route_target_stitching_syntax() {
    let cfg = "\
hostname iosxe-evpn-1
vrf definition TENANT1
 rd 65001:100
 !
 address-family ipv4
  route-target export 65001:100
  route-target import 65001:100
  route-target export 65001:100 stitching
  route-target import 65001:100 stitching
  route-target both 65001:200 stitching
 exit-address-family
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(ir.residual.is_empty(), "expected zero residual for #8816");
    let vrf = &ir.neutral.vrfs["TENANT1"];
    assert!(vrf.import_route_targets.contains("65001:100"));
    assert!(vrf.import_route_targets.contains("65001:200"));
    assert!(vrf.export_route_targets.contains("65001:100"));
    assert!(vrf.export_route_targets.contains("65001:200"));
    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}

#[test]
fn ios_1260_zbfw_class_map_type_inspect_match_access_group() {
    let cfg = "\
hostname ios-zbfw-1
ip access-list extended WEB_TRAFFIC
 permit tcp 10.1.0.0 0.0.0.255 any eq 443
!
zone security INSIDE
zone security OUTSIDE
!
interface GigabitEthernet0/0
 zone-member security INSIDE
interface GigabitEthernet0/1
 zone-member security OUTSIDE
!
class-map type inspect match-all CM_WEB
 match access-group name WEB_TRAFFIC
!
policy-map type inspect PM_IN_TO_OUT
 class type inspect CM_WEB
  inspect
!
zone-pair security ZP_IN_OUT source INSIDE destination OUTSIDE
 service-policy type inspect PM_IN_TO_OUT
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(ir.residual.is_empty(), "expected zero residual for #1260");
    assert!(
        hier_config_ir::StructureGraph::from_device(&ir)
            .references
            .iter()
            .any(|r| r.target == StructureId::new(StructureKind::Ipv4Acl, "WEB_TRAFFIC"))
    );
    let rule = ir
        .neutral
        .zone_policies()
        .iter()
        .find(|r| r.name == "ZP_IN_OUT")
        .expect("zone-pair rule synthesized");
    assert!(rule.stateful);
    assert_eq!(rule.action, AclAction::Permit);
    assert!(rule.ip_protocols.contains(&IpProtocol::Tcp));
    assert!(rule.dst_ports.contains(&PortRange::single(443)));
    assert!(rule.src_prefixes.contains(&IpPrefix::V4(
        Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap()
    )));
}

#[test]
fn ios_1296_cbac_stateful_inspection_lowered_to_firewall_ir() {
    let cfg = "\
hostname ios-cbac-1
ip inspect name CBAC_FW tcp
ip inspect name CBAC_FW udp
ip inspect name CBAC_FW icmp
interface GigabitEthernet0/0
 ip address 203.0.113.1 255.255.255.252
 ip inspect CBAC_FW out
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(ir.residual.is_empty(), "expected zero residual for #1296");
    assert!(ir.neutral.firewall_sessions().enabled);
    let ext = ir.vendor_ext.as_deref().expect("vendor_ext").data();
    let grp = ext.cbac_groups.get("CBAC_FW").expect("CBAC group lowered");
    assert!(grp.protocols.contains("tcp"));
    assert!(grp.protocols.contains("udp"));
    assert!(grp.protocols.contains("icmp"));
    assert_eq!(
        ext.interface_cbac_out
            .get("GigabitEthernet0/0")
            .map(String::as_str),
        Some("CBAC_FW")
    );
    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}

// ---------------------------------------------------------------------------
// Cisco IOS-XR (#4228, #10136, #1835)
// ---------------------------------------------------------------------------

#[test]
fn xr_4228_parameterized_rpl_definition_and_call_site_substitution() {
    let cfg = "\
hostname xr-rpl-1
prefix-set CUST_PFX
 10.50.0.0/16
end-set
route-policy SET_LP($pfx, $lp)
 if destination in $pfx then
  set local-preference $lp
  pass
 else
  drop
 endif
end-policy
route-policy CALLER_IN
 apply SET_LP(CUST_PFX, 250)
 pass
end-policy
router bgp 65001
 neighbor 192.0.2.2
  remote-as 65002
  address-family ipv4 unicast
   route-policy SET_LP(CUST_PFX, 300) in
  !
 !
";
    let ir = lower_raw(Platform::CiscoXr, cfg);
    assert!(ir.residual.is_empty(), "expected zero residual for #4228");

    let pol250 = &ir.neutral.policy.route_policies["SET_LP(CUST_PFX,250)"];
    assert_eq!(pol250.statements[0].match_prefix_lists, vec!["CUST_PFX"]);
    assert_eq!(pol250.statements[0].set_local_preference, Some(250));

    let pol300 = &ir.neutral.policy.route_policies["SET_LP(CUST_PFX,300)"];
    assert_eq!(pol300.statements[0].set_local_preference, Some(300));

    assert_eq!(
        ir.neutral.policy.route_policies["CALLER_IN"].statements[0]
            .call_policy
            .as_deref(),
        Some("SET_LP(CUST_PFX,250)")
    );
    let nbr =
        &ir.neutral.routing.bgp_processes[0].neighbors[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))];
    assert_eq!(nbr.import_policy.as_deref(), Some("SET_LP(CUST_PFX,300)"));

    assert_strict_roundtrip(Platform::CiscoXr, &ir);
}

#[test]
fn xr_10136_isis_sr_mpls_flex_algo_prefix_sid_ti_lfa() {
    let cfg = "\
hostname xr-sr-1
router isis CORE
 is-type level-2-only
 net 49.0001.1921.6800.1001.00
 distribute link-state
 nsf ietf
 log adjacency changes
 affinity-map
  name BLUE bit-position 1
 flex-algo 128
  metric-type delay
  priority 128
  advertise-definition
  affinity exclude-any BLUE
 address-family ipv4 unicast
  metric-style wide
  microloop avoidance segment-routing
  segment-routing mpls
  segment-routing mpls sr-prefer
  redistribute connected
 interface Loopback0
  passive
  address-family ipv4 unicast
   prefix-sid index 100
   prefix-sid algorithm 128 index 200
 interface GigabitEthernet0/0/0/0
  circuit-type level-2-only
  point-to-point
  hello-padding disable
  address-family ipv4 unicast
   fast-reroute per-prefix
   fast-reroute per-prefix ti-lfa
   fast-reroute per-prefix tiebreaker node-protecting index 100
   metric 50
";
    let ir = lower_raw(Platform::CiscoXr, cfg);
    assert_eq!(ir.neutral.routing.isis_processes.len(), 1);
    let out = render_tree(&ir, Platform::CiscoXr, RenderMode::Strict).expect("render");
    let rendered = out.tree.lines(out.tree.root, false).join("\n");
    for needle in [
        "flex-algo 128",
        "segment-routing mpls",
        "prefix-sid index 100",
        "fast-reroute per-prefix ti-lfa",
    ] {
        assert!(
            rendered.contains(needle),
            "must preserve `{needle}` losslessly:\n{rendered}"
        );
    }

    let isis = &ir.neutral.routing.isis_processes[0];
    assert_eq!(isis.tag, "CORE");
    assert_eq!(isis.level, IsisLevel::Level2);
    assert_eq!(isis.area_id(), Some("49.0001"));
    assert_eq!(isis.system_id(), Some("1921.6800.1001"));
    assert!(isis.redistribute_connected);
    assert!(isis.passive_interfaces.contains("Loopback0"));

    let gi0 = ir.neutral.interfaces["GigabitEthernet0/0/0/0"]
        .isis()
        .expect("IS-IS interface config");
    assert_eq!(gi0.network_type, Some(IsisNetworkType::PointToPoint));
    assert_eq!(gi0.level, Some(IsisLevel::Level2));
    assert_eq!(gi0.metric_l2, Some(50));
    assert!(
        ir.residual.is_empty(),
        "xr_10136 must lower with zero residual, got: {:?}",
        ir.residual.leaf_lineages()
    );

    assert_strict_roundtrip(Platform::CiscoXr, &ir);
}

#[test]
fn xr_1835_class_map_negated_match_not_dscp() {
    let cfg = "\
hostname xr-qos-1
class-map match-any VOICE
 match dscp ef
 match not dscp default
 match not dscp cs1 af11
 match not cos 0
 end-class-map
";
    let ir = lower_raw(Platform::CiscoXr, cfg);
    let out = render_tree(&ir, Platform::CiscoXr, RenderMode::Strict).expect("render");
    let rendered = out.tree.lines(out.tree.root, false).join("\n");
    for needle in [
        "class-map match-any VOICE",
        "match not dscp default",
        "match not cos 0",
    ] {
        assert!(
            rendered.contains(needle),
            "must preserve `{needle}` losslessly:\n{rendered}"
        );
    }
    assert_strict_roundtrip(Platform::CiscoXr, &ir);
}

// ---------------------------------------------------------------------------
// Cisco ASA (#6993, #3086, #5339, #6421, #8962)
// ---------------------------------------------------------------------------

#[test]
fn asa_6993_multiple_context_mode_and_allocate_interface() {
    let cfg = "\
hostname asa-sys-01
admin-context admin
context admin
 allocate-interface Management0/0
context tenant-a
 description Tenant A context
 allocate-interface GigabitEthernet0/0 outside_if
 allocate-interface GigabitEthernet0/1.100 inside_if visible
";
    let model = parse_cisco_asa_config(cfg);
    assert!(model.vrfs.contains_key("admin"));
    assert_eq!(
        model.vrfs["tenant-a"].description.as_deref(),
        Some("Tenant A context")
    );
    assert_eq!(model.interfaces["Management0/0"].vrf(), Some("admin"));
    assert_eq!(model.interfaces["outside_if"].vrf(), Some("tenant-a"));
    assert_eq!(model.interfaces["inside_if"].vrf(), Some("tenant-a"));
}

#[test]
fn asa_3086_object_nat_bidirectional_dnat_port_forward_and_precedence() {
    let cfg = "\
hostname asa-nat-01
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.1 255.255.255.0
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
object network CORP_NET
 subnet 10.0.0.0 255.255.255.0
 nat (inside,outside) dynamic interface
object network WEB_SRV
 host 10.0.0.10
 nat (inside,outside) static 203.0.113.10 service tcp www 8080
";
    let model = parse_cisco_asa_config(cfg);
    // Static Object NAT (WEB_SRV) must sort BEFORE Dynamic Object NAT (CORP_NET),
    // and emit both outbound SNAT and inbound pre-ACL DNAT with port translation.
    assert_eq!(model.nat_rules().len(), 3);
    assert_eq!(
        (
            model.nat_rules()[0].name.as_str(),
            model.nat_rules()[0].direction,
            model.nat_rules()[0].kind,
            model.nat_rules()[0].ip_protocol,
            model.nat_rules()[0].match_port,
            model.nat_rules()[0].translated_port,
        ),
        (
            "asa-nat-s2-WEB_SRV",
            NatDirection::Source,
            NatKind::Static,
            Some(6),
            Some(80),
            Some(8080),
        )
    );
    assert_eq!(
        (
            model.nat_rules()[1].name.as_str(),
            model.nat_rules()[1].direction,
            model.nat_rules()[1].kind,
            model.nat_rules()[1].match_prefix,
            model.nat_rules()[1].translated_prefix,
            model.nat_rules()[1].match_port,
            model.nat_rules()[1].translated_port,
        ),
        (
            "asa-nat-s2-WEB_SRV-inbound-dnat",
            NatDirection::Destination,
            NatKind::Static,
            Some(IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 10), 32).unwrap()
            )),
            Some(IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 10), 32).unwrap()
            )),
            Some(8080),
            Some(80),
        )
    );
    assert_eq!(
        (
            model.nat_rules()[2].name.as_str(),
            model.nat_rules()[2].kind,
            model.nat_rules()[2].overload,
        ),
        ("asa-nat-s2-CORP_NET", NatKind::DynamicPool, true)
    );
}

#[test]
fn asa_5339_access_group_per_user_override_trailing_keyword() {
    let cfg = "\
hostname asa-acl-01
interface GigabitEthernet0/0
 nameif outside
 security-level 0
access-list OUTSIDE_IN extended permit tcp any4 host 10.0.0.10 eq https
access-group OUTSIDE_IN in interface outside per-user-override
";
    let model = parse_cisco_asa_config(cfg);
    assert_eq!(
        model.interfaces["GigabitEthernet0/0"].ingress_ipv4_acl(),
        Some("OUTSIDE_IN")
    );
    assert!(
        hier_config_ir::StructureGraph::from_model(&model)
            .references
            .iter()
            .any(|r| r.target == StructureId::new(StructureKind::Ipv4Acl, "OUTSIDE_IN"))
    );
}

#[test]
fn asa_6421_aaa_server_tacacs_radius_hosts_and_source_interfaces() {
    let cfg = "\
hostname asa-aaa-01
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.1.1.1 255.255.255.0
interface Management0/0
 nameif mgmt
 security-level 100
 ip address 10.2.2.1 255.255.255.0
aaa-server TACACS_GRP protocol tacacs+
aaa-server TACACS_GRP (inside) host 10.1.1.10
 key tacSecret1
aaa-server RADIUS_GRP protocol radius
aaa-server RADIUS_GRP (mgmt) host 10.2.2.20
 key radSecret2
";
    let model = parse_cisco_asa_config(cfg);
    let login_lists = &model
        .management
        .as_deref()
        .expect("management")
        .aaa
        .login_lists;
    let tacacs = login_lists
        .iter()
        .find(|l| l.list_name == "TACACS_GRP")
        .expect("TACACS_GRP parsed");
    assert!(tacacs.methods.contains(&"tacacs+".to_string()));
    assert!(
        tacacs
            .methods
            .contains(&"host:10.1.1.10@GigabitEthernet0/1".to_string())
    );

    let radius = login_lists
        .iter()
        .find(|l| l.list_name == "RADIUS_GRP")
        .expect("RADIUS_GRP parsed");
    assert!(radius.methods.contains(&"radius".to_string()));
    assert!(
        radius
            .methods
            .contains(&"host:10.2.2.20@Management0/0".to_string())
    );
    assert_eq!(
        model
            .secrets
            .as_deref()
            .and_then(|s| s.get("aaa-server:TACACS_GRP:10.1.1.10:key"))
            .map(hier_config_ir::SecretValue::reveal),
        Some("tacSecret1")
    );
    assert!(
        hier_config_ir::StructureGraph::from_model(&model)
            .references
            .iter()
            .any(|r| r.target == StructureId::new(StructureKind::Interface, "GigabitEthernet0/1"))
    );
}

#[test]
fn asa_8962_eigrp_routing_extraction_into_eigrp_ir() {
    let cfg = "\
hostname asa-eigrp-01
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.1 255.255.255.252
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
 bandwidth 100000
 delay 10
router eigrp 100
 eigrp router-id 192.0.2.1
 network 10.0.0.0 255.255.255.0
 passive-interface default
 no passive-interface inside
 redistribute connected
 redistribute static
 metric weights 0 1 0 1 0 0
 distance eigrp 90 170
";
    let model = parse_cisco_asa_config(cfg);
    assert_eq!(model.routing.eigrp_processes.len(), 1);
    let proc = &model.routing.eigrp_processes[0];
    assert_eq!(proc.asn, 100);
    assert_eq!(proc.router_id, Some(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(proc.networks.len(), 1);
    assert_eq!(
        proc.networks[0].prefix,
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24).unwrap()
    );
    assert!(proc.passive_interface_default);
    assert!(proc.active_interfaces.contains("GigabitEthernet0/1"));
    assert!(proc.redistribute_connected);
    assert!(proc.redistribute_static);
    assert_eq!(proc.k_values, EigrpKValues::new(1, 0, 1, 0, 0));

    let eigrp_if = model.interfaces["GigabitEthernet0/1"]
        .eigrp()
        .expect("interface EIGRP metrics");
    assert_eq!(eigrp_if.bandwidth_kbps, Some(100_000));
    assert_eq!(eigrp_if.delay_tens_usec, Some(10));
}

#[allow(clippy::cognitive_complexity)]
#[test]
fn ios_bgp_deterministic_med_auto_summary_inject_and_advertise_map_roundtrip() {
    let cfg = "\
hostname ios-bgp-adv
route-map ADV_RM permit 10
route-map EXIST_RM permit 10
route-map NON_EXIST_RM permit 10
route-map INJ_RM permit 10
route-map AGG_EXIST permit 10
router bgp 65001
 bgp router-id 10.0.0.1
 bgp deterministic-med
 bgp always-compare-med
 auto-summary
 bgp inject-map INJ_RM exist-map AGG_EXIST copy-attributes
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 advertise-map ADV_RM exist-map EXIST_RM
 neighbor 192.0.2.3 remote-as 65003
 neighbor 192.0.2.3 advertise-map ADV_RM non-exist-map NON_EXIST_RM
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert!(ir.residual.is_empty(), "expected zero residual");
    let bgp = &ir.neutral.routing.bgp_processes[0];
    assert!(bgp.deterministic_med);
    assert!(bgp.always_compare_med);
    assert!(bgp.auto_summary);
    assert_eq!(bgp.conditional_injections.len(), 1);
    assert_eq!(bgp.conditional_injections[0].inject_map, "INJ_RM");
    assert_eq!(bgp.conditional_injections[0].exist_map, "AGG_EXIST");
    assert!(bgp.conditional_injections[0].copy_attributes);

    let n2 = &bgp.neighbors[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))];
    assert_eq!(n2.conditional_advertisements.len(), 1);
    assert!(n2.conditional_advertisements[0].advertise_when_exists);
    assert_eq!(n2.conditional_advertisements[0].advertise_map, "ADV_RM");
    assert_eq!(n2.conditional_advertisements[0].condition_map, "EXIST_RM");

    let n3 = &bgp.neighbors[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3))];
    assert_eq!(n3.conditional_advertisements.len(), 1);
    assert!(!n3.conditional_advertisements[0].advertise_when_exists);
    assert_eq!(
        n3.conditional_advertisements[0].condition_map,
        "NON_EXIST_RM"
    );

    assert_strict_roundtrip(Platform::CiscoIos, &ir);
}
