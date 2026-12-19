//! Regression tests for Batfish P1 High-Ease Cisco IOS/XR/ASA & Arista EOS codec issues:
//! #5462, #8610, #8232, #6322, #8265, #7137, #8645, #8644, #6007, #9015, #8083, #5984, #5223.

use crate::common::{
    assert_all, assert_defs, assert_eqs, assert_refs, has_ref, ip4, ipv4_acl, lower_raw,
    nh_iface_ip, nh_ip, render_and_relower, svc_group,
};
use hier_config_codecs::parse_cisco_asa_config;
use hier_config_core::Platform;
use hier_config_ir::{
    AclAction, IpPrefix, IpProtocol, NatDirection, NatKind, PortRange, StaticRouteNextHop,
    StructureId, StructureKind,
};

// Arista EOS (#5462, #8610, #8232)

#[test]
fn eos_5462_interfaces_without_shutdown_default_enabled() {
    let cfg = "\
hostname eos-leaf-1
interface Ethernet1
   description uplink-no-explicit-no-shut
   no switchport
   ip address 10.0.0.1/30
interface Ethernet2
interface Ethernet3
   description explicit-shut
   shutdown
interface Ethernet4
   no shutdown
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    let ifs = &ir.neutral.interfaces;
    assert_all!(
        ifs["Ethernet1"].enabled,
        ifs["Ethernet2"].enabled,
        !ifs["Ethernet3"].enabled,
        ifs["Ethernet4"].enabled,
    );
    let (_, ir2) = render_and_relower(&ir, Platform::AristaEos);
    assert_eqs!(
        ifs["Ethernet1"].enabled => ir2.neutral.interfaces["Ethernet1"].enabled,
        ifs["Ethernet3"].enabled => ir2.neutral.interfaces["Ethernet3"].enabled,
    );
}

#[test]
fn eos_8610_fully_specified_static_routes_with_interface_and_next_hop_ip() {
    let cfg = "\
hostname eos-rtr-1
vrf instance MGMT
interface Ethernet1
   no switchport
   ip address 192.0.2.1/30
interface Management1
   vrf MGMT
   ip address 198.51.100.2/24
ip route 10.10.0.0/16 Ethernet1 192.0.2.2
ip route vrf MGMT 0.0.0.0/0 Management1 198.51.100.1 200 tag 42 name MGMT_GW
ip route 10.20.0.0/16 Eth1 192.0.2.2
ip route 10.30.0.0 255.255.0.0 Ethernet 1 192.0.2.2
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    let sr = &ir.neutral.routing.static_routes;
    let eth1_nh = nh_iface_ip("Ethernet1", ip4(192, 0, 2, 2));
    assert_eqs!(
        sr.len() => 4,
        sr[0].vrf => "default",
        sr[0].next_hop => eth1_nh,
        sr[1].vrf => "MGMT",
        sr[1].next_hop => nh_iface_ip("Management1", ip4(198, 51, 100, 1)),
        sr[1].admin_distance => Some(200),
        sr[1].tag => Some(42),
        sr[2].next_hop => eth1_nh,
        sr[3].next_hop => eth1_nh,
    );
}

#[test]
fn eos_8232_extended_acl_ttl_and_tracked_clauses_preserved() {
    let cfg = "\
hostname eos-acl-1
ip access-list EDGE_IN
   10 permit tcp any any eq bgp ttl eq 255
   20 permit ip 10.0.0.0/8 any ttl gt 1 log
   30 permit tcp any host 192.0.2.10 eq https tracked
   40 deny ip any any ttl range 1 10 tracked log
";
    let ir = lower_raw(Platform::AristaEos, cfg);
    let acl = ipv4_acl(&ir.neutral, "EDGE_IN");
    assert_eqs!(
        acl.lines.len() => 4,
        acl.lines[0].sequence => Some(10),
        acl.lines[0].protocol => IpProtocol::Tcp,
        acl.lines[0].dst_ports => vec![PortRange::single(179)],
        acl.lines[1].sequence => Some(20),
        acl.lines[2].sequence => Some(30),
        acl.lines[2].dst_ports => vec![PortRange::single(443)],
        acl.lines[3].sequence => Some(40),
        acl.lines[3].action => AclAction::Deny,
    );
    assert_all!(acl.lines[1].log, acl.lines[3].log);
}

// Cisco IOS / IOS-XE (#6322, #8265, #7137)

#[test]
fn ios_6322_ip_route_permanent_not_misparsed_as_interface() {
    let cfg = "\
hostname ios-rtr-1
ip route 10.0.0.0 255.255.255.0 192.0.2.1 permanent
ip route 10.1.0.0 255.255.255.0 GigabitEthernet0/0 192.0.2.2 200 permanent
ip route 10.2.0.0 255.255.255.0 Null0 permanent
ip route 10.3.0.0 255.255.255.0 permanent
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    let sr = &ir.neutral.routing.static_routes;
    assert_eqs!(
        sr.len() => 3,
        sr[0].next_hop => nh_ip(ip4(192, 0, 2, 1)),
        sr[1].next_hop => nh_iface_ip("GigabitEthernet0/0", ip4(192, 0, 2, 2)),
        sr[1].admin_distance => Some(200),
        sr[2].next_hop => StaticRouteNextHop::Discard,
    );
    for route in sr {
        if let StaticRouteNextHop::Interface { interface }
        | StaticRouteNextHop::InterfaceAndIp { interface, .. } = &route.next_hop
        {
            assert!(!interface.eq_ignore_ascii_case("permanent"));
        }
    }
}

#[test]
fn ios_8265_router_isis_route_map_references_tracked() {
    let cfg = "\
hostname iosxe-isis-1
route-map RM_CONN permit 10
route-map RM_BGP permit 10
route-map RM_FRR permit 10
route-map RM_UNUSED permit 10
router isis CORE
 net 49.0001.1921.6800.1001.00
 redistribute connected level-1 route-map RM_CONN
 redistribute bgp 65001 level-2 route-map RM_BGP
 fast-reroute per-prefix level-2 route-map RM_FRR
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    assert_refs(
        &ir.neutral,
        &[
            (StructureKind::RoutePolicy, "RM_CONN"),
            (StructureKind::RoutePolicy, "RM_BGP"),
            (StructureKind::RoutePolicy, "RM_FRR"),
        ],
    );
    assert!(!has_ref(
        &ir.neutral,
        StructureKind::RoutePolicy,
        "RM_UNUSED"
    ));
}

#[test]
fn ios_7137_ip_nat_inside_source_route_map_pool_overload_reversible() {
    let cfg = "\
hostname ios-nat-1
route-map NAT_RM permit 10
ip nat pool PUB_POOL 198.51.100.10 198.51.100.20 netmask 255.255.255.0
ip nat inside source route-map NAT_RM pool PUB_POOL overload reversible
ip nat inside source route-map NAT_RM pool PUB_POOL vrf CUST reversible
";
    let ir = lower_raw(Platform::CiscoIos, cfg);
    let rules = ir.neutral.nat_rules();
    assert_eqs!(
        rules.len() => 2,
        rules[0].direction => NatDirection::Source,
        rules[0].kind => NatKind::DynamicPool,
        rules[0].pool_name.as_deref() => Some("PUB_POOL"),
        rules[0].vrf => None,
        rules[1].pool_name.as_deref() => Some("PUB_POOL"),
        rules[1].vrf.as_deref() => Some("CUST"),
    );
    assert_all!(
        rules[0].overload,
        !rules[1].overload,
        has_ref(&ir.neutral, StructureKind::RoutePolicy, "NAT_RM")
    );
}

// Cisco IOS-XR (#8645, #8644, #6007)

#[test]
fn xr_8645_extcommunity_set_rt_4byte_asn_and_following_policies_preserved() {
    let cfg = "\
hostname xr-pe-1
extcommunity-set rt RT_4BYTE
  65001:100,
  65536:200,
  4200000001:300,
  16:32
end-set
prefix-set AFTER_EXTCOMM
  10.0.0.0/8 ge 16 le 24
end-set
route-policy MATCH_RT
  if extcommunity rt matches-any RT_4BYTE then
    pass
  else
    drop
  endif
end-policy
";
    let ir = lower_raw(Platform::CiscoXr, cfg);
    let flat_rts: Vec<&str> = ir.neutral.policy.community_lists["RT_4BYTE"]
        .entries
        .iter()
        .flat_map(|e| e.communities.iter().map(String::as_str))
        .collect();
    for rt in [
        "rt:65001:100",
        "rt:65536:200",
        "rt:4200000001:300",
        "rt:16:32",
    ] {
        assert!(flat_rts.contains(&rt), "missing {rt}");
    }
    assert!(ir.neutral.policy.prefix_lists.contains_key("AFTER_EXTCOMM"));
    assert_eq!(
        ir.neutral.policy.route_policies["MATCH_RT"].statements[0].match_communities,
        vec!["RT_4BYTE"]
    );
}

#[test]
fn xr_8644_router_bgp_vrf_address_family_redistribute_connected() {
    fn bgp<'a>(c: &'a hier_config_ir::NeutralConfig, vrf: &str) -> &'a hier_config_ir::BgpProcess {
        c.routing
            .bgp_processes
            .iter()
            .find(|p| p.vrf == vrf)
            .expect(vrf)
    }
    let cfg = "\
hostname xr-pe-2
vrf CUST_A
 address-family ipv4 unicast
router bgp 65001
 bgp router-id 10.0.0.1
 address-family ipv4 unicast
  redistribute static
 !
 vrf CUST_A
  rd 65001:100
  address-family ipv4 unicast
   redistribute connected
  !
 !
!
";
    let ir = lower_raw(Platform::CiscoXr, cfg);
    let (def, cust) = (bgp(&ir.neutral, "default"), bgp(&ir.neutral, "CUST_A"));
    assert_all!(
        def.redistribute_static,
        !def.redistribute_connected,
        cust.redistribute_connected
    );
    assert_eq!(cust.local_as, 65001);
    let (_, ir2) = render_and_relower(&ir, Platform::CiscoXr);
    assert!(bgp(&ir2.neutral, "CUST_A").redistribute_connected);
}

#[test]
fn xr_6007_mixed_ipv4_ipv6_prefix_set_in_dual_stack_route_policy() {
    let cfg = "\
hostname xr-dual-1
prefix-set DEFAULT_DUAL_STACK
  0.0.0.0/0,
  ::/0
end-set
prefix-set INLINE_DUAL_STACK
  0.0.0.0/0 le 24, ::/0 le 48
end-set
route-policy ALLOW_DEFAULT
  if destination in DEFAULT_DUAL_STACK then
    pass
  else
    drop
  endif
end-policy
";
    let ir = lower_raw(Platform::CiscoXr, cfg);
    let ps = &ir.neutral.policy.prefix_lists["DEFAULT_DUAL_STACK"];
    let inline_ps = &ir.neutral.policy.prefix_lists["INLINE_DUAL_STACK"];
    assert_all!(
        matches!(ps.entries[0].prefix, IpPrefix::V4(_)),
        matches!(ps.entries[1].prefix, IpPrefix::V6(_))
    );
    assert_eqs!(
        ps.entries.len() => 2,
        inline_ps.entries.len() => 2,
        inline_ps.entries[0].max_prefix_len => Some(24),
        inline_ps.entries[1].max_prefix_len => Some(48),
        ir.neutral.policy.route_policies["ALLOW_DEFAULT"].statements[0].match_prefix_lists => vec!["DEFAULT_DUAL_STACK"],
    );
}

// Cisco ASA (#9015, #8083, #5984, #5223)

#[test]
fn asa_9015_object_group_service_tcp_nested_port_object_resolution() {
    let cfg = "\
ASA Version 9.16
hostname asa-svc-1
object-group service EXTRA_WEB tcp
 port-object eq 8443
 port-object range 8080 8081
object-group service WEB_PORTS tcp
 port-object eq http
 port-object eq https
 port-object-group EXTRA_WEB
access-list outside_in extended permit tcp any4 host 192.0.2.10 object-group WEB_PORTS
";
    let model = parse_cisco_asa_config(cfg);
    let acl = ipv4_acl(&model, "outside_in");
    assert_eq!(acl.lines.len(), 1);
    let line = &acl.lines[0];
    assert_eq!(line.protocol, IpProtocol::Tcp);
    assert_eq!(line.service_object_group.as_deref(), Some("WEB_PORTS"));
    assert_eq!(
        line.dst_ports,
        vec![
            PortRange::single(80),
            PortRange::single(443),
            PortRange::single(8443),
            PortRange::new(8080, 8081).unwrap(),
        ]
    );
}

#[test]
fn asa_8083_access_group_binds_accurately_to_nameif_and_port_channel() {
    let cfg = "\
ASA Version 9.16
hostname asa-po-1
access-group inside_in in interface INSIDE
access-group dmz_out out interface dmz
interface GigabitEthernet0/0
 channel-group 1 mode active
interface Port-channel1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
 no shutdown
interface Port-channel1.100
 nameif dmz
 security-level 50
 ip address 172.16.100.1 255.255.255.0
 no shutdown
access-list inside_in extended permit ip any4 any4
access-list dmz_out extended permit tcp any4 any4 eq https
";
    let model = parse_cisco_asa_config(cfg);
    assert_eqs!(
        model.interfaces["Port-channel1"].ingress_ipv4_acl() => Some("inside_in"),
        model.interfaces["Port-channel1.100"].egress_ipv4_acl() => Some("dmz_out"),
    );
    assert!(!model.interfaces.contains_key("INSIDE") && !model.interfaces.contains_key("dmz"));
}

#[test]
fn asa_5984_object_group_protocol_expands_member_protocols_in_acl() {
    let cfg = "\
ASA Version 9.16
hostname asa-proto-1
object-group protocol EXTRA_PROTOS
 protocol-object icmp
object-group protocol TCP_UDP_ICMP
 protocol-object tcp
 protocol-object udp
 group-object EXTRA_PROTOS
access-list outside_in extended permit object-group TCP_UDP_ICMP any4 host 192.0.2.53 eq domain
";
    let model = parse_cisco_asa_config(cfg);
    let acl = ipv4_acl(&model, "outside_in");
    let protos: Vec<IpProtocol> = acl.lines.iter().map(|l| l.protocol).collect();
    assert_eqs!(acl.lines.len() => 3, protos => vec![IpProtocol::Tcp, IpProtocol::Udp, IpProtocol::Icmp]);
    for line in &acl.lines {
        assert_eqs!(line.dst_ports => vec![PortRange::single(53)], line.service_object_group.as_deref() => Some("TCP_UDP_ICMP"));
    }
}

#[test]
fn asa_5223_builtin_service_objects_prepopulated_and_resolve() {
    let cfg = "\
ASA Version 9.16
hostname asa-builtin-1
access-list vpn_in extended permit object esp any4 any4
access-list vpn_in extended permit object ah any4 any4
access-list vpn_in extended permit object gre any4 any4
access-list vpn_in extended permit object icmp any4 any4
access-list vpn_in extended permit object tcp any4 any4 eq ssh
access-list vpn_in extended permit object udp any4 any4 eq ntp
access-list vpn_in extended permit object ip any4 any4
";
    let model = parse_cisco_asa_config(cfg);
    let builtins = ["icmp", "tcp", "udp", "ip", "esp", "ah", "gre"];
    for b in builtins {
        let _ = svc_group(&model, b);
    }
    assert_defs(
        &model,
        &builtins.map(|b| (StructureKind::ServiceObjectGroup, b)),
    );
    let undefined: Vec<&StructureId> = model
        .structure_references
        .iter()
        .flat_map(|v| v.iter())
        .map(|r| &r.target)
        .filter(|t| {
            !model
                .defined_structures
                .as_deref()
                .is_some_and(|s| s.contains(t))
        })
        .collect();
    assert!(
        undefined.is_empty(),
        "undefined built-in refs: {undefined:?}"
    );
    let protos: Vec<IpProtocol> = ipv4_acl(&model, "vpn_in")
        .lines
        .iter()
        .map(|l| l.protocol)
        .collect();
    assert_eq!(
        protos,
        vec![
            IpProtocol::Esp,
            IpProtocol::Ah,
            IpProtocol::Gre,
            IpProtocol::Icmp,
            IpProtocol::Tcp,
            IpProtocol::Udp,
            IpProtocol::Any,
        ]
    );
}
