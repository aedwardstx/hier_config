//! Regression tests for Batfish P1 High-Ease Cisco IOS/XR/ASA & Arista EOS codec issues:
//! #5462, #8610, #8232, #6322, #8265, #7137, #8645, #8644, #6007, #9015, #8083, #5984, #5223.

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{lower_tree, parse_cisco_asa_config, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, IpPrefix, IpProtocol, NatDirection, NatKind, PortRange, RenderMode,
    StaticRouteNextHop, StructureId, StructureKind,
};

fn lower_raw(platform: Platform, raw: &str) -> hier_config_ir::NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

// ---------------------------------------------------------------------------
// Arista EOS (#5462, #8610, #8232)
// ---------------------------------------------------------------------------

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
    assert!(
        ir.neutral.interfaces["Ethernet1"].enabled,
        "EOS interface without shutdown must default to enabled = true"
    );
    assert!(
        ir.neutral.interfaces["Ethernet2"].enabled,
        "bare EOS interface must default to enabled = true"
    );
    assert!(
        !ir.neutral.interfaces["Ethernet3"].enabled,
        "EOS interface with explicit shutdown must have enabled = false"
    );
    assert!(ir.neutral.interfaces["Ethernet4"].enabled);

    // Round-trip preserves enabled state.
    let rendered = render_tree(&ir, Platform::AristaEos, RenderMode::Strict).expect("render");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        ir.neutral.interfaces["Ethernet1"].enabled,
        ir2.neutral.interfaces["Ethernet1"].enabled
    );
    assert_eq!(
        ir.neutral.interfaces["Ethernet3"].enabled,
        ir2.neutral.interfaces["Ethernet3"].enabled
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
    assert_eq!(ir.neutral.routing.static_routes.len(), 4);

    assert_eq!(ir.neutral.routing.static_routes[0].vrf, "default");
    assert_eq!(
        ir.neutral.routing.static_routes[0].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "Ethernet1".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        }
    );

    assert_eq!(ir.neutral.routing.static_routes[1].vrf, "MGMT");
    assert_eq!(
        ir.neutral.routing.static_routes[1].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "Management1".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        }
    );
    assert_eq!(
        ir.neutral.routing.static_routes[1].admin_distance,
        Some(200)
    );
    assert_eq!(ir.neutral.routing.static_routes[1].tag, Some(42));

    assert_eq!(
        ir.neutral.routing.static_routes[2].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "Ethernet1".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        }
    );
    assert_eq!(
        ir.neutral.routing.static_routes[3].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "Ethernet1".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        }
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
    let acl = ir
        .neutral
        .ipv4_acls()
        .and_then(|m| m.get("EDGE_IN"))
        .expect("EDGE_IN ACL");
    assert_eq!(
        acl.lines.len(),
        4,
        "all 4 ACEs with ttl/tracked clauses must be parsed without dropping"
    );
    assert_eq!(acl.lines[0].sequence, Some(10));
    assert_eq!(acl.lines[0].protocol, IpProtocol::Tcp);
    assert_eq!(acl.lines[0].dst_ports, vec![PortRange::single(179)]);

    assert_eq!(acl.lines[1].sequence, Some(20));
    assert!(acl.lines[1].log);

    assert_eq!(acl.lines[2].sequence, Some(30));
    assert_eq!(acl.lines[2].dst_ports, vec![PortRange::single(443)]);

    assert_eq!(acl.lines[3].sequence, Some(40));
    assert_eq!(acl.lines[3].action, AclAction::Deny);
    assert!(acl.lines[3].log);
}

// ---------------------------------------------------------------------------
// Cisco IOS / IOS-XE (#6322, #8265, #7137)
// ---------------------------------------------------------------------------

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
    assert_eq!(
        ir.neutral.routing.static_routes.len(),
        3,
        "3 valid permanent routes must parse and invalid 'permanent' as target must be rejected"
    );
    assert_eq!(
        ir.neutral.routing.static_routes[0].next_hop,
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        }
    );
    assert_eq!(
        ir.neutral.routing.static_routes[1].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "GigabitEthernet0/0".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        }
    );
    assert_eq!(
        ir.neutral.routing.static_routes[1].admin_distance,
        Some(200)
    );
    assert_eq!(
        ir.neutral.routing.static_routes[2].next_hop,
        StaticRouteNextHop::Discard
    );

    // Ensure no route misparsed "permanent" as an interface name.
    for route in &ir.neutral.routing.static_routes {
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
    let referenced_rms: Vec<&str> = ir
        .neutral
        .structure_references
        .iter()
        .flat_map(|v| v.iter())
        .filter(|r| r.target.kind == StructureKind::RoutePolicy)
        .map(|r| r.target.name.as_str())
        .collect();

    assert!(
        referenced_rms.contains(&"RM_CONN"),
        "redistribute connected route-map must be tracked"
    );
    assert!(
        referenced_rms.contains(&"RM_BGP"),
        "redistribute bgp route-map must be tracked"
    );
    assert!(
        referenced_rms.contains(&"RM_FRR"),
        "fast-reroute per-prefix route-map must be tracked"
    );
    assert!(!referenced_rms.contains(&"RM_UNUSED"));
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
    assert_eq!(ir.neutral.nat_rules().len(), 2);

    let r0 = &ir.neutral.nat_rules()[0];
    assert_eq!(r0.direction, NatDirection::Source);
    assert_eq!(r0.kind, NatKind::DynamicPool);
    assert_eq!(r0.pool_name.as_deref(), Some("PUB_POOL"));
    assert!(r0.overload);
    assert_eq!(r0.vrf, None);

    let r1 = &ir.neutral.nat_rules()[1];
    assert_eq!(r1.pool_name.as_deref(), Some("PUB_POOL"));
    assert!(!r1.overload);
    assert_eq!(r1.vrf.as_deref(), Some("CUST"));

    assert!(
        ir.neutral
            .structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| { r.target == StructureId::new(StructureKind::RoutePolicy, "NAT_RM") }),
        "NAT route-map reference must be recorded"
    );
}

// ---------------------------------------------------------------------------
// Cisco IOS-XR (#8645, #8644, #6007)
// ---------------------------------------------------------------------------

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
    let rt_set = ir
        .neutral
        .policy
        .community_lists
        .get("RT_4BYTE")
        .expect("RT_4BYTE extcommunity-set must be parsed");
    let flat_rts: Vec<&str> = rt_set
        .entries
        .iter()
        .flat_map(|e| e.communities.iter().map(String::as_str))
        .collect();
    assert!(flat_rts.contains(&"rt:65001:100"));
    assert!(flat_rts.contains(&"rt:65536:200"));
    assert!(flat_rts.contains(&"rt:4200000001:300"));
    assert!(flat_rts.contains(&"rt:16:32"));

    assert!(
        ir.neutral.policy.prefix_lists.contains_key("AFTER_EXTCOMM"),
        "prefix-set following extcommunity-set must not be dropped"
    );
    let rp = ir
        .neutral
        .policy
        .route_policies
        .get("MATCH_RT")
        .expect("route-policy following extcommunity-set must not be dropped");
    assert_eq!(rp.statements[0].match_communities, vec!["RT_4BYTE"]);
}

#[test]
fn xr_8644_router_bgp_vrf_address_family_redistribute_connected() {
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
    let default_bgp = ir
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "default")
        .expect("default VRF BGP process");
    assert!(default_bgp.redistribute_static);
    assert!(!default_bgp.redistribute_connected);

    let vrf_bgp = ir
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "CUST_A")
        .expect("CUST_A VRF BGP process");
    assert_eq!(vrf_bgp.local_as, 65001);
    assert!(vrf_bgp.redistribute_connected);

    // Verify round-trip preserves VRF BGP redistribute connected.
    let rendered = render_tree(&ir, Platform::CiscoXr, RenderMode::Strict).expect("render");
    let ir2 = lower_tree(&rendered.tree).expect("re-lower");
    let vrf_bgp2 = ir2
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "CUST_A")
        .expect("CUST_A VRF BGP after round-trip");
    assert!(vrf_bgp2.redistribute_connected);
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
    let ps = ir
        .neutral
        .policy
        .prefix_lists
        .get("DEFAULT_DUAL_STACK")
        .expect("mixed IPv4/IPv6 prefix-set");
    assert_eq!(ps.entries.len(), 2);
    assert!(matches!(ps.entries[0].prefix, IpPrefix::V4(_)));
    assert!(matches!(ps.entries[1].prefix, IpPrefix::V6(_)));

    let inline_ps = ir
        .neutral
        .policy
        .prefix_lists
        .get("INLINE_DUAL_STACK")
        .expect("inline comma-separated dual-stack prefix-set");
    assert_eq!(inline_ps.entries.len(), 2);
    assert_eq!(inline_ps.entries[0].max_prefix_len, Some(24));
    assert_eq!(inline_ps.entries[1].max_prefix_len, Some(48));

    let rp = ir
        .neutral
        .policy
        .route_policies
        .get("ALLOW_DEFAULT")
        .expect("dual-stack route-policy");
    assert_eq!(
        rp.statements[0].match_prefix_lists,
        vec!["DEFAULT_DUAL_STACK"]
    );
}

// ---------------------------------------------------------------------------
// Cisco ASA (#9015, #8083, #5984, #5223)
// ---------------------------------------------------------------------------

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
    let acl = model
        .ipv4_acls()
        .and_then(|m| m.get("outside_in"))
        .expect("outside_in ACL");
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
    assert_eq!(
        model.interfaces["Port-channel1"].ingress_ipv4_acl(),
        Some("inside_in"),
        "case-insensitive nameif access-group must bind onto Port-channel1"
    );
    assert_eq!(
        model.interfaces["Port-channel1.100"].egress_ipv4_acl(),
        Some("dmz_out"),
        "subinterface nameif access-group must bind onto Port-channel1.100"
    );
    assert!(
        !model.interfaces.contains_key("INSIDE") && !model.interfaces.contains_key("dmz"),
        "access-group must not fabricate duplicate nameif interfaces"
    );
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
    let acl = model
        .ipv4_acls()
        .and_then(|m| m.get("outside_in"))
        .expect("outside_in ACL");
    assert_eq!(
        acl.lines.len(),
        3,
        "object-group protocol must expand into one ACE per member protocol"
    );
    let protos: Vec<IpProtocol> = acl.lines.iter().map(|l| l.protocol).collect();
    assert_eq!(
        protos,
        vec![IpProtocol::Tcp, IpProtocol::Udp, IpProtocol::Icmp]
    );
    for line in &acl.lines {
        assert_eq!(line.dst_ports, vec![PortRange::single(53)]);
        assert_eq!(line.service_object_group.as_deref(), Some("TCP_UDP_ICMP"));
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
    for builtin in ["icmp", "tcp", "udp", "ip", "esp", "ah", "gre"] {
        assert!(
            model
                .security
                .as_deref()
                .is_some_and(|s| s.service_object_groups.contains_key(builtin)),
            "built-in ASA service object '{builtin}' must be pre-populated"
        );
        assert!(
            model
                .defined_structures
                .as_deref()
                .is_some_and(|s| s.contains(&StructureId::new(
                    StructureKind::ServiceObjectGroup,
                    builtin
                ))),
            "built-in ASA service object '{builtin}' must be in defined_structures"
        );
    }

    // Zero undefined references for built-in service objects.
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
        "built-in service object references must not be flagged undefined: {undefined:?}"
    );

    let acl = model
        .ipv4_acls()
        .and_then(|m| m.get("vpn_in"))
        .expect("vpn_in ACL");
    let protos: Vec<IpProtocol> = acl.lines.iter().map(|l| l.protocol).collect();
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
