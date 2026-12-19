//! Regression tests for Wave 4 Batfish issues:
//! - `#9996`: Nokia SR OS `service ies`, routed-VPLS (`allow-ip-int-bind`), and tunnel-next-hop static routes
//! - `#9991`: Nokia SR OS `service vprn` MPLS L3VPN (`route-distinguisher`, `vrf-target`, `auto-bind-tunnel`,
//!   `bgp` `family vpn-ipv4`/`vpn-ipv6`, `ospf`, `ldp` underlay, inter-PE overlay synthesis)
//! - `#8708`: Check Point `GAiA` Clish dynamic routing (`set bgp`, `set ospf`, `set route-redistribution`,
//!   `set inbound-route-filter`, `set routemap`)
//! - `#7904`: Cumulus EVPN multihoming (`evpn mh ...`, `bond-lacp-bypass-allow`) and multicast
//!   (`ip pim`, `ip igmp`, `net add ... pim`)

#![allow(clippy::cognitive_complexity, clippy::too_many_lines)]

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::checkpoint_codecs::parse_checkpoint_config;
use hier_config_codecs::frr_cumulus_codecs::parse_frr_cumulus_sonic_config;
use hier_config_codecs::sros_and_legacy_codecs::parse_nokia_sros_config;
use hier_config_ir::{
    AclAction, IpPrefix, Ipv4Prefix, RoutePolicyAction, StaticRouteNextHop, StructureId,
    StructureKind,
};

#[test]
fn bf_9996_sros_ies_routed_vpls_and_tunnel_static_routes() {
    let cfg = r#"
configure system
    name "sros-edge1"
exit
configure router
    interface "system"
        address 198.51.100.1/32
        no shutdown
    exit
    interface "to-core"
        address 192.0.2.1/30
        no shutdown
    exit
    static-route-entry 10.50.0.0/24
        next-hop 192.0.2.2
            preference 15
            tag 500
            no shutdown
        exit
    exit
    static-route-entry 10.60.0.0/24
        indirect 198.51.100.2
            tunnel-next-hop
                resolution any
                lsp "to-pe2-lsp"
            exit
            no shutdown
        exit
    exit
    static-route-entry 10.99.0.0/24
        black-hole
    exit
exit
configure service
    vpls 200 customer 1 name "CORP-LAN" create
        allow-ip-int-bind
        sap 1/1/2:200 create
        exit
        no shutdown
    exit
    ies 100 customer 1 create
        interface "ies-cust1" create
            description "Customer 1 L3 SAP"
            address 10.10.1.1/24
            ip-mtu 1500
            sap 1/1/1:100 create
            exit
            no shutdown
        exit
        interface "irb-corp" create
            address 10.20.1.1/24
            vpls "CORP-LAN"
            no shutdown
        exit
    exit
exit
"#;

    let model = parse_nokia_sros_config(cfg);
    assert_eq!(model.system.hostname.as_deref(), Some("sros-edge1"));

    // IES SAP interface
    let ies_if = model
        .interfaces
        .get("ies-cust1")
        .expect("IES interface ies-cust1");
    assert_eq!(
        ies_if.ipv4_addresses(),
        vec!["10.10.1.1/24".parse::<Ipv4Prefix>().expect("v4")]
    );
    assert_eq!(ies_if.access_vlan(), Some(100));
    assert_eq!(ies_if.mtu, Some(1500));
    assert_eq!(ies_if.description.as_deref(), Some("Customer 1 L3 SAP"));
    assert!(ies_if.vrf().is_none());
    assert!(model.vlans().is_some_and(|m| m.contains_key(&100)));

    // Routed-VPLS IRB interface bound to VPLS 200 ("CORP-LAN")
    let irb = model
        .interfaces
        .get("irb-corp")
        .expect("IRB interface irb-corp");
    assert_eq!(
        irb.ipv4_addresses(),
        vec!["10.20.1.1/24".parse::<Ipv4Prefix>().expect("v4")]
    );
    assert_eq!(irb.access_vlan(), Some(200));
    let vpls_vlan = model
        .vlans()
        .and_then(|m| m.get(&200))
        .expect("VPLS VLAN 200");
    assert_eq!(vpls_vlan.name.as_deref(), Some("CORP-LAN"));
    assert!(vpls_vlan.active);
    assert!(
        model
            .structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| {
                r.target == StructureId::new(StructureKind::Vlan, "200")
                    && r.context.contains("routed-vpls CORP-LAN")
            })
    );

    // Static routes: standard next-hop with preference/tag, tunnel-next-hop LSP, and black-hole
    assert_eq!(model.routing.static_routes.len(), 3);
    assert_eq!(model.routing.static_routes[0].admin_distance, Some(15));
    assert_eq!(model.routing.static_routes[0].tag, Some(500));
    assert_eq!(
        model.routing.static_routes[1].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "lsp:to-pe2-lsp".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
        }
    );
    let lsp_iface = model
        .interfaces
        .get("lsp:to-pe2-lsp")
        .expect("synthesized LSP tunnel interface");
    let tun = lsp_iface.tunnel.as_deref().expect("LSP TunnelConfig");
    assert_eq!(
        tun.source_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );
    assert_eq!(
        tun.destination_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
    );
    assert_eq!(
        model.routing.static_routes[2].next_hop,
        StaticRouteNextHop::Discard
    );
}

#[test]
fn bf_9991_sros_vprn_mpls_l3vpn_inter_pe_convergence_ir() {
    let pe1_cfg = r#"
configure system
    name "sros-pe1"
exit
configure router
    autonomous-system 65100
    router-id 198.51.100.1
    interface "system"
        address 198.51.100.1/32
        no shutdown
    exit
    interface "to-pe2"
        address 192.0.2.1/30
        no shutdown
    exit
    ospf
        area 0.0.0.0
            interface "system"
                passive
            exit
            interface "to-pe2"
                metric 10
            exit
        exit
    exit
    ldp
        interface-parameters
            interface "to-pe2"
            exit
        exit
    exit
    bgp
        group "mp-ibgp"
            type internal
            family vpn-ipv4 vpn-ipv6
            local-address 198.51.100.1
            next-hop-self
            neighbor 198.51.100.2
            exit
        exit
    exit
exit
configure service
    vprn 100 customer 1 name "TENANT-A" create
        route-distinguisher 65100:1001
        vrf-target target:65100:100
        auto-bind-tunnel
            resolution any
        exit
        interface "ce1-link" create
            address 10.100.1.1/24
            ipv6
                address 2001:db8:100:1::1/64
            exit
            sap 1/1/3:100 create
            exit
            no shutdown
        exit
        ospf
            area 0
                interface "ce1-link"
                exit
            exit
        exit
    exit
    vprn 200 customer 2 create
        route-distinguisher 65100:2001
        vrf-target import target:65100:201 export target:65100:202
        auto-bind-tunnel
            resolution disabled
        exit
    exit
exit
"#;

    let pe2_cfg = r#"
configure system
    name "sros-pe2"
exit
configure router
    autonomous-system 65100
    router-id 198.51.100.2
    interface "system"
        address 198.51.100.2/32
        no shutdown
    exit
    interface "to-pe1"
        address 192.0.2.2/30
        no shutdown
    exit
    ospf
        area 0.0.0.0
            interface "system"
                passive
            exit
            interface "to-pe1"
                metric 10
            exit
        exit
    exit
    ldp
        interface-parameters
            interface "to-pe1"
            exit
        exit
    exit
    bgp
        group "mp-ibgp"
            type internal
            family vpn-ipv4 vpn-ipv6
            local-address 198.51.100.2
            next-hop-self
            neighbor 198.51.100.1
            exit
        exit
    exit
exit
configure service
    vprn 100 customer 1 name "TENANT-A" create
        route-distinguisher 65100:1002
        vrf-target target:65100:100
        auto-bind-tunnel
            resolution any
        exit
        interface "ce2-link" create
            address 10.100.2.1/24
            sap 1/1/3:100 create
            exit
            no shutdown
        exit
    exit
exit
"#;

    let pe1 = parse_nokia_sros_config(pe1_cfg);
    let pe2 = parse_nokia_sros_config(pe2_cfg);

    // VRF 100 on PE1: RD, symmetric RTs (stripped of `target:` prefix), interface, OSPF
    let vrf100 = pe1.vrfs.get("vprn-100").expect("vprn-100 VRF");
    assert_eq!(vrf100.route_distinguisher.as_deref(), Some("65100:1001"));
    assert!(vrf100.import_route_targets.contains("65100:100"));
    assert!(vrf100.export_route_targets.contains("65100:100"));

    let ce1 = pe1.interfaces.get("ce1-link").expect("ce1-link");
    assert_eq!(ce1.vrf(), Some("vprn-100"));
    assert_eq!(ce1.ipv4_addresses().len(), 1);
    assert_eq!(ce1.ipv6_addresses().len(), 1);

    // Underlay + VPRN OSPF processes
    assert_eq!(pe1.routing.ospf_processes.len(), 2);
    let underlay_ospf = pe1
        .routing
        .ospf_processes
        .iter()
        .find(|p| p.vrf == "default")
        .expect("underlay OSPF");
    assert!(underlay_ospf.passive_interfaces.contains("system"));
    assert_eq!(underlay_ospf.interface_costs.get("to-pe2"), Some(&10));
    let vprn_ospf = pe1
        .routing
        .ospf_processes
        .iter()
        .find(|p| p.vrf == "vprn-100")
        .expect("vprn-100 OSPF");
    assert_eq!(vprn_ospf.interface_areas.get("ce1-link"), Some(&0));

    // Global MP-BGP peer inherited group attributes (`type internal`, `next-hop-self`, `family vpn-ipv6`)
    let bgp1 = pe1
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "default")
        .expect("global BGP");
    assert!(bgp1.ipv6_unicast.is_some());
    let peer = bgp1
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
        .expect("iBGP peer 198.51.100.2");
    assert_eq!(peer.remote_as, Some(65_100));
    assert!(peer.next_hop_self);
    assert_eq!(
        peer.local_address,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );

    // Asymmetric VRF-target parsing on VPRN 200, and auto-bind-tunnel disabled suppresses overlay synthesis
    let vrf200 = pe1.vrfs.get("vprn-200").expect("vprn-200 VRF");
    assert!(vrf200.import_route_targets.contains("65100:201"));
    assert!(!vrf200.import_route_targets.contains("65100:202"));
    assert!(vrf200.export_route_targets.contains("65100:202"));
    assert!(!pe1.vxlan_vnis().is_some_and(|m| m.contains_key(&200)));

    // Inter-PE L3VPN overlay synthesis on PE1 and PE2 for VPRN 100
    let pe1_l3 = pe1
        .vxlan_vnis()
        .and_then(|m| m.get(&100))
        .expect("PE1 VPRN 100 L3 overlay");
    let pe2_l3 = pe2
        .vxlan_vnis()
        .and_then(|m| m.get(&100))
        .expect("PE2 VPRN 100 L3 overlay");
    assert!(pe1_l3.is_l3 && pe2_l3.is_l3);
    assert_eq!(pe1_l3.vrf.as_deref(), Some("vprn-100"));
    assert_eq!(pe2_l3.vrf.as_deref(), Some("vprn-100"));
    assert_eq!(
        pe1_l3.vtep_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );
    assert_eq!(
        pe2_l3.vtep_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
    );
    assert!(!pe1_l3.export_rts.is_disjoint(&pe2_l3.import_rts));
    assert!(!pe2_l3.export_rts.is_disjoint(&pe1_l3.import_rts));
}

#[test]
fn bf_8708_checkpoint_gaia_clish_dynamic_routing() {
    let gaia = r"
set hostname cp-edge-01
set as 65200
set router-id 10.255.0.1
set interface eth0 ipv4-address 192.0.2.1 mask-length 30
set interface eth0 state on
set interface eth0 mtu 1500
set interface eth1 ipv4-address 10.10.0.1 mask-length 24
set static-route 10.99.0.0/16 nexthop gateway address 192.0.2.2 priority 20 on
set static-route 192.0.2.128/25 nexthop blackhole on
set bgp external remote-as 65300 on
set bgp external remote-as 65300 peer 192.0.2.2 on
set bgp external remote-as 65300 peer 192.0.2.2 local-address 192.0.2.1
set bgp external remote-as 65300 peer 192.0.2.2 multihop on
set bgp external remote-as 65300 peer 192.0.2.2 next-hop-self on
set bgp external remote-as 65300 peer 192.0.2.2 export-routemap RM-OUT preference 10 on
set bgp internal peer 10.255.0.2 on
set ospf instance default router-id 10.255.0.1
set ospf instance default area 0.0.0.0 on
set ospf instance default area 0.0.0.0 interface eth1 on
set ospf instance default area 0.0.0.0 interface eth1 cost 25
set ospf instance default area 0.0.0.0 interface eth1 passive on
set route-redistribution to bgp-as 65200 from interface eth1 on
set route-redistribution to bgp-as 65200 from static-route all routemap RM-OUT on
set route-redistribution to bgp-as 65200 from ospf2 on
set routemap RM-OUT id 10 on
set routemap RM-OUT id 10 allow
set routemap RM-OUT id 10 match network 10.10.0.0/16 between 16 and 24 on
set routemap RM-OUT id 10 action localpref 200
set routemap RM-OUT id 10 action metric 50
set routemap RM-OUT id 10 action community 65200:100
set routemap RM-OUT id 20 on
set routemap RM-OUT id 20 restrict
set inbound-route-filter bgp-policy 65300 prefix 172.16.0.0/12 between 16 and 24 accept on
set inbound-route-filter bgp-policy 65300 restrict-all-ipv4
";

    let model = parse_checkpoint_config(gaia);
    assert_eq!(model.system.hostname.as_deref(), Some("cp-edge-01"));
    assert_eq!(model.interfaces["eth0"].mtu, Some(1500));
    assert_eq!(model.routing.static_routes.len(), 2);
    assert_eq!(model.routing.static_routes[0].admin_distance, Some(20));
    assert_eq!(
        model.routing.static_routes[1].next_hop,
        StaticRouteNextHop::Discard
    );

    // BGP process, eBGP peer, iBGP peer, redistribution
    assert_eq!(model.routing.bgp_processes.len(), 1);
    let bgp = &model.routing.bgp_processes[0];
    assert_eq!(bgp.local_as, 65_200);
    assert_eq!(bgp.router_id, Some(Ipv4Addr::new(10, 255, 0, 1)));
    assert!(bgp.redistribute_connected);
    assert!(bgp.redistribute_static);
    assert_eq!(bgp.redistribute_static_policy.as_deref(), Some("RM-OUT"));
    assert!(bgp.redistribute_ospf);

    let ebgp_peer = bgp
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
        .expect("eBGP peer");
    assert_eq!(ebgp_peer.remote_as, Some(65_300));
    assert_eq!(ebgp_peer.ebgp_multihop, Some(255));
    assert!(ebgp_peer.next_hop_self);
    assert_eq!(ebgp_peer.export_policy.as_deref(), Some("RM-OUT"));
    assert_eq!(
        ebgp_peer.import_policy.as_deref(),
        Some("cp_inbound_bgp_65300")
    );

    let ibgp_peer = bgp
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)))
        .expect("iBGP peer");
    assert_eq!(ibgp_peer.remote_as, Some(65_200));

    // OSPF instance
    assert_eq!(model.routing.ospf_processes.len(), 1);
    let ospf = &model.routing.ospf_processes[0];
    assert_eq!(ospf.process_id, "default");
    assert_eq!(ospf.interface_areas.get("eth1"), Some(&0));
    assert_eq!(ospf.interface_costs.get("eth1"), Some(&25));
    assert!(ospf.passive_interfaces.contains("eth1"));

    // Routemap RM-OUT
    let rm = model
        .policy
        .route_policies
        .get("RM-OUT")
        .expect("RM-OUT policy");
    assert_eq!(rm.statements.len(), 2);
    assert_eq!(rm.statements[0].action, RoutePolicyAction::Permit);
    assert_eq!(rm.statements[0].set_local_preference, Some(200));
    assert_eq!(rm.statements[0].set_metric, Some(50));
    assert_eq!(rm.statements[0].add_communities, vec!["65200:100"]);
    assert_eq!(rm.statements[0].match_prefix_lists, vec!["cp_rm_RM-OUT_10"]);
    assert_eq!(rm.statements[1].action, RoutePolicyAction::Deny);

    let pl = model
        .policy
        .prefix_lists
        .get("cp_rm_RM-OUT_10")
        .expect("RM-OUT prefix list");
    assert_eq!(pl.entries.len(), 1);
    assert_eq!(pl.entries[0].min_prefix_len, Some(16));
    assert_eq!(pl.entries[0].max_prefix_len, Some(24));

    // Inbound route filter for AS 65300
    let irf = model
        .policy
        .route_policies
        .get("cp_inbound_bgp_65300")
        .expect("inbound route filter policy");
    assert_eq!(irf.statements.len(), 2);
    assert_eq!(irf.statements[0].action, RoutePolicyAction::Permit);
    assert_eq!(irf.statements[1].action, RoutePolicyAction::Deny);
    let irf_pl = model
        .policy
        .prefix_lists
        .get("cp_inbound_bgp_65300_pfx")
        .expect("inbound route filter prefix list");
    assert_eq!(irf_pl.entries[0].action, AclAction::Permit);
    assert_eq!(
        irf_pl.entries[0].prefix,
        "172.16.0.0/12".parse::<IpPrefix>().expect("pfx")
    );
}

#[test]
fn bf_7904_cumulus_evpn_multihoming_and_multicast() {
    let frr_cfg = r"
hostname leaf-mh-01
ip pim rp 10.0.0.100 224.0.0.0/4
interface lo
 ip address 10.0.0.1/32
 ip pim
!
interface swp1
 ip address 10.1.1.1/30
 evpn mh uplink
 ip pim
!
interface bond1
 bond-slaves swp10 swp11
 bond-lacp-bypass-allow yes
 evpn mh es-sys-mac 44:38:39:ff:00:01
 evpn mh es-id 10
 evpn mh es-df-pref 50000
!
interface vlan100
 ip address 10.100.0.1/24
 ip pim
 ip igmp
 ip igmp version 3
!
";
    let m1 = parse_frr_cumulus_sonic_config(frr_cfg);
    assert_eq!(m1.system.hostname.as_deref(), Some("leaf-mh-01"));
    assert_eq!(m1.interfaces["swp10"].bundle_id(), Some("bond1"));
    assert_eq!(m1.interfaces["swp11"].bundle_id(), Some("bond1"));

    let mlag = m1.mlag().expect("EVPN MH MLAG domain");
    assert_eq!(mlag.domain_id, "44:38:39:ff:00:01");
    assert_eq!(mlag.peer_link.as_deref(), Some("swp1"));
    assert_eq!(mlag.member_lags.get(&10).map(String::as_str), Some("bond1"));

    assert!(
        m1.structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| {
                r.target == StructureId::new(StructureKind::Interface, "bond1")
                    && r.context == "evpn mh es-df-pref 50000"
            })
    );
    assert!(
        m1.structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| {
                r.target == StructureId::new(StructureKind::Interface, "bond1")
                    && r.context == "bond-lacp-bypass-allow"
            })
    );
    assert!(
        m1.structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| {
                r.target == StructureId::new(StructureKind::Interface, "vlan100")
                    && r.context == "ip pim"
            })
    );
    assert!(
        m1.structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| {
                r.target == StructureId::new(StructureKind::Interface, "vlan100")
                    && r.context == "ip igmp"
            })
    );
    assert!(
        m1.structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| r.context.starts_with("ip pim rp 10.0.0.100"))
    );

    // Cumulus NCLU syntax for EVPN MH + PIM/IGMP
    let nclu_cfg = r"
net add hostname leaf-nclu-mh
net add pim rp 10.0.0.100 239.0.0.0/8
net add interface swp1-2 evpn mh uplink
net add interface swp1-2 pim
net add bond bond1 bond slaves swp10,swp11
net add bond bond1 bond lacp-bypass-allow yes
net add bond bond1 evpn mh es-sys-mac 44:38:39:ff:00:02
net add bond bond1 evpn mh es-id 20
net add bond bond1 evpn mh es-df-pref 60000
net add vlan 100 ip address 10.100.0.1/24
net add vlan 100 pim
net add vlan 100 igmp
";
    let m2 = parse_frr_cumulus_sonic_config(nclu_cfg);
    assert_eq!(m2.system.hostname.as_deref(), Some("leaf-nclu-mh"));
    let mlag2 = m2.mlag().expect("NCLU EVPN MH domain");
    assert_eq!(mlag2.domain_id, "44:38:39:ff:00:02");
    assert_eq!(mlag2.peer_link.as_deref(), Some("swp1"));
    assert_eq!(
        mlag2.member_lags.get(&20).map(String::as_str),
        Some("bond1")
    );
    assert!(
        m2.structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| {
                r.target == StructureId::new(StructureKind::Interface, "swp2")
                    && r.context == "ip pim"
            })
    );
    assert!(
        m2.structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| {
                r.target == StructureId::new(StructureKind::Interface, "vlan100")
                    && r.context == "ip igmp"
            })
    );
    assert!(
        m2.structure_references
            .iter()
            .flat_map(|v| v.iter())
            .any(|r| {
                r.target == StructureId::new(StructureKind::Interface, "bond1")
                    && r.context == "bond-lacp-bypass-allow"
            })
    );
}
