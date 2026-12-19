//! Regression tests for Wave 4 Batfish issues:
//! - `#9996`: Nokia SR OS `service ies`, routed-VPLS (`allow-ip-int-bind`), and tunnel-next-hop static routes
//! - `#9991`: Nokia SR OS `service vprn` MPLS L3VPN (`route-distinguisher`, `vrf-target`, `auto-bind-tunnel`,
//!   `bgp` `family vpn-ipv4`/`vpn-ipv6`, `ospf`, `ldp` underlay, inter-PE overlay synthesis)
//! - `#8708`: Check Point `GAiA` Clish dynamic routing (`set bgp`, `set ospf`, `set route-redistribution`,
//!   `set inbound-route-filter`, `set routemap`)
//! - `#7904`: Cumulus EVPN multihoming (`evpn mh ...`, `bond-lacp-bypass-allow`) and multicast
//!   (`ip pim`, `ip igmp`, `net add ... pim`)

#![allow(clippy::cognitive_complexity, clippy::too_many_lines)]

use crate::common::{assert_all, assert_eqs, bgp0, ip_pfx, ip4, nh_iface_ip, ospf0, v4_pfx};
use std::net::Ipv4Addr;

use hier_config_codecs::checkpoint_codecs::parse_checkpoint_config;
use hier_config_codecs::frr_cumulus_codecs::parse_frr_cumulus_sonic_config;
use hier_config_codecs::sros_and_legacy_codecs::parse_nokia_sros_config;
use hier_config_ir::{
    AclAction, NeutralConfig, RoutePolicyAction, StaticRouteNextHop, StructureId, StructureKind,
};

fn has_iface_ref_ctx(model: &NeutralConfig, iface: &str, ctx: &str) -> bool {
    let target = StructureId::new(StructureKind::Interface, iface);
    model
        .structure_references
        .iter()
        .flat_map(|v| v.iter())
        .any(|r| r.target == target && r.context == ctx)
}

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
    let (ies_if, irb) = (
        &model.interfaces["ies-cust1"],
        &model.interfaces["irb-corp"],
    );
    let vpls_vlan = model
        .vlans()
        .and_then(|m| m.get(&200))
        .expect("VPLS VLAN 200");
    let tun = model.interfaces["lsp:to-pe2-lsp"]
        .tunnel
        .as_deref()
        .expect("LSP TunnelConfig");
    let sr = &model.routing.static_routes;
    assert_all!(
        ies_if.vrf().is_none(); model.vlans().is_some_and(|m| m.contains_key(&100)); vpls_vlan.active;
        model.structure_references.as_deref().is_some_and(|v| v.iter().any(|r| {
            r.target == StructureId::new(StructureKind::Vlan, "200") && r.context.contains("routed-vpls CORP-LAN")
        }));
    );
    assert_eqs!(
        model.system.hostname.as_deref() => Some("sros-edge1");
        ies_if.ipv4_addresses() => vec![v4_pfx("10.10.1.1/24")]; ies_if.access_vlan() => Some(100);
        ies_if.mtu => Some(1500); ies_if.description.as_deref() => Some("Customer 1 L3 SAP");
        irb.ipv4_addresses() => vec![v4_pfx("10.20.1.1/24")]; irb.access_vlan() => Some(200);
        vpls_vlan.name.as_deref() => Some("CORP-LAN");
        sr.len() => 3; sr[0].admin_distance => Some(15); sr[0].tag => Some(500);
        sr[1].next_hop => nh_iface_ip("lsp:to-pe2-lsp", ip4(198, 51, 100, 2));
        tun.source_ip => Some(ip4(198, 51, 100, 1)); tun.destination_ip => Some(ip4(198, 51, 100, 2));
        sr[2].next_hop => StaticRouteNextHop::Discard;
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
    let (vrf100, vrf200, ce1) = (
        &pe1.vrfs["vprn-100"],
        &pe1.vrfs["vprn-200"],
        &pe1.interfaces["ce1-link"],
    );
    let underlay_ospf = pe1
        .routing
        .ospf_processes
        .iter()
        .find(|p| p.vrf == "default")
        .expect("underlay");
    let vprn_ospf = pe1
        .routing
        .ospf_processes
        .iter()
        .find(|p| p.vrf == "vprn-100")
        .expect("vprn");
    let bgp1 = pe1
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == "default")
        .expect("global BGP");
    let peer = &bgp1.neighbors[&ip4(198, 51, 100, 2)];
    let (pe1_l3, pe2_l3) = (
        &pe1.vxlan_vnis().unwrap()[&100],
        &pe2.vxlan_vnis().unwrap()[&100],
    );
    assert_all!(
        vrf100.import_route_targets.contains("65100:100"); vrf100.export_route_targets.contains("65100:100");
        underlay_ospf.passive_interfaces.contains("system"); bgp1.ipv6_unicast.is_some(); peer.next_hop_self;
        vrf200.import_route_targets.contains("65100:201"); !vrf200.import_route_targets.contains("65100:202");
        vrf200.export_route_targets.contains("65100:202"); !pe1.vxlan_vnis().is_some_and(|m| m.contains_key(&200));
        pe1_l3.is_l3 && pe2_l3.is_l3;
        !pe1_l3.export_rts.is_disjoint(&pe2_l3.import_rts); !pe2_l3.export_rts.is_disjoint(&pe1_l3.import_rts);
    );
    assert_eqs!(
        vrf100.route_distinguisher.as_deref() => Some("65100:1001");
        ce1.vrf() => Some("vprn-100"); ce1.ipv4_addresses().len() => 1; ce1.ipv6_addresses().len() => 1;
        pe1.routing.ospf_processes.len() => 2;
        underlay_ospf.interface_costs.get("to-pe2") => Some(&10);
        vprn_ospf.interface_areas.get("ce1-link") => Some(&0);
        peer.remote_as => Some(65_100); peer.local_address => Some(ip4(198, 51, 100, 1));
        pe1_l3.vrf.as_deref() => Some("vprn-100"); pe2_l3.vrf.as_deref() => Some("vprn-100");
        pe1_l3.vtep_ip => Some(ip4(198, 51, 100, 1)); pe2_l3.vtep_ip => Some(ip4(198, 51, 100, 2));
    );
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
    let (bgp, ospf) = (bgp0(&model), ospf0(&model));
    let (ebgp, ibgp) = (
        &bgp.neighbors[&ip4(192, 0, 2, 2)],
        &bgp.neighbors[&ip4(10, 255, 0, 2)],
    );
    let (rm, pl) = (
        &model.policy.route_policies["RM-OUT"],
        &model.policy.prefix_lists["cp_rm_RM-OUT_10"],
    );
    let (irf, irf_pl) = (
        &model.policy.route_policies["cp_inbound_bgp_65300"],
        &model.policy.prefix_lists["cp_inbound_bgp_65300_pfx"],
    );
    assert_all!(
        bgp.redistribute_connected; bgp.redistribute_static; bgp.redistribute_ospf;
        ebgp.next_hop_self; ospf.passive_interfaces.contains("eth1");
    );
    assert_eqs!(
        model.system.hostname.as_deref() => Some("cp-edge-01"); model.interfaces["eth0"].mtu => Some(1500);
        model.routing.static_routes.len() => 2; model.routing.static_routes[0].admin_distance => Some(20);
        model.routing.static_routes[1].next_hop => StaticRouteNextHop::Discard;
        model.routing.bgp_processes.len() => 1; bgp.local_as => 65_200;
        bgp.router_id => Some(Ipv4Addr::new(10, 255, 0, 1));
        bgp.redistribute_static_policy.as_deref() => Some("RM-OUT");
        ebgp.remote_as => Some(65_300); ebgp.ebgp_multihop => Some(255);
        ebgp.export_policy.as_deref() => Some("RM-OUT"); ebgp.import_policy.as_deref() => Some("cp_inbound_bgp_65300");
        ibgp.remote_as => Some(65_200);
        model.routing.ospf_processes.len() => 1; ospf.process_id => "default";
        ospf.interface_areas.get("eth1") => Some(&0); ospf.interface_costs.get("eth1") => Some(&25);
        rm.statements.len() => 2; rm.statements[0].action => RoutePolicyAction::Permit;
        rm.statements[0].set_local_preference => Some(200); rm.statements[0].set_metric => Some(50);
        rm.statements[0].add_communities => vec!["65200:100"];
        rm.statements[0].match_prefix_lists => vec!["cp_rm_RM-OUT_10"];
        rm.statements[1].action => RoutePolicyAction::Deny;
        pl.entries.len() => 1; pl.entries[0].min_prefix_len => Some(16); pl.entries[0].max_prefix_len => Some(24);
        irf.statements.len() => 2; irf.statements[0].action => RoutePolicyAction::Permit;
        irf.statements[1].action => RoutePolicyAction::Deny;
        irf_pl.entries[0].action => AclAction::Permit; irf_pl.entries[0].prefix => ip_pfx("172.16.0.0/12");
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

    for (iface, ctx) in [
        ("bond1", "evpn mh es-df-pref 50000"),
        ("bond1", "bond-lacp-bypass-allow"),
        ("vlan100", "ip pim"),
        ("vlan100", "ip igmp"),
    ] {
        assert!(has_iface_ref_ctx(&m1, iface, ctx), "{iface}: {ctx}");
    }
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
    for (iface, ctx) in [
        ("swp2", "ip pim"),
        ("vlan100", "ip igmp"),
        ("bond1", "bond-lacp-bypass-allow"),
    ] {
        assert!(has_iface_ref_ctx(&m2, iface, ctx), "{iface}: {ctx}");
    }
}
