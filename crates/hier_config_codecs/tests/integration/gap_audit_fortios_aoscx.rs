//! TDD regression and reversibility tests for P0 forwarding gaps in
//! `Platform::FortinetFortios`, `Platform::ArubaAoscx`, and ProCurve/AOS-CX
//! platform disambiguation (`detect_platform_override`).

use crate::common::{
    assert_all, assert_eqs, assert_full_reversibility, assert_zero_residual,
    assert_zero_residual_and_lossless, bgp0, ip_pfx, ip4, net_group, nh_ip, ospf0, residual_lines,
    strs, v4_pfx,
};
use hier_config_codecs::detect_platform_override;
use hier_config_core::Platform;
use hier_config_ir::SwitchportMode;
use std::net::Ipv4Addr;

// 1. FortiOS: interfaces (aggregate, tunnel, vlanid, interface, status, vdom)

#[test]
fn fortios_interface_aggregate_tunnel_vlan_and_vdom_round_trip() {
    let raw = "\
config system global
  set hostname \"fgt-core-1\"
end
config system interface
  edit \"lag1\"
    set vdom \"root\"
    set type aggregate
    set member \"port1\" \"port2\"
    set ip 10.0.12.1 255.255.255.252
    set status up
  next
  edit \"vlan100\"
    set vdom \"TENANT\"
    set vlanid 100
    set interface \"lag1\"
    set ip 10.100.0.1 255.255.255.0
  next
  edit \"ipsec-hq\"
    set vdom \"root\"
    set type tunnel
    set interface \"wan1\"
    set ip 169.254.1.1 255.255.255.252
  next
  edit \"port4\"
    set status down
  next
end
config system ntp
  set ntpsync enable
end
";

    let lowered = assert_full_reversibility(Platform::FortinetFortios, raw);
    let ifs = &lowered.neutral.interfaces;
    let res = residual_lines(&lowered);
    assert_all!(
        ifs["lag1"].is_enabled(); ifs["ipsec-hq"].tunnel.is_some(); !ifs["port4"].is_enabled();
        !res.iter().any(|l| l.contains("set type") || l.contains("set vlanid") || l.contains("set interface") || l.contains("set member"));
    );
    assert_eqs!(
        ifs["lag1"].vrf() => Some("root");
        ifs["port1"].bundle_id() => Some("lag1"); ifs["port2"].bundle_id() => Some("lag1");
        ifs["vlan100"].vrf() => Some("TENANT"); ifs["vlan100"].native_vlan() => Some(100);
        ifs["vlan100"].bundle_id() => Some("lag1"); ifs["ipsec-hq"].bundle_id() => Some("wan1");
    );
}

// 2. FortiOS: firewall address & addrgrp -> network_object_groups

#[test]
fn fortios_firewall_address_and_addrgrp_round_trip() {
    let raw = "\
config system global
  set hostname \"fgt-fw-1\"
end
config firewall address
  edit \"CORP_LAN\"
    set type ipmask
    set subnet 10.10.0.0 255.255.255.0
  next
  edit \"DMZ_RANGE\"
    set type iprange
    set start-ip 192.0.2.10
    set end-ip 192.0.2.13
  next
  edit \"PARTNER_FQDN\"
    set type fqdn
    set fqdn \"api.partner.example.com\"
  next
end
config firewall addrgrp
  edit \"INTERNAL_GROUPS\"
    set member \"CORP_LAN\" \"DMZ_RANGE\"
  next
end
config system ntp
  set ntpsync enable
end
";

    let lowered = assert_full_reversibility(Platform::FortinetFortios, raw);
    let m = &lowered.neutral;
    let _ = net_group(m, "PARTNER_FQDN");
    let res = residual_lines(&lowered);
    assert!(
        !res.iter()
            .any(|l| l.contains("firewall address") || l.contains("firewall addrgrp"))
    );
    assert_eqs!(
        net_group(m, "CORP_LAN").prefixes_vec() => vec![v4_pfx("10.10.0.0/24")];
        net_group(m, "DMZ_RANGE").prefixes_vec() => vec![v4_pfx("192.0.2.10/31"), v4_pfx("192.0.2.12/31")];
        net_group(m, "INTERNAL_GROUPS").nested_groups() => strs(&["CORP_LAN", "DMZ_RANGE"]);
    );
}

// 3. FortiOS: router bgp & router ospf

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[test]
fn fortios_router_bgp_and_ospf_round_trip() {
    let raw = "\
config system global
  set hostname \"fgt-rtr-1\"
end
config router bgp
  set as 65001
  set router-id 10.255.0.1
  config neighbor
    edit \"10.0.12.2\"
      set remote-as 65002
      set description \"Upstream ISP\"
      set update-source \"loopback0\"
      set ebgp-enforce-multihop enable
      set next-hop-self enable
      set route-map-in \"IN_POLICY\"
      set route-map-out \"OUT_POLICY\"
    next
  end
  config network
    edit 1
      set prefix 10.255.0.1 255.255.255.255
    next
  end
  config redistribute \"connected\"
    set status enable
    set route-map \"CONN_TO_BGP\"
  end
  config redistribute \"static\"
    set status enable
  end
end
config router ospf
  set router-id 10.255.0.1
  set passive-interface \"lan1\"
  config area
    edit 0.0.0.0
    next
    edit 0.0.0.1
      set type stub
    next
    edit 0.0.0.2
      set type nssa
    next
  end
  config ospf-interface
    edit \"wan1-ospf\"
      set interface \"wan1\"
      set cost 25
    next
  end
  config network
    edit 1
      set prefix 10.0.12.0 255.255.255.252
      set area 0.0.0.0
    next
  end
  config redistribute \"connected\"
    set status enable
  end
  config redistribute \"static\"
    set status enable
  end
end
config system ntp
  set ntpsync enable
end
";

    let lowered = assert_full_reversibility(Platform::FortinetFortios, raw);
    let m = &lowered.neutral;
    let (bgp, ospf) = (bgp0(m), ospf0(m));
    let nbr = &bgp.neighbors[&ip4(10, 0, 12, 2)];
    let res = residual_lines(&lowered);
    assert_all!(
        nbr.next_hop_self; bgp.redistribute_connected; bgp.redistribute_static;
        ospf.passive_interfaces.contains("lan1"); ospf.areas.contains_key(&0);
        ospf.areas[&1].stub; ospf.areas[&2].nssa; ospf.redistribute_connected; ospf.redistribute_static;
        !res.iter().any(|l| l.contains("router bgp") || l.contains("router ospf"));
    );
    assert_eqs!(
        m.routing.bgp_processes.len() => 1; bgp.local_as => 65001;
        bgp.router_id => Some(Ipv4Addr::new(10, 255, 0, 1));
        nbr.remote_as => Some(65002); nbr.description.as_deref() => Some("Upstream ISP");
        nbr.update_source.as_deref() => Some("loopback0"); nbr.ebgp_multihop => Some(255);
        nbr.import_policy.as_deref() => Some("IN_POLICY"); nbr.export_policy.as_deref() => Some("OUT_POLICY");
        bgp.networks => vec![ip_pfx("10.255.0.1/32")];
        bgp.redistribute_connected_policy.as_deref() => Some("CONN_TO_BGP");
        m.routing.ospf_processes.len() => 1; ospf.router_id => Some(Ipv4Addr::new(10, 255, 0, 1));
        ospf.interface_costs.get("wan1").copied() => Some(25);
        ospf.networks.len() => 1; ospf.networks[0].area => 0;
    );
}

// 4. Platform disambiguation: ArubaAoscx -> HpProcurve

#[test]
fn detect_platform_override_aruba_aoscx_to_hp_procurve_header() {
    let procurve_header = "\
; J9775A Configuration Editor; Created on release #YA.16.10.0009
hostname \"sw-access-01\"
vlan 1
   name \"DEFAULT_VLAN\"
";
    assert_eq!(
        detect_platform_override(Platform::ArubaAoscx, procurve_header),
        Platform::HpProcurve
    );
}

#[test]
fn detect_platform_override_aruba_aoscx_to_hp_procurve_vlan_untagged() {
    let procurve_vlan = "\
hostname \"sw-access-02\"
vlan 10
   name \"USERS\"
   untagged 1-24
   no untagged 25-28
   tagged 49-50
";
    assert_eq!(
        detect_platform_override(Platform::ArubaAoscx, procurve_vlan),
        Platform::HpProcurve
    );
}

#[test]
fn detect_platform_override_keeps_genuine_aoscx() {
    let genuine_aoscx = "\
hostname cx-leaf-01
vlan 10
    name USERS
interface 1/1/1
    no shutdown
    no routing
    vlan access 10
";
    assert_eq!(
        detect_platform_override(Platform::ArubaAoscx, genuine_aoscx),
        Platform::ArubaAoscx
    );
}

// 5. Aruba AOS-CX: LAG LACP, loopback/vlan + VRF attach, static routes, BGP

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[test]
fn aoscx_lag_vrf_static_routes_and_bgp_round_trip() {
    let raw = "\
hostname cx-core-01
vrf TENANT
    rd 65001:100
vlan 10
    name USERS
vlan 20
    name SERVERS
interface lag 10
    no shutdown
    no routing
    vlan trunk native 10
    vlan trunk allowed 10,20
    lacp mode active
interface lag 20
    no shutdown
    no routing
    vlan access 10
    lacp mode passive
interface loopback 0
    ip address 10.255.0.1/32
interface vlan 10
    vrf attach TENANT
    ip address 10.10.0.1/24
ip route 0.0.0.0/0 192.0.2.254
ip route 203.0.113.0/24 10.10.0.254 vrf TENANT
router bgp 65001
    bgp router-id 10.255.0.1
    neighbor 10.0.12.2 remote-as 65002
    neighbor 10.0.12.2 description Upstream
    neighbor 10.0.12.2 update-source loopback 0
    address-family ipv4 unicast
        neighbor 10.0.12.2 activate
        neighbor 10.0.12.2 next-hop-self
        network 10.255.0.1/32
        redistribute connected
    vrf TENANT
        neighbor 10.10.0.254 remote-as 65100
        address-family ipv4 unicast
            neighbor 10.10.0.254 activate
ntp server 10.0.0.1
";

    let lowered = assert_zero_residual_and_lossless(Platform::ArubaAoscx, raw);
    let m = &lowered.neutral;
    let (def_bgp, ten_bgp) = (&m.routing.bgp_processes[0], &m.routing.bgp_processes[1]);
    let (p1, p2) = (
        &def_bgp.neighbors[&ip4(10, 0, 12, 2)],
        &ten_bgp.neighbors[&ip4(10, 10, 0, 254)],
    );
    assert_zero_residual(&lowered, "aoscx ntp");
    assert_all!(
        m.vrfs.contains_key("TENANT");
        m.interfaces["lag 10"].allowed_vlans().is_some_and(|v| v.contains(&20));
        p1.next_hop_self; def_bgp.redistribute_connected;
    );
    assert_eqs!(
        m.vrfs["TENANT"].route_distinguisher.as_deref() => Some("65001:100");
        m.interfaces["lag 10"].switchport_mode() => Some(SwitchportMode::Trunk);
        m.interfaces["lag 10"].native_vlan() => Some(10);
        m.interfaces["lag 20"].switchport_mode() => Some(SwitchportMode::Access);
        m.interfaces["lag 20"].access_vlan() => Some(10);
        m.interfaces["loopback 0"].ipv4_addresses() => vec![v4_pfx("10.255.0.1/32")];
        m.interfaces["vlan 10"].vrf() => Some("TENANT");
        m.interfaces["vlan 10"].ipv4_addresses() => vec![v4_pfx("10.10.0.1/24")];
        m.routing.static_routes.len() => 2; m.routing.static_routes[0].vrf => "default";
        m.routing.static_routes[0].next_hop => nh_ip(ip4(192, 0, 2, 254));
        m.routing.static_routes[1].vrf => "TENANT";
        m.routing.bgp_processes.len() => 2; def_bgp.local_as => 65001; def_bgp.vrf => "default";
        def_bgp.router_id => Some(Ipv4Addr::new(10, 255, 0, 1));
        p1.remote_as => Some(65002); p1.activated => Some(true); p1.update_source.as_deref() => Some("loopback 0");
        ten_bgp.local_as => 65001; ten_bgp.vrf => "TENANT";
        p2.remote_as => Some(65100); p2.activated => Some(true);
        m.effective_management().time_and_naming.ntp_servers.len() => 1;
    );
}
