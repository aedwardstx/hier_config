//! TDD regression and reversibility tests for P0 forwarding gaps in
//! `Platform::FortinetFortios`, `Platform::ArubaAoscx`, and ProCurve/AOS-CX
//! platform disambiguation (`detect_platform_override`).

use crate::common::{assert_full_reversibility, v4_pfx};
use hier_config_codecs::{detect_platform_override, lower_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{IpPrefix, StaticRouteNextHop, SwitchportMode};
use std::net::{IpAddr, Ipv4Addr};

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

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse fortios");
    let lowered = lower_tree(&tree).expect("lower fortios");
    let model = &lowered.neutral;

    assert_eq!(model.interfaces["lag1"].vrf(), Some("root"));
    assert!(model.interfaces["lag1"].enabled);
    assert_eq!(model.interfaces["port1"].bundle_id(), Some("lag1"));
    assert_eq!(model.interfaces["port2"].bundle_id(), Some("lag1"));

    assert_eq!(model.interfaces["vlan100"].vrf(), Some("TENANT"));
    assert_eq!(model.interfaces["vlan100"].native_vlan(), Some(100));
    assert_eq!(model.interfaces["vlan100"].bundle_id(), Some("lag1"));

    assert!(model.interfaces["ipsec-hq"].tunnel.is_some());
    assert_eq!(model.interfaces["ipsec-hq"].bundle_id(), Some("wan1"));

    assert!(!model.interfaces["port4"].enabled);

    let residual_lines = lowered
        .residual
        .tree
        .lines(lowered.residual.tree.root, false);
    assert!(
        !residual_lines.iter().any(|l| l.contains("set type")
            || l.contains("set vlanid")
            || l.contains("set interface")
            || l.contains("set member")),
        "modeled interface commands leaked into residual: {residual_lines:?}"
    );

    assert_full_reversibility(Platform::FortinetFortios, raw);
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

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse fortios");
    let lowered = lower_tree(&tree).expect("lower fortios");
    let groups = &lowered
        .neutral
        .security
        .as_deref()
        .expect("security")
        .network_object_groups;

    assert!(groups.contains_key("CORP_LAN"));
    assert_eq!(groups["CORP_LAN"].prefixes, vec![v4_pfx("10.10.0.0/24")]);

    assert!(groups.contains_key("DMZ_RANGE"));
    assert_eq!(
        groups["DMZ_RANGE"].prefixes,
        vec![v4_pfx("192.0.2.10/31"), v4_pfx("192.0.2.12/31"),]
    );

    assert!(groups.contains_key("PARTNER_FQDN"));

    assert!(groups.contains_key("INTERNAL_GROUPS"));
    assert_eq!(
        groups["INTERNAL_GROUPS"].nested_groups,
        vec!["CORP_LAN".to_string(), "DMZ_RANGE".to_string()]
    );

    let residual_lines = lowered
        .residual
        .tree
        .lines(lowered.residual.tree.root, false);
    assert!(
        !residual_lines
            .iter()
            .any(|l| l.contains("firewall address") || l.contains("firewall addrgrp")),
        "modeled firewall address/addrgrp leaked into residual: {residual_lines:?}"
    );

    assert_full_reversibility(Platform::FortinetFortios, raw);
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

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse fortios");
    let lowered = lower_tree(&tree).expect("lower fortios");
    let model = &lowered.neutral;

    assert_eq!(model.routing.bgp_processes.len(), 1);
    let bgp = &model.routing.bgp_processes[0];
    assert_eq!(bgp.local_as, 65001);
    assert_eq!(bgp.router_id, Some(Ipv4Addr::new(10, 255, 0, 1)));
    let peer: IpAddr = "10.0.12.2".parse().unwrap();
    let nbr = &bgp.neighbors[&peer];
    assert_eq!(nbr.remote_as, Some(65002));
    assert_eq!(nbr.description.as_deref(), Some("Upstream ISP"));
    assert_eq!(nbr.update_source.as_deref(), Some("loopback0"));
    assert_eq!(nbr.ebgp_multihop, Some(255));
    assert!(nbr.next_hop_self);
    assert_eq!(nbr.import_policy.as_deref(), Some("IN_POLICY"));
    assert_eq!(nbr.export_policy.as_deref(), Some("OUT_POLICY"));
    assert_eq!(
        bgp.networks,
        vec![IpPrefix::V4("10.255.0.1/32".parse().unwrap())]
    );
    assert!(bgp.redistribute_connected);
    assert_eq!(
        bgp.redistribute_connected_policy.as_deref(),
        Some("CONN_TO_BGP")
    );
    assert!(bgp.redistribute_static);

    assert_eq!(model.routing.ospf_processes.len(), 1);
    let ospf = &model.routing.ospf_processes[0];
    assert_eq!(ospf.router_id, Some(Ipv4Addr::new(10, 255, 0, 1)));
    assert!(ospf.passive_interfaces.contains("lan1"));
    assert!(ospf.areas.contains_key(&0));
    assert!(ospf.areas[&1].stub);
    assert!(ospf.areas[&2].nssa);
    assert_eq!(ospf.interface_costs.get("wan1").copied(), Some(25));
    assert_eq!(ospf.networks.len(), 1);
    assert_eq!(ospf.networks[0].area, 0);
    assert!(ospf.redistribute_connected);
    assert!(ospf.redistribute_static);

    let residual_lines = lowered
        .residual
        .tree
        .lines(lowered.residual.tree.root, false);
    assert!(
        !residual_lines
            .iter()
            .any(|l| l.contains("router bgp") || l.contains("router ospf")),
        "modeled BGP/OSPF commands leaked into residual: {residual_lines:?}"
    );

    assert_full_reversibility(Platform::FortinetFortios, raw);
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

    let tree = Tree::from_str(Platform::ArubaAoscx, raw).expect("parse aoscx");
    let lowered = lower_tree(&tree).expect("lower aoscx");
    let model = &lowered.neutral;

    assert!(model.vrfs.contains_key("TENANT"));
    assert_eq!(
        model.vrfs["TENANT"].route_distinguisher.as_deref(),
        Some("65001:100")
    );

    assert_eq!(
        model.interfaces["lag 10"].switchport_mode(),
        Some(SwitchportMode::Trunk)
    );
    assert_eq!(model.interfaces["lag 10"].native_vlan(), Some(10));
    assert!(
        model.interfaces["lag 10"]
            .allowed_vlans()
            .is_some_and(|v| v.contains(&20))
    );

    assert_eq!(
        model.interfaces["lag 20"].switchport_mode(),
        Some(SwitchportMode::Access)
    );
    assert_eq!(model.interfaces["lag 20"].access_vlan(), Some(10));

    assert_eq!(
        model.interfaces["loopback 0"].ipv4_addresses(),
        vec![v4_pfx("10.255.0.1/32")]
    );

    assert_eq!(model.interfaces["vlan 10"].vrf(), Some("TENANT"));
    assert_eq!(
        model.interfaces["vlan 10"].ipv4_addresses(),
        vec![v4_pfx("10.10.0.1/24")]
    );

    assert_eq!(model.routing.static_routes.len(), 2);
    assert_eq!(model.routing.static_routes[0].vrf, "default");
    assert_eq!(
        model.routing.static_routes[0].next_hop,
        StaticRouteNextHop::Ip {
            address: "192.0.2.254".parse().unwrap(),
        }
    );
    assert_eq!(model.routing.static_routes[1].vrf, "TENANT");

    assert_eq!(model.routing.bgp_processes.len(), 2);
    let default_bgp = &model.routing.bgp_processes[0];
    assert_eq!(default_bgp.local_as, 65001);
    assert_eq!(default_bgp.vrf, "default");
    assert_eq!(default_bgp.router_id, Some(Ipv4Addr::new(10, 255, 0, 1)));
    let peer1: IpAddr = "10.0.12.2".parse().unwrap();
    assert_eq!(default_bgp.neighbors[&peer1].remote_as, Some(65002));
    assert_eq!(default_bgp.neighbors[&peer1].activated, Some(true));
    assert!(default_bgp.neighbors[&peer1].next_hop_self);
    assert_eq!(
        default_bgp.neighbors[&peer1].update_source.as_deref(),
        Some("loopback 0")
    );
    assert!(default_bgp.redistribute_connected);

    let tenant_bgp = &model.routing.bgp_processes[1];
    assert_eq!(tenant_bgp.local_as, 65001);
    assert_eq!(tenant_bgp.vrf, "TENANT");
    let peer2: IpAddr = "10.10.0.254".parse().unwrap();
    assert_eq!(tenant_bgp.neighbors[&peer2].remote_as, Some(65100));
    assert_eq!(tenant_bgp.neighbors[&peer2].activated, Some(true));

    let residual_lines = lowered
        .residual
        .tree
        .lines(lowered.residual.tree.root, false);
    assert!(
        residual_lines.is_empty(),
        "expected zero residual lines now that ntp server is modeled in Ring 1b, got: {residual_lines:?}"
    );
    assert_eq!(
        lowered
            .neutral
            .effective_management()
            .time_and_naming
            .ntp_servers
            .len(),
        1
    );

    assert_full_reversibility(Platform::ArubaAoscx, raw);
}
