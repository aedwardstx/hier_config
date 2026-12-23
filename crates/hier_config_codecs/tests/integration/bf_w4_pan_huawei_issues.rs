//! Regression tests for Wave 4 Batfish issues across Palo Alto PAN-OS and
//! Huawei USG/VRP firewalls:
//!
//! - P2 Partial: `#10441` (PAN-OS 10.2+ Advanced Routing Engine `logical-router`
//!   VRFs, L3 interface bindings, static routes, OSPF, and BGP in both `set`
//!   and nested curly-brace formats)
//! - P2 Partial: `#8347` (PAN-OS `set`-command syntax for BGP redistribution
//!   profiles & routing-options, NAT rules, `IPsec` crypto/tunnel, and LAG `ae*`
//!   / `aggregate-group` interfaces)
//! - P2 Direct: `#9676` (Huawei USG/VRP firewall `firewall zone`,
//!   `security-policy`, `nat-policy`, `nat address-group`, and `nat server`
//!   with lossless round-tripping)

use crate::common::{
    assert_all, assert_contains_all, assert_eqs, bgp0, ip_pfx, ip4, lower_raw, nh_iface_ip, ospf0,
    render_and_relower, sec_zone, v4_pfx,
};
use std::net::Ipv4Addr;

use hier_config_codecs::{emit_palo_alto_set, parse_palo_alto_config};
use hier_config_core::Platform;
use hier_config_ir::{AclAction, IpProtocol, NatDirection, NatKind, PortRange};

// [P2 Partial] #10441: PAN-OS 10.2+ logical-router (set + braces formats)

#[test]
#[allow(clippy::cognitive_complexity)]
fn issue_10441_panos_logical_router_set_format() {
    let cfg = "\
set deviceconfig system hostname pa-are-01
set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24
set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24
set network interface ethernet ethernet1/3 layer3 ip 203.0.113.1/24
set network logical-router lr-edge vrf default interface [ ethernet1/1 ]
set network logical-router lr-edge vrf vrf-corp interface [ ethernet1/2 ethernet1/3 ]
set network logical-router lr-edge vrf vrf-corp routing-table ip static-route to-dc destination 10.50.0.0/16
set network logical-router lr-edge vrf vrf-corp routing-table ip static-route to-dc nexthop ip-address 198.51.100.254
set network logical-router lr-edge vrf vrf-corp routing-table ip static-route to-dc interface ethernet1/2
set network logical-router lr-edge vrf vrf-corp ospf enable yes
set network logical-router lr-edge vrf vrf-corp ospf router-id 198.51.100.1
set network logical-router lr-edge vrf vrf-corp ospf area 0.0.0.0 interface ethernet1/2 metric 20
set network logical-router lr-edge vrf vrf-corp ospf area 0.0.0.1 type stub
set network logical-router lr-edge vrf vrf-corp ospf area 0.0.0.1 interface ethernet1/3 passive yes
set network logical-router lr-edge vrf vrf-corp bgp enable yes
set network logical-router lr-edge vrf vrf-corp bgp local-as 65100
set network logical-router lr-edge vrf vrf-corp bgp router-id 198.51.100.1
set network logical-router lr-edge vrf vrf-corp bgp peer-group WAN peer wan1 peer-address ip 198.51.100.2
set network logical-router lr-edge vrf vrf-corp bgp peer-group WAN peer wan1 peer-as 65200
";
    let model = parse_palo_alto_config(cfg);
    let (ospf, bgp) = (ospf0(&model), bgp0(&model));
    let nbr = &bgp.neighbors[&ip4(198, 51, 100, 2)];
    assert_all!(
        model.vrfs.contains_key("vrf-corp"); ospf.passive_interfaces.contains("ethernet1/3");
        ospf.areas[&1].stub;
    );
    assert_eqs!(
        model.system.hostname.as_deref() => Some("pa-are-01");
        model.interfaces["ethernet1/1"].vrf() => None;
        model.interfaces["ethernet1/2"].vrf() => Some("vrf-corp");
        model.interfaces["ethernet1/3"].vrf() => Some("vrf-corp");
        model.routing.static_routes.len() => 1; model.routing.static_routes[0].vrf => "vrf-corp";
        model.routing.static_routes[0].next_hop => nh_iface_ip("ethernet1/2", ip4(198, 51, 100, 254));
        model.routing.ospf_processes.len() => 1; ospf.vrf => "vrf-corp";
        ospf.router_id => Some(Ipv4Addr::new(198, 51, 100, 1));
        ospf.interface_areas.get("ethernet1/2") => Some(&0);
        ospf.interface_areas.get("ethernet1/3") => Some(&1);
        ospf.interface_costs.get("ethernet1/2") => Some(&20);
        model.routing.bgp_processes.len() => 1; bgp.vrf => "vrf-corp"; bgp.local_as => 65100;
        bgp.router_id => Some(Ipv4Addr::new(198, 51, 100, 1));
        nbr.remote_as => Some(65200); nbr.peer_group.as_deref() => Some("WAN");
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn issue_10441_panos_logical_router_braces_format() {
    let cfg = r"config {
  devices {
    localhost.localdomain {
      network {
        interface {
          ethernet {
            ethernet1/1 {
              layer3 {
                ip {
                  10.10.0.1/24;
                }
              }
            }
            ethernet1/2 {
              layer3 {
                ip {
                  10.20.0.1/24;
                }
              }
            }
          }
        }
        logical-router {
          lr-dc {
            vrf {
              vrf-prod {
                interface [ ethernet1/1 ethernet1/2 ];
                routing-table {
                  ip {
                    static-route {
                      default-route {
                        destination 0.0.0.0/0;
                        nexthop {
                          ip-address 10.10.0.254;
                        }
                      }
                    }
                  }
                }
                ospf {
                  enable yes;
                  router-id 10.10.0.1;
                  area {
                    0.0.0.0 {
                      interface {
                        ethernet1/1 {
                          enable yes;
                        }
                      }
                    }
                  }
                }
                bgp {
                  enable yes;
                  local-as 65300;
                  router-id 10.10.0.1;
                  peer-group {
                    SPINE {
                      peer {
                        spine1 {
                          peer-address {
                            ip 10.20.0.2;
                          }
                          peer-as 65400;
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}
";

    let model = parse_palo_alto_config(cfg);
    assert!(model.vrfs.contains_key("vrf-prod"));
    assert_eqs!(
        model.interfaces["ethernet1/1"].vrf() => Some("vrf-prod");
        model.interfaces["ethernet1/2"].vrf() => Some("vrf-prod");
        model.routing.static_routes.len() => 1; model.routing.static_routes[0].vrf => "vrf-prod";
        model.routing.ospf_processes.len() => 1; ospf0(&model).vrf => "vrf-prod";
        ospf0(&model).interface_areas.get("ethernet1/1") => Some(&0);
        model.routing.bgp_processes.len() => 1; bgp0(&model).vrf => "vrf-prod";
        bgp0(&model).local_as => 65300; bgp0(&model).neighbors[&ip4(10, 20, 0, 2)].remote_as => Some(65400);
    );
}

// [P2 Partial] #8347: PAN-OS set-syntax BGP redist, NAT, IPsec, and LAG

#[test]
fn issue_8347_panos_bgp_redistribution_profiles_and_routing_options() {
    let cfg = "\
set network virtual-router default protocol redist-profile ipv4 REDIST_STATIC action redist
set network virtual-router default protocol redist-profile ipv4 REDIST_STATIC filter type [ static connect ]
set network virtual-router default protocol redist-profile ipv4 REDIST_STATIC filter destination 10.100.0.0/16
set network virtual-router default protocol redist-profile ipv4 REDIST_NO action no-redist
set network virtual-router default protocol redist-profile ipv4 REDIST_NO filter type ospf
set network virtual-router default protocol bgp local-as 65001
set network virtual-router default protocol bgp router-id 192.0.2.1
set network virtual-router default protocol bgp routing-options med deterministic-med-comparison yes
set network virtual-router default protocol bgp routing-options med always-compare-med yes
set network virtual-router default protocol bgp routing-options default-local-preference 150
set network virtual-router default protocol bgp redist-rules REDIST_STATIC enable yes
set network virtual-router default protocol bgp redist-rules REDIST_NO enable yes
set network virtual-router default protocol bgp redist-rules 172.16.0.0/12 enable yes
set network virtual-router default protocol bgp redist-rules 192.168.0.0/16 enable no
";
    let model = parse_palo_alto_config(cfg);
    let bgp = bgp0(&model);
    assert_all!(
        bgp.deterministic_med; bgp.always_compare_med;
        bgp.redistribute_static; bgp.redistribute_connected; !bgp.redistribute_ospf;
        bgp.networks.contains(&ip_pfx("10.100.0.0/16")); bgp.networks.contains(&ip_pfx("172.16.0.0/12"));
        !bgp.networks.contains(&ip_pfx("192.168.0.0/16"));
    );
    assert_eqs!(
        model.routing.bgp_processes.len() => 1;
        bgp.default_local_preference => Some(150);
        bgp.redistribute_static_policy.as_deref() => Some("REDIST_STATIC");
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn issue_8347_panos_set_nat_rules_ipsec_and_lag_interfaces() {
    let cfg = "\
set network interface aggregate-ethernet ae1 layer3 ip 10.10.0.1/24
set network interface aggregate-ethernet ae1 layer3 units ae1.100 ip 10.10.100.1/24
set network interface aggregate-ethernet ae1 comment \"Core-LAG\"
set network interface ethernet ethernet1/1 aggregate-group ae1
set network interface ethernet ethernet1/2 aggregate-group ae1
set network interface ethernet ethernet1/3 layer3 ip 198.51.100.1/24
set network interface tunnel units tunnel.1 ip 169.254.1.1/30
set network interface tunnel units tunnel.1 mtu 1420
set network ike crypto-profiles ike-crypto-profiles IKE-AES256 encryption aes-256-cbc
set network ike gateway GW-BRANCH local-address interface ethernet1/3
set network ike gateway GW-BRANCH peer-address ip 203.0.113.2
set network ike gateway GW-BRANCH authentication pre-shared-key key SuperSecretPSK
set network tunnel ipsec TUN-BRANCH auto-key ike-gateway GW-BRANCH
set network tunnel ipsec TUN-BRANCH auto-key ipsec-crypto-profile IPSEC-AES256
set network tunnel ipsec TUN-BRANCH tunnel-interface tunnel.1
set vsys vsys1 address WEB_INT ip-netmask 10.10.0.50/32
set rulebase nat rules snat-egress from [ trust ] to [ untrust ] source [ 10.10.0.0/24 ] destination [ any ] source-translation dynamic-ip-and-port interface-address interface ethernet1/3
set vsys vsys1 rulebase nat rules dnat-web from [ untrust ] to [ untrust ] destination [ 198.51.100.50/32 ] destination-translation translated-address WEB_INT translated-port 8443
set vsys vsys1 rulebase nat rules disabled-nat from [ trust ] to [ untrust ] source-translation dynamic-ip-and-port interface-address interface ethernet1/3 disabled yes
";
    let model = parse_palo_alto_config(cfg);
    let (ae1, tun_if) = (&model.interfaces["ae1"], &model.interfaces["tunnel.1"]);
    let tunnel = tun_if.tunnel.as_deref().expect("tunnel config");
    let (snat, dnat) = (&model.nat_rules()[0], &model.nat_rules()[1]);
    assert_all!(tunnel.is_ipsec(); snat.overload);
    assert_eqs!(
        ae1.description.as_deref() => Some("Core-LAG");
        ae1.ipv4_addresses() => vec![v4_pfx("10.10.0.1/24")];
        model.interfaces["ae1.100"].ipv4_addresses() => vec![v4_pfx("10.10.100.1/24")];
        model.interfaces["ethernet1/1"].bundle_id() => Some("ae1");
        model.interfaces["ethernet1/2"].bundle_id() => Some("ae1");
        tun_if.mtu => Some(1420); tun_if.bundle_id() => Some("ethernet1/3");
        tunnel.source_ip => Some(ip4(198, 51, 100, 1)); tunnel.destination_ip => Some(ip4(203, 0, 113, 2));
        tunnel.ipsec_profile.as_deref() => Some("IPSEC-AES256");
        model.nat_rules().len() => 2;
        snat.name => "snat-egress"; snat.direction => NatDirection::Source;
        snat.kind => NatKind::DynamicPool; snat.interface.as_deref() => Some("ethernet1/3");
        dnat.name => "dnat-web"; dnat.direction => NatDirection::Destination;
        dnat.kind => NatKind::Static; dnat.translated_prefix => Some(ip_pfx("10.10.0.50/32"));
        dnat.translated_port => Some(8443);
    );
    assert_contains_all(
        &emit_palo_alto_set(&model),
        &[
            "set network interface ethernet ethernet1/1 aggregate-group ae1",
            "set network interface aggregate-ethernet ae1 layer3 ip 10.10.0.1/24",
            "set network interface tunnel units tunnel.1 ip 169.254.1.1/30",
        ],
    );
}

// [P2 Direct] #9676: Huawei USG/VRP firewall zones, security-policy, NAT

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn issue_9676_huawei_usg_vrp_firewall_zones_security_policy_and_nat_roundtrip() {
    let raw = r"sysname usg-fw-01
interface GigabitEthernet1/0/1
 ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet1/0/2
 ip address 203.0.113.1 255.255.255.0
firewall zone trust
 set priority 85
 add interface GigabitEthernet1/0/1
firewall zone untrust
 set priority 5
 add interface GigabitEthernet1/0/2
nat address-group SNAT_POOL
 section 0 203.0.113.10 203.0.113.20
security-policy
 rule name allow_web
  description Permit outbound HTTPS
  source-zone trust
  destination-zone untrust
  source-address 10.1.0.0 24
  destination-address address-set WEB_SERVERS
  service https
  service http
  action permit
 rule name deny_all
  source-zone any
  destination-zone any
  action deny
nat-policy
 rule name snat_corp
  source-zone trust
  destination-zone untrust
  source-address 10.1.0.0 mask 255.255.255.0
  action source-nat address-group SNAT_POOL
 rule name snat_easy
  destination-zone untrust
  source-address 10.2.0.0 24
  action source-nat easy-ip
 rule name bypass_dmz
  source-zone trust
  destination-zone dmz
  action no-nat
nat server web_dnat zone untrust protocol tcp global 203.0.113.50 443 inside 10.1.0.50 8443
nat server mail_static global 203.0.113.60 inside 10.1.0.60
";

    let lowered = lower_raw(Platform::HuaweiVrp, raw);
    let m = &lowered.neutral;
    let (allow_web, deny_all) = (&m.zone_policies()[0], &m.zone_policies()[1]);
    let pool = &m.nat_pools().expect("nat pools")["SNAT_POOL"];
    let rules = m.nat_rules();
    let web_dnat = &rules[2];
    let (rendered_tree, re) = render_and_relower(&lowered, Platform::HuaweiVrp);
    assert_all!(
        sec_zone(m, "trust").interfaces.contains("GigabitEthernet1/0/1");
        sec_zone(m, "untrust").interfaces.contains("GigabitEthernet1/0/2");
        allow_web.src_zones.contains("trust"); allow_web.dst_zones.contains("untrust");
        allow_web.dst_object_groups.contains("WEB_SERVERS");
        allow_web.applications.contains("https"); allow_web.applications.contains("http");
        allow_web.ip_protocols().contains(&IpProtocol::Tcp);
        allow_web.dst_ports().contains(&PortRange::single(443));
        allow_web.dst_ports().contains(&PortRange::single(80));
        deny_all.src_zones.is_empty(); deny_all.dst_zones.is_empty();
        rules[0].overload; rules[1].overload;
    );
    assert_eqs!(
        m.security_zones().map_or(0, std::collections::BTreeMap::len) => 2;
        m.zone_policies().len() => 2;
        allow_web.name => "allow_web"; allow_web.action => AclAction::Permit;
        allow_web.src_prefixes() => vec![ip_pfx("10.1.0.0/24")];
        deny_all.name => "deny_all"; deny_all.action => AclAction::Deny;
        pool.start_ip => Ipv4Addr::new(203, 0, 113, 10); pool.end_ip => Ipv4Addr::new(203, 0, 113, 20);
        rules.len() => 4;
        rules[0].name => "snat_corp"; rules[0].direction => NatDirection::Source;
        rules[0].pool_name.as_deref() => Some("SNAT_POOL"); rules[0].interface.as_deref() => Some("untrust");
        rules[1].name => "snat_easy"; rules[1].direction => NatDirection::Source; rules[1].pool_name => None;
        web_dnat.name => "web_dnat"; web_dnat.direction => NatDirection::Destination;
        web_dnat.kind => NatKind::Static; web_dnat.interface.as_deref() => Some("untrust");
        web_dnat.ip_protocol => Some(6); web_dnat.match_port => Some(443); web_dnat.translated_port => Some(8443);
        web_dnat.match_prefix => Some(ip_pfx("203.0.113.50/32"));
        web_dnat.translated_prefix => Some(ip_pfx("10.1.0.50/32"));
        rules[3].name => "mail_static"; rules[3].direction => NatDirection::Destination;
        rules[3].ip_protocol => None; rules[3].match_port => None;
        re.neutral.security_zones() => m.security_zones(); re.neutral.zone_policies() => m.zone_policies();
        re.neutral.nat_pools() => m.nat_pools(); re.neutral.nat_rules() => m.nat_rules();
    );
    assert_contains_all(
        &rendered_tree.dump_simple(false).join("\n"),
        &[
            "set priority 85",
            "description Permit outbound HTTPS",
            "action no-nat",
        ],
    );
}
