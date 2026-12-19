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

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{emit_palo_alto_set, lower_tree, parse_palo_alto_config, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, IpPrefix, IpProtocol, NatDirection, NatKind, PortRange, RenderMode,
    StaticRouteNextHop,
};

// ---------------------------------------------------------------------------
// [P2 Partial] #10441: PAN-OS 10.2+ logical-router (set + braces formats)
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::cognitive_complexity)]
fn issue_10441_panos_logical_router_set_format() {
    let cfg = concat!(
        "set deviceconfig system hostname pa-are-01\n",
        "set network interface ethernet ethernet1/1 layer3 ip 192.0.2.1/24\n",
        "set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24\n",
        "set network interface ethernet ethernet1/3 layer3 ip 203.0.113.1/24\n",
        "set network logical-router lr-edge vrf default interface [ ethernet1/1 ]\n",
        "set network logical-router lr-edge vrf vrf-corp interface [ ethernet1/2 ethernet1/3 ]\n",
        "set network logical-router lr-edge vrf vrf-corp routing-table ip static-route to-dc destination 10.50.0.0/16\n",
        "set network logical-router lr-edge vrf vrf-corp routing-table ip static-route to-dc nexthop ip-address 198.51.100.254\n",
        "set network logical-router lr-edge vrf vrf-corp routing-table ip static-route to-dc interface ethernet1/2\n",
        "set network logical-router lr-edge vrf vrf-corp ospf enable yes\n",
        "set network logical-router lr-edge vrf vrf-corp ospf router-id 198.51.100.1\n",
        "set network logical-router lr-edge vrf vrf-corp ospf area 0.0.0.0 interface ethernet1/2 metric 20\n",
        "set network logical-router lr-edge vrf vrf-corp ospf area 0.0.0.1 type stub\n",
        "set network logical-router lr-edge vrf vrf-corp ospf area 0.0.0.1 interface ethernet1/3 passive yes\n",
        "set network logical-router lr-edge vrf vrf-corp bgp enable yes\n",
        "set network logical-router lr-edge vrf vrf-corp bgp local-as 65100\n",
        "set network logical-router lr-edge vrf vrf-corp bgp router-id 198.51.100.1\n",
        "set network logical-router lr-edge vrf vrf-corp bgp peer-group WAN peer wan1 peer-address ip 198.51.100.2\n",
        "set network logical-router lr-edge vrf vrf-corp bgp peer-group WAN peer wan1 peer-as 65200\n",
    );

    let model = parse_palo_alto_config(cfg);
    assert_eq!(model.system.hostname.as_deref(), Some("pa-are-01"));

    // VRF and L3 interface bindings preserved
    assert!(model.vrfs.contains_key("vrf-corp"));
    assert_eq!(model.interfaces["ethernet1/1"].vrf(), None);
    assert_eq!(model.interfaces["ethernet1/2"].vrf(), Some("vrf-corp"));
    assert_eq!(model.interfaces["ethernet1/3"].vrf(), Some("vrf-corp"));

    // Static route scoped to logical-router VRF
    assert_eq!(model.routing.static_routes.len(), 1);
    assert_eq!(model.routing.static_routes[0].vrf, "vrf-corp");
    assert_eq!(
        model.routing.static_routes[0].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "ethernet1/2".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254)),
        }
    );

    // OSPF process mapped cleanly into vrf-corp
    assert_eq!(model.routing.ospf_processes.len(), 1);
    let ospf = &model.routing.ospf_processes[0];
    assert_eq!(ospf.vrf, "vrf-corp");
    assert_eq!(ospf.router_id, Some(Ipv4Addr::new(198, 51, 100, 1)));
    assert_eq!(ospf.interface_areas.get("ethernet1/2"), Some(&0));
    assert_eq!(ospf.interface_areas.get("ethernet1/3"), Some(&1));
    assert_eq!(ospf.interface_costs.get("ethernet1/2"), Some(&20));
    assert!(ospf.passive_interfaces.contains("ethernet1/3"));
    assert!(ospf.areas[&1].stub);

    // BGP process mapped cleanly into vrf-corp
    assert_eq!(model.routing.bgp_processes.len(), 1);
    let bgp = &model.routing.bgp_processes[0];
    assert_eq!(bgp.vrf, "vrf-corp");
    assert_eq!(bgp.local_as, 65100);
    assert_eq!(bgp.router_id, Some(Ipv4Addr::new(198, 51, 100, 1)));
    let peer_ip: IpAddr = "198.51.100.2".parse().expect("peer ip");
    let nbr = bgp.neighbors.get(&peer_ip).expect("bgp neighbor");
    assert_eq!(nbr.remote_as, Some(65200));
    assert_eq!(nbr.peer_group.as_deref(), Some("WAN"));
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
    assert_eq!(model.interfaces["ethernet1/1"].vrf(), Some("vrf-prod"));
    assert_eq!(model.interfaces["ethernet1/2"].vrf(), Some("vrf-prod"));
    assert_eq!(model.routing.static_routes.len(), 1);
    assert_eq!(model.routing.static_routes[0].vrf, "vrf-prod");
    assert_eq!(model.routing.ospf_processes.len(), 1);
    assert_eq!(model.routing.ospf_processes[0].vrf, "vrf-prod");
    assert_eq!(
        model.routing.ospf_processes[0]
            .interface_areas
            .get("ethernet1/1"),
        Some(&0)
    );
    assert_eq!(model.routing.bgp_processes.len(), 1);
    assert_eq!(model.routing.bgp_processes[0].vrf, "vrf-prod");
    assert_eq!(model.routing.bgp_processes[0].local_as, 65300);
    let peer_ip: IpAddr = "10.20.0.2".parse().expect("peer ip");
    assert_eq!(
        model.routing.bgp_processes[0].neighbors[&peer_ip].remote_as,
        Some(65400)
    );
}

// ---------------------------------------------------------------------------
// [P2 Partial] #8347: PAN-OS set-syntax BGP redist, NAT, IPsec, and LAG
// ---------------------------------------------------------------------------

#[test]
fn issue_8347_panos_bgp_redistribution_profiles_and_routing_options() {
    let cfg = concat!(
        "set network virtual-router default protocol redist-profile ipv4 REDIST_STATIC action redist\n",
        "set network virtual-router default protocol redist-profile ipv4 REDIST_STATIC filter type [ static connect ]\n",
        "set network virtual-router default protocol redist-profile ipv4 REDIST_STATIC filter destination 10.100.0.0/16\n",
        "set network virtual-router default protocol redist-profile ipv4 REDIST_NO action no-redist\n",
        "set network virtual-router default protocol redist-profile ipv4 REDIST_NO filter type ospf\n",
        "set network virtual-router default protocol bgp local-as 65001\n",
        "set network virtual-router default protocol bgp router-id 192.0.2.1\n",
        "set network virtual-router default protocol bgp routing-options med deterministic-med-comparison yes\n",
        "set network virtual-router default protocol bgp routing-options med always-compare-med yes\n",
        "set network virtual-router default protocol bgp routing-options default-local-preference 150\n",
        "set network virtual-router default protocol bgp redist-rules REDIST_STATIC enable yes\n",
        "set network virtual-router default protocol bgp redist-rules REDIST_NO enable yes\n",
        "set network virtual-router default protocol bgp redist-rules 172.16.0.0/12 enable yes\n",
        "set network virtual-router default protocol bgp redist-rules 192.168.0.0/16 enable no\n",
    );

    let model = parse_palo_alto_config(cfg);
    assert_eq!(model.routing.bgp_processes.len(), 1);
    let bgp = &model.routing.bgp_processes[0];
    assert!(bgp.deterministic_med);
    assert!(bgp.always_compare_med);
    assert_eq!(bgp.default_local_preference, Some(150));
    assert!(bgp.redistribute_static);
    assert!(bgp.redistribute_connected);
    assert!(!bgp.redistribute_ospf);
    assert_eq!(
        bgp.redistribute_static_policy.as_deref(),
        Some("REDIST_STATIC")
    );
    assert!(
        bgp.networks
            .contains(&IpPrefix::V4("10.100.0.0/16".parse().expect("pfx")))
    );
    assert!(
        bgp.networks
            .contains(&IpPrefix::V4("172.16.0.0/12".parse().expect("pfx")))
    );
    assert!(
        !bgp.networks
            .contains(&IpPrefix::V4("192.168.0.0/16".parse().expect("pfx")))
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn issue_8347_panos_set_nat_rules_ipsec_and_lag_interfaces() {
    let cfg = concat!(
        // LAG interface + members + subinterface
        "set network interface aggregate-ethernet ae1 layer3 ip 10.10.0.1/24\n",
        "set network interface aggregate-ethernet ae1 layer3 units ae1.100 ip 10.10.100.1/24\n",
        "set network interface aggregate-ethernet ae1 comment \"Core-LAG\"\n",
        "set network interface ethernet ethernet1/1 aggregate-group ae1\n",
        "set network interface ethernet ethernet1/2 aggregate-group ae1\n",
        "set network interface ethernet ethernet1/3 layer3 ip 198.51.100.1/24\n",
        // IPsec tunnel + IKE gateway
        "set network interface tunnel units tunnel.1 ip 169.254.1.1/30\n",
        "set network interface tunnel units tunnel.1 mtu 1420\n",
        "set network ike crypto-profiles ike-crypto-profiles IKE-AES256 encryption aes-256-cbc\n",
        "set network ike gateway GW-BRANCH local-address interface ethernet1/3\n",
        "set network ike gateway GW-BRANCH peer-address ip 203.0.113.2\n",
        "set network ike gateway GW-BRANCH authentication pre-shared-key key SuperSecretPSK\n",
        "set network tunnel ipsec TUN-BRANCH auto-key ike-gateway GW-BRANCH\n",
        "set network tunnel ipsec TUN-BRANCH auto-key ipsec-crypto-profile IPSEC-AES256\n",
        "set network tunnel ipsec TUN-BRANCH tunnel-interface tunnel.1\n",
        // Address object + NAT rules (top-level `set rulebase` and `set vsys`)
        "set vsys vsys1 address WEB_INT ip-netmask 10.10.0.50/32\n",
        "set rulebase nat rules snat-egress from [ trust ] to [ untrust ] source [ 10.10.0.0/24 ] destination [ any ] source-translation dynamic-ip-and-port interface-address interface ethernet1/3\n",
        "set vsys vsys1 rulebase nat rules dnat-web from [ untrust ] to [ untrust ] destination [ 198.51.100.50/32 ] destination-translation translated-address WEB_INT translated-port 8443\n",
        "set vsys vsys1 rulebase nat rules disabled-nat from [ trust ] to [ untrust ] source-translation dynamic-ip-and-port interface-address interface ethernet1/3 disabled yes\n",
    );

    let model = parse_palo_alto_config(cfg);

    // LAG assertions
    let ae1 = model.interfaces.get("ae1").expect("ae1 LAG interface");
    assert_eq!(ae1.description.as_deref(), Some("Core-LAG"));
    assert_eq!(
        ae1.ipv4_addresses(),
        vec!["10.10.0.1/24".parse().expect("ae1 ip")]
    );
    assert_eq!(
        model.interfaces["ae1.100"].ipv4_addresses(),
        vec!["10.10.100.1/24".parse().expect("ae1.100 ip")]
    );
    assert_eq!(model.interfaces["ethernet1/1"].bundle_id(), Some("ae1"));
    assert_eq!(model.interfaces["ethernet1/2"].bundle_id(), Some("ae1"));

    // IPsec tunnel assertions
    let tun_if = model
        .interfaces
        .get("tunnel.1")
        .expect("tunnel.1 interface");
    assert_eq!(tun_if.mtu, Some(1420));
    assert_eq!(tun_if.bundle_id(), Some("ethernet1/3"));
    let tunnel = tun_if.tunnel.as_deref().expect("tunnel config");
    assert!(tunnel.is_ipsec());
    assert_eq!(
        tunnel.source_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );
    assert_eq!(
        tunnel.destination_ip,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)))
    );
    assert_eq!(tunnel.ipsec_profile.as_deref(), Some("IPSEC-AES256"));

    // NAT rules assertions (disabled rule excluded)
    assert_eq!(model.nat_rules().len(), 2);
    let snat = &model.nat_rules()[0];
    assert_eq!(snat.name, "snat-egress");
    assert_eq!(snat.direction, NatDirection::Source);
    assert_eq!(snat.kind, NatKind::DynamicPool);
    assert!(snat.overload);
    assert_eq!(snat.interface.as_deref(), Some("ethernet1/3"));

    let dnat = &model.nat_rules()[1];
    assert_eq!(dnat.name, "dnat-web");
    assert_eq!(dnat.direction, NatDirection::Destination);
    assert_eq!(dnat.kind, NatKind::Static);
    assert_eq!(
        dnat.translated_prefix,
        Some(IpPrefix::V4("10.10.0.50/32".parse().expect("pfx")))
    );
    assert_eq!(dnat.translated_port, Some(8443));

    // Emitter preserves LAG and tunnel set syntax
    let emitted = emit_palo_alto_set(&model);
    assert!(emitted.contains("set network interface ethernet ethernet1/1 aggregate-group ae1"));
    assert!(
        emitted.contains("set network interface aggregate-ethernet ae1 layer3 ip 10.10.0.1/24")
    );
    assert!(emitted.contains("set network interface tunnel units tunnel.1 ip 169.254.1.1/30"));
}

// ---------------------------------------------------------------------------
// [P2 Direct] #9676: Huawei USG/VRP firewall zones, security-policy, NAT
// ---------------------------------------------------------------------------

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

    let tree = Tree::from_str(Platform::HuaweiVrp, raw).expect("parse huawei usg");
    let lowered = lower_tree(&tree).expect("lower huawei usg");

    // Zones
    assert_eq!(
        lowered
            .neutral
            .security_zones()
            .map_or(0, std::collections::BTreeMap::len),
        2
    );
    assert!(
        lowered.neutral.security_zones().unwrap()["trust"]
            .interfaces
            .contains("GigabitEthernet1/0/1")
    );
    assert!(
        lowered.neutral.security_zones().unwrap()["untrust"]
            .interfaces
            .contains("GigabitEthernet1/0/2")
    );

    // Security policy rules
    assert_eq!(lowered.neutral.zone_policies().len(), 2);
    let allow_web = &lowered.neutral.zone_policies()[0];
    assert_eq!(allow_web.name, "allow_web");
    assert_eq!(allow_web.action, AclAction::Permit);
    assert!(allow_web.src_zones.contains("trust"));
    assert!(allow_web.dst_zones.contains("untrust"));
    assert_eq!(
        allow_web.src_prefixes,
        vec![IpPrefix::V4("10.1.0.0/24".parse().expect("pfx"))]
    );
    assert!(allow_web.dst_object_groups.contains("WEB_SERVERS"));
    assert!(allow_web.applications.contains("https"));
    assert!(allow_web.applications.contains("http"));
    assert!(allow_web.ip_protocols.contains(&IpProtocol::Tcp));
    assert!(allow_web.dst_ports.contains(&PortRange::single(443)));
    assert!(allow_web.dst_ports.contains(&PortRange::single(80)));

    let deny_all = &lowered.neutral.zone_policies()[1];
    assert_eq!(deny_all.name, "deny_all");
    assert_eq!(deny_all.action, AclAction::Deny);
    assert!(deny_all.src_zones.is_empty());
    assert!(deny_all.dst_zones.is_empty());

    // NAT pools + NAT rules (2 SNAT from nat-policy + 2 DNAT from nat server)
    let pool = lowered
        .neutral
        .nat_pools()
        .and_then(|m| m.get("SNAT_POOL"))
        .expect("SNAT_POOL nat pool");
    assert_eq!(pool.start_ip, Ipv4Addr::new(203, 0, 113, 10));
    assert_eq!(pool.end_ip, Ipv4Addr::new(203, 0, 113, 20));

    assert_eq!(lowered.neutral.nat_rules().len(), 4);
    let snat_corp = &lowered.neutral.nat_rules()[0];
    assert_eq!(snat_corp.name, "snat_corp");
    assert_eq!(snat_corp.direction, NatDirection::Source);
    assert_eq!(snat_corp.pool_name.as_deref(), Some("SNAT_POOL"));
    assert_eq!(snat_corp.interface.as_deref(), Some("untrust"));
    assert!(snat_corp.overload);

    let snat_easy = &lowered.neutral.nat_rules()[1];
    assert_eq!(snat_easy.name, "snat_easy");
    assert_eq!(snat_easy.direction, NatDirection::Source);
    assert_eq!(snat_easy.pool_name, None);
    assert!(snat_easy.overload);

    let web_dnat = &lowered.neutral.nat_rules()[2];
    assert_eq!(web_dnat.name, "web_dnat");
    assert_eq!(web_dnat.direction, NatDirection::Destination);
    assert_eq!(web_dnat.kind, NatKind::Static);
    assert_eq!(web_dnat.interface.as_deref(), Some("untrust"));
    assert_eq!(web_dnat.ip_protocol, Some(6));
    assert_eq!(web_dnat.match_port, Some(443));
    assert_eq!(web_dnat.translated_port, Some(8443));
    assert_eq!(
        web_dnat.match_prefix,
        Some(IpPrefix::V4("203.0.113.50/32".parse().expect("pfx")))
    );
    assert_eq!(
        web_dnat.translated_prefix,
        Some(IpPrefix::V4("10.1.0.50/32".parse().expect("pfx")))
    );

    let mail_static = &lowered.neutral.nat_rules()[3];
    assert_eq!(mail_static.name, "mail_static");
    assert_eq!(mail_static.direction, NatDirection::Destination);
    assert_eq!(mail_static.ip_protocol, None);
    assert_eq!(mail_static.match_port, None);

    // Lossless round-trip: re-lowered model matches + residual lines preserved
    let rendered =
        render_tree(&lowered, Platform::HuaweiVrp, RenderMode::Strict).expect("render huawei usg");
    let rendered_text = rendered.tree.dump_simple(false).join("\n");
    assert!(rendered_text.contains("set priority 85"));
    assert!(rendered_text.contains("description Permit outbound HTTPS"));
    assert!(rendered_text.contains("action no-nat"));

    let re_lowered = lower_tree(&rendered.tree).expect("re-lower huawei usg");
    assert_eq!(
        re_lowered.neutral.security_zones(),
        lowered.neutral.security_zones()
    );
    assert_eq!(
        re_lowered.neutral.zone_policies(),
        lowered.neutral.zone_policies()
    );
    assert_eq!(re_lowered.neutral.nat_pools(), lowered.neutral.nat_pools());
    assert_eq!(re_lowered.neutral.nat_rules(), lowered.neutral.nat_rules());
}
