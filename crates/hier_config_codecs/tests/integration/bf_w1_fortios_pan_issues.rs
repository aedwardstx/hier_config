//! Regression tests for Wave 1 Batfish issues across Fortinet `FortiOS`,
//! Palo Alto PAN-OS, and Palo Alto Panorama:
//!
//! - P0: `#10558` (`FortiOS` prefix-list, route-map `match-ip-address`, BGP route-maps & `next-hop-self`)
//! - P1: `#8817` (`FortiOS` `IPsec` VPN phase1/phase2 clauses)
//! - P1: `#7874` (`FortiOS` full multi-VDOM scoping for policies, routing, NAT, and objects)
//! - P2 High: `#10592` (PAN-OS BGP import/export `enable no` ignored)
//! - P2 High: `#10591` (PAN-OS BGP import/export top-to-bottom first-match ordering)
//! - P2 High: `#10219` (PAN-OS 9+ UUID tokens on security & NAT rule headers in braces format)
//! - P2 High: `#9670` (PAN-OS set-style `static-route ... nexthop ip-address`)
//! - P2 High: `#8326` (PAN-OS adjacent `[ ... ]` list tokenization in `set` commands)
//! - P2 Medium: `#9021` (`FortiOS` 7.4+ syntax blocks: custom services, SD-WAN, PBR, central SNAT)
//! - P2 Medium: `#7062` (`FortiOS` `show full-configuration` & PAN-OS merged/pushed-shared-policy)
//! - P2 Medium: `#8943` (`FortiOS` secondary IP + unset `0.0.0.0/0` guard for valid transit flows)
//! - P2 Medium: `#5371` (PAN-OS virtual-wire L1/L2 transparent firewall interfaces & zone policies)
//! - P2 Medium: `#4921` (PAN-OS hybrid `address-group` combining vsys-local and `shared`)
//! - P2 Medium: `#8620` (Panorama active/passive HA config pairs without duplicate-device failure)
//! - P2 Medium: `#7698` (Panorama application & application-group across shared and device-group)
//! - P2 Medium: `#5910` (Per-vsys Panorama device-group assignments on the same firewall)

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::firewall_manager::{
    flatten_panorama_device, flatten_panorama_device_vsys, flatten_panorama_ha_pair,
    merge_panorama_ha_exports, parse_panorama_export_json,
};
use hier_config_codecs::{emit_palo_alto_set, lower_tree, parse_palo_alto_config, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, IpPrefix, IpProtocol, RenderMode, RoutePolicyAction, StaticRouteNextHop,
    SwitchportMode,
};

// ---------------------------------------------------------------------------
// [P0] #10558: FortiOS prefix-list + route-map match-ip-address + BGP
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::cognitive_complexity)]
fn issue_10558_fortios_prefix_list_route_map_and_bgp_binding() {
    let raw = r#"config router prefix-list
    edit "PL_CORP"
        config rule
            edit 1
                set action permit
                set prefix 10.0.0.0 255.0.0.0
                set ge 16
                set le 24
            next
            edit 2
                set action deny
                set prefix any
            next
        end
    next
end
config router route-map
    edit "RM_IN"
        config rule
            edit 10
                set action permit
                set match-ip-address "PL_CORP"
                set set-local-preference 250
                set set-metric 40
            next
            edit 20
                set action deny
            next
        end
    next
    edit "RM_OUT"
        config rule
            edit 10
                set action permit
                set match-ip-address "PL_CORP"
                set set-aspath "65001 65001"
            next
        end
    next
end
config router bgp
    set as 65001
    set router-id 192.0.2.1
    config neighbor
        edit "198.51.100.2"
            set remote-as 65002
            set next-hop-self enable
            set route-map-in "RM_IN"
            set route-map-out "RM_OUT"
        next
    end
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse fortios");
    let lowered = lower_tree(&tree).expect("lower fortios");

    let pl = lowered
        .neutral
        .policy
        .prefix_lists
        .get("PL_CORP")
        .expect("PL_CORP prefix-list");
    assert_eq!(pl.entries.len(), 2);
    assert_eq!(pl.entries[0].action, AclAction::Permit);
    assert_eq!(pl.entries[0].min_prefix_len, Some(16));
    assert_eq!(pl.entries[0].max_prefix_len, Some(24));
    assert_eq!(pl.entries[1].action, AclAction::Deny);

    let rm_in = lowered
        .neutral
        .policy
        .route_policies
        .get("RM_IN")
        .expect("RM_IN route-map");
    assert_eq!(rm_in.statements.len(), 2);
    assert_eq!(rm_in.statements[0].action, RoutePolicyAction::Permit);
    assert_eq!(
        rm_in.statements[0].match_prefix_lists,
        vec!["PL_CORP".to_string()]
    );
    assert_eq!(rm_in.statements[0].set_local_preference, Some(250));
    assert_eq!(rm_in.statements[0].set_metric, Some(40));
    assert_eq!(rm_in.statements[1].action, RoutePolicyAction::Deny);

    let bgp = &lowered.neutral.routing.bgp_processes[0];
    let peer_ip: IpAddr = "198.51.100.2".parse().expect("peer ip");
    let nbr = bgp.neighbors.get(&peer_ip).expect("bgp neighbor");
    assert!(nbr.next_hop_self);
    assert_eq!(nbr.import_policy.as_deref(), Some("RM_IN"));
    assert_eq!(nbr.export_policy.as_deref(), Some("RM_OUT"));

    // Lossless round-trip
    let rendered =
        render_tree(&lowered, Platform::FortinetFortios, RenderMode::Strict).expect("render");
    let re_lowered = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        re_lowered.neutral.policy.prefix_lists,
        lowered.neutral.policy.prefix_lists
    );
    assert_eq!(
        re_lowered.neutral.policy.route_policies,
        lowered.neutral.policy.route_policies
    );
}

// ---------------------------------------------------------------------------
// [P1] #8817: FortiOS IPsec VPN phase1/phase2 clauses
// ---------------------------------------------------------------------------

#[test]
fn issue_8817_fortios_ipsec_phase1_and_phase2_modeling() {
    let raw = r#"config system interface
    edit "port1"
        set ip 198.51.100.1 255.255.255.0
    next
end
config vpn ipsec phase1-interface
    edit "vpn-branch"
        set interface "port1"
        set ike-version 2
        set peertype any
        set localid-type fqdn
        set localid "hq.example.com"
        set proposal aes256-sha256
        set remote-gw 203.0.113.2
        set local-gw 198.51.100.1
        set psksecret ENC AAAA1111BBBB2222==
    next
end
config vpn ipsec phase2-interface
    edit "vpn-branch-p2"
        set phase1name "vpn-branch"
        set proposal aes256-sha256
        set src-addr-type subnet
        set dst-addr-type subnet
        set src-subnet 10.1.0.0 255.255.0.0
        set dst-subnet 10.2.0.0 255.255.0.0
        set pfs enable
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse fortios vpn");
    let lowered = lower_tree(&tree).expect("lower fortios vpn");

    let vpn_if = lowered
        .neutral
        .interfaces
        .get("vpn-branch")
        .expect("vpn-branch tunnel interface");
    assert_eq!(vpn_if.bundle_id(), Some("port1"));
    let tunnel = vpn_if.tunnel.as_deref().expect("tunnel config");
    assert_eq!(
        tunnel.source_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
    );
    assert_eq!(
        tunnel.destination_ip,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)))
    );
    assert_eq!(tunnel.ipsec_profile.as_deref(), Some("aes256-sha256"));
    assert!(tunnel.is_ipsec());

    let rendered =
        render_tree(&lowered, Platform::FortinetFortios, RenderMode::Strict).expect("render");
    let text = rendered.tree.dump_simple(false).join("\n");
    assert!(text.contains("set localid-type fqdn"));
    assert!(text.contains("set dst-subnet 10.2.0.0 255.255.0.0"));
}

// ---------------------------------------------------------------------------
// [P1] #7874: FortiOS full multi-VDOM scoping (policies, routing, objects)
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn issue_7874_fortios_full_multi_vdom_scoping() {
    let raw = r#"config vdom
    edit "vdom-red"
        config system zone
            edit "inside"
                set interface "port1"
            next
        end
        config router static
            edit 1
                set dst 10.100.0.0 255.255.0.0
                set gateway 192.0.2.1
                set device "port1"
            next
        end
        config router prefix-list
            edit "PL_EXPORT"
                config rule
                    edit 1
                        set prefix 10.100.0.0 255.255.0.0
                    next
                end
            next
        end
        config router route-map
            edit "RM_EXPORT"
                config rule
                    edit 10
                        set match-ip-address "PL_EXPORT"
                    next
                end
            next
        end
        config router bgp
            set as 65100
            config neighbor
                edit "192.0.2.2"
                    set remote-as 65200
                    set route-map-out "RM_EXPORT"
                next
            end
        end
        config firewall policy
            edit 1
                set srcintf "inside"
                set dstintf "port2"
                set srcaddr "all"
                set dstaddr "all"
                set service "ALL"
                set action accept
            next
        end
    next
    edit "vdom-blue"
        config system zone
            edit "inside"
                set interface "port3"
            next
        end
        config router static
            edit 1
                set dst 10.200.0.0 255.255.0.0
                set gateway 198.51.100.1
                set device "port3"
            next
        end
        config router bgp
            set as 65300
            config neighbor
                edit "198.51.100.2"
                    set remote-as 65400
                next
            end
        end
        config firewall policy
            edit 1
                set srcintf "inside"
                set dstintf "port4"
                set srcaddr "all"
                set dstaddr "all"
                set service "ALL"
                set action accept
            next
        end
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse multi-vdom");
    let lowered = lower_tree(&tree).expect("lower multi-vdom");

    assert!(lowered.neutral.vrfs.contains_key("vdom-red"));
    assert!(lowered.neutral.vrfs.contains_key("vdom-blue"));

    // Static routes scoped to each VDOM VRF
    assert_eq!(lowered.neutral.routing.static_routes.len(), 2);
    assert!(
        lowered
            .neutral
            .routing
            .static_routes
            .iter()
            .any(|r| r.vrf == "vdom-red")
    );
    assert!(
        lowered
            .neutral
            .routing
            .static_routes
            .iter()
            .any(|r| r.vrf == "vdom-blue")
    );

    // BGP processes scoped to each VDOM VRF, with VDOM-scoped route-map reference
    assert_eq!(lowered.neutral.routing.bgp_processes.len(), 2);
    let red_bgp = lowered
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|b| b.vrf == "vdom-red")
        .expect("vdom-red bgp");
    let red_peer: IpAddr = "192.0.2.2".parse().expect("ip");
    assert_eq!(
        red_bgp.neighbors[&red_peer].export_policy.as_deref(),
        Some("vdom-red::RM_EXPORT")
    );
    assert!(
        lowered
            .neutral
            .policy
            .prefix_lists
            .contains_key("vdom-red::PL_EXPORT")
    );
    assert!(
        lowered
            .neutral
            .policy
            .route_policies
            .contains_key("vdom-red::RM_EXPORT")
    );

    // Zones & unnamed policies scoped per VDOM without collision
    assert!(
        lowered
            .neutral
            .security_zones()
            .is_some_and(|m| m.contains_key("vdom-red::inside"))
    );
    assert!(
        lowered
            .neutral
            .security_zones()
            .is_some_and(|m| m.contains_key("vdom-blue::inside"))
    );
    assert!(
        lowered
            .neutral
            .zone_policies()
            .iter()
            .any(|p| p.name == "vdom-red::policy-1" && p.src_zones.contains("vdom-red::inside"))
    );
    assert!(
        lowered
            .neutral
            .zone_policies()
            .iter()
            .any(|p| p.name == "vdom-blue::policy-1" && p.src_zones.contains("vdom-blue::inside"))
    );
}

// ---------------------------------------------------------------------------
// [P2 High] #10592 & #10591: PAN-OS BGP import/export enable no + top-to-bottom order
// ---------------------------------------------------------------------------

#[test]
fn issue_10592_and_10591_panos_bgp_rules_enable_no_and_top_to_bottom_order() {
    let cfg = concat!(
        "set network virtual-router default protocol bgp local-as 65001\n",
        "set network virtual-router default protocol bgp router-id 192.0.2.1\n",
        "set network virtual-router default protocol bgp peer-group ISP peer isp1 peer-address ip 198.51.100.1\n",
        "set network virtual-router default protocol bgp peer-group ISP peer isp1 peer-as 65002\n",
        // Rule z-first appears BEFORE a-second; alphabetical sort would invert them!
        "set network virtual-router default protocol bgp policy import rules z-first-deny enable yes\n",
        "set network virtual-router default protocol bgp policy import rules z-first-deny match address-prefix 10.99.0.0/16 exact yes\n",
        "set network virtual-router default protocol bgp policy import rules z-first-deny action deny\n",
        // Disabled rule must be ignored (#10592)
        "set network virtual-router default protocol bgp policy import rules m-disabled-rule enable no\n",
        "set network virtual-router default protocol bgp policy import rules m-disabled-rule match address-prefix 10.0.0.0/8 exact no\n",
        "set network virtual-router default protocol bgp policy import rules m-disabled-rule action deny\n",
        // Third rule in config order, alphabetically first
        "set network virtual-router default protocol bgp policy import rules a-second-allow enable yes\n",
        "set network virtual-router default protocol bgp policy import rules a-second-allow match address-prefix 10.0.0.0/8 exact no\n",
        "set network virtual-router default protocol bgp policy import rules a-second-allow action allow update local-preference 200\n",
    );

    let model = parse_palo_alto_config(cfg);
    assert_eq!(model.routing.bgp_processes.len(), 1);
    let bgp = &model.routing.bgp_processes[0];
    assert_eq!(bgp.local_as, 65001);

    let policy = model
        .policy
        .route_policies
        .get("default-bgp-import")
        .expect("default-bgp-import policy");
    // Disabled rule excluded (#10592) -> only 2 statements
    assert_eq!(policy.statements.len(), 2);
    // Exact top-to-bottom order preserved (#10591): z-first-deny BEFORE a-second-allow
    assert_eq!(policy.statements[0].name.as_deref(), Some("z-first-deny"));
    assert_eq!(policy.statements[0].action, RoutePolicyAction::Deny);
    assert_eq!(policy.statements[1].name.as_deref(), Some("a-second-allow"));
    assert_eq!(policy.statements[1].action, RoutePolicyAction::Permit);
    assert_eq!(policy.statements[1].set_local_preference, Some(200));
}

// ---------------------------------------------------------------------------
// [P2 High] #10219: PAN-OS 9+ UUID tokens on security & NAT rule headers
// ---------------------------------------------------------------------------

#[test]
fn issue_10219_panos_9_uuid_tokens_in_braces_format() {
    let cfg = r"config {
  devices {
    localhost.localdomain {
      vsys {
        vsys1 {
          rulebase {
            security {
              rules {
                allow-https uuid 12345678-1234-1234-1234-123456789abc {
                  from [ trust ];
                  to [ untrust ];
                  source [ 10.1.0.0/24 ];
                  destination [ any ];
                  service [ service-https ];
                  action allow;
                }
              }
            }
            nat {
              rules {
                snat-corp uuid aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee {
                  from [ trust ];
                  to [ untrust ];
                  source [ 10.1.0.0/24 ];
                  destination [ any ];
                  source-translation {
                    dynamic-ip-and-port {
                      translated-address 198.51.100.10;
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
    assert_eq!(model.zone_policies().len(), 1);
    let rule = &model.zone_policies()[0];
    assert_eq!(rule.name, "allow-https");
    assert_eq!(rule.action, AclAction::Permit);
    assert!(rule.src_zones.contains("trust"));
    assert!(rule.dst_zones.contains("untrust"));
    assert_eq!(rule.src_prefixes.len(), 1);

    assert_eq!(model.nat_rules().len(), 1);
    assert_eq!(model.nat_rules()[0].name, "snat-corp");
    assert_eq!(
        model.nat_rules()[0].translated_prefix,
        Some(IpPrefix::V4("198.51.100.10/32".parse().expect("pfx")))
    );
}

// ---------------------------------------------------------------------------
// [P2 High] #9670: PAN-OS set-style static-route nexthop ip-address
// ---------------------------------------------------------------------------

#[test]
fn issue_9670_panos_set_static_route_nexthop_ip_address() {
    let cfg = concat!(
        "set network virtual-router vr-corp routing-table ip static-route \"Default Route\" destination 0.0.0.0/0\n",
        "set network virtual-router vr-corp routing-table ip static-route \"Default Route\" nexthop ip-address 198.51.100.254\n",
        "set network virtual-router vr-corp routing-table ip static-route \"Default Route\" interface ethernet1/1\n",
        "set network virtual-router vr-corp routing-table ip static-route \"Default Route\" metric 10\n",
        "set network virtual-router vr-corp routing-table ip static-route blackhole-net destination 192.0.2.0/24\n",
        "set network virtual-router vr-corp routing-table ip static-route blackhole-net nexthop discard\n",
    );

    let model = parse_palo_alto_config(cfg);
    assert_eq!(model.routing.static_routes.len(), 2);
    assert_eq!(model.routing.static_routes[0].vrf, "vr-corp");
    assert_eq!(
        model.routing.static_routes[0].next_hop,
        StaticRouteNextHop::InterfaceAndIp {
            interface: "ethernet1/1".to_string(),
            address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254)),
        }
    );
    assert_eq!(model.routing.static_routes[0].admin_distance, Some(10));
    assert_eq!(
        model.routing.static_routes[1].next_hop,
        StaticRouteNextHop::Discard
    );

    // Bidirectional round-trip via emit_palo_alto_set -> parse_palo_alto_config
    let emitted = emit_palo_alto_set(&model);
    let reparsed = parse_palo_alto_config(&emitted);
    assert_eq!(reparsed.routing.static_routes, model.routing.static_routes);
}

// ---------------------------------------------------------------------------
// [P2 High] #8326: PAN-OS adjacent `[ ... ]` list tokenization
// ---------------------------------------------------------------------------

#[test]
fn issue_8326_panos_adjacent_bracket_list_tokenization() {
    let cfg = "set vsys vsys1 rulebase security rules multi-list from [trust][dmz] to [untrust] source [10.1.0.0/24 10.2.0.0/24] destination [any] action allow\n";

    let model = parse_palo_alto_config(cfg);
    assert_eq!(model.zone_policies().len(), 1);
    let rule = &model.zone_policies()[0];
    assert_eq!(rule.name, "multi-list");
    assert!(rule.src_zones.contains("trust"));
    assert!(rule.src_zones.contains("dmz"));
    assert!(rule.dst_zones.contains("untrust"));
    assert_eq!(rule.src_prefixes.len(), 2);
    assert_eq!(rule.action, AclAction::Permit);
}

// ---------------------------------------------------------------------------
// [P2 Medium] #9021: FortiOS 7.4+ syntax blocks
// ---------------------------------------------------------------------------

#[test]
fn issue_9021_fortios_74_custom_services_sdwan_pbr_and_central_snat() {
    let raw = r#"config system interface
    edit "port1"
        set ip 192.0.2.1 255.255.255.0
    next
    edit "wan1"
        set ip 198.51.100.1 255.255.255.0
    next
    edit "wan2"
        set ip 203.0.113.1 255.255.255.0
    next
end
config system sdwan
    set status enable
    config zone
        edit "virtual-wan-link"
        next
    end
    config members
        edit 1
            set interface "wan1"
            set zone "virtual-wan-link"
        next
        edit 2
            set interface "wan2"
            set zone "virtual-wan-link"
        next
    end
end
config firewall service custom
    edit "APP_8443"
        set tcp-portrange 8443 8444-8445
    next
end
config firewall ippool
    edit "SNAT_POOL"
        set startip 198.51.100.50
        set endip 198.51.100.50
    next
end
config firewall central-snat-map
    edit 1
        set dstintf "wan1"
        set nat-ippool "SNAT_POOL"
    next
end
config router policy
    edit 1
        set input-device "port1"
        set gateway 198.51.100.254
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse fortios 7.4");
    let lowered = lower_tree(&tree).expect("lower fortios 7.4");

    let sdwan_zone = lowered
        .neutral
        .security_zones()
        .and_then(|m| m.get("virtual-wan-link"))
        .expect("sdwan zone");
    assert!(sdwan_zone.interfaces.contains("wan1"));
    assert!(sdwan_zone.interfaces.contains("wan2"));

    let svc = lowered
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.service_object_groups.get("APP_8443"))
        .expect("custom service APP_8443");
    assert_eq!(svc.entries.len(), 2);
    assert_eq!(svc.entries[0].protocol, IpProtocol::Tcp);

    assert!(
        lowered
            .neutral
            .pbr_policies()
            .is_some_and(|m| m.contains_key("fortios-pbr"))
    );
    assert_eq!(
        lowered.neutral.interfaces["port1"].pbr_policy(),
        Some("fortios-pbr")
    );
    assert!(
        lowered
            .neutral
            .nat_rules()
            .iter()
            .any(|n| n.name == "central-snat-1")
    );
}

// ---------------------------------------------------------------------------
// [P2 Medium] #7062: FortiOS show full-configuration & PAN-OS merged policy
// ---------------------------------------------------------------------------

#[test]
fn issue_7062_fortios_show_full_configuration_and_panos_merged_policy() {
    let fortios_full = r#"#config-version=FGT60F-7.4.3-FW-build2573-240201:opmode=0:vdom=0:user=admin
#conf_file_ver=1234567890
config system global
    set hostname "fgt-full-cfg"
end
config system interface
    edit "port1"
        set vdom "root"
        set ip 192.0.2.1 255.255.255.0
        set status up
    next
    edit "port2"
        set vdom "root"
        set ip 0.0.0.0 0.0.0.0
        set status up
    next
end
config router static
    edit 1
        set dst 0.0.0.0 0.0.0.0
        set gateway 0.0.0.0
        set device "port1"
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, fortios_full).expect("parse full cfg");
    let lowered = lower_tree(&tree).expect("lower full cfg");
    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("fgt-full-cfg")
    );
    // Unset `set ip 0.0.0.0 0.0.0.0` must NOT be added as 0.0.0.0/0
    assert_eq!(
        lowered.neutral.interfaces["port2"].ipv4_addresses().len(),
        0
    );
    // `set gateway 0.0.0.0` with `set device "port1"` yields Interface next-hop
    assert_eq!(
        lowered.neutral.routing.static_routes[0].next_hop,
        StaticRouteNextHop::Interface {
            interface: "port1".to_string()
        }
    );

    // PAN-OS merged / pushed-shared-policy evaluation order: pre -> local -> post
    let panos_merged = r"config {
  shared {
    pre-rulebase {
      security {
        rules {
          shared-pre-allow {
            from [ trust ];
            to [ untrust ];
            action allow;
          }
        }
      }
    }
    post-rulebase {
      security {
        rules {
          shared-post-deny {
            from [ any ];
            to [ any ];
            action deny;
          }
        }
      }
    }
  }
  devices {
    localhost.localdomain {
      vsys {
        vsys1 {
          rulebase {
            security {
              rules {
                local-rule {
                  from [ trust ];
                  to [ dmz ];
                  action allow;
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

    let pan_model = parse_palo_alto_config(panos_merged);
    let names: Vec<&str> = pan_model
        .zone_policies()
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec!["shared-pre-allow", "local-rule", "shared-post-deny"]
    );
}

// ---------------------------------------------------------------------------
// [P2 Medium] #8943: FortiOS secondary IP & subnet modeling (no false NEIGHBOR_UNREACHABLE)
// ---------------------------------------------------------------------------

#[test]
fn issue_8943_fortios_interface_secondary_ip_and_subnet_modeling() {
    let raw = r#"config system interface
    edit "port1"
        set ip 10.1.0.1 255.255.255.0
        set secondary-IP enable
        config secondaryip
            edit 1
                set ip 10.2.0.1 255.255.255.0
            next
        end
    next
    edit "mgmt"
        set ip 0.0.0.0 0.0.0.0
    next
end
"#;

    let tree = Tree::from_str(Platform::FortinetFortios, raw).expect("parse fortios");
    let lowered = lower_tree(&tree).expect("lower fortios");

    let port1 = &lowered.neutral.interfaces["port1"];
    assert_eq!(
        port1.ipv4_addresses(),
        vec![
            "10.1.0.1/24".parse().expect("primary"),
            "10.2.0.1/24".parse().expect("secondary"),
        ]
    );
    assert_eq!(lowered.neutral.interfaces["mgmt"].ipv4_addresses().len(), 0);

    // Round-trip preserves secondary IP
    let rendered =
        render_tree(&lowered, Platform::FortinetFortios, RenderMode::Strict).expect("render");
    let re_lowered = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        re_lowered.neutral.interfaces["port1"].ipv4_addresses(),
        port1.ipv4_addresses()
    );
}

// ---------------------------------------------------------------------------
// [P2 Medium] #5371: PAN-OS virtual-wire L1/L2 transparent firewall
// ---------------------------------------------------------------------------

#[test]
fn issue_5371_panos_virtual_wire_transparent_firewall() {
    let cfg = concat!(
        "set network interface ethernet ethernet1/1 virtual-wire\n",
        "set network interface ethernet ethernet1/2 virtual-wire\n",
        "set network virtual-wire vw-inline interface1 ethernet1/1\n",
        "set network virtual-wire vw-inline interface2 ethernet1/2\n",
        "set network virtual-wire vw-inline tag-allowed 100-102\n",
        "set vsys vsys1 zone VW_TRUST network virtual-wire [ ethernet1/1 ]\n",
        "set vsys vsys1 zone VW_UNTRUST network virtual-wire [ ethernet1/2 ]\n",
        "set vsys vsys1 rulebase security rules allow-vw from [ VW_TRUST ] to [ VW_UNTRUST ] action allow\n",
    );

    let model = parse_palo_alto_config(cfg);
    assert_eq!(
        model.interfaces["ethernet1/1"].switchport_mode(),
        Some(SwitchportMode::Trunk)
    );
    assert_eq!(
        model
            .switching
            .as_deref()
            .map_or(0, |s| s.transparent_bridges.len()),
        1
    );
    let vw = &model.switching.as_deref().unwrap().transparent_bridges[0];
    assert_eq!(vw.name, "vw-inline");
    assert_eq!(vw.ingress_iface, "ethernet1/1");
    assert_eq!(vw.egress_iface, "ethernet1/2");
    assert!(vw.vlan_filter.contains(&100));
    assert!(vw.vlan_filter.contains(&101));
    assert!(vw.vlan_filter.contains(&102));

    assert!(
        model.security_zones().unwrap()["VW_TRUST"]
            .interfaces
            .contains("ethernet1/1")
    );
    assert!(
        model.security_zones().unwrap()["VW_UNTRUST"]
            .interfaces
            .contains("ethernet1/2")
    );
    assert_eq!(model.zone_policies().len(), 1);

    let emitted = emit_palo_alto_set(&model);
    assert!(emitted.contains("set network virtual-wire vw-inline interface1 ethernet1/1"));
}

// ---------------------------------------------------------------------------
// [P2 Medium] #4921: PAN-OS hybrid address-group (vsys-local + shared)
// ---------------------------------------------------------------------------

#[test]
fn issue_4921_panos_hybrid_address_group_vsys_local_and_shared() {
    let cfg = concat!(
        "set shared address SHARED_HOST ip-netmask 10.10.0.1/32\n",
        "set shared address OVERRIDE_ME ip-netmask 10.10.0.99/32\n",
        "set shared address-group SHARED_GRP static [ SHARED_HOST ]\n",
        "set vsys vsys1 address LOCAL_HOST ip-netmask 10.20.0.1/32\n",
        "set vsys vsys1 address OVERRIDE_ME ip-netmask 10.20.0.99/32\n",
        "set vsys vsys1 address-group HYBRID_GRP static [ LOCAL_HOST SHARED_GRP OVERRIDE_ME ]\n",
        "set vsys vsys1 rulebase security rules allow-hybrid from [ trust ] to [ untrust ] source [ HYBRID_GRP ] destination [ any ] action allow\n",
    );

    let model = parse_palo_alto_config(cfg);
    assert_eq!(model.zone_policies().len(), 1);
    let src_pfxs = &model.zone_policies()[0].src_prefixes;
    assert_eq!(src_pfxs.len(), 3);
    assert!(src_pfxs.contains(&IpPrefix::V4("10.20.0.1/32".parse().expect("local"))));
    assert!(src_pfxs.contains(&IpPrefix::V4("10.10.0.1/32".parse().expect("shared"))));
    // Local OVERRIDE_ME shadows shared OVERRIDE_ME
    assert!(src_pfxs.contains(&IpPrefix::V4("10.20.0.99/32".parse().expect("override"))));
}

// ---------------------------------------------------------------------------
// [P2 Medium] #8620: Panorama active/passive HA config pairs
// ---------------------------------------------------------------------------

#[test]
fn issue_8620_panorama_ha_active_passive_pair_merges_without_duplicate_error() {
    let passive_json = r#"{
        "ha_role": "passive",
        "ha_peer": "192.0.2.10",
        "device_groups": {
            "Shared": {
                "addresses": [{ "name": "CORP", "ip_netmask": "10.0.0.0/8" }],
                "pre_rules": [{ "name": "stale-passive-rule", "from": ["trust"], "to": ["untrust"], "action": "deny" }]
            }
        },
        "devices": {
            "fw-edge-1": { "device_group": "Shared" }
        }
    }"#;
    let active_json = r#"{
        "ha_role": "active",
        "ha_peer": "192.0.2.11",
        "device_groups": {
            "Shared": {
                "addresses": [{ "name": "CORP", "ip_netmask": "10.0.0.0/8" }],
                "pre_rules": [{ "name": "authoritative-active-rule", "from": ["trust"], "to": ["untrust"], "action": "allow" }]
            }
        },
        "devices": {
            "fw-edge-1": { "device_group": "Shared" }
        }
    }"#;

    let passive = parse_panorama_export_json(passive_json).expect("parse passive");
    let active = parse_panorama_export_json(active_json).expect("parse active");

    let merged = merge_panorama_ha_exports(&[passive.clone(), active.clone()]).expect("merge HA");
    assert_eq!(merged.devices.len(), 1);

    let flattened = flatten_panorama_ha_pair(&[passive, active]).expect("flatten HA pair");
    assert_eq!(flattened.len(), 1);
    let fw1 = &flattened["fw-edge-1"];
    assert_eq!(fw1.neutral.zone_policies().len(), 1);
    assert_eq!(
        fw1.neutral.zone_policies()[0].name,
        "authoritative-active-rule"
    );
    assert_eq!(fw1.neutral.zone_policies()[0].action, AclAction::Permit);
}

// ---------------------------------------------------------------------------
// [P2 Medium] #7698: Panorama application & application-group across shared + DG
// ---------------------------------------------------------------------------

#[test]
fn issue_7698_panorama_app_groups_across_shared_and_device_group() {
    let json = r#"{
        "device_groups": {
            "Shared": {
                "applications": ["custom-erp"],
                "application_groups": {
                    "SHARED_WEB": ["web-browsing", "ssl"],
                    "CORP_APPS": ["SHARED_WEB", "custom-erp"]
                }
            },
            "Branch-DG": {
                "parent": "Shared",
                "application_groups": {
                    "BRANCH_APPS": ["SHARED_WEB", "ssh"]
                },
                "pre_rules": [
                    {
                        "name": "allow-branch-apps",
                        "from": ["trust"],
                        "to": ["untrust"],
                        "applications": ["BRANCH_APPS"],
                        "action": "allow"
                    }
                ]
            }
        },
        "devices": {
            "fw-branch-1": { "device_group": "Branch-DG" }
        }
    }"#;

    let export = parse_panorama_export_json(json).expect("parse panorama");
    let lowered = flatten_panorama_device(&export, "fw-branch-1").expect("flatten");

    let branch_apps = lowered
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.application_groups.get("BRANCH_APPS"))
        .expect("BRANCH_APPS");
    assert!(branch_apps.members.contains(&"web-browsing".to_string()));
    assert!(branch_apps.members.contains(&"ssl".to_string()));
    assert!(branch_apps.members.contains(&"ssh".to_string()));

    let corp_apps = lowered
        .neutral
        .security
        .as_deref()
        .and_then(|s| s.application_groups.get("CORP_APPS"))
        .expect("CORP_APPS");
    assert!(corp_apps.members.contains(&"custom-erp".to_string()));
    assert!(corp_apps.members.contains(&"ssl".to_string()));
}

// ---------------------------------------------------------------------------
// [P2 Medium] #5910: Per-vsys Panorama device-group assignments
// ---------------------------------------------------------------------------

#[test]
fn issue_5910_panorama_per_vsys_device_group_assignments() {
    let json = r#"{
        "device_groups": {
            "Shared": {
                "pre_rules": [
                    { "name": "global-pre", "from": ["any"], "to": ["any"], "action": "allow" }
                ]
            },
            "DG-Corp": {
                "parent": "Shared",
                "pre_rules": [
                    { "name": "corp-allow", "from": ["corp-in"], "to": ["corp-out"], "action": "allow" }
                ]
            },
            "DG-DMZ": {
                "parent": "Shared",
                "pre_rules": [
                    { "name": "dmz-deny", "from": ["dmz-in"], "to": ["dmz-out"], "action": "deny" }
                ]
            }
        },
        "devices": {
            "fw-multi-vsys": {
                "vsys_device_groups": {
                    "vsys1": "DG-Corp",
                    "vsys2": "DG-DMZ"
                }
            }
        }
    }"#;

    let export = parse_panorama_export_json(json).expect("parse per-vsys panorama");

    // Full device flatten includes both vsys chains scoped by vsys name
    let full = flatten_panorama_device(&export, "fw-multi-vsys").expect("flatten full");
    let full_names: Vec<&str> = full
        .neutral
        .zone_policies()
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    assert_eq!(
        full_names,
        vec![
            "vsys1::global-pre",
            "vsys1::corp-allow",
            "vsys2::global-pre",
            "vsys2::dmz-deny",
        ]
    );

    // Individual vsys flatten resolves only that vsys's assigned device group
    let vsys1 = flatten_panorama_device_vsys(&export, "fw-multi-vsys", "vsys1").expect("vsys1");
    let vsys2 = flatten_panorama_device_vsys(&export, "fw-multi-vsys", "vsys2").expect("vsys2");
    assert!(
        vsys1
            .neutral
            .zone_policies()
            .iter()
            .any(|r| r.name == "corp-allow")
    );
    assert!(
        !vsys1
            .neutral
            .zone_policies()
            .iter()
            .any(|r| r.name == "dmz-deny")
    );
    assert!(
        vsys2
            .neutral
            .zone_policies()
            .iter()
            .any(|r| r.name == "dmz-deny")
    );
}
