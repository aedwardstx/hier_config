//! Regression tests for Wave 1 Batfish issues across Linux, FRR/Cumulus,
//! F5 BIG-IP, A10 ACOS, Aruba AOS-CX, Huawei VRP, and HP/H3C Comware codecs.

#![allow(clippy::cognitive_complexity)]

use hier_config_codecs::frr_cumulus_codecs::{
    expand_nclu_interface_glob, parse_frr_cumulus_sonic_config,
};
use hier_config_codecs::lb_codecs::{
    is_f5_builtin_monitor, is_f5_builtin_persistence, is_f5_builtin_profile, parse_a10_slb,
    parse_f5_bigip_lb,
};
use hier_config_codecs::{
    lower_tree, parse_f5_tmsh_config, parse_linux_network_config, render_tree,
};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, IpPrefix, IpProtocol, Ipv4Prefix, NatDirection, NatKind, NeutralConfig, RenderMode,
    SnatMode, StaticRouteNextHop, StpMode, SwitchportMode,
};
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn bf_9352_linux_ipset_definitions_and_iptables_match_set() {
    let cfg = "\
create trusted_nets hash:net family inet hashsize 1024 maxelem 65536
add trusted_nets 10.10.0.0/16
add trusted_nets 192.0.2.5
create web_servers hash:ip
add web_servers 198.51.100.10
create all_allowed list:set
add all_allowed trusted_nets
*filter
-A INPUT -i eth0 -p tcp --dport 443 -m set --match-set trusted_nets src -j ACCEPT
-A FORWARD -p tcp --dport 8080 -m set --match-set all_allowed src -m set --match-set web_servers dst -j ACCEPT
-A INPUT -j DROP
COMMIT
";
    let model = parse_linux_network_config(cfg)
        .expect("parse ipset + iptables")
        .neutral;

    let trusted = model
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get("trusted_nets"))
        .expect("trusted_nets object group");
    assert_eq!(
        trusted.prefixes,
        vec![
            "10.10.0.0/16".parse::<Ipv4Prefix>().expect("cidr"),
            "192.0.2.5/32".parse::<Ipv4Prefix>().expect("host"),
        ]
    );
    let all_allowed = model
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get("all_allowed"))
        .expect("all_allowed list:set");
    assert_eq!(all_allowed.nested_groups, vec!["trusted_nets".to_string()]);

    let input_acl = model
        .ipv4_acls()
        .and_then(|m| m.get("iptables_input"))
        .expect("iptables_input");
    assert_eq!(input_acl.lines.len(), 2);
    assert_eq!(
        input_acl.lines[0].src_object_group.as_deref(),
        Some("trusted_nets")
    );
    assert_eq!(input_acl.lines[0].action, AclAction::Permit);

    let fwd_acl = model
        .ipv4_acls()
        .and_then(|m| m.get("iptables_forward"))
        .expect("iptables_forward");
    assert_eq!(
        fwd_acl.lines[0].src_object_group.as_deref(),
        Some("all_allowed")
    );
    assert_eq!(
        fwd_acl.lines[0].dst_object_group.as_deref(),
        Some("web_servers")
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn bf_8965_linux_nftables_json_and_text_rulesets() {
    let nft_json = r#"{
        "nftables": [
            {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
            {"table": {"family": "inet", "name": "filter"}},
            {"set": {
                "family": "inet",
                "table": "filter",
                "name": "admin_cidrs",
                "type": "ipv4_addr",
                "elem": [
                    {"prefix": {"addr": "10.0.0.0", "len": 8}},
                    "192.0.2.1"
                ]
            }},
            {"chain": {"family": "inet", "table": "filter", "name": "input", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
            {"rule": {
                "family": "inet",
                "table": "filter",
                "chain": "input",
                "expr": [
                    {"match": {"op": "==", "left": {"ct": {"key": "state"}}, "right": ["established", "related"]}},
                    {"accept": null}
                ]
            }},
            {"rule": {
                "family": "inet",
                "table": "filter",
                "chain": "input",
                "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "eth0"}},
                    {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@admin_cidrs"}},
                    {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [22, 443]}}},
                    {"accept": null}
                ]
            }},
            {"rule": {
                "family": "ip",
                "table": "nat",
                "chain": "prerouting",
                "expr": [
                    {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": "203.0.113.10"}},
                    {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 80}},
                    {"dnat": {"addr": "10.0.1.10", "port": 8080}}
                ]
            }},
            {"rule": {
                "family": "ip",
                "table": "nat",
                "chain": "postrouting",
                "expr": [
                    {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "eth0"}},
                    {"masquerade": null}
                ]
            }}
        ]
    }"#;
    let model = parse_linux_network_config(nft_json)
        .expect("parse nft json")
        .neutral;
    assert!(model.firewall_sessions().enabled);
    let grp = model
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get("admin_cidrs"))
        .expect("admin_cidrs");
    assert_eq!(grp.prefixes.len(), 2);

    let acl = model
        .ipv4_acls()
        .and_then(|m| m.get("nft_input"))
        .expect("nft_input");
    assert_eq!(acl.lines.len(), 3); // ct accept + admin_cidrs accept + default drop policy
    assert_eq!(
        acl.lines[1].src_object_group.as_deref(),
        Some("admin_cidrs")
    );
    assert_eq!(acl.lines[1].dst_ports.len(), 2);
    assert_eq!(acl.lines[2].action, AclAction::Deny);

    assert_eq!(model.nat_rules().len(), 2);
    assert_eq!(model.nat_rules()[0].direction, NatDirection::Destination);
    assert_eq!(model.nat_rules()[0].match_port, Some(80));
    assert_eq!(model.nat_rules()[0].translated_port, Some(8080));
    assert!(model.nat_rules()[1].overload);

    let nft_text = "\
table ip filter {
    set corp_nets {
        type ipv4_addr
        elements = { 10.20.0.0/16, 10.21.0.1 }
    }
    chain forward {
        type filter hook forward priority 0; policy drop;
        ct state established,related accept
        ip saddr @corp_nets tcp dport { 80, 443 } accept
    }
}
";
    let text_model = parse_linux_network_config(nft_text)
        .expect("parse nft text")
        .neutral;
    assert!(
        text_model
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("corp_nets"))
    );
    let fwd = text_model
        .ipv4_acls()
        .and_then(|m| m.get("nft_forward"))
        .expect("nft_forward");
    assert_eq!(fwd.lines.len(), 3);
    assert_eq!(fwd.lines[1].src_object_group.as_deref(), Some("corp_nets"));
    assert_eq!(fwd.lines[1].dst_ports.len(), 2);
    assert_eq!(fwd.lines[2].action, AclAction::Deny);
}

#[test]
fn bf_5841_frr_static_route_dedup_overwrites_ad() {
    let cfg = "\
hostname frr-r1
ip route 10.99.0.0/16 192.0.2.1 10
ip route 10.99.0.0/16 192.0.2.1 250
ip route 10.99.0.0/16 192.0.2.2 20
";
    let model = parse_frr_cumulus_sonic_config(cfg);
    assert_eq!(model.routing.static_routes.len(), 2);
    let r1 = model
        .routing
        .static_routes
        .iter()
        .find(|r| {
            r.next_hop
                == StaticRouteNextHop::Ip {
                    address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                }
        })
        .expect("route via .1");
    assert_eq!(r1.admin_distance, Some(250));
}

#[test]
fn bf_6351_frr_bgp_peer_group_and_member_inheritance() {
    let cfg = "\
hostname frr-leaf
router bgp 65001
 bgp router-id 10.0.0.1
 neighbor SPINE peer-group
 neighbor SPINE remote-as 65000
 neighbor SPINE ebgp-multihop 2
 neighbor SPINE next-hop-self
 neighbor 192.0.2.2 peer-group SPINE
 neighbor 192.0.2.6 peer-group SPINE
!
";
    let model = parse_frr_cumulus_sonic_config(cfg);
    let bgp = &model.routing.bgp_processes[0];
    assert!(bgp.peer_groups.contains_key("SPINE"));
    assert_eq!(bgp.peer_groups["SPINE"].remote_as, Some(65000));
    let n1 = bgp
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
        .expect("neighbor 1");
    assert_eq!(n1.peer_group.as_deref(), Some("SPINE"));
    assert_eq!(n1.remote_as, Some(65000));
    assert_eq!(n1.ebgp_multihop, Some(2));
    assert!(n1.next_hop_self);
}

#[test]
fn bf_5348_cumulus_frr_mtu_alias_and_bgp_network() {
    let nclu = "\
net add hostname leaf-01
net add interface swp1 ip address 10.1.1.1/30
net add interface swp1 mtu 9216
net add interface swp1 alias uplink-to-spine1
net add bgp autonomous-system 65100
net add bgp network 10.200.0.0/24
";
    let model = parse_frr_cumulus_sonic_config(nclu);
    let swp1 = model.interfaces.get("swp1").expect("swp1");
    assert_eq!(swp1.mtu, Some(9216));
    assert_eq!(swp1.description.as_deref(), Some("uplink-to-spine1"));
    assert!(
        model.routing.bgp_processes[0]
            .networks
            .contains(&"10.200.0.0/24".parse::<IpPrefix>().expect("pfx"))
    );
}

#[test]
fn bf_5166_cumulus_clagd_backup_ip_vrf_mlag() {
    let cfg = "\
iface peerlink.4094
    address 169.254.1.1/30
    clagd-peer-ip 169.254.1.2
    clagd-backup-ip 10.0.0.2 vrf mgmt
    clagd-sys-mac 44:38:39:ff:00:01
iface bond1
    bond-slaves swp1 swp2
    clag-id 1
";
    let model = parse_frr_cumulus_sonic_config(cfg);
    assert!(model.vrfs.contains_key("mgmt"));
    let mlag = model.mlag().expect("mlag domain");
    assert_eq!(mlag.domain_id, "44:38:39:ff:00:01");
    assert_eq!(mlag.peer_link.as_deref(), Some("peerlink.4094"));
    assert_eq!(
        mlag.peer_address,
        Some(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2)))
    );
    assert_eq!(mlag.member_lags.get(&1).map(String::as_str), Some("bond1"));
}

#[test]
fn bf_7819_two_interfaces_same_vrf_same_prefix() {
    let cfg = "\
interface vlan10 vrf tenant1
 ip address 10.10.10.2/24
!
interface vlan10-v0 vrf tenant1
 ip address 10.10.10.1/24
!
";
    let model = parse_frr_cumulus_sonic_config(cfg);
    let i1 = model.interfaces.get("vlan10").expect("vlan10");
    let i2 = model.interfaces.get("vlan10-v0").expect("vlan10-v0");
    assert_eq!(i1.vrf(), Some("tenant1"));
    assert_eq!(i2.vrf(), Some("tenant1"));
    assert_eq!(
        i1.ipv4_addresses(),
        vec!["10.10.10.2/24".parse::<Ipv4Prefix>().expect("p1")]
    );
    assert_eq!(
        i2.ipv4_addresses(),
        vec!["10.10.10.1/24".parse::<Ipv4Prefix>().expect("p2")]
    );
}

#[test]
fn bf_10543_frr_defaults_datacenter_profile() {
    let cfg = "\
frr defaults datacenter
hostname dc-leaf
router bgp 65010
 bgp router-id 10.1.0.1
 neighbor 192.0.2.2 remote-as 65020
 neighbor 192.0.2.2 default-originate route-map ORIG_DEF
!
";
    let model = parse_frr_cumulus_sonic_config(cfg);
    assert!(model.routing.bgp_processes[0].multipath_relax);
    assert!(model.routing.bgp_processes[0].deterministic_med);
    let nbr = &model.routing.bgp_processes[0].neighbors[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))];
    assert!(nbr.default_originate);
    assert_eq!(nbr.default_originate_route_map.as_deref(), Some("ORIG_DEF"));

    let override_no_det = "\
frr defaults datacenter
router bgp 65010
 no bgp deterministic-med
!
";
    let ov_model = parse_frr_cumulus_sonic_config(override_no_det);
    assert!(ov_model.routing.bgp_processes[0].multipath_relax);
    assert!(!ov_model.routing.bgp_processes[0].deterministic_med);

    let traditional = "\
frr defaults traditional
router bgp 65010
!
";
    let trad_model = parse_frr_cumulus_sonic_config(traditional);
    assert!(!trad_model.routing.bgp_processes[0].multipath_relax);
    assert!(!trad_model.routing.bgp_processes[0].deterministic_med);
}

#[test]
fn bf_10557_frr_rfc8326_graceful_shutdown_community() {
    let cfg = "\
bgp community-list standard GSHUT permit graceful-shutdown
route-map SET_GSHUT permit 10
 set community graceful-shutdown additive
!
router bgp 65001
 bgp graceful-shutdown
!
";
    let model = parse_frr_cumulus_sonic_config(cfg);
    let cl = model.policy.community_lists.get("GSHUT").expect("GSHUT");
    assert_eq!(cl.entries[0].communities, vec!["65535:0".to_string()]);
    let rm = model
        .policy
        .route_policies
        .get("SET_GSHUT")
        .expect("SET_GSHUT");
    assert_eq!(
        rm.statements[0].add_communities,
        vec!["65535:0".to_string()]
    );
    assert!(
        model
            .policy
            .route_policies
            .contains_key("GRACEFUL_SHUTDOWN")
    );
}

#[test]
fn bf_4386_cumulus_nclu_dash_prefixed_interface_globs() {
    assert_eq!(
        expand_nclu_interface_glob("a01-1-3"),
        vec!["a01-1", "a01-2", "a01-3"]
    );
    assert_eq!(
        expand_nclu_interface_glob("c01-3,5"),
        vec!["c01-3", "c01-5"]
    );
    assert_eq!(
        expand_nclu_interface_glob("c01-1-2,5"),
        vec!["c01-1", "c01-2", "c01-5"]
    );
    assert_eq!(
        expand_nclu_interface_glob("peerlink.4096"),
        vec!["peerlink.4096"]
    );

    let cfg = "\
net add interface a01-1-3 mtu 9000
net add interface c01-3,5 alias edge-port
";
    let model = parse_frr_cumulus_sonic_config(cfg);
    for name in ["a01-1", "a01-2", "a01-3"] {
        assert_eq!(model.interfaces[name].mtu, Some(9000));
    }
    for name in ["c01-3", "c01-5"] {
        assert_eq!(
            model.interfaces[name].description.as_deref(),
            Some("edge-port")
        );
    }
}

#[test]
fn bf_4199_cumulus_frr_subinterface_materialized_before_bgp_attachment() {
    let cfg = "\
router bgp 65001
 neighbor UNDERLAY peer-group
 neighbor UNDERLAY remote-as external
 neighbor peerlink.4096 interface peer-group UNDERLAY
!
";
    let model = parse_frr_cumulus_sonic_config(cfg);
    assert!(model.interfaces.contains_key("peerlink.4096"));
    assert!(
        model.routing.bgp_processes[0]
            .peer_groups
            .contains_key("UNDERLAY")
    );
}

#[test]
fn bf_7567_a10_acos_bgp_bestpath_and_as_path_regex() {
    let cfg = "\
hostname a10-edge
ip as-path access-list ALLOW_65002 permit _65002_
router bgp 65001
  bgp router-id 10.0.0.1
  bgp bestpath as-path multipath-relax
  bgp bestpath med missing-as-worst
  bgp bestpath compare-routerid
  bgp default local-preference 150
  maximum-paths 4
  neighbor 192.0.2.2 remote-as 65002
  neighbor 192.0.2.2 filter-list ALLOW_65002 in
";
    let mut model = NeutralConfig::new();
    parse_a10_slb(cfg, &mut model);

    let apl = model
        .policy
        .as_path_lists
        .get("ALLOW_65002")
        .expect("ALLOW_65002");
    assert!(apl.matches(&[65002]));
    assert!(apl.matches(&[65001, 65002, 65003]));
    assert!(!apl.matches(&[65001, 65003]));

    let bgp = &model.routing.bgp_processes[0];
    assert!(bgp.multipath_relax);
    assert!(bgp.bestpath_med_missing_as_worst);
    assert_eq!(bgp.default_local_preference, Some(150));
    assert_eq!(bgp.maximum_paths, Some(4));
    let nbr = bgp
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)))
        .expect("neighbor");
    assert_eq!(nbr.filter_list_in.as_deref(), Some("ALLOW_65002"));
}

#[test]
fn bf_3199_f5_builtin_monitors_profiles_and_persistence() {
    assert!(is_f5_builtin_monitor("/Common/http"));
    assert!(is_f5_builtin_monitor("/Common/gateway_icmp"));
    assert!(is_f5_builtin_profile("/Common/fastL4"));
    assert!(is_f5_builtin_profile("/Common/tcp"));
    assert!(is_f5_builtin_persistence("/Common/source_addr"));
    assert!(is_f5_builtin_persistence("/Common/cookie"));

    let cfg = "\
ltm profile http /Common/custom_http {
    defaults-from /Common/http
}
ltm pool /Common/app-pool {
    monitor /Common/gateway_icmp
    members {
        /Common/10.0.1.10:80 {
            address 10.0.1.10
        }
    }
}
ltm virtual /Common/app-vip {
    destination /Common/203.0.113.10:80
    ip-protocol tcp
    pool /Common/app-pool
    profiles {
        /Common/custom_http { }
        /Common/tcp { }
    }
    persist {
        /Common/source_addr {
            default yes
        }
    }
}
";
    let mut model = NeutralConfig::new();
    parse_f5_bigip_lb(cfg, &mut model);
    assert_eq!(
        model.lb_pools().unwrap()["app-pool"]
            .health_monitor
            .as_deref(),
        Some("gateway_icmp")
    );
    assert!(
        model
            .virtual_servers()
            .is_some_and(|m| m.contains_key("app-vip"))
    );

    // Built-in monitor/profile/persistence are defined (not flagged undefined) AND referenced.
    for expected in [
        "f5-monitor:gateway_icmp",
        "f5-profile:tcp",
        "f5-profile:custom_http",
        "f5-persistence:source_addr",
    ] {
        let id = hier_config_ir::StructureId::new(
            hier_config_ir::StructureKind::ServiceObjectGroup,
            expected,
        );
        assert!(
            model
                .defined_structures
                .as_deref()
                .is_some_and(|s| s.contains(&id)),
            "expected defined structure {expected}"
        );
        assert!(
            model
                .structure_references
                .iter()
                .flat_map(|v| v.iter())
                .any(|r| r.target == id),
            "expected structure reference {expected}"
        );
    }
}

#[test]
fn bf_3243_f5_snat_automap_and_snatpool_alongside_vip_dnat() {
    let cfg = "\
ltm snatpool /Common/snat_ext {
    members {
        /Common/198.51.100.50
        /Common/198.51.100.51
    }
}
ltm pool /Common/web_pool {
    members {
        /Common/10.0.2.10:8080 {
            address 10.0.2.10
        }
    }
}
ltm virtual /Common/vip_automap {
    destination /Common/203.0.113.20:443
    ip-protocol tcp
    pool /Common/web_pool
    source-address-translation {
        type automap
    }
}
ltm virtual /Common/vip_snatpool {
    destination /Common/203.0.113.21:443
    ip-protocol tcp
    pool /Common/web_pool
    source-address-translation {
        type snat
        pool /Common/snat_ext
    }
}
";
    let mut model = NeutralConfig::new();
    parse_f5_bigip_lb(cfg, &mut model);

    assert_eq!(
        model.virtual_servers().unwrap()["vip_automap"].snat,
        SnatMode::Automap
    );
    assert_eq!(
        model.virtual_servers().unwrap()["vip_automap"].vip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))
    );
    assert_eq!(
        model.virtual_servers().unwrap()["vip_snatpool"].snat,
        SnatMode::Pool(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 50)))
    );
    assert!(model.nat_rules().iter().any(|r| {
        r.name == "f5-snat-automap-vip_automap"
            && r.direction == NatDirection::Source
            && r.kind == NatKind::DynamicPool
            && r.overload
    }));
    assert!(model.nat_rules().iter().any(|r| {
        r.direction == NatDirection::Source && r.pool_name.as_deref() == Some("snat_ext")
    }));
}

#[test]
fn bf_7612_f5_bgp_export_aggregates_and_kernel_redistribution() {
    let cfg = "\
ltm pool /Common/web_pool {
    members {
        /Common/10.0.1.10:80 {
            address 10.0.1.10
        }
    }
}
ltm virtual /Common/web_vip {
    destination /Common/203.0.113.55:80
    ip-protocol tcp
    pool /Common/web_pool
}
ip prefix-list EXPORT_VIPS seq 10 permit 203.0.113.0/24 le 32
route-map TO_UPSTREAM permit 10
 match ip address prefix-list EXPORT_VIPS
 set community 65001:100
!
router bgp 65001
 bgp router-id 192.0.2.1
 redistribute kernel route-map TO_UPSTREAM
 aggregate-address 203.0.113.0/24 summary-only
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 route-map TO_UPSTREAM out
!
";
    let model = parse_f5_tmsh_config(cfg);
    assert!(model.policy.prefix_lists.contains_key("EXPORT_VIPS"));
    assert!(model.policy.route_policies.contains_key("TO_UPSTREAM"));
    let bgp = &model.routing.bgp_processes[0];
    assert_eq!(bgp.local_as, 65001);
    assert!(bgp.redistribute_static);
    assert_eq!(
        bgp.redistribute_static_policy.as_deref(),
        Some("TO_UPSTREAM")
    );
    assert_eq!(bgp.aggregates.len(), 1);
    assert!(bgp.aggregates[0].summary_only);
    assert!(
        bgp.networks
            .contains(&"203.0.113.55/32".parse::<IpPrefix>().expect("vip /32"))
    );
}

#[test]
fn bf_9474_aruba_aoscx_ospf_acl_prefix_list_and_arubaos_switch_basics() {
    let aoscx = "\
hostname aoscx-core-01
access-list ip EDGE_IN
    10 permit tcp 10.0.0.0/8 any eq 443
    20 deny any any any
ip prefix-list CORP_NETS seq 10 permit 10.0.0.0/8 le 24
interface 1/1/1
    ip address 192.0.2.1/30
    ip ospf 1 area 0.0.0.0
    ip ospf cost 10
    apply access-list ip EDGE_IN in
router ospf 1
    router-id 10.255.0.1
    area 0.0.0.0
    redistribute connected
";
    let tree = Tree::from_str(Platform::ArubaAoscx, aoscx).expect("parse aoscx");
    let lowered = lower_tree(&tree).expect("lower aoscx");
    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("aoscx-core-01")
    );
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["EDGE_IN"].lines.len(),
        2
    );
    assert_eq!(
        lowered.neutral.interfaces["1/1/1"].ingress_ipv4_acl(),
        Some("EDGE_IN")
    );
    assert_eq!(lowered.neutral.routing.ospf_processes.len(), 1);
    assert_eq!(
        lowered.neutral.routing.ospf_processes[0]
            .interface_areas
            .get("1/1/1"),
        Some(&0)
    );
    assert!(
        lowered
            .neutral
            .policy
            .prefix_lists
            .contains_key("CORP_NETS")
    );

    let rendered = render_tree(&lowered, Platform::ArubaAoscx, RenderMode::Strict).expect("render");
    let relowered = lower_tree(&rendered.tree).expect("relower");
    assert_eq!(relowered.neutral.ipv4_acls(), lowered.neutral.ipv4_acls());
    assert_eq!(
        relowered.neutral.routing.ospf_processes,
        lowered.neutral.routing.ospf_processes
    );
    assert_eq!(
        relowered.neutral.policy.prefix_lists,
        lowered.neutral.policy.prefix_lists
    );

    let aos_s = "\
hostname \"aruba-sw-01\"
trunk 1-2 trk1 lacp
vlan 10
    name \"USERS\"
    untagged 3-4
    tagged 5
    ip address 10.10.10.1 255.255.255.0
";
    let s_tree = Tree::from_str(Platform::ArubaAoscx, aos_s).expect("parse arubaos-s");
    let s_lowered = lower_tree(&s_tree).expect("lower arubaos-s");
    assert_eq!(
        s_lowered.neutral.system.hostname.as_deref(),
        Some("aruba-sw-01")
    );
    assert_eq!(s_lowered.neutral.interfaces["1"].bundle_id(), Some("trk1"));
    assert_eq!(s_lowered.neutral.interfaces["3"].access_vlan(), Some(10));
    assert!(
        s_lowered.neutral.interfaces["5"]
            .allowed_vlans()
            .is_some_and(|v| v.contains(&10))
    );
    assert!(s_lowered.neutral.interfaces.contains_key("vlan 10"));
}

#[test]
fn bf_9406_9341_8707_huawei_vrp_l2_l3_stp_routing_acl_roundtrip() {
    let cfg = "\
sysname huawei-core-01
vlan batch 10 20 to 22
stp mode rstp
stp priority 4096
ip vpn-instance CORP
 ipv4-family
  route-distinguisher 65001:100
  vpn-target 65001:100 both
acl number 3001
 rule 10 permit tcp source 10.0.0.0 0.0.0.255 destination any destination-port eq 443
 rule 20 deny ip
interface GigabitEthernet0/0/1
 description uplink
 port link-type trunk
 port trunk pvid vlan 10
 port trunk allow-pass vlan 10 20 21
 eth-trunk 1
 stp edged-port enable
 stp root-protection
interface Vlanif10
 ip binding vpn-instance CORP
 ip address 10.10.10.1 255.255.255.0
 traffic-filter inbound acl 3001
ip route-static vpn-instance CORP 0.0.0.0 0.0.0.0 10.10.10.254 preference 60
ospf 1 router-id 10.255.0.1
 area 0.0.0.0
  network 10.10.10.0 0.0.0.255
bgp 65001
 router-id 10.255.0.1
 peer 192.0.2.2 as-number 65002
 ipv4-family unicast
  network 10.10.10.0 255.255.255.0
  peer 192.0.2.2 enable
";
    let tree = Tree::from_str(Platform::HuaweiVrp, cfg).expect("parse vrp");
    let lowered = lower_tree(&tree).expect("lower vrp");
    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("huawei-core-01")
    );
    assert!(lowered.neutral.vlans().is_some_and(|m| m.contains_key(&10)));
    assert!(lowered.neutral.vlans().is_some_and(|m| m.contains_key(&22)));
    assert_eq!(
        lowered.neutral.stp().map(|s| s.mode),
        Some(StpMode::RapidPvst)
    );
    assert_eq!(
        lowered.neutral.interfaces["GigabitEthernet0/0/1"].switchport_mode(),
        Some(SwitchportMode::Trunk)
    );
    assert_eq!(
        lowered.neutral.interfaces["GigabitEthernet0/0/1"]
            .bundle_id
            .as_deref(),
        Some("Eth-Trunk1")
    );
    assert_eq!(lowered.neutral.interfaces["Vlanif10"].vrf(), Some("CORP"));
    assert_eq!(
        lowered.neutral.interfaces["Vlanif10"].ingress_ipv4_acl(),
        Some("3001")
    );
    assert_eq!(lowered.neutral.ipv4_acls().unwrap()["3001"].lines.len(), 2);
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["3001"].lines[0].protocol,
        IpProtocol::Tcp
    );
    assert_eq!(lowered.neutral.routing.static_routes.len(), 1);
    assert_eq!(lowered.neutral.routing.ospf_processes.len(), 1);
    assert_eq!(lowered.neutral.routing.bgp_processes.len(), 1);

    let rendered = render_tree(&lowered, Platform::HuaweiVrp, RenderMode::Strict).expect("render");
    let relowered = lower_tree(&rendered.tree).expect("relower");
    assert_eq!(relowered.neutral.vlans(), lowered.neutral.vlans());
    assert_eq!(relowered.neutral.vrfs, lowered.neutral.vrfs);
    assert_eq!(relowered.neutral.interfaces, lowered.neutral.interfaces);
    assert_eq!(relowered.neutral.ipv4_acls(), lowered.neutral.ipv4_acls());
    assert_eq!(
        relowered.neutral.routing.static_routes,
        lowered.neutral.routing.static_routes
    );
    assert_eq!(
        relowered.neutral.routing.ospf_processes,
        lowered.neutral.routing.ospf_processes
    );
    assert_eq!(
        relowered.neutral.routing.bgp_processes,
        lowered.neutral.routing.bgp_processes
    );
}

#[test]
fn bf_8927_hp_comware5_v5_and_v7_l2_l3_routing_acl_roundtrip() {
    let cfg = "\
sysname h3c-dist-01
vlan 10
 name USERS
vlan 20 to 21
stp mode mstp
stp priority 8192
ip vpn-instance PROD
 route-distinguisher 65100:10
 vpn-target 65100:10 both
acl advanced name CORP_ACL
 rule 10 permit tcp source 10.1.0.0 0.0.0.255 destination any destination-port eq 80
 rule 20 deny ip
interface GigabitEthernet1/0/1
 port link-mode bridge
 port link-type access
 port access vlan 10
 port link-aggregation group 1
 stp edged-port
interface Vlan-interface10
 ip binding vpn-instance PROD
 ip address 10.1.10.1 255.255.255.0
 packet-filter ipv4 name CORP_ACL inbound
ip route-static vpn-instance PROD 0.0.0.0 0.0.0.0 10.1.10.254 preference 60
ospf 1 router-id 10.1.0.1
 area 0.0.0.0
  network 10.1.10.0 0.0.0.255
bgp 65100
 router-id 10.1.0.1
 peer 192.0.2.2 as-number 65200
 address-family ipv4 unicast
  network 10.1.10.0 255.255.255.0
  peer 192.0.2.2 enable
";
    let tree = Tree::from_str(Platform::HpComware5, cfg).expect("parse comware");
    let lowered = lower_tree(&tree).expect("lower comware");
    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("h3c-dist-01")
    );
    assert_eq!(
        lowered.neutral.vlans().unwrap()[&10].name.as_deref(),
        Some("USERS")
    );
    assert!(lowered.neutral.vlans().is_some_and(|m| m.contains_key(&21)));
    assert_eq!(
        lowered.neutral.interfaces["GigabitEthernet1/0/1"].access_vlan(),
        Some(10)
    );
    assert_eq!(
        lowered.neutral.interfaces["GigabitEthernet1/0/1"]
            .bundle_id
            .as_deref(),
        Some("Bridge-Aggregation1")
    );
    assert_eq!(
        lowered.neutral.interfaces["Vlan-interface10"].ingress_ipv4_acl(),
        Some("CORP_ACL")
    );
    assert_eq!(
        lowered.neutral.ipv4_acls().unwrap()["CORP_ACL"].lines.len(),
        2
    );
    assert_eq!(lowered.neutral.routing.static_routes.len(), 1);
    assert_eq!(lowered.neutral.routing.ospf_processes.len(), 1);
    assert_eq!(lowered.neutral.routing.bgp_processes.len(), 1);

    let rendered = render_tree(&lowered, Platform::HpComware5, RenderMode::Strict).expect("render");
    let relowered = lower_tree(&rendered.tree).expect("relower");
    assert_eq!(relowered.neutral.vlans(), lowered.neutral.vlans());
    assert_eq!(relowered.neutral.vrfs, lowered.neutral.vrfs);
    assert_eq!(relowered.neutral.interfaces, lowered.neutral.interfaces);
    assert_eq!(relowered.neutral.ipv4_acls(), lowered.neutral.ipv4_acls());
    assert_eq!(
        relowered.neutral.routing.static_routes,
        lowered.neutral.routing.static_routes
    );
    assert_eq!(
        relowered.neutral.routing.ospf_processes,
        lowered.neutral.routing.ospf_processes
    );
    assert_eq!(
        relowered.neutral.routing.bgp_processes,
        lowered.neutral.routing.bgp_processes
    );
}
