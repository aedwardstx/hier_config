//! Round-trip, secret-redaction, and route-policy evaluation tests for
//! OSPF, BGP, prefix-lists, community-lists, AS-path lists, and route-maps
//! across Tier-1 codecs (`CISCO_IOS`, `ARISTA_EOS`, `JUNIPER_JUNOS`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{codec_for_platform, lower_tree, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, AsPathAccessList, AsPathAccessListEntry, CommunityList, CommunityListEntry,
    IpPrefix, PrefixList, PrefixListEntry, REDACTION_PLACEHOLDER, RenderMode, RoutePolicy,
    RoutePolicyAction, RoutePolicyContext, RoutePolicyStatement, evaluate_route_policy,
    format_as_path, format_ospf_area_dotted, matches_as_path_regex, parse_ospf_area,
    prefix_list_matches,
};

fn assert_lossless_roundtrip(platform: Platform, raw: &str) -> hier_config_ir::NeutralDeviceConfig {
    let source = Tree::from_str(platform, raw).expect("parse source");
    let codec = codec_for_platform(platform).expect("codec registered");
    let canonical = codec.canonicalize_tree(&source).expect("canonicalize");
    let lowered = lower_tree(&source).expect("lower");
    let rendered = render_tree(&lowered, platform, RenderMode::Strict).expect("render");
    let diff = canonical
        .config_to_get_to(&rendered.tree)
        .expect("remediation diff");
    let diff_lines = diff.lines(diff.root, false);
    assert!(
        diff_lines.is_empty(),
        "expected empty remediation diff on {platform:?}, got:\n{}",
        diff_lines.join("\n")
    );
    lowered
}

#[test]
fn cisco_ios_ospf_bgp_route_map_lossless_roundtrip_and_password_redaction() {
    let raw = "\
hostname r-ios-edge
vrf definition CUST
 rd 65001:10
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip ospf 1 area 0
interface Gi0/1
 ip address 10.0.12.1 255.255.255.252
 ip ospf cost 25
 no shutdown
ip prefix-list CUST_NETS seq 10 permit 10.10.0.0/16 ge 24 le 24
ip prefix-list CUST_NETS seq 20 deny 0.0.0.0/0 le 32
ip community-list standard GOLD permit 65001:100
ip as-path access-list FROM_65002 permit _65002_
route-map IN_POLICY permit 10
 match ip address prefix-list CUST_NETS
 match community GOLD
 match as-path FROM_65002
 set local-preference 250
 set metric 50
 set ip next-hop 10.0.12.2
 set as-path prepend 65001 65001
 set community 65001:999 additive
route-map OUT_POLICY permit 10
 set community 65001:200
route-map OUT_POLICY deny 20
router ospf 1
 router-id 10.255.0.1
 passive-interface default
 no passive-interface Gi0/1
 passive-interface Lo0
 network 10.0.12.0 0.0.0.3 area 0.0.0.0
 area 1 stub
 area 2 nssa
 redistribute connected
 redistribute static
router bgp 65001
 bgp router-id 10.255.0.1
 neighbor 10.0.12.2 remote-as 65002
 neighbor 10.0.12.2 description Upstream-EOS
 neighbor 10.0.12.2 update-source Lo0
 neighbor 10.0.12.2 ebgp-multihop 2
 neighbor 10.0.12.2 password 0 SuperSecretBgpKey
 neighbor 10.0.12.2 route-map IN_POLICY in
 neighbor 10.0.12.2 route-map OUT_POLICY out
 neighbor 10.0.12.2 next-hop-self
 network 10.255.0.1/32
 redistribute connected route-map OUT_POLICY
 redistribute static
 redistribute ospf 1
 address-family ipv4 vrf CUST
  neighbor 192.0.2.2 remote-as 65100
  neighbor 192.0.2.2 shutdown
";

    let lowered = assert_lossless_roundtrip(Platform::CiscoIos, raw);
    assert_ios_ospf_and_bgp_fields(&lowered);
    assert_password_redacted(&lowered, "SuperSecretBgpKey");
}

fn assert_ios_ospf_and_bgp_fields(lowered: &hier_config_ir::NeutralDeviceConfig) {
    assert_eq!(lowered.neutral.routing.ospf_processes.len(), 1);
    let ospf = &lowered.neutral.routing.ospf_processes[0];
    assert_eq!(ospf.router_id, Some(Ipv4Addr::new(10, 255, 0, 1)));
    assert!(ospf.passive_interface_default);
    assert!(!ospf.is_interface_passive("GigabitEthernet0/1"));
    assert!(ospf.is_interface_passive("Loopback0"));
    assert_eq!(ospf.cost_for_interface("GigabitEthernet0/1"), 25);
    assert_eq!(ospf.interface_areas.get("Loopback0"), Some(&0));
    assert_ios_bgp_fields(lowered);
}

fn assert_ios_bgp_fields(lowered: &hier_config_ir::NeutralDeviceConfig) {
    assert_eq!(lowered.neutral.routing.bgp_processes.len(), 2);
    let bgp = &lowered.neutral.routing.bgp_processes[0];
    assert_eq!(bgp.local_as, 65001);
    let nbr = bgp
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)))
        .expect("neighbor present");
    assert_eq!(nbr.remote_as, Some(65002));
    assert_eq!(nbr.update_source.as_deref(), Some("Loopback0"));
    assert_eq!(nbr.ebgp_multihop, Some(2));
    assert!(nbr.next_hop_self);

    let pw = nbr.password.as_ref().expect("password modeled");
    assert_eq!(pw.reveal(), "SuperSecretBgpKey");
    assert!(!format!("{pw:?}").contains("SuperSecretBgpKey"));
    assert_eq!(format!("{pw}"), REDACTION_PLACEHOLDER);
}

fn assert_password_redacted(lowered: &hier_config_ir::NeutralDeviceConfig, secret: &str) {
    let redacted_json = lowered.to_json(false).expect("json");
    assert!(!redacted_json.contains(secret));
    assert!(redacted_json.contains(REDACTION_PLACEHOLDER));

    let revealed_json = lowered.to_json(true).expect("json with secrets");
    assert!(revealed_json.contains(secret));
}

#[test]
fn arista_eos_ospf_bgp_route_map_lossless_roundtrip_and_password_redaction() {
    let raw = "\
hostname r-eos-core
vrf instance TENANT
interface Loopback0
 ip address 10.255.0.2/32
 ip ospf area 0
interface Et1
 no switchport
 ip address 10.0.12.2/30
 ip ospf cost 15
ip prefix-list PL_IN seq 10 permit 10.20.0.0/16 ge 24 le 28
ip community-list CL_GOLD permit 65002:100
ip as-path access-list AP_65001 permit ^65001_
route-map RM_IN permit 10
 match ip address prefix-list PL_IN
 match community CL_GOLD
 match as-path AP_65001
 set local-preference 180
 set metric 20
 set ip next-hop 10.0.12.1
 set as-path prepend 65002
 set community 65002:500 additive
route-map RM_OUT permit 10
 set community 65002:100
router ospf 1
 router-id 10.255.0.2
 passive-interface default
 no passive-interface Et1
 passive-interface Lo0
 network 10.0.12.0/30 area 0
 area 1 stub
 area 2 nssa
 redistribute connected
 redistribute static
router bgp 65002
 router-id 10.255.0.2
 neighbor 10.0.12.1 remote-as 65001
 neighbor 10.0.12.1 description IOS-Peer
 neighbor 10.0.12.1 update-source Lo0
 neighbor 10.0.12.1 ebgp-multihop 2
 neighbor 10.0.12.1 password 0 EosSecretKey
 neighbor 10.0.12.1 route-map RM_IN in
 neighbor 10.0.12.1 route-map RM_OUT out
 neighbor 10.0.12.1 next-hop-self
 network 10.255.0.2/32
 redistribute connected route-map RM_OUT
 redistribute static
 redistribute ospf
 vrf TENANT
  neighbor 192.0.2.10 remote-as 65200
  neighbor 192.0.2.10 shutdown
";

    let lowered = assert_lossless_roundtrip(Platform::AristaEos, raw);
    assert_eq!(lowered.neutral.routing.ospf_processes.len(), 1);
    assert_eq!(lowered.neutral.routing.bgp_processes.len(), 2);
    assert_eq!(lowered.neutral.policy.prefix_lists.len(), 1);
    assert_eq!(lowered.neutral.policy.route_policies.len(), 2);

    let json = lowered.to_json(false).expect("json");
    assert!(!json.contains("EosSecretKey"));
    assert!(json.contains(REDACTION_PLACEHOLDER));
}

#[test]
fn juniper_junos_ospf_bgp_policy_lossless_roundtrip_and_password_redaction() {
    let raw = "\
set system host-name r-junos-border
set interfaces ge-0/0/0 unit 0 family inet address 10.0.23.2/30
set interfaces lo0 unit 0 family inet address 10.255.0.3/32
set routing-options router-id 10.255.0.3
set routing-options autonomous-system 65003
set policy-options prefix-list PL_TRANSIT 10.30.0.0/24
set policy-options community COMM_BLUE members 65003:100
set policy-options as-path AP_TRANSIT \"_65002_\"
set policy-options policy-statement POL_IN term t1 from prefix-list PL_TRANSIT
set policy-options policy-statement POL_IN term t1 from community COMM_BLUE
set policy-options policy-statement POL_IN term t1 from as-path AP_TRANSIT
set policy-options policy-statement POL_IN term t1 then local-preference 220
set policy-options policy-statement POL_IN term t1 then metric 30
set policy-options policy-statement POL_IN term t1 then next-hop 10.0.23.1
set policy-options policy-statement POL_IN term t1 then as-path-prepend \"65003 65003\"
set policy-options policy-statement POL_IN term t1 then community add 65003:777
set policy-options policy-statement POL_IN term t1 then accept
set policy-options policy-statement POL_IN term t2 then reject
set protocols ospf area 0.0.0.0 interface ge-0/0/0.0 metric 20
set protocols ospf area 0.0.0.0 interface lo0.0 passive
set protocols ospf area 0.0.0.1 stub
set protocols ospf area 0.0.0.2 nssa
set protocols bgp group EBGP type external
set protocols bgp group EBGP neighbor 10.0.23.1 description \"Core EOS\"
set protocols bgp group EBGP neighbor 10.0.23.1 peer-as 65002
set protocols bgp group EBGP neighbor 10.0.23.1 local-address 10.0.23.2
set protocols bgp group EBGP neighbor 10.0.23.1 multihop ttl 2
set protocols bgp group EBGP neighbor 10.0.23.1 import POL_IN
set protocols bgp group EBGP neighbor 10.0.23.1 authentication-key JunosAuthKey99
";

    let lowered = assert_lossless_roundtrip(Platform::JuniperJunos, raw);
    assert_eq!(lowered.neutral.routing.ospf_processes.len(), 1);
    assert_eq!(lowered.neutral.routing.bgp_processes.len(), 1);
    assert_eq!(lowered.neutral.routing.bgp_processes[0].local_as, 65003);

    let json = lowered.to_json(false).expect("json");
    assert!(!json.contains("JunosAuthKey99"));
    assert!(json.contains(REDACTION_PLACEHOLDER));
}

#[test]
fn routing_matchers_prefix_and_as_path_semantics() {
    assert_eq!(parse_ospf_area("0"), Some(0));
    assert_eq!(parse_ospf_area("0.0.0.1"), Some(1));
    assert_eq!(format_ospf_area_dotted(0), "0.0.0.0");
    assert_eq!(format_ospf_area_dotted(1), "0.0.0.1");
    assert_eq!(format_as_path(&[65001, 65002]), "65001 65002");

    assert!(matches_as_path_regex("^$", &[]));
    assert!(matches_as_path_regex("_65002_", &[65001, 65002, 65003]));
    assert!(!matches_as_path_regex("^65002_", &[65001, 65002]));

    let pl = sample_prefix_list();
    assert!(!prefix_list_matches(
        &pl,
        "10.0.0.0/24".parse().expect("denied")
    ));
    assert!(prefix_list_matches(
        &pl,
        "10.0.1.0/24".parse().expect("permitted")
    ));
    assert!(!prefix_list_matches(
        &pl,
        "10.0.1.0/30".parse().expect("too long")
    ));
    assert!(!prefix_list_matches(
        &pl,
        "192.168.1.0/24".parse().expect("outside")
    ));
}

fn sample_prefix_list() -> PrefixList {
    PrefixList {
        name: "PL".to_string(),
        entries: vec![
            PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Deny,
                prefix: "10.0.0.0/24".parse::<IpPrefix>().expect("p"),
                min_prefix_len: None,
                max_prefix_len: None,
            },
            PrefixListEntry {
                sequence: Some(20),
                action: AclAction::Permit,
                prefix: "10.0.0.0/16".parse::<IpPrefix>().expect("p"),
                min_prefix_len: Some(24),
                max_prefix_len: Some(28),
            },
        ],
    }
}

#[test]
fn route_policy_evaluation_mutates_attributes_on_match() {
    let pl = sample_prefix_list();
    let cl = CommunityList {
        name: "CL".to_string(),
        expanded: false,
        entries: vec![CommunityListEntry {
            action: AclAction::Permit,
            communities: vec!["65001:100".to_string()],
        }],
    };
    let ap = AsPathAccessList {
        name: "AP".to_string(),
        entries: vec![AsPathAccessListEntry {
            action: AclAction::Permit,
            regex: "_65002_".to_string(),
        }],
    };
    let policy = RoutePolicy {
        name: "POL".to_string(),
        statements: vec![RoutePolicyStatement {
            name: Some("s1".to_string()),
            sequence: Some(10),
            action: RoutePolicyAction::Permit,
            match_prefix_lists: vec!["PL".to_string()],
            match_acls: Vec::new(),
            match_communities: vec!["CL".to_string()],
            match_as_path_lists: vec!["AP".to_string()],
            match_as_path_regex: Some("_65002_".to_string()),
            set_local_preference: Some(300),
            set_metric: Some(42),
            set_next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            set_as_path_prepend: vec![65001],
            set_communities: vec!["65001:900".to_string()],
            add_communities: vec!["65001:901".to_string()],
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    };

    let mut ctx = RoutePolicyContext {
        prefix: "10.0.5.0/24".parse().expect("p"),
        local_preference: 100,
        metric: 0,
        as_path: vec![65002],
        communities: BTreeSet::from(["65001:100".to_string()]),
        next_hop: None,
        origin: None,
        tag: None,
        color: None,
        color2: None,
        satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
        source_vrf: None,
        next_hop_self: false,
        protocol: None,
        weight: None,
        source_protocol: None,
        is_external_route: false,
    };
    let ok = evaluate_route_policy(
        &policy,
        &mut ctx,
        &std::collections::BTreeMap::from([("PL".to_string(), pl)]),
        &std::collections::BTreeMap::from([("CL".to_string(), cl)]),
        &std::collections::BTreeMap::from([("AP".to_string(), ap)]),
    );
    assert!(ok);
    assert_eq!(ctx.local_preference, 300);
    assert_eq!(ctx.metric, 42);
    assert_eq!(ctx.as_path, vec![65001, 65002]);
    assert!(ctx.communities.contains("65001:900"));
    assert!(ctx.communities.contains("65001:901"));
    assert!(!ctx.communities.contains("65001:100"));
}

#[test]
fn cisco_ios_bgp_peer_group_and_address_family_roundtrip() {
    let cfg = "\
hostname as1border1
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet0/0
 ip address 203.0.113.1 255.255.255.192
interface GigabitEthernet1/0
 ip address 198.51.100.1 255.255.255.252
router ospf 1
 router-id 192.0.2.1
 redistribute connected subnets
 passive-interface Loopback0
 network 192.0.2.0 0.0.0.255 area 1
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor as1 peer-group
 neighbor as1 remote-as 65001
 neighbor as2 peer-group
 neighbor as2 remote-as 65002
 neighbor 192.0.2.10 peer-group as1
 neighbor 192.0.2.10 update-source Loopback0
 neighbor 198.51.100.2 peer-group as2
 address-family ipv4
  network 203.0.113.0 mask 255.255.255.192
  aggregate-address 203.0.113.0 255.255.255.128 summary-only
  neighbor as1 send-community
  neighbor as1 route-reflector-client
  neighbor as1 next-hop-self
  neighbor as2 send-community
  neighbor as2 route-map as2_to_as1 in
  neighbor as2 route-map as1_to_as2 out
  neighbor 192.0.2.10 activate
  neighbor 198.51.100.2 activate
  maximum-paths eibgp 5
 exit-address-family
ip community-list expanded as2_community permit _2:
access-list 101 permit ip host 203.0.113.0 host 255.255.255.192
route-map as1_to_as2 permit 1
 match ip address 101
 set metric 50
 set community 1:2 additive
route-map as2_to_as1 permit 100
 match community as2_community
 set local-preference 350
";

    let tree = hier_config_core::config_from_text(Platform::CiscoIos, cfg).expect("parse ios");
    let lowered = lower_tree(&tree).expect("lower ios");

    assert!(lowered.neutral.routing.ospf_processes[0].redistribute_connected);
    let bgp = &lowered.neutral.routing.bgp_processes[0];
    assert_eq!(bgp.peer_groups.len(), 2);
    assert_eq!(bgp.maximum_paths_eibgp, Some(5));
    assert_eq!(bgp.aggregates.len(), 1);
    assert!(bgp.aggregates[0].summary_only);

    let ibgp_nbr = bgp
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        .expect("ibgp neighbor");
    assert_eq!(ibgp_nbr.peer_group.as_deref(), Some("as1"));
    assert_eq!(ibgp_nbr.remote_as, Some(65001));
    assert_eq!(ibgp_nbr.update_source.as_deref(), Some("Loopback0"));
    assert!(ibgp_nbr.route_reflector_client && ibgp_nbr.next_hop_self && ibgp_nbr.send_community);
    assert_eq!(ibgp_nbr.activated, Some(true));

    let ebgp_nbr = bgp
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
        .expect("ebgp neighbor");
    assert_eq!(ebgp_nbr.remote_as, Some(65002));
    assert_eq!(ebgp_nbr.import_policy.as_deref(), Some("as2_to_as1"));
    assert_eq!(ebgp_nbr.export_policy.as_deref(), Some("as1_to_as2"));

    // Lossless round-trip: re-lowering rendered output yields the exact same NeutralConfig.
    let rendered = render_tree(&lowered, Platform::CiscoIos, RenderMode::Strict).expect("render");
    let relowered = lower_tree(&rendered.tree).expect("relower");
    assert_eq!(lowered.neutral, relowered.neutral);
}

#[test]
fn cisco_ios_expanded_community_and_acl_route_map_matching() {
    use hier_config_ir::{acl_matches_route_prefix, evaluate_route_policy_with_acls};

    let cfg = "\
hostname r1
ip community-list expanded as2_community permit _2:
access-list 101 permit ip host 203.0.113.0 host 255.255.255.192
route-map as1_to_as2 permit 1
 match ip address 101
 set metric 50
 set community 1:2 additive
";
    let tree = hier_config_core::config_from_text(Platform::CiscoIos, cfg).expect("parse ios");
    let lowered = lower_tree(&tree).expect("lower ios");

    let cl = lowered
        .neutral
        .policy
        .community_lists
        .get("as2_community")
        .expect("expanded cl");
    assert!(cl.expanded);
    assert!(cl.matches(&BTreeSet::from(["2:1".to_string()])));
    assert!(cl.matches(&BTreeSet::from(["1:2".to_string(), "2:3".to_string()])));
    assert!(!cl.matches(&BTreeSet::from(["1:2".to_string()])));
    assert!(!cl.matches(&BTreeSet::from(["12:1".to_string()])));

    let acl_101 = lowered
        .neutral
        .ipv4_acls()
        .and_then(|m| m.get("101"))
        .expect("acl 101");
    assert!(acl_matches_route_prefix(
        acl_101,
        "203.0.113.0/26".parse().expect("p")
    ));
    assert!(!acl_matches_route_prefix(
        acl_101,
        "203.0.113.0/27".parse().expect("p")
    ));
    assert!(!acl_matches_route_prefix(
        acl_101,
        "203.0.113.64/26".parse().expect("p")
    ));

    let rm_out = lowered
        .neutral
        .policy
        .route_policies
        .get("as1_to_as2")
        .expect("rm out");
    let mut ctx = RoutePolicyContext {
        prefix: "203.0.113.0/26".parse().expect("p"),
        local_preference: 100,
        metric: 0,
        as_path: Vec::new(),
        communities: BTreeSet::new(),
        next_hop: None,
        origin: None,
        tag: None,
        color: None,
        color2: None,
        satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
        source_vrf: None,
        next_hop_self: false,
        protocol: None,
        weight: None,
        source_protocol: None,
        is_external_route: false,
    };
    assert!(evaluate_route_policy_with_acls(
        rm_out,
        &mut ctx,
        &lowered.neutral.policy.prefix_lists,
        &lowered.neutral.policy.community_lists,
        &lowered.neutral.policy.as_path_lists,
        lowered.neutral.ipv4_acls_or_empty(),
    ));
    assert_eq!(ctx.metric, 50);
    assert!(ctx.communities.contains("1:2"));
}

#[test]
fn arista_eos_and_junos_bgp_peer_group_inheritance_roundtrip() {
    let eos_cfg = "\
hostname eos-rr
router bgp 65002
 router-id 192.0.2.2
 neighbor IBGP peer group
 neighbor IBGP remote-as 65002
 neighbor IBGP update-source Loopback0
 neighbor IBGP route-reflector-client
 neighbor IBGP send-community
 neighbor 192.0.2.10 peer group IBGP
";
    let eos_tree =
        hier_config_core::config_from_text(Platform::AristaEos, eos_cfg).expect("parse eos");
    let eos_lowered = lower_tree(&eos_tree).expect("lower eos");
    let eos_nbr = eos_lowered.neutral.routing.bgp_processes[0]
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)))
        .expect("eos nbr");
    assert_eq!(eos_nbr.remote_as, Some(65002));
    assert_eq!(eos_nbr.update_source.as_deref(), Some("Loopback0"));
    assert!(eos_nbr.route_reflector_client);
    assert!(eos_nbr.send_community);
    let eos_rendered =
        render_tree(&eos_lowered, Platform::AristaEos, RenderMode::Strict).expect("render eos");
    let eos_relowered = lower_tree(&eos_rendered.tree).expect("relower eos");
    assert_eq!(eos_lowered.neutral, eos_relowered.neutral);

    let junos_cfg = "\
set system host-name junos-rr
set routing-options router-id 198.51.100.3
set routing-options autonomous-system 65003
set protocols bgp group RR-CLIENTS type internal
set protocols bgp group RR-CLIENTS peer-as 65003
set protocols bgp group RR-CLIENTS cluster 198.51.100.3
set protocols bgp group RR-CLIENTS neighbor 198.51.100.10
";
    let junos_tree =
        hier_config_core::config_from_text(Platform::JuniperJunos, junos_cfg).expect("parse junos");
    let junos_lowered = lower_tree(&junos_tree).expect("lower junos");
    let junos_nbr = junos_lowered.neutral.routing.bgp_processes[0]
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))
        .expect("junos nbr");
    assert_eq!(junos_nbr.remote_as, Some(65003));
    assert!(junos_nbr.route_reflector_client);
}

#[test]
fn ios_and_eos_full_peer_group_attributes_and_overrides_roundtrip() {
    let ios_cfg = "\
hostname ios-pg
router bgp 65100
 bgp router-id 192.0.2.1
 neighbor FULL peer-group
 neighbor FULL description full peer group
 neighbor FULL remote-as 65200
 neighbor FULL update-source Loopback0
 neighbor FULL ebgp-multihop 5
 neighbor FULL password 0 secretpw
 neighbor FULL route-map RM_IN in
 neighbor FULL route-map RM_OUT out
 neighbor FULL next-hop-self
 neighbor FULL route-reflector-client
 neighbor FULL send-community
 neighbor FULL shutdown
 neighbor 198.51.100.2 peer-group FULL
 neighbor 198.51.100.2 description override desc
 neighbor 198.51.100.2 update-source GigabitEthernet0/0
 neighbor 198.51.100.2 ebgp-multihop 10
 neighbor 198.51.100.2 password 7 012345
 neighbor 198.51.100.2 route-map RM_IN2 in
 neighbor 198.51.100.2 route-map RM_OUT2 out
 neighbor 198.51.100.2 activate
 maximum-paths 4
 aggregate-address 203.0.113.0 255.255.255.0
";
    let ios_tree = hier_config_core::config_from_text(Platform::CiscoIos, ios_cfg).expect("ios");
    let ios_low = lower_tree(&ios_tree).expect("lower ios");
    let ios_redacted = ios_low.to_json(false).expect("ios redacted json");
    assert!(!ios_redacted.contains("secretpw"));
    assert!(!ios_redacted.contains("012345"));
    assert!(ios_redacted.contains(REDACTION_PLACEHOLDER));
    let ios_revealed = ios_low.to_json(true).expect("ios revealed json");
    assert!(ios_revealed.contains("secretpw"));
    assert!(ios_revealed.contains("012345"));
    let ios_ren = render_tree(&ios_low, Platform::CiscoIos, RenderMode::Strict).expect("ren ios");
    let ios_re = lower_tree(&ios_ren.tree).expect("re ios");
    assert_eq!(ios_low.neutral, ios_re.neutral);

    let eos_cfg = "\
hostname eos-pg
router bgp 65100
 router-id 192.0.2.1
 neighbor FULL peer group
 neighbor FULL description full eos group
 neighbor FULL remote-as 65200
 neighbor FULL update-source Loopback0
 neighbor FULL ebgp-multihop 5
 neighbor FULL password 0 secretpw
 neighbor FULL route-map RM_IN in
 neighbor FULL route-map RM_OUT out
 neighbor FULL next-hop-self
 neighbor FULL route-reflector-client
 neighbor FULL send-community
 neighbor FULL shutdown
 neighbor 198.51.100.2 peer group FULL
 neighbor 198.51.100.2 description override desc
 neighbor 198.51.100.2 update-source Ethernet1
 neighbor 198.51.100.2 ebgp-multihop 10
 neighbor 198.51.100.2 password 7 012345
 neighbor 198.51.100.2 route-map RM_IN2 in
 neighbor 198.51.100.2 route-map RM_OUT2 out
 neighbor 198.51.100.2 activate
";
    let eos_tree = hier_config_core::config_from_text(Platform::AristaEos, eos_cfg).expect("eos");
    let eos_low = lower_tree(&eos_tree).expect("lower eos");
    let eos_redacted = eos_low.to_json(false).expect("eos redacted json");
    assert!(!eos_redacted.contains("secretpw"));
    assert!(!eos_redacted.contains("012345"));
    assert!(eos_redacted.contains(REDACTION_PLACEHOLDER));
    let eos_revealed = eos_low.to_json(true).expect("eos revealed json");
    assert!(eos_revealed.contains("secretpw"));
    assert!(eos_revealed.contains("012345"));
    let eos_ren = render_tree(&eos_low, Platform::AristaEos, RenderMode::Strict).expect("ren eos");
    let eos_re = lower_tree(&eos_ren.tree).expect("re eos");
    assert_eq!(eos_low.neutral, eos_re.neutral);
}

#[test]
#[allow(clippy::too_many_lines)]
fn cisco_ios_and_arista_eos_advanced_bgp_routemap_and_track_roundtrip() {
    let ios_cfg = "\
hostname ios-adv
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.252
 no shutdown
track 1 interface GigabitEthernet0/0 line-protocol
track 2 ip route 198.51.100.0 255.255.255.0 reachability
track 3 ip sla 10 reachability
ip route 203.0.113.0 255.255.255.0 192.0.2.2 10 tag 42 track 1
ip community-list standard DEL_COMM permit 65001:999
route-map SUB_RM permit 10
 set origin igp
 set tag 777
route-map MAIN_RM permit 10
 set comm-list DEL_COMM delete
 call SUB_RM
 continue 30
route-map MAIN_RM deny 20
route-map MAIN_RM permit 30
 set local-preference 250
router bgp 65001
 bgp router-id 192.0.2.1
 bgp confederation identifier 64510
 bgp confederation peers 65002 65003
 bgp listen range 198.51.100.0/24 peer-group DYN
 bgp bestpath as-path multipath-relax
 neighbor DYN peer-group
 neighbor DYN remote-as 65002
 neighbor DYN default-originate route-map MAIN_RM
 neighbor DYN additional-paths send receive
 neighbor DYN local-as 65099 no-prepend replace-as
 neighbor DYN allowas-in 2
 neighbor DYN remove-private-as
 neighbor DYN weight 500
 neighbor DYN distribute-list 10 in
 neighbor DYN distribute-list 20 out
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 default-originate
 neighbor 192.0.2.2 additional-paths send
 neighbor 192.0.2.2 local-as 65088 replace-as
 neighbor 192.0.2.2 allowas-in 1
 neighbor 192.0.2.2 remove-private-as
 neighbor 192.0.2.2 weight 400
 neighbor 192.0.2.2 distribute-list 11 in
 neighbor 192.0.2.2 distribute-list 21 out
";
    let ios_low = assert_lossless_roundtrip(Platform::CiscoIos, ios_cfg);
    let ios_bgp = &ios_low.neutral.routing.bgp_processes[0];
    assert_eq!(ios_bgp.confederation_id, Some(64510));
    assert_eq!(ios_bgp.confederation_peers, vec![65002, 65003]);
    assert_eq!(ios_bgp.dynamic_peer_ranges.len(), 1);
    assert!(ios_bgp.multipath_relax);
    assert_eq!(ios_low.neutral.routing.track_objects.len(), 3);
    assert_eq!(ios_low.neutral.routing.static_routes[0].track_id, Some(1));

    let eos_cfg = "\
hostname eos-adv
interface Ethernet1
 no switchport
 ip address 192.0.2.1/30
track 1 interface Ethernet1 line-protocol
track 2 ip route 198.51.100.0/24 reachability
track 3 ip sla 5 reachability
ip route 203.0.113.0/24 192.0.2.2 10 tag 55 track 1
route-map SUB_EOS permit 10
 set origin incomplete
 set tag 99
route-map MAIN_EOS permit 10
 set community community-list DEL_C delete
 sub-route-map SUB_EOS
 continue 30
route-map MAIN_EOS permit 30
 set local-preference 300
router bgp 65001
 router-id 192.0.2.1
 bgp confederation identifier 64510
 bgp confederation peers 65002
 bgp listen range 198.51.100.0/24 peer-group DYN
 bgp bestpath as-path multipath-relax
 maximum-paths 4
 aggregate-address 203.0.113.0/24 summary-only
 neighbor DYN peer group
 neighbor DYN remote-as 65002
 neighbor DYN default-originate route-map MAIN_EOS
 neighbor DYN additional-paths send receive
 neighbor DYN local-as 65099 no-prepend replace-as
 neighbor DYN allowas-in 2
 neighbor DYN remove-private-as
 neighbor DYN weight 500
 neighbor DYN distribute-list 10 in
 neighbor DYN distribute-list 20 out
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 default-originate
 neighbor 192.0.2.2 additional-paths receive
 neighbor 192.0.2.2 local-as 65088 no-prepend
 neighbor 192.0.2.2 allowas-in 1
 neighbor 192.0.2.2 remove-private-as
 neighbor 192.0.2.2 weight 400
";
    let eos_low = assert_lossless_roundtrip(Platform::AristaEos, eos_cfg);
    assert_eq!(
        eos_low.neutral.routing.bgp_processes[0].confederation_id,
        Some(64510)
    );
    assert_eq!(
        eos_low.neutral.routing.bgp_processes[0].maximum_paths,
        Some(4)
    );
    assert_eq!(eos_low.neutral.routing.track_objects.len(), 3);
    assert_eq!(eos_low.neutral.routing.static_routes[0].track_id, Some(1));
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn cisco_xr_rpl_cisco_nxos_and_junos_advanced_bgp_roundtrip() {
    let xr_cfg = "\
hostname xr-edge
prefix-set CUST_SET
 203.0.113.0/24 ge 24 le 28
 end-set
route-policy SUB_RPL
 set origin egp
 set tag 88
 pass
 end-policy
route-policy MAIN_RPL
 if destination in CUST_SET and not community matches-any BAD_C and as-path length ge 1 and as-path length le 5 and as-path passes-through '65002' and not as-path passes-through '65099' then
  set local-preference 220
  set med 15
  set next-hop 192.0.2.2
  prepend as-path 65001
  set community (65001:100) additive
  delete community in DEL_C
  apply SUB_RPL
  pass
 endif
 end-policy
router bgp 65001
 bgp router-id 192.0.2.1
 bgp confederation identifier 64510
 bgp confederation peers
  65002
 bgp bestpath as-path multipath-relax
 address-family ipv4 unicast
  maximum-paths ebgp 4
  network 203.0.113.0/24
  redistribute connected
  redistribute static
 neighbor 192.0.2.2
  remote-as 65002
  description Peer-XR
  update-source Loopback0
  ebgp-multihop 2
  local-as 65099 no-prepend replace-as
  address-family ipv4 unicast
   route-policy MAIN_RPL in
   route-policy SUB_RPL out
   next-hop-self
   route-reflector-client
   default-originate route-policy SUB_RPL
   allowas-in 2
   remove-private-as
   weight 300
track 10
 type line-protocol state interface GigabitEthernet0/0/0/0
track 20
 type route reachability 198.51.100.0/24
";
    let xr_tree = hier_config_core::config_from_text(Platform::CiscoXr, xr_cfg).expect("parse xr");
    let xr_low = lower_tree(&xr_tree).expect("lower xr");
    assert_eq!(
        xr_low.neutral.routing.bgp_processes[0].confederation_id,
        Some(64510)
    );
    assert_eq!(xr_low.neutral.routing.track_objects.len(), 2);
    let xr_ren = render_tree(&xr_low, Platform::CiscoXr, RenderMode::Strict).expect("render xr");
    let xr_re = lower_tree(&xr_ren.tree).expect("relower xr");
    assert_eq!(xr_low.neutral, xr_re.neutral);

    let nxos_cfg = "\
hostname nx-edge
track 1 interface Ethernet1/1 line-protocol
track 2 ip route 198.51.100.0/24 reachability
track 3 ip sla 7 reachability
ip route 203.0.113.0/24 192.0.2.2 10 tag 12 track 1
route-map NX_RM permit 10
 set local-preference 210
 set metric 25
 set comm-list DEL_C delete
 set origin igp
 set tag 44
 continue 20
route-map NX_RM permit 20
router bgp 65002
 router-id 192.0.2.2
 confederation identifier 64510
 confederation peers 65001
 bestpath as-path multipath-relax
 address-family ipv4 unicast
  maximum-paths 4
  network 203.0.113.0/24
  redistribute direct
  redistribute static
 neighbor 192.0.2.1
  remote-as 65001
  description Peer-NX
  update-source loopback0
  ebgp-multihop 2
  local-as 65099 no-prepend replace-as
  remove-private-as
  address-family ipv4 unicast
   route-map NX_RM in
   next-hop-self
   route-reflector-client
   send-community
   default-originate route-map NX_RM
   allowas-in 1
   weight 200
";
    let nx_tree =
        hier_config_core::config_from_text(Platform::CiscoNxos, nxos_cfg).expect("parse nxos");
    let nx_low = lower_tree(&nx_tree).expect("lower nxos");
    assert_eq!(
        nx_low.neutral.routing.bgp_processes[0].confederation_id,
        Some(64510)
    );
    assert_eq!(nx_low.neutral.routing.track_objects.len(), 3);
    assert_eq!(nx_low.neutral.routing.static_routes[0].track_id, Some(1));
    let nx_ren =
        render_tree(&nx_low, Platform::CiscoNxos, RenderMode::Strict).expect("render nxos");
    let nx_re = lower_tree(&nx_ren.tree).expect("relower nxos");
    assert_eq!(nx_low.neutral, nx_re.neutral);

    let junos_cfg = "\
set system host-name junos-adv
set routing-options router-id 192.0.2.3
set routing-options autonomous-system 65003
set routing-options confederation 64510
set routing-options confederation members 65001
set policy-options policy-statement P1 term t1 then community delete 65001:999
set policy-options policy-statement P1 term t1 then origin igp
set policy-options policy-statement P1 term t1 then tag 33
set policy-options policy-statement P1 term t1 then next term
set policy-options policy-statement P1 term t2 from policy P2
set policy-options policy-statement P1 term t2 then accept
set policy-options policy-statement P2 term t1 then accept
set protocols bgp group EBGP type external
set protocols bgp group EBGP allow 198.51.100.0/24
set protocols bgp group EBGP multipath multiple-as
set protocols bgp group EBGP family inet unicast add-path receive
set protocols bgp group EBGP family inet unicast add-path send
set protocols bgp group EBGP export P1
set protocols bgp group EBGP export P2
set protocols bgp group EBGP neighbor 192.0.2.4 peer-as 65004
set protocols bgp group EBGP neighbor 192.0.2.4 local-as 65088
set protocols bgp group EBGP neighbor 192.0.2.4 remove-private
";
    let j_tree =
        hier_config_core::config_from_text(Platform::JuniperJunos, junos_cfg).expect("parse junos");
    let j_low = lower_tree(&j_tree).expect("lower junos");
    let j_bgp = &j_low.neutral.routing.bgp_processes[0];
    assert_eq!(j_bgp.confederation_id, Some(64510));
    assert_eq!(j_bgp.confederation_peers, vec![65001]);
    assert!(j_bgp.multipath_relax);
    assert_eq!(j_bgp.dynamic_peer_ranges.len(), 1);
    let j_nbr = j_bgp
        .neighbors
        .get(&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4)))
        .expect("junos nbr");
    assert_eq!(
        j_nbr.export_policy_chain,
        vec!["P1".to_string(), "P2".to_string()]
    );
    assert_eq!(j_nbr.local_as, Some(65088));
    assert!(j_nbr.remove_private_as);
    assert!(j_nbr.add_path_send && j_nbr.add_path_receive);

    // Round-trip Junos advanced BGP & policy statements through render -> re-lower!
    let j_ren =
        render_tree(&j_low, Platform::JuniperJunos, RenderMode::Strict).expect("render junos");
    let j_re = lower_tree(&j_ren.tree).expect("relower junos");
    assert_eq!(
        j_re.neutral.routing.bgp_processes[0].confederation_id,
        Some(64510)
    );
    assert_eq!(
        j_re.neutral.routing.bgp_processes[0].confederation_peers,
        vec![65001]
    );
    assert_eq!(j_re.neutral.policy.route_policies.len(), 2);
}

#[test]
#[allow(clippy::too_many_lines)]
fn codec_edge_cases_origins_continue_addpath_tracks_and_rpl_branches() {
    // IOS edge cases: hierarchical prefix-list, continue without seq, origins egp/incomplete,
    // allowas-in default, additional-paths variants, ipv6 tracked static route, classful network.
    let ios_edge = "\
hostname ios-edge
ip prefix-list H_PL
 permit 203.0.113.0/24
route-map RM_EDGE permit 10
 set origin egp
 continue
route-map RM_EDGE permit 20
 set origin incomplete
ipv6 route 2001:db8::/32 2001:db8::1 10 tag 5 track 1
router bgp 65001
 router-id 192.0.2.1
 no bgp bestpath as-path multipath-relax
 network 10.0.0.0
 network 172.16.0.0
 network 192.0.2.0
 neighbor PG_A peer-group
 neighbor PG_A additional-paths send
 neighbor PG_A allowas-in
 neighbor PG_B peer-group
 neighbor PG_B additional-paths receive
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 additional-paths receive
 neighbor 192.0.2.3 remote-as 65003
 neighbor 192.0.2.3 additional-paths send receive
 neighbor 192.0.2.3 default-originate route-map RM_EDGE
 neighbor 192.0.2.3 allowas-in
";
    let ios_tree = hier_config_core::config_from_text(Platform::CiscoIos, ios_edge).expect("ios");
    let ios_low = lower_tree(&ios_tree).expect("lower ios");
    let ios_ren = render_tree(&ios_low, Platform::CiscoIos, RenderMode::Strict).expect("render");
    let ios_re = lower_tree(&ios_ren.tree).expect("relower");
    assert_eq!(ios_low.neutral, ios_re.neutral);

    // EOS edge cases: origins igp/egp, continue without seq, allowas-in default, add-path variants,
    // no multipath-relax, ipv6 tracked static, network with mask.
    let eos_edge = "\
hostname eos-edge
route-map EOS_EDGE permit 10
 set origin igp
 continue
route-map EOS_EDGE permit 20
 set origin egp
ipv6 route 2001:db8::/32 2001:db8::1 10 tag 5 track 1
router bgp 65001
 router-id 192.0.2.1
 no bgp bestpath as-path multipath-relax
 network 203.0.113.0 mask 255.255.255.0
 neighbor PG_A peer group
 neighbor PG_A additional-paths send
 neighbor PG_A allowas-in
 neighbor PG_B peer group
 neighbor PG_B additional-paths receive
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 additional-paths send
 neighbor 192.0.2.3 remote-as 65003
 neighbor 192.0.2.3 additional-paths send receive
 neighbor 192.0.2.3 default-originate route-map EOS_EDGE
 neighbor 192.0.2.3 allowas-in
 neighbor 192.0.2.3 distribute-list 10 in
 neighbor 192.0.2.3 distribute-list 20 out
";
    let eos_tree = hier_config_core::config_from_text(Platform::AristaEos, eos_edge).expect("eos");
    let eos_low = lower_tree(&eos_tree).expect("lower eos");
    let eos_ren = render_tree(&eos_low, Platform::AristaEos, RenderMode::Strict).expect("render");
    let eos_re = lower_tree(&eos_ren.tree).expect("relower");
    assert_eq!(eos_low.neutral, eos_re.neutral);

    // XR RPL branches: elseif, else, drop, not destination in, set community non-additive,
    // origin igp/incomplete, shutdown neighbor, IP SLA track emission.
    let xr_edge = "\
hostname xr-edge2
route-policy EDGE_RPL
 if not destination in BAD_SET then
  set community (65001:100)
  set origin igp
  pass
 elseif community matches-any WARN_C then
  set origin incomplete
  done
 else
  drop
 endif
 end-policy
router bgp 65001
 neighbor 192.0.2.2
  remote-as 65002
  shutdown
  address-family ipv4 unicast
   default-originate
   allowas-in
";
    let xr_tree = hier_config_core::config_from_text(Platform::CiscoXr, xr_edge).expect("xr");
    let mut xr_low = lower_tree(&xr_tree).expect("lower xr");
    xr_low.neutral.routing.track_objects.insert(
        99,
        hier_config_ir::TrackObject::new(
            99,
            hier_config_ir::TrackKind::IpSlaReachability {
                sla_id: 7,
                target: None,
            },
        ),
    );
    let xr_ren = render_tree(&xr_low, Platform::CiscoXr, RenderMode::Strict).expect("render xr");
    assert_ne!(xr_ren.tree.lines(xr_ren.tree.root, false).len(), 0);

    // NX-OS edge cases: deny route-map, match prefix-list, continue without seq, origins egp/incomplete,
    // shutdown neighbor, default-originate without rm, allowas-in default.
    let nx_edge = "\
hostname nx-edge2
route-map NX_EDGE permit 10
 match ip address prefix-list PL1
 set origin egp
 continue
route-map NX_EDGE deny 20
 set origin incomplete
router bgp 65001
 neighbor 192.0.2.2
  remote-as 65002
  shutdown
  address-family ipv4 unicast
   route-map NX_EDGE out
   default-originate
   allowas-in
";
    let nx_tree = hier_config_core::config_from_text(Platform::CiscoNxos, nx_edge).expect("nx");
    let nx_low = lower_tree(&nx_tree).expect("lower nx");
    let nx_ren = render_tree(&nx_low, Platform::CiscoNxos, RenderMode::Strict).expect("render nx");
    let nx_re = lower_tree(&nx_ren.tree).expect("relower nx");
    assert_eq!(nx_low.neutral, nx_re.neutral);
}

#[test]
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn route_policy_continue_delete_community_origin_tag_call_and_chain_semantics() {
    use hier_config_ir::{
        BgpOrigin, evaluate_policy_chain, evaluate_route_policy_full, is_private_as,
    };
    use std::collections::BTreeMap;

    assert!(is_private_as(64512));
    assert!(is_private_as(65534));
    assert!(is_private_as(4_200_000_000));
    assert!(!is_private_as(64511));
    assert!(!is_private_as(65535));

    let cl_del = CommunityList {
        name: "DEL_ME".to_string(),
        expanded: false,
        entries: vec![CommunityListEntry {
            action: AclAction::Permit,
            communities: vec!["65001:999".to_string()],
        }],
    };
    let sub_pol = RoutePolicy {
        name: "SUB".to_string(),
        statements: vec![RoutePolicyStatement {
            set_origin: Some(BgpOrigin::Igp),
            set_tag: Some(777),
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    };
    let main_pol = RoutePolicy {
        name: "MAIN".to_string(),
        statements: vec![
            RoutePolicyStatement {
                sequence: Some(10),
                match_as_path_length_ge: Some(1),
                match_as_path_length_le: Some(3),
                delete_communities: vec!["DEL_ME".to_string(), "65001:888".to_string()],
                call_policy: Some("SUB".to_string()),
                continue_seq: Some(30),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
            RoutePolicyStatement {
                sequence: Some(20),
                ..RoutePolicyStatement::new(RoutePolicyAction::Deny)
            },
            RoutePolicyStatement {
                sequence: Some(30),
                set_local_preference: Some(333),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
        ],
    };

    let policies = BTreeMap::from([
        ("SUB".to_string(), sub_pol),
        ("MAIN".to_string(), main_pol.clone()),
    ]);
    let cls = BTreeMap::from([("DEL_ME".to_string(), cl_del)]);

    let mut ctx = RoutePolicyContext {
        prefix: "203.0.113.0/24".parse().expect("p"),
        local_preference: 100,
        metric: 0,
        as_path: vec![65002],
        communities: BTreeSet::from([
            "65001:100".to_string(),
            "65001:888".to_string(),
            "65001:999".to_string(),
        ]),
        next_hop: None,
        origin: None,
        tag: None,
        color: None,
        color2: None,
        satisfied_conditions: hier_config_ir::empty_satisfied_conditions(),
        source_vrf: None,
        next_hop_self: false,
        protocol: None,
        weight: None,
        source_protocol: None,
        is_external_route: false,
    };
    assert!(evaluate_route_policy_full(
        &main_pol,
        &mut ctx,
        &BTreeMap::new(),
        &cls,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &policies,
    ));
    assert_eq!(ctx.local_preference, 333);
    assert_eq!(ctx.origin, Some(BgpOrigin::Igp));
    assert_eq!(ctx.tag, Some(777));
    assert_eq!(ctx.communities, BTreeSet::from(["65001:100".to_string()]));

    // Policy chain: first policy falls through (no match), second accepts!
    let p_nomatch = RoutePolicy {
        name: "P_NOMATCH".to_string(),
        statements: vec![RoutePolicyStatement {
            match_as_path_length_ge: Some(10),
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    };
    let chain_policies = BTreeMap::from([
        ("P_NOMATCH".to_string(), p_nomatch),
        ("SUB".to_string(), policies["SUB"].clone()),
    ]);
    let mut chain_ctx = RoutePolicyContext::new("198.51.100.0/24".parse().expect("p"));
    assert!(evaluate_policy_chain(
        &["P_NOMATCH".to_string(), "SUB".to_string()],
        &mut chain_ctx,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &chain_policies,
    ));
    assert_eq!(chain_ctx.tag, Some(777));

    // Negated RPL predicates, continue_seq = Some(0), missing callee, and chain reject/missing.
    let pl_bad = sample_prefix_list();
    let rpl_neg = RoutePolicy {
        name: "RPL_NEG".to_string(),
        statements: vec![
            RoutePolicyStatement {
                match_not_prefix_lists: vec!["PL_BAD".to_string()],
                match_not_communities: vec!["DEL_ME".to_string()],
                match_not_as_path_regex: Some("_65099_".to_string()),
                match_as_path_length_le: Some(2),
                continue_seq: Some(0),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
            RoutePolicyStatement {
                set_tag: Some(909),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            },
        ],
    };
    let mut neg_ctx = RoutePolicyContext::new("198.51.100.0/24".parse().expect("p"));
    neg_ctx.as_path = vec![65001];
    assert!(evaluate_route_policy_full(
        &rpl_neg,
        &mut neg_ctx,
        &BTreeMap::from([("PL_BAD".to_string(), pl_bad.clone())]),
        &cls,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &policies,
    ));
    assert_eq!(neg_ctx.tag, Some(909));

    // Negated prefix-list match rejects statement; missing callee rejects; chain missing rejects.
    let mut neg_fail = RoutePolicyContext::new("10.0.1.0/24".parse().expect("p"));
    neg_fail.as_path = vec![65001, 65002, 65003];
    assert!(evaluate_route_policy_full(
        &rpl_neg,
        &mut neg_fail,
        &BTreeMap::from([("PL_BAD".to_string(), pl_bad)]),
        &cls,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &policies,
    ));
    assert!(!evaluate_policy_chain(
        &["MISSING_POL".to_string()],
        &mut neg_fail,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &policies,
    ));
}

#[test]
fn cisco_nxos_interface_ospf_roundtrip() {
    let cfg = "\
hostname nxos-leaf-01
interface loopback0
  ip address 10.254.0.2/32
  ip router ospf 1 area 0.0.0.0
interface Ethernet1/1
  no switchport
  ip address 10.100.4.2/30
  ip router ospf 1 area 0.0.0.0
  ip ospf cost 25
  ip ospf passive-interface
router ospf 1
  router-id 10.254.0.2
";
    let tree = hier_config_core::config_from_text(Platform::CiscoNxos, cfg).expect("parse nxos");
    let lowered = lower_tree(&tree).expect("lower nxos");
    assert_eq!(lowered.neutral.routing.ospf_processes.len(), 1);
    let proc = &lowered.neutral.routing.ospf_processes[0];
    assert_eq!(proc.process_id, "1");
    assert_eq!(proc.router_id, Some("10.254.0.2".parse().expect("rid")));
    assert_eq!(proc.interface_areas.get("loopback0"), Some(&0));
    assert_eq!(proc.interface_areas.get("Ethernet1/1"), Some(&0));
    assert_eq!(proc.interface_costs.get("Ethernet1/1"), Some(&25));
    assert!(proc.passive_interfaces.contains("Ethernet1/1"));

    let rendered =
        render_tree(&lowered, Platform::CiscoNxos, RenderMode::Strict).expect("render nxos");
    let relowered = lower_tree(&rendered.tree).expect("relower nxos");
    assert_eq!(lowered.neutral, relowered.neutral);
}
