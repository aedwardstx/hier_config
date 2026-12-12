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
    assert_eq!(lowered.model.ospf_processes.len(), 1);
    let ospf = &lowered.model.ospf_processes[0];
    assert_eq!(ospf.router_id, Some(Ipv4Addr::new(10, 255, 0, 1)));
    assert!(ospf.passive_interface_default);
    assert!(!ospf.is_interface_passive("GigabitEthernet0/1"));
    assert!(ospf.is_interface_passive("Loopback0"));
    assert_eq!(ospf.cost_for_interface("GigabitEthernet0/1"), 25);
    assert_eq!(ospf.interface_areas.get("Loopback0"), Some(&0));
    assert_ios_bgp_fields(lowered);
}

fn assert_ios_bgp_fields(lowered: &hier_config_ir::NeutralDeviceConfig) {
    assert_eq!(lowered.model.bgp_processes.len(), 2);
    let bgp = &lowered.model.bgp_processes[0];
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
    assert_eq!(lowered.model.ospf_processes.len(), 1);
    assert_eq!(lowered.model.bgp_processes.len(), 2);
    assert_eq!(lowered.model.prefix_lists.len(), 1);
    assert_eq!(lowered.model.route_policies.len(), 2);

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
    assert_eq!(lowered.model.ospf_processes.len(), 1);
    assert_eq!(lowered.model.bgp_processes.len(), 1);
    assert_eq!(lowered.model.bgp_processes[0].local_as, 65003);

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
        }],
    };

    let mut ctx = RoutePolicyContext {
        prefix: "10.0.5.0/24".parse().expect("p"),
        local_preference: 100,
        metric: 0,
        as_path: vec![65002],
        communities: BTreeSet::from(["65001:100".to_string()]),
        next_hop: None,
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

    assert!(lowered.model.ospf_processes[0].redistribute_connected);
    let bgp = &lowered.model.bgp_processes[0];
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
    assert_eq!(lowered.model, relowered.model);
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
        .model
        .community_lists
        .get("as2_community")
        .expect("expanded cl");
    assert!(cl.expanded);
    assert!(cl.matches(&BTreeSet::from(["2:1".to_string()])));
    assert!(cl.matches(&BTreeSet::from(["1:2".to_string(), "2:3".to_string()])));
    assert!(!cl.matches(&BTreeSet::from(["1:2".to_string()])));
    assert!(!cl.matches(&BTreeSet::from(["12:1".to_string()])));

    let acl_101 = lowered.model.ipv4_acls.get("101").expect("acl 101");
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
        .model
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
    };
    assert!(evaluate_route_policy_with_acls(
        rm_out,
        &mut ctx,
        &lowered.model.prefix_lists,
        &lowered.model.community_lists,
        &lowered.model.as_path_lists,
        &lowered.model.ipv4_acls,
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
    let eos_nbr = eos_lowered.model.bgp_processes[0]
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
    assert_eq!(eos_lowered.model, eos_relowered.model);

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
    let junos_nbr = junos_lowered.model.bgp_processes[0]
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
    assert_eq!(ios_low.model, ios_re.model);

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
    assert_eq!(eos_low.model, eos_re.model);
}
