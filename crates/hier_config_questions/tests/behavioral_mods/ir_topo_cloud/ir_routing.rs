//! Vendor-neutral behavioral tests for `hier_config_ir` routing modules:
//! `routing`, `vrf_leak`, `ipv6_routing`, `isis`, `eigrp_rip`, and `bfd`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_ir::isis::{IsisMetricStyle, IsisSummaryAddress};
use hier_config_ir::routing::{
    evaluate_policy_chain, evaluate_policy_chain_with_interface,
    evaluate_redistribution_policy_with_interface, evaluate_route_policy,
    evaluate_route_policy_full, evaluate_route_policy_full_with_all_acls,
    evaluate_route_policy_full_with_interface, evaluate_route_policy_with_acls,
    evaluate_route_policy_with_all_acls,
};
use hier_config_ir::vrf_leak::OspfAreaRange;
use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, AsPathAccessListEntry, BfdProfile, BfdProtocolBinding,
    BfdTimers, BgpAggregate, BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpMaximumPrefix, BgpNeighbor,
    BgpOrigin, BgpPeerGroup, BgpProcess, CommunityList, CommunityListEntry, DEFAULT_VRF,
    EigrpInterfaceConfig, EigrpKValues, EigrpNetwork, EigrpProcess, EigrpRedistributeEntry,
    EigrpSeedMetric, IpAccessList, Ipv6AccessList, Ipv6AclLine, IsisInterfaceConfig, IsisLevel,
    IsisNetAddress, IsisNetworkType, IsisProcess, NeutralConfig, NeutralInterface,
    OspfAdvancedConfig, OspfArea, OspfAreaType, OspfNetwork, OspfNetworkType, OspfProcess,
    OspfRedistributePolicy, OspfRedistributeSource, Ospfv3InterfaceConfig, Ospfv3Process,
    PolicyCatalog, PrefixList, PrefixListEntry, RibGroup, RipProcess, RouteExistenceCondition,
    RouteMetricMatch, RoutePolicy, RoutePolicyAction, RoutePolicyContext, RoutePolicyStatement,
    RouteSourceProtocol, TrackKind, TrackObject, acl_matches_route_prefix,
    expand_community_list_literals, format_as_path, format_ospf_area_dotted, infer_ospf_router_id,
    infer_ospf_router_id_for_process, ipv4_prefix_contains, ipv6_acl_matches_route_prefix,
    is_private_as, matches_as_path_regex, negotiate_bfd_session, ospf_advanced_key,
    parse_ospf_area, prefix_list_matches, resolve_bfd_timers, route_protocol_token_matches,
};

#[test]
fn ir_routing_helpers_builders_and_policy_evaluation() {
    // OSPF area parse/format, private AS, AS-path format & regex, TrackObject, RouteMetricMatch
    assert_eq!(parse_ospf_area("0"), Some(0));
    assert_eq!(parse_ospf_area("0.0.0.10"), Some(10));
    assert_eq!(parse_ospf_area("bad"), None);
    assert_eq!(format_ospf_area_dotted(10), "0.0.0.10");
    assert!(is_private_as(64512));
    assert!(is_private_as(4_200_000_000));
    assert!(!is_private_as(6500));
    assert_eq!(format_as_path(&[65001, 65002]), "65001 65002");
    assert!(matches_as_path_regex("^65001_65002$", &[65001, 65002]));
    assert!(matches_as_path_regex("_65002_", &[65001, 65002, 65003]));
    assert!(!matches_as_path_regex("^65999$", &[65001]));

    let trk = TrackObject::new(
        10,
        TrackKind::InterfaceLineProtocol {
            interface: "Eth1".to_string(),
        },
    );
    assert_eq!(trk.id, 10);

    let rm_exact = RouteMetricMatch::exact(100, false);
    assert!(rm_exact.matches(100, false));
    assert!(!rm_exact.matches(101, false));
    let rm_dev = RouteMetricMatch::with_deviation(100, 10, true);
    assert!(rm_dev.matches(105, true));
    assert!(!rm_dev.matches(105, false));

    // OspfProcess helpers
    let mut ospf = OspfProcess::new("10");
    ospf.advanced_mut()
        .ospf_network_type
        .insert("Eth1".to_string(), OspfNetworkType::PointToPoint);
    ospf.passive_interface_default = true;
    ospf.active_interfaces.insert("Eth1".to_string());
    ospf.passive_interfaces.insert("Eth2".to_string());
    assert!(!ospf.is_interface_passive("Eth1"));
    assert!(ospf.is_interface_passive("Eth2"));
    assert!(ospf.is_interface_passive("Eth3"));
    ospf.interface_areas.insert("Eth1".to_string(), 0);
    ospf.networks.push(OspfNetwork {
        prefix: "10.2.0.0/16".parse().expect("v4"),
        area: 2,
    });
    assert_eq!(ospf.area_for_interface("Eth1", &[]), Some(0));
    assert_eq!(
        ospf.area_for_interface("Eth2", &["10.2.1.1/24".parse().expect("v4")]),
        Some(2)
    );
    assert_eq!(ospf.area_for_interface("Eth3", &[]), None);

    // BgpProcess fluent builders + peer group inheritance + af_settings
    let max_pfx = BgpMaximumPrefix::new(500);
    assert_eq!(max_pfx.limit, 500);
    let agg = BgpAggregate::new("10.0.0.0/16".parse().expect("pfx"), true);
    assert!(agg.summary_only);

    let mut pg = BgpPeerGroup::new("EBGP");
    pg.remote_as = Some(65002);
    pg.import_policy = Some("P_IN".to_string());
    pg.export_policy = Some("P_OUT".to_string());
    pg.update_source = Some("Loopback0".to_string());
    assert!(pg.is_enabled());

    let peer_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let mut nbr = BgpNeighbor::new(peer_ip);
    nbr.peer_group = Some("EBGP".to_string());
    assert!(nbr.is_enabled());
    let _af = nbr.af_settings();

    let mut bgp = BgpProcess::new(65001)
        .with_vrf(DEFAULT_VRF)
        .with_router_id(Ipv4Addr::new(1, 1, 1, 1))
        .with_neighbor(nbr)
        .with_network("10.0.0.0/24".parse().expect("pfx"))
        .with_maximum_paths(4);
    bgp.peer_groups.insert("EBGP".to_string(), pg);
    bgp.resolve_peer_group_inheritance();
    assert_eq!(bgp.neighbors[&peer_ip].remote_as, Some(65002));

    // CommunityList matching (standard, well-known, expanded, extcommunity)
    let cl_std = CommunityList {
        name: "CL_STD".to_string(),
        expanded: false,
        entries: vec![CommunityListEntry {
            action: AclAction::Permit,
            communities: vec!["65001:100".to_string(), "no-export".to_string()],
        }],
    };
    let comms = BTreeSet::from(["65001:100".to_string(), "65535:65281".to_string()]);
    assert!(cl_std.matches(&comms));
    assert!(!cl_std.matches(&BTreeSet::from(["65001:999".to_string()])));

    let cl_exp = CommunityList {
        name: "CL_EXP".to_string(),
        expanded: true,
        entries: vec![
            CommunityListEntry {
                action: AclAction::Deny,
                communities: vec!["^65001:666$".to_string()],
            },
            CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["rt:65001:.*".to_string()],
            },
        ],
    };
    assert!(cl_exp.matches(&BTreeSet::from(["rt:65001:200".to_string()])));
    assert!(!cl_exp.matches(&BTreeSet::from(["65001:666".to_string()])));

    // PrefixList + IPv4/IPv6 ACL route prefix matching
    let pl = PrefixList {
        name: "PL1".to_string(),
        entries: vec![PrefixListEntry {
            sequence: Some(10),
            action: AclAction::Permit,
            prefix: "10.0.0.0/8".parse().expect("pfx"),
            min_prefix_len: Some(16),
            max_prefix_len: Some(24),
        }],
    };
    assert!(prefix_list_matches(
        &pl,
        "10.1.2.0/24".parse().expect("pfx")
    ));
    assert!(!prefix_list_matches(
        &pl,
        "10.0.0.0/8".parse().expect("pfx")
    ));

    let mut v4_acl = IpAccessList {
        name: "RACL4".to_string(),
        ..IpAccessList::default()
    };
    let mut l4 = AclLine::new(AclAction::Permit);
    l4.src_prefix = Some("10.1.0.0/16".parse().expect("v4"));
    v4_acl.lines.push(l4);
    assert!(acl_matches_route_prefix(
        &v4_acl,
        "10.1.2.0/24".parse().expect("pfx")
    ));
    assert!(!acl_matches_route_prefix(
        &v4_acl,
        "2001:db8::/32".parse().expect("pfx")
    ));

    let mut v6_acl = Ipv6AccessList {
        name: "RACL6".to_string(),
        ..Ipv6AccessList::default()
    };
    let mut l6 = Ipv6AclLine::new(AclAction::Permit);
    l6.src_prefix = Some("2001:db8::/32".parse().expect("v6"));
    v6_acl.lines.push(l6);
    assert!(ipv6_acl_matches_route_prefix(
        &v6_acl,
        "2001:db8:1::/48".parse().expect("pfx")
    ));

    // Full RoutePolicy evaluation
    let mut catalog = PolicyCatalog::default();
    catalog.prefix_lists.insert("PL1".to_string(), pl);
    catalog.community_lists.insert("CL_STD".to_string(), cl_std);
    catalog.as_path_lists.insert(
        "AS1".to_string(),
        AsPathAccessList {
            name: "AS1".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "^65001".to_string(),
            }],
        },
    );
    catalog.route_conditions.insert(
        "COND1".to_string(),
        RouteExistenceCondition {
            name: "COND1".to_string(),
            prefix: "10.0.0.0/8".parse().expect("pfx"),
            vrf: DEFAULT_VRF.to_string(),
        },
    );

    let mut sub_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    sub_stmt.sequence = Some(10);
    sub_stmt.set_local_preference = Some(250);
    catalog.route_policies.insert(
        "SUB_P".to_string(),
        RoutePolicy {
            name: "SUB_P".to_string(),
            statements: vec![sub_stmt],
            ..RoutePolicy::default()
        },
    );

    let mut s1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s1.sequence = Some(10);
    s1.match_prefix_lists.push("PL1".to_string());
    s1.match_communities.push("CL_STD".to_string());
    s1.match_as_path_lists.push("AS1".to_string());
    s1.match_instances.push("master".to_string());
    s1.match_policies.push("(SUB_P || !MISSING_P)".to_string());
    s1.call_policy = Some("SUB_P".to_string());
    s1.continue_seq = Some(20);
    s1.set_communities.push("CL_STD".to_string());

    let mut s2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s2.sequence = Some(20);
    s2.set_metric = Some(50);
    s2.set_origin = Some(BgpOrigin::Igp);

    catalog.route_policies.insert(
        "MAIN_P".to_string(),
        RoutePolicy {
            name: "MAIN_P".to_string(),
            statements: vec![s1, s2],
            ..RoutePolicy::default()
        },
    );

    let v4_acls = hier_config_ir::CatalogMap::from_iter([("RACL4", std::sync::Arc::new(v4_acl))]);
    let v6_acls = hier_config_ir::CatalogMap::from_iter([("RACL6", std::sync::Arc::new(v6_acl))]);
    let mut ctx = RoutePolicyContext::new("10.1.2.0/24".parse().expect("pfx"));
    ctx.local_preference = 100;
    ctx.metric = 10;
    ctx.as_path = vec![65001, 65002];
    ctx.communities = comms;
    ctx.origin = Some(BgpOrigin::Incomplete);
    ctx.source_protocol = Some(RouteSourceProtocol::Bgp);
    ctx.source_vrf = Some(DEFAULT_VRF.to_string());

    let main_rp = &catalog.route_policies["MAIN_P"];
    let _ = evaluate_route_policy(
        main_rp,
        &mut ctx.clone(),
        &catalog.prefix_lists,
        &catalog.community_lists,
        &catalog.as_path_lists,
    );
    let _ = evaluate_route_policy_with_acls(
        main_rp,
        &mut ctx.clone(),
        &catalog.prefix_lists,
        &catalog.community_lists,
        &catalog.as_path_lists,
        &v4_acls,
    );
    let _ = evaluate_route_policy_with_all_acls(
        main_rp,
        &mut ctx.clone(),
        &catalog.prefix_lists,
        &catalog.community_lists,
        &catalog.as_path_lists,
        &v4_acls,
        &v6_acls,
    );
    assert!(evaluate_route_policy_full(
        main_rp,
        &mut ctx.clone(),
        &catalog.prefix_lists,
        &catalog.community_lists,
        &catalog.as_path_lists,
        &v4_acls,
        &catalog.route_policies,
    ));
    assert!(evaluate_route_policy_full_with_all_acls(
        main_rp,
        &mut ctx,
        &catalog.prefix_lists,
        &catalog.community_lists,
        &catalog.as_path_lists,
        &v4_acls,
        &v6_acls,
        &catalog.route_policies,
        Some("Eth1"),
    ));
    assert_eq!(ctx.metric, 50);

    assert!(evaluate_route_policy_full_with_interface(
        main_rp,
        &mut ctx.clone(),
        &catalog.prefix_lists,
        &catalog.community_lists,
        &catalog.as_path_lists,
        &v4_acls,
        &catalog.route_policies,
        Some("Eth1"),
    ));
    assert!(evaluate_policy_chain(
        &["MAIN_P".to_string()],
        &mut ctx.clone(),
        &catalog.prefix_lists,
        &catalog.community_lists,
        &catalog.as_path_lists,
        &v4_acls,
        &catalog.route_policies,
    ));
    assert!(evaluate_policy_chain_with_interface(
        &["MAIN_P".to_string()],
        &mut ctx.clone(),
        &catalog.prefix_lists,
        &catalog.community_lists,
        &catalog.as_path_lists,
        &v4_acls,
        &catalog.route_policies,
        Some("Eth1"),
    ));

    // Non-BGP redistribution policy check (exercises statement_rejected_for_non_bgp)
    let mut ospf_ctx = ctx.clone();
    ospf_ctx.source_protocol = Some(RouteSourceProtocol::Ospf);
    let _ = evaluate_redistribution_policy_with_interface(
        main_rp,
        &mut ospf_ctx,
        &catalog.prefix_lists,
        &catalog.community_lists,
        &catalog.as_path_lists,
        &v4_acls,
        &catalog.route_policies,
        Some("Eth1"),
    );

    assert!(route_protocol_token_matches("direct", "connected"));
    assert!(route_protocol_token_matches("ospf", "ospf"));
    assert!(!route_protocol_token_matches("rip", "bgp"));
    let expanded = expand_community_list_literals("CL_STD", &catalog.community_lists);
    assert!(expanded.contains(&"65001:100"));
}

#[test]
fn ir_vrf_leak_ipv6_isis_eigrp_rip_and_bfd_coverage() {
    // vrf_leak + OspfAdvancedConfig + router-id inference
    assert_eq!(ospf_advanced_key("BLUE", "10"), "BLUE:10");
    let range = OspfAreaRange {
        area_id: 0,
        prefix: "10.0.0.0/16".parse().expect("v4"),
        not_advertise: false,
        cost: None,
    }
    .with_override_metric(50);
    assert_eq!(range.override_metric(), Some(50));

    let mut adv = OspfAdvancedConfig::default();
    assert!(adv.is_empty());
    adv.area_types.insert(1, OspfAreaType::Stub);
    adv.ospf_network_type
        .insert("Eth1".to_string(), OspfNetworkType::PointToPoint);
    adv.ospf_network_type
        .insert("Eth2".to_string(), OspfNetworkType::Broadcast);
    adv.redistribute_policies.insert(
        OspfRedistributeSource::Bgp,
        OspfRedistributePolicy {
            route_map: Some("RM_BGP".to_string()),
            ..OspfRedistributePolicy::default()
        },
    );
    assert!(!adv.is_empty());
    assert_eq!(adv.effective_area_type(1, None), OspfAreaType::Stub);
    assert_eq!(
        adv.effective_area_type(
            2,
            Some(&OspfArea {
                id: 2,
                stub: false,
                nssa: true
            })
        ),
        OspfAreaType::Nssa
    );
    assert_eq!(
        adv.effective_network_type("Eth1"),
        OspfNetworkType::PointToPoint
    );
    assert_eq!(
        adv.redistribute_route_map(OspfRedistributeSource::Bgp),
        Some("RM_BGP")
    );
    assert!(!adv.uses_dr_election("Eth1"));
    assert!(adv.uses_dr_election("Eth2"));
    assert_eq!(adv.effective_hello_interval("Eth1"), 10);
    assert_eq!(adv.effective_hello_interval("Eth2"), 10);
    assert_eq!(adv.effective_dead_interval("Eth1"), 40);
    assert_eq!(adv.effective_internal_ad(), 110);
    assert_eq!(adv.effective_external_ad(), 110);

    let mut cfg = NeutralConfig::new();
    cfg.interfaces.insert(
        "Loopback0".to_string(),
        NeutralInterface::new("Loopback0").with_ipv4_address("10.255.0.1/32".parse().expect("v4")),
    );
    cfg.interfaces.insert(
        "Loopback1".to_string(),
        NeutralInterface::new("Loopback1").with_ipv4_address("10.255.0.2/32".parse().expect("v4")),
    );
    let ospf_proc = OspfProcess::new("1");
    assert_eq!(
        infer_ospf_router_id(&cfg, &ospf_proc),
        Some(Ipv4Addr::new(10, 255, 0, 2))
    );
    assert_eq!(
        infer_ospf_router_id_for_process(&cfg, &ospf_proc),
        Some(Ipv4Addr::new(10, 255, 0, 2))
    );

    let rg = RibGroup {
        name: "RG1".to_string(),
        source_vrf: Some(DEFAULT_VRF.to_string()),
        target_vrfs: vec!["BLUE".to_string()],
        import_policy: None,
    };
    assert_eq!(rg.source_vrf(), Some(DEFAULT_VRF));
    assert_eq!(rg.target_vrfs(), vec!["BLUE"]);

    // ipv6_routing
    let ospfv3 = Ospfv3Process::new("10");
    assert_eq!(ospfv3.process_id, "10");
    let ospfv3_if = Ospfv3InterfaceConfig::new("10", 0);
    assert_eq!(ospfv3_if.area, 0);
    let mut bgp_v6 = BgpIpv6UnicastConfig::default();
    assert!(bgp_v6.is_empty());
    let v6_peer: Ipv6Addr = "2001:db8::2".parse().expect("v6");
    let n6 = bgp_v6.ensure_neighbor_mut(v6_peer);
    n6.next_hop_self = true;
    let _af6 = n6.af_settings();
    assert!(!bgp_v6.is_empty());
    assert!(bgp_v6.neighbor(v6_peer).is_some());
    let mut bn6 = BgpNeighbor::new(IpAddr::V6(v6_peer));
    bn6.remote_as = Some(65002);
    assert!(BgpIpv6Neighbor::from_bgp_neighbor(&bn6).is_some());
    assert!(
        BgpIpv6Neighbor::from_bgp_neighbor(&BgpNeighbor::new(IpAddr::V4(Ipv4Addr::LOCALHOST)))
            .is_none()
    );

    // isis
    let net = IsisNetAddress::parse("49.0001.1921.6800.1001.00").expect("net");
    assert_eq!(net.to_string(), "49.0001.1921.6800.1001.00");
    assert!(IsisNetAddress::parse("invalid").is_none());
    let mut isis_if = IsisInterfaceConfig::new(Some("CORE".to_string()));
    isis_if.metric_l2 = Some(20);
    assert_eq!(isis_if.effective_network_type(), IsisNetworkType::Broadcast);
    assert_eq!(isis_if.metric_for_level(IsisLevel::Level2), Some(20));
    assert_eq!(IsisMetricStyle::Narrow.clamp_interface_metric(1000), 63);
    assert_eq!(IsisMetricStyle::Wide.add_path_metric(10, 20), 30);
    let _sum = IsisSummaryAddress {
        prefix: "10.0.0.0/16".parse().expect("pfx"),
        level: IsisLevel::Level2,
    };
    let mut isis = IsisProcess::new("CORE");
    isis.net_address = Some(net);
    assert!(isis.area_id().is_some());
    assert!(isis.system_id().is_some());
    assert!(!isis.is_interface_passive("Eth1", Some(&isis_if)));
    assert!(isis.matches_interface_tag(Some("CORE")));

    // eigrp_rip
    let kv = EigrpKValues::new(1, 0, 1, 0, 0);
    assert_eq!(kv.k1, 1);
    let kv_wide = EigrpKValues::new_wide(1, 0, 1, 0, 0, 0);
    assert_eq!(kv_wide.k6, 0);
    let enet = EigrpNetwork::new("10.0.0.0/8".parse().expect("v4"));
    assert_eq!(enet.prefix.prefix_len(), 8);
    let eif = EigrpInterfaceConfig::default();
    assert!(eif.is_empty());
    let mut eigrp = EigrpProcess::new(100);
    let sm = eigrp.effective_seed_metric(Some(EigrpSeedMetric {
        bandwidth_kbps: 10000,
        delay_tens_usec: 100,
        reliability: 255,
        load: 1,
        mtu: 1500,
    }));
    assert_eq!(sm.bandwidth_kbps, 10000);
    eigrp.add_redistribute_eigrp(200, EigrpRedistributeEntry::default());
    assert!(!eigrp.is_interface_passive("Eth1", None));

    let mut rip = RipProcess::new();
    rip.networks.push("10.5.0.0/16".parse().expect("v4"));
    assert!(rip.matches_ipv4(Ipv4Addr::new(10, 5, 1, 1)));
    assert!(ipv4_prefix_contains(
        "10.5.0.0/16".parse().expect("v4"),
        Ipv4Addr::new(10, 5, 9, 9)
    ));

    // bfd
    let t1 = BfdTimers::new(50, 50, 3, false);
    let t2 = BfdTimers::from_minimum_interval(100, Some(5));
    let prof = BfdProfile {
        name: "FAST".to_string(),
        timers: t1,
        authentication_key: None,
    };
    let resolved = resolve_bfd_timers(None, Some(&prof));
    assert_eq!(resolved.desired_min_tx_ms, 50);
    let sess = negotiate_bfd_session(
        t1,
        BfdProtocolBinding::Bgp,
        Some("key1"),
        t2,
        BfdProtocolBinding::Bgp,
        Some("key1"),
    )
    .expect("negotiated");
    assert_eq!(sess.tx_local_to_remote_ms, 100);
    assert!(
        negotiate_bfd_session(
            t1,
            BfdProtocolBinding::Bgp,
            Some("key1"),
            t2,
            BfdProtocolBinding::Bgp,
            Some("key2"),
        )
        .is_err()
    );
}
