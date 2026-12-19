//! Comprehensive unit and integration tests for the pure-Rust Minesweeper
//! symbolic BGP route-policy verification engine (`hier_config_dataplane::minesweeper`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{
    BgpRouteConstraints, PrefixSpaceConstraint, RoutePolicyDirection, SearchRoutePolicyQuery,
    compare_peer_group_policies, compare_peer_group_policies_with_input, compare_route_policies,
    search_route_policy,
};
use hier_config_ir::{
    AclAction, AsPathAccessList, AsPathAccessListEntry, BgpOrigin, BgpPeerGroup, BgpProcess,
    CommunityList, CommunityListEntry, NeutralConfig, RoutePolicyAction, RoutePolicyStatement,
    evaluate_route_policy_full,
};

use crate::common::{
    empty_acl_line, insert_acl, insert_community_list, insert_policy, insert_prefix_list,
    ip_pfx as p4, ip_pfx as p6, pl_entry, v4_pfx as v4,
};

#[test]
fn finds_witness_prefix_slipping_through_overly_broad_permit() {
    let mut cfg = NeutralConfig::default();
    insert_prefix_list(
        &mut cfg,
        "DENY_LOWER_HALF",
        vec![pl_entry(10, "192.0.2.0/25", Some((25, 32)))],
    );
    insert_prefix_list(
        &mut cfg,
        "ALLOW_WHOLE_BLOCK",
        vec![pl_entry(10, "192.0.2.0/24", Some((24, 32)))],
    );

    let mut deny_stmt = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    deny_stmt.sequence = Some(10);
    deny_stmt.match_prefix_lists = vec!["DENY_LOWER_HALF".to_string()];

    let mut permit_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    permit_stmt.sequence = Some(20);
    permit_stmt.match_prefix_lists = vec!["ALLOW_WHOLE_BLOCK".to_string()];
    permit_stmt.set_local_preference = Some(150);
    insert_policy(&mut cfg, "EDGE_IN", vec![deny_stmt, permit_stmt]);

    let input = BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::with_range(
        p4("192.0.2.0/24"),
        25..=32,
    ));
    let witness = search_route_policy(&cfg, "EDGE_IN", &input, RoutePolicyAction::Permit, None)
        .expect("upper half 192.0.2.128/25..32 slips through");

    assert_eq!(witness.action, RoutePolicyAction::Permit);
    assert!(input.matches(&witness.input_route));
    assert_eq!(
        witness.output_route.as_ref().expect("out").local_preference,
        150
    );
    assert_eq!(witness.differences.len(), 1);

    let mut ctx = witness.input_route.to_policy_context();
    assert!(evaluate_route_policy_full(
        &cfg.policy.route_policies["EDGE_IN"],
        &mut ctx,
        &cfg.policy.prefix_lists,
        &cfg.policy.community_lists,
        &cfg.policy.as_path_lists,
        cfg.ipv4_acls_or_empty(),
        &cfg.policy.route_policies,
    ));
}

#[test]
fn proves_unsat_when_deny_blocks_all_target_prefixes_and_communities() {
    let mut cfg = NeutralConfig::default();
    insert_prefix_list(
        &mut cfg,
        "BOGONS",
        vec![pl_entry(10, "198.51.100.0/24", Some((24, 32)))],
    );
    insert_community_list(&mut cfg, "BLACKHOLE", &["65000:666"]);

    let mut deny_bogon = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    deny_bogon.match_prefix_lists = vec!["BOGONS".to_string()];
    let mut deny_bh = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    deny_bh.match_communities = vec!["BLACKHOLE".to_string()];
    insert_policy(
        &mut cfg,
        "STRICT_IN",
        vec![
            deny_bogon,
            deny_bh,
            RoutePolicyStatement::new(RoutePolicyAction::Permit),
        ],
    );

    let bogon_input = BgpRouteConstraints::new()
        .with_prefix(PrefixSpaceConstraint::subtree(p4("198.51.100.0/24")));
    assert!(
        search_route_policy(
            &cfg,
            "STRICT_IN",
            &bogon_input,
            RoutePolicyAction::Permit,
            None
        )
        .is_none()
    );

    let bh_input = BgpRouteConstraints::new().with_required_community("65000:666");
    assert!(
        search_route_policy(
            &cfg,
            "STRICT_IN",
            &bh_input,
            RoutePolicyAction::Permit,
            None
        )
        .is_none()
    );

    let deny_w = search_route_policy(
        &cfg,
        "STRICT_IN",
        &bogon_input,
        RoutePolicyAction::Deny,
        None,
    )
    .expect("bogon should be denied");
    assert_eq!(deny_w.action, RoutePolicyAction::Deny);
    assert!(deny_w.output_route.is_none());
}

#[test]
fn output_constraint_checking_finds_violation_and_proves_fix() {
    let mut cfg = NeutralConfig::default();
    insert_prefix_list(&mut cfg, "CUST_A", vec![pl_entry(10, "192.0.2.0/24", None)]);

    let mut s1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s1.match_prefix_lists = vec!["CUST_A".to_string()];
    s1.set_local_preference = Some(200);
    s1.delete_communities = vec!["65000:666".to_string()];

    let mut s2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s2.set_local_preference = Some(200);
    insert_policy(&mut cfg, "BUGGY_LP_STRIP", vec![s1.clone(), s2]);

    let desired = BgpRouteConstraints::new()
        .with_local_preference(200..=200)
        .with_forbidden_community("65000:666");
    let leak = SearchRoutePolicyQuery::new(
        "BUGGY_LP_STRIP",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(desired.clone())
    .execute(&cfg)
    .expect("should find route that still carries 65000:666");
    assert!(
        leak.output_route
            .as_ref()
            .expect("permitted")
            .communities
            .contains("65000:666")
    );

    let mut s2_fixed = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s2_fixed.set_local_preference = Some(200);
    s2_fixed.delete_communities = vec!["65000:666".to_string()];
    insert_policy(&mut cfg, "FIXED_LP_STRIP", vec![s1, s2_fixed]);

    assert!(
        SearchRoutePolicyQuery::new(
            "FIXED_LP_STRIP",
            BgpRouteConstraints::new(),
            RoutePolicyAction::Permit
        )
        .with_violated_output(desired)
        .execute(&cfg)
        .is_none()
    );
}

#[test]
fn continue_seq_and_call_policy_chaining() {
    let mut cfg = NeutralConfig::default();

    let mut sub_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    sub_stmt.match_communities = vec!["65100:10".to_string()];
    sub_stmt.set_tag = Some(777);
    sub_stmt.set_origin = Some(BgpOrigin::Igp);
    insert_policy(&mut cfg, "SUB_TAGGER", vec![sub_stmt]);

    let mut main_10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    main_10.sequence = Some(10);
    main_10.add_communities = vec!["65100:10".to_string()];
    main_10.set_as_path_prepend = vec![65100];
    main_10.continue_seq = Some(30);

    let mut main_20 = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    main_20.sequence = Some(20);

    let mut main_30 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    main_30.sequence = Some(30);
    main_30.match_as_path_length_ge = Some(3);
    main_30.call_policy = Some("SUB_TAGGER".to_string());
    main_30.set_metric = Some(40);
    insert_policy(&mut cfg, "MAIN_CHAIN", vec![main_10, main_20, main_30]);

    let out_c = BgpRouteConstraints::new()
        .with_tag(777..=777)
        .with_med(40..=40)
        .with_origins(BTreeSet::from([BgpOrigin::Igp]))
        .with_required_community("65100:10")
        .with_as_path_length(3..=10);

    let w = search_route_policy(
        &cfg,
        "MAIN_CHAIN",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_c),
    )
    .expect("chained witness");
    let out = w.output_route.as_ref().expect("permitted");
    assert_eq!((out.tag, out.med, out.origin), (777, 40, BgpOrigin::Igp));
    assert!(out.communities.contains("65100:10"));
    assert!(out.as_path.len() >= 3 && out.as_path[0] == 65100);
}

#[test]
fn compare_route_policies_proves_equivalence_of_differently_structured_policies() {
    let mut cfg = NeutralConfig::default();
    for (name, pfx) in [
        ("PL_A", "192.0.2.0/25"),
        ("PL_B", "192.0.2.128/25"),
        ("PL_COMBINED", "192.0.2.0/24"),
    ] {
        insert_prefix_list(&mut cfg, name, vec![pl_entry(10, pfx, Some((25, 26)))]);
    }

    let split_stmts = ["PL_A", "PL_B"]
        .into_iter()
        .map(|pl| RoutePolicyStatement {
            match_prefix_lists: vec![pl.to_string()],
            set_local_preference: Some(250),
            set_metric: Some(10),
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        })
        .collect();
    insert_policy(&mut cfg, "POL_SPLIT", split_stmts);

    let mut b1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    b1.sequence = Some(10);
    b1.match_prefix_lists = vec!["PL_COMBINED".to_string()];
    b1.set_local_preference = Some(250);
    b1.continue_seq = Some(0);

    let mut b2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    b2.sequence = Some(20);
    b2.match_prefix_lists = vec!["PL_COMBINED".to_string()];
    b2.set_metric = Some(10);
    insert_policy(&mut cfg, "POL_MERGED", vec![b1, b2]);

    assert!(
        compare_route_policies(&cfg, "POL_SPLIT", "POL_MERGED", &BgpRouteConstraints::new())
            .is_none()
    );
}

#[test]
fn compare_route_policies_catches_subtle_metric_and_community_delete_divergences() {
    let mut cfg = NeutralConfig::default();
    for (name, med) in [("MED_10", 10), ("MED_20", 20)] {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.set_metric = Some(med);
        insert_policy(&mut cfg, name, vec![s]);
    }

    let med_diff = compare_route_policies(&cfg, "MED_10", "MED_20", &BgpRouteConstraints::new())
        .expect("must detect MED divergence");
    assert_eq!(
        (med_diff.action_a, med_diff.action_b),
        (RoutePolicyAction::Permit, RoutePolicyAction::Permit)
    );
    assert_eq!(med_diff.output_a.as_ref().expect("a").med, 10);
    assert_eq!(med_diff.output_b.as_ref().expect("b").med, 20);
    assert!(med_diff.differences.iter().any(|d| d.contains("med")));

    insert_community_list(&mut cfg, "NO_EXPORT_LIST", &["65000:999"]);
    let mut c_del = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    c_del.delete_communities = vec!["NO_EXPORT_LIST".to_string()];
    insert_policy(&mut cfg, "COMM_DEL", vec![c_del]);
    insert_policy(
        &mut cfg,
        "COMM_KEEP",
        vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
    );

    let comm_diff =
        compare_route_policies(&cfg, "COMM_DEL", "COMM_KEEP", &BgpRouteConstraints::new())
            .expect("must detect community-delete divergence");
    assert!(comm_diff.input_route.communities.contains("65000:999"));
    assert!(
        !comm_diff
            .output_a
            .as_ref()
            .expect("a")
            .communities
            .contains("65000:999")
    );
    assert!(
        comm_diff
            .output_b
            .as_ref()
            .expect("b")
            .communities
            .contains("65000:999")
    );
}

#[test]
fn compare_route_policies_catches_set_vs_add_community_via_sentinel() {
    let mut cfg = NeutralConfig::default();
    let mut set_c = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    set_c.set_communities = vec!["65001:100".to_string()];
    let mut add_c = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    add_c.add_communities = vec!["65001:100".to_string()];
    insert_policy(&mut cfg, "SET_COMM", vec![set_c]);
    insert_policy(&mut cfg, "ADD_COMM", vec![add_c]);

    let diff = compare_route_policies(&cfg, "SET_COMM", "ADD_COMM", &BgpRouteConstraints::new())
        .expect("set_communities vs add_communities diverges");
    assert_eq!(diff.output_a.as_ref().expect("a").communities.len(), 1);
    assert!(diff.output_b.as_ref().expect("b").communities.len() >= 2);
}

#[test]
fn supports_acls_as_path_lists_negated_predicates_and_ipv6() {
    let mut cfg = NeutralConfig::default();

    let mut acl_line = empty_acl_line(AclAction::Permit);
    acl_line.sequence = Some(10);
    acl_line.src_prefix = Some(v4("203.0.113.0/24"));
    acl_line.dst_prefix = Some(v4("255.255.255.0/32"));
    insert_acl(&mut cfg, "ACL_203", vec![acl_line]);

    cfg.policy_mut().as_path_lists.insert(
        "AP_TRANSIT".to_string(),
        AsPathAccessList {
            name: "AP_TRANSIT".to_string(),
            entries: vec![AsPathAccessListEntry {
                action: AclAction::Permit,
                regex: "^65001_".to_string(),
            }],
        },
    );
    cfg.policy_mut().community_lists.insert(
        "EXP_COMM".to_string(),
        CommunityList {
            name: "EXP_COMM".to_string(),
            expanded: true,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["^65001:.*$".to_string()],
            }],
        },
    );

    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_acls = vec!["ACL_203".to_string()];
    stmt.match_as_path_lists = vec!["AP_TRANSIT".to_string()];
    stmt.match_not_as_path_regex = Some("_65009_".to_string());
    stmt.match_as_path_length_le = Some(3);
    stmt.match_communities = vec!["EXP_COMM".to_string()];
    stmt.match_not_communities = vec!["65001:999".to_string()];
    stmt.set_next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    insert_policy(&mut cfg, "COMPLEX_V4", vec![stmt]);

    let w = search_route_policy(
        &cfg,
        "COMPLEX_V4",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        None,
    )
    .expect("complex policy should be satisfiable");
    assert_eq!(w.input_route.prefix, p4("203.0.113.0/24"));
    assert_eq!(w.input_route.as_path.first(), Some(&65001));
    assert!(!w.input_route.as_path.contains(&65009));
    assert_eq!(
        w.output_route.as_ref().expect("out").next_hop,
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))
    );
}

#[test]
fn supports_ipv6_prefix_space_and_match_not_prefix_lists() {
    let mut cfg = NeutralConfig::default();
    insert_prefix_list(
        &mut cfg,
        "V6_DENY",
        vec![pl_entry(10, "2001:db8:1::/48", Some((48, 64)))],
    );
    let mut v6_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    v6_stmt.match_not_prefix_lists = vec!["V6_DENY".to_string()];
    insert_policy(&mut cfg, "V6_POL", vec![v6_stmt]);

    let v6_input = BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::with_range(
        p6("2001:db8::/32"),
        48..=48,
    ));
    let v6_w = search_route_policy(&cfg, "V6_POL", &v6_input, RoutePolicyAction::Permit, None)
        .expect("IPv6 prefix outside 2001:db8:1::/48 should be permitted");
    assert_ne!(v6_w.input_route.prefix, p6("2001:db8:1::/48"));
}

#[test]
fn compare_peer_group_policies_checks_inbound_and_outbound() {
    let mut cfg = NeutralConfig::default();
    for name in ["IN_A", "IN_B"] {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.set_local_preference = Some(200);
        insert_policy(&mut cfg, name, vec![s]);
    }
    for (name, prep) in [("OUT_A", vec![65001]), ("OUT_B", vec![65001, 65001])] {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.set_as_path_prepend = prep;
        insert_policy(&mut cfg, name, vec![s]);
    }

    let mut pg_a = BgpPeerGroup::new("TRANSIT_PRIMARY");
    pg_a.import_policy = Some("IN_A".to_string());
    pg_a.export_policy = Some("OUT_A".to_string());
    let mut pg_b = BgpPeerGroup::new("TRANSIT_BACKUP");
    pg_b.import_policy_chain = vec!["IN_B".to_string()];
    pg_b.export_policy = Some("OUT_B".to_string());

    let mut bgp = BgpProcess::new(65001);
    bgp.peer_groups.insert(pg_a.name.clone(), pg_a);
    bgp.peer_groups.insert(pg_b.name.clone(), pg_b);
    cfg.routing.bgp_processes.push(bgp);

    assert!(
        compare_peer_group_policies(
            &cfg,
            "TRANSIT_PRIMARY",
            "TRANSIT_BACKUP",
            RoutePolicyDirection::In
        )
        .is_none()
    );

    let out_diff = compare_peer_group_policies(
        &cfg,
        "TRANSIT_PRIMARY",
        "TRANSIT_BACKUP",
        RoutePolicyDirection::Out,
    )
    .expect("outbound AS-path prepend divergence must be caught");
    assert!(out_diff.differences.iter().any(|d| d.contains("as_path")));

    let restricted =
        BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::exact(p4("192.0.2.0/24")));
    let out_diff_r = compare_peer_group_policies_with_input(
        &cfg,
        "TRANSIT_PRIMARY",
        "TRANSIT_BACKUP",
        RoutePolicyDirection::Out,
        &restricted,
    )
    .expect("restricted outbound divergence");
    assert_eq!(out_diff_r.input_route.prefix, p4("192.0.2.0/24"));
}
