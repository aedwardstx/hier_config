//! Comprehensive unit and integration tests for the pure-Rust Minesweeper
//! symbolic BGP route-policy verification engine (`hier_config_dataplane::minesweeper`).
//!
//! All test IP addresses strictly use RFC 5737 (IPv4) and RFC 3849 (IPv6) ranges.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{
    BgpRouteConstraints, PrefixSpaceConstraint, RoutePolicyDirection, SearchRoutePolicyQuery,
    compare_peer_group_policies, compare_peer_group_policies_with_input, compare_route_policies,
    search_route_policy,
};
use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, AsPathAccessListEntry, BgpOrigin, BgpPeerGroup,
    BgpProcess, CommunityList, CommunityListEntry, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix,
    NeutralConfig, PrefixList, PrefixListEntry, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, evaluate_route_policy_full,
};

fn p4(s: &str) -> IpPrefix {
    s.parse::<IpPrefix>().expect("valid IPv4 prefix")
}

fn p6(s: &str) -> IpPrefix {
    s.parse::<IpPrefix>().expect("valid IPv6 prefix")
}

fn v4(s: &str) -> Ipv4Prefix {
    s.parse::<Ipv4Prefix>().expect("valid Ipv4Prefix")
}

#[test]
fn finds_witness_prefix_slipping_through_overly_broad_permit() {
    let mut cfg = NeutralConfig::default();
    cfg.policy_mut().prefix_lists.insert(
        "DENY_LOWER_HALF".to_string(),
        PrefixList {
            name: "DENY_LOWER_HALF".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("192.0.2.0/25"),
                min_prefix_len: Some(25),
                max_prefix_len: Some(32),
            }],
        },
    );
    cfg.policy_mut().prefix_lists.insert(
        "ALLOW_WHOLE_BLOCK".to_string(),
        PrefixList {
            name: "ALLOW_WHOLE_BLOCK".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("192.0.2.0/24"),
                min_prefix_len: Some(24),
                max_prefix_len: Some(32),
            }],
        },
    );

    let mut deny_stmt = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    deny_stmt.sequence = Some(10);
    deny_stmt.match_prefix_lists = vec!["DENY_LOWER_HALF".to_string()];

    let mut permit_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    permit_stmt.sequence = Some(20);
    permit_stmt.match_prefix_lists = vec!["ALLOW_WHOLE_BLOCK".to_string()];
    permit_stmt.set_local_preference = Some(150);

    cfg.policy_mut().route_policies.insert(
        "EDGE_IN".to_string(),
        RoutePolicy {
            name: "EDGE_IN".to_string(),
            statements: vec![deny_stmt, permit_stmt],
        },
    );

    // Search for any route in 192.0.2.0/24 (lengths 25..=32) that still gets permitted!
    let input = BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::with_range(
        p4("192.0.2.0/24"),
        25..=32,
    ));

    let witness = search_route_policy(&cfg, "EDGE_IN", &input, RoutePolicyAction::Permit, None)
        .expect("upper half 192.0.2.128/25..32 slips through");

    assert_eq!(witness.action, RoutePolicyAction::Permit);
    assert!(input.matches(&witness.input_route));
    let out = witness.output_route.as_ref().expect("permitted output");
    assert_eq!(out.local_preference, 150);
    assert_eq!(witness.differences.len(), 1);

    // Independent check with evaluate_route_policy_full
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
    cfg.policy_mut().prefix_lists.insert(
        "BOGONS".to_string(),
        PrefixList {
            name: "BOGONS".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("198.51.100.0/24"),
                min_prefix_len: Some(24),
                max_prefix_len: Some(32),
            }],
        },
    );
    cfg.policy_mut().community_lists.insert(
        "BLACKHOLE".to_string(),
        CommunityList {
            name: "BLACKHOLE".to_string(),
            expanded: false,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["65000:666".to_string()],
            }],
        },
    );

    let mut deny_bogon = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    deny_bogon.match_prefix_lists = vec!["BOGONS".to_string()];

    let mut deny_bh = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    deny_bh.match_communities = vec!["BLACKHOLE".to_string()];

    let permit_rest = RoutePolicyStatement::new(RoutePolicyAction::Permit);

    cfg.policy_mut().route_policies.insert(
        "STRICT_IN".to_string(),
        RoutePolicy {
            name: "STRICT_IN".to_string(),
            statements: vec![deny_bogon, deny_bh, permit_rest],
        },
    );

    // 1. Target prefix space completely blocked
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

    // 2. Target community completely blocked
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

    // 3. Searching for Deny on bogon_input succeeds
    let deny_witness = search_route_policy(
        &cfg,
        "STRICT_IN",
        &bogon_input,
        RoutePolicyAction::Deny,
        None,
    )
    .expect("bogon should be denied");
    assert_eq!(deny_witness.action, RoutePolicyAction::Deny);
    assert!(deny_witness.output_route.is_none());
}

#[test]
fn output_constraint_checking_finds_violation_and_proves_fix() {
    let mut cfg = NeutralConfig::default();

    // Buggy policy: sets LP=200 on 192.0.2.0/24, but forgets to set LP=200 on 203.0.113.0/24
    // and never strips forbidden community 65000:666!
    cfg.policy_mut().prefix_lists.insert(
        "CUST_A".to_string(),
        PrefixList {
            name: "CUST_A".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("192.0.2.0/24"),
                min_prefix_len: None,
                max_prefix_len: None,
            }],
        },
    );

    let mut s1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s1.match_prefix_lists = vec!["CUST_A".to_string()];
    s1.set_local_preference = Some(200);
    s1.delete_communities = vec!["65000:666".to_string()];

    let mut s2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s2.set_local_preference = Some(200);
    // Bug: forgets to delete 65000:666 on fallback permit!

    cfg.policy_mut().route_policies.insert(
        "BUGGY_LP_STRIP".to_string(),
        RoutePolicy {
            name: "BUGGY_LP_STRIP".to_string(),
            statements: vec![s1.clone(), s2],
        },
    );

    // Desired invariant: every permitted route must have LP == 200 AND must NOT carry 65000:666.
    let desired_output = BgpRouteConstraints::new()
        .with_local_preference(200..=200)
        .with_forbidden_community("65000:666");

    let query = SearchRoutePolicyQuery::new(
        "BUGGY_LP_STRIP",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(desired_output.clone());

    let leak = query
        .execute(&cfg)
        .expect("should find route that still carries 65000:666");
    let leak_out = leak.output_route.as_ref().expect("permitted");
    assert!(leak_out.communities.contains("65000:666"));

    // Now fix the policy so both clauses set LP=200 and delete 65000:666.
    let mut s2_fixed = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s2_fixed.set_local_preference = Some(200);
    s2_fixed.delete_communities = vec!["65000:666".to_string()];

    cfg.policy_mut().route_policies.insert(
        "FIXED_LP_STRIP".to_string(),
        RoutePolicy {
            name: "FIXED_LP_STRIP".to_string(),
            statements: vec![s1, s2_fixed],
        },
    );

    let fixed_query = SearchRoutePolicyQuery::new(
        "FIXED_LP_STRIP",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(desired_output);
    assert!(
        fixed_query.execute(&cfg).is_none(),
        "fixed policy must satisfy output invariant for ALL routes"
    );
}

#[test]
fn continue_seq_and_call_policy_chaining() {
    let mut cfg = NeutralConfig::default();

    // Sub-policy: requires community 65100:10 and sets tag=777, origin=Igp
    let mut sub_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    sub_stmt.match_communities = vec!["65100:10".to_string()];
    sub_stmt.set_tag = Some(777);
    sub_stmt.set_origin = Some(BgpOrigin::Igp);

    cfg.policy_mut().route_policies.insert(
        "SUB_TAGGER".to_string(),
        RoutePolicy {
            name: "SUB_TAGGER".to_string(),
            statements: vec![sub_stmt],
        },
    );

    // Main policy:
    // seq 10: add community 65100:10, prepend [65100], continue 30 (skips seq 20 deny!)
    // seq 20: deny all (skipped by continue 30!)
    // seq 30: match AS-path length >= 3, call SUB_TAGGER, set MED=40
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

    cfg.policy_mut().route_policies.insert(
        "MAIN_CHAIN".to_string(),
        RoutePolicy {
            name: "MAIN_CHAIN".to_string(),
            statements: vec![main_10, main_20, main_30],
        },
    );

    // Search for a route whose output has tag=777, med=40, and AS-path length >= 3.
    let out_constraints = BgpRouteConstraints::new()
        .with_tag(777..=777)
        .with_med(40..=40)
        .with_origins(BTreeSet::from([BgpOrigin::Igp]))
        .with_required_community("65100:10")
        .with_as_path_length(3..=10);

    let witness = search_route_policy(
        &cfg,
        "MAIN_CHAIN",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_constraints),
    )
    .expect("chained continue_seq + call_policy should produce witness");

    let out = witness.output_route.as_ref().expect("permitted");
    assert_eq!(out.tag, 777);
    assert_eq!(out.med, 40);
    assert_eq!(out.origin, BgpOrigin::Igp);
    assert!(out.communities.contains("65100:10"));
    assert!(out.as_path.len() >= 3);
    assert_eq!(out.as_path[0], 65100);
}

#[test]
fn compare_route_policies_proves_equivalence_of_differently_structured_policies() {
    let mut cfg = NeutralConfig::default();

    cfg.policy_mut().prefix_lists.insert(
        "PL_A".to_string(),
        PrefixList {
            name: "PL_A".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("192.0.2.0/25"),
                min_prefix_len: Some(25),
                max_prefix_len: Some(26),
            }],
        },
    );
    cfg.policy_mut().prefix_lists.insert(
        "PL_B".to_string(),
        PrefixList {
            name: "PL_B".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("192.0.2.128/25"),
                min_prefix_len: Some(25),
                max_prefix_len: Some(26),
            }],
        },
    );
    cfg.policy_mut().prefix_lists.insert(
        "PL_COMBINED".to_string(),
        PrefixList {
            name: "PL_COMBINED".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("192.0.2.0/24"),
                min_prefix_len: Some(25),
                max_prefix_len: Some(26),
            }],
        },
    );

    // Policy A: two separate clauses for lower/upper /25..26, both setting LP=250 & MED=10
    let mut a1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    a1.match_prefix_lists = vec!["PL_A".to_string()];
    a1.set_local_preference = Some(250);
    a1.set_metric = Some(10);

    let mut a2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    a2.match_prefix_lists = vec!["PL_B".to_string()];
    a2.set_local_preference = Some(250);
    a2.set_metric = Some(10);

    cfg.policy_mut().route_policies.insert(
        "POL_SPLIT".to_string(),
        RoutePolicy {
            name: "POL_SPLIT".to_string(),
            statements: vec![a1, a2],
        },
    );

    // Policy B: single clause for 192.0.2.0/24 ge 25 le 26 using continue_seq to set LP & MED
    let mut b1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    b1.sequence = Some(10);
    b1.match_prefix_lists = vec!["PL_COMBINED".to_string()];
    b1.set_local_preference = Some(250);
    b1.continue_seq = Some(0);

    let mut b2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    b2.sequence = Some(20);
    b2.match_prefix_lists = vec!["PL_COMBINED".to_string()];
    b2.set_metric = Some(10);

    cfg.policy_mut().route_policies.insert(
        "POL_MERGED".to_string(),
        RoutePolicy {
            name: "POL_MERGED".to_string(),
            statements: vec![b1, b2],
        },
    );

    let diff = compare_route_policies(&cfg, "POL_SPLIT", "POL_MERGED", &BgpRouteConstraints::new());
    assert!(
        diff.is_none(),
        "split and merged policies should be proven equivalent: {diff:?}"
    );
}

#[test]
fn compare_route_policies_catches_subtle_metric_and_community_delete_divergences() {
    let mut cfg = NeutralConfig::default();

    // Case 1: subtle set_metric divergence (10 vs 20)
    let mut m1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    m1.set_metric = Some(10);
    let mut m2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    m2.set_metric = Some(20);

    cfg.policy_mut().route_policies.insert(
        "MED_10".to_string(),
        RoutePolicy {
            name: "MED_10".to_string(),
            statements: vec![m1],
        },
    );
    cfg.policy_mut().route_policies.insert(
        "MED_20".to_string(),
        RoutePolicy {
            name: "MED_20".to_string(),
            statements: vec![m2],
        },
    );

    let med_diff = compare_route_policies(&cfg, "MED_10", "MED_20", &BgpRouteConstraints::new())
        .expect("must detect MED divergence");
    assert_eq!(med_diff.action_a, RoutePolicyAction::Permit);
    assert_eq!(med_diff.action_b, RoutePolicyAction::Permit);
    assert_eq!(med_diff.output_a.as_ref().expect("out a").med, 10);
    assert_eq!(med_diff.output_b.as_ref().expect("out b").med, 20);
    assert!(med_diff.differences.iter().any(|d| d.contains("med")));

    // Case 2: subtle community-delete divergence
    cfg.policy_mut().community_lists.insert(
        "NO_EXPORT_LIST".to_string(),
        CommunityList {
            name: "NO_EXPORT_LIST".to_string(),
            expanded: false,
            entries: vec![CommunityListEntry {
                action: AclAction::Permit,
                communities: vec!["65000:999".to_string()],
            }],
        },
    );

    let mut c_del = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    c_del.delete_communities = vec!["NO_EXPORT_LIST".to_string()];

    let c_keep = RoutePolicyStatement::new(RoutePolicyAction::Permit);

    cfg.policy_mut().route_policies.insert(
        "COMM_DEL".to_string(),
        RoutePolicy {
            name: "COMM_DEL".to_string(),
            statements: vec![c_del],
        },
    );
    cfg.policy_mut().route_policies.insert(
        "COMM_KEEP".to_string(),
        RoutePolicy {
            name: "COMM_KEEP".to_string(),
            statements: vec![c_keep],
        },
    );

    let comm_diff =
        compare_route_policies(&cfg, "COMM_DEL", "COMM_KEEP", &BgpRouteConstraints::new())
            .expect("must detect community-delete divergence");
    assert!(comm_diff.input_route.communities.contains("65000:999"));
    assert!(
        !comm_diff
            .output_a
            .as_ref()
            .expect("out a")
            .communities
            .contains("65000:999")
    );
    assert!(
        comm_diff
            .output_b
            .as_ref()
            .expect("out b")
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

    cfg.policy_mut().route_policies.insert(
        "SET_COMM".to_string(),
        RoutePolicy {
            name: "SET_COMM".to_string(),
            statements: vec![set_c],
        },
    );
    cfg.policy_mut().route_policies.insert(
        "ADD_COMM".to_string(),
        RoutePolicy {
            name: "ADD_COMM".to_string(),
            statements: vec![add_c],
        },
    );

    let sentinel_diff =
        compare_route_policies(&cfg, "SET_COMM", "ADD_COMM", &BgpRouteConstraints::new())
            .expect("set_communities vs add_communities diverges when unrelated community present");
    assert_eq!(
        sentinel_diff
            .output_a
            .as_ref()
            .expect("out a")
            .communities
            .len(),
        1
    );
    assert!(
        sentinel_diff
            .output_b
            .as_ref()
            .expect("out b")
            .communities
            .len()
            >= 2
    );
}

#[test]
fn supports_acls_as_path_lists_negated_predicates_and_ipv6() {
    let mut cfg = NeutralConfig::default();

    // Extended ACL matching 203.0.113.0/24 specifically
    cfg.security_mut().ipv4_acls.insert(
        "ACL_203".to_string(),
        IpAccessList {
            name: "ACL_203".to_string(),
            lines: vec![AclLine {
                name: None,
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: Some(v4("203.0.113.0/24")),
                dst_prefix: Some(v4("255.255.255.0/32")),
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                dscps: Vec::new(),
                ttl: None,
                tracked: false,
                interface_match: None,
            }],
        },
    );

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

    cfg.policy_mut().route_policies.insert(
        "COMPLEX_V4".to_string(),
        RoutePolicy {
            name: "COMPLEX_V4".to_string(),
            statements: vec![stmt],
        },
    );

    let w = search_route_policy(
        &cfg,
        "COMPLEX_V4",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        None,
    )
    .expect("complex ACL + AS-path + expanded community policy should be satisfiable");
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

    cfg.policy_mut().prefix_lists.insert(
        "V6_DENY".to_string(),
        PrefixList {
            name: "V6_DENY".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p6("2001:db8:1::/48"),
                min_prefix_len: Some(48),
                max_prefix_len: Some(64),
            }],
        },
    );
    let mut v6_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    v6_stmt.match_not_prefix_lists = vec!["V6_DENY".to_string()];
    cfg.policy_mut().route_policies.insert(
        "V6_POL".to_string(),
        RoutePolicy {
            name: "V6_POL".to_string(),
            statements: vec![v6_stmt],
        },
    );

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

    let mut p_in_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    p_in_a.set_local_preference = Some(200);
    let mut p_in_b = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    p_in_b.set_local_preference = Some(200);
    let mut p_out_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    p_out_a.set_as_path_prepend = vec![65001];
    let mut p_out_b = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    p_out_b.set_as_path_prepend = vec![65001, 65001];

    cfg.policy_mut().route_policies.insert(
        "IN_A".to_string(),
        RoutePolicy {
            name: "IN_A".to_string(),
            statements: vec![p_in_a],
        },
    );
    cfg.policy_mut().route_policies.insert(
        "IN_B".to_string(),
        RoutePolicy {
            name: "IN_B".to_string(),
            statements: vec![p_in_b],
        },
    );
    cfg.policy_mut().route_policies.insert(
        "OUT_A".to_string(),
        RoutePolicy {
            name: "OUT_A".to_string(),
            statements: vec![p_out_a],
        },
    );
    cfg.policy_mut().route_policies.insert(
        "OUT_B".to_string(),
        RoutePolicy {
            name: "OUT_B".to_string(),
            statements: vec![p_out_b],
        },
    );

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

    // Inbound policies are equivalent (even though pg_b uses import_policy_chain)
    assert!(
        compare_peer_group_policies(
            &cfg,
            "TRANSIT_PRIMARY",
            "TRANSIT_BACKUP",
            RoutePolicyDirection::In,
        )
        .is_none()
    );

    // Outbound policies diverge (1x prepend vs 2x prepend)
    let out_diff = compare_peer_group_policies(
        &cfg,
        "TRANSIT_PRIMARY",
        "TRANSIT_BACKUP",
        RoutePolicyDirection::Out,
    )
    .expect("outbound AS-path prepend divergence must be caught");
    assert!(out_diff.differences.iter().any(|d| d.contains("as_path")));

    // Restricted input variant also detects the divergence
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
