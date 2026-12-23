//! Comprehensive unit and integration tests for the pure-Rust Minesweeper
//! symbolic BGP route-policy verification engine (`hier_config_minesweeper`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{
    AclAction, BgpOrigin, BgpPeerGroup, BgpProcess, CommunityList, CommunityListEntry,
    NeutralConfig, RoutePolicyAction, RoutePolicyStatement,
};
use hier_config_minesweeper::{
    PrefixSpaceConstraint, RoutePolicyDirection, compare_peer_group_policies,
    compare_peer_group_policies_with_input, compare_route_policies,
};

use crate::common::{
    add_as_path_list, add_pl, brc, deny_rp, empty_acl_line, eval_rp, insert_acl,
    insert_community_list, insert_permit_policy, insert_policy, ip_pfx as p4, ip_pfx as p6,
    permit_rp, rp_stmt, v4_pfx as v4, violated_rp,
};

#[test]
fn finds_witness_prefix_slipping_through_overly_broad_permit() {
    let mut cfg = NeutralConfig::default();
    add_pl(&mut cfg, "DENY_LOWER_HALF", "192.0.2.0/25", Some((25, 32)));
    add_pl(
        &mut cfg,
        "ALLOW_WHOLE_BLOCK",
        "192.0.2.0/24",
        Some((24, 32)),
    );
    let deny_stmt = rp_stmt(RoutePolicyAction::Deny, |s| {
        s.sequence = Some(10);
        s.match_prefix_lists = vec!["DENY_LOWER_HALF".into()];
    });
    let permit_stmt = rp_stmt(RoutePolicyAction::Permit, |s| {
        s.sequence = Some(20);
        s.match_prefix_lists = vec!["ALLOW_WHOLE_BLOCK".into()];
        s.set_local_preference = Some(150);
    });
    insert_policy(&mut cfg, "EDGE_IN", vec![deny_stmt, permit_stmt]);

    let psc = PrefixSpaceConstraint::with_range(p4("192.0.2.0/24"), 25..=32);
    let input = brc().with_prefix(psc);
    let witness = permit_rp(&cfg, "EDGE_IN", &input, None).expect("upper half slips through");
    assert_eq!(witness.action, RoutePolicyAction::Permit);
    assert!(input.matches(&witness.input_route));
    assert_eq!(
        witness.output_route.as_ref().expect("out").local_preference,
        150
    );
    assert_eq!(witness.differences.len(), 1);

    let mut ctx = witness.input_route.to_policy_context();
    assert!(eval_rp(&cfg, "EDGE_IN", &mut ctx));
}

#[test]
fn proves_unsat_when_deny_blocks_all_target_prefixes_and_communities() {
    let mut cfg = NeutralConfig::default();
    add_pl(&mut cfg, "BOGONS", "198.51.100.0/24", Some((24, 32)));
    insert_community_list(&mut cfg, "BLACKHOLE", &["65000:666"]);

    let deny_bogon = rp_stmt(RoutePolicyAction::Deny, |s| {
        s.match_prefix_lists = vec!["BOGONS".into()];
    });
    let deny_bh = rp_stmt(RoutePolicyAction::Deny, |s| {
        s.match_communities = vec!["BLACKHOLE".into()];
    });
    insert_policy(
        &mut cfg,
        "STRICT_IN",
        vec![
            deny_bogon,
            deny_bh,
            RoutePolicyStatement::new(RoutePolicyAction::Permit),
        ],
    );

    let bogon_input = brc().with_prefix(PrefixSpaceConstraint::subtree(p4("198.51.100.0/24")));
    assert!(permit_rp(&cfg, "STRICT_IN", &bogon_input, None).is_none());
    let bh_input = brc().with_required_community("65000:666");
    assert!(permit_rp(&cfg, "STRICT_IN", &bh_input, None).is_none());

    let deny_w = deny_rp(&cfg, "STRICT_IN", &bogon_input).expect("bogon should be denied");
    assert_eq!(deny_w.action, RoutePolicyAction::Deny);
    assert!(deny_w.output_route.is_none());
}

#[test]
fn output_constraint_checking_finds_violation_and_proves_fix() {
    let mut cfg = NeutralConfig::default();
    add_pl(&mut cfg, "CUST_A", "192.0.2.0/24", None);
    let s1 = rp_stmt(RoutePolicyAction::Permit, |s| {
        s.match_prefix_lists = vec!["CUST_A".into()];
        s.set_local_preference = Some(200);
        s.delete_communities = vec!["65000:666".into()];
    });
    let s2 = rp_stmt(RoutePolicyAction::Permit, |s| {
        s.set_local_preference = Some(200);
    });
    insert_policy(&mut cfg, "BUGGY_LP_STRIP", vec![s1.clone(), s2]);

    let desired = brc()
        .with_local_preference(200..=200)
        .with_forbidden_community("65000:666");
    let leak = violated_rp(&cfg, "BUGGY_LP_STRIP", brc(), desired.clone()).expect("must find leak");
    assert!(
        leak.output_route
            .as_ref()
            .expect("ok")
            .communities
            .contains("65000:666")
    );

    let s2_fixed = rp_stmt(RoutePolicyAction::Permit, |s| {
        s.set_local_preference = Some(200);
        s.delete_communities = vec!["65000:666".into()];
    });
    insert_policy(&mut cfg, "FIXED_LP_STRIP", vec![s1, s2_fixed]);
    assert!(violated_rp(&cfg, "FIXED_LP_STRIP", brc(), desired).is_none());
}

#[test]
fn continue_seq_and_call_policy_chaining() {
    let mut cfg = NeutralConfig::default();
    insert_permit_policy(&mut cfg, "SUB_TAGGER", |s| {
        s.match_communities = vec!["65100:10".into()];
        s.set_tag = Some(777);
        s.set_origin = Some(BgpOrigin::Igp);
    });
    insert_policy(
        &mut cfg,
        "MAIN_CHAIN",
        vec![
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.sequence = Some(10);
                s.add_communities = vec!["65100:10".into()];
                s.set_as_path_prepend = vec![65100];
                s.continue_seq = Some(30);
            }),
            rp_stmt(RoutePolicyAction::Deny, |s| s.sequence = Some(20)),
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.sequence = Some(30);
                s.match_as_path_length_ge = Some(3);
                s.call_policy = Some("SUB_TAGGER".into());
                s.set_metric = Some(40);
            }),
        ],
    );

    let out_c = brc()
        .with_tag(777..=777)
        .with_med(40..=40)
        .with_origins(BTreeSet::from([BgpOrigin::Igp]))
        .with_required_community("65100:10")
        .with_as_path_length(3..=10);

    let w = permit_rp(&cfg, "MAIN_CHAIN", &brc(), Some(&out_c)).expect("chained witness");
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
        add_pl(&mut cfg, name, pfx, Some((25, 26)));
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

    insert_policy(
        &mut cfg,
        "POL_MERGED",
        vec![
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.sequence = Some(10);
                s.match_prefix_lists = vec!["PL_COMBINED".into()];
                s.set_local_preference = Some(250);
                s.continue_seq = Some(0);
            }),
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.sequence = Some(20);
                s.match_prefix_lists = vec!["PL_COMBINED".into()];
                s.set_metric = Some(10);
            }),
        ],
    );

    assert!(compare_route_policies(&cfg, "POL_SPLIT", "POL_MERGED", &brc()).is_none());
}

#[test]
fn compare_route_policies_catches_subtle_metric_and_community_delete_divergences() {
    let mut cfg = NeutralConfig::default();
    for (name, med) in [("MED_10", 10), ("MED_20", 20)] {
        insert_permit_policy(&mut cfg, name, |s| s.set_metric = Some(med));
    }

    let med_diff =
        compare_route_policies(&cfg, "MED_10", "MED_20", &brc()).expect("must detect MED diff");
    assert_eq!(
        (med_diff.action_a, med_diff.action_b),
        (RoutePolicyAction::Permit, RoutePolicyAction::Permit)
    );
    assert_eq!(med_diff.output_a.as_ref().expect("a").med, 10);
    assert_eq!(med_diff.output_b.as_ref().expect("b").med, 20);
    assert!(med_diff.differences.iter().any(|d| d.contains("med")));

    insert_community_list(&mut cfg, "NO_EXPORT_LIST", &["65000:999"]);
    insert_permit_policy(&mut cfg, "COMM_DEL", |s| {
        s.delete_communities = vec!["NO_EXPORT_LIST".into()];
    });
    insert_permit_policy(&mut cfg, "COMM_KEEP", |_| {});

    let comm_diff = compare_route_policies(&cfg, "COMM_DEL", "COMM_KEEP", &brc())
        .expect("must detect community-delete divergence");
    assert!(comm_diff.input_route.communities.contains("65000:999"));
    assert!(
        !comm_diff
            .output_a
            .expect("a")
            .communities
            .contains("65000:999")
    );
    assert!(
        comm_diff
            .output_b
            .expect("b")
            .communities
            .contains("65000:999")
    );
}

#[test]
fn compare_route_policies_catches_set_vs_add_community_via_sentinel() {
    let mut cfg = NeutralConfig::default();
    insert_permit_policy(&mut cfg, "SET_COMM", |s| {
        s.set_communities = vec!["65001:100".into()];
    });
    insert_permit_policy(&mut cfg, "ADD_COMM", |s| {
        s.add_communities = vec!["65001:100".into()];
    });

    let diff = compare_route_policies(&cfg, "SET_COMM", "ADD_COMM", &brc())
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

    add_as_path_list(&mut cfg, "AP_TRANSIT", "^65001_");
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

    insert_permit_policy(&mut cfg, "COMPLEX_V4", |stmt| {
        stmt.match_acls = vec!["ACL_203".into()];
        stmt.match_as_path_lists = vec!["AP_TRANSIT".into()];
        stmt.match_not_as_path_regex = Some("_65009_".into());
        stmt.match_as_path_length_le = Some(3);
        stmt.match_communities = vec!["EXP_COMM".into()];
        stmt.match_not_communities = vec!["65001:999".into()];
        stmt.set_next_hop = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    });

    let w = permit_rp(&cfg, "COMPLEX_V4", &brc(), None).expect("complex policy satisfiable");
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
    add_pl(&mut cfg, "V6_DENY", "2001:db8:1::/48", Some((48, 64)));
    insert_permit_policy(&mut cfg, "V6_POL", |s| {
        s.match_not_prefix_lists = vec!["V6_DENY".into()];
    });

    let psc = PrefixSpaceConstraint::with_range(p6("2001:db8::/32"), 48..=48);
    let v6_input = brc().with_prefix(psc);
    let v6_w = permit_rp(&cfg, "V6_POL", &v6_input, None).expect("v6 outside /48 permitted");
    assert_ne!(v6_w.input_route.prefix, p6("2001:db8:1::/48"));
}

#[test]
fn compare_peer_group_policies_checks_inbound_and_outbound() {
    let mut cfg = NeutralConfig::default();
    for name in ["IN_A", "IN_B"] {
        insert_permit_policy(&mut cfg, name, |s| s.set_local_preference = Some(200));
    }
    for (name, prep) in [("OUT_A", vec![65001]), ("OUT_B", vec![65001, 65001])] {
        insert_permit_policy(&mut cfg, name, |s| s.set_as_path_prepend = prep);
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
    cfg.routing_mut().bgp_processes.push(bgp);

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

    let restricted = brc().with_prefix(PrefixSpaceConstraint::exact(p4("192.0.2.0/24")));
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

// ---------------------------------------------------------------------------
// Phase 5 Tests: DAG-Merged TransferSummary, Complete EffectivePeerPolicy,
// Full Attribute Parity, Multi-Witness Search, and Strict Replay Gate
// ---------------------------------------------------------------------------

#[test]
fn phase5_dag_merged_25_stage_continue_diamond_compiles_in_milliseconds() {
    use std::time::Instant;

    use hier_config_ir::TermFlow;
    use hier_config_minesweeper::{SearchRoutePolicyQuery, try_search_route_policy};

    let mut cfg = NeutralConfig::default();
    let mut stmts = Vec::new();
    for i in 0..25u32 {
        let mut s = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        s.sequence = Some((i + 1) * 10);
        s.match_communities = vec![format!("65100:{i:03}")];
        s.add_communities = vec![format!("65200:{i:03}")];
        s.fallthrough = true;
        s.on_match = TermFlow::NextTerm {
            target_seq: None,
            match_original: false,
        };
        stmts.push(s);
    }
    let mut final_permit = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    final_permit.sequence = Some(1000);
    stmts.push(final_permit);
    insert_policy(&mut cfg, "DIAMOND_25", stmts);

    let out_c = brc()
        .with_required_community("65200:000")
        .with_required_community("65200:012")
        .with_required_community("65200:024")
        .with_forbidden_community("65200:005");
    let query = SearchRoutePolicyQuery::new("DIAMOND_25", brc(), RoutePolicyAction::Permit)
        .with_output(out_c);

    let t0 = Instant::now();
    let (witness, telemetry) = try_search_route_policy(&cfg, &query).expect("must not hit budget");
    let elapsed = t0.elapsed();

    assert!(
        elapsed.as_millis() < 250,
        "25-stage diamond must collapse via DAG merging, took {elapsed:?}"
    );
    assert!(
        telemetry.frontier_merges >= 20,
        "expected >= 20 frontier merges, got {}",
        telemetry.frontier_merges
    );
    assert_eq!(telemetry.witness_mismatch_count, 0);
    assert_eq!(telemetry.witness_verified_count, 1);

    let w = witness.expect("25-stage diamond must be satisfiable");
    let out = w.output_route.as_ref().expect("permitted");
    assert!(out.communities.contains("65200:000"));
    assert!(out.communities.contains("65200:012"));
    assert!(out.communities.contains("65200:024"));
    assert!(!out.communities.contains("65200:005"));
}

#[test]
fn phase5_negated_callee_and_boolean_subroutine_expressions() {
    use hier_config_minesweeper::{
        PolicyEvalOptions, SearchRoutePolicyQuery, try_compare_route_policies,
        try_search_route_policy,
    };

    let mut cfg = NeutralConfig::default();
    insert_permit_policy(&mut cfg, "SUB_A", |s| {
        s.match_communities = vec!["65001:1".into()];
    });
    insert_permit_policy(&mut cfg, "SUB_B", |s| {
        s.match_communities = vec!["65001:2".into()];
    });
    insert_permit_policy(&mut cfg, "SUB_C", |s| {
        s.match_communities = vec!["65001:3".into()];
    });

    insert_permit_policy(&mut cfg, "MAIN_EXPR", |s| {
        s.match_policies = vec!["expr:(SUB_A && !SUB_B) || SUB_C".into()];
        s.set_local_preference = Some(250);
    });
    insert_permit_policy(&mut cfg, "MAIN_NEG", |s| {
        s.match_policies = vec!["!SUB_A".into()];
        s.set_local_preference = Some(180);
    });

    // Must find route with 65001:1 and without 65001:2 (or with 65001:3).
    let q_expr = SearchRoutePolicyQuery::new(
        "MAIN_EXPR",
        brc().with_forbidden_community("65001:3"),
        RoutePolicyAction::Permit,
    );
    let (w_expr, stats_expr) = try_search_route_policy(&cfg, &q_expr).expect("ok");
    assert_eq!(stats_expr.witness_mismatch_count, 0);
    let w_expr = w_expr.expect("expr:(SUB_A && !SUB_B) || SUB_C satisfiable");
    assert!(w_expr.input_route.communities.contains("65001:1"));
    assert!(!w_expr.input_route.communities.contains("65001:2"));
    assert_eq!(
        w_expr.output_route.as_ref().expect("out").local_preference,
        250
    );

    // Must be unsat when 65001:2 is present and 65001:3 is absent.
    let q_unsat = SearchRoutePolicyQuery::new(
        "MAIN_EXPR",
        brc()
            .with_required_community("65001:2")
            .with_forbidden_community("65001:3"),
        RoutePolicyAction::Permit,
    );
    let (w_unsat, stats_u) = try_search_route_policy(&cfg, &q_unsat).expect("ok");
    assert_eq!(stats_u.witness_mismatch_count, 0);
    assert!(w_unsat.is_none());

    // `!SUB_A` permits routes without 65001:1 and denies routes with 65001:1.
    let q_neg = SearchRoutePolicyQuery::new("MAIN_NEG", brc(), RoutePolicyAction::Permit);
    let (w_neg, stats_neg) = try_search_route_policy(&cfg, &q_neg).expect("ok");
    assert_eq!(stats_neg.witness_mismatch_count, 0);
    assert!(
        !w_neg
            .expect("ok")
            .input_route
            .communities
            .contains("65001:1")
    );

    let q_neg_unsat = SearchRoutePolicyQuery::new(
        "MAIN_NEG",
        brc().with_required_community("65001:1"),
        RoutePolicyAction::Permit,
    );
    let (w_neg_u, _) = try_search_route_policy(&cfg, &q_neg_unsat).expect("ok");
    assert!(w_neg_u.is_none());

    // Equivalence check: MAIN_EXPR vs equivalent expanded two-term policy.
    insert_policy(
        &mut cfg,
        "MAIN_EQUIV",
        vec![
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.match_communities = vec!["65001:1".into()];
                s.match_not_communities = vec!["65001:2".into()];
                s.set_local_preference = Some(250);
            }),
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.match_communities = vec!["65001:3".into()];
                s.set_local_preference = Some(250);
            }),
        ],
    );
    let opts = PolicyEvalOptions::new();
    let (diff, diff_stats) =
        try_compare_route_policies(&cfg, "MAIN_EXPR", "MAIN_EQUIV", &brc(), &opts, &opts)
            .expect("ok");
    assert_eq!(diff_stats.witness_mismatch_count, 0);
    assert!(
        diff.is_none(),
        "MAIN_EXPR and MAIN_EQUIV must be equivalent"
    );
}

#[test]
fn phase5_100_communities_zero_truncation_and_as_path_product_dfa_end_to_end() {
    use hier_config_minesweeper::{SearchRoutePolicyQuery, try_search_route_policy};

    let mut cfg = NeutralConfig::default();
    let mut stmts = Vec::new();
    for i in 0..100u32 {
        insert_community_list(&mut cfg, &format!("CL_{i:03}"), &[&format!("65100:{i:03}")]);
        stmts.push(rp_stmt(RoutePolicyAction::Deny, |s| {
            s.sequence = Some((i + 1) * 10);
            s.match_communities = vec![format!("CL_{i:03}")];
            if i == 25 || i == 80 {
                s.action = RoutePolicyAction::Permit;
                s.set_local_preference = Some(300 + i);
            }
        }));
    }
    insert_policy(&mut cfg, "COMM_100", stmts);

    // Match the 80th community (impossible under legacy 12-atom cap!).
    let q80 = SearchRoutePolicyQuery::new("COMM_100", brc(), RoutePolicyAction::Permit)
        .with_output(brc().with_local_preference(380..=380));
    let (w80, stats80) = try_search_route_policy(&cfg, &q80).expect("ok");
    assert_eq!(stats80.witness_mismatch_count, 0);
    let w80 = w80.expect("80th community must be reachable without 12-atom truncation");
    assert!(w80.input_route.communities.contains("65100:080"));
    assert_eq!(
        w80.output_route.as_ref().expect("out").local_preference,
        380
    );

    // Multi-guard AS-path intersection + quantifier bounds `{2,4}`.
    insert_permit_policy(&mut cfg, "AS_INTERSECT", |s| {
        s.match_as_path_regex = Some("^65100_.*_65200$".into());
        s.match_not_as_path_regex = Some("_65999_".into());
        s.match_as_path_length_ge = Some(4);
        s.match_as_path_length_le = Some(6);
    });
    let q_as = SearchRoutePolicyQuery::new("AS_INTERSECT", brc(), RoutePolicyAction::Permit);
    let (w_as, stats_as) = try_search_route_policy(&cfg, &q_as).expect("ok");
    assert_eq!(stats_as.witness_mismatch_count, 0);
    let path = w_as
        .expect("must synthesize intersecting AS path")
        .input_route
        .as_path;
    assert_eq!(path.first(), Some(&65100));
    assert_eq!(path.last(), Some(&65200));
    assert!((4..=6).contains(&path.len()));
    assert!(!path.contains(&65999));

    insert_permit_policy(&mut cfg, "AS_QUANT", |s| {
        s.match_as_path_regex = Some("^65001( 65001){1,3}$".into());
    });
    let q_quant = SearchRoutePolicyQuery::new("AS_QUANT", brc(), RoutePolicyAction::Permit);
    let (w_quant, stats_q) = try_search_route_policy(&cfg, &q_quant).expect("ok");
    assert_eq!(stats_q.witness_mismatch_count, 0);
    let qpath = w_quant.expect("quantifier witness").input_route.as_path;
    assert!(qpath.len() >= 2 && qpath.iter().all(|&a| a == 65001));
}

#[test]
fn phase5_affine_metric_med_plus_igp_and_all_8_environment_predicates() {
    use hier_config_ir::{RouteMetricMatch, RouteSourceProtocol};
    use hier_config_minesweeper::{
        PolicyEvalOptions, SearchRoutePolicyQuery, try_compare_route_policies,
        try_search_route_policy,
    };

    let mut cfg = NeutralConfig::default();

    // 1. Affine metric: 2 * med + 10.
    insert_permit_policy(&mut cfg, "AFFINE_MED", |s| {
        s.set_metric_multiplier = Some(2);
        s.set_metric_offset = Some(10);
    });
    let q_sat = SearchRoutePolicyQuery::new("AFFINE_MED", brc(), RoutePolicyAction::Permit)
        .with_output(brc().with_med(50..=50));
    let (w_sat, s_sat) = try_search_route_policy(&cfg, &q_sat).expect("ok");
    assert_eq!(s_sat.witness_mismatch_count, 0);
    assert_eq!(w_sat.expect("2*20+10=50").input_route.med, 20);

    // Modular infeasibility: 2 * med + 1 == 10 has no integer solution!
    insert_permit_policy(&mut cfg, "AFFINE_ODD", |s| {
        s.set_metric_multiplier = Some(2);
        s.set_metric_offset = Some(1);
    });
    let q_unsat = SearchRoutePolicyQuery::new("AFFINE_ODD", brc(), RoutePolicyAction::Permit)
        .with_output(brc().with_med(10..=10));
    let (w_unsat, _) = try_search_route_policy(&cfg, &q_unsat).expect("ok");
    assert!(w_unsat.is_none());

    // `med_plus_igp` constraint.
    let q_mpi = SearchRoutePolicyQuery::new(
        "AFFINE_MED",
        brc().with_igp_metric(15..=15),
        RoutePolicyAction::Permit,
    )
    .with_output(brc().with_med_plus_igp(65..=65));
    let (w_mpi, s_mpi) = try_search_route_policy(&cfg, &q_mpi).expect("ok");
    assert_eq!(s_mpi.witness_mismatch_count, 0);
    let w_mpi = w_mpi.expect("med=20 -> out_med=50, igp=15 -> sum=65");
    assert_eq!(w_mpi.input_route.med, 20);
    assert_eq!(w_mpi.output_route.as_ref().expect("out").med, 50);

    // 2. All 8 environment predicates in one policy!
    insert_permit_policy(&mut cfg, "ENV_ALL_8", |s| {
        s.match_metric = Some(RouteMetricMatch {
            target: 100,
            deviation: 5,
            external_only: true,
        });
        s.match_color = Some(42);
        s.match_color2 = Some(99);
        s.match_conditions = vec!["PRIMARY_UP".into(), "!BACKUP_ACTIVE".into()];
        s.match_instances = vec!["VRF_BLUE".into()];
        s.match_protocols = vec!["ospf".into()];
        s.match_source_protocols = vec![RouteSourceProtocol::Ospf];
        s.match_interfaces = vec!["Ethernet1".into()];
        s.set_weight = Some(500);
        s.set_color = Some(777);
        s.set_color2 = Some(888);
        s.set_next_hop_self = true;
    });

    let q_env = SearchRoutePolicyQuery::new("ENV_ALL_8", brc(), RoutePolicyAction::Permit);
    let (w_env, s_env) = try_search_route_policy(&cfg, &q_env).expect("ok");
    assert_eq!(s_env.witness_mismatch_count, 0);
    let w_env = w_env.expect("all 8 environment predicates must be jointly satisfiable");
    assert!((95..=105).contains(&w_env.input_route.med));
    assert!(w_env.input_route.is_external_route);
    assert_eq!(w_env.input_route.color, Some(42));
    assert_eq!(w_env.input_route.color2, Some(99));
    assert!(
        w_env
            .input_route
            .satisfied_conditions
            .contains("PRIMARY_UP")
    );
    assert!(
        !w_env
            .input_route
            .satisfied_conditions
            .contains("BACKUP_ACTIVE")
    );
    let out_env = w_env.output_route.as_ref().expect("out");
    assert_eq!(out_env.weight, Some(500));
    assert_eq!(out_env.color, Some(777));
    assert_eq!(out_env.color2, Some(888));
    assert!(out_env.next_hop_self);

    // 3. Attribute diffing on weight, color, color2, next_hop_self.
    insert_permit_policy(&mut cfg, "ATTR_A", |s| {
        s.set_weight = Some(100);
        s.set_color = Some(10);
        s.set_color2 = Some(20);
        s.set_next_hop_self = true;
    });
    insert_permit_policy(&mut cfg, "ATTR_B_WEIGHT", |s| {
        s.set_weight = Some(200);
        s.set_color = Some(10);
        s.set_color2 = Some(20);
        s.set_next_hop_self = true;
    });
    insert_permit_policy(&mut cfg, "ATTR_B_COLOR", |s| {
        s.set_weight = Some(100);
        s.set_color = Some(99);
        s.set_color2 = Some(20);
        s.set_next_hop_self = true;
    });
    insert_permit_policy(&mut cfg, "ATTR_B_NHS", |s| {
        s.set_weight = Some(100);
        s.set_color = Some(10);
        s.set_color2 = Some(20);
        s.set_next_hop_self = false;
    });
    let opts = PolicyEvalOptions::new();
    for (other, expected_field) in [
        ("ATTR_B_WEIGHT", "weight"),
        ("ATTR_B_COLOR", "color"),
        ("ATTR_B_NHS", "next_hop_self"),
    ] {
        let (diff, ds) =
            try_compare_route_policies(&cfg, "ATTR_A", other, &brc(), &opts, &opts).expect("ok");
        assert_eq!(ds.witness_mismatch_count, 0);
        let diff = diff.unwrap_or_else(|| panic!("must detect {expected_field} divergence"));
        assert!(
            diff.differences.iter().any(|d| d.contains(expected_field)),
            "expected diff mentioning {expected_field}, got {:?}",
            diff.differences
        );
    }
}

#[test]
fn phase5_complete_effective_peer_policy_catches_all_i08_divergences() {
    use hier_config_ir::{BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpNeighbor};
    use hier_config_minesweeper::{
        PolicyEvalOptions, compare_neighbor_policies, try_compare_peer_group_policies,
    };

    let make_base = || {
        let mut cfg = NeutralConfig::default();
        add_pl(&mut cfg, "DL_A", "192.0.2.0/24", Some((24, 32)));
        add_as_path_list(&mut cfg, "FL_A", "^65100_");
        let mut bgp = BgpProcess::new(65001);
        let mut pg_a = BgpPeerGroup::new("PG_A");
        pg_a.remote_as = Some(65100);
        pg_a.send_community = true;
        pg_a.send_extended_community = true;
        let mut pg_b = pg_a.clone();
        pg_b.name = "PG_B".to_string();
        bgp.peer_groups.insert("PG_A".into(), pg_a);
        bgp.peer_groups.insert("PG_B".into(), pg_b);
        cfg.routing_mut().bgp_processes.push(bgp);
        cfg
    };
    let opts = PolicyEvalOptions::new();

    // 1. distribute_list_in & distribute_list_out
    for dir in [RoutePolicyDirection::In, RoutePolicyDirection::Out] {
        let mut cfg = make_base();
        let pg_a = cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap();
        if dir == RoutePolicyDirection::In {
            pg_a.distribute_list_in = Some("DL_A".into());
        } else {
            pg_a.distribute_list_out = Some("DL_A".into());
        }
        let (diff, st) =
            try_compare_peer_group_policies(&cfg, "PG_A", "PG_B", dir, &brc(), &opts).expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(diff.is_some(), "distribute_list {dir:?} divergence missed");
    }

    // 2. filter_list_in & filter_list_out
    for dir in [RoutePolicyDirection::In, RoutePolicyDirection::Out] {
        let mut cfg = make_base();
        let pg_a = cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap();
        if dir == RoutePolicyDirection::In {
            pg_a.filter_list_in = Some("FL_A".into());
        } else {
            pg_a.filter_list_out = Some("FL_A".into());
        }
        let (diff, st) =
            try_compare_peer_group_policies(&cfg, "PG_A", "PG_B", dir, &brc(), &opts).expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(diff.is_some(), "filter_list {dir:?} divergence missed");
    }

    // 3. send_community & send_extended_community
    {
        let mut cfg = make_base();
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_B")
            .unwrap()
            .send_community = false;
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::Out,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(
            diff.expect("send_community diff")
                .differences
                .iter()
                .any(|d| d.contains("communities"))
        );
    }
    {
        let mut cfg = make_base();
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_B")
            .unwrap()
            .send_extended_community = false;
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::Out,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(
            diff.expect("send_extended_community diff")
                .differences
                .iter()
                .any(|d| d.contains("communities"))
        );
    }

    // 4. next_hop_self, weight, remove_private_as, as_override, allowas_in,
    //    suppress_peer_as_on_export, local_as_no_prepend, local_as_replace_as
    {
        let mut cfg = make_base();
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap()
            .next_hop_self = true;
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::Out,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(
            diff.expect("next_hop_self diff")
                .differences
                .iter()
                .any(|d| d.contains("next_hop_self"))
        );
    }
    {
        let mut cfg = make_base();
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap()
            .weight = Some(500);
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::In,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(
            diff.expect("weight diff")
                .differences
                .iter()
                .any(|d| d.contains("weight"))
        );
    }
    {
        let mut cfg = make_base();
        let pg_a = cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap();
        pg_a.remove_private_as = true;
        pg_a.remove_private_as_all = true;
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::Out,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(
            diff.expect("remove_private_as diff")
                .differences
                .iter()
                .any(|d| d.contains("as_path"))
        );
    }
    {
        let mut cfg = make_base();
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap()
            .as_override = true;
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::Out,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(
            diff.expect("as_override diff")
                .differences
                .iter()
                .any(|d| d.contains("as_path"))
        );
    }
    {
        let mut cfg = make_base();
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap()
            .allowas_in = Some(2);
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::In,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(diff.is_some(), "allowas_in divergence must be caught");
    }
    {
        let mut cfg = make_base();
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap()
            .suppress_peer_as_on_export = true;
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::Out,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(
            diff.is_some(),
            "suppress_peer_as_on_export divergence must be caught"
        );
    }
    {
        let mut cfg = make_base();
        for name in ["PG_A", "PG_B"] {
            cfg.routing_mut().bgp_processes[0]
                .peer_groups
                .get_mut(name)
                .unwrap()
                .local_as = Some(65099);
        }
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap()
            .local_as_no_prepend = true;
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::In,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(
            diff.expect("local_as_no_prepend diff")
                .differences
                .iter()
                .any(|d| d.contains("as_path"))
        );
    }
    {
        let mut cfg = make_base();
        for name in ["PG_A", "PG_B"] {
            cfg.routing_mut().bgp_processes[0]
                .peer_groups
                .get_mut(name)
                .unwrap()
                .local_as = Some(65099);
        }
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap()
            .local_as_replace_as = true;
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::Out,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(
            diff.expect("local_as_replace_as diff")
                .differences
                .iter()
                .any(|d| d.contains("as_path"))
        );
    }

    // 5. undefined_route_map_permits, default_local_preference, maxas_limit, ipv6_unicast
    {
        let mut cfg = make_base();
        cfg.routing_mut().bgp_processes[0].undefined_route_map_permits = true;
        cfg.routing_mut().bgp_processes[0].default_local_preference = Some(220);
        cfg.routing_mut().bgp_processes[0].maxas_limit = Some(5);
        cfg.routing_mut().bgp_processes[0]
            .peer_groups
            .get_mut("PG_A")
            .unwrap()
            .import_policy = Some("MISSING_RM".into());
        // With undefined_route_map_permits = true, PG_A permits just like PG_B!
        let (diff, st) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::In,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st.witness_mismatch_count, 0);
        assert!(diff.is_none());

        // Flip undefined_route_map_permits = false -> PG_A denies while PG_B permits!
        cfg.routing_mut().bgp_processes[0].undefined_route_map_permits = false;
        let (diff2, st2) = try_compare_peer_group_policies(
            &cfg,
            "PG_A",
            "PG_B",
            RoutePolicyDirection::In,
            &brc(),
            &opts,
        )
        .expect("ok");
        assert_eq!(st2.witness_mismatch_count, 0);
        assert!(diff2.is_some());
    }
    {
        // IPv6 unicast neighbor override via `compare_neighbor_policies`.
        let mut cfg = NeutralConfig::default();
        insert_permit_policy(&mut cfg, "V6_LP_200", |s| {
            s.set_local_preference = Some(200);
        });
        insert_permit_policy(&mut cfg, "V6_LP_300", |s| {
            s.set_local_preference = Some(300);
        });
        let ip_a: IpAddr = "2001:db8::1".parse().unwrap();
        let ip_b: IpAddr = "2001:db8::2".parse().unwrap();
        let mut bgp = BgpProcess::new(65001);
        bgp.neighbors.insert(ip_a, BgpNeighbor::new(ip_a));
        bgp.neighbors.insert(ip_b, BgpNeighbor::new(ip_b));
        let mut v6a = BgpIpv6Neighbor::new("2001:db8::1".parse().unwrap());
        v6a.import_policy = Some("V6_LP_200".into());
        let mut v6b = BgpIpv6Neighbor::new("2001:db8::2".parse().unwrap());
        v6b.import_policy = Some("V6_LP_300".into());
        bgp.ipv6_unicast = Some(BgpIpv6UnicastConfig {
            activated_neighbors: vec![v6a, v6b],
            ..BgpIpv6UnicastConfig::default()
        });
        cfg.routing_mut().bgp_processes.push(bgp);

        let diff = compare_neighbor_policies(&cfg, ip_a, ip_b, RoutePolicyDirection::In)
            .expect("ipv6_unicast neighbor policy diff must be caught");
        assert!(
            diff.differences
                .iter()
                .any(|d| d.contains("local_preference"))
        );
    }
}

#[test]
fn phase5_search_route_policy_all_and_typed_budget_errors() {
    use hier_config_minesweeper::{
        MinesweeperBudgets, MinesweeperError, SearchRoutePolicyQuery, try_search_route_policy_all,
        try_search_route_policy_all_with_budgets,
    };

    let mut cfg = NeutralConfig::default();
    add_pl(&mut cfg, "P1", "10.1.0.0/16", Some((16, 24)));
    add_pl(&mut cfg, "P2", "10.2.0.0/16", Some((16, 24)));
    add_pl(&mut cfg, "P3", "10.3.0.0/16", Some((16, 24)));
    insert_policy(
        &mut cfg,
        "THREE_BRANCHES",
        vec![
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.match_prefix_lists = vec!["P1".into()];
                s.set_local_preference = Some(110);
            }),
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.match_prefix_lists = vec!["P2".into()];
                s.set_local_preference = Some(120);
            }),
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.match_prefix_lists = vec!["P3".into()];
                s.set_local_preference = Some(130);
            }),
        ],
    );

    let q = SearchRoutePolicyQuery::new("THREE_BRANCHES", brc(), RoutePolicyAction::Permit);
    let (all, stats) = try_search_route_policy_all(&cfg, &q, 10).expect("ok");
    assert_eq!(stats.witness_mismatch_count, 0);
    assert_eq!(all.len(), 3);
    assert_eq!(stats.witness_verified_count, 3);
    let lps: BTreeSet<u32> = all
        .iter()
        .map(|w| w.output_route.as_ref().expect("out").local_preference)
        .collect();
    assert_eq!(lps, BTreeSet::from([110, 120, 130]));

    // Tight BDD budget must return typed `BddBudgetExceeded`, never silent `None`.
    let err_bdd = try_search_route_policy_all_with_budgets(
        &cfg,
        &q,
        1,
        MinesweeperBudgets {
            max_bdd_nodes: 2,
            max_frontier_states: 4096,
        },
    )
    .expect_err("must report BddBudgetExceeded");
    assert_eq!(err_bdd, MinesweeperError::BddBudgetExceeded { limit: 2 });

    // Tight frontier budget on a policy with divergent AS-path guards must return `FrontierBudgetExceeded`.
    insert_policy(
        &mut cfg,
        "BRANCH_AS",
        vec![
            rp_stmt(RoutePolicyAction::Permit, |s| {
                s.match_as_path_length_ge = Some(2);
                s.fallthrough = true;
            }),
            rp_stmt(RoutePolicyAction::Permit, |_| {}),
        ],
    );
    let q_f = SearchRoutePolicyQuery::new("BRANCH_AS", brc(), RoutePolicyAction::Permit);
    let err_frontier = try_search_route_policy_all_with_budgets(
        &cfg,
        &q_f,
        1,
        MinesweeperBudgets {
            max_bdd_nodes: 250_000,
            max_frontier_states: 1,
        },
    )
    .expect_err("must report FrontierBudgetExceeded");
    assert_eq!(
        err_frontier,
        MinesweeperError::FrontierBudgetExceeded { limit: 1 }
    );
}
