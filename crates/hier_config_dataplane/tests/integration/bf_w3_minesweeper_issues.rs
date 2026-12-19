//! Regression tests for Wave 3 Batfish Minesweeper P1 Medium issues:
//! `#10108`, `#8853`, `#8173`, `#8172`.

use std::collections::BTreeMap;

use hier_config_dataplane::minesweeper::{
    AUTO_AS_PLACEHOLDER, AsExpr, BgpRouteConstraints, BgpSessionContext, PolicyEvalOptions,
    PolicyVendorSemantics, RoutePolicyDirection, SearchRoutePolicyQuery, StatementExtension,
    Uint32Op, compare_peer_group_policies, compare_route_policies_with_options,
    search_route_policy_with_options,
};
use hier_config_ir::{
    BgpPeerGroup, BgpProcess, NeutralConfig, RoutePolicyAction, RoutePolicyStatement,
};

use crate::common::insert_policy;

// ===========================================================================
// Issue #10108: AutoAs & Peer-AS Context Preservation
// ===========================================================================

#[test]
fn issue_10108_auto_as_outbound_resolves_local_as_and_proves_output_prefix() {
    let mut cfg = NeutralConfig::default();
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
    insert_policy(&mut cfg, "OUT_PREPEND_AUTO", vec![stmt]);

    let opts = PolicyEvalOptions::new().with_session_context(
        BgpSessionContext::new(RoutePolicyDirection::Out)
            .with_local_as(65_010)
            .with_remote_as(65_200),
    );
    let out_c = BgpRouteConstraints::new().with_as_path_prefix(vec![65_010]);
    let w = search_route_policy_with_options(
        &cfg,
        "OUT_PREPEND_AUTO",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_c),
        &opts,
    )
    .expect("outbound AutoAs must resolve to local_as 65010");
    assert_eq!(
        w.output_route.expect("out").as_path.first().copied(),
        Some(65_010)
    );

    let violation = SearchRoutePolicyQuery::new(
        "OUT_PREPEND_AUTO",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(out_c)
    .with_eval_options(opts)
    .execute(&cfg);
    assert!(violation.is_none());
}

#[test]
fn issue_10108_auto_as_inbound_preserves_peer_group_remote_as_context() {
    let mut cfg = NeutralConfig::default();
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
    insert_policy(&mut cfg, "PREPEND_AUTO", vec![stmt]);

    let mut bgp = BgpProcess::new(65_001);
    for (name, remote_as) in [("PG_A", 65_100), ("PG_B", 65_200)] {
        let mut pg = BgpPeerGroup::new(name);
        pg.remote_as = Some(remote_as);
        pg.import_policy = Some("PREPEND_AUTO".to_string());
        pg.export_policy = Some("PREPEND_AUTO".to_string());
        bgp.peer_groups.insert(name.to_string(), pg);
    }
    cfg.routing.bgp_processes.push(bgp);

    let in_diff = compare_peer_group_policies(&cfg, "PG_A", "PG_B", RoutePolicyDirection::In)
        .expect("inbound AutoAs must preserve per-peer-group remote_as context");
    assert_eq!(
        in_diff
            .output_a
            .as_ref()
            .and_then(|r| r.as_path.first().copied()),
        Some(65_100)
    );
    assert_eq!(
        in_diff
            .output_b
            .as_ref()
            .and_then(|r| r.as_path.first().copied()),
        Some(65_200)
    );

    assert!(compare_peer_group_policies(&cfg, "PG_A", "PG_B", RoutePolicyDirection::Out).is_none());

    cfg.routing.bgp_processes[0]
        .peer_groups
        .get_mut("PG_A")
        .expect("PG_A")
        .local_as = Some(65_099);
    let out_diff = compare_peer_group_policies(&cfg, "PG_A", "PG_B", RoutePolicyDirection::Out)
        .expect("outbound AutoAs must respect peer-group local-as override");
    assert_eq!(
        out_diff
            .output_a
            .as_ref()
            .and_then(|r| r.as_path.first().copied()),
        Some(65_099)
    );
    assert_eq!(
        out_diff
            .output_b
            .as_ref()
            .and_then(|r| r.as_path.first().copied()),
        Some(65_001)
    );
}

#[test]
fn issue_10108_auto_as_without_bgp_process_falls_back_cleanly() {
    let mut cfg = NeutralConfig::default();
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
    insert_policy(&mut cfg, "AUTO_FALLBACK", vec![stmt]);

    let w = search_route_policy_with_options(
        &cfg,
        "AUTO_FALLBACK",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        None,
        &PolicyEvalOptions::new(),
    )
    .expect("AutoAs without BGP process must fall back cleanly");
    let out = w.output_route.expect("out");
    assert_eq!(out.as_path.len(), w.input_route.as_path.len() + 1);
    assert_ne!(out.as_path[0], AUTO_AS_PLACEHOLDER);
}

// ===========================================================================
// Issue #8853: Per-Vendor Read-Modify-Write Semantics
// ===========================================================================

#[test]
fn issue_8853_junos_read_intermediate_vs_cisco_ios_read_original_matches() {
    let mut cfg = NeutralConfig::default();
    let mut t10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t10.sequence = Some(10);
    t10.add_communities = vec!["65000:100".to_string()];
    t10.set_local_preference = Some(150);
    t10.continue_seq = Some(20);

    let mut t20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t20.sequence = Some(20);
    t20.match_communities = vec!["65000:100".to_string()];
    t20.set_local_preference = Some(250);

    let mut t30 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t30.sequence = Some(30);
    insert_policy(&mut cfg, "RMW_CONTINUE", vec![t10, t20, t30]);

    let junos_opts = PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::junos());
    let cisco_opts =
        PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::cisco_ios());
    let lp_250 = BgpRouteConstraints::new().with_local_preference(250..=250);

    assert!(
        SearchRoutePolicyQuery::new(
            "RMW_CONTINUE",
            BgpRouteConstraints::new(),
            RoutePolicyAction::Permit
        )
        .with_violated_output(lp_250.clone())
        .with_eval_options(junos_opts.clone())
        .execute(&cfg)
        .is_none()
    );

    let cisco_v = SearchRoutePolicyQuery::new(
        "RMW_CONTINUE",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(lp_250)
    .with_eval_options(cisco_opts.clone())
    .execute(&cfg)
    .expect("Cisco IOS ReadOriginalMatches must find counterexample with LP 150");
    assert!(!cisco_v.input_route.communities.contains("65000:100"));
    assert_eq!(
        cisco_v.output_route.as_ref().map(|r| r.local_preference),
        Some(150)
    );

    let diff = compare_route_policies_with_options(
        &cfg,
        "RMW_CONTINUE",
        "RMW_CONTINUE",
        &BgpRouteConstraints::new(),
        &junos_opts,
        &cisco_opts,
    )
    .expect("Junos vs Cisco IOS semantics must diverge");
    assert_eq!(
        diff.output_a.as_ref().map(|r| r.local_preference),
        Some(250)
    );
    assert_eq!(
        diff.output_b.as_ref().map(|r| r.local_preference),
        Some(150)
    );
}

#[test]
fn issue_8853_read_original_all_vs_read_intermediate_additive_communities_and_med() {
    let mut cfg = NeutralConfig::default();
    let mut t10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t10.sequence = Some(10);
    t10.add_communities = vec!["65000:100".to_string()];
    t10.continue_seq = Some(20);
    let mut t20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    t20.sequence = Some(20);
    t20.add_communities = vec!["65000:200".to_string()];
    insert_policy(&mut cfg, "ADD_CHAIN", vec![t10, t20]);

    let base_opts = PolicyEvalOptions::new()
        .with_statement_extension(
            "ADD_CHAIN",
            0,
            StatementExtension::new().with_med_op(Uint32Op::Add(20)),
        )
        .with_statement_extension(
            "ADD_CHAIN",
            1,
            StatementExtension::new().with_med_op(Uint32Op::Add(30)),
        );
    let inter_opts = base_opts
        .clone()
        .with_vendor_semantics(PolicyVendorSemantics::ReadIntermediate);
    let orig_opts = base_opts.with_vendor_semantics(PolicyVendorSemantics::ReadOriginalAll);
    let input = BgpRouteConstraints::new()
        .with_med(10..=10)
        .with_forbidden_community("65000:100");

    let diff = compare_route_policies_with_options(
        &cfg,
        "ADD_CHAIN",
        "ADD_CHAIN",
        &input,
        &inter_opts,
        &orig_opts,
    )
    .expect("ReadIntermediate vs ReadOriginalAll must diverge");
    let out_inter = diff.output_a.expect("inter");
    let out_orig = diff.output_b.expect("orig");
    assert_eq!((out_inter.med, out_orig.med), (60, 40));
    assert!(
        out_inter.communities.contains("65000:100") && out_inter.communities.contains("65000:200")
    );
    assert!(
        !out_orig.communities.contains("65000:100") && out_orig.communities.contains("65000:200")
    );
}

// ===========================================================================
// Issue #8173: as-path-prepend Symbolic Output Constraints & Comparison
// ===========================================================================

#[test]
fn issue_8173_as_path_prepend_long_regex_prefix_and_upper_bound_violation() {
    let mut cfg = NeutralConfig::default();
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.set_as_path_prepend = vec![65_001, 65_001];
    insert_policy(&mut cfg, "PREPEND_2X", vec![stmt]);

    let out_re =
        BgpRouteConstraints::new().with_as_path_regex("^65001 65001 65002 65003 65004 65005$");
    let w_re = search_route_policy_with_options(
        &cfg,
        "PREPEND_2X",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_re),
        &PolicyEvalOptions::new(),
    )
    .expect("must synthesize 4-ASN suffix");
    assert_eq!(
        w_re.input_route.as_path,
        vec![65_002, 65_003, 65_004, 65_005]
    );
    assert_eq!(
        w_re.output_route.expect("out").as_path,
        vec![65_001, 65_001, 65_002, 65_003, 65_004, 65_005]
    );

    assert!(
        SearchRoutePolicyQuery::new(
            "PREPEND_2X",
            BgpRouteConstraints::new(),
            RoutePolicyAction::Permit
        )
        .with_violated_output(BgpRouteConstraints::new().with_as_path_prefix(vec![65_001, 65_001]))
        .execute(&cfg)
        .is_none()
    );

    let len_v = SearchRoutePolicyQuery::new(
        "PREPEND_2X",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(BgpRouteConstraints::new().with_as_path_length(0..=5))
    .execute(&cfg)
    .expect("must synthesize input AS path length >= 4");
    assert!(len_v.output_route.expect("out").as_path.len() >= 6);
}

#[test]
fn issue_8173_as_path_prepend_last_as_vs_literal_and_replace_all() {
    let mut cfg = NeutralConfig::default();
    insert_policy(
        &mut cfg,
        "POL_LAST_AS",
        vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
    );
    let mut lit = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    lit.set_as_path_prepend = vec![65_001, 65_001];
    insert_policy(&mut cfg, "POL_LIT", vec![lit]);

    let opts_last = PolicyEvalOptions::new().with_statement_extension(
        "POL_LAST_AS",
        0,
        StatementExtension::new().with_as_path_prepend(vec![AsExpr::LastAs, AsExpr::LastAs]),
    );
    let opts_lit = PolicyEvalOptions::new();

    let diff = compare_route_policies_with_options(
        &cfg,
        "POL_LAST_AS",
        "POL_LIT",
        &BgpRouteConstraints::new(),
        &opts_last,
        &opts_lit,
    )
    .expect("last-as prepend must diverge over unconstrained input");
    assert_ne!(
        diff.output_a.expect("a").as_path,
        diff.output_b.expect("b").as_path
    );

    let constrained = BgpRouteConstraints::new().with_as_path_regex("^65001$");
    assert!(
        compare_route_policies_with_options(
            &cfg,
            "POL_LAST_AS",
            "POL_LIT",
            &constrained,
            &opts_last,
            &opts_lit
        )
        .is_none()
    );
}

// ===========================================================================
// Issue #8172: Relative Integer Arithmetic Updates (LP & MED Add/Subtract)
// ===========================================================================

#[test]
fn issue_8172_relative_local_pref_and_med_preimage_and_unsat() {
    let mut cfg = NeutralConfig::default();
    insert_policy(
        &mut cfg,
        "REL_ARITH",
        vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
    );

    let opts = PolicyEvalOptions::new().with_statement_extension(
        "REL_ARITH",
        0,
        StatementExtension::new()
            .with_local_preference_op(Uint32Op::Add(50))
            .with_med_op(Uint32Op::Subtract(20)),
    );

    let out_target = BgpRouteConstraints::new()
        .with_local_preference(200..=210)
        .with_med(30..=40);
    let w = search_route_policy_with_options(
        &cfg,
        "REL_ARITH",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_target),
        &opts,
    )
    .expect("must synthesize input LP/MED");
    let out = w.output_route.expect("out");
    assert_eq!(out.local_preference, w.input_route.local_preference + 50);
    assert_eq!(out.med, w.input_route.med - 20);
    assert!((200..=210).contains(&out.local_preference) && (30..=40).contains(&out.med));

    let impossible = BgpRouteConstraints::new().with_local_preference(0..=49);
    assert!(
        search_route_policy_with_options(
            &cfg,
            "REL_ARITH",
            &BgpRouteConstraints::new(),
            RoutePolicyAction::Permit,
            Some(&impossible),
            &opts,
        )
        .is_none()
    );

    assert!(
        SearchRoutePolicyQuery::new(
            "REL_ARITH",
            BgpRouteConstraints::new().with_local_preference(100..=200),
            RoutePolicyAction::Permit,
        )
        .with_violated_output(BgpRouteConstraints::new().with_local_preference(150..=250))
        .with_eval_options(opts)
        .execute(&cfg)
        .is_none()
    );
}

#[test]
fn issue_8172_relative_arithmetic_composition_and_saturation_boundary() {
    let mut cfg = NeutralConfig::default();
    let mut s1 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s1.sequence = Some(10);
    s1.continue_seq = Some(20);
    let mut s2 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    s2.sequence = Some(20);

    insert_policy(&mut cfg, "TWO_STEP", vec![s1.clone(), s2.clone()]);
    insert_policy(
        &mut cfg,
        "ONE_STEP",
        vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
    );
    insert_policy(&mut cfg, "ADD_SUB", vec![s1, s2]);

    let exts_sum = BTreeMap::from([
        (
            ("TWO_STEP".to_string(), 0),
            StatementExtension::new().with_med_op(Uint32Op::Add(10)),
        ),
        (
            ("TWO_STEP".to_string(), 1),
            StatementExtension::new().with_med_op(Uint32Op::Add(20)),
        ),
        (
            ("ONE_STEP".to_string(), 0),
            StatementExtension::new().with_med_op(Uint32Op::Add(30)),
        ),
    ]);
    let opts_sum = PolicyEvalOptions {
        vendor_semantics: PolicyVendorSemantics::ReadIntermediate,
        session_context: None,
        statement_extensions: exts_sum,
    };
    assert!(
        compare_route_policies_with_options(
            &cfg,
            "TWO_STEP",
            "ONE_STEP",
            &BgpRouteConstraints::new(),
            &opts_sum,
            &opts_sum,
        )
        .is_none()
    );

    let opts_add_sub = PolicyEvalOptions::new()
        .with_statement_extension(
            "ADD_SUB",
            0,
            StatementExtension::new().with_med_op(Uint32Op::Add(10)),
        )
        .with_statement_extension(
            "ADD_SUB",
            1,
            StatementExtension::new().with_med_op(Uint32Op::Subtract(5)),
        );
    let opts_add_5 = PolicyEvalOptions::new().with_statement_extension(
        "ONE_STEP",
        0,
        StatementExtension::new().with_med_op(Uint32Op::Add(5)),
    );

    let safe = BgpRouteConstraints::new().with_med(0..=1_000);
    assert!(
        compare_route_policies_with_options(
            &cfg,
            "ADD_SUB",
            "ONE_STEP",
            &safe,
            &opts_add_sub,
            &opts_add_5
        )
        .is_none()
    );

    let sat = compare_route_policies_with_options(
        &cfg,
        "ADD_SUB",
        "ONE_STEP",
        &BgpRouteConstraints::new(),
        &opts_add_sub,
        &opts_add_5,
    )
    .expect("must diverge at u32::MAX saturation boundary");
    let med_a = sat.output_a.expect("a").med;
    let med_b = sat.output_b.expect("b").med;
    assert_ne!(med_a, med_b);
    assert_eq!(
        med_a,
        sat.input_route.med.saturating_add(10).saturating_sub(5)
    );
    assert_eq!(med_b, sat.input_route.med.saturating_add(5));
}
