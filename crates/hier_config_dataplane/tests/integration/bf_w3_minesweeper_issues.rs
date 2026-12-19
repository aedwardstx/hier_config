//! Regression tests for Wave 3 Batfish Minesweeper P1 Medium issues:
//! - `#10108`: `AutoAs` (local/remote peer AS placeholders) & peer-AS context preservation.
//! - `#8853`: Per-vendor read-modify-write semantics (Cisco IOS/EOS vs Junos/XR).
//! - `#8173`: `as-path-prepend` symbolic output constraints, `last-as`, and policy comparison.
//! - `#8172`: Relative integer arithmetic updates (`local-preference` and `MED` add/subtract).

use std::collections::BTreeMap;

use hier_config_dataplane::minesweeper::{
    AUTO_AS_PLACEHOLDER, AsExpr, BgpRouteConstraints, BgpSessionContext, PolicyEvalOptions,
    PolicyVendorSemantics, RoutePolicyDirection, SearchRoutePolicyQuery, StatementExtension,
    Uint32Op, compare_peer_group_policies, compare_route_policies_with_options,
    search_route_policy_with_options,
};
use hier_config_ir::{
    BgpPeerGroup, BgpProcess, NeutralConfig, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
};

fn make_policy(name: &str, statements: Vec<RoutePolicyStatement>) -> RoutePolicy {
    RoutePolicy {
        name: name.to_string(),
        statements,
    }
}

// ===========================================================================
// Issue #10108: AutoAs & Peer-AS Context Preservation
// ===========================================================================

#[test]
fn issue_10108_auto_as_outbound_resolves_local_as_and_proves_output_prefix() {
    let mut cfg = NeutralConfig::default();
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
    cfg.policy_mut().route_policies.insert(
        "OUT_PREPEND_AUTO".to_string(),
        make_policy("OUT_PREPEND_AUTO", vec![stmt]),
    );

    let opts = PolicyEvalOptions::new().with_session_context(
        BgpSessionContext::new(RoutePolicyDirection::Out)
            .with_local_as(65_010)
            .with_remote_as(65_200),
    );

    let out_c = BgpRouteConstraints::new().with_as_path_prefix(vec![65_010]);
    let witness = search_route_policy_with_options(
        &cfg,
        "OUT_PREPEND_AUTO",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_c),
        &opts,
    )
    .expect("outbound AutoAs must resolve to local_as 65010");

    let out = witness.output_route.expect("permitted output route");
    assert_eq!(out.as_path.first().copied(), Some(65_010));

    let violation = SearchRoutePolicyQuery::new(
        "OUT_PREPEND_AUTO",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(out_c)
    .with_eval_options(opts)
    .execute(&cfg);
    assert!(
        violation.is_none(),
        "no permitted route can violate outbound AutoAs prefix [65010]"
    );
}

#[test]
fn issue_10108_auto_as_inbound_preserves_peer_group_remote_as_context() {
    let mut cfg = NeutralConfig::default();
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
    cfg.policy_mut().route_policies.insert(
        "PREPEND_AUTO".to_string(),
        make_policy("PREPEND_AUTO", vec![stmt]),
    );

    let mut pg_a = BgpPeerGroup::new("PG_A");
    pg_a.remote_as = Some(65_100);
    pg_a.import_policy = Some("PREPEND_AUTO".to_string());
    pg_a.export_policy = Some("PREPEND_AUTO".to_string());

    let mut pg_b = BgpPeerGroup::new("PG_B");
    pg_b.remote_as = Some(65_200);
    pg_b.import_policy = Some("PREPEND_AUTO".to_string());
    pg_b.export_policy = Some("PREPEND_AUTO".to_string());

    let mut bgp = BgpProcess::new(65_001);
    bgp.peer_groups.insert("PG_A".to_string(), pg_a);
    bgp.peer_groups.insert("PG_B".to_string(), pg_b);
    cfg.routing.bgp_processes.push(bgp);

    // Inbound: AutoAs resolves to remote_as (65100 vs 65200) -> MUST diverge.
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

    // Outbound: both inherit local_as 65001 -> MUST be proven equivalent.
    let out_diff = compare_peer_group_policies(&cfg, "PG_A", "PG_B", RoutePolicyDirection::Out);
    assert!(
        out_diff.is_none(),
        "outbound AutoAs with identical local_as must be equivalent"
    );

    // Override PG_A local-as -> outbound MUST now diverge (65099 vs 65001).
    cfg.routing.bgp_processes[0]
        .peer_groups
        .get_mut("PG_A")
        .expect("PG_A exists")
        .local_as = Some(65_099);
    let out_diff_local =
        compare_peer_group_policies(&cfg, "PG_A", "PG_B", RoutePolicyDirection::Out)
            .expect("outbound AutoAs must respect peer-group local-as override");
    assert_eq!(
        out_diff_local
            .output_a
            .as_ref()
            .and_then(|r| r.as_path.first().copied()),
        Some(65_099)
    );
    assert_eq!(
        out_diff_local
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
    cfg.policy_mut().route_policies.insert(
        "AUTO_FALLBACK".to_string(),
        make_policy("AUTO_FALLBACK", vec![stmt]),
    );

    let witness = search_route_policy_with_options(
        &cfg,
        "AUTO_FALLBACK",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        None,
        &PolicyEvalOptions::new(),
    )
    .expect("AutoAs without BGP process must fall back cleanly without failing");

    let out = witness.output_route.expect("permitted output route");
    assert_eq!(out.as_path.len(), witness.input_route.as_path.len() + 1);
    assert_ne!(
        out.as_path[0], AUTO_AS_PLACEHOLDER,
        "AutoAs must never leak reserved ASN 0 into output AS path"
    );
}

// ===========================================================================
// Issue #8853: Per-Vendor Read-Modify-Write Semantics
// ===========================================================================

#[test]
fn issue_8853_junos_read_intermediate_vs_cisco_ios_read_original_matches() {
    let mut cfg = NeutralConfig::default();

    let mut term10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    term10.sequence = Some(10);
    term10.add_communities = vec!["65000:100".to_string()];
    term10.set_local_preference = Some(150);
    term10.continue_seq = Some(20);

    let mut term20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    term20.sequence = Some(20);
    term20.match_communities = vec!["65000:100".to_string()];
    term20.set_local_preference = Some(250);

    let mut term30 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    term30.sequence = Some(30);

    cfg.policy_mut().route_policies.insert(
        "RMW_CONTINUE".to_string(),
        make_policy("RMW_CONTINUE", vec![term10, term20, term30]),
    );

    let junos_opts = PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::junos());
    let cisco_opts =
        PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::cisco_ios());

    // Under Junos (ReadIntermediate), term 20 always sees 65000:100 added by term 10 -> LP is ALWAYS 250.
    let lp_250 = BgpRouteConstraints::new().with_local_preference(250..=250);
    let junos_violation = SearchRoutePolicyQuery::new(
        "RMW_CONTINUE",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(lp_250.clone())
    .with_eval_options(junos_opts.clone())
    .execute(&cfg);
    assert!(
        junos_violation.is_none(),
        "Junos ReadIntermediate must guarantee output LP == 250 for all routes"
    );

    // Under Cisco IOS / EOS (ReadOriginalMatches), routes without 65000:100 skip term 20 -> LP == 150.
    let cisco_violation = SearchRoutePolicyQuery::new(
        "RMW_CONTINUE",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(lp_250)
    .with_eval_options(cisco_opts.clone())
    .execute(&cfg)
    .expect("Cisco IOS ReadOriginalMatches must find counterexample with LP 150");
    assert!(
        !cisco_violation
            .input_route
            .communities
            .contains("65000:100")
    );
    assert_eq!(
        cisco_violation
            .output_route
            .as_ref()
            .map(|r| r.local_preference),
        Some(150)
    );

    // Cross-vendor comparison directly proves divergence between Junos and Cisco IOS/EOS.
    let diff = compare_route_policies_with_options(
        &cfg,
        "RMW_CONTINUE",
        "RMW_CONTINUE",
        &BgpRouteConstraints::new(),
        &junos_opts,
        &cisco_opts,
    )
    .expect("Junos vs Cisco IOS semantics must diverge on continue RMW policy");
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

    let mut term10 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    term10.sequence = Some(10);
    term10.add_communities = vec!["65000:100".to_string()];
    term10.continue_seq = Some(20);

    let mut term20 = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    term20.sequence = Some(20);
    term20.add_communities = vec!["65000:200".to_string()];

    cfg.policy_mut().route_policies.insert(
        "ADD_CHAIN".to_string(),
        make_policy("ADD_CHAIN", vec![term10, term20]),
    );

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
    let orig_all_opts = base_opts.with_vendor_semantics(PolicyVendorSemantics::ReadOriginalAll);

    let input = BgpRouteConstraints::new()
        .with_med(10..=10)
        .with_forbidden_community("65000:100");

    let diff = compare_route_policies_with_options(
        &cfg,
        "ADD_CHAIN",
        "ADD_CHAIN",
        &input,
        &inter_opts,
        &orig_all_opts,
    )
    .expect("ReadIntermediate vs ReadOriginalAll must diverge on stacked additive writes");

    let out_inter = diff.output_a.expect("intermediate output");
    let out_orig = diff.output_b.expect("read-original-all output");
    assert_eq!(out_inter.med, 60); // 10 + 20 + 30
    assert_eq!(out_orig.med, 40); // orig(10) + 30
    assert!(out_inter.communities.contains("65000:100"));
    assert!(out_inter.communities.contains("65000:200"));
    assert!(!out_orig.communities.contains("65000:100"));
    assert!(out_orig.communities.contains("65000:200"));
}

// ===========================================================================
// Issue #8173: as-path-prepend Symbolic Output Constraints & Comparison
// ===========================================================================

#[test]
fn issue_8173_as_path_prepend_long_regex_prefix_and_upper_bound_violation() {
    let mut cfg = NeutralConfig::default();
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.set_as_path_prepend = vec![65_001, 65_001];
    cfg.policy_mut().route_policies.insert(
        "PREPEND_2X".to_string(),
        make_policy("PREPEND_2X", vec![stmt]),
    );

    // 1. Long output regex requiring prefix-stripping of the prepended [65001, 65001].
    let out_long_re =
        BgpRouteConstraints::new().with_as_path_regex("^65001 65001 65002 65003 65004 65005$");
    let w_re = search_route_policy_with_options(
        &cfg,
        "PREPEND_2X",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_long_re),
        &PolicyEvalOptions::new(),
    )
    .expect("must synthesize 4-ASN suffix after stripping prepended [65001, 65001]");
    assert_eq!(
        w_re.input_route.as_path,
        vec![65_002, 65_003, 65_004, 65_005]
    );
    assert_eq!(
        w_re.output_route.expect("output").as_path,
        vec![65_001, 65_001, 65_002, 65_003, 65_004, 65_005]
    );

    // 2. Violated output prefix [65001, 65001] must be UNSAT.
    let out_pref = BgpRouteConstraints::new().with_as_path_prefix(vec![65_001, 65_001]);
    let pref_violation = SearchRoutePolicyQuery::new(
        "PREPEND_2X",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(out_pref)
    .execute(&cfg);
    assert!(
        pref_violation.is_none(),
        "every permitted route has [65001, 65001] prepended"
    );

    // 3. Upper-bound AS-path length violation (output length must NOT exceed 5) must find witness >= 6.
    let out_max_5 = BgpRouteConstraints::new().with_as_path_length(0..=5);
    let len_violation = SearchRoutePolicyQuery::new(
        "PREPEND_2X",
        BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
    )
    .with_violated_output(out_max_5)
    .execute(&cfg)
    .expect("must synthesize input AS path of length >= 4 so prepended output length >= 6");
    let out_len = len_violation.output_route.expect("output").as_path.len();
    assert!(
        out_len >= 6,
        "expected output AS-path length >= 6, got {out_len}"
    );
}

#[test]
fn issue_8173_as_path_prepend_last_as_vs_literal_and_replace_all() {
    let mut cfg = NeutralConfig::default();
    cfg.policy_mut().route_policies.insert(
        "POL_LAST_AS".to_string(),
        make_policy(
            "POL_LAST_AS",
            vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        ),
    );
    let mut lit_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    lit_stmt.set_as_path_prepend = vec![65_001, 65_001];
    cfg.policy_mut().route_policies.insert(
        "POL_LIT".to_string(),
        make_policy("POL_LIT", vec![lit_stmt]),
    );

    let opts_last = PolicyEvalOptions::new().with_statement_extension(
        "POL_LAST_AS",
        0,
        StatementExtension::new().with_as_path_prepend(vec![AsExpr::LastAs, AsExpr::LastAs]),
    );
    let opts_lit = PolicyEvalOptions::new();

    // Unconstrained: POL_LAST_AS and POL_LIT diverge when input does not start with 65001.
    let diff = compare_route_policies_with_options(
        &cfg,
        "POL_LAST_AS",
        "POL_LIT",
        &BgpRouteConstraints::new(),
        &opts_last,
        &opts_lit,
    )
    .expect("last-as prepend must diverge from literal 65001 prepend over unconstrained input");
    assert_ne!(
        diff.output_a.expect("output_a").as_path,
        diff.output_b.expect("output_b").as_path
    );

    // Restricted to input starting with 65001 (exact "^65001$"): MUST be equivalent!
    let constrained = BgpRouteConstraints::new().with_as_path_regex("^65001$");
    let equiv = compare_route_policies_with_options(
        &cfg,
        "POL_LAST_AS",
        "POL_LIT",
        &constrained,
        &opts_last,
        &opts_lit,
    );
    assert!(
        equiv.is_none(),
        "last-as prepend and literal 65001 prepend must be equivalent on ^65001$"
    );
}

// ===========================================================================
// Issue #8172: Relative Integer Arithmetic Updates (LP & MED Add/Subtract)
// ===========================================================================

#[test]
fn issue_8172_relative_local_pref_and_med_preimage_and_unsat() {
    let mut cfg = NeutralConfig::default();
    cfg.policy_mut().route_policies.insert(
        "REL_ARITH".to_string(),
        make_policy(
            "REL_ARITH",
            vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        ),
    );

    let opts = PolicyEvalOptions::new().with_statement_extension(
        "REL_ARITH",
        0,
        StatementExtension::new()
            .with_local_preference_op(Uint32Op::Add(50))
            .with_med_op(Uint32Op::Subtract(20)),
    );

    // Positive preimage search: out LP in 200..=210, out MED in 30..=40.
    let out_target = BgpRouteConstraints::new()
        .with_local_preference(200..=210)
        .with_med(30..=40);
    let witness = search_route_policy_with_options(
        &cfg,
        "REL_ARITH",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&out_target),
        &opts,
    )
    .expect("must synthesize input LP in 150..=160 and MED in 50..=60");
    let out = witness.output_route.expect("output");
    assert_eq!(
        out.local_preference,
        witness.input_route.local_preference + 50
    );
    assert_eq!(out.med, witness.input_route.med - 20);
    assert!((200..=210).contains(&out.local_preference));
    assert!((30..=40).contains(&out.med));

    // Impossible output: saturating LP + 50 can NEVER produce LP <= 49.
    let impossible = BgpRouteConstraints::new().with_local_preference(0..=49);
    let unsat = search_route_policy_with_options(
        &cfg,
        "REL_ARITH",
        &BgpRouteConstraints::new(),
        RoutePolicyAction::Permit,
        Some(&impossible),
        &opts,
    );
    assert!(
        unsat.is_none(),
        "saturating LP + 50 must prove output LP <= 49 is UNSAT"
    );

    // Violated-output verification: input LP in 100..=200 guarantees output LP in 150..=250.
    let bounded_in = BgpRouteConstraints::new().with_local_preference(100..=200);
    let bounded_out = BgpRouteConstraints::new().with_local_preference(150..=250);
    let no_violation =
        SearchRoutePolicyQuery::new("REL_ARITH", bounded_in, RoutePolicyAction::Permit)
            .with_violated_output(bounded_out)
            .with_eval_options(opts)
            .execute(&cfg);
    assert!(
        no_violation.is_none(),
        "input LP 100..=200 with +50 must guarantee output LP 150..=250"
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

    cfg.policy_mut().route_policies.insert(
        "TWO_STEP".to_string(),
        make_policy("TWO_STEP", vec![s1.clone(), s2.clone()]),
    );
    cfg.policy_mut().route_policies.insert(
        "ONE_STEP".to_string(),
        make_policy(
            "ONE_STEP",
            vec![RoutePolicyStatement::new(RoutePolicyAction::Permit)],
        ),
    );
    cfg.policy_mut()
        .route_policies
        .insert("ADD_SUB".to_string(), make_policy("ADD_SUB", vec![s1, s2]));

    // (+10 then +20) == (+30) over ALL u32 values including u32::MAX saturation!
    let mut exts_sum = BTreeMap::new();
    exts_sum.insert(
        ("TWO_STEP".to_string(), 0),
        StatementExtension::new().with_med_op(Uint32Op::Add(10)),
    );
    exts_sum.insert(
        ("TWO_STEP".to_string(), 1),
        StatementExtension::new().with_med_op(Uint32Op::Add(20)),
    );
    exts_sum.insert(
        ("ONE_STEP".to_string(), 0),
        StatementExtension::new().with_med_op(Uint32Op::Add(30)),
    );
    let opts_sum = PolicyEvalOptions {
        vendor_semantics: PolicyVendorSemantics::ReadIntermediate,
        session_context: None,
        statement_extensions: exts_sum,
    };
    let eq_sum = compare_route_policies_with_options(
        &cfg,
        "TWO_STEP",
        "ONE_STEP",
        &BgpRouteConstraints::new(),
        &opts_sum,
        &opts_sum,
    );
    assert!(
        eq_sum.is_none(),
        "saturating (+10 then +20) must be proven equivalent to (+30) over all u32"
    );

    // (+10 then -5) vs (+5): equivalent on 0..=1000, but diverges at u32::MAX saturation!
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

    let safe_range = BgpRouteConstraints::new().with_med(0..=1_000);
    let eq_safe = compare_route_policies_with_options(
        &cfg,
        "ADD_SUB",
        "ONE_STEP",
        &safe_range,
        &opts_add_sub,
        &opts_add_5,
    );
    assert!(
        eq_safe.is_none(),
        "(+10 then -5) and (+5) must be equivalent on 0..=1000"
    );

    let sat_diff = compare_route_policies_with_options(
        &cfg,
        "ADD_SUB",
        "ONE_STEP",
        &BgpRouteConstraints::new(),
        &opts_add_sub,
        &opts_add_5,
    )
    .expect("(+10 then -5) must diverge from (+5) at u32::MAX saturation boundary");
    let med_a = sat_diff.output_a.expect("output_a").med;
    let med_b = sat_diff.output_b.expect("output_b").med;
    assert_ne!(med_a, med_b);
    assert_eq!(
        med_a,
        sat_diff
            .input_route
            .med
            .saturating_add(10)
            .saturating_sub(5)
    );
    assert_eq!(med_b, sat_diff.input_route.med.saturating_add(5));
}
