//! Integration tests for Batfish-analogous Minesweeper symbolic route-policy
//! questions and assertion helpers in `hier_config_questions::minesweeper`.
//!
//! All test IP addresses strictly use RFC 5737 (IPv4) ranges.

use crate::common::{row_str, snap_from_models, svec};
use hier_config_dataplane::{BgpRouteConstraints, PrefixSpaceConstraint};
use hier_config_ir::{
    AclAction, BgpPeerGroup, BgpProcess, IpPrefix, NeutralConfig, PrefixList, PrefixListEntry,
    RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
};
use hier_config_questions::{
    ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion, RoutePolicyDirection,
    SearchRoutePoliciesQuestion, assert_route_policies_equivalent,
    assert_route_policy_never_permits,
};
use hier_config_topology::NetworkSnapshot;

fn p4(s: &str) -> IpPrefix {
    s.parse::<IpPrefix>().expect("valid IPv4 prefix")
}

fn build_test_snapshot() -> NetworkSnapshot {
    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some("edge-r1".to_string());

    for (name, cidr) in [
        ("RFC5737_A", "192.0.2.0/24"),
        ("RFC5737_B", "198.51.100.0/24"),
    ] {
        cfg.policy_mut().prefix_lists.insert(
            name.to_string(),
            PrefixList {
                name: name.to_string(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: p4(cidr),
                    min_prefix_len: Some(24),
                    max_prefix_len: Some(28),
                }],
            },
        );
    }

    let mk_stmt = |act, pl: &str, lp: Option<u32>| {
        let mut s = RoutePolicyStatement::new(act);
        s.match_prefix_lists = vec![pl.to_string()];
        s.set_local_preference = lp;
        s
    };
    let deny_b = mk_stmt(RoutePolicyAction::Deny, "RFC5737_B", None);
    let permit_a = mk_stmt(RoutePolicyAction::Permit, "RFC5737_A", Some(200));
    let permit_b = mk_stmt(RoutePolicyAction::Permit, "RFC5737_B", Some(150));

    for (name, statements) in [
        ("SAFE_IN", vec![deny_b, permit_a.clone()]),
        ("EQUIV_IN", vec![permit_a.clone()]),
        ("LEAKY_IN", vec![permit_a, permit_b]),
    ] {
        cfg.policy_mut().route_policies.insert(
            name.to_string(),
            RoutePolicy {
                name: name.to_string(),
                statements,
            },
        );
    }

    let mut bgp = BgpProcess::new(65001);
    for (name, imp, exp) in [
        ("PG_SAFE", "SAFE_IN", "SAFE_IN"),
        ("PG_EQUIV", "EQUIV_IN", "LEAKY_IN"),
    ] {
        let mut pg = BgpPeerGroup::new(name);
        pg.import_policy = Some(imp.to_string());
        pg.export_policy = Some(exp.to_string());
        bgp.peer_groups.insert(name.to_string(), pg);
    }
    cfg.routing.bgp_processes.push(bgp);

    snap_from_models([("edge-r1", cfg)])
}

#[test]
fn search_route_policies_question_emits_batfish_columns() {
    let snap = build_test_snapshot();
    let input = BgpRouteConstraints::new()
        .with_prefix(PrefixSpaceConstraint::subtree(p4("198.51.100.0/24")));

    let table = SearchRoutePoliciesQuestion::new(input, RoutePolicyAction::Permit)
        .with_nodes(vec!["edge-r1".to_string()])
        .execute(&snap);

    let col_names: Vec<&str> = table.columns().iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        col_names,
        vec![
            "Node",
            "Policy_Name",
            "Input_Route",
            "Action",
            "Output_Route",
            "Difference",
        ]
    );

    // Only LEAKY_IN permits 198.51.100.0/24..28
    assert_eq!(table.len(), 1);
    let row = &table.rows()[0];
    assert_eq!(row_str(row, "Node"), Some("edge-r1"));
    assert_eq!(row_str(row, "Policy_Name"), Some("LEAKY_IN"));
    assert_eq!(row_str(row, "Action"), Some("PERMIT"));
    assert!(row.get("Input_Route").is_some_and(|v| !v.is_null()));
    assert!(row.get("Output_Route").is_some_and(|v| !v.is_null()));

    // Violated output constraint check: LEAKY_IN permits a route with LP != 200
    let viol_table =
        SearchRoutePoliciesQuestion::new(BgpRouteConstraints::new(), RoutePolicyAction::Permit)
            .with_policies(svec(&["SAFE_IN", "LEAKY_IN"]))
            .with_violated_output_constraints(
                BgpRouteConstraints::new().with_local_preference(200..=200),
            )
            .execute(&snap);
    assert_eq!(viol_table.len(), 1);
    assert_eq!(
        row_str(&viol_table.rows()[0], "Policy_Name"),
        Some("LEAKY_IN")
    );
}

#[test]
fn compare_route_policies_question_and_assertions() {
    let snap = build_test_snapshot();

    // SAFE_IN and EQUIV_IN are semantically equivalent -> 0 rows
    let equiv_table = CompareRoutePoliciesQuestion::new("SAFE_IN", "EQUIV_IN")
        .with_nodes(vec!["edge-r1".to_string()])
        .execute(&snap);
    let col_names: Vec<&str> = equiv_table
        .columns()
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(
        col_names,
        vec![
            "Node",
            "Policy_A",
            "Policy_B",
            "Input_Route",
            "Action_A",
            "Action_B",
            "Output_A",
            "Output_B",
        ]
    );
    assert!(equiv_table.is_empty());

    // SAFE_IN vs LEAKY_IN diverge -> 1 row
    let diff_table = CompareRoutePoliciesQuestion::new("SAFE_IN", "LEAKY_IN").execute(&snap);
    assert_eq!(diff_table.len(), 1);
    let row = &diff_table.rows()[0];
    assert_eq!(row.get("Action_A").and_then(|v| v.as_str()), Some("DENY"));
    assert_eq!(row.get("Action_B").and_then(|v| v.as_str()), Some("PERMIT"));

    // Assertions: pass & fail paths
    let pass_never = assert_route_policy_never_permits(
        &snap,
        Some("edge-r1"),
        "SAFE_IN",
        BgpRouteConstraints::new()
            .with_prefix(PrefixSpaceConstraint::subtree(p4("198.51.100.0/24"))),
    );
    assert!(pass_never.is_passed());

    let fail_never = assert_route_policy_never_permits(
        &snap,
        Some("edge-r1"),
        "LEAKY_IN",
        BgpRouteConstraints::new()
            .with_prefix(PrefixSpaceConstraint::subtree(p4("198.51.100.0/24"))),
    );
    assert!(fail_never.is_failed());
    assert_eq!(fail_never.failing_rows.len(), 1);

    let pass_equiv = assert_route_policies_equivalent(
        &snap,
        Some("edge-r1"),
        "SAFE_IN",
        "EQUIV_IN",
        BgpRouteConstraints::new(),
    );
    assert!(pass_equiv.is_passed());

    let fail_equiv = assert_route_policies_equivalent(
        &snap,
        None,
        "SAFE_IN",
        "LEAKY_IN",
        BgpRouteConstraints::new(),
    );
    assert!(fail_equiv.is_failed());
    assert_eq!(fail_equiv.failing_rows.len(), 1);
}

#[test]
fn compare_peer_group_policies_question_in_and_out() {
    let snap = build_test_snapshot();

    // Inbound: PG_SAFE (SAFE_IN) vs PG_EQUIV (EQUIV_IN) -> equivalent (0 rows)
    let in_table =
        ComparePeerGroupPoliciesQuestion::new("PG_SAFE", "PG_EQUIV", RoutePolicyDirection::In)
            .with_nodes(vec!["edge-r1".to_string()])
            .execute(&snap);
    assert!(in_table.is_empty());

    // Outbound: PG_SAFE (SAFE_IN) vs PG_EQUIV (LEAKY_IN) -> diverge (1 row)
    let out_table =
        ComparePeerGroupPoliciesQuestion::new("PG_SAFE", "PG_EQUIV", RoutePolicyDirection::Out)
            .with_input_constraints(BgpRouteConstraints::new())
            .execute(&snap);
    assert_eq!(out_table.len(), 1);
    assert_eq!(
        out_table.rows()[0].get("Action_A").and_then(|v| v.as_str()),
        Some("DENY")
    );
    assert_eq!(
        out_table.rows()[0].get("Action_B").and_then(|v| v.as_str()),
        Some("PERMIT")
    );
}
