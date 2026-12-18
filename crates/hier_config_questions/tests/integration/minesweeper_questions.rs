//! Integration tests for Batfish-analogous Minesweeper symbolic route-policy
//! questions and assertion helpers in `hier_config_questions::minesweeper`.
//!
//! All test IP addresses strictly use RFC 5737 (IPv4) ranges.

use hier_config_dataplane::{BgpRouteConstraints, PrefixSpaceConstraint};
use hier_config_ir::{
    AclAction, BgpPeerGroup, BgpProcess, IpPrefix, NeutralConfig, NeutralDeviceConfig, PrefixList,
    PrefixListEntry, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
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

    cfg.policy_mut().prefix_lists.insert(
        "RFC5737_A".to_string(),
        PrefixList {
            name: "RFC5737_A".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("192.0.2.0/24"),
                min_prefix_len: Some(24),
                max_prefix_len: Some(28),
            }],
        },
    );
    cfg.policy_mut().prefix_lists.insert(
        "RFC5737_B".to_string(),
        PrefixList {
            name: "RFC5737_B".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("198.51.100.0/24"),
                min_prefix_len: Some(24),
                max_prefix_len: Some(28),
            }],
        },
    );

    // SAFE_IN: denies 198.51.100.0/24..28, permits 192.0.2.0/24..28 with LP=200
    let mut deny_b = RoutePolicyStatement::new(RoutePolicyAction::Deny);
    deny_b.match_prefix_lists = vec!["RFC5737_B".to_string()];

    let mut permit_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    permit_a.match_prefix_lists = vec!["RFC5737_A".to_string()];
    permit_a.set_local_preference = Some(200);

    cfg.policy_mut().route_policies.insert(
        "SAFE_IN".to_string(),
        RoutePolicy {
            name: "SAFE_IN".to_string(),
            statements: vec![deny_b, permit_a.clone()],
        },
    );

    // EQUIV_IN: directly permits only 192.0.2.0/24..28 with LP=200 (equivalent to SAFE_IN!)
    cfg.policy_mut().route_policies.insert(
        "EQUIV_IN".to_string(),
        RoutePolicy {
            name: "EQUIV_IN".to_string(),
            statements: vec![permit_a.clone()],
        },
    );

    // LEAKY_IN: permits 192.0.2.0/24..28 with LP=200 AND permits 198.51.100.0/24..28 with LP=150
    let mut permit_b = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    permit_b.match_prefix_lists = vec!["RFC5737_B".to_string()];
    permit_b.set_local_preference = Some(150);

    cfg.policy_mut().route_policies.insert(
        "LEAKY_IN".to_string(),
        RoutePolicy {
            name: "LEAKY_IN".to_string(),
            statements: vec![permit_a, permit_b],
        },
    );

    let mut pg_safe = BgpPeerGroup::new("PG_SAFE");
    pg_safe.import_policy = Some("SAFE_IN".to_string());
    pg_safe.export_policy = Some("SAFE_IN".to_string());

    let mut pg_equiv = BgpPeerGroup::new("PG_EQUIV");
    pg_equiv.import_policy = Some("EQUIV_IN".to_string());
    pg_equiv.export_policy = Some("LEAKY_IN".to_string());

    let mut bgp = BgpProcess::new(65001);
    bgp.peer_groups.insert(pg_safe.name.clone(), pg_safe);
    bgp.peer_groups.insert(pg_equiv.name.clone(), pg_equiv);
    cfg.routing.bgp_processes.push(bgp);

    NetworkSnapshot::new().with_device("edge-r1", NeutralDeviceConfig::from_model(cfg))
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
    assert_eq!(row.get("Node").and_then(|v| v.as_str()), Some("edge-r1"));
    assert_eq!(
        row.get("Policy_Name").and_then(|v| v.as_str()),
        Some("LEAKY_IN")
    );
    assert_eq!(row.get("Action").and_then(|v| v.as_str()), Some("PERMIT"));
    assert!(row.get("Input_Route").is_some_and(|v| !v.is_null()));
    assert!(row.get("Output_Route").is_some_and(|v| !v.is_null()));

    // Violated output constraint check: LEAKY_IN permits a route with LP != 200
    let viol_table =
        SearchRoutePoliciesQuestion::new(BgpRouteConstraints::new(), RoutePolicyAction::Permit)
            .with_policies(vec!["SAFE_IN".to_string(), "LEAKY_IN".to_string()])
            .with_violated_output_constraints(
                BgpRouteConstraints::new().with_local_preference(200..=200),
            )
            .execute(&snap);
    assert_eq!(viol_table.len(), 1);
    assert_eq!(
        viol_table.rows()[0]
            .get("Policy_Name")
            .and_then(|v| v.as_str()),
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
