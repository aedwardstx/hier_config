//! Integration tests for Batfish-analogous Minesweeper symbolic route-policy
//! questions and assertion helpers in `hier_config_questions::minesweeper`.
//!
//! All test IP addresses strictly use RFC 5737 (IPv4) ranges.

use crate::common::{assert_row_strs, col_names, ip_pfx as p4, snap_from_models, svec};
use hier_config_ir::{
    AclAction, BgpPeerGroup, BgpProcess, NeutralConfig, PrefixList, PrefixListEntry, RoutePolicy,
    RoutePolicyAction, RoutePolicyStatement,
};
use hier_config_minesweeper::{BgpRouteConstraints, PrefixSpaceConstraint};
use hier_config_questions::{
    ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion, SearchRoutePoliciesQuestion,
    assert_route_policies_equivalent, assert_route_policy_never_permits,
};
use hier_config_questions_core::RoutePolicyDirection;
use hier_config_topology::NetworkSnapshot;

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
    cfg.routing_mut().bgp_processes.push(bgp);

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

    assert_eq!(
        col_names(&table),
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
    assert_row_strs(
        row,
        &[
            ("Node", "edge-r1"),
            ("Policy_Name", "LEAKY_IN"),
            ("Action", "PERMIT"),
        ],
    );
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
    assert_row_strs(&viol_table.rows()[0], &[("Policy_Name", "LEAKY_IN")]);
}

#[test]
fn compare_route_policies_question_and_assertions() {
    let snap = build_test_snapshot();

    // SAFE_IN and EQUIV_IN are semantically equivalent -> 0 rows
    let equiv_table = CompareRoutePoliciesQuestion::new("SAFE_IN", "EQUIV_IN")
        .with_nodes(vec!["edge-r1".to_string()])
        .execute(&snap);
    assert_eq!(
        col_names(&equiv_table),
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
    assert_row_strs(
        &diff_table.rows()[0],
        &[("Action_A", "DENY"), ("Action_B", "PERMIT")],
    );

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
    assert_row_strs(
        &out_table.rows()[0],
        &[("Action_A", "DENY"), ("Action_B", "PERMIT")],
    );
}

#[test]
fn policy_transfer_cache_500_device_fleet_high_hit_rate_and_fast() {
    use hier_config_minesweeper::PolicyTransferCache;
    use std::sync::Arc;
    use std::time::Instant;

    // Build one shared PolicyCatalog and clone its Arc across 500 devices.
    let mut base = NeutralConfig::new();
    base.policy_mut().prefix_lists.insert(
        "PL_CUST".to_string(),
        PrefixList {
            name: "PL_CUST".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: p4("192.0.2.0/24"),
                min_prefix_len: Some(24),
                max_prefix_len: Some(28),
            }],
        },
    );
    let mut permit_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    permit_a.match_prefix_lists = vec!["PL_CUST".to_string()];
    permit_a.set_local_preference = Some(200);
    permit_a.set_weight = Some(500);
    permit_a.set_color = Some(42);
    permit_a.set_next_hop_self = true;

    let mut permit_b = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    permit_b.match_prefix_lists = vec!["PL_CUST".to_string()];
    permit_b.set_local_preference = Some(150);

    base.policy_mut().route_policies.insert(
        "FLEET_IN_A".to_string(),
        RoutePolicy {
            name: "FLEET_IN_A".to_string(),
            statements: vec![permit_a],
        },
    );
    base.policy_mut().route_policies.insert(
        "FLEET_IN_B".to_string(),
        RoutePolicy {
            name: "FLEET_IN_B".to_string(),
            statements: vec![permit_b],
        },
    );
    let shared_policy = Arc::clone(&base.policy);

    let mut snap = NetworkSnapshot::new();
    for i in 0..500usize {
        let name = format!("leaf-{i:04}");
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(name.clone());
        cfg.policy = Arc::clone(&shared_policy);
        let mut bgp = BgpProcess::new(65001);
        let mut pg_a = BgpPeerGroup::new("PG_A");
        pg_a.import_policy = Some("FLEET_IN_A".to_string());
        let mut pg_b = BgpPeerGroup::new("PG_B");
        pg_b.import_policy = Some("FLEET_IN_B".to_string());
        bgp.peer_groups.insert("PG_A".to_string(), pg_a);
        bgp.peer_groups.insert("PG_B".to_string(), pg_b);
        cfg.routing_mut().bgp_processes.push(bgp);
        snap = snap.with_device(name, hier_config_ir::NeutralDeviceConfig::from_model(cfg));
    }

    let cache = PolicyTransferCache::new();
    let start = Instant::now();
    let search_table = SearchRoutePoliciesQuestion::new(
        BgpRouteConstraints::new().with_prefix(PrefixSpaceConstraint::subtree(p4("192.0.2.0/24"))),
        RoutePolicyAction::Permit,
    )
    .with_policies(svec(&["FLEET_IN_A"]))
    .execute_with_cache(&snap, &cache);
    let elapsed = start.elapsed();

    assert_eq!(search_table.len(), 500);
    assert_eq!(cache.misses(), 1);
    assert_eq!(cache.hits(), 499);
    assert!(
        cache.hit_rate() >= 0.99,
        "expected >= 99% hit rate, got {:.4}",
        cache.hit_rate()
    );
    assert!(
        elapsed.as_secs_f64() < 5.0,
        "500-device cached search took too long: {elapsed:?}"
    );

    // Verify optional extended witness attributes are emitted alongside standard Batfish keys.
    let out_route = search_table.rows()[0]
        .get("Output_Route")
        .expect("Output_Route");
    let out_map = out_route.as_map().expect("Output_Route map");
    assert!(out_map.contains_key("prefix"));
    assert!(out_map.contains_key("local_preference"));
    assert_eq!(
        out_map
            .get("weight")
            .and_then(hier_config_questions_core::AnswerValue::as_i64),
        Some(500)
    );
    assert_eq!(
        out_map
            .get("color")
            .and_then(hier_config_questions_core::AnswerValue::as_i64),
        Some(42)
    );
    assert_eq!(
        out_map
            .get("next_hop_self")
            .and_then(hier_config_questions_core::AnswerValue::as_bool),
        Some(true)
    );

    // CompareRoutePoliciesQuestion + ComparePeerGroupPoliciesQuestion also hit the cache.
    let cmp_cache = PolicyTransferCache::new();
    let cmp_table = CompareRoutePoliciesQuestion::new("FLEET_IN_A", "FLEET_IN_B")
        .execute_with_cache(&snap, &cmp_cache);
    assert_eq!(cmp_table.len(), 500);
    assert_eq!(cmp_cache.misses(), 1);
    assert_eq!(cmp_cache.hits(), 499);

    let pg_cache = PolicyTransferCache::new();
    let pg_table = ComparePeerGroupPoliciesQuestion::new("PG_A", "PG_B", RoutePolicyDirection::In)
        .execute_with_cache(&snap, &pg_cache);
    assert_eq!(pg_table.len(), 500);
    assert_eq!(pg_cache.misses(), 1);
    assert_eq!(pg_cache.hits(), 499);
}

#[test]
fn test_route_policies_question_honors_ipv6_acls() {
    use hier_config_ir::{IpPrefix, Ipv6AccessList, Ipv6AclLine, Ipv6Prefix, RoutePolicyContext};
    use hier_config_questions_core::TestRoutePoliciesQuestion;
    use std::net::Ipv6Addr;

    let mut cfg = NeutralConfig::new();
    cfg.system.hostname = Some("v6-edge".to_string());
    let v6_pfx = Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0x0db8, 0x0010, 0, 0, 0, 0, 0), 48)
        .expect("v6 prefix");
    let mut line = Ipv6AclLine::new(AclAction::Permit);
    line.src_prefix = Some(v6_pfx);
    let acl6 = Ipv6AccessList {
        name: "ACL_V6_CUST".to_string(),
        lines: vec![line],
    };
    cfg.security_mut()
        .ipv6_acls
        .insert("ACL_V6_CUST".to_string(), acl6);

    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_acls = vec!["ACL_V6_CUST".to_string()];
    stmt.set_local_preference = Some(250);
    cfg.policy_mut().route_policies.insert(
        "RM_V6_ACL".to_string(),
        RoutePolicy {
            name: "RM_V6_ACL".to_string(),
            statements: vec![stmt],
        },
    );

    let snap = snap_from_models([("v6-edge", cfg)]);
    let ctx = RoutePolicyContext::new(IpPrefix::V6(
        Ipv6Prefix::new(Ipv6Addr::new(0x2001, 0x0db8, 0x0010, 1, 0, 0, 0, 0), 64)
            .expect("v6 route"),
    ));
    let table = TestRoutePoliciesQuestion::new(ctx)
        .with_policies(svec(&["RM_V6_ACL"]))
        .execute(&snap);
    assert_eq!(table.len(), 1);
    assert_row_strs(&table.rows()[0], &[("action", "PERMIT")]);
}

#[test]
fn compare_route_policies_differential_detects_cross_snapshot_change() {
    let reference = build_test_snapshot();
    let candidate = build_test_snapshot();

    let same = CompareRoutePoliciesQuestion::new("SAFE_IN", "SAFE_IN")
        .execute_differential(&candidate, &reference);
    assert!(same.is_empty());

    // Candidate SAFE_IN vs reference LEAKY_IN mirrors the same-snapshot divergence.
    let diff = CompareRoutePoliciesQuestion::new("SAFE_IN", "LEAKY_IN")
        .execute_differential(&candidate, &reference);
    assert_eq!(diff.len(), 1);
    assert_row_strs(
        &diff.rows()[0],
        &[
            ("Node", "edge-r1"),
            ("Policy_A", "SAFE_IN"),
            ("Policy_B", "LEAKY_IN"),
            ("Action_A", "DENY"),
            ("Action_B", "PERMIT"),
        ],
    );

    // Nodes missing from the reference are skipped.
    let empty_ref = NetworkSnapshot::new();
    assert!(
        CompareRoutePoliciesQuestion::new("SAFE_IN", "LEAKY_IN")
            .execute_differential(&candidate, &empty_ref)
            .is_empty()
    );
}

#[test]
fn compare_peer_group_policies_differential_detects_cross_snapshot_change() {
    let reference = build_test_snapshot();
    let candidate = build_test_snapshot();
    let q = |a: &str, b: &str| {
        ComparePeerGroupPoliciesQuestion::new(a, b, RoutePolicyDirection::Out)
            .execute_differential(&candidate, &reference)
    };
    assert!(q("PG_SAFE", "PG_SAFE").is_empty());
    let diff = q("PG_SAFE", "PG_EQUIV");
    assert_eq!(diff.len(), 1);
    assert_row_strs(
        &diff.rows()[0],
        &[("Action_A", "DENY"), ("Action_B", "PERMIT")],
    );
}
