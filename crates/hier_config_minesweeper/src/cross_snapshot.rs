//! Cross-snapshot route-policy and peer-group comparison.
//!
//! The symbolic engine compares two policies held in one [`NeutralConfig`]. To compare
//! a candidate policy with its reference-snapshot counterpart, the reference policy
//! catalog and ACLs are copied into a clone of the candidate config under a reserved
//! name prefix, and every name the reference statements reference is rewritten to the
//! prefixed copy. The normal same-config comparison then runs on the merged config.

use hier_config_ir::{BgpPeerGroup, NeutralConfig, RoutePolicy, RoutePolicyStatement};

use crate::{
    BgpRouteConstraints, MinesweeperError, MinesweeperStats, PolicyEvalOptions,
    PolicyTransferCache, RoutePolicyDiffWitness, RoutePolicyDirection,
    try_compare_peer_group_policies_with_cache, try_compare_route_policies_with_cache,
    unwrap_or_debug_assert_replay,
};

/// Reserved prefix applied to reference-snapshot names inside a merged config.
pub const REFERENCE_NAME_PREFIX: &str = "__hcfg_reference__::";

fn prefixed(name: &str) -> String {
    format!("{REFERENCE_NAME_PREFIX}{name}")
}

fn prefix_all(names: &mut [String]) {
    for name in names {
        *name = prefixed(name);
    }
}

fn prefix_opt(name: &mut Option<String>) {
    if let Some(name) = name {
        *name = prefixed(name);
    }
}

/// Rewrites every catalog reference in `stmt` to its prefixed reference copy.
///
/// Undefined names are prefixed too so they stay undefined instead of binding to a
/// candidate list of the same name. Community names that are not reference community
/// lists are literal atoms and are left unchanged.
fn prefix_statement(stmt: &mut RoutePolicyStatement, reference: &NeutralConfig) {
    prefix_all(&mut stmt.match_prefix_lists);
    prefix_all(&mut stmt.match_not_prefix_lists);
    prefix_all(&mut stmt.match_acls);
    prefix_all(&mut stmt.match_as_path_lists);
    prefix_all(&mut stmt.match_policies);
    prefix_all(&mut stmt.match_conditions);
    prefix_opt(&mut stmt.call_policy);
    let lists = &reference.policy.community_lists;
    for names in [
        &mut stmt.match_communities,
        &mut stmt.match_not_communities,
        &mut stmt.set_communities,
        &mut stmt.add_communities,
        &mut stmt.delete_communities,
    ] {
        for name in names.iter_mut() {
            if lists.get(name).is_some() {
                *name = prefixed(name);
            }
        }
    }
}

/// Returns a clone of `candidate` that also holds every reference policy catalog
/// entry and ACL under [`REFERENCE_NAME_PREFIX`].
#[must_use]
pub fn merge_reference_catalog(
    candidate: &NeutralConfig,
    reference: &NeutralConfig,
) -> NeutralConfig {
    let mut merged = candidate.clone();
    let ref_policy = &reference.policy;
    let policy = merged.policy_mut();
    for (name, list) in &ref_policy.prefix_lists {
        let mut list = (**list).clone();
        list.name = prefixed(name);
        policy.prefix_lists.insert_val(prefixed(name), list);
    }
    for (name, list) in &ref_policy.community_lists {
        let mut list = (**list).clone();
        list.name = prefixed(name);
        policy.community_lists.insert_val(prefixed(name), list);
    }
    for (name, list) in &ref_policy.as_path_lists {
        let mut list = (**list).clone();
        list.name = prefixed(name);
        policy.as_path_lists.insert_val(prefixed(name), list);
    }
    for (name, cond) in &ref_policy.route_conditions {
        let mut cond = (**cond).clone();
        cond.name = prefixed(name);
        policy.route_conditions.insert_val(prefixed(name), cond);
    }
    for (name, route_policy) in &ref_policy.route_policies {
        let mut statements = route_policy.statements.clone();
        for stmt in &mut statements {
            prefix_statement(stmt, reference);
        }
        let renamed = RoutePolicy {
            name: prefixed(name),
            statements,
        };
        policy.route_policies.insert_val(prefixed(name), renamed);
    }
    if let Some(ref_security) = reference.security.as_deref() {
        let security = merged.security_mut();
        for (name, acl) in &ref_security.ipv4_acls {
            let mut acl = (**acl).clone();
            acl.name = prefixed(name);
            security.ipv4_acls.insert_val(prefixed(name), acl);
        }
        for (name, acl) in &ref_security.ipv6_acls {
            let mut acl = (**acl).clone();
            acl.name = prefixed(name);
            security.ipv6_acls.insert_val(prefixed(name), acl);
        }
    }
    merged
}

fn strip_reference_prefix(witness: &mut RoutePolicyDiffWitness) {
    witness.policy_a = witness.policy_a.replace(REFERENCE_NAME_PREFIX, "");
    witness.policy_b = witness.policy_b.replace(REFERENCE_NAME_PREFIX, "");
}

/// Compares `candidate_policy` in `candidate` with `reference_policy` in `reference`.
///
/// The witness reports the candidate side as `a` and the reference side as `b`; names
/// are reported without the internal reference prefix. `None` proves equivalence over
/// `input`. The merged two-snapshot catalog is rebuilt per call, so results are not
/// memoized across calls. Session contexts that are not set explicitly in the options are inferred
/// from the candidate's BGP configuration for both sides.
///
/// # Errors
/// Returns [`MinesweeperError`] on solver budget exhaustion, invalid regex, or witness
/// replay mismatch.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors try_compare_route_policies_with_cache plus the second snapshot"
)]
pub fn try_compare_route_policies_across(
    candidate: &NeutralConfig,
    reference: &NeutralConfig,
    candidate_policy: &str,
    reference_policy: &str,
    input: &BgpRouteConstraints,
    candidate_options: &PolicyEvalOptions,
    reference_options: &PolicyEvalOptions,
) -> Result<(Option<RoutePolicyDiffWitness>, MinesweeperStats), MinesweeperError> {
    let merged = merge_reference_catalog(candidate, reference);
    let (mut witness, stats) = try_compare_route_policies_with_cache(
        &merged,
        candidate_policy,
        &prefixed(reference_policy),
        input,
        candidate_options,
        reference_options,
        &PolicyTransferCache::new(),
    )?;
    if let Some(witness) = witness.as_mut() {
        strip_reference_prefix(witness);
    }
    Ok((witness, stats))
}

/// Infallible variant of [`try_compare_route_policies_across`].
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors try_compare_route_policies_across"
)]
#[must_use]
pub fn compare_route_policies_across(
    candidate: &NeutralConfig,
    reference: &NeutralConfig,
    candidate_policy: &str,
    reference_policy: &str,
    input: &BgpRouteConstraints,
    candidate_options: &PolicyEvalOptions,
    reference_options: &PolicyEvalOptions,
) -> Option<RoutePolicyDiffWitness> {
    unwrap_or_debug_assert_replay(try_compare_route_policies_across(
        candidate,
        reference,
        candidate_policy,
        reference_policy,
        input,
        candidate_options,
        reference_options,
    ))
}

fn prefix_peer_group(group: &mut BgpPeerGroup) {
    group.name = prefixed(&group.name);
    prefix_opt(&mut group.import_policy);
    prefix_opt(&mut group.export_policy);
    prefix_all(&mut group.import_policy_chain);
    prefix_all(&mut group.export_policy_chain);
    prefix_opt(&mut group.distribute_list_in);
    prefix_opt(&mut group.distribute_list_out);
    prefix_opt(&mut group.filter_list_in);
    prefix_opt(&mut group.filter_list_out);
    prefix_opt(&mut group.default_originate_route_map);
}

/// Compares the effective `direction` pipeline of `candidate_group` in `candidate` with
/// `reference_group` in `reference`.
///
/// The reference group keeps its own BGP process context (local AS, default local
/// preference, AS-path limits). A group missing from either snapshot is treated as
/// permit-all, matching [`try_compare_peer_group_policies_with_cache`].
///
/// # Errors
/// Returns [`MinesweeperError`] on solver budget exhaustion, invalid regex, or witness
/// replay mismatch.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors try_compare_peer_group_policies_with_cache plus the second snapshot"
)]
pub fn try_compare_peer_group_policies_across(
    candidate: &NeutralConfig,
    reference: &NeutralConfig,
    candidate_group: &str,
    reference_group: &str,
    direction: RoutePolicyDirection,
    input: &BgpRouteConstraints,
    base_options: &PolicyEvalOptions,
) -> Result<(Option<RoutePolicyDiffWitness>, MinesweeperStats), MinesweeperError> {
    let mut merged = merge_reference_catalog(candidate, reference);
    let reference_process = reference
        .routing
        .bgp_processes
        .iter()
        .find_map(|bgp| bgp.peer_groups.get(reference_group).map(|pg| (bgp, pg)));
    if let Some((bgp, group)) = reference_process {
        let mut process = bgp.clone();
        process.neighbors.clear();
        let mut group = group.clone();
        prefix_peer_group(&mut group);
        process.peer_groups.clear();
        process.peer_groups.insert(group.name.clone(), group);
        merged.routing_mut().bgp_processes.push(process);
    }
    let (mut witness, stats) = try_compare_peer_group_policies_with_cache(
        &merged,
        candidate_group,
        &prefixed(reference_group),
        direction,
        input,
        base_options,
        &PolicyTransferCache::new(),
    )?;
    if let Some(witness) = witness.as_mut() {
        strip_reference_prefix(witness);
    }
    Ok((witness, stats))
}

/// Infallible variant of [`try_compare_peer_group_policies_across`].
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors try_compare_peer_group_policies_across"
)]
#[must_use]
pub fn compare_peer_group_policies_across(
    candidate: &NeutralConfig,
    reference: &NeutralConfig,
    candidate_group: &str,
    reference_group: &str,
    direction: RoutePolicyDirection,
    input: &BgpRouteConstraints,
    base_options: &PolicyEvalOptions,
) -> Option<RoutePolicyDiffWitness> {
    unwrap_or_debug_assert_replay(try_compare_peer_group_policies_across(
        candidate,
        reference,
        candidate_group,
        reference_group,
        direction,
        input,
        base_options,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        AclAction, BgpProcess, IpPrefix, PrefixList, PrefixListEntry, RoutePolicyAction,
    };

    fn config(prefix: &str, local_pref: u32) -> NeutralConfig {
        let mut cfg = NeutralConfig::new();
        let pfx: IpPrefix = prefix.parse().unwrap();
        cfg.policy_mut().prefix_lists.insert(
            "ALLOWED".to_string(),
            PrefixList {
                name: "ALLOWED".to_string(),
                entries: vec![PrefixListEntry {
                    sequence: Some(10),
                    action: AclAction::Permit,
                    prefix: pfx,
                    min_prefix_len: None,
                    max_prefix_len: Some(32),
                }],
            },
        );
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.match_prefix_lists = vec!["ALLOWED".to_string()];
        stmt.set_local_preference = Some(local_pref);
        stmt.match_communities = vec!["65000:1".to_string()];
        cfg.policy_mut().route_policies.insert(
            "IMPORT".to_string(),
            RoutePolicy {
                name: "IMPORT".to_string(),
                statements: vec![stmt],
            },
        );
        let mut bgp = BgpProcess::new(65001);
        let mut pg = BgpPeerGroup::new("UPSTREAM");
        pg.import_policy = Some("IMPORT".to_string());
        bgp.peer_groups.insert("UPSTREAM".to_string(), pg);
        cfg.routing_mut().bgp_processes.push(bgp);
        cfg
    }

    fn compare(cand: &NeutralConfig, refc: &NeutralConfig) -> Option<RoutePolicyDiffWitness> {
        let opts = PolicyEvalOptions::new();
        compare_route_policies_across(
            cand,
            refc,
            "IMPORT",
            "IMPORT",
            &BgpRouteConstraints::new(),
            &opts,
            &opts,
        )
    }

    #[test]
    fn identical_policies_across_snapshots_are_equivalent() {
        let cand = config("192.0.2.0/24", 200);
        let refc = config("192.0.2.0/24", 200);
        assert!(compare(&cand, &refc).is_none());
    }

    #[test]
    fn changed_prefix_list_across_snapshots_yields_witness() {
        let cand = config("198.51.100.0/24", 200);
        let refc = config("192.0.2.0/24", 200);
        let witness = compare(&cand, &refc).expect("prefix-list change must diverge");
        assert_eq!(witness.policy_a, "IMPORT");
        assert_eq!(witness.policy_b, "IMPORT");
        assert_ne!(witness.action_a, witness.action_b);
    }

    #[test]
    fn changed_set_action_across_snapshots_yields_witness() {
        let cand = config("192.0.2.0/24", 300);
        let refc = config("192.0.2.0/24", 200);
        let witness = compare(&cand, &refc).expect("local-pref change must diverge");
        assert_eq!(witness.action_a, witness.action_b);
        assert_ne!(witness.output_a, witness.output_b);
    }

    #[test]
    fn literal_community_names_are_not_prefixed() {
        let refc = config("192.0.2.0/24", 200);
        let merged = merge_reference_catalog(&NeutralConfig::new(), &refc);
        let policy = merged
            .policy
            .route_policies
            .get(&prefixed("IMPORT"))
            .expect("reference policy is merged");
        let stmt = &policy.statements[0];
        assert_eq!(stmt.match_communities, vec!["65000:1".to_string()]);
        assert_eq!(stmt.match_prefix_lists, vec![prefixed("ALLOWED")]);
    }

    #[test]
    fn peer_group_pipelines_compare_across_snapshots() {
        let opts = PolicyEvalOptions::new();
        let run = |cand: &NeutralConfig, refc: &NeutralConfig| {
            compare_peer_group_policies_across(
                cand,
                refc,
                "UPSTREAM",
                "UPSTREAM",
                RoutePolicyDirection::In,
                &BgpRouteConstraints::new(),
                &opts,
            )
        };
        let same = config("192.0.2.0/24", 200);
        assert!(run(&same, &config("192.0.2.0/24", 200)).is_none());
        let witness = run(&config("198.51.100.0/24", 200), &same).expect("must diverge");
        assert!(witness.policy_a.starts_with("UPSTREAM("));
        assert!(witness.policy_b.starts_with("UPSTREAM("));
        assert!(!witness.policy_b.contains(REFERENCE_NAME_PREFIX));
    }
}
