//! Batfish-analogous Minesweeper symbolic route-policy verification questions
//! and assertion helpers:
//!
//! - [`SearchRoutePoliciesQuestion`] (`searchRoutePolicies`): columns `Node`,
//!   `Policy_Name`, `Input_Route`, `Action`, `Output_Route`, `Difference`.
//! - [`CompareRoutePoliciesQuestion`] (`compareRoutePolicies`): columns `Node`,
//!   `Policy_A`, `Policy_B`, `Input_Route`, `Action_A`, `Action_B`, `Output_A`,
//!   `Output_B`.
//! - [`ComparePeerGroupPoliciesQuestion`] (`comparePeerGroupPolicies`): compares
//!   effective inbound or outbound BGP peer-group route policies.
//! - [`assert_route_policy_never_permits`] and [`assert_route_policies_equivalent`]:
//!   declarative [`AssertionResult`] helpers backed by the pure-Rust Minesweeper solver.

use hier_config_ir::RoutePolicyAction;
use hier_config_minesweeper::{
    BgpRouteConstraints, RoutePolicyDirection as DataplaneDirection, SearchRoutePolicyQuery,
};
use hier_config_minesweeper::{
    PolicyEvalOptions, PolicyTransferCache, PolicyVendorSemantics,
    compare_peer_group_policies_across, compare_peer_group_policies_with_cache,
    compare_route_policies_across, compare_route_policies_with_cache,
    search_route_policy_all_with_cache,
};
use hier_config_questions_core::{answer_columns, answer_row, impl_question_builders};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerTable, AnswerValue};
use crate::assertions::AssertionResult;
use crate::batfish_questions::RoutePolicyDirection;
use crate::dsl::{policy_action_name, symbolic_route_to_answer_value as route_to_answer_value};

const fn to_dataplane_direction(dir: RoutePolicyDirection) -> DataplaneDirection {
    match dir {
        RoutePolicyDirection::In => DataplaneDirection::In,
        RoutePolicyDirection::Out => DataplaneDirection::Out,
    }
}

// ---------------------------------------------------------------------------
// SearchRoutePoliciesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `searchRoutePolicies` question that symbolically searches
/// matching route policies across devices in a [`NetworkSnapshot`].
///
/// Output columns: `Node`, `Policy_Name`, `Input_Route`, `Action`,
/// `Output_Route`, `Difference`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchRoutePoliciesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional route-policy name filter (empty inspects all policies on matching devices).
    pub policies: Vec<String>,
    /// Symbolic constraints on the input BGP route.
    pub input_constraints: BgpRouteConstraints,
    /// Expected route-policy decision (`Permit` or `Deny`).
    pub action: RoutePolicyAction,
    /// Optional symbolic constraints on the output BGP route.
    pub output_constraints: Option<BgpRouteConstraints>,
    /// When `true`, searches for a permitted route whose output **violates**
    /// `output_constraints`.
    pub invert_output: bool,
    /// Extended Minesweeper evaluation options (vendor read-modify-write semantics,
    /// BGP session AS context, and relative arithmetic / symbolic AS-path extensions).
    pub eval_options: PolicyEvalOptions,
    /// Maximum distinct witnesses emitted per `(node, policy)` pair (defaults to `1`,
    /// preserving Batfish single-counterexample semantics).
    pub max_witnesses_per_policy: usize,
}

impl_question_builders!(SearchRoutePoliciesQuestion {
    set nodes: Vec<String> => with_nodes,
    set policies: Vec<String> => with_policies,
});

impl SearchRoutePoliciesQuestion {
    /// `input_constraints` that result in `action`.
    pub const fn new(input_constraints: BgpRouteConstraints, action: RoutePolicyAction) -> Self {
        Self {
            nodes: Vec::new(),
            policies: Vec::new(),
            input_constraints,
            action,
            output_constraints: None,
            invert_output: false,
            eval_options: PolicyEvalOptions::new(),
            max_witnesses_per_policy: 1,
        }
    }

    /// Attaches extended Minesweeper evaluation options.
    #[must_use]
    pub fn with_eval_options(mut self, options: PolicyEvalOptions) -> Self {
        self.eval_options = options;
        self
    }

    /// Sets per-vendor read-modify-write semantics for multi-term route policies.
    #[must_use]
    pub const fn with_vendor_semantics(mut self, semantics: PolicyVendorSemantics) -> Self {
        self.eval_options.vendor_semantics = semantics;
        self
    }

    /// Sets the maximum number of distinct witnesses synthesized per policy.
    #[must_use]
    pub const fn with_max_witnesses_per_policy(mut self, max_witnesses: usize) -> Self {
        self.max_witnesses_per_policy = max_witnesses;
        self
    }

    /// Restricts evaluation to the specified device names.
    /// Restricts evaluation to the specified route-policy names.
    /// Attaches output constraints that a permitted witness route must satisfy.
    #[must_use]
    pub fn with_output_constraints(mut self, output: BgpRouteConstraints) -> Self {
        self.output_constraints = Some(output);
        self.invert_output = false;
        self
    }

    /// Attaches output constraints that a permitted witness route must **violate**.
    #[must_use]
    pub fn with_violated_output_constraints(mut self, output: BgpRouteConstraints) -> Self {
        self.output_constraints = Some(output);
        self.invert_output = true;
        self
    }

    /// Executes the symbolic search across `snapshot` using a fresh snapshot-scoped
    /// [`PolicyTransferCache`] and returns an [`AnswerTable`].
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let cache = PolicyTransferCache::new();
        self.execute_with_cache(snapshot, &cache)
    }

    /// Executes the symbolic search across `snapshot`, reusing compiled policy
    /// summaries and verified witnesses via `cache` across fleet devices sharing
    /// `Arc<PolicyCatalog>`.
    pub fn execute_with_cache(
        &self,
        snapshot: &NetworkSnapshot,
        cache: &PolicyTransferCache,
    ) -> AnswerTable {
        let columns = answer_columns! {
            "Node": Str, "Policy_Name": Str, "Input_Route": Obj, "Action": Str,
            "Output_Route": Obj, "Difference": List,
        };

        let max_w = self.max_witnesses_per_policy.max(1);
        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            let model = &device.neutral;
            for policy_name in model.policy.route_policies.keys() {
                if !crate::dsl::matches_filter(&self.policies, policy_name) {
                    continue;
                }
                let eff_opts = self.eval_options.clone();
                let mut query = SearchRoutePolicyQuery::new(
                    policy_name.as_ref(),
                    self.input_constraints.clone(),
                    self.action,
                )
                .with_eval_options(eff_opts);
                if let Some(out) = &self.output_constraints {
                    if self.invert_output {
                        query = query.with_violated_output(out.clone());
                    } else {
                        query = query.with_output(out.clone());
                    }
                }
                for witness in search_route_policy_all_with_cache(model, &query, max_w, cache) {
                    let output_val = witness
                        .output_route
                        .as_ref()
                        .map_or(AnswerValue::Null, route_to_answer_value);
                    let diff_val = crate::dsl::str_list(witness.differences);
                    rows.push(answer_row! {
                        "Node" => node.as_str(),
                        "Policy_Name" => policy_name.as_ref(),
                        "Input_Route" => route_to_answer_value(&witness.input_route),
                        "Action" => policy_action_name(witness.action),
                        "Output_Route" => output_val, "Difference" => diff_val,
                    });
                }
            }
        }

        AnswerTable::new("search_route_policies", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// CompareRoutePoliciesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `compareRoutePolicies` question that proves semantic
/// equivalence of two named route policies or emits concrete divergence
/// witnesses per device.
///
/// Output columns: `Node`, `Policy_A`, `Policy_B`, `Input_Route`, `Action_A`,
/// `Action_B`, `Output_A`, `Output_B`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareRoutePoliciesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Name of the first route policy.
    pub policy_a: String,
    /// Name of the second route policy.
    pub policy_b: String,
    /// Symbolic input route constraints over which equivalence is checked.
    pub input_constraints: BgpRouteConstraints,
    /// Evaluation options for `policy_a`.
    pub options_a: PolicyEvalOptions,
    /// Evaluation options for `policy_b`.
    pub options_b: PolicyEvalOptions,
}

impl_question_builders!(CompareRoutePoliciesQuestion {
    set nodes: Vec<String> => with_nodes,
    set input_constraints: BgpRouteConstraints => with_input_constraints,
});

fn policy_diff_table<'a>(
    table_name: &str,
    witnesses: impl Iterator<Item = (&'a str, hier_config_minesweeper::RoutePolicyDiffWitness)>,
) -> AnswerTable {
    let columns = answer_columns! {
        "Node": Str, "Policy_A": Str, "Policy_B": Str, "Input_Route": Obj,
        "Action_A": Str, "Action_B": Str, "Output_A": Obj, "Output_B": Obj,
    };
    let rows = witnesses
        .map(|(node, diff)| {
            answer_row! {
                "Node" => node, "Policy_A" => diff.policy_a, "Policy_B" => diff.policy_b,
                "Input_Route" => route_to_answer_value(&diff.input_route),
                "Action_A" => policy_action_name(diff.action_a),
                "Action_B" => policy_action_name(diff.action_b),
                "Output_A" => diff.output_a.as_ref().map_or(AnswerValue::Null, route_to_answer_value),
                "Output_B" => diff.output_b.as_ref().map_or(AnswerValue::Null, route_to_answer_value),
            }
        })
        .collect();
    AnswerTable::new(table_name, columns).with_rows(rows)
}

fn compare_policy_diff_table(
    table_name: &str,
    snapshot: &NetworkSnapshot,
    nodes: &[String],
    compare: impl Fn(
        &hier_config_ir::NeutralConfig,
    ) -> Option<hier_config_minesweeper::RoutePolicyDiffWitness>,
) -> AnswerTable {
    policy_diff_table(
        table_name,
        crate::dsl::filtered_devices(snapshot, nodes)
            .filter_map(|(node, device)| compare(&device.neutral).map(|w| (node.as_str(), w))),
    )
}

fn compare_policy_diff_table_across(
    table_name: &str,
    candidate: &NetworkSnapshot,
    reference: &NetworkSnapshot,
    nodes: &[String],
    compare: impl Fn(
        &hier_config_ir::NeutralConfig,
        &hier_config_ir::NeutralConfig,
    ) -> Option<hier_config_minesweeper::RoutePolicyDiffWitness>,
) -> AnswerTable {
    let reference_devices = reference.devices();
    policy_diff_table(
        table_name,
        crate::dsl::filtered_devices(candidate, nodes).filter_map(|(node, device)| {
            let ref_device = reference_devices.get(node)?;
            compare(&device.neutral, &ref_device.neutral).map(|w| (node.as_str(), w))
        }),
    )
}

impl CompareRoutePoliciesQuestion {
    /// over unconstrained input routes.
    pub fn new(policy_a: impl Into<String>, policy_b: impl Into<String>) -> Self {
        Self {
            nodes: Vec::new(),
            policy_a: policy_a.into(),
            policy_b: policy_b.into(),
            input_constraints: BgpRouteConstraints::default(),
            options_a: PolicyEvalOptions::new(),
            options_b: PolicyEvalOptions::new(),
        }
    }

    /// Attaches distinct [`PolicyEvalOptions`] for `policy_a` and `policy_b`.
    #[must_use]
    pub fn with_eval_options(
        mut self,
        options_a: PolicyEvalOptions,
        options_b: PolicyEvalOptions,
    ) -> Self {
        self.options_a = options_a;
        self.options_b = options_b;
        self
    }

    /// Sets identical per-vendor read-modify-write semantics for both policies.
    #[must_use]
    pub const fn with_vendor_semantics(mut self, semantics: PolicyVendorSemantics) -> Self {
        self.options_a.vendor_semantics = semantics;
        self.options_b.vendor_semantics = semantics;
        self
    }

    /// Restricts comparison to the specified device names.
    /// Restricts comparison to input routes satisfying `input_constraints`.
    /// Executes the symbolic comparison across `snapshot` using a fresh snapshot-scoped
    /// [`PolicyTransferCache`].
    ///
    /// An empty [`AnswerTable`] proves semantic equivalence on every matching device.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let cache = PolicyTransferCache::new();
        self.execute_with_cache(snapshot, &cache)
    }

    /// Executes the symbolic comparison across `snapshot`, reusing cached results
    /// via `cache` across fleet devices sharing `Arc<PolicyCatalog>`.
    pub fn execute_with_cache(
        &self,
        snapshot: &NetworkSnapshot,
        cache: &PolicyTransferCache,
    ) -> AnswerTable {
        compare_policy_diff_table("compare_route_policies", snapshot, &self.nodes, |model| {
            compare_route_policies_with_cache(
                model,
                &self.policy_a,
                &self.policy_b,
                &self.input_constraints,
                &self.options_a,
                &self.options_b,
                cache,
            )
        })
    }

    /// Compares `policy_a` in `candidate` with `policy_b` in `reference` on every
    /// selected node present in both snapshots (Batfish differential
    /// `compareRoutePolicies`). `Policy_A`/`Action_A`/`Output_A` describe the
    /// candidate; the `_B` columns describe the reference. Use the same name for
    /// both policies to diff one policy across snapshots.
    pub fn execute_differential(
        &self,
        candidate: &NetworkSnapshot,
        reference: &NetworkSnapshot,
    ) -> AnswerTable {
        compare_policy_diff_table_across(
            "compare_route_policies",
            candidate,
            reference,
            &self.nodes,
            |cand, refc| {
                compare_route_policies_across(
                    cand,
                    refc,
                    &self.policy_a,
                    &self.policy_b,
                    &self.input_constraints,
                    &self.options_a,
                    &self.options_b,
                )
            },
        )
    }
}

// ---------------------------------------------------------------------------
// ComparePeerGroupPoliciesQuestion
// ---------------------------------------------------------------------------

/// Symbolic verification question comparing the effective inbound or outbound
/// BGP route policies of two peer groups across devices in a [`NetworkSnapshot`].
///
/// Output columns: `Node`, `Policy_A`, `Policy_B`, `Input_Route`, `Action_A`,
/// `Action_B`, `Output_A`, `Output_B`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparePeerGroupPoliciesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Name of the first BGP peer group.
    pub peer_group_a: String,
    /// Name of the second BGP peer group.
    pub peer_group_b: String,
    /// Policy direction (`In` or `Out`).
    pub direction: RoutePolicyDirection,
    /// Symbolic input route constraints over which equivalence is checked.
    pub input_constraints: BgpRouteConstraints,
    /// Base evaluation options (vendor semantics & statement extensions); peer-group
    /// `local_as`/`remote_as` session contexts are automatically inferred per group.
    pub eval_options: PolicyEvalOptions,
}

impl_question_builders!(ComparePeerGroupPoliciesQuestion {
    set eval_options: PolicyEvalOptions => with_eval_options,
    set nodes: Vec<String> => with_nodes,
    set input_constraints: BgpRouteConstraints => with_input_constraints,
});

impl ComparePeerGroupPoliciesQuestion {
    /// and `peer_group_b` in `direction`.
    pub fn new(
        peer_group_a: impl Into<String>,
        peer_group_b: impl Into<String>,
        direction: RoutePolicyDirection,
    ) -> Self {
        Self {
            nodes: Vec::new(),
            peer_group_a: peer_group_a.into(),
            peer_group_b: peer_group_b.into(),
            direction,
            input_constraints: BgpRouteConstraints::default(),
            eval_options: PolicyEvalOptions::new(),
        }
    }

    /// Sets per-vendor read-modify-write semantics for both peer groups.
    #[must_use]
    pub const fn with_vendor_semantics(mut self, semantics: PolicyVendorSemantics) -> Self {
        self.eval_options.vendor_semantics = semantics;
        self
    }

    /// Restricts comparison to the specified device names.
    /// Restricts comparison to input routes satisfying `input_constraints`.
    /// Executes the peer-group policy comparison across `snapshot` using a fresh
    /// snapshot-scoped [`PolicyTransferCache`].
    ///
    /// An empty [`AnswerTable`] proves semantic equivalence on every matching device.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let cache = PolicyTransferCache::new();
        self.execute_with_cache(snapshot, &cache)
    }

    /// Executes the peer-group policy comparison across `snapshot`, reusing cached
    /// results via `cache` across fleet devices sharing `Arc<PolicyCatalog>`.
    pub fn execute_with_cache(
        &self,
        snapshot: &NetworkSnapshot,
        cache: &PolicyTransferCache,
    ) -> AnswerTable {
        let dir = to_dataplane_direction(self.direction);
        compare_policy_diff_table(
            "compare_peer_group_policies",
            snapshot,
            &self.nodes,
            |model| {
                compare_peer_group_policies_with_cache(
                    model,
                    &self.peer_group_a,
                    &self.peer_group_b,
                    dir,
                    &self.input_constraints,
                    &self.eval_options,
                    cache,
                )
            },
        )
    }

    /// Compares the `peer_group_a` pipeline in `candidate` with the `peer_group_b`
    /// pipeline in `reference` on every selected node present in both snapshots.
    /// The `_A` columns describe the candidate and the `_B` columns the reference.
    pub fn execute_differential(
        &self,
        candidate: &NetworkSnapshot,
        reference: &NetworkSnapshot,
    ) -> AnswerTable {
        let dir = to_dataplane_direction(self.direction);
        compare_policy_diff_table_across(
            "compare_peer_group_policies",
            candidate,
            reference,
            &self.nodes,
            |cand, refc| {
                compare_peer_group_policies_across(
                    cand,
                    refc,
                    &self.peer_group_a,
                    &self.peer_group_b,
                    dir,
                    &self.input_constraints,
                    &self.eval_options,
                )
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Assertion Helpers
// ---------------------------------------------------------------------------

fn assert_empty_policy_table(
    name: &str,
    table: &AnswerTable,
    pass_msg: String,
    fail_msg: impl FnOnce(usize) -> String,
) -> AssertionResult {
    if table.is_empty() {
        AssertionResult::pass(name, pass_msg)
    } else {
        AssertionResult::fail(name, fail_msg(table.len()), table.rows().to_vec())
    }
}

/// Asserts that `policy_name` on `node` (or all nodes if `node` is `None`) NEVER
/// permits any BGP route satisfying `forbidden_input`.
pub fn assert_route_policy_never_permits(
    snapshot: &NetworkSnapshot,
    node: Option<&str>,
    policy_name: &str,
    forbidden_input: BgpRouteConstraints,
) -> AssertionResult {
    let mut q = SearchRoutePoliciesQuestion::new(forbidden_input, RoutePolicyAction::Permit)
        .with_policies(vec![policy_name.to_string()]);
    if let Some(n) = node {
        q = q.with_nodes(vec![n.to_string()]);
    }
    let table = q.execute(snapshot);
    assert_empty_policy_table(
        "assert_route_policy_never_permits",
        &table,
        format!("route policy '{policy_name}' never permits any matching route"),
        |n| format!("route policy '{policy_name}' permitted {n} counterexample route(s)"),
    )
}

/// Asserts that `policy_a` and `policy_b` on `node` (or all nodes if `node` is `None`)
/// are semantically equivalent over `input_constraints`.
pub fn assert_route_policies_equivalent(
    snapshot: &NetworkSnapshot,
    node: Option<&str>,
    policy_a: &str,
    policy_b: &str,
    input_constraints: BgpRouteConstraints,
) -> AssertionResult {
    let mut q = CompareRoutePoliciesQuestion::new(policy_a, policy_b)
        .with_input_constraints(input_constraints);
    if let Some(n) = node {
        q = q.with_nodes(vec![n.to_string()]);
    }
    let table = q.execute(snapshot);
    assert_empty_policy_table(
        "assert_route_policies_equivalent",
        &table,
        format!("route policies '{policy_a}' and '{policy_b}' are semantically equivalent"),
        |n| format!("route policies '{policy_a}' and '{policy_b}' diverged on {n} device(s)"),
    )
}
