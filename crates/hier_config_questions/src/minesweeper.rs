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

use std::collections::BTreeMap;

use hier_config_dataplane::minesweeper::{
    PolicyEvalOptions, PolicyVendorSemantics, compare_peer_group_policies_with_options,
    compare_route_policies_with_options,
};
use hier_config_dataplane::{
    BgpRouteConstraints, RoutePolicyDirection as DataplaneDirection, SearchRoutePolicyQuery,
    SymbolicBgpRoute,
};
use hier_config_ir::{BgpOrigin, RoutePolicyAction};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
use crate::assertions::AssertionResult;
use crate::batfish_questions::RoutePolicyDirection;

const fn to_dataplane_direction(dir: RoutePolicyDirection) -> DataplaneDirection {
    match dir {
        RoutePolicyDirection::In => DataplaneDirection::In,
        RoutePolicyDirection::Out => DataplaneDirection::Out,
    }
}

const fn policy_action_name(action: RoutePolicyAction) -> &'static str {
    match action {
        RoutePolicyAction::Permit => "PERMIT",
        RoutePolicyAction::Deny => "DENY",
    }
}

const fn bgp_origin_name(origin: BgpOrigin) -> &'static str {
    match origin {
        BgpOrigin::Igp => "igp",
        BgpOrigin::Egp => "egp",
        BgpOrigin::Incomplete => "incomplete",
    }
}

fn route_to_answer_value(route: &SymbolicBgpRoute) -> AnswerValue {
    let mut map = BTreeMap::new();
    map.insert(
        "prefix".to_string(),
        AnswerValue::String(route.prefix.to_string()),
    );
    map.insert(
        "local_preference".to_string(),
        AnswerValue::Int(i64::from(route.local_preference)),
    );
    map.insert("med".to_string(), AnswerValue::Int(i64::from(route.med)));
    map.insert("tag".to_string(), AnswerValue::Int(i64::from(route.tag)));
    map.insert(
        "origin".to_string(),
        AnswerValue::String(bgp_origin_name(route.origin).to_string()),
    );
    map.insert(
        "communities".to_string(),
        AnswerValue::List(
            route
                .communities
                .iter()
                .cloned()
                .map(AnswerValue::String)
                .collect(),
        ),
    );
    map.insert(
        "as_path".to_string(),
        AnswerValue::List(
            route
                .as_path
                .iter()
                .map(|&asn| AnswerValue::Int(i64::from(asn)))
                .collect(),
        ),
    );
    map.insert(
        "next_hop".to_string(),
        route
            .next_hop
            .map_or(AnswerValue::Null, |ip| AnswerValue::String(ip.to_string())),
    );
    AnswerValue::Map(map)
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
    semantics_overridden: bool,
}

impl SearchRoutePoliciesQuestion {
    /// Creates a new [`SearchRoutePoliciesQuestion`] searching for routes matching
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
            semantics_overridden: false,
        }
    }

    /// Attaches extended Minesweeper evaluation options.
    #[must_use]
    pub fn with_eval_options(mut self, options: PolicyEvalOptions) -> Self {
        self.eval_options = options;
        self.semantics_overridden = true;
        self
    }

    /// Sets per-vendor read-modify-write semantics for multi-term route policies.
    #[must_use]
    pub const fn with_vendor_semantics(mut self, semantics: PolicyVendorSemantics) -> Self {
        self.eval_options.vendor_semantics = semantics;
        self.semantics_overridden = true;
        self
    }

    /// Restricts evaluation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts evaluation to the specified route-policy names.
    #[must_use]
    pub fn with_policies(mut self, policies: Vec<String>) -> Self {
        self.policies = policies;
        self
    }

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

    /// Executes the symbolic search across `snapshot` and returns an [`AnswerTable`].
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("Node", AnswerColumnType::String),
            AnswerColumn::new("Policy_Name", AnswerColumnType::String),
            AnswerColumn::new("Input_Route", AnswerColumnType::Object),
            AnswerColumn::new("Action", AnswerColumnType::String),
            AnswerColumn::new("Output_Route", AnswerColumnType::Object),
            AnswerColumn::new("Difference", AnswerColumnType::List),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            let model = &device.neutral;
            for policy_name in model.policy.route_policies.keys() {
                if !self.policies.is_empty() && !self.policies.iter().any(|p| p == policy_name) {
                    continue;
                }
                let mut eff_opts = self.eval_options.clone();
                if !self.semantics_overridden
                    && let Some(sem) = model.policy_vendor_semantics
                {
                    eff_opts.vendor_semantics = sem;
                }
                let mut query = SearchRoutePolicyQuery::new(
                    policy_name.clone(),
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
                if let Some(witness) = query.execute(model) {
                    let output_val = witness
                        .output_route
                        .as_ref()
                        .map_or(AnswerValue::Null, route_to_answer_value);
                    let diff_val = AnswerValue::List(
                        witness
                            .differences
                            .into_iter()
                            .map(AnswerValue::String)
                            .collect(),
                    );
                    rows.push(
                        AnswerRow::new()
                            .with_value("Node", node.as_str())
                            .with_value("Policy_Name", policy_name.as_str())
                            .with_value("Input_Route", route_to_answer_value(&witness.input_route))
                            .with_value("Action", policy_action_name(witness.action))
                            .with_value("Output_Route", output_val)
                            .with_value("Difference", diff_val),
                    );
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
    semantics_overridden: bool,
}

impl CompareRoutePoliciesQuestion {
    /// Creates a new [`CompareRoutePoliciesQuestion`] comparing `policy_a` and `policy_b`
    /// over unconstrained input routes.
    pub fn new(policy_a: impl Into<String>, policy_b: impl Into<String>) -> Self {
        Self {
            nodes: Vec::new(),
            policy_a: policy_a.into(),
            policy_b: policy_b.into(),
            input_constraints: BgpRouteConstraints::default(),
            options_a: PolicyEvalOptions::new(),
            options_b: PolicyEvalOptions::new(),
            semantics_overridden: false,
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
        self.semantics_overridden = true;
        self
    }

    /// Sets identical per-vendor read-modify-write semantics for both policies.
    #[must_use]
    pub const fn with_vendor_semantics(mut self, semantics: PolicyVendorSemantics) -> Self {
        self.options_a.vendor_semantics = semantics;
        self.options_b.vendor_semantics = semantics;
        self.semantics_overridden = true;
        self
    }

    /// Restricts comparison to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts comparison to input routes satisfying `input_constraints`.
    #[must_use]
    pub fn with_input_constraints(mut self, input_constraints: BgpRouteConstraints) -> Self {
        self.input_constraints = input_constraints;
        self
    }

    /// Executes the symbolic comparison across `snapshot`.
    ///
    /// An empty [`AnswerTable`] proves semantic equivalence on every matching device.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("Node", AnswerColumnType::String),
            AnswerColumn::new("Policy_A", AnswerColumnType::String),
            AnswerColumn::new("Policy_B", AnswerColumnType::String),
            AnswerColumn::new("Input_Route", AnswerColumnType::Object),
            AnswerColumn::new("Action_A", AnswerColumnType::String),
            AnswerColumn::new("Action_B", AnswerColumnType::String),
            AnswerColumn::new("Output_A", AnswerColumnType::Object),
            AnswerColumn::new("Output_B", AnswerColumnType::Object),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            let mut opts_a = self.options_a.clone();
            let mut opts_b = self.options_b.clone();
            if !self.semantics_overridden
                && let Some(sem) = device.neutral.policy_vendor_semantics
            {
                opts_a.vendor_semantics = sem;
                opts_b.vendor_semantics = sem;
            }
            if let Some(diff) = compare_route_policies_with_options(
                &device.neutral,
                &self.policy_a,
                &self.policy_b,
                &self.input_constraints,
                &opts_a,
                &opts_b,
            ) {
                rows.push(
                    AnswerRow::new()
                        .with_value("Node", node.as_str())
                        .with_value("Policy_A", diff.policy_a)
                        .with_value("Policy_B", diff.policy_b)
                        .with_value("Input_Route", route_to_answer_value(&diff.input_route))
                        .with_value("Action_A", policy_action_name(diff.action_a))
                        .with_value("Action_B", policy_action_name(diff.action_b))
                        .with_value(
                            "Output_A",
                            diff.output_a
                                .as_ref()
                                .map_or(AnswerValue::Null, route_to_answer_value),
                        )
                        .with_value(
                            "Output_B",
                            diff.output_b
                                .as_ref()
                                .map_or(AnswerValue::Null, route_to_answer_value),
                        ),
                );
            }
        }

        AnswerTable::new("compare_route_policies", columns).with_rows(rows)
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

impl ComparePeerGroupPoliciesQuestion {
    /// Creates a new [`ComparePeerGroupPoliciesQuestion`] comparing `peer_group_a`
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

    /// Attaches base [`PolicyEvalOptions`] applied to both peer groups.
    #[must_use]
    pub fn with_eval_options(mut self, options: PolicyEvalOptions) -> Self {
        self.eval_options = options;
        self
    }

    /// Sets per-vendor read-modify-write semantics for both peer groups.
    #[must_use]
    pub const fn with_vendor_semantics(mut self, semantics: PolicyVendorSemantics) -> Self {
        self.eval_options.vendor_semantics = semantics;
        self
    }

    /// Restricts comparison to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts comparison to input routes satisfying `input_constraints`.
    #[must_use]
    pub fn with_input_constraints(mut self, input_constraints: BgpRouteConstraints) -> Self {
        self.input_constraints = input_constraints;
        self
    }

    /// Executes the peer-group policy comparison across `snapshot`.
    ///
    /// An empty [`AnswerTable`] proves semantic equivalence on every matching device.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("Node", AnswerColumnType::String),
            AnswerColumn::new("Policy_A", AnswerColumnType::String),
            AnswerColumn::new("Policy_B", AnswerColumnType::String),
            AnswerColumn::new("Input_Route", AnswerColumnType::Object),
            AnswerColumn::new("Action_A", AnswerColumnType::String),
            AnswerColumn::new("Action_B", AnswerColumnType::String),
            AnswerColumn::new("Output_A", AnswerColumnType::Object),
            AnswerColumn::new("Output_B", AnswerColumnType::Object),
        ];

        let dir = to_dataplane_direction(self.direction);
        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            if let Some(diff) = compare_peer_group_policies_with_options(
                &device.neutral,
                &self.peer_group_a,
                &self.peer_group_b,
                dir,
                &self.input_constraints,
                &self.eval_options,
            ) {
                rows.push(
                    AnswerRow::new()
                        .with_value("Node", node.as_str())
                        .with_value("Policy_A", diff.policy_a)
                        .with_value("Policy_B", diff.policy_b)
                        .with_value("Input_Route", route_to_answer_value(&diff.input_route))
                        .with_value("Action_A", policy_action_name(diff.action_a))
                        .with_value("Action_B", policy_action_name(diff.action_b))
                        .with_value(
                            "Output_A",
                            diff.output_a
                                .as_ref()
                                .map_or(AnswerValue::Null, route_to_answer_value),
                        )
                        .with_value(
                            "Output_B",
                            diff.output_b
                                .as_ref()
                                .map_or(AnswerValue::Null, route_to_answer_value),
                        ),
                );
            }
        }

        AnswerTable::new("compare_peer_group_policies", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// Assertion Helpers
// ---------------------------------------------------------------------------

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
    if table.is_empty() {
        AssertionResult::pass(
            "assert_route_policy_never_permits",
            format!("route policy '{policy_name}' never permits any matching route"),
        )
    } else {
        AssertionResult::fail(
            "assert_route_policy_never_permits",
            format!(
                "route policy '{policy_name}' permitted {} counterexample route(s)",
                table.len()
            ),
            table.rows().to_vec(),
        )
    }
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
    if table.is_empty() {
        AssertionResult::pass(
            "assert_route_policies_equivalent",
            format!("route policies '{policy_a}' and '{policy_b}' are semantically equivalent"),
        )
    } else {
        AssertionResult::fail(
            "assert_route_policies_equivalent",
            format!(
                "route policies '{policy_a}' and '{policy_b}' diverged on {} device(s)",
                table.len()
            ),
            table.rows().to_vec(),
        )
    }
}
