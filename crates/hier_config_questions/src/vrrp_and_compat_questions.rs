//! Remaining Batfish question-template compatibility questions closing the
//! final 6 / 75 upstream Batfish template parity gaps:
//!
//! - [`VrrpPropertiesQuestion`] (`vrrpProperties`)
//! - [`ViModelQuestion`] (`viModel`)
//! - [`TransferBddValidationQuestion`] (`transferBDDValidation`)
//! - [`BgpEdgesQuestion`] (`bgpEdges`)
//! - [`OspfEdgesQuestion`] (`ospfEdges`)
//! - [`Layer3EdgesQuestion`] (`layer3Edges`)

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use hier_config_core::Platform;
use hier_config_dataplane::{
    BgpRouteConstraints, Dataplane, SearchRoutePolicyQuery, SymbolicBgpRoute,
    compare_route_policies,
};
use hier_config_ir::{
    BgpOrigin, DEFAULT_VRF, FhrpProtocol, RoutePolicyAction, evaluate_route_policy_full,
    format_ospf_area_dotted,
};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};
use crate::questions::{EdgeType, EdgesQuestion};
use crate::routing_sessions::{
    BgpSessionCompatibilityQuestion, BgpSessionStatus, OspfSessionCompatibilityQuestion,
    OspfSessionStatus,
};

fn matches_filter(filter: &[String], candidate: &str) -> bool {
    filter.is_empty() || filter.iter().any(|item| item == candidate)
}

fn format_platform(platform: Option<Platform>) -> String {
    let Some(p) = platform else {
        return "neutral".to_string();
    };
    serde_json::to_value(p)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{p:?}").to_ascii_lowercase())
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

fn symbolic_route_to_answer_value(route: &SymbolicBgpRoute) -> AnswerValue {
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
// VrrpPropertiesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `vrrpProperties` question returning VRRP group
/// configuration and election status per interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VrrpPropertiesQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional interface name filter (empty inspects all interfaces).
    pub interfaces: Vec<String>,
    /// Optional virtual IP filter (empty inspects all virtual addresses).
    pub virtual_addresses: Vec<IpAddr>,
    /// When `true`, excludes administratively shutdown interfaces.
    pub exclude_shut_interfaces: bool,
}

impl VrrpPropertiesQuestion {
    /// Creates a new [`VrrpPropertiesQuestion`] covering all devices and interfaces.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned rows to the specified interface names.
    #[must_use]
    pub fn with_interfaces(mut self, interfaces: Vec<String>) -> Self {
        self.interfaces = interfaces;
        self
    }

    /// Restricts returned rows to VRRP groups owning at least one matching virtual address.
    #[must_use]
    pub fn with_virtual_addresses(mut self, virtual_addresses: Vec<IpAddr>) -> Self {
        self.virtual_addresses = virtual_addresses;
        self
    }

    /// Configures whether administratively shutdown interfaces are excluded.
    #[must_use]
    pub const fn with_exclude_shut_interfaces(mut self, exclude_shut_interfaces: bool) -> Self {
        self.exclude_shut_interfaces = exclude_shut_interfaces;
        self
    }

    /// Executes `vrrpProperties` over `snapshot` and returns a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("group_id", AnswerColumnType::Integer),
            AnswerColumn::new("virtual_addresses", AnswerColumnType::List),
            AnswerColumn::new("priority", AnswerColumnType::Integer),
            AnswerColumn::new("preempt", AnswerColumnType::Boolean),
            AnswerColumn::new("active", AnswerColumnType::Boolean),
        ];

        let topology = snapshot.synthesize();
        let fhrp_active = &topology.ip_owners.fhrp_active;
        let mut rows = Vec::new();

        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            for iface in device.neutral.interfaces.values() {
                if !matches_filter(&self.interfaces, &iface.name) {
                    continue;
                }
                if self.exclude_shut_interfaces && !iface.is_enabled() {
                    continue;
                }
                let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
                for group in iface.fhrp_groups() {
                    if group.protocol != FhrpProtocol::Vrrp {
                        continue;
                    }
                    if !self.virtual_addresses.is_empty()
                        && !self.virtual_addresses.contains(&group.virtual_ip)
                    {
                        continue;
                    }
                    let is_active = iface.is_enabled()
                        && fhrp_active.iter().any(|owner| {
                            owner.vrf == vrf
                                && owner.protocol == FhrpProtocol::Vrrp
                                && owner.group_id == group.group_id
                                && owner.virtual_ip == group.virtual_ip
                                && owner.active_node == *node
                                && owner.active_interface == iface.name
                        });
                    rows.push(
                        AnswerRow::new()
                            .with_value("node", node.as_str())
                            .with_value("interface", iface.name.as_str())
                            .with_value("group_id", i64::from(group.group_id))
                            .with_value(
                                "virtual_addresses",
                                AnswerValue::List(vec![AnswerValue::String(
                                    group.virtual_ip.to_string(),
                                )]),
                            )
                            .with_value("priority", i64::from(group.priority))
                            .with_value("preempt", group.preempt)
                            .with_value("active", is_active),
                    );
                }
            }
        }

        AnswerTable::new("vrrp_properties", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// ViModelQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `viModel` question returning per-node vendor-independent
/// data-model summaries and serialized JSON model snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ViModelQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl ViModelQuestion {
    /// Creates a new [`ViModelQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes `viModel` over `snapshot` and returns a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("platform", AnswerColumnType::String),
            AnswerColumn::new("vrfs", AnswerColumnType::List),
            AnswerColumn::new("interface_count", AnswerColumnType::Integer),
            AnswerColumn::new("acl_count", AnswerColumnType::Integer),
            AnswerColumn::new("bgp_asns", AnswerColumnType::List),
            AnswerColumn::new("ospf_areas", AnswerColumnType::List),
            AnswerColumn::new("static_route_count", AnswerColumnType::Integer),
            AnswerColumn::new("model_json", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            let model = &device.neutral;

            let mut vrf_names: BTreeSet<String> = model.vrfs.keys().cloned().collect();
            vrf_names.insert(DEFAULT_VRF.to_string());
            let vrfs = AnswerValue::List(vrf_names.into_iter().map(AnswerValue::String).collect());

            let acl_count = model.ipv4_acls_or_empty().len() + model.ipv6_acls_or_empty().len();

            let bgp_asns_set: BTreeSet<u32> = model
                .routing
                .bgp_processes
                .iter()
                .map(|p| p.local_as)
                .collect();
            let bgp_asns = AnswerValue::List(
                bgp_asns_set
                    .into_iter()
                    .map(|asn| AnswerValue::Int(i64::from(asn)))
                    .collect(),
            );

            let mut ospf_areas_set = BTreeSet::new();
            for ospf in &model.routing.ospf_processes {
                ospf_areas_set.extend(ospf.areas.keys().copied());
                ospf_areas_set.extend(ospf.networks.iter().map(|n| n.area));
                ospf_areas_set.extend(ospf.interface_areas.values().copied());
            }
            let ospf_areas = AnswerValue::List(
                ospf_areas_set
                    .into_iter()
                    .map(|area| AnswerValue::String(format_ospf_area_dotted(area)))
                    .collect(),
            );

            let model_json = serde_json::to_string(model).unwrap_or_else(|_| "{}".to_string());

            rows.push(
                AnswerRow::new()
                    .with_value("node", node.as_str())
                    .with_value("platform", format_platform(device.residual.source_platform))
                    .with_value("vrfs", vrfs)
                    .with_value("interface_count", model.interfaces.len())
                    .with_value("acl_count", acl_count)
                    .with_value("bgp_asns", bgp_asns)
                    .with_value("ospf_areas", ospf_areas)
                    .with_value("static_route_count", model.routing.static_routes.len())
                    .with_value("model_json", model_json),
            );
        }

        AnswerTable::new("vi_model", columns).with_rows(rows)
    }
}

// ---------------------------------------------------------------------------
// TransferBddValidationQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `transferBDDValidation` question validating consistency
/// between symbolic BGP route-policy analysis (`SearchRoutePolicyQuery` /
/// Minesweeper) and concrete route-policy simulation
/// ([`evaluate_route_policy_full`]).
///
/// An empty [`AnswerTable`] indicates all checked route policies validated
/// cleanly with zero discrepancies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferBddValidationQuestion {
    /// Optional device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional route-policy name filter (empty inspects all policies on matching devices).
    pub policies: Vec<String>,
    /// When `true`, also validates self-equivalence across all feasible policy paths.
    pub retain_all_paths: bool,
    /// Optional deterministic seed metadata for compatibility with Batfish's schema.
    pub seed: Option<u64>,
}

impl TransferBddValidationQuestion {
    /// Creates a new [`TransferBddValidationQuestion`] covering all devices and policies.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts validation to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts validation to the specified route-policy names.
    #[must_use]
    pub fn with_policies(mut self, policies: Vec<String>) -> Self {
        self.policies = policies;
        self
    }

    /// Enables or disables exhaustive path-level self-equivalence validation.
    #[must_use]
    pub const fn with_retain_all_paths(mut self, retain_all_paths: bool) -> Self {
        self.retain_all_paths = retain_all_paths;
        self
    }

    /// Sets the optional seed parameter for Batfish API compatibility.
    #[must_use]
    pub const fn with_seed(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// Executes `transferBDDValidation` across `snapshot` and returns any
    /// discrepancy rows (empty table = all policies validated cleanly).
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("policy_name", AnswerColumnType::String),
            AnswerColumn::new("input_route", AnswerColumnType::Object),
            AnswerColumn::new("symbolic_action", AnswerColumnType::String),
            AnswerColumn::new("concrete_action", AnswerColumnType::String),
            AnswerColumn::new("symbolic_output", AnswerColumnType::Object),
            AnswerColumn::new("concrete_output", AnswerColumnType::Object),
            AnswerColumn::new("reason", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        let unconstrained = BgpRouteConstraints::default();

        for (node, device) in snapshot.devices() {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            let model = &device.neutral;
            for (policy_name, policy) in &model.policy.route_policies {
                if !matches_filter(&self.policies, policy_name) {
                    continue;
                }

                for expected_action in [RoutePolicyAction::Permit, RoutePolicyAction::Deny] {
                    if let Some(row) = validate_policy_action(
                        node,
                        policy_name,
                        policy,
                        model,
                        &unconstrained,
                        expected_action,
                    ) {
                        rows.push(row);
                    }
                }

                if self.retain_all_paths
                    && let Some(diff) =
                        compare_route_policies(model, policy_name, policy_name, &unconstrained)
                {
                    rows.push(make_validation_row(
                        node,
                        policy_name,
                        &diff.input_route,
                        diff.action_a,
                        diff.action_b,
                        diff.output_a.as_ref(),
                        diff.output_b.as_ref(),
                        "policy failed symbolic self-equivalence check",
                    ));
                }
            }
        }

        AnswerTable::new("transfer_bdd_validation", columns).with_rows(rows)
    }
}

fn validate_policy_action(
    node: &str,
    policy_name: &str,
    policy: &hier_config_ir::RoutePolicy,
    model: &hier_config_ir::NeutralConfig,
    unconstrained: &BgpRouteConstraints,
    expected_action: RoutePolicyAction,
) -> Option<AnswerRow> {
    let query = SearchRoutePolicyQuery::new(
        policy_name.to_string(),
        unconstrained.clone(),
        expected_action,
    );
    let witness = query.execute(model)?;

    let mut ctx = witness.input_route.to_policy_context();
    let permitted = evaluate_route_policy_full(
        policy,
        &mut ctx,
        &model.policy.prefix_lists,
        &model.policy.community_lists,
        &model.policy.as_path_lists,
        model.ipv4_acls_or_empty(),
        &model.policy.route_policies,
    );
    let concrete_action = if permitted {
        RoutePolicyAction::Permit
    } else {
        RoutePolicyAction::Deny
    };
    let concrete_output = permitted.then(|| {
        SymbolicBgpRoute::from_policy_context(
            &ctx,
            witness.input_route.origin,
            witness.input_route.tag,
        )
    });

    if concrete_action == witness.action && concrete_output == witness.output_route {
        return None;
    }

    let reason = if concrete_action == witness.action {
        "symbolic and concrete route-policy output attributes disagree"
    } else {
        "symbolic and concrete route-policy actions disagree"
    };
    Some(make_validation_row(
        node,
        policy_name,
        &witness.input_route,
        witness.action,
        concrete_action,
        witness.output_route.as_ref(),
        concrete_output.as_ref(),
        reason,
    ))
}

#[allow(clippy::too_many_arguments)]
fn make_validation_row(
    node: &str,
    policy_name: &str,
    input_route: &SymbolicBgpRoute,
    symbolic_action: RoutePolicyAction,
    concrete_action: RoutePolicyAction,
    symbolic_output: Option<&SymbolicBgpRoute>,
    concrete_output: Option<&SymbolicBgpRoute>,
    reason: &str,
) -> AnswerRow {
    AnswerRow::new()
        .with_value("node", node)
        .with_value("policy_name", policy_name)
        .with_value("input_route", symbolic_route_to_answer_value(input_route))
        .with_value("symbolic_action", policy_action_name(symbolic_action))
        .with_value("concrete_action", policy_action_name(concrete_action))
        .with_value(
            "symbolic_output",
            symbolic_output.map_or(AnswerValue::Null, symbolic_route_to_answer_value),
        )
        .with_value(
            "concrete_output",
            concrete_output.map_or(AnswerValue::Null, symbolic_route_to_answer_value),
        )
        .with_value("reason", reason)
}

// ---------------------------------------------------------------------------
// BgpEdgesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `bgpEdges` question returning established directed BGP
/// peer adjacencies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BgpEdgesQuestion {
    /// Optional first-endpoint device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional remote-endpoint device name filter (empty inspects all remote devices).
    pub remote_nodes: Vec<String>,
}

impl BgpEdgesQuestion {
    /// Creates a new [`BgpEdgesQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned edges to those originating from `nodes`.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned edges to those terminating at `remote_nodes`.
    #[must_use]
    pub fn with_remote_nodes(mut self, remote_nodes: Vec<String>) -> Self {
        self.remote_nodes = remote_nodes;
        self
    }

    /// Executes `bgpEdges` over an already-compiled [`Dataplane`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("local_as", AnswerColumnType::Integer),
            AnswerColumn::new("local_ip", AnswerColumnType::String),
            AnswerColumn::new("remote_node", AnswerColumnType::String),
            AnswerColumn::new("remote_as", AnswerColumnType::Integer),
            AnswerColumn::new("remote_ip", AnswerColumnType::String),
            AnswerColumn::new("session_type", AnswerColumnType::String),
        ];

        let compat = BgpSessionCompatibilityQuestion::new()
            .with_nodes(self.nodes.clone())
            .execute(dataplane);

        let mut rows = Vec::new();
        for row in compat.rows() {
            if row.get("status").and_then(AnswerValue::as_str)
                != Some(BgpSessionStatus::UniqueMatch.as_str())
            {
                continue;
            }
            let Some(remote_node) = row.get("remote_node").and_then(AnswerValue::as_str) else {
                continue;
            };
            if !matches_filter(&self.remote_nodes, remote_node) {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value(
                        "node",
                        row.get("node").cloned().unwrap_or(AnswerValue::Null),
                    )
                    .with_value("vrf", row.get("vrf").cloned().unwrap_or(AnswerValue::Null))
                    .with_value(
                        "local_as",
                        row.get("local_as").cloned().unwrap_or(AnswerValue::Null),
                    )
                    .with_value(
                        "local_ip",
                        row.get("local_ip").cloned().unwrap_or(AnswerValue::Null),
                    )
                    .with_value("remote_node", remote_node)
                    .with_value(
                        "remote_as",
                        row.get("remote_as").cloned().unwrap_or(AnswerValue::Null),
                    )
                    .with_value(
                        "remote_ip",
                        row.get("remote_ip").cloned().unwrap_or(AnswerValue::Null),
                    )
                    .with_value(
                        "session_type",
                        row.get("session_type")
                            .cloned()
                            .unwrap_or(AnswerValue::Null),
                    ),
            );
        }

        AnswerTable::new("bgp_edges", columns).with_rows(rows)
    }

    /// Compiles a [`Dataplane`] from `snapshot` and executes `bgpEdges`.
    #[must_use]
    pub fn execute_snapshot(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let dataplane = Dataplane::from_snapshot_lazy(snapshot);
        self.execute(&dataplane)
    }
}

// ---------------------------------------------------------------------------
// OspfEdgesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `ospfEdges` question returning established directed OSPF
/// interface adjacencies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OspfEdgesQuestion {
    /// Optional first-endpoint device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional remote-endpoint device name filter (empty inspects all remote devices).
    pub remote_nodes: Vec<String>,
}

impl OspfEdgesQuestion {
    /// Creates a new [`OspfEdgesQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned edges to those originating from `nodes`.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned edges to those terminating at `remote_nodes`.
    #[must_use]
    pub fn with_remote_nodes(mut self, remote_nodes: Vec<String>) -> Self {
        self.remote_nodes = remote_nodes;
        self
    }

    /// Executes `ospfEdges` over an already-compiled [`Dataplane`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("ip", AnswerColumnType::String),
            AnswerColumn::new("area", AnswerColumnType::Integer),
            AnswerColumn::new("remote_node", AnswerColumnType::String),
            AnswerColumn::new("remote_interface", AnswerColumnType::String),
            AnswerColumn::new("remote_ip", AnswerColumnType::String),
            AnswerColumn::new("remote_area", AnswerColumnType::Integer),
        ];

        let compat = OspfSessionCompatibilityQuestion::new()
            .with_nodes(self.nodes.clone())
            .execute(dataplane);

        let mut rows = Vec::new();
        for row in compat.rows() {
            if row.get("status").and_then(AnswerValue::as_str)
                != Some(OspfSessionStatus::UniqueMatch.as_str())
            {
                continue;
            }
            let Some(remote_node) = row.get("remote_node").and_then(AnswerValue::as_str) else {
                continue;
            };
            if !matches_filter(&self.remote_nodes, remote_node) {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value(
                        "node",
                        row.get("node").cloned().unwrap_or(AnswerValue::Null),
                    )
                    .with_value("vrf", row.get("vrf").cloned().unwrap_or(AnswerValue::Null))
                    .with_value(
                        "interface",
                        row.get("interface").cloned().unwrap_or(AnswerValue::Null),
                    )
                    .with_value("ip", row.get("ip").cloned().unwrap_or(AnswerValue::Null))
                    .with_value(
                        "area",
                        row.get("area").cloned().unwrap_or(AnswerValue::Null),
                    )
                    .with_value("remote_node", remote_node)
                    .with_value(
                        "remote_interface",
                        row.get("remote_interface")
                            .cloned()
                            .unwrap_or(AnswerValue::Null),
                    )
                    .with_value(
                        "remote_ip",
                        row.get("remote_ip").cloned().unwrap_or(AnswerValue::Null),
                    )
                    .with_value(
                        "remote_area",
                        row.get("remote_area").cloned().unwrap_or(AnswerValue::Null),
                    ),
            );
        }

        AnswerTable::new("ospf_edges", columns).with_rows(rows)
    }

    /// Compiles a [`Dataplane`] from `snapshot` and executes `ospfEdges`.
    #[must_use]
    pub fn execute_snapshot(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let dataplane = Dataplane::from_snapshot_lazy(snapshot);
        self.execute(&dataplane)
    }
}

// ---------------------------------------------------------------------------
// Layer3EdgesQuestion
// ---------------------------------------------------------------------------

/// Batfish-analogous `layer3Edges` question delegating to
/// [`EdgesQuestion::new`] (`EdgeType::Layer3`) with separate `nodes` (`node1`)
/// and `remote_nodes` (`node2`) endpoint filters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layer3EdgesQuestion {
    /// Optional first-endpoint device name filter (empty inspects all devices).
    pub nodes: Vec<String>,
    /// Optional second-endpoint device name filter (empty inspects all remote devices).
    pub remote_nodes: Vec<String>,
    /// Optional maximum number of rows to return.
    pub limit: Option<usize>,
}

impl Layer3EdgesQuestion {
    /// Creates a new [`Layer3EdgesQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned edges to those whose first endpoint (`node1`) is in `nodes`.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Restricts returned edges to those whose second endpoint (`node2`) is in `remote_nodes`.
    #[must_use]
    pub fn with_remote_nodes(mut self, remote_nodes: Vec<String>) -> Self {
        self.remote_nodes = remote_nodes;
        self
    }

    /// Limits the returned [`AnswerTable`] to at most `limit` rows.
    #[must_use]
    pub const fn with_limit(mut self, limit: usize) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Synthesizes topology from `snapshot` and returns matching Layer 3 edges.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let base = EdgesQuestion::new(EdgeType::Layer3).execute(snapshot);
        self.filter_edges_table(&base)
    }

    /// Extracts matching Layer 3 edges from an already-compiled [`Dataplane`].
    #[must_use]
    pub fn execute_dataplane(&self, dataplane: &Dataplane) -> AnswerTable {
        let base = EdgesQuestion::new(EdgeType::Layer3).execute_dataplane(dataplane);
        self.filter_edges_table(&base)
    }

    fn filter_edges_table(&self, base: &AnswerTable) -> AnswerTable {
        let columns = base.columns().to_vec();
        let mut rows = Vec::new();
        for row in base.rows() {
            let n1 = row
                .get("node1")
                .and_then(AnswerValue::as_str)
                .unwrap_or_default();
            let n2 = row
                .get("node2")
                .and_then(AnswerValue::as_str)
                .unwrap_or_default();
            if !matches_filter(&self.nodes, n1) || !matches_filter(&self.remote_nodes, n2) {
                continue;
            }
            rows.push(row.clone());
            if self.limit.is_some_and(|limit| rows.len() >= limit) {
                break;
            }
        }
        AnswerTable::new("layer3_edges", columns).with_rows(rows)
    }
}
