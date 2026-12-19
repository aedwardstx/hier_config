//! Remaining Batfish question-template compatibility questions closing the
//! final 6 / 75 upstream Batfish template parity gaps:
//!
//! - [`VrrpPropertiesQuestion`] (`vrrpProperties`)
//! - [`ViModelQuestion`] (`viModel`)
//! - [`TransferBddValidationQuestion`] (`transferBDDValidation`)
//! - [`BgpEdgesQuestion`] (`bgpEdges`)
//! - [`OspfEdgesQuestion`] (`ospfEdges`)
//! - [`Layer3EdgesQuestion`] (`layer3Edges`)

use std::collections::BTreeSet;
use std::net::IpAddr;

use hier_config_dataplane::{
    BgpRouteConstraints, Dataplane, SearchRoutePolicyQuery, SymbolicBgpRoute,
    compare_route_policies,
};
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, RoutePolicyAction, evaluate_route_policy_full,
    format_ospf_area_dotted,
};
use hier_config_topology::NetworkSnapshot;

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};
use crate::dsl::{
    format_platform, matches_filter, policy_action_name, symbolic_route_to_answer_value,
};
use crate::questions::{EdgeType, EdgesQuestion};
use crate::routing_sessions::{
    BgpSessionCompatibilityQuestion, BgpSessionStatus, OspfSessionCompatibilityQuestion,
    OspfSessionStatus,
};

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

impl_question_builders!(VrrpPropertiesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set interfaces: Vec<String> => with_interfaces,
    set virtual_addresses: Vec<IpAddr> => with_virtual_addresses,
    const_set exclude_shut_interfaces: bool => with_exclude_shut_interfaces,
});

impl VrrpPropertiesQuestion {
    /// Executes `vrrpProperties` over `snapshot` and returns a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "interface": Str, "group_id": Int, "virtual_addresses": List,
            "priority": Int, "preempt": Bool, "active": Bool,
        };

        let topology = snapshot.synthesize();
        let fhrp_active = &topology.ip_owners.fhrp_active;
        let mut rows = Vec::new();

        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
            for iface in device.neutral.interfaces.values() {
                if !matches_filter(&self.interfaces, &iface.name) {
                    continue;
                }
                if self.exclude_shut_interfaces && !iface.enabled {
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
                    let is_active = iface.enabled
                        && fhrp_active.iter().any(|owner| {
                            owner.vrf == vrf
                                && owner.protocol == FhrpProtocol::Vrrp
                                && owner.group_id == group.group_id
                                && owner.virtual_ip == group.virtual_ip
                                && owner.active_node == *node
                                && owner.active_interface == iface.name
                        });
                    rows.push(
                        answer_row! {
                            "node" => node.as_str(),
                            "interface" => iface.name.as_str(),
                            "group_id" => i64::from(group.group_id),
                            "virtual_addresses" => AnswerValue::List(vec![AnswerValue::String( group.virtual_ip.to_string(), )]),
                            "priority" => i64::from(group.priority),
                            "preempt" => group.preempt, "active" => is_active,
                        },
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

impl_question_builders!(ViModelQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl ViModelQuestion {
    /// Executes `viModel` over `snapshot` and returns a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "platform": Str, "vrfs": List, "interface_count": Int,
            "acl_count": Int, "bgp_asns": List, "ospf_areas": List,
            "static_route_count": Int, "model_json": Str,
        };

        let mut rows = Vec::new();
        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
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

            rows.push(answer_row! {
                "node" => node.as_str(),
                "platform" => format_platform(device.residual.source_platform),
                "vrfs" => vrfs, "interface_count" => model.interfaces.len(),
                "acl_count" => acl_count, "bgp_asns" => bgp_asns,
                "ospf_areas" => ospf_areas,
                "static_route_count" => model.routing.static_routes.len(),
                "model_json" => model_json,
            });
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

impl_question_builders!(TransferBddValidationQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set policies: Vec<String> => with_policies,
    const_set retain_all_paths: bool => with_retain_all_paths,
    const_some seed: u64 => with_seed,
});

impl TransferBddValidationQuestion {
    /// discrepancy rows (empty table = all policies validated cleanly).
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "policy_name": Str, "input_route": Obj,
            "symbolic_action": Str, "concrete_action": Str, "symbolic_output": Obj,
            "concrete_output": Obj, "reason": Str,
        };

        let mut rows = Vec::new();
        let unconstrained = BgpRouteConstraints::default();

        for (node, device) in crate::dsl::filtered_devices(snapshot, &self.nodes) {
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
    answer_row! {
        "node" => node, "policy_name" => policy_name,
        "input_route" => symbolic_route_to_answer_value(input_route),
        "symbolic_action" => policy_action_name(symbolic_action),
        "concrete_action" => policy_action_name(concrete_action),
        "symbolic_output" => symbolic_output.map_or(AnswerValue::Null, symbolic_route_to_answer_value),
        "concrete_output" => concrete_output.map_or(AnswerValue::Null, symbolic_route_to_answer_value),
        "reason" => reason,
    }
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

impl_question_builders!(BgpEdgesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set remote_nodes: Vec<String> => with_remote_nodes,
});

impl BgpEdgesQuestion {
    /// Executes `bgpEdges` over an already-compiled [`Dataplane`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "local_as": Int, "local_ip": Str,
            "remote_node": Str, "remote_as": Int, "remote_ip": Str,
            "session_type": Str,
        };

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
            rows.push(answer_row! {
                "node" => row.get("node").cloned().unwrap_or(AnswerValue::Null),
                "vrf" => row.get("vrf").cloned().unwrap_or(AnswerValue::Null),
                "local_as" => row.get("local_as").cloned().unwrap_or(AnswerValue::Null),
                "local_ip" => row.get("local_ip").cloned().unwrap_or(AnswerValue::Null),
                "remote_node" => remote_node,
                "remote_as" => row.get("remote_as").cloned().unwrap_or(AnswerValue::Null),
                "remote_ip" => row.get("remote_ip").cloned().unwrap_or(AnswerValue::Null),
                "session_type" => row.get("session_type") .cloned() .unwrap_or(AnswerValue::Null),
            });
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

impl_question_builders!(OspfEdgesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set remote_nodes: Vec<String> => with_remote_nodes,
});

impl OspfEdgesQuestion {
    /// Executes `ospfEdges` over an already-compiled [`Dataplane`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "vrf": Str, "interface": Str, "ip": Str, "area": Int,
            "remote_node": Str, "remote_interface": Str, "remote_ip": Str,
            "remote_area": Int,
        };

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
                answer_row! {
                    "node" => row.get("node").cloned().unwrap_or(AnswerValue::Null),
                    "vrf" => row.get("vrf").cloned().unwrap_or(AnswerValue::Null),
                    "interface" => row.get("interface").cloned().unwrap_or(AnswerValue::Null),
                    "ip" => row.get("ip").cloned().unwrap_or(AnswerValue::Null),
                    "area" => row.get("area").cloned().unwrap_or(AnswerValue::Null),
                    "remote_node" => remote_node,
                    "remote_interface" => row.get("remote_interface") .cloned() .unwrap_or(AnswerValue::Null),
                    "remote_ip" => row.get("remote_ip").cloned().unwrap_or(AnswerValue::Null),
                    "remote_area" => row.get("remote_area").cloned().unwrap_or(AnswerValue::Null),
                },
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

impl_question_builders!(Layer3EdgesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set remote_nodes: Vec<String> => with_remote_nodes,
    const_some limit: usize => with_limit,
});

impl Layer3EdgesQuestion {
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
