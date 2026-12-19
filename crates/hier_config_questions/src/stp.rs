//! Spanning Tree Protocol (STP / RSTP / MSTP) topology verification question
//! and assertion helpers.
//!
//! - [`StpTopologyQuestion`]: returns per-VLAN elected root bridges, switchport
//!   roles (`root`, `designated`, `blocked`), forwarding status, and root path
//!   costs.
//! - [`assert_stp_root_bridge`]: asserts the elected root bridge for a VLAN.
//! - [`assert_stp_port_state`]: asserts the STP port role for a `(vlan, node, interface)`.

use hier_config_dataplane::Dataplane;
use hier_config_topology::{NetworkSnapshot, StpPortRole, StpTopology};

use crate::answer::{AnswerRow, AnswerTable, AnswerValue};
use crate::assertions::AssertionResult;

/// Batfish-analogous STP topology question reporting per-VLAN root bridge
/// election, switchport roles (`root`, `designated`, `blocked`), and root path costs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StpTopologyQuestion {
    /// Optional VLAN ID filter (empty inspects all STP-participating VLANs).
    pub vlans: Vec<u16>,
    /// Optional switch node name filter (empty inspects all switches).
    pub nodes: Vec<String>,
}

impl_question_builders!(StpTopologyQuestion {
    new_default,
    set vlans: Vec<u16> => with_vlans,
    set nodes: Vec<String> => with_nodes,
});

impl StpTopologyQuestion {
    /// Executes the STP topology query directly against `snapshot`.
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let l2 = snapshot.synthesize_layer2();
        self.build_table(l2.stp())
    }

    /// Executes the STP topology query using the already-synthesized topology in `dataplane`.
    #[must_use]
    pub fn execute_on_dataplane(&self, dataplane: &Dataplane) -> AnswerTable {
        self.build_table(&dataplane.topology().stp)
    }

    fn build_table(&self, stp: &StpTopology) -> AnswerTable {
        let columns = answer_columns! {
            "vlan": Int, "root_bridge": Str, "root_bridge_priority": Int, "node": Str,
            "interface": Str, "role": Str, "forwarding": Bool, "path_cost": Int,
            "port_cost": Int, "port_priority": Int, "peer_node": Str,
            "peer_interface": Str,
        };

        let mut rows = Vec::new();
        for (&vlan_id, vlan_topo) in stp.vlans() {
            if !self.vlans.is_empty() && !self.vlans.contains(&vlan_id) {
                continue;
            }
            for port in vlan_topo.ports.values() {
                if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &port.node) {
                    continue;
                }
                rows.push(answer_row! {
                    "vlan" => i64::from(vlan_id),
                    "root_bridge" => vlan_topo.root_bridge.as_str(),
                    "root_bridge_priority" => i64::from(vlan_topo.root_bridge_priority),
                    "node" => port.node.as_str(),
                    "interface" => port.interface.as_str(),
                    "role" => port.role.as_str(),
                    "forwarding" => port.role.is_forwarding(),
                    "path_cost" => i64::from(port.path_cost),
                    "port_cost" => i64::from(port.port_cost),
                    "port_priority" => i64::from(port.port_priority),
                    "peer_node" => port.peer_node.clone(),
                    "peer_interface" => port.peer_interface.clone(),
                });
            }
        }

        AnswerTable::new("stp_topology", columns).with_rows(rows)
    }
}

/// Asserts that `table` (produced by [`StpTopologyQuestion`]) reports `expected_root`
/// as the elected root bridge for `vlan`.
#[must_use]
pub fn assert_stp_root_bridge(
    table: &AnswerTable,
    vlan: u16,
    expected_root: &str,
) -> AssertionResult {
    let target_vlan = i64::from(vlan);
    let vlan_rows: Vec<&AnswerRow> = table
        .rows()
        .iter()
        .filter(|row| row.get("vlan").and_then(AnswerValue::as_i64) == Some(target_vlan))
        .collect();

    if vlan_rows.is_empty() {
        return AssertionResult::fail(
            "assert_stp_root_bridge",
            format!("no STP rows found for VLAN {vlan} (expected root '{expected_root}')"),
            Vec::new(),
        );
    }

    let failing: Vec<AnswerRow> = vlan_rows
        .iter()
        .filter(|row| row.get("root_bridge").and_then(AnswerValue::as_str) != Some(expected_root))
        .map(|row| (*row).clone())
        .collect();

    if failing.is_empty() {
        AssertionResult::pass(
            "assert_stp_root_bridge",
            format!("VLAN {vlan} elected root bridge '{expected_root}'"),
        )
    } else {
        let observed = failing[0]
            .get("root_bridge")
            .and_then(AnswerValue::as_str)
            .unwrap_or("<missing>");
        AssertionResult::fail(
            "assert_stp_root_bridge",
            format!("VLAN {vlan} expected root bridge '{expected_root}', observed '{observed}'"),
            failing,
        )
    }
}

/// Asserts that `table` (produced by [`StpTopologyQuestion`]) reports `expected_role`
/// for `(vlan, node, interface)`.
#[must_use]
pub fn assert_stp_port_state(
    table: &AnswerTable,
    vlan: u16,
    node: &str,
    interface: &str,
    expected_role: StpPortRole,
) -> AssertionResult {
    let target_vlan = i64::from(vlan);
    let expected_str = expected_role.as_str();
    let matching: Vec<&AnswerRow> = table
        .rows()
        .iter()
        .filter(|row| {
            row.get("vlan").and_then(AnswerValue::as_i64) == Some(target_vlan)
                && row.get("node").and_then(AnswerValue::as_str) == Some(node)
                && row.get("interface").and_then(AnswerValue::as_str) == Some(interface)
        })
        .collect();

    if matching.is_empty() {
        return AssertionResult::fail(
            "assert_stp_port_state",
            format!(
                "no STP port row found for VLAN {vlan} on {node}[{interface}] (expected '{expected_str}')"
            ),
            Vec::new(),
        );
    }

    let failing: Vec<AnswerRow> = matching
        .iter()
        .filter(|row| row.get("role").and_then(AnswerValue::as_str) != Some(expected_str))
        .map(|row| (*row).clone())
        .collect();

    if failing.is_empty() {
        AssertionResult::pass(
            "assert_stp_port_state",
            format!("VLAN {vlan} port {node}[{interface}] has role '{expected_str}'"),
        )
    } else {
        let observed = failing[0]
            .get("role")
            .and_then(AnswerValue::as_str)
            .unwrap_or("<missing>");
        AssertionResult::fail(
            "assert_stp_port_state",
            format!(
                "VLAN {vlan} port {node}[{interface}] expected role '{expected_str}', observed '{observed}'"
            ),
            failing,
        )
    }
}
