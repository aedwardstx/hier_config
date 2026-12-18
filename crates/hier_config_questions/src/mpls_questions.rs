//! MPLS LFIB, RFC 9855 TI-LFA backup coverage, and RSVP-TE / SR-TE tunnel questions.

use hier_config_dataplane::{Dataplane, NhlfeAction};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};

/// Returns converged MPLS LFIB entries across devices (SR-MPLS, LDP, RSVP-TE, SR-TE BSID).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MplsLfibQuestion {
    /// Optional device hostname filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl MplsLfibQuestion {
    /// Creates a new [`MplsLfibQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the given device hostnames.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the MPLS LFIB query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("in_label", AnswerColumnType::Integer),
            AnswerColumn::new("fec", AnswerColumnType::String),
            AnswerColumn::new("protocol", AnswerColumnType::String),
            AnswerColumn::new("algorithm", AnswerColumnType::Integer),
            AnswerColumn::new("primary_action", AnswerColumnType::String),
            AnswerColumn::new("backup_count", AnswerColumnType::Integer),
            AnswerColumn::new("verified_loop_free", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        for (node, lfib) in &dataplane.mpls().lfibs {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            for entry in lfib.entries.values() {
                let primary_desc = entry
                    .primary
                    .first()
                    .map_or_else(|| "none".to_string(), format_nhlfe);
                let all_verified = entry.backup_frr.iter().all(|b| b.verified_loop_free);
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("in_label", i64::from(entry.in_label))
                        .with_value("fec", entry.fec.as_str())
                        .with_value("protocol", entry.protocol.as_str())
                        .with_value("algorithm", i64::from(entry.algorithm))
                        .with_value("primary_action", primary_desc)
                        .with_value(
                            "backup_count",
                            i64::try_from(entry.backup_frr.len()).unwrap_or(i64::MAX),
                        )
                        .with_value("verified_loop_free", all_verified),
                );
            }
        }
        AnswerTable::new("mplsLfib", columns).with_rows(rows)
    }
}

/// Returns pre-computed RFC 9855 TI-LFA Fast Reroute backup paths, repair stacks, MSD checks,
/// and frozen pre-convergence loop-freedom verification results.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TiLfaBackupsQuestion {
    /// Optional PLR device hostname filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl TiLfaBackupsQuestion {
    /// Creates a new [`TiLfaBackupsQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the given PLR hostnames.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the TI-LFA backups query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("plr", AnswerColumnType::String),
            AnswerColumn::new("protected_iface", AnswerColumnType::String),
            AnswerColumn::new("protected_neighbor", AnswerColumnType::String),
            AnswerColumn::new("fec", AnswerColumnType::String),
            AnswerColumn::new("algorithm", AnswerColumnType::Integer),
            AnswerColumn::new("backup_iface", AnswerColumnType::String),
            AnswerColumn::new("backup_neighbor", AnswerColumnType::String),
            AnswerColumn::new("protection", AnswerColumnType::String),
            AnswerColumn::new("repair_labels", AnswerColumnType::List),
            AnswerColumn::new("verified_loop_free", AnswerColumnType::Boolean),
            AnswerColumn::new("exceeds_msd", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        for (plr, lfib) in &dataplane.mpls().lfibs {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == plr) {
                continue;
            }
            for entry in lfib.entries.values() {
                for frr in &entry.backup_frr {
                    let lbl_vals: Vec<AnswerValue> = frr
                        .repair_labels
                        .iter()
                        .map(|&l| AnswerValue::from(i64::from(l)))
                        .collect();
                    rows.push(
                        AnswerRow::new()
                            .with_value("plr", plr.as_str())
                            .with_value("protected_iface", frr.protected_iface.as_str())
                            .with_value("protected_neighbor", frr.protected_neighbor.as_str())
                            .with_value("fec", entry.fec.as_str())
                            .with_value("algorithm", i64::from(entry.algorithm))
                            .with_value("backup_iface", frr.backup_iface.as_str())
                            .with_value("backup_neighbor", frr.backup_neighbor.as_str())
                            .with_value("protection", frr.protection.as_str())
                            .with_value("repair_labels", AnswerValue::List(lbl_vals))
                            .with_value("verified_loop_free", frr.verified_loop_free)
                            .with_value("exceeds_msd", frr.exceeds_msd),
                    );
                }
            }
        }
        AnswerTable::new("tiLfaBackups", columns).with_rows(rows)
    }
}

/// Returns resolved RSVP-TE tunnels, SR-TE policies, and On-Demand Next-Hop (ODN) tunnels.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MplsTeTunnelsQuestion {
    /// Optional headend device hostname filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl MplsTeTunnelsQuestion {
    /// Creates a new [`MplsTeTunnelsQuestion`] covering all headend devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned rows to the given headend hostnames.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the MPLS TE tunnels query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("headend", AnswerColumnType::String),
            AnswerColumn::new("name", AnswerColumnType::String),
            AnswerColumn::new("kind", AnswerColumnType::String),
            AnswerColumn::new("destination", AnswerColumnType::String),
            AnswerColumn::new("destination_node", AnswerColumnType::String),
            AnswerColumn::new("color", AnswerColumnType::Integer),
            AnswerColumn::new("binding_sid", AnswerColumnType::Integer),
            AnswerColumn::new("status", AnswerColumnType::String),
            AnswerColumn::new("path_nodes", AnswerColumnType::List),
            AnswerColumn::new("sid_stack", AnswerColumnType::List),
            AnswerColumn::new("total_cost", AnswerColumnType::Integer),
            AnswerColumn::new("failure_reason", AnswerColumnType::String),
            AnswerColumn::new("autoroute_announce", AnswerColumnType::Boolean),
        ];

        let mut rows = Vec::new();
        for t in &dataplane.mpls().te_tunnels {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &t.headend) {
                continue;
            }
            let status_s = match t.status {
                hier_config_dataplane::TeTunnelStatus::Up => "up",
                hier_config_dataplane::TeTunnelStatus::Down => "down",
            };
            let path_vals: Vec<AnswerValue> = t
                .path_nodes
                .iter()
                .map(|n| AnswerValue::String(n.clone()))
                .collect();
            let sid_vals: Vec<AnswerValue> = t
                .sid_stack
                .iter()
                .map(|&l| AnswerValue::from(i64::from(l)))
                .collect();
            rows.push(
                AnswerRow::new()
                    .with_value("headend", t.headend.as_str())
                    .with_value("name", t.name.as_str())
                    .with_value("kind", t.kind.as_str())
                    .with_value("destination", t.destination.to_string())
                    .with_value("destination_node", t.destination_node.clone())
                    .with_value("color", t.color.map(i64::from))
                    .with_value("binding_sid", t.binding_sid.map(i64::from))
                    .with_value("status", status_s)
                    .with_value("path_nodes", AnswerValue::List(path_vals))
                    .with_value("sid_stack", AnswerValue::List(sid_vals))
                    .with_value(
                        "total_cost",
                        i64::try_from(t.total_cost).unwrap_or(i64::MAX),
                    )
                    .with_value("failure_reason", t.failure_reason.clone())
                    .with_value("autoroute_announce", t.autoroute_announce),
            );
        }
        AnswerTable::new("mplsTeTunnels", columns).with_rows(rows)
    }
}

fn format_nhlfe(action: &NhlfeAction) -> String {
    match action {
        NhlfeAction::Push {
            labels,
            egress_iface,
            ..
        } => format!("push({labels:?}) via {egress_iface}"),
        NhlfeAction::Swap {
            out_label,
            egress_iface,
            ..
        } => format!("swap({out_label}) via {egress_iface}"),
        NhlfeAction::SwapAndPush {
            swap_label,
            push_labels,
            egress_iface,
            ..
        } => format!("swap({swap_label})+push({push_labels:?}) via {egress_iface}"),
        NhlfeAction::PopForward { egress_iface, .. } => format!("pop via {egress_iface}"),
        NhlfeAction::PopAndLookup { vrf } => format!("pop_and_lookup({vrf})"),
    }
}
