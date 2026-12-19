//! MPLS LFIB, RFC 9855 TI-LFA backup coverage, and RSVP-TE / SR-TE tunnel questions.

use hier_config_dataplane::{Dataplane, NhlfeAction};

use crate::answer::{AnswerTable, AnswerValue};

/// Returns converged MPLS LFIB entries across devices (SR-MPLS, LDP, RSVP-TE, SR-TE BSID).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MplsLfibQuestion {
    /// Optional device hostname filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(MplsLfibQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl MplsLfibQuestion {
    /// Executes the MPLS LFIB query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "in_label": Int, "fec": Str, "protocol": Str,
            "algorithm": Int, "primary_action": Str, "backup_count": Int,
            "verified_loop_free": Bool,
        };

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
                rows.push(answer_row! {
                    "node" => node.as_str(),
                    "in_label" => i64::from(entry.in_label),
                    "fec" => entry.fec.as_str(),
                    "protocol" => entry.protocol.as_str(),
                    "algorithm" => i64::from(entry.algorithm),
                    "primary_action" => primary_desc,
                    "backup_count" => i64::try_from(entry.backup_frr.len()).unwrap_or(i64::MAX),
                    "verified_loop_free" => all_verified,
                });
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

impl_question_builders!(TiLfaBackupsQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl TiLfaBackupsQuestion {
    /// Executes the TI-LFA backups query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "plr": Str, "protected_iface": Str, "protected_neighbor": Str, "fec": Str,
            "algorithm": Int, "backup_iface": Str, "backup_neighbor": Str,
            "protection": Str, "repair_labels": List, "verified_loop_free": Bool,
            "exceeds_msd": Bool,
        };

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
                    rows.push(answer_row! {
                        "plr" => plr.as_str(),
                        "protected_iface" => frr.protected_iface.as_str(),
                        "protected_neighbor" => frr.protected_neighbor.as_str(),
                        "fec" => entry.fec.as_str(),
                        "algorithm" => i64::from(entry.algorithm),
                        "backup_iface" => frr.backup_iface.as_str(),
                        "backup_neighbor" => frr.backup_neighbor.as_str(),
                        "protection" => frr.protection.as_str(),
                        "repair_labels" => AnswerValue::List(lbl_vals),
                        "verified_loop_free" => frr.verified_loop_free,
                        "exceeds_msd" => frr.exceeds_msd,
                    });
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

impl_question_builders!(MplsTeTunnelsQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl MplsTeTunnelsQuestion {
    /// Executes the MPLS TE tunnels query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "headend": Str, "name": Str, "kind": Str, "destination": Str,
            "destination_node": Str, "color": Int, "binding_sid": Int, "status": Str,
            "path_nodes": List, "sid_stack": List, "total_cost": Int,
            "failure_reason": Str, "autoroute_announce": Bool,
        };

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
            rows.push(answer_row! {
                "headend" => t.headend.as_str(), "name" => t.name.as_str(),
                "kind" => t.kind.as_str(),
                "destination" => t.destination.to_string(),
                "destination_node" => t.destination_node.clone(),
                "color" => t.color.map(i64::from),
                "binding_sid" => t.binding_sid.map(i64::from),
                "status" => status_s,
                "path_nodes" => AnswerValue::List(path_vals),
                "sid_stack" => AnswerValue::List(sid_vals),
                "total_cost" => i64::try_from(t.total_cost).unwrap_or(i64::MAX),
                "failure_reason" => t.failure_reason.clone(),
                "autoroute_announce" => t.autoroute_announce,
            });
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
