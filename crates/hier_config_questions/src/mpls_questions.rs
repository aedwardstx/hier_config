//! MPLS LFIB, RFC 9855 TI-LFA backup coverage, and RSVP-TE / SR-TE tunnel questions.

use hier_config_dataplane::Dataplane;
use hier_config_forwarding::{NhlfeAction, TeTunnelStatus};
use hier_config_questions_core::{answer_row, define_table_question};

use crate::answer::AnswerValue;
use crate::dsl::{matches_filter, str_list};

define_table_question! {
    /// Returns converged MPLS LFIB entries across devices (SR-MPLS, LDP, RSVP-TE, SR-TE BSID).
    pub struct MplsLfibQuestion(nodes);
    table = "mplsLfib",
    input(self, dataplane: &Dataplane),
    columns = {
        "node": Str, "in_label": Int, "fec": Str, "protocol": Str,
        "algorithm": Int, "primary_action": Str, "backup_count": Int,
        "verified_loop_free": Bool,
    },
    rows(rows) {
        for (node, lfib) in &dataplane.mpls().lfibs {
            if !matches_filter(&self.nodes, node) {
                continue;
            }
            for entry in lfib.entries.values() {
                let primary_desc = entry.primary.first().map_or_else(|| "none".to_string(), format_nhlfe);
                rows.push(answer_row! {
                    "node" => node.as_str(), "in_label" => i64::from(entry.in_label),
                    "fec" => entry.fec.as_str(), "protocol" => entry.protocol.as_str(),
                    "algorithm" => i64::from(entry.algorithm), "primary_action" => primary_desc,
                    "backup_count" => i64::try_from(entry.backup_frr.len()).unwrap_or(i64::MAX),
                    "verified_loop_free" => entry.backup_frr.iter().all(|b| b.verified_loop_free),
                });
            }
        }
    }
}

define_table_question! {
    /// Returns pre-computed RFC 9855 TI-LFA Fast Reroute backup paths, repair stacks, MSD checks,
    /// and frozen pre-convergence loop-freedom verification results.
    pub struct TiLfaBackupsQuestion(nodes);
    table = "tiLfaBackups",
    input(self, dataplane: &Dataplane),
    columns = {
        "plr": Str, "protected_iface": Str, "protected_neighbor": Str, "fec": Str,
        "algorithm": Int, "backup_iface": Str, "backup_neighbor": Str,
        "protection": Str, "repair_labels": List, "verified_loop_free": Bool,
        "exceeds_msd": Bool,
    },
    rows(rows) {
        for (plr, lfib) in &dataplane.mpls().lfibs {
            if !matches_filter(&self.nodes, plr) {
                continue;
            }
            for entry in lfib.entries.values() {
                for frr in &entry.backup_frr {
                    rows.push(answer_row! {
                        "plr" => plr.as_str(), "protected_iface" => frr.protected_iface.as_str(),
                        "protected_neighbor" => frr.protected_neighbor.as_str(),
                        "fec" => entry.fec.as_str(), "algorithm" => i64::from(entry.algorithm),
                        "backup_iface" => frr.backup_iface.as_str(),
                        "backup_neighbor" => frr.backup_neighbor.as_str(),
                        "protection" => frr.protection.as_str(),
                        "repair_labels" => AnswerValue::List(frr.repair_labels.iter().map(|&l| AnswerValue::from(i64::from(l))).collect()),
                        "verified_loop_free" => frr.verified_loop_free, "exceeds_msd" => frr.exceeds_msd,
                    });
                }
            }
        }
    }
}

define_table_question! {
    /// Returns resolved RSVP-TE tunnels, SR-TE policies, and On-Demand Next-Hop (ODN) tunnels.
    pub struct MplsTeTunnelsQuestion(nodes);
    table = "mplsTeTunnels",
    input(self, dataplane: &Dataplane),
    columns = {
        "headend": Str, "name": Str, "kind": Str, "destination": Str,
        "destination_node": Str, "color": Int, "binding_sid": Int, "status": Str,
        "path_nodes": List, "sid_stack": List, "total_cost": Int,
        "failure_reason": Str, "autoroute_announce": Bool,
    },
    rows(rows) {
        for t in &dataplane.mpls().te_tunnels {
            if !matches_filter(&self.nodes, &t.headend) {
                continue;
            }
            let status_s = match t.status { TeTunnelStatus::Up => "up", TeTunnelStatus::Down => "down" };
            rows.push(answer_row! {
                "headend" => t.headend.as_str(), "name" => t.name.as_str(), "kind" => t.kind.as_str(),
                "destination" => t.destination.to_string(), "destination_node" => t.destination_node.clone(),
                "color" => t.color.map(i64::from), "binding_sid" => t.binding_sid.map(i64::from),
                "status" => status_s, "path_nodes" => str_list(t.path_nodes.iter().cloned()),
                "sid_stack" => AnswerValue::List(t.sid_stack.iter().map(|&l| AnswerValue::from(i64::from(l))).collect()),
                "total_cost" => i64::try_from(t.total_cost).unwrap_or(i64::MAX),
                "failure_reason" => t.failure_reason.clone(), "autoroute_announce" => t.autoroute_announce,
            });
        }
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
