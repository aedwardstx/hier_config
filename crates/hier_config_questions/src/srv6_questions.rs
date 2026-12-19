#![allow(clippy::doc_markdown)]
//! SRv6 Locators, Local SID Table (MySID), SRv6 SR-TE Policies, and RFC 9855 SRv6 TI-LFA questions.

use hier_config_dataplane::Dataplane;

use crate::answer::{AnswerTable, AnswerValue};

/// Returns configured SRv6 locators across devices (`uSID` / full-128, algorithm, encap source).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Srv6LocatorsQuestion {
    /// Optional device hostname filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(Srv6LocatorsQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl Srv6LocatorsQuestion {
    /// Executes the SRv6 locators query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "locator": Str, "prefix": Str, "algorithm": Int,
            "is_usid": Bool, "block_len": Int, "node_len": Int, "encap_source": Str,
        };

        let mut rows = Vec::new();
        for (hostname, dev_cfg) in crate::dsl::filtered_devices(dataplane.snapshot(), &self.nodes) {
            let Some(srv6) = dev_cfg.neutral.srv6() else {
                continue;
            };
            let encap = srv6.encap_source_address.map(|a| a.to_string());
            for loc in srv6.locators.values() {
                let (b, n, _) = loc.format.bit_lengths();
                rows.push(answer_row! {
                    "node" => hostname.as_str(), "locator" => loc.name.as_str(),
                    "prefix" => loc.prefix.to_string(),
                    "algorithm" => i64::from(loc.algorithm),
                    "is_usid" => loc.format.is_usid(),
                    "block_len" => i64::from(b), "node_len" => i64::from(n),
                    "encap_source" => encap.clone(),
                });
            }
        }
        AnswerTable::new("srv6Locators", columns).with_rows(rows)
    }
}

/// Returns converged SRv6 Local SID Table (MySID) entries across devices (`uN`, `uA`, `uDT46`, etc.).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Srv6SidTableQuestion {
    /// Optional device hostname filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl_question_builders!(Srv6SidTableQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl Srv6SidTableQuestion {
    /// Executes the SRv6 Local SID Table query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "node": Str, "sid_prefix": Str, "behavior": Str, "locator": Str,
            "vrf": Str, "egress_iface": Str, "next_hop_node": Str, "algorithm": Int,
        };

        let mut rows = Vec::new();
        for (node, tbl) in &dataplane.srv6().sid_tables {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            for e in &tbl.entries {
                rows.push(answer_row! {
                    "node" => node.as_str(),
                    "sid_prefix" => e.sid_prefix.to_string(),
                    "behavior" => e.behavior.as_str(),
                    "locator" => e.locator.clone(), "vrf" => e.vrf.clone(),
                    "egress_iface" => e.egress_iface.clone(),
                    "next_hop_node" => e.next_hop_node.clone(),
                    "algorithm" => i64::from(e.algorithm),
                });
            }
        }
        AnswerTable::new("srv6SidTable", columns).with_rows(rows)
    }
}

/// Returns resolved SRv6 SR-TE policies and compressed `uSID` carriers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Srv6TePoliciesQuestion {
    /// Optional headend device hostname filter.
    pub nodes: Vec<String>,
}

impl_question_builders!(Srv6TePoliciesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl Srv6TePoliciesQuestion {
    /// Executes the SRv6 TE policies query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "headend": Str, "name": Str, "color": Int, "destination": Str,
            "binding_sid": Str, "status": Str, "sids": List, "usid_carriers": List,
            "total_cost": Int,
        };

        let mut rows = Vec::new();
        for p in &dataplane.srv6().te_policies {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &p.headend) {
                continue;
            }
            let status_s = match p.status {
                hier_config_dataplane::TeTunnelStatus::Up => "up",
                hier_config_dataplane::TeTunnelStatus::Down => "down",
            };
            let sids: Vec<AnswerValue> = p
                .sids
                .iter()
                .map(|s| AnswerValue::String(s.to_string()))
                .collect();
            let carriers: Vec<AnswerValue> = p
                .usid_carriers
                .iter()
                .map(|s| AnswerValue::String(s.to_string()))
                .collect();
            rows.push(answer_row! {
                "headend" => p.headend.as_str(), "name" => p.name.as_str(),
                "color" => i64::from(p.color),
                "destination" => p.destination.to_string(),
                "binding_sid" => p.binding_sid.map(|b| b.to_string()),
                "status" => status_s, "sids" => AnswerValue::List(sids),
                "usid_carriers" => AnswerValue::List(carriers),
                "total_cost" => i64::try_from(p.total_cost).unwrap_or(i64::MAX),
            });
        }
        AnswerTable::new("srv6TePolicies", columns).with_rows(rows)
    }
}

/// Returns pre-computed RFC 9855 SRv6 TI-LFA backup paths and loop-freedom verification results.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Srv6TiLfaBackupsQuestion {
    /// Optional PLR device hostname filter.
    pub nodes: Vec<String>,
}

impl_question_builders!(Srv6TiLfaBackupsQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl Srv6TiLfaBackupsQuestion {
    /// Executes the SRv6 TI-LFA backups query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = answer_columns! {
            "plr": Str, "protected_iface": Str, "locator_prefix": Str,
            "backup_iface": Str, "backup_neighbor": Str, "protection": Str,
            "repair_sids": List, "usid_carriers": List, "verified_loop_free": Bool,
            "exceeds_msd": Bool,
        };

        let mut rows = Vec::new();
        for b in &dataplane.srv6().ti_lfa_backups {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == &b.plr) {
                continue;
            }
            let sids: Vec<AnswerValue> = b
                .repair_sids
                .iter()
                .map(|s| AnswerValue::String(s.to_string()))
                .collect();
            let carriers: Vec<AnswerValue> = b
                .usid_carriers
                .iter()
                .map(|s| AnswerValue::String(s.to_string()))
                .collect();
            rows.push(answer_row! {
                "plr" => b.plr.as_str(),
                "protected_iface" => b.protected_iface.as_str(),
                "locator_prefix" => b.locator_prefix.to_string(),
                "backup_iface" => b.backup_iface.as_str(),
                "backup_neighbor" => b.backup_neighbor.as_str(),
                "protection" => b.protection.as_str(),
                "repair_sids" => AnswerValue::List(sids),
                "usid_carriers" => AnswerValue::List(carriers),
                "verified_loop_free" => b.verified_loop_free,
                "exceeds_msd" => b.exceeds_msd,
            });
        }
        AnswerTable::new("srv6TiLfaBackups", columns).with_rows(rows)
    }
}
