#![allow(clippy::doc_markdown)]
//! SRv6 Locators, Local SID Table (MySID), SRv6 SR-TE Policies, and RFC 9855 SRv6 TI-LFA questions.

use hier_config_dataplane::Dataplane;

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};

/// Returns configured SRv6 locators across devices (`uSID` / full-128, algorithm, encap source).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Srv6LocatorsQuestion {
    /// Optional device hostname filter (empty inspects all devices).
    pub nodes: Vec<String>,
}

impl Srv6LocatorsQuestion {
    /// Creates a new [`Srv6LocatorsQuestion`] covering all devices.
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

    /// Executes the SRv6 locators query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("locator", AnswerColumnType::String),
            AnswerColumn::new("prefix", AnswerColumnType::String),
            AnswerColumn::new("algorithm", AnswerColumnType::Integer),
            AnswerColumn::new("is_usid", AnswerColumnType::Boolean),
            AnswerColumn::new("block_len", AnswerColumnType::Integer),
            AnswerColumn::new("node_len", AnswerColumnType::Integer),
            AnswerColumn::new("encap_source", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for (hostname, dev_cfg) in dataplane.snapshot().devices() {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == hostname) {
                continue;
            }
            let Some(srv6) = dev_cfg.model.srv6.as_deref() else {
                continue;
            };
            let encap = srv6.encap_source_address.map(|a| a.to_string());
            for loc in srv6.locators.values() {
                let (b, n, _) = loc.format.bit_lengths();
                rows.push(
                    AnswerRow::new()
                        .with_value("node", hostname.as_str())
                        .with_value("locator", loc.name.as_str())
                        .with_value("prefix", loc.prefix.to_string())
                        .with_value("algorithm", i64::from(loc.algorithm))
                        .with_value("is_usid", loc.format.is_usid())
                        .with_value("block_len", i64::from(b))
                        .with_value("node_len", i64::from(n))
                        .with_value("encap_source", encap.clone()),
                );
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

impl Srv6SidTableQuestion {
    /// Creates a new [`Srv6SidTableQuestion`] covering all devices.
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

    /// Executes the SRv6 Local SID Table query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("sid_prefix", AnswerColumnType::String),
            AnswerColumn::new("behavior", AnswerColumnType::String),
            AnswerColumn::new("locator", AnswerColumnType::String),
            AnswerColumn::new("vrf", AnswerColumnType::String),
            AnswerColumn::new("egress_iface", AnswerColumnType::String),
            AnswerColumn::new("next_hop_node", AnswerColumnType::String),
            AnswerColumn::new("algorithm", AnswerColumnType::Integer),
        ];

        let mut rows = Vec::new();
        for (node, tbl) in &dataplane.srv6().sid_tables {
            if !self.nodes.is_empty() && !self.nodes.iter().any(|n| n == node) {
                continue;
            }
            for e in &tbl.entries {
                rows.push(
                    AnswerRow::new()
                        .with_value("node", node.as_str())
                        .with_value("sid_prefix", e.sid_prefix.to_string())
                        .with_value("behavior", e.behavior.as_str())
                        .with_value("locator", e.locator.clone())
                        .with_value("vrf", e.vrf.clone())
                        .with_value("egress_iface", e.egress_iface.clone())
                        .with_value("next_hop_node", e.next_hop_node.clone())
                        .with_value("algorithm", i64::from(e.algorithm)),
                );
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

impl Srv6TePoliciesQuestion {
    /// Creates a new [`Srv6TePoliciesQuestion`] covering all devices.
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

    /// Executes the SRv6 TE policies query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("headend", AnswerColumnType::String),
            AnswerColumn::new("name", AnswerColumnType::String),
            AnswerColumn::new("color", AnswerColumnType::Integer),
            AnswerColumn::new("destination", AnswerColumnType::String),
            AnswerColumn::new("binding_sid", AnswerColumnType::String),
            AnswerColumn::new("status", AnswerColumnType::String),
            AnswerColumn::new("sids", AnswerColumnType::List),
            AnswerColumn::new("usid_carriers", AnswerColumnType::List),
            AnswerColumn::new("total_cost", AnswerColumnType::Integer),
        ];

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
            rows.push(
                AnswerRow::new()
                    .with_value("headend", p.headend.as_str())
                    .with_value("name", p.name.as_str())
                    .with_value("color", i64::from(p.color))
                    .with_value("destination", p.destination.to_string())
                    .with_value("binding_sid", p.binding_sid.map(|b| b.to_string()))
                    .with_value("status", status_s)
                    .with_value("sids", AnswerValue::List(sids))
                    .with_value("usid_carriers", AnswerValue::List(carriers))
                    .with_value(
                        "total_cost",
                        i64::try_from(p.total_cost).unwrap_or(i64::MAX),
                    ),
            );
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

impl Srv6TiLfaBackupsQuestion {
    /// Creates a new [`Srv6TiLfaBackupsQuestion`] covering all devices.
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

    /// Executes the SRv6 TI-LFA backups query over `dataplane`.
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("plr", AnswerColumnType::String),
            AnswerColumn::new("protected_iface", AnswerColumnType::String),
            AnswerColumn::new("locator_prefix", AnswerColumnType::String),
            AnswerColumn::new("backup_iface", AnswerColumnType::String),
            AnswerColumn::new("backup_neighbor", AnswerColumnType::String),
            AnswerColumn::new("protection", AnswerColumnType::String),
            AnswerColumn::new("repair_sids", AnswerColumnType::List),
            AnswerColumn::new("usid_carriers", AnswerColumnType::List),
            AnswerColumn::new("verified_loop_free", AnswerColumnType::Boolean),
            AnswerColumn::new("exceeds_msd", AnswerColumnType::Boolean),
        ];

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
            rows.push(
                AnswerRow::new()
                    .with_value("plr", b.plr.as_str())
                    .with_value("protected_iface", b.protected_iface.as_str())
                    .with_value("locator_prefix", b.locator_prefix.to_string())
                    .with_value("backup_iface", b.backup_iface.as_str())
                    .with_value("backup_neighbor", b.backup_neighbor.as_str())
                    .with_value("protection", b.protection.as_str())
                    .with_value("repair_sids", AnswerValue::List(sids))
                    .with_value("usid_carriers", AnswerValue::List(carriers))
                    .with_value("verified_loop_free", b.verified_loop_free)
                    .with_value("exceeds_msd", b.exceeds_msd),
            );
        }
        AnswerTable::new("srv6TiLfaBackups", columns).with_rows(rows)
    }
}
