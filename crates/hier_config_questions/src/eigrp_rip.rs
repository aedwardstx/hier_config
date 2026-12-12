//! Batfish-analogous EIGRP topology edge question (`eigrpEdges`).
//!
//! - [`EigrpEdgesQuestion`]: returns established directed EIGRP neighbor
//!   adjacencies with Batfish-aligned columns (`Interface`, `IP`,
//!   `Remote_Interface`, `Remote_IP`, `ASN`, `VRF`).

use hier_config_dataplane::{Dataplane, EigrpAdjacency};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable};

/// Batfish-analogous EIGRP edges question returning established directed EIGRP adjacencies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EigrpEdgesQuestion {
    /// Optional device name filter (empty inspects all devices; matches either endpoint).
    pub nodes: Vec<String>,
}

impl EigrpEdgesQuestion {
    /// Creates a new [`EigrpEdgesQuestion`] covering all devices.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts returned edges to those touching at least one device in `nodes`.
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Executes the EIGRP edges query over `dataplane` and returns a sorted [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        self.execute_adjacencies(dataplane.eigrp_adjacencies())
    }

    /// Formats a slice of [`EigrpAdjacency`] records into a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute_adjacencies(&self, adjacencies: &[EigrpAdjacency]) -> AnswerTable {
        let columns = vec![
            AnswerColumn::new("Interface", AnswerColumnType::String),
            AnswerColumn::new("IP", AnswerColumnType::String),
            AnswerColumn::new("Remote_Interface", AnswerColumnType::String),
            AnswerColumn::new("Remote_IP", AnswerColumnType::String),
            AnswerColumn::new("ASN", AnswerColumnType::Integer),
            AnswerColumn::new("VRF", AnswerColumnType::String),
        ];

        let mut rows = Vec::new();
        for adj in adjacencies {
            if !self.nodes.is_empty()
                && !self
                    .nodes
                    .iter()
                    .any(|n| n == &adj.node || n == &adj.remote_node)
            {
                continue;
            }
            rows.push(
                AnswerRow::new()
                    .with_value("Interface", format!("{}[{}]", adj.node, adj.interface))
                    .with_value("IP", adj.ip.to_string())
                    .with_value(
                        "Remote_Interface",
                        format!("{}[{}]", adj.remote_node, adj.remote_interface),
                    )
                    .with_value("Remote_IP", adj.remote_ip.to_string())
                    .with_value("ASN", i64::from(adj.asn))
                    .with_value("VRF", adj.vrf.as_str()),
            );
        }

        AnswerTable::new("eigrp_edges", columns).with_rows(rows)
    }
}
