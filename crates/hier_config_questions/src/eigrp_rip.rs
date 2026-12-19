//! Batfish-analogous EIGRP topology edge question (`eigrpEdges`).
//!
//! - [`EigrpEdgesQuestion`]: returns established directed EIGRP neighbor
//!   adjacencies with Batfish-aligned columns (`Interface`, `IP`,
//!   `Remote_Interface`, `Remote_IP`, `ASN`, `VRF`).

use hier_config_dataplane::{Dataplane, EigrpAdjacency};

use crate::answer::AnswerTable;

/// Batfish-analogous EIGRP edges question returning established directed EIGRP adjacencies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EigrpEdgesQuestion {
    /// Optional device name filter (empty inspects all devices; matches either endpoint).
    pub nodes: Vec<String>,
}

impl_question_builders!(EigrpEdgesQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
});

impl EigrpEdgesQuestion {
    /// Executes the EIGRP edges query over `dataplane` and returns a sorted [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, dataplane: &Dataplane) -> AnswerTable {
        self.execute_adjacencies(dataplane.eigrp_adjacencies())
    }

    /// Formats a slice of [`EigrpAdjacency`] records into a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute_adjacencies(&self, adjacencies: &[EigrpAdjacency]) -> AnswerTable {
        let columns = answer_columns! {
            "Interface": Str, "IP": Str, "Remote_Interface": Str, "Remote_IP": Str,
            "ASN": Int, "VRF": Str,
        };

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
            rows.push(answer_row! {
                "Interface" => format!("{}[{}]", adj.node, adj.interface),
                "IP" => adj.ip.to_string(),
                "Remote_Interface" => format!("{}[{}]", adj.remote_node, adj.remote_interface),
                "Remote_IP" => adj.remote_ip.to_string(),
                "ASN" => i64::from(adj.asn), "VRF" => adj.vrf.as_str(),
            });
        }

        AnswerTable::new("eigrp_edges", columns).with_rows(rows)
    }
}
