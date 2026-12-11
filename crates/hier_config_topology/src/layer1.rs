//! Layer 1 physical topology representation and administrative status filtering.

use crate::snapshot::{NetworkSnapshot, NodeInterface};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Directed Layer 1 physical link between two [`NodeInterface`] endpoints.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Layer1Edge {
    /// Source endpoint of this directed physical link.
    pub node1: NodeInterface,
    /// Destination endpoint of this directed physical link.
    pub node2: NodeInterface,
}

impl Layer1Edge {
    /// Creates a new directed [`Layer1Edge`].
    pub const fn new(node1: NodeInterface, node2: NodeInterface) -> Self {
        Self { node1, node2 }
    }

    /// Returns the reverse directed edge (`node2 -> node1`).
    #[must_use]
    pub fn reversed(&self) -> Self {
        Self {
            node1: self.node2.clone(),
            node2: self.node1.clone(),
        }
    }
}

/// Collection of explicit Layer 1 physical edges.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layer1Topology {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    edges: BTreeSet<Layer1Edge>,
}

impl Layer1Topology {
    /// Creates an empty [`Layer1Topology`].
    pub const fn new() -> Self {
        Self {
            edges: BTreeSet::new(),
        }
    }

    /// Constructs a [`Layer1Topology`] from an iterator of edges.
    pub fn from_edges(edges: impl IntoIterator<Item = Layer1Edge>) -> Self {
        Self {
            edges: edges.into_iter().collect(),
        }
    }

    /// Inserts a single directed [`Layer1Edge`].
    pub fn add_edge(&mut self, edge: Layer1Edge) {
        self.edges.insert(edge);
    }

    /// Builder-style insertion of a single directed [`Layer1Edge`].
    #[must_use]
    pub fn with_edge(mut self, edge: Layer1Edge) -> Self {
        self.add_edge(edge);
        self
    }

    /// Inserts both directions of a bidirectional physical cable between `a` and `b`.
    pub fn add_bidirectional_edge(&mut self, a: NodeInterface, b: NodeInterface) {
        self.edges.insert(Layer1Edge::new(a.clone(), b.clone()));
        self.edges.insert(Layer1Edge::new(b, a));
    }

    /// Builder-style insertion of a bidirectional physical cable between `a` and `b`.
    #[must_use]
    pub fn with_bidirectional_edge(mut self, a: NodeInterface, b: NodeInterface) -> Self {
        self.add_bidirectional_edge(a, b);
        self
    }

    /// Returns the ordered set of Layer 1 edges.
    pub const fn edges(&self) -> &BTreeSet<Layer1Edge> {
        &self.edges
    }

    /// Returns `true` if there are no Layer 1 edges.
    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }

    /// Returns the number of directed Layer 1 edges.
    pub fn len(&self) -> usize {
        self.edges.len()
    }

    /// Returns `true` if the directed edge `(node1, node2)` exists in this topology.
    pub fn contains(&self, node1: &NodeInterface, node2: &NodeInterface) -> bool {
        self.edges
            .contains(&Layer1Edge::new(node1.clone(), node2.clone()))
    }

    /// Returns all direct Layer 1 neighbors reachable from `endpoint`.
    pub fn neighbors(&self, endpoint: &NodeInterface) -> Vec<&NodeInterface> {
        self.edges
            .iter()
            .filter(|edge| &edge.node1 == endpoint)
            .map(|edge| &edge.node2)
            .collect()
    }

    /// Filters this topology against `snapshot`, retaining only non-self-loop
    /// edges whose endpoints both exist and are administratively enabled.
    ///
    /// Active physical links are symmetrized so both `(node1, node2)` and
    /// `(node2, node1)` appear in the resulting active topology.
    #[must_use]
    pub fn filter_active(&self, snapshot: &NetworkSnapshot) -> Self {
        let mut active = Self::new();
        for edge in &self.edges {
            if edge.node1 == edge.node2 {
                continue;
            }
            if snapshot.is_interface_enabled(&edge.node1)
                && snapshot.is_interface_enabled(&edge.node2)
            {
                active.add_bidirectional_edge(edge.node1.clone(), edge.node2.clone());
            }
        }
        active
    }
}
