//! Layer 1 physical topology representation, interface-name canonicalization,
//! and administrative status filtering.

use crate::snapshot::{NetworkSnapshot, NodeInterface};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Canonicalizes a vendor interface name into a lowercase, expanded form suitable
/// for cross-vendor LLDP/Layer-1 endpoint matching.
///
/// Examples:
/// - `"Gi1/0/1"` / `"GigabitEthernet 1/0/1"` -> `"gigabitethernet1/0/1"`
/// - `"Te1/1/1"` / `"TenGigabitEthernet1/1/1"` -> `"tengigabitethernet1/1/1"`
/// - `"Eth1/1"` / `"Et1/1"` / `"Ethernet1/1"` -> `"ethernet1/1"`
/// - `"Po1"` / `"Port-Channel1"` / `"Port-channel 1"` -> `"port-channel1"`
/// - `"1/1"` -> `"1/1"` (matched against `"ethernet1/1"` during endpoint resolution)
/// - `"et-0/0/0"` -> `"et-0/0/0"` (Juniper hyphenated prefixes are preserved)
#[must_use]
pub fn canonicalize_interface_name(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(digit_idx) = lower.bytes().position(|b| b.is_ascii_digit()) else {
        return lower;
    };
    if digit_idx == 0 {
        return lower.split_whitespace().collect();
    }

    let raw_prefix = lower[..digit_idx].trim_end();
    let suffix: String = lower[digit_idx..].split_whitespace().collect();

    if raw_prefix.ends_with('-') {
        return format!("{raw_prefix}{suffix}");
    }

    let canonical_prefix = match raw_prefix {
        "hu" | "hundredgige" | "hundredgigabitethernet" | "hundredgig" => "hundredgigabitethernet",
        "fo" | "fortygige" | "fortygigabitethernet" | "fortygig" => "fortygigabitethernet",
        "twe" | "tf" | "twentyfivegige" | "twentyfivegigabitethernet" | "twentyfivegig" => {
            "twentyfivegigabitethernet"
        }
        "te" | "tengige" | "tengigabitethernet" | "tengig" | "xg" => "tengigabitethernet",
        "fi" | "fivegigabitethernet" | "fivegig" => "fivegigabitethernet",
        "tw" | "twogigabitethernet" | "twogig" => "twogigabitethernet",
        "gi" | "gige" | "gigabitethernet" | "gig" => "gigabitethernet",
        "fa" | "fastethernet" | "fast" => "fastethernet",
        "et" | "eth" | "ethernet" => "ethernet",
        "po" | "port-channel" | "portchannel" => "port-channel",
        "be" | "bundle-ether" | "bundleether" => "bundle-ether",
        "lo" | "loopback" => "loopback",
        "vl" | "vlan" => "vlan",
        "mg" | "mgmt" | "management" => "management",
        "tu" | "tunnel" => "tunnel",
        "se" | "serial" => "serial",
        "ap" | "appgigabitethernet" => "appgigabitethernet",
        other => other,
    };

    format!("{canonical_prefix}{suffix}")
}

/// Returns `true` when two already-canonicalized interface names refer to the
/// same physical/logical port, including bare slot/port identifiers (`"1/1"`)
/// matched against `"ethernet1/1"` or `"ethernet-1/1"`.
pub(crate) fn canonical_interfaces_match(a_canon: &str, b_canon: &str) -> bool {
    if a_canon == b_canon {
        return true;
    }
    let bare_vs_eth = |bare: &str, full: &str| {
        bare.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && (full.strip_prefix("ethernet") == Some(bare)
                || full.strip_prefix("ethernet-") == Some(bare))
    };
    bare_vs_eth(a_canon, b_canon) || bare_vs_eth(b_canon, a_canon)
}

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
    /// Endpoint interface names are resolved against `snapshot` using canonical
    /// interface-name normalization (e.g., `Gi1/0/1` -> `GigabitEthernet1/0/1`).
    /// Active physical links are symmetrized so both `(node1, node2)` and
    /// `(node2, node1)` appear in the resulting active topology.
    #[must_use]
    pub fn filter_active(&self, snapshot: &NetworkSnapshot) -> Self {
        let mut active = Self::new();
        for edge in &self.edges {
            if edge.node1 == edge.node2 {
                continue;
            }
            let Some(ep1) = snapshot.resolve_enabled_endpoint(&edge.node1) else {
                continue;
            };
            let Some(ep2) = snapshot.resolve_enabled_endpoint(&edge.node2) else {
                continue;
            };
            if ep1 == ep2 {
                continue;
            }
            active.add_bidirectional_edge(ep1, ep2);
        }
        active
    }
}
