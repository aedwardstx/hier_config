//! Layer 1 physical topology representation, interface-name canonicalization,
//! compact interned endpoint tables, and administrative status filtering.

use crate::snapshot::{NetworkSnapshot, NodeInterface};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

/// Dense `u32` identifier for an interned [`NodeInterface`] endpoint inside a
/// [`TopologyEndpointTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct EndpointId(pub(crate) u32);

/// Dense `u32` identifier for an interned device/host node name inside a
/// [`TopologyEndpointTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct NodeId(pub(crate) u32);

/// Shared, canonically sorted interning table for `(node, interface)` endpoints,
/// unique node names, and VRF names across a [`crate::SynthesizedTopology`].
#[derive(Debug, Default)]
pub(crate) struct TopologyEndpointTable {
    endpoints: Arc<[NodeInterface]>,
    nodes: Arc<[String]>,
    vrf_names: Arc<[String]>,
    /// Maps each `EndpointId` to its `NodeId` in `nodes` (`len == endpoints.len()`).
    endpoint_to_node: Arc<[u32]>,
}

impl TopologyEndpointTable {
    pub(crate) fn empty() -> Arc<Self> {
        static EMPTY: OnceLock<Arc<TopologyEndpointTable>> = OnceLock::new();
        Arc::clone(EMPTY.get_or_init(|| {
            Arc::new(Self {
                endpoints: Arc::from([]),
                nodes: Arc::from([]),
                vrf_names: Arc::from([]),
                endpoint_to_node: Arc::from([]),
            })
        }))
    }

    pub(crate) fn from_sorted_parts(
        mut endpoints: Vec<NodeInterface>,
        mut extra_nodes: Vec<String>,
        mut vrf_names: Vec<String>,
    ) -> Arc<Self> {
        endpoints.sort();
        endpoints.dedup();
        extra_nodes.extend(endpoints.iter().map(|ep| ep.node.clone()));
        extra_nodes.sort();
        extra_nodes.dedup();
        vrf_names.sort();
        vrf_names.dedup();

        let endpoint_to_node: Vec<u32> = endpoints
            .iter()
            .map(|ep| {
                let idx = extra_nodes
                    .binary_search(&ep.node)
                    .expect("endpoint node must exist in sorted node table");
                u32::try_from(idx).expect("node count exceeds u32")
            })
            .collect();

        Arc::new(Self {
            endpoints: Arc::from(endpoints),
            nodes: Arc::from(extra_nodes),
            vrf_names: Arc::from(vrf_names),
            endpoint_to_node: Arc::from(endpoint_to_node),
        })
    }

    #[inline]
    pub(crate) fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    #[inline]
    pub(crate) fn node_count(&self) -> usize {
        self.nodes.len()
    }

    #[inline]
    pub(crate) fn vrf_count(&self) -> usize {
        self.vrf_names.len()
    }

    #[inline]
    pub(crate) fn endpoints(&self) -> &[NodeInterface] {
        &self.endpoints
    }

    #[inline]
    pub(crate) fn vrf_names(&self) -> &[String] {
        &self.vrf_names
    }

    #[inline]
    pub(crate) fn endpoint(&self, id: EndpointId) -> &NodeInterface {
        &self.endpoints[id.0 as usize]
    }

    #[inline]
    pub(crate) fn endpoint_opt(&self, id: u32) -> Option<&NodeInterface> {
        self.endpoints.get(id as usize)
    }

    #[inline]
    pub(crate) fn endpoint_node_id(&self, id: EndpointId) -> NodeId {
        NodeId(self.endpoint_to_node[id.0 as usize])
    }

    #[inline]
    pub(crate) fn endpoint_id(&self, ep: &NodeInterface) -> Option<EndpointId> {
        self.endpoints
            .binary_search(ep)
            .ok()
            .map(|idx| EndpointId(u32::try_from(idx).expect("endpoint count exceeds u32")))
    }

    #[inline]
    pub(crate) fn endpoint_id_parts(&self, node: &str, interface: &str) -> Option<EndpointId> {
        self.endpoints
            .binary_search_by(|ep| {
                ep.node
                    .as_str()
                    .cmp(node)
                    .then_with(|| ep.interface.as_str().cmp(interface))
            })
            .ok()
            .map(|idx| EndpointId(u32::try_from(idx).expect("endpoint count exceeds u32")))
    }

    #[inline]
    pub(crate) fn node_id(&self, node: &str) -> Option<NodeId> {
        self.nodes
            .binary_search_by(|n| n.as_str().cmp(node))
            .ok()
            .map(|idx| NodeId(u32::try_from(idx).expect("node count exceeds u32")))
    }

    #[inline]
    pub(crate) fn vrf(&self, id: u16) -> &str {
        &self.vrf_names[usize::from(id)]
    }

    #[inline]
    pub(crate) fn vrf_id(&self, vrf: &str) -> Option<u16> {
        self.vrf_names
            .binary_search_by(|v| v.as_str().cmp(vrf))
            .ok()
            .map(|idx| u16::try_from(idx).expect("VRF count exceeds u16"))
    }
}

/// Canonicalizes a vendor interface name into a lowercase, expanded form for L1/LLDP matching
/// (e.g. `"Gi1/0/1"` -> `"gigabitethernet1/0/1"`, `"Po1"` -> `"port-channel1"`).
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

/// Compact 8-byte `Copy` representation of a directed Layer 1 physical edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CompactL1Edge {
    src: u32,
    dst: u32,
}

/// Collection of explicit Layer 1 physical edges backed by compact interned `u32` IDs.
#[derive(Debug)]
pub struct Layer1Topology {
    table: Arc<TopologyEndpointTable>,
    compact_edges: Vec<CompactL1Edge>,
    materialized_edges: OnceLock<BTreeSet<Layer1Edge>>,
}

impl Default for Layer1Topology {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for Layer1Topology {
    fn clone(&self) -> Self {
        Self {
            table: Arc::clone(&self.table),
            compact_edges: self.compact_edges.clone(),
            materialized_edges: OnceLock::new(),
        }
    }
}

impl PartialEq for Layer1Topology {
    fn eq(&self, other: &Self) -> bool {
        if self.compact_edges.len() != other.compact_edges.len() {
            return false;
        }
        if Arc::ptr_eq(&self.table, &other.table) {
            return self.compact_edges == other.compact_edges;
        }
        self.edges_iter().eq(other.edges_iter())
    }
}

impl Eq for Layer1Topology {}

impl Serialize for Layer1Topology {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct CompactL1EdgesSeq<'a>(&'a Layer1Topology);

        impl Serialize for CompactL1EdgesSeq<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                #[derive(Serialize)]
                struct EdgeRef<'a> {
                    node1: &'a NodeInterface,
                    node2: &'a NodeInterface,
                }
                let mut seq = serializer.serialize_seq(Some(self.0.compact_edges.len()))?;
                for (node1, node2) in self.0.edges_iter() {
                    seq.serialize_element(&EdgeRef { node1, node2 })?;
                }
                seq.end()
            }
        }

        let field_count = usize::from(!self.compact_edges.is_empty());
        let mut state = serializer.serialize_struct("Layer1Topology", field_count)?;
        if !self.compact_edges.is_empty() {
            state.serialize_field("edges", &CompactL1EdgesSeq(self))?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for Layer1Topology {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawLayer1Topology {
            #[serde(default)]
            edges: Vec<Layer1Edge>,
        }
        let raw = RawLayer1Topology::deserialize(deserializer)?;
        Ok(Self::from_edges(raw.edges))
    }
}

impl Layer1Topology {
    /// Creates an empty [`Layer1Topology`].
    pub fn new() -> Self {
        Self {
            table: TopologyEndpointTable::empty(),
            compact_edges: Vec::new(),
            materialized_edges: OnceLock::new(),
        }
    }

    /// Constructs a [`Layer1Topology`] from an iterator of edges.
    pub fn from_edges(edges: impl IntoIterator<Item = Layer1Edge>) -> Self {
        let raw: Vec<Layer1Edge> = edges.into_iter().collect();
        if raw.is_empty() {
            return Self::new();
        }
        let mut endpoints = Vec::with_capacity(raw.len() * 2);
        for e in &raw {
            endpoints.push(e.node1.clone());
            endpoints.push(e.node2.clone());
        }
        let table = TopologyEndpointTable::from_sorted_parts(endpoints, Vec::new(), Vec::new());
        let mut compact_edges: Vec<CompactL1Edge> = raw
            .iter()
            .filter_map(|e| {
                Some(CompactL1Edge {
                    src: table.endpoint_id(&e.node1)?.0,
                    dst: table.endpoint_id(&e.node2)?.0,
                })
            })
            .collect();
        compact_edges.sort_unstable();
        compact_edges.dedup();
        Self {
            table,
            compact_edges,
            materialized_edges: OnceLock::new(),
        }
    }

    /// Re-indexes this Layer 1 topology onto a shared [`TopologyEndpointTable`].
    pub(crate) fn remap_to_table(&self, table: Arc<TopologyEndpointTable>) -> Self {
        if self.compact_edges.is_empty() {
            return Self {
                table,
                compact_edges: Vec::new(),
                materialized_edges: OnceLock::new(),
            };
        }
        if Arc::ptr_eq(&self.table, &table) {
            return self.clone();
        }
        let mut compact_edges: Vec<CompactL1Edge> = self
            .edges_iter()
            .map(|(n1, n2)| CompactL1Edge {
                src: table
                    .endpoint_id(n1)
                    .expect("L1 endpoint must exist in shared table")
                    .0,
                dst: table
                    .endpoint_id(n2)
                    .expect("L1 endpoint must exist in shared table")
                    .0,
            })
            .collect();
        compact_edges.sort_unstable();
        compact_edges.dedup();
        Self {
            table,
            compact_edges,
            materialized_edges: OnceLock::new(),
        }
    }

    pub(crate) const fn table(&self) -> &Arc<TopologyEndpointTable> {
        &self.table
    }

    /// Inserts a single directed [`Layer1Edge`].
    pub fn add_edge(&mut self, edge: Layer1Edge) {
        self.materialized_edges = OnceLock::new();
        if let (Some(src), Some(dst)) = (
            self.table.endpoint_id(&edge.node1),
            self.table.endpoint_id(&edge.node2),
        ) {
            let compact = CompactL1Edge {
                src: src.0,
                dst: dst.0,
            };
            if let Err(pos) = self.compact_edges.binary_search(&compact) {
                self.compact_edges.insert(pos, compact);
            }
            return;
        }
        let mut all_edges: Vec<Layer1Edge> = Vec::with_capacity(self.compact_edges.len() + 1);
        all_edges.extend(
            self.edges_iter()
                .map(|(n1, n2)| Layer1Edge::new(n1.clone(), n2.clone())),
        );
        all_edges.push(edge);
        *self = Self::from_edges(all_edges);
    }

    /// Builder-style insertion of a single directed [`Layer1Edge`].
    #[must_use]
    pub fn with_edge(mut self, edge: Layer1Edge) -> Self {
        self.add_edge(edge);
        self
    }

    /// Inserts both directions of a bidirectional physical cable between `a` and `b`.
    pub fn add_bidirectional_edge(&mut self, a: NodeInterface, b: NodeInterface) {
        self.materialized_edges = OnceLock::new();
        if let (Some(src), Some(dst)) = (self.table.endpoint_id(&a), self.table.endpoint_id(&b)) {
            for compact in [
                CompactL1Edge {
                    src: src.0,
                    dst: dst.0,
                },
                CompactL1Edge {
                    src: dst.0,
                    dst: src.0,
                },
            ] {
                if let Err(pos) = self.compact_edges.binary_search(&compact) {
                    self.compact_edges.insert(pos, compact);
                }
            }
            return;
        }
        let mut all_edges: Vec<Layer1Edge> = Vec::with_capacity(self.compact_edges.len() + 2);
        all_edges.extend(
            self.edges_iter()
                .map(|(n1, n2)| Layer1Edge::new(n1.clone(), n2.clone())),
        );
        all_edges.push(Layer1Edge::new(a.clone(), b.clone()));
        all_edges.push(Layer1Edge::new(b, a));
        *self = Self::from_edges(all_edges);
    }

    /// Builder-style insertion of a bidirectional physical cable between `a` and `b`.
    #[must_use]
    pub fn with_bidirectional_edge(mut self, a: NodeInterface, b: NodeInterface) -> Self {
        self.add_bidirectional_edge(a, b);
        self
    }

    /// Zero-allocation iterator over all directed Layer 1 edges in canonical sorted order.
    pub fn edges_iter(&self) -> impl Iterator<Item = (&NodeInterface, &NodeInterface)> {
        self.compact_edges.iter().map(|e| {
            (
                self.table.endpoint(EndpointId(e.src)),
                self.table.endpoint(EndpointId(e.dst)),
            )
        })
    }

    /// Returns the ordered set of Layer 1 edges (lazily materialized on demand).
    pub fn edges(&self) -> &BTreeSet<Layer1Edge> {
        self.materialized_edges.get_or_init(|| {
            self.edges_iter()
                .map(|(n1, n2)| Layer1Edge::new(n1.clone(), n2.clone()))
                .collect()
        })
    }

    /// Returns `true` if there are no Layer 1 edges.
    pub const fn is_empty(&self) -> bool {
        self.compact_edges.is_empty()
    }

    /// Returns the number of directed Layer 1 edges.
    pub const fn len(&self) -> usize {
        self.compact_edges.len()
    }

    /// Returns `true` if the directed edge `(node1, node2)` exists in this topology.
    pub fn contains(&self, node1: &NodeInterface, node2: &NodeInterface) -> bool {
        let (Some(src), Some(dst)) = (self.table.endpoint_id(node1), self.table.endpoint_id(node2))
        else {
            return false;
        };
        self.compact_edges
            .binary_search(&CompactL1Edge {
                src: src.0,
                dst: dst.0,
            })
            .is_ok()
    }

    /// Returns all direct Layer 1 neighbors reachable from `endpoint`.
    pub fn neighbors(&self, endpoint: &NodeInterface) -> Vec<&NodeInterface> {
        let Some(src) = self.table.endpoint_id(endpoint) else {
            return Vec::new();
        };
        let start = self.compact_edges.partition_point(|e| e.src < src.0);
        self.compact_edges[start..]
            .iter()
            .take_while(|e| e.src == src.0)
            .map(|e| self.table.endpoint(EndpointId(e.dst)))
            .collect()
    }

    /// Retains only non-self-loop edges with enabled endpoints, symmetrized with canonical names.
    #[must_use]
    pub fn filter_active(&self, snapshot: &NetworkSnapshot) -> Self {
        let mut active_edges = Vec::with_capacity(self.compact_edges.len());
        for (node1, node2) in self.edges_iter().filter(|(n1, n2)| n1 != n2) {
            if let (Some(ep1), Some(ep2)) = (
                snapshot.resolve_enabled_endpoint(node1),
                snapshot.resolve_enabled_endpoint(node2),
            ) && ep1 != ep2
            {
                active_edges.push(Layer1Edge::new(ep1.clone(), ep2.clone()));
                active_edges.push(Layer1Edge::new(ep2, ep1));
            }
        }
        Self::from_edges(active_edges)
    }

    /// Returns a copy of this Layer 1 topology with all edges touching `a` or `b` removed.
    #[must_use]
    pub fn without_endpoints(&self, a: &NodeInterface, b: &NodeInterface) -> Self {
        let id_a = self.table.endpoint_id(a).map(|id| id.0);
        let id_b = self.table.endpoint_id(b).map(|id| id.0);
        if id_a.is_none() && id_b.is_none() {
            return self.clone();
        }
        let compact_edges = self
            .compact_edges
            .iter()
            .copied()
            .filter(|e| {
                id_a.is_none_or(|id| e.src != id && e.dst != id)
                    && id_b.is_none_or(|id| e.src != id && e.dst != id)
            })
            .collect();
        Self {
            table: Arc::clone(&self.table),
            compact_edges,
            materialized_edges: OnceLock::new(),
        }
    }

    /// Returns a copy of this Layer 1 topology with all edges touching any endpoint in `removed` dropped.
    #[must_use]
    pub(crate) fn without_endpoint_set(&self, removed: &BTreeSet<NodeInterface>) -> Self {
        if removed.is_empty() || self.compact_edges.is_empty() {
            return self.clone();
        }
        let removed_ids: BTreeSet<u32> = removed
            .iter()
            .filter_map(|ep| self.table.endpoint_id(ep).map(|id| id.0))
            .collect();
        if removed_ids.is_empty() {
            return self.clone();
        }
        let compact_edges = self
            .compact_edges
            .iter()
            .copied()
            .filter(|e| !removed_ids.contains(&e.src) && !removed_ids.contains(&e.dst))
            .collect();
        Self {
            table: Arc::clone(&self.table),
            compact_edges,
            materialized_edges: OnceLock::new(),
        }
    }

    /// Returns a new [`Layer1Topology`] containing only edges whose endpoints both belong to `nodes`.
    #[must_use]
    pub fn scoped_to_nodes(&self, nodes: &BTreeSet<String>) -> Self {
        if nodes.is_empty() || self.compact_edges.is_empty() {
            return Self::new();
        }
        Self::from_edges(
            self.edges_iter()
                .filter(|(n1, n2)| nodes.contains(&n1.node) && nodes.contains(&n2.node))
                .map(|(n1, n2)| Layer1Edge::new(n1.clone(), n2.clone())),
        )
    }
}
