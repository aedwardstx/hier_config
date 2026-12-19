//! Layer 2 switching, LAG/Port-Channel aggregation, 802.1Q VLAN intersection,
//! SVI attachment, and broadcast-domain synthesis.

use crate::advanced::{match_vlan_rewrite_pairs, mlag_member_l2_edges, synthesize_mlag_pairs};
use crate::layer1::{Layer1Topology, canonical_interfaces_match, canonicalize_interface_name};
use crate::snapshot::{NetworkSnapshot, NodeInterface, device_vlan_is_active, is_stp_arc_empty};
use crate::stp::StpTopology;
use hier_config_ir::{NeutralInterface, SwitchportMode, VlanSet};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

/// A Layer 2 endpoint consisting of a `(node, interface)` pair and an optional
/// 802.1Q VLAN context (`None` for untagged routed/host interfaces).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Layer2Node {
    /// Device or host name.
    pub node: String,
    /// Canonical interface name (or resolved LAG bundle name).
    pub interface: String,
    /// Optional 802.1Q VLAN ID (`Some(vlan)` for switchports and SVIs, `None` for routed/host ports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
}

impl Layer2Node {
    /// Creates a new [`Layer2Node`].
    pub fn new(node: impl Into<String>, interface: impl Into<String>, vlan: Option<u16>) -> Self {
        Self {
            node: node.into(),
            interface: interface.into(),
            vlan,
        }
    }

    /// Creates a [`Layer2Node`] from a [`NodeInterface`] and optional VLAN ID.
    pub fn from_endpoint(endpoint: &NodeInterface, vlan: Option<u16>) -> Self {
        Self {
            node: endpoint.node.clone(),
            interface: endpoint.interface.clone(),
            vlan,
        }
    }

    /// Returns the underlying [`NodeInterface`] without the VLAN qualifier.
    pub fn node_interface(&self) -> NodeInterface {
        NodeInterface::new(self.node.clone(), self.interface.clone())
    }
}

/// Directed Layer 2 adjacency edge between two [`Layer2Node`] endpoints.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Layer2Edge {
    /// Source Layer 2 endpoint.
    pub node1: Layer2Node,
    /// Destination Layer 2 endpoint.
    pub node2: Layer2Node,
}

impl Layer2Edge {
    /// Creates a new directed [`Layer2Edge`].
    pub const fn new(node1: Layer2Node, node2: Layer2Node) -> Self {
        Self { node1, node2 }
    }
}

/// Summary of a synthesized Layer 2 broadcast domain and its Layer 3 boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadcastDomainBoundary {
    /// Zero-based broadcast-domain index matching [`Layer2Topology::broadcast_domains`].
    pub domain_id: usize,
    /// Primary 802.1Q VLAN ID associated with this broadcast domain, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    /// All Layer 2 endpoints participating in this broadcast domain.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub endpoints: BTreeSet<NodeInterface>,
    /// SVIs and routed interfaces directly terminating this broadcast domain at Layer 3.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub l3_gateways: BTreeSet<NodeInterface>,
    /// Active routed Layer 3 interfaces on devices in this domain that do not
    /// participate in Layer 2 switching (for example, routed WAN uplinks isolating
    /// a site's Layer 2 domains).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub routed_perimeter_interfaces: BTreeSet<NodeInterface>,
}

/// Returns `true` if `iface` is an active L3 boundary interface (enabled, non-LAG, non-switchport,
/// and routed/IP-configured/tunnel).
#[must_use]
pub fn is_l3_boundary_interface(iface: &NeutralInterface) -> bool {
    if !iface.is_enabled() || iface.bundle_id.is_some() || is_switchport_l2(iface) {
        return false;
    }
    matches!(iface.switchport_mode(), Some(SwitchportMode::Routed))
        || !iface.ipv4_addresses().is_empty()
        || !iface.ipv6_addresses().is_empty()
        || iface.tunnel.is_some()
}

/// Compact 16-byte `Copy` representation of a directed Layer 2 adjacency edge
/// referencing interned [`NodeInterface`] endpoint IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CompactL2Edge {
    src: u32,
    src_vlan: Option<u16>,
    dst: u32,
    dst_vlan: Option<u16>,
}

impl CompactL2Edge {
    const fn new(src: u32, src_vlan: Option<u16>, dst: u32, dst_vlan: Option<u16>) -> Self {
        Self {
            src,
            src_vlan,
            dst,
            dst_vlan,
        }
    }

    fn from_l2_edge(interner: &mut EndpointInterner, edge: &Layer2Edge) -> Self {
        Self::new(
            interner.intern(edge.node1.node_interface()),
            edge.node1.vlan,
            interner.intern(edge.node2.node_interface()),
            edge.node2.vlan,
        )
    }
}

fn csr_slice<'a>(offsets: &[u32], data: &'a [u32], idx: usize) -> Option<&'a [u32]> {
    (idx + 1 < offsets.len()).then(|| &data[offsets[idx] as usize..offsets[idx + 1] as usize])
}

/// Compact 8-byte `Copy` representation of a `(endpoint_id, vlan)` union-find node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CompactL2Node(u32, Option<u16>);

/// Temporary endpoint interner used during [`Layer2Topology`] synthesis and
/// deserialization, then finalized into a canonically sorted `Vec<NodeInterface>`.
#[derive(Debug, Default)]
struct EndpointInterner {
    endpoints: Vec<NodeInterface>,
    ids: HashMap<NodeInterface, u32>,
}

impl EndpointInterner {
    fn intern(&mut self, ep: NodeInterface) -> u32 {
        if let Some(&id) = self.ids.get(&ep) {
            return id;
        }
        let id = u32::try_from(self.endpoints.len()).expect("Layer2 endpoint count exceeds u32");
        self.endpoints.push(ep.clone());
        self.ids.insert(ep, id);
        id
    }

    fn intern_ref(&mut self, ep: &NodeInterface) -> u32 {
        if let Some(&id) = self.ids.get(ep) {
            return id;
        }
        self.intern(ep.clone())
    }

    fn get(&self, id: u32) -> &NodeInterface {
        &self.endpoints[id as usize]
    }

    /// Consumes the interner, sorting endpoints in canonical [`NodeInterface`] order
    /// and returning `(sorted_endpoints, old_to_new_id_map)`.
    fn into_sorted(self) -> (Vec<NodeInterface>, Vec<u32>) {
        let mut endpoints = self.endpoints.into_iter().enumerate().collect::<Vec<_>>();
        endpoints.sort_unstable_by(|a, b| a.1.cmp(&b.1));
        let mut remap = vec![0u32; endpoints.len()];
        let sorted = endpoints
            .into_iter()
            .enumerate()
            .map(|(new_idx, (old_idx, ep))| {
                remap[old_idx] = u32::try_from(new_idx).expect("Layer2 endpoint count exceeds u32");
                ep
            })
            .collect();
        (sorted, remap)
    }
}

pub(crate) fn is_switchport_l2(iface: &NeutralInterface) -> bool {
    matches!(
        iface.switchport_mode(),
        Some(SwitchportMode::Access | SwitchportMode::Trunk | SwitchportMode::Dot1qTunnel)
    )
}

/// Synthesized Layer 2 topology with interned endpoints, CSR broadcast domains, and shared STP.
#[derive(Debug, Clone, Default)]
pub struct Layer2Topology {
    /// Canonically sorted, deduplicated table of all `(node, interface)` endpoints.
    endpoints: Vec<NodeInterface>,
    /// Sorted, deduplicated compact directed inter-device L2 edges.
    edges: Vec<CompactL2Edge>,
    /// Sorted `(physical_endpoint_id, logical_endpoint_id)` mappings for L1 links.
    logical_interfaces: Vec<(u32, u32)>,
    /// CSR offsets into `domain_members` (`len == num_domains + 1`, or empty when 0 domains).
    domain_offsets: Vec<u32>,
    /// Flat CSR array of sorted endpoint IDs per broadcast domain.
    domain_members: Vec<u32>,
    /// Primary 802.1Q VLAN ID per broadcast domain (`len == num_domains` or empty).
    broadcast_domain_vlans: Vec<Option<u16>>,
    /// Shared converged per-VLAN Spanning Tree Protocol topology.
    stp: Arc<StpTopology>,
    /// CSR offsets into `endpoint_domain_ids` (`len == endpoints.len() + 1`, or empty).
    endpoint_domain_offsets: Vec<u32>,
    /// Flat CSR array of sorted broadcast-domain IDs per endpoint ID.
    endpoint_domain_ids: Vec<u32>,
}

/// Wire-compatible serde representation of [`Layer2Topology`].
#[derive(Serialize, Deserialize)]
struct Layer2TopologySerde {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    edges: BTreeSet<Layer2Edge>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    logical_interfaces: BTreeMap<String, BTreeMap<String, NodeInterface>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    broadcast_domains: Vec<BTreeSet<NodeInterface>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    broadcast_domain_vlans: Vec<Option<u16>>,
    #[serde(default, skip_serializing_if = "is_stp_arc_empty")]
    stp: Arc<StpTopology>,
}

impl Serialize for Layer2Topology {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut logical_interfaces: BTreeMap<String, BTreeMap<String, NodeInterface>> =
            BTreeMap::new();
        for &(phys_id, log_id) in &self.logical_interfaces {
            let phys = &self.endpoints[phys_id as usize];
            let logical = &self.endpoints[log_id as usize];
            logical_interfaces
                .entry(phys.node.clone())
                .or_default()
                .insert(phys.interface.clone(), logical.clone());
        }

        let wire = Layer2TopologySerde {
            edges: self.edges(),
            logical_interfaces,
            broadcast_domains: self.broadcast_domains(),
            broadcast_domain_vlans: self.broadcast_domain_vlans.clone(),
            stp: Arc::clone(&self.stp),
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Layer2Topology {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire = Layer2TopologySerde::deserialize(deserializer)?;
        let mut interner = EndpointInterner::default();
        let raw_edges = wire
            .edges
            .iter()
            .map(|e| CompactL2Edge::from_l2_edge(&mut interner, e))
            .collect();
        let raw_logical: Vec<_> = wire
            .logical_interfaces
            .into_iter()
            .flat_map(|(node, ifaces)| {
                ifaces.into_iter().map(move |(iface, logical_ep)| {
                    (NodeInterface::new(node.clone(), iface), logical_ep)
                })
            })
            .map(|(phys, log)| (interner.intern(phys), interner.intern(log)))
            .collect();
        let raw_domains: Vec<Vec<u32>> = wire
            .broadcast_domains
            .into_iter()
            .map(|dom| dom.into_iter().map(|ep| interner.intern(ep)).collect())
            .collect();
        let (endpoints, remap) = interner.into_sorted();
        let (domain_offsets, domain_members) =
            pack_domains_csr(raw_domains.into_iter().map(|mut m| {
                for id in &mut m {
                    *id = remap[*id as usize];
                }
                m.sort_unstable();
                m.dedup();
                m
            }));
        Ok(build_layer2_from_parts(
            endpoints,
            &remap,
            raw_edges,
            raw_logical,
            domain_offsets,
            domain_members,
            wire.broadcast_domain_vlans,
            wire.stp,
        ))
    }
}

impl PartialEq for Layer2Topology {
    fn eq(&self, other: &Self) -> bool {
        if self.stp != other.stp
            || self.edges.len() != other.edges.len()
            || self.broadcast_domain_count() != other.broadcast_domain_count()
            || self.logical_interfaces.len() != other.logical_interfaces.len()
        {
            return false;
        }
        if self.endpoints == other.endpoints {
            return self.edges == other.edges
                && self.logical_interfaces == other.logical_interfaces
                && self.domain_offsets == other.domain_offsets
                && self.domain_members == other.domain_members;
        }
        self.edges_iter().eq(other.edges_iter())
            && self
                .logical_interfaces
                .iter()
                .zip(&other.logical_interfaces)
                .all(|(&(p1, l1), &(p2, l2))| {
                    self.endpoints[p1 as usize] == other.endpoints[p2 as usize]
                        && self.endpoints[l1 as usize] == other.endpoints[l2 as usize]
                })
            && (0..self.broadcast_domain_count()).all(|id| {
                self.broadcast_domain_endpoints(id)
                    .eq(other.broadcast_domain_endpoints(id))
            })
    }
}

impl Eq for Layer2Topology {}

impl Layer2Topology {
    /// Creates an empty [`Layer2Topology`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Synthesizes the Layer 2 topology for `snapshot` given an optional active [`Layer1Topology`].
    pub fn synthesize(snapshot: &NetworkSnapshot, active_l1: Option<&Layer1Topology>) -> Self {
        let mut interner = EndpointInterner::default();
        let mut logical_interfaces_raw: HashMap<u32, u32> = HashMap::new();
        let mut uf = UnionFind::default();

        // 1. Register intra-device VLAN domains (switchports + SVIs) for every device.
        register_intra_device_vlans(snapshot, &mut interner, &mut uf);

        let mut raw_edges = Vec::new();
        if let Some(l1) = active_l1 {
            let mut seen_logical_pairs: HashSet<(u32, u32)> = HashSet::new();
            for l1_edge in l1.edges() {
                let (Some(ep1), Some(ep2)) = (
                    resolve_logical_interface(snapshot, &l1_edge.node1),
                    resolve_logical_interface(snapshot, &l1_edge.node2),
                ) else {
                    continue;
                };
                if ep1 == ep2 {
                    continue;
                }
                let (phys1, phys2) = (
                    interner.intern_ref(&l1_edge.node1),
                    interner.intern_ref(&l1_edge.node2),
                );
                let (log1, log2) = (interner.intern(ep1), interner.intern(ep2));
                logical_interfaces_raw.insert(phys1, log1);
                logical_interfaces_raw.insert(phys2, log2);
                let pair = (log1.min(log2), log1.max(log2));
                if seen_logical_pairs.insert(pair) {
                    connect_logical_link(
                        snapshot,
                        interner.get(pair.0),
                        pair.0,
                        interner.get(pair.1),
                        pair.1,
                        &mut raw_edges,
                    );
                }
            }
        }
        if interner.endpoints.is_empty()
            && raw_edges.is_empty()
            && snapshot
                .devices()
                .values()
                .all(|d| d.neutral.mlag().is_none() && d.neutral.stp().is_none())
        {
            return Self::default();
        }
        raw_edges.sort_unstable();
        raw_edges.dedup();

        // 2b. Per-VLAN STP election and pruning of blocked alternate ports.
        let stp = Arc::new(synthesize_stp_from_compact(snapshot, &interner, &raw_edges));
        let mut active_edges = Vec::with_capacity(raw_edges.len());
        for edge in raw_edges {
            if edge
                .src_vlan
                .is_some_and(|v| stp.is_port_blocked(v, interner.get(edge.src)))
                || edge
                    .dst_vlan
                    .is_some_and(|v| stp.is_port_blocked(v, interner.get(edge.dst)))
            {
                continue;
            }
            uf.union_edge(edge);
            active_edges.push(edge);
        }

        // 3. Merge multi-chassis LAGs (MLAG / vPC) across peer-link domains.
        if snapshot
            .devices()
            .values()
            .any(|d| d.neutral.mlag().is_some())
        {
            let mlag_pairs = synthesize_mlag_pairs(snapshot, active_l1);
            for mlag_edge in mlag_member_l2_edges(snapshot, &mlag_pairs) {
                let compact = CompactL2Edge::from_l2_edge(&mut interner, &mlag_edge);
                uf.union_edge(compact);
                active_edges.push(compact);
            }
        }

        let (endpoints, remap) = interner.into_sorted();
        let (domain_offsets, domain_members, broadcast_domain_vlans) =
            uf.into_csr_broadcast_domains_with_vlans(&remap);
        build_layer2_from_parts(
            endpoints,
            &remap,
            active_edges,
            logical_interfaces_raw,
            domain_offsets,
            domain_members,
            broadcast_domain_vlans,
            stp,
        )
    }

    fn endpoint_id(&self, ep: &NodeInterface) -> Option<u32> {
        self.endpoints
            .binary_search(ep)
            .ok()
            .and_then(|idx| u32::try_from(idx).ok())
    }

    fn endpoint_id_parts(&self, node: &str, interface: &str) -> Option<u32> {
        self.endpoints
            .binary_search_by(|e| {
                e.node
                    .as_str()
                    .cmp(node)
                    .then_with(|| e.interface.as_str().cmp(interface))
            })
            .ok()
            .and_then(|idx| u32::try_from(idx).ok())
    }

    fn endpoint_domain_slice(&self, ep_id: u32) -> &[u32] {
        csr_slice(
            &self.endpoint_domain_offsets,
            &self.endpoint_domain_ids,
            ep_id as usize,
        )
        .unwrap_or(&[])
    }

    fn broadcast_domain_member_ids(&self, domain_id: usize) -> Option<&[u32]> {
        csr_slice(&self.domain_offsets, &self.domain_members, domain_id)
    }

    /// Returns the number of unique interned `(node, interface)` endpoints.
    #[must_use]
    pub const fn endpoint_count(&self) -> usize {
        self.endpoints.len()
    }

    /// Lazily iterates over all directed inter-device Layer 2 edges in canonical order
    /// without eagerly allocating a [`BTreeSet`] of [`Layer2Edge`] structs.
    pub fn edges_iter(&self) -> impl ExactSizeIterator<Item = Layer2Edge> + '_ {
        self.edges.iter().map(|edge| {
            Layer2Edge::new(
                Layer2Node::from_endpoint(&self.endpoints[edge.src as usize], edge.src_vlan),
                Layer2Node::from_endpoint(&self.endpoints[edge.dst as usize], edge.dst_vlan),
            )
        })
    }

    /// Materializes and returns all directed inter-device Layer 2 edges as a [`BTreeSet`].
    #[must_use]
    pub fn edges(&self) -> BTreeSet<Layer2Edge> {
        self.edges_iter().collect()
    }

    /// Returns `true` if there are no inter-device Layer 2 edges.
    pub const fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }

    /// Returns the number of directed inter-device Layer 2 edges.
    pub const fn len(&self) -> usize {
        self.edges.len()
    }

    /// Resolves a physical [`NodeInterface`] to its logical interface (its
    /// parent LAG/Port-Channel bundle if aggregated, or itself otherwise).
    pub fn logical_interface(&self, physical: &NodeInterface) -> Option<&NodeInterface> {
        let phys_id = self.endpoint_id(physical)?;
        let idx = self
            .logical_interfaces
            .binary_search_by_key(&phys_id, |&(p, _)| p)
            .ok()?;
        let logical_id = self.logical_interfaces[idx].1;
        self.endpoints.get(logical_id as usize)
    }

    /// Returns the number of synthesized Layer 2 broadcast domains.
    #[must_use]
    pub const fn broadcast_domain_count(&self) -> usize {
        self.domain_offsets.len().saturating_sub(1)
    }

    /// Iterates over the participating [`NodeInterface`] endpoints in broadcast
    /// domain `domain_id` in canonical order without allocating a [`BTreeSet`].
    pub fn broadcast_domain_endpoints(
        &self,
        domain_id: usize,
    ) -> impl ExactSizeIterator<Item = &NodeInterface> + '_ {
        let members = self.broadcast_domain_member_ids(domain_id).unwrap_or(&[]);
        members.iter().map(|&id| &self.endpoints[id as usize])
    }

    /// Materializes and returns all synthesized L2 broadcast domains.
    #[must_use]
    pub fn broadcast_domains(&self) -> Vec<BTreeSet<NodeInterface>> {
        (0..self.broadcast_domain_count())
            .map(|domain_id| {
                self.broadcast_domain_endpoints(domain_id)
                    .cloned()
                    .collect()
            })
            .collect()
    }

    /// Returns the primary 802.1Q VLAN ID associated with broadcast domain `domain_id`, if any.
    #[must_use]
    pub fn broadcast_domain_vlan(&self, domain_id: usize) -> Option<u16> {
        if let Some(&vlan) = self.broadcast_domain_vlans.get(domain_id) {
            return vlan;
        }
        self.broadcast_domain_member_ids(domain_id).and_then(|ids| {
            ids.iter()
                .filter_map(|&id| parse_svi_vlan(&self.endpoints[id as usize].interface))
                .min()
        })
    }

    /// Returns the primary Layer 2 broadcast-domain ID for `ep`, if any.
    #[must_use]
    pub fn broadcast_domain_id(&self, ep: &NodeInterface) -> Option<u32> {
        let ep_id = self.endpoint_id(ep)?;
        self.endpoint_domain_slice(ep_id).first().copied()
    }

    pub(crate) fn for_each_broadcast_domain_id_parts(
        &self,
        node: &str,
        interface: &str,
        mut f: impl FnMut(u32),
    ) {
        let Some(ep_id) = self.endpoint_id_parts(node, interface) else {
            return;
        };
        for &dom_id in self.endpoint_domain_slice(ep_id) {
            f(dom_id);
        }
    }

    /// Returns `true` if `a` and `b` share at least one Layer 2 broadcast domain.
    #[must_use]
    pub fn in_same_broadcast_domain(&self, a: &NodeInterface, b: &NodeInterface) -> bool {
        let (Some(id_a), Some(id_b)) = (self.endpoint_id(a), self.endpoint_id(b)) else {
            return false;
        };
        let da = self.endpoint_domain_slice(id_a);
        let db = self.endpoint_domain_slice(id_b);
        if da.is_empty() || db.is_empty() {
            return false;
        }
        if da.len() == 1 && db.len() == 1 {
            return da[0] == db[0];
        }
        sorted_slices_intersect(da, db)
    }

    /// Returns the converged per-VLAN Spanning Tree Protocol topology.
    #[must_use]
    pub fn stp(&self) -> &StpTopology {
        &self.stp
    }

    /// Returns a shared `Arc` handle to the converged per-VLAN Spanning Tree
    /// Protocol topology without cloning its contents.
    #[must_use]
    pub fn stp_arc(&self) -> Arc<StpTopology> {
        Arc::clone(&self.stp)
    }

    /// Computes explicit Layer 3 boundary metadata for every synthesized broadcast domain.
    #[must_use]
    pub fn broadcast_domain_boundaries(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> Vec<BroadcastDomainBoundary> {
        (0..self.broadcast_domain_count())
            .map(|domain_id| {
                let endpoints: BTreeSet<_> = self
                    .broadcast_domain_endpoints(domain_id)
                    .cloned()
                    .collect();
                BroadcastDomainBoundary {
                    domain_id,
                    vlan: self.broadcast_domain_vlan(domain_id),
                    l3_gateways: collect_domain_l3_gateways(snapshot, &endpoints),
                    routed_perimeter_interfaces: collect_domain_routed_perimeter(
                        snapshot, &endpoints,
                    ),
                    endpoints,
                }
            })
            .collect()
    }
}

fn synthesize_stp_from_compact(
    snapshot: &NetworkSnapshot,
    interner: &EndpointInterner,
    raw_edges: &[CompactL2Edge],
) -> StpTopology {
    let stp_pairs: Vec<_> = raw_edges
        .iter()
        .filter_map(|edge| {
            let vlan = edge.src_vlan?;
            if edge.src >= edge.dst || edge.dst_vlan != Some(vlan) {
                return None;
            }
            let (ep1, ep2) = (interner.get(edge.src), interner.get(edge.dst));
            (ep1.node != ep2.node).then_some((ep1, ep2, vlan))
        })
        .collect();
    if stp_pairs.is_empty() {
        StpTopology::new()
    } else {
        StpTopology::synthesize_from_pairs(snapshot, &stp_pairs)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_layer2_from_parts(
    endpoints: Vec<NodeInterface>,
    remap: &[u32],
    mut edges: Vec<CompactL2Edge>,
    logical_raw: impl IntoIterator<Item = (u32, u32)>,
    domain_offsets: Vec<u32>,
    domain_members: Vec<u32>,
    broadcast_domain_vlans: Vec<Option<u16>>,
    stp: Arc<StpTopology>,
) -> Layer2Topology {
    for edge in &mut edges {
        edge.src = remap[edge.src as usize];
        edge.dst = remap[edge.dst as usize];
    }
    edges.sort_unstable();
    edges.dedup();
    edges.shrink_to_fit();

    let mut logical_interfaces: Vec<(u32, u32)> = logical_raw
        .into_iter()
        .map(|(phys, log)| (remap[phys as usize], remap[log as usize]))
        .collect();
    logical_interfaces.sort_unstable_by_key(|&(phys, _)| phys);
    logical_interfaces.shrink_to_fit();

    let (endpoint_domain_offsets, endpoint_domain_ids) =
        build_endpoint_domain_csr(endpoints.len(), &domain_offsets, &domain_members);

    Layer2Topology {
        endpoints,
        edges,
        logical_interfaces,
        domain_offsets,
        domain_members,
        broadcast_domain_vlans,
        stp,
        endpoint_domain_offsets,
        endpoint_domain_ids,
    }
}

fn is_effective_l3_interface(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    iface: &NeutralInterface,
) -> bool {
    if !is_l3_boundary_interface(iface) {
        return false;
    }
    let has_ip = !iface.ipv4_addresses().is_empty() || !iface.ipv6_addresses().is_empty();
    has_ip || dot1q_subinterface_vlans(snapshot, device_name, &iface.name).is_empty()
}

fn collect_domain_l3_gateways(
    snapshot: &NetworkSnapshot,
    endpoints: &BTreeSet<NodeInterface>,
) -> BTreeSet<NodeInterface> {
    endpoints
        .iter()
        .filter(|ep| {
            snapshot
                .interface(ep)
                .is_some_and(|iface| is_effective_l3_interface(snapshot, &ep.node, iface))
        })
        .cloned()
        .collect()
}

fn collect_domain_routed_perimeter(
    snapshot: &NetworkSnapshot,
    endpoints: &BTreeSet<NodeInterface>,
) -> BTreeSet<NodeInterface> {
    let domain_devices: BTreeSet<&str> = endpoints.iter().map(|ep| ep.node.as_str()).collect();
    domain_devices
        .into_iter()
        .filter_map(|dev| Some((dev, snapshot.device(dev)?)))
        .flat_map(|(dev, d)| {
            d.neutral.interfaces.values().filter_map(move |iface| {
                (parse_svi_vlan(&iface.name).is_none()
                    && is_effective_l3_interface(snapshot, dev, iface))
                .then(|| NodeInterface::new(dev, iface.name.as_str()))
                .filter(|ep| !endpoints.contains(ep))
            })
        })
        .collect()
}

fn pack_domains_csr(domains: impl IntoIterator<Item = Vec<u32>>) -> (Vec<u32>, Vec<u32>) {
    let mut iter = domains.into_iter().peekable();
    if iter.peek().is_none() {
        return (Vec::new(), Vec::new());
    }
    let (mut offsets, mut members) = (vec![0u32], Vec::new());
    for dom in iter {
        members.extend_from_slice(&dom);
        offsets.push(u32::try_from(members.len()).expect("Layer2 domain member count exceeds u32"));
    }
    offsets.shrink_to_fit();
    members.shrink_to_fit();
    (offsets, members)
}

fn build_endpoint_domain_csr(
    endpoint_count: usize,
    domain_offsets: &[u32],
    domain_members: &[u32],
) -> (Vec<u32>, Vec<u32>) {
    let num_domains = domain_offsets.len().saturating_sub(1);
    if endpoint_count == 0 || num_domains == 0 || domain_members.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut counts = vec![0u32; endpoint_count];
    for &ep_id in domain_members {
        counts[ep_id as usize] += 1;
    }
    let mut offsets = Vec::with_capacity(endpoint_count + 1);
    let mut running = 0u32;
    offsets.push(0);
    for count in counts {
        running += count;
        offsets.push(running);
    }
    let mut domain_ids = vec![0u32; running as usize];
    let mut cursor = offsets[..endpoint_count].to_vec();
    for (dom_idx, win) in domain_offsets.windows(2).enumerate() {
        let Ok(dom_id) = u32::try_from(dom_idx) else {
            continue;
        };
        for &ep_id in &domain_members[win[0] as usize..win[1] as usize] {
            domain_ids[cursor[ep_id as usize] as usize] = dom_id;
            cursor[ep_id as usize] += 1;
        }
    }
    (offsets, domain_ids)
}

fn sorted_slices_intersect(a: &[u32], b: &[u32]) -> bool {
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => return true,
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    false
}

/// Effective switchport mode and VLAN settings for an interface, inheriting
/// from its parent Port-Channel / LAG bundle when the interface is a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveSwitchportSettings {
    /// Effective switchport mode (`Access`, `Trunk`, `Routed`, or `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switchport_mode: Option<SwitchportMode>,
    /// Effective access VLAN when in access mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_vlan: Option<u16>,
    /// Effective native VLAN when in trunk mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_vlan: Option<u16>,
    /// Effective allowed VLANs when in trunk mode.
    #[serde(default, skip_serializing_if = "VlanSet::is_empty")]
    pub allowed_vlans: VlanSet,
    /// Resolved parent Port-Channel / LAG name when settings were inherited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited_from: Option<String>,
}

fn resolve_bundle_switchport<'a>(
    snapshot: &'a NetworkSnapshot,
    node: &str,
    iface: &NeutralInterface,
    require_enabled: bool,
) -> Option<(&'a str, &'a NeutralInterface)> {
    let bundle_name = iface.bundle_id()?;
    let bundle_ep = NodeInterface::new(node, bundle_name);
    snapshot
        .resolve_interface(&bundle_ep)
        .filter(|(_, parent)| {
            (!require_enabled || parent.is_enabled()) && parent.switchport_mode().is_some()
        })
}

/// Computes effective switchport mode and VLAN settings for `endpoint`,
/// inheriting from its parent Port-Channel when `endpoint` is a bundle member.
#[must_use]
pub fn effective_switchport_settings(
    snapshot: &NetworkSnapshot,
    endpoint: &NodeInterface,
) -> Option<EffectiveSwitchportSettings> {
    let (_, iface) = snapshot.resolve_interface(endpoint)?;
    let (src, inherited_from) = resolve_bundle_switchport(snapshot, &endpoint.node, iface, false)
        .map_or((iface, None), |(name, parent)| {
            (parent, Some(name.to_string()))
        });
    Some(EffectiveSwitchportSettings {
        switchport_mode: src.switchport_mode(),
        access_vlan: src.access_vlan(),
        native_vlan: src.native_vlan(),
        allowed_vlans: src.allowed_vlans().cloned().unwrap_or_default(),
        inherited_from,
    })
}

fn switchport_carries_vlan(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    iface: &NeutralInterface,
    vlan_id: u16,
) -> bool {
    match interface_framing(snapshot, device_name, iface) {
        Some(PortFraming::Access { vlan }) => vlan == vlan_id,
        Some(PortFraming::Trunk {
            native_vlan,
            tagged_vlans,
        }) => native_vlan == Some(vlan_id) || tagged_vlans.contains(&vlan_id),
        Some(PortFraming::Untagged) | None => false,
    }
}

/// Computes SVI operational status for standard (`1..=1005`) and extended (`1006..=4094`) VLANs.
#[must_use]
pub fn is_svi_operationally_up(
    snapshot: &NetworkSnapshot,
    layer2: Option<&Layer2Topology>,
    endpoint: &NodeInterface,
) -> bool {
    let Some((_, iface)) = snapshot
        .resolve_interface(endpoint)
        .filter(|(_, i)| i.is_enabled())
    else {
        return false;
    };
    let Some(vlan_id) =
        parse_svi_vlan(&iface.name).filter(|&v| snapshot.is_vlan_active(&endpoint.node, v))
    else {
        return false;
    };
    let Some(device) = snapshot.device(&endpoint.node) else {
        return false;
    };
    device.neutral.interfaces.values().any(|port| {
        port.is_enabled()
            && port.bundle_id.is_none()
            && parse_svi_vlan(&port.name).is_none()
            && switchport_carries_vlan(snapshot, &endpoint.node, port, vlan_id)
            && layer2
                .and_then(|l2| {
                    l2.stp().port_state(
                        vlan_id,
                        &NodeInterface::new(endpoint.node.clone(), port.name.clone()),
                    )
                })
                .is_none_or(|st| st.role.is_forwarding())
    })
}

/// Parses an SVI VLAN ID from canonical vendor SVI interface names such as
/// `Vlan10`, `vlan100`, `vlan.10`, or `irb.20`.
pub fn parse_svi_vlan(interface_name: &str) -> Option<u16> {
    let s = interface_name.trim();
    let digits = ["vlan.", "vlan", "irb."].into_iter().find_map(|pfx| {
        (s.len() > pfx.len() && s[..pfx.len()].eq_ignore_ascii_case(pfx)).then(|| &s[pfx.len()..])
    })?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits
        .parse::<u16>()
        .ok()
        .filter(|v| (1..=4094).contains(v))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PortFraming {
    Untagged,
    Access {
        vlan: u16,
    },
    Trunk {
        native_vlan: Option<u16>,
        tagged_vlans: BTreeSet<u16>,
    },
}

fn resolve_logical_interface(
    snapshot: &NetworkSnapshot,
    physical: &NodeInterface,
) -> Option<NodeInterface> {
    let Some((mut cur_name, mut cur_iface)) = snapshot.resolve_interface(physical) else {
        return snapshot.resolve_enabled_endpoint(physical);
    };
    if !cur_iface.is_enabled() {
        return None;
    }
    for _ in 0..4 {
        let Some(bundle_name) = cur_iface.bundle_id() else {
            break;
        };
        let (resolved_name, bundle_iface) = snapshot.resolve_interface(&NodeInterface::new(
            physical.node.clone(),
            bundle_name.to_string(),
        ))?;
        if !bundle_iface.is_enabled() {
            return None;
        }
        cur_name = resolved_name;
        cur_iface = bundle_iface;
    }
    Some(NodeInterface::new(
        physical.node.clone(),
        cur_name.to_string(),
    ))
}

fn port_framing(snapshot: &NetworkSnapshot, endpoint: &NodeInterface) -> Option<PortFraming> {
    let Some(iface) = snapshot.interface(endpoint) else {
        let tagged_vlans = dot1q_subinterface_vlans(snapshot, &endpoint.node, &endpoint.interface);
        if !tagged_vlans.is_empty() {
            return Some(PortFraming::Trunk {
                native_vlan: None,
                tagged_vlans,
            });
        }
        return snapshot
            .is_interface_enabled(endpoint)
            .then_some(PortFraming::Untagged);
    };
    if !iface.is_enabled() {
        return None;
    }
    let effective = resolve_bundle_switchport(snapshot, &endpoint.node, iface, true)
        .map_or(iface, |(_, parent)| parent);
    interface_framing(snapshot, &endpoint.node, effective)
}

pub(crate) fn split_numeric_subinterface(name: &str) -> Option<(&str, &str)> {
    if parse_svi_vlan(name).is_some() {
        return None;
    }
    let (parent, unit) = name.rsplit_once('.')?;
    (!parent.is_empty() && !unit.is_empty() && unit.bytes().all(|b| b.is_ascii_digit()))
        .then_some((parent, unit))
}

fn parse_dot1q_subinterface(iface: &NeutralInterface) -> Option<(&str, u16)> {
    if !matches!(iface.switchport_mode(), None | Some(SwitchportMode::Routed)) {
        return None;
    }
    let vlan = iface.native_vlan()?;
    let (parent, _) = split_numeric_subinterface(&iface.name)?;
    Some((parent, vlan))
}

fn dot1q_subinterface_vlans(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    parent_name: &str,
) -> BTreeSet<u16> {
    let Some(device) = snapshot.device(device_name) else {
        return BTreeSet::new();
    };
    let mut parent_canon: Option<String> = None;
    device
        .neutral
        .interfaces
        .values()
        .filter(|c| c.is_enabled() && c.bundle_id.is_none() && c.native_vlan().is_some())
        .filter_map(|c| {
            let (parent, vlan) = parse_dot1q_subinterface(c)?;
            let matches = parent.eq_ignore_ascii_case(parent_name) || {
                let pc =
                    parent_canon.get_or_insert_with(|| canonicalize_interface_name(parent_name));
                canonical_interfaces_match(&canonicalize_interface_name(parent), pc)
            };
            (matches
                && device
                    .neutral
                    .vlans()
                    .and_then(|vs| vs.get(&vlan))
                    .is_none_or(hier_config_ir::NeutralVlan::is_active))
            .then_some(vlan)
        })
        .collect()
}

pub(crate) fn active_trunk_vlans(
    device: Option<&hier_config_ir::NeutralDeviceConfig>,
    explicit_vlans: bool,
    allowed: Option<&VlanSet>,
    exclude_vlan: Option<u16>,
) -> BTreeSet<u16> {
    if let Some(allowed) = allowed {
        allowed
            .iter()
            .filter(|&v| {
                Some(v) != exclude_vlan
                    && device.is_none_or(|d| device_vlan_is_active(d, explicit_vlans, v))
            })
            .collect()
    } else {
        device
            .and_then(|dev| dev.neutral.vlans())
            .map_or_default(|vlans| {
                vlans
                    .values()
                    .filter(|v| v.is_active() && Some(v.id) != exclude_vlan)
                    .map(|v| v.id)
                    .collect()
            })
    }
}

pub(crate) fn resolve_trunk_framing(
    device: Option<&hier_config_ir::NeutralDeviceConfig>,
    explicit_vlans: bool,
    iface: &NeutralInterface,
) -> (Option<u16>, BTreeSet<u16>) {
    let raw_native = iface.native_vlan().unwrap_or(1);
    let allowed = iface.allowed_vlans();
    let native_vlan = if allowed.is_none_or(|a| a.contains(&raw_native)) {
        device
            .is_none_or(|d| device_vlan_is_active(d, explicit_vlans, raw_native))
            .then_some(raw_native)
    } else {
        None
    };
    let tagged_vlans = active_trunk_vlans(device, explicit_vlans, allowed, native_vlan);
    (native_vlan, tagged_vlans)
}

fn interface_framing(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    iface: &NeutralInterface,
) -> Option<PortFraming> {
    let device = snapshot.device(device_name);
    let explicit_vlans =
        device.is_some_and(|d| snapshot.device_requires_explicit_vlan_definition(device_name, d));
    interface_framing_with_device(snapshot, device_name, device, explicit_vlans, iface)
}

fn interface_framing_with_device(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    device: Option<&hier_config_ir::NeutralDeviceConfig>,
    explicit_vlans: bool,
    iface: &NeutralInterface,
) -> Option<PortFraming> {
    match iface.switchport_mode() {
        None | Some(SwitchportMode::Routed) => {
            let tagged_vlans = dot1q_subinterface_vlans(snapshot, device_name, &iface.name);
            if !tagged_vlans.is_empty() {
                return Some(PortFraming::Trunk {
                    native_vlan: None,
                    tagged_vlans,
                });
            }
            Some(PortFraming::Untagged)
        }
        Some(SwitchportMode::Access | SwitchportMode::Dot1qTunnel) => {
            let vlan = iface.access_vlan().unwrap_or(1);
            let active = device.is_none_or(|d| device_vlan_is_active(d, explicit_vlans, vlan));
            active.then_some(PortFraming::Access { vlan })
        }
        Some(SwitchportMode::Trunk) => {
            let (native_vlan, tagged_vlans) = resolve_trunk_framing(device, explicit_vlans, iface);
            Some(PortFraming::Trunk {
                native_vlan,
                tagged_vlans,
            })
        }
    }
}

struct IntraDeviceRegistrar<'a> {
    snapshot: &'a NetworkSnapshot,
    interner: &'a mut EndpointInterner,
    uf: &'a mut UnionFind,
}

impl IntraDeviceRegistrar<'_> {
    fn register_dot1q_subinterface(
        &mut self,
        device_name: &str,
        iface: &NeutralInterface,
        parent: &str,
        sub_vlan: u16,
    ) {
        if self
            .snapshot
            .is_vlan_explicitly_inactive(device_name, sub_vlan)
        {
            return;
        }
        // Routed dot1q subinterfaces terminate a single parent trunk's VLAN at L3
        // and must never bridge into the device's L2 switchport VLAN table.
        let sub_ep = self
            .interner
            .intern(NodeInterface::new(device_name, iface.name.as_str()));
        let sub_node = CompactL2Node(sub_ep, Some(sub_vlan));
        self.uf.ensure(sub_node);
        let bind_parent = match self
            .snapshot
            .resolve_interface(&NodeInterface::new(device_name, parent))
        {
            Some((name, p_iface)) => {
                (p_iface.is_enabled() && p_iface.bundle_id.is_none()).then_some(name)
            }
            None => Some(parent),
        };
        if let Some(parent_name) = bind_parent {
            let parent_ep = self
                .interner
                .intern(NodeInterface::new(device_name, parent_name));
            self.uf
                .union(sub_node, CompactL2Node(parent_ep, Some(sub_vlan)));
        }
    }

    fn register_vlan_member(
        &mut self,
        ep: u32,
        vlan: u16,
        vlan_members: &mut BTreeMap<u16, Vec<CompactL2Node>>,
    ) {
        let node = CompactL2Node(ep, Some(vlan));
        self.uf.ensure(node);
        vlan_members.entry(vlan).or_default().push(node);
    }

    fn register_switchport_vlans(
        &mut self,
        device_name: &str,
        device: &hier_config_ir::NeutralDeviceConfig,
        explicit_vlans: bool,
        iface: &NeutralInterface,
        vlan_members: &mut BTreeMap<u16, Vec<CompactL2Node>>,
    ) {
        let framing = interface_framing_with_device(
            self.snapshot,
            device_name,
            Some(device),
            explicit_vlans,
            iface,
        );
        let vlans: Vec<u16> = match framing {
            Some(PortFraming::Access { vlan }) => vec![vlan],
            Some(PortFraming::Trunk {
                native_vlan,
                tagged_vlans,
            }) => native_vlan.into_iter().chain(tagged_vlans).collect(),
            Some(PortFraming::Untagged) | None => return,
        };
        if vlans.is_empty() {
            return;
        }
        let ep = self
            .interner
            .intern(NodeInterface::new(device_name, iface.name.as_str()));
        for vlan in vlans {
            self.register_vlan_member(ep, vlan, vlan_members);
        }
    }
}

fn register_intra_device_vlans(
    snapshot: &NetworkSnapshot,
    interner: &mut EndpointInterner,
    uf: &mut UnionFind,
) {
    let mut reg = IntraDeviceRegistrar {
        snapshot,
        interner,
        uf,
    };
    for (device_name, device) in snapshot.devices() {
        let mut vlan_members: BTreeMap<u16, Vec<CompactL2Node>> = BTreeMap::new();
        let explicit_vlans = snapshot.device_requires_explicit_vlan_definition(device_name, device);

        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled() || iface.bundle_id.is_some() {
                continue;
            }
            if let Some(svi_vlan) = parse_svi_vlan(&iface.name) {
                if device_vlan_is_active(device, explicit_vlans, svi_vlan) {
                    let ep = reg
                        .interner
                        .intern(NodeInterface::new(device_name, iface.name.as_str()));
                    reg.register_vlan_member(ep, svi_vlan, &mut vlan_members);
                }
            } else if let Some((parent, sub_vlan)) = parse_dot1q_subinterface(iface) {
                reg.register_dot1q_subinterface(device_name, iface, parent, sub_vlan);
            } else if is_switchport_l2(iface) {
                reg.register_switchport_vlans(
                    device_name,
                    device,
                    explicit_vlans,
                    iface,
                    &mut vlan_members,
                );
            }
        }

        for members in vlan_members.values() {
            if let Some((&first, rest)) = members.split_first() {
                for &other in rest {
                    reg.uf.union(first, other);
                }
            }
        }
    }
}

fn connect_logical_link(
    snapshot: &NetworkSnapshot,
    ep1: &NodeInterface,
    ep1_id: u32,
    ep2: &NodeInterface,
    ep2_id: u32,
    edges: &mut Vec<CompactL2Edge>,
) {
    let (Some(f1), Some(f2)) = (port_framing(snapshot, ep1), port_framing(snapshot, ep2)) else {
        return;
    };
    let mut add_pair = |v1: Option<u16>, v2: Option<u16>| {
        edges.push(CompactL2Edge::new(ep1_id, v1, ep2_id, v2));
        edges.push(CompactL2Edge::new(ep2_id, v2, ep1_id, v1));
    };
    if [ep1, ep2].into_iter().any(|ep| {
        snapshot
            .interface(ep)
            .is_some_and(|i| i.vlan_rewrite().is_some())
    }) {
        for (v1, v2) in match_vlan_rewrite_pairs(snapshot, ep1, ep2) {
            add_pair(v1, v2);
        }
        return;
    }
    if let (
        PortFraming::Trunk {
            native_vlan: nv1,
            tagged_vlans: t1,
        },
        PortFraming::Trunk {
            native_vlan: nv2,
            tagged_vlans: t2,
        },
    ) = (&f1, &f2)
    {
        if let (Some(n1), Some(n2)) = (nv1, nv2)
            && n1 == n2
        {
            add_pair(Some(*n1), Some(*n2));
        }
        for &vlan in t1.intersection(t2) {
            add_pair(Some(vlan), Some(vlan));
        }
    } else {
        let untagged = |f: &PortFraming| match *f {
            PortFraming::Untagged => Some(None),
            PortFraming::Access { vlan } => Some(Some(vlan)),
            PortFraming::Trunk { native_vlan, .. } => native_vlan.map(Some),
        };
        if let (Some(v1), Some(v2)) = (untagged(&f1), untagged(&f2)) {
            add_pair(v1, v2);
        }
    }
}

#[derive(Debug, Default)]
struct UnionFind {
    index: HashMap<CompactL2Node, u32>,
    nodes: Vec<CompactL2Node>,
    parent: Vec<u32>,
}

impl UnionFind {
    fn ensure(&mut self, node: CompactL2Node) -> u32 {
        if let Some(&id) = self.index.get(&node) {
            return id;
        }
        let id = u32::try_from(self.nodes.len()).expect("Layer2 union-find size exceeds u32");
        self.nodes.push(node);
        self.index.insert(node, id);
        self.parent.push(id);
        id
    }

    fn find(&mut self, mut id: u32) -> u32 {
        while self.parent[id as usize] != id {
            let parent = self.parent[id as usize];
            let grand = self.parent[parent as usize];
            self.parent[id as usize] = grand;
            id = grand;
        }
        id
    }

    fn union_edge(&mut self, edge: CompactL2Edge) {
        self.union(
            CompactL2Node(edge.src, edge.src_vlan),
            CompactL2Node(edge.dst, edge.dst_vlan),
        );
    }

    fn union(&mut self, a: CompactL2Node, b: CompactL2Node) {
        let (ra, rb) = (self.ensure(a), self.ensure(b));
        let (root_a, root_b) = (self.find(ra), self.find(rb));
        if root_a != root_b {
            let (lo, hi) = (root_a.min(root_b), root_a.max(root_b));
            self.parent[hi as usize] = lo;
        }
    }

    fn into_csr_broadcast_domains_with_vlans(
        mut self,
        remap: &[u32],
    ) -> (Vec<u32>, Vec<u32>, Vec<Option<u16>>) {
        let mut grouped: HashMap<u32, (Vec<u32>, Option<u16>)> = HashMap::new();
        for idx in 0..self.nodes.len() {
            let root = self.find(u32::try_from(idx).expect("Layer2 union-find size exceeds u32"));
            let CompactL2Node(endpoint, vlan) = self.nodes[idx];
            let entry = grouped.entry(root).or_default();
            entry.0.push(remap[endpoint as usize]);
            if let Some(v) = vlan {
                entry.1 = Some(entry.1.map_or(v, |existing| existing.min(v)));
            }
        }
        if grouped.is_empty() {
            return (Vec::new(), Vec::new(), Vec::new());
        }
        let mut domains: Vec<(Vec<u32>, Option<u16>)> = grouped
            .into_values()
            .map(|(mut m, v)| {
                m.sort_unstable();
                m.dedup();
                (m, v)
            })
            .collect();
        domains.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let (members_list, domain_vlans): (Vec<_>, Vec<_>) = domains.into_iter().unzip();
        let (domain_offsets, domain_members) = pack_domains_csr(members_list);
        (domain_offsets, domain_members, domain_vlans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{
        NeutralConfig, NeutralDeviceConfig, NeutralVlan, StpConfig, StpMode, SwitchportMode,
    };

    fn make_stp_switch(priority: u16, vlans: &[u16]) -> NeutralDeviceConfig {
        let mut model = NeutralConfig::default();
        let mut stp = StpConfig::new(StpMode::RapidPvst);
        for &v in vlans {
            stp = stp.with_vlan_priority(v, priority);
            model.switching_mut().vlans.insert(v, NeutralVlan::new(v));
            let mut svi = NeutralInterface::new(format!("Vlan{v}"));
            svi.l2_mut().mode = Some(SwitchportMode::Routed);
            model.interfaces.insert(svi.name.clone(), svi);
        }
        model.switching_mut().stp = Some(stp);
        for port in ["Ethernet1", "Ethernet2"] {
            let mut trunk = NeutralInterface::new(port);
            let l2 = trunk.l2_mut();
            l2.mode = Some(SwitchportMode::Trunk);
            l2.native_vlan = Some(1);
            l2.allowed_vlans = vlans.iter().copied().collect();
            model.interfaces.insert(trunk.name.clone(), trunk);
        }
        let mut access = NeutralInterface::new("Ethernet3");
        access.l2_mut().mode = Some(SwitchportMode::Access);
        access.l2_mut().access_vlan = Some(vlans[0]);
        model.interfaces.insert(access.name.clone(), access);
        NeutralDeviceConfig::from_model(model)
    }

    #[test]
    fn compact_l2_edge_is_16_bytes_and_copy() {
        assert_eq!(size_of::<CompactL2Edge>(), 16);
        let edge = CompactL2Edge {
            src: 1,
            src_vlan: Some(10),
            dst: 2,
            dst_vlan: Some(10),
        };
        let copy = edge;
        assert_eq!(edge, copy);
    }

    fn make_three_switch_triangle() -> NetworkSnapshot {
        let mut l1 = Layer1Topology::new();
        for (a, b) in [
            (("sw1", "Ethernet1"), ("sw2", "Ethernet1")),
            (("sw1", "Ethernet2"), ("sw3", "Ethernet1")),
            (("sw2", "Ethernet2"), ("sw3", "Ethernet2")),
        ] {
            l1.add_bidirectional_edge(NodeInterface::new(a.0, a.1), NodeInterface::new(b.0, b.1));
        }
        NetworkSnapshot::new()
            .with_device("sw1", make_stp_switch(4096, &[10, 20]))
            .with_device("sw2", make_stp_switch(8192, &[10, 20]))
            .with_device("sw3", make_stp_switch(12288, &[10, 20]))
            .with_layer1(l1)
    }

    #[test]
    fn compact_csr_broadcast_domains_lazy_edges_and_shared_stp() {
        let topo = make_three_switch_triangle().synthesize();
        assert!(Arc::ptr_eq(&topo.stp, &topo.layer2.stp_arc()));
        assert_eq!(topo.stp.root_bridge(10), Some("sw1"));
        assert!(!topo.stp.blocked_ports(10).is_empty());
        assert_eq!(topo.layer2.endpoint_count(), 15);
        assert!(topo.layer2.endpoints.windows(2).all(|w| w[0] < w[1]));

        let materialized_domains = topo.layer2.broadcast_domains();
        assert_eq!(
            topo.layer2.broadcast_domain_count(),
            materialized_domains.len()
        );
        assert_eq!(materialized_domains.len(), 2);
        for (idx, expected) in materialized_domains.iter().enumerate() {
            let csr_eps: BTreeSet<_> = topo
                .layer2
                .broadcast_domain_endpoints(idx)
                .cloned()
                .collect();
            assert_eq!(&csr_eps, expected);
        }

        let lazy_edges: Vec<Layer2Edge> = topo.layer2.edges_iter().collect();
        let materialized_edges = topo.layer2.edges();
        assert_eq!(lazy_edges.len(), topo.layer2.len());
        assert_eq!(lazy_edges.len(), materialized_edges.len());
        assert!(lazy_edges.iter().eq(materialized_edges.iter()));

        let (sw1_acc, sw3_svi10, sw3_svi20) = (
            NodeInterface::new("sw1", "Ethernet3"),
            NodeInterface::new("sw3", "Vlan10"),
            NodeInterface::new("sw3", "Vlan20"),
        );
        assert!(topo.layer2.in_same_broadcast_domain(&sw1_acc, &sw3_svi10));
        assert!(!topo.layer2.in_same_broadcast_domain(&sw1_acc, &sw3_svi20));
    }

    #[test]
    fn compact_layer2_serde_roundtrip_rebuilds_csr_lookups() {
        let mut no_stp_snap = make_three_switch_triangle();
        for dev in no_stp_snap.devices_mut().values_mut() {
            dev.neutral.switching_mut().stp = Some(StpConfig::new(StpMode::Disabled));
        }
        let no_stp_topo = no_stp_snap.synthesize();
        assert!(no_stp_topo.stp.is_empty());
        assert!(Arc::ptr_eq(&no_stp_topo.stp, &no_stp_topo.layer2.stp_arc()));

        let (sw1_acc, sw3_svi10, sw3_svi20) = (
            NodeInterface::new("sw1", "Ethernet3"),
            NodeInterface::new("sw3", "Vlan10"),
            NodeInterface::new("sw3", "Vlan20"),
        );
        let l2_json = serde_json::to_string(&no_stp_topo.layer2).expect("serialize Layer2Topology");
        let l2_rt: Layer2Topology =
            serde_json::from_str(&l2_json).expect("deserialize Layer2Topology");
        assert_eq!(l2_rt, no_stp_topo.layer2);
        assert_eq!(
            l2_rt.broadcast_domain_id(&sw1_acc),
            no_stp_topo.layer2.broadcast_domain_id(&sw1_acc)
        );
        assert!(l2_rt.in_same_broadcast_domain(&sw1_acc, &sw3_svi10));
        assert!(!l2_rt.in_same_broadcast_domain(&sw1_acc, &sw3_svi20));

        let synth_json =
            serde_json::to_string(&no_stp_topo).expect("serialize SynthesizedTopology");
        let synth_rt: crate::snapshot::SynthesizedTopology =
            serde_json::from_str(&synth_json).expect("deserialize SynthesizedTopology");
        assert_eq!(synth_rt, no_stp_topo);
    }
}
