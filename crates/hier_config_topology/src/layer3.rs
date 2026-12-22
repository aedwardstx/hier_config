//! Layer 3 IPv4/IPv6 adjacency synthesis with RFC 3021 `/31` & RFC 6164 `/127`
//! support, strict VRF isolation, `/32`/`/128` loopback exclusion, and optional
//! L1/L2 broadcast-domain scoping.

use crate::advanced::{IpOwners, TunnelEdge, synthesize_tunnel_edges, synthesize_tunnel_l3_edges};
use crate::layer1::{EndpointId, Layer1Topology, TopologyEndpointTable};
use crate::layer2::{
    Layer2Topology, is_svi_eligible_for_l3, is_switchport_l2, split_numeric_subinterface,
};
use crate::nfv_sdwan::{InlineNfvHop, synthesize_transparent_nfv_l3_edges};
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use hier_config_ir::{
    DEFAULT_ETHERNET_IP_MTU, DEFAULT_VRF, EffectiveMtu, IpPrefix, Ipv4Prefix, Ipv6Prefix,
    MtuSource, effective_mtu, is_loopback_interface_name,
};
use rustc_hash::{FxBuildHasher, FxHashMap};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, OnceLock};

/// Directed Layer 3 adjacency between two IP-configured interfaces or hosts.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Layer3Edge {
    /// Local interface or host endpoint.
    pub node1: NodeInterface,
    /// Remote peer interface or host endpoint.
    pub node2: NodeInterface,
    /// Local IP address participating in this adjacency.
    pub ip1: IpAddr,
    /// Remote peer IP address participating in this adjacency.
    pub ip2: IpAddr,
    /// Canonical shared subnet prefix (host bits cleared).
    pub prefix: IpPrefix,
    /// VRF shared by both endpoints.
    pub vrf: String,
    /// Ordered transparent L2/SFC inline NFV hops traversed along this adjacency.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_nfv_chain: Vec<InlineNfvHop>,
}

impl Layer3Edge {
    /// Creates a new directed [`Layer3Edge`].
    pub const fn new(
        node1: NodeInterface,
        node2: NodeInterface,
        ip1: IpAddr,
        ip2: IpAddr,
        prefix: IpPrefix,
        vrf: String,
    ) -> Self {
        Self {
            node1,
            node2,
            ip1,
            ip2,
            prefix,
            vrf,
            inline_nfv_chain: Vec::new(),
        }
    }

    /// Attaches an ordered transparent inline NFV hop chain to this [`Layer3Edge`].
    #[must_use]
    pub fn with_inline_nfv_chain(mut self, inline_nfv_chain: Vec<InlineNfvHop>) -> Self {
        self.inline_nfv_chain = inline_nfv_chain;
        self
    }
}

/// Zero-allocation borrowed view of a directed Layer 3 adjacency edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layer3NeighborRef<'a> {
    /// Local interface or host endpoint.
    pub node1: &'a NodeInterface,
    /// Remote peer interface or host endpoint.
    pub node2: &'a NodeInterface,
    /// Local IP address participating in this adjacency.
    pub ip1: IpAddr,
    /// Remote peer IP address participating in this adjacency.
    pub ip2: IpAddr,
    /// Canonical shared subnet prefix (host bits cleared).
    pub prefix: IpPrefix,
    /// VRF shared by both endpoints.
    pub vrf: &'a str,
    /// Ordered transparent L2/SFC inline NFV hops traversed along this adjacency.
    pub inline_nfv_chain: &'a [InlineNfvHop],
}

impl Layer3NeighborRef<'_> {
    /// Materializes an owned [`Layer3Edge`] from this borrowed view.
    #[must_use]
    pub fn to_owned_edge(self) -> Layer3Edge {
        Layer3Edge {
            node1: self.node1.clone(),
            node2: self.node2.clone(),
            ip1: self.ip1,
            ip2: self.ip2,
            prefix: self.prefix,
            vrf: self.vrf.to_string(),
            inline_nfv_chain: self.inline_nfv_chain.to_vec(),
        }
    }
}

/// Compact `Copy` representation of a directed Layer 3 adjacency edge referencing
/// interned endpoint and VRF IDs in a shared [`TopologyEndpointTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CompactL3Edge {
    src: u32,
    dst: u32,
    ip1: IpAddr,
    ip2: IpAddr,
    prefix: IpPrefix,
    vrf_id: u16,
    nfv_start: u32,
    nfv_len: u16,
}

/// Precomputed per-VRF connected node components over a [`Layer3Topology`] for
/// `O(1)` underlay reachability checks.
#[derive(Debug, Clone)]
pub struct VrfUnderlayComponents {
    table: Arc<TopologyEndpointTable>,
    /// Indexed by `vrf_id` (`len == table.vrf_count()`): `node_id -> component_id`.
    vrf_node_component: Vec<FxHashMap<u32, u32>>,
}

impl VrfUnderlayComponents {
    fn build(table: Arc<TopologyEndpointTable>, edges: &[CompactL3Edge]) -> Self {
        let vrf_count = table.vrf_count();
        let node_count = table.node_count();
        if vrf_count == 0 || node_count == 0 || edges.is_empty() {
            return Self {
                table,
                vrf_node_component: vec![FxHashMap::default(); vrf_count],
            };
        }

        // Group undirected node pairs by VRF and run union-find per active VRF.
        let mut per_vrf_edges: Vec<Vec<(u32, u32)>> = vec![Vec::new(); vrf_count];
        for e in edges {
            let n1 = table.endpoint_node_id(EndpointId(e.src)).0;
            let n2 = table.endpoint_node_id(EndpointId(e.dst)).0;
            if n1 != n2 {
                per_vrf_edges[usize::from(e.vrf_id)].push((n1, n2));
            }
        }

        let mut vrf_node_component = Vec::with_capacity(vrf_count);
        for vrf_edges in per_vrf_edges {
            if vrf_edges.is_empty() {
                vrf_node_component.push(FxHashMap::default());
                continue;
            }
            let mut local_ids: FxHashMap<u32, usize> = FxHashMap::default();
            let mut parent: Vec<usize> = Vec::new();
            let get_or_add =
                |node: u32, map: &mut FxHashMap<u32, usize>, parents: &mut Vec<usize>| -> usize {
                    if let Some(&idx) = map.get(&node) {
                        idx
                    } else {
                        let idx = parents.len();
                        parents.push(idx);
                        map.insert(node, idx);
                        idx
                    }
                };
            for (u, v) in vrf_edges {
                let u_idx = get_or_add(u, &mut local_ids, &mut parent);
                let v_idx = get_or_add(v, &mut local_ids, &mut parent);
                let ru = uf_find(&mut parent, u_idx);
                let rv = uf_find(&mut parent, v_idx);
                if ru != rv {
                    parent[ru] = rv;
                }
            }
            let mut comp_map: FxHashMap<u32, u32> =
                FxHashMap::with_capacity_and_hasher(local_ids.len(), FxBuildHasher);
            for (node_id, local_idx) in local_ids {
                let root = uf_find(&mut parent, local_idx);
                comp_map.insert(
                    node_id,
                    u32::try_from(root).expect("component ID exceeds u32"),
                );
            }
            vrf_node_component.push(comp_map);
        }

        Self {
            table,
            vrf_node_component,
        }
    }

    /// Returns `true` when `src_node` and `dst_node` lie in the same Layer 3 connected
    /// component inside `vrf` (`O(1)` lookup after table binary search).
    #[must_use]
    pub fn is_node_reachable_in_vrf(&self, src_node: &str, vrf: &str, dst_node: &str) -> bool {
        if src_node == dst_node {
            return true;
        }
        let Some(vrf_id) = self.table.vrf_id(vrf) else {
            return false;
        };
        let (Some(src_id), Some(dst_id)) =
            (self.table.node_id(src_node), self.table.node_id(dst_node))
        else {
            return false;
        };
        let comps = &self.vrf_node_component[usize::from(vrf_id)];
        matches!(
            (comps.get(&src_id.0), comps.get(&dst_id.0)),
            (Some(c1), Some(c2)) if c1 == c2
        )
    }

    /// Returns `true` when `dst_ip` (owned in `vrf` per `ip_owners`) is reachable from
    /// `src_node` in `vrf` in `O(1)` per owner.
    #[must_use]
    pub fn is_ip_reachable(
        &self,
        ip_owners: &IpOwners,
        src_node: &str,
        vrf: &str,
        dst_ip: IpAddr,
    ) -> bool {
        let Some(owners) = ip_owners.owners_of(vrf, dst_ip) else {
            return false;
        };
        owners
            .iter()
            .any(|ep| self.is_node_reachable_in_vrf(src_node, vrf, &ep.node))
    }
}

const fn uf_find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn build_l3_csr_offsets(endpoint_count: usize, edges: &[CompactL3Edge]) -> Vec<u32> {
    if edges.is_empty() || endpoint_count == 0 {
        return Vec::new();
    }
    let mut offsets = vec![0u32; endpoint_count + 1];
    for e in edges {
        offsets[e.src as usize + 1] += 1;
    }
    for i in 0..endpoint_count {
        offsets[i + 1] += offsets[i];
    }
    offsets
}

/// Synthesized Layer 3 adjacency graph backed by compact interned `u32` CSR storage.
#[derive(Debug)]
pub struct Layer3Topology {
    table: Arc<TopologyEndpointTable>,
    compact_edges: Vec<CompactL3Edge>,
    endpoint_edge_offsets: Vec<u32>,
    nfv_hops: Vec<InlineNfvHop>,
    materialized_edges: OnceLock<BTreeSet<Layer3Edge>>,
    underlay_components: OnceLock<VrfUnderlayComponents>,
}

impl Default for Layer3Topology {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for Layer3Topology {
    fn clone(&self) -> Self {
        Self {
            table: Arc::clone(&self.table),
            compact_edges: self.compact_edges.clone(),
            endpoint_edge_offsets: self.endpoint_edge_offsets.clone(),
            nfv_hops: self.nfv_hops.clone(),
            materialized_edges: OnceLock::new(),
            underlay_components: OnceLock::new(),
        }
    }
}

impl PartialEq for Layer3Topology {
    fn eq(&self, other: &Self) -> bool {
        if self.compact_edges.len() != other.compact_edges.len() {
            return false;
        }
        if Arc::ptr_eq(&self.table, &other.table)
            && self.nfv_hops.is_empty()
            && other.nfv_hops.is_empty()
        {
            return self.compact_edges == other.compact_edges;
        }
        self.edges_iter().eq(other.edges_iter())
    }
}

impl Eq for Layer3Topology {}

impl Serialize for Layer3Topology {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct CompactL3EdgesSeq<'a>(&'a Layer3Topology);

        impl Serialize for CompactL3EdgesSeq<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                #[derive(Serialize)]
                struct EdgeRef<'a> {
                    node1: &'a NodeInterface,
                    node2: &'a NodeInterface,
                    ip1: IpAddr,
                    ip2: IpAddr,
                    prefix: IpPrefix,
                    vrf: &'a str,
                    #[serde(skip_serializing_if = "<[InlineNfvHop]>::is_empty")]
                    inline_nfv_chain: &'a [InlineNfvHop],
                }
                let mut seq = serializer.serialize_seq(Some(self.0.compact_edges.len()))?;
                for e in self.0.edges_iter() {
                    seq.serialize_element(&EdgeRef {
                        node1: e.node1,
                        node2: e.node2,
                        ip1: e.ip1,
                        ip2: e.ip2,
                        prefix: e.prefix,
                        vrf: e.vrf,
                        inline_nfv_chain: e.inline_nfv_chain,
                    })?;
                }
                seq.end()
            }
        }

        let field_count = usize::from(!self.compact_edges.is_empty());
        let mut state = serializer.serialize_struct("Layer3Topology", field_count)?;
        if !self.compact_edges.is_empty() {
            state.serialize_field("edges", &CompactL3EdgesSeq(self))?;
        }
        state.end()
    }
}

impl<'de> Deserialize<'de> for Layer3Topology {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawLayer3Topology {
            #[serde(default)]
            edges: BTreeSet<Layer3Edge>,
        }
        let raw = RawLayer3Topology::deserialize(deserializer)?;
        Ok(Self::from_edge_set(raw.edges))
    }
}

impl Layer3Topology {
    /// Creates an empty [`Layer3Topology`].
    pub fn new() -> Self {
        Self {
            table: TopologyEndpointTable::empty(),
            compact_edges: Vec::new(),
            endpoint_edge_offsets: Vec::new(),
            nfv_hops: Vec::new(),
            materialized_edges: OnceLock::new(),
            underlay_components: OnceLock::new(),
        }
    }

    pub(crate) fn from_edge_set(edges: BTreeSet<Layer3Edge>) -> Self {
        if edges.is_empty() {
            return Self::new();
        }
        let mut endpoints = Vec::with_capacity(edges.len() * 2);
        let mut vrfs = Vec::with_capacity(edges.len());
        for e in &edges {
            endpoints.push(e.node1.clone());
            endpoints.push(e.node2.clone());
            vrfs.push(e.vrf.clone());
        }
        let table = TopologyEndpointTable::from_sorted_parts(endpoints, Vec::new(), vrfs);
        Self::from_edges_with_table(edges, table)
    }

    pub(crate) fn from_edges_with_table(
        edges: BTreeSet<Layer3Edge>,
        table: Arc<TopologyEndpointTable>,
    ) -> Self {
        if edges.is_empty() {
            return Self {
                table,
                compact_edges: Vec::new(),
                endpoint_edge_offsets: Vec::new(),
                nfv_hops: Vec::new(),
                materialized_edges: OnceLock::new(),
                underlay_components: OnceLock::new(),
            };
        }
        let mut compact_edges = Vec::with_capacity(edges.len());
        let mut nfv_hops = Vec::new();
        // `edges` is a `BTreeSet<Layer3Edge>` already in canonical `Ord` order,
        // and `table` endpoints + vrfs are sorted canonically, so `compact_edges`
        // is already in exact canonical sorted order.
        for e in edges {
            let src = table
                .endpoint_id(&e.node1)
                .expect("L3 edge node1 must exist in table")
                .0;
            let dst = table
                .endpoint_id(&e.node2)
                .expect("L3 edge node2 must exist in table")
                .0;
            let vrf_id = table
                .vrf_id(&e.vrf)
                .expect("L3 edge vrf must exist in table");
            let nfv_start = u32::try_from(nfv_hops.len()).expect("NFV hop pool exceeds u32");
            let nfv_len =
                u16::try_from(e.inline_nfv_chain.len()).expect("NFV chain length exceeds u16");
            nfv_hops.extend(e.inline_nfv_chain);
            compact_edges.push(CompactL3Edge {
                src,
                dst,
                ip1: e.ip1,
                ip2: e.ip2,
                prefix: e.prefix,
                vrf_id,
                nfv_start,
                nfv_len,
            });
        }
        let endpoint_edge_offsets = build_l3_csr_offsets(table.endpoint_count(), &compact_edges);
        Self {
            table,
            compact_edges,
            endpoint_edge_offsets,
            nfv_hops,
            materialized_edges: OnceLock::new(),
            underlay_components: OnceLock::new(),
        }
    }

    pub(crate) fn remap_to_table(&self, table: Arc<TopologyEndpointTable>) -> Self {
        if self.compact_edges.is_empty() {
            return Self {
                table,
                compact_edges: Vec::new(),
                endpoint_edge_offsets: Vec::new(),
                nfv_hops: Vec::new(),
                materialized_edges: OnceLock::new(),
                underlay_components: OnceLock::new(),
            };
        }
        if Arc::ptr_eq(&self.table, &table) {
            return self.clone();
        }
        let compact_edges: Vec<CompactL3Edge> = self
            .compact_edges
            .iter()
            .map(|e| {
                let n1 = self.table.endpoint(EndpointId(e.src));
                let n2 = self.table.endpoint(EndpointId(e.dst));
                let vrf = self.table.vrf(e.vrf_id);
                CompactL3Edge {
                    src: table
                        .endpoint_id(n1)
                        .expect("L3 endpoint must exist in shared table")
                        .0,
                    dst: table
                        .endpoint_id(n2)
                        .expect("L3 endpoint must exist in shared table")
                        .0,
                    ip1: e.ip1,
                    ip2: e.ip2,
                    prefix: e.prefix,
                    vrf_id: table
                        .vrf_id(vrf)
                        .expect("L3 vrf must exist in shared table"),
                    nfv_start: e.nfv_start,
                    nfv_len: e.nfv_len,
                }
            })
            .collect();
        let endpoint_edge_offsets = build_l3_csr_offsets(table.endpoint_count(), &compact_edges);
        Self {
            table,
            compact_edges,
            endpoint_edge_offsets,
            nfv_hops: self.nfv_hops.clone(),
            materialized_edges: OnceLock::new(),
            underlay_components: OnceLock::new(),
        }
    }

    pub(crate) const fn table(&self) -> &Arc<TopologyEndpointTable> {
        &self.table
    }

    #[inline]
    fn edge_ref(&self, e: &CompactL3Edge) -> Layer3NeighborRef<'_> {
        let start = e.nfv_start as usize;
        let end = start + usize::from(e.nfv_len);
        Layer3NeighborRef {
            node1: self.table.endpoint(EndpointId(e.src)),
            node2: self.table.endpoint(EndpointId(e.dst)),
            ip1: e.ip1,
            ip2: e.ip2,
            prefix: e.prefix,
            vrf: self.table.vrf(e.vrf_id),
            inline_nfv_chain: &self.nfv_hops[start..end],
        }
    }

    #[inline]
    fn csr_edges_for_id(&self, ep_id: u32) -> &[CompactL3Edge] {
        let idx = ep_id as usize;
        if idx + 1 >= self.endpoint_edge_offsets.len() {
            return &[];
        }
        let start = self.endpoint_edge_offsets[idx] as usize;
        let end = self.endpoint_edge_offsets[idx + 1] as usize;
        &self.compact_edges[start..end]
    }

    /// Returns a copy of this Layer 3 topology with all edges touching `a` or `b` removed.
    #[must_use]
    pub fn without_endpoints(&self, a: &NodeInterface, b: &NodeInterface) -> Self {
        let id_a = self.table.endpoint_id(a).map(|id| id.0);
        let id_b = self.table.endpoint_id(b).map(|id| id.0);
        if id_a.is_none() && id_b.is_none() {
            return self.clone();
        }
        let compact_edges: Vec<CompactL3Edge> = self
            .compact_edges
            .iter()
            .copied()
            .filter(|e| {
                id_a.is_none_or(|id| e.src != id && e.dst != id)
                    && id_b.is_none_or(|id| e.src != id && e.dst != id)
            })
            .collect();
        let endpoint_edge_offsets =
            build_l3_csr_offsets(self.table.endpoint_count(), &compact_edges);
        Self {
            table: Arc::clone(&self.table),
            compact_edges,
            endpoint_edge_offsets,
            nfv_hops: self.nfv_hops.clone(),
            materialized_edges: OnceLock::new(),
            underlay_components: OnceLock::new(),
        }
    }

    /// Returns a copy of this Layer 3 topology with all edges touching any endpoint in `removed` dropped.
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
        let compact_edges: Vec<CompactL3Edge> = self
            .compact_edges
            .iter()
            .copied()
            .filter(|e| !removed_ids.contains(&e.src) && !removed_ids.contains(&e.dst))
            .collect();
        let endpoint_edge_offsets =
            build_l3_csr_offsets(self.table.endpoint_count(), &compact_edges);
        Self {
            table: Arc::clone(&self.table),
            compact_edges,
            endpoint_edge_offsets,
            nfv_hops: self.nfv_hops.clone(),
            materialized_edges: OnceLock::new(),
            underlay_components: OnceLock::new(),
        }
    }

    /// Synthesizes Layer 3 adjacencies for `snapshot`, scoped by `layer2` when explicit L1 exists.
    pub fn synthesize(snapshot: &NetworkSnapshot, layer2: &Layer2Topology) -> Self {
        let active_l1 = snapshot.synthesize_layer1();
        let tunnel_edges = if snapshot.has_enabled_tunnels() {
            synthesize_tunnel_edges(snapshot)
        } else {
            Vec::new()
        };
        Self::synthesize_with_context(snapshot, layer2, active_l1.as_ref(), &tunnel_edges)
    }

    /// Synthesizes Layer 3 adjacencies with an explicit pre-filtered `tunnel_edges` list (#3543).
    #[must_use]
    pub fn synthesize_with_tunnels(
        snapshot: &NetworkSnapshot,
        layer2: &Layer2Topology,
        tunnel_edges: &[TunnelEdge],
    ) -> Self {
        let active_l1 = snapshot.synthesize_layer1();
        Self::synthesize_with_context(snapshot, layer2, active_l1.as_ref(), tunnel_edges)
    }

    pub(crate) fn synthesize_with_context(
        snapshot: &NetworkSnapshot,
        layer2: &Layer2Topology,
        active_l1: Option<&Layer1Topology>,
        tunnel_edges: &[TunnelEdge],
    ) -> Self {
        let scoped_by_l1 = snapshot.raw_layer1().is_some();
        let buckets = collect_subnet_buckets(snapshot, layer2);
        let mut edges = BTreeSet::new();

        for (canonical_prefix, endpoints) in buckets {
            if endpoints.len() >= 2 {
                let is_ipv6_link_local = matches!(
                    canonical_prefix,
                    IpPrefix::V6(v6) if v6.addr().is_unicast_link_local()
                );
                if scoped_by_l1 {
                    synthesize_scoped_bucket_edges(
                        &mut edges,
                        &endpoints,
                        canonical_prefix,
                        layer2,
                    );
                } else if !is_ipv6_link_local {
                    emit_bucket_edges(&mut edges, &endpoints, canonical_prefix, false);
                }
            }
        }
        if !tunnel_edges.is_empty() {
            edges.extend(synthesize_tunnel_l3_edges(snapshot, tunnel_edges));
        }
        if snapshot.devices().values().any(|d| {
            d.neutral
                .switching
                .as_deref()
                .is_some_and(|s| !s.transparent_bridges.is_empty())
        }) {
            edges.extend(synthesize_transparent_nfv_l3_edges(snapshot, active_l1));
        }
        synthesize_peer_interface_l3_edges(snapshot, &mut edges);
        if let Some(l1) = active_l1 {
            synthesize_unnumbered_l1_l3_edges(snapshot, l1, &mut edges);
        }
        Self::from_edge_set(edges)
    }

    /// Zero-allocation iterator over all directed Layer 3 edges in canonical sorted order.
    pub fn edges_iter(&self) -> impl Iterator<Item = Layer3NeighborRef<'_>> {
        self.compact_edges.iter().map(|e| self.edge_ref(e))
    }

    /// Zero-allocation `O(1)` CSR slice iterator over outgoing Layer 3 edges from `endpoint`.
    pub fn neighbors_of<'a>(
        &'a self,
        endpoint: &NodeInterface,
    ) -> impl Iterator<Item = Layer3NeighborRef<'a>> + 'a {
        let slice = self
            .table
            .endpoint_id(endpoint)
            .map_or(&[][..], |id| self.csr_edges_for_id(id.0));
        slice.iter().map(|e| self.edge_ref(e))
    }

    /// Zero-allocation `O(1)` CSR slice iterator over outgoing Layer 3 edges from interned `ep_id`.
    pub fn neighbors_by_id(&self, ep_id: u32) -> impl Iterator<Item = Layer3NeighborRef<'_>> {
        self.csr_edges_for_id(ep_id)
            .iter()
            .map(|e| self.edge_ref(e))
    }

    /// Zero-allocation CSR iterator over outgoing Layer 3 edges from `(node, iface)` in `vrf`.
    pub fn neighbors_in_vrf<'a>(
        &'a self,
        node: &str,
        iface: &str,
        vrf: &'a str,
    ) -> impl Iterator<Item = Layer3NeighborRef<'a>> + 'a {
        let target_vrf = self.table.vrf_id(vrf);
        let slice = match (self.table.endpoint_id_parts(node, iface), target_vrf) {
            (Some(id), Some(_)) => self.csr_edges_for_id(id.0),
            _ => &[],
        };
        slice
            .iter()
            .filter(move |e| target_vrf == Some(e.vrf_id))
            .map(|e| self.edge_ref(e))
    }

    /// Returns lazily precomputed per-VRF connected components for `O(1)` underlay reachability.
    pub fn underlay_components(&self) -> &VrfUnderlayComponents {
        self.underlay_components.get_or_init(|| {
            VrfUnderlayComponents::build(Arc::clone(&self.table), &self.compact_edges)
        })
    }

    /// Returns all directed Layer 3 edges (lazily materialized on demand).
    pub fn edges(&self) -> &BTreeSet<Layer3Edge> {
        self.materialized_edges.get_or_init(|| {
            self.edges_iter()
                .map(Layer3NeighborRef::to_owned_edge)
                .collect()
        })
    }

    /// Returns `true` if there are no Layer 3 edges.
    pub const fn is_empty(&self) -> bool {
        self.compact_edges.is_empty()
    }

    /// Returns the number of directed Layer 3 edges.
    pub const fn len(&self) -> usize {
        self.compact_edges.len()
    }

    /// Returns `true` if a directed Layer 3 adjacency exists from `node1` to `node2`.
    pub fn contains_endpoints(&self, node1: &NodeInterface, node2: &NodeInterface) -> bool {
        let (Some(src), Some(dst)) = (self.table.endpoint_id(node1), self.table.endpoint_id(node2))
        else {
            return false;
        };
        let slice = self.csr_edges_for_id(src.0);
        let pos = slice.partition_point(|e| e.dst < dst.0);
        slice.get(pos).is_some_and(|e| e.dst == dst.0)
    }

    /// Returns all outgoing Layer 3 edges originating from `endpoint`.
    pub fn neighbors(&self, endpoint: &NodeInterface) -> Vec<&Layer3Edge> {
        if self
            .table
            .endpoint_id(endpoint)
            .is_none_or(|id| self.csr_edges_for_id(id.0).is_empty())
        {
            return Vec::new();
        }
        let lower = min_edge_for_pair(
            endpoint.clone(),
            NodeInterface::new(String::new(), String::new()),
        );
        self.edges()
            .range(lower..)
            .take_while(|edge| &edge.node1 == endpoint)
            .collect()
    }

    /// Returns all directed Layer 3 edges whose endpoints have mismatched
    /// effective IP/L3 MTUs (exempting loopback endpoints).
    #[must_use]
    pub fn mtu_mismatches(&self, snapshot: &NetworkSnapshot) -> Vec<Layer3MtuMismatch> {
        let mut mismatches = Vec::new();
        for edge in self.edges_iter() {
            if is_loopback_interface_name(&edge.node1.interface)
                || is_loopback_interface_name(&edge.node2.interface)
            {
                continue;
            }
            let mtu1 = resolve_l3_endpoint_mtu(snapshot, edge.node1);
            let mtu2 = resolve_l3_endpoint_mtu(snapshot, edge.node2);
            if mtu1.mtu != mtu2.mtu {
                mismatches.push(Layer3MtuMismatch {
                    node1: edge.node1.clone(),
                    node2: edge.node2.clone(),
                    mtu1,
                    mtu2,
                    vrf: edge.vrf.to_string(),
                });
            }
        }
        mismatches
    }
}

/// Layer 3 adjacency endpoint pair whose effective IP/L3 MTUs do not match.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Layer3MtuMismatch {
    /// Local interface or host endpoint.
    pub node1: NodeInterface,
    /// Remote peer interface or host endpoint.
    pub node2: NodeInterface,
    /// Resolved effective IP/L3 MTU on `node1`.
    pub mtu1: EffectiveMtu,
    /// Resolved effective IP/L3 MTU on `node2`.
    pub mtu2: EffectiveMtu,
    /// VRF shared by both endpoints.
    pub vrf: String,
}

/// Resolves the effective IP/L3 MTU of a Layer 3 [`NodeInterface`] endpoint in
/// `snapshot` (devices use [`effective_mtu`]; hosts default to `1500`).
#[must_use]
pub fn resolve_l3_endpoint_mtu(
    snapshot: &NetworkSnapshot,
    endpoint: &NodeInterface,
) -> EffectiveMtu {
    snapshot.device(&endpoint.node).map_or_else(
        || EffectiveMtu::new(DEFAULT_ETHERNET_IP_MTU, MtuSource::VendorDefault),
        |dev| effective_mtu(dev, &endpoint.interface),
    )
}

fn min_edge_for_pair(node1: NodeInterface, node2: NodeInterface) -> Layer3Edge {
    let min_prefix =
        IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0).unwrap_or_else(|_| unreachable!()));
    Layer3Edge::new(
        node1,
        node2,
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        min_prefix,
        String::new(),
    )
}

#[derive(Debug, Clone, Copy)]
struct L3Candidate<'a> {
    node: &'a str,
    interface: &'a str,
    vrf: &'a str,
    ip: IpAddr,
}

fn collect_subnet_buckets<'a>(
    snapshot: &'a NetworkSnapshot,
    layer2: &Layer2Topology,
) -> HashMap<IpPrefix, Vec<L3Candidate<'a>>> {
    let mut buckets: HashMap<IpPrefix, Vec<L3Candidate<'a>>> = HashMap::new();

    for (device_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values().filter(|i| {
            i.is_enabled()
                && i.bundle_id.is_none()
                && i.tunnel.is_none()
                && !is_switchport_l2(i)
                && (!i.ipv4_addresses().is_empty() || !i.ipv6_addresses().is_empty())
        }) {
            let ep = NodeInterface::new(device_name, iface.name.as_str());
            if !is_svi_eligible_for_l3(snapshot, Some(layer2), device, &ep) {
                continue;
            }
            insert_interface_prefixes(
                &mut buckets,
                device_name,
                &iface.name,
                iface.vrf().unwrap_or(DEFAULT_VRF),
                iface.ipv4_addresses(),
                iface.ipv6_addresses(),
            );
        }
    }

    for host in snapshot.hosts().values().filter(|h| h.enabled) {
        insert_interface_prefixes(
            &mut buckets,
            &host.name,
            &host.interface,
            host.effective_vrf(),
            &host.ipv4_addresses,
            &host.ipv6_addresses,
        );
    }

    buckets
}

pub(crate) fn for_each_peering_addr(
    ipv4_addresses: &[Ipv4Prefix],
    ipv6_addresses: &[Ipv6Prefix],
    mut f: impl FnMut(IpPrefix, IpAddr),
) {
    for &prefix in ipv4_addresses {
        if is_valid_ipv4_peering_address(prefix) {
            f(IpPrefix::V4(prefix.canonical()), IpAddr::V4(prefix.addr()));
        }
    }
    for &prefix in ipv6_addresses {
        if is_valid_ipv6_peering_address(prefix) {
            f(IpPrefix::V6(prefix.canonical()), IpAddr::V6(prefix.addr()));
        }
    }
}

fn insert_interface_prefixes<'a>(
    buckets: &mut HashMap<IpPrefix, Vec<L3Candidate<'a>>>,
    node: &'a str,
    interface: &'a str,
    vrf: &'a str,
    ipv4_addresses: &[Ipv4Prefix],
    ipv6_addresses: &[Ipv6Prefix],
) {
    for_each_peering_addr(ipv4_addresses, ipv6_addresses, |key, ip| {
        buckets.entry(key).or_default().push(L3Candidate {
            node,
            interface,
            vrf,
            ip,
        });
    });
}

/// Returns `true` if `prefix` is a valid IPv4 L3 peering address (`/31` P2P or `/1..=/30` host).
pub const fn is_valid_ipv4_peering_address(prefix: Ipv4Prefix) -> bool {
    match prefix.prefix_len() {
        0 | 32 => false,
        31 => true,
        _ => {
            let addr = prefix.addr().to_bits();
            addr != prefix.network().to_bits() && addr != prefix.broadcast().to_bits()
        }
    }
}

/// Returns `true` if `prefix` is a valid IPv6 L3 peering address (`/127` P2P or `/1..=/126` non-anycast).
pub const fn is_valid_ipv6_peering_address(prefix: Ipv6Prefix) -> bool {
    match prefix.prefix_len() {
        0 | 128 => false,
        127 => true,
        _ => prefix.addr().to_bits() != prefix.network().to_bits(),
    }
}

fn synthesize_scoped_bucket_edges(
    edges: &mut BTreeSet<Layer3Edge>,
    endpoints: &[L3Candidate<'_>],
    canonical_prefix: IpPrefix,
    layer2: &Layer2Topology,
) {
    let mut domain_buckets: HashMap<u32, Vec<usize>> = HashMap::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        let mut add_to_domain = |dom_id: u32| {
            let group = domain_buckets.entry(dom_id).or_default();
            if group.last().copied() != Some(idx) {
                group.push(idx);
            }
        };
        let mut found_direct = false;
        layer2.for_each_broadcast_domain_id_parts(ep.node, ep.interface, |dom_id| {
            found_direct = true;
            add_to_domain(dom_id);
        });
        if !found_direct && let Some(parent_iface) = parent_physical_interface(ep.interface) {
            layer2.for_each_broadcast_domain_id_parts(ep.node, parent_iface, &mut add_to_domain);
        }
    }

    let mut group_cands: Vec<L3Candidate<'_>> = Vec::new();
    for group in domain_buckets.values() {
        if group.len() < 2 {
            continue;
        }
        group_cands.clear();
        group_cands.extend(group.iter().map(|&idx| endpoints[idx]));
        emit_bucket_edges(edges, &group_cands, canonical_prefix, true);
    }
}

const fn is_p2p_pe_ce_prefix(prefix: IpPrefix) -> bool {
    match prefix {
        IpPrefix::V4(v4) => matches!(v4.prefix_len(), 30 | 31),
        IpPrefix::V6(v6) => matches!(v6.prefix_len(), 126 | 127),
    }
}

fn emit_bucket_edges(
    edges: &mut BTreeSet<Layer3Edge>,
    candidates: &[L3Candidate<'_>],
    canonical_prefix: IpPrefix,
    allow_same_node_same_vrf: bool,
) {
    let mut any_same_vrf = false;
    let mut same_node_multi_vrf = false;
    let mut has_same_vrf_peer = vec![false; candidates.len()];

    for (idx, a) in candidates.iter().enumerate() {
        for (offset, b) in candidates[idx + 1..].iter().enumerate() {
            let j = idx + 1 + offset;
            if a.node == b.node {
                if a.vrf != b.vrf {
                    same_node_multi_vrf = true;
                    continue;
                }
                if !allow_same_node_same_vrf || a.interface == b.interface {
                    continue;
                }
            }
            if a.ip != b.ip && a.vrf == b.vrf {
                any_same_vrf = true;
                has_same_vrf_peer[idx] = true;
                has_same_vrf_peer[j] = true;
                insert_l3_edge_pair(edges, a, b, canonical_prefix);
            }
        }
    }

    emit_pe_ce_fallback(
        edges,
        candidates,
        canonical_prefix,
        allow_same_node_same_vrf,
        any_same_vrf,
        same_node_multi_vrf,
        &has_same_vrf_peer,
    );
}

fn emit_pe_ce_fallback(
    edges: &mut BTreeSet<Layer3Edge>,
    candidates: &[L3Candidate<'_>],
    canonical_prefix: IpPrefix,
    allow_same_node_same_vrf: bool,
    any_same_vrf: bool,
    same_node_multi_vrf: bool,
    has_same_vrf_peer: &[bool],
) {
    // When a subnet is unambiguous (no overlapping VRFs on the same device and no
    // competing same-VRF peerings on that subnet), allow PE-CE / firewall VRFs with
    // distinct local names (e.g. `vr1` <-> `default`, `vrf CUST` <-> `default`) to peer.
    if !any_same_vrf && !same_node_multi_vrf {
        for (idx, a) in candidates.iter().enumerate() {
            for b in &candidates[idx + 1..] {
                if a.node != b.node && a.ip != b.ip {
                    insert_l3_edge_pair(edges, a, b, canonical_prefix);
                }
            }
        }
        return;
    }

    // Endpoint-scoped PE-CE cross-VRF fallback on P2P `/31`/`/30`/`/127`/`/126` segments
    // (or L1-scoped 2-endpoint broadcast domains) so an isolated pod's same-VRF peering
    // never suppresses another pod's PE-CE pair.
    if is_p2p_pe_ce_prefix(canonical_prefix) || (allow_same_node_same_vrf && candidates.len() == 2)
    {
        let mut node_counts: HashMap<&str, usize> = HashMap::with_capacity(candidates.len());
        for c in candidates {
            *node_counts.entry(c.node).or_insert(0) += 1;
        }
        let unmatched: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter_map(|(i, c)| {
                (!has_same_vrf_peer[i] && node_counts.get(c.node).copied() == Some(1)).then_some(i)
            })
            .collect();
        if unmatched.len() == 2 {
            let (a, b) = (&candidates[unmatched[0]], &candidates[unmatched[1]]);
            if a.node != b.node && a.ip != b.ip && a.vrf != b.vrf {
                insert_l3_edge_pair(edges, a, b, canonical_prefix);
            }
        }
    }
}

fn insert_bidir_l3(
    edges: &mut BTreeSet<Layer3Edge>,
    a: (&NodeInterface, IpAddr, IpPrefix, &str),
    b: (&NodeInterface, IpAddr, IpPrefix, &str),
) {
    for (s, d) in [(a, b), (b, a)] {
        edges.insert(Layer3Edge::new(
            s.0.clone(),
            d.0.clone(),
            s.1,
            d.1,
            s.2,
            s.3.to_string(),
        ));
    }
}

fn insert_l3_edge_pair(
    edges: &mut BTreeSet<Layer3Edge>,
    a: &L3Candidate<'_>,
    b: &L3Candidate<'_>,
    prefix: IpPrefix,
) {
    let (ep_a, ep_b) = (
        NodeInterface::new(a.node, a.interface),
        NodeInterface::new(b.node, b.interface),
    );
    insert_bidir_l3(
        edges,
        (&ep_a, a.ip, prefix, a.vrf),
        (&ep_b, b.ip, prefix, b.vrf),
    );
}

fn synthesize_peer_interface_l3_edges(
    snapshot: &NetworkSnapshot,
    edges: &mut BTreeSet<Layer3Edge>,
) {
    let all_addrs = |iface: &hier_config_ir::NeutralInterface| -> Vec<(IpPrefix, IpAddr)> {
        iface
            .ipv4_addresses()
            .iter()
            .map(|p| (IpPrefix::V4(p.canonical()), IpAddr::V4(p.addr())))
            .chain(
                iface
                    .ipv6_addresses()
                    .iter()
                    .map(|p| (IpPrefix::V6(p.canonical()), IpAddr::V6(p.addr()))),
            )
            .collect()
    };
    for (dev_name, device) in snapshot.devices() {
        let Some(peers) = device
            .vendor_ext
            .as_deref()
            .map(|ve| &ve.data().interface_peers)
            .filter(|m| !m.is_empty())
        else {
            continue;
        };
        for (iface_name, iface_a) in device
            .neutral
            .interfaces
            .iter()
            .filter(|(_, i)| i.is_enabled())
        {
            let Some(peer_name) = peers.get(iface_name).map(String::as_str) else {
                continue;
            };
            if iface_name.as_str() >= peer_name
                || peers.get(peer_name).map(String::as_str) != Some(iface_name.as_str())
            {
                continue;
            }
            let Some(iface_b) = device
                .neutral
                .interfaces
                .get(peer_name)
                .filter(|i| i.is_enabled())
            else {
                continue;
            };
            let (vrf_a, vrf_b) = (
                iface_a.vrf().unwrap_or(DEFAULT_VRF),
                iface_b.vrf().unwrap_or(DEFAULT_VRF),
            );
            let (ep_a, ep_b) = (
                NodeInterface::new(dev_name, iface_name),
                NodeInterface::new(dev_name, peer_name),
            );
            let (addrs_a, addrs_b) = (all_addrs(iface_a), all_addrs(iface_b));
            for &(pfx_a, ip_a) in &addrs_a {
                for &(pfx_b, ip_b) in &addrs_b {
                    if pfx_a == pfx_b && ip_a != ip_b {
                        insert_bidir_l3(
                            edges,
                            (&ep_a, ip_a, pfx_a, vrf_a),
                            (&ep_b, ip_b, pfx_a, vrf_b),
                        );
                    }
                }
            }
        }
    }
}

fn synthesize_unnumbered_l1_l3_edges(
    snapshot: &NetworkSnapshot,
    active_l1: &Layer1Topology,
    edges: &mut BTreeSet<Layer3Edge>,
) {
    for (node1, node2) in active_l1.edges_iter().filter(|(n1, n2)| n1.node < n2.node) {
        let (Some(dev_a), Some(dev_b)) = (
            snapshot.devices().get(&node1.node),
            snapshot.devices().get(&node2.node),
        ) else {
            continue;
        };
        if let (Some(if_a), Some(if_b)) = (
            resolve_routed_unnumbered_iface(&dev_a.neutral, &node1.interface),
            resolve_routed_unnumbered_iface(&dev_b.neutral, &node2.interface),
        ) {
            emit_unnumbered_and_auto_ll_pair(
                &node1.node,
                &dev_a.neutral,
                if_a,
                &node2.node,
                &dev_b.neutral,
                if_b,
                edges,
            );
            // Also inspect matching enabled 802.1Q P2P subinterface pairs on these parents.
            let subs_a = collect_routed_dot1q_subinterfaces(&dev_a.neutral, &if_a.name);
            let subs_b = collect_routed_dot1q_subinterfaces(&dev_b.neutral, &if_b.name);
            for (vlan, sub_a) in &subs_a {
                if let Some(sub_b) = subs_b.get(vlan) {
                    emit_unnumbered_and_auto_ll_pair(
                        &node1.node,
                        &dev_a.neutral,
                        sub_a,
                        &node2.node,
                        &dev_b.neutral,
                        sub_b,
                        edges,
                    );
                }
            }
        }
    }
}

fn collect_routed_dot1q_subinterfaces<'a>(
    model: &'a hier_config_ir::NeutralConfig,
    parent_name: &str,
) -> HashMap<u16, &'a hier_config_ir::NeutralInterface> {
    let mut out = HashMap::new();
    for iface in model
        .interfaces
        .values()
        .filter(|i| i.is_enabled() && i.bundle_id.is_none() && !is_switchport_l2(i))
    {
        if let Some((parent, _)) = split_numeric_subinterface(&iface.name)
            && parent.eq_ignore_ascii_case(parent_name)
            && let Some(vlan) = iface.native_vlan()
        {
            out.insert(vlan, iface);
        }
    }
    out
}

fn emit_unnumbered_and_auto_ll_pair(
    node_a: &str,
    model_a: &hier_config_ir::NeutralConfig,
    if_a: &hier_config_ir::NeutralInterface,
    node_b: &str,
    model_b: &hier_config_ir::NeutralConfig,
    if_b: &hier_config_ir::NeutralInterface,
    edges: &mut BTreeSet<Layer3Edge>,
) {
    let ep_a = NodeInterface::new(node_a, if_a.name.as_str());
    let ep_b = NodeInterface::new(node_b, if_b.name.as_str());
    let (vrf_a, vrf_b) = (
        if_a.vrf().unwrap_or(DEFAULT_VRF),
        if_b.vrf().unwrap_or(DEFAULT_VRF),
    );

    let has_v4 = edges
        .iter()
        .any(|e| e.node1 == ep_a && e.node2 == ep_b && e.ip1.is_ipv4());
    if !has_v4
        && let (Some(ip_a), Some(ip_b)) = (
            resolve_unnumbered_or_rfc5549_ipv4(node_a, model_a, if_a),
            resolve_unnumbered_or_rfc5549_ipv4(node_b, model_b, if_b),
        )
        && ip_a != ip_b
        && let (Ok(pfx_a), Ok(pfx_b)) = (Ipv4Prefix::new(ip_a, 32), Ipv4Prefix::new(ip_b, 32))
    {
        insert_bidir_l3(
            edges,
            (&ep_a, IpAddr::V4(ip_a), IpPrefix::V4(pfx_b), vrf_a),
            (&ep_b, IpAddr::V4(ip_b), IpPrefix::V4(pfx_a), vrf_b),
        );
    }

    let has_v6 = edges
        .iter()
        .any(|e| e.node1 == ep_a && e.node2 == ep_b && e.ip1.is_ipv6());
    if !has_v6
        && needs_auto_link_local_ipv6(model_a, if_a)
        && needs_auto_link_local_ipv6(model_b, if_b)
    {
        let ll_a = explicit_or_deterministic_link_local_ipv6(node_a, if_a);
        let ll_b = explicit_or_deterministic_link_local_ipv6(node_b, if_b);
        if ll_a != ll_b
            && let Ok(canon) =
                Ipv6Prefix::new(std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 64)
        {
            let pfx = IpPrefix::V6(canon);
            insert_bidir_l3(
                edges,
                (&ep_a, IpAddr::V6(ll_a), pfx, vrf_a),
                (&ep_b, IpAddr::V6(ll_b), pfx, vrf_b),
            );
        }
    }
}

fn resolve_routed_unnumbered_iface<'a>(
    model: &'a hier_config_ir::NeutralConfig,
    ifname: &str,
) -> Option<&'a hier_config_ir::NeutralInterface> {
    let mut cur = model.interfaces.get(ifname)?;
    if !cur.is_enabled() {
        return None;
    }
    for _ in 0..4 {
        let Some(bundle) = cur.bundle_id() else {
            break;
        };
        cur = model.interfaces.get(bundle)?;
        if !cur.is_enabled() {
            return None;
        }
    }
    (!is_switchport_l2(cur)).then_some(cur)
}

fn resolve_donor_ipv4(
    model: &hier_config_ir::NeutralConfig,
    iface: &hier_config_ir::NeutralInterface,
) -> Option<Ipv4Addr> {
    model
        .interfaces
        .get(iface.unnumbered_donor()?)
        .filter(|d| d.is_enabled())
        .and_then(|d| d.ipv4_addresses().first())
        .map(|p| p.addr())
}

fn resolve_unnumbered_or_rfc5549_ipv4(
    node: &str,
    model: &hier_config_ir::NeutralConfig,
    iface: &hier_config_ir::NeutralInterface,
) -> Option<Ipv4Addr> {
    if let Some(ip) = resolve_donor_ipv4(model, iface) {
        return Some(ip);
    }
    if !iface.ipv4_forwarding_enabled() {
        return None;
    }
    let iface_vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
    if let Some(lo_ip) = model
        .interfaces
        .values()
        .filter(|i| {
            i.is_enabled()
                && is_loopback_interface_name(&i.name)
                && i.vrf().unwrap_or(DEFAULT_VRF) == iface_vrf
        })
        .find_map(|i| i.ipv4_addresses().first().map(|p| p.addr()))
    {
        return Some(lo_ip);
    }
    if let Some(lo_ip) = model
        .interfaces
        .values()
        .filter(|i| i.is_enabled() && is_loopback_interface_name(&i.name))
        .find_map(|i| i.ipv4_addresses().first().map(|p| p.addr()))
    {
        return Some(lo_ip);
    }
    Some(deterministic_rfc3927_ipv4(node, &iface.name))
}

fn deterministic_rfc3927_ipv4(node: &str, interface: &str) -> Ipv4Addr {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in node
        .bytes()
        .chain(std::iter::once(b':'))
        .chain(interface.bytes())
    {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let bytes = hash.to_be_bytes();
    let b2 = bytes[6].clamp(1, 254);
    let b3 = bytes[7].clamp(1, 254);
    Ipv4Addr::new(169, 254, b2, b3)
}

fn needs_auto_link_local_ipv6(
    model: &hier_config_ir::NeutralConfig,
    iface: &hier_config_ir::NeutralInterface,
) -> bool {
    has_bgp_interface_neighbor(model, &iface.name)
        || iface.ospfv3().is_some()
        || iface.isis().is_some()
        || iface.ipv4_forwarding_enabled()
}

fn explicit_or_deterministic_link_local_ipv6(
    node: &str,
    iface: &hier_config_ir::NeutralInterface,
) -> std::net::Ipv6Addr {
    iface
        .ipv6_addresses()
        .iter()
        .map(|p| p.addr())
        .find(std::net::Ipv6Addr::is_unicast_link_local)
        .unwrap_or_else(|| deterministic_link_local_ipv6(node, &iface.name))
}

fn has_bgp_interface_neighbor(model: &hier_config_ir::NeutralConfig, ifname: &str) -> bool {
    model
        .routing
        .bgp_processes
        .iter()
        .any(|b| b.interface_neighbors.contains_key(ifname))
}

/// Computes a deterministic RFC 4291 `fe80::/64` link-local IPv6 address for `(node, interface)`.
#[must_use]
pub fn deterministic_link_local_ipv6(node: &str, interface: &str) -> std::net::Ipv6Addr {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in node
        .bytes()
        .chain(std::iter::once(b':'))
        .chain(interface.bytes())
    {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let bytes = hash.to_be_bytes();
    let s4 = u16::from_be_bytes([bytes[0], bytes[1]]) | 1;
    let s5 = u16::from_be_bytes([bytes[2], bytes[3]]);
    let s6 = u16::from_be_bytes([bytes[4], bytes[5]]);
    let s7 = u16::from_be_bytes([bytes[6], bytes[7]]) | 1;
    std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, s4, s5, s6, s7)
}

fn parent_physical_interface(interface: &str) -> Option<&str> {
    let (parent, _unit) = interface.rsplit_once('.')?;
    if parent.is_empty()
        || parent.eq_ignore_ascii_case("irb")
        || parent.eq_ignore_ascii_case("vlan")
    {
        return None;
    }
    Some(parent)
}
