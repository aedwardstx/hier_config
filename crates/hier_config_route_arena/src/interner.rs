//! Immutable bijective string-to-ordinal interner mapping device, VRF, and
//! interface names to dense `Copy` integer IDs.

use std::collections::BTreeMap;

use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use rustc_hash::FxHashMap;

use crate::route_arena::PackedVrfRib;

/// Interned dense `u32` ordinal for a device or host name in a dataplane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub u32);

/// Interned dense `u32` ordinal for a `(NodeId, vrf)` pair in a dataplane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GlobalVrfId(pub u32);

/// Interned dense `u32` ordinal for a `(NodeId, interface)` pair in a dataplane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GlobalIfaceId(pub u32);

/// Immutable bijective string-to-ordinal interner attached to a dataplane.
///
/// Maps device/host names → [`NodeId`], `(NodeId, vrf)` → [`GlobalVrfId`], and
/// `(NodeId, interface)` → [`GlobalIfaceId`] so control-plane and symbolic
/// propagation loops use zero-allocation `Copy` integer keys.
#[derive(Debug, Clone)]
pub struct DataplaneInterner {
    node_names: Vec<String>,
    node_ids: FxHashMap<String, NodeId>,
    vrf_parts: Vec<(NodeId, String)>,
    vrf_by_node: Vec<FxHashMap<String, GlobalVrfId>>,
    iface_parts: Vec<(NodeId, String)>,
    iface_by_node: Vec<FxHashMap<String, GlobalIfaceId>>,
}

impl DataplaneInterner {
    fn new() -> Self {
        Self {
            node_names: Vec::new(),
            node_ids: FxHashMap::default(),
            vrf_parts: Vec::new(),
            vrf_by_node: Vec::new(),
            iface_parts: Vec::new(),
            iface_by_node: Vec::new(),
        }
    }

    fn intern_node(&mut self, name: &str) -> NodeId {
        if let Some(&id) = self.node_ids.get(name) {
            return id;
        }
        let id = NodeId(u32::try_from(self.node_names.len()).expect("NodeId overflow"));
        let owned = name.to_owned();
        self.node_names.push(owned.clone());
        self.node_ids.insert(owned, id);
        self.vrf_by_node.push(FxHashMap::default());
        self.iface_by_node.push(FxHashMap::default());
        id
    }

    fn intern_vrf(&mut self, node: NodeId, vrf: &str) -> GlobalVrfId {
        let map = &mut self.vrf_by_node[node.0 as usize];
        if let Some(&id) = map.get(vrf) {
            return id;
        }
        let id = GlobalVrfId(u32::try_from(self.vrf_parts.len()).expect("GlobalVrfId overflow"));
        let owned = vrf.to_owned();
        self.vrf_parts.push((node, owned.clone()));
        map.insert(owned, id);
        id
    }

    fn intern_iface(&mut self, node: NodeId, iface: &str) -> GlobalIfaceId {
        let map = &mut self.iface_by_node[node.0 as usize];
        if let Some(&id) = map.get(iface) {
            return id;
        }
        let id =
            GlobalIfaceId(u32::try_from(self.iface_parts.len()).expect("GlobalIfaceId overflow"));
        let owned = iface.to_owned();
        self.iface_parts.push((node, owned.clone()));
        map.insert(owned, id);
        id
    }

    /// Constructs a [`DataplaneInterner`] from snapshot, topology, and packed RIB maps.
    #[must_use]
    pub fn from_parts(
        snapshot: &NetworkSnapshot,
        topology: &SynthesizedTopology,
        packed_ribs: &BTreeMap<String, BTreeMap<String, PackedVrfRib>>,
    ) -> Self {
        let mut interner = Self::new();
        for (name, dev) in snapshot.devices() {
            let nid = interner.intern_node(name);
            interner.intern_vrf(nid, hier_config_ir::DEFAULT_VRF);
            for vrf_name in dev.neutral.vrfs.keys() {
                interner.intern_vrf(nid, vrf_name);
            }
            for (if_name, iface) in &dev.neutral.interfaces {
                interner.intern_iface(nid, if_name);
                if let Some(vrf_name) = iface.vrf() {
                    interner.intern_vrf(nid, vrf_name);
                }
            }
        }
        for (name, host) in snapshot.hosts() {
            let nid = interner.intern_node(name);
            interner.intern_vrf(nid, hier_config_ir::DEFAULT_VRF);
            interner.intern_vrf(nid, host.effective_vrf());
            interner.intern_iface(nid, &host.interface);
        }
        for (node, vrfs) in packed_ribs {
            let nid = interner.intern_node(node);
            for vrf in vrfs.keys() {
                interner.intern_vrf(nid, vrf);
            }
        }
        for edge in topology.layer3.edges() {
            let n1 = interner.intern_node(&edge.node1.node);
            interner.intern_vrf(n1, &edge.vrf);
            interner.intern_iface(n1, &edge.node1.interface);
            let n2 = interner.intern_node(&edge.node2.node);
            interner.intern_vrf(n2, &edge.vrf);
            interner.intern_iface(n2, &edge.node2.interface);
        }
        for te in &topology.tunnel_edges {
            let n1 = interner.intern_node(&te.node1.node);
            interner.intern_vrf(n1, &te.vrf);
            interner.intern_iface(n1, &te.node1.interface);
            let n2 = interner.intern_node(&te.node2.node);
            interner.intern_vrf(n2, &te.vrf);
            interner.intern_iface(n2, &te.node2.interface);
        }
        interner
    }

    /// Returns the [`NodeId`] for `name`, if present.
    pub fn node_id(&self, name: &str) -> Option<NodeId> {
        self.node_ids.get(name).copied()
    }

    /// Returns the device or host name for `id`.
    pub fn node_name(&self, id: NodeId) -> &str {
        &self.node_names[id.0 as usize]
    }

    /// Total number of interned nodes.
    pub const fn node_count(&self) -> usize {
        self.node_names.len()
    }

    /// Returns the [`GlobalVrfId`] for `(node, vrf)`, if present.
    pub fn vrf_id(&self, node: NodeId, vrf: &str) -> Option<GlobalVrfId> {
        self.vrf_by_node.get(node.0 as usize)?.get(vrf).copied()
    }

    /// Returns the [`GlobalVrfId`] for `(node, vrf)` by string names without allocation.
    pub fn vrf_id_by_name(&self, node: &str, vrf: &str) -> Option<GlobalVrfId> {
        let nid = self.node_id(node)?;
        self.vrf_id(nid, vrf)
    }

    /// Returns `(NodeId, vrf_name)` for `id`.
    pub fn vrf_parts(&self, id: GlobalVrfId) -> (NodeId, &str) {
        let (nid, name) = &self.vrf_parts[id.0 as usize];
        (*nid, name.as_str())
    }

    /// Total number of interned `(node, vrf)` pairs.
    pub const fn vrf_count(&self) -> usize {
        self.vrf_parts.len()
    }

    /// Returns the [`GlobalIfaceId`] for `(node, iface)`, if present.
    pub fn iface_id(&self, node: NodeId, iface: &str) -> Option<GlobalIfaceId> {
        self.iface_by_node.get(node.0 as usize)?.get(iface).copied()
    }

    /// Returns the [`GlobalIfaceId`] for `(node, iface)` by string names without allocation.
    pub fn iface_id_by_name(&self, node: &str, iface: &str) -> Option<GlobalIfaceId> {
        let nid = self.node_id(node)?;
        self.iface_id(nid, iface)
    }

    /// Returns `(NodeId, iface_name)` for `id`.
    pub fn iface_parts(&self, id: GlobalIfaceId) -> (NodeId, &str) {
        let (nid, name) = &self.iface_parts[id.0 as usize];
        (*nid, name.as_str())
    }

    /// Total number of interned `(node, interface)` pairs.
    pub const fn iface_count(&self) -> usize {
        self.iface_parts.len()
    }

    /// Approximate heap bytes occupied by this interner's tables and interned names.
    #[must_use]
    pub fn approx_bytes(&self) -> usize {
        let node_bytes: usize = self.node_names.iter().map(String::len).sum::<usize>()
            + self.node_names.capacity() * size_of::<String>()
            + self.node_ids.capacity() * (size_of::<String>() + size_of::<NodeId>());
        let vrf_bytes: usize = self.vrf_parts.iter().map(|(_, s)| s.len()).sum::<usize>()
            + self.vrf_parts.capacity() * size_of::<(NodeId, String)>()
            + self
                .vrf_by_node
                .iter()
                .map(|m| m.capacity() * (size_of::<String>() + size_of::<GlobalVrfId>()))
                .sum::<usize>();
        let iface_bytes: usize = self.iface_parts.iter().map(|(_, s)| s.len()).sum::<usize>()
            + self.iface_parts.capacity() * size_of::<(NodeId, String)>()
            + self
                .iface_by_node
                .iter()
                .map(|m| m.capacity() * (size_of::<String>() + size_of::<GlobalIfaceId>()))
                .sum::<usize>();
        node_bytes + vrf_bytes + iface_bytes
    }
}
