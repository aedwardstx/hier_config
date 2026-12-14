//! Layer 2 switching, LAG/Port-Channel aggregation, 802.1Q VLAN intersection,
//! SVI attachment, and broadcast-domain synthesis.

use crate::advanced::{match_vlan_rewrite_pairs, mlag_member_l2_edges, synthesize_mlag_pairs};
use crate::layer1::{Layer1Topology, canonical_interfaces_match, canonicalize_interface_name};
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use crate::stp::StpTopology;
use hier_config_ir::{NeutralInterface, SwitchportMode};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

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

/// Returns `true` if `iface` is an active Layer 3 boundary interface rather than
/// a Layer 2 switchport or LAG member.
///
/// An interface qualifies when it is administratively enabled, not a member of a
/// LAG bundle, not configured in `Access` or `Trunk` switchport mode, and is
/// explicitly `Routed`, carries at least one IPv4/IPv6 address, or terminates a
/// tunnel.
#[must_use]
pub const fn is_l3_boundary_interface(iface: &NeutralInterface) -> bool {
    if !iface.enabled || iface.bundle_id.is_some() {
        return false;
    }
    if matches!(
        iface.switchport_mode,
        Some(SwitchportMode::Access | SwitchportMode::Trunk)
    ) {
        return false;
    }
    matches!(iface.switchport_mode, Some(SwitchportMode::Routed))
        || !iface.ipv4_addresses.is_empty()
        || !iface.ipv6_addresses.is_empty()
        || iface.tunnel.is_some()
}

/// Synthesized Layer 2 topology containing inter-device L2 edges, LAG member
/// resolution, and connected L2 broadcast domains.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Layer2Topology {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    edges: BTreeSet<Layer2Edge>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    logical_interfaces: BTreeMap<String, BTreeMap<String, NodeInterface>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    broadcast_domains: Vec<BTreeSet<NodeInterface>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    broadcast_domain_vlans: Vec<Option<u16>>,
    #[serde(default, skip_serializing_if = "StpTopology::is_empty")]
    stp: StpTopology,
    #[serde(skip)]
    endpoint_to_domains: HashMap<NodeInterface, Vec<u32>>,
}

impl PartialEq for Layer2Topology {
    fn eq(&self, other: &Self) -> bool {
        self.edges == other.edges
            && self.logical_interfaces == other.logical_interfaces
            && self.broadcast_domains == other.broadcast_domains
            && self.stp == other.stp
    }
}

impl Eq for Layer2Topology {}

impl Layer2Topology {
    /// Creates an empty [`Layer2Topology`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            edges: BTreeSet::new(),
            logical_interfaces: BTreeMap::new(),
            broadcast_domains: Vec::new(),
            broadcast_domain_vlans: Vec::new(),
            stp: StpTopology::new(),
            endpoint_to_domains: HashMap::new(),
        }
    }

    /// Synthesizes the Layer 2 topology for `snapshot` given an optional active
    /// [`Layer1Topology`].
    ///
    /// When `active_l1` is `Some(l1)` and non-empty, inter-device Layer 2 edges
    /// are synthesized strictly along explicit Layer 1 edges (intersecting the
    /// L1-linked switchports/LAGs' allowed and native VLANs) rather than meshing
    /// unrelated devices that happen to share a VLAN ID across sites.
    pub fn synthesize(snapshot: &NetworkSnapshot, active_l1: Option<&Layer1Topology>) -> Self {
        let mut edges = BTreeSet::new();
        let mut logical_interfaces: BTreeMap<String, BTreeMap<String, NodeInterface>> =
            BTreeMap::new();
        let mut uf = UnionFind::default();

        // 1. Register intra-device VLAN domains (switchports + SVIs) for every device.
        register_intra_device_vlans(snapshot, &mut uf);

        // 2. Collapse physical L1 links across LAG bundles and compute candidate L2 edges.
        let mut raw_edges = BTreeSet::new();
        if let Some(l1) = active_l1 {
            let mut seen_logical_pairs: BTreeSet<(NodeInterface, NodeInterface)> = BTreeSet::new();
            for l1_edge in l1.edges() {
                let Some(ep1) = resolve_logical_interface(snapshot, &l1_edge.node1) else {
                    continue;
                };
                let Some(ep2) = resolve_logical_interface(snapshot, &l1_edge.node2) else {
                    continue;
                };
                if ep1 == ep2 {
                    continue;
                }
                logical_interfaces
                    .entry(l1_edge.node1.node.clone())
                    .or_default()
                    .insert(l1_edge.node1.interface.clone(), ep1.clone());
                logical_interfaces
                    .entry(l1_edge.node2.node.clone())
                    .or_default()
                    .insert(l1_edge.node2.interface.clone(), ep2.clone());

                let pair = if ep1 <= ep2 { (ep1, ep2) } else { (ep2, ep1) };
                if !seen_logical_pairs.insert(pair.clone()) {
                    continue;
                }
                connect_logical_link(snapshot, &pair.0, &pair.1, &mut raw_edges);
            }
        }

        // 2b. Run IEEE 802.1D/802.1w per-VLAN STP election and prune blocked alternate ports
        // before constructing L2 broadcast domains and L3 SVI adjacencies.
        let stp = if raw_edges.is_empty() {
            StpTopology::new()
        } else {
            StpTopology::synthesize(snapshot, &raw_edges)
        };
        for edge in raw_edges {
            let blocked1 = edge
                .node1
                .vlan
                .is_some_and(|v| stp.is_port_blocked(v, &edge.node1.node_interface()));
            let blocked2 = edge
                .node2
                .vlan
                .is_some_and(|v| stp.is_port_blocked(v, &edge.node2.node_interface()));
            if blocked1 || blocked2 {
                continue;
            }
            uf.union(&edge.node1, &edge.node2);
            edges.insert(edge);
        }

        // 3. Merge multi-chassis LAGs (MLAG / vPC) across peer-link domains.
        if snapshot.devices().values().any(|d| d.model.mlag.is_some()) {
            let mlag_pairs = synthesize_mlag_pairs(snapshot, active_l1);
            for mlag_edge in mlag_member_l2_edges(snapshot, &mlag_pairs) {
                uf.union(&mlag_edge.node1, &mlag_edge.node2);
                edges.insert(mlag_edge);
            }
        }

        let (broadcast_domains, broadcast_domain_vlans) = uf.into_broadcast_domains_with_vlans();
        let endpoint_to_domains = build_endpoint_to_domains(&broadcast_domains);

        Self {
            edges,
            logical_interfaces,
            broadcast_domains,
            broadcast_domain_vlans,
            stp,
            endpoint_to_domains,
        }
    }

    /// Returns all directed inter-device Layer 2 edges.
    pub const fn edges(&self) -> &BTreeSet<Layer2Edge> {
        &self.edges
    }

    /// Returns `true` if there are no inter-device Layer 2 edges.
    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }

    /// Returns the number of directed inter-device Layer 2 edges.
    pub fn len(&self) -> usize {
        self.edges.len()
    }

    /// Resolves a physical [`NodeInterface`] to its logical interface (its
    /// parent LAG/Port-Channel bundle if aggregated, or itself otherwise).
    pub fn logical_interface(&self, physical: &NodeInterface) -> Option<&NodeInterface> {
        self.logical_interfaces
            .get(&physical.node)
            .and_then(|ifaces| ifaces.get(&physical.interface))
    }

    /// Returns all synthesized L2 broadcast domains as sets of participating
    /// [`NodeInterface`] endpoints.
    pub fn broadcast_domains(&self) -> &[BTreeSet<NodeInterface>] {
        &self.broadcast_domains
    }

    /// Returns the primary 802.1Q VLAN ID associated with broadcast domain `domain_id`, if any.
    #[must_use]
    pub fn broadcast_domain_vlan(&self, domain_id: usize) -> Option<u16> {
        if let Some(&vlan) = self.broadcast_domain_vlans.get(domain_id) {
            return vlan;
        }
        self.broadcast_domains.get(domain_id).and_then(|domain| {
            domain
                .iter()
                .filter_map(|ep| parse_svi_vlan(&ep.interface))
                .min()
        })
    }

    /// Returns the primary Layer 2 broadcast-domain ID for `ep`, if any.
    ///
    /// Uses the O(1) internal index when populated and falls back to scanning
    /// [`Self::broadcast_domains`] if the index is empty after deserialization.
    #[must_use]
    pub fn broadcast_domain_id(&self, ep: &NodeInterface) -> Option<u32> {
        if self.endpoint_to_domains.is_empty() && !self.broadcast_domains.is_empty() {
            return self
                .broadcast_domains
                .iter()
                .enumerate()
                .find_map(|(idx, domain)| {
                    domain
                        .contains(ep)
                        .then(|| u32::try_from(idx).ok())
                        .flatten()
                });
        }
        self.endpoint_to_domains
            .get(ep)
            .and_then(|ids| ids.first().copied())
    }

    pub(crate) fn for_each_broadcast_domain_id(&self, ep: &NodeInterface, mut f: impl FnMut(u32)) {
        if self.endpoint_to_domains.is_empty() && !self.broadcast_domains.is_empty() {
            for (idx, domain) in self.broadcast_domains.iter().enumerate() {
                if domain.contains(ep)
                    && let Ok(dom_id) = u32::try_from(idx)
                {
                    f(dom_id);
                }
            }
            return;
        }
        if let Some(ids) = self.endpoint_to_domains.get(ep) {
            for &dom_id in ids {
                f(dom_id);
            }
        }
    }

    /// Returns `true` if `a` and `b` share at least one Layer 2 broadcast domain.
    #[must_use]
    pub fn in_same_broadcast_domain(&self, a: &NodeInterface, b: &NodeInterface) -> bool {
        if self.endpoint_to_domains.is_empty() && !self.broadcast_domains.is_empty() {
            return self
                .broadcast_domains
                .iter()
                .any(|domain| domain.contains(a) && domain.contains(b));
        }
        let (Some(da), Some(db)) = (
            self.endpoint_to_domains.get(a),
            self.endpoint_to_domains.get(b),
        ) else {
            return false;
        };
        if da.len() == 1 && db.len() == 1 {
            return da[0] == db[0];
        }
        sorted_slices_intersect(da, db)
    }

    /// Returns the converged per-VLAN Spanning Tree Protocol topology.
    #[must_use]
    pub const fn stp(&self) -> &StpTopology {
        &self.stp
    }

    /// Computes explicit Layer 3 boundary metadata for every synthesized Layer 2
    /// broadcast domain in `snapshot`.
    #[must_use]
    pub fn broadcast_domain_boundaries(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> Vec<BroadcastDomainBoundary> {
        self.broadcast_domains
            .iter()
            .enumerate()
            .map(|(domain_id, endpoints)| {
                let vlan = self.broadcast_domain_vlan(domain_id);
                let l3_gateways = collect_domain_l3_gateways(snapshot, endpoints);
                let routed_perimeter_interfaces =
                    collect_domain_routed_perimeter(snapshot, endpoints);
                BroadcastDomainBoundary {
                    domain_id,
                    vlan,
                    endpoints: endpoints.clone(),
                    l3_gateways,
                    routed_perimeter_interfaces,
                }
            })
            .collect()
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
    let has_ip = !iface.ipv4_addresses.is_empty() || !iface.ipv6_addresses.is_empty();
    has_ip || dot1q_subinterface_vlans(snapshot, device_name, &iface.name).is_empty()
}

fn collect_domain_l3_gateways(
    snapshot: &NetworkSnapshot,
    endpoints: &BTreeSet<NodeInterface>,
) -> BTreeSet<NodeInterface> {
    let mut gateways = BTreeSet::new();
    for ep in endpoints {
        if let Some(iface) = snapshot.interface(ep)
            && is_effective_l3_interface(snapshot, &ep.node, iface)
        {
            gateways.insert(ep.clone());
        }
    }
    gateways
}

fn collect_domain_routed_perimeter(
    snapshot: &NetworkSnapshot,
    endpoints: &BTreeSet<NodeInterface>,
) -> BTreeSet<NodeInterface> {
    let domain_devices: BTreeSet<&str> = endpoints.iter().map(|ep| ep.node.as_str()).collect();
    let mut perimeter = BTreeSet::new();
    for device_name in domain_devices {
        let Some(device) = snapshot.device(device_name) else {
            continue;
        };
        for iface in device.model.interfaces.values() {
            if parse_svi_vlan(&iface.name).is_some() {
                continue;
            }
            if !is_effective_l3_interface(snapshot, device_name, iface) {
                continue;
            }
            let ep = NodeInterface::new(device_name, iface.name.as_str());
            if !endpoints.contains(&ep) {
                perimeter.insert(ep);
            }
        }
    }
    perimeter
}

fn build_endpoint_to_domains(
    broadcast_domains: &[BTreeSet<NodeInterface>],
) -> HashMap<NodeInterface, Vec<u32>> {
    let mut map: HashMap<NodeInterface, Vec<u32>> = HashMap::new();
    for (idx, domain) in broadcast_domains.iter().enumerate() {
        let Ok(dom_id) = u32::try_from(idx) else {
            continue;
        };
        for ep in domain {
            map.entry(ep.clone()).or_default().push(dom_id);
        }
    }
    map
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

/// Parses an SVI VLAN ID from canonical vendor SVI interface names such as
/// `Vlan10`, `vlan100`, `vlan.10`, or `irb.20`.
pub fn parse_svi_vlan(interface_name: &str) -> Option<u16> {
    let lower = interface_name.trim().to_ascii_lowercase();
    let digits = lower
        .strip_prefix("vlan.")
        .or_else(|| lower.strip_prefix("vlan"))
        .or_else(|| lower.strip_prefix("irb."))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let vlan = digits.parse::<u16>().ok()?;
    (1..=4094).contains(&vlan).then_some(vlan)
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
    if let Some((iface_name, iface)) = snapshot.resolve_interface(physical) {
        if !iface.enabled {
            return None;
        }
        if let Some(bundle_name) = &iface.bundle_id {
            let bundle_ep = NodeInterface::new(physical.node.clone(), bundle_name.clone());
            let (resolved_bundle_name, bundle_iface) = snapshot.resolve_interface(&bundle_ep)?;
            return bundle_iface.enabled.then(|| {
                NodeInterface::new(physical.node.clone(), resolved_bundle_name.to_string())
            });
        }
        return Some(NodeInterface::new(
            physical.node.clone(),
            iface_name.to_string(),
        ));
    }
    snapshot.resolve_enabled_endpoint(physical)
}

fn port_framing(snapshot: &NetworkSnapshot, endpoint: &NodeInterface) -> Option<PortFraming> {
    let Some(iface) = snapshot.interface(endpoint) else {
        return snapshot
            .is_interface_enabled(endpoint)
            .then_some(PortFraming::Untagged);
    };
    if !iface.enabled {
        return None;
    }
    interface_framing(snapshot, &endpoint.node, iface)
}

fn parse_dot1q_subinterface(iface: &NeutralInterface) -> Option<(&str, u16)> {
    if !matches!(iface.switchport_mode, None | Some(SwitchportMode::Routed)) {
        return None;
    }
    if parse_svi_vlan(&iface.name).is_some() {
        return None;
    }
    let vlan = iface.native_vlan?;
    let (parent, unit) = iface.name.rsplit_once('.')?;
    if parent.is_empty() || unit.is_empty() || !unit.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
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
    let parent_canon = canonicalize_interface_name(parent_name);
    device
        .model
        .interfaces
        .values()
        .filter(|child| child.enabled && child.bundle_id.is_none())
        .filter_map(|child| {
            let (parent, vlan) = parse_dot1q_subinterface(child)?;
            let matches_parent = parent.eq_ignore_ascii_case(parent_name)
                || canonical_interfaces_match(&canonicalize_interface_name(parent), &parent_canon);
            (matches_parent && snapshot.is_vlan_active(device_name, vlan)).then_some(vlan)
        })
        .collect()
}

fn interface_framing(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    iface: &NeutralInterface,
) -> Option<PortFraming> {
    match iface.switchport_mode {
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
        Some(SwitchportMode::Access) => {
            let vlan = iface.access_vlan.unwrap_or(1);
            snapshot
                .is_vlan_active(device_name, vlan)
                .then_some(PortFraming::Access { vlan })
        }
        Some(SwitchportMode::Trunk) => {
            let raw_native = iface.native_vlan.unwrap_or(1);
            let native_vlan =
                if iface.allowed_vlans.is_empty() || iface.allowed_vlans.contains(&raw_native) {
                    snapshot
                        .is_vlan_active(device_name, raw_native)
                        .then_some(raw_native)
                } else {
                    None
                };

            let tagged_vlans = if iface.allowed_vlans.is_empty() {
                snapshot.device(device_name).map_or_default(|dev| {
                    dev.model
                        .vlans
                        .values()
                        .filter(|v| v.active && Some(v.id) != native_vlan)
                        .map(|v| v.id)
                        .collect()
                })
            } else {
                iface
                    .allowed_vlans
                    .iter()
                    .copied()
                    .filter(|&v| Some(v) != native_vlan && snapshot.is_vlan_active(device_name, v))
                    .collect()
            };

            Some(PortFraming::Trunk {
                native_vlan,
                tagged_vlans,
            })
        }
    }
}

fn register_dot1q_subinterface(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    iface: &NeutralInterface,
    parent: &str,
    sub_vlan: u16,
    uf: &mut UnionFind,
) {
    if !snapshot.is_vlan_active(device_name, sub_vlan) {
        return;
    }
    // Routed dot1q subinterfaces terminate a single parent trunk's VLAN
    // at Layer 3 and must never bridge into the device's L2 switchport
    // VLAN table or into other routed parents carrying the same VLAN ID.
    let sub_node = Layer2Node::new(device_name.to_string(), iface.name.clone(), Some(sub_vlan));
    uf.ensure(sub_node.clone());
    if let Some((parent_name, parent_iface)) =
        snapshot.resolve_interface(&NodeInterface::new(device_name, parent))
        && parent_iface.enabled
        && parent_iface.bundle_id.is_none()
    {
        let parent_node = Layer2Node::new(
            device_name.to_string(),
            parent_name.to_string(),
            Some(sub_vlan),
        );
        uf.union(&sub_node, &parent_node);
    }
}

fn register_intra_device_vlans(snapshot: &NetworkSnapshot, uf: &mut UnionFind) {
    for (device_name, device) in snapshot.devices() {
        let mut vlan_members: BTreeMap<u16, Vec<Layer2Node>> = BTreeMap::new();

        for iface in device.model.interfaces.values() {
            if !iface.enabled || iface.bundle_id.is_some() {
                continue;
            }

            if let Some(svi_vlan) = parse_svi_vlan(&iface.name) {
                if snapshot.is_vlan_active(device_name, svi_vlan) {
                    let node =
                        Layer2Node::new(device_name.clone(), iface.name.clone(), Some(svi_vlan));
                    uf.ensure(node.clone());
                    vlan_members.entry(svi_vlan).or_default().push(node);
                }
                continue;
            }

            if let Some((parent, sub_vlan)) = parse_dot1q_subinterface(iface) {
                register_dot1q_subinterface(snapshot, device_name, iface, parent, sub_vlan, uf);
                continue;
            }

            if !matches!(
                iface.switchport_mode,
                Some(SwitchportMode::Access | SwitchportMode::Trunk)
            ) {
                continue;
            }

            match interface_framing(snapshot, device_name, iface) {
                Some(PortFraming::Access { vlan }) => {
                    let node = Layer2Node::new(device_name.clone(), iface.name.clone(), Some(vlan));
                    uf.ensure(node.clone());
                    vlan_members.entry(vlan).or_default().push(node);
                }
                Some(PortFraming::Trunk {
                    native_vlan,
                    tagged_vlans,
                }) => {
                    if let Some(nv) = native_vlan {
                        let node =
                            Layer2Node::new(device_name.clone(), iface.name.clone(), Some(nv));
                        uf.ensure(node.clone());
                        vlan_members.entry(nv).or_default().push(node);
                    }
                    for vlan in tagged_vlans {
                        let node =
                            Layer2Node::new(device_name.clone(), iface.name.clone(), Some(vlan));
                        uf.ensure(node.clone());
                        vlan_members.entry(vlan).or_default().push(node);
                    }
                }
                Some(PortFraming::Untagged) | None => {}
            }
        }

        for members in vlan_members.values() {
            if let Some((first, rest)) = members.split_first() {
                for other in rest {
                    uf.union(first, other);
                }
            }
        }
    }
}

fn connect_logical_link(
    snapshot: &NetworkSnapshot,
    ep1: &NodeInterface,
    ep2: &NodeInterface,
    edges: &mut BTreeSet<Layer2Edge>,
) {
    let Some(f1) = port_framing(snapshot, ep1) else {
        return;
    };
    let Some(f2) = port_framing(snapshot, ep2) else {
        return;
    };

    let mut add_pair = |v1: Option<u16>, v2: Option<u16>| {
        let n1 = Layer2Node::from_endpoint(ep1, v1);
        let n2 = Layer2Node::from_endpoint(ep2, v2);
        edges.insert(Layer2Edge::new(n1.clone(), n2.clone()));
        edges.insert(Layer2Edge::new(n2, n1));
    };

    let has_rewrite = snapshot
        .interface(ep1)
        .is_some_and(|i| i.vlan_rewrite.is_some())
        || snapshot
            .interface(ep2)
            .is_some_and(|i| i.vlan_rewrite.is_some());
    if has_rewrite {
        for (v1, v2) in match_vlan_rewrite_pairs(snapshot, ep1, ep2) {
            add_pair(v1, v2);
        }
        return;
    }

    match (f1, f2) {
        (PortFraming::Untagged, PortFraming::Untagged) => add_pair(None, None),
        (PortFraming::Untagged, PortFraming::Access { vlan }) => add_pair(None, Some(vlan)),
        (PortFraming::Access { vlan }, PortFraming::Untagged) => add_pair(Some(vlan), None),
        (
            PortFraming::Untagged,
            PortFraming::Trunk {
                native_vlan: Some(nv),
                ..
            },
        ) => {
            add_pair(None, Some(nv));
        }
        (
            PortFraming::Trunk {
                native_vlan: Some(nv),
                ..
            },
            PortFraming::Untagged,
        ) => {
            add_pair(Some(nv), None);
        }
        (PortFraming::Access { vlan: v1 }, PortFraming::Access { vlan: v2 }) => {
            add_pair(Some(v1), Some(v2));
        }
        (
            PortFraming::Access { vlan: v1 },
            PortFraming::Trunk {
                native_vlan: Some(nv2),
                ..
            },
        ) => {
            add_pair(Some(v1), Some(nv2));
        }
        (
            PortFraming::Trunk {
                native_vlan: Some(nv1),
                ..
            },
            PortFraming::Access { vlan: v2 },
        ) => {
            add_pair(Some(nv1), Some(v2));
        }
        (
            PortFraming::Trunk {
                native_vlan: nv1,
                tagged_vlans: t1,
            },
            PortFraming::Trunk {
                native_vlan: nv2,
                tagged_vlans: t2,
            },
        ) => {
            // Native VLANs on a trunk-to-trunk link bridge untagged traffic only
            // when both ends agree on the same native VLAN.
            if let (Some(n1), Some(n2)) = (nv1, nv2)
                && n1 == n2
            {
                add_pair(Some(n1), Some(n2));
            }
            for &vlan in t1.intersection(&t2) {
                add_pair(Some(vlan), Some(vlan));
            }
        }
        _ => {}
    }
}

#[derive(Debug, Default)]
struct UnionFind {
    index: BTreeMap<Layer2Node, usize>,
    nodes: Vec<Layer2Node>,
    parent: Vec<usize>,
}

impl UnionFind {
    fn ensure(&mut self, node: Layer2Node) -> usize {
        if let Some(&id) = self.index.get(&node) {
            return id;
        }
        let id = self.nodes.len();
        self.nodes.push(node.clone());
        self.index.insert(node, id);
        self.parent.push(id);
        id
    }

    fn find(&mut self, mut id: usize) -> usize {
        while self.parent[id] != id {
            let grand = self.parent[self.parent[id]];
            self.parent[id] = grand;
            id = grand;
        }
        id
    }

    fn union(&mut self, a: &Layer2Node, b: &Layer2Node) {
        let ra = self.ensure(a.clone());
        let rb = self.ensure(b.clone());
        let root_a = self.find(ra);
        let root_b = self.find(rb);
        if root_a != root_b {
            if root_a < root_b {
                self.parent[root_b] = root_a;
            } else {
                self.parent[root_a] = root_b;
            }
        }
    }

    fn into_broadcast_domains_with_vlans(
        mut self,
    ) -> (Vec<BTreeSet<NodeInterface>>, Vec<Option<u16>>) {
        let mut grouped: BTreeMap<usize, (BTreeSet<NodeInterface>, Option<u16>)> = BTreeMap::new();
        for id in 0..self.nodes.len() {
            let root = self.find(id);
            let node = &self.nodes[id];
            let iface = node.node_interface();
            let entry = grouped.entry(root).or_default();
            entry.0.insert(iface);
            if let Some(vlan) = node.vlan {
                entry.1 = Some(entry.1.map_or(vlan, |existing| existing.min(vlan)));
            }
        }
        let mut domains: Vec<(BTreeSet<NodeInterface>, Option<u16>)> =
            grouped.into_values().collect();
        domains.sort_by(|a, b| a.0.cmp(&b.0));
        domains.into_iter().unzip()
    }
}
