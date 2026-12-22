//! Immutable multi-device network snapshot and host endpoint definitions.

use crate::acl_intern::{AclMemoryStats, FleetPolicyStats, FleetPolicyStore, SnapshotAclCache};
use crate::advanced::{
    IpOwners, MlagPeerPair, TunnelEdge, VxlanEdge, failed_ipsec_tunnel_interfaces,
    synthesize_mlag_pairs, synthesize_tunnel_edges, synthesize_vxlan_edges,
};
use crate::fact_bundle::{
    EndpointLocation, FactBundleReport, OperationalFactBundle, apply_fact_bundle_to_snapshot,
};
use crate::layer1::{Layer1Topology, TopologyEndpointTable, canonicalize_interface_name};
use crate::layer2::{
    EffectiveSwitchportSettings, Layer2Topology, effective_switchport_settings,
    is_svi_operationally_up, parse_svi_vlan, split_numeric_subinterface,
};
use crate::layer3::{Layer3NeighborRef, Layer3Topology, VrfUnderlayComponents};
use crate::nfv_sdwan::{SdWanOverlayEdge, synthesize_sdwan_overlay_edges};
use crate::stp::StpTopology;
use hier_config_core::Platform;
use hier_config_ir::{
    AclStore, BgpOrigin, CanonicalIpv4Acl, CanonicalIpv6Acl, DEFAULT_VRF, IpAccessList, IpPrefix,
    Ipv4Prefix, Ipv6AccessList, Ipv6Prefix, NeutralConfig, NeutralDeviceConfig, NeutralInterface,
    TrackKind, VtpMode,
};
pub use hier_config_ir::{IsdbServiceEndpoint, RuntimeResolutions};
use rustc_hash::{FxBuildHasher, FxHashMap};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

pub(crate) const fn default_true() -> bool {
    true
}

fn default_host_interface() -> String {
    "eth0".to_string()
}

/// Canonical `(node, interface)` pair identifying a single endpoint in a
/// network snapshot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeInterface {
    /// Device or host name in [`NetworkSnapshot`].
    pub node: String,
    /// Canonical interface name on `node`.
    pub interface: String,
}

impl NodeInterface {
    /// Creates a new [`NodeInterface`] endpoint identifier.
    pub fn new(node: impl Into<String>, interface: impl Into<String>) -> Self {
        Self {
            node: node.into(),
            interface: interface.into(),
        }
    }
}

impl fmt::Display for NodeInterface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}[{}]", self.node, self.interface)
    }
}

/// End-host endpoint attached to the network snapshot (Batfish `hosts/*.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEndpoint {
    /// Unique host name in [`NetworkSnapshot`].
    pub name: String,
    /// Host network interface name (defaults to `eth0`).
    #[serde(default = "default_host_interface")]
    pub interface: String,
    /// Configured IPv4 interface addresses with prefix lengths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_addresses: Vec<Ipv4Prefix>,
    /// Configured IPv6 interface addresses with prefix lengths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_addresses: Vec<Ipv6Prefix>,
    /// Optional default IPv4 gateway address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ipv4: Option<Ipv4Addr>,
    /// Optional default IPv6 gateway address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ipv6: Option<Ipv6Addr>,
    /// Optional VRF membership (`None` denotes [`DEFAULT_VRF`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Administrative status (`true` = up, `false` = down).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional host-local inbound IPv4 ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_ipv4_acl: Option<IpAccessList>,
    /// Optional host-local outbound IPv4 ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ipv4_acl: Option<IpAccessList>,
    /// Optional host-local inbound IPv6 ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_ipv6_acl: Option<Ipv6AccessList>,
    /// Optional host-local outbound IPv6 ACL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ipv6_acl: Option<Ipv6AccessList>,
}

macro_rules! host_setters {
    (
        push { $($(#[doc = $pd:literal])+ $pfn:ident($pty:ty) => $pfield:ident;)* }
        opt_const { $($(#[doc = $od:literal])+ $ofn:ident($oty:ty) => $ofield:ident;)* }
    ) => {
        $(
            $(#[doc = $pd])+
            #[must_use]
            pub fn $pfn(mut self, val: $pty) -> Self { self.$pfield.push(val); self }
        )*
        $(
            $(#[doc = $od])+
            #[must_use]
            pub const fn $ofn(mut self, val: $oty) -> Self { self.$ofield = Some(val); self }
        )*
    };
}

impl HostEndpoint {
    /// Creates an enabled [`HostEndpoint`] with the given name and interface.
    pub fn new(name: impl Into<String>, interface: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            interface: interface.into(),
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
            gateway_ipv4: None,
            gateway_ipv6: None,
            vrf: None,
            enabled: true,
            ingress_ipv4_acl: None,
            egress_ipv4_acl: None,
            ingress_ipv6_acl: None,
            egress_ipv6_acl: None,
        }
    }

    host_setters! {
        push {
            /// Appends an IPv4 address/prefix to this host interface.
            with_ipv4(Ipv4Prefix) => ipv4_addresses;
            /// Appends an IPv6 address/prefix to this host interface.
            with_ipv6(Ipv6Prefix) => ipv6_addresses;
        }
        opt_const {
            /// Sets the default IPv4 gateway for this host.
            with_gateway_ipv4(Ipv4Addr) => gateway_ipv4;
            /// Sets the default IPv6 gateway for this host.
            with_gateway_ipv6(Ipv6Addr) => gateway_ipv6;
        }
    }

    /// Sets the VRF for this host endpoint.
    #[must_use]
    pub fn with_vrf(mut self, vrf: impl Into<String>) -> Self {
        self.vrf = Some(vrf.into());
        self
    }

    /// Sets the administrative enabled status of this host endpoint.
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Returns the effective VRF name (falling back to [`DEFAULT_VRF`]).
    pub fn effective_vrf(&self) -> &str {
        self.vrf.as_deref().unwrap_or(DEFAULT_VRF)
    }

    /// Returns the [`NodeInterface`] identifying this host's interface.
    pub fn node_interface(&self) -> NodeInterface {
        NodeInterface::new(self.name.clone(), self.interface.clone())
    }
}

fn build_tunnel_edges_by_src(tunnel_edges: &[TunnelEdge]) -> FxHashMap<NodeInterface, Vec<usize>> {
    let mut index: FxHashMap<NodeInterface, Vec<usize>> = FxHashMap::default();
    for (idx, edge) in tunnel_edges.iter().enumerate() {
        index.entry(edge.node1.clone()).or_default().push(idx);
    }
    index
}

fn build_tunnel_edges_by_src_id(
    table: &TopologyEndpointTable,
    tunnel_edges: &[TunnelEdge],
) -> FxHashMap<u32, Vec<usize>> {
    let mut index: FxHashMap<u32, Vec<usize>> = FxHashMap::default();
    for (idx, edge) in tunnel_edges.iter().enumerate() {
        if let Some(id) = table.endpoint_id(&edge.node1) {
            index.entry(id.0).or_default().push(idx);
        }
    }
    index
}

fn build_vxlan_edges_by_node(vxlan_edges: &[VxlanEdge]) -> FxHashMap<String, Vec<usize>> {
    let mut index: FxHashMap<String, Vec<usize>> = FxHashMap::default();
    for (idx, edge) in vxlan_edges.iter().enumerate() {
        index.entry(edge.node1.clone()).or_default().push(idx);
    }
    index
}

fn build_shared_endpoint_table(
    layer1: Option<&Layer1Topology>,
    layer3: &Layer3Topology,
    tunnel_edges: &[TunnelEdge],
    vxlan_edges: &[VxlanEdge],
) -> Arc<TopologyEndpointTable> {
    let l1_eps = layer1.map_or(&[][..], |l1| l1.table().endpoints());
    let l3_eps = layer3.table().endpoints();
    let l3_vrfs = layer3.table().vrf_names();
    if l1_eps.is_empty() && l3_eps.is_empty() && tunnel_edges.is_empty() && vxlan_edges.is_empty() {
        return TopologyEndpointTable::empty();
    }
    let mut endpoints = Vec::with_capacity(l1_eps.len() + l3_eps.len() + tunnel_edges.len() * 2);
    endpoints.extend_from_slice(l1_eps);
    endpoints.extend_from_slice(l3_eps);
    for te in tunnel_edges {
        endpoints.push(te.node1.clone());
        endpoints.push(te.node2.clone());
    }
    let mut extra_nodes = Vec::with_capacity(vxlan_edges.len() * 2);
    for ve in vxlan_edges {
        extra_nodes.push(ve.node1.clone());
        extra_nodes.push(ve.node2.clone());
    }
    let mut vrfs = Vec::with_capacity(l3_vrfs.len() + tunnel_edges.len());
    vrfs.extend_from_slice(l3_vrfs);
    for te in tunnel_edges {
        vrfs.push(te.vrf.clone());
    }
    TopologyEndpointTable::from_sorted_parts(endpoints, extra_nodes, vrfs)
}

/// Complete synthesized L1, L2, and L3 topologies for a [`NetworkSnapshot`].
#[derive(Debug, Clone, Serialize)]
pub struct SynthesizedTopology {
    /// Active Layer 1 topology when explicit L1 wiring was supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer1: Option<Layer1Topology>,
    /// Derived Layer 2 switching, LAG, VLAN, and SVI broadcast-domain topology.
    pub layer2: Layer2Topology,
    /// Derived Layer 3 IPv4/IPv6 adjacency topology.
    pub layer3: Layer3Topology,
    /// Synthesized VXLAN L2/L3 VNI overlay edges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vxlan_edges: Vec<VxlanEdge>,
    /// Synthesized GRE / `IPsec` tunnel overlay edges.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnel_edges: Vec<TunnelEdge>,
    /// Pre-indexed `O(1)` lookup from source [`NodeInterface`] to indices into [`Self::tunnel_edges`].
    #[serde(skip)]
    pub tunnel_edges_by_src: FxHashMap<NodeInterface, Vec<usize>>,
    /// Synthesized MLAG / vPC peer-link domain pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mlag_pairs: Vec<MlagPeerPair>,
    /// Synthesized IP ownership table including elected VRRP/HSRP virtual IP owners.
    #[serde(default)]
    pub ip_owners: IpOwners,
    /// Synthesized SD-WAN overlay tunnel edges across matching transport colors.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sdwan_overlay_edges: Vec<SdWanOverlayEdge>,
    /// Converged per-VLAN Spanning Tree Protocol topology (shared with [`Layer2Topology`]).
    #[serde(default, skip_serializing_if = "is_stp_arc_empty")]
    pub stp: Arc<StpTopology>,
    /// `IPsec`-backed tunnel interfaces marked operationally down because their
    /// `IPsec` session failed to establish.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub down_ipsec_tunnels: BTreeSet<NodeInterface>,
    /// Shared compact interning table for endpoints, nodes, and VRFs across L1/L3/tunnels.
    #[serde(skip)]
    endpoint_table: Arc<TopologyEndpointTable>,
    /// Pre-indexed `O(1)` lookup from interned source endpoint ID to indices into [`Self::tunnel_edges`].
    #[serde(skip)]
    tunnel_edges_by_src_id: FxHashMap<u32, Vec<usize>>,
    /// Pre-indexed `O(1)` lookup from source node name to indices into [`Self::vxlan_edges`].
    #[serde(skip)]
    vxlan_edges_by_node: FxHashMap<String, Vec<usize>>,
}

impl PartialEq for SynthesizedTopology {
    fn eq(&self, other: &Self) -> bool {
        self.layer1 == other.layer1
            && self.layer2 == other.layer2
            && self.layer3 == other.layer3
            && self.vxlan_edges == other.vxlan_edges
            && self.tunnel_edges == other.tunnel_edges
            && self.mlag_pairs == other.mlag_pairs
            && self.ip_owners == other.ip_owners
            && self.sdwan_overlay_edges == other.sdwan_overlay_edges
            && self.stp == other.stp
            && self.down_ipsec_tunnels == other.down_ipsec_tunnels
    }
}

impl Eq for SynthesizedTopology {}

impl<'de> Deserialize<'de> for SynthesizedTopology {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct RawSynthesizedTopology {
            #[serde(default)]
            layer1: Option<Layer1Topology>,
            layer2: Layer2Topology,
            layer3: Layer3Topology,
            #[serde(default)]
            vxlan_edges: Vec<VxlanEdge>,
            #[serde(default)]
            tunnel_edges: Vec<TunnelEdge>,
            #[serde(default)]
            mlag_pairs: Vec<MlagPeerPair>,
            #[serde(default)]
            ip_owners: IpOwners,
            #[serde(default)]
            sdwan_overlay_edges: Vec<SdWanOverlayEdge>,
            #[serde(default)]
            stp: Arc<StpTopology>,
            #[serde(default)]
            down_ipsec_tunnels: BTreeSet<NodeInterface>,
        }
        let raw = RawSynthesizedTopology::deserialize(deserializer)?;
        Ok(Self::from_parts(
            raw.layer1,
            raw.layer2,
            &raw.layer3,
            raw.vxlan_edges,
            raw.tunnel_edges,
            raw.mlag_pairs,
            raw.ip_owners,
            raw.sdwan_overlay_edges,
            raw.stp,
            raw.down_ipsec_tunnels,
        ))
    }
}

impl SynthesizedTopology {
    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        layer1: Option<Layer1Topology>,
        layer2: Layer2Topology,
        layer3: &Layer3Topology,
        vxlan_edges: Vec<VxlanEdge>,
        tunnel_edges: Vec<TunnelEdge>,
        mlag_pairs: Vec<MlagPeerPair>,
        ip_owners: IpOwners,
        sdwan_overlay_edges: Vec<SdWanOverlayEdge>,
        stp: Arc<StpTopology>,
        down_ipsec_tunnels: BTreeSet<NodeInterface>,
    ) -> Self {
        let endpoint_table =
            build_shared_endpoint_table(layer1.as_ref(), layer3, &tunnel_edges, &vxlan_edges);
        let layer1 = layer1.map(|l1| l1.remap_to_table(Arc::clone(&endpoint_table)));
        let layer3 = layer3.remap_to_table(Arc::clone(&endpoint_table));
        let _ = layer3.underlay_components();
        let tunnel_edges_by_src = build_tunnel_edges_by_src(&tunnel_edges);
        let tunnel_edges_by_src_id = build_tunnel_edges_by_src_id(&endpoint_table, &tunnel_edges);
        let vxlan_edges_by_node = build_vxlan_edges_by_node(&vxlan_edges);
        Self {
            layer1,
            layer2,
            layer3,
            vxlan_edges,
            tunnel_edges,
            tunnel_edges_by_src,
            mlag_pairs,
            ip_owners,
            sdwan_overlay_edges,
            stp,
            down_ipsec_tunnels,
            endpoint_table,
            tunnel_edges_by_src_id,
            vxlan_edges_by_node,
        }
    }

    /// Rebuilds [`Self::tunnel_edges_by_src`] and interned tunnel/VXLAN indices.
    pub fn rebuild_tunnel_index(&mut self) {
        self.tunnel_edges_by_src = build_tunnel_edges_by_src(&self.tunnel_edges);
        self.tunnel_edges_by_src_id =
            build_tunnel_edges_by_src_id(&self.endpoint_table, &self.tunnel_edges);
        self.vxlan_edges_by_node = build_vxlan_edges_by_node(&self.vxlan_edges);
    }

    /// Replaces [`Self::tunnel_edges`] and refreshes [`Self::tunnel_edges_by_src`].
    pub fn set_tunnel_edges(&mut self, tunnel_edges: Vec<TunnelEdge>) {
        self.tunnel_edges = tunnel_edges;
        self.rebuild_tunnel_index();
    }

    /// Returns the interned dense `u32` endpoint ID for `ep`, if present in this topology.
    #[must_use]
    pub fn endpoint_id(&self, ep: &NodeInterface) -> Option<u32> {
        self.endpoint_table.endpoint_id(ep).map(|id| id.0)
    }

    /// Resolves an interned dense `u32` endpoint ID back to its [`NodeInterface`].
    #[must_use]
    pub fn endpoint_by_id(&self, id: u32) -> Option<&NodeInterface> {
        self.endpoint_table.endpoint_opt(id)
    }

    /// Returns a zero-allocation `O(1)` CSR iterator over outgoing Layer 3 neighbors
    /// from `(node, iface)` inside `vrf`.
    pub fn l3_neighbors_in_vrf<'a>(
        &'a self,
        node: &str,
        iface: &str,
        vrf: &'a str,
    ) -> impl Iterator<Item = Layer3NeighborRef<'a>> + 'a {
        self.layer3.neighbors_in_vrf(node, iface, vrf)
    }

    /// Returns an `O(1)`-indexed iterator over [`TunnelEdge`]s originating from `src`.
    pub fn tunnel_edges_from<'a>(
        &'a self,
        src: &NodeInterface,
    ) -> impl Iterator<Item = &'a TunnelEdge> + 'a {
        self.tunnel_edges_by_src
            .get(src)
            .into_iter()
            .flat_map(|indices| indices.iter().filter_map(|&idx| self.tunnel_edges.get(idx)))
    }

    /// Returns an `O(1)`-indexed iterator over [`TunnelEdge`]s originating from interned `src_id`.
    pub fn tunnel_edges_from_id(&self, src_id: u32) -> impl Iterator<Item = &TunnelEdge> {
        self.tunnel_edges_by_src_id
            .get(&src_id)
            .into_iter()
            .flat_map(|indices| indices.iter().filter_map(|&idx| self.tunnel_edges.get(idx)))
    }

    /// Returns an `O(1)`-indexed iterator over [`VxlanEdge`]s originating from `node`.
    pub fn vxlan_edges_from_node<'a>(
        &'a self,
        node: &str,
    ) -> impl Iterator<Item = &'a VxlanEdge> + 'a {
        self.vxlan_edges_by_node
            .get(node)
            .into_iter()
            .flat_map(|indices| indices.iter().filter_map(|&idx| self.vxlan_edges.get(idx)))
    }

    /// Returns the precomputed per-VRF Layer 3 connected components for `O(1)` underlay checks.
    #[must_use]
    pub fn vrf_underlay_components(&self) -> &VrfUnderlayComponents {
        self.layer3.underlay_components()
    }

    /// Returns `true` when `dst_ip` is reachable from `src_node` in `vrf` in `O(1)`.
    #[must_use]
    pub fn is_underlay_ip_reachable(&self, src_node: &str, vrf: &str, dst_ip: IpAddr) -> bool {
        self.layer3
            .underlay_components()
            .is_ip_reachable(&self.ip_owners, src_node, vrf, dst_ip)
    }

    fn check_pure_routed_shutdown_endpoint<'a>(
        &self,
        snapshot: &'a NetworkSnapshot,
        node: &str,
        ifn: &str,
        ep: &NodeInterface,
    ) -> Option<(&'a str, Vec<IpAddr>)> {
        let dev = snapshot.device(node)?;
        if dev.neutral.mlag().is_some()
            || dev
                .neutral
                .switching
                .as_deref()
                .is_some_and(|s| !s.transparent_bridges.is_empty())
        {
            return None;
        }
        let iface = dev.neutral.interfaces.get(ifn)?;
        if !matches!(
            iface.switchport_mode(),
            None | Some(hier_config_ir::SwitchportMode::Routed)
        ) || iface.bundle_id.is_some()
            || iface.tunnel.is_some()
        {
            return None;
        }
        if !iface.fhrp_groups().is_empty()
            || parse_svi_vlan(ifn).is_some()
            || self.layer2.has_endpoint(ep)
        {
            return None;
        }
        if dev.neutral.routing.track_objects.values().any(|track| {
            matches!(
                &track.kind,
                TrackKind::InterfaceLineProtocol { interface }
                    if interface == ifn
                        || snapshot.resolve_interface_name(node, interface) == Some(ifn)
            )
        }) {
            return None;
        }
        let ips: Vec<IpAddr> = iface
            .ipv4_addresses()
            .iter()
            .map(|p| IpAddr::V4(p.addr()))
            .chain(iface.ipv6_addresses().iter().map(|p| IpAddr::V6(p.addr())))
            .collect();
        for (other_name, other_if) in &dev.neutral.interfaces {
            if other_name.len() > ifn.len()
                && other_name.starts_with(ifn)
                && other_name.as_bytes()[ifn.len()] == b'.'
            {
                return None;
            }
            if let Some(tun) = other_if.tunnel.as_deref()
                && tun.source_ip.is_some_and(|sip| ips.contains(&sip))
            {
                return None;
            }
            if let Some(donor) = other_if.unnumbered_donor()
                && (donor == ifn || snapshot.resolve_interface_name(node, donor) == Some(ifn))
            {
                return None;
            }
        }
        if dev.neutral.vxlan_vnis().is_some_and(|vnis| {
            vnis.values().any(|v| {
                v.source_interface.as_deref() == Some(ifn)
                    || v.vtep_ip.is_some_and(|vip| ips.contains(&vip))
            })
        }) {
            return None;
        }
        if self.tunnel_edges.iter().any(|e| {
            &e.node1 == ep
                || &e.node2 == ep
                || (e.node1.node == node && ips.contains(&e.source_ip))
                || (e.node2.node == node && ips.contains(&e.destination_ip))
        }) || self
            .sdwan_overlay_edges
            .iter()
            .any(|e| (e.node1 == node && e.iface1 == ifn) || (e.node2 == node && e.iface2 == ifn))
        {
            return None;
        }
        let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
        // Guard against PE-CE cross-VRF fallback newly activating when an endpoint in a
        // multi-VRF overlapping subnet is removed.
        if self.ip_owners.owners.len() > 1 && has_other_vrf_overlap(&self.ip_owners, vrf, iface) {
            return None;
        }
        Some((vrf, ips))
    }

    /// Fast incremental topology update when administratively disabling a pure routed
    /// Layer 3 link `(n1, if1) <-> (n2, if2)` on `snapshot`.
    ///
    /// Returns `Some(updated)` — mathematically identical to `failed_snapshot.synthesize()` —
    /// when neither endpoint participates in L2 switching, LAG/STP, FHRP, tunnels, VXLAN,
    /// MLAG, transparent bridging, or SD-WAN overlays. Returns `None` otherwise so callers
    /// fall back to full [`NetworkSnapshot::synthesize`].
    #[must_use]
    pub fn try_prune_routed_link(
        &self,
        snapshot: &NetworkSnapshot,
        n1: &str,
        if1: &str,
        n2: &str,
        if2: &str,
    ) -> Option<Self> {
        let ep1 = NodeInterface::new(n1, if1);
        let ep2 = NodeInterface::new(n2, if2);
        let (vrf1, ips1) = self.check_pure_routed_shutdown_endpoint(snapshot, n1, if1, &ep1)?;
        let (vrf2, ips2) = self.check_pure_routed_shutdown_endpoint(snapshot, n2, if2, &ep2)?;

        let layer1 = self
            .layer1
            .as_ref()
            .map(|l1| l1.without_endpoints(&ep1, &ep2));
        let layer3 = self.layer3.without_endpoints(&ep1, &ep2);
        let _ = layer3.underlay_components();
        Some(Self {
            layer1,
            layer2: self.layer2.clone(),
            layer3,
            vxlan_edges: self.vxlan_edges.clone(),
            tunnel_edges: self.tunnel_edges.clone(),
            tunnel_edges_by_src: self.tunnel_edges_by_src.clone(),
            mlag_pairs: self.mlag_pairs.clone(),
            ip_owners: self
                .ip_owners
                .without_endpoints(&ep1, vrf1, &ips1, &ep2, vrf2, &ips2),
            sdwan_overlay_edges: self.sdwan_overlay_edges.clone(),
            stp: Arc::clone(&self.stp),
            down_ipsec_tunnels: self.down_ipsec_tunnels.clone(),
            endpoint_table: Arc::clone(&self.endpoint_table),
            tunnel_edges_by_src_id: self.tunnel_edges_by_src_id.clone(),
            vxlan_edges_by_node: self.vxlan_edges_by_node.clone(),
        })
    }

    /// Sound `O(Delta)` incremental topology update from `base` to `target`.
    ///
    /// Accelerates:
    /// - No-op topology deltas (routing/ACL/policy-only edits),
    /// - `1..K` pure-routed link shutdowns (single-link and multi-link failures), and
    /// - Pure-routed node failures (`Dataplane::with_failure_overlay`).
    ///
    /// Whenever any L2 switching, STP, MLAG, FHRP, VXLAN, tunnel, SVI, unnumbered donor,
    /// tracked interface, or non-shutdown interface mutation is detected, returns `None` so
    /// the caller falls back to full `target.synthesize()`.
    ///
    /// **Soundness invariant:** Whenever `Some(inc)` is returned, `inc == target.synthesize()`.
    #[must_use]
    pub fn try_apply_topology_delta(
        &self,
        base: &NetworkSnapshot,
        target: &NetworkSnapshot,
    ) -> Option<Self> {
        if base.hosts() != target.hosts()
            || base.raw_layer1() != target.raw_layer1()
            || base.endpoint_locations() != target.endpoint_locations()
            || base.devices().len() != target.devices().len()
        {
            return None;
        }

        let mut shutdown_endpoints: Vec<(NodeInterface, &str, Vec<IpAddr>)> = Vec::new();
        for (name, base_dev) in base.devices() {
            let target_dev = target.devices().get(name)?;
            if base.device_source(name).map(|s| s.platform)
                != target.device_source(name).map(|s| s.platform)
            {
                return None;
            }
            if base_dev == target_dev {
                continue;
            }
            if base_dev.vendor_ext != target_dev.vendor_ext
                || base_dev.residual.source_platform != target_dev.residual.source_platform
                || base_dev.neutral.vrfs != target_dev.neutral.vrfs
            {
                return None;
            }
            if base_dev.neutral.switching != target_dev.neutral.switching
                || base_dev.neutral.overlays != target_dev.neutral.overlays
                || base_dev.neutral.interfaces.len() != target_dev.neutral.interfaces.len()
            {
                return None;
            }
            for (ifn, base_if) in &base_dev.neutral.interfaces {
                let target_if = target_dev.neutral.interfaces.get(ifn)?;
                if interface_topology_equal(base_if, target_if) {
                    continue;
                }
                // Only pure administrative shutdown (`enabled: true -> false`) with all
                // other topology-relevant interface fields identical is eligible for
                // zero-resynthesis endpoint pruning.
                if !base_if.is_enabled()
                    || target_if.is_enabled()
                    || !interface_topology_equal_ignoring_enabled(base_if, target_if)
                {
                    return None;
                }
                let ep = NodeInterface::new(name.as_str(), ifn.as_str());
                let (vrf, ips) = self.check_pure_routed_shutdown_endpoint(base, name, ifn, &ep)?;
                shutdown_endpoints.push((ep, vrf, ips));
            }
        }

        if shutdown_endpoints.is_empty() {
            return Some(self.clone());
        }

        let removed_set: BTreeSet<NodeInterface> = shutdown_endpoints
            .iter()
            .map(|(ep, _, _)| ep.clone())
            .collect();
        let layer1 = self
            .layer1
            .as_ref()
            .map(|l1| l1.without_endpoint_set(&removed_set));
        let layer3 = self.layer3.without_endpoint_set(&removed_set);
        let _ = layer3.underlay_components();
        let ip_owners = self.ip_owners.without_endpoint_entries(
            shutdown_endpoints
                .iter()
                .map(|(ep, vrf, ips)| (ep, *vrf, ips.as_slice())),
        );
        Some(Self {
            layer1,
            layer2: self.layer2.clone(),
            layer3,
            vxlan_edges: self.vxlan_edges.clone(),
            tunnel_edges: self.tunnel_edges.clone(),
            tunnel_edges_by_src: self.tunnel_edges_by_src.clone(),
            mlag_pairs: self.mlag_pairs.clone(),
            ip_owners,
            sdwan_overlay_edges: self.sdwan_overlay_edges.clone(),
            stp: Arc::clone(&self.stp),
            down_ipsec_tunnels: self.down_ipsec_tunnels.clone(),
            endpoint_table: Arc::clone(&self.endpoint_table),
            tunnel_edges_by_src_id: self.tunnel_edges_by_src_id.clone(),
            vxlan_edges_by_node: self.vxlan_edges_by_node.clone(),
        })
    }
}

fn interface_topology_equal_ignoring_enabled(a: &NeutralInterface, b: &NeutralInterface) -> bool {
    a.name == b.name
        && a.mtu == b.mtu
        && a.bandwidth_kbps == b.bandwidth_kbps
        && a.bundle_id == b.bundle_id
        && a.l2 == b.l2
        && a.l3 == b.l3
        && a.protocols == b.protocols
        && a.tunnel == b.tunnel
}

fn interface_topology_equal(a: &NeutralInterface, b: &NeutralInterface) -> bool {
    a.is_enabled() == b.is_enabled() && interface_topology_equal_ignoring_enabled(a, b)
}

fn has_other_vrf_overlap(ip_owners: &IpOwners, local_vrf: &str, iface: &NeutralInterface) -> bool {
    for (other_vrf, vrf_map) in &ip_owners.owners {
        if other_vrf == local_vrf {
            continue;
        }
        for pfx in iface.ipv4_addresses() {
            if pfx.prefix_len() == 32 {
                continue;
            }
            let lo = IpAddr::V4(pfx.network());
            let hi = IpAddr::V4(pfx.broadcast());
            if vrf_map.range(lo..=hi).next().is_some() {
                return true;
            }
        }
        for pfx in iface.ipv6_addresses() {
            if pfx.prefix_len() == 128 {
                continue;
            }
            let net = pfx.network();
            let mask_bits = 128u32 - u32::from(pfx.prefix_len());
            let net_u128 = u128::from(net);
            let hi_u128 = if mask_bits == 128 {
                u128::MAX
            } else {
                net_u128 | ((1u128 << mask_bits) - 1)
            };
            let lo = IpAddr::V6(net);
            let hi = IpAddr::V6(Ipv6Addr::from(hi_u128));
            if vrf_map.range(lo..=hi).next().is_some() {
                return true;
            }
        }
    }
    false
}

/// Kind of operational dependency between two interfaces on the same device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterfaceDependencyType {
    /// Child interface (e.g. `Port-Channel1.1`) is bound to its parent (`Port-Channel1`).
    Bind,
    /// Aggregate interface (e.g. `Port-Channel1`) aggregates member interface(s).
    Aggregate,
}

/// Directed parent-child or aggregate-member dependency between two interfaces
/// on the same device, recorded even when the parent interface is omitted from
/// the configuration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct InterfaceDependency {
    /// Dependent interface name (e.g. `Port-Channel1.1` for `Bind`, `Port-Channel1` for `Aggregate`).
    pub dependent: String,
    /// Target interface name that `dependent` relies on (e.g. `Port-Channel1` for `Bind`, `Ethernet1` for `Aggregate`).
    pub target: String,
    /// Relationship type (`Bind` or `Aggregate`).
    pub kind: InterfaceDependencyType,
    /// `true` when the parent interface was inferred because it is omitted from `model.interfaces`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inferred_parent: bool,
}

pub(crate) fn is_stp_arc_empty(stp: &Arc<StpTopology>) -> bool {
    stp.is_empty()
}

pub(crate) fn dormant_structure_count(device: &NeutralDeviceConfig) -> usize {
    device
        .neutral
        .dormant_structures
        .as_deref()
        .map_or(0, BTreeSet::len)
}

pub(crate) fn device_vlan_is_active(
    device: &NeutralDeviceConfig,
    explicit_vlans: bool,
    vlan_id: u16,
) -> bool {
    let vlan = device.neutral.vlans().and_then(|vs| vs.get(&vlan_id));
    if explicit_vlans {
        vlan.is_some_and(hier_config_ir::NeutralVlan::is_active)
    } else {
        vlan.is_none_or(hier_config_ir::NeutralVlan::is_active)
    }
}

/// External BGP route announcement injected into a snapshot (Batfish
/// `external_bgp_announcements.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalBgpAnnouncement {
    /// Target device receiving this external BGP advertisement.
    pub dst_node: String,
    /// Target VRF on `dst_node` (defaults to [`DEFAULT_VRF`]).
    #[serde(default = "default_vrf_string")]
    pub dst_vrf: String,
    /// Advertised destination prefix.
    pub network: IpPrefix,
    /// Advertised BGP next-hop IP address.
    pub next_hop_ip: IpAddr,
    /// Optional source peer IP address matching a configured BGP neighbor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<IpAddr>,
    /// Whether this announcement represents an eBGP (`true`) or iBGP (`false`) update.
    #[serde(default = "default_true")]
    pub is_ebgp: bool,
    /// BGP local preference (`0` means use standard default `100`).
    #[serde(default)]
    pub local_preference: u32,
    /// BGP Multi-Exit Discriminator (MED).
    #[serde(default)]
    pub med: u32,
    /// BGP AS path (flattened sequence of ASNs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_path: Vec<u32>,
    /// BGP ORIGIN attribute.
    #[serde(default = "default_bgp_origin")]
    pub origin: BgpOrigin,
    /// Attached BGP standard community strings (e.g. `"4:1"`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub communities: BTreeSet<String>,
    /// Originator router ID (defaults to `0.0.0.0`).
    #[serde(default = "default_originator_ip")]
    pub originator_ip: Ipv4Addr,
    /// Optional administrative route tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<u32>,
}

const fn default_bgp_origin() -> BgpOrigin {
    BgpOrigin::Igp
}

fn default_vrf_string() -> String {
    DEFAULT_VRF.to_string()
}

const fn default_originator_ip() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}

/// File-system origin metadata for a device, enabling cold hydration of dormant structures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSource {
    /// Platform used to parse and lower the backing configuration file.
    pub platform: Platform,
    /// Backing configuration file path registered by the caller.
    pub file_path: String,
    /// Pre-counted non-empty, non-comment configuration lines recorded at load time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_non_comment_lines: Option<usize>,
}

impl DeviceSource {
    /// Creates a new [`DeviceSource`] record.
    pub fn new(platform: Platform, file_path: impl Into<String>) -> Self {
        Self {
            platform,
            file_path: file_path.into(),
            raw_non_comment_lines: None,
        }
    }

    /// Attaches the pre-counted non-empty, non-comment configuration line count.
    #[must_use]
    pub const fn with_raw_non_comment_lines(mut self, count: usize) -> Self {
        self.raw_non_comment_lines = Some(count);
        self
    }

    /// Counts non-empty, non-comment configuration lines in `text`.
    #[must_use]
    pub fn count_non_comment_lines(text: &str) -> usize {
        text.lines()
            .filter(|line| !is_empty_or_comment_line(line.trim()))
            .count()
    }
}

/// Parse-status record for an auxiliary or public-cloud snapshot file (AWS, Azure, GCP JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileParseStatus {
    /// Logical or filesystem path of the parsed snapshot file.
    pub file_name: String,
    /// Parse outcome (`"PASSED"` or `"FAILED"`).
    pub status: String,
    /// Detected file format (e.g. `"AWS"`, `"AZURE"`, `"GCP"`).
    pub file_format: String,
    /// Sorted node names (devices and hosts) created or populated from this file.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
    /// Optional parse error message when `status` is `"FAILED"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

impl SnapshotFileParseStatus {
    /// Creates a `"PASSED"` [`SnapshotFileParseStatus`] record for `file_name`.
    pub fn passed(
        file_name: impl Into<String>,
        file_format: impl Into<String>,
        nodes: Vec<String>,
    ) -> Self {
        Self {
            file_name: file_name.into(),
            status: "PASSED".to_string(),
            file_format: file_format.into(),
            nodes,
            error_message: None,
        }
    }

    /// Creates a `"FAILED"` [`SnapshotFileParseStatus`] record for `file_name`.
    pub fn failed(
        file_name: impl Into<String>,
        file_format: impl Into<String>,
        error_message: impl Into<String>,
    ) -> Self {
        Self {
            file_name: file_name.into(),
            status: "FAILED".to_string(),
            file_format: file_format.into(),
            nodes: Vec::new(),
            error_message: Some(error_message.into()),
        }
    }
}

/// Per-device IR modeling coverage metrics derived from a [`NeutralDeviceConfig`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviceModelingCoverage {
    /// Canonical device hostname in [`NetworkSnapshot`].
    pub device: String,
    /// Platform name (e.g. `"CISCO_IOS"`, `"ARISTA_EOS"`, or `"GENERIC"`).
    pub platform: String,
    /// Total non-empty, non-comment configuration lines (raw source or estimated).
    pub total_lines: usize,
    /// Count of non-empty, non-comment unmodeled residual lines.
    pub residual_lines: usize,
    /// Count of modeled configuration lines (`<= total_lines`).
    pub modeled_lines: usize,
    /// Modeling coverage percentage in `0.0..=100.0` (`100.0` when `residual_lines == 0`).
    pub coverage_pct: f64,
    /// Top normalized 2-token unmodeled command prefixes ranked by descending frequency.
    pub top_residual_prefixes: Vec<(String, usize)>,
}

/// Fleet-wide IR modeling coverage summary returned by [`NetworkSnapshot::modeling_coverage`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelingCoverageSummary {
    /// Total number of devices evaluated in the snapshot.
    pub device_count: usize,
    /// Aggregate total lines across all devices.
    pub total_lines: usize,
    /// Aggregate residual lines across all devices.
    pub residual_lines: usize,
    /// Aggregate modeled lines across all devices.
    pub modeled_lines: usize,
    /// Fleet-wide modeling coverage percentage in `0.0..=100.0` (`100.0` when `residual_lines == 0`).
    pub fleet_coverage_pct: f64,
    /// Per-device modeling coverage breakdown in deterministic hostname order.
    pub devices: Vec<DeviceModelingCoverage>,
    /// Top normalized 2-token unmodeled command prefixes across the fleet ranked by frequency.
    pub top_residual_prefixes: Vec<(String, usize)>,
}

#[derive(Debug, Default)]
struct DeviceCanonicalIndex {
    /// Sorted by canonical interface name -> exact key in `device.neutral.interfaces`.
    by_canonical: Vec<(String, String)>,
    /// Sorted by canonical parent name -> exact parent name for enabled subinterfaces.
    enabled_subif_parents: Vec<(String, String)>,
}

impl DeviceCanonicalIndex {
    fn from_device(device: &NeutralDeviceConfig) -> Self {
        let mut exact_entries: Vec<(String, String)> =
            Vec::with_capacity(device.neutral.interfaces.len());
        let mut alias_entries: Vec<(String, String)> = Vec::new();
        for key in device.neutral.interfaces.keys() {
            let canon = canonicalize_interface_name(key);
            exact_entries.push((canon.clone(), key.clone()));
            push_bare_slot_aliases(&canon, key, &mut alias_entries);
        }
        let by_canonical = finalize_canonical_lookup(exact_entries, alias_entries);

        let mut parent_exact: Vec<(String, String)> = Vec::new();
        let mut parent_aliases: Vec<(String, String)> = Vec::new();
        for iface in device
            .neutral
            .interfaces
            .values()
            .filter(|i| i.is_enabled())
        {
            if let Some((parent, _)) = iface.name.rsplit_once('.') {
                let canon = canonicalize_interface_name(parent);
                parent_exact.push((canon.clone(), parent.to_string()));
                push_bare_slot_aliases(&canon, parent, &mut parent_aliases);
            }
        }
        let enabled_subif_parents = finalize_canonical_lookup(parent_exact, parent_aliases);

        Self {
            by_canonical,
            enabled_subif_parents,
        }
    }

    fn resolve_interface(&self, target_canon: &str) -> Option<&str> {
        self.by_canonical
            .binary_search_by(|(c, _)| c.as_str().cmp(target_canon))
            .ok()
            .map(|idx| self.by_canonical[idx].1.as_str())
    }

    fn resolve_enabled_subif_parent(&self, target_canon: &str) -> Option<&str> {
        self.enabled_subif_parents
            .binary_search_by(|(c, _)| c.as_str().cmp(target_canon))
            .ok()
            .map(|idx| self.enabled_subif_parents[idx].1.as_str())
    }
}

fn push_bare_slot_aliases(canon: &str, exact_key: &str, aliases: &mut Vec<(String, String)>) {
    if let Some(bare) = canon
        .strip_prefix("ethernet-")
        .or_else(|| canon.strip_prefix("ethernet"))
        && bare.as_bytes().first().is_some_and(u8::is_ascii_digit)
    {
        aliases.push((bare.to_string(), exact_key.to_string()));
    } else if canon.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        aliases.push((format!("ethernet{canon}"), exact_key.to_string()));
        aliases.push((format!("ethernet-{canon}"), exact_key.to_string()));
    }
}

fn finalize_canonical_lookup(
    mut exact: Vec<(String, String)>,
    mut aliases: Vec<(String, String)>,
) -> Vec<(String, String)> {
    // Preserve BTreeMap key order (first-match-wins) for identical canonical keys,
    // preferring exact canonical matches over bare-slot aliases.
    exact.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    exact.dedup_by(|b, a| a.0 == b.0);
    if aliases.is_empty() {
        return exact;
    }
    aliases.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    aliases.dedup_by(|b, a| a.0 == b.0);
    for (canon, key) in aliases {
        if exact
            .binary_search_by(|(c, _)| c.as_str().cmp(canon.as_str()))
            .is_err()
        {
            exact.push((canon, key));
        }
    }
    exact.sort_by(|a, b| a.0.cmp(&b.0));
    exact
}

#[derive(Debug, Default)]
struct CanonicalInterfaceIndex {
    by_device: FxHashMap<String, DeviceCanonicalIndex>,
}

impl CanonicalInterfaceIndex {
    fn from_devices(devices: &BTreeMap<String, NeutralDeviceConfig>) -> Self {
        let mut by_device = FxHashMap::with_capacity_and_hasher(devices.len(), FxBuildHasher);
        for (name, dev) in devices {
            by_device.insert(name.clone(), DeviceCanonicalIndex::from_device(dev));
        }
        Self { by_device }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct NetworkSnapshotData {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    devices: BTreeMap<String, NeutralDeviceConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    hosts: BTreeMap<String, HostEndpoint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    layer1: Option<Layer1Topology>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    external_bgp_announcements: Vec<ExternalBgpAnnouncement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    endpoint_locations: Vec<EndpointLocation>,
    #[serde(default, skip_serializing_if = "RuntimeResolutions::is_empty")]
    resolutions: RuntimeResolutions,
    #[serde(skip)]
    acl_cache: SnapshotAclCache,
    #[serde(skip)]
    policy_cache: FleetPolicyStore,
    #[serde(skip)]
    device_sources: BTreeMap<String, DeviceSource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    file_parse_statuses: Vec<SnapshotFileParseStatus>,
    #[serde(skip)]
    canonical_iface_index: OnceLock<CanonicalInterfaceIndex>,
}

impl Clone for NetworkSnapshotData {
    fn clone(&self) -> Self {
        Self {
            devices: self.devices.clone(),
            hosts: self.hosts.clone(),
            layer1: self.layer1.clone(),
            external_bgp_announcements: self.external_bgp_announcements.clone(),
            endpoint_locations: self.endpoint_locations.clone(),
            resolutions: self.resolutions.clone(),
            acl_cache: self.acl_cache.clone(),
            policy_cache: self.policy_cache.clone(),
            device_sources: self.device_sources.clone(),
            file_parse_statuses: self.file_parse_statuses.clone(),
            canonical_iface_index: OnceLock::new(),
        }
    }
}

impl PartialEq for NetworkSnapshotData {
    fn eq(&self, other: &Self) -> bool {
        self.devices == other.devices
            && self.hosts == other.hosts
            && self.layer1 == other.layer1
            && self.external_bgp_announcements == other.external_bgp_announcements
            && self.endpoint_locations == other.endpoint_locations
            && self.resolutions == other.resolutions
    }
}

impl Eq for NetworkSnapshotData {}

impl NetworkSnapshotData {
    fn is_empty(&self) -> bool {
        self.devices.is_empty()
            && self.hosts.is_empty()
            && self.layer1.is_none()
            && self.external_bgp_announcements.is_empty()
            && self.endpoint_locations.is_empty()
            && self.resolutions.is_empty()
            && self.file_parse_statuses.is_empty()
    }
}

static EMPTY_DEVICES: BTreeMap<String, NeutralDeviceConfig> = BTreeMap::new();
static EMPTY_HOSTS: BTreeMap<String, HostEndpoint> = BTreeMap::new();
static EMPTY_ACL_STORE: AclStore = AclStore::new();
static EMPTY_DEVICE_SOURCES: BTreeMap<String, DeviceSource> = BTreeMap::new();
static EMPTY_RESOLUTIONS: RuntimeResolutions = RuntimeResolutions::new();

/// Immutable `Arc`-backed collection of device configs, hosts, and optional L1 wiring.
#[derive(Debug, Clone, Default)]
pub struct NetworkSnapshot {
    inner: Option<Arc<NetworkSnapshotData>>,
}

impl PartialEq for NetworkSnapshot {
    fn eq(&self, other: &Self) -> bool {
        match (&self.inner, &other.inner) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a == b,
            (Some(data), None) | (None, Some(data)) => data.is_empty(),
        }
    }
}

impl Eq for NetworkSnapshot {}

impl Serialize for NetworkSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.inner {
            Some(data) => data.serialize(serializer),
            None => NetworkSnapshotData::default().serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for NetworkSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let data = NetworkSnapshotData::deserialize(deserializer)?;
        Ok(Self {
            inner: (!data.is_empty()).then(|| Arc::new(data)),
        })
    }
}

macro_rules! delegate_acl_methods {
    (
        intern { $($(#[doc = $doc:literal])+ $fn_name:ident => $cache_fn:ident($ty:ty) -> $ret:ty;)* }
        lookup { $($(#[doc = $ldoc:literal])+ $lfn:ident => $lcache:ident -> $lret:ty;)* }
    ) => {
        $(
            $(#[doc = $doc])+
            pub fn $fn_name(&mut self, device: impl Into<String>, acl: $ty) -> $ret {
                self.data_mut().acl_cache.$cache_fn(device, acl)
            }
        )*
        $(
            $(#[doc = $ldoc])+
            pub fn $lfn(&self, device: &str, acl_name: &str) -> Option<&$lret> {
                self.inner.as_deref().and_then(|d| d.acl_cache.$lcache(device, acl_name))
            }
        )*
    };
}

macro_rules! resolution_builders {
    ($($(#[doc = $d1:literal])+ $single:ident, $(#[doc = $d2:literal])+ $batch:ident => $insert:ident($ty:ty);)*) => {
        $(
            $(#[doc = $d1])+
            #[must_use]
            pub fn $single(mut self, key: impl Into<String>, vals: Vec<$ty>) -> Self {
                self.data_mut().resolutions.$insert(key, vals);
                self
            }
            $(#[doc = $d2])+
            #[must_use]
            pub fn $batch(mut self, entries: impl IntoIterator<Item = (String, Vec<$ty>)>) -> Self {
                let res = &mut self.data_mut().resolutions;
                entries.into_iter().for_each(|(k, v)| res.$insert(k, v));
                self
            }
        )*
    };
}

macro_rules! snapshot_accessors {
    (
        ref_field { $($(#[doc = $rd:literal])+ $rfn:ident -> $rty:ty = $empty:ident . $rfield:ident;)* }
        slice_field { $($(#[doc = $sd:literal])+ $sfn:ident -> $sty:ty = $sfield:ident;)* }
        map_get { $($(#[doc = $md:literal])+ $mfn:ident($map_fn:ident) -> $mty:ty;)* }
    ) => {
        $(
            $(#[doc = $rd])+
            pub fn $rfn(&self) -> &$rty {
                self.inner.as_deref().map_or(&$empty, |d| &d.$rfield)
            }
        )*
        $(
            $(#[doc = $sd])+
            pub fn $sfn(&self) -> &[$sty] {
                self.inner.as_deref().map_or(&[], |d| d.$sfield.as_slice())
            }
        )*
        $(
            $(#[doc = $md])+
            pub fn $mfn(&self, name: &str) -> Option<&$mty> {
                self.$map_fn().get(name)
            }
        )*
    };
}

impl NetworkSnapshot {
    /// Creates an empty [`NetworkSnapshot`].
    pub const fn new() -> Self {
        Self { inner: None }
    }

    /// Returns the `Arc`-backed [`NetworkSnapshot`] data or inserts a default on mutation.
    fn data_mut(&mut self) -> &mut NetworkSnapshotData {
        Arc::make_mut(
            self.inner
                .get_or_insert_with(|| Arc::new(NetworkSnapshotData::default())),
        )
    }

    /// Inserts a named [`NeutralDeviceConfig`] into this snapshot.
    #[must_use]
    pub fn with_device(mut self, name: impl Into<String>, config: NeutralDeviceConfig) -> Self {
        self.insert_devices([(name.into(), config)]);
        self
    }

    snapshot_accessors! {
        ref_field {
            /// Returns the point-in-time FQDN and ISDB [`RuntimeResolutions`] attached to this snapshot.
            resolutions -> RuntimeResolutions = EMPTY_RESOLUTIONS . resolutions;
            /// Returns all registered [`DeviceSource`] entries keyed by device name.
            device_sources -> BTreeMap<String, DeviceSource> = EMPTY_DEVICE_SOURCES . device_sources;
            /// Returns all device configurations keyed by canonical device name.
            devices -> BTreeMap<String, NeutralDeviceConfig> = EMPTY_DEVICES . devices;
            /// Returns all host endpoints keyed by host name.
            hosts -> BTreeMap<String, HostEndpoint> = EMPTY_HOSTS . hosts;
        }
        slice_field {
            /// Returns all recorded [`SnapshotFileParseStatus`] entries in load order.
            file_parse_statuses -> SnapshotFileParseStatus = file_parse_statuses;
            /// Returns all external BGP route announcements attached to this snapshot.
            external_bgp_announcements -> ExternalBgpAnnouncement = external_bgp_announcements;
            /// Returns all correlated end-host [`EndpointLocation`] records attached to
            /// this snapshot (populated by [`Self::apply_fact_bundle`]).
            endpoint_locations -> EndpointLocation = endpoint_locations;
        }
        map_get {
            /// Looks up the registered [`DeviceSource`] for `device_name`, if any.
            device_source(device_sources) -> DeviceSource;
            /// Looks up a device configuration by name.
            device(devices) -> NeutralDeviceConfig;
            /// Looks up a host endpoint by name.
            host(hosts) -> HostEndpoint;
        }
    }

    resolution_builders! {
        /// Registers resolved IP prefixes for a single FQDN / wildcard-FQDN hostname.
        with_fqdn_resolution,
        /// Registers a batch of FQDN / wildcard-FQDN -> IP prefix resolutions.
        with_fqdn_resolutions => insert_fqdn(IpPrefix);
        /// Registers resolved endpoints for a single ISDB service name.
        with_isdb_resolution,
        /// Registers a batch of ISDB service -> endpoint resolutions.
        with_isdb_resolutions => insert_isdb(IsdbServiceEndpoint);
    }

    /// Inserts a batch of named [`NeutralDeviceConfig`] devices into this snapshot
    /// in a single copy-on-write mutation, deduplicating identical policy objects in-place.
    pub fn insert_devices(
        &mut self,
        devices: impl IntoIterator<Item = (String, NeutralDeviceConfig)>,
    ) {
        let mut iter = devices.into_iter().peekable();
        if iter.peek().is_none() {
            return;
        }
        let data = self.data_mut();
        data.canonical_iface_index = OnceLock::new();
        for (name, mut config) in iter {
            data.policy_cache.intern_device_in_place(&name, &mut config);
            data.acl_cache.intern_device(&name, &config);
            data.devices.insert(name, config);
        }
    }

    /// Registers a backing [`DeviceSource`] file path for `device_name` so dormant
    /// structures can be cold-hydrated when `retain_residual = false`.
    pub fn set_device_source(&mut self, device_name: impl Into<String>, source: DeviceSource) {
        self.data_mut()
            .device_sources
            .insert(device_name.into(), source);
    }

    /// Records a [`SnapshotFileParseStatus`] entry for an auxiliary or cloud
    /// snapshot file (such as an AWS, Azure, or GCP JSON file).
    pub fn record_file_parse_status(&mut self, entry: SnapshotFileParseStatus) {
        self.data_mut().file_parse_statuses.push(entry);
    }

    /// Inserts a [`HostEndpoint`] keyed by its [`HostEndpoint::name`].
    #[must_use]
    pub fn with_host(mut self, host: HostEndpoint) -> Self {
        self.data_mut().hosts.insert(host.name.clone(), host);
        self
    }

    /// Attaches an explicit raw [`Layer1Topology`] to this snapshot.
    #[must_use]
    pub fn with_layer1(mut self, layer1: Layer1Topology) -> Self {
        self.data_mut().layer1 = Some(layer1);
        self
    }

    /// Appends an [`ExternalBgpAnnouncement`] to this snapshot.
    #[must_use]
    pub fn with_external_bgp_announcement(mut self, announcement: ExternalBgpAnnouncement) -> Self {
        self.data_mut()
            .external_bgp_announcements
            .push(announcement);
        self
    }

    /// Returns a shared reference to the snapshot-level content-addressed [`AclStore`].
    pub fn acl_store(&self) -> &AclStore {
        self.inner
            .as_deref()
            .map_or(&EMPTY_ACL_STORE, |d| d.acl_cache.store())
    }

    /// Interns all IPv4 and IPv6 ACLs across every device in this snapshot.
    pub fn intern_device_acls(&mut self) -> AclMemoryStats {
        let data = self.data_mut();
        data.acl_cache.intern_devices(&data.devices);
        data.acl_cache.memory_stats()
    }

    delegate_acl_methods! {
        intern {
            /// Interns an IPv4 ACL for `device` into the snapshot [`AclStore`].
            intern_ipv4_acl => intern_ipv4(&IpAccessList) -> Arc<CanonicalIpv4Acl>;
            /// Interns a canonical IPv4 ACL for `device` into the snapshot [`AclStore`].
            intern_canonical_ipv4_acl => intern_canonical_ipv4(&Arc<CanonicalIpv4Acl>) -> Arc<CanonicalIpv4Acl>;
            /// Interns an IPv6 ACL for `device` into the snapshot [`AclStore`].
            intern_ipv6_acl => intern_ipv6(&Ipv6AccessList) -> Arc<CanonicalIpv6Acl>;
            /// Interns a canonical IPv6 ACL for `device` into the snapshot [`AclStore`].
            intern_canonical_ipv6_acl => intern_canonical_ipv6(&Arc<CanonicalIpv6Acl>) -> Arc<CanonicalIpv6Acl>;
        }
        lookup {
            /// Looks up the interned canonical IPv4 ACL bound to `(device, acl_name)`.
            interned_ipv4_acl => get_ipv4 -> Arc<CanonicalIpv4Acl>;
            /// Looks up the interned canonical IPv6 ACL bound to `(device, acl_name)`.
            interned_ipv6_acl => get_ipv6 -> Arc<CanonicalIpv6Acl>;
        }
    }

    /// Returns memory and deduplication statistics for interned ACLs in this snapshot.
    pub fn acl_memory_stats(&self) -> AclMemoryStats {
        self.inner
            .as_deref()
            .map_or_else(AclMemoryStats::default, |d| d.acl_cache.memory_stats())
    }

    /// Interns all object groups, service groups, and zone policies across every device.
    pub fn intern_device_policies(&mut self) -> FleetPolicyStats {
        let data = self.data_mut();
        data.policy_cache.clear();
        data.policy_cache.intern_devices_in_place(&mut data.devices);
        data.policy_cache.memory_stats()
    }

    /// Frees transient interning lookup maps and pointer memos accumulated during
    /// bulk snapshot loading while preserving all deduplicated `Arc` handles on
    /// devices as well as [`Self::policy_memory_stats`] and [`Self::acl_memory_stats`].
    pub fn compact_intern_tables(&mut self) {
        if self.inner.is_some() {
            let data = self.data_mut();
            data.policy_cache.compact_intern_tables();
            data.acl_cache.compact_intern_tables();
        }
    }

    /// Returns memory and deduplication statistics for interned firewall/policy
    /// objects and dormant structures across this snapshot.
    pub fn policy_memory_stats(&self) -> FleetPolicyStats {
        let Some(data) = self.inner.as_deref().filter(|d| !d.devices.is_empty()) else {
            return FleetPolicyStats::default();
        };
        if !data.policy_cache.is_empty() {
            let mut stats = data.policy_cache.memory_stats();
            stats.dormant_structures_count =
                data.devices.values().map(dormant_structure_count).sum();
            return stats;
        }
        data.devices
            .values()
            .fold(FleetPolicyStats::default(), |mut s, dev| {
                if let Some(sec) = dev.neutral.security.as_deref() {
                    s.total_object_group_bindings += sec.network_object_groups.len();
                    s.total_service_group_bindings += sec.service_object_groups.len();
                }
                s.dormant_structures_count += dormant_structure_count(dev);
                s
            })
    }

    /// Hydrates dormant structures for `device_name` from its residual tree or [`DeviceSource`].
    ///
    /// # Errors
    /// Returns an error if `device_name` is missing, has no hydration source, or lowering fails.
    pub fn hydrate_device_from_residual_or_source<FR, FS, E>(
        &mut self,
        device_name: &str,
        hydrate_from_residual: FR,
        hydrate_from_source: FS,
    ) -> Result<usize, E>
    where
        FR: FnOnce(&NeutralDeviceConfig) -> Result<NeutralDeviceConfig, E>,
        FS: FnOnce(&DeviceSource) -> Result<NeutralDeviceConfig, E>,
        E: From<String>,
    {
        let device = self
            .device(device_name)
            .ok_or_else(|| E::from(format!("device '{device_name}' not found in snapshot")))?;
        let dormant_count = dormant_structure_count(device);
        if dormant_count == 0 {
            return Ok(0);
        }

        let hydrated = if device.residual.is_empty() {
            let source = self.device_source(device_name).cloned().ok_or_else(|| {
                E::from(format!(
                    "device '{device_name}' has {dormant_count} dormant structure(s) but no residual tree or registered DeviceSource"
                ))
            })?;
            hydrate_from_source(&source)?
        } else {
            let promoted = hydrate_from_residual(device)?;
            let mut merged = device.clone();
            merge_hydrated_model(&mut merged.neutral, promoted.neutral);
            merged.residual = promoted.residual;
            merged
        };

        let mut hydrated = hydrated;
        hydrated.neutral.dormant_structures_mut().clear();
        let data = self.data_mut();
        data.canonical_iface_index = OnceLock::new();
        data.policy_cache
            .intern_device_in_place(device_name, &mut hydrated);
        data.devices.insert(device_name.to_owned(), hydrated);
        Ok(dormant_count)
    }

    /// Returns mutable access to all device configurations keyed by canonical device name.
    pub fn devices_mut(&mut self) -> &mut BTreeMap<String, NeutralDeviceConfig> {
        let data = self.data_mut();
        data.canonical_iface_index = OnceLock::new();
        data.policy_cache.clear();
        &mut data.devices
    }

    /// Returns the raw (unfiltered) explicit Layer 1 topology, if supplied.
    pub fn raw_layer1(&self) -> Option<&Layer1Topology> {
        self.inner.as_deref().and_then(|d| d.layer1.as_ref())
    }

    /// Replaces the raw Layer 1 topology on this snapshot in place.
    pub(crate) fn set_layer1(&mut self, layer1: Layer1Topology) {
        self.data_mut().layer1 = Some(layer1);
    }

    /// Merges new [`EndpointLocation`] records into this snapshot in sorted,
    /// deduplicated order.
    pub(crate) fn merge_endpoint_locations(&mut self, locations: &[EndpointLocation]) {
        let data = self.data_mut();
        let mut merged: BTreeSet<EndpointLocation> =
            data.endpoint_locations.iter().cloned().collect();
        merged.extend(locations.iter().cloned());
        data.endpoint_locations = merged.into_iter().collect();
    }

    /// Applies an [`OperationalFactBundle`] (oper status, LLDP L1 links, ARP/MAC correlation).
    pub fn apply_fact_bundle(&mut self, bundle: &OperationalFactBundle) -> FactBundleReport {
        apply_fact_bundle_to_snapshot(self, bundle)
    }

    /// Resolves a device hostname (exact, case-insensitive, or short-hostname fallback).
    pub fn resolve_device_name(&self, name: &str) -> Option<&str> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return None;
        }
        let devices = self.devices();
        let short_target = short_hostname(trimmed);
        devices
            .get_key_value(trimmed)
            .map(|(k, _)| k.as_str())
            .or_else(|| {
                devices
                    .keys()
                    .find(|k| k.eq_ignore_ascii_case(trimmed))
                    .map(String::as_str)
            })
            .or_else(|| {
                devices
                    .keys()
                    .find(|k| short_hostname(k).eq_ignore_ascii_case(short_target))
                    .map(String::as_str)
            })
    }

    fn canonical_iface_index(&self) -> Option<&CanonicalInterfaceIndex> {
        self.inner.as_deref().map(|data| {
            data.canonical_iface_index
                .get_or_init(|| CanonicalInterfaceIndex::from_devices(&data.devices))
        })
    }

    fn resolve_interface_parts(
        &self,
        device_name: &str,
        interface_name: &str,
    ) -> Option<(&str, &NeutralInterface)> {
        let device = self.devices().get(device_name)?;
        if let Some((key, iface)) = device.neutral.interfaces.get_key_value(interface_name) {
            return Some((key.as_str(), iface));
        }
        let target = canonicalize_interface_name(interface_name);
        let dev_idx = self.canonical_iface_index()?.by_device.get(device_name)?;
        let exact_key = dev_idx.resolve_interface(&target)?;
        device
            .neutral
            .interfaces
            .get_key_value(exact_key)
            .map(|(key, iface)| (key.as_str(), iface))
    }

    /// Resolves `interface_name` on `device_name` to its exact key in
    /// `device.neutral.interfaces`, using canonical interface-name normalization
    /// (e.g., `Gi1/0/1` -> `GigabitEthernet1/0/1`) when an exact key is absent.
    pub fn resolve_interface_name(&self, device_name: &str, interface_name: &str) -> Option<&str> {
        self.resolve_interface_parts(device_name, interface_name)
            .map(|(key, _)| key)
    }

    /// Resolves `endpoint` to its canonical `(interface_name, &NeutralInterface)`
    /// pair on the target device.
    pub(crate) fn resolve_interface(
        &self,
        endpoint: &NodeInterface,
    ) -> Option<(&str, &NeutralInterface)> {
        self.resolve_interface_parts(&endpoint.node, &endpoint.interface)
    }

    /// Resolves `endpoint` to a canonical enabled [`NodeInterface`] (matching
    /// device interfaces via canonical name normalization, parent interfaces of
    /// enabled 802.1Q subinterfaces, or enabled host endpoints).
    pub(crate) fn resolve_enabled_endpoint(
        &self,
        endpoint: &NodeInterface,
    ) -> Option<NodeInterface> {
        if let Some((iface_name, iface)) = self.resolve_interface(endpoint) {
            return iface
                .is_enabled()
                .then(|| NodeInterface::new(endpoint.node.clone(), iface_name.to_string()));
        }
        if let Some(dev_idx) = self
            .canonical_iface_index()
            .and_then(|idx| idx.by_device.get(&endpoint.node))
        {
            let target = canonicalize_interface_name(&endpoint.interface);
            if let Some(parent) = dev_idx.resolve_enabled_subif_parent(&target) {
                return Some(NodeInterface::new(
                    endpoint.node.clone(),
                    parent.to_string(),
                ));
            }
        }
        self.hosts()
            .get(&endpoint.node)
            .filter(|h| h.enabled && h.interface.eq_ignore_ascii_case(&endpoint.interface))
            .map(HostEndpoint::node_interface)
    }

    /// Looks up a device's [`NeutralInterface`] by [`NodeInterface`], falling
    /// back to canonical interface-name matching when an exact key is absent.
    pub fn interface(&self, endpoint: &NodeInterface) -> Option<&NeutralInterface> {
        self.resolve_interface(endpoint).map(|(_, iface)| iface)
    }

    /// Returns `true` if `endpoint` exists on either a device or a host in this
    /// snapshot and is administratively enabled.
    pub fn is_interface_enabled(&self, endpoint: &NodeInterface) -> bool {
        self.resolve_enabled_endpoint(endpoint).is_some()
    }

    /// Iterates over all enabled interfaces across all devices in this snapshot.
    pub(crate) fn enabled_interfaces(
        &self,
    ) -> impl Iterator<Item = (&str, &NeutralDeviceConfig, &NeutralInterface)> {
        self.devices().iter().flat_map(|(name, dev)| {
            dev.neutral
                .interfaces
                .values()
                .filter(|i| i.is_enabled())
                .map(move |iface| (name.as_str(), dev, iface))
        })
    }

    /// Returns `true` if any device has an enabled tunnel interface.
    pub(crate) fn has_enabled_tunnels(&self) -> bool {
        self.enabled_interfaces()
            .any(|(_, _, i)| i.tunnel.is_some())
    }

    fn resolve_device_platform(
        &self,
        device_name: &str,
        device: &NeutralDeviceConfig,
    ) -> Option<Platform> {
        device
            .residual
            .source_platform
            .or_else(|| self.device_source(device_name).map(|src| src.platform))
    }

    pub(crate) fn device_requires_explicit_vlan_definition(
        &self,
        device_name: &str,
        device: &NeutralDeviceConfig,
    ) -> bool {
        device
            .vendor_ext
            .as_deref()
            .and_then(|ve| ve.data().vtp_mode)
            == Some(VtpMode::Transparent)
            || self.resolve_device_platform(device_name, device) == Some(Platform::JuniperJunos)
    }

    pub(crate) fn device_and_explicit_vlans(
        &self,
        device_name: &str,
    ) -> (Option<&NeutralDeviceConfig>, bool) {
        let device = self.device(device_name);
        let explicit =
            device.is_some_and(|d| self.device_requires_explicit_vlan_definition(device_name, d));
        (device, explicit)
    }

    /// Returns `true` when L2 VLAN forwarding on `device_name` is restricted to defined VLANs.
    #[must_use]
    pub fn requires_explicit_vlan_definition(&self, device_name: &str) -> bool {
        self.devices()
            .get(device_name)
            .is_some_and(|d| self.device_requires_explicit_vlan_definition(device_name, d))
    }

    /// Returns `true` if `vlan_id` is administratively active on `device_name`.
    pub fn is_vlan_active(&self, device_name: &str, vlan_id: u16) -> bool {
        self.devices().get(device_name).is_none_or(|d| {
            device_vlan_is_active(
                d,
                self.device_requires_explicit_vlan_definition(device_name, d),
                vlan_id,
            )
        })
    }

    /// Returns `true` if `vlan_id` is explicitly declared with `active = false`.
    pub(crate) fn is_vlan_explicitly_inactive(&self, device_name: &str, vlan_id: u16) -> bool {
        self.devices()
            .get(device_name)
            .and_then(|d| d.neutral.vlans()?.get(&vlan_id))
            .is_some_and(|v| !v.is_active())
    }

    /// Returns the effective switchport settings for `endpoint`, inheriting from its LAG parent.
    #[must_use]
    pub fn effective_switchport_settings(
        &self,
        endpoint: &NodeInterface,
    ) -> Option<EffectiveSwitchportSettings> {
        effective_switchport_settings(self, endpoint)
    }

    /// Computes SVI operational status for standard (`1..=1005`) and extended (`1006..=4094`) VLANs.
    #[must_use]
    pub fn is_svi_operationally_up(
        &self,
        layer2: Option<&Layer2Topology>,
        endpoint: &NodeInterface,
    ) -> bool {
        is_svi_operationally_up(self, layer2, endpoint)
    }

    /// Records interface parent-child (`Bind`) and aggregate-member (`Aggregate`) dependencies.
    #[must_use]
    pub fn interface_dependencies(&self, device_name: &str) -> Vec<InterfaceDependency> {
        let Some(device) = self.devices().get(device_name) else {
            return Vec::new();
        };
        let mut deps = BTreeSet::new();
        let mut push_dep = |dependent: &str, target: &str, kind, inferred_parent| {
            deps.insert(InterfaceDependency {
                dependent: dependent.to_string(),
                target: target.to_string(),
                kind,
                inferred_parent,
            });
        };
        for iface in device.neutral.interfaces.values() {
            if let Some((parent, _)) = split_numeric_subinterface(&iface.name) {
                let resolved = self.resolve_interface_name(device_name, parent);
                push_dep(
                    &iface.name,
                    resolved.unwrap_or(parent),
                    InterfaceDependencyType::Bind,
                    resolved.is_none(),
                );
            }
            if let Some(bundle_name) = iface.bundle_id() {
                let resolved = self.resolve_interface_name(device_name, bundle_name);
                push_dep(
                    resolved.unwrap_or(bundle_name),
                    &iface.name,
                    InterfaceDependencyType::Aggregate,
                    resolved.is_none(),
                );
            }
        }
        deps.into_iter().collect()
    }

    /// Synthesizes the active [`Layer1Topology`] by filtering raw Layer 1 edges
    /// against administrative interface status on both endpoints.
    pub fn synthesize_layer1(&self) -> Option<Layer1Topology> {
        self.raw_layer1().map(|raw| raw.filter_active(self))
    }

    /// Synthesizes the [`Layer2Topology`] from this snapshot's active Layer 1
    /// edges, LAG bundles, switchport VLAN memberships, and SVIs.
    pub fn synthesize_layer2(&self) -> Layer2Topology {
        let active_l1 = self.synthesize_layer1();
        Layer2Topology::synthesize(self, active_l1.as_ref())
    }

    /// Synthesizes the [`Layer3Topology`] from this snapshot's Layer 2 reachability or subnets.
    pub fn synthesize_layer3(&self) -> Layer3Topology {
        Layer3Topology::synthesize(self, &self.synthesize_layer2())
    }

    /// Synthesizes all topology layers (L1, L2, L3, VXLAN, tunnels, MLAG, IP owners) in one pass.
    pub fn synthesize(&self) -> SynthesizedTopology {
        let layer1 = self.synthesize_layer1();
        let has_tunnels = self.has_enabled_tunnels();
        let (mut has_vxlan, mut has_mlag, mut has_sdwan) = (false, false, false);
        for d in self.devices().values() {
            has_vxlan |= d.neutral.vxlan_vnis().is_some_and(|v| !v.is_empty());
            has_mlag |= d.neutral.mlag().is_some();
            has_sdwan |= d
                .neutral
                .overlays
                .as_deref()
                .is_some_and(|o| o.sdwan_overlay.is_some());
        }
        let mlag_pairs = if has_mlag {
            synthesize_mlag_pairs(self, layer1.as_ref())
        } else {
            Vec::new()
        };
        let layer2 = Layer2Topology::synthesize_with_mlag(self, layer1.as_ref(), &mlag_pairs);
        let tunnel_edges = if has_tunnels {
            synthesize_tunnel_edges(self)
        } else {
            Vec::new()
        };
        let layer3 =
            Layer3Topology::synthesize_with_context(self, &layer2, layer1.as_ref(), &tunnel_edges);
        let ip_owners = IpOwners::synthesize_with_tunnels(self, &layer2, &tunnel_edges);
        let stp = layer2.stp_arc();
        let vxlan_edges = if has_vxlan {
            synthesize_vxlan_edges(self)
        } else {
            Vec::new()
        };
        let down_ipsec_tunnels = if has_tunnels {
            failed_ipsec_tunnel_interfaces(self, &tunnel_edges)
        } else {
            BTreeSet::new()
        };
        let sdwan_overlay_edges = if has_sdwan {
            synthesize_sdwan_overlay_edges(self)
        } else {
            Vec::new()
        };
        SynthesizedTopology::from_parts(
            layer1,
            layer2,
            &layer3,
            vxlan_edges,
            tunnel_edges,
            mlag_pairs,
            ip_owners,
            sdwan_overlay_edges,
            stp,
            down_ipsec_tunnels,
        )
    }

    /// Computes per-device and fleet-wide IR modeling coverage metrics for this snapshot.
    #[must_use]
    pub fn modeling_coverage(&self) -> ModelingCoverageSummary {
        const TOP_PREFIX_LIMIT: usize = 10;
        let mut devices_out = Vec::with_capacity(self.devices().len());
        let (mut fleet_total, mut fleet_residual, mut fleet_modeled) = (0usize, 0usize, 0usize);
        let mut fleet_prefixes: BTreeMap<String, usize> = BTreeMap::new();

        for (device_name, device) in self.devices() {
            let platform = self
                .resolve_device_platform(device_name, device)
                .map_or("GENERIC", |p| p.as_str())
                .to_string();
            let mut residual_lines = 0usize;
            let mut dev_prefixes: BTreeMap<String, usize> = BTreeMap::new();

            for node_id in device.residual.tree.descendants(device.residual.tree.root) {
                let Some(node) = device.residual.tree.get(node_id) else {
                    continue;
                };
                if !node.is_leaf()
                    || device.residual.is_dormant_lineage(node_id)
                    || is_empty_or_comment_line(node.text.trim())
                {
                    continue;
                }
                residual_lines += 1;
                if let Some(prefix) = extract_residual_prefix(&device.residual.tree.path(node_id)) {
                    *dev_prefixes.entry(prefix.clone()).or_insert(0) += 1;
                    *fleet_prefixes.entry(prefix).or_insert(0) += 1;
                }
            }

            let raw_total = device
                .provenance
                .as_deref()
                .and_then(|p| p.raw_config.as_deref())
                .map(DeviceSource::count_non_comment_lines)
                .or_else(|| {
                    self.device_source(device_name)
                        .and_then(|src| src.raw_non_comment_lines)
                })
                .filter(|&c| c >= residual_lines);
            let (total_lines, modeled_lines) = raw_total.map_or_else(
                || {
                    let est = estimate_modeled_lines(&device.neutral);
                    (est + residual_lines, est)
                },
                |raw| (raw, raw - residual_lines),
            );
            fleet_total += total_lines;
            fleet_residual += residual_lines;
            fleet_modeled += modeled_lines;
            devices_out.push(DeviceModelingCoverage {
                device: device_name.clone(),
                platform,
                total_lines,
                residual_lines,
                modeled_lines,
                coverage_pct: compute_coverage_pct(modeled_lines, total_lines, residual_lines),
                top_residual_prefixes: rank_top_prefixes(dev_prefixes, TOP_PREFIX_LIMIT),
            });
        }

        ModelingCoverageSummary {
            device_count: devices_out.len(),
            total_lines: fleet_total,
            residual_lines: fleet_residual,
            modeled_lines: fleet_modeled,
            fleet_coverage_pct: compute_coverage_pct(fleet_modeled, fleet_total, fleet_residual),
            devices: devices_out,
            top_residual_prefixes: rank_top_prefixes(fleet_prefixes, TOP_PREFIX_LIMIT),
        }
    }
}

fn is_empty_or_comment_line(trimmed: &str) -> bool {
    trimmed.is_empty()
        || ["!", "#", "//", "--"]
            .iter()
            .any(|p| trimmed.starts_with(p))
}

fn normalized_two_token_prefix(line: &str) -> Option<String> {
    let mut tokens = line.split_whitespace();
    let first = tokens.next()?.to_ascii_lowercase();
    Some(match tokens.next() {
        Some(second) => format!("{first} {}", second.to_ascii_lowercase()),
        None => first,
    })
}

fn extract_residual_prefix(path: &[String]) -> Option<String> {
    let (first, leaf) = (path.first()?.trim(), path.last()?.trim());
    let first_lower = first.to_ascii_lowercase();
    let is_iface = ["interface ", "interfaces ", "set interfaces "]
        .iter()
        .any(|p| first_lower.starts_with(p));
    normalized_two_token_prefix(if path.len() > 1 && !is_iface {
        first
    } else {
        leaf
    })
}

fn rank_top_prefixes(counts: BTreeMap<String, usize>, limit: usize) -> Vec<(String, usize)> {
    let mut ranked: Vec<(String, usize)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(limit);
    ranked
}

#[allow(clippy::cast_precision_loss)]
fn compute_coverage_pct(modeled_lines: usize, total_lines: usize, residual_lines: usize) -> f64 {
    if residual_lines == 0 || total_lines == 0 {
        100.0
    } else {
        ((modeled_lines as f64) / (total_lines as f64) * 100.0).clamp(0.0, 100.0)
    }
}

fn estimate_interface_lines(iface: &NeutralInterface) -> usize {
    1 + [
        iface.description.is_some(),
        !iface.is_enabled(),
        iface.vrf().is_some(),
        iface.mtu.is_some(),
        iface.switchport_mode().is_some(),
        iface.access_vlan().is_some(),
        iface.native_vlan().is_some(),
        iface.allowed_vlans().is_some(),
        iface.bundle_id.is_some(),
        iface.ingress_ipv4_acl().is_some(),
        iface.egress_ipv4_acl().is_some(),
        iface.ingress_ipv6_acl().is_some(),
        iface.egress_ipv6_acl().is_some(),
        iface.isis().is_some(),
        iface.eigrp().is_some(),
        iface.tunnel.is_some(),
        iface.pbr_policy().is_some(),
        iface.stp().is_some(),
        iface.ospfv3().is_some(),
        iface.nac_policy().is_some(),
    ]
    .into_iter()
    .filter(|&b| b)
    .count()
        + iface.ipv4_addresses().len()
        + iface.ipv6_addresses().len()
        + iface.fhrp_groups().len()
}

fn sum_with_header<T>(iter: impl IntoIterator<Item = T>, f: impl Fn(T) -> usize) -> usize {
    iter.into_iter().map(|item| 1 + f(item)).sum()
}

fn estimate_modeled_lines(model: &NeutralConfig) -> usize {
    let (pol, rt) = (&model.policy, &model.routing);
    let mut count = usize::from(model.system.hostname.is_some())
        + usize::from(model.system.ip_forwarding.is_some())
        + usize::from(model.stp().is_some())
        + usize::from(model.mlag().is_some())
        + model.vrfs.len()
        + model.vlans().map_or(0, BTreeMap::len)
        + model
            .interfaces
            .values()
            .map(estimate_interface_lines)
            .sum::<usize>()
        + sum_with_header(pol.prefix_lists.values(), |p| p.entries.len())
        + sum_with_header(pol.community_lists.values(), |c| c.entries.len())
        + sum_with_header(pol.as_path_lists.values(), |a| a.entries.len())
        + sum_with_header(pol.route_policies.values(), |r| r.statements.len())
        + sum_with_header(&rt.ospf_processes, |p| p.networks.len() + p.areas.len())
        + rt.ospfv3_processes.len()
        + rt.isis_processes.len()
        + sum_with_header(&rt.eigrp_processes, |p| p.networks.len())
        + sum_with_header(&rt.rip_processes, |p| p.networks.len())
        + sum_with_header(&rt.bgp_processes, |p| {
            p.neighbors.len() + p.networks.len() + p.aggregates.len()
        })
        + rt.static_routes.len()
        + rt.track_objects.len();
    if let Some(sec) = model.security.as_deref() {
        count += sum_with_header(sec.ipv4_acls.values(), |a| a.lines.len())
            + sum_with_header(sec.ipv6_acls.values(), |a| a.lines.len())
            + sec.network_object_groups.len()
            + sec.service_object_groups.len()
            + sec.nat_pools.len()
            + sec.nat_rules.len()
            + sec.security_zones.len()
            + sec.zone_policies.len();
    }
    if let Some(ovl) = model.overlays.as_deref() {
        count +=
            sum_with_header(ovl.pbr_policies.values(), |p| p.entries.len()) + ovl.vxlan_vnis.len();
    }
    if let Some(svc) = model.services.as_deref() {
        count += svc.lb_pools.len() + svc.virtual_servers.len();
    }
    if let Some(mgmt) = model.management.as_deref() {
        count += mgmt.aaa.login_lists.len() + mgmt.observability.snmp.communities.len();
    }
    count
}

fn short_hostname(name: &str) -> &str {
    name.split('.').next().unwrap_or(name)
}

fn merge_map<V>(target: &mut BTreeMap<String, V>, source: BTreeMap<String, V>) {
    for (k, v) in source {
        target.entry(k).or_insert(v);
    }
}

fn merge_catalog_map<V>(
    target: &mut hier_config_ir::CatalogMap<V>,
    source: hier_config_ir::CatalogMap<V>,
) {
    for (k, v) in source {
        if !target.contains_key(k.as_ref()) {
            target.insert(k, v);
        }
    }
}

fn merge_hydrated_model(target: &mut NeutralConfig, promoted: NeutralConfig) {
    macro_rules! merge_maps {
        ($t:expr, $p:expr => $($f:ident),+ $(,)?) => {
            $(merge_map(&mut $t.$f, $p.$f);)+
        };
    }
    macro_rules! merge_catalogs {
        ($t:expr, $p:expr => $($f:ident),+ $(,)?) => {
            $(merge_catalog_map(&mut $t.$f, $p.$f);)+
        };
    }
    if let Some(p_sec) = promoted.security {
        let p_sec = Arc::unwrap_or_clone(p_sec);
        let t_sec = target.security_mut();
        merge_maps!(t_sec, p_sec => nat_pools, security_zones);
        merge_catalogs!(
            t_sec,
            p_sec =>
                ipv4_acls,
                ipv6_acls,
                l2_acls,
                network_object_groups,
                service_object_groups,
                application_groups,
        );
        if !p_sec.zone_policies.is_empty() {
            let existing: BTreeSet<String> = t_sec
                .zone_policies
                .iter()
                .map(|r| r.name.to_string())
                .collect();
            t_sec.zone_policies.extend(
                p_sec
                    .zone_policies
                    .into_iter()
                    .filter(|r| !existing.contains(r.name.as_str())),
            );
        }
    }
    if !promoted.policy.is_empty() {
        let (p_pol, t_pol) = (Arc::unwrap_or_clone(promoted.policy), target.policy_mut());
        merge_catalogs!(
            t_pol,
            p_pol => prefix_lists, community_lists, as_path_lists, route_policies, route_conditions
        );
    }
    if let Some(p_ovl) = promoted.overlays {
        merge_map(&mut target.overlays_mut().pbr_policies, p_ovl.pbr_policies);
    }
    if let Some(p_svc) = promoted.services {
        let p_svc = Arc::unwrap_or_clone(p_svc);
        let t_svc = target.services_mut();
        merge_maps!(t_svc, p_svc => lb_pools, virtual_servers, nac_user_roles);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_ir::{NetworkObjectGroup, StructureId, StructureKind};

    fn make_net_group(name: &str, ip: [u8; 4], len: u8) -> Arc<NetworkObjectGroup> {
        Arc::new(
            NetworkObjectGroup::new(name)
                .with_prefix(Ipv4Prefix::new(Ipv4Addr::from(ip), len).expect("valid prefix")),
        )
    }

    fn device_with_net_group(name: &str, grp: Arc<NetworkObjectGroup>) -> NeutralDeviceConfig {
        let mut model = NeutralConfig::default();
        model
            .security_mut()
            .network_object_groups
            .insert(name.to_owned(), grp);
        NeutralDeviceConfig::from_model(model)
    }

    #[test]
    fn device_source_and_cold_hydration_promote_dormant_structures() {
        let mut model = NeutralConfig::default();
        model.dormant_structures_mut().insert(StructureId::new(
            StructureKind::NetworkObjectGroup,
            "ORPHAN_NET",
        ));
        let mut snap =
            NetworkSnapshot::new().with_device("fw-1", NeutralDeviceConfig::from_model(model));
        let src_expected = DeviceSource::new(Platform::FortinetFortios, "/tmp/fw-1.cfg");
        snap.set_device_source("fw-1", src_expected.clone());

        assert_eq!(snap.device_source("fw-1"), Some(&src_expected));
        assert_eq!(snap.policy_memory_stats().dormant_structures_count, 1);

        let promoted = snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "fw-1",
                |_dev| panic!("residual is empty; should hydrate from DeviceSource"),
                |src| {
                    assert_eq!(src.platform, Platform::FortinetFortios);
                    assert_eq!(src.file_path, "/tmp/fw-1.cfg");
                    Ok(device_with_net_group(
                        "ORPHAN_NET",
                        make_net_group("ORPHAN_NET", [192, 0, 2, 0], 24),
                    ))
                },
            )
            .expect("hydration succeeds");

        assert_eq!(promoted, 1);
        let fw = snap.device("fw-1").expect("fw-1 present");
        assert!(
            fw.neutral
                .dormant_structures
                .as_deref()
                .is_none_or(BTreeSet::is_empty)
        );
        assert!(
            fw.neutral
                .security
                .as_deref()
                .is_some_and(|s| s.network_object_groups.contains_key("ORPHAN_NET"))
        );
        assert_eq!(snap.policy_memory_stats().dormant_structures_count, 0);
        assert_eq!(snap.policy_memory_stats().unique_object_groups, 1);
    }

    #[test]
    fn snapshot_policy_memory_stats_deduplicates_across_inserted_devices() {
        let grp = make_net_group("SHARED", [198, 51, 100, 0], 24);
        let batch = (0..5).map(|idx| {
            (
                format!("fw-{idx}"),
                device_with_net_group("SHARED", Arc::new((*grp).clone())),
            )
        });

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices(batch);

        let stats = snap.policy_memory_stats();
        assert_eq!(stats.unique_object_groups, 1);
        assert_eq!(stats.total_object_group_bindings, 5);
        assert_eq!(stats.dormant_structures_count, 0);
        assert!(stats.interned_policy_bytes > 0);
    }

    #[test]
    fn try_prune_routed_link_matches_full_synthesize() {
        let mut r1 = NeutralConfig::default();
        let mut r1_if = NeutralInterface::new("GigabitEthernet0/0")
            .with_ipv4_address(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 12, 1), 30).expect("v4"));
        r1_if.enabled = Some(true);
        r1.interfaces
            .insert("GigabitEthernet0/0".to_string(), r1_if);
        let mut r1_lo = NeutralInterface::new("Loopback0")
            .with_ipv4_address(Ipv4Prefix::new(Ipv4Addr::new(10, 255, 0, 1), 32).expect("v4"));
        r1_lo.enabled = Some(true);
        r1.interfaces.insert("Loopback0".to_string(), r1_lo);

        let mut r2 = NeutralConfig::default();
        let mut r2_if = NeutralInterface::new("GigabitEthernet0/0")
            .with_ipv4_address(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 12, 2), 30).expect("v4"));
        r2_if.enabled = Some(true);
        r2.interfaces
            .insert("GigabitEthernet0/0".to_string(), r2_if);

        let snap = NetworkSnapshot::new()
            .with_device("r1", NeutralDeviceConfig::from_neutral(r1))
            .with_device("r2", NeutralDeviceConfig::from_neutral(r2));
        let topo = snap.synthesize();

        let mut dev1 = snap.device("r1").expect("r1").clone();
        dev1.neutral
            .interfaces
            .get_mut("GigabitEthernet0/0")
            .expect("if1")
            .enabled = Some(false);
        let mut dev2 = snap.device("r2").expect("r2").clone();
        dev2.neutral
            .interfaces
            .get_mut("GigabitEthernet0/0")
            .expect("if2")
            .enabled = Some(false);
        let failed_snap = snap.clone().with_device("r1", dev1).with_device("r2", dev2);

        let pruned = topo
            .try_prune_routed_link(
                &snap,
                "r1",
                "GigabitEthernet0/0",
                "r2",
                "GigabitEthernet0/0",
            )
            .expect("pure routed link must use fast prune");
        assert_eq!(pruned, failed_snap.synthesize());
    }
}
