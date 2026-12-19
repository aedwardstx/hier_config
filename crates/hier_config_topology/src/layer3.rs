//! Layer 3 IPv4/IPv6 adjacency synthesis with RFC 3021 `/31` & RFC 6164 `/127`
//! support, strict VRF isolation, `/32`/`/128` loopback exclusion, and optional
//! L1/L2 broadcast-domain scoping.

use crate::advanced::{TunnelEdge, synthesize_tunnel_edges, synthesize_tunnel_l3_edges};
use crate::layer1::Layer1Topology;
use crate::layer2::{Layer2Topology, is_switchport_l2, parse_svi_vlan};
use crate::nfv_sdwan::{InlineNfvHop, synthesize_transparent_nfv_l3_edges};
use crate::snapshot::{NetworkSnapshot, NodeInterface, device_vlan_is_active};
use hier_config_ir::{
    DEFAULT_ETHERNET_IP_MTU, DEFAULT_VRF, EffectiveMtu, IpPrefix, Ipv4Prefix, Ipv6Prefix,
    MtuSource, effective_mtu, is_loopback_interface_name,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};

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

/// Synthesized Layer 3 adjacency graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Layer3Topology {
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    edges: BTreeSet<Layer3Edge>,
}

impl Layer3Topology {
    /// Creates an empty [`Layer3Topology`].
    pub const fn new() -> Self {
        Self {
            edges: BTreeSet::new(),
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
        let buckets = collect_subnet_buckets(snapshot);
        let mut edges = BTreeSet::new();

        for (canonical_prefix, endpoints) in buckets {
            if endpoints.len() >= 2 {
                if scoped_by_l1 {
                    synthesize_scoped_bucket_edges(
                        &mut edges,
                        &endpoints,
                        canonical_prefix,
                        layer2,
                    );
                } else {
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
        Self { edges }
    }

    /// Returns all directed Layer 3 edges.
    pub const fn edges(&self) -> &BTreeSet<Layer3Edge> {
        &self.edges
    }

    /// Returns `true` if there are no Layer 3 edges.
    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }

    /// Returns the number of directed Layer 3 edges.
    pub fn len(&self) -> usize {
        self.edges.len()
    }

    /// Returns `true` if a directed Layer 3 adjacency exists from `node1` to `node2`.
    pub fn contains_endpoints(&self, node1: &NodeInterface, node2: &NodeInterface) -> bool {
        let lower = min_edge_for_pair(node1.clone(), node2.clone());
        self.edges
            .range(lower..)
            .take_while(|edge| &edge.node1 == node1 && &edge.node2 == node2)
            .next()
            .is_some()
    }

    /// Returns all outgoing Layer 3 edges originating from `endpoint`.
    pub fn neighbors(&self, endpoint: &NodeInterface) -> Vec<&Layer3Edge> {
        let lower = min_edge_for_pair(
            endpoint.clone(),
            NodeInterface::new(String::new(), String::new()),
        );
        self.edges
            .range(lower..)
            .take_while(|edge| &edge.node1 == endpoint)
            .collect()
    }

    /// Returns all directed Layer 3 edges whose endpoints have mismatched
    /// effective IP/L3 MTUs (exempting loopback endpoints).
    #[must_use]
    pub fn mtu_mismatches(&self, snapshot: &NetworkSnapshot) -> Vec<Layer3MtuMismatch> {
        let mut mismatches = Vec::new();
        for edge in &self.edges {
            if is_loopback_interface_name(&edge.node1.interface)
                || is_loopback_interface_name(&edge.node2.interface)
            {
                continue;
            }
            let mtu1 = resolve_l3_endpoint_mtu(snapshot, &edge.node1);
            let mtu2 = resolve_l3_endpoint_mtu(snapshot, &edge.node2);
            if mtu1.mtu != mtu2.mtu {
                mismatches.push(Layer3MtuMismatch {
                    node1: edge.node1.clone(),
                    node2: edge.node2.clone(),
                    mtu1,
                    mtu2,
                    vrf: edge.vrf.clone(),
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

fn collect_subnet_buckets(snapshot: &NetworkSnapshot) -> HashMap<IpPrefix, Vec<L3Candidate<'_>>> {
    let mut buckets: HashMap<IpPrefix, Vec<L3Candidate<'_>>> = HashMap::new();

    for (device_name, device) in snapshot.devices() {
        let explicit_vlans = snapshot.device_requires_explicit_vlan_definition(device_name, device);
        for iface in device.neutral.interfaces.values().filter(|i| {
            i.is_enabled()
                && i.bundle_id.is_none()
                && i.tunnel.is_none()
                && !is_switchport_l2(i)
                && (!i.ipv4_addresses().is_empty() || !i.ipv6_addresses().is_empty())
        }) {
            if parse_svi_vlan(&iface.name)
                .is_some_and(|v| !device_vlan_is_active(device, explicit_vlans, v))
            {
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

fn emit_bucket_edges(
    edges: &mut BTreeSet<Layer3Edge>,
    candidates: &[L3Candidate<'_>],
    canonical_prefix: IpPrefix,
    allow_same_node_same_vrf: bool,
) {
    let mut any_same_vrf = false;
    let mut same_node_multi_vrf = false;
    for (idx, a) in candidates.iter().enumerate() {
        for b in &candidates[idx + 1..] {
            if a.node == b.node {
                if a.vrf != b.vrf {
                    same_node_multi_vrf = true;
                    continue;
                }
                if !allow_same_node_same_vrf || a.interface == b.interface {
                    continue;
                }
            }
            if a.ip == b.ip {
                continue;
            }
            if a.vrf == b.vrf {
                any_same_vrf = true;
                insert_l3_edge_pair(edges, a, b, canonical_prefix);
            }
        }
    }

    // When a subnet is unambiguous (no overlapping VRFs on the same device and no
    // competing same-VRF peerings on that subnet), allow PE-CE / firewall VRFs with
    // distinct local names (e.g. `vr1` <-> `default`, `vrf CUST` <-> `default`) to peer.
    if !any_same_vrf && !same_node_multi_vrf {
        for (idx, a) in candidates.iter().enumerate() {
            for b in &candidates[idx + 1..] {
                if a.node == b.node || a.ip == b.ip {
                    continue;
                }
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
    for l1_edge in active_l1
        .edges()
        .iter()
        .filter(|e| e.node1.node < e.node2.node)
    {
        let (Some(dev_a), Some(dev_b)) = (
            snapshot.devices().get(&l1_edge.node1.node),
            snapshot.devices().get(&l1_edge.node2.node),
        ) else {
            continue;
        };
        let (Some(if_a), Some(if_b)) = (
            resolve_routed_unnumbered_iface(&dev_a.neutral, &l1_edge.node1.interface),
            resolve_routed_unnumbered_iface(&dev_b.neutral, &l1_edge.node2.interface),
        ) else {
            continue;
        };
        let ep_a = NodeInterface::new(l1_edge.node1.node.clone(), if_a.name.clone());
        let ep_b = NodeInterface::new(l1_edge.node2.node.clone(), if_b.name.clone());
        if edges
            .iter()
            .any(|e| e.node1 == ep_a && e.node2 == ep_b && e.ip1.is_ipv4())
        {
            continue;
        }
        let (vrf_a, vrf_b) = (
            if_a.vrf().unwrap_or(DEFAULT_VRF),
            if_b.vrf().unwrap_or(DEFAULT_VRF),
        );
        if let (Some(ip_a), Some(ip_b)) = (
            resolve_donor_ipv4(&dev_a.neutral, if_a),
            resolve_donor_ipv4(&dev_b.neutral, if_b),
        ) && ip_a != ip_b
            && let (Ok(pfx_a), Ok(pfx_b)) = (Ipv4Prefix::new(ip_a, 32), Ipv4Prefix::new(ip_b, 32))
        {
            insert_bidir_l3(
                edges,
                (&ep_a, IpAddr::V4(ip_a), IpPrefix::V4(pfx_b), vrf_a),
                (&ep_b, IpAddr::V4(ip_b), IpPrefix::V4(pfx_a), vrf_b),
            );
        }
        if has_bgp_interface_neighbor(&dev_a.neutral, &if_a.name)
            && has_bgp_interface_neighbor(&dev_b.neutral, &if_b.name)
        {
            let ll_a = deterministic_link_local_ipv6(&l1_edge.node1.node, &if_a.name);
            let ll_b = deterministic_link_local_ipv6(&l1_edge.node2.node, &if_b.name);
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
