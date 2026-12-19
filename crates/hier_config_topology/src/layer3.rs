//! Layer 3 IPv4/IPv6 adjacency synthesis with RFC 3021 `/31` & RFC 6164 `/127`
//! support, strict VRF isolation, `/32`/`/128` loopback exclusion, and optional
//! L1/L2 broadcast-domain scoping.

use crate::advanced::{TunnelEdge, synthesize_tunnel_edges, synthesize_tunnel_l3_edges};
use crate::layer1::Layer1Topology;
use crate::layer2::{Layer2Topology, parse_svi_vlan};
use crate::nfv_sdwan::{InlineNfvHop, synthesize_transparent_nfv_l3_edges};
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use hier_config_ir::{DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, SwitchportMode};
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

    /// Synthesizes Layer 3 adjacencies for `snapshot`.
    ///
    /// When `snapshot.raw_layer1()` is `Some(_)`, two interfaces peer only if
    /// they share a Layer 2 broadcast domain in `layer2`. When no explicit L1
    /// topology is supplied, peering falls back to global shared-subnet
    /// matching across distinct nodes (matching Batfish's default L3 inference).
    pub fn synthesize(snapshot: &NetworkSnapshot, layer2: &Layer2Topology) -> Self {
        let active_l1 = snapshot.synthesize_layer1();
        let has_tunnels = snapshot.devices().values().any(|d| {
            d.neutral
                .interfaces
                .values()
                .any(|i| i.is_enabled() && i.tunnel.is_some())
        });
        let tunnel_edges = if has_tunnels {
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
            if endpoints.len() < 2 {
                continue;
            }
            if scoped_by_l1 {
                synthesize_scoped_bucket_edges(&mut edges, &endpoints, canonical_prefix, layer2);
            } else {
                synthesize_unscoped_bucket_edges(&mut edges, &endpoints, canonical_prefix);
            }
        }

        if !tunnel_edges.is_empty() {
            for te_l3 in synthesize_tunnel_l3_edges(snapshot, tunnel_edges) {
                edges.insert(te_l3);
            }
        }

        let has_nfv = snapshot.devices().values().any(|d| {
            d.neutral
                .switching
                .as_deref()
                .is_some_and(|s| !s.transparent_bridges.is_empty())
        });
        if has_nfv {
            for nfv_l3 in synthesize_transparent_nfv_l3_edges(snapshot, active_l1) {
                edges.insert(nfv_l3);
            }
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
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled()
                || iface.bundle_id.is_some()
                || iface.tunnel.is_some()
                || (iface.ipv4_addresses().is_empty() && iface.ipv6_addresses().is_empty())
            {
                continue;
            }
            if matches!(
                iface.switchport_mode(),
                Some(SwitchportMode::Access | SwitchportMode::Trunk)
            ) {
                continue;
            }
            if let Some(svi_vlan) = parse_svi_vlan(&iface.name) {
                let active = if explicit_vlans {
                    device
                        .neutral
                        .vlans()
                        .and_then(|vs| vs.get(&svi_vlan))
                        .is_some_and(hier_config_ir::NeutralVlan::is_active)
                } else {
                    device
                        .neutral
                        .vlans()
                        .and_then(|vs| vs.get(&svi_vlan))
                        .is_none_or(hier_config_ir::NeutralVlan::is_active)
                };
                if !active {
                    continue;
                }
            }

            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            insert_interface_prefixes(
                &mut buckets,
                device_name.as_str(),
                iface.name.as_str(),
                vrf,
                iface.ipv4_addresses(),
                iface.ipv6_addresses(),
            );
        }
    }

    for host in snapshot.hosts().values() {
        if !host.enabled {
            continue;
        }
        let vrf = host.effective_vrf();
        insert_interface_prefixes(
            &mut buckets,
            host.name.as_str(),
            host.interface.as_str(),
            vrf,
            &host.ipv4_addresses,
            &host.ipv6_addresses,
        );
    }

    buckets
}

fn insert_interface_prefixes<'a>(
    buckets: &mut HashMap<IpPrefix, Vec<L3Candidate<'a>>>,
    node: &'a str,
    interface: &'a str,
    vrf: &'a str,
    ipv4_addresses: &[Ipv4Prefix],
    ipv6_addresses: &[Ipv6Prefix],
) {
    for &prefix in ipv4_addresses {
        if is_valid_ipv4_peering_address(prefix) {
            let key = IpPrefix::V4(prefix.canonical());
            buckets.entry(key).or_default().push(L3Candidate {
                node,
                interface,
                vrf,
                ip: IpAddr::V4(prefix.addr()),
            });
        }
    }

    for &prefix in ipv6_addresses {
        if is_valid_ipv6_peering_address(prefix) {
            let key = IpPrefix::V6(prefix.canonical());
            buckets.entry(key).or_default().push(L3Candidate {
                node,
                interface,
                vrf,
                ip: IpAddr::V6(prefix.addr()),
            });
        }
    }
}

/// Returns `true` if `prefix` represents a valid IPv4 interface address that
/// can participate in Layer 3 subnet peering.
///
/// - `/32` (loopback/host) and `/0` are excluded.
/// - `/31` (RFC 3021 point-to-point) permits both addresses in the prefix.
/// - `/1..=/30` broadcast subnets exclude the network and broadcast addresses.
pub const fn is_valid_ipv4_peering_address(prefix: Ipv4Prefix) -> bool {
    let len = prefix.prefix_len();
    if len == 0 || len == 32 {
        return false;
    }
    if len == 31 {
        return true;
    }
    let addr = prefix.addr().to_bits();
    let net = prefix.network().to_bits();
    let bcast = prefix.broadcast().to_bits();
    addr != net && addr != bcast
}

/// Returns `true` if `prefix` represents a valid IPv6 interface address that
/// can participate in Layer 3 subnet peering.
///
/// - `/128` (loopback/host) and `/0` are excluded.
/// - `/127` (RFC 6164 point-to-point) permits both addresses in the prefix.
/// - `/1..=/126` subnets exclude the all-zeros subnet-router anycast address.
pub const fn is_valid_ipv6_peering_address(prefix: Ipv6Prefix) -> bool {
    let len = prefix.prefix_len();
    if len == 0 || len == 128 {
        return false;
    }
    if len == 127 {
        return true;
    }
    prefix.addr().to_bits() != prefix.network().to_bits()
}

fn synthesize_unscoped_bucket_edges(
    edges: &mut BTreeSet<Layer3Edge>,
    endpoints: &[L3Candidate<'_>],
    canonical_prefix: IpPrefix,
) {
    let mut any_same_vrf_peer = false;
    let mut same_node_multi_vrf = false;
    for (idx, a) in endpoints.iter().enumerate() {
        for b in &endpoints[idx + 1..] {
            if a.node == b.node {
                if a.vrf != b.vrf {
                    same_node_multi_vrf = true;
                }
                continue;
            }
            if a.ip == b.ip {
                continue;
            }
            if a.vrf == b.vrf {
                any_same_vrf_peer = true;
                insert_l3_edge_pair(edges, a, b, canonical_prefix);
            }
        }
    }

    // When a subnet is unambiguous (no overlapping VRFs on the same device and no
    // competing same-VRF peerings on that subnet), allow PE-CE / firewall VRFs with
    // distinct local names (e.g. `vr1` <-> `default`, `vrf CUST` <-> `default`) to peer.
    if !any_same_vrf_peer && !same_node_multi_vrf {
        for (idx, a) in endpoints.iter().enumerate() {
            for b in &endpoints[idx + 1..] {
                if a.node == b.node || a.ip == b.ip {
                    continue;
                }
                insert_l3_edge_pair(edges, a, b, canonical_prefix);
            }
        }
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

    for group in domain_buckets.values() {
        if group.len() < 2 {
            continue;
        }
        emit_scoped_domain_group(edges, endpoints, group, canonical_prefix);
    }
}

fn emit_scoped_domain_group(
    edges: &mut BTreeSet<Layer3Edge>,
    endpoints: &[L3Candidate<'_>],
    group: &[usize],
    canonical_prefix: IpPrefix,
) {
    let mut any_same_vrf = false;
    let mut same_node_multi_vrf = false;
    for (pos, &idx_a) in group.iter().enumerate() {
        let a = &endpoints[idx_a];
        for &idx_b in &group[pos + 1..] {
            let b = &endpoints[idx_b];
            if a.node == b.node && a.vrf != b.vrf {
                same_node_multi_vrf = true;
                continue;
            }
            if a.ip == b.ip || (a.node == b.node && a.interface == b.interface) {
                continue;
            }
            if a.vrf == b.vrf {
                any_same_vrf = true;
                insert_l3_edge_pair(edges, a, b, canonical_prefix);
            }
        }
    }
    if !any_same_vrf && !same_node_multi_vrf {
        for (pos, &idx_a) in group.iter().enumerate() {
            let a = &endpoints[idx_a];
            for &idx_b in &group[pos + 1..] {
                let b = &endpoints[idx_b];
                if a.ip == b.ip || a.node == b.node {
                    continue;
                }
                insert_l3_edge_pair(edges, a, b, canonical_prefix);
            }
        }
    }
}

fn insert_l3_edge_pair(
    edges: &mut BTreeSet<Layer3Edge>,
    a: &L3Candidate<'_>,
    b: &L3Candidate<'_>,
    canonical_prefix: IpPrefix,
) {
    let ep_a = NodeInterface::new(a.node, a.interface);
    let ep_b = NodeInterface::new(b.node, b.interface);
    edges.insert(Layer3Edge::new(
        ep_a.clone(),
        ep_b.clone(),
        a.ip,
        b.ip,
        canonical_prefix,
        a.vrf.to_string(),
    ));
    edges.insert(Layer3Edge::new(
        ep_b,
        ep_a,
        b.ip,
        a.ip,
        canonical_prefix,
        b.vrf.to_string(),
    ));
}

fn synthesize_peer_interface_l3_edges(
    snapshot: &NetworkSnapshot,
    edges: &mut BTreeSet<Layer3Edge>,
) {
    for (dev_name, device) in snapshot.devices() {
        let Some(peers) = device
            .vendor_ext
            .as_deref()
            .map(|ve| &ve.data().interface_peers)
            .filter(|m| !m.is_empty())
        else {
            continue;
        };
        for (iface_name, iface_a) in &device.neutral.interfaces {
            if !iface_a.is_enabled() {
                continue;
            }
            let Some(peer_name) = peers.get(iface_name).map(String::as_str) else {
                continue;
            };
            if iface_name.as_str() >= peer_name {
                continue;
            }
            let Some(iface_b) = device.neutral.interfaces.get(peer_name) else {
                continue;
            };
            if !iface_b.is_enabled()
                || peers.get(peer_name).map(String::as_str) != Some(iface_name.as_str())
            {
                continue;
            }
            let vrf_a = iface_a.vrf().unwrap_or(DEFAULT_VRF);
            let vrf_b = iface_b.vrf().unwrap_or(DEFAULT_VRF);
            let ep_a = NodeInterface::new(dev_name, iface_name);
            let ep_b = NodeInterface::new(dev_name, peer_name);

            for pfx_a in iface_a.ipv4_addresses() {
                for pfx_b in iface_b.ipv4_addresses() {
                    if pfx_a.prefix_len() == pfx_b.prefix_len()
                        && pfx_a.network() == pfx_b.network()
                        && pfx_a.addr() != pfx_b.addr()
                    {
                        let Ok(canon) = Ipv4Prefix::new(pfx_a.network(), pfx_a.prefix_len()) else {
                            continue;
                        };
                        let prefix = IpPrefix::V4(canon);
                        edges.insert(Layer3Edge::new(
                            ep_a.clone(),
                            ep_b.clone(),
                            IpAddr::V4(pfx_a.addr()),
                            IpAddr::V4(pfx_b.addr()),
                            prefix,
                            vrf_a.to_string(),
                        ));
                        edges.insert(Layer3Edge::new(
                            ep_b.clone(),
                            ep_a.clone(),
                            IpAddr::V4(pfx_b.addr()),
                            IpAddr::V4(pfx_a.addr()),
                            prefix,
                            vrf_b.to_string(),
                        ));
                    }
                }
            }

            for pfx_a in iface_a.ipv6_addresses() {
                for pfx_b in iface_b.ipv6_addresses() {
                    if pfx_a.prefix_len() == pfx_b.prefix_len()
                        && pfx_a.network() == pfx_b.network()
                        && pfx_a.addr() != pfx_b.addr()
                    {
                        let Ok(canon) = Ipv6Prefix::new(pfx_a.network(), pfx_a.prefix_len()) else {
                            continue;
                        };
                        let prefix = IpPrefix::V6(canon);
                        edges.insert(Layer3Edge::new(
                            ep_a.clone(),
                            ep_b.clone(),
                            IpAddr::V6(pfx_a.addr()),
                            IpAddr::V6(pfx_b.addr()),
                            prefix,
                            vrf_a.to_string(),
                        ));
                        edges.insert(Layer3Edge::new(
                            ep_b.clone(),
                            ep_a.clone(),
                            IpAddr::V6(pfx_b.addr()),
                            IpAddr::V6(pfx_a.addr()),
                            prefix,
                            vrf_b.to_string(),
                        ));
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
    for l1_edge in active_l1.edges() {
        if l1_edge.node1.node >= l1_edge.node2.node {
            continue;
        }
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
        let vrf_a = if_a.vrf().unwrap_or(DEFAULT_VRF);
        let vrf_b = if_b.vrf().unwrap_or(DEFAULT_VRF);

        if let (Some(ip_a), Some(ip_b)) = (
            resolve_donor_ipv4(&dev_a.neutral, if_a),
            resolve_donor_ipv4(&dev_b.neutral, if_b),
        ) && ip_a != ip_b
            && let (Ok(pfx_a), Ok(pfx_b)) = (Ipv4Prefix::new(ip_a, 32), Ipv4Prefix::new(ip_b, 32))
        {
            edges.insert(Layer3Edge::new(
                ep_a.clone(),
                ep_b.clone(),
                IpAddr::V4(ip_a),
                IpAddr::V4(ip_b),
                IpPrefix::V4(pfx_b),
                vrf_a.to_string(),
            ));
            edges.insert(Layer3Edge::new(
                ep_b.clone(),
                ep_a.clone(),
                IpAddr::V4(ip_b),
                IpAddr::V4(ip_a),
                IpPrefix::V4(pfx_a),
                vrf_b.to_string(),
            ));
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
                let prefix = IpPrefix::V6(canon);
                edges.insert(Layer3Edge::new(
                    ep_a.clone(),
                    ep_b.clone(),
                    IpAddr::V6(ll_a),
                    IpAddr::V6(ll_b),
                    prefix,
                    vrf_a.to_string(),
                ));
                edges.insert(Layer3Edge::new(
                    ep_b,
                    ep_a,
                    IpAddr::V6(ll_b),
                    IpAddr::V6(ll_a),
                    prefix,
                    vrf_b.to_string(),
                ));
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
    if matches!(
        cur.switchport_mode(),
        Some(SwitchportMode::Access | SwitchportMode::Trunk)
    ) {
        return None;
    }
    Some(cur)
}

fn resolve_donor_ipv4(
    model: &hier_config_ir::NeutralConfig,
    iface: &hier_config_ir::NeutralInterface,
) -> Option<Ipv4Addr> {
    if let Some(donor_name) = iface.unnumbered_donor()
        && let Some(donor) = model.interfaces.get(donor_name)
        && donor.is_enabled()
    {
        return donor.ipv4_addresses().first().map(|p| p.addr());
    }
    None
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
