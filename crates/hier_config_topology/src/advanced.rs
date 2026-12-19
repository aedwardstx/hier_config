//! Advanced Layer 2 / Layer 3 / overlay topology synthesis:
//!
//! - 802.1Q VLAN tag push/pop/translate (`VlanRewrite`) edge matching
//! - MLAG / Cisco NX-OS vPC peer-link domain merging
//! - VRRP / HSRP active virtual-IP owner resolution feeding [`IpOwners`]
//! - GRE / `IPsec` tunnel overlay edge synthesis ([`TunnelEdge`])
//! - VXLAN L2/L3 VNI overlay edge synthesis ([`VxlanEdge`])

use crate::layer1::Layer1Topology;
use crate::layer2::{Layer2Edge, Layer2Node, Layer2Topology};
use crate::layer3::{
    Layer3Edge, Layer3Topology, is_valid_ipv4_peering_address, is_valid_ipv6_peering_address,
};
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, IpPrefix, NeutralConfig, NeutralInterface, SwitchportMode,
    TunnelConfig, VlanRewrite, VxlanVniConfig,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

// ---------------------------------------------------------------------------
// VLAN tag rewrite L2 matching
// ---------------------------------------------------------------------------

/// Computes matching `(local_vlan_1, local_vlan_2)` pairs across a logical link
/// `(ep1, ep2)` when at least one endpoint configures a [`VlanRewrite`] action.
#[must_use]
pub fn match_vlan_rewrite_pairs(
    snapshot: &NetworkSnapshot,
    ep1: &NodeInterface,
    ep2: &NodeInterface,
) -> Vec<(Option<u16>, Option<u16>)> {
    let w1 = wire_to_local_vlans(snapshot, ep1);
    let w2 = wire_to_local_vlans(snapshot, ep2);
    let mut pairs = BTreeSet::new();

    for (wire_tag, locals1) in &w1 {
        if let Some(locals2) = w2.get(wire_tag) {
            for &l1 in locals1 {
                for &l2 in locals2 {
                    pairs.insert((l1, l2));
                }
            }
        }
    }

    pairs.into_iter().collect()
}

/// Maps wire-side VLAN tag (`None` = untagged, `Some(vid)` = tagged) to the set
/// of local VLAN IDs on `endpoint` after applying any configured [`VlanRewrite`].
fn wire_to_local_vlans(
    snapshot: &NetworkSnapshot,
    endpoint: &NodeInterface,
) -> BTreeMap<Option<u16>, BTreeSet<Option<u16>>> {
    let mut map: BTreeMap<Option<u16>, BTreeSet<Option<u16>>> = BTreeMap::new();
    let Some(iface) = snapshot.interface(endpoint) else {
        if snapshot.is_interface_enabled(endpoint) {
            map.entry(None).or_default().insert(None);
        }
        return map;
    };
    if !iface.is_enabled() {
        return map;
    }

    let base_vlans = collect_base_wire_vlans(snapshot, &endpoint.node, iface);
    match iface.vlan_rewrite() {
        None => base_vlans,
        Some(&VlanRewrite::Push(pushed_vlan)) => {
            if snapshot.is_vlan_active(&endpoint.node, pushed_vlan) {
                // Untagged wire frames get `pushed_vlan` pushed on ingress (popped on egress).
                map.entry(None).or_default().insert(Some(pushed_vlan));
            }
            for (wire, locals) in base_vlans {
                if wire.is_some() {
                    map.entry(wire).or_default().extend(locals);
                }
            }
            map
        }
        Some(&VlanRewrite::Pop) => {
            // Tagged frames on wire are popped to local untagged/access context.
            let local_target = match iface.switchport_mode() {
                Some(SwitchportMode::Access) => Some(iface.access_vlan().unwrap_or(1)),
                _ => iface.native_vlan(),
            };
            for (wire, locals) in base_vlans {
                if let Some(tag) = wire {
                    map.entry(Some(tag)).or_default().insert(local_target);
                } else {
                    map.entry(None).or_default().extend(locals);
                }
            }
            // If no explicit tagged VLANs were listed on the popping port, allow popping
            // any active VLAN declared on the device.
            if let Some(dev) = snapshot.device(&endpoint.node)
                && let Some(vlans) = dev.neutral.vlans()
            {
                for vlan in vlans.values().filter(|v| v.is_active()) {
                    map.entry(Some(vlan.id)).or_default().insert(local_target);
                }
            }
            map
        }
        Some(&VlanRewrite::Swap(wire_vlan, local_vlan)) => {
            if snapshot.is_vlan_active(&endpoint.node, local_vlan) {
                map.entry(Some(wire_vlan))
                    .or_default()
                    .insert(Some(local_vlan));
            }
            for (wire, locals) in base_vlans {
                if wire != Some(wire_vlan) && wire != Some(local_vlan) {
                    map.entry(wire).or_default().extend(locals);
                }
            }
            map
        }
    }
}

fn collect_base_wire_vlans(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    iface: &NeutralInterface,
) -> BTreeMap<Option<u16>, BTreeSet<Option<u16>>> {
    let mut map: BTreeMap<Option<u16>, BTreeSet<Option<u16>>> = BTreeMap::new();
    match iface.switchport_mode() {
        None | Some(SwitchportMode::Routed) => {
            map.entry(None).or_default().insert(None);
        }
        Some(SwitchportMode::Access) => {
            let vlan = iface.access_vlan().unwrap_or(1);
            if snapshot.is_vlan_active(device_name, vlan) {
                map.entry(None).or_default().insert(Some(vlan));
            }
        }
        Some(SwitchportMode::Trunk) => {
            let raw_native = iface.native_vlan().unwrap_or(1);
            let allowed = iface.allowed_vlans();
            let native_vlan = if allowed.is_none_or(|a| a.contains(&raw_native)) {
                snapshot
                    .is_vlan_active(device_name, raw_native)
                    .then_some(raw_native)
            } else {
                None
            };
            if let Some(nv) = native_vlan {
                map.entry(None).or_default().insert(Some(nv));
            }
            let tagged: BTreeSet<u16> = if let Some(allowed) = allowed {
                allowed
                    .iter()
                    .filter(|&v| Some(v) != native_vlan && snapshot.is_vlan_active(device_name, v))
                    .collect()
            } else {
                snapshot
                    .device(device_name)
                    .and_then(|dev| dev.neutral.vlans())
                    .map_or_default(|vlans| {
                        vlans
                            .values()
                            .filter(|v| v.is_active() && Some(v.id) != native_vlan)
                            .map(|v| v.id)
                            .collect()
                    })
            };
            for vid in tagged {
                map.entry(Some(vid)).or_default().insert(Some(vid));
            }
        }
    }
    map
}

// ---------------------------------------------------------------------------
// MLAG / vPC peer-link domain merging
// ---------------------------------------------------------------------------

/// A synthesized MLAG / Cisco NX-OS vPC peer pair sharing a domain ID.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MlagPeerPair {
    /// Shared MLAG / vPC domain identifier.
    pub domain_id: String,
    /// First chassis name.
    pub node1: String,
    /// Second chassis name.
    pub node2: String,
    /// Peer-link interface on `node1`, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_link1: Option<String>,
    /// Peer-link interface on `node2`, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_link2: Option<String>,
    /// Shared MLAG/vPC member LAG IDs present on both peers: `(mlag_id, lag_on_node1, lag_on_node2)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_member_lags: Vec<(u32, String, String)>,
}

/// Synthesizes MLAG / vPC peer pairs across all devices in `snapshot`.
#[must_use]
pub fn synthesize_mlag_pairs(
    snapshot: &NetworkSnapshot,
    active_l1: Option<&Layer1Topology>,
) -> Vec<MlagPeerPair> {
    let mut by_domain: BTreeMap<&str, Vec<(&str, &hier_config_ir::MlagDomain)>> = BTreeMap::new();
    for (name, dev) in snapshot.devices() {
        if let Some(mlag) = dev.neutral.mlag()
            && !mlag.domain_id.is_empty()
        {
            by_domain
                .entry(mlag.domain_id.as_str())
                .or_default()
                .push((name.as_str(), mlag));
        }
    }

    let mut pairs = Vec::new();
    for (domain_id, members) in by_domain {
        for (idx, &(n1, m1)) in members.iter().enumerate() {
            for &(n2, m2) in &members[idx + 1..] {
                if !mlag_peers_connected(snapshot, active_l1, n1, m1, n2, m2) {
                    continue;
                }
                let mut shared_member_lags = Vec::new();
                for (&mlag_id, lag1) in &m1.member_lags {
                    if let Some(lag2) = m2.member_lags.get(&mlag_id) {
                        shared_member_lags.push((mlag_id, lag1.clone(), lag2.clone()));
                    }
                }
                pairs.push(MlagPeerPair {
                    domain_id: domain_id.to_string(),
                    node1: n1.to_string(),
                    node2: n2.to_string(),
                    peer_link1: m1.peer_link.clone(),
                    peer_link2: m2.peer_link.clone(),
                    shared_member_lags,
                });
            }
        }
    }
    pairs.sort();
    pairs
}

fn mlag_peers_connected(
    snapshot: &NetworkSnapshot,
    active_l1: Option<&Layer1Topology>,
    n1: &str,
    m1: &hier_config_ir::MlagDomain,
    n2: &str,
    m2: &hier_config_ir::MlagDomain,
) -> bool {
    // Check explicit peer-link L1 wiring if L1 is present and both have peer_link configured.
    if let (Some(l1), Some(pl1), Some(pl2)) = (active_l1, &m1.peer_link, &m2.peer_link) {
        let linked = l1.edges().iter().any(|e| {
            let ep1_ok = is_interface_or_bundle_member(snapshot, &e.node1, n1, pl1)
                && is_interface_or_bundle_member(snapshot, &e.node2, n2, pl2);
            let ep2_ok = is_interface_or_bundle_member(snapshot, &e.node1, n2, pl2)
                && is_interface_or_bundle_member(snapshot, &e.node2, n1, pl1);
            ep1_ok || ep2_ok
        });
        if linked {
            return true;
        }
    }

    // Check mutual peer_address ownership on active interfaces.
    if let (Some(p1), Some(p2)) = (m1.peer_address, m2.peer_address)
        && device_owns_ip(snapshot, n2, p1)
        && device_owns_ip(snapshot, n1, p2)
    {
        return true;
    }

    // Fallback when no L1 topology is supplied: both configured with peer_link in same domain.
    active_l1.is_none() && m1.peer_link.is_some() && m2.peer_link.is_some()
}

fn is_interface_or_bundle_member(
    snapshot: &NetworkSnapshot,
    ep: &NodeInterface,
    device_name: &str,
    target_iface: &str,
) -> bool {
    if ep.node != device_name {
        return false;
    }
    if ep.interface == target_iface {
        return true;
    }
    snapshot.interface(ep).and_then(|i| i.bundle_id()) == Some(target_iface)
}

/// Computes virtual L2 edges bridging shared MLAG/vPC member LAGs across peer-link domains.
#[must_use]
pub fn mlag_member_l2_edges(
    snapshot: &NetworkSnapshot,
    mlag_pairs: &[MlagPeerPair],
) -> Vec<Layer2Edge> {
    let mut edges = Vec::new();
    for pair in mlag_pairs {
        for &(_mlag_id, ref lag1, ref lag2) in &pair.shared_member_lags {
            let ep1 = NodeInterface::new(pair.node1.clone(), lag1.clone());
            let ep2 = NodeInterface::new(pair.node2.clone(), lag2.clone());
            let (Some(i1), Some(i2)) = (snapshot.interface(&ep1), snapshot.interface(&ep2)) else {
                continue;
            };
            if !i1.is_enabled() || !i2.is_enabled() {
                continue;
            }
            let vlans1 = interface_local_vlans(snapshot, &pair.node1, i1);
            let vlans2 = interface_local_vlans(snapshot, &pair.node2, i2);
            for vid in vlans1.intersection(&vlans2) {
                let n1 = Layer2Node::new(pair.node1.clone(), lag1.clone(), Some(*vid));
                let n2 = Layer2Node::new(pair.node2.clone(), lag2.clone(), Some(*vid));
                edges.push(Layer2Edge::new(n1.clone(), n2.clone()));
                edges.push(Layer2Edge::new(n2, n1));
            }
        }
    }
    edges
}

fn interface_local_vlans(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    iface: &NeutralInterface,
) -> BTreeSet<u16> {
    let mut vlans = BTreeSet::new();
    match iface.switchport_mode() {
        Some(SwitchportMode::Access) => {
            let v = iface.access_vlan().unwrap_or(1);
            if snapshot.is_vlan_active(device_name, v) {
                vlans.insert(v);
            }
        }
        Some(SwitchportMode::Trunk) => {
            if let Some(nv) = iface.native_vlan()
                && snapshot.is_vlan_active(device_name, nv)
            {
                vlans.insert(nv);
            }
            if let Some(allowed) = iface.allowed_vlans() {
                for v in allowed {
                    if snapshot.is_vlan_active(device_name, v) {
                        vlans.insert(v);
                    }
                }
            } else if let Some(dev) = snapshot.device(device_name)
                && let Some(dev_vlans) = dev.neutral.vlans()
            {
                for v in dev_vlans.values().filter(|v| v.is_active()) {
                    vlans.insert(v.id);
                }
            }
        }
        None | Some(SwitchportMode::Routed) => {}
    }
    vlans
}

// ---------------------------------------------------------------------------
// VRRP / HSRP active virtual-IP owner resolution & IpOwners
// ---------------------------------------------------------------------------

/// Resolved active gateway election result for a VRRP or HSRP group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FhrpActiveOwner {
    /// FHRP protocol (`Vrrp` or `Hsrp`).
    pub protocol: FhrpProtocol,
    /// Numeric VRRP/HSRP group ID.
    pub group_id: u16,
    /// Shared virtual gateway IP address.
    pub virtual_ip: IpAddr,
    /// VRF owning the virtual IP.
    pub vrf: String,
    /// Elected active router name.
    pub active_node: String,
    /// Elected active router interface name.
    pub active_interface: String,
    /// Winning priority value.
    pub priority: u16,
    /// Interface IP address used for tie-breaking (if configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_ip: Option<IpAddr>,
    /// Standby/backup endpoints participating in the same group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub standby_endpoints: Vec<NodeInterface>,
}

/// Complete active IP ownership table combining interface/host IPs and elected
/// VRRP/HSRP virtual IP owners.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpOwners {
    /// Map of `vrf -> ip -> set of active owning NodeInterface endpoints`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub owners: BTreeMap<String, BTreeMap<IpAddr, BTreeSet<NodeInterface>>>,
    /// Elected active FHRP (VRRP/HSRP) virtual IP owners.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fhrp_active: Vec<FhrpActiveOwner>,
}

impl IpOwners {
    /// Synthesizes [`IpOwners`] for `snapshot`, including VRRP/HSRP active owner
    /// election (highest priority, then highest interface IP tie-break) and
    /// excluding `IPsec`-backed tunnel interfaces whose session failed to establish.
    #[must_use]
    pub fn synthesize(snapshot: &NetworkSnapshot, layer2: &Layer2Topology) -> Self {
        let has_ipsec_tunnels = snapshot.devices().values().any(|d| {
            d.neutral
                .interfaces
                .values()
                .any(|i| i.is_enabled() && i.tunnel.as_deref().is_some_and(TunnelConfig::is_ipsec))
        });
        if has_ipsec_tunnels {
            let tunnel_edges = synthesize_tunnel_edges(snapshot);
            Self::synthesize_with_tunnels(snapshot, layer2, &tunnel_edges)
        } else {
            Self::synthesize_with_tunnels(snapshot, layer2, &[])
        }
    }

    /// Synthesizes [`IpOwners`] using pre-computed `tunnel_edges` so `IPsec`-backed
    /// tunnel interfaces whose session failed to establish are marked operationally
    /// down and omitted from active IP ownership.
    #[must_use]
    pub fn synthesize_with_tunnels(
        snapshot: &NetworkSnapshot,
        layer2: &Layer2Topology,
        tunnel_edges: &[TunnelEdge],
    ) -> Self {
        let down_ipsec = failed_ipsec_tunnel_interfaces(snapshot, tunnel_edges);
        let mut owners: BTreeMap<String, BTreeMap<IpAddr, BTreeSet<NodeInterface>>> =
            BTreeMap::new();

        // 1. Direct active L3 interface IPs.
        register_device_ip_owners(snapshot, &down_ipsec, &mut owners);

        // 2. Host endpoint IPs.
        for host in snapshot.hosts().values() {
            if !host.enabled {
                continue;
            }
            let vrf = host.effective_vrf().to_string();
            let ep = host.node_interface();
            let vrf_map = owners.entry(vrf).or_default();
            for p in &host.ipv4_addresses {
                vrf_map
                    .entry(IpAddr::V4(p.addr()))
                    .or_default()
                    .insert(ep.clone());
            }
            for p in &host.ipv6_addresses {
                vrf_map
                    .entry(IpAddr::V6(p.addr()))
                    .or_default()
                    .insert(ep.clone());
            }
        }

        // 3. VRRP / HSRP active virtual IP election.
        let fhrp_active = resolve_fhrp_active_owners(snapshot, layer2);
        for active in &fhrp_active {
            owners
                .entry(active.vrf.clone())
                .or_default()
                .entry(active.virtual_ip)
                .or_default()
                .insert(NodeInterface::new(
                    active.active_node.clone(),
                    active.active_interface.clone(),
                ));
        }

        Self {
            owners,
            fhrp_active,
        }
    }

    /// Returns the owning endpoints for `(vrf, ip)`, if any.
    #[must_use]
    pub fn owners_of(&self, vrf: &str, ip: IpAddr) -> Option<&BTreeSet<NodeInterface>> {
        self.owners.get(vrf).and_then(|ips| ips.get(&ip))
    }
}

fn register_device_ip_owners(
    snapshot: &NetworkSnapshot,
    down_ipsec: &BTreeSet<NodeInterface>,
    owners: &mut BTreeMap<String, BTreeMap<IpAddr, BTreeSet<NodeInterface>>>,
) {
    for (device_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled()
                || iface.bundle_id.is_some()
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
            let ep = NodeInterface::new(device_name.clone(), iface.name.clone());
            if down_ipsec.contains(&ep) {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            let vrf_map = if let Some(map) = owners.get_mut(vrf) {
                map
            } else {
                owners.entry(vrf.to_string()).or_default()
            };
            for p in iface.ipv4_addresses() {
                vrf_map
                    .entry(IpAddr::V4(p.addr()))
                    .or_default()
                    .insert(ep.clone());
            }
            for p in iface.ipv6_addresses() {
                vrf_map
                    .entry(IpAddr::V6(p.addr()))
                    .or_default()
                    .insert(ep.clone());
            }
        }
    }
}

#[derive(Debug, Clone)]
struct FhrpCandidate {
    endpoint: NodeInterface,
    priority: u16,
    interface_ip: Option<IpAddr>,
    interface_subnet: Option<IpPrefix>,
}

fn matching_fhrp_interface_subnet(
    iface: &NeutralInterface,
    virtual_ip: IpAddr,
) -> Option<IpPrefix> {
    match virtual_ip {
        IpAddr::V4(v4) => iface
            .ipv4_addresses()
            .iter()
            .find(|p| p.contains(v4))
            .or_else(|| iface.ipv4_addresses().first())
            .map(|p| IpPrefix::V4(p.canonical())),
        IpAddr::V6(v6) => iface
            .ipv6_addresses()
            .iter()
            .find(|p| p.contains(v6))
            .or_else(|| iface.ipv6_addresses().first())
            .map(|p| IpPrefix::V6(p.canonical())),
    }
}

/// Resolves active VRRP/HSRP virtual-IP owners using highest priority, then
/// highest interface IP address tie-break, then deterministic `(node, interface)`.
///
/// Group IDs are scoped per L2 broadcast domain (when L1 topology is present)
/// and per interface subnet so reusing the same group ID on separate subnets
/// or broadcast domains never collides.
#[must_use]
pub fn resolve_fhrp_active_owners(
    snapshot: &NetworkSnapshot,
    layer2: &Layer2Topology,
) -> Vec<FhrpActiveOwner> {
    type GroupKey = (String, FhrpProtocol, u16, IpAddr);
    let scoped_by_l1 = snapshot.raw_layer1().is_some();
    let mut grouped: BTreeMap<GroupKey, Vec<FhrpCandidate>> = BTreeMap::new();

    for (device_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled() || iface.bundle_id.is_some() || iface.fhrp_groups().is_empty() {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            let ep = NodeInterface::new(device_name.clone(), iface.name.clone());
            for g in iface.fhrp_groups() {
                let interface_ip = match g.virtual_ip {
                    IpAddr::V4(_) => iface.ipv4_addresses().first().map(|p| IpAddr::V4(p.addr())),
                    IpAddr::V6(_) => iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())),
                };
                let interface_subnet = matching_fhrp_interface_subnet(iface, g.virtual_ip);
                grouped
                    .entry((vrf.clone(), g.protocol, g.group_id, g.virtual_ip))
                    .or_default()
                    .push(FhrpCandidate {
                        endpoint: ep.clone(),
                        priority: g.priority,
                        interface_ip,
                        interface_subnet,
                    });
            }
        }
    }

    let mut results = Vec::new();
    for ((vrf, protocol, group_id, virtual_ip), candidates) in grouped {
        let partitions = partition_fhrp_candidates(candidates, scoped_by_l1, layer2);
        for mut part in partitions {
            part.sort_by(|a, b| {
                b.priority
                    .cmp(&a.priority)
                    .then_with(|| b.interface_ip.cmp(&a.interface_ip))
                    .then_with(|| a.endpoint.cmp(&b.endpoint))
            });
            let Some((winner, rest)) = part.split_first() else {
                continue;
            };
            results.push(FhrpActiveOwner {
                protocol,
                group_id,
                virtual_ip,
                vrf: vrf.clone(),
                active_node: winner.endpoint.node.clone(),
                active_interface: winner.endpoint.interface.clone(),
                priority: winner.priority,
                interface_ip: winner.interface_ip,
                standby_endpoints: rest.iter().map(|c| c.endpoint.clone()).collect(),
            });
        }
    }

    results.sort();
    results
}

fn partition_fhrp_candidates(
    candidates: Vec<FhrpCandidate>,
    scoped_by_l1: bool,
    layer2: &Layer2Topology,
) -> Vec<Vec<FhrpCandidate>> {
    if candidates.len() <= 1 {
        return vec![candidates];
    }
    if scoped_by_l1 {
        let mut by_domain: HashMap<(u32, Option<IpPrefix>), Vec<FhrpCandidate>> = HashMap::new();
        let mut unmapped: Vec<Vec<FhrpCandidate>> = Vec::new();
        for cand in candidates {
            if let Some(dom_id) = layer2.broadcast_domain_id(&cand.endpoint) {
                by_domain
                    .entry((dom_id, cand.interface_subnet))
                    .or_default()
                    .push(cand);
            } else {
                unmapped.push(vec![cand]);
            }
        }
        let mut partitions: Vec<Vec<FhrpCandidate>> = by_domain.into_values().collect();
        partitions.extend(unmapped);
        return partitions;
    }
    let mut by_subnet: HashMap<Option<IpPrefix>, Vec<FhrpCandidate>> = HashMap::new();
    for cand in candidates {
        by_subnet
            .entry(cand.interface_subnet)
            .or_default()
            .push(cand);
    }
    by_subnet.into_values().collect()
}

// ---------------------------------------------------------------------------
// GRE / IPsec tunnel overlay edge synthesis
// ---------------------------------------------------------------------------

/// Directed GRE or `IPsec` tunnel overlay adjacency between two tunnel interfaces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TunnelEdge {
    /// Local tunnel interface endpoint.
    pub node1: NodeInterface,
    /// Remote tunnel interface endpoint.
    pub node2: NodeInterface,
    /// Local underlay tunnel source IP.
    pub source_ip: IpAddr,
    /// Remote underlay tunnel destination IP.
    pub destination_ip: IpAddr,
    /// Optional matching GRE tunnel key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_key: Option<u32>,
    /// `true` when both endpoints have compatible `IPsec` protection enabled.
    pub is_ipsec: bool,
    /// Local `IPsec` protection profile name, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipsec_profile: Option<String>,
    /// VRF of the tunnel overlay interface.
    pub vrf: String,
}

struct TunnelEndpoint<'a> {
    endpoint: NodeInterface,
    vrf: String,
    source_ip: IpAddr,
    destination_ip: Option<IpAddr>,
    tunnel_key: Option<u32>,
    is_ipsec: bool,
    ipsec_profile: Option<String>,
    pre_shared_key: Option<&'a hier_config_ir::SecretValue>,
    overlay_subnets: Vec<IpPrefix>,
}

fn collect_tunnel_endpoints(snapshot: &NetworkSnapshot) -> Vec<TunnelEndpoint<'_>> {
    let mut endpoints = Vec::new();
    for (device_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            let Some(tun) = &iface.tunnel else {
                continue;
            };
            let Some(src) = tun.source_ip else {
                continue;
            };
            if src.is_unspecified() || !device_owns_ip(snapshot, device_name, src) {
                continue;
            }
            // Treat `None` (multipoint GRE/DMVPN) and unspecified `0.0.0.0` / `::`
            // (wildcard `IKEv2` keyring) uniformly as dynamic/wildcard destinations.
            let destination_ip = tun.destination_ip.filter(|ip| !ip.is_unspecified());
            let overlay_subnets = if destination_ip.is_none() {
                collect_overlay_peering_subnets(iface)
            } else {
                Vec::new()
            };
            endpoints.push(TunnelEndpoint {
                endpoint: NodeInterface::new(device_name.clone(), iface.name.clone()),
                vrf: iface.vrf().unwrap_or(DEFAULT_VRF).to_string(),
                source_ip: src,
                destination_ip,
                tunnel_key: tun.tunnel_key,
                is_ipsec: tun.is_ipsec(),
                ipsec_profile: tun.ipsec_profile.clone(),
                pre_shared_key: tun.pre_shared_key.as_ref(),
                overlay_subnets,
            });
        }
    }
    endpoints
}

fn collect_overlay_peering_subnets(iface: &NeutralInterface) -> Vec<IpPrefix> {
    let mut subnets = Vec::new();
    for &p in iface.ipv4_addresses() {
        if is_valid_ipv4_peering_address(p) {
            subnets.push(IpPrefix::V4(p.canonical()));
        }
    }
    for &p in iface.ipv6_addresses() {
        if is_valid_ipv6_peering_address(p) {
            subnets.push(IpPrefix::V6(p.canonical()));
        }
    }
    subnets
}

fn tunnels_compatible(a: &TunnelEndpoint<'_>, b: &TunnelEndpoint<'_>) -> bool {
    a.endpoint.node != b.endpoint.node
        && a.source_ip != b.source_ip
        && a.source_ip.is_ipv4() == b.source_ip.is_ipv4()
        && a.tunnel_key == b.tunnel_key
        && a.is_ipsec == b.is_ipsec
        && a.pre_shared_key == b.pre_shared_key
}

fn insert_tunnel_pair(
    edges: &mut BTreeSet<TunnelEdge>,
    a: &TunnelEndpoint<'_>,
    b: &TunnelEndpoint<'_>,
) {
    edges.insert(TunnelEdge {
        node1: a.endpoint.clone(),
        node2: b.endpoint.clone(),
        source_ip: a.source_ip,
        destination_ip: b.source_ip,
        tunnel_key: a.tunnel_key,
        is_ipsec: a.is_ipsec,
        ipsec_profile: a.ipsec_profile.clone(),
        vrf: a.vrf.clone(),
    });
    edges.insert(TunnelEdge {
        node1: b.endpoint.clone(),
        node2: a.endpoint.clone(),
        source_ip: b.source_ip,
        destination_ip: a.source_ip,
        tunnel_key: b.tunnel_key,
        is_ipsec: b.is_ipsec,
        ipsec_profile: b.ipsec_profile.clone(),
        vrf: b.vrf.clone(),
    });
}

fn pair_wildcard_tunnel_endpoints(
    endpoints: &[TunnelEndpoint<'_>],
    p2p_by_dst: &HashMap<IpAddr, Vec<usize>>,
    wildcard_by_overlay: &HashMap<(String, IpPrefix), Vec<usize>>,
    edges: &mut BTreeSet<TunnelEdge>,
) {
    // Multipoint / wildcard hub <-> Point-to-point spoke pairs.
    for a in endpoints.iter().filter(|ep| ep.destination_ip.is_none()) {
        if let Some(spokes) = p2p_by_dst.get(&a.source_ip) {
            for &idx_b in spokes {
                let b = &endpoints[idx_b];
                if tunnels_compatible(a, b) {
                    insert_tunnel_pair(edges, a, b);
                }
            }
        }
    }

    // Multipoint / wildcard <-> Multipoint / wildcard pairs sharing VRF & overlay subnet.
    for group in wildcard_by_overlay.values() {
        for (pos, &idx_a) in group.iter().enumerate() {
            let a = &endpoints[idx_a];
            for &idx_b in &group[pos + 1..] {
                let b = &endpoints[idx_b];
                if tunnels_compatible(a, b) {
                    insert_tunnel_pair(edges, a, b);
                }
            }
        }
    }
}

/// Synthesizes directed GRE/IPsec [`TunnelEdge`]s across all enabled tunnel
/// interfaces in `snapshot`.
///
/// Handles both point-to-point GRE/IPsec tunnels and multipoint GRE / DMVPN
/// tunnels (`destination_ip: None`) as well as wildcard `0.0.0.0` / `::` `IKEv2`
/// keyring peer addresses gracefully without panicking:
/// - Point-to-point endpoints peer when their `(source_ip, destination_ip)`
///   pairs are reciprocals.
/// - Multipoint / wildcard endpoints peer with point-to-point spokes targeting
///   their `source_ip`, and with other multipoint / wildcard endpoints that
///   share the same VRF and overlay peering subnet.
/// - Tunnels with missing, unspecified, or unowned `source_ip` are skipped
///   safely.
#[must_use]
pub fn synthesize_tunnel_edges(snapshot: &NetworkSnapshot) -> Vec<TunnelEdge> {
    let endpoints = collect_tunnel_endpoints(snapshot);

    let mut p2p_by_src_dst: HashMap<(IpAddr, IpAddr), Vec<usize>> =
        HashMap::with_capacity(endpoints.len());
    let mut p2p_by_dst: HashMap<IpAddr, Vec<usize>> = HashMap::new();
    let mut wildcard_by_overlay: HashMap<(String, IpPrefix), Vec<usize>> = HashMap::new();

    for (idx, ep) in endpoints.iter().enumerate() {
        if let Some(dst) = ep.destination_ip {
            p2p_by_src_dst
                .entry((ep.source_ip, dst))
                .or_default()
                .push(idx);
            p2p_by_dst.entry(dst).or_default().push(idx);
        } else {
            for &pfx in &ep.overlay_subnets {
                wildcard_by_overlay
                    .entry((ep.vrf.clone(), pfx))
                    .or_default()
                    .push(idx);
            }
        }
    }

    let mut edges = BTreeSet::new();

    // Point-to-point <-> Point-to-point reciprocal pairs.
    for (idx_a, a) in endpoints.iter().enumerate() {
        if let Some(a_dst) = a.destination_ip
            && let Some(peers) = p2p_by_src_dst.get(&(a_dst, a.source_ip))
        {
            for &idx_b in peers.iter().filter(|&&idx_b| idx_b > idx_a) {
                let b = &endpoints[idx_b];
                if tunnels_compatible(a, b) {
                    insert_tunnel_pair(&mut edges, a, b);
                }
            }
        }
    }

    pair_wildcard_tunnel_endpoints(&endpoints, &p2p_by_dst, &wildcard_by_overlay, &mut edges);

    edges.into_iter().collect()
}

/// Returns the set of enabled `IPsec`-backed tunnel interfaces whose `IPsec`
/// session failed to establish (i.e. no compatible established `IPsec`
/// [`TunnelEdge`] terminates on that interface).
#[must_use]
pub fn failed_ipsec_tunnel_interfaces(
    snapshot: &NetworkSnapshot,
    tunnel_edges: &[TunnelEdge],
) -> BTreeSet<NodeInterface> {
    let mut established: HashSet<&NodeInterface> = HashSet::new();
    for edge in tunnel_edges {
        if edge.is_ipsec {
            established.insert(&edge.node1);
            established.insert(&edge.node2);
        }
    }
    let mut failed = BTreeSet::new();
    for (device_name, device) in snapshot.devices() {
        for iface in device.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            if !iface.tunnel.as_deref().is_some_and(TunnelConfig::is_ipsec) {
                continue;
            }
            let ep = NodeInterface::new(device_name.clone(), iface.name.clone());
            if !established.contains(&ep) {
                failed.insert(ep);
            }
        }
    }
    failed
}

/// Returns `true` when `endpoint` is an enabled `IPsec`-backed tunnel interface
/// with an established `IPsec` session in `tunnel_edges`.
#[must_use]
pub fn is_ipsec_tunnel_operationally_up(
    snapshot: &NetworkSnapshot,
    tunnel_edges: &[TunnelEdge],
    endpoint: &NodeInterface,
) -> bool {
    let Some((_, iface)) = snapshot.resolve_interface(endpoint) else {
        return false;
    };
    if !iface.is_enabled() || !iface.tunnel.as_deref().is_some_and(TunnelConfig::is_ipsec) {
        return false;
    }
    tunnel_edges
        .iter()
        .any(|edge| edge.is_ipsec && (&edge.node1 == endpoint || &edge.node2 == endpoint))
}

/// Fast coarse-grained reachability check (`accepted` vs `not`) over `layer3`
/// in `vrf` without constructing full packet trace trees.
///
/// Used during control-plane session and tunnel underlay convergence to verify
/// whether `src_node` can reach any active owner of `(vrf, dst_ip)`.
#[must_use]
pub fn is_underlay_ip_reachable_fast(
    layer3: &Layer3Topology,
    ip_owners: &IpOwners,
    src_node: &str,
    vrf: &str,
    dst_ip: IpAddr,
) -> bool {
    let Some(owners) = ip_owners.owners_of(vrf, dst_ip) else {
        return false;
    };
    if owners.iter().any(|ep| ep.node == src_node) {
        return true;
    }
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for edge in layer3.edges() {
        if edge.vrf == vrf {
            adj.entry(edge.node1.node.as_str())
                .or_default()
                .push(edge.node2.node.as_str());
        }
    }
    let mut visited: HashSet<&str> = HashSet::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    visited.insert(src_node);
    queue.push_back(src_node);
    while let Some(node) = queue.pop_front() {
        let Some(neighbors) = adj.get(node) else {
            continue;
        };
        for &next in neighbors {
            if owners.iter().any(|ep| ep.node == next) {
                return true;
            }
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }
    false
}

/// Synthesizes GRE/`IPsec` tunnel edges filtered by fast coarse-grained
/// bidirectional underlay reachability (`is_underlay_ip_reachable_fast`).
#[must_use]
pub fn synthesize_tunnel_edges_with_reachability(
    snapshot: &NetworkSnapshot,
    layer3: &Layer3Topology,
    ip_owners: &IpOwners,
) -> Vec<TunnelEdge> {
    synthesize_tunnel_edges(snapshot)
        .into_iter()
        .filter(|edge| {
            is_underlay_ip_reachable_fast(
                layer3,
                ip_owners,
                &edge.node1.node,
                DEFAULT_VRF,
                edge.destination_ip,
            ) && is_underlay_ip_reachable_fast(
                layer3,
                ip_owners,
                &edge.node2.node,
                DEFAULT_VRF,
                edge.source_ip,
            )
        })
        .collect()
}

/// Synthesizes Layer 3 overlay edges for compatible GRE/IPsec tunnel pairs that
/// share a subnet and VRF on their tunnel interfaces.
#[must_use]
pub fn synthesize_tunnel_l3_edges(
    snapshot: &NetworkSnapshot,
    tunnel_edges: &[TunnelEdge],
) -> Vec<Layer3Edge> {
    let mut out = BTreeSet::new();
    for te in tunnel_edges {
        let (Some(i1), Some(i2)) = (snapshot.interface(&te.node1), snapshot.interface(&te.node2))
        else {
            continue;
        };
        let vrf1 = i1.vrf().unwrap_or(DEFAULT_VRF);
        let vrf2 = i2.vrf().unwrap_or(DEFAULT_VRF);
        if vrf1 != vrf2 {
            continue;
        }
        for &p1 in i1.ipv4_addresses() {
            if !is_valid_ipv4_peering_address(p1) {
                continue;
            }
            for &p2 in i2.ipv4_addresses() {
                if is_valid_ipv4_peering_address(p2)
                    && p1.canonical() == p2.canonical()
                    && p1.addr() != p2.addr()
                {
                    out.insert(Layer3Edge::new(
                        te.node1.clone(),
                        te.node2.clone(),
                        IpAddr::V4(p1.addr()),
                        IpAddr::V4(p2.addr()),
                        IpPrefix::V4(p1.canonical()),
                        vrf1.to_string(),
                    ));
                }
            }
        }
        for &p1 in i1.ipv6_addresses() {
            if !is_valid_ipv6_peering_address(p1) {
                continue;
            }
            for &p2 in i2.ipv6_addresses() {
                if is_valid_ipv6_peering_address(p2)
                    && p1.canonical() == p2.canonical()
                    && p1.addr() != p2.addr()
                {
                    out.insert(Layer3Edge::new(
                        te.node1.clone(),
                        te.node2.clone(),
                        IpAddr::V6(p1.addr()),
                        IpAddr::V6(p2.addr()),
                        IpPrefix::V6(p1.canonical()),
                        vrf1.to_string(),
                    ));
                }
            }
        }
    }
    out.into_iter().collect()
}

// ---------------------------------------------------------------------------
// VXLAN L2 / L3 VNI overlay edge synthesis
// ---------------------------------------------------------------------------

/// Directed VXLAN L2 or L3 VNI overlay adjacency between two VTEPs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VxlanEdge {
    /// Shared 24-bit VXLAN Network Identifier.
    pub vni: u32,
    /// `true` for an L3 VNI overlay edge, `false` for an L2 VNI overlay edge.
    pub is_l3: bool,
    /// Local VTEP device name.
    pub node1: String,
    /// Local VTEP IP address.
    pub vtep1: IpAddr,
    /// Remote VTEP device name.
    pub node2: String,
    /// Remote VTEP IP address.
    pub vtep2: IpAddr,
    /// VXLAN UDP destination port.
    pub udp_port: u16,
    /// Local VLAN ID on `node1` (for L2 VNIs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan1: Option<u16>,
    /// Remote VLAN ID on `node2` (for L2 VNIs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan2: Option<u16>,
    /// VRF name associated with the VNI (for L3 VNIs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
}

/// Resolves the active VTEP IP address for `vni_cfg` on `config`.
///
/// Prefers explicit `vni_cfg.vtep_ip`, falling back to the primary IP of
/// `vni_cfg.source_interface` when that interface exists and is enabled.
#[must_use]
pub fn resolve_vtep_ip(config: &NeutralConfig, vni_cfg: &VxlanVniConfig) -> Option<IpAddr> {
    if let Some(ip) = vni_cfg.vtep_ip {
        return Some(ip);
    }
    let src_name = vni_cfg.source_interface.as_deref()?;
    let iface = config.interfaces.get(src_name)?;
    if !iface.is_enabled() {
        return None;
    }
    iface
        .ipv4_addresses()
        .first()
        .map(|p| IpAddr::V4(p.addr()))
        .or_else(|| iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())))
}

/// Synthesizes directed [`VxlanEdge`]s across all compatible VXLAN VTEPs in `snapshot`.
#[must_use]
pub fn synthesize_vxlan_edges(snapshot: &NetworkSnapshot) -> Vec<VxlanEdge> {
    struct VtepEntry<'a> {
        node: &'a str,
        vtep_ip: IpAddr,
        cfg: &'a VxlanVniConfig,
    }

    let mut by_vni: BTreeMap<u32, Vec<VtepEntry<'_>>> = BTreeMap::new();
    for (node_name, dev) in snapshot.devices() {
        let Some(vnis) = dev.neutral.vxlan_vnis() else {
            continue;
        };
        for (&vni, cfg) in vnis {
            let Some(vtep_ip) = resolve_vtep_ip(&dev.neutral, cfg) else {
                continue;
            };
            by_vni.entry(vni).or_default().push(VtepEntry {
                node: node_name.as_str(),
                vtep_ip,
                cfg,
            });
        }
    }

    let mut edges = BTreeSet::new();
    for (vni, entries) in by_vni {
        for (idx, a) in entries.iter().enumerate() {
            for b in &entries[idx + 1..] {
                if a.node == b.node || a.vtep_ip == b.vtep_ip {
                    continue;
                }
                if a.cfg.is_l3 != b.cfg.is_l3 || a.cfg.udp_port != b.cfg.udp_port {
                    continue;
                }
                if !vxlan_vteps_compatible(a.cfg, a.vtep_ip, b.cfg, b.vtep_ip) {
                    continue;
                }
                edges.insert(VxlanEdge {
                    vni,
                    is_l3: a.cfg.is_l3,
                    node1: a.node.to_string(),
                    vtep1: a.vtep_ip,
                    node2: b.node.to_string(),
                    vtep2: b.vtep_ip,
                    udp_port: a.cfg.udp_port,
                    vlan1: a.cfg.vlan,
                    vlan2: b.cfg.vlan,
                    vrf: a.cfg.vrf.clone().or_else(|| b.cfg.vrf.clone()),
                });
                edges.insert(VxlanEdge {
                    vni,
                    is_l3: b.cfg.is_l3,
                    node1: b.node.to_string(),
                    vtep1: b.vtep_ip,
                    node2: a.node.to_string(),
                    vtep2: a.vtep_ip,
                    udp_port: b.cfg.udp_port,
                    vlan1: b.cfg.vlan,
                    vlan2: a.cfg.vlan,
                    vrf: b.cfg.vrf.clone().or_else(|| a.cfg.vrf.clone()),
                });
            }
        }
    }

    edges.into_iter().collect()
}

fn vxlan_vteps_compatible(
    a: &VxlanVniConfig,
    vtep_a: IpAddr,
    b: &VxlanVniConfig,
    vtep_b: IpAddr,
) -> bool {
    let has_rts = !a.import_rts.is_empty()
        || !a.export_rts.is_empty()
        || !b.import_rts.is_empty()
        || !b.export_rts.is_empty();
    if has_rts {
        let a_to_b = !a.export_rts.is_disjoint(&b.import_rts);
        let b_to_a = !b.export_rts.is_disjoint(&a.import_rts);
        if a_to_b && b_to_a {
            return true;
        }
    }

    let has_flood = !a.flood_vteps.is_empty() || !b.flood_vteps.is_empty();
    if has_flood {
        return a.flood_vteps.contains(&vtep_b) && b.flood_vteps.contains(&vtep_a);
    }

    // When neither explicit RTs nor static flood lists are specified, matching VNI + UDP port peers.
    !has_rts
}

fn device_owns_ip(snapshot: &NetworkSnapshot, device_name: &str, ip: IpAddr) -> bool {
    let Some(dev) = snapshot.device(device_name) else {
        return false;
    };
    dev.neutral.interfaces.values().any(|iface| {
        if !iface.is_enabled() {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
            IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
        }
    })
}
