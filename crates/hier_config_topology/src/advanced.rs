//! Advanced Layer 2 / Layer 3 / overlay topology synthesis:
//!
//! - 802.1Q VLAN tag push/pop/translate (`VlanRewrite`) edge matching
//! - MLAG / Cisco NX-OS vPC peer-link domain merging
//! - VRRP / HSRP active virtual-IP owner resolution feeding [`IpOwners`]
//! - GRE / `IPsec` tunnel overlay edge synthesis ([`TunnelEdge`])
//! - VXLAN L2/L3 VNI overlay edge synthesis ([`VxlanEdge`])

use crate::layer1::Layer1Topology;
use crate::layer2::{
    Layer2Edge, Layer2Node, Layer2Topology, active_trunk_vlans, is_switchport_l2,
    resolve_trunk_framing,
};
use crate::layer3::{Layer3Edge, Layer3Topology, for_each_peering_addr};
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, NeutralInterface,
    SwitchportMode, TunnelConfig, VlanRewrite, VxlanVniConfig,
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
            let mut out: BTreeMap<_, _> = base_vlans
                .into_iter()
                .filter(|(w, _)| w.is_some())
                .collect();
            if snapshot.is_vlan_active(&endpoint.node, pushed_vlan) {
                out.entry(None).or_default().insert(Some(pushed_vlan));
            }
            out
        }
        Some(&VlanRewrite::Pop) => {
            let local_target = match iface.switchport_mode() {
                Some(SwitchportMode::Access | SwitchportMode::Dot1qTunnel) => {
                    Some(iface.access_vlan().unwrap_or(1))
                }
                _ => iface.native_vlan(),
            };
            for (wire, locals) in base_vlans {
                if let Some(tag) = wire {
                    map.entry(Some(tag)).or_default().insert(local_target);
                } else {
                    map.entry(None).or_default().extend(locals);
                }
            }
            if let Some(vlans) = snapshot
                .device(&endpoint.node)
                .and_then(|d| d.neutral.vlans())
            {
                for vlan in vlans.values().filter(|v| v.is_active()) {
                    map.entry(Some(vlan.id)).or_default().insert(local_target);
                }
            }
            map
        }
        Some(&VlanRewrite::Swap(wire_vlan, local_vlan)) => {
            let mut out: BTreeMap<_, _> = base_vlans
                .into_iter()
                .filter(|(w, _)| *w != Some(wire_vlan) && *w != Some(local_vlan))
                .collect();
            if snapshot.is_vlan_active(&endpoint.node, local_vlan) {
                out.entry(Some(wire_vlan))
                    .or_default()
                    .insert(Some(local_vlan));
            }
            out
        }
    }
}

fn device_and_explicit_vlans<'a>(
    snapshot: &'a NetworkSnapshot,
    device_name: &str,
) -> (Option<&'a hier_config_ir::NeutralDeviceConfig>, bool) {
    let device = snapshot.device(device_name);
    let explicit =
        device.is_some_and(|d| snapshot.device_requires_explicit_vlan_definition(device_name, d));
    (device, explicit)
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
        Some(SwitchportMode::Access | SwitchportMode::Dot1qTunnel) => {
            let vlan = iface.access_vlan().unwrap_or(1);
            if snapshot.is_vlan_active(device_name, vlan) {
                map.entry(None).or_default().insert(Some(vlan));
            }
        }
        Some(SwitchportMode::Trunk) => {
            let (device, explicit) = device_and_explicit_vlans(snapshot, device_name);
            let (native_vlan, tagged_vlans) = resolve_trunk_framing(device, explicit, iface);
            if let Some(nv) = native_vlan {
                map.entry(None).or_default().insert(Some(nv));
            }
            for vid in tagged_vlans {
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
        if let Some(mlag) = dev.neutral.mlag().filter(|m| !m.domain_id.is_empty()) {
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
                let shared_member_lags = m1
                    .member_lags
                    .iter()
                    .filter_map(|(&id, l1)| {
                        m2.member_lags
                            .get(&id)
                            .map(|l2| (id, l1.clone(), l2.clone()))
                    })
                    .collect();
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
    if let (Some(l1), Some(pl1), Some(pl2)) = (active_l1, &m1.peer_link, &m2.peer_link) {
        let matches = |a, b| {
            is_interface_or_bundle_member(snapshot, a, n1, pl1)
                && is_interface_or_bundle_member(snapshot, b, n2, pl2)
        };
        if l1
            .edges()
            .iter()
            .any(|e| matches(&e.node1, &e.node2) || matches(&e.node2, &e.node1))
        {
            return true;
        }
    }
    if let (Some(p1), Some(p2)) = (m1.peer_address, m2.peer_address)
        && device_owns_ip(snapshot, n2, p1)
        && device_owns_ip(snapshot, n1, p2)
    {
        return true;
    }
    active_l1.is_none() && m1.peer_link.is_some() && m2.peer_link.is_some()
}

fn is_interface_or_bundle_member(
    snapshot: &NetworkSnapshot,
    ep: &NodeInterface,
    device_name: &str,
    target_iface: &str,
) -> bool {
    ep.node == device_name
        && (ep.interface == target_iface
            || snapshot.interface(ep).and_then(|i| i.bundle_id()) == Some(target_iface))
}

/// Computes virtual L2 edges bridging shared MLAG/vPC member LAGs across peer-link domains.
#[must_use]
pub fn mlag_member_l2_edges(
    snapshot: &NetworkSnapshot,
    mlag_pairs: &[MlagPeerPair],
) -> Vec<Layer2Edge> {
    let mut edges = Vec::new();
    for pair in mlag_pairs {
        for (_, lag1, lag2) in &pair.shared_member_lags {
            let (ep1, ep2) = (
                NodeInterface::new(pair.node1.clone(), lag1.clone()),
                NodeInterface::new(pair.node2.clone(), lag2.clone()),
            );
            let (Some(i1), Some(i2)) = (snapshot.interface(&ep1), snapshot.interface(&ep2)) else {
                continue;
            };
            if !i1.is_enabled() || !i2.is_enabled() {
                continue;
            }
            let vlans1 = interface_local_vlans(snapshot, &pair.node1, i1);
            let vlans2 = interface_local_vlans(snapshot, &pair.node2, i2);
            for &vid in vlans1.intersection(&vlans2) {
                let n1 = Layer2Node::new(pair.node1.clone(), lag1.clone(), Some(vid));
                let n2 = Layer2Node::new(pair.node2.clone(), lag2.clone(), Some(vid));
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
        Some(SwitchportMode::Access | SwitchportMode::Dot1qTunnel) => {
            let v = iface.access_vlan().unwrap_or(1);
            if snapshot.is_vlan_active(device_name, v) {
                vlans.insert(v);
            }
        }
        Some(SwitchportMode::Trunk) => {
            let (device, explicit) = device_and_explicit_vlans(snapshot, device_name);
            vlans = active_trunk_vlans(device, explicit, iface.allowed_vlans(), None);
            if let Some(nv) = iface.native_vlan()
                && snapshot.is_vlan_active(device_name, nv)
            {
                vlans.insert(nv);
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

fn is_enabled_ipsec_tunnel(iface: &NeutralInterface) -> bool {
    iface.is_enabled() && iface.tunnel.as_deref().is_some_and(TunnelConfig::is_ipsec)
}

impl IpOwners {
    /// Synthesizes [`IpOwners`] for `snapshot` (including FHRP election and failed `IPsec` omission).
    #[must_use]
    pub fn synthesize(snapshot: &NetworkSnapshot, layer2: &Layer2Topology) -> Self {
        let has_ipsec = snapshot
            .devices()
            .values()
            .any(|d| d.neutral.interfaces.values().any(is_enabled_ipsec_tunnel));
        let tunnel_edges = if has_ipsec {
            synthesize_tunnel_edges(snapshot)
        } else {
            Vec::new()
        };
        Self::synthesize_with_tunnels(snapshot, layer2, &tunnel_edges)
    }

    /// Synthesizes [`IpOwners`] using pre-computed `tunnel_edges`, omitting failed `IPsec` tunnels.
    #[must_use]
    pub fn synthesize_with_tunnels(
        snapshot: &NetworkSnapshot,
        layer2: &Layer2Topology,
        tunnel_edges: &[TunnelEdge],
    ) -> Self {
        let down_ipsec = failed_ipsec_tunnel_interfaces(snapshot, tunnel_edges);
        let mut owners: BTreeMap<String, BTreeMap<IpAddr, BTreeSet<NodeInterface>>> =
            BTreeMap::new();
        register_device_ip_owners(snapshot, &down_ipsec, &mut owners);
        for host in snapshot.hosts().values().filter(|h| h.enabled) {
            register_ip_addrs(
                &mut owners,
                host.effective_vrf(),
                &host.node_interface(),
                &host.ipv4_addresses,
                &host.ipv6_addresses,
            );
        }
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

fn register_ip_addrs(
    owners: &mut BTreeMap<String, BTreeMap<IpAddr, BTreeSet<NodeInterface>>>,
    vrf: &str,
    ep: &NodeInterface,
    v4: &[Ipv4Prefix],
    v6: &[Ipv6Prefix],
) {
    if v4.is_empty() && v6.is_empty() {
        return;
    }
    let vrf_map = owners.entry(vrf.to_string()).or_default();
    for ip in v4
        .iter()
        .map(|p| IpAddr::V4(p.addr()))
        .chain(v6.iter().map(|p| IpAddr::V6(p.addr())))
    {
        vrf_map.entry(ip).or_default().insert(ep.clone());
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
                || is_switchport_l2(iface)
                || (iface.ipv4_addresses().is_empty() && iface.ipv6_addresses().is_empty())
            {
                continue;
            }
            let ep = NodeInterface::new(device_name.clone(), iface.name.clone());
            if down_ipsec.contains(&ep) {
                continue;
            }
            register_ip_addrs(
                owners,
                iface.vrf().unwrap_or(DEFAULT_VRF),
                &ep,
                iface.ipv4_addresses(),
                iface.ipv6_addresses(),
            );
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

fn fhrp_iface_ip_and_subnet(
    iface: &NeutralInterface,
    virtual_ip: IpAddr,
) -> (Option<IpAddr>, Option<IpPrefix>) {
    match virtual_ip {
        IpAddr::V4(v4) => {
            let addrs = iface.ipv4_addresses();
            let ip = addrs.first().map(|p| IpAddr::V4(p.addr()));
            let subnet = addrs
                .iter()
                .find(|p| p.contains(v4))
                .or_else(|| addrs.first())
                .map(|p| IpPrefix::V4(p.canonical()));
            (ip, subnet)
        }
        IpAddr::V6(v6) => {
            let addrs = iface.ipv6_addresses();
            let ip = addrs.first().map(|p| IpAddr::V6(p.addr()));
            let subnet = addrs
                .iter()
                .find(|p| p.contains(v6))
                .or_else(|| addrs.first())
                .map(|p| IpPrefix::V6(p.canonical()));
            (ip, subnet)
        }
    }
}

/// Resolves active VRRP/HSRP virtual-IP owners (highest priority, then highest interface IP),
/// scoped per L2 broadcast domain (when L1 is present) and per interface subnet.
#[must_use]
pub fn resolve_fhrp_active_owners(
    snapshot: &NetworkSnapshot,
    layer2: &Layer2Topology,
) -> Vec<FhrpActiveOwner> {
    type GroupKey = (String, FhrpProtocol, u16, IpAddr);
    let scoped_by_l1 = snapshot.raw_layer1().is_some();
    let mut grouped: BTreeMap<GroupKey, Vec<FhrpCandidate>> = BTreeMap::new();
    for (device_name, device) in snapshot.devices() {
        for iface in device
            .neutral
            .interfaces
            .values()
            .filter(|i| i.is_enabled() && i.bundle_id.is_none() && !i.fhrp_groups().is_empty())
        {
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
            let ep = NodeInterface::new(device_name.clone(), iface.name.clone());
            for g in iface.fhrp_groups() {
                let (interface_ip, interface_subnet) =
                    fhrp_iface_ip_and_subnet(iface, g.virtual_ip);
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
        for mut part in partition_fhrp_candidates(candidates, scoped_by_l1, layer2) {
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
    let mut grouped: HashMap<(Option<u32>, Option<IpPrefix>), Vec<FhrpCandidate>> = HashMap::new();
    let mut unmapped: Vec<Vec<FhrpCandidate>> = Vec::new();
    for cand in candidates {
        let dom = if scoped_by_l1 {
            let Some(id) = layer2.broadcast_domain_id(&cand.endpoint) else {
                unmapped.push(vec![cand]);
                continue;
            };
            Some(id)
        } else {
            None
        };
        grouped
            .entry((dom, cand.interface_subnet))
            .or_default()
            .push(cand);
    }
    let mut partitions: Vec<Vec<FhrpCandidate>> = grouped.into_values().collect();
    partitions.extend(unmapped);
    partitions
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
        for iface in device
            .neutral
            .interfaces
            .values()
            .filter(|i| i.is_enabled())
        {
            let Some(tun) = &iface.tunnel else { continue };
            let Some(src) = tun.source_ip.filter(|ip| !ip.is_unspecified()) else {
                continue;
            };
            if !device_owns_ip(snapshot, device_name, src) {
                continue;
            }
            let destination_ip = tun.destination_ip.filter(|ip| !ip.is_unspecified());
            let mut overlay_subnets = Vec::new();
            if destination_ip.is_none() {
                for_each_peering_addr(iface.ipv4_addresses(), iface.ipv6_addresses(), |pfx, _| {
                    overlay_subnets.push(pfx);
                });
            }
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

fn tunnels_compatible(a: &TunnelEndpoint<'_>, b: &TunnelEndpoint<'_>) -> bool {
    a.endpoint.node != b.endpoint.node
        && a.source_ip != b.source_ip
        && a.source_ip.is_ipv4() == b.source_ip.is_ipv4()
        && a.tunnel_key == b.tunnel_key
        && a.is_ipsec == b.is_ipsec
        && a.pre_shared_key == b.pre_shared_key
}

fn make_tunnel_edge(src: &TunnelEndpoint<'_>, dst: &TunnelEndpoint<'_>) -> TunnelEdge {
    TunnelEdge {
        node1: src.endpoint.clone(),
        node2: dst.endpoint.clone(),
        source_ip: src.source_ip,
        destination_ip: dst.source_ip,
        tunnel_key: src.tunnel_key,
        is_ipsec: src.is_ipsec,
        ipsec_profile: src.ipsec_profile.clone(),
        vrf: src.vrf.clone(),
    }
}

fn try_insert_tunnel_pair(
    edges: &mut BTreeSet<TunnelEdge>,
    a: &TunnelEndpoint<'_>,
    b: &TunnelEndpoint<'_>,
) {
    if tunnels_compatible(a, b) {
        edges.insert(make_tunnel_edge(a, b));
        edges.insert(make_tunnel_edge(b, a));
    }
}

fn pair_wildcard_tunnel_endpoints(
    endpoints: &[TunnelEndpoint<'_>],
    p2p_by_dst: &HashMap<IpAddr, Vec<usize>>,
    wildcard_by_overlay: &HashMap<(String, IpPrefix), Vec<usize>>,
    edges: &mut BTreeSet<TunnelEdge>,
) {
    for a in endpoints.iter().filter(|ep| ep.destination_ip.is_none()) {
        if let Some(spokes) = p2p_by_dst.get(&a.source_ip) {
            for &idx_b in spokes {
                try_insert_tunnel_pair(edges, a, &endpoints[idx_b]);
            }
        }
    }
    for group in wildcard_by_overlay.values() {
        for (pos, &idx_a) in group.iter().enumerate() {
            for &idx_b in &group[pos + 1..] {
                try_insert_tunnel_pair(edges, &endpoints[idx_a], &endpoints[idx_b]);
            }
        }
    }
}

/// Synthesizes directed GRE/IPsec [`TunnelEdge`]s across all enabled tunnel interfaces in
/// `snapshot` (point-to-point, multipoint GRE/DMVPN, and wildcard `0.0.0.0` / `::` peers).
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
    for (idx_a, a) in endpoints.iter().enumerate() {
        if let Some(a_dst) = a.destination_ip
            && let Some(peers) = p2p_by_src_dst.get(&(a_dst, a.source_ip))
        {
            for &idx_b in peers.iter().filter(|&&idx_b| idx_b > idx_a) {
                try_insert_tunnel_pair(&mut edges, a, &endpoints[idx_b]);
            }
        }
    }
    pair_wildcard_tunnel_endpoints(&endpoints, &p2p_by_dst, &wildcard_by_overlay, &mut edges);
    edges.into_iter().collect()
}

/// Returns enabled `IPsec` tunnel interfaces whose session failed to establish.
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
        for iface in device
            .neutral
            .interfaces
            .values()
            .filter(|i| is_enabled_ipsec_tunnel(i))
        {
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
    snapshot
        .resolve_interface(endpoint)
        .is_some_and(|(_, iface)| is_enabled_ipsec_tunnel(iface))
        && tunnel_edges
            .iter()
            .any(|edge| edge.is_ipsec && (&edge.node1 == endpoint || &edge.node2 == endpoint))
}

/// Fast coarse-grained reachability check over `layer3` in `vrf` for underlay convergence.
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
    for edge in layer3.edges().iter().filter(|e| e.vrf == vrf) {
        adj.entry(edge.node1.node.as_str())
            .or_default()
            .push(edge.node2.node.as_str());
    }
    let mut visited = HashSet::from([src_node]);
    let mut queue = VecDeque::from([src_node]);
    while let Some(node) = queue.pop_front() {
        for &next in adj.get(node).into_iter().flatten() {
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

/// Synthesizes GRE/`IPsec` tunnel edges filtered by bidirectional underlay reachability.
#[must_use]
pub fn synthesize_tunnel_edges_with_reachability(
    snapshot: &NetworkSnapshot,
    layer3: &Layer3Topology,
    ip_owners: &IpOwners,
) -> Vec<TunnelEdge> {
    synthesize_tunnel_edges(snapshot)
        .into_iter()
        .filter(|e| {
            is_underlay_ip_reachable_fast(
                layer3,
                ip_owners,
                &e.node1.node,
                DEFAULT_VRF,
                e.destination_ip,
            ) && is_underlay_ip_reachable_fast(
                layer3,
                ip_owners,
                &e.node2.node,
                DEFAULT_VRF,
                e.source_ip,
            )
        })
        .collect()
}

/// Synthesizes Layer 3 overlay edges for compatible GRE/IPsec tunnel pairs sharing subnet and VRF.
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
        if vrf1 != i2.vrf().unwrap_or(DEFAULT_VRF) {
            continue;
        }
        let mut addrs1 = Vec::new();
        for_each_peering_addr(i1.ipv4_addresses(), i1.ipv6_addresses(), |p, ip| {
            addrs1.push((p, ip));
        });
        for_each_peering_addr(i2.ipv4_addresses(), i2.ipv6_addresses(), |pfx2, ip2| {
            for &(pfx1, ip1) in &addrs1 {
                if pfx1 == pfx2 && ip1 != ip2 {
                    out.insert(Layer3Edge::new(
                        te.node1.clone(),
                        te.node2.clone(),
                        ip1,
                        ip2,
                        pfx1,
                        vrf1.to_string(),
                    ));
                }
            }
        });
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
#[must_use]
pub fn resolve_vtep_ip(config: &NeutralConfig, vni_cfg: &VxlanVniConfig) -> Option<IpAddr> {
    vni_cfg.vtep_ip.or_else(|| {
        let iface = config
            .interfaces
            .get(vni_cfg.source_interface.as_deref()?)
            .filter(|i| i.is_enabled())?;
        iface
            .ipv4_addresses()
            .first()
            .map(|p| IpAddr::V4(p.addr()))
            .or_else(|| iface.ipv6_addresses().first().map(|p| IpAddr::V6(p.addr())))
    })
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
        for (&vni, cfg) in dev.neutral.vxlan_vnis().into_iter().flatten() {
            if let Some(vtep_ip) = resolve_vtep_ip(&dev.neutral, cfg) {
                by_vni.entry(vni).or_default().push(VtepEntry {
                    node: node_name.as_str(),
                    vtep_ip,
                    cfg,
                });
            }
        }
    }
    let mut edges = BTreeSet::new();
    for (vni, entries) in by_vni {
        for (idx, a) in entries.iter().enumerate() {
            for b in &entries[idx + 1..] {
                if a.node == b.node
                    || a.vtep_ip == b.vtep_ip
                    || a.cfg.is_l3 != b.cfg.is_l3
                    || a.cfg.udp_port != b.cfg.udp_port
                    || !vxlan_vteps_compatible(a.cfg, a.vtep_ip, b.cfg, b.vtep_ip)
                {
                    continue;
                }
                for (src, dst) in [(a, b), (b, a)] {
                    edges.insert(VxlanEdge {
                        vni,
                        is_l3: src.cfg.is_l3,
                        node1: src.node.to_string(),
                        vtep1: src.vtep_ip,
                        node2: dst.node.to_string(),
                        vtep2: dst.vtep_ip,
                        udp_port: src.cfg.udp_port,
                        vlan1: src.cfg.vlan,
                        vlan2: dst.cfg.vlan,
                        vrf: src.cfg.vrf.clone().or_else(|| dst.cfg.vrf.clone()),
                    });
                }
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
    let has_rts = [&a.import_rts, &a.export_rts, &b.import_rts, &b.export_rts]
        .into_iter()
        .any(|s| !s.is_empty());
    if has_rts
        && !a.export_rts.is_disjoint(&b.import_rts)
        && !b.export_rts.is_disjoint(&a.import_rts)
    {
        return true;
    }
    if !a.flood_vteps.is_empty() || !b.flood_vteps.is_empty() {
        return a.flood_vteps.contains(&vtep_b) && b.flood_vteps.contains(&vtep_a);
    }
    !has_rts
}

fn device_owns_ip(snapshot: &NetworkSnapshot, device_name: &str, ip: IpAddr) -> bool {
    snapshot.device(device_name).is_some_and(|dev| {
        dev.neutral.interfaces.values().any(|iface| {
            iface.is_enabled()
                && match ip {
                    IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
                    IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
                }
        })
    })
}
