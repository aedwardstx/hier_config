//! Advanced Layer 2 / Layer 3 / overlay topology synthesis:
//!
//! - 802.1Q VLAN tag push/pop/translate (`VlanRewrite`) edge matching
//! - MLAG / Cisco NX-OS vPC peer-link domain merging
//! - VRRP / HSRP active virtual-IP owner resolution feeding [`IpOwners`]
//! - GRE / `IPsec` tunnel overlay edge synthesis ([`TunnelEdge`])
//! - VXLAN L2/L3 VNI overlay edge synthesis ([`VxlanEdge`])

use crate::layer1::Layer1Topology;
use crate::layer2::{
    Layer2Edge, Layer2Node, Layer2Topology, active_trunk_vlans, is_svi_eligible_for_l3,
    is_switchport_l2, resolve_trunk_framing, split_numeric_subinterface,
};
use crate::layer3::{Layer3Edge, Layer3Topology, for_each_peering_addr};
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use hier_config_ir::{
    DEFAULT_VRF, FhrpProtocol, IpPrefix, Ipv4Prefix, Ipv6Prefix, NeutralConfig, NeutralInterface,
    SwitchportMode, TrackKind, TunnelConfig, VlanRewrite, VxlanVniConfig,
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
            for vlan in snapshot
                .device(&endpoint.node)
                .and_then(|d| d.neutral.vlans())
                .into_iter()
                .flat_map(BTreeMap::values)
                .filter(|v| v.is_active())
            {
                map.entry(Some(vlan.id)).or_default().insert(local_target);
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
            let (device, explicit) = snapshot.device_and_explicit_vlans(device_name);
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
    if let (Some(p1), Some(p2)) = (m1.peer_address, m2.peer_address) {
        return device_owns_ip(snapshot, n2, p1) && device_owns_ip(snapshot, n1, p2);
    }
    if active_l1.is_none()
        && m1.peer_address.is_none()
        && m2.peer_address.is_none()
        && m1.peer_link.is_some()
        && m2.peer_link.is_some()
    {
        return mlag_peers_share_control_subnet(snapshot, n1, m1, n2, m2);
    }
    false
}

fn mlag_peers_share_control_subnet(
    snapshot: &NetworkSnapshot,
    n1: &str,
    m1: &hier_config_ir::MlagDomain,
    n2: &str,
    m2: &hier_config_ir::MlagDomain,
) -> bool {
    let collect_subnets = |node: &str, mlag: &hier_config_ir::MlagDomain| -> BTreeSet<IpPrefix> {
        let mut out = BTreeSet::new();
        for iface_name in mlag.local_interface.iter().chain(mlag.peer_link.iter()) {
            let ep = NodeInterface::new(node, iface_name.as_str());
            if let Some((_, iface)) = snapshot
                .resolve_interface(&ep)
                .filter(|(_, i)| i.is_enabled())
            {
                for_each_peering_addr(iface.ipv4_addresses(), iface.ipv6_addresses(), |pfx, _| {
                    out.insert(pfx);
                });
            }
        }
        out
    };
    let s1 = collect_subnets(n1, m1);
    let s2 = collect_subnets(n2, m2);
    !s1.is_empty() && s1.intersection(&s2).next().is_some()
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
        Some(SwitchportMode::Access) => {
            let v = iface.access_vlan().unwrap_or(1);
            if snapshot.is_vlan_active(device_name, v) {
                vlans.insert(v);
            }
        }
        Some(SwitchportMode::Dot1qTunnel) => {
            let s_vlan = iface
                .access_vlan()
                .or_else(|| iface.native_vlan())
                .unwrap_or(1);
            if snapshot.is_vlan_active(device_name, s_vlan) {
                vlans.insert(s_vlan);
            }
            if let Some(allowed) = iface.allowed_vlans() {
                let (device, explicit) = snapshot.device_and_explicit_vlans(device_name);
                vlans.extend(active_trunk_vlans(device, explicit, Some(allowed), None));
            }
        }
        Some(SwitchportMode::Trunk) => {
            let (device, explicit) = snapshot.device_and_explicit_vlans(device_name);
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
        let tunnel_edges = if snapshot
            .enabled_interfaces()
            .any(|(_, _, i)| is_enabled_ipsec_tunnel(i))
        {
            synthesize_tunnel_edges(snapshot)
        } else {
            Vec::new()
        };
        Self::synthesize_with_tunnels(snapshot, layer2, &tunnel_edges)
    }

    /// Synthesizes [`IpOwners`] using pre-computed `tunnel_edges`, omitting failed `IPsec` tunnels
    /// and operationally down SVIs.
    #[must_use]
    pub fn synthesize_with_tunnels(
        snapshot: &NetworkSnapshot,
        layer2: &Layer2Topology,
        tunnel_edges: &[TunnelEdge],
    ) -> Self {
        let fhrp_active = resolve_fhrp_active_owners(snapshot, layer2);
        Self::synthesize_with_down_interfaces_fhrp_and_layer2(
            snapshot,
            Some(layer2),
            &failed_ipsec_tunnel_interfaces(snapshot, tunnel_edges),
            fhrp_active,
        )
    }

    /// Synthesizes [`IpOwners`] using pre-computed `tunnel_edges` and explicit `fhrp_active` owners
    /// (supporting tracked-object priority decrements and dual-Active split-brain owners).
    #[must_use]
    pub fn synthesize_with_tunnels_and_fhrp(
        snapshot: &NetworkSnapshot,
        tunnel_edges: &[TunnelEdge],
        fhrp_active: Vec<FhrpActiveOwner>,
    ) -> Self {
        Self::synthesize_with_down_interfaces_and_fhrp(
            snapshot,
            &failed_ipsec_tunnel_interfaces(snapshot, tunnel_edges),
            fhrp_active,
        )
    }

    /// Synthesizes [`IpOwners`] omitting `down_interfaces` and registering `fhrp_active` owners.
    #[must_use]
    pub fn synthesize_with_down_interfaces_and_fhrp(
        snapshot: &NetworkSnapshot,
        down_interfaces: &BTreeSet<NodeInterface>,
        fhrp_active: Vec<FhrpActiveOwner>,
    ) -> Self {
        Self::synthesize_with_down_interfaces_fhrp_and_layer2(
            snapshot,
            None,
            down_interfaces,
            fhrp_active,
        )
    }

    fn synthesize_with_down_interfaces_fhrp_and_layer2(
        snapshot: &NetworkSnapshot,
        layer2: Option<&Layer2Topology>,
        down_interfaces: &BTreeSet<NodeInterface>,
        fhrp_active: Vec<FhrpActiveOwner>,
    ) -> Self {
        let mut owners: BTreeMap<String, BTreeMap<IpAddr, BTreeSet<NodeInterface>>> =
            BTreeMap::new();
        register_device_ip_owners(snapshot, layer2, down_interfaces, &mut owners);
        for host in snapshot.hosts().values().filter(|h| h.enabled) {
            register_ip_addrs(
                &mut owners,
                host.effective_vrf(),
                &host.node_interface(),
                &host.ipv4_addresses,
                &host.ipv6_addresses,
            );
        }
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

    /// Returns a copy of this [`IpOwners`] table with the given `(endpoint, vrf, ips)` entries
    /// removed from their configured VRF/IP owner sets (pruning any empty IP/VRF buckets).
    #[must_use]
    pub(crate) fn without_endpoint_entries<'a>(
        &self,
        entries: impl IntoIterator<Item = (&'a NodeInterface, &'a str, &'a [IpAddr])>,
    ) -> Self {
        let mut cloned = self.clone();
        for (ep, vrf, ips) in entries {
            if let Some(vrf_map) = cloned.owners.get_mut(vrf) {
                for ip in ips {
                    if let Some(set) = vrf_map.get_mut(ip) {
                        set.remove(ep);
                        if set.is_empty() {
                            vrf_map.remove(ip);
                        }
                    }
                }
                if vrf_map.is_empty() {
                    cloned.owners.remove(vrf);
                }
            }
        }
        cloned
    }

    /// Returns a copy of this [`IpOwners`] table with endpoints `a` and `b` removed from
    /// their configured VRF/IP owner sets (pruning any empty IP/VRF buckets).
    #[must_use]
    pub fn without_endpoints(
        &self,
        a: &NodeInterface,
        a_vrf: &str,
        a_ips: &[IpAddr],
        b: &NodeInterface,
        b_vrf: &str,
        b_ips: &[IpAddr],
    ) -> Self {
        self.without_endpoint_entries([(a, a_vrf, a_ips), (b, b_vrf, b_ips)])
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
    layer2: Option<&Layer2Topology>,
    down_ipsec: &BTreeSet<NodeInterface>,
    owners: &mut BTreeMap<String, BTreeMap<IpAddr, BTreeSet<NodeInterface>>>,
) {
    for (device_name, device, iface) in snapshot.enabled_interfaces() {
        if iface.bundle_id.is_some()
            || is_switchport_l2(iface)
            || (iface.ipv4_addresses().is_empty() && iface.ipv6_addresses().is_empty())
        {
            continue;
        }
        let ep = NodeInterface::new(device_name, iface.name.as_str());
        if down_ipsec.contains(&ep) || !is_svi_eligible_for_l3(snapshot, layer2, device, &ep) {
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

#[derive(Debug, Clone)]
struct FhrpCandidate {
    endpoint: NodeInterface,
    priority: u16,
    interface_ip: Option<IpAddr>,
    interface_subnet: Option<IpPrefix>,
}

fn first_and_matching_subnet<P: Copy>(
    addrs: &[P],
    to_ip: fn(P) -> IpAddr,
    contains: impl Fn(P) -> bool,
    to_prefix: fn(P) -> IpPrefix,
) -> (Option<IpAddr>, Option<IpPrefix>) {
    let ip = addrs.first().copied().map(to_ip);
    let subnet = addrs
        .iter()
        .copied()
        .find(|&p| contains(p))
        .or_else(|| addrs.first().copied())
        .map(to_prefix);
    (ip, subnet)
}

fn fhrp_iface_ip_and_subnet(
    iface: &NeutralInterface,
    virtual_ip: IpAddr,
) -> (Option<IpAddr>, Option<IpPrefix>) {
    match virtual_ip {
        IpAddr::V4(v4) => first_and_matching_subnet(
            iface.ipv4_addresses(),
            |p| IpAddr::V4(p.addr()),
            |p| p.contains(v4),
            |p| IpPrefix::V4(p.canonical()),
        ),
        IpAddr::V6(v6) => first_and_matching_subnet(
            iface.ipv6_addresses(),
            |p| IpAddr::V6(p.addr()),
            |p| p.contains(v6),
            |p| IpPrefix::V6(p.canonical()),
        ),
    }
}

/// Resolves active VRRP/HSRP/ActiveGateway virtual-IP owners (highest effective priority
/// after tracked-object decrements, then highest interface IP; all-active for
/// `FhrpProtocol::ActiveGateway`), scoped per L2 broadcast domain (when L1 is present)
/// and per interface subnet.
#[must_use]
pub fn resolve_fhrp_active_owners(
    snapshot: &NetworkSnapshot,
    layer2: &Layer2Topology,
) -> Vec<FhrpActiveOwner> {
    resolve_fhrp_active_owners_with_checks(
        snapshot,
        layer2,
        |node, tid| default_is_track_down(snapshot, layer2, node, tid),
        |_, _, _, _| None,
    )
    .0
}

fn default_is_track_down(
    snapshot: &NetworkSnapshot,
    layer2: &Layer2Topology,
    node: &str,
    track_id: u32,
) -> bool {
    let Some(dev) = snapshot.device(node) else {
        return false;
    };
    let Some(track) = dev.neutral.routing.track_objects.get(&track_id) else {
        return false;
    };
    match &track.kind {
        TrackKind::InterfaceLineProtocol { interface } => {
            let ep = NodeInterface::new(node, interface.as_str());
            let Some((resolved_name, iface)) = snapshot.resolve_interface(&ep) else {
                return true;
            };
            if !iface.is_enabled() {
                return true;
            }
            let resolved_ep = NodeInterface::new(node, resolved_name);
            !is_svi_eligible_for_l3(snapshot, Some(layer2), dev, &resolved_ep)
        }
        TrackKind::IpRouteReachability { .. } | TrackKind::IpSlaReachability { .. } => {
            !track.default_up
        }
    }
}

fn fhrp_candidate_domain_id(
    snapshot: &NetworkSnapshot,
    layer2: &Layer2Topology,
    endpoint: &NodeInterface,
) -> Option<u32> {
    let direct = layer2.broadcast_domain_ids(endpoint);
    if direct.len() == 1 {
        return Some(direct[0]);
    }
    if let Some(iface) = snapshot.interface(endpoint)
        && let Some(vlan) = iface.native_vlan()
    {
        if let Some(dom) = layer2.broadcast_domain_id_for_vlan(endpoint, vlan) {
            return Some(dom);
        }
        if let Some((parent, _)) = split_numeric_subinterface(&endpoint.interface) {
            let parent_ep = NodeInterface::new(&endpoint.node, parent);
            if let Some(dom) = layer2.broadcast_domain_id_for_vlan(&parent_ep, vlan) {
                return Some(dom);
            }
            if let Some(dom) = layer2.broadcast_domain_id(&parent_ep) {
                return Some(dom);
            }
        }
    }
    direct.first().copied()
}

fn partition_fhrp_candidates(
    snapshot: &NetworkSnapshot,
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
            let Some(id) = fhrp_candidate_domain_id(snapshot, layer2, &cand.endpoint) else {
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
    snapshot
        .enabled_interfaces()
        .filter_map(|(device_name, _, iface)| {
            let tun = iface.tunnel.as_deref()?;
            let src = tun
                .source_ip
                .or_else(|| resolve_vendor_ext_tunnel_source_ip(snapshot, device_name, &iface.name))
                .filter(|ip| !ip.is_unspecified() && device_owns_ip(snapshot, device_name, *ip))?;
            let destination_ip = tun.destination_ip.filter(|ip| !ip.is_unspecified());
            let mut overlay_subnets = Vec::new();
            if destination_ip.is_none() {
                for_each_peering_addr(iface.ipv4_addresses(), iface.ipv6_addresses(), |pfx, _| {
                    overlay_subnets.push(pfx);
                });
            }
            Some(TunnelEndpoint {
                endpoint: NodeInterface::new(device_name, iface.name.as_str()),
                vrf: iface.vrf().unwrap_or(DEFAULT_VRF).to_string(),
                source_ip: src,
                destination_ip,
                tunnel_key: tun.tunnel_key,
                is_ipsec: tun.is_ipsec(),
                ipsec_profile: tun.ipsec_profile.clone(),
                pre_shared_key: tun.pre_shared_key.as_ref(),
                overlay_subnets,
            })
        })
        .collect()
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
    let established: HashSet<&NodeInterface> = tunnel_edges
        .iter()
        .filter(|e| e.is_ipsec)
        .flat_map(|e| [&e.node1, &e.node2])
        .collect();
    snapshot
        .enabled_interfaces()
        .filter(|(_, _, i)| is_enabled_ipsec_tunnel(i))
        .map(|(dev, _, i)| NodeInterface::new(dev, i.name.as_str()))
        .filter(|ep| !established.contains(ep))
        .collect()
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

/// Fast `O(1)` coarse-grained reachability check over `layer3` in `vrf` using
/// lazily precomputed [`crate::layer3::VrfUnderlayComponents`].
#[must_use]
pub fn is_underlay_ip_reachable_fast(
    layer3: &Layer3Topology,
    ip_owners: &IpOwners,
    src_node: &str,
    vrf: &str,
    dst_ip: IpAddr,
) -> bool {
    layer3
        .underlay_components()
        .is_ip_reachable(ip_owners, src_node, vrf, dst_ip)
}

/// Synthesizes GRE/`IPsec` tunnel edges filtered by bidirectional underlay reachability
/// in each tunnel endpoint's resolved front-door VRF (`fvrf`).
#[must_use]
pub fn synthesize_tunnel_edges_with_reachability(
    snapshot: &NetworkSnapshot,
    layer3: &Layer3Topology,
    ip_owners: &IpOwners,
) -> Vec<TunnelEdge> {
    synthesize_tunnel_edges(snapshot)
        .into_iter()
        .filter(|e| {
            let vrf1 = resolve_tunnel_underlay_vrf(
                snapshot,
                &e.node1.node,
                &e.node1.interface,
                e.source_ip,
            );
            let vrf2 = resolve_tunnel_underlay_vrf(
                snapshot,
                &e.node2.node,
                &e.node2.interface,
                e.destination_ip,
            );
            is_underlay_ip_reachable_fast(layer3, ip_owners, &e.node1.node, &vrf1, e.destination_ip)
                && is_underlay_ip_reachable_fast(
                    layer3,
                    ip_owners,
                    &e.node2.node,
                    &vrf2,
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
            for &(pfx1, ip1) in addrs1.iter().filter(|&&(p, ip)| p == pfx2 && ip != ip2) {
                out.insert(Layer3Edge::new(
                    te.node1.clone(),
                    te.node2.clone(),
                    ip1,
                    ip2,
                    pfx1,
                    vrf1.to_string(),
                ));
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
    let est_edges: usize = by_vni
        .values()
        .map(|v| v.len().saturating_mul(v.len().saturating_sub(1)))
        .sum();
    let mut edges = Vec::with_capacity(est_edges);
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
                    edges.push(VxlanEdge {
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
    edges.sort_unstable();
    edges.dedup();
    edges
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

fn resolve_vendor_ext_tunnel_source_ip(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    tun_iface: &str,
) -> Option<IpAddr> {
    let dev = snapshot.device(device_name)?;
    let raw = dev
        .vendor_ext
        .as_deref()?
        .data()
        .interface_extra_kv
        .get(tun_iface)?
        .get("tunnel source")
        .map(String::as_str)?
        .trim();
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Some(ip);
    }
    let src_if = dev.neutral.interfaces.get(raw).filter(|i| i.is_enabled())?;
    src_if
        .ipv4_addresses()
        .first()
        .map(|p| IpAddr::V4(p.addr()))
        .or_else(|| {
            src_if
                .ipv6_addresses()
                .first()
                .map(|p| IpAddr::V6(p.addr()))
        })
}

/// Resolves the front-door underlay VRF (`fvrf` / `tunnel vrf`) for a tunnel interface.
///
/// Precedence:
/// 1. Explicit `vendor_ext.interface_extra_kv[iface_name]` key `"tunnel vrf"`, `"fvrf"`, or `"underlay_vrf"`.
/// 2. VRF of the enabled non-tunnel interface on `device_name` that owns `source_ip`.
/// 3. [`DEFAULT_VRF`].
#[must_use]
pub fn resolve_tunnel_underlay_vrf(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    iface_name: &str,
    source_ip: IpAddr,
) -> String {
    let Some(dev) = snapshot.device(device_name) else {
        return DEFAULT_VRF.to_string();
    };
    if let Some(kv) = dev
        .vendor_ext
        .as_deref()
        .and_then(|ve| ve.data().interface_extra_kv.get(iface_name))
    {
        for key in ["tunnel vrf", "fvrf", "underlay_vrf"] {
            if let Some(vrf) = kv.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
                return vrf.to_string();
            }
        }
    }
    for iface in dev.neutral.interfaces.values() {
        if !iface.is_enabled() || iface.name == iface_name || iface.tunnel.is_some() {
            continue;
        }
        let owns = match source_ip {
            IpAddr::V4(v4) => iface.ipv4_addresses().iter().any(|p| p.addr() == v4),
            IpAddr::V6(v6) => iface.ipv6_addresses().iter().any(|p| p.addr() == v6),
        };
        if owns {
            return iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
        }
    }
    DEFAULT_VRF.to_string()
}

/// Parses an IPv4 or scoped IPv6 endpoint string into `(ip, optional_interface, optional_node)`.
///
/// Supported forms:
/// - `"fe80::1%Ethernet1@rtr1"` -> `(fe80::1, Some("Ethernet1"), Some("rtr1"))`
/// - `"fe80::1%rtr1[Ethernet1]"` -> `(fe80::1, Some("Ethernet1"), Some("rtr1"))`
/// - `"fe80::1%Ethernet1"` -> `(fe80::1, Some("Ethernet1"), None)`
/// - `"2001:db8::1@rtr1"` -> `(2001:db8::1, None, Some("rtr1"))`
/// - `"10.42.10.25"` / `"2001:db8::25"` -> `(ip, None, None)`
#[must_use]
pub fn parse_scoped_endpoint(spec: &str) -> Option<(IpAddr, Option<String>, Option<String>)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ip_part, scope_part)) = trimmed.split_once('%') {
        let ip = ip_part.trim().parse::<IpAddr>().ok()?;
        let scope = scope_part.trim();
        if scope.is_empty() {
            return None;
        }
        if let Some((iface, node)) = scope.split_once('@') {
            let iface = iface.trim();
            let node = node.trim();
            return (!iface.is_empty() && !node.is_empty())
                .then(|| (ip, Some(iface.to_string()), Some(node.to_string())));
        }
        if let Some((node, rest)) = scope.split_once('[')
            && let Some(iface) = rest.strip_suffix(']')
        {
            let node = node.trim();
            let iface = iface.trim();
            return (!iface.is_empty() && !node.is_empty())
                .then(|| (ip, Some(iface.to_string()), Some(node.to_string())));
        }
        return Some((ip, Some(scope.to_string()), None));
    }
    if let Some((ip_part, node_part)) = trimmed.split_once('@') {
        let ip = ip_part.trim().parse::<IpAddr>().ok()?;
        let node = node_part.trim();
        return (!node.is_empty()).then(|| (ip, None, Some(node.to_string())));
    }
    let ip = trimmed.parse::<IpAddr>().ok()?;
    Some((ip, None, None))
}

/// Dual-Active FHRP split-brain diagnostic emitted when ACLs block VRRP/HSRP hellos
/// between peers in the same L2/subnet election group.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FhrpSplitBrainRecord {
    /// FHRP protocol (`Vrrp` or `Hsrp`).
    pub protocol: FhrpProtocol,
    /// Numeric VRRP/HSRP group ID.
    pub group_id: u16,
    /// Virtual IP address elected Active on multiple routers simultaneously.
    pub virtual_ip: IpAddr,
    /// VRF name.
    pub vrf: String,
    /// Endpoints that independently elected themselves Active.
    pub active_endpoints: Vec<NodeInterface>,
    /// Human-readable ACL/filter detail explaining why hellos were blocked.
    pub blocking_detail: String,
}

fn parse_kv_fhrp_track_items(raw: &str, out: &mut Vec<(u32, u16)>) {
    for item in raw.split(',') {
        let item = item.trim();
        if let Some((tid_s, dec_s)) = item.split_once(':') {
            if let (Ok(tid), Ok(dec)) = (tid_s.trim().parse::<u32>(), dec_s.trim().parse::<u16>()) {
                out.push((tid, dec));
            }
        } else if let Ok(tid) = item.parse::<u32>() {
            out.push((tid, 10));
        }
    }
}

fn collect_vendor_ext_fhrp_tracks(
    data: &hier_config_ir::vendor_ext::PlatformExtensionData,
    iface_name: &str,
    protocol: FhrpProtocol,
    group_id: u16,
    out: &mut Vec<(u32, u16)>,
) {
    if let Some(kv) = data.interface_extra_kv.get(iface_name) {
        for key in [
            format!("fhrp_track:{group_id}"),
            format!("{}_track:{group_id}", protocol.as_str()),
        ] {
            if let Some(raw) = kv.get(&key) {
                parse_kv_fhrp_track_items(raw, out);
            }
        }
    }
    for (hdr, lines) in &data.stanzas {
        if hdr
            .strip_prefix("interface ")
            .is_some_and(|n| n.trim() == iface_name)
        {
            out.extend(
                lines
                    .iter()
                    .filter_map(|line| parse_cli_fhrp_track_line(line, protocol, group_id)),
            );
        }
    }
}

fn extract_fhrp_track_decrements(
    snapshot: &NetworkSnapshot,
    device_name: &str,
    iface_name: &str,
    protocol: FhrpProtocol,
    group_id: u16,
) -> Vec<(u32, u16)> {
    let Some(dev) = snapshot.device(device_name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(ve) = dev.vendor_ext.as_deref() {
        collect_vendor_ext_fhrp_tracks(ve.data(), iface_name, protocol, group_id, &mut out);
    }
    for node_id in dev.residual.tree.descendants(dev.residual.tree.root) {
        let Some(node) = dev.residual.tree.get(node_id).filter(|n| n.is_leaf()) else {
            continue;
        };
        if dev
            .residual
            .tree
            .path(node_id)
            .first()
            .and_then(|h| h.strip_prefix("interface "))
            .is_some_and(|n| n.trim() == iface_name)
            && let Some(td) = parse_cli_fhrp_track_line(node.text.trim(), protocol, group_id)
        {
            out.push(td);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn parse_cli_fhrp_track_line(
    line: &str,
    protocol: FhrpProtocol,
    group_id: u16,
) -> Option<(u32, u16)> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 4 {
        return None;
    }
    let matches_proto = matches!(
        (protocol, toks[0]),
        (FhrpProtocol::Hsrp, "standby") | (FhrpProtocol::Vrrp, "vrrp")
    );
    if !matches_proto || toks[1].parse::<u16>().ok() != Some(group_id) || toks[2] != "track" {
        return None;
    }
    let track_id = toks[3].parse::<u32>().ok()?;
    let dec_idx = if toks.get(4) == Some(&"decrement") {
        5
    } else {
        4
    };
    let dec = toks
        .get(dec_idx)
        .and_then(|d| d.parse::<u16>().ok())
        .unwrap_or(10);
    Some((track_id, dec))
}

fn elect_fhrp_partition_components(
    group: (&str, FhrpProtocol, u16, IpAddr),
    part: &[FhrpCandidate],
    hello_blocker: &impl Fn(&NodeInterface, &NodeInterface, FhrpProtocol, IpAddr) -> Option<String>,
    results: &mut Vec<FhrpActiveOwner>,
    split_brains: &mut Vec<FhrpSplitBrainRecord>,
) {
    let (vrf, protocol, group_id, virtual_ip) = group;
    let n = part.len();
    let mut visited = vec![false; n];
    let mut sub_winners: Vec<NodeInterface> = Vec::new();
    let mut first_blocker: Option<String> = None;

    for start_idx in 0..n {
        if visited[start_idx] {
            continue;
        }
        let mut comp = Vec::new();
        let mut q = VecDeque::from([start_idx]);
        visited[start_idx] = true;
        while let Some(u) = q.pop_front() {
            comp.push(part[u].clone());
            for (v, cand_v) in part.iter().enumerate() {
                if u == v {
                    continue;
                }
                let blocked =
                    hello_blocker(&part[u].endpoint, &cand_v.endpoint, protocol, virtual_ip)
                        .or_else(|| {
                            hello_blocker(&cand_v.endpoint, &part[u].endpoint, protocol, virtual_ip)
                        });
                if let Some(reason) = blocked {
                    if first_blocker.is_none() {
                        first_blocker = Some(reason);
                    }
                } else if !visited[v] {
                    visited[v] = true;
                    q.push_back(v);
                }
            }
        }
        comp.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.interface_ip.cmp(&a.interface_ip))
                .then_with(|| a.endpoint.cmp(&b.endpoint))
        });
        if let Some((winner, rest)) = comp.split_first() {
            sub_winners.push(winner.endpoint.clone());
            results.push(FhrpActiveOwner {
                protocol,
                group_id,
                virtual_ip,
                vrf: vrf.to_string(),
                active_node: winner.endpoint.node.clone(),
                active_interface: winner.endpoint.interface.clone(),
                priority: winner.priority,
                interface_ip: winner.interface_ip,
                standby_endpoints: rest.iter().map(|c| c.endpoint.clone()).collect(),
            });
        }
    }

    if sub_winners.len() > 1 {
        sub_winners.sort();
        split_brains.push(FhrpSplitBrainRecord {
            protocol,
            group_id,
            virtual_ip,
            vrf: vrf.to_string(),
            active_endpoints: sub_winners,
            blocking_detail: first_blocker
                .unwrap_or_else(|| "FHRP hello packets blocked between peers".to_string()),
        });
    }
}

/// Resolves active VRRP/HSRP owners while applying tracked-object priority decrements and
/// detecting ACL-induced dual-Active split-brain elections.
pub fn resolve_fhrp_active_owners_with_checks(
    snapshot: &NetworkSnapshot,
    layer2: &Layer2Topology,
    is_track_down: impl Fn(&str, u32) -> bool,
    hello_blocker: impl Fn(&NodeInterface, &NodeInterface, FhrpProtocol, IpAddr) -> Option<String>,
) -> (Vec<FhrpActiveOwner>, Vec<FhrpSplitBrainRecord>) {
    type GroupKey = (String, FhrpProtocol, u16, IpAddr);
    let scoped_by_l1 = snapshot.raw_layer1().is_some();
    let mut grouped: BTreeMap<GroupKey, Vec<FhrpCandidate>> = BTreeMap::new();
    for (device_name, device, iface) in snapshot
        .enabled_interfaces()
        .filter(|(_, _, i)| i.bundle_id.is_none() && !i.fhrp_groups().is_empty())
    {
        let vrf = iface.vrf().unwrap_or(DEFAULT_VRF).to_string();
        let ep = NodeInterface::new(device_name, iface.name.as_str());
        if !is_svi_eligible_for_l3(snapshot, Some(layer2), device, &ep) {
            continue;
        }
        for g in iface.fhrp_groups() {
            let eff_prio = extract_fhrp_track_decrements(
                snapshot,
                device_name,
                &iface.name,
                g.protocol,
                g.group_id,
            )
            .into_iter()
            .fold(g.priority, |acc, (tid, dec)| {
                if is_track_down(device_name, tid) {
                    acc.saturating_sub(dec).max(1)
                } else {
                    acc
                }
            });
            let (interface_ip, interface_subnet) = fhrp_iface_ip_and_subnet(iface, g.virtual_ip);
            grouped
                .entry((vrf.clone(), g.protocol, g.group_id, g.virtual_ip))
                .or_default()
                .push(FhrpCandidate {
                    endpoint: ep.clone(),
                    priority: eff_prio,
                    interface_ip,
                    interface_subnet,
                });
        }
    }

    let mut results = Vec::new();
    let mut split_brains = Vec::new();

    for ((vrf, protocol, group_id, virtual_ip), candidates) in grouped {
        for part in partition_fhrp_candidates(snapshot, candidates, scoped_by_l1, layer2) {
            if part.is_empty() {
                continue;
            }
            if protocol == FhrpProtocol::ActiveGateway || part.len() == 1 {
                results.extend(part.into_iter().map(|cand| FhrpActiveOwner {
                    protocol,
                    group_id,
                    virtual_ip,
                    vrf: vrf.clone(),
                    active_node: cand.endpoint.node,
                    active_interface: cand.endpoint.interface,
                    priority: cand.priority,
                    interface_ip: cand.interface_ip,
                    standby_endpoints: Vec::new(),
                }));
            } else {
                elect_fhrp_partition_components(
                    (&vrf, protocol, group_id, virtual_ip),
                    &part,
                    &hello_blocker,
                    &mut results,
                    &mut split_brains,
                );
            }
        }
    }

    results.sort();
    split_brains.sort();
    (results, split_brains)
}

#[cfg(test)]
mod convergence_helper_tests {
    use super::*;
    use crate::snapshot::NetworkSnapshot;
    use hier_config_ir::evpn::{FirstHopRedundancyGroup, TunnelMode};
    use hier_config_ir::vendor_ext::{PlatformExtensionData, VendorExtension};
    use hier_config_ir::{NeutralConfig, NeutralDeviceConfig, NeutralInterface};

    #[test]
    fn resolves_tunnel_underlay_fvrf_and_scoped_endpoints() {
        let mut cfg = NeutralConfig::new();
        let mut wan = NeutralInterface::new("GigabitEthernet0/0");
        wan.l3_mut().vrf = Some("INET".to_string());
        wan.l3_mut()
            .ipv4_addresses
            .push("203.0.113.2/30".parse().expect("v4"));
        cfg.interfaces.insert(wan.name.to_string(), wan);

        let mut tun0 = NeutralInterface::new("Tunnel0");
        tun0.l3_mut().vrf = Some("CORP".to_string());
        tun0.l3_mut()
            .ipv4_addresses
            .push("172.16.0.2/30".parse().expect("v4"));
        tun0.tunnel = Some(Box::new(TunnelConfig {
            source_ip: Some("203.0.113.2".parse().expect("ip")),
            destination_ip: Some("198.51.100.1".parse().expect("ip")),
            mode: Some(TunnelMode::GreIp),
            ..TunnelConfig::default()
        }));
        cfg.interfaces.insert(tun0.name.to_string(), tun0);

        let mut dev = NeutralDeviceConfig::from_model(cfg);
        let mut ext = PlatformExtensionData::default();
        ext.interface_extra_kv.insert(
            "Tunnel1".to_string(),
            BTreeMap::from([("fvrf".to_string(), "WAN_FVRF".to_string())]),
        );
        dev.vendor_ext = Some(std::sync::Arc::new(VendorExtension::CiscoIos(ext)));

        let snap = NetworkSnapshot::new().with_device("br1", dev);
        assert_eq!(
            resolve_tunnel_underlay_vrf(
                &snap,
                "br1",
                "Tunnel0",
                "203.0.113.2".parse().expect("ip")
            ),
            "INET"
        );
        assert_eq!(
            resolve_tunnel_underlay_vrf(
                &snap,
                "br1",
                "Tunnel1",
                "203.0.113.2".parse().expect("ip")
            ),
            "WAN_FVRF"
        );

        assert_eq!(
            parse_scoped_endpoint("fe80::1%Ethernet1@leaf1"),
            Some((
                "fe80::1".parse().expect("ll"),
                Some("Ethernet1".to_string()),
                Some("leaf1".to_string())
            ))
        );
        assert_eq!(
            parse_scoped_endpoint("fe80::2%Ethernet2"),
            Some((
                "fe80::2".parse().expect("ll"),
                Some("Ethernet2".to_string()),
                None
            ))
        );
    }

    #[test]
    fn fhrp_tracked_decrement_and_acl_split_brain_detection() {
        let mk_gw = |ip: &str, prio: u16, with_track: bool| {
            let mut cfg = NeutralConfig::new();
            let mut vlan10 = NeutralInterface::new("Vlan10");
            vlan10.l3_mut().ipv4_addresses.push(ip.parse().expect("v4"));
            vlan10
                .protocols_mut()
                .fhrp_groups
                .push(FirstHopRedundancyGroup {
                    protocol: FhrpProtocol::Vrrp,
                    group_id: 10,
                    virtual_ip: "10.10.10.1".parse().expect("vip"),
                    virtual_mac: None,
                    priority: prio,
                    preempt: true,
                    auth: None,
                });
            cfg.interfaces.insert(vlan10.name.to_string(), vlan10);
            let mut dev = NeutralDeviceConfig::from_model(cfg);
            if with_track {
                let mut ext = PlatformExtensionData::default();
                ext.interface_extra_kv.insert(
                    "Vlan10".to_string(),
                    BTreeMap::from([("fhrp_track:10".to_string(), "1:30".to_string())]),
                );
                dev.vendor_ext = Some(std::sync::Arc::new(VendorExtension::CiscoIos(ext)));
            }
            dev
        };

        let snap = NetworkSnapshot::new()
            .with_device("gw1", mk_gw("10.10.10.2/24", 120, true))
            .with_device("gw2", mk_gw("10.10.10.3/24", 100, false));
        let l2 = snap.synthesize_layer2();

        // Track 1 UP -> gw1 wins with priority 120.
        let (active_up, sb_up) =
            resolve_fhrp_active_owners_with_checks(&snap, &l2, |_, _| false, |_, _, _, _| None);
        assert_eq!(sb_up.len(), 0);
        assert_eq!(active_up.len(), 1);
        assert_eq!(active_up[0].active_node, "gw1");

        // Track 1 DOWN on gw1 -> gw1 drops to 90, gw2 wins with 100!
        let (active_down, sb_down) = resolve_fhrp_active_owners_with_checks(
            &snap,
            &l2,
            |node, tid| node == "gw1" && tid == 1,
            |_, _, _, _| None,
        );
        assert_eq!(sb_down.len(), 0);
        assert_eq!(active_down.len(), 1);
        assert_eq!(active_down[0].active_node, "gw2");

        // VRRP proto 112 blocked between gw1 and gw2 -> dual-Active split-brain!
        let (active_sb, sb) = resolve_fhrp_active_owners_with_checks(
            &snap,
            &l2,
            |_, _| false,
            |_, _, _, _| Some("ACL VRRP_BLOCK denied proto 112".to_string()),
        );
        assert_eq!(active_sb.len(), 2);
        assert_eq!(sb.len(), 1);
        assert_eq!(sb[0].active_endpoints.len(), 2);
    }
}
