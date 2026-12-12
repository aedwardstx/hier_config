//! IEEE 802.1D / 802.1w per-VLAN Spanning Tree Protocol (STP / RSTP / MSTP)
//! root-bridge election, shortest-path root/designated port selection, and
//! alternate/backup port blocking.

use crate::layer2::Layer2Edge;
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use hier_config_ir::{
    DEFAULT_STP_BRIDGE_PRIORITY, DEFAULT_STP_PORT_COST, DEFAULT_STP_PORT_PRIORITY,
    StpInterfaceConfig, StpMode, SwitchportMode,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Spanning Tree Protocol port role for a switchport on a specific VLAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StpPortRole {
    /// Forwarding port offering the lowest-cost path toward the elected root bridge.
    Root,
    /// Forwarding port elected as the designated bridge port for its link segment.
    Designated,
    /// Discarding alternate/backup port pruned to break Layer 2 forwarding loops.
    Blocked,
}

impl StpPortRole {
    /// Returns the canonical `snake_case` role identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Designated => "designated",
            Self::Blocked => "blocked",
        }
    }

    /// Returns `true` if frames are forwarded on this port (`Root` or `Designated`).
    #[must_use]
    pub const fn is_forwarding(self) -> bool {
        matches!(self, Self::Root | Self::Designated)
    }
}

impl fmt::Display for StpPortRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Converged STP state for a single switchport on a specific VLAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StpPortState {
    /// IEEE 802.1Q VLAN ID.
    pub vlan: u16,
    /// Switch node name.
    pub node: String,
    /// Canonical switchport interface name.
    pub interface: String,
    /// Elected STP port role (`root`, `designated`, or `blocked`).
    pub role: StpPortRole,
    /// Root path cost from this switch to the elected root bridge (`0` on the root bridge).
    pub path_cost: u32,
    /// Local STP port path cost on this interface.
    pub port_cost: u32,
    /// Local STP port priority (`0..=240`, default `128`).
    pub port_priority: u8,
    /// Remote peer switch name, if connected to an STP-speaking bridge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_node: Option<String>,
    /// Remote peer interface name, if connected to an STP-speaking bridge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_interface: Option<String>,
}

/// Converged STP topology for a single VLAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StpVlanTopology {
    /// IEEE 802.1Q VLAN ID.
    pub vlan: u16,
    /// Node name of the elected root bridge for this VLAN.
    pub root_bridge: String,
    /// Effective bridge priority of the elected root bridge.
    pub root_bridge_priority: u16,
    /// Per-interface STP port states keyed by [`NodeInterface`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ports: BTreeMap<NodeInterface, StpPortState>,
    /// Set of ports placed into [`StpPortRole::Blocked`] state for this VLAN.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_ports: BTreeSet<NodeInterface>,
}

/// Converged per-VLAN Spanning Tree Protocol topology across a [`NetworkSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StpTopology {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    vlans: BTreeMap<u16, StpVlanTopology>,
}

impl StpTopology {
    /// Creates an empty [`StpTopology`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            vlans: BTreeMap::new(),
        }
    }

    /// Returns `true` if no VLANs participated in STP synthesis.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vlans.is_empty()
    }

    /// Returns all per-VLAN STP topologies keyed by VLAN ID.
    #[must_use]
    pub const fn vlans(&self) -> &BTreeMap<u16, StpVlanTopology> {
        &self.vlans
    }

    /// Returns the converged STP topology for `vlan`, if present.
    #[must_use]
    pub fn vlan(&self, vlan: u16) -> Option<&StpVlanTopology> {
        self.vlans.get(&vlan)
    }

    /// Returns the elected root bridge name for `vlan`, if present.
    #[must_use]
    pub fn root_bridge(&self, vlan: u16) -> Option<&str> {
        self.vlans.get(&vlan).map(|v| v.root_bridge.as_str())
    }

    /// Returns the [`StpPortState`] for `(vlan, endpoint)`, if present.
    #[must_use]
    pub fn port_state(&self, vlan: u16, endpoint: &NodeInterface) -> Option<&StpPortState> {
        self.vlans.get(&vlan)?.ports.get(endpoint)
    }

    /// Returns `true` if `endpoint` is blocked by STP on `vlan`.
    #[must_use]
    pub fn is_port_blocked(&self, vlan: u16, endpoint: &NodeInterface) -> bool {
        self.vlans
            .get(&vlan)
            .is_some_and(|v| v.blocked_ports.contains(endpoint))
    }

    /// Returns all blocked ports for `vlan`.
    #[must_use]
    pub fn blocked_ports(&self, vlan: u16) -> BTreeSet<NodeInterface> {
        self.vlans
            .get(&vlan)
            .map_or_default(|v| v.blocked_ports.clone())
    }

    /// Returns all port states across all VLANs in deterministic `(vlan, node, interface)` order.
    #[must_use]
    pub fn all_port_states(&self) -> Vec<&StpPortState> {
        self.vlans.values().flat_map(|v| v.ports.values()).collect()
    }

    /// Synthesizes per-VLAN STP root-bridge election, root/designated port roles,
    /// and alternate/backup port blocking from `snapshot` and raw (unpruned)
    /// inter-device Layer 2 edges.
    #[must_use]
    pub fn synthesize(snapshot: &NetworkSnapshot, raw_l2_edges: &BTreeSet<Layer2Edge>) -> Self {
        // Collect undirected inter-bridge links per VLAN where both endpoints are
        // STP-enabled switchports carrying the same VLAN ID.
        let mut vlan_links: BTreeMap<u16, BTreeSet<(NodeInterface, NodeInterface)>> =
            BTreeMap::new();
        let mut vlan_switches: BTreeMap<u16, BTreeSet<String>> = BTreeMap::new();

        for edge in raw_l2_edges {
            let (Some(v1), Some(v2)) = (edge.node1.vlan, edge.node2.vlan) else {
                continue;
            };
            if v1 != v2 {
                continue;
            }
            let ep1 = edge.node1.node_interface();
            let ep2 = edge.node2.node_interface();
            if ep1.node == ep2.node {
                continue;
            }
            if !is_stp_switchport(snapshot, &ep1) || !is_stp_switchport(snapshot, &ep2) {
                continue;
            }
            let pair = if ep1 <= ep2 { (ep1, ep2) } else { (ep2, ep1) };
            vlan_switches
                .entry(v1)
                .or_default()
                .insert(pair.0.node.clone());
            vlan_switches
                .entry(v1)
                .or_default()
                .insert(pair.1.node.clone());
            vlan_links.entry(v1).or_default().insert(pair);
        }

        let mut vlans = BTreeMap::new();
        for (vlan, switches) in vlan_switches {
            let links = vlan_links.remove(&vlan).unwrap_or_default();
            if let Some(vlan_topo) = solve_vlan_stp(snapshot, vlan, &switches, &links) {
                vlans.insert(vlan, vlan_topo);
            }
        }

        Self { vlans }
    }
}

/// Bridge identifier tuple `(priority, mac_or_node_name)` where lower compares superior.
type BridgeId = (u16, String);

/// Candidate root-path vector for IEEE 802.1D / 802.1w deterministic tie-breaking:
/// `(root_path_cost, sender_bridge_id, sender_port_priority, sender_iface, local_port_priority, local_iface)`.
type PathVector = (u32, BridgeId, u8, String, u8, String);

/// Segment BPDU vector for Designated Port election:
/// `(root_path_cost, bridge_id, port_priority, interface_name)`.
type SegmentBpdu = (u32, BridgeId, u8, String);

fn is_stp_enabled_device(snapshot: &NetworkSnapshot, node: &str) -> bool {
    let Some(dev) = snapshot.device(node) else {
        return false;
    };
    !matches!(
        dev.model.stp.as_ref().map(|s| s.mode),
        Some(StpMode::Disabled)
    )
}

fn is_stp_switchport(snapshot: &NetworkSnapshot, endpoint: &NodeInterface) -> bool {
    if !is_stp_enabled_device(snapshot, &endpoint.node) {
        return false;
    }
    let Some(iface) = snapshot.interface(endpoint) else {
        return false;
    };
    iface.enabled
        && matches!(
            iface.switchport_mode,
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        )
}

fn bridge_id(snapshot: &NetworkSnapshot, node: &str, vlan: u16) -> BridgeId {
    let Some(dev) = snapshot.device(node) else {
        return (DEFAULT_STP_BRIDGE_PRIORITY, node.to_string());
    };
    match &dev.model.stp {
        Some(stp) => {
            let prio = stp.effective_priority(vlan);
            let id_str = stp
                .bridge_mac
                .as_deref()
                .map_or_else(|| node.to_string(), str::to_ascii_lowercase);
            (prio, id_str)
        }
        None => (DEFAULT_STP_BRIDGE_PRIORITY, node.to_string()),
    }
}

fn port_cost(snapshot: &NetworkSnapshot, endpoint: &NodeInterface) -> u32 {
    snapshot
        .interface(endpoint)
        .and_then(|i| i.stp.as_ref())
        .map_or(DEFAULT_STP_PORT_COST, StpInterfaceConfig::effective_cost)
}

fn port_priority(snapshot: &NetworkSnapshot, endpoint: &NodeInterface) -> u8 {
    snapshot
        .interface(endpoint)
        .and_then(|i| i.stp.as_ref())
        .map_or(
            DEFAULT_STP_PORT_PRIORITY,
            StpInterfaceConfig::effective_port_priority,
        )
}

fn is_root_guard(snapshot: &NetworkSnapshot, endpoint: &NodeInterface) -> bool {
    snapshot
        .interface(endpoint)
        .and_then(|i| i.stp.as_ref())
        .is_some_and(|s| s.root_guard)
}

fn connected_components(
    switches: &BTreeSet<String>,
    links: &BTreeSet<(NodeInterface, NodeInterface)>,
) -> Vec<BTreeSet<String>> {
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for sw in switches {
        adj.entry(sw.as_str()).or_default();
    }
    for (ep1, ep2) in links {
        adj.entry(ep1.node.as_str())
            .or_default()
            .insert(ep2.node.as_str());
        adj.entry(ep2.node.as_str())
            .or_default()
            .insert(ep1.node.as_str());
    }

    let mut visited: BTreeSet<&str> = BTreeSet::new();
    let mut components = Vec::new();
    for sw in switches {
        if !visited.insert(sw.as_str()) {
            continue;
        }
        let mut comp = BTreeSet::new();
        let mut stack = vec![sw.as_str()];
        while let Some(cur) = stack.pop() {
            comp.insert(cur.to_string());
            if let Some(neighbors) = adj.get(cur) {
                for &nxt in neighbors {
                    if visited.insert(nxt) {
                        stack.push(nxt);
                    }
                }
            }
        }
        components.push(comp);
    }
    components
}

fn solve_vlan_stp(
    snapshot: &NetworkSnapshot,
    vlan: u16,
    switches: &BTreeSet<String>,
    links: &BTreeSet<(NodeInterface, NodeInterface)>,
) -> Option<StpVlanTopology> {
    if switches.is_empty() {
        return None;
    }

    let bids: BTreeMap<String, BridgeId> = switches
        .iter()
        .map(|sw| (sw.clone(), bridge_id(snapshot, sw, vlan)))
        .collect();

    // Overall lowest-BID root for this VLAN summary.
    let (global_root, global_root_bid) = bids
        .iter()
        .min_by(|(n1, b1), (n2, b2)| b1.cmp(b2).then_with(|| n1.cmp(n2)))?;

    let mut ports: BTreeMap<NodeInterface, StpPortState> = BTreeMap::new();
    let mut blocked_ports: BTreeSet<NodeInterface> = BTreeSet::new();

    for component in connected_components(switches, links) {
        let comp_links: Vec<&(NodeInterface, NodeInterface)> = links
            .iter()
            .filter(|(a, b)| component.contains(&a.node) && component.contains(&b.node))
            .collect();
        solve_component_stp(
            snapshot,
            vlan,
            &component,
            &comp_links,
            &bids,
            &mut ports,
            &mut blocked_ports,
        );
    }

    Some(StpVlanTopology {
        vlan,
        root_bridge: global_root.clone(),
        root_bridge_priority: global_root_bid.0,
        ports,
        blocked_ports,
    })
}

fn solve_component_stp(
    snapshot: &NetworkSnapshot,
    vlan: u16,
    component: &BTreeSet<String>,
    comp_links: &[&(NodeInterface, NodeInterface)],
    bids: &BTreeMap<String, BridgeId>,
    ports: &mut BTreeMap<NodeInterface, StpPortState>,
    blocked_ports: &mut BTreeSet<NodeInterface>,
) {
    // 1. Elect root bridge for this connected component (lowest BridgeId, then node name).
    let Some(root) = component
        .iter()
        .min_by(|a, b| bids[*a].cmp(&bids[*b]).then_with(|| a.cmp(b)))
    else {
        return;
    };

    // Build directed adjacency list of (local_ep, remote_ep) per switch.
    let mut adj: BTreeMap<&str, Vec<(&NodeInterface, &NodeInterface)>> = BTreeMap::new();
    for &(ep1, ep2) in comp_links {
        adj.entry(ep1.node.as_str()).or_default().push((ep1, ep2));
        adj.entry(ep2.node.as_str()).or_default().push((ep2, ep1));
    }

    // 2. Bellman-Ford shortest-path relaxation from `root` with full IEEE 802.1D/802.1w tie-breakers.
    let mut root_cost: BTreeMap<&str, u32> = BTreeMap::new();
    let mut best_vec: BTreeMap<&str, PathVector> = BTreeMap::new();
    let mut root_port: BTreeMap<&str, NodeInterface> = BTreeMap::new();
    root_cost.insert(root.as_str(), 0);

    for _ in 0..component.len() {
        let mut changed = false;
        for sw in component {
            if sw == root {
                continue;
            }
            let Some(edges) = adj.get(sw.as_str()) else {
                continue;
            };
            for &(local_ep, remote_ep) in edges {
                if is_root_guard(snapshot, local_ep) {
                    continue;
                }
                let Some(&nbr_cost) = root_cost.get(remote_ep.node.as_str()) else {
                    continue;
                };
                let candidate_cost = nbr_cost.saturating_add(port_cost(snapshot, local_ep));
                let candidate_vec: PathVector = (
                    candidate_cost,
                    bids[&remote_ep.node].clone(),
                    port_priority(snapshot, remote_ep),
                    remote_ep.interface.clone(),
                    port_priority(snapshot, local_ep),
                    local_ep.interface.clone(),
                );
                let is_better = best_vec
                    .get(sw.as_str())
                    .is_none_or(|cur| candidate_vec < *cur);
                if is_better {
                    root_cost.insert(sw.as_str(), candidate_cost);
                    best_vec.insert(sw.as_str(), candidate_vec);
                    root_port.insert(sw.as_str(), local_ep.clone());
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // 3. Assign Root / Designated / Blocked roles on every link segment.
    for &(ep1, ep2) in comp_links {
        let c1 = root_cost
            .get(ep1.node.as_str())
            .copied()
            .unwrap_or(u32::MAX);
        let c2 = root_cost
            .get(ep2.node.as_str())
            .copied()
            .unwrap_or(u32::MAX);
        let p1 = port_priority(snapshot, ep1);
        let p2 = port_priority(snapshot, ep2);
        let bpdu1: SegmentBpdu = (c1, bids[&ep1.node].clone(), p1, ep1.interface.clone());
        let bpdu2: SegmentBpdu = (c2, bids[&ep2.node].clone(), p2, ep2.interface.clone());

        let (role1, role2) = if bpdu1 < bpdu2 {
            // ep1 sends superior BPDU -> ep1 is Designated.
            // ep2 is Root if it was selected as ep2.node's root port; otherwise Blocked.
            let r2 = if root_port.get(ep2.node.as_str()) == Some(ep2) {
                StpPortRole::Root
            } else {
                StpPortRole::Blocked
            };
            (StpPortRole::Designated, r2)
        } else {
            let r1 = if root_port.get(ep1.node.as_str()) == Some(ep1) {
                StpPortRole::Root
            } else {
                StpPortRole::Blocked
            };
            (r1, StpPortRole::Designated)
        };

        record_port_state(snapshot, vlan, ep1, ep2, role1, c1, ports, blocked_ports);
        record_port_state(snapshot, vlan, ep2, ep1, role2, c2, ports, blocked_ports);
    }
}

#[allow(clippy::too_many_arguments)]
fn record_port_state(
    snapshot: &NetworkSnapshot,
    vlan: u16,
    local_ep: &NodeInterface,
    peer_ep: &NodeInterface,
    role: StpPortRole,
    path_cost: u32,
    ports: &mut BTreeMap<NodeInterface, StpPortState>,
    blocked_ports: &mut BTreeSet<NodeInterface>,
) {
    if role == StpPortRole::Blocked {
        blocked_ports.insert(local_ep.clone());
    }
    ports.insert(
        local_ep.clone(),
        StpPortState {
            vlan,
            node: local_ep.node.clone(),
            interface: local_ep.interface.clone(),
            role,
            path_cost,
            port_cost: port_cost(snapshot, local_ep),
            port_priority: port_priority(snapshot, local_ep),
            peer_node: Some(peer_ep.node.clone()),
            peer_interface: Some(peer_ep.interface.clone()),
        },
    );
}
