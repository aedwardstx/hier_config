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
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
        let mut owned_pairs: Vec<(NodeInterface, NodeInterface, u16)> = Vec::new();
        for edge in raw_l2_edges {
            let (Some(v1), Some(v2)) = (edge.node1.vlan, edge.node2.vlan) else {
                continue;
            };
            if v1 != v2 || edge.node1.node == edge.node2.node {
                continue;
            }
            owned_pairs.push((edge.node1.node_interface(), edge.node2.node_interface(), v1));
        }
        let borrowed: Vec<(&NodeInterface, &NodeInterface, u16)> =
            owned_pairs.iter().map(|(a, b, v)| (a, b, *v)).collect();
        Self::synthesize_from_pairs(snapshot, &borrowed)
    }

    pub(crate) fn synthesize_from_pairs(
        snapshot: &NetworkSnapshot,
        raw_pairs: &[(&NodeInterface, &NodeInterface, u16)],
    ) -> Self {
        if raw_pairs.is_empty() {
            return Self::new();
        }
        let mut stp_port_cache: StpPortCache<'_> = HashMap::new();
        let mut vlan_links: BTreeMap<u16, Vec<(&NodeInterface, &NodeInterface)>> = BTreeMap::new();
        let mut vlan_switches: BTreeMap<u16, BTreeSet<&str>> = BTreeMap::new();

        for &(ep1, ep2, vlan) in raw_pairs {
            if ep1.node == ep2.node {
                continue;
            }
            if stp_port_info_cached(snapshot, ep1, &mut stp_port_cache).is_none()
                || stp_port_info_cached(snapshot, ep2, &mut stp_port_cache).is_none()
            {
                continue;
            }
            let pair = if ep1 <= ep2 { (ep1, ep2) } else { (ep2, ep1) };
            let sws = vlan_switches.entry(vlan).or_default();
            sws.insert(pair.0.node.as_str());
            sws.insert(pair.1.node.as_str());
            vlan_links.entry(vlan).or_default().push(pair);
        }

        let mut vlans = BTreeMap::new();
        for (vlan, switches) in vlan_switches {
            let mut links = vlan_links.remove(&vlan).unwrap_or_default();
            links.sort_unstable();
            links.dedup();
            if let Some(vlan_topo) =
                solve_vlan_stp(snapshot, vlan, &switches, &links, &stp_port_cache)
            {
                vlans.insert(vlan, vlan_topo);
            }
        }

        Self { vlans }
    }
}

/// Cached STP port parameters `(port_cost, port_priority, root_guard)` per `(node, interface)`.
type StpPortInfo = (u32, u8, bool);
type StpPortCache<'a> = HashMap<(&'a str, &'a str), Option<StpPortInfo>>;

/// Bridge identifier tuple `(priority, mac_or_node_name)` where lower compares superior.
type BridgeId = (u16, String);

/// Zero-allocation borrowed root-path vector for IEEE 802.1D / 802.1w tie-breaking:
/// `(root_path_cost, sender_prio, sender_id, sender_port_priority, sender_iface, local_port_priority, local_iface)`.
type PathVectorRef<'a> = (u32, u16, &'a str, u8, &'a str, u8, &'a str);

/// Zero-allocation borrowed BPDU vector for Designated Port election:
/// `(root_path_cost, bridge_prio, bridge_id, port_priority, interface_name)`.
type SegmentBpduRef<'a> = (u32, u16, &'a str, u8, &'a str);

fn stp_port_info_cached<'a>(
    snapshot: &NetworkSnapshot,
    endpoint: &'a NodeInterface,
    cache: &mut StpPortCache<'a>,
) -> Option<StpPortInfo> {
    let key = (endpoint.node.as_str(), endpoint.interface.as_str());
    if let Some(&cached) = cache.get(&key) {
        return cached;
    }
    let info = compute_stp_port_info(snapshot, endpoint);
    cache.insert(key, info);
    info
}

fn compute_stp_port_info(
    snapshot: &NetworkSnapshot,
    endpoint: &NodeInterface,
) -> Option<(u32, u8, bool)> {
    let dev = snapshot.device(&endpoint.node)?;
    if matches!(
        dev.model.stp.as_ref().map(|s| s.mode),
        Some(StpMode::Disabled)
    ) {
        return None;
    }
    let iface = snapshot.interface(endpoint)?;
    if !iface.enabled
        || !matches!(
            iface.switchport_mode,
            Some(SwitchportMode::Access | SwitchportMode::Trunk)
        )
    {
        return None;
    }
    let (cost, prio, root_guard) = iface.stp.as_ref().map_or(
        (DEFAULT_STP_PORT_COST, DEFAULT_STP_PORT_PRIORITY, false),
        |s| {
            (
                StpInterfaceConfig::effective_cost(s),
                StpInterfaceConfig::effective_port_priority(s),
                s.root_guard,
            )
        },
    );
    Some((cost, prio, root_guard))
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

fn connected_components<'a>(
    switches: &BTreeSet<&'a str>,
    links: &[(&'a NodeInterface, &'a NodeInterface)],
) -> Vec<Vec<&'a str>> {
    let mut adj: HashMap<&'a str, Vec<&'a str>> = HashMap::with_capacity(switches.len());
    for &(ep1, ep2) in links {
        adj.entry(ep1.node.as_str())
            .or_default()
            .push(ep2.node.as_str());
        adj.entry(ep2.node.as_str())
            .or_default()
            .push(ep1.node.as_str());
    }

    let mut visited: BTreeSet<&'a str> = BTreeSet::new();
    let mut components = Vec::new();
    for &sw in switches {
        if !visited.insert(sw) {
            continue;
        }
        let mut comp = Vec::new();
        let mut stack = vec![sw];
        while let Some(cur) = stack.pop() {
            comp.push(cur);
            if let Some(neighbors) = adj.get(cur) {
                for &nxt in neighbors {
                    if visited.insert(nxt) {
                        stack.push(nxt);
                    }
                }
            }
        }
        comp.sort_unstable();
        components.push(comp);
    }
    components
}

fn solve_vlan_stp<'a>(
    snapshot: &NetworkSnapshot,
    vlan: u16,
    switches: &BTreeSet<&'a str>,
    links: &[(&'a NodeInterface, &'a NodeInterface)],
    port_cache: &StpPortCache<'a>,
) -> Option<StpVlanTopology> {
    if switches.is_empty() {
        return None;
    }

    let bids: HashMap<&'a str, BridgeId> = switches
        .iter()
        .map(|&sw| (sw, bridge_id(snapshot, sw, vlan)))
        .collect();

    // Overall lowest-BID root for this VLAN summary.
    let (&global_root, global_root_bid) = bids
        .iter()
        .min_by(|(n1, b1), (n2, b2)| b1.cmp(b2).then_with(|| n1.cmp(n2)))?;

    let mut ports: BTreeMap<NodeInterface, StpPortState> = BTreeMap::new();
    let mut blocked_ports: BTreeSet<NodeInterface> = BTreeSet::new();

    for component in connected_components(switches, links) {
        let comp_index: HashMap<&'a str, usize> = component
            .iter()
            .enumerate()
            .map(|(i, &sw)| (sw, i))
            .collect();
        let comp_links: Vec<(&'a NodeInterface, &'a NodeInterface, usize, usize)> = links
            .iter()
            .filter_map(|&(a, b)| {
                let ia = *comp_index.get(a.node.as_str())?;
                let ib = *comp_index.get(b.node.as_str())?;
                Some((a, b, ia, ib))
            })
            .collect();
        solve_component_stp(
            vlan,
            &component,
            &comp_links,
            &bids,
            port_cache,
            &mut ports,
            &mut blocked_ports,
        );
    }

    Some(StpVlanTopology {
        vlan,
        root_bridge: global_root.to_string(),
        root_bridge_priority: global_root_bid.0,
        ports,
        blocked_ports,
    })
}

struct AdjEdge<'a> {
    local_ep: &'a NodeInterface,
    remote_ep: &'a NodeInterface,
    remote_idx: usize,
    local_cost: u32,
    local_prio: u8,
    remote_prio: u8,
    local_root_guard: bool,
}

#[allow(clippy::too_many_lines)]
fn solve_component_stp<'a>(
    vlan: u16,
    component: &[&'a str],
    comp_links: &[(&'a NodeInterface, &'a NodeInterface, usize, usize)],
    bids: &HashMap<&'a str, BridgeId>,
    port_cache: &StpPortCache<'a>,
    ports: &mut BTreeMap<NodeInterface, StpPortState>,
    blocked_ports: &mut BTreeSet<NodeInterface>,
) {
    let comp_len = component.len();
    // 1. Elect root bridge for this connected component (lowest BridgeId, then node name).
    let Some((root_idx, _)) = component
        .iter()
        .enumerate()
        .min_by(|(_, a), (_, b)| bids[*a].cmp(&bids[*b]).then_with(|| a.cmp(b)))
    else {
        return;
    };

    let comp_bids: Vec<(u16, &str)> = component
        .iter()
        .map(|&sw| {
            let b = &bids[sw];
            (b.0, b.1.as_str())
        })
        .collect();

    let lookup_info = |ep: &'a NodeInterface| -> (u32, u8, bool) {
        port_cache
            .get(&(ep.node.as_str(), ep.interface.as_str()))
            .and_then(|o| *o)
            .unwrap_or((DEFAULT_STP_PORT_COST, DEFAULT_STP_PORT_PRIORITY, false))
    };

    // Build directed adjacency list per dense switch index with precomputed port parameters.
    let mut adj: Vec<Vec<AdjEdge<'a>>> = (0..comp_len).map(|_| Vec::new()).collect();
    for &(ep1, ep2, i1, i2) in comp_links {
        let (c1, p1, rg1) = lookup_info(ep1);
        let (c2, p2, rg2) = lookup_info(ep2);
        adj[i1].push(AdjEdge {
            local_ep: ep1,
            remote_ep: ep2,
            remote_idx: i2,
            local_cost: c1,
            local_prio: p1,
            remote_prio: p2,
            local_root_guard: rg1,
        });
        adj[i2].push(AdjEdge {
            local_ep: ep2,
            remote_ep: ep1,
            remote_idx: i1,
            local_cost: c2,
            local_prio: p2,
            remote_prio: p1,
            local_root_guard: rg2,
        });
    }

    // 2. Bellman-Ford shortest-path relaxation from `root` with full IEEE 802.1D/802.1w tie-breakers.
    let mut root_cost: Vec<Option<u32>> = vec![None; comp_len];
    let mut best_vec: Vec<Option<PathVectorRef<'_>>> = vec![None; comp_len];
    let mut root_port: Vec<Option<&'a NodeInterface>> = vec![None; comp_len];
    root_cost[root_idx] = Some(0);

    for _ in 0..comp_len {
        let mut changed = false;
        for sw_idx in 0..comp_len {
            if sw_idx == root_idx {
                continue;
            }
            for edge in &adj[sw_idx] {
                if edge.local_root_guard {
                    continue;
                }
                let Some(nbr_cost) = root_cost[edge.remote_idx] else {
                    continue;
                };
                let candidate_cost = nbr_cost.saturating_add(edge.local_cost);
                if let Some(cur) = best_vec[sw_idx]
                    && candidate_cost > cur.0
                {
                    continue;
                }
                let (r_prio, r_id) = comp_bids[edge.remote_idx];
                let candidate_vec: PathVectorRef<'_> = (
                    candidate_cost,
                    r_prio,
                    r_id,
                    edge.remote_prio,
                    edge.remote_ep.interface.as_str(),
                    edge.local_prio,
                    edge.local_ep.interface.as_str(),
                );
                let is_better = best_vec[sw_idx].is_none_or(|cur| candidate_vec < cur);
                if is_better {
                    root_cost[sw_idx] = Some(candidate_cost);
                    best_vec[sw_idx] = Some(candidate_vec);
                    root_port[sw_idx] = Some(edge.local_ep);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // 3. Assign Root / Designated / Blocked roles on every link segment.
    for &(ep1, ep2, i1, i2) in comp_links {
        let c1 = root_cost[i1].unwrap_or(u32::MAX);
        let c2 = root_cost[i2].unwrap_or(u32::MAX);
        let (pc1, p1, _) = lookup_info(ep1);
        let (pc2, p2, _) = lookup_info(ep2);
        let (b1_prio, b1_id) = comp_bids[i1];
        let (b2_prio, b2_id) = comp_bids[i2];
        let bpdu1: SegmentBpduRef<'_> = (c1, b1_prio, b1_id, p1, ep1.interface.as_str());
        let bpdu2: SegmentBpduRef<'_> = (c2, b2_prio, b2_id, p2, ep2.interface.as_str());

        let (role1, role2) = if bpdu1 < bpdu2 {
            let r2 = if root_port[i2] == Some(ep2) {
                StpPortRole::Root
            } else {
                StpPortRole::Blocked
            };
            (StpPortRole::Designated, r2)
        } else {
            let r1 = if root_port[i1] == Some(ep1) {
                StpPortRole::Root
            } else {
                StpPortRole::Blocked
            };
            (r1, StpPortRole::Designated)
        };

        record_port_state(vlan, ep1, ep2, role1, c1, pc1, p1, ports, blocked_ports);
        record_port_state(vlan, ep2, ep1, role2, c2, pc2, p2, ports, blocked_ports);
    }
}

#[allow(clippy::too_many_arguments)]
fn record_port_state(
    vlan: u16,
    local_ep: &NodeInterface,
    peer_ep: &NodeInterface,
    role: StpPortRole,
    path_cost: u32,
    p_cost: u32,
    p_priority: u8,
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
            port_cost: p_cost,
            port_priority: p_priority,
            peer_node: Some(peer_ep.node.clone()),
            peer_interface: Some(peer_ep.interface.clone()),
        },
    );
}
