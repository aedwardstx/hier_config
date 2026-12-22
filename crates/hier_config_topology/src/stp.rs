//! IEEE 802.1D / 802.1w / 802.1s per-VLAN & MSTP Spanning Tree Protocol
//! root-bridge election, shortest-path root/designated port selection,
//! MLAG/vPC logical bridge collapse, IEEE 802.1t bandwidth path costs, and
//! alternate/backup port blocking.

use crate::advanced::MlagPeerPair;
use crate::layer2::{Layer2Edge, is_switchport_l2};
use crate::snapshot::{NetworkSnapshot, NodeInterface};
use hier_config_ir::{
    DEFAULT_STP_BRIDGE_PRIORITY, DEFAULT_STP_PORT_COST, DEFAULT_STP_PORT_PRIORITY,
    NeutralInterface, StpMode,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

/// IEEE 802.1t 1 Gbps default long-mode path cost (`20_000`) used when any port
/// in the topology derives its cost from `bandwidth_kbps`.
const IEEE_802_1T_DEFAULT_1G_COST: u32 = 20_000;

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
        let owned_pairs: Vec<_> = raw_l2_edges
            .iter()
            .filter_map(|e| match (e.node1.vlan, e.node2.vlan) {
                (Some(v1), Some(v2)) if e.node1.node != e.node2.node => {
                    Some((e.node1.node_interface(), v1, e.node2.node_interface(), v2))
                }
                _ => None,
            })
            .collect();
        let borrowed: Vec<_> = owned_pairs
            .iter()
            .map(|(a, v1, b, v2)| (a, *v1, b, *v2))
            .collect();
        Self::synthesize_from_pairs_with_mlag(snapshot, &borrowed, &[])
    }

    pub(crate) fn synthesize_from_pairs_with_mlag(
        snapshot: &NetworkSnapshot,
        raw_pairs: &[(&NodeInterface, u16, &NodeInterface, u16)],
        mlag_pairs: &[MlagPeerPair],
    ) -> Self {
        if raw_pairs.is_empty() {
            return Self::new();
        }
        let use_long_costs = any_port_has_bandwidth(snapshot, raw_pairs);
        let mut stp_port_cache: StpPortCache<'_> = HashMap::new();
        let mut filtered_links: Vec<StpRawLink<'_>> = Vec::with_capacity(raw_pairs.len());

        for &(ep1, v1, ep2, v2) in raw_pairs {
            if ep1.node == ep2.node
                || stp_port_info_cached(snapshot, ep1, use_long_costs, &mut stp_port_cache)
                    .is_none()
                || stp_port_info_cached(snapshot, ep2, use_long_costs, &mut stp_port_cache)
                    .is_none()
            {
                continue;
            }
            let link = if (ep1, v1) <= (ep2, v2) {
                StpRawLink { ep1, v1, ep2, v2 }
            } else {
                StpRawLink {
                    ep1: ep2,
                    v1: v2,
                    ep2: ep1,
                    v2: v1,
                }
            };
            filtered_links.push(link);
        }
        if filtered_links.is_empty() {
            return Self::new();
        }
        filtered_links.sort_unstable();
        filtered_links.dedup();

        let mlag_ctx = MlagStpContext::from_pairs(mlag_pairs);

        // Identify VLANs that participate in any cross-VLAN (v1 != v2) link.
        let mut cross_vlan_set: BTreeSet<u16> = BTreeSet::new();
        let mut vlan_switches: BTreeMap<u16, BTreeSet<&str>> = BTreeMap::new();
        for link in &filtered_links {
            vlan_switches
                .entry(link.v1)
                .or_default()
                .insert(link.ep1.node.as_str());
            vlan_switches
                .entry(link.v2)
                .or_default()
                .insert(link.ep2.node.as_str());
            if link.v1 != link.v2 {
                cross_vlan_set.insert(link.v1);
                cross_vlan_set.insert(link.v2);
            }
        }

        let mut vlans: BTreeMap<u16, StpVlanTopology> = BTreeMap::new();
        let mstp_handled_vlans = solve_mstp_groups(
            snapshot,
            &filtered_links,
            &vlan_switches,
            &cross_vlan_set,
            &stp_port_cache,
            &mlag_ctx,
            &mut vlans,
        );

        let remaining_links: Vec<StpRawLink<'_>> = filtered_links
            .into_iter()
            .filter(|l| !(l.v1 == l.v2 && mstp_handled_vlans.contains(&l.v1)))
            .collect();
        if !remaining_links.is_empty() {
            solve_stp_links(
                snapshot,
                &remaining_links,
                &stp_port_cache,
                &mlag_ctx,
                &mut vlans,
            );
        }

        Self { vlans }
    }
}

fn solve_mstp_groups<'a>(
    snapshot: &NetworkSnapshot,
    filtered_links: &[StpRawLink<'a>],
    vlan_switches: &BTreeMap<u16, BTreeSet<&'a str>>,
    cross_vlan_set: &BTreeSet<u16>,
    stp_port_cache: &StpPortCache<'a>,
    mlag_ctx: &MlagStpContext<'a>,
    vlans: &mut BTreeMap<u16, StpVlanTopology>,
) -> BTreeSet<u16> {
    let mut mstp_groups: BTreeMap<MstiGroupKey<'a>, Vec<u16>> = BTreeMap::new();
    let mut handled: BTreeSet<u16> = BTreeSet::new();
    for (&vlan, sws) in vlan_switches {
        if cross_vlan_set.contains(&vlan) {
            continue;
        }
        let all_mstp = sws.iter().all(|&sw| {
            snapshot
                .device(sw)
                .and_then(|d| d.neutral.stp())
                .is_some_and(|s| s.mode == StpMode::Mstp)
        });
        if all_mstp {
            let sig: MstiGroupKey<'a> = sws
                .iter()
                .map(|&sw| {
                    (
                        sw,
                        extract_mst_instance_id(snapshot, sw, vlan),
                        bridge_id(snapshot, sw, vlan),
                    )
                })
                .collect();
            mstp_groups.entry(sig).or_default().push(vlan);
            handled.insert(vlan);
        }
    }

    for (_sig, member_vlans) in mstp_groups {
        let Some(&rep_vlan) = member_vlans.first() else {
            continue;
        };
        let member_set: BTreeSet<u16> = member_vlans.iter().copied().collect();
        let mut msti_links: Vec<StpRawLink<'a>> = Vec::new();
        let mut vlan_active_links: BTreeMap<u16, BTreeSet<(&NodeInterface, &NodeInterface)>> =
            BTreeMap::new();
        for link in filtered_links {
            if link.v1 == link.v2 && member_set.contains(&link.v1) {
                vlan_active_links
                    .entry(link.v1)
                    .or_default()
                    .insert((link.ep1, link.ep2));
                msti_links.push(StpRawLink {
                    ep1: link.ep1,
                    v1: rep_vlan,
                    ep2: link.ep2,
                    v2: rep_vlan,
                });
            }
        }
        msti_links.sort_unstable();
        msti_links.dedup();

        let mut rep_vlans: BTreeMap<u16, StpVlanTopology> = BTreeMap::new();
        solve_stp_links(
            snapshot,
            &msti_links,
            stp_port_cache,
            mlag_ctx,
            &mut rep_vlans,
        );
        let Some(rep_topo) = rep_vlans.remove(&rep_vlan) else {
            continue;
        };
        project_msti_topology(&rep_topo, &member_vlans, &vlan_active_links, vlans);
    }
    handled
}

fn project_msti_topology(
    rep_topo: &StpVlanTopology,
    member_vlans: &[u16],
    vlan_active_links: &BTreeMap<u16, BTreeSet<(&NodeInterface, &NodeInterface)>>,
    vlans: &mut BTreeMap<u16, StpVlanTopology>,
) {
    for &vlan in member_vlans {
        let active_eps: BTreeSet<&NodeInterface> = vlan_active_links
            .get(&vlan)
            .into_iter()
            .flat_map(|s| s.iter().flat_map(|&(a, b)| [a, b]))
            .collect();
        let mut ports = BTreeMap::new();
        let mut blocked_ports = BTreeSet::new();
        for (ep, st) in &rep_topo.ports {
            if !active_eps.contains(ep) {
                continue;
            }
            let mut projected = st.clone();
            projected.vlan = vlan;
            if projected.role == StpPortRole::Blocked {
                blocked_ports.insert(ep.clone());
            }
            ports.insert(ep.clone(), projected);
        }
        vlans.insert(
            vlan,
            StpVlanTopology {
                vlan,
                root_bridge: rep_topo.root_bridge.clone(),
                root_bridge_priority: rep_topo.root_bridge_priority,
                ports,
                blocked_ports,
            },
        );
    }
}

/// Canonicalized raw STP link `(ep1, v1) <= (ep2, v2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct StpRawLink<'a> {
    ep1: &'a NodeInterface,
    v1: u16,
    ep2: &'a NodeInterface,
    v2: u16,
}

type MstiGroupKey<'a> = Vec<(&'a str, Option<u16>, BridgeId)>;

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

/// Logical STP bridge identity: either a single switch on a VLAN, or a collapsed
/// MLAG/vPC peer pair acting as one virtual bridge on that VLAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum LogicalBridge<'a> {
    Single(&'a str, u16),
    Mlag(usize, u16),
}

struct MlagStpContext<'a> {
    /// Switch node name -> MLAG pair index.
    bridge_of_node: HashMap<&'a str, usize>,
    /// MLAG pair index -> `(node1, node2)`.
    pair_nodes: Vec<(&'a str, &'a str)>,
    /// `(node, lag_iface)` -> `(pair_idx, mlag_id)`.
    member_lag_of: HashMap<(&'a str, &'a str), (usize, u32)>,
}

impl<'a> MlagStpContext<'a> {
    fn from_pairs(mlag_pairs: &'a [MlagPeerPair]) -> Self {
        let mut bridge_of_node = HashMap::new();
        let mut pair_nodes = Vec::with_capacity(mlag_pairs.len());
        let mut member_lag_of = HashMap::new();
        for pair in mlag_pairs {
            if pair.shared_member_lags.is_empty() {
                continue;
            }
            let idx = pair_nodes.len();
            let n1 = pair.node1.as_str();
            let n2 = pair.node2.as_str();
            pair_nodes.push((n1, n2));
            bridge_of_node.insert(n1, idx);
            bridge_of_node.insert(n2, idx);
            for (mlag_id, lag1, lag2) in &pair.shared_member_lags {
                member_lag_of.insert((n1, lag1.as_str()), (idx, *mlag_id));
                member_lag_of.insert((n2, lag2.as_str()), (idx, *mlag_id));
            }
        }
        Self {
            bridge_of_node,
            pair_nodes,
            member_lag_of,
        }
    }

    fn logical_bridge(&self, node: &'a str, vlan: u16) -> LogicalBridge<'a> {
        self.bridge_of_node
            .get(node)
            .map_or(LogicalBridge::Single(node, vlan), |&pair_idx| {
                LogicalBridge::Mlag(pair_idx, vlan)
            })
    }

    fn bridge_id_and_root_name(
        &self,
        snapshot: &NetworkSnapshot,
        lb: LogicalBridge<'a>,
    ) -> (BridgeId, &'a str) {
        match lb {
            LogicalBridge::Single(sw, vlan) => (bridge_id(snapshot, sw, vlan), sw),
            LogicalBridge::Mlag(pair_idx, vlan) => {
                let (n1, n2) = self.pair_nodes[pair_idx];
                let b1 = bridge_id(snapshot, n1, vlan);
                let b2 = bridge_id(snapshot, n2, vlan);
                if b1 < b2 || (b1 == b2 && n1 <= n2) {
                    (b1, n1)
                } else {
                    (b2, n2)
                }
            }
        }
    }
}

fn any_port_has_bandwidth(
    snapshot: &NetworkSnapshot,
    raw_pairs: &[(&NodeInterface, u16, &NodeInterface, u16)],
) -> bool {
    let mut seen: HashMap<(&str, &str), bool> = HashMap::new();
    for &(ep1, _, ep2, _) in raw_pairs {
        for ep in [ep1, ep2] {
            let key = (ep.node.as_str(), ep.interface.as_str());
            if *seen.entry(key).or_insert_with(|| {
                snapshot
                    .interface(ep)
                    .and_then(|iface| effective_bandwidth_kbps(snapshot, ep, iface))
                    .is_some()
            }) {
                return true;
            }
        }
    }
    false
}

fn effective_bandwidth_kbps(
    snapshot: &NetworkSnapshot,
    endpoint: &NodeInterface,
    iface: &NeutralInterface,
) -> Option<u64> {
    if let Some(bw) = iface.bandwidth_kbps.filter(|&b| b > 0) {
        return Some(bw);
    }
    let dev = snapshot.device(&endpoint.node)?;
    let sum: u64 = dev
        .neutral
        .interfaces
        .values()
        .filter(|m| m.is_enabled() && m.bundle_id() == Some(iface.name.as_str()))
        .filter_map(|m| m.bandwidth_kbps)
        .sum();
    (sum > 0).then_some(sum)
}

/// Computes the IEEE 802.1t long-mode path cost from bandwidth in kbps:
/// `100M -> 200_000`, `1G -> 20_000`, `10G -> 2_000`, `25G -> 800`,
/// `40G -> 500`, `100G -> 200`, `400G -> 50`.
fn ieee_802_1t_path_cost(bandwidth_kbps: u64) -> u32 {
    let cost = 20_000_000_000u64 / bandwidth_kbps.max(1);
    u32::try_from(cost.clamp(1, 200_000_000)).unwrap_or(200_000_000)
}

fn stp_port_info_cached<'a>(
    snapshot: &NetworkSnapshot,
    endpoint: &'a NodeInterface,
    use_long_costs: bool,
    cache: &mut StpPortCache<'a>,
) -> Option<StpPortInfo> {
    let key = (endpoint.node.as_str(), endpoint.interface.as_str());
    *cache
        .entry(key)
        .or_insert_with(|| compute_stp_port_info(snapshot, endpoint, use_long_costs))
}

fn compute_stp_port_info(
    snapshot: &NetworkSnapshot,
    endpoint: &NodeInterface,
    use_long_costs: bool,
) -> Option<(u32, u8, bool)> {
    let dev = snapshot.device(&endpoint.node)?;
    if matches!(dev.neutral.stp().map(|s| s.mode), Some(StpMode::Disabled)) {
        return None;
    }
    let iface = snapshot
        .interface(endpoint)
        .filter(|i| i.is_enabled() && is_switchport_l2(i))?;
    let default_cost = effective_bandwidth_kbps(snapshot, endpoint, iface).map_or_else(
        || {
            if use_long_costs {
                IEEE_802_1T_DEFAULT_1G_COST
            } else {
                DEFAULT_STP_PORT_COST
            }
        },
        ieee_802_1t_path_cost,
    );
    Some(
        iface
            .stp()
            .map_or((default_cost, DEFAULT_STP_PORT_PRIORITY, false), |s| {
                (
                    s.cost.unwrap_or(default_cost),
                    s.effective_port_priority(),
                    s.root_guard,
                )
            }),
    )
}

fn bridge_id(snapshot: &NetworkSnapshot, node: &str, vlan: u16) -> BridgeId {
    snapshot
        .device(node)
        .and_then(|dev| dev.neutral.stp())
        .map_or_else(
            || (DEFAULT_STP_BRIDGE_PRIORITY, node.to_string()),
            |stp| {
                let id_str = stp
                    .bridge_mac
                    .as_deref()
                    .map_or_else(|| node.to_string(), str::to_ascii_lowercase);
                (stp.effective_priority(vlan), id_str)
            },
        )
}

fn extract_mst_instance_id(snapshot: &NetworkSnapshot, node: &str, vlan: u16) -> Option<u16> {
    let ext = snapshot.device(node)?.vendor_ext.as_deref()?;
    let data = ext.data();
    for key in [
        format!("mst_instance:{vlan}"),
        format!("mst_vlan_instance:{vlan}"),
    ] {
        if let Some(val) = data.extra_attributes.get(&key)
            && let Ok(id) = val.trim().parse::<u16>()
        {
            return Some(id);
        }
    }
    for (hdr, lines) in &data.stanzas {
        if hdr.to_ascii_lowercase().contains("mst") {
            for line in lines {
                let toks: Vec<&str> = line.split_whitespace().collect();
                if toks.len() >= 4
                    && toks[0].eq_ignore_ascii_case("instance")
                    && toks[2].eq_ignore_ascii_case("vlan")
                    && let Ok(inst_id) = toks[1].parse::<u16>()
                    && vlan_list_contains(toks[3], vlan)
                {
                    return Some(inst_id);
                }
            }
        }
    }
    None
}

fn vlan_list_contains(spec: &str, target: u16) -> bool {
    for part in spec.split(',') {
        let p = part.trim();
        if let Some((lo, hi)) = p.split_once('-') {
            if let (Ok(a), Ok(b)) = (lo.trim().parse::<u16>(), hi.trim().parse::<u16>())
                && (a..=b).contains(&target)
            {
                return true;
            }
        } else if p.parse::<u16>().ok() == Some(target) {
            return true;
        }
    }
    false
}

/// A logical STP segment connecting two distinct [`LogicalBridge`] instances.
/// Dual-homed MLAG bundle legs targeting the same `(lb1, lb2, mlag_key)` collapse
/// into a single logical segment so STP never blocks one active-active leg.
struct LogicalSegment<'a> {
    lb1: LogicalBridge<'a>,
    lb2: LogicalBridge<'a>,
    /// Representative endpoint on `lb1` for tie-breaking & cost.
    rep_ep1: &'a NodeInterface,
    /// Representative endpoint on `lb2` for tie-breaking & cost.
    rep_ep2: &'a NodeInterface,
    cost1: u32,
    prio1: u8,
    rg1: bool,
    cost2: u32,
    prio2: u8,
    rg2: bool,
    /// Underlying physical/LAG legs oriented as `(ep_on_lb1, v_on_lb1, ep_on_lb2, v_on_lb2)`.
    legs: Vec<(&'a NodeInterface, u16, &'a NodeInterface, u16)>,
}

type MlagBundleKey<'a> = (
    LogicalBridge<'a>,
    LogicalBridge<'a>,
    Option<(usize, u32)>,
    Option<(usize, u32)>,
);

fn build_logical_segments<'a>(
    links: &[StpRawLink<'a>],
    mlag_ctx: &MlagStpContext<'a>,
    lookup_info: &impl Fn(&'a NodeInterface) -> (u32, u8, bool),
) -> (
    Vec<LogicalSegment<'a>>,
    Vec<(LogicalBridge<'a>, StpRawLink<'a>)>,
    BTreeSet<LogicalBridge<'a>>,
) {
    let mut mlag_bundles: BTreeMap<MlagBundleKey<'a>, Vec<StpRawLink<'a>>> = BTreeMap::new();
    let mut plain_links: Vec<StpRawLink<'a>> = Vec::new();
    let mut internal_links: Vec<(LogicalBridge<'a>, StpRawLink<'a>)> = Vec::new();
    let mut all_bridges: BTreeSet<LogicalBridge<'a>> = BTreeSet::new();

    for &link in links {
        let lb1 = mlag_ctx.logical_bridge(link.ep1.node.as_str(), link.v1);
        let lb2 = mlag_ctx.logical_bridge(link.ep2.node.as_str(), link.v2);
        all_bridges.insert(lb1);
        all_bridges.insert(lb2);
        if lb1 == lb2 {
            internal_links.push((lb1, link));
            continue;
        }
        let (lb_lo, lb_hi, oriented) = if lb1 <= lb2 {
            (lb1, lb2, link)
        } else {
            (
                lb2,
                lb1,
                StpRawLink {
                    ep1: link.ep2,
                    v1: link.v2,
                    ep2: link.ep1,
                    v2: link.v1,
                },
            )
        };
        let m1 = mlag_ctx
            .member_lag_of
            .get(&(oriented.ep1.node.as_str(), oriented.ep1.interface.as_str()))
            .copied();
        let m2 = mlag_ctx
            .member_lag_of
            .get(&(oriented.ep2.node.as_str(), oriented.ep2.interface.as_str()))
            .copied();
        if m1.is_some() || m2.is_some() {
            mlag_bundles
                .entry((lb_lo, lb_hi, m1, m2))
                .or_default()
                .push(oriented);
        } else {
            plain_links.push(oriented);
        }
    }

    let mut segments: Vec<LogicalSegment<'a>> =
        Vec::with_capacity(plain_links.len() + mlag_bundles.len());
    for link in plain_links {
        let lb1 = mlag_ctx.logical_bridge(link.ep1.node.as_str(), link.v1);
        let lb2 = mlag_ctx.logical_bridge(link.ep2.node.as_str(), link.v2);
        let ((c1, p1, rg1), (c2, p2, rg2)) = (lookup_info(link.ep1), lookup_info(link.ep2));
        segments.push(LogicalSegment {
            lb1,
            lb2,
            rep_ep1: link.ep1,
            rep_ep2: link.ep2,
            cost1: c1,
            prio1: p1,
            rg1,
            cost2: c2,
            prio2: p2,
            rg2,
            legs: vec![(link.ep1, link.v1, link.ep2, link.v2)],
        });
    }
    for ((lb1, lb2, _, _), bundle_legs) in mlag_bundles {
        let first = bundle_legs[0];
        let (mut c1, mut p1, mut rg1) = lookup_info(first.ep1);
        let (mut c2, mut p2, mut rg2) = lookup_info(first.ep2);
        let (mut rep_ep1, mut rep_ep2) = (first.ep1, first.ep2);
        let mut legs = Vec::with_capacity(bundle_legs.len());
        for leg in bundle_legs {
            let ((lc1, lp1, lrg1), (lc2, lp2, lrg2)) = (lookup_info(leg.ep1), lookup_info(leg.ep2));
            (c1, p1, rg1) = (c1.min(lc1), p1.min(lp1), rg1 | lrg1);
            (c2, p2, rg2) = (c2.min(lc2), p2.min(lp2), rg2 | lrg2);
            rep_ep1 = rep_ep1.min(leg.ep1);
            rep_ep2 = rep_ep2.min(leg.ep2);
            legs.push((leg.ep1, leg.v1, leg.ep2, leg.v2));
        }
        segments.push(LogicalSegment {
            lb1,
            lb2,
            rep_ep1,
            rep_ep2,
            cost1: c1,
            prio1: p1,
            rg1,
            cost2: c2,
            prio2: p2,
            rg2,
            legs,
        });
    }
    (segments, internal_links, all_bridges)
}

fn build_logical_components<'a>(
    all_bridges: &BTreeSet<LogicalBridge<'a>>,
    segments: &[LogicalSegment<'a>],
) -> Vec<Vec<LogicalBridge<'a>>> {
    let mut adj_comp: HashMap<LogicalBridge<'a>, Vec<LogicalBridge<'a>>> =
        HashMap::with_capacity(all_bridges.len());
    for seg in segments {
        adj_comp.entry(seg.lb1).or_default().push(seg.lb2);
        adj_comp.entry(seg.lb2).or_default().push(seg.lb1);
    }
    let mut visited: BTreeSet<LogicalBridge<'a>> = BTreeSet::new();
    let mut components = Vec::new();
    for &lb in all_bridges {
        if !visited.insert(lb) {
            continue;
        }
        let (mut comp, mut stack) = (Vec::new(), vec![lb]);
        while let Some(cur) = stack.pop() {
            comp.push(cur);
            if let Some(nbrs) = adj_comp.get(&cur) {
                stack.extend(nbrs.iter().copied().filter(|&n| visited.insert(n)));
            }
        }
        comp.sort_unstable();
        components.push(comp);
    }
    components
}

fn solve_stp_links<'a>(
    snapshot: &NetworkSnapshot,
    links: &[StpRawLink<'a>],
    port_cache: &StpPortCache<'a>,
    mlag_ctx: &MlagStpContext<'a>,
    out_vlans: &mut BTreeMap<u16, StpVlanTopology>,
) {
    let lookup_info = |ep: &'a NodeInterface| -> (u32, u8, bool) {
        port_cache
            .get(&(ep.node.as_str(), ep.interface.as_str()))
            .and_then(|o| *o)
            .unwrap_or((DEFAULT_STP_PORT_COST, DEFAULT_STP_PORT_PRIORITY, false))
    };

    let (segments, internal_links, all_bridges) =
        build_logical_segments(links, mlag_ctx, &lookup_info);
    let components = build_logical_components(&all_bridges, &segments);

    // Precompute BridgeId + root name for every logical bridge.
    let bridge_meta: HashMap<LogicalBridge<'a>, (BridgeId, &'a str)> = all_bridges
        .iter()
        .map(|&lb| (lb, mlag_ctx.bridge_id_and_root_name(snapshot, lb)))
        .collect();

    // Track per-VLAN global root (lowest BID across all components touching that VLAN).
    let mut vlan_global_root: BTreeMap<u16, (BridgeId, &'a str)> = BTreeMap::new();
    for (&lb, (bid, root_name)) in &bridge_meta {
        let vlan = match lb {
            LogicalBridge::Single(_, v) | LogicalBridge::Mlag(_, v) => v,
        };
        vlan_global_root
            .entry(vlan)
            .and_modify(|cur| {
                if bid < &cur.0 || (bid == &cur.0 && *root_name < cur.1) {
                    *cur = (bid.clone(), *root_name);
                }
            })
            .or_insert_with(|| (bid.clone(), *root_name));
    }

    for (vlan, (bid, root_name)) in vlan_global_root {
        out_vlans.entry(vlan).or_insert_with(|| StpVlanTopology {
            vlan,
            root_bridge: root_name.to_string(),
            root_bridge_priority: bid.0,
            ports: BTreeMap::new(),
            blocked_ports: BTreeSet::new(),
        });
    }

    let mut lb_root_cost: HashMap<LogicalBridge<'a>, u32> = HashMap::new();

    for component in components {
        let comp_index: HashMap<LogicalBridge<'a>, usize> = component
            .iter()
            .enumerate()
            .map(|(i, &lb)| (lb, i))
            .collect();
        let comp_segs: Vec<(&LogicalSegment<'a>, usize, usize)> = segments
            .iter()
            .filter_map(|seg| Some((seg, *comp_index.get(&seg.lb1)?, *comp_index.get(&seg.lb2)?)))
            .collect();
        solve_logical_component(
            &component,
            &comp_segs,
            &bridge_meta,
            &lookup_info,
            &mut lb_root_cost,
            out_vlans,
        );
    }

    // Internal MLAG peer-links are always Designated / forwarding.
    for (lb, link) in internal_links {
        let cost = lb_root_cost.get(&lb).copied().unwrap_or(0);
        let (pc1, p1, _) = lookup_info(link.ep1);
        let (pc2, p2, _) = lookup_info(link.ep2);
        for (local_ep, local_vlan, peer_ep, port_cost, port_priority) in [
            (link.ep1, link.v1, link.ep2, pc1, p1),
            (link.ep2, link.v2, link.ep1, pc2, p2),
        ] {
            if let Some(vt) = out_vlans.get_mut(&local_vlan) {
                vt.ports.insert(
                    local_ep.clone(),
                    StpPortState {
                        vlan: local_vlan,
                        node: local_ep.node.clone(),
                        interface: local_ep.interface.clone(),
                        role: StpPortRole::Designated,
                        path_cost: cost,
                        port_cost,
                        port_priority,
                        peer_node: Some(peer_ep.node.clone()),
                        peer_interface: Some(peer_ep.interface.clone()),
                    },
                );
            }
        }
    }
}

struct AdjEdge<'a> {
    seg_idx: usize,
    local_ep: &'a NodeInterface,
    remote_ep: &'a NodeInterface,
    remote_idx: usize,
    local_cost: u32,
    local_prio: u8,
    remote_prio: u8,
    local_root_guard: bool,
}

#[allow(clippy::too_many_lines)]
fn solve_logical_component<'a>(
    component: &[LogicalBridge<'a>],
    comp_segs: &[(&LogicalSegment<'a>, usize, usize)],
    bridge_meta: &HashMap<LogicalBridge<'a>, (BridgeId, &'a str)>,
    lookup_info: &impl Fn(&'a NodeInterface) -> (u32, u8, bool),
    lb_root_cost: &mut HashMap<LogicalBridge<'a>, u32>,
    out_vlans: &mut BTreeMap<u16, StpVlanTopology>,
) {
    let comp_len = component.len();
    let Some((root_idx, _)) = component.iter().enumerate().min_by(|(_, a), (_, b)| {
        let (ba, na) = &bridge_meta[*a];
        let (bb, nb) = &bridge_meta[*b];
        ba.cmp(bb).then_with(|| na.cmp(nb))
    }) else {
        return;
    };

    let comp_bids: Vec<(u16, &str)> = component
        .iter()
        .map(|lb| {
            let (bid, _) = &bridge_meta[lb];
            (bid.0, bid.1.as_str())
        })
        .collect();

    let mut adj: Vec<Vec<AdjEdge<'a>>> = (0..comp_len).map(|_| Vec::new()).collect();
    for (seg_idx, &(seg, i1, i2)) in comp_segs.iter().enumerate() {
        adj[i1].push(AdjEdge {
            seg_idx,
            local_ep: seg.rep_ep1,
            remote_ep: seg.rep_ep2,
            remote_idx: i2,
            local_cost: seg.cost1,
            local_prio: seg.prio1,
            remote_prio: seg.prio2,
            local_root_guard: seg.rg1,
        });
        adj[i2].push(AdjEdge {
            seg_idx,
            local_ep: seg.rep_ep2,
            remote_ep: seg.rep_ep1,
            remote_idx: i1,
            local_cost: seg.cost2,
            local_prio: seg.prio2,
            remote_prio: seg.prio1,
            local_root_guard: seg.rg2,
        });
    }

    let mut root_cost: Vec<Option<u32>> = vec![None; comp_len];
    let mut best_vec: Vec<Option<PathVectorRef<'_>>> = vec![None; comp_len];
    let mut root_seg: Vec<Option<usize>> = vec![None; comp_len];
    root_cost[root_idx] = Some(0);

    for _ in 0..comp_len {
        let mut changed = false;
        for sw_idx in (0..comp_len).filter(|&i| i != root_idx) {
            for edge in adj[sw_idx].iter().filter(|e| !e.local_root_guard) {
                let Some(nbr_cost) = root_cost[edge.remote_idx] else {
                    continue;
                };
                let candidate_cost = nbr_cost.saturating_add(edge.local_cost);
                if best_vec[sw_idx].is_some_and(|cur| candidate_cost > cur.0) {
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
                if best_vec[sw_idx].is_none_or(|cur| candidate_vec < cur) {
                    root_cost[sw_idx] = Some(candidate_cost);
                    best_vec[sw_idx] = Some(candidate_vec);
                    root_seg[sw_idx] = Some(edge.seg_idx);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    for (idx, &lb) in component.iter().enumerate() {
        if let Some(c) = root_cost[idx] {
            lb_root_cost.insert(lb, c);
        }
    }

    assign_segment_roles(
        comp_segs,
        &comp_bids,
        &root_cost,
        &root_seg,
        lookup_info,
        out_vlans,
    );
}

fn assign_segment_roles<'a>(
    comp_segs: &[(&LogicalSegment<'a>, usize, usize)],
    comp_bids: &[(u16, &str)],
    root_cost: &[Option<u32>],
    root_seg: &[Option<usize>],
    lookup_info: &impl Fn(&'a NodeInterface) -> (u32, u8, bool),
    out_vlans: &mut BTreeMap<u16, StpVlanTopology>,
) {
    for (seg_idx, &(seg, i1, i2)) in comp_segs.iter().enumerate() {
        let (c1, c2) = (
            root_cost[i1].unwrap_or(u32::MAX),
            root_cost[i2].unwrap_or(u32::MAX),
        );
        let bpdu = |cost, idx: usize, prio, ep: &'a NodeInterface| -> SegmentBpduRef<'_> {
            (
                cost,
                comp_bids[idx].0,
                comp_bids[idx].1,
                prio,
                ep.interface.as_str(),
            )
        };
        let non_designated = |idx: usize| {
            if root_seg[idx] == Some(seg_idx) {
                StpPortRole::Root
            } else {
                StpPortRole::Blocked
            }
        };
        let (role1, role2) =
            if bpdu(c1, i1, seg.prio1, seg.rep_ep1) < bpdu(c2, i2, seg.prio2, seg.rep_ep2) {
                (StpPortRole::Designated, non_designated(i2))
            } else {
                (non_designated(i1), StpPortRole::Designated)
            };

        for &(ep1, v1, ep2, v2) in &seg.legs {
            let (pc1, p1, _) = lookup_info(ep1);
            let (pc2, p2, _) = lookup_info(ep2);
            for (local_ep, local_vlan, peer_ep, role, path_cost, port_cost, port_priority) in [
                (ep1, v1, ep2, role1, c1, pc1, p1),
                (ep2, v2, ep1, role2, c2, pc2, p2),
            ] {
                if let Some(vt) = out_vlans.get_mut(&local_vlan) {
                    if role == StpPortRole::Blocked {
                        vt.blocked_ports.insert(local_ep.clone());
                    }
                    vt.ports.insert(
                        local_ep.clone(),
                        StpPortState {
                            vlan: local_vlan,
                            node: local_ep.node.clone(),
                            interface: local_ep.interface.clone(),
                            role,
                            path_cost,
                            port_cost,
                            port_priority,
                            peer_node: Some(peer_ep.node.clone()),
                            peer_interface: Some(peer_ep.interface.clone()),
                        },
                    );
                }
            }
        }
    }
}
