#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::collapsible_if,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::doc_lazy_continuation
)]
//! MPLS Multicast `1-to-N` Forwarding (`MLFIB`), `mLDP` (`RFC 6388` / `RFC 6512`
//! + `RFC 7431` `MoFRR`), `RSVP-TE P2MP` (`RFC 4875` CSPF sub-LSP trees), and
//! `SR-MPLS` / `SRv6` `Tree-SID` (`RFC 9524`) Replication Segments.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{DEFAULT_DYNAMIC_LABEL_START, PmsiTunnelSpec};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::mpls::cspf::{CspfRequest, TrafficEngineeringDb, solve_cspf};
use crate::multicast::mvpn::PmsiBinding;
use crate::multicast::rpf::find_l3_peer_on_iface;

/// MPLS multicast signaling protocol owning an [`MlfibEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MplsMulticastProtocol {
    /// Multipoint LDP P2MP (`RFC 6388`).
    MldpP2mp,
    /// Multipoint LDP MP2MP (`RFC 6388`).
    MldpMp2mp,
    /// RSVP-TE Point-to-Multipoint (`RFC 4875`).
    RsvpTeP2mp,
    /// Segment Routing Tree-SID (`RFC 9524`).
    SrTreeSid,
}

/// Per-branch MPLS label operation in an `MLFIB` replication entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MplsMulticastLabelAction {
    /// Swap incoming label to downstream-allocated outgoing label.
    Swap(u32),
    /// Pop label (Penultimate Hop Popping or egress disposition).
    Pop,
    /// Push label (headend / ingress replication).
    Push(u32),
}

/// Single outgoing replication branch of a `1-to-N` `MLFIB` entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MplsReplicationBranch {
    /// Outgoing interface name on this LSR.
    pub out_iface: String,
    /// Downstream next-hop LSR node name.
    pub next_hop_node: String,
    /// MPLS label operation (`Swap`, `Pop`, or `Push`).
    pub label_action: MplsMulticastLabelAction,
    /// Optional FRR / TI-LFA backup outgoing interface for link/node protection.
    pub backup_iface: Option<String>,
}

/// `1-to-N` MPLS Multicast Label Forwarding Information Base (`MLFIB`) entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MlfibEntry {
    /// LSR device name.
    pub node: String,
    /// Incoming MPLS label (`0` for headend push entries).
    pub in_label: u32,
    /// Control-plane protocol that installed this entry.
    pub protocol: MplsMulticastProtocol,
    /// FEC / tree identifier (e.g. `mldp:pe1:CUST_A`, `rsvp-p2mp:pe1:P2MP_1`, `tree-sid:100`).
    pub fec_key: String,
    /// Outgoing replication branches (`1-to-N`).
    pub branches: Vec<MplsReplicationBranch>,
    /// Optional `RFC 7431` `MoFRR` secondary upstream accept interface.
    pub mofrr_backup_in_iface: Option<String>,
}

/// Resolved `mLDP` (`RFC 6388` / `RFC 6512`) P2MP tree summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MldpTree {
    /// Root PE node name.
    pub root_node: String,
    /// Opaque FEC identifier (e.g. `CUST_A`).
    pub opaque_id: String,
    /// Joined leaf PE node names.
    pub leaves: Vec<String>,
    /// Whether `RFC 7431` `MoFRR` dual-plane protection is active.
    pub mofrr_enabled: bool,
    /// Whether `RFC 6512` recursive BGP opaque FEC resolution is enabled.
    pub recursive_fec: bool,
    /// Total merged `MLFIB` transit/root entries built for this tree.
    pub mlfib_entry_count: usize,
}

/// Resolved `RSVP-TE P2MP` (`RFC 4875`) CSPF tree summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RsvpP2mpResolvedTree {
    /// Headend router name.
    pub headend: String,
    /// Tunnel name.
    pub name: String,
    /// Numeric tunnel ID.
    pub tunnel_id: u16,
    /// Successfully routed leaf node names.
    pub leaves: Vec<String>,
    /// Total merged `MLFIB` branch nodes across the core.
    pub merged_branch_nodes: usize,
    /// Leaves that failed CSPF (`(leaf_ip, reason)`).
    pub cspf_failures: Vec<(String, String)>,
}

/// Converged MPLS Multicast dataplane (`MLFIB`, `mLDP`, `RSVP-TE P2MP`, `Tree-SID`).
#[derive(Debug, Clone, Default)]
pub struct MplsMulticastDataplane {
    /// Per-LSR `MLFIB` tables keyed by device name.
    pub mlfibs: BTreeMap<String, Vec<MlfibEntry>>,
    /// Resolved `mLDP` P2MP trees.
    pub mldp_trees: Vec<MldpTree>,
    /// Resolved `RSVP-TE P2MP` CSPF trees.
    pub rsvp_p2mp_trees: Vec<RsvpP2mpResolvedTree>,
    /// Count of installed `SR-MPLS` / `SRv6` `Tree-SID` replication segments.
    pub tree_sid_count: usize,
}

impl MplsMulticastDataplane {
    /// Returns total `1-to-N` replication branches across all LSRs.
    #[must_use]
    pub fn total_branches(&self) -> usize {
        self.mlfibs
            .values()
            .flat_map(|v| v.iter())
            .map(|e| e.branches.len())
            .sum()
    }

    /// Returns `true` if no MPLS multicast state exists.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.mlfibs.is_empty()
            && self.mldp_trees.is_empty()
            && self.rsvp_p2mp_trees.is_empty()
            && self.tree_sid_count == 0
    }
}

/// Finds shortest-path hop list `[(node, out_iface, next_node)]` from `src` to `dst`
/// over the L3 topology (BFS hop-count for mLDP RPF path building).
fn bfs_l3_path(
    topology: &SynthesizedTopology,
    src: &str,
    dst: &str,
    avoid_edge: Option<(&str, &str)>,
) -> Option<Vec<(String, String, String)>> {
    if src == dst {
        return Some(Vec::new());
    }
    let mut adj: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for edge in topology.layer3.edges() {
        let n1 = &edge.node1.node;
        let i1 = &edge.node1.interface;
        let n2 = &edge.node2.node;
        let i2 = &edge.node2.interface;
        if let Some((a, b)) = avoid_edge {
            if (n1 == a && n2 == b) || (n1 == b && n2 == a) {
                continue;
            }
        }
        adj.entry(n1.clone())
            .or_default()
            .push((i1.clone(), n2.clone()));
        adj.entry(n2.clone())
            .or_default()
            .push((i2.clone(), n1.clone()));
    }
    let mut queue = std::collections::VecDeque::new();
    let mut prev: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    visited.insert(src.to_string());
    queue.push_back(src.to_string());

    while let Some(cur) = queue.pop_front() {
        if cur == dst {
            let mut hops = Vec::new();
            let mut walker = dst.to_string();
            while let Some((p_node, p_iface)) = prev.get(&walker) {
                hops.push((p_node.clone(), p_iface.clone(), walker.clone()));
                walker = p_node.clone();
            }
            hops.reverse();
            return Some(hops);
        }
        if let Some(nbrs) = adj.get(&cur) {
            for (iface, next) in nbrs {
                if visited.insert(next.clone()) {
                    prev.insert(next.clone(), (cur.clone(), iface.clone()));
                    queue.push_back(next.clone());
                }
            }
        }
    }
    None
}

/// Computes `MLFIB` tables for `mLDP`, `RSVP-TE P2MP` (CSPF), and `SR Tree-SID`.
#[must_use]
pub fn compute_mpls_multicast(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    pmsi_bindings: &[PmsiBinding],
) -> MplsMulticastDataplane {
    let mut out = MplsMulticastDataplane::default();
    let mut next_label = DEFAULT_DYNAMIC_LABEL_START + 2_000;

    // Map IP -> node name for RSVP-TE leaf / Tree-SID next-hop resolution.
    let mut ip_to_node: BTreeMap<IpAddr, String> = BTreeMap::new();
    let mut ip4_to_node: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        for iface in dev_cfg.model.interfaces.values() {
            for p4 in &iface.ipv4_addresses {
                ip_to_node.insert(IpAddr::V4(p4.addr()), dev_name.clone());
                ip4_to_node.insert(p4.addr(), dev_name.clone());
            }
            for p6 in &iface.ipv6_addresses {
                ip_to_node.insert(IpAddr::V6(p6.addr()), dev_name.clone());
            }
        }
    }

    // 1. mLDP P2MP trees from MVPN PMSI bindings (RFC 6388 / RFC 6512 / RFC 7431 MoFRR).
    for binding in pmsi_bindings {
        let PmsiTunnelSpec::MldpP2mp { recursive_fec, .. } = binding.tunnel else {
            continue;
        };
        let fec_key = format!("mldp:{}:{}", binding.ingress_pe, binding.vrf);
        let mofrr_enabled = snapshot
            .devices()
            .get(&binding.ingress_pe)
            .and_then(|d| d.model.multicast.as_deref())
            .and_then(|m| m.mpls.as_ref())
            .is_some_and(|mp| mp.mldp_mofrr);

        // Merge all root -> leaf paths into per-node (in_label, branches) so shared core links never duplicate!
        let mut node_in_label: BTreeMap<String, u32> = BTreeMap::new();
        let mut node_branches: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
        let mut node_mofrr_backup: BTreeMap<String, String> = BTreeMap::new();

        for leaf in &binding.leaf_pes {
            let Some(hops) = bfs_l3_path(topology, &binding.ingress_pe, leaf, None) else {
                continue;
            };
            for (u, out_if, v) in &hops {
                node_branches
                    .entry(u.clone())
                    .or_default()
                    .insert((out_if.clone(), v.clone()));
                node_in_label.entry(v.clone()).or_insert_with(|| {
                    let l = next_label;
                    next_label += 1;
                    l
                });
            }
            // MoFRR: check if an alternate disjoint upstream path exists into `leaf`.
            if mofrr_enabled {
                if let Some((last_u, _, last_v)) = hops.last() {
                    if let Some(alt_hops) =
                        bfs_l3_path(topology, &binding.ingress_pe, leaf, Some((last_u, last_v)))
                    {
                        if let Some((alt_u, alt_if, _)) = alt_hops.last() {
                            if let Some((_, remote_in)) =
                                find_l3_peer_on_iface(alt_u, alt_if, topology)
                                    .into_iter()
                                    .find(|(n, _)| n == leaf)
                            {
                                node_mofrr_backup.insert(leaf.clone(), remote_in);
                            }
                        }
                    }
                }
            }
        }

        let mut tree_entries = 0usize;
        for (lsr, br_set) in &node_branches {
            let in_lbl = if lsr == &binding.ingress_pe {
                0
            } else {
                *node_in_label.get(lsr).unwrap_or(&0)
            };
            let mut branches = Vec::new();
            for (out_if, next_node) in br_set {
                let out_lbl = node_in_label.get(next_node).copied().unwrap_or(0);
                let action = if in_lbl == 0 {
                    MplsMulticastLabelAction::Push(out_lbl)
                } else if binding.leaf_pes.contains(next_node)
                    && !node_branches.contains_key(next_node)
                {
                    MplsMulticastLabelAction::Pop
                } else {
                    MplsMulticastLabelAction::Swap(out_lbl)
                };
                branches.push(MplsReplicationBranch {
                    out_iface: out_if.clone(),
                    next_hop_node: next_node.clone(),
                    label_action: action,
                    backup_iface: None,
                });
            }
            out.mlfibs.entry(lsr.clone()).or_default().push(MlfibEntry {
                node: lsr.clone(),
                in_label: in_lbl,
                protocol: MplsMulticastProtocol::MldpP2mp,
                fec_key: fec_key.clone(),
                branches,
                mofrr_backup_in_iface: node_mofrr_backup.get(lsr).cloned(),
            });
            tree_entries += 1;
        }

        out.mldp_trees.push(MldpTree {
            root_node: binding.ingress_pe.clone(),
            opaque_id: binding.vrf.clone(),
            leaves: binding.leaf_pes.clone(),
            mofrr_enabled,
            recursive_fec,
            mlfib_entry_count: tree_entries,
        });
    }

    // 2. RSVP-TE P2MP CSPF sub-LSP trees (RFC 4875).
    let has_rsvp_p2mp = snapshot.devices().values().any(|d| {
        d.model
            .multicast
            .as_deref()
            .and_then(|m| m.mpls.as_ref())
            .is_some_and(|mp| !mp.rsvp_p2mp_tunnels.is_empty())
    });
    if has_rsvp_p2mp {
        let ted = TrafficEngineeringDb::from_snapshot(snapshot, topology, &[]);
        for (dev_name, dev_cfg) in snapshot.devices() {
            let Some(mpls_mcast) = dev_cfg
                .model
                .multicast
                .as_deref()
                .and_then(|m| m.mpls.as_ref())
            else {
                continue;
            };
            for tun in &mpls_mcast.rsvp_p2mp_tunnels {
                let fec_key = format!("rsvp-p2mp:{dev_name}:{}", tun.name);
                let mut node_branches: BTreeMap<String, BTreeSet<(String, String)>> =
                    BTreeMap::new();
                let mut node_in_label: BTreeMap<String, u32> = BTreeMap::new();
                let mut routed_leaves = Vec::new();
                let mut cspf_failures = Vec::new();

                for leaf_ip in &tun.leaves {
                    let Some(leaf_node) = ip4_to_node.get(leaf_ip) else {
                        cspf_failures.push((leaf_ip.to_string(), "unknown leaf IP".to_string()));
                        continue;
                    };
                    let req = CspfRequest {
                        source: dev_name.clone(),
                        destination: leaf_node.clone(),
                        metric_type: tun.metric_type,
                        bandwidth_kbps: tun.bandwidth_kbps.unwrap_or(0),
                        max_metric: None,
                        setup_priority: 7,
                        require_rsvp: false,
                        affinity_include_any: BTreeSet::new(),
                        affinity_include_all: BTreeSet::new(),
                        affinity_exclude_any: BTreeSet::new(),
                        exclude_nodes: BTreeSet::new(),
                        exclude_links: BTreeSet::new(),
                        exclude_srlgs: BTreeSet::new(),
                        explicit_hops: Vec::new(),
                    };
                    match solve_cspf(&ted, &req) {
                        Ok(path) => {
                            routed_leaves.push(leaf_node.clone());
                            for hop in &path.hops {
                                node_branches
                                    .entry(hop.from.clone())
                                    .or_default()
                                    .insert((hop.from_iface.clone(), hop.to.clone()));
                                node_in_label.entry(hop.to.clone()).or_insert_with(|| {
                                    let l = next_label;
                                    next_label += 1;
                                    l
                                });
                            }
                        }
                        Err(reason) => {
                            cspf_failures.push((leaf_ip.to_string(), format!("{reason:?}")));
                        }
                    }
                }

                let merged_branch_nodes = node_branches.len();
                for (lsr, br_set) in &node_branches {
                    let in_lbl = if lsr == dev_name {
                        0
                    } else {
                        *node_in_label.get(lsr).unwrap_or(&0)
                    };
                    let branches = br_set
                        .iter()
                        .map(|(out_if, next_node)| {
                            let out_lbl = node_in_label.get(next_node).copied().unwrap_or(0);
                            let action = if in_lbl == 0 {
                                MplsMulticastLabelAction::Push(out_lbl)
                            } else {
                                MplsMulticastLabelAction::Swap(out_lbl)
                            };
                            MplsReplicationBranch {
                                out_iface: out_if.clone(),
                                next_hop_node: next_node.clone(),
                                label_action: action,
                                backup_iface: None,
                            }
                        })
                        .collect();
                    out.mlfibs.entry(lsr.clone()).or_default().push(MlfibEntry {
                        node: lsr.clone(),
                        in_label: in_lbl,
                        protocol: MplsMulticastProtocol::RsvpTeP2mp,
                        fec_key: fec_key.clone(),
                        branches,
                        mofrr_backup_in_iface: None,
                    });
                }

                out.rsvp_p2mp_trees.push(RsvpP2mpResolvedTree {
                    headend: dev_name.clone(),
                    name: tun.name.clone(),
                    tunnel_id: tun.tunnel_id,
                    leaves: routed_leaves,
                    merged_branch_nodes,
                    cspf_failures,
                });
            }
        }
    }

    // 3. SR-MPLS / SRv6 Tree-SID (RFC 9524) Replication Segments.
    for dev_cfg in snapshot.devices().values() {
        let Some(mpls_mcast) = dev_cfg
            .model
            .multicast
            .as_deref()
            .and_then(|m| m.mpls.as_ref())
        else {
            continue;
        };
        for policy in &mpls_mcast.sr_p2mp_policies {
            let fec_key = format!("tree-sid:{}", policy.tree_id);
            for (node_name, seg) in &policy.replication_segments {
                let in_lbl = seg.incoming_label.unwrap_or(0);
                let branches: Vec<MplsReplicationBranch> = seg
                    .downstream_branches
                    .iter()
                    .map(|b| {
                        let next_node = ip_to_node
                            .get(&b.next_hop)
                            .cloned()
                            .unwrap_or_else(|| b.next_hop.to_string());
                        let action = match b.out_label {
                            Some(lbl) if in_lbl == 0 => MplsMulticastLabelAction::Push(lbl),
                            Some(lbl) => MplsMulticastLabelAction::Swap(lbl),
                            None => MplsMulticastLabelAction::Pop,
                        };
                        MplsReplicationBranch {
                            out_iface: b.out_iface.clone().unwrap_or_else(|| "auto".to_string()),
                            next_hop_node: next_node,
                            label_action: action,
                            backup_iface: None,
                        }
                    })
                    .collect();
                out.mlfibs
                    .entry(node_name.clone())
                    .or_default()
                    .push(MlfibEntry {
                        node: node_name.clone(),
                        in_label: in_lbl,
                        protocol: MplsMulticastProtocol::SrTreeSid,
                        fec_key: fec_key.clone(),
                        branches,
                        mofrr_backup_in_iface: None,
                    });
                out.tree_sid_count += 1;
            }
        }
    }

    out
}
