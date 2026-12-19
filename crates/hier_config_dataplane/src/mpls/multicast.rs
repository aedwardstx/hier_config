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
//! + `RFC 7431` `MoFRR`), `RSVP-TE P2MP` (`RFC 4875` CSPF sub-LSP trees + FRR), and
//! `SR-MPLS` / `SRv6` `Tree-SID` (`RFC 9524`) Replication Segments.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{DEFAULT_DYNAMIC_LABEL_START, PmsiTunnelSpec, TeMetricType};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};
use serde::{Deserialize, Serialize};

use crate::mpls::cspf::{CspfRequest, TrafficEngineeringDb, solve_cspf};
use crate::multicast::mvpn::PmsiBinding;
use crate::multicast::rpf::{find_l3_peer_on_iface, find_local_iface_to_neighbor};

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
    /// Optional FRR / TI-LFA / MoFRR backup outgoing interface for link/node protection.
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

/// Computes IGP-metric shortest-path hop list `[(node, out_iface, next_node)]` from `src` to `dst`
/// via `TrafficEngineeringDb` / `solve_cspf` (`TeMetricType::Igp`), falling back to L3 BFS if needed.
fn igp_shortest_path(
    ted: &TrafficEngineeringDb,
    topology: &SynthesizedTopology,
    src: &str,
    dst: &str,
    avoid_link: Option<(&str, &str)>,
) -> Option<Vec<(String, String, String)>> {
    if src == dst {
        return Some(Vec::new());
    }
    let mut exclude_links = BTreeSet::new();
    if let Some((from_n, from_if)) = avoid_link {
        exclude_links.insert((from_n.to_string(), from_if.to_string()));
    }
    let req = CspfRequest {
        source: src.to_string(),
        destination: dst.to_string(),
        metric_type: TeMetricType::Igp,
        bandwidth_kbps: 0,
        max_metric: None,
        setup_priority: 7,
        require_rsvp: false,
        affinity_include_any: BTreeSet::new(),
        affinity_include_all: BTreeSet::new(),
        affinity_exclude_any: BTreeSet::new(),
        exclude_nodes: BTreeSet::new(),
        exclude_links,
        exclude_srlgs: BTreeSet::new(),
        explicit_hops: Vec::new(),
    };
    if let Ok(path) = solve_cspf(ted, &req) {
        return Some(
            path.hops
                .into_iter()
                .map(|h| (h.from, h.from_iface, h.to))
                .collect(),
        );
    }
    bfs_l3_path(topology, src, dst, avoid_link)
}

fn bfs_l3_path(
    topology: &SynthesizedTopology,
    src: &str,
    dst: &str,
    avoid_link: Option<(&str, &str)>,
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
        if avoid_link.is_none_or(|(fn1, fi1)| !(n1 == fn1 && i1 == fi1)) {
            adj.entry(n1.clone())
                .or_default()
                .push((i1.clone(), n2.clone()));
        }
        if avoid_link.is_none_or(|(fn1, fi1)| !(n2 == fn1 && i2 == fi1)) {
            adj.entry(n2.clone())
                .or_default()
                .push((i2.clone(), n1.clone()));
        }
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

fn decode_affinity_bitmask(mask: u32, ted: &TrafficEngineeringDb) -> BTreeSet<String> {
    if mask == 0 {
        return BTreeSet::new();
    }
    // Match either "bit<N>" / "<N>" or hex strings present in TED links.
    let mut known: BTreeSet<String> = BTreeSet::new();
    for links in ted.links_by_node.values() {
        for l in links {
            for a in &l.affinities {
                known.insert(a.clone());
            }
        }
    }
    let mut out = BTreeSet::new();
    for bit in 0..32u32 {
        if (mask & (1u32 << bit)) != 0 {
            let b_name = format!("bit{bit}");
            let n_name = bit.to_string();
            if known.contains(&n_name) {
                out.insert(n_name);
            } else {
                out.insert(b_name);
            }
        }
    }
    out
}

fn compute_frr_backup_iface(
    ted: &TrafficEngineeringDb,
    lsr: &str,
    primary_iface: &str,
    next_node: &str,
) -> Option<String> {
    let mut exclude_links = BTreeSet::new();
    exclude_links.insert((lsr.to_string(), primary_iface.to_string()));
    let req = CspfRequest {
        source: lsr.to_string(),
        destination: next_node.to_string(),
        metric_type: TeMetricType::Igp,
        bandwidth_kbps: 0,
        max_metric: None,
        setup_priority: 7,
        require_rsvp: false,
        affinity_include_any: BTreeSet::new(),
        affinity_include_all: BTreeSet::new(),
        affinity_exclude_any: BTreeSet::new(),
        exclude_nodes: BTreeSet::new(),
        exclude_links,
        exclude_srlgs: BTreeSet::new(),
        explicit_hops: Vec::new(),
    };
    solve_cspf(ted, &req)
        .ok()
        .and_then(|p| p.hops.into_iter().next().map(|h| h.from_iface))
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
    let ted = TrafficEngineeringDb::from_snapshot(snapshot, topology, &[]);

    // Map IP -> node name for RSVP-TE leaf / Tree-SID next-hop resolution.
    let mut ip_to_node: BTreeMap<IpAddr, String> = BTreeMap::new();
    let mut ip4_to_node: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        for iface in dev_cfg.neutral.interfaces.values() {
            for p4 in iface.ipv4_addresses() {
                ip_to_node.insert(IpAddr::V4(p4.addr()), dev_name.clone());
                ip4_to_node.insert(p4.addr(), dev_name.clone());
            }
            for p6 in iface.ipv6_addresses() {
                ip_to_node.insert(IpAddr::V6(p6.addr()), dev_name.clone());
            }
        }
    }

    // 1. mLDP P2MP trees from MVPN PMSI bindings (RFC 6388 / RFC 6512 / RFC 7431 MoFRR).
    for binding in pmsi_bindings {
        let PmsiTunnelSpec::MldpP2mp {
            in_band_signaling,
            recursive_fec,
        } = binding.tunnel
        else {
            continue;
        };
        let fec_key = if binding.is_selective {
            format!(
                "mldp:{}:{}:spmsi:{}:{}",
                binding.ingress_pe,
                binding.vrf,
                binding.source.map_or_else(|| "*".into(), |s| s.to_string()),
                binding.group.map_or_else(|| "*".into(), |g| g.to_string())
            )
        } else {
            format!("mldp:{}:{}", binding.ingress_pe, binding.vrf)
        };
        let mofrr_enabled = snapshot
            .devices()
            .get(&binding.ingress_pe)
            .and_then(|d| d.neutral.multicast())
            .and_then(|m| m.mpls.as_ref())
            .is_some_and(|mp| mp.mldp_mofrr);
        let protocol = if in_band_signaling {
            MplsMulticastProtocol::MldpMp2mp
        } else {
            MplsMulticastProtocol::MldpP2mp
        };

        // Merge all root -> leaf paths into per-node (in_label, branches) so shared core links never duplicate!
        let mut node_in_label: BTreeMap<String, u32> = BTreeMap::new();
        let mut node_branches: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
        let mut node_mofrr_backup: BTreeMap<String, String> = BTreeMap::new();
        let mut branch_backup_if: BTreeMap<(String, String), String> = BTreeMap::new();

        for leaf in &binding.leaf_pes {
            let Some(hops) = igp_shortest_path(&ted, topology, &binding.ingress_pe, leaf, None)
            else {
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
            // RFC 7431 MoFRR: build live-live disjoint backup upstream stream!
            if mofrr_enabled {
                if let Some((last_u, last_if, _)) = hops.last() {
                    if let Some(alt_hops) = igp_shortest_path(
                        &ted,
                        topology,
                        &binding.ingress_pe,
                        leaf,
                        Some((last_u, last_if)),
                    ) {
                        for (au, aif, av) in &alt_hops {
                            node_branches
                                .entry(au.clone())
                                .or_default()
                                .insert((aif.clone(), av.clone()));
                            node_in_label.entry(av.clone()).or_insert_with(|| {
                                let l = next_label;
                                next_label += 1;
                                l
                            });
                        }
                        if let Some((first_u, first_if, _)) = hops.first() {
                            if let Some((alt_first_u, alt_first_if, _)) = alt_hops.first() {
                                if first_u == alt_first_u && first_if != alt_first_if {
                                    branch_backup_if.insert(
                                        (first_u.clone(), first_if.clone()),
                                        alt_first_if.clone(),
                                    );
                                }
                            }
                        }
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
                    backup_iface: branch_backup_if
                        .get(&(lsr.clone(), out_if.clone()))
                        .cloned(),
                });
            }
            out.mlfibs.entry(lsr.clone()).or_default().push(MlfibEntry {
                node: lsr.clone(),
                in_label: in_lbl,
                protocol,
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

    // 2. RSVP-TE P2MP CSPF sub-LSP trees (RFC 4875) — both explicit tunnels and MVPN Type-4 templates.
    let mut handled_rsvp_templates: BTreeSet<(String, String)> = BTreeSet::new();
    for (dev_name, dev_cfg) in snapshot.devices() {
        if let Some(mpls_mcast) = dev_cfg.neutral.multicast().and_then(|m| m.mpls.as_ref()) {
            for tun in &mpls_mcast.rsvp_p2mp_tunnels {
                handled_rsvp_templates.insert((dev_name.clone(), tun.name.clone()));
                build_rsvp_p2mp_tree(
                    dev_name,
                    &tun.name,
                    tun.tunnel_id,
                    &tun.leaves,
                    tun.metric_type,
                    tun.affinity_include,
                    tun.affinity_exclude,
                    tun.bandwidth_kbps,
                    tun.fast_reroute_link_node,
                    pmsi_bindings,
                    &ip4_to_node,
                    &ted,
                    &mut next_label,
                    &mut out,
                );
            }
        }
    }
    // Also materialize template-driven RSVP-TE P2MP bindings referenced by MVPN without an explicit tunnel stanza!
    for (idx, binding) in pmsi_bindings.iter().enumerate() {
        if let PmsiTunnelSpec::RsvpTeP2mp { template_name } = &binding.tunnel {
            if handled_rsvp_templates.insert((binding.ingress_pe.clone(), template_name.clone())) {
                build_rsvp_p2mp_tree(
                    &binding.ingress_pe,
                    template_name,
                    (100 + idx) as u16,
                    &[],
                    TeMetricType::Te,
                    0,
                    0,
                    None,
                    true,
                    pmsi_bindings,
                    &ip4_to_node,
                    &ted,
                    &mut next_label,
                    &mut out,
                );
            }
        }
    }

    // 3. SR-MPLS / SRv6 Tree-SID (RFC 9524) Replication Segments + auto-computed Tree-SID policies.
    let mut handled_tree_ids: BTreeSet<u32> = BTreeSet::new();
    for dev_cfg in snapshot.devices().values() {
        let Some(mpls_mcast) = dev_cfg.neutral.multicast().and_then(|m| m.mpls.as_ref()) else {
            continue;
        };
        for policy in &mpls_mcast.sr_p2mp_policies {
            handled_tree_ids.insert(policy.tree_id);
            let fec_key = format!("tree-sid:{}", policy.tree_id);
            if !policy.replication_segments.is_empty() {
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
                            let resolved_if = b.out_iface.clone().unwrap_or_else(|| {
                                find_local_iface_to_neighbor(node_name, &next_node, topology)
                                    .unwrap_or_else(|| "auto".to_string())
                            });
                            let action = match b.out_label {
                                Some(lbl) if in_lbl == 0 => MplsMulticastLabelAction::Push(lbl),
                                Some(lbl) => MplsMulticastLabelAction::Swap(lbl),
                                None => MplsMulticastLabelAction::Pop,
                            };
                            MplsReplicationBranch {
                                out_iface: resolved_if,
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
            } else if let Some(root_node) = ip_to_node.get(&policy.root) {
                let leaf_nodes: Vec<String> = policy
                    .leaves
                    .iter()
                    .filter_map(|ip| ip_to_node.get(ip).cloned())
                    .collect();
                synthesize_auto_tree_sid(
                    root_node,
                    &leaf_nodes,
                    &fec_key,
                    &ted,
                    topology,
                    &mut next_label,
                    &mut out,
                );
            }
        }
    }
    for binding in pmsi_bindings {
        if let PmsiTunnelSpec::SrTreeSid { tree_id } = binding.tunnel {
            if handled_tree_ids.insert(tree_id) {
                let fec_key = format!("tree-sid:{tree_id}");
                synthesize_auto_tree_sid(
                    &binding.ingress_pe,
                    &binding.leaf_pes,
                    &fec_key,
                    &ted,
                    topology,
                    &mut next_label,
                    &mut out,
                );
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn build_rsvp_p2mp_tree(
    headend: &str,
    tun_name: &str,
    tunnel_id: u16,
    explicit_leaves: &[Ipv4Addr],
    metric_type: TeMetricType,
    affinity_include: u32,
    affinity_exclude: u32,
    bandwidth_kbps: Option<u64>,
    fast_reroute: bool,
    pmsi_bindings: &[PmsiBinding],
    ip4_to_node: &BTreeMap<Ipv4Addr, String>,
    ted: &TrafficEngineeringDb,
    next_label: &mut u32,
    out: &mut MplsMulticastDataplane,
) {
    let fec_key = format!("rsvp-p2mp:{headend}:{tun_name}");
    let mut node_branches: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    let mut node_in_label: BTreeMap<String, u32> = BTreeMap::new();
    let mut routed_leaves = Vec::new();
    let mut cspf_failures = Vec::new();

    let inc_all = decode_affinity_bitmask(affinity_include, ted);
    let exc_any = decode_affinity_bitmask(affinity_exclude, ted);

    let mut target_leaf_nodes: Vec<(String, Option<String>)> = explicit_leaves
        .iter()
        .map(|ip| (ip.to_string(), ip4_to_node.get(ip).cloned()))
        .collect();
    if target_leaf_nodes.is_empty() {
        for b in pmsi_bindings {
            if b.ingress_pe == headend {
                if let PmsiTunnelSpec::RsvpTeP2mp { template_name } = &b.tunnel {
                    if template_name == tun_name {
                        for lp in &b.leaf_pes {
                            if !target_leaf_nodes
                                .iter()
                                .any(|(_, n)| n.as_ref() == Some(lp))
                            {
                                target_leaf_nodes.push((lp.clone(), Some(lp.clone())));
                            }
                        }
                    }
                }
            }
        }
    }

    let leaf_name_set: BTreeSet<String> = target_leaf_nodes
        .iter()
        .filter_map(|(_, n)| n.clone())
        .collect();

    for (leaf_label, leaf_node_opt) in target_leaf_nodes {
        let Some(leaf_node) = leaf_node_opt else {
            cspf_failures.push((leaf_label, "unknown leaf IP".to_string()));
            continue;
        };
        let req = CspfRequest {
            source: headend.to_string(),
            destination: leaf_node.clone(),
            metric_type,
            bandwidth_kbps: bandwidth_kbps.unwrap_or(0),
            max_metric: None,
            setup_priority: 7,
            require_rsvp: false,
            affinity_include_any: BTreeSet::new(),
            affinity_include_all: inc_all.clone(),
            affinity_exclude_any: exc_any.clone(),
            exclude_nodes: BTreeSet::new(),
            exclude_links: BTreeSet::new(),
            exclude_srlgs: BTreeSet::new(),
            explicit_hops: Vec::new(),
        };
        match solve_cspf(ted, &req) {
            Ok(path) => {
                routed_leaves.push(leaf_node);
                for hop in &path.hops {
                    node_branches
                        .entry(hop.from.clone())
                        .or_default()
                        .insert((hop.from_iface.clone(), hop.to.clone()));
                    node_in_label.entry(hop.to.clone()).or_insert_with(|| {
                        let l = *next_label;
                        *next_label += 1;
                        l
                    });
                }
            }
            Err(reason) => {
                cspf_failures.push((leaf_label, format!("{reason:?}")));
            }
        }
    }

    let merged_branch_nodes = node_branches.len();
    for (lsr, br_set) in &node_branches {
        let in_lbl = if lsr == headend {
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
                } else if leaf_name_set.contains(next_node)
                    && !node_branches.contains_key(next_node)
                {
                    MplsMulticastLabelAction::Pop
                } else {
                    MplsMulticastLabelAction::Swap(out_lbl)
                };
                let backup_iface = if fast_reroute {
                    compute_frr_backup_iface(ted, lsr, out_if, next_node)
                } else {
                    None
                };
                MplsReplicationBranch {
                    out_iface: out_if.clone(),
                    next_hop_node: next_node.clone(),
                    label_action: action,
                    backup_iface,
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
        headend: headend.to_string(),
        name: tun_name.to_string(),
        tunnel_id,
        leaves: routed_leaves,
        merged_branch_nodes,
        cspf_failures,
    });
}

fn synthesize_auto_tree_sid(
    root_node: &str,
    leaves: &[String],
    fec_key: &str,
    ted: &TrafficEngineeringDb,
    topology: &SynthesizedTopology,
    next_label: &mut u32,
    out: &mut MplsMulticastDataplane,
) {
    let mut node_branches: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    let mut node_in_label: BTreeMap<String, u32> = BTreeMap::new();
    let leaf_set: BTreeSet<String> = leaves.iter().cloned().collect();

    for leaf in leaves {
        let Some(hops) = igp_shortest_path(ted, topology, root_node, leaf, None) else {
            continue;
        };
        for (u, out_if, v) in hops {
            node_branches
                .entry(u)
                .or_default()
                .insert((out_if, v.clone()));
            node_in_label.entry(v).or_insert_with(|| {
                let l = *next_label;
                *next_label += 1;
                l
            });
        }
    }
    for (lsr, br_set) in &node_branches {
        let in_lbl = if lsr == root_node {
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
                } else if leaf_set.contains(next_node) && !node_branches.contains_key(next_node) {
                    MplsMulticastLabelAction::Pop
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
            protocol: MplsMulticastProtocol::SrTreeSid,
            fec_key: fec_key.to_string(),
            branches,
            mofrr_backup_in_iface: None,
        });
        out.tree_sid_count += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Dataplane;
    use hier_config_ir::{
        BgpProcess, Ipv4Prefix, MvpnSignalingMode, MvpnVrfConfig, NeutralConfig,
        NeutralDeviceConfig, NeutralInterface, NeutralVrf, RsvpP2mpTunnel,
    };

    fn p4(a: u8, b: u8, c: u8, d: u8, plen: u8) -> Ipv4Prefix {
        Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), plen).expect("valid")
    }

    fn iface(name: &str, ip: Ipv4Prefix) -> NeutralInterface {
        let mut i = NeutralInterface::new(name);
        i.l3_mut().ipv4_addresses.push(ip);
        i
    }

    #[test]
    fn mofrr_dual_plane_and_rsvp_p2mp_frr_backup_branches_are_installed() {
        // Diamond topology: pe1 --- p1 --- pe2
        //                    \---- p2 ----/
        let make_node = |name: &str, lo: u8| {
            let mut n = NeutralConfig::new();
            n.system.hostname = Some(name.into());
            n.routing.bgp_processes.push(BgpProcess::new(65001));
            n.interfaces
                .insert("Loopback0".into(), iface("Loopback0", p4(10, 0, 0, lo, 32)));
            n.multicast_mut().mpls_mut().mldp_enabled = true;
            n.multicast_mut().mpls_mut().mldp_mofrr = true;
            n
        };

        let mut pe1 = make_node("pe1", 1);
        pe1.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 11, 1, 30)));
        pe1.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 1, 12, 1, 30)));
        pe1.vrfs.insert(
            "V1".into(),
            NeutralVrf {
                name: "V1".into(),
                description: None,
                route_distinguisher: Some("65001:1".into()),
                import_route_targets: ["65001:1".into()].into_iter().collect(),
                export_route_targets: ["65001:1".into()].into_iter().collect(),
                max_ecmp_paths: None,
                leak_policy: None,
                ipv4_routing: None,
                ipv6_routing: None,
            },
        );
        pe1.multicast_mut().vrf_mut("V1").mvpn = Some(MvpnVrfConfig {
            mode: MvpnSignalingMode::BgpNgMvpnRfc6514,
            default_mdt_or_ipmsi: Some(PmsiTunnelSpec::MldpP2mp {
                in_band_signaling: false,
                recursive_fec: false,
            }),
            ..MvpnVrfConfig::default()
        });
        pe1.multicast_mut()
            .mpls_mut()
            .rsvp_p2mp_tunnels
            .push(RsvpP2mpTunnel {
                name: "DIAMOND_P2MP".into(),
                tunnel_id: 7,
                source: None,
                leaves: vec![Ipv4Addr::new(10, 0, 0, 2)],
                metric_type: TeMetricType::Igp,
                affinity_include: 0,
                affinity_exclude: 0,
                bandwidth_kbps: None,
                fast_reroute_link_node: true,
            });

        let mut p1 = make_node("p1", 11);
        p1.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 11, 2, 30)));
        p1.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 1, 21, 1, 30)));

        let mut p2 = make_node("p2", 12);
        p2.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 12, 2, 30)));
        p2.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 1, 22, 1, 30)));

        let mut pe2 = make_node("pe2", 2);
        pe2.interfaces
            .insert("Ethernet1".into(), iface("Ethernet1", p4(10, 1, 21, 2, 30)));
        pe2.interfaces
            .insert("Ethernet2".into(), iface("Ethernet2", p4(10, 1, 22, 2, 30)));
        pe2.vrfs.insert(
            "V1".into(),
            NeutralVrf {
                name: "V1".into(),
                description: None,
                route_distinguisher: Some("65001:2".into()),
                import_route_targets: ["65001:1".into()].into_iter().collect(),
                export_route_targets: ["65001:1".into()].into_iter().collect(),
                max_ecmp_paths: None,
                leak_policy: None,
                ipv4_routing: None,
                ipv6_routing: None,
            },
        );
        pe2.multicast_mut().vrf_mut("V1").mvpn = Some(MvpnVrfConfig::default());

        let mut snap = NetworkSnapshot::new();
        snap.insert_devices([
            ("pe1".into(), NeutralDeviceConfig::from_model(pe1)),
            ("p1".into(), NeutralDeviceConfig::from_model(p1)),
            ("p2".into(), NeutralDeviceConfig::from_model(p2)),
            ("pe2".into(), NeutralDeviceConfig::from_model(pe2)),
        ]);
        let dp = Dataplane::from_snapshot(&snap);
        let mm = &dp.multicast().mpls_multicast;

        // MoFRR installs live-live branches across BOTH p1 and p2!
        assert!(mm.mlfibs.contains_key("p1"));
        assert!(mm.mlfibs.contains_key("p2"));

        // RSVP-TE P2MP FRR populates `backup_iface` on headend pe1!
        let rsvp_head = mm
            .mlfibs
            .get("pe1")
            .unwrap()
            .iter()
            .find(|e| e.protocol == MplsMulticastProtocol::RsvpTeP2mp)
            .expect("rsvp headend entry");
        assert!(rsvp_head.branches[0].backup_iface.is_some());
    }
}
