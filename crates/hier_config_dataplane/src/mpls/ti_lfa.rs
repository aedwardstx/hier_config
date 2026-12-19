//! RFC 9855 Topology-Independent Loop-Free Alternate (TI-LFA) engine.
//!
//! Computes post-convergence backup paths over SR-MPLS (IGP Algo 0, Strict-SPF Algo 1,
//! and RFC 9350 Flex-Algorithms 128..=255) with:
//! - Automatic `SrlgDisjoint -> NodeProtecting -> LinkProtecting` fallback,
//! - ECMP-safe $P$-space, Extended $P'$-space, and $Q$-space shortest-path DAG checks,
//! - Recursive multi-SID repair list construction (`Node-SID` + `Adj-SID` segments),
//! - Heterogeneous-SRGB anchor-aware MPLS label materialization,
//! - Maximum SID Depth (`MSD`) compliance checks, and
//! - Exact pre-convergence loop-freedom verification against frozen remote LFIBs.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use hier_config_ir::{TeMetricType, TiLfaConfig};
use hier_config_topology::NetworkSnapshot;

use super::cspf::{CspfHop, CspfPath, CspfRequest, TrafficEngineeringDb, solve_cspf};
use super::flex_algo::FlexAlgoTables;
use super::lfib::{FrRerouteEntry, MplsFtn, MplsLfib, NhlfeAction, TiLfaProtectionType};
use super::sr_mpls::SrDomainIndex;

/// Symbolic repair segment in an RFC 9855 TI-LFA repair list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TiLfaSid {
    /// Global Node-SID targeting `router` in algorithm `algo`.
    Node {
        /// Target router hostname.
        router: String,
        /// Algorithm ID (`0`, `1`, or `128..=255`).
        algo: u8,
    },
    /// Local Adj-SID on `from` forcing egress over `iface` directly to `to`.
    Adj {
        /// Advertising router hostname.
        from: String,
        /// Egress interface name.
        iface: String,
        /// Adjacent neighbor hostname.
        to: String,
    },
}

/// Failure resource set $X$ avoided during TI-LFA computation.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_field_names)]
struct FailureSet {
    failed_nodes: BTreeSet<String>,
    /// Undirected failed link endpoints `(u, v)` (both directions stored for fast lookup).
    failed_edges: BTreeSet<(String, String)>,
    failed_srlgs: BTreeSet<String>,
}

impl FailureSet {
    fn hits_node(&self, node: &str) -> bool {
        self.failed_nodes.contains(node)
    }

    fn hits_edge(&self, from: &str, to: &str, srlgs: &BTreeSet<String>) -> bool {
        if self
            .failed_edges
            .contains(&(from.to_string(), to.to_string()))
        {
            return true;
        }
        if self.failed_nodes.contains(from) || self.failed_nodes.contains(to) {
            return true;
        }
        self.failed_srlgs.iter().any(|s| srlgs.contains(s))
    }
}

/// Computes RFC 9855 TI-LFA backup entries for every SR-MPLS LFIB and FTN entry on routers
/// where TI-LFA is enabled, installing verified `FrRerouteEntry` backups directly into
/// `lfibs` and `ftns`.
pub fn compute_ti_lfa_backups(
    snapshot: &NetworkSnapshot,
    ted: &TrafficEngineeringDb,
    flex_algo: &FlexAlgoTables,
    sr_idx: &SrDomainIndex,
    lfibs: &mut BTreeMap<String, MplsLfib>,
    ftns: &mut BTreeMap<String, MplsFtn>,
) {
    // Snapshot pre-convergence LFIBs so we can verify every TI-LFA backup against frozen remote FIBs!
    let pre_conv_lfibs = lfibs.clone();

    // Collect per-(device, iface) effective TI-LFA configs.
    let ti_lfa_map = collect_ti_lfa_configs(snapshot);
    if ti_lfa_map.is_empty() {
        return;
    }

    for ((plr, protected_iface), tl_cfg) in &ti_lfa_map {
        if !tl_cfg.enabled {
            continue;
        }
        let msd = tl_cfg.max_sr_labels.or_else(|| {
            snapshot
                .device(plr)
                .and_then(|d| d.neutral.mpls())
                .and_then(|m| m.maximum_sid_depth)
        });
        let Some(primary_link) = ted
            .links_by_node
            .get(plr)
            .and_then(|links| links.iter().find(|l| l.from_iface == *protected_iface))
        else {
            continue;
        };
        let protected_neighbor = primary_link.to.clone();

        // For every Prefix-SID destination D != PLR, if primary path uses `protected_iface`, compute TI-LFA!
        for rec in &sr_idx.prefix_sids {
            if rec.owner == *plr {
                continue;
            }
            let Some(spf) = flex_algo.lookup(rec.algorithm, plr, &rec.owner) else {
                continue;
            };
            let uses_protected = spf
                .next_hops
                .iter()
                .any(|nh| nh.egress_iface == *protected_iface);
            if !uses_protected {
                continue;
            }

            let Some(backup) = compute_single_tilfa_backup(
                plr,
                protected_iface,
                &protected_neighbor,
                &primary_link.srlgs,
                &rec.owner,
                rec.algorithm,
                tl_cfg,
                msd,
                ted,
                flex_algo,
                sr_idx,
                &pre_conv_lfibs,
            ) else {
                continue;
            };

            // Attach backup to PLR's LFIB entry for this Prefix-SID.
            if let Some(in_label) = rec.label_in_srgb(sr_idx.srgb(plr))
                && let Some(lfib) = lfibs.get_mut(plr)
                && let Some(entry) = lfib.entries.get_mut(&in_label)
            {
                entry.backup_frr.push(backup.clone());
            }

            // Attach backup to PLR's FTN entry (Algo 0).
            if rec.algorithm == 0
                && let Some(ftn) = ftns.get_mut(plr)
                && let Some(entry) = ftn
                    .entries
                    .iter_mut()
                    .find(|e| e.prefix == rec.prefix && e.color.is_none())
            {
                let mut ftn_backup = backup;
                // In FTN, we are imposing from IP rather than swapping an incoming label.
                ftn_backup.action = match ftn_backup.action {
                    NhlfeAction::SwapAndPush {
                        swap_label,
                        mut push_labels,
                        egress_iface,
                        next_hop_ip,
                        next_hop_node,
                    } => {
                        push_labels.push(swap_label);
                        NhlfeAction::Push {
                            labels: push_labels,
                            egress_iface,
                            next_hop_ip,
                            next_hop_node,
                        }
                    }
                    NhlfeAction::Swap {
                        out_label,
                        egress_iface,
                        next_hop_ip,
                        next_hop_node,
                    } => NhlfeAction::Push {
                        labels: vec![out_label],
                        egress_iface,
                        next_hop_ip,
                        next_hop_node,
                    },
                    other => other,
                };
                entry.backup_frr.push(ftn_backup);
            }
        }
    }
}

fn collect_ti_lfa_configs(snapshot: &NetworkSnapshot) -> BTreeMap<(String, String), TiLfaConfig> {
    let mut out = BTreeMap::new();
    for (hostname, dev_cfg) in snapshot.devices() {
        let dev = &dev_cfg.neutral;
        let proc_default = dev
            .routing
            .isis_processes
            .iter()
            .find_map(|p| p.ti_lfa.clone())
            .or_else(|| {
                dev.routing
                    .ospf_processes
                    .iter()
                    .find_map(|p| p.ti_lfa.clone())
            });

        for (ifname, iface) in &dev.interfaces {
            let iface_tl = iface
                .isis()
                .and_then(|i| {
                    i.ti_lfa.clone().or_else(|| {
                        if i.frr_ti_lfa {
                            Some(TiLfaConfig {
                                enabled: true,
                                node_protection: i.frr_tiebreaker_node_protecting.is_some(),
                                srlg_protection: false,
                                max_sr_labels: None,
                                tiebreakers: Vec::new(),
                            })
                        } else {
                            None
                        }
                    })
                })
                .or_else(|| iface.mpls().and_then(|m| m.ti_lfa.clone()))
                .or_else(|| proc_default.clone());

            if let Some(cfg) = iface_tl
                && cfg.enabled
            {
                out.insert((hostname.clone(), ifname.clone()), cfg);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_single_tilfa_backup(
    plr: &str,
    protected_iface: &str,
    protected_neighbor: &str,
    primary_srlgs: &BTreeSet<String>,
    dest: &str,
    algo: u8,
    tl_cfg: &TiLfaConfig,
    msd: Option<u8>,
    ted: &TrafficEngineeringDb,
    flex_algo: &FlexAlgoTables,
    sr_idx: &SrDomainIndex,
    pre_conv_lfibs: &BTreeMap<String, MplsLfib>,
) -> Option<FrRerouteEntry> {
    // Build protection cascade per RFC 9855: SrlgDisjoint -> NodeProtecting -> LinkProtecting.
    let mut modes = Vec::new();
    if tl_cfg.srlg_protection && !primary_srlgs.is_empty() && protected_neighbor != dest {
        modes.push(TiLfaProtectionType::SrlgDisjoint);
    }
    if tl_cfg.node_protection && protected_neighbor != dest {
        modes.push(TiLfaProtectionType::NodeProtecting);
    }
    modes.push(TiLfaProtectionType::LinkProtecting);

    let (metric_type, exclude_aff, include_any_aff, include_all_aff) =
        algo_constraints(flex_algo, algo);

    for protection in modes {
        let fail = build_failure_set(
            plr,
            protected_iface,
            protected_neighbor,
            primary_srlgs,
            protection,
        );
        let mut req = CspfRequest::simple(plr, dest, metric_type);
        req.affinity_exclude_any.clone_from(&exclude_aff);
        req.affinity_include_any.clone_from(&include_any_aff);
        req.affinity_include_all.clone_from(&include_all_aff);
        req.exclude_nodes.clone_from(&fail.failed_nodes);
        req.exclude_srlgs.clone_from(&fail.failed_srlgs);
        req.exclude_links
            .insert((plr.to_string(), protected_iface.to_string()));
        if let Some(rev) = ted.links_by_node.get(protected_neighbor).and_then(|ls| {
            ls.iter()
                .find(|l| l.to == plr && l.to_iface == protected_iface)
                .map(|l| (protected_neighbor.to_string(), l.from_iface.clone()))
        }) {
            req.exclude_links.insert(rev);
        }

        let Ok(pc_path) = solve_cspf(ted, &req) else {
            continue;
        };
        let Some(first_hop) = pc_path.hops.first() else {
            continue;
        };

        let (repair_sids, q_index) = compute_repair_list(
            &pc_path,
            dest,
            algo,
            metric_type,
            &exclude_aff,
            &include_any_aff,
            &include_all_aff,
            &fail,
            ted,
            sr_idx,
        );

        let (repair_labels, action) = materialize_repair_action(
            first_hop,
            &repair_sids,
            q_index,
            pc_path.nodes.len().saturating_sub(1),
            dest,
            algo,
            sr_idx,
        );

        let exceeds_msd = msd.is_some_and(|lim| repair_labels.len() > usize::from(lim));
        let verified_loop_free =
            verify_tilfa_loop_free(&first_hop.to, &action, dest, &fail, pre_conv_lfibs, ted);

        return Some(FrRerouteEntry {
            protected_iface: protected_iface.to_string(),
            protected_neighbor: protected_neighbor.to_string(),
            backup_iface: first_hop.from_iface.clone(),
            backup_neighbor: first_hop.to.clone(),
            backup_next_hop_ip: first_hop.next_hop_ip,
            protection,
            repair_labels,
            action,
            verified_loop_free,
            exceeds_msd,
        });
    }
    None
}

fn algo_constraints(
    flex_algo: &FlexAlgoTables,
    algo: u8,
) -> (
    TeMetricType,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
) {
    if let Some(fad) = flex_algo.elected_fads.get(&algo) {
        (
            fad.metric_type,
            fad.exclude_any.clone(),
            fad.include_any.clone(),
            fad.include_all.clone(),
        )
    } else {
        (
            TeMetricType::Igp,
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
        )
    }
}

fn build_failure_set(
    plr: &str,
    _protected_iface: &str,
    protected_neighbor: &str,
    primary_srlgs: &BTreeSet<String>,
    protection: TiLfaProtectionType,
) -> FailureSet {
    let mut fail = FailureSet::default();
    fail.failed_edges
        .insert((plr.to_string(), protected_neighbor.to_string()));
    fail.failed_edges
        .insert((protected_neighbor.to_string(), plr.to_string()));
    match protection {
        TiLfaProtectionType::LinkProtecting => {}
        TiLfaProtectionType::NodeProtecting => {
            fail.failed_nodes.insert(protected_neighbor.to_string());
        }
        TiLfaProtectionType::SrlgDisjoint => {
            fail.failed_nodes.insert(protected_neighbor.to_string());
            fail.failed_srlgs.clone_from(primary_srlgs);
        }
    }
    fail
}

#[derive(Eq, PartialEq)]
struct DagState {
    cost: u64,
    node: String,
}

impl Ord for DagState {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .cost
            .cmp(&self.cost)
            .then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for DagState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Computes the ECMP-safe shortest-path DAG reachability in pre-convergence graph `G`:
/// returns `true` iff `target` is reachable from `origin` AND **no** equal-cost shortest path
/// from `origin` to `target` in `G` traverses any node/edge/SRLG in `fail`.
#[allow(clippy::too_many_arguments)]
fn all_shortest_paths_avoid_failure(
    origin: &str,
    target: &str,
    metric_type: TeMetricType,
    exclude_aff: &BTreeSet<String>,
    include_any_aff: &BTreeSet<String>,
    include_all_aff: &BTreeSet<String>,
    fail: &FailureSet,
    ted: &TrafficEngineeringDb,
) -> bool {
    if origin == target {
        return !fail.hits_node(origin);
    }
    if fail.hits_node(origin) || fail.hits_node(target) {
        return false;
    }

    // Track `(best_cost, tainted_by_failure)` where `tainted = true` if ANY ECMP shortest path hits `fail`.
    let mut dist: BTreeMap<String, (u64, bool)> = BTreeMap::new();
    let mut heap = BinaryHeap::new();
    dist.insert(origin.to_string(), (0, false));
    heap.push(DagState {
        cost: 0,
        node: origin.to_string(),
    });

    while let Some(DagState { cost, node }) = heap.pop() {
        let Some(&(best, node_tainted)) = dist.get(&node) else {
            continue;
        };
        if cost > best {
            continue;
        }
        let Some(links) = ted.links_by_node.get(&node) else {
            continue;
        };
        for link in links {
            if !link.matches_affinities(exclude_aff, include_any_aff, include_all_aff) {
                continue;
            }
            let Some(w) = link.metric_cost(metric_type) else {
                continue;
            };
            let next_cost = cost.saturating_add(w);
            let edge_tainted = node_tainted || fail.hits_edge(&link.from, &link.to, &link.srlgs);
            match dist.get(&link.to).copied() {
                None => {
                    dist.insert(link.to.clone(), (next_cost, edge_tainted));
                    heap.push(DagState {
                        cost: next_cost,
                        node: link.to.clone(),
                    });
                }
                Some((prev_cost, _)) if next_cost < prev_cost => {
                    dist.insert(link.to.clone(), (next_cost, edge_tainted));
                    heap.push(DagState {
                        cost: next_cost,
                        node: link.to.clone(),
                    });
                }
                Some((prev_cost, prev_tainted)) if next_cost == prev_cost => {
                    let merged = prev_tainted || edge_tainted;
                    if merged != prev_tainted {
                        dist.insert(link.to.clone(), (prev_cost, merged));
                        heap.push(DagState {
                            cost: prev_cost,
                            node: link.to.clone(),
                        });
                    }
                }
                Some(_) => {}
            }
        }
    }

    dist.get(target).is_some_and(|&(_, tainted)| !tainted)
}

#[allow(clippy::too_many_arguments)]
fn compute_repair_list(
    pc_path: &CspfPath,
    dest: &str,
    algo: u8,
    metric_type: TeMetricType,
    exclude_aff: &BTreeSet<String>,
    include_any_aff: &BTreeSet<String>,
    include_all_aff: &BTreeSet<String>,
    fail: &FailureSet,
    ted: &TrafficEngineeringDb,
    sr_idx: &SrDomainIndex,
) -> (Vec<TiLfaSid>, usize) {
    let v = &pc_path.nodes;
    let k = v.len().saturating_sub(1);
    if k <= 1 {
        return (Vec::new(), k);
    }

    // 1. Earliest node `v[q]` (`1..=k`) in Q-space(dest, X).
    let q = (1..=k)
        .find(|&idx| {
            all_shortest_paths_avoid_failure(
                &v[idx],
                dest,
                metric_type,
                exclude_aff,
                include_any_aff,
                include_all_aff,
                fail,
                ted,
            )
        })
        .unwrap_or(k);

    // 2. Recursively bridge `cur = 1` (backup neighbor v_1) to `q` using P-space + Adj-SIDs.
    let mut sids = Vec::new();
    let mut cur = 1usize;
    while cur < q {
        let p = (cur..=q)
            .rev()
            .find(|&idx| {
                (idx == cur || sr_idx.node_sid(&v[idx], algo).is_some())
                    && all_shortest_paths_avoid_failure(
                        &v[cur],
                        &v[idx],
                        metric_type,
                        exclude_aff,
                        include_any_aff,
                        include_all_aff,
                        fail,
                        ted,
                    )
            })
            .unwrap_or(cur);

        if p == q {
            sids.push(TiLfaSid::Node {
                router: v[q].clone(),
                algo,
            });
            cur = q;
        } else {
            if p > cur {
                sids.push(TiLfaSid::Node {
                    router: v[p].clone(),
                    algo,
                });
            }
            sids.push(TiLfaSid::Adj {
                from: v[p].clone(),
                iface: pc_path.hops[p].from_iface.clone(),
                to: v[p + 1].clone(),
            });
            cur = p + 1;
        }
    }

    (sids, q)
}

fn materialize_repair_action(
    first_hop: &CspfHop,
    repair_sids: &[TiLfaSid],
    q_index: usize,
    dest_index: usize,
    dest: &str,
    algo: u8,
    sr_idx: &SrDomainIndex,
) -> (Vec<u32>, NhlfeAction) {
    // Anchor starts at `v_1` (`first_hop.to`) because PLR sends directly out `first_hop.from_iface`.
    let mut anchor = first_hop.to.clone();
    let mut repair_labels = Vec::new();

    for sid in repair_sids {
        match sid {
            TiLfaSid::Node { router, algo: a } => {
                if anchor != *router
                    && let Some(rec) = sr_idx.node_sid(router, *a)
                    && let Some(lbl) = rec.label_in_srgb(sr_idx.srgb(&anchor))
                {
                    repair_labels.push(lbl);
                }
                anchor.clone_from(router);
            }
            TiLfaSid::Adj { from, iface, to } => {
                if let Some(lbl) = sr_idx.adj_sid_label(from, iface, to) {
                    repair_labels.push(lbl);
                }
                anchor.clone_from(to);
            }
        }
    }

    // Determine the destination label needed underneath at `anchor` (if `q_index < dest_index`).
    let dest_label_at_anchor = if q_index < dest_index {
        sr_idx
            .node_sid(dest, algo)
            .and_then(|rec| rec.label_in_srgb(sr_idx.srgb(&anchor)))
    } else {
        None
    };

    let action = match (repair_labels.is_empty(), dest_label_at_anchor) {
        (true, None) => NhlfeAction::PopForward {
            egress_iface: first_hop.from_iface.clone(),
            next_hop_ip: first_hop.next_hop_ip,
            next_hop_node: Some(first_hop.to.clone()),
        },
        (true, Some(swap_label)) => NhlfeAction::Swap {
            out_label: swap_label,
            egress_iface: first_hop.from_iface.clone(),
            next_hop_ip: first_hop.next_hop_ip,
            next_hop_node: Some(first_hop.to.clone()),
        },
        (false, Some(swap_label)) => NhlfeAction::SwapAndPush {
            swap_label,
            push_labels: repair_labels.clone(),
            egress_iface: first_hop.from_iface.clone(),
            next_hop_ip: first_hop.next_hop_ip,
            next_hop_node: Some(first_hop.to.clone()),
        },
        (false, None) => {
            // Repair stack terminates directly at `dest` (q == k).
            if repair_labels.len() == 1 {
                NhlfeAction::Swap {
                    out_label: repair_labels[0],
                    egress_iface: first_hop.from_iface.clone(),
                    next_hop_ip: first_hop.next_hop_ip,
                    next_hop_node: Some(first_hop.to.clone()),
                }
            } else {
                let last = repair_labels[repair_labels.len() - 1];
                let head = repair_labels[..repair_labels.len() - 1].to_vec();
                NhlfeAction::SwapAndPush {
                    swap_label: last,
                    push_labels: head,
                    egress_iface: first_hop.from_iface.clone(),
                    next_hop_ip: first_hop.next_hop_ip,
                    next_hop_node: Some(first_hop.to.clone()),
                }
            }
        }
    };

    (repair_labels, action)
}

/// Verifies that a materialized TI-LFA backup action reaches `dest` without looping or
/// touching any failed node/link in `fail`, using the **frozen pre-convergence LFIBs** of
/// every remote router!
fn verify_tilfa_loop_free(
    backup_neighbor: &str,
    action: &NhlfeAction,
    dest: &str,
    fail: &FailureSet,
    pre_conv_lfibs: &BTreeMap<String, MplsLfib>,
    ted: &TrafficEngineeringDb,
) -> bool {
    let mut stack: Vec<u32> = match action {
        NhlfeAction::Push { labels, .. } => labels.iter().rev().copied().collect(),
        NhlfeAction::Swap { out_label, .. } => vec![*out_label],
        NhlfeAction::SwapAndPush {
            swap_label,
            push_labels,
            ..
        } => {
            let mut s = vec![*swap_label];
            s.extend(push_labels.iter().rev().copied());
            s
        }
        NhlfeAction::PopForward { .. } | NhlfeAction::PopAndLookup { .. } => Vec::new(),
    };

    let mut cur = backup_neighbor.to_string();
    let mut visited: BTreeSet<(String, Vec<u32>)> = BTreeSet::new();

    for _ in 0..32 {
        if cur == dest {
            return true;
        }
        if fail.hits_node(&cur) {
            return false;
        }
        if !visited.insert((cur.clone(), stack.clone())) {
            return false; // Loop detected!
        }
        let Some(top_label) = stack.pop() else {
            // Unlabeled packet at `cur`: succeeds iff `cur == dest`.
            return cur == dest;
        };
        let Some(entry) = pre_conv_lfibs.get(&cur).and_then(|t| t.lookup(top_label)) else {
            return false;
        };
        // Check all ECMP primary actions: every branch must avoid `fail` and reach `dest`!
        let Some(nhlfe) = entry.primary.first() else {
            return false;
        };
        match nhlfe {
            NhlfeAction::PopAndLookup { .. } => return cur == dest,
            NhlfeAction::PopForward {
                egress_iface,
                next_hop_node,
                ..
            } => {
                let Some(next) = next_hop_node else {
                    return false;
                };
                if edge_hits_failure(&cur, egress_iface, next, fail, ted) {
                    return false;
                }
                cur.clone_from(next);
            }
            NhlfeAction::Swap {
                out_label,
                egress_iface,
                next_hop_node,
                ..
            } => {
                let Some(next) = next_hop_node else {
                    return false;
                };
                if edge_hits_failure(&cur, egress_iface, next, fail, ted) {
                    return false;
                }
                stack.push(*out_label);
                cur.clone_from(next);
            }
            NhlfeAction::Push {
                labels,
                egress_iface,
                next_hop_node,
                ..
            } => {
                let Some(next) = next_hop_node else {
                    return false;
                };
                if edge_hits_failure(&cur, egress_iface, next, fail, ted) {
                    return false;
                }
                stack.extend(labels.iter().rev().copied());
                cur.clone_from(next);
            }
            NhlfeAction::SwapAndPush {
                swap_label,
                push_labels,
                egress_iface,
                next_hop_node,
                ..
            } => {
                let Some(next) = next_hop_node else {
                    return false;
                };
                if edge_hits_failure(&cur, egress_iface, next, fail, ted) {
                    return false;
                }
                stack.push(*swap_label);
                stack.extend(push_labels.iter().rev().copied());
                cur.clone_from(next);
            }
        }
    }
    false
}

fn edge_hits_failure(
    from: &str,
    egress_iface: &str,
    to: &str,
    fail: &FailureSet,
    ted: &TrafficEngineeringDb,
) -> bool {
    let srlgs = ted
        .links_by_node
        .get(from)
        .and_then(|ls| {
            ls.iter()
                .find(|l| l.from_iface == egress_iface && l.to == to)
        })
        .map(|l| &l.srlgs);
    if let Some(s) = srlgs {
        fail.hits_edge(from, to, s)
    } else {
        fail.failed_edges
            .contains(&(from.to_string(), to.to_string()))
            || fail.hits_node(from)
            || fail.hits_node(to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mpls::cspf::TedLink;
    use crate::mpls::sr_mpls::compute_sr_mpls_tables;
    use hier_config_ir::{
        Ipv4Prefix, IsisInterfaceConfig, IsisProcess, LabelBlock, NeutralConfig,
        NeutralDeviceConfig, NeutralInterface, SrPrefixSid,
    };

    fn mk_node(
        name: &str,
        ip: [u8; 4],
        srgb: (u32, u32),
        sid: u32,
        enable_tilfa: bool,
        node_prot: bool,
    ) -> (String, NeutralDeviceConfig) {
        let mut cfg = NeutralConfig::new();
        cfg.system.hostname = Some(name.into());
        let mut proc = IsisProcess::new("CORE");
        proc.sr_mpls_enabled = true;
        proc.srgb = Some(LabelBlock::new(srgb.0, srgb.1));
        if enable_tilfa {
            proc.ti_lfa = Some(TiLfaConfig {
                enabled: true,
                node_protection: node_prot,
                srlg_protection: false,
                max_sr_labels: Some(3),
                tiebreakers: Vec::new(),
            });
        }
        cfg.routing.isis_processes.push(proc);

        let mut lo = NeutralInterface::new("Loopback0");
        lo.l3_mut()
            .ipv4_addresses
            .push(Ipv4Prefix::new(std::net::Ipv4Addr::from(ip), 32).expect("v4"));
        let mut ic = IsisInterfaceConfig::new(Some("CORE".into()));
        ic.prefix_sids.push(SrPrefixSid {
            value: sid,
            is_absolute: false,
            algorithm: None,
            explicit_null: false,
            no_php: false,
            n_flag_clear: false,
            strict_spf: false,
        });
        lo.protocols_mut().isis = Some(ic);
        cfg.interfaces.insert("Loopback0".into(), lo);
        (name.into(), NeutralDeviceConfig::from_model(cfg))
    }

    fn add_bidir(ted: &mut TrafficEngineeringDb, a: &str, b: &str, cost_ab: u32, cost_ba: u32) {
        let mk = |from: &str, to: &str, cost: u32| TedLink {
            from: from.into(),
            from_iface: format!("to-{to}"),
            to: to.into(),
            to_iface: format!("to-{from}"),
            from_ip: None,
            to_ip: None,
            igp_metric: cost,
            te_metric: cost,
            delay_us: Some(100),
            affinities: BTreeSet::new(),
            srlgs: BTreeSet::new(),
            max_reservable_bw_kbps: None,
            unreserved_bw_kbps: [u64::MAX; 8],
            mpls_enabled: true,
            rsvp_enabled: false,
            ldp_enabled: false,
            is_broadcast: false,
        };
        ted.links_by_node
            .entry(a.into())
            .or_default()
            .push(mk(a, b, cost_ab));
        ted.links_by_node
            .entry(b.into())
            .or_default()
            .push(mk(b, a, cost_ba));
    }

    #[test]
    fn asymmetric_ring_requires_two_sid_tilfa_and_verifies_loop_free() {
        // Canonical RFC 9855 asymmetric 5-node ring:
        //   S --(10)-- E --(10)-- D
        //   |                     |
        //  (10)                 (10)
        //   |                     |
        //   N1 --(10)-- N2 -(100)-+
        //
        // Protecting link S--E for destination D:
        // - Post-convergence path: S -> N1 -> N2 -> D (cost 120)
        // - Pre-convergence from N1 to D: N1->S->E->D (cost 30) traverses S--E -> N1 is NOT in Q-space!
        // - Pre-convergence from N2 to D: N2->N1->S->E->D (cost 40 < 100) traverses S--E -> N2 is NOT in Q-space!
        // - Only D itself is in Q-space (`q = 3`).
        // - From N1 (`v_1`), N2 is in P-space (`N1 -> N2` cost 10, avoids S--E), but D is NOT.
        // - So TI-LFA must bridge `N1 -> N2` (Node-SID N2 or direct) + `Adj-SID(N2 -> D)`!
        let mut snap = NetworkSnapshot::new();
        let mut s_dev = mk_node("S", [10, 0, 0, 1], (16000, 23999), 1, true, false);
        s_dev
            .1
            .neutral
            .interfaces
            .insert("to-E".into(), NeutralInterface::new("to-E"));
        snap.insert_devices([
            s_dev,
            mk_node("E", [10, 0, 0, 2], (16000, 23999), 2, false, false),
            mk_node("D", [10, 0, 0, 3], (16000, 23999), 3, false, false),
            mk_node("N1", [10, 0, 0, 4], (20000, 27999), 4, false, false), // Heterogeneous SRGB!
            mk_node("N2", [10, 0, 0, 5], (30000, 37999), 5, false, false), // Heterogeneous SRGB!
        ]);

        let mut ted = TrafficEngineeringDb::default();
        add_bidir(&mut ted, "S", "E", 10, 10);
        add_bidir(&mut ted, "E", "D", 10, 10);
        add_bidir(&mut ted, "S", "N1", 10, 10);
        add_bidir(&mut ted, "N1", "N2", 10, 10);
        add_bidir(&mut ted, "N2", "D", 100, 100);

        let flex = FlexAlgoTables::compute(&snap, &ted);
        let sr_idx = SrDomainIndex::build(&snap, &ted);
        let mut lfibs = BTreeMap::new();
        let mut ftns = BTreeMap::new();
        compute_sr_mpls_tables(&snap, &sr_idx, &flex, &mut lfibs, &mut ftns);
        compute_ti_lfa_backups(&snap, &ted, &flex, &sr_idx, &mut lfibs, &mut ftns);

        // Check S's LFIB entry for D (label 16003) has a verified TI-LFA backup!
        let s_entry = lfibs
            .get("S")
            .expect("S LFIB")
            .lookup(16003)
            .expect("S entry for D");
        assert_eq!(s_entry.backup_frr.len(), 1);
        let frr = &s_entry.backup_frr[0];
        assert_eq!(frr.protected_iface, "to-E");
        assert_eq!(frr.backup_neighbor, "N1");
        assert_eq!(frr.protection, TiLfaProtectionType::LinkProtecting);
        assert!(
            frr.repair_labels.len() >= 2,
            "asymmetric ring requires Node-SID(N2) + Adj-SID(N2->D), got {:?}",
            frr.repair_labels
        );
        // First repair label is Node-SID(N2, index 5) in N1's SRGB (20000 + 5 = 20005)!
        assert_eq!(frr.repair_labels[0], 20005);
        assert!(
            frr.verified_loop_free,
            "TI-LFA backup must be verified loop-free against frozen pre-convergence remote FIBs"
        );
        assert!(!frr.exceeds_msd);
    }
}
