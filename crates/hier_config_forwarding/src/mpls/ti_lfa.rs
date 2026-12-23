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

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use hier_config_ir::{TeMetricType, TiLfaConfig, TiLfaTiebreakerKind};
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
pub(crate) struct FailureSet {
    pub(crate) failed_nodes: BTreeSet<String>,
    /// Undirected failed link endpoints `(u, v)` (both directions stored for fast lookup).
    pub(crate) failed_edges: BTreeSet<(String, String)>,
    pub(crate) failed_srlgs: BTreeSet<String>,
}

impl FailureSet {
    pub(crate) fn hits_node(&self, node: &str) -> bool {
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

pub(crate) fn collect_ti_lfa_configs(
    snapshot: &NetworkSnapshot,
) -> BTreeMap<(String, String), TiLfaConfig> {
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

#[derive(Debug)]
struct TiLfaCandidate {
    entry: FrRerouteEntry,
    total_cost: u64,
    linecard_disjoint: bool,
}

fn interface_linecard_slot(ifname: &str) -> Option<String> {
    let digits_start = ifname.find(|c: char| c.is_ascii_digit())?;
    let suffix = &ifname[digits_start..];
    let parts: Vec<&str> = suffix
        .split('/')
        .map(|p| p.split('.').next().unwrap_or(p))
        .collect();
    match parts.as_slice() {
        [a, b, _, _] | [a, b, _] => Some(format!("{a}/{b}")),
        [a, _] => Some((*a).to_string()),
        _ => None,
    }
}

fn is_linecard_disjoint(primary_iface: &str, backup_iface: &str) -> bool {
    match (
        interface_linecard_slot(primary_iface),
        interface_linecard_slot(backup_iface),
    ) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    }
}

fn compare_tilfa_candidates(
    a: &TiLfaCandidate,
    b: &TiLfaCandidate,
    tiebreakers: &[TiLfaTiebreakerKind],
) -> std::cmp::Ordering {
    // Prefer verified loop-free candidates first.
    b.entry
        .verified_loop_free
        .cmp(&a.entry.verified_loop_free)
        .then_with(|| {
            for &tb in tiebreakers {
                let ord = match tb {
                    TiLfaTiebreakerKind::SrlgDisjoint => {
                        let a_ok = a.entry.protection == TiLfaProtectionType::SrlgDisjoint;
                        let b_ok = b.entry.protection == TiLfaProtectionType::SrlgDisjoint;
                        b_ok.cmp(&a_ok)
                    }
                    TiLfaTiebreakerKind::NodeProtecting => {
                        let a_ok = a.entry.protection >= TiLfaProtectionType::NodeProtecting;
                        let b_ok = b.entry.protection >= TiLfaProtectionType::NodeProtecting;
                        b_ok.cmp(&a_ok)
                    }
                    TiLfaTiebreakerKind::LinecardDisjoint => {
                        b.linecard_disjoint.cmp(&a.linecard_disjoint)
                    }
                    TiLfaTiebreakerKind::LowestBackupMetric => a.total_cost.cmp(&b.total_cost),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            a.total_cost
                .cmp(&b.total_cost)
                .then_with(|| a.entry.backup_iface.cmp(&b.entry.backup_iface))
                .then_with(|| a.entry.backup_neighbor.cmp(&b.entry.backup_neighbor))
        })
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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
    // Build applicable protection modes: SrlgDisjoint, NodeProtecting, LinkProtecting.
    let want_srlg = (tl_cfg.srlg_protection
        || tl_cfg
            .tiebreakers
            .iter()
            .any(|t| t.kind == TiLfaTiebreakerKind::SrlgDisjoint))
        && !primary_srlgs.is_empty()
        && protected_neighbor != dest;
    let want_node = (tl_cfg.node_protection
        || tl_cfg
            .tiebreakers
            .iter()
            .any(|t| t.kind == TiLfaTiebreakerKind::NodeProtecting))
        && protected_neighbor != dest;

    let mut modes = Vec::new();
    if want_srlg {
        modes.push(TiLfaProtectionType::SrlgDisjoint);
    }
    if want_node {
        modes.push(TiLfaProtectionType::NodeProtecting);
    }
    modes.push(TiLfaProtectionType::LinkProtecting);

    // Ordered tiebreakers (lower index = higher priority per IOS-XR / RFC 9855).
    let ordered_tiebreakers: Vec<TiLfaTiebreakerKind> = if tl_cfg.tiebreakers.is_empty() {
        let mut defaults = Vec::new();
        if want_srlg {
            defaults.push(TiLfaTiebreakerKind::SrlgDisjoint);
        }
        if want_node {
            defaults.push(TiLfaTiebreakerKind::NodeProtecting);
        }
        defaults.push(TiLfaTiebreakerKind::LowestBackupMetric);
        defaults
    } else {
        let mut sorted = tl_cfg.tiebreakers.clone();
        sorted.sort_by_key(|t| t.index);
        sorted.into_iter().map(|t| t.kind).collect()
    };

    let (metric_type, exclude_aff, include_any_aff, include_all_aff) =
        algo_constraints(flex_algo, algo);

    let rev_link = ted.links_by_node.get(protected_neighbor).and_then(|ls| {
        ls.iter()
            .find(|l| l.to == plr && l.to_iface == protected_iface)
            .map(|l| (protected_neighbor.to_string(), l.from_iface.clone()))
    });

    let plr_links = ted.links_by_node.get(plr)?;
    let mut candidates: Vec<TiLfaCandidate> = Vec::new();

    for protection in modes {
        let fail = build_failure_set(
            plr,
            protected_iface,
            protected_neighbor,
            primary_srlgs,
            protection,
        );

        for cand_link in plr_links {
            if cand_link.from_iface == protected_iface {
                continue;
            }
            if !cand_link.matches_affinities(&exclude_aff, &include_any_aff, &include_all_aff) {
                continue;
            }
            let Some(first_cost) = cand_link.metric_cost(metric_type) else {
                continue;
            };
            if fail.hits_edge(&cand_link.from, &cand_link.to, &cand_link.srlgs) {
                continue;
            }

            let first_hop = CspfHop {
                from: plr.to_string(),
                from_iface: cand_link.from_iface.clone(),
                to: cand_link.to.clone(),
                to_iface: cand_link.to_iface.clone(),
                next_hop_ip: cand_link.to_ip,
                cost: first_cost,
            };

            let pc_path = if cand_link.to == dest {
                CspfPath {
                    nodes: vec![plr.to_string(), dest.to_string()],
                    hops: vec![first_hop],
                    total_cost: first_cost,
                }
            } else {
                let mut req = CspfRequest::simple(&cand_link.to, dest, metric_type)
                    .with_affinities(&exclude_aff, &include_any_aff, &include_all_aff);
                req.exclude_nodes.clone_from(&fail.failed_nodes);
                req.exclude_nodes.insert(plr.to_string());
                req.exclude_srlgs.clone_from(&fail.failed_srlgs);
                req.exclude_links
                    .insert((plr.to_string(), protected_iface.to_string()));
                if let Some(ref rev) = rev_link {
                    req.exclude_links.insert(rev.clone());
                }
                let Ok(sub_path) = solve_cspf(ted, &req) else {
                    continue;
                };
                let mut nodes = Vec::with_capacity(sub_path.nodes.len() + 1);
                nodes.push(plr.to_string());
                nodes.extend(sub_path.nodes);
                let mut hops = Vec::with_capacity(sub_path.hops.len() + 1);
                hops.push(first_hop);
                hops.extend(sub_path.hops);
                CspfPath {
                    nodes,
                    hops,
                    total_cost: first_cost.saturating_add(sub_path.total_cost),
                }
            };

            let Some(fh) = pc_path.hops.first() else {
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
                fh,
                &repair_sids,
                q_index,
                pc_path.nodes.len().saturating_sub(1),
                dest,
                algo,
                sr_idx,
            );
            let exceeds_msd = msd.is_some_and(|lim| repair_labels.len() > usize::from(lim));
            let verified_loop_free =
                verify_tilfa_loop_free(&fh.to, &action, dest, &fail, pre_conv_lfibs, ted);
            let linecard_disjoint = is_linecard_disjoint(protected_iface, &fh.from_iface);

            candidates.push(TiLfaCandidate {
                entry: FrRerouteEntry {
                    protected_iface: protected_iface.to_string(),
                    protected_neighbor: protected_neighbor.to_string(),
                    backup_iface: fh.from_iface.clone(),
                    backup_neighbor: fh.to.clone(),
                    backup_next_hop_ip: fh.next_hop_ip,
                    protection,
                    repair_labels,
                    action,
                    verified_loop_free,
                    exceeds_msd,
                },
                total_cost: pc_path.total_cost,
                linecard_disjoint,
            });
        }
    }

    candidates
        .into_iter()
        .min_by(|a, b| compare_tilfa_candidates(a, b, &ordered_tiebreakers))
        .map(|c| c.entry)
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

pub(crate) fn build_failure_set(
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

/// Computes the ECMP-safe shortest-path DAG reachability in pre-convergence graph `G`:
/// returns `true` iff `target` is reachable from `origin` AND **no** equal-cost shortest path
/// from `origin` to `target` in `G` traverses any node/edge/SRLG in `fail`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn all_shortest_paths_avoid_failure(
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
    let mut heap: BinaryHeap<Reverse<(u64, String)>> = BinaryHeap::new();
    dist.insert(origin.to_string(), (0, false));
    heap.push(Reverse((0, origin.to_string())));

    while let Some(Reverse((cost, node))) = heap.pop() {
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
            let prev = dist.get(&link.to).copied();
            if prev.is_none_or(|(pc, _)| next_cost < pc) {
                dist.insert(link.to.clone(), (next_cost, edge_tainted));
                heap.push(Reverse((next_cost, link.to.clone())));
            } else if let Some((prev_cost, prev_tainted)) = prev
                && next_cost == prev_cost
            {
                let merged = prev_tainted || edge_tainted;
                if merged != prev_tainted {
                    dist.insert(link.to.clone(), (prev_cost, merged));
                    heap.push(Reverse((prev_cost, link.to.clone())));
                }
            }
        }
    }

    dist.get(target).is_some_and(|&(_, tainted)| !tainted)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_repair_list_with(
    nodes: &[String],
    hops: &[CspfHop],
    dest: &str,
    algo: u8,
    metric_type: TeMetricType,
    exclude_aff: &BTreeSet<String>,
    include_any_aff: &BTreeSet<String>,
    include_all_aff: &BTreeSet<String>,
    fail: &FailureSet,
    ted: &TrafficEngineeringDb,
    has_node_sid: impl Fn(&str) -> bool,
) -> (Vec<TiLfaSid>, usize) {
    let k = nodes.len().saturating_sub(1);
    if k <= 1 {
        return (Vec::new(), k);
    }
    let avoids = |origin: &str, target: &str| {
        all_shortest_paths_avoid_failure(
            origin,
            target,
            metric_type,
            exclude_aff,
            include_any_aff,
            include_all_aff,
            fail,
            ted,
        )
    };

    // 1. Earliest node `nodes[q]` (`1..=k`) in Q-space(dest, X).
    let q = (1..=k).find(|&idx| avoids(&nodes[idx], dest)).unwrap_or(k);

    // 2. Recursively bridge `cur = 1` (backup neighbor v_1) to `q` using P-space + Adj-SIDs.
    let mut sids = Vec::new();
    let mut cur = 1usize;
    while cur < q {
        let p = (cur..=q)
            .rev()
            .find(|&idx| {
                (idx == cur || has_node_sid(&nodes[idx])) && avoids(&nodes[cur], &nodes[idx])
            })
            .unwrap_or(cur);

        if p == q {
            sids.push(TiLfaSid::Node {
                router: nodes[q].clone(),
                algo,
            });
            cur = q;
        } else {
            if p > cur {
                sids.push(TiLfaSid::Node {
                    router: nodes[p].clone(),
                    algo,
                });
            }
            sids.push(TiLfaSid::Adj {
                from: nodes[p].clone(),
                iface: hops[p].from_iface.clone(),
                to: nodes[p + 1].clone(),
            });
            cur = p + 1;
        }
    }

    (sids, q)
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
    compute_repair_list_with(
        &pc_path.nodes,
        &pc_path.hops,
        dest,
        algo,
        metric_type,
        exclude_aff,
        include_any_aff,
        include_all_aff,
        fail,
        ted,
        |node| sr_idx.node_sid(node, algo).is_some(),
    )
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

    let egress_iface = first_hop.from_iface.clone();
    let next_hop_ip = first_hop.next_hop_ip;
    let next_hop_node = Some(first_hop.to.clone());
    let action = match (repair_labels.is_empty(), dest_label_at_anchor) {
        (true, None) => NhlfeAction::PopForward {
            egress_iface,
            next_hop_ip,
            next_hop_node,
        },
        (true, Some(out_label)) => NhlfeAction::Swap {
            out_label,
            egress_iface,
            next_hop_ip,
            next_hop_node,
        },
        (false, Some(swap_label)) => NhlfeAction::SwapAndPush {
            swap_label,
            push_labels: repair_labels.clone(),
            egress_iface,
            next_hop_ip,
            next_hop_node,
        },
        (false, None) if repair_labels.len() == 1 => NhlfeAction::Swap {
            out_label: repair_labels[0],
            egress_iface,
            next_hop_ip,
            next_hop_node,
        },
        (false, None) => NhlfeAction::SwapAndPush {
            swap_label: repair_labels[repair_labels.len() - 1],
            push_labels: repair_labels[..repair_labels.len() - 1].to_vec(),
            egress_iface,
            next_hop_ip,
            next_hop_node,
        },
    };

    (repair_labels, action)
}

/// Verifies that a materialized TI-LFA backup action reaches `dest` without looping or
/// touching any failed node/link/SRLG in `fail`, across **every** ECMP primary NHLFE in the
/// **frozen pre-convergence LFIBs** of every remote router!
fn verify_tilfa_loop_free(
    backup_neighbor: &str,
    action: &NhlfeAction,
    dest: &str,
    fail: &FailureSet,
    pre_conv_lfibs: &BTreeMap<String, MplsLfib>,
    ted: &TrafficEngineeringDb,
) -> bool {
    let stack: Vec<u32> = match action {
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

    let mut on_path: BTreeSet<(String, Vec<u32>)> = BTreeSet::new();
    let mut verified_ok: BTreeSet<(String, Vec<u32>)> = BTreeSet::new();
    verify_tilfa_dfs(
        backup_neighbor,
        stack,
        0,
        dest,
        fail,
        pre_conv_lfibs,
        ted,
        &mut on_path,
        &mut verified_ok,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_tilfa_dfs(
    cur: &str,
    mut stack: Vec<u32>,
    depth: usize,
    dest: &str,
    fail: &FailureSet,
    pre_conv_lfibs: &BTreeMap<String, MplsLfib>,
    ted: &TrafficEngineeringDb,
    on_path: &mut BTreeSet<(String, Vec<u32>)>,
    verified_ok: &mut BTreeSet<(String, Vec<u32>)>,
) -> bool {
    if cur == dest {
        return true;
    }
    if depth >= 32 || fail.hits_node(cur) {
        return false;
    }
    let state = (cur.to_string(), stack.clone());
    if verified_ok.contains(&state) {
        return true;
    }
    if !on_path.insert(state.clone()) {
        return false; // Loop detected!
    }

    let Some(top_label) = stack.pop() else {
        on_path.remove(&state);
        return cur == dest;
    };
    let Some(entry) = pre_conv_lfibs.get(cur).and_then(|t| t.lookup(top_label)) else {
        on_path.remove(&state);
        return false;
    };
    if entry.primary.is_empty() {
        on_path.remove(&state);
        return false;
    }

    // Verify EVERY ECMP primary action: all branches must avoid `fail` and reach `dest`!
    for nhlfe in &entry.primary {
        let (egress_iface, next_hop_node) = match nhlfe {
            NhlfeAction::PopAndLookup { .. } => {
                if cur == dest {
                    continue;
                }
                on_path.remove(&state);
                return false;
            }
            NhlfeAction::PopForward {
                egress_iface,
                next_hop_node,
                ..
            }
            | NhlfeAction::Swap {
                egress_iface,
                next_hop_node,
                ..
            }
            | NhlfeAction::Push {
                egress_iface,
                next_hop_node,
                ..
            }
            | NhlfeAction::SwapAndPush {
                egress_iface,
                next_hop_node,
                ..
            } => (egress_iface, next_hop_node),
        };
        let Some(next) = next_hop_node else {
            on_path.remove(&state);
            return false;
        };
        if edge_hits_failure(cur, egress_iface, next, fail, ted) {
            on_path.remove(&state);
            return false;
        }
        let mut next_stack = stack.clone();
        match nhlfe {
            NhlfeAction::Swap { out_label, .. } => next_stack.push(*out_label),
            NhlfeAction::Push { labels, .. } => {
                next_stack.extend(labels.iter().rev().copied());
            }
            NhlfeAction::SwapAndPush {
                swap_label,
                push_labels,
                ..
            } => {
                next_stack.push(*swap_label);
                next_stack.extend(push_labels.iter().rev().copied());
            }
            NhlfeAction::PopForward { .. } | NhlfeAction::PopAndLookup { .. } => {}
        }
        if !verify_tilfa_dfs(
            next,
            next_stack,
            depth + 1,
            dest,
            fail,
            pre_conv_lfibs,
            ted,
            on_path,
            verified_ok,
        ) {
            on_path.remove(&state);
            return false;
        }
    }

    on_path.remove(&state);
    verified_ok.insert(state);
    true
}

pub(crate) fn edge_hits_failure(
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
    use crate::mpls::sr_mpls::{compute_sr_mpls_tables, test_sr_router};
    use hier_config_ir::{NeutralDeviceConfig, NeutralInterface};

    fn mk_node(
        name: &str,
        ip: [u8; 4],
        srgb: (u32, u32),
        sid: u32,
        enable_tilfa: bool,
        node_prot: bool,
    ) -> (String, NeutralDeviceConfig) {
        let (n, mut dev) = test_sr_router(name, ip, srgb, sid, false);
        if enable_tilfa {
            dev.neutral.routing_mut().isis_processes[0].ti_lfa = Some(TiLfaConfig {
                enabled: true,
                node_protection: node_prot,
                srlg_protection: false,
                max_sr_labels: Some(3),
                tiebreakers: Vec::new(),
            });
        }
        (n, dev)
    }

    fn add_bidir(ted: &mut TrafficEngineeringDb, a: &str, b: &str, cost_ab: u32, cost_ba: u32) {
        let mk = |from: &str, to: &str, cost: u32| {
            crate::mpls::cspf::test_ted_link(from, &format!("to-{to}"), to, cost, Some(100))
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

    #[test]
    fn verify_tilfa_loop_free_rejects_when_secondary_ecmp_branch_hits_failure() {
        use crate::mpls::lfib::{LfibEntry, MplsProtocol};

        // Backup neighbor N1 has 2 ECMP primary paths for label 16003 (to D):
        //   primary[0]: N1 -> D (safe!)
        //   primary[1]: N1 -> S -> E -> D (hits failed link S--E!)
        // verify_tilfa_loop_free MUST return false because the secondary ECMP branch hits `fail`!
        let mut ted = TrafficEngineeringDb::default();
        add_bidir(&mut ted, "S", "E", 10, 10);
        add_bidir(&mut ted, "N1", "D", 10, 10);
        add_bidir(&mut ted, "N1", "S", 10, 10);

        let mut pre_conv_lfibs = BTreeMap::new();
        let mut n1_lfib = MplsLfib::default();
        n1_lfib.insert(LfibEntry::new(
            16003,
            "10.0.0.3/32",
            MplsProtocol::SrMpls,
            0,
            vec![
                NhlfeAction::PopForward {
                    egress_iface: "to-D".into(),
                    next_hop_ip: None,
                    next_hop_node: Some("D".into()),
                },
                NhlfeAction::Swap {
                    out_label: 16003,
                    egress_iface: "to-S".into(),
                    next_hop_ip: None,
                    next_hop_node: Some("S".into()),
                },
            ],
        ));
        let mut s_lfib = MplsLfib::default();
        s_lfib.insert(LfibEntry::new(
            16003,
            "10.0.0.3/32",
            MplsProtocol::SrMpls,
            0,
            vec![NhlfeAction::Swap {
                out_label: 16003,
                egress_iface: "to-E".into(),
                next_hop_ip: None,
                next_hop_node: Some("E".into()),
            }],
        ));
        pre_conv_lfibs.insert("N1".into(), n1_lfib);
        pre_conv_lfibs.insert("S".into(), s_lfib);

        let fail = build_failure_set(
            "S",
            "to-E",
            "E",
            &BTreeSet::new(),
            TiLfaProtectionType::LinkProtecting,
        );
        let action = NhlfeAction::Swap {
            out_label: 16003,
            egress_iface: "to-N1".into(),
            next_hop_ip: None,
            next_hop_node: Some("N1".into()),
        };

        assert!(
            !verify_tilfa_loop_free("N1", &action, "D", &fail, &pre_conv_lfibs, &ted),
            "verify_tilfa_loop_free must reject when ANY ECMP primary branch hits the failure"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tilfa_tiebreakers_select_linecard_disjoint_and_respect_index_order() {
        use hier_config_ir::{TiLfaTiebreaker, TiLfaTiebreakerKind};

        let run_with_tiebreakers = |tiebreakers: Vec<TiLfaTiebreaker>| {
            let mut snap = NetworkSnapshot::new();
            let (s_name, mut s_dev) = mk_node("S", [10, 0, 0, 1], (16000, 23999), 1, true, false);
            s_dev.neutral.routing_mut().isis_processes[0].ti_lfa = Some(TiLfaConfig {
                enabled: true,
                node_protection: false,
                srlg_protection: false,
                max_sr_labels: Some(3),
                tiebreakers,
            });
            for ifn in [
                "GigabitEthernet0/0/0/0",
                "GigabitEthernet0/0/0/1",
                "GigabitEthernet0/1/0/0",
            ] {
                s_dev
                    .neutral
                    .interfaces
                    .insert(ifn.into(), NeutralInterface::new(ifn));
            }
            snap.insert_devices([
                (s_name, s_dev),
                mk_node("E", [10, 0, 0, 2], (16000, 23999), 2, false, false),
                mk_node("D", [10, 0, 0, 3], (16000, 23999), 3, false, false),
                mk_node("N1", [10, 0, 0, 4], (16000, 23999), 4, false, false),
                mk_node("N2", [10, 0, 0, 5], (16000, 23999), 5, false, false),
            ]);

            let mut ted = TrafficEngineeringDb::default();
            // Primary: S (Gi0/0/0/0) -> E -> D (cost 10 + 10 = 20)
            // Backup 1 (same linecard 0/0): S (Gi0/0/0/1) -> N1 -> D (cost 15 + 15 = 30)
            // Backup 2 (disjoint linecard 0/1): S (Gi0/1/0/0) -> N2 -> D (cost 25 + 25 = 50)
            ted.links_by_node.insert(
                "S".into(),
                vec![
                    crate::mpls::cspf::test_ted_link(
                        "S",
                        "GigabitEthernet0/0/0/0",
                        "E",
                        10,
                        Some(100),
                    ),
                    crate::mpls::cspf::test_ted_link(
                        "S",
                        "GigabitEthernet0/0/0/1",
                        "N1",
                        15,
                        Some(100),
                    ),
                    crate::mpls::cspf::test_ted_link(
                        "S",
                        "GigabitEthernet0/1/0/0",
                        "N2",
                        25,
                        Some(100),
                    ),
                ],
            );
            ted.links_by_node.insert(
                "E".into(),
                vec![
                    crate::mpls::cspf::test_ted_link("E", "to-S", "S", 10, Some(100)),
                    crate::mpls::cspf::test_ted_link("E", "to-D", "D", 10, Some(100)),
                ],
            );
            ted.links_by_node.insert(
                "N1".into(),
                vec![
                    crate::mpls::cspf::test_ted_link("N1", "to-S", "S", 15, Some(100)),
                    crate::mpls::cspf::test_ted_link("N1", "to-D", "D", 15, Some(100)),
                ],
            );
            ted.links_by_node.insert(
                "N2".into(),
                vec![
                    crate::mpls::cspf::test_ted_link("N2", "to-S", "S", 25, Some(100)),
                    crate::mpls::cspf::test_ted_link("N2", "to-D", "D", 25, Some(100)),
                ],
            );
            ted.links_by_node.insert(
                "D".into(),
                vec![
                    crate::mpls::cspf::test_ted_link("D", "to-E", "E", 10, Some(100)),
                    crate::mpls::cspf::test_ted_link("D", "to-N1", "N1", 15, Some(100)),
                    crate::mpls::cspf::test_ted_link("D", "to-N2", "N2", 25, Some(100)),
                ],
            );

            let flex = FlexAlgoTables::compute(&snap, &ted);
            let sr_idx = SrDomainIndex::build(&snap, &ted);
            let mut lfibs = BTreeMap::new();
            let mut ftns = BTreeMap::new();
            compute_sr_mpls_tables(&snap, &sr_idx, &flex, &mut lfibs, &mut ftns);
            compute_ti_lfa_backups(&snap, &ted, &flex, &sr_idx, &mut lfibs, &mut ftns);
            lfibs.get("S").unwrap().lookup(16003).unwrap().backup_frr[0]
                .backup_iface
                .clone()
        };

        // LinecardDisjoint (index 10) > LowestBackupMetric (index 20) => picks Gi0/1/0/0 (slot 0/1)!
        let lc_first = run_with_tiebreakers(vec![
            TiLfaTiebreaker {
                kind: TiLfaTiebreakerKind::LinecardDisjoint,
                index: 10,
            },
            TiLfaTiebreaker {
                kind: TiLfaTiebreakerKind::LowestBackupMetric,
                index: 20,
            },
        ]);
        assert_eq!(lc_first, "GigabitEthernet0/1/0/0");

        // LowestBackupMetric (index 10) > LinecardDisjoint (index 20) => picks Gi0/0/0/1 (cost 30)!
        let metric_first = run_with_tiebreakers(vec![
            TiLfaTiebreaker {
                kind: TiLfaTiebreakerKind::LowestBackupMetric,
                index: 10,
            },
            TiLfaTiebreaker {
                kind: TiLfaTiebreakerKind::LinecardDisjoint,
                index: 20,
            },
        ]);
        assert_eq!(metric_first, "GigabitEthernet0/0/0/1");
    }
}
