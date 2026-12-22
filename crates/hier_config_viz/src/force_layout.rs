//! Two-level compound force-directed (`fCoSE`-style) and radial hub-and-spoke
//! topology layout engines with Barnes-Hut `O(N log N)` charge repulsion,
//! 2-opt macro-trunk crossing minimization, and padded convex cluster hulls.

#![allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cognitive_complexity,
    clippy::similar_names,
    clippy::too_many_lines
)]

use std::collections::{BTreeMap, BTreeSet};
use std::f64::consts::{PI, TAU};

use crate::model::{GroupBy, LayoutMode, NodeKind, VisualCluster, VisualEdge, VisualNode};

/// Default Barnes-Hut opening angle (`theta = 0.7`) balancing `O(N log N)` speed and accuracy.
const BARNES_HUT_THETA: f64 = 0.7;
const QUADTREE_MAX_DEPTH: usize = 16;
const CLUSTER_HULL_PADDING: f64 = 42.0;
const CLUSTER_MIN_GAP: f64 = 116.0;
const NODE_MIN_SEP_X: f64 = 152.0;
const NODE_MIN_SEP_Y: f64 = 94.0;
const TWIN_MIN_SEPARATION: f64 = 62.0;
const TWIN_REST_LENGTH: f64 = 70.0;
const TWIN_MAX_DISTANCE: f64 = 76.0;

/// Public entry point dispatching [`LayoutMode::OrganicClustered`] and
/// [`LayoutMode::RadialHubSpoke`], mutating node `(x, y)` + `cluster_id` and
/// returning precomputed [`VisualCluster`] bubbles with padded convex hulls.
pub fn assign_compound_layout(
    mode: LayoutMode,
    group_by: GroupBy,
    nodes: &mut [VisualNode],
    edges: &[VisualEdge],
    mlag_pairs: &[(&str, &str)],
) -> Vec<VisualCluster> {
    let empty_anchors = BTreeMap::new();
    let empty_pins = BTreeSet::new();
    assign_compound_layout_with_anchors(
        mode,
        group_by,
        nodes,
        edges,
        mlag_pairs,
        &empty_anchors,
        &empty_pins,
    )
}

/// Public entry point dispatching [`LayoutMode::OrganicClustered`] and
/// [`LayoutMode::RadialHubSpoke`] with optional warm-start `layout_anchors`
/// (centroid seeding + gentle mental-map tether `k_anchor = 0.06`) and
/// `pinned_nodes` (locked `(pos_x, pos_y)` throughout relaxation & collision passes).
pub fn assign_compound_layout_with_anchors(
    mode: LayoutMode,
    group_by: GroupBy,
    nodes: &mut [VisualNode],
    edges: &[VisualEdge],
    mlag_pairs: &[(&str, &str)],
    layout_anchors: &BTreeMap<String, (i32, i32)>,
    pinned_nodes: &BTreeSet<String>,
) -> Vec<VisualCluster> {
    if nodes.is_empty() {
        return Vec::new();
    }

    let id_to_idx: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect();

    let node_anchors: Vec<Option<(f64, f64)>> = nodes
        .iter()
        .map(|n| {
            layout_anchors
                .get(&n.id)
                .map(|&(ax, ay)| (f64::from(ax), f64::from(ay)))
                .or_else(|| pinned_nodes.contains(&n.id).then_some((n.x, n.y)))
        })
        .collect();
    let is_pinned: Vec<bool> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| pinned_nodes.contains(&n.id) && node_anchors[i].is_some())
        .collect();

    let twins = build_twins(nodes, &id_to_idx, mlag_pairs);
    let weighted_adj = build_weighted_adjacency(nodes, edges, &id_to_idx, &twins);
    let clusters_raw = build_affinity_clusters(group_by, nodes, &weighted_adj, &twins);

    match mode {
        LayoutMode::RadialHubSpoke => run_radial_hub_spoke_layout(
            nodes,
            &clusters_raw,
            &weighted_adj,
            &twins,
            &node_anchors,
            &is_pinned,
        ),
        LayoutMode::OrganicClustered | LayoutMode::Hierarchical => run_organic_compound_layout(
            nodes,
            &clusters_raw,
            &weighted_adj,
            &twins,
            &node_anchors,
            &is_pinned,
        ),
    }
}

/// Counts pairwise crossing segments among all edges in `edges` (excluding shared endpoints).
/// Used by both the 2-opt macro minimizer and Phase 4 regression invariants.
#[must_use]
pub fn count_edge_crossings(nodes: &[VisualNode], edges: &[VisualEdge]) -> usize {
    let id_to_idx: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect();
    let mut segs: Vec<(usize, usize, f64, f64, f64, f64)> = Vec::with_capacity(edges.len());
    for e in edges {
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(e.source.as_str()),
            id_to_idx.get(e.target.as_str()),
        ) && u != v
        {
            segs.push((u, v, nodes[u].x, nodes[u].y, nodes[v].x, nodes[v].y));
        }
    }
    count_segment_crossings(&segs)
}

#[derive(Clone, Copy)]
struct SweepSeg {
    u: usize,
    v: usize,
    ax: f64,
    ay: f64,
    bx: f64,
    by: f64,
    min_x: f64,
    max_x: f64,
    min_y: f64,
    max_y: f64,
    b_lo: usize,
    b_hi: usize,
}

/// Counts pairwise crossing segments among `segs` (excluding shared endpoints)
/// using a deterministic sorted X-event active-interval sweep-line with Y-band
/// partitioning (`O((E + C) log E)`).
#[must_use]
pub fn count_segment_crossings(segs: &[(usize, usize, f64, f64, f64, f64)]) -> usize {
    if segs.len() < 2 {
        return 0;
    }

    let mut valid: Vec<SweepSeg> = Vec::with_capacity(segs.len());
    let mut global_min_y = f64::INFINITY;
    let mut global_max_y = f64::NEG_INFINITY;

    for &(u, v, ax, ay, bx, by) in segs {
        if !(ax.is_finite() && ay.is_finite() && bx.is_finite() && by.is_finite()) {
            continue;
        }
        if ax.to_bits() == bx.to_bits() && ay.to_bits() == by.to_bits() {
            continue;
        }
        let min_x = ax.min(bx);
        let max_x = ax.max(bx);
        let min_y = ay.min(by);
        let max_y = ay.max(by);
        global_min_y = global_min_y.min(min_y);
        global_max_y = global_max_y.max(max_y);
        valid.push(SweepSeg {
            u,
            v,
            ax,
            ay,
            bx,
            by,
            min_x,
            max_x,
            min_y,
            max_y,
            b_lo: 0,
            b_hi: 0,
        });
    }

    if valid.len() < 2 {
        return 0;
    }

    let y_span = global_max_y - global_min_y;
    let num_bands = if y_span > 1e-9 && y_span.is_finite() {
        ((valid.len() as f64).sqrt().ceil() as usize).clamp(1, 256)
    } else {
        1
    };

    if num_bands > 1 {
        let inv_band_h = (num_bands as f64) / y_span;
        let max_band = (num_bands - 1).cast_signed();
        for seg in &mut valid {
            let lo = (((seg.min_y - global_min_y) * inv_band_h).floor() as isize).clamp(0, max_band)
                as usize;
            let hi = (((seg.max_y - global_min_y) * inv_band_h).floor() as isize).clamp(0, max_band)
                as usize;
            seg.b_lo = lo;
            seg.b_hi = hi.max(lo);
        }
    }

    valid.sort_by(|a, b| {
        a.min_x
            .total_cmp(&b.min_x)
            .then_with(|| a.min_y.total_cmp(&b.min_y))
            .then_with(|| a.max_x.total_cmp(&b.max_x))
            .then_with(|| a.max_y.total_cmp(&b.max_y))
    });

    let mut bands: Vec<Vec<usize>> = vec![Vec::new(); num_bands];
    let mut visit_stamp: Vec<u32> = vec![0; valid.len()];
    let mut crossings = 0_usize;

    for (i, s) in valid.iter().enumerate() {
        let stamp = (i as u32).wrapping_add(1);
        for band in &mut bands[s.b_lo..=s.b_hi] {
            let mut k = 0;
            while k < band.len() {
                let j = band[k];
                let o = &valid[j];
                if o.max_x < s.min_x {
                    band.swap_remove(k);
                    continue;
                }
                k += 1;
                if visit_stamp[j] == stamp {
                    continue;
                }
                visit_stamp[j] = stamp;
                if s.u == o.u || s.u == o.v || s.v == o.u || s.v == o.v {
                    continue;
                }
                if s.max_y < o.min_y || o.max_y < s.min_y {
                    continue;
                }
                if segments_strictly_intersect(
                    (s.ax, s.ay),
                    (s.bx, s.by),
                    (o.ax, o.ay),
                    (o.bx, o.by),
                ) {
                    crossings += 1;
                }
            }
            band.push(i);
        }
    }

    crossings
}

fn orient2d(a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> f64 {
    (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
}

fn segments_strictly_intersect(a: (f64, f64), b: (f64, f64), c: (f64, f64), d: (f64, f64)) -> bool {
    let o1 = orient2d(a, b, c);
    let o2 = orient2d(a, b, d);
    let o3 = orient2d(c, d, a);
    let o4 = orient2d(c, d, b);
    (o1 * o2 < -1e-6) && (o3 * o4 < -1e-6)
}

/// Tests whether two convex polygons (CCW vertices) overlap using Separating Axis Theorem.
#[must_use]
pub fn convex_hulls_overlap(a: &[[f64; 2]], b: &[[f64; 2]]) -> bool {
    if a.len() < 3 || b.len() < 3 {
        return false;
    }
    for poly in [a, b] {
        for i in 0..poly.len() {
            let p1 = poly[i];
            let p2 = poly[(i + 1) % poly.len()];
            let nx = -(p2[1] - p1[1]);
            let ny = p2[0] - p1[0];
            let (mut min_a, mut max_a) = (f64::INFINITY, f64::NEG_INFINITY);
            for p in a {
                let proj = p[0] * nx + p[1] * ny;
                min_a = min_a.min(proj);
                max_a = max_a.max(proj);
            }
            let (mut min_b, mut max_b) = (f64::INFINITY, f64::NEG_INFINITY);
            for p in b {
                let proj = p[0] * nx + p[1] * ny;
                min_b = min_b.min(proj);
                max_b = max_b.max(proj);
            }
            if max_a <= min_b + 1e-6 || max_b <= min_a + 1e-6 {
                return false;
            }
        }
    }
    true
}

/// Computes a padded counter-clockwise convex hull around `points` using Andrew's
/// monotone chain algorithm.
#[must_use]
pub fn compute_convex_hull_padded(points: &[(f64, f64)], pad: f64) -> Vec<[f64; 2]> {
    if points.is_empty() {
        return Vec::new();
    }
    // Expand each point into 8 octant samples at radius `pad` so even 1- and 2-node
    // clusters yield smooth rounded convex hulls with exact uniform padding.
    let mut expanded: Vec<(f64, f64)> = Vec::with_capacity(points.len() * 8);
    for &(px, py) in points {
        for k in 0..8 {
            let ang = f64::from(k) * (TAU / 8.0);
            expanded.push((px + pad * ang.cos(), py + pad * ang.sin()));
        }
    }
    expanded.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    expanded.dedup_by(|a, b| (a.0 - b.0).abs() < 1e-6 && (a.1 - b.1).abs() < 1e-6);

    if expanded.len() <= 2 {
        return expanded.into_iter().map(|(x, y)| [x, y]).collect();
    }

    let mut lower: Vec<(f64, f64)> = Vec::new();
    for &p in &expanded {
        while lower.len() >= 2 && orient2d(lower[lower.len() - 2], lower[lower.len() - 1], p) <= 0.0
        {
            lower.pop();
        }
        lower.push(p);
    }

    let mut upper: Vec<(f64, f64)> = Vec::new();
    for &p in expanded.iter().rev() {
        while upper.len() >= 2 && orient2d(upper[upper.len() - 2], upper[upper.len() - 1], p) <= 0.0
        {
            upper.pop();
        }
        upper.push(p);
    }

    lower.pop();
    upper.pop();
    lower.extend(upper);
    lower.into_iter().map(|(x, y)| [x, y]).collect()
}

// ---------------------------------------------------------------------------
// Twin Detection & Weighted Adjacency
// ---------------------------------------------------------------------------

fn twin_stem(id: &str) -> Option<String> {
    let lower = id.to_ascii_lowercase();
    for suffix in [
        "-01", "-02", "_01", "_02", "-1", "-2", "_1", "_2", "-a", "-b",
    ] {
        if let Some(stem) = lower.strip_suffix(suffix)
            && !stem.is_empty()
        {
            return Some(stem.to_string());
        }
    }
    None
}

fn build_twins(
    nodes: &[VisualNode],
    id_to_idx: &BTreeMap<&str, usize>,
    mlag_pairs: &[(&str, &str)],
) -> Vec<Option<usize>> {
    let mut partner = vec![None; nodes.len()];
    for &(n1, n2) in mlag_pairs {
        if let (Some(&u), Some(&v)) = (id_to_idx.get(n1), id_to_idx.get(n2))
            && u != v
            && partner[u].is_none()
            && partner[v].is_none()
        {
            partner[u] = Some(v);
            partner[v] = Some(u);
        }
    }
    let mut by_stem: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if partner[idx].is_some() || node.kind == NodeKind::SharedSegment {
            continue;
        }
        if let Some(stem) = twin_stem(&node.id) {
            by_stem.entry(stem).or_default().push(idx);
        }
    }
    for (_, mut members) in by_stem {
        if members.len() == 2 {
            members.sort_by(|&a, &b| nodes[a].id.cmp(&nodes[b].id));
            let (u, v) = (members[0], members[1]);
            partner[u] = Some(v);
            partner[v] = Some(u);
        }
    }
    partner
}

fn edge_affinity_weight(edge: &VisualEdge, u: &VisualNode, v: &VisualNode) -> f64 {
    let base = match edge.protocol.as_str() {
        "mlag" => 8.0,
        "l2" | "stp" | "l1" => 4.0,
        "ospf" | "isis" | "l3" => 3.0,
        "bgp" => {
            let same_as = u.metadata.contains_key("bgp_as")
                && u.metadata.get("bgp_as") == v.metadata.get("bgp_as");
            if same_as { 3.0 } else { 0.6 }
        }
        "vxlan" | "tunnel" | "sdwan" => 1.5,
        _ => 1.0,
    };
    let pod_bonus = if u.site_pod.is_some() && u.site_pod == v.site_pod {
        2.0
    } else {
        0.0
    };
    base + pod_bonus
}

fn build_weighted_adjacency(
    nodes: &[VisualNode],
    edges: &[VisualEdge],
    id_to_idx: &BTreeMap<&str, usize>,
    twins: &[Option<usize>],
) -> Vec<Vec<(usize, f64)>> {
    let n = nodes.len();
    let mut adj_map: Vec<BTreeMap<usize, f64>> = vec![BTreeMap::new(); n];
    for edge in edges {
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(edge.source.as_str()),
            id_to_idx.get(edge.target.as_str()),
        ) && u != v
        {
            let w = edge_affinity_weight(edge, &nodes[u], &nodes[v]);
            *adj_map[u].entry(v).or_insert(0.0) += w;
            *adj_map[v].entry(u).or_insert(0.0) += w;
        }
    }
    // Hard MLAG / twin binding.
    for (u, partner) in twins.iter().enumerate() {
        if let Some(v) = *partner {
            let entry = adj_map[u].entry(v).or_insert(0.0);
            if *entry < 8.0 {
                *entry = 8.0;
            }
        }
    }
    adj_map
        .into_iter()
        .map(|m| m.into_iter().collect())
        .collect()
}

// ---------------------------------------------------------------------------
// Affinity Clustering (GroupBy-aware + Star Capture + Weighted Modularity)
// ---------------------------------------------------------------------------

struct RawCluster {
    id: String,
    label: String,
    kind: String,
    members: Vec<usize>,
}

fn build_affinity_clusters(
    group_by: GroupBy,
    nodes: &[VisualNode],
    adj: &[Vec<(usize, f64)>],
    twins: &[Option<usize>],
) -> Vec<RawCluster> {
    let n = nodes.len();
    if n == 0 {
        return Vec::new();
    }

    // Explicit GroupBy modes other than default ArchitecturalLayer drive cluster gravity directly.
    if group_by != GroupBy::ArchitecturalLayer {
        let mut by_label: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, node) in nodes.iter().enumerate() {
            let key = if node.tier_label.trim().is_empty() {
                format!("Group {}", node.tier)
            } else {
                node.tier_label.clone()
            };
            by_label.entry(key).or_default().push(idx);
        }
        // Keep MLAG twins together in the same cluster.
        let mut node_cluster: Vec<String> = vec![String::new(); n];
        for (lbl, members) in &by_label {
            for &idx in members {
                node_cluster[idx].clone_from(lbl);
            }
        }
        for (u, partner) in twins.iter().enumerate() {
            if let Some(v) = *partner
                && u < v
                && node_cluster[u] != node_cluster[v]
            {
                let target = node_cluster[u].clone();
                node_cluster[v] = target;
            }
        }
        let mut rebuilt: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, lbl) in node_cluster.into_iter().enumerate() {
            rebuilt.entry(lbl).or_default().push(idx);
        }
        return rebuilt
            .into_iter()
            .enumerate()
            .map(|(ci, (label, members))| RawCluster {
                id: format!("cluster:{}:{ci}", group_by.as_str()),
                label,
                kind: group_by.as_str().to_string(),
                members,
            })
            .collect();
    }

    // Auto composite affinity mode:
    // 1. Star / satellite capture: degree-1/2 access/leaf nodes bind to their strongest upstream hub.
    let mut captured_by: Vec<Option<usize>> = vec![None; n];
    for i in 0..n {
        if twins[i].is_some() {
            continue;
        }
        let deg = adj[i].len();
        if (deg == 1 || deg == 2) && (nodes[i].tier >= 4 || nodes[i].kind == NodeKind::Host) {
            // Find strongest higher-degree or upper-tier neighbor.
            let best_hub = adj[i]
                .iter()
                .filter(|&&(nbr, _)| {
                    adj[nbr].len() > deg || nodes[nbr].tier < nodes[i].tier || twins[nbr].is_some()
                })
                .max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
                .map(|&(nbr, _)| nbr);
            if let Some(hub) = best_hub {
                captured_by[i] = Some(hub);
            }
        }
    }

    // 2. Weighted label propagation / modularity on core & distribution backbone nodes.
    let mut label: Vec<usize> = (0..n).collect();
    // Seed initial labels by site_pod when present so same-pod devices start co-located.
    let mut pod_seed: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, node) in nodes.iter().enumerate() {
        if captured_by[i].is_some() {
            continue;
        }
        if let Some(pod) = node.site_pod.as_deref() {
            let root = *pod_seed.entry(pod).or_insert(i);
            label[i] = root;
        }
    }
    // Enforce twin label equality before propagation.
    for (u, partner) in twins.iter().enumerate() {
        if let Some(v) = *partner
            && u < v
        {
            label[v] = label[u];
        }
    }

    let mut captured_weight = vec![1_usize; n];
    for (i, cap) in captured_by.iter().enumerate() {
        if let Some(hub) = *cap {
            captured_weight[hub] += 1;
            captured_weight[i] = 0;
        }
    }

    let max_cluster_cap = if n > 120 { 44_usize } else { 32_usize };
    let mut cluster_sizes = vec![0_usize; n];
    for (i, &l) in label.iter().enumerate() {
        cluster_sizes[l] += captured_weight[i];
    }

    for _pass in 0..10 {
        let mut changed = false;
        for i in 0..n {
            if captured_by[i].is_some() {
                continue;
            }
            if adj[i].is_empty() {
                continue;
            }
            let mut scores: BTreeMap<usize, f64> = BTreeMap::new();
            for &(nbr, w) in &adj[i] {
                if captured_by[nbr].is_some() {
                    continue;
                }
                let lbl = label[nbr];
                *scores.entry(lbl).or_insert(0.0) += w;
            }
            // Also reward staying with twin.
            if let Some(tw) = twins[i] {
                *scores.entry(label[tw]).or_insert(0.0) += 24.0;
            }
            let w_i = captured_weight[i];
            if let Some((&best_lbl, _)) = scores
                .iter()
                .filter(|&(&lbl, _)| lbl == label[i] || cluster_sizes[lbl] + w_i <= max_cluster_cap)
                .max_by(|a, b| a.1.total_cmp(b.1).then_with(|| b.0.cmp(a.0)))
                && best_lbl != label[i]
            {
                let old = label[i];
                cluster_sizes[old] = cluster_sizes[old].saturating_sub(w_i);
                label[i] = best_lbl;
                cluster_sizes[best_lbl] += w_i;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Re-enforce hard twin lock after propagation.
    for (u, partner) in twins.iter().enumerate() {
        if let Some(v) = *partner
            && u < v
        {
            label[v] = label[u];
        }
    }

    // Re-attach captured star leaves to their hub's final cluster.
    for i in 0..n {
        if let Some(hub) = captured_by[i] {
            label[i] = label[hub];
        }
    }

    // Group members by final label.
    let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, lbl) in label.into_iter().enumerate() {
        grouped.entry(lbl).or_default().push(idx);
    }

    // Merge tiny isolated singletons sharing the same site_pod if any remain, otherwise keep clean.
    let mut raw: Vec<RawCluster> = grouped
        .into_values()
        .enumerate()
        .map(|(ci, members)| {
            let lbl = infer_cluster_label(nodes, &members, ci);
            RawCluster {
                id: format!("cluster:auto:{ci}"),
                label: lbl,
                kind: "affinity".to_string(),
                members,
            }
        })
        .collect();

    // Sort deterministically by descending size then label.
    raw.sort_by(|a, b| {
        b.members
            .len()
            .cmp(&a.members.len())
            .then_with(|| a.label.cmp(&b.label))
    });
    for (ci, c) in raw.iter_mut().enumerate() {
        c.id = format!("cluster:auto:{ci}");
    }
    raw
}

fn infer_cluster_label(nodes: &[VisualNode], members: &[usize], idx: usize) -> String {
    // 1. Dominant site_pod if >= 50% share it.
    let mut pod_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for &m in members {
        if let Some(pod) = nodes[m].site_pod.as_deref() {
            *pod_counts.entry(pod).or_insert(0) += 1;
        }
    }
    if let Some((&pod, &cnt)) = pod_counts.iter().max_by_key(|&(_, c)| *c)
        && cnt * 2 >= members.len()
    {
        return format!("Pod {pod}");
    }
    // 2. Dominant BGP AS if >= 50% share it.
    let mut asn_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for &m in members {
        if let Some(asn) = nodes[m].metadata.get("bgp_as").map(String::as_str) {
            *asn_counts.entry(asn).or_insert(0) += 1;
        }
    }
    if let Some((&asn, &cnt)) = asn_counts.iter().max_by_key(|&(_, c)| *c)
        && cnt * 2 >= members.len()
    {
        return format!("AS {asn}");
    }
    // 3. Fallback to highest-tier/first member label.
    if let Some(&hub) = members.iter().min_by(|&&a, &&b| {
        nodes[a]
            .tier
            .cmp(&nodes[b].tier)
            .then_with(|| nodes[a].id.cmp(&nodes[b].id))
    }) {
        return nodes[hub].label.clone();
    }
    format!("Cluster {}", idx + 1)
}

// ---------------------------------------------------------------------------
// Stage 1 + Stage 2: Organic Compound Force-Directed Solver
// ---------------------------------------------------------------------------

fn cluster_disc_radius(member_count: usize) -> f64 {
    match member_count {
        0 | 1 => 68.0,
        2 => 96.0,
        _ => {
            let m = member_count as f64;
            let base = 78.0 + 76.0 * m.sqrt();
            let packing = ((NODE_MIN_SEP_X * NODE_MIN_SEP_Y * 1.45 * m) / PI).sqrt()
                + CLUSTER_HULL_PADDING
                + 24.0;
            base.max(packing)
        }
    }
}

fn run_organic_compound_layout(
    nodes: &mut [VisualNode],
    raw_clusters: &[RawCluster],
    adj: &[Vec<(usize, f64)>],
    twins: &[Option<usize>],
    node_anchors: &[Option<(f64, f64)>],
    is_pinned: &[bool],
) -> Vec<VisualCluster> {
    let n = nodes.len();
    let k = raw_clusters.len();
    let has_any_anchors = node_anchors.iter().any(Option::is_some);
    let has_any_pinned = is_pinned.iter().any(|&p| p);
    let mut node_to_cluster = vec![0_usize; n];
    for (ci, c) in raw_clusters.iter().enumerate() {
        for &m in &c.members {
            node_to_cluster[m] = ci;
            nodes[m].cluster_id = Some(c.id.clone());
        }
    }

    // Build macro cluster super-graph.
    let cluster_anchors: Vec<Option<(f64, f64)>> = raw_clusters
        .iter()
        .map(|c| {
            let mut sx = 0.0_f64;
            let mut sy = 0.0_f64;
            let mut cnt = 0_usize;
            for &m in &c.members {
                if let Some((ax, ay)) = node_anchors[m] {
                    sx += ax;
                    sy += ay;
                    cnt += 1;
                }
            }
            (cnt > 0).then(|| (sx / (cnt as f64), sy / (cnt as f64)))
        })
        .collect();
    let mut macro_radii: Vec<f64> = raw_clusters
        .iter()
        .enumerate()
        .map(|(ci, c)| {
            let base = cluster_disc_radius(c.members.len());
            if let Some((acx, acy)) = cluster_anchors[ci] {
                let anchored_all = c.members.iter().all(|&m| node_anchors[m].is_some());
                if anchored_all && !c.members.is_empty() {
                    let max_d = c
                        .members
                        .iter()
                        .filter_map(|&m| node_anchors[m])
                        .map(|(ax, ay)| (ax - acx).hypot(ay - acy))
                        .fold(0.0_f64, f64::max);
                    return (max_d + CLUSTER_HULL_PADDING + 8.0).min(base);
                }
            }
            base
        })
        .collect();
    let mut macro_edges_map: BTreeMap<(usize, usize), f64> = BTreeMap::new();
    for (u, nbrs) in adj.iter().enumerate() {
        let cu = node_to_cluster[u];
        for &(v, w) in nbrs {
            let cv = node_to_cluster[v];
            if cu < cv {
                *macro_edges_map.entry((cu, cv)).or_insert(0.0) += w;
            }
        }
    }
    let macro_edges: Vec<(usize, usize, f64)> = macro_edges_map
        .into_iter()
        .map(|((a, b), w)| (a, b, w))
        .collect();

    // Stage 1: Macro cluster placement + 2-opt crossing minimizer.
    let mut cx = vec![0.0_f64; k];
    let mut cy = vec![0.0_f64; k];
    place_macro_clusters(
        &macro_radii,
        &macro_edges,
        &cluster_anchors,
        &mut cx,
        &mut cy,
    );

    // Stage 2: Seed micro nodes inside their cluster discs.
    let global_cx = cx.iter().sum::<f64>() / (k.max(1) as f64);
    let global_cy = cy.iter().sum::<f64>() / (k.max(1) as f64);

    let mut pos_x = vec![0.0_f64; n];
    let mut pos_y = vec![0.0_f64; n];
    let mut is_gateway = vec![false; n];
    let mut is_leaf = vec![false; n];

    for i in 0..n {
        let ci = node_to_cluster[i];
        is_gateway[i] = adj[i].iter().any(|&(v, _)| node_to_cluster[v] != ci);
        is_leaf[i] = !is_gateway[i] && (adj[i].len() <= 2 || nodes[i].tier >= 4);
    }

    for (ci, c) in raw_clusters.iter().enumerate() {
        let r_inner = (macro_radii[ci] - CLUSTER_HULL_PADDING - 16.0).max(16.0);
        let out_dx = cx[ci] - global_cx;
        let out_dy = cy[ci] - global_cy;
        let base_out_ang = if out_dx.hypot(out_dy) > 1e-3 {
            out_dy.atan2(out_dx)
        } else {
            0.0
        };

        let m_len = c.members.len();
        if m_len > 24 {
            // Large uncondensed star/spoke clusters: place hubs at center and pack leaves on
            // concentric full-circle rings so collision resolution never piles up on the rim.
            let mut core_members: Vec<usize> = Vec::new();
            let mut leaf_members: Vec<usize> = Vec::new();
            for &u in &c.members {
                if is_leaf[u] {
                    leaf_members.push(u);
                } else {
                    core_members.push(u);
                }
            }
            for (ci_m, &u) in core_members.iter().enumerate() {
                if core_members.len() == 1 {
                    pos_x[u] = cx[ci];
                    pos_y[u] = cy[ci];
                } else {
                    let frac = ((ci_m as f64) + 0.5) / (core_members.len() as f64);
                    let rad = 90.0 * frac.sqrt();
                    let ang = (ci_m as f64) * 2.399_963_229_728_653;
                    pos_x[u] = cx[ci] + rad * ang.cos();
                    pos_y[u] = cy[ci] + rad * ang.sin();
                }
            }
            let mut ring_r = if core_members.len() <= 2 {
                170.0
            } else {
                220.0
            };
            let ring_step = 135.0_f64;
            let mut placed = 0_usize;
            let mut ring_idx = 0_usize;
            while placed < leaf_members.len() {
                let remaining = leaf_members.len() - placed;
                let cap = (((TAU * ring_r) / 164.0).floor() as usize)
                    .max(6)
                    .min(remaining);
                let ang_offset = if ring_idx % 2 == 1 {
                    PI / (cap as f64)
                } else {
                    0.0
                };
                for s in 0..cap {
                    let u = leaf_members[placed + s];
                    let ang = base_out_ang + ang_offset + (s as f64) * TAU / (cap as f64);
                    pos_x[u] = cx[ci] + ring_r * ang.cos();
                    pos_y[u] = cy[ci] + ring_r * ang.sin();
                }
                placed += cap;
                if placed < leaf_members.len() {
                    ring_r += ring_step;
                    ring_idx += 1;
                }
            }
            let needed_r = ring_r + CLUSTER_HULL_PADDING + 32.0;
            if needed_r > macro_radii[ci] {
                macro_radii[ci] = needed_r;
            }
        } else {
            for (mi, &u) in c.members.iter().enumerate() {
                if m_len == 1 {
                    pos_x[u] = cx[ci];
                    pos_y[u] = cy[ci];
                    continue;
                }
                if is_gateway[u] {
                    // Seed gateway nodes toward the average direction of their external peer clusters.
                    let mut gx = 0.0_f64;
                    let mut gy = 0.0_f64;
                    let mut cnt = 0.0_f64;
                    for &(v, _) in &adj[u] {
                        let cv = node_to_cluster[v];
                        if cv != ci {
                            gx += cx[cv] - cx[ci];
                            gy += cy[cv] - cy[ci];
                            cnt += 1.0;
                        }
                    }
                    let ang = if cnt > 0.0 && gx.hypot(gy) > 1e-3 {
                        gy.atan2(gx) + ((mi as f64) * 0.27 - 0.13)
                    } else {
                        (mi as f64) * TAU / (m_len as f64)
                    };
                    let rad = r_inner * 0.42;
                    pos_x[u] = cx[ci] + rad * ang.cos();
                    pos_y[u] = cy[ci] + rad * ang.sin();
                } else if is_leaf[u] {
                    // Fan access leaves cleanly along the outward arc away from the global barycenter.
                    let frac = (mi as f64 + 0.5) / (m_len as f64) - 0.5;
                    let ang = base_out_ang + frac * (PI * 1.35);
                    let ring = r_inner * (0.68 + 0.22 * ((mi % 3) as f64 / 2.0));
                    pos_x[u] = cx[ci] + ring * ang.cos();
                    pos_y[u] = cy[ci] + ring * ang.sin();
                } else {
                    // Golden-angle interior spiral for internal nodes.
                    let frac = ((mi as f64) + 0.5) / (m_len as f64);
                    let rad = r_inner * 0.55 * frac.sqrt();
                    let ang = (mi as f64) * 2.399_963_229_728_653;
                    pos_x[u] = cx[ci] + rad * ang.cos();
                    pos_y[u] = cy[ci] + rad * ang.sin();
                }
            }
        }
        // Co-locate twins side-by-side at seed time (respecting warm-start anchors & pins).
        for &u in &c.members {
            if let Some((ax, ay)) = node_anchors[u] {
                pos_x[u] = ax;
                pos_y[u] = ay;
            }
        }
        for &u in &c.members {
            if let Some(v) = twins[u]
                && u < v
                && node_to_cluster[v] == ci
                && !is_pinned[u]
                && !is_pinned[v]
                && node_anchors[u].is_none()
                && node_anchors[v].is_none()
            {
                let mx = f64::midpoint(pos_x[u], pos_x[v]);
                let my = f64::midpoint(pos_y[u], pos_y[v]);
                // Vertically staggered placement keeps MLAG twins <= 76px apart while giving
                // their hostname pills clean vertical clearance with zero horizontal overlap.
                pos_x[u] = mx - 12.0;
                pos_y[u] = my - 34.0;
                pos_x[v] = mx + 12.0;
                pos_y[v] = my + 34.0;
            }
        }
    }

    // Stage 2: Barnes-Hut O(N log N) force-directed micro-refinement.
    let iters = if n <= 500 {
        60
    } else if n <= 1600 {
        28
    } else {
        16
    };
    run_barnes_hut_micro_solver(
        &mut pos_x,
        &mut pos_y,
        &node_to_cluster,
        &cx,
        &cy,
        &macro_radii,
        adj,
        twins,
        &is_leaf,
        node_anchors,
        is_pinned,
        (global_cx, global_cy),
        iters,
    );

    // Spatial-hash collision resolution + strict twin max-distance enforcement.
    resolve_node_collisions_spatial_hash(
        &mut pos_x,
        &mut pos_y,
        &node_to_cluster,
        &cx,
        &cy,
        &macro_radii,
        twins,
        is_pinned,
    );

    // Recompute actual enclosing radii around cluster members & separate any overlapping hulls.
    recompute_and_separate_clusters(
        raw_clusters,
        &mut pos_x,
        &mut pos_y,
        &mut cx,
        &mut cy,
        &mut macro_radii,
        is_pinned,
    );

    if has_any_pinned {
        // Re-verify zero overlaps between unpinned nodes and exact-locked pinned nodes after cluster shifts.
        resolve_node_collisions_spatial_hash(
            &mut pos_x,
            &mut pos_y,
            &node_to_cluster,
            &cx,
            &cy,
            &macro_radii,
            twins,
            is_pinned,
        );
    }

    // Normalize coordinates so top-left margin is clean (>= 120px) on cold layouts.
    if !has_any_anchors && !has_any_pinned {
        normalize_coordinates(&mut pos_x, &mut pos_y, &mut cx, &mut cy, &macro_radii);
    }

    for i in 0..n {
        nodes[i].x = pos_x[i];
        nodes[i].y = pos_y[i];
    }

    // Build VisualCluster list with padded convex hulls.
    build_visual_clusters(raw_clusters, nodes, &cx, &cy, &macro_radii)
}

fn place_macro_clusters(
    radii: &[f64],
    macro_edges: &[(usize, usize, f64)],
    cluster_anchors: &[Option<(f64, f64)>],
    cx: &mut [f64],
    cy: &mut [f64],
) {
    let k = radii.len();
    if k == 0 {
        return;
    }
    if k == 1 {
        if let Some((ax, ay)) = cluster_anchors[0] {
            cx[0] = ax;
            cy[0] = ay;
        } else {
            cx[0] = 0.0;
            cy[0] = 0.0;
        }
        return;
    }

    let has_any_anchors = cluster_anchors.iter().any(Option::is_some);
    let (anchor_mean_x, anchor_mean_y) = if has_any_anchors {
        let mut sx = 0.0_f64;
        let mut sy = 0.0_f64;
        let mut cnt = 0_usize;
        for a in cluster_anchors.iter().flatten() {
            sx += a.0;
            sy += a.1;
            cnt += 1;
        }
        (sx / (cnt.max(1) as f64), sy / (cnt.max(1) as f64))
    } else {
        (0.0, 0.0)
    };

    // Compute macro degree for deterministic hub-first golden-angle seeding.
    let mut deg = vec![0.0_f64; k];
    for &(a, b, w) in macro_edges {
        deg[a] += w;
        deg[b] += w;
    }
    let mut order: Vec<usize> = (0..k).collect();
    order.sort_by(|&a, &b| deg[b].total_cmp(&deg[a]).then_with(|| a.cmp(&b)));

    let avg_r = radii.iter().sum::<f64>() / (k as f64);
    let seed_step = avg_r * 2.4 + CLUSTER_MIN_GAP;
    for (rank, &ci) in order.iter().enumerate() {
        if let Some((ax, ay)) = cluster_anchors[ci] {
            cx[ci] = ax;
            cy[ci] = ay;
        } else if rank == 0 && !has_any_anchors {
            cx[ci] = 0.0;
            cy[ci] = 0.0;
        } else {
            let ang = (rank as f64) * 2.399_963_229_728_653;
            let dist = seed_step * ((rank + usize::from(has_any_anchors)) as f64).sqrt();
            cx[ci] = anchor_mean_x + dist * ang.cos();
            cy[ci] = anchor_mean_y + dist * ang.sin();
        }
    }

    // 80 iterations of Fruchterman-Reingold + disc-overlap repulsion (plus gentle anchor tether).
    let mut fx = vec![0.0_f64; k];
    let mut fy = vec![0.0_f64; k];
    let iters: u32 = if has_any_anchors { 36 } else { 80 };
    for iter in 0..iters {
        fx.fill(0.0);
        fy.fill(0.0);
        let temp = (1.0 - f64::from(iter) / f64::from(iters)).max(0.06);
        let max_step = if has_any_anchors {
            (avg_r * 0.45) * temp
        } else {
            (avg_r * 1.4) * temp
        };

        // Pairwise disc repulsion.
        for i in 0..k {
            for j in (i + 1)..k {
                let mut dx = cx[j] - cx[i];
                let mut dy = cy[j] - cy[i];
                let mut d = dx.hypot(dy);
                if d < 1e-3 {
                    dx = 1.0;
                    dy = 0.37 * ((i + j) as f64 + 1.0);
                    d = dx.hypot(dy);
                }
                let min_d = radii[i]
                    + radii[j]
                    + if has_any_anchors {
                        CLUSTER_MIN_GAP * 0.5
                    } else {
                        CLUSTER_MIN_GAP
                    };
                let rep = if d < min_d {
                    (min_d - d) * 1.8 + (min_d * min_d) / (d.max(20.0) * 1.2)
                } else if has_any_anchors {
                    0.0
                } else {
                    (min_d * min_d) / (d * d) * 18.0
                };
                if rep > 0.0 {
                    let ux = dx / d;
                    let uy = dy / d;
                    fx[i] -= ux * rep;
                    fy[i] -= uy * rep;
                    fx[j] += ux * rep;
                    fy[j] += uy * rep;
                }
            }
        }

        // Macro trunk spring attraction (skip pulling pairs of already-anchored clusters away from their warm-start anchors).
        for &(a, b, w) in macro_edges {
            if cluster_anchors[a].is_some() && cluster_anchors[b].is_some() {
                continue;
            }
            let dx = cx[b] - cx[a];
            let dy = cy[b] - cy[a];
            let d = dx.hypot(dy).max(1.0);
            let ideal = radii[a] + radii[b] + CLUSTER_MIN_GAP + 48.0;
            let pull = (d - ideal) * 0.14 * (1.0 + w.ln_1p() * 0.25);
            let ux = dx / d;
            let uy = dy / d;
            if cluster_anchors[a].is_none() {
                fx[a] += ux * pull;
                fy[a] += uy * pull;
            }
            if cluster_anchors[b].is_none() {
                fx[b] -= ux * pull;
                fy[b] -= uy * pull;
            }
        }

        // Warm-start mental-map tether (or gentle centering gravity on cold layouts).
        for i in 0..k {
            if let Some((ax, ay)) = cluster_anchors[i] {
                fx[i] += (ax - cx[i]) * 0.85;
                fy[i] += (ay - cy[i]) * 0.85;
            } else if !has_any_anchors {
                fx[i] -= cx[i] * 0.012;
                fy[i] -= cy[i] * 0.012;
            }
        }

        for i in 0..k {
            let mag = fx[i].hypot(fy[i]);
            if mag > 1e-6 {
                let step = mag.min(max_step);
                cx[i] += (fx[i] / mag) * step;
                cy[i] += (fy[i] / mag) * step;
            }
        }
    }

    // 2-opt angular swap pass around hub clusters on cold layouts (avoid flipping warm-started pods).
    if !has_any_anchors {
        optimize_macro_crossings_2opt(radii, macro_edges, cx, cy);
    }

    // Final deterministic disc-overlap guarantee pass.
    let final_gap = if has_any_anchors {
        CLUSTER_MIN_GAP * 0.5
    } else {
        CLUSTER_MIN_GAP
    };
    separate_discs(radii, cx, cy, final_gap);
}

#[derive(Clone, Copy)]
struct MacroSeg {
    u: usize,
    v: usize,
    ax: f64,
    ay: f64,
    bx: f64,
    by: f64,
    min_x: f64,
    max_x: f64,
    min_y: f64,
    max_y: f64,
}

impl MacroSeg {
    const fn from_endpoints(u: usize, v: usize, x: &[f64], y: &[f64]) -> Self {
        let (ax, ay, bx, by) = (x[u], y[u], x[v], y[v]);
        Self {
            u,
            v,
            ax,
            ay,
            bx,
            by,
            min_x: ax.min(bx),
            max_x: ax.max(bx),
            min_y: ay.min(by),
            max_y: ay.max(by),
        }
    }
}

fn macro_segs_cross(a: &MacroSeg, b: &MacroSeg) -> bool {
    if a.u == b.u || a.u == b.v || a.v == b.u || a.v == b.v {
        return false;
    }
    if a.max_x < b.min_x || b.max_x < a.min_x || a.max_y < b.min_y || b.max_y < a.min_y {
        return false;
    }
    segments_strictly_intersect((a.ax, a.ay), (a.bx, a.by), (b.ax, b.ay), (b.bx, b.by))
}

fn count_affected_crossings(
    affected: &[usize],
    segs: &[MacroSeg],
    in_affected: &[u32],
    stamp: u32,
) -> usize {
    if affected.is_empty() {
        return 0;
    }
    let mut u_min_x = f64::INFINITY;
    let mut u_max_x = f64::NEG_INFINITY;
    let mut u_min_y = f64::INFINITY;
    let mut u_max_y = f64::NEG_INFINITY;
    for &ei in affected {
        let s = &segs[ei];
        u_min_x = u_min_x.min(s.min_x);
        u_max_x = u_max_x.max(s.max_x);
        u_min_y = u_min_y.min(s.min_y);
        u_max_y = u_max_y.max(s.max_y);
    }

    let mut count = 0_usize;
    for ai in 0..affected.len() {
        let sa = &segs[affected[ai]];
        for &ej in &affected[(ai + 1)..] {
            if macro_segs_cross(sa, &segs[ej]) {
                count += 1;
            }
        }
    }
    for (e_idx, other) in segs.iter().enumerate() {
        if in_affected[e_idx] == stamp {
            continue;
        }
        if other.max_x < u_min_x
            || other.min_x > u_max_x
            || other.max_y < u_min_y
            || other.min_y > u_max_y
        {
            continue;
        }
        for &ei in affected {
            if macro_segs_cross(&segs[ei], other) {
                count += 1;
            }
        }
    }
    count
}

/// Minimizes macro-cluster trunk crossings via incremental `O(deg(u) + deg(v))`
/// 2-opt angular satellite swaps around hub clusters (supporting hubs up to
/// degree `128`).
pub fn optimize_macro_crossings_2opt(
    radii: &[f64],
    macro_edges: &[(usize, usize, f64)],
    cx: &mut [f64],
    cy: &mut [f64],
) {
    let k = radii.len();
    if k < 4 || macro_edges.len() < 3 {
        return;
    }

    let mut segs: Vec<MacroSeg> = macro_edges
        .iter()
        .map(|&(a, b, _)| MacroSeg::from_endpoints(a, b, cx, cy))
        .collect();
    let initial_raw: Vec<(usize, usize, f64, f64, f64, f64)> = segs
        .iter()
        .map(|s| (s.u, s.v, s.ax, s.ay, s.bx, s.by))
        .collect();
    let mut best_crossings = count_segment_crossings(&initial_raw);
    if best_crossings == 0 {
        return;
    }

    // Build neighbor sets and incident edge lists for O(deg(u) + deg(v)) swap deltas.
    let mut nbrs: Vec<Vec<usize>> = vec![Vec::new(); k];
    let mut inc_edges: Vec<Vec<usize>> = vec![Vec::new(); k];
    for (e_idx, &(a, b, _)) in macro_edges.iter().enumerate() {
        nbrs[a].push(b);
        nbrs[b].push(a);
        inc_edges[a].push(e_idx);
        inc_edges[b].push(e_idx);
    }

    let mut in_affected: Vec<u32> = vec![0; macro_edges.len()];
    let mut stamp = 0_u32;
    let mut affected: Vec<usize> = Vec::new();

    // For hub clusters with 3..=128 neighbors, try swapping satellite positions to reduce crossings.
    for hub in 0..k {
        if nbrs[hub].len() < 3 || nbrs[hub].len() > 128 {
            continue;
        }
        let mut sats = nbrs[hub].clone();
        sats.sort_by(|&a, &b| {
            let ang_a = (cy[a] - cy[hub]).atan2(cx[a] - cx[hub]);
            let ang_b = (cy[b] - cy[hub]).atan2(cx[b] - cx[hub]);
            ang_a.total_cmp(&ang_b)
        });
        let window = if sats.len() > 32 { 16 } else { sats.len() };
        for i in 0..sats.len() {
            let j_end = (i + 1 + window).min(sats.len());
            for j in (i + 1)..j_end {
                let u = sats[i];
                let v = sats[j];
                if u == v {
                    continue;
                }
                stamp = stamp.wrapping_add(1);
                if stamp == 0 {
                    in_affected.fill(0);
                    stamp = 1;
                }
                affected.clear();
                for &ei in &inc_edges[u] {
                    if in_affected[ei] != stamp {
                        in_affected[ei] = stamp;
                        affected.push(ei);
                    }
                }
                for &ei in &inc_edges[v] {
                    if in_affected[ei] != stamp {
                        in_affected[ei] = stamp;
                        affected.push(ei);
                    }
                }

                let before = count_affected_crossings(&affected, &segs, &in_affected, stamp);
                cx.swap(u, v);
                cy.swap(u, v);
                for &ei in &affected {
                    let (src, dst, _) = macro_edges[ei];
                    segs[ei] = MacroSeg::from_endpoints(src, dst, cx, cy);
                }
                let after = count_affected_crossings(&affected, &segs, &in_affected, stamp);
                if after < before {
                    best_crossings = best_crossings.saturating_sub(before - after);
                    if best_crossings == 0 {
                        return;
                    }
                } else {
                    cx.swap(u, v);
                    cy.swap(u, v);
                    for &ei in &affected {
                        let (src, dst, _) = macro_edges[ei];
                        segs[ei] = MacroSeg::from_endpoints(src, dst, cx, cy);
                    }
                }
            }
        }
    }
}

fn separate_discs(radii: &[f64], cx: &mut [f64], cy: &mut [f64], min_gap: f64) {
    let k = radii.len();
    for _pass in 0..24 {
        let mut moved = false;
        for i in 0..k {
            for j in (i + 1)..k {
                let mut dx = cx[j] - cx[i];
                let mut dy = cy[j] - cy[i];
                let mut d = dx.hypot(dy);
                let req = radii[i] + radii[j] + min_gap;
                if d < req {
                    if d < 1e-3 {
                        dx = 1.0;
                        dy = 0.25 * ((i + j) as f64 + 1.0);
                        d = dx.hypot(dy);
                    }
                    let push = (req - d) * 0.52;
                    let ux = dx / d;
                    let uy = dy / d;
                    cx[i] -= ux * push;
                    cy[i] -= uy * push;
                    cx[j] += ux * push;
                    cy[j] += uy * push;
                    moved = true;
                }
            }
        }
        if !moved {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Arena-Backed Barnes-Hut Quadtree (theta = 0.7)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct QuadNode {
    cx: f64,
    cy: f64,
    half: f64,
    mass: f64,
    com_x: f64,
    com_y: f64,
    body: Option<usize>,
    children: [usize; 4],
}

impl QuadNode {
    const fn empty(cx: f64, cy: f64, half: f64) -> Self {
        Self {
            cx,
            cy,
            half,
            mass: 0.0,
            com_x: 0.0,
            com_y: 0.0,
            body: None,
            children: [0; 4],
        }
    }

    const fn is_leaf(&self) -> bool {
        self.children[0] == 0
            && self.children[1] == 0
            && self.children[2] == 0
            && self.children[3] == 0
    }
}

struct BarnesHutTree {
    arena: Vec<QuadNode>,
}

impl BarnesHutTree {
    fn build(xs: &[f64], ys: &[f64]) -> Self {
        let mut min_x = f64::INFINITY;
        let mut max_x = f64::NEG_INFINITY;
        let mut min_y = f64::INFINITY;
        let mut max_y = f64::NEG_INFINITY;
        for (&x, &y) in xs.iter().zip(ys.iter()) {
            min_x = min_x.min(x);
            max_x = max_x.max(x);
            min_y = min_y.min(y);
            max_y = max_y.max(y);
        }
        let cx = f64::midpoint(min_x, max_x);
        let cy = f64::midpoint(min_y, max_y);
        let half = (0.5 * (max_x - min_x).max(max_y - min_y)).max(10.0) + 10.0;

        let mut tree = Self {
            arena: Vec::with_capacity(xs.len() * 4),
        };
        tree.arena.push(QuadNode::empty(cx, cy, half));
        for i in 0..xs.len() {
            tree.insert(0, i, xs[i], ys[i], xs, ys, 0);
        }
        tree
    }

    fn quadrant(node: &QuadNode, x: f64, y: f64) -> usize {
        let east = usize::from(x >= node.cx);
        let south = usize::from(y >= node.cy);
        (south << 1) | east
    }

    fn child_bounds(node: &QuadNode, q: usize) -> (f64, f64, f64) {
        let h = node.half * 0.5;
        let cx = if (q & 1) != 0 {
            node.cx + h
        } else {
            node.cx - h
        };
        let cy = if (q & 2) != 0 {
            node.cy + h
        } else {
            node.cy - h
        };
        (cx, cy, h)
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        node_idx: usize,
        body_idx: usize,
        x: f64,
        y: f64,
        xs: &[f64],
        ys: &[f64],
        depth: usize,
    ) {
        let prev_mass = self.arena[node_idx].mass;
        let new_mass = prev_mass + 1.0;
        self.arena[node_idx].com_x = (self.arena[node_idx].com_x * prev_mass + x) / new_mass;
        self.arena[node_idx].com_y = (self.arena[node_idx].com_y * prev_mass + y) / new_mass;
        self.arena[node_idx].mass = new_mass;

        if depth >= QUADTREE_MAX_DEPTH {
            return;
        }

        if self.arena[node_idx].is_leaf() {
            if let Some(existing) = self.arena[node_idx].body {
                if (xs[existing] - x).abs() < 1e-4 && (ys[existing] - y).abs() < 1e-4 {
                    return;
                }
                self.arena[node_idx].body = None;
                let base_node = self.arena[node_idx];
                let q_ex = Self::quadrant(&base_node, xs[existing], ys[existing]);
                let ex_child = self.ensure_child(node_idx, q_ex);
                self.insert(
                    ex_child,
                    existing,
                    xs[existing],
                    ys[existing],
                    xs,
                    ys,
                    depth + 1,
                );

                let q_new = Self::quadrant(&base_node, x, y);
                let new_child = self.ensure_child(node_idx, q_new);
                self.insert(new_child, body_idx, x, y, xs, ys, depth + 1);
            } else {
                self.arena[node_idx].body = Some(body_idx);
            }
        } else {
            let base_node = self.arena[node_idx];
            let q = Self::quadrant(&base_node, x, y);
            let child = self.ensure_child(node_idx, q);
            self.insert(child, body_idx, x, y, xs, ys, depth + 1);
        }
    }

    fn ensure_child(&mut self, parent_idx: usize, q: usize) -> usize {
        let existing = self.arena[parent_idx].children[q];
        if existing != 0 {
            return existing;
        }
        let (cx, cy, half) = Self::child_bounds(&self.arena[parent_idx], q);
        let idx = self.arena.len();
        self.arena.push(QuadNode::empty(cx, cy, half));
        self.arena[parent_idx].children[q] = idx;
        idx
    }

    fn compute_repulsion(&self, body_idx: usize, x: f64, y: f64, charge: f64) -> (f64, f64) {
        let mut fx = 0.0_f64;
        let mut fy = 0.0_f64;
        let mut stack: Vec<usize> = Vec::with_capacity(64);
        stack.push(0);

        while let Some(idx) = stack.pop() {
            let node = &self.arena[idx];
            if node.mass <= 0.0 || node.body == Some(body_idx) {
                continue;
            }
            let dx = x - node.com_x;
            let dy = y - node.com_y;
            let dist_sq = dx * dx + dy * dy + 25.0;
            let dist = dist_sq.sqrt();
            if node.is_leaf() || (node.half * 2.0) / dist < BARNES_HUT_THETA {
                let f = (charge * node.mass) / dist_sq;
                fx += (dx / dist) * f;
                fy += (dy / dist) * f;
            } else {
                for &ch in &node.children {
                    if ch != 0 {
                        stack.push(ch);
                    }
                }
            }
        }
        (fx, fy)
    }
}

#[allow(clippy::too_many_arguments)]
fn run_barnes_hut_micro_solver(
    pos_x: &mut [f64],
    pos_y: &mut [f64],
    node_to_cluster: &[usize],
    cx: &[f64],
    cy: &[f64],
    radii: &[f64],
    adj: &[Vec<(usize, f64)>],
    twins: &[Option<usize>],
    is_leaf: &[bool],
    node_anchors: &[Option<(f64, f64)>],
    is_pinned: &[bool],
    global_center: (f64, f64),
    iters: usize,
) {
    const K_ANCHOR: f64 = 0.06;
    let n = pos_x.len();
    let mut fx = vec![0.0_f64; n];
    let mut fy = vec![0.0_f64; n];
    let charge = 18_000.0_f64;

    let has_any_anchors = node_anchors.iter().any(Option::is_some);
    let effective_iters = if has_any_anchors {
        iters.min(24)
    } else {
        iters
    };
    let base_step = if has_any_anchors { 24.0 } else { 72.0 };

    for iter in 0..effective_iters {
        fx.fill(0.0);
        fy.fill(0.0);
        let cooling = (1.0 - (iter as f64) / (effective_iters as f64)).max(0.08);
        let max_step = base_step * cooling;

        // 1. Barnes-Hut O(N log N) repulsion.
        let qt = BarnesHutTree::build(pos_x, pos_y);
        for i in 0..n {
            if is_pinned[i] {
                continue;
            }
            let (rx, ry) = qt.compute_repulsion(i, pos_x[i], pos_y[i], charge);
            fx[i] += rx;
            fy[i] += ry;
        }

        // 2. Hooke springs + hard twin springs.
        for (u, nbrs) in adj.iter().enumerate() {
            let cu = node_to_cluster[u];
            for &(v, w) in nbrs {
                if u >= v {
                    continue;
                }
                let cv = node_to_cluster[v];
                let dx = pos_x[v] - pos_x[u];
                let dy = pos_y[v] - pos_y[u];
                let d = dx.hypot(dy).max(1.0);
                let (rest, k_spring) = if twins[u] == Some(v) {
                    (TWIN_REST_LENGTH, 0.38)
                } else if cu == cv {
                    (168.0, 0.065 * (1.0 + w.ln_1p() * 0.18))
                } else {
                    // Gentle inter-cluster gateway orientation pull (does not rip nodes out of discs).
                    (radii[cu] + radii[cv], 0.012)
                };
                let f = (d - rest) * k_spring;
                let ux = dx / d;
                let uy = dy / d;
                if !is_pinned[u] {
                    fx[u] += ux * f;
                    fy[u] += uy * f;
                }
                if !is_pinned[v] {
                    fx[v] -= ux * f;
                    fy[v] -= uy * f;
                }
            }
        }

        // 3. Cluster centroid gravity + outward radial leaf bias + warm-start anchor tether.
        for i in 0..n {
            if is_pinned[i] {
                continue;
            }
            let ci = node_to_cluster[i];
            let dx = cx[ci] - pos_x[i];
            let dy = cy[ci] - pos_y[i];
            fx[i] += dx * 0.075;
            fy[i] += dy * 0.075;

            if let Some((ax, ay)) = node_anchors[i] {
                fx[i] += (ax - pos_x[i]) * K_ANCHOR;
                fy[i] += (ay - pos_y[i]) * K_ANCHOR;
            }

            if is_leaf[i] && node_anchors[i].is_none() {
                let odx = cx[ci] - global_center.0;
                let ody = cy[ci] - global_center.1;
                let od = odx.hypot(ody);
                if od > 1e-3 {
                    fx[i] += (odx / od) * 14.0;
                    fy[i] += (ody / od) * 14.0;
                }
            }
        }

        // 4. Integrate & soft-clamp inside cluster disc so cluster hulls stay clean.
        for i in 0..n {
            if is_pinned[i] {
                continue;
            }
            let mag = fx[i].hypot(fy[i]);
            if mag > 1e-6 {
                let step = mag.min(max_step);
                pos_x[i] += (fx[i] / mag) * step;
                pos_y[i] += (fy[i] / mag) * step;
            }
            let ci = node_to_cluster[i];
            let max_r = (radii[ci] - CLUSTER_HULL_PADDING - 12.0).max(16.0);
            let dx = pos_x[i] - cx[ci];
            let dy = pos_y[i] - cy[ci];
            let d = dx.hypot(dy);
            if d > max_r {
                pos_x[i] = cx[ci] + (dx / d) * max_r;
                pos_y[i] = cy[ci] + (dy / d) * max_r;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_node_collisions_spatial_hash(
    pos_x: &mut [f64],
    pos_y: &mut [f64],
    node_to_cluster: &[usize],
    cx: &[f64],
    cy: &[f64],
    radii: &[f64],
    twins: &[Option<usize>],
    is_pinned: &[bool],
) {
    let n = pos_x.len();
    let cell = NODE_MIN_SEP_X;
    for _pass in 0..24 {
        let mut grid: BTreeMap<(i64, i64), Vec<usize>> = BTreeMap::new();
        for i in 0..n {
            let gx = (pos_x[i] / cell).floor() as i64;
            let gy = (pos_y[i] / cell).floor() as i64;
            grid.entry((gx, gy)).or_default().push(i);
        }
        let mut any_moved = false;
        for i in 0..n {
            let gx = (pos_x[i] / cell).floor() as i64;
            let gy = (pos_y[i] / cell).floor() as i64;
            for dx_c in -1..=1 {
                for dy_c in -1..=1 {
                    let Some(bucket) = grid.get(&(gx + dx_c, gy + dy_c)) else {
                        continue;
                    };
                    for &j in bucket {
                        if j <= i {
                            continue;
                        }
                        if is_pinned[i] && is_pinned[j] {
                            continue;
                        }
                        let mut dx = pos_x[j] - pos_x[i];
                        let mut dy = pos_y[j] - pos_y[i];
                        let is_twin_pair = twins[i] == Some(j);
                        if is_twin_pair {
                            let mut d = dx.hypot(dy);
                            if d < TWIN_MIN_SEPARATION {
                                if d < 1e-3 {
                                    dx = 1.0;
                                    dy = 0.65;
                                    d = dx.hypot(dy);
                                }
                                let push = (TWIN_MIN_SEPARATION - d) * 0.52;
                                let ux = dx / d;
                                let uy = dy / d;
                                if is_pinned[i] {
                                    pos_x[j] += ux * push * 2.0;
                                    pos_y[j] += uy * push * 2.0;
                                } else if is_pinned[j] {
                                    pos_x[i] -= ux * push * 2.0;
                                    pos_y[i] -= uy * push * 2.0;
                                } else {
                                    pos_x[i] -= ux * push;
                                    pos_y[i] -= uy * push;
                                    pos_x[j] += ux * push;
                                    pos_y[j] += uy * push;
                                }
                                any_moved = true;
                            }
                        } else {
                            // Elliptical separation preserves horizontal hostname pill clearance
                            // (NODE_MIN_SEP_X) and vertical glyph+subtitle clearance (NODE_MIN_SEP_Y).
                            let nx = dx / NODE_MIN_SEP_X;
                            let ny = dy / NODE_MIN_SEP_Y;
                            let mut e_dist = nx.hypot(ny);
                            if e_dist < 1.0 {
                                if e_dist < 1e-3 {
                                    dx = NODE_MIN_SEP_X;
                                    dy = 0.35 * NODE_MIN_SEP_Y * (((i + j) % 5) as f64 + 1.0);
                                    e_dist = (dx / NODE_MIN_SEP_X).hypot(dy / NODE_MIN_SEP_Y);
                                }
                                let overlap = (1.0 - e_dist) * 0.52;
                                let push_x = (dx / e_dist) * overlap;
                                let push_y = (dy / e_dist) * overlap;
                                if is_pinned[i] {
                                    pos_x[j] += push_x * 2.0;
                                    pos_y[j] += push_y * 2.0;
                                } else if is_pinned[j] {
                                    pos_x[i] -= push_x * 2.0;
                                    pos_y[i] -= push_y * 2.0;
                                } else {
                                    pos_x[i] -= push_x;
                                    pos_y[i] -= push_y;
                                    pos_x[j] += push_x;
                                    pos_y[j] += push_y;
                                }
                                any_moved = true;
                            }
                        }
                    }
                }
            }
        }
        // Keep MLAG twins tightly paired (<= TWIN_MAX_DISTANCE, >= TWIN_MIN_SEPARATION).
        for (u, partner) in twins.iter().enumerate() {
            if let Some(v) = *partner
                && u < v
                && !(is_pinned[u] && is_pinned[v])
            {
                let dx = pos_x[v] - pos_x[u];
                let dy = pos_y[v] - pos_y[u];
                let d = dx.hypot(dy);
                if d > TWIN_MAX_DISTANCE {
                    let excess = (d - TWIN_REST_LENGTH) * 0.5;
                    let ux = dx / d;
                    let uy = dy / d;
                    if is_pinned[u] {
                        pos_x[v] -= ux * excess * 2.0;
                        pos_y[v] -= uy * excess * 2.0;
                    } else if is_pinned[v] {
                        pos_x[u] += ux * excess * 2.0;
                        pos_y[u] += uy * excess * 2.0;
                    } else {
                        pos_x[u] += ux * excess;
                        pos_y[u] += uy * excess;
                        pos_x[v] -= ux * excess;
                        pos_y[v] -= uy * excess;
                    }
                    any_moved = true;
                }
            }
        }
        // Re-clamp unpinned nodes inside cluster discs.
        for i in 0..n {
            if is_pinned[i] {
                continue;
            }
            let ci = node_to_cluster[i];
            let max_r = (radii[ci] - CLUSTER_HULL_PADDING - 10.0).max(16.0);
            let dx = pos_x[i] - cx[ci];
            let dy = pos_y[i] - cy[ci];
            let d = dx.hypot(dy);
            if d > max_r {
                pos_x[i] = cx[ci] + (dx / d) * max_r;
                pos_y[i] = cy[ci] + (dy / d) * max_r;
            }
        }
        if !any_moved {
            break;
        }
    }
}

fn recompute_and_separate_clusters(
    raw_clusters: &[RawCluster],
    pos_x: &mut [f64],
    pos_y: &mut [f64],
    cx: &mut [f64],
    cy: &mut [f64],
    radii: &mut [f64],
    is_pinned: &[bool],
) {
    for (ci, c) in raw_clusters.iter().enumerate() {
        if c.members.is_empty() {
            continue;
        }
        let mx = c.members.iter().map(|&u| pos_x[u]).sum::<f64>() / (c.members.len() as f64);
        let my = c.members.iter().map(|&u| pos_y[u]).sum::<f64>() / (c.members.len() as f64);
        cx[ci] = mx;
        cy[ci] = my;
        let max_d = c
            .members
            .iter()
            .map(|&u| (pos_x[u] - mx).hypot(pos_y[u] - my))
            .fold(0.0_f64, f64::max);
        radii[ci] = max_d + CLUSTER_HULL_PADDING + 8.0;
    }

    let old_cx = cx.to_vec();
    let old_cy = cy.to_vec();
    separate_discs(radii, cx, cy, CLUSTER_MIN_GAP * 0.5);

    // Shift unpinned member nodes rigidly by their cluster's delta so intra-cluster geometry stays exact.
    for (ci, c) in raw_clusters.iter().enumerate() {
        let dx = cx[ci] - old_cx[ci];
        let dy = cy[ci] - old_cy[ci];
        if dx.abs() > 1e-6 || dy.abs() > 1e-6 {
            for &u in &c.members {
                if !is_pinned[u] {
                    pos_x[u] += dx;
                    pos_y[u] += dy;
                }
            }
        }
    }
}

fn normalize_coordinates(
    pos_x: &mut [f64],
    pos_y: &mut [f64],
    cx: &mut [f64],
    cy: &mut [f64],
    radii: &[f64],
) {
    let mut min_x = f64::INFINITY;
    let mut min_y = f64::INFINITY;
    for (&x, &y) in pos_x.iter().zip(pos_y.iter()) {
        min_x = min_x.min(x - CLUSTER_HULL_PADDING);
        min_y = min_y.min(y - CLUSTER_HULL_PADDING);
    }
    for ((&x, &y), &r) in cx.iter().zip(cy.iter()).zip(radii.iter()) {
        min_x = min_x.min(x - r);
        min_y = min_y.min(y - r);
    }
    let shift_x = 120.0 - min_x;
    let shift_y = 120.0 - min_y;
    for x in pos_x.iter_mut() {
        *x += shift_x;
    }
    for y in pos_y.iter_mut() {
        *y += shift_y;
    }
    for x in cx.iter_mut() {
        *x += shift_x;
    }
    for y in cy.iter_mut() {
        *y += shift_y;
    }
}

fn build_visual_clusters(
    raw_clusters: &[RawCluster],
    nodes: &[VisualNode],
    cx: &[f64],
    cy: &[f64],
    radii: &[f64],
) -> Vec<VisualCluster> {
    raw_clusters
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.members.is_empty())
        .map(|(ci, c)| {
            let pts: Vec<(f64, f64)> = c
                .members
                .iter()
                .map(|&u| (nodes[u].x, nodes[u].y))
                .collect();
            let hull = compute_convex_hull_padded(&pts, CLUSTER_HULL_PADDING);
            let mut member_ids: Vec<String> =
                c.members.iter().map(|&u| nodes[u].id.clone()).collect();
            member_ids.sort();
            VisualCluster {
                id: c.id.clone(),
                label: c.label.clone(),
                kind: c.kind.clone(),
                member_ids,
                cx: cx[ci],
                cy: cy[ci],
                radius: radii[ci],
                hull,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Radial Hub-and-Spoke Layout (Concentric Rings by Architectural Tier)
// ---------------------------------------------------------------------------

fn run_radial_hub_spoke_layout(
    nodes: &mut [VisualNode],
    raw_clusters: &[RawCluster],
    adj: &[Vec<(usize, f64)>],
    twins: &[Option<usize>],
    node_anchors: &[Option<(f64, f64)>],
    is_pinned: &[bool],
) -> Vec<VisualCluster> {
    let n = nodes.len();
    let k = raw_clusters.len();
    let has_any_pinned = is_pinned.iter().any(|&p| p);
    let mut node_to_cluster = vec![0_usize; n];
    for (ci, c) in raw_clusters.iter().enumerate() {
        for &m in &c.members {
            node_to_cluster[m] = ci;
            nodes[m].cluster_id = Some(c.id.clone());
        }
    }

    // Order clusters by minimum member tier (Core in center, Distribution middle, Access outer).
    let mut cluster_order: Vec<usize> = (0..k).collect();
    cluster_order.sort_by(|&a, &b| {
        let min_ta = raw_clusters[a]
            .members
            .iter()
            .map(|&u| nodes[u].tier)
            .min()
            .unwrap_or(4);
        let min_tb = raw_clusters[b]
            .members
            .iter()
            .map(|&u| nodes[u].tier)
            .min()
            .unwrap_or(4);
        min_ta
            .cmp(&min_tb)
            .then_with(|| {
                raw_clusters[b]
                    .members
                    .len()
                    .cmp(&raw_clusters[a].members.len())
            })
            .then_with(|| a.cmp(&b))
    });

    let mut cx = vec![0.0_f64; k];
    let mut cy = vec![0.0_f64; k];
    let mut radii: Vec<f64> = raw_clusters
        .iter()
        .map(|c| cluster_disc_radius(c.members.len()))
        .collect();

    // Place core cluster at center (0, 0) and distribute remaining clusters in concentric rings.
    if let Some(&core_ci) = cluster_order.first() {
        cx[core_ci] = 0.0;
        cy[core_ci] = 0.0;
    }
    let rest = &cluster_order[1.min(cluster_order.len())..];
    if !rest.is_empty() {
        let mut placed = 0_usize;
        let mut ring_radius = radii[cluster_order[0]] + 320.0;
        while placed < rest.len() {
            let max_r = rest[placed..]
                .iter()
                .map(|&ci| radii[ci])
                .fold(60.0_f64, f64::max);
            let circumference = TAU * ring_radius;
            let slots = ((circumference / (max_r * 2.3 + CLUSTER_MIN_GAP)).floor() as usize)
                .max(3)
                .min(rest.len() - placed);
            for s in 0..slots {
                let ci = rest[placed + s];
                let ang = (s as f64) * TAU / (slots as f64) - PI / 2.0;
                cx[ci] = ring_radius * ang.cos();
                cy[ci] = ring_radius * ang.sin();
            }
            placed += slots;
            ring_radius += max_r * 2.2 + CLUSTER_MIN_GAP + 60.0;
        }
    }

    // Place nodes inside each cluster radially by tier (inner tiers closer to origin, leaves outward).
    let mut pos_x = vec![0.0_f64; n];
    let mut pos_y = vec![0.0_f64; n];
    let mut placed_twins: BTreeSet<usize> = BTreeSet::new();

    for (ci, c) in raw_clusters.iter().enumerate() {
        let mut members = c.members.clone();
        members.sort_by(|&a, &b| {
            nodes[a]
                .tier
                .cmp(&nodes[b].tier)
                .then_with(|| adj[b].len().cmp(&adj[a].len()))
                .then_with(|| nodes[a].id.cmp(&nodes[b].id))
        });
        let r_inner = (radii[ci] - CLUSTER_HULL_PADDING - 14.0).max(16.0);
        let base_ang = if cx[ci].hypot(cy[ci]) > 1e-3 {
            cy[ci].atan2(cx[ci])
        } else {
            0.0
        };
        let m_len = members.len();
        for (mi, &u) in members.iter().enumerate() {
            if placed_twins.contains(&u) {
                continue;
            }
            if m_len == 1 {
                pos_x[u] = cx[ci];
                pos_y[u] = cy[ci];
                continue;
            }
            let frac = (mi as f64) / (m_len as f64);
            let ring = r_inner * (0.25 + 0.72 * frac.sqrt());
            let ang = base_ang + (mi as f64) * 2.399_963_229_728_653;
            pos_x[u] = cx[ci] + ring * ang.cos();
            pos_y[u] = cy[ci] + ring * ang.sin();
            if let Some(v) = twins[u]
                && node_to_cluster[v] == ci
                && !placed_twins.contains(&v)
            {
                pos_x[v] = pos_x[u] + TWIN_REST_LENGTH * 0.9;
                pos_y[v] = pos_y[u];
                placed_twins.insert(v);
            }
        }
    }

    for i in 0..n {
        if is_pinned[i]
            && let Some((ax, ay)) = node_anchors[i]
        {
            pos_x[i] = ax;
            pos_y[i] = ay;
        }
    }

    resolve_node_collisions_spatial_hash(
        &mut pos_x,
        &mut pos_y,
        &node_to_cluster,
        &cx,
        &cy,
        &radii,
        twins,
        is_pinned,
    );
    recompute_and_separate_clusters(
        raw_clusters,
        &mut pos_x,
        &mut pos_y,
        &mut cx,
        &mut cy,
        &mut radii,
        is_pinned,
    );
    if !has_any_pinned {
        normalize_coordinates(&mut pos_x, &mut pos_y, &mut cx, &mut cy, &radii);
    }

    for i in 0..n {
        nodes[i].x = pos_x[i];
        nodes[i].y = pos_y[i];
    }

    build_visual_clusters(raw_clusters, nodes, &cx, &cy, &radii)
}
