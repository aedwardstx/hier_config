//! `VisualGraph` builder implementing all 6 semantic lenses, symmetry folding,
//! Cone-of-Influence extraction, and deterministic coordinates.

use std::collections::{BTreeMap, BTreeSet};

use hier_config_auditors::SiteSymmetryQuestion;
use hier_config_questions::Network;
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

use crate::flow_overlay::{TRANSIT_EXPAND_PREFIX, parse_transit_pinned_devices};
use crate::force_layout::{assign_compound_layout, assign_compound_layout_with_anchors};
use crate::model::{
    EdgeStatus, GraphOptions, LARGE_FLEET_FOLD_THRESHOLD, LayoutMode, LazyDeviceSummary, Lens,
    MAX_AUTO_FOLD_NODES, NodeKind, VisualCluster, VisualEdge, VisualGraph, VisualGraphStats,
    VisualGroup, VisualNode, VizError,
};

mod folding;
mod layout;
mod lenses;
mod nodes;

use folding::{
    apply_auto_cohort_folding, apply_auto_fold_caps, apply_coi_pruning, apply_element_cap,
    apply_leaf_fan_folding, apply_symmetry_folding, bundle_parallel_edges, filter_mgmt_plane,
};
use layout::{apply_group_by, assign_deterministic_layout};
use lenses::build_lens_edges_and_groups;
use nodes::{build_base_nodes, infer_lazy_device_tier};
pub(crate) use nodes::{extract_site_pod, tier_explanation_for, tier_label_for};

pub(super) const BARYCENTER_TIER_LIMIT: usize = 60;
pub(super) const MAX_COHORT_SAMPLE_MEMBERS: usize = 40;

pub(super) type CohortKey = (String, String, String);

#[allow(clippy::too_many_arguments)]
pub(super) fn make_node(
    id: String,
    label: String,
    kind: NodeKind,
    role: impl Into<String>,
    tier: u8,
    tier_reason: impl Into<String>,
    site_pod: Option<String>,
    epistemic_verdict: impl Into<String>,
    metadata: BTreeMap<String, String>,
) -> VisualNode {
    VisualNode {
        id,
        label,
        kind,
        platform: None,
        role: role.into(),
        tier,
        group_rank: u16::from(tier),
        tier_label: tier_label_for(tier).to_string(),
        tier_reason: tier_reason.into(),
        site_pod,
        cluster_id: None,
        x: 0.0,
        y: 0.0,
        epistemic_verdict: epistemic_verdict.into(),
        unknown_count: 0,
        folded_count: 1,
        folded_members: Vec::new(),
        is_snowflake: false,
        snowflake_diffs: Vec::new(),
        metadata,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn make_cohort_node(
    id: String,
    label: String,
    platform: Option<String>,
    role: impl Into<String>,
    tier: u8,
    tier_reason: impl Into<String>,
    site_pod: Option<String>,
    unknown_count: usize,
    verdict: Option<&str>,
    folded_count: usize,
    folded_members: Vec<String>,
    metadata: BTreeMap<String, String>,
) -> VisualNode {
    let verdict_s = verdict.unwrap_or(if unknown_count == 0 {
        "proven"
    } else {
        "conditional"
    });
    let mut node = make_node(
        id,
        label,
        NodeKind::FoldedCohort,
        role,
        tier,
        tier_reason,
        site_pod,
        verdict_s,
        metadata,
    );
    node.platform = platform;
    node.unknown_count = unknown_count;
    node.folded_count = folded_count;
    node.folded_members = folded_members;
    node
}

#[allow(clippy::too_many_arguments)]
pub(super) fn make_edge(
    id: String,
    source: String,
    target: String,
    source_iface: Option<String>,
    target_iface: Option<String>,
    label: String,
    protocol: &str,
    status: EdgeStatus,
    bidirectional: bool,
    metadata: BTreeMap<String, String>,
) -> VisualEdge {
    VisualEdge {
        id,
        source,
        target,
        source_iface,
        target_iface,
        label,
        protocol: protocol.to_string(),
        status,
        bidirectional,
        bundle_count: 1,
        bundled_items: Vec::new(),
        metadata,
    }
}

pub(super) const SVI_PREFIXES: &[&str] = &["vlan", "irb", "bvi"];

pub(super) fn is_svi_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SVI_PREFIXES.iter().any(|p| lower.starts_with(p))
}

pub(super) fn site_prefix_of(id: &str) -> &str {
    id.split_once('-').map_or(id, |(prefix, _)| prefix)
}

pub(super) fn build_node_index(nodes: &[VisualNode]) -> BTreeMap<&str, usize> {
    nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect()
}

pub(super) fn extend_kv(
    map: &mut BTreeMap<String, String>,
    pairs: impl IntoIterator<Item = (&'static str, String)>,
) {
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
}

pub(super) fn rank_cohorts<T>(cohorts: BTreeMap<CohortKey, Vec<T>>) -> Vec<(CohortKey, Vec<T>)> {
    let mut ranked: Vec<(CohortKey, Vec<T>)> = cohorts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    ranked
}

pub(super) fn insert_nonempty(map: &mut BTreeMap<String, String>, key: &str, val: String) {
    if !val.is_empty() {
        map.insert(key.to_string(), val);
    }
}

pub(super) fn kv_map(
    pairs: impl IntoIterator<Item = (&'static str, String)>,
) -> BTreeMap<String, String> {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

pub(super) fn make_tail_cohort_node(
    reason: &str,
    unknown_count: usize,
    verdict: Option<&str>,
    tail_count: usize,
    tail_samples: Vec<String>,
    lazy: bool,
) -> VisualNode {
    let mut metadata = kv_map([
        ("cohort_id", "other_fleet".to_string()),
        ("member_count", tail_count.to_string()),
    ]);
    if lazy {
        metadata.insert("hydration".to_string(), "lazy".to_string());
    }
    make_cohort_node(
        "cohort:other_fleet".to_string(),
        format!("Other Sites (×{tail_count})"),
        None,
        "cohort",
        3,
        reason,
        None,
        unknown_count,
        verdict,
        tail_count,
        tail_samples,
        metadata,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn finalize_visual_graph(
    opts: &GraphOptions,
    layout_mode: LayoutMode,
    total_devices: usize,
    folded: bool,
    auto_folded: bool,
    folded_cohorts: usize,
    truncated: bool,
    hidden_mgmt_edges: usize,
    hidden_mgmt_nodes: usize,
    nodes: Vec<VisualNode>,
    edges: Vec<VisualEdge>,
    groups: Vec<VisualGroup>,
    clusters: Vec<VisualCluster>,
) -> VisualGraph {
    let snowflake_count = nodes.iter().filter(|n| n.is_snowflake).count();
    let stats = VisualGraphStats {
        total_devices,
        visible_nodes: nodes.len(),
        visible_edges: edges.len(),
        folded_cohorts,
        snowflake_count,
        truncated,
        hidden_mgmt_edges,
        hidden_mgmt_nodes,
    };
    VisualGraph {
        lens: opts.lens,
        group_by: opts.group_by,
        layout_mode,
        include_mgmt: opts.include_mgmt,
        folded,
        auto_folded,
        coi_roots: opts.coi_nodes.clone(),
        nodes,
        edges,
        groups,
        clusters,
        string_table: Vec::new(),
        stats,
    }
}

fn normalize_user_regex(pattern: &str) -> Option<String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("(?") {
        Some(trimmed.to_string())
    } else {
        Some(format!("(?i){trimmed}"))
    }
}

/// Returns `true` when `device_id` matches the user-supplied `pattern` regex
/// (case-insensitive unless explicit `(?...)` flags are provided).
///
/// Falls back to case-insensitive substring matching if `pattern` is incomplete/invalid
/// regex syntax, and returns `true` for empty patterns.
#[must_use]
pub fn regex_matches_device(pattern: &str, device_id: &str) -> bool {
    let Some(norm) = normalize_user_regex(pattern) else {
        return true;
    };
    if let Some(re) = hier_config_core::regex_cache::regex(&norm) {
        return re.is_match(device_id);
    }
    device_id
        .to_ascii_lowercase()
        .contains(&pattern.trim().to_ascii_lowercase())
}

/// Extracts a normalized custom cohort key from `device_id` using `cohort_regex`.
///
/// Uses capture group 1 when present (e.g. `^([a-z]{2,4})-` -> `"ar"`), falling back
/// to the full match (group 0). Returns `None` if `cohort_regex` is empty, invalid,
/// or does not match `device_id`.
#[must_use]
pub fn extract_cohort_key(cohort_regex: &str, device_id: &str) -> Option<String> {
    let norm = normalize_user_regex(cohort_regex)?;
    let re = hier_config_core::regex_cache::regex(&norm)?;
    let caps = re.captures(device_id)?;
    let m = caps.get(1).or_else(|| caps.get(0))?;
    let key = m.as_str().trim().to_ascii_lowercase();
    (!key.is_empty()).then_some(key)
}

/// Projects a [`Network`] into a deterministic [`VisualGraph`].
///
/// # Errors
///
/// Returns [`VizError::SnapshotError`] if lazy snapshot hydration fails.
pub fn build_visual_graph(network: &Network, opts: &GraphOptions) -> Result<VisualGraph, VizError> {
    let snapshot = network
        .preload()
        .map_err(|err| VizError::SnapshotError(err.to_string()))?;
    Ok(build_visual_graph_from_snapshot(&snapshot, opts))
}

/// Projects an already-hydrated [`NetworkSnapshot`] into a deterministic [`VisualGraph`].
pub fn build_visual_graph_from_snapshot(
    snapshot: &NetworkSnapshot,
    opts: &GraphOptions,
) -> VisualGraph {
    let topology = snapshot.synthesize();
    build_visual_graph_from_topology(snapshot, &topology, opts)
}

/// Builds the ungrouped base device and host [`VisualNode`] list for `snapshot`
/// (without site symmetry annotations), suitable for caching across `Group By`,
/// `Lens`, and `include_mgmt` switches on large expanded cohorts.
#[must_use]
pub fn build_base_device_nodes(snapshot: &NetworkSnapshot) -> Vec<VisualNode> {
    build_base_nodes(snapshot, None)
}

/// Projects an already-hydrated [`NetworkSnapshot`] and pre-synthesized [`SynthesizedTopology`]
/// into a deterministic [`VisualGraph`] without re-running topology synthesis.
pub fn build_visual_graph_from_topology(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    opts: &GraphOptions,
) -> VisualGraph {
    build_visual_graph_from_cached(snapshot, topology, None, opts)
}

/// Layout-independent Stage-1 lens projection produced by [`build_lens_graph_core`].
///
/// Caching `Arc<LensGraphCore>` across `GroupBy` and `LayoutMode` toggles allows
/// [`project_from_lens_core`] to re-group and re-lay out the scene in `< 5 ms`
/// without re-running topology/BGP/OSPF/lens synthesis or `SiteSymmetryQuestion`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct LensGraphCore {
    /// Semantic lens projected into this core.
    pub lens: Lens,
    /// Whether Management/OOB plane links and pure-OOB devices were included.
    pub include_mgmt: bool,
    /// Total devices in the underlying snapshot.
    pub total_devices: usize,
    /// Whether symmetry, auto-cohort, or leaf-fan folding was applied.
    pub folded: bool,
    /// Whether large-fleet auto-folding engaged automatically.
    pub auto_folded: bool,
    /// Whether explicit unfolding (`expand_all`, `node_regex`, `coi_nodes`, or `expand_cohort`) was requested.
    pub explicit_unfolded: bool,
    /// Number of folded cohorts emitted.
    pub folded_cohorts: usize,
    /// Number of Management/OOB edges filtered out when `include_mgmt == false`.
    pub hidden_mgmt_edges: usize,
    /// Number of pure-OOB devices hidden when `include_mgmt == false`.
    pub hidden_mgmt_nodes: usize,
    /// Cone-of-Influence root node IDs applied.
    pub coi_roots: Vec<String>,
    /// Pre-grouped, pre-laid-out visible nodes.
    pub nodes: Vec<VisualNode>,
    /// Bundled, filtered visible edges.
    pub edges: Vec<VisualEdge>,
    /// Logical overlay groups.
    pub groups: Vec<VisualGroup>,
    /// MLAG twin device pairs extracted from `SynthesizedTopology`.
    pub mlag_twins: Vec<(String, String)>,
}

/// Stage 1 of the two-stage visualization pipeline: synthesizes semantic lens edges,
/// filters Management/OOB links, bundles parallel links, applies regex/symmetry/CoI/leaf-fan
/// folding, and produces a layout-independent [`LensGraphCore`] suitable for caching across
/// `group_by` and `layout_mode` toggles.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[must_use]
pub fn build_lens_graph_core(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    cached_base_nodes: Option<&[VisualNode]>,
    opts: &GraphOptions,
) -> LensGraphCore {
    let total_devices = snapshot.devices().len();
    let node_regex = opts
        .node_regex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cohort_regex = opts
        .cohort_regex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let transit_pinned = parse_transit_pinned_devices(opts.expand_cohort.as_deref());
    let has_non_transit_expand = opts
        .expand_cohort
        .as_deref()
        .is_some_and(|ec| !ec.trim().starts_with(TRANSIT_EXPAND_PREFIX));
    let explicit_unfolded = opts.expand_all
        || node_regex.is_some()
        || !opts.coi_nodes.is_empty()
        || has_non_transit_expand;
    let auto_folded = !explicit_unfolded
        && (total_devices > LARGE_FLEET_FOLD_THRESHOLD || cohort_regex.is_some());

    // Only compute SiteSymmetryQuestion when symmetry folding is actually requested!
    let symmetry =
        if opts.fold_symmetry && !auto_folded && total_devices <= LARGE_FLEET_FOLD_THRESHOLD {
            Some(SiteSymmetryQuestion::new().execute(snapshot))
        } else {
            None
        };

    let mut nodes = if symmetry.is_none()
        && let Some(cached) = cached_base_nodes
    {
        cached.to_vec()
    } else {
        build_base_nodes(snapshot, symmetry.as_ref())
    };
    let (mut edges, mut groups) =
        build_lens_edges_and_groups(snapshot, topology, opts.lens, &mut nodes);

    // Phase 2.1: Tag and optionally filter Management / OOB plane links & pure-OOB devices.
    let (hidden_mgmt_edges, hidden_mgmt_nodes) =
        filter_mgmt_plane(opts.include_mgmt, &opts.coi_nodes, &mut nodes, &mut edges);

    // Phase 2.2: Bundle parallel multi-edges sharing (canonical_pair, protocol) into ×N super-edges.
    bundle_parallel_edges(&mut edges);

    // Optional custom regex device filter (e.g. `^ar-` to view all Arsenal campus devices together).
    // Preserve incident `SharedSegment` broadcast bus nodes whose IDs (`shared:l3:...`) don't
    // match device hostnames so multi-access subnets stay connected.
    if let Some(pattern) = node_regex {
        let matched_ids: BTreeSet<String> = nodes
            .iter()
            .filter(|n| n.kind != NodeKind::SharedSegment && regex_matches_device(pattern, &n.id))
            .map(|n| n.id.clone())
            .collect();
        let shared_ids: BTreeSet<String> = nodes
            .iter()
            .filter(|n| n.kind == NodeKind::SharedSegment)
            .map(|n| n.id.clone())
            .collect();
        let mut kept_shared: BTreeSet<String> = BTreeSet::new();
        for e in &edges {
            if shared_ids.contains(&e.source) && matched_ids.contains(&e.target) {
                kept_shared.insert(e.source.clone());
            } else if shared_ids.contains(&e.target) && matched_ids.contains(&e.source) {
                kept_shared.insert(e.target.clone());
            }
        }
        nodes.retain(|n| {
            matched_ids.contains(&n.id)
                || kept_shared.contains(&n.id)
                || (n.kind == NodeKind::SharedSegment && regex_matches_device(pattern, &n.id))
        });
        let kept: BTreeSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
        edges.retain(|e| kept.contains(&e.source) && kept.contains(&e.target));
        for group in &mut groups {
            group.member_ids.retain(|m| kept.contains(m));
        }
        groups.retain(|g| !g.member_ids.is_empty());
    }

    let mut folded_cohorts = 0_usize;
    if auto_folded {
        folded_cohorts = apply_auto_cohort_folding(
            cohort_regex,
            &transit_pinned,
            &mut nodes,
            &mut edges,
            &mut groups,
        );
    } else if opts.fold_symmetry
        && let Some(sym) = symmetry.as_ref()
    {
        folded_cohorts = apply_symmetry_folding(
            sym,
            opts.expand_cohort.as_deref(),
            &transit_pinned,
            &mut nodes,
            &mut edges,
            &mut groups,
        );
    }

    if !opts.coi_nodes.is_empty() {
        apply_coi_pruning(
            &opts.coi_nodes,
            opts.coi_hops,
            &mut nodes,
            &mut edges,
            &mut groups,
        );
    }

    // First-class LeafFan compression (I-12): collapse clean degree-1/2 access leaves sharing an
    // identical upstream hub signature into `NodeKind::FoldedCohort` (`fan:<hub_sig>`) before layout.
    if !auto_folded && (opts.condense_leaf_fans || !opts.expand_all) {
        let min_fan_size = if opts.condense_leaf_fans { 6 } else { 37 };
        folded_cohorts += apply_leaf_fan_folding(
            min_fan_size,
            opts.condense_leaf_fans,
            opts.expand_cohort.as_deref(),
            &transit_pinned,
            &opts.coi_nodes,
            &mut nodes,
            &mut edges,
            &mut groups,
        );
    }

    let mlag_twins: Vec<(String, String)> = topology
        .mlag_pairs
        .iter()
        .map(|p| (p.node1.clone(), p.node2.clone()))
        .collect();

    LensGraphCore {
        lens: opts.lens,
        include_mgmt: opts.include_mgmt,
        total_devices,
        folded: opts.fold_symmetry || auto_folded || folded_cohorts > 0,
        auto_folded,
        explicit_unfolded,
        folded_cohorts,
        hidden_mgmt_edges,
        hidden_mgmt_nodes,
        coi_roots: opts.coi_nodes.clone(),
        nodes,
        edges,
        groups,
        mlag_twins,
    }
}

/// Stage 2 of the two-stage visualization pipeline: clones a cached [`LensGraphCore`],
/// applies `opts.group_by` and `opts.layout_mode` (warm-started from `opts.layout_anchors`
/// and locking `opts.pinned_nodes`), and returns the final deterministic [`VisualGraph`].
#[must_use]
pub fn project_from_lens_core(
    core: &LensGraphCore,
    snapshot: Option<&NetworkSnapshot>,
    topology: Option<&SynthesizedTopology>,
    opts: &GraphOptions,
) -> VisualGraph {
    let mut nodes = core.nodes.clone();
    let mut edges = core.edges.clone();
    let mut groups = core.groups.clone();

    apply_group_by(opts.group_by, &mut nodes, &edges, snapshot.zip(topology));

    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    edges.sort_by(|a, b| {
        a.status
            .severity_rank()
            .cmp(&b.status.severity_rank())
            .then_with(|| a.id.cmp(&b.id))
    });
    groups.sort_by(|a, b| a.id.cmp(&b.id));

    let truncated = if core.auto_folded {
        apply_auto_fold_caps(&mut nodes, &mut edges)
    } else if core.explicit_unfolded {
        false
    } else {
        apply_element_cap(opts.max_elements, &mut nodes, &mut edges)
    };

    let mlag_twins: Vec<(&str, &str)> = core
        .mlag_twins
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let resolved_layout = LayoutMode::resolve(opts.layout_mode, nodes.len());
    let clusters = if resolved_layout.is_organic() {
        assign_compound_layout_with_anchors(
            resolved_layout,
            opts.group_by,
            &mut nodes,
            &edges,
            &mlag_twins,
            &opts.layout_anchors,
            &opts.pinned_nodes,
        )
    } else {
        assign_deterministic_layout(&mut nodes, &edges, &mut groups, &mlag_twins);
        if !opts.pinned_nodes.is_empty() {
            for node in &mut nodes {
                if opts.pinned_nodes.contains(&node.id)
                    && let Some(&(ax, ay)) = opts.layout_anchors.get(&node.id)
                {
                    node.x = f64::from(ax);
                    node.y = f64::from(ay);
                }
            }
        }
        Vec::new()
    };

    finalize_visual_graph(
        opts,
        resolved_layout,
        core.total_devices,
        core.folded,
        core.auto_folded,
        core.folded_cohorts,
        truncated,
        core.hidden_mgmt_edges,
        core.hidden_mgmt_nodes,
        nodes,
        edges,
        groups,
        clusters,
    )
}

/// Projects an already-hydrated [`NetworkSnapshot`], pre-synthesized [`SynthesizedTopology`],
/// and optional precomputed base [`VisualNode`]s into a deterministic [`VisualGraph`].
pub fn build_visual_graph_from_cached(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    cached_base_nodes: Option<&[VisualNode]>,
    opts: &GraphOptions,
) -> VisualGraph {
    let core = build_lens_graph_core(snapshot, topology, cached_base_nodes, opts);
    project_from_lens_core(&core, Some(snapshot), Some(topology), opts)
}

/// Builds a bounded, zero-hydration cohort overview [`VisualGraph`] directly from
/// lightweight [`LazyDeviceSummary`] metadata discovered without parsing configs.
///
fn partition_lazy_devices<'a>(
    devices: &'a [LazyDeviceSummary],
    node_regex: Option<&str>,
    cohort_regex: Option<&str>,
    transit_pinned: &BTreeSet<String>,
) -> (
    Vec<VisualNode>,
    BTreeMap<CohortKey, Vec<&'a LazyDeviceSummary>>,
) {
    let mut pinned_nodes = Vec::new();
    let mut cohorts: BTreeMap<CohortKey, Vec<&'a LazyDeviceSummary>> = BTreeMap::new();
    for dev in devices {
        if node_regex.is_some_and(|pat| !regex_matches_device(pat, &dev.id)) {
            continue;
        }
        if transit_pinned.contains(&dev.id) {
            let (tier, tier_reason) = infer_lazy_device_tier(&dev.site, &dev.role);
            let mut node = make_node(
                dev.id.clone(),
                dev.id.clone(),
                NodeKind::Device,
                dev.role.clone(),
                tier,
                tier_reason,
                Some(dev.site.clone()),
                "proven",
                kv_map([
                    ("site", dev.site.clone()),
                    ("hydration", "transit_unfolded".to_string()),
                ]),
            );
            node.platform.clone_from(&dev.platform);
            pinned_nodes.push(node);
            continue;
        }
        let key = if let Some(cregex) = cohort_regex {
            let group = extract_cohort_key(cregex, &dev.id).unwrap_or_else(|| "other".to_string());
            (group, "cohort".to_string(), "regex".to_string())
        } else {
            let plat_key = dev
                .platform
                .as_deref()
                .unwrap_or("generic")
                .to_ascii_lowercase();
            (dev.site.clone(), dev.role.clone(), plat_key)
        };
        cohorts.entry(key).or_default().push(dev);
    }
    (pinned_nodes, cohorts)
}

/// Groups devices into compact `(site, role, platform)` cohort super-nodes (`×N`)
/// capped at `<= MAX_AUTO_FOLD_NODES` (`100`) so even a 4,600+ device snapshot renders
/// in `< 10 ms` with `0` devices hydrated.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn build_lazy_overview_graph(
    devices: &[LazyDeviceSummary],
    opts: &GraphOptions,
) -> VisualGraph {
    let total_devices = devices.len();
    let node_regex = opts
        .node_regex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cohort_regex = opts
        .cohort_regex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let transit_pinned = parse_transit_pinned_devices(opts.expand_cohort.as_deref());
    let (pinned_nodes, cohorts) =
        partition_lazy_devices(devices, node_regex, cohort_regex, &transit_pinned);

    let ranked = rank_cohorts(cohorts);

    let mut nodes: Vec<VisualNode> = Vec::with_capacity(ranked.len().min(MAX_AUTO_FOLD_NODES));
    let mut truncated = false;
    let limit = if ranked.len() > MAX_AUTO_FOLD_NODES {
        truncated = true;
        MAX_AUTO_FOLD_NODES - 1
    } else {
        ranked.len()
    };

    for ((site, role, plat_key), members) in ranked.iter().take(limit) {
        let count = members.len();
        let is_regex_cohort = cohort_regex.is_some();
        let cohort_id = if is_regex_cohort {
            format!("regex:{site}")
        } else {
            format!("{site}:{role}:{plat_key}")
        };
        let (tier, tier_reason) = if is_regex_cohort {
            (3_u8, "Custom regex cohort group".to_string())
        } else {
            infer_lazy_device_tier(site, role)
        };
        let sample_members: Vec<String> = members
            .iter()
            .take(MAX_COHORT_SAMPLE_MEMBERS)
            .map(|m| m.id.clone())
            .collect();
        let mut metadata = kv_map([
            ("cohort_id", cohort_id.clone()),
            ("site", site.clone()),
            ("role", role.clone()),
            ("platform", plat_key.clone()),
            ("member_count", count.to_string()),
            ("hydration", "lazy".to_string()),
        ]);
        if let Some(cregex) = cohort_regex {
            metadata.insert("cohort_regex".to_string(), cregex.to_string());
        }
        let label = if is_regex_cohort {
            format!("{site} (×{count})")
        } else {
            format!("{site} {role} (×{count})")
        };
        nodes.push(make_cohort_node(
            format!("cohort:{cohort_id}"),
            label,
            members.first().and_then(|m| m.platform.clone()),
            role.clone(),
            tier,
            tier_reason,
            Some(site.clone()),
            0,
            Some("conditional"),
            count,
            sample_members,
            metadata,
        ));
    }

    if truncated {
        let mut tail_count = 0_usize;
        let mut tail_samples = Vec::new();
        for (_, members) in ranked.iter().skip(limit) {
            tail_count += members.len();
            for m in members {
                if tail_samples.len() < MAX_COHORT_SAMPLE_MEMBERS {
                    tail_samples.push(m.id.clone());
                }
            }
        }
        nodes.push(make_tail_cohort_node(
            "Truncated fleet tail cohort",
            0,
            Some("conditional"),
            tail_count,
            tail_samples,
            true,
        ));
    }

    nodes.extend(pinned_nodes);
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let edges: Vec<VisualEdge> = Vec::new();
    let mut groups: Vec<VisualGroup> = Vec::new();
    apply_group_by(opts.group_by, &mut nodes, &edges, None);
    let resolved_layout = opts.layout_mode.unwrap_or(LayoutMode::Hierarchical);
    let clusters = if resolved_layout.is_organic() {
        assign_compound_layout(resolved_layout, opts.group_by, &mut nodes, &edges, &[])
    } else {
        assign_deterministic_layout(&mut nodes, &edges, &mut groups, &[]);
        Vec::new()
    };

    let folded_cohorts = nodes.len();
    finalize_visual_graph(
        opts,
        resolved_layout,
        total_devices,
        true,
        true,
        folded_cohorts,
        truncated,
        0,
        0,
        nodes,
        edges,
        groups,
        clusters,
    )
}
