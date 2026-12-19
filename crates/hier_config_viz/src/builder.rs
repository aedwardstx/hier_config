//! `VisualGraph` builder implementing all 6 semantic lenses, symmetry folding,
//! Cone-of-Influence extraction, and deterministic coordinates.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::IpAddr;

use hier_config_ir::{DEFAULT_VRF, NeutralDeviceConfig};
use hier_config_questions::{
    EpistemicVerdict, Network, SiteSymmetryQuestion, SiteSymmetryReport, UnknownsLedger,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

use crate::force_layout::assign_compound_layout;
use crate::model::{
    BundledLinkSummary, EdgeStatus, GraphOptions, GroupBy, LARGE_FLEET_FOLD_THRESHOLD,
    LARGE_GRAPH_FAST_LAYOUT_THRESHOLD, LayoutMode, LazyDeviceSummary, Lens, MAX_AUTO_FOLD_EDGES,
    MAX_AUTO_FOLD_NODES, NodeKind, VisualCluster, VisualEdge, VisualGraph, VisualGraphStats,
    VisualGroup, VisualNode, VizError,
};

const BARYCENTER_TIER_LIMIT: usize = 60;
const MAX_COHORT_SAMPLE_MEMBERS: usize = 40;

type CohortKey = (String, String, String);

const BORDER_PATTERNS: &[&str] = &[
    "fw", "asa", "pan", "fgt", "forti", "srx", "border", "wan-edge", "wan", "edge", "dmz", "lb",
    "f5", "haproxy",
];
const CORE_PATTERNS: &[&str] = &["spine", "core", "backbone", "hub", "-rr"];
const ACCESS_PATTERNS: &[&str] = &["access", "sw", "campus", "closet"];
const EXTERNAL_PATTERNS: &[&str] = &["inet", "cloud", "aws", "azure", "gcp", "ext-"];
const OOB_PATTERNS: &[&str] = &["oob", "l3-mgmt", "-mgmt-", "mgmt-sw", "console", "opengear"];

#[allow(clippy::too_many_arguments)]
fn make_node(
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
fn make_cohort_node(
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
fn make_edge(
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

const MGMT_IFACE_PREFIXES: &[&str] = &["management", "mgmt", "fxp0", "me0", "em0", "oob"];
const MGMT_VRF_PREFIXES: &[&str] = &["mgmt", "management", "oob"];
const SVI_PREFIXES: &[&str] = &["vlan", "irb", "bvi"];

fn is_svi_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SVI_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn site_prefix_of(id: &str) -> &str {
    id.split_once('-').map_or(id, |(prefix, _)| prefix)
}

fn build_node_index(nodes: &[VisualNode]) -> BTreeMap<&str, usize> {
    nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect()
}

fn extend_kv(
    map: &mut BTreeMap<String, String>,
    pairs: impl IntoIterator<Item = (&'static str, String)>,
) {
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
}

fn rank_cohorts<T>(cohorts: BTreeMap<CohortKey, Vec<T>>) -> Vec<(CohortKey, Vec<T>)> {
    let mut ranked: Vec<(CohortKey, Vec<T>)> = cohorts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    ranked
}

fn insert_nonempty(map: &mut BTreeMap<String, String>, key: &str, val: String) {
    if !val.is_empty() {
        map.insert(key.to_string(), val);
    }
}

fn kv_map(pairs: impl IntoIterator<Item = (&'static str, String)>) -> BTreeMap<String, String> {
    pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn make_tail_cohort_node(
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
fn finalize_visual_graph(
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

/// Projects an already-hydrated [`NetworkSnapshot`], pre-synthesized [`SynthesizedTopology`],
/// and optional precomputed base [`VisualNode`]s into a deterministic [`VisualGraph`].
#[allow(clippy::too_many_lines)]
pub fn build_visual_graph_from_cached(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    cached_base_nodes: Option<&[VisualNode]>,
    opts: &GraphOptions,
) -> VisualGraph {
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
    let explicit_unfolded = opts.expand_all
        || node_regex.is_some()
        || !opts.coi_nodes.is_empty()
        || opts.expand_cohort.is_some();
    let auto_folded = !explicit_unfolded
        && (total_devices > LARGE_FLEET_FOLD_THRESHOLD || cohort_regex.is_some());

    let symmetry = if auto_folded || total_devices > LARGE_FLEET_FOLD_THRESHOLD {
        None
    } else {
        Some(SiteSymmetryQuestion::new().execute(snapshot))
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
        folded_cohorts = if let Some(cregex) = cohort_regex {
            apply_custom_regex_cohort_folding(cregex, &mut nodes, &mut edges, &mut groups)
        } else {
            apply_large_fleet_auto_folding(&mut nodes, &mut edges, &mut groups)
        };
    } else if opts.fold_symmetry
        && let Some(sym) = symmetry.as_ref()
    {
        folded_cohorts = apply_symmetry_folding(
            sym,
            opts.expand_cohort.as_deref(),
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

    // Phase 1.3: Apply requested GroupBy swimlane mode before deterministic layout.
    apply_group_by(
        opts.group_by,
        &mut nodes,
        &edges,
        Some((snapshot, topology)),
    );

    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    edges.sort_by(|a, b| {
        a.status
            .severity_rank()
            .cmp(&b.status.severity_rank())
            .then_with(|| a.id.cmp(&b.id))
    });
    groups.sort_by(|a, b| a.id.cmp(&b.id));

    let truncated = if auto_folded {
        apply_auto_fold_caps(&mut nodes, &mut edges)
    } else if explicit_unfolded {
        // Explicit regex filter, cohort expansion, CoI, or Show All Devices: never hit a 100-device wall!
        false
    } else {
        apply_element_cap(opts.max_elements, &mut nodes, &mut edges)
    };
    let mlag_twins: Vec<(&str, &str)> = topology
        .mlag_pairs
        .iter()
        .map(|p| (p.node1.as_str(), p.node2.as_str()))
        .collect();
    let resolved_layout = LayoutMode::resolve(opts.layout_mode, nodes.len());
    let clusters = if resolved_layout.is_organic() {
        assign_compound_layout(
            resolved_layout,
            opts.group_by,
            &mut nodes,
            &edges,
            &mlag_twins,
        )
    } else {
        assign_deterministic_layout(&mut nodes, &edges, &mut groups, &mlag_twins);
        Vec::new()
    };

    finalize_visual_graph(
        opts,
        resolved_layout,
        total_devices,
        opts.fold_symmetry || auto_folded,
        auto_folded,
        folded_cohorts,
        truncated,
        hidden_mgmt_edges,
        hidden_mgmt_nodes,
        nodes,
        edges,
        groups,
        clusters,
    )
}

/// Builds a bounded, zero-hydration cohort overview [`VisualGraph`] directly from
/// lightweight [`LazyDeviceSummary`] metadata discovered without parsing configs.
///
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

    let mut cohorts: BTreeMap<CohortKey, Vec<&LazyDeviceSummary>> = BTreeMap::new();
    for dev in devices {
        if let Some(pat) = node_regex
            && !regex_matches_device(pat, &dev.id)
        {
            continue;
        }
        if let Some(cregex) = cohort_regex {
            let key = extract_cohort_key(cregex, &dev.id).unwrap_or_else(|| "other".to_string());
            cohorts
                .entry((key, "cohort".to_string(), "regex".to_string()))
                .or_default()
                .push(dev);
        } else {
            let plat_key = dev
                .platform
                .as_deref()
                .unwrap_or("generic")
                .to_ascii_lowercase();
            cohorts
                .entry((dev.site.clone(), dev.role.clone(), plat_key))
                .or_default()
                .push(dev);
        }
    }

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

const fn verdict_str(verdict: EpistemicVerdict) -> &'static str {
    match verdict {
        EpistemicVerdict::Proven => "proven",
        EpistemicVerdict::Conditional => "conditional",
        EpistemicVerdict::Unverifiable => "unverifiable",
    }
}

fn infer_device_role(cfg: &NeutralDeviceConfig) -> &'static str {
    let neutral = &cfg.neutral;
    if neutral
        .security
        .as_deref()
        .is_some_and(|s| !s.zone_policies.is_empty() || !s.security_zones.is_empty())
    {
        return "firewall";
    }
    if neutral
        .services
        .as_deref()
        .is_some_and(|s| !s.virtual_servers.is_empty())
    {
        return "load_balancer";
    }
    if !neutral.routing.bgp_processes.is_empty()
        || !neutral.routing.ospf_processes.is_empty()
        || !neutral.routing.isis_processes.is_empty()
    {
        return "router";
    }
    if neutral
        .switching
        .as_deref()
        .is_some_and(|s| !s.vlans.is_empty() || s.stp.is_some())
    {
        return "switch";
    }
    "device"
}

pub(crate) const fn tier_label_for(tier: u8) -> &'static str {
    match tier {
        0 => "External / Provider",
        1 => "WAN / Security Border",
        2 => "Spine / Core",
        3 => "Leaf / Distribution",
        4 => "Access / L2 Switch",
        5 => "Hosts / VIPs / Segments",
        6 => "Out-of-Band / Management",
        _ => "Other",
    }
}

pub(crate) const fn tier_explanation_for(tier: u8) -> &'static str {
    match tier {
        0 => {
            "Unmanaged/external eBGP stubs, cloud gateways, or ext-*/inet-* routers with no internal IGP or VLANs."
        }
        1 => {
            "Firewalls (security zones/policies), load balancers (VIPs), or WAN/ISP edge routers with NAT/ACL/border roles."
        }
        2 => {
            "BGP route reflectors, OSPF Area 0 / IS-IS L2 transit routers, or core/spine/backbone hubs."
        }
        3 => {
            "L3 leaf/distribution routers and switches terminating dynamic L3 routing alongside SVIs, VLANs, or VXLAN."
        }
        4 => "Pure L2 switches running STP/VLANs with no dynamic L3 routing protocols.",
        5 => {
            "End-hosts, load-balancer VIPs, and multipoint shared broadcast subnet/VLAN segments (k >= 3)."
        }
        6 => {
            "Dedicated Out-of-Band / Management plane switches, console servers, and devices scoped exclusively to Mgmt VRFs."
        }
        _ => "Custom grouping swimlane.",
    }
}

fn is_mgmt_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    MGMT_IFACE_PREFIXES.iter().any(|p| lower.starts_with(p))
        || matches!(lower.as_str(), "ma0" | "ma1")
}

fn is_mgmt_vrf(vrf: &str) -> bool {
    let lower = vrf.to_ascii_lowercase();
    MGMT_VRF_PREFIXES.iter().any(|p| lower.starts_with(p))
        || lower.contains("mgmt-intf")
        || lower.contains("oob-mgmt")
}

fn is_oob_device(name: &str, dev: &NeutralDeviceConfig) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if OOB_PATTERNS.iter().any(|p| lower.contains(p)) {
        return Some("OOB/Management device naming");
    }
    let enabled_l3: Vec<(&String, &hier_config_ir::InterfaceConfig)> = dev
        .neutral
        .interfaces
        .iter()
        .filter(|(_, iface)| {
            iface.is_enabled()
                && iface.l3.as_deref().is_some_and(|l3| {
                    !l3.ipv4_addresses.is_empty() || !l3.ipv6_addresses.is_empty()
                })
        })
        .collect();
    if !enabled_l3.is_empty()
        && enabled_l3.iter().all(|(iname, iface)| {
            is_mgmt_interface(iname)
                || iface
                    .l3
                    .as_deref()
                    .and_then(|l3| l3.vrf.as_deref())
                    .is_some_and(is_mgmt_vrf)
        })
        && dev.neutral.routing.bgp_processes.is_empty()
        && dev.neutral.routing.ospf_processes.is_empty()
        && dev.neutral.routing.isis_processes.is_empty()
    {
        return Some("All active L3 interfaces in Management/OOB VRF");
    }
    None
}

fn is_role_or_index_token(tok: &str) -> bool {
    if tok.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    matches!(
        tok,
        "lf" | "leaf"
            | "sp"
            | "spine"
            | "sw"
            | "rtr"
            | "rt"
            | "fw"
            | "lb"
            | "og"
            | "rr"
            | "pe"
            | "cr"
            | "a1"
            | "a2"
            | "b1"
            | "b2"
            | "c85"
            | "r1"
            | "r2"
            | "r3"
    ) || (tok.len() <= 4
        && tok.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && tok.chars().skip(1).all(|c| c.is_ascii_digit()))
}

/// Extracts a human-meaningful site/pod grouping key from a hostname (e.g.
/// `ar-prod-shrd-lf-01` → `Some("prod-shrd")`, `ar-isp-an25-c85-1` → `Some("an25")`).
pub(crate) fn extract_site_pod(id: &str) -> Option<String> {
    if let Some((dir, _)) = id.split_once('/') {
        let d = dir.trim();
        if !d.is_empty() {
            return Some(d.to_string());
        }
    }
    let raw_tokens: Vec<String> = id
        .split(['-', '_'])
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    if raw_tokens.len() < 2 {
        return None;
    }
    if raw_tokens.iter().any(|t| t == "oob") {
        return Some("oob".to_string());
    }
    let mut tokens = raw_tokens.as_slice();
    // Skip short 2-letter vendor/org prefix (e.g. "ar-prod-shrd-lf-01" -> "prod-shrd-lf-01")
    if tokens.len() >= 3
        && tokens[0].len() == 2
        && tokens[0].chars().all(|c| c.is_ascii_alphabetic())
    {
        tokens = &tokens[1..];
    }
    // Skip leading "isp" or "mod" role prefix when a site code follows (e.g. "isp-an25-c85-1" -> "an25")
    if tokens.len() >= 2 && matches!(tokens[0].as_str(), "isp" | "mod" | "ext") {
        tokens = &tokens[1..];
    }
    let mut end = tokens.len();
    while end > 1 && is_role_or_index_token(&tokens[end - 1]) {
        end -= 1;
    }
    let kept = &tokens[..end];
    if kept.is_empty() {
        return None;
    }
    let pod = if kept.len() >= 2 {
        format!("{}-{}", kept[0], kept[1])
    } else {
        kept[0].clone()
    };
    Some(pod)
}

fn infer_lazy_device_tier(name: &str, role: &str) -> (u8, String) {
    let lower = name.to_ascii_lowercase();
    if OOB_PATTERNS.iter().any(|p| lower.contains(p)) {
        return (6, "OOB/Management cohort (naming)".to_string());
    }
    if lower.starts_with("ext") || EXTERNAL_PATTERNS.iter().any(|p| lower.contains(p)) {
        return (0, "External/provider cohort (external naming)".to_string());
    }
    if matches!(role, "firewall" | "load_balancer")
        || BORDER_PATTERNS.iter().any(|p| lower.contains(p))
        || lower.contains("isp")
    {
        return (1, format!("WAN/Security border cohort ({role})"));
    }
    if ["rr", "pe", "cr"].iter().any(|p| lower.starts_with(p))
        || CORE_PATTERNS.iter().any(|p| lower.contains(p))
    {
        return (2, "Core/Spine cohort (naming)".to_string());
    }
    if role == "switch" || ACCESS_PATTERNS.iter().any(|p| lower.contains(p)) {
        return (4, format!("L2 Access cohort ({role})"));
    }
    (3, format!("Leaf/Distribution cohort ({role})"))
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn classify_device_tier(name: &str, role: &str, dev: &NeutralDeviceConfig) -> (u8, String) {
    // Signal 0: Out-of-Band / Management plane separation.
    if let Some(reason) = is_oob_device(name, dev) {
        return (6, format!("OOB/Management plane ({reason})"));
    }

    let lower = name.to_ascii_lowercase();
    let (routing, sw, sec) = (
        &dev.neutral.routing,
        dev.neutral.switching.as_deref(),
        dev.neutral.security.as_deref(),
    );
    let has_bgp = !routing.bgp_processes.is_empty();
    let has_ospf = !routing.ospf_processes.is_empty();
    let has_isis = !routing.isis_processes.is_empty();
    let has_interior_igp = has_ospf || has_isis;
    let svi_count = dev
        .neutral
        .interfaces
        .keys()
        .filter(|k| is_svi_interface(k))
        .count();
    let vlan_count = sw.map_or(0, |s| s.vlans.len());
    let has_stp = sw.is_some_and(|s| s.stp.is_some());
    let has_nat = sec.is_some_and(|s| !s.nat_rules.is_empty());
    let has_acl_or_fw = sec.is_some_and(|s| {
        !s.zone_policies.is_empty() || !s.security_zones.is_empty() || !s.ipv4_acls.is_empty()
    });
    let is_bgp_rr = routing
        .bgp_processes
        .iter()
        .any(|p| p.neighbors.values().any(|n| n.route_reflector_client));
    let has_ospf_area0 = routing
        .ospf_processes
        .iter()
        .any(|p| p.areas.contains_key(&0));

    // Signal 1: Tier 0 — External / Provider (only when no internal IGP or VLAN switching footprint).
    if (lower.starts_with("ext") || EXTERNAL_PATTERNS.iter().any(|p| lower.contains(p)))
        && !has_interior_igp
        && vlan_count == 0
        && svi_count == 0
    {
        let proto = if has_bgp {
            "eBGP-only"
        } else {
            "external stub"
        };
        return (
            0,
            format!("External/provider router (external naming, {proto}, no internal IGP/VLANs)"),
        );
    }

    // Signal 2: Tier 1 — WAN / Security Border.
    if role == "firewall" {
        return (
            1,
            "Security firewall (zone policies / security zones)".to_string(),
        );
    }
    if role == "load_balancer" {
        return (1, "Load balancer (virtual servers / VIPs)".to_string());
    }
    if lower.contains("isp") || BORDER_PATTERNS.iter().any(|p| lower.contains(p)) || has_nat {
        let signals: Vec<&str> = [
            (has_bgp, "BGP"),
            (has_nat, "NAT"),
            (has_acl_or_fw, "ACL/FW"),
            (lower.contains("isp"), "ISP-edge naming"),
            (
                !lower.contains("isp") && BORDER_PATTERNS.iter().any(|p| lower.contains(p)),
                "border/edge naming",
            ),
        ]
        .into_iter()
        .filter_map(|(cond, lbl)| cond.then_some(lbl))
        .collect();
        return (1, format!("WAN/Security border ({})", signals.join(" + ")));
    }

    // Signal 3: Tier 2 — Spine / Core.
    if is_bgp_rr {
        return (2, "Core/Spine transit (BGP route reflector)".to_string());
    }
    if ["rr", "pe", "cr"].iter().any(|p| lower.starts_with(p))
        || CORE_PATTERNS.iter().any(|p| lower.contains(p))
    {
        let signals: Vec<&str> = [
            (has_bgp, "BGP"),
            (has_ospf_area0, "OSPF Area 0"),
            (!has_ospf_area0 && has_ospf, "OSPF"),
            (has_isis, "IS-IS"),
            (true, "core/spine naming"),
        ]
        .into_iter()
        .filter_map(|(cond, lbl)| cond.then_some(lbl))
        .collect();
        return (2, format!("Core/Spine transit ({})", signals.join(" + ")));
    }
    if (has_ospf_area0 || has_isis)
        && vlan_count == 0
        && svi_count == 0
        && dev.neutral.interfaces.len() >= 3
    {
        let igp = if has_ospf_area0 {
            "OSPF Area 0"
        } else {
            "IS-IS"
        };
        return (
            2,
            format!("Core/Spine transit ({igp} transit, no access VLANs)"),
        );
    }

    // Signal 4: Tier 4 — Access / L2 Switch (pure L2 with no dynamic L3 routing).
    if (role == "switch" || ACCESS_PATTERNS.iter().any(|p| lower.contains(p)))
        && !has_bgp
        && !has_interior_igp
    {
        return (
            4,
            "L2 Access switch (STP/VLANs, no dynamic L3 routing)".to_string(),
        );
    }

    // Signal 5: Tier 3 — Leaf / Distribution (default for L3 routers/switches).
    let mut signals: Vec<String> = [(has_bgp, "BGP"), (has_ospf, "OSPF"), (has_isis, "IS-IS")]
        .into_iter()
        .filter(|(c, _)| *c)
        .map(|(_, l)| l.to_string())
        .collect();
    if svi_count > 0 {
        signals.push(format!("{svi_count} SVIs"));
    } else if vlan_count > 0 {
        signals.push(format!("{vlan_count} VLANs"));
    }
    if has_stp {
        signals.push("STP".to_string());
    }
    if signals.is_empty() {
        signals.push(format!("role: {role}"));
    }
    (3, format!("L3 Leaf/Distribution ({})", signals.join(" + ")))
}

fn collect_device_protocols(dev: &NeutralDeviceConfig) -> Vec<&'static str> {
    let sec = dev.neutral.security.as_deref();
    [
        (!dev.neutral.routing.bgp_processes.is_empty(), "BGP"),
        (!dev.neutral.routing.ospf_processes.is_empty(), "OSPF"),
        (!dev.neutral.routing.isis_processes.is_empty(), "IS-IS"),
        (!dev.neutral.routing.static_routes.is_empty(), "Static"),
        (
            dev.neutral
                .switching
                .as_deref()
                .is_some_and(|s| s.stp.is_some()),
            "STP",
        ),
        (sec.is_some_and(|s| !s.nat_rules.is_empty()), "NAT"),
        (
            sec.is_some_and(|s| !s.zone_policies.is_empty() || !s.ipv4_acls.is_empty()),
            "ACL/FW",
        ),
    ]
    .into_iter()
    .filter_map(|(cond, lbl)| cond.then_some(lbl))
    .collect()
}

fn compute_modeled_pct(dev: &NeutralDeviceConfig, unknown_count: usize) -> usize {
    if unknown_count == 0 {
        return 100;
    }
    let modeled_units = dev.neutral.interfaces.len()
        + dev.neutral.vrfs.len()
        + dev.neutral.routing.bgp_processes.len() * 3
        + dev.neutral.routing.ospf_processes.len() * 3
        + dev.neutral.routing.isis_processes.len() * 3
        + dev.neutral.routing.static_routes.len()
        + dev.neutral.security.as_deref().map_or(0, |s| {
            s.ipv4_acls.len() + s.nat_rules.len() + s.zone_policies.len()
        })
        + 4;
    (modeled_units * 100 / (modeled_units + unknown_count)).clamp(5, 99)
}

fn collect_interface_summaries(
    dev: &NeutralDeviceConfig,
) -> (Option<String>, Vec<String>, Vec<String>) {
    let mut ips = Vec::new();
    let mut loopback_ip: Option<String> = None;
    let mut iface_summaries = Vec::new();
    for (iname, iface) in dev.neutral.interfaces.iter().take(16) {
        let mut ip_parts = Vec::new();
        if let Some(l3) = iface.l3.as_deref() {
            for p in &l3.ipv4_addresses {
                let s = p.to_string();
                if loopback_ip.is_none() && iname.to_ascii_lowercase().starts_with("lo") {
                    loopback_ip = Some(s.clone());
                }
                if ips.len() < 12 {
                    ips.push(s.clone());
                }
                ip_parts.push(s);
            }
            for p in &l3.ipv6_addresses {
                let s = p.to_string();
                if ips.len() < 12 {
                    ips.push(s.clone());
                }
                ip_parts.push(s);
            }
        }
        let state = if iface.is_enabled() { "up" } else { "down" };
        let ip_str = if ip_parts.is_empty() {
            String::new()
        } else {
            format!(" {}", ip_parts.join(","))
        };
        iface_summaries.push(format!("{iname}[{state}]{ip_str}"));
    }
    (
        loopback_ip.or_else(|| ips.first().cloned()),
        ips,
        iface_summaries,
    )
}

fn build_device_metadata(
    dev: &NeutralDeviceConfig,
    unknown_count: usize,
) -> BTreeMap<String, String> {
    let mut metadata = kv_map([
        ("interfaces", dev.neutral.interfaces.len().to_string()),
        ("vrfs", dev.neutral.vrfs.len().to_string()),
        (
            "modeled_pct",
            compute_modeled_pct(dev, unknown_count).to_string(),
        ),
        ("unknowns", unknown_count.to_string()),
    ]);
    let vrf_names: Vec<&str> = dev.neutral.vrfs.keys().map(String::as_str).collect();
    insert_nonempty(&mut metadata, "vrf_list", vrf_names.join(", "));
    insert_nonempty(
        &mut metadata,
        "protocols",
        collect_device_protocols(dev).join(", "),
    );
    if let Some(bgp) = dev.neutral.routing.bgp_processes.first() {
        metadata.insert("bgp_as".to_string(), bgp.local_as.to_string());
        if let Some(rid) = bgp.router_id {
            metadata.insert("router_id".to_string(), rid.to_string());
        }
    }
    if let Some(mlag) = dev
        .neutral
        .mlag()
        .filter(|m| !m.domain_id.trim().is_empty())
    {
        metadata.insert("mlag_domain".to_string(), mlag.domain_id.trim().to_string());
    }
    let (primary_ip, ips, iface_summaries) = collect_interface_summaries(dev);
    if let Some(primary) = primary_ip {
        metadata.insert("primary_ip".to_string(), primary);
    }
    insert_nonempty(&mut metadata, "ips", ips.join(", "));
    insert_nonempty(&mut metadata, "iface_summary", iface_summaries.join(" | "));
    metadata
}

fn build_device_visual_node(
    snapshot: &NetworkSnapshot,
    name: &str,
    dev: &NeutralDeviceConfig,
    snowflake_by_site: &BTreeMap<&str, Vec<String>>,
) -> VisualNode {
    let (epistemic_verdict, unknown_count) = UnknownsLedger::summarize_device(snapshot, name);
    let verdict = verdict_str(epistemic_verdict).to_string();
    let role = infer_device_role(dev).to_string();
    let (tier, tier_reason) = classify_device_tier(name, &role, dev);
    let site_pod = extract_site_pod(name);
    let metadata = build_device_metadata(dev, unknown_count);
    let snowflake_diffs = find_snowflake_diffs(name, snowflake_by_site);
    let is_snowflake = !snowflake_diffs.is_empty();

    let mut node = make_node(
        name.to_string(),
        name.to_string(),
        NodeKind::Device,
        role,
        tier,
        tier_reason,
        site_pod,
        verdict,
        metadata,
    );
    node.platform = dev
        .vendor_ext
        .as_deref()
        .map(|ext| ext.platform_name().to_string());
    node.unknown_count = unknown_count;
    node.is_snowflake = is_snowflake;
    node.snowflake_diffs = snowflake_diffs;
    node
}

fn build_base_nodes(
    snapshot: &NetworkSnapshot,
    symmetry: Option<&SiteSymmetryReport>,
) -> Vec<VisualNode> {
    let mut snowflake_by_site: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    if let Some(sym) = symmetry {
        for sf in &sym.snowflakes {
            let mut diffs = Vec::new();
            for missing in &sf.missing_features {
                diffs.push(format!("- {missing}"));
            }
            for extra in &sf.extra_features {
                diffs.push(format!("+ {extra}"));
            }
            snowflake_by_site.insert(sf.site.as_str(), diffs);
        }
    }

    let device_refs: Vec<(&str, &NeutralDeviceConfig)> = snapshot
        .devices()
        .iter()
        .map(|(n, d)| (n.as_str(), d))
        .collect();

    let mut nodes: Vec<VisualNode> = if device_refs.len() > 32 {
        let workers = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .clamp(1, 16)
            .min(device_refs.len());
        let chunk_size = device_refs.len().div_ceil(workers);
        std::thread::scope(|scope| {
            #[allow(clippy::needless_collect)]
            let handles: Vec<_> = device_refs
                .chunks(chunk_size)
                .map(|chunk| {
                    let sbs = &snowflake_by_site;
                    scope.spawn(move || {
                        chunk
                            .iter()
                            .map(|&(name, dev)| build_device_visual_node(snapshot, name, dev, sbs))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .flatten()
                .collect()
        })
    } else {
        device_refs
            .into_iter()
            .map(|(name, dev)| build_device_visual_node(snapshot, name, dev, &snowflake_by_site))
            .collect()
    };

    for (host_name, host) in snapshot.hosts() {
        let mut metadata = kv_map([("interface", host.interface.clone())]);
        if let Some(gw) = host.gateway_ipv4 {
            metadata.insert("gateway_ipv4".to_string(), gw.to_string());
        }
        nodes.push(make_node(
            host_name.clone(),
            host_name.clone(),
            NodeKind::Host,
            "host",
            5,
            "End-host endpoint",
            extract_site_pod(host_name),
            "proven",
            metadata,
        ));
    }

    nodes
}

fn find_snowflake_diffs(
    device_name: &str,
    snowflake_by_site: &BTreeMap<&str, Vec<String>>,
) -> Vec<String> {
    snowflake_by_site
        .get(device_name)
        .or_else(|| snowflake_by_site.get(site_prefix_of(device_name)))
        .cloned()
        .unwrap_or_default()
}

fn build_lens_edges_and_groups(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    lens: Lens,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    match lens {
        Lens::L1Interfaces => build_l1_lens(snapshot, topology, nodes),
        Lens::L2Stp => build_l2_stp_lens(snapshot, topology),
        Lens::L3Routing => build_l3_routing_lens(snapshot, topology, nodes),
        Lens::VrfEvpnMulticast => build_vrf_evpn_lens(snapshot, topology, nodes),
        Lens::SecurityNat => build_security_nat_lens(snapshot, topology, nodes),
        Lens::EpistemicTrust => build_epistemic_lens(snapshot, topology, nodes),
    }
}

fn undirected_key(a: &str, ai: &str, b: &str, bi: &str) -> (String, String, String, String) {
    if (a, ai) <= (b, bi) {
        (a.to_string(), ai.to_string(), b.to_string(), bi.to_string())
    } else {
        (b.to_string(), bi.to_string(), a.to_string(), ai.to_string())
    }
}

fn append_iface_edges<'a>(
    snapshot: &NetworkSnapshot,
    raw_edges: impl IntoIterator<Item = (&'a str, &'a str, &'a str, &'a str)>,
    protocol: &str,
    origin: &str,
    label_fn: impl Fn(&str, &str) -> String,
    edges: &mut Vec<VisualEdge>,
) {
    let mut seen = BTreeSet::new();
    for (n1, i1, n2, i2) in raw_edges {
        let key = undirected_key(n1, i1, n2, i2);
        if !seen.insert(key.clone()) {
            continue;
        }
        let mut metadata = kv_map([("link_origin", origin.to_string())]);
        let status =
            enrich_interface_edge_metadata(snapshot, &key.0, &key.1, &key.2, &key.3, &mut metadata);
        let label = label_fn(&key.1, &key.3);
        edges.push(make_edge(
            format!("{protocol}:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            key.0,
            key.2,
            Some(key.1),
            Some(key.3),
            label,
            protocol,
            status,
            true,
            metadata,
        ));
    }
}

/// Appends L3 interface edges, collapsing any shared L3 subnet / stretched-VLAN broadcast
/// domain with `>= 3` participating devices into a single [`NodeKind::SharedSegment`] bus node
/// plus `k` spoke edges instead of `k*(k-1)/2` pairwise clique chords.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn append_l3_edges_with_shared_segments(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    protocol: &str,
    origin: &str,
    label_fn: impl Fn(&str, &str) -> String,
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
) {
    // 1. Collect all (node, iface) participants per shared (vrf, canonical_subnet) from Layer3Edge.
    let mut subnet_members: BTreeMap<(String, String), BTreeSet<(String, String)>> =
        BTreeMap::new();
    let mut edge_subnets: BTreeMap<(String, String, String, String), (String, String)> =
        BTreeMap::new();

    for edge in topology.layer3.edges() {
        let key = undirected_key(
            &edge.node1.node,
            &edge.node1.interface,
            &edge.node2.node,
            &edge.node2.interface,
        );
        if edge_subnets.contains_key(&key) {
            continue;
        }
        let sub = (edge.vrf.clone(), edge.prefix.canonical().to_string());
        let entry = subnet_members.entry(sub.clone()).or_default();
        entry.insert((key.0.clone(), key.1.clone()));
        entry.insert((key.2.clone(), key.3.clone()));
        edge_subnets.insert(key, sub);
    }

    // 2. Identify multipoint subnets with k >= 3 distinct devices.
    let mut multipoint_subnets: BTreeSet<(String, String)> = BTreeSet::new();
    let existing_ids: BTreeSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
    for (sub_key, members) in &subnet_members {
        let distinct_devices: BTreeSet<&str> = members.iter().map(|(n, _)| n.as_str()).collect();
        if distinct_devices.len() < 3 {
            continue;
        }
        multipoint_subnets.insert(sub_key.clone());
        let (vrf, net_str) = sub_key;
        let seg_id = format!("seg:{vrf}:{net_str}");

        // Detect common VLAN/SVI prefix (e.g. "Vlan1000") across participating interfaces.
        let vlan_names: BTreeSet<String> = members
            .iter()
            .filter(|(_, iname)| is_svi_interface(iname))
            .map(|(_, iname)| iname.clone())
            .collect();
        let vlan_prefix = if vlan_names.len() == 1 {
            format!("{} · ", vlan_names.iter().next().map_or("", String::as_str))
        } else {
            String::new()
        };
        let participant_count = distinct_devices.len();
        let seg_label = format!("{vlan_prefix}{net_str} ({participant_count})");
        let is_mgmt_seg =
            is_mgmt_vrf(vrf) || members.iter().all(|(_, iname)| is_mgmt_interface(iname));

        if !existing_ids.contains(&seg_id) {
            let mut meta = kv_map([
                ("subnet", net_str.clone()),
                ("vrf", vrf.clone()),
                ("participants", participant_count.to_string()),
            ]);
            if is_mgmt_seg {
                meta.insert("plane".to_string(), "mgmt".to_string());
            }
            if vlan_names.len() == 1
                && let Some(vname) = vlan_names.iter().next()
            {
                meta.insert("vlan".to_string(), vname.clone());
            }
            nodes.push(make_node(
                seg_id.clone(),
                seg_label,
                NodeKind::SharedSegment,
                "shared_segment",
                5,
                format!(
                    "Shared L3 broadcast segment ({participant_count} participants on {net_str})"
                ),
                None,
                "proven",
                meta,
            ));
        }

        for (dev_name, iname) in members {
            let mut meta = kv_map([
                ("link_origin", origin.to_string()),
                ("subnet", net_str.clone()),
                ("vrf", vrf.clone()),
                ("shared_segment", seg_id.clone()),
            ]);
            let mut status = EdgeStatus::Up;
            if let Some(iface) = snapshot
                .device(dev_name)
                .and_then(|d| d.neutral.interfaces.get(iname))
            {
                let (enabled, _) = enrich_endpoint_metadata(iface, "source", &mut meta);
                if !enabled {
                    meta.insert(
                        "problem_reason".to_string(),
                        format!("{dev_name}:{iname} is administratively shutdown"),
                    );
                    status = EdgeStatus::Down;
                }
            }
            if is_mgmt_seg || is_mgmt_interface(iname) || is_mgmt_vrf(vrf) {
                meta.insert("plane".to_string(), "mgmt".to_string());
            }
            edges.push(make_edge(
                format!("{protocol}_seg:{dev_name}:{iname}-{seg_id}"),
                dev_name.clone(),
                seg_id.clone(),
                Some(iname.clone()),
                None,
                format!("{iname} → {net_str}"),
                protocol,
                status,
                true,
                meta,
            ));
        }
    }

    // 3. Emit normal point-to-point edges for non-multipoint L3 links.
    let mut seen = BTreeSet::new();
    for (key, sub) in edge_subnets {
        if multipoint_subnets.contains(&sub) {
            continue;
        }
        if !seen.insert(key.clone()) {
            continue;
        }
        let mut metadata = kv_map([("link_origin", origin.to_string()), ("subnet", sub.1)]);
        let status =
            enrich_interface_edge_metadata(snapshot, &key.0, &key.1, &key.2, &key.3, &mut metadata);
        let label = label_fn(&key.1, &key.3);
        edges.push(make_edge(
            format!("{protocol}:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            key.0,
            key.2,
            Some(key.1),
            Some(key.3),
            label,
            protocol,
            status,
            true,
            metadata,
        ));
    }
}

fn build_l1_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    if let Some(l1) = &topology.layer1 {
        append_iface_edges(
            snapshot,
            l1.edges().iter().map(|e| {
                (
                    e.node1.node.as_str(),
                    e.node1.interface.as_str(),
                    e.node2.node.as_str(),
                    e.node2.interface.as_str(),
                )
            }),
            "l1",
            "explicit_l1",
            |i1, i2| format!("{i1} ↔ {i2}"),
            &mut edges,
        );
    }
    if edges.is_empty() {
        append_l3_edges_with_shared_segments(
            snapshot,
            topology,
            "l1_inferred",
            "inferred_l3",
            |i1, i2| format!("{i1} ↔ {i2}"),
            nodes,
            &mut edges,
        );
    }
    (edges, Vec::new())
}

fn build_l2_stp_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    let mut groups = Vec::new();
    let mut blocked_ports: BTreeSet<(String, String)> = BTreeSet::new();

    for (&vlan, stp_vlan) in topology.stp.vlans() {
        let mut members = BTreeSet::new();
        for ni in stp_vlan.ports.keys() {
            members.insert(ni.node.clone());
        }
        for ni in &stp_vlan.blocked_ports {
            blocked_ports.insert((ni.node.clone(), ni.interface.clone()));
        }
        groups.push(VisualGroup {
            id: format!("stp_vlan:{vlan}"),
            label: format!("VLAN {vlan} (root: {})", stp_vlan.root_bridge),
            kind: "stp_vlan".to_string(),
            member_ids: members.into_iter().collect(),
        });
    }

    let mut seen = BTreeSet::new();
    for edge in topology.layer2.edges() {
        let (a, ai) = (&edge.node1.node, &edge.node1.interface);
        let (b, bi) = (&edge.node2.node, &edge.node2.interface);
        if a == b {
            continue;
        }
        let key = undirected_key(a, ai, b, bi);
        if !seen.insert(key.clone()) {
            continue;
        }
        let is_blocked = blocked_ports.contains(&(key.0.clone(), key.1.clone()))
            || blocked_ports.contains(&(key.2.clone(), key.3.clone()));
        let mut metadata = kv_map([("link_origin", "inferred_l2".to_string())]);
        let iface_status =
            enrich_interface_edge_metadata(snapshot, &key.0, &key.1, &key.2, &key.3, &mut metadata);
        metadata.insert(
            "stp_state".to_string(),
            if is_blocked { "blocking" } else { "forwarding" }.to_string(),
        );
        let status = if iface_status == EdgeStatus::Down {
            EdgeStatus::Down
        } else if is_blocked {
            metadata
                .entry("problem_reason".to_string())
                .or_insert_with(|| "STP port in blocking/alternate state".to_string());
            EdgeStatus::Blocked
        } else {
            iface_status
        };
        edges.push(make_edge(
            format!("l2:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            key.0,
            key.2,
            Some(key.1.clone()),
            Some(key.3.clone()),
            if is_blocked {
                format!("STP BLK {} / {}", key.1, key.3)
            } else {
                format!("L2 {} / {}", key.1, key.3)
            },
            "stp",
            status,
            true,
            metadata,
        ));
    }

    for pair in &topology.mlag_pairs {
        edges.push(make_edge(
            format!("mlag:{}-{}", pair.node1, pair.node2),
            pair.node1.clone(),
            pair.node2.clone(),
            pair.peer_link1.clone(),
            pair.peer_link2.clone(),
            format!("MLAG domain {}", pair.domain_id),
            "mlag",
            EdgeStatus::Up,
            true,
            BTreeMap::new(),
        ));
    }

    (edges, groups)
}

fn evaluate_bgp_peer_status(
    snapshot: &NetworkSnapshot,
    bgp: &hier_config_ir::BgpProcess,
    nbr: &hier_config_ir::BgpNeighbor,
    session_vrf: &str,
    remote_name: &str,
    local_ips: &[IpAddr],
) -> (EdgeStatus, &'static str, &'static str) {
    if !nbr.is_enabled() {
        return (
            EdgeStatus::Down,
            "INCOMPATIBLE",
            "local neighbor is administratively shutdown",
        );
    }
    let Some(remote_as) = nbr.remote_as else {
        return (
            EdgeStatus::Down,
            "NO_REMOTE_AS",
            "neighbor missing remote-as",
        );
    };
    let Some(remote_dev) = snapshot.device(remote_name) else {
        return (
            EdgeStatus::Degraded,
            "HALF_OPEN",
            "remote peer not in snapshot",
        );
    };
    let Some(rbgp) = remote_dev
        .neutral
        .routing
        .bgp_processes
        .iter()
        .find(|p| p.vrf == session_vrf)
    else {
        return (
            EdgeStatus::Degraded,
            "HALF_OPEN",
            "remote peer has no BGP process in VRF",
        );
    };
    if let Some(rnbr) = local_ips.iter().find_map(|ip| rbgp.neighbors.get(ip)) {
        if !rnbr.is_enabled() {
            (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "remote neighbor is administratively shutdown",
            )
        } else if rbgp.local_as != remote_as || rnbr.remote_as != Some(bgp.local_as) {
            (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "BGP ASN mismatch between local and remote peers",
            )
        } else {
            (EdgeStatus::Up, "UNIQUE_MATCH", "")
        }
    } else if !rbgp.dynamic_peer_ranges.is_empty() && rbgp.local_as == remote_as {
        (
            EdgeStatus::Degraded,
            "DYNAMIC_MATCH",
            "remote peer uses dynamic BGP listen range",
        )
    } else {
        (
            EdgeStatus::Degraded,
            "HALF_OPEN",
            "remote peer missing reciprocal BGP neighbor",
        )
    }
}

type BgpIpIndex<'a> = (
    HashMap<(&'a str, IpAddr), &'a str>,
    HashMap<(&'a str, &'a str), Vec<IpAddr>>,
);

fn collect_bgp_ip_owners(snapshot: &NetworkSnapshot) -> BgpIpIndex<'_> {
    let mut ip_owners: HashMap<(&str, IpAddr), &str> = HashMap::new();
    let mut device_ips: HashMap<(&str, &str), Vec<IpAddr>> = HashMap::new();

    for (dev_name, dev) in snapshot.devices() {
        for iface in dev.neutral.interfaces.values() {
            if !iface.is_enabled() {
                continue;
            }
            let vrf = iface.vrf().unwrap_or(DEFAULT_VRF);
            let entry = device_ips.entry((dev_name.as_str(), vrf)).or_default();
            for p in iface.ipv4_addresses() {
                let ip = IpAddr::V4(p.addr());
                ip_owners.entry((vrf, ip)).or_insert(dev_name.as_str());
                entry.push(ip);
            }
            for p in iface.ipv6_addresses() {
                let ip = IpAddr::V6(p.addr());
                ip_owners.entry((vrf, ip)).or_insert(dev_name.as_str());
                entry.push(ip);
            }
        }
    }
    (ip_owners, device_ips)
}

fn append_bgp_session_edges(
    snapshot: &NetworkSnapshot,
    edges: &mut Vec<VisualEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    let (ip_owners, device_ips) = collect_bgp_ip_owners(snapshot);

    for (dev_name, dev) in snapshot.devices() {
        for bgp in &dev.neutral.routing.bgp_processes {
            for nbr in bgp.neighbors.values() {
                let session_vrf = nbr.session_vrf.as_deref().unwrap_or(&bgp.vrf);
                let Some(&remote_name) = ip_owners.get(&(session_vrf, nbr.peer_ip)) else {
                    continue;
                };
                if remote_name == dev_name.as_str() {
                    continue;
                }
                let (a, b) = if dev_name.as_str() <= remote_name {
                    (dev_name.clone(), remote_name.to_string())
                } else {
                    (remote_name.to_string(), dev_name.clone())
                };
                if !seen.insert(("bgp".to_string(), a.clone(), b.clone())) {
                    continue;
                }

                let local_ips = device_ips
                    .get(&(dev_name.as_str(), session_vrf))
                    .map_or_default(Vec::as_slice);
                let (status, status_raw, reason) = evaluate_bgp_peer_status(
                    snapshot,
                    bgp,
                    nbr,
                    session_vrf,
                    remote_name,
                    local_ips,
                );

                let mut metadata = kv_map([
                    ("status", status_raw.to_string()),
                    ("link_origin", "protocol".to_string()),
                    ("vrf", session_vrf.to_string()),
                    ("local_as", bgp.local_as.to_string()),
                    ("remote_ip", nbr.peer_ip.to_string()),
                ]);
                if let Some(ras) = nbr.remote_as {
                    metadata.insert("remote_as".to_string(), ras.to_string());
                }
                if !reason.is_empty() {
                    metadata.insert("reason".to_string(), reason.to_string());
                    if status.is_problem() {
                        metadata.insert("problem_reason".to_string(), reason.to_string());
                    }
                }
                if is_mgmt_vrf(session_vrf) {
                    metadata.insert("plane".to_string(), "mgmt".to_string());
                }
                edges.push(make_edge(
                    format!("bgp:{a}-{b}"),
                    a,
                    b,
                    None,
                    None,
                    format!("BGP ({status_raw})"),
                    "bgp",
                    status,
                    true,
                    metadata,
                ));
            }
        }
    }
}

fn find_ospf_participation(
    dev: &NeutralDeviceConfig,
    vrf: &str,
    iface_name: &str,
) -> Option<(u32, bool)> {
    let iface = dev.neutral.interfaces.get(iface_name)?;
    if !iface.is_enabled() || iface.bundle_id().is_some() {
        return None;
    }
    if iface.vrf().unwrap_or(DEFAULT_VRF) != vrf {
        return None;
    }
    for ospf in &dev.neutral.routing.ospf_processes {
        if ospf.vrf != vrf {
            continue;
        }
        if let Some(area) = ospf.area_for_interface(iface_name, iface.ipv4_addresses()) {
            return Some((area, ospf.is_interface_passive(iface_name)));
        }
    }
    None
}

fn append_ospf_session_edges(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    edges: &mut Vec<VisualEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    if !snapshot
        .devices()
        .values()
        .any(|d| !d.neutral.routing.ospf_processes.is_empty())
    {
        return;
    }

    for l3 in topology.layer3.edges() {
        let n1 = &l3.node1.node;
        let n2 = &l3.node2.node;
        if n1 == n2 {
            continue;
        }
        let (Some(d1), Some(d2)) = (snapshot.device(n1), snapshot.device(n2)) else {
            continue;
        };
        let p1 = find_ospf_participation(d1, &l3.vrf, &l3.node1.interface);
        let p2 = find_ospf_participation(d2, &l3.vrf, &l3.node2.interface);
        let (status, status_raw, reason, area) = match (p1, p2) {
            (None | Some((_, true)), None | Some((_, true))) => continue,
            (Some((a1, false)), Some((a2, false))) if a1 == a2 => {
                (EdgeStatus::Up, "COMPATIBLE", "", a1)
            }
            (Some((a1, _)), Some((a2, _))) if a1 != a2 => {
                (EdgeStatus::Down, "INCOMPATIBLE", "OSPF area mismatch", a1)
            }
            (Some((a1, _)), Some((_, _))) => {
                (EdgeStatus::Degraded, "HALF_OPEN", "one side is passive", a1)
            }
            (Some((a1, false)), None) => (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "remote interface does not participate in OSPF",
                a1,
            ),
            (None, Some((a2, false))) => (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "remote interface does not participate in OSPF",
                a2,
            ),
        };

        let (a, b) = if n1 <= n2 {
            (n1.clone(), n2.clone())
        } else {
            (n2.clone(), n1.clone())
        };
        if !seen.insert(("ospf".to_string(), a.clone(), b.clone())) {
            continue;
        }
        let mut metadata = kv_map([
            ("status", status_raw.to_string()),
            ("link_origin", "protocol".to_string()),
            ("vrf", l3.vrf.clone()),
            ("area", area.to_string()),
            ("interface", l3.node1.interface.clone()),
            ("remote_interface", l3.node2.interface.clone()),
        ]);
        if !reason.is_empty() {
            metadata.insert("reason".to_string(), reason.to_string());
            if status.is_problem() {
                metadata.insert("problem_reason".to_string(), reason.to_string());
            }
        }
        if is_mgmt_vrf(&l3.vrf)
            || is_mgmt_interface(&l3.node1.interface)
            || is_mgmt_interface(&l3.node2.interface)
        {
            metadata.insert("plane".to_string(), "mgmt".to_string());
        }
        edges.push(make_edge(
            format!("ospf:{a}-{b}"),
            a,
            b,
            Some(l3.node1.interface.clone()),
            Some(l3.node2.interface.clone()),
            format!("OSPF ({status_raw})"),
            "ospf",
            status,
            true,
            metadata,
        ));
    }
}

fn has_isis_interface(dev: &NeutralDeviceConfig, iface_name: &str) -> bool {
    dev.neutral
        .interfaces
        .get(iface_name)
        .is_some_and(|i| i.is_enabled() && i.isis().is_some())
}

fn append_isis_session_edges(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    edges: &mut Vec<VisualEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    if !snapshot
        .devices()
        .values()
        .any(|d| !d.neutral.routing.isis_processes.is_empty())
    {
        return;
    }

    for l3 in topology.layer3.edges() {
        let n1 = &l3.node1.node;
        let n2 = &l3.node2.node;
        if n1 == n2 {
            continue;
        }
        let (Some(d1), Some(d2)) = (snapshot.device(n1), snapshot.device(n2)) else {
            continue;
        };
        let i1 = has_isis_interface(d1, &l3.node1.interface);
        let i2 = has_isis_interface(d2, &l3.node2.interface);
        if !i1 && !i2 {
            continue;
        }
        let (a, b) = if n1 <= n2 {
            (n1.clone(), n2.clone())
        } else {
            (n2.clone(), n1.clone())
        };
        if !seen.insert(("isis".to_string(), a.clone(), b.clone())) {
            continue;
        }
        let (status, status_raw, reason) = if i1 && i2 {
            (EdgeStatus::Up, "COMPATIBLE", "")
        } else {
            (
                EdgeStatus::Down,
                "INCOMPATIBLE",
                "remote interface does not participate in IS-IS",
            )
        };
        let mut metadata = kv_map([
            ("status", status_raw.to_string()),
            ("link_origin", "protocol".to_string()),
            ("vrf", l3.vrf.clone()),
            ("interface", l3.node1.interface.clone()),
            ("remote_interface", l3.node2.interface.clone()),
        ]);
        if !reason.is_empty() {
            metadata.insert("reason".to_string(), reason.to_string());
            metadata.insert("problem_reason".to_string(), reason.to_string());
        }
        edges.push(make_edge(
            format!("isis:{a}-{b}"),
            a,
            b,
            Some(l3.node1.interface.clone()),
            Some(l3.node2.interface.clone()),
            format!("ISIS ({status_raw})"),
            "isis",
            status,
            true,
            metadata,
        ));
    }
}

fn build_l3_routing_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    append_l3_edges_with_shared_segments(
        snapshot,
        topology,
        "l3",
        "inferred_l3",
        |i1, i2| format!("L3 {i1} / {i2}"),
        nodes,
        &mut edges,
    );

    let mut seen_proto = BTreeSet::new();
    append_bgp_session_edges(snapshot, &mut edges, &mut seen_proto);
    append_ospf_session_edges(snapshot, topology, &mut edges, &mut seen_proto);
    append_isis_session_edges(snapshot, topology, &mut edges, &mut seen_proto);

    (edges, Vec::new())
}

fn build_vrf_evpn_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    let mut vrf_members: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (name, dev) in snapshot.devices() {
        for vrf_name in dev.neutral.vrfs.keys() {
            vrf_members
                .entry(vrf_name.clone())
                .or_default()
                .insert(name.clone());
        }
    }

    let groups = vrf_members
        .into_iter()
        .map(|(vrf, members)| VisualGroup {
            id: format!("vrf:{vrf}"),
            label: format!("VRF {vrf}"),
            kind: "vrf".to_string(),
            member_ids: members.into_iter().collect(),
        })
        .collect();

    for vxlan in &topology.vxlan_edges {
        edges.push(make_edge(
            format!("vxlan:{}-{}:{}", vxlan.node1, vxlan.node2, vxlan.vni),
            vxlan.node1.clone(),
            vxlan.node2.clone(),
            None,
            None,
            format!("VXLAN VNI {}", vxlan.vni),
            "vxlan",
            EdgeStatus::Up,
            false,
            BTreeMap::new(),
        ));
    }

    for tunnel in &topology.tunnel_edges {
        edges.push(make_edge(
            format!(
                "tunnel:{}:{}-{}:{}",
                tunnel.node1.node,
                tunnel.node1.interface,
                tunnel.node2.node,
                tunnel.node2.interface
            ),
            tunnel.node1.node.clone(),
            tunnel.node2.node.clone(),
            Some(tunnel.node1.interface.clone()),
            Some(tunnel.node2.interface.clone()),
            if tunnel.ipsec_profile.is_some() {
                "IPsec Tunnel".to_string()
            } else {
                "GRE Tunnel".to_string()
            },
            "tunnel",
            EdgeStatus::Up,
            false,
            BTreeMap::new(),
        ));
    }

    for sdwan in &topology.sdwan_overlay_edges {
        edges.push(make_edge(
            format!("sdwan:{}-{}:{}", sdwan.node1, sdwan.node2, sdwan.color),
            sdwan.node1.clone(),
            sdwan.node2.clone(),
            Some(sdwan.iface1.clone()),
            Some(sdwan.iface2.clone()),
            format!("SD-WAN {}", sdwan.color),
            "sdwan",
            EdgeStatus::Up,
            false,
            BTreeMap::new(),
        ));
    }

    if edges.is_empty() {
        let (l1_edges, _) = build_l1_lens(snapshot, topology, nodes);
        edges.extend(l1_edges);
    }

    (edges, groups)
}

fn build_security_nat_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let (mut edges, _) = build_l1_lens(snapshot, topology, nodes);
    let mut groups = Vec::new();
    let mut extra_nodes = Vec::new();
    let node_index: BTreeMap<String, usize> = build_node_index(nodes)
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();

    for (name, dev) in snapshot.devices() {
        let (acl_count, nat_count, zone_count, zp_count) =
            dev.neutral.security.as_deref().map_or((0, 0, 0, 0), |s| {
                (
                    s.ipv4_acls.len() + s.ipv6_acls.len(),
                    s.nat_rules.len(),
                    s.security_zones.len(),
                    s.zone_policies.len(),
                )
            });

        if let Some(&idx) = node_index.get(name.as_str()) {
            extend_kv(
                &mut nodes[idx].metadata,
                [
                    ("acls", acl_count.to_string()),
                    ("nat_rules", nat_count.to_string()),
                    ("security_zones", zone_count.to_string()),
                    ("zone_policies", zp_count.to_string()),
                ],
            );
        }

        if let Some(sec) = dev.neutral.security.as_deref() {
            for zone_name in sec.security_zones.keys() {
                groups.push(VisualGroup {
                    id: format!("zone:{name}:{zone_name}"),
                    label: format!("{name} zone {zone_name}"),
                    kind: "zone".to_string(),
                    member_ids: vec![name.clone()],
                });
            }
        }

        if let Some(svc) = dev.neutral.services.as_deref() {
            for (vip_name, vip) in &svc.virtual_servers {
                let vip_id = format!("vip:{name}:{vip_name}");
                let port_str = vip
                    .vip_port
                    .map_or_else(|| "any".to_string(), |p| p.to_string());
                let meta = kv_map([("vip_ip", vip.vip.to_string()), ("port", port_str.clone())]);
                extra_nodes.push(make_node(
                    vip_id.clone(),
                    format!("VIP {vip_name} ({}:{port_str})", vip.vip),
                    NodeKind::VirtualServer,
                    "vip",
                    5,
                    format!("Load-balancer virtual server hosted on {name}"),
                    extract_site_pod(name),
                    "proven",
                    meta,
                ));
                edges.push(make_edge(
                    format!("vip_edge:{name}-{vip_id}"),
                    name.clone(),
                    vip_id,
                    None,
                    None,
                    format!("VIP :{port_str}"),
                    "load_balancer",
                    EdgeStatus::Up,
                    false,
                    BTreeMap::new(),
                ));
            }
        }
    }

    nodes.extend(extra_nodes);
    (edges, groups)
}

fn build_epistemic_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let (edges, _) = build_l1_lens(snapshot, topology, nodes);
    let mut proven = Vec::new();
    let mut conditional = Vec::new();
    let mut unverifiable = Vec::new();

    for node in nodes.iter_mut() {
        if snapshot.device(&node.id).is_some() {
            let ledger = UnknownsLedger::from_device(snapshot, &node.id);
            node.metadata.insert(
                "residual_lines".to_string(),
                ledger.entries.len().to_string(),
            );
            node.metadata
                .insert("verdict".to_string(), node.epistemic_verdict.clone());
        }
        match node.epistemic_verdict.as_str() {
            "unverifiable" => unverifiable.push(node.id.clone()),
            "conditional" => conditional.push(node.id.clone()),
            _ => proven.push(node.id.clone()),
        }
    }

    let groups = [
        ("trust:proven", "Proven", proven),
        ("trust:conditional", "Conditional", conditional),
        ("trust:unverifiable", "Unverifiable", unverifiable),
    ]
    .into_iter()
    .filter(|(_, _, members)| !members.is_empty())
    .map(|(id, label, member_ids)| VisualGroup {
        id: id.to_string(),
        label: label.to_string(),
        kind: "epistemic".to_string(),
        member_ids,
    })
    .collect();
    (edges, groups)
}

fn remap_folded_edges_and_groups(
    remap: &BTreeMap<String, String>,
    edges: &mut Vec<VisualEdge>,
    groups: &mut [VisualGroup],
) {
    let mut dedup_edges = BTreeMap::new();
    for mut edge in std::mem::take(edges) {
        if let Some(mapped) = remap.get(&edge.source) {
            edge.source.clone_from(mapped);
        }
        if let Some(mapped) = remap.get(&edge.target) {
            edge.target.clone_from(mapped);
        }
        if edge.source == edge.target {
            continue;
        }
        let key = (
            edge.source.clone(),
            edge.target.clone(),
            edge.protocol.clone(),
        );
        edge.id = format!("folded:{}:{}-{}", edge.protocol, edge.source, edge.target);
        dedup_edges.entry(key).or_insert(edge);
    }
    *edges = dedup_edges.into_values().collect();

    for group in groups.iter_mut() {
        let mut updated = BTreeSet::new();
        for member in &group.member_ids {
            if let Some(mapped) = remap.get(member) {
                updated.insert(mapped.clone());
            } else {
                updated.insert(member.clone());
            }
        }
        group.member_ids = updated.into_iter().collect();
    }
}

fn apply_symmetry_folding(
    symmetry: &SiteSymmetryReport,
    expand_cohort: Option<&str>,
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
    groups: &mut [VisualGroup],
) -> usize {
    let mut remap: BTreeMap<String, String> = BTreeMap::new();
    let mut folded_nodes = Vec::new();
    let mut folded_count = 0_usize;

    for cohort in &symmetry.cohorts {
        if cohort.is_snowflake || cohort.members.len() < 2 {
            continue;
        }
        if expand_cohort == Some(cohort.cohort_id.as_str()) {
            continue;
        }

        let cohort_node_id = format!("cohort:{}", cohort.cohort_id);
        let mut matched_devices = Vec::new();
        for node in nodes.iter() {
            if node.kind != NodeKind::Device || node.is_snowflake {
                continue;
            }
            let site_prefix = site_prefix_of(&node.id);
            if cohort
                .members
                .iter()
                .any(|m| m == &node.id || m == site_prefix)
            {
                matched_devices.push(node.id.clone());
                remap.insert(node.id.clone(), cohort_node_id.clone());
            }
        }

        if matched_devices.len() < 2 {
            for dev in &matched_devices {
                remap.remove(dev);
            }
            continue;
        }

        folded_count += 1;
        let total_unknowns: usize = nodes
            .iter()
            .filter(|n| remap.get(&n.id) == Some(&cohort_node_id))
            .map(|n| n.unknown_count)
            .sum();
        let metadata = kv_map([
            ("cohort_id", cohort.cohort_id.clone()),
            ("canonical_site", cohort.canonical_site.clone()),
            ("member_sites", cohort.members.join(", ")),
            ("fingerprint", cohort.fingerprint_hex.clone()),
        ]);
        folded_nodes.push(make_cohort_node(
            cohort_node_id,
            format!("{} (×{})", cohort.canonical_site, cohort.members.len()),
            None,
            "cohort",
            3,
            "Symmetry-folded isomorphic site cohort",
            Some(cohort.canonical_site.clone()),
            total_unknowns,
            None,
            cohort.members.len(),
            matched_devices,
            metadata,
        ));
    }

    if folded_count == 0 {
        return 0;
    }

    nodes.retain(|n| !remap.contains_key(&n.id));
    nodes.extend(folded_nodes);
    remap_folded_edges_and_groups(&remap, edges, groups);

    folded_count
}

fn apply_coi_pruning(
    seeds: &[String],
    max_hops: usize,
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
    groups: &mut Vec<VisualGroup>,
) {
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in edges.iter() {
        adj.entry(edge.source.as_str())
            .or_default()
            .push(edge.target.as_str());
        adj.entry(edge.target.as_str())
            .or_default()
            .push(edge.source.as_str());
    }

    let valid_ids: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();

    for seed in seeds {
        if valid_ids.contains(seed.as_str()) && visited.insert(seed.clone()) {
            queue.push_back((seed.clone(), 0));
        }
    }

    while let Some((curr, depth)) = queue.pop_front() {
        if depth >= max_hops {
            continue;
        }
        if let Some(neighbors) = adj.get(curr.as_str()) {
            for &nbr in neighbors {
                if visited.insert(nbr.to_string()) {
                    queue.push_back((nbr.to_string(), depth + 1));
                }
            }
        }
    }

    nodes.retain(|n| visited.contains(&n.id));
    edges.retain(|e| visited.contains(&e.source) && visited.contains(&e.target));
    for group in groups.iter_mut() {
        group.member_ids.retain(|m| visited.contains(m));
    }
    groups.retain(|g| !g.member_ids.is_empty());
}

fn infer_site_prefix(id: &str) -> String {
    if let Some((dir, _)) = id.split_once('/') {
        return dir.to_string();
    }
    if let Some((prefix, _)) = id.split_once('-') {
        return prefix.to_string();
    }
    if let Some((prefix, _)) = id.split_once('_') {
        return prefix.to_string();
    }
    "fleet".to_string()
}

fn apply_custom_regex_cohort_folding(
    cohort_regex: &str,
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
    groups: &mut [VisualGroup],
) -> usize {
    let mut buckets: BTreeMap<CohortKey, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if node.kind != NodeKind::Device {
            continue;
        }
        let key = extract_cohort_key(cohort_regex, &node.id).unwrap_or_else(|| "other".to_string());
        buckets
            .entry((key, "cohort".to_string(), "regex".to_string()))
            .or_default()
            .push(idx);
    }

    let ranked = rank_cohorts(buckets);
    let max_cohorts = MAX_AUTO_FOLD_NODES.saturating_sub(1);
    let mut remap: BTreeMap<String, String> = BTreeMap::new();
    let mut folded_nodes: Vec<VisualNode> = Vec::new();
    let mut folded_count = 0_usize;

    for ((site, _role, _plat), member_indices) in ranked.iter().take(max_cohorts) {
        let count = member_indices.len();
        let cohort_id = format!("regex:{site}");
        let cohort_node_id = format!("cohort:{cohort_id}");
        let mut total_unknowns = 0_usize;
        let mut sample_members = Vec::with_capacity(count.min(MAX_COHORT_SAMPLE_MEMBERS));
        let mut min_tier = 6_u8;
        let mut platform = None;

        for (i, &idx) in member_indices.iter().enumerate() {
            let n = &nodes[idx];
            if i == 0 {
                platform.clone_from(&n.platform);
            }
            min_tier = min_tier.min(n.tier);
            total_unknowns += n.unknown_count;
            if sample_members.len() < MAX_COHORT_SAMPLE_MEMBERS {
                sample_members.push(n.id.clone());
            }
            remap.insert(n.id.clone(), cohort_node_id.clone());
        }

        let metadata = kv_map([
            ("cohort_id", cohort_id),
            ("site", site.clone()),
            ("cohort_regex", cohort_regex.to_string()),
            ("member_count", count.to_string()),
        ]);
        folded_nodes.push(make_cohort_node(
            cohort_node_id,
            format!("{site} (×{count})"),
            platform,
            "cohort",
            min_tier.min(4),
            format!("Custom regex cohort ({cohort_regex} → {site})"),
            Some(site.clone()),
            total_unknowns,
            None,
            count,
            sample_members,
            metadata,
        ));
        folded_count += 1;
    }

    if ranked.len() > max_cohorts {
        let mut tail_count = 0_usize;
        let mut tail_unknowns = 0_usize;
        let mut tail_samples = Vec::new();
        for (_, member_indices) in ranked.iter().skip(max_cohorts) {
            for &idx in member_indices {
                let n = &nodes[idx];
                tail_count += 1;
                tail_unknowns += n.unknown_count;
                if tail_samples.len() < MAX_COHORT_SAMPLE_MEMBERS {
                    tail_samples.push(n.id.clone());
                }
                remap.insert(n.id.clone(), "cohort:other_fleet".to_string());
            }
        }
        if tail_count > 0 {
            folded_nodes.push(make_tail_cohort_node(
                "Custom regex cohort tail",
                tail_unknowns,
                None,
                tail_count,
                tail_samples,
                false,
            ));
            folded_count += 1;
        }
    }

    if folded_count == 0 {
        return 0;
    }

    nodes.retain(|n| !remap.contains_key(&n.id));
    nodes.extend(folded_nodes);
    remap_folded_edges_and_groups(&remap, edges, groups);
    folded_count
}

#[allow(clippy::too_many_lines)]
fn apply_large_fleet_auto_folding(
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
    groups: &mut [VisualGroup],
) -> usize {
    let mut buckets: BTreeMap<CohortKey, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if node.kind != NodeKind::Device {
            continue;
        }
        let site = infer_site_prefix(&node.id);
        let plat = node
            .platform
            .as_deref()
            .unwrap_or("generic")
            .to_ascii_lowercase();
        buckets
            .entry((site, node.role.clone(), plat))
            .or_default()
            .push(idx);
    }

    let ranked = rank_cohorts(buckets);

    let max_cohorts = MAX_AUTO_FOLD_NODES.saturating_sub(1);
    let mut remap: BTreeMap<String, String> = BTreeMap::new();
    let mut folded_nodes: Vec<VisualNode> = Vec::new();
    let mut folded_count = 0_usize;

    for ((site, role, plat), member_indices) in ranked.iter().take(max_cohorts) {
        let count = member_indices.len();
        let cohort_id = format!("{site}:{role}:{plat}");
        let cohort_node_id = format!("cohort:{cohort_id}");
        let mut total_unknowns = 0_usize;
        let mut sample_members = Vec::with_capacity(count.min(MAX_COHORT_SAMPLE_MEMBERS));
        let mut tier = 3_u8;
        let mut platform = None;

        for (i, &idx) in member_indices.iter().enumerate() {
            let n = &nodes[idx];
            if i == 0 {
                tier = n.tier;
                platform.clone_from(&n.platform);
            }
            total_unknowns += n.unknown_count;
            if sample_members.len() < MAX_COHORT_SAMPLE_MEMBERS {
                sample_members.push(n.id.clone());
            }
            remap.insert(n.id.clone(), cohort_node_id.clone());
        }

        let metadata = kv_map([
            ("cohort_id", cohort_id),
            ("site", site.clone()),
            ("role", role.clone()),
            ("platform", plat.clone()),
            ("member_count", count.to_string()),
        ]);
        folded_nodes.push(make_cohort_node(
            cohort_node_id,
            format!("{site} {role} (×{count})"),
            platform,
            role.clone(),
            tier,
            format!("Large-fleet auto-folded cohort ({site} {role})"),
            Some(site.clone()),
            total_unknowns,
            None,
            count,
            sample_members,
            metadata,
        ));
        folded_count += 1;
    }

    if ranked.len() > max_cohorts {
        let other_id = "cohort:other_fleet".to_string();
        let mut tail_count = 0_usize;
        let mut tail_unknowns = 0_usize;
        let mut tail_samples = Vec::new();
        for (_, member_indices) in ranked.iter().skip(max_cohorts) {
            for &idx in member_indices {
                let n = &nodes[idx];
                tail_count += 1;
                tail_unknowns += n.unknown_count;
                if tail_samples.len() < MAX_COHORT_SAMPLE_MEMBERS {
                    tail_samples.push(n.id.clone());
                }
                remap.insert(n.id.clone(), other_id.clone());
            }
        }
        folded_nodes.push(make_tail_cohort_node(
            "Large-fleet tail cohort",
            tail_unknowns,
            None,
            tail_count,
            tail_samples,
            false,
        ));
        folded_count += 1;
    }

    nodes.retain(|n| !remap.contains_key(&n.id));
    nodes.extend(folded_nodes);
    remap_folded_edges_and_groups(&remap, edges, groups);
    folded_count
}

fn retain_edges_for_nodes(nodes: &[VisualNode], edges: &mut Vec<VisualEdge>) {
    let kept: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    edges.retain(|e| kept.contains(e.source.as_str()) && kept.contains(e.target.as_str()));
}

fn apply_auto_fold_caps(nodes: &mut Vec<VisualNode>, edges: &mut Vec<VisualEdge>) -> bool {
    let mut truncated = false;
    if nodes.len() > MAX_AUTO_FOLD_NODES {
        nodes.truncate(MAX_AUTO_FOLD_NODES);
        truncated = true;
    }
    retain_edges_for_nodes(nodes, edges);
    if edges.len() > MAX_AUTO_FOLD_EDGES {
        edges.truncate(MAX_AUTO_FOLD_EDGES);
        truncated = true;
    }
    truncated
}

fn apply_element_cap(
    max_elements: usize,
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
) -> bool {
    if max_elements == 0 || nodes.len() + edges.len() <= max_elements {
        return false;
    }
    nodes.truncate(max_elements.min(nodes.len()));
    retain_edges_for_nodes(nodes, edges);
    let remaining_edges = max_elements.saturating_sub(nodes.len());
    if edges.len() > remaining_edges {
        edges.truncate(remaining_edges);
    }
    true
}

fn enrich_endpoint_l3_l2(
    iface: &hier_config_ir::InterfaceConfig,
    prefix: &str,
    metadata: &mut BTreeMap<String, String>,
) {
    if let Some(l3) = iface.l3.as_deref() {
        if let Some(ip) = l3.ipv4_addresses.first() {
            metadata.insert(format!("{prefix}_ip"), ip.to_string());
        } else if let Some(ip6) = l3.ipv6_addresses.first() {
            metadata.insert(format!("{prefix}_ip"), ip6.to_string());
        }
        if let Some(ip6) = l3.ipv6_addresses.first() {
            metadata.insert(format!("{prefix}_ipv6"), ip6.to_string());
        }
        if let Some(vrf) = &l3.vrf {
            metadata.insert(format!("{prefix}_vrf"), vrf.clone());
            metadata
                .entry("vrf".to_string())
                .or_insert_with(|| vrf.clone());
        }
    }
    if let Some(l2) = iface.l2.as_deref() {
        if let Some(vlan) = l2.access_vlan {
            metadata
                .entry("access_vlan".to_string())
                .or_insert_with(|| vlan.to_string());
        }
        if let Some(nv) = l2.native_vlan {
            metadata
                .entry("native_vlan".to_string())
                .or_insert_with(|| nv.to_string());
        }
        if !l2.allowed_vlans.is_empty() {
            metadata
                .entry("allowed_vlans".to_string())
                .or_insert_with(|| format!("{:?}", l2.allowed_vlans));
        }
    }
}

fn enrich_endpoint_acls(
    iface: &hier_config_ir::InterfaceConfig,
    prefix: &str,
    metadata: &mut BTreeMap<String, String>,
) {
    let Some(sec) = iface.security.as_deref() else {
        return;
    };
    let mut acls = Vec::new();
    for (tag, acl) in [
        ("in", &sec.ingress_ipv4_acl),
        ("out", &sec.egress_ipv4_acl),
        ("in6", &sec.ingress_ipv6_acl),
        ("out6", &sec.egress_ipv6_acl),
    ] {
        if let Some(name) = acl {
            acls.push(format!("{tag}:{name}"));
        }
    }
    if !acls.is_empty() {
        metadata.insert(format!("{prefix}_acls"), acls.join(", "));
    }
}

fn enrich_endpoint_metadata(
    iface: &hier_config_ir::InterfaceConfig,
    prefix: &str,
    metadata: &mut BTreeMap<String, String>,
) -> (bool, Option<u32>) {
    let enabled = iface.is_enabled();
    metadata.insert(
        format!("{prefix}_admin"),
        if enabled { "up" } else { "down" }.to_string(),
    );
    if let Some(mtu) = iface.mtu {
        metadata.insert(format!("{prefix}_mtu"), mtu.to_string());
    }
    if let Some(desc) = iface.description.as_deref()
        && !desc.is_empty()
    {
        metadata.insert(format!("{prefix}_desc"), desc.to_string());
    }
    enrich_endpoint_l3_l2(iface, prefix, metadata);
    enrich_endpoint_acls(iface, prefix, metadata);
    (enabled, iface.mtu)
}

fn enrich_interface_edge_metadata(
    snapshot: &NetworkSnapshot,
    src_node: &str,
    src_iface: &str,
    dst_node: &str,
    dst_iface: &str,
    metadata: &mut BTreeMap<String, String>,
) -> EdgeStatus {
    let mut src_up = true;
    let mut dst_up = true;
    let mut src_mtu = None;
    let mut dst_mtu = None;

    if let Some(iface) = snapshot
        .device(src_node)
        .and_then(|d| d.neutral.interfaces.get(src_iface))
    {
        (src_up, src_mtu) = enrich_endpoint_metadata(iface, "source", metadata);
    }
    if let Some(iface) = snapshot
        .device(dst_node)
        .and_then(|d| d.neutral.interfaces.get(dst_iface))
    {
        (dst_up, dst_mtu) = enrich_endpoint_metadata(iface, "target", metadata);
    }

    if is_mgmt_interface(src_iface)
        || is_mgmt_interface(dst_iface)
        || metadata.get("vrf").is_some_and(|v| is_mgmt_vrf(v))
        || metadata.get("source_vrf").is_some_and(|v| is_mgmt_vrf(v))
        || metadata.get("target_vrf").is_some_and(|v| is_mgmt_vrf(v))
    {
        metadata.insert("plane".to_string(), "mgmt".to_string());
    }

    if !src_up || !dst_up {
        let reason = match (src_up, dst_up) {
            (false, false) => {
                format!("Both {src_node}:{src_iface} and {dst_node}:{dst_iface} are admin down")
            }
            (false, true) => format!("{src_node}:{src_iface} is administratively shutdown"),
            _ => format!("{dst_node}:{dst_iface} is administratively shutdown"),
        };
        metadata.insert("problem_reason".to_string(), reason);
        return EdgeStatus::Down;
    }
    if let (Some(m1), Some(m2)) = (src_mtu, dst_mtu)
        && m1 != m2
    {
        metadata.insert(
            "problem_reason".to_string(),
            format!("MTU mismatch: {src_node}:{src_iface} ({m1}) vs {dst_node}:{dst_iface} ({m2})"),
        );
        return EdgeStatus::Degraded;
    }
    EdgeStatus::Up
}

fn filter_mgmt_plane(
    include_mgmt: bool,
    coi_nodes: &[String],
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
) -> (usize, usize) {
    let oob_node_ids: BTreeSet<String> = nodes
        .iter()
        .filter(|n| n.tier == 6 || n.metadata.get("plane").is_some_and(|p| p == "mgmt"))
        .map(|n| n.id.clone())
        .collect();

    // Tag any edge touching an OOB/Mgmt device or Mgmt interface/VRF.
    for edge in edges.iter_mut() {
        let touches_oob =
            oob_node_ids.contains(&edge.source) || oob_node_ids.contains(&edge.target);
        let touches_mgmt_iface = edge.source_iface.as_deref().is_some_and(is_mgmt_interface)
            || edge.target_iface.as_deref().is_some_and(is_mgmt_interface);
        let touches_mgmt_vrf = edge.metadata.get("vrf").is_some_and(|v| is_mgmt_vrf(v));
        if touches_oob || touches_mgmt_iface || touches_mgmt_vrf {
            edge.metadata
                .entry("plane".to_string())
                .or_insert_with(|| "mgmt".to_string());
        }
    }

    if include_mgmt {
        return (0, 0);
    }

    let before_edges = edges.len();
    edges.retain(|e| e.metadata.get("plane").map(String::as_str) != Some("mgmt"));
    let hidden_edges = before_edges - edges.len();

    let mut active_endpoints: BTreeSet<String> = BTreeSet::new();
    for edge in edges.iter() {
        active_endpoints.insert(edge.source.clone());
        active_endpoints.insert(edge.target.clone());
    }
    let coi_set: BTreeSet<&str> = coi_nodes.iter().map(String::as_str).collect();

    let before_nodes = nodes.len();
    nodes.retain(|n| {
        if coi_set.contains(n.id.as_str()) {
            return true;
        }
        // Hide pure-OOB devices (tier 6) and mgmt-only SharedSegment nodes with no remaining edges.
        if n.tier == 6 && !active_endpoints.contains(&n.id) {
            return false;
        }
        if n.kind == NodeKind::SharedSegment && !active_endpoints.contains(&n.id) {
            return false;
        }
        true
    });
    let hidden_nodes = before_nodes - nodes.len();
    (hidden_edges, hidden_nodes)
}

fn summarize_bundle_label(protocol: &str, items: &[VisualEdge]) -> String {
    let count = items.len();
    let mut ifaces: Vec<&str> = items
        .iter()
        .filter_map(|e| e.source_iface.as_deref().or(e.target_iface.as_deref()))
        .collect();
    ifaces.sort_unstable();
    ifaces.dedup();

    let all_svi = !ifaces.is_empty() && ifaces.iter().all(|i| is_svi_interface(i));
    let proto_label = if all_svi {
        "L3 SVIs".to_string()
    } else {
        protocol.to_ascii_uppercase()
    };
    if let (Some(first), Some(last)) = (ifaces.first(), ifaces.last()) {
        if first == last {
            format!("{count}× {proto_label} ({first})")
        } else {
            format!("{count}× {proto_label} ({first}..{last})")
        }
    } else {
        format!("{count}× {proto_label}")
    }
}

fn bundle_parallel_edges(edges: &mut Vec<VisualEdge>) {
    let mut grouped: BTreeMap<(String, String, String), Vec<VisualEdge>> = BTreeMap::new();
    for edge in std::mem::take(edges) {
        let (a, b) = if edge.source <= edge.target {
            (edge.source.clone(), edge.target.clone())
        } else {
            (edge.target.clone(), edge.source.clone())
        };
        grouped
            .entry((a, b, edge.protocol.clone()))
            .or_default()
            .push(edge);
    }

    let mut out = Vec::with_capacity(grouped.len());
    for ((a, b, protocol), mut group) in grouped {
        if group.len() == 1 {
            if let Some(single) = group.pop() {
                out.push(single);
            }
            continue;
        }

        group.sort_by(|x, y| {
            x.status
                .severity_rank()
                .cmp(&y.status.severity_rank())
                .then_with(|| x.source_iface.cmp(&y.source_iface))
                .then_with(|| x.target_iface.cmp(&y.target_iface))
                .then_with(|| x.id.cmp(&y.id))
        });

        let worst_status = group
            .iter()
            .map(|e| e.status)
            .min_by_key(|s| s.severity_rank())
            .unwrap_or(EdgeStatus::Up);
        let bidirectional = group.iter().all(|e| e.bidirectional);
        let bundle_count = group.len();
        let label = summarize_bundle_label(&protocol, &group);

        let mut metadata = BTreeMap::new();
        metadata.insert("bundle_count".to_string(), bundle_count.to_string());
        if let Some(origin) = group.first().and_then(|e| e.metadata.get("link_origin")) {
            metadata.insert("link_origin".to_string(), origin.clone());
        }
        if let Some(reason) = group
            .iter()
            .find_map(|e| e.metadata.get("problem_reason").cloned())
        {
            metadata.insert("problem_reason".to_string(), reason);
        }

        let bundled_items: Vec<BundledLinkSummary> = group
            .into_iter()
            .map(|e| {
                let subnet_or_vlan = e
                    .metadata
                    .get("subnet")
                    .or_else(|| e.metadata.get("access_vlan"))
                    .or_else(|| e.metadata.get("source_ip"))
                    .cloned();
                let problem_reason = e.metadata.get("problem_reason").cloned();
                BundledLinkSummary {
                    source_iface: e.source_iface,
                    target_iface: e.target_iface,
                    label: e.label,
                    protocol: e.protocol,
                    status: e.status,
                    subnet_or_vlan,
                    problem_reason,
                }
            })
            .collect();

        out.push(VisualEdge {
            id: format!("bundle:{protocol}:{a}-{b}"),
            source: a,
            target: b,
            source_iface: None,
            target_iface: None,
            label,
            protocol,
            status: worst_status,
            bidirectional,
            bundle_count,
            bundled_items,
            metadata,
        });
    }

    *edges = out;
}

fn assign_keyed_tiers<K: Ord>(
    nodes: &mut [VisualNode],
    key_fn: impl Fn(&VisualNode) -> K,
    label_fn: impl Fn(K) -> String,
) {
    let keys: BTreeSet<K> = nodes.iter().map(&key_fn).collect();
    let key_to_tier: BTreeMap<K, u8> = keys
        .into_iter()
        .enumerate()
        .map(|(i, k)| (k, u8::try_from(i).unwrap_or(u8::MAX)))
        .collect();
    for node in nodes.iter_mut() {
        let k = key_fn(node);
        node.tier = key_to_tier.get(&k).copied().unwrap_or(0);
        node.tier_label = label_fn(k);
    }
}

fn primary_vrf_of(node: &VisualNode) -> Option<String> {
    let vrfs: Vec<&str> = node.metadata.get("vrf_list").map_or_default(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    });
    let is_default_vrf = |v: &str| {
        v.eq_ignore_ascii_case("default")
            || v.eq_ignore_ascii_case("global")
            || v.eq_ignore_ascii_case("grt")
    };
    vrfs.iter()
        .copied()
        .find(|v| !is_default_vrf(v) && !is_mgmt_vrf(v))
        .or_else(|| vrfs.iter().copied().find(|v| !is_default_vrf(v)))
        .map(str::to_string)
}

fn format_mlag_domain_label(platform: Option<&str>, domain_id: &str) -> String {
    let plat_lower = platform.unwrap_or_default().to_ascii_lowercase();
    let dom = domain_id.trim();
    if plat_lower.contains("nxos") {
        format!("vPC Domain {dom}")
    } else if plat_lower.contains("aoscx")
        || dom.eq_ignore_ascii_case("vsx")
        || dom.to_ascii_lowercase().starts_with("vsx-")
    {
        format!("VSX: {dom}")
    } else if dom.chars().all(|c| c.is_ascii_digit()) {
        format!("vPC Domain {dom}")
    } else {
        format!("MLAG: {dom}")
    }
}

const fn is_non_default_vlan(vlan: u16) -> bool {
    !matches!(vlan, 1 | 1002..=1005)
}

fn collect_device_non_default_vlans(dev: &NeutralDeviceConfig) -> BTreeSet<u16> {
    const MAX_ALLOWED_VLAN_EXPANSION: usize = 512;
    let mut vlans = BTreeSet::new();
    if let Some(sw) = dev.neutral.switching.as_deref() {
        for &vid in sw.vlans.keys() {
            if is_non_default_vlan(vid) {
                vlans.insert(vid);
            }
        }
    }
    for iface in dev.neutral.interfaces.values() {
        if let Some(vid) = iface.access_vlan()
            && is_non_default_vlan(vid)
        {
            vlans.insert(vid);
        }
        if let Some(vid) = iface.native_vlan()
            && is_non_default_vlan(vid)
        {
            vlans.insert(vid);
        }
        if let Some(allowed) = iface.allowed_vlans()
            && allowed.len() <= MAX_ALLOWED_VLAN_EXPANSION
        {
            for vid in allowed {
                if is_non_default_vlan(vid) {
                    vlans.insert(vid);
                }
            }
        }
    }
    vlans
}

fn format_l2_domain_label(domain_num: usize, vlans: &BTreeSet<u16>) -> String {
    if vlans.is_empty() {
        return format!("L2 Domain {domain_num} (STP / Default VLAN)");
    }
    if vlans.len() == 1
        && let Some(&v) = vlans.iter().next()
    {
        return format!("L2 Domain {domain_num} (VLAN {v})");
    }
    let sample: Vec<String> = vlans.iter().take(4).map(u16::to_string).collect();
    if vlans.len() <= 4 {
        format!("L2 Domain {domain_num} (VLANs {})", sample.join(", "))
    } else {
        format!("L2 Domain {domain_num} (VLANs {}, …)", sample.join(", "))
    }
}

fn link_l2_pair(has_l2: &mut [bool], adj: &mut [Vec<usize>], u: usize, v: usize) {
    if u != v {
        has_l2[u] = true;
        has_l2[v] = true;
        adj[u].push(v);
        adj[v].push(u);
    }
}

fn connect_chain(adj: &mut [Vec<usize>], members: &[usize]) {
    for w in members.windows(2) {
        adj[w[0]].push(w[1]);
        adj[w[1]].push(w[0]);
    }
}

fn populate_l2_snapshot_signals(
    nodes: &[VisualNode],
    id_to_idx: &BTreeMap<&str, usize>,
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    has_l2: &mut [bool],
    node_vlans: &mut [BTreeSet<u16>],
    adj: &mut [Vec<usize>],
) {
    for (idx, node) in nodes.iter().enumerate() {
        if let Some(dev) = snapshot.device(&node.id) {
            let has_sw_cfg = dev
                .neutral
                .switching
                .as_deref()
                .is_some_and(|s| !s.vlans.is_empty() || s.stp.is_some() || s.mlag.is_some());
            if has_sw_cfg || dev.neutral.interfaces.values().any(|i| i.l2.is_some()) {
                has_l2[idx] = true;
            }
            node_vlans[idx].extend(collect_device_non_default_vlans(dev));
        }
    }
    for domain in topology.layer2.broadcast_domains() {
        let mut members: Vec<usize> = domain
            .iter()
            .filter_map(|ep| id_to_idx.get(ep.node.as_str()).copied())
            .collect();
        members.sort_unstable();
        members.dedup();
        if members.len() >= 2 {
            for &m in &members {
                has_l2[m] = true;
            }
            connect_chain(adj, &members);
        }
    }
    for pair in &topology.mlag_pairs {
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(pair.node1.as_str()),
            id_to_idx.get(pair.node2.as_str()),
        ) {
            link_l2_pair(has_l2, adj, u, v);
        }
    }
    for (&vlan, stp_vlan) in topology.stp.vlans() {
        let mut members: Vec<usize> = stp_vlan
            .ports
            .keys()
            .filter_map(|ni| id_to_idx.get(ni.node.as_str()).copied())
            .collect();
        members.sort_unstable();
        members.dedup();
        for &m in &members {
            has_l2[m] = true;
            if is_non_default_vlan(vlan) {
                node_vlans[m].insert(vlan);
            }
        }
        connect_chain(adj, &members);
    }
}

fn collect_l2_components(
    has_l2: &[bool],
    node_vlans: &[BTreeSet<u16>],
    adj: &[Vec<usize>],
) -> Vec<(Vec<usize>, BTreeSet<u16>)> {
    let mut visited = vec![false; has_l2.len()];
    let mut domains: Vec<(Vec<usize>, BTreeSet<u16>)> = Vec::new();
    for start in 0..has_l2.len() {
        if !has_l2[start] || visited[start] {
            continue;
        }
        let mut comp = Vec::new();
        let mut comp_vlans = BTreeSet::new();
        let mut q = VecDeque::new();
        visited[start] = true;
        q.push_back(start);
        while let Some(u) = q.pop_front() {
            comp.push(u);
            comp_vlans.extend(&node_vlans[u]);
            for &v in &adj[u] {
                if has_l2[v] && !visited[v] {
                    visited[v] = true;
                    q.push_back(v);
                }
            }
        }
        comp.sort_unstable();
        domains.push((comp, comp_vlans));
    }
    domains.sort_by(|a, b| {
        b.0.len()
            .cmp(&a.0.len())
            .then_with(|| a.1.iter().next().cmp(&b.1.iter().next()))
            .then_with(|| a.0.first().cmp(&b.0.first()))
    });
    domains
}

fn apply_l2_domain_grouping(
    nodes: &mut [VisualNode],
    edges: &[VisualEdge],
    ctx: Option<(&NetworkSnapshot, &SynthesizedTopology)>,
) {
    let id_to_idx = build_node_index(nodes);
    let mut has_l2 = vec![false; nodes.len()];
    let mut node_vlans: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); nodes.len()];
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];

    for edge in edges {
        if matches!(edge.protocol.as_str(), "stp" | "l2" | "mlag")
            && let (Some(&u), Some(&v)) = (
                id_to_idx.get(edge.source.as_str()),
                id_to_idx.get(edge.target.as_str()),
            )
        {
            link_l2_pair(&mut has_l2, &mut adj, u, v);
        }
    }
    if let Some((snapshot, topology)) = ctx {
        populate_l2_snapshot_signals(
            nodes,
            &id_to_idx,
            snapshot,
            topology,
            &mut has_l2,
            &mut node_vlans,
            &mut adj,
        );
    }

    let mut by_vlan: BTreeMap<u16, Vec<usize>> = BTreeMap::new();
    for (idx, vlans) in node_vlans.iter().enumerate() {
        for &v in vlans {
            by_vlan.entry(v).or_default().push(idx);
        }
    }
    for members in by_vlan.values() {
        connect_chain(&mut adj, members);
    }

    let domains = collect_l2_components(&has_l2, &node_vlans, &adj);
    let domain_count = domains.len();
    for (d_idx, (comp, vlans)) in domains.into_iter().enumerate() {
        let tier_u8 = u8::try_from(d_idx).unwrap_or(u8::MAX);
        let label = format_l2_domain_label(d_idx + 1, &vlans);
        for idx in comp {
            nodes[idx].tier = tier_u8;
            nodes[idx].tier_label.clone_from(&label);
        }
    }

    let l3_tier = u8::try_from(domain_count).unwrap_or(u8::MAX);
    for (idx, node) in nodes.iter_mut().enumerate() {
        if !has_l2[idx] {
            node.tier = l3_tier;
            node.tier_label = "L3-Only / No L2".to_string();
        }
    }
}

fn apply_connected_component_grouping(nodes: &mut [VisualNode], edges: &[VisualEdge]) {
    let id_to_idx = build_node_index(nodes);
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); nodes.len()];
    for edge in edges {
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(edge.source.as_str()),
            id_to_idx.get(edge.target.as_str()),
        ) {
            adj[u].push(v);
            adj[v].push(u);
        }
    }
    let mut visited = vec![false; nodes.len()];
    let mut components: Vec<Vec<usize>> = Vec::new();
    for start in 0..nodes.len() {
        if visited[start] {
            continue;
        }
        let mut comp = Vec::new();
        let mut q = VecDeque::new();
        visited[start] = true;
        q.push_back(start);
        while let Some(u) = q.pop_front() {
            comp.push(u);
            for &v in &adj[u] {
                if !visited[v] {
                    visited[v] = true;
                    q.push_back(v);
                }
            }
        }
        comp.sort_unstable();
        components.push(comp);
    }
    components.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a.first().cmp(&b.first()))
    });
    for (c_idx, comp) in components.into_iter().enumerate() {
        let tier_u8 = u8::try_from(c_idx).unwrap_or(u8::MAX);
        let label = format!("Component {} ({} nodes)", c_idx + 1, comp.len());
        for idx in comp {
            nodes[idx].tier = tier_u8;
            nodes[idx].tier_label.clone_from(&label);
        }
    }
}

fn apply_group_by(
    group_by: GroupBy,
    nodes: &mut [VisualNode],
    edges: &[VisualEdge],
    ctx: Option<(&NetworkSnapshot, &SynthesizedTopology)>,
) {
    match group_by {
        GroupBy::ArchitecturalLayer => {}
        GroupBy::SitePod => assign_keyed_tiers(
            nodes,
            |n| {
                n.site_pod
                    .clone()
                    .unwrap_or_else(|| "ungrouped".to_string())
            },
            |k| format!("Pod: {k}"),
        ),
        GroupBy::BgpAsn => assign_keyed_tiers(
            nodes,
            |n| {
                n.metadata.get("bgp_as").map_or_else(
                    || (2_u8, 0_u32, "No BGP".to_string()),
                    |asn| {
                        asn.parse::<u32>().map_or_else(
                            |_| (1_u8, 0_u32, format!("AS {asn}")),
                            |num| (0_u8, num, format!("AS {num}")),
                        )
                    },
                )
            },
            |(_, _, label)| label,
        ),
        GroupBy::MlagVpc => assign_keyed_tiers(
            nodes,
            |n| {
                n.metadata
                    .get("mlag_domain")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .map_or_else(
                        || (1_u8, "Standalone".to_string()),
                        |dom| (0_u8, format_mlag_domain_label(n.platform.as_deref(), dom)),
                    )
            },
            |(_, label)| label,
        ),
        GroupBy::L2Domain => apply_l2_domain_grouping(nodes, edges, ctx),
        GroupBy::Vrf => assign_keyed_tiers(
            nodes,
            |n| {
                primary_vrf_of(n).map_or_else(
                    || (1_u8, "Default / Global VRF".to_string()),
                    |vrf| (0_u8, format!("VRF {vrf}")),
                )
            },
            |(_, label)| label,
        ),
        GroupBy::BgpAsVrf => assign_keyed_tiers(
            nodes,
            |n| {
                if let Some(asn) = n.metadata.get("bgp_as") {
                    format!("AS {asn}")
                } else if let Some(vrf) = primary_vrf_of(n) {
                    format!("VRF {vrf}")
                } else {
                    "No BGP AS / Default VRF".to_string()
                }
            },
            |k| k,
        ),
        GroupBy::ConnectedComponent => apply_connected_component_grouping(nodes, edges),
    }
}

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

fn build_twin_partner_map(nodes: &[VisualNode], mlag_pairs: &[(&str, &str)]) -> Vec<Option<usize>> {
    let mut partner = vec![None; nodes.len()];
    let id_to_idx = build_node_index(nodes);

    // 1. Explicit MLAG pairs.
    for &(n1, n2) in mlag_pairs {
        if let (Some(&u), Some(&v)) = (id_to_idx.get(n1), id_to_idx.get(n2))
            && nodes[u].tier == nodes[v].tier
            && partner[u].is_none()
            && partner[v].is_none()
        {
            partner[u] = Some(v);
            partner[v] = Some(u);
        }
    }

    // 2. Hostname `-01`/`-02` twin pairing within the same tier.
    let mut by_stem: BTreeMap<(u8, String), Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if partner[idx].is_some() {
            continue;
        }
        if let Some(stem) = twin_stem(&node.id) {
            by_stem.entry((node.tier, stem)).or_default().push(idx);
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

/// Counts crossings between adjacent ranks given weighted adjacency and upper-rank positions.
fn count_rank_crossings(
    lower: &[usize],
    adj: &[Vec<(usize, f64)>],
    pos_in_upper: &[Option<usize>],
) -> usize {
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    for (l_pos, &l_node) in lower.iter().enumerate() {
        for &(nbr, _) in &adj[l_node] {
            if let Some(u_pos) = pos_in_upper.get(nbr).copied().flatten() {
                pairs.push((u_pos, l_pos));
            }
        }
    }
    let mut crossings = 0_usize;
    for i in 0..pairs.len() {
        for j in (i + 1)..pairs.len() {
            let (u1, l1) = pairs[i];
            let (u2, l2) = pairs[j];
            if (u1 < u2 && l1 > l2) || (u1 > u2 && l1 < l2) {
                crossings += 1;
            }
        }
    }
    crossings
}

/// Runs 6 alternating top-down + bottom-up weighted barycenter sweeps plus an adjacent-pair
/// swap pass across sub-ranks (including virtual dummy vertices for multi-rank edges).
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn run_sugiyama_sweeps(
    total_verts: usize,
    real_count: usize,
    nodes: &[VisualNode],
    adj: &[Vec<(usize, f64)>],
    ranks: &mut [Vec<usize>],
    twins: &[Option<usize>],
) {
    let mut x_est = vec![0.0_f64; total_verts];
    let update_x = |row: &[usize], x_pos: &mut [f64]| {
        for (pos, &idx) in row.iter().enumerate() {
            #[allow(clippy::cast_precision_loss)]
            {
                x_pos[idx] = pos as f64;
            }
        }
    };
    for row in ranks.iter() {
        update_x(row, &mut x_est);
    }

    let mut in_ref = vec![false; total_verts];
    let mut scores = vec![0.0_f64; total_verts];

    // 6 alternating passes: even = top-down, odd = bottom-up.
    for pass in 0..6 {
        let range: Vec<usize> = if pass % 2 == 0 {
            (1..ranks.len()).collect()
        } else {
            (0..ranks.len().saturating_sub(1)).rev().collect()
        };

        for r in range {
            if ranks[r].len() > BARYCENTER_TIER_LIMIT {
                continue;
            }
            let ref_r = if pass % 2 == 0 { r - 1 } else { r + 1 };
            for &idx in &ranks[ref_r] {
                in_ref[idx] = true;
            }
            for &idx in &ranks[r] {
                scores[idx] = weighted_barycenter(idx, &adj[idx], &in_ref, &x_est);
            }
            for &idx in &ranks[ref_r] {
                in_ref[idx] = false;
            }

            // Average twin scores so MLAG/-01/-02 twins stay tightly paired.
            for &idx in &ranks[r] {
                if idx < real_count
                    && let Some(p) = twins[idx]
                    && ranks[r].contains(&p)
                {
                    let avg = f64::midpoint(scores[idx], scores[p]);
                    scores[idx] = avg;
                    scores[p] = avg;
                }
            }

            let tie_key = |v: usize| -> (&str, &str, usize) {
                if v < real_count {
                    (
                        nodes[v].site_pod.as_deref().unwrap_or(""),
                        nodes[v].id.as_str(),
                        v,
                    )
                } else {
                    ("", "", v)
                }
            };
            ranks[r].sort_by(|&a, &b| {
                scores[a]
                    .total_cmp(&scores[b])
                    .then_with(|| tie_key(a).cmp(&tie_key(b)))
            });
            update_x(&ranks[r], &mut x_est);
        }
    }

    // Local adjacent-pair swap pass to eliminate remaining crossings.
    let mut pos_in_ref: Vec<Option<usize>> = vec![None; total_verts];
    for r in 1..ranks.len() {
        if ranks[r].len() > BARYCENTER_TIER_LIMIT || ranks[r].len() < 2 {
            continue;
        }
        for (p, &u) in ranks[r - 1].iter().enumerate() {
            pos_in_ref[u] = Some(p);
        }
        let mut improved = true;
        let mut iters = 0_usize;
        while improved && iters < 4 {
            improved = false;
            iters += 1;
            for i in 0..(ranks[r].len() - 1) {
                let u = ranks[r][i];
                let v = ranks[r][i + 1];
                // Keep twin pairs in deterministic ID order.
                if u < real_count && twins[u] == Some(v) {
                    continue;
                }
                let before = count_rank_crossings(&ranks[r], adj, &pos_in_ref);
                ranks[r].swap(i, i + 1);
                let after = count_rank_crossings(&ranks[r], adj, &pos_in_ref);
                if after < before {
                    improved = true;
                } else {
                    ranks[r].swap(i, i + 1);
                }
            }
        }
        for &u in &ranks[r - 1] {
            pos_in_ref[u] = None;
        }
    }
}

/// Fast `O(V log V)` layered grid + pod-clustered layout for very large topologies
/// (`nodes.len() > LARGE_GRAPH_FAST_LAYOUT_THRESHOLD`), skipping `O(V^2)` Sugiyama sweeps
/// and dummy-vertex insertion so 1,000–4,600+ device topologies lay out in `< 10 ms`.
#[allow(
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn assign_fast_large_graph_layout(nodes: &mut [VisualNode], groups: &mut Vec<VisualGroup>) {
    let mut by_tier: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        by_tier.entry(node.tier).or_default().push(idx);
    }

    let col_spacing = 248.0_f64;
    let subrow_spacing = 152.0_f64;
    let row_spacing = 224.0_f64;
    let left_margin = 160.0_f64;
    let top_margin = 104.0_f64;

    // Emit bounded pod group frames when multiple nodes in a tier share a site_pod.
    let existing_group_ids: BTreeSet<String> = groups.iter().map(|g| g.id.clone()).collect();
    let mut emitted_pods = 0_usize;
    for (&tier, members) in &by_tier {
        let mut by_pod: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for &idx in members {
            if let Some(pod) = nodes[idx].site_pod.as_deref() {
                by_pod.entry(pod).or_default().push(nodes[idx].id.clone());
            }
        }
        for (pod, mut pod_members) in by_pod {
            if pod_members.len() >= 2 && emitted_pods < 120 {
                pod_members.sort();
                let gid = format!("pod:{tier}:{pod}");
                if !existing_group_ids.contains(&gid) {
                    groups.push(VisualGroup {
                        id: gid,
                        label: format!("Pod: {pod}"),
                        kind: "pod".to_string(),
                        member_ids: pod_members,
                    });
                    emitted_pods += 1;
                }
            }
        }
    }

    // Sort each tier deterministically by (site_pod, id) and arrange in an adaptive grid.
    let mut rows: Vec<(u8, Vec<usize>)> = Vec::new();
    for (tier, mut members) in by_tier {
        members.sort_by(|&a, &b| {
            nodes[a]
                .site_pod
                .cmp(&nodes[b].site_pod)
                .then_with(|| nodes[a].id.cmp(&nodes[b].id))
        });
        let cols = ((members.len() as f64).sqrt().ceil() as usize).clamp(8, 32);
        for chunk in members.chunks(cols) {
            rows.push((tier, chunk.to_vec()));
        }
    }

    let widest_row = rows.iter().map(|(_, r)| r.len()).max().unwrap_or(1);
    let canvas_center_x = left_margin + ((widest_row.saturating_sub(1) as f64) * col_spacing) / 2.0;

    let mut cur_y = top_margin;
    for (r_idx, (tier, row)) in rows.iter().enumerate() {
        if r_idx > 0 {
            if *tier == rows[r_idx - 1].0 {
                cur_y += subrow_spacing;
            } else {
                cur_y += row_spacing;
            }
        }
        let row_width = (row.len().saturating_sub(1) as f64) * col_spacing;
        let start_x = (canvas_center_x - row_width / 2.0).max(left_margin);
        for (pos, &idx) in row.iter().enumerate() {
            nodes[idx].x = start_x + (pos as f64) * col_spacing;
            nodes[idx].y = cur_y;
        }
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
fn assign_deterministic_layout(
    nodes: &mut [VisualNode],
    edges: &[VisualEdge],
    groups: &mut Vec<VisualGroup>,
    mlag_pairs: &[(&str, &str)],
) {
    if nodes.is_empty() {
        return;
    }

    if nodes.len() > LARGE_GRAPH_FAST_LAYOUT_THRESHOLD {
        assign_fast_large_graph_layout(nodes, groups);
        return;
    }

    let real_count = nodes.len();
    let id_to_idx = build_node_index(nodes);

    // Build real-node weighted adjacency for sub-rank partitioning and Sugiyama sweeps.
    let mut raw_edges: Vec<(usize, usize, f64)> = Vec::new();
    for edge in edges {
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(edge.source.as_str()),
            id_to_idx.get(edge.target.as_str()),
        ) {
            if u == v {
                continue;
            }
            #[allow(clippy::cast_precision_loss)]
            let mut w = (edge.bundle_count.max(1) as f64).min(8.0);
            if nodes[u].site_pod.is_some() && nodes[u].site_pod == nodes[v].site_pod {
                w *= 2.0;
            }
            raw_edges.push((u, v, w));
        }
    }

    // Group node indices by tier (0..=6), keeping only populated tiers.
    let mut by_tier: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        by_tier.entry(node.tier).or_default().push(idx);
    }

    // Emit dashed Pod Group Frames (VisualGroup kind="pod") when >= 2 nodes in a tier share a pod.
    let existing_group_ids: BTreeSet<String> = groups.iter().map(|g| g.id.clone()).collect();
    for (&tier, members) in &by_tier {
        let mut by_pod: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for &idx in members {
            if let Some(pod) = nodes[idx].site_pod.as_deref() {
                by_pod.entry(pod).or_default().push(nodes[idx].id.clone());
            }
        }
        for (pod, mut pod_members) in by_pod {
            if pod_members.len() >= 2 {
                pod_members.sort();
                let gid = format!("pod:{tier}:{pod}");
                if !existing_group_ids.contains(&gid) {
                    groups.push(VisualGroup {
                        id: gid,
                        label: format!("Pod: {pod}"),
                        kind: "pod".to_string(),
                        member_ids: pod_members,
                    });
                }
            }
        }
    }

    let max_per_row = 7_usize;
    let col_spacing = 296.0_f64;
    let subrow_spacing = 216.0_f64;
    let row_spacing = 256.0_f64;
    let left_margin = 180.0_f64;
    let top_margin = 104.0_f64;

    // Count upward vs downward links per node for topological pre-sweep sub-rank splitting.
    let mut up_links = vec![0_usize; real_count];
    let mut down_links = vec![0_usize; real_count];
    for &(u, v, _) in &raw_edges {
        if nodes[u].tier > nodes[v].tier {
            up_links[u] += 1;
            down_links[v] += 1;
        } else if nodes[v].tier > nodes[u].tier {
            up_links[v] += 1;
            down_links[u] += 1;
        }
    }

    // Phase 3.2: Pre-sweep topological sub-rank splitting (never blindly chunks(7) after 1D sort!).
    let mut ranks: Vec<Vec<usize>> = Vec::new();
    let mut rank_tier: Vec<u8> = Vec::new();
    for (tier, mut members) in by_tier {
        members.sort_by(|&a, &b| {
            let up_a = up_links[a] > 0;
            let up_b = up_links[b] > 0;
            up_b.cmp(&up_a)
                .then_with(|| nodes[a].site_pod.cmp(&nodes[b].site_pod))
                .then_with(|| up_links[b].cmp(&up_links[a]))
                .then_with(|| nodes[a].id.cmp(&nodes[b].id))
        });
        let sub_count = members.len().div_ceil(max_per_row).max(1);
        let chunk_size = members.len().div_ceil(sub_count);
        for chunk in members.chunks(chunk_size) {
            ranks.push(chunk.to_vec());
            rank_tier.push(tier);
        }
    }

    // Map each real node to its assigned sub-rank index.
    let mut node_rank = vec![0_usize; real_count];
    for (r_idx, row) in ranks.iter().enumerate() {
        for &idx in row {
            node_rank[idx] = r_idx;
        }
    }

    // Insert virtual dummy vertices for edges spanning >= 2 sub-ranks so vertical corridors stay open.
    let mut total_verts = real_count;
    let mut adj: Vec<Vec<(usize, f64)>> = vec![Vec::new(); real_count];
    for &(u, v, w) in &raw_edges {
        let ru = node_rank[u];
        let rv = node_rank[v];
        if ru == rv || ru.abs_diff(rv) == 1 {
            adj[u].push((v, w));
            adj[v].push((u, w));
        } else {
            let (top_u, bot_v, r_min, r_max) = if ru < rv {
                (u, v, ru, rv)
            } else {
                (v, u, rv, ru)
            };
            let mut prev = top_u;
            for rank_row in ranks.iter_mut().take(r_max).skip(r_min + 1) {
                let dummy = total_verts;
                total_verts += 1;
                adj.push(Vec::new());
                rank_row.push(dummy);
                adj[prev].push((dummy, w));
                adj[dummy].push((prev, w));
                prev = dummy;
            }
            adj[prev].push((bot_v, w));
            adj[bot_v].push((prev, w));
        }
    }

    let twins = build_twin_partner_map(nodes, mlag_pairs);
    run_sugiyama_sweeps(total_verts, real_count, nodes, &adj, &mut ranks, &twins);

    let widest_row = ranks
        .iter()
        .map(|r| r.iter().filter(|&&v| v < real_count).count())
        .max()
        .unwrap_or(1);
    #[allow(clippy::cast_precision_loss)]
    let canvas_center_x = left_margin + ((widest_row.saturating_sub(1) as f64) * col_spacing) / 2.0;

    // Assign final deterministic (x, y) coordinates centered horizontally per sub-rank,
    // respecting wider adaptive spacing (col=296, subrow=216, row=256).
    let mut cur_y = top_margin;
    for (r_idx, row) in ranks.iter().enumerate() {
        if r_idx > 0 {
            if rank_tier[r_idx] == rank_tier[r_idx - 1] {
                cur_y += subrow_spacing;
            } else {
                cur_y += row_spacing;
            }
        }
        let real_row: Vec<usize> = row.iter().copied().filter(|&v| v < real_count).collect();
        #[allow(clippy::cast_precision_loss)]
        let row_width = (real_row.len().saturating_sub(1) as f64) * col_spacing;
        let start_x = (canvas_center_x - row_width / 2.0).max(left_margin);
        for (pos, idx) in real_row.into_iter().enumerate() {
            #[allow(clippy::cast_precision_loss)]
            {
                nodes[idx].x = start_x + (pos as f64) * col_spacing;
                nodes[idx].y = cur_y;
            }
        }
    }
}

fn weighted_barycenter(
    node: usize,
    neighbors: &[(usize, f64)],
    target_mask: &[bool],
    x_est: &[f64],
) -> f64 {
    let mut w_sum = 0.0_f64;
    let mut total_w = 0.0_f64;
    for &(nbr, w) in neighbors {
        if target_mask.get(nbr).copied().unwrap_or(false) {
            w_sum += x_est[nbr] * w;
            total_w += w;
        }
    }
    if total_w <= f64::EPSILON {
        x_est[node]
    } else {
        w_sum / total_w
    }
}
