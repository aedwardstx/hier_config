//! Symmetry folding, COI pruning, cohort caps, edge bundling, and endpoint enrichment.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use hier_config_auditors::SiteSymmetryReport;
use hier_config_topology::NetworkSnapshot;

use crate::flow_overlay::TRANSIT_EXPAND_PREFIX;
use crate::model::{
    BundledLinkSummary, EdgeStatus, MAX_AUTO_FOLD_EDGES, MAX_AUTO_FOLD_NODES, NodeKind, VisualEdge,
    VisualGroup, VisualNode,
};

use super::nodes::{is_mgmt_interface, is_mgmt_vrf};
use super::{
    CohortKey, MAX_COHORT_SAMPLE_MEMBERS, extract_cohort_key, is_svi_interface, kv_map,
    make_cohort_node, make_tail_cohort_node, rank_cohorts, site_prefix_of,
};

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

pub(super) fn apply_symmetry_folding(
    symmetry: &SiteSymmetryReport,
    expand_cohort: Option<&str>,
    transit_pinned: &BTreeSet<String>,
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
    groups: &mut [VisualGroup],
) -> usize {
    let mut remap: BTreeMap<String, String> = BTreeMap::new();
    let mut folded_nodes = Vec::new();
    let mut folded_count = 0_usize;
    let expanded_ids: BTreeSet<&str> = expand_cohort
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with(TRANSIT_EXPAND_PREFIX))
        .map_or_else(BTreeSet::new, |s| s.split(',').map(str::trim).collect());

    for cohort in &symmetry.cohorts {
        if cohort.is_snowflake || cohort.members.len() < 2 {
            continue;
        }
        if expanded_ids.contains(cohort.cohort_id.as_str()) {
            continue;
        }

        let cohort_node_id = format!("cohort:{}", cohort.cohort_id);
        let mut matched_devices = Vec::new();
        for node in nodes.iter() {
            if node.kind != NodeKind::Device
                || node.is_snowflake
                || transit_pinned.contains(&node.id)
            {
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
            format!("{} (×{})", cohort.canonical_site, matched_devices.len()),
            None,
            "cohort",
            3,
            "Symmetry-folded isomorphic site cohort",
            Some(cohort.canonical_site.clone()),
            total_unknowns,
            None,
            matched_devices.len(),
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

pub(super) fn apply_coi_pruning(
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

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn apply_auto_cohort_folding(
    cohort_regex: Option<&str>,
    transit_pinned: &BTreeSet<String>,
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
    groups: &mut [VisualGroup],
) -> usize {
    let mut buckets: BTreeMap<CohortKey, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if node.kind != NodeKind::Device || transit_pinned.contains(&node.id) {
            continue;
        }
        let key = if let Some(cregex) = cohort_regex {
            let site = extract_cohort_key(cregex, &node.id).unwrap_or_else(|| "other".to_string());
            (site, "cohort".to_string(), "regex".to_string())
        } else {
            let site = infer_site_prefix(&node.id);
            let plat = node
                .platform
                .as_deref()
                .unwrap_or("generic")
                .to_ascii_lowercase();
            (site, node.role.clone(), plat)
        };
        buckets.entry(key).or_default().push(idx);
    }

    let ranked = rank_cohorts(buckets);
    let max_cohorts = MAX_AUTO_FOLD_NODES.saturating_sub(1);
    let mut remap: BTreeMap<String, String> = BTreeMap::new();
    let mut folded_nodes: Vec<VisualNode> = Vec::new();
    let mut folded_count = 0_usize;

    for ((site, role, plat), member_indices) in ranked.iter().take(max_cohorts) {
        let count = member_indices.len();
        let cohort_id = if cohort_regex.is_some() {
            format!("regex:{site}")
        } else {
            format!("{site}:{role}:{plat}")
        };
        let cohort_node_id = format!("cohort:{cohort_id}");
        let mut total_unknowns = 0_usize;
        let mut sample_members = Vec::with_capacity(count.min(MAX_COHORT_SAMPLE_MEMBERS));
        let mut tier = if cohort_regex.is_some() { 6_u8 } else { 3_u8 };
        let mut platform = None;

        for (i, &idx) in member_indices.iter().enumerate() {
            let n = &nodes[idx];
            if i == 0 {
                platform.clone_from(&n.platform);
                if cohort_regex.is_none() {
                    tier = n.tier;
                }
            }
            if cohort_regex.is_some() {
                tier = tier.min(n.tier);
            }
            total_unknowns += n.unknown_count;
            if sample_members.len() < MAX_COHORT_SAMPLE_MEMBERS {
                sample_members.push(n.id.clone());
            }
            remap.insert(n.id.clone(), cohort_node_id.clone());
        }

        let (label, node_role, node_tier, reason, metadata) = if let Some(cregex) = cohort_regex {
            (
                format!("{site} (×{count})"),
                "cohort".to_string(),
                tier.min(4),
                format!("Custom regex cohort ({cregex} → {site})"),
                kv_map([
                    ("cohort_id", cohort_id),
                    ("site", site.clone()),
                    ("cohort_regex", cregex.to_string()),
                    ("member_count", count.to_string()),
                ]),
            )
        } else {
            (
                format!("{site} {role} (×{count})"),
                role.clone(),
                tier,
                format!("Large-fleet auto-folded cohort ({site} {role})"),
                kv_map([
                    ("cohort_id", cohort_id),
                    ("site", site.clone()),
                    ("role", role.clone()),
                    ("platform", plat.clone()),
                    ("member_count", count.to_string()),
                ]),
            )
        };
        folded_nodes.push(make_cohort_node(
            cohort_node_id,
            label,
            platform,
            node_role,
            node_tier,
            reason,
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
            let tail_reason = if cohort_regex.is_some() {
                "Custom regex cohort tail"
            } else {
                "Large-fleet tail cohort"
            };
            folded_nodes.push(make_tail_cohort_node(
                tail_reason,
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

pub(super) fn retain_edges_for_nodes(nodes: &[VisualNode], edges: &mut Vec<VisualEdge>) {
    let kept: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    edges.retain(|e| kept.contains(e.source.as_str()) && kept.contains(e.target.as_str()));
}

pub(super) fn apply_auto_fold_caps(
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
) -> bool {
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

pub(super) fn apply_element_cap(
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

pub(super) fn enrich_endpoint_metadata(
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

pub(super) fn enrich_interface_edge_metadata(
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

pub(super) fn filter_mgmt_plane(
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

pub(super) fn bundle_parallel_edges(edges: &mut Vec<VisualEdge>) {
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

#[allow(
    clippy::cognitive_complexity,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]
pub(super) fn apply_leaf_fan_folding(
    min_fan_size: usize,
    explicit: bool,
    expand_cohort: Option<&str>,
    transit_pinned: &BTreeSet<String>,
    coi_nodes: &[String],
    nodes: &mut Vec<VisualNode>,
    edges: &mut Vec<VisualEdge>,
    groups: &mut [VisualGroup],
) -> usize {
    if nodes.len() < min_fan_size {
        return 0;
    }

    let coi_set: BTreeSet<&str> = coi_nodes.iter().map(String::as_str).collect();
    let expanded_id = expand_cohort.map(str::trim);

    let mut neighbors: HashMap<&str, BTreeSet<&str>> = HashMap::with_capacity(nodes.len());
    let mut has_problem_edge: BTreeSet<&str> = BTreeSet::new();
    for edge in edges.iter() {
        if edge.source != edge.target {
            neighbors
                .entry(edge.source.as_str())
                .or_default()
                .insert(edge.target.as_str());
            neighbors
                .entry(edge.target.as_str())
                .or_default()
                .insert(edge.source.as_str());
        }
        if edge.status.is_problem() {
            has_problem_edge.insert(edge.source.as_str());
            has_problem_edge.insert(edge.target.as_str());
        }
    }

    let node_by_id: HashMap<&str, &VisualNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut fans: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for node in nodes.iter() {
        if node.kind != NodeKind::Device
            || node.is_snowflake
            || transit_pinned.contains(&node.id)
            || coi_set.contains(node.id.as_str())
            || has_problem_edge.contains(node.id.as_str())
        {
            continue;
        }
        let Some(nbrs) = neighbors.get(node.id.as_str()) else {
            continue;
        };
        if !(1..=2).contains(&nbrs.len()) {
            continue;
        }
        // Only fold access/leaf tier switches (tier >= 4 by default; tier >= 3 when explicitly
        // requested and every upstream neighbor has higher degree than this leaf).
        let is_leaf_tier = node.tier >= 4
            || (explicit
                && node.tier >= 3
                && nbrs.iter().all(|h| {
                    neighbors.get(h).is_some_and(|hn| hn.len() > nbrs.len())
                        && node_by_id.get(h).is_some_and(|hn| hn.tier <= node.tier)
                }));
        if !is_leaf_tier {
            continue;
        }
        let hub_sig = nbrs.iter().copied().collect::<Vec<_>>().join("+");
        let fan_id = format!("fan:{hub_sig}");
        if expanded_id == Some(fan_id.as_str()) {
            continue;
        }
        fans.entry(hub_sig).or_default().push(node.id.clone());
    }

    let mut member_to_fan: HashMap<String, String> = HashMap::new();
    let mut fan_nodes: Vec<VisualNode> = Vec::new();
    for (hub_sig, mut members) in fans {
        if members.len() < min_fan_size {
            continue;
        }
        members.sort();
        let fan_id = format!("fan:{hub_sig}");
        let mut max_tier = 4_u8;
        let mut unknown_sum = 0_usize;
        let mut site_pod: Option<String> = None;
        let mut same_site = true;
        for m in &members {
            if let Some(n) = node_by_id.get(m.as_str()) {
                max_tier = max_tier.max(n.tier);
                unknown_sum += n.unknown_count;
                if site_pod.is_none() {
                    site_pod.clone_from(&n.site_pod);
                } else if site_pod != n.site_pod {
                    same_site = false;
                }
            }
            member_to_fan.insert(m.clone(), fan_id.clone());
        }
        let count = members.len();
        let meta = kv_map([
            ("cohort_kind", "leaf_fan".to_string()),
            ("hub_signature", hub_sig.clone()),
            ("member_count", count.to_string()),
        ]);
        fan_nodes.push(make_cohort_node(
            fan_id,
            format!("Leaf Fan {hub_sig} (×{count})"),
            None,
            "leaf_fan",
            max_tier,
            format!("Condensed leaf fan of {count} access switches off {hub_sig}"),
            if same_site { site_pod } else { None },
            unknown_sum,
            None,
            count,
            members,
            meta,
        ));
    }

    if fan_nodes.is_empty() {
        return 0;
    }

    let created = fan_nodes.len();
    nodes.retain(|n| !member_to_fan.contains_key(&n.id));
    nodes.extend(fan_nodes);

    for edge in edges.iter_mut() {
        if let Some(fan_id) = member_to_fan.get(&edge.source) {
            edge.source.clone_from(fan_id);
        }
        if let Some(fan_id) = member_to_fan.get(&edge.target) {
            edge.target.clone_from(fan_id);
        }
    }
    edges.retain(|e| e.source != e.target);
    bundle_parallel_edges(edges);

    for group in groups.iter_mut() {
        let mut updated: BTreeSet<String> = BTreeSet::new();
        for m in &group.member_ids {
            if let Some(fan_id) = member_to_fan.get(m) {
                updated.insert(fan_id.clone());
            } else {
                updated.insert(m.clone());
            }
        }
        group.member_ids = updated.into_iter().collect();
    }

    created
}
