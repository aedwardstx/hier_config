//! Grouping (VRF, L2 domain, site, role, connected components) and deterministic Sugiyama layout.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use hier_config_ir::NeutralDeviceConfig;
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

use crate::model::{
    GroupBy, LARGE_GRAPH_FAST_LAYOUT_THRESHOLD, VisualEdge, VisualGroup, VisualNode,
};

use super::nodes::is_mgmt_vrf;
use super::{BARYCENTER_TIER_LIMIT, build_node_index};

fn assign_keyed_tiers<K: Ord>(
    nodes: &mut [VisualNode],
    key_fn: impl Fn(&VisualNode) -> K,
    label_fn: impl Fn(K) -> String,
) {
    let keys: BTreeSet<K> = nodes.iter().map(&key_fn).collect();
    let key_to_rank: BTreeMap<K, u16> = keys
        .into_iter()
        .enumerate()
        .map(|(i, k)| (k, u16::try_from(i).unwrap_or(u16::MAX)))
        .collect();
    for node in nodes.iter_mut() {
        let k = key_fn(node);
        let rank = key_to_rank.get(&k).copied().unwrap_or(0);
        node.group_rank = rank;
        node.tier = u8::try_from(rank).unwrap_or(u8::MAX);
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

#[allow(clippy::cognitive_complexity)]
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
    for edge in topology
        .layer2
        .edges_iter()
        .chain(topology.layer2.stp_blocked_edges_iter())
    {
        if let (Some(&u), Some(&v)) = (
            id_to_idx.get(edge.node1.node.as_str()),
            id_to_idx.get(edge.node2.node.as_str()),
        ) {
            link_l2_pair(has_l2, adj, u, v);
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
    for vxlan in &topology.vxlan_edges {
        if !vxlan.is_l3
            && let (Some(&u), Some(&v)) = (
                id_to_idx.get(vxlan.node1.as_str()),
                id_to_idx.get(vxlan.node2.as_str()),
            )
        {
            link_l2_pair(has_l2, adj, u, v);
            if let Some(vid) = vxlan.vlan1
                && is_non_default_vlan(vid)
            {
                node_vlans[u].insert(vid);
            }
            if let Some(vid) = vxlan.vlan2
                && is_non_default_vlan(vid)
            {
                node_vlans[v].insert(vid);
            }
        }
    }
    for (&vlan, stp_vlan) in topology.stp.vlans() {
        for ni in stp_vlan.ports.keys() {
            if let Some(&m) = id_to_idx.get(ni.node.as_str()) {
                has_l2[m] = true;
                if is_non_default_vlan(vlan) {
                    node_vlans[m].insert(vlan);
                }
            }
        }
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

    let domains = collect_l2_components(&has_l2, &node_vlans, &adj);
    let domain_count = domains.len();
    for (d_idx, (comp, vlans)) in domains.into_iter().enumerate() {
        let rank_u16 = u16::try_from(d_idx).unwrap_or(u16::MAX);
        let tier_u8 = u8::try_from(d_idx).unwrap_or(u8::MAX);
        let label = format_l2_domain_label(d_idx + 1, &vlans);
        for idx in comp {
            nodes[idx].group_rank = rank_u16;
            nodes[idx].tier = tier_u8;
            nodes[idx].tier_label.clone_from(&label);
        }
    }

    let l3_rank = u16::try_from(domain_count).unwrap_or(u16::MAX);
    let l3_tier = u8::try_from(domain_count).unwrap_or(u8::MAX);
    for (idx, node) in nodes.iter_mut().enumerate() {
        if !has_l2[idx] {
            node.group_rank = l3_rank;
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
        let rank_u16 = u16::try_from(c_idx).unwrap_or(u16::MAX);
        let tier_u8 = u8::try_from(c_idx).unwrap_or(u8::MAX);
        let label = format!("Component {} ({} nodes)", c_idx + 1, comp.len());
        for idx in comp {
            nodes[idx].group_rank = rank_u16;
            nodes[idx].tier = tier_u8;
            nodes[idx].tier_label.clone_from(&label);
        }
    }
}

pub(super) fn apply_group_by(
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
            && nodes[u].effective_group_rank() == nodes[v].effective_group_rank()
            && partner[u].is_none()
            && partner[v].is_none()
        {
            partner[u] = Some(v);
            partner[v] = Some(u);
        }
    }

    // 2. Hostname `-01`/`-02` twin pairing within the same tier/rank.
    let mut by_stem: BTreeMap<(u16, String), Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        if partner[idx].is_some() {
            continue;
        }
        if let Some(stem) = twin_stem(&node.id) {
            by_stem
                .entry((node.effective_group_rank(), stem))
                .or_default()
                .push(idx);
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
pub(super) fn assign_fast_large_graph_layout(
    nodes: &mut [VisualNode],
    groups: &mut Vec<VisualGroup>,
) {
    let mut by_tier: BTreeMap<u16, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        by_tier
            .entry(node.effective_group_rank())
            .or_default()
            .push(idx);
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
    let mut rows: Vec<(u16, Vec<usize>)> = Vec::new();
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
pub(super) fn assign_deterministic_layout(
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

    // Group node indices by unclamped u16 group rank, keeping only populated lanes.
    let mut by_tier: BTreeMap<u16, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        by_tier
            .entry(node.effective_group_rank())
            .or_default()
            .push(idx);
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
        let ru = nodes[u].effective_group_rank();
        let rv = nodes[v].effective_group_rank();
        if ru > rv {
            up_links[u] += 1;
            down_links[v] += 1;
        } else if rv > ru {
            up_links[v] += 1;
            down_links[u] += 1;
        }
    }

    // Phase 3.2: Pre-sweep topological sub-rank splitting (never blindly chunks(7) after 1D sort!).
    let mut ranks: Vec<Vec<usize>> = Vec::new();
    let mut rank_tier: Vec<u16> = Vec::new();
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
