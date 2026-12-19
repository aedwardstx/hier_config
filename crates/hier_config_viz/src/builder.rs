//! `VisualGraph` builder implementing all 6 semantic lenses, symmetry folding,
//! Cone-of-Influence extraction, and deterministic coordinates.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use hier_config_dataplane::Dataplane;
use hier_config_ir::NeutralDeviceConfig;
use hier_config_questions::{
    AnswerTable, AnswerValue, BgpSessionCompatibilityQuestion, EpistemicVerdict,
    IsisSessionCompatibilityQuestion, Network, OspfSessionCompatibilityQuestion,
    SiteSymmetryQuestion, SiteSymmetryReport, UnknownsLedger,
};
use hier_config_topology::{NetworkSnapshot, SynthesizedTopology};

use crate::model::{
    EdgeStatus, GraphOptions, LARGE_FLEET_FOLD_THRESHOLD, LazyDeviceSummary, Lens,
    MAX_AUTO_FOLD_EDGES, MAX_AUTO_FOLD_NODES, NodeKind, VisualEdge, VisualGraph, VisualGraphStats,
    VisualGroup, VisualNode, VizError,
};

const BARYCENTER_TIER_LIMIT: usize = 60;
const MAX_COHORT_SAMPLE_MEMBERS: usize = 40;

type CohortKey = (String, String, String);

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
    let total_devices = snapshot.devices().len();
    let auto_folded = total_devices > LARGE_FLEET_FOLD_THRESHOLD
        && opts.coi_nodes.is_empty()
        && opts.expand_cohort.is_none();

    let symmetry = if auto_folded {
        None
    } else {
        Some(SiteSymmetryQuestion::new().execute(snapshot))
    };

    let mut nodes = build_base_nodes(snapshot, symmetry.as_ref());
    let (mut edges, mut groups) =
        build_lens_edges_and_groups(snapshot, &topology, opts.lens, &mut nodes);

    let mut folded_cohorts = 0_usize;
    if auto_folded {
        folded_cohorts = apply_large_fleet_auto_folding(&mut nodes, &mut edges, &mut groups);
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

    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    edges.sort_by(|a, b| {
        a.status
            .severity_rank()
            .cmp(&b.status.severity_rank())
            .then_with(|| a.id.cmp(&b.id))
    });
    groups.sort_by(|a, b| a.id.cmp(&b.id));

    let effective_max = if auto_folded {
        MAX_AUTO_FOLD_NODES + MAX_AUTO_FOLD_EDGES
    } else {
        opts.max_elements
    };
    let truncated = if auto_folded {
        apply_auto_fold_caps(&mut nodes, &mut edges)
    } else {
        apply_element_cap(effective_max, &mut nodes, &mut edges)
    };
    assign_deterministic_layout(&mut nodes, &edges);

    let snowflake_count = nodes.iter().filter(|n| n.is_snowflake).count();
    let stats = VisualGraphStats {
        total_devices,
        visible_nodes: nodes.len(),
        visible_edges: edges.len(),
        folded_cohorts,
        snowflake_count,
        truncated,
    };

    VisualGraph {
        lens: opts.lens,
        folded: opts.fold_symmetry || auto_folded,
        auto_folded,
        coi_roots: opts.coi_nodes.clone(),
        nodes,
        edges,
        groups,
        stats,
    }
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
    let mut cohorts: BTreeMap<CohortKey, Vec<&LazyDeviceSummary>> = BTreeMap::new();
    for dev in devices {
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

    let mut ranked: Vec<(CohortKey, Vec<&LazyDeviceSummary>)> = cohorts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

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
        let cohort_id = format!("{site}:{role}:{plat_key}");
        let tier = infer_device_tier(site, role, NodeKind::Device);
        let sample_members: Vec<String> = members
            .iter()
            .take(MAX_COHORT_SAMPLE_MEMBERS)
            .map(|m| m.id.clone())
            .collect();
        let mut metadata = BTreeMap::new();
        metadata.insert("cohort_id".to_string(), cohort_id.clone());
        metadata.insert("site".to_string(), site.clone());
        metadata.insert("role".to_string(), role.clone());
        metadata.insert("platform".to_string(), plat_key.clone());
        metadata.insert("member_count".to_string(), count.to_string());
        metadata.insert("hydration".to_string(), "lazy".to_string());

        nodes.push(VisualNode {
            id: format!("cohort:{cohort_id}"),
            label: format!("{site} {role} (×{count})"),
            kind: NodeKind::FoldedCohort,
            platform: members.first().and_then(|m| m.platform.clone()),
            role: role.clone(),
            tier,
            tier_label: tier_label_for(tier).to_string(),
            x: 0.0,
            y: 0.0,
            epistemic_verdict: "conditional".to_string(),
            unknown_count: 0,
            folded_count: count,
            folded_members: sample_members,
            is_snowflake: false,
            snowflake_diffs: Vec::new(),
            metadata,
        });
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
        let mut metadata = BTreeMap::new();
        metadata.insert("cohort_id".to_string(), "other_fleet".to_string());
        metadata.insert("member_count".to_string(), tail_count.to_string());
        metadata.insert("hydration".to_string(), "lazy".to_string());
        nodes.push(VisualNode {
            id: "cohort:other_fleet".to_string(),
            label: format!("Other Sites (×{tail_count})"),
            kind: NodeKind::FoldedCohort,
            platform: None,
            role: "cohort".to_string(),
            tier: 3,
            tier_label: tier_label_for(3).to_string(),
            x: 0.0,
            y: 0.0,
            epistemic_verdict: "conditional".to_string(),
            unknown_count: 0,
            folded_count: tail_count,
            folded_members: tail_samples,
            is_snowflake: false,
            snowflake_diffs: Vec::new(),
            metadata,
        });
    }

    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    let edges: Vec<VisualEdge> = Vec::new();
    assign_deterministic_layout(&mut nodes, &edges);

    let folded_cohorts = nodes.len();
    let stats = VisualGraphStats {
        total_devices,
        visible_nodes: nodes.len(),
        visible_edges: 0,
        folded_cohorts,
        snowflake_count: 0,
        truncated,
    };

    VisualGraph {
        lens: opts.lens,
        folded: true,
        auto_folded: true,
        coi_roots: opts.coi_nodes.clone(),
        nodes,
        edges,
        groups: Vec::new(),
        stats,
    }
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

const fn tier_label_for(tier: u8) -> &'static str {
    match tier {
        0 => "Internet / Cloud",
        1 => "Border / Firewall",
        2 => "Spine / Core",
        3 => "Leaf / Distribution",
        4 => "Access / Switch",
        _ => "Hosts / Endpoints",
    }
}

fn infer_device_tier(name: &str, role: &str, kind: NodeKind) -> u8 {
    match kind {
        NodeKind::Host | NodeKind::VirtualServer => return 5,
        NodeKind::FoldedCohort => return 3,
        NodeKind::Device => {}
    }
    let lower = name.to_ascii_lowercase();
    if lower.contains("inet")
        || lower.contains("isp")
        || lower.contains("cloud")
        || lower.contains("aws")
        || lower.contains("azure")
        || lower.contains("gcp")
        || lower.contains("ext-")
        || lower.starts_with("ext")
    {
        return 0;
    }
    if role == "firewall"
        || role == "load_balancer"
        || lower.contains("fw")
        || lower.contains("asa")
        || lower.contains("pan")
        || lower.contains("fgt")
        || lower.contains("forti")
        || lower.contains("srx")
        || lower.contains("border")
        || lower.contains("wan-edge")
        || lower.contains("edge")
        || lower.contains("dmz")
        || lower.contains("lb")
        || lower.contains("f5")
        || lower.contains("haproxy")
    {
        return 1;
    }
    if lower.contains("spine")
        || lower.contains("core")
        || lower.contains("backbone")
        || lower.contains("hub")
        || lower.starts_with("rr")
        || lower.contains("-rr")
        || lower.starts_with("pe")
        || lower.starts_with("cr")
    {
        return 2;
    }
    if role == "switch"
        || lower.contains("access")
        || lower.contains("sw")
        || lower.contains("campus")
        || lower.contains("closet")
    {
        return 4;
    }
    3
}

fn collect_device_protocols(dev: &NeutralDeviceConfig) -> Vec<&'static str> {
    let mut protocols: Vec<&'static str> = Vec::new();
    if !dev.neutral.routing.bgp_processes.is_empty() {
        protocols.push("BGP");
    }
    if !dev.neutral.routing.ospf_processes.is_empty() {
        protocols.push("OSPF");
    }
    if !dev.neutral.routing.isis_processes.is_empty() {
        protocols.push("IS-IS");
    }
    if !dev.neutral.routing.static_routes.is_empty() {
        protocols.push("Static");
    }
    if dev
        .neutral
        .switching
        .as_deref()
        .is_some_and(|s| s.stp.is_some())
    {
        protocols.push("STP");
    }
    if let Some(sec) = dev.neutral.security.as_deref() {
        if !sec.nat_rules.is_empty() {
            protocols.push("NAT");
        }
        if !sec.zone_policies.is_empty() || !sec.ipv4_acls.is_empty() {
            protocols.push("ACL/FW");
        }
    }
    protocols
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
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "interfaces".to_string(),
        dev.neutral.interfaces.len().to_string(),
    );
    metadata.insert("vrfs".to_string(), dev.neutral.vrfs.len().to_string());
    if !dev.neutral.vrfs.is_empty() {
        let vrf_names: Vec<&str> = dev.neutral.vrfs.keys().map(String::as_str).collect();
        metadata.insert("vrf_list".to_string(), vrf_names.join(", "));
    }
    let protocols = collect_device_protocols(dev);
    if !protocols.is_empty() {
        metadata.insert("protocols".to_string(), protocols.join(", "));
    }
    if let Some(bgp) = dev.neutral.routing.bgp_processes.first() {
        metadata.insert("bgp_as".to_string(), bgp.local_as.to_string());
        if let Some(rid) = bgp.router_id {
            metadata.insert("router_id".to_string(), rid.to_string());
        }
    }
    let (primary_ip, ips, iface_summaries) = collect_interface_summaries(dev);
    if let Some(primary) = primary_ip {
        metadata.insert("primary_ip".to_string(), primary);
    }
    if !ips.is_empty() {
        metadata.insert("ips".to_string(), ips.join(", "));
    }
    if !iface_summaries.is_empty() {
        metadata.insert("iface_summary".to_string(), iface_summaries.join(" | "));
    }
    metadata.insert(
        "modeled_pct".to_string(),
        compute_modeled_pct(dev, unknown_count).to_string(),
    );
    metadata.insert("unknowns".to_string(), unknown_count.to_string());
    metadata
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

    let mut nodes = Vec::new();
    for (name, dev) in snapshot.devices() {
        let ledger = UnknownsLedger::from_device(snapshot, name);
        let verdict = verdict_str(ledger.verdict).to_string();
        let unknown_count = ledger.entries.len();
        let role = infer_device_role(dev).to_string();
        let tier = infer_device_tier(name, &role, NodeKind::Device);
        let metadata = build_device_metadata(dev, unknown_count);
        let snowflake_diffs = find_snowflake_diffs(name, &snowflake_by_site);
        let is_snowflake = !snowflake_diffs.is_empty();

        nodes.push(VisualNode {
            id: name.clone(),
            label: name.clone(),
            kind: NodeKind::Device,
            platform: dev
                .vendor_ext
                .as_deref()
                .map(|ext| ext.platform_name().to_string()),
            role,
            tier,
            tier_label: tier_label_for(tier).to_string(),
            x: 0.0,
            y: 0.0,
            epistemic_verdict: verdict,
            unknown_count,
            folded_count: 1,
            folded_members: Vec::new(),
            is_snowflake,
            snowflake_diffs,
            metadata,
        });
    }

    for (host_name, host) in snapshot.hosts() {
        let mut metadata = BTreeMap::new();
        metadata.insert("interface".to_string(), host.interface.clone());
        if let Some(gw) = host.gateway_ipv4 {
            metadata.insert("gateway_ipv4".to_string(), gw.to_string());
        }
        nodes.push(VisualNode {
            id: host_name.clone(),
            label: host_name.clone(),
            kind: NodeKind::Host,
            platform: None,
            role: "host".to_string(),
            tier: 5,
            tier_label: tier_label_for(5).to_string(),
            x: 0.0,
            y: 0.0,
            epistemic_verdict: "proven".to_string(),
            unknown_count: 0,
            folded_count: 1,
            folded_members: Vec::new(),
            is_snowflake: false,
            snowflake_diffs: Vec::new(),
            metadata,
        });
    }

    nodes
}

fn find_snowflake_diffs(
    device_name: &str,
    snowflake_by_site: &BTreeMap<&str, Vec<String>>,
) -> Vec<String> {
    if let Some(diffs) = snowflake_by_site.get(device_name) {
        return diffs.clone();
    }
    let site_prefix = device_name
        .split_once('-')
        .map_or(device_name, |(prefix, _)| prefix);
    snowflake_by_site
        .get(site_prefix)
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
        Lens::L1Interfaces => build_l1_lens(snapshot, topology),
        Lens::L2Stp => build_l2_stp_lens(snapshot, topology),
        Lens::L3Routing => build_l3_routing_lens(snapshot, topology),
        Lens::VrfEvpnMulticast => build_vrf_evpn_lens(snapshot, topology),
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

fn build_l1_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    let mut seen = BTreeSet::new();

    if let Some(l1) = &topology.layer1 {
        for edge in l1.edges() {
            let key = undirected_key(
                &edge.node1.node,
                &edge.node1.interface,
                &edge.node2.node,
                &edge.node2.interface,
            );
            if !seen.insert(key.clone()) {
                continue;
            }
            let mut metadata = BTreeMap::new();
            metadata.insert("link_origin".to_string(), "explicit_l1".to_string());
            let status = enrich_interface_edge_metadata(
                snapshot,
                &key.0,
                &key.1,
                &key.2,
                &key.3,
                &mut metadata,
            );
            edges.push(VisualEdge {
                id: format!("l1:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
                source: key.0,
                target: key.2,
                source_iface: Some(key.1.clone()),
                target_iface: Some(key.3.clone()),
                label: format!("{} ↔ {}", key.1, key.3),
                protocol: "l1".to_string(),
                status,
                bidirectional: true,
                metadata,
            });
        }
    }

    if edges.is_empty() {
        for edge in topology.layer3.edges() {
            let key = undirected_key(
                &edge.node1.node,
                &edge.node1.interface,
                &edge.node2.node,
                &edge.node2.interface,
            );
            if !seen.insert(key.clone()) {
                continue;
            }
            let mut metadata = BTreeMap::new();
            metadata.insert("link_origin".to_string(), "inferred_l3".to_string());
            let status = enrich_interface_edge_metadata(
                snapshot,
                &key.0,
                &key.1,
                &key.2,
                &key.3,
                &mut metadata,
            );
            edges.push(VisualEdge {
                id: format!("l1_inferred:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
                source: key.0,
                target: key.2,
                source_iface: Some(key.1.clone()),
                target_iface: Some(key.3.clone()),
                label: format!("{} ↔ {}", key.1, key.3),
                protocol: "l1_inferred".to_string(),
                status,
                bidirectional: true,
                metadata,
            });
        }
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
        let mut metadata = BTreeMap::new();
        metadata.insert("link_origin".to_string(), "inferred_l2".to_string());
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
        edges.push(VisualEdge {
            id: format!("l2:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            source: key.0,
            target: key.2,
            source_iface: Some(key.1.clone()),
            target_iface: Some(key.3.clone()),
            label: if is_blocked {
                format!("STP BLK {} / {}", key.1, key.3)
            } else {
                format!("L2 {} / {}", key.1, key.3)
            },
            protocol: "stp".to_string(),
            status,
            bidirectional: true,
            metadata,
        });
    }

    for pair in &topology.mlag_pairs {
        edges.push(VisualEdge {
            id: format!("mlag:{}-{}", pair.node1, pair.node2),
            source: pair.node1.clone(),
            target: pair.node2.clone(),
            source_iface: pair.peer_link1.clone(),
            target_iface: pair.peer_link2.clone(),
            label: format!("MLAG domain {}", pair.domain_id),
            protocol: "mlag".to_string(),
            status: EdgeStatus::Up,
            bidirectional: true,
            metadata: BTreeMap::new(),
        });
    }

    (edges, groups)
}

fn cell_str(row: &hier_config_questions::AnswerRow, key: &str) -> String {
    row.get(key).map_or_default(|v| match v {
        AnswerValue::String(s) => s.clone(),
        AnswerValue::Bool(b) => b.to_string(),
        other => format!("{other:?}"),
    })
}

fn append_session_edges(
    table: &AnswerTable,
    protocol: &str,
    edges: &mut Vec<VisualEdge>,
    seen: &mut BTreeSet<(String, String, String)>,
) {
    for row in table.rows() {
        let src = cell_str(row, "node");
        let dst = cell_str(row, "remote_node");
        if src.is_empty() || dst.is_empty() || src == dst {
            continue;
        }
        let status_raw = cell_str(row, "status");
        let status_upper = status_raw.to_ascii_uppercase();
        let status = if status_upper.contains("UNIQUE_MATCH") || status_upper == "COMPATIBLE" {
            EdgeStatus::Up
        } else if status_upper.contains("DYNAMIC") || status_upper.contains("HALF") {
            EdgeStatus::Degraded
        } else {
            EdgeStatus::Down
        };
        let (a, b) = if src <= dst { (src, dst) } else { (dst, src) };
        let key = (protocol.to_string(), a.clone(), b.clone());
        if !seen.insert(key) {
            continue;
        }
        let mut metadata = BTreeMap::new();
        metadata.insert("status".to_string(), status_raw.clone());
        metadata.insert("link_origin".to_string(), "protocol".to_string());
        for extra_key in [
            "reason",
            "vrf",
            "local_as",
            "remote_as",
            "local_ip",
            "remote_ip",
            "area",
            "network_type",
            "cost",
            "level",
            "metric",
            "interface",
            "remote_interface",
        ] {
            let val = cell_str(row, extra_key);
            if !val.is_empty() {
                metadata.insert(extra_key.to_string(), val);
            }
        }
        if status.is_problem() {
            let reason = metadata
                .get("reason")
                .cloned()
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| {
                    format!(
                        "{} session status: {status_raw}",
                        protocol.to_ascii_uppercase()
                    )
                });
            metadata.insert("problem_reason".to_string(), reason);
        }
        let src_iface = metadata.get("interface").cloned();
        let dst_iface = metadata.get("remote_interface").cloned();
        edges.push(VisualEdge {
            id: format!("{protocol}:{a}-{b}"),
            source: a,
            target: b,
            source_iface: src_iface,
            target_iface: dst_iface,
            label: format!("{} ({status_raw})", protocol.to_ascii_uppercase()),
            protocol: protocol.to_string(),
            status,
            bidirectional: true,
            metadata,
        });
    }
}

fn build_l3_routing_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let mut edges = Vec::new();
    let mut seen_l3 = BTreeSet::new();
    for edge in topology.layer3.edges() {
        let key = undirected_key(
            &edge.node1.node,
            &edge.node1.interface,
            &edge.node2.node,
            &edge.node2.interface,
        );
        if !seen_l3.insert(key.clone()) {
            continue;
        }
        let mut metadata = BTreeMap::new();
        metadata.insert("link_origin".to_string(), "inferred_l3".to_string());
        let status =
            enrich_interface_edge_metadata(snapshot, &key.0, &key.1, &key.2, &key.3, &mut metadata);
        edges.push(VisualEdge {
            id: format!("l3:{}:{}-{}:{}", key.0, key.1, key.2, key.3),
            source: key.0,
            target: key.2,
            source_iface: Some(key.1.clone()),
            target_iface: Some(key.3.clone()),
            label: format!("L3 {} / {}", key.1, key.3),
            protocol: "l3".to_string(),
            status,
            bidirectional: true,
            metadata,
        });
    }

    let mut seen_proto = BTreeSet::new();
    let dp = Dataplane::from_snapshot(snapshot);
    let bgp = BgpSessionCompatibilityQuestion::new().execute(&dp);
    append_session_edges(&bgp, "bgp", &mut edges, &mut seen_proto);
    let ospf = OspfSessionCompatibilityQuestion::new().execute(&dp);
    append_session_edges(&ospf, "ospf", &mut edges, &mut seen_proto);
    let isis = IsisSessionCompatibilityQuestion::new().execute(&dp);
    append_session_edges(&isis, "isis", &mut edges, &mut seen_proto);

    (edges, Vec::new())
}

fn build_vrf_evpn_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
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
        edges.push(VisualEdge {
            id: format!("vxlan:{}-{}:{}", vxlan.node1, vxlan.node2, vxlan.vni),
            source: vxlan.node1.clone(),
            target: vxlan.node2.clone(),
            source_iface: None,
            target_iface: None,
            label: format!("VXLAN VNI {}", vxlan.vni),
            protocol: "vxlan".to_string(),
            status: EdgeStatus::Up,
            bidirectional: false,
            metadata: BTreeMap::new(),
        });
    }

    for tunnel in &topology.tunnel_edges {
        edges.push(VisualEdge {
            id: format!(
                "tunnel:{}:{}-{}:{}",
                tunnel.node1.node,
                tunnel.node1.interface,
                tunnel.node2.node,
                tunnel.node2.interface
            ),
            source: tunnel.node1.node.clone(),
            target: tunnel.node2.node.clone(),
            source_iface: Some(tunnel.node1.interface.clone()),
            target_iface: Some(tunnel.node2.interface.clone()),
            label: if tunnel.ipsec_profile.is_some() {
                "IPsec Tunnel".to_string()
            } else {
                "GRE Tunnel".to_string()
            },
            protocol: "tunnel".to_string(),
            status: EdgeStatus::Up,
            bidirectional: false,
            metadata: BTreeMap::new(),
        });
    }

    for sdwan in &topology.sdwan_overlay_edges {
        edges.push(VisualEdge {
            id: format!("sdwan:{}-{}:{}", sdwan.node1, sdwan.node2, sdwan.color),
            source: sdwan.node1.clone(),
            target: sdwan.node2.clone(),
            source_iface: Some(sdwan.iface1.clone()),
            target_iface: Some(sdwan.iface2.clone()),
            label: format!("SD-WAN {}", sdwan.color),
            protocol: "sdwan".to_string(),
            status: EdgeStatus::Up,
            bidirectional: false,
            metadata: BTreeMap::new(),
        });
    }

    if edges.is_empty() {
        let (l1_edges, _) = build_l1_lens(snapshot, topology);
        edges.extend(l1_edges);
    }

    (edges, groups)
}

fn build_security_nat_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut Vec<VisualNode>,
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let (mut edges, _) = build_l1_lens(snapshot, topology);
    let mut groups = Vec::new();
    let mut extra_nodes = Vec::new();
    let node_index: BTreeMap<String, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.clone(), i))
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
            let vnode = &mut nodes[idx];
            vnode
                .metadata
                .insert("acls".to_string(), acl_count.to_string());
            vnode
                .metadata
                .insert("nat_rules".to_string(), nat_count.to_string());
            vnode
                .metadata
                .insert("security_zones".to_string(), zone_count.to_string());
            vnode
                .metadata
                .insert("zone_policies".to_string(), zp_count.to_string());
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
                let mut meta = BTreeMap::new();
                meta.insert("vip_ip".to_string(), vip.vip.to_string());
                meta.insert("port".to_string(), port_str.clone());
                extra_nodes.push(VisualNode {
                    id: vip_id.clone(),
                    label: format!("VIP {vip_name} ({}:{port_str})", vip.vip),
                    kind: NodeKind::VirtualServer,
                    platform: None,
                    role: "vip".to_string(),
                    tier: 5,
                    tier_label: tier_label_for(5).to_string(),
                    x: 0.0,
                    y: 0.0,
                    epistemic_verdict: "proven".to_string(),
                    unknown_count: 0,
                    folded_count: 1,
                    folded_members: Vec::new(),
                    is_snowflake: false,
                    snowflake_diffs: Vec::new(),
                    metadata: meta,
                });
                edges.push(VisualEdge {
                    id: format!("vip_edge:{name}-{vip_id}"),
                    source: name.clone(),
                    target: vip_id,
                    source_iface: None,
                    target_iface: None,
                    label: format!("VIP :{port_str}"),
                    protocol: "load_balancer".to_string(),
                    status: EdgeStatus::Up,
                    bidirectional: false,
                    metadata: BTreeMap::new(),
                });
            }
        }
    }

    nodes.extend(extra_nodes);
    (edges, groups)
}

fn build_epistemic_lens(
    snapshot: &NetworkSnapshot,
    topology: &SynthesizedTopology,
    nodes: &mut [VisualNode],
) -> (Vec<VisualEdge>, Vec<VisualGroup>) {
    let (edges, _) = build_l1_lens(snapshot, topology);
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

    let mut groups = Vec::new();
    if !proven.is_empty() {
        groups.push(VisualGroup {
            id: "trust:proven".to_string(),
            label: "Proven".to_string(),
            kind: "epistemic".to_string(),
            member_ids: proven,
        });
    }
    if !conditional.is_empty() {
        groups.push(VisualGroup {
            id: "trust:conditional".to_string(),
            label: "Conditional".to_string(),
            kind: "epistemic".to_string(),
            member_ids: conditional,
        });
    }
    if !unverifiable.is_empty() {
        groups.push(VisualGroup {
            id: "trust:unverifiable".to_string(),
            label: "Unverifiable".to_string(),
            kind: "epistemic".to_string(),
            member_ids: unverifiable,
        });
    }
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
            let site_prefix = node
                .id
                .split_once('-')
                .map_or(node.id.as_str(), |(prefix, _)| prefix);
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
        let mut metadata = BTreeMap::new();
        metadata.insert("cohort_id".to_string(), cohort.cohort_id.clone());
        metadata.insert("canonical_site".to_string(), cohort.canonical_site.clone());
        metadata.insert("member_sites".to_string(), cohort.members.join(", "));
        metadata.insert("fingerprint".to_string(), cohort.fingerprint_hex.clone());

        folded_nodes.push(VisualNode {
            id: cohort_node_id,
            label: format!("{} (×{})", cohort.canonical_site, cohort.members.len()),
            kind: NodeKind::FoldedCohort,
            platform: None,
            role: "cohort".to_string(),
            tier: 3,
            tier_label: tier_label_for(3).to_string(),
            x: 0.0,
            y: 0.0,
            epistemic_verdict: if total_unknowns == 0 {
                "proven".to_string()
            } else {
                "conditional".to_string()
            },
            unknown_count: total_unknowns,
            folded_count: cohort.members.len(),
            folded_members: matched_devices,
            is_snowflake: false,
            snowflake_diffs: Vec::new(),
            metadata,
        });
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

    let mut ranked: Vec<(CohortKey, Vec<usize>)> = buckets.into_iter().collect();
    ranked.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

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

        let mut metadata = BTreeMap::new();
        metadata.insert("cohort_id".to_string(), cohort_id);
        metadata.insert("site".to_string(), site.clone());
        metadata.insert("role".to_string(), role.clone());
        metadata.insert("platform".to_string(), plat.clone());
        metadata.insert("member_count".to_string(), count.to_string());

        folded_nodes.push(VisualNode {
            id: cohort_node_id,
            label: format!("{site} {role} (×{count})"),
            kind: NodeKind::FoldedCohort,
            platform,
            role: role.clone(),
            tier,
            tier_label: tier_label_for(tier).to_string(),
            x: 0.0,
            y: 0.0,
            epistemic_verdict: if total_unknowns == 0 {
                "proven".to_string()
            } else {
                "conditional".to_string()
            },
            unknown_count: total_unknowns,
            folded_count: count,
            folded_members: sample_members,
            is_snowflake: false,
            snowflake_diffs: Vec::new(),
            metadata,
        });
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
        let mut metadata = BTreeMap::new();
        metadata.insert("cohort_id".to_string(), "other_fleet".to_string());
        metadata.insert("member_count".to_string(), tail_count.to_string());
        folded_nodes.push(VisualNode {
            id: other_id,
            label: format!("Other Sites (×{tail_count})"),
            kind: NodeKind::FoldedCohort,
            platform: None,
            role: "cohort".to_string(),
            tier: 3,
            tier_label: tier_label_for(3).to_string(),
            x: 0.0,
            y: 0.0,
            epistemic_verdict: if tail_unknowns == 0 {
                "proven".to_string()
            } else {
                "conditional".to_string()
            },
            unknown_count: tail_unknowns,
            folded_count: tail_count,
            folded_members: tail_samples,
            is_snowflake: false,
            snowflake_diffs: Vec::new(),
            metadata,
        });
        folded_count += 1;
    }

    nodes.retain(|n| !remap.contains_key(&n.id));
    nodes.extend(folded_nodes);
    remap_folded_edges_and_groups(&remap, edges, groups);
    folded_count
}

fn apply_auto_fold_caps(nodes: &mut Vec<VisualNode>, edges: &mut Vec<VisualEdge>) -> bool {
    let mut truncated = false;
    if nodes.len() > MAX_AUTO_FOLD_NODES {
        nodes.truncate(MAX_AUTO_FOLD_NODES);
        truncated = true;
    }
    let kept: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    edges.retain(|e| kept.contains(e.source.as_str()) && kept.contains(e.target.as_str()));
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
    let max_nodes = max_elements.min(nodes.len());
    nodes.truncate(max_nodes);
    let kept: BTreeSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    edges.retain(|e| kept.contains(e.source.as_str()) && kept.contains(e.target.as_str()));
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

fn run_barycenter_sweeps(nodes: &[VisualNode], adj: &[Vec<usize>], tier_order: &mut [Vec<usize>]) {
    let mut x_est = vec![0.0_f64; nodes.len()];
    for row in tier_order.iter_mut() {
        if row.len() > BARYCENTER_TIER_LIMIT {
            row.sort_by(|&a, &b| {
                nodes[a]
                    .role
                    .cmp(&nodes[b].role)
                    .then_with(|| nodes[a].id.cmp(&nodes[b].id))
            });
        }
        for (pos, &idx) in row.iter().enumerate() {
            #[allow(clippy::cast_precision_loss)]
            {
                x_est[idx] = pos as f64;
            }
        }
    }
    let mut in_prev = vec![false; nodes.len()];
    let mut bary_scores = vec![0.0_f64; nodes.len()];
    for _pass in 0..2 {
        for r in 1..tier_order.len() {
            if tier_order[r].len() > BARYCENTER_TIER_LIMIT {
                continue;
            }
            for &idx in &tier_order[r - 1] {
                in_prev[idx] = true;
            }
            for &idx in &tier_order[r] {
                bary_scores[idx] = barycenter(idx, &adj[idx], &in_prev, &x_est);
            }
            for &idx in &tier_order[r - 1] {
                in_prev[idx] = false;
            }
            tier_order[r].sort_by(|&a, &b| {
                bary_scores[a]
                    .total_cmp(&bary_scores[b])
                    .then_with(|| nodes[a].id.cmp(&nodes[b].id))
            });
            for (pos, &idx) in tier_order[r].iter().enumerate() {
                #[allow(clippy::cast_precision_loss)]
                {
                    x_est[idx] = pos as f64;
                }
            }
        }
    }
}

fn assign_deterministic_layout(nodes: &mut [VisualNode], edges: &[VisualEdge]) {
    if nodes.is_empty() {
        return;
    }

    // Group node indices by architectural tier (0..=5), keeping only populated tiers.
    let mut by_tier: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        by_tier.entry(node.tier).or_default().push(idx);
    }

    // Build adjacency list of node indices for barycenter crossing minimization.
    let id_to_idx: BTreeMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect();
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

    let max_per_row = 7_usize;
    let col_spacing = 264.0_f64;
    let row_spacing = 176.0_f64;
    let subrow_spacing = 132.0_f64;
    let left_margin = 180.0_f64;
    let top_margin = 104.0_f64;

    let mut tier_order: Vec<Vec<usize>> = by_tier.into_values().collect();
    let widest_row = tier_order
        .iter()
        .map(|r| r.len().min(max_per_row))
        .max()
        .unwrap_or(1);
    #[allow(clippy::cast_precision_loss)]
    let canvas_center_x = left_margin + ((widest_row.saturating_sub(1) as f64) * col_spacing) / 2.0;

    run_barycenter_sweeps(nodes, &adj, &mut tier_order);

    // Assign final deterministic (x, y) coordinates centered horizontally per tier/sub-row.
    let mut cur_y = top_margin;
    for row in &tier_order {
        for chunk in row.chunks(max_per_row) {
            #[allow(clippy::cast_precision_loss)]
            let chunk_width = (chunk.len().saturating_sub(1) as f64) * col_spacing;
            let start_x = (canvas_center_x - chunk_width / 2.0).max(left_margin);
            for (pos, &idx) in chunk.iter().enumerate() {
                #[allow(clippy::cast_precision_loss)]
                {
                    nodes[idx].x = start_x + (pos as f64) * col_spacing;
                    nodes[idx].y = cur_y;
                }
            }
            cur_y += subrow_spacing;
        }
        cur_y += row_spacing - subrow_spacing;
    }
}

fn barycenter(node: usize, neighbors: &[usize], target_mask: &[bool], x_est: &[f64]) -> f64 {
    let mut sum = 0.0_f64;
    let mut count = 0_usize;
    for &nbr in neighbors {
        if target_mask.get(nbr).copied().unwrap_or(false) {
            sum += x_est[nbr];
            count += 1;
        }
    }
    if count == 0 {
        x_est[node]
    } else {
        #[allow(clippy::cast_precision_loss)]
        {
            sum / (count as f64)
        }
    }
}
