//! Device classification, tiering, metadata, and base visual node construction.

use std::collections::BTreeMap;

use hier_config_auditors::SiteSymmetryReport;
use hier_config_ir::NeutralDeviceConfig;
use hier_config_questions_core::{EpistemicVerdict, UnknownsLedger};
use hier_config_topology::NetworkSnapshot;

use crate::model::{NodeKind, VisualNode};

use super::{insert_nonempty, is_svi_interface, kv_map, make_node, site_prefix_of};

const BORDER_PATTERNS: &[&str] = &[
    "fw", "asa", "pan", "fgt", "forti", "srx", "border", "wan-edge", "wan", "edge", "dmz", "lb",
    "f5", "haproxy",
];
const CORE_PATTERNS: &[&str] = &["spine", "core", "backbone", "hub", "-rr"];
const ACCESS_PATTERNS: &[&str] = &["access", "sw", "campus", "closet"];
const EXTERNAL_PATTERNS: &[&str] = &["inet", "cloud", "aws", "azure", "gcp", "ext-"];
const OOB_PATTERNS: &[&str] = &["oob", "l3-mgmt", "-mgmt-", "mgmt-sw", "console", "opengear"];

const MGMT_IFACE_PREFIXES: &[&str] = &["management", "mgmt", "fxp0", "me0", "em0", "oob"];
const MGMT_VRF_PREFIXES: &[&str] = &["mgmt", "management", "oob"];

pub(super) const fn verdict_str(verdict: EpistemicVerdict) -> &'static str {
    match verdict {
        EpistemicVerdict::Proven => "proven",
        EpistemicVerdict::Conditional => "conditional",
        EpistemicVerdict::Unverifiable => "unverifiable",
    }
}

pub(super) fn infer_device_role(cfg: &NeutralDeviceConfig) -> &'static str {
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

pub(super) fn is_mgmt_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    MGMT_IFACE_PREFIXES.iter().any(|p| lower.starts_with(p))
        || matches!(lower.as_str(), "ma0" | "ma1")
}

pub(super) fn is_mgmt_vrf(vrf: &str) -> bool {
    let lower = vrf.to_ascii_lowercase();
    MGMT_VRF_PREFIXES.iter().any(|p| lower.starts_with(p))
        || lower.contains("mgmt-intf")
        || lower.contains("oob-mgmt")
}

pub(super) fn is_oob_device(name: &str, dev: &NeutralDeviceConfig) -> Option<&'static str> {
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

pub(super) fn infer_lazy_device_tier(name: &str, role: &str) -> (u8, String) {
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
pub(super) fn classify_device_tier(
    name: &str,
    role: &str,
    dev: &NeutralDeviceConfig,
) -> (u8, String) {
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

pub(super) fn build_device_visual_node(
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

pub(super) fn build_base_nodes(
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

pub(super) fn find_snowflake_diffs(
    device_name: &str,
    snowflake_by_site: &BTreeMap<&str, Vec<String>>,
) -> Vec<String> {
    snowflake_by_site
        .get(device_name)
        .or_else(|| snowflake_by_site.get(site_prefix_of(device_name)))
        .cloned()
        .unwrap_or_default()
}
