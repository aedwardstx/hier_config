//! Segmentation-compliance overlay for the [`Lens::Compliance`](crate::Lens::Compliance) lens.
//!
//! The overlay is a plain view model so this crate stays independent of the compliance
//! engine: callers (server, CLI, notebooks) project a segmentation report into a
//! [`ComplianceOverlay`] and apply it to an already-built [`VisualGraph`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{EdgeStatus, VisualEdge, VisualGraph, VisualGroup};

/// Per-device compliance annotation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceNodeView {
    /// Device hostname (matches [`crate::VisualNode::id`]).
    pub node: String,
    /// PCI DSS scope tier (`cde`, `connected_to`, `out_of_scope`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pci_tier: Option<String>,
    /// Purdue levels of the zones the device attaches to (e.g. `L3`, `L3.5`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub purdue_levels: Vec<String>,
    /// Policy zones the device attaches to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<String>,
    /// Number of segmentation findings located on or traversing this device.
    #[serde(default)]
    pub findings: usize,
    /// Highest finding severity (`info` … `critical`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<String>,
}

/// A counterexample path (ordered device hops) flagged by a segmentation check.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceLeakPath {
    /// Check id (e.g. `zone_isolation`).
    pub check: String,
    /// Finding severity.
    pub severity: String,
    /// Ordered device hostnames along the witness flow.
    pub path: Vec<String>,
    /// Human-readable detail.
    #[serde(default)]
    pub detail: String,
}

/// Segmentation-compliance overlay applied by [`apply_compliance_overlay`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComplianceOverlay {
    /// Per-device annotations.
    #[serde(default)]
    pub nodes: Vec<ComplianceNodeView>,
    /// Leak witness paths to highlight.
    #[serde(default)]
    pub leak_paths: Vec<ComplianceLeakPath>,
}

const TIERS: [(&str, &str); 3] = [
    ("cde", "PCI: Cardholder Data Environment"),
    ("connected_to", "PCI: Connected-to / security-impacting"),
    ("out_of_scope", "PCI: Out of scope"),
];

fn edge_matches(edge: &VisualEdge, a: &str, b: &str) -> bool {
    (edge.source == a && edge.target == b) || (edge.source == b && edge.target == a)
}

/// Applies `overlay` to `graph`: annotates node metadata (`pci_scope`, `purdue_levels`,
/// `policy_zones`, `segmentation_findings`, `segmentation_max_severity`), replaces the
/// lens's `segmentation` groups with PCI-tier groups when any tier is known, and marks
/// edges on leak witness paths as [`EdgeStatus::Degraded`] with a `segmentation_leak`
/// metadata entry listing the offending checks.
pub fn apply_compliance_overlay(graph: &mut VisualGraph, overlay: &ComplianceOverlay) {
    let views: BTreeMap<&str, &ComplianceNodeView> =
        overlay.nodes.iter().map(|v| (v.node.as_str(), v)).collect();
    let mut tiers: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for node in &mut graph.nodes {
        let Some(view) = views.get(node.id.as_str()) else {
            continue;
        };
        let md = &mut node.metadata;
        if let Some(tier) = &view.pci_tier {
            md.insert("pci_scope".to_string(), tier.clone());
            tiers
                .entry(tier.as_str())
                .or_default()
                .push(node.id.clone());
        }
        if !view.purdue_levels.is_empty() {
            md.insert("purdue_levels".to_string(), view.purdue_levels.join(","));
        }
        if !view.zones.is_empty() {
            md.insert("policy_zones".to_string(), view.zones.join(","));
        }
        md.insert(
            "segmentation_findings".to_string(),
            view.findings.to_string(),
        );
        if let Some(sev) = &view.max_severity {
            md.insert("segmentation_max_severity".to_string(), sev.clone());
        }
    }
    if !tiers.is_empty() {
        graph.groups.retain(|g| g.kind != "segmentation");
        for (id, label) in TIERS {
            if let Some(member_ids) = tiers.remove(id) {
                graph.groups.push(VisualGroup {
                    id: format!("pci:{id}"),
                    label: label.to_string(),
                    kind: "pci_scope".to_string(),
                    member_ids,
                });
            }
        }
    }
    for leak in &overlay.leak_paths {
        for hop in leak.path.windows(2) {
            let (a, b) = (hop[0].as_str(), hop[1].as_str());
            for edge in graph.edges.iter_mut().filter(|e| edge_matches(e, a, b)) {
                edge.status = EdgeStatus::Degraded;
                let entry = edge
                    .metadata
                    .entry("segmentation_leak".to_string())
                    .or_default();
                if !entry.split(',').any(|c| c == leak.check) {
                    if !entry.is_empty() {
                        entry.push(',');
                    }
                    entry.push_str(&leak.check);
                }
            }
        }
    }
}
