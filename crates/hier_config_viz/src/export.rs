//! Deterministic Mermaid, Graphviz DOT, and studio-grade SVG exporters for [`VisualGraph`].

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

use crate::builder::tier_explanation_for;
use crate::model::{
    EdgeStatus, GroupBy, Lens, NodeKind, VisualCluster, VisualEdge, VisualGraph, VisualGroup,
    VisualNode,
};

/// Standard device/cohort/host/VIP card half-width (`188 / 2`).
pub const NODE_HALF_W: f64 = 94.0;
/// Standard device/cohort/host/VIP card half-height (`74 / 2`).
pub const NODE_HALF_H: f64 = 37.0;
/// Compact shared broadcast segment bus pill half-width (`136 / 2`).
pub const SEGMENT_HALF_W: f64 = 68.0;
/// Compact shared broadcast segment bus pill half-height (`32 / 2`).
pub const SEGMENT_HALF_H: f64 = 16.0;

const FONT_SANS: &str = "ui-sans-serif,system-ui,sans-serif";
const FONT_MONO: &str = "ui-monospace,SFMono-Regular,Menlo,monospace";

const fn node_half_size(kind: NodeKind) -> (f64, f64) {
    match kind {
        NodeKind::SharedSegment => (SEGMENT_HALF_W, SEGMENT_HALF_H),
        _ => (NODE_HALF_W, NODE_HALF_H),
    }
}

fn sanitize_id(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    if raw.chars().next().is_none_or(|c| !c.is_ascii_alphabetic()) {
        out.push('n');
    }
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn escape_mermaid(text: &str) -> String {
    text.replace('"', "'")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn escape_dot(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

fn escape_xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn truncate_label(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn node_fill(node: &VisualNode) -> &'static str {
    if node.is_snowflake {
        return "#fef3c7";
    }
    match node.epistemic_verdict.as_str() {
        "unverifiable" => "#fee2e2",
        "conditional" => "#fef9c3",
        _ => match node.kind {
            NodeKind::FoldedCohort => "#dbeafe",
            NodeKind::Host => "#f1f5f9",
            NodeKind::VirtualServer => "#ede9fe",
            NodeKind::SharedSegment => "#cffafe",
            NodeKind::Device => "#dcfce7",
        },
    }
}

const fn node_stroke(node: &VisualNode) -> &'static str {
    if node.is_snowflake {
        return "#d97706";
    }
    match node.kind {
        NodeKind::FoldedCohort => "#2563eb",
        NodeKind::Host => "#64748b",
        NodeKind::VirtualServer => "#7c3aed",
        NodeKind::SharedSegment => "#0891b2",
        NodeKind::Device => "#15803d",
    }
}

/// Semantic studio stroke color combining edge status and protocol family.
fn studio_edge_color(edge: &VisualEdge) -> &'static str {
    match edge.status {
        EdgeStatus::Down => "#f87171",
        EdgeStatus::Degraded => "#fbbf24",
        EdgeStatus::Blocked => "#c084fc",
        EdgeStatus::Unknown => "#94a3b8",
        EdgeStatus::Up => match edge.protocol.as_str() {
            "bgp" => "#38bdf8",
            "ospf" => "#34d399",
            "isis" => "#a78bfa",
            "l3" => "#60a5fa",
            "stp" => "#f59e0b",
            "mlag" => "#fb923c",
            "vxlan" => "#c084fc",
            "tunnel" => "#f472b6",
            "sdwan" => "#2dd4bf",
            "load_balancer" | "zone_policy" => "#fb7185",
            _ => "#94a3b8",
        },
    }
}

fn studio_edge_dash(edge: &VisualEdge) -> &'static str {
    match edge.status {
        EdgeStatus::Blocked | EdgeStatus::Down => "6,4",
        EdgeStatus::Degraded => "8,3,2,3",
        _ => match edge.protocol.as_str() {
            "bgp" => "7,3",
            "vxlan" | "tunnel" | "sdwan" => "5,3",
            "l1_inferred" => "3,3",
            _ => "",
        },
    }
}

fn epistemic_dot_color(verdict: &str) -> &'static str {
    match verdict {
        "unverifiable" => "#ef4444",
        "conditional" => "#f59e0b",
        _ => "#22c55e",
    }
}

fn role_accent_color(node: &VisualNode) -> &'static str {
    if node.is_snowflake {
        return "#f59e0b";
    }
    match node.kind {
        NodeKind::FoldedCohort => "#38bdf8",
        NodeKind::Host => "#94a3b8",
        NodeKind::VirtualServer => "#a78bfa",
        NodeKind::SharedSegment => "#22d3ee",
        NodeKind::Device => match node.role.as_str() {
            "firewall" => "#fb7185",
            "load_balancer" => "#c084fc",
            "switch" => "#2dd4bf",
            "router" => "#38bdf8",
            _ => "#60a5fa",
        },
    }
}

fn role_glyph(node: &VisualNode) -> &'static str {
    match node.kind {
        NodeKind::FoldedCohort => "⊞",
        NodeKind::Host => "▭",
        NodeKind::VirtualServer => "◈",
        NodeKind::SharedSegment => "⇌",
        NodeKind::Device => match node.role.as_str() {
            "firewall" => "⛨",
            "load_balancer" => "⇄",
            "switch" => "▤",
            "router" => "◎",
            _ => "●",
        },
    }
}

fn canonical_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

impl VisualGraph {
    /// Exports this [`VisualGraph`] as a deterministic Mermaid `graph LR` diagram.
    pub fn to_mermaid(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "graph LR");
        let _ = writeln!(
            out,
            "    %% lens: {} | folded: {} | nodes: {} | edges: {}",
            self.lens.as_str(),
            self.folded,
            self.nodes.len(),
            self.edges.len()
        );
        for node in &self.nodes {
            let sid = sanitize_id(&node.id);
            let mut label = escape_mermaid(&node.label);
            if node.is_snowflake {
                label.push_str(" [SNOWFLAKE]");
            }
            let (open, close) = match node.kind {
                NodeKind::FoldedCohort => ("[[", "]]"),
                NodeKind::Host | NodeKind::SharedSegment => ("([", "])"),
                NodeKind::VirtualServer => ("{", "}"),
                NodeKind::Device => ("[", "]"),
            };
            let _ = writeln!(out, "    {sid}{open}\"{label}\"{close}");
        }
        for edge in &self.edges {
            let src = sanitize_id(&edge.source);
            let dst = sanitize_id(&edge.target);
            let arrow = match (edge.bidirectional, edge.status) {
                (true, EdgeStatus::Blocked | EdgeStatus::Down) => "-.-",
                (true, _) => "---",
                (false, EdgeStatus::Blocked | EdgeStatus::Down) => "-.->",
                (false, _) => "-->",
            };
            if edge.label.is_empty() {
                let _ = writeln!(out, "    {src} {arrow} {dst}");
            } else {
                let lbl = escape_mermaid(&edge.label);
                let _ = writeln!(out, "    {src} {arrow}|\"{lbl}\"| {dst}");
            }
        }
        out
    }

    /// Exports this [`VisualGraph`] as a deterministic Graphviz DOT graph.
    pub fn to_dot(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "digraph hier_config {{");
        let _ = writeln!(out, "  rankdir=LR;");
        let _ = writeln!(out, "  label=\"{}\";", escape_dot(self.lens.label()));
        for node in &self.nodes {
            let sid = sanitize_id(&node.id);
            let shape = match node.kind {
                NodeKind::FoldedCohort => "box3d",
                NodeKind::Host => "ellipse",
                NodeKind::VirtualServer => "diamond",
                NodeKind::SharedSegment => "octagon",
                NodeKind::Device => "box",
            };
            let _ = writeln!(
                out,
                "  {sid} [label=\"{}\", shape={shape}, style=filled, fillcolor=\"{}\", color=\"{}\"];",
                escape_dot(&node.label),
                node_fill(node),
                node_stroke(node)
            );
        }
        for edge in &self.edges {
            let src = sanitize_id(&edge.source);
            let dst = sanitize_id(&edge.target);
            let dir = if edge.bidirectional {
                "none"
            } else {
                "forward"
            };
            let style = if matches!(edge.status, EdgeStatus::Blocked | EdgeStatus::Down) {
                "dashed"
            } else {
                "solid"
            };
            let _ = writeln!(
                out,
                "  {src} -> {dst} [label=\"{}\", dir={dir}, style={style}, color=\"{}\"];",
                escape_dot(&edge.label),
                edge.status.color_hex()
            );
        }
        let _ = writeln!(out, "}}");
        out
    }

    /// Exports this [`VisualGraph`] as a studio-grade, self-contained interactive SVG diagram
    /// with architectural tier lanes, obstacle-aware curved edges, and parallel multi-edge
    /// offset bundling.
    pub fn to_svg(&self) -> String {
        let (max_x, max_y, tier_ys) = compute_svg_bounds(&self.nodes);

        let mut out = String::new();
        let _ = writeln!(
            out,
            "<svg xmlns=\"http://www.w3.org/2000/svg\" class=\"viz-svg\" data-lens=\"{}\" data-layout=\"{}\" viewBox=\"0 0 {max_x:.0} {max_y:.0}\" width=\"100%\" height=\"{max_y:.0}\" role=\"img\" aria-label=\"{}\">\n\
             \x20 <defs>\n\
             \x20   <pattern id=\"viz-grid\" width=\"24\" height=\"24\" patternUnits=\"userSpaceOnUse\">\n\
             \x20     <circle cx=\"1\" cy=\"1\" r=\"1\" fill=\"rgba(148,163,184,0.16)\"/>\n\
             \x20   </pattern>\n\
             \x20   <filter id=\"viz-shadow\" x=\"-12%\" y=\"-12%\" width=\"124%\" height=\"132%\">\n\
             \x20     <feDropShadow dx=\"0\" dy=\"4\" stdDeviation=\"5\" flood-color=\"#020617\" flood-opacity=\"0.42\"/>\n\
             \x20   </filter>\n\
             \x20   <marker id=\"viz-arrow\" viewBox=\"0 0 10 10\" refX=\"8\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\">\n\
             \x20     <path d=\"M 0 1.5 L 8.5 5 L 0 8.5 z\" fill=\"#94a3b8\"/>\n\
             \x20   </marker>\n\
             \x20   <marker id=\"viz-arrow-flow\" viewBox=\"0 0 10 10\" refX=\"8\" refY=\"5\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto\">\n\
             \x20     <path d=\"M 0 1 L 9 5 L 0 9 z\" fill=\"#38bdf8\"/>\n\
             \x20   </marker>\n\
             \x20 </defs>\n\
             \x20 <rect class=\"viz-bg\" width=\"100%\" height=\"100%\" fill=\"#090e1a\" rx=\"10\"/>\n\
             \x20 <rect width=\"100%\" height=\"100%\" fill=\"url(#viz-grid)\" rx=\"10\"/>\n\
             \x20 <g class=\"viz-viewport\" id=\"viz-viewport\">",
            self.lens.as_str(),
            self.layout_mode.as_str(),
            escape_xml(self.lens.label())
        );
        if self.nodes.is_empty() {
            let _ = writeln!(
                out,
                "    <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#94a3b8\" font-family=\"{FONT_SANS}\" font-size=\"14\" text-anchor=\"middle\">No visible nodes in this projection</text>",
                max_x / 2.0,
                max_y / 2.0
            );
        } else if self.layout_mode.is_organic() {
            write_svg_cluster_hulls(&mut out, &self.clusters);
            write_svg_organic_edges(&mut out, &self.edges, &self.nodes, &self.clusters, 0.78);
            let _ = writeln!(
                out,
                "    <g class=\"viz-flow-layer\" id=\"viz-flow-layer\"></g>"
            );
            write_svg_organic_nodes(&mut out, &self.nodes, self.lens);
            let _ = writeln!(
                out,
                "    <g class=\"viz-hover-overlay\" id=\"viz-hover-overlay\" pointer-events=\"none\"></g>"
            );
        } else {
            write_svg_tier_lanes(&mut out, &tier_ys, max_x, self.group_by);
            write_svg_pod_groups(&mut out, &self.groups, &self.nodes);
            write_svg_edges(&mut out, &self.edges, &self.nodes, self.lens);
            let _ = writeln!(
                out,
                "    <g class=\"viz-flow-layer\" id=\"viz-flow-layer\"></g>"
            );
            write_svg_nodes(&mut out, &self.nodes, self.lens);
            let _ = writeln!(
                out,
                "    <g class=\"viz-hover-overlay\" id=\"viz-hover-overlay\" pointer-events=\"none\"></g>"
            );
        }
        out.push_str("  </g>\n</svg>\n");
        out
    }
}

/// A single routed edge polyline for SVG rendering and geometric verification.
#[derive(Debug, Clone, PartialEq)]
pub struct RoutedEdge {
    /// Edge identifier.
    pub id: String,
    /// Source node ID.
    pub source: String,
    /// Target node ID.
    pub target: String,
    /// Ordered polyline vertices from source card port to target card port.
    pub points: Vec<(f64, f64)>,
}

type TierBoundsMap = BTreeMap<u8, (f64, f64, String, usize)>;

fn compute_svg_bounds(nodes: &[VisualNode]) -> (f64, f64, TierBoundsMap) {
    let mut max_x = 860.0_f64;
    let mut max_y = 420.0_f64;
    let mut tier_ys: TierBoundsMap = BTreeMap::new();

    for node in nodes {
        if node.x + 210.0 > max_x {
            max_x = node.x + 210.0;
        }
        if node.y + 130.0 > max_y {
            max_y = node.y + 130.0;
        }
        let entry = tier_ys
            .entry(node.tier)
            .or_insert_with(|| (node.y, node.y, node.tier_label.clone(), 0));
        if node.y < entry.0 {
            entry.0 = node.y;
        }
        if node.y > entry.1 {
            entry.1 = node.y;
        }
        entry.3 += 1;
    }
    (max_x, max_y, tier_ys)
}

fn write_svg_tier_lanes(out: &mut String, tier_ys: &TierBoundsMap, max_x: f64, group_by: GroupBy) {
    for (tier_idx, (min_y, max_ty, label, count)) in tier_ys {
        let band_y = min_y - 62.0;
        let band_h = (max_ty - min_y) + 124.0;
        let band_fill = if tier_idx % 2 == 0 {
            "rgba(30,41,59,0.22)"
        } else {
            "rgba(15,23,42,0.12)"
        };
        let _ = writeln!(
            out,
            "    <g class=\"viz-tier-lane\" data-tier=\"{tier_idx}\">"
        );
        let _ = writeln!(
            out,
            "      <rect x=\"12\" y=\"{band_y:.1}\" width=\"{:.1}\" height=\"{band_h:.1}\" rx=\"8\" fill=\"{band_fill}\" stroke=\"rgba(148,163,184,0.09)\" stroke-width=\"1\"/>",
            max_x - 24.0
        );
        if !label.is_empty() {
            let dev_word = if *count == 1 { "device" } else { "devices" };
            let header_text = format!("{} · {count} {dev_word}", label.to_ascii_uppercase());
            let explain = if group_by == GroupBy::ArchitecturalLayer {
                tier_explanation_for(*tier_idx).to_string()
            } else {
                format!(
                    "Grouped by {}: {label} ({count} {dev_word})",
                    group_by.label()
                )
            };
            #[allow(clippy::cast_precision_loss)]
            let info_x = 22.0 + (header_text.chars().count() as f64) * 7.5 + 14.0;
            let text_y = band_y + 17.0;
            let _ = writeln!(
                out,
                "      <text class=\"viz-tier-label\" x=\"22\" y=\"{text_y:.1}\" fill=\"rgba(148,163,184,0.78)\" font-family=\"{FONT_SANS}\" font-size=\"10\" font-weight=\"600\" letter-spacing=\"0.06em\">{}</text>\n\
                 \x20     <g class=\"viz-tier-info\" data-tier-label=\"{}\" data-tier-info=\"{}\" tabindex=\"0\" style=\"cursor:pointer;\"><title>{}</title><circle cx=\"{info_x:.1}\" cy=\"{:.1}\" r=\"7\" fill=\"rgba(56,189,248,0.14)\" stroke=\"rgba(56,189,248,0.55)\" stroke-width=\"0.9\"/><text x=\"{info_x:.1}\" y=\"{:.1}\" fill=\"#7dd3fc\" font-family=\"{FONT_SANS}\" font-size=\"9\" font-weight=\"700\" text-anchor=\"middle\">ⓘ</text></g>",
                escape_xml(&header_text),
                escape_xml(label),
                escape_xml(&explain),
                escape_xml(&explain),
                text_y - 3.5,
                text_y - 0.5
            );
        }
        let _ = writeln!(out, "    </g>");
    }
}

fn write_svg_pod_groups(out: &mut String, groups: &[VisualGroup], nodes: &[VisualNode]) {
    let by_id: BTreeMap<&str, &VisualNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let pod_groups: Vec<&VisualGroup> = groups.iter().filter(|g| g.kind == "pod").collect();
    if pod_groups.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "    <g class=\"viz-pod-groups\" id=\"viz-pod-groups-layer\">"
    );
    for group in pod_groups {
        let mut min_x = f64::INFINITY;
        let mut max_x = f64::NEG_INFINITY;
        let mut min_y = f64::INFINITY;
        let mut max_y = f64::NEG_INFINITY;
        let mut found = 0_usize;
        for mid in &group.member_ids {
            if let Some(n) = by_id.get(mid.as_str()) {
                let (hw, hh) = node_half_size(n.kind);
                min_x = min_x.min(n.x - hw);
                max_x = max_x.max(n.x + hw);
                min_y = min_y.min(n.y - hh);
                max_y = max_y.max(n.y + hh);
                found += 1;
            }
        }
        if found < 2 {
            continue;
        }
        let fx = min_x - 16.0;
        let fy = min_y - 22.0;
        let fw = (max_x - min_x) + 32.0;
        let fh = (max_y - min_y) + 36.0;
        let _ = writeln!(
            out,
            "      <g class=\"viz-pod-frame\" data-pod-id=\"{}\">\n\
             \x20       <rect x=\"{fx:.1}\" y=\"{fy:.1}\" width=\"{fw:.1}\" height=\"{fh:.1}\" rx=\"12\" fill=\"rgba(56,189,248,0.035)\" stroke=\"rgba(56,189,248,0.28)\" stroke-width=\"1.1\" stroke-dasharray=\"5,4\"/>\n\
             \x20       <text x=\"{:.1}\" y=\"{:.1}\" fill=\"rgba(125,211,252,0.78)\" font-family=\"{FONT_MONO}\" font-size=\"9\" font-weight=\"600\">{}</text>\n\
             \x20     </g>",
            escape_xml(&group.id),
            fx + 10.0,
            fy + 13.0,
            escape_xml(&group.label)
        );
    }
    let _ = writeln!(out, "    </g>");
}

/// Tests whether line segment `a..b` intersects axis-aligned bounding box `[min_x, max_x] × [min_y, max_y]`.
pub fn segment_intersects_box(
    a: (f64, f64),
    b: (f64, f64),
    min_x: f64,
    min_y: f64,
    max_x: f64,
    max_y: f64,
) -> bool {
    let dx = b.0 - a.0;
    let dy = b.1 - a.1;
    let mut t0 = 0.0_f64;
    let mut t1 = 1.0_f64;
    let checks = [
        (-dx, a.0 - min_x),
        (dx, max_x - a.0),
        (-dy, a.1 - min_y),
        (dy, max_y - a.1),
    ];
    for (p, q) in checks {
        if p.abs() <= 1e-9 {
            if q < 0.0 {
                return false;
            }
        } else {
            let r = q / p;
            if p < 0.0 {
                if r > t1 {
                    return false;
                }
                if r > t0 {
                    t0 = r;
                }
            } else {
                if r < t0 {
                    return false;
                }
                if r < t1 {
                    t1 = r;
                }
            }
        }
    }
    t0 <= t1
}

const SPATIAL_GRID_CELL_SIZE: f64 = 160.0;

#[allow(clippy::cast_possible_truncation)]
fn grid_cell(coord: f64, cell_size: f64) -> i64 {
    (coord / cell_size).floor() as i64
}

/// Uniform 2D spatial hash grid over padded node AABBs for `O(V + E * G_local)`
/// obstacle and same-row blocker queries in [`compute_edge_routes`].
struct UniformGrid2D {
    cell_size: f64,
    boxes: Vec<(f64, f64, f64, f64)>,
    cells: HashMap<(i64, i64), Vec<usize>>,
}

impl UniformGrid2D {
    fn from_nodes(nodes: &[VisualNode], cell_size: f64, max_pad: f64) -> Self {
        let mut boxes = Vec::with_capacity(nodes.len());
        let mut cells: HashMap<(i64, i64), Vec<usize>> = HashMap::with_capacity(nodes.len() * 2);
        for (idx, node) in nodes.iter().enumerate() {
            let (hw, hh) = node_half_size(node.kind);
            let b = (node.x - hw, node.y - hh, node.x + hw, node.y + hh);
            boxes.push(b);
            let gx0 = grid_cell(b.0 - max_pad, cell_size);
            let gx1 = grid_cell(b.2 + max_pad, cell_size);
            let gy0 = grid_cell(b.1 - max_pad, cell_size);
            let gy1 = grid_cell(b.3 + max_pad, cell_size);
            for gx in gx0..=gx1 {
                for gy in gy0..=gy1 {
                    cells.entry((gx, gy)).or_default().push(idx);
                }
            }
        }
        Self {
            cell_size,
            boxes,
            cells,
        }
    }

    fn next_stamp(seen: &mut [u32], stamp: &mut u32) -> u32 {
        *stamp = stamp.wrapping_add(1);
        if *stamp == 0 {
            seen.fill(0);
            *stamp = 1;
        }
        *stamp
    }

    fn has_same_row_blocker(
        &self,
        nodes: &[VisualNode],
        u: &VisualNode,
        v: &VisualNode,
        seen: &mut [u32],
        stamp: &mut u32,
    ) -> bool {
        let (lo_x, hi_x) = if u.x <= v.x { (u.x, v.x) } else { (v.x, u.x) };
        if hi_x - lo_x <= 20.0 {
            return false;
        }
        let s = Self::next_stamp(seen, stamp);
        let gx0 = grid_cell(lo_x + 10.0, self.cell_size);
        let gx1 = grid_cell(hi_x - 10.0, self.cell_size);
        let gy0 = grid_cell(u.y - 40.0, self.cell_size);
        let gy1 = grid_cell(u.y + 40.0, self.cell_size);
        for gx in gx0..=gx1 {
            for gy in gy0..=gy1 {
                let Some(bucket) = self.cells.get(&(gx, gy)) else {
                    continue;
                };
                for &idx in bucket {
                    if seen[idx] == s {
                        continue;
                    }
                    seen[idx] = s;
                    let n = &nodes[idx];
                    if n.id != u.id
                        && n.id != v.id
                        && (n.y - u.y).abs() <= 40.0
                        && n.x > lo_x + 10.0
                        && n.x < hi_x - 10.0
                    {
                        return true;
                    }
                }
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn cell_blocks_segment(
        &self,
        gx: i64,
        gy: i64,
        a: (f64, f64),
        b: (f64, f64),
        nodes: &[VisualNode],
        source: &str,
        target: &str,
        pad: f64,
        seen: &mut [u32],
        s: u32,
    ) -> bool {
        let Some(bucket) = self.cells.get(&(gx, gy)) else {
            return false;
        };
        for &idx in bucket {
            if seen[idx] == s {
                continue;
            }
            seen[idx] = s;
            let node = &nodes[idx];
            if node.id == source || node.id == target {
                continue;
            }
            let (bx0, by0, bx1, by1) = self.boxes[idx];
            if segment_intersects_box(a, b, bx0 - pad, by0 - pad, bx1 + pad, by1 + pad) {
                return true;
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments, clippy::cast_precision_loss)]
    fn diagonal_clear_of_obstacles(
        &self,
        a: (f64, f64),
        b: (f64, f64),
        start: (i64, i64),
        target_cell: (i64, i64),
        nodes: &[VisualNode],
        source: &str,
        target: &str,
        pad: f64,
        seen: &mut [u32],
        s: u32,
    ) -> bool {
        let dx = b.0 - a.0;
        let dy = b.1 - a.1;
        let (mut gx, mut gy) = start;
        let (target_col, target_row) = target_cell;
        let step_x: i64 = if dx > 0.0 { 1 } else { -1 };
        let step_y: i64 = if dy > 0.0 { 1 } else { -1 };
        let next_x = if dx > 0.0 {
            ((gx + 1) as f64) * self.cell_size
        } else {
            (gx as f64) * self.cell_size
        };
        let next_y = if dy > 0.0 {
            ((gy + 1) as f64) * self.cell_size
        } else {
            (gy as f64) * self.cell_size
        };
        let mut t_max_x = (next_x - a.0) / dx;
        let mut t_max_y = (next_y - a.1) / dy;
        let t_delta_x = (self.cell_size / dx).abs();
        let t_delta_y = (self.cell_size / dy).abs();
        let max_steps = (target_col - gx).abs() + (target_row - gy).abs() + 4;

        for _ in 0..=max_steps {
            if self.cell_blocks_segment(gx, gy, a, b, nodes, source, target, pad, seen, s) {
                return false;
            }
            if gx == target_col && gy == target_row {
                return true;
            }
            if (t_max_x - t_max_y).abs() <= 1e-9 {
                if self.cell_blocks_segment(
                    gx + step_x,
                    gy,
                    a,
                    b,
                    nodes,
                    source,
                    target,
                    pad,
                    seen,
                    s,
                ) || self.cell_blocks_segment(
                    gx,
                    gy + step_y,
                    a,
                    b,
                    nodes,
                    source,
                    target,
                    pad,
                    seen,
                    s,
                ) {
                    return false;
                }
                gx += step_x;
                gy += step_y;
                t_max_x += t_delta_x;
                t_max_y += t_delta_y;
            } else if t_max_x < t_max_y {
                gx += step_x;
                t_max_x += t_delta_x;
            } else {
                gy += step_y;
                t_max_y += t_delta_y;
            }
        }
        !self.cell_blocks_segment(
            target_col, target_row, a, b, nodes, source, target, pad, seen, s,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn segment_clear_of_obstacles(
        &self,
        a: (f64, f64),
        b: (f64, f64),
        nodes: &[VisualNode],
        source: &str,
        target: &str,
        pad: f64,
        seen: &mut [u32],
        stamp: &mut u32,
    ) -> bool {
        let s = Self::next_stamp(seen, stamp);
        let gx = grid_cell(a.0, self.cell_size);
        let gy = grid_cell(a.1, self.cell_size);
        let target_col = grid_cell(b.0, self.cell_size);
        let target_row = grid_cell(b.1, self.cell_size);

        if gx == target_col && gy == target_row {
            return !self.cell_blocks_segment(gx, gy, a, b, nodes, source, target, pad, seen, s);
        }
        if (b.0 - a.0).abs() <= 1e-9 {
            let (y0, y1) = if gy <= target_row {
                (gy, target_row)
            } else {
                (target_row, gy)
            };
            return (y0..=y1).all(|cy| {
                !self.cell_blocks_segment(gx, cy, a, b, nodes, source, target, pad, seen, s)
            });
        }
        if (b.1 - a.1).abs() <= 1e-9 {
            let (x0, x1) = if gx <= target_col {
                (gx, target_col)
            } else {
                (target_col, gx)
            };
            return (x0..=x1).all(|cx| {
                !self.cell_blocks_segment(cx, gy, a, b, nodes, source, target, pad, seen, s)
            });
        }

        self.diagonal_clear_of_obstacles(
            a,
            b,
            (gx, gy),
            (target_col, target_row),
            nodes,
            source,
            target,
            pad,
            seen,
            s,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn polyline_clear_of_obstacles(
        &self,
        points: &[(f64, f64)],
        nodes: &[VisualNode],
        source: &str,
        target: &str,
        pad: f64,
        seen: &mut [u32],
        stamp: &mut u32,
    ) -> bool {
        for win in points.windows(2) {
            if !self
                .segment_clear_of_obstacles(win[0], win[1], nodes, source, target, pad, seen, stamp)
            {
                return false;
            }
        }
        true
    }
}

/// Uniform 2D spatial grid tracking reserved node-card AABBs and placed edge
/// pills for `O(1)` overlap queries in [`write_svg_edge_pill`].
struct PillSpatialGrid {
    cell_size: f64,
    boxes: Vec<(f64, f64, f64, f64)>,
    cells: HashMap<(i64, i64), Vec<usize>>,
}

impl PillSpatialGrid {
    fn new(cell_size: f64, capacity: usize) -> Self {
        Self {
            cell_size,
            boxes: Vec::with_capacity(capacity),
            cells: HashMap::with_capacity(capacity * 2),
        }
    }

    fn insert(&mut self, bbox: (f64, f64, f64, f64)) {
        let idx = self.boxes.len();
        self.boxes.push(bbox);
        let gx0 = grid_cell(bbox.0, self.cell_size);
        let gx1 = grid_cell(bbox.2, self.cell_size);
        let gy0 = grid_cell(bbox.1, self.cell_size);
        let gy1 = grid_cell(bbox.3, self.cell_size);
        for gx in gx0..=gx1 {
            for gy in gy0..=gy1 {
                self.cells.entry((gx, gy)).or_default().push(idx);
            }
        }
    }

    fn overlaps(&self, bbox: (f64, f64, f64, f64)) -> bool {
        let gx0 = grid_cell(bbox.0, self.cell_size);
        let gx1 = grid_cell(bbox.2, self.cell_size);
        let gy0 = grid_cell(bbox.1, self.cell_size);
        let gy1 = grid_cell(bbox.3, self.cell_size);
        for gx in gx0..=gx1 {
            for gy in gy0..=gy1 {
                let Some(bucket) = self.cells.get(&(gx, gy)) else {
                    continue;
                };
                for &idx in bucket {
                    if boxes_overlap(bbox, self.boxes[idx]) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PortSide {
    Top,
    Bottom,
    Left,
    Right,
}

impl PortSide {
    const fn sort_key(self, peer: &VisualNode) -> f64 {
        match self {
            Self::Top | Self::Bottom => peer.x,
            Self::Left | Self::Right => peer.y,
        }
    }

    fn anchor(self, node: &VisualNode, hw: f64, hh: f64, frac: f64) -> (f64, f64) {
        match self {
            Self::Top => (node.x + frac * hw * 0.68, node.y - hh),
            Self::Bottom => (node.x + frac * hw * 0.68, node.y + hh),
            Self::Left => (node.x - hw, node.y + frac * hh * 0.55),
            Self::Right => (node.x + hw, node.y + frac * hh * 0.55),
        }
    }
}

/// Computes deterministic port-anchored, obstacle-avoiding polylines for all edges in `graph`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub fn compute_edge_routes(nodes: &[VisualNode], edges: &[VisualEdge]) -> Vec<RoutedEdge> {
    let by_id: BTreeMap<&str, &VisualNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut min_node_x = f64::INFINITY;
    let mut max_node_x = f64::NEG_INFINITY;
    let mut x_coords: Vec<f64> = Vec::with_capacity(nodes.len());
    for n in nodes {
        let (hw, _) = node_half_size(n.kind);
        min_node_x = min_node_x.min(n.x - hw);
        max_node_x = max_node_x.max(n.x + hw);
        x_coords.push(n.x);
    }
    x_coords.sort_by(f64::total_cmp);
    x_coords.dedup_by(|a, b| (*a - *b).abs() < 8.0);

    // Build candidate vertical gutter X positions (midpoints between adjacent columns + outer margins).
    let mut gutters: Vec<f64> = Vec::new();
    for win in x_coords.windows(2) {
        if win[1] - win[0] > 196.0 {
            gutters.push(f64::midpoint(win[0], win[1]));
        }
    }
    if min_node_x.is_finite() {
        gutters.push(min_node_x - 36.0);
        gutters.push(max_node_x + 36.0);
    }

    // Build static 2D uniform spatial grid over padded node AABBs once (O(V)).
    let obstacle_grid = UniformGrid2D::from_nodes(nodes, SPATIAL_GRID_CELL_SIZE, 3.0);
    let mut seen: Vec<u32> = vec![0; nodes.len()];
    let mut stamp = 0_u32;

    // Step 1: Determine which card side each edge attaches to at source and target.
    let mut edge_sides: Vec<(PortSide, PortSide, bool)> = Vec::with_capacity(edges.len());
    let mut port_lists: BTreeMap<(&str, PortSide), Vec<(usize, f64)>> = BTreeMap::new();

    for (e_idx, edge) in edges.iter().enumerate() {
        let (Some(&u), Some(&v)) = (
            by_id.get(edge.source.as_str()),
            by_id.get(edge.target.as_str()),
        ) else {
            edge_sides.push((PortSide::Bottom, PortSide::Top, false));
            continue;
        };
        let same_row = (u.y - v.y).abs() <= 24.0;
        let (src_side, dst_side, is_same_row_hop) = if same_row {
            let has_blocker =
                obstacle_grid.has_same_row_blocker(nodes, u, v, &mut seen, &mut stamp);
            if has_blocker {
                (PortSide::Top, PortSide::Top, true)
            } else if u.x <= v.x {
                (PortSide::Right, PortSide::Left, false)
            } else {
                (PortSide::Left, PortSide::Right, false)
            }
        } else if u.y < v.y {
            (PortSide::Bottom, PortSide::Top, false)
        } else {
            (PortSide::Top, PortSide::Bottom, false)
        };
        edge_sides.push((src_side, dst_side, is_same_row_hop));

        port_lists
            .entry((u.id.as_str(), src_side))
            .or_default()
            .push((e_idx, src_side.sort_key(v)));
        port_lists
            .entry((v.id.as_str(), dst_side))
            .or_default()
            .push((e_idx, dst_side.sort_key(u)));
    }

    // Step 2: Sort incident edges along each card border by peer coordinate and assign evenly spaced slots.
    let mut port_coords: BTreeMap<(usize, bool), (f64, f64)> = BTreeMap::new();
    for ((node_id, side), mut list) in port_lists {
        let Some(&node) = by_id.get(node_id) else {
            continue;
        };
        list.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        let (hw, hh) = node_half_size(node.kind);
        let n_ports = list.len();
        for (slot, (e_idx, _)) in list.into_iter().enumerate() {
            #[allow(clippy::cast_precision_loss)]
            let frac = if n_ports <= 1 {
                0.0
            } else {
                ((slot as f64) / ((n_ports - 1) as f64)) * 2.0 - 1.0
            };
            port_coords.insert(
                (e_idx, edges[e_idx].source == node_id),
                side.anchor(node, hw, hh, frac),
            );
        }
    }

    // Step 3: Route each edge using obstacle-free channels when needed.
    let mut same_row_lane_counter: BTreeMap<i64, usize> = BTreeMap::new();
    let mut routes = Vec::with_capacity(edges.len());

    for (e_idx, edge) in edges.iter().enumerate() {
        let (Some(&u), Some(&v)) = (
            by_id.get(edge.source.as_str()),
            by_id.get(edge.target.as_str()),
        ) else {
            continue;
        };
        let p1 = port_coords
            .get(&(e_idx, true))
            .copied()
            .unwrap_or((u.x, u.y));
        let p2 = port_coords
            .get(&(e_idx, false))
            .copied()
            .unwrap_or((v.x, v.y));
        let (_, _, is_same_row_hop) = edge_sides[e_idx];

        let points = if is_same_row_hop {
            #[allow(clippy::cast_possible_truncation)]
            let row_key = (u.y.round() as i64) / 20;
            let lane = same_row_lane_counter.entry(row_key).or_insert(0);
            let lane_idx = *lane;
            *lane += 1;
            #[allow(clippy::cast_precision_loss)]
            let ch_y = p1.1.min(p2.1) - 34.0 - ((lane_idx % 4) as f64) * 14.0;
            vec![p1, (p1.0, ch_y), (p2.0, ch_y), p2]
        } else if obstacle_grid.polyline_clear_of_obstacles(
            &[p1, p2],
            nodes,
            &u.id,
            &v.id,
            3.0,
            &mut seen,
            &mut stamp,
        ) {
            vec![p1, p2]
        } else {
            // Obstacle detected on direct path (e.g. multi-rank edge): route through inter-row channels + clear vertical gutter.
            let (top_p, bot_p, swapped) = if p1.1 <= p2.1 {
                (p1, p2, false)
            } else {
                (p2, p1, true)
            };
            let top_ch_y = top_p.1 + 32.0;
            let bot_ch_y = bot_p.1 - 32.0;
            let mid_x = f64::midpoint(top_p.0, bot_p.0);

            let mut candidates = gutters.clone();
            candidates.push(top_p.0);
            candidates.push(bot_p.0);
            candidates.sort_by(|a, b| (a - mid_x).abs().total_cmp(&(b - mid_x).abs()));

            let mut chosen = vec![top_p, (top_p.0, top_ch_y), (bot_p.0, bot_ch_y), bot_p];
            for gx in candidates {
                let poly = vec![
                    top_p,
                    (top_p.0, top_ch_y),
                    (gx, top_ch_y),
                    (gx, bot_ch_y),
                    (bot_p.0, bot_ch_y),
                    bot_p,
                ];
                if obstacle_grid.polyline_clear_of_obstacles(
                    &poly, nodes, &u.id, &v.id, 3.0, &mut seen, &mut stamp,
                ) {
                    chosen = poly;
                    break;
                }
            }
            if swapped {
                chosen.reverse();
            }
            chosen
        };

        routes.push(RoutedEdge {
            id: edge.id.clone(),
            source: edge.source.clone(),
            target: edge.target.clone(),
            points,
        });
    }

    routes
}

fn sample_polyline(points: &[(f64, f64)], t: f64) -> (f64, f64) {
    if points.is_empty() {
        return (0.0, 0.0);
    }
    if points.len() == 1 {
        return points[0];
    }
    let mut seg_lens = Vec::with_capacity(points.len() - 1);
    let mut total = 0.0_f64;
    for win in points.windows(2) {
        let len = (win[1].0 - win[0].0).hypot(win[1].1 - win[0].1);
        seg_lens.push(len);
        total += len;
    }
    if total <= 1e-6 {
        return points[0];
    }
    let target = total * t.clamp(0.0, 1.0);
    let mut acc = 0.0_f64;
    for (idx, &len) in seg_lens.iter().enumerate() {
        if acc + len >= target || idx + 1 == seg_lens.len() {
            let local_t = if len <= 1e-6 {
                0.0
            } else {
                (target - acc) / len
            };
            let a = points[idx];
            let b = points[idx + 1];
            return (a.0 + (b.0 - a.0) * local_t, a.1 + (b.1 - a.1) * local_t);
        }
        acc += len;
    }
    *points.last().unwrap_or(&points[0])
}

fn polyline_to_svg_path(points: &[(f64, f64)], parallel_offset: f64) -> String {
    if points.len() < 2 {
        return String::new();
    }
    if points.len() == 2 {
        let (x1, y1) = points[0];
        let (x2, y2) = points[1];
        if parallel_offset.abs() < 0.5 {
            return format!("M {x1:.1} {y1:.1} L {x2:.1} {y2:.1}");
        }
        let dx = x2 - x1;
        let dy = y2 - y1;
        let dist = dx.hypot(dy).max(1.0);
        let nx = -dy / dist;
        let ny = dx / dist;
        let cx = f64::midpoint(x1, x2) + nx * parallel_offset;
        let cy = f64::midpoint(y1, y2) + ny * parallel_offset;
        return format!("M {x1:.1} {y1:.1} Q {cx:.1} {cy:.1} {x2:.1} {y2:.1}");
    }

    // Rounded orthogonal / channel polyline with 10px corner fillets.
    let mut d = format!("M {:.1} {:.1}", points[0].0, points[0].1);
    let corner_r = 10.0_f64;
    for i in 1..(points.len() - 1) {
        let prev = points[i - 1];
        let curr = points[i];
        let next = points[i + 1];
        let v1x = prev.0 - curr.0;
        let v1y = prev.1 - curr.1;
        let l1 = v1x.hypot(v1y);
        let v2x = next.0 - curr.0;
        let v2y = next.1 - curr.1;
        let l2 = v2x.hypot(v2y);
        let r = corner_r.min(l1 * 0.4).min(l2 * 0.4);
        if r < 1.0 {
            let _ = write!(d, " L {:.1} {:.1}", curr.0, curr.1);
        } else {
            let p_in = (curr.0 + v1x / l1 * r, curr.1 + v1y / l1 * r);
            let p_out = (curr.0 + v2x / l2 * r, curr.1 + v2y / l2 * r);
            let _ = write!(
                d,
                " L {:.1} {:.1} Q {:.1} {:.1} {:.1} {:.1}",
                p_in.0, p_in.1, curr.0, curr.1, p_out.0, p_out.1
            );
        }
    }
    let last = points[points.len() - 1];
    let _ = write!(d, " L {:.1} {:.1}", last.0, last.1);
    d
}

fn write_svg_iface_badge_at(out: &mut String, iface: &str, pt: (f64, f64), stroke: &str) {
    let (bx, by) = pt;
    let lbl = truncate_label(iface, 12);
    #[allow(clippy::cast_precision_loss)]
    let w = ((lbl.chars().count() as f64) * 5.2 + 10.0).clamp(32.0, 84.0);
    let _ = writeln!(
        out,
        "        <g class=\"viz-detail-only viz-iface-badge\"><rect x=\"{:.1}\" y=\"{:.1}\" width=\"{w:.1}\" height=\"14\" rx=\"4\" fill=\"#0b1220\" fill-opacity=\"0.9\" stroke=\"{stroke}\" stroke-opacity=\"0.45\" stroke-width=\"0.8\"/><text x=\"{bx:.1}\" y=\"{:.1}\" fill=\"#cbd5e1\" font-family=\"{FONT_MONO}\" font-size=\"8.5\" text-anchor=\"middle\">{}</text></g>",
        bx - w / 2.0,
        by - 7.0,
        by + 3.0,
        escape_xml(&lbl)
    );
}

fn boxes_overlap(a: (f64, f64, f64, f64), b: (f64, f64, f64, f64)) -> bool {
    a.0 < b.2 && a.2 > b.0 && a.1 < b.3 && a.3 > b.1
}

#[allow(clippy::too_many_arguments)]
fn write_svg_edge_pill(
    out: &mut String,
    edge: &VisualEdge,
    points: &[(f64, f64)],
    stroke: &str,
    is_problem: bool,
    pill_grid: &mut PillSpatialGrid,
) {
    if edge.label.is_empty() {
        return;
    }
    let prefix = match edge.status {
        EdgeStatus::Down => "✕ ",
        EdgeStatus::Degraded | EdgeStatus::Blocked => "⚠ ",
        _ => "",
    };
    let short_lbl = truncate_label(&format!("{prefix}{}", edge.label), 30);
    #[allow(clippy::cast_precision_loss)]
    let pill_w = ((short_lbl.chars().count() as f64) * 5.8 + 16.0).clamp(48.0, 198.0);
    let pill_h = 18.0_f64;

    // Greedy pill overlap staggering via O(1) spatial grid (pre-seeded with node card AABBs):
    // try polyline samples, then expanding vertical/horizontal/diagonal nudges to clear both
    // node cards (188x74) and prior pills.
    let mid = sample_polyline(points, 0.50);
    let mut chosen = mid;
    let candidate_positions = [
        mid,
        sample_polyline(points, 0.38),
        sample_polyline(points, 0.62),
        sample_polyline(points, 0.26),
        sample_polyline(points, 0.74),
        sample_polyline(points, 0.16),
        sample_polyline(points, 0.84),
        (mid.0, mid.1 - 20.0),
        (mid.0, mid.1 + 20.0),
        (mid.0, mid.1 - 44.0),
        (mid.0, mid.1 + 44.0),
        (mid.0, mid.1 - 68.0),
        (mid.0, mid.1 + 68.0),
        (mid.0 - 96.0, mid.1),
        (mid.0 + 96.0, mid.1),
        (mid.0 - 96.0, mid.1 - 48.0),
        (mid.0 + 96.0, mid.1 - 48.0),
        (mid.0 - 96.0, mid.1 + 48.0),
        (mid.0 + 96.0, mid.1 + 48.0),
        (mid.0 - 160.0, mid.1),
        (mid.0 + 160.0, mid.1),
        (mid.0, mid.1 - 96.0),
        (mid.0, mid.1 + 96.0),
        (mid.0 - 160.0, mid.1 - 64.0),
        (mid.0 + 160.0, mid.1 + 64.0),
    ];
    let mut placed = false;
    for pos in candidate_positions {
        let bbox = (
            pos.0 - pill_w / 2.0 - 2.0,
            pos.1 - pill_h / 2.0 - 2.0,
            pos.0 + pill_w / 2.0 + 2.0,
            pos.1 + pill_h / 2.0 + 2.0,
        );
        if !pill_grid.overlaps(bbox) {
            chosen = pos;
            pill_grid.insert(bbox);
            placed = true;
            break;
        }
    }
    if !placed {
        let bbox = (
            chosen.0 - pill_w / 2.0 - 2.0,
            chosen.1 - pill_h / 2.0 - 2.0,
            chosen.0 + pill_w / 2.0 + 2.0,
            chosen.1 + pill_h / 2.0 + 2.0,
        );
        pill_grid.insert(bbox);
    }
    let (lx, ly) = chosen;
    let is_priority = is_problem || edge.bundle_count > 1;
    let pill_tier_cls = if is_priority {
        "viz-edge-pill-group viz-edge-priority-label"
    } else {
        "viz-edge-pill-group viz-edge-detail-label"
    };
    let pill_fill = if is_problem {
        "#2a1219"
    } else if edge.bundle_count > 1 {
        "#0c233a"
    } else {
        "#0f172a"
    };
    let pill_stroke_op = if is_priority { "0.95" } else { "0.55" };
    let _ = writeln!(
        out,
        "        <g class=\"{pill_tier_cls}\">\n\
         \x20         <rect class=\"viz-edge-pill\" x=\"{:.1}\" y=\"{:.1}\" width=\"{pill_w:.1}\" height=\"18\" rx=\"9\" fill=\"{pill_fill}\" fill-opacity=\"0.94\" stroke=\"{stroke}\" stroke-opacity=\"{pill_stroke_op}\" stroke-width=\"1.1\"/>\n\
         \x20         <text class=\"viz-edge-label\" x=\"{lx:.1}\" y=\"{:.1}\" fill=\"{}\" font-family=\"{FONT_MONO}\" font-size=\"9.5\" font-weight=\"600\" text-anchor=\"middle\">{}</text>\n\
         \x20       </g>",
        lx - pill_w / 2.0,
        ly - 9.5,
        ly + 3.0,
        if is_problem { "#fecaca" } else { "#e2e8f0" },
        escape_xml(&short_lbl)
    );
}

#[allow(clippy::cognitive_complexity, clippy::too_many_arguments)]
fn write_svg_single_edge(
    out: &mut String,
    edge: &VisualEdge,
    points: &[(f64, f64)],
    idx: usize,
    total: usize,
    lens: Lens,
    pill_grid: &mut PillSpatialGrid,
) {
    if points.len() < 2 {
        return;
    }
    #[allow(clippy::cast_precision_loss)]
    let centered = (idx as f64) - ((total.saturating_sub(1) as f64) / 2.0);
    // Tight 18px parallel curve offset for distinct protocols on the same device pair.
    let parallel_offset = if total > 1 { centered * 18.0 } else { 0.0 };
    let path_d = polyline_to_svg_path(points, parallel_offset);

    let is_problem = edge.status.is_problem();
    let origin = edge
        .metadata
        .get("link_origin")
        .map_or("protocol", String::as_str);
    let stroke = if lens == Lens::EpistemicTrust && !is_problem {
        if origin == "explicit_l1" {
            "#22c55e"
        } else {
            "#38bdf8"
        }
    } else {
        studio_edge_color(edge)
    };
    let dash_val = if lens == Lens::EpistemicTrust && origin != "explicit_l1" && !is_problem {
        "5,4"
    } else {
        studio_edge_dash(edge)
    };
    let dash_attr = if dash_val.is_empty() {
        String::new()
    } else {
        format!(" stroke-dasharray=\"{dash_val}\"")
    };
    let marker_attr = if edge.bidirectional {
        ""
    } else {
        " marker-end=\"url(#viz-arrow)\""
    };
    let stroke_w = if edge.bundle_count > 1 && is_problem {
        "3.8"
    } else if edge.bundle_count > 1 {
        "3.2"
    } else if is_problem {
        "2.9"
    } else {
        "2.1"
    };
    let problem_cls = if is_problem { " viz-edge-problem" } else { "" };
    let bundle_cls = if edge.bundle_count > 1 {
        " viz-edge-bundle"
    } else {
        ""
    };

    let _ = writeln!(
        out,
        "      <g class=\"viz-edge{problem_cls}{bundle_cls}\" data-edge-id=\"{}\" data-source=\"{}\" data-target=\"{}\" data-protocol=\"{}\" data-status=\"{:?}\" data-origin=\"{}\" data-problem=\"{}\" data-bundle-count=\"{}\">\n\
         \x20       <path class=\"viz-edge-hit\" d=\"{path_d}\" fill=\"none\" stroke=\"transparent\" stroke-width=\"16\"/>\n\
         \x20       <path class=\"viz-edge-path\" d=\"{path_d}\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"{stroke_w}\" stroke-linecap=\"round\"{dash_attr}{marker_attr}/>",
        escape_xml(&edge.id),
        escape_xml(&edge.source),
        escape_xml(&edge.target),
        escape_xml(&edge.protocol),
        edge.status,
        escape_xml(origin),
        is_problem,
        edge.bundle_count
    );

    let first = points[0];
    let last = points[points.len() - 1];
    let dist = (last.0 - first.0).hypot(last.1 - first.1);
    if dist > 150.0 {
        if let Some(si) = &edge.source_iface {
            write_svg_iface_badge_at(out, si, sample_polyline(points, 0.22), stroke);
        }
        if let Some(ti) = &edge.target_iface {
            write_svg_iface_badge_at(out, ti, sample_polyline(points, 0.78), stroke);
        }
    }
    write_svg_edge_pill(out, edge, points, stroke, is_problem, pill_grid);
    let _ = writeln!(out, "      </g>");
}

fn write_svg_edges(out: &mut String, edges: &[VisualEdge], nodes: &[VisualNode], lens: Lens) {
    let routes = compute_edge_routes(nodes, edges);
    let route_map: BTreeMap<&str, &[(f64, f64)]> = routes
        .iter()
        .map(|r| (r.id.as_str(), r.points.as_slice()))
        .collect();

    let mut pair_counts: BTreeMap<(String, String), usize> = BTreeMap::new();
    for edge in edges {
        *pair_counts
            .entry(canonical_pair(&edge.source, &edge.target))
            .or_default() += 1;
    }
    let mut pair_seen: BTreeMap<(String, String), usize> = BTreeMap::new();

    // Paint healthy edges first and problem/down edges last so problem links float to the top of SVG z-order.
    let mut ordered_edges: Vec<&VisualEdge> = edges.iter().collect();
    ordered_edges.sort_by(|a, b| {
        a.status
            .is_problem()
            .cmp(&b.status.is_problem())
            .then_with(|| b.status.severity_rank().cmp(&a.status.severity_rank()))
            .then_with(|| a.id.cmp(&b.id))
    });

    // Reserve all node card AABBs in the pill spatial grid so edge pills never collide with device cards.
    let mut pill_grid = PillSpatialGrid::new(SPATIAL_GRID_CELL_SIZE, nodes.len() + edges.len());
    for node in nodes {
        let (hw, hh) = node_half_size(node.kind);
        pill_grid.insert((
            node.x - hw - 2.0,
            node.y - hh - 2.0,
            node.x + hw + 2.0,
            node.y + hh + 2.0,
        ));
    }
    let _ = writeln!(out, "    <g class=\"viz-edges\" id=\"viz-edges-layer\">");
    for edge in ordered_edges {
        let Some(&points) = route_map.get(edge.id.as_str()) else {
            continue;
        };
        let pair = canonical_pair(&edge.source, &edge.target);
        let total = pair_counts.get(&pair).copied().unwrap_or(1);
        let slot = pair_seen.entry(pair).or_insert(0);
        let idx = *slot;
        *slot += 1;
        write_svg_single_edge(out, edge, points, idx, total, lens, &mut pill_grid);
    }
    let _ = writeln!(out, "    </g>");
}

fn epistemic_card_fill(verdict: &str) -> &'static str {
    match verdict {
        "unverifiable" => "#26121b",
        "conditional" => "#241e10",
        _ => "#0f221b",
    }
}

fn write_svg_node_details(out: &mut String, node: &VisualNode, rx: f64, ry: f64, lens: Lens) {
    let detail_line = build_node_detail_line(node, lens);
    if !detail_line.is_empty() {
        let _ = writeln!(
            out,
            "        <text class=\"viz-detail-only viz-node-meta\" x=\"{:.1}\" y=\"{:.1}\" fill=\"#7dd3fc\" font-family=\"{FONT_MONO}\" font-size=\"8.6\">{}</text>",
            rx + 12.0,
            ry + 54.0,
            escape_xml(&truncate_label(&detail_line, 29))
        );
    }
    if let Some(protos) = node.metadata.get("protocols")
        && !protos.is_empty()
    {
        let _ = writeln!(
            out,
            "        <text class=\"viz-detail-only viz-node-proto\" x=\"{:.1}\" y=\"{:.1}\" fill=\"#a5b4fc\" font-family=\"{FONT_MONO}\" font-size=\"8.2\">{}</text>",
            rx + 12.0,
            ry + 66.5,
            escape_xml(&truncate_label(protos, 26))
        );
    }
}

fn write_svg_epistemic_pill(
    out: &mut String,
    node: &VisualNode,
    rx: f64,
    ry: f64,
    card_w: f64,
    dot: &str,
    lens: Lens,
) {
    let pct = node
        .metadata
        .get("modeled_pct")
        .map_or("100", String::as_str);
    let epi_lbl = if lens == Lens::EpistemicTrust && node.unknown_count > 0 {
        format!("{pct}% · {}r", node.unknown_count)
    } else {
        format!("{pct}%")
    };
    #[allow(clippy::cast_precision_loss)]
    let epi_w = ((epi_lbl.chars().count() as f64) * 5.2 + 18.0).clamp(36.0, 74.0);
    let epi_x = rx + card_w - epi_w - 7.0;
    let epi_y = ry + 7.0;
    let _ = writeln!(
        out,
        "        <rect class=\"viz-epi-pill\" x=\"{epi_x:.1}\" y=\"{epi_y:.1}\" width=\"{epi_w:.1}\" height=\"15\" rx=\"7.5\" fill=\"#0b1220\" stroke=\"{dot}\" stroke-opacity=\"0.65\" stroke-width=\"1\"/>\n\
         \x20       <circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"3.2\" fill=\"{dot}\"/>\n\
         \x20       <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#e2e8f0\" font-family=\"{FONT_MONO}\" font-size=\"8.3\" font-weight=\"600\">{}</text>",
        epi_x + 7.5,
        epi_y + 7.5,
        epi_x + 13.5,
        epi_y + 10.5,
        escape_xml(&epi_lbl)
    );
}

fn write_svg_shared_segment_node(out: &mut String, node: &VisualNode) {
    let (seg_w, seg_h) = (SEGMENT_HALF_W * 2.0, SEGMENT_HALF_H * 2.0);
    let (rx, ry) = (node.x - SEGMENT_HALF_W, node.y - SEGMENT_HALF_H);
    let _ = writeln!(
        out,
        "      <g class=\"viz-node viz-node-segment\" data-node-id=\"{}\" data-role=\"shared_segment\" data-verdict=\"{}\" data-kind=\"SharedSegment\" tabindex=\"0\">\n\
         \x20       <rect class=\"viz-node-card\" x=\"{rx:.1}\" y=\"{ry:.1}\" width=\"{seg_w:.0}\" height=\"{seg_h:.0}\" rx=\"16\" fill=\"#0c2233\" stroke=\"#22d3ee\" stroke-width=\"1.6\" filter=\"url(#viz-shadow)\"/>\n\
         \x20       <text class=\"viz-node-title\" x=\"{:.1}\" y=\"{:.1}\" fill=\"#cffafe\" font-family=\"{FONT_MONO}\" font-size=\"9.5\" font-weight=\"650\" text-anchor=\"middle\">⇌ {}</text>\n\
         \x20     </g>",
        escape_xml(&node.id),
        escape_xml(&node.epistemic_verdict),
        node.x,
        node.y + 3.5,
        escape_xml(&truncate_label(&node.label, 20))
    );
}

fn write_svg_nodes(out: &mut String, nodes: &[VisualNode], lens: Lens) {
    let _ = writeln!(out, "    <g class=\"viz-nodes\" id=\"viz-nodes-layer\">");
    for node in nodes {
        if node.kind == NodeKind::SharedSegment {
            write_svg_shared_segment_node(out, node);
            continue;
        }
        let card_w = NODE_HALF_W * 2.0;
        let card_h = NODE_HALF_H * 2.0;
        let rx = node.x - card_w / 2.0;
        let ry = node.y - card_h / 2.0;
        let dot = epistemic_dot_color(&node.epistemic_verdict);
        let accent = if lens == Lens::EpistemicTrust {
            dot
        } else {
            role_accent_color(node)
        };
        let card_fill = if lens == Lens::EpistemicTrust {
            epistemic_card_fill(&node.epistemic_verdict)
        } else {
            "#111a2e"
        };
        let glyph = role_glyph(node);
        let stroke_w = if lens == Lens::EpistemicTrust
            || node.is_snowflake
            || node.kind == NodeKind::FoldedCohort
        {
            "2.3"
        } else {
            "1.4"
        };

        let title = truncate_label(&node.label, 17);
        let sub = if node.is_snowflake {
            format!("SNOWFLAKE · {}", node.role)
        } else if node.folded_count > 1 {
            format!("cohort ×{} · click to expand", node.folded_count)
        } else if let Some(plat) = &node.platform {
            format!("{plat} · {}", node.role)
        } else {
            format!("{} · {}", node.role, node.epistemic_verdict)
        };
        let _ = writeln!(
            out,
            "      <g class=\"viz-node\" data-node-id=\"{}\" data-role=\"{}\" data-verdict=\"{}\" data-kind=\"{:?}\" tabindex=\"0\">",
            escape_xml(&node.id),
            escape_xml(&node.role),
            escape_xml(&node.epistemic_verdict),
            node.kind
        );
        if node.kind == NodeKind::FoldedCohort {
            let _ = writeln!(
                out,
                "        <rect x=\"{:.1}\" y=\"{:.1}\" width=\"{card_w:.0}\" height=\"{card_h:.0}\" rx=\"10\" fill=\"#0f172a\" stroke=\"{accent}\" stroke-opacity=\"0.55\" stroke-width=\"1.2\"/>",
                rx + 5.0,
                ry + 5.0
            );
        }
        let _ = writeln!(
            out,
            "        <rect class=\"viz-node-card\" x=\"{rx:.1}\" y=\"{ry:.1}\" width=\"{card_w:.0}\" height=\"{card_h:.0}\" rx=\"10\" fill=\"{card_fill}\" stroke=\"{accent}\" stroke-width=\"{stroke_w}\" filter=\"url(#viz-shadow)\"/>\n\
             \x20       <rect x=\"{rx:.1}\" y=\"{:.1}\" width=\"4\" height=\"{:.1}\" rx=\"2\" fill=\"{accent}\"/>\n\
             \x20       <text x=\"{:.1}\" y=\"{:.1}\" fill=\"{accent}\" font-family=\"{FONT_SANS}\" font-size=\"13.5\" text-anchor=\"middle\">{glyph}</text>\n\
             \x20       <text class=\"viz-node-title\" x=\"{:.1}\" y=\"{:.1}\" fill=\"#f8fafc\" font-family=\"{FONT_SANS}\" font-size=\"12\" font-weight=\"650\">{}</text>\n\
             \x20       <text class=\"viz-node-sub\" x=\"{:.1}\" y=\"{:.1}\" fill=\"#94a3b8\" font-family=\"{FONT_MONO}\" font-size=\"9.2\">{}</text>",
            ry + 8.0,
            card_h - 16.0,
            rx + 18.0,
            ry + 23.0,
            rx + 30.0,
            ry + 22.0,
            escape_xml(&title),
            rx + 30.0,
            ry + 37.5,
            escape_xml(&truncate_label(&sub, 25))
        );
        write_svg_node_details(out, node, rx, ry, lens);
        write_svg_epistemic_pill(out, node, rx, ry, card_w, dot, lens);
        write_svg_node_badge(out, node, rx, ry, card_w, card_h);
        let _ = writeln!(out, "      </g>");
    }
    let _ = writeln!(out, "    </g>");
}

fn build_node_detail_line(node: &VisualNode, lens: Lens) -> String {
    if lens == Lens::EpistemicTrust {
        return format!(
            "{} · {} residuals",
            node.epistemic_verdict.to_ascii_uppercase(),
            node.unknown_count
        );
    }
    let mut parts = Vec::new();
    if let Some(ip) = node.metadata.get("primary_ip") {
        parts.push(ip.clone());
    }
    if let Some(ifaces) = node.metadata.get("interfaces") {
        let vrfs = node.metadata.get("vrfs").map_or("0", String::as_str);
        parts.push(format!("{ifaces}if/{vrfs}vrf"));
    }
    parts.join(" · ")
}

fn write_svg_node_badge(
    out: &mut String,
    node: &VisualNode,
    rx: f64,
    ry: f64,
    card_w: f64,
    card_h: f64,
) {
    let (badge_w, fill, font, size, y_off, text) = if node.folded_count > 1 {
        (
            30.0_f64,
            "#0284c7",
            "ui-monospace,monospace",
            "9.5",
            9.0_f64,
            format!("×{}", node.folded_count),
        )
    } else if node.is_snowflake {
        (
            22.0_f64,
            "#d97706",
            "ui-sans-serif,sans-serif",
            "10",
            8.5_f64,
            "❄".to_string(),
        )
    } else {
        return;
    };
    let bx = rx + card_w - badge_w - 6.0;
    let by = ry + card_h - 20.0;
    let _ = writeln!(
        out,
        "        <rect x=\"{bx:.1}\" y=\"{by:.1}\" width=\"{badge_w:.0}\" height=\"16\" rx=\"8\" fill=\"{fill}\"/>\n\
         \x20       <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#ffffff\" font-family=\"{font}\" font-size=\"{size}\" font-weight=\"700\" text-anchor=\"middle\">{text}</text>",
        bx + badge_w / 2.0,
        ry + card_h - y_off
    );
}

const CLUSTER_ACCENT_PALETTE: &[(&str, &str)] = &[
    ("rgba(56,189,248,0.06)", "rgba(56,189,248,0.26)"),
    ("rgba(52,211,153,0.06)", "rgba(52,211,153,0.26)"),
    ("rgba(167,139,250,0.06)", "rgba(167,139,250,0.26)"),
    ("rgba(251,146,60,0.06)", "rgba(251,146,60,0.26)"),
    ("rgba(244,114,182,0.06)", "rgba(244,114,182,0.26)"),
    ("rgba(45,212,191,0.06)", "rgba(45,212,191,0.26)"),
];

fn smooth_closed_hull_svg_path(hull: &[[f64; 2]]) -> String {
    let n = hull.len();
    if n < 3 {
        return String::new();
    }
    let mut d = String::with_capacity(n * 36);
    let mid = |a: [f64; 2], b: [f64; 2]| -> (f64, f64) {
        (f64::midpoint(a[0], b[0]), f64::midpoint(a[1], b[1]))
    };
    let (sx, sy) = mid(hull[n - 1], hull[0]);
    let _ = write!(d, "M {sx:.1} {sy:.1}");
    for i in 0..n {
        let curr = hull[i];
        let next = hull[(i + 1) % n];
        let (mx, my) = mid(curr, next);
        let _ = write!(d, " Q {:.1} {:.1} {mx:.1} {my:.1}", curr[0], curr[1]);
    }
    d.push_str(" Z");
    d
}

fn write_svg_cluster_hulls(out: &mut String, clusters: &[VisualCluster]) {
    if clusters.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "    <g class=\"viz-cluster-hulls\" id=\"viz-cluster-hulls-layer\">"
    );
    for (idx, cluster) in clusters.iter().enumerate() {
        if cluster.hull.len() < 3 {
            continue;
        }
        let (fill, stroke) = CLUSTER_ACCENT_PALETTE[idx % CLUSTER_ACCENT_PALETTE.len()];
        let path_d = smooth_closed_hull_svg_path(&cluster.hull);
        let min_y = cluster
            .hull
            .iter()
            .map(|p| p[1])
            .fold(f64::INFINITY, f64::min);
        let pill_text = format!(
            "{} · {} {}",
            truncate_label(&cluster.label, 22),
            cluster.member_ids.len(),
            if cluster.member_ids.len() == 1 {
                "device"
            } else {
                "devices"
            }
        );
        #[allow(clippy::cast_precision_loss)]
        let pill_w = (pill_text.chars().count() as f64) * 6.0 + 18.0;
        let pill_x = cluster.cx - pill_w / 2.0;
        let pill_y = min_y - 10.0;
        let _ = writeln!(
            out,
            "      <g class=\"viz-cluster-hull\" data-cluster-id=\"{}\">\n\
             \x20       <path d=\"{path_d}\" fill=\"{fill}\" stroke=\"{stroke}\" stroke-width=\"1.4\"/>\n\
             \x20       <rect x=\"{pill_x:.1}\" y=\"{pill_y:.1}\" width=\"{pill_w:.1}\" height=\"18\" rx=\"9\" fill=\"rgba(15,23,42,0.88)\" stroke=\"{stroke}\" stroke-width=\"1\"/>\n\
             \x20       <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#e2e8f0\" font-family=\"{FONT_SANS}\" font-size=\"9.5\" font-weight=\"600\" text-anchor=\"middle\">{}</text>\n\
             \x20     </g>",
            escape_xml(&cluster.id),
            cluster.cx,
            pill_y + 12.2,
            escape_xml(&pill_text)
        );
    }
    let _ = writeln!(out, "    </g>");
}

fn cluster_gateway_portal(a: &VisualCluster, b: &VisualCluster) -> (f64, f64) {
    let dx = b.cx - a.cx;
    let dy = b.cy - a.cy;
    let d = dx.hypot(dy).max(1.0);
    let r = (a.radius * 0.88).min(d * 0.45);
    (a.cx + (dx / d) * r, a.cy + (dy / d) * r)
}

fn write_svg_organic_edges(
    out: &mut String,
    edges: &[VisualEdge],
    nodes: &[VisualNode],
    clusters: &[VisualCluster],
    beta: f64,
) {
    let by_id: BTreeMap<&str, &VisualNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let cluster_by_id: BTreeMap<&str, &VisualCluster> =
        clusters.iter().map(|c| (c.id.as_str(), c)).collect();
    let dense = edges.len() > 80;

    let _ = writeln!(out, "    <g class=\"viz-edges\" id=\"viz-edges-layer\">");
    for edge in edges {
        let (Some(src), Some(dst)) = (
            by_id.get(edge.source.as_str()),
            by_id.get(edge.target.as_str()),
        ) else {
            continue;
        };
        let color = studio_edge_color(edge);
        let dash = studio_edge_dash(edge);
        let is_problem = edge.status.is_problem();
        let opacity = if is_problem {
            0.92
        } else if dense {
            0.22
        } else {
            0.68
        };
        let width = if is_problem {
            2.4
        } else if edge.bundle_count > 1 {
            1.9
        } else {
            1.2
        };

        let ca = src
            .cluster_id
            .as_deref()
            .and_then(|cid| cluster_by_id.get(cid))
            .copied();
        let cb = dst
            .cluster_id
            .as_deref()
            .and_then(|cid| cluster_by_id.get(cid))
            .copied();

        let path_d = match (ca, cb) {
            (Some(c1), Some(c2)) if c1.id != c2.id => {
                // Hierarchical cubic Bézier highway spine through cluster gateway portals.
                let (g1x, g1y) = cluster_gateway_portal(c1, c2);
                let (g2x, g2y) = cluster_gateway_portal(c2, c1);
                let p1x = src.x + (g1x - src.x) * beta;
                let p1y = src.y + (g1y - src.y) * beta;
                let p2x = dst.x + (g2x - dst.x) * beta;
                let p2y = dst.y + (g2y - dst.y) * beta;
                format!(
                    "M {:.1} {:.1} C {p1x:.1} {p1y:.1} {p2x:.1} {p2y:.1} {:.1} {:.1}",
                    src.x, src.y, dst.x, dst.y
                )
            }
            _ => {
                // Gentle intra-cluster quadratic arc (curvature = 0.12).
                let mx = f64::midpoint(src.x, dst.x);
                let my = f64::midpoint(src.y, dst.y);
                let dx = dst.x - src.x;
                let dy = dst.y - src.y;
                let cx = mx - dy * 0.12;
                let cy = my + dx * 0.12;
                format!(
                    "M {:.1} {:.1} Q {cx:.1} {cy:.1} {:.1} {:.1}",
                    src.x, src.y, dst.x, dst.y
                )
            }
        };

        let dash_attr = if dash.is_empty() {
            String::new()
        } else {
            format!(" stroke-dasharray=\"{dash}\"")
        };
        let _ = writeln!(
            out,
            "      <g class=\"viz-edge\" data-edge-id=\"{}\" data-source=\"{}\" data-target=\"{}\" data-protocol=\"{}\" data-status=\"{:?}\">\n\
             \x20       <path d=\"{path_d}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"{width:.1}\" stroke-opacity=\"{opacity:.2}\" stroke-linecap=\"round\"{dash_attr}/>\n\
             \x20     </g>",
            escape_xml(&edge.id),
            escape_xml(&edge.source),
            escape_xml(&edge.target),
            escape_xml(&edge.protocol),
            edge.status,
        );
    }
    let _ = writeln!(out, "    </g>");
}

fn write_svg_organic_nodes(out: &mut String, nodes: &[VisualNode], _lens: Lens) {
    let _ = writeln!(out, "    <g class=\"viz-nodes\" id=\"viz-nodes-layer\">");
    for node in nodes {
        let r = match node.kind {
            NodeKind::FoldedCohort => 22.0_f64,
            NodeKind::SharedSegment => 15.0_f64,
            _ => 18.0_f64,
        };
        let accent = role_accent_color(node);
        let halo = epistemic_dot_color(&node.epistemic_verdict);
        let glyph = role_glyph(node);
        let short_lbl = truncate_label(&node.label, 20);
        #[allow(clippy::cast_precision_loss)]
        let pill_w = (short_lbl.chars().count() as f64) * 5.8 + 12.0;
        let pill_x = node.x - pill_w / 2.0;
        let pill_y = node.y + r + 4.0;
        let _ = writeln!(
            out,
            "      <g class=\"viz-node viz-node-organic\" data-node-id=\"{}\" data-kind=\"{:?}\" data-role=\"{}\" data-tier=\"{}\" style=\"cursor:pointer;\">\n\
             \x20       <circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"{:.1}\" fill=\"none\" stroke=\"{halo}\" stroke-width=\"2.2\" stroke-opacity=\"0.85\"/>\n\
             \x20       <circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"{r:.1}\" fill=\"#0f172a\" stroke=\"{accent}\" stroke-width=\"1.8\" filter=\"url(#viz-shadow)\"/>\n\
             \x20       <text x=\"{:.1}\" y=\"{:.1}\" fill=\"{accent}\" font-family=\"{FONT_SANS}\" font-size=\"13\" font-weight=\"700\" text-anchor=\"middle\" dominant-baseline=\"central\">{glyph}</text>\n\
             \x20       <rect x=\"{pill_x:.1}\" y=\"{pill_y:.1}\" width=\"{pill_w:.1}\" height=\"15\" rx=\"7.5\" fill=\"rgba(15,23,42,0.86)\" stroke=\"rgba(148,163,184,0.22)\" stroke-width=\"0.8\"/>\n\
             \x20       <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#f1f5f9\" font-family=\"{FONT_MONO}\" font-size=\"9.5\" font-weight=\"600\" text-anchor=\"middle\">{}</text>\n\
             \x20     </g>",
            escape_xml(&node.id),
            node.kind,
            escape_xml(&node.role),
            node.tier,
            node.x,
            node.y,
            r + 3.0,
            node.x,
            node.y,
            node.x,
            node.y,
            node.x,
            pill_y + 10.6,
            escape_xml(&short_lbl),
        );
    }
    let _ = writeln!(out, "    </g>");
}
