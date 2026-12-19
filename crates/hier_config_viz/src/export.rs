//! Deterministic Mermaid, Graphviz DOT, and studio-grade SVG exporters for [`VisualGraph`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::model::{EdgeStatus, Lens, NodeKind, VisualEdge, VisualGraph, VisualNode};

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
            match node.kind {
                NodeKind::FoldedCohort => {
                    let _ = writeln!(out, "    {sid}[[\"{label}\"]]");
                }
                NodeKind::Host => {
                    let _ = writeln!(out, "    {sid}([\"{label}\"])");
                }
                NodeKind::VirtualServer => {
                    let _ = writeln!(out, "    {sid}{{\"{label}\"}}");
                }
                NodeKind::Device => {
                    let _ = writeln!(out, "    {sid}[\"{label}\"]");
                }
            }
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
        let (max_x, max_y, coords, tier_ys) = compute_svg_bounds(&self.nodes);

        let mut out = String::new();
        let _ = writeln!(
            out,
            "<svg xmlns=\"http://www.w3.org/2000/svg\" class=\"viz-svg\" data-lens=\"{}\" viewBox=\"0 0 {max_x:.0} {max_y:.0}\" width=\"100%\" height=\"{max_y:.0}\" role=\"img\" aria-label=\"{}\">",
            self.lens.as_str(),
            escape_xml(self.lens.label())
        );
        let _ = writeln!(
            out,
            "  <defs>\n\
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
             \x20 </defs>"
        );
        let _ = writeln!(
            out,
            "  <rect class=\"viz-bg\" width=\"100%\" height=\"100%\" fill=\"#090e1a\" rx=\"10\"/>"
        );
        let _ = writeln!(
            out,
            "  <rect width=\"100%\" height=\"100%\" fill=\"url(#viz-grid)\" rx=\"10\"/>"
        );

        let _ = writeln!(out, "  <g class=\"viz-viewport\" id=\"viz-viewport\">");
        if self.nodes.is_empty() {
            let _ = writeln!(
                out,
                "    <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#94a3b8\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"14\" text-anchor=\"middle\">No visible nodes in this projection</text>",
                max_x / 2.0,
                max_y / 2.0
            );
        } else {
            write_svg_tier_lanes(&mut out, &tier_ys, max_x);
            write_svg_edges(&mut out, &self.edges, &coords, self.lens);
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
        let _ = writeln!(out, "  </g>");
        let _ = writeln!(out, "</svg>");
        out
    }
}

type TierBoundsMap = BTreeMap<u8, (f64, f64, String)>;

fn compute_svg_bounds(
    nodes: &[VisualNode],
) -> (f64, f64, BTreeMap<&str, (f64, f64)>, TierBoundsMap) {
    let mut max_x = 860.0_f64;
    let mut max_y = 420.0_f64;
    let mut coords: BTreeMap<&str, (f64, f64)> = BTreeMap::new();
    let mut tier_ys: TierBoundsMap = BTreeMap::new();

    for node in nodes {
        coords.insert(node.id.as_str(), (node.x, node.y));
        if node.x + 190.0 > max_x {
            max_x = node.x + 190.0;
        }
        if node.y + 110.0 > max_y {
            max_y = node.y + 110.0;
        }
        let entry = tier_ys
            .entry(node.tier)
            .or_insert_with(|| (node.y, node.y, node.tier_label.clone()));
        if node.y < entry.0 {
            entry.0 = node.y;
        }
        if node.y > entry.1 {
            entry.1 = node.y;
        }
    }
    (max_x, max_y, coords, tier_ys)
}

fn write_svg_tier_lanes(out: &mut String, tier_ys: &TierBoundsMap, max_x: f64) {
    for (tier_idx, (min_y, max_ty, label)) in tier_ys {
        let band_y = min_y - 54.0;
        let band_h = (max_ty - min_y) + 108.0;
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
            let _ = writeln!(
                out,
                "      <text class=\"viz-tier-label\" x=\"22\" y=\"{:.1}\" fill=\"rgba(148,163,184,0.68)\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"10\" font-weight=\"600\" letter-spacing=\"0.06em\">{}</text>",
                band_y + 16.0,
                escape_xml(&label.to_ascii_uppercase())
            );
        }
        let _ = writeln!(out, "    </g>");
    }
}

fn write_svg_iface_badge(
    out: &mut String,
    iface: &str,
    p1: (f64, f64),
    ctrl: (f64, f64),
    p2: (f64, f64),
    t: f64,
    stroke: &str,
) {
    let omt = 1.0 - t;
    let bx = omt * omt * p1.0 + 2.0 * omt * t * ctrl.0 + t * t * p2.0;
    let by = omt * omt * p1.1 + 2.0 * omt * t * ctrl.1 + t * t * p2.1;
    let lbl = truncate_label(iface, 12);
    #[allow(clippy::cast_precision_loss)]
    let w = ((lbl.chars().count() as f64) * 5.2 + 10.0).clamp(32.0, 84.0);
    let _ = writeln!(
        out,
        "        <g class=\"viz-detail-only viz-iface-badge\"><rect x=\"{:.1}\" y=\"{:.1}\" width=\"{w:.1}\" height=\"14\" rx=\"4\" fill=\"#0b1220\" fill-opacity=\"0.9\" stroke=\"{stroke}\" stroke-opacity=\"0.45\" stroke-width=\"0.8\"/><text x=\"{bx:.1}\" y=\"{:.1}\" fill=\"#cbd5e1\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"8.5\" text-anchor=\"middle\">{}</text></g>",
        bx - w / 2.0,
        by - 7.0,
        by + 3.0,
        escape_xml(&lbl)
    );
}

fn write_svg_edge_pill(
    out: &mut String,
    edge: &VisualEdge,
    lx: f64,
    ly: f64,
    stroke: &str,
    is_problem: bool,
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
    let pill_fill = if is_problem { "#2a1219" } else { "#0f172a" };
    let pill_stroke_op = if is_problem { "0.95" } else { "0.55" };
    let _ = writeln!(
        out,
        "        <rect class=\"viz-edge-pill\" x=\"{:.1}\" y=\"{:.1}\" width=\"{pill_w:.1}\" height=\"18\" rx=\"9\" fill=\"{pill_fill}\" fill-opacity=\"0.94\" stroke=\"{stroke}\" stroke-opacity=\"{pill_stroke_op}\" stroke-width=\"1.1\"/>",
        lx - pill_w / 2.0,
        ly - 9.5
    );
    let _ = writeln!(
        out,
        "        <text class=\"viz-edge-label\" x=\"{lx:.1}\" y=\"{:.1}\" fill=\"{}\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"9.5\" font-weight=\"600\" text-anchor=\"middle\">{}</text>",
        ly + 3.0,
        if is_problem { "#fecaca" } else { "#e2e8f0" },
        escape_xml(&short_lbl)
    );
}

fn write_svg_single_edge(
    out: &mut String,
    edge: &VisualEdge,
    p1: (f64, f64),
    p2: (f64, f64),
    idx: usize,
    total: usize,
    lens: Lens,
) {
    let (x1, y1) = p1;
    let (x2, y2) = p2;
    let dx = x2 - x1;
    let dy = y2 - y1;
    let dist = dx.hypot(dy).max(1.0);
    let nx = -dy / dist;
    let ny = dx / dist;

    let same_tier_horizontal = dy.abs() < 12.0 && dx.abs() > 260.0;
    #[allow(clippy::cast_precision_loss)]
    let centered = (idx as f64) - ((total.saturating_sub(1) as f64) / 2.0);
    let base_offset = if total > 1 {
        centered * 36.0
    } else if same_tier_horizontal {
        -46.0
    } else {
        0.0
    };

    let cx = f64::midpoint(x1, x2) + nx * base_offset;
    let cy = f64::midpoint(y1, y2) + ny * base_offset;
    let lx = 0.25 * x1 + 0.5 * cx + 0.25 * x2;
    let ly = 0.25 * y1 + 0.5 * cy + 0.25 * y2;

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
    let stroke_w = if is_problem { "2.9" } else { "2.2" };
    let problem_cls = if is_problem { " viz-edge-problem" } else { "" };

    let _ = writeln!(
        out,
        "      <g class=\"viz-edge{problem_cls}\" data-edge-id=\"{}\" data-source=\"{}\" data-target=\"{}\" data-protocol=\"{}\" data-status=\"{:?}\" data-origin=\"{}\" data-problem=\"{}\">",
        escape_xml(&edge.id),
        escape_xml(&edge.source),
        escape_xml(&edge.target),
        escape_xml(&edge.protocol),
        edge.status,
        escape_xml(origin),
        is_problem
    );
    let _ = writeln!(
        out,
        "        <path class=\"viz-edge-hit\" d=\"M {x1:.1} {y1:.1} Q {cx:.1} {cy:.1} {x2:.1} {y2:.1}\" fill=\"none\" stroke=\"transparent\" stroke-width=\"16\"/>"
    );
    let _ = writeln!(
        out,
        "        <path class=\"viz-edge-path\" d=\"M {x1:.1} {y1:.1} Q {cx:.1} {cy:.1} {x2:.1} {y2:.1}\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"{stroke_w}\" stroke-linecap=\"round\"{dash_attr}{marker_attr}/>"
    );

    if dist > 170.0 {
        if let Some(si) = &edge.source_iface {
            write_svg_iface_badge(out, si, p1, (cx, cy), p2, 0.23, stroke);
        }
        if let Some(ti) = &edge.target_iface {
            write_svg_iface_badge(out, ti, p1, (cx, cy), p2, 0.77, stroke);
        }
    }
    write_svg_edge_pill(out, edge, lx, ly, stroke, is_problem);
    let _ = writeln!(out, "      </g>");
}

fn write_svg_edges(
    out: &mut String,
    edges: &[VisualEdge],
    coords: &BTreeMap<&str, (f64, f64)>,
    lens: Lens,
) {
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

    let _ = writeln!(out, "    <g class=\"viz-edges\" id=\"viz-edges-layer\">");
    for edge in ordered_edges {
        let Some(&p1) = coords.get(edge.source.as_str()) else {
            continue;
        };
        let Some(&p2) = coords.get(edge.target.as_str()) else {
            continue;
        };
        let pair = canonical_pair(&edge.source, &edge.target);
        let total = pair_counts.get(&pair).copied().unwrap_or(1);
        let slot = pair_seen.entry(pair).or_insert(0);
        let idx = *slot;
        *slot += 1;
        write_svg_single_edge(out, edge, p1, p2, idx, total, lens);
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
            "        <text class=\"viz-detail-only viz-node-meta\" x=\"{:.1}\" y=\"{:.1}\" fill=\"#7dd3fc\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"8.6\">{}</text>",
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
            "        <text class=\"viz-detail-only viz-node-proto\" x=\"{:.1}\" y=\"{:.1}\" fill=\"#a5b4fc\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"8.2\">{}</text>",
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
        "        <rect class=\"viz-epi-pill\" x=\"{epi_x:.1}\" y=\"{epi_y:.1}\" width=\"{epi_w:.1}\" height=\"15\" rx=\"7.5\" fill=\"#0b1220\" stroke=\"{dot}\" stroke-opacity=\"0.65\" stroke-width=\"1\"/>"
    );
    let _ = writeln!(
        out,
        "        <circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"3.2\" fill=\"{dot}\"/>",
        epi_x + 7.5,
        epi_y + 7.5
    );
    let _ = writeln!(
        out,
        "        <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#e2e8f0\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"8.3\" font-weight=\"600\">{}</text>",
        epi_x + 13.5,
        epi_y + 10.5,
        escape_xml(&epi_lbl)
    );
}

fn write_svg_nodes(out: &mut String, nodes: &[VisualNode], lens: Lens) {
    let _ = writeln!(out, "    <g class=\"viz-nodes\" id=\"viz-nodes-layer\">");
    for node in nodes {
        let card_w = 188.0_f64;
        let card_h = 74.0_f64;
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
            "        <rect class=\"viz-node-card\" x=\"{rx:.1}\" y=\"{ry:.1}\" width=\"{card_w:.0}\" height=\"{card_h:.0}\" rx=\"10\" fill=\"{card_fill}\" stroke=\"{accent}\" stroke-width=\"{stroke_w}\" filter=\"url(#viz-shadow)\"/>"
        );
        let _ = writeln!(
            out,
            "        <rect x=\"{rx:.1}\" y=\"{:.1}\" width=\"4\" height=\"{:.1}\" rx=\"2\" fill=\"{accent}\"/>",
            ry + 8.0,
            card_h - 16.0
        );
        let _ = writeln!(
            out,
            "        <text x=\"{:.1}\" y=\"{:.1}\" fill=\"{accent}\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"13.5\" text-anchor=\"middle\">{glyph}</text>",
            rx + 18.0,
            ry + 23.0
        );
        let title = truncate_label(&node.label, 17);
        let _ = writeln!(
            out,
            "        <text class=\"viz-node-title\" x=\"{:.1}\" y=\"{:.1}\" fill=\"#f8fafc\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"12\" font-weight=\"650\">{}</text>",
            rx + 30.0,
            ry + 22.0,
            escape_xml(&title)
        );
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
            "        <text class=\"viz-node-sub\" x=\"{:.1}\" y=\"{:.1}\" fill=\"#94a3b8\" font-family=\"ui-monospace,SFMono-Regular,Menlo,monospace\" font-size=\"9.2\">{}</text>",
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
    if node.folded_count > 1 {
        let _ = writeln!(
            out,
            "        <rect x=\"{:.1}\" y=\"{:.1}\" width=\"30\" height=\"16\" rx=\"8\" fill=\"#0284c7\"/>",
            rx + card_w - 36.0,
            ry + card_h - 20.0
        );
        let _ = writeln!(
            out,
            "        <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#ffffff\" font-family=\"ui-monospace,monospace\" font-size=\"9.5\" font-weight=\"700\" text-anchor=\"middle\">×{}</text>",
            rx + card_w - 21.0,
            ry + card_h - 9.0,
            node.folded_count
        );
    } else if node.is_snowflake {
        let _ = writeln!(
            out,
            "        <rect x=\"{:.1}\" y=\"{:.1}\" width=\"22\" height=\"16\" rx=\"8\" fill=\"#d97706\"/>",
            rx + card_w - 28.0,
            ry + card_h - 20.0
        );
        let _ = writeln!(
            out,
            "        <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#ffffff\" font-family=\"ui-sans-serif,sans-serif\" font-size=\"10\" font-weight=\"700\" text-anchor=\"middle\">❄</text>",
            rx + card_w - 17.0,
            ry + card_h - 8.5
        );
    }
}
