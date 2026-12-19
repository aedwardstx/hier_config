//! Deterministic Mermaid, Graphviz DOT, and standalone SVG exporters for [`VisualGraph`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::model::{EdgeStatus, NodeKind, VisualGraph, VisualNode};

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

    /// Exports this [`VisualGraph`] as a clean, self-contained SVG diagram.
    pub fn to_svg(&self) -> String {
        let mut max_x = 640.0_f64;
        let mut max_y = 320.0_f64;
        let mut coords: BTreeMap<&str, (f64, f64)> = BTreeMap::new();
        for node in &self.nodes {
            coords.insert(node.id.as_str(), (node.x, node.y));
            if node.x + 180.0 > max_x {
                max_x = node.x + 180.0;
            }
            if node.y + 100.0 > max_y {
                max_y = node.y + 100.0;
            }
        }

        let mut out = String::new();
        let _ = writeln!(
            out,
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {max_x:.0} {max_y:.0}\" width=\"100%\" height=\"{max_y:.0}\" role=\"img\" aria-label=\"{}\">",
            escape_xml(self.lens.label())
        );
        let _ = writeln!(
            out,
            "  <rect width=\"100%\" height=\"100%\" fill=\"#0f172a\" rx=\"8\"/>"
        );
        let _ = writeln!(
            out,
            "  <text x=\"16\" y=\"26\" fill=\"#e2e8f0\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"13\" font-weight=\"600\">{} ({} nodes, {} edges{})</text>",
            escape_xml(self.lens.label()),
            self.nodes.len(),
            self.edges.len(),
            if self.folded { ", folded" } else { "" }
        );

        for edge in &self.edges {
            if let (Some(&(x1, y1)), Some(&(x2, y2))) = (
                coords.get(edge.source.as_str()),
                coords.get(edge.target.as_str()),
            ) {
                let dash = if matches!(edge.status, EdgeStatus::Blocked | EdgeStatus::Down) {
                    " stroke-dasharray=\"6,4\""
                } else {
                    ""
                };
                let _ = writeln!(
                    out,
                    "  <line x1=\"{x1:.1}\" y1=\"{y1:.1}\" x2=\"{x2:.1}\" y2=\"{y2:.1}\" stroke=\"{}\" stroke-width=\"2\"{dash}/>",
                    edge.status.color_hex()
                );
                if !edge.label.is_empty() {
                    let mx = f64::midpoint(x1, x2);
                    let my = f64::midpoint(y1, y2) - 5.0;
                    let _ = writeln!(
                        out,
                        "  <text x=\"{mx:.1}\" y=\"{my:.1}\" fill=\"#cbd5e1\" font-family=\"ui-monospace,monospace\" font-size=\"10\" text-anchor=\"middle\">{}</text>",
                        escape_xml(&edge.label)
                    );
                }
            }
        }

        for node in &self.nodes {
            let rx = node.x - 68.0;
            let ry = node.y - 22.0;
            let stroke_w = if node.is_snowflake || node.kind == NodeKind::FoldedCohort {
                "2.5"
            } else {
                "1.5"
            };
            let _ = writeln!(out, "  <g data-node-id=\"{}\">", escape_xml(&node.id));
            let _ = writeln!(
                out,
                "    <rect x=\"{rx:.1}\" y=\"{ry:.1}\" width=\"136\" height=\"44\" rx=\"8\" fill=\"{}\" stroke=\"{}\" stroke-width=\"{stroke_w}\"/>",
                node_fill(node),
                node_stroke(node)
            );
            let _ = writeln!(
                out,
                "    <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#0f172a\" font-family=\"ui-sans-serif,system-ui,sans-serif\" font-size=\"12\" font-weight=\"600\" text-anchor=\"middle\">{}</text>",
                node.x,
                node.y - 2.0,
                escape_xml(&node.label)
            );
            let sub = if node.is_snowflake {
                format!("snowflake | {}", node.epistemic_verdict)
            } else if node.folded_count > 1 {
                format!("cohort x{} | {}", node.folded_count, node.role)
            } else {
                format!("{} | {}", node.role, node.epistemic_verdict)
            };
            let _ = writeln!(
                out,
                "    <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#334155\" font-family=\"ui-monospace,monospace\" font-size=\"9\" text-anchor=\"middle\">{}</text>",
                node.x,
                node.y + 13.0,
                escape_xml(&sub)
            );
            let _ = writeln!(out, "  </g>");
        }

        let _ = writeln!(out, "</svg>");
        out
    }
}
