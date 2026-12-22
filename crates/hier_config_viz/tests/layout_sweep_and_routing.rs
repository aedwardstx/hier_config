//! Phase 5 tests: O((E + C) log E) sweep-line crossing counter equivalence,
//! incremental O(deg(u) + deg(v)) 2-opt macro crossing minimization (> 28 hubs),
//! overflow-proof 80-spoke star cluster packing, and 2D spatial-grid SVG routing
//! with node-reserved edge pill placement.

use std::collections::BTreeMap;

use hier_config_viz::export::{
    NODE_HALF_H, NODE_HALF_W, SEGMENT_HALF_H, SEGMENT_HALF_W, compute_edge_routes,
    segment_intersects_box,
};
use hier_config_viz::force_layout::{
    assign_compound_layout, count_segment_crossings, optimize_macro_crossings_2opt,
};
use hier_config_viz::{
    EdgeStatus, GroupBy, LayoutMode, Lens, NodeKind, VisualEdge, VisualGraph, VisualGraphStats,
    VisualNode,
};

type Seg = (usize, usize, f64, f64, f64, f64);
type BBox = (f64, f64, f64, f64);

/// Deterministic `SplitMix64` PRNG (zero external crate dependencies).
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        usize::try_from(self.next_u64() % (bound as u64)).unwrap_or(0)
    }

    #[allow(clippy::cast_precision_loss)]
    fn next_f64(&mut self, lo: f64, hi: f64) -> f64 {
        let frac = ((self.next_u64() >> 11) as f64) / ((1_u64 << 53) as f64);
        lo + frac * (hi - lo)
    }
}

fn orient2d_oracle(a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> f64 {
    (b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)
}

fn segments_strictly_intersect_oracle(
    a: (f64, f64),
    b: (f64, f64),
    c: (f64, f64),
    d: (f64, f64),
) -> bool {
    let o1 = orient2d_oracle(a, b, c);
    let o2 = orient2d_oracle(a, b, d);
    let o3 = orient2d_oracle(c, d, a);
    let o4 = orient2d_oracle(c, d, b);
    (o1 * o2 < -1e-6) && (o3 * o4 < -1e-6)
}

/// Reference brute-force O(E^2) oracle matching exact original semantics.
fn count_segment_crossings_naive(segs: &[Seg]) -> usize {
    let mut crossings = 0_usize;
    for i in 0..segs.len() {
        let (u1, v1, ax, ay, bx, by) = segs[i];
        let x_lo = ax.min(bx);
        let x_hi = ax.max(bx);
        let y_lo = ay.min(by);
        let y_hi = ay.max(by);
        for &(u2, v2, cx, cy, dx, dy) in &segs[(i + 1)..] {
            if u1 == u2 || u1 == v2 || v1 == u2 || v1 == v2 {
                continue;
            }
            if x_hi < cx.min(dx) || cx.max(dx) < x_lo || y_hi < cy.min(dy) || cy.max(dy) < y_lo {
                continue;
            }
            if segments_strictly_intersect_oracle((ax, ay), (bx, by), (cx, cy), (dx, dy)) {
                crossings += 1;
            }
        }
    }
    crossings
}

fn make_node(id: &str, tier: u8, x: f64, y: f64) -> VisualNode {
    VisualNode {
        id: id.to_string(),
        label: id.to_string(),
        kind: NodeKind::Device,
        platform: Some("ARISTA_EOS".to_string()),
        role: if tier <= 2 {
            "router".to_string()
        } else {
            "switch".to_string()
        },
        tier,
        group_rank: u16::from(tier),
        tier_label: format!("Tier {tier}"),
        tier_reason: "test".to_string(),
        site_pod: Some("pod-a".to_string()),
        cluster_id: None,
        x,
        y,
        epistemic_verdict: "verifiable".to_string(),
        unknown_count: 0,
        folded_count: 1,
        folded_members: Vec::new(),
        is_snowflake: false,
        snowflake_diffs: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

fn make_edge(id: &str, src: &str, dst: &str, label: &str) -> VisualEdge {
    VisualEdge {
        id: id.to_string(),
        source: src.to_string(),
        target: dst.to_string(),
        source_iface: Some("Eth1".to_string()),
        target_iface: Some("Eth2".to_string()),
        protocol: "l3".to_string(),
        label: label.to_string(),
        status: EdgeStatus::Up,
        bidirectional: true,
        bundle_count: 1,
        bundled_items: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

#[test]
fn sweep_line_crossing_counter_matches_naive_oracle_across_1000_seeded_and_degenerate_cases() {
    let mut rng = SplitMix64::new(0x5eed_cafe_1234_5678);

    // 1. 1,000 random sparse & dense graphs with varied coordinate ranges.
    for case in 0..1000_usize {
        let num_nodes = 4 + rng.next_usize(36);
        let num_edges = rng.next_usize(90);
        let coords: Vec<(f64, f64)> = (0..num_nodes)
            .map(|_| (rng.next_f64(-1000.0, 1000.0), rng.next_f64(-1000.0, 1000.0)))
            .collect();
        let mut segs = Vec::with_capacity(num_edges);
        for _ in 0..num_edges {
            let u = rng.next_usize(num_nodes);
            let v = rng.next_usize(num_nodes);
            if u == v {
                continue;
            }
            segs.push((u, v, coords[u].0, coords[u].1, coords[v].0, coords[v].1));
        }
        let expected = count_segment_crossings_naive(&segs);
        let actual = count_segment_crossings(&segs);
        assert_eq!(
            actual,
            expected,
            "mismatch on random case {case} (V={num_nodes}, E={})",
            segs.len()
        );
    }

    // 2. Degenerate cases: vertical, horizontal, collinear, shared-endpoint star, zero-length, duplicates.
    let degenerate_cases: Vec<(&str, Vec<Seg>)> = vec![
        ("empty", vec![]),
        ("single", vec![(0, 1, 0.0, 0.0, 100.0, 100.0)]),
        (
            "vertical_and_horizontal_grid",
            vec![
                (0, 1, 10.0, 0.0, 10.0, 100.0),
                (2, 3, 20.0, 0.0, 20.0, 100.0),
                (4, 5, 30.0, 0.0, 30.0, 100.0),
                (6, 7, 0.0, 25.0, 50.0, 25.0),
                (8, 9, 0.0, 50.0, 50.0, 50.0),
                (10, 11, 0.0, 75.0, 50.0, 75.0),
            ],
        ),
        (
            "collinear_and_zero_length",
            vec![
                (0, 1, 0.0, 0.0, 100.0, 0.0),
                (2, 3, 50.0, 0.0, 150.0, 0.0),
                (4, 5, 25.0, 0.0, 25.0, 0.0),
                (6, 7, 50.0, -50.0, 50.0, 50.0),
                (8, 9, 50.0, -50.0, 50.0, 50.0),
            ],
        ),
        (
            "star_shared_endpoints",
            (1..=20)
                .map(|i| {
                    #[allow(clippy::cast_precision_loss)]
                    let ang = (i as f64) * 0.314;
                    (0, i, 0.0, 0.0, 100.0 * ang.cos(), 100.0 * ang.sin())
                })
                .collect(),
        ),
        (
            "reversed_endpoints_and_negative_coords",
            vec![
                (0, 1, 100.0, 100.0, -100.0, -100.0),
                (2, 3, 100.0, -100.0, -100.0, 100.0),
                (4, 5, 0.0, 200.0, 0.0, -200.0),
                (6, 7, -200.0, 0.0, 200.0, 0.0),
            ],
        ),
    ];

    for (name, segs) in degenerate_cases {
        let expected = count_segment_crossings_naive(&segs);
        let actual = count_segment_crossings(&segs);
        assert_eq!(actual, expected, "mismatch on degenerate case {name}");
    }
}

#[test]
fn incremental_2opt_reduces_crossings_on_40_satellite_hub_above_old_cap_of_28() {
    // Hub 0 connected to 40 satellites (1..=40), plus a ring of chords (s -> s+1)
    // placed in a scrambled order around the hub so initial crossings are high.
    let num_sats = 40_usize;
    let k = num_sats + 1;
    let radii = vec![80.0_f64; k];
    let mut cx = vec![0.0_f64; k];
    let mut cy = vec![0.0_f64; k];

    // Place satellites around a circle in a tangled permutation (stride 7 mod 40, gcd(7,40)=1).
    let ring_r = 1200.0_f64;
    for s in 0..num_sats {
        let slot = (s * 7) % num_sats;
        #[allow(clippy::cast_precision_loss)]
        let ang = (slot as f64) * std::f64::consts::TAU / (num_sats as f64);
        cx[s + 1] = ring_r * ang.cos();
        cy[s + 1] = ring_r * ang.sin();
    }

    let mut macro_edges = Vec::new();
    for s in 1..=num_sats {
        macro_edges.push((0, s, 4.0));
        let next = if s == num_sats { 1 } else { s + 1 };
        let (a, b) = if s < next { (s, next) } else { (next, s) };
        macro_edges.push((a, b, 2.0));
    }

    let build_segs = |x: &[f64], y: &[f64]| -> Vec<(usize, usize, f64, f64, f64, f64)> {
        macro_edges
            .iter()
            .map(|&(a, b, _)| (a, b, x[a], y[a], x[b], y[b]))
            .collect()
    };

    let before = count_segment_crossings(&build_segs(&cx, &cy));
    assert!(
        before > 50,
        "expected heavily tangled initial 40-sat hub (> 50 crossings), got {before}"
    );

    optimize_macro_crossings_2opt(&radii, &macro_edges, &mut cx, &mut cy);

    let after = count_segment_crossings(&build_segs(&cx, &cy));
    assert!(
        after < before,
        "incremental 2-opt must optimize hubs with > 28 satellites (40 sats): before={before}, after={after}"
    );
}

#[test]
fn dense_80_spoke_star_hub_packs_without_overlapping_nodes() {
    let mut nodes = Vec::with_capacity(81);
    let mut edges = Vec::with_capacity(80);
    nodes.push(make_node("core-hub-01", 2, 0.0, 0.0));
    for i in 1..=80_usize {
        let leaf_id = format!("access-sw-{i:03}");
        nodes.push(make_node(&leaf_id, 4, 0.0, 0.0));
        edges.push(make_edge(&format!("e-{i}"), "core-hub-01", &leaf_id, "10G"));
    }

    let clusters = assign_compound_layout(
        LayoutMode::OrganicClustered,
        GroupBy::ArchitecturalLayer,
        &mut nodes,
        &edges,
        &[],
    );
    assert!(!clusters.is_empty());

    // Check pairwise elliptical separation: no two nodes may pile up on the perimeter.
    // Standard node separation is 152 x 94; allow 85% tolerance for organic packing.
    let mut severe_overlaps = 0_usize;
    for i in 0..nodes.len() {
        assert!(nodes[i].x.is_finite() && nodes[i].y.is_finite());
        for j in (i + 1)..nodes.len() {
            let dx = (nodes[j].x - nodes[i].x) / 130.0;
            let dy = (nodes[j].y - nodes[i].y) / 80.0;
            if dx.hypot(dy) < 1.0 {
                severe_overlaps += 1;
            }
        }
    }
    assert_eq!(
        severe_overlaps, 0,
        "80-spoke star hub must pack without perimeter pileups/overlaps"
    );
}

fn parse_attr_f64(line: &str, attr: &str) -> Option<f64> {
    let needle = format!("{attr}=\"");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    rest[..end].parse::<f64>().ok()
}

fn boxes_overlap(a: BBox, b: BBox) -> bool {
    a.0 < b.2 && a.2 > b.0 && a.1 < b.3 && a.3 > b.1
}

#[test]
fn spatial_grid_svg_router_clears_all_obstacles_on_300_node_grid() {
    // Build a 300-node multi-row grid (10 rows x 30 cols) with cross-row and same-row edges.
    let rows = 10_usize;
    let cols = 30_usize;
    let mut nodes = Vec::with_capacity(rows * cols);
    for r in 0..rows {
        for c in 0..cols {
            let id = format!("dev-r{r:02}-c{c:02}");
            #[allow(clippy::cast_precision_loss)]
            let x = 160.0 + (c as f64) * 280.0;
            #[allow(clippy::cast_precision_loss)]
            let y = 140.0 + (r as f64) * 200.0;
            #[allow(clippy::cast_possible_truncation)]
            nodes.push(make_node(&id, (r as u8 % 4) + 1, x, y));
        }
    }

    let mut edges = Vec::new();
    let mut e_idx = 0_usize;
    // Vertical cross-row edges skipping a row (forces obstacle avoidance) + same-row hops.
    for r in 0..(rows - 2) {
        for c in (0..cols).step_by(3) {
            let src = format!("dev-r{r:02}-c{c:02}");
            let dst = format!("dev-r{:02}-c{c:02}", r + 2);
            edges.push(make_edge(
                &format!("v-{e_idx}"),
                &src,
                &dst,
                &format!("BGP {e_idx}"),
            ));
            e_idx += 1;
        }
    }
    for r in 0..rows {
        for c in (0..(cols - 2)).step_by(4) {
            let src = format!("dev-r{r:02}-c{c:02}");
            let dst = format!("dev-r{r:02}-c{:02}", c + 2);
            edges.push(make_edge(
                &format!("h-{e_idx}"),
                &src,
                &dst,
                &format!("OSPF {e_idx}"),
            ));
            e_idx += 1;
        }
    }

    let routes = compute_edge_routes(&nodes, &edges);
    assert_eq!(routes.len(), edges.len());

    // Every routed segment must clear every non-incident node bounding box.
    for route in &routes {
        for seg in route.points.windows(2) {
            for node in &nodes {
                if node.id == route.source || node.id == route.target {
                    continue;
                }
                let (hw, hh) = match node.kind {
                    NodeKind::SharedSegment => (SEGMENT_HALF_W, SEGMENT_HALF_H),
                    _ => (NODE_HALF_W, NODE_HALF_H),
                };
                assert!(
                    !segment_intersects_box(
                        seg[0],
                        seg[1],
                        node.x - hw,
                        node.y - hh,
                        node.x + hw,
                        node.y + hh,
                    ),
                    "edge {} ({} -> {}) intersected non-incident node {}",
                    route.id,
                    route.source,
                    route.target,
                    node.id
                );
            }
        }
    }
}

#[test]
fn svg_edge_pills_never_collide_with_node_cards() {
    // Compact graph where direct edge midpoints sit over/near intermediate node cards,
    // verifying zero edge pills collide with any node card AABB in the rendered SVG.
    let pill_nodes = vec![
        make_node("top-a", 1, 200.0, 120.0),
        make_node("mid-b", 2, 340.0, 220.0),
        make_node("bot-c", 3, 480.0, 320.0),
        make_node("right-d", 2, 580.0, 120.0),
    ];
    let pill_edges = vec![
        make_edge("e1", "top-a", "bot-c", "OSPF 10.0.0.0/30"),
        make_edge("e2", "top-a", "mid-b", "BGP AS65001"),
        make_edge("e3", "mid-b", "bot-c", "L3 10.1.0.0/30"),
        make_edge("e4", "top-a", "right-d", "MLAG Peer"),
    ];
    let graph = VisualGraph {
        lens: Lens::L3Routing,
        group_by: GroupBy::ArchitecturalLayer,
        layout_mode: LayoutMode::Hierarchical,
        folded: false,
        auto_folded: false,
        include_mgmt: false,
        coi_roots: Vec::new(),
        stats: VisualGraphStats::default(),
        groups: Vec::new(),
        clusters: Vec::new(),
        string_table: Vec::new(),
        nodes: pill_nodes.clone(),
        edges: pill_edges,
    };
    let svg = graph.to_svg();

    let node_boxes: Vec<(&str, BBox)> = pill_nodes
        .iter()
        .map(|n| {
            (
                n.id.as_str(),
                (
                    n.x - NODE_HALF_W,
                    n.y - NODE_HALF_H,
                    n.x + NODE_HALF_W,
                    n.y + NODE_HALF_H,
                ),
            )
        })
        .collect();

    let mut pill_count = 0_usize;
    for line in svg.lines() {
        if line.contains("class=\"viz-edge-pill\"") {
            let x = parse_attr_f64(line, "x").expect("pill x");
            let y = parse_attr_f64(line, "y").expect("pill y");
            let w = parse_attr_f64(line, "width").expect("pill width");
            let h = parse_attr_f64(line, "height").expect("pill height");
            let pill_box = (x, y, x + w, y + h);
            pill_count += 1;
            for &(nid, nbox) in &node_boxes {
                assert!(
                    !boxes_overlap(pill_box, nbox),
                    "edge pill {pill_box:?} collided with node card {nid} ({nbox:?}) in SVG line: {line}"
                );
            }
        }
    }
    assert_eq!(pill_count, 4, "expected 4 rendered edge pills");
}
