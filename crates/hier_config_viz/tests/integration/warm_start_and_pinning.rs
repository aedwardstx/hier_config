//! Integration tests for Plan #6 Phases 6–7 (`hier_config_viz`):
//! - Deterministic warm-start `layout_anchors` mental-map preservation across lens switches
//! - `pinned_nodes` exact `(x, y)` lock with zero node overlaps
//! - Two-stage `LensGraphCore` + `project_from_lens_core` equivalence
//! - `VisualGraph::into_compact` metadata stripping (> 120 nodes) & `string_table` interning

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use hier_config_core::Platform;
use hier_config_questions::Network;
use hier_config_topology::{Layer1Edge, Layer1Topology, NodeInterface};
use hier_config_viz::builder::{build_lens_graph_core, project_from_lens_core};
use hier_config_viz::{
    GraphOptions, GroupBy, LayoutMode, Lens, VisualGraph, VisualNode,
    build_visual_graph_from_cached,
};

fn build_multi_pod_network(pods: usize, leaves_per_pod: usize) -> Network {
    let mut configs: Vec<(String, (Platform, String))> = Vec::new();
    let mut l1 = Layer1Topology::new();

    // Two core spines connected together.
    let mut core_cfgs = [
        String::from("hostname core-sp-01\n"),
        String::from("hostname core-sp-02\n"),
    ];
    core_cfgs[0].push_str("interface Ethernet1/1\n  ip address 10.0.0.1 255.255.255.252\n");
    core_cfgs[1].push_str("interface Ethernet1/1\n  ip address 10.0.0.2 255.255.255.252\n");
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("core-sp-01", "Ethernet1/1"),
        NodeInterface::new("core-sp-02", "Ethernet1/1"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("core-sp-02", "Ethernet1/1"),
        NodeInterface::new("core-sp-01", "Ethernet1/1"),
    ));

    for (core_port, pod) in (2_usize..).zip(1..=pods) {
        let dist = format!("pod{pod:02}-dist-01");
        let mut dist_cfg = format!(
            "hostname {dist}\n\
             vlan 10\n\
             interface Ethernet1/1\n\
               ip address 10.{pod}.0.2 255.255.255.252\n\
             interface Ethernet1/2\n\
               ip address 10.{pod}.1.2 255.255.255.252\n"
        );
        let _ = write!(
            core_cfgs[0],
            "interface Ethernet1/{core_port}\n  ip address 10.{pod}.0.1 255.255.255.252\n"
        );
        let _ = write!(
            core_cfgs[1],
            "interface Ethernet1/{core_port}\n  ip address 10.{pod}.1.1 255.255.255.252\n"
        );
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("core-sp-01", format!("Ethernet1/{core_port}")),
            NodeInterface::new(&dist, "Ethernet1/1"),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new(&dist, "Ethernet1/1"),
            NodeInterface::new("core-sp-01", format!("Ethernet1/{core_port}")),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("core-sp-02", format!("Ethernet1/{core_port}")),
            NodeInterface::new(&dist, "Ethernet1/2"),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new(&dist, "Ethernet1/2"),
            NodeInterface::new("core-sp-02", format!("Ethernet1/{core_port}")),
        ));
        for leaf in 1..=leaves_per_pod {
            let leaf_name = format!("pod{pod:02}-sw-{leaf:02}");
            let dist_if = format!("Ethernet1/{}", 10 + leaf);
            let _ = write!(
                dist_cfg,
                "interface {dist_if}\n  switchport mode trunk\n  switchport trunk allowed vlan 10\n"
            );
            let leaf_cfg = format!(
                "hostname {leaf_name}\n\
                 vlan 10\n\
                 interface Ethernet1/1\n\
                   switchport mode trunk\n\
                   switchport trunk allowed vlan 10\n\
                 interface Vlan10\n\
                   ip address 10.{pod}.10.{leaf} 255.255.255.0\n"
            );
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(&dist, &dist_if),
                NodeInterface::new(&leaf_name, "Ethernet1/1"),
            ));
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(&leaf_name, "Ethernet1/1"),
                NodeInterface::new(&dist, &dist_if),
            ));
            configs.push((leaf_name, (Platform::CiscoIos, leaf_cfg)));
        }
        configs.push((dist, (Platform::CiscoIos, dist_cfg)));
    }

    configs.push((
        "core-sp-01".to_string(),
        (Platform::CiscoIos, core_cfgs[0].clone()),
    ));
    configs.push((
        "core-sp-02".to_string(),
        (Platform::CiscoIos, core_cfgs[1].clone()),
    ));
    Network::from_typed_configs(configs).with_layer1(l1)
}

#[allow(clippy::cast_possible_truncation)]
const fn to_anchor(x: f64, y: f64) -> (i32, i32) {
    (x.round() as i32, y.round() as i32)
}

#[test]
fn warm_start_layout_anchors_preserve_cluster_centroids_across_lens_switch() {
    let net = build_multi_pod_network(5, 6);
    let snap = net.preload().expect("preload network");
    let topo = snap.synthesize();

    let base_opts = GraphOptions {
        lens: Lens::L3Routing,
        group_by: GroupBy::SitePod,
        layout_mode: Some(LayoutMode::OrganicClustered),
        expand_all: true,
        ..GraphOptions::default()
    };
    let l3_graph = build_visual_graph_from_cached(&snap, &topo, None, &base_opts);
    assert!(!l3_graph.clusters.is_empty(), "expected organic clusters");

    let anchors: BTreeMap<String, (i32, i32)> = l3_graph
        .nodes
        .iter()
        .map(|n| (n.id.clone(), to_anchor(n.x, n.y)))
        .collect();

    let l2_opts = GraphOptions {
        lens: Lens::L2Stp,
        group_by: GroupBy::SitePod,
        layout_mode: Some(LayoutMode::OrganicClustered),
        expand_all: true,
        layout_anchors: anchors,
        ..GraphOptions::default()
    };
    let l2_graph = build_visual_graph_from_cached(&snap, &topo, None, &l2_opts);

    let l3_centroids: BTreeMap<&str, (f64, f64)> = l3_graph
        .clusters
        .iter()
        .map(|c| (c.label.as_str(), (c.cx, c.cy)))
        .collect();

    let mut compared = 0_usize;
    for c in &l2_graph.clusters {
        if let Some(&(bx, by)) = l3_centroids.get(c.label.as_str()) {
            let disp = (c.cx - bx).hypot(c.cy - by);
            assert!(
                disp < 80.0,
                "warm-started cluster '{}' displaced by {disp:.1}px (>= 80px)",
                c.label
            );
            compared += 1;
        }
    }
    assert!(
        compared >= 3,
        "expected at least 3 matched clusters, got {compared}"
    );
}

#[test]
fn pinned_nodes_stay_at_exact_coordinates_with_zero_node_overlaps() {
    let net = build_multi_pod_network(3, 4);
    let snap = net.preload().expect("preload network");
    let topo = snap.synthesize();

    let base_opts = GraphOptions {
        lens: Lens::L1Interfaces,
        group_by: GroupBy::SitePod,
        layout_mode: Some(LayoutMode::OrganicClustered),
        expand_all: true,
        ..GraphOptions::default()
    };
    let base_graph = build_visual_graph_from_cached(&snap, &topo, None, &base_opts);

    let mut anchors: BTreeMap<String, (i32, i32)> = base_graph
        .nodes
        .iter()
        .map(|n| (n.id.clone(), to_anchor(n.x, n.y)))
        .collect();

    // Pin two nodes at explicit coordinates.
    let pin_a = "core-sp-01".to_string();
    let pin_b = "pod01-dist-01".to_string();
    anchors.insert(pin_a.clone(), (500, 400));
    anchors.insert(pin_b.clone(), (900, 400));

    let pinned: BTreeSet<String> = [pin_a.clone(), pin_b.clone()].into_iter().collect();

    let pinned_opts = GraphOptions {
        lens: Lens::L1Interfaces,
        group_by: GroupBy::SitePod,
        layout_mode: Some(LayoutMode::OrganicClustered),
        expand_all: true,
        layout_anchors: anchors,
        pinned_nodes: pinned,
        ..GraphOptions::default()
    };
    let graph = build_visual_graph_from_cached(&snap, &topo, None, &pinned_opts);

    let node_a = graph.nodes.iter().find(|n| n.id == pin_a).expect("pin_a");
    let node_b = graph.nodes.iter().find(|n| n.id == pin_b).expect("pin_b");
    assert!((node_a.x - 500.0).abs() < 1e-6 && (node_a.y - 400.0).abs() < 1e-6);
    assert!((node_b.x - 900.0).abs() < 1e-6 && (node_b.y - 400.0).abs() < 1e-6);

    // Ensure no unpinned node overlaps a pinned node.
    for other in &graph.nodes {
        if other.id == pin_a || other.id == pin_b {
            continue;
        }
        for pin in [node_a, node_b] {
            let dx = other.x - pin.x;
            let dy = other.y - pin.y;
            let dist = dx.hypot(dy);
            assert!(
                dist >= 50.0,
                "unpinned node '{}' overlapped pinned '{}' (dist={dist:.1})",
                other.id,
                pin.id
            );
        }
    }
}

#[test]
fn lens_graph_core_two_stage_projection_matches_full_build() {
    let net = build_multi_pod_network(3, 4);
    let snap = net.preload().expect("preload network");
    let topo = snap.synthesize();

    let opts_tier = GraphOptions {
        lens: Lens::L3Routing,
        group_by: GroupBy::ArchitecturalLayer,
        layout_mode: Some(LayoutMode::Hierarchical),
        expand_all: true,
        ..GraphOptions::default()
    };
    let core = build_lens_graph_core(&snap, &topo, None, &opts_tier);

    for (group_by, layout_mode) in [
        (GroupBy::ArchitecturalLayer, Some(LayoutMode::Hierarchical)),
        (GroupBy::SitePod, Some(LayoutMode::OrganicClustered)),
        (GroupBy::BgpAsn, Some(LayoutMode::RadialHubSpoke)),
    ] {
        let opts = GraphOptions {
            group_by,
            layout_mode,
            ..opts_tier.clone()
        };
        let via_core = project_from_lens_core(&core, Some(&snap), Some(&topo), &opts);
        let via_full = build_visual_graph_from_cached(&snap, &topo, None, &opts);
        assert_eq!(
            via_core, via_full,
            "two-stage projection diverged for {group_by:?}/{layout_mode:?}"
        );
    }
}

#[test]
fn into_compact_strips_drawer_metadata_above_120_nodes_and_populates_string_table() {
    let mut nodes: Vec<VisualNode> = Vec::with_capacity(130);
    for i in 0..130 {
        let mut metadata = BTreeMap::new();
        metadata.insert("iface_summary".to_string(), "Eth1/1, Eth1/2".to_string());
        metadata.insert("ips".to_string(), format!("10.0.0.{i}"));
        metadata.insert("site".to_string(), "campus-a".to_string());
        nodes.push(VisualNode {
            id: format!("sw-{i:03}"),
            label: format!("sw-{i:03}"),
            kind: hier_config_viz::NodeKind::Device,
            role: "switch".to_string(),
            platform: Some("CISCO_IOS".to_string()),
            tier: 4,
            group_rank: 4,
            tier_label: "Access".to_string(),
            tier_reason: "Access switch".to_string(),
            site_pod: Some("campus-a".to_string()),
            epistemic_verdict: "proven".to_string(),
            unknown_count: 0,
            is_snowflake: false,
            snowflake_diffs: Vec::new(),
            folded_count: 1,
            folded_members: Vec::new(),
            x: f64::from(i) * 20.0,
            y: 100.0,
            cluster_id: None,
            metadata,
        });
    }

    let graph = VisualGraph {
        lens: Lens::L3Routing,
        group_by: GroupBy::ArchitecturalLayer,
        layout_mode: LayoutMode::OrganicClustered,
        include_mgmt: false,
        folded: false,
        auto_folded: false,
        coi_roots: Vec::new(),
        nodes,
        edges: Vec::new(),
        groups: Vec::new(),
        clusters: Vec::new(),
        string_table: Vec::new(),
        stats: hier_config_viz::VisualGraphStats::default(),
    };

    let compact = graph.into_compact();
    assert!(
        !compact.string_table.is_empty(),
        "compact graph should populate string_table"
    );
    assert!(compact.string_table.contains(&"CISCO_IOS".to_string()));
    assert!(compact.string_table.contains(&"switch".to_string()));
    assert!(compact.string_table.contains(&"Access".to_string()));
    for n in &compact.nodes {
        assert!(!n.metadata.contains_key("iface_summary"));
        assert!(!n.metadata.contains_key("ips"));
        assert_eq!(n.metadata.get("site").map(String::as_str), Some("campus-a"));
    }
}
