//! Pure-Rust, zero-web-dependency `VisualGraph` scene IR, 7 semantic lenses,
//! symmetry folding (`×N` + snowflake pop-out), Cone-of-Influence extraction,
//! and Mermaid/DOT/SVG exporters.

#![forbid(unsafe_code)]

pub mod builder;
pub mod compliance_overlay;
pub mod export;
pub mod flow_overlay;
pub mod force_layout;
pub mod model;

pub use builder::{
    build_base_device_nodes, build_lazy_overview_graph, build_visual_graph,
    build_visual_graph_from_cached, build_visual_graph_from_snapshot,
    build_visual_graph_from_topology, extract_cohort_key, regex_matches_device,
};
pub use compliance_overlay::{
    ComplianceLeakPath, ComplianceNodeView, ComplianceOverlay, apply_compliance_overlay,
};
pub use flow_overlay::{
    FlowBadgeKind, FlowBranchInput, FlowDirection, FlowDropView, FlowHopInput, FlowInlineBadge,
    FlowOverlayInput, FlowOverlayModel, FlowSegmentDisposition, FlowSegmentView,
    TRANSIT_EXPAND_PREFIX, build_flow_overlay_model, build_isolate_path_regex,
    isolate_transit_cone_options, unfold_transit_cone_options,
};
pub use model::{
    BundledLinkSummary, CANVAS_RENDER_NODE_THRESHOLD, EdgeStatus, GraphOptions, GroupBy,
    LARGE_FLEET_FOLD_THRESHOLD, LARGE_GRAPH_FAST_LAYOUT_THRESHOLD, LayoutMode, LazyDeviceSummary,
    Lens, MAX_AUTO_FOLD_EDGES, MAX_AUTO_FOLD_NODES, NodeKind, ORGANIC_LAYOUT_AUTO_THRESHOLD,
    VisualCluster, VisualEdge, VisualGraph, VisualGraphStats, VisualGroup, VisualNode, VizError,
};

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_core::Platform;
    use hier_config_questions::Network;
    use hier_config_topology::{Layer1Edge, Layer1Topology, NodeInterface};

    fn sample_multi_site_network() -> Network {
        let site_template = |name: &str, octet: u8, extra_acl: bool| -> String {
            let mut cfg = format!(
                "hostname {name}\n\
                 interface GigabitEthernet0/0\n\
                   ip address 10.{octet}.0.1 255.255.255.252\n\
                 interface Loopback0\n\
                   ip address 10.255.{octet}.1 255.255.255.255\n\
                 router bgp 6500{octet}\n\
                   bgp router-id 10.255.{octet}.1\n\
                   neighbor 10.{octet}.0.2 remote-as 65000\n"
            );
            if extra_acl {
                cfg.push_str(
                    "ip access-list extended SNOWFLAKE_ONLY\n\
                       permit tcp any any eq 443\n",
                );
            }
            cfg
        };

        let core = "hostname core-rtr1\n\
            interface GigabitEthernet0/1\n\
              ip address 10.1.0.2 255.255.255.252\n\
            interface GigabitEthernet0/2\n\
              ip address 10.2.0.2 255.255.255.252\n\
            interface GigabitEthernet0/3\n\
              ip address 10.3.0.2 255.255.255.252\n\
            router bgp 65000\n\
              bgp router-id 10.255.0.1\n\
              neighbor 10.1.0.1 remote-as 65001\n\
              neighbor 10.2.0.1 remote-as 65002\n\
              neighbor 10.3.0.1 remote-as 65003\n";

        let mut l1 = Layer1Topology::new();
        for (site, idx) in [("sitea-rtr1", 1), ("siteb-rtr1", 2), ("sitec-rtr1", 3)] {
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new(site, "GigabitEthernet0/0"),
                NodeInterface::new("core-rtr1", format!("GigabitEthernet0/{idx}")),
            ));
            l1.add_edge(Layer1Edge::new(
                NodeInterface::new("core-rtr1", format!("GigabitEthernet0/{idx}")),
                NodeInterface::new(site, "GigabitEthernet0/0"),
            ));
        }

        Network::from_typed_configs([
            ("core-rtr1", (Platform::CiscoIos, core.to_string())),
            (
                "sitea-rtr1",
                (Platform::CiscoIos, site_template("sitea-rtr1", 1, false)),
            ),
            (
                "siteb-rtr1",
                (Platform::CiscoIos, site_template("siteb-rtr1", 2, false)),
            ),
            (
                "sitec-rtr1",
                (Platform::CiscoIos, site_template("sitec-rtr1", 3, true)),
            ),
        ])
        .with_layer1(l1)
    }

    #[test]
    fn all_six_lenses_produce_deterministic_graphs_and_exports() {
        let net = sample_multi_site_network();
        for lens in Lens::ALL {
            let opts = GraphOptions {
                lens,
                ..GraphOptions::default()
            };
            let g1 = build_visual_graph(&net, &opts).expect("build graph 1");
            let g2 = build_visual_graph(&net, &opts).expect("build graph 2");
            assert_eq!(g1, g2, "lens {lens} must be deterministic");
            assert_eq!(g1.stats.total_devices, 4);
            assert_eq!(g1.nodes.len(), 4);

            let mermaid = g1.to_mermaid();
            assert!(mermaid.starts_with("graph LR"));
            assert!(mermaid.contains("core_rtr1"));

            let dot = g1.to_dot();
            assert!(dot.starts_with("digraph hier_config {"));

            let svg = g1.to_svg();
            assert!(svg.starts_with("<svg "));
            assert!(svg.contains("</svg>"));
        }
    }

    #[test]
    fn symmetry_folding_compresses_isomorphic_sites_and_pops_out_snowflakes() {
        let net = sample_multi_site_network();
        let opts = GraphOptions {
            lens: Lens::L3Routing,
            fold_symmetry: true,
            ..GraphOptions::default()
        };
        let graph = build_visual_graph(&net, &opts).expect("folded graph");
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| n.kind == NodeKind::FoldedCohort && n.folded_count >= 2),
            "expected at least one folded ×N cohort node: {:?}",
            graph.nodes
        );
        assert!(
            graph.stats.folded_cohorts >= 1,
            "expected folded_cohorts >= 1"
        );
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| n.id == "sitec-rtr1" && n.is_snowflake),
            "expected sitec-rtr1 to pop out as a snowflake: {:?}",
            graph.nodes
        );
    }

    #[test]
    fn coi_pruning_extracts_local_neighborhood() {
        let net = sample_multi_site_network();
        let opts = GraphOptions {
            lens: Lens::L1Interfaces,
            coi_nodes: vec!["sitea-rtr1".to_string()],
            coi_hops: 1,
            ..GraphOptions::default()
        };
        let graph = build_visual_graph(&net, &opts).expect("coi graph");
        let ids: Vec<&str> = graph.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["core-rtr1", "sitea-rtr1"]);
        assert_eq!(graph.edges.len(), 1);
    }

    #[test]
    fn lens_from_str_parses_all_variants_and_rejects_unknown() {
        for lens in Lens::ALL {
            assert_eq!(lens.as_str().parse::<Lens>().expect("parse lens"), lens);
        }
        assert!("bogus_lens".parse::<Lens>().is_err());
    }

    #[test]
    fn tiered_layout_places_core_above_sites_and_bundles_parallel_edges() {
        let net = sample_multi_site_network();
        let opts = GraphOptions {
            lens: Lens::L1Interfaces,
            ..GraphOptions::default()
        };
        let graph = build_visual_graph(&net, &opts).expect("l3 graph");
        let core = graph
            .nodes
            .iter()
            .find(|n| n.id == "core-rtr1")
            .expect("core node");
        let sitea = graph
            .nodes
            .iter()
            .find(|n| n.id == "sitea-rtr1")
            .expect("sitea node");

        assert_eq!(core.tier, 2, "core-rtr1 should be in Spine/Core tier");
        assert_eq!(sitea.tier, 3, "sitea-rtr1 should be in Leaf/Dist tier");
        assert!(
            core.y < sitea.y,
            "core tier (y={}) must be placed above site tier (y={})",
            core.y,
            sitea.y
        );
        assert!(
            core.metadata.contains_key("protocols"),
            "device metadata should include protocol tags"
        );
        assert!(
            core.metadata.contains_key("interfaces"),
            "device metadata should include interface count"
        );

        let svg = graph.to_svg();
        assert!(svg.contains("class=\"viz-tier-lane\""));
        assert!(svg.contains("class=\"viz-edge-path\""));
        assert!(svg.contains("data-node-id=\"core-rtr1\""));
        assert!(svg.contains("SPINE / CORE"));
    }

    #[test]
    fn device_and_edge_metadata_extract_ips_and_protocols() {
        let r1 = "hostname core-r1\ninterface GigabitEthernet0/0\n  ip address 10.0.0.1 255.255.255.252\nrouter bgp 65001\n  bgp router-id 10.255.0.1\n  neighbor 10.0.0.2 remote-as 65002\n";
        let r2 = "hostname leaf-r2\ninterface GigabitEthernet0/0\n  ip address 10.0.0.2 255.255.255.252\nrouter bgp 65002\n  bgp router-id 10.255.0.2\n  neighbor 10.0.0.1 remote-as 65001\n";
        let net = Network::from_typed_configs([
            ("core-r1", (Platform::CiscoIos, r1.to_string())),
            ("leaf-r2", (Platform::CiscoIos, r2.to_string())),
        ]);
        let graph = build_visual_graph(&net, &GraphOptions::default()).expect("l3 graph");
        let n1 = graph
            .nodes
            .iter()
            .find(|n| n.id == "core-r1")
            .expect("core-r1");
        assert!(
            n1.metadata
                .get("ips")
                .is_some_and(|s| s.contains("10.0.0.1/30")),
            "expected primary IP in metadata: {:?}",
            n1.metadata
        );
        assert_eq!(n1.metadata.get("bgp_as").map(String::as_str), Some("65001"));
        assert!(
            graph.edges.len() >= 2,
            "expected parallel L3 + BGP edges between core-r1 and leaf-r2"
        );
        let svg = graph.to_svg();
        assert!(svg.contains("viz-edge-pill"));
    }

    #[test]
    fn empty_graph_svg_renders_clean_empty_state() {
        let empty = VisualGraph {
            lens: Lens::L3Routing,
            group_by: GroupBy::ArchitecturalLayer,
            layout_mode: LayoutMode::Hierarchical,
            include_mgmt: false,
            folded: false,
            auto_folded: false,
            coi_roots: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            groups: Vec::new(),
            clusters: Vec::new(),
            string_table: Vec::new(),
            stats: VisualGraphStats::default(),
        };
        let svg = empty.to_svg();
        assert!(svg.starts_with("<svg "));
        assert!(svg.contains("No visible nodes in this projection"));
        assert!(svg.contains("</svg>"));
    }

    #[test]
    fn lazy_overview_graph_auto_folds_4600_devices_into_bounded_cohorts_fast() {
        let mut summaries = Vec::with_capacity(4600);
        for i in 0..4600_usize {
            let site = format!("site{:03}", i % 150);
            let role = match i % 4 {
                0 => "router",
                1 => "switch",
                2 => "firewall",
                _ => "load_balancer",
            };
            summaries.push(LazyDeviceSummary {
                id: format!("{site}-{role}-{i:04}"),
                platform: Some("CiscoIos".to_string()),
                site,
                role: role.to_string(),
            });
        }
        let started = std::time::Instant::now();
        let graph = build_lazy_overview_graph(&summaries, &GraphOptions::default());
        let elapsed = started.elapsed();

        assert!(graph.auto_folded);
        assert!(graph.folded);
        assert_eq!(graph.stats.total_devices, 4600);
        assert!(
            graph.nodes.len() <= MAX_AUTO_FOLD_NODES,
            "visible cohort nodes {} exceeded cap {}",
            graph.nodes.len(),
            MAX_AUTO_FOLD_NODES
        );
        assert!(graph.edges.len() <= MAX_AUTO_FOLD_EDGES);
        let svg = graph.to_svg();
        assert!(svg.starts_with("<svg "));
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "4600-device lazy overview took too long: {elapsed:?}"
        );
    }

    #[test]
    fn down_and_degraded_relationships_float_to_top_of_edges_and_svg_z_order() {
        let r1 = concat!(
            "hostname core-r1\n",
            "interface GigabitEthernet0/0\n",
            "  ip address 10.0.0.1 255.255.255.252\n",
            "  mtu 9000\n",
            "interface GigabitEthernet0/1\n",
            "  ip address 10.0.1.1 255.255.255.252\n",
            "router bgp 65001\n",
            "  bgp router-id 10.255.0.1\n",
            "  neighbor 10.0.0.2 remote-as 65099\n",
            "  neighbor 10.0.1.2 remote-as 65003\n",
        );
        let r2 = concat!(
            "hostname leaf-r2\n",
            "interface GigabitEthernet0/0\n",
            "  ip address 10.0.0.2 255.255.255.252\n",
            "  mtu 1500\n",
            "router bgp 65002\n",
            "  bgp router-id 10.255.0.2\n",
            "  neighbor 10.0.0.1 remote-as 65001\n",
        );
        let r3 = concat!(
            "hostname leaf-r3\n",
            "interface GigabitEthernet0/1\n",
            "  ip address 10.0.1.2 255.255.255.252\n",
            "router bgp 65003\n",
            "  bgp router-id 10.255.0.3\n",
            "  neighbor 10.0.1.1 remote-as 65001\n",
        );

        let net = Network::from_typed_configs([
            ("core-r1", (Platform::CiscoIos, r1.to_string())),
            ("leaf-r2", (Platform::CiscoIos, r2.to_string())),
            ("leaf-r3", (Platform::CiscoIos, r3.to_string())),
        ]);
        let graph = build_visual_graph(&net, &GraphOptions::default()).expect("l3 graph");

        // Problem/degraded edges must sort FIRST in graph.edges
        assert!(
            graph.edges.first().is_some_and(|e| e.status.is_problem()),
            "expected problem edge floated to index 0; got: {:?}",
            graph
                .edges
                .iter()
                .map(|e| (&e.id, e.status))
                .collect::<Vec<_>>()
        );
        assert!(
            graph
                .edges
                .first()
                .is_some_and(|e| e.metadata.contains_key("problem_reason")),
            "problem edge must carry problem_reason metadata"
        );

        // In SVG, hover overlay must sit AFTER nodes layer, and problem edges paint AFTER healthy edges
        let svg = graph.to_svg();
        let nodes_pos = svg.find("id=\"viz-nodes-layer\"").expect("nodes layer");
        let overlay_pos = svg.find("id=\"viz-hover-overlay\"").expect("hover overlay");
        assert!(
            overlay_pos > nodes_pos,
            "hover overlay must render above nodes layer"
        );
        let healthy_pos = svg.find("data-problem=\"false\"").expect("healthy edge");
        let problem_pos = svg.find("data-problem=\"true\"").expect("problem edge");
        assert!(
            problem_pos > healthy_pos,
            "problem edges must paint after healthy edges so they float to top of canvas z-order"
        );
        assert!(svg.contains("viz-detail-only"));
        assert!(svg.contains("viz-epi-pill"));
    }

    #[test]
    fn epistemic_trust_lens_distinguishes_explicit_links_and_modeled_pct() {
        let net = sample_multi_site_network();
        let opts = GraphOptions {
            lens: Lens::EpistemicTrust,
            ..GraphOptions::default()
        };
        let graph = build_visual_graph(&net, &opts).expect("epistemic graph");
        for node in &graph.nodes {
            assert!(
                node.metadata.contains_key("modeled_pct"),
                "node {} should expose modeled_pct",
                node.id
            );
        }
        let svg = graph.to_svg();
        assert!(svg.contains("data-lens=\"epistemic_trust\""));
        assert!(svg.contains("data-origin=\"explicit_l1\""));
        assert!(svg.contains("100%"));
    }

    #[test]
    fn compliance_lens_splits_enforcement_points_and_applies_overlay() {
        let net = sample_multi_site_network();
        let opts = GraphOptions {
            lens: Lens::Compliance,
            ..GraphOptions::default()
        };
        let mut graph = build_visual_graph(&net, &opts).expect("compliance graph");
        let group = |g: &VisualGraph, id: &str| {
            g.groups
                .iter()
                .find(|grp| grp.id == id)
                .map_or_else(Vec::new, |grp| grp.member_ids.clone())
        };
        assert_eq!(group(&graph, "segmentation:enforcing"), vec!["sitec-rtr1"]);
        assert_eq!(group(&graph, "segmentation:transit").len(), 3);

        let overlay = ComplianceOverlay {
            nodes: vec![
                ComplianceNodeView {
                    node: "sitea-rtr1".to_string(),
                    pci_tier: Some("cde".to_string()),
                    purdue_levels: vec!["L3".to_string()],
                    zones: vec!["cde".to_string()],
                    findings: 2,
                    max_severity: Some("critical".to_string()),
                },
                ComplianceNodeView {
                    node: "core-rtr1".to_string(),
                    pci_tier: Some("connected_to".to_string()),
                    ..ComplianceNodeView::default()
                },
            ],
            leak_paths: vec![ComplianceLeakPath {
                check: "zone_isolation".to_string(),
                severity: "critical".to_string(),
                path: vec![
                    "siteb-rtr1".to_string(),
                    "core-rtr1".to_string(),
                    "sitea-rtr1".to_string(),
                ],
                detail: String::new(),
            }],
        };
        apply_compliance_overlay(&mut graph, &overlay);
        assert!(graph.groups.iter().all(|g| g.kind != "segmentation"));
        assert_eq!(group(&graph, "pci:cde"), vec!["sitea-rtr1"]);
        assert_eq!(group(&graph, "pci:connected_to"), vec!["core-rtr1"]);
        let sitea = graph
            .nodes
            .iter()
            .find(|n| n.id == "sitea-rtr1")
            .expect("sitea");
        assert_eq!(
            sitea.metadata.get("pci_scope").map(String::as_str),
            Some("cde")
        );
        assert_eq!(
            sitea
                .metadata
                .get("segmentation_max_severity")
                .map(String::as_str),
            Some("critical")
        );
        let leaky: Vec<&VisualEdge> = graph
            .edges
            .iter()
            .filter(|e| e.metadata.contains_key("segmentation_leak"))
            .collect();
        assert_eq!(leaky.len(), 2, "both hops of the witness path are flagged");
        assert!(leaky.iter().all(|e| e.status == EdgeStatus::Degraded));
        apply_compliance_overlay(&mut graph, &overlay);
        assert!(
            graph
                .edges
                .iter()
                .filter_map(|e| e.metadata.get("segmentation_leak"))
                .all(|v| v == "zone_isolation"),
            "re-applying the overlay is idempotent"
        );
        assert!(graph.to_svg().contains("data-lens=\"compliance\""));
    }
}
