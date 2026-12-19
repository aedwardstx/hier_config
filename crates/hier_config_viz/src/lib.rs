//! Pure-Rust, zero-web-dependency `VisualGraph` scene IR, 6 semantic lenses,
//! symmetry folding (`×N` + snowflake pop-out), Cone-of-Influence extraction,
//! and Mermaid/DOT/SVG exporters.

#![forbid(unsafe_code)]

pub mod builder;
pub mod export;
pub mod model;

pub use builder::{build_visual_graph, build_visual_graph_from_snapshot};
pub use model::{
    EdgeStatus, GraphOptions, Lens, NodeKind, VisualEdge, VisualGraph, VisualGraphStats,
    VisualGroup, VisualNode, VizError,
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
}
