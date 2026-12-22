//! Unit and integration tests covering all 4 phases of the topology canvas
//! organization, de-cluttering, and layer transparency plan.

use std::fmt::Write as _;

use hier_config_core::Platform;
use hier_config_questions::Network;
use hier_config_viz::export::{
    NODE_HALF_H, NODE_HALF_W, compute_edge_routes, segment_intersects_box,
};
use hier_config_viz::{EdgeStatus, GraphOptions, GroupBy, Lens, NodeKind, build_visual_graph};

#[test]
fn mgmt_filter_excludes_mgmt_edges_and_pure_oob_by_default_and_restores_when_enabled() {
    let mgmt_sw = concat!(
        "hostname ar-l3-mgmt-01\n",
        "interface Management1\n",
        "  ip address 192.168.100.1 255.255.255.0\n",
    );
    let leaf1 = concat!(
        "hostname ar-prod-shrd-lf-01\n",
        "interface Management1\n",
        "  ip address 192.168.100.11 255.255.255.0\n",
        "interface Ethernet1\n",
        "  ip address 10.10.0.1 255.255.255.252\n",
        "router bgp 65100\n",
        "  bgp router-id 10.255.0.1\n",
        "  neighbor 10.10.0.2 remote-as 65101\n",
    );
    let leaf2 = concat!(
        "hostname ar-prod-shrd-lf-02\n",
        "interface Management1\n",
        "  ip address 192.168.100.12 255.255.255.0\n",
        "interface Ethernet1\n",
        "  ip address 10.10.0.2 255.255.255.252\n",
        "router bgp 65101\n",
        "  bgp router-id 10.255.0.2\n",
        "  neighbor 10.10.0.1 remote-as 65100\n",
    );

    let net = Network::from_typed_configs([
        ("ar-l3-mgmt-01", (Platform::CiscoIos, mgmt_sw.to_string())),
        (
            "ar-prod-shrd-lf-01",
            (Platform::CiscoIos, leaf1.to_string()),
        ),
        (
            "ar-prod-shrd-lf-02",
            (Platform::CiscoIos, leaf2.to_string()),
        ),
    ]);

    // Default: include_mgmt == false
    let g_default = build_visual_graph(&net, &GraphOptions::default()).expect("default graph");
    assert!(!g_default.include_mgmt);
    assert!(
        g_default.stats.hidden_mgmt_edges > 0,
        "expected hidden_mgmt_edges > 0, got {:?}",
        g_default.stats
    );
    assert!(
        !g_default.nodes.iter().any(|n| n.id == "ar-l3-mgmt-01"),
        "pure-OOB device ar-l3-mgmt-01 should be hidden when include_mgmt == false"
    );
    assert!(
        g_default
            .edges
            .iter()
            .all(|e| e.metadata.get("plane").map(String::as_str) != Some("mgmt")),
        "no mgmt-plane edges should remain when include_mgmt == false"
    );

    // Restored: include_mgmt == true
    let g_mgmt = build_visual_graph(
        &net,
        &GraphOptions {
            include_mgmt: true,
            ..GraphOptions::default()
        },
    )
    .expect("mgmt graph");
    assert!(g_mgmt.include_mgmt);
    assert_eq!(g_mgmt.stats.hidden_mgmt_edges, 0);
    let oob_node = g_mgmt
        .nodes
        .iter()
        .find(|n| n.id == "ar-l3-mgmt-01")
        .expect("ar-l3-mgmt-01 restored");
    assert_eq!(oob_node.tier, 6, "OOB device must land in Tier 6");
    assert!(
        g_mgmt
            .edges
            .iter()
            .any(|e| e.metadata.get("plane").map(String::as_str) == Some("mgmt")),
        "mgmt-plane edges should be restored when include_mgmt == true"
    );
}

#[test]
fn eighteen_parallel_svis_collapse_into_one_bundled_edge_preserving_worst_status() {
    let mut sw1 = String::from("hostname ar-prod-shrd-lf-01\n");
    let mut sw2 = String::from("hostname ar-prod-shrd-lf-02\n");
    for i in 1..=18_u16 {
        let vlan = 1000 + i;
        let _ = writeln!(
            sw1,
            "interface Vlan{vlan}\n  ip address 10.50.{i}.1 255.255.255.252"
        );
        let _ = writeln!(
            sw2,
            "interface Vlan{vlan}\n  ip address 10.50.{i}.2 255.255.255.252"
        );
        if i == 12 {
            // Make one SVI MTU-mismatched so the bundle must propagate Degraded!
            sw1.push_str("  mtu 9000\n");
            sw2.push_str("  mtu 1500\n");
        }
    }

    let net = Network::from_typed_configs([
        ("ar-prod-shrd-lf-01", (Platform::CiscoIos, sw1)),
        ("ar-prod-shrd-lf-02", (Platform::CiscoIos, sw2)),
    ]);

    let graph = build_visual_graph(&net, &GraphOptions::default()).expect("bundled graph");
    let l3_edges: Vec<_> = graph.edges.iter().filter(|e| e.protocol == "l3").collect();
    assert_eq!(
        l3_edges.len(),
        1,
        "18 parallel SVI links should bundle into 1 VisualEdge, got {}",
        l3_edges.len()
    );
    let bundle = l3_edges[0];
    assert_eq!(bundle.bundle_count, 18);
    assert_eq!(bundle.bundled_items.len(), 18);
    assert_eq!(
        bundle.status,
        EdgeStatus::Degraded,
        "worst member status (Degraded from MTU mismatch) must propagate to bundle"
    );
    assert!(
        bundle.label.contains("18×"),
        "bundle label should show multiplicity: {}",
        bundle.label
    );
}

#[test]
fn ten_switch_shared_vlan_subnet_produces_one_shared_segment_node_and_ten_spokes() {
    let mut configs = Vec::new();
    for i in 1..=10_u8 {
        let name = format!("ar-prod-shrd-lf-{i:02}");
        let cfg = format!(
            "hostname {name}\ninterface Vlan1000\n  ip address 10.20.0.{i} 255.255.255.0\n"
        );
        configs.push((name, (Platform::CiscoIos, cfg)));
    }
    let net = Network::from_typed_configs(configs);
    let graph = build_visual_graph(&net, &GraphOptions::default()).expect("shared segment graph");

    let seg_nodes: Vec<_> = graph
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::SharedSegment)
        .collect();
    assert_eq!(
        seg_nodes.len(),
        1,
        "expected exactly 1 SharedSegment node for 10-switch Vlan1000, got {} (nodes={}, edges={}, edge_sample={:?})",
        seg_nodes.len(),
        graph.nodes.len(),
        graph.edges.len(),
        graph.edges.first()
    );
    assert_eq!(
        graph.edges.len(),
        10,
        "expected 10 spoke edges instead of 45 pairwise clique chords, got {}",
        graph.edges.len()
    );
    assert!(
        seg_nodes[0].label.contains("10.20.0.0/24") && seg_nodes[0].label.contains("(10)"),
        "SharedSegment label should identify subnet and participant count: {}",
        seg_nodes[0].label
    );
    let svg = graph.to_svg();
    assert!(svg.contains("viz-node-segment"));
}

#[test]
fn zero_edge_segments_intersect_non_incident_node_bounding_boxes_on_multi_row_tiers() {
    // 2 core routers + 12 leaf routers (forcing multi-row sub-ranks in Tier 3)
    // with cross-tier and same-row non-adjacent edges.
    let mut configs = Vec::new();
    let mut core1 = String::from("hostname core-sp-01\n");
    let mut core2 = String::from("hostname core-sp-02\n");
    for i in 1..=12_u8 {
        let leaf_name = format!("ar-prod-shrd-lf-{i:02}");
        let mut leaf_cfg = format!(
            "hostname {leaf_name}\ninterface GigabitEthernet0/0\n  ip address 10.1.{i}.2 255.255.255.252\ninterface GigabitEthernet0/1\n  ip address 10.2.{i}.2 255.255.255.252\n"
        );
        let _ = writeln!(
            core1,
            "interface GigabitEthernet0/{i}\n  ip address 10.1.{i}.1 255.255.255.252"
        );
        let _ = writeln!(
            core2,
            "interface GigabitEthernet0/{i}\n  ip address 10.2.{i}.1 255.255.255.252"
        );
        // Add a non-adjacent same-tier link between lf-01 and lf-05
        if i == 1 {
            leaf_cfg
                .push_str("interface GigabitEthernet0/9\n  ip address 10.99.0.1 255.255.255.252\n");
        } else if i == 5 {
            leaf_cfg
                .push_str("interface GigabitEthernet0/9\n  ip address 10.99.0.2 255.255.255.252\n");
        }
        configs.push((leaf_name, (Platform::CiscoIos, leaf_cfg)));
    }
    configs.push(("core-sp-01".to_string(), (Platform::CiscoIos, core1)));
    configs.push(("core-sp-02".to_string(), (Platform::CiscoIos, core2)));

    let net = Network::from_typed_configs(configs);
    let graph = build_visual_graph(
        &net,
        &GraphOptions {
            lens: Lens::L1Interfaces,
            ..GraphOptions::default()
        },
    )
    .expect("multi-row graph");

    let routes = compute_edge_routes(&graph.nodes, &graph.edges);
    assert!(
        routes.len() >= 25,
        "expected >= 25 routed multi-row edges, got {}",
        routes.len()
    );
    assert_eq!(routes.len(), graph.edges.len());

    for route in &routes {
        for seg in route.points.windows(2) {
            for node in &graph.nodes {
                if node.id == route.source || node.id == route.target {
                    continue;
                }
                let hit = segment_intersects_box(
                    seg[0],
                    seg[1],
                    node.x - NODE_HALF_W,
                    node.y - NODE_HALF_H,
                    node.x + NODE_HALF_W,
                    node.y + NODE_HALF_H,
                );
                assert!(
                    !hit,
                    "edge {} ({} -> {}) segment {:?}..{:?} intersected non-incident node {} at ({}, {})",
                    route.id, route.source, route.target, seg[0], seg[1], node.id, node.x, node.y
                );
            }
        }
    }
}

#[test]
fn every_node_populates_tier_reason_and_group_by_modes_reorganize_lanes() {
    let isp = concat!(
        "hostname ar-isp-an25-c85-1\n",
        "interface GigabitEthernet0/0\n",
        "  ip address 10.0.0.1 255.255.255.252\n",
        "router bgp 65001\n",
        "  neighbor 10.0.0.2 remote-as 65002\n",
    );
    let leaf1 = concat!(
        "hostname ar-prod-shrd-lf-01\n",
        "interface GigabitEthernet0/0\n",
        "  ip address 10.0.0.2 255.255.255.252\n",
        "router bgp 65002\n",
        "  neighbor 10.0.0.1 remote-as 65001\n",
    );
    let leaf2 = concat!(
        "hostname ar-prod-shrd-lf-02\n",
        "interface GigabitEthernet0/1\n",
        "  ip address 10.0.1.1 255.255.255.252\n",
        "router bgp 65002\n",
    );
    let net = Network::from_typed_configs([
        ("ar-isp-an25-c85-1", (Platform::CiscoIos, isp.to_string())),
        (
            "ar-prod-shrd-lf-01",
            (Platform::CiscoIos, leaf1.to_string()),
        ),
        (
            "ar-prod-shrd-lf-02",
            (Platform::CiscoIos, leaf2.to_string()),
        ),
    ]);

    let g_arch = build_visual_graph(&net, &GraphOptions::default()).expect("arch graph");
    for node in &g_arch.nodes {
        assert!(
            !node.tier_reason.trim().is_empty(),
            "node {} must have a non-empty tier_reason",
            node.id
        );
    }
    let isp_node = g_arch
        .nodes
        .iter()
        .find(|n| n.id == "ar-isp-an25-c85-1")
        .expect("isp node");
    assert_eq!(
        isp_node.tier, 1,
        "internal WAN/ISP edge router ar-isp-an25-c85-1 should be Tier 1 WAN/Security Border, not Tier 0"
    );
    assert!(
        g_arch
            .groups
            .iter()
            .any(|g| g.kind == "pod" && g.member_ids.len() == 2),
        "expected dashed Pod Group Frame for prod-shrd pair: {:?}",
        g_arch.groups
    );

    let svg = g_arch.to_svg();
    assert!(svg.contains("viz-tier-info"));
    assert!(svg.contains("viz-pod-frame"));

    for gb in [
        GroupBy::SitePod,
        GroupBy::BgpAsVrf,
        GroupBy::ConnectedComponent,
    ] {
        let g = build_visual_graph(
            &net,
            &GraphOptions {
                group_by: gb,
                ..GraphOptions::default()
            },
        )
        .expect("group_by graph");
        assert_eq!(g.group_by, gb);
        assert!(g.nodes.iter().all(|n| !n.tier_label.is_empty()));
    }
}

#[test]
fn custom_regex_cohort_grouping_merges_campus_without_fragmentation() {
    use hier_config_viz::{LazyDeviceSummary, NodeKind, build_lazy_overview_graph};

    let summaries = vec![
        LazyDeviceSummary {
            id: "dc-core-01".to_string(),
            platform: Some("CISCO_IOS".to_string()),
            site: "dc".to_string(),
            role: "router".to_string(),
        },
        LazyDeviceSummary {
            id: "dc-leaf-02".to_string(),
            platform: Some("ARISTA_EOS".to_string()),
            site: "dc".to_string(),
            role: "switch".to_string(),
        },
        LazyDeviceSummary {
            id: "dc-fw-03".to_string(),
            platform: Some("FORTINET_FORTIOS".to_string()),
            site: "dc".to_string(),
            role: "firewall".to_string(),
        },
        LazyDeviceSummary {
            id: "ny-core-01".to_string(),
            platform: Some("CISCO_IOS".to_string()),
            site: "ny".to_string(),
            role: "router".to_string(),
        },
        LazyDeviceSummary {
            id: "ny-leaf-02".to_string(),
            platform: Some("ARISTA_EOS".to_string()),
            site: "ny".to_string(),
            role: "switch".to_string(),
        },
    ];

    let g = build_lazy_overview_graph(
        &summaries,
        &GraphOptions {
            cohort_regex: Some("^([a-z]{2,4})-".to_string()),
            ..GraphOptions::default()
        },
    );
    assert_eq!(
        g.nodes.len(),
        2,
        "cohort_regex must merge all DC devices into 1 cohort and NY into 1 cohort"
    );
    let dc = g
        .nodes
        .iter()
        .find(|n| n.id == "cohort:regex:dc")
        .expect("dc cohort");
    assert_eq!(dc.kind, NodeKind::FoldedCohort);
    assert_eq!(dc.folded_count, 3);
    let ny = g
        .nodes
        .iter()
        .find(|n| n.id == "cohort:regex:ny")
        .expect("ny cohort");
    assert_eq!(ny.folded_count, 2);
}

#[test]
fn large_1200_device_node_regex_and_expand_all_fast_layout_under_2s() {
    use hier_config_ir::{NeutralConfig, NeutralDeviceConfig};
    use hier_config_topology::NetworkSnapshot;
    use hier_config_viz::build_visual_graph_from_snapshot;

    let mut snap = NetworkSnapshot::new();
    for i in 0..1_200_usize {
        let prefix = match i {
            0..300 => "ar",
            300..600 => "ny",
            600..900 => "sf",
            _ => "dc",
        };
        let name = format!("{prefix}-dev-{i:04}");
        let mut nc = NeutralConfig::default();
        nc.system.hostname = Some(name.clone());
        let dev = NeutralDeviceConfig::from_neutral(nc);
        snap = snap.with_device(name, dev);
    }

    // 1. node_regex="^ar-" returns all 300 AR devices with NO 100-device refusal wall
    let t0 = std::time::Instant::now();
    let ar_graph = build_visual_graph_from_snapshot(
        &snap,
        &GraphOptions {
            node_regex: Some("^ar-".to_string()),
            ..GraphOptions::default()
        },
    );
    let ar_elapsed = t0.elapsed();
    assert_eq!(ar_graph.nodes.len(), 300);
    assert!(!ar_graph.auto_folded);
    assert!(!ar_graph.stats.truncated);
    assert!(ar_graph.nodes.iter().all(|n| n.id.starts_with("ar-")));
    assert!(
        ar_graph
            .nodes
            .iter()
            .all(|n| n.x.is_finite() && n.y.is_finite())
    );
    assert!(
        ar_elapsed < std::time::Duration::from_secs(2),
        "300-device regex graph took too long: {ar_elapsed:?}"
    );

    // 2. expand_all=true returns all 1,200 devices using the O(V+E) fast layout path in < 2s
    let t1 = std::time::Instant::now();
    let full_graph = build_visual_graph_from_snapshot(
        &snap,
        &GraphOptions {
            expand_all: true,
            ..GraphOptions::default()
        },
    );
    let full_elapsed = t1.elapsed();
    assert_eq!(full_graph.nodes.len(), 1_200);
    assert!(!full_graph.auto_folded);
    assert!(!full_graph.stats.truncated);
    assert!(
        full_graph
            .nodes
            .iter()
            .all(|n| n.x.is_finite() && n.y.is_finite())
    );
    assert!(
        full_elapsed < std::time::Duration::from_secs(2),
        "1,200-device expand_all graph took too long: {full_elapsed:?}"
    );
}

fn build_grouping_test_network() -> Network {
    let eos_mlag_1 = concat!(
        "hostname ar-l2leaf5-01\n",
        "vlan 10,20\n",
        "interface Port-Channel1000\n",
        "  switchport mode trunk\n",
        "mlag configuration\n",
        "  domain-id AR_L2LEAF5\n",
        "  local-interface Vlan4094\n",
        "  peer-address 10.255.0.2\n",
        "  peer-link Port-Channel1000\n",
        "router bgp 65000\n",
    );
    let eos_mlag_2 = concat!(
        "hostname ar-l2leaf5-02\n",
        "vlan 10,20\n",
        "interface Port-Channel1000\n",
        "  switchport mode trunk\n",
        "mlag configuration\n",
        "  domain-id AR_L2LEAF5\n",
        "  local-interface Vlan4094\n",
        "  peer-address 10.255.0.1\n",
        "  peer-link Port-Channel1000\n",
        "router bgp 65000\n",
    );
    let nxos_vpc_1 = concat!(
        "hostname nx-agg-01\n",
        "vrf context PROD\n",
        "vlan 30\n",
        "vpc domain 10\n",
        "  peer-keepalive destination 10.254.0.2 source 10.254.0.1\n",
        "interface port-channel100\n",
        "  switchport mode trunk\n",
        "  vpc peer-link\n",
        "router bgp 65001\n",
    );
    let nxos_vpc_2 = concat!(
        "hostname nx-agg-02\n",
        "vrf context PROD\n",
        "vlan 30\n",
        "vpc domain 10\n",
        "  peer-keepalive destination 10.254.0.1 source 10.254.0.2\n",
        "interface port-channel100\n",
        "  switchport mode trunk\n",
        "  vpc peer-link\n",
        "router bgp 65001\n",
    );
    let l3_only = concat!(
        "hostname core-rtr-01\n",
        "vrf definition CORP\n",
        "interface GigabitEthernet0/0\n",
        "  ip address 10.0.0.1 255.255.255.252\n",
    );

    let mut l1 = hier_config_topology::Layer1Topology::new();
    l1.add_edge(hier_config_topology::Layer1Edge::new(
        hier_config_topology::NodeInterface::new("ar-l2leaf5-01", "Port-Channel1000"),
        hier_config_topology::NodeInterface::new("ar-l2leaf5-02", "Port-Channel1000"),
    ));
    l1.add_edge(hier_config_topology::Layer1Edge::new(
        hier_config_topology::NodeInterface::new("nx-agg-01", "port-channel100"),
        hier_config_topology::NodeInterface::new("nx-agg-02", "port-channel100"),
    ));

    Network::from_typed_configs([
        (
            "ar-l2leaf5-01",
            (Platform::AristaEos, eos_mlag_1.to_string()),
        ),
        (
            "ar-l2leaf5-02",
            (Platform::AristaEos, eos_mlag_2.to_string()),
        ),
        ("nx-agg-01", (Platform::CiscoNxos, nxos_vpc_1.to_string())),
        ("nx-agg-02", (Platform::CiscoNxos, nxos_vpc_2.to_string())),
        ("core-rtr-01", (Platform::CiscoIos, l3_only.to_string())),
    ])
    .with_layer1(l1)
}

fn lane_labels(graph: &hier_config_viz::VisualGraph) -> std::collections::BTreeMap<&str, &str> {
    graph
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), n.tier_label.as_str()))
        .collect()
}

#[test]
fn group_by_bgp_asn_and_vrf_assign_expected_lanes() {
    let net = build_grouping_test_network();

    let g_bgp = build_visual_graph(
        &net,
        &GraphOptions {
            group_by: GroupBy::BgpAsn,
            ..GraphOptions::default()
        },
    )
    .expect("bgp_asn graph");
    assert_eq!(g_bgp.group_by, GroupBy::BgpAsn);
    let bgp = lane_labels(&g_bgp);
    assert_eq!(bgp["ar-l2leaf5-01"], "AS 65000");
    assert_eq!(bgp["ar-l2leaf5-02"], "AS 65000");
    assert_eq!(bgp["nx-agg-01"], "AS 65001");
    assert_eq!(bgp["nx-agg-02"], "AS 65001");
    assert_eq!(bgp["core-rtr-01"], "No BGP");
    let tier_of = |id: &str| g_bgp.nodes.iter().find(|n| n.id == id).expect("node").tier;
    assert!(tier_of("ar-l2leaf5-01") < tier_of("nx-agg-01"));
    assert!(tier_of("nx-agg-01") < tier_of("core-rtr-01"));

    let g_vrf = build_visual_graph(
        &net,
        &GraphOptions {
            group_by: GroupBy::Vrf,
            ..GraphOptions::default()
        },
    )
    .expect("vrf graph");
    assert_eq!(g_vrf.group_by, GroupBy::Vrf);
    let vrf = lane_labels(&g_vrf);
    assert_eq!(vrf["core-rtr-01"], "VRF CORP");
    assert_eq!(vrf["nx-agg-01"], "VRF PROD");
    assert_eq!(vrf["nx-agg-02"], "VRF PROD");
    assert_eq!(vrf["ar-l2leaf5-01"], "Default / Global VRF");
    assert_eq!(vrf["ar-l2leaf5-02"], "Default / Global VRF");
}

#[test]
fn group_by_mlag_vpc_and_l2_domain_assign_expected_lanes() {
    let net = build_grouping_test_network();

    let g_mlag = build_visual_graph(
        &net,
        &GraphOptions {
            group_by: GroupBy::MlagVpc,
            ..GraphOptions::default()
        },
    )
    .expect("mlag_vpc graph");
    assert_eq!(g_mlag.group_by, GroupBy::MlagVpc);
    let mlag = lane_labels(&g_mlag);
    assert_eq!(mlag["ar-l2leaf5-01"], "MLAG: AR_L2LEAF5");
    assert_eq!(mlag["ar-l2leaf5-02"], "MLAG: AR_L2LEAF5");
    assert_eq!(mlag["nx-agg-01"], "vPC Domain 10");
    assert_eq!(mlag["nx-agg-02"], "vPC Domain 10");
    assert_eq!(mlag["core-rtr-01"], "Standalone");

    let g_l2 = build_visual_graph(
        &net,
        &GraphOptions {
            group_by: GroupBy::L2Domain,
            ..GraphOptions::default()
        },
    )
    .expect("l2_domain graph");
    assert_eq!(g_l2.group_by, GroupBy::L2Domain);
    let l2 = lane_labels(&g_l2);
    assert_eq!(l2["ar-l2leaf5-01"], "L2 Domain 1 (VLANs 10, 20)");
    assert_eq!(l2["ar-l2leaf5-02"], "L2 Domain 1 (VLANs 10, 20)");
    assert_eq!(l2["nx-agg-01"], "L2 Domain 2 (VLAN 30)");
    assert_eq!(l2["nx-agg-02"], "L2 Domain 2 (VLAN 30)");
    assert_eq!(l2["core-rtr-01"], "L3-Only / No L2");
}

#[test]
fn group_by_slugs_and_legacy_alias_round_trip() {
    for (slug, expected) in [
        ("architectural_layer", GroupBy::ArchitecturalLayer),
        ("site_pod", GroupBy::SitePod),
        ("bgp_asn", GroupBy::BgpAsn),
        ("mlag_vpc", GroupBy::MlagVpc),
        ("l2_domain", GroupBy::L2Domain),
        ("vrf", GroupBy::Vrf),
        ("bgp_as_vrf", GroupBy::BgpAsVrf),
        ("connected_component", GroupBy::ConnectedComponent),
    ] {
        assert_eq!(slug.parse::<GroupBy>().expect("parse group_by"), expected);
        assert_eq!(expected.as_str(), slug);
    }
}

#[test]
fn node_regex_preserves_incident_shared_segment_bus_nodes() {
    let mut cfgs: Vec<(String, (Platform, String))> = Vec::new();
    // 6 Arsenal switches on a shared L3 subnet -> creates a SharedSegment bus node (`seg:...`)
    for i in 1..=6_u8 {
        cfgs.push((
            format!("ar-campus-sw-{i:02}"),
            (
                Platform::CiscoIos,
                format!(
                    "hostname ar-campus-sw-{i:02}\ninterface Vlan100\n  ip address 10.100.0.{i} 255.255.255.0\n"
                ),
            ),
        ));
    }
    // 6 unrelated NY switches on a separate shared L3 subnet
    for i in 1..=6_u8 {
        cfgs.push((
            format!("ny-branch-sw-{i:02}"),
            (
                Platform::CiscoIos,
                format!(
                    "hostname ny-branch-sw-{i:02}\ninterface Vlan200\n  ip address 10.200.0.{i} 255.255.255.0\n"
                ),
            ),
        ));
    }

    let net = Network::from_typed_configs(cfgs);
    let graph = build_visual_graph(
        &net,
        &GraphOptions {
            lens: Lens::L3Routing,
            node_regex: Some("^ar-".to_string()),
            ..GraphOptions::default()
        },
    )
    .expect("regex filtered graph");

    let ar_count = graph
        .nodes
        .iter()
        .filter(|n| n.id.starts_with("ar-"))
        .count();
    let shared_count = graph
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::SharedSegment)
        .count();
    assert_eq!(ar_count, 6, "all 6 ar-* switches must be retained");
    assert_eq!(
        shared_count, 1,
        "incident SharedSegment bus for 10.100.0.0/24 must be retained under node_regex='^ar-', while unrelated ny-* shared bus is dropped"
    );
    assert_eq!(
        graph.edges.len(),
        6,
        "all 6 spokes to the shared segment must remain connected"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn organic_clustered_layout_separates_cluster_hulls_keeps_mlag_twins_close_and_reduces_crossings() {
    use hier_config_viz::LayoutMode;
    use hier_config_viz::force_layout::{convex_hulls_overlap, count_edge_crossings};

    // Build a 44-device multi-pod campus (Core pair + 6 pods × [2 MLAG dist twins + 5 access switches]).
    let mut cfgs: Vec<(String, (Platform, String))> = Vec::new();
    let mut core1 = String::from(
        "hostname dc-core-01\ninterface Loopback0\n ip address 10.255.0.1 255.255.255.255\ninterface Ethernet1\n ip address 10.0.0.1 255.255.255.252\n",
    );
    let mut core2 = String::from(
        "hostname dc-core-02\ninterface Loopback0\n ip address 10.255.0.2 255.255.255.255\ninterface Ethernet1\n ip address 10.0.0.2 255.255.255.252\n",
    );
    let mut core1_bgp = String::from("router bgp 65000\n");
    let mut core2_bgp = String::from("router bgp 65000\n");

    let mut twin_pairs: Vec<(String, String)> =
        vec![("dc-core-01".to_string(), "dc-core-02".to_string())];

    for pod in 1..=6_u8 {
        let d1_name = format!("dc-pod{pod}-dsw-01");
        let d2_name = format!("dc-pod{pod}-dsw-02");
        twin_pairs.push((d1_name.clone(), d2_name.clone()));

        let mut d1 = format!(
            "hostname {d1_name}\n\
             interface Ethernet1\n ip address 10.{pod}.0.2 255.255.255.252\n\
             interface Ethernet2\n ip address 10.{pod}.1.1 255.255.255.252\n"
        );
        let mut d2 = format!(
            "hostname {d2_name}\n\
             interface Ethernet1\n ip address 10.{pod}.0.6 255.255.255.252\n\
             interface Ethernet2\n ip address 10.{pod}.1.2 255.255.255.252\n"
        );
        let _ = writeln!(
            core1,
            "interface Ethernet{}\n ip address 10.{pod}.0.1 255.255.255.252",
            pod + 1
        );
        let _ = writeln!(
            core2,
            "interface Ethernet{}\n ip address 10.{pod}.0.5 255.255.255.252",
            pod + 1
        );
        let _ = writeln!(core1_bgp, " neighbor 10.{pod}.0.2 remote-as 650{pod:02}");
        let _ = writeln!(core2_bgp, " neighbor 10.{pod}.0.6 remote-as 650{pod:02}");

        for sw in 1..=5_u8 {
            let sw_name = format!("dc-pod{pod}-idf-sw-{sw:02}");
            let oct = 10 + sw;
            let _ = writeln!(
                d1,
                "interface Ethernet{}\n ip address 10.{pod}.{oct}.1 255.255.255.252",
                sw + 10
            );
            let _ = writeln!(
                d2,
                "interface Ethernet{}\n ip address 10.{pod}.{}.1 255.255.255.252",
                sw + 10,
                oct + 50
            );
            let sw_cfg = format!(
                "hostname {sw_name}\n\
                 interface Ethernet1\n ip address 10.{pod}.{oct}.2 255.255.255.252\n\
                 interface Ethernet2\n ip address 10.{pod}.{}.2 255.255.255.252\n",
                oct + 50
            );
            cfgs.push((sw_name, (Platform::CiscoIos, sw_cfg)));
        }

        let _ = writeln!(
            d1,
            "router bgp 650{pod:02}\n neighbor 10.{pod}.0.1 remote-as 65000"
        );
        let _ = writeln!(
            d2,
            "router bgp 650{pod:02}\n neighbor 10.{pod}.0.5 remote-as 65000"
        );
        cfgs.push((d1_name, (Platform::CiscoIos, d1)));
        cfgs.push((d2_name, (Platform::CiscoIos, d2)));
    }
    core1.push_str(&core1_bgp);
    core2.push_str(&core2_bgp);
    cfgs.push(("dc-core-01".to_string(), (Platform::CiscoIos, core1)));
    cfgs.push(("dc-core-02".to_string(), (Platform::CiscoIos, core2)));

    let net = Network::from_typed_configs(cfgs);

    // > 30 nodes auto-selects OrganicClustered!
    let organic = build_visual_graph(
        &net,
        &GraphOptions {
            lens: Lens::L3Routing,
            ..GraphOptions::default()
        },
    )
    .expect("organic graph");
    assert_eq!(organic.layout_mode, LayoutMode::OrganicClustered);
    assert!(
        organic.clusters.len() >= 2,
        "expected >= 2 spatial affinity clusters, got {}",
        organic.clusters.len()
    );

    // Invariant 1: Zero overlapping convex cluster hulls!
    for i in 0..organic.clusters.len() {
        for j in (i + 1)..organic.clusters.len() {
            assert!(
                !convex_hulls_overlap(&organic.clusters[i].hull, &organic.clusters[j].hull),
                "cluster hulls '{}' and '{}' must not overlap",
                organic.clusters[i].id,
                organic.clusters[j].id
            );
        }
    }

    // Invariant 2: MLAG / `-01`/`-02` twins stay tightly paired (<= 80px apart).
    let by_id: std::collections::BTreeMap<&str, &hier_config_viz::VisualNode> =
        organic.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    for (u_id, v_id) in &twin_pairs {
        let u = by_id[u_id.as_str()];
        let v = by_id[v_id.as_str()];
        let dist = (u.x - v.x).hypot(u.y - v.y);
        assert!(
            dist <= 80.0,
            "twin pair ({u_id}, {v_id}) must stay <= 80px apart, got {dist:.1}px"
        );
    }

    // Invariant 3: Organic clustered layout produces a valid SVG with cluster hulls & cubic Bézier paths,
    // and strictly fewer crossings than a naive flat alphabetical grid.
    let svg = organic.to_svg();
    assert!(svg.contains("data-layout=\"organic_clustered\""));
    assert!(svg.contains("viz-cluster-hull"));
    assert!(svg.contains("viz-node-organic"));

    let mut grid_nodes = organic.nodes.clone();
    grid_nodes.sort_by(|a, b| a.id.cmp(&b.id));
    for (idx, n) in grid_nodes.iter_mut().enumerate() {
        #[allow(clippy::cast_precision_loss)]
        {
            n.x = ((idx % 7) as f64) * 240.0 + 120.0;
            n.y = ((idx / 7) as f64) * 160.0 + 120.0;
        }
    }
    let grid_crossings = count_edge_crossings(&grid_nodes, &organic.edges);
    let organic_crossings = count_edge_crossings(&organic.nodes, &organic.edges);
    assert!(
        organic_crossings < grid_crossings,
        "expected organic force layout crossings ({organic_crossings}) < naive grid crossings ({grid_crossings})"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn organic_and_radial_layout_300_and_1500_device_scale_latency_and_compact() {
    use hier_config_viz::force_layout::assign_compound_layout;
    use hier_config_viz::{LayoutMode, VisualEdge, VisualNode};

    let build_synthetic = |count: usize| -> (Vec<VisualNode>, Vec<VisualEdge>) {
        let mut nodes = Vec::with_capacity(count);
        let mut edges = Vec::new();
        for i in 0..count {
            let pod = i / 25;
            let role = if i < 4 { "router" } else { "switch" };
            let tier = if i < 4 {
                2
            } else if i % 25 < 2 {
                3
            } else {
                4
            };
            nodes.push(VisualNode {
                id: format!("ar-pod{pod:02}-sw-{i:04}"),
                label: format!("ar-pod{pod:02}-sw-{i:04}"),
                kind: NodeKind::Device,
                platform: Some("ARISTA_EOS".to_string()),
                role: role.to_string(),
                tier,
                group_rank: u16::from(tier),
                tier_label: format!("Tier {tier}"),
                tier_reason: "synthetic".to_string(),
                site_pod: Some(format!("pod{pod:02}")),
                cluster_id: None,
                x: 0.0,
                y: 0.0,
                epistemic_verdict: "proven".to_string(),
                unknown_count: 0,
                folded_count: 1,
                folded_members: Vec::new(),
                is_snowflake: false,
                snowflake_diffs: Vec::new(),
                metadata: std::collections::BTreeMap::new(),
            });
            if i >= 4 {
                let dist_base = pod * 25;
                let target_idx = if i % 25 < 2 {
                    i % 4
                } else {
                    dist_base.min(count - 1)
                };
                if target_idx != i {
                    edges.push(VisualEdge {
                        id: format!("e:{i}"),
                        source: format!("ar-pod{pod:02}-sw-{i:04}"),
                        target: format!("ar-pod{:02}-sw-{target_idx:04}", target_idx / 25),
                        source_iface: Some("Ethernet1".to_string()),
                        target_iface: Some("Ethernet2".to_string()),
                        label: "L3".to_string(),
                        protocol: "l3".to_string(),
                        status: EdgeStatus::Up,
                        bidirectional: true,
                        bundle_count: 2,
                        bundled_items: vec![hier_config_viz::BundledLinkSummary {
                            source_iface: Some("Ethernet1".to_string()),
                            target_iface: Some("Ethernet2".to_string()),
                            label: "L3".to_string(),
                            protocol: "l3".to_string(),
                            status: EdgeStatus::Up,
                            subnet_or_vlan: Some("10.0.0.0/30".to_string()),
                            problem_reason: None,
                        }],
                        metadata: std::collections::BTreeMap::new(),
                    });
                }
            }
        }
        (nodes, edges)
    };

    // 300-device OrganicClustered layout benchmark
    let (mut n300, e300) = build_synthetic(300);
    let t300 = std::time::Instant::now();
    let c300 = assign_compound_layout(
        LayoutMode::OrganicClustered,
        GroupBy::ArchitecturalLayer,
        &mut n300,
        &e300,
        &[],
    );
    let ms300 = t300.elapsed().as_millis();
    assert_ne!(c300.len(), 0);
    let budget_300: u128 = if cfg!(debug_assertions) { 600 } else { 50 };
    assert!(
        ms300 < budget_300,
        "300-device OrganicClustered layout took {ms300}ms (budget < {budget_300}ms)"
    );

    // 1,500-device OrganicClustered layout benchmark (Barnes-Hut O(N log N))
    let (mut n1500, e1500) = build_synthetic(1_500);
    let t1500 = std::time::Instant::now();
    let c1500 = assign_compound_layout(
        LayoutMode::OrganicClustered,
        GroupBy::ArchitecturalLayer,
        &mut n1500,
        &e1500,
        &[],
    );
    let ms1500 = t1500.elapsed().as_millis();
    assert_ne!(c1500.len(), 0);
    let budget_1500: u128 = if cfg!(debug_assertions) { 2_500 } else { 250 };
    assert!(
        ms1500 < budget_1500,
        "1,500-device OrganicClustered layout took {ms1500}ms (budget < {budget_1500}ms)"
    );

    // RadialHubSpoke layout check
    let (mut n_rad, e_rad) = build_synthetic(60);
    let c_rad = assign_compound_layout(
        LayoutMode::RadialHubSpoke,
        GroupBy::ArchitecturalLayer,
        &mut n_rad,
        &e_rad,
        &[],
    );
    assert_ne!(c_rad.len(), 0);
    assert!(n_rad.iter().all(|n| n.x.is_finite() && n.y.is_finite()));
}

#[test]
fn reused_link_local_mlag_and_slash31_subnets_do_not_form_false_shared_segment_hubs() {
    let mut cfgs = Vec::new();
    for pair in 1..=3_u8 {
        for side in 1..=2_u8 {
            let name = format!("dc-prod-leaf-{pair:02}-{side:02}");
            let peer_ip = if side == 1 {
                "169.254.0.1/30"
            } else {
                "169.254.0.2/30"
            };
            let p2p_ip = if side == 1 {
                "169.254.1.0/31"
            } else {
                "169.254.1.1/31"
            };
            let cfg = format!(
                "hostname {name}\n\
                 interface Vlan4094\n\
                  ip address {peer_ip}\n\
                 interface Vlan4093\n\
                  ip address {p2p_ip}\n"
            );
            cfgs.push((name, (Platform::AristaEos, cfg)));
        }
    }
    let net = Network::from_typed_configs(cfgs);
    let g = build_visual_graph(
        &net,
        &GraphOptions {
            lens: Lens::L3Routing,
            ..GraphOptions::default()
        },
    )
    .expect("l3 graph");
    let false_hubs: Vec<&str> = g
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::SharedSegment && n.id.contains("169.254."))
        .map(|n| n.id.as_str())
        .collect();
    assert!(
        false_hubs.is_empty(),
        "reused link-local /30 and /31 MLAG peer subnets must not become SharedSegment hubs: {false_hubs:?}"
    );
    assert!(
        g.edges.iter().all(|e| !e.id.contains("169.254.")
            && e.metadata.get("subnet").map(String::as_str) != Some("169.254.0.0/30")),
        "reused 169.254.x.y MLAG peer subnets across >=3 devices must not emit false cross-pair cliques"
    );
}
