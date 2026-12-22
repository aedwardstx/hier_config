//! Tests for bidirectional ECMP flow overlays, MPLS/SRv6/NAT64/MTU/CoPP inline badges,
//! and transit-cone unfolding on folded topologies (`hier_config_viz`).

#![forbid(unsafe_code)]

use hier_config_core::Platform;
use hier_config_questions::Network;
use hier_config_topology::{Layer1Edge, Layer1Topology, NodeInterface};
use hier_config_viz::{
    FlowBadgeKind, FlowBranchInput, FlowDirection, FlowHopInput, FlowOverlayInput,
    FlowSegmentDisposition, GraphOptions, LazyDeviceSummary, Lens, NodeKind,
    build_flow_overlay_model, build_isolate_path_regex, build_lazy_overview_graph,
    build_visual_graph, isolate_transit_cone_options, unfold_transit_cone_options,
};

fn build_folded_wan_network() -> Network {
    let branch_cfg = |name: &str, octet: u8| -> String {
        format!(
            "hostname {name}\n\
             interface GigabitEthernet0/0\n\
               ip address 10.{octet}.0.1 255.255.255.252\n\
             interface Loopback0\n\
               ip address 10.255.{octet}.1 255.255.255.255\n\
             router bgp 6510{octet}\n\
               bgp router-id 10.255.{octet}.1\n\
               neighbor 10.{octet}.0.2 remote-as 65000\n"
        )
    };
    let core_cfg = |name: &str, core_id: u8| -> String {
        format!(
            "hostname {name}\n\
             interface GigabitEthernet0/1\n\
               ip address 10.1.{core_id}.2 255.255.255.252\n\
             interface GigabitEthernet0/2\n\
               ip address 10.2.{core_id}.2 255.255.255.252\n\
             interface GigabitEthernet0/3\n\
               ip address 10.3.{core_id}.2 255.255.255.252\n\
             interface GigabitEthernet0/4\n\
               ip address 10.4.{core_id}.2 255.255.255.252\n\
             router bgp 65000\n\
               bgp router-id 10.254.0.{core_id}\n"
        )
    };

    let mut l1 = Layer1Topology::new();
    for (idx, br) in [
        (1_u8, "br1-rtr"),
        (2, "br2-rtr"),
        (3, "br3-rtr"),
        (4, "br4-rtr"),
    ] {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new(br, "GigabitEthernet0/0"),
            NodeInterface::new("pe-core-1", format!("GigabitEthernet0/{idx}")),
        ));
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("pe-core-1", format!("GigabitEthernet0/{idx}")),
            NodeInterface::new(br, "GigabitEthernet0/0"),
        ));
    }
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("pe-core-1", "GigabitEthernet0/4"),
        NodeInterface::new("fw-asym-2", "GigabitEthernet0/1"),
    ));
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new("fw-asym-2", "GigabitEthernet0/1"),
        NodeInterface::new("pe-core-1", "GigabitEthernet0/4"),
    ));

    Network::from_typed_configs([
        ("pe-core-1", (Platform::CiscoIos, core_cfg("pe-core-1", 0))),
        ("fw-asym-2", (Platform::CiscoIos, core_cfg("fw-asym-2", 4))),
        ("br1-rtr", (Platform::CiscoIos, branch_cfg("br1-rtr", 1))),
        ("br2-rtr", (Platform::CiscoIos, branch_cfg("br2-rtr", 2))),
        ("br3-rtr", (Platform::CiscoIos, branch_cfg("br3-rtr", 3))),
        ("br4-rtr", (Platform::CiscoIos, branch_cfg("br4-rtr", 4))),
    ])
    .with_layer1(l1)
}

fn sample_flow_overlay_input() -> FlowOverlayInput {
    FlowOverlayInput {
        forward_traces: vec![
            FlowBranchInput {
                disposition: Some("ACCEPTED".to_string()),
                hops: vec![
                    FlowHopInput {
                        node: "br1-rtr".to_string(),
                        vrf: Some("CORP".to_string()),
                        mpls_labels: vec![16004, 24055],
                        mpls_action: Some("PUSH [16004, 24055]".to_string()),
                        ..FlowHopInput::default()
                    },
                    FlowHopInput {
                        node: "pe-core-1".to_string(),
                        mpls_labels: vec![16009, 24055],
                        mpls_action: Some("SWAP 16004->16009".to_string()),
                        security_verdict: Some("MPLS_BYPASSED".to_string()),
                        srv6_sids: vec!["fbb0:0100::".to_string()],
                        nat_pre: Some("2001:db8:64:ff9b::c633:640a".to_string()),
                        nat_post: Some("198.51.100.10".to_string()),
                        ..FlowHopInput::default()
                    },
                    FlowHopInput {
                        node: "br2-rtr".to_string(),
                        mpls_action: Some("POP PHP".to_string()),
                        disposition: Some("ACCEPTED".to_string()),
                        ..FlowHopInput::default()
                    },
                ],
            },
            FlowBranchInput {
                disposition: Some("MTU_EXCEEDED".to_string()),
                hops: vec![
                    FlowHopInput {
                        node: "br1-rtr".to_string(),
                        ..FlowHopInput::default()
                    },
                    FlowHopInput {
                        node: "pe-core-1".to_string(),
                        mtu_ok: Some(false),
                        wire_packet_bytes: Some(1516),
                        effective_mtu: Some(1500),
                        disposition: Some("MTU_EXCEEDED".to_string()),
                        ..FlowHopInput::default()
                    },
                ],
            },
            FlowBranchInput {
                disposition: Some("DENIED_IN".to_string()),
                hops: vec![
                    FlowHopInput {
                        node: "br1-rtr".to_string(),
                        ..FlowHopInput::default()
                    },
                    FlowHopInput {
                        node: "pe-core-1".to_string(),
                        security_verdict: Some("COPP_DROP".to_string()),
                        acl_name: Some("PROTECT_RE".to_string()),
                        acl_line: Some("seq 30 deny tcp any any eq 179".to_string()),
                        disposition: Some("DENIED_IN".to_string()),
                        ..FlowHopInput::default()
                    },
                ],
            },
        ],
        return_traces: vec![FlowBranchInput {
            disposition: Some("ASYMMETRIC_FIREWALL_DROP".to_string()),
            hops: vec![
                FlowHopInput {
                    node: "br2-rtr".to_string(),
                    ..FlowHopInput::default()
                },
                FlowHopInput {
                    node: "fw-asym-2".to_string(),
                    security_verdict: Some("DENY".to_string()),
                    acl_name: Some("ZONE_UNTRUST_TO_CORP".to_string()),
                    disposition: Some("ASYMMETRIC_FIREWALL_DROP".to_string()),
                    ..FlowHopInput::default()
                },
            ],
        }],
        asymmetric_return: None,
    }
}

fn assert_expected_badges(overlay: &hier_config_viz::FlowOverlayModel) {
    let kinds: Vec<FlowBadgeKind> = overlay.inline_badges.iter().map(|b| b.kind).collect();
    for expected in [
        FlowBadgeKind::MplsPush,
        FlowBadgeKind::MplsSwap,
        FlowBadgeKind::MplsPop,
        FlowBadgeKind::MplsAclBypassed,
        FlowBadgeKind::Srv6Sid,
        FlowBadgeKind::Nat64Translate,
        FlowBadgeKind::MtuDrop,
        FlowBadgeKind::CoppDrop,
    ] {
        assert!(kinds.contains(&expected), "missing badge {expected:?}");
    }
    let mtu_badge = overlay
        .inline_badges
        .iter()
        .find(|b| b.kind == FlowBadgeKind::MtuDrop)
        .expect("MTU drop badge");
    assert!(mtu_badge.label.contains("1516B > 1500B"));
}

#[test]
fn flow_overlay_models_ecmp_asymmetric_return_and_mpls_srv6_nat64_mtu_copp_badges() {
    let net = build_folded_wan_network();
    let graph = build_visual_graph(
        &net,
        &GraphOptions {
            lens: Lens::L3Routing,
            fold_symmetry: true,
            ..GraphOptions::default()
        },
    )
    .expect("folded graph");

    let overlay = build_flow_overlay_model(&sample_flow_overlay_input(), &graph);

    assert!(overlay.asymmetric_return, "must detect asymmetric return");
    assert_eq!(overlay.asymmetric_devices, vec!["fw-asym-2".to_string()]);
    assert!(overlay.has_folded_transit);
    assert!(
        overlay
            .forward_segments
            .iter()
            .all(|s| s.direction == FlowDirection::Forward)
    );
    assert!(
        overlay
            .return_segments
            .iter()
            .all(|s| s.direction == FlowDirection::Return && s.is_asymmetric)
    );
    assert!(
        overlay
            .forward_segments
            .iter()
            .any(|s| s.disposition == FlowSegmentDisposition::LoopOrMtu)
    );
    assert_expected_badges(&overlay);

    assert_eq!(overlay.drop_markers.len(), 3);
    let iso_re = build_isolate_path_regex(&overlay.transit_devices);
    assert!(iso_re.starts_with("^(") && iso_re.ends_with(")$"));
    assert!(iso_re.contains("pe-core-1") && iso_re.contains("fw-asym-2"));
}

#[test]
fn transit_cone_unfolding_pops_out_active_hops_while_keeping_background_fleet_folded() {
    let net = build_folded_wan_network();
    let base = GraphOptions {
        lens: Lens::L3Routing,
        fold_symmetry: true,
        ..GraphOptions::default()
    };
    let transit = vec![
        "br1-rtr".to_string(),
        "pe-core-1".to_string(),
        "br2-rtr".to_string(),
    ];
    let unfolded_opts = unfold_transit_cone_options(&base, &transit);
    let g = build_visual_graph(&net, &unfolded_opts).expect("transit unfolded graph");

    // Transit hops br1-rtr and br2-rtr must be unfolded individual Device nodes,
    // while non-transit br3-rtr + br4-rtr remain folded into a ×2 cohort!
    assert!(
        g.nodes
            .iter()
            .any(|n| n.id == "br1-rtr" && n.kind == NodeKind::Device),
        "br1-rtr must unfold: {:?}",
        g.nodes.iter().map(|n| (&n.id, n.kind)).collect::<Vec<_>>()
    );
    assert!(
        g.nodes
            .iter()
            .any(|n| n.id == "br2-rtr" && n.kind == NodeKind::Device),
        "br2-rtr must unfold"
    );
    assert!(
        g.nodes
            .iter()
            .any(|n| n.kind == NodeKind::FoldedCohort && n.folded_count >= 2),
        "non-transit br3/br4 must remain folded into a cohort"
    );

    // Isolate options scopes strictly to the transit cone with zero folding.
    let iso_opts = isolate_transit_cone_options(&base, &transit);
    let iso_graph = build_visual_graph(&net, &iso_opts).expect("isolated graph");
    let ids: Vec<&str> = iso_graph.nodes.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(ids, vec!["br1-rtr", "br2-rtr", "pe-core-1"]);
}

#[test]
fn lazy_overview_graph_respects_transit_cone_unfolding_on_large_fleet() {
    let mut summaries = Vec::with_capacity(200);
    for i in 0..200_usize {
        let site = format!("pod{:02}", i % 10);
        summaries.push(LazyDeviceSummary {
            id: format!("{site}-leaf-{i:03}"),
            platform: Some("AristaEos".to_string()),
            site,
            role: "switch".to_string(),
        });
    }
    let transit = vec!["pod00-leaf-000".to_string(), "pod01-leaf-001".to_string()];
    let opts = unfold_transit_cone_options(&GraphOptions::default(), &transit);
    let g = build_lazy_overview_graph(&summaries, &opts);
    assert!(
        g.nodes
            .iter()
            .any(|n| n.id == "pod00-leaf-000" && n.kind == NodeKind::Device)
    );
    assert!(
        g.nodes
            .iter()
            .any(|n| n.id == "pod01-leaf-001" && n.kind == NodeKind::Device)
    );
    assert!(g.nodes.iter().any(|n| n.kind == NodeKind::FoldedCohort));
}

#[test]
fn eager_large_fleet_auto_folding_unfolds_transit_cone_and_compacts_cleanly() {
    let mut configs = Vec::with_capacity(130);
    for i in 0..130_usize {
        let site = format!("campus{:03}", i % 105);
        let host = format!("{site}-sw-{i:03}");
        let cfg = format!(
            "hostname {host}\n\
             interface GigabitEthernet0/1\n\
               ip address 10.{}.{}.1 255.255.255.252\n",
            (i / 60) + 1,
            (i % 60) * 4
        );
        configs.push((host, (Platform::CiscoIos, cfg)));
    }
    let net = Network::from_typed_configs(configs);

    let folded = build_visual_graph(&net, &GraphOptions::default()).expect("auto-folded eager");
    assert!(folded.auto_folded);
    assert!(folded.nodes.iter().any(|n| n.id == "cohort:other_fleet"));

    let transit = vec![
        "campus000-sw-000".to_string(),
        "campus001-sw-001".to_string(),
    ];
    let unfolded = build_visual_graph(
        &net,
        &unfold_transit_cone_options(&GraphOptions::default(), &transit),
    )
    .expect("transit unfolded eager");
    assert!(
        unfolded
            .nodes
            .iter()
            .any(|n| n.id == "campus000-sw-000" && n.kind == NodeKind::Device)
    );
    let compact = unfolded.into_compact();
    assert_eq!(compact.stats.total_devices, 130);

    let regex_tail = build_visual_graph(
        &net,
        &GraphOptions {
            cohort_regex: Some("^(campus\\d+)-".to_string()),
            ..GraphOptions::default()
        },
    )
    .expect("custom regex tail");
    assert!(
        regex_tail
            .nodes
            .iter()
            .any(|n| n.id == "cohort:other_fleet")
    );
}

#[test]
fn multi_lens_security_evpn_and_stp_overlays() {
    use hier_config_viz::LayoutMode;

    let fw1 = concat!(
        "hostname border-fw-1\n",
        "vrf definition PROD\n",
        " address-family ipv4\n",
        " exit-address-family\n",
        "ip multicast-routing\n",
        "spanning-tree mode rapid-pvst\n",
        "vlan 10,20\n",
        "interface Vlan10\n",
        " ip address 10.10.10.1 255.255.255.0\n",
        " ip pim sparse-mode\n",
        " ip nat inside\n",
        " ip access-group CORP_IN in\n",
        "interface Tunnel0\n",
        " ip address 172.16.0.1 255.255.255.252\n",
        " tunnel source 10.10.10.1\n",
        " tunnel destination 10.10.10.2\n",
        "ip access-list extended CORP_IN\n",
        " permit ip any any\n",
        "ip nat inside source static 10.10.10.50 203.0.113.50\n",
    );
    let leaf2 = concat!(
        "hostname dc-vtep-2\n",
        "spanning-tree mode rapid-pvst\n",
        "vlan 10,20\n",
        "interface Vlan10\n",
        " ip address 10.10.10.2 255.255.255.0\n",
        " ip pim sparse-mode\n",
        "interface Loopback0\n",
        " ip address 10.255.0.2 255.255.255.255\n",
        "interface Nve1\n",
        " source-interface Loopback0\n",
        " member vni 10010\n",
        "  ingress-replication protocol bgp\n",
    );
    let net = Network::from_typed_configs([
        ("border-fw-1", (Platform::CiscoIos, fw1.to_string())),
        ("dc-vtep-2", (Platform::AristaEos, leaf2.to_string())),
    ]);

    for lens in Lens::ALL {
        for lm in LayoutMode::ALL {
            let g = build_visual_graph(
                &net,
                &GraphOptions {
                    lens,
                    layout_mode: Some(lm),
                    ..GraphOptions::default()
                },
            )
            .expect("lens+layout graph");
            assert_ne!(g.to_svg(), "");
        }
    }

    let sec_graph = build_visual_graph(
        &net,
        &GraphOptions {
            lens: Lens::SecurityNat,
            ..GraphOptions::default()
        },
    )
    .expect("sec graph");
    let ov = build_flow_overlay_model(
        &FlowOverlayInput {
            forward_traces: vec![FlowBranchInput {
                disposition: Some("MPLS_LSP_BROKEN".to_string()),
                hops: vec![FlowHopInput {
                    node: "border-fw-1".to_string(),
                    vni: Some(10010),
                    nat_pre: Some("10.10.10.50".to_string()),
                    nat_post: Some("203.0.113.50".to_string()),
                    security_verdict: Some("DENY".to_string()),
                    acl_name: Some("CORP_IN".to_string()),
                    disposition: Some("MPLS_LSP_BROKEN".to_string()),
                    ..FlowHopInput::default()
                }],
            }],
            return_traces: Vec::new(),
            asymmetric_return: Some(false),
        },
        &sec_graph,
    );
    let kinds: Vec<FlowBadgeKind> = ov.inline_badges.iter().map(|b| b.kind).collect();
    for expected in [
        FlowBadgeKind::VxlanVni,
        FlowBadgeKind::NatTranslate,
        FlowBadgeKind::AclDrop,
        FlowBadgeKind::MplsLspBroken,
    ] {
        assert!(kinds.contains(&expected));
    }
}

#[test]
fn model_enums_round_trip() {
    use hier_config_viz::{GroupBy, LayoutMode};

    for lens in Lens::ALL {
        assert_ne!(lens.label(), "");
        assert_ne!(lens.to_string(), "");
    }
    for gb in GroupBy::ALL {
        assert_eq!(gb.as_str().parse::<GroupBy>().expect("gb"), gb);
        assert_ne!(gb.label(), "");
        assert_ne!(gb.to_string(), "");
    }
    for lm in LayoutMode::ALL {
        assert_eq!(lm.as_str().parse::<LayoutMode>().expect("lm"), lm);
        assert_ne!(lm.label(), "");
        assert_ne!(lm.to_string(), "");
    }
}

#[test]
fn model_errors_and_status_round_trip() {
    use hier_config_viz::{EdgeStatus, GroupBy, LayoutMode, VizError};

    assert_eq!(LayoutMode::resolve(None, 50), LayoutMode::OrganicClustered);
    assert_eq!(LayoutMode::resolve(None, 5), LayoutMode::Hierarchical);
    assert!("invalid_lm".parse::<LayoutMode>().is_err());
    assert!("invalid_gb".parse::<GroupBy>().is_err());
    for err in [
        VizError::UnknownLens("x".to_string()),
        VizError::UnknownGroupBy("y".to_string()),
        VizError::UnknownLayoutMode("z".to_string()),
        VizError::SnapshotError("boom".to_string()),
    ] {
        assert_ne!(err.to_string(), "");
    }
    for st in [
        EdgeStatus::Up,
        EdgeStatus::Degraded,
        EdgeStatus::Blocked,
        EdgeStatus::Down,
        EdgeStatus::Unknown,
    ] {
        assert!(st.color_hex().starts_with('#'));
        let _ = (st.is_problem(), st.severity_rank());
    }
}

fn build_ospf_isis_fgt_network() -> Network {
    let r1 = concat!(
        "hostname ny-core-1\n",
        "interface GigabitEthernet0/0\n ip address 10.90.0.1 255.255.255.252\n ip router isis CORE\n",
        "interface GigabitEthernet0/1\n ip address 10.90.1.1 255.255.255.252\n",
        "router ospf 1\n network 10.90.0.0 0.0.0.3 area 0\n network 10.90.1.0 0.0.0.3 area 1\n",
        "router isis CORE\n net 49.0001.0000.0000.0001.00\n",
    );
    let r2 = concat!(
        "hostname ny-core-2\n",
        "interface GigabitEthernet0/0\n ip address 10.90.0.2 255.255.255.252\n ip router isis CORE\n",
        "router ospf 1\n network 10.90.0.0 0.0.0.3 area 0\n",
        "router isis CORE\n net 49.0001.0000.0000.0002.00\n",
    );
    let fgt = concat!(
        "config system global\n set hostname sf-fw-1\nend\n",
        "config system interface\n edit port1\n  set ip 10.90.1.2 255.255.255.252\n next\n edit port2\n  set ip 192.168.50.1 255.255.255.0\n next\nend\n",
        "config system zone\n edit WAN\n  set interface port1\n next\n edit DMZ\n  set interface port2\n next\nend\n",
        "config firewall vip\n edit WEB_VIP\n  set extip 203.0.113.80\n  set mappedip 192.168.50.10\n  set extintf port1\n next\nend\n",
        "config firewall policy\n edit 1\n  set srcintf WAN\n  set dstintf DMZ\n  set srcaddr all\n  set dstaddr WEB_VIP\n  set action accept\n  set service ALL\n next\nend\n",
        "config router ospf\n set router-id 10.90.1.2\n config network\n  edit 1\n   set prefix 10.90.1.0 255.255.255.252\n   set area 0.0.0.0\n  next\n end\nend\n",
    );
    Network::from_typed_configs([
        ("ny-core-1", (Platform::CiscoIos, r1.to_string())),
        ("ny-core-2", (Platform::CiscoIos, r2.to_string())),
        ("sf-fw-1", (Platform::FortinetFortios, fgt.to_string())),
    ])
}

#[test]
fn ospf_isis_zone_vip_and_custom_regex_cohort_transit_unfolding() {
    let net = build_ospf_isis_fgt_network();
    let l3 = build_visual_graph(&net, &GraphOptions::default()).expect("l3 ospf+isis");
    assert!(l3.edges.iter().any(|e| e.protocol == "ospf"));
    assert!(l3.edges.iter().any(|e| e.protocol == "isis"));

    let sec = build_visual_graph(
        &net,
        &GraphOptions {
            lens: Lens::SecurityNat,
            group_by: hier_config_viz::GroupBy::ConnectedComponent,
            ..GraphOptions::default()
        },
    )
    .expect("fgt security");
    assert!(sec.nodes.len() >= 3);
    assert_ne!(sec.to_mermaid(), "");
    assert_ne!(sec.to_dot(), "");

    let bgp_vrf = build_visual_graph(
        &net,
        &GraphOptions {
            group_by: hier_config_viz::GroupBy::BgpAsVrf,
            ..GraphOptions::default()
        },
    )
    .expect("bgp_as_vrf");
    assert_eq!(bgp_vrf.nodes.len(), 3);

    let regex_unfolded = build_visual_graph(
        &net,
        &unfold_transit_cone_options(
            &GraphOptions {
                cohort_regex: Some("^([a-z]+)-".to_string()),
                ..GraphOptions::default()
            },
            &["ny-core-1".to_string()],
        ),
    )
    .expect("custom regex with transit pin");
    assert!(
        regex_unfolded
            .nodes
            .iter()
            .any(|n| n.id == "ny-core-1" && n.kind == NodeKind::Device)
    );
}
