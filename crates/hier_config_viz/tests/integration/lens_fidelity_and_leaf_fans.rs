//! Phase 4 integration tests covering:
//! - `I-14`: Semantic lens fidelity (`L2Stp` STP-blocked & partial-VLAN & native-VLAN mismatch,
//!   `VrfEvpnMulticast` deduplication + `down_ipsec_tunnels` + PIM/RP/MSDP,
//!   `SecurityNat` `zone_policy` + `down_ipsec_tunnels` + `inline_nfv_chain`,
//!   `L3Routing` BGP RFC 5549 `interface_neighbors`)
//! - `I-15`: Connected `GroupBy::L2Domain` grouping (no fleet-wide `by_vlan` merge)
//! - `I-12`: First-class `condense_leaf_fans` IR (`NodeKind::FoldedCohort`, `fan:<hub_sig>`)
//! - `I-18`: Unclamped `u16` `group_rank` (`> 255` groups) & `O(1)` multi-token `FlowOverlay` anchors

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use hier_config_ir::{
    AclAction, BgpInterfaceNeighbor, BgpProcess, DEFAULT_VRF, InterfaceMulticastConfig, Ipv4Prefix,
    MsdpPeer, MsdpVrfConfig, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVlan,
    PimMode, ResidualConfig, SecurityConfig, SecurityZone, StaticRpEntry, StpConfig, StpMode,
    SwitchportMode, TransparentBridgeChain, TunnelConfig, TunnelMode, VlanSet, VrfMulticastConfig,
    VxlanVniConfig, ZonePolicyRule,
};
use hier_config_topology::{Layer1Edge, Layer1Topology, NetworkSnapshot, NodeInterface};
use hier_config_viz::{
    EdgeStatus, FlowBranchInput, FlowHopInput, FlowOverlayInput, GraphOptions, GroupBy,
    LazyDeviceSummary, Lens, NodeKind, VisualGraph, VisualNode, build_flow_overlay_model,
    build_lazy_overview_graph, build_visual_graph_from_cached,
};

fn make_device(hostname: &str) -> (String, NeutralDeviceConfig) {
    let mut cfg = NeutralConfig::new();
    cfg.set_hostname(hostname);
    (
        hostname.to_string(),
        NeutralDeviceConfig::new(cfg, ResidualConfig::default()),
    )
}

fn add_trunk(dev: &mut NeutralDeviceConfig, name: &str, native: u16, allowed: &[u16]) {
    let mut iface = NeutralInterface::new(name);
    let l2 = iface.l2_mut();
    l2.mode = Some(SwitchportMode::Trunk);
    l2.native_vlan = Some(native);
    l2.allowed_vlans = VlanSet::from_iter(allowed.iter().copied());
    dev.neutral.interfaces.insert(name.to_string(), iface);
}

fn add_vlan(dev: &mut NeutralDeviceConfig, vid: u16) {
    dev.neutral
        .switching_mut()
        .vlans
        .insert(vid, NeutralVlan::new(vid));
}

fn add_routed_v4(dev: &mut NeutralDeviceConfig, name: &str, ip: Ipv4Addr, prefix_len: u8) {
    let mut iface = NeutralInterface::new(name);
    iface
        .l3_mut()
        .ipv4_addresses
        .push(Ipv4Prefix::new(ip, prefix_len).expect("valid v4 prefix"));
    dev.neutral.interfaces.insert(name.to_string(), iface);
}

fn connect_l1(l1: &mut Layer1Topology, a: &str, ai: &str, b: &str, bi: &str) {
    l1.add_edge(Layer1Edge::new(
        NodeInterface::new(a, ai),
        NodeInterface::new(b, bi),
    ));
}

#[test]
#[allow(clippy::too_many_lines)]
fn l2_stp_lens_surfaces_blocked_links_partial_vlan_blocks_and_native_vlan_mismatch() {
    let (sw1_name, mut sw1) = make_device("sw1");
    let (sw2_name, mut sw2) = make_device("sw2");
    let (sw3_name, mut sw3) = make_device("sw3");

    for sw in [&mut sw1, &mut sw2, &mut sw3] {
        add_vlan(sw, 10);
        add_vlan(sw, 20);
        add_vlan(sw, 30);
    }

    // - VLAN 10: sw1 is root (4096), sw2 (8192), sw3 (32768) => sw2<->sw3 blocked for VLAN 10
    // - VLAN 20: sw3 is root (4096), sw1 (8192), sw2 (32768) => sw1<->sw2 blocked for VLAN 20
    let mut stp1 = StpConfig {
        mode: StpMode::RapidPvst,
        bridge_priority: Some(32768),
        bridge_mac: Some("00:00:00:00:00:01".to_string()),
        ..StpConfig::default()
    };
    stp1.vlan_priorities.insert(10, 4096);
    stp1.vlan_priorities.insert(20, 8192);
    stp1.vlan_priorities.insert(30, 4096);
    sw1.neutral.switching_mut().stp = Some(stp1);

    let mut stp2 = StpConfig {
        mode: StpMode::RapidPvst,
        bridge_priority: Some(32768),
        bridge_mac: Some("00:00:00:00:00:02".to_string()),
        ..StpConfig::default()
    };
    stp2.vlan_priorities.insert(10, 8192);
    stp2.vlan_priorities.insert(20, 32768);
    stp2.vlan_priorities.insert(30, 8192);
    sw2.neutral.switching_mut().stp = Some(stp2);

    let mut stp3 = StpConfig {
        mode: StpMode::RapidPvst,
        bridge_priority: Some(32768),
        bridge_mac: Some("00:00:00:00:00:03".to_string()),
        ..StpConfig::default()
    };
    stp3.vlan_priorities.insert(10, 32768);
    stp3.vlan_priorities.insert(20, 4096);
    stp3.vlan_priorities.insert(30, 32768);
    sw3.neutral.switching_mut().stp = Some(stp3);

    // sw1 <-> sw2 carries VLANs 10, 20 (partial block: VLAN 10 fwd, VLAN 20 blocked)
    add_trunk(&mut sw1, "Ethernet1", 1, &[10, 20]);
    add_trunk(&mut sw2, "Ethernet1", 1, &[10, 20]);

    // sw1 <-> sw3 carries VLANs 10, 20 (both forwarding)
    add_trunk(&mut sw1, "Ethernet2", 1, &[10, 20]);
    add_trunk(&mut sw3, "Ethernet2", 1, &[10, 20]);

    // sw2 <-> sw3 Ethernet3 carries ONLY VLAN 10 (fully blocked by STP!)
    add_trunk(&mut sw2, "Ethernet3", 1, &[10]);
    add_trunk(&mut sw3, "Ethernet3", 1, &[10]);

    // sw2 <-> sw3 Ethernet5 carries VLAN 20 so VLAN 20 forms a triangle and blocks sw1<->sw2!
    add_trunk(&mut sw2, "Ethernet5", 1, &[20]);
    add_trunk(&mut sw3, "Ethernet5", 1, &[20]);

    // sw4 connected to sw1 with a native-VLAN mismatch (10 vs 20)
    let (sw4_name, mut sw4) = make_device("sw4");
    add_vlan(&mut sw4, 10);
    add_vlan(&mut sw4, 20);
    add_trunk(&mut sw1, "Ethernet4", 10, &[10, 20]);
    add_trunk(&mut sw4, "Ethernet4", 20, &[10, 20]);

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "sw1", "Ethernet1", "sw2", "Ethernet1");
    connect_l1(&mut l1, "sw1", "Ethernet2", "sw3", "Ethernet2");
    connect_l1(&mut l1, "sw2", "Ethernet3", "sw3", "Ethernet3");
    connect_l1(&mut l1, "sw2", "Ethernet5", "sw3", "Ethernet5");
    connect_l1(&mut l1, "sw1", "Ethernet4", "sw4", "Ethernet4");

    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    snap.insert_devices([
        (sw1_name, sw1),
        (sw2_name, sw2),
        (sw3_name, sw3),
        (sw4_name, sw4),
    ]);

    let topo = snap.synthesize();
    let graph = build_visual_graph_from_cached(
        &snap,
        &topo,
        None,
        &GraphOptions {
            lens: Lens::L2Stp,
            ..GraphOptions::default()
        },
    );

    // 1. Single-VLAN blocked link sw2 <-> sw3 (Ethernet3) MUST be surfaced as EdgeStatus::Blocked
    //    (when bundled with Ethernet5, check either direct edge or bundled_items!)
    let blocked_found = graph.edges.iter().any(|e| {
        ((e.source == "sw2" && e.target == "sw3") || (e.source == "sw3" && e.target == "sw2"))
            && (e.status == EdgeStatus::Blocked
                || e.bundled_items
                    .iter()
                    .any(|item| item.status == EdgeStatus::Blocked))
    });
    assert!(
        blocked_found,
        "STP-blocked link sw2<->sw3 must be visible with EdgeStatus::Blocked: {:?}",
        graph.edges
    );

    // 2. Partial per-VLAN blocked trunk sw1 <-> sw2 MUST be EdgeStatus::Degraded
    let partial_edge = graph
        .edges
        .iter()
        .find(|e| {
            (e.source == "sw1" && e.target == "sw2") || (e.source == "sw2" && e.target == "sw1")
        })
        .expect("partial-blocked trunk sw1<->sw2 must be visible");
    assert_eq!(partial_edge.status, EdgeStatus::Degraded);
    assert_eq!(
        partial_edge.metadata.get("stp_state").map(String::as_str),
        Some("partial_blocking")
    );
    assert!(partial_edge.metadata.contains_key("forwarding_vlans"));
    assert!(partial_edge.metadata.contains_key("blocked_vlans"));

    // 3. Native-VLAN mismatch trunk sw1 <-> sw4 MUST be EdgeStatus::Degraded with diagnostic
    let mismatch_edge = graph
        .edges
        .iter()
        .find(|e| {
            (e.source == "sw1" && e.target == "sw4") || (e.source == "sw4" && e.target == "sw1")
        })
        .expect("native-VLAN mismatch trunk sw1<->sw4 must be visible");
    assert_eq!(mismatch_edge.status, EdgeStatus::Degraded);
    assert!(
        mismatch_edge.metadata.contains_key("native_vlan_mismatch"),
        "expected native_vlan_mismatch metadata: {:?}",
        mismatch_edge.metadata
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn vrf_evpn_lens_deduplicates_overlays_surfaces_down_ipsec_and_multicast_edges() {
    let (r1_name, mut r1) = make_device("r1");
    let (r2_name, mut r2) = make_device("r2");

    add_routed_v4(&mut r1, "Ethernet1", Ipv4Addr::new(10, 0, 0, 1), 30);
    add_routed_v4(&mut r2, "Ethernet1", Ipv4Addr::new(10, 0, 0, 2), 30);
    add_routed_v4(&mut r1, "Loopback0", Ipv4Addr::new(192, 0, 2, 1), 32);
    add_routed_v4(&mut r2, "Loopback0", Ipv4Addr::new(192, 0, 2, 2), 32);

    r1.neutral.overlays_mut().vxlan_vnis.insert(
        10010,
        VxlanVniConfig {
            vni: 10010,
            vlan: Some(10),
            vrf: None,
            source_interface: Some("Loopback0".to_string()),
            vtep_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            udp_port: 4789,
            is_l3: false,
            flood_vteps: std::iter::once(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))).collect(),
            multicast_group: None,
            route_distinguisher: None,
            import_rts: BTreeSet::new(),
            export_rts: BTreeSet::new(),
        },
    );
    r2.neutral.overlays_mut().vxlan_vnis.insert(
        10010,
        VxlanVniConfig {
            vni: 10010,
            vlan: Some(10),
            vrf: None,
            source_interface: Some("Loopback0".to_string()),
            vtep_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            udp_port: 4789,
            is_l3: false,
            flood_vteps: std::iter::once(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))).collect(),
            multicast_group: None,
            route_distinguisher: None,
            import_rts: BTreeSet::new(),
            export_rts: BTreeSet::new(),
        },
    );

    let mut gre1 = NeutralInterface::new("Tunnel0");
    gre1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        ..TunnelConfig::default()
    }));
    r1.neutral.interfaces.insert("Tunnel0".to_string(), gre1);

    let mut gre2 = NeutralInterface::new("Tunnel0");
    gre2.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::GreIp),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        ..TunnelConfig::default()
    }));
    r2.neutral.interfaces.insert("Tunnel0".to_string(), gre2);

    let mut ipsec1 = NeutralInterface::new("Tunnel99");
    ipsec1.tunnel = Some(Box::new(TunnelConfig {
        mode: Some(TunnelMode::IpsecIpv4),
        source_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        destination_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        ipsec_profile: Some("vpn-prof".to_string()),
        ..TunnelConfig::default()
    }));
    r1.neutral.interfaces.insert("Tunnel99".to_string(), ipsec1);

    let mc1 = r1.neutral.multicast_mut();
    mc1.interfaces.insert(
        "Ethernet1".to_string(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
            ..InterfaceMulticastConfig::default()
        },
    );
    let mut vrf_mc1 = VrfMulticastConfig {
        enabled: true,
        ..VrfMulticastConfig::default()
    };
    vrf_mc1.rp_config.static_rps.push(StaticRpEntry {
        rp_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        group_acl: None,
        group_prefixes: Vec::new(),
        bidir: false,
        override_dynamic: false,
    });
    vrf_mc1.msdp = Some(MsdpVrfConfig {
        originator_id: Some("Loopback0".to_string()),
        peers: vec![MsdpPeer {
            peer_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            connect_source: Some("Loopback0".to_string()),
            mesh_group: None,
            sa_filter_in: None,
            sa_filter_out: None,
            default_peer: false,
            password: None,
        }],
    });
    mc1.vrfs.insert(DEFAULT_VRF.to_string(), vrf_mc1);

    let mc2 = r2.neutral.multicast_mut();
    mc2.interfaces.insert(
        "Ethernet1".to_string(),
        InterfaceMulticastConfig {
            pim_mode: Some(PimMode::Sparse),
            ..InterfaceMulticastConfig::default()
        },
    );
    mc2.vrfs.insert(
        DEFAULT_VRF.to_string(),
        VrfMulticastConfig {
            enabled: true,
            ..VrfMulticastConfig::default()
        },
    );

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "r1", "Ethernet1", "r2", "Ethernet1");

    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    snap.insert_devices([(r1_name, r1), (r2_name, r2)]);

    let topo = snap.synthesize();
    assert!(
        !topo.down_ipsec_tunnels.is_empty(),
        "precondition: Tunnel99 must be synthesized as a down IPsec tunnel"
    );

    let graph = build_visual_graph_from_cached(
        &snap,
        &topo,
        None,
        &GraphOptions {
            lens: Lens::VrfEvpnMulticast,
            ..GraphOptions::default()
        },
    );

    // 1. VXLAN deduplicated to 1 bidirectional edge (bundle_count == 1)
    let vxlan_edges: Vec<_> = graph
        .edges
        .iter()
        .filter(|e| e.protocol == "vxlan")
        .collect();
    assert_eq!(vxlan_edges.len(), 1);
    assert!(vxlan_edges[0].bidirectional);
    assert_eq!(vxlan_edges[0].bundle_count, 1);

    // 2. Down IPsec tunnel surfaced as EdgeStatus::Down
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.protocol == "tunnel" && e.status == EdgeStatus::Down),
        "expected down IPsec tunnel edge in VrfEvpnMulticast: {:?}",
        graph.edges
    );

    // 3. Multicast PIM, RP, and MSDP edges present
    assert!(
        graph.edges.iter().any(|e| e.protocol == "pim"),
        "expected PIM adjacency edge: {:?}",
        graph.edges
    );
    assert!(
        graph.edges.iter().any(|e| e.protocol == "pim_rp"),
        "expected PIM RP edge: {:?}",
        graph.edges
    );
    assert!(
        graph.edges.iter().any(|e| e.protocol == "msdp"),
        "expected MSDP peering edge: {:?}",
        graph.edges
    );
}

#[test]
fn security_nat_lens_surfaces_zone_policy_down_ipsec_and_inline_nfv_chain() {
    let (lan_name, mut lan) = make_device("lan-r1");
    let (fw_name, mut fw) = make_device("fw1");
    let (wan_name, mut wan) = make_device("wan-r1");

    add_routed_v4(&mut lan, "Ethernet1", Ipv4Addr::new(10, 1, 0, 1), 30);
    add_routed_v4(&mut wan, "Ethernet1", Ipv4Addr::new(10, 1, 0, 2), 30);

    fw.neutral
        .interfaces
        .insert("Ethernet1".to_string(), NeutralInterface::new("Ethernet1"));
    fw.neutral
        .interfaces
        .insert("Ethernet2".to_string(), NeutralInterface::new("Ethernet2"));
    fw.neutral.interfaces.insert(
        "Tunnel50".to_string(),
        NeutralInterface {
            tunnel: Some(Box::new(TunnelConfig {
                mode: Some(TunnelMode::IpsecIpv4),
                source_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
                destination_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
                ipsec_profile: Some("site-vpn".to_string()),
                ..TunnelConfig::default()
            })),
            ..NeutralInterface::new("Tunnel50")
        },
    );
    add_routed_v4(&mut fw, "Loopback0", Ipv4Addr::new(198, 51, 100, 1), 32);

    let mut sec = SecurityConfig::default();
    sec.security_zones.insert(
        "trust".to_string(),
        SecurityZone::new("trust").with_interface("Ethernet1"),
    );
    sec.security_zones.insert(
        "untrust".to_string(),
        SecurityZone::new("untrust").with_interface("Ethernet2"),
    );
    sec.zone_policies.push(
        ZonePolicyRule::new("allow-web", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .into(),
    );
    sec.zone_policies.push(
        ZonePolicyRule::new("deny-all", AclAction::Deny)
            .with_src_zone("trust")
            .with_dst_zone("untrust")
            .into(),
    );
    fw.neutral.security = Some(std::sync::Arc::new(sec));

    fw.neutral
        .switching_mut()
        .transparent_bridges
        .push(TransparentBridgeChain::new(
            "ips-inline",
            "Ethernet1",
            "Ethernet2",
        ));

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "lan-r1", "Ethernet1", "fw1", "Ethernet1");
    connect_l1(&mut l1, "fw1", "Ethernet2", "wan-r1", "Ethernet1");

    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    snap.insert_devices([(lan_name, lan), (fw_name, fw), (wan_name, wan)]);

    let topo = snap.synthesize();
    let graph = build_visual_graph_from_cached(
        &snap,
        &topo,
        None,
        &GraphOptions {
            lens: Lens::SecurityNat,
            ..GraphOptions::default()
        },
    );

    let zp_edge = graph
        .edges
        .iter()
        .find(|e| e.protocol == "zone_policy")
        .expect("expected zone_policy edge in SecurityNat lens");
    assert_eq!(
        zp_edge.metadata.get("permit_rules").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        zp_edge.metadata.get("deny_rules").map(String::as_str),
        Some("1")
    );

    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.protocol == "tunnel" && e.status == EdgeStatus::Down),
        "expected down IPsec tunnel edge in SecurityNat lens: {:?}",
        graph.edges
    );

    assert!(
        graph.edges.iter().any(|e| e.protocol == "inline_nfv_chain"),
        "expected inline_nfv_chain edges in SecurityNat lens: {:?}",
        graph.edges
    );
}

#[test]
fn l3_routing_lens_surfaces_bgp_rfc5549_interface_neighbors() {
    let (spine_name, mut spine) = make_device("spine-1");
    let (leaf_name, mut leaf) = make_device("leaf-1");

    let mut s_if = NeutralInterface::new("Ethernet1");
    s_if.l3_mut().ipv4_forwarding_enabled = true;
    spine
        .neutral
        .interfaces
        .insert("Ethernet1".to_string(), s_if);

    let mut l_if = NeutralInterface::new("Ethernet1");
    l_if.l3_mut().ipv4_forwarding_enabled = true;
    leaf.neutral
        .interfaces
        .insert("Ethernet1".to_string(), l_if);

    let mut s_bgp = BgpProcess {
        local_as: 65001,
        vrf: DEFAULT_VRF.to_string(),
        ..BgpProcess::default()
    };
    s_bgp.interface_neighbors.insert(
        "Ethernet1".to_string(),
        BgpInterfaceNeighbor {
            interface: "Ethernet1".to_string(),
            peer_group: None,
            remote_as: None,
            remote_as_external: true,
            extended_nexthop: true,
            enabled: Some(true),
        },
    );
    std::sync::Arc::make_mut(&mut spine.neutral.routing)
        .bgp_processes
        .push(s_bgp);

    let mut l_bgp = BgpProcess {
        local_as: 65101,
        vrf: DEFAULT_VRF.to_string(),
        ..BgpProcess::default()
    };
    l_bgp.interface_neighbors.insert(
        "Ethernet1".to_string(),
        BgpInterfaceNeighbor {
            interface: "Ethernet1".to_string(),
            peer_group: None,
            remote_as: None,
            remote_as_external: true,
            extended_nexthop: true,
            enabled: Some(true),
        },
    );
    std::sync::Arc::make_mut(&mut leaf.neutral.routing)
        .bgp_processes
        .push(l_bgp);

    let mut l1 = Layer1Topology::new();
    connect_l1(&mut l1, "spine-1", "Ethernet1", "leaf-1", "Ethernet1");

    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    snap.insert_devices([(spine_name, spine), (leaf_name, leaf)]);

    let topo = snap.synthesize();
    let graph = build_visual_graph_from_cached(
        &snap,
        &topo,
        None,
        &GraphOptions {
            lens: Lens::L3Routing,
            ..GraphOptions::default()
        },
    );

    let bgp_edge = graph
        .edges
        .iter()
        .find(|e| e.protocol == "bgp")
        .expect("expected RFC 5549 BGP unnumbered edge in L3Routing lens");
    assert_eq!(bgp_edge.status, EdgeStatus::Up);
    assert_eq!(
        bgp_edge.metadata.get("session_type").map(String::as_str),
        Some("rfc5549_unnumbered")
    );
}

#[test]
fn l2_domain_grouping_separates_disconnected_branches_reusing_same_vlan() {
    let (a1_name, mut a1) = make_device("branch-a-sw1");
    let (a2_name, mut a2) = make_device("branch-a-sw2");
    let (b1_name, mut b1) = make_device("branch-b-sw1");
    let (b2_name, mut b2) = make_device("branch-b-sw2");

    for sw in [&mut a1, &mut a2, &mut b1, &mut b2] {
        add_vlan(sw, 10);
        add_trunk(sw, "Ethernet1", 1, &[10]);
    }

    let mut l1 = Layer1Topology::new();
    connect_l1(
        &mut l1,
        "branch-a-sw1",
        "Ethernet1",
        "branch-a-sw2",
        "Ethernet1",
    );
    connect_l1(
        &mut l1,
        "branch-b-sw1",
        "Ethernet1",
        "branch-b-sw2",
        "Ethernet1",
    );

    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    snap.insert_devices([(a1_name, a1), (a2_name, a2), (b1_name, b1), (b2_name, b2)]);

    let topo = snap.synthesize();
    let graph = build_visual_graph_from_cached(
        &snap,
        &topo,
        None,
        &GraphOptions {
            lens: Lens::L2Stp,
            group_by: GroupBy::L2Domain,
            ..GraphOptions::default()
        },
    );

    let rank_of = |id: &str| -> (u16, &str) {
        let n = graph.nodes.iter().find(|n| n.id == id).expect("node");
        (n.group_rank, n.tier_label.as_str())
    };
    assert_eq!(rank_of("branch-a-sw1"), rank_of("branch-a-sw2"));
    assert_eq!(rank_of("branch-b-sw1"), rank_of("branch-b-sw2"));
    assert_ne!(
        rank_of("branch-a-sw1"),
        rank_of("branch-b-sw1"),
        "disconnected branches reusing VLAN 10 must NOT merge into the same L2 domain"
    );
}

#[test]
fn condense_leaf_fans_folds_clean_access_switches_and_pops_out_problem_leaves() {
    let (dist_name, mut dist) = make_device("dist-1");
    add_vlan(&mut dist, 10);

    let mut l1 = Layer1Topology::new();
    let mut devices = Vec::new();

    for i in 1..=8 {
        let name = format!("access-sw-{i:02}");
        let dist_if = format!("Ethernet{i}");
        add_trunk(&mut dist, &dist_if, 1, &[10]);

        let (sw_name, mut sw) = make_device(&name);
        add_vlan(&mut sw, 10);
        add_trunk(&mut sw, "Ethernet1", 1, &[10]);
        devices.push((sw_name, sw));
        connect_l1(&mut l1, "dist-1", &dist_if, &name, "Ethernet1");
    }

    let prob_name = "access-sw-bad";
    add_trunk(&mut dist, "Ethernet99", 10, &[10, 20]);
    let (p_name, mut prob_sw) = make_device(prob_name);
    add_vlan(&mut prob_sw, 10);
    add_vlan(&mut prob_sw, 20);
    add_trunk(&mut prob_sw, "Ethernet1", 20, &[10, 20]);
    devices.push((p_name, prob_sw));
    connect_l1(&mut l1, "dist-1", "Ethernet99", prob_name, "Ethernet1");

    devices.push((dist_name, dist));
    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    snap.insert_devices(devices);

    let topo = snap.synthesize();
    let graph = build_visual_graph_from_cached(
        &snap,
        &topo,
        None,
        &GraphOptions {
            lens: Lens::L2Stp,
            condense_leaf_fans: true,
            ..GraphOptions::default()
        },
    );

    let fan = graph
        .nodes
        .iter()
        .find(|n| n.kind == NodeKind::FoldedCohort && n.role == "leaf_fan")
        .expect("expected first-class leaf_fan FoldedCohort node");
    assert_eq!(fan.id, "fan:dist-1");
    assert_eq!(fan.folded_count, 8);
    assert_eq!(fan.folded_members.len(), 8);

    assert!(
        graph
            .nodes
            .iter()
            .any(|n| n.id == prob_name && n.kind == NodeKind::Device),
        "problem leaf must pop out of leaf fan: {:?}",
        graph.nodes
    );
}

#[test]
fn u16_group_rank_avoids_255_lane_collision_and_preserves_serde_compat() {
    let summaries: Vec<LazyDeviceSummary> = (0..300)
        .map(|i| LazyDeviceSummary {
            id: format!("site{i:03}-rtr-01"),
            platform: Some("CISCO_IOS".to_string()),
            site: format!("site{i:03}"),
            role: "router".to_string(),
        })
        .collect();

    let mut snap = NetworkSnapshot::new();
    snap.insert_devices(summaries.iter().map(|s| make_device(&s.id)));
    let topo = snap.synthesize();
    let graph = build_visual_graph_from_cached(
        &snap,
        &topo,
        None,
        &GraphOptions {
            lens: Lens::L1Interfaces,
            group_by: GroupBy::SitePod,
            expand_all: true,
            ..GraphOptions::default()
        },
    );

    let unique_ranks: BTreeSet<u16> = graph.nodes.iter().map(|n| n.group_rank).collect();
    assert_eq!(
        unique_ranks.len(),
        300,
        "300 distinct sites must produce 300 distinct u16 group_rank values without clamping at 255"
    );
    assert_eq!(unique_ranks.iter().copied().max(), Some(299));

    let mut sample_json = serde_json::to_value(&graph.nodes[0]).expect("serialize VisualNode");
    sample_json.as_object_mut().unwrap().remove("group_rank");
    let decoded: VisualNode =
        serde_json::from_value(sample_json).expect("legacy VisualNode JSON without group_rank");
    assert_eq!(decoded.group_rank, 0);

    let lazy = build_lazy_overview_graph(&summaries, &GraphOptions::default());
    assert!(!lazy.nodes.is_empty());
}

#[test]
fn flow_overlay_resolves_multi_token_hostnames_and_folded_members_via_anchor_index() {
    let mut meta_a = BTreeMap::new();
    meta_a.insert("site".to_string(), "prod-shrd".to_string());

    let cohort_site = VisualNode {
        id: "cohort:prod-shrd".to_string(),
        label: "prod-shrd (×12)".to_string(),
        kind: NodeKind::FoldedCohort,
        platform: Some("ARISTA_EOS".to_string()),
        role: "switch".to_string(),
        tier: 3,
        group_rank: 3,
        tier_label: "Leaf / Dist".to_string(),
        tier_reason: String::new(),
        site_pod: Some("prod-shrd".to_string()),
        cluster_id: None,
        x: 0.0,
        y: 0.0,
        epistemic_verdict: "proven".to_string(),
        unknown_count: 0,
        folded_count: 12,
        folded_members: Vec::new(),
        is_snowflake: false,
        snowflake_diffs: Vec::new(),
        metadata: meta_a,
    };

    let cohort_fan = VisualNode {
        id: "fan:dist-1".to_string(),
        label: "Leaf Fan dist-1 (×8)".to_string(),
        kind: NodeKind::FoldedCohort,
        platform: None,
        role: "leaf_fan".to_string(),
        tier: 4,
        group_rank: 4,
        tier_label: "Access".to_string(),
        tier_reason: String::new(),
        site_pod: None,
        cluster_id: None,
        x: 200.0,
        y: 0.0,
        epistemic_verdict: "proven".to_string(),
        unknown_count: 0,
        folded_count: 8,
        folded_members: vec!["ar-campus-acc-sw-01".to_string()],
        is_snowflake: false,
        snowflake_diffs: Vec::new(),
        metadata: BTreeMap::new(),
    };

    let graph = VisualGraph {
        lens: Lens::L3Routing,
        group_by: GroupBy::ArchitecturalLayer,
        layout_mode: hier_config_viz::LayoutMode::Hierarchical,
        include_mgmt: false,
        folded: true,
        auto_folded: true,
        coi_roots: Vec::new(),
        nodes: vec![cohort_site, cohort_fan],
        edges: Vec::new(),
        groups: Vec::new(),
        clusters: Vec::new(),
        string_table: Vec::new(),
        stats: hier_config_viz::VisualGraphStats::default(),
    };

    let input = FlowOverlayInput {
        forward_traces: vec![FlowBranchInput {
            disposition: Some("ACCEPTED".to_string()),
            hops: vec![
                FlowHopInput {
                    node: "ar-prod-shrd-lf-01".to_string(),
                    ..FlowHopInput::default()
                },
                FlowHopInput {
                    node: "ar-campus-acc-sw-01".to_string(),
                    ..FlowHopInput::default()
                },
            ],
        }],
        return_traces: Vec::new(),
        asymmetric_return: None,
    };

    let model = build_flow_overlay_model(&input, &graph);
    assert_eq!(model.forward_segments.len(), 1);
    assert_eq!(model.forward_segments[0].from_visual_id, "cohort:prod-shrd");
    assert_eq!(model.forward_segments[0].to_visual_id, "fan:dist-1");
    assert!(model.has_folded_transit);
}
