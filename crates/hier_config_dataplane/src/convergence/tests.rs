use super::epochs::verify_bgp_session_internal_with_index;
use super::overlay::{EpochOverlayView, EpochStateDigest, build_epoch_cycle_report};
use super::*;
use hier_config_ir::{
    BgpNeighbor, BgpProcess, InterfaceConfig, IpPrefix, Ipv4Prefix, NeutralConfig,
    NeutralDeviceConfig, ResidualConfig, StaticRoute, StaticRouteNextHop,
};
use hier_config_topology::{Layer1Topology, NodeInterface};

#[test]
fn fast_path_b_filter_free_multihop_ibgp_bfd_probes_udp_4784() {
    let mk_if = |name: &str, cidr: &str| {
        let mut iface = InterfaceConfig::new(name);
        iface
            .l3_mut()
            .ipv4_addresses
            .push(cidr.parse::<Ipv4Prefix>().expect("v4"));
        iface
    };
    let mk_sr = |pfx: &str, nh: &str| StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: pfx.parse::<IpPrefix>().expect("pfx"),
        next_hop: StaticRouteNextHop::Ip {
            address: nh.parse::<IpAddr>().expect("ip"),
        },
        admin_distance: None,
        tag: None,
        color: None,
        color2: None,
        as_path: Vec::new(),
        track_id: None,
        no_resolve: false,
    };

    let mut r1 = NeutralConfig::new();
    r1.interfaces
        .insert("Loopback0".into(), mk_if("Loopback0", "10.0.0.1/32"));
    r1.interfaces
        .insert("Ethernet1".into(), mk_if("Ethernet1", "10.0.12.1/30"));
    r1.routing_mut()
        .static_routes
        .push(mk_sr("10.0.0.3/32", "10.0.12.2"));
    let mut bgp1 = BgpProcess::new(65001);
    let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
    n1.remote_as = Some(65001);
    n1.update_source = Some("Loopback0".to_string());
    bgp1.neighbors.insert(n1.peer_ip, n1);
    r1.routing_mut().bgp_processes.push(bgp1);

    let mut r2 = NeutralConfig::new();
    r2.interfaces
        .insert("Ethernet1".into(), mk_if("Ethernet1", "10.0.12.2/30"));
    r2.interfaces
        .insert("Ethernet2".into(), mk_if("Ethernet2", "10.0.23.1/30"));
    r2.routing_mut()
        .static_routes
        .push(mk_sr("10.0.0.1/32", "10.0.12.1"));
    r2.routing_mut()
        .static_routes
        .push(mk_sr("10.0.0.3/32", "10.0.23.2"));

    let mut r3 = NeutralConfig::new();
    r3.interfaces
        .insert("Loopback0".into(), mk_if("Loopback0", "10.0.0.3/32"));
    r3.interfaces
        .insert("Ethernet1".into(), mk_if("Ethernet1", "10.0.23.2/30"));
    r3.routing_mut()
        .static_routes
        .push(mk_sr("10.0.0.1/32", "10.0.23.1"));
    let mut bgp3 = BgpProcess::new(65001);
    let mut n3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    n3.remote_as = Some(65001);
    n3.update_source = Some("Loopback0".to_string());
    bgp3.neighbors.insert(n3.peer_ip, n3);
    r3.routing_mut().bgp_processes.push(bgp3);

    let mut r1_dev = NeutralDeviceConfig::new(r1, ResidualConfig::default());
    r1_dev
        .vendor_ext_mut(hier_config_core::Platform::CiscoIos)
        .data_mut()
        .extra_attributes
        .insert("bgp_bfd:10.0.0.3".to_string(), "true".to_string());

    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("r1", "Ethernet1"),
        NodeInterface::new("r2", "Ethernet1"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("r2", "Ethernet2"),
        NodeInterface::new("r3", "Ethernet1"),
    );

    let snap = NetworkSnapshot::new()
        .with_device("r1", r1_dev)
        .with_device(
            "r2",
            NeutralDeviceConfig::new(r2, ResidualConfig::default()),
        )
        .with_device(
            "r3",
            NeutralDeviceConfig::new(r3, ResidualConfig::default()),
        )
        .with_layer1(l1);

    let dp = Dataplane::from_snapshot(&snap);
    let res_lines = ResidualLineIndex::from_snapshot(&snap);
    let index = BgpVerificationIndex::build(&snap, dp.topology(), &res_lines);
    assert!(
        index.snapshot_filter_free,
        "3-hop backbone snapshot must exercise filter-free Fast Path B"
    );
    let res = verify_bgp_session_internal_with_index(
        &snap,
        &dp,
        "r1",
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
        None,
        &BTreeMap::new(),
        Some(&index),
        None,
    );
    assert!(res.established);
    let bfd_check = res
        .checks
        .iter()
        .find(|c| c.name == "bfd_fate_sharing")
        .expect("bfd_fate_sharing check present");
    assert!(
        bfd_check.passed && bfd_check.detail.contains("UDP/4784"),
        "Fast Path B must track verified_max_hops > 1 and probe UDP/4784, got: {bfd_check:?}"
    );
}

#[test]
fn epoch_state_digest_detects_oscillation_cycle_and_flapping_elements() {
    let base = EpochStateDigest {
        active_tunnels: Vec::new(),
        computed_tunnel_mtus: BTreeMap::new(),
        active_sdwan: Vec::new(),
        blocked_igp_links: BTreeSet::new(),
        blocked_ospfv3_links: BTreeSet::new(),
        blocked_ospf_vlinks: BTreeSet::new(),
        ospf_sham_links: Vec::new(),
        blocked_bgp_sessions: BTreeSet::new(),
        blocked_vxlan_vteps: BTreeSet::new(),
        blocked_ldp_sessions: BTreeSet::new(),
        blocked_rsvp_links: BTreeSet::new(),
        blocked_pim_ifaces: BTreeSet::new(),
        blocked_msdp_peers: BTreeSet::new(),
        final_split_brains: Vec::new(),
    };

    let mut alt = base.clone();
    alt.active_tunnels.push(TunnelEdge {
        node1: NodeInterface::new("r1", "Tunnel0"),
        node2: NodeInterface::new("r2", "Tunnel0"),
        source_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        destination_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        tunnel_key: None,
        is_ipsec: false,
        ipsec_profile: None,
        vrf: DEFAULT_VRF.to_string(),
    });
    alt.blocked_bgp_sessions.insert((
        "r1".to_string(),
        DEFAULT_VRF.to_string(),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    ));
    assert_ne!(base, alt);

    let report = build_epoch_cycle_report(&[base, alt], 2);
    assert_eq!(report.cycle_length, 2);
    assert_eq!(
        report.flapping_tunnels,
        vec![
            ("r1".to_string(), "Tunnel0".to_string()),
            ("r2".to_string(), "Tunnel0".to_string()),
        ]
    );
    assert_eq!(
        report.flapping_bgp_sessions,
        vec![(
            "r1".to_string(),
            DEFAULT_VRF.to_string(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        )]
    );
}

#[test]
fn epoch_overlay_view_zero_clone_when_empty_and_overrides_down_tunnels_and_mtu() {
    let mut cfg = NeutralConfig::new();
    let tun0 = NeutralInterface::new("Tunnel0");
    let tun1 = NeutralInterface::new("Tunnel1");
    let mut tun2 = NeutralInterface::new("Tunnel2");
    tun2.mtu = Some(1350);
    cfg.interfaces.insert("Tunnel0".to_string(), tun0);
    cfg.interfaces.insert("Tunnel1".to_string(), tun1);
    cfg.interfaces.insert("Tunnel2".to_string(), tun2);
    let base =
        Arc::new(NetworkSnapshot::new().with_device("r1", NeutralDeviceConfig::from_model(cfg)));

    let empty = EpochOverlayView::default();
    assert!(empty.is_empty());
    let reused = empty.apply_to_snapshot(&base);
    assert!(
        Arc::ptr_eq(&base, &reused),
        "empty EpochOverlayView must reuse base snapshot without cloning"
    );

    let mut overlay = EpochOverlayView::default();
    overlay
        .down_tunnels
        .insert(("r1".to_string(), "Tunnel0".to_string()));
    overlay
        .computed_mtus
        .insert(("r1".to_string(), "Tunnel1".to_string()), 1476);
    overlay
        .computed_mtus
        .insert(("r1".to_string(), "Tunnel2".to_string()), 1476);
    assert!(overlay.is_iface_down("r1", "Tunnel0"));
    assert!(!overlay.is_iface_down("r1", "Tunnel1"));
    assert_eq!(overlay.effective_mtu("r1", "Tunnel1", None), Some(1476));
    assert_eq!(
        overlay.effective_mtu("r1", "Tunnel2", Some(1350)),
        Some(1350)
    );

    let applied = overlay.apply_to_snapshot(&base);
    assert!(!Arc::ptr_eq(&base, &applied));
    let dev = applied.device("r1").expect("r1");
    assert_eq!(dev.neutral.interfaces["Tunnel0"].enabled, Some(false));
    assert_eq!(dev.neutral.interfaces["Tunnel1"].mtu, Some(1476));
    assert_eq!(dev.neutral.interfaces["Tunnel2"].mtu, Some(1350));
}

#[test]
fn residual_line_index_precomputes_once_and_detects_bgp_and_isis_hints() {
    let raw = "\
router bgp 65001
 neighbor 10.0.0.2 transport connection-mode passive
 neighbor 10.0.0.2 ttl-security hops 3
 neighbor 10.0.0.2 fall-over bfd
router isis CORE
 no hello padding
";
    let tree = hier_config_core::tree::Tree::from_str(hier_config_core::Platform::CiscoIos, raw)
        .expect("tree");
    let residual =
        ResidualConfig::from_unconsumed(&tree, &hier_config_ir::ConsumedNodes::default())
            .expect("residual");
    let dev = NeutralDeviceConfig::new(NeutralConfig::new(), residual);
    let snap = NetworkSnapshot::new().with_device("r1", dev);
    let idx = ResidualLineIndex::from_snapshot(&snap);
    let dev_ref = snap.device("r1").expect("r1");
    let lines = Some(idx.lines_for("r1"));
    let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    assert!(is_bgp_neighbor_passive(dev_ref, peer, lines));
    assert_eq!(bgp_neighbor_ttl_security(dev_ref, peer, lines), Some(3));
    assert!(bgp_neighbor_bfd_enabled(dev_ref, peer, lines));
    assert!(isis_hello_padding_disabled(dev_ref, "Ethernet1", lines));
    assert!(idx.lines_for("nonexistent").is_empty());
}
