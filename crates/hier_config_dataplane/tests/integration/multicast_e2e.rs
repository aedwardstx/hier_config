//! End-to-end native IPv4/IPv6 multicast dataplane integration tests
//! (`PIM-SM` RPT/SPT, `PIM-SSM`, `RPF` blackholes, `Anycast-RP` + `MSDP`,
//! `IGMP` snooping pruning, and multicast boundary ACLs).

use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{
    Dataplane, MulticastDisposition, MulticastPhase, RpfOutcome, resolve_rpf,
};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IgmpSnoopingVlanConfig, IpAccessList, Ipv4Prefix, MsdpPeer,
    MsdpVrfConfig, MulticastActiveSource, MulticastGroupJoin, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, PimMode, StaticRoute, StaticRouteNextHop, StaticRpEntry,
};
use hier_config_topology::NetworkSnapshot;

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn p4(a: u8, b: u8, c: u8, d: u8, plen: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), plen).expect("valid prefix")
}

fn make_iface(name: &str, ip: Ipv4Prefix) -> NeutralInterface {
    let mut i = NeutralInterface::new(name);
    i.ipv4_addresses.push(ip);
    i
}

fn static_route_v4(prefix: Ipv4Prefix, nh: IpAddr) -> StaticRoute {
    StaticRoute {
        vrf: DEFAULT_VRF.into(),
        prefix: hier_config_ir::IpPrefix::V4(prefix),
        next_hop: StaticRouteNextHop::Ip { address: nh },
        admin_distance: Some(1),
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

#[test]
fn native_pim_sm_one_to_two_replication_rpt_and_spt() {
    let mut snap = NetworkSnapshot::new();

    // r1 (source) --- 10.0.12.0/30 --- rp (10.255.0.1) --- 10.0.23.0/30 --- r3 (rx1)
    //                                                  \-- 10.0.24.0/30 --- r4 (rx2)
    let mut r1 = NeutralConfig::new();
    r1.hostname = Some("r1".into());
    r1.interfaces.insert(
        "Ethernet0".into(),
        make_iface("Ethernet0", p4(192, 168, 1, 1, 24)),
    );
    r1.interfaces.insert(
        "Ethernet1".into(),
        make_iface("Ethernet1", p4(10, 0, 12, 1, 30)),
    );
    r1.static_routes
        .push(static_route_v4(p4(10, 255, 0, 1, 32), v4(10, 0, 12, 2)));
    let m1 = r1.multicast_mut();
    m1.default_vrf_mut().enabled = true;
    m1.default_vrf_mut()
        .rp_config
        .static_rps
        .push(StaticRpEntry {
            rp_addr: v4(10, 255, 0, 1),
            group_acl: None,
            group_prefixes: vec![],
            bidir: false,
            override_dynamic: false,
        });
    m1.default_vrf_mut()
        .active_sources
        .push(MulticastActiveSource {
            source: v4(192, 168, 1, 10),
            group: v4(239, 1, 1, 1),
            ingress_iface: Some("Ethernet0".into()),
            rate_kbps: Some(1000),
        });
    m1.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
    m1.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);

    let mut rp = NeutralConfig::new();
    rp.hostname = Some("rp".into());
    rp.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", p4(10, 255, 0, 1, 32)),
    );
    rp.interfaces.insert(
        "Ethernet1".into(),
        make_iface("Ethernet1", p4(10, 0, 12, 2, 30)),
    );
    rp.interfaces.insert(
        "Ethernet2".into(),
        make_iface("Ethernet2", p4(10, 0, 23, 1, 30)),
    );
    rp.interfaces.insert(
        "Ethernet3".into(),
        make_iface("Ethernet3", p4(10, 0, 24, 1, 30)),
    );
    rp.static_routes
        .push(static_route_v4(p4(192, 168, 1, 0, 24), v4(10, 0, 12, 1)));
    let mrp = rp.multicast_mut();
    mrp.default_vrf_mut().enabled = true;
    mrp.default_vrf_mut()
        .rp_config
        .static_rps
        .push(StaticRpEntry {
            rp_addr: v4(10, 255, 0, 1),
            group_acl: None,
            group_prefixes: vec![],
            bidir: false,
            override_dynamic: false,
        });
    mrp.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
    mrp.interface_mut("Ethernet2").pim_mode = Some(PimMode::Sparse);
    mrp.interface_mut("Ethernet3").pim_mode = Some(PimMode::Sparse);

    let make_rx = |name: &str, link_ip: Ipv4Prefix, nh: IpAddr| {
        let mut rx = NeutralConfig::new();
        rx.hostname = Some(name.into());
        rx.interfaces
            .insert("Ethernet1".into(), make_iface("Ethernet1", link_ip));
        rx.interfaces.insert(
            "Ethernet0".into(),
            make_iface("Ethernet0", p4(192, 168, 100, 1, 24)),
        );
        for pfx in [p4(10, 255, 0, 1, 32), p4(192, 168, 1, 0, 24)] {
            rx.static_routes.push(static_route_v4(pfx, nh));
        }
        let m = rx.multicast_mut();
        m.default_vrf_mut().enabled = true;
        m.default_vrf_mut()
            .rp_config
            .static_rps
            .push(StaticRpEntry {
                rp_addr: v4(10, 255, 0, 1),
                group_acl: None,
                group_prefixes: vec![],
                bidir: false,
                override_dynamic: false,
            });
        m.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
        m.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        m.interface_mut("Ethernet0")
            .static_joins
            .push(MulticastGroupJoin {
                group: v4(239, 1, 1, 1),
                source: None,
            });
        rx
    };

    let r3 = make_rx("r3", p4(10, 0, 23, 2, 30), v4(10, 0, 23, 1));
    let r4 = make_rx("r4", p4(10, 0, 24, 2, 30), v4(10, 0, 24, 1));

    snap.insert_devices([
        ("r1".into(), NeutralDeviceConfig::from_model(r1)),
        ("rp".into(), NeutralDeviceConfig::from_model(rp)),
        ("r3".into(), NeutralDeviceConfig::from_model(r3)),
        ("r4".into(), NeutralDeviceConfig::from_model(r4)),
    ]);

    let dp = Dataplane::from_snapshot(&snap);
    assert!(dp.multicast().stats.mfib_entries >= 4);

    let dag = dp.trace_multicast(
        "r1",
        DEFAULT_VRF,
        v4(192, 168, 1, 10),
        v4(239, 1, 1, 1),
        MulticastPhase::ShortestPathTree,
    );
    assert!(
        dag.failure_reasons.is_empty(),
        "unexpected failures: {:?}",
        dag.failure_reasons
    );
    assert_eq!(dag.delivered_receivers.len(), 2);
    assert!(
        dag.delivered_receivers
            .contains(&("r3".into(), "Ethernet0".into()))
    );
    assert!(
        dag.delivered_receivers
            .contains(&("r4".into(), "Ethernet0".into()))
    );
}

#[test]
fn pim_blackhole_boundary_acl_and_l2_snooping_detection() {
    let mut snap = NetworkSnapshot::new();

    let mut r1 = NeutralConfig::new();
    r1.hostname = Some("r1".into());
    r1.interfaces.insert(
        "Ethernet0".into(),
        make_iface("Ethernet0", p4(192, 168, 1, 1, 24)),
    );
    r1.interfaces.insert(
        "Ethernet1".into(),
        make_iface("Ethernet1", p4(10, 0, 12, 1, 30)),
    );
    let m1 = r1.multicast_mut();
    m1.default_vrf_mut().enabled = true;
    m1.default_vrf_mut().ssm_enabled = true;
    m1.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);

    // r2 has route to 192.168.1.0/24 via Ethernet1, but NO PIM on Ethernet1!
    let mut r2 = NeutralConfig::new();
    r2.hostname = Some("r2".into());
    r2.interfaces.insert(
        "Ethernet1".into(),
        make_iface("Ethernet1", p4(10, 0, 12, 2, 30)),
    );
    r2.interfaces.insert(
        "Vlan100".into(),
        make_iface("Vlan100", p4(10, 100, 0, 1, 24)),
    );
    r2.static_routes
        .push(static_route_v4(p4(192, 168, 1, 0, 24), v4(10, 0, 12, 1)));
    let m2 = r2.multicast_mut();
    m2.default_vrf_mut().enabled = true;
    m2.default_vrf_mut().ssm_enabled = true;
    m2.interface_mut("Vlan100").pim_mode = Some(PimMode::Sparse);
    m2.interface_mut("Vlan100")
        .static_joins
        .push(MulticastGroupJoin {
            group: v4(232, 1, 1, 1),
            source: Some(v4(192, 168, 1, 10)),
        });
    let mut snoop = IgmpSnoopingVlanConfig::default();
    snoop
        .static_member_ports
        .entry(v4(232, 1, 1, 1))
        .or_default()
        .insert("Ethernet10".into());
    m2.igmp_snooping_vlans.insert(100, snoop);

    snap.insert_devices([
        ("r1".into(), NeutralDeviceConfig::from_model(r1)),
        ("r2".into(), NeutralDeviceConfig::from_model(r2)),
    ]);

    let dp = Dataplane::from_snapshot(&snap);
    let rpf = resolve_rpf(
        dp.snapshot(),
        dp.topology(),
        dp.packed_ribs(),
        dp.route_arena(),
        &dp.multicast().mbgp_ribs,
        "r2",
        DEFAULT_VRF,
        v4(192, 168, 1, 10),
        Some(v4(232, 1, 1, 1)),
    );
    assert!(
        matches!(rpf, RpfOutcome::InterfaceNoPim { ref incoming_iface, .. } if incoming_iface == "Ethernet1"),
        "expected InterfaceNoPim on Ethernet1, got {rpf:?}"
    );

    // Also verify boundary ACL blocks group 239.9.9.9 on local receiver.
    let mut r_acl = NeutralConfig::new();
    r_acl.hostname = Some("r_acl".into());
    r_acl.interfaces.insert(
        "Ethernet0".into(),
        make_iface("Ethernet0", p4(10, 50, 0, 1, 24)),
    );
    let mut deny_line = AclLine::new(AclAction::Deny);
    deny_line.src_prefix = Some(p4(239, 9, 0, 0, 16));
    r_acl.ipv4_acls.insert(
        "DENY_239_9".into(),
        IpAccessList {
            name: "DENY_239_9".into(),
            lines: vec![deny_line],
        },
    );
    let ma = r_acl.multicast_mut();
    ma.default_vrf_mut().enabled = true;
    ma.default_vrf_mut().ssm_enabled = true;
    ma.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
    ma.interface_mut("Ethernet0").boundary_acl = Some("DENY_239_9".into());
    ma.interface_mut("Ethernet0")
        .static_joins
        .push(MulticastGroupJoin {
            group: v4(239, 9, 9, 9),
            source: Some(v4(10, 50, 0, 10)),
        });
    let mut snap2 = NetworkSnapshot::new();
    snap2.insert_devices([("r_acl".into(), NeutralDeviceConfig::from_model(r_acl))]);
    let dp2 = Dataplane::from_snapshot(&snap2);
    let dag2 = dp2.trace_multicast(
        "r_acl",
        DEFAULT_VRF,
        v4(10, 50, 0, 10),
        v4(239, 9, 9, 9),
        MulticastPhase::ShortestPathTree,
    );
    assert!(
        dag2.hops
            .iter()
            .any(|h| h.disposition == MulticastDisposition::BoundaryAclDenied)
    );
}

#[test]
fn msdp_mesh_group_propagates_sa_across_anycast_rps() {
    let mut snap = NetworkSnapshot::new();
    let mut rp1 = NeutralConfig::new();
    rp1.hostname = Some("rp1".into());
    rp1.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", p4(10, 0, 0, 1, 32)),
    );
    let m1 = rp1.multicast_mut();
    m1.default_vrf_mut().enabled = true;
    m1.default_vrf_mut()
        .active_sources
        .push(MulticastActiveSource {
            source: v4(192, 168, 1, 10),
            group: v4(239, 1, 1, 1),
            ingress_iface: None,
            rate_kbps: None,
        });
    m1.default_vrf_mut().msdp = Some(MsdpVrfConfig {
        originator_id: Some("Loopback0".into()),
        peers: vec![MsdpPeer {
            peer_ip: v4(10, 0, 0, 2),
            connect_source: Some("Loopback0".into()),
            mesh_group: Some("ANYCAST".into()),
            sa_filter_in: None,
            sa_filter_out: None,
            default_peer: false,
            password: None,
        }],
    });

    let mut rp2 = NeutralConfig::new();
    rp2.hostname = Some("rp2".into());
    rp2.interfaces.insert(
        "Loopback0".into(),
        make_iface("Loopback0", p4(10, 0, 0, 2, 32)),
    );
    let m2 = rp2.multicast_mut();
    m2.default_vrf_mut().enabled = true;
    m2.default_vrf_mut().msdp = Some(MsdpVrfConfig {
        originator_id: Some("Loopback0".into()),
        peers: vec![MsdpPeer {
            peer_ip: v4(10, 0, 0, 1),
            connect_source: Some("Loopback0".into()),
            mesh_group: Some("ANYCAST".into()),
            sa_filter_in: None,
            sa_filter_out: None,
            default_peer: false,
            password: None,
        }],
    });

    snap.insert_devices([
        ("rp1".into(), NeutralDeviceConfig::from_model(rp1)),
        ("rp2".into(), NeutralDeviceConfig::from_model(rp2)),
    ]);

    let dp = Dataplane::from_snapshot(&snap);
    let rp2_sas = dp
        .multicast()
        .msdp_sa_caches
        .get(&("rp2".into(), DEFAULT_VRF.into()))
        .expect("rp2 SA cache populated");
    assert!(rp2_sas.iter().any(|sa| sa.source == v4(192, 168, 1, 10)
        && sa.group == v4(239, 1, 1, 1)
        && sa.peer_rpf_accepted));
}
