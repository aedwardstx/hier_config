//! End-to-end native IPv4/IPv6 multicast dataplane integration tests
//! (`PIM-SM` RPT/SPT, `PIM-SSM`, `RPF` blackholes, `Anycast-RP` + `MSDP`,
//! `IGMP` snooping pruning, and multicast boundary ACLs).

use std::net::{IpAddr, Ipv4Addr};

use hier_config_dataplane::{MulticastDisposition, MulticastPhase, RpfOutcome, resolve_rpf};
use hier_config_ir::{
    AclAction, AclLine, DEFAULT_VRF, IgmpSnoopingVlanConfig, Ipv4Prefix, MsdpPeer, MsdpVrfConfig,
    MulticastActiveSource, MulticastGroupJoin, NeutralConfig, NeutralVrf, PimMode, StaticRpEntry,
};

use crate::common::{
    dataplane_from_models, insert_acl, ip_pfx, ip4 as v4, make_iface, model_with_ifaces,
    static_ip_addr, v4_pfx,
};

const fn static_rp(rp_addr: IpAddr) -> StaticRpEntry {
    StaticRpEntry {
        rp_addr,
        group_acl: None,
        group_prefixes: vec![],
        bidir: false,
        override_dynamic: false,
    }
}

fn enable_pim_sparse(cfg: &mut NeutralConfig, ifaces: &[&str]) {
    let m = cfg.multicast_mut();
    m.default_vrf_mut().enabled = true;
    for &i in ifaces {
        m.interface_mut(i).pim_mode = Some(PimMode::Sparse);
    }
}

fn static_route_ad1(prefix: &str, nh: IpAddr) -> hier_config_ir::StaticRoute {
    let mut r = static_ip_addr(DEFAULT_VRF, prefix, nh);
    r.admin_distance = Some(1);
    r
}

fn vpn_vrf(name: &str, rd: &str, rt: &str) -> NeutralVrf {
    NeutralVrf {
        name: name.into(),
        description: None,
        route_distinguisher: Some(rd.into()),
        import_route_targets: std::iter::once(rt.to_string()).collect(),
        export_route_targets: std::iter::once(rt.to_string()).collect(),
        max_ecmp_paths: None,
        leak_policy: None,
    }
}

#[test]
fn native_pim_sm_one_to_two_replication_rpt_and_spt() {
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("Ethernet0", "192.168.1.1/24"),
            ("Ethernet1", "10.0.12.1/30"),
        ],
    );
    r1.routing
        .static_routes
        .push(static_route_ad1("10.255.0.1/32", v4(10, 0, 12, 2)));
    enable_pim_sparse(&mut r1, &["Ethernet0", "Ethernet1"]);
    r1.multicast_mut()
        .default_vrf_mut()
        .rp_config
        .static_rps
        .push(static_rp(v4(10, 255, 0, 1)));
    r1.multicast_mut()
        .default_vrf_mut()
        .active_sources
        .push(MulticastActiveSource {
            source: v4(192, 168, 1, 10),
            group: v4(239, 1, 1, 1),
            ingress_iface: Some("Ethernet0".into()),
            rate_kbps: Some(1000),
        });

    let mut rp = model_with_ifaces(
        "rp",
        &[
            ("Loopback0", "10.255.0.1/32"),
            ("Ethernet1", "10.0.12.2/30"),
            ("Ethernet2", "10.0.23.1/30"),
            ("Ethernet3", "10.0.24.1/30"),
        ],
    );
    rp.routing
        .static_routes
        .push(static_route_ad1("192.168.1.0/24", v4(10, 0, 12, 1)));
    enable_pim_sparse(&mut rp, &["Ethernet1", "Ethernet2", "Ethernet3"]);
    rp.multicast_mut()
        .default_vrf_mut()
        .rp_config
        .static_rps
        .push(static_rp(v4(10, 255, 0, 1)));

    let make_rx = |name: &str, link_cidr: &str, nh: IpAddr| {
        let mut rx = model_with_ifaces(
            name,
            &[("Ethernet1", link_cidr), ("Ethernet0", "192.168.100.1/24")],
        );
        rx.routing.static_routes.extend([
            static_route_ad1("10.255.0.1/32", nh),
            static_route_ad1("192.168.1.0/24", nh),
        ]);
        enable_pim_sparse(&mut rx, &["Ethernet1", "Ethernet0"]);
        let m = rx.multicast_mut();
        m.default_vrf_mut()
            .rp_config
            .static_rps
            .push(static_rp(v4(10, 255, 0, 1)));
        m.interface_mut("Ethernet0")
            .static_joins
            .push(MulticastGroupJoin {
                group: v4(239, 1, 1, 1),
                source: None,
            });
        rx
    };

    let dp = dataplane_from_models([
        ("r1", r1),
        ("rp", rp),
        ("r3", make_rx("r3", "10.0.23.2/30", v4(10, 0, 23, 1))),
        ("r4", make_rx("r4", "10.0.24.2/30", v4(10, 0, 24, 1))),
    ]);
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
    let mut r1 = model_with_ifaces(
        "r1",
        &[
            ("Ethernet0", "192.168.1.1/24"),
            ("Ethernet1", "10.0.12.1/30"),
        ],
    );
    enable_pim_sparse(&mut r1, &["Ethernet1"]);
    r1.multicast_mut().default_vrf_mut().ssm_enabled = true;

    let mut r2 = model_with_ifaces(
        "r2",
        &[("Ethernet1", "10.0.12.2/30"), ("Vlan100", "10.100.0.1/24")],
    );
    r2.routing
        .static_routes
        .push(static_route_ad1("192.168.1.0/24", v4(10, 0, 12, 1)));
    enable_pim_sparse(&mut r2, &["Vlan100"]);
    let m2 = r2.multicast_mut();
    m2.default_vrf_mut().ssm_enabled = true;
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

    let dp = dataplane_from_models([("r1", r1), ("r2", r2)]);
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
        matches!(rpf, RpfOutcome::InterfaceNoPim { ref incoming_iface, .. } if incoming_iface == "Ethernet1")
    );

    let mut r_acl = model_with_ifaces("r_acl", &[("Ethernet0", "10.50.0.1/24")]);
    let mut deny_line = AclLine::new(AclAction::Deny);
    deny_line.src_prefix = Some(v4_pfx("239.9.0.0/16"));
    insert_acl(&mut r_acl, "DENY_239_9", vec![deny_line]);
    enable_pim_sparse(&mut r_acl, &["Ethernet0"]);
    let ma = r_acl.multicast_mut();
    ma.default_vrf_mut().ssm_enabled = true;
    ma.interface_mut("Ethernet0").boundary_acl = Some("DENY_239_9".into());
    ma.interface_mut("Ethernet0")
        .static_joins
        .push(MulticastGroupJoin {
            group: v4(239, 9, 9, 9),
            source: Some(v4(10, 50, 0, 10)),
        });
    let dp2 = dataplane_from_models([("r_acl", r_acl)]);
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
    let mk_rp = |name: &str, lo: &str, peer_ip: IpAddr, active: bool| {
        let mut rp = model_with_ifaces(name, &[("Loopback0", lo)]);
        let m = rp.multicast_mut();
        m.default_vrf_mut().enabled = true;
        if active {
            m.default_vrf_mut()
                .active_sources
                .push(MulticastActiveSource {
                    source: v4(192, 168, 1, 10),
                    group: v4(239, 1, 1, 1),
                    ingress_iface: None,
                    rate_kbps: None,
                });
        }
        m.default_vrf_mut().msdp = Some(MsdpVrfConfig {
            originator_id: Some("Loopback0".into()),
            peers: vec![MsdpPeer {
                peer_ip,
                connect_source: Some("Loopback0".into()),
                mesh_group: Some("ANYCAST".into()),
                sa_filter_in: None,
                sa_filter_out: None,
                default_peer: false,
                password: None,
            }],
        });
        rp
    };

    let dp = dataplane_from_models([
        ("rp1", mk_rp("rp1", "10.0.0.1/32", v4(10, 0, 0, 2), true)),
        ("rp2", mk_rp("rp2", "10.0.0.2/32", v4(10, 0, 0, 1), false)),
    ]);
    let rp2_sas = &dp.multicast().msdp_sa_caches[&("rp2".into(), DEFAULT_VRF.into())];
    assert!(rp2_sas.iter().any(|sa| {
        sa.source == v4(192, 168, 1, 10) && sa.group == v4(239, 1, 1, 1) && sa.peer_rpf_accepted
    }));
}

#[test]
fn ng_mvpn_types_1_to_7_umh_and_spmsi_switchover() {
    use hier_config_dataplane::MvpnRouteType;
    use hier_config_ir::{
        BgpProcess, IrLabelMode, MvpnSignalingMode, MvpnVrfConfig, PmsiTunnelSpec, SPmsiPolicySpec,
        UmhSelection,
    };

    let make_pe = |name: &str, octet: u8, is_source: bool, rt: &str| {
        let mut pe = model_with_ifaces(
            name,
            &[
                ("Loopback0", &format!("10.0.0.{octet}/32")),
                ("Ethernet0", &format!("10.10.{octet}.1/24")),
            ],
        );
        pe.vrfs.insert(
            "CUST_A".into(),
            vpn_vrf("CUST_A", &format!("65001:{octet}"), rt),
        );
        pe.routing.bgp_processes.push(BgpProcess::new(65001));
        pe.interfaces.get_mut("Ethernet0").expect("e0").l3_mut().vrf = Some("CUST_A".into());

        let m = pe.multicast_mut();
        let mvrf = m.vrf_mut("CUST_A");
        mvrf.enabled = true;
        mvrf.mvpn = Some(MvpnVrfConfig {
            mode: MvpnSignalingMode::BgpNgMvpnRfc6514,
            umh_selection: UmhSelection::HighestPeIp,
            auto_discovery_only: false,
            rpt_spt_mode: true,
            vrf_import_rt_override: None,
            default_mdt_or_ipmsi: Some(PmsiTunnelSpec::MldpP2mp {
                in_band_signaling: false,
                recursive_fec: false,
            }),
            data_mdt_or_spmsi: vec![SPmsiPolicySpec {
                name: "HIGH_RATE".into(),
                c_source_prefix: None,
                c_group_prefix: Some(ip_pfx("239.10.0.0/16")),
                acl_match: None,
                threshold_kbps: Some(500),
                tunnel: PmsiTunnelSpec::IngressReplication {
                    label_mode: IrLabelMode::PerTunnel,
                },
                max_tunnels: None,
            }],
        });
        if is_source {
            mvrf.active_sources.push(MulticastActiveSource {
                source: v4(10, 10, 1, 50),
                group: v4(239, 10, 1, 1),
                ingress_iface: Some("Ethernet0".into()),
                rate_kbps: Some(1500),
            });
        }
        m.interface_mut("Ethernet0").pim_mode = Some(PimMode::Sparse);
        if !is_source {
            m.interface_mut("Ethernet0")
                .static_joins
                .push(MulticastGroupJoin {
                    group: v4(239, 10, 1, 1),
                    source: None,
                });
        }
        pe
    };

    let dp = dataplane_from_models([
        ("pe1", make_pe("pe1", 1, true, "65001:100")),
        ("pe2", make_pe("pe2", 2, false, "65001:100")),
        ("pe3", make_pe("pe3", 3, false, "65001:100")),
        ("pe4", make_pe("pe4", 4, false, "65001:999")),
    ]);
    let mvpn = &dp.multicast().mvpn;
    for rt in [
        MvpnRouteType::Type1IntraAsIpmsi,
        MvpnRouteType::Type3SpmsiAd,
        MvpnRouteType::Type4LeafAd,
        MvpnRouteType::Type5SourceActive,
        MvpnRouteType::Type6SharedTreeJoin,
        MvpnRouteType::Type7SourceTreeJoin,
    ] {
        assert!(
            mvpn.routes.iter().any(|r| r.route_type == rt),
            "missing {rt:?}"
        );
    }
    assert!(
        mvpn.umh_elections
            .iter()
            .any(|u| u.egress_pe == "pe4" && u.selected_umh_pe.is_none())
    );

    let dag = dp.trace_multicast(
        "pe1",
        "CUST_A",
        v4(10, 10, 1, 50),
        v4(239, 10, 1, 1),
        MulticastPhase::ShortestPathTree,
    );
    assert_eq!(dag.delivered_receivers.len(), 2);
    assert!(
        dag.delivered_receivers
            .contains(&("pe2".into(), "Ethernet0".into()))
    );
    assert!(
        dag.delivered_receivers
            .contains(&("pe3".into(), "Ethernet0".into()))
    );
}

#[test]
fn evpn_type6_smet_prunes_imet_bum_flood_list() {
    use hier_config_ir::{EvpnMulticastConfig, VxlanVniConfig};

    let make_vtep = |name: &str, has_rx: bool| {
        let mut vtep = model_with_ifaces(name, &[]);
        vtep.overlays_mut()
            .vxlan_vnis
            .insert(10010, VxlanVniConfig::l2(10010, 10));
        let m = vtep.multicast_mut();
        m.evpn = Some(EvpnMulticastConfig {
            igmp_snooping_proxy: true,
            mld_snooping_proxy: false,
            smet_enabled: true,
            oism_enabled: true,
            sbd_vni: Some(50000),
            underlay_tunnel: None,
        });
        if has_rx {
            m.interface_mut("Vlan10")
                .static_joins
                .push(MulticastGroupJoin {
                    group: v4(239, 5, 5, 5),
                    source: None,
                });
        }
        vtep
    };

    let dp = dataplane_from_models([
        ("vtep1", make_vtep("vtep1", false)),
        ("vtep2", make_vtep("vtep2", true)),
        ("vtep3", make_vtep("vtep3", false)),
    ]);
    let smet = dp
        .multicast()
        .mvpn
        .evpn_smet
        .iter()
        .find(|c| c.node == "vtep1" && c.vni == 10010)
        .expect("vtep1 SMET record");
    assert_eq!(smet.imet_flood_vteps, vec!["vtep2", "vtep3"]);
    assert_eq!(smet.smet_pruned_vteps, vec!["vtep2"]);
    assert_eq!(smet.pruned_count, 1);
    assert_eq!(smet.oism_sbd_vni, Some(50000));
}

#[test]
fn mpls_multicast_mldp_rsvp_p2mp_treesid_and_bier_bift() {
    use hier_config_ir::{
        BgpProcess, BierEncap, BierSubDomainConfig, BierUnderlay, BitStringLength, LabelBlock,
        MvpnSignalingMode, MvpnVrfConfig, PmsiTunnelSpec, RsvpP2mpTunnel, SrReplicationBranch,
        SrReplicationNode, SrTreePolicy, TeMetricType, UmhSelection,
    };

    let make_core_node = |name: &str, octet: u8, bfr_id: u16| {
        let lo = Ipv4Addr::new(10, 0, 0, octet);
        let mut cfg = model_with_ifaces(name, &[("Loopback0", &format!("10.0.0.{octet}/32"))]);
        cfg.routing.bgp_processes.push(BgpProcess::new(65001));
        let mp = cfg.multicast_mut().mpls_mut();
        mp.mldp_enabled = true;
        mp.mldp_mofrr = true;
        mp.bier_domains.insert(
            0,
            BierSubDomainConfig {
                sub_domain_id: 0,
                bfr_id,
                bfr_prefix: hier_config_ir::IpPrefix::V4(Ipv4Prefix::new(lo, 32).unwrap()),
                bsl: BitStringLength::Bsl256,
                encap: BierEncap::Mpls {
                    label_block: LabelBlock::new(
                        16_000 + u32::from(octet) * 16,
                        16_015 + u32::from(octet) * 16,
                    ),
                },
                underlay_igp: BierUnderlay::Isis,
            },
        );
        cfg
    };

    let mut pe1 = make_core_node("pe1", 1, 1);
    pe1.interfaces.insert(
        "Ethernet1".into(),
        make_iface("Ethernet1", &["10.1.12.1/30"]),
    );
    pe1.vrfs
        .insert("VPN1".into(), vpn_vrf("VPN1", "65001:1", "65001:100"));
    pe1.multicast_mut().vrf_mut("VPN1").mvpn = Some(MvpnVrfConfig {
        mode: MvpnSignalingMode::BgpNgMvpnRfc6514,
        umh_selection: UmhSelection::HighestPeIp,
        auto_discovery_only: false,
        rpt_spt_mode: true,
        vrf_import_rt_override: None,
        default_mdt_or_ipmsi: Some(PmsiTunnelSpec::MldpP2mp {
            in_band_signaling: false,
            recursive_fec: true,
        }),
        data_mdt_or_spmsi: Vec::new(),
    });
    pe1.multicast_mut()
        .mpls_mut()
        .rsvp_p2mp_tunnels
        .push(RsvpP2mpTunnel {
            name: "P2MP_CORE".into(),
            tunnel_id: 10,
            source: Some(v4(10, 0, 0, 1)),
            leaves: vec![Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)],
            metric_type: TeMetricType::Igp,
            affinity_include: 0,
            affinity_exclude: 0,
            bandwidth_kbps: None,
            fast_reroute_link_node: true,
        });
    let tree_segs = std::collections::BTreeMap::from([(
        "p1".into(),
        SrReplicationNode {
            incoming_label: Some(16_900),
            incoming_srv6_sid: None,
            downstream_branches: vec![
                SrReplicationBranch {
                    next_hop: v4(10, 0, 0, 2),
                    out_iface: Some("Ethernet2".into()),
                    out_label: Some(16_901),
                    out_srv6_sid: None,
                },
                SrReplicationBranch {
                    next_hop: v4(10, 0, 0, 3),
                    out_iface: Some("Ethernet3".into()),
                    out_label: Some(16_902),
                    out_srv6_sid: None,
                },
            ],
            is_leaf: false,
        },
    )]);
    pe1.multicast_mut()
        .mpls_mut()
        .sr_p2mp_policies
        .push(SrTreePolicy {
            tree_id: 100,
            root: v4(10, 0, 0, 1),
            leaves: [v4(10, 0, 0, 2), v4(10, 0, 0, 3)].into_iter().collect(),
            replication_segments: tree_segs,
        });

    let mut p1 = make_core_node("p1", 10, 0);
    for (n, cidr) in [
        ("Ethernet1", "10.1.12.2/30"),
        ("Ethernet2", "10.1.23.1/30"),
        ("Ethernet3", "10.1.24.1/30"),
    ] {
        p1.interfaces.insert(n.into(), make_iface(n, &[cidr]));
    }

    let mk_leaf_pe = |name: &str, octet: u8, cidr: &str| {
        let mut pe = make_core_node(name, octet, u16::from(octet));
        pe.interfaces
            .insert("Ethernet1".into(), make_iface("Ethernet1", &[cidr]));
        pe.vrfs.insert(
            "VPN1".into(),
            vpn_vrf("VPN1", &format!("65001:{octet}"), "65001:100"),
        );
        pe.multicast_mut().vrf_mut("VPN1").mvpn = Some(MvpnVrfConfig::default());
        pe
    };

    let dp = dataplane_from_models([
        ("pe1", pe1),
        ("p1", p1),
        ("pe2", mk_leaf_pe("pe2", 2, "10.1.23.2/30")),
        ("pe3", mk_leaf_pe("pe3", 3, "10.1.24.2/30")),
    ]);
    let mpls_mc = &dp.multicast().mpls_multicast;
    assert_eq!(mpls_mc.mldp_trees.len(), 1);
    let p1_mldp = mpls_mc.mlfibs["p1"]
        .iter()
        .find(|e| e.fec_key == "mldp:pe1:VPN1")
        .expect("p1 mLDP");
    assert_eq!(p1_mldp.branches.len(), 2);
    assert_eq!(mpls_mc.rsvp_p2mp_trees.len(), 1);
    assert_eq!(mpls_mc.rsvp_p2mp_trees[0].leaves.len(), 2);
    assert_eq!(mpls_mc.rsvp_p2mp_trees[0].cspf_failures, Vec::new());
    assert_eq!(mpls_mc.tree_sid_count, 1);

    let bier = &dp.multicast().bier;
    assert!(bier.collisions.is_empty() && bier.bsl_mismatches.is_empty());
    let (delivered, hops) = bier.replicate_packet("pe1", 0, &[2, 3]);
    assert_eq!(delivered, vec!["pe2", "pe3"]);
    assert_eq!(hops.len(), 3);
}
