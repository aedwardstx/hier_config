//! Cross-platform roundtrip unit tests moved from `multicast_codecs`, `qos_codecs`,
//! and `hp_procurve` during the Wave B crate-splitting refactor so each sub-crate
//! stays free of cyclic dependencies on the `hier_config_codecs` facade.

use hier_config_codecs::{
    PlatformId, codec_for_platform, detect_platform_from_text, device_from_text,
    expand_procurve_port_list, lower_tree, render_tree,
};
use hier_config_core::{Platform, Tree};
use hier_config_ir::mpls::{LabelBlock, TeMetricType};
use hier_config_ir::multicast::{
    BierEncap, BierSubDomainConfig, BierUnderlay, BitStringLength, BsrCandidate,
    EvpnMulticastConfig, IgmpSnoopingVlanConfig, IgmpSsmMap, MbgpConfig, MbgpNeighbor,
    MplsMulticastConfig, MsdpPeer, MsdpVrfConfig, MulticastEcmpMode, MulticastGroupJoin,
    MvpnBgpConfig, MvpnBgpNeighbor, MvpnSignalingMode, MvpnVrfConfig, PimMode, PmsiTunnelSpec,
    RpCandidate, RpfLookupMode, RsvpP2mpTunnel, SPmsiPolicySpec, SptThreshold, SrReplicationBranch,
    SrReplicationNode, SrTreePolicy, StaticRpEntry, UmhSelection,
};
use hier_config_ir::primitives::{IpPrefix, Ipv4Prefix};
use hier_config_ir::schema::{NeutralConfig, SwitchportMode};
use hier_config_ir::{
    LoweringOptions, NeutralDeviceConfig, RenderMode, SecretValue, StpMode, lower_tree_with_codec,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

fn assert_strict_multicast_roundtrip(platform: Platform, model: &NeutralConfig) {
    let ndc = NeutralDeviceConfig::from_model(model.clone());
    let rendered = render_tree(&ndc, platform, RenderMode::Strict).expect("render");
    let text = rendered.tree.lines(rendered.tree.root, false).join("\n");
    let reparsed = Tree::from_str(platform, &text).expect("reparse");
    let re_lowered = lower_tree(&reparsed).expect("relower");
    assert!(
        re_lowered.residual.is_empty(),
        "unexpected residual on {platform:?}:\n{}",
        re_lowered
            .residual
            .tree
            .lines(re_lowered.residual.tree.root, false)
            .join("\n")
    );
    assert_eq!(
        re_lowered.neutral.multicast(),
        model.multicast(),
        "lower(emit(m)) != m on {platform:?}\nemitted:\n{text}"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn exhaustive_multicast_ir_fields_roundtrip_with_zero_silent_drops_on_ios() {
    let mut model = NeutralConfig::new();
    let mc = model.multicast_mut();

    let def = mc.default_vrf_mut();
    def.enabled = true;
    def.ipv6_enabled = true;
    def.rpf_lookup_mode = RpfLookupMode::MbgpFirst;
    def.multipath_mode = MulticastEcmpMode::SourceGroupHash;
    def.spt_switchover = SptThreshold::RateKbps(250);
    def.ssm_enabled = true;
    def.ssm_ranges_v4
        .push(Ipv4Prefix::new(Ipv4Addr::new(232, 10, 0, 0), 16).unwrap());
    def.rp_config.static_rps.push(StaticRpEntry {
        rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
        group_acl: Some("RP_ACL".into()),
        group_prefixes: vec![IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::new(239, 1, 0, 0), 16).unwrap(),
        )],
        bidir: true,
        override_dynamic: true,
    });
    def.rp_config.bsr_candidate = Some(BsrCandidate {
        source_iface: "Loopback0".into(),
        hash_mask_len: 30,
        priority: 120,
        scope_prefix: Some(IpPrefix::V4(
            Ipv4Prefix::new(Ipv4Addr::new(239, 0, 0, 0), 8).unwrap(),
        )),
    });
    def.rp_config.rp_candidates.push(RpCandidate {
        source_iface: "Loopback0".into(),
        group_acl: Some("RP_ACL".into()),
        group_prefixes: vec![],
        priority: 80,
        bidir: true,
        holdtime_secs: Some(150),
    });
    def.rp_config.embedded_rp_v6 = true;
    def.msdp = Some(MsdpVrfConfig {
        originator_id: Some("Loopback0".into()),
        peers: vec![MsdpPeer {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            connect_source: Some("Loopback0".into()),
            mesh_group: Some("MG1".into()),
            sa_filter_in: Some("SA_IN".into()),
            sa_filter_out: Some("SA_OUT".into()),
            default_peer: true,
            password: Some(SecretValue::new("msdp-key-99")),
        }],
    });

    let cust = mc.vrf_mut("CUST_FULL");
    cust.enabled = true;
    cust.mvpn = Some(MvpnVrfConfig {
        mode: MvpnSignalingMode::BgpNgMvpnRfc6514,
        umh_selection: UmhSelection::BgpSingleForwarder,
        auto_discovery_only: true,
        rpt_spt_mode: true,
        vrf_import_rt_override: Some("10.0.0.1:500".into()),
        default_mdt_or_ipmsi: Some(PmsiTunnelSpec::RsvpTeP2mp {
            template_name: "TMPL_CORE".into(),
        }),
        data_mdt_or_spmsi: vec![SPmsiPolicySpec {
            name: "CUSTOM_SPMSI".into(),
            c_source_prefix: Some(IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap(),
            )),
            c_group_prefix: Some(IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(239, 5, 0, 0), 16).unwrap(),
            )),
            acl_match: Some("HIGH_ACL".into()),
            threshold_kbps: Some(1000),
            tunnel: PmsiTunnelSpec::SrTreeSid { tree_id: 42 },
            max_tunnels: Some(16),
        }],
    });

    let icfg = mc.interface_mut("GigabitEthernet0/1");
    icfg.pim_mode = Some(PimMode::Sparse);
    icfg.pim_v6_mode = Some(PimMode::Bidir);
    icfg.dr_priority = 200;
    icfg.hello_interval_secs = 15;
    icfg.bfd_enabled = true;
    icfg.pim_auth_key = Some(SecretValue::new("pim-auth-77"));
    icfg.boundary_acl = Some("BND_ACL".into());
    icfg.ttl_threshold = 8;
    icfg.igmp_version = Some(3);
    icfg.mld_version = Some(2);
    icfg.static_joins.push(MulticastGroupJoin {
        group: IpAddr::V4(Ipv4Addr::new(232, 10, 1, 1)),
        source: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
    });
    icfg.ssm_maps.push(IgmpSsmMap {
        group_acl: "SSM_MAP".into(),
        source_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
    });

    let mut snoop = IgmpSnoopingVlanConfig {
        querier_enabled: true,
        querier_ip: Some(Ipv4Addr::new(10, 100, 0, 1)),
        immediate_leave: true,
        flood_unknown_multicast: false,
        ..Default::default()
    };
    snoop
        .static_mrouter_ifaces
        .insert("GigabitEthernet0/1".into());
    snoop
        .static_member_ports
        .entry(IpAddr::V4(Ipv4Addr::new(239, 1, 1, 1)))
        .or_default()
        .insert("GigabitEthernet0/2".into());
    mc.igmp_snooping_vlans.insert(100, snoop);

    let mut tree_segs = BTreeMap::new();
    tree_segs.insert(
        "p1".into(),
        SrReplicationNode {
            incoming_label: Some(16_900),
            incoming_srv6_sid: None,
            downstream_branches: vec![SrReplicationBranch {
                next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                out_iface: Some("Ethernet2".into()),
                out_label: Some(16_901),
                out_srv6_sid: None,
            }],
            is_leaf: false,
        },
    );
    mc.mpls = Some(MplsMulticastConfig {
        mldp_enabled: true,
        mldp_in_band: true,
        mldp_recursive_fec: true,
        mldp_mofrr: true,
        rsvp_p2mp_tunnels: vec![RsvpP2mpTunnel {
            name: "TMPL_CORE".into(),
            tunnel_id: 5,
            source: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            leaves: vec![Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 3)],
            metric_type: TeMetricType::Igp,
            affinity_include: 3,
            affinity_exclude: 4,
            bandwidth_kbps: Some(5000),
            fast_reroute_link_node: true,
        }],
        sr_p2mp_policies: vec![SrTreePolicy {
            tree_id: 42,
            root: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            leaves: std::iter::once(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))).collect(),
            replication_segments: tree_segs,
        }],
        bier_domains: std::iter::once((
            0,
            BierSubDomainConfig {
                sub_domain_id: 0,
                bfr_id: 1,
                bfr_prefix: IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 1), 32).unwrap()),
                bsl: BitStringLength::Bsl128,
                encap: BierEncap::Mpls {
                    label_block: LabelBlock::new(16_000, 16_015),
                },
                underlay_igp: BierUnderlay::Ospf,
            },
        ))
        .collect(),
    });

    mc.evpn = Some(EvpnMulticastConfig {
        igmp_snooping_proxy: true,
        mld_snooping_proxy: true,
        smet_enabled: true,
        oism_enabled: true,
        sbd_vni: Some(50000),
        underlay_tunnel: Some(PmsiTunnelSpec::Bier {
            sub_domain_id: 0,
            bsl: BitStringLength::Bsl128,
        }),
    });

    mc.mbgp = Some(MbgpConfig {
        networks_v4: vec![Ipv4Prefix::new(Ipv4Addr::new(192, 168, 1, 0), 24).unwrap()],
        networks_v6: vec![],
        neighbors: vec![MbgpNeighbor {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            remote_as: Some(65002),
            activate_v4: true,
            activate_v6: false,
            import_policy: Some("IN_POL".into()),
            export_policy: Some("OUT_POL".into()),
            password: Some(SecretValue::new("bgp-mcast-pwd")),
        }],
    });
    mc.mvpn_bgp = Some(MvpnBgpConfig {
        neighbors: vec![MvpnBgpNeighbor {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            activate_v4: true,
            activate_v6: false,
            route_reflector_client: true,
            import_policy: Some("MVPN_IN".into()),
            export_policy: None,
        }],
        retain_route_target_all: true,
    });

    assert_strict_multicast_roundtrip(Platform::CiscoIos, &model);
}

#[test]
#[allow(clippy::too_many_lines)]
fn nokia_srl_huawei_vrp_aruba_aoscx_and_vyos_dialects_roundtrip_losslessly() {
    let mut srl = NeutralConfig::new();
    srl.multicast_mut().default_vrf_mut().enabled = true;
    srl.multicast_mut().default_vrf_mut().ssm_enabled = true;
    srl.multicast_mut()
        .default_vrf_mut()
        .rp_config
        .static_rps
        .push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
            group_acl: None,
            group_prefixes: vec![],
            bidir: false,
            override_dynamic: false,
        });
    srl.multicast_mut().interface_mut("ethernet-1/1.0").pim_mode = Some(PimMode::Sparse);
    srl.multicast_mut()
        .interface_mut("ethernet-1/1.0")
        .dr_priority = 150;
    srl.multicast_mut()
        .interface_mut("ethernet-1/1.0")
        .static_joins
        .push(MulticastGroupJoin {
            group: IpAddr::V4(Ipv4Addr::new(232, 1, 1, 1)),
            source: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        });
    assert_strict_multicast_roundtrip(Platform::NokiaSrl, &srl);

    let mut vrp = NeutralConfig::new();
    vrp.multicast_mut().default_vrf_mut().enabled = true;
    vrp.multicast_mut().default_vrf_mut().ssm_enabled = true;
    vrp.multicast_mut()
        .default_vrf_mut()
        .rp_config
        .static_rps
        .push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
            group_acl: Some("2001".into()),
            group_prefixes: vec![],
            bidir: false,
            override_dynamic: true,
        });
    vrp.multicast_mut().default_vrf_mut().msdp = Some(MsdpVrfConfig {
        originator_id: Some("LoopBack0".into()),
        peers: vec![MsdpPeer {
            peer_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            connect_source: Some("LoopBack0".into()),
            mesh_group: Some("ANYCAST".into()),
            sa_filter_in: None,
            sa_filter_out: None,
            default_peer: true,
            password: Some(SecretValue::new("vrp-cipher-key")),
        }],
    });
    vrp.multicast_mut()
        .interface_mut("GigabitEthernet0/0/1")
        .pim_mode = Some(PimMode::Sparse);
    vrp.multicast_mut()
        .interface_mut("GigabitEthernet0/0/1")
        .igmp_version = Some(3);
    assert_strict_multicast_roundtrip(Platform::HuaweiVrp, &vrp);
    assert_strict_multicast_roundtrip(Platform::HpComware5, &vrp);

    let mut vyos = NeutralConfig::new();
    vyos.multicast_mut().default_vrf_mut().enabled = true;
    vyos.multicast_mut().default_vrf_mut().spt_switchover = SptThreshold::Infinity;
    vyos.multicast_mut()
        .default_vrf_mut()
        .rp_config
        .static_rps
        .push(StaticRpEntry {
            rp_addr: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
            group_acl: None,
            group_prefixes: vec![IpPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(239, 0, 0, 0), 8).unwrap(),
            )],
            bidir: false,
            override_dynamic: false,
        });
    vyos.multicast_mut().interface_mut("eth0").pim_mode = Some(PimMode::Sparse);
    vyos.multicast_mut().interface_mut("eth0").dr_priority = 100;
    vyos.multicast_mut()
        .interface_mut("eth0")
        .static_joins
        .push(MulticastGroupJoin {
            group: IpAddr::V4(Ipv4Addr::new(239, 1, 1, 1)),
            source: None,
        });
    assert_strict_multicast_roundtrip(Platform::Vyos, &vyos);

    let aoscx_cfg = "\
router pim
 enable
 rp-address 10.255.0.1 239.0.0.0/8 override
 ssm range default
interface 1/1/1
 ip pim-sparse dr-priority 120
 ip igmp version 3
 ip igmp static-group 239.1.1.1
";
    let tree = Tree::from_str(Platform::ArubaAoscx, aoscx_cfg).expect("parse aoscx");
    let lowered = lower_tree(&tree).expect("lower aoscx");
    assert!(lowered.residual.is_empty());
    assert_strict_multicast_roundtrip(Platform::ArubaAoscx, &lowered.neutral);
}

#[test]
fn qos_policy_map_roundtrips_losslessly_across_ios_eos_nxos_xr() {
    let cfg = "\
hostname qos-r1
policy-map WAN_OUT
 class VOICE
  priority 1000
  police cir 2000000
  set dscp ef
  set cos 5
 class BULK
  bandwidth percent 30
  shape average 50000000
  queue-limit 256
 class class-default
  bandwidth 5000
";
    for platform in [
        Platform::CiscoIos,
        Platform::AristaEos,
        Platform::CiscoNxos,
        Platform::CiscoXr,
    ] {
        let dev = device_from_text(
            PlatformId::BuiltIn(platform),
            cfg,
            LoweringOptions::default(),
        )
        .expect("lower");
        assert!(
            dev.residual.is_empty(),
            "expected zero residual on {platform:?}, got {} lines",
            dev.residual.tree.len()
        );
        let pm = &dev.neutral.qos_policy_maps().expect("qos_policy_maps")["WAN_OUT"];
        assert_eq!(pm.classes.len(), 3);
        assert_eq!(pm.classes[0].class_name, "VOICE");
        assert!(pm.classes[0].priority);
        assert_eq!(pm.classes[0].priority_kbps, Some(1000));
        assert_eq!(pm.classes[0].police_cir_bps, Some(2_000_000));
        assert_eq!(pm.classes[0].set_dscp, Some(46));
        assert_eq!(pm.classes[0].set_cos, Some(5));
        assert_eq!(pm.classes[1].bandwidth_percent, Some(30));
        assert_eq!(pm.classes[1].shape_average_bps, Some(50_000_000));
        assert_eq!(pm.classes[1].queue_limit_packets, Some(256));
        assert_eq!(pm.classes[2].bandwidth_kbps, Some(5000));

        let rendered = render_tree(&dev, platform, RenderMode::Strict).expect("render");
        let codec = codec_for_platform(platform).expect("codec");
        let relowered = lower_tree_with_codec(&rendered.tree, codec).expect("relower");
        assert_eq!(
            dev.neutral, relowered.neutral,
            "roundtrip mismatch on {platform:?}"
        );
    }
}

#[test]
fn expands_procurve_port_ranges() {
    assert_eq!(
        expand_procurve_port_list("1-3,6,A1-A2,Trk1"),
        vec!["1", "2", "3", "6", "A1", "A2", "Trk1"]
    );
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn lowers_and_round_trips_full_procurve_config() {
    let cfg = concat!(
        "hostname \"HP-Procurve-01\"\n",
        "ip routing\n",
        "spanning-tree\n",
        "spanning-tree priority 1\n",
        "spanning-tree 1 path-cost 2000\n",
        "trunk 23-24 trk1 lacp\n",
        "ip access-list extended \"BLOCK_TELNET\"\n",
        "  10 deny tcp any any eq 23\n",
        "  20 permit ip any any\n",
        "vlan 10\n",
        "  name \"DATA_VLAN\"\n",
        "  ip address 192.0.2.1 255.255.255.0\n",
        "  untagged 1-2\n",
        "  tagged 24\n",
        "  ip access-group \"BLOCK_TELNET\" in\n",
        "vlan 20\n",
        "  name \"VOICE_VLAN\"\n",
        "interface 3\n",
        "  name \"Disabled Port\"\n",
        "  untagged vlan 20\n",
        "  disable\n",
        "ip route 0.0.0.0 0.0.0.0 192.0.2.254 distance 10\n",
        "router ospf\n",
        "  area 0.0.0.0\n",
        "  enable\n",
        "sntp server 198.51.100.50\n",
    );

    let tree = Tree::from_str(Platform::HpProcurve, cfg).expect("parse procurve");
    let lowered = lower_tree(&tree).expect("lower procurve");

    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("HP-Procurve-01")
    );
    assert_eq!(lowered.neutral.system.ip_forwarding, Some(true));
    assert_eq!(lowered.neutral.vlans().map_or(0, BTreeMap::len), 2);
    assert!(lowered.neutral.interfaces.contains_key("Vlan10"));
    assert_eq!(lowered.neutral.interfaces["1"].access_vlan(), Some(10));
    assert_eq!(
        lowered.neutral.interfaces["24"].switchport_mode(),
        Some(SwitchportMode::Trunk)
    );
    assert!(!lowered.neutral.interfaces["3"].is_enabled());
    assert_eq!(lowered.neutral.interfaces["23"].bundle_id(), Some("trk1"));
    assert_eq!(lowered.neutral.routing.static_routes.len(), 1);
    assert_eq!(
        lowered.neutral.routing.static_routes[0].admin_distance,
        Some(10)
    );
    assert!(
        lowered
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("BLOCK_TELNET"))
    );
    assert_eq!(
        lowered.neutral.stp().and_then(|s| s.bridge_priority),
        Some(4096)
    );
    assert!(!lowered.residual.is_empty());

    let rendered =
        render_tree(&lowered, Platform::HpProcurve, RenderMode::Strict).expect("render strict");
    let reparsed = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        reparsed.neutral.system.hostname,
        lowered.neutral.system.hostname
    );
    assert_eq!(reparsed.neutral.vlans().map_or(0, BTreeMap::len), 2);
    assert_eq!(reparsed.neutral.routing.static_routes.len(), 1);
    assert!(
        reparsed
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("BLOCK_TELNET"))
    );

    let ios_rendered = render_tree(&lowered, Platform::CiscoIos, RenderMode::AuditDropResidual)
        .expect("audit to ios");
    assert!(ios_rendered.dropped_residual.is_some());
}

const STACKED_PROCURVE_CFG: &str = r#"Running configuration:
; hpStack_WC Configuration Editor; Created on release #WC.16.11.0013
; Ver #14:01.02.03:04
stacking
   member 1 type "JL322A" mac-address 00005e-005301
   member 1 priority 255
   member 2 type "JL322A" mac-address 00005e-005302
   member 2 priority 254
   exit
hostname "SYNTH-MDF-SW01"
class ipv4 "DNS"
     10 match udp 0.0.0.0 255.255.255.255 0.0.0.0 255.255.255.255 eq 53
   exit
policy user "allowall"
     10 class ipv4 "DNS" action permit
   exit
trunk 1/45,2/45 trk1 trunk
trunk 1/24-1/25 trk10 lacp
logging 198.51.100.20 udp 514
radius-server host 198.51.100.10 encrypted-key "placeholder-radius-hash"
tacacs-server host 198.51.100.11 encrypted-key "placeholder-tacacs-hash"
timesync ntp
ntp unicast
ntp server 198.51.100.19
ntp enable
ip default-gateway 192.0.2.1
interface 1/1
   name "UPLINK_CORE"
   exit
interface 1/2
   disable
   name "UNUSED_PORT"
   no power-over-ethernet
   exit
vlan 1
   name "DEFAULT_VLAN"
   no untagged 1/2,Trk1,Trk10
   untagged 1/1
   no ip address
   ipv6 enable
   ipv6 address dhcp full
   exit
vlan 10
   name "DATA_VLAN"
   untagged 1/2
   tagged 1/1,Trk1,Trk10
   ip address 192.0.2.30 255.255.255.0
   exit
spanning-tree
spanning-tree Trk1 priority 1
spanning-tree Trk10 priority 4
spanning-tree mode rapid-pvst
spanning-tree vlan 1 priority 1
spanning-tree vlan 10 priority 1
spanning-tree bpdu-protection-timeout 300
device-profile name "ap"
   untagged-vlan 10
   tagged-vlan 1,10
   exit
"#;

#[test]
fn stacked_procurve_zero_residual_roundtrip() {
    let cfg = STACKED_PROCURVE_CFG;
    assert_eq!(detect_platform_from_text(cfg), Platform::HpProcurve);
    let tree = Tree::from_str(Platform::HpProcurve, cfg).expect("parse stacked procurve");
    let lowered = lower_tree(&tree).expect("lower stacked procurve");
    assert!(
        lowered.residual.is_empty(),
        "expected zero residual, got: {:?}",
        lowered.residual.tree.dump_simple(false)
    );
    assert_eq!(
        lowered.neutral.system.hostname.as_deref(),
        Some("SYNTH-MDF-SW01")
    );
    assert_eq!(lowered.neutral.vlans().map_or(0, BTreeMap::len), 2);
    assert_eq!(lowered.neutral.interfaces["1/45"].bundle_id(), Some("trk1"));
    assert_eq!(
        lowered.neutral.interfaces["1/24"].bundle_id(),
        Some("trk10")
    );
    assert!(!lowered.neutral.interfaces["1/2"].is_enabled());
    assert_eq!(
        lowered.neutral.stp().map(|s| s.mode),
        Some(StpMode::RapidPvst)
    );
    assert_eq!(
        lowered.neutral.stp().map(|s| s.vlan_priorities.len()),
        Some(2)
    );

    let rendered =
        render_tree(&lowered, Platform::HpProcurve, RenderMode::Strict).expect("render strict");
    let reparsed = lower_tree(&rendered.tree).expect("re-lower");
    assert_eq!(
        reparsed.neutral.system.hostname,
        lowered.neutral.system.hostname
    );
    assert_eq!(reparsed.neutral.vlans().map_or(0, BTreeMap::len), 2);
}
