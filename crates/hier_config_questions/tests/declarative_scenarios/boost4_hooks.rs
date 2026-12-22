use super::*;
use hier_config_codecs::{
    DetectionConfidence, detect_platform_best_fit, detect_platform_from_text,
    detect_platform_with_confidence, lower_tree_model_only, lower_tree_model_only_ref,
    lower_tree_model_only_ref_with_opts,
};
use hier_config_dataplane::FlowDisposition;
use hier_config_dataplane::linux_tc::PacketMeta;
use hier_config_forwarding::{
    multicast::mfib::elect_pim_assert_or_bidir_df, multicast::mfib::elect_pim_dr,
};
use hier_config_ir::{
    BfdProfile, BfdProtocolBinding, BfdTimers, BgpPeerGroup, BgpProcess, CatalogMap, DEFAULT_VRF,
    FilterInterfaceMatch, InterfaceFilterContext, IsisProcess, LabelBlock, LoweringOptions,
    MtuSource, PimMode, RenderError, SdWanOverlayConfig, SdWanPathPolicy, SdWanSlaClass, StpConfig,
    StpInterfaceConfig, VlanSet, effective_mtu, effective_mtu_for_device_with_default,
    effective_mtu_with_ext, extract_ipv6_embedded_rp, is_multicast_ip, negotiate_bfd_session,
    parse_dscp_value, resolve_bfd_timers,
};
use hier_config_minesweeper::BgpRouteConstraints;
use hier_config_questions::{
    EndpointSelector, LazySnapshot, Network, NetworkAuditSuite, Packet, Traffic,
    assert_route_policies_equivalent, assert_route_policy_never_permits,
};
use hier_config_questions_core::{
    Assertion, DifferentialRoutesQuestion, HeaderConstraint, RoutesQuestion, UnknownsLedger,
    assert_disposition_equals, assert_row_count,
};
use hier_config_route_arena::VrfRib;
use hier_config_route_arena::{
    fib::SharedFibCache, fib::compile_device_fibs, fib::compile_device_fibs_shared,
};
use hier_config_symbolic::bdd::BddArena;
use hier_config_symbolic::bitset::HybridBitSet;
use hier_config_symbolic::header_space::HeaderSpace;
use hier_config_topology::NodeInterface;

fn load_native_scenario(filename: &str) -> (PathBuf, DeclarativeScenario) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/scenarios/native")
        .join(filename);
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
    let scen = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
    (path, scen)
}

fn build_snap(filename: &str) -> NetworkSnapshot {
    let (path, scen) = load_native_scenario(filename);
    let resolved = resolve_device_configs(&path, &scen);
    build_snapshot_from_resolved(
        filename,
        &scen,
        &resolved,
        &scen.layer1_edges,
        LoweringMode::Full,
        false,
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn boost4_platform_detect_and_mtu_hooks() {
    // 1. Platform detection across RANCID headers, vendor signatures, and best-fit trial-load.
    let samples = [
        "!RANCID-CONTENT-TYPE: cisco\nhostname r1\n",
        "!RANCID-CONTENT-TYPE: arista\nhostname sw1\n",
        "!RANCID-CONTENT-TYPE: cisco-nx\nhostname nx1\n",
        "!RANCID-CONTENT-TYPE: cisco-xr\nhostname xr1\n",
        "!RANCID-CONTENT-TYPE: juniper\nsystem { host-name j1; }\n",
        "!RANCID-CONTENT-TYPE: hp\nhostname \"hp1\"\n",
        "!RANCID-CONTENT-TYPE: huawei\nsysname hw1\n",
        "!RANCID-CONTENT-TYPE: fortigate\nconfig system global\nend\n",
        "!RANCID-CONTENT-TYPE: paloalto\nset deviceconfig system hostname pa1\n",
        "!RANCID-CONTENT-TYPE: vyos\nset system host-name vy1\n",
        "!RANCID-CONTENT-TYPE: ruckus\nhostname rk1\n",
        "!RANCID-CONTENT-TYPE: comware\nsysname cw1\n",
        "! device: eos-sw1 (DCS-7050SX3, EOS-4.30.1F)\nhostname eos-sw1\n",
        "transceiver qsfp default-mode 4x10G\nhostname eos-sw2\n",
        "; J9775A Configuration Editor; Created on release #YA.16.10\nhostname \"hp-sw1\"\n",
        "vlan 10\n   name \"USERS\"\n   untagged 1-4\n   tagged 24\n   exit\n",
        "stacking\n   member 1 type \"JL253A\"\n   exit\n",
        "aruba-central\ntimesync ntp\n",
        "!! IOS XR Configuration 7.5.2\nhostname xr2\n",
        "!Command: show running-config\nhostname nx2\n",
        "#config-version=FGT60F-7.2.5\nconfig system global\nend\n",
        "set / system name host-name srl1\n",
        "set system host-name jnx1\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30\n",
        "system {\n    host-name jnx2;\n}\n",
        "sysname hw-vrp\ninterface GigabitEthernet0/0/1\n ip address 10.0.0.1 255.255.255.0\n",
        "version 7.1.070\nsysname cw-h3c\n",
        "interface 1/1/1\n no shutdown\n vlan access 10\n",
        "ver 08.0.95\nstack unit 1\n",
        "set system host-name vyos1\nset interfaces ethernet eth0 address 10.0.0.1/24\n",
        "version 15.2\nservice timestamps debug datetime msec\nhostname ios1\n",
        "unknown-command alpha beta\nrouter bgp 65001\n feature-x 1\n feature-y 2\n feature-z 3\n ip route 10.0.0.0/8 10.0.0.1\n",
    ];
    for text in samples {
        let det = detect_platform_with_confidence(text);
        assert_ne!(det.confidence.as_str(), "");
        assert_eq!(detect_platform_from_text(text), det.platform);
    }
    for conf in [
        DetectionConfidence::High,
        DetectionConfidence::Medium,
        DetectionConfidence::Low,
    ] {
        assert_ne!(conf.as_str(), "");
    }
    let bf1 = detect_platform_best_fit(
        "unknown-stanza foo\n ip route 10.1.0.0/16 10.0.0.1\n bgp neighbor 10.0.0.2\n acl permit any\n ospf area 0\n",
        None,
    );
    let bf2 = detect_platform_best_fit(
        "hostname sw1\ninterface Ethernet1\n no switchport\n ip address 10.0.0.1/30\n",
        Some(Platform::AristaEos),
    );
    assert!(bf1.total_lines > 0 && bf2.total_lines > 0);

    // 2. Effective MTU resolution across all 5 precedence levels on Boost 4 scenario devices.
    let snap = build_snap("boost4_mgmt_qos_vendorext_fortios_mcdc.json");
    for (dev_name, iface_name, expected_src) in [
        ("ios-qos-mgmt", "GigabitEthernet0/0", MtuSource::Explicit),
        (
            "ios-qos-mgmt",
            "GigabitEthernet0/0.100",
            MtuSource::ParentInherited,
        ),
        ("ios-qos-mgmt", "Tunnel0", MtuSource::TunnelEncapDefault),
        ("ios-qos-mgmt", "Loopback0", MtuSource::VendorDefault),
        ("eos-mlag-mtu", "Ethernet1", MtuSource::DeviceDefault),
        ("nxos-jumbo", "Ethernet1/1", MtuSource::DeviceDefault),
        ("procurve-mgmt", "Vlan10", MtuSource::DeviceDefault),
    ] {
        let dev = snap.device(dev_name).expect("device");
        let eff = effective_mtu(dev, iface_name);
        assert_eq!(
            eff.source, expected_src,
            "{dev_name}:{iface_name} expected {expected_src:?}, got {eff:?}"
        );
        assert_ne!(eff.source.as_str(), "");
        let _ = effective_mtu_for_device_with_default(dev, iface_name, 1500);
        let _ = effective_mtu_with_ext(&dev.neutral, dev.vendor_ext.as_deref(), iface_name);
    }
    let ios_dev = snap.device("ios-qos-mgmt").expect("ios-qos-mgmt");
    assert_eq!(
        effective_mtu(ios_dev, "st0.0").source,
        MtuSource::TunnelEncapDefault
    );
    assert_eq!(
        effective_mtu_for_device_with_default(
            snap.device("xr-qos-bgp").expect("xr"),
            "GigabitEthernet0/0/0/0",
            1514
        )
        .mtu,
        1514
    );
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn boost4_ir_codec_multicast_validate_catalog_hooks() {
    // 1. Multicast IR structure refs, PimMode::as_str, is_multicast_ip, embedded-RP.
    let mcast_snap = build_snap("boost4_multicast_crossvendor_mcdc.json");
    for dev in mcast_snap.devices().values() {
        if let Some(mc) = dev.neutral.multicast() {
            let _ = mc.collect_structure_refs();
        }
    }
    for mode in [
        PimMode::Sparse,
        PimMode::Dense,
        PimMode::SparseDense,
        PimMode::Bidir,
        PimMode::SsmOnly,
        PimMode::Passive,
    ] {
        assert_ne!(mode.as_str(), "");
    }
    assert!(is_multicast_ip(IpAddr::V4(Ipv4Addr::new(239, 1, 1, 1))));
    assert!(!is_multicast_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(is_multicast_ip(IpAddr::V6(
        "ff0e::1".parse::<Ipv6Addr>().expect("v6")
    )));
    let _ = extract_ipv6_embedded_rp("ff7e:0140:2001:db8::1".parse::<Ipv6Addr>().expect("v6"));
    let _ = extract_ipv6_embedded_rp("ff0e::1".parse::<Ipv6Addr>().expect("v6"));

    // 2. IR validate() v4 checks: subinterface MTU > parent MTU, SRGB overlap, BGP peer-group.
    let snap = build_snap("boost4_mgmt_qos_vendorext_fortios_mcdc.json");
    if let Some(dev) = snap.devices().get("ios-qos-mgmt").cloned() {
        let mut cfg = dev.neutral;
        if let Some(sub) = cfg.interfaces.get_mut("GigabitEthernet0/0.100") {
            sub.mtu = Some(9500);
        }
        let mut isis = IsisProcess::new("CORE");
        isis.srgb = Some(LabelBlock::new(16_000, 15_999));
        cfg.routing_mut().isis_processes.push(isis);
        let mut bgp = BgpProcess::new(65001);
        let mut pg = BgpPeerGroup::new("PG_EMPTY");
        pg.remote_as = Some(0);
        bgp.peer_groups.insert("PG_EMPTY".to_string(), pg);
        cfg.routing_mut().bgp_processes.push(bgp);
        let diags = cfg.validate();
        assert_ne!(diags.len(), 0);
    }

    // 3. lower_tree_model_only* + RenderError Display.
    let (_, scen) = load_native_scenario("boost4_mgmt_qos_vendorext_fortios_mcdc.json");
    let ios_cfg = scen.devices[0].config.as_deref().unwrap_or_default();
    let tree = Tree::from_str(Platform::CiscoIos, ios_cfg).expect("tree");
    let _ = lower_tree_model_only_ref(&tree).expect("model_only_ref");
    let _ = lower_tree_model_only_ref_with_opts(&tree, LoweringOptions::default())
        .expect("model_only_ref_opts");
    let _ = lower_tree_model_only(tree).expect("model_only");
    for err in [
        RenderError::UnsupportedPlatform(Platform::Generic),
        RenderError::UnsupportedFeature {
            feature: "test-feat".to_string(),
            platform: Platform::CiscoIos,
        },
        RenderError::UnmodeledVendorResiduals {
            source_platform: Some(Platform::CiscoIos),
            target_platform: Platform::AristaEos,
            residual_count: 3,
            sample_lineages: vec![vec!["sample line".to_string()]],
        },
    ] {
        assert_ne!(err.to_string(), "");
    }

    // 4. CatalogMap overlay + VlanSet operations.
    let mut base: BTreeMap<Arc<str>, Arc<u32>> = BTreeMap::new();
    base.insert(Arc::from("a"), Arc::new(1));
    base.insert(Arc::from("b"), Arc::new(2));
    let base_arc = Arc::new(base);
    let mut ov = CatalogMap::from_overlay(Arc::clone(&base_arc), BTreeMap::new());
    assert!(ov.base_arc().is_some());
    let _ = ov.insert("b", Arc::new(20));
    let _ = ov.insert("c", Arc::new(30));
    if let Some(v) = ov.get_mut("c") {
        *v = Arc::new(31);
    }
    assert_eq!(ov.remove("a").as_deref(), Some(&1));
    assert_eq!(ov.remove("c").as_deref(), Some(&31));
    assert_eq!(ov.keys().count(), 1);
    assert_eq!(ov.values().count(), 1);

    let mut vs = VlanSet::default();
    for v in 10..=20 {
        vs.insert(v);
    }
    vs.insert(100);
    assert!(vs.contains(&15) && !vs.contains(&50));
}

#[test]
#[allow(clippy::too_many_lines)]
fn boost4_questions_assertions_audit_answer_lazy_hooks() {
    let (_, scenario) = load_native_scenario("boost3_questions_audit_specifiers_mcdc.json");
    let raw_configs: Vec<(String, String)> = scenario
        .devices
        .iter()
        .filter(|d| d.name != "r2")
        .map(|d| (d.name.clone(), d.config.clone().unwrap_or_default()))
        .collect();
    let net = Network::from_configs(raw_configs);
    let https = Traffic::tcp().dst("10.0.0.3/32").expect("dst").dport(443);

    // 1. Assertion combinators: evaluate, and, or, negate, assert_disposition_equals, assert_row_count.
    let reach_tbl = net.reachability(None, https.clone()).expect("reachability");
    let _ = assert_disposition_equals(&reach_tbl, FlowDisposition::Accepted);
    let _ = assert_row_count(&reach_tbl, reach_tbl.len());
    let _ = assert_row_count(&reach_tbl, reach_tbl.len() + 5);
    let combo = Assertion::RowCountAtLeast { min: 1 }
        .and(Assertion::RowCountAtMost { max: 1000 })
        .and(Assertion::AllFlowsAccepted)
        .or(Assertion::NoFlowsAccepted)
        .negate();
    let _ = combo.evaluate(&reach_tbl);
    for a in [
        Assertion::DispositionEquals {
            expected: FlowDisposition::Accepted,
        },
        Assertion::NoShadowedFilterLines,
        Assertion::ZeroUndefinedReferences,
        Assertion::NoReachabilityDiff,
        Assertion::RowCount {
            expected: reach_tbl.len(),
        },
    ] {
        let _ = a.evaluate(&reach_tbl);
    }

    // 2. NetworkAuditSuite::assert_no_connectivity_regression (eval_no_regression).
    let reg_suite = NetworkAuditSuite::new().assert_no_connectivity_regression(
        "no-https-regression",
        vec![(
            EndpointSelector::device("r1"),
            EndpointSelector::device("r3"),
            Some(https.clone().into_header_constraint()),
        )],
    );
    assert_eq!(reg_suite.len(), 1);
    let staged_ok = net
        .stage_cli([("r1", "no ip access-list extended UNUSED_ACL\n")])
        .expect("stage_ok");
    let _ = staged_ok.audit(&reg_suite).expect("audit_ok");
    let staged_break = net
        .stage_cli([("r1", "interface Loopback0\n shutdown\n")])
        .expect("stage_break");
    let _ = staged_break.audit(&reg_suite).expect("audit_break");
    let diff = staged_break.diff_reachability(https).expect("diff");
    let _ = (diff.ensure_no_regressions(), diff.ensure_no_new_exposures());
    let _ = net.stage_cli([("nonexistent-dev", "hostname x\n")]);

    // 3. AnswerTable sorting, equality, and row access.
    let iface_tbl = net.topology().interfaces(".*").expect("interfaces");
    let mut cloned = iface_tbl.clone();
    assert_eq!(iface_tbl, cloned);
    cloned.sort_rows();
    assert_eq!(cloned.rows().len(), iface_tbl.len());

    // 4. LazySnapshot: add_layer1_edge, traceroute, routes_filtered with multiple protocols.
    let dir = std::env::temp_dir().join(format!("hier_config_boost4_lazy_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let configs_dir = dir.join("configs");
    fs::create_dir_all(&configs_dir).expect("mkdir");
    for dev in &scenario.devices {
        if dev.name == "r2" {
            continue;
        }
        fs::write(
            configs_dir.join(format!("{}.cfg", dev.name)),
            dev.config.as_deref().unwrap_or_default(),
        )
        .expect("write");
    }
    let mut lazy = LazySnapshot::from_dir(&dir).expect("lazy");
    lazy.add_layer1_edge("r1", "GigabitEthernet0/0", "r3", "GigabitEthernet0/0", true);
    let protos: Vec<String> = ["bgp", "ospf", "static", "connected", "isis", "eigrp", "rip"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let _ = lazy.routes_filtered(
        &["r1".to_string()],
        &[DEFAULT_VRF.to_string()],
        None,
        &protos,
    );
    let tcp_pkt = Packet::tcp("10.0.0.1", "10.0.0.3", 443).expect("tcp");
    let _ = lazy.traceroute("r1", tcp_pkt.into());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn boost4_topology_and_multicast_dataplane_hooks() {
    // 1. Topology snapshot + Layer2 queries on l2_vlan_stp_mlag_mcdc.json.
    let l2_snap = build_snap("l2_vlan_stp_mlag_mcdc.json");
    let _ = l2_snap.policy_memory_stats();
    let l2_topo = l2_snap.synthesize();
    let mut all_ifaces: Vec<NodeInterface> = Vec::new();
    for (dev_name, dev_cfg) in l2_snap.devices() {
        let _ = l2_snap.interface_dependencies(dev_name);
        for if_name in dev_cfg.neutral.interfaces.keys() {
            let ep = NodeInterface::new(dev_name, if_name);
            let _ = l2_snap.effective_switchport_settings(&ep);
            let _ = l2_snap.is_svi_operationally_up(Some(&l2_topo.layer2), &ep);
            all_ifaces.push(ep);
        }
    }
    if all_ifaces.len() >= 2 {
        let _ = l2_topo
            .layer2
            .in_same_broadcast_domain(&all_ifaces[0], &all_ifaces[1]);
    }
    let _ = l2_topo.layer2.broadcast_domain_boundaries(&l2_snap);

    // 2. PIM DR + PIM Assert / BiDir DF election on boost4_multicast_dataplane_mvpn_mcdc.json.
    let mc_snap = build_snap("boost4_multicast_dataplane_mvpn_mcdc.json");
    let mc_dp = Dataplane::from_snapshot(&mc_snap);
    let mc_topo = mc_snap.synthesize();
    let _ = elect_pim_dr(&mc_snap, &mc_topo, "fhr-r1", "GigabitEthernet0/1", false);
    let _ = elect_pim_assert_or_bidir_df(
        &mc_snap,
        mc_dp.packed_ribs(),
        mc_dp.route_arena(),
        DEFAULT_VRF,
        IpAddr::V4(Ipv4Addr::new(10, 255, 1, 2)),
        &[
            ("fhr-r1".to_string(), "GigabitEthernet0/1".to_string()),
            ("rp-r2".to_string(), "GigabitEthernet0/0".to_string()),
        ],
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn boost4_dataplane_mpls_fib_bdd_bitset_hooks() {
    // 1. MPLS traceroute (`trace_mpls`) normal + TI-LFA FRR + colored SR-TE.
    let mpls_snap = build_snap("mpls_sr_cspf_tilfa_mcdc.json");
    let mpls_dp = Dataplane::from_snapshot(&mpls_snap);
    let engine = TracerouteEngine::new(&mpls_dp);
    let flow: Flow = Packet::tcp("10.0.0.1", "10.0.0.4", 443)
        .expect("flow")
        .into();
    let start = StartLocation::NodeVrf {
        node: "pe1".to_string(),
        vrf: DEFAULT_VRF.to_string(),
    };
    let failed = [("pe1".to_string(), "GigabitEthernet0/0/0/0".to_string())];
    for (color, links, frr) in [
        (None, &[][..], false),
        (Some(100), &[][..], false),
        (None, &failed[..], true),
        (None, &failed[..], false),
    ] {
        let _ = engine.trace_mpls(&start, flow, color, links, frr);
    }

    // 2. FIB compilation (`compile_device_fibs` + `compile_device_fibs_shared`) on 24-route scenario.
    let scale_snap = build_snap("boost4_codecs_multicast_nxos_vyos_sros_junos_mcdc.json");
    let scale_dp = Dataplane::from_snapshot(&scale_snap);
    let mut cache = SharedFibCache::default();
    for (dev_name, dev_cfg) in scale_snap.devices() {
        if let Some(packed_map) = scale_dp.packed_ribs().get(dev_name) {
            let vrf_ribs: BTreeMap<String, VrfRib> = packed_map
                .iter()
                .map(|(vrf, pr)| (vrf.clone(), pr.to_vrf_rib(scale_dp.route_arena())))
                .collect();
            let _ = compile_device_fibs(&dev_cfg.neutral, &vrf_ribs);
            let _ = compile_device_fibs_shared(&dev_cfg.neutral, &vrf_ribs, &mut cache);
        }
    }

    // 3. BDD arena (`xor`, `ite`, `restrict`, `is_singleton`, `apply_ordered_preferences`) + HeaderSpace.
    let mut arena = BddArena::new();
    let v0 = arena.var(0).expect("v0");
    let v1 = arena.var(1).expect("v1");
    let v2 = arena.var(2).expect("v2");
    let x = arena.xor(v0, v1).expect("xor");
    let it = arena.ite(v0, v1, v2).expect("ite");
    let r = arena.restrict(it, 0, true).expect("restrict");
    let _ = arena.is_singleton(r, 3);
    let _ = arena
        .apply_ordered_preferences(x, &[v0, v1, v2], 3)
        .expect("prefs");
    let v4_flow: Flow = Packet::tcp("10.0.0.1", "10.0.0.2", 443).expect("v4").into();
    let v4_bdd = HeaderSpace::encode_flow(&mut arena, v4_flow).expect("enc_v4");
    assert!(HeaderSpace::eval_flow_with_meta(
        &arena,
        v4_bdd,
        v4_flow,
        PacketMeta::default()
    ));
    let v6_flow: Flow = Packet::tcp("2001:db8::1", "2001:db8::2", 443)
        .expect("v6")
        .into();
    let _ = HeaderSpace::encode_flow(&mut arena, v6_flow).expect("enc_v6");

    // 4. HybridBitSet across sparse, run, and dense bitmap chunks (`and`, `or`, `diff`, `count_ones`, `heap_bytes`).
    let mut bs_sparse = HybridBitSet::empty(100_000);
    for i in (0..64).map(|k| k * 7) {
        bs_sparse.set(i);
    }
    let mut bs_dense = HybridBitSet::empty(100_000);
    for i in (0..10_000).step_by(2) {
        bs_dense.set(i);
    }
    let bs_all = HybridBitSet::all(10_000);
    let bs_and = bs_dense.and(&bs_sparse);
    let bs_or = bs_dense.or(&bs_sparse);
    let bs_diff = bs_all.diff(&bs_dense);
    assert!(bs_and.count_ones() > 0);
    assert!(bs_or.count_ones() >= bs_dense.count_ones());
    assert!(bs_diff.count_ones() > 0);
    assert!(bs_dense.heap_bytes() > 0);
    assert!(bs_diff.heap_bytes() > 0);
    let mut bs_u = bs_sparse.clone();
    bs_u.union_with(&bs_diff);
    assert!(bs_u.first_one().is_some());
    assert!(bs_u.contains(0));
}

#[test]
fn boost4_ir_firewall_sdwan_dscp_hooks() {
    // 1. FilterInterfaceMatch + InterfaceFilterContext.
    let fim = FilterInterfaceMatch {
        interfaces: BTreeSet::from(["GigabitEthernet0/*".to_string()]),
        interface_groups: BTreeSet::from([1_u8, 2_u8]),
        named_interface_groups: BTreeSet::from(["GRP_EDGE".to_string()]),
        ..FilterInterfaceMatch::default()
    };
    let groups = BTreeSet::from([1_u8]);
    assert!(fim.matches_with_filter_group("GigabitEthernet0/1", Some("GRP_EDGE"), Some(&groups)));
    assert!(!fim.matches_with_filter_group("Loopback0", Some("GRP_EDGE"), Some(&groups)));
    let ctx = InterfaceFilterContext::default()
        .with_interface_group("GigabitEthernet0/1", 1)
        .with_line_match("ACL_IN", 0, fim);
    let _ = ctx.line_matches_interface("ACL_IN", 0, "GigabitEthernet0/1");

    // 2. SdWanOverlayConfig / SdWanPathPolicy / SdWanSlaClass builders.
    let sla = SdWanSlaClass::new("VOICE_SLA", 50, 10, 1);
    let pol = SdWanPathPolicy::new("POL_VOICE", "VOICE_SLA")
        .with_preferred_colors(["mpls"])
        .with_backup_colors(["biz-internet"]);
    let mut overlay = SdWanOverlayConfig::new(1, IpAddr::V4(Ipv4Addr::new(10, 255, 99, 1)))
        .with_tunnel_color("Tunnel0", "mpls")
        .with_tunnel_color("Tunnel1", "biz-internet");
    overlay.sla_classes.insert(sla.name.clone(), sla);
    overlay.path_policies.push(pol);
    assert_eq!(overlay.path_policies.len(), 1);

    // 3. Named DSCP tokens.
    for tok in [
        "default", "cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cs7", "af11", "af12", "af13", "af21",
        "af22", "af23", "af31", "af32", "af33", "af41", "af42", "af43", "ef", "46",
    ] {
        assert!(parse_dscp_value(tok).is_some(), "expected dscp for {tok}");
    }
    assert!(parse_dscp_value("not-a-dscp").is_none());
}

#[test]
#[allow(clippy::too_many_lines)]
fn boost4_ir_bfd_stp_v4_hydration_and_diff_routes_hooks() {
    // 1. BFD timer resolution & session negotiation (success + error branches).
    let t_fast = BfdTimers {
        desired_min_tx_ms: 50,
        required_min_rx_ms: 50,
        detect_multiplier: 3,
        echo_mode: false,
    };
    let t_slow = BfdTimers {
        desired_min_tx_ms: 100,
        required_min_rx_ms: 100,
        detect_multiplier: 5,
        echo_mode: false,
    };
    let t_bad = BfdTimers {
        desired_min_tx_ms: 0,
        required_min_rx_ms: 50,
        detect_multiplier: 0,
        echo_mode: false,
    };
    let prof = BfdProfile {
        name: "FAST".to_string(),
        timers: t_slow,
        authentication_key: None,
    };
    let _ = resolve_bfd_timers(Some(t_fast), Some(&prof));
    let _ = resolve_bfd_timers(None, Some(&prof));
    let _ = resolve_bfd_timers(None, None);
    assert!(
        negotiate_bfd_session(
            t_fast,
            BfdProtocolBinding::Bgp,
            Some("KEY1"),
            t_slow,
            BfdProtocolBinding::Bgp,
            Some("KEY1"),
        )
        .is_ok()
    );
    assert!(
        negotiate_bfd_session(
            t_bad,
            BfdProtocolBinding::Bgp,
            None,
            t_slow,
            BfdProtocolBinding::Bgp,
            None,
        )
        .is_err()
    );
    assert!(
        negotiate_bfd_session(
            t_fast,
            BfdProtocolBinding::Bgp,
            Some("KEY1"),
            t_slow,
            BfdProtocolBinding::Bgp,
            Some("KEY2"),
        )
        .is_err()
    );
    assert!(
        negotiate_bfd_session(
            t_fast,
            BfdProtocolBinding::Bgp,
            None,
            t_slow,
            BfdProtocolBinding::Ospf,
            None,
        )
        .is_err()
    );

    // 2. STP global & interface config helpers.
    let stp_g = StpConfig::default()
        .with_vlan_priority(10, 4096)
        .with_bridge_mac("00:11:22:33:44:55");
    assert_eq!(stp_g.effective_priority(10), 4096);
    assert!(stp_g.effective_priority(20) > 0);
    let stp_i = StpInterfaceConfig::default();
    assert!(stp_i.effective_port_priority() > 0 || stp_i.effective_cost() > 0);

    // 3. Neutral v4 array-keyed JSON hydration (`deserialize_keyed_catalog_map` / `deserialize_keyed_btree_map`).
    let v4_json = r#"{
        "system": {"hostname": "v4-hydrated"},
        "interfaces": {
            "GigabitEthernet0/0": {"description": "Uplink", "enabled": true},
            "Loopback0": {"enabled": true}
        },
        "vrfs": {
            "CUST_V4": {"route_distinguisher": "65001:4"}
        },
        "policy": {
            "prefix_lists": {
                "PL_V4": {"entries": []}
            }
        }
    }"#;
    let hydrated: NeutralConfig = serde_json::from_str(v4_json).expect("v4 hydrate");
    assert_eq!(hydrated.interfaces.len(), 2);
    assert!(hydrated.vrfs.contains_key("CUST_V4"));

    // 4. RoutesQuestion (24+ rows -> columnar pool >= 16 + sort_rows) & RoutesDiffQuestion.
    let scale_snap = build_snap("boost4_codecs_multicast_nxos_vyos_sros_junos_mcdc.json");
    let scale_dp = Dataplane::from_snapshot(&scale_snap);
    let mut routes_tbl = RoutesQuestion::default().execute(&scale_dp);
    assert!(routes_tbl.len() >= 24);
    let routes_clone = routes_tbl.clone();
    assert_eq!(routes_tbl, routes_clone);
    routes_tbl.sort_rows();
    assert_eq!(routes_tbl.rows().len(), routes_clone.len());

    let mut alt_snap = scale_snap;
    if let Some(mut dev) = alt_snap.devices().get("ios-dscp-scale").cloned() {
        dev.neutral.routing_mut().static_routes.truncate(10);
        alt_snap = alt_snap.with_device("ios-dscp-scale", dev);
    }
    let alt_dp = Dataplane::from_snapshot(&alt_snap);
    let mut diff_tbl = DifferentialRoutesQuestion::default().execute(&scale_dp, &alt_dp);
    assert!(!diff_tbl.is_empty());
    diff_tbl.sort_rows();
}

#[test]
fn boost4_questions_minesweeper_unknowns_header_hooks() {
    // 1. Minesweeper route-policy equivalence & never-permits assertions on v6-edge.
    let snap = build_snap("boost4_f5_ipv6_acl_and_route_policy_mcdc.json");
    let eq_res = assert_route_policies_equivalent(
        &snap,
        Some("v6-edge"),
        "RM_A",
        "RM_B",
        BgpRouteConstraints::default(),
    );
    assert!(eq_res.passed);
    let neq_res = assert_route_policies_equivalent(
        &snap,
        Some("v6-edge"),
        "RM_A",
        "RM_STRICT",
        BgpRouteConstraints::default(),
    );
    let _ = neq_res.passed;
    let np_res = assert_route_policy_never_permits(
        &snap,
        Some("v6-edge"),
        "RM_STRICT",
        BgpRouteConstraints::default(),
    );
    let _ = np_res.passed;

    // 2. UnknownsLedger::summarize_device + to_answer_table.
    for dev_name in snap.devices().keys() {
        let _ = UnknownsLedger::summarize_device(&snap, dev_name);
    }
    let _ = UnknownsLedger::for_snapshot(&snap).to_answer_table();

    // 3. HeaderConstraint JSON serialization & deserialization (IPv4 + IPv6 + ports + protocols).
    let hc_v4 = Traffic::tcp()
        .src("10.0.0.0/24")
        .expect("src")
        .dst("10.1.0.0/16")
        .expect("dst")
        .sport(1024)
        .dport_range(80, 443)
        .expect("dpr")
        .into_header_constraint();
    let j_v4 = serde_json::to_string(&hc_v4).expect("ser v4");
    let _: HeaderConstraint = serde_json::from_str(&j_v4).expect("de v4");
    let hc_v6 = Traffic::udp()
        .src("2001:db8:1::/48")
        .expect("v6s")
        .dst("2001:db8:2::/48")
        .expect("v6d")
        .dport(53)
        .into_header_constraint();
    let j_v6 = serde_json::to_string(&hc_v6).expect("ser v6");
    let _: HeaderConstraint = serde_json::from_str(&j_v6).expect("de v6");
}
