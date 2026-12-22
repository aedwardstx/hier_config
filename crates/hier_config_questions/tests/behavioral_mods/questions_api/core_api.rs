use super::*;

#[test]
fn b90_network_facade_and_lazy_snapshot_full_api() {
    let (devices, l1) = build_neutral_fleet();

    // 1. TryIntoIp, Packet, Traffic, NodeSelector, NodeTarget builders & error paths
    assert!(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)).try_into_ip().is_ok());
    assert!(Ipv4Addr::new(10, 1, 1, 1).try_into_ip().is_ok());
    assert!(Ipv6Addr::LOCALHOST.try_into_ip().is_ok());
    assert!("10.1.1.1".try_into_ip().is_ok());
    let owned_ip = String::from("10.1.1.1");
    assert!((&owned_ip).try_into_ip().is_ok());
    assert!("not-an-ip".try_into_ip().is_err());

    let tcp_pkt = Packet::tcp("10.10.1.1", "10.20.2.1", 443)
        .expect("tcp")
        .with_src_port(51234)
        .with_tcp_flags(TcpFlags::from_bits(TcpFlags::SYN | TcpFlags::ACK));
    let tcp_flow = tcp_pkt.into_flow();
    assert_eq!(tcp_flow.src_port, 51234);
    let _: Flow = tcp_pkt.into();

    let udp_pkt =
        Packet::udp(Ipv4Addr::new(10, 10, 1, 1), Ipv4Addr::new(10, 20, 2, 1), 53).expect("udp");
    assert_eq!(udp_pkt.into_flow().ip_protocol, 17);
    assert!(Packet::udp("bad", "10.20.2.1", 53).is_err());

    let icmp_pkt = Packet::icmp("10.10.1.1", "10.20.2.1").expect("icmp");
    assert_eq!(icmp_pkt.into_flow().ip_protocol, 1);
    assert!(Packet::icmp("10.10.1.1", "bad").is_err());

    let t_any = Traffic::any();
    let t_udp = Traffic::udp().sport(1000).dport(53);
    let t_icmp = Traffic::icmp();
    let t_tcp = Traffic::tcp()
        .src("10.10.1.0/24")
        .expect("v4 cidr")
        .src("10.10.1.1")
        .expect("v4 host")
        .src("2001:db8::/32")
        .expect("v6 cidr")
        .src("2001:db8::1")
        .expect("v6 host")
        .dst("10.20.2.0/24")
        .expect("dst cidr")
        .dport(443)
        .dport_range(8000, 8080)
        .expect("range")
        .sport(50000);
    assert!(Traffic::tcp().src("invalid-cidr").is_err());
    assert!(Traffic::tcp().dport_range(9000, 8000).is_err());
    let _hc: HeaderConstraint = t_tcp.clone().into_header_constraint();
    let _hc2: HeaderConstraint = t_any.into();
    let _hc3: HeaderConstraint = t_udp.into();
    let _hc4: HeaderConstraint = t_icmp.into();

    // NodeSelector conversions
    let _s_all = NodeSelector::all();
    let _s_range: NodeSelector = (..).into();
    let _s_str: NodeSelector = "r*".into();
    let _s_q: NodeSelector = "r?".into();
    let _s_string: NodeSelector = String::from("r1").into();
    let _s_empty_vec: NodeSelector = Vec::<String>::new().into();
    let _s_vec: NodeSelector = vec!["r1".to_string(), "r2".to_string()].into();
    let slice_ref: &[&str] = &["r1", "r2"];
    let _s_slice: NodeSelector = slice_ref.into();
    let _s_arr: NodeSelector = ["r1", "r2"].into();
    let owned_vec = vec!["r1".to_string()];
    let _s_owned_slice: NodeSelector = owned_vec.as_slice().into();

    // NodeTarget conversions
    let _nt1: StartLocation = NodeTarget::from("r1").into();
    let _nt2: StartLocation = NodeTarget::from(String::from("r1")).into();
    let _nt3: StartLocation = NodeTarget::from(("r1", "default")).into();
    let _nt4: StartLocation = NodeTarget::interface("r1", "Ethernet0").into();

    // 2. Build pure vendor-neutral Network via stage_neutral
    let base_empty = Network::from_configs(std::iter::empty::<(String, String)>())
        .with_layer1(l1)
        .with_facts(OperationalFactBundle::default())
        .with_lowering_mode(LoweringMode::Full);
    let staged_root = base_empty
        .stage_neutral(devices.clone())
        .expect("stage_neutral fleet");
    let net = staged_root.candidate();
    assert_eq!(net.device_names().len(), 4);
    assert!(net.is_hydrated("r1"));
    let _stats = net.stats();
    let _snap = net.preload().expect("preload");

    // DeviceHandle methods
    let r1_dev = net.device("r1");
    assert_eq!(r1_dev.name(), "r1");
    assert!(r1_dev.is_hydrated());
    let _ = r1_dev
        .lpm(IpAddr::V4(Ipv4Addr::new(10, 20, 2, 1)), Some("default"))
        .expect("lpm");
    let _ = r1_dev
        .trace(Packet::tcp("10.10.1.1", "10.20.2.1", 443).expect("pkt"))
        .expect("dev trace");
    let _ = r1_dev.unknowns().expect("dev unknowns");
    let _ = r1_dev.unknowns_verdict().expect("dev verdict");
    let _ = r1_dev.routes().expect("dev routes");
    let _ = r1_dev.bgp_sessions().expect("dev bgp");
    let _ = r1_dev.shadowed_rules().expect("dev shadowed");
    let _ = r1_dev.interfaces().expect("dev interfaces");

    // TraceReport accepted + denied paths
    let tr_ok = net
        .trace(
            ("r1", "default"),
            Packet::tcp("10.10.1.1", "10.20.2.1", 443).expect("pkt"),
        )
        .expect("trace ok");
    tr_ok.ensure_accepted().expect("accepted");
    assert!(tr_ok.ensure_denied().is_err());

    let tr_deny = net
        .trace(
            "r1",
            Packet::tcp("10.10.1.1", "10.20.2.1", 22).expect("pkt"),
        )
        .expect("trace deny");
    tr_deny.ensure_denied().expect("denied");
    assert!(tr_deny.ensure_accepted().is_err());

    // policy_path, reachability, reachability_from, audit
    let _pp = net
        .policy_path(
            NodeTarget::interface("r1", "Vlan10"),
            Packet::tcp("10.10.1.1", "10.20.2.1", 443).expect("pkt"),
        )
        .expect("policy_path");
    let _reach_scoped = net
        .reachability_from(
            "r1",
            Traffic::tcp().dst("10.20.2.0/24").expect("dst").dport(443),
        )
        .expect("reachability_from");
    let _reach_all = net
        .reachability(
            None,
            Traffic::tcp().dst("10.20.2.0/24").expect("dst").dport(443),
        )
        .expect("reachability all");

    let suite =
        NetworkAuditSuite::new().with_assertion("no_loops", NetworkAssertion::NoForwardingLoops);
    let _audit_res = net.audit(&suite).expect("audit");

    // RoutingApi - every method
    let r = net.routing();
    let _ = r.routes(..).expect("routes");
    let _ = r.bgp_sessions("r*").expect("bgp");
    let _ = r.ospf_sessions(["r1", "r2"]).expect("ospf");
    let _ = r.isis_sessions("r1").expect("isis_sessions");
    let _ = r.isis_edges("r1").expect("isis_edges");
    let _ = r.isis_process_config("r1").expect("isis_proc");
    let _ = r.mpls_lfib("r1").expect("mpls_lfib");
    let _ = r.ti_lfa_backups("r1").expect("ti_lfa");
    let _ = r.mpls_te_tunnels("r1").expect("mpls_te");
    let _ = r.srv6_locators("r1").expect("srv6_loc");
    let _ = r.srv6_sid_table("r1").expect("srv6_sid");
    let _ = r.srv6_te_policies("r1").expect("srv6_te");
    let _ = r.srv6_ti_lfa_backups("r1").expect("srv6_tilfa");
    let _ = r.multicast_rpf_audit("r1").expect("mc_rpf");
    let _ = r.multicast_rp_status("r1").expect("mc_rp");
    let _ = r.mvpn_pmsi_status("r1").expect("mvpn_pmsi");
    let _ = r.evpn_multicast_smet("r1").expect("evpn_smet");
    let _ = r.loops().expect("loops");
    let _ = r.multipath().expect("multipath");
    let _ = r.eigrp_edges().expect("eigrp");
    let _ = r
        .multicast_tree("r1", "10.10.1.1", "239.1.1.1", Some("default"), Some("spt"))
        .expect("mc_tree spt");
    let _ = r
        .multicast_tree("r1", "10.10.1.1", "239.1.1.1", None, Some("rpt"))
        .expect("mc_tree rpt");
    let _ = r
        .multicast_tree("r1", "10.10.1.1", "239.1.1.1", None, Some("both"))
        .expect("mc_tree both");
    assert!(
        r.multicast_tree("r1", "bad-ip", "239.1.1.1", None, None)
            .is_err()
    );
    assert!(
        r.multicast_tree("r1", "10.10.1.1", "bad-grp", None, None)
            .is_err()
    );
    let _ = r.evpn_rib(Some("r1")).expect("evpn_rib");
    let _ = r.bgp_rib(Some("r1"), Some("default")).expect("bgp_rib");
    let _ = r.prefix_tracer("10.20.2.0/24").expect("prefix_tracer");
    assert!(r.prefix_tracer("not-a-prefix").is_err());
    let _ = r
        .compare_route_policies("r1", "RP_A", "RP_B")
        .expect("compare_rp");

    // SecurityApi - every method
    let s = net.security();
    let _ = s.shadowed_rules("r1").expect("shadowed");
    let _ = s.nat_rules("r1").expect("nat");
    let _ = s.pbr_policies("r1").expect("pbr");
    let _ = s.zone_policies("r1").expect("zone");
    let _ = s.control_plane().expect("cp");
    let _ = s
        .compare_filters("r1", "EDGE_OUT", "EDGE_OUT_ALT")
        .expect("compare_filters");
    let _ = s
        .test_filter(
            "r1",
            Some("EDGE_OUT"),
            Packet::tcp("10.10.1.1", "10.20.2.1", 443).expect("pkt"),
        )
        .expect("test_filter");
    let _ = s
        .search_filters(
            "r1",
            Some("EDGE_OUT"),
            AclAction::Deny,
            Traffic::tcp().dst("10.20.2.0/24").expect("dst"),
        )
        .expect("search_filters");

    // TopologyApi - every method
    let t = net.topology();
    let _ = t.layer3_edges("r?").expect("l3_edges");
    let _ = t.layer3_links(..).expect("l3_links");
    let _ = t.interfaces("r1").expect("interfaces");
    let _ = t.stp("r1").expect("stp");
    let _ = t.ip_owners("r1").expect("ip_owners");
    let _ = t.mlag("r1").expect("mlag");
    let _ = t.vrrp_hsrp("r1").expect("vrrp");
    let _ = t.ipsec_edges("r1").expect("ipsec");
    let _ = t.virtual_servers("r1").expect("vip");
    let _ = t.site_symmetry().expect("site_sym");
    let _ = t.resiliency().expect("resiliency");
    let _ = t.vxlan_edges().expect("vxlan");
    let _ = t.sdwan_paths().expect("sdwan");

    // HygieneApi - every method
    let h = net.hygiene();
    let _ = h.unused_structures("r1").expect("unused");
    let _ = h.undefined_references("r1").expect("undef");
    let _ = h.telemetry_and_flow("r1").expect("telemetry");
    let _ = h.vendor_extensions("r1").expect("vext");
    let _ = h.defined_structures("r1").expect("defined");
    let _ = h.unknowns("r1").expect("unknowns");
    let _ = h.unknowns_verdict("r1").expect("verdict");
    let _ = h.node_properties("r1").expect("node_props");
    let _ = h.outliers().expect("outliers");
    let _ = h.management_posture("r1", false).expect("mgmt all");
    let _ = h.management_posture("r1", true).expect("mgmt fail");

    // StagedNetwork diff_reachability (regression + new exposure) + audit + remediations
    let mut r1_mod = devices["r1"].neutral.clone();
    // Flip ACL: deny 443 (regression) and permit 22 (new exposure)!
    r1_mod.security_mut().ipv4_acls.insert(
        "EDGE_OUT",
        build_acl(
            "EDGE_OUT",
            vec![
                build_deny_tcp_line("10.20.2.0/24", 443),
                build_permit_tcp_line("10.20.2.0/24", 22),
                build_permit_any_line(),
            ],
        ),
    );
    let staged_diff = net
        .stage_neutral([("r1", NeutralDeviceConfig::from_model(r1_mod))])
        .expect("stage_neutral mod");
    let _ = staged_diff.baseline().device_names();
    let _ = staged_diff.candidate().device_names();
    let _ = staged_diff.audit(&suite).expect("staged audit");
    let _ = staged_diff.remediations().expect("empty remediations");

    let diff = staged_diff
        .diff_reachability(Traffic::tcp().dst("10.20.2.1").expect("dst"))
        .expect("diff_reachability");
    assert!(diff.has_regressions());
    assert!(diff.has_new_exposures());
    assert!(diff.ensure_no_regressions().is_err());
    assert!(diff.ensure_no_new_exposures().is_err());
    assert!(!diff.table().is_empty());

    // Direct LazySnapshot methods not called via Network
    let mut lazy = LazySnapshot::from_map(BTreeMap::new())
        .with_lowering_mode(LoweringMode::Full)
        .fork_with_neutral_overrides(devices);
    lazy.add_layer1_edge("r1", "Ethernet0", "r2", "Ethernet0", true);
    lazy.add_layer1_edge("r2", "Ethernet1", "r3", "Ethernet0", false);
    lazy.set_facts(OperationalFactBundle::default());
    let _ = lazy
        .routes_filtered(
            &["r1".to_string()],
            &["default".to_string()],
            Some("10.20.2.0/24"),
            &[
                "ospf".to_string(),
                "connected".to_string(),
                "bgp".to_string(),
            ],
        )
        .expect("routes_filtered");
    assert!(
        lazy.routes_filtered(&[], &[], Some("bad-prefix"), &[])
            .is_err()
    );
    assert!(
        lazy.routes_filtered(&[], &[], None, &["not-a-proto".to_string()])
            .is_err()
    );
    let _ = lazy
        .policy_path(
            "r1",
            Packet::tcp("10.10.1.1", "10.20.2.1", 443)
                .expect("pkt")
                .into_flow(),
        )
        .expect("lazy policy_path");
    // Scoped audit suite on LazySnapshot
    let scoped_suite = NetworkAuditSuite::new().with_assertion(
        "r1_to_r3",
        NetworkAssertion::NetworkCanReach {
            src: hier_config_questions::EndpointSelector::device("r1"),
            dst: hier_config_questions::EndpointSelector::device("r3"),
            headers: Some(
                HeaderConstraint::ipv4()
                    .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 0), 24).expect("hs")),
            ),
            require_all_headers: false,
        },
    );
    let _ = lazy.evaluate_audit(&scoped_suite).expect("scoped audit");
}

#[test]
fn b90_answer_table_values_and_storage_modes() {
    // AnswerColumn + AnswerValue methods & Display
    let col = AnswerColumn::new("node", AnswerColumnType::String).with_description("hostname");
    assert_eq!(col.description.as_deref(), Some("hostname"));

    let v_null = AnswerValue::Null;
    assert!(v_null.is_null());
    assert_eq!(v_null.as_bool(), None);
    assert_eq!(v_null.as_u64(), None);
    assert_eq!(v_null.as_i64(), None);
    assert_eq!(v_null.as_str(), None);
    assert_eq!(v_null.as_list(), None);
    assert_eq!(v_null.as_map(), None);
    assert_eq!(format!("{v_null}"), "null");

    let v_bool = AnswerValue::from(true);
    assert_eq!(v_bool.as_bool(), Some(true));
    assert_eq!(format!("{v_bool}"), "true");

    let v_u64 = AnswerValue::from(42_u64);
    assert_eq!(v_u64.as_u64(), Some(42));
    assert_eq!(v_u64.as_i64(), Some(42));
    assert_eq!(format!("{v_u64}"), "42");

    let v_i64 = AnswerValue::from(-7_i64);
    assert_eq!(v_i64.as_i64(), Some(-7));
    assert_eq!(v_i64.as_u64(), None);
    assert_eq!(format!("{v_i64}"), "-7");
    assert_eq!(AnswerValue::from(7_i64).as_u64(), Some(7));

    let v_str = AnswerValue::from("hello");
    assert_eq!(v_str.as_str(), Some("hello"));
    assert_eq!(format!("{v_str}"), "hello");

    let v_list = AnswerValue::from(vec![AnswerValue::from(1_u8), AnswerValue::from(2_u16)]);
    assert_eq!(v_list.as_list().map(<[AnswerValue]>::len), Some(2));
    assert_eq!(format!("{v_list}"), "[1, 2]");

    let mut map = BTreeMap::new();
    map.insert("a".to_string(), AnswerValue::from(10_u32));
    map.insert("b".to_string(), AnswerValue::from(20_usize));
    let v_map = AnswerValue::from(map);
    assert_eq!(v_map.as_map().map(BTreeMap::len), Some(2));
    assert_eq!(format!("{v_map}"), "{a: 10, b: 20}");

    let v_opt_none: AnswerValue = Option::<String>::None.into();
    assert!(v_opt_none.is_null());
    let v_opt_some: AnswerValue = Some("ok").into();
    assert_eq!(v_opt_some.as_str(), Some("ok"));

    // Build a multi-node dataplane so RoutesQuestion yields a LazySegmented AnswerTable
    let (devices, l1) = build_neutral_fleet();
    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    for (name, dev) in devices {
        snap = snap.with_device(name, dev);
    }
    let dp = Dataplane::from_snapshot_lazy(&snap);
    let routes_tbl = RoutesQuestion::new().execute(&dp);
    assert!(!routes_tbl.is_empty());
    assert!(routes_tbl.ensure_empty().is_err());
    assert!(routes_tbl.assert_empty().is_err());

    // Exercise LazySegmented paths: clone, iter, size_hint, row_at (hit, cached, miss), to_json, to_json_value, eq, sort, truncate, push_row, rows
    let mut cloned = routes_tbl.clone();
    assert_eq!(routes_tbl, cloned);
    let iter = routes_tbl.iter();
    assert_eq!(iter.size_hint(), (routes_tbl.len(), Some(routes_tbl.len())));
    assert_eq!((&routes_tbl).into_iter().count(), routes_tbl.len());

    assert!(routes_tbl.row_at(0).is_some());
    if routes_tbl.len() > 1 {
        assert!(routes_tbl.row_at(1).is_some());
        assert!(routes_tbl.row_at(routes_tbl.len() - 1).is_some());
    }
    assert!(routes_tbl.row_at(routes_tbl.len() + 10).is_none());

    let json = routes_tbl.to_json().expect("to_json");
    let _val = routes_tbl.to_json_value().expect("to_json_value");
    let reparsed: AnswerTable = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(reparsed, routes_tbl);

    cloned.sort_rows();
    if cloned.len() > 2 {
        cloned.truncate_rows(2);
        assert_eq!(cloned.len(), 2);
        assert_ne!(cloned, routes_tbl);
    }
    let extra_row = routes_tbl.row_at(0).expect("row 0");
    let mut pushed = routes_tbl.clone();
    pushed.push_row(extra_row);
    assert_eq!(pushed.len(), routes_tbl.len() + 1);

    let mut zeroed = routes_tbl.clone();
    zeroed.truncate_rows(0);
    assert!(zeroed.is_empty());
    zeroed.ensure_empty().expect("empty");
    zeroed.assert_empty().expect("assert_empty");

    // Materialize rows() on LazySegmented
    assert_eq!(routes_tbl.rows().len(), routes_tbl.len());
}

#[test]
fn b90_assertions_all_variants_and_combinators() {
    let cols = vec![
        AnswerColumn::new("disposition", AnswerColumnType::String),
        AnswerColumn::new("Bidirectional_Success", AnswerColumnType::Boolean),
    ];

    let empty = AnswerTable::new("reachability", cols.clone());

    let mut row_acc = AnswerRow::new();
    row_acc.insert("disposition", "accepted");
    row_acc.insert("Bidirectional_Success", true);
    let tbl_acc = AnswerTable::new("reachability", cols.clone()).with_rows(vec![row_acc.clone()]);

    let mut row_deny = AnswerRow::new();
    row_deny.insert("disposition", "denied_in");
    row_deny.insert("Bidirectional_Success", false);
    let tbl_deny = AnswerTable::new("reachability", cols.clone()).with_rows(vec![row_deny.clone()]);

    let tbl_mixed = AnswerTable::new("reachability", cols).with_rows(vec![row_acc, row_deny]);

    let all_variants = vec![
        Assertion::AllFlowsAccepted,
        Assertion::NoFlowsAccepted,
        Assertion::AllFlowsSucceeded,
        Assertion::NoFlowsSucceeded,
        Assertion::DispositionEquals {
            expected: FlowDisposition::Accepted,
        },
        Assertion::DispositionIn {
            allowed: vec![
                FlowDisposition::Accepted,
                FlowDisposition::DeliveredToSubnet,
            ],
        },
        Assertion::NoDispositionIn {
            forbidden: vec![FlowDisposition::DeniedIn, FlowDisposition::NoRoute],
        },
        Assertion::BidirectionalSuccess { expected: true },
        Assertion::BidirectionalSuccess { expected: false },
        Assertion::NoShadowedFilterLines,
        Assertion::ZeroUndefinedReferences,
        Assertion::NoReachabilityDiff,
        Assertion::RowCount { expected: 1 },
        Assertion::RowCountAtLeast { min: 1 },
        Assertion::RowCountAtMost { max: 1 },
    ];

    for table in [&empty, &tbl_acc, &tbl_deny, &tbl_mixed] {
        for assertion in &all_variants {
            let res: AssertionResult = assertion.evaluate(table);
            assert_eq!(res.is_passed(), !res.is_failed());
            let disp = format!("{res}");
            assert!(disp.contains("PASS") || disp.contains("FAIL"));
            let _ = res.clone().into_result();
        }
    }

    // Combinators: .and(), .or(), .negate(), empty AllOf/AnyOf, nested AllOf/AnyOf
    let combo_and = Assertion::AllFlowsAccepted
        .and(Assertion::RowCount { expected: 1 })
        .and(Assertion::RowCountAtLeast { min: 1 });
    assert!(combo_and.evaluate(&tbl_acc).is_passed());
    assert!(combo_and.evaluate(&tbl_deny).is_failed());

    let combo_or = Assertion::AllFlowsAccepted
        .or(Assertion::NoFlowsAccepted)
        .or(Assertion::RowCount { expected: 2 });
    assert!(combo_or.evaluate(&tbl_acc).is_passed());
    assert!(combo_or.evaluate(&tbl_deny).is_passed());
    assert!(
        Assertion::AllFlowsAccepted
            .or(Assertion::RowCount { expected: 99 })
            .evaluate(&tbl_deny)
            .is_failed()
    );

    let negated = Assertion::AllFlowsAccepted.negate();
    assert!(negated.evaluate(&tbl_deny).is_passed());
    assert!(negated.evaluate(&tbl_acc).is_failed());

    let empty_all = Assertion::AllOf { assertions: vec![] };
    assert!(empty_all.evaluate(&empty).is_passed());
    let empty_any = Assertion::AnyOf { assertions: vec![] };
    assert!(empty_any.evaluate(&empty).is_failed());
}

#[test]
fn b90_unknowns_ledger_and_epistemic_verdicts() {
    // Exercise classify_residual_lineage across all categories & impacts
    let samples = [
        vec!["router mpls".to_string()],
        vec!["router pim".to_string()],
        vec![
            "router bgp 65001".to_string(),
            "maximum-paths 4".to_string(),
        ],
        vec![
            "ip access-list extended FOO".to_string(),
            "evaluate BAR".to_string(),
        ],
        vec!["ip nat inside source static 1.1.1.1 2.2.2.2".to_string()],
        vec![
            "interface Ethernet0".to_string(),
            "storm-control broadcast level 10".to_string(),
        ],
        vec!["policy-map QOS_OUT".to_string(), "class VOICE".to_string()],
        vec!["banner motd ^hello^".to_string()],
        vec!["logging host 10.0.0.1".to_string()],
        vec!["totally-unknown-vendor-knob 42".to_string()],
    ];
    for lineage in &samples {
        let (cat, imp, _iface) = classify_residual_lineage(lineage);
        assert!(!cat.as_str().is_empty());
        assert!(!imp.as_str().is_empty());
        let _ = format!("{cat} {imp}");
    }
    for v in [
        EpistemicVerdict::Proven,
        EpistemicVerdict::Conditional,
        EpistemicVerdict::Unverifiable,
    ] {
        assert!(!v.as_str().is_empty());
        let _ = format!("{v}");
    }
    for c in [
        ResidualCategory::RoutingProtocol,
        ResidualCategory::AclOrFirewall,
        ResidualCategory::NatOrPbr,
        ResidualCategory::InterfaceOrL2,
        ResidualCategory::QosOrTrafficControl,
        ResidualCategory::SystemOrManagement,
        ResidualCategory::Other,
    ] {
        assert!(!c.as_str().is_empty());
    }
    for i in [
        ResidualImpact::Benign,
        ResidualImpact::Affecting,
        ResidualImpact::Critical,
    ] {
        assert!(!i.as_str().is_empty());
    }

    // Build vendor-neutral snapshot with synthetic ResidualConfig trees (no vendor codec!)
    let (mut devices, l1) = build_neutral_fleet();

    // Attach Affecting + Benign + interface-scoped residual to r1
    let mut r1_tree = Tree::new(Driver::for_platform(Platform::Generic));
    let _ = r1_tree.add_child(r1_tree.root, "banner motd ^Authorized Only^", false, false);
    let _ = r1_tree.add_child(r1_tree.root, "totally-unknown-knob 123", false, false);
    let if_node = r1_tree
        .add_child(r1_tree.root, "interface Ethernet0", false, false)
        .expect("if_node");
    let _ = r1_tree.add_child(if_node, "storm-control broadcast level 50", false, false);
    let mut r1_res = ResidualConfig::empty();
    r1_res.source_platform = Some(Platform::Generic);
    r1_res.tree = Box::new(r1_tree);
    let r1_cfg = devices.remove("r1").expect("r1").neutral;
    devices.insert("r1".into(), NeutralDeviceConfig::new(r1_cfg, r1_res));

    // Attach Critical residual to r2
    let mut r2_tree = Tree::new(Driver::for_platform(Platform::Generic));
    let _ = r2_tree.add_child(r2_tree.root, "mpls ldp router-id Loopback0", false, false);
    let mut r2_res = ResidualConfig::empty();
    r2_res.source_platform = Some(Platform::Generic);
    r2_res.tree = Box::new(r2_tree);
    let r2_cfg = devices.remove("r2").expect("r2").neutral;
    devices.insert("r2".into(), NeutralDeviceConfig::new(r2_cfg, r2_res));

    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    for (name, dev) in devices {
        snap = snap.with_device(name, dev);
    }

    // Ledger APIs
    let full_ledger = UnknownsLedger::for_snapshot(&snap);
    assert_eq!(full_ledger.verdict, EpistemicVerdict::Unverifiable);
    assert!(!full_ledger.triggering_reasons().is_empty());

    let r1_ledger = UnknownsLedger::from_device(&snap, "r1");
    assert_eq!(r1_ledger.verdict, EpistemicVerdict::Conditional);
    let (v1, c1) = UnknownsLedger::summarize_device(&snap, "r1");
    assert_eq!(v1, EpistemicVerdict::Conditional);
    assert!(c1 >= 2);

    let (v2, c2) = UnknownsLedger::summarize_device(&snap, "r2");
    assert_eq!(v2, EpistemicVerdict::Unverifiable);
    assert!(c2 >= 1);

    let (v3, c3) = UnknownsLedger::summarize_device(&snap, "r3");
    assert_eq!(v3, EpistemicVerdict::Proven);
    assert_eq!(c3, 0);

    let (v_missing, c_missing) = UnknownsLedger::summarize_device(&snap, "does-not-exist");
    assert_eq!(v_missing, EpistemicVerdict::Proven);
    assert_eq!(c_missing, 0);

    let subset: BTreeSet<String> = ["r1".to_string(), "r3".to_string()].into_iter().collect();
    let sub_ledger = UnknownsLedger::for_devices(&snap, &subset);
    assert_eq!(sub_ledger.verdict, EpistemicVerdict::Conditional);
    let (ev_dev, _) = epistemic_verdict_for_devices(&snap, &subset);
    assert_eq!(ev_dev, EpistemicVerdict::Conditional);

    // Path-scoped ledger & verdict from concrete traces
    let dp = Dataplane::from_snapshot_lazy(&snap);
    let traces = TracerouteEngine::new(&dp).trace(
        &StartLocation::node_vrf("r1", "default"),
        Packet::tcp("10.10.1.1", "10.20.2.1", 443)
            .expect("pkt")
            .into_flow(),
    );
    let trace_ledger = UnknownsLedger::for_traces(&snap, &traces);
    assert_eq!(trace_ledger.verdict, EpistemicVerdict::Unverifiable);
    let (ev_trace, _) = epistemic_verdict_for_traces(&snap, &traces);
    assert_eq!(ev_trace, EpistemicVerdict::Unverifiable);

    // Questions: UnknownsLedgerQuestion & FleetUnknownsSummaryQuestion
    let q_all = UnknownsLedgerQuestion::new().execute(&snap);
    assert!(!q_all.is_empty());
    let q_filtered = UnknownsLedgerQuestion::new()
        .with_nodes(vec!["r1".into(), "r2".into()])
        .with_include_dormant(true)
        .execute(&snap);
    assert!(!q_filtered.is_empty());

    let fleet_summary = FleetUnknownsSummaryQuestion::new().execute(&snap);
    assert!(!fleet_summary.is_empty());
}

#[test]
fn b90_questions_and_analysis_deep() {
    use hier_config_questions::{
        BidirectionalReachabilityQuestion, CompareFiltersQuestion, DestinationReachabilityQuestion,
        DetectLoopsQuestion, FilterTableQuestion, FindMatchingFilterLinesQuestion,
        LoopbackMultipathConsistencyQuestion, MultipathConsistencyQuestion, PrefixTracerQuestion,
        SubnetMultipathConsistencyQuestion, TableFilterOp, TablePredicate,
    };
    use hier_config_questions_core::{
        BidirectionalTracerouteQuestion, DifferentialReachabilityQuestion, EdgeType, EdgesQuestion,
        FilterLineReachabilityQuestion, InterfacePropertiesQuestion, ReachabilityQuestion,
        SearchFiltersQuestion, TestFiltersQuestion, TracerouteQuestion,
        UndefinedReferencesQuestion, UnusedStructuresQuestion,
    };
    use hier_config_symbolic::{
        Ipv6Prefix as HsIpv6Prefix, PortRange as HsPortRange, TcpFlagsMatch,
    };

    // 1. HeaderConstraint serde round-trip (IPv4 + IPv6, ports, icmp, tcp_flags) & error paths
    let hc_full = HeaderConstraint::any()
        .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 10, 1, 0), 24).expect("v4"))
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 0), 24).expect("v4"))
        .with_src_ipv6(HsIpv6Prefix::new("2001:db8:1::".parse().expect("v6"), 48).expect("v6pfx"))
        .with_dst_ipv6(HsIpv6Prefix::new("2001:db8:2::".parse().expect("v6"), 48).expect("v6pfx"))
        .with_ip_protocol(6)
        .with_src_port(HsPortRange::new(1024, 65535).expect("pr"))
        .with_dst_port(HsPortRange::single(443))
        .with_icmp_type(8)
        .with_icmp_code(0)
        .with_tcp_flags(TcpFlagsMatch::new(
            TcpFlags::SYN | TcpFlags::ACK,
            TcpFlags::SYN,
        ));
    let hc_json = serde_json::to_string(&hc_full).expect("serialize hc");
    let hc_back: HeaderConstraint = serde_json::from_str(&hc_json).expect("deserialize hc");
    assert_eq!(hc_back, hc_full);
    assert!(
        serde_json::from_str::<HeaderConstraint>(r#"{"src_prefixes":["not-a-cidr"]}"#).is_err()
    );
    assert!(
        serde_json::from_str::<HeaderConstraint>(r#"{"dst_prefixes":["999.0.0.0/8"]}"#).is_err()
    );

    // 2. Large-RIB RoutesQuestion (70 BGP prefixes) to hit shared_remote >= 64 fast path in row_at()
    let (mut devices, mut l1) = build_neutral_fleet();
    // Add 70 BGP networks + static discard routes on r1 so BGP advertises >= 64 routes to r2
    let r1_dev = devices.get_mut("r1").expect("r1");
    for i in 0u8..70u8 {
        let pfx: hier_config_ir::IpPrefix = format!("198.18.{i}.0/24").parse().expect("pfx");
        r1_dev.neutral.routing_mut().bgp_processes[0]
            .networks
            .push(pfx);
        r1_dev
            .neutral
            .routing_mut()
            .static_routes
            .push(StaticRoute::new(pfx, StaticRouteNextHop::Discard));
    }
    // Also add comprehensive route_policy references & F5 residual trunk/vlan lines on r1
    let mut rich_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    rich_stmt.match_prefix_lists.push("PL_UNDEF".into());
    rich_stmt.match_as_path_lists.push("ASP_UNDEF".into());
    rich_stmt.match_communities.push("COMM_UNDEF".into());
    rich_stmt.match_communities.push("no-export".into());
    rich_stmt.match_communities.push("65001:100".into());
    rich_stmt.match_acls.push("EDGE_OUT".into());
    rich_stmt.call_policy = Some("!RP_B".into());
    rich_stmt.match_policies.push("RP_MISSING".into());
    rich_stmt.match_conditions.push("COND_UNDEF".into());
    rich_stmt.match_interfaces.push("Ethernet0".into());
    r1_dev.neutral.policy_mut().route_policies.insert(
        "RP_RICH",
        RoutePolicy {
            name: "RP_RICH".into(),
            statements: vec![rich_stmt],
        },
    );
    // Attach F5 trunk & vlan lines to residual tree to exercise extract_f5_trunk_structures
    let mut f5_tree = Tree::new(Driver::for_platform(Platform::Generic));
    let _ = f5_tree.add_child(f5_tree.root, "net trunk /Common/trunk1 {", false, false);
    let vlan_id = f5_tree
        .add_child(f5_tree.root, "net vlan /Common/vlan10 {", false, false)
        .expect("vlan");
    let ifaces_id = f5_tree
        .add_child(vlan_id, "interfaces {", false, false)
        .expect("ifaces");
    let _ = f5_tree.add_child(ifaces_id, "/Common/trunk1 {", false, false);
    let _ = f5_tree.add_child(ifaces_id, "1.1 {", false, false);
    let _ = f5_tree.add_child(ifaces_id, "tagged", false, false);
    *r1_dev.residual.tree = f5_tree;

    // Add IPv6 interface + asymmetric return ACL on r3 (denies return to 10.10.1.0/24 on tcp)
    let r3_dev = devices.get_mut("r3").expect("r3");
    r3_dev
        .neutral
        .interfaces
        .get_mut("Ethernet0")
        .expect("r3 eth0")
        .security_mut()
        .egress_ipv4_acl = Some("RETURN_BLOCK".into());
    let mut deny_ret = AclEntry::new(AclAction::Deny);
    deny_ret.protocol = IpProtocol::Tcp;
    deny_ret.dst_prefix = Some("10.10.1.0/24".parse().expect("dst"));
    deny_ret.src_ports = vec![PortRange::single(443)];
    r3_dev.neutral.security_mut().ipv4_acls.insert(
        "RETURN_BLOCK",
        build_acl("RETURN_BLOCK", vec![deny_ret, build_permit_any_line()]),
    );
    // Add a static forwarding loop on r2 <-> r3 for 198.51.100.0/24 and 2001:db8:dead::/48
    devices
        .get_mut("r2")
        .expect("r2")
        .neutral
        .routing_mut()
        .static_routes
        .push(StaticRoute::new(
            "198.51.100.0/24".parse().expect("loop pfx"),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 2)),
            },
        ));
    devices
        .get_mut("r3")
        .expect("r3")
        .neutral
        .routing_mut()
        .static_routes
        .push(StaticRoute::new(
            "198.51.100.0/24".parse().expect("loop pfx"),
            StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)),
            },
        ));

    // Add IPv6 addresses on r1-r2 link for IPv6 reachability / FDD encoding paths
    devices
        .get_mut("r1")
        .expect("r1")
        .neutral
        .interfaces
        .get_mut("Ethernet0")
        .expect("eth0")
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:12::1/64".parse().expect("v6"));
    devices
        .get_mut("r2")
        .expect("r2")
        .neutral
        .interfaces
        .get_mut("Ethernet0")
        .expect("eth0")
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:12::2/64".parse().expect("v6"));
    // Static IPv6 loop between r1 and r2
    devices
        .get_mut("r1")
        .expect("r1")
        .neutral
        .routing_mut()
        .static_routes
        .push(StaticRoute::new(
            "2001:db8:dead::/48".parse().expect("v6 loop"),
            StaticRouteNextHop::Ip {
                address: IpAddr::V6("2001:db8:12::2".parse().expect("v6")),
            },
        ));
    devices
        .get_mut("r2")
        .expect("r2")
        .neutral
        .routing_mut()
        .static_routes
        .push(StaticRoute::new(
            "2001:db8:dead::/48".parse().expect("v6 loop"),
            StaticRouteNextHop::Ip {
                address: IpAddr::V6("2001:db8:12::1".parse().expect("v6")),
            },
        ));

    // Add a second peer link so r2 & r3 share remote routes
    l1.add_bidirectional_edge(
        NodeInterface::new("r1", "Ethernet0"),
        NodeInterface::new("r2", "Ethernet0"),
    );

    let mut snap = NetworkSnapshot::new().with_layer1(l1);
    for (name, dev) in &devices {
        snap = snap.with_device(name, dev.clone());
    }
    let dp = Dataplane::from_snapshot_lazy(&snap);

    // RoutesQuestion: exercise row_at() on both large and filtered tables
    let routes_all = RoutesQuestion::new().execute(&dp);
    assert!(routes_all.len() > 64);
    assert!(routes_all.row_at(0).is_some());
    assert!(routes_all.row_at(routes_all.len() / 2).is_some());
    assert!(routes_all.row_at(routes_all.len() - 1).is_some());
    let routes_pfx = RoutesQuestion::new()
        .with_prefix("198.18.0.0/24".parse().expect("pfx"))
        .execute(&dp);
    assert!(routes_pfx.row_at(0).is_some());

    // UndefinedReferencesQuestion & UnusedStructuresQuestion (covers F5 + route policy refs)
    let undef = UndefinedReferencesQuestion::new().execute(&snap);
    assert!(!undef.is_empty());
    let unused = UnusedStructuresQuestion::new().execute(&snap);
    assert!(!unused.is_empty());

    // SearchFiltersQuestion with FDD-exercising HeaderConstraints (ICMP type/code, TCP flags, IPv6)
    let _ = SearchFiltersQuestion::new(AclAction::Permit)
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(1)
                .with_icmp_type(8)
                .with_icmp_code(0),
        )
        .execute(&snap)
        .expect("search icmp");
    let _ = SearchFiltersQuestion::new(AclAction::Permit)
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(6)
                .with_tcp_flags(TcpFlagsMatch::new(TcpFlags::SYN, TcpFlags::SYN)),
        )
        .execute(&snap)
        .expect("search tcp flags");
    let _ = SearchFiltersQuestion::new(AclAction::Permit)
        .with_headers(HeaderConstraint::ipv6())
        .execute(&snap)
        .expect("search v6");

    // TestFiltersQuestion, FilterLineReachabilityQuestion, FindMatchingFilterLinesQuestion
    let flow443 = Packet::tcp("10.10.1.1", "10.20.2.1", 443)
        .expect("pkt")
        .into_flow();
    let _ = TestFiltersQuestion::new(flow443).execute(&snap);
    let _ = FilterLineReachabilityQuestion::new().execute(&snap);
    let _ = FindMatchingFilterLinesQuestion::new()
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(443)),
        )
        .execute(&snap)
        .expect("find matching");

    // CompareFiltersQuestion (same snapshot + differential)
    let _ = CompareFiltersQuestion::pair("EDGE_OUT", "EDGE_OUT_ALT")
        .execute_same_snapshot(&snap)
        .expect("compare same");
    let _ = CompareFiltersQuestion::new()
        .execute_differential(&snap, &snap)
        .expect("compare diff");

    // EdgesQuestion for every EdgeType
    for et in [
        EdgeType::Layer1,
        EdgeType::Layer2,
        EdgeType::Layer3,
        EdgeType::Eigrp,
    ] {
        let _ = EdgesQuestion::new(et).execute(&snap);
    }

    // InterfacePropertiesQuestion, TracerouteQuestion, BidirectionalTracerouteQuestion
    let _ = InterfacePropertiesQuestion::new().execute(&snap);
    let _ = TracerouteQuestion::new(StartLocation::node_vrf("r1", "default"), flow443).execute(&dp);
    let _ = BidirectionalTracerouteQuestion::new(StartLocation::node_vrf("r1", "default"), flow443)
        .execute(&dp);

    // ReachabilityQuestion (IPv4 + IPv6 + dual-stack)
    let _ = ReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", "default"))
        .with_headers(HeaderConstraint::ipv6())
        .execute(&dp)
        .expect("reach v6");
    let _ = DifferentialReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", "default"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 0), 24).expect("hs")),
        )
        .execute(&dp, &dp)
        .expect("diff reach");

    // Analysis questions: DetectLoops, BidirectionalReachability (asymmetric!), DestinationReachability,
    // MultipathConsistency, LoopbackMultipath, SubnetMultipath, PrefixTracer, FilterTableQuestion
    let loops = DetectLoopsQuestion::new().execute(&dp).expect("loops");
    assert!(!loops.is_empty());

    let bidir = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("r1", "default"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 10, 1, 0), 24).expect("s"))
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 1), 32).expect("d")),
        )
        .execute(&dp)
        .expect("bidir");
    assert!(!bidir.is_empty());

    let _ = DestinationReachabilityQuestion::new(
        HeaderConstraint::ipv4()
            .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 0), 24).expect("d")),
    )
    .with_start_location(StartLocation::node_vrf("r1", "default"))
    .execute(&dp)
    .expect("dest reach");

    let _ = MultipathConsistencyQuestion::new()
        .execute(&dp)
        .expect("multipath");
    let _ = LoopbackMultipathConsistencyQuestion::new()
        .execute(&dp)
        .expect("lo multipath");
    let _ = SubnetMultipathConsistencyQuestion::new()
        .execute(&dp)
        .expect("sub multipath");
    let _ = PrefixTracerQuestion::new("10.20.2.0/24".parse().expect("pfx")).execute(&dp);

    // FilterTableQuestion: Equals, NotEquals, RegexMatch, invalid regex, projection, limit
    let ft_eq = FilterTableQuestion::new()
        .with_predicate(TablePredicate::new("node", TableFilterOp::Equals, "r1"))
        .with_columns(vec!["node".into(), "network".into()])
        .execute(&routes_all)
        .expect("ft eq");
    assert!(!ft_eq.is_empty());
    let _ = FilterTableQuestion::new()
        .with_predicate(TablePredicate::new("node", TableFilterOp::NotEquals, "r1"))
        .execute(&routes_all)
        .expect("ft ne");
    let _ = FilterTableQuestion::new()
        .with_predicate(TablePredicate::new(
            "node",
            TableFilterOp::RegexMatch,
            "^r[12]$",
        ))
        .execute(&routes_all)
        .expect("ft re");
    assert!(
        FilterTableQuestion::new()
            .with_predicate(TablePredicate::new(
                "node",
                TableFilterOp::RegexMatch,
                "[invalid"
            ))
            .execute(&routes_all)
            .is_err()
    );
}

#[test]
fn b90_resiliency_audit_specifiers_introspection() {
    use hier_config_auditors::{
        ControlPlaneSecurityQuestion, RecoverySloPolicy, ResiliencyProbeFlow,
        ResiliencyScannerQuestion, RouteLeakScenario, RouteLeakSimulationQuestion,
        effective_interface_bandwidth_bps, find_resiliency_issues,
    };
    use hier_config_questions::{
        A10VirtualServerConfigurationQuestion, AaaAuthenticationLoginQuestion,
        BgpPeerConfigurationQuestion, BgpProcessConfigurationQuestion, BgpSessionStatusQuestion,
        CompareSameNameQuestion, DefinedStructuresQuestion, EndpointSelector,
        EvpnL3VniPropertiesQuestion, F5BigipVipConfigurationQuestion, FileParseStatusQuestion,
        InitIssuesQuestion, InterfaceMtuQuestion, IpsecSessionStatusQuestion, MtuComparator,
        NamedStructuresQuestion, NodePropertiesQuestion, OspfAreaConfigurationQuestion,
        OspfInterfaceConfigurationQuestion, OspfProcessConfigurationQuestion, OutliersQuestion,
        ParseWarningQuestion, ReferencedStructuresQuestion, SnmpCommunityClientsQuestion,
        SwitchedVlanPropertiesQuestion, UserProvidedLayer1EdgesQuestion,
        ViConversionStatusQuestion, ViConversionWarningQuestion,
    };
    use hier_config_questions_core::{
        ResolveFilterSpecifierQuestion, ResolveInterfaceSpecifierQuestion,
        ResolveIpSpecifierQuestion, ResolveIpsOfLocationSpecifierQuestion,
        ResolveLocationSpecifierQuestion, ResolveNodeSpecifierQuestion, parse_specifier,
        resolve_interfaces, resolve_locations, resolve_nodes,
    };

    let (mut devices, l1) = build_neutral_fleet();

    // Enrich devices for OutliersQuestion (sameDefinition & sameName) + BFD/timers/bandwidth
    for name in ["r1", "r2", "r3"] {
        let dev = devices.get_mut(name).expect("dev");
        let entries = if name == "r3" {
            vec![
                build_deny_tcp_line("10.0.0.0/8", 23),
                build_permit_any_line(),
            ]
        } else {
            vec![build_permit_any_line()]
        };
        dev.neutral
            .security_mut()
            .ipv4_acls
            .insert("COMMON_ACL", build_acl("COMMON_ACL", entries));
        if name != "r3" {
            dev.neutral.security_mut().ipv4_acls.insert(
                "MAJORITY_ONLY_ACL",
                build_acl("MAJORITY_ONLY_ACL", vec![build_permit_any_line()]),
            );
        }
    }
    // Add BFD & BGP timer residuals on r1 for resiliency_security.rs residual parsers
    let mut bfd_tree = Tree::new(Driver::for_platform(Platform::Generic));
    let ospf_n = bfd_tree
        .add_child(bfd_tree.root, "router ospf 1", false, false)
        .expect("ospf");
    let _ = bfd_tree.add_child(ospf_n, "bfd all-interfaces", false, false);
    let if_n = bfd_tree
        .add_child(bfd_tree.root, "interface Ethernet0", false, false)
        .expect("if");
    let _ = bfd_tree.add_child(if_n, "ip ospf bfd", false, false);
    let _ = bfd_tree.add_child(if_n, "bfd interval 50 min_rx 50 multiplier 3", false, false);
    let bgp_n = bfd_tree
        .add_child(bfd_tree.root, "router bgp 65001", false, false)
        .expect("bgp");
    let _ = bfd_tree.add_child(bgp_n, "neighbor 10.0.12.2 bfd", false, false);
    let _ = bfd_tree.add_child(bgp_n, "neighbor 10.0.12.2 timers 10 30", false, false);
    let _ = bfd_tree.add_child(bgp_n, "bgp hold-time 30", false, false);
    *devices.get_mut("r1").expect("r1").residual.tree = bfd_tree;

    let mut snap = NetworkSnapshot::new().with_layer1(l1.clone());
    for (name, dev) in &devices {
        snap = snap.with_device(name, dev.clone());
    }
    let dp = Dataplane::from_snapshot_lazy(&snap);

    // 1. Audit suite: NetworkCanReach (pass/fail/require_all), NetworkCannotReach (pass/fail),
    //    BgpAdjacency, OspfAdjacency, NoForwardingLoops, NoConnectivityRegression (pass/fail/missing)
    let mut r1_broken = devices["r1"].neutral.clone();
    r1_broken.security_mut().ipv4_acls.insert(
        "EDGE_OUT",
        build_acl(
            "EDGE_OUT",
            vec![
                build_deny_tcp_line("10.20.2.0/24", 443),
                build_permit_any_line(),
            ],
        ),
    );
    let mut cand_snap = NetworkSnapshot::new().with_layer1(l1);
    for (name, dev) in &devices {
        if name == "r1" {
            cand_snap =
                cand_snap.with_device(name, NeutralDeviceConfig::from_model(r1_broken.clone()));
        } else {
            cand_snap = cand_snap.with_device(name, dev.clone());
        }
    }
    let cand_dp = Dataplane::from_snapshot_lazy(&cand_snap);

    let dst_443 = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 1), 32).expect("d"))
        .with_dst_port(hier_config_symbolic::PortRange::single(443));
    let dst_22 = HeaderConstraint::ipv4()
        .with_ip_protocol(6)
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 20, 2, 1), 32).expect("d"))
        .with_dst_port(hier_config_symbolic::PortRange::single(22));

    let ep_net = EndpointSelector::parse_network("10.20.2.0/24").expect("ep net");
    assert!(EndpointSelector::parse_network("not-a-cidr").is_err());

    let audit_suite = NetworkAuditSuite::new()
        .with_assertion(
            "can_reach_pass",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device("r1"),
                dst: EndpointSelector::device("r3"),
                headers: Some(dst_443.clone()),
                require_all_headers: true,
            },
        )
        .with_assertion(
            "can_reach_fail",
            NetworkAssertion::NetworkCanReach {
                src: EndpointSelector::device("r1"),
                dst: EndpointSelector::device("r3"),
                headers: Some(dst_22.clone()),
                require_all_headers: false,
            },
        )
        .with_assertion(
            "cannot_reach_pass",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::device("r1"),
                dst: EndpointSelector::device("r3"),
                headers: Some(dst_22),
            },
        )
        .with_assertion(
            "cannot_reach_fail",
            NetworkAssertion::NetworkCannotReach {
                src: EndpointSelector::device_vrf("r1", "default"),
                dst: ep_net.clone(),
                headers: Some(dst_443.clone()),
            },
        )
        .with_assertion(
            "bgp_adj",
            NetworkAssertion::BgpAdjacency {
                device_a: "r1".into(),
                device_b: "r2".into(),
                expected_as_pair: Some((65001, 65002)),
            },
        )
        .with_assertion(
            "ospf_adj",
            NetworkAssertion::OspfAdjacency {
                device_a: "r1".into(),
                device_b: "r2".into(),
                expected_area: Some(0),
            },
        )
        .with_assertion("no_loops", NetworkAssertion::NoForwardingLoops);

    let report = audit_suite.evaluate(&snap, &dp);
    assert!(!report.findings.is_empty());
    let _ = format!("{report}");
    let _ = serde_json::to_string(&report).expect("audit json");

    let diff_suite = NetworkAuditSuite::new()
        .with_assertion(
            "no_reg_fail",
            NetworkAssertion::NoConnectivityRegression {
                protected_flows: vec![(
                    EndpointSelector::device("r1"),
                    EndpointSelector::device("r3"),
                    Some(dst_443.clone()),
                )],
            },
        )
        .with_assertion(
            "no_reg_missing_src",
            NetworkAssertion::NoConnectivityRegression {
                protected_flows: vec![(
                    EndpointSelector::device("no_such_device"),
                    EndpointSelector::device("r3"),
                    None,
                )],
            },
        )
        .with_assertion(
            "no_reg_missing_dst",
            NetworkAssertion::NoConnectivityRegression {
                protected_flows: vec![(
                    EndpointSelector::interface("r1", "Ethernet0"),
                    EndpointSelector::device("no_such_dst"),
                    None,
                )],
            },
        );
    let diff_rep_fail = diff_suite.evaluate_differential(&dp, &cand_dp);
    assert!(!diff_rep_fail.all_passed());
    let diff_rep_pass = NetworkAuditSuite::new()
        .with_assertion(
            "no_reg_pass",
            NetworkAssertion::NoConnectivityRegression {
                protected_flows: vec![(
                    EndpointSelector::device("r1"),
                    EndpointSelector::device("r3"),
                    Some(dst_443),
                )],
            },
        )
        .evaluate_differential(&dp, &dp);
    assert!(diff_rep_pass.all_passed());

    // 2. Resiliency & Control-plane security
    let _ = find_resiliency_issues(&dp);
    let probe = ResiliencyProbeFlow::new(
        StartLocation::node_vrf("r1", "default"),
        Packet::tcp("10.10.1.1", "10.20.2.1", 443)
            .expect("pkt")
            .into_flow(),
    );
    let _ = ResiliencyScannerQuestion::new()
        .with_probe_flow(probe)
        .with_recovery_policy(RecoverySloPolicy::new("fast-failover", 500, 1000))
        .execute(&dp);
    let _ = ControlPlaneSecurityQuestion::new().execute(&snap);
    let _ =
        RouteLeakSimulationQuestion::new("r2", RouteLeakScenario::rfc1918_default()).execute(&dp);

    // effective_interface_bandwidth_bps across naming conventions + explicit bandwidth
    let dummy_model = NeutralConfig::new().with_hostname("bw");
    for ifname in [
        "FourHundredGigE0/0",
        "HundredGigE0/0",
        "FortyGigE0/0",
        "TwentyFiveGigE0/0",
        "TenGigabitEthernet0/0",
        "GigabitEthernet0/0",
        "FastEthernet0/0",
        "Ethernet0",
    ] {
        let mut iface = NeutralInterface::new(ifname);
        assert!(effective_interface_bandwidth_bps(&iface, &dummy_model) > 0);
        iface.bandwidth_kbps = Some(250_000);
        assert!(effective_interface_bandwidth_bps(&iface, &dummy_model) > 0);
    }

    // 3. Specifiers grammar & questions
    for expr in [
        "r1, r2",
        "r* \\ r_iso",
        "(r1, r2) & r*",
        "/^r[12]$/",
        "@enter(r1[Ethernet0])",
        "@vrf(default)",
        "r1[Ethernet0]",
        "10.10.1.0/24",
        "10.10.1.1-10.10.1.10",
    ] {
        let parsed = parse_specifier(expr).expect("parse specifier");
        let _ = resolve_nodes(&parsed, &snap);
        let _ = resolve_interfaces(&parsed, &snap);
        let _ = resolve_locations(&parsed, &snap);
    }
    assert!(parse_specifier("@connectedTo(10.0.12.0/30)").is_err());
    assert!(parse_specifier("((unbalanced").is_err());
    assert!(parse_specifier("/unterminated").is_err());

    let _ = ResolveNodeSpecifierQuestion::new("r* \\ r_iso").execute(&snap);
    let _ = ResolveInterfaceSpecifierQuestion::new("r1[Ethernet0]").execute(&snap);
    let _ = ResolveFilterSpecifierQuestion::new("EDGE_OUT").execute(&snap);
    let _ = ResolveIpSpecifierQuestion::new("10.10.1.0/24").execute(&snap);
    let _ = ResolveLocationSpecifierQuestion::new("r1").execute(&snap);
    let _ = ResolveIpsOfLocationSpecifierQuestion::new("r1").execute(&snap);

    // 4. Introspection questions (including OutliersQuestion sameDefinition & sameName!)
    let mut out_all = OutliersQuestion::new();
    out_all.hypothesis = Some("all".into());
    let out_tbl = out_all.execute(&snap);
    assert!(!out_tbl.is_empty());
    let mut out_same_def = OutliersQuestion::new();
    out_same_def.hypothesis = Some("sameDefinition".into());
    let _ = out_same_def.execute(&snap);
    let mut out_same_name = OutliersQuestion::new();
    out_same_name.hypothesis = Some("sameName".into());
    let _ = out_same_name.execute(&snap);

    let _ = CompareSameNameQuestion::new().execute(&snap);
    let _ = DefinedStructuresQuestion::new().execute(&snap);
    let _ = ReferencedStructuresQuestion::new().execute(&snap);
    let _ = NamedStructuresQuestion::new().execute(&snap);
    let _ = NodePropertiesQuestion::new().execute(&snap);
    for cmp in [
        MtuComparator::Lt,
        MtuComparator::Le,
        MtuComparator::Eq,
        MtuComparator::Ge,
        MtuComparator::Gt,
    ] {
        let _ = InterfaceMtuQuestion::new(1500, cmp).execute(&snap);
    }
    let _ = BgpPeerConfigurationQuestion::new().execute(&snap);
    let _ = BgpProcessConfigurationQuestion::new().execute(&snap);
    let _ = BgpSessionStatusQuestion::new().execute(&dp);
    let _ = OspfAreaConfigurationQuestion::new().execute(&snap);
    let _ = OspfInterfaceConfigurationQuestion::new().execute(&snap);
    let _ = OspfProcessConfigurationQuestion::new().execute(&snap);
    let _ = SwitchedVlanPropertiesQuestion::new().execute(&snap);
    let _ = UserProvidedLayer1EdgesQuestion::new().execute(&snap);
    let _ = EvpnL3VniPropertiesQuestion::new().execute(&snap);
    let _ = IpsecSessionStatusQuestion::new().execute(&dp);
    let _ = AaaAuthenticationLoginQuestion::new().execute(&snap);
    let _ = SnmpCommunityClientsQuestion::new().execute(&snap);
    let _ = FileParseStatusQuestion::new().execute(&snap);
    let _ = InitIssuesQuestion::new().execute(&snap);
    let _ = ParseWarningQuestion::new().execute(&snap);
    let _ = ViConversionStatusQuestion::new().execute(&snap);
    let _ = ViConversionWarningQuestion::new().execute(&snap);
    let _ = A10VirtualServerConfigurationQuestion::new().execute(&dp);
    let _ = F5BigipVipConfigurationQuestion::new().execute(&dp);
}

#[test]
fn b90_routing_batfish_policy_mgmt_minesweeper_compat() {
    use hier_config_auditors::{
        SiteSymmetryQuestion, extract_config_signature, extract_device_signature,
        jaccard_similarity,
    };
    use hier_config_questions::{
        AdjacencyObstructionsQuestion, BgpEdgesQuestion, BgpSessionCompatibilityQuestion,
        ComparePeerGroupPoliciesQuestion, CompareRoutePoliciesQuestion, IsisEdgesQuestion,
        IsisProcessConfigQuestion, IsisSessionCompatibilityQuestion, Layer3EdgesQuestion,
        LinuxTcQosQuestion, ManagementPostureQuestion, NatRulesQuestion, NfvChainsQuestion,
        OspfEdgesQuestion, OspfSessionCompatibilityQuestion, PbrPoliciesQuestion,
        PolicyPathQuestion, SdWanPathsQuestion, SearchRoutePoliciesQuestion, StpTopologyQuestion,
        TelemetryAndFlowQuestion, TransferBddValidationQuestion, VendorExtensionsQuestion,
        ViModelQuestion, VirtualServersQuestion, VrrpPropertiesQuestion, ZonePoliciesQuestion,
        assert_route_policies_equivalent, assert_route_policy_never_permits,
    };
    use hier_config_questions_core::{
        BgpRibQuestion, DifferentialRoutesQuestion, IpOwnersQuestion, LpmRoutesQuestion,
        RoutePolicyDirection, TestRoutePoliciesQuestion, UniqueIpAssignmentsQuestion,
    };

    let (mut devices, l1) = build_neutral_fleet();

    // Add duplicate IP on r_iso for UniqueIpAssignments / IpOwners, and BGP mismatch on r3
    devices
        .get_mut("r_iso")
        .expect("r_iso")
        .neutral
        .interfaces
        .insert(
            "Ethernet0".into(),
            NeutralInterface::new("Ethernet0")
                .with_ipv4_address("10.1.1.1/32".parse().expect("dup ip")),
        );
    let mut bgp3 = BgpProcess::new(65003);
    bgp3.router_id = Some(Ipv4Addr::new(10, 3, 3, 3));
    let mut nbr3 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)));
    nbr3.remote_as = Some(65999); // mismatched AS with r2 (65002)!
    bgp3.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 23, 1)), nbr3);
    devices
        .get_mut("r3")
        .expect("r3")
        .neutral
        .routing_mut()
        .bgp_processes
        .push(bgp3);

    let mut snap = NetworkSnapshot::new().with_layer1(l1.clone());
    for (name, dev) in &devices {
        snap = snap.with_device(name, dev.clone());
    }
    let dp = Dataplane::from_snapshot_lazy(&snap);

    // Candidate snapshot with an added static route on r3 for DifferentialRoutesQuestion
    let mut devices2 = devices.clone();
    devices2
        .get_mut("r3")
        .expect("r3")
        .neutral
        .routing_mut()
        .static_routes
        .push(StaticRoute::new(
            "203.0.113.0/24".parse().expect("pfx"),
            StaticRouteNextHop::Discard,
        ));
    let mut snap2 = NetworkSnapshot::new().with_layer1(l1);
    for (name, dev) in &devices2 {
        snap2 = snap2.with_device(name, dev.clone());
    }
    let dp2 = Dataplane::from_snapshot_lazy(&snap2);

    // Routing sessions & adjacency obstructions
    let _ = BgpSessionCompatibilityQuestion::new().execute(&dp);
    let _ = OspfSessionCompatibilityQuestion::new().execute(&dp);
    let _ = AdjacencyObstructionsQuestion::new().execute(&dp);

    // Batfish questions
    let _ = BgpRibQuestion::new().execute(&dp);
    let diff_routes = DifferentialRoutesQuestion::new().execute(&dp, &dp2);
    assert!(!diff_routes.is_empty());
    let _ = IpOwnersQuestion::new().execute(&dp);
    let _ = UniqueIpAssignmentsQuestion::new().execute(&dp);
    let _ = LpmRoutesQuestion::new(IpAddr::V4(Ipv4Addr::new(10, 20, 2, 1))).execute(&dp);
    let ctx = hier_config_ir::RoutePolicyContext::new("10.10.1.0/24".parse().expect("pfx"));
    let _ = TestRoutePoliciesQuestion::new(ctx.clone())
        .with_direction(RoutePolicyDirection::In)
        .execute(&snap);
    let _ = TestRoutePoliciesQuestion::new(ctx)
        .with_direction(RoutePolicyDirection::Out)
        .execute(&snap);

    // Policy path
    let flow443 = Packet::tcp("10.10.1.1", "10.20.2.1", 443)
        .expect("pkt")
        .into_flow();
    let pp =
        PolicyPathQuestion::new(StartLocation::node_vrf("r1", "default"), flow443).execute(&dp);
    assert!(!pp.forward_paths.is_empty());

    // Management, telemetry, vendor extensions
    let _ = ManagementPostureQuestion::new().evaluate(&snap);
    let _ = ManagementPostureQuestion {
        nodes: vec!["r1".into()],
        failures_only: true,
    }
    .evaluate(&snap);
    let _ = TelemetryAndFlowQuestion::new().evaluate(&snap);
    let _ = VendorExtensionsQuestion::new().evaluate(&snap);

    // Minesweeper
    let constraints = hier_config_minesweeper::BgpRouteConstraints::new();
    let _ = CompareRoutePoliciesQuestion::new("RP_A", "RP_B").execute(&snap);
    let _ = ComparePeerGroupPoliciesQuestion::new("PG_A", "PG_B", RoutePolicyDirection::In)
        .execute(&snap);
    let _ = SearchRoutePoliciesQuestion::new(constraints.clone(), RoutePolicyAction::Permit)
        .execute(&snap);
    let _ =
        assert_route_policies_equivalent(&snap, Some("r1"), "RP_A", "RP_A", constraints.clone());
    let _ =
        assert_route_policies_equivalent(&snap, Some("r1"), "RP_A", "RP_B", constraints.clone());
    let _ = assert_route_policy_never_permits(&snap, Some("r1"), "RP_B", constraints.clone());
    let _ = assert_route_policy_never_permits(&snap, Some("r1"), "RP_A", constraints);

    // Site symmetry
    let _ = SiteSymmetryQuestion::new().execute(&snap);
    let sig1 = extract_device_signature(&devices["r1"]);
    let sig2 = extract_config_signature(&devices["r2"].neutral);
    let _ = jaccard_similarity(&sig1.features, &sig2.features);

    // VRRP & compat questions
    let _ = BgpEdgesQuestion::new().execute(&dp);
    let _ = Layer3EdgesQuestion::new().execute(&snap);
    let _ = OspfEdgesQuestion::new().execute(&dp);
    let _ = TransferBddValidationQuestion::new().execute(&snap);
    let _ = ViModelQuestion::new().execute(&snap);
    let _ = VrrpPropertiesQuestion::new().execute(&snap);

    // Smaller domain modules
    let _ = IsisEdgesQuestion::new().execute(&dp);
    let _ = IsisProcessConfigQuestion::new().execute(&dp);
    let _ = IsisSessionCompatibilityQuestion::new().execute(&dp);
    let _ = NfvChainsQuestion::new().execute(&dp);
    let _ = SdWanPathsQuestion::new().execute(&dp, &hier_config_dataplane::SlaEvaluator::new());
    let _ = PbrPoliciesQuestion::new().execute(&dp);
    let _ = LinuxTcQosQuestion::new("r1", "Ethernet0", flow443).execute(&dp);
    let _ = ZonePoliciesQuestion::new().execute(&snap);
    let _ = NatRulesQuestion::new().execute(&snap);
    let _ = VirtualServersQuestion::new().execute(&dp);
    let _ = StpTopologyQuestion::new().execute(&snap);
}

#[test]
fn b90_scale_parallel_loops_lazy_routes_and_columnar_widening() {
    use hier_config_questions::DetectLoopsQuestion;

    // 2 routers with >= 4,200 static routes so:
    //  1) DetectLoopsQuestion hits its parallel sweep path (`est_fib_entries >= 4_096`),
    //  2) RoutesQuestion produces a `LazySegmented` AnswerTable with > 256 distinct values
    //     (exercising `ColumnIndices::U16` widening + `PackedRoutesSegmentProvider::row_at` +
    //     `LazySegmented` clone/iter/row_at/sort/truncate/push_row/to_json/eq!).
    let mut s1 = NeutralConfig::new().with_hostname("s1");
    s1.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.0.0.1/30".parse().expect("s1 eth0")),
    );
    s1.interfaces
        .get_mut("Ethernet0")
        .expect("eth0")
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:ff::1/64".parse().expect("v6"));

    let mut s2 = NeutralConfig::new().with_hostname("s2");
    s2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0")
            .with_ipv4_address("10.0.0.2/30".parse().expect("s2 eth0")),
    );
    s2.interfaces
        .get_mut("Ethernet0")
        .expect("eth0")
        .l3_mut()
        .ipv6_addresses
        .push("2001:db8:ff::2/64".parse().expect("v6"));

    // 4,200 static routes on s1 -> s2 (and 1 loop route back s2 -> s1)
    let nh_s2 = StaticRouteNextHop::Ip {
        address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    };
    for i in 0u32..4_200u32 {
        let b1 = ((i >> 8) & 0xFF) as u8;
        let b2 = (i & 0xFF) as u8;
        let pfx: hier_config_ir::IpPrefix =
            format!("172.{}.{b2}.0/24", 16 + b1).parse().expect("pfx");
        s1.routing_mut()
            .static_routes
            .push(StaticRoute::new(pfx, nh_s2.clone()));
    }
    // IPv4 loop + IPv6 loop between s1 and s2
    s2.routing_mut().static_routes.push(StaticRoute::new(
        "172.16.0.0/24".parse().expect("loop v4"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        },
    ));
    s1.routing_mut().static_routes.push(StaticRoute::new(
        "2001:db8:dead::/48".parse().expect("loop v6"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:ff::2".parse().expect("v6")),
        },
    ));
    s2.routing_mut().static_routes.push(StaticRoute::new(
        "2001:db8:dead::/48".parse().expect("loop v6"),
        StaticRouteNextHop::Ip {
            address: IpAddr::V6("2001:db8:ff::1".parse().expect("v6")),
        },
    ));

    // Also add 260 BGP routes advertised from s1 to s2 so s2 has shared_remote >= 64
    let mut bgp1 = BgpProcess::new(65101);
    bgp1.router_id = Some(Ipv4Addr::new(10, 0, 0, 1));
    let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    n1.remote_as = Some(65102);
    bgp1.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), n1);
    for i in 0u16..260u16 {
        let pfx: hier_config_ir::IpPrefix = format!("198.18.{}.{}/32", i / 256, i % 256)
            .parse()
            .expect("bgp pfx");
        bgp1.networks.push(pfx);
        s1.routing_mut()
            .static_routes
            .push(StaticRoute::new(pfx, StaticRouteNextHop::Discard));
    }
    s1.routing_mut().bgp_processes.push(bgp1);

    let mut bgp2 = BgpProcess::new(65102);
    bgp2.router_id = Some(Ipv4Addr::new(10, 0, 0, 2));
    let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    n2.remote_as = Some(65101);
    bgp2.neighbors
        .insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), n2);
    s2.routing_mut().bgp_processes.push(bgp2);

    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("s1", "Ethernet0"),
        NodeInterface::new("s2", "Ethernet0"),
    );
    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("s1", NeutralDeviceConfig::from_model(s1))
        .with_device("s2", NeutralDeviceConfig::from_model(s2));
    let dp = Dataplane::from_snapshot_lazy(&snap);

    // 1. Parallel DetectLoopsQuestion sweep (`est_fib_entries >= 4_096`)
    let loops = DetectLoopsQuestion::new()
        .execute(&dp)
        .expect("parallel loops");
    assert!(!loops.is_empty());

    // 2. Large LazySegmented RoutesQuestion
    let routes = RoutesQuestion::new().execute(&dp);
    assert!(routes.len() >= 4_200);
    // Hit row_at(0) on both chunks (including s2 with shared_remote >= 64!)
    assert!(routes.row_at(0).is_some());
    assert!(routes.row_at(1).is_some());
    assert!(routes.row_at(routes.len() - 1).is_some());
    assert!(routes.row_at(routes.len() + 100).is_none());

    // Streaming iter + size_hint + clone + eq + truncate + sort + push_row + to_json on LazySegmented
    let mut cloned = routes.clone();
    assert_eq!(cloned, routes);
    assert_eq!(
        routes.iter().size_hint(),
        (routes.len(), Some(routes.len()))
    );
    assert_eq!(routes.iter().take(25).count(), 25);

    cloned.sort_rows();
    cloned.truncate_rows(20);
    assert_eq!(cloned.len(), 20);
    assert_ne!(cloned, routes);
    let json = cloned.to_json().expect("lazy to_json");
    let _val = cloned.to_json_value().expect("lazy to_json_value");
    let reparsed: AnswerTable = serde_json::from_str(&json).expect("reparse lazy");
    assert_eq!(reparsed.len(), 20);

    let first_row = cloned.row_at(0).expect("row 0");
    cloned.push_row(first_row);
    assert_eq!(cloned.len(), 21);

    let mut zeroed = routes.clone();
    zeroed.truncate_rows(0);
    assert!(zeroed.is_empty());

    // Materialize rows() on a truncated LazySegmented table
    let mut mat = routes.clone();
    mat.truncate_rows(300);
    assert_eq!(mat.rows().len(), 300);
}

#[test]
fn b90_ecmp_diamond_bidir_witness_and_fdd_encoding() {
    use hier_config_questions::{BidirectionalReachabilityQuestion, MultipathConsistencyQuestion};
    use hier_config_symbolic::{
        FddArena, Ipv6Prefix as HsIpv6Prefix, PortRange as HsPortRange, TcpFlagsMatch,
    };

    // 1. HeaderConstraint FDD encoding (IPv4 + IPv6 + ports + icmp_type + icmp_code + tcp_flags + mismatches)
    let mut fdd = FddArena::new();
    let hc_v4 = HeaderConstraint::ipv4()
        .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 40, 0, 0), 24).expect("s"))
        .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 50, 0, 0), 24).expect("d"))
        .with_ip_protocol(6)
        .with_src_port(HsPortRange::new(1024, 65535).expect("sp"))
        .with_dst_port(HsPortRange::single(443))
        .with_tcp_flags(TcpFlagsMatch::new(
            TcpFlags::SYN | TcpFlags::ACK,
            TcpFlags::SYN,
        ));
    assert!(hc_v4.encode_ipv4_fdd(&mut fdd).is_some());
    assert!(hc_v4.encode_ipv6_fdd(&mut fdd).is_none());

    let hc_icmp = HeaderConstraint::ipv4()
        .with_ip_protocol(1)
        .with_icmp_type(8)
        .with_icmp_code(0);
    assert!(hc_icmp.encode_ipv4_fdd(&mut fdd).is_some());

    let hc_v6 = HeaderConstraint::ipv6()
        .with_src_ipv6(HsIpv6Prefix::new("2001:db8:1::".parse().expect("v6"), 48).expect("s6"))
        .with_dst_ipv6(HsIpv6Prefix::new("2001:db8:2::".parse().expect("v6"), 48).expect("d6"));
    assert!(hc_v6.encode_ipv6_fdd(&mut fdd).is_some());
    assert!(hc_v6.encode_ipv4_fdd(&mut fdd).is_none());

    // 2. 4-node diamond ECMP topology (d_src -> {d_mid1, d_mid2} -> d_dst)
    let make_ospf = |rid: Ipv4Addr| {
        let mut o = OspfProcess::new("1");
        o.router_id = Some(rid);
        o.networks.push(OspfNetwork {
            prefix: "10.0.0.0/8".parse().expect("net"),
            area: 0,
        });
        o
    };

    let mut d_src = NeutralConfig::new().with_hostname("d_src");
    d_src.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.0.1.1/30".parse().expect("ip")),
    );
    d_src.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.0.2.1/30".parse().expect("ip")),
    );
    d_src.interfaces.insert(
        "Vlan40".into(),
        NeutralInterface::new("Vlan40").with_ipv4_address("10.40.0.1/24".parse().expect("ip")),
    );
    d_src
        .routing_mut()
        .ospf_processes
        .push(make_ospf(Ipv4Addr::new(10, 0, 0, 1)));

    let mut d_mid1 = NeutralConfig::new().with_hostname("d_mid1");
    d_mid1.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.0.1.2/30".parse().expect("ip")),
    );
    d_mid1.interfaces.insert(
        "Ethernet1".into(),
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.0.3.1/30".parse().expect("ip")),
    );
    d_mid1
        .routing_mut()
        .ospf_processes
        .push(make_ospf(Ipv4Addr::new(10, 0, 0, 2)));

    let mut d_mid2 = NeutralConfig::new().with_hostname("d_mid2");
    d_mid2.interfaces.insert(
        "Ethernet0".into(),
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.0.2.2/30".parse().expect("ip")),
    );
    let mut mid2_e1 =
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.0.4.1/30".parse().expect("ip"));
    mid2_e1.security_mut().egress_ipv4_acl = Some("ASYM_ECMP".into());
    d_mid2.interfaces.insert("Ethernet1".into(), mid2_e1);
    d_mid2.security_mut().ipv4_acls.insert(
        "ASYM_ECMP",
        build_acl(
            "ASYM_ECMP",
            vec![
                build_deny_tcp_line("10.50.0.0/24", 8080),
                build_permit_any_line(),
            ],
        ),
    );
    d_mid2
        .routing_mut()
        .ospf_processes
        .push(make_ospf(Ipv4Addr::new(10, 0, 0, 3)));

    let mut d_dst = NeutralConfig::new().with_hostname("d_dst");
    let mut dst_e0 =
        NeutralInterface::new("Ethernet0").with_ipv4_address("10.0.3.2/30".parse().expect("ip"));
    dst_e0.security_mut().egress_ipv4_acl = Some("RET_FILTER".into());
    d_dst.interfaces.insert("Ethernet0".into(), dst_e0);
    let mut dst_e1 =
        NeutralInterface::new("Ethernet1").with_ipv4_address("10.0.4.2/30".parse().expect("ip"));
    dst_e1.security_mut().egress_ipv4_acl = Some("RET_FILTER".into());
    d_dst.interfaces.insert("Ethernet1".into(), dst_e1);
    d_dst.interfaces.insert(
        "Vlan50".into(),
        NeutralInterface::new("Vlan50").with_ipv4_address("10.50.0.1/24".parse().expect("ip")),
    );
    // Block TCP return from port 443 to 10.40.0.0/24, while permitting UDP/ICMP return!
    let mut block_ret_443 = AclEntry::new(AclAction::Deny);
    block_ret_443.protocol = IpProtocol::Tcp;
    block_ret_443.dst_prefix = Some("10.40.0.0/24".parse().expect("dst"));
    block_ret_443.src_ports = vec![PortRange::single(443)];
    d_dst.security_mut().ipv4_acls.insert(
        "RET_FILTER",
        build_acl("RET_FILTER", vec![block_ret_443, build_permit_any_line()]),
    );
    d_dst
        .routing_mut()
        .ospf_processes
        .push(make_ospf(Ipv4Addr::new(10, 0, 0, 4)));

    let mut l1 = Layer1Topology::new();
    l1.add_bidirectional_edge(
        NodeInterface::new("d_src", "Ethernet0"),
        NodeInterface::new("d_mid1", "Ethernet0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("d_src", "Ethernet1"),
        NodeInterface::new("d_mid2", "Ethernet0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("d_mid1", "Ethernet1"),
        NodeInterface::new("d_dst", "Ethernet0"),
    );
    l1.add_bidirectional_edge(
        NodeInterface::new("d_mid2", "Ethernet1"),
        NodeInterface::new("d_dst", "Ethernet1"),
    );

    let snap = NetworkSnapshot::new()
        .with_layer1(l1)
        .with_device("d_src", NeutralDeviceConfig::from_model(d_src))
        .with_device("d_mid1", NeutralDeviceConfig::from_model(d_mid1))
        .with_device("d_mid2", NeutralDeviceConfig::from_model(d_mid2))
        .with_device("d_dst", NeutralDeviceConfig::from_model(d_dst));
    let dp = Dataplane::from_snapshot_lazy(&snap);

    // MultipathConsistencyQuestion hits ecmp_reconvergence_node + SharedEcmpV4ScanResult
    let mp = MultipathConsistencyQuestion::new()
        .execute(&dp)
        .expect("multipath diamond");
    assert!(!mp.is_empty());

    // BidirectionalReachabilityQuestion with mixed return-ok (UDP/ICMP/TCP 80) and return-blocked (TCP 443)
    // hits find_return_guided_witness, translate_reverse_witness_to_forward, preferred_reverse_witness, carve_witness_class!
    let bidir_all = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("d_src", "default"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 40, 0, 1), 32).expect("s"))
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 50, 0, 1), 32).expect("d")),
        )
        .execute(&dp)
        .expect("bidir mixed");
    assert!(!bidir_all.is_empty());

    let bidir_tcp443 = BidirectionalReachabilityQuestion::new()
        .with_start_location(StartLocation::node_vrf("d_src", "default"))
        .with_headers(
            HeaderConstraint::ipv4()
                .with_ip_protocol(6)
                .with_src_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 40, 0, 1), 32).expect("s"))
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(10, 50, 0, 1), 32).expect("d"))
                .with_dst_port(HsPortRange::single(443)),
        )
        .execute(&dp)
        .expect("bidir tcp443");
    assert!(!bidir_tcp443.is_empty());
}
