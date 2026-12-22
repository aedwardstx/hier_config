use super::*;

pub(super) fn run_answer_and_questions_invariants_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
    route_count: usize,
) {
    use std::fmt::Write as _;
    // 1. Bulk-route snapshot (> 2,048 rows) for LazySegmentedColumnar & Columnar storage.
    let mut cfg = String::from(
        "hostname bulk-rtr\nvrf definition cust-a\n address-family ipv4\n exit-address-family\n!\n\
         interface GigabitEthernet0/0\n ip address 10.250.0.1 255.255.255.0\n ipv6 address 2001:db8:fa::1/64\n no shutdown\n!\n\
         interface GigabitEthernet0/1\n vrf forwarding cust-a\n ip address 10.251.0.1 255.255.255.0\n no shutdown\n!\n",
    );
    append_ios_static_routes(&mut cfg, route_count.saturating_sub(150), "10.250.0.2");
    cfg.push_str(
        "ip route 198.18.0.0 255.255.255.0 10.250.0.2 10\n\
         ip route 198.18.0.0 255.255.255.0 10.250.0.3 10\n\
         ip route 198.18.1.0 255.255.255.0 GigabitEthernet0/0 10.250.0.2\n\
         ip route 198.18.2.0 255.255.255.0 GigabitEthernet0/0\n\
         ip route 198.18.3.0 255.255.255.0 Null0\n\
         ipv6 route 2001:db8:100::/48 2001:db8:fa::2\n\
         ipv6 route 2001:db8:200::/48 Null0\n",
    );
    for i in 0..160usize {
        let _ = writeln!(
            cfg,
            "ip route vrf cust-a 10.{}.0.0 255.255.0.0 10.251.0.2",
            10 + (i % 200)
        );
    }
    let (_, bulk_dp) = dp_from_ios(&[("bulk-rtr", &cfg)]);

    let lazy_table = RoutesQuestion::new().execute(&bulk_dp);
    assert!(
        lazy_table.len() > 2_048,
        "scenario '{scenario_name}': expected >2048 routes for lazy segmented path, got {}",
        lazy_table.len()
    );
    assert!(!lazy_table.is_empty());
    for (idx, col_name) in [
        (0, "network"),
        (lazy_table.len() / 2, "node"),
        (lazy_table.len() - 1, "vrf"),
    ] {
        assert!(
            lazy_table
                .row_at(idx)
                .expect("lazy row")
                .get(col_name)
                .is_some()
        );
    }
    assert_eq!(lazy_table.question(), "routes");
    assert_ne!(lazy_table.columns().len(), 0);
    let _ = exercise_answer_table_lifecycle(lazy_table, 25, Some("\"routes\""));

    // Columnar storage (<= 2048 rows) with limit & prefix filters.
    assert!(
        RoutesQuestion::new()
            .with_limit(0)
            .execute(&bulk_dp)
            .is_empty()
    );
    let limited_small = RoutesQuestion::new().with_limit(12).execute(&bulk_dp);
    assert_eq!(limited_small.len(), 12);
    let _ = exercise_answer_table_lifecycle(limited_small, 6, Some("\"routes\""));

    assert!(
        !RoutesQuestion::new()
            .with_prefix(pfx("198.18.0.0/24"))
            .execute(&bulk_dp)
            .is_empty()
    );
    assert!(
        RoutesQuestion::new()
            .with_prefix(pfx("203.0.113.0/24"))
            .execute(&bulk_dp)
            .is_empty()
    );

    // 2. AnswerRow & AnswerValue ordering/equality/mutation across all variants.
    let mut r_default = AnswerRow::default();
    assert!(r_default.is_empty());
    for (k, v) in [
        ("b", AnswerValue::from(true)),
        ("a", AnswerValue::from(-5_i64)),
        ("c", AnswerValue::from(10_u64)),
        ("e", AnswerValue::from("hello")),
        ("f", AnswerValue::Null),
        ("g", AnswerValue::from(vec![AnswerValue::from(1_u8)])),
        (
            "h",
            AnswerValue::from(BTreeMap::from([("k".to_string(), AnswerValue::from("v"))])),
        ),
    ] {
        r_default.insert(k, v);
    }
    assert_eqs!(r_default.len() => 7, r_default.values().count() => 7);
    let mut r_other = r_default.clone();
    r_other.insert("e", AnswerValue::from("world"));
    assert_ne!(r_default, r_other);
    assert!(r_default < r_other && r_default.partial_cmp(&r_other).is_some());
    let _ = serde_json::to_value(&r_default).expect("serialize AnswerRow");

    let vals = [
        AnswerValue::Null,
        AnswerValue::Bool(false),
        AnswerValue::Bool(true),
        AnswerValue::Int(-1),
        AnswerValue::Int(5),
        AnswerValue::UInt(5),
        AnswerValue::from("abc"),
        AnswerValue::from(vec![AnswerValue::from(1_u8)]),
        AnswerValue::from(BTreeMap::from([("x".to_string(), AnswerValue::Null)])),
    ];
    for a in &vals {
        for b in &vals {
            let _ = (a.cmp(b), a == b);
        }
    }

    // 3. HeaderConstraint FDD/BDD encoding (IPv4 + IPv6 + dual-stack) and QuestionError Display/source.
    let mut fdd_arena = FddArena::new();
    let hc_v4_full = hc_v4()
        .with_src_ipv4(hs_v4(10, 0, 0, 0, 24))
        .with_dst_ipv4(hs_v4(10, 1, 0, 0, 24))
        .with_ip_protocol(6)
        .with_src_port(HsPortRange::single(12345))
        .with_dst_port(HsPortRange::single(443))
        .with_icmp_type(8)
        .with_icmp_code(0)
        .with_tcp_flags(TcpFlagsMatch::new(
            TcpFlags::SYN | TcpFlags::ACK,
            TcpFlags::SYN,
        ));
    let hc_v6 = HeaderConstraint::ipv6()
        .with_src_ipv6(hs_v6_str("2001:db8:1::", 64))
        .with_dst_ipv6(hs_v6_str("2001:db8:2::", 64))
        .with_ip_protocol(58)
        .with_icmp_type(128)
        .with_icmp_code(0)
        .with_tcp_flags(TcpFlagsMatch::new(TcpFlags::SYN, TcpFlags::SYN));
    let hc_any = HeaderConstraint::any();
    let mut bdd_arena = BddArena::new();
    for (hc, exp_v4, exp_v6) in [
        (&hc_v4_full, true, false),
        (&hc_v6, false, true),
        (&hc_any, true, true),
    ] {
        assert_eq!(hc.encode_ipv4_fdd(&mut fdd_arena).is_some(), exp_v4);
        assert_eq!(hc.encode_ipv6_fdd(&mut fdd_arena).is_some(), exp_v6);
        let _ = hc.encode(&mut bdd_arena).expect("encode bdd");
    }

    if let Err(err) = ReachabilityQuestion::new()
        .with_headers(hc_v4_full)
        .with_max_bdd_nodes(1)
        .execute(dataplane)
    {
        assert_ne!(err.to_string(), "");
        assert!(std::error::Error::source(&err).is_some());
    }

    // 4. DifferentialReachabilityQuestion, BidirectionalTracerouteQuestion, EdgesQuestion.
    let _ = DifferentialReachabilityQuestion::new()
        .with_headers(hc_v4())
        .with_target_dispositions(vec![FlowDisposition::Accepted, FlowDisposition::DeniedIn])
        .with_max_hops(16)
        .with_max_bdd_nodes(200_000)
        .execute_snapshots(snapshot, snapshot)
        .expect("differential reachability execute_snapshots");

    if let Some((first_node, _)) = snapshot.devices().iter().next() {
        let _ = BidirectionalTracerouteQuestion::new(
            loc(first_node),
            tcp_syn_flow(ip4("10.0.0.1"), ip4("10.0.0.2"), 40000, 443),
        )
        .with_max_hops(12)
        .execute(dataplane);
    }

    let topo = dataplane.topology();
    for et in [
        EdgeType::Layer1,
        EdgeType::Layer2,
        EdgeType::Layer3,
        EdgeType::Eigrp,
    ] {
        let _ = EdgesQuestion::new(et).execute_with_topology(snapshot, topo);
    }
    let _ = EdgesQuestion::new(EdgeType::Eigrp)
        .with_limit(5)
        .execute_dataplane(dataplane);
}

pub(super) fn run_questions_deep_surface_invariants_check(
    scenario_name: &str,
    snapshot: &NetworkSnapshot,
    dataplane: &Dataplane,
) {
    // A. Bulk 2-router topology (>= 4,096 FIB entries)
    let mut r1_cfg = String::from(
        "hostname bulk-r1\nvrf definition cust-a\n address-family ipv4\n exit-address-family\n!\n\
         interface Loopback0\n ip address 10.99.255.1 255.255.255.255\n ipv6 address 2001:db8:ff::1/128\n!\n\
         interface GigabitEthernet0/0\n ip address 10.99.0.1 255.255.255.252\n ipv6 address 2001:db8:99::1/64\n no shutdown\n!\n\
         interface GigabitEthernet0/1\n vrf forwarding cust-a\n ip address 10.98.0.1 255.255.255.0\n no shutdown\n!\n\
         ip route 0.0.0.0 0.0.0.0 10.99.0.2\nip route 198.51.100.0 255.255.255.0 10.99.0.2\n\
         ip route 10.0.0.0 255.255.255.0 10.99.0.2 10\nip route 10.0.0.0 255.255.255.0 10.99.0.2 20\n\
         ip route 10.0.0.0 255.255.255.0 GigabitEthernet0/0 10.99.0.2\nip route 10.0.0.0 255.255.255.0 GigabitEthernet0/0\n\
         ip route 10.0.0.0 255.255.255.0 Null0\nipv6 route 2001:db8:dead::/48 2001:db8:99::2\nipv6 route 2001:db8:beef::/48 Null0\n",
    );
    append_ios_static_routes(&mut r1_cfg, 4_200, "10.99.0.2");
    let r2_cfg = "hostname bulk-r2\ninterface Loopback0\n ip address 10.99.255.2 255.255.255.255\n ipv6 address 2001:db8:ff::2/128\n!\n\
                  interface GigabitEthernet0/0\n ip address 10.99.0.2 255.255.255.252\n ipv6 address 2001:db8:99::2/64\n no shutdown\n!\n\
                  ip route 198.51.100.0 255.255.255.0 10.99.0.1\nipv6 route 2001:db8:dead::/48 2001:db8:99::1\n";
    let (_, bulk_dp) = dp_from_ios(&[("bulk-r1", &r1_cfg), ("bulk-r2", r2_cfg)]);

    assert_ne!(
        DetectLoopsQuestion::new()
            .execute(&bulk_dp)
            .expect("detect loops on bulk 4200-route topology")
            .len(),
        0,
        "scenario '{scenario_name}': expected forwarding loop on 198.51.100.0/24"
    );
    let _ = DetectLoopsQuestion::new()
        .with_start_location(loc("bulk-r1"))
        .with_headers(hc_v4())
        .with_max_hops(8)
        .with_max_bdd_nodes(200_000)
        .execute(&bulk_dp)
        .expect("scoped detect loops");

    let lazy_routes = RoutesQuestion::new().execute(&bulk_dp);
    assert!(lazy_routes.len() > 4_096 && !format!("{lazy_routes:?}").is_empty());
    let first_col_row = lazy_routes.row_at(0).expect("row 0");
    let mut mutated_col_row = first_col_row.clone();
    mutated_col_row.insert("node", AnswerValue::from("mutated-node"));
    mutated_col_row.insert("extra_col", AnswerValue::from(42_u64));
    assert_eq!(
        mutated_col_row.get("extra_col"),
        Some(&AnswerValue::UInt(42))
    );
    for other in [
        lazy_routes.row_at(1).expect("row 1"),
        lazy_routes.row_at(2_500).expect("row 2500"),
        mutated_col_row.clone(),
    ] {
        let _ = first_col_row.cmp(&other);
    }
    let _ = mutated_col_row.cmp(&first_col_row);

    let mut lazy_multi_sort = lazy_routes.clone();
    lazy_multi_sort.sort_rows();
    assert_eq!(lazy_multi_sort.iter().count(), lazy_routes.len());
    let mut lazy_multi_trunc = lazy_routes.clone();
    lazy_multi_trunc.truncate_rows(2_100);
    assert_eqs! {
        lazy_multi_trunc.len() => 2_100,
        lazy_routes.rows().len() => lazy_routes.len(),
        lazy_routes.rows().len() => lazy_routes.len(),
    }
    let _ = lazy_multi_trunc.to_json().expect("lazy multi json");

    let static_lazy = RoutesQuestion::new()
        .with_protocols(vec![RouteProtocol::Static])
        .execute(&bulk_dp);
    assert!(static_lazy.len() > 2_048);
    for idx in [0usize, 1, 2, 3, 4, 5, 100, static_lazy.len() - 1] {
        assert!(static_lazy.row_at(idx).is_some());
    }
    assert!(static_lazy.row_at(static_lazy.len() + 5).is_none());
    for target in ["10.0.0.0/24", "198.51.100.0/24"] {
        let _ = PrefixTracerQuestion::new(pfx(target)).execute(&bulk_dp);
    }
    let (mut trunc_zero, mut trunc_noop) = (lazy_routes.clone(), lazy_routes.clone());
    trunc_zero.truncate_rows(0);
    trunc_noop.truncate_rows(lazy_routes.len() + 100);
    assert!(trunc_zero.is_empty() && trunc_noop.len() == lazy_routes.len());
    assert_ne!(
        lazy_routes,
        AnswerTable::new("other_question", lazy_routes.columns().to_vec())
    );
    assert_ne!(lazy_routes, trunc_zero);

    // B. 4-router diamond ECMP topology
    let mk_mid = |idx: u8, in_oct: u8, out_oct: u8, acl: &str, in_acl: &str| {
        format!(
            "hostname ecmp-r{idx}\n{acl}interface GigabitEthernet0/0\n ip address 10.{in_oct}.0.2 255.255.255.252\n{in_acl} ipv6 address 2001:db8:{in_oct}::2/64\n no shutdown\n!\n\
             interface GigabitEthernet0/1\n ip address 10.{out_oct}.0.1 255.255.255.252\n ipv6 address 2001:db8:{out_oct}::1/64\n no shutdown\n!\n\
             ip route 10.1.1.1 255.255.255.255 10.{in_oct}.0.1\nip route 10.4.4.4 255.255.255.255 10.{out_oct}.0.2\n\
             ip route 10.40.0.0 255.255.255.0 10.{out_oct}.0.2\nip route 10.41.0.0 255.255.255.0 10.{out_oct}.0.2\n\
             ipv6 route 2001:db8:4::/64 2001:db8:{out_oct}::2\n"
        )
    };
    let d_r1 = "hostname ecmp-r1\ninterface Loopback0\n ip address 10.1.1.1 255.255.255.255\n ipv6 address 2001:db8:1::1/128\n!\n\
                interface GigabitEthernet0/0\n ip address 10.12.0.1 255.255.255.252\n ipv6 address 2001:db8:12::1/64\n no shutdown\n!\n\
                interface GigabitEthernet0/1\n ip address 10.13.0.1 255.255.255.252\n ipv6 address 2001:db8:13::1/64\n no shutdown\n!\n\
                ip route 10.4.4.4 255.255.255.255 10.12.0.2\nip route 10.4.4.4 255.255.255.255 10.13.0.2\n\
                ip route 10.40.0.0 255.255.255.0 10.12.0.2\nip route 10.40.0.0 255.255.255.0 10.13.0.2\n\
                ip route 10.41.0.0 255.255.255.0 10.12.0.2\nip route 10.41.0.0 255.255.255.0 10.13.0.2\n\
                ipv6 route 2001:db8:4::/64 2001:db8:12::2\nipv6 route 2001:db8:4::/64 2001:db8:13::2\n";
    let d_r2 = mk_mid(2, 12, 24, "", "");
    let d_r3 = mk_mid(
        3,
        13,
        34,
        "ip access-list extended BLOCK-41\n deny ip any 10.41.0.0 0.0.0.255\n permit ip any any\n!\n",
        " ip access-group BLOCK-41 in\n",
    );
    let d_r4 = "hostname ecmp-r4\ninterface Loopback0\n ip address 10.4.4.4 255.255.255.255\n ipv6 address 2001:db8:4::1/64\n!\n\
                interface Loopback1\n ip address 10.40.0.1 255.255.255.0\n!\ninterface Loopback2\n ip address 10.41.0.1 255.255.255.0\n!\n\
                interface GigabitEthernet0/0\n ip address 10.24.0.2 255.255.255.252\n ipv6 address 2001:db8:24::2/64\n no shutdown\n!\n\
                interface GigabitEthernet0/1\n ip address 10.34.0.2 255.255.255.252\n ipv6 address 2001:db8:34::2/64\n no shutdown\n!\n\
                ip route 10.1.1.1 255.255.255.255 10.24.0.1\nip route 10.12.0.0 255.255.255.252 10.24.0.1\n";
    let (ecmp_snap, ecmp_dp) = dp_from_ios(&[
        ("ecmp-r1", d_r1),
        ("ecmp-r2", &d_r2),
        ("ecmp-r3", &d_r3),
        ("ecmp-r4", d_r4),
    ]);

    let ecmp_r1_loc = loc("ecmp-r1");
    assert_ne!(
        MultipathConsistencyQuestion::new()
            .execute(&ecmp_dp)
            .expect("multipath")
            .len(),
        0
    );
    let _ = MultipathConsistencyQuestion::new()
        .with_start_location(ecmp_r1_loc.clone())
        .with_headers(hc_v4())
        .with_max_hops(16)
        .with_max_bdd_nodes(200_000)
        .execute(&ecmp_dp)
        .expect("scoped multipath");
    let _ = LoopbackMultipathConsistencyQuestion::new()
        .execute(&ecmp_dp)
        .expect("loopback mp");
    let _ = SubnetMultipathConsistencyQuestion::new()
        .execute(&ecmp_dp)
        .expect("subnet mp");
    let _ = BidirectionalReachabilityQuestion::new()
        .with_start_location(ecmp_r1_loc.clone())
        .with_headers(
            hc_v4()
                .with_src_ipv4(hs_v4(10, 1, 1, 1, 32))
                .with_dst_ipv4(hs_v4(10, 4, 4, 4, 32)),
        )
        .with_require_return_success(true)
        .with_max_hops(12)
        .with_max_bdd_nodes(200_000)
        .execute(&ecmp_dp)
        .expect("bidirectional reachability");

    let fwd_ok = tcp_syn_flow(ip4("10.1.1.1"), ip4("10.4.4.4"), 50000, 443);
    assert_ne!(
        BidirectionalTracerouteQuestion::new(ecmp_r1_loc.clone(), fwd_ok)
            .execute(&ecmp_dp)
            .len(),
        0
    );
    let _ = BidirectionalTracerouteQuestion::new(
        ecmp_r1_loc.clone(),
        Flow {
            dst_ip: v4_ip(198, 51, 100, 99),
            ..fwd_ok
        },
    )
    .execute(&ecmp_dp);

    // C. SearchFilters, CompareFilters, FindMatchingFilterLines, TablePredicate, FilterTable, Reachability epistemic
    let acl_hdr = "hostname fw-a\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n ipv6 address 2001:db8:1::1/64\n ip access-group EDGE-V4 in\n";
    let acl_cfg_a = format!(
        "{acl_hdr} ipv6 traffic-filter EDGE-V6 in\n no shutdown\n!\n\
         ip access-list extended EDGE-V4\n deny ip any host 10.0.0.10\n permit ip any 10.0.0.0 0.0.0.255\n!\n\
         ip access-list extended EDGE-V4-ALT\n deny ip any host 10.0.0.11\n permit ip any 10.0.0.0 0.0.0.255\n!\n\
         ipv6 access-list EDGE-V6\n deny ipv6 any host 2001:db8:1::10\n permit ipv6 any 2001:db8:1::/64\n!\n"
    );
    let acl_cfg_b = format!(
        "{acl_hdr} no shutdown\n!\n\
         ip access-list extended EDGE-V4\n deny ip any host 10.0.0.10\n deny ip any host 10.0.0.20\n permit ip any 10.0.0.0 0.0.0.255\n!\n"
    );
    let snap_acl_a = snapshot_from_ios(&[("fw-a", &acl_cfg_a)]);
    let snap_acl_b = snapshot_from_ios(&[("fw-a", &acl_cfg_b)]);

    let v4_hdr = |a, b, c, d, l| hc_v4().with_dst_ipv4(hs_v4(a, b, c, d, l));
    let v6_hdr = |a: &str, l: u8| HeaderConstraint::ipv6().with_dst_ipv6(hs_v6_str(a, l));
    for (action, hdr, filter, expected_len) in [
        (AclAction::Permit, v4_hdr(10, 0, 0, 0, 24), "EDGE-V4", 1),
        (AclAction::Deny, v4_hdr(10, 0, 0, 0, 23), "EDGE-V4", 1),
        (AclAction::Deny, v4_hdr(10, 0, 0, 2, 32), "EDGE-V4", 0),
        (AclAction::Permit, v6_hdr("2001:db8:1::", 64), "EDGE-V6", 1),
        (AclAction::Deny, v6_hdr("2001:db8::", 48), "EDGE-V6", 1),
        (AclAction::Deny, v6_hdr("2001:db8:1::2", 128), "EDGE-V6", 0),
    ] {
        let tbl = SearchFiltersQuestion::new(action)
            .with_headers(hdr)
            .with_filters(svec(&[filter]))
            .execute(&snap_acl_a)
            .expect("search filters");
        assert_eq!(tbl.len(), expected_len);
    }

    let cf = CompareFiltersQuestion::new;
    assert!(cf().execute_same_snapshot(&snap_acl_a).is_err());
    assert!(
        cf().with_reference_filter("EDGE-V4")
            .execute_same_snapshot(&snap_acl_a)
            .is_err()
    );
    assert_ne!(
        cf().with_reference_filter("EDGE-V4")
            .with_filters(svec(&["EDGE-V4-ALT"]))
            .with_max_bdd_nodes(100_000)
            .execute_same_snapshot(&snap_acl_a)
            .expect("compare same")
            .len(),
        0
    );
    let cmp_diff = cf()
        .with_nodes(svec(&["fw-a"]))
        .with_filters(svec(&["EDGE-V4"]))
        .with_max_bdd_nodes(100_000)
        .execute_differential(&snap_acl_a, &snap_acl_b)
        .expect("compare differential");
    assert_ne!(cmp_diff.len(), 0);

    for action in [AclAction::Permit, AclAction::Deny] {
        let _ = FindMatchingFilterLinesQuestion::new()
            .with_action(action)
            .with_max_bdd_nodes(100_000)
            .execute(&snap_acl_a)
            .expect("find matching");
    }

    for bad in ["no_operator_here", "== value_without_col"] {
        assert!(TablePredicate::parse(bad).is_err());
    }
    let pred_eq = TablePredicate::parse("Node == 'fw-a'").expect("pred eq");
    let pred_ne = TablePredicate::parse("Filter_Name != \"NONE\"").expect("pred ne");
    let pred_regex = TablePredicate::parse("Filter_Name ~= EDGE-.*").expect("pred re");
    assert_eqs! {
        pred_eq.op => TableFilterOp::Equals,
        pred_ne.op => TableFilterOp::NotEquals,
        pred_regex.op => TableFilterOp::RegexMatch,
    }
    let ft = FilterTableQuestion::new;
    assert_ne!(
        ft().with_columns(svec(&["Node", "Filter_Name"]))
            .with_filter("Filter_Name ~= EDGE-V4")
            .with_predicate(pred_eq)
            .with_predicate(pred_ne)
            .execute(&cmp_diff)
            .expect("filterTable valid")
            .len(),
        0
    );
    assert!(
        ft().with_columns(svec(&["does_not_exist"]))
            .execute(&cmp_diff)
            .is_err()
    );
    assert!(
        ft().with_filter("Filter_Name ~= [unclosed")
            .execute(&cmp_diff)
            .is_err()
    );

    let _ = ReachabilityQuestion::new()
        .with_start_location(ecmp_r1_loc)
        .with_headers(HeaderConstraint::any())
        .with_actions(vec![FlowDisposition::Accepted])
        .execute_with_epistemic(&ecmp_dp)
        .expect("execute_with_epistemic factored");

    let nodes_4 = ["ecmp-r1", "ecmp-r2", "ecmp-r3", "ecmp-r4"];
    let reach_par = (0..16usize).fold(ReachabilityQuestion::new().with_headers(hc_v4()), |q, i| {
        q.with_start_location(loc(nodes_4[i % 4]))
    });
    let _ = reach_par
        .execute_with_epistemic(&ecmp_dp)
        .expect("execute_with_epistemic parallel");
    let _ =
        EdgesQuestion::new(EdgeType::Layer3).execute_with_topology(&ecmp_snap, ecmp_dp.topology());

    // D. NetworkAuditSuite
    let mut cand_snap = ecmp_snap.clone();
    let blocked_r4 = "hostname ecmp-r4\nip access-list extended DENY-ALL\n deny ip any any\n!\n\
                      interface Loopback0\n ip address 10.4.4.4 255.255.255.255\n!\n\
                      interface GigabitEthernet0/0\n ip address 10.24.0.2 255.255.255.252\n ip access-group DENY-ALL in\n no shutdown\n!\n\
                      interface GigabitEthernet0/1\n ip address 10.34.0.2 255.255.255.252\n ip access-group DENY-ALL in\n no shutdown\n!\n";
    cand_snap.insert_devices([("ecmp-r4".to_string(), parse_ios(blocked_r4))]);
    let cand_dp = Dataplane::from_snapshot(&cand_snap);

    let empty_suite = NetworkAuditSuite::new();
    assert!(empty_suite.is_empty());
    assert_eq!(empty_suite.len(), 0);

    let dev = EndpointSelector::device;
    let net = |s: &str| EndpointSelector::parse_network(s).expect("v4");
    let v4_h = Some(hc_v4());
    let no_reg = |src, dst, h| NetworkAssertion::NoConnectivityRegression {
        protected_flows: vec![(src, dst, h)],
    };
    let mp = |src, dst, headers| NetworkAssertion::MultipathConsistency { src, dst, headers };
    let l3_adj = |a: &str, b: &str| NetworkAssertion::L3Adjacency {
        device_a: a.into(),
        device_b: b.into(),
    };
    let (er1, er4, gs, gd) = (
        dev("ecmp-r1"),
        dev("ecmp-r4"),
        dev("ghost-src"),
        dev("ghost-dst"),
    );

    let diff_pass_suite = NetworkAuditSuite::new()
        .with_assertion(
            "no-regression-pass",
            no_reg(
                er1.clone(),
                EndpointSelector::interface("ecmp-r4", "Loopback0"),
                v4_h.clone(),
            ),
        )
        .with_assertion("l3-adj", l3_adj("ecmp-r1", "ecmp-r2"));
    assert!(!diff_pass_suite.is_empty() && diff_pass_suite.len() == 2);
    assert!(
        diff_pass_suite
            .evaluate_differential(&ecmp_dp, &ecmp_dp)
            .all_passed()
    );
    assert!(
        !diff_pass_suite
            .evaluate_differential(&ecmp_dp, &cand_dp)
            .all_passed()
    );

    let mut edge_audit = NetworkAuditSuite::new()
        .with_assertion("no-reg-missing-src", no_reg(gs.clone(), er4.clone(), None))
        .with_assertion("no-reg-missing-dst", no_reg(er1.clone(), gd.clone(), None))
        .with_assertion(
            "mp-fail",
            mp(er1.clone(), net("10.41.0.0/24"), v4_h.clone()),
        )
        .assert_ospf_adjacency("ospf-missing", "ecmp-r1", "ecmp-r2", Some(0))
        .assert_isis_adjacency(
            "isis-missing",
            "ecmp-r1",
            "ecmp-r2",
            Some(IsisLevel::Level2),
        );
    for (n, s, d, h) in [
        (
            "cannot-reach-violated",
            er1.clone(),
            er4.clone(),
            v4_h.clone(),
        ),
        ("cannot-reach-missing-src", gs.clone(), er4, None),
    ] {
        edge_audit = edge_audit.assert_network_cannot_reach(n, s, d, h);
    }
    for (n, s, d, h, all) in [
        (
            "can-reach-all-fail",
            er1.clone(),
            net("10.41.0.0/24"),
            v4_h.clone(),
            true,
        ),
        (
            "can-reach-any-fail",
            er1.clone(),
            net("203.0.113.0/24"),
            v4_h.clone(),
            false,
        ),
        ("can-reach-missing-dst", er1, gd.clone(), None, false),
    ] {
        edge_audit = edge_audit.assert_network_can_reach(n, s, d, h, all);
    }
    assert!(
        !edge_audit
            .evaluate_differential(&ecmp_dp, &ecmp_dp)
            .all_passed()
    );

    let ospf_audit = NetworkAuditSuite::new()
        .assert_ospf_adjacency("ospf-area-ok", "edge1", "core1", Some(0))
        .assert_ospf_adjacency("ospf-area-mismatch", "edge1", "core1", Some(99))
        .assert_network_can_reach(
            "can-reach-all-pass",
            dev("edge1"),
            dev("core1"),
            v4_h.clone(),
            true,
        )
        .assert_network_cannot_reach(
            "cannot-reach-net-pass",
            net("10.200.1.1/32"),
            net("198.51.100.0/24"),
            v4_h,
        )
        .with_assertion("mp-missing-src", mp(gs, dev("core1"), None))
        .with_assertion("mp-missing-dst", mp(dev("edge1"), gd, None));
    assert!(!ospf_audit.evaluate(snapshot, dataplane).all_passed());

    let mk_isis = |i: u8| {
        format!(
            "hostname isis-r{i}\nrouter isis CORE\n net 49.0001.0000.0000.000{i}.00\n is-type level-2-only\n!\ninterface GigabitEthernet0/0\n ip address 10.77.0.{i} 255.255.255.252\n ip router isis CORE\n no shutdown\n"
        )
    };
    let (isis_r1, isis_r2) = (mk_isis(1), mk_isis(2));
    let (isis_snap, isis_dp) = dp_from_ios(&[("isis-r1", &isis_r1), ("isis-r2", &isis_r2)]);
    let isis_audit = NetworkAuditSuite::new()
        .assert_isis_adjacency("isis-l2-ok", "isis-r1", "isis-r2", Some(IsisLevel::Level2))
        .assert_isis_adjacency(
            "isis-l1-mismatch",
            "isis-r1",
            "isis-r2",
            Some(IsisLevel::Level1),
        );
    assert!(!isis_audit.evaluate(&isis_snap, &isis_dp).all_passed());

    // E. Layer3Edges, BgpEdges, OspfEdges, TransferBddValidation
    assert!(!Layer3EdgesQuestion::new().execute(&ecmp_snap).is_empty());
    assert_eq!(
        Layer3EdgesQuestion::new()
            .with_nodes(svec(&["ecmp-r1"]))
            .with_remote_nodes(svec(&["ecmp-r2"]))
            .with_limit(1)
            .execute_dataplane(&ecmp_dp)
            .len(),
        1
    );
    let _ = (
        BgpEdgesQuestion::new().execute_snapshot(snapshot),
        OspfEdgesQuestion::new().execute_snapshot(snapshot),
        TransferBddValidationQuestion::new()
            .with_retain_all_paths(true)
            .execute(snapshot),
    );

    // F. Introspection & Unknowns
    let mk_cohort = |idx: u8, acl: &str, pl: &str, mtu: u16, extra: &str| {
        format!(
            "hostname cohort-{idx}\nip access-list extended SHARED-ACL\n {acl}\n!\n\
             ip prefix-list SHARED-PL seq 10 permit {pl}\n!\n\
             interface GigabitEthernet0/0\n ip address 10.50.0.{idx} 255.255.255.0\n mtu {mtu}\n{extra} no shutdown\n!\n"
        )
    };
    let res_cfg_1 = format!(
        "{}interface GigabitEthernet0/1\n vrf forwarding UNDEF-VRF\n ip address 10.51.0.1 255.255.255.0\n no shutdown\n!\n\
         router bgp 65050\n neighbor 10.50.0.99 description orphan-peer\n!\nmpls ip\nmystery-vendor-knob foo bar\n",
        mk_cohort(
            1,
            "permit ip any 10.0.0.0 0.0.0.255",
            "10.50.0.0/24",
            1400,
            " ip access-group UNDEF-ACL in\n"
        )
    );
    let res_cfg_2 = mk_cohort(
        2,
        "permit ip any 10.0.0.0 0.0.0.255",
        "10.50.0.0/24",
        1500,
        "",
    );
    let res_cfg_3 = mk_cohort(3, "deny ip any any", "10.99.0.0/24", 9000, "");
    let fgt_runtime_unk = "config system global\n set hostname fgt-unk\nend\n\
        config firewall address\n edit \"FQDN-HOST\"\n  set type fqdn\n  set fqdn \"api.example.invalid\"\n next\nend\n\
        config firewall addrgrp\n edit \"FQDN-GRP\"\n  set member \"FQDN-HOST\"\n next\nend\n\
        config firewall policy\n edit 1\n  set name \"ALLOW-CLOUD\"\n  set srcintf \"port1\"\n  set dstintf \"port2\"\n  \
        set srcaddr \"all\"\n  set dstaddr \"FQDN-GRP\"\n  set internet-service enable\n  set internet-service-id 65536\n  \
        set action accept\n  set webfilter-profile \"strict-web\"\n next\nend\n";
    let f5_undef_pool = "ltm virtual /Common/vs-orphan {\n    destination /Common/10.50.0.50:443\n    pool /Common/MISSING-POOL\n}\n";
    let mut intro_snap = snapshot_from_ios(&[
        ("cohort-1", &res_cfg_1),
        ("cohort-2", &res_cfg_2),
        ("cohort-3", &res_cfg_3),
    ]);
    let mut f5_ndc = parse_device(Platform::Generic, "hostname f5-orphan\n");
    parse_f5_bigip_lb(f5_undef_pool, &mut f5_ndc.neutral);
    intro_snap.insert_devices([
        (
            "fgt-unk".to_string(),
            parse_device(Platform::FortinetFortios, fgt_runtime_unk),
        ),
        ("f5-orphan".to_string(), f5_ndc),
    ]);
    let mut raw_l1 = Layer1Topology::new();
    raw_l1.add_edge(Layer1Edge::new(
        NodeInterface::new("cohort-1", "GigabitEthernet0/0"),
        NodeInterface::new("nonexistent-node", "Ethernet99"),
    ));
    intro_snap = intro_snap
        .with_host(host_v4("web-host-1", "eth0", "10.50.0.10/24", "10.50.0.1"))
        .with_layer1(raw_l1);

    let fps_tbl = FileParseStatusQuestion::new()
        .with_file_names(BTreeMap::from([(
            "cohort-1".into(),
            "configs/cohort-1.cfg".into(),
        )]))
        .with_iptables_files(BTreeMap::from([(
            "web-host-1".into(),
            "iptables/web-host-1.iptables".into(),
        )]))
        .with_include_hosts(true)
        .execute(&intro_snap);
    assert!(fps_tbl.len() >= 5);
    assert!(!InitIssuesQuestion::new().execute(&intro_snap).is_empty());
    let _ = (
        ParseWarningQuestion::new().execute(&intro_snap),
        ViConversionWarningQuestion::new().execute(&intro_snap),
    );

    for (raw, expected) in [
        ("<", MtuComparator::Lt),
        ("<=", MtuComparator::Le),
        ("==", MtuComparator::Eq),
        (">=", MtuComparator::Ge),
        (">", MtuComparator::Gt),
    ] {
        let parsed = MtuComparator::parse(raw).expect("valid comparator");
        assert_eq!((parsed, parsed.as_str()), (expected, raw));
    }
    assert!(MtuComparator::parse("!=").is_err());
    assert!(
        !InterfaceMtuQuestion::default()
            .with_default_mtu(1500)
            .execute(&intro_snap)
            .is_empty()
    );
    let _ = (
        OutliersQuestion::new()
            .with_min_cohort_size(2)
            .execute(&intro_snap),
        CompareSameNameQuestion::new()
            .with_only_different(true)
            .execute(&intro_snap),
        A10VirtualServerConfigurationQuestion::new()
            .with_vips(vec![v4_ip(10, 200, 1, 1)])
            .execute(dataplane),
    );

    assert!(
        !UnknownsLedger::from_device(&intro_snap, "cohort-1")
            .to_answer_table()
            .is_empty()
    );
    let (verdict, _) =
        epistemic_verdict_for_devices(&intro_snap, &BTreeSet::from(["cohort-1".into()]));
    assert_ne!(verdict.to_string(), "");
    assert_non_empty_display([
        EpistemicVerdict::Proven,
        EpistemicVerdict::Conditional,
        EpistemicVerdict::Unverifiable,
    ]);
    assert_non_empty_display([
        ResidualCategory::RoutingProtocol,
        ResidualCategory::AclOrFirewall,
        ResidualCategory::NatOrPbr,
        ResidualCategory::InterfaceOrL2,
        ResidualCategory::QosOrTrafficControl,
        ResidualCategory::SystemOrManagement,
        ResidualCategory::Other,
    ]);
    assert!(
        !UnknownsLedgerQuestion::new()
            .with_include_dormant(true)
            .execute(&intro_snap)
            .is_empty()
    );
    let _ = (
        UnknownsLedgerQuestion::new()
            .with_nodes(["cohort-1".into()])
            .with_include_dormant(false)
            .execute(&intro_snap),
        FleetUnknownsSummaryQuestion::new()
            .with_include_benign(true)
            .execute(&intro_snap),
        PrefixTracerQuestion::new(pfx("10.200.1.1/32")).execute(dataplane),
        PrefixTracerQuestion::new(pfx("10.200.3.3/32")).execute(dataplane),
    );

    // G. specifiers.rs
    for bad in [
        "",
        "   ",
        "r1 r2",
        "(r1",
        "/unterminated",
        "@unknownFunc(r1)",
        "@vrf(",
        "r1[",
        "/[a-z/",
        "/a{99,1}/",
        "/a{bad}/",
        "/(unclosed/",
        "/*leading-star/",
        "/+leading-plus/",
        "/?leading-q/",
    ] {
        assert!(
            parse_specifier(bad).is_err(),
            "scenario '{scenario_name}': expected parse_specifier({bad:?}) to fail"
        );
    }
    for good in [
        "/^cohort-[0-9]{1,2}$/",
        "/^cohort-[^a-z]+$/",
        "/\\w+-\\d+\\.?\\s*/",
        "/(cohort-1|cohort-2)/",
        "/a{2}/",
        "/a{2,}/",
        "cohort-1, cohort-2",
        "cohort-1 & cohort-1",
        "cohort-1 \\ cohort-2",
        "@vrf(default)",
        "@enter(cohort-1[GigabitEthernet0/0])",
        "10.50.0.1-10.50.0.5",
        "2001:db8::1-2001:db8::5",
    ] {
        assert!(
            parse_specifier(good).is_ok(),
            "scenario '{scenario_name}': expected parse_specifier({good:?}) to succeed"
        );
    }
    for spec in ["/^cohort-[1-3]{1}$/", "/(cohort-1|cohort-2)/"] {
        let _ = ResolveNodeSpecifierQuestion::new(spec).execute(&intro_snap);
    }
    for spec in ["cohort-1[/GigabitEthernet0\\/[0-9]+/]", "@vrf(default)"] {
        let _ = ResolveInterfaceSpecifierQuestion::new(spec).execute(&intro_snap);
    }
    for spec in [
        "10.50.0.1-10.50.0.5, 2001:db8::1-2001:db8::5",
        "cohort-1[GigabitEthernet0/0]",
        "10.50.0.0/24 & 10.50.0.0/25 \\ 10.50.0.1",
    ] {
        let _ = ResolveIpSpecifierQuestion::new(spec).execute(&intro_snap);
    }
    let _ = (
        ResolveLocationSpecifierQuestion::new("@enter(cohort-1[GigabitEthernet0/0])")
            .execute(&intro_snap),
        ResolveIpsOfLocationSpecifierQuestion::new("cohort-1").execute(&intro_snap),
        ResolveFilterSpecifierQuestion::new("cohort-1[/SHARED-.*/]").execute(&intro_snap),
    );
}

pub(super) fn run_hier_config_core_remediation_check(scenario_name: &str, p: &serde_json::Value) {
    let cases = p["cases"].as_array().expect("params.cases array");
    for (idx, case) in cases.iter().enumerate() {
        let platform: Platform = case["platform"]
            .as_str()
            .expect("case.platform")
            .parse()
            .expect("valid core Platform");
        let running = case["running"].as_str().expect("case.running");
        let intended = case["intended"].as_str().expect("case.intended");

        let mut wf = WorkflowRemediation::from_strings(platform, running, intended)
            .unwrap_or_else(|e| panic!("scenario '{scenario_name}' case {idx}: {e}"));
        let rem_text = wf.remediation_text(&[], &[]).expect("remediation_text");
        let _ = wf.rollback_text(&[], &[]).expect("rollback_text");
        let _ = wf.remediation_config().expect("remediation_config");
        let _ = wf.remediation_config_mut().expect("remediation_config_mut");
        let _ = wf.rollback_config().expect("rollback_config");
        let _ = wf.rollback_config_mut().expect("rollback_config_mut");

        let tag_rules = vec![TagRule {
            match_rules: vec![mr_sw("interface ")],
            apply_tags: BTreeSet::from(["net".to_string()]),
        }];
        wf.apply_remediation_tag_rules(&tag_rules)
            .expect("apply_remediation_tag_rules");
        let _ = (wf.remediation_netconf_xml(None), wf.remediation_gnmi(None));
        let rem_tree = wf.take_remediation().expect("take_remediation");
        let rb_tree = wf.take_rollback().expect("take_rollback");

        let run_tree = Tree::from_str(platform, running).expect("parse running");
        let int_tree = Tree::from_str(platform, intended).expect("parse intended");
        let wf_borrowed =
            WorkflowRemediation::from_borrowed(&run_tree, &int_tree).expect("from_borrowed");
        assert_eq!(
            wf_borrowed
                .remediation_text(&[], &[])
                .expect("borrowed rem"),
            rem_text
        );

        let (future_tree, report) = remediation::future_with_report(&run_tree, &rem_tree, true)
            .expect("future_with_report");
        let diff_after = future_tree.unified_diff(&int_tree);
        if case["verify_future"].as_bool().unwrap_or(true) {
            assert!(
                diff_after.is_empty(),
                "scenario '{scenario_name}' case {idx}: future(running, remediation) != intended; diff={diff_after:?}, report={report:?}"
            );
            let rolled_back = future_tree.future(&rb_tree, true).expect("rollback future");
            assert!(
                rolled_back.unified_diff(&run_tree).is_empty(),
                "scenario '{scenario_name}' case {idx}: rollback did not restore running"
            );
        } else {
            let _ = future_tree.future(&rb_tree, true).expect("rollback future");
        }

        let _ = run_tree.difference(&int_tree).expect("Tree::difference");
        let _ = run_tree
            .config_to_get_to(&int_tree)
            .expect("Tree::config_to_get_to");
        let mut target_rem = Tree::for_platform(platform);
        remediation::config_to_get_to_into(&run_tree, &int_tree, &mut target_rem)
            .expect("config_to_get_to_into");
        let _ = remediation::children_equal(&run_tree, run_tree.root, &int_tree, int_tree.root);
    }

    let ios_t = Tree::from_str(Platform::CiscoIos, "hostname r1\n").expect("ios");
    let ios_root = ios_t.root;
    let eos_t = Tree::from_str(Platform::AristaEos, "hostname r1\n").expect("eos");
    assert_non_empty_display([
        WorkflowRemediation::new(ios_t, eos_t).expect_err("platform mismatch"),
        TreeError::NodeNotFound(ios_root).into(),
        FormatError::Invalid("bad".into()).into(),
    ]);
    assert_non_empty_display([
        TreeError::EmptyText,
        TreeError::DuplicateChild(vec!["a".into()]),
        TreeError::NodeNotFound(ios_root),
        TreeError::InvalidParent(ios_root),
        TreeError::UnterminatedBanner("^C".into()),
        TreeError::InvalidRegex("bad".into()),
        TreeError::MaxDepthExceeded(64),
    ]);

    for (raw, expected) in [
        ("10 permit ip any any", "permit ip any any"),
        ("permit ip any any", "permit ip any any"),
    ] {
        assert_eq!(remediation::strip_acl_sequence_number(raw), expected);
    }
    let mut ov_driver = drv(Platform::CiscoIos);
    ov_driver
        .rules
        .sectional_overwrite
        .push(SectionalOverwriteRule {
            match_rules: vec![mr_sw("route-map ")],
        });
    ov_driver
        .rules
        .sectional_overwrite_no_negate
        .push(SectionalOverwriteNoNegateRule {
            match_rules: vec![mr_sw("policy-map ")],
        });
    let mut ov_run = Tree::new(ov_driver.clone());
    load_from_str(
        &mut ov_run,
        "route-map RM1 permit 10\n match ip address 1\npolicy-map PM1\n class c1\n",
    )
    .expect("ov_run");
    let mut ov_int = Tree::new(ov_driver);
    load_from_str(
        &mut ov_int,
        "route-map RM1 permit 10\n match ip address 2\npolicy-map PM1\n class c2\n",
    )
    .expect("ov_int");
    let ov_rem = ov_run.config_to_get_to(&ov_int).expect("overwrite rem");
    let ov_lines = ov_rem.lines(ov_rem.root, false);
    assert!(ov_lines.iter().any(|l| l.contains("no route-map RM1")));
    assert!(ov_lines.iter().any(|l| l.contains("policy-map PM1")));
}

pub(super) fn run_hier_config_core_formats_check(scenario_name: &str, p: &serde_json::Value) {
    assert_display_eq_as_str!([StructuredFormat::Json, StructuredFormat::Xml]);
    for (input, exp) in [
        ("{\"a\":1}", Some(StructuredFormat::Json)),
        ("<config/>", Some(StructuredFormat::Xml)),
        ("hostname r1\n", None),
    ] {
        assert_eq!(detect_structured_format(input), exp);
    }
    let tmp_root = Tree::for_platform(Platform::Generic).root;
    assert_non_empty_display([
        reject_structured_format("{\"a\":1}").expect_err("reject json"),
        TreeError::NodeNotFound(tmp_root).into(),
        ConstructorError::StructuredConfig(StructuredFormat::Xml),
    ]);

    if let Some(xml_samples) = p["xml_samples"].as_array() {
        for (idx, val) in xml_samples.iter().enumerate() {
            let xml = val.as_str().expect("xml sample");
            let tree = from_xml(drv(Platform::Generic), xml, None)
                .unwrap_or_else(|e| panic!("scenario '{scenario_name}' xml[{idx}]: {e}"));
            assert_ne!(to_xml(&tree).expect("to_xml"), "");
            assert_eq!(
                tree,
                Tree::from_xml(Platform::Generic, xml, None).expect("Tree::from_xml")
            );
        }
    }
    assert_ne!(
        from_xml(drv(Platform::Generic), "<unclosed>", None)
            .expect_err("invalid xml")
            .to_string(),
        ""
    );

    if let Some(json_samples) = p["json_samples"].as_array() {
        for (idx, val) in json_samples.iter().enumerate() {
            let jstr = val.as_str().expect("json sample");
            let driver = drv(Platform::Generic);
            let tree = from_json(driver.clone(), jstr, None)
                .unwrap_or_else(|e| panic!("scenario '{scenario_name}' json[{idx}]: {e}"));
            assert_ne!(to_json(&tree, Some(2)), "");
            let _ = to_json(&tree, None);
            let parsed_val: serde_json::Value = serde_json::from_str(jstr).expect("valid json");
            assert_eqs! {
                tree => from_json_value(driver, &parsed_val, None).expect("from_json_value"),
                tree => Tree::from_json(Platform::Generic, jstr, None).expect("Tree::from_json"),
            }
        }
    }
    assert_ne!(
        from_json(drv(Platform::Generic), "{not json", None)
            .expect_err("invalid json")
            .to_string(),
        ""
    );

    let run_t = Tree::from_json(
        Platform::Generic,
        "{\"system\":{\"host-name\":\"old-rtr\",\"login\":{\"user\":[{\"name\":\"alice\",\"role\":\"admin\"},{\"name\":\"bob\",\"role\":\"read-only\"}]}}}",
        None,
    )
    .expect("run json");
    let int_t = Tree::from_json(
        Platform::Generic,
        "{\"system\":{\"host-name\":\"new-rtr\",\"login\":{\"user\":[{\"name\":\"alice\",\"role\":\"super-user\"}]}}}",
        None,
    )
    .expect("int json");
    let rem_t = run_t.config_to_get_to(&int_t).expect("json rem");
    let netconf = to_netconf_xml(&rem_t, Some(&run_t), None).expect("to_netconf_xml");
    assert!(netconf.contains("operation=\"delete\"") || netconf.contains("new-rtr"));
    let gnmi = to_gnmi_json(&rem_t, Some(&run_t), None).expect("to_gnmi_json");
    assert!(!gnmi.delete.is_empty() || !gnmi.update.is_empty());

    if let Some(set_samples) = p["set_samples"].as_array() {
        for sample in set_samples {
            assert_ne!(
                convert_to_set_commands(sample.as_str().expect("set sample")),
                ""
            );
        }
    }
}

pub(super) fn run_hier_config_core_views_check(scenario_name: &str, p: &serde_json::Value) {
    macro_rules! check_str_enum {
        ($vals:expr) => {
            for v in $vals {
                let s = v.as_str();
                assert_eq!(
                    (v.to_string(), String::from(v)),
                    (s.to_string(), s.to_string())
                );
            }
        };
        ($vals:expr, $ty:ty, $bad:literal) => {
            for v in $vals {
                let s = v.as_str();
                assert_eq!(
                    (v.to_string(), String::from(v)),
                    (s.to_string(), s.to_string())
                );
                assert_eq!(<$ty>::from_config_word(s), Some(v));
            }
            assert_eq!(<$ty>::from_config_word($bad), None);
        };
    }
    check_str_enum!([
        InterfaceDot1qMode::Access,
        InterfaceDot1qMode::Tagged,
        InterfaceDot1qMode::TaggedAll
    ]);
    check_str_enum!(
        [
            InterfaceDuplex::Auto,
            InterfaceDuplex::Full,
            InterfaceDuplex::Half
        ],
        InterfaceDuplex,
        "unknown"
    );
    check_str_enum!(
        [
            NacHostMode::MultiAuth,
            NacHostMode::MultiDomain,
            NacHostMode::MultiHost,
            NacHostMode::SingleHost
        ],
        NacHostMode,
        "invalid"
    );

    let ipv4_if = Ipv4Interface::new(ip4("10.1.2.3"), 24).expect("valid ipv4_if");
    assert_eq!(
        (ipv4_if.netmask(), ipv4_if.network()),
        (ip4("255.255.255.0"), ip4("10.1.2.0"))
    );
    assert_eq!(
        (ipv4_if.to_string(), String::from(ipv4_if)),
        ("10.1.2.3/24".into(), "10.1.2.3/24".into())
    );
    assert!(Ipv4Interface::new(ip4("10.0.0.1"), 33).is_none());
    assert_eq!(
        Ipv4Interface::prefix_len_from_netmask(ip4("255.255.255.0")),
        Some(24)
    );
    assert_eq!(
        Ipv4Interface::prefix_len_from_netmask(ip4("255.0.255.0")),
        None
    );

    for (native, tagged, all, exp) in [
        (Some(10), &[][..], false, Some(InterfaceDot1qMode::Access)),
        (
            Some(10),
            &[20, 30][..],
            false,
            Some(InterfaceDot1qMode::Tagged),
        ),
        (None, &[][..], true, Some(InterfaceDot1qMode::TaggedAll)),
        (None, &[][..], false, None),
    ] {
        assert_eq!(
            view_helpers::dot1q_mode_from_vlans(native, tagged, all),
            exp
        );
    }
    assert_eq!(
        view_helpers::parent_interface_name("GigabitEthernet0/0.100"),
        Some("GigabitEthernet0/0")
    );
    assert_eq!(
        view_helpers::parent_interface_name("GigabitEthernet0/0"),
        None
    );
    assert_eq!(
        view_helpers::subinterface_number("GigabitEthernet0/0.100"),
        Some(100)
    );
    assert_eq!(view_helpers::port_number("GigabitEthernet1/0/24"), Some(24));
    assert_eq!(view_helpers::port_number_from_number("1/2/3.40"), Some(3));
    assert_eq!(
        view_helpers::module_number("GigabitEthernet1/0/24"),
        Some(1)
    );
    assert!(view_helpers::parse_ipv4_interface(&["10.0.0.1/24"]).is_some());
    assert!(view_helpers::parse_ipv4_interface(&["bad"]).is_none());

    for (idx, case) in p["cases"]
        .as_array()
        .expect("params.cases")
        .iter()
        .enumerate()
    {
        let platform: Platform = case["platform"]
            .as_str()
            .expect("platform")
            .parse()
            .expect("valid Platform");
        let tree = config_from_text(platform, case["config"].as_str().expect("config"))
            .unwrap_or_else(|e| panic!("scenario '{scenario_name}' view[{idx}]: {e}"));
        let view = config_view(&tree)
            .unwrap_or_else(|| panic!("scenario '{scenario_name}' view[{idx}] config_view: None"));
        let hostname = view.hostname();
        if let Some(exp_hn) = case["expected_hostname"].as_str() {
            assert_eq!(
                hostname.as_deref(),
                Some(exp_hn),
                "scenario '{scenario_name}' view[{idx}]: hostname mismatch"
            );
        }
        let _ = format!("{view:?}");
        touch_methods!(view => ops(), location(), ipv4_default_gw(), vlans(), default_vlans(true),
            default_vlans(false), vlan_ids(), interface_names(), interface_names_mentioned(),
            bundle_interface_views(), module_numbers(), stack_members());
        let ifaces = view.interface_views();
        assert!(
            !ifaces.is_empty(),
            "scenario '{scenario_name}' view[{idx}]: expected at least one interface"
        );
        if let Some(first) = ifaces.first() {
            let _ = view.interface_view_by_name(first.name());
            assert!(view.interface_view_by_name("__nonexistent_if__").is_none());
        }
        let mr_if = mr_sw("interface ");
        for iv in &ifaces {
            let _ = format!("{iv:?}");
            touch_methods!(iv.ops() => bundle_prefix(), bundle_membership_prefix(), supports_vlan(), supports_nac());
            touch_methods!(iv => tree(), node(), ops(), name(), number(), description(), enabled(),
                ipv4_interface(), ipv4_interfaces(), vrf(), is_loopback(), is_subinterface(),
                is_svi(), is_physical(), parent_name(), default_parent_name(), port_number(),
                subinterface_number(), module_number(), bundle_id(), bundle_name(), is_bundle(),
                bundle_member_interfaces(), default_bundle_member_interfaces(), dot1q_mode(),
                native_vlan(), tagged_vlans(), tagged_all(), has_nac(), nac_control_direction_in(),
                nac_host_mode(), nac_mab_first(), nac_max_dot1x_clients(), nac_max_mab_clients(),
                duplex(), poe(), speed(), siblings_text(&mr_if), sibling_views(&mr_if));
        }
    }
}

pub(super) fn run_hier_config_core_tree_driver_check() {
    assert_ne!(core_version(), "");

    // 1. Arena, Children, Node
    let mut arena: Arena<String> = Arena::default();
    assert!(arena.is_empty());
    let mut arena_cap: Arena<String> = Arena::with_capacity(8);
    let (id0, id1) = (arena_cap.insert("a".into()), arena_cap.insert("b".into()));
    assert_eq!(arena_cap.get(id0).map(String::as_str), Some("a"));
    if let Some(s) = arena_cap.get_mut(id0) {
        *s = "a2".into();
    }
    assert_eq!(arena_cap[id0], "a2");
    arena_cap[id1] = "b2".into();
    for (_, val) in arena_cap.iter_mut() {
        val.push('!');
    }
    assert_eq!(arena_cap.remove(id1).as_deref(), Some("b2!"));
    assert!(arena_cap.remove(id1).is_none());
    let _ = arena_cap.insert("c".into());
    arena_cap.clear();
    assert!(arena_cap.is_empty());
    let _ = arena.insert("x".into());

    let mut node_arena: Arena<Node> = Arena::new();
    let (n1, n2) = (
        node_arena.insert(Node::new("alpha", None)),
        node_arena.insert(Node::new("beta", None)),
    );
    let mut ch = Children::new();
    ch.append(&Arc::clone(&node_arena[n1].text), n1, true);
    ch.append(&Arc::clone(&node_arena[n2].text), n2, true);
    assert_eq!((ch.get_index(0), ch.index_of(n2)), (Some(n1), Some(1)));
    let _ = ch.set_index(0, n2, &node_arena);
    ch.rebuild_mapping(&node_arena);
    let _: Vec<&str> = ch.keys().collect();
    ch.delete_by_text("beta", &node_arena);
    ch.delete_by_id(n1, &node_arena);
    ch.clear();

    let mut node_a = Node::new("line 1", None);
    assert_eq!(node_a, Node::new("line 1", None));
    assert_eq!(node_a.instances(), []);
    assert!(node_a.facts().is_empty());
    node_a.facts_mut().insert("k".into(), "v".into());
    assert_eq!(node_a.facts().get("k").map(String::as_str), Some("v"));

    // 2. TextMatch, MatchRule, Platform
    assert!(TextMatch::equals("abc", "abc") && TextMatch::startswith("abcdef", "abc"));
    assert!(TextMatch::endswith("abcdef", "def") && TextMatch::contains("abcdef", "cde"));
    assert!(TextMatch::contains_or_endswith("abcdef", "def"));
    assert!(TextMatch::re_search("ip address 10.0.0.1", r"\d+\.\d+").expect("re_search"));
    assert!(MatchRule::new().is_match("anything") && MatchRule::equals("foo").is_match("foo"));
    assert!(
        MatchRule::endswith("bar").is_match("foobar")
            && MatchRule::contains("ob").is_match("foobar")
    );
    assert!(!MatchRule::re_search("[invalid").is_match("foo"));

    for p_name in "arista_eos aruba_aoscx cisco_ios cisco_nxos cisco_xr fortinet_fortios generic \
         hp_comware5 hp_procurve huawei_vrp juniper_junos nokia_srl ruckus_fastiron vyos ios eos nxos iosxr junos"
        .split_whitespace()
    {
        let parsed: Platform = p_name.parse().expect("known platform");
        assert_ne!(parsed.as_str(), "");
        let _ = parsed.ops();
    }
    assert!("not_a_platform".parse::<Platform>().is_err());

    // 3. regex_cache
    assert!(
        regex_cache::rule_regex(r"(?P<iface>Gi\d+/\d+)")
            .expect("rule_regex")
            .is_match("Gi0/1")
    );
    assert!(regex_cache::rule_regex("[unclosed").is_err());
    assert!(
        regex_cache::MatchRegex::cached(r"(?P<iface>Gi\d+/\d+) (?P=iface)")
            .expect("fancy")
            .is_match("Gi0/1 Gi0/1")
            .expect("m")
    );
    assert!(
        regex_cache::MatchRegex::cached(r"^interface\s+\S+")
            .expect("cached")
            .is_match("interface Gi0/0")
            .expect("m")
    );
    let re_cap = regex_cache::compile_uncached(r"(?P<name>\w+)-(\d+)").expect("compile_uncached");
    for repl in [r"\1-\2", r"\g<1>-\g<name>", r"\n\t\r\\", r"\a\b\f\v\x41"] {
        let _ = regex_cache::python_replacement(&re_cap, repl);
    }

    // 4. Driver rules
    assert_eq!(Driver::default().rules.indentation, 2);
    let mut custom_drv = drv(Platform::CiscoIos);
    let neg_rule = |strategy, pat, use_cmd: &str, search: &str, replace: &str| NegationRule {
        strategy,
        match_rules: vec![mr_sw(pat)],
        use_cmd: use_cmd.into(),
        search: search.into(),
        replace: replace.into(),
    };
    custom_drv.rules.negation.extend([
        neg_rule(
            NegationStrategy::Replace,
            "logging buffered ",
            "no logging buffered",
            "",
            "",
        ),
        neg_rule(NegationStrategy::Default, "speed ", "", "", ""),
        neg_rule(
            NegationStrategy::RegexSub,
            "snmp-server host ",
            "",
            r"^(no snmp-server host \S+).*$",
            r"\1",
        ),
    ]);
    custom_drv.rules.negate_with.push(NegationDefaultWithRule {
        match_rules: vec![MatchRule::re_search(r"^mtu (\d+)$")],
        use_cmd: r"default mtu \1".into(),
    });
    custom_drv
        .rules
        .negation_default_when
        .push(NegationDefaultWhenRule {
            match_rules: vec![MatchRule::endswith("duplex auto")],
        });
    for mr in [
        MatchRule::re_search(r"^description (.+)$"),
        MatchRule::endswith(" keepalive"),
        MatchRule::contains(" bandwidth "),
    ] {
        custom_drv
            .rules
            .idempotent_commands
            .push(IdempotentCommandsRule {
                match_rules: vec![mr],
            });
    }
    custom_drv
        .rules
        .idempotent_commands_avoid
        .push(IdempotentCommandsAvoidRule {
            match_rules: vec![MatchRule::equals("description keep-me")],
        });
    custom_drv.rules.full_text_sub.push(FullTextSubRule {
        search: "OLD_TOKEN".into(),
        replace: "NEW_TOKEN".into(),
    });
    custom_drv
        .rules
        .sectional_exiting
        .push(SectionalExitingRule {
            match_rules: vec![mr_sw("router ospf ")],
            exit_text: "exit".into(),
            exit_text_parent_level: true,
        });
    custom_drv.rules.unused_objects.push(UnusedObjectRule {
        match_rules: vec![mr_sw("ip access-list extended ")],
        name_re: r"^ip access-list extended (?P<name>\S+)$".into(),
        reference_locations: vec![ReferenceLocation {
            match_rules: vec![mr_sw("interface "), mr_sw("ip access-group ")],
            reference_re: r"^ip access-group {name}\b".into(),
        }],
    });
    assert!(custom_drv.rules.validate_regexes().is_ok());

    let mut bad_rules = DriverRules::default();
    bad_rules.full_text_sub.push(FullTextSubRule {
        search: "[bad".into(),
        replace: "x".into(),
    });
    assert!(bad_rules.validate_regexes().is_err());

    let match_line = |line: &str| {
        let owned = line.to_string();
        move |rules: &[MatchRule]| rules.len() == 1 && rules[0].is_match(&owned)
    };
    let _ = (
        custom_drv.swap_negation("no shutdown"),
        custom_drv.swap_negation("shutdown"),
    );
    let _ =
        custom_drv.compute_negation("logging buffered 4096", match_line("logging buffered 4096"));
    for line in ["speed 1000", "snmp-server host 10.0.0.1 public", "mtu 9000"] {
        let _ = custom_drv.try_compute_negation(line, match_line(line));
    }
    let _ = custom_drv.sectional_exit(true, match_line("router ospf 1"));
    for (line, rule) in [
        (
            "description hello",
            MatchRule::re_search(r"^description (.+)$"),
        ),
        ("link keepalive", MatchRule::endswith(" keepalive")),
        ("set bandwidth 100", MatchRule::contains(" bandwidth ")),
    ] {
        let _ = custom_drv.try_idempotency_key(&[line], &[rule]);
    }

    // 5. Tree deep operations, dump/reload, callbacks
    let mut t = Tree::new(custom_drv);
    let banner_cfg = "hostname OLD_TOKEN\r\nbanner motd ^C\r\nWelcome line 1\r\nWelcome line 2\r\n^C\r\n\
        ip access-list extended USED_ACL\r\n permit ip any any\r\nip access-list extended UNUSED_ACL\r\n permit ip any any\r\n\
        interface GigabitEthernet0/0\r\n\tdescription   multi   space\r\n ip access-group USED_ACL in\r\n mtu 9000\r\n\
        router ospf 1\r\n router-id 1.1.1.1\r\n";
    load_from_str(&mut t, banner_cfg).expect("load banner_cfg");
    assert!(!t.is_empty() && t.len() > 5);
    t.apply_callback(|tr| {
        let _ = tr.node_count(tr.root);
    });
    let ref_locs = &t.driver.rules.unused_objects[0].reference_locations;
    let _ = t.try_unused_objects().expect("try_unused_objects");
    let _ = t
        .try_is_object_referenced("USED_ACL", ref_locs)
        .expect("ref");
    let _ = t.is_object_referenced("UNUSED_ACL", ref_locs);

    let root = t.root;
    let if_id = t.get_child(root, &mr_sw("interface ")).expect("if_id");
    let ospf_id = t.get_child(root, &mr_sw("router ospf ")).expect("ospf_id");
    assert!(t.sectional_exit_text_parent_level(ospf_id));
    touch_methods!(t => depth(if_id), indentation(if_id), all_children(root), sorted_children(root),
        all_children_sorted(root), compute_negation(if_id), try_compute_negation(if_id),
        try_negate_with(if_id), use_sectional_overwrite(if_id),
        cisco_style_text(if_id, TextStyle::WithoutComments, None),
        cisco_style_text(if_id, TextStyle::Merged, Some("tag1")),
        cisco_style_text(if_id, TextStyle::WithComments, None));
    let _ = t.descendants(root).size_hint();
    t.set_tags(if_id, BTreeSet::from(["edge".into()]));
    assert!(t.tags(if_id).contains("edge"));
    let _ = t.all_children_sorted_by_tags(root, &["edge"], &[]);

    let c1 = t
        .add_child(root, "ntp server 10.0.0.10", true, false)
        .expect("add_child");
    let _ = t
        .add_children(root, &["ntp server 10.0.0.11", "ntp server 10.0.0.12"])
        .expect("add_children");
    let unattached = t.create_child_unattached(root, "ntp server 10.0.0.13");
    t.set_child_at(root, 0, unattached).expect("set_child_at");
    let _ = t
        .add_shallow_copy_within(if_id, c1, false)
        .expect("add_shallow_copy_within");
    let _ = t
        .add_ancestor_copy_within(ospf_id, if_id)
        .expect("add_ancestor_copy_within");
    let mut t_copy = Tree::default();
    let _ = t_copy
        .add_ancestor_copy_of(t_copy.root, &t, if_id)
        .expect("add_ancestor_copy_of");
    assert!(!t.node_equals(if_id, &t_copy, t_copy.root));
    t.rebuild_children_mapping(root);
    t.delete_child(c1);

    let dump = t.dump();
    let mut t_reloaded = Tree::for_platform(Platform::CiscoIos);
    t_reloaded.load_from_dump(&dump).expect("load_from_dump");
    assert_eq!(
        t.lines(t.root, false),
        t_reloaded.lines(t_reloaded.root, false)
    );
    let _ = from_dump(drv(Platform::CiscoIos), &dump).expect("from_dump");

    let fast_lines = ["hostname cb-rtr", "interface Gi0/0", " no shutdown"];
    let mut t_cb = Tree::for_platform(Platform::CiscoIos);
    let cb = [|tr: &mut Tree| assert!(!tr.is_empty())];
    load_fast_with_callbacks(&mut t_cb, &fast_lines, true, cb).expect("load_fast_cb");
    let _ = parse_fast_with_callbacks(drv(Platform::CiscoIos), &fast_lines, true, cb)
        .expect("parse_fast_cb");

    // 6. Platform post-load & negation hooks
    assert_eq!(
        expand_range("1-3,5,7-8").expect("expand_range"),
        vec![1, 2, 3, 5, 7, 8]
    );
    assert!(expand_range("5-2").is_err());
    for (p, cfg) in [
        (
            Platform::HpProcurve,
            "hostname hp-sw\ndevice-profile name \"ap-prof\"\n untagged-vlan 10\n tagged-vlan 20,30\n exit\nvlan 10\n name \"USERS\"\n untagged 1-3,A1-A2\n tagged Trk1\n exit\naaa port-access authenticator 1-2\n",
        ),
        (
            Platform::CiscoIos,
            "ip access-list extended V4\n remark test remark\n 10 permit ip any any\nipv6 access-list V6\n sequence 10 permit ipv6 any any\n",
        ),
        (
            Platform::ArubaAoscx,
            "interface 1/1/1\n vlan trunk allowed 10,20-22\n",
        ),
    ] {
        let _ = Tree::from_str(p, cfg).expect("platform post-load");
    }
    let xr_tree = Tree::from_str(Platform::CiscoXr, "hostname xr-1\n!\ninterface GigabitEthernet0/0/0/0\n ! link comment\n ipv4 address 10.0.0.1 255.255.255.0\n!\n").expect("cisco_xr");
    if let Some(hn_id) = xr_tree.get_child(xr_tree.root, &mr_sw("hostname ")) {
        let _ = xr_tree.is_idempotent_command(hn_id, &xr_tree, &[hn_id]);
    }
    let fg_tree = Tree::from_str(
        Platform::FortinetFortios,
        "config system global\n set alias \"line1\nline2\"\n set hostname \"fg-1\"\nend\n",
    )
    .expect("fortios");
    let _ = (
        fg_tree.driver.swap_negation("set hostname \"fg-1\""),
        fg_tree.driver.swap_negation("unset hostname"),
    );
    let vrp_drv = drv(Platform::HuaweiVrp);
    assert_eqs!(vrp_drv.swap_negation("shutdown") => "undo shutdown", vrp_drv.swap_negation("undo shutdown") => "shutdown");
    for (p, pos, neg) in [
        (
            Platform::NokiaSrl,
            "set / system name host-name srl1",
            "delete / system name host-name",
        ),
        (
            Platform::JuniperJunos,
            "set system host-name j1",
            "delete system host-name",
        ),
        (
            Platform::Vyos,
            "set system host-name v1",
            "delete system host-name",
        ),
    ] {
        let d = drv(p);
        let _ = (d.swap_negation(pos), d.swap_negation(neg));
    }
}
