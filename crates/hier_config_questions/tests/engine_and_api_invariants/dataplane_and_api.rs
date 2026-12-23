use super::*;

pub(super) fn run_dataplane_fib_arena_bdd_invariants_check() {
    use hier_config_forwarding::{
        firewall::FirewallSessionTable, firewall::ZonePolicyBddCache, firewall::ZonePolicyIndex,
        firewall::compile_zone_policy_to_bdds,
        firewall::compile_zone_policy_to_bdds_with_resolutions, firewall::evaluate_zone_transition,
        firewall::zone_policy_line_reachability, firewall::zone_rule_matches_flow,
        firewall::zone_rule_matches_flow_with_groups,
    };
    use hier_config_ir::firewall::{
        ApplicationGroup, FirewallSessionConfig, SecurityZone, WebfilterProfile,
        WebfilterUrlAction, WebfilterUrlEntry, WebfilterUrlMatchType, ZonePolicyRule,
    };
    use hier_config_route_arena::{
        fib::FibAction, fib::SharedFibCache, fib::VrfFib, fib::compile_device_fibs,
        fib::compile_device_fibs_from_packed_shared, fib::compile_device_fibs_shared,
        fib::compile_host_fibs, fib::compile_host_fibs_from_packed_shared,
        fib::compile_host_fibs_shared,
    };
    use hier_config_route_arena::{
        rib::ResolvedNextHop, rib::RibNextHop, rib::RibRoute, rib::TrackEvaluator, rib::VrfRib,
        rib::compute_device_ribs, rib::compute_host_ribs,
    };
    use hier_config_route_arena::{
        route_arena::BgpPathAttrArena, route_arena::CompactNextHop, route_arena::IfaceOrdinal,
        route_arena::NextHopGroupArena, route_arena::PackedBgpTable, route_arena::PrefixArena,
        route_arena::SharedRibCache,
    };
    use hier_config_symbolic::{
        header_space::HeaderSpace, header_space::IpPrefix as HsIpPrefix,
        header_space::Ipv4Prefix as HsV4, header_space::Ipv6Prefix as HsV6,
        header_space::PortRange as HsPort, header_space::TcpFlags as HsTcpFlags,
        header_space::TcpFlagsMatch as HsTcpMatch,
    };
    use hier_config_topology::RuntimeResolutions;

    // 1. VrfRib + VrfFib + SharedFibCache
    let empty_rib = VrfRib::new("empty");
    assert!(empty_rib.is_empty() && empty_rib == VrfRib::new("empty"));
    let blank_fib = VrfFib::new("empty");
    assert_eq!(blank_fib.vrf(), "empty");
    assert!(!blank_fib.has_ecmp() && !blank_fib.has_ipv6_entries());

    let rich_ndc = parse_ios(
        "hostname fib-r1\nvrf definition TENANT_B\n address-family ipv4\n exit-address-family\n\
         interface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n ipv6 address 2001:db8:1::1/64\n no shutdown\n\
         interface GigabitEthernet0/1\n ip address 10.0.1.1 255.255.255.0\n ipv6 address 2001:db8:2::1/64\n no shutdown\n\
         ip route 10.10.0.0 255.255.0.0 10.0.0.2\nip route 198.51.100.0 255.255.255.0 10.10.0.5\n\
         ip route 203.0.113.0 255.255.255.0 192.168.250.1\nip route 172.16.0.0 255.255.0.0 GigabitEthernet0/0 10.0.0.2\n\
         ip route 172.16.0.0 255.255.0.0 GigabitEthernet0/1 10.0.1.2\nip route 192.0.2.0 255.255.255.0 Null0\n\
         ipv6 route 2001:db8:10::/48 2001:db8:1::2\nipv6 route 2001:db8:20::/48 2001:db8:10::5\n\
         ipv6 route 2001:db8:30::/48 2001:db8:1::2\nipv6 route 2001:db8:30::/48 2001:db8:2::2\nipv6 route 2001:db8:dead::/48 Null0\n",
    );
    let dev_ribs = compute_device_ribs(&rich_ndc.neutral);
    let rib = &dev_ribs["default"];
    assert!(!rib.is_empty() && *rib != empty_rib);

    let (conn_v4, conn_v6, direct_v4, ecmp_v4) = (
        pfx("10.0.0.0/24"),
        pfx("2001:db8:1::/64"),
        pfx("10.10.0.0/16"),
        pfx("172.16.0.0/16"),
    );
    assert!(rib.longest_prefix_match(v4_ip(198, 51, 100, 1)).is_some());
    assert!(rib.longest_prefix_match(ip("2001:db8:20::1")).is_some());
    for (prefix, proto, ad, metric, nh, expect_fwd) in [
        (
            "198.51.100.0/24",
            RouteProtocol::Ebgp,
            20,
            10,
            "10.10.0.5",
            true,
        ),
        (
            "203.0.113.0/24",
            RouteProtocol::Static,
            1,
            0,
            "192.168.250.1",
            false,
        ),
        (
            "2001:db8:20::/48",
            RouteProtocol::Ebgp,
            20,
            10,
            "2001:db8:10::5",
            true,
        ),
    ] {
        let r = RibRoute {
            prefix: pfx(prefix),
            protocol: proto,
            admin_distance: ad,
            metric,
            next_hop: RibNextHop::Ip { address: ip(nh) },
            tag: None,
        };
        assert_eq!(
            rib.resolve_route(&r)
                .iter()
                .any(|h| matches!(h, ResolvedNextHop::Forward { .. })),
            expect_fwd
        );
    }

    let local_ips = BTreeSet::from([v4_ip(10, 0, 0, 1), ip("2001:db8:1::1")]);
    let fib = VrfFib::from_rib(rib, &local_ips);
    assert!(fib.has_ecmp() && fib.has_ipv6_entries());
    let rel = fib.relative_fib();
    touch_methods!(fib => resolved_action_sets(), device_binding(),
        for_each_shared_v4_entry(|_, _| {}), for_each_shared_v6_entry(|_, _| {}));
    touch_methods!(rel => structure_hash(), v4_entry_count(), v6_entry_count(),
        collect_v4_entries(), collect_v6_entries(), relative_action_sets(),
        for_each_v4_entry(|_, _| {}), for_each_v6_entry(|_, _| {}));
    let _ = (
        fib.local_v4_overlay_entries().count(),
        fib.local_v6_overlay_entries().count(),
    );
    assert!(
        !fib.ipv4_entries_most_specific_first().is_empty()
            && !fib.ipv6_entries_most_specific_first().is_empty()
    );
    let (mut ecmp_v4_cnt, mut ecmp_v6_cnt) = (0usize, 0usize);
    fib.for_each_ecmp_v4_entry(|_, a| {
        assert!(a.len() > 1);
        ecmp_v4_cnt += 1;
    });
    fib.for_each_ecmp_v6_entry(|_, a| {
        assert!(a.len() > 1);
        ecmp_v6_cnt += 1;
    });
    assert!(ecmp_v4_cnt >= 1 && ecmp_v6_cnt >= 1);
    assert!(matches!(
        fib.lookup(v4_ip(10, 0, 0, 1)),
        Some([FibAction::Accept])
    ));
    assert!(matches!(
        fib.lookup(v4_ip(192, 0, 2, 5)),
        Some([FibAction::DropNullRoute])
    ));
    assert!(fib.lookup(ip("2001:db8:20::1")).is_some());

    let mut fib_cache = SharedFibCache::new();
    let fib_shared_a = VrfFib::from_rib_shared(rib, &local_ips, &mut fib_cache);
    let fib_shared_b = VrfFib::from_rib_shared(rib, &local_ips, &mut fib_cache);
    assert_eqs! { fib_cache.unique_count() => 1, fib_shared_a.vrf() => fib_shared_b.vrf() }
    let _ = fib_cache.intern_arc(Arc::clone(fib_shared_a.relative_fib()));
    assert!(compile_device_fibs(&rich_ndc.neutral, &dev_ribs).contains_key("default"));
    assert!(
        compile_device_fibs_shared(&rich_ndc.neutral, &dev_ribs, &mut fib_cache)
            .contains_key("default")
    );

    let host = host_v4("app-host-1", "eth0", "10.0.0.10/24", "10.0.0.1")
        .with_ipv6(v6_str("2001:db8:1::10/64"))
        .with_gateway_ipv6(ip6("2001:db8:1::1"));
    let host_ribs = compute_host_ribs(&host);
    assert!(!compile_host_fibs(&host, &host_ribs).is_empty());
    assert!(!compile_host_fibs_shared(&host, &host_ribs, &mut fib_cache).is_empty());

    let mut pfa = RouteArena::new();
    let packed_rib = rib.to_packed(&mut pfa);
    let _ = VrfFib::from_packed_rib(&packed_rib, &pfa, &local_ips);
    let _ = VrfFib::from_packed_rib_shared(&packed_rib, &pfa, &local_ips, &mut fib_cache);
    let p_dev = BTreeMap::from([("default".into(), packed_rib)]);
    let _ = compile_device_fibs_from_packed_shared(&rich_ndc.neutral, &p_dev, &pfa, &mut fib_cache);
    let p_host: BTreeMap<String, _> = host_ribs
        .iter()
        .map(|(k, v)| (k.clone(), v.to_packed(&mut pfa)))
        .collect();
    let _ = compile_host_fibs_from_packed_shared(&host, &p_host, &pfa, &mut fib_cache);

    // HybridBitSet Sparse + Dense matrix
    let mut bs_sparse_a = HybridBitSet::empty(512);
    assert!(bs_sparse_a.is_empty() && bs_sparse_a.first_one().is_none());
    bs_sparse_a.set(1);
    bs_sparse_a.set(70);
    assert!(bs_sparse_a.contains(1) && bs_sparse_a.contains(70) && !bs_sparse_a.contains(2));
    assert_eqs! {
        bs_sparse_a.first_one() => Some(1),
        bs_sparse_a.count_ones() => 2,
        bs_sparse_a.iter_ones().collect::<Vec<_>>() => vec![1, 70],
    }
    let mut bs_sparse_b = HybridBitSet::empty(512);
    bs_sparse_b.set(70);
    bs_sparse_b.set(200);
    let bs_dense_a = HybridBitSet::all(512);
    let mut bs_dense_b = HybridBitSet::empty(512);
    for i in (0..512).step_by(2) {
        bs_dense_b.set(i);
    }
    for (lhs, rhs, and_n, or_n, diff_n) in [
        (&bs_sparse_a, &bs_sparse_b, 1, 3, 1),
        (&bs_sparse_a, &bs_dense_a, 2, 512, 0),
        (&bs_dense_a, &bs_sparse_a, 2, 512, 510),
        (&bs_dense_a, &bs_dense_b, 256, 512, 256),
        (&bs_sparse_a, &bs_dense_b, 1, 257, 1),
        (&bs_dense_b, &bs_sparse_a, 1, 257, 255),
    ] {
        assert_eqs! {
            lhs.and(rhs).count_ones() => and_n,
            lhs.or(rhs).count_ones() => or_n,
            lhs.diff(rhs).count_ones() => diff_n,
        }
    }
    let mut bs_u = bs_sparse_a;
    bs_u.union_with(&bs_sparse_b);
    assert_eq!(bs_u.count_ones(), 3);
    bs_u.union_with(&bs_dense_b);
    assert!(bs_u.count_ones() >= 256 && bs_u.heap_bytes() > 0);

    let track_eval = TrackEvaluator::new()
        .with_override(1, false)
        .with_override(2, true);
    assert!(!track_eval.is_track_up(1, &rich_ndc.neutral, &dev_ribs));
    assert!(track_eval.is_track_up(2, &rich_ndc.neutral, &dev_ribs));

    // 2. RouteArena, sub-arena forks, SharedRibCache, PackedVrfRib / PackedBgpTable
    let _ = RouteArena::new().fork();
    let mut pfx_arena = PrefixArena::new();
    assert!(pfx_arena.is_empty());
    let _ = pfx_arena.fork();
    let (p1, p2) = (pfx_arena.intern(conn_v4), pfx_arena.intern(conn_v6));
    assert_eqs! { pfx_arena.len() => 2, pfx_arena.lookup(conn_v4) => Some(p1) }
    assert!(
        pfx_arena.v4_len_mask() != 0
            && pfx_arena.v6_len_mask().iter().any(|&w| w != 0)
            && pfx_arena.approx_bytes() > 0
    );
    let mut pfx_child = pfx_arena.fork();
    let p3 = pfx_child.intern(direct_v4);
    assert_eqs! {
        pfx_child.get(p1) => Some(conn_v4),
        pfx_child.get(p2) => Some(conn_v6),
        pfx_child.get(p3) => Some(direct_v4),
        pfx_child.fork().get(p3) => Some(direct_v4),
    }

    let mut attr_arena = BgpPathAttrArena::new();
    assert!(attr_arena.is_empty());
    let _ = attr_arena.fork();
    let ext1 = attr_arena.intern_ext_community("RT:65001:100");
    assert_eqs! {
        attr_arena.get_ext_community(ext1) => Some("RT:65001:100"),
        attr_arena.ext_community_len() => 1,
    }
    let mut attrs_a = sample_bgp_path_attrs(150, 10, true, &[65001, 65002]);
    attrs_a.communities = Box::from([pack_community("65001:100").expect("comm")]);
    attrs_a.ext_communities = Box::from([ext1]);
    let aid1 = attr_arena.intern(attrs_a.clone());
    assert_eq!(attr_arena.lookup(&attrs_a), Some(aid1));
    let mut attr_child = attr_arena.fork();
    let ext2 = attr_child.intern_ext_community("RT:65002:200");
    assert_eqs! {
        attr_child.get_ext_community(ext1) => Some("RT:65001:100"),
        attr_child.get_ext_community(ext2) => Some("RT:65002:200"),
    }
    let _ = attr_child.fork();

    let mut nhg_arena = NextHopGroupArena::new();
    assert!(nhg_arena.is_empty());
    let _ = nhg_arena.fork();
    let nh1 = nhg_arena.intern(vec![CompactNextHop::Connected {
        iface: IfaceOrdinal(0),
    }]);
    let mut nhg_child = nhg_arena.fork();
    assert_ne!(nh1, nhg_child.intern(vec![CompactNextHop::Discard]));
    let _ = nhg_child.fork();

    let mut full_arena = RouteArena::new();
    let (fp1, fp2) = (
        full_arena.prefixes.intern(conn_v4),
        full_arena.prefixes.intern(direct_v4),
    );
    let _ = full_arena.path_attrs.intern(attrs_a);
    let _ = full_arena
        .next_hop_groups
        .intern(vec![CompactNextHop::Discard]);
    let mut forked_arena = full_arena.fork();
    assert!(forked_arena.arena_bytes() > 0);
    assert_eqs! {
        forked_arena.prefixes.get(fp1) => Some(conn_v4),
        forked_arena.prefixes.get(fp2) => Some(direct_v4),
    }

    let mut rib_cache = SharedRibCache::new();
    assert_eqs! { rib_cache.unique_rib_count() => 0, rib_cache.unique_bgp_count() => 0 }
    let mut packed_a = rib.to_packed(&mut forked_arena);
    let packed_empty = empty_rib.to_packed(&mut forked_arena);
    rib_cache.intern_rib(&mut packed_a);
    assert_eq!(rib_cache.unique_rib_count(), 1);
    assert!(packed_a.packed_bytes() > 0 && packed_a != packed_empty);

    let bgp_route_a = BgpRoute {
        prefix: direct_v4,
        next_hop: v4_ip(10, 0, 0, 2),
        is_ebgp: true,
        weight: 0,
        local_preference: 100,
        as_path: vec![65001],
        confed_as_path: vec![],
        origin: BgpOrigin::Igp,
        med: 0,
        communities: BTreeSet::new(),
        tag: None,
        origin_router_id: ip4("10.255.0.2"),
        peer_ip: v4_ip(10, 0, 0, 2),
        locally_originated: false,
        aggregator: None,
        color: None,
        color2: None,
    };
    let bgp_route_b = BgpRoute {
        prefix: ecmp_v4,
        ..bgp_route_a.clone()
    };
    let mut bgp_tbl_a = PackedBgpTable::from_bgp_loc_rib(
        &BTreeMap::from([(direct_v4, bgp_route_a.clone())]),
        &mut forked_arena,
    );
    let bgp_tbl_b = PackedBgpTable::from_bgp_loc_rib(
        &BTreeMap::from([(direct_v4, bgp_route_a), (ecmp_v4, bgp_route_b)]),
        &mut forked_arena,
    );
    rib_cache.intern_bgp(&mut bgp_tbl_a);
    assert_eq!(rib_cache.unique_bgp_count(), 1);
    assert!(bgp_tbl_a.packed_bytes() > 0 && bgp_tbl_a != bgp_tbl_b);

    // 3. BddArena deep operations
    let mut bdd = BddArena::default();
    let default_limit = bdd.max_nodes();
    bdd.set_max_nodes(default_limit);
    assert_eq!(bdd.max_nodes(), default_limit);
    let (v0, v1, v2) = (
        bdd.var(0).expect("v0"),
        bdd.var(1).expect("v1"),
        bdd.var(2).expect("v2"),
    );
    let not_v0 = bdd.not(v0).expect("not v0");
    let x01 = bdd.xor(v0, v1).expect("xor");
    assert_eqs! {
        bdd.xor(v0, v0).expect("xor self") => BddArena::FALSE,
        bdd.xor(v0, BddArena::FALSE).expect("xor false") => v0,
        bdd.xor(v0, BddArena::TRUE).expect("xor true") => not_v0,
    }
    let imp_taut = bdd.implies(v0, v0).expect("taut");
    let imp = bdd.implies(v0, v1).expect("imp");
    assert!(bdd.is_tautology(imp_taut) && !bdd.is_tautology(imp));
    let ite_full = bdd.ite(v0, v1, v2).expect("ite full");
    for (c, t, e, exp) in [
        (BddArena::TRUE, v1, v2, v1),
        (BddArena::FALSE, v1, v2, v2),
        (v0, v1, v1, v1),
        (v0, BddArena::TRUE, BddArena::FALSE, v0),
        (v0, BddArena::FALSE, BddArena::TRUE, not_v0),
    ] {
        assert_eq!(bdd.ite(c, t, e).expect("ite"), exp);
    }
    let or12 = bdd.or(v1, v2).expect("or");
    let and12 = bdd.and(v1, v2).expect("and");
    assert_eqs! {
        bdd.restrict(ite_full, 0, true).expect("rt") => v1,
        bdd.restrict(ite_full, 0, false).expect("rf") => v2,
        bdd.exists_var(ite_full, 0).expect("ex") => or12,
        bdd.forall(ite_full, &[0]).expect("fa") => and12,
    }
    assert!(bdd.eval(x01, |v| v == 0) && !bdd.eval(x01, |v| v == 0 || v == 1));

    // 4. HeaderSpace
    assert_eqs! {
        HeaderSpace::src_port_var(0) => HeaderSpace::src_port_vars()[0],
        HeaderSpace::dst_port_var(0) => HeaderSpace::dst_port_vars()[0],
    }
    let pr_nonaligned = HsPort::new(1025, 4097).expect("nonaligned port range");
    assert!(pr_nonaligned.contains(2048) && !pr_nonaligned.contains(80));
    let _ = HeaderSpace::encode_src_port_range(&mut bdd, pr_nonaligned).expect("src pr");
    let dst_pr_bdd =
        HeaderSpace::encode_dst_port_range(&mut bdd, HsPort::new(80, 443).expect("dst"))
            .expect("dst pr");
    let v4_flow = tcp_syn_flow(ip4("10.1.2.3"), ip4("198.51.100.4"), 2048, 443);
    let v6_flow = Flow {
        ip_protocol: 58,
        icmp_type: 128,
        ..flow(ip("2001:db8:1::10"), ip("2001:db8:2::20"))
    };
    let v4_flow_bdd = HeaderSpace::encode_flow(&mut bdd, v4_flow).expect("encode v4 flow");
    let v6_flow_bdd = HeaderSpace::encode_flow(&mut bdd, v6_flow).expect("encode v6 flow");
    assert!(
        HeaderSpace::eval_flow(&bdd, v4_flow_bdd, v4_flow)
            && !HeaderSpace::eval_flow(&bdd, v4_flow_bdd, v6_flow)
            && HeaderSpace::eval_flow(&bdd, v6_flow_bdd, v6_flow)
            && HeaderSpace::eval_flow(&bdd, dst_pr_bdd, v4_flow)
    );
    let exact_syn = HsTcpMatch::exact(HsTcpFlags::from_bits(0x02));
    assert!(
        exact_syn.matches(HsTcpFlags::from_bits(0x02))
            && !exact_syn.matches(HsTcpFlags::from_bits(0x12))
    );
    let pfx_v4_hs = hs_v4(10, 1, 0, 0, 16);
    assert!(
        pfx_v4_hs.contains(ip4("10.1.2.3"))
            && HsIpPrefix::V4(pfx_v4_hs).contains(v4_flow.src_ip)
            && !HsIpPrefix::V4(pfx_v4_hs).contains(v6_flow.src_ip)
    );
    assert_non_empty_display([
        HsV4::new(Ipv4Addr::UNSPECIFIED, 33).unwrap_err(),
        HsV6::new(Ipv6Addr::UNSPECIFIED, 129).unwrap_err(),
        HsPort::new(500, 100).unwrap_err(),
    ]);

    // 5. Firewall: ZonePolicyIndex, evaluate_transition, L7 webfilter, sessions, BDD cache
    let mut fw_cfg = NeutralConfig::new();
    fw_cfg.security_mut().firewall_sessions = FirewallSessionConfig {
        enabled: true,
        match_return_flows: true,
        ..Default::default()
    };
    for (z, ifn, intra) in [
        ("trust", "eth1", AclAction::Permit),
        ("untrust", "eth2", AclAction::Deny),
    ] {
        fw_cfg.security_mut().security_zones.insert(
            z.into(),
            SecurityZone {
                name: z.into(),
                interfaces: BTreeSet::from([ifn.into()]),
                intra_zone_action: intra,
            },
        );
    }
    for (g, members) in [
        ("web-apps", &["https", "nested-apps"][..]),
        ("nested-apps", &["http", "web-apps"][..]),
    ] {
        fw_cfg.security_mut().application_groups.insert(
            g,
            ApplicationGroup {
                name: g.into(),
                members: svec(members),
            },
        );
    }
    fw_cfg.security_mut().webfilter_profiles.insert(
        "corp-wf".into(),
        WebfilterProfile {
            name: "corp-wf".into(),
            url_filter_id: Some(1),
            entries: vec![WebfilterUrlEntry {
                url: "blocked.example.com".into(),
                match_type: WebfilterUrlMatchType::Simple,
                action: WebfilterUrlAction::Block,
                enabled: true,
            }],
        },
    );
    let mut allow_rule = ZonePolicyRule::new("allow-web", AclAction::Permit)
        .with_src_zone("trust")
        .with_dst_zone("untrust")
        .with_ip_protocol(IpProtocol::Tcp)
        .with_dst_port(PortRange::single(443))
        .with_stateful(true);
    allow_rule.extras_mut().src_prefixes = vec![pfx("10.1.0.0/16")];
    allow_rule.extras_mut().dst_prefixes = vec![pfx("198.51.100.0/24")];
    allow_rule.applications = SharedStrSet::from_iter(["web-apps".to_string()]);
    allow_rule.extras_mut().webfilter_profile = Some("corp-wf".into());
    let wild_deny_rule = ZonePolicyRule::new("wild-deny", AclAction::Deny).with_stateful(false);
    let negated_rule = ZonePolicyRule {
        name: "negated-test".into(),
        negate_src_addresses: true,
        negate_dst_addresses: true,
        negate_services: true,
        ..allow_rule.clone()
    };
    fw_cfg.security_mut().zone_policies =
        vec![Arc::new(allow_rule.clone()), Arc::new(wild_deny_rule)];

    assert!(!zone_rule_matches_flow(&allow_rule, v4_flow));
    let mut literal_app_rule = allow_rule.clone();
    literal_app_rule.applications = SharedStrSet::from_iter(["https".to_string()]);
    assert!(zone_rule_matches_flow(&literal_app_rule, v4_flow));
    let app_groups = &fw_cfg.security.as_deref().unwrap().application_groups;
    assert!(zone_rule_matches_flow_with_groups(
        &allow_rule,
        v4_flow,
        app_groups
    ));
    assert!(!zone_rule_matches_flow_with_groups(
        &negated_rule,
        v4_flow,
        app_groups
    ));

    let zpi = ZonePolicyIndex::from_config(&fw_cfg);
    let mut sessions = FirewallSessionTable::new();
    assert!(sessions.is_empty());
    let eval_tr =
        |in_if, out_if, fl, sess: Option<&mut FirewallSessionTable>, sni: Option<&str>| {
            let ctx = sni.map(|s| L7FlowContext {
                tls_sni: Some(s.into()),
                http_host: None,
                http_url: None,
            });
            zpi.evaluate_transition(
                "fw1",
                &fw_cfg,
                Some(in_if),
                out_if,
                fl,
                sess,
                None,
                ctx.as_ref(),
            )
            .expect("eval_transition")
        };
    let fwd_dec = eval_tr(
        "eth1",
        "eth2",
        v4_flow,
        Some(&mut sessions),
        Some("allowed.example.com"),
    );
    assert_eq!(fwd_dec.action, AclAction::Permit);
    assert_eq!(sessions.entries().len(), 1);
    assert_eq!(
        eval_tr("eth1", "eth2", v4_flow, None, Some("blocked.example.com")).action,
        AclAction::Deny
    );
    let ret_flow = hier_config_forwarding::firewall::build_return_flow(v4_flow);
    let ret_dec = eval_tr("eth2", "eth1", ret_flow, Some(&mut sessions), None);
    assert!(ret_dec.matched_session && ret_dec.action == AclAction::Permit);
    assert_eq!(
        evaluate_zone_transition("fw1", &fw_cfg, Some("eth1"), "eth2", v4_flow, None)
            .expect("direct")
            .action,
        AclAction::Permit
    );

    let mut zp_cache = ZonePolicyBddCache::new();
    let res = RuntimeResolutions::new();
    let _ = compile_zone_policy_to_bdds(&mut bdd, &fw_cfg, "trust", "untrust").expect("compile zp");
    let _ = compile_zone_policy_to_bdds_with_resolutions(
        &mut bdd,
        &fw_cfg,
        "trust",
        "untrust",
        Some(&res),
    )
    .expect("compile zp res");
    let _ =
        zone_policy_line_reachability(&mut bdd, &fw_cfg, "trust", "untrust").expect("zp shadow");
    let _ = zpi
        .compile_zone_policy_cached(
            &mut bdd,
            &fw_cfg,
            "trust",
            "untrust",
            Some(&res),
            &mut zp_cache,
        )
        .expect("cached zp");
    assert_eq!(zp_cache.compiled_signature_count(), 1);
    let mut roots = Vec::new();
    zp_cache.collect_roots(&mut roots);
    assert_eq!(roots.len(), 3);
}

pub(super) fn run_topology_l2_snapshot_invariants_check() {
    use hier_config_ir::ResidualConfig;
    use hier_config_topology::advanced::{
        IpOwners, failed_ipsec_tunnel_interfaces, is_ipsec_tunnel_operationally_up,
        is_underlay_ip_reachable_fast, synthesize_tunnel_edges_with_reachability,
    };
    use hier_config_topology::layer2::{
        Layer2Topology, effective_switchport_settings, is_l3_boundary_interface,
        is_svi_operationally_up, parse_svi_vlan,
    };
    use hier_config_topology::{DeviceSource, SnapshotFileParseStatus};

    let mk_sw_cfg = |name: &str, octet: u8, peer: u8, extra: &str| {
        format!(
            "hostname {name}\nvlan 10\n name USERS\nvlan 20\n name SERVERS\n\
interface Port-Channel1\n switchport mode trunk\n switchport trunk allowed vlan 10,20\n no shutdown\n\
interface GigabitEthernet0/1\n channel-group 1 mode active\n no shutdown\n\
interface GigabitEthernet0/2\n switchport mode access\n switchport access vlan 10\n no shutdown\n\
interface GigabitEthernet0/3\n no switchport\n ip address 10.100.0.{octet} 255.255.255.252\n no shutdown\n\
interface Vlan10\n ip address 10.10.0.{octet} 255.255.255.0\n no shutdown\n\
interface Loopback0\n ip address 192.0.2.{octet} 255.255.255.255\n no shutdown\n\
crypto isakmp policy 10\n encr aes 256\n hash sha256\n authentication pre-share\n group 14\n\
crypto isakmp key secret123 address 10.100.0.{peer}\ncrypto ipsec transform-set TS1 esp-aes 256 esp-sha256-hmac\n\
crypto ipsec profile PROF1\n set transform-set TS1\n\
interface Tunnel0\n ip address 172.16.0.{octet} 255.255.255.252\n tunnel source 10.100.0.{octet}\n tunnel destination 10.100.0.{peer}\n tunnel mode ipsec ipv4\n tunnel protection ipsec profile PROF1\n no shutdown\n\
ip access-list extended SHARED_V4\n permit ip 10.0.0.0 0.255.255.255 any\nipv6 access-list SHARED_V6\n permit ipv6 2001:db8::/32 any\n\
ip prefix-list SHARED_PL seq 10 permit 10.10.0.0/24\nroute-map SHARED_RM permit 10\n match ip address prefix-list SHARED_PL\n set local-preference 200\n\
ip route 192.0.2.{peer} 255.255.255.255 10.100.0.{peer}\n{extra}"
        )
    };
    let sw1_cfg = mk_sw_cfg(
        "sw1",
        1,
        2,
        "vlan 30\n name ORPHAN\ninterface GigabitEthernet0/3.100\n encapsulation dot1Q 100\n ip address 10.100.1.1 255.255.255.252\n no shutdown\n\
interface Vlan30\n ip address 10.30.0.1 255.255.255.0\n no shutdown\n\
interface Tunnel1\n ip address 172.16.1.1 255.255.255.252\n tunnel source 10.100.0.1\n tunnel destination 198.51.100.99\n tunnel mode ipsec ipv4\n tunnel protection ipsec profile PROF1\n no shutdown\n\
object-group network CORP_NET\n 10.10.0.0 255.255.255.0\nobject-group service CORP_SVC\n tcp eq 443\n",
    );
    let sw2_cfg = mk_sw_cfg("sw2", 2, 1, "");
    let sw1_tree = Tree::from_str(Platform::CiscoIos, &sw1_cfg).expect("sw1 tree");
    let sw1_ndc = lower_tree(&sw1_tree).expect("sw1 ndc");
    let sw2_ndc = parse_ios(&sw2_cfg);

    let mut l1 = Layer1Topology::new();
    for ifn in ["GigabitEthernet0/1", "GigabitEthernet0/3"] {
        l1.add_edge(Layer1Edge::new(
            NodeInterface::new("sw1", ifn),
            NodeInterface::new("sw2", ifn),
        ));
    }
    let mut snap = NetworkSnapshot::new()
        .with_device("sw1", sw1_ndc.clone())
        .with_device("sw2", sw2_ndc)
        .with_layer1(l1);
    snap.set_device_source("sw1", DeviceSource::new(Platform::CiscoIos, "sw1.cfg"));
    assert!(snap.device_source("sw1").is_some() && snap.device_sources().len() == 1);
    snap.record_file_parse_status(SnapshotFileParseStatus::passed(
        "sw1.cfg",
        "CISCO_IOS",
        svec(&["sw1"]),
    ));
    snap.record_file_parse_status(SnapshotFileParseStatus::failed(
        "bad.cfg",
        "CISCO_IOS",
        "parse error",
    ));
    assert_eq!(snap.file_parse_statuses().len(), 2);
    assert_eq!(snap, snap.clone());
    assert_ne!(snap, NetworkSnapshot::new());

    assert!(snap.intern_device_acls().total_bindings >= 4);
    assert!(
        snap.interned_ipv4_acl("sw1", "SHARED_V4").is_some()
            && snap.interned_ipv6_acl("sw1", "SHARED_V6").is_some()
    );
    assert!(snap.interned_ipv4_acl("sw1", "MISSING").is_none());
    assert_eq!(
        snap.intern_device_policies().total_service_group_bindings,
        snap.policy_memory_stats().total_service_group_bindings
    );

    assert!(
        !snap.interface_dependencies("sw1").is_empty()
            && snap.interface_dependencies("missing").is_empty()
    );
    let (gi01, gi03, vlan10, vlan30) = (
        NodeInterface::new("sw1", "GigabitEthernet0/1"),
        NodeInterface::new("sw1", "GigabitEthernet0/3"),
        NodeInterface::new("sw1", "Vlan10"),
        NodeInterface::new("sw1", "Vlan30"),
    );
    assert!(
        snap.effective_switchport_settings(&gi01).is_some()
            && effective_switchport_settings(&snap, &gi01).is_some()
    );
    assert!(is_l3_boundary_interface(
        snap.interface(&gi03).expect("gi03")
    ));
    assert_eqs! { parse_svi_vlan("Vlan10") => Some(10), parse_svi_vlan("GigabitEthernet0/1") => None }

    let l2 = snap.synthesize_layer2();
    assert_eq!(l2, Layer2Topology::synthesize(&snap, snap.raw_layer1()));
    assert_ne!(l2, Layer2Topology::new());
    assert!(l2.logical_interface(&gi01).is_some() && !l2.broadcast_domains().is_empty());
    assert_eq!(l2.edges_iter().len(), l2.edges().len());
    let _ = (l2.stp(), l2.stp_arc());
    assert_ne!(l2.broadcast_domain_boundaries(&snap).len(), 0);
    assert!(
        snap.is_svi_operationally_up(Some(&l2), &vlan10)
            && is_svi_operationally_up(&snap, Some(&l2), &vlan10)
    );
    assert!(!is_svi_operationally_up(&snap, Some(&l2), &vlan30));

    let l3 = snap.synthesize_layer3();
    assert!(!l3.is_empty());
    let _ = snap.modeling_coverage();

    let owners = IpOwners::synthesize(&snap, &l2);
    assert!(owners.owners_of("default", v4_ip(10, 100, 0, 1)).is_some());
    let reach = |ip_a| is_underlay_ip_reachable_fast(&l3, &owners, "sw1", "default", ip_a);
    assert!(reach(v4_ip(10, 100, 0, 2)) && !reach(v4_ip(198, 51, 100, 99)));
    let tun_up = synthesize_tunnel_edges_with_reachability(&snap, &l3, &owners);
    assert_ne!(tun_up.len(), 0);
    assert_eq!(
        synthesize_tunnel_edges_with_reachability(
            &snap,
            &hier_config_topology::Layer3Topology::new(),
            &owners
        ),
        []
    );
    assert!(
        failed_ipsec_tunnel_interfaces(&snap, &tun_up)
            .iter()
            .any(|e| e.node == "sw1" && e.interface == "Tunnel1")
    );
    assert!(is_ipsec_tunnel_operationally_up(
        &snap,
        &tun_up,
        &NodeInterface::new("sw1", "Tunnel0")
    ));
    assert!(!is_ipsec_tunnel_operationally_up(
        &snap,
        &tun_up,
        &NodeInterface::new("sw1", "Tunnel1")
    ));

    // 2. ActiveOnly hydration + DeviceSource fallback
    let active_ndc = lower_tree_with_opts(
        &sw1_tree,
        LoweringOptions {
            mode: LoweringMode::ActiveOnly,
            retain_provenance: false,
            retain_residual: true,
        },
    )
    .expect("active-only");
    let mut hyd_snap = NetworkSnapshot::new().with_device("sw1", active_ndc.clone());
    assert!(
        hyd_snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "sw1",
                |_| Ok(sw1_ndc.clone()),
                |_| unreachable!("residual path")
            )
            .expect("hyd")
            > 0
    );
    assert_eq!(
        hyd_snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "sw1",
                |_| unreachable!(),
                |_| unreachable!()
            )
            .expect("noop"),
        0
    );

    let mut active_no_res = active_ndc;
    active_no_res.residual = ResidualConfig::default();
    let mut src_snap = NetworkSnapshot::new().with_device("sw1", active_no_res);
    src_snap.set_device_source("sw1", DeviceSource::new(Platform::CiscoIos, "sw1.cfg"));
    assert!(
        src_snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "sw1",
                |_| unreachable!("source path"),
                |_| Ok(sw1_ndc)
            )
            .expect("src hyd")
            > 0
    );
    assert!(
        src_snap
            .hydrate_device_from_residual_or_source::<_, _, String>(
                "nonexistent",
                |_| unreachable!(),
                |_| unreachable!()
            )
            .is_err()
    );
}

pub(super) fn run_core_ir_deep_invariants_check(snapshot: &NetworkSnapshot, dataplane: &Dataplane) {
    use hier_config_codecs::{firewall_manager as fm, linux_codecs as lc};
    use hier_config_ir::firewall::{
        FilterInterfaceMatch, WebfilterProfile, WebfilterUrlAction, WebfilterUrlEntry,
        WebfilterUrlMatchType, ZonePolicyRule,
    };
    use hier_config_ir::nfv_sdwan::{SdWanPathPolicy, SdWanSlaClass, SdWanTopologyMode};
    use hier_config_ir::residual::{ConsumedNodes, ResidualConfig};
    use hier_config_ir::stp::{DeviceRole, StpConfig, StpInterfaceConfig, StpMode};
    use hier_config_questions_core::disposition_name;
    use std::fmt::Write as _;

    // 1. hier_config_core::Tree deep methods
    let cfg_a = "hostname core-r1\nip access-list extended ACL_REF\n permit ip any any\ninterface GigabitEthernet0/0\n description primary\n ip access-group ACL_REF in\n ip address 10.0.0.1 255.255.255.0\n";
    let mut tree_a = Tree::from_str(Platform::CiscoIos, cfg_a).expect("tree_a");
    let tree_a2 = Tree::from_str(Platform::CiscoIos, cfg_a).expect("tree_a2");
    let tree_b =
        Tree::from_str(Platform::CiscoIos, &cfg_a.replace("primary", "secondary")).expect("tree_b");
    let (root_a, root_a2, root_b) = (tree_a.root, tree_a2.root, tree_b.root);
    assert!(
        tree_a.node_eq(root_a, &tree_a2, root_a2)
            && tree_a.node_equals(root_a, &tree_a2, root_a2)
            && tree_a.children_eq(root_a, &tree_a2, root_a2)
    );
    assert!(
        !tree_a.node_eq(root_a, &tree_b, root_b)
            && !tree_a.node_equals(root_a, &tree_b, root_b)
            && !tree_a.children_eq(root_a, &tree_b, root_b)
    );

    let first_child = tree_a.all_children(root_a)[0];
    if let Some(node_mut) = tree_a.get_mut(first_child) {
        node_mut.comments_mut().insert("checked".into());
    }
    let _ = (
        tree_a.cisco_style_text(first_child, TextStyle::WithComments, None),
        tree_a.cisco_style_text(first_child, TextStyle::WithoutComments, None),
        tree_a.cisco_style_text(first_child, TextStyle::Merged, None),
        tree_a.cisco_style_text(first_child, TextStyle::WithComments, Some("sec")),
        tree_a.try_compute_negation(first_child),
    );
    let mut desc_iter = tree_a.descendants_sorted(root_a);
    let _ = desc_iter.size_hint();
    assert!(desc_iter.next().is_some());

    let ref_locs = vec![ReferenceLocation {
        match_rules: vec![MatchRule::startswith("interface ")],
        reference_re: r"ip access-group {name}\b".into(),
    }];
    assert!(
        tree_a
            .try_is_object_referenced("ACL_REF", &ref_locs)
            .expect("ref")
    );
    assert!(
        !tree_a
            .try_is_object_referenced("ACL_UNUSED", &ref_locs)
            .expect("unref")
    );

    let cb_called = std::cell::Cell::new(false);
    let mut cb_tree = Tree::from_str_with_callbacks(
        Platform::CiscoIos,
        cfg_a,
        [|t: &mut Tree| cb_called.set(!t.is_empty())],
    )
    .expect("from_str_with_callbacks");
    assert!(cb_called.get());
    let mut apply_called = false;
    cb_tree.apply_callback(|t| apply_called = !t.is_empty());
    assert!(apply_called);

    // 2. hier_config_core::formats::xml
    let junos_drv = Driver::for_platform(Platform::JuniperJunos);
    let valid_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!-- comment --><configuration xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><system><host-name>r1 &amp; r2 &lt;ok&gt; &quot;q&quot; &apos;a&apos; &#65; &#x42;</host-name></system><interfaces><interface nc:operation=\"merge\"><name>ge-0/0/0</name></interface></interfaces></configuration>";
    let xml_tree = from_xml(junos_drv.clone(), valid_xml, None).expect("valid xml");
    let _ = (to_xml(&xml_tree), to_netconf_xml(&xml_tree, None, None));
    for bad_xml in [
        "",
        "<unclosed",
        "<a></b>",
        "<a attr=unquoted/>",
        "<a attr=\"unterminated/>",
        "<!-- unclosed comment",
        "<?unclosed pi",
        "<![CDATA[unclosed cdata",
        "<a><b/>",
        "stray text <a/>",
        "<1bad/>",
        "<a b=\"1\" b=\"2\"/>",
    ] {
        let _ = from_xml(junos_drv.clone(), bad_xml, None);
    }

    // 3. regex_cache & driver
    let py_re = regex_cache::regex(r"(?P<iface>GigabitEthernet\S+)\s+(?P<desc>.+)")
        .expect("python named group");
    assert!(py_re.is_match("GigabitEthernet0/0 uplink"));
    for (pat, expect_ok) in [
        (r"\g<iface>-\g<desc>", true),
        (r"\1-\2-\\-$1", true),
        (r"\g<1>", true),
        (r"\g<missing>", false),
        (r"\9", false),
        (r"trailing\", false),
    ] {
        assert_eq!(
            regex_cache::python_replacement(&py_re, pat).is_ok(),
            expect_ok
        );
    }
    let ios_d = drv(Platform::CiscoIos);
    let _ = (
        ios_d.swap_negation("no shutdown"),
        ios_d.swap_negation("shutdown"),
    );

    // 4. AnswerTable & AnswerValue accessors
    let mut routes_tbl = RoutesQuestion::new().execute(dataplane);
    assert!(!routes_tbl.is_empty());
    let first_row = routes_tbl.row_at(0).expect("row_at 0");
    assert!(
        !first_row.is_empty()
            && first_row.len() >= 4
            && first_row.values().count() == first_row.len()
    );
    assert!(routes_tbl.row_at(routes_tbl.len() + 10).is_none());
    let mut rows_tbl = AnswerTable::new(routes_tbl.question(), routes_tbl.columns().to_vec())
        .with_rows(
            routes_tbl
                .iter()
                .map(std::borrow::Cow::into_owned)
                .collect(),
        );
    assert_eq!(routes_tbl, rows_tbl);
    assert_eq!(rows_tbl, routes_tbl);
    routes_tbl.sort_rows();
    let _ = (
        routes_tbl.to_json().expect("to_json"),
        routes_tbl.to_json_value().expect("to_json_value"),
        routes_tbl.rows(),
    );
    if routes_tbl.len() > 1 {
        let mut trunc_tbl = RoutesQuestion::new().execute(dataplane);
        trunc_tbl.truncate_rows(1);
        assert_eq!(trunc_tbl.len(), 1);
        assert_ne!(trunc_tbl, rows_tbl);
        trunc_tbl.push_row(first_row);
        assert_eq!(trunc_tbl.len(), 2);
    }
    rows_tbl.sort_rows();
    rows_tbl.truncate_rows(1);
    assert_eq!(rows_tbl.len(), 1);

    assert!(AnswerValue::Null.is_null());
    assert_eqs! {
        AnswerValue::Bool(true).as_bool() => Some(true),
        AnswerValue::UInt(42).as_u64() => Some(42),
        AnswerValue::Int(-7).as_i64() => Some(-7),
        AnswerValue::String("ok".into()).as_str() => Some("ok"),
        AnswerValue::List(vec![AnswerValue::UInt(1)]).as_list().map(<[_]>::len) => Some(1),
        AnswerValue::Map(BTreeMap::from([("k".into(), AnswerValue::Bool(false))])).as_map().map(BTreeMap::len) => Some(1),
    }

    // 5. questions & analysis_questions deep surface
    for d in [
        FlowDisposition::Accepted,
        FlowDisposition::DeniedIn,
        FlowDisposition::DeniedOut,
        FlowDisposition::NoRoute,
        FlowDisposition::NullRouted,
        FlowDisposition::Loop,
        FlowDisposition::NeighborUnreachable,
        FlowDisposition::DeliveredToSubnet,
        FlowDisposition::ExitsNetwork,
        FlowDisposition::InsufficientInfo,
    ] {
        assert_ne!(disposition_name(d), "");
    }
    let hc_p = |ports, protos| HeaderConstraint {
        dst_ports: ports,
        ip_protocols: protos,
        ..HeaderConstraint::default()
    };
    for (hc, expect_ok) in [
        (HeaderConstraint::default(), true),
        (hc_p(vec![HsPortRange::single(443)], vec![]), false),
        (hc_p(vec![HsPortRange::single(443)], vec![1]), false),
        (hc_p(vec![HsPortRange::single(443)], vec![6]), true),
    ] {
        assert_eq!(
            TestFiltersQuestion::validate_header_constraint(&hc).is_ok(),
            expect_ok
        );
    }
    let first_dev = snapshot
        .devices()
        .keys()
        .next()
        .map_or("r1", String::as_str);
    let _ = DestinationReachabilityQuestion::new(HeaderConstraint::default())
        .with_allowed_flows(vec![HeaderConstraint::default()])
        .with_start_locations(vec![loc(first_dev)])
        .with_success_dispositions(vec![FlowDisposition::Accepted])
        .with_max_hops(16)
        .with_max_bdd_nodes(50_000);

    for expr in [
        "Protocol == connected",
        "Protocol != bgp",
        "Network ~= 10\\.",
        "Network !~= 192\\.168",
        "Admin_Distance < 200",
        "Admin_Distance <= 110",
        "Admin_Distance >= 0",
        "Admin_Distance > 0",
    ] {
        if let Ok(pred) = TablePredicate::parse(expr) {
            let _ = FilterTableQuestion::new()
                .with_predicate(pred)
                .execute(&routes_tbl);
        }
    }
    assert!(TablePredicate::parse("invalid_no_op").is_err());
    let _ = (
        PrefixTracerQuestion::new(pfx("198.51.100.0/24")).execute(dataplane),
        DetectLoopsQuestion::new().execute(dataplane),
        MultipathConsistencyQuestion::new().execute(dataplane),
        VrrpPropertiesQuestion::new().execute(snapshot),
        ViModelQuestion::new().execute(snapshot),
        Layer3EdgesQuestion::new().execute(snapshot),
        OspfEdgesQuestion::new().execute(dataplane),
        BgpEdgesQuestion::new().execute(dataplane),
    );

    // 6. Multi-chunk LazySegmented AnswerTable (> 2,048 rows)
    let mut big_snap = NetworkSnapshot::new();
    for d in 0..4u8 {
        let mut cfg = format!(
            "hostname lazy-r{d}\ninterface GigabitEthernet0/0\n ip address 10.{d}.0.1 255.255.255.0\n no shutdown\n"
        );
        for i in 0..600u16 {
            let _ = writeln!(
                cfg,
                "ip route 172.{}.{}.{} 255.255.255.255 10.{d}.0.2",
                16 + d,
                i / 256,
                i % 256
            );
        }
        big_snap = big_snap.with_device(format!("lazy-r{d}"), parse_ios(&cfg));
    }
    let big_dp = Dataplane::from_snapshot(&big_snap);
    let lazy_tbl = RoutesQuestion::new().execute(&big_dp);
    assert!(lazy_tbl.len() > 2_048);
    assert!(lazy_tbl.row_at(1_500).is_some());
    assert_eq!(lazy_tbl.iter().count(), lazy_tbl.len());
    assert_eq!(lazy_tbl, RoutesQuestion::new().execute(&big_dp));
    let _ = exercise_answer_table_lifecycle(lazy_tbl, 500, None);

    // 7. hier_config_ir deep builders, Display, ResidualConfig, STP, SD-WAN
    assert!(FilterInterfaceMatch::default().is_empty());
    let fim = FilterInterfaceMatch::default().with_interface_group_except(1);
    assert!(!fim.is_empty());
    assert!(!fim.matches("eth0", Some(&BTreeSet::from([1u8]))));
    assert!(fim.matches("eth1", Some(&BTreeSet::from([2u8]))));
    let _ = (
        ZonePolicyRule::new("r", AclAction::Permit)
            .with_enabled(true)
            .with_negate_services(true)
            .with_negate_dst_addresses(true),
        WebfilterProfile::new("wf").with_entry(WebfilterUrlEntry {
            url: "example.com".into(),
            match_type: WebfilterUrlMatchType::Simple,
            action: WebfilterUrlAction::Block,
            enabled: true,
        }),
        SdWanOverlayConfig::new(1, v4_ip(10, 0, 0, 1))
            .with_topology_mode(SdWanTopologyMode::FullMesh)
            .with_sla_class(SdWanSlaClass {
                name: "voice".into(),
                max_latency_ms: 50,
                max_jitter_ms: 10,
                max_loss_pct_x100: 100,
            })
            .with_path_policy(
                SdWanPathPolicy::new("voice-pol", "voice")
                    .with_match_dscp(46)
                    .with_match_dst_prefix(pfx("10.10.0.0/16")),
            ),
        TransparentBridgeChain::new("fw", "eth0", "eth1")
            .with_fail_open(true)
            .with_rewrite_dscp(46),
        StpConfig::default()
            .with_bridge_priority(4096)
            .with_vlan_priority(10, 8192),
    );
    assert_eq!(
        PortRange::any(),
        PortRange::new(0, 65535).expect("any port range")
    );
    assert_non_empty_display([
        "not-a-prefix".parse::<IpPrefix>().unwrap_err().to_string(),
        "10.0.0.1/33".parse::<Ipv4Prefix>().unwrap_err().to_string(),
        "2001:db8::1/129"
            .parse::<Ipv6Prefix>()
            .unwrap_err()
            .to_string(),
    ]);
    let res_empty = ResidualConfig::empty_for_platform(Platform::CiscoIos);
    assert!(
        res_empty.is_empty()
            && res_empty.leaf_lineages().is_empty()
            && res_empty.redacted_sample_lineages(5).is_empty()
    );
    assert_eq!(ConsumedNodes::new().consumed_count(), 0);
    for role in [
        DeviceRole::Router,
        DeviceRole::L2Switch,
        DeviceRole::L2L3Switch,
        DeviceRole::Firewall,
        DeviceRole::LoadBalancer,
        DeviceRole::SdWanEdge,
        DeviceRole::LinuxHost,
        DeviceRole::NfvElement,
    ] {
        assert_ne!(role.as_str(), "");
        assert_ne!(role.to_string(), "");
    }
    assert_non_empty_display([
        StpMode::Pvst,
        StpMode::RapidPvst,
        StpMode::Mstp,
        StpMode::Disabled,
    ]);
    assert!(StpInterfaceConfig::default().is_empty());

    // 8. Panorama HA / multi-vsys & Linux dual-stack ip6tables-save codecs
    let pan_active = parse_panorama_export_json(&serde_json::json!({
        "ha_role": "active",
        "device_groups": { "Shared": {
            "addresses": [{ "name": "corp-v4", "ip_netmask": "10.0.0.0/8" }],
            "pre_rules": [{ "name": "allow-https", "from_zones": ["trust"], "to_zones": ["untrust"], "source_addresses": ["corp-v4"], "destination_addresses": ["any"], "services": ["tcp/443"], "action": "allow" }]
        }},
        "devices": { "pa-ha-1": { "device_group": "Shared", "zones": ["trust", "untrust"], "vsys": { "vsys1": { "device_group": "Shared", "zones": ["trust", "untrust"] } } } }
    }).to_string()).expect("parse active panorama");
    let pan_passive = parse_panorama_export_json(&serde_json::json!({
        "ha_role": "passive",
        "device_groups": { "Shared": { "addresses": [{ "name": "backup-v4", "ip_netmask": "10.20.0.0/16" }] } },
        "devices": { "pa-ha-1": { "device_group": "Shared", "zones": ["trust", "untrust"] } }
    }).to_string()).expect("parse passive panorama");
    let vsys_ndc = fm::flatten_panorama_device_vsys(&pan_active, "pa-ha-1", "vsys1").expect("vsys");
    assert_ne!(vsys_ndc.neutral.zone_policies(), []);
    assert!(fm::flatten_panorama_device_vsys(&pan_active, "missing", "vsys1").is_err());
    assert!(fm::merge_panorama_ha_exports(&[]).is_err());
    assert!(
        fm::flatten_panorama_ha_pair(&[pan_passive, pan_active])
            .expect("ha")
            .contains_key("pa-ha-1")
    );

    let v4_ipt =
        "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 10.0.0.0/8 -p tcp --dport 443 -j ACCEPT\nCOMMIT\n";
    let v6_ipt = "*filter\n:INPUT DROP [0:0]\n-A INPUT -s 2001:db8::/32 -p tcp --dport 443 -j ACCEPT\n-A INPUT -p icmpv6 --icmpv6-type 128 -j ACCEPT\nCOMMIT\n";
    let dual_cfg = lc::parse_linux_dual_stack_iptables(v4_ipt, v6_ipt).expect("dual stack");
    assert!(
        !dual_cfg.neutral.ipv4_acls_or_empty().is_empty()
            && !dual_cfg.neutral.ipv6_acls_or_empty().is_empty()
    );
    let mut v6_only = NeutralDeviceConfig::from_model(NeutralConfig::new());
    lc::parse_ip6tables_save_into(v6_ipt, &mut v6_only).expect("ip6tables into");
    assert!(!v6_only.neutral.ipv6_acls_or_empty().is_empty());
}

pub(super) fn verify_engine_invariants() {
    // 1. HybridBitSet across Array, Runs, and Bitmap chunks
    let mut array_set = HybridBitSet::empty(131_072);
    for idx in [1usize, 3, 5, 100, 65_537, 65_600] {
        array_set.set(idx);
    }
    let runs_set = HybridBitSet::all(70_000);
    let (mut bitmap_set, mut bitmap_set2) =
        (HybridBitSet::empty(131_072), HybridBitSet::empty(131_072));
    for i in 0..700usize {
        bitmap_set.set(i * 3);
        bitmap_set2.set(i * 3 + 1);
    }
    bitmap_set.set(65_537);
    bitmap_set2.set(0);
    bitmap_set2.set(3);

    for (lhs, rhs) in [
        (&array_set, &array_set),
        (&array_set, &runs_set),
        (&runs_set, &array_set),
        (&array_set, &bitmap_set),
        (&bitmap_set, &array_set),
        (&runs_set, &runs_set),
        (&runs_set, &bitmap_set),
        (&bitmap_set, &runs_set),
        (&bitmap_set, &bitmap_set2),
    ] {
        let (inter, uni, difference) = (lhs.and(rhs), lhs.or(rhs), lhs.diff(rhs));
        assert!(inter.count_ones() <= lhs.count_ones() && uni.count_ones() >= lhs.count_ones());
        assert_eq!(
            difference.count_ones() + inter.count_ones(),
            lhs.count_ones()
        );
        let mut in_place = lhs.clone();
        in_place.union_with(rhs);
        assert_eq!(in_place, uni);
        let mut h = DefaultHasher::new();
        lhs.hash(&mut h);
        let _ = (
            inter.first_one(),
            inter.iter_ones().take(8).count(),
            uni.heap_bytes(),
            h.finish(),
        );
    }
    assert!(bitmap_set.contains(0) && !bitmap_set.contains(1) && !array_set.is_empty());

    // 2. RouteDistinguisher + RouteTarget + PackedVpnTable
    let (rd0, rd1, rd2) = (
        RouteDistinguisher::parse("65000:100").expect("rd0"),
        RouteDistinguisher::parse("10.255.0.1:42").expect("rd1"),
        RouteDistinguisher::parse("4200000001:7").expect("rd2"),
    );
    assert_eqs! {
        rd0.to_string() => "65000:100",
        rd1.to_string() => "10.255.0.1:42",
        rd2.to_string() => "4200000001:7",
        RouteDistinguisher::type0(65000, 100) => rd0,
        RouteDistinguisher::type1(ip4("10.255.0.1"), 42) => rd1,
        RouteDistinguisher::type2(4_200_000_001, 7) => rd2,
    }
    let rt1 = RouteTarget::parse("target:65000:100").expect("target RT");
    assert_eqs! {
        rt1 => RouteTarget::parse("rt:65000:100").expect("rt RT"),
        rt1.to_string() => "65000:100",
    }

    let mut vpn_arena = RouteArena::new();
    let vpn_attr = vpn_arena
        .path_attrs
        .intern(sample_bgp_path_attrs(100, 0, false, &[65001]));
    let mut vpn_table = PackedVpnTable::new();
    let (v4_pfx, v6_pfx, peer_ip) = (
        pfx("10.1.0.0/24"),
        pfx("2001:db8:1::/48"),
        v4_ip(192, 0, 2, 10),
    );
    vpn_table.insert_route(
        rd0,
        v4_pfx,
        100_001,
        vpn_attr,
        peer_ip,
        peer_ip,
        &mut vpn_arena,
    );
    vpn_table.insert_route(
        rd1,
        v6_pfx,
        200_002,
        vpn_attr,
        peer_ip,
        peer_ip,
        &mut vpn_arena,
    );
    assert_eqs! {
        vpn_table.len() => 2,
        vpn_table.unique_rd_count() => 2,
        vpn_table.lookup(rd0, v4_pfx, &vpn_arena).len() => 1,
        vpn_table.lookup(rd1, v6_pfx, &vpn_arena).len() => 1,
        vpn_table.entry_peer_and_next_hop(0) => Some((peer_ip, peer_ip)),
    }

    // 3. CatalogMap (Owned & Overlay) + SharedStrSet
    let base_map: BTreeMap<Arc<str>, Arc<u32>> = BTreeMap::from([
        (Arc::from("a"), Arc::new(1)),
        (Arc::from("b"), Arc::new(2)),
        (Arc::from("c"), Arc::new(3)),
    ]);
    let owned_cat = CatalogMap::from_owned(base_map.clone());
    assert!(
        !owned_cat.is_overlay()
            && owned_cat.base_arc().is_none()
            && owned_cat.override_count() == 0
    );
    assert_eq!(owned_cat.len(), 3);
    assert!(owned_cat.contains_key("a"));

    let overrides: BTreeMap<Arc<str>, Option<Arc<u32>>> = BTreeMap::from([
        (Arc::from("b"), Some(Arc::new(20))),
        (Arc::from("c"), None),
        (Arc::from("d"), Some(Arc::new(4))),
    ]);
    let mut overlay_cat = CatalogMap::from_overlay(Arc::new(base_map), overrides);
    assert!(overlay_cat.is_overlay() && overlay_cat.base_arc().is_some());
    assert_eqs! {
        overlay_cat.override_count() => 3,
        overlay_cat.len() => 3,
        overlay_cat.keys().count() => 3,
        overlay_cat.values().count() => 3,
        overlay_cat.get("a").map(|v| **v) => Some(1),
        overlay_cat.get("b").map(|v| **v) => Some(20),
        overlay_cat.get("c") => None,
        overlay_cat.get("d").map(|v| **v) => Some(4),
    }
    let _ = format!("{overlay_cat:?}");
    let cat_json = serde_json::to_string(&overlay_cat).expect("serialize CatalogMap");
    assert_eq!(
        serde_json::from_str::<CatalogMap<u32>>(&cat_json).expect("deser"),
        overlay_cat
    );

    assert_eq!(overlay_cat.insert("a", Arc::new(10)).map(|v| *v), Some(1));
    if let Some(slot) = overlay_cat.get_mut("b") {
        *slot = Arc::new(22);
    }
    assert_eqs! {
        overlay_cat.remove("d").map(|v| *v) => Some(4),
        overlay_cat.remove("a").map(|v| *v) => Some(10),
    }
    overlay_cat.entry("e").or_insert_with(|| Arc::new(5));
    overlay_cat.retain(|_, v| **v >= 5);
    assert_eqs! { overlay_cat.values_mut().count() => 2, overlay_cat.into_owned_map().len() => 2 }

    let mut sset = SharedStrSet::new();
    assert!(sset.is_empty() && sset.insert("trust") && !sset.insert("trust"));
    sset.extend_strings(svec(&["untrust", "dmz"]));
    assert_eqs! { sset.len() => 3, sset.contains("dmz") => true, sset.iter().next_back() => Some("untrust") }
    assert!(sset.ptr_eq(&SharedStrSet::from_sorted_arcs(Arc::clone(
        sset.as_arc_slice()
    ))));
    let _ = format!("{sset:?}");
    let sset_json = serde_json::to_string(&sset).expect("serialize SharedStrSet");
    assert_eq!(
        serde_json::from_str::<SharedStrSet>(&sset_json).expect("deser"),
        sset
    );

    // 4. SecretValue, redaction, LowerError/RenderError Display
    let secret = SecretValue::new("s3cr3t-pass");
    assert!(!secret.is_empty() && secret.len() == 11 && secret.reveal() == "s3cr3t-pass");
    assert!(
        format!("{secret:?}").contains(REDACTION_PLACEHOLDER)
            && format!("{secret}") == REDACTION_PLACEHOLDER
    );
    assert!(
        serialize_with_secrets(false, || serde_json::to_string(&secret).expect("json"))
            .contains(REDACTION_PLACEHOLDER)
    );
    assert!(
        serialize_with_secrets(true, || serde_json::to_string(&secret).expect("json"))
            .contains("s3cr3t-pass")
    );
    assert_eq!(secret.into_inner(), "s3cr3t-pass");

    assert!(redact_secret_line("enable secret 5 $1$abc$xyz").contains(REDACTION_PLACEHOLDER));
    assert!(
        redact_lineage(&svec(&[
            "router bgp 65001",
            "neighbor 10.0.0.2 password \"my secret\""
        ]))[1]
            .contains(REDACTION_PLACEHOLDER)
    );
    if let Some(ios_codec) = codec_for_platform(Platform::CiscoIos) {
        let _ = ios_codec.redact_secret_line("snmp-server community private RW");
    }

    let lower_err = LowerError::UnsupportedPlatform(Platform::Generic);
    assert!(
        lower_err.to_string().contains("generic")
            && std::error::Error::source(&lower_err).is_none()
    );
    assert!(
        RenderError::UnmodeledVendorResiduals {
            source_platform: Some(Platform::CiscoIos),
            target_platform: Platform::AristaEos,
            residual_count: 1,
            sample_lineages: vec![svec(&["banner motd"])],
        }
        .to_string()
        .contains("banner motd")
    );
    assert!(
        RenderError::UnsupportedFeature {
            platform: Platform::Generic,
            feature: "evpn".into()
        }
        .to_string()
        .contains("evpn")
    );

    // 5. AnswerValue From/Display + Assertion / AssertionResult
    let av_int = AnswerValue::from(-42_i64);
    assert_eqs! {
        av_int.as_i64() => Some(-42),
        av_int.as_u64() => None,
        av_int.to_string() => "-42",
        AnswerValue::from(vec![AnswerValue::from(1_u8), AnswerValue::from(2_u16)]).to_string() => "[1, 2]",
        AnswerValue::from(BTreeMap::from([("k".into(), AnswerValue::from(3_usize))])).to_string() => "{k: 3}",
        AnswerValue::Null.to_string() => "null",
    }

    let cols = vec![col("disposition", AnswerColumnType::String)];
    let accepted_table = AnswerTable::new("reachability", cols.clone())
        .with_rows(vec![AnswerRow::new().with_value("disposition", "accepted")]);
    let denied_table = AnswerTable::new("reachability", cols.clone()).with_rows(vec![
        AnswerRow::new().with_value("disposition", "denied_in"),
    ]);
    let empty_table = AnswerTable::new("diff", cols);

    {
        use Assertion::*;
        let pass_res = AllFlowsAccepted.evaluate(&accepted_table);
        assert!(
            pass_res.is_passed()
                && !pass_res.is_failed()
                && pass_res.to_string().starts_with("[PASS]")
                && pass_res.into_result().is_ok()
        );
        let fail_res = AllFlowsAccepted.evaluate(&denied_table);
        assert!(
            fail_res.is_failed()
                && fail_res.to_string().starts_with("[FAIL]")
                && fail_res.into_result().is_err()
        );
        let eq = |expected| DispositionEquals { expected };
        let rc = |expected| RowCount { expected };
        let ge = |min| RowCountAtLeast { min };
        let le = |max| RowCountAtMost { max };
        for (assertion, tbl, expect_pass) in [
            (NoFlowsAccepted, &denied_table, true),
            (NoFlowsAccepted, &accepted_table, false),
            (eq(FlowDisposition::Accepted), &accepted_table, true),
            (eq(FlowDisposition::DeniedIn), &accepted_table, false),
            (NoShadowedFilterLines, &empty_table, true),
            (NoShadowedFilterLines, &accepted_table, false),
            (ZeroUndefinedReferences, &empty_table, true),
            (ZeroUndefinedReferences, &accepted_table, false),
            (NoReachabilityDiff, &empty_table, true),
            (NoReachabilityDiff, &accepted_table, false),
            (rc(1), &accepted_table, true),
            (rc(2), &accepted_table, false),
            (ge(1), &accepted_table, true),
            (ge(2), &accepted_table, false),
            (le(1), &accepted_table, true),
            (le(0), &accepted_table, false),
            (ge(1).and(le(2)), &accepted_table, true),
            (ge(1).and(rc(99)), &accepted_table, false),
            (rc(99).or(rc(1)), &accepted_table, true),
            (rc(99).or(rc(42)), &accepted_table, false),
            (rc(99).negate(), &accepted_table, true),
            (rc(1).negate(), &accepted_table, false),
        ] {
            assert_eq!(assertion.evaluate(tbl).is_passed(), expect_pass);
        }
    }
    assert!(AssertionResult::fail("custom", "mismatch", vec![]).is_failed());

    // 6. Platform drivers, parser fast-paths, codecs model-only lowering, EndpointSelector
    for p in Platform::ALL {
        assert!(drv(p).rules.validate_regexes().is_ok());
        let _ = redact_line_for_platform(p, "enable secret 5 $1$abc$xyz");
    }
    let sample_ios = "hostname edge-1\ninterface GigabitEthernet0/0\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n";
    let sample_lines: Vec<&str> = sample_ios.lines().collect();
    let ios_driver = drv(Platform::CiscoIos);
    let _ = config_preprocessor(Platform::CiscoIos, sample_ios);
    let mut t1 = Tree::new(ios_driver.clone());
    load_from_str(&mut t1, sample_ios).expect("load_from_str");
    let mut t2 = Tree::new(ios_driver.clone());
    load_fast(&mut t2, &sample_lines, true).expect("load_fast");
    let t3 = parse_fast(ios_driver, &sample_lines, true).expect("parse_fast");
    assert_eqs! {
        t1.dump_simple(false) => t2.dump_simple(false),
        t1.dump_simple(false) => t3.dump_simple(false),
    }

    let full_ndc = lower_tree(&t1).expect("lower_tree");
    assert_eqs! {
        lower_tree_model_only_ref(&t1).expect("ref").neutral => full_ndc.neutral,
        lower_tree_model_only_ref_with_opts(&t1, LoweringOptions::active_only()).expect("opts").neutral => full_ndc.neutral,
        lower_tree_model_only(t1).expect("owned").neutral => full_ndc.neutral,
    }

    let sel_net = EndpointSelector::parse_network("10.0.0.0/24").expect("network selector");
    let sel_dev = EndpointSelector::device("edge-1");
    assert_eq!(sel_net.to_string(), "10.0.0.0/24");
    assert_non_empty_display([
        sel_dev.clone(),
        EndpointSelector::device_vrf("edge-1", "default"),
        EndpointSelector::interface("edge-1", "GigabitEthernet0/0"),
    ]);
    assert_eqs! { sel_net.resolve_src_prefixes().len() => 1, sel_dev.resolve_src_prefixes().len() => 0 }

    // 7. Tree merge/move/set_text/query helpers + IR routing & community packing
    let mut tree_a = Tree::from_str(Platform::CiscoIos, sample_ios).expect("parse tree_a");
    let tree_b = Tree::from_str(
        Platform::CiscoIos,
        "interface Loopback0\n ip address 192.0.2.1 255.255.255.255\n",
    )
    .expect("tree_b");
    tree_a.merge(&tree_b).expect("Tree::merge");
    let root_a = tree_a.root;
    assert_eq!(tree_a.get_children(root_a, &mr_sw("interface ")).len(), 2);
    let first_if = tree_a
        .get_child(root_a, &mr_sw("interface "))
        .expect("get_child");
    let deep = tree_a.get_children_deep(root_a, &[mr_sw("interface "), mr_sw("ip address ")]);
    assert_eq!(deep.len(), 2);
    tree_a.set_text(first_if, "interface GigabitEthernet0/1");
    tree_a.move_child(deep[1], first_if).expect("move_child");
    let _ = tree_a.dump_simple(true);

    assert_eqs! {
        format_as_path(&[65001, 65002]) => "65001 65002",
        format_ospf_area_dotted(0) => "0.0.0.0",
        parse_ospf_area("0.0.0.1") => Some(1),
        unpack_community(pack_community("65001:100").expect("pack")) => "65001:100",
    }
    assert!(is_private_as(65001) && !is_private_as(64496));
    assert!(matches_as_path_regex("^65001_65002$", &[65001, 65002]));
}

#[test]
fn test_regex_cache_and_policy_fork_invariants() {
    for i in 0..520 {
        assert!(regex_cache::regex(&format!("^probe_regex_evict_{i}$")).is_some());
    }
    assert!(
        regex_cache::regex("^probe_regex_evict_0$").is_some()
            && regex_cache::regex("(unclosed").is_none()
    );
    assert!(
        regex_cache::rule_regex("^ok$").is_ok() && regex_cache::rule_regex("(unclosed").is_err()
    );
    assert!(regex_cache::compile_uncached(r"^foo\Z").is_some());
    assert!(
        regex_cache::MatchRegex::cached("^hello")
            .expect("linear")
            .is_match("hello world")
            .expect("m")
    );
    let bt = regex_cache::MatchRegex::cached(r"^foo(?!bar)").expect("backtracking");
    assert!(bt.is_match("foobaz").expect("m") && !bt.is_match("foobar").expect("nm"));
    assert!(regex_cache::MatchRegex::cached("(unclosed").is_err());
    let cap_re = regex_cache::regex(r"^(?P<head>\w+) (\d+)$").expect("cap");
    for (pat, ok) in [
        (r"\g<head>-\2-$1\n\t\\", true),
        (r"\g<missing>", false),
        (r"\9", false),
        (r"\", false),
    ] {
        assert_eq!(regex_cache::python_replacement(&cap_re, pat).is_ok(), ok);
    }
    assert!(
        regex_cache::fancy(r"^foo(?!bar)").is_some()
            && regex_cache::regex_set(["^a", "^b"]).is_some()
    );
    for platform in Platform::ALL {
        assert_eq!(Driver::cached_for_platform(platform).platform, platform);
    }

    let cl = hier_config_ir::CommunityList {
        name: "CL_EXP".into(),
        expanded: true,
        entries: vec![hier_config_ir::CommunityListEntry {
            action: AclAction::Permit,
            communities: svec(&["65001:.*"]),
        }],
    };
    assert!(!cl.matches(&BTreeSet::new()));
    assert!(cl.matches(&BTreeSet::from(["65001:100".into()])));
    assert!(cl.matches(&BTreeSet::from(["65001:100".into(), "65002:200".into()])));

    let base_cfg = "hostname r1\nip prefix-list PL_ACTIVE seq 10 permit 10.0.0.0/24\n\
ip community-list standard CL_ACT permit 65001:1\nip as-path access-list 10 permit ^65002_\n\
route-map RM_ACT permit 10\n  match ip address prefix-list PL_ACTIVE\n  match community CL_ACT\n  match as-path 10\n\
interface Loopback0\n  ip address 10.0.0.1 255.255.255.255\n\
router bgp 65001\n  bgp router-id 10.0.0.1\n  neighbor 10.0.0.2 remote-as 65002\n  neighbor 10.0.0.2 route-map RM_ACT in\n";
    let (s0, dp0) = dp_from_ios(&[("r1", base_cfg)]);
    let _ = &s0;
    let s_dormant =
        snapshot_from_ios(&[("r1", &format!("{base_cfg}route-map RM_DORMANT permit 10\n"))]);
    assert!(dp0.shares_routing_inputs(&s_dormant));
    let _ = dp0.fork_with_snapshot(&s_dormant);
    for (from, to) in [
        ("10.0.0.0/24", "10.0.1.0/24"),
        ("65001:1", "65001:2"),
        ("^65002_", "^65003_"),
        ("route-map RM_ACT permit 10", "route-map RM_ACT deny 10"),
    ] {
        assert!(
            !dp0.shares_routing_inputs(&snapshot_from_ios(&[("r1", &base_cfg.replace(from, to))]))
        );
    }

    let mk_discard_model = |count: u32, split_vrf: Option<u32>| {
        let mut m = NeutralConfig::new();
        for i in 0..count {
            let vrf = if split_vrf.is_some_and(|s| i >= s) {
                "VRF_B"
            } else {
                "default"
            };
            let mut sr =
                static_route_discard(vrf, &format!("10.{}.{}.0/24", (i >> 8) & 0xff, i & 0xff));
            sr.admin_distance = Some(if split_vrf.is_some() && i % 2 == 1 {
                5
            } else {
                1
            });
            m.routing_mut().static_routes.push(sr);
        }
        m
    };
    let (_, bulk_dp) = dp_from_models([("r_bulk", mk_discard_model(4_200, None))]);
    let lazy_tbl = RoutesQuestion::new().execute(&bulk_dp);
    assert!(lazy_tbl.len() >= 4_200 && lazy_tbl.row_at(lazy_tbl.len()).is_none());
    for idx in [0, 1, 2] {
        assert!(lazy_tbl.row_at(idx).is_some());
    }
    let mut lazy_push = lazy_tbl.clone();
    lazy_push.push_row(lazy_tbl.row_at(0).expect("row0"));
    assert_eq!(lazy_push.len(), lazy_tbl.len() + 1);
    let mut lazy_sort = lazy_tbl;
    lazy_sort.sort_rows();
    lazy_sort.truncate_rows(2);
    assert!(lazy_sort.len() == 2 && lazy_sort.to_json_value().is_ok());

    let mut row_tbl: AnswerTable =
        serde_json::from_str(&lazy_sort.to_json().expect("json")).expect("from_str");
    assert_eqs! { row_tbl.len() => 2, row_tbl.is_empty() => false, row_tbl.rows().len() => 2 }
    row_tbl.sort_rows();
    row_tbl.truncate_rows(1);
    assert_eq!(row_tbl.len(), 1);

    let (_, med_dp) = dp_from_models([("r_med", mk_discard_model(300, Some(150)))]);
    let mut col_tbl = RoutesQuestion::new().execute(&med_dp);
    assert!(
        col_tbl.len() == 300
            && col_tbl.row_at(0).is_some()
            && col_tbl.row_at(299).is_some()
            && col_tbl.row_at(300).is_none()
    );
    col_tbl.sort_rows();
    col_tbl.truncate_rows(200);
    assert_eqs! { col_tbl.len() => 200, col_tbl.rows().len() => 200 }
    assert!(col_tbl.to_json().is_ok());

    let _ = DifferentialRoutesQuestion::new()
        .with_prefix(pfx("10.0.0.0/24"))
        .with_protocols(vec![RouteProtocol::Static])
        .execute(&bulk_dp, &med_dp);
    let _ = DifferentialRoutesQuestion::new()
        .with_nodes(svec(&["r_med"]))
        .with_vrfs(svec(&["default"]))
        .execute(&med_dp, &dp0);

    let mut custom_drv = drv(Platform::CiscoIos);
    custom_drv
        .rules
        .per_line_sub
        .push(hier_config_core::PerLineSubRule {
            search: "FOO_TOKEN".into(),
            replace: "BAR_TOKEN".into(),
        });
    custom_drv
        .rules
        .indent_adjust
        .push(hier_config_core::IndentAdjustRule {
            start_expression: "^interface ".into(),
            end_expression: "^!$".into(),
        });
    let custom_tree = hier_config_core::parse_tree(
        custom_drv.clone(),
        "hostname FOO_TOKEN\ninterface Gi0/0\n description hi\n!\n",
    )
    .expect("parse_tree");
    let custom_fast = parse_fast(
        custom_drv,
        &["hostname FOO_TOKEN", "interface Gi0/0", "  description hi"],
        false,
    )
    .expect("parse_fast");
    for tr in [&custom_tree, &custom_fast] {
        assert!(
            tr.dump_simple(false)
                .iter()
                .any(|l| l.contains("BAR_TOKEN"))
        );
    }

    let mix_cols = vec![
        col("flag", AnswerColumnType::Boolean),
        col("score", AnswerColumnType::String),
        col("tags", AnswerColumnType::List),
        col("meta", AnswerColumnType::Object),
    ];
    let mix_rows: Vec<AnswerRow> = (0..300i64)
        .map(|i| {
            let obj = BTreeMap::from([("k".into(), AnswerValue::Int(i))]);
            let val = match i % 5 {
                0 => AnswerValue::Null,
                1 => AnswerValue::Bool(i % 2 == 0),
                2 => AnswerValue::UInt(i.cast_unsigned()),
                3 => AnswerValue::List(vec![AnswerValue::String(format!("t{i}"))]),
                _ => AnswerValue::Map(obj.clone()),
            };
            AnswerRow::new()
                .with_value("flag", i % 2 == 0)
                .with_value("score", val)
                .with_value("tags", AnswerValue::List(vec![AnswerValue::Int(i)]))
                .with_value("meta", AnswerValue::Map(obj))
        })
        .collect();
    let mut mix_tbl = AnswerTable::new("mix_col", mix_cols).with_rows(mix_rows);
    mix_tbl.sort_rows();
    assert!(mix_tbl.len() == 300 && mix_tbl.row_at(0).is_some() && mix_tbl.to_json().is_ok());

    let enc_cols = vec![
        col("key", AnswerColumnType::Integer),
        col("const_col", AnswerColumnType::String),
        col("rle_col", AnswerColumnType::String),
    ];
    let enc_rows: Vec<AnswerRow> = (0..400i64)
        .map(|i| {
            AnswerRow::new()
                .with_value("key", 400 - i)
                .with_value("const_col", "same")
                .with_value(
                    "rle_col",
                    if i < 200 { "first_half" } else { "second_half" },
                )
        })
        .collect();
    let mut enc_tbl = AnswerTable::new("enc_col", enc_cols).with_rows(enc_rows);
    enc_tbl.sort_rows();
    enc_tbl.truncate_rows(250);
    assert_eq!((enc_tbl.len(), enc_tbl.rows().len()), (250, 250));

    let mut fps = hier_config_topology::FleetPolicyStore::new();
    let mut dev_fp = NeutralConfig::new();
    let mut ng = hier_config_ir::NetworkObjectGroup::new("CORP_NETS");
    ng.push_prefix(v4_str("10.0.0.0/24"));
    ng.extra_mut().ipv6_prefixes.push(v6_str("2001:db8::/32"));
    dev_fp
        .security_mut()
        .network_object_groups
        .insert("CORP_NETS", Arc::new(ng));
    let mut sg = hier_config_ir::ServiceObjectGroup::new("WEB_SVC");
    sg.entries.push(hier_config_ir::ServiceObjectEntry {
        protocol: IpProtocol::Tcp,
        src_ports: vec![PortRange::new(1024, 65535).expect("pr")],
        dst_ports: vec![PortRange::single(443)],
        icmp_type: None,
        icmp_code: None,
    });
    dev_fp
        .security_mut()
        .service_object_groups
        .insert("WEB_SVC", Arc::new(sg));
    let mut devs = BTreeMap::from([
        (
            "fw1".into(),
            NeutralDeviceConfig::from_model(dev_fp.clone()),
        ),
        ("fw2".into(), NeutralDeviceConfig::from_model(dev_fp)),
    ]);
    fps.intern_devices_in_place(&mut devs);
    assert_eq!(devs.len(), 2);
}

#[test]
fn test_policy_path_resiliency_symmetry_api_invariants() {
    use hier_config_auditors::{
        ControlPlaneSecurityKind, FindingSeverity, ResiliencyIssueKind, RouteLeakScenario,
        SiteSymmetryQuestion, extract_config_signature, jaccard_similarity,
    };
    use hier_config_ir::VlanSet;
    use hier_config_questions::{PolicyFlowTuple, PolicyHopAction};

    let tcp_tuple = PolicyFlowTuple {
        src_ip: v4_ip(10, 1, 0, 10),
        dst_ip: v4_ip(172, 16, 10, 50),
        ip_protocol: 6,
        src_port: 50000,
        dst_port: 443,
    };
    let udp_tuple = PolicyFlowTuple {
        ip_protocol: 17,
        ..tcp_tuple
    };
    let icmp_tuple = PolicyFlowTuple {
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        ..tcp_tuple
    };
    let other_tuple = PolicyFlowTuple {
        ip_protocol: 47,
        src_port: 0,
        dst_port: 0,
        ..tcp_tuple
    };
    assert_eqs! {
        tcp_tuple.format_src() => "10.1.0.10:50000",
        tcp_tuple.format_dst() => "172.16.10.50:443",
        udp_tuple.format_src() => "10.1.0.10:50000",
        icmp_tuple.format_src() => "10.1.0.10",
        icmp_tuple.format_dst() => "172.16.10.50",
    }
    assert_non_empty_display([tcp_tuple, udp_tuple, icmp_tuple, other_tuple]);
    assert_display_eq_as_str!([
        PolicyHopAction::Permit,
        PolicyHopAction::SessionPermit,
        PolicyHopAction::Deny,
        PolicyHopAction::Skipped
    ]);
    assert_display_eq_as_str!([
        FindingSeverity::Critical,
        FindingSeverity::High,
        FindingSeverity::Medium,
        FindingSeverity::Low
    ]);
    assert_display_eq_as_str!([
        ResiliencyIssueKind::SinglePointOfFailure,
        ResiliencyIssueKind::MlagOrphanPort,
        ResiliencyIssueKind::UntrackedStaticRoute,
        ResiliencyIssueKind::FhrpStpTrombone,
        ResiliencyIssueKind::AsymmetricStatefulFailover,
        ResiliencyIssueKind::RecoveryTimerViolation,
        ResiliencyIssueKind::PostFailoverCapacityViolation,
    ]);
    assert_display_eq_as_str!([
        ControlPlaneSecurityKind::MissingBgpMaxPrefix,
        ControlPlaneSecurityKind::MissingBgpAuth,
        ControlPlaneSecurityKind::MismatchedBgpAuth,
        ControlPlaneSecurityKind::MissingEbgpImportPolicy,
        ControlPlaneSecurityKind::MissingEbgpExportPolicy,
        ControlPlaneSecurityKind::MissingControlPlanePolicy,
    ]);
    for sc in [
        RouteLeakScenario::DefaultRouteLeak,
        RouteLeakScenario::rfc1918_default(),
        RouteLeakScenario::MoreSpecificHijack {
            prefix: pfx("10.0.0.0/25"),
        },
        RouteLeakScenario::CustomPrefixes {
            prefixes: vec![pfx("203.0.113.0/24")],
        },
    ] {
        assert_ne!(sc.prefixes(), []);
    }

    let empty_map: BTreeMap<String, usize> = BTreeMap::new();
    assert!((jaccard_similarity(&empty_map, &empty_map) - 1.0).abs() < f64::EPSILON);
    let m1 = BTreeMap::from([("a".into(), 2usize), ("b".into(), 1)]);
    let m2 = BTreeMap::from([("a".into(), 1usize), ("c".into(), 1)]);
    let sim = jaccard_similarity(&m1, &m2);
    assert!(sim > 0.0 && sim < 1.0);
    assert_ne!(
        extract_config_signature(&NeutralConfig::new()).fingerprint_hex,
        ""
    );
    let empty_report = SiteSymmetryQuestion::new().execute(&NetworkSnapshot::new());
    assert_eqs! {
        empty_report.total_sites => 0,
        empty_report.canonical_cohort_count() => 0,
        empty_report.to_answer_table().len() => 0,
    }
    assert!(empty_report.site_cohort("none").is_none());

    let mut model = NeutralConfig::new();
    let mut iface = hier_config_ir::NeutralInterface::new("GigabitEthernet0/0");
    iface.protocols_mut().stp = Some(hier_config_ir::StpInterfaceConfig {
        portfast: true,
        bpdu_guard: true,
        root_guard: true,
        loop_guard: true,
        ..hier_config_ir::StpInterfaceConfig::default()
    });
    model.interfaces.insert("GigabitEthernet0/0".into(), iface);
    model
        .routing_mut()
        .ospfv3_processes
        .push(hier_config_ir::Ospfv3Process::new("1"));
    let (snap, dp) = dp_from_models([("edge01", model)]);
    assert!(
        !hier_config_auditors::extract_device_signature(snap.device("edge01").expect("edge01"))
            .features
            .is_empty()
    );
    assert_eq!(
        SiteSymmetryQuestion::new()
            .with_site_delimiter("")
            .execute(&snap)
            .total_sites,
        1
    );
    let empty_pp = hier_config_questions::PolicyPathQuestion::new(
        loc("edge01"),
        tcp_syn_flow(ip4("10.0.0.1"), ip4("10.0.0.2"), 12345, 443),
    )
    .with_max_hops(4)
    .with_bidirectional(false)
    .with_ignore_filters(true)
    .execute(&dp);
    assert!(!empty_pp.to_answer_table().is_empty());

    assert!(
        NeutralDeviceConfig::from_model(NeutralConfig::new())
            .provenance
            .is_none()
    );
    let mut par_snap = NetworkSnapshot::new();
    for idx in 0u8..68 {
        let mut m = NeutralConfig::new();
        let lo_cidr = format!("10.200.0.{}/32", idx + 1);
        add_v4(&mut m, "Loopback0", &lo_cidr);
        add_v4(
            &mut m,
            "GigabitEthernet0/0",
            &format!("10.201.0.{}/24", idx + 1),
        );
        let mut bgp =
            hier_config_ir::BgpProcess::new(65000 + u32::from(idx)).with_network(pfx(&lo_cidr));
        let peers: Vec<(u8, u32)> = if idx > 0 {
            vec![(1, 65000)]
        } else {
            (1u8..68).map(|p| (p + 1, 65000 + u32::from(p))).collect()
        };
        for (oct, ras) in peers {
            bgp = bgp.with_neighbor(bgp_neighbor(&format!("10.201.0.{oct}"), ras));
        }
        m.routing_mut().bgp_processes.push(bgp);
        par_snap = par_snap.with_device(
            format!("par-r{idx}"),
            NeutralDeviceConfig::new(
                m,
                hier_config_ir::ResidualConfig::empty_for_platform(Platform::CiscoIos),
            ),
        );
    }
    assert!(
        Dataplane::from_snapshot_lazy(&par_snap)
            .ribs()
            .contains_key("par-r0")
    );

    let mut vs = VlanSet::new();
    assert!(vs.is_empty());
    for vid in [10u16, 20, 30, 40, 50] {
        assert!(vs.insert(vid));
    }
    assert!(
        !vs.insert(50)
            && !vs.insert(5000)
            && !vs.contains(&5000)
            && vs.contains(&30)
            && vs.len() == 5
    );
    let expected_bt = BTreeSet::from([10, 20, 30, 40, 50]);
    assert_eqs! { vs => expected_bt, expected_bt => vs }
    let vs_json = serde_json::to_string(&vs).expect("vlan set json");
    assert_eq!(
        serde_json::from_str::<VlanSet>(&vs_json).expect("deser"),
        vs
    );
    Hash::hash(&vs, &mut DefaultHasher::new());
    assert!(vs.remove(&30) && !vs.remove(&30) && !vs.remove(&5000));
    let mut small = VlanSet::from([2u16, 1]);
    assert!(small.remove(&1) && !small.remove(&99));
    let _ = format!("{small:?} {:?}", small.iter());
    assert_eq!(
        VlanSet::from(BTreeSet::from([7u16, 8]))
            .into_iter()
            .collect::<Vec<_>>(),
        vec![7, 8]
    );
    vs.clear();
    assert!(vs.is_empty());

    let mut indep_pol = hier_config_ir::RoutePolicy {
        name: "SET_LP".into(),
        statements: vec![hier_config_ir::RoutePolicyStatement::new(
            RoutePolicyAction::Permit,
        )],
    };
    assert!(indep_pol.is_prefix_independent());
    indep_pol.statements[0]
        .match_prefix_lists
        .push("PL1".into());
    assert!(!indep_pol.is_prefix_independent());
}

#[test]
fn test_neutral_v2_merge_diff_builders_and_cohesion_invariants() {
    use hier_config_ir::{
        AclEntry, AclLine, BgpIpv6Neighbor, BgpNeighbor, BgpProcess, DEFAULT_VRF, DeviceRole,
        EigrpProcess, FhrpProtocol, FirstHopRedundancyGroup, InterfaceConfig,
        InterfaceServicesConfig, Ipv6AclLine, IsisProcess, MulticastConfig, NeutralVlan,
        NeutralVrf, OspfProcess, Ospfv3Process, PimMode, RipProcess, StaticRoute,
        StaticRouteNextHop, SwitchportMode, VrfMulticastConfig,
    };

    let push_igps = |cfg: &mut NeutralConfig| {
        cfg.routing_mut()
            .ospfv3_processes
            .push(Ospfv3Process::new("1"));
        cfg.routing_mut()
            .isis_processes
            .push(IsisProcess::new("CORE"));
        cfg.routing_mut()
            .eigrp_processes
            .push(EigrpProcess::new(100));
        cfg.routing_mut().rip_processes.push(RipProcess::new());
    };

    let mut base_eth = InterfaceConfig::new("Ethernet1")
        .with_description("base")
        .with_enabled(false)
        .with_mtu(1500)
        .with_bandwidth_kbps(10_000_000)
        .with_bundle_id("Port-Channel1")
        .with_vrf("CORP")
        .with_ipv4_address(v4_str("10.1.0.1/31"))
        .with_ipv6_address(v6_str("2001:db8::1/64"))
        .with_switchport_mode(SwitchportMode::Trunk)
        .with_access_vlan(10)
        .with_native_vlan(1)
        .with_ingress_ipv4_acl("IN_V4")
        .with_egress_ipv4_acl("OUT_V4");
    let fhrp = |priority, preempt, mac: Option<&str>, auth: Option<&str>| FirstHopRedundancyGroup {
        protocol: FhrpProtocol::ActiveGateway,
        group_id: 0,
        virtual_ip: v4_ip(192, 0, 2, 254),
        priority,
        preempt,
        virtual_mac: mac.map(Into::into),
        auth: auth.map(SecretValue::new),
    };
    base_eth.protocols_mut().fhrp_groups.push(fhrp(
        100,
        false,
        Some("00:00:5e:00:53:01"),
        Some("secret-key"),
    ));
    base_eth.services_mut().speed = Some("10000".into());
    base_eth.services_mut().loop_protect = true;

    let mut base = NeutralConfig::new()
        .with_hostname("leaf-base")
        .with_device_role(DeviceRole::L2Switch)
        .with_ip_forwarding(true)
        .with_vrf(
            NeutralVrf::new("CORP")
                .with_description("Corp")
                .with_route_distinguisher("65001:10")
                .with_import_route_target("65001:10")
                .with_export_route_target("65001:10")
                .with_max_ecmp_paths(8),
        )
        .with_interface(base_eth)
        .with_bgp_process(
            BgpProcess::new(65001)
                .with_vrf("CORP")
                .with_router_id(ip4("10.0.0.1"))
                .with_neighbor(BgpNeighbor::new(v4_ip(10, 1, 0, 0)))
                .with_network(pfx("10.10.0.0/24"))
                .with_maximum_paths(4),
        )
        .with_ospf_process(OspfProcess::new("1"))
        .with_static_route(StaticRoute::new(
            pfx("192.0.2.0/24"),
            StaticRouteNextHop::Ip {
                address: v4_ip(10, 1, 0, 0),
            },
        ))
        .with_vlan(NeutralVlan {
            id: 100,
            name: Some("OLD".into()),
            active: Some(false),
            extensions: None,
        });
    push_igps(&mut base);
    let mut base_mc = MulticastConfig::default();
    base_mc.vrfs.insert(
        DEFAULT_VRF.into(),
        VrfMulticastConfig {
            enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    base_mc.interface_mut("Ethernet1").pim_mode = Some(PimMode::Sparse);
    base.routing_mut().multicast = Some(Box::new(base_mc));

    let mut ov_eth = InterfaceConfig::new("Ethernet1").with_description("overlay");
    ov_eth
        .protocols_mut()
        .fhrp_groups
        .push(fhrp(120, true, None, None));
    ov_eth.services = Some(
        Box::new(InterfaceServicesConfig {
            voice_vlan: Some(200),
            poe_enabled: Some(true),
            ip_redirects: Some(false),
            ipv6_redirects: Some(false),
            sflow_enabled: Some(true),
            cdp_enabled: Some(true),
            udld_mode: Some("aggressive".into()),
            service_policy_in: Some("QOS_IN".into()),
            service_policy_out: Some("QOS_OUT".into()),
            qos_trust: Some("dscp".into()),
            loop_protect_vlans: Some("10-20".into()),
            switchport_description: Some("sw".into()),
            lacp_fallback_mode: Some("individual".into()),
            lacp_fallback_timeout: Some(90),
            ..InterfaceServicesConfig::default()
        })
        .into(),
    );

    let mut overlay = NeutralConfig::new()
        .with_interface(ov_eth)
        .with_bgp_process(
            BgpProcess::new(65001)
                .with_vrf("CORP")
                .with_neighbor(BgpNeighbor::new(v4_ip(10, 1, 0, 2))),
        )
        .with_ospf_process(OspfProcess::new("1"))
        .with_vlan(NeutralVlan {
            id: 100,
            name: Some("NEW".into()),
            active: None,
            extensions: None,
        });
    push_igps(&mut overlay);
    let mut ov_mc = MulticastConfig::default();
    ov_mc.vrfs.insert(
        DEFAULT_VRF.into(),
        VrfMulticastConfig {
            ssm_enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    ov_mc.interface_mut("Ethernet1").igmp_enabled = true;
    ov_mc.interface_mut("Ethernet1").pim_local_interface = Some("Loopback0".into());
    overlay.routing_mut().multicast = Some(Box::new(ov_mc));

    let merged = base.merge(&overlay);
    assert!(!merged.interfaces["Ethernet1"].is_enabled());
    let r = &merged.routing;
    assert_eq!(
        [
            r.bgp_processes.len(),
            r.ospf_processes.len(),
            r.ospfv3_processes.len(),
            r.isis_processes.len(),
            r.eigrp_processes.len(),
            r.rip_processes.len(),
        ],
        [1; 6]
    );
    assert!(!base.semantic_diff(&merged).is_empty() && base.semantic_diff(&base).is_empty());

    let mut v4_e: AclEntry<Ipv4Prefix> = AclLine::new(AclAction::Permit);
    v4_e.protocol = IpProtocol::Tcp;
    let mut v6_e: AclEntry<Ipv6Prefix> = Ipv6AclLine::new(AclAction::Permit);
    v6_e.protocol = IpProtocol::Tcp;
    assert_eq!(v4_e.action, v6_e.action);

    let mut v6_peer = BgpNeighbor::new(ip("2001:db8::1"));
    (v6_peer.route_reflector_client, v6_peer.send_community) = (true, true);
    assert!(
        BgpIpv6Neighbor::from_bgp_neighbor(&v6_peer)
            .expect("ipv6 peer")
            .route_reflector_client
    );

    let mut r1 = named_config("r1");
    add_v4(&mut r1, "Ethernet1", "10.0.12.1/30");
    let mut r2 = named_config("r2");
    add_v4(&mut r2, "Ethernet1", "10.0.12.2/30");
    let snap1 = snap_from_models([("r1", r1.clone()), ("r2", r2)]);
    let mut r1_mod = r1;
    add_v4(&mut r1_mod, "Loopback0", "10.255.0.1/32");
    let snap2 = snap1.with_device("r1", NeutralDeviceConfig::from_model(r1_mod));
    assert!(
        Dataplane::from_snapshot_with_seed(&snap2, 42)
            .report()
            .converged
    );

    let mut pol_cfg = named_config("pol1");
    let mut stmt = hier_config_ir::RoutePolicyStatement::new(RoutePolicyAction::Permit);
    (stmt.set_local_preference, stmt.set_metric) = (Some(250), Some(50));
    stmt.add_communities.push("65001:100".into());
    pol_cfg.policy_mut().route_policies.insert(
        "P1",
        hier_config_ir::RoutePolicy {
            name: "P1".into(),
            statements: vec![stmt],
        },
    );
    assert!(
        hier_config_minesweeper::search_route_policy(
            &pol_cfg,
            "P1",
            &BgpRouteConstraints::default(),
            RoutePolicyAction::Permit,
            None
        )
        .is_some()
    );

    let eos_dev = hier_config_codecs::device_from_text(
        Platform::AristaEos,
        "hostname eos1\ninterface Ethernet1\n no switchport\n ip address 10.0.1.1/24\n",
        LoweringOptions::default(),
    )
    .expect("eos");
    let tr = hier_config_codecs::translate_device(
        &eos_dev,
        &hier_config_codecs::MigrationSpec::new(Platform::JuniperJunos),
        RenderMode::AuditDropResidual,
    )
    .expect("translate");
    assert_ne!(tr.rendered.lines(tr.rendered.root, false).len(), 0);

    let xml = r#"<config><devices><entry name="localhost.localdomain"><device-group><entry name="DG1"><pre-rulebase><security><rules><entry name="AllowWeb"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination><service><member>any</member></service><action>allow</action></entry></rules></security></pre-rulebase></entry></device-group></entry></devices></config>"#;
    assert!(
        !hier_config_codecs::firewall_manager::parse_panorama_export_xml(xml)
            .expect("pan")
            .device_groups
            .is_empty()
    );
}
