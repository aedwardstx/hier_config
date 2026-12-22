use super::*;

pub(super) fn run_bgp_ir_and_nat_acl_deep_invariants_check(scenario_name: &str) {
    use hier_config_control_plane::control_plane::converge_bgp_with_seed;
    use hier_config_dataplane::nat_pbr::{
        apply_concrete_nat, eval_concrete_pbr, partition_symbolic_nat, partition_symbolic_pbr,
        symbolic_preimage_ipv4, symbolic_preimage_ipv6, symbolic_rewrite_ipv4,
        symbolic_rewrite_ipv6,
    };
    use hier_config_ir::firewall::{FilterInterfaceMatch, InterfaceFilterContext};
    use hier_config_ir::routing::{BgpConditionalAdvertisement, BgpConditionalInjection};
    use hier_config_ir::{NatDirection, NatKind, NatPool, NatRule, PbrEntry, PbrPolicy};
    use hier_config_symbolic::bdd::BddId;
    use hier_config_symbolic::header_space::HeaderSpace;
    use hier_config_symbolic::{
        acl::compile_acl_to_bdds_for_interface, acl::compile_ipv6_acl_to_bdds_for_interface,
        acl::test_filter_on_interface, acl::test_ipv6_filter_on_interface,
    };

    type BgpRouterSpec<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        u32,
        &'a str,
        &'a [&'a str],
    );
    type NatCase<'a> = (
        &'a str,
        Option<&'a str>,
        NatDirection,
        &'a str,
        &'a str,
        Option<(u16, u16, u16, bool)>,
        &'a str,
    );

    let ios_bgp = |name: &str,
                   extra: &str,
                   ifaces: &str,
                   null_nets: &str,
                   asn: u32,
                   rid: &str,
                   nbrs: &[&str]| {
        use std::fmt::Write as _;
        let mut s = format!("hostname {name}\n{extra}");
        for tok in ifaces.split_whitespace() {
            let (ifn, cidr) = tok.split_once('=').expect("ifn=cidr");
            let (addr, mask) = match cidr.split_once('/').expect("cidr") {
                (a, "32") => (a, "255.255.255.255"),
                (a, "30") => (a, "255.255.255.252"),
                (a, "24") => (a, "255.255.255.0"),
                _ => panic!("unsupported prefix len in {cidr}"),
            };
            let _ = write!(
                s,
                "interface {ifn}\n ip address {addr} {mask}\n no shutdown\n"
            );
        }
        for net in null_nets.split_whitespace() {
            let _ = writeln!(s, "ip route {net} 255.255.255.0 Null0");
        }
        let _ = write!(s, "router bgp {asn}\n bgp router-id {rid}\n");
        for net in null_nets.split_whitespace() {
            let _ = writeln!(s, " network {net} mask 255.255.255.0");
        }
        for &n in nbrs {
            let _ = writeln!(s, " neighbor {n}");
        }
        parse_ios(&s)
    };

    // 1a. export_active_rib_routes + conditional_injections + auto_summary + NextVrf
    let dl_lines = " permit 198.51.100.0 0.0.0.255\n permit 10.10.1.0 0.0.0.255\n permit 172.16.0.0 0.0.255.255\n permit 10.0.0.0 0.255.255.255\n permit 192.168.55.0 0.0.0.255\n";
    let mut r_junos = parse_ios(&format!(
        "hostname r-junos\nvrf definition BLUE\n address-family ipv4\n exit-address-family\n\
         ip prefix-list PL-ACTIVE-OUT seq 10 permit 198.51.100.0/24\nip prefix-list PL-ACTIVE-OUT seq 20 permit 10.10.1.0/24\n\
         ip prefix-list PL-ACTIVE-OUT seq 30 permit 172.16.0.0/16 le 24\nip prefix-list PL-ACTIVE-OUT seq 40 permit 10.0.0.0/8\n\
         ip prefix-list PL-ACTIVE-OUT seq 50 permit 192.168.55.0/24\nip prefix-list PL-AGG-EXIST seq 10 permit 172.16.0.0/16\n\
         ip prefix-list PL-INJ-COPY seq 10 permit 172.16.1.0/24\nip prefix-list PL-INJ-NOCOPY seq 10 permit 172.16.2.0/24\n\
         ip prefix-list PL-INJ-NONSPEC seq 10 permit 192.168.99.0/24\nip access-list standard DL-OUT\n{dl_lines}\
         ip as-path access-list 10 permit .*\nroute-map RM-ACTIVE-OUT permit 10\n match ip address prefix-list PL-ACTIVE-OUT\n set metric 33\n\
         route-map RM-AGG-EXIST permit 10\n match ip address prefix-list PL-AGG-EXIST\n\
         route-map RM-INJ-COPY permit 10\n match ip address prefix-list PL-INJ-COPY\n set community 65100:42 additive\n\
         route-map RM-INJ-NOCOPY permit 10\n match ip address prefix-list PL-INJ-NOCOPY\n\
         route-map RM-INJ-NONSPEC permit 10\n match ip address prefix-list PL-INJ-NONSPEC\n\
         interface GigabitEthernet0/0\n ip address 10.10.12.1 255.255.255.252\n no shutdown\n\
         interface GigabitEthernet0/1\n ip address 10.10.1.1 255.255.255.0\n no shutdown\n\
         interface GigabitEthernet0/2\n vrf forwarding BLUE\n ip address 10.99.0.1 255.255.255.0\n no shutdown\n\
         interface Loopback0\n ip address 10.10.0.1 255.255.255.255\n no shutdown\n\
         ip route 198.51.100.0 255.255.255.0 10.10.1.2 10 tag 77\nip route 203.0.113.0 255.255.255.0 10.10.1.2\n\
         ip route 172.16.0.0 255.255.0.0 Null0\nip route 10.88.1.0 255.255.255.0 Null0\nip route 192.168.55.0 255.255.255.128 Null0\n\
         router bgp 65100\n bgp router-id 10.10.0.1\n network 172.16.0.0 mask 255.255.0.0\n network 10.0.0.0 mask 255.0.0.0\n \
         network 192.168.55.0 mask 255.255.255.0\n neighbor 10.10.12.2 remote-as 65200\n \
         neighbor 10.10.12.2 route-map RM-ACTIVE-OUT out\n neighbor 10.10.12.2 distribute-list DL-OUT out\n \
         neighbor 10.10.12.2 filter-list 10 out\n neighbor 10.10.12.2 send-community\n"
    ));
    let bgp = default_bgp_mut(&mut r_junos);
    bgp.export_active_rib_routes = true;
    bgp.auto_summary = true;
    bgp.conditional_injections = [
        ("RM-INJ-COPY", "RM-AGG-EXIST", true),
        ("RM-INJ-NOCOPY", "RM-AGG-EXIST", false),
        ("RM-INJ-NONSPEC", "RM-AGG-EXIST", false),
        ("RM-INJ-COPY", "MISSING-EXIST-MAP", true),
    ]
    .into_iter()
    .map(
        |(inject_map, exist_map, copy_attributes)| BgpConditionalInjection {
            inject_map: inject_map.into(),
            exist_map: exist_map.into(),
            copy_attributes,
        },
    )
    .collect();
    let mut sr_vrf = static_route_next_vrf("default", "10.99.0.0/24", "BLUE");
    sr_vrf.admin_distance = Some(5);
    sr_vrf.tag = Some(99);
    r_junos.neutral.routing_mut().static_routes.push(sr_vrf);

    // 1b-1d. Build remaining BGP routers from a single table
    let mut cond_extra = String::new();
    for (name, net) in [
        ("COND-TRIGGER", "10.50.0.0/24"),
        ("COND-ABSENT", "10.50.99.0/24"),
        ("ADV-1", "10.50.1.0/24"),
        ("ADV-2", "10.50.2.0/24"),
        ("ADV-3", "10.50.3.0/24"),
        ("ADV-4", "10.50.4.0/24"),
    ] {
        use std::fmt::Write as _;
        let _ = write!(
            cond_extra,
            "ip prefix-list PL-{name} seq 10 permit {net}\nroute-map RM-{name} permit 10\n match ip address prefix-list PL-{name}\n"
        );
    }
    let peer_extra = format!(
        "ip access-list standard DL-IN\n{dl_lines}ip as-path access-list 20 permit .*\nroute-map RM-IN permit 10\n set local-preference 150\n"
    );
    let res_extra = "ip prefix-list PL-ALLOW-NH seq 10 permit 10.77.1.0/24\nroute-map RM-ALLOW-NH permit 10\n match ip address prefix-list PL-ALLOW-NH\n";
    let bdr2_extra = "route-map RM-HIGH-LP permit 10\n set local-preference 200\n";

    #[rustfmt::skip]
    let specs: &[BgpRouterSpec<'_>] = &[
        ("r-peer", &peer_extra, "GigabitEthernet0/0=10.10.12.2/30 Loopback0=10.20.0.2/32", "", 65200, "10.20.0.2",
            &["10.10.12.1 remote-as 65100", "10.10.12.1 route-map RM-IN in", "10.10.12.1 distribute-list DL-IN in", "10.10.12.1 filter-list 20 in"]),
        ("r-cond", &cond_extra, "GigabitEthernet0/0=10.50.12.1/30 Loopback0=10.50.255.1/32", "10.50.0.0 10.50.1.0 10.50.2.0 10.50.3.0 10.50.4.0", 65150, "10.50.255.1",
            &["10.50.12.2 remote-as 65250"]),
        ("r-cond-peer", "", "GigabitEthernet0/0=10.50.12.2/30 Loopback0=10.50.255.2/32", "", 65250, "10.50.255.2",
            &["10.50.12.1 remote-as 65150"]),
        ("r-ext", "", "GigabitEthernet0/0=10.60.1.1/30 GigabitEthernet0/1=10.60.2.1/30 Loopback0=192.0.2.1/32", "192.0.2.0", 65400, "192.0.2.1",
            &["10.60.1.2 remote-as 65300", "10.60.2.2 remote-as 65300"]),
        ("r-bdr1", "", "GigabitEthernet0/0=10.60.1.2/30 GigabitEthernet0/1=10.60.12.1/30 GigabitEthernet0/2=10.60.13.1/30 Loopback0=10.60.255.1/32", "", 65300, "10.60.255.1",
            &["10.60.1.1 remote-as 65400", "10.60.12.2 remote-as 65300", "10.60.13.2 remote-as 65300", "10.60.13.2 next-hop-self"]),
        ("r-bdr2", bdr2_extra, "GigabitEthernet0/0=10.60.2.2/30 GigabitEthernet0/1=10.60.12.2/30 Loopback0=10.60.255.2/32", "", 65300, "10.60.255.2",
            &["10.60.2.1 remote-as 65400", "10.60.2.1 route-map RM-HIGH-LP in", "10.60.12.1 remote-as 65300", "10.60.12.1 next-hop-self"]),
        ("r-core", "", "GigabitEthernet0/0=10.60.13.2/30 Loopback0=10.60.255.3/32", "", 65300, "10.60.255.3",
            &["10.60.13.1 remote-as 65300"]),
        ("r-res", res_extra, "GigabitEthernet0/0=10.77.1.1/24 GigabitEthernet0/1=10.77.2.1/24 Loopback0=10.77.255.1/32", "", 65700, "10.77.255.1",
            &["10.77.1.2 remote-as 65701", "10.77.2.2 remote-as 65702"]),
        ("r-res-p1", "", "GigabitEthernet0/0=10.77.1.2/24", "10.77.10.0", 65701, "10.77.1.2", &["10.77.1.1 remote-as 65700"]),
        ("r-res-p2", "", "GigabitEthernet0/0=10.77.2.2/24", "10.77.20.0", 65702, "10.77.2.2", &["10.77.2.1 remote-as 65700"]),
    ];
    let mut devs: BTreeMap<String, NeutralDeviceConfig> = specs
        .iter()
        .map(|&(name, extra, ifaces, nets, asn, rid, nbrs)| {
            (
                name.to_string(),
                ios_bgp(name, extra, ifaces, nets, asn, rid, nbrs),
            )
        })
        .collect();
    if let Some(nbr) = default_bgp_mut(devs.get_mut("r-cond").expect("r-cond"))
        .neighbors
        .get_mut(&v4_ip(10, 50, 12, 2))
    {
        nbr.conditional_advertisements = [
            ("RM-ADV-1", "RM-COND-TRIGGER", true),
            ("RM-ADV-2", "RM-COND-TRIGGER", false),
            ("RM-ADV-3", "RM-COND-ABSENT", false),
            ("RM-ADV-4", "RM-COND-ABSENT", true),
            ("MISSING-ADV-MAP", "RM-COND-TRIGGER", true),
        ]
        .into_iter()
        .map(|(a, c, e)| BgpConditionalAdvertisement {
            advertise_map: a.into(),
            condition_map: c.into(),
            advertise_when_exists: e,
        })
        .collect();
    }
    if let Some(nbr) = default_bgp_mut(devs.get_mut("r-bdr1").expect("r-bdr1"))
        .neighbors
        .get_mut(&ip("10.60.13.2"))
    {
        nbr.advertise_external = true;
    }
    default_bgp_mut(devs.get_mut("r-res").expect("r-res")).resolution_import_policy =
        Some("RM-ALLOW-NH".into());
    let r_res_p1 = devs["r-res-p1"].clone();

    let mut snap = NetworkSnapshot::new().with_device("r-junos", r_junos);
    snap.insert_devices(devs);

    let topo = snap.synthesize();
    let seed_a = converge_bgp_with_seed(&snap, &topo, 64, 42);
    let seed_b = converge_bgp_with_seed(&snap, &topo, 64, 1337);
    assert!(
        seed_a.report.converged,
        "scenario '{scenario_name}': seeded BGP did not converge"
    );
    assert_eq!(
        (&seed_a.bgp_ribs, &seed_a.bgp_multipath_ribs),
        (&seed_b.bgp_ribs, &seed_b.bgp_multipath_ribs)
    );

    let bgp_rib = |dev: &str| &seed_a.bgp_ribs[&(dev.to_string(), "default".to_string())];
    assert_eq!(
        bgp_rib("r-peer")[&pfx("198.51.100.0/24")].origin,
        BgpOrigin::Incomplete
    );
    assert_eq!(
        bgp_rib("r-peer")[&pfx("10.10.1.0/24")].origin,
        BgpOrigin::Igp
    );
    for (dev, net, present) in [
        ("r-peer", "203.0.113.0/24", false),
        ("r-junos", "172.16.1.0/24", true),
        ("r-junos", "172.16.2.0/24", true),
        ("r-junos", "192.168.99.0/24", false),
        ("r-junos", "10.0.0.0/8", true),
        ("r-junos", "192.168.55.0/24", true),
        ("r-cond-peer", "10.50.1.0/24", true),
        ("r-cond-peer", "10.50.2.0/24", false),
        ("r-cond-peer", "10.50.3.0/24", true),
        ("r-cond-peer", "10.50.4.0/24", false),
        ("r-core", "192.0.2.0/24", true),
        ("r-res", "10.77.10.0/24", true),
        ("r-res", "10.77.20.0/24", false),
    ] {
        assert_eq!(bgp_rib(dev).contains_key(&pfx(net)), present, "{dev} {net}");
    }

    let mut r_res_missing = ios_bgp(
        "r-res-miss",
        "",
        "GigabitEthernet0/0=10.77.1.1/24",
        "",
        65700,
        "10.77.255.9",
        &["10.77.1.2 remote-as 65701"],
    );
    default_bgp_mut(&mut r_res_missing).resolution_import_policy =
        Some("NONEXISTENT-RES-POL".into());
    let snap_miss = NetworkSnapshot::new()
        .with_device("r-res-miss", r_res_missing)
        .with_device("r-res-p1", r_res_p1);
    let res_miss = converge_bgp_with_seed(&snap_miss, &snap_miss.synthesize(), 16, 7);
    assert!(
        !res_miss
            .bgp_ribs
            .get(&("r-res-miss".into(), "default".into()))
            .is_some_and(|m| m.contains_key(&pfx("10.77.10.0/24")))
    );

    let dp_wave2 = Dataplane::from_snapshot(&snap);
    let tr_vrf = TracerouteEngine::new(&dp_wave2).trace(
        &loc("r-junos"),
        flow(v4_ip(10, 10, 0, 1), v4_ip(10, 99, 0, 1)),
    );
    assert_trace_has!(
        tr_vrf,
        FlowDisposition::Accepted,
        "scenario '{scenario_name}': expected NextVrf static route to reach 10.99.0.1 in BLUE"
    );

    // 2. nat_pbr.rs deep invariants
    let mut nat_ndc = parse_ios(
        "hostname nat-r1\nobject-group network OG-INSIDE\n 10.1.0.0 255.255.255.0\n\
         ip access-list extended ACL-SNAT-V4\n permit ip object-group OG-INSIDE any\n\
         ipv6 access-list ACL-NAT66\n permit ipv6 2001:db8:1::/64 any\n\
         ip access-list extended ACL-PBR\n permit tcp 10.5.0.0 0.0.0.255 any eq 80\n\
         route-map RM-PBR permit 10\n match ip address ACL-PBR\n set ip next-hop 10.9.9.2\n\
         interface GigabitEthernet0/0\n ip address 198.51.100.1 255.255.255.0\n ipv6 address 2001:db8:ffff::1/64\n ip policy route-map RM-PBR\n no shutdown\n\
         interface GigabitEthernet0/1\n ipv6 address 2001:db8:eeee::1/64\n no shutdown\n\
         interface GigabitEthernet0/2\n ip address 10.9.9.1 255.255.255.0\n no shutdown\n",
    );
    let nat_cfg = &mut nat_ndc.neutral;
    nat_cfg.security_mut().nat_pools.insert(
        "POOL-V4".into(),
        NatPool {
            name: "POOL-V4".into(),
            start_ip: ip4("203.0.113.10"),
            end_ip: ip4("203.0.113.20"),
            prefix_len: 24,
        },
    );
    let (src, dst, st, dyn_p) = (
        NatDirection::Source,
        NatDirection::Destination,
        NatKind::Static,
        NatKind::DynamicPool,
    );
    let (g0, g1) = ("GigabitEthernet0/0", "GigabitEthernet0/1");
    let nr = |n, d, m, t| nat_rule(n, d, st, Some(m), Some(t));
    let nat_iface = |name, ifn: &str, m| NatRule {
        interface: Some(ifn.into()),
        overload: true,
        ..nat_rule(name, src, dyn_p, Some(m), None)
    };
    let nat_port = |n, d, m, t, mp, tp, ifn: Option<&str>| NatRule {
        ip_protocol: Some(6),
        match_port: Some(mp),
        translated_port: Some(tp),
        interface: ifn.map(str::to_string),
        ..nr(n, d, m, t)
    };
    let mut rules = vec![
        NatRule {
            vrf: Some("OTHER".into()),
            ..nr("other-vrf", src, "10.1.0.0/24", "198.51.100.0/24")
        },
        nat_rule("empty-match", src, st, None, Some("198.51.100.0/24")),
        nat_port(
            "snat-v4-port",
            src,
            "10.2.0.0/24",
            "198.51.100.0/24",
            12345,
            54321,
            Some(g0),
        ),
        NatRule {
            match_acl: Some("ACL-SNAT-V4".into()),
            pool_name: Some("POOL-V4".into()),
            overload: true,
            ..nat_rule("snat-v4-pool", src, dyn_p, None, None)
        },
        nat_iface("snat-v4-iface", g0, "10.4.0.0/24"),
        nat_port(
            "dnat-v4-port",
            dst,
            "198.51.100.50/32",
            "10.1.0.50/32",
            443,
            8443,
            None,
        ),
        NatRule {
            match_acl: Some("ACL-NAT66".into()),
            ..nr("nat66-prefix", src, "2001:db8:1::/64", "2001:db8:2::/64")
        },
        nat_iface("nat66-iface", g1, "2001:db8:6::/64"),
        NatRule {
            match_acl: Some("NO-SUCH-ACL".into()),
            ..nat_rule("missing-acl", src, st, None, Some("198.51.100.99/32"))
        },
    ];
    rules.extend(
        [
            ("snat-v4-zero", src, "10.3.0.0/24", "0.0.0.0/0"),
            ("nat66-host", src, "2001:db8:3::1/128", "2001:db8:4::9/128"),
            ("nat66-zero", src, "2001:db8:5::/64", "::/0"),
            ("nat64-prefix", dst, "64:ff9b::/96", "198.51.100.0/24"),
            ("nat64-host", dst, "2001:db8:64::1/128", "203.0.113.64/32"),
            ("nat46-prefix", dst, "10.46.0.0/16", "64:ff9b::/96"),
            ("nat46-zero", dst, "10.47.0.0/24", "::/0"),
            ("nat46-host", dst, "10.48.0.1/32", "2001:db8:46::1/128"),
        ]
        .into_iter()
        .map(|(n, d, m, t)| nr(n, d, m, t)),
    );
    nat_cfg.security_mut().nat_rules = rules;

    #[rustfmt::skip]
    let nat_cases: &[NatCase<'_>] = &[
        ("snat-v4-port", Some("GigabitEthernet0/0"), src, "10.2.0.7", "8.8.8.8", Some((12345, 0, 54321, true)), "198.51.100.7"),
        ("snat-v4-pool", Some("GigabitEthernet0/0"), src, "10.1.0.5", "8.8.8.8", None, "203.0.113.10"),
        ("snat-v4-zero", None, src, "10.3.0.9", "8.8.8.8", None, "10.3.0.9"),
        ("snat-v4-iface", Some("GigabitEthernet0/0"), src, "10.4.0.9", "8.8.8.8", None, "198.51.100.1"),
        ("dnat-v4-port", None, dst, "192.0.2.10", "198.51.100.50", Some((0, 443, 8443, false)), "10.1.0.50"),
        ("nat66-prefix", None, src, "2001:db8:1::beef", "2001:db8:99::1", None, "2001:db8:2::beef"),
        ("nat66-host", None, src, "2001:db8:3::1", "2001:db8:99::1", None, "2001:db8:4::9"),
        ("nat66-zero", None, src, "2001:db8:5::42", "2001:db8:99::1", None, "2001:db8:5::42"),
        ("nat66-iface", Some("GigabitEthernet0/1"), src, "2001:db8:6::77", "2001:db8:99::1", None, "2001:db8:eeee::1"),
        ("nat64-prefix", None, dst, "2001:db8:1::1", "64:ff9b::c000:0205", None, "198.51.100.5"),
        ("nat64-host", None, dst, "2001:db8:1::1", "2001:db8:64::1", None, "203.0.113.64"),
        ("nat46-prefix", None, dst, "10.0.0.1", "10.46.1.2", None, "64:ff9b::a2e:102"),
        ("nat46-zero", None, dst, "10.0.0.1", "10.47.0.5", None, "::a2f:5"),
        ("nat46-host", None, dst, "10.0.0.1", "10.48.0.1", None, "2001:db8:46::1"),
    ];
    for &(label, iface, dir, s_ip, d_ip, tcp_ports, expected_ip) in nat_cases {
        let mut f = flow(ip(s_ip), ip(d_ip));
        if let Some((sp, dp, _, _)) = tcp_ports {
            (f.ip_protocol, f.src_port, f.dst_port) = (6, sp, dp);
        }
        let res = apply_concrete_nat(nat_cfg, "default", iface, dir, f).expect(label);
        assert_eq!(res.translated_ip, ip(expected_ip), "{label}");
        if let Some((_, _, exp_port, check_src)) = tcp_ports {
            assert_eq!(
                if check_src {
                    res.flow.src_port
                } else {
                    res.flow.dst_port
                },
                exp_port,
                "{label}"
            );
        }
    }

    let mut arena = BddArena::new();
    let all_v4 = HeaderSpace::encode_ipv4_only(&mut arena).expect("v4 bdd");
    let mut sym_nat = |ifn, dir, bdd| {
        partition_symbolic_nat(&mut arena, nat_cfg, "default", ifn, dir, bdd).expect("sym nat")
    };
    let (empty_parts, empty_rem) = sym_nat(Some("GigabitEthernet0/0"), src, BddId::FALSE);
    assert!(empty_parts.is_empty() && empty_rem.is_false());
    let (snat_parts, snat_rem) = sym_nat(Some("GigabitEthernet0/0"), src, all_v4);
    assert!(snat_parts.len() >= 3 && !snat_rem.is_false());
    let (dnat_parts, _) = sym_nat(None, dst, all_v4);
    assert_eq!(dnat_parts.len(), 1);
    drop(sym_nat);
    for part in &snat_parts {
        let pulled = symbolic_preimage_ipv4(
            &mut arena,
            part.matched,
            part.transformed,
            part.direction,
            part.target_prefix,
            part.rewrite_prefix_len,
        )
        .expect("preimage v4");
        assert_eq!(pulled, part.matched);
    }
    let rw4 = symbolic_rewrite_ipv4(
        &mut arena,
        dnat_parts[0].matched,
        dst,
        v4_str("10.1.0.50/32"),
        32,
    )
    .expect("rw v4");
    assert_eq!(rw4, dnat_parts[0].transformed);

    for (dir, in_ip, target_cidr, len) in [
        (src, "2001:db8:1::", "2001:db8:2::/64", 64),
        (dst, "2001:db8:3::1", "2001:db8:4::9/128", 128),
    ] {
        let hs = hs_v6_str(in_ip, len);
        let bdd = if dir == src {
            HeaderSpace::encode_src_ipv6_prefix(&mut arena, hs)
        } else {
            HeaderSpace::encode_dst_ipv6_prefix(&mut arena, hs)
        }
        .expect("v6 bdd");
        let tgt = v6_str(target_cidr);
        let rw = symbolic_rewrite_ipv6(&mut arena, bdd, dir, tgt, len).expect("v6 rw");
        assert_eq!(
            symbolic_preimage_ipv6(&mut arena, bdd, rw, dir, tgt, len).expect("v6 pre"),
            bdd
        );
    }

    nat_cfg.overlays_mut().pbr_policies.insert(
        "RM-PBR".into(),
        PbrPolicy {
            name: "RM-PBR".into(),
            entries: vec![
                PbrEntry {
                    sequence: Some(10),
                    match_acl: Some("ACL-PBR".into()),
                    set_next_hop: Some(v4_ip(10, 9, 9, 2)),
                    ..PbrEntry::default()
                },
                PbrEntry {
                    sequence: Some(20),
                    match_acl: Some("ACL-SNAT-V4".into()),
                    drop: true,
                    ..PbrEntry::default()
                },
            ],
        },
    );
    if let Some(iface) = nat_cfg.interfaces.get_mut("GigabitEthernet0/0") {
        iface.security_mut().pbr_policy = Some("RM-PBR".into());
    }
    let f_pbr = Flow {
        ip_protocol: 6,
        dst_port: 80,
        ..flow(v4_ip(10, 5, 0, 10), v4_ip(8, 8, 8, 8))
    };
    let nat_snap = NetworkSnapshot::new()
        .with_device("nat-r1", nat_ndc)
        .with_device("nat-pbr-nh", parse_ios("hostname nat-pbr-nh\ninterface GigabitEthernet0/0\n ip address 10.9.9.2 255.255.255.0\n no shutdown\n"));
    let nat_dp = Dataplane::from_snapshot(&nat_snap);
    assert!(eval_concrete_pbr(&nat_dp, "nat-r1", "default", "GigabitEthernet0/0", f_pbr).is_some());
    assert_eq!(
        partition_symbolic_pbr(
            &mut arena,
            &nat_dp,
            "nat-r1",
            "default",
            "GigabitEthernet0/0",
            all_v4
        )
        .expect("sym pbr")
        .0
        .len(),
        2
    );

    // 3. acl.rs deep invariants
    let acl_ndc = parse_ios(
        "hostname acl-r1\nipv6 access-list FILTER-V6-IFACE\n permit tcp 2001:db8:1::/64 any eq 443\n \
         deny ipv6 2001:db8:1::/64 any\n permit ipv6 2001:db8:2::/64 any\n permit ipv6 2001:db8:3::/64 any\n\
         ip access-list extended FILTER-V4-IFACE\n permit tcp 10.1.0.0 0.0.0.255 any eq 443\n \
         deny ip 10.1.0.0 0.0.0.255 any\n permit ip 10.2.0.0 0.0.0.255 any\n",
    );
    let acl6 = &acl_ndc.neutral.ipv6_acls_or_empty()["FILTER-V6-IFACE"];
    let acl4 = &acl_ndc.neutral.ipv4_acls_or_empty()["FILTER-V4-IFACE"];

    let fim = FilterInterfaceMatch::new;
    let mut iface_ctx = InterfaceFilterContext::new()
        .with_interface_group("ge-0/0/0", 10)
        .with_interface_group("ge-0/0/1", 20);
    for (acl_name, line, m) in [
        ("FILTER-V6-IFACE", 0, fim().with_interface("ge-0/0/0")),
        ("FILTER-V6-IFACE", 1, fim().with_interface_group(10)),
        ("FILTER-V6-IFACE", 2, fim().with_interface_group_except(20)),
        ("FILTER-V4-IFACE", 0, fim().with_interface("ge-0/0/*")),
        ("FILTER-V4-IFACE", 1, fim().with_interface_group(10)),
    ] {
        iface_ctx = iface_ctx.with_line_match(acl_name, line, m);
    }

    let f_v6_https = Flow {
        ip_protocol: 6,
        dst_port: 443,
        ..flow(ip("2001:db8:1::10"), ip("2001:db8:99::1"))
    };
    let (d, p) = (AclAction::Deny, AclAction::Permit);
    for (s_ip, d_ip, https, iface, exp_action, exp_line) in [
        ("10.1.0.1", "10.2.0.1", false, "ge-0/0/0", d, None),
        (
            "2001:db8:1::10",
            "2001:db8:99::1",
            true,
            "ge-0/0/0",
            p,
            Some(0),
        ),
        (
            "2001:db8:1::10",
            "2001:db8:99::1",
            true,
            "ge-0/0/1",
            d,
            None,
        ),
        (
            "2001:db8:1::20",
            "2001:db8:99::1",
            false,
            "ge-0/0/0",
            d,
            Some(1),
        ),
        (
            "2001:db8:2::5",
            "2001:db8:99::1",
            false,
            "ge-0/0/0",
            p,
            Some(2),
        ),
        (
            "2001:db8:2::5",
            "2001:db8:99::1",
            false,
            "ge-0/0/1",
            d,
            None,
        ),
        (
            "2001:db8:3::5",
            "2001:db8:99::1",
            false,
            "ge-0/0/1",
            p,
            Some(3),
        ),
    ] {
        let f = if https {
            f_v6_https
        } else {
            flow(ip(s_ip), ip(d_ip))
        };
        let res = test_ipv6_filter_on_interface(acl6, f, iface, &iface_ctx);
        assert_eq!((res.action, res.matched_line), (exp_action, exp_line));
    }

    let c6_g0 = compile_ipv6_acl_to_bdds_for_interface(&mut arena, acl6, "ge-0/0/0", &iface_ctx)
        .expect("compile v6 g0");
    let c6_g1 = compile_ipv6_acl_to_bdds_for_interface(&mut arena, acl6, "ge-0/0/1", &iface_ctx)
        .expect("compile v6 g1");
    assert!(c6_g0.permit_bdd != BddId::FALSE && c6_g1.permit_bdd != BddId::FALSE);
    assert_ne!(c6_g0.permit_bdd, c6_g1.permit_bdd);
    assert_eq!(c6_g0.line_bdds.len(), 4);
    assert!(c6_g1.line_bdds[0].is_false() && c6_g1.line_bdds[2].is_false());

    let f_v4_https = Flow {
        ip_protocol: 6,
        dst_port: 443,
        ..flow(v4_ip(10, 1, 0, 10), v4_ip(10, 99, 0, 1))
    };
    assert_eqs! {
        test_filter_on_interface(acl4, f_v4_https, "ge-0/0/0", &iface_ctx).action => p,
        test_filter_on_interface(acl4, f_v6_https, "ge-0/0/0", &iface_ctx).action => d,
    }
    for ifn in ["ge-0/0/0", "ge-0/0/1"] {
        assert_ne!(
            compile_acl_to_bdds_for_interface(&mut arena, acl4, ifn, &iface_ctx)
                .expect(ifn)
                .permit_bdd,
            BddId::FALSE
        );
    }
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(super) fn run_openconfig_codec_suite_check(scenario_name: &str) {
    // 1. Empty NeutralConfig emits `{}` and parses back cleanly via parse_openconfig_json_into.
    let empty_json = emit_openconfig_json(&NeutralConfig::new()).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: emit empty failed: {err}")
    });
    assert_eq!(empty_json.trim(), "{}");
    let mut into_model = NeutralConfig::new();
    parse_openconfig_json_into("empty-host", &empty_json, &mut into_model).unwrap_or_else(|err| {
        panic!(
            "scenario '{scenario_name}' [openconfig_codec_suite]: parse_into empty failed: {err}"
        )
    });

    // 2. Comprehensive unprefixed vs prefixed equivalence & full-feature emit/reparse round-trip
    //    covering all 6 OpenConfig models + extended variants (L3VRF RD/RT, remove-private-as,
    //    IPv6 BGP AFIs, all ACL protocols/TCP flags/ICMP, routing-policy ext/as-path/community
    //    ADD/REMOVE/REPLACE, OSPF non-default area & passive, static DROP/interface-ref).
    let rich_unprefixed = r#"{
        "system": {"config":{"hostname":"oc-rich-1"},"dns":{"servers":{"server":[{"address":"1.1.1.1"},{"address":"8.8.8.8"}]}},"ntp":{"servers":{"server":[{"address":"192.0.2.123"}]}}},
        "vlans": {"vlan":[{"vlan-id":10,"config":{"vlan-id":10,"name":"USERS","status":"ACTIVE"}},{"vlan-id":20,"config":{"vlan-id":20,"name":"SERVERS","status":"ACTIVE"}},{"vlan-id":99,"config":{"vlan-id":99,"name":"OLD","status":"SUSPENDED"}}]},
        "interfaces": {"interface":[{"name":"Loopback0","config":{"name":"Loopback0","type":"iana-if-type:softwareLoopback","enabled":true},"subinterfaces":{"subinterface":[{"index":0,"ipv4":{"addresses":{"address":[{"ip":"10.255.0.1","config":{"ip":"10.255.0.1","prefix-length":32}}]}},"ipv6":{"addresses":{"address":[{"ip":"2001:db8:ff::1","config":{"ip":"2001:db8:ff::1","prefix-length":128}}]}}}]}},{"name":"Ethernet1","config":{"name":"Ethernet1","description":"Spine uplink","mtu":9216,"enabled":true},"subinterfaces":{"subinterface":[{"index":0,"ipv4":{"addresses":{"address":[{"ip":"10.0.0.1","config":{"ip":"10.0.0.1","prefix-length":30}}]}},"ipv6":{"addresses":{"address":[{"ip":"2001:db8:1::1","config":{"ip":"2001:db8:1::1","prefix-length":64}}]}}},{"index":100,"config":{"index":100,"description":"Tenant-A","enabled":true},"vlan":{"match":{"single-tagged":{"config":{"vlan-id":100}}}},"ipv4":{"addresses":{"address":[{"ip":"10.100.0.1","config":{"ip":"10.100.0.1","prefix-length":24}}]}}}]}},{"name":"Ethernet2","config":{"name":"Ethernet2","description":"LAG member","enabled":true},"ethernet":{"config":{"aggregate-id":"Port-Channel1"},"switched-vlan":{"config":{"interface-mode":"ACCESS","access-vlan":10}}}},{"name":"Port-Channel1","config":{"name":"Port-Channel1","type":"iana-if-type:ieee8023adLag","enabled":true},"aggregation":{"switched-vlan":{"config":{"interface-mode":"TRUNK","native-vlan":10,"trunk-vlans":[10,"20..22"]}}}},{"name":"Vlan10","config":{"name":"Vlan10","type":"iana-if-type:l3ipvlan","enabled":true},"routed-vlan":{"ipv4":{"addresses":{"address":[{"ip":"10.10.0.1","config":{"ip":"10.10.0.1","prefix-length":24}}]}}}},{"name":"Ethernet9","config":{"name":"Ethernet9"},"state":{"admin-status":"DOWN"}}]},
        "network-instances": {"network-instance":[{"name":"default","config":{"name":"default","type":"DEFAULT_INSTANCE"},"protocols":{"protocol":[{"identifier":"STATIC","name":"DEFAULT","static-routes":{"static":[{"prefix":"0.0.0.0/0","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"10.0.0.2","metric":10,"tag":42}}]}},{"prefix":"198.51.100.0/24","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"DROP"}}]}},{"prefix":"2001:db8:2::/48","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"2001:db8:1::2"},"interface-ref":{"config":{"interface":"Ethernet1"}}}]}}]}},{"identifier":"BGP","name":"BGP","bgp":{"global":{"config":{"as":65001,"router-id":"10.255.0.1"},"use-multiple-paths":{"ebgp":{"config":{"maximum-paths":4,"allow-multiple-as":true}},"ibgp":{"config":{"maximum-paths":2}}}},"peer-groups":{"peer-group":[{"peer-group-name":"SPINES","config":{"peer-group-name":"SPINES","peer-as":65000,"send-community":"STANDARD","remove-private-as":"PRIVATE_AS_REMOVE_ALL"},"transport":{"config":{"local-address":"Loopback0"}},"ebgp-multihop":{"config":{"enabled":true,"multihop-ttl":2}},"apply-policy":{"config":{"import-policy":["SPINE_IN"],"export-policy":["SPINE_OUT"]}}},{"peer-group-name":"CUSTOMERS","config":{"peer-group-name":"CUSTOMERS","peer-as":65500,"send-community":"BOTH","remove-private-as":"PRIVATE_AS_REPLACE_ALL"}}]},"neighbors":{"neighbor":[{"neighbor-address":"10.0.0.2","config":{"neighbor-address":"10.0.0.2","peer-as":65000,"peer-group":"SPINES","description":"spine-1","enabled":true,"remove-private-as":"REMOVE_PRIVATE_AS"},"afi-safis":{"afi-safi":[{"afi-safi-name":"IPV4_UNICAST","config":{"afi-safi-name":"IPV4_UNICAST","enabled":true}}]}},{"neighbor-address":"2001:db8:1::2","config":{"neighbor-address":"2001:db8:1::2","peer-as":65000,"enabled":true},"afi-safis":{"afi-safi":[{"afi-safi-name":"IPV6_UNICAST","config":{"afi-safi-name":"IPV6_UNICAST","enabled":true},"apply-policy":{"config":{"import-policy":["SPINE_IN"],"export-policy":["SPINE_OUT"]}}}]}}]}}},{"identifier":"OSPF","name":"1","ospfv2":{"global":{"config":{"router-id":"10.255.0.1"}},"areas":{"area":[{"identifier":"0.0.0.0","interfaces":{"interface":[{"id":"Ethernet1","config":{"id":"Ethernet1","metric":10,"network-type":"POINT_TO_POINT_NETWORK","passive":false}},{"id":"Loopback0","config":{"id":"Loopback0","passive":true}}]}},{"identifier":10,"interfaces":{"interface":[{"id":"Vlan10","config":{"id":"Vlan10","metric":20,"passive":true}}]}}]}}}]}},{"name":"TENANT_A","config":{"name":"TENANT_A","type":"L3VRF","route-distinguisher":"65001:100"},"inter-instance-policies":{"apply-policy":{"config":{}}},"interfaces":{"interface":[{"id":"Ethernet1.100","config":{"id":"Ethernet1.100","interface":"Ethernet1","subinterface":100}}]},"protocols":{"protocol":[{"identifier":"STATIC","name":"DEFAULT","static-routes":{"static":[{"prefix":"172.16.0.0/16","next-hops":{"next-hop":[{"index":"0","config":{"next-hop":"10.100.0.2"}}]}}]}}]}}]},
        "acl": {"acl-sets":{"acl-set":[{"name":"EDGE_V4","type":"ACL_IPV4","acl-entries":{"acl-entry":[{"sequence-id":10,"config":{"sequence-id":10,"description":"allow-https"},"ipv4":{"config":{"source-address":"10.0.0.0/8","destination-address":"192.0.2.0/24","protocol":"IP_TCP"}},"transport":{"config":{"source-port":"1024..65535","destination-port":443,"tcp-flags":["TCP_SYN","TCP_ACK","TCP_FIN","TCP_RST","TCP_PSH","TCP_URG"]}},"actions":{"config":{"forwarding-action":"ACCEPT","log-action":"LOG_SYSLOG"}}},{"sequence-id":20,"ipv4":{"config":{"protocol":"IP_UDP"}},"transport":{"config":{"destination-port":53}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":30,"ipv4":{"config":{"protocol":"IP_ICMP"}},"icmp":{"config":{"type":8,"code":0}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":40,"ipv4":{"config":{"protocol":"IP_GRE"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":50,"ipv4":{"config":{"protocol":"IP_ESP"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":60,"ipv4":{"config":{"protocol":"IP_AUTH"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":65,"ipv4":{"config":{"protocol":"IP_IGMP"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":70,"ipv4":{"config":{"protocol":"IP_OSPF"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":80,"ipv4":{"config":{"protocol":132}},"actions":{"config":{"forwarding-action":"ACCEPT"}}},{"sequence-id":90,"actions":{"config":{"forwarding-action":"DROP"}}}]}},{"name":"EDGE_V6","type":"ACL_IPV6","acl-entries":{"acl-entry":[{"sequence-id":10,"ipv6":{"config":{"source-address":"2001:db8::/32","destination-address":"2001:db8:1::/48","protocol":"IP_ICMPV6"}},"actions":{"config":{"forwarding-action":"ACCEPT"}}}]}}]},"interfaces":{"interface":[{"id":"Ethernet1","interface-ref":{"config":{"interface":"Ethernet1","subinterface":0}},"ingress-acl-sets":{"ingress-acl-set":[{"set-name":"EDGE_V4","type":"ACL_IPV4"},{"set-name":"EDGE_V6","type":"ACL_IPV6"}]},"egress-acl-sets":{"egress-acl-set":[{"set-name":"EDGE_V4","type":"ACL_IPV4"},{"set-name":"EDGE_V6","type":"ACL_IPV6"}]}}]}},
        "routing-policy": {"defined-sets":{"prefix-sets":{"prefix-set":[{"name":"CORP_PFX","prefixes":{"prefix":[{"ip-prefix":"10.0.0.0/16","masklength-range":"24..32"},{"ip-prefix":"192.0.2.0/24","masklength-range":"exact"}]}}]},"bgp-defined-sets":{"community-sets":{"community-set":[{"community-set-name":"GOLD","config":{"community-set-name":"GOLD","community-member":["65001:100"]}}]},"ext-community-sets":{"ext-community-set":[{"ext-community-set-name":"RT_100","config":{"ext-community-set-name":"RT_100","ext-community-member":["route-target:65001:100"]}}]},"as-path-sets":{"as-path-set":[{"as-path-set-name":"UPSTREAM_AS","config":{"as-path-set-name":"UPSTREAM_AS","as-path-set-member":["^65000_"]}}]}}},"policy-definitions":{"policy-definition":[{"name":"SPINE_IN","statements":{"statement":[{"name":"accept-corp","conditions":{"match-prefix-set":{"config":{"prefix-set":"CORP_PFX"}},"bgp-conditions":{"config":{"match-community-set":{"community-set":"GOLD"},"match-as-path-set":{"as-path-set":"UPSTREAM_AS"}}}},"actions":{"config":{"policy-result":"ACCEPT_ROUTE"},"bgp-actions":{"config":{"set-local-pref":250,"set-med":50,"set-route-origin":"IGP","set-next-hop":"10.0.0.2"},"set-as-path-prepend":{"config":{"asn":65001,"repeat-n":2}},"set-community":{"config":{"options":"ADD"},"inline":{"config":{"communities":["65001:200"]}}}}}},{"name":"replace-comm","actions":{"config":{"policy-result":"ACCEPT_ROUTE"},"bgp-actions":{"config":{"set-route-origin":"EGP"},"set-community":{"config":{"options":"REPLACE"},"inline":{"config":{"communities":["65001:300"]}}}}}},{"name":"remove-comm","actions":{"config":{"policy-result":"REJECT_ROUTE"},"bgp-actions":{"config":{"set-route-origin":"INCOMPLETE"},"set-community":{"config":{"options":"REMOVE"},"inline":{"config":{"communities":["65001:100"]}}}}}}]}},{"name":"SPINE_OUT","statements":{"statement":[{"name":"allow-all","actions":{"config":{"policy-result":"ACCEPT_ROUTE"}}}]}}]}}
    }"#;
    let parsed = parse_openconfig_json("fallback", rich_unprefixed).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: rich parse failed: {err}")
    });
    let emitted = emit_openconfig_json(&parsed).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: rich emit failed: {err}")
    });
    let reparsed = parse_openconfig_json("fallback", &emitted).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: rich reparse failed: {err}")
    });
    let reemitted = emit_openconfig_json(&reparsed).unwrap_or_else(|err| {
        panic!("scenario '{scenario_name}' [openconfig_codec_suite]: rich re-emit failed: {err}")
    });
    assert_eq!(emitted, reemitted);

    // 3. Malformed inputs exercise every OpenConfigError branch.
    let bad_inputs = [
        "{ not json",
        "[1, 2, 3]",
        r#"{"interfaces":{"interface":[{"name":"Ethernet1","subinterfaces":{"subinterface":[{"index":0,"ipv4":{"addresses":{"address":[{"ip":"999.999.0.1","prefix-length":24}]}}}]}}]}}"#,
        r#"{"interfaces":{"interface":[{"name":"Ethernet1","subinterfaces":{"subinterface":[{"index":0,"ipv6":{"addresses":{"address":[{"ip":"not-v6","prefix-length":64}]}}}]}}]}}"#,
        r#"{"interfaces":{"interface":[{"name":"Ethernet1","ethernet":{"switched-vlan":{"config":{"interface-mode":"TRUNK","trunk-vlans":["200..100"]}}}}]}}"#,
        r#"{"interfaces":{"interface":[{"name":"Ethernet1","ethernet":{"switched-vlan":{"config":{"interface-mode":"TRUNK","trunk-vlans":["abc"]}}}}]}}"#,
        r#"{"network-instances":{"network-instance":[{"name":"default","protocols":{"protocol":[{"identifier":"OSPF","name":"1","ospfv2":{"areas":{"area":[{"identifier":"bad-area"}]}}}]}}]}}"#,
        r#"{"acl":{"acl-sets":{"acl-set":[{"name":"A1","type":"ACL_IPV4","acl-entries":{"acl-entry":[{"sequence-id":10,"ipv4":{"config":{"protocol":"IP_UNKNOWN_PROTO"}}}]}}]}}}"#,
        r#"{"acl":{"acl-sets":{"acl-set":[{"name":"A2","type":"ACL_IPV4","acl-entries":{"acl-entry":[{"sequence-id":10,"transport":{"config":{"destination-port":"9000..100"}}}]}}]}}}"#,
        r#"{"routing-policy":{"defined-sets":{"prefix-sets":{"prefix-set":[{"name":"P1","prefixes":{"prefix":[{"ip-prefix":"10.0.0.0/16","masklength-range":"abc..def"}]}}]}}}}"#,
    ];
    for (idx, bad) in bad_inputs.iter().enumerate() {
        let err: OpenConfigError = parse_openconfig_json("bad-host", bad).unwrap_err();
        assert!(
            !err.to_string().is_empty(),
            "scenario '{scenario_name}' [openconfig_codec_suite]: empty error message for case {idx}"
        );
    }
}

pub(super) fn run_minesweeper_wave3_suite_check() {
    use hier_config_ir::{BgpPeerGroup, BgpProcess, RoutePolicy, RoutePolicyStatement};
    use hier_config_minesweeper::{
        AUTO_AS_PLACEHOLDER, AsExpr, BgpSessionContext, PolicyEvalOptions, PolicyVendorSemantics,
        RoutePolicyDirection as MsDir, SearchRoutePolicyQuery, StatementExtension, Uint32Op,
        compare_peer_group_policies, compare_peer_group_policies_with_options,
        compare_route_policies_with_options, search_route_policy_with_options,
    };

    let insert_pol = |cfg: &mut NeutralConfig, name: &str, stmts: Vec<RoutePolicyStatement>| {
        cfg.policy_mut().route_policies.insert(
            name,
            RoutePolicy {
                name: name.into(),
                statements: stmts,
            },
        );
    };
    let search_pol = |cfg: &NeutralConfig,
                      name: &str,
                      out_c: Option<&BgpRouteConstraints>,
                      opts: &PolicyEvalOptions| {
        search_route_policy_with_options(
            cfg,
            name,
            &BgpRouteConstraints::new(),
            RoutePolicyAction::Permit,
            out_c,
            opts,
        )
    };
    let violated_query = |cfg: &NeutralConfig,
                          name: &str,
                          c: BgpRouteConstraints,
                          opts: Option<PolicyEvalOptions>| {
        let mut q = SearchRoutePolicyQuery::new(
            name,
            BgpRouteConstraints::new(),
            RoutePolicyAction::Permit,
        )
        .with_violated_output(c);
        if let Some(o) = opts {
            q = q.with_eval_options(o);
        }
        q.execute(cfg)
    };
    let cmp_pol = |cfg: &NeutralConfig, a, b, c: &BgpRouteConstraints, o1, o2| {
        compare_route_policies_with_options(cfg, a, b, c, o1, o2)
    };
    let c_any = BgpRouteConstraints::new();
    let permit = || RoutePolicyStatement::new(RoutePolicyAction::Permit);
    let no_opts = PolicyEvalOptions::new();
    let ext_opts = |pol, idx, ext| PolicyEvalOptions::new().with_statement_extension(pol, idx, ext);

    // #10108: AutoAs outbound, inbound peer-group remote_as, and fallback without BGP process
    let mut cfg = NeutralConfig::default();
    let mut s_auto = permit();
    s_auto.set_as_path_prepend = vec![AUTO_AS_PLACEHOLDER];
    insert_pol(&mut cfg, "AUTO_PREPEND", vec![s_auto]);

    let out_opts = PolicyEvalOptions::new().with_session_context(
        BgpSessionContext::new(MsDir::Out)
            .with_local_as(65_010)
            .with_remote_as(65_200),
    );
    let out_c = BgpRouteConstraints::new().with_as_path_prefix(vec![65_010]);
    let w_out = search_pol(&cfg, "AUTO_PREPEND", Some(&out_c), &out_opts).expect("outbound AutoAs");
    assert_eq!(
        w_out.output_route.expect("out").as_path.first().copied(),
        Some(65_010)
    );
    assert!(violated_query(&cfg, "AUTO_PREPEND", out_c, Some(out_opts)).is_none());
    assert!(search_pol(&cfg, "AUTO_PREPEND", None, &no_opts).is_some());

    let mut bgp = BgpProcess::new(65_001);
    for (name, ras) in [("PG_A", 65_100), ("PG_B", 65_200)] {
        let mut pg = BgpPeerGroup::new(name);
        pg.remote_as = Some(ras);
        pg.import_policy = Some("AUTO_PREPEND".into());
        pg.export_policy = Some("AUTO_PREPEND".into());
        bgp.peer_groups.insert(name.into(), pg);
    }
    cfg.routing_mut().bgp_processes.push(bgp);

    let in_diff = compare_peer_group_policies(&cfg, "PG_A", "PG_B", MsDir::In).expect("diverge");
    assert_eq!(
        in_diff
            .output_a
            .as_ref()
            .and_then(|r| r.as_path.first().copied()),
        Some(65_100)
    );
    assert_eq!(
        in_diff
            .output_b
            .as_ref()
            .and_then(|r| r.as_path.first().copied()),
        Some(65_200)
    );
    assert!(compare_peer_group_policies(&cfg, "PG_A", "PG_B", MsDir::Out).is_none());
    let _ = compare_peer_group_policies_with_options(
        &cfg,
        "PG_A",
        "PG_B",
        MsDir::Out,
        &c_any,
        &PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::junos()),
    );

    // #8853: PolicyVendorSemantics
    let mk_stmt = |seq, add_c: Option<&str>, match_c: Option<&str>, lp, cont| {
        let mut s = permit();
        s.sequence = Some(seq);
        if let Some(c) = add_c {
            s.add_communities.push(c.into());
        }
        if let Some(c) = match_c {
            s.match_communities.push(c.into());
        }
        s.set_local_preference = lp;
        s.continue_seq = cont;
        s
    };
    insert_pol(
        &mut cfg,
        "RMW_POL",
        vec![
            mk_stmt(10, Some("65000:100"), None, Some(150), Some(20)),
            mk_stmt(20, None, Some("65000:100"), Some(250), None),
            mk_stmt(30, None, None, None, None),
        ],
    );

    let junos_opts = PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::junos());
    let cisco_opts =
        PolicyEvalOptions::new().with_vendor_semantics(PolicyVendorSemantics::cisco_ios());
    let lp250 = BgpRouteConstraints::new().with_local_preference(250..=250);
    assert!(violated_query(&cfg, "RMW_POL", lp250.clone(), Some(junos_opts.clone())).is_none());
    let cisco_out = violated_query(&cfg, "RMW_POL", lp250, Some(cisco_opts.clone()))
        .expect("cex")
        .output_route
        .expect("out");
    assert_eq!(cisco_out.local_preference, 150);
    assert!(cmp_pol(&cfg, "RMW_POL", "RMW_POL", &c_any, &junos_opts, &cisco_opts).is_some());

    insert_pol(
        &mut cfg,
        "ADD_CHAIN",
        vec![
            mk_stmt(10, Some("65000:100"), None, None, Some(20)),
            mk_stmt(20, Some("65000:200"), None, None, None),
        ],
    );
    let chain_base = ext_opts(
        "ADD_CHAIN",
        0,
        StatementExtension::new().with_med_op(Uint32Op::Add(20)),
    )
    .with_statement_extension(
        "ADD_CHAIN",
        1,
        StatementExtension::new().with_med_op(Uint32Op::Add(30)),
    );
    let chain_inter = chain_base
        .clone()
        .with_vendor_semantics(PolicyVendorSemantics::ReadIntermediate);
    let chain_orig = chain_base.with_vendor_semantics(PolicyVendorSemantics::ReadOriginalAll);
    assert!(
        cmp_pol(
            &cfg,
            "ADD_CHAIN",
            "ADD_CHAIN",
            &c_any,
            &chain_inter,
            &chain_orig
        )
        .is_some()
    );

    // #8173: as-path-prepend literal, AsExpr::LastAs, long regex, upper-bound violation
    let mut lit_s = permit();
    lit_s.set_as_path_prepend = vec![65_001, 65_001];
    insert_pol(&mut cfg, "PREPEND_2X", vec![lit_s]);
    insert_pol(&mut cfg, "POL_LAST_AS", vec![permit()]);
    let long_re =
        BgpRouteConstraints::new().with_as_path_regex("^65001 65001 65002 65003 65004 65005$");
    let w_re = search_pol(&cfg, "PREPEND_2X", Some(&long_re), &no_opts).expect("long regex");
    assert_eq!(
        w_re.input_route.as_path,
        vec![65_002, 65_003, 65_004, 65_005]
    );
    let len_out = violated_query(
        &cfg,
        "PREPEND_2X",
        BgpRouteConstraints::new().with_as_path_length(0..=5),
        None,
    )
    .expect("len cex")
    .output_route
    .expect("out");
    assert!(len_out.as_path.len() >= 6);

    let opts_last = ext_opts(
        "POL_LAST_AS",
        0,
        StatementExtension::new().with_as_path_prepend(vec![AsExpr::LastAs, AsExpr::LastAs]),
    );
    assert!(
        cmp_pol(
            &cfg,
            "POL_LAST_AS",
            "PREPEND_2X",
            &c_any,
            &opts_last,
            &no_opts
        )
        .is_some()
    );
    assert!(
        cmp_pol(
            &cfg,
            "POL_LAST_AS",
            "PREPEND_2X",
            &BgpRouteConstraints::new().with_as_path_regex("^65001$"),
            &opts_last,
            &no_opts
        )
        .is_none()
    );

    // #8172: Relative Uint32Op Add/Subtract on LP and MED
    insert_pol(&mut cfg, "REL_ARITH", vec![permit()]);
    let rel_opts = ext_opts(
        "REL_ARITH",
        0,
        StatementExtension::new()
            .with_local_preference_op(Uint32Op::Add(50))
            .with_med_op(Uint32Op::Subtract(20)),
    );
    let target = BgpRouteConstraints::new()
        .with_local_preference(200..=210)
        .with_med(30..=40);
    let w_rel = search_pol(&cfg, "REL_ARITH", Some(&target), &rel_opts).expect("rel arithmetic");
    let out_rel = w_rel.output_route.expect("out");
    assert_eq!(
        out_rel.local_preference,
        w_rel.input_route.local_preference + 50
    );
    assert_eq!(out_rel.med, w_rel.input_route.med - 20);
    assert!(
        search_pol(
            &cfg,
            "REL_ARITH",
            Some(&BgpRouteConstraints::new().with_local_preference(0..=49)),
            &rel_opts
        )
        .is_none()
    );
}

pub(super) fn run_igp_wave2_suite_check() {
    use hier_config_control_plane::{
        eigrp_rip::EigrpExternalRouteMatchRule, eigrp_rip::EigrpMetricMatch,
        eigrp_rip::EigrpRouteEntry, eigrp_rip::EigrpSourceProtocol, eigrp_rip::RipTables,
        eigrp_rip::compute_eigrp_adjacencies,
        eigrp_rip::compute_next_rip_tables_with_default_metric, eigrp_rip::eigrp_composite_metric,
        eigrp_rip::eigrp_composite_metric_full, eigrp_rip::eigrp_k_values_compatible,
        eigrp_rip::eigrp_wide_composite_metric, eigrp_rip::rip_matching_interfaces,
        eigrp_rip::rip_redistribution_seed_hops,
    };
    use hier_config_control_plane::{
        ospf_advanced::BfdCompatibilityError, ospf_advanced::BfdProfile,
        ospf_advanced::BfdProtocolBinding, ospf_advanced::BfdTimers,
        ospf_advanced::OSPF_MAX_METRIC_COST, ospf_advanced::OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT,
        ospf_advanced::OspfMaxMetricOptions, ospf_advanced::effective_ospf_max_metric_hop_cost,
        ospf_advanced::negotiate_bfd_session, ospf_advanced::resolve_bfd_timers,
    };
    use hier_config_ir::{
        DEFAULT_VRF, EigrpKValues, EigrpNetwork, EigrpProcess, OspfAdvancedConfig, OspfArea,
        OspfNetwork, OspfProcess, RipProcess,
    };

    // #9736: BFD profile resolution & RFC 5880 negotiation
    let profile = BfdProfile {
        name: "FAST_IGP".into(),
        timers: BfdTimers::new(100, 150, 3, true),
        authentication_key: Some("secret-key".into()),
    };
    assert_eq!(resolve_bfd_timers(None, Some(&profile)), profile.timers);
    let override_t = BfdTimers::from_minimum_interval(250, None);
    assert_eq!(
        resolve_bfd_timers(Some(override_t), Some(&profile)),
        override_t
    );
    let neg = negotiate_bfd_session(
        profile.timers,
        BfdProtocolBinding::Ospf,
        profile.authentication_key.as_deref(),
        BfdTimers::new(200, 50, 5, true),
        BfdProtocolBinding::Ospf,
        Some("secret-key"),
    )
    .expect("compatible BFD");
    assert_eq!(
        (
            neg.tx_local_to_remote_ms,
            neg.tx_remote_to_local_ms,
            neg.local_detect_time_ms,
            neg.remote_detect_time_ms,
            neg.echo_enabled
        ),
        (100, 200, 600, 500, true)
    );

    let def = BfdTimers::default();
    let (ospf, eigrp, isis) = (
        BfdProtocolBinding::Ospf,
        BfdProtocolBinding::Eigrp,
        BfdProtocolBinding::Isis,
    );
    let bt = BfdTimers::new;
    {
        use BfdCompatibilityError::*;
        #[rustfmt::skip]
        let cases = [
            (bt(0, 50, 3, false), ospf, None, def, ospf, None, InvalidLocalTimers),
            (def, ospf, None, bt(50, 0, 3, false), ospf, None, InvalidRemoteTimers),
            (def, ospf, None, def, eigrp, None, ProtocolBindingMismatch),
            (def, isis, Some("k1"), def, isis, Some("k2"), AuthenticationMismatch),
        ];
        for (lt, lp, lk, rt, rp, rk, expected) in cases {
            assert_eq!(negotiate_bfd_session(lt, lp, lk, rt, rp, rk), Err(expected));
        }
    }

    // #2070 & #1946: EIGRP metric match, K1-K6 composite metrics & mismatch
    let ext_route = EigrpRouteEntry {
        prefix: pfx("10.50.0.0/24"),
        is_external: true,
        admin_distance: 170,
        min_bw_kbps: 100_000,
        total_delay_tens_usec: 100,
        metric: 51_200,
        egress_iface: Some("Gig0/0".into()),
        next_hop_ip: Some(v4_ip(192, 0, 2, 2)),
        advertiser_node: Some("r2".into()),
    };
    let int_route = EigrpRouteEntry {
        is_external: false,
        admin_distance: 90,
        ..ext_route.clone()
    };
    let rule = EigrpExternalRouteMatchRule {
        metric_match: Some(EigrpMetricMatch::with_deviation(50_000, 1_500, true)),
        source_protocols: BTreeSet::from([EigrpSourceProtocol::Bgp, EigrpSourceProtocol::Static]),
    };
    assert!(rule.matches_route(&ext_route, EigrpSourceProtocol::Bgp));
    assert!(!rule.matches_route(&ext_route, EigrpSourceProtocol::Ospf));
    assert!(!rule.matches_route(&int_route, EigrpSourceProtocol::Bgp));
    let exact = EigrpMetricMatch::exact(51_200, false);
    assert!(exact.matches(51_200, false) && !exact.matches(51_201, false));
    let low_dev = EigrpMetricMatch::with_deviation(10, 50, false);
    assert!(low_dev.matches(0, false) && !low_dev.matches(61, false));

    let kdef = EigrpKValues::default();
    assert_eq!(eigrp_composite_metric(100_000, 100, kdef), 51_200);
    assert_eq!(
        eigrp_composite_metric_full(100_000, 100, 128, 200, EigrpKValues::new(1, 1, 1, 1, 255)),
        64_768
    );
    let w0 = eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, kdef, 0);
    let w2 = eigrp_wide_composite_metric(100_000, 1_000_000, 1, 255, 500, kdef, 2);
    assert_eq!(w2 - w0, 1_000);
    assert!(eigrp_k_values_compatible(kdef, 0, kdef, 0));
    assert!(!eigrp_k_values_compatible(kdef, 0, kdef, 1));

    let mk_eigrp = |name: &str, cidr: &str, k_vals: Option<EigrpKValues>| {
        let mut r = named_config(name);
        add_v4(&mut r, "Gig0/0", cidr);
        let mut e = EigrpProcess::new(100);
        if let Some(kv) = k_vals {
            e.k_values = kv;
        }
        e.networks.push(EigrpNetwork::new(v4_str("192.0.2.0/30")));
        r.routing_mut().eigrp_processes.push(e);
        r
    };
    let e_snap = snap_from_models([
        (
            "r1",
            mk_eigrp("r1", "192.0.2.1/30", Some(EigrpKValues::new(1, 1, 1, 0, 0))),
        ),
        ("r2", mk_eigrp("r2", "192.0.2.2/30", None)),
    ]);
    assert_eq!(
        compute_eigrp_adjacencies(&e_snap, &e_snap.synthesize()).len(),
        0
    );

    // #6070 & #6071: OSPF max-metric stub vs transit & summary/external overrides
    let plain = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: false,
        summary_lsa_cost: None,
        external_lsa_cost: None,
    };
    let with_sum = OspfMaxMetricOptions {
        router_lsa: true,
        include_stub: true,
        summary_lsa_cost: Some(OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT),
        external_lsa_cost: Some(100_000),
    };
    for (opts, stub, sum, ext, expected) in [
        (plain, true, false, false, 10),
        (plain, false, false, false, OSPF_MAX_METRIC_COST),
        (with_sum, true, false, false, OSPF_MAX_METRIC_COST),
        (
            with_sum,
            false,
            true,
            false,
            OSPF_MAX_METRIC_SUMMARY_LSA_DEFAULT,
        ),
        (with_sum, false, false, true, 100_000),
    ] {
        assert_eq!(
            effective_ospf_max_metric_hop_cost(opts, stub, sum, ext, 10),
            expected
        );
    }

    let mk_ospf = |name: &str, rid: &str, links: &str, max_m: bool| {
        let mut dev = named_config(name);
        let mut o = OspfProcess::new("1");
        o.router_id = Some(ip4(rid));
        o.areas.insert(
            0,
            OspfArea {
                id: 0,
                stub: false,
                nssa: false,
            },
        );
        for tok in links.split_whitespace() {
            let (ifn, cidr) = tok.split_once('=').expect("ifn=cidr");
            add_v4(&mut dev, ifn, cidr);
            o.networks.push(OspfNetwork {
                prefix: v4_str(cidr),
                area: 0,
            });
        }
        if max_m {
            o.advanced = Some(Box::new(OspfAdvancedConfig {
                max_metric_router_lsa: true,
                ..OspfAdvancedConfig::default()
            }));
        }
        dev.routing_mut().ospf_processes.push(o);
        dev
    };
    #[rustfmt::skip]
    let (_, ospf_dp) = dp_from_models([
        ("r1", mk_ospf("r1", "10.1.1.1", "Gig0/0=192.0.2.1/30", false)),
        ("r2", mk_ospf("r2", "10.2.2.2", "Loopback0=10.2.2.2/32 Gig0/0=192.0.2.2/30 Gig0/1=192.0.2.5/30", true)),
        ("r3", mk_ospf("r3", "10.3.3.3", "Gig0/0=192.0.2.6/30 Gig0/1=192.0.2.9/30", true)),
        ("r4", mk_ospf("r4", "10.4.4.4", "Loopback0=10.4.4.4/32 Gig0/0=192.0.2.10/30", false)),
    ]);
    let r1_rib = ospf_dp.vrf_rib("r1", DEFAULT_VRF).expect("r1 rib");
    assert!(r1_rib.routes()[&pfx("10.2.2.2/32")][0].metric < OSPF_MAX_METRIC_COST);
    assert!(r1_rib.routes()[&pfx("10.4.4.4/32")][0].metric >= OSPF_MAX_METRIC_COST * 2);

    // #7280 & #936: RIP network matching & default-metric redistribution
    for (input, expected) in [
        (None, Some(0)),
        (Some(5), Some(4)),
        (Some(16), None),
        (Some(0), None),
    ] {
        assert_eq!(rip_redistribution_seed_hops(input), expected);
    }
    let mut rip_r1 = named_config("r1");
    let mut g0 = iface_v4("Gig0/0", "10.1.12.1/30");
    g0.l3_mut().ipv4_addresses.push(v4_str("172.16.5.1/24"));
    rip_r1.interfaces.insert("Gig0/0".into(), g0);
    add_v4(&mut rip_r1, "Loopback0", "10.9.9.1/32");
    rip_r1
        .routing_mut()
        .static_routes
        .push(static_route_discard(DEFAULT_VRF, "198.51.100.0/24"));
    let mut rip1 = RipProcess::new();
    rip1.networks.push(v4_str("10.0.0.0/8"));
    rip1.passive_interfaces.insert("Loopback0".into());
    rip1.redistribute_static = true;
    rip_r1.routing_mut().rip_processes.push(rip1.clone());
    assert_eq!(
        rip_matching_interfaces(&rip_r1, &rip1),
        vec!["Gig0/0", "Loopback0"]
    );

    let mut rip_r2 = named_config("r2");
    add_v4(&mut rip_r2, "Gig0/0", "10.1.12.2/30");
    let mut rip2 = RipProcess::new();
    rip2.networks.push(v4_str("10.1.12.0/24"));
    rip_r2.routing_mut().rip_processes.push(rip2);

    let (rip_snap, rip_dp) = dp_from_models([("r1", rip_r1), ("r2", rip_r2)]);
    let rip_topo = rip_snap.synthesize();
    let ribs: BTreeMap<_, _> = ["r1", "r2"]
        .into_iter()
        .map(|dev| {
            let mut by_vrf = BTreeMap::new();
            if let Some(vr) = rip_dp.vrf_rib(dev, DEFAULT_VRF) {
                by_vrf.insert(DEFAULT_VRF.to_string(), vr.clone());
            }
            (dev.to_string(), by_vrf)
        })
        .collect();
    let def_metrics = BTreeMap::from([(("r1".to_string(), DEFAULT_VRF.to_string()), 5_u32)]);
    let mut tables = RipTables::new();
    for _ in 0..3 {
        tables = compute_next_rip_tables_with_default_metric(
            &rip_snap,
            &rip_topo,
            &ribs,
            &tables,
            Some(&def_metrics),
        );
    }
    assert_eq!(
        tables[&("r2".into(), DEFAULT_VRF.into())][&pfx("198.51.100.0/24")][0].hops,
        5
    );
}

pub(super) fn run_dataplane_wave2_security_suite_check() {
    use hier_config_dataplane::symbolic::{
        PathConstraints, is_singleton_flow, select_representative_flow,
    };
    use hier_config_dataplane::traceroute::{TraceHopStep, UrpfConfig, UrpfMode};
    use hier_config_forwarding::{
        firewall::ZonePolicyBddCache, firewall::ZonePolicyIndex, firewall::build_return_flow,
    };
    use hier_config_ir::firewall::{FilterInterfaceMatch, InterfaceFilterContext};
    use hier_config_ir::{
        AclLine, DEFAULT_VRF, NatDirection, NatKind, NatRule, SecurityZone, TcpFlags as IrTcpFlags,
        ZonePolicyRule,
    };
    use hier_config_symbolic::header_space::HeaderSpace;
    use hier_config_symbolic::{
        acl::compile_acl_to_bdds_for_interface, acl::test_filter_on_interface,
    };

    // 1. #8859 & #8904: Bidirectional trace with DNAT + SNAT and TCP SYN -> SYN-ACK/ACK established ACL
    let mut fw = NeutralConfig::new();
    add_v4(&mut fw, "eth0", "10.0.1.1/24");
    add_acl_iface(&mut fw, "eth1", "192.168.10.1/24", "ESTABLISHED_ONLY");
    fw.security_mut().ipv4_acls.insert(
        "ESTABLISHED_ONLY",
        ipv4_acl(
            "ESTABLISHED_ONLY",
            vec![
                AclLine {
                    tcp_flags: Some(IrTcpFlags::require_all(IrTcpFlags::ACK)),
                    ..acl_line(10, "allow-syn-ack", AclAction::Permit, IpProtocol::Tcp)
                },
                acl_line(20, "deny-rest", AclAction::Deny, IpProtocol::Any),
            ],
        ),
    );
    for (z, ifn) in [("trust", "eth0"), ("dmz", "eth1")] {
        fw.security_mut()
            .security_zones
            .insert(z.into(), SecurityZone::new(z).with_interface(ifn));
    }
    fw.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("allow-vip", AclAction::Permit)
            .with_src_zone("trust")
            .with_dst_zone("dmz")
            .with_ip_protocol(IpProtocol::Tcp)
            .with_dst_port(PortRange::single(8443))
            .with_stateful(true),
    ));
    fw.security_mut().nat_rules.extend([
        NatRule {
            interface: Some("eth0".into()),
            ip_protocol: Some(6),
            match_port: Some(443),
            translated_port: Some(8443),
            ..nat_rule(
                "dnat-vip",
                NatDirection::Destination,
                NatKind::Static,
                Some("203.0.113.10/32"),
                Some("192.168.10.20/32"),
            )
        },
        NatRule {
            interface: Some("eth1".into()),
            overload: true,
            ..nat_rule(
                "snat-dmz",
                NatDirection::Source,
                NatKind::DynamicPool,
                Some("10.0.1.0/24"),
                Some("192.168.10.1/32"),
            )
        },
    ]);
    let nat_snap = NetworkSnapshot::new()
        .with_device("fw", NeutralDeviceConfig::from_model(fw))
        .with_host(host_v4("client", "eth0", "10.0.1.10/24", "10.0.1.1"))
        .with_host(host_v4(
            "server",
            "eth0",
            "192.168.10.20/24",
            "192.168.10.1",
        ));
    let nat_dp = Dataplane::from_snapshot(&nat_snap);
    let syn_flow = tcp_syn_flow(ip4("10.0.1.10"), ip4("203.0.113.10"), 50000, 443);
    let bidir = TracerouteEngine::new(&nat_dp).trace_bidirectional(&loc("client"), syn_flow);
    assert_eq!(bidir.len(), 1);
    assert_eq!(
        bidir[0].forward_trace.disposition,
        FlowDisposition::Accepted
    );
    assert!(bidir[0].reverse_flow.is_some());
    assert_trace_has!(bidir[0].reverse_traces, FlowDisposition::Accepted);
    assert_eq!(build_return_flow(syn_flow).src_ip, syn_flow.dst_ip);

    // 2. #8078 (uRPF), #7884 (with_ignore_filters), #2292 (trace_with_optional_src)
    let mut r1 = NeutralConfig::new();
    add_acl_iface(&mut r1, "eth0", "10.0.1.1/24", "DENY_ALL");
    add_v4(&mut r1, "eth1", "10.0.2.1/24");
    add_v4(&mut r1, "Loopback0", "10.255.0.1/32");
    r1.security_mut().ipv4_acls.insert(
        "DENY_ALL",
        ipv4_acl(
            "DENY_ALL",
            vec![acl_line(10, "deny", AclAction::Deny, IpProtocol::Any)],
        ),
    );
    r1.routing_mut().static_routes.push(static_route_ip(
        DEFAULT_VRF,
        "198.51.100.0/24",
        "10.0.2.2",
    ));
    let mut r2 = NeutralConfig::new();
    add_v4(&mut r2, "eth0", "10.0.2.2/24");
    add_v4(&mut r2, "Loopback0", "198.51.100.50/24");
    let (_, urpf_dp) = dp_from_models([("r1", r1), ("r2", r2)]);
    let strict_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Strict);
    let loose_cfg = UrpfConfig::new().with_interface_mode("r1", "eth0", UrpfMode::Loose);
    let spoof_start = StartLocation::interface("r1", "eth0");
    let spoof_flow = tcp_syn_flow(ip4("10.0.2.99"), ip4("198.51.100.50"), 40000, 443);
    let trace_urpf = |cfg| {
        TracerouteEngine::new(&urpf_dp)
            .with_ignore_filters(true)
            .with_urpf(cfg)
            .trace(&spoof_start, spoof_flow)
    };
    assert_trace_has!(trace_urpf(&strict_cfg), FlowDisposition::DeniedIn);
    let loose_traces = trace_urpf(&loose_cfg);
    assert_trace_has!(loose_traces, FlowDisposition::Accepted);
    assert!(loose_traces.iter().any(|t| {
        t.hops.iter().any(|h| {
            h.steps
                .iter()
                .any(|s| matches!(s, TraceHopStep::FilterSkipped { .. }))
        })
    }));

    let mut arena = BddArena::new();
    for (cfg, disp) in [
        (&strict_cfg, FlowDisposition::DeniedIn),
        (&loose_cfg, FlowDisposition::Accepted),
    ] {
        let sym = SymbolicReachabilityEngine::new(&urpf_dp)
            .with_ignore_filters(true)
            .with_urpf(cfg)
            .reachability(&mut arena, &spoof_start, BddArena::TRUE)
            .expect("symbolic uRPF");
        assert!(!sym.bdd_for(disp).is_false());
    }

    let (resolved_src, opt_traces) = TracerouteEngine::new(&urpf_dp).trace_with_optional_src(
        &loc("r1"),
        None,
        v4_ip(198, 51, 100, 50),
        6,
        40000,
        443,
    );
    assert!(resolved_src.is_some());
    assert_trace_has!(opt_traces, FlowDisposition::Accepted);

    // 3. #6186: InterfaceFilterContext concrete & symbolic
    let mut jr = NeutralConfig::new();
    for (ifn, cidr) in [("ge-0/0/0.0", "10.0.0.1/24"), ("ge-0/0/1.0", "10.0.1.1/24")] {
        add_acl_iface(&mut jr, ifn, cidr, "PROTECT_RE");
    }
    add_v4(&mut jr, "lo0.0", "192.0.2.1/32");
    let protect_acl = ipv4_acl(
        "PROTECT_RE",
        vec![
            AclLine {
                dst_ports: vec![PortRange::single(22)],
                ..acl_line(10, "allow-ssh", AclAction::Permit, IpProtocol::Tcp)
            },
            acl_line(20, "deny-all", AclAction::Deny, IpProtocol::Any),
        ],
    );
    jr.security_mut()
        .ipv4_acls
        .insert("PROTECT_RE", protect_acl.clone());
    let if_ctx = InterfaceFilterContext::new()
        .with_interface_group("ge-0/0/0.0", 10)
        .with_interface_group("ge-0/0/1.0", 20)
        .with_line_match(
            "PROTECT_RE",
            0,
            FilterInterfaceMatch::new().with_interface_group(10),
        );
    let ssh = tcp_syn_flow(ip4("10.0.0.2"), ip4("192.0.2.1"), 45000, 22);
    assert_eq!(
        test_filter_on_interface(&protect_acl, ssh, "ge-0/0/0.0", &if_ctx).action,
        AclAction::Permit
    );
    assert_eq!(
        test_filter_on_interface(&protect_acl, ssh, "ge-0/0/1.0", &if_ctx).action,
        AclAction::Deny
    );
    let _ = compile_acl_to_bdds_for_interface(&mut arena, &protect_acl, "ge-0/0/0.0", &if_ctx)
        .expect("compile_acl_to_bdds_for_interface");
    let (_, jr_dp) = dp_from_models([("jr1", jr)]);
    assert_trace_has!(
        TracerouteEngine::new(&jr_dp)
            .with_interface_filter_context(&if_ctx)
            .trace(&StartLocation::interface("jr1", "ge-0/0/0.0"), ssh),
        FlowDisposition::Accepted
    );
    let jr_sym = SymbolicReachabilityEngine::new(&jr_dp)
        .with_interface_filter_context(&if_ctx)
        .reachability(
            &mut arena,
            &StartLocation::interface("jr1", "ge-0/0/0.0"),
            BddArena::TRUE,
        )
        .expect("symbolic with_interface_filter_context");
    assert!(!jr_sym.bdd_for(FlowDisposition::Accepted).is_false());

    // 4. #5233 (PathConstraints) & #7511 (apply_ordered_preferences + witness_with_preferences)
    let client_loc = loc("client");
    let req_fw = PathConstraints::new().with_required_transit_node("fw");
    let forbid_fw = PathConstraints::new().with_forbidden_transit_node("fw");
    let sym_req = SymbolicReachabilityEngine::new(&nat_dp)
        .with_path_constraints(&req_fw)
        .reachability(&mut arena, &client_loc, BddArena::TRUE)
        .expect("req");
    assert!(!sym_req.bdd_for(FlowDisposition::Accepted).is_false());
    let sym_forbid = SymbolicReachabilityEngine::new(&nat_dp)
        .with_path_constraints(&forbid_fw)
        .reachability(&mut arena, &client_loc, BddArena::TRUE)
        .expect("forbid");
    let dst_server =
        HeaderSpace::encode_dst_ipv4_prefix(&mut arena, hs_v4(192, 168, 10, 20, 32)).expect("dst");
    assert!(
        arena
            .and(sym_forbid.bdd_for(FlowDisposition::Accepted), dst_server)
            .expect("and")
            .is_false()
    );

    let pref_tcp = HeaderSpace::encode_ip_protocol(&mut arena, 6).expect("tcp");
    let pref_443 =
        HeaderSpace::encode_dst_port_range(&mut arena, HsPortRange::single(443)).expect("443");
    assert!(
        sym_req
            .witness_with_preferences(&mut arena, FlowDisposition::Accepted, &[pref_tcp, pref_443])
            .expect("witness")
            .is_some()
    );
    let (v0, v1, v2) = (
        arena.literal(0, true).expect("v0"),
        arena.literal(1, false).expect("v1"),
        arena.literal(2, true).expect("v2"),
    );
    let v0_v1 = arena.and(v0, v1).expect("and");
    let (refined, evaluated) = arena
        .apply_ordered_preferences(v0_v1, &[v0.negate(), v2, v1], 3)
        .expect("apply_ordered_preferences");
    assert_eq!(evaluated, 2);
    let _ = is_singleton_flow(&arena, refined);
    let _ = select_representative_flow(
        &mut arena,
        sym_req.bdd_for(FlowDisposition::Accepted),
        &[pref_tcp],
    )
    .expect("select_rep");

    // 5. #8764: Large zone-count ZonePolicyIndex & ZonePolicyBddCache
    let mut big_fw = NeutralConfig::new();
    for i in 0..48_u16 {
        let (zname, ifname) = (format!("zone_{i}"), format!("eth{i}"));
        add_v4(&mut big_fw, &ifname, &format!("10.{}.0.1/24", i + 1));
        big_fw.security_mut().security_zones.insert(
            zname.clone(),
            SecurityZone::new(&zname).with_interface(&ifname),
        );
        if i > 0 {
            big_fw.security_mut().zone_policies.push(Arc::new(
                ZonePolicyRule::new(format!("allow_{i}"), AclAction::Permit)
                    .with_src_zone("zone_0")
                    .with_dst_zone(&zname)
                    .with_ip_protocol(IpProtocol::Tcp)
                    .with_dst_port(PortRange::single(443)),
            ));
        }
    }
    let idx = ZonePolicyIndex::from_config(&big_fw);
    assert_eq!(
        (idx.interface_zone("eth0"), idx.interface_zone("eth47")),
        (Some("zone_0"), Some("zone_47"))
    );
    let mut cache = ZonePolicyBddCache::new();
    assert!(
        !idx.compile_zone_policy_cached(&mut arena, &big_fw, "zone_0", "zone_1", None, &mut cache)
            .expect("cache")
            .permit_bdd
            .is_false()
    );
    let denied = idx
        .compile_zone_policy_cached(&mut arena, &big_fw, "zone_1", "zone_2", None, &mut cache)
        .expect("deny");
    assert!(denied.permit_bdd.is_false() && denied.deny_bdd.is_true());
}

pub(super) fn run_questions_wave3_suite_check() {
    use hier_config_ir::{
        AclLine, BgpProcess, DEFAULT_VRF, NeutralInterface, ResidualConfig, TunnelConfig,
    };

    let mut d_r1 = named_config("r1");
    add_v4(&mut d_r1, "GigabitEthernet0/0", "10.0.0.1/30");
    add_v4(&mut d_r1, "Loopback0", "10.10.0.1/24");
    d_r1.routing_mut()
        .static_routes
        .push(static_route_v4(v4(10, 20, 0, 10, 32), ip4("10.0.0.2")));
    let mut d_r2 = named_config("r2");
    add_acl_iface(
        &mut d_r2,
        "GigabitEthernet0/0",
        "10.0.0.2/30",
        "PROTECT_APP",
    );
    add_v4(&mut d_r2, "Loopback0", "10.20.0.10/32");
    d_r2.security_mut().ipv4_acls.insert(
        "PROTECT_APP",
        ipv4_acl(
            "PROTECT_APP",
            vec![
                AclLine {
                    src_prefix: Some(v4(10, 10, 0, 0, 24)),
                    dst_prefix: Some(v4(10, 20, 0, 10, 32)),
                    dst_ports: vec![PortRange::single(443)],
                    ..acl_line(10, "allow-https", AclAction::Permit, IpProtocol::Tcp)
                },
                acl_line(20, "deny-all", AclAction::Deny, IpProtocol::Any),
            ],
        ),
    );
    let (d_snap, d_dp) = dp_from_models([("r1", d_r1), ("r2", d_r2)]);
    let target = hc_v4().with_dst_ipv4(hs_v4(10, 20, 0, 10, 32));
    let allowed_https = hc_v4()
        .with_ip_protocol(6)
        .with_dst_port(HsPortRange::single(443))
        .with_src_ipv4(hs_v4(10, 10, 0, 0, 24))
        .with_dst_ipv4(hs_v4(10, 20, 0, 10, 32));
    let compliant_q = DestinationReachabilityQuestion::new(target.clone())
        .with_start_location(loc("r1"))
        .with_allowed_flow(allowed_https);
    assert!(compliant_q.is_compliant(&d_dp).expect("compliant"));
    let violation_q = DestinationReachabilityQuestion::new(target)
        .with_start_location(loc("r1"))
        .with_allowed_flow(
            hc_v4()
                .with_ip_protocol(6)
                .with_dst_port(HsPortRange::single(8443)),
        );
    assert!(!violation_q.is_compliant(&d_dp).expect("violation"));
    assert!(
        !violation_q
            .execute(&d_dp)
            .expect("violation table")
            .is_empty()
    );

    // #5053: TestFiltersQuestion::validate() & execute_checked()
    let bad_flow = Flow {
        dst_port: 443,
        ..flow(v4_ip(10, 0, 0, 1), v4_ip(10, 0, 0, 2))
    };
    let bad_q = TestFiltersQuestion::new(bad_flow);
    assert!(matches!(
        bad_q.validate(),
        Err(QuestionError::InvalidParameter(_))
    ));
    assert!(bad_q.execute_checked(&d_snap).is_err() && !bad_q.execute(&d_snap).is_empty());
    for proto in [6_u8, 17_u8, 132_u8] {
        assert!(
            TestFiltersQuestion::new(Flow {
                ip_protocol: proto,
                ..bad_flow
            })
            .execute_checked(&d_snap)
            .is_ok()
        );
    }

    // #2719: FileParseStatusQuestion with cloud loaders & SnapshotFileParseStatus
    let mut cloud_snap = snap_from_models([("r1", NeutralConfig::new())]);
    let _ = (
        load_aws_json_into_snapshot(&mut cloud_snap, r#"{"vpcs":[]}"#),
        load_azure_json_into_snapshot(&mut cloud_snap, r#"{"vnets":[]}"#),
        load_gcp_json_into_snapshot(&mut cloud_snap, r#"{"vpcs":[]}"#),
    );
    cloud_snap.record_file_parse_status(SnapshotFileParseStatus::passed(
        "aws/us-east-1/vpcs.json",
        "AWS",
        svec(&["vpc-1"]),
    ));
    cloud_snap.record_file_parse_status(SnapshotFileParseStatus::failed(
        "azure/bad.json",
        "AZURE",
        "unexpected EOF",
    ));
    assert!(FileParseStatusQuestion::new().execute(&cloud_snap).len() >= 3);
    assert_eq!(
        FileParseStatusQuestion::new()
            .with_nodes(svec(&["vpc-1"]))
            .execute(&cloud_snap)
            .len(),
        1
    );

    // #4187: BgpRibQuestion best_path indicator with ECMP
    let mut b_r1 = named_config("r1");
    add_v4(&mut b_r1, "Gig0/0", "10.0.12.1/30");
    add_v4(&mut b_r1, "Gig0/1", "10.0.13.1/30");
    let mut bgp1 = BgpProcess::new(65001)
        .with_router_id(ip4("1.1.1.1"))
        .with_maximum_paths(2);
    for peer_ip in ["10.0.12.2", "10.0.13.2"] {
        bgp1 = bgp1.with_neighbor(bgp_neighbor(peer_ip, 65002));
    }
    b_r1.routing_mut().bgp_processes.push(bgp1);
    let mk_peer = |name: &str, cidr: &str, rid: &str, peer: &str| {
        let mut c = named_config(name);
        add_v4(&mut c, "Gig0/0", cidr);
        add_v4(&mut c, "Loopback0", "10.99.0.1/24");
        c.routing_mut().bgp_processes.push(
            BgpProcess::new(65002)
                .with_router_id(ip4(rid))
                .with_network(pfx("10.99.0.0/24"))
                .with_neighbor(bgp_neighbor(peer, 65001)),
        );
        c
    };
    let (_, b_dp) = dp_from_models([
        ("r1", b_r1),
        ("r2", mk_peer("r2", "10.0.12.2/30", "2.2.2.2", "10.0.12.1")),
        ("r3", mk_peer("r3", "10.0.13.2/30", "3.3.3.3", "10.0.13.1")),
    ]);
    let b_rib = BgpRibQuestion::new()
        .with_nodes(svec(&["r1"]))
        .with_prefix(pfx("10.99.0.0/24"))
        .execute(&b_dp);
    let count_best = |val: bool| {
        b_rib
            .rows()
            .iter()
            .filter(|r| r.get("best_path").and_then(AnswerValue::as_bool) == Some(val))
            .count()
    };
    assert_eq!((count_best(true), count_best(false)), (1, 1));

    // #5829 & #2646: InterfacePropertiesQuestion & BgpPeerConfigurationQuestion
    let mut sw = named_config("sw1");
    for name in [
        "GigabitEthernet0/0",
        "Port-Channel1",
        "ae0",
        "Null0",
        "Loopback0",
        "lo0.0",
        "Vlan100",
        "irb.10",
        "Tunnel0",
        "GigabitEthernet0/0.100",
        "ae0.10",
    ] {
        let mut iface = NeutralInterface::new(name);
        if name == "Loopback0" {
            iface.l3_mut().ipv4_addresses.push(v4(1, 1, 1, 1, 32));
        } else if name == "GigabitEthernet0/0" {
            iface.l3_mut().ipv4_addresses.push(v4(10, 0, 0, 1, 30));
        } else if name == "Tunnel0" {
            iface.tunnel = Some(Box::new(TunnelConfig::default()));
        }
        sw.interfaces.insert(name.into(), iface);
    }
    let mut exp_n = bgp_neighbor("2.2.2.2", 65001);
    exp_n.update_source = Some("Loopback0".into());
    sw.routing_mut().bgp_processes.push(
        BgpProcess::new(65001)
            .with_neighbor(exp_n)
            .with_neighbor(bgp_neighbor("10.0.0.2", 65002)),
    );
    let sw_snap = snap_from_models([("sw1", sw)]);
    assert_eq!(
        InterfacePropertiesQuestion::new().execute(&sw_snap).len(),
        11
    );
    assert_eq!(
        BgpPeerConfigurationQuestion::new().execute(&sw_snap).len(),
        2
    );

    // #8653: Catalyst system-cpp-* CoPP ACLs
    let mut cat = named_config("cat9300");
    cat.management_mut().copp.host_protect_acl_v4 = Some("system-cpp-police-data".into());
    let mut gi1 = NeutralInterface::new("GigabitEthernet1/0/1");
    gi1.security_mut().ingress_ipv4_acl = Some("MISSING_CUSTOM_ACL".into());
    cat.interfaces.insert(gi1.name.clone(), gi1);
    let cat_snap = snap_from_models([("cat9300", cat)]);
    assert_eq!(
        UndefinedReferencesQuestion::new().execute(&cat_snap).len(),
        1
    );
    let _ = (
        ReferencedStructuresQuestion::new().execute(&cat_snap),
        InitIssuesQuestion::new().execute(&cat_snap),
    );

    // #8926: F5 BIG-IP net trunk structure hygiene
    let mut tree = Tree::new(Driver::for_platform(Platform::Generic));
    for (top, children) in [
        ("net trunk /Common/trunk1 {", &["1.1"][..]),
        ("net trunk /Common/unused_trunk {", &["1.3"][..]),
        (
            "net vlan /Common/external {",
            &["/Common/trunk1 {", "/Common/ghost_trunk {", "1.4 {"][..],
        ),
    ] {
        let p = tree.add_child(tree.root, top, false, false).expect("top");
        let ifs = tree
            .add_child(p, "interfaces {", false, false)
            .expect("ifs");
        for &c in children {
            tree.add_child(ifs, c, false, false).expect("child");
        }
    }
    let f5_snap = NetworkSnapshot::new().with_device(
        "f5-lb1",
        NeutralDeviceConfig::new(
            named_config("f5-lb1"),
            ResidualConfig {
                source_platform: Some(Platform::Generic),
                tree: Box::new(tree),
                dormant_roots: BTreeSet::new(),
            },
        ),
    );
    assert!(DefinedStructuresQuestion::new().execute(&f5_snap).len() >= 2);
    assert_eq!(UnusedStructuresQuestion::new().execute(&f5_snap).len(), 1);
    assert_eq!(
        UndefinedReferencesQuestion::new().execute(&f5_snap).len(),
        1
    );
    assert!(ReferencedStructuresQuestion::new().execute(&f5_snap).len() >= 2);
}
