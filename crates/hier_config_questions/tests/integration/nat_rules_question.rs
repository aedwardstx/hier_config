//! Tests for IPv4/IPv6/NAT64/NAT66 + L4 port-forwarding `NatRule` modeling,
//! `apply_concrete_nat`, and topology-wide `NatRulesQuestion`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hier_config_codecs::lower_tree_model_only_ref;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{Flow, TcpFlags, apply_concrete_nat};
use hier_config_ir::{
    DEFAULT_VRF, IpPrefix, Ipv4Prefix, Ipv6Prefix, LoadBalancerPool, NatDirection, NatKind,
    NatRule, NeutralConfig, NeutralDeviceConfig, PoolMember, ResidualConfig, VirtualServer,
};
use hier_config_questions::NatRulesQuestion;
use hier_config_topology::NetworkSnapshot;

fn v4(s: &str) -> IpPrefix {
    IpPrefix::V4(s.parse::<Ipv4Prefix>().expect("valid ipv4 prefix"))
}

fn v6(s: &str) -> IpPrefix {
    IpPrefix::V6(s.parse::<Ipv6Prefix>().expect("valid ipv6 prefix"))
}

#[test]
fn concrete_nat_supports_port_forwarding_nat66_and_nat64() {
    let mut cfg = NeutralConfig::new();
    cfg.nat_rules.extend([
        NatRule {
            name: "dnat-https-portfwd".into(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some(v4("203.0.113.44/32")),
            translated_prefix: Some(v4("10.20.0.10/32")),
            ip_protocol: Some(6),
            match_port: Some(443),
            translated_port: Some(8443),
            pool_name: None,
            interface: Some("wan1".into()),
            vrf: None,
            overload: true,
            match_route_map: None,
            reversible: false,
        },
        NatRule {
            name: "dnat-nat66".into(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some(v6("2001:db8:e000::/64")),
            translated_prefix: Some(v6("fd00:10::/64")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
        NatRule {
            name: "dnat-nat64".into(),
            direction: NatDirection::Destination,
            kind: NatKind::Static,
            match_acl: None,
            match_prefix: Some(v6("64:ff9b::/96")),
            translated_prefix: Some(v4("0.0.0.0/0")),
            ip_protocol: None,
            match_port: None,
            translated_port: None,
            pool_name: None,
            interface: None,
            vrf: None,
            overload: false,
            match_route_map: None,
            reversible: false,
        },
    ]);

    // 1. L4 port-forwarding matches TCP/443 and rewrites IP + dst_port to 8443.
    let tcp_443 = Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)),
        ip_protocol: 6,
        src_port: 55000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let res = apply_concrete_nat(
        &cfg,
        DEFAULT_VRF,
        Some("wan1"),
        NatDirection::Destination,
        tcp_443,
    )
    .expect("port-forward match");
    assert_eq!(res.translated_ip, IpAddr::V4(Ipv4Addr::new(10, 20, 0, 10)));
    assert_eq!(res.flow.dst_port, 8443);

    // Wrong port (TCP/80) does not match TCP/443 port-forward rule.
    let mut tcp_80 = tcp_443;
    tcp_80.dst_port = 80;
    assert!(
        apply_concrete_nat(
            &cfg,
            DEFAULT_VRF,
            Some("wan1"),
            NatDirection::Destination,
            tcp_80
        )
        .is_none()
    );

    // 2. NAT66 prefix translation preserves interface-ID bits.
    let v6_flow = Flow {
        src_ip: IpAddr::V6("2001:db8:1::1".parse::<Ipv6Addr>().expect("v6")),
        dst_ip: IpAddr::V6("2001:db8:e000::abcd".parse::<Ipv6Addr>().expect("v6")),
        ip_protocol: 6,
        src_port: 55000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let nat66 = apply_concrete_nat(&cfg, DEFAULT_VRF, None, NatDirection::Destination, v6_flow)
        .expect("nat66 match");
    assert_eq!(
        nat66.translated_ip,
        IpAddr::V6("fd00:10::abcd".parse::<Ipv6Addr>().expect("v6"))
    );

    // 3. NAT64 extracts embedded IPv4 address from 64:ff9b::c633:640a (198.51.100.10).
    let nat64_flow = Flow {
        src_ip: IpAddr::V6("2001:db8:1::1".parse::<Ipv6Addr>().expect("v6")),
        dst_ip: IpAddr::V6("64:ff9b::c633:640a".parse::<Ipv6Addr>().expect("v6")),
        ip_protocol: 6,
        src_port: 55000,
        dst_port: 443,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    };
    let nat64 = apply_concrete_nat(
        &cfg,
        DEFAULT_VRF,
        None,
        NatDirection::Destination,
        nat64_flow,
    )
    .expect("nat64 match");
    assert_eq!(
        nat64.translated_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
    );
}

#[test]
fn nat_rules_question_queries_all_dnats_and_deduplicates_virtual_servers() {
    // Device 1: FortiOS firewall with port-forwarding VIP (produces both NatRule + same-named VirtualServer)
    let fgt_cfg = concat!(
        "config system global\n",
        "    set hostname \"fgt-01\"\n",
        "end\n",
        "config firewall vip\n",
        "    edit \"WEB_VIP\"\n",
        "        set extip 203.0.113.44\n",
        "        set mappedip \"10.20.0.10\"\n",
        "        set extintf \"wan1\"\n",
        "        set portforward enable\n",
        "        set protocol tcp\n",
        "        set extport 443\n",
        "        set mappedport 8443\n",
        "    next\n",
        "end\n",
    );
    let fgt_tree = Tree::from_str(Platform::FortinetFortios, fgt_cfg).expect("parse fgt");
    let fgt_model = lower_tree_model_only_ref(&fgt_tree).expect("lower fgt");

    // Device 2: Cisco IOS router with static TCP port-forward DNAT + SNAT
    let ios_cfg = concat!(
        "hostname ios-edge-01\n",
        "ip nat inside source static 10.0.0.5 198.51.100.5\n",
        "ip nat outside source static tcp 10.50.0.10 8080 198.51.100.50 80\n",
    );
    let ios_tree = Tree::from_str(Platform::CiscoIos, ios_cfg).expect("parse ios");
    let ios_model = lower_tree_model_only_ref(&ios_tree).expect("lower ios");

    // Device 3: Standalone load balancer with a VirtualServer + NAT64 rule
    let mut lb_model = NeutralConfig::new();
    lb_model.hostname = Some("lb-01".into());
    let mut pool = LoadBalancerPool::new("APP_POOL");
    pool.members.push(PoolMember::new(
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 10)),
        8443,
    ));
    lb_model.lb_pools.insert("APP_POOL".into(), pool);
    let mut vs = VirtualServer::new(
        "APP_VIP",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)),
        "APP_POOL",
    );
    vs.protocol = Some(6);
    vs.vip_port = Some(443);
    lb_model.virtual_servers.insert("APP_VIP".into(), vs);
    lb_model.nat_rules.push(NatRule {
        name: "nat64-gw".into(),
        direction: NatDirection::Destination,
        kind: NatKind::Static,
        match_acl: None,
        match_prefix: Some(v6("64:ff9b::/96")),
        translated_prefix: Some(v4("192.0.2.0/24")),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: None,
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });

    let snap = NetworkSnapshot::new()
        .with_device(
            "fgt-01",
            NeutralDeviceConfig::new(fgt_model, ResidualConfig::default()),
        )
        .with_device(
            "ios-edge-01",
            NeutralDeviceConfig::new(ios_model, ResidualConfig::default()),
        )
        .with_device(
            "lb-01",
            NeutralDeviceConfig::new(lb_model, ResidualConfig::default()),
        );

    // Query all DNATs across the entire topology (including standalone LB VIPs, without duplicating FortiOS WEB_VIP).
    let dnats = NatRulesQuestion::new()
        .with_direction(NatDirection::Destination)
        .execute(&snap);
    assert_eq!(
        dnats.len(),
        4,
        "expected fgt WEB_VIP, ios portfwd, lb nat64-gw, lb APP_VIP"
    );

    // FortiOS WEB_VIP should appear once (from nat_rule, with ports 443 -> 8443)
    let web_vip_rows: Vec<_> = dnats
        .iter()
        .filter(|r| r.get("name").and_then(|v| v.as_str()) == Some("WEB_VIP"))
        .collect();
    assert_eq!(web_vip_rows.len(), 1);
    assert_eq!(
        web_vip_rows[0].get("source").and_then(|v| v.as_str()),
        Some("nat_rule")
    );
    assert_eq!(
        web_vip_rows[0].get("match_port").and_then(|v| v.as_u64()),
        Some(443)
    );
    assert_eq!(
        web_vip_rows[0]
            .get("translated_port")
            .and_then(|v| v.as_u64()),
        Some(8443)
    );

    // LB APP_VIP appears as source="virtual_server"
    let app_vip = dnats
        .iter()
        .find(|r| r.get("name").and_then(|v| v.as_str()) == Some("APP_VIP"))
        .expect("APP_VIP row");
    assert_eq!(
        app_vip.get("source").and_then(|v| v.as_str()),
        Some("virtual_server")
    );
    assert_eq!(
        app_vip.get("translated_port").and_then(|v| v.as_u64()),
        Some(8443)
    );

    // NAT64 row classified as address_family="nat64"
    let nat64 = dnats
        .iter()
        .find(|r| r.get("name").and_then(|v| v.as_str()) == Some("nat64-gw"))
        .expect("nat64-gw row");
    assert_eq!(
        nat64.get("address_family").and_then(|v| v.as_str()),
        Some("nat64")
    );

    // Excluding virtual servers drops only APP_VIP (3 rows remain)
    let dnats_no_vs = NatRulesQuestion::new()
        .with_direction(NatDirection::Destination)
        .with_include_virtual_servers(false)
        .execute(&snap);
    assert_eq!(dnats_no_vs.len(), 3);

    // Unfiltered query includes the IOS SNAT rule as well (5 rows total)
    let all = NatRulesQuestion::new().execute(&snap);
    assert_eq!(all.len(), 5);
}
