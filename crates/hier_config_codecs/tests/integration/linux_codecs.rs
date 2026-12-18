//! Comprehensive parser, emitter, and error-path tests for Linux network stack
//! (`ip addr/route/rule/netns`, `iptables-save`, `nftables`, `tc` qdisc/class/filter).
//!
//! All test addresses use RFC 5737 / RFC 3849 documentation prefixes.

use hier_config_codecs::{
    emit_linux_network_config, format_tc_rate, parse_dscp_value, parse_linux_network_config,
    parse_tc_rate_bps,
};
use hier_config_ir::{IpProtocol, LinuxTrafficControl, TcQdiscKind};

#[test]
fn all_qdisc_kinds_and_routes_roundtrip() {
    for kind in [
        TcQdiscKind::Htb,
        TcQdiscKind::Tbf,
        TcQdiscKind::FqCodel,
        TcQdiscKind::Prio,
        TcQdiscKind::Netem,
        TcQdiscKind::Ingress,
        TcQdiscKind::Clsact,
        TcQdiscKind::Sfq,
    ] {
        assert_ne!(kind.as_str(), "");
    }
    assert!(LinuxTrafficControl::default().is_empty());

    let cfg = "\
ip -4 addr add 192.0.2.1/24 dev eth0
ip -6 addr add 2001:db8::1/64 dev eth0
ip -n vrf_red addr add 198.51.100.1/24 dev eth1
ip link set dev eth0 up
ip link set eth2 master vrf_red
ip route add 198.51.100.0/24 via 192.0.2.254 metric 100
ip route add 203.0.113.0/24 dev eth0
ip route add blackhole 203.0.113.128/25
ip route add default via 2001:db8::ffff
ip rule add pref 10 from 192.0.2.0/24 to 198.51.100.0/24 lookup main
tc qdisc add dev eth0 root handle 1: prio
tc qdisc add dev eth0 parent 1:1 handle 10: tbf
tc qdisc add dev eth0 parent 1:2 handle 20: sfq
tc qdisc add dev eth0 parent 1:3 handle 30: netem delay 2s loss 5%
tc qdisc add dev eth1 ingress
";
    let model = parse_linux_network_config(cfg).expect("valid config");
    assert_eq!(model.neutral.routing.static_routes.len(), 4);
    let tc = &model
        .vendor_ext
        .as_deref()
        .expect("vendor_ext")
        .data()
        .linux_tc;
    assert_eq!(tc.qdiscs.len(), 5);
    assert_eq!(tc.qdiscs[3].delay_ms, Some(2000));
    assert_eq!(tc.qdiscs[3].loss_pct_x100, Some(500));

    let emitted = emit_linux_network_config(&model);
    assert!(emitted.contains("2001:db8::1/64"));
    assert!(emitted.contains("ip route add blackhole 203.0.113.128/25"));
    assert!(emitted.contains("tc qdisc add dev eth1 ingress"));
    assert!(emitted.contains("loss 5%"));
    assert!(emitted.contains("tbf"));
    assert!(emitted.contains("sfq"));
    assert!(emitted.contains("prio"));
}

#[test]
fn iptables_and_nftables_all_matchers_and_actions() {
    let cfg = "\
*mangle
-A PREROUTING -i eth0 -s 192.0.2.0/24 -d 198.51.100.0/24 -p udp --sport 1000-2000 --dport 5060 -m dscp --dscp 0 -m mark --mark 0x0 -j DSCP --set-dscp ef
-A PREROUTING -s 192.0.2.5 -p icmp -j MARK --set-mark 7
COMMIT
*nat
-A PREROUTING -i eth0 -d 198.51.100.50/32 -j DNAT --to-destination 203.0.113.50:8080
-A POSTROUTING -o eth1 -s 192.0.2.0/24 -j MASQUERADE
COMMIT
*filter
-A INPUT -i eth0 -s 192.0.2.10/32 -p tcp --dport 22 -j DROP
COMMIT
table inet mangle_tbl {
  chain prerouting {
    iifname \"eth0\" ip saddr 192.0.2.0/24 ip daddr 198.51.100.0/24 ip dscp cs0 udp sport 5000 meta mark 0x0 ip dscp set ef
    oifname \"eth1\" ip saddr 192.0.2.0/24 snat to 203.0.113.1
    iifname \"eth0\" tcp dport 443 accept
  }
}
";
    let model = parse_linux_network_config(cfg).expect("valid iptables+nft");
    let mangle = &model
        .vendor_ext
        .as_deref()
        .expect("vendor_ext")
        .data()
        .linux_mangle_rules;
    assert_eq!(mangle.len(), 3);
    assert_eq!(mangle[0].set_dscp, Some(46));
    assert_eq!(model.neutral.nat_rules().len(), 3);
    assert!(
        model
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("iptables_input"))
    );
    assert!(
        model
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("nft_prerouting"))
    );

    let emitted = emit_linux_network_config(&model);
    assert!(emitted.contains("-j DSCP --set-dscp 46"));
    assert!(emitted.contains("--sport 1000-2000"));
    assert!(emitted.contains("-j DNAT --to-destination 203.0.113.50"));
    assert!(emitted.contains("-j SNAT --to-source 203.0.113.1"));
}

#[test]
fn tc_filter_u32_fw_and_all_actions_roundtrip() {
    let cfg = "\
tc filter add dev eth0 parent ffff: protocol ip pref 5 flower src_ip 192.0.2.0/24 dst_ip 198.51.100.0/24 ip_proto tcp src_port 1024-65535 dst_port 443 ip_tos 0xb8/0xfc fwmark 0x5 action set_dscp 34 action nat egress 192.0.2.0/24 203.0.113.5
tc filter add dev eth0 egress protocol ip pref 10 handle 0x7 fw flowid 1:10
tc filter add dev eth0 egress protocol ip pref 15 u32 match ip src 192.0.2.0/24 match ip dst 198.51.100.0/24 match ip protocol 6 0xff match ip sport 80 0xffff match ip dport 443 0xffff match ip dsfield 0xb8 0xfc match mark 0x9 0xff action police rate 500kbps burst 16k continue
tc filter add dev eth0 ingress protocol ip pref 20 flower ip_proto igmp action gact drop
";
    let model = parse_linux_network_config(cfg).expect("valid tc filters");
    let tc = &model
        .vendor_ext
        .as_deref()
        .expect("vendor_ext")
        .data()
        .linux_tc;
    assert_eq!(tc.filters.len(), 4);
    assert_eq!(tc.filters[0].matcher.dscp, Some(46));
    assert_eq!(tc.filters[1].matcher.fwmark, Some(7));
    assert_eq!(tc.filters[2].matcher.protocol, Some(IpProtocol::Tcp));
    assert_eq!(tc.filters[2].matcher.dscp, Some(46));
    assert_eq!(tc.filters[3].matcher.protocol, Some(IpProtocol::Igmp));

    let emitted = emit_linux_network_config(&model);
    assert!(emitted.contains("action set_dscp 34"));
    assert!(emitted.contains("action nat egress 0.0.0.0/0 203.0.113.5"));
    assert!(emitted.contains("conform-exceed continue"));
    assert!(emitted.contains("ip_proto igmp"));
    assert!(emitted.contains("ip_tos 0xb8/0xfc"));
}

#[test]
fn dscp_rates_and_error_paths() {
    for (name, val) in [
        ("cs1", 8),
        ("af11", 10),
        ("af12", 12),
        ("af13", 14),
        ("cs2", 16),
        ("af21", 18),
        ("af22", 20),
        ("af23", 22),
        ("cs3", 24),
        ("af31", 26),
        ("af32", 28),
        ("af33", 30),
        ("cs4", 32),
        ("af42", 36),
        ("af43", 38),
        ("cs5", 40),
        ("cs7", 56),
        ("0x2e", 46),
        ("46", 46),
    ] {
        assert_eq!(parse_dscp_value(name), Some(val));
    }
    assert_eq!(parse_dscp_value("64"), None);
    assert_eq!(parse_tc_rate_bps("10gbps"), Some(10_000_000_000));
    assert_eq!(parse_tc_rate_bps("10mbps"), Some(10_000_000));
    assert_eq!(parse_tc_rate_bps("500bps"), Some(500));
    assert_eq!(parse_tc_rate_bps("500bit"), Some(500));
    assert_eq!(parse_tc_rate_bps("42"), Some(42));
    assert_eq!(format_tc_rate(0), "0bit");

    for bad in [
        "ip -n",
        "ip netns exec",
        "ip addr add",
        "ip addr add not_an_ip dev eth0",
        "ip addr add 192.0.2.1/24",
        "ip route add",
        "ip route add 192.0.2.0/24 via bad_ip",
        "ip route add 192.0.2.0/24",
        "ip rule add pref bad lookup main",
        "ip rule add pref 10 from 192.0.2.0/24",
        "tc qdisc add root htb",
        "tc qdisc add dev eth0 root unknown_qdisc",
        "tc class add dev eth0 parent 1: htb rate 10mbit",
        "tc class add dev eth0 parent 1: classid 1:1 htb rate badrate",
        "tc filter add ingress flower action drop",
        "tc filter add dev eth0 ingress flower action mirred egress redirect",
        "tc filter add dev eth0 ingress flower action nat bogus 192.0.2.1 198.51.100.1",
        "tc filter add dev eth0 ingress flower action skbedit mark notanum",
        "tc filter add dev eth0 ingress flower action set_dscp 99",
        "tc filter add dev eth0 ingress flower action police drop",
        "*mangle\n-A PREROUTING -j MARK --set-mark badmark\nCOMMIT",
        "*nat\n-A PREROUTING -j DNAT --to-destination bad_ip\nCOMMIT",
        "nft add rule ip nat prerouting dnat to bad_ip",
    ] {
        let err = parse_linux_network_config(bad).expect_err(&format!("expected error for: {bad}"));
        assert_ne!(err.to_string(), "");
    }
}
