//! Integration tests for Linux network stack (`ip addr/route/rule/netns`,
//! `iptables-save`, `nftables`) and Linux Traffic Control (`tc` qdisc/class/filter
//! packet-fate actions and `QoS` classification).
//!
//! All test addresses use RFC 5737 documentation prefixes (`192.0.2.0/24`,
//! `198.51.100.0/24`, `203.0.113.0/24`).

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{
    emit_linux_network_config, format_tc_rate, parse_dscp_value, parse_linux_network_config,
    parse_tc_rate_bps,
};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, StartLocation, TcpFlags, TraceHopStep, TracerouteEngine,
    classify_tc_qos,
};
use hier_config_ir::{
    LinuxRuleAction, NatDirection, NeutralDeviceConfig, TcAction, TcDirection, TcQdiscKind,
};
use hier_config_topology::NetworkSnapshot;

const fn tcp_flow(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 6,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::from_bits(TcpFlags::SYN),
    }
}

const fn udp_flow(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 17,
        src_port: sport,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

fn add_device(snapshot: &mut NetworkSnapshot, name: &str, mut dev: NeutralDeviceConfig) {
    dev.neutral.system.hostname = Some(name.to_string());
    snapshot.devices_mut().insert(name.to_string(), dev);
}

fn build_multi_table_dataplane() -> (NeutralDeviceConfig, Dataplane) {
    let r1_cfg = "\
# Interfaces
ip addr add 192.0.2.1/24 dev eth0
ip addr add 198.51.100.1/30 dev eth1
ip addr add 203.0.113.1/30 dev eth2
# Routes
ip route add default via 198.51.100.2 dev eth1
ip route add default via 203.0.113.2 dev eth2 table wan2
# Policy rules
ip rule add pref 50 from 192.0.2.250/32 blackhole
ip rule add pref 60 from 192.0.2.251/32 unreachable
ip rule add pref 100 fwmark 0x10 iif eth0 lookup wan2
ip rule add pref 200 from all lookup main
# Netfilter mangle + nat + filter
*mangle
:PREROUTING ACCEPT [0:0]
-A PREROUTING -i eth0 -s 192.0.2.0/24 -p tcp --dport 443 -j MARK --set-mark 0x10
COMMIT
*nat
-A POSTROUTING -o eth2 -s 192.0.2.0/24 -j SNAT --to-source 203.0.113.1
COMMIT
*filter
-A FORWARD -i eth0 -s 192.0.2.0/24 -j ACCEPT
COMMIT
";
    let r1 = parse_linux_network_config(r1_cfg).expect("valid Linux config");
    let isp1 = parse_linux_network_config(
        "ip addr add 198.51.100.2/30 dev eth0\nip addr add 198.51.100.100/32 dev lo\n",
    )
    .expect("isp1");
    let isp2 = parse_linux_network_config(
        "ip addr add 203.0.113.2/30 dev eth0\nip addr add 198.51.100.100/32 dev lo\n",
    )
    .expect("isp2");

    let mut snap = NetworkSnapshot::new();
    add_device(&mut snap, "r1", r1.clone());
    add_device(&mut snap, "isp1", isp1);
    add_device(&mut snap, "isp2", isp2);
    (r1, Dataplane::from_snapshot(&snap))
}

#[test]
fn iptables_mangle_mark_and_ip_rule_roundtrip_and_routing() {
    let (r1, dp) = build_multi_table_dataplane();
    let r1_ext = r1.vendor_ext.as_deref().expect("linux ext").data();
    assert_eq!(r1_ext.linux_policy_rules.len(), 4);
    assert_eq!(r1_ext.linux_mangle_rules.len(), 1);
    assert_eq!(r1.neutral.nat_rules().len(), 1);

    let emitted = emit_linux_network_config(&r1);
    assert!(emitted.contains("ip rule add pref 100 fwmark 0x10 iif eth0 lookup wan2"));
    assert!(emitted.contains("-j MARK --set-mark 0x10"));
    assert!(emitted.contains("ip route add 0.0.0.0/0 via 203.0.113.2 dev eth2 table wan2"));
    let reparsed = parse_linux_network_config(&emitted).expect("emitted config reparses");
    assert_eq!(
        reparsed
            .vendor_ext
            .as_deref()
            .expect("linux ext")
            .data()
            .linux_policy_rules
            .len(),
        4
    );

    // HTTPS flow -> marked 0x10 -> lookup wan2 -> isp2 + SNAT.
    let https = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 100),
        50000,
        443,
    );
    let https_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), https);
    assert_eq!(https_traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(https_traces[0].hops[1].node, "isp2");
    assert!(https_traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::LinuxPolicyRuleMatched { priority: 100, table: Some(t) } if t == "wan2"
    )));
    assert!(https_traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Transformed {
            direction: NatDirection::Source,
            ..
        }
    )));
}

#[test]
fn ip_rule_fallback_blackhole_and_unreachable() {
    let (_, dp) = build_multi_table_dataplane();

    // Unmarked HTTP -> falls through to main -> isp1.
    let http = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 100),
        50001,
        80,
    );
    let http_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), http);
    assert_eq!(http_traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(http_traces[0].hops[1].node, "isp1");

    // Blackhole -> NullRouted.
    let bh = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 250),
        Ipv4Addr::new(198, 51, 100, 100),
        50002,
        443,
    );
    let bh_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), bh);
    assert_eq!(bh_traces[0].disposition, FlowDisposition::NullRouted);

    // Unreachable -> NoRoute.
    let unreach = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 251),
        Ipv4Addr::new(198, 51, 100, 100),
        50003,
        443,
    );
    let unreach_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), unreach);
    assert_eq!(unreach_traces[0].disposition, FlowDisposition::NoRoute);
}

fn build_tc_flower_dataplane() -> (NeutralDeviceConfig, Dataplane) {
    let r1_cfg = "\
ip addr add 192.0.2.1/24 dev eth0
ip addr add 198.51.100.1/24 dev eth1
ip addr add 203.0.113.1/24 dev eth2
ip route add 203.0.113.20/32 via 203.0.113.2 dev eth2
ip route add 198.51.100.99/32 via 203.0.113.2 dev eth2 table alt_vrf
ip rule add pref 100 fwmark 0x20 lookup alt_vrf
tc qdisc add dev eth0 clsact
tc filter add dev eth0 ingress protocol ip pref 10 flower ip_proto tcp dst_port 23 action drop
tc filter add dev eth0 ingress protocol ip pref 20 flower ip_proto udp dst_port 514 action mirred egress redirect dev eth2
tc filter add dev eth0 ingress protocol ip pref 30 flower dst_ip 198.51.100.50/32 action nat ingress 198.51.100.50/32 203.0.113.20
tc filter add dev eth0 ingress protocol ip pref 40 flower ip_proto tcp dst_port 8443 action skbedit mark 0x20
";
    let r1 = parse_linux_network_config(r1_cfg).expect("valid tc config");
    let peer2 = parse_linux_network_config(
        "ip addr add 203.0.113.2/24 dev eth0\n\
         ip addr add 203.0.113.20/32 dev lo\n\
         ip addr add 198.51.100.99/32 dev lo\n\
         ip addr add 198.51.100.77/32 dev lo\n",
    )
    .expect("peer2");

    let mut snap = NetworkSnapshot::new();
    add_device(&mut snap, "r1", r1.clone());
    add_device(&mut snap, "peer2", peer2);
    (r1, Dataplane::from_snapshot(&snap))
}

#[test]
fn tc_flower_drop_and_mirred_redirect() {
    let (r1, dp) = build_tc_flower_dataplane();
    let r1_tc = &r1.vendor_ext.as_deref().expect("linux ext").data().linux_tc;
    assert_eq!(r1_tc.qdiscs[0].kind, TcQdiscKind::Clsact);
    assert_eq!(r1_tc.filters.len(), 4);

    let emitted = emit_linux_network_config(&r1);
    assert!(emitted.contains("tc qdisc add dev eth0 clsact"));
    assert!(emitted.contains("action drop"));
    assert!(emitted.contains("action mirred egress redirect dev eth2"));

    let telnet = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 10),
        40000,
        23,
    );
    let drop_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), telnet);
    assert_eq!(drop_traces[0].disposition, FlowDisposition::DeniedIn);
    assert!(drop_traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::TcDropped {
            direction: TcDirection::Ingress,
            priority: 10,
            ..
        }
    )));

    let syslog = udp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 77),
        50514,
        514,
    );
    let redir_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), syslog);
    assert_eq!(redir_traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(redir_traces[0].hops[1].node, "peer2");
    assert!(redir_traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::TcRedirected { target_iface, .. } if target_iface == "eth2"
    )));
}

#[test]
fn tc_flower_nat_and_skbedit_mark() {
    let (_, dp) = build_tc_flower_dataplane();

    let nat_flow = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 50),
        40001,
        8080,
    );
    let nat_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), nat_flow);
    assert_eq!(nat_traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(nat_traces[0].hops[1].node, "peer2");
    assert!(nat_traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Transformed {
            direction: NatDirection::Destination,
            translated_ip,
            ..
        } if *translated_ip == IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))
    )));

    let marked = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 99),
        40002,
        8443,
    );
    let mark_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), marked);
    assert_eq!(mark_traces[0].disposition, FlowDisposition::Accepted);
    assert_eq!(mark_traces[0].hops[1].node, "peer2");
    assert!(mark_traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::LinuxPolicyRuleMatched { priority: 100, table: Some(t) } if t == "alt_vrf"
    )));
}

#[test]
fn tc_htb_fq_codel_qos_classification_and_egress_traceroute() {
    let cfg = "\
ip addr add 192.0.2.1/24 dev eth0
ip addr add 198.51.100.1/24 dev eth1
tc qdisc add dev eth1 root handle 1: htb default 30
tc class add dev eth1 parent 1: classid 1:1 htb rate 1gbit ceil 1gbit
tc class add dev eth1 parent 1:1 classid 1:10 htb rate 100mbit ceil 200mbit prio 1
tc class add dev eth1 parent 1:1 classid 1:30 htb rate 50mbit ceil 1gbit prio 3
tc qdisc add dev eth1 parent 1:10 handle 10: fq_codel
tc qdisc add dev eth1 parent 1:30 handle 30: fq_codel
tc filter add dev eth1 parent 1: protocol ip pref 10 flower dscp ef flowid 1:10
tc filter add dev eth1 parent 1: protocol ip pref 20 u32 match ip dport 22 0xffff flowid 1:10
";
    let model = parse_linux_network_config(cfg).expect("valid htb+fq_codel config");

    let voip = udp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        16384,
        16384,
    );
    let ef_dscp = parse_dscp_value("ef").expect("EF = 46");
    let qos_ef = classify_tc_qos(&model, "eth1", voip, ef_dscp, 0).expect("qos classified");
    assert_eq!(qos_ef.qdisc, "htb");
    assert_eq!(qos_ef.leaf_qdisc.as_deref(), Some("fq_codel"));
    assert_eq!(qos_ef.class_handle.as_deref(), Some("1:10"));
    assert_eq!(qos_ef.rate_bps, Some(100_000_000));
    assert_eq!(qos_ef.priority, Some(1));

    let bulk = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        51000,
        80,
    );
    let qos_be = classify_tc_qos(&model, "eth1", bulk, 0, 0).expect("default class");
    assert_eq!(qos_be.class_handle.as_deref(), Some("1:30"));

    let mut snap = NetworkSnapshot::new();
    add_device(&mut snap, "r1", model);
    let dp = Dataplane::from_snapshot(&snap);
    let traces = TracerouteEngine::new(&dp).trace_with_dscp(
        &StartLocation::interface("r1", "eth0"),
        voip,
        ef_dscp,
    );
    assert_eq!(traces[0].disposition, FlowDisposition::DeliveredToSubnet);
    assert!(traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::TcClassified {
            interface,
            class_handle
        } if interface == "eth1" && class_handle == "1:10"
    )));
}

#[test]
fn netns_netem_and_police_roundtrip() {
    let snippet = "\
ip netns add tenant_a
ip netns exec tenant_a ip addr add 192.0.2.1/24 dev eth0
ip link set dev eth1 down
tc qdisc add dev eth0 root handle 1: netem delay 25ms loss 1.5%
tc filter add dev eth0 egress protocol ip pref 5 flower src_ip 192.0.2.0/24 action police rate 10mbit conform-exceed drop
";
    let model = parse_linux_network_config(snippet).expect("valid netns+netem snippet");
    assert!(model.neutral.vrfs.contains_key("tenant_a"));
    assert_eq!(model.neutral.interfaces["eth0"].vrf(), Some("tenant_a"));
    assert!(!model.neutral.interfaces["eth1"].is_enabled());
    let tc = &model
        .vendor_ext
        .as_deref()
        .expect("linux ext")
        .data()
        .linux_tc;
    assert_eq!(tc.qdiscs[0].kind, TcQdiscKind::Netem);
    assert_eq!(tc.qdiscs[0].delay_ms, Some(25));
    assert_eq!(tc.qdiscs[0].loss_pct_x100, Some(150));
    assert!(matches!(
        tc.filters[0].actions[0],
        TcAction::Police {
            rate_bps: 10_000_000,
            exceed_drop: true
        }
    ));

    let emitted = emit_linux_network_config(&model);
    assert!(emitted.contains("netem delay 25ms loss 1.50%"));
    assert!(emitted.contains("action police rate 10mbit conform-exceed drop"));

    let json = model.to_json(false).expect("serialize NeutralDeviceConfig");
    let roundtripped: NeutralDeviceConfig = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(
        roundtripped
            .vendor_ext
            .as_deref()
            .expect("linux ext")
            .data()
            .linux_tc,
        *tc
    );
    let _ = LinuxRuleAction::Blackhole;
}

#[test]
fn nftables_mangle_nat_and_filter_parsing() {
    let snippet = "\
table inet filter {
  chain prerouting {
    type filter hook prerouting priority 0;
    iifname \"eth0\" ip saddr 192.0.2.0/24 tcp dport 443 meta mark set 0x42
    iifname \"eth0\" ip daddr 198.51.100.10 dnat to 203.0.113.10
  }
}
nft add rule ip nat postrouting oifname \"eth0\" ip saddr 192.0.2.0/24 masquerade
nft add rule inet filter input iifname \"eth0\" ip saddr 192.0.2.99/32 drop
";
    let model = parse_linux_network_config(snippet).expect("valid nftables snippet");
    assert_eq!(
        model
            .vendor_ext
            .as_deref()
            .expect("linux ext")
            .data()
            .linux_mangle_rules[0]
            .set_mark,
        Some(0x42)
    );
    assert_eq!(model.neutral.nat_rules().len(), 2);
    assert!(model.neutral.ipv4_acls_or_empty().contains_key("nft_input"));

    let emitted = emit_linux_network_config(&model);
    assert!(emitted.contains("-j MASQUERADE"));
}

#[test]
fn tc_rate_and_dscp_helpers() {
    assert_eq!(parse_tc_rate_bps("1gbit"), Some(1_000_000_000));
    assert_eq!(parse_tc_rate_bps("500kbit"), Some(500_000));
    assert_eq!(format_tc_rate(1_000_000_000), "1gbit");
    assert_eq!(format_tc_rate(100_000_000), "100mbit");
    assert_eq!(format_tc_rate(500_000), "500kbit");
    assert_eq!(format_tc_rate(123), "123bit");
    assert_eq!(parse_dscp_value("ef"), Some(46));
    assert_eq!(parse_dscp_value("af41"), Some(34));
    assert_eq!(parse_dscp_value("cs6"), Some(48));
    assert_eq!(parse_dscp_value("be"), Some(0));
}

#[test]
fn tc_egress_nat_set_dscp_police_zero_drop_and_redirect() {
    let cfg = "\
ip addr add 192.0.2.1/24 dev eth0
ip addr add 198.51.100.1/24 dev eth1
ip addr add 203.0.113.1/24 dev eth2
tc qdisc add dev eth1 clsact
tc filter add dev eth1 egress protocol ip pref 10 flower ip_proto tcp dst_port 9999 action police rate 0bit conform-exceed drop
tc filter add dev eth1 egress protocol ip pref 20 flower ip_proto udp dst_port 5000 action set_dscp ef action nat egress 192.0.2.0/24 198.51.100.99
tc filter add dev eth1 egress protocol ip pref 30 flower ip_proto tcp dst_port 7000 action mirred egress redirect dev eth2
";
    let model = parse_linux_network_config(cfg).expect("valid egress tc");
    let mut snap = NetworkSnapshot::new();
    add_device(&mut snap, "r1", model);
    let dp = Dataplane::from_snapshot(&snap);

    // Zero-rate police with exceed_drop -> DeniedOut.
    let policed = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40000,
        9999,
    );
    let pol_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), policed);
    assert_eq!(pol_traces[0].disposition, FlowDisposition::DeniedOut);

    // Egress set_dscp + nat egress -> Transformed + DeliveredToSubnet.
    let nat_udp = udp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40001,
        5000,
    );
    let nat_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), nat_udp);
    assert_eq!(
        nat_traces[0].disposition,
        FlowDisposition::DeliveredToSubnet
    );
    assert!(nat_traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::Transformed {
            direction: NatDirection::Source,
            ..
        }
    )));

    // Egress mirred redirect -> TcRedirected to eth2.
    let redir_tcp = tcp_flow(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40002,
        7000,
    );
    let redir_traces = dp.traceroute(&StartLocation::interface("r1", "eth0"), redir_tcp);
    assert!(redir_traces[0].hops[0].steps.iter().any(|s| matches!(
        s,
        TraceHopStep::TcRedirected { target_iface, .. } if target_iface == "eth2"
    )));
}
