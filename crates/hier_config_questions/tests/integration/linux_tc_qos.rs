//! Integration tests for [`LinuxTcQosQuestion`] and [`assert_qos_class`] on
//! Linux `htb` + `fq_codel` `QoS` hierarchies.
//!
//! All test addresses use RFC 5737 documentation prefixes (`192.0.2.0/24`,
//! `198.51.100.0/24`).

use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::{parse_dscp_value, parse_linux_network_config};
use hier_config_dataplane::{Dataplane, Flow, TcpFlags};
use hier_config_ir::NeutralDeviceConfig;
use hier_config_questions::{AnswerValue, LinuxTcQosQuestion, assert_qos_class};
use hier_config_topology::NetworkSnapshot;

fn sample_qos_dataplane() -> Dataplane {
    let cfg = "\
ip addr add 192.0.2.1/24 dev eth0
ip addr add 198.51.100.1/24 dev eth1
tc qdisc add dev eth1 root handle 1: htb default 30
tc class add dev eth1 parent 1: classid 1:1 htb rate 1gbit ceil 1gbit
tc class add dev eth1 parent 1:1 classid 1:10 htb rate 100mbit ceil 200mbit prio 1
tc class add dev eth1 parent 1:1 classid 1:20 htb rate 200mbit ceil 500mbit prio 2
tc class add dev eth1 parent 1:1 classid 1:30 htb rate 20mbit ceil 1gbit prio 3
tc qdisc add dev eth1 parent 1:10 handle 10: fq_codel
tc qdisc add dev eth1 parent 1:20 handle 20: fq_codel
tc qdisc add dev eth1 parent 1:30 handle 30: fq_codel
tc filter add dev eth1 parent 1: protocol ip pref 10 flower dscp ef flowid 1:10
tc filter add dev eth1 parent 1: protocol ip pref 20 flower fwmark 0x20 flowid 1:20
tc filter add dev eth1 parent 1: protocol ip pref 30 flower ip_proto tcp dst_port 6667 action drop
";
    let mut model = parse_linux_network_config(cfg).expect("valid Linux tc config");
    model.hostname = Some("linux-gw1".to_string());
    let snap =
        NetworkSnapshot::new().with_device("linux-gw1", NeutralDeviceConfig::from_model(model));
    Dataplane::from_snapshot(&snap)
}

const fn flow(proto: u8, dport: u16) -> Flow {
    Flow {
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        ip_protocol: proto,
        src_port: 50000,
        dst_port: dport,
        icmp_type: 0,
        icmp_code: 0,
        tcp_flags: TcpFlags::NONE,
    }
}

#[test]
fn assert_qos_class_dscp_ef_maps_to_priority_class_with_min_rate() {
    let dp = sample_qos_dataplane();
    let ef = parse_dscp_value("ef").expect("EF = 46");

    let table = LinuxTcQosQuestion::new("linux-gw1", "eth1", flow(17, 5060))
        .with_dscp(ef)
        .execute(&dp);
    assert_eq!(table.len(), 1);
    let row = &table.rows()[0];
    assert_eq!(row.get("qdisc"), Some(&AnswerValue::String("htb".into())));
    assert_eq!(
        row.get("leaf_qdisc"),
        Some(&AnswerValue::String("fq_codel".into()))
    );
    assert_eq!(
        row.get("class_handle"),
        Some(&AnswerValue::String("1:10".into()))
    );
    assert_eq!(row.get("rate_bps"), Some(&AnswerValue::UInt(100_000_000)));
    assert_eq!(row.get("ceil_bps"), Some(&AnswerValue::UInt(200_000_000)));
    assert_eq!(row.get("priority"), Some(&AnswerValue::UInt(1)));
    assert_eq!(row.get("dscp"), Some(&AnswerValue::UInt(46)));
    assert_eq!(row.get("dropped"), Some(&AnswerValue::Bool(false)));

    // Assert DSCP EF maps to priority class (prio <= 1) with rate >= 100 Mbps.
    let pass = assert_qos_class(&table, Some("1:10"), Some(1), 100_000_000);
    assert!(pass.is_passed(), "expected pass: {pass}");

    // Asking for rate >= 250 Mbps should fail.
    let fail_rate = assert_qos_class(&table, Some("1:10"), Some(1), 250_000_000);
    assert!(fail_rate.is_failed());
    assert_eq!(fail_rate.failing_rows.len(), 1);
}

#[test]
fn assert_qos_class_fwmark_default_drop_and_missing_iface() {
    let dp = sample_qos_dataplane();

    // fwmark 0x20 maps to class 1:20 (prio 2, 200 Mbps).
    let marked = LinuxTcQosQuestion::new("linux-gw1", "eth1", flow(6, 443))
        .with_fwmark(0x20)
        .execute(&dp);
    assert!(assert_qos_class(&marked, Some("1:20"), Some(2), 200_000_000).is_passed());
    assert!(assert_qos_class(&marked, Some("1:20"), Some(1), 200_000_000).is_failed());

    // Unmatched flow falls back to HTB default class 1:30 (prio 3, 20 Mbps).
    let best_effort = LinuxTcQosQuestion::new("linux-gw1", "eth1", flow(6, 80)).execute(&dp);
    assert!(assert_qos_class(&best_effort, Some("1:30"), Some(3), 20_000_000).is_passed());

    // Dropped egress flow fails assert_qos_class even with min_rate = 0.
    let dropped = LinuxTcQosQuestion::new("linux-gw1", "eth1", flow(6, 6667)).execute(&dp);
    assert_eq!(
        dropped.rows()[0].get("dropped"),
        Some(&AnswerValue::Bool(true))
    );
    assert!(assert_qos_class(&dropped, None, None, 0).is_failed());

    // Interface without tc configuration produces empty table -> assert_qos_class fails.
    let empty = LinuxTcQosQuestion::new("linux-gw1", "eth0", flow(6, 443)).execute(&dp);
    assert!(empty.is_empty());
    assert!(assert_qos_class(&empty, None, None, 0).is_failed());
}
