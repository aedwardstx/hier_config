//! Integration tests for `NetworkSnapshot::modeling_coverage()` and path-scoped
//! `EpistemicVerdict` across `TracerouteQuestion`, `ReachabilityQuestion`, and
//! `NetworkAuditSuite`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::{
    Dataplane, Flow, FlowDisposition, Ipv4Prefix as HsIpv4Prefix, StartLocation, TcpFlags,
};
use hier_config_questions::{
    AnswerValue, EndpointSelector, EpistemicVerdict, HeaderConstraint, NetworkAuditSuite,
    ReachabilityQuestion, TracerouteQuestion, UnknownsLedger, epistemic_verdict_for_devices,
};
use hier_config_topology::{DeviceSource, NetworkSnapshot};

fn snapshot_from_ios(configs: &[(&str, &str)]) -> NetworkSnapshot {
    let mut snap = NetworkSnapshot::new();
    for (name, cfg) in configs {
        let tree = Tree::from_str(Platform::CiscoIos, cfg).expect("parse ios config");
        let dev = lower_tree(&tree).expect("lower ios config");
        snap = snap.with_device((*name).to_string(), dev);
    }
    snap
}

fn icmp_flow(src: Ipv4Addr, dst: Ipv4Addr) -> Flow {
    Flow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        ip_protocol: 1,
        src_port: 0,
        dst_port: 0,
        icmp_type: 8,
        icmp_code: 0,
        tcp_flags: TcpFlags::default(),
    }
}

#[test]
fn modeling_coverage_clean_configs_report_100_percent() {
    let snap = snapshot_from_ios(&[
        (
            "r1",
            concat!(
                "hostname r1\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.1 255.255.255.252\n",
                " no shutdown\n",
                "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
            ),
        ),
        (
            "r2",
            concat!(
                "hostname r2\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.2 255.255.255.252\n",
                " no shutdown\n",
                "interface Loopback0\n",
                " ip address 203.0.113.1 255.255.255.255\n",
            ),
        ),
    ]);

    let summary = snap.modeling_coverage();
    assert_eq!(summary.device_count, 2);
    assert_eq!(summary.residual_lines, 0);
    assert!(summary.modeled_lines > 0);
    assert_eq!(summary.total_lines, summary.modeled_lines);
    assert!((summary.fleet_coverage_pct - 100.0).abs() < f64::EPSILON);
    assert!(summary.top_residual_prefixes.is_empty());

    for dev in &summary.devices {
        assert_eq!(dev.platform, "cisco_ios");
        assert_eq!(dev.residual_lines, 0);
        assert!(dev.modeled_lines > 0);
        assert_eq!(dev.total_lines, dev.modeled_lines);
        assert!((dev.coverage_pct - 100.0).abs() < f64::EPSILON);
        assert!(dev.top_residual_prefixes.is_empty());
    }
}

#[test]
fn modeling_coverage_ranks_unmodeled_residual_prefixes_and_computes_percentages() {
    let snap = snapshot_from_ios(&[
        (
            "r1",
            concat!(
                "hostname r1\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.1 255.255.255.252\n",
                " service-policy output WAN_SHAPE\n",
                " no shutdown\n",
                "interface GigabitEthernet0/1\n",
                " ip address 198.51.100.1 255.255.255.252\n",
                " service-policy output LAN_SHAPE\n",
                " no shutdown\n",
                "router bgp 65001\n",
                " bgp log-neighbor-changes\n",
                " bgp dampening\n",
                " bgp graceful-restart\n",
            ),
        ),
        (
            "r2",
            concat!(
                "hostname r2\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.2 255.255.255.252\n",
                " no shutdown\n",
                "ip multicast-routing\n",
            ),
        ),
    ]);

    let summary = snap.modeling_coverage();
    assert_eq!(summary.device_count, 2);
    assert!(summary.residual_lines >= 6, "got {summary:#?}");
    assert!(summary.modeled_lines > 0);
    assert_eq!(
        summary.total_lines,
        summary.modeled_lines + summary.residual_lines
    );
    assert!(summary.fleet_coverage_pct > 0.0 && summary.fleet_coverage_pct < 100.0);

    let r1 = summary
        .devices
        .iter()
        .find(|d| d.device == "r1")
        .expect("r1 coverage");
    assert!(r1.residual_lines >= 5);
    assert!(r1.modeled_lines <= r1.total_lines);
    assert!(r1.coverage_pct > 0.0 && r1.coverage_pct < 100.0);

    // "router bgp" has 3 unmodeled sub-commands and "service-policy output" has 2 on r1.
    let bgp_count = r1
        .top_residual_prefixes
        .iter()
        .find(|(prefix, _)| prefix == "router bgp")
        .map(|(_, c)| *c);
    let sp_count = r1
        .top_residual_prefixes
        .iter()
        .find(|(prefix, _)| prefix == "service-policy output")
        .map(|(_, c)| *c);
    assert_eq!(
        bgp_count,
        Some(3),
        "r1 prefixes: {:?}",
        r1.top_residual_prefixes
    );
    assert_eq!(
        sp_count,
        Some(2),
        "r1 prefixes: {:?}",
        r1.top_residual_prefixes
    );
    assert_eq!(
        r1.top_residual_prefixes[0].0, "router bgp",
        "highest-frequency prefix must rank first"
    );
    assert_eq!(
        summary.top_residual_prefixes[0],
        ("router bgp".to_string(), 3)
    );
}

#[test]
fn modeling_coverage_uses_device_source_raw_line_count_when_readable() {
    let raw_cfg = concat!(
        "! comment line ignored\n",
        "hostname r1\n",
        "interface GigabitEthernet0/0\n",
        " ip address 192.0.2.1 255.255.255.252\n",
        " service-policy output WAN_SHAPE\n",
        " no shutdown\n",
    );
    let tmp_path = std::env::temp_dir().join("hier_config_modeling_coverage_test_r1.cfg");
    std::fs::write(&tmp_path, raw_cfg).expect("write temp cfg");

    let mut snap = snapshot_from_ios(&[("r1", raw_cfg)]);
    snap.set_device_source(
        "r1",
        DeviceSource::new(Platform::CiscoIos, tmp_path.to_string_lossy().into_owned()),
    );

    let summary = snap.modeling_coverage();
    let _ = std::fs::remove_file(&tmp_path);

    let r1 = &summary.devices[0];
    // 5 non-empty, non-comment lines in raw_cfg; 1 residual leaf (`service-policy output WAN_SHAPE`).
    assert_eq!(r1.total_lines, 5);
    assert_eq!(r1.residual_lines, 1);
    assert_eq!(r1.modeled_lines, 4);
    assert!((r1.coverage_pct - 80.0).abs() < 1e-6);
}

#[test]
fn epistemic_verdict_for_devices_aggregates_worst_verdict_and_reasons() {
    let snap = snapshot_from_ios(&[
        (
            "clean",
            concat!(
                "hostname clean\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.1 255.255.255.0\n",
                " no shutdown\n",
            ),
        ),
        (
            "cond",
            concat!(
                "hostname cond\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.2 255.255.255.0\n",
                " service-policy output SHAPE\n",
                " no shutdown\n",
            ),
        ),
        (
            "crit",
            concat!(
                "hostname crit\n",
                "ip multicast-routing\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.3 255.255.255.0\n",
                " no shutdown\n",
            ),
        ),
    ]);

    assert_eq!(
        UnknownsLedger::from_device(&snap, "clean").verdict,
        EpistemicVerdict::Proven
    );

    let (v_clean, r_clean) =
        epistemic_verdict_for_devices(&snap, &BTreeSet::from(["clean".to_string()]));
    assert_eq!(v_clean, EpistemicVerdict::Proven);
    assert!(r_clean.is_empty());

    let (v_cond, r_cond) = epistemic_verdict_for_devices(
        &snap,
        &BTreeSet::from(["clean".to_string(), "cond".to_string()]),
    );
    assert_eq!(v_cond, EpistemicVerdict::Conditional);
    assert!(!r_cond.is_empty());
    assert!(r_cond.iter().any(|r| r.contains("cond")));

    let (v_crit, r_crit) = epistemic_verdict_for_devices(
        &snap,
        &BTreeSet::from(["clean".to_string(), "cond".to_string(), "crit".to_string()]),
    );
    assert_eq!(v_crit, EpistemicVerdict::Unverifiable);
    assert!(r_crit.iter().any(|r| r.contains("crit")));
}

#[test]
fn path_scoped_epistemic_verdict_proven_when_only_untraversed_sibling_has_unknowns() {
    // Path r1 -> r2 is completely modeled (only benign logging on r1).
    // Untraversed sibling r3 has unmodeled routing/security/multicast residuals.
    let snap = snapshot_from_ios(&[
        (
            "r1",
            concat!(
                "hostname r1\n",
                "logging host 192.0.2.99\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.1 255.255.255.252\n",
                " no shutdown\n",
                "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
            ),
        ),
        (
            "r2",
            concat!(
                "hostname r2\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.2 255.255.255.252\n",
                " no shutdown\n",
                "interface Loopback0\n",
                " ip address 203.0.113.1 255.255.255.255\n",
            ),
        ),
        (
            "r3",
            concat!(
                "hostname r3\n",
                "ip multicast-routing\n",
                "zone-pair security IN-OUT source INSIDE destination OUTSIDE\n",
                " service-policy type inspect INSPECT_POLICY\n",
                "interface GigabitEthernet0/0\n",
                " ip address 198.51.100.1 255.255.255.252\n",
                " no shutdown\n",
            ),
        ),
    ]);

    // Whole-snapshot ledger is Unverifiable due to untraversed sibling r3.
    assert_eq!(
        UnknownsLedger::for_snapshot(&snap).verdict,
        EpistemicVerdict::Unverifiable
    );

    let dp = Dataplane::from_snapshot(&snap);
    let flow = icmp_flow(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(203, 0, 113, 1));
    let start = StartLocation::node_vrf("r1", "default");

    // 1. TracerouteQuestion: path r1 -> r2 is Proven.
    let tr_q = TracerouteQuestion::new(start.clone(), flow);
    let (tr_table, tr_ledger) = tr_q.execute_with_epistemic(&dp);
    assert_eq!(tr_table.len(), 1);
    assert_eq!(tr_ledger.verdict, EpistemicVerdict::Proven);
    assert_eq!(
        tr_table.rows()[0]
            .get("epistemic_verdict")
            .and_then(AnswerValue::as_str),
        Some("proven")
    );
    let (tr_verdict, tr_reasons) = tr_q.epistemic_verdict_for_trace(&dp);
    assert_eq!(tr_verdict, EpistemicVerdict::Proven);
    assert!(tr_reasons.is_empty());

    // 2. ReachabilityQuestion: path r1 -> 203.0.113.1/32 is Proven.
    let reach_q = ReachabilityQuestion::new()
        .with_start_location(start)
        .with_headers(
            HeaderConstraint::ipv4()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32).expect("v4")),
        )
        .with_actions(vec![FlowDisposition::Accepted]);
    let (reach_table, reach_ledger) = reach_q.execute_with_epistemic(&dp).expect("reachability");
    assert_eq!(reach_table.len(), 1);
    assert_eq!(reach_ledger.verdict, EpistemicVerdict::Proven);
    assert_eq!(
        reach_table.rows()[0]
            .get("epistemic_verdict")
            .and_then(AnswerValue::as_str),
        Some("proven")
    );

    // 3. NetworkAuditSuite: path-scoped assertions on r1 -> r2 are Proven.
    let report = NetworkAuditSuite::new()
        .assert_network_can_reach(
            "r1_reaches_r2_loopback",
            EndpointSelector::device("r1"),
            EndpointSelector::parse_network("203.0.113.1/32").expect("cidr"),
            None,
            false,
        )
        .assert_l3_adjacency("r1_r2_l3", "r1", "r2")
        .evaluate(&snap, &dp);

    assert!(report.all_passed(), "{report}");
    assert_eq!(report.epistemic_verdict, EpistemicVerdict::Proven);
    for finding in &report.findings {
        assert_eq!(finding.epistemic_verdict, EpistemicVerdict::Proven);
    }
}

#[test]
fn path_scoped_epistemic_verdict_downgrades_to_conditional_when_traversed_device_has_unknowns() {
    // Traversed device r2 has an unmodeled security zone-pair / routing residual.
    let snap = snapshot_from_ios(&[
        (
            "r1",
            concat!(
                "hostname r1\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.1 255.255.255.252\n",
                " no shutdown\n",
                "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
            ),
        ),
        (
            "r2",
            concat!(
                "hostname r2\n",
                "router bgp 65002\n",
                " bgp bestpath as-path multipath-relax\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.2 255.255.255.252\n",
                " service-policy output EDGE_SHAPE\n",
                " no shutdown\n",
                "interface Loopback0\n",
                " ip address 203.0.113.1 255.255.255.255\n",
            ),
        ),
        (
            "r3",
            concat!(
                "hostname r3\n",
                "interface GigabitEthernet0/0\n",
                " ip address 198.51.100.1 255.255.255.252\n",
                " no shutdown\n",
            ),
        ),
    ]);

    let dp = Dataplane::from_snapshot(&snap);
    let flow = icmp_flow(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(203, 0, 113, 1));
    let start = StartLocation::node_vrf("r1", "default");

    // 1. TracerouteQuestion downgrades to Conditional because r2 is traversed.
    let tr_q = TracerouteQuestion::new(start.clone(), flow);
    let (tr_table, tr_ledger) = tr_q.execute_with_epistemic(&dp);
    assert_eq!(tr_table.len(), 1);
    assert_eq!(tr_ledger.verdict, EpistemicVerdict::Conditional);
    assert_eq!(
        tr_table.rows()[0]
            .get("epistemic_verdict")
            .and_then(AnswerValue::as_str),
        Some("conditional")
    );
    let (tr_verdict, tr_reasons) = tr_q.epistemic_verdict_for_trace(&dp);
    assert_eq!(tr_verdict, EpistemicVerdict::Conditional);
    assert!(
        tr_reasons.iter().any(|r| r.contains("r2")),
        "expected reason mentioning r2, got {tr_reasons:?}"
    );

    // 2. ReachabilityQuestion downgrades to Conditional on the traversed path.
    let reach_q = ReachabilityQuestion::new()
        .with_start_location(start)
        .with_headers(
            HeaderConstraint::ipv4()
                .with_dst_ipv4(HsIpv4Prefix::new(Ipv4Addr::new(203, 0, 113, 1), 32).expect("v4")),
        )
        .with_actions(vec![FlowDisposition::Accepted]);
    let (reach_table, reach_ledger) = reach_q.execute_with_epistemic(&dp).expect("reachability");
    assert_eq!(reach_table.len(), 1);
    assert_eq!(reach_ledger.verdict, EpistemicVerdict::Conditional);
    assert_eq!(
        reach_table.rows()[0]
            .get("epistemic_verdict")
            .and_then(AnswerValue::as_str),
        Some("conditional")
    );

    // 3. NetworkAuditSuite downgrades finding and report to Conditional, while
    //    an unrelated assertion scoped only to clean devices remains Proven.
    let report = NetworkAuditSuite::new()
        .assert_network_can_reach(
            "r1_reaches_r2_loopback",
            EndpointSelector::device("r1"),
            EndpointSelector::parse_network("203.0.113.1/32").expect("cidr"),
            None,
            false,
        )
        .assert_network_cannot_reach(
            "r3_isolated_from_r1",
            EndpointSelector::device("r3"),
            EndpointSelector::parse_network("192.0.2.1/32").expect("cidr"),
            None,
        )
        .evaluate(&snap, &dp);

    assert!(report.all_passed(), "{report}");
    assert_eq!(
        report
            .finding("r1_reaches_r2_loopback")
            .expect("finding")
            .epistemic_verdict,
        EpistemicVerdict::Conditional
    );
    assert_eq!(
        report
            .finding("r3_isolated_from_r1")
            .expect("finding")
            .epistemic_verdict,
        EpistemicVerdict::Proven
    );
    assert_eq!(report.epistemic_verdict, EpistemicVerdict::Conditional);

    let json = report.to_json().expect("report json");
    assert!(json.contains("\"epistemic_verdict\": \"conditional\""));
}
