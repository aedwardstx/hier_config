//! Unit tests for the 11 extended `NetworkAssertion` variants (4 pybatfish-parity
//! + 7 beyond-Batfish) and soft-severity audit behavior.

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;
use std::sync::Arc;

use hier_config_codecs::lower_tree;
use hier_config_core::{Platform, Tree};
use hier_config_dataplane::Dataplane;
use hier_config_ir::{IpPrefix, Ipv4Prefix, NeutralDeviceConfig, SecurityConfig, ZonePolicyRule};
use hier_config_questions::audit::{
    EndpointSelector, NamedAssertion, NetworkAssertion, NetworkAuditSuite,
};
use hier_config_topology::NetworkSnapshot;

fn parse_ios(text: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(Platform::CiscoIos, text).expect("parse ios");
    lower_tree(&tree).expect("lower ios")
}

fn two_router_pair() -> (NetworkSnapshot, Dataplane) {
    let r1 = parse_ios(
        "\
hostname r1
interface Loopback0
  ip address 198.51.100.1 255.255.255.255
interface GigabitEthernet0/0
  ip address 192.0.2.1 255.255.255.252
  no shutdown
ip route 198.51.100.2 255.255.255.255 192.0.2.2
",
    );
    let r2 = parse_ios(
        "\
hostname r2
interface Loopback0
  ip address 198.51.100.2 255.255.255.255
interface GigabitEthernet0/0
  ip address 192.0.2.2 255.255.255.252
  no shutdown
ip route 198.51.100.1 255.255.255.255 192.0.2.1
",
    );
    let snap = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2);
    let dp = Dataplane::from_snapshot(&snap);
    (snap, dp)
}

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
    IpPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), len).expect("valid v4 prefix"))
}

#[test]
fn soft_severity_failure_does_not_fail_suite() {
    let (snap, dp) = two_router_pair();
    let suite = NetworkAuditSuite::new().with_named_assertion(
        NamedAssertion::new(
            "soft-missing-route",
            NetworkAssertion::HasRoute {
                node: "r1".to_string(),
                vrf: None,
                prefix: v4(203, 0, 113, 0, 24),
            },
        )
        .with_severity("soft")
        .with_category("routing"),
    );
    let report = suite.evaluate(&snap, &dp);
    assert!(report.all_passed());
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.soft_failed_count, 1);
    assert_eq!(report.passed_count, 0);
    assert!(report.findings[0].is_soft());
    assert!(format!("{report}").contains("[WARN]"));
}

#[test]
fn no_duplicate_router_ids_pass_and_fail() {
    let r1 = parse_ios(
        "\
hostname r1
router ospf 1
  router-id 198.51.100.1
",
    );
    let r2_ok = parse_ios(
        "\
hostname r2
router ospf 1
  router-id 198.51.100.2
",
    );
    let r2_dup = parse_ios(
        "\
hostname r2
router ospf 1
  router-id 198.51.100.1
",
    );

    let suite = NetworkAuditSuite::new().assert_no_duplicate_router_ids("unique-rids", vec![]);

    let snap_ok = NetworkSnapshot::new()
        .with_device("r1", r1.clone())
        .with_device("r2", r2_ok);
    let dp_ok = Dataplane::from_snapshot(&snap_ok);
    let pass_report = suite.evaluate(&snap_ok, &dp_ok);
    assert!(pass_report.all_passed(), "{pass_report}");

    let snap_dup = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2_dup);
    let dp_dup = Dataplane::from_snapshot(&snap_dup);
    let fail_report = suite.evaluate(&snap_dup, &dp_dup);
    assert!(!fail_report.all_passed());
    assert!(fail_report.findings[0].summary.contains("198.51.100.1"));
}

#[test]
fn filter_has_no_unreachable_lines_pass_and_fail() {
    let r1_clean = parse_ios(
        "\
hostname r1
ip access-list extended EDGE_IN
  10 permit tcp 192.0.2.0 0.0.0.255 any eq 443
  20 deny ip any any
",
    );
    let r1_shadowed = parse_ios(
        "\
hostname r1
ip access-list extended EDGE_IN
  10 permit tcp 192.0.2.0 0.0.0.255 any eq 443
  20 deny ip any any
  30 permit tcp any any eq 80
",
    );

    let suite = NetworkAuditSuite::new().assert_filter_has_no_unreachable_lines(
        "no-shadow",
        vec![],
        vec![],
    );

    let snap_clean = NetworkSnapshot::new().with_device("r1", r1_clean);
    let dp_clean = Dataplane::from_snapshot(&snap_clean);
    let pass_report = suite.evaluate(&snap_clean, &dp_clean);
    assert!(pass_report.all_passed(), "{pass_report}");

    let snap_bad = NetworkSnapshot::new().with_device("r1", r1_shadowed);
    let dp_bad = Dataplane::from_snapshot(&snap_bad);
    let fail_report = suite.evaluate(&snap_bad, &dp_bad);
    assert!(!fail_report.all_passed());
    assert!(fail_report.findings[0].summary.contains("unreachable"));
}

#[test]
fn has_route_and_has_no_route_pass_and_fail() {
    let (snap, dp) = two_router_pair();
    let existing = v4(198, 51, 100, 2, 32);
    let missing = v4(203, 0, 113, 0, 24);

    let pass_suite = NetworkAuditSuite::new()
        .assert_has_route("r1-has-r2", "r1", None, existing)
        .assert_has_no_route("r1-no-bogon", "r1", None, missing);
    let pass_report = pass_suite.evaluate(&snap, &dp);
    assert!(pass_report.all_passed(), "{pass_report}");

    let fail_suite = NetworkAuditSuite::new()
        .assert_has_route("r1-missing", "r1", None, missing)
        .assert_has_no_route("r1-unexpected", "r1", None, existing);
    let fail_report = fail_suite.evaluate(&snap, &dp);
    assert_eq!(fail_report.failed_count, 2);
}

#[test]
fn zone_segmentation_pass_and_fail() {
    let mut r1 = parse_ios("hostname r1\n");
    let mut sec = SecurityConfig::default();
    let deny_rule: ZonePolicyRule = serde_json::from_str(
        r#"{"name":"deny-untrust-cde","src_zones":["untrust"],"dst_zones":["cde"],"action":"deny"}"#,
    )
    .expect("deny rule");
    sec.zone_policies.push(Arc::new(deny_rule));
    r1.neutral.security = Some(Arc::new(sec.clone()));

    let suite = NetworkAuditSuite::new().assert_zone_segmentation(
        "block-untrust-to-cde",
        "untrust",
        "cde",
        vec![],
    );

    let snap_ok = NetworkSnapshot::new().with_device("r1", r1.clone());
    let dp_ok = Dataplane::from_snapshot(&snap_ok);
    let pass_report = suite.evaluate(&snap_ok, &dp_ok);
    assert!(pass_report.all_passed(), "{pass_report}");

    // Add a permitting policy -> violates zone segmentation.
    let permit_rule: ZonePolicyRule = serde_json::from_str(
        r#"{"name":"leak-to-cde","src_zones":["untrust"],"dst_zones":["cde"],"action":"permit"}"#,
    )
    .expect("permit rule");
    sec.zone_policies.push(Arc::new(permit_rule));
    r1.neutral.security = Some(Arc::new(sec));
    let snap_bad = NetworkSnapshot::new().with_device("r1", r1);
    let dp_bad = Dataplane::from_snapshot(&snap_bad);
    let fail_report = suite.evaluate(&snap_bad, &dp_bad);
    assert!(!fail_report.all_passed());
    assert!(fail_report.findings[0].summary.contains("leak-to-cde"));
}

#[test]
fn differential_no_new_exposure_and_route_stability() {
    // Reference: r1 has no static route to r2's Loopback0 (198.51.100.2/32).
    let r1_ref = parse_ios(
        "\
hostname r1
interface Loopback0
  ip address 198.51.100.1 255.255.255.255
interface GigabitEthernet0/0
  ip address 192.0.2.1 255.255.255.252
  no shutdown
",
    );
    let r2 = parse_ios(
        "\
hostname r2
interface Loopback0
  ip address 198.51.100.2 255.255.255.255
interface GigabitEthernet0/0
  ip address 192.0.2.2 255.255.255.252
  no shutdown
ip route 198.51.100.1 255.255.255.255 192.0.2.1
",
    );
    let ref_snap = NetworkSnapshot::new()
        .with_device("r1", r1_ref)
        .with_device("r2", r2);
    let ref_dp = Dataplane::from_snapshot(&ref_snap);

    // Candidate: adds static route so r1 -> 198.51.100.2 becomes newly reachable.
    let (_cand_snap, cand_dp) = two_router_pair();

    let exposure_suite = NetworkAuditSuite::new().assert_no_new_exposure(
        "no-new-r1-to-r2",
        vec![(
            EndpointSelector::device("r1"),
            EndpointSelector::network(v4(198, 51, 100, 2, 32)),
            None,
        )],
    );
    assert!(
        exposure_suite
            .evaluate_differential(&ref_dp, &ref_dp)
            .all_passed()
    );
    let exposure_fail = exposure_suite.evaluate_differential(&ref_dp, &cand_dp);
    assert!(!exposure_fail.all_passed());
    assert!(
        exposure_fail.findings[0]
            .summary
            .contains("new exposure detected")
    );

    let stability_strict = NetworkAuditSuite::new().assert_route_stability(
        "zero-churn",
        vec!["r1".to_string()],
        vec![],
        Some(0),
    );
    assert!(
        stability_strict
            .evaluate_differential(&ref_dp, &ref_dp)
            .all_passed()
    );
    assert!(
        !stability_strict
            .evaluate_differential(&ref_dp, &cand_dp)
            .all_passed()
    );

    let stability_budget = NetworkAuditSuite::new().assert_route_stability(
        "budget-5",
        vec!["r1".to_string()],
        vec![],
        Some(5),
    );
    assert!(
        stability_budget
            .evaluate_differential(&ref_dp, &cand_dp)
            .all_passed()
    );
}

#[test]
fn fhrp_consistency_pass_and_fail() {
    let r1 = parse_ios(
        "\
hostname r1
interface GigabitEthernet0/0
  ip address 192.0.2.1 255.255.255.0
  standby 10 ip 192.0.2.254
  standby 10 priority 110
",
    );
    let r2_ok = parse_ios(
        "\
hostname r2
interface GigabitEthernet0/0
  ip address 192.0.2.2 255.255.255.0
  standby 10 ip 192.0.2.254
  standby 10 priority 100
",
    );
    let r2_bad = parse_ios(
        "\
hostname r2
interface GigabitEthernet0/0
  ip address 192.0.2.2 255.255.255.0
  standby 10 ip 192.0.2.253
  standby 10 priority 100
",
    );

    let suite = NetworkAuditSuite::new().assert_fhrp_consistency("hsrp-check", vec![]);

    let snap_ok = NetworkSnapshot::new()
        .with_device("r1", r1.clone())
        .with_device("r2", r2_ok);
    let dp_ok = Dataplane::from_snapshot(&snap_ok);
    let pass_report = suite.evaluate(&snap_ok, &dp_ok);
    assert!(pass_report.all_passed(), "{pass_report}");

    let snap_bad = NetworkSnapshot::new()
        .with_device("r1", r1)
        .with_device("r2", r2_bad);
    let dp_bad = Dataplane::from_snapshot(&snap_bad);
    let fail_report = suite.evaluate(&snap_bad, &dp_bad);
    assert!(!fail_report.all_passed());
    assert!(fail_report.findings[0].summary.contains("FHRP"));
}

#[test]
fn management_baseline_pass_and_fail() {
    let r1_weak = parse_ios(
        "\
hostname r1
line vty 0 4
  transport input telnet
",
    );
    let r1_hardened = parse_ios(
        "\
hostname r1
ip ssh version 2
line vty 0 4
  transport input ssh
",
    );
    let suite = NetworkAuditSuite::new().assert_management_baseline(
        "ssh-hardening",
        vec!["r1".to_string()],
        vec!["ssh_hardening".to_string()],
    );

    let snap_fail = NetworkSnapshot::new().with_device("r1", r1_weak);
    let dp_fail = Dataplane::from_snapshot(&snap_fail);
    assert!(!suite.evaluate(&snap_fail, &dp_fail).all_passed());

    let snap_pass = NetworkSnapshot::new().with_device("r1", r1_hardened);
    let dp_pass = Dataplane::from_snapshot(&snap_pass);
    let pass_report = suite.evaluate(&snap_pass, &dp_pass);
    assert!(pass_report.all_passed(), "{pass_report}");
}

#[test]
fn mtu_consistency_and_n_minus_one_resilience() {
    let (snap, dp) = two_router_pair();
    let mtu_suite = NetworkAuditSuite::new().assert_mtu_consistency("link-mtu", vec![], None);
    assert!(mtu_suite.evaluate(&snap, &dp).all_passed());

    // Single link between r1 and r2 is a single point of failure for N-1 resilience.
    let n1_suite = NetworkAuditSuite::new().assert_n_minus_one_resilience("no-spof", vec![]);
    let n1_fail = n1_suite.evaluate(&snap, &dp);
    assert!(!n1_fail.all_passed());
    assert!(
        n1_fail.findings[0]
            .summary
            .contains("single-point-of-failure")
    );

    // Introduce MTU mismatch on r1:GigabitEthernet0/0.
    let r1_jumbo = parse_ios(
        "\
hostname r1
interface GigabitEthernet0/0
  ip address 192.0.2.1 255.255.255.252
  mtu 9000
  no shutdown
",
    );
    let r2 = parse_ios(
        "\
hostname r2
interface GigabitEthernet0/0
  ip address 192.0.2.2 255.255.255.252
  no shutdown
",
    );
    let snap_mtu = NetworkSnapshot::new()
        .with_device("r1", r1_jumbo)
        .with_device("r2", r2);
    let dp_mtu = Dataplane::from_snapshot(&snap_mtu);
    let mtu_fail = mtu_suite.evaluate(&snap_mtu, &dp_mtu);
    assert!(!mtu_fail.all_passed());
    assert!(mtu_fail.findings[0].summary.contains("9000"));
}
