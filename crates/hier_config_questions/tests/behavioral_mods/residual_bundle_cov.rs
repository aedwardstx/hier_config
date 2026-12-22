//! Comprehensive vendor-neutral behavioral tests for `residual_bundle.rs`
//! (Wave 1.7 privacy-safe structural residual anonymizer & Pareto bundle exporter).

use std::collections::BTreeSet;

use hier_config_auditors::{
    ResidualAgentBundleQuestion, ResidualSeverity, anonymize_residual_line,
    anonymize_residual_subtree, build_residual_agent_bundle, bundle_to_answer_table,
    verify_bundle_privacy,
};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{NeutralConfig, NeutralDeviceConfig, ResidualConfig};
use hier_config_questions_core::{ResidualCategory, ResidualImpact};
use hier_config_topology::NetworkSnapshot;

fn dev_with_residual(name: &str, platform: Option<Platform>, cli: &str) -> NeutralDeviceConfig {
    let mut cfg = NeutralConfig::new();
    cfg.set_hostname(name);
    let mut dev = NeutralDeviceConfig::from_neutral(cfg);
    let parse_plat = platform.unwrap_or(Platform::CiscoIos);
    let tree = Tree::from_str(parse_plat, cli).expect("parse synthetic residual CLI");
    dev.residual = ResidualConfig {
        source_platform: platform,
        tree: Box::new(tree),
        dormant_roots: BTreeSet::new(),
    };
    dev
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn b90_residual_bundle_severity_and_line_anonymizer_matrix() {
    // 1. ResidualSeverity mapping, weights, and string representations.
    assert_eq!(
        ResidualSeverity::from_ledger_classification(
            ResidualImpact::Critical,
            ResidualCategory::Other
        ),
        ResidualSeverity::Critical
    );
    assert_eq!(
        ResidualSeverity::from_ledger_classification(
            ResidualImpact::Affecting,
            ResidualCategory::RoutingProtocol
        ),
        ResidualSeverity::High
    );
    assert_eq!(
        ResidualSeverity::from_ledger_classification(
            ResidualImpact::Affecting,
            ResidualCategory::AclOrFirewall
        ),
        ResidualSeverity::High
    );
    assert_eq!(
        ResidualSeverity::from_ledger_classification(
            ResidualImpact::Affecting,
            ResidualCategory::NatOrPbr
        ),
        ResidualSeverity::High
    );
    assert_eq!(
        ResidualSeverity::from_ledger_classification(
            ResidualImpact::Affecting,
            ResidualCategory::InterfaceOrL2
        ),
        ResidualSeverity::Medium
    );
    assert_eq!(
        ResidualSeverity::from_ledger_classification(
            ResidualImpact::Benign,
            ResidualCategory::SystemOrManagement
        ),
        ResidualSeverity::Low
    );
    assert_eq!(ResidualSeverity::Critical.epistemic_weight(), 10);
    assert_eq!(ResidualSeverity::High.epistemic_weight(), 5);
    assert_eq!(ResidualSeverity::Medium.epistemic_weight(), 2);
    assert_eq!(ResidualSeverity::Low.epistemic_weight(), 1);
    assert_eq!(ResidualSeverity::Critical.as_str(), "critical");
    assert_eq!(ResidualSeverity::High.as_str(), "high");
    assert_eq!(ResidualSeverity::Medium.as_str(), "medium");
    assert_eq!(ResidualSeverity::Low.as_str(), "low");

    // 2. anonymize_residual_line across every anonymization path.
    let hosts: BTreeSet<String> = ["nyc-core-01".to_string(), "lon-edge-02".to_string()]
        .into_iter()
        .collect();

    assert_eq!(anonymize_residual_line("   ", None, &hosts), "");
    assert_eq!(
        anonymize_residual_line("hostname nyc-core-01", Some(Platform::CiscoIos), &hosts),
        "hostname <DEVICE>"
    );
    assert_eq!(
        anonymize_residual_line(
            "set system host-name nyc-core-01;",
            Some(Platform::JuniperJunos),
            &hosts
        ),
        "set system host-name <DEVICE>;"
    );
    assert_eq!(
        anonymize_residual_line("banner motd ^Authorized Only^", None, &hosts),
        "banner motd <STR>"
    );
    assert_eq!(
        anonymize_residual_line("banner ^Notice^", None, &hosts),
        "banner <STR>"
    );
    assert_eq!(
        anonymize_residual_line("  description Uplinks to Customer ACME;", None, &hosts),
        "  description <STR>;"
    );
    assert_eq!(
        anonymize_residual_line("snmp-server location Building 42", None, &hosts),
        "snmp-server location <STR>"
    );

    // Quoted strings, IPv4/IPv6/CIDRs, MACs (colon, hyphen, dotted), BGP RD/RT, ranges, hex, b64,
    // embedded hostnames, interface slot/port normalization, secret keywords & token scrubbing.
    let line_ips = anonymize_residual_line(
        "  peer 10.20.30.40 prefix 10.20.0.0/16 v6 2001:db8:cafe::1/64 gw 2001:db8::1",
        None,
        &hosts,
    );
    assert!(line_ips.contains("<IPV4>"));
    assert!(line_ips.contains("<CIDR4>"));
    assert!(line_ips.contains("<CIDR6>"));
    assert!(line_ips.contains("<IPV6>"));

    let line_macs = anonymize_residual_line(
        "  mac aa:bb:cc:dd:ee:ff alt aa-bb-cc-dd-ee-ff cisco aabb.ccdd.eeff",
        None,
        &hosts,
    );
    assert_eq!(line_macs.matches("<MAC>").count(), 3);

    let line_comm = anonymize_residual_line(
        "  rd 10.1.1.1:100 rt 65001:200 vlan 100-200 asn 65001",
        None,
        &hosts,
    );
    assert!(line_comm.contains("<IPV4>:<INT>"));
    assert!(line_comm.contains("<INT>:<INT>"));
    assert!(line_comm.contains("<INT>-<INT>"));
    assert!(line_comm.contains("<INT>"));

    let line_blobs = anonymize_residual_line(
        "  digest 0xdeadbeef1234 hash a1b2c3d4e5f60718 token QWJDRUZHSElKS0xNTk9QUVJTVFVWV1hZWjAxMjM0NTY=",
        None,
        &hosts,
    );
    assert!(line_blobs.contains("<HEX>"));
    assert!(line_blobs.contains("<B64>"));

    let line_hosts_ifaces = anonymize_residual_line(
        "  target nyc-core-01.corp.example backup link-lon-edge-02-uplink intf GigabitEthernet0/1/2.100 \"quoted \\\"val\\\"\"",
        None,
        &hosts,
    );
    assert!(line_hosts_ifaces.contains("<DEVICE>"));
    assert!(line_hosts_ifaces.contains("<STR>"));
    assert!(!line_hosts_ifaces.contains("nyc-core-01"));
    assert!(!line_hosts_ifaces.contains("lon-edge-02"));

    let line_secrets = anonymize_residual_line(
        "  neighbor 10.0.0.2 password 7 $HC_HMAC$v1:abcdef123456 key-string 0 MySecretValue99",
        Some(Platform::CiscoIos),
        &hosts,
    );
    assert!(!line_secrets.contains("$HC_HMAC$"));
    assert!(!line_secrets.contains("MySecretValue99"));
    assert!(line_secrets.contains("<REDACTED>"));

    let subtree = anonymize_residual_subtree(
        &[
            "router bgp 65001".to_string(),
            "  neighbor 10.1.2.3 password 0 SuperSecret!".to_string(),
        ],
        Some(Platform::CiscoIos),
        &hosts,
    );
    assert_eq!(subtree.len(), 2);
    assert!(!subtree[1].contains("SuperSecret!"));
}

#[test]
fn b90_residual_bundle_question_clustering_table_and_privacy_audit() {
    let ios_res_1 = "\
router bgp 65001
 neighbor 10.10.10.2 custom-unmodeled-knob 42
 description Peer to nyc-core-01
snmp-server location Floor 3
";
    let ios_res_2 = "\
router bgp 65002
 neighbor 10.20.20.2 custom-unmodeled-knob 99
 description Peer to lon-edge-02
";
    let eos_res = "\
ip access-list extended CUSTOM_ACL
 10 permit ip 10.30.30.0/24 any unmodeled-flag
";

    let snap = NetworkSnapshot::new()
        .with_device(
            "nyc-core-01",
            dev_with_residual("nyc-core-01", Some(Platform::CiscoIos), ios_res_1),
        )
        .with_device(
            "lon-edge-02",
            dev_with_residual("lon-edge-02", Some(Platform::CiscoIos), ios_res_2),
        )
        .with_device(
            "tor-eos-03",
            dev_with_residual("tor-eos-03", Some(Platform::AristaEos), eos_res),
        )
        .with_device(
            "clean-dev",
            NeutralDeviceConfig::from_neutral(NeutralConfig::new()),
        );

    let hosts: BTreeSet<String> = snap.devices().keys().cloned().collect();

    // 1. Direct helper + AnswerTable rendering.
    let bundle = build_residual_agent_bundle(&snap, 10, None);
    assert_eq!(bundle.total_devices_scanned, 4);
    assert_eq!(bundle.devices_with_residuals, 3);
    assert!(bundle.total_clusters >= 2);
    assert!(
        bundle.privacy_audit.passed,
        "violations: {:?}",
        bundle.privacy_audit.violations
    );
    assert!(verify_bundle_privacy(&bundle, &hosts).is_ok());

    let table = bundle_to_answer_table(&bundle);
    assert_eq!(table.len(), bundle.clusters.len());

    // 2. Question builder with platform filter, top_n, and include_low = false.
    let q_default = ResidualAgentBundleQuestion::default()
        .with_top_n(1)
        .with_platform("  ")
        .with_platform("CISCO_IOS")
        .with_include_low(false);
    let filtered_bundle = q_default.evaluate(&snap);
    assert_eq!(filtered_bundle.total_devices_scanned, 2);
    assert!(filtered_bundle.clusters.len() <= 1);
    let filtered_table = q_default.execute(&snap);
    assert_eq!(filtered_table.len(), filtered_bundle.clusters.len());

    // 3. Exercise privacy audit failure detection paths on an intentionally tainted bundle.
    let mut tainted = bundle;
    if let Some(first) = tainted.clusters.first_mut() {
        first
            .skeleton
            .push_str("\nneighbor 10.99.99.1 password 0 LeakedPass! nyc-core-01 $HC_HMAC$v1:leak");
        first
            .synthetic_cli
            .push_str("\nip address 10.88.88.1 255.255.255.0 nyc-core-01");
        first.synthetic_scenario = serde_json::json!({
            "name": "tainted_nyc-core-01",
            "ip": "10.77.77.1"
        });
    }
    let err = verify_bundle_privacy(&tainted, &hosts)
        .expect_err("tainted bundle must fail privacy audit");
    assert!(
        err.len() >= 4,
        "expected multiple privacy violations, got {err:?}"
    );
}
