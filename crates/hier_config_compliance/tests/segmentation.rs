//! Integration tests for roadmap 2.11 — PCI DSS v4.0.1 / Purdue segmentation verification.

#![forbid(unsafe_code)]
#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

use hier_config_codecs::lower_tree;
use hier_config_compliance::segmentation::{
    AddressFamily, ProofStatus, ScopeAssetKind, ScopeTier, SegmentationCheck, SegmentationOptions,
    SegmentationReport, Severity, ZoneConduitPolicy, build_evidence_bundle, build_prune_pack,
    run_pci_scope, run_segmentation_audit, verify_evidence_bundle,
};
use hier_config_core::{Platform, Tree};
use hier_config_credentials::KeyMaterial;
use hier_config_ir::DeviceConfig;
use hier_config_topology::NetworkSnapshot;

fn parse_device(platform: Platform, cfg: &str) -> DeviceConfig {
    let tree = Tree::from_str(platform, cfg).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

fn ios_snapshot(devices: &[(&str, &str)]) -> NetworkSnapshot {
    devices
        .iter()
        .fold(NetworkSnapshot::new(), |snap, (name, cfg)| {
            snap.with_device(*name, parse_device(Platform::CiscoIos, cfg))
        })
}

fn policy(json: &str) -> ZoneConduitPolicy {
    ZoneConduitPolicy::from_json(json).expect("valid policy")
}

fn checks(report: &SegmentationReport) -> Vec<&'static str> {
    report.findings.iter().map(|f| f.check.id()).collect()
}

fn opts() -> SegmentationOptions {
    SegmentationOptions {
        as_of: Some("2026-06-01".to_string()),
        ..SegmentationOptions::default()
    }
}

fn audit(snapshot: &NetworkSnapshot, policy: &ZoneConduitPolicy) -> SegmentationReport {
    run_segmentation_audit(snapshot, policy, &opts()).expect("audit runs")
}

fn proof_status(
    report: &SegmentationReport,
    src: &str,
    dst: &str,
    family: AddressFamily,
) -> ProofStatus {
    report
        .proofs
        .iter()
        .find(|p| p.src_zone == src && p.dst_zone == dst && p.family == family)
        .map_or_else(|| panic!("no proof {src}->{dst} {family:?}"), |p| p.status)
}

const STORE_POLICY: &str = r#"{
  "schema_version": 1,
  "frameworks": ["pci_dss_4.0.1"],
  "zones": [
    {"id": "CDE", "kind": "pci_cde", "selectors": ["prefix=10.10.50.0/24", "prefix=2001:db8:50::/64"]},
    {"id": "CORP", "kind": "internal", "selectors": ["prefix=10.10.10.0/24", "prefix=2001:db8:10::/64"]}
  ],
  "conduits": [
    {"id": "corp-to-pos-api", "from_zone": "CORP", "to_zone": "CDE",
     "allowed_services": ["tcp/443"], "dst_prefixes": ["10.10.50.10/32"],
     "justification": "POS settlement API", "owner": "payments-team",
     "last_reviewed": "2026-03-01"}
  ]
}"#;

const FLAT_STORE: &str = "\
hostname store-rtr
interface GigabitEthernet0/0
 ip address 10.10.50.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.10.10.1 255.255.255.0
 no shutdown
";

#[test]
fn flat_network_leaks_corp_into_cde_with_counterexample() {
    let snap = ios_snapshot(&[("store-rtr", FLAT_STORE)]);
    let report = audit(&snap, &policy(STORE_POLICY));
    let found = checks(&report);
    assert!(found.contains(&"pci_inbound_contagion"), "{found:?}");
    assert!(found.contains(&"pci_outbound_egress"), "{found:?}");
    let leak = report
        .findings
        .iter()
        .find(|f| f.check == SegmentationCheck::PciInboundContagion)
        .expect("inbound leak");
    let witness = leak.witness.as_ref().expect("counterexample");
    assert!(witness.flow.dst_ip.starts_with("10.10.50."), "{witness:?}");
    assert!(witness.path.contains(&"store-rtr".to_string()));
}

const FILTERED_STORE: &str = "\
hostname store-rtr
interface GigabitEthernet0/0
 ip address 10.10.50.1 255.255.255.0
 ip access-group CDE_IN in
 no shutdown
interface GigabitEthernet0/1
 ip address 10.10.10.1 255.255.255.0
 ip access-group CORP_IN in
 no shutdown
ip access-list extended CORP_IN
 permit tcp 10.10.10.0 0.0.0.255 host 10.10.50.10 eq 443
 deny ip any 10.10.50.0 0.0.0.255 log
 permit ip any any
ip access-list extended CDE_IN
 permit tcp host 10.10.50.10 eq 443 10.10.10.0 0.0.0.255 established
 deny ip any any log
";

#[test]
fn filtered_store_proves_ipv4_isolation_outside_conduit() {
    let snap = ios_snapshot(&[("store-rtr", FILTERED_STORE)]);
    let report = audit(&snap, &policy(STORE_POLICY));
    let v4: Vec<_> = report
        .proofs
        .iter()
        .filter(|p| p.family == AddressFamily::Ipv4)
        .collect();
    assert!(
        v4.iter().all(|p| p.status == ProofStatus::Isolated),
        "{v4:?}"
    );
}

#[test]
fn filtered_store_flags_stateless_established_and_stateless_conduit() {
    let snap = ios_snapshot(&[("store-rtr", FILTERED_STORE)]);
    let report = audit(&snap, &policy(STORE_POLICY));
    let found = checks(&report);
    assert!(found.contains(&"stateless_established"), "{found:?}");
    assert!(found.contains(&"conduit_stateless"), "{found:?}");
    assert!(!found.contains(&"pci_inbound_contagion"), "{found:?}");
    assert!(!found.contains(&"boundary_deny_logging"), "{found:?}");
    assert!(report.is_compliant(Severity::Critical));
    assert!(!report.is_compliant(Severity::High));
}

const DUAL_STACK_STORE: &str = "\
hostname store-rtr
ipv6 unicast-routing
interface GigabitEthernet0/0
 ip address 10.10.50.1 255.255.255.0
 ipv6 address 2001:db8:50::1/64
 ip access-group CDE_IN in
 no shutdown
interface GigabitEthernet0/1
 ip address 10.10.10.1 255.255.255.0
 ipv6 address 2001:db8:10::1/64
 ip access-group CORP_IN in
 no shutdown
ip access-list extended CORP_IN
 permit tcp 10.10.10.0 0.0.0.255 host 10.10.50.10 eq 443
 deny ip any 10.10.50.0 0.0.0.255 log
 permit ip any any
ip access-list extended CDE_IN
 permit tcp host 10.10.50.10 eq 443 10.10.10.0 0.0.0.255 established
 deny ip any any log
";

#[test]
fn ipv6_shadow_bypass_leaks_when_only_ipv4_is_filtered() {
    let snap = ios_snapshot(&[("store-rtr", DUAL_STACK_STORE)]);
    let report = audit(&snap, &policy(STORE_POLICY));
    assert_eq!(
        proof_status(&report, "CORP", "CDE", AddressFamily::Ipv4),
        ProofStatus::Isolated
    );
    assert_eq!(
        proof_status(&report, "CORP", "CDE", AddressFamily::Ipv6),
        ProofStatus::Leak
    );
    let v6_leak = report
        .findings
        .iter()
        .find(|f| f.check == SegmentationCheck::PciInboundContagion)
        .expect("ipv6 inbound leak");
    assert_eq!(v6_leak.family, Some(AddressFamily::Ipv6));
    assert!(
        v6_leak
            .witness
            .as_ref()
            .is_some_and(|w| w.flow.dst_ip.starts_with("2001:db8:50:")),
        "{v6_leak:?}"
    );
}

const EXPIRED_POLICY: &str = r#"{
  "zones": [
    {"id": "CDE", "kind": "pci_cde", "selectors": ["prefix=10.10.50.0/24"]},
    {"id": "CORP", "kind": "internal", "selectors": ["prefix=10.10.10.0/24"]}
  ],
  "conduits": [
    {"id": "corp-to-pos-api", "from_zone": "CORP", "to_zone": "CDE",
     "allowed_services": ["tcp/443"], "dst_prefixes": ["10.10.50.10/32"],
     "justification": "POS settlement API", "owner": "payments-team",
     "last_reviewed": "2026-03-01", "approved_until": "2026-01-31"}
  ]
}"#;

#[test]
fn expired_conduit_still_permitted_is_reclassified_and_pruned() {
    let snap = ios_snapshot(&[("store-rtr", FILTERED_STORE)]);
    let pol = policy(EXPIRED_POLICY);
    let report = audit(&snap, &pol);
    let found = checks(&report);
    assert!(found.contains(&"conduit_expired"), "{found:?}");
    assert!(!found.contains(&"pci_inbound_contagion"), "{found:?}");
    let expired = report
        .findings
        .iter()
        .find(|f| f.check == SegmentationCheck::ConduitExpired && f.witness.is_some())
        .expect("expired conduit witness");
    assert_eq!(expired.conduit.as_deref(), Some("corp-to-pos-api"));
    assert_eq!(expired.witness.as_ref().map(|w| w.flow.dst_port), Some(443));

    let pack = build_prune_pack(&snap, &pol, Some("2026-06-01")).expect("prune pack");
    assert_eq!(pack.inactive_conduits, vec!["corp-to-pos-api".to_string()]);
    assert_eq!(pack.devices.len(), 1);
    let dev = &pack.devices[0];
    assert_eq!(dev.removed.len(), 1);
    assert_eq!(dev.removed[0].acl, "CORP_IN");
    assert_eq!(dev.removed[0].index, 0);
    assert!(
        dev.remediation
            .iter()
            .any(|l| l.trim_start().starts_with("no ")
                && l.contains("permit tcp 10.10.10.0 0.0.0.255 host 10.10.50.10 eq 443")),
        "{:?}",
        dev.remediation
    );
    assert!(
        dev.rollback
            .iter()
            .any(|l| l.contains("permit tcp 10.10.10.0 0.0.0.255 host 10.10.50.10 eq 443")),
        "{:?}",
        dev.rollback
    );

    let active =
        build_prune_pack(&snap, &policy(STORE_POLICY), Some("2026-06-01")).expect("prune pack");
    assert!(active.inactive_conduits.is_empty());
    assert!(active.devices.is_empty());
}

const N1_POLICY: &str = r#"{
  "zones": [
    {"id": "CDE", "kind": "pci_cde", "selectors": ["prefix=10.10.50.0/24"]},
    {"id": "CORP", "kind": "internal", "selectors": ["prefix=10.10.10.0/24"]}
  ]
}"#;

const N1_EDGE: &str = "\
hostname edge
interface GigabitEthernet0/0
 ip address 10.10.10.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.12.1 255.255.255.252
 no shutdown
interface GigabitEthernet0/2
 ip address 10.0.13.1 255.255.255.252
 no shutdown
ip route 10.10.50.0 255.255.255.0 10.0.12.2
ip route 10.10.50.0 255.255.255.0 10.0.13.2 250
";

const N1_PRIMARY: &str = "\
hostname fw-primary
interface GigabitEthernet0/0
 ip address 10.0.12.2 255.255.255.252
 ip access-group FROM_CORP in
 no shutdown
interface GigabitEthernet0/1
 ip address 10.10.50.2 255.255.255.0
 ip access-group FROM_CDE in
 no shutdown
ip route 10.10.10.0 255.255.255.0 10.0.12.1
ip access-list extended FROM_CORP
 deny ip any any log
ip access-list extended FROM_CDE
 deny ip any any log
";

const N1_BACKUP: &str = "\
hostname fw-backup
interface GigabitEthernet0/0
 ip address 10.0.13.2 255.255.255.252
 no shutdown
interface GigabitEthernet0/1
 ip address 10.10.50.3 255.255.255.0
 ip access-group FROM_CDE in
 no shutdown
ip route 10.10.10.0 255.255.255.0 10.0.13.1
ip access-list extended FROM_CDE
 deny ip any any log
";

#[test]
fn n_minus_one_failover_exposes_unfiltered_backup_path() {
    let snap = ios_snapshot(&[
        ("edge", N1_EDGE),
        ("fw-primary", N1_PRIMARY),
        ("fw-backup", N1_BACKUP),
    ]);
    let pol = policy(N1_POLICY);
    let baseline = audit(&snap, &pol);
    assert_eq!(
        proof_status(&baseline, "CORP", "CDE", AddressFamily::Ipv4),
        ProofStatus::Isolated,
        "{:?}",
        baseline.findings
    );
    let with_failover = run_segmentation_audit(
        &snap,
        &pol,
        &SegmentationOptions {
            failover: true,
            ..opts()
        },
    )
    .expect("failover audit");
    assert!(with_failover.failure_scenarios_evaluated > 0);
    let f = with_failover
        .findings
        .iter()
        .find(|f| f.check == SegmentationCheck::FailoverIsolation)
        .unwrap_or_else(|| panic!("{:?}", with_failover.findings));
    assert_eq!(f.src_zone.as_deref(), Some("CORP"));
    assert_eq!(f.dst_zone.as_deref(), Some("CDE"));
    assert!(f.scenario.is_some());
    assert!(
        f.witness
            .as_ref()
            .is_some_and(|w| w.path.contains(&"fw-backup".to_string())),
        "{f:?}"
    );
}

const PLANT_POLICY: &str = r#"{
  "frameworks": ["iec_62443_3_3", "purdue"],
  "zones": [
    {"id": "ENTERPRISE", "kind": "enterprise_it", "selectors": ["prefix=10.4.0.0/24"]},
    {"id": "IDMZ", "kind": "purdue", "purdue_level": "l3_5_idmz", "selectors": ["prefix=10.35.0.0/24"]},
    {"id": "OPS", "kind": "purdue", "purdue_level": "l3", "selectors": ["prefix=10.3.0.0/24"]},
    {"id": "CELL-A", "kind": "purdue", "purdue_level": "l2", "cell_id": "A", "selectors": ["prefix=10.2.1.0/24"]},
    {"id": "CELL-B", "kind": "purdue", "purdue_level": "l2", "cell_id": "B", "selectors": ["prefix=10.2.2.0/24"]},
    {"id": "SIS", "kind": "purdue", "purdue_level": "sis", "selectors": ["prefix=10.1.9.0/24"]}
  ],
  "conduits": [
    {"id": "erp-to-mes", "from_zone": "ENTERPRISE", "to_zone": "OPS",
     "allowed_services": ["tcp/1433"], "justification": "ERP order sync",
     "owner": "it", "last_reviewed": "2026-05-01"},
    {"id": "oem-support", "from_zone": "IDMZ", "to_zone": "CELL-A", "kind": "vendor_access",
     "allowed_services": ["tcp/3389"], "justification": "OEM remote support",
     "owner": "ot", "last_reviewed": "2026-05-01"},
    {"id": "hmi-to-sis", "from_zone": "CELL-A", "to_zone": "SIS",
     "allowed_services": ["tcp/502"], "justification": "SIS status",
     "owner": "ot", "last_reviewed": "2026-05-01"}
  ]
}"#;

const PLANT_CORE: &str = "\
hostname plant-core
interface GigabitEthernet0/0
 ip address 10.4.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/1
 ip address 10.35.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/2
 ip address 10.3.0.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/3
 ip address 10.2.1.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/4
 ip address 10.2.2.1 255.255.255.0
 no shutdown
interface GigabitEthernet0/5
 ip address 10.1.9.1 255.255.255.0
 no shutdown
";

#[test]
fn flat_plant_violates_purdue_laws() {
    let snap = ios_snapshot(&[("plant-core", PLANT_CORE)]);
    let report = audit(&snap, &policy(PLANT_POLICY));
    let found = checks(&report);
    for expected in [
        "purdue_level_skip",
        "purdue_cell_breach",
        "purdue_sis_exposure",
        "purdue_conduit_illegal",
    ] {
        assert!(found.contains(&expected), "missing {expected}: {found:?}");
    }
    let illegal: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.check == SegmentationCheck::PurdueConduitIllegal)
        .filter_map(|f| f.conduit.as_deref())
        .collect();
    for c in ["erp-to-mes", "oem-support", "hmi-to-sis"] {
        assert!(
            illegal.contains(&c),
            "missing illegal conduit {c}: {illegal:?}"
        );
    }
    let erp = report
        .findings
        .iter()
        .find(|f| {
            f.check == SegmentationCheck::PurdueConduitIllegal
                && f.conduit.as_deref() == Some("erp-to-mes")
        })
        .expect("erp conduit");
    assert_eq!(erp.severity, Severity::Critical);
    assert!(!report.is_compliant(Severity::Critical));
}

#[test]
fn pci_scope_tiers_and_optimizer_on_flat_store() {
    let snap = ios_snapshot(&[("store-rtr", FLAT_STORE)]);
    let scope = run_pci_scope(&snap, &policy(STORE_POLICY), &opts()).expect("scope");
    let tier = |name: &str, kind: ScopeAssetKind| {
        scope
            .assets
            .iter()
            .find(|a| a.asset == name && a.kind == kind)
            .map(|a| a.tier)
    };
    assert_eq!(tier("CDE", ScopeAssetKind::Zone), Some(ScopeTier::Cde));
    assert_eq!(
        tier("CORP", ScopeAssetKind::Zone),
        Some(ScopeTier::ConnectedTo)
    );
    assert_eq!(
        tier("store-rtr", ScopeAssetKind::Device),
        Some(ScopeTier::ConnectedTo)
    );
    let corp = scope
        .assets
        .iter()
        .find(|a| a.asset == "CORP")
        .expect("corp asset");
    assert!(
        corp.reasons.iter().any(|r| r.contains("unauthorized")),
        "{corp:?}"
    );
    let cand = scope
        .candidates
        .iter()
        .find(|c| c.zone == "CORP")
        .expect("optimizer candidate");
    assert_eq!(cand.rank, 1);
    assert_eq!(cand.action, "block_unauthorized_path");
    assert!(cand.containment_points.contains(&"store-rtr".to_string()));
}

const ISOLATED_POLICY: &str = r#"{
  "zones": [
    {"id": "CDE", "kind": "pci_cde", "selectors": ["prefix=10.10.50.0/24"]},
    {"id": "GUEST", "kind": "internal", "selectors": ["prefix=10.10.10.0/24"]}
  ]
}"#;

const ISOLATED_STORE: &str = "\
hostname store-rtr
interface GigabitEthernet0/0
 ip address 10.10.50.1 255.255.255.0
 ip access-group CDE_IN in
 no shutdown
interface GigabitEthernet0/1
 ip address 10.10.10.1 255.255.255.0
 ip access-group GUEST_IN in
 no shutdown
ip access-list extended GUEST_IN
 deny ip any 10.10.50.0 0.0.0.255 log
 permit ip any any
ip access-list extended CDE_IN
 deny ip any 10.10.10.0 0.0.0.255 log
 permit ip any any
";

#[test]
fn proven_isolation_takes_zone_out_of_scope() {
    let snap = ios_snapshot(&[("store-rtr", ISOLATED_STORE)]);
    let scope = run_pci_scope(&snap, &policy(ISOLATED_POLICY), &opts()).expect("scope");
    let guest = scope
        .assets
        .iter()
        .find(|a| a.asset == "GUEST" && a.kind == ScopeAssetKind::Zone)
        .expect("guest zone");
    assert_eq!(guest.tier, ScopeTier::OutOfScope, "{guest:?}");
    assert!(scope.candidates.is_empty(), "{:?}", scope.candidates);
}

#[test]
fn evidence_bundle_detects_tampering_and_wrong_key() {
    let snap = ios_snapshot(&[("store-rtr", FILTERED_STORE)]);
    let pol = policy(STORE_POLICY);
    let report = audit(&snap, &pol);
    let scope = run_pci_scope(&snap, &pol, &opts()).expect("scope");
    let key = KeyMaterial::from_hex(&"11".repeat(32)).expect("key");
    let bundle = build_evidence_bundle(&snap, &pol, report, scope, Some(("qsa-2026", &key)))
        .expect("bundle");
    assert_eq!(bundle.payload.devices.len(), 1);
    let ok = verify_evidence_bundle(&bundle, Some(&key)).expect("verify");
    assert!(ok.is_valid() && ok.signature_valid == Some(true));

    let mut tampered = bundle.clone();
    tampered.payload.report.findings.clear();
    let bad = verify_evidence_bundle(&tampered, Some(&key)).expect("verify");
    assert!(!bad.digest_valid && !bad.is_valid());

    let other = KeyMaterial::from_hex(&"22".repeat(32)).expect("key");
    let wrong = verify_evidence_bundle(&bundle, Some(&other)).expect("verify");
    assert_eq!(wrong.signature_valid, Some(false));
    assert!(!wrong.is_valid());
}

#[test]
fn policy_validation_rejects_dangling_conduit_zone() {
    let err = ZoneConduitPolicy::from_json(
        r#"{"zones": [{"id": "A", "selectors": ["prefix=10.0.0.0/24"]}],
            "conduits": [{"id": "c", "from_zone": "A", "to_zone": "MISSING", "allowed_services": ["tcp/22"]}]}"#,
    )
    .expect_err("dangling zone");
    assert!(err.to_string().contains("MISSING"), "{err}");
}
