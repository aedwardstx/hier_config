//! Integration tests for Wave 1.3 — Semantic Compliance Workflows:
//! - Phase 1: Compliance Diamond across Cisco IOS, Arista EOS, Juniper Junos (Tiers 0–4,
//!   convergence gap, rollback fidelity, epistemic verdict)
//! - Phase 2: Tag-Filter Domain Confinement + Multi-Vendor `SemanticRemediationReporter`
//! - Phase 3: Stepwise Intermediate Trajectory (`S_0..S_k`) catching transient undefined
//!   ACL and route-map references
//! - Phase 5: Automated Safe Reordering (`suggest_safe_reordering`) eliminating hazards

#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::assert_is_empty
)]

use std::collections::BTreeSet;

use hier_config_compliance::{
    ComplianceAnalyzeOptions, ComplianceRiskTier, SemanticCompliancePlan,
    SemanticRemediationReporter, TagConfinementContract, count_trajectory_hazards,
    reorder_stanzas_safely,
};
use hier_config_core::{MatchRule, Platform, StringPattern, TagRule};
use hier_config_ir::StructureKind;
use hier_config_questions_core::EpistemicVerdict;

#[test]
fn compliance_diamond_tier0_syntactic_noop_across_vendors() {
    let ios_running = "\
hostname edge-1
ntp server 10.0.0.1
ntp server 10.0.0.2
";
    let ios_intended = "\
hostname edge-1
ntp server 10.0.0.2
ntp server 10.0.0.1
";
    let plan =
        SemanticCompliancePlan::analyze(ios_running, ios_intended, Platform::CiscoIos, None, None)
            .expect("ios tier0");

    assert!(plan.change_delta.is_empty());
    assert!(plan.rollback_drift.is_empty());
    assert!(
        plan.convergence_gap
            .as_ref()
            .is_some_and(hier_config_ir::SemanticDiff::is_empty),
        "convergence_gap: {:?}",
        plan.convergence_gap
    );
    assert_eq!(plan.risk_tier, ComplianceRiskTier::Tier0SyntacticNoOp);
    assert_eq!(plan.epistemic_verdict, EpistemicVerdict::Proven);
}

#[test]
fn compliance_diamond_tier1_management_across_ios_eos_junos() {
    let cases = [
        (
            Platform::CiscoIos,
            "hostname ios-1\nntp server 10.0.0.1\n",
            "hostname ios-1\nntp server 10.0.0.1\nntp server 192.0.2.123\n",
        ),
        (
            Platform::AristaEos,
            "hostname eos-1\nntp server 10.0.0.1\n",
            "hostname eos-1\nntp server 10.0.0.1\nntp server 192.0.2.123\n",
        ),
        (
            Platform::JuniperJunos,
            "set system host-name junos-1\nset system ntp server 10.0.0.1\n",
            "set system host-name junos-1\nset system ntp server 10.0.0.1\nset system ntp server 192.0.2.123\n",
        ),
    ];

    for (platform, running, intended) in cases {
        let plan = SemanticCompliancePlan::analyze(running, intended, platform, None, None)
            .expect("analyze management drift");

        assert!(
            !plan.change_delta.is_empty(),
            "{platform:?} should detect management change_delta"
        );
        assert_eq!(
            plan.risk_tier,
            ComplianceRiskTier::Tier1ManagementCosmetic,
            "{platform:?} should classify as Tier 1"
        );
        assert_eq!(
            plan.epistemic_verdict,
            EpistemicVerdict::Proven,
            "{platform:?} should be Proven"
        );
        assert!(
            plan.rollback_drift.is_empty(),
            "{platform:?} rollback should restore running state cleanly, got: {:?} (rollback_lines: {:?})",
            plan.rollback_drift,
            plan.rollback_lines
        );
        assert!(
            plan.convergence_gap
                .as_ref()
                .is_some_and(hier_config_ir::SemanticDiff::is_empty),
            "{platform:?} future should converge to intended, got: {:?} (rem_lines: {:?})",
            plan.convergence_gap,
            plan.remediation_lines
        );
    }
}

#[test]
fn compliance_diamond_tier2_security_and_tier3_forwarding() {
    let acl_running = "\
hostname fw-1
ip access-list extended EDGE_IN
  10 permit tcp any any eq 443
";
    let acl_intended = "\
hostname fw-1
ip access-list extended EDGE_IN
  10 permit tcp any any eq 443
  20 deny ip any any
";
    let sec_plan =
        SemanticCompliancePlan::analyze(acl_running, acl_intended, Platform::CiscoIos, None, None)
            .expect("tier2 security");
    assert_eq!(sec_plan.risk_tier, ComplianceRiskTier::Tier2PolicySecurity);
    assert_eq!(sec_plan.epistemic_verdict, EpistemicVerdict::Proven);
    assert!(sec_plan.rollback_drift.is_empty());

    let bgp_running = "\
hostname r1
interface GigabitEthernet0/1
  ip address 10.0.0.1 255.255.255.252
  mtu 1500
router bgp 65001
  neighbor 10.0.0.2 remote-as 65002
";
    let bgp_intended = "\
hostname r1
interface GigabitEthernet0/1
  ip address 10.0.0.1 255.255.255.252
  mtu 9000
router bgp 65001
  neighbor 10.0.0.2 remote-as 65002
  neighbor 10.0.0.6 remote-as 65003
";
    let fwd_plan =
        SemanticCompliancePlan::analyze(bgp_running, bgp_intended, Platform::CiscoIos, None, None)
            .expect("tier3 forwarding");
    assert_eq!(
        fwd_plan.risk_tier,
        ComplianceRiskTier::Tier3ControlPlaneForwarding
    );
    assert!(fwd_plan.mutated_domains().contains("interfaces"));
    assert!(fwd_plan.mutated_domains().contains("routing"));
    assert!(fwd_plan.rollback_drift.is_empty());
}

#[test]
fn compliance_diamond_tier4_unmodeled_residual_triggers_conditional_or_unverifiable() {
    let running = "\
hostname r1
ntp server 10.0.0.1
";
    let intended = "\
hostname r1
ntp server 10.0.0.1
router lisp
  database-mapping 10.1.0.0/24 192.0.2.1 priority 1 weight 50
";
    let plan = SemanticCompliancePlan::analyze(running, intended, Platform::CiscoIos, None, None)
        .expect("tier4 residual");

    assert!(plan.residual_delta.has_non_cosmetic_changes());
    assert_eq!(plan.risk_tier, ComplianceRiskTier::Tier4UnmodeledResidual);
    assert_ne!(plan.epistemic_verdict, EpistemicVerdict::Proven);
}

#[test]
fn tag_confinement_pass_and_violation_with_convergence_gap() {
    let running = "\
hostname edge-1
ntp server 10.0.0.1
router bgp 65001
  neighbor 10.0.0.2 remote-as 65002
";
    let intended = "\
hostname edge-1
ntp server 10.0.0.1
ntp server 192.0.2.123
router bgp 65001
  neighbor 10.0.0.2 remote-as 65002
  neighbor 10.0.0.6 remote-as 65003
";

    // 1. Cleanly scoped `ntp` tag rule: only NTP lines are remediated.
    let ntp_rule = TagRule {
        match_rules: vec![MatchRule {
            startswith: Some(StringPattern::Single("ntp ".to_string())),
            ..MatchRule::default()
        }],
        apply_tags: BTreeSet::from(["ntp".to_string()]),
    };
    let clean_opts = ComplianceAnalyzeOptions {
        tag_rules: vec![ntp_rule],
        include_tags: vec!["ntp".to_string()],
        ..ComplianceAnalyzeOptions::default()
    };
    let clean_plan = SemanticCompliancePlan::analyze_with_options(
        running,
        intended,
        Platform::CiscoIos,
        &clean_opts,
    )
    .expect("clean tagged plan");

    // Convergence gap must be non-empty because the BGP neighbor drift was excluded by tag filter!
    let gap = clean_plan
        .convergence_gap
        .as_ref()
        .expect("convergence gap");
    assert!(
        !gap.by_domain("routing").is_empty(),
        "excluded BGP drift should surface in convergence_gap"
    );
    assert!(clean_plan.rollback_drift.is_empty());

    let contract = TagConfinementContract {
        tag: "ntp".to_string(),
        allowed_domains: BTreeSet::from(["management".to_string()]),
        forbidden_domains: BTreeSet::from(["routing".to_string(), "security".to_string()]),
    };
    let pass_report = clean_plan.verify_tag_confinement(&contract);
    assert!(
        pass_report.passed,
        "properly tagged ntp sweep should pass confinement: {:?}",
        pass_report.violations
    );
    assert!(pass_report.violations.is_empty());

    // 2. Misconfigured tag rule accidentally pulls in `router bgp` under the `ntp` tag!
    let buggy_rules = vec![
        TagRule {
            match_rules: vec![MatchRule {
                startswith: Some(StringPattern::Single("ntp ".to_string())),
                ..MatchRule::default()
            }],
            apply_tags: BTreeSet::from(["ntp".to_string()]),
        },
        TagRule {
            match_rules: vec![MatchRule {
                startswith: Some(StringPattern::Single("router bgp".to_string())),
                ..MatchRule::default()
            }],
            apply_tags: BTreeSet::from(["ntp".to_string()]),
        },
    ];
    let buggy_opts = ComplianceAnalyzeOptions {
        tag_rules: buggy_rules,
        include_tags: vec!["ntp".to_string()],
        ..ComplianceAnalyzeOptions::default()
    };
    let buggy_plan = SemanticCompliancePlan::analyze_with_options(
        running,
        intended,
        Platform::CiscoIos,
        &buggy_opts,
    )
    .expect("buggy tagged plan");

    let fail_report = buggy_plan.verify_tag_confinement(&contract);
    assert!(!fail_report.passed);
    assert!(!fail_report.violations.is_empty());
    assert!(
        fail_report.violations.iter().any(|v| v.domain == "routing"),
        "confinement must flag forbidden routing mutation"
    );
}

#[test]
fn multi_vendor_semantic_remediation_reporter_aggregates_across_three_platforms() {
    let ios_plan = SemanticCompliancePlan::analyze(
        "hostname ios-1\nntp server 10.0.0.1\n",
        "hostname ios-1\nntp server 10.0.0.1\nntp server 192.0.2.123\n",
        Platform::CiscoIos,
        None,
        None,
    )
    .expect("ios");

    let eos_plan = SemanticCompliancePlan::analyze(
        "hostname eos-1\nntp server 10.0.0.1\n",
        "hostname eos-1\nntp server 10.0.0.1\nntp server 192.0.2.123\n",
        Platform::AristaEos,
        None,
        None,
    )
    .expect("eos");

    let junos_plan = SemanticCompliancePlan::analyze(
        "set system host-name junos-1\nset system ntp server 10.0.0.1\n",
        "set system host-name junos-1\nset system ntp server 10.0.0.1\nset system ntp server 192.0.2.123\n",
        Platform::JuniperJunos,
        None,
        None,
    )
    .expect("junos");

    let compliant_plan = SemanticCompliancePlan::analyze(
        "hostname spine-1\nntp server 192.0.2.123\n",
        "hostname spine-1\nntp server 192.0.2.123\n",
        Platform::CiscoIos,
        None,
        None,
    )
    .expect("compliant");

    let fleet = SemanticRemediationReporter::aggregate(&[
        ("ios-1".to_string(), Platform::CiscoIos, ios_plan),
        ("eos-1".to_string(), Platform::AristaEos, eos_plan),
        ("junos-1".to_string(), Platform::JuniperJunos, junos_plan),
        ("spine-1".to_string(), Platform::CiscoIos, compliant_plan),
    ]);

    assert_eq!(fleet.total_devices, 4);
    assert_eq!(fleet.drifted_devices, 3);
    assert_eq!(fleet.compliant_devices, 1);
    assert!(
        fleet.rollback_fidelity_failures.is_empty(),
        "rollback failures: {:?}",
        fleet.rollback_fidelity_failures
    );
    assert!(fleet.convergence_gap_devices.is_empty());

    let mgmt = fleet
        .domain_rollups
        .iter()
        .find(|r| r.domain == "management")
        .expect("management rollup");
    assert_eq!(mgmt.device_count, 3);
    assert_eq!(mgmt.platforms.len(), 3);
    assert!(mgmt.platforms.contains("cisco_ios"));
    assert!(mgmt.platforms.contains("arista_eos"));
    assert!(mgmt.platforms.contains("juniper_junos"));

    let table = fleet.to_answer_table();
    assert!(!table.rows().is_empty());
}

#[test]
fn stepwise_trajectory_catches_transient_undefined_acl_and_reordering_eliminates_hazard() {
    let running = "\
hostname edge-1
ip access-list extended OLD_EDGE_IN
  10 permit tcp any any eq 443
interface GigabitEthernet0/1
  ip address 10.0.0.1 255.255.255.0
  ip access-group OLD_EDGE_IN in
";
    let intended = "\
hostname edge-1
interface GigabitEthernet0/1
  ip address 10.0.0.1 255.255.255.0
  ip access-group NEW_EDGE_IN in
ip access-list extended NEW_EDGE_IN
  10 permit tcp any any eq 443
  20 deny ip any any
";

    let opts = ComplianceAnalyzeOptions {
        stepwise: true,
        reorder: true,
        ..ComplianceAnalyzeOptions::default()
    };
    let plan =
        SemanticCompliancePlan::analyze_with_options(running, intended, Platform::CiscoIos, &opts)
            .expect("analyze acl swap");

    // Demonstrate explicit unsafe stanza order:
    // 1. Delete OLD_EDGE_IN while interface still references it -> undefined OLD_EDGE_IN
    // 2. Switch interface to NEW_EDGE_IN before NEW_EDGE_IN is created -> undefined NEW_EDGE_IN
    // 3. Create NEW_EDGE_IN
    let unsafe_stanzas = vec![
        vec!["no ip access-list extended OLD_EDGE_IN".to_string()],
        vec![
            "interface GigabitEthernet0/1".to_string(),
            "  no ip access-group OLD_EDGE_IN in".to_string(),
            "  ip access-group NEW_EDGE_IN in".to_string(),
        ],
        vec![
            "ip access-list extended NEW_EDGE_IN".to_string(),
            "  10 permit tcp any any eq 443".to_string(),
            "  20 deny ip any any".to_string(),
        ],
    ];

    let unsafe_steps = plan
        .evaluate_custom_stanzas(&unsafe_stanzas)
        .expect("evaluate unsafe stanzas");
    assert!(
        count_trajectory_hazards(&unsafe_steps) > 0,
        "unsafe stanza order must catch transient undefined ACL references"
    );
    assert!(
        unsafe_steps[0]
            .undefined_references
            .iter()
            .any(|u| u.kind == StructureKind::Ipv4Acl && u.name == "OLD_EDGE_IN"),
        "step 1 must flag deleted-while-attached OLD_EDGE_IN"
    );
    assert!(
        unsafe_steps[1]
            .undefined_references
            .iter()
            .any(|u| u.kind == StructureKind::Ipv4Acl && u.name == "NEW_EDGE_IN"),
        "step 2 must flag attached-before-defined NEW_EDGE_IN"
    );

    // Now apply Phase 5 safe reordering to the exact same stanzas and re-verify!
    let safe_stanzas = reorder_stanzas_safely(&unsafe_stanzas);
    assert!(safe_stanzas[0][0].starts_with("ip access-list extended NEW_EDGE_IN"));
    assert!(safe_stanzas[1][0].starts_with("interface GigabitEthernet0/1"));
    assert!(safe_stanzas[2][0].starts_with("no ip access-list extended OLD_EDGE_IN"));

    let safe_steps = plan
        .evaluate_custom_stanzas(&safe_stanzas)
        .expect("evaluate safe stanzas");
    assert_eq!(
        count_trajectory_hazards(&safe_steps),
        0,
        "reordered trajectory must have zero transient hazards: {safe_steps:?}"
    );

    // Also verify `plan.safe_reordering` computed during `analyze_with_options(reorder: true)`
    let reordering = plan.safe_reordering.as_ref().expect("safe_reordering");
    assert!(reordering.hazards_eliminated);
    assert_eq!(reordering.reordered_hazard_count, 0);
}

#[test]
fn stepwise_trajectory_catches_transient_undefined_route_map_and_reordering_eliminates_hazard() {
    let running = "\
hostname r1
router bgp 65001
  neighbor 10.0.0.2 remote-as 65002
";
    let intended = "\
hostname r1
router bgp 65001
  neighbor 10.0.0.2 remote-as 65002
  neighbor 10.0.0.2 route-map NEW_BGP_IN in
route-map NEW_BGP_IN permit 10
  set local-preference 200
";

    let opts = ComplianceAnalyzeOptions {
        stepwise: true,
        reorder: true,
        ..ComplianceAnalyzeOptions::default()
    };
    let plan =
        SemanticCompliancePlan::analyze_with_options(running, intended, Platform::CiscoIos, &opts)
            .expect("analyze bgp route-map");

    // In default order, `router bgp 65001` attaches `NEW_BGP_IN` before `route-map NEW_BGP_IN` exists.
    let unsafe_stanzas = vec![
        vec![
            "router bgp 65001".to_string(),
            "  neighbor 10.0.0.2 route-map NEW_BGP_IN in".to_string(),
        ],
        vec![
            "route-map NEW_BGP_IN permit 10".to_string(),
            "  set local-preference 200".to_string(),
        ],
    ];

    let unsafe_steps = plan
        .evaluate_custom_stanzas(&unsafe_stanzas)
        .expect("unsafe bgp steps");
    assert!(
        unsafe_steps[0]
            .undefined_references
            .iter()
            .any(|u| u.kind == StructureKind::RoutePolicy && u.name == "NEW_BGP_IN"),
        "step 1 must detect transient undefined route-map NEW_BGP_IN"
    );

    let safe_stanzas = reorder_stanzas_safely(&unsafe_stanzas);
    let safe_steps = plan
        .evaluate_custom_stanzas(&safe_stanzas)
        .expect("safe bgp steps");
    assert_eq!(count_trajectory_hazards(&safe_steps), 0);

    let reordering = plan.safe_reordering.as_ref().expect("safe_reordering");
    assert!(reordering.hazards_eliminated);
    assert_eq!(reordering.reordered_hazard_count, 0);
}
