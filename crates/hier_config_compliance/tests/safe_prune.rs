//! Integration tests for Wave 1.4 — Automated Dead-Config & Technical-Debt
//! Decommissioner (`Safe Prune`).

#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::assert_is_empty
)]

use hier_config_codecs::lower_tree;
use hier_config_compliance::{
    PruneCandidate, PruneCandidateKind, PruneCategory, PruneSafetyVerdict, SafePruneOptions,
    SafePruneQuestion, discover_prune_candidates, run_safe_prune, synthesize_pruned_config,
    verify_safe_prune,
};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{DeviceConfig, StructureKind};
use hier_config_topology::NetworkSnapshot;

fn parse_device(platform: Platform, cfg: &str) -> DeviceConfig {
    let tree = Tree::from_str(platform, cfg).expect("parse vendor config");
    lower_tree(&tree).expect("lower vendor config")
}

#[test]
fn cisco_ios_unused_structures_and_shadowed_acl_lines_proven_safe() {
    let ios_cfg = "\
hostname edge-ios
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.0
 ip access-group ACTIVE_EDGE_IN in
 no shutdown
interface GigabitEthernet0/1
 ip address 10.0.2.1 255.255.255.0
 no shutdown
ip access-list extended ACTIVE_EDGE_IN
 permit tcp any any eq 443
 permit tcp 10.0.1.0 0.0.0.255 any eq 443
 deny ip any any
ip access-list extended DEAD_LEGACY_ACL
 permit ip 198.51.100.0 0.0.0.255 any
 deny ip any any
ip prefix-list DEAD_PFX seq 10 permit 203.0.113.0/24
ip community-list standard DEAD_COMM permit 65001:100
route-map DEAD_RMAP permit 10
 match ip address prefix-list DEAD_PFX
";

    let dev = parse_device(Platform::CiscoIos, ios_cfg);
    let snapshot = NetworkSnapshot::new().with_device("edge-ios", dev);

    let report = run_safe_prune(&snapshot, &SafePruneOptions::default()).expect("run safe prune");
    assert!(
        report.overall_verdict.is_safe(),
        "expected ProvenSafe overall verdict, got {:?}",
        report.overall_verdict
    );
    assert_eq!(report.devices.len(), 1);

    let plan = &report.devices[0];
    assert_eq!(plan.node, "edge-ios");
    assert_eq!(plan.verdict, PruneSafetyVerdict::ProvenSafe);
    assert_eq!(plan.proof_evidence.reachability_delta_count, 0);
    assert_eq!(plan.proof_evidence.route_delta_count, 0);
    assert_eq!(plan.proof_evidence.bgp_rib_delta_count, 0);

    // Unused ACL, prefix-list (transitively dead via DEAD_RMAP), community-list, and route-map detected.
    let has_unused = |kind: StructureKind, name: &str| {
        plan.proven_safe_candidates.iter().any(|c| {
            matches!(
                &c.detail,
                PruneCandidateKind::UnusedStructure {
                    structure_kind,
                    name: n
                } if *structure_kind == kind && n == name
            )
        })
    };
    assert!(has_unused(StructureKind::Ipv4Acl, "DEAD_LEGACY_ACL"));
    assert!(has_unused(StructureKind::RoutePolicy, "DEAD_RMAP"));
    assert!(has_unused(StructureKind::PrefixList, "DEAD_PFX"));
    assert!(has_unused(StructureKind::CommunityList, "DEAD_COMM"));

    // Active ACL must NEVER be flagged as unused.
    assert!(!has_unused(StructureKind::Ipv4Acl, "ACTIVE_EDGE_IN"));

    // Shadowed line inside ACTIVE_EDGE_IN must be detected and pruned safely.
    assert!(
        plan.shadowed_rules_pruned >= 1,
        "expected at least 1 shadowed rule pruned in ACTIVE_EDGE_IN, got {:?}",
        plan.proven_safe_candidates
    );
    assert!(plan.tcam_lines_reclaimed >= 5);

    // Minimal remediation and exact rollback lines must be emitted.
    assert!(
        !plan.remediation_lines.is_empty(),
        "expected non-empty remediation lines"
    );
    assert!(
        !plan.rollback_lines.is_empty(),
        "expected non-empty rollback lines"
    );
    let rem_text = plan.remediation_lines.join("\n");
    let rb_text = plan.rollback_lines.join("\n");
    assert!(
        rem_text.contains("no ip access-list extended DEAD_LEGACY_ACL"),
        "expected DEAD_LEGACY_ACL removal in remediation:\n{rem_text}"
    );
    assert!(
        rb_text.contains("ip access-list extended DEAD_LEGACY_ACL"),
        "expected DEAD_LEGACY_ACL restoration in rollback:\n{rb_text}"
    );
}

#[test]
fn active_referenced_objects_never_flagged_and_forced_behavioral_delta_rejected() {
    let r1_cfg = "\
hostname r1
interface GigabitEthernet0/0
 ip address 10.10.0.1 255.255.255.252
 ip access-group ALLOW_WEB in
 no shutdown
interface Loopback0
 ip address 10.100.0.1 255.255.255.255
 no shutdown
ip access-list extended ALLOW_WEB
 permit tcp any any eq 443
 deny ip any any
ip route 10.200.0.0 255.255.255.0 10.10.0.2
";
    let r2_cfg = "\
hostname r2
interface GigabitEthernet0/0
 ip address 10.10.0.2 255.255.255.252
 no shutdown
interface Loopback0
 ip address 10.200.0.1 255.255.255.255
 no shutdown
ip route 10.100.0.0 255.255.255.0 10.10.0.1
";

    let r1 = parse_device(Platform::CiscoIos, r1_cfg);
    let r2 = parse_device(Platform::CiscoIos, r2_cfg);
    let baseline = NetworkSnapshot::new()
        .with_device("r1", r1.clone())
        .with_device("r2", r2);

    // 1. Discovery must NOT flag active ALLOW_WEB ACL.
    let candidates =
        discover_prune_candidates(&baseline, &SafePruneOptions::default()).expect("discover");
    assert!(
        candidates.iter().all(|c| !matches!(
            &c.detail,
            PruneCandidateKind::UnusedStructure { name, .. } if name == "ALLOW_WEB"
        )),
        "active ACL ALLOW_WEB must never be flagged as dead: {candidates:?}"
    );

    // 2. Forcing removal of the active ACL produces a behavioral reachability delta and is REJECTED.
    let forced_acl_candidate = PruneCandidate {
        node: "r1".to_string(),
        category: PruneCategory::UnusedStructures,
        detail: PruneCandidateKind::UnusedStructure {
            structure_kind: StructureKind::Ipv4Acl,
            name: "ALLOW_WEB".to_string(),
        },
        estimated_tcam_lines: 2,
        reason: "forced removal test".to_string(),
    };
    let synth = synthesize_pruned_config(&r1, &[forced_acl_candidate], Platform::CiscoIos)
        .expect("synthesize forced removal");
    let mut candidate_snap = baseline.clone();
    candidate_snap.insert_devices([("r1".to_string(), synth.device)]);

    let verdict = verify_safe_prune(&baseline, &candidate_snap, None).expect("verify");
    match verdict {
        PruneSafetyVerdict::RejectedBehavioralDelta {
            reachability_deltas,
            ..
        } => {
            assert!(
                !reachability_deltas.is_empty(),
                "removing active ALLOW_WEB ACL must trigger non-empty reachability_deltas"
            );
        }
        PruneSafetyVerdict::ProvenSafe => {
            panic!("removing an active ACL that alters forwarding must NEVER be ProvenSafe");
        }
    }

    // 3. Forcing a route change (removing a static route on r1) produces route_deltas and is REJECTED.
    let mut r1_no_route = r1;
    std::sync::Arc::make_mut(&mut r1_no_route.neutral.routing)
        .static_routes
        .clear();
    let mut route_changed_snap = baseline.clone();
    route_changed_snap.insert_devices([("r1".to_string(), r1_no_route)]);
    let route_verdict = verify_safe_prune(&baseline, &route_changed_snap, None).expect("verify");
    match route_verdict {
        PruneSafetyVerdict::RejectedBehavioralDelta { route_deltas, .. } => {
            assert!(
                !route_deltas.is_empty(),
                "removing an active static route must trigger non-empty route_deltas"
            );
        }
        PruneSafetyVerdict::ProvenSafe => {
            panic!("removing an active static route must NEVER be ProvenSafe");
        }
    }
}

#[test]
fn orphan_admin_down_vlan_and_svi_detected_and_pruned_safely() {
    let eos_cfg = "\
hostname leaf-eos
vlan 10
 name ACTIVE_USERS
vlan 999
 name DECOMMISSIONED_LEGACY
 state suspend
interface Ethernet1
 switchport access vlan 10
 no shutdown
interface Vlan10
 ip address 10.10.10.1/24
 no shutdown
interface Vlan999
 ip address 10.99.99.1/24
 shutdown
ip access-list DEAD_EOS_ACL
 10 permit ip 192.0.2.0/24 any
";

    let dev = parse_device(Platform::AristaEos, eos_cfg);
    let snapshot = NetworkSnapshot::new().with_device("leaf-eos", dev);

    let report = run_safe_prune(&snapshot, &SafePruneOptions::default()).expect("run safe prune");
    assert!(report.overall_verdict.is_safe());
    assert_eq!(report.devices.len(), 1);
    let plan = &report.devices[0];
    assert_eq!(plan.platform, "arista_eos");
    assert_eq!(plan.verdict, PruneSafetyVerdict::ProvenSafe);

    // VLAN 999 + shutdown SVI Vlan999 must be pruned; active VLAN 10 must NOT be pruned.
    assert!(plan.proven_safe_candidates.iter().any(|c| matches!(
        &c.detail,
        PruneCandidateKind::OrphanVlan { vlan_id: 999, svi_interface: Some(svi) } if svi == "Vlan999"
    )));
    assert!(!plan.proven_safe_candidates.iter().any(|c| matches!(
        &c.detail,
        PruneCandidateKind::OrphanVlan { vlan_id: 10, .. }
    )));
    assert!(plan.proven_safe_candidates.iter().any(|c| matches!(
        &c.detail,
        PruneCandidateKind::UnusedStructure { structure_kind: StructureKind::Ipv4Acl, name } if name == "DEAD_EOS_ACL"
    )));
    assert!(!plan.remediation_lines.is_empty());
    assert!(!plan.rollback_lines.is_empty());
}

#[test]
fn multi_vendor_juniper_junos_unused_policy_and_category_filter() {
    let junos_cfg = "\
system {
    host-name border-junos;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.50.0.1/24;
            }
        }
    }
}
policy-options {
    prefix-list DEAD_JUNOS_PFX {
        198.51.100.0/24;
    }
    policy-statement DEAD_JUNOS_POLICY {
        term T1 {
            from {
                prefix-list DEAD_JUNOS_PFX;
            }
            then accept;
        }
    }
}
";

    let dev = parse_device(Platform::JuniperJunos, junos_cfg);
    let snapshot = NetworkSnapshot::new().with_device("border-junos", dev);

    // Category filter: only shadowed_rules -> zero candidates for this config.
    let shadowed_only = SafePruneOptions {
        categories: vec![PruneCategory::ShadowedRules],
        ..SafePruneOptions::default()
    };
    let empty_report = run_safe_prune(&snapshot, &shadowed_only).expect("shadowed only");
    assert_eq!(empty_report.total_candidates_discovered, 0);

    // Full SafePruneQuestion execution returns deterministic AnswerTable + ProvenSafe report.
    let question = SafePruneQuestion::new()
        .with_nodes(vec!["border-*".to_string()])
        .with_categories(vec![PruneCategory::UnusedStructures]);
    let report = question.execute_report(&snapshot).expect("junos report");
    assert!(report.overall_verdict.is_safe());
    assert_eq!(report.devices.len(), 1);
    let plan = &report.devices[0];
    assert_eq!(plan.platform, "juniper_junos");
    assert!(plan.pruned_objects_count >= 1);
    assert!(!plan.remediation_lines.is_empty());
    assert!(!plan.rollback_lines.is_empty());

    let table = question.execute(&snapshot).expect("junos answer table");
    assert!(!table.rows().is_empty());
}
