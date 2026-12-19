//! Integration tests for Phase 3: dormant residual filtering in
//! `UnknownsLedger` / parse warnings and `< 1 ms` structure hygiene equivalence
//! between `LoweringMode::Full` and `LoweringMode::ActiveOnly`.

use hier_config_codecs::codec_for_platform;
use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::{
    ConsumedNodes, LoweringOptions, NeutralConfig, NeutralDeviceConfig, ResidualConfig,
    StructureId, StructureKind, lower_tree_model_only_ref_with_codec_opts,
    lower_tree_with_codec_opts,
};
use hier_config_questions::{
    DefinedStructuresQuestion, EpistemicVerdict, FileParseStatusQuestion, InitIssuesQuestion,
    ParseWarningQuestion, UnknownsLedger, UnknownsLedgerQuestion, UnusedStructuresQuestion,
    ViConversionStatusQuestion, ViConversionWarningQuestion,
};
use hier_config_topology::NetworkSnapshot;
use std::collections::BTreeSet;

const CLEAN_IOS_WITH_DORMANT_STRUCTURES: &str = "\
hostname edge-1
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip access-group ACTIVE_IN in
 no shutdown
ip access-list extended ACTIVE_IN
 permit tcp any any eq 443
 deny ip any any
ip access-list extended ORPHAN_ACL
 permit ip 198.51.100.0 0.0.0.255 any
 deny ip any any
ip prefix-list ORPHAN_PFX seq 10 permit 203.0.113.0/24
route-map ORPHAN_RMAP permit 10
 match ip address prefix-list ORPHAN_PFX
";

fn lower_ios(cfg: &str, opts: LoweringOptions, retain_residual: bool) -> NeutralDeviceConfig {
    let tree = Tree::from_str(Platform::CiscoIos, cfg).expect("parse ios");
    let codec = codec_for_platform(Platform::CiscoIos).expect("ios codec");
    if retain_residual {
        lower_tree_with_codec_opts(&tree, codec, opts).expect("lower ios")
    } else {
        lower_tree_model_only_ref_with_codec_opts(&tree, codec, opts).expect("lower ios model-only")
    }
}

/// Builds a clean device whose `ResidualConfig` contains a dormant ACL subtree
/// tagged in `dormant_roots`, plus optional genuinely unmodeled active lines.
fn build_device_with_dormant_acl_residual(
    extra_interface_line: Option<&str>,
) -> NeutralDeviceConfig {
    let mut cfg = String::from(
        "\
hostname edge-1
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip access-group ACTIVE_IN in
 no shutdown
",
    );
    if let Some(extra) = extra_interface_line {
        cfg.push(' ');
        cfg.push_str(extra);
        cfg.push('\n');
    }
    cfg.push_str(
        "\
ip access-list extended ACTIVE_IN
 permit tcp any any eq 443
 deny ip any any
ip access-list extended ORPHAN_ACL
 permit ip 198.51.100.0 0.0.0.255 any
 deny ip any any
",
    );

    let tree = Tree::from_str(Platform::CiscoIos, &cfg).expect("parse ios");
    let codec = codec_for_platform(Platform::CiscoIos).expect("ios codec");
    let mut dev =
        lower_tree_model_only_ref_with_codec_opts(&tree, codec, LoweringOptions::active_only())
            .expect("lower ios active_only");

    // Mark everything consumed except the dormant ORPHAN_ACL subtree and any
    // optional unmodeled extra line, then project via `from_unconsumed_with_dormant`.
    let mut consumed = ConsumedNodes::for_tree(&tree);
    let mut dormant_source_roots: BTreeSet<NodeId> = BTreeSet::new();
    for top_id in tree.arena[tree.root].children.iter() {
        let text = tree
            .get(top_id)
            .map(|n| n.text.as_ref())
            .unwrap_or_default();
        if text == "ip access-list extended ORPHAN_ACL" {
            dormant_source_roots.insert(top_id);
        } else {
            consumed.mark_subtree(&tree, top_id);
        }
    }
    if let Some(extra) = extra_interface_line {
        for id in tree.descendants(tree.root) {
            if tree.get(id).is_some_and(|n| n.text.as_ref() == extra) {
                consumed.unmark(id);
            }
        }
    }

    let residual =
        ResidualConfig::from_unconsumed_with_dormant(&tree, &consumed, &dormant_source_roots)
            .expect("project residual");

    dev.residual = residual;
    dev
}

#[test]
fn dormant_acl_keeps_verdict_proven_and_zero_parse_warnings_until_opted_in() {
    let dev = build_device_with_dormant_acl_residual(None);
    assert!(
        !dev.residual.dormant_roots.is_empty(),
        "expected dormant_roots to tag unapplied ORPHAN_ACL"
    );
    assert!(
        dev.neutral
            .dormant_structures
            .as_deref()
            .is_some_and(|s| s.contains(&StructureId::new(StructureKind::Ipv4Acl, "ORPHAN_ACL"))),
        "expected ORPHAN_ACL in dormant_structures"
    );

    let snap = NetworkSnapshot::new().with_device("edge-1".to_string(), dev);

    // Default UnknownsLedger ignores dormant residual subtrees -> Proven.
    let ledger = UnknownsLedger::for_snapshot(&snap);
    assert_eq!(
        ledger.verdict,
        EpistemicVerdict::Proven,
        "unexpected entries: {:?}",
        ledger.entries
    );
    assert_eq!(ledger.affecting_count, 0);
    assert_eq!(ledger.critical_count, 0);
    assert!(
        !ledger
            .entries
            .iter()
            .any(|e| e.lineage.iter().any(|seg| seg.contains("ORPHAN_ACL"))),
        "dormant ACL must not appear in default UnknownsLedger"
    );

    // UnknownsLedgerQuestion defaults to include_dormant = false.
    let default_q_ledger = UnknownsLedgerQuestion::new().evaluate(&snap);
    assert_eq!(default_q_ledger.verdict, EpistemicVerdict::Proven);
    assert_eq!(default_q_ledger.affecting_count, 0);

    // Opt-in with_include_dormant(true) surfaces dormant subtrees for audit visibility.
    let audit_ledger = UnknownsLedgerQuestion::new()
        .with_include_dormant(true)
        .evaluate(&snap);
    assert_eq!(audit_ledger.verdict, EpistemicVerdict::Conditional);
    assert!(audit_ledger.affecting_count >= 1);
    assert!(
        audit_ledger
            .entries
            .iter()
            .any(|e| e.lineage.iter().any(|seg| seg.contains("ORPHAN_ACL"))),
        "expected ORPHAN_ACL to surface when with_include_dormant(true): {:?}",
        audit_ledger.entries
    );

    // ParseWarningQuestion and ViConversionWarningQuestion emit zero warnings for dormant subtrees.
    let parse_warnings = ParseWarningQuestion::new().execute(&snap);
    assert_eq!(
        parse_warnings.rows().len(),
        0,
        "unexpected parse warnings: {:?}",
        parse_warnings.rows()
    );

    let vi_warnings = ViConversionWarningQuestion::new().execute(&snap);
    assert_eq!(
        vi_warnings.rows().len(),
        0,
        "unexpected VI conversion warnings: {:?}",
        vi_warnings.rows()
    );

    let init_issues = InitIssuesQuestion::new().execute(&snap);
    assert_eq!(
        init_issues.rows().len(),
        0,
        "unexpected init issues: {:?}",
        init_issues.rows()
    );

    let file_status = FileParseStatusQuestion::new().execute(&snap);
    assert_eq!(file_status.rows().len(), 1);
    assert_eq!(
        file_status.rows()[0].get("Status").and_then(|v| v.as_str()),
        Some("PASSED")
    );
    assert_eq!(
        file_status.rows()[0]
            .get("Residual_Lines")
            .and_then(|v| v.as_u64()),
        Some(0)
    );

    let vi_status = ViConversionStatusQuestion::new().execute(&snap);
    assert_eq!(vi_status.rows().len(), 1);
    assert_eq!(
        vi_status.rows()[0].get("status").and_then(|v| v.as_str()),
        Some("PASS")
    );
}

#[test]
fn genuine_affecting_residual_still_downgrades_alongside_dormant_acl() {
    let dev = build_device_with_dormant_acl_residual(Some("service-policy output WAN_SHAPE"));
    let snap = NetworkSnapshot::new().with_device("edge-1".to_string(), dev);

    let default_ledger = UnknownsLedgerQuestion::new().evaluate(&snap);
    assert_eq!(default_ledger.verdict, EpistemicVerdict::Conditional);
    assert_eq!(default_ledger.affecting_count, 1);
    assert!(
        default_ledger
            .entries
            .iter()
            .any(|e| e.lineage.iter().any(|seg| seg.contains("WAN_SHAPE")))
    );
    assert!(
        !default_ledger
            .entries
            .iter()
            .any(|e| e.lineage.iter().any(|seg| seg.contains("ORPHAN_ACL")))
    );

    let audit_ledger = UnknownsLedgerQuestion::new()
        .with_include_dormant(true)
        .evaluate(&snap);
    assert!(audit_ledger.affecting_count > default_ledger.affecting_count);
    assert!(
        audit_ledger
            .entries
            .iter()
            .any(|e| e.lineage.iter().any(|seg| seg.contains("WAN_SHAPE")))
    );
    assert!(
        audit_ledger
            .entries
            .iter()
            .any(|e| e.lineage.iter().any(|seg| seg.contains("ORPHAN_ACL")))
    );

    let parse_warnings = ParseWarningQuestion::new().execute(&snap);
    assert_eq!(parse_warnings.rows().len(), 1);
    assert!(
        parse_warnings.rows()[0]
            .get("text")
            .and_then(|v| v.as_str())
            .is_some_and(|t| t.contains("WAN_SHAPE"))
    );
}

#[test]
fn unused_and_defined_structures_match_full_vs_active_only_with_and_without_residual() {
    let full_dev = lower_ios(
        CLEAN_IOS_WITH_DORMANT_STRUCTURES,
        LoweringOptions::full(),
        true,
    );
    let active_with_res = lower_ios(
        CLEAN_IOS_WITH_DORMANT_STRUCTURES,
        LoweringOptions::active_only(),
        true,
    );
    let active_no_res = lower_ios(
        CLEAN_IOS_WITH_DORMANT_STRUCTURES,
        LoweringOptions::active_only(),
        false,
    );

    assert!(
        active_no_res.residual.is_empty(),
        "retain_residual=false must hold an empty residual tree"
    );
    assert!(
        active_no_res
            .neutral
            .dormant_structures
            .as_deref()
            .is_some_and(|s| !s.is_empty()),
        "ActiveOnly must populate dormant_structures even when retain_residual=false"
    );

    let snap_full = NetworkSnapshot::new().with_device("edge-1".to_string(), full_dev);
    let snap_active_res = NetworkSnapshot::new().with_device("edge-1".to_string(), active_with_res);
    let snap_active_no_res =
        NetworkSnapshot::new().with_device("edge-1".to_string(), active_no_res);

    // 1. DefinedStructuresQuestion returns exact identical rows across all three modes.
    let def_full = DefinedStructuresQuestion::new().execute(&snap_full);
    let def_active_res = DefinedStructuresQuestion::new().execute(&snap_active_res);
    let def_active_no_res = DefinedStructuresQuestion::new().execute(&snap_active_no_res);
    assert_eq!(def_active_res, def_full);
    assert_eq!(def_active_no_res, def_full);
    assert!(
        def_active_no_res
            .rows()
            .iter()
            .any(|r| r.get("structure_name").and_then(|v| v.as_str()) == Some("ORPHAN_ACL"))
    );
    assert!(
        def_active_no_res
            .rows()
            .iter()
            .any(|r| r.get("structure_name").and_then(|v| v.as_str()) == Some("ACTIVE_IN"))
    );

    // 2. UnusedStructuresQuestion returns exact identical rows for ACLs across all three modes.
    let unused_acl_full = UnusedStructuresQuestion::new()
        .with_structure_kinds(vec![StructureKind::Ipv4Acl])
        .execute(&snap_full);
    let unused_acl_active_res = UnusedStructuresQuestion::new()
        .with_structure_kinds(vec![StructureKind::Ipv4Acl])
        .execute(&snap_active_res);
    let unused_acl_active_no_res = UnusedStructuresQuestion::new()
        .with_structure_kinds(vec![StructureKind::Ipv4Acl])
        .execute(&snap_active_no_res);
    assert_eq!(unused_acl_active_res, unused_acl_full);
    assert_eq!(unused_acl_active_no_res, unused_acl_full);
    assert_eq!(unused_acl_active_no_res.rows().len(), 1);
    assert_eq!(
        unused_acl_active_no_res.rows()[0]
            .get("structure_name")
            .and_then(|v| v.as_str()),
        Some("ORPHAN_ACL")
    );

    // 3. Unfiltered UnusedStructuresQuestion on an independent orphan set matches identically.
    let simple_cfg = "\
hostname edge-2
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ip access-group ACTIVE_IN in
 no shutdown
ip access-list extended ACTIVE_IN
 permit ip any any
ip access-list extended ORPHAN_ACL
 permit ip 198.51.100.0 0.0.0.255 any
ip prefix-list ORPHAN_PFX seq 10 permit 203.0.113.0/24
route-map ORPHAN_RMAP permit 10
";
    let s_full = NetworkSnapshot::new().with_device(
        "edge-2".to_string(),
        lower_ios(simple_cfg, LoweringOptions::full(), true),
    );
    let s_active_no_res = NetworkSnapshot::new().with_device(
        "edge-2".to_string(),
        lower_ios(simple_cfg, LoweringOptions::active_only(), false),
    );
    assert_eq!(
        UnusedStructuresQuestion::new().execute(&s_active_no_res),
        UnusedStructuresQuestion::new().execute(&s_full)
    );
    assert_eq!(
        DefinedStructuresQuestion::new().execute(&s_active_no_res),
        DefinedStructuresQuestion::new().execute(&s_full)
    );
}

#[test]
fn all_eleven_new_structure_kinds_roundtrip_through_defined_and_unused_questions() {
    let new_kinds = [
        (StructureKind::NetworkObjectGroup, "network_object_group"),
        (StructureKind::ServiceObjectGroup, "service_object_group"),
        (StructureKind::CommunityList, "community_list"),
        (StructureKind::AsPathAccessList, "as_path_access_list"),
        (StructureKind::NatPool, "nat_pool"),
        (StructureKind::PbrPolicy, "pbr_policy"),
        (StructureKind::SecurityZone, "security_zone"),
        (StructureKind::FirewallPolicy, "firewall_policy"),
        (StructureKind::LbPool, "lb_pool"),
        (StructureKind::VirtualServer, "virtual_server"),
        (StructureKind::NacUserRole, "nac_user_role"),
    ];

    let mut full_model = NeutralConfig::new();
    let mut active_model = NeutralConfig::new();
    for (kind, label) in new_kinds {
        let id = StructureId::new(kind, format!("ORPHAN_{label}"));
        full_model.dormant_structures_mut().insert(id.clone());
        active_model.dormant_structures_mut().insert(id);
    }

    let snap_full = NetworkSnapshot::new().with_device(
        "fw-1".to_string(),
        NeutralDeviceConfig::from_model(full_model),
    );
    let snap_active = NetworkSnapshot::new().with_device(
        "fw-1".to_string(),
        NeutralDeviceConfig::from_model(active_model),
    );

    let def_full = DefinedStructuresQuestion::new().execute(&snap_full);
    let def_active = DefinedStructuresQuestion::new().execute(&snap_active);
    assert_eq!(def_active, def_full);
    assert_eq!(def_active.rows().len(), new_kinds.len());

    let unused_full = UnusedStructuresQuestion::new().execute(&snap_full);
    let unused_active = UnusedStructuresQuestion::new().execute(&snap_active);
    assert_eq!(unused_active, unused_full);
    assert_eq!(unused_active.rows().len(), new_kinds.len());
}

#[test]
fn programmatic_neutral_config_structure_hygiene_via_derived_structure_graph() {
    use hier_config_ir::{InterfaceConfig, IpAccessList};
    use hier_config_questions::UndefinedReferencesQuestion;

    // 1. Purely programmatic NeutralConfig (no parser call): interface references "EDGE_IN".
    let mut model = NeutralConfig::new();
    model.system.hostname = Some("prog-r1".to_string());
    let mut gi0 = InterfaceConfig::new("GigabitEthernet0/0");
    gi0.security_mut().ingress_ipv4_acl = Some("EDGE_IN".to_string());
    model.interfaces.insert(gi0.name.clone(), gi0);

    let snap_undef = NetworkSnapshot::new()
        .with_device("prog-r1", NeutralDeviceConfig::from_model(model.clone()));
    let undef = UndefinedReferencesQuestion::new().execute(&snap_undef);
    assert_eq!(undef.len(), 1);
    assert_eq!(
        undef.rows()[0]
            .get("structure_name")
            .and_then(|v| v.as_str()),
        Some("EDGE_IN")
    );

    // 2. Define "EDGE_IN" plus an unreferenced "ORPHAN_ACL": UndefinedReferences clears and
    //    UnusedStructuresQuestion reports "ORPHAN_ACL".
    model.security_mut().ipv4_acls.insert(
        "EDGE_IN".to_string(),
        IpAccessList {
            name: "EDGE_IN".to_string(),
            lines: Vec::new(),
        },
    );
    model.security_mut().ipv4_acls.insert(
        "ORPHAN_ACL".to_string(),
        IpAccessList {
            name: "ORPHAN_ACL".to_string(),
            lines: Vec::new(),
        },
    );
    let snap_hygiene =
        NetworkSnapshot::new().with_device("prog-r1", NeutralDeviceConfig::from_model(model));
    assert_eq!(
        UndefinedReferencesQuestion::new()
            .execute(&snap_hygiene)
            .len(),
        0
    );
    let unused = UnusedStructuresQuestion::new().execute(&snap_hygiene);
    assert_eq!(unused.len(), 1);
    assert_eq!(
        unused.rows()[0]
            .get("structure_name")
            .and_then(|v| v.as_str()),
        Some("ORPHAN_ACL")
    );
}
