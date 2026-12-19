//! Integration tests for Phase 3: dormant residual filtering in
//! `UnknownsLedger` / parse warnings and `< 1 ms` structure hygiene equivalence
//! between `LoweringMode::Full` and `LoweringMode::ActiveOnly`.

use crate::common::{row_str, row_u64, snap_from_models};
use hier_config_codecs::codec_for_platform;
use hier_config_core::{Platform, Tree};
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

fn has_lineage(ledger: &UnknownsLedger, needle: &str) -> bool {
    ledger
        .entries
        .iter()
        .any(|e| e.lineage.iter().any(|seg| seg.contains(needle)))
}

/// Builds a clean device whose `ResidualConfig` contains a dormant ACL subtree
/// tagged in `dormant_roots`, plus optional genuinely unmodeled active lines.
fn build_device_with_dormant_acl_residual(
    extra_interface_line: Option<&str>,
) -> NeutralDeviceConfig {
    let extra_ln = extra_interface_line
        .map(|e| format!(" {e}\n"))
        .unwrap_or_default();
    let cfg = format!(
        "hostname edge-1\ninterface GigabitEthernet0/0\n ip address 192.0.2.1 255.255.255.0\n ip access-group ACTIVE_IN in\n no shutdown\n{extra_ln}ip access-list extended ACTIVE_IN\n permit tcp any any eq 443\n deny ip any any\nip access-list extended ORPHAN_ACL\n permit ip 198.51.100.0 0.0.0.255 any\n deny ip any any\n"
    );

    let tree = Tree::from_str(Platform::CiscoIos, &cfg).expect("parse ios");
    let codec = codec_for_platform(Platform::CiscoIos).expect("ios codec");
    let mut dev =
        lower_tree_model_only_ref_with_codec_opts(&tree, codec, LoweringOptions::active_only())
            .expect("lower ios active_only");

    // Mark everything consumed except the dormant ORPHAN_ACL subtree and any
    // optional unmodeled extra line, then project via `from_unconsumed_with_dormant`.
    let mut consumed = ConsumedNodes::for_tree(&tree);
    let mut dormant_source_roots = BTreeSet::new();
    for top_id in tree.arena[tree.root].children.iter() {
        if tree.get(top_id).map(|n| n.text.as_ref()) == Some("ip access-list extended ORPHAN_ACL") {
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

    dev.residual =
        ResidualConfig::from_unconsumed_with_dormant(&tree, &consumed, &dormant_source_roots)
            .expect("project residual");
    dev
}

#[test]
fn dormant_acl_keeps_verdict_proven_and_zero_parse_warnings_until_opted_in() {
    let dev = build_device_with_dormant_acl_residual(None);
    assert!(!dev.residual.dormant_roots.is_empty());
    assert!(
        dev.neutral
            .dormant_structures
            .as_deref()
            .is_some_and(|s| s.contains(&StructureId::new(StructureKind::Ipv4Acl, "ORPHAN_ACL")))
    );

    let snap = NetworkSnapshot::new().with_device("edge-1", dev);

    // Default UnknownsLedger ignores dormant residual subtrees -> Proven.
    let ledger = UnknownsLedger::for_snapshot(&snap);
    assert_eq!(
        ledger.verdict,
        EpistemicVerdict::Proven,
        "{:?}",
        ledger.entries
    );
    assert_eq!((ledger.affecting_count, ledger.critical_count), (0, 0));
    assert!(!has_lineage(&ledger, "ORPHAN_ACL"));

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
    assert!(has_lineage(&audit_ledger, "ORPHAN_ACL"));

    // ParseWarningQuestion, ViConversionWarningQuestion, InitIssuesQuestion emit zero warnings.
    assert_eq!(ParseWarningQuestion::new().execute(&snap).rows().len(), 0);
    assert_eq!(
        ViConversionWarningQuestion::new()
            .execute(&snap)
            .rows()
            .len(),
        0
    );
    assert_eq!(InitIssuesQuestion::new().execute(&snap).rows().len(), 0);

    let file_status = FileParseStatusQuestion::new().execute(&snap);
    assert_eq!(file_status.rows().len(), 1);
    assert_eq!(row_str(&file_status.rows()[0], "Status"), Some("PASSED"));
    assert_eq!(row_u64(&file_status.rows()[0], "Residual_Lines"), Some(0));

    let vi_status = ViConversionStatusQuestion::new().execute(&snap);
    assert_eq!(vi_status.rows().len(), 1);
    assert_eq!(row_str(&vi_status.rows()[0], "status"), Some("PASS"));
}

#[test]
fn genuine_affecting_residual_still_downgrades_alongside_dormant_acl() {
    let dev = build_device_with_dormant_acl_residual(Some("service-policy output WAN_SHAPE"));
    let snap = NetworkSnapshot::new().with_device("edge-1", dev);

    let default_ledger = UnknownsLedgerQuestion::new().evaluate(&snap);
    assert_eq!(default_ledger.verdict, EpistemicVerdict::Conditional);
    assert_eq!(default_ledger.affecting_count, 1);
    assert!(has_lineage(&default_ledger, "WAN_SHAPE"));
    assert!(!has_lineage(&default_ledger, "ORPHAN_ACL"));

    let audit_ledger = UnknownsLedgerQuestion::new()
        .with_include_dormant(true)
        .evaluate(&snap);
    assert!(audit_ledger.affecting_count > default_ledger.affecting_count);
    assert!(has_lineage(&audit_ledger, "WAN_SHAPE"));
    assert!(has_lineage(&audit_ledger, "ORPHAN_ACL"));

    let parse_warnings = ParseWarningQuestion::new().execute(&snap);
    assert_eq!(parse_warnings.rows().len(), 1);
    assert!(row_str(&parse_warnings.rows()[0], "text").is_some_and(|t| t.contains("WAN_SHAPE")));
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

    let snap_full = snap_from_models([("fw-1", full_model)]);
    let snap_active = snap_from_models([("fw-1", active_model)]);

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

    let snap_undef = snap_from_models([("prog-r1", model.clone())]);
    let undef = UndefinedReferencesQuestion::new().execute(&snap_undef);
    assert_eq!(undef.len(), 1);
    assert_eq!(row_str(&undef.rows()[0], "structure_name"), Some("EDGE_IN"));

    // 2. Define "EDGE_IN" plus an unreferenced "ORPHAN_ACL": UndefinedReferences clears and
    //    UnusedStructuresQuestion reports "ORPHAN_ACL".
    for name in ["EDGE_IN", "ORPHAN_ACL"] {
        model.security_mut().ipv4_acls.insert(
            name.to_string(),
            IpAccessList {
                name: name.to_string(),
                lines: Vec::new(),
            },
        );
    }
    let snap_hygiene = snap_from_models([("prog-r1", model)]);
    assert_eq!(
        UndefinedReferencesQuestion::new()
            .execute(&snap_hygiene)
            .len(),
        0
    );
    let unused = UnusedStructuresQuestion::new().execute(&snap_hygiene);
    assert_eq!(unused.len(), 1);
    assert_eq!(
        row_str(&unused.rows()[0], "structure_name"),
        Some("ORPHAN_ACL")
    );
}

#[test]
fn arista_eos_evpn_vxlan_ebgp_leaf_verifies_proven_and_converges_dataplane() {
    let raw = "\
hostname eos-evpn-leaf-01
ip dhcp relay information option
sflow interface egress enable default
interface defaults
 mtu 9214
 ethernet
  shutdown
banner login
Authorized users only.
EOF
vlan 10
 name CORP_DATA
vrf instance TENANT
ip routing vrf TENANT
ip prefix-list PL-UNDERLAY
 seq 10 permit 198.51.100.0/24 le 32
route-map RM-EVPN-IN permit 10
 match ip address prefix-list PL-UNDERLAY
interface Loopback0
 ip address 198.51.100.1/32
interface Loopback1
 ip address 198.51.100.2/32
interface Port-Channel1
 bfd per-link
 switchport mode trunk
 switchport trunk allowed vlan 10
interface Vlan10
 vrf TENANT
 ip address virtual 192.0.2.1/24
interface Vxlan1
 description LEAF01_VTEP
 vxlan source-interface Loopback0
 vxlan mlag source-interface Loopback1
 vxlan virtual-router encapsulation mac-address mlag-system-id
 vxlan udp-port 4789
 vxlan vlan 10 vni 10010
 vxlan vrf TENANT vni 50001
 vxlan vrf TENANT multicast group 239.1.2.1
router bgp 65101
 router-id 198.51.100.1
 update wait-install
 neighbor EVPN-OVERLAY peer group
 neighbor EVPN-OVERLAY remote-as 65100
 neighbor EVPN-OVERLAY update-source Loopback0
 neighbor EVPN-OVERLAY next-hop-unchanged
 neighbor EVPN-OVERLAY bfd
 neighbor EVPN-OVERLAY maximum-routes 0 warning-limit 12000
 neighbor 198.51.100.254 peer group EVPN-OVERLAY
 neighbor 203.0.113.2 remote-as 65200
 neighbor 203.0.113.2 bfd
 neighbor 203.0.113.2 route-map RM-EVPN-IN in
 neighbor 203.0.113.2 maximum-routes 5 warning-limit 80 percent
 address-family evpn
  neighbor EVPN-OVERLAY activate
 address-family ipv4
  no neighbor EVPN-OVERLAY activate
 vrf TENANT
  rd 198.51.100.1:50001
  route-target import evpn 65101:50001
  route-target export evpn 65101:50001
  evpn multicast
  update wait-install
  redistribute connected
";
    let pre = hier_config_codecs::preprocess_config_text(Platform::AristaEos, raw);
    let tree = Tree::from_str(Platform::AristaEos, &pre).expect("parse EOS leaf");
    let dev = hier_config_codecs::lower_tree_with_opts(&tree, LoweringOptions::full())
        .expect("lower EOS leaf");
    assert!(
        dev.residual.is_empty(),
        "expected zero residual on synthetic EOS leaf"
    );

    let snap = NetworkSnapshot::new().with_device("eos-evpn-leaf-01".to_string(), dev);
    let ledger = UnknownsLedger::for_snapshot(&snap);
    assert_eq!(ledger.verdict, EpistemicVerdict::Proven);
    assert_eq!(ledger.benign_count, 0);
    assert_eq!(ledger.affecting_count, 0);
    assert_eq!(ledger.critical_count, 0);

    let dp = hier_config_dataplane::Dataplane::from_snapshot(&snap);
    assert!(
        dp.vrf_rib("eos-evpn-leaf-01", "TENANT")
            .is_some_and(|rib| !rib.is_empty()),
        "expected converged TENANT VRF RIB on EOS EVPN leaf"
    );
}
