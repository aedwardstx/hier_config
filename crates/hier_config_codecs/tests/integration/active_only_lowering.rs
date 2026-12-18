//! Integration tests verifying `LoweringMode::ActiveOnly` vs `LoweringMode::Full`
//! across Cisco IOS, Arista EOS, and Fortinet `FortiOS` codecs.
//!
//! Confirms that:
//! 1. Unreferenced policy/object definitions and disabled firewall policies are
//!    pruned from `NeutralConfig` and recorded in `NeutralConfig::dormant_structures`.
//! 2. When `ResidualConfig` is retained, dormant subtrees are preserved verbatim
//!    and tagged in `ResidualConfig::dormant_roots`.
//! 3. Same-vendor `render_tree(..., RenderMode::Strict)` produces zero remediation
//!    diff between `ActiveOnly` and `Full` (100% lossless round-trip).
//! 4. `lower_tree_model_only_ref_with_opts` matches `lower_tree_with_opts(...).neutral`.

use hier_config_codecs::{lower_tree_model_only_ref_with_opts, lower_tree_with_opts, render_tree};
use hier_config_core::remediation::config_to_get_to;
use hier_config_core::{Platform, Tree};
use hier_config_ir::{LoweringOptions, RenderMode, StructureId, StructureKind};

fn assert_zero_remediation_diff(platform: Platform, left: &Tree, right: &Tree) {
    let rem_lr = config_to_get_to(left, right).expect("left->right remediation");
    let rem_rl = config_to_get_to(right, left).expect("right->left remediation");
    assert!(
        rem_lr.is_empty(),
        "[{platform:?}] expected empty left->right diff, got:\n{}",
        rem_lr.lines(rem_lr.root, false).join("\n")
    );
    assert!(
        rem_rl.is_empty(),
        "[{platform:?}] expected empty right->left diff, got:\n{}",
        rem_rl.lines(rem_rl.root, false).join("\n")
    );
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[test]
fn cisco_ios_active_only_prunes_orphans_and_round_trips_losslessly() {
    let cfg = "\
hostname ios-active-test
object-group network ACTIVE_INNER
 192.0.2.0 255.255.255.0
object-group network ACTIVE_OUTER
 group-object ACTIVE_INNER
object-group network ORPHAN_NET_GRP
 198.51.100.0 255.255.255.0
object-group service ACTIVE_SVC
 tcp eq 443
object-group service ORPHAN_SVC
 tcp eq 8080
ip access-list extended ACTIVE_ACL
 permit object-group ACTIVE_SVC object-group ACTIVE_OUTER any
ip access-list extended ORPHAN_ACL
 permit ip 203.0.113.0 0.0.0.255 any
ip prefix-list ACTIVE_PL seq 10 permit 192.0.2.0/24
ip prefix-list ORPHAN_PL seq 10 permit 198.51.100.0/24
ip community-list standard ACTIVE_CL permit 65001:100
ip community-list standard ORPHAN_CL permit 65001:999
ip as-path access-list ACTIVE_AS permit ^65001$
ip as-path access-list ORPHAN_AS permit ^65999$
route-map ACTIVE_RMAP permit 10
 match ip address prefix-list ACTIVE_PL
 match community ACTIVE_CL
 match as-path ACTIVE_AS
 set local-preference 200
route-map ORPHAN_RMAP permit 10
 match ip address prefix-list ORPHAN_PL
 set local-preference 50
ip nat pool ORPHAN_NAT_POOL 203.0.113.10 203.0.113.20 netmask 255.255.255.0
interface GigabitEthernet0/1
 ip address 192.0.2.1 255.255.255.0
 ip access-group ACTIVE_ACL in
router bgp 65000
 neighbor 192.0.2.2 remote-as 65001
 neighbor 192.0.2.2 route-map ACTIVE_RMAP in
";

    let tree = Tree::from_str(Platform::CiscoIos, cfg).expect("parse ios");
    let full = lower_tree_with_opts(&tree, LoweringOptions::full()).expect("full lower");
    let active =
        lower_tree_with_opts(&tree, LoweringOptions::active_only()).expect("active_only lower");
    let model_only = lower_tree_model_only_ref_with_opts(&tree, LoweringOptions::active_only())
        .expect("model_only active_only lower");

    assert_eq!(model_only.neutral, active.neutral);

    // Active structures and their transitive dependencies remain in `model`.
    assert!(
        active
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("ACTIVE_ACL"))
    );
    assert!(
        active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("ACTIVE_OUTER"))
    );
    assert!(
        active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("ACTIVE_INNER"))
    );
    assert!(
        active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.service_object_groups.contains_key("ACTIVE_SVC"))
    );
    assert!(
        active
            .neutral
            .policy
            .route_policies
            .contains_key("ACTIVE_RMAP")
    );
    assert!(active.neutral.policy.prefix_lists.contains_key("ACTIVE_PL"));
    assert!(
        active
            .neutral
            .policy
            .community_lists
            .contains_key("ACTIVE_CL")
    );
    assert!(
        active
            .neutral
            .policy
            .as_path_lists
            .contains_key("ACTIVE_AS")
    );

    // Orphans are pruned from `model` into `dormant_structures`.
    assert!(
        !active
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("ORPHAN_ACL"))
    );
    assert!(
        !active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("ORPHAN_NET_GRP"))
    );
    assert!(
        !active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.service_object_groups.contains_key("ORPHAN_SVC"))
    );
    assert!(
        !active
            .neutral
            .policy
            .route_policies
            .contains_key("ORPHAN_RMAP")
    );
    assert!(!active.neutral.policy.prefix_lists.contains_key("ORPHAN_PL"));
    assert!(
        !active
            .neutral
            .policy
            .community_lists
            .contains_key("ORPHAN_CL")
    );
    assert!(
        !active
            .neutral
            .policy
            .as_path_lists
            .contains_key("ORPHAN_AS")
    );
    assert!(
        !active
            .neutral
            .nat_pools()
            .is_some_and(|m| m.contains_key("ORPHAN_NAT_POOL"))
    );

    for expected_dormant in [
        StructureId::new(StructureKind::Ipv4Acl, "ORPHAN_ACL"),
        StructureId::new(StructureKind::NetworkObjectGroup, "ORPHAN_NET_GRP"),
        StructureId::new(StructureKind::ServiceObjectGroup, "ORPHAN_SVC"),
        StructureId::new(StructureKind::RoutePolicy, "ORPHAN_RMAP"),
        StructureId::new(StructureKind::PrefixList, "ORPHAN_PL"),
        StructureId::new(StructureKind::CommunityList, "ORPHAN_CL"),
        StructureId::new(StructureKind::AsPathAccessList, "ORPHAN_AS"),
        StructureId::new(StructureKind::NatPool, "ORPHAN_NAT_POOL"),
    ] {
        assert!(
            active
                .neutral
                .dormant_structures
                .as_deref()
                .is_some_and(|s| s.contains(&expected_dormant)),
            "missing dormant structure {expected_dormant:?}"
        );
    }

    // Residual marks dormant roots so epistemic ledgers do not false-positive.
    assert!(
        !active.residual.dormant_roots.is_empty(),
        "expected dormant_roots to be populated"
    );
    let residual_lines = active
        .residual
        .tree
        .lines(active.residual.tree.root, false)
        .join("\n");
    assert!(residual_lines.contains("ORPHAN_ACL"));
    assert!(residual_lines.contains("ORPHAN_NET_GRP"));
    assert!(residual_lines.contains("ORPHAN_RMAP"));
    assert!(residual_lines.contains("ORPHAN_NAT_POOL"));

    // Every residual leaf in this fully-modeled config must belong to a dormant root.
    for (nid, node) in active.residual.tree.arena.iter() {
        if nid != active.residual.tree.root && node.is_leaf() {
            assert!(
                active.residual.is_dormant_lineage(nid),
                "unexpected non-dormant residual leaf: {}",
                node.text
            );
        }
    }

    // Strict same-vendor rendering is 100% lossless between Full and ActiveOnly.
    let rendered_full =
        render_tree(&full, Platform::CiscoIos, RenderMode::Strict).expect("render full");
    let rendered_active =
        render_tree(&active, Platform::CiscoIos, RenderMode::Strict).expect("render active");
    assert_zero_remediation_diff(
        Platform::CiscoIos,
        &rendered_full.tree,
        &rendered_active.tree,
    );
}

#[allow(clippy::too_many_lines)]
#[test]
fn arista_eos_active_only_prunes_orphans_and_round_trips_losslessly() {
    let cfg = "\
hostname eos-active-test
ip access-list ACTIVE_EOS_ACL
   10 permit ip 192.0.2.0/24 any
ip access-list ORPHAN_EOS_ACL
   10 deny ip 198.51.100.0/24 any
ip prefix-list ACTIVE_EOS_PL seq 10 permit 192.0.2.0/24
ip prefix-list ORPHAN_EOS_PL seq 10 permit 198.51.100.0/24
ip community-list ORPHAN_EOS_CL permit 65001:42
route-map ACTIVE_EOS_RMAP permit 10
   match ip address prefix-list ACTIVE_EOS_PL
route-map ORPHAN_EOS_RMAP permit 10
   match ip address prefix-list ORPHAN_EOS_PL
interface Ethernet1
   no switchport
   ip address 192.0.2.1/24
   ip access-group ACTIVE_EOS_ACL in
router bgp 65000
   neighbor 192.0.2.2 remote-as 65001
   neighbor 192.0.2.2 route-map ACTIVE_EOS_RMAP in
";

    let tree = Tree::from_str(Platform::AristaEos, cfg).expect("parse eos");
    let full = lower_tree_with_opts(&tree, LoweringOptions::full()).expect("full lower");
    let active =
        lower_tree_with_opts(&tree, LoweringOptions::active_only()).expect("active_only lower");
    let model_only = lower_tree_model_only_ref_with_opts(&tree, LoweringOptions::active_only())
        .expect("model_only active_only lower");

    assert_eq!(model_only.neutral, active.neutral);

    assert!(
        active
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("ACTIVE_EOS_ACL"))
    );
    assert!(
        active
            .neutral
            .policy
            .route_policies
            .contains_key("ACTIVE_EOS_RMAP")
    );
    assert!(
        active
            .neutral
            .policy
            .prefix_lists
            .contains_key("ACTIVE_EOS_PL")
    );

    assert!(
        !active
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("ORPHAN_EOS_ACL"))
    );
    assert!(
        !active
            .neutral
            .policy
            .route_policies
            .contains_key("ORPHAN_EOS_RMAP")
    );
    assert!(
        !active
            .neutral
            .policy
            .prefix_lists
            .contains_key("ORPHAN_EOS_PL")
    );
    assert!(
        !active
            .neutral
            .policy
            .community_lists
            .contains_key("ORPHAN_EOS_CL")
    );

    for expected_dormant in [
        StructureId::new(StructureKind::Ipv4Acl, "ORPHAN_EOS_ACL"),
        StructureId::new(StructureKind::RoutePolicy, "ORPHAN_EOS_RMAP"),
        StructureId::new(StructureKind::PrefixList, "ORPHAN_EOS_PL"),
        StructureId::new(StructureKind::CommunityList, "ORPHAN_EOS_CL"),
    ] {
        assert!(
            active
                .neutral
                .dormant_structures
                .as_deref()
                .is_some_and(|s| s.contains(&expected_dormant)),
            "missing dormant structure {expected_dormant:?}"
        );
    }

    assert!(!active.residual.dormant_roots.is_empty());
    for (nid, node) in active.residual.tree.arena.iter() {
        if nid != active.residual.tree.root && node.is_leaf() {
            assert!(
                active.residual.is_dormant_lineage(nid),
                "unexpected non-dormant EOS residual leaf: {}",
                node.text
            );
        }
    }

    let rendered_full =
        render_tree(&full, Platform::AristaEos, RenderMode::Strict).expect("render full");
    let rendered_active =
        render_tree(&active, Platform::AristaEos, RenderMode::Strict).expect("render active");
    assert_zero_remediation_diff(
        Platform::AristaEos,
        &rendered_full.tree,
        &rendered_active.tree,
    );
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
#[test]
fn fortios_active_only_prunes_disabled_policies_and_unreferenced_objects_losslessly() {
    let cfg = "\
config system global
  set hostname \"fgt-active-test\"
end
config system interface
  edit \"port1\"
    set vdom \"root\"
    set ip 192.0.2.1 255.255.255.0
  next
  edit \"port2\"
    set vdom \"root\"
    set ip 198.51.100.1 255.255.255.0
  next
end
config system zone
  edit \"TRUST\"
    set interface \"port1\"
  next
  edit \"UNTRUST\"
    set interface \"port2\"
  next
end
config firewall address
  edit \"ACTIVE_HOST\"
    set type ipmask
    set subnet 192.0.2.10 255.255.255.255
  next
  edit \"DISABLED_ONLY_HOST\"
    set type ipmask
    set subnet 198.51.100.10 255.255.255.255
  next
  edit \"ORPHAN_HOST\"
    set type ipmask
    set subnet 203.0.113.10 255.255.255.255
  next
end
config firewall addrgrp
  edit \"ACTIVE_GRP\"
    set member \"ACTIVE_HOST\"
  next
  edit \"DISABLED_ONLY_GRP\"
    set member \"DISABLED_ONLY_HOST\"
  next
  edit \"ORPHAN_GRP\"
    set member \"ORPHAN_HOST\"
  next
end
config firewall policy
  edit 1
    set name \"ALLOW_ACTIVE\"
    set srcintf \"TRUST\"
    set dstintf \"UNTRUST\"
    set srcaddr \"ACTIVE_GRP\"
    set dstaddr \"all\"
    set action accept
    set service \"HTTPS\"
    set logtraffic all
  next
  edit 2
    set name \"DISABLED_RULE\"
    set srcintf \"TRUST\"
    set dstintf \"UNTRUST\"
    set srcaddr \"DISABLED_ONLY_GRP\"
    set dstaddr \"all\"
    set action accept
    set service \"HTTP\"
    set status disable
  next
end
";

    let tree = Tree::from_str(Platform::FortinetFortios, cfg).expect("parse fortios");
    let full = lower_tree_with_opts(&tree, LoweringOptions::full()).expect("full lower");
    let active =
        lower_tree_with_opts(&tree, LoweringOptions::active_only()).expect("active_only lower");
    let model_only = lower_tree_model_only_ref_with_opts(&tree, LoweringOptions::active_only())
        .expect("model_only active_only lower");

    assert_eq!(model_only.neutral, active.neutral);

    // Full mode retains both policies and records `enabled = false` + `src_object_groups`.
    assert_eq!(full.neutral.zone_policies().len(), 2);
    let full_enabled = full
        .neutral
        .zone_policies()
        .iter()
        .find(|p| p.name == "ALLOW_ACTIVE")
        .expect("ALLOW_ACTIVE");
    assert!(full_enabled.enabled);
    assert!(full_enabled.src_object_groups.contains("ACTIVE_GRP"));
    let full_disabled = full
        .neutral
        .zone_policies()
        .iter()
        .find(|p| p.name == "DISABLED_RULE")
        .expect("DISABLED_RULE");
    assert!(!full_disabled.enabled);
    assert!(
        full_disabled
            .src_object_groups
            .contains("DISABLED_ONLY_GRP")
    );

    // ActiveOnly retains only ALLOW_ACTIVE and its transitive addrgrp -> address closure.
    assert_eq!(active.neutral.zone_policies().len(), 1);
    assert_eq!(active.neutral.zone_policies()[0].name, "ALLOW_ACTIVE");
    assert!(
        active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("ACTIVE_GRP"))
    );
    assert!(
        active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("ACTIVE_HOST"))
    );

    // Disabled policy, objects referenced exclusively by disabled policy, and orphans are pruned.
    assert!(
        !active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("DISABLED_ONLY_GRP"))
    );
    assert!(
        !active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("DISABLED_ONLY_HOST"))
    );
    assert!(
        !active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("ORPHAN_GRP"))
    );
    assert!(
        !active
            .neutral
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key("ORPHAN_HOST"))
    );

    for expected_dormant in [
        StructureId::new(StructureKind::FirewallPolicy, "DISABLED_RULE"),
        StructureId::new(StructureKind::NetworkObjectGroup, "DISABLED_ONLY_GRP"),
        StructureId::new(StructureKind::NetworkObjectGroup, "DISABLED_ONLY_HOST"),
        StructureId::new(StructureKind::NetworkObjectGroup, "ORPHAN_GRP"),
        StructureId::new(StructureKind::NetworkObjectGroup, "ORPHAN_HOST"),
    ] {
        assert!(
            active
                .neutral
                .dormant_structures
                .as_deref()
                .is_some_and(|s| s.contains(&expected_dormant)),
            "missing dormant structure {expected_dormant:?}"
        );
    }

    assert!(!active.residual.dormant_roots.is_empty());
    let residual_lines = active
        .residual
        .tree
        .lines(active.residual.tree.root, false)
        .join("\n");
    assert!(residual_lines.contains("DISABLED_RULE"));
    assert!(residual_lines.contains("set status disable"));
    assert!(residual_lines.contains("DISABLED_ONLY_HOST"));
    assert!(residual_lines.contains("ORPHAN_HOST"));

    for (nid, node) in active.residual.tree.arena.iter() {
        if nid != active.residual.tree.root && node.is_leaf() {
            assert!(
                active.residual.is_dormant_lineage(nid),
                "unexpected non-dormant FortiOS residual leaf: {}",
                node.text
            );
        }
    }

    // Full and ActiveOnly both render losslessly with zero diff.
    let rendered_full =
        render_tree(&full, Platform::FortinetFortios, RenderMode::Strict).expect("render full");
    let rendered_active =
        render_tree(&active, Platform::FortinetFortios, RenderMode::Strict).expect("render active");
    assert!(
        rendered_full
            .tree
            .lines(rendered_full.tree.root, false)
            .iter()
            .any(|l| l.trim() == "set status disable"),
        "Full render must preserve `set status disable`"
    );
    assert_zero_remediation_diff(
        Platform::FortinetFortios,
        &rendered_full.tree,
        &rendered_active.tree,
    );
    let reparsed =
        lower_tree_with_opts(&rendered_active.tree, LoweringOptions::full()).expect("reparse");
    assert_eq!(reparsed.neutral, full.neutral);
}
