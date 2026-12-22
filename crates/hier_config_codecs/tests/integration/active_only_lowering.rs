//! Integration tests verifying `LoweringMode::ActiveOnly` vs `LoweringMode::Full`
//! across Cisco IOS, Arista EOS, and Fortinet `FortiOS` codecs.

use crate::common::{
    assert_contains_all, assert_zero_remediation_diff, render_config, tree_lines, tree_text,
};
use hier_config_codecs::{lower_tree_model_only_ref_with_opts, lower_tree_with_opts};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    LoweringOptions, NeutralConfig, NeutralDeviceConfig, RenderMode, StructureId, StructureKind,
};

fn has_modeled(m: &NeutralConfig, kind: StructureKind, name: &str) -> bool {
    match kind {
        StructureKind::Ipv4Acl => m.ipv4_acls().is_some_and(|s| s.contains_key(name)),
        StructureKind::NetworkObjectGroup => m
            .security
            .as_deref()
            .is_some_and(|s| s.network_object_groups.contains_key(name)),
        StructureKind::ServiceObjectGroup => m
            .security
            .as_deref()
            .is_some_and(|s| s.service_object_groups.contains_key(name)),
        StructureKind::RoutePolicy => m.policy.route_policies.contains_key(name),
        StructureKind::PrefixList => m.policy.prefix_lists.contains_key(name),
        StructureKind::CommunityList => m.policy.community_lists.contains_key(name),
        StructureKind::AsPathAccessList => m.policy.as_path_lists.contains_key(name),
        StructureKind::NatPool => m.nat_pools().is_some_and(|s| s.contains_key(name)),
        StructureKind::FirewallPolicy => m.zone_policies().iter().any(|p| p.name == name),
        other => panic!("unsupported StructureKind in active_only test: {other:?}"),
    }
}

fn verify_active_only(
    platform: Platform,
    cfg: &str,
    kept: &[(StructureKind, &str)],
    pruned: &[(StructureKind, &str)],
    residual_needles: &[&str],
) -> (NeutralDeviceConfig, NeutralDeviceConfig, Tree, Tree) {
    let tree = Tree::from_str(platform, cfg).expect("parse config");
    let full = lower_tree_with_opts(&tree, LoweringOptions::full()).expect("full lower");
    let active =
        lower_tree_with_opts(&tree, LoweringOptions::active_only()).expect("active_only lower");
    let model_only = lower_tree_model_only_ref_with_opts(&tree, LoweringOptions::active_only())
        .expect("model_only active_only lower");
    assert_eq!(model_only.neutral, active.neutral);

    for &(kind, name) in kept {
        assert!(
            has_modeled(&active.neutral, kind, name),
            "expected active {kind:?} {name}"
        );
    }
    for &(kind, name) in pruned {
        assert!(
            !has_modeled(&active.neutral, kind, name),
            "expected pruned {kind:?} {name}"
        );
        let id = StructureId::new(kind, name);
        assert!(
            active
                .neutral
                .dormant_structures
                .as_deref()
                .is_some_and(|s| s.contains(&id)),
            "missing dormant structure {id:?}"
        );
    }

    assert!(
        !active.residual.dormant_roots.is_empty(),
        "expected dormant_roots populated"
    );
    assert_contains_all(&tree_text(&active.residual.tree), residual_needles);
    for (nid, node) in active.residual.tree.arena.iter() {
        if nid != active.residual.tree.root && node.is_leaf() {
            assert!(
                active.residual.is_dormant_lineage(nid),
                "unexpected non-dormant {platform:?} residual leaf: {}",
                node.text
            );
        }
    }

    let rendered_full = render_config(&full, platform, RenderMode::Strict);
    let rendered_active = render_config(&active, platform, RenderMode::Strict);
    assert_zero_remediation_diff(platform, &rendered_full.tree, &rendered_active.tree);
    (full, active, rendered_full.tree, rendered_active.tree)
}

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
    verify_active_only(
        Platform::CiscoIos,
        cfg,
        &[
            (StructureKind::Ipv4Acl, "ACTIVE_ACL"),
            (StructureKind::NetworkObjectGroup, "ACTIVE_OUTER"),
            (StructureKind::NetworkObjectGroup, "ACTIVE_INNER"),
            (StructureKind::ServiceObjectGroup, "ACTIVE_SVC"),
            (StructureKind::RoutePolicy, "ACTIVE_RMAP"),
            (StructureKind::PrefixList, "ACTIVE_PL"),
            (StructureKind::CommunityList, "ACTIVE_CL"),
            (StructureKind::AsPathAccessList, "ACTIVE_AS"),
        ],
        &[
            (StructureKind::Ipv4Acl, "ORPHAN_ACL"),
            (StructureKind::NetworkObjectGroup, "ORPHAN_NET_GRP"),
            (StructureKind::ServiceObjectGroup, "ORPHAN_SVC"),
            (StructureKind::RoutePolicy, "ORPHAN_RMAP"),
            (StructureKind::PrefixList, "ORPHAN_PL"),
            (StructureKind::CommunityList, "ORPHAN_CL"),
            (StructureKind::AsPathAccessList, "ORPHAN_AS"),
            (StructureKind::NatPool, "ORPHAN_NAT_POOL"),
        ],
        &[
            "ORPHAN_ACL",
            "ORPHAN_NET_GRP",
            "ORPHAN_RMAP",
            "ORPHAN_NAT_POOL",
        ],
    );
}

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
    verify_active_only(
        Platform::AristaEos,
        cfg,
        &[
            (StructureKind::Ipv4Acl, "ACTIVE_EOS_ACL"),
            (StructureKind::RoutePolicy, "ACTIVE_EOS_RMAP"),
            (StructureKind::PrefixList, "ACTIVE_EOS_PL"),
        ],
        &[
            (StructureKind::Ipv4Acl, "ORPHAN_EOS_ACL"),
            (StructureKind::RoutePolicy, "ORPHAN_EOS_RMAP"),
            (StructureKind::PrefixList, "ORPHAN_EOS_PL"),
            (StructureKind::CommunityList, "ORPHAN_EOS_CL"),
        ],
        &[],
    );
}

#[test]
#[allow(clippy::too_many_lines)]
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
    let (full, active, rendered_full, rendered_active) = verify_active_only(
        Platform::FortinetFortios,
        cfg,
        &[
            (StructureKind::FirewallPolicy, "ALLOW_ACTIVE"),
            (StructureKind::NetworkObjectGroup, "ACTIVE_GRP"),
            (StructureKind::NetworkObjectGroup, "ACTIVE_HOST"),
        ],
        &[
            (StructureKind::FirewallPolicy, "DISABLED_RULE"),
            (StructureKind::NetworkObjectGroup, "DISABLED_ONLY_GRP"),
            (StructureKind::NetworkObjectGroup, "DISABLED_ONLY_HOST"),
            (StructureKind::NetworkObjectGroup, "ORPHAN_GRP"),
            (StructureKind::NetworkObjectGroup, "ORPHAN_HOST"),
        ],
        &[
            "DISABLED_RULE",
            "set status disable",
            "DISABLED_ONLY_HOST",
            "ORPHAN_HOST",
        ],
    );

    assert_eq!(full.neutral.zone_policies().len(), 2);
    let full_enabled = full
        .neutral
        .zone_policies()
        .iter()
        .find(|p| p.name == "ALLOW_ACTIVE")
        .expect("ALLOW_ACTIVE");
    assert!(full_enabled.enabled && full_enabled.src_object_groups.contains("ACTIVE_GRP"));
    let full_disabled = full
        .neutral
        .zone_policies()
        .iter()
        .find(|p| p.name == "DISABLED_RULE")
        .expect("DISABLED_RULE");
    assert!(
        !full_disabled.enabled
            && full_disabled
                .src_object_groups
                .contains("DISABLED_ONLY_GRP")
    );
    assert_eq!(active.neutral.zone_policies().len(), 1);
    assert!(
        tree_lines(&rendered_full)
            .iter()
            .any(|l| l.trim() == "set status disable"),
        "Full render must preserve `set status disable`"
    );
    let reparsed =
        lower_tree_with_opts(&rendered_active, LoweringOptions::full()).expect("reparse");
    assert_eq!(reparsed.neutral, full.neutral);
}
