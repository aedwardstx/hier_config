//! Phase 1 (P0) soundness, Junos `deactivate`, NX-OS IS-IS, lossless ACL
//! round-trip, and `LoweringMode::ForwardingOnly` / `retain_residual` tests.

use hier_config_codecs::{lower_tree, lower_tree_with_opts, render_tree};
use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, AclLine, DeviceConfig, IpAccessList, IpProtocol, Ipv4Prefix, Ipv6AccessList,
    Ipv6AclLine, Ipv6Prefix, LoweringOptions, NeutralConfig, RenderMode, TtlMatch,
};

fn parse_and_lower(platform: Platform, text: &str) -> DeviceConfig {
    let tree = Tree::from_str(platform, text).expect("parse tree");
    lower_tree(&tree).expect("lower tree")
}

fn tree_text(tree: &Tree) -> String {
    tree.lines(tree.root, false).join("\n")
}

#[test]
fn i01_junos_deactivate_interface_sets_is_enabled_false_and_preserves_deactivate_vs_disable() {
    let cfg = "\
set interfaces ge-0/0/1 description uplink-deactivated
set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/30
deactivate interfaces ge-0/0/1
set interfaces ge-0/0/2 description uplink-disabled
set interfaces ge-0/0/2 disable
set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/30
";
    let dev = parse_and_lower(Platform::JuniperJunos, cfg);

    let ge1 = dev
        .neutral
        .interfaces
        .get("ge-0/0/1")
        .expect("ge-0/0/1 exists");
    assert!(
        !ge1.is_enabled(),
        "deactivated Junos interface must report is_enabled() == false"
    );
    assert_eq!(
        ge1.enabled, None,
        "deactivated Junos interface must keep enabled == None (distinct from disable)"
    );
    assert!(
        ge1.services.as_deref().is_some_and(|s| s.deactivated),
        "deactivated Junos interface must retain services.deactivated == true"
    );

    let ge2 = dev
        .neutral
        .interfaces
        .get("ge-0/0/2")
        .expect("ge-0/0/2 exists");
    assert!(!ge2.is_enabled());
    assert_eq!(ge2.enabled, Some(false));
    assert!(!ge2.services.as_deref().is_some_and(|s| s.deactivated));

    // Re-emitting Junos must preserve `deactivate interfaces ge-0/0/1` without
    // spuriously emitting `set interfaces ge-0/0/1 disable`.
    let rendered = tree_text(
        &render_tree(&dev, Platform::JuniperJunos, RenderMode::Strict)
            .expect("render junos")
            .tree,
    );
    assert!(
        rendered.contains("deactivate interfaces ge-0/0/1"),
        "missing deactivate line:\n{rendered}"
    );
    assert!(
        !rendered.contains("set interfaces ge-0/0/1 disable"),
        "must not emit disable for deactivated interface:\n{rendered}"
    );
    assert!(
        rendered.contains("set interfaces ge-0/0/2 disable"),
        "missing disable line:\n{rendered}"
    );
    assert!(
        !rendered.contains("deactivate interfaces ge-0/0/2"),
        "must not emit deactivate for disabled interface:\n{rendered}"
    );
}

#[test]
fn i01_junos_deactivate_parent_propagates_to_sub_units() {
    let cfg = "\
set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/30
set interfaces ge-0/0/1 unit 10 vlan-id 10
set interfaces ge-0/0/1 unit 10 family inet address 10.0.10.1/24
set interfaces interface-range EDGE member ge-0/0/1
set interfaces interface-range EDGE unit 0 description from-range
deactivate interfaces ge-0/0/1
";
    let dev = parse_and_lower(Platform::JuniperJunos, cfg);
    for (name, iface) in &dev.neutral.interfaces {
        if name == "ge-0/0/1" || name.starts_with("ge-0/0/1.") {
            assert!(
                !iface.is_enabled(),
                "interface {name} under deactivated parent must report is_enabled() == false"
            );
            assert!(
                iface.services.as_deref().is_some_and(|s| s.deactivated),
                "interface {name} under deactivated parent must have deactivated == true"
            );
        }
    }
}

#[test]
fn i02_nxos_isis_consumed_accounting_roundtrip_and_strict_cross_vendor() {
    let cfg = "\
hostname nxos-isis-1
router isis UNDERLAY
  net 49.0001.1921.6800.1001.00
  is-type level-2
interface Ethernet1/1
  no switchport
  ip address 10.1.1.1/30
  ip router isis UNDERLAY
  isis network point-to-point
  isis circuit-type level-2
  isis metric 20 level-2
  isis passive-interface
";
    let dev = parse_and_lower(Platform::CiscoNxos, cfg);

    assert!(
        dev.residual.is_empty(),
        "NX-OS IS-IS commands must be fully consumed, residual:\n{}",
        tree_text(&dev.residual.tree)
    );
    assert!(
        dev.vendor_ext.is_none(),
        "NX-OS IS-IS must not be double-captured in vendor_ext: {:?}",
        dev.vendor_ext
    );
    assert_eq!(dev.neutral.routing.isis_processes.len(), 1);
    let proc = &dev.neutral.routing.isis_processes[0];
    assert_eq!(proc.tag, "UNDERLAY");
    assert_eq!(
        proc.net_address.as_ref().map(|n| n.raw.as_str()),
        Some("49.0001.1921.6800.1001.00")
    );

    // Same-vendor NX-OS round-trip must emit router isis & interface IS-IS lines.
    let nxos_rendered = tree_text(
        &render_tree(&dev, Platform::CiscoNxos, RenderMode::Strict)
            .expect("render nxos")
            .tree,
    );
    assert!(
        nxos_rendered.contains("router isis UNDERLAY"),
        "missing router isis:\n{nxos_rendered}"
    );
    assert!(
        nxos_rendered.contains("net 49.0001.1921.6800.1001.00"),
        "missing net:\n{nxos_rendered}"
    );
    assert!(
        nxos_rendered.contains("ip router isis UNDERLAY"),
        "missing ip router isis:\n{nxos_rendered}"
    );
    assert!(
        nxos_rendered.contains("isis network point-to-point"),
        "missing isis network point-to-point:\n{nxos_rendered}"
    );

    // Re-lowering the rendered NX-OS tree must preserve IS-IS identically.
    let reparsed = parse_and_lower(Platform::CiscoNxos, &nxos_rendered);
    assert_eq!(
        reparsed.neutral.routing.isis_processes,
        dev.neutral.routing.isis_processes
    );
    assert_eq!(
        reparsed
            .neutral
            .interfaces
            .get("Ethernet1/1")
            .and_then(|i| i.isis()),
        dev.neutral
            .interfaces
            .get("Ethernet1/1")
            .and_then(|i| i.isis())
    );

    // Cross-vendor Strict rendering (NX-OS -> EOS) must succeed with zero residuals!
    let eos_out = render_tree(&dev, Platform::AristaEos, RenderMode::Strict)
        .expect("strict cross-vendor NX-OS -> EOS must succeed with zero residuals");
    let eos_text = tree_text(&eos_out.tree);
    assert!(eos_text.contains("router isis UNDERLAY"), "{eos_text}");
}

#[test]
fn i06_multi_dscp_acl_roundtrip_emits_all_dscps() {
    let mut model = NeutralConfig::new();
    let mut line = AclLine::new(AclAction::Permit);
    line.protocol = IpProtocol::Tcp;
    line.sequence = Some(10);
    line.src_prefix = Some("10.0.0.0/8".parse::<Ipv4Prefix>().expect("v4"));
    line.dscps = vec![10, 18, 46];
    let acl = IpAccessList {
        name: "MULTI_DSCP".to_string(),
        lines: vec![line],
    };
    model.security_mut().ipv4_acls.insert(acl.name.clone(), acl);
    let dev = DeviceConfig::from_neutral(model);

    // Arista EOS: must expand into 3 sibling ACEs covering all 3 DSCPs.
    let eos_text = tree_text(
        &render_tree(&dev, Platform::AristaEos, RenderMode::Strict)
            .expect("render eos")
            .tree,
    );
    let eos_re = parse_and_lower(Platform::AristaEos, &eos_text);
    let eos_dscps: Vec<u8> = eos_re
        .neutral
        .ipv4_acls()
        .expect("eos acls")
        .get("MULTI_DSCP")
        .expect("MULTI_DSCP")
        .lines
        .iter()
        .flat_map(|l| l.dscps.iter().copied())
        .collect();
    assert_eq!(
        eos_dscps,
        vec![10, 18, 46],
        "EOS dropped DSCP values:\n{eos_text}"
    );

    // Cisco NX-OS: must also preserve all 3 DSCPs.
    let nxos_text = tree_text(
        &render_tree(&dev, Platform::CiscoNxos, RenderMode::Strict)
            .expect("render nxos")
            .tree,
    );
    let nxos_re = parse_and_lower(Platform::CiscoNxos, &nxos_text);
    let nxos_dscps: Vec<u8> = nxos_re
        .neutral
        .ipv4_acls()
        .expect("nxos acls")
        .get("MULTI_DSCP")
        .expect("MULTI_DSCP")
        .lines
        .iter()
        .flat_map(|l| l.dscps.iter().copied())
        .collect();
    assert_eq!(
        nxos_dscps,
        vec![10, 18, 46],
        "NX-OS dropped DSCP values:\n{nxos_text}"
    );
}

#[test]
fn i06_ipv6_acl_object_groups_roundtrip_eos_nxos_xr() {
    let mut model = NeutralConfig::new();
    let mut line = Ipv6AclLine::new(AclAction::Permit);
    line.protocol = IpProtocol::Any;
    line.sequence = Some(10);
    line.src_object_group = Some("CORP_V6".to_string());
    line.dst_object_group = Some("SERVERS_V6".to_string());
    line.service_object_group = Some("WEB_SVC".to_string());
    let acl = Ipv6AccessList {
        name: "V6_OBJGRP".to_string(),
        lines: vec![line],
    };
    model.security_mut().ipv6_acls.insert(acl.name.clone(), acl);
    let dev = DeviceConfig::from_neutral(model);

    for platform in [Platform::AristaEos, Platform::CiscoNxos, Platform::CiscoXr] {
        let rendered = tree_text(
            &render_tree(&dev, platform, RenderMode::Strict)
                .expect("render v6 acl")
                .tree,
        );
        let reparsed = parse_and_lower(platform, &rendered);
        let re_line = &reparsed
            .neutral
            .ipv6_acls()
            .expect("v6 acls")
            .get("V6_OBJGRP")
            .expect("V6_OBJGRP")
            .lines[0];
        assert_eq!(
            re_line.src_object_group.as_deref(),
            Some("CORP_V6"),
            "{platform:?} dropped src_object_group:\n{rendered}"
        );
        assert_eq!(
            re_line.dst_object_group.as_deref(),
            Some("SERVERS_V6"),
            "{platform:?} dropped dst_object_group:\n{rendered}"
        );
        assert_eq!(
            re_line.service_object_group.as_deref(),
            Some("WEB_SVC"),
            "{platform:?} dropped service_object_group:\n{rendered}"
        );
    }
}

#[test]
fn i06_junos_filter_ttl_hop_limit_and_tracked_roundtrip() {
    let mut model = NeutralConfig::new();

    let mut l4 = AclLine::new(AclAction::Permit);
    l4.protocol = IpProtocol::Tcp;
    l4.name = Some("t1".to_string());
    l4.src_prefix = Some("192.0.2.0/24".parse::<Ipv4Prefix>().expect("v4"));
    l4.ttl = Some(TtlMatch::eq(1));
    l4.tracked = true;
    let v4 = IpAccessList {
        name: "PROTECT_RE_V4".to_string(),
        lines: vec![l4],
    };
    model.security_mut().ipv4_acls.insert(v4.name.clone(), v4);

    let mut l6 = Ipv6AclLine::new(AclAction::Permit);
    l6.protocol = IpProtocol::Tcp;
    l6.name = Some("t1".to_string());
    l6.src_prefix = Some("2001:db8::/32".parse::<Ipv6Prefix>().expect("v6"));
    l6.ttl = Some(TtlMatch {
        start: 1,
        end: 64,
        negated: false,
    });
    l6.tracked = true;
    let v6 = Ipv6AccessList {
        name: "PROTECT_RE_V6".to_string(),
        lines: vec![l6],
    };
    model.security_mut().ipv6_acls.insert(v6.name.clone(), v6);

    let dev = DeviceConfig::from_neutral(model);
    let rendered = tree_text(
        &render_tree(&dev, Platform::JuniperJunos, RenderMode::Strict)
            .expect("render junos filter")
            .tree,
    );
    assert!(
        rendered.contains("from ttl 1"),
        "missing from ttl 1:\n{rendered}"
    );
    assert!(
        rendered.contains("from hop-limit 1-64"),
        "missing from hop-limit 1-64:\n{rendered}"
    );
    assert!(
        rendered.contains("then tracked"),
        "missing then tracked:\n{rendered}"
    );

    let reparsed = parse_and_lower(Platform::JuniperJunos, &rendered);
    let re_v4 = &reparsed
        .neutral
        .ipv4_acls()
        .expect("v4")
        .get("PROTECT_RE_V4")
        .expect("PROTECT_RE_V4")
        .lines[0];
    assert_eq!(re_v4.ttl, Some(TtlMatch::eq(1)));
    assert!(re_v4.tracked);

    let re_v6 = &reparsed
        .neutral
        .ipv6_acls()
        .expect("v6")
        .get("PROTECT_RE_V6")
        .expect("PROTECT_RE_V6")
        .lines[0];
    assert_eq!(
        re_v6.ttl,
        Some(TtlMatch {
            start: 1,
            end: 64,
            negated: false,
        })
    );
    assert!(re_v6.tracked);
}

fn assert_forwarding_only_clean(platform: Platform, cfg: &str) {
    let tree = Tree::from_str(platform, cfg).expect("parse tree");
    let fwd = lower_tree_with_opts(&tree, LoweringOptions::forwarding_only())
        .expect("lower forwarding_only");
    assert!(
        fwd.neutral.management.is_none(),
        "{platform:?} ForwardingOnly must not allocate management"
    );
    assert!(
        fwd.neutral.multicast().is_none(),
        "{platform:?} ForwardingOnly must not allocate multicast"
    );
    assert!(
        fwd.vendor_ext.is_none(),
        "{platform:?} ForwardingOnly must not allocate vendor_ext"
    );
    assert!(
        !fwd.residual.dormant_roots.is_empty(),
        "{platform:?} ForwardingOnly must tag skipped Ring 1b/Ring 2 stanzas in dormant_roots"
    );
    for id in fwd.residual.tree.descendants(fwd.residual.tree.root) {
        if fwd
            .residual
            .tree
            .get(id)
            .is_some_and(hier_config_core::Node::is_leaf)
        {
            assert!(
                fwd.residual.is_dormant_lineage(id),
                "{platform:?}: expected skipped leaf {:?} to be dormant",
                fwd.residual.tree.path(id)
            );
        }
    }
}

#[test]
fn i05_forwarding_only_skips_management_multicast_vendor_ext_and_marks_dormant() {
    assert_forwarding_only_clean(
        Platform::AristaEos,
        "\
hostname eos-fwd-1
ip virtual-router mac-address 00:1c:73:00:00:99
ntp server 192.0.2.10
tacacs-server host 192.0.2.20
interface Ethernet1
  no switchport
  ip address 10.0.0.1/30
  pim ipv4 sparse-mode
",
    );
    assert_forwarding_only_clean(
        Platform::JuniperJunos,
        "\
set system host-name junos-fwd-1
set chassis fabric redundancy-mode redundant
set snmp community public authorization read-only
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/30
",
    );
    assert_forwarding_only_clean(
        Platform::CiscoIos,
        "\
hostname ios-fwd-1
ip inspect name FW tcp
ntp server 192.0.2.10
interface GigabitEthernet0/0
  ip address 10.0.0.1 255.255.255.252
  ip pim sparse-mode
",
    );
}

#[test]
fn i11_retain_residual_false_skips_residual_projection() {
    let cfg = "\
hostname eos-res-1
unmodeled custom vendor knob 42
interface Ethernet1
  no switchport
  ip address 10.0.0.1/30
";
    let tree = Tree::from_str(Platform::AristaEos, cfg).expect("parse eos");
    let with_res = lower_tree_with_opts(&tree, LoweringOptions::full()).expect("with_res");
    assert!(
        !with_res.residual.is_empty(),
        "retain_residual=true must retain unmodeled commands"
    );

    let no_res = lower_tree_with_opts(&tree, LoweringOptions::full().with_retain_residual(false))
        .expect("no_res");
    assert!(
        no_res.residual.is_empty(),
        "retain_residual=false must skip ResidualConfig projection"
    );
    assert_eq!(no_res.neutral, with_res.neutral);

    let fwd_no_res = lower_tree_with_opts(
        &tree,
        LoweringOptions::forwarding_only().with_retain_residual(false),
    )
    .expect("fwd_no_res");
    assert!(fwd_no_res.residual.is_empty());
    assert!(fwd_no_res.neutral.management.is_none());
    assert!(fwd_no_res.neutral.multicast().is_none());
    assert!(fwd_no_res.vendor_ext.is_none());
}

#[test]
fn i02_nxos_isis_preserves_unmodeled_subcommands_in_residual_while_consuming_modeled() {
    let cfg = "\
hostname nxos-isis-2
router isis CORE
  net 49.0001.1921.6800.1002.00
  is-type level-2
  vrf TENANT
    net 49.0002.1921.6800.1002.00
    is-type level-1
  unmodeled-isis-knob 99
";
    let dev = parse_and_lower(Platform::CiscoNxos, cfg);
    assert_eq!(dev.neutral.routing.isis_processes.len(), 2);
    let res_text = tree_text(&dev.residual.tree);
    assert!(
        res_text.contains("unmodeled-isis-knob 99"),
        "unmodeled IS-IS subcommand must stay in residual:\n{res_text}"
    );
    assert!(
        !res_text.contains("net 49.0001"),
        "modeled IS-IS net must not leak into residual:\n{res_text}"
    );
    assert!(
        !res_text.contains("vrf TENANT"),
        "fully consumed VRF sub-stanza must not leak into residual:\n{res_text}"
    );
}
