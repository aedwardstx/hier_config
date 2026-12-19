//! Comprehensive tests for `hier_config_ir` Phase 1 core schema, secret redaction,
//! residual projection, and codec lowering/rendering semantics.

use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, AclLine, ConsumedNodes, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix,
    Ipv6Prefix, LowerError, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVlan,
    NeutralVrf, PlatformCodec, PortRange, PortRangeError, PrefixError, PrefixList, PrefixListEntry,
    REDACTION_PLACEHOLDER, RenderError, RenderMode, ResidualConfig, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, SecretValue, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    SwitchportMode, TcpFlags, lower_tree_with_codec, redact_secret_line, render_tree_with_codec,
    serialize_with_secrets,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic;

/// Minimal Cisco IOS mock codec that canonicalizes `Gi` -> `GigabitEthernet`
/// and models `hostname` plus interface `description` lines, leaving all other
/// commands as residuals.
struct MockIosCodec;

impl PlatformCodec for MockIosCodec {
    fn platform(&self) -> Platform {
        Platform::CiscoIos
    }

    fn canonicalize_tree(&self, tree: &Tree) -> Result<Tree, LowerError> {
        let mut cloned = tree.clone();
        let top_ids: Vec<_> = cloned.arena[cloned.root].children.iter().collect();
        for id in top_ids {
            if let Some(rest) = cloned.arena[id].text.strip_prefix("interface Gi") {
                let expanded = format!("interface GigabitEthernet{rest}");
                cloned.set_text(id, &expanded);
            }
        }
        Ok(cloned)
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        for top_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let text = &canonical_tree.arena[top_id].text;
            if let Some(host) = text.strip_prefix("hostname ") {
                model.system.hostname = Some(host.trim().to_string());
                consumed.mark(top_id);
            } else if let Some(iface_name) = text.strip_prefix("interface ") {
                let mut iface = NeutralInterface::new(iface_name.trim());
                let mut any_modeled = false;
                for child_id in canonical_tree.arena[top_id].children.iter() {
                    let child_text = &canonical_tree.arena[child_id].text;
                    if let Some(desc) = child_text.strip_prefix("description ") {
                        iface.set_description(desc.trim());
                        consumed.mark(child_id);
                        any_modeled = true;
                    }
                }
                if any_modeled {
                    model.interfaces.insert(iface.name.clone(), iface);
                }
            }
        }
        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        _vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::CiscoIos);
        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), true, true)?;
        }
        for iface in model.interfaces.values() {
            let iface_id =
                tree.add_child(tree.root, &format!("interface {}", iface.name), true, true)?;
            if let Some(desc) = &iface.description {
                tree.add_child(iface_id, &format!("description {desc}"), true, true)?;
            }
        }
        Ok(tree)
    }
}

/// Minimal Arista EOS mock codec for cross-vendor render tests.
struct MockEosCodec;

impl PlatformCodec for MockEosCodec {
    fn platform(&self) -> Platform {
        Platform::AristaEos
    }

    fn lower(
        &self,
        _canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        _consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        Ok(NeutralConfig::new())
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        _vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::AristaEos);
        if let Some(hostname) = &model.system.hostname {
            tree.add_child(tree.root, &format!("hostname {hostname}"), true, true)?;
        }
        for iface in model.interfaces.values() {
            let iface_id =
                tree.add_child(tree.root, &format!("interface {}", iface.name), true, true)?;
            if let Some(desc) = &iface.description {
                tree.add_child(iface_id, &format!("description {desc}"), true, true)?;
            }
        }
        Ok(tree)
    }
}

#[test]
fn ipv4_prefix_validation_and_math() {
    let v4: Ipv4Prefix = "192.0.2.5/24".parse().expect("valid IPv4 prefix");
    assert_eq!(v4.addr(), Ipv4Addr::new(192, 0, 2, 5));
    assert_eq!(v4.prefix_len(), 24);
    assert_eq!(v4.network(), Ipv4Addr::new(192, 0, 2, 0));
    assert_eq!(v4.mask(), Ipv4Addr::new(255, 255, 255, 0));
    assert_eq!(v4.host_mask(), Ipv4Addr::new(0, 0, 0, 255));
    assert_eq!(v4.broadcast(), Ipv4Addr::new(192, 0, 2, 255));
    assert!(v4.contains(Ipv4Addr::new(192, 0, 2, 200)));
    assert!(!v4.contains(Ipv4Addr::new(198, 51, 100, 1)));
    assert_eq!(v4.canonical().to_string(), "192.0.2.0/24");

    let default_v4: Ipv4Prefix = "0.0.0.0/0".parse().expect("valid default route");
    assert_eq!(default_v4.mask_bits(), 0);
    assert!(default_v4.contains(Ipv4Addr::new(203, 0, 113, 1)));
}

#[test]
fn ipv4_prefix_parse_errors() {
    assert_eq!(
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 33),
        Err(PrefixError::PrefixLengthOutOfRange {
            prefix_len: 33,
            max_len: 32,
        })
    );
    assert_eq!(
        "192.0.2.1".parse::<Ipv4Prefix>(),
        Err(PrefixError::MissingPrefixLength)
    );
    assert_eq!(
        "not-an-ip/24".parse::<Ipv4Prefix>(),
        Err(PrefixError::InvalidAddress)
    );
    assert_eq!(
        "192.0.2.1/xx".parse::<Ipv4Prefix>(),
        Err(PrefixError::InvalidPrefixLength)
    );
}

#[test]
fn ipv6_and_generic_ip_prefix_behavior() {
    let v6: Ipv6Prefix = "2001:db8::1/64".parse().expect("valid IPv6 prefix");
    assert_eq!(v6.prefix_len(), 64);
    assert_eq!(
        v6.network(),
        "2001:db8::".parse::<Ipv6Addr>().expect("valid v6")
    );
    assert!(v6.contains("2001:db8::dead:beef".parse::<Ipv6Addr>().expect("valid v6")));
    assert!(!v6.contains("2001:db8:1::1".parse::<Ipv6Addr>().expect("valid v6")));
    assert_eq!(
        Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 129),
        Err(PrefixError::PrefixLengthOutOfRange {
            prefix_len: 129,
            max_len: 128,
        })
    );

    let ip_v4: IpPrefix = "198.51.100.0/24".parse().expect("valid IpPrefix v4");
    let ip_v6: IpPrefix = "2001:db8::/32".parse().expect("valid IpPrefix v6");
    assert!(ip_v4.is_ipv4() && !ip_v4.is_ipv6());
    assert!(ip_v6.is_ipv6() && !ip_v6.is_ipv4());
    assert_eq!(ip_v4.prefix_len(), 24);
    assert_eq!(ip_v6.prefix_len(), 32);

    let json = serde_json::to_string(&ip_v4).expect("serialize prefix");
    assert_eq!(json, "\"198.51.100.0/24\"");
    let roundtrip: IpPrefix = serde_json::from_str(&json).expect("deserialize prefix");
    assert_eq!(roundtrip, ip_v4);
}

#[test]
fn port_range_validation_and_display() {
    let range = PortRange::new(80, 443).expect("valid port range");
    assert!(range.contains(80));
    assert!(range.contains(443));
    assert!(!range.contains(22));
    assert_eq!(range.to_string(), "80-443");
    assert_eq!(PortRange::single(443).to_string(), "443");
    assert!(PortRange::any().contains(0));
    assert!(PortRange::any().contains(u16::MAX));
    assert_eq!(
        PortRange::new(443, 80),
        Err(PortRangeError::InvertedBounds {
            start: 443,
            end: 80
        })
    );
}

#[test]
fn ip_protocol_and_tcp_flags_behavior() {
    assert_eq!("tcp".parse::<IpProtocol>().expect("tcp"), IpProtocol::Tcp);
    assert_eq!(IpProtocol::Tcp.to_number(), Some(6));
    assert_eq!(IpProtocol::from_number(6), IpProtocol::Tcp);
    assert_eq!(IpProtocol::from_number(132), IpProtocol::Number(132));
    assert_eq!(IpProtocol::Any.to_number(), None);

    let syn_only = TcpFlags::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN);
    assert!(!syn_only.is_unconstrained());
    assert!(syn_only.matches(TcpFlags::SYN));
    assert!(!syn_only.matches(TcpFlags::SYN | TcpFlags::ACK));
    assert!(TcpFlags::default().is_unconstrained());
}

#[test]
fn secret_value_redacts_by_default_and_reveals_explicitly() {
    let secret = SecretValue::new("super-secret-bgp-md5-key");
    assert!(!secret.is_empty());
    assert_eq!(secret.len(), "super-secret-bgp-md5-key".len());

    let debug_str = format!("{secret:?}");
    let display_str = format!("{secret}");
    assert!(!debug_str.contains("super-secret-bgp-md5-key"));
    assert!(!display_str.contains("super-secret-bgp-md5-key"));
    assert!(debug_str.contains(REDACTION_PLACEHOLDER));
    assert_eq!(display_str, REDACTION_PLACEHOLDER);

    let default_json = serde_json::to_string(&secret).expect("serialize secret");
    assert_eq!(default_json, format!("\"{REDACTION_PLACEHOLDER}\""));

    assert_eq!(secret.reveal(), "super-secret-bgp-md5-key");

    let mut config = NeutralConfig::new();
    config.system.hostname = Some("edge-1".to_string());
    config
        .secrets_mut()
        .insert("bgp_peer_192.0.2.2".to_string(), secret.clone());

    let redacted_json = config.to_json(false).expect("serialize redacted");
    assert!(!redacted_json.contains("super-secret-bgp-md5-key"));
    assert!(redacted_json.contains(REDACTION_PLACEHOLDER));

    let revealed_json = config.to_json(true).expect("serialize revealed");
    assert!(revealed_json.contains("super-secret-bgp-md5-key"));

    // Verify thread-local state resets cleanly even if a closure panics.
    let panic_result = panic::catch_unwind(|| {
        serialize_with_secrets(true, || {
            panic!("simulated serialization failure");
        });
    });
    assert!(panic_result.is_err());
    let after_panic_json = serde_json::to_string(&secret).expect("serialize after panic");
    assert_eq!(after_panic_json, format!("\"{REDACTION_PLACEHOLDER}\""));

    assert_eq!(secret.into_inner(), "super-secret-bgp-md5-key");
}

#[test]
fn residual_projection_preserves_nested_headers_and_prunes_empty_containers() {
    let raw = "\
hostname core-1
interface GigabitEthernet0/1
  description Uplink
  storm-control broadcast level 10
interface GigabitEthernet0/2
  description Fully-Modeled
router bgp 65001
  address-family ipv4
    neighbor 192.0.2.2 activate
    maximum-paths 4
  address-family ipv6
    neighbor 2001:db8::2 activate
interface Loopback0
";
    let tree = Tree::from_str(Platform::CiscoIos, raw).expect("parse config");
    let mut consumed = ConsumedNodes::for_tree(&tree);

    let hostname_id = tree
        .get_child_by_text(tree.root, "hostname core-1")
        .expect("hostname node");
    consumed.mark(hostname_id);

    let gi1 = tree
        .get_child_by_text(tree.root, "interface GigabitEthernet0/1")
        .expect("gi1");
    let gi1_desc = tree
        .get_child_by_text(gi1, "description Uplink")
        .expect("gi1 desc");
    consumed.mark(gi1_desc);

    // Consume ONLY the leaf inside Gi0/2 without marking the container header itself:
    // empty-container pruning MUST drop `interface GigabitEthernet0/2`.
    let gi2 = tree
        .get_child_by_text(tree.root, "interface GigabitEthernet0/2")
        .expect("gi2");
    let gi2_desc = tree
        .get_child_by_text(gi2, "description Fully-Modeled")
        .expect("gi2 desc");
    consumed.mark(gi2_desc);

    let bgp = tree
        .get_child_by_text(tree.root, "router bgp 65001")
        .expect("bgp");
    let af4 = tree
        .get_child_by_text(bgp, "address-family ipv4")
        .expect("af4");
    let af4_nbr = tree
        .get_child_by_text(af4, "neighbor 192.0.2.2 activate")
        .expect("af4 nbr");
    consumed.mark(af4_nbr);
    let af6 = tree
        .get_child_by_text(bgp, "address-family ipv6")
        .expect("af6");
    consumed.mark_subtree(&tree, af6);

    let residual = ResidualConfig::from_unconsumed(&tree, &consumed).expect("project residual");
    assert_eq!(residual.source_platform, Some(Platform::CiscoIos));
    assert!(!residual.is_empty());

    let lines = residual.tree.lines(residual.tree.root, false);
    assert_eq!(
        lines,
        vec![
            "interface GigabitEthernet0/1",
            "  storm-control broadcast level 10",
            "router bgp 65001",
            "  address-family ipv4",
            "    maximum-paths 4",
            "interface Loopback0",
        ]
    );

    consumed.mark_subtree(&tree, tree.root);
    let empty_residual = ResidualConfig::from_unconsumed(&tree, &consumed).expect("project empty");
    assert!(empty_residual.is_empty());
    assert_eq!(empty_residual.len(), 0);
}

#[test]
fn same_vendor_roundtrip_merges_canonical_headers_with_zero_remediation_diff() {
    let raw = "\
hostname branch-1
interface Gi0/1
  description WAN-Uplink
  storm-control broadcast level 15
  spanning-tree portfast
interface Gi0/2
  description LAN-Access
";
    let source = Tree::from_str(Platform::CiscoIos, raw).expect("parse ios");
    let codec = MockIosCodec;

    let canonical = codec.canonicalize_tree(&source).expect("canonicalize");
    let lowered = lower_tree_with_codec(&source, &codec).expect("lower");

    assert_eq!(lowered.neutral.system.hostname.as_deref(), Some("branch-1"));
    assert_eq!(lowered.neutral.interfaces.len(), 2);
    assert_eq!(
        lowered
            .residual
            .tree
            .lines(lowered.residual.tree.root, false),
        vec![
            "interface GigabitEthernet0/1",
            "  storm-control broadcast level 15",
            "  spanning-tree portfast",
        ]
    );

    let rendered =
        render_tree_with_codec(&lowered, &codec, RenderMode::Strict).expect("same-vendor render");
    assert!(rendered.dropped_residual.is_none());

    let diff = canonical
        .config_to_get_to(&rendered.tree)
        .expect("remediation diff");
    assert!(
        diff.is_empty(),
        "expected zero remediation diff, got: {:?}",
        diff.lines(diff.root, false)
    );
}

#[test]
fn cross_vendor_strict_fails_closed_and_redacts_secrets() {
    let raw = "\
hostname edge-2
enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0
snmp-server community TopSecretComm RO
interface Gi0/1
  description Peering
  neighbor 192.0.2.2 password 7 0822455D0A16
";
    let source = Tree::from_str(Platform::CiscoIos, raw).expect("parse ios");
    let lowered = lower_tree_with_codec(&source, &MockIosCodec).expect("lower");

    assert_eq!(RenderMode::default(), RenderMode::Strict);

    let err = render_tree_with_codec(&lowered, &MockEosCodec, RenderMode::Strict)
        .expect_err("strict cross-vendor render must reject unmodeled residuals");

    let debug_msg = format!("{err:?}");
    let display_msg = format!("{err}");
    for secret_token in [
        "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0",
        "TopSecretComm",
        "0822455D0A16",
    ] {
        assert!(!debug_msg.contains(secret_token));
        assert!(!display_msg.contains(secret_token));
    }
    assert!(display_msg.contains(REDACTION_PLACEHOLDER));

    match err {
        RenderError::UnmodeledVendorResiduals {
            source_platform,
            target_platform,
            residual_count,
            sample_lineages,
        } => {
            assert_eq!(source_platform, Some(Platform::CiscoIos));
            assert_eq!(target_platform, Platform::AristaEos);
            assert_eq!(residual_count, 3);
            assert_eq!(sample_lineages.len(), 3);
        }
        other => panic!("unexpected error variant: {other:?}"),
    }
}

#[test]
fn cross_vendor_audit_drop_and_empty_residual_behavior() {
    let raw = "\
hostname edge-2
enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0
interface Gi0/1
  description Peering
";
    let source = Tree::from_str(Platform::CiscoIos, raw).expect("parse ios");
    let lowered = lower_tree_with_codec(&source, &MockIosCodec).expect("lower");

    let audit = render_tree_with_codec(&lowered, &MockEosCodec, RenderMode::AuditDropResidual)
        .expect("audit mode should succeed");
    assert_eq!(audit.tree.driver.platform, Platform::AristaEos);
    assert_eq!(
        audit.tree.lines(audit.tree.root, false),
        vec![
            "hostname edge-2",
            "interface GigabitEthernet0/1",
            "  description Peering",
        ]
    );
    let dropped = audit
        .dropped_residual
        .expect("audit mode must surface dropped residual tree");
    assert_eq!(dropped, *lowered.residual.tree);

    let clean = NeutralDeviceConfig::from_model(lowered.neutral);
    let cross_ok = render_tree_with_codec(&clean, &MockEosCodec, RenderMode::Strict)
        .expect("residual-free cross-vendor render should succeed");
    assert!(cross_ok.dropped_residual.is_none());
    assert_eq!(cross_ok.tree.driver.platform, Platform::AristaEos);
}

#[test]
fn redact_secret_line_handles_vendor_patterns_and_leaves_normal_lines_intact() {
    assert_eq!(
        redact_secret_line("enable secret 5 $1$abc$def"),
        "enable secret 5 <REDACTED>"
    );
    assert_eq!(
        redact_secret_line("snmp-server community my-comm RO 10"),
        "snmp-server community <REDACTED> RO 10"
    );
    assert_eq!(
        redact_secret_line(
            r#"set system login user admin authentication encrypted-password "$6$salt hash""#
        ),
        r#"set system login user admin authentication encrypted-password "<REDACTED>""#
    );
    assert_eq!(
        redact_secret_line("interface GigabitEthernet0/1"),
        "interface GigabitEthernet0/1"
    );
}

#[allow(clippy::too_many_lines)]
fn sample_full_neutral_config() -> NeutralConfig {
    let mut model = NeutralConfig::new();
    model.set_hostname("rtr-1");
    model.vrfs.insert(
        "CUST_A".to_string(),
        NeutralVrf {
            name: "CUST_A".to_string(),
            description: Some("Customer A".to_string()),
            route_distinguisher: Some("65001:100".to_string()),
            import_route_targets: BTreeSet::from(["65001:100".to_string()]),
            export_route_targets: BTreeSet::from(["65001:100".to_string()]),
            max_ecmp_paths: None,
            leak_policy: None,
            ipv4_routing: None,
            ipv6_routing: None,
        },
    );
    model.switching_mut().vlans.insert(
        100,
        NeutralVlan {
            id: 100,
            name: Some("USERS".to_string()),
            active: Some(true),
            extensions: None,
        },
    );
    let mut gi01 = NeutralInterface::new("GigabitEthernet0/1");
    gi01.l2_mut().mode = Some(SwitchportMode::Routed);
    gi01.l3_mut()
        .ipv4_addresses
        .push("192.0.2.1/24".parse().expect("v4"));
    gi01.l3_mut()
        .ipv6_addresses
        .push("2001:db8::1/64".parse().expect("v6"));
    gi01.security_mut().ingress_ipv4_acl = Some("EDGE_IN".to_string());
    model.interfaces.insert(gi01.name.clone(), gi01);

    model.security_mut().ipv4_acls.insert(
        "EDGE_IN".to_string(),
        IpAccessList {
            name: "EDGE_IN".to_string(),
            lines: vec![AclLine {
                name: Some("allow-https".to_string()),
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: Some("192.0.2.0/24".parse().expect("v4")),
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: vec![PortRange::single(443)],
                tcp_flags: Some(TcpFlags::require_all(TcpFlags::SYN)),
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: None,
                dst_object_group: None,
                service_object_group: None,
                ..AclLine::new(AclAction::Permit)
            }],
        },
    );
    model.policy_mut().prefix_lists.insert(
        "RFC5737".to_string(),
        PrefixList {
            name: "RFC5737".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: "192.0.2.0/24".parse().expect("prefix"),
                min_prefix_len: Some(24),
                max_prefix_len: Some(32),
            }],
        },
    );
    model.policy_mut().route_policies.insert(
        "IMPORT_CUST".to_string(),
        RoutePolicy {
            name: "IMPORT_CUST".to_string(),
            statements: vec![RoutePolicyStatement {
                name: Some("term-1".to_string()),
                sequence: Some(10),
                action: RoutePolicyAction::Permit,
                match_prefix_lists: vec!["RFC5737".to_string()],
                match_acls: Vec::new(),
                match_communities: Vec::new(),
                match_as_path_lists: Vec::new(),
                match_as_path_regex: None,
                set_local_preference: Some(200),
                set_metric: None,
                set_next_hop: None,
                set_as_path_prepend: Vec::new(),
                set_communities: Vec::new(),
                add_communities: Vec::new(),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        },
    );
    model.routing.static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: "0.0.0.0/0".parse().expect("default"),
        next_hop: StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
        },
        admin_distance: Some(1),
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    model
        .secrets_mut()
        .insert("tacacs".to_string(), SecretValue::new("secret-tacacs-key"));
    model
}

#[test]
fn neutral_config_full_schema_json_roundtrip_and_mock_codec_entrypoints() {
    let envelope = NeutralDeviceConfig::from_model(sample_full_neutral_config());
    let revealed = envelope.to_json(true).expect("serialize envelope");
    let decoded: NeutralDeviceConfig = serde_json::from_str(&revealed).expect("deserialize");
    assert_eq!(decoded, envelope);

    let tree = Tree::from_str(Platform::CiscoIos, "hostname ios-1\n").expect("parse ios");
    let lowered = lower_tree_with_codec(&tree, &MockIosCodec).expect("lower with mock codec");
    assert_eq!(lowered.neutral.system.hostname.as_deref(), Some("ios-1"));
    assert!(lowered.residual.is_empty());

    let rendered = render_tree_with_codec(&envelope, &MockIosCodec, RenderMode::Strict)
        .expect("residual-free render with mock codec must succeed");
    assert_eq!(rendered.tree.driver.platform, Platform::CiscoIos);
    assert!(rendered.dropped_residual.is_none());
}

#[test]
fn prefix_and_port_error_display_coverage() {
    assert_ne!(PrefixError::MissingPrefixLength.to_string(), "");
    assert_ne!(PrefixError::InvalidAddress.to_string(), "");
    assert_ne!(PrefixError::InvalidPrefixLength.to_string(), "");
    assert!(
        PrefixError::PrefixLengthOutOfRange {
            prefix_len: 33,
            max_len: 32,
        }
        .to_string()
        .contains("33")
    );
    assert!(
        PortRangeError::InvertedBounds { start: 90, end: 80 }
            .to_string()
            .contains("90")
    );
}

#[test]
fn ipv6_prefix_and_port_range_helpers() {
    let v6_zero: Ipv6Prefix = "::/0".parse().expect("v6 default");
    assert_eq!(v6_zero.mask(), Ipv6Addr::UNSPECIFIED);
    let v6: Ipv6Prefix = "2001:db8::1/64".parse().expect("v6");
    assert_eq!(v6.addr(), "2001:db8::1".parse::<Ipv6Addr>().expect("v6"));
    assert_eq!(v6.canonical().to_string(), "2001:db8::/64");
    assert_eq!(
        "2001:db8::1".parse::<Ipv6Prefix>(),
        Err(PrefixError::MissingPrefixLength)
    );
    assert_eq!(
        "bad/64".parse::<Ipv6Prefix>(),
        Err(PrefixError::InvalidAddress)
    );
    assert_eq!(
        "2001:db8::1/bad".parse::<Ipv6Prefix>(),
        Err(PrefixError::InvalidPrefixLength)
    );
    assert_eq!(
        "bad/24".parse::<IpPrefix>(),
        Err(PrefixError::InvalidAddress)
    );
    let v4_p: Ipv4Prefix = "192.0.2.1/24".parse().expect("v4");
    let ip_v4 = IpPrefix::from(v4_p);
    let ip_v6 = IpPrefix::from(v6);
    assert_eq!(ip_v4.addr(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(ip_v6.addr(), IpAddr::V6(v6.addr()));
    assert_eq!(ip_v4.to_string(), "192.0.2.1/24");
    assert_eq!(ip_v6.to_string(), "2001:db8::1/64");

    let pr = PortRange::new(100, 200).expect("range");
    assert_eq!(pr.start(), 100);
    assert_eq!(pr.end(), 200);
}

#[test]
fn ip_protocol_all_variants_and_roundtrip() {
    let variants = [
        (IpProtocol::Any, "any", None),
        (IpProtocol::Icmp, "icmp", Some(1)),
        (IpProtocol::Igmp, "igmp", Some(2)),
        (IpProtocol::Tcp, "tcp", Some(6)),
        (IpProtocol::Udp, "udp", Some(17)),
        (IpProtocol::Gre, "gre", Some(47)),
        (IpProtocol::Esp, "esp", Some(50)),
        (IpProtocol::Ah, "ah", Some(51)),
        (IpProtocol::Icmpv6, "icmpv6", Some(58)),
        (IpProtocol::Ospf, "ospf", Some(89)),
        (IpProtocol::Number(132), "132", Some(132)),
    ];
    for (proto, name, num) in variants {
        assert_eq!(proto.to_string(), name);
        assert_eq!(proto.to_number(), num);
        assert_eq!(name.parse::<IpProtocol>().expect("parse"), proto);
        if let Some(n) = num {
            assert_eq!(IpProtocol::from_number(n), proto);
        }
    }
    assert!("not-a-proto".parse::<IpProtocol>().is_err());
}

#[test]
fn lower_and_render_error_display_and_sources() {
    use std::error::Error as _;

    let lower_unsup = LowerError::UnsupportedPlatform(Platform::Generic);
    assert!(lower_unsup.to_string().contains("generic"));
    assert!(lower_unsup.source().is_none());

    let lower_invalid = LowerError::InvalidConfig {
        message: "bad syntax".to_string(),
    };
    assert!(lower_invalid.to_string().contains("bad syntax"));
    assert!(lower_invalid.source().is_none());

    let lower_tree_err = LowerError::from(hier_config_core::TreeError::EmptyText);
    assert!(lower_tree_err.to_string().contains("empty"));
    assert!(lower_tree_err.source().is_some());

    let render_unsup = RenderError::UnsupportedPlatform(Platform::Vyos);
    assert!(render_unsup.to_string().contains("vyos"));
    assert!(render_unsup.source().is_none());

    let render_feat = RenderError::UnsupportedFeature {
        platform: Platform::CiscoIos,
        feature: "evpn".to_string(),
    };
    assert!(render_feat.to_string().contains("evpn"));
    assert!(render_feat.source().is_none());

    let render_tree_err = RenderError::from(hier_config_core::TreeError::EmptyText);
    assert!(render_tree_err.to_string().contains("empty"));
    assert!(render_tree_err.source().is_some());
}

#[test]
fn residual_consumed_and_model_constructor_helpers() {
    let mut consumed = ConsumedNodes::new();
    let tree = Tree::from_str(Platform::CiscoIos, "hostname r1\n").expect("parse");
    let host_id = tree
        .get_child_by_text(tree.root, "hostname r1")
        .expect("id");
    assert_eq!(consumed.consumed_count(), 0);
    consumed.mark(host_id);
    assert!(consumed.is_consumed(host_id));
    assert_eq!(consumed.consumed_count(), 1);

    let default_res = ResidualConfig::default();
    assert!(default_res.is_empty());
    let plat_res = ResidualConfig::empty_for_platform(Platform::AristaEos);
    assert_eq!(plat_res.source_platform, Some(Platform::AristaEos));
    assert!(plat_res.is_empty());

    let vlan = NeutralVlan::new(42);
    assert_eq!(vlan.id, 42);
    assert!(vlan.is_active());

    let dev = NeutralDeviceConfig::new(NeutralConfig::new(), plat_res);
    assert_eq!(dev.residual.source_platform, Some(Platform::AristaEos));

    let s1 = SecretValue::from("abc");
    let s2 = SecretValue::from("abc".to_string());
    assert_eq!(s1, s2);

    let eos_tree = Tree::from_str(Platform::AristaEos, "hostname eos-1\n").expect("parse");
    let lowered_eos = lower_tree_with_codec(&eos_tree, &MockEosCodec).expect("lower eos");
    assert!(!lowered_eos.residual.is_empty());
}

struct BorrowedNoCanonicalizeCodec;

impl PlatformCodec for BorrowedNoCanonicalizeCodec {
    fn platform(&self) -> Platform {
        Platform::Generic
    }

    fn needs_canonicalize(&self) -> bool {
        false
    }

    fn canonicalize_tree(&self, _tree: &Tree) -> Result<Tree, LowerError> {
        Err(LowerError::InvalidConfig {
            message: "canonicalize_tree must not be called when needs_canonicalize() is false"
                .to_string(),
        })
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            if let Some(host) = canonical_tree.arena[child_id]
                .text
                .strip_prefix("hostname ")
            {
                model.system.hostname = Some(host.trim().to_string());
                consumed.mark(child_id);
            }
        }
        Ok(model)
    }

    fn emit(
        &self,
        _model: &NeutralConfig,
        _vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        Ok(Tree::new(hier_config_core::Driver::for_platform(
            Platform::Generic,
        )))
    }
}

#[test]
fn canonicalize_tree_cow_and_lower_tree_model_only_ref() {
    use hier_config_ir::{lower_tree_model_only_ref_with_codec, lower_tree_model_only_with_codec};
    use std::borrow::Cow;

    let raw = "hostname branch-1\ninterface Gi0/1\n  description Uplink\n";
    let source = Tree::from_str(Platform::CiscoIos, raw).expect("parse ios");

    // Default needs_canonicalize() == true must invoke canonicalize_tree and return Owned.
    let cow_owned = MockIosCodec
        .canonicalize_tree_cow(&source)
        .expect("cow owned");
    assert!(matches!(cow_owned, Cow::Owned(_)));

    let model_full = lower_tree_with_codec(&source, &MockIosCodec)
        .expect("full")
        .neutral;
    let model_ref = lower_tree_model_only_ref_with_codec(&source, &MockIosCodec)
        .expect("ref")
        .neutral;
    let model_owned = lower_tree_model_only_with_codec(source.clone(), &MockIosCodec)
        .expect("owned")
        .neutral;
    assert_eq!(model_ref, model_full);
    assert_eq!(model_owned, model_full);

    // needs_canonicalize() == false must borrow the input tree with zero clones.
    let generic = Tree::from_str(Platform::Generic, "hostname zero-clone\n").expect("parse");
    let cow_borrowed = BorrowedNoCanonicalizeCodec
        .canonicalize_tree_cow(&generic)
        .expect("cow borrowed");
    match cow_borrowed {
        Cow::Borrowed(ptr) => assert!(std::ptr::eq(ptr, &raw const generic)),
        Cow::Owned(_) => panic!("expected Cow::Borrowed for non-canonicalizing codec"),
    }

    let model_zero_clone =
        lower_tree_model_only_ref_with_codec(&generic, &BorrowedNoCanonicalizeCodec)
            .expect("zero clone lower");
    assert_eq!(
        model_zero_clone.neutral.system.hostname.as_deref(),
        Some("zero-clone")
    );
}

fn build_overallocated_neutral_config() -> NeutralConfig {
    use hier_config_ir::{
        AclAction, AclLine, BgpProcess, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix,
        NetworkObjectGroup, OspfProcess, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
        StaticRoute, StaticRouteNextHop, ZonePolicyRule,
    };

    let mut cfg = NeutralConfig::new();

    let mut iface = NeutralInterface::new("GigabitEthernet0/1");
    iface.l3_mut().ipv4_addresses = Vec::with_capacity(64);
    iface
        .l3_mut()
        .ipv4_addresses
        .push("10.0.0.1/24".parse::<Ipv4Prefix>().expect("v4"));
    cfg.interfaces.insert(iface.name.clone(), iface);

    let mut acl = IpAccessList {
        name: "EDGE_IN".to_string(),
        lines: Vec::with_capacity(128),
    };
    let mut line = AclLine {
        name: None,
        sequence: Some(10),
        action: AclAction::Permit,
        protocol: IpProtocol::Tcp,
        src_prefix: None,
        dst_prefix: None,
        src_ports: Vec::with_capacity(32),
        dst_ports: Vec::with_capacity(32),
        tcp_flags: None,
        icmp_type: None,
        icmp_code: None,
        log: false,
        src_object_group: None,
        dst_object_group: None,
        service_object_group: None,
        ..AclLine::new(AclAction::Permit)
    };
    line.dst_ports.push(PortRange::single(443));
    acl.lines.push(line);
    cfg.security_mut().ipv4_acls.insert(acl.name.clone(), acl);

    let mut og = NetworkObjectGroup {
        name: "RFC1918".to_string(),
        prefixes: Vec::with_capacity(64),
        ipv6_prefixes: Vec::new(),
        fqdns: Vec::new(),
        nested_groups: Vec::with_capacity(16),
    };
    og.prefixes
        .push("10.0.0.0/8".parse::<Ipv4Prefix>().expect("v4"));
    cfg.security_mut()
        .network_object_groups
        .insert(og.name.clone(), std::sync::Arc::new(og));

    let mut rp = RoutePolicy {
        name: "RM_IN".to_string(),
        statements: Vec::with_capacity(32),
    };
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_prefix_lists = Vec::with_capacity(16);
    stmt.match_prefix_lists.push("PL_A".to_string());
    rp.statements.push(stmt);
    cfg.policy_mut().route_policies.insert(rp.name.clone(), rp);

    cfg.routing.static_routes = Vec::with_capacity(128);
    cfg.routing.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: "0.0.0.0/0".parse::<IpPrefix>().expect("prefix"),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    cfg.routing.bgp_processes = Vec::with_capacity(16);
    let mut bgp = BgpProcess::new(65001);
    bgp.networks = Vec::with_capacity(64);
    cfg.routing.bgp_processes.push(bgp);

    cfg.routing.ospf_processes = Vec::with_capacity(16);
    let mut ospf = OspfProcess::new("1");
    ospf.networks = Vec::with_capacity(64);
    cfg.routing.ospf_processes.push(ospf);

    let mut zp = Vec::with_capacity(64);
    let mut zrule = ZonePolicyRule::new("r1", AclAction::Permit);
    zrule.src_prefixes = Vec::with_capacity(32);
    zp.push(std::sync::Arc::new(zrule));
    cfg.security_mut().zone_policies = zp;

    cfg
}

#[test]
fn neutral_config_shrink_to_fit_reduces_vec_capacities_preserving_equality() {
    let mut cfg = build_overallocated_neutral_config();
    let before_json = cfg.to_json(false).expect("json before");
    let before_clone: NeutralConfig = serde_json::from_str(&before_json).expect("json before");

    cfg.shrink_to_fit();

    assert_eq!(cfg, before_clone);
    assert_eq!(cfg.to_json(false).expect("json after"), before_json);
    let sec = cfg.security.as_deref().expect("security");
    let capacities = [
        cfg.interfaces["GigabitEthernet0/1"]
            .l3
            .as_deref()
            .expect("l3")
            .ipv4_addresses
            .capacity(),
        sec.ipv4_acls["EDGE_IN"].lines.capacity(),
        sec.ipv4_acls["EDGE_IN"].lines[0].dst_ports.capacity(),
        sec.ipv4_acls["EDGE_IN"].lines[0].src_ports.capacity(),
        sec.network_object_groups["RFC1918"].prefixes.capacity(),
        cfg.policy.route_policies["RM_IN"].statements.capacity(),
        cfg.policy.route_policies["RM_IN"].statements[0]
            .match_prefix_lists
            .capacity(),
        cfg.routing.static_routes.capacity(),
        cfg.routing.bgp_processes.capacity(),
        cfg.routing.bgp_processes[0].networks.capacity(),
        cfg.routing.ospf_processes.capacity(),
        cfg.routing.ospf_processes[0].networks.capacity(),
        sec.zone_policies.capacity(),
        sec.zone_policies[0].src_prefixes.capacity(),
    ];
    assert_eq!(capacities, [1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0]);
}

#[test]
fn expanded_structure_kind_variants_serde_roundtrip() {
    let all_kinds = [
        StructureKind::Ipv4Acl,
        StructureKind::Ipv6Acl,
        StructureKind::PrefixList,
        StructureKind::RoutePolicy,
        StructureKind::Vrf,
        StructureKind::Vlan,
        StructureKind::Interface,
        StructureKind::NetworkObjectGroup,
        StructureKind::ServiceObjectGroup,
        StructureKind::CommunityList,
        StructureKind::AsPathAccessList,
        StructureKind::NatPool,
        StructureKind::PbrPolicy,
        StructureKind::SecurityZone,
        StructureKind::FirewallPolicy,
        StructureKind::LbPool,
        StructureKind::VirtualServer,
        StructureKind::NacUserRole,
        StructureKind::RouteCondition,
        StructureKind::QosClassMap,
        StructureKind::BfdProfile,
    ];
    for kind in all_kinds {
        let json = serde_json::to_string(&kind).expect("serialize StructureKind");
        let back: StructureKind = serde_json::from_str(&json).expect("deserialize StructureKind");
        assert_eq!(back, kind);
    }
}

#[allow(clippy::too_many_lines)]
fn build_mixed_active_and_orphan_config() -> NeutralConfig {
    use hier_config_ir::{
        AsPathAccessList, BgpNeighbor, BgpPeerGroup, BgpProcess, CommunityList, Ipv6AccessList,
        LoadBalancerPool, NacUserRole, NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup,
        PbrEntry, PbrPolicy, SecurityZone, ServiceObjectGroup, SwitchportNacPolicy, VirtualServer,
        VrfLeakConfig, ZonePolicyRule,
    };

    let mut cfg = NeutralConfig::new();

    // Active interface (including a shutdown interface!) referencing ACLs and PBR.
    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
    gi0.security_mut().ingress_ipv4_acl = Some("ACTIVE_ACL".to_string());
    gi0.security_mut().pbr_policy = Some("ACTIVE_PBR".to_string());
    gi0.protocols_mut().nac_policy = Some(SwitchportNacPolicy {
        dot1x_enabled: true,
        ..SwitchportNacPolicy::default()
    });
    cfg.interfaces.insert(gi0.name.clone(), gi0);

    let mut shut_iface = NeutralInterface::new("GigabitEthernet0/1");
    shut_iface.enabled = Some(false);
    shut_iface.security_mut().ingress_ipv6_acl = Some("SHUT_V6_ACL".to_string());
    cfg.interfaces.insert(shut_iface.name.clone(), shut_iface);

    // Active ACL -> NetworkObjectGroup -> nested NetworkObjectGroup + ServiceObjectGroup.
    cfg.security_mut().ipv4_acls.insert(
        "ACTIVE_ACL".to_string(),
        IpAccessList {
            name: "ACTIVE_ACL".to_string(),
            lines: vec![AclLine {
                name: None,
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Tcp,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: Some("NET_PARENT".to_string()),
                dst_object_group: None,
                service_object_group: Some("SVC_PARENT".to_string()),
                ..AclLine::new(AclAction::Permit)
            }],
        },
    );
    cfg.security_mut().ipv4_acls.insert(
        "ORPHAN_ACL".to_string(),
        IpAccessList {
            name: "ORPHAN_ACL".to_string(),
            lines: vec![AclLine {
                name: None,
                sequence: Some(10),
                action: AclAction::Deny,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: Some("ORPHAN_NET".to_string()),
                dst_object_group: None,
                service_object_group: None,
                ..AclLine::new(AclAction::Deny)
            }],
        },
    );
    cfg.security_mut().ipv6_acls.insert(
        "SHUT_V6_ACL".to_string(),
        Ipv6AccessList {
            name: "SHUT_V6_ACL".to_string(),
            lines: Vec::new(),
        },
    );
    cfg.security_mut().ipv6_acls.insert(
        "ORPHAN_V6_ACL".to_string(),
        Ipv6AccessList {
            name: "ORPHAN_V6_ACL".to_string(),
            lines: Vec::new(),
        },
    );

    let mut net_parent = NetworkObjectGroup::new("NET_PARENT");
    net_parent.nested_groups.push("NET_CHILD".to_string());
    cfg.security_mut()
        .network_object_groups
        .insert("NET_PARENT".to_string(), std::sync::Arc::new(net_parent));
    cfg.security_mut().network_object_groups.insert(
        "NET_CHILD".to_string(),
        std::sync::Arc::new(NetworkObjectGroup::new("NET_CHILD")),
    );
    cfg.security_mut().network_object_groups.insert(
        "ORPHAN_NET".to_string(),
        std::sync::Arc::new(NetworkObjectGroup::new("ORPHAN_NET")),
    );
    cfg.security_mut().network_object_groups.insert(
        "FW_ACTIVE_NET".to_string(),
        std::sync::Arc::new(NetworkObjectGroup::new("FW_ACTIVE_NET")),
    );
    cfg.security_mut().network_object_groups.insert(
        "FW_DISABLED_NET".to_string(),
        std::sync::Arc::new(NetworkObjectGroup::new("FW_DISABLED_NET")),
    );

    let mut svc_parent = ServiceObjectGroup::new("SVC_PARENT");
    svc_parent.nested_groups.push("SVC_CHILD".to_string());
    cfg.security_mut()
        .service_object_groups
        .insert("SVC_PARENT".to_string(), std::sync::Arc::new(svc_parent));
    cfg.security_mut().service_object_groups.insert(
        "SVC_CHILD".to_string(),
        std::sync::Arc::new(ServiceObjectGroup::new("SVC_CHILD")),
    );
    cfg.security_mut().service_object_groups.insert(
        "FW_ACTIVE_SVC".to_string(),
        std::sync::Arc::new(ServiceObjectGroup::new("FW_ACTIVE_SVC")),
    );
    cfg.security_mut().service_object_groups.insert(
        "ORPHAN_SVC".to_string(),
        std::sync::Arc::new(ServiceObjectGroup::new("ORPHAN_SVC")),
    );

    // PBR -> ACL.
    let mut active_pbr = PbrPolicy::new("ACTIVE_PBR");
    active_pbr.entries.push(PbrEntry {
        sequence: Some(10),
        match_acl: Some("PBR_ACL".to_string()),
        set_next_hop: None,
        set_next_vrf: None,
        drop: false,
    });
    cfg.overlays_mut()
        .pbr_policies
        .insert("ACTIVE_PBR".to_string(), active_pbr);
    cfg.overlays_mut()
        .pbr_policies
        .insert("ORPHAN_PBR".to_string(), PbrPolicy::new("ORPHAN_PBR"));
    cfg.security_mut().ipv4_acls.insert(
        "PBR_ACL".to_string(),
        IpAccessList {
            name: "PBR_ACL".to_string(),
            lines: Vec::new(),
        },
    );

    // NAT rule -> NatPool + ACL.
    cfg.security_mut().nat_pools.insert(
        "ACTIVE_NAT_POOL".to_string(),
        NatPool {
            name: "ACTIVE_NAT_POOL".to_string(),
            start_ip: Ipv4Addr::new(198, 51, 100, 10),
            end_ip: Ipv4Addr::new(198, 51, 100, 20),
            prefix_len: 24,
        },
    );
    cfg.security_mut().nat_pools.insert(
        "ORPHAN_NAT_POOL".to_string(),
        NatPool {
            name: "ORPHAN_NAT_POOL".to_string(),
            start_ip: Ipv4Addr::new(203, 0, 113, 10),
            end_ip: Ipv4Addr::new(203, 0, 113, 20),
            prefix_len: 24,
        },
    );
    cfg.security_mut().nat_rules.push(NatRule {
        name: "snat-1".to_string(),
        direction: NatDirection::Source,
        kind: NatKind::DynamicPool,
        match_acl: Some("NAT_ACL".to_string()),
        match_prefix: None,
        translated_prefix: None,
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: Some("ACTIVE_NAT_POOL".to_string()),
        interface: None,
        vrf: None,
        overload: true,
        match_route_map: None,
        reversible: false,
    });
    cfg.security_mut().ipv4_acls.insert(
        "NAT_ACL".to_string(),
        IpAccessList {
            name: "NAT_ACL".to_string(),
            lines: Vec::new(),
        },
    );

    // BGP -> RoutePolicy -> call_policy -> PrefixList / CommunityList / AsPathAccessList.
    let mut bgp = BgpProcess::new(65001);
    let mut pg = BgpPeerGroup::new("EDGE");
    pg.import_policy = Some("RM_ROOT".to_string());
    bgp.peer_groups.insert(pg.name.clone(), pg);
    let nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
    bgp.neighbors.insert(nbr.peer_ip, nbr);
    cfg.routing.bgp_processes.push(bgp);

    // VRF leak -> RoutePolicy.
    cfg.vrfs.insert(
        "CUST_A".to_string(),
        NeutralVrf {
            name: "CUST_A".to_string(),
            leak_policy: Some(Box::new(VrfLeakConfig {
                vrf: "CUST_A".to_string(),
                import_route_map: Some("RM_LEAK".to_string()),
                ..VrfLeakConfig::default()
            })),
            ..NeutralVrf::default()
        },
    );

    let mut rm_root_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    rm_root_stmt.call_policy = Some("RM_CHILD".to_string());
    cfg.policy_mut().route_policies.insert(
        "RM_ROOT".to_string(),
        RoutePolicy {
            name: "RM_ROOT".to_string(),
            statements: vec![rm_root_stmt],
        },
    );
    let mut rm_child_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    rm_child_stmt.match_prefix_lists.push("PL_USED".to_string());
    rm_child_stmt.match_communities.push("CL_USED".to_string());
    rm_child_stmt
        .match_as_path_lists
        .push("APL_USED".to_string());
    cfg.policy_mut().route_policies.insert(
        "RM_CHILD".to_string(),
        RoutePolicy {
            name: "RM_CHILD".to_string(),
            statements: vec![rm_child_stmt],
        },
    );
    cfg.policy_mut().route_policies.insert(
        "RM_LEAK".to_string(),
        RoutePolicy {
            name: "RM_LEAK".to_string(),
            statements: Vec::new(),
        },
    );
    cfg.policy_mut().route_policies.insert(
        "RM_RIB".to_string(),
        RoutePolicy {
            name: "RM_RIB".to_string(),
            statements: Vec::new(),
        },
    );
    cfg.policy_mut().route_policies.insert(
        "RM_ORPHAN".to_string(),
        RoutePolicy {
            name: "RM_ORPHAN".to_string(),
            statements: Vec::new(),
        },
    );

    cfg.policy_mut().prefix_lists.insert(
        "PL_USED".to_string(),
        PrefixList {
            name: "PL_USED".to_string(),
            entries: Vec::new(),
        },
    );
    cfg.policy_mut().prefix_lists.insert(
        "PL_ORPHAN".to_string(),
        PrefixList {
            name: "PL_ORPHAN".to_string(),
            entries: Vec::new(),
        },
    );
    cfg.policy_mut().community_lists.insert(
        "CL_USED".to_string(),
        CommunityList {
            name: "CL_USED".to_string(),
            expanded: false,
            entries: Vec::new(),
        },
    );
    cfg.policy_mut().community_lists.insert(
        "CL_ORPHAN".to_string(),
        CommunityList {
            name: "CL_ORPHAN".to_string(),
            expanded: false,
            entries: Vec::new(),
        },
    );
    cfg.policy_mut().as_path_lists.insert(
        "APL_USED".to_string(),
        AsPathAccessList {
            name: "APL_USED".to_string(),
            entries: Vec::new(),
        },
    );
    cfg.policy_mut().as_path_lists.insert(
        "APL_ORPHAN".to_string(),
        AsPathAccessList {
            name: "APL_ORPHAN".to_string(),
            entries: Vec::new(),
        },
    );

    // VIP -> LbPool + source_filter_acl.
    cfg.services_mut()
        .lb_pools
        .insert("WEB_POOL".to_string(), LoadBalancerPool::new("WEB_POOL"));
    cfg.services_mut().lb_pools.insert(
        "ORPHAN_POOL".to_string(),
        LoadBalancerPool::new("ORPHAN_POOL"),
    );
    let mut vip = VirtualServer::new(
        "WEB_VIP",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        "WEB_POOL",
    );
    vip.source_filter_acl = Some("VIP_ACL".to_string());
    cfg.services_mut()
        .virtual_servers
        .insert(vip.name.clone(), vip);
    cfg.security_mut().ipv4_acls.insert(
        "VIP_ACL".to_string(),
        IpAccessList {
            name: "VIP_ACL".to_string(),
            lines: Vec::new(),
        },
    );

    // NAC user role -> ACL (active because gi0 has nac_policy).
    let mut role = NacUserRole::new("CORP_ROLE");
    role.policy = Some("NAC_ACL".to_string());
    cfg.services_mut()
        .nac_user_roles
        .insert(role.name.clone(), role);
    cfg.security_mut().ipv4_acls.insert(
        "NAC_ACL".to_string(),
        IpAccessList {
            name: "NAC_ACL".to_string(),
            lines: Vec::new(),
        },
    );

    // Enabled vs disabled ZonePolicyRule.
    cfg.security_mut()
        .security_zones
        .insert("trust".to_string(), SecurityZone::new("trust"));
    cfg.security_mut().zone_policies.push(std::sync::Arc::new(
        ZonePolicyRule::new("FW_ENABLED", AclAction::Permit)
            .with_src_zone("trust")
            .with_src_object_group("FW_ACTIVE_NET")
            .with_application("FW_ACTIVE_SVC")
            .with_enabled(true),
    ));
    cfg.security_mut().zone_policies.push(std::sync::Arc::new(
        ZonePolicyRule::new("FW_DISABLED", AclAction::Permit)
            .with_src_zone("trust")
            .with_src_object_group("FW_DISABLED_NET")
            .with_enabled(false),
    ));

    cfg
}

#[test]
fn compute_active_structure_closure_and_prune_unreachable() {
    let mut cfg = build_mixed_active_and_orphan_config();
    let mut junos_ext = hier_config_ir::VendorExtension::for_platform(Platform::JuniperJunos);
    junos_ext.data_mut().rib_groups.insert(
        "RG_1".to_string(),
        hier_config_ir::RibGroup {
            name: "RG_1".to_string(),
            import_policy: Some("RM_RIB".to_string()),
            ..hier_config_ir::RibGroup::default()
        },
    );
    let active = cfg.compute_active_structure_closure_with_ext(Some(&junos_ext));
    for expected in [
        StructureId::new(StructureKind::Ipv4Acl, "ACTIVE_ACL"),
        StructureId::new(StructureKind::Ipv6Acl, "SHUT_V6_ACL"),
        StructureId::new(StructureKind::NetworkObjectGroup, "NET_CHILD"),
        StructureId::new(StructureKind::ServiceObjectGroup, "SVC_CHILD"),
        StructureId::new(StructureKind::NetworkObjectGroup, "FW_ACTIVE_NET"),
        StructureId::new(StructureKind::ServiceObjectGroup, "FW_ACTIVE_SVC"),
        StructureId::new(StructureKind::Ipv4Acl, "PBR_ACL"),
        StructureId::new(StructureKind::Ipv4Acl, "NAT_ACL"),
        StructureId::new(StructureKind::NatPool, "ACTIVE_NAT_POOL"),
        StructureId::new(StructureKind::PrefixList, "PL_USED"),
        StructureId::new(StructureKind::CommunityList, "CL_USED"),
        StructureId::new(StructureKind::AsPathAccessList, "APL_USED"),
        StructureId::new(StructureKind::RoutePolicy, "RM_LEAK"),
        StructureId::new(StructureKind::LbPool, "WEB_POOL"),
        StructureId::new(StructureKind::Ipv4Acl, "VIP_ACL"),
        StructureId::new(StructureKind::Ipv4Acl, "NAC_ACL"),
    ] {
        assert!(active.contains(&expected), "missing active {expected:?}");
    }
    for unexpected in [
        StructureId::new(StructureKind::Ipv4Acl, "ORPHAN_ACL"),
        StructureId::new(StructureKind::NetworkObjectGroup, "FW_DISABLED_NET"),
        StructureId::new(StructureKind::FirewallPolicy, "FW_DISABLED"),
    ] {
        assert!(
            !active.contains(&unexpected),
            "unexpected active {unexpected:?}"
        );
    }

    let pruned = cfg.prune_unreachable_structures(&active);
    let expected_pruned = BTreeSet::from([
        StructureId::new(StructureKind::Ipv4Acl, "ORPHAN_ACL"),
        StructureId::new(StructureKind::Ipv6Acl, "ORPHAN_V6_ACL"),
        StructureId::new(StructureKind::NetworkObjectGroup, "ORPHAN_NET"),
        StructureId::new(StructureKind::NetworkObjectGroup, "FW_DISABLED_NET"),
        StructureId::new(StructureKind::ServiceObjectGroup, "ORPHAN_SVC"),
        StructureId::new(StructureKind::PrefixList, "PL_ORPHAN"),
        StructureId::new(StructureKind::CommunityList, "CL_ORPHAN"),
        StructureId::new(StructureKind::AsPathAccessList, "APL_ORPHAN"),
        StructureId::new(StructureKind::RoutePolicy, "RM_ORPHAN"),
        StructureId::new(StructureKind::NatPool, "ORPHAN_NAT_POOL"),
        StructureId::new(StructureKind::PbrPolicy, "ORPHAN_PBR"),
        StructureId::new(StructureKind::LbPool, "ORPHAN_POOL"),
        StructureId::new(StructureKind::FirewallPolicy, "FW_DISABLED"),
    ]);
    assert_eq!(pruned, expected_pruned);
    assert_eq!(cfg.dormant_structures.as_deref(), Some(&expected_pruned));
    assert!(
        cfg.ipv4_acls()
            .is_some_and(|m| m.contains_key("ACTIVE_ACL"))
    );
    assert!(
        !cfg.ipv4_acls()
            .is_some_and(|m| m.contains_key("ORPHAN_ACL"))
    );
    assert_eq!(cfg.zone_policies().len(), 1);
    assert_eq!(cfg.zone_policies()[0].name, "FW_ENABLED");
}

#[test]
fn active_structure_closure_handles_cycles_in_nested_groups_and_route_policies() {
    use hier_config_ir::{BgpPeerGroup, BgpProcess, NetworkObjectGroup, ServiceObjectGroup};

    let mut cfg = NeutralConfig::new();
    let mut iface = NeutralInterface::new("Ethernet1");
    iface.security_mut().ingress_ipv4_acl = Some("CYCLE_ACL".to_string());
    cfg.interfaces.insert(iface.name.clone(), iface);

    cfg.security_mut().ipv4_acls.insert(
        "CYCLE_ACL".to_string(),
        IpAccessList {
            name: "CYCLE_ACL".to_string(),
            lines: vec![AclLine {
                name: None,
                sequence: Some(10),
                action: AclAction::Permit,
                protocol: IpProtocol::Any,
                src_prefix: None,
                dst_prefix: None,
                src_ports: Vec::new(),
                dst_ports: Vec::new(),
                tcp_flags: None,
                icmp_type: None,
                icmp_code: None,
                log: false,
                src_object_group: Some("G_A".to_string()),
                dst_object_group: None,
                service_object_group: Some("S_SELF".to_string()),
                ..AclLine::new(AclAction::Permit)
            }],
        },
    );

    // Mutual cycle: G_A -> G_B -> G_A
    let mut g_a = NetworkObjectGroup::new("G_A");
    g_a.nested_groups.push("G_B".to_string());
    let mut g_b = NetworkObjectGroup::new("G_B");
    g_b.nested_groups.push("G_A".to_string());
    cfg.security_mut()
        .network_object_groups
        .insert("G_A".to_string(), std::sync::Arc::new(g_a));
    cfg.security_mut()
        .network_object_groups
        .insert("G_B".to_string(), std::sync::Arc::new(g_b));

    // Self-cycle: S_SELF -> S_SELF
    let mut s_self = ServiceObjectGroup::new("S_SELF");
    s_self.nested_groups.push("S_SELF".to_string());
    cfg.security_mut()
        .service_object_groups
        .insert("S_SELF".to_string(), std::sync::Arc::new(s_self));

    // Route-policy call cycle: RP_A -> RP_B -> RP_A
    let mut bgp = BgpProcess::new(65001);
    let mut pg = BgpPeerGroup::new("PEERS");
    pg.export_policy = Some("RP_A".to_string());
    bgp.peer_groups.insert(pg.name.clone(), pg);
    cfg.routing.bgp_processes.push(bgp);

    let mut stmt_a = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt_a.call_policy = Some("RP_B".to_string());
    let mut stmt_b = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt_b.call_policy = Some("RP_A".to_string());
    cfg.policy_mut().route_policies.insert(
        "RP_A".to_string(),
        RoutePolicy {
            name: "RP_A".to_string(),
            statements: vec![stmt_a],
        },
    );
    cfg.policy_mut().route_policies.insert(
        "RP_B".to_string(),
        RoutePolicy {
            name: "RP_B".to_string(),
            statements: vec![stmt_b],
        },
    );

    let mut junos_ext = hier_config_ir::VendorExtension::for_platform(Platform::JuniperJunos);
    junos_ext.data_mut().rib_groups.insert(
        "RG_1".to_string(),
        hier_config_ir::RibGroup {
            name: "RG_1".to_string(),
            import_policy: Some("RM_RIB".to_string()),
            ..hier_config_ir::RibGroup::default()
        },
    );
    let active = cfg.compute_active_structure_closure_with_ext(Some(&junos_ext));
    assert!(active.contains(&StructureId::new(StructureKind::NetworkObjectGroup, "G_A")));
    assert!(active.contains(&StructureId::new(StructureKind::NetworkObjectGroup, "G_B")));
    assert!(active.contains(&StructureId::new(
        StructureKind::ServiceObjectGroup,
        "S_SELF"
    )));
    assert!(active.contains(&StructureId::new(StructureKind::RoutePolicy, "RP_A")));
    assert!(active.contains(&StructureId::new(StructureKind::RoutePolicy, "RP_B")));
}

#[test]
fn unmark_subtree_and_dormant_roots_lineage_tracking() {
    let text = "\
hostname rtr-1
ip access-list extended ORPHAN_ACL
 10 permit tcp any any eq 443
 20 deny ip any any
snmp-server community public RO
";
    let tree = Tree::from_str(Platform::CiscoIos, text).expect("parse tree");
    let mut consumed = ConsumedNodes::for_tree(&tree);

    let host_id = tree
        .get_child_by_text(tree.root, "hostname rtr-1")
        .expect("hostname");
    let acl_id = tree
        .get_child_by_text(tree.root, "ip access-list extended ORPHAN_ACL")
        .expect("acl");
    consumed.mark(host_id);
    consumed.mark_subtree(&tree, acl_id);
    consumed.record_definition(
        StructureId::new(StructureKind::Ipv4Acl, "ORPHAN_ACL"),
        acl_id,
    );
    // Duplicate recording is deduplicated.
    consumed.record_definition(
        StructureId::new(StructureKind::Ipv4Acl, "ORPHAN_ACL"),
        acl_id,
    );
    assert_eq!(
        consumed.definition_nodes(&StructureId::new(StructureKind::Ipv4Acl, "ORPHAN_ACL")),
        &[acl_id]
    );

    consumed.unmark_subtree(&tree, acl_id);
    assert!(!consumed.is_consumed(acl_id));
    for desc in tree.descendants(acl_id) {
        assert!(!consumed.is_consumed(desc));
    }

    let dormant_src = BTreeSet::from([acl_id]);
    let residual = ResidualConfig::from_unconsumed_with_dormant(&tree, &consumed, &dormant_src)
        .expect("residual");
    assert_eq!(residual.dormant_roots.len(), 1);

    let res_acl_id = residual
        .tree
        .get_child_by_text(residual.tree.root, "ip access-list extended ORPHAN_ACL")
        .expect("dormant acl in residual");
    let res_leaf_id = residual
        .tree
        .get_child_by_text(res_acl_id, "10 permit tcp any any eq 443")
        .expect("dormant leaf in residual");
    let res_snmp_id = residual
        .tree
        .get_child_by_text(residual.tree.root, "snmp-server community public RO")
        .expect("unmodeled snmp in residual");

    assert!(residual.is_dormant_lineage(res_acl_id));
    assert!(residual.is_dormant_lineage(res_leaf_id));
    assert!(!residual.is_dormant_lineage(res_snmp_id));
    assert!(!residual.is_dormant_lineage(residual.tree.root));

    // JSON round-trip preserves dormant_roots.
    let json = serde_json::to_string(&residual).expect("serialize residual");
    let back: ResidualConfig = serde_json::from_str(&json).expect("deserialize residual");
    assert_eq!(back.dormant_roots, residual.dormant_roots);
    assert!(back.is_dormant_lineage(res_leaf_id));
}

/// Mock codec modeling interfaces (with `ip access-group`) and `ip access-list extended`
/// stanzas with `DefinitionProvenance` recording for `ActiveOnly` vs `Full` tests.
struct MockPolicyCodec;

impl PlatformCodec for MockPolicyCodec {
    fn platform(&self) -> Platform {
        Platform::CiscoIos
    }

    fn needs_canonicalize(&self) -> bool {
        false
    }

    fn lower(
        &self,
        canonical_tree: &Tree,
        _vendor_ext: &mut Option<Box<hier_config_ir::VendorExtension>>,
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        for top_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let text = &canonical_tree.arena[top_id].text;
            if let Some(iface_name) = text.strip_prefix("interface ") {
                let mut iface = NeutralInterface::new(iface_name.trim());
                for child_id in canonical_tree.arena[top_id].children.iter() {
                    let child_text = &canonical_tree.arena[child_id].text;
                    if let Some(rest) = child_text.strip_prefix("ip access-group ")
                        && let Some(acl_name) = rest.strip_suffix(" in")
                    {
                        iface.security_mut().ingress_ipv4_acl = Some(acl_name.trim().to_string());
                        consumed.mark(child_id);
                    }
                }
                consumed.mark(top_id);
                model.interfaces.insert(iface.name.clone(), iface);
            } else if let Some(acl_name) = text.strip_prefix("ip access-list extended ") {
                let acl_name = acl_name.trim().to_string();
                let mut acl = IpAccessList {
                    name: acl_name.clone(),
                    lines: Vec::new(),
                };
                for child_id in canonical_tree.arena[top_id].children.iter() {
                    let child_text = &canonical_tree.arena[child_id].text;
                    if child_text.contains("permit") {
                        acl.lines.push(AclLine {
                            name: None,
                            sequence: Some(10),
                            action: AclAction::Permit,
                            protocol: IpProtocol::Any,
                            src_prefix: None,
                            dst_prefix: None,
                            src_ports: Vec::new(),
                            dst_ports: Vec::new(),
                            tcp_flags: None,
                            icmp_type: None,
                            icmp_code: None,
                            log: false,
                            src_object_group: None,
                            dst_object_group: None,
                            service_object_group: None,
                            ..AclLine::new(AclAction::Permit)
                        });
                        consumed.mark(child_id);
                    }
                }
                consumed.mark(top_id);
                let sid = StructureId::new(StructureKind::Ipv4Acl, &acl_name);
                consumed.record_definition(sid, top_id);
                model.security_mut().ipv4_acls.insert(acl_name, acl);
            }
        }
        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        _vendor_ext: Option<&hier_config_ir::VendorExtension>,
    ) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::CiscoIos);
        if let Some(acls) = model.ipv4_acls() {
            for acl in acls.values() {
                let acl_id = tree.add_child(
                    tree.root,
                    &format!("ip access-list extended {}", acl.name),
                    true,
                    true,
                )?;
                for line in &acl.lines {
                    if line.action == AclAction::Permit {
                        tree.add_child(acl_id, "10 permit ip any any", true, true)?;
                    }
                }
            }
        }
        for iface in model.interfaces.values() {
            let iface_id =
                tree.add_child(tree.root, &format!("interface {}", iface.name), true, true)?;
            if let Some(acl) = iface.ingress_ipv4_acl() {
                tree.add_child(iface_id, &format!("ip access-group {acl} in"), true, true)?;
            }
        }
        Ok(tree)
    }
}

#[test]
fn active_only_vs_full_lowering_preserves_lossless_strict_roundtrip() {
    use hier_config_ir::{LoweringMode, LoweringOptions, lower_tree_with_codec_opts};

    let text = "\
ip access-list extended USED_ACL
 10 permit ip any any
ip access-list extended ORPHAN_ACL
 10 permit ip any any
interface GigabitEthernet0/1
 ip access-group USED_ACL in
snmp-server location Lab
";
    let tree = Tree::from_str(Platform::CiscoIos, text).expect("parse tree");

    let full =
        lower_tree_with_codec_opts(&tree, &MockPolicyCodec, LoweringOptions::full()).expect("full");
    let active_only =
        lower_tree_with_codec_opts(&tree, &MockPolicyCodec, LoweringOptions::active_only())
            .expect("active_only");

    assert_eq!(LoweringOptions::default().mode, LoweringMode::Full);
    assert!(
        full.neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("USED_ACL"))
    );
    assert!(
        full.neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("ORPHAN_ACL"))
    );
    assert!(full.neutral.dormant_structures.is_none());
    assert!(full.residual.dormant_roots.is_empty());

    assert!(
        active_only
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("USED_ACL"))
    );
    assert!(
        !active_only
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("ORPHAN_ACL"))
    );
    assert_eq!(
        active_only.neutral.dormant_structures.as_deref(),
        Some(&BTreeSet::from([StructureId::new(
            StructureKind::Ipv4Acl,
            "ORPHAN_ACL"
        )]))
    );
    assert_eq!(active_only.residual.dormant_roots.len(), 1);

    let orphan_res_id = active_only
        .residual
        .tree
        .get_child_by_text(
            active_only.residual.tree.root,
            "ip access-list extended ORPHAN_ACL",
        )
        .expect("orphan ACL moved to residual");
    assert!(active_only.residual.is_dormant_lineage(orphan_res_id));
    let snmp_res_id = active_only
        .residual
        .tree
        .get_child_by_text(active_only.residual.tree.root, "snmp-server location Lab")
        .expect("unmodeled snmp in residual");
    assert!(!active_only.residual.is_dormant_lineage(snmp_res_id));

    // Same-vendor Strict render produces identical CLI output for Full and ActiveOnly.
    let rendered_full =
        render_tree_with_codec(&full, &MockPolicyCodec, RenderMode::Strict).expect("render full");
    let rendered_active =
        render_tree_with_codec(&active_only, &MockPolicyCodec, RenderMode::Strict)
            .expect("render active");
    let diff = rendered_full
        .tree
        .config_to_get_to(&rendered_active.tree)
        .expect("remediation diff");
    assert!(
        diff.is_empty(),
        "expected zero remediation diff between Full and ActiveOnly, got: {:?}",
        diff.lines(diff.root, false)
    );
    let mut full_lines = rendered_full.tree.lines(rendered_full.tree.root, false);
    let mut active_lines = rendered_active.tree.lines(rendered_active.tree.root, false);
    full_lines.sort();
    active_lines.sort();
    assert_eq!(full_lines, active_lines);
}

#[test]
fn active_only_model_only_entrypoints_match_full_residual_model() {
    use hier_config_ir::{
        LoweringOptions, lower_tree_model_only_ref_with_codec_opts,
        lower_tree_model_only_with_codec_opts, lower_tree_with_codec_opts,
    };

    let text = "\
ip access-list extended USED_ACL
 10 permit ip any any
ip access-list extended ORPHAN_ACL
 10 permit ip any any
interface GigabitEthernet0/1
 ip access-group USED_ACL in
";
    let tree = Tree::from_str(Platform::CiscoIos, text).expect("parse tree");
    let active_only =
        lower_tree_with_codec_opts(&tree, &MockPolicyCodec, LoweringOptions::active_only())
            .expect("active_only");
    let model_ref = lower_tree_model_only_ref_with_codec_opts(
        &tree,
        &MockPolicyCodec,
        LoweringOptions::active_only(),
    )
    .expect("model_only_ref");
    let model_owned = lower_tree_model_only_with_codec_opts(
        tree,
        &MockPolicyCodec,
        LoweringOptions::active_only(),
    )
    .expect("model_only_owned");
    assert_eq!(model_ref.neutral, active_only.neutral);
    assert_eq!(model_owned.neutral, active_only.neutral);
}

// =========================================================================
// Milestone C: NeutralConfig::merge, semantic_diff, and JSON Schema v1
// =========================================================================

#[test]
fn neutral_config_merge_identity_associativity_and_arc_sharing() {
    use hier_config_ir::{
        ListMergePolicy, ManagementConfig, MergeOptions, NeutralVlan, NeutralVrf, PrefixList,
        PrefixListEntry,
    };
    use std::sync::Arc;

    // Layer 1: global fabric baseline
    let mut fabric = NeutralConfig::default();
    fabric.system.hostname = Some("fabric-default".to_string());
    fabric.vrfs.insert(
        "CORP".to_string(),
        NeutralVrf {
            name: "CORP".to_string(),
            route_distinguisher: Some("65000:10".to_string()),
            ..NeutralVrf::default()
        },
    );
    fabric.policy_mut().prefix_lists.insert(
        "FABRIC_LOOPBACKS".to_string(),
        PrefixList {
            name: "FABRIC_LOOPBACKS".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: "10.255.0.0/16".parse().expect("v4 prefix"),
                min_prefix_len: Some(32),
                max_prefix_len: Some(32),
            }],
        },
    );
    let mut mgmt = ManagementConfig::default();
    mgmt.identity.domain_name = Some("fabric.example.com".to_string());
    fabric.management = Some(Arc::new(mgmt));
    fabric.custom_mut().insert(
        "avd".to_string(),
        serde_json::json!({"fabric": "dc1", "bgp_as_range": "65000-65099"}),
    );

    // Identity laws: right & left identity
    assert_eq!(fabric.merge(&NeutralConfig::default()), fabric);
    assert_eq!(NeutralConfig::default().merge(&fabric), fabric);

    // Layer 2: pod overlay (adds VLAN 100, overrides custom.avd.pod, leaves policy/management empty)
    let mut pod = NeutralConfig::default();
    pod.switching_mut().vlans.insert(100, NeutralVlan::new(100));
    pod.vrfs.insert(
        "CORP".to_string(),
        NeutralVrf {
            name: "CORP".to_string(),
            description: Some("Pod-1 Corp VRF".to_string()),
            ..NeutralVrf::default()
        },
    );
    let mut eth1_pod = NeutralInterface::new("Ethernet1");
    eth1_pod.mtu = Some(9214);
    eth1_pod.l3_mut().vrf = Some("CORP".to_string());
    eth1_pod
        .l3_mut()
        .ipv4_addresses
        .push("10.1.0.1/31".parse().expect("v4"));
    pod.interfaces.insert("Ethernet1".to_string(), eth1_pod);
    pod.custom_mut()
        .insert("avd".to_string(), serde_json::json!({"pod": "pod1"}));

    // Arc::ptr_eq fast path: unchanged policy & management share the exact same Arc allocation
    let fabric_plus_pod = fabric.merge(&pod);
    assert!(Arc::ptr_eq(&fabric_plus_pod.policy, &fabric.policy));
    assert!(Arc::ptr_eq(
        fabric_plus_pod.management.as_ref().expect("mgmt"),
        fabric.management.as_ref().expect("mgmt"),
    ));
    // Deep JSON merge preserved both fabric and pod keys under custom.avd
    assert_eq!(
        fabric_plus_pod.custom.as_deref().and_then(|c| c.get("avd")),
        Some(&serde_json::json!({"fabric": "dc1", "bgp_as_range": "65000-65099", "pod": "pod1"})),
    );

    // Layer 3: leaf overlay
    let mut leaf = NeutralConfig::default();
    leaf.system.hostname = Some("leaf-01".to_string());
    let mut eth1_leaf = NeutralInterface::new("Ethernet1");
    eth1_leaf.set_description("to-spine-01");
    eth1_leaf
        .l3_mut()
        .ipv4_addresses
        .push("10.1.0.3/31".parse().expect("v4"));
    leaf.interfaces.insert("Ethernet1".to_string(), eth1_leaf);

    // Associativity: (fabric ⊕ pod) ⊕ leaf == fabric ⊕ (pod ⊕ leaf)
    let left_assoc = fabric.merge(&pod).merge(&leaf);
    let right_assoc = fabric.merge(&pod.merge(&leaf));
    assert_eq!(left_assoc, right_assoc);
    assert_eq!(left_assoc.hostname(), Some("leaf-01"));
    assert_eq!(left_assoc.interfaces["Ethernet1"].mtu, Some(9214));
    assert_eq!(
        left_assoc.interfaces["Ethernet1"].description(),
        Some("to-spine-01")
    );
    assert_eq!(left_assoc.interfaces["Ethernet1"].ipv4_addresses().len(), 2);

    // Replace list policy replaces ipv4_addresses instead of appending
    let replaced = fabric.merge(&pod).merge_with_opts(
        &leaf,
        MergeOptions::with_list_policy(ListMergePolicy::Replace),
    );
    assert_eq!(replaced.interfaces["Ethernet1"].ipv4_addresses().len(), 1);
    assert_eq!(
        replaced.interfaces["Ethernet1"].ipv4_addresses()[0].to_string(),
        "10.1.0.3/31"
    );
}

#[test]
fn neutral_config_semantic_diff_domains_and_secret_redaction() {
    use hier_config_ir::{ChangeKind, SecretValue, StructureId, StructureKind};

    let mut base = NeutralConfig::default();
    base.set_hostname("leaf-01");
    let mut eth1 = NeutralInterface::new("Ethernet1");
    eth1.mtu = Some(1500);
    base.interfaces.insert("Ethernet1".to_string(), eth1);
    base.secrets_mut()
        .insert("bgp_md5".to_string(), SecretValue::new("old-secret-123"));

    // Same semantic intent with different bookkeeping structures => empty diff
    let mut same = base.clone();
    same.dormant_structures_mut()
        .insert(StructureId::new(StructureKind::Ipv4Acl, "UNUSED_ACL"));
    assert!(base.semantic_diff(&same).is_empty());

    // Target modifies MTU, adds Loopback0, rotates secret
    let mut target = base.clone();
    target.interfaces.get_mut("Ethernet1").expect("eth1").mtu = Some(9214);
    let mut lo0 = NeutralInterface::new("Loopback0");
    lo0.l3_mut()
        .ipv4_addresses
        .push("10.255.0.1/32".parse().expect("v4"));
    target.interfaces.insert("Loopback0".to_string(), lo0);
    target
        .secrets_mut()
        .insert("bgp_md5".to_string(), SecretValue::new("new-secret-456"));

    // Default semantic_diff redacts secrets (both serialize to "<REDACTED>", so no secret leak!)
    let diff = base.semantic_diff(&target);
    assert!(!diff.is_empty());
    let iface_diffs = diff.by_domain("interfaces");
    assert!(
        iface_diffs
            .iter()
            .any(|e| e.path == "interfaces.Ethernet1.mtu"
                && e.change_kind == ChangeKind::Modified
                && e.before == Some(serde_json::json!(1500))
                && e.after == Some(serde_json::json!(9214)))
    );
    assert!(
        iface_diffs
            .iter()
            .any(|e| e.path == "interfaces.Loopback0" && e.change_kind == ChangeKind::Added)
    );
    assert_eq!(diff.by_domain("secrets").len(), 0);

    // Explicit include_secrets=true surfaces the secret rotation
    let diff_with_secrets = base.semantic_diff_with_options(&target, true);
    let secret_diffs = diff_with_secrets.by_domain("secrets");
    assert_eq!(secret_diffs.len(), 1);
    assert_eq!(secret_diffs[0].path, "secrets.bgp_md5");
    assert_eq!(secret_diffs[0].change_kind, ChangeKind::Modified);
    assert_eq!(
        secret_diffs[0].before,
        Some(serde_json::json!("old-secret-123"))
    );
    assert_eq!(
        secret_diffs[0].after,
        Some(serde_json::json!("new-secret-456"))
    );
}

#[test]
fn json_schema_v1_artifact_matches_rust_definition_byte_for_byte() {
    use hier_config_ir::{NeutralVlan, NeutralVrf, SecretValue};
    use std::path::PathBuf;

    let schema_str = NeutralConfig::json_schema();
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let artifact_path = repo_root.join("schemas/neutral_config.v1.schema.json");
    let artifact_contents = std::fs::read_to_string(&artifact_path)
        .expect("read schemas/neutral_config.v1.schema.json");
    assert_eq!(
        artifact_contents, schema_str,
        "schemas/neutral_config.v1.schema.json drifted from NeutralConfig::json_schema()"
    );

    let schema_json: serde_json::Value =
        serde_json::from_str(schema_str).expect("schema must be valid JSON");
    assert_eq!(
        schema_json
            .get("$schema")
            .and_then(serde_json::Value::as_str),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert_eq!(
        schema_json.get("title").and_then(serde_json::Value::as_str),
        Some("NeutralConfig")
    );

    // Every top-level key serialized by a populated NeutralConfig must be declared in `properties`
    let mut rich = NeutralConfig::default();
    rich.set_hostname("spine-01");
    rich.vrfs.insert(
        "CORP".to_string(),
        NeutralVrf {
            name: "CORP".to_string(),
            ..NeutralVrf::default()
        },
    );
    rich.interfaces
        .insert("Ethernet1".to_string(), NeutralInterface::new("Ethernet1"));
    rich.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    rich.security_mut().ipv4_acls.insert(
        "IN".to_string(),
        IpAccessList {
            name: "IN".to_string(),
            lines: Vec::new(),
        },
    );
    rich.overlays_mut();
    rich.services_mut().nac_global_enabled = true;
    rich.management_mut().identity.domain_name = Some("example.com".to_string());
    rich.custom_mut()
        .insert("avd".to_string(), serde_json::json!({"role": "spine"}));
    rich.secrets_mut()
        .insert("snmp".to_string(), SecretValue::new("secret"));

    let payload = serde_json::to_value(&rich).expect("serialize rich NeutralConfig");
    let props = schema_json
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("schema properties object");
    for key in payload.as_object().expect("payload object").keys() {
        assert!(
            props.contains_key(key),
            "NeutralConfig serialized top-level key '{key}' missing from JSON Schema v1"
        );
    }
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn wave_a_tristate_merge_and_identity_keyed_protocols_and_keyed_semantic_diff() {
    use hier_config_ir::{
        BgpNeighbor, BgpProcess, FhrpProtocol, FirstHopRedundancyGroup, InterfaceServicesConfig,
        MulticastConfig, OspfProcess, VrfMulticastConfig,
    };

    // 1. Tri-state Option<bool> enabled/active preserves disabled base under partial overlay.
    let mut base = NeutralConfig::new();
    let mut base_eth1 = NeutralInterface::new("Ethernet1");
    base_eth1.enabled = Some(false);
    base_eth1.mtu = Some(1500);
    base_eth1
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 10, 1)),
            priority: 100,
            preempt: false,
            virtual_mac: None,
            auth: None,
        });
    base_eth1.services_mut().speed = Some("10000".to_string());
    base.interfaces.insert("Ethernet1".to_string(), base_eth1);

    let mut base_vlan = NeutralVlan::new(100);
    base_vlan.active = Some(false);
    base_vlan.name = Some("OLD".to_string());
    base.switching_mut().vlans.insert(100, base_vlan);

    let mut base_bgp = BgpProcess::new(65001);
    let mut n1 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    n1.remote_as = Some(65002);
    base_bgp.neighbors.insert(n1.peer_ip, n1);
    base.routing.bgp_processes.push(base_bgp);

    let mut base_ospf = OspfProcess::new("1");
    base_ospf.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));
    base.routing.ospf_processes.push(base_ospf);

    let mut base_mc = MulticastConfig::default();
    base_mc.vrfs.insert(
        DEFAULT_VRF.to_string(),
        VrfMulticastConfig {
            enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    base.routing.multicast = Some(Box::new(base_mc));

    // Partial overlay: sets description & adds second BGP neighbor & enables preempt on VRRP 10
    let mut overlay = NeutralConfig::new();
    let mut ov_eth1 = NeutralInterface::new("Ethernet1");
    ov_eth1.set_description("Overlay desc");
    ov_eth1
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Vrrp,
            group_id: 10,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 10, 1)),
            priority: 120,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    ov_eth1.services = Some(Box::new(InterfaceServicesConfig {
        voice_vlan: Some(200),
        ..InterfaceServicesConfig::default()
    }));
    overlay.interfaces.insert("Ethernet1".to_string(), ov_eth1);

    let mut ov_vlan = NeutralVlan::new(100);
    ov_vlan.name = Some("NEW".to_string());
    overlay.switching_mut().vlans.insert(100, ov_vlan);

    let mut ov_bgp = BgpProcess::new(65001);
    let mut n2 = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
    n2.remote_as = Some(65003);
    ov_bgp.neighbors.insert(n2.peer_ip, n2);
    overlay.routing.bgp_processes.push(ov_bgp);

    let mut ov_ospf = OspfProcess::new("1");
    ov_ospf.redistribute_connected = true;
    overlay.routing.ospf_processes.push(ov_ospf);

    let mut ov_mc = MulticastConfig::default();
    ov_mc.vrfs.insert(
        DEFAULT_VRF.to_string(),
        VrfMulticastConfig {
            ssm_enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    overlay.routing.multicast = Some(Box::new(ov_mc));

    let merged = base.merge(&overlay);

    // Base disabled state MUST NOT be silently un-shut by partial overlay!
    let m_eth1 = &merged.interfaces["Ethernet1"];
    assert!(!m_eth1.is_enabled());
    assert_eq!(m_eth1.description(), Some("Overlay desc"));
    assert_eq!(m_eth1.mtu, Some(1500));
    assert_eq!(m_eth1.fhrp_groups().len(), 1);
    assert_eq!(m_eth1.fhrp_groups()[0].priority, 120);
    assert!(m_eth1.fhrp_groups()[0].preempt);
    assert_eq!(
        m_eth1.services().and_then(|s| s.speed.as_deref()),
        Some("10000")
    );
    assert_eq!(m_eth1.services().and_then(|s| s.voice_vlan), Some(200));

    let m_vlan = &merged.vlans().expect("vlans")[&100];
    assert!(!m_vlan.is_active());
    assert_eq!(m_vlan.name.as_deref(), Some("NEW"));

    // Identity-keyed BGP/OSPF/Multicast merge: NO duplicate processes!
    assert_eq!(merged.routing.bgp_processes.len(), 1);
    assert_eq!(merged.routing.bgp_processes[0].neighbors.len(), 2);
    assert_eq!(merged.routing.ospf_processes.len(), 1);
    assert_eq!(
        merged.routing.ospf_processes[0].router_id,
        Some(Ipv4Addr::new(1, 1, 1, 1))
    );
    assert!(merged.routing.ospf_processes[0].redistribute_connected);
    let m_mc = &merged.routing.multicast.as_deref().expect("mcast").vrfs[DEFAULT_VRF];
    assert!(m_mc.enabled);
    assert!(m_mc.ssm_enabled);

    // Keyed semantic_diff reports exact element-level delta for BGP neighbor & FHRP group.
    let diff = base.semantic_diff(&merged);
    assert!(
        diff.entries
            .iter()
            .any(|e| e.path == "routing.bgp_processes[default:65001].neighbors.10.0.0.2"),
        "expected keyed BGP neighbor diff, got: {:?}",
        diff.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
    );
    assert!(
        diff.entries
            .iter()
            .any(|e| e.path == "interfaces.Ethernet1.protocols.fhrp_groups[vrrp:10].priority"),
        "expected keyed FHRP priority diff, got: {:?}",
        diff.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
    );
}

#[test]
fn wave_b_cohesion_fhrp_auth_redaction_and_ipv4_ipv6_symmetry() {
    use hier_config_ir::{
        AclEntry, BgpIpv6Neighbor, BgpNeighbor, FhrpProtocol, FirstHopRedundancyGroup,
        InterfaceConfig, Ipv4Prefix, Ipv6AclLine, Ipv6Prefix, PimMode, SecretValue,
        VendorExtension,
    };

    // 1. FHRP ActiveGateway + SecretValue auth redaction
    let mut cfg = NeutralConfig::new();
    let mut vlan10 = InterfaceConfig::new("Vlan10");
    vlan10
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::ActiveGateway,
            group_id: 0,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
            priority: 100,
            preempt: false,
            virtual_mac: Some("00:00:5e:00:53:01".to_string()),
            auth: Some(SecretValue::new("super-secret-hsrp-key")),
        });
    vlan10.services_mut().loop_protect = true;
    cfg.interfaces.insert("Vlan10".to_string(), vlan10);

    let mc_if = cfg.multicast_mut().interface_mut("Vlan10");
    mc_if.pim_mode = Some(PimMode::Sparse);
    mc_if.pim_local_interface = Some("Loopback0".to_string());
    mc_if.igmp_enabled = true;

    let json = serde_json::to_string(&cfg).expect("serialize");
    assert!(
        !json.contains("super-secret-hsrp-key"),
        "FHRP auth secret must be redacted in JSON output"
    );
    assert!(json.contains("\"active_gateway\""));

    // 2. Ring 2 VendorExtension interface extra_flags / extra_kv
    let mut ve = VendorExtension::for_platform(Platform::CiscoNxos);
    ve.data_mut()
        .interface_extra_kv
        .entry("Ethernet1/1".to_string())
        .or_default()
        .insert("fex associate".to_string(), "101".to_string());
    assert!(!ve.data().is_empty());

    // 3. Generic AclEntry<P> IPv4/IPv6 symmetry
    let mut v4: AclEntry<Ipv4Prefix> = AclLine::new(AclAction::Permit);
    v4.sequence = Some(10);
    v4.protocol = IpProtocol::Tcp;
    v4.src_prefix = Some("10.0.0.0/8".parse().expect("v4"));

    let mut v6: AclEntry<Ipv6Prefix> = Ipv6AclLine::new(AclAction::Permit);
    v6.sequence = Some(10);
    v6.protocol = IpProtocol::Tcp;
    v6.src_prefix = Some("2001:db8::/32".parse().expect("v6"));
    assert_eq!(v4.sequence, v6.sequence);
    assert_eq!(v4.action, v6.action);

    // 4. Multi-AF BgpNeighbor -> BgpIpv6Neighbor symmetry
    let mut v6_peer = BgpNeighbor::new("2001:db8::1".parse().expect("ip"));
    v6_peer.remote_as = Some(65002);
    v6_peer.route_reflector_client = true;
    v6_peer.send_community = true;
    v6_peer.weight = Some(200);
    let converted = BgpIpv6Neighbor::from_bgp_neighbor(&v6_peer).expect("ipv6 peer");
    assert_eq!(
        converted.peer_ip,
        "2001:db8::1".parse::<Ipv6Addr>().expect("v6")
    );
    assert!(converted.route_reflector_client);
    assert!(converted.send_community);
    assert_eq!(converted.weight, Some(200));
}

#[test]
#[allow(clippy::items_after_statements)]
fn wave_c_fluent_builders_and_deep_json_schema_refs() {
    use hier_config_ir::{BgpNeighbor, BgpProcess, DeviceRole, InterfaceConfig};

    let cfg = NeutralConfig::new()
        .with_hostname("leaf-01")
        .with_device_role(DeviceRole::L2Switch)
        .with_ip_forwarding(true)
        .with_vrf(
            NeutralVrf::new("CORP")
                .with_description("Corporate VRF")
                .with_route_distinguisher("65001:10")
                .with_import_route_target("65001:10")
                .with_export_route_target("65001:10")
                .with_max_ecmp_paths(8),
        )
        .with_interface(
            InterfaceConfig::new("Ethernet1")
                .with_description("to-spine-01")
                .with_enabled(true)
                .with_mtu(9214)
                .with_vrf("CORP")
                .with_ipv4_address("10.1.0.1/31".parse().expect("v4"))
                .with_ingress_ipv4_acl("EDGE_IN"),
        )
        .with_bgp_process(
            BgpProcess::new(65001)
                .with_vrf("CORP")
                .with_router_id(Ipv4Addr::new(10, 0, 0, 1))
                .with_neighbor(BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, 0))))
                .with_maximum_paths(4),
        )
        .with_vlan(NeutralVlan::new(100));

    assert_eq!(cfg.hostname(), Some("leaf-01"));
    assert_eq!(
        cfg.vrfs["CORP"].route_distinguisher.as_deref(),
        Some("65001:10")
    );
    assert_eq!(cfg.interfaces["Ethernet1"].mtu, Some(9214));
    assert_eq!(cfg.interfaces["Ethernet1"].vrf(), Some("CORP"));
    assert_eq!(cfg.routing.bgp_processes.len(), 1);
    assert_eq!(cfg.routing.bgp_processes[0].maximum_paths, Some(4));
    assert!(cfg.vlans().is_some_and(|v| v.contains_key(&100)));

    // Verify all $refs in NEUTRAL_CONFIG_SCHEMA_V1 resolve to defined $defs entries.
    let schema: serde_json::Value =
        serde_json::from_str(NeutralConfig::json_schema()).expect("valid JSON schema");
    let defs = schema["$defs"].as_object().expect("$defs object");
    assert!(defs.len() >= 50, "expected >= 50 $defs, got {}", defs.len());

    fn check_refs(val: &serde_json::Value, defs: &serde_json::Map<String, serde_json::Value>) {
        match val {
            serde_json::Value::Object(map) => {
                if let Some(r) = map.get("$ref").and_then(serde_json::Value::as_str) {
                    let target = r.strip_prefix("#/$defs/").expect("local $defs ref");
                    assert!(defs.contains_key(target), "dangling $ref: {r}");
                }
                for child in map.values() {
                    check_refs(child, defs);
                }
            }
            serde_json::Value::Array(arr) => {
                for child in arr {
                    check_refs(child, defs);
                }
            }
            _ => {}
        }
    }
    check_refs(&schema, defs);
}

#[test]
fn milestone_a_deny_unknown_fields_rejects_typos_and_preserves_custom() {
    let bad_json = r#"{"interfaces": {"Ethernet1": {"name": "Ethernet1", "mtuu": 9000}}}"#;
    let err = serde_json::from_str::<NeutralConfig>(bad_json)
        .expect_err("unknown field 'mtuu' must be rejected");
    let msg = err.to_string();
    assert!(
        msg.contains("mtuu"),
        "error message should name unknown field 'mtuu', got: {msg}"
    );

    // Top-level unknown field also rejected.
    let bad_top = r#"{"unknown_domain": {}}"#;
    assert!(serde_json::from_str::<NeutralConfig>(bad_top).is_err());

    // Arbitrary user keys inside `custom` remain open.
    let ok_custom = r#"{"custom": {"site_code": "iad1", "nested": {"tier": 1}}}"#;
    let parsed: NeutralConfig =
        serde_json::from_str(ok_custom).expect("custom map must allow arbitrary keys");
    assert_eq!(
        parsed.custom.as_ref().expect("custom")["site_code"],
        serde_json::json!("iad1")
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn milestone_a_semantic_validate_detects_invariants() {
    use hier_config_ir::{
        AclAction, AclLine, BgpNeighbor, BgpProcess, DiagnosticSeverity, InterfaceConfig,
        IpAccessList, NeutralVlan, OspfArea, OspfProcess, QosClassMap, QosClassMatchClause,
        QosMatchCriterion, SwitchportMode,
    };

    // Valid baseline produces zero diagnostics.
    let valid = NeutralConfig::new()
        .with_hostname("leaf-valid")
        .with_vlan(NeutralVlan::new(100))
        .with_interface(
            InterfaceConfig::new("Ethernet1").with_ipv4_address("10.0.0.1/31".parse().expect("v4")),
        );
    assert!(
        valid.validate().is_empty(),
        "valid config should have no diagnostics: {:?}",
        valid.validate()
    );

    // Construct a config violating every Milestone A invariant.
    let mut cfg = NeutralConfig::new();

    // 1. Out-of-range VLANs (0 and 4095)
    cfg.switching_mut().vlans.insert(0, NeutralVlan::new(0));
    cfg.switching_mut()
        .vlans
        .insert(4095, NeutralVlan::new(4095));

    // 2. Out-of-range DSCP (64) in ACL & QoS class-map
    let mut acl = IpAccessList {
        name: "BAD_ACL".to_string(),
        lines: Vec::new(),
    };
    let mut line = AclLine::new(AclAction::Permit);
    line.dscps.push(64);
    acl.lines.push(line);
    cfg.security_mut()
        .ipv4_acls
        .insert("BAD_ACL".to_string(), acl);

    let mut qmap = QosClassMap::new("BAD_QOS", hier_config_ir::QosClassMatchMode::MatchAll);
    qmap.clauses
        .push(QosClassMatchClause::positive(QosMatchCriterion::Dscp(
            vec![64],
        )));
    cfg.services_mut()
        .qos_class_maps
        .insert("BAD_QOS".to_string(), qmap);

    // 3. SwitchportMode::Access + l3.ipv4_addresses on same interface + self bundle_id
    let mut eth1 = InterfaceConfig::new("Ethernet1");
    eth1.l2_mut().mode = Some(SwitchportMode::Access);
    eth1.l2_mut().access_vlan = Some(0);
    eth1.l3_mut()
        .ipv4_addresses
        .push("10.1.0.1/24".parse().expect("v4"));
    eth1.bundle_id = Some(Box::new("Ethernet1".to_string()));
    cfg.interfaces.insert("Ethernet1".to_string(), eth1);

    // 4. Overlapping subnet in default VRF + missing bundle_id
    let mut eth2 = InterfaceConfig::new("Ethernet2");
    eth2.l3_mut()
        .ipv4_addresses
        .push("10.1.0.2/24".parse().expect("v4"));
    eth2.bundle_id = Some(Box::new("Port-Channel99".to_string()));
    cfg.interfaces.insert("Ethernet2".to_string(), eth2);

    // 5. Circular unnumbered_donor (Ethernet3 <-> Ethernet4)
    let mut eth3 = InterfaceConfig::new("Ethernet3");
    eth3.l3_mut().unnumbered_donor = Some("Ethernet4".to_string());
    cfg.interfaces.insert("Ethernet3".to_string(), eth3);
    let mut eth4 = InterfaceConfig::new("Ethernet4");
    eth4.l3_mut().unnumbered_donor = Some("Ethernet3".to_string());
    cfg.interfaces.insert("Ethernet4".to_string(), eth4);

    // 6. BgpNeighbor with remote_as == 0 / None and no peer_group supplying remote_as
    let mut bgp = BgpProcess::new(65001);
    let mut nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1)));
    nbr.remote_as = Some(0);
    bgp.neighbors.insert(nbr.peer_ip, nbr);
    cfg.routing.bgp_processes.push(bgp);

    // 7. OspfArea conflicting stub + nssa
    let mut ospf = OspfProcess::new("1");
    let area = OspfArea {
        id: 10,
        stub: true,
        nssa: true,
    };
    ospf.areas.insert(10, area);
    cfg.routing.ospf_processes.push(ospf);

    // 8. Undefined structure reference
    let mut eth5 = InterfaceConfig::new("Ethernet5");
    eth5.security_mut().ingress_ipv4_acl = Some("MISSING_ACL".to_string());
    cfg.interfaces.insert("Ethernet5".to_string(), eth5);

    let diags = cfg.validate();
    let codes: Vec<&str> = diags.iter().map(|d| d.code).collect();
    for expected in [
        "invalid_vlan_id",
        "invalid_dscp",
        "l2_l3_conflict",
        "self_bundle_id",
        "missing_bundle_id",
        "overlapping_subnet",
        "circular_unnumbered_donor",
        "bgp_neighbor_missing_remote_as",
        "ospf_area_stub_nssa_conflict",
        "undefined_reference",
    ] {
        assert!(
            codes.contains(&expected),
            "expected diagnostic code '{expected}', got: {codes:?}"
        );
    }
    assert!(
        diags
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error)
    );
    assert!(
        diags
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Warning)
    );
    // Deterministic ordering across repeated calls.
    assert_eq!(diags, cfg.validate());
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn milestone_b_deep_sub_entity_merge_and_tombstones_and_bool_overrides() {
    use hier_config_ir::{
        BgpInterfaceNeighbor, BgpIpv6Neighbor, BgpIpv6UnicastConfig, BgpNeighbor, BgpPeerGroup,
        BgpProcess, FhrpProtocol, FirstHopRedundancyGroup, InterfaceConfig, MergeOptions,
        NeutralVlan, NeutralVrf, OspfArea, OspfProcess,
    };

    // Pod layer defines BGP neighbor, peer-group, interface-neighbor, IPv6 unicast neighbor, OSPF area, FHRP preempt.
    let mut pod = NeutralConfig::new()
        .with_vrf(NeutralVrf::new("CORP"))
        .with_vlan(NeutralVlan::new(100))
        .with_vlan(NeutralVlan::new(200));

    let mut eth1_pod = InterfaceConfig::new("Ethernet1");
    eth1_pod.l3_mut().local_proxy_arp = true;
    eth1_pod.services_mut().loop_protect = true;
    eth1_pod
        .protocols_mut()
        .fhrp_groups
        .push(FirstHopRedundancyGroup {
            protocol: FhrpProtocol::Hsrp,
            group_id: 1,
            virtual_ip: IpAddr::V4(Ipv4Addr::new(10, 1, 0, 254)),
            priority: 110,
            preempt: true,
            virtual_mac: None,
            auth: None,
        });
    pod.interfaces.insert("Ethernet1".to_string(), eth1_pod);
    pod.interfaces
        .insert("Ethernet9".to_string(), InterfaceConfig::new("Ethernet9"));

    let mut bgp_pod = BgpProcess::new(65001);
    bgp_pod.multipath_relax = true;
    let mut pg_pod = BgpPeerGroup::new("SPINE");
    pg_pod.remote_as = Some(65000);
    pg_pod.send_community = true;
    bgp_pod.peer_groups.insert("SPINE".to_string(), pg_pod);

    let peer_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let mut nbr_pod = BgpNeighbor::new(peer_ip);
    nbr_pod.remote_as = Some(65000);
    nbr_pod.peer_group = Some("SPINE".to_string());
    nbr_pod.ebgp_multihop = Some(2);
    bgp_pod.neighbors.insert(peer_ip, nbr_pod);

    let peer_ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut second_nbr = BgpNeighbor::new(peer_ip2);
    second_nbr.remote_as = Some(65000);
    bgp_pod.neighbors.insert(peer_ip2, second_nbr);

    bgp_pod.interface_neighbors.insert(
        "Ethernet1".to_string(),
        BgpInterfaceNeighbor {
            interface: "Ethernet1".to_string(),
            peer_group: Some("SPINE".to_string()),
            remote_as: Some(65000),
            remote_as_external: false,
            extended_nexthop: false,
            enabled: None,
        },
    );

    let v6_peer: Ipv6Addr = "2001:db8::1".parse().expect("v6");
    let mut v6_af_pod = BgpIpv6UnicastConfig::default();
    let mut v6_nbr_pod = BgpIpv6Neighbor::new(v6_peer);
    v6_nbr_pod.send_community = true;
    v6_af_pod.activated_neighbors.push(v6_nbr_pod);
    bgp_pod.ipv6_unicast = Some(v6_af_pod);
    pod.routing.bgp_processes.push(bgp_pod);

    let mut ospf_pod = OspfProcess::new("1");
    ospf_pod.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: true,
            nssa: false,
        },
    );
    pod.routing.ospf_processes.push(ospf_pod);

    // Leaf overlay adds description & policy to neighbor 10.0.0.1 with unset remote_as: Some(0).
    let mut leaf = NeutralConfig::new();
    let mut bgp_leaf = BgpProcess::new(65001);
    let mut pg_leaf = BgpPeerGroup::new("SPINE");
    pg_leaf.description = Some("spine-group".to_string());
    bgp_leaf.peer_groups.insert("SPINE".to_string(), pg_leaf);

    let mut nbr_leaf = BgpNeighbor::new(peer_ip);
    nbr_leaf.remote_as = Some(0);
    nbr_leaf.description = Some("spine-01".to_string());
    nbr_leaf.import_policy = Some("LEAF_IN".to_string());
    bgp_leaf.neighbors.insert(peer_ip, nbr_leaf);

    bgp_leaf.interface_neighbors.insert(
        "Ethernet1".to_string(),
        BgpInterfaceNeighbor {
            interface: "Ethernet1".to_string(),
            peer_group: None,
            remote_as: None,
            remote_as_external: false,
            extended_nexthop: true,
            enabled: None,
        },
    );

    let mut v6_af_leaf = BgpIpv6UnicastConfig::default();
    let mut v6_nbr_leaf = BgpIpv6Neighbor::new(v6_peer);
    v6_nbr_leaf.import_policy = Some("V6_IN".to_string());
    v6_af_leaf.activated_neighbors.push(v6_nbr_leaf);
    bgp_leaf.ipv6_unicast = Some(v6_af_leaf);
    leaf.routing.bgp_processes.push(bgp_leaf);

    let mut ospf_leaf = OspfProcess::new("1");
    ospf_leaf.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: false,
            nssa: false,
        },
    );
    leaf.routing.ospf_processes.push(ospf_leaf);

    // 1. Deep sub-entity merge preserves pod fields while applying leaf additions.
    let merged = pod.merge(&leaf);
    let m_bgp = &merged.routing.bgp_processes[0];
    let m_nbr = &m_bgp.neighbors[&peer_ip];
    assert_eq!(m_nbr.remote_as, Some(65000));
    assert_eq!(m_nbr.peer_group.as_deref(), Some("SPINE"));
    assert_eq!(m_nbr.ebgp_multihop, Some(2));
    assert_eq!(m_nbr.description.as_deref(), Some("spine-01"));
    assert_eq!(m_nbr.import_policy.as_deref(), Some("LEAF_IN"));

    let m_pg = &m_bgp.peer_groups["SPINE"];
    assert_eq!(m_pg.remote_as, Some(65000));
    assert!(m_pg.send_community);
    assert_eq!(m_pg.description.as_deref(), Some("spine-group"));

    let m_if_nbr = &m_bgp.interface_neighbors["Ethernet1"];
    assert_eq!(m_if_nbr.peer_group.as_deref(), Some("SPINE"));
    assert_eq!(m_if_nbr.remote_as, Some(65000));
    assert!(m_if_nbr.extended_nexthop);

    let m_v6 = m_bgp
        .ipv6_unicast
        .as_ref()
        .expect("ipv6_unicast")
        .neighbor(v6_peer)
        .expect("v6 peer");
    assert!(m_v6.send_community);
    assert_eq!(m_v6.import_policy.as_deref(), Some("V6_IN"));

    assert!(merged.routing.ospf_processes[0].areas[&10].stub);

    // 2. Identity & associativity laws.
    assert_eq!(pod.merge(&NeutralConfig::default()), pod);
    assert_eq!(NeutralConfig::default().merge(&pod), pod);
    let mut rack = NeutralConfig::new();
    let mut bgp_rack = BgpProcess::new(65001);
    let mut nbr_rack = BgpNeighbor::new(peer_ip);
    nbr_rack.export_policy = Some("RACK_OUT".to_string());
    bgp_rack.neighbors.insert(peer_ip, nbr_rack);
    rack.routing.bgp_processes.push(bgp_rack);
    assert_eq!(pod.merge(&leaf).merge(&rack), pod.merge(&leaf.merge(&rack)));

    // 3. Subtractive tombstones & explicit true -> false boolean overrides.
    let opts = MergeOptions::default()
        .without_interface("Ethernet9")
        .without_vrf("CORP")
        .without_vlan(200)
        .without_bgp_neighbor("default", peer_ip2)
        .with_bool_override("routing.bgp.default.65001.multipath_relax", false)
        .with_bool_override("interfaces.Ethernet1.l3.local_proxy_arp", false)
        .with_bool_override("interfaces.Ethernet1.services.loop_protect", false)
        .with_bool_override("interfaces.Ethernet1.fhrp.hsrp.1.preempt", false);

    let pruned = pod.merge_with_opts(&leaf, opts);
    assert!(!pruned.interfaces.contains_key("Ethernet9"));
    assert!(!pruned.vrfs.contains_key("CORP"));
    assert!(
        pruned
            .vlans()
            .is_some_and(|v| !v.contains_key(&200) && v.contains_key(&100))
    );
    assert!(
        !pruned.routing.bgp_processes[0]
            .neighbors
            .contains_key(&peer_ip2)
    );
    assert!(!pruned.routing.bgp_processes[0].multipath_relax);
    assert!(
        !pruned.interfaces["Ethernet1"]
            .l3
            .as_deref()
            .expect("l3")
            .local_proxy_arp
    );
    assert!(
        !pruned.interfaces["Ethernet1"]
            .services
            .as_deref()
            .expect("svc")
            .loop_protect
    );
    assert!(!pruned.interfaces["Ethernet1"].fhrp_groups()[0].preempt);
}

#[test]
fn map_key_auto_hydration_populates_inner_name_and_id() {
    let raw = r#"{
        "interfaces": {
            "Ethernet1": {"mtu": 9000}
        },
        "vrfs": {
            "PROD": {"route_distinguisher": "65001:10"}
        },
        "switching": {
            "vlans": {
                "100": {"name": "USERS"}
            }
        },
        "security": {
            "ipv4_acls": {
                "EDGE_IN": {"lines": []}
            },
            "ipv6_acls": {
                "EDGE_V6": {"lines": []}
            },
            "network_object_groups": {
                "CORP_NETS": {"prefixes": ["10.0.0.0/8"]}
            },
            "service_object_groups": {
                "WEB_PORTS": {"entries": []}
            },
            "nat_pools": {
                "SNAT1": {"start_ip": "198.51.100.1", "end_ip": "198.51.100.10", "prefix_len": 24}
            },
            "security_zones": {
                "trust": {"interfaces": ["Ethernet1"]}
            },
            "application_groups": {
                "APPS": {"members": ["http"]}
            },
            "webfilter_profiles": {
                "CORP_WEB": {"entries": []}
            }
        },
        "policy": {
            "prefix_lists": {
                "PL1": {"entries": []}
            },
            "community_lists": {
                "CL1": {"entries": []}
            },
            "as_path_lists": {
                "AS1": {"entries": []}
            },
            "route_policies": {
                "RM1": {"statements": []}
            },
            "route_conditions": {
                "COND1": {"prefix": "10.0.0.0/8"}
            }
        },
        "overlays": {
            "vxlan_vnis": {
                "10100": {"is_l3": false}
            },
            "pbr_policies": {
                "PBR1": {"entries": []}
            }
        },
        "services": {
            "lb_pools": {
                "POOL1": {"members": []}
            },
            "virtual_servers": {
                "VS1": {"vip": "203.0.113.10", "vip_port": 443, "protocol": 6, "pool_name": "POOL1"}
            },
            "qos_class_maps": {
                "VOICE": {"clauses": []}
            },
            "nac_user_roles": {
                "STAFF": {"vlan_id": 100}
            }
        },
        "routing": {
            "bfd_profiles": {
                "FAST": {}
            },
            "track_objects": {
                "10": {"kind": {"type": "interface_line_protocol", "interface": "Ethernet1"}}
            }
        }
    }"#;

    let cfg: NeutralConfig = serde_json::from_str(raw).expect("hydrate map keys");
    assert_eq!(cfg.interfaces["Ethernet1"].name, "Ethernet1");
    assert_eq!(cfg.interfaces["Ethernet1"].mtu, Some(9000));
    assert_eq!(cfg.vrfs["PROD"].name, "PROD");
    let sw = cfg.switching.as_deref().expect("switching");
    assert_eq!(sw.vlans[&100].id, 100);
    assert_eq!(sw.vlans[&100].name.as_deref(), Some("USERS"));
    let sec = cfg.security.as_deref().expect("security");
    assert_eq!(sec.ipv4_acls["EDGE_IN"].name, "EDGE_IN");
    assert_eq!(sec.ipv6_acls["EDGE_V6"].name, "EDGE_V6");
    assert_eq!(sec.network_object_groups["CORP_NETS"].name, "CORP_NETS");
    assert_eq!(sec.service_object_groups["WEB_PORTS"].name, "WEB_PORTS");
    assert_eq!(sec.nat_pools["SNAT1"].name, "SNAT1");
    assert_eq!(sec.security_zones["trust"].name, "trust");
    assert_eq!(sec.application_groups["APPS"].name, "APPS");
    assert_eq!(sec.webfilter_profiles["CORP_WEB"].name, "CORP_WEB");
    assert_eq!(cfg.policy.prefix_lists["PL1"].name, "PL1");
    assert_eq!(cfg.policy.community_lists["CL1"].name, "CL1");
    assert_eq!(cfg.policy.as_path_lists["AS1"].name, "AS1");
    assert_eq!(cfg.policy.route_policies["RM1"].name, "RM1");
    assert_eq!(cfg.policy.route_conditions["COND1"].name, "COND1");
    let ov = cfg.overlays.as_deref().expect("overlays");
    assert_eq!(ov.vxlan_vnis[&10100].vni, 10100);
    assert_eq!(ov.pbr_policies["PBR1"].name, "PBR1");
    let svc = cfg.services.as_deref().expect("services");
    assert_eq!(svc.lb_pools["POOL1"].name, "POOL1");
    assert_eq!(svc.virtual_servers["VS1"].name, "VS1");
    assert_eq!(svc.qos_class_maps["VOICE"].name, "VOICE");
    assert_eq!(svc.nac_user_roles["STAFF"].name, "STAFF");
    assert_eq!(cfg.routing.bfd_profiles["FAST"].name, "FAST");
    assert_eq!(cfg.routing.track_objects[&10].id, 10);
}

#[test]
fn map_key_auto_hydration_rejects_mismatched_inner_keys() {
    let bad_iface = r#"{"interfaces": {"Ethernet1": {"name": "Ethernet2"}}}"#;
    let err = serde_json::from_str::<NeutralConfig>(bad_iface)
        .expect_err("mismatched interface name must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("Ethernet1") && msg.contains("Ethernet2"),
        "expected mismatch details, got: {msg}"
    );

    let bad_vlan = r#"{"switching": {"vlans": {"100": {"id": 200}}}}"#;
    let err =
        serde_json::from_str::<NeutralConfig>(bad_vlan).expect_err("mismatched vlan id must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("100") && msg.contains("200"),
        "expected mismatch details, got: {msg}"
    );

    let bad_acl = r#"{"security": {"ipv4_acls": {"EDGE_IN": {"name": "OTHER"}}}}"#;
    let err =
        serde_json::from_str::<NeutralConfig>(bad_acl).expect_err("mismatched acl name must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("EDGE_IN") && msg.contains("OTHER"),
        "expected mismatch details, got: {msg}"
    );
}

#[test]
fn milestone_b_tristate_bgp_enabled_and_canonical_policy_aliases() {
    use hier_config_ir::{BgpIpv6Neighbor, BgpNeighbor, BgpProcess};
    let peer_ip: IpAddr = "10.0.0.1".parse().expect("ip");
    let mut base = NeutralConfig::new();
    let mut bgp_base = BgpProcess::new(65001);
    let mut nbr_base = BgpNeighbor::new(peer_ip);
    nbr_base.remote_as = Some(65000);
    nbr_base.enabled = Some(false);
    bgp_base.neighbors.insert(peer_ip, nbr_base);
    base.routing.bgp_processes.push(bgp_base);

    // Overlay omitting `enabled` (None) preserves `Some(false)` from base.
    let mut overlay_omit = NeutralConfig::new();
    let mut bgp_omit = BgpProcess::new(65001);
    let mut nbr_omit = BgpNeighbor::new(peer_ip);
    nbr_omit.description = Some("kept-shutdown".to_string());
    bgp_omit.neighbors.insert(peer_ip, nbr_omit);
    overlay_omit.routing.bgp_processes.push(bgp_omit);

    let merged_still_down = base.merge(&overlay_omit);
    let n_down = &merged_still_down.routing.bgp_processes[0].neighbors[&peer_ip];
    assert_eq!(n_down.enabled, Some(false));
    assert!(!n_down.is_enabled());
    assert_eq!(n_down.description.as_deref(), Some("kept-shutdown"));

    // Child overlay setting `enabled: Some(true)` re-enables the peer.
    let mut overlay_up = NeutralConfig::new();
    let mut bgp_up = BgpProcess::new(65001);
    let mut nbr_up = BgpNeighbor::new(peer_ip);
    nbr_up.enabled = Some(true);
    bgp_up.neighbors.insert(peer_ip, nbr_up);
    overlay_up.routing.bgp_processes.push(bgp_up);

    let merged_up = base.merge(&overlay_up);
    let n_up = &merged_up.routing.bgp_processes[0].neighbors[&peer_ip];
    assert_eq!(n_up.enabled, Some(true));
    assert!(n_up.is_enabled());

    // Canonical `import_policy`/`export_policy` + legacy `route_policy_in`/`route_policy_out` aliases.
    let v6_from_alias: BgpIpv6Neighbor = serde_json::from_str(
        r#"{"peer_ip": "2001:db8::1", "route_policy_in": "LEGACY_IN", "route_policy_out": "LEGACY_OUT"}"#,
    )
    .expect("v6 alias deserialization");
    assert_eq!(v6_from_alias.import_policy.as_deref(), Some("LEGACY_IN"));
    assert_eq!(v6_from_alias.export_policy.as_deref(), Some("LEGACY_OUT"));
    let v6_json = serde_json::to_string(&v6_from_alias).expect("v6 serialize");
    assert!(v6_json.contains("\"import_policy\":\"LEGACY_IN\""));
    assert!(v6_json.contains("\"export_policy\":\"LEGACY_OUT\""));
    assert!(!v6_json.contains("route_policy_in"));

    let v4_from_alias: BgpNeighbor = serde_json::from_str(
        r#"{"peer_ip": "10.0.0.1", "route_policy_in": "V4_IN", "route_policy_out": "V4_OUT"}"#,
    )
    .expect("v4 alias deserialization");
    assert_eq!(v4_from_alias.import_policy.as_deref(), Some("V4_IN"));
    assert_eq!(v4_from_alias.export_policy.as_deref(), Some("V4_OUT"));
}

#[test]
fn milestone_c_qos_policy_map_structure_graph_and_validation() {
    use hier_config_ir::{
        DiagnosticSeverity, InterfaceConfig, QosClassMap, QosClassMatchMode, QosPolicyClass,
        QosPolicyMap, StructureGraph,
    };

    let mut cfg = NeutralConfig::new();
    let mut iface = InterfaceConfig::new("GigabitEthernet0/0");
    iface.services_mut().service_policy_out = Some("MISSING_PMAP".to_string());
    cfg.interfaces.insert(iface.name.clone(), iface);

    let mut unused_pm = QosPolicyMap::new("UNUSED_PMAP");
    let mut cls = QosPolicyClass::new("VOICE");
    cls.set_dscp = Some(64); // invalid (> 63)
    cls.set_cos = Some(8); // invalid (> 7)
    unused_pm.classes.push(cls);
    cfg.services_mut()
        .qos_policy_maps
        .insert("UNUSED_PMAP".to_string(), unused_pm);
    cfg.services_mut().qos_class_maps.insert(
        "VOICE".to_string(),
        QosClassMap::new("VOICE", QosClassMatchMode::MatchAll),
    );

    let graph = StructureGraph::from_model(&cfg);
    assert!(
        graph
            .undefined_references()
            .iter()
            .any(|r| { r.target == StructureId::new(StructureKind::QosPolicyMap, "MISSING_PMAP") })
    );
    assert!(graph.unused_structures(None).contains(&StructureId::new(
        StructureKind::QosPolicyMap,
        "UNUSED_PMAP"
    )));

    let diags = cfg.validate();
    assert!(
        diags
            .iter()
            .any(|d| { d.code == "undefined_reference" && d.message.contains("MISSING_PMAP") })
    );
    assert!(
        diags
            .iter()
            .any(|d| { d.severity == DiagnosticSeverity::Error && d.code == "invalid_dscp" })
    );
    assert!(
        diags
            .iter()
            .any(|d| { d.severity == DiagnosticSeverity::Error && d.code == "invalid_cos" })
    );
}

#[test]
fn milestone_d_production_validate_refinements() {
    use hier_config_ir::{
        DiagnosticSeverity, InterfaceConfig, LabelBlock, MplsConfig, NeutralVlan,
    };

    let mut cfg = NeutralConfig::new();

    // 1. Shutdown interface IP overlap -> Warning ("overlapping_subnet_shutdown"),
    //    while two active interfaces -> Error ("overlapping_subnet").
    let mut active_a = InterfaceConfig::new("Ethernet1");
    active_a
        .l3_mut()
        .ipv4_addresses
        .push("10.0.1.1/24".parse().expect("v4"));
    let mut active_b = InterfaceConfig::new("Ethernet2");
    active_b
        .l3_mut()
        .ipv4_addresses
        .push("10.0.1.2/24".parse().expect("v4"));
    let mut shut_c = InterfaceConfig::new("Ethernet3");
    shut_c.enabled = Some(false);
    shut_c
        .l3_mut()
        .ipv4_addresses
        .push("10.0.2.1/24".parse().expect("v4"));
    let mut active_d = InterfaceConfig::new("Ethernet4");
    active_d
        .l3_mut()
        .ipv4_addresses
        .push("10.0.2.2/24".parse().expect("v4"));
    cfg.interfaces.insert(active_a.name.clone(), active_a);
    cfg.interfaces.insert(active_b.name.clone(), active_b);
    cfg.interfaces.insert(shut_c.name.clone(), shut_c);
    cfg.interfaces.insert(active_d.name.clone(), active_d);

    // 2. Suspended VLAN assigned on access_vlan -> Warning ("suspended_vlan_assigned").
    let mut suspended = NeutralVlan::new(200);
    suspended.active = Some(false);
    cfg.switching_mut().vlans.insert(200, suspended);
    let mut sw_if = InterfaceConfig::new("Ethernet5");
    sw_if.l2_mut().access_vlan = Some(200);
    cfg.interfaces.insert(sw_if.name.clone(), sw_if);

    // 3. LAG member with L3 IP -> Error ("lag_member_has_l3_address"),
    //    and MTU mismatch against parent Port-Channel1 -> Warning ("lag_member_mtu_mismatch").
    let mut po1 = InterfaceConfig::new("Port-Channel1");
    po1.mtu = Some(9000);
    cfg.interfaces.insert(po1.name.clone(), po1);
    let mut member = InterfaceConfig::new("Ethernet6");
    member.bundle_id = Some(Box::new("Port-Channel1".to_string()));
    member.mtu = Some(1500);
    member
        .l3_mut()
        .ipv4_addresses
        .push("10.99.0.1/30".parse().expect("v4"));
    cfg.interfaces.insert(member.name.clone(), member);

    // 4. MPLS invalid label block & overlapping SRGB/SRLB -> Error.
    cfg.overlays_mut().mpls = Some(Box::new(MplsConfig {
        srgb: Some(LabelBlock {
            start: 16000,
            end: 23999,
        }),
        srlb: Some(LabelBlock {
            start: 20000,
            end: 25000,
        }),
        ..MplsConfig::default()
    }));
    let mut ospf = hier_config_ir::OspfProcess::new("1");
    ospf.srgb = Some(LabelBlock { start: 10, end: 5 });
    cfg.routing.ospf_processes.push(ospf);

    let diags = cfg.validate();
    assert!(diags.iter().any(|d| {
        d.severity == DiagnosticSeverity::Error
            && d.code == "overlapping_subnet"
            && d.message.contains("Ethernet1")
    }));
    assert!(diags.iter().any(|d| {
        d.severity == DiagnosticSeverity::Warning
            && d.code == "overlapping_subnet_shutdown"
            && d.message.contains("Ethernet3")
    }));
    assert!(diags.iter().any(|d| {
        d.severity == DiagnosticSeverity::Warning && d.code == "suspended_vlan_assigned"
    }));
    assert!(diags.iter().any(|d| {
        d.severity == DiagnosticSeverity::Error && d.code == "lag_member_has_l3_address"
    }));
    assert!(diags.iter().any(|d| {
        d.severity == DiagnosticSeverity::Warning && d.code == "lag_member_mtu_mismatch"
    }));
    assert!(
        diags.iter().any(|d| {
            d.severity == DiagnosticSeverity::Error && d.code == "overlapping_srgb_srlb"
        })
    );
    assert!(diags.iter().any(|d| {
        d.severity == DiagnosticSeverity::Error && d.code == "invalid_mpls_label_block"
    }));
}
