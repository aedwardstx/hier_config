//! Comprehensive tests for `hier_config_ir` Phase 1 core schema, secret redaction,
//! residual projection, and codec lowering/rendering semantics.

use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, AclLine, ConsumedNodes, DEFAULT_VRF, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix,
    Ipv6Prefix, LowerError, NeutralConfig, NeutralDeviceConfig, NeutralInterface, NeutralVlan,
    NeutralVrf, PlatformCodec, PortRange, PortRangeError, PrefixError, PrefixList, PrefixListEntry,
    REDACTION_PLACEHOLDER, RenderError, RenderMode, ResidualConfig, RoutePolicy, RoutePolicyAction,
    RoutePolicyStatement, SecretValue, StaticRoute, StaticRouteNextHop, StructureId, StructureKind,
    StructureRef, SwitchportMode, TcpFlags, lower_tree_with_codec, redact_secret_line,
    render_tree_with_codec, serialize_with_secrets,
};
use std::collections::{BTreeMap, BTreeSet};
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
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        for top_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            let text = &canonical_tree.arena[top_id].text;
            if let Some(host) = text.strip_prefix("hostname ") {
                model.hostname = Some(host.trim().to_string());
                consumed.mark(top_id);
            } else if let Some(iface_name) = text.strip_prefix("interface ") {
                let mut iface = NeutralInterface::new(iface_name.trim());
                let mut any_modeled = false;
                for child_id in canonical_tree.arena[top_id].children.iter() {
                    let child_text = &canonical_tree.arena[child_id].text;
                    if let Some(desc) = child_text.strip_prefix("description ") {
                        iface.description = Some(desc.trim().to_string());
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

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::CiscoIos);
        if let Some(hostname) = &model.hostname {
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
        _consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        Ok(NeutralConfig::new())
    }

    fn emit(&self, model: &NeutralConfig) -> Result<Tree, RenderError> {
        let mut tree = Tree::for_platform(Platform::AristaEos);
        if let Some(hostname) = &model.hostname {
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
    config.hostname = Some("edge-1".to_string());
    config
        .secrets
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

    assert_eq!(lowered.model.hostname.as_deref(), Some("branch-1"));
    assert_eq!(lowered.model.interfaces.len(), 2);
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
    assert_eq!(dropped, lowered.residual.tree);

    let clean = NeutralDeviceConfig::from_model(lowered.model);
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
    let mut model = NeutralConfig {
        hostname: Some("rtr-1".to_string()),
        vrfs: BTreeMap::from([(
            "CUST_A".to_string(),
            NeutralVrf {
                name: "CUST_A".to_string(),
                description: Some("Customer A".to_string()),
                route_distinguisher: Some("65001:100".to_string()),
                import_route_targets: BTreeSet::from(["65001:100".to_string()]),
                export_route_targets: BTreeSet::from(["65001:100".to_string()]),
            },
        )]),
        vlans: BTreeMap::from([(
            100,
            NeutralVlan {
                id: 100,
                name: Some("USERS".to_string()),
                active: true,
            },
        )]),
        interfaces: BTreeMap::from([(
            "GigabitEthernet0/1".to_string(),
            NeutralInterface {
                switchport_mode: Some(SwitchportMode::Routed),
                ipv4_addresses: vec!["192.0.2.1/24".parse().expect("v4")],
                ipv6_addresses: vec!["2001:db8::1/64".parse().expect("v6")],
                ingress_ipv4_acl: Some("EDGE_IN".to_string()),
                ..NeutralInterface::new("GigabitEthernet0/1")
            },
        )]),
        ipv4_acls: BTreeMap::from([(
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
                }],
            },
        )]),
        prefix_lists: BTreeMap::from([(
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
        )]),
        route_policies: BTreeMap::from([(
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
        )]),
        static_routes: vec![StaticRoute {
            vrf: DEFAULT_VRF.to_string(),
            prefix: "0.0.0.0/0".parse().expect("default"),
            next_hop: StaticRouteNextHop::Ip {
                address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
            },
            admin_distance: Some(1),
            tag: None,
            track_id: None,
        }],
        defined_structures: BTreeSet::from([StructureId::new(StructureKind::Ipv4Acl, "EDGE_IN")]),
        structure_references: vec![StructureRef {
            target: StructureId::new(StructureKind::Ipv4Acl, "EDGE_IN"),
            context: "interface GigabitEthernet0/1 ingress_ipv4_acl".to_string(),
            line_text: Some("ip access-group EDGE_IN in".to_string()),
        }],
        ..NeutralConfig::new()
    };
    model
        .secrets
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
    assert_eq!(lowered.model.hostname.as_deref(), Some("ios-1"));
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
    assert!(vlan.active);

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
        consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        let mut model = NeutralConfig::new();
        for child_id in canonical_tree.arena[canonical_tree.root].children.iter() {
            if let Some(host) = canonical_tree.arena[child_id]
                .text
                .strip_prefix("hostname ")
            {
                model.hostname = Some(host.trim().to_string());
                consumed.mark(child_id);
            }
        }
        Ok(model)
    }

    fn emit(&self, _model: &NeutralConfig) -> Result<Tree, RenderError> {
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
        .model;
    let model_ref = lower_tree_model_only_ref_with_codec(&source, &MockIosCodec).expect("ref");
    let model_owned =
        lower_tree_model_only_with_codec(source.clone(), &MockIosCodec).expect("owned");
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
    assert_eq!(model_zero_clone.hostname.as_deref(), Some("zero-clone"));
}

fn build_overallocated_neutral_config() -> NeutralConfig {
    use hier_config_ir::{
        AclAction, AclLine, BgpProcess, IpAccessList, IpPrefix, IpProtocol, Ipv4Prefix,
        NetworkObjectGroup, OspfProcess, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
        StaticRoute, StaticRouteNextHop, ZonePolicyRule,
    };

    let mut cfg = NeutralConfig::new();

    let mut iface = NeutralInterface::new("GigabitEthernet0/1");
    iface.ipv4_addresses = Vec::with_capacity(64);
    iface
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
    };
    line.dst_ports.push(PortRange::single(443));
    acl.lines.push(line);
    cfg.ipv4_acls.insert(acl.name.clone(), acl);

    let mut og = NetworkObjectGroup {
        name: "RFC1918".to_string(),
        prefixes: Vec::with_capacity(64),
        nested_groups: Vec::with_capacity(16),
    };
    og.prefixes
        .push("10.0.0.0/8".parse::<Ipv4Prefix>().expect("v4"));
    cfg.network_object_groups.insert(og.name.clone(), og);

    let mut rp = RoutePolicy {
        name: "RM_IN".to_string(),
        statements: Vec::with_capacity(32),
    };
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_prefix_lists = Vec::with_capacity(16);
    stmt.match_prefix_lists.push("PL_A".to_string());
    rp.statements.push(stmt);
    cfg.route_policies.insert(rp.name.clone(), rp);

    cfg.static_routes = Vec::with_capacity(128);
    cfg.static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: "0.0.0.0/0".parse::<IpPrefix>().expect("prefix"),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
    });

    cfg.bgp_processes = Vec::with_capacity(16);
    let mut bgp = BgpProcess::new(65001);
    bgp.networks = Vec::with_capacity(64);
    cfg.bgp_processes.push(bgp);

    cfg.ospf_processes = Vec::with_capacity(16);
    let mut ospf = OspfProcess::new("1");
    ospf.networks = Vec::with_capacity(64);
    cfg.ospf_processes.push(ospf);

    cfg.zone_policies = Vec::with_capacity(64);
    let mut zrule = ZonePolicyRule::new("r1", AclAction::Permit);
    zrule.src_prefixes = Vec::with_capacity(32);
    cfg.zone_policies.push(zrule);

    cfg
}

#[test]
fn neutral_config_shrink_to_fit_reduces_vec_capacities_preserving_equality() {
    let mut cfg = build_overallocated_neutral_config();
    let before_json = cfg.to_json(false).expect("json before");
    let before_clone = cfg.clone();

    cfg.shrink_to_fit();

    assert_eq!(cfg, before_clone);
    assert_eq!(cfg.to_json(false).expect("json after"), before_json);
    let capacities = [
        cfg.interfaces["GigabitEthernet0/1"]
            .ipv4_addresses
            .capacity(),
        cfg.ipv4_acls["EDGE_IN"].lines.capacity(),
        cfg.ipv4_acls["EDGE_IN"].lines[0].dst_ports.capacity(),
        cfg.ipv4_acls["EDGE_IN"].lines[0].src_ports.capacity(),
        cfg.network_object_groups["RFC1918"].prefixes.capacity(),
        cfg.route_policies["RM_IN"].statements.capacity(),
        cfg.route_policies["RM_IN"].statements[0]
            .match_prefix_lists
            .capacity(),
        cfg.static_routes.capacity(),
        cfg.bgp_processes.capacity(),
        cfg.bgp_processes[0].networks.capacity(),
        cfg.ospf_processes.capacity(),
        cfg.ospf_processes[0].networks.capacity(),
        cfg.zone_policies.capacity(),
        cfg.zone_policies[0].src_prefixes.capacity(),
    ];
    assert_eq!(capacities, [1, 1, 1, 0, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0]);
}
