//! Comprehensive tests for `hier_config_ir` Phase 1 core schema, secret redaction,
//! residual projection, and codec lowering/rendering semantics.

use hier_config_core::{NodeId, Platform, Tree};
use hier_config_ir::{
    AclAction, AclLine, BgpPeerGroup, BgpProcess, ConsumedNodes, DEFAULT_VRF, IpAccessList,
    IpPrefix, IpProtocol, Ipv4Prefix, Ipv6Prefix, LowerError, NeutralConfig, NeutralDeviceConfig,
    NeutralInterface, NeutralVlan, NeutralVrf, PlatformCodec, PortRange, PortRangeError,
    PrefixError, PrefixList, PrefixListEntry, REDACTION_PLACEHOLDER, RenderError, RenderMode,
    ResidualConfig, RibGroup, RoutePolicy, RoutePolicyAction, RoutePolicyStatement, SecretValue,
    StaticRoute, StaticRouteNextHop, StructureId, StructureKind, StructureRef, SwitchportMode,
    TcpFlags, VendorExtension, lower_tree_with_codec, redact_secret_line, render_tree_with_codec,
    serialize_with_secrets,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic;
use std::sync::Arc;

fn emit_basic_tree(platform: Platform, model: &NeutralConfig) -> Result<Tree, RenderError> {
    let mut tree = Tree::for_platform(platform);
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

fn sid(kind: StructureKind, name: &str) -> StructureId {
    StructureId::new(kind, name)
}

fn v4_pfx(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid IPv4 prefix")
}

fn v6_pfx(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid IPv6 prefix")
}

fn ip_pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IpPrefix")
}

fn child_path(tree: &Tree, path: &[&str]) -> NodeId {
    path.iter().fold(tree.root, |cur, &text| {
        tree.get_child_by_text(cur, text)
            .unwrap_or_else(|| panic!("missing node '{text}'"))
    })
}

fn empty_v4_acl(name: &str) -> IpAccessList {
    IpAccessList {
        name: name.to_string(),
        lines: Vec::new(),
    }
}

fn insert_v4_acl(cfg: &mut NeutralConfig, name: &str, lines: Vec<AclLine>) {
    cfg.security_mut().ipv4_acls.insert(
        name.to_string(),
        IpAccessList {
            name: name.to_string(),
            lines,
        },
    );
}

fn insert_vrf(cfg: &mut NeutralConfig, name: &str, configure: impl FnOnce(&mut NeutralVrf)) {
    let mut vrf = NeutralVrf {
        name: name.to_string(),
        ..NeutralVrf::default()
    };
    configure(&mut vrf);
    cfg.vrfs.insert(name.to_string(), vrf);
}

fn insert_route_policy(cfg: &mut NeutralConfig, name: &str, statements: Vec<RoutePolicyStatement>) {
    cfg.policy_mut().route_policies.insert(
        name.to_string(),
        RoutePolicy {
            name: name.to_string(),
            statements,
        },
    );
}

fn static_route(
    prefix: &str,
    next_hop: StaticRouteNextHop,
    admin_distance: Option<u8>,
) -> StaticRoute {
    StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: ip_pfx(prefix),
        next_hop,
        admin_distance,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    }
}

fn junos_rib_group_ext(name: &str, import_policy: &str) -> VendorExtension {
    let mut ext = VendorExtension::for_platform(Platform::JuniperJunos);
    ext.data_mut().rib_groups.insert(
        name.to_string(),
        RibGroup {
            name: name.to_string(),
            import_policy: Some(import_policy.to_string()),
            ..RibGroup::default()
        },
    );
    ext
}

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
        _vendor_ext: &mut Option<Box<VendorExtension>>,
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
        _vendor_ext: Option<&VendorExtension>,
    ) -> Result<Tree, RenderError> {
        emit_basic_tree(Platform::CiscoIos, model)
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
        _vendor_ext: &mut Option<Box<VendorExtension>>,
        _consumed: &mut ConsumedNodes,
    ) -> Result<NeutralConfig, LowerError> {
        Ok(NeutralConfig::new())
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        _vendor_ext: Option<&VendorExtension>,
    ) -> Result<Tree, RenderError> {
        emit_basic_tree(Platform::AristaEos, model)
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
    for (input, expected) in [
        ("192.0.2.1", PrefixError::MissingPrefixLength),
        ("not-an-ip/24", PrefixError::InvalidAddress),
        ("192.0.2.1/xx", PrefixError::InvalidPrefixLength),
    ] {
        assert_eq!(input.parse::<Ipv4Prefix>(), Err(expected));
    }
}

#[test]
fn ipv6_and_generic_ip_prefix_behavior() {
    let v6 = v6_pfx("2001:db8::1/64");
    assert_eq!(v6.prefix_len(), 64);
    assert_eq!(v6.network(), "2001:db8::".parse::<Ipv6Addr>().expect("v6"));
    assert!(v6.contains("2001:db8::dead:beef".parse::<Ipv6Addr>().expect("v6")));
    assert!(!v6.contains("2001:db8:1::1".parse::<Ipv6Addr>().expect("v6")));
    assert_eq!(
        Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 129),
        Err(PrefixError::PrefixLengthOutOfRange {
            prefix_len: 129,
            max_len: 128,
        })
    );

    let (ip_v4, ip_v6) = (ip_pfx("198.51.100.0/24"), ip_pfx("2001:db8::/32"));
    assert!(ip_v4.is_ipv4() && !ip_v4.is_ipv6());
    assert!(ip_v6.is_ipv6() && !ip_v6.is_ipv4());
    assert_eq!((ip_v4.prefix_len(), ip_v6.prefix_len()), (24, 32));

    let json = serde_json::to_string(&ip_v4).expect("ser");
    assert_eq!(json, "\"198.51.100.0/24\"");
    assert_eq!(serde_json::from_str::<IpPrefix>(&json).expect("de"), ip_v4);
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

    for path in [
        &["hostname core-1"][..],
        &["interface GigabitEthernet0/1", "description Uplink"],
        // Consume ONLY the leaf inside Gi0/2 without marking the container header itself:
        // empty-container pruning MUST drop `interface GigabitEthernet0/2`.
        &["interface GigabitEthernet0/2", "description Fully-Modeled"],
        &[
            "router bgp 65001",
            "address-family ipv4",
            "neighbor 192.0.2.2 activate",
        ],
    ] {
        consumed.mark(child_path(&tree, path));
    }
    consumed.mark_subtree(
        &tree,
        child_path(&tree, &["router bgp 65001", "address-family ipv6"]),
    );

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
    for (input, expected) in [
        ("enable secret 5 $1$abc$def", "enable secret 5 <REDACTED>"),
        (
            "snmp-server community my-comm RO 10",
            "snmp-server community <REDACTED> RO 10",
        ),
        (
            r#"set system login user admin authentication encrypted-password "$6$salt hash""#,
            r#"set system login user admin authentication encrypted-password "<REDACTED>""#,
        ),
        (
            "interface GigabitEthernet0/1",
            "interface GigabitEthernet0/1",
        ),
    ] {
        assert_eq!(redact_secret_line(input), expected);
    }
}

fn sample_full_neutral_config() -> NeutralConfig {
    let mut model = NeutralConfig::new();
    model.set_hostname("rtr-1");
    insert_vrf(&mut model, "CUST_A", |v| {
        v.description = Some("Customer A".to_string());
        v.route_distinguisher = Some("65001:100".to_string());
        v.import_route_targets = BTreeSet::from(["65001:100".to_string()]);
        v.export_route_targets = BTreeSet::from(["65001:100".to_string()]);
    });
    model.switching_mut().vlans.insert(
        100,
        NeutralVlan {
            id: 100,
            name: Some("USERS".to_string()),
            active: true,
            extensions: None,
        },
    );
    let mut gi01 = NeutralInterface::new("GigabitEthernet0/1");
    gi01.l2_mut().mode = Some(SwitchportMode::Routed);
    gi01.l3_mut().ipv4_addresses.push(v4_pfx("192.0.2.1/24"));
    gi01.l3_mut().ipv6_addresses.push(v6_pfx("2001:db8::1/64"));
    gi01.security_mut().ingress_ipv4_acl = Some("EDGE_IN".to_string());
    model.interfaces.insert(gi01.name.clone(), gi01);

    insert_v4_acl(
        &mut model,
        "EDGE_IN",
        vec![AclLine {
            name: Some("allow-https".to_string()),
            sequence: Some(10),
            protocol: IpProtocol::Tcp,
            src_prefix: Some(v4_pfx("192.0.2.0/24")),
            dst_ports: vec![PortRange::single(443)],
            tcp_flags: Some(TcpFlags::require_all(TcpFlags::SYN)),
            ..AclLine::new(AclAction::Permit)
        }],
    );
    model.policy_mut().prefix_lists.insert(
        "RFC5737".to_string(),
        PrefixList {
            name: "RFC5737".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ip_pfx("192.0.2.0/24"),
                min_prefix_len: Some(24),
                max_prefix_len: Some(32),
            }],
        },
    );
    insert_route_policy(
        &mut model,
        "IMPORT_CUST",
        vec![RoutePolicyStatement {
            name: Some("term-1".to_string()),
            sequence: Some(10),
            match_prefix_lists: vec!["RFC5737".to_string()],
            set_local_preference: Some(200),
            ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
        }],
    );
    model.routing.static_routes.push(static_route(
        "0.0.0.0/0",
        StaticRouteNextHop::Ip {
            address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 254)),
        },
        Some(1),
    ));
    model
        .defined_structures_mut()
        .insert(sid(StructureKind::Ipv4Acl, "EDGE_IN"));
    model.structure_references_mut().push(StructureRef {
        target: sid(StructureKind::Ipv4Acl, "EDGE_IN"),
        context: "interface GigabitEthernet0/1 ingress_ipv4_acl".to_string(),
        line_text: Some("ip access-group EDGE_IN in".to_string()),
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
    assert_eq!(v6_pfx("::/0").mask(), Ipv6Addr::UNSPECIFIED);
    let v6 = v6_pfx("2001:db8::1/64");
    assert_eq!(v6.addr(), "2001:db8::1".parse::<Ipv6Addr>().expect("v6"));
    assert_eq!(v6.canonical().to_string(), "2001:db8::/64");
    for (input, expected) in [
        ("2001:db8::1", PrefixError::MissingPrefixLength),
        ("bad/64", PrefixError::InvalidAddress),
        ("2001:db8::1/bad", PrefixError::InvalidPrefixLength),
    ] {
        assert_eq!(input.parse::<Ipv6Prefix>(), Err(expected));
    }
    assert_eq!(
        "bad/24".parse::<IpPrefix>(),
        Err(PrefixError::InvalidAddress)
    );
    let ip_v4 = IpPrefix::from(v4_pfx("192.0.2.1/24"));
    let ip_v6 = IpPrefix::from(v6);
    assert_eq!(ip_v4.addr(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
    assert_eq!(ip_v6.addr(), IpAddr::V6(v6.addr()));
    assert_eq!(ip_v4.to_string(), "192.0.2.1/24");
    assert_eq!(ip_v6.to_string(), "2001:db8::1/64");

    let pr = PortRange::new(100, 200).expect("range");
    assert_eq!((pr.start(), pr.end()), (100, 200));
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
    use std::error::Error;

    let cases: &[(Box<dyn Error>, &str, bool)] = &[
        (
            Box::new(LowerError::UnsupportedPlatform(Platform::Generic)),
            "generic",
            false,
        ),
        (
            Box::new(LowerError::InvalidConfig {
                message: "bad syntax".to_string(),
            }),
            "bad syntax",
            false,
        ),
        (
            Box::new(LowerError::from(hier_config_core::TreeError::EmptyText)),
            "empty",
            true,
        ),
        (
            Box::new(RenderError::UnsupportedPlatform(Platform::Vyos)),
            "vyos",
            false,
        ),
        (
            Box::new(RenderError::UnsupportedFeature {
                platform: Platform::CiscoIos,
                feature: "evpn".to_string(),
            }),
            "evpn",
            false,
        ),
        (
            Box::new(RenderError::from(hier_config_core::TreeError::EmptyText)),
            "empty",
            true,
        ),
    ];
    for (err, substr, has_source) in cases {
        assert!(err.to_string().contains(substr));
        assert_eq!(err.source().is_some(), *has_source);
    }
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
        _vendor_ext: &mut Option<Box<VendorExtension>>,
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
        _vendor_ext: Option<&VendorExtension>,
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
    use hier_config_ir::{NetworkObjectGroup, OspfProcess, ZonePolicyRule};

    let mut cfg = NeutralConfig::new();

    let mut iface = NeutralInterface::new("GigabitEthernet0/1");
    iface.l3_mut().ipv4_addresses = Vec::with_capacity(64);
    iface.l3_mut().ipv4_addresses.push(v4_pfx("10.0.0.1/24"));
    cfg.interfaces.insert(iface.name.clone(), iface);

    let mut line = AclLine {
        sequence: Some(10),
        protocol: IpProtocol::Tcp,
        src_ports: Vec::with_capacity(32),
        dst_ports: Vec::with_capacity(32),
        ..AclLine::new(AclAction::Permit)
    };
    line.dst_ports.push(PortRange::single(443));
    let mut lines = Vec::with_capacity(128);
    lines.push(line);
    insert_v4_acl(&mut cfg, "EDGE_IN", lines);

    let mut og = NetworkObjectGroup {
        name: "RFC1918".to_string(),
        prefixes: Vec::with_capacity(64),
        ipv6_prefixes: Vec::new(),
        fqdns: Vec::new(),
        nested_groups: Vec::with_capacity(16),
    };
    og.prefixes.push(v4_pfx("10.0.0.0/8"));
    cfg.security_mut()
        .network_object_groups
        .insert(og.name.clone(), Arc::new(og));

    let mut stmts = Vec::with_capacity(32);
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_prefix_lists = Vec::with_capacity(16);
    stmt.match_prefix_lists.push("PL_A".to_string());
    stmts.push(stmt);
    insert_route_policy(&mut cfg, "RM_IN", stmts);

    cfg.routing.static_routes = Vec::with_capacity(128);
    cfg.routing
        .static_routes
        .push(static_route("0.0.0.0/0", StaticRouteNextHop::Discard, None));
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
    zp.push(Arc::new(zrule));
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
        AsPathAccessList, BgpNeighbor, CommunityList, Ipv6AccessList, LoadBalancerPool,
        NacUserRole, NatDirection, NatKind, NatPool, NatRule, NetworkObjectGroup, PbrEntry,
        PbrPolicy, SecurityZone, ServiceObjectGroup, SwitchportNacPolicy, VirtualServer,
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
    shut_iface.enabled = false;
    shut_iface.security_mut().ingress_ipv6_acl = Some("SHUT_V6_ACL".to_string());
    cfg.interfaces.insert(shut_iface.name.clone(), shut_iface);

    // Active ACL -> NetworkObjectGroup -> nested NetworkObjectGroup + ServiceObjectGroup.
    insert_v4_acl(
        &mut cfg,
        "ACTIVE_ACL",
        vec![AclLine {
            sequence: Some(10),
            protocol: IpProtocol::Tcp,
            src_object_group: Some("NET_PARENT".to_string()),
            service_object_group: Some("SVC_PARENT".to_string()),
            ..AclLine::new(AclAction::Permit)
        }],
    );
    insert_v4_acl(
        &mut cfg,
        "ORPHAN_ACL",
        vec![AclLine {
            sequence: Some(10),
            src_object_group: Some("ORPHAN_NET".to_string()),
            ..AclLine::new(AclAction::Deny)
        }],
    );
    let sec = cfg.security_mut();
    for name in ["PBR_ACL", "NAT_ACL", "VIP_ACL", "NAC_ACL"] {
        sec.ipv4_acls.insert(name.to_string(), empty_v4_acl(name));
    }
    for name in ["SHUT_V6_ACL", "ORPHAN_V6_ACL"] {
        sec.ipv6_acls.insert(
            name.to_string(),
            Ipv6AccessList {
                name: name.to_string(),
                lines: Vec::new(),
            },
        );
    }
    let mut net_parent = NetworkObjectGroup::new("NET_PARENT");
    net_parent.nested_groups.push("NET_CHILD".to_string());
    sec.network_object_groups
        .insert("NET_PARENT".to_string(), Arc::new(net_parent));
    for name in [
        "NET_CHILD",
        "ORPHAN_NET",
        "FW_ACTIVE_NET",
        "FW_DISABLED_NET",
    ] {
        sec.network_object_groups
            .insert(name.to_string(), Arc::new(NetworkObjectGroup::new(name)));
    }
    let mut svc_parent = ServiceObjectGroup::new("SVC_PARENT");
    svc_parent.nested_groups.push("SVC_CHILD".to_string());
    sec.service_object_groups
        .insert("SVC_PARENT".to_string(), Arc::new(svc_parent));
    for name in ["SVC_CHILD", "FW_ACTIVE_SVC", "ORPHAN_SVC"] {
        sec.service_object_groups
            .insert(name.to_string(), Arc::new(ServiceObjectGroup::new(name)));
    }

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

    // NAT rule -> NatPool + ACL.
    for (name, start, end) in [
        (
            "ACTIVE_NAT_POOL",
            Ipv4Addr::new(198, 51, 100, 10),
            Ipv4Addr::new(198, 51, 100, 20),
        ),
        (
            "ORPHAN_NAT_POOL",
            Ipv4Addr::new(203, 0, 113, 10),
            Ipv4Addr::new(203, 0, 113, 20),
        ),
    ] {
        cfg.security_mut().nat_pools.insert(
            name.to_string(),
            NatPool {
                name: name.to_string(),
                start_ip: start,
                end_ip: end,
                prefix_len: 24,
            },
        );
    }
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

    // BGP -> RoutePolicy -> call_policy -> PrefixList / CommunityList / AsPathAccessList.
    let mut bgp = BgpProcess::new(65001);
    let mut pg = BgpPeerGroup::new("EDGE");
    pg.import_policy = Some("RM_ROOT".to_string());
    bgp.peer_groups.insert(pg.name.clone(), pg);
    let nbr = BgpNeighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)));
    bgp.neighbors.insert(nbr.peer_ip, nbr);
    cfg.routing.bgp_processes.push(bgp);

    // VRF leak -> RoutePolicy.
    insert_vrf(&mut cfg, "CUST_A", |v| {
        v.leak_policy = Some(Box::new(VrfLeakConfig {
            vrf: "CUST_A".to_string(),
            import_route_map: Some("RM_LEAK".to_string()),
            ..VrfLeakConfig::default()
        }));
    });

    let mut rm_root_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    rm_root_stmt.call_policy = Some("RM_CHILD".to_string());
    let mut rm_child_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    rm_child_stmt.match_prefix_lists.push("PL_USED".to_string());
    rm_child_stmt.match_communities.push("CL_USED".to_string());
    rm_child_stmt
        .match_as_path_lists
        .push("APL_USED".to_string());
    for (name, stmts) in [
        ("RM_ROOT", vec![rm_root_stmt]),
        ("RM_CHILD", vec![rm_child_stmt]),
        ("RM_LEAK", Vec::new()),
        ("RM_RIB", Vec::new()),
        ("RM_ORPHAN", Vec::new()),
    ] {
        insert_route_policy(&mut cfg, name, stmts);
    }

    let pol = cfg.policy_mut();
    for name in ["PL_USED", "PL_ORPHAN"] {
        pol.prefix_lists.insert(
            name.to_string(),
            PrefixList {
                name: name.to_string(),
                entries: Vec::new(),
            },
        );
    }
    for name in ["CL_USED", "CL_ORPHAN"] {
        pol.community_lists.insert(
            name.to_string(),
            CommunityList {
                name: name.to_string(),
                expanded: false,
                entries: Vec::new(),
            },
        );
    }
    for name in ["APL_USED", "APL_ORPHAN"] {
        pol.as_path_lists.insert(
            name.to_string(),
            AsPathAccessList {
                name: name.to_string(),
                entries: Vec::new(),
            },
        );
    }

    // VIP -> LbPool + source_filter_acl.
    for name in ["WEB_POOL", "ORPHAN_POOL"] {
        cfg.services_mut()
            .lb_pools
            .insert(name.to_string(), LoadBalancerPool::new(name));
    }
    let mut vip = VirtualServer::new(
        "WEB_VIP",
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
        "WEB_POOL",
    );
    vip.source_filter_acl = Some("VIP_ACL".to_string());
    cfg.services_mut()
        .virtual_servers
        .insert(vip.name.clone(), vip);

    // NAC user role -> ACL (active because gi0 has nac_policy).
    let mut role = NacUserRole::new("CORP_ROLE");
    role.policy = Some("NAC_ACL".to_string());
    cfg.services_mut()
        .nac_user_roles
        .insert(role.name.clone(), role);

    // Enabled vs disabled ZonePolicyRule.
    cfg.security_mut()
        .security_zones
        .insert("trust".to_string(), SecurityZone::new("trust"));
    cfg.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("FW_ENABLED", AclAction::Permit)
            .with_src_zone("trust")
            .with_src_object_group("FW_ACTIVE_NET")
            .with_application("FW_ACTIVE_SVC")
            .with_enabled(true),
    ));
    cfg.security_mut().zone_policies.push(Arc::new(
        ZonePolicyRule::new("FW_DISABLED", AclAction::Permit)
            .with_src_zone("trust")
            .with_src_object_group("FW_DISABLED_NET")
            .with_enabled(false),
    ));

    for name in ["ACTIVE_ACL", "ORPHAN_ACL"] {
        cfg.defined_structures_mut()
            .insert(sid(StructureKind::Ipv4Acl, name));
    }
    cfg
}

#[test]
fn compute_active_structure_closure_and_prune_unreachable() {
    let mut cfg = build_mixed_active_and_orphan_config();
    let junos_ext = junos_rib_group_ext("RG_1", "RM_RIB");
    let active = cfg.compute_active_structure_closure_with_ext(Some(&junos_ext));
    for (kind, name) in [
        (StructureKind::Ipv4Acl, "ACTIVE_ACL"),
        (StructureKind::Ipv6Acl, "SHUT_V6_ACL"),
        (StructureKind::NetworkObjectGroup, "NET_CHILD"),
        (StructureKind::ServiceObjectGroup, "SVC_CHILD"),
        (StructureKind::NetworkObjectGroup, "FW_ACTIVE_NET"),
        (StructureKind::ServiceObjectGroup, "FW_ACTIVE_SVC"),
        (StructureKind::Ipv4Acl, "PBR_ACL"),
        (StructureKind::Ipv4Acl, "NAT_ACL"),
        (StructureKind::NatPool, "ACTIVE_NAT_POOL"),
        (StructureKind::PrefixList, "PL_USED"),
        (StructureKind::CommunityList, "CL_USED"),
        (StructureKind::AsPathAccessList, "APL_USED"),
        (StructureKind::RoutePolicy, "RM_LEAK"),
        (StructureKind::LbPool, "WEB_POOL"),
        (StructureKind::Ipv4Acl, "VIP_ACL"),
        (StructureKind::Ipv4Acl, "NAC_ACL"),
    ] {
        let expected = sid(kind, name);
        assert!(active.contains(&expected), "missing active {expected:?}");
    }
    for (kind, name) in [
        (StructureKind::Ipv4Acl, "ORPHAN_ACL"),
        (StructureKind::NetworkObjectGroup, "FW_DISABLED_NET"),
        (StructureKind::FirewallPolicy, "FW_DISABLED"),
    ] {
        let unexpected = sid(kind, name);
        assert!(
            !active.contains(&unexpected),
            "unexpected active {unexpected:?}"
        );
    }

    let pruned = cfg.prune_unreachable_structures(&active);
    let expected_pruned: BTreeSet<StructureId> = [
        (StructureKind::Ipv4Acl, "ORPHAN_ACL"),
        (StructureKind::Ipv6Acl, "ORPHAN_V6_ACL"),
        (StructureKind::NetworkObjectGroup, "ORPHAN_NET"),
        (StructureKind::NetworkObjectGroup, "FW_DISABLED_NET"),
        (StructureKind::ServiceObjectGroup, "ORPHAN_SVC"),
        (StructureKind::PrefixList, "PL_ORPHAN"),
        (StructureKind::CommunityList, "CL_ORPHAN"),
        (StructureKind::AsPathAccessList, "APL_ORPHAN"),
        (StructureKind::RoutePolicy, "RM_ORPHAN"),
        (StructureKind::NatPool, "ORPHAN_NAT_POOL"),
        (StructureKind::PbrPolicy, "ORPHAN_PBR"),
        (StructureKind::LbPool, "ORPHAN_POOL"),
        (StructureKind::FirewallPolicy, "FW_DISABLED"),
    ]
    .into_iter()
    .map(|(k, n)| sid(k, n))
    .collect();
    assert_eq!(pruned, expected_pruned);
    assert_eq!(cfg.dormant_structures.as_deref(), Some(&expected_pruned));
    assert!(
        cfg.defined_structures
            .as_deref()
            .is_some_and(|s| s.contains(&sid(StructureKind::Ipv4Acl, "ACTIVE_ACL")))
    );
    assert!(
        !cfg.defined_structures
            .as_deref()
            .is_some_and(|s| s.contains(&sid(StructureKind::Ipv4Acl, "ORPHAN_ACL")))
    );
    assert_eq!(cfg.zone_policies().len(), 1);
    assert_eq!(cfg.zone_policies()[0].name, "FW_ENABLED");
}

#[test]
fn active_structure_closure_handles_cycles_in_nested_groups_and_route_policies() {
    use hier_config_ir::{NetworkObjectGroup, ServiceObjectGroup};

    let mut cfg = NeutralConfig::new();
    let mut iface = NeutralInterface::new("Ethernet1");
    iface.security_mut().ingress_ipv4_acl = Some("CYCLE_ACL".to_string());
    cfg.interfaces.insert(iface.name.clone(), iface);

    insert_v4_acl(
        &mut cfg,
        "CYCLE_ACL",
        vec![AclLine {
            sequence: Some(10),
            src_object_group: Some("G_A".to_string()),
            service_object_group: Some("S_SELF".to_string()),
            ..AclLine::new(AclAction::Permit)
        }],
    );

    // Mutual cycle: G_A -> G_B -> G_A
    for (name, nested) in [("G_A", "G_B"), ("G_B", "G_A")] {
        let mut g = NetworkObjectGroup::new(name);
        g.nested_groups.push(nested.to_string());
        cfg.security_mut()
            .network_object_groups
            .insert(name.to_string(), Arc::new(g));
    }

    // Self-cycle: S_SELF -> S_SELF
    let mut s_self = ServiceObjectGroup::new("S_SELF");
    s_self.nested_groups.push("S_SELF".to_string());
    cfg.security_mut()
        .service_object_groups
        .insert("S_SELF".to_string(), Arc::new(s_self));

    // Route-policy call cycle: RP_A -> RP_B -> RP_A
    let mut bgp = BgpProcess::new(65001);
    let mut pg = BgpPeerGroup::new("PEERS");
    pg.export_policy = Some("RP_A".to_string());
    bgp.peer_groups.insert(pg.name.clone(), pg);
    cfg.routing.bgp_processes.push(bgp);

    for (name, callee) in [("RP_A", "RP_B"), ("RP_B", "RP_A")] {
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.call_policy = Some(callee.to_string());
        insert_route_policy(&mut cfg, name, vec![stmt]);
    }

    let junos_ext = junos_rib_group_ext("RG_1", "RM_RIB");
    let active = cfg.compute_active_structure_closure_with_ext(Some(&junos_ext));
    for (kind, name) in [
        (StructureKind::NetworkObjectGroup, "G_A"),
        (StructureKind::NetworkObjectGroup, "G_B"),
        (StructureKind::ServiceObjectGroup, "S_SELF"),
        (StructureKind::RoutePolicy, "RP_A"),
        (StructureKind::RoutePolicy, "RP_B"),
    ] {
        assert!(active.contains(&sid(kind, name)));
    }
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

    let host_id = child_path(&tree, &["hostname rtr-1"]);
    let acl_id = child_path(&tree, &["ip access-list extended ORPHAN_ACL"]);
    consumed.mark(host_id);
    consumed.mark_subtree(&tree, acl_id);
    let orphan_sid = sid(StructureKind::Ipv4Acl, "ORPHAN_ACL");
    consumed.record_definition(orphan_sid.clone(), acl_id);
    // Duplicate recording is deduplicated.
    consumed.record_definition(orphan_sid.clone(), acl_id);
    assert_eq!(consumed.definition_nodes(&orphan_sid), &[acl_id]);

    consumed.unmark_subtree(&tree, acl_id);
    assert!(!consumed.is_consumed(acl_id));
    for desc in tree.descendants(acl_id) {
        assert!(!consumed.is_consumed(desc));
    }

    let dormant_src = BTreeSet::from([acl_id]);
    let residual = ResidualConfig::from_unconsumed_with_dormant(&tree, &consumed, &dormant_src)
        .expect("residual");
    assert_eq!(residual.dormant_roots.len(), 1);

    let res_acl_id = child_path(&residual.tree, &["ip access-list extended ORPHAN_ACL"]);
    let res_leaf_id = child_path(
        &residual.tree,
        &[
            "ip access-list extended ORPHAN_ACL",
            "10 permit tcp any any eq 443",
        ],
    );
    let res_snmp_id = child_path(&residual.tree, &["snmp-server community public RO"]);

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
        _vendor_ext: &mut Option<Box<VendorExtension>>,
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
                            sequence: Some(10),
                            ..AclLine::new(AclAction::Permit)
                        });
                        consumed.mark(child_id);
                    }
                }
                consumed.mark(top_id);
                let sid = StructureId::new(StructureKind::Ipv4Acl, &acl_name);
                consumed.record_definition(sid.clone(), top_id);
                model.defined_structures_mut().insert(sid);
                model.security_mut().ipv4_acls.insert(acl_name, acl);
            }
        }
        Ok(model)
    }

    fn emit(
        &self,
        model: &NeutralConfig,
        _vendor_ext: Option<&VendorExtension>,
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

const ACTIVE_ONLY_SAMPLE: &str = "\
ip access-list extended USED_ACL
 10 permit ip any any
ip access-list extended ORPHAN_ACL
 10 permit ip any any
interface GigabitEthernet0/1
 ip access-group USED_ACL in
snmp-server location Lab
";

#[test]
fn active_only_vs_full_lowering_preserves_lossless_strict_roundtrip() {
    use hier_config_ir::{LoweringMode, LoweringOptions, lower_tree_with_codec_opts};

    let tree = Tree::from_str(Platform::CiscoIos, ACTIVE_ONLY_SAMPLE).expect("parse tree");
    let full =
        lower_tree_with_codec_opts(&tree, &MockPolicyCodec, LoweringOptions::full()).expect("full");
    let active_only =
        lower_tree_with_codec_opts(&tree, &MockPolicyCodec, LoweringOptions::active_only())
            .expect("active_only");

    assert_eq!(LoweringOptions::default().mode, LoweringMode::Full);
    let has_acl = |d: &NeutralDeviceConfig, name: &str| {
        d.neutral.ipv4_acls().is_some_and(|m| m.contains_key(name))
    };
    assert!(has_acl(&full, "USED_ACL") && has_acl(&full, "ORPHAN_ACL"));
    assert!(full.neutral.dormant_structures.is_none() && full.residual.dormant_roots.is_empty());

    assert!(has_acl(&active_only, "USED_ACL") && !has_acl(&active_only, "ORPHAN_ACL"));
    assert_eq!(
        active_only.neutral.dormant_structures.as_deref(),
        Some(&BTreeSet::from([sid(StructureKind::Ipv4Acl, "ORPHAN_ACL")]))
    );
    assert_eq!(active_only.residual.dormant_roots.len(), 1);

    let orphan_res_id = child_path(
        &active_only.residual.tree,
        &["ip access-list extended ORPHAN_ACL"],
    );
    let snmp_res_id = child_path(&active_only.residual.tree, &["snmp-server location Lab"]);
    assert!(active_only.residual.is_dormant_lineage(orphan_res_id));
    assert!(!active_only.residual.is_dormant_lineage(snmp_res_id));

    let rendered_full =
        render_tree_with_codec(&full, &MockPolicyCodec, RenderMode::Strict).expect("full");
    let rendered_active =
        render_tree_with_codec(&active_only, &MockPolicyCodec, RenderMode::Strict).expect("active");
    let diff = rendered_full
        .tree
        .config_to_get_to(&rendered_active.tree)
        .expect("diff");
    assert!(diff.is_empty(), "diff: {:?}", diff.lines(diff.root, false));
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

    let tree = Tree::from_str(Platform::CiscoIos, ACTIVE_ONLY_SAMPLE).expect("parse tree");
    let opts = LoweringOptions::active_only();
    let active_only = lower_tree_with_codec_opts(&tree, &MockPolicyCodec, opts).expect("full");
    let model_ref =
        lower_tree_model_only_ref_with_codec_opts(&tree, &MockPolicyCodec, opts).expect("ref");
    let model_owned =
        lower_tree_model_only_with_codec_opts(tree, &MockPolicyCodec, opts).expect("owned");
    assert_eq!(model_ref.neutral, active_only.neutral);
    assert_eq!(model_owned.neutral, active_only.neutral);
}

// =========================================================================
// Milestone C: NeutralConfig::merge, semantic_diff, and JSON Schema v1
// =========================================================================

#[test]
fn neutral_config_merge_identity_associativity_and_arc_sharing() {
    use hier_config_ir::{ListMergePolicy, ManagementConfig, MergeOptions};

    let mut fabric = NeutralConfig::default();
    fabric.system.hostname = Some("fabric-default".to_string());
    insert_vrf(&mut fabric, "CORP", |v| {
        v.route_distinguisher = Some("65000:10".to_string());
    });
    fabric.policy_mut().prefix_lists.insert(
        "FABRIC_LOOPBACKS".to_string(),
        PrefixList {
            name: "FABRIC_LOOPBACKS".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: ip_pfx("10.255.0.0/16"),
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

    assert_eq!(fabric.merge(&NeutralConfig::default()), fabric);
    assert_eq!(NeutralConfig::default().merge(&fabric), fabric);

    let mut pod = NeutralConfig::default();
    pod.switching_mut().vlans.insert(100, NeutralVlan::new(100));
    insert_vrf(&mut pod, "CORP", |v| {
        v.description = Some("Pod-1 Corp VRF".to_string());
    });
    let mut eth1_pod = NeutralInterface::new("Ethernet1");
    eth1_pod.mtu = Some(9214);
    eth1_pod.l3_mut().vrf = Some("CORP".to_string());
    eth1_pod.l3_mut().ipv4_addresses.push(v4_pfx("10.1.0.1/31"));
    pod.interfaces.insert("Ethernet1".to_string(), eth1_pod);
    pod.custom_mut()
        .insert("avd".to_string(), serde_json::json!({"pod": "pod1"}));

    let fabric_plus_pod = fabric.merge(&pod);
    assert!(Arc::ptr_eq(&fabric_plus_pod.policy, &fabric.policy));
    assert!(Arc::ptr_eq(
        fabric_plus_pod.management.as_ref().expect("mgmt"),
        fabric.management.as_ref().expect("mgmt"),
    ));
    assert_eq!(
        fabric_plus_pod.custom.as_deref().and_then(|c| c.get("avd")),
        Some(&serde_json::json!({"fabric": "dc1", "bgp_as_range": "65000-65099", "pod": "pod1"})),
    );

    let mut leaf = NeutralConfig::default();
    leaf.system.hostname = Some("leaf-01".to_string());
    let mut eth1_leaf = NeutralInterface::new("Ethernet1");
    eth1_leaf.set_description("to-spine-01");
    eth1_leaf
        .l3_mut()
        .ipv4_addresses
        .push(v4_pfx("10.1.0.3/31"));
    leaf.interfaces.insert("Ethernet1".to_string(), eth1_leaf);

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
    use hier_config_ir::ChangeKind;

    let mut base = NeutralConfig::default();
    base.set_hostname("leaf-01");
    let mut eth1 = NeutralInterface::new("Ethernet1");
    eth1.mtu = Some(1500);
    base.interfaces.insert("Ethernet1".to_string(), eth1);
    base.secrets_mut()
        .insert("bgp_md5".to_string(), SecretValue::new("old-secret-123"));

    // Same semantic intent with different bookkeeping structures => empty diff
    let mut same = base.clone();
    same.defined_structures_mut()
        .insert(StructureId::new(StructureKind::Interface, "Ethernet1"));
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
    insert_vrf(&mut rich, "CORP", |_| {});
    rich.interfaces
        .insert("Ethernet1".to_string(), NeutralInterface::new("Ethernet1"));
    rich.switching_mut().vlans.insert(10, NeutralVlan::new(10));
    rich.security_mut()
        .ipv4_acls
        .insert("IN".to_string(), empty_v4_acl("IN"));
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
