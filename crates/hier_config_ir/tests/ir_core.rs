//! Comprehensive tests for `hier_config_ir` Phase 1 core schema, secret redaction,
//! residual projection, and codec lowering/rendering semantics.

use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    AclAction, AclLine, AsPathAccessList, CommunityList, ConsumedNodes, DEFAULT_VRF,
    DiagnosticSeverity, FhrpProtocol, FirstHopRedundancyGroup, IpAccessList, IpPrefix, IpProtocol,
    Ipv4Prefix, Ipv6AccessList, Ipv6Prefix, IrDiagnostic, LowerError, NeutralConfig,
    NeutralDeviceConfig, NeutralInterface, NeutralVlan, NeutralVrf, PlatformCodec, PortRange,
    PortRangeError, PrefixError, PrefixList, PrefixListEntry, REDACTION_PLACEHOLDER, RenderError,
    RenderMode, ResidualConfig, RibGroup, RoutePolicy, RoutePolicyAction, RoutePolicyStatement,
    SecretValue, StaticRoute, StaticRouteNextHop, StructureId, StructureKind, SwitchportMode,
    TcpFlags, VendorExtension, lower_tree_with_codec, redact_secret_line, render_tree_with_codec,
    serialize_with_secrets,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::panic;
use std::sync::Arc;

macro_rules! assert_eqs {
    ($($lhs:expr => $rhs:expr),+ $(,)?) => { $(assert_eq!($lhs, $rhs);)+ };
}

macro_rules! assert_all {
    ($($cond:expr),+ $(,)?) => { $(assert!($cond);)+ };
}

const fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v4(s: &str) -> Ipv4Prefix {
    s.parse().expect("valid v4 prefix")
}

fn v6(s: &str) -> Ipv6Prefix {
    s.parse().expect("valid v6 prefix")
}

fn pfx(s: &str) -> IpPrefix {
    s.parse().expect("valid IP prefix")
}

fn v6_addr(s: &str) -> Ipv6Addr {
    s.parse().expect("valid v6 addr")
}

fn sid(kind: StructureKind, name: &str) -> StructureId {
    StructureId::new(kind, name)
}

fn child_by_text(
    tree: &Tree,
    parent: hier_config_core::NodeId,
    text: &str,
) -> hier_config_core::NodeId {
    tree.get_child_by_text(parent, text)
        .unwrap_or_else(|| panic!("expected child {text:?}"))
}

fn empty_acl(name: &str) -> IpAccessList {
    IpAccessList {
        name: name.to_string(),
        lines: Vec::new(),
    }
}

fn empty_v6_acl(name: &str) -> Ipv6AccessList {
    Ipv6AccessList {
        name: name.to_string(),
        lines: Vec::new(),
    }
}

const fn fhrp_group(
    protocol: FhrpProtocol,
    group_id: u16,
    virtual_ip: IpAddr,
    priority: u16,
    preempt: bool,
) -> FirstHopRedundancyGroup {
    FirstHopRedundancyGroup {
        protocol,
        group_id,
        virtual_ip,
        priority,
        preempt,
        virtual_mac: None,
        auth: None,
    }
}

fn junos_rib_ext() -> VendorExtension {
    let mut ext = VendorExtension::for_platform(Platform::JuniperJunos);
    ext.data_mut().rib_groups.insert(
        "RG_1".to_string(),
        RibGroup {
            name: "RG_1".to_string(),
            import_policy: Some("RM_RIB".to_string()),
            ..RibGroup::default()
        },
    );
    ext
}

fn has_diag(
    diags: &[IrDiagnostic],
    severity: DiagnosticSeverity,
    code: &str,
    needle: Option<&str>,
) -> bool {
    diags.iter().any(|d| {
        d.severity == severity && d.code == code && needle.is_none_or(|n| d.message.contains(n))
    })
}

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
                    model.interfaces.insert(iface.name.to_string(), iface);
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
    let p = v4("192.0.2.5/24");
    assert_eqs!(
        p.addr() => Ipv4Addr::new(192, 0, 2, 5),
        p.prefix_len() => 24,
        p.network() => Ipv4Addr::new(192, 0, 2, 0),
        p.mask() => Ipv4Addr::new(255, 255, 255, 0),
        p.host_mask() => Ipv4Addr::new(0, 0, 0, 255),
        p.broadcast() => Ipv4Addr::new(192, 0, 2, 255),
        p.canonical().to_string() => "192.0.2.0/24",
    );
    let default_v4 = v4("0.0.0.0/0");
    assert_eq!(default_v4.mask_bits(), 0);
    assert_all!(
        p.contains(Ipv4Addr::new(192, 0, 2, 200)),
        !p.contains(Ipv4Addr::new(198, 51, 100, 1)),
        default_v4.contains(Ipv4Addr::new(203, 0, 113, 1)),
    );
}

#[test]
fn ipv4_prefix_parse_errors() {
    assert_eq!(
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 1), 33),
        Err(PrefixError::PrefixLengthOutOfRange {
            prefix_len: 33,
            max_len: 32
        })
    );
    for (raw, err) in [
        ("192.0.2.1", PrefixError::MissingPrefixLength),
        ("not-an-ip/24", PrefixError::InvalidAddress),
        ("192.0.2.1/xx", PrefixError::InvalidPrefixLength),
    ] {
        assert_eq!(raw.parse::<Ipv4Prefix>(), Err(err), "{raw}");
    }
}

#[test]
fn ipv6_and_generic_ip_prefix_behavior() {
    let p6 = v6("2001:db8::1/64");
    let ip_v4 = pfx("198.51.100.0/24");
    let ip_v6 = pfx("2001:db8::/32");
    assert_eqs!(
        p6.prefix_len() => 64,
        p6.network() => v6_addr("2001:db8::"),
        Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 129) => Err(PrefixError::PrefixLengthOutOfRange { prefix_len: 129, max_len: 128 }),
        ip_v4.prefix_len() => 24,
        ip_v6.prefix_len() => 32,
    );
    assert_all!(
        p6.contains(v6_addr("2001:db8::dead:beef")),
        !p6.contains(v6_addr("2001:db8:1::1")),
        ip_v4.is_ipv4() && !ip_v4.is_ipv6(),
        ip_v6.is_ipv6() && !ip_v6.is_ipv4(),
    );
    let json = serde_json::to_string(&ip_v4).expect("serialize prefix");
    assert_eqs!(
        json => "\"198.51.100.0/24\"",
        serde_json::from_str::<IpPrefix>(&json).expect("deserialize prefix") => ip_v4,
    );
}

#[test]
fn port_range_validation_and_display() {
    let range = PortRange::new(80, 443).expect("valid port range");
    assert_all!(
        range.contains(80),
        range.contains(443),
        !range.contains(22),
        PortRange::any().contains(0),
        PortRange::any().contains(u16::MAX),
    );
    assert_eqs!(
        range.to_string() => "80-443",
        PortRange::single(443).to_string() => "443",
        PortRange::new(443, 80) => Err(PortRangeError::InvertedBounds { start: 443, end: 80 }),
    );
}

#[test]
fn ip_protocol_and_tcp_flags_behavior() {
    let syn_only = TcpFlags::new(TcpFlags::SYN | TcpFlags::ACK, TcpFlags::SYN);
    assert_eqs!(
        "tcp".parse::<IpProtocol>().expect("tcp") => IpProtocol::Tcp,
        IpProtocol::Tcp.to_number() => Some(6),
        IpProtocol::from_number(6) => IpProtocol::Tcp,
        IpProtocol::from_number(132) => IpProtocol::Number(132),
        IpProtocol::Any.to_number() => None,
    );
    assert_all!(
        !syn_only.is_unconstrained(),
        syn_only.matches(TcpFlags::SYN),
        !syn_only.matches(TcpFlags::SYN | TcpFlags::ACK),
        TcpFlags::default().is_unconstrained(),
    );
}

#[test]
fn secret_value_redacts_by_default_and_reveals_explicitly() {
    let secret = SecretValue::new("super-secret-bgp-md5-key");
    let debug_str = format!("{secret:?}");
    let display_str = format!("{secret}");
    let placeholder_json = format!("\"{REDACTION_PLACEHOLDER}\"");
    assert_all!(
        !secret.is_empty(),
        !debug_str.contains("super-secret-bgp-md5-key"),
        !display_str.contains("super-secret-bgp-md5-key"),
        debug_str.contains(REDACTION_PLACEHOLDER),
    );
    assert_eqs!(
        secret.len() => "super-secret-bgp-md5-key".len(),
        display_str => REDACTION_PLACEHOLDER,
        serde_json::to_string(&secret).expect("serialize secret") => placeholder_json,
        secret.reveal() => "super-secret-bgp-md5-key",
    );

    let mut config = NeutralConfig::new().with_hostname("edge-1");
    config
        .secrets_mut()
        .insert("bgp_peer_192.0.2.2".to_string(), secret.clone());

    let redacted_json = config.to_json(false).expect("serialize redacted");
    let revealed_json = config.to_json(true).expect("serialize revealed");
    assert_all!(
        !redacted_json.contains("super-secret-bgp-md5-key"),
        redacted_json.contains(REDACTION_PLACEHOLDER),
        revealed_json.contains("super-secret-bgp-md5-key"),
    );

    // Verify thread-local state resets cleanly even if a closure panics.
    let panic_result = panic::catch_unwind(|| {
        serialize_with_secrets(true, || panic!("simulated serialization failure"));
    });
    assert!(panic_result.is_err());
    assert_eqs!(
        serde_json::to_string(&secret).expect("serialize after panic") => placeholder_json,
        secret.into_inner() => "super-secret-bgp-md5-key",
    );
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

    consumed.mark(child_by_text(&tree, tree.root, "hostname core-1"));
    let gi1 = child_by_text(&tree, tree.root, "interface GigabitEthernet0/1");
    consumed.mark(child_by_text(&tree, gi1, "description Uplink"));
    // Consume ONLY the leaf inside Gi0/2 without marking the container header itself:
    // empty-container pruning MUST drop `interface GigabitEthernet0/2`.
    let gi2 = child_by_text(&tree, tree.root, "interface GigabitEthernet0/2");
    consumed.mark(child_by_text(&tree, gi2, "description Fully-Modeled"));

    let bgp = child_by_text(&tree, tree.root, "router bgp 65001");
    let af4 = child_by_text(&tree, bgp, "address-family ipv4");
    consumed.mark(child_by_text(&tree, af4, "neighbor 192.0.2.2 activate"));
    consumed.mark_subtree(&tree, child_by_text(&tree, bgp, "address-family ipv6"));

    let residual = ResidualConfig::from_unconsumed(&tree, &consumed).expect("project residual");
    assert!(!residual.is_empty());
    assert_eqs!(
        residual.source_platform => Some(Platform::CiscoIos),
        residual.tree.lines(residual.tree.root, false) => vec![
            "interface GigabitEthernet0/1",
            "  storm-control broadcast level 10",
            "router bgp 65001",
            "  address-family ipv4",
            "    maximum-paths 4",
            "interface Loopback0",
        ],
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
        assert_eq!(redact_secret_line(input), expected, "{input}");
    }
}

fn sample_full_neutral_config() -> NeutralConfig {
    let mut model = NeutralConfig::new()
        .with_hostname("rtr-1")
        .with_vrf(
            NeutralVrf::new("CUST_A")
                .with_description("Customer A")
                .with_route_distinguisher("65001:100")
                .with_import_route_target("65001:100")
                .with_export_route_target("65001:100"),
        )
        .with_vlan(NeutralVlan {
            id: 100,
            name: Some("USERS".to_string()),
            active: Some(true),
            extensions: None,
        });
    let mut gi01 = NeutralInterface::new("GigabitEthernet0/1")
        .with_ipv4_address(v4("192.0.2.1/24"))
        .with_ingress_ipv4_acl("EDGE_IN");
    gi01.l2_mut().mode = Some(SwitchportMode::Routed);
    gi01.l3_mut().ipv6_addresses.push(v6("2001:db8::1/64"));
    model.interfaces.insert(gi01.name.to_string(), gi01);

    model.security_mut().ipv4_acls.insert(
        "EDGE_IN".to_string(),
        IpAccessList {
            name: "EDGE_IN".to_string(),
            lines: vec![AclLine {
                name: Some("allow-https".to_string()),
                sequence: Some(10),
                protocol: IpProtocol::Tcp,
                src_prefix: Some(v4("192.0.2.0/24")),
                dst_ports: vec![PortRange::single(443)],
                tcp_flags: Some(TcpFlags::require_all(TcpFlags::SYN)),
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
                prefix: pfx("192.0.2.0/24"),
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
                match_prefix_lists: vec!["RFC5737".to_string()],
                set_local_preference: Some(200),
                ..RoutePolicyStatement::new(RoutePolicyAction::Permit)
            }],
        },
    );
    model.routing_mut().static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: pfx("0.0.0.0/0"),
        next_hop: StaticRouteNextHop::Ip {
            address: ip4(192, 0, 2, 254),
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

    let tree = Tree::from_str(Platform::CiscoIos, "hostname ios-1\n").expect("parse ios");
    let lowered = lower_tree_with_codec(&tree, &MockIosCodec).expect("lower with mock codec");
    let rendered = render_tree_with_codec(&envelope, &MockIosCodec, RenderMode::Strict)
        .expect("residual-free render with mock codec must succeed");
    assert_all!(
        lowered.residual.is_empty(),
        rendered.dropped_residual.is_none()
    );
    assert_eqs!(
        decoded => envelope,
        lowered.neutral.system.hostname.as_deref() => Some("ios-1"),
        rendered.tree.driver.platform => Platform::CiscoIos,
    );
}

#[test]
fn prefix_and_port_error_display_coverage() {
    for err in [
        PrefixError::MissingPrefixLength,
        PrefixError::InvalidAddress,
        PrefixError::InvalidPrefixLength,
    ] {
        assert_ne!(err.to_string(), "");
    }
    assert_all!(
        PrefixError::PrefixLengthOutOfRange {
            prefix_len: 33,
            max_len: 32
        }
        .to_string()
        .contains("33"),
        PortRangeError::InvertedBounds { start: 90, end: 80 }
            .to_string()
            .contains("90"),
    );
}

#[test]
fn ipv6_prefix_and_port_range_helpers() {
    let v6_p = v6("2001:db8::1/64");
    let ip_v4 = IpPrefix::from(v4("192.0.2.1/24"));
    let ip_v6 = IpPrefix::from(v6_p);
    let pr = PortRange::new(100, 200).expect("range");
    assert_eqs!(
        v6("::/0").mask() => Ipv6Addr::UNSPECIFIED,
        v6_p.addr() => v6_addr("2001:db8::1"),
        v6_p.canonical().to_string() => "2001:db8::/64",
        "bad/24".parse::<IpPrefix>() => Err(PrefixError::InvalidAddress),
        ip_v4.addr() => ip4(192, 0, 2, 1),
        ip_v6.addr() => IpAddr::V6(v6_p.addr()),
        ip_v4.to_string() => "192.0.2.1/24",
        ip_v6.to_string() => "2001:db8::1/64",
        pr.start() => 100,
        pr.end() => 200,
    );
    for (raw, err) in [
        ("2001:db8::1", PrefixError::MissingPrefixLength),
        ("bad/64", PrefixError::InvalidAddress),
        ("2001:db8::1/bad", PrefixError::InvalidPrefixLength),
    ] {
        assert_eq!(raw.parse::<Ipv6Prefix>(), Err(err), "{raw}");
    }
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
    let cases: Vec<(Box<dyn std::error::Error>, &str, bool)> = vec![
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
    for (err, needle, has_source) in cases {
        assert!(
            err.to_string().contains(needle),
            "missing {needle:?} in {err}"
        );
        assert_eq!(err.source().is_some(), has_source, "{err}");
    }
}

#[test]
fn residual_consumed_and_model_constructor_helpers() {
    let mut consumed = ConsumedNodes::new();
    let tree = Tree::from_str(Platform::CiscoIos, "hostname r1\n").expect("parse");
    let host_id = child_by_text(&tree, tree.root, "hostname r1");
    assert_eq!(consumed.consumed_count(), 0);
    consumed.mark(host_id);

    let plat_res = ResidualConfig::empty_for_platform(Platform::AristaEos);
    let vlan = NeutralVlan::new(42);
    let eos_tree = Tree::from_str(Platform::AristaEos, "hostname eos-1\n").expect("parse");
    let lowered_eos = lower_tree_with_codec(&eos_tree, &MockEosCodec).expect("lower eos");
    assert_all!(
        consumed.is_consumed(host_id),
        ResidualConfig::default().is_empty(),
        plat_res.is_empty(),
        vlan.is_active(),
        !lowered_eos.residual.is_empty(),
    );
    assert_eqs!(
        consumed.consumed_count() => 1,
        plat_res.source_platform => Some(Platform::AristaEos),
        vlan.id => 42,
        NeutralDeviceConfig::new(NeutralConfig::new(), plat_res).residual.source_platform => Some(Platform::AristaEos),
        SecretValue::from("abc") => SecretValue::from("abc".to_string()),
    );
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
    use hier_config_ir::{BgpProcess, NetworkObjectGroup, OspfProcess, ZonePolicyRule};

    let mut cfg = NeutralConfig::new();
    let mut iface = NeutralInterface::new("GigabitEthernet0/1");
    iface.l3_mut().ipv4_addresses = Vec::with_capacity(64);
    iface.l3_mut().ipv4_addresses.push(v4("10.0.0.1/24"));
    cfg.interfaces.insert(iface.name.to_string(), iface);

    let mut acl = IpAccessList {
        name: "EDGE_IN".to_string(),
        lines: Vec::with_capacity(128),
    };
    let mut line = AclLine {
        sequence: Some(10),
        protocol: IpProtocol::Tcp,
        src_ports: Vec::with_capacity(32),
        dst_ports: Vec::with_capacity(32),
        ..AclLine::new(AclAction::Permit)
    };
    line.dst_ports.push(PortRange::single(443));
    acl.lines.push(line);
    cfg.security_mut().ipv4_acls.insert(acl.name.clone(), acl);

    let mut og = NetworkObjectGroup::new("RFC1918");
    og.push_prefix(v4("10.0.0.0/8"));
    og.extra_mut().extra_prefixes = Vec::with_capacity(64);
    og.push_prefix(v4("10.1.0.0/16"));
    og.extra_mut().nested_groups = Vec::with_capacity(16);
    cfg.security_mut()
        .network_object_groups
        .insert(og.name.to_string(), Arc::new(og));

    let mut rp = RoutePolicy {
        name: "RM_IN".to_string(),
        statements: Vec::with_capacity(32),
    };
    let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    stmt.match_prefix_lists = Vec::with_capacity(16);
    stmt.match_prefix_lists.push("PL_A".to_string());
    rp.statements.push(stmt);
    cfg.policy_mut().route_policies.insert(rp.name.clone(), rp);

    cfg.routing_mut().static_routes = Vec::with_capacity(128);
    cfg.routing_mut().static_routes.push(StaticRoute {
        vrf: "default".to_string(),
        prefix: pfx("0.0.0.0/0"),
        next_hop: StaticRouteNextHop::Discard,
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });

    cfg.routing_mut().bgp_processes = Vec::with_capacity(16);
    let mut bgp = BgpProcess::new(65001);
    bgp.networks = Vec::with_capacity(64);
    cfg.routing_mut().bgp_processes.push(bgp);

    cfg.routing_mut().ospf_processes = Vec::with_capacity(16);
    let mut ospf = OspfProcess::new("1");
    ospf.networks = Vec::with_capacity(64);
    cfg.routing_mut().ospf_processes.push(ospf);

    let mut zp = Vec::with_capacity(64);
    let mut zrule = ZonePolicyRule::new("r1", AclAction::Permit);
    zrule.extras_mut().src_prefixes = Vec::with_capacity(32);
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
        sec.network_object_groups["RFC1918"]
            .extra
            .as_deref()
            .expect("extra")
            .extra_prefixes
            .capacity(),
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
        usize::from(sec.zone_policies[0].extras.is_some()),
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
        BgpNeighbor, BgpPeerGroup, BgpProcess, LoadBalancerPool, NacUserRole, NatDirection,
        NatKind, NatPool, NatRule, NetworkObjectGroup, PbrEntry, PbrPolicy, SecurityZone,
        ServiceObjectGroup, SwitchportNacPolicy, VirtualServer, VrfLeakConfig, ZonePolicyRule,
    };

    let mut cfg = NeutralConfig::new();

    // Active interface (including a shutdown interface!) referencing ACLs and PBR.
    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0").with_ingress_ipv4_acl("ACTIVE_ACL");
    gi0.security_mut().pbr_policy = Some("ACTIVE_PBR".to_string());
    gi0.protocols_mut().nac_policy = Some(SwitchportNacPolicy {
        dot1x_enabled: true,
        ..SwitchportNacPolicy::default()
    });
    cfg.interfaces.insert(gi0.name.to_string(), gi0);

    let mut shut_iface = NeutralInterface::new("GigabitEthernet0/1").with_enabled(false);
    shut_iface.security_mut().ingress_ipv6_acl = Some("SHUT_V6_ACL".to_string());
    cfg.interfaces
        .insert(shut_iface.name.to_string(), shut_iface);

    // Active & orphan ACLs + object groups.
    let sec = cfg.security_mut();
    sec.ipv4_acls.insert(
        "ACTIVE_ACL".to_string(),
        IpAccessList {
            name: "ACTIVE_ACL".to_string(),
            lines: vec![AclLine {
                sequence: Some(10),
                protocol: IpProtocol::Tcp,
                src_object_group: Some("NET_PARENT".to_string()),
                service_object_group: Some("SVC_PARENT".to_string()),
                ..AclLine::new(AclAction::Permit)
            }],
        },
    );
    sec.ipv4_acls.insert(
        "ORPHAN_ACL".to_string(),
        IpAccessList {
            name: "ORPHAN_ACL".to_string(),
            lines: vec![AclLine {
                sequence: Some(10),
                src_object_group: Some("ORPHAN_NET".to_string()),
                ..AclLine::new(AclAction::Deny)
            }],
        },
    );
    for name in ["PBR_ACL", "NAT_ACL", "VIP_ACL", "NAC_ACL"] {
        sec.ipv4_acls.insert(name.to_string(), empty_acl(name));
    }
    for name in ["SHUT_V6_ACL", "ORPHAN_V6_ACL"] {
        sec.ipv6_acls.insert(name.to_string(), empty_v6_acl(name));
    }

    let net_parent = NetworkObjectGroup::new("NET_PARENT").with_nested_group("NET_CHILD");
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

    // NAT pools + rule, security zones + enabled/disabled ZonePolicyRules.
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
        sec.nat_pools.insert(
            name.to_string(),
            NatPool {
                name: name.to_string(),
                start_ip: start,
                end_ip: end,
                prefix_len: 24,
            },
        );
    }
    sec.nat_rules.push(NatRule {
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
    sec.security_zones
        .insert("trust".to_string(), SecurityZone::new("trust"));
    sec.zone_policies.push(Arc::new(
        ZonePolicyRule::new("FW_ENABLED", AclAction::Permit)
            .with_src_zone("trust")
            .with_src_object_group("FW_ACTIVE_NET")
            .with_application("FW_ACTIVE_SVC")
            .with_enabled(true),
    ));
    sec.zone_policies.push(Arc::new(
        ZonePolicyRule::new("FW_DISABLED", AclAction::Permit)
            .with_src_zone("trust")
            .with_src_object_group("FW_DISABLED_NET")
            .with_enabled(false),
    ));

    // PBR -> ACL.
    let mut active_pbr = PbrPolicy::new("ACTIVE_PBR");
    active_pbr.entries.push(PbrEntry {
        sequence: Some(10),
        match_acl: Some("PBR_ACL".to_string()),
        ..PbrEntry::default()
    });
    cfg.overlays_mut()
        .pbr_policies
        .insert("ACTIVE_PBR".to_string(), active_pbr);
    cfg.overlays_mut()
        .pbr_policies
        .insert("ORPHAN_PBR".to_string(), PbrPolicy::new("ORPHAN_PBR"));

    // BGP -> RoutePolicy -> call_policy -> PrefixList / CommunityList / AsPathAccessList.
    let mut bgp = BgpProcess::new(65001).with_neighbor(BgpNeighbor::new(ip4(192, 0, 2, 2)));
    let mut pg = BgpPeerGroup::new("EDGE");
    pg.import_policy = Some("RM_ROOT".to_string());
    bgp.peer_groups.insert(pg.name.clone(), pg);
    cfg.routing_mut().bgp_processes.push(bgp);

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

    let pol = cfg.policy_mut();
    let mut rm_root_stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
    rm_root_stmt.call_policy = Some("RM_CHILD".to_string());
    pol.route_policies.insert(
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
    pol.route_policies.insert(
        "RM_CHILD".to_string(),
        RoutePolicy {
            name: "RM_CHILD".to_string(),
            statements: vec![rm_child_stmt],
        },
    );
    for name in ["RM_LEAK", "RM_RIB", "RM_ORPHAN"] {
        pol.route_policies.insert(
            name.to_string(),
            RoutePolicy {
                name: name.to_string(),
                statements: Vec::new(),
            },
        );
    }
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

    // VIP -> LbPool + source_filter_acl; NAC user role -> ACL.
    let svc = cfg.services_mut();
    for name in ["WEB_POOL", "ORPHAN_POOL"] {
        svc.lb_pools
            .insert(name.to_string(), LoadBalancerPool::new(name));
    }
    let mut vip = VirtualServer::new("WEB_VIP", ip4(203, 0, 113, 50), "WEB_POOL");
    vip.source_filter_acl = Some("VIP_ACL".to_string());
    svc.virtual_servers.insert(vip.name.clone(), vip);

    let mut role = NacUserRole::new("CORP_ROLE");
    role.policy = Some("NAC_ACL".to_string());
    svc.nac_user_roles.insert(role.name.clone(), role);

    cfg
}

#[test]
fn compute_active_structure_closure_and_prune_unreachable() {
    let mut cfg = build_mixed_active_and_orphan_config();
    let junos_ext = junos_rib_ext();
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
        let id = sid(kind, name);
        assert!(active.contains(&id), "missing active {id:?}");
    }
    for (kind, name) in [
        (StructureKind::Ipv4Acl, "ORPHAN_ACL"),
        (StructureKind::NetworkObjectGroup, "FW_DISABLED_NET"),
        (StructureKind::FirewallPolicy, "FW_DISABLED"),
    ] {
        let id = sid(kind, name);
        assert!(!active.contains(&id), "unexpected active {id:?}");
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
    assert_eqs!(
        pruned => expected_pruned,
        cfg.dormant_structures.as_deref() => Some(&expected_pruned),
        cfg.zone_policies().len() => 1,
        cfg.zone_policies()[0].name => "FW_ENABLED",
    );
    assert_all!(
        cfg.ipv4_acls()
            .is_some_and(|m| m.contains_key("ACTIVE_ACL")),
        !cfg.ipv4_acls()
            .is_some_and(|m| m.contains_key("ORPHAN_ACL")),
    );
}

#[test]
fn active_structure_closure_handles_cycles_in_nested_groups_and_route_policies() {
    use hier_config_ir::{BgpPeerGroup, BgpProcess, NetworkObjectGroup, ServiceObjectGroup};

    let mut cfg = NeutralConfig::new()
        .with_interface(NeutralInterface::new("Ethernet1").with_ingress_ipv4_acl("CYCLE_ACL"));

    let sec = cfg.security_mut();
    sec.ipv4_acls.insert(
        "CYCLE_ACL".to_string(),
        IpAccessList {
            name: "CYCLE_ACL".to_string(),
            lines: vec![AclLine {
                sequence: Some(10),
                src_object_group: Some("G_A".to_string()),
                service_object_group: Some("S_SELF".to_string()),
                ..AclLine::new(AclAction::Permit)
            }],
        },
    );
    // Mutual cycle: G_A -> G_B -> G_A
    for (name, child) in [("G_A", "G_B"), ("G_B", "G_A")] {
        let g = NetworkObjectGroup::new(name).with_nested_group(child);
        sec.network_object_groups
            .insert(name.to_string(), Arc::new(g));
    }
    // Self-cycle: S_SELF -> S_SELF
    let mut s_self = ServiceObjectGroup::new("S_SELF");
    s_self.nested_groups.push("S_SELF".to_string());
    sec.service_object_groups
        .insert("S_SELF".to_string(), Arc::new(s_self));

    // Route-policy call cycle: RP_A -> RP_B -> RP_A
    let mut bgp = BgpProcess::new(65001);
    let mut pg = BgpPeerGroup::new("PEERS");
    pg.export_policy = Some("RP_A".to_string());
    bgp.peer_groups.insert(pg.name.clone(), pg);
    cfg.routing_mut().bgp_processes.push(bgp);

    for (name, callee) in [("RP_A", "RP_B"), ("RP_B", "RP_A")] {
        let mut stmt = RoutePolicyStatement::new(RoutePolicyAction::Permit);
        stmt.call_policy = Some(callee.to_string());
        cfg.policy_mut().route_policies.insert(
            name.to_string(),
            RoutePolicy {
                name: name.to_string(),
                statements: vec![stmt],
            },
        );
    }

    let junos_ext = junos_rib_ext();
    let active = cfg.compute_active_structure_closure_with_ext(Some(&junos_ext));
    for (kind, name) in [
        (StructureKind::NetworkObjectGroup, "G_A"),
        (StructureKind::NetworkObjectGroup, "G_B"),
        (StructureKind::ServiceObjectGroup, "S_SELF"),
        (StructureKind::RoutePolicy, "RP_A"),
        (StructureKind::RoutePolicy, "RP_B"),
    ] {
        assert!(active.contains(&sid(kind, name)), "missing {kind:?}:{name}");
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

    let host_id = child_by_text(&tree, tree.root, "hostname rtr-1");
    let acl_id = child_by_text(&tree, tree.root, "ip access-list extended ORPHAN_ACL");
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

    let res_acl_id = child_by_text(
        &residual.tree,
        residual.tree.root,
        "ip access-list extended ORPHAN_ACL",
    );
    let res_leaf_id = child_by_text(&residual.tree, res_acl_id, "10 permit tcp any any eq 443");
    let res_snmp_id = child_by_text(
        &residual.tree,
        residual.tree.root,
        "snmp-server community public RO",
    );
    assert_all!(
        residual.is_dormant_lineage(res_acl_id),
        residual.is_dormant_lineage(res_leaf_id),
        !residual.is_dormant_lineage(res_snmp_id),
        !residual.is_dormant_lineage(residual.tree.root),
    );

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
                model.interfaces.insert(iface.name.to_string(), iface);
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
                consumed.record_definition(sid, top_id);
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
    assert_all!(
        full.neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("USED_ACL")),
        full.neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("ORPHAN_ACL")),
        full.neutral.dormant_structures.is_none(),
        full.residual.dormant_roots.is_empty(),
        active_only
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("USED_ACL")),
        !active_only
            .neutral
            .ipv4_acls()
            .is_some_and(|m| m.contains_key("ORPHAN_ACL")),
    );
    assert_eqs!(
        active_only.neutral.dormant_structures.as_deref()
            => Some(&BTreeSet::from([sid(StructureKind::Ipv4Acl, "ORPHAN_ACL")])),
        active_only.residual.dormant_roots.len() => 1,
    );

    let orphan_res_id = child_by_text(
        &active_only.residual.tree,
        active_only.residual.tree.root,
        "ip access-list extended ORPHAN_ACL",
    );
    let snmp_res_id = child_by_text(
        &active_only.residual.tree,
        active_only.residual.tree.root,
        "snmp-server location Lab",
    );
    assert_all!(
        active_only.residual.is_dormant_lineage(orphan_res_id),
        !active_only.residual.is_dormant_lineage(snmp_res_id),
    );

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

#[test]
fn interface_is_enabled_respects_deactivated_and_lowering_options_retain_residual() {
    use hier_config_ir::{LoweringMode, LoweringOptions, lower_tree_with_codec_opts};

    let mut iface = NeutralInterface::new("ge-0/0/1");
    assert!(iface.is_enabled());
    iface.services_mut().deactivated = true;
    assert!(
        !iface.is_enabled(),
        "deactivated interface must report is_enabled() == false"
    );
    assert_eq!(iface.enabled, None);

    assert!(LoweringOptions::default().retain_residual);
    assert!(LoweringOptions::full().retain_residual);
    assert!(LoweringOptions::active_only().retain_residual);
    assert!(LoweringOptions::forwarding_only().retain_residual);
    assert!(
        !LoweringOptions::full()
            .with_retain_residual(false)
            .retain_residual
    );
    let des: LoweringOptions = serde_json::from_str("{}").expect("serde default");
    assert_eq!(des.mode, LoweringMode::Full);
    assert!(des.retain_residual);

    let text = "\
ip access-list extended USED_ACL
 10 permit ip any any
unmodeled vendor command foo bar
";
    let tree = Tree::from_str(Platform::CiscoIos, text).expect("parse tree");
    let with_res = lower_tree_with_codec_opts(&tree, &MockPolicyCodec, LoweringOptions::full())
        .expect("with_res");
    assert!(!with_res.residual.is_empty());

    let no_res = lower_tree_with_codec_opts(
        &tree,
        &MockPolicyCodec,
        LoweringOptions::full().with_retain_residual(false),
    )
    .expect("no_res");
    assert!(no_res.residual.is_empty());
    assert_eq!(no_res.neutral, with_res.neutral);
}

// =========================================================================
// Milestone C: NeutralConfig::merge, semantic_diff, and JSON Schema v1
// =========================================================================

#[test]
fn neutral_config_merge_identity_associativity_and_arc_sharing() {
    use hier_config_ir::{ListMergePolicy, ManagementConfig, MergeOptions};

    // Layer 1: global fabric baseline
    let mut fabric = NeutralConfig::default()
        .with_hostname("fabric-default")
        .with_vrf(NeutralVrf::new("CORP").with_route_distinguisher("65000:10"));
    fabric.policy_mut().prefix_lists.insert(
        "FABRIC_LOOPBACKS".to_string(),
        PrefixList {
            name: "FABRIC_LOOPBACKS".to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: pfx("10.255.0.0/16"),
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
    assert_eqs!(
        fabric.merge(&NeutralConfig::default()) => fabric,
        NeutralConfig::default().merge(&fabric) => fabric,
    );

    // Layer 2: pod overlay
    let mut pod = NeutralConfig::default()
        .with_vlan(NeutralVlan::new(100))
        .with_vrf(NeutralVrf::new("CORP").with_description("Pod-1 Corp VRF"))
        .with_interface(
            NeutralInterface::new("Ethernet1")
                .with_mtu(9214)
                .with_vrf("CORP")
                .with_ipv4_address(v4("10.1.0.1/31")),
        );
    pod.custom_mut()
        .insert("avd".to_string(), serde_json::json!({"pod": "pod1"}));

    // Arc::ptr_eq fast path: unchanged policy & management share the exact same Arc allocation
    let fabric_plus_pod = fabric.merge(&pod);
    assert_all!(
        Arc::ptr_eq(&fabric_plus_pod.policy, &fabric.policy),
        Arc::ptr_eq(
            fabric_plus_pod.management.as_ref().expect("mgmt"),
            fabric.management.as_ref().expect("mgmt"),
        ),
    );
    assert_eq!(
        fabric_plus_pod.custom.as_deref().and_then(|c| c.get("avd")),
        Some(&serde_json::json!({"fabric": "dc1", "bgp_as_range": "65000-65099", "pod": "pod1"})),
    );

    // Layer 3: leaf overlay
    let leaf = NeutralConfig::default()
        .with_hostname("leaf-01")
        .with_interface(
            NeutralInterface::new("Ethernet1")
                .with_description("to-spine-01")
                .with_ipv4_address(v4("10.1.0.3/31")),
        );

    // Associativity: (fabric ⊕ pod) ⊕ leaf == fabric ⊕ (pod ⊕ leaf)
    let left_assoc = fabric.merge(&pod).merge(&leaf);
    let right_assoc = fabric.merge(&pod.merge(&leaf));
    let replaced = fabric.merge(&pod).merge_with_opts(
        &leaf,
        MergeOptions::with_list_policy(ListMergePolicy::Replace),
    );
    assert_eqs!(
        left_assoc => right_assoc,
        left_assoc.hostname() => Some("leaf-01"),
        left_assoc.interfaces["Ethernet1"].mtu => Some(9214),
        left_assoc.interfaces["Ethernet1"].description() => Some("to-spine-01"),
        left_assoc.interfaces["Ethernet1"].ipv4_addresses().len() => 2,
        replaced.interfaces["Ethernet1"].ipv4_addresses().len() => 1,
        replaced.interfaces["Ethernet1"].ipv4_addresses()[0].to_string() => "10.1.0.3/31",
    );
}

#[test]
fn neutral_config_semantic_diff_domains_and_secret_redaction() {
    use hier_config_ir::ChangeKind;

    let mut base = NeutralConfig::default()
        .with_hostname("leaf-01")
        .with_interface(NeutralInterface::new("Ethernet1").with_mtu(1500));
    base.secrets_mut()
        .insert("bgp_md5".to_string(), SecretValue::new("old-secret-123"));

    // Same semantic intent with different bookkeeping structures => empty diff
    let mut same = base.clone();
    same.dormant_structures_mut()
        .insert(sid(StructureKind::Ipv4Acl, "UNUSED_ACL"));
    assert!(base.semantic_diff(&same).is_empty());

    // Target modifies MTU, adds Loopback0, rotates secret
    let mut target = base
        .clone()
        .with_interface(NeutralInterface::new("Loopback0").with_ipv4_address(v4("10.255.0.1/32")));
    target.interfaces.get_mut("Ethernet1").expect("eth1").mtu = Some(9214);
    target
        .secrets_mut()
        .insert("bgp_md5".to_string(), SecretValue::new("new-secret-456"));

    // Default semantic_diff redacts secrets
    let diff = base.semantic_diff(&target);
    let iface_diffs = diff.by_domain("interfaces");
    assert_all!(
        !diff.is_empty(),
        iface_diffs
            .iter()
            .any(|e| e.path == "interfaces.Ethernet1.mtu"
                && e.change_kind == ChangeKind::Modified
                && e.before == Some(serde_json::json!(1500))
                && e.after == Some(serde_json::json!(9214))),
        iface_diffs
            .iter()
            .any(|e| e.path == "interfaces.Loopback0" && e.change_kind == ChangeKind::Added),
    );
    assert_eq!(diff.by_domain("secrets").len(), 0);

    // Explicit include_secrets=true surfaces the secret rotation
    let diff_with_secrets = base.semantic_diff_with_options(&target, true);
    let secret_diffs = diff_with_secrets.by_domain("secrets");
    assert_eqs!(
        secret_diffs.len() => 1,
        secret_diffs[0].path => "secrets.bgp_md5",
        secret_diffs[0].change_kind => ChangeKind::Modified,
        secret_diffs[0].before => Some(serde_json::json!("old-secret-123")),
        secret_diffs[0].after => Some(serde_json::json!("new-secret-456")),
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
        BgpNeighbor, BgpProcess, InterfaceServicesConfig, MulticastConfig, OspfProcess,
        VrfMulticastConfig,
    };

    // 1. Tri-state Option<bool> enabled/active preserves disabled base under partial overlay.
    let mut base_eth1 = NeutralInterface::new("Ethernet1")
        .with_enabled(false)
        .with_mtu(1500);
    base_eth1.protocols_mut().fhrp_groups.push(fhrp_group(
        FhrpProtocol::Vrrp,
        10,
        ip4(10, 0, 10, 1),
        100,
        false,
    ));
    base_eth1.services_mut().speed = Some("10000".to_string());

    let mut base_vlan = NeutralVlan::new(100);
    base_vlan.active = Some(false);
    base_vlan.name = Some("OLD".to_string());

    let mut n1 = BgpNeighbor::new(ip4(10, 0, 0, 1));
    n1.remote_as = Some(65002);
    let mut base_ospf = OspfProcess::new("1");
    base_ospf.router_id = Some(Ipv4Addr::new(1, 1, 1, 1));

    let mut base = NeutralConfig::new()
        .with_interface(base_eth1)
        .with_vlan(base_vlan)
        .with_bgp_process(BgpProcess::new(65001).with_neighbor(n1));
    base.routing_mut().ospf_processes.push(base_ospf);
    let mut base_mc = MulticastConfig::default();
    base_mc.vrfs.insert(
        DEFAULT_VRF.to_string(),
        VrfMulticastConfig {
            enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    base.routing_mut().multicast = Some(Box::new(base_mc));

    // Partial overlay: sets description & adds second BGP neighbor & enables preempt on VRRP 10
    let mut ov_eth1 = NeutralInterface::new("Ethernet1").with_description("Overlay desc");
    ov_eth1.protocols_mut().fhrp_groups.push(fhrp_group(
        FhrpProtocol::Vrrp,
        10,
        ip4(10, 0, 10, 1),
        120,
        true,
    ));
    ov_eth1.services = Some(Arc::new(InterfaceServicesConfig {
        voice_vlan: Some(200),
        ..InterfaceServicesConfig::default()
    }));

    let mut ov_vlan = NeutralVlan::new(100);
    ov_vlan.name = Some("NEW".to_string());
    let mut n2 = BgpNeighbor::new(ip4(10, 0, 0, 2));
    n2.remote_as = Some(65003);
    let mut ov_ospf = OspfProcess::new("1");
    ov_ospf.redistribute_connected = true;

    let mut overlay = NeutralConfig::new()
        .with_interface(ov_eth1)
        .with_vlan(ov_vlan)
        .with_bgp_process(BgpProcess::new(65001).with_neighbor(n2));
    overlay.routing_mut().ospf_processes.push(ov_ospf);
    let mut ov_mc = MulticastConfig::default();
    ov_mc.vrfs.insert(
        DEFAULT_VRF.to_string(),
        VrfMulticastConfig {
            ssm_enabled: true,
            ..VrfMulticastConfig::default()
        },
    );
    overlay.routing_mut().multicast = Some(Box::new(ov_mc));

    let merged = base.merge(&overlay);

    // Base disabled state MUST NOT be silently un-shut by partial overlay!
    let m_eth1 = &merged.interfaces["Ethernet1"];
    let m_vlan = &merged.vlans().expect("vlans")[&100];
    let m_mc = &merged.routing.multicast.as_deref().expect("mcast").vrfs[DEFAULT_VRF];
    assert_all!(
        !m_eth1.is_enabled(),
        m_eth1.fhrp_groups()[0].preempt,
        !m_vlan.is_active(),
        merged.routing.ospf_processes[0].redistribute_connected,
        m_mc.enabled,
        m_mc.ssm_enabled,
    );
    assert_eqs!(
        m_eth1.description() => Some("Overlay desc"),
        m_eth1.mtu => Some(1500),
        m_eth1.fhrp_groups().len() => 1,
        m_eth1.fhrp_groups()[0].priority => 120,
        m_eth1.services().and_then(|s| s.speed.as_deref()) => Some("10000"),
        m_eth1.services().and_then(|s| s.voice_vlan) => Some(200),
        m_vlan.name.as_deref() => Some("NEW"),
        merged.routing.bgp_processes.len() => 1,
        merged.routing.bgp_processes[0].neighbors.len() => 2,
        merged.routing.ospf_processes.len() => 1,
        merged.routing.ospf_processes[0].router_id => Some(Ipv4Addr::new(1, 1, 1, 1)),
    );

    // Keyed semantic_diff reports exact element-level delta for BGP neighbor & FHRP group.
    let diff = base.semantic_diff(&merged);
    for expected_path in [
        "routing.bgp_processes[default:65001].neighbors.10.0.0.2",
        "interfaces.Ethernet1.protocols.fhrp_groups[vrrp:10].priority",
    ] {
        assert!(
            diff.entries.iter().any(|e| e.path == expected_path),
            "expected keyed diff {expected_path}, got: {:?}",
            diff.entries.iter().map(|e| &e.path).collect::<Vec<_>>()
        );
    }
}

#[test]
fn wave_b_cohesion_fhrp_auth_redaction_and_ipv4_ipv6_symmetry() {
    use hier_config_ir::{
        AclEntry, BgpIpv6Neighbor, BgpNeighbor, InterfaceConfig, Ipv6AclLine, PimMode,
    };

    // 1. FHRP ActiveGateway + SecretValue auth redaction
    let mut cfg = NeutralConfig::new();
    let mut vlan10 = InterfaceConfig::new("Vlan10");
    let mut ag = fhrp_group(
        FhrpProtocol::ActiveGateway,
        0,
        ip4(192, 0, 2, 254),
        100,
        false,
    );
    ag.virtual_mac = Some("00:00:5e:00:53:01".to_string());
    ag.auth = Some(SecretValue::new("super-secret-hsrp-key"));
    vlan10.protocols_mut().fhrp_groups.push(ag);
    vlan10.services_mut().loop_protect = true;
    cfg.interfaces.insert("Vlan10".to_string(), vlan10);

    let mc_if = cfg.multicast_mut().interface_mut("Vlan10");
    mc_if.pim_mode = Some(PimMode::Sparse);
    mc_if.pim_local_interface = Some("Loopback0".to_string());
    mc_if.igmp_enabled = true;

    let json = serde_json::to_string(&cfg).expect("serialize");
    assert_all!(
        !json.contains("super-secret-hsrp-key"),
        json.contains("\"active_gateway\""),
    );

    // 2. Ring 2 VendorExtension interface extra_flags / extra_kv
    let mut ve = VendorExtension::for_platform(Platform::CiscoNxos);
    ve.data_mut()
        .interface_extra_kv
        .entry("Ethernet1/1".to_string())
        .or_default()
        .insert("fex associate".to_string(), "101".to_string());
    assert!(!ve.data().is_empty());

    // 3. Generic AclEntry<P> IPv4/IPv6 symmetry
    let v4_entry: AclEntry<Ipv4Prefix> = AclLine {
        sequence: Some(10),
        protocol: IpProtocol::Tcp,
        src_prefix: Some(v4("10.0.0.0/8")),
        ..AclLine::new(AclAction::Permit)
    };
    let v6_entry: AclEntry<Ipv6Prefix> = Ipv6AclLine {
        sequence: Some(10),
        protocol: IpProtocol::Tcp,
        src_prefix: Some(v6("2001:db8::/32")),
        ..Ipv6AclLine::new(AclAction::Permit)
    };

    // 4. Multi-AF BgpNeighbor -> BgpIpv6Neighbor symmetry
    let mut v6_peer = BgpNeighbor::new(IpAddr::V6(v6_addr("2001:db8::1")));
    v6_peer.remote_as = Some(65002);
    v6_peer.route_reflector_client = true;
    v6_peer.send_community = true;
    v6_peer.weight = Some(200);
    let converted = BgpIpv6Neighbor::from_bgp_neighbor(&v6_peer).expect("ipv6 peer");
    assert_all!(converted.route_reflector_client, converted.send_community);
    assert_eqs!(
        v4_entry.sequence => v6_entry.sequence,
        v4_entry.action => v6_entry.action,
        converted.peer_ip => v6_addr("2001:db8::1"),
        converted.weight => Some(200),
    );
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

    assert_eqs!(
        cfg.hostname() => Some("leaf-01"),
        cfg.vrfs["CORP"].route_distinguisher.as_deref() => Some("65001:10"),
        cfg.interfaces["Ethernet1"].mtu => Some(9214),
        cfg.interfaces["Ethernet1"].vrf() => Some("CORP"),
        cfg.routing.bgp_processes.len() => 1,
        cfg.routing.bgp_processes[0].maximum_paths => Some(4),
    );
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
        NeutralVlan, OspfArea, OspfProcess, QosClassMap, QosClassMatchClause, QosMatchCriterion,
        SwitchportMode,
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
    let mut eth1 = InterfaceConfig::new("Ethernet1").with_ipv4_address(v4("10.1.0.1/24"));
    eth1.l2_mut().mode = Some(SwitchportMode::Access);
    eth1.l2_mut().access_vlan = Some(0);
    eth1.bundle_id = Some(Box::new("Ethernet1".to_string()));
    let mut eth2 = InterfaceConfig::new("Ethernet2").with_ipv4_address(v4("10.1.0.2/24"));
    eth2.bundle_id = Some(Box::new("Port-Channel99".to_string()));
    let mut eth3 = InterfaceConfig::new("Ethernet3");
    eth3.l3_mut().unnumbered_donor = Some("Ethernet4".to_string());
    let mut eth4 = InterfaceConfig::new("Ethernet4");
    eth4.l3_mut().unnumbered_donor = Some("Ethernet3".to_string());
    let mut nbr = BgpNeighbor::new(ip4(10, 2, 0, 1));
    nbr.remote_as = Some(0);

    let mut cfg = NeutralConfig::new()
        .with_vlan(NeutralVlan::new(0))
        .with_vlan(NeutralVlan::new(4095))
        .with_interface(eth1)
        .with_interface(eth2)
        .with_interface(eth3)
        .with_interface(eth4)
        .with_interface(InterfaceConfig::new("Ethernet5").with_ingress_ipv4_acl("MISSING_ACL"))
        .with_bgp_process(BgpProcess::new(65001).with_neighbor(nbr));

    let mut acl = empty_acl("BAD_ACL");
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

    let mut ospf = OspfProcess::new("1");
    ospf.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: true,
            nssa: true,
        },
    );
    cfg.routing_mut().ospf_processes.push(ospf);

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
    pod.routing_mut().bgp_processes.push(bgp_pod);

    let mut ospf_pod = OspfProcess::new("1");
    ospf_pod.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: true,
            nssa: false,
        },
    );
    pod.routing_mut().ospf_processes.push(ospf_pod);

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
    leaf.routing_mut().bgp_processes.push(bgp_leaf);

    let mut ospf_leaf = OspfProcess::new("1");
    ospf_leaf.areas.insert(
        10,
        OspfArea {
            id: 10,
            stub: false,
            nssa: false,
        },
    );
    leaf.routing_mut().ospf_processes.push(ospf_leaf);

    // 1. Deep sub-entity merge preserves pod fields while applying leaf additions.
    let merged = pod.merge(&leaf);
    let m_bgp = &merged.routing.bgp_processes[0];
    let m_nbr = &m_bgp.neighbors[&peer_ip];
    let m_pg = &m_bgp.peer_groups["SPINE"];
    let m_if_nbr = &m_bgp.interface_neighbors["Ethernet1"];
    let m_v6 = m_bgp
        .ipv6_unicast
        .as_ref()
        .expect("ipv6_unicast")
        .neighbor(v6_peer)
        .expect("v6 peer");
    assert_all!(
        m_pg.send_community,
        m_if_nbr.extended_nexthop,
        m_v6.send_community,
        merged.routing.ospf_processes[0].areas[&10].stub,
    );
    assert_eqs!(
        m_nbr.remote_as => Some(65000),
        m_nbr.peer_group.as_deref() => Some("SPINE"),
        m_nbr.ebgp_multihop => Some(2),
        m_nbr.description.as_deref() => Some("spine-01"),
        m_nbr.import_policy.as_deref() => Some("LEAF_IN"),
        m_pg.remote_as => Some(65000),
        m_pg.description.as_deref() => Some("spine-group"),
        m_if_nbr.peer_group.as_deref() => Some("SPINE"),
        m_if_nbr.remote_as => Some(65000),
        m_v6.import_policy.as_deref() => Some("V6_IN"),
    );

    // 2. Identity & associativity laws.
    let mut nbr_rack = BgpNeighbor::new(peer_ip);
    nbr_rack.export_policy = Some("RACK_OUT".to_string());
    let rack =
        NeutralConfig::new().with_bgp_process(BgpProcess::new(65001).with_neighbor(nbr_rack));
    assert_eqs!(
        pod.merge(&NeutralConfig::default()) => pod,
        NeutralConfig::default().merge(&pod) => pod,
        pod.merge(&leaf).merge(&rack) => pod.merge(&leaf.merge(&rack)),
    );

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
    assert_all!(
        !pruned.interfaces.contains_key("Ethernet9"),
        !pruned.vrfs.contains_key("CORP"),
        pruned
            .vlans()
            .is_some_and(|v| !v.contains_key(&200) && v.contains_key(&100)),
        !pruned.routing.bgp_processes[0]
            .neighbors
            .contains_key(&peer_ip2),
        !pruned.routing.bgp_processes[0].multipath_relax,
        !pruned.interfaces["Ethernet1"]
            .l3
            .as_deref()
            .expect("l3")
            .local_proxy_arp,
        !pruned.interfaces["Ethernet1"]
            .services
            .as_deref()
            .expect("svc")
            .loop_protect,
        !pruned.interfaces["Ethernet1"].fhrp_groups()[0].preempt,
    );
}

#[test]
#[allow(clippy::too_many_lines)]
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
    let sw = cfg.switching.as_deref().expect("switching");
    let sec = cfg.security.as_deref().expect("security");
    let ov = cfg.overlays.as_deref().expect("overlays");
    let svc = cfg.services.as_deref().expect("services");
    for (actual, expected) in [
        (cfg.interfaces["Ethernet1"].name.as_str(), "Ethernet1"),
        (cfg.vrfs["PROD"].name.as_str(), "PROD"),
        (sec.ipv4_acls["EDGE_IN"].name.as_str(), "EDGE_IN"),
        (sec.ipv6_acls["EDGE_V6"].name.as_str(), "EDGE_V6"),
        (
            sec.network_object_groups["CORP_NETS"].name.as_str(),
            "CORP_NETS",
        ),
        (
            sec.service_object_groups["WEB_PORTS"].name.as_str(),
            "WEB_PORTS",
        ),
        (sec.nat_pools["SNAT1"].name.as_str(), "SNAT1"),
        (sec.security_zones["trust"].name.as_str(), "trust"),
        (sec.application_groups["APPS"].name.as_str(), "APPS"),
        (sec.webfilter_profiles["CORP_WEB"].name.as_str(), "CORP_WEB"),
        (cfg.policy.prefix_lists["PL1"].name.as_str(), "PL1"),
        (cfg.policy.community_lists["CL1"].name.as_str(), "CL1"),
        (cfg.policy.as_path_lists["AS1"].name.as_str(), "AS1"),
        (cfg.policy.route_policies["RM1"].name.as_str(), "RM1"),
        (cfg.policy.route_conditions["COND1"].name.as_str(), "COND1"),
        (ov.pbr_policies["PBR1"].name.as_str(), "PBR1"),
        (svc.lb_pools["POOL1"].name.as_str(), "POOL1"),
        (svc.virtual_servers["VS1"].name.as_str(), "VS1"),
        (svc.qos_class_maps["VOICE"].name.as_str(), "VOICE"),
        (svc.nac_user_roles["STAFF"].name.as_str(), "STAFF"),
        (cfg.routing.bfd_profiles["FAST"].name.as_str(), "FAST"),
    ] {
        assert_eq!(actual, expected);
    }
    assert_eqs!(
        cfg.interfaces["Ethernet1"].mtu => Some(9000),
        sw.vlans[&100].id => 100,
        sw.vlans[&100].name.as_deref() => Some("USERS"),
        ov.vxlan_vnis[&10100].vni => 10100,
        cfg.routing.track_objects[&10].id => 10,
    );
}

#[test]
fn map_key_auto_hydration_rejects_mismatched_inner_keys() {
    for (raw, outer, inner) in [
        (
            r#"{"interfaces": {"Ethernet1": {"name": "Ethernet2"}}}"#,
            "Ethernet1",
            "Ethernet2",
        ),
        (
            r#"{"switching": {"vlans": {"100": {"id": 200}}}}"#,
            "100",
            "200",
        ),
        (
            r#"{"security": {"ipv4_acls": {"EDGE_IN": {"name": "OTHER"}}}}"#,
            "EDGE_IN",
            "OTHER",
        ),
    ] {
        let msg = serde_json::from_str::<NeutralConfig>(raw)
            .expect_err("mismatched inner key must fail")
            .to_string();
        assert!(
            msg.contains(outer) && msg.contains(inner),
            "expected {outer}/{inner} in: {msg}"
        );
    }
}

#[test]
fn milestone_b_tristate_bgp_enabled_and_canonical_policy_aliases() {
    use hier_config_ir::{BgpIpv6Neighbor, BgpNeighbor, BgpProcess};
    let peer_ip = ip4(10, 0, 0, 1);
    let bgp_cfg = |f: fn(&mut BgpNeighbor)| {
        let mut n = BgpNeighbor::new(peer_ip);
        f(&mut n);
        NeutralConfig::new().with_bgp_process(BgpProcess::new(65001).with_neighbor(n))
    };

    let base = bgp_cfg(|n| {
        n.remote_as = Some(65000);
        n.enabled = Some(false);
    });
    // Overlay omitting `enabled` (None) preserves `Some(false)` from base.
    let overlay_omit = bgp_cfg(|n| n.description = Some("kept-shutdown".to_string()));
    let merged_still_down = base.merge(&overlay_omit);
    let n_down = &merged_still_down.routing.bgp_processes[0].neighbors[&peer_ip];

    // Child overlay setting `enabled: Some(true)` re-enables the peer.
    let merged_up = base.merge(&bgp_cfg(|n| n.enabled = Some(true)));
    let n_up = &merged_up.routing.bgp_processes[0].neighbors[&peer_ip];

    // Canonical `import_policy`/`export_policy` + legacy `route_policy_in`/`route_policy_out` aliases.
    let v6_from_alias: BgpIpv6Neighbor = serde_json::from_str(
        r#"{"peer_ip": "2001:db8::1", "route_policy_in": "LEGACY_IN", "route_policy_out": "LEGACY_OUT"}"#,
    )
    .expect("v6 alias deserialization");
    let v6_json = serde_json::to_string(&v6_from_alias).expect("v6 serialize");
    let v4_from_alias: BgpNeighbor = serde_json::from_str(
        r#"{"peer_ip": "10.0.0.1", "route_policy_in": "V4_IN", "route_policy_out": "V4_OUT"}"#,
    )
    .expect("v4 alias deserialization");

    assert_all!(
        !n_down.is_enabled(),
        n_up.is_enabled(),
        v6_json.contains("\"import_policy\":\"LEGACY_IN\""),
        v6_json.contains("\"export_policy\":\"LEGACY_OUT\""),
        !v6_json.contains("route_policy_in"),
    );
    assert_eqs!(
        n_down.enabled => Some(false),
        n_down.description.as_deref() => Some("kept-shutdown"),
        n_up.enabled => Some(true),
        v6_from_alias.import_policy.as_deref() => Some("LEGACY_IN"),
        v6_from_alias.export_policy.as_deref() => Some("LEGACY_OUT"),
        v4_from_alias.import_policy.as_deref() => Some("V4_IN"),
        v4_from_alias.export_policy.as_deref() => Some("V4_OUT"),
    );
}

#[test]
fn milestone_c_qos_policy_map_structure_graph_and_validation() {
    use hier_config_ir::{
        InterfaceConfig, QosClassMap, QosClassMatchMode, QosPolicyClass, QosPolicyMap,
        StructureGraph,
    };

    let mut cfg = NeutralConfig::new();
    let mut iface = InterfaceConfig::new("GigabitEthernet0/0");
    iface.services_mut().service_policy_out = Some("MISSING_PMAP".to_string());
    cfg.interfaces.insert(iface.name.to_string(), iface);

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
    let diags = cfg.validate();
    assert_all!(
        graph
            .undefined_references()
            .iter()
            .any(|r| r.target == sid(StructureKind::QosPolicyMap, "MISSING_PMAP")),
        graph
            .unused_structures(None)
            .contains(&sid(StructureKind::QosPolicyMap, "UNUSED_PMAP")),
        diags
            .iter()
            .any(|d| d.code == "undefined_reference" && d.message.contains("MISSING_PMAP")),
        has_diag(&diags, DiagnosticSeverity::Error, "invalid_dscp", None),
        has_diag(&diags, DiagnosticSeverity::Error, "invalid_cos", None),
    );
}

#[test]
fn milestone_d_production_validate_refinements() {
    use hier_config_ir::{InterfaceConfig, LabelBlock, MplsConfig};

    // 1. Shutdown interface IP overlap -> Warning ("overlapping_subnet_shutdown"),
    //    while two active interfaces -> Error ("overlapping_subnet").
    let mut suspended = NeutralVlan::new(200);
    suspended.active = Some(false);
    let mut sw_if = InterfaceConfig::new("Ethernet5");
    sw_if.l2_mut().access_vlan = Some(200);
    let mut member = InterfaceConfig::new("Ethernet6")
        .with_mtu(1500)
        .with_ipv4_address(v4("10.99.0.1/30"));
    member.bundle_id = Some(Box::new("Port-Channel1".to_string()));

    let mut cfg = NeutralConfig::new()
        .with_interface(InterfaceConfig::new("Ethernet1").with_ipv4_address(v4("10.0.1.1/24")))
        .with_interface(InterfaceConfig::new("Ethernet2").with_ipv4_address(v4("10.0.1.2/24")))
        .with_interface(
            InterfaceConfig::new("Ethernet3")
                .with_enabled(false)
                .with_ipv4_address(v4("10.0.2.1/24")),
        )
        .with_interface(InterfaceConfig::new("Ethernet4").with_ipv4_address(v4("10.0.2.2/24")))
        .with_vlan(suspended)
        .with_interface(sw_if)
        .with_interface(InterfaceConfig::new("Port-Channel1").with_mtu(9000))
        .with_interface(member);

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
    cfg.routing_mut().ospf_processes.push(ospf);

    let diags = cfg.validate();
    for (sev, code, needle) in [
        (
            DiagnosticSeverity::Error,
            "overlapping_subnet",
            Some("Ethernet1"),
        ),
        (
            DiagnosticSeverity::Warning,
            "overlapping_subnet_shutdown",
            Some("Ethernet3"),
        ),
        (DiagnosticSeverity::Warning, "suspended_vlan_assigned", None),
        (DiagnosticSeverity::Error, "lag_member_has_l3_address", None),
        (DiagnosticSeverity::Warning, "lag_member_mtu_mismatch", None),
        (DiagnosticSeverity::Error, "overlapping_srgb_srlb", None),
        (DiagnosticSeverity::Error, "invalid_mpls_label_block", None),
    ] {
        assert!(
            has_diag(&diags, sev, code, needle),
            "missing {sev:?} {code} {needle:?}"
        );
    }
}

#[test]
fn active_only_and_structure_graph_preserve_ipv6_acls_for_pbr_nat_and_virtual_server() {
    use hier_config_ir::{
        InterfaceConfig, Ipv6AccessList, Ipv6AclLine, LoadBalancerPool, NatDirection, NatKind,
        NatRule, PbrEntry, PbrPolicy, PoolMember, StructureGraph, VirtualServer,
    };

    let v6_acl = |name: &str| Ipv6AccessList {
        name: name.to_string(),
        lines: vec![Ipv6AclLine::new(AclAction::Permit)],
    };

    let mut iface = InterfaceConfig::new("Ethernet1").with_ipv6_address(v6("2001:db8:1::1/64"));
    iface.security_mut().pbr_policy = Some("PBR_V6".to_string());

    let mut cfg = NeutralConfig::new().with_interface(iface);
    for name in ["PBR_V6_ACL", "NAT_V6_ACL", "VS_V6_ACL", "ORPHAN_V6_ACL"] {
        cfg.security_mut()
            .ipv6_acls
            .insert(name.to_string(), v6_acl(name));
    }

    let mut pbr = PbrPolicy::new("PBR_V6");
    pbr.entries.push(PbrEntry {
        sequence: Some(10),
        match_acl: Some("PBR_V6_ACL".to_string()),
        set_next_hop: Some("2001:db8:1::2".parse().expect("v6 nh")),
        ..PbrEntry::default()
    });
    cfg.overlays_mut()
        .pbr_policies
        .insert("PBR_V6".to_string(), pbr);

    cfg.security_mut().nat_rules.push(NatRule {
        name: "nat66-src".to_string(),
        direction: NatDirection::Source,
        kind: NatKind::Static,
        match_acl: Some("NAT_V6_ACL".to_string()),
        match_prefix: None,
        translated_prefix: Some(IpPrefix::V6(v6("2001:db8:aa::/64"))),
        ip_protocol: None,
        match_port: None,
        translated_port: None,
        pool_name: None,
        interface: Some("Ethernet1".to_string()),
        vrf: None,
        overload: false,
        match_route_map: None,
        reversible: false,
    });

    let mut pool = LoadBalancerPool::new("v6-pool");
    pool.members.push(PoolMember::new(
        "2001:db8:2::10".parse().expect("v6 backend"),
        8443,
    ));
    cfg.services_mut()
        .lb_pools
        .insert("v6-pool".to_string(), pool);

    let mut vs = VirtualServer::new(
        "v6-vip",
        "2001:db8:bb::10".parse().expect("v6 vip"),
        "v6-pool",
    );
    vs.source_filter_acl = Some("VS_V6_ACL".to_string());
    cfg.services_mut()
        .virtual_servers
        .insert("v6-vip".to_string(), vs);

    let graph = StructureGraph::from_model(&cfg);
    assert!(
        graph.undefined_references().is_empty(),
        "unexpected undefined refs: {:?}",
        graph.undefined_references()
    );
    let unused = graph.unused_structures(None);
    for active_name in ["PBR_V6_ACL", "NAT_V6_ACL", "VS_V6_ACL"] {
        assert!(
            !unused.contains(&sid(StructureKind::Ipv6Acl, active_name)),
            "expected {active_name} to be marked referenced"
        );
    }
    assert!(unused.contains(&sid(StructureKind::Ipv6Acl, "ORPHAN_V6_ACL")));

    let active = cfg.compute_active_structure_closure_with_ext(None);
    let pruned = cfg.prune_unreachable_structures(&active);
    let kept_v6 = cfg.ipv6_acls().expect("ipv6_acls map retained");
    for active_name in ["PBR_V6_ACL", "NAT_V6_ACL", "VS_V6_ACL"] {
        assert!(kept_v6.contains_key(active_name), "missing {active_name}");
    }
    assert!(!kept_v6.contains_key("ORPHAN_V6_ACL"));
    assert!(pruned.contains(&sid(StructureKind::Ipv6Acl, "ORPHAN_V6_ACL")));
}

#[test]
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
fn pbr_rich_ir_serde_closure_structure_graph_and_merge() {
    use hier_config_ir::{
        PbrEntry, PbrNextHop, PbrPolicy, PrefixList, StructureGraph, TrackKind, TrackObject,
    };

    // 1. Legacy JSON deserializes seamlessly and re-serializes without noise.
    let legacy_json = r#"{"sequence":10,"match_acl":"ACL1","set_next_hop":"192.0.2.2"}"#;
    let legacy: PbrEntry = serde_json::from_str(legacy_json).expect("legacy PbrEntry");
    assert_eq!(legacy.sequence, Some(10));
    assert_eq!(legacy.effective_acls(), vec!["ACL1"]);
    assert_eq!(
        legacy.effective_next_hops().as_ref(),
        &[PbrNextHop::new(ip4(192, 0, 2, 2))]
    );
    assert!(!legacy.bypass && !legacy.default_next_hop && !legacy.drop);
    let legacy_reserialized = serde_json::to_string(&legacy).expect("serialize legacy PbrEntry");
    assert_eq!(legacy_reserialized, legacy_json);

    // 2. Rich PBR entry + ipv6_pbr_policy + ActiveOnly closure + StructureGraph.
    let mut cfg = NeutralConfig::new();
    let mut gi0 = NeutralInterface::new("GigabitEthernet0/0");
    gi0.security_mut().pbr_policy = Some("PBR_V4".to_string());
    gi0.security_mut().ipv6_pbr_policy = Some("PBR_V6".to_string());
    cfg.interfaces.insert("GigabitEthernet0/0".to_string(), gi0);
    cfg.interfaces
        .insert("Tunnel0".to_string(), NeutralInterface::new("Tunnel0"));
    cfg.interfaces.insert(
        "GigabitEthernet0/9".to_string(),
        NeutralInterface::new("GigabitEthernet0/9"),
    );
    cfg.vrfs
        .insert("WAN_ALT".to_string(), NeutralVrf::new("WAN_ALT"));
    cfg.vrfs
        .insert("FBF_VRF".to_string(), NeutralVrf::new("FBF_VRF"));

    cfg.security_mut()
        .ipv4_acls
        .insert("ACL_A".to_string(), empty_acl("ACL_A"));
    cfg.security_mut()
        .ipv4_acls
        .insert("ACL_B".to_string(), empty_acl("ACL_B"));
    cfg.security_mut()
        .ipv4_acls
        .insert("ACL_ORPHAN".to_string(), empty_acl("ACL_ORPHAN"));
    cfg.security_mut()
        .ipv6_acls
        .insert("ACL6_PBR".to_string(), empty_v6_acl("ACL6_PBR"));
    cfg.security_mut()
        .ipv6_acls
        .insert("ACL6_ORPHAN".to_string(), empty_v6_acl("ACL6_ORPHAN"));
    cfg.policy_mut().prefix_lists.insert(
        "PL_DST".to_string(),
        PrefixList {
            name: "PL_DST".to_string(),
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
    cfg.routing_mut().track_objects.insert(
        7,
        TrackObject::new(
            7,
            TrackKind::InterfaceLineProtocol {
                interface: "GigabitEthernet0/9".to_string(),
            },
        ),
    );

    let mut pbr_v4 = PbrPolicy::new("PBR_V4");
    pbr_v4.entries.push(PbrEntry {
        sequence: Some(10),
        bypass: true,
        match_prefix_lists: vec!["PL_DST".to_string()],
        ..PbrEntry::default()
    });
    pbr_v4.entries.push(PbrEntry {
        sequence: Some(20),
        match_acls: vec!["ACL_A".to_string(), "ACL_B".to_string()],
        dscps: vec![46],
        packet_length_min: Some(64),
        packet_length_max: Some(1400),
        next_hops: vec![
            PbrNextHop::new(ip4(198, 51, 100, 2)).with_track_id(7),
            PbrNextHop::new(ip4(198, 51, 100, 6)).with_vrf("WAN_ALT"),
        ],
        default_next_hop: true,
        set_interface: Some("Tunnel0".to_string()),
        ..PbrEntry::default()
    });
    cfg.overlays_mut()
        .pbr_policies
        .insert("PBR_V4".to_string(), pbr_v4);

    let mut pbr_v6 = PbrPolicy::new("PBR_V6");
    pbr_v6.entries.push(PbrEntry {
        sequence: Some(10),
        match_acl: Some("ACL6_PBR".to_string()),
        set_next_vrf: Some("FBF_VRF".to_string()),
        ..PbrEntry::default()
    });
    cfg.overlays_mut()
        .pbr_policies
        .insert("PBR_V6".to_string(), pbr_v6);

    let graph = StructureGraph::from_model(&cfg);
    assert_eq!(graph.undefined_references().len(), 0);
    let unused = graph.unused_structures(None);
    assert!(unused.contains(&StructureId::new(StructureKind::Ipv4Acl, "ACL_ORPHAN")));
    assert!(unused.contains(&StructureId::new(StructureKind::Ipv6Acl, "ACL6_ORPHAN")));
    assert!(unused.contains(&StructureId::new(StructureKind::PrefixList, "PL_ORPHAN")));
    assert!(!unused.contains(&StructureId::new(StructureKind::Ipv4Acl, "ACL_A")));
    assert!(!unused.contains(&StructureId::new(StructureKind::Ipv4Acl, "ACL_B")));
    assert!(!unused.contains(&StructureId::new(StructureKind::Ipv6Acl, "ACL6_PBR")));
    assert!(!unused.contains(&StructureId::new(StructureKind::PrefixList, "PL_DST")));
    assert!(!unused.contains(&StructureId::new(StructureKind::PbrPolicy, "PBR_V6")));

    let mut pruned_cfg = cfg.clone();
    let active = pruned_cfg.compute_active_structure_closure();
    let pruned = pruned_cfg.prune_unreachable_structures(&active);
    assert!(pruned.contains(&StructureId::new(StructureKind::Ipv4Acl, "ACL_ORPHAN")));
    assert!(pruned.contains(&StructureId::new(StructureKind::Ipv6Acl, "ACL6_ORPHAN")));
    assert!(pruned.contains(&StructureId::new(StructureKind::PrefixList, "PL_ORPHAN")));
    assert!(pruned_cfg.ipv4_acls().unwrap().contains_key("ACL_A"));
    assert!(pruned_cfg.ipv4_acls().unwrap().contains_key("ACL_B"));
    assert!(pruned_cfg.ipv6_acls().unwrap().contains_key("ACL6_PBR"));
    assert!(pruned_cfg.policy.prefix_lists.contains_key("PL_DST"));
    assert!(pruned_cfg.pbr_policies().unwrap().contains_key("PBR_V6"));

    // 3. Merge laws hold with ipv6_pbr_policy and rich PbrPolicy.
    assert_eq!(cfg.merge(&NeutralConfig::default()), cfg);
    assert_eq!(NeutralConfig::default().merge(&cfg), cfg);
}

#[test]
fn network_object_group_plural_builders_match_wire_form() {
    use hier_config_ir::NetworkObjectGroup;

    let built = NetworkObjectGroup::new("MIXED")
        .with_prefixes([v4("10.0.0.0/16"), v4("10.1.0.0/16")])
        .with_ipv6_prefixes([v6("2001:db8::/32")])
        .with_fqdns(["api.example.com"])
        .with_nested_groups(["CHILD"]);
    let wire: NetworkObjectGroup = serde_json::from_value(serde_json::json!({
        "name": "MIXED",
        "prefixes": ["10.0.0.0/16", "10.1.0.0/16"],
        "ipv6_prefixes": ["2001:db8::/32"],
        "fqdns": ["api.example.com"],
        "nested_groups": ["CHILD"],
    }))
    .expect("wire form");
    assert_eq!(built, wire);

    let empty = NetworkObjectGroup::new("ONE")
        .with_prefixes([v4("192.0.2.0/24")])
        .with_ipv6_prefixes(Vec::new())
        .with_fqdns(Vec::<&str>::new())
        .with_nested_groups(Vec::<String>::new());
    assert!(
        empty.extra.is_none(),
        "empty inputs must not allocate overflow"
    );
    assert_eq!(
        empty,
        NetworkObjectGroup::new("ONE").with_prefix(v4("192.0.2.0/24"))
    );
}
