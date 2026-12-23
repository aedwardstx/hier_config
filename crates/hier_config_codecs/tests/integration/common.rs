//! Shared helpers for `hier_config_codecs` integration tests.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use hier_config_codecs::{codec_for_platform, lower_tree, lower_tree_model_only_ref, render_tree};
use hier_config_core::remediation::config_to_get_to;
use hier_config_core::{ConfigView, Platform, Tree};
use hier_config_ir::firewall::ApplicationGroup;
use hier_config_ir::{
    BgpProcess, DEFAULT_VRF, IpAccessList, IpPrefix, Ipv4Prefix, Ipv6AccessList, Ipv6Prefix,
    IsisProcess, ManagementConfig, NetworkObjectGroup, NeutralConfig, NeutralDeviceConfig,
    OspfProcess, REDACTION_PLACEHOLDER, RenderError, RenderMode, RenderOutput, ResidualConfig,
    SecurityZone, ServiceConfig, ServiceObjectGroup, StaticRoute, StaticRouteNextHop, StructureId,
    StructureKind,
};

macro_rules! assert_eqs {
    ($($lhs:expr => $rhs:expr),+ $(,)?) => { $(assert_eq!($lhs, $rhs);)+ };
    ($($lhs:expr => $rhs:expr);+ $(;)?) => { $(assert_eq!($lhs, $rhs);)+ };
}
pub(crate) use assert_eqs;

macro_rules! assert_all {
    ($($cond:expr),+ $(,)?) => { $(assert!($cond);)+ };
    ($($cond:expr);+ $(;)?) => { $(assert!($cond);)+ };
}
pub(crate) use assert_all;

pub(crate) const ALL_PLATFORMS: [Platform; 14] = [
    Platform::AristaEos,
    Platform::ArubaAoscx,
    Platform::CiscoIos,
    Platform::CiscoNxos,
    Platform::CiscoXr,
    Platform::FortinetFortios,
    Platform::Generic,
    Platform::HpComware5,
    Platform::HpProcurve,
    Platform::HuaweiVrp,
    Platform::JuniperJunos,
    Platform::NokiaSrl,
    Platform::RuckusFastiron,
    Platform::Vyos,
];

pub(crate) fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

pub(crate) fn tree_lines(tree: &Tree) -> Vec<String> {
    tree.lines(tree.root, false)
}

pub(crate) fn tree_text(tree: &Tree) -> String {
    tree_lines(tree).join("\n")
}

pub(crate) fn lower_raw(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let tree = Tree::from_str(platform, raw)
        .unwrap_or_else(|e| panic!("parse {platform:?} config failed: {e}"));
    hier_config_codecs::lower_tree_with_opts(
        &tree,
        hier_config_ir::LoweringOptions::full().with_retain_provenance(true),
    )
    .unwrap_or_else(|e| panic!("lower {platform:?} config failed: {e}"))
}

pub(crate) fn lower_junos(raw: &str) -> NeutralDeviceConfig {
    lower_raw(Platform::JuniperJunos, raw)
}

pub(crate) fn render_config(
    cfg: &NeutralDeviceConfig,
    target: Platform,
    mode: RenderMode,
) -> RenderOutput {
    render_tree(cfg, target, mode)
        .unwrap_or_else(|e| panic!("render {target:?} ({mode:?}) failed: {e}"))
}

pub(crate) fn render_lines(cfg: &NeutralDeviceConfig, platform: Platform) -> Vec<String> {
    tree_lines(&render_config(cfg, platform, RenderMode::Strict).tree)
}

pub(crate) fn render_text(cfg: &NeutralDeviceConfig, platform: Platform) -> String {
    tree_text(&render_config(cfg, platform, RenderMode::Strict).tree)
}

pub(crate) fn render_dump_text(cfg: &NeutralDeviceConfig, platform: Platform) -> String {
    render_config(cfg, platform, RenderMode::Strict)
        .tree
        .dump_simple(false)
        .join("\n")
}

pub(crate) fn render_and_relower(
    cfg: &NeutralDeviceConfig,
    platform: Platform,
) -> (Tree, NeutralDeviceConfig) {
    let rendered = render_config(cfg, platform, RenderMode::Strict);
    let relowered = lower_tree(&rendered.tree).expect("re-lower rendered tree");
    (rendered.tree, relowered)
}

pub(crate) fn assert_zero_residual(ir: &NeutralDeviceConfig, label: &str) {
    assert!(
        ir.residual.is_empty(),
        "expected zero residual for {label}, got:\n{}",
        tree_text(&ir.residual.tree)
    );
}

pub(crate) fn assert_zero_remediation_diff(platform: Platform, left: &Tree, right: &Tree) {
    for (dir, a, b) in [("forward", left, right), ("reverse", right, left)] {
        let diff = a.config_to_get_to(b).expect("remediation diff");
        assert!(
            diff.is_empty(),
            "expected empty {dir} remediation diff on {platform:?}, got:\n{:?}\n--- left ---\n{:?}\n--- right ---\n{:?}",
            tree_lines(&diff),
            tree_lines(left),
            tree_lines(right),
        );
    }
}

pub(crate) fn assert_lossless_tree_roundtrip(
    platform: Platform,
    source: &Tree,
) -> NeutralDeviceConfig {
    let codec = codec_for_platform(platform).expect("registered codec");
    assert_eq!(codec.platform(), platform);
    let canonical = codec.canonicalize_tree(source).expect("canonicalize tree");
    let lowered = lower_tree(source).expect("lower tree");
    let rendered = render_config(&lowered, platform, RenderMode::Strict);
    assert!(rendered.dropped_residual.is_none());
    assert_zero_remediation_diff(platform, &canonical, &rendered.tree);
    let relowered = lower_tree(&rendered.tree).expect("re-lower rendered tree");
    assert_eq!(relowered.neutral, lowered.neutral);
    lowered
}

pub(crate) fn assert_lossless_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let source = Tree::from_str(platform, raw).expect("parse source config");
    assert_lossless_tree_roundtrip(platform, &source)
}

pub(crate) fn assert_model_roundtrip(platform: Platform, lowered: &NeutralDeviceConfig) {
    let (_, relowered) = render_and_relower(lowered, platform);
    assert_eq!(
        lowered.neutral, relowered.neutral,
        "round-trip model mismatch for {platform:?}"
    );
}

pub(crate) fn lower_and_assert_model_roundtrip(
    platform: Platform,
    raw: &str,
) -> NeutralDeviceConfig {
    let lowered = lower_raw(platform, raw);
    assert_model_roundtrip(platform, &lowered);
    lowered
}

pub(crate) fn assert_strict_roundtrip(platform: Platform, ir1: &NeutralDeviceConfig) {
    let (_, ir2) = render_and_relower(ir1, platform);
    assert_eq!(
        ir1.neutral, ir2.neutral,
        "strict round-trip model mismatch for {platform:?}"
    );
    let (mut r1, mut r2) = (residual_lines(ir1), residual_lines(&ir2));
    r1.sort();
    r2.sort();
    assert_eq!(
        r1, r2,
        "strict round-trip residual line-set mismatch for {platform:?}"
    );
    let (_, ir3) = render_and_relower(&ir2, platform);
    assert_eq!(
        residual_lines(&ir2),
        residual_lines(&ir3),
        "strict round-trip must be idempotent on pass 2 for {platform:?}"
    );
}

pub(crate) fn lower_strict(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let ir = lower_raw(platform, raw);
    assert_strict_roundtrip(platform, &ir);
    ir
}

pub(crate) fn lower_zero_strict(platform: Platform, raw: &str, label: &str) -> NeutralDeviceConfig {
    let ir = lower_raw(platform, raw);
    assert_zero_residual(&ir, label);
    assert_strict_roundtrip(platform, &ir);
    ir
}

pub(crate) fn assert_render_strict(ir: &NeutralDeviceConfig, platform: Platform, needles: &[&str]) {
    assert_render_contains(ir, platform, needles);
    assert_strict_roundtrip(platform, ir);
}

pub(crate) fn assert_zero_residual_roundtrip(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let lowered = lower_raw(platform, raw);
    assert_zero_residual(&lowered, &format!("{platform:?} initial"));
    let (_, relowered) = render_and_relower(&lowered, platform);
    assert_zero_residual(&relowered, &format!("{platform:?} re-lowered"));
    assert_eq!(
        relowered.neutral, lowered.neutral,
        "{platform:?} round-trip model mismatch"
    );
    lowered
}

pub(crate) fn assert_full_reversibility(platform: Platform, raw: &str) -> NeutralDeviceConfig {
    let codec = codec_for_platform(platform).expect("codec for platform");
    assert_eq!(codec.platform(), platform);
    let tree = Tree::from_str(platform, raw).expect("parse vendor config");

    // Invariant 1: lower(emit(model)) == model (both direct emit and render_tree with empty residual).
    let model = lower_tree_model_only_ref(&tree).expect("lower model only");
    let emitted = codec
        .emit(&model.neutral, model.vendor_ext.as_deref())
        .expect("emit model");
    let re_lowered = lower_tree_model_only_ref(&emitted).expect("re-lower emitted model");
    assert_eq!(
        re_lowered,
        model,
        "{platform:?}: lower(emit(model)) != model\n--- emitted ---\n{}",
        tree_text(&emitted)
    );

    let model_only_device = NeutralDeviceConfig {
        neutral: model.neutral.clone(),
        vendor_ext: model.vendor_ext.clone(),
        residual: ResidualConfig::empty_for_platform(platform),
        provenance: None,
    };
    let rendered_mo = render_config(&model_only_device, platform, RenderMode::Strict);
    let re_lowered_mo =
        lower_tree_model_only_ref(&rendered_mo.tree).expect("re-lower model-only strict");
    assert_eq!(
        re_lowered_mo, model,
        "{platform:?}: render_tree(empty residual) mismatch"
    );

    // Invariant 2: Strict render preserves both model and residual identically.
    let lowered = lower_tree(&tree).expect("lower vendor config");
    assert_eq!(lowered.neutral, model.neutral);
    let rendered = render_config(&lowered, platform, RenderMode::Strict);
    assert!(
        rendered.dropped_residual.is_none(),
        "{platform:?}: unexpected dropped residual"
    );
    let round_tripped = lower_tree(&rendered.tree).expect("re-lower strict render");
    assert_eq!(
        round_tripped.neutral,
        lowered.neutral,
        "{platform:?}: strict round-trip mutated model\n--- rendered ---\n{}",
        tree_text(&rendered.tree)
    );
    assert_eq!(
        residual_lines(&round_tripped),
        residual_lines(&lowered),
        "{platform:?}: strict round-trip mutated residual"
    );

    // Invariant 3: Idempotent second emit + empty remediation diff between emits.
    let second_emit = codec
        .emit(&re_lowered.neutral, re_lowered.vendor_ext.as_deref())
        .expect("second emit");
    assert_eq!(
        tree_lines(&second_emit),
        tree_lines(&emitted),
        "{platform:?}: emit not idempotent"
    );
    let rem = config_to_get_to(&emitted, &second_emit).expect("remediation");
    assert!(
        tree_lines(&rem).is_empty(),
        "{platform:?}: non-empty remediation diff between emits"
    );
    lowered
}

pub(crate) fn assert_zero_residual_and_lossless(
    platform: Platform,
    raw: &str,
) -> NeutralDeviceConfig {
    let lowered = assert_full_reversibility(platform, raw);
    assert_zero_residual(&lowered, &format!("{platform:?}"));
    lowered
}

pub(crate) fn assert_password_redacted(lowered: &NeutralDeviceConfig, secret: &str) {
    let redacted_json = lowered.to_json(false).expect("json");
    assert!(!redacted_json.contains(secret));
    assert!(redacted_json.contains(REDACTION_PLACEHOLDER));
    assert!(
        lowered
            .to_json(true)
            .expect("json with secrets")
            .contains(secret)
    );
}

pub(crate) fn assert_secrets_not_leaked(lowered: &NeutralDeviceConfig, secrets: &[&str]) {
    let red_json = serde_json::to_string(&lowered.neutral).expect("redacted json");
    for &secret in secrets {
        assert!(!red_json.contains(secret), "secret {secret} leaked");
    }
}

pub(crate) fn assert_no_secret_in_ext(lowered: &NeutralDeviceConfig, forbidden: &[&str]) {
    if let Some(ext) = lowered.vendor_ext.as_deref() {
        let json = serde_json::to_string(ext).expect("serialize vendor_ext");
        for &tok in forbidden {
            assert!(
                !json.contains(tok),
                "forbidden token {tok:?} leaked into VendorExtension: {json}"
            );
        }
    }
}

pub(crate) fn load_fixture_tree(platform: Platform, rel_path: &str) -> Tree {
    let full = repo_root().join(rel_path);
    let raw = std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", full.display()));
    Tree::from_str(platform, &raw)
        .unwrap_or_else(|e| panic!("parse {platform:?} fixture {rel_path} failed: {e}"))
}

pub(crate) fn load_scenario_device_config(rel_path: &str, device_name: &str) -> String {
    let full = repo_root().join(rel_path);
    let raw = std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", full.display()));
    let json: serde_json::Value = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("parse scenario json {rel_path}: {e}"));
    json["devices"]
        .as_array()
        .expect("devices array")
        .iter()
        .find(|d| d["name"] == device_name)
        .and_then(|d| d["config"].as_str())
        .unwrap_or_else(|| panic!("device {device_name:?} missing in {rel_path}"))
        .to_string()
}

pub(crate) fn rendered_children<'a>(tree: &'a Tree, header: &str) -> Vec<&'a str> {
    let id = tree
        .get_child_by_text(tree.root, header)
        .unwrap_or_else(|| panic!("missing rendered header {header:?}"));
    tree.arena[id]
        .children
        .iter()
        .map(|cid| tree.arena[cid].text.as_ref())
        .collect()
}

pub(crate) fn assert_next_vrf_static_route_unsupported(platforms: &[Platform]) {
    let mut model = NeutralConfig::new();
    model.routing_mut().static_routes.push(StaticRoute {
        vrf: DEFAULT_VRF.to_string(),
        prefix: ip_pfx("10.0.0.0/8"),
        next_hop: StaticRouteNextHop::NextVrf {
            vrf: "OTHER".to_string(),
        },
        admin_distance: None,
        tag: None,
        track_id: None,
        as_path: Vec::new(),
        color: None,
        color2: None,
        no_resolve: false,
    });
    let dev = NeutralDeviceConfig::from_model(model);
    for &target in platforms {
        let err = render_tree(&dev, target, RenderMode::Strict)
            .expect_err("NextVrf static route must return UnsupportedFeature");
        assert!(
            matches!(err, RenderError::UnsupportedFeature { platform, .. } if platform == target)
        );
    }
}

pub(crate) fn assert_config_view_base_parity(model: &NeutralConfig, view: &ConfigView<'_>) {
    assert_eq!(
        model.system.hostname.as_deref().map(str::to_lowercase),
        view.hostname()
    );
    for iv in view.interface_views() {
        let name = iv.name();
        let iface = model
            .interfaces
            .get(name)
            .unwrap_or_else(|| panic!("interface {name} missing from NeutralConfig"));
        assert_eq!(
            iface.description.as_deref().unwrap_or(""),
            iv.description(),
            "desc {name}"
        );
        assert_eq!(
            iface.is_enabled(),
            iv.enabled(),
            "enabled mismatch on {name}"
        );
        assert_eq!(
            iface.vrf().unwrap_or(""),
            iv.vrf(),
            "vrf mismatch on {name}"
        );
        assert_eq!(
            iface.bundle_id(),
            iv.bundle_name().as_deref(),
            "bundle_name mismatch on {name}"
        );
        let view_v4: Vec<Ipv4Prefix> = iv
            .ipv4_interfaces()
            .into_iter()
            .map(|ip| Ipv4Prefix::new(ip.address, ip.prefix_len).expect("valid v4"))
            .collect();
        assert_eq!(
            iface.ipv4_addresses(),
            view_v4,
            "ipv4_addresses mismatch on {name}"
        );
    }
}

pub(crate) fn assert_default_gw_parity(
    model: &NeutralConfig,
    view: &ConfigView<'_>,
    expected: Ipv4Addr,
) {
    let model_gw = model.routing.static_routes.iter().find_map(|r| {
        (r.vrf == DEFAULT_VRF && r.prefix.to_string() == "0.0.0.0/0")
            .then_some(&r.next_hop)
            .and_then(|nh| match nh {
                StaticRouteNextHop::Ip {
                    address: IpAddr::V4(v4),
                } => Some(*v4),
                _ => None,
            })
    });
    assert_eqs!(model_gw => view.ipv4_default_gw(), model_gw => Some(expected));
}

pub(crate) const fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

pub(crate) fn v6_addr(s: &str) -> Ipv6Addr {
    s.parse()
        .unwrap_or_else(|e| panic!("valid IPv6 addr {s}: {e}"))
}

pub(crate) fn ip6(s: &str) -> IpAddr {
    IpAddr::V6(v6_addr(s))
}

pub(crate) fn ip_pfx(s: &str) -> IpPrefix {
    s.parse()
        .unwrap_or_else(|e| panic!("valid IP prefix {s}: {e}"))
}

pub(crate) fn v4_pfx(s: &str) -> Ipv4Prefix {
    s.parse()
        .unwrap_or_else(|e| panic!("valid IPv4 prefix {s}: {e}"))
}

pub(crate) fn v6_pfx(s: &str) -> Ipv6Prefix {
    s.parse()
        .unwrap_or_else(|e| panic!("valid IPv6 prefix {s}: {e}"))
}

pub(crate) fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

pub(crate) fn str_set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

pub(crate) const fn nh_ip(address: IpAddr) -> StaticRouteNextHop {
    StaticRouteNextHop::Ip { address }
}

pub(crate) fn nh_iface(interface: &str) -> StaticRouteNextHop {
    StaticRouteNextHop::Interface {
        interface: interface.to_string(),
    }
}

pub(crate) fn nh_iface_ip(interface: &str, address: IpAddr) -> StaticRouteNextHop {
    StaticRouteNextHop::InterfaceAndIp {
        interface: interface.to_string(),
        address,
    }
}

pub(crate) fn residual_lines(ir: &NeutralDeviceConfig) -> Vec<String> {
    tree_lines(&ir.residual.tree)
}

pub(crate) fn bgp0(m: &NeutralConfig) -> &BgpProcess {
    &m.routing.bgp_processes[0]
}

pub(crate) fn ospf0(m: &NeutralConfig) -> &OspfProcess {
    &m.routing.ospf_processes[0]
}

pub(crate) fn isis0(m: &NeutralConfig) -> &IsisProcess {
    &m.routing.isis_processes[0]
}

pub(crate) fn svc(m: &NeutralConfig) -> &ServiceConfig {
    m.services.as_deref().expect("services")
}

pub(crate) fn mgmt(m: &NeutralConfig) -> &ManagementConfig {
    m.management.as_deref().expect("management")
}

pub(crate) fn ipv4_acl<'a>(model: &'a NeutralConfig, name: &str) -> &'a IpAccessList {
    model
        .ipv4_acls()
        .and_then(|m| m.get(name))
        .unwrap_or_else(|| panic!("expected IPv4 ACL {name}"))
}

pub(crate) fn ipv6_acl<'a>(model: &'a NeutralConfig, name: &str) -> &'a Ipv6AccessList {
    model
        .ipv6_acls()
        .and_then(|m| m.get(name))
        .unwrap_or_else(|| panic!("expected IPv6 ACL {name}"))
}

pub(crate) fn net_group<'a>(model: &'a NeutralConfig, name: &str) -> &'a NetworkObjectGroup {
    model
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get(name))
        .unwrap_or_else(|| panic!("expected network object-group {name}"))
}

pub(crate) fn svc_group<'a>(model: &'a NeutralConfig, name: &str) -> &'a ServiceObjectGroup {
    model
        .security
        .as_deref()
        .and_then(|s| s.service_object_groups.get(name))
        .unwrap_or_else(|| panic!("expected service object-group {name}"))
}

pub(crate) fn app_group<'a>(model: &'a NeutralConfig, name: &str) -> &'a ApplicationGroup {
    model
        .security
        .as_deref()
        .and_then(|s| s.application_groups.get(name))
        .unwrap_or_else(|| panic!("expected application group {name}"))
}

pub(crate) fn sec_zone<'a>(model: &'a NeutralConfig, name: &str) -> &'a SecurityZone {
    model
        .security_zones()
        .and_then(|m| m.get(name))
        .unwrap_or_else(|| panic!("expected security zone {name}"))
}

pub(crate) fn has_ref(model: &NeutralConfig, kind: StructureKind, name: &str) -> bool {
    let target = StructureId::new(kind, name);
    hier_config_ir::StructureGraph::from_model(model)
        .references
        .iter()
        .any(|r| r.target == target)
}

pub(crate) fn has_dev_ref(dev: &NeutralDeviceConfig, kind: StructureKind, name: &str) -> bool {
    let target = StructureId::new(kind, name);
    hier_config_ir::StructureGraph::from_device(dev)
        .references
        .iter()
        .any(|r| r.target == target)
}

pub(crate) fn has_def(model: &NeutralConfig, kind: StructureKind, name: &str) -> bool {
    let target = StructureId::new(kind, name);
    hier_config_ir::StructureGraph::from_model(model)
        .defined
        .contains(&target)
}

pub(crate) fn assert_refs(model: &NeutralConfig, refs: &[(StructureKind, &str)]) {
    for &(kind, name) in refs {
        assert!(has_ref(model, kind, name), "missing ref {kind:?}:{name}");
    }
}

pub(crate) fn assert_defs(model: &NeutralConfig, defs: &[(StructureKind, &str)]) {
    for &(kind, name) in defs {
        assert!(has_def(model, kind, name), "missing def {kind:?}:{name}");
    }
}

pub(crate) fn assert_has_stanzas(ir: &NeutralDeviceConfig, keys: &[&str]) {
    let stanzas = &ir.vendor_ext.as_deref().expect("vendor_ext").data().stanzas;
    for &key in keys {
        assert!(
            stanzas.contains_key(key),
            "missing vendor_ext stanza {key:?}"
        );
    }
}

pub(crate) fn assert_contains_all(haystack: &str, needles: &[&str]) {
    for &needle in needles {
        assert!(
            haystack.contains(needle),
            "expected output to contain {needle:?}, got:\n{haystack}"
        );
    }
}

pub(crate) fn assert_lines_contain_all(lines: &[String], needles: &[&str]) {
    for &needle in needles {
        assert!(
            lines.iter().any(|l| l.contains(needle)),
            "expected lines to contain {needle:?}, got:\n{}",
            lines.join("\n")
        );
    }
}

pub(crate) fn assert_lines_contain_exact(lines: &[String], expected: &[&str]) {
    for &line in expected {
        assert!(
            lines.iter().any(|l| l == line),
            "expected exact line {line:?}, got:\n{}",
            lines.join("\n")
        );
    }
}

pub(crate) fn assert_render_contains(
    cfg: &NeutralDeviceConfig,
    platform: Platform,
    needles: &[&str],
) {
    assert_contains_all(&render_text(cfg, platform), needles);
}

pub(crate) fn assert_render_dump_contains(
    cfg: &NeutralDeviceConfig,
    platform: Platform,
    needles: &[&str],
) {
    assert_contains_all(&render_dump_text(cfg, platform), needles);
}

pub(crate) fn assert_render_lines_contain(
    cfg: &NeutralDeviceConfig,
    platform: Platform,
    needles: &[&str],
) {
    assert_lines_contain_all(&render_lines(cfg, platform), needles);
}

pub(crate) fn assert_render_lines_exact(
    cfg: &NeutralDeviceConfig,
    platform: Platform,
    expected: &[&str],
) {
    assert_lines_contain_exact(&render_lines(cfg, platform), expected);
}
