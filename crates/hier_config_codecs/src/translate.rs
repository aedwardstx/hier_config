#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
//! Deterministic Cross-Vendor Translation Engine (`Platform A -> Platform B`).
//!
//! Translates a [`NeutralDeviceConfig`] from its source platform to any target
//! built-in [`Platform`] using a [`MigrationSpec`]:
//! - Deterministically rewrites interface and VRF names across Ring 1a (forwarding)
//!   and Ring 1b (`ManagementConfig`) so zero `undefinedReferences` are introduced.
//! - Classifies Ring 2 [`VendorExtension`] entries into `MappedEquivalent`,
//!   `SafeTargetDefaultDrop`, and `ManualHardwareReview`.
//! - Enforces fail-closed security in [`RenderMode::Strict`] on unmapped management
//!   ACLs/VRFs, `ManualHardwareReview` hardware directives, or non-empty Ring 3
//!   residuals, while producing a structured [`TranslationReport`] in
//!   [`RenderMode::AuditDropResidual`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use hier_config_core::{Platform, Tree};
use hier_config_ir::{
    NeutralConfig, NeutralDeviceConfig, RenderError, RenderMode, ResidualConfig,
    StaticRouteNextHop, StructureKind, VendorExtDisposition, VendorExtension,
};

use crate::render_tree;

/// Policy for deriving target interface names when an interface is not explicitly
/// listed in [`MigrationSpec::interface_map`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum InterfaceNamingPolicy {
    /// Automatically synthesize canonical target-platform names (e.g., `Ethernet1`,
    /// `ge-0/0/0`, `lo0`) for unmapped interfaces.
    #[default]
    CanonicalSequential,
    /// Preserve unmapped interface names verbatim.
    PreserveNames,
}

/// Specification governing a `Platform A -> Platform B` translation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationSpec {
    /// Destination platform.
    pub target_platform: Platform,
    /// Explicit source-to-target interface name overrides.
    pub interface_map: BTreeMap<String, String>,
    /// Explicit source-to-target VRF name overrides.
    pub vrf_map: BTreeMap<String, String>,
    /// Naming policy for interfaces not present in `interface_map`.
    pub naming_policy: InterfaceNamingPolicy,
}

impl MigrationSpec {
    /// Creates a new [`MigrationSpec`] targeting `target_platform` with
    /// [`InterfaceNamingPolicy::CanonicalSequential`].
    #[must_use]
    pub const fn new(target_platform: Platform) -> Self {
        Self {
            target_platform,
            interface_map: BTreeMap::new(),
            vrf_map: BTreeMap::new(),
            naming_policy: InterfaceNamingPolicy::CanonicalSequential,
        }
    }
}

/// Single disposition item recorded in [`TranslationReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslationDispositionEntry {
    /// Category (e.g., `"hardware"`, `"tcam"`, `"daemon"`, `"feature"`, `"management_security"`).
    pub category: String,
    /// Key identifier.
    pub key: String,
    /// Value or reference name.
    pub value: String,
    /// Translation disposition.
    pub disposition: VendorExtDisposition,
    /// Human-readable explanation.
    pub detail: String,
}

/// Structured audit report produced by [`translate_device`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TranslationReport {
    /// Source platform (if known from residual metadata or `VendorExtension`).
    pub source_platform: Option<String>,
    /// Target platform name.
    pub target_platform: String,
    /// Effective interface rename mapping (`source -> target`).
    pub interface_renames: BTreeMap<String, String>,
    /// Effective VRF rename mapping (`source -> target`).
    pub vrf_renames: BTreeMap<String, String>,
    /// Items automatically mapped to a target equivalent.
    pub mapped_equivalents: Vec<TranslationDispositionEntry>,
    /// Items safely dropped because they are source-platform cosmetic/default toggles.
    pub safe_drops: Vec<TranslationDispositionEntry>,
    /// Items requiring manual hardware/security review (fail-closed in `RenderMode::Strict`).
    pub manual_reviews: Vec<TranslationDispositionEntry>,
    /// Secret-redacted Ring 3 residual lines dropped under `RenderMode::AuditDropResidual`.
    pub dropped_residual_lines: Vec<String>,
}

/// Successful output of [`translate_device`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslatedDevice {
    /// Rewritten target-platform neutral device configuration.
    pub config: NeutralDeviceConfig,
    /// Rendered canonical target-platform CLI [`Tree`].
    pub rendered: Tree,
    /// Structured translation audit report.
    pub report: TranslationReport,
}

/// Errors returned by [`translate_device`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranslationError {
    /// Underlying rendering or strict cross-vendor residual error.
    Render(RenderError),
    /// Fail-closed in [`RenderMode::Strict`] because one or more Ring 2 directives
    /// require manual hardware review.
    ManualHardwareReviewRequired {
        /// Number of manual-review items.
        count: usize,
        /// Summary keys of blocking items.
        items: Vec<String>,
    },
    /// Fail-closed in [`RenderMode::Strict`] because a management service references
    /// an undefined or unmapped ACL/VRF.
    UnmappedManagementReference {
        /// Reference kind (`"ipv4_acl"` or `"vrf"`).
        kind: String,
        /// Referenced structure name.
        name: String,
        /// Management service context.
        context: String,
    },
}

impl From<RenderError> for TranslationError {
    fn from(value: RenderError) -> Self {
        Self::Render(value)
    }
}

impl fmt::Display for TranslationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Render(err) => write!(f, "{err}"),
            Self::ManualHardwareReviewRequired { count, items } => write!(
                f,
                "strict translation blocked by {count} manual-review hardware directive(s): {}",
                items.join(", ")
            ),
            Self::UnmappedManagementReference {
                kind,
                name,
                context,
            } => write!(
                f,
                "strict translation blocked: management service '{context}' references unmapped {kind} '{name}'"
            ),
        }
    }
}

impl std::error::Error for TranslationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Render(err) => Some(err),
            Self::ManualHardwareReviewRequired { .. }
            | Self::UnmappedManagementReference { .. } => None,
        }
    }
}

/// Translates `source` to `spec.target_platform` under `mode`.
///
/// # Errors
/// Returns [`TranslationError`] when strict fail-closed invariants are violated
/// or when target-platform rendering fails.
pub fn translate_device(
    source: &NeutralDeviceConfig,
    spec: &MigrationSpec,
    mode: RenderMode,
) -> Result<TranslatedDevice, TranslationError> {
    let source_platform = source
        .residual
        .source_platform
        .map(|p| p.as_str().to_string())
        .or_else(|| {
            source
                .vendor_ext
                .as_deref()
                .map(|e| e.platform_name().to_string())
        });

    let mut report = TranslationReport {
        source_platform,
        target_platform: spec.target_platform.as_str().to_string(),
        ..TranslationReport::default()
    };

    let mut model = source.neutral.clone();
    let mut vendor_ext = source.vendor_ext.clone();

    // 1. Build deterministic interface & VRF rename maps.
    let iface_map = build_interface_rename_map(&model, spec);
    let vrf_map = spec.vrf_map.clone();
    report.interface_renames.clone_from(&iface_map);
    report.vrf_renames.clone_from(&vrf_map);

    // 2. Rewrite all interface & VRF references across Ring 1a + Ring 1b.
    if !iface_map.is_empty() {
        rewrite_interfaces(&mut model, &iface_map);
    }
    if !vrf_map.is_empty() {
        rewrite_vrfs(&mut model, &vrf_map);
    }

    // 3. Security check: verify every management ACL & VRF reference resolves.
    let mgmt_issues = validate_management_references(&model);
    if mode == RenderMode::Strict
        && let Some((kind, name, context)) = mgmt_issues.first()
    {
        return Err(TranslationError::UnmappedManagementReference {
            kind: kind.clone(),
            name: name.clone(),
            context: context.clone(),
        });
    }
    for (kind, name, context) in mgmt_issues {
        report.manual_reviews.push(TranslationDispositionEntry {
            category: "management_security".to_string(),
            key: format!("{kind}:{name}"),
            value: context.clone(),
            disposition: VendorExtDisposition::ManualHardwareReview,
            detail: format!(
                "management service '{context}' references {kind} '{name}' which is not defined on target"
            ),
        });
    }

    // 4. Classify and adapt Ring 2 VendorExtension entries.
    let same_platform = source.residual.source_platform == Some(spec.target_platform);
    if !same_platform && let Some(src_ext) = vendor_ext.take() {
        let mut target_ext = VendorExtension::for_platform(spec.target_platform);
        for row in src_ext.flatten_entries() {
            match row.portability {
                VendorExtDisposition::MappedEquivalent => {
                    if row.key == "system_jumbomtu"
                        && let Ok(mtu) = row.value.parse::<u32>()
                    {
                        target_ext.data_mut().system_jumbomtu = Some(mtu);
                    }
                    report.mapped_equivalents.push(TranslationDispositionEntry {
                        category: row.category,
                        key: row.key,
                        value: row.value,
                        disposition: VendorExtDisposition::MappedEquivalent,
                        detail: "automatically mapped to target platform equivalent".to_string(),
                    });
                }
                VendorExtDisposition::SafeTargetDefaultDrop => {
                    report.safe_drops.push(TranslationDispositionEntry {
                        category: row.category,
                        key: row.key,
                        value: row.value,
                        disposition: VendorExtDisposition::SafeTargetDefaultDrop,
                        detail: "source platform toggle safely dropped on target".to_string(),
                    });
                }
                VendorExtDisposition::ManualHardwareReview => {
                    report.manual_reviews.push(TranslationDispositionEntry {
                        category: row.category,
                        key: row.key,
                        value: row.value,
                        disposition: VendorExtDisposition::ManualHardwareReview,
                        detail: "hardware/daemon/script directive requires manual review on target"
                            .to_string(),
                    });
                }
            }
        }
        if !target_ext.data().is_empty() {
            vendor_ext = Some(Box::new(target_ext));
        }
    }

    if mode == RenderMode::Strict && !report.manual_reviews.is_empty() {
        let items: Vec<String> = report
            .manual_reviews
            .iter()
            .map(|r| format!("{}={}", r.key, r.value))
            .collect();
        return Err(TranslationError::ManualHardwareReviewRequired {
            count: items.len(),
            items,
        });
    }

    // 5. Render to target platform (enforcing strict Ring 3 residual checks).
    let candidate = NeutralDeviceConfig {
        neutral: model,
        vendor_ext,
        residual: source.residual.clone(),
        provenance: source.provenance.clone(),
    };
    let output = render_tree(&candidate, spec.target_platform, mode)?;
    if let Some(ref dropped) = output.dropped_residual {
        report.dropped_residual_lines = dropped
            .lines(dropped.root, false)
            .into_iter()
            .map(|l| hier_config_ir::redact_secret_line(&l))
            .collect();
    }

    let final_residual = if same_platform {
        source.residual.clone()
    } else {
        ResidualConfig::empty_for_platform(spec.target_platform)
    };

    Ok(TranslatedDevice {
        config: NeutralDeviceConfig {
            neutral: candidate.neutral,
            vendor_ext: candidate.vendor_ext,
            residual: final_residual,
            provenance: candidate.provenance,
        },
        rendered: output.tree,
        report,
    })
}

fn build_interface_rename_map(
    model: &NeutralConfig,
    spec: &MigrationSpec,
) -> BTreeMap<String, String> {
    let mut map = spec.interface_map.clone();
    if spec.naming_policy == InterfaceNamingPolicy::PreserveNames {
        return map;
    }

    let mut phys_idx: usize = 0;
    let mut lo_idx: usize = 0;
    for orig in model.interfaces.keys() {
        if map.contains_key(orig) {
            continue;
        }
        let lower = orig.to_ascii_lowercase();
        let is_loopback = lower.starts_with("lo");
        let is_vlan =
            lower.starts_with("vlan") || lower.starts_with("vl") || lower.starts_with("ve ");
        if is_vlan {
            continue;
        }
        let target_name = if is_loopback {
            let n = synth_loopback_name(spec.target_platform, lo_idx);
            lo_idx += 1;
            n
        } else {
            let n = synth_physical_name(spec.target_platform, phys_idx);
            phys_idx += 1;
            n
        };
        if target_name != *orig {
            map.insert(orig.clone(), target_name);
        }
    }
    map
}

fn synth_loopback_name(target: Platform, idx: usize) -> String {
    match target {
        Platform::JuniperJunos => format!("lo{idx}"),
        Platform::Vyos => {
            if idx == 0 {
                "lo".to_string()
            } else {
                format!("lo{idx}")
            }
        }
        Platform::CiscoNxos => format!("loopback{idx}"),
        Platform::NokiaSrl => format!("lo{idx}.0"),
        _ => format!("Loopback{idx}"),
    }
}

fn synth_physical_name(target: Platform, idx: usize) -> String {
    match target {
        Platform::AristaEos => format!("Ethernet{}", idx + 1),
        Platform::CiscoIos => format!("GigabitEthernet0/{}", idx + 1),
        Platform::CiscoXr => format!("GigabitEthernet0/0/0/{idx}"),
        Platform::CiscoNxos => format!("Ethernet1/{}", idx + 1),
        Platform::JuniperJunos => format!("ge-0/0/{idx}"),
        Platform::ArubaAoscx => format!("1/1/{}", idx + 1),
        Platform::NokiaSrl => format!("ethernet-1/{}.0", idx + 1),
        Platform::Vyos | Platform::Generic => format!("eth{idx}"),
        Platform::FortinetFortios => format!("port{}", idx + 1),
        Platform::HpProcurve => format!("{}", idx + 1),
        Platform::HpComware5 => format!("GigabitEthernet1/0/{}", idx + 1),
        Platform::HuaweiVrp => format!("GigabitEthernet0/0/{idx}"),
        Platform::RuckusFastiron => format!("ethernet 1/1/{}", idx + 1),
    }
}

fn map_name(name: &str, map: &BTreeMap<String, String>) -> String {
    map.get(name).cloned().unwrap_or_else(|| name.to_string())
}

fn map_opt_name(opt: &mut Option<String>, map: &BTreeMap<String, String>) {
    if let Some(val) = opt.as_mut()
        && let Some(new_val) = map.get(val.as_str())
    {
        *val = new_val.clone();
    }
}

fn rewrite_interfaces(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let old_ifaces = std::mem::take(&mut model.interfaces);
    for (k, mut iface) in old_ifaces {
        let new_k = map_name(&k, map);
        iface.name.clone_from(&new_k);
        if let Some(bundle) = iface.bundle_id()
            && let Some(new_name) = map.get(bundle)
        {
            iface.set_bundle_id(new_name.clone());
        }
        model.interfaces.insert(new_k, iface);
    }

    for route in &mut model.routing.static_routes {
        match &mut route.next_hop {
            StaticRouteNextHop::Interface { interface: iface }
            | StaticRouteNextHop::InterfaceAndIp {
                interface: iface, ..
            } => {
                if let Some(new_name) = map.get(iface.as_str()) {
                    *iface = new_name.clone();
                }
            }
            _ => {}
        }
    }

    for bgp in &mut model.routing.bgp_processes {
        for neighbor in bgp.neighbors.values_mut() {
            map_opt_name(&mut neighbor.update_source, map);
        }
    }

    for ospf in &mut model.routing.ospf_processes {
        let old = std::mem::take(&mut ospf.passive_interfaces);
        for iface in old {
            ospf.passive_interfaces.insert(map_name(&iface, map));
        }
    }

    if let Some(old_defs) = model.defined_structures.take() {
        for mut id in *old_defs {
            if id.kind == StructureKind::Interface
                && let Some(new_name) = map.get(id.name.as_str())
            {
                id.name.clone_from(new_name);
            }
            model.defined_structures_mut().insert(id);
        }
    }
    if let Some(refs) = model.structure_references.as_deref_mut() {
        for sref in refs {
            if sref.target.kind == StructureKind::Interface
                && let Some(new_name) = map.get(sref.target.name.as_str())
            {
                sref.target.name = new_name.clone();
            }
        }
    }

    if let Some(mgmt_arc) = model.management.as_mut() {
        let mgmt = Arc::make_mut(mgmt_arc);
        map_opt_name(&mut mgmt.time_and_naming.ntp_source_iface, map);
        for ntp in &mut mgmt.time_and_naming.ntp_servers {
            map_opt_name(&mut ntp.source_iface, map);
        }
        for dns in &mut mgmt.time_and_naming.dns_servers {
            map_opt_name(&mut dns.source_iface, map);
        }
        for grp in mgmt.aaa.server_groups.values_mut() {
            map_opt_name(&mut grp.source_iface, map);
        }
        if let Some(ssh) = mgmt.access.ssh.as_mut() {
            map_opt_name(&mut ssh.source_iface, map);
        }
        map_opt_name(&mut mgmt.observability.syslog_source_iface, map);
        for host in &mut mgmt.observability.syslog_hosts {
            map_opt_name(&mut host.source_iface, map);
        }
        map_opt_name(&mut mgmt.observability.snmp.source_iface, map);
        for exp in &mut mgmt.observability.flow_exporters {
            map_opt_name(&mut exp.source_iface, map);
        }
    }
}

fn rewrite_vrfs(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let old_vrfs = std::mem::take(&mut model.vrfs);
    for (k, mut vrf) in old_vrfs {
        let new_k = map_name(&k, map);
        vrf.name.clone_from(&new_k);
        model.vrfs.insert(new_k, vrf);
    }
    for iface in model.interfaces.values_mut() {
        if let Some(l3) = iface.l3.as_deref_mut() {
            map_opt_name(&mut l3.vrf, map);
        }
    }
    for route in &mut model.routing.static_routes {
        if let Some(new_v) = map.get(route.vrf.as_str()) {
            route.vrf = new_v.clone();
        }
    }
    for bgp in &mut model.routing.bgp_processes {
        if let Some(new_v) = map.get(bgp.vrf.as_str()) {
            bgp.vrf = new_v.clone();
        }
    }
    for ospf in &mut model.routing.ospf_processes {
        if let Some(new_v) = map.get(ospf.vrf.as_str()) {
            ospf.vrf = new_v.clone();
        }
    }
    if let Some(old_defs) = model.defined_structures.take() {
        for mut id in *old_defs {
            if id.kind == StructureKind::Vrf
                && let Some(new_name) = map.get(id.name.as_str())
            {
                id.name.clone_from(new_name);
            }
            model.defined_structures_mut().insert(id);
        }
    }
    if let Some(refs) = model.structure_references.as_deref_mut() {
        for sref in refs {
            if sref.target.kind == StructureKind::Vrf
                && let Some(new_name) = map.get(sref.target.name.as_str())
            {
                sref.target.name = new_name.clone();
            }
        }
    }

    if let Some(mgmt_arc) = model.management.as_mut() {
        let mgmt = Arc::make_mut(mgmt_arc);
        for ntp in &mut mgmt.time_and_naming.ntp_servers {
            map_opt_name(&mut ntp.vrf, map);
        }
        for dns in &mut mgmt.time_and_naming.dns_servers {
            map_opt_name(&mut dns.vrf, map);
        }
        for grp in mgmt.aaa.server_groups.values_mut() {
            map_opt_name(&mut grp.vrf, map);
        }
        if let Some(ssh) = mgmt.access.ssh.as_mut() {
            map_opt_name(&mut ssh.vrf, map);
        }
        for api in &mut mgmt.access.apis {
            map_opt_name(&mut api.vrf, map);
        }
        for host in &mut mgmt.observability.syslog_hosts {
            map_opt_name(&mut host.vrf, map);
        }
        for trap in &mut mgmt.observability.snmp.trap_hosts {
            map_opt_name(&mut trap.vrf, map);
        }
        for exp in &mut mgmt.observability.flow_exporters {
            map_opt_name(&mut exp.vrf, map);
        }
        for sub in &mut mgmt.observability.telemetry_subscriptions {
            map_opt_name(&mut sub.vrf, map);
        }
    }
}

/// Verifies that every ACL and VRF referenced by `model.management` exists on `model`.
fn validate_management_references(model: &NeutralConfig) -> Vec<(String, String, String)> {
    let Some(mgmt) = model.management.as_deref() else {
        return Vec::new();
    };
    let defined_acls: BTreeSet<&str> = model
        .ipv4_acls()
        .into_iter()
        .flat_map(BTreeMap::keys)
        .map(String::as_str)
        .collect();
    let defined_vrfs: BTreeSet<&str> = model.vrfs.keys().map(String::as_str).collect();
    let mut issues = Vec::new();

    let check_acl = |acl: &Option<String>, ctx: &str, out: &mut Vec<(String, String, String)>| {
        if let Some(name) = acl
            && !defined_acls.contains(name.as_str())
        {
            out.push(("ipv4_acl".to_string(), name.clone(), ctx.to_string()));
        }
    };
    let check_vrf = |vrf: &Option<String>, ctx: &str, out: &mut Vec<(String, String, String)>| {
        if let Some(name) = vrf
            && !name.eq_ignore_ascii_case("default")
            && !name.eq_ignore_ascii_case("vrf-also")
            && !defined_vrfs.contains(name.as_str())
        {
            out.push(("vrf".to_string(), name.clone(), ctx.to_string()));
        }
    };

    if let Some(ref ssh) = mgmt.access.ssh {
        check_acl(&ssh.acl_ipv4, "ssh", &mut issues);
        check_vrf(&ssh.vrf, "ssh", &mut issues);
    }
    for vty in &mgmt.access.vty_lines {
        check_acl(&vty.acl_in_v4, &format!("line {}", vty.name), &mut issues);
        check_vrf(&vty.vrf, &format!("line {}", vty.name), &mut issues);
    }
    for api in &mgmt.access.apis {
        check_acl(&api.acl, api.kind.as_str(), &mut issues);
        check_vrf(&api.vrf, api.kind.as_str(), &mut issues);
    }
    for grp in &mgmt.observability.snmp.v3_groups {
        check_acl(&grp.acl, &format!("snmp_group {}", grp.name), &mut issues);
    }
    for user in &mgmt.observability.snmp.v3_users {
        check_acl(
            &user.acl,
            &format!("snmp_user {}", user.username),
            &mut issues,
        );
    }
    check_acl(&mgmt.copp.host_protect_acl_v4, "copp", &mut issues);
    for ntp in &mgmt.time_and_naming.ntp_servers {
        check_vrf(&ntp.vrf, "ntp", &mut issues);
    }
    for dns in &mgmt.time_and_naming.dns_servers {
        check_vrf(&dns.vrf, "dns", &mut issues);
    }
    for host in &mgmt.observability.syslog_hosts {
        check_vrf(&host.vrf, "syslog", &mut issues);
    }

    issues
}
