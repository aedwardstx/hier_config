#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
//! Deterministic Cross-Vendor Translation Engine (`Platform A -> Platform B`).
//!
//! Translates a [`NeutralDeviceConfig`] from its source platform to any target
//! built-in [`Platform`] using a [`MigrationSpec`]:
//! - Deterministically rewrites interface, VRF, and named structure references
//!   across Ring 1a (forwarding), Ring 1b (`ManagementConfig`), Ring 2
//!   (`VendorExtension`), and optional `SourceProvenance` so zero
//!   `undefinedReferences` are introduced.
//! - Classifies Ring 2 [`VendorExtension`] entries into `MappedEquivalent`,
//!   `SafeTargetDefaultDrop`, and `ManualHardwareReview`.
//! - Enforces fail-closed security in [`RenderMode::Strict`] on unmapped management
//!   IPv4/IPv6 ACLs & VRFs, dangling [`StructureGraph`] references,
//!   `ManualHardwareReview` hardware directives, or non-empty Ring 3 residuals,
//!   while producing a structured [`TranslationReport`] in
//!   [`RenderMode::AuditDropResidual`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use hier_config_core::{Platform, Tree};
use hier_config_ir::multicast::SptThreshold;
use hier_config_ir::{
    CatalogMap, NeutralConfig, NeutralDeviceConfig, QosMatchCriterion, RenderError, RenderMode,
    ResidualConfig, SharedStrSet, SourceProvenance, StaticRouteNextHop, StructureGraph,
    StructureKind, TrackKind, VendorExtDisposition, VendorExtension,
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
    /// Explicit source-to-target named structure overrides keyed by `(StructureKind, source_name)`.
    pub structure_map: BTreeMap<(StructureKind, String), String>,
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
            structure_map: BTreeMap::new(),
            naming_policy: InterfaceNamingPolicy::CanonicalSequential,
        }
    }

    /// Replaces the explicit structure rename map on this [`MigrationSpec`].
    #[must_use]
    pub fn with_structure_map(
        mut self,
        structure_map: BTreeMap<(StructureKind, String), String>,
    ) -> Self {
        self.structure_map = structure_map;
        self
    }
}

/// Single disposition item recorded in [`TranslationReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslationDispositionEntry {
    /// Category (e.g., `"hardware"`, `"tcam"`, `"daemon"`, `"feature"`, `"management_security"`, `"undefined_reference"`).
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
    /// Effective named structure rename mapping (`(kind, source) -> target`).
    pub structure_renames: BTreeMap<(StructureKind, String), String>,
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
    /// or dangling [`StructureGraph`] references require manual review.
    ManualHardwareReviewRequired {
        /// Number of manual-review items.
        count: usize,
        /// Summary keys of blocking items.
        items: Vec<String>,
    },
    /// Fail-closed in [`RenderMode::Strict`] because a management service references
    /// an undefined or unmapped ACL/VRF.
    UnmappedManagementReference {
        /// Reference kind (`"ipv4_acl"`, `"ipv6_acl"`, or `"vrf"`).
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
                "strict translation blocked by {count} manual-review item(s): {}",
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
    let mut provenance = source.provenance.clone();

    // 1. Build deterministic interface, VRF, and structure rename maps.
    let iface_map = build_interface_rename_map(&model, spec);
    let mut vrf_map = spec.vrf_map.clone();
    let mut struct_maps: BTreeMap<StructureKind, BTreeMap<String, String>> = BTreeMap::new();
    for ((kind, src), dst) in &spec.structure_map {
        match kind {
            StructureKind::Interface => {}
            StructureKind::Vrf => {
                vrf_map.entry(src.clone()).or_insert_with(|| dst.clone());
            }
            other => {
                struct_maps
                    .entry(*other)
                    .or_default()
                    .insert(src.clone(), dst.clone());
            }
        }
    }
    report.interface_renames.clone_from(&iface_map);
    report.vrf_renames.clone_from(&vrf_map);
    for (kind, entries) in &struct_maps {
        for (src, dst) in entries {
            report
                .structure_renames
                .insert((*kind, src.clone()), dst.clone());
        }
    }

    // 2. Rewrite all interface, VRF, and named structure references across all rings.
    if !iface_map.is_empty() {
        rewrite_interfaces(&mut model, &iface_map);
        if let Some(ext) = vendor_ext.as_mut() {
            rewrite_vendor_ext_interfaces(Arc::make_mut(ext), &iface_map);
        }
        if let Some(prov_arc) = provenance.as_mut() {
            rewrite_provenance(
                Arc::make_mut(prov_arc),
                StructureKind::Interface,
                &iface_map,
            );
        }
    }
    if !vrf_map.is_empty() {
        rewrite_vrfs(&mut model, &vrf_map);
        if let Some(ext) = vendor_ext.as_mut() {
            rewrite_vendor_ext_vrfs(Arc::make_mut(ext), &vrf_map);
        }
        if let Some(prov_arc) = provenance.as_mut() {
            rewrite_provenance(Arc::make_mut(prov_arc), StructureKind::Vrf, &vrf_map);
        }
    }
    for (kind, map) in &struct_maps {
        if !map.is_empty() {
            rewrite_structures(&mut model, *kind, map);
            if *kind == StructureKind::RoutePolicy
                && let Some(ext) = vendor_ext.as_mut()
            {
                rewrite_vendor_ext_route_policies(Arc::make_mut(ext), map);
            }
            if let Some(prov_arc) = provenance.as_mut() {
                rewrite_provenance(Arc::make_mut(prov_arc), *kind, map);
            }
        }
    }

    // 3. Security check: verify every management IPv4/IPv6 ACL & VRF reference resolves.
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
    let mut reported_mgmt_refs: BTreeSet<(StructureKind, String)> = BTreeSet::new();
    for (kind, name, context) in mgmt_issues {
        let sk = match kind.as_str() {
            "ipv4_acl" => Some(StructureKind::Ipv4Acl),
            "ipv6_acl" => Some(StructureKind::Ipv6Acl),
            "vrf" => Some(StructureKind::Vrf),
            _ => None,
        };
        if let Some(sk) = sk {
            reported_mgmt_refs.insert((sk, name.clone()));
        }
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
            let (bucket, detail) = match row.portability {
                VendorExtDisposition::MappedEquivalent => {
                    if row.key == "system_jumbomtu"
                        && let Ok(mtu) = row.value.parse::<u32>()
                    {
                        target_ext.data_mut().system_jumbomtu = Some(mtu);
                    }
                    (
                        &mut report.mapped_equivalents,
                        "automatically mapped to target platform equivalent",
                    )
                }
                VendorExtDisposition::SafeTargetDefaultDrop => (
                    &mut report.safe_drops,
                    "source platform toggle safely dropped on target",
                ),
                VendorExtDisposition::ManualHardwareReview => (
                    &mut report.manual_reviews,
                    "hardware/daemon/script directive requires manual review on target",
                ),
            };
            bucket.push(TranslationDispositionEntry {
                category: row.category,
                key: row.key,
                value: row.value,
                disposition: row.portability,
                detail: detail.to_string(),
            });
        }
        if !target_ext.data().is_empty() {
            vendor_ext = Some(Arc::new(target_ext));
        }
    }

    // 5. Enforce StructureGraph referential integrity on the rewritten target device.
    let candidate = NeutralDeviceConfig {
        neutral: model,
        vendor_ext,
        residual: source.residual.clone(),
        provenance,
    };
    let post_graph = StructureGraph::from_device(&candidate);
    for sref in post_graph.undefined_references() {
        if reported_mgmt_refs.contains(&(sref.target.kind, sref.target.name.clone())) {
            continue;
        }
        report.manual_reviews.push(TranslationDispositionEntry {
            category: "undefined_reference".to_string(),
            key: format!("{:?}:{}", sref.target.kind, sref.target.name),
            value: sref.context.clone(),
            disposition: VendorExtDisposition::ManualHardwareReview,
            detail: format!(
                "reference '{}' targets undefined {:?} '{}'",
                sref.context, sref.target.kind, sref.target.name
            ),
        });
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

    // 6. Render to target platform (enforcing strict Ring 3 residual checks).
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
    for ((kind, src), dst) in &spec.structure_map {
        if *kind == StructureKind::Interface {
            map.entry(src.clone()).or_insert_with(|| dst.clone());
        }
    }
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

fn map_in_place(val: &mut String, map: &BTreeMap<String, String>) {
    if let Some(new_val) = map.get(val.as_str()) {
        val.clone_from(new_val);
    }
}

fn map_opt_name(opt: &mut Option<String>, map: &BTreeMap<String, String>) {
    if let Some(val) = opt.as_mut() {
        map_in_place(val, map);
    }
}

fn map_vec(vals: &mut [String], map: &BTreeMap<String, String>) {
    for val in vals {
        map_in_place(val, map);
    }
}

fn map_btree_set(set: &mut BTreeSet<String>, map: &BTreeMap<String, String>) {
    if set.is_empty() {
        return;
    }
    let old = std::mem::take(set);
    for item in old {
        set.insert(map_name(&item, map));
    }
}

fn map_shared_str_set(set: &mut SharedStrSet, map: &BTreeMap<String, String>) {
    if set.is_empty() || !set.iter().any(|item| map.contains_key(item)) {
        return;
    }
    let mut rebuilt = SharedStrSet::new();
    rebuilt.extend_strings(set.iter().map(|item| map_name(item, map)));
    *set = rebuilt;
}

fn rekey_btree_map<V>(target: &mut BTreeMap<String, V>, map: &BTreeMap<String, String>) {
    if target.is_empty() {
        return;
    }
    let old = std::mem::take(target);
    for (k, v) in old {
        target.insert(map_name(&k, map), v);
    }
}

fn rekey_named_btree_map<V>(
    target: &mut BTreeMap<String, V>,
    map: &BTreeMap<String, String>,
    set_name: impl Fn(&mut V, &str),
) {
    if target.is_empty() {
        return;
    }
    let old = std::mem::take(target);
    for (k, mut v) in old {
        let new_k = map_name(&k, map);
        set_name(&mut v, &new_k);
        target.insert(new_k, v);
    }
}

fn rekey_named_catalog_map<V: Clone>(
    target: &mut CatalogMap<V>,
    map: &BTreeMap<String, String>,
    set_name: impl Fn(&mut V, &str),
) {
    if target.is_empty() {
        return;
    }
    let old = std::mem::take(target).into_owned_map();
    for (k, mut arc_v) in old {
        let new_k = map_name(k.as_ref(), map);
        if new_k != k.as_ref() {
            set_name(Arc::make_mut(&mut arc_v), &new_k);
        }
        target.insert(new_k, arc_v);
    }
}

fn rewrite_dormant_structures(
    model: &mut NeutralConfig,
    kind: StructureKind,
    map: &BTreeMap<String, String>,
) {
    if let Some(dormant) = model.dormant_structures.as_deref_mut() {
        let old = std::mem::take(dormant);
        for mut id in old {
            if id.kind == kind {
                map_in_place(&mut id.name, map);
            }
            dormant.insert(id);
        }
    }
}

fn rewrite_provenance(
    prov: &mut SourceProvenance,
    kind: StructureKind,
    map: &BTreeMap<String, String>,
) {
    if !prov.definition_lines.is_empty() {
        let old = std::mem::take(&mut prov.definition_lines);
        for (mut id, lines) in old {
            if id.kind == kind {
                map_in_place(&mut id.name, map);
            }
            prov.definition_lines.insert(id, lines);
        }
    }
    if !prov.reference_lines.is_empty() {
        let old = std::mem::take(&mut prov.reference_lines);
        for ((mut id, ctx), line) in old {
            if id.kind == kind {
                map_in_place(&mut id.name, map);
            }
            prov.reference_lines.insert((id, ctx), line);
        }
    }
}

fn rewrite_vendor_ext_interfaces(ext: &mut VendorExtension, map: &BTreeMap<String, String>) {
    let data = ext.data_mut();
    rekey_btree_map(&mut data.port_breakouts, map);
    rekey_btree_map(&mut data.interface_cbac_in, map);
    rekey_btree_map(&mut data.interface_cbac_out, map);
    rekey_btree_map(&mut data.interface_filter_groups, map);
    rekey_btree_map(&mut data.interface_extra_flags, map);
    rekey_btree_map(&mut data.interface_extra_kv, map);
    if !data.interface_peers.is_empty() {
        let old = std::mem::take(&mut data.interface_peers);
        for (k, mut v) in old {
            map_in_place(&mut v, map);
            data.interface_peers.insert(map_name(&k, map), v);
        }
    }
}

fn rewrite_vendor_ext_vrfs(ext: &mut VendorExtension, map: &BTreeMap<String, String>) {
    for rg in ext.data_mut().rib_groups.values_mut() {
        map_opt_name(&mut rg.source_vrf, map);
        map_vec(&mut rg.target_vrfs, map);
    }
}

fn rewrite_vendor_ext_route_policies(ext: &mut VendorExtension, map: &BTreeMap<String, String>) {
    for rg in ext.data_mut().rib_groups.values_mut() {
        map_opt_name(&mut rg.import_policy, map);
    }
}

fn rewrite_structures(
    model: &mut NeutralConfig,
    kind: StructureKind,
    map: &BTreeMap<String, String>,
) {
    match kind {
        StructureKind::Interface => {
            rewrite_interfaces(model, map);
            return;
        }
        StructureKind::Vrf => {
            rewrite_vrfs(model, map);
            return;
        }
        StructureKind::Ipv4Acl => rewrite_ipv4_acls(model, map),
        StructureKind::Ipv6Acl => rewrite_ipv6_acls(model, map),
        StructureKind::PrefixList => rewrite_prefix_lists(model, map),
        StructureKind::RoutePolicy => rewrite_route_policies(model, map),
        StructureKind::CommunityList => rewrite_community_lists(model, map),
        StructureKind::AsPathAccessList => rewrite_as_path_lists(model, map),
        StructureKind::RouteCondition => rewrite_route_conditions(model, map),
        StructureKind::NetworkObjectGroup => rewrite_network_object_groups(model, map),
        StructureKind::ServiceObjectGroup => rewrite_service_object_groups(model, map),
        StructureKind::NatPool => rewrite_nat_pools(model, map),
        StructureKind::SecurityZone => rewrite_security_zones(model, map),
        StructureKind::FirewallPolicy => {
            if let Some(sec) = model.security.as_mut().map(Arc::make_mut) {
                for rule_arc in &mut sec.zone_policies {
                    if let Some(new_name) = map.get(rule_arc.name.as_str()) {
                        Arc::make_mut(rule_arc).name = new_name.as_str().into();
                    }
                }
            }
        }
        StructureKind::PbrPolicy => rewrite_pbr_policies(model, map),
        StructureKind::LbPool => rewrite_lb_pools(model, map),
        StructureKind::VirtualServer => {
            if let Some(svc) = model.services.as_mut() {
                rekey_named_btree_map(&mut Arc::make_mut(svc).virtual_servers, map, |vs, n| {
                    vs.name = n.to_string();
                });
            }
        }
        StructureKind::NacUserRole => {
            if let Some(svc) = model.services.as_mut() {
                rekey_named_btree_map(&mut Arc::make_mut(svc).nac_user_roles, map, |role, n| {
                    role.name = n.to_string();
                });
            }
        }
        StructureKind::QosClassMap => rewrite_qos_class_maps(model, map),
        StructureKind::QosPolicyMap => rewrite_qos_policy_maps(model, map),
        StructureKind::BfdProfile => rewrite_bfd_profiles(model, map),
        StructureKind::Vlan => {}
    }
    rewrite_dormant_structures(model, kind, map);
}

fn rewrite_ipv4_acls(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    if let Some(sec) = model.security.as_mut().map(Arc::make_mut) {
        rekey_named_catalog_map(&mut sec.ipv4_acls, map, |acl, n| acl.name = n.to_string());
        for rule_arc in &mut sec.zone_policies {
            if rule_arc
                .match_ipv4_acls()
                .iter()
                .any(|a| map.contains_key(a.as_str()))
            {
                map_vec(
                    &mut Arc::make_mut(rule_arc).extras_mut().match_ipv4_acls,
                    map,
                );
            }
        }
        for rule in &mut sec.nat_rules {
            map_opt_name(&mut rule.match_acl, map);
        }
    }
    for iface in model.interfaces.values_mut() {
        if let Some(sec_arc) = iface.security.as_mut() {
            let sec = Arc::make_mut(sec_arc);
            map_opt_name(&mut sec.ingress_ipv4_acl, map);
            map_opt_name(&mut sec.egress_ipv4_acl, map);
        }
    }
    if let Some(sw) = model.switching.as_mut() {
        for bridge in &mut Arc::make_mut(sw).transparent_bridges {
            map_opt_name(&mut bridge.inline_acl, map);
        }
    }
    for bgp in &mut model.routing_mut().bgp_processes {
        for pg in bgp.peer_groups.values_mut() {
            map_opt_name(&mut pg.distribute_list_in, map);
            map_opt_name(&mut pg.distribute_list_out, map);
        }
        for nbr in bgp.neighbors.values_mut() {
            map_opt_name(&mut nbr.distribute_list_in, map);
            map_opt_name(&mut nbr.distribute_list_out, map);
        }
    }
    for isis in &mut model.routing_mut().isis_processes {
        for leak in &mut isis.l2_to_l1_leaks {
            map_opt_name(&mut leak.acl, map);
        }
    }
    if let Some(mc) = model.routing_mut().multicast.as_deref_mut() {
        for vrf_mc in mc.vrfs.values_mut() {
            if let SptThreshold::InfinityAcl(acl) = &mut vrf_mc.spt_switchover {
                map_in_place(acl, map);
            }
            map_opt_name(&mut vrf_mc.ssm_policy_acl, map);
            for rp in &mut vrf_mc.rp_config.static_rps {
                if rp.rp_addr.is_ipv4() {
                    map_opt_name(&mut rp.group_acl, map);
                }
            }
            for cand in vrf_mc
                .rp_config
                .rp_candidates
                .iter_mut()
                .chain(&mut vrf_mc.rp_config.auto_rp_candidates)
            {
                map_opt_name(&mut cand.group_acl, map);
            }
            if let Some(msdp) = &mut vrf_mc.msdp {
                for peer in &mut msdp.peers {
                    map_opt_name(&mut peer.sa_filter_in, map);
                    map_opt_name(&mut peer.sa_filter_out, map);
                }
            }
            if let Some(mvpn) = &mut vrf_mc.mvpn {
                for spmsi in &mut mvpn.data_mdt_or_spmsi {
                    map_opt_name(&mut spmsi.acl_match, map);
                }
            }
        }
        for icfg in mc.interfaces.values_mut() {
            map_opt_name(&mut icfg.boundary_acl, map);
            for ssm in &mut icfg.ssm_maps {
                map_in_place(&mut ssm.group_acl, map);
            }
        }
    }
    if !model.policy.route_policies.is_empty() {
        for rp in Arc::make_mut(&mut model.policy).route_policies.values_mut() {
            for stmt in &mut Arc::make_mut(rp).statements {
                map_vec(&mut stmt.match_acls, map);
            }
        }
    }
    if let Some(ov) = model.overlays.as_deref_mut() {
        for pbr in ov.pbr_policies.values_mut() {
            for entry in &mut pbr.entries {
                map_opt_name(&mut entry.match_acl, map);
                map_vec(&mut entry.match_acls, map);
            }
        }
    }
    if let Some(svc) = model.services.as_mut() {
        let svc = Arc::make_mut(svc);
        for vs in svc.virtual_servers.values_mut() {
            map_opt_name(&mut vs.source_filter_acl, map);
        }
        for cm in svc.qos_class_maps.values_mut() {
            for clause in &mut cm.clauses {
                if let QosMatchCriterion::Ipv4AccessGroup(acl) = &mut clause.criterion {
                    map_in_place(acl, map);
                }
            }
        }
    }
    if let Some(mgmt_arc) = model.management.as_mut() {
        let mgmt = Arc::make_mut(mgmt_arc);
        if let Some(ssh) = mgmt.access.ssh.as_mut() {
            map_opt_name(&mut ssh.acl_ipv4, map);
        }
        for vty in &mut mgmt.access.vty_lines {
            map_opt_name(&mut vty.acl_in_v4, map);
        }
        if let Some(con) = mgmt.access.console.as_mut() {
            map_opt_name(&mut con.acl_in_v4, map);
        }
        for api in &mut mgmt.access.apis {
            map_opt_name(&mut api.acl, map);
        }
        for comm in &mut mgmt.observability.snmp.communities {
            map_opt_name(&mut comm.client_filter, map);
        }
        for grp in &mut mgmt.observability.snmp.v3_groups {
            map_opt_name(&mut grp.acl, map);
        }
        for user in &mut mgmt.observability.snmp.v3_users {
            map_opt_name(&mut user.acl, map);
        }
        map_opt_name(&mut mgmt.copp.host_protect_acl_v4, map);
    }
}

fn rewrite_ipv6_acls(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    if let Some(sec) = model.security.as_mut().map(Arc::make_mut) {
        rekey_named_catalog_map(&mut sec.ipv6_acls, map, |acl, n| acl.name = n.to_string());
        for rule_arc in &mut sec.zone_policies {
            if rule_arc
                .match_ipv6_acls()
                .iter()
                .any(|a| map.contains_key(a.as_str()))
            {
                map_vec(
                    &mut Arc::make_mut(rule_arc).extras_mut().match_ipv6_acls,
                    map,
                );
            }
        }
        for rule in &mut sec.nat_rules {
            map_opt_name(&mut rule.match_acl, map);
        }
    }
    for iface in model.interfaces.values_mut() {
        if let Some(sec_arc) = iface.security.as_mut() {
            let sec = Arc::make_mut(sec_arc);
            map_opt_name(&mut sec.ingress_ipv6_acl, map);
            map_opt_name(&mut sec.egress_ipv6_acl, map);
        }
    }
    for bgp in &mut model.routing_mut().bgp_processes {
        if let Some(v6) = bgp.ipv6_unicast.as_mut() {
            for nbr in &mut v6.activated_neighbors {
                map_opt_name(&mut nbr.distribute_list_in, map);
                map_opt_name(&mut nbr.distribute_list_out, map);
            }
        }
    }
    if let Some(mc) = model.routing_mut().multicast.as_deref_mut() {
        for vrf_mc in mc.vrfs.values_mut() {
            for rp in &mut vrf_mc.rp_config.static_rps {
                if rp.rp_addr.is_ipv6() {
                    map_opt_name(&mut rp.group_acl, map);
                }
            }
        }
    }
    if !model.policy.route_policies.is_empty() {
        for rp in Arc::make_mut(&mut model.policy).route_policies.values_mut() {
            for stmt in &mut Arc::make_mut(rp).statements {
                map_vec(&mut stmt.match_acls, map);
            }
        }
    }
    if let Some(ov) = model.overlays.as_deref_mut() {
        for pbr in ov.pbr_policies.values_mut() {
            for entry in &mut pbr.entries {
                map_opt_name(&mut entry.match_acl, map);
                map_vec(&mut entry.match_acls, map);
            }
        }
    }
    if let Some(svc) = model.services.as_mut() {
        let svc = Arc::make_mut(svc);
        for vs in svc.virtual_servers.values_mut() {
            map_opt_name(&mut vs.source_filter_acl, map);
        }
        for cm in svc.qos_class_maps.values_mut() {
            for clause in &mut cm.clauses {
                if let QosMatchCriterion::Ipv6AccessGroup(acl) = &mut clause.criterion {
                    map_in_place(acl, map);
                }
            }
        }
    }
    if let Some(mgmt_arc) = model.management.as_mut() {
        let mgmt = Arc::make_mut(mgmt_arc);
        if let Some(ssh) = mgmt.access.ssh.as_mut() {
            map_opt_name(&mut ssh.acl_ipv6, map);
        }
        for vty in &mut mgmt.access.vty_lines {
            map_opt_name(&mut vty.acl_in_v6, map);
        }
        if let Some(con) = mgmt.access.console.as_mut() {
            map_opt_name(&mut con.acl_in_v6, map);
        }
        map_opt_name(&mut mgmt.copp.host_protect_acl_v6, map);
    }
}

fn rewrite_prefix_lists(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    if !model.policy.prefix_lists.is_empty() || !model.policy.route_policies.is_empty() {
        let policy = Arc::make_mut(&mut model.policy);
        rekey_named_catalog_map(&mut policy.prefix_lists, map, |pl, n| {
            pl.name = n.to_string();
        });
        for rp in policy.route_policies.values_mut() {
            for stmt in &mut Arc::make_mut(rp).statements {
                map_vec(&mut stmt.match_prefix_lists, map);
                map_vec(&mut stmt.match_not_prefix_lists, map);
            }
        }
    }
    for bgp in &mut model.routing_mut().bgp_processes {
        for pg in bgp.peer_groups.values_mut() {
            map_opt_name(&mut pg.distribute_list_in, map);
            map_opt_name(&mut pg.distribute_list_out, map);
        }
        for nbr in bgp.neighbors.values_mut() {
            map_opt_name(&mut nbr.distribute_list_in, map);
            map_opt_name(&mut nbr.distribute_list_out, map);
        }
        if let Some(v6) = bgp.ipv6_unicast.as_mut() {
            for nbr in &mut v6.activated_neighbors {
                map_opt_name(&mut nbr.distribute_list_in, map);
                map_opt_name(&mut nbr.distribute_list_out, map);
            }
        }
    }
    for isis in &mut model.routing_mut().isis_processes {
        for leak in &mut isis.l2_to_l1_leaks {
            map_opt_name(&mut leak.prefix_list, map);
        }
    }
    if let Some(ov) = model.overlays.as_deref_mut() {
        for pbr in ov.pbr_policies.values_mut() {
            for entry in &mut pbr.entries {
                map_vec(&mut entry.match_prefix_lists, map);
            }
        }
    }
}

fn rewrite_route_policies(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    if !model.policy.route_policies.is_empty() {
        let policy = Arc::make_mut(&mut model.policy);
        rekey_named_catalog_map(&mut policy.route_policies, map, |rp, n| {
            rp.name = n.to_string();
        });
        for rp in policy.route_policies.values_mut() {
            for stmt in &mut Arc::make_mut(rp).statements {
                map_opt_name(&mut stmt.call_policy, map);
                map_vec(&mut stmt.match_policies, map);
            }
        }
    }
    for vrf in model.vrfs.values_mut() {
        if let Some(leak) = vrf.leak_policy.as_deref_mut() {
            map_opt_name(&mut leak.import_route_map, map);
            map_opt_name(&mut leak.export_route_map, map);
        }
    }
    for bgp in &mut model.routing_mut().bgp_processes {
        for pg in bgp.peer_groups.values_mut() {
            map_opt_name(&mut pg.import_policy, map);
            map_opt_name(&mut pg.export_policy, map);
            map_vec(&mut pg.import_policy_chain, map);
            map_vec(&mut pg.export_policy_chain, map);
            map_opt_name(&mut pg.default_originate_route_map, map);
            for cond in &mut pg.conditional_advertisements {
                map_in_place(&mut cond.advertise_map, map);
                map_in_place(&mut cond.condition_map, map);
            }
        }
        for nbr in bgp.neighbors.values_mut() {
            map_opt_name(&mut nbr.import_policy, map);
            map_opt_name(&mut nbr.export_policy, map);
            map_vec(&mut nbr.import_policy_chain, map);
            map_vec(&mut nbr.export_policy_chain, map);
            map_opt_name(&mut nbr.default_originate_route_map, map);
            for cond in &mut nbr.conditional_advertisements {
                map_in_place(&mut cond.advertise_map, map);
                map_in_place(&mut cond.condition_map, map);
            }
        }
        if let Some(v6) = bgp.ipv6_unicast.as_mut() {
            for nbr in &mut v6.activated_neighbors {
                map_opt_name(&mut nbr.import_policy, map);
                map_opt_name(&mut nbr.export_policy, map);
                map_vec(&mut nbr.import_policy_chain, map);
                map_vec(&mut nbr.export_policy_chain, map);
                map_opt_name(&mut nbr.default_originate_route_map, map);
            }
        }
        for agg in &mut bgp.aggregates {
            map_opt_name(&mut agg.attribute_policy, map);
        }
        for pol in bgp.network_policies.values_mut() {
            map_in_place(pol, map);
        }
        for inj in &mut bgp.conditional_injections {
            map_in_place(&mut inj.inject_map, map);
            map_in_place(&mut inj.exist_map, map);
        }
        map_opt_name(&mut bgp.resolution_import_policy, map);
        map_opt_name(&mut bgp.redistribute_connected_policy, map);
        map_opt_name(&mut bgp.redistribute_static_policy, map);
        map_opt_name(&mut bgp.redistribute_ospf_policy, map);
        map_opt_name(&mut bgp.redistribute_rip_policy, map);
        map_opt_name(&mut bgp.redistribute_eigrp_policy, map);
        map_opt_name(&mut bgp.redistribute_isis_policy, map);
    }
    for ospf in &mut model.routing_mut().ospf_processes {
        if let Some(adv) = ospf.advanced.as_deref_mut() {
            for pol in adv.redistribute_policies.values_mut() {
                map_opt_name(&mut pol.route_map, map);
            }
            for pol in adv.redistribute_eigrp.values_mut() {
                map_opt_name(&mut pol.route_map, map);
            }
            if let Some(dio) = adv.default_information_originate.as_mut() {
                map_opt_name(&mut dio.route_map, map);
            }
        }
    }
    for isis in &mut model.routing_mut().isis_processes {
        for redist in &mut isis.redistributions {
            map_opt_name(&mut redist.route_map, map);
        }
        for leak in &mut isis.l2_to_l1_leaks {
            map_opt_name(&mut leak.route_map, map);
        }
    }
    for eigrp in &mut model.routing_mut().eigrp_processes {
        map_opt_name(&mut eigrp.redistribute_connected_policy, map);
        map_opt_name(&mut eigrp.redistribute_static_policy, map);
        map_opt_name(&mut eigrp.redistribute_bgp_policy, map);
        map_opt_name(&mut eigrp.redistribute_ospf_policy, map);
        for entry in eigrp.redistribute_eigrp.values_mut() {
            map_opt_name(&mut entry.route_map, map);
        }
    }
    if let Some(mc) = model.routing_mut().multicast.as_deref_mut() {
        if let Some(mbgp) = mc.mbgp.as_mut() {
            for nbr in &mut mbgp.neighbors {
                map_opt_name(&mut nbr.import_policy, map);
                map_opt_name(&mut nbr.export_policy, map);
            }
        }
        if let Some(mvpn_bgp) = mc.mvpn_bgp.as_mut() {
            for nbr in &mut mvpn_bgp.neighbors {
                map_opt_name(&mut nbr.import_policy, map);
                map_opt_name(&mut nbr.export_policy, map);
            }
        }
    }
    if let Some(sec) = model.security.as_mut().map(Arc::make_mut) {
        for rule in &mut sec.nat_rules {
            map_opt_name(&mut rule.match_route_map, map);
        }
    }
}

fn rewrite_community_lists(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    if !model.policy.community_lists.is_empty() || !model.policy.route_policies.is_empty() {
        let policy = Arc::make_mut(&mut model.policy);
        rekey_named_catalog_map(&mut policy.community_lists, map, |cl, n| {
            cl.name = n.to_string();
        });
        for rp in policy.route_policies.values_mut() {
            for stmt in &mut Arc::make_mut(rp).statements {
                map_vec(&mut stmt.match_communities, map);
                map_vec(&mut stmt.match_not_communities, map);
                map_vec(&mut stmt.set_communities, map);
                map_vec(&mut stmt.add_communities, map);
                map_vec(&mut stmt.delete_communities, map);
            }
        }
    }
}

fn rewrite_as_path_lists(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    if !model.policy.as_path_lists.is_empty() || !model.policy.route_policies.is_empty() {
        let policy = Arc::make_mut(&mut model.policy);
        rekey_named_catalog_map(&mut policy.as_path_lists, map, |apl, n| {
            apl.name = n.to_string();
        });
        for rp in policy.route_policies.values_mut() {
            for stmt in &mut Arc::make_mut(rp).statements {
                map_vec(&mut stmt.match_as_path_lists, map);
            }
        }
    }
    for bgp in &mut model.routing_mut().bgp_processes {
        for pg in bgp.peer_groups.values_mut() {
            map_opt_name(&mut pg.filter_list_in, map);
            map_opt_name(&mut pg.filter_list_out, map);
        }
        for nbr in bgp.neighbors.values_mut() {
            map_opt_name(&mut nbr.filter_list_in, map);
            map_opt_name(&mut nbr.filter_list_out, map);
        }
        if let Some(v6) = bgp.ipv6_unicast.as_mut() {
            for nbr in &mut v6.activated_neighbors {
                map_opt_name(&mut nbr.filter_list_in, map);
                map_opt_name(&mut nbr.filter_list_out, map);
            }
        }
    }
}

fn rewrite_route_conditions(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    if !model.policy.route_conditions.is_empty() || !model.policy.route_policies.is_empty() {
        let policy = Arc::make_mut(&mut model.policy);
        rekey_named_catalog_map(&mut policy.route_conditions, map, |rc, n| {
            rc.name = n.to_string();
        });
        for rp in policy.route_policies.values_mut() {
            for stmt in &mut Arc::make_mut(rp).statements {
                map_vec(&mut stmt.match_conditions, map);
            }
        }
    }
}

fn rewrite_network_object_groups(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let Some(sec) = model.security.as_mut().map(Arc::make_mut) else {
        return;
    };
    rekey_named_catalog_map(&mut sec.network_object_groups, map, |og, n| {
        og.name = n.into();
    });
    for og_arc in sec.network_object_groups.values_mut() {
        if og_arc
            .nested_groups()
            .iter()
            .any(|g| map.contains_key(g.as_str()))
        {
            for item in &mut Arc::make_mut(og_arc).extra_mut().nested_groups {
                if let Some(new_name) = map.get(item.as_str()) {
                    *item = new_name.as_str().into();
                }
            }
        }
    }
    for acl in sec.ipv4_acls.values_mut().chain(sec.l2_acls.values_mut()) {
        for line in &mut Arc::make_mut(acl).lines {
            map_opt_name(&mut line.src_object_group, map);
            map_opt_name(&mut line.dst_object_group, map);
        }
    }
    for acl in sec.ipv6_acls.values_mut() {
        for line in &mut Arc::make_mut(acl).lines {
            map_opt_name(&mut line.src_object_group, map);
            map_opt_name(&mut line.dst_object_group, map);
        }
    }
    for rule_arc in &mut sec.zone_policies {
        if rule_arc
            .src_object_groups
            .iter()
            .chain(rule_arc.dst_object_groups.iter())
            .any(|g| map.contains_key(g))
        {
            let rule = Arc::make_mut(rule_arc);
            map_shared_str_set(&mut rule.src_object_groups, map);
            map_shared_str_set(&mut rule.dst_object_groups, map);
        }
    }
}

fn rewrite_service_object_groups(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let Some(sec) = model.security.as_mut().map(Arc::make_mut) else {
        return;
    };
    rekey_named_catalog_map(&mut sec.service_object_groups, map, |sog, n| {
        sog.name = n.into();
    });
    for sog_arc in sec.service_object_groups.values_mut() {
        if sog_arc
            .nested_groups
            .iter()
            .any(|g| map.contains_key(g.as_str()))
        {
            map_vec(&mut Arc::make_mut(sog_arc).nested_groups, map);
        }
    }
    rekey_named_catalog_map(&mut sec.application_groups, map, |ag, n| {
        ag.name = n.to_string();
    });
    for acl in sec.ipv4_acls.values_mut().chain(sec.l2_acls.values_mut()) {
        for line in &mut Arc::make_mut(acl).lines {
            map_opt_name(&mut line.service_object_group, map);
        }
    }
    for acl in sec.ipv6_acls.values_mut() {
        for line in &mut Arc::make_mut(acl).lines {
            map_opt_name(&mut line.service_object_group, map);
        }
    }
    for rule_arc in &mut sec.zone_policies {
        if rule_arc.applications.iter().any(|a| map.contains_key(a)) {
            map_shared_str_set(&mut Arc::make_mut(rule_arc).applications, map);
        }
    }
}

fn rewrite_nat_pools(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let Some(sec) = model.security.as_mut().map(Arc::make_mut) else {
        return;
    };
    rekey_named_btree_map(&mut sec.nat_pools, map, |pool, n| {
        pool.name = n.to_string();
    });
    for rule in &mut sec.nat_rules {
        map_opt_name(&mut rule.pool_name, map);
    }
}

fn rewrite_security_zones(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let Some(sec) = model.security.as_mut().map(Arc::make_mut) else {
        return;
    };
    rekey_named_btree_map(&mut sec.security_zones, map, |zone, n| {
        zone.name = n.to_string();
    });
    for rule_arc in &mut sec.zone_policies {
        if rule_arc
            .src_zones
            .iter()
            .chain(rule_arc.dst_zones.iter())
            .any(|z| map.contains_key(z))
        {
            let rule = Arc::make_mut(rule_arc);
            map_shared_str_set(&mut rule.src_zones, map);
            map_shared_str_set(&mut rule.dst_zones, map);
        }
    }
}

fn rewrite_pbr_policies(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    if let Some(ov) = model.overlays.as_deref_mut() {
        rekey_named_btree_map(&mut ov.pbr_policies, map, |pbr, n| {
            pbr.name = n.to_string();
        });
    }
    for iface in model.interfaces.values_mut() {
        if let Some(sec_arc) = iface.security.as_mut() {
            let sec = Arc::make_mut(sec_arc);
            map_opt_name(&mut sec.pbr_policy, map);
            map_opt_name(&mut sec.ipv6_pbr_policy, map);
        }
    }
}

fn rewrite_lb_pools(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let Some(svc) = model.services.as_mut() else {
        return;
    };
    let svc = Arc::make_mut(svc);
    rekey_named_btree_map(&mut svc.lb_pools, map, |pool, n| {
        pool.name = n.to_string();
    });
    for vs in svc.virtual_servers.values_mut() {
        map_in_place(&mut vs.pool_name, map);
    }
}

fn rewrite_qos_class_maps(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let Some(svc) = model.services.as_mut() else {
        return;
    };
    let svc = Arc::make_mut(svc);
    rekey_named_btree_map(&mut svc.qos_class_maps, map, |cm, n| {
        cm.name = n.to_string();
    });
    for pm in svc.qos_policy_maps.values_mut() {
        for cls in &mut pm.classes {
            map_in_place(&mut cls.class_name, map);
        }
    }
}

fn rewrite_qos_policy_maps(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    if let Some(svc) = model.services.as_mut() {
        let svc = Arc::make_mut(svc);
        rekey_named_btree_map(&mut svc.qos_policy_maps, map, |pm, n| {
            pm.name = n.to_string();
        });
        for pm in svc.qos_policy_maps.values_mut() {
            for cls in &mut pm.classes {
                map_opt_name(&mut cls.service_policy, map);
            }
        }
    }
    for iface in model.interfaces.values_mut() {
        if let Some(svc_arc) = iface.services.as_mut() {
            let svc = Arc::make_mut(svc_arc);
            map_opt_name(&mut svc.service_policy_in, map);
            map_opt_name(&mut svc.service_policy_out, map);
        }
    }
    if let Some(mgmt_arc) = model.management.as_mut() {
        let mgmt = Arc::make_mut(mgmt_arc);
        map_opt_name(&mut mgmt.copp.service_policy_in, map);
        map_opt_name(&mut mgmt.copp.service_policy_out, map);
    }
}

fn rewrite_bfd_profiles(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    rekey_named_btree_map(&mut model.routing_mut().bfd_profiles, map, |profile, n| {
        profile.name = n.to_string();
    });
    for iface in model.interfaces.values_mut() {
        if let Some(proto) = iface.protocols.as_mut() {
            let proto = Arc::make_mut(proto);
            if let Some(bfd) = proto.bfd.as_mut() {
                map_opt_name(&mut bfd.profile, map);
            }
            if let Some(isis) = proto.isis.as_mut()
                && let Some(bfd) = isis.bfd.as_mut()
            {
                map_opt_name(&mut bfd.profile, map);
            }
        }
    }
    for ospf in &mut model.routing_mut().ospf_processes {
        if let Some(adv) = ospf.advanced.as_deref_mut() {
            for bfd in adv.bfd_interfaces.values_mut() {
                map_opt_name(&mut bfd.profile, map);
            }
        }
    }
}

fn rewrite_interfaces(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let old_ifaces = std::mem::take(&mut model.interfaces);
    for (k, mut iface) in old_ifaces {
        let new_k = map_name(&k, map);
        iface.name = new_k.as_str().into();
        if let Some(bundle) = iface.bundle_id()
            && let Some(new_name) = map.get(bundle)
        {
            iface.set_bundle_id(new_name.clone());
        }
        if let Some(l3) = iface.l3.as_deref_mut() {
            map_opt_name(&mut l3.unnumbered_donor, map);
            for arp in &mut l3.static_arp_entries {
                map_opt_name(&mut arp.l2_interface, map);
            }
        }
        if let Some(svc_arc) = iface.services.as_mut() {
            for helper in &mut Arc::make_mut(svc_arc).dhcp_helpers {
                map_opt_name(&mut helper.source_interface, map);
            }
        }
        model.interfaces.insert(new_k, iface);
    }

    if let Some(sw) = model.switching.as_mut() {
        let sw = Arc::make_mut(sw);
        if let Some(mlag) = sw.mlag.as_mut() {
            map_opt_name(&mut mlag.local_interface, map);
            map_opt_name(&mut mlag.peer_link, map);
            for lag in mlag.member_lags.values_mut() {
                map_in_place(lag, map);
            }
        }
        if let Some(lldp) = sw.lldp.as_deref_mut() {
            map_btree_set(&mut lldp.interfaces, map);
            map_btree_set(&mut lldp.med_interfaces, map);
        }
        for bridge in &mut sw.transparent_bridges {
            map_in_place(&mut bridge.ingress_iface, map);
            map_in_place(&mut bridge.egress_iface, map);
        }
    }

    for route in &mut model.routing_mut().static_routes {
        match &mut route.next_hop {
            StaticRouteNextHop::Interface { interface: iface }
            | StaticRouteNextHop::InterfaceAndIp {
                interface: iface, ..
            } => map_in_place(iface, map),
            _ => {}
        }
    }

    for bgp in &mut model.routing_mut().bgp_processes {
        for pg in bgp.peer_groups.values_mut() {
            map_opt_name(&mut pg.update_source, map);
        }
        for neighbor in bgp.neighbors.values_mut() {
            map_opt_name(&mut neighbor.update_source, map);
        }
        rekey_named_btree_map(&mut bgp.interface_neighbors, map, |nbr, n| {
            nbr.interface = n.to_string();
        });
    }

    for ospf in &mut model.routing_mut().ospf_processes {
        map_btree_set(&mut ospf.passive_interfaces, map);
        map_btree_set(&mut ospf.active_interfaces, map);
        rekey_btree_map(&mut ospf.interface_areas, map);
        rekey_btree_map(&mut ospf.interface_costs, map);
        if let Some(adv) = ospf.advanced.as_deref_mut() {
            rekey_btree_map(&mut adv.ospf_network_type, map);
            map_btree_set(&mut adv.ospf_non_broadcast_interfaces, map);
            rekey_btree_map(&mut adv.ospf_priority, map);
            rekey_btree_map(&mut adv.ospf_hello_interval, map);
            rekey_btree_map(&mut adv.ospf_dead_interval, map);
            rekey_btree_map(&mut adv.bfd_interfaces, map);
            map_btree_set(&mut adv.ospf_mtu_ignore, map);
            rekey_btree_map(&mut adv.ospf_cost_fallback, map);
        }
    }

    for ospfv3 in &mut model.routing_mut().ospfv3_processes {
        map_btree_set(&mut ospfv3.passive_interfaces, map);
        rekey_btree_map(&mut ospfv3.interfaces, map);
    }

    for isis in &mut model.routing_mut().isis_processes {
        map_btree_set(&mut isis.passive_interfaces, map);
        map_btree_set(&mut isis.active_interfaces, map);
    }

    for eigrp in &mut model.routing_mut().eigrp_processes {
        map_btree_set(&mut eigrp.passive_interfaces, map);
        map_btree_set(&mut eigrp.active_interfaces, map);
    }

    for rip in &mut model.routing_mut().rip_processes {
        map_btree_set(&mut rip.passive_interfaces, map);
        map_btree_set(&mut rip.active_interfaces, map);
    }

    for track in model.routing_mut().track_objects.values_mut() {
        if let TrackKind::InterfaceLineProtocol { interface } = &mut track.kind {
            map_in_place(interface, map);
        }
    }

    if let Some(mc) = model.routing_mut().multicast.as_deref_mut() {
        rekey_btree_map(&mut mc.interfaces, map);
        for vrf_mc in mc.vrfs.values_mut() {
            for mr in &mut vrf_mc.static_mroutes {
                map_opt_name(&mut mr.rpf_iface, map);
            }
            if let Some(bsr) = vrf_mc.rp_config.bsr_candidate.as_mut() {
                map_in_place(&mut bsr.source_iface, map);
            }
            for cand in vrf_mc
                .rp_config
                .rp_candidates
                .iter_mut()
                .chain(&mut vrf_mc.rp_config.auto_rp_candidates)
            {
                map_in_place(&mut cand.source_iface, map);
            }
            map_opt_name(&mut vrf_mc.rp_config.auto_rp_mapping_agent, map);
        }
    }

    if let Some(sec) = model.security.as_mut().map(Arc::make_mut) {
        for zone in sec.security_zones.values_mut() {
            map_btree_set(&mut zone.interfaces, map);
        }
        for rule in &mut sec.nat_rules {
            map_opt_name(&mut rule.interface, map);
        }
    }

    if let Some(ov) = model.overlays.as_deref_mut() {
        for vni in ov.vxlan_vnis.values_mut() {
            map_opt_name(&mut vni.source_interface, map);
        }
        for pbr in ov.pbr_policies.values_mut() {
            for entry in &mut pbr.entries {
                map_opt_name(&mut entry.set_interface, map);
            }
        }
    }

    if model
        .policy
        .route_policies
        .values()
        .any(|rp| rp.statements.iter().any(|s| !s.match_interfaces.is_empty()))
    {
        for rp in Arc::make_mut(&mut model.policy).route_policies.values_mut() {
            for stmt in &mut Arc::make_mut(rp).statements {
                map_vec(&mut stmt.match_interfaces, map);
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

    rewrite_dormant_structures(model, StructureKind::Interface, map);
}

fn rewrite_vrfs(model: &mut NeutralConfig, map: &BTreeMap<String, String>) {
    let old_vrfs = std::mem::take(&mut model.vrfs);
    for (k, mut vrf) in old_vrfs {
        let new_k = map_name(&k, map);
        vrf.name.clone_from(&new_k);
        if let Some(leak) = vrf.leak_policy.as_deref_mut() {
            map_in_place(&mut leak.vrf, map);
        }
        model.vrfs.insert(new_k, vrf);
    }
    for iface in model.interfaces.values_mut() {
        if let Some(l3) = iface.l3.as_deref_mut() {
            map_opt_name(&mut l3.vrf, map);
        }
        if let Some(svc_arc) = iface.services.as_mut() {
            for helper in &mut Arc::make_mut(svc_arc).dhcp_helpers {
                map_opt_name(&mut helper.vrf, map);
            }
        }
    }
    if let Some(sw) = model.switching.as_mut()
        && let Some(mlag) = Arc::make_mut(sw).mlag.as_mut()
    {
        map_opt_name(&mut mlag.keepalive_vrf, map);
    }
    for route in &mut model.routing_mut().static_routes {
        map_in_place(&mut route.vrf, map);
        if let StaticRouteNextHop::NextVrf { vrf } = &mut route.next_hop {
            map_in_place(vrf, map);
        }
    }
    for bgp in &mut model.routing_mut().bgp_processes {
        map_in_place(&mut bgp.vrf, map);
        for nbr in bgp.neighbors.values_mut() {
            map_opt_name(&mut nbr.session_vrf, map);
        }
    }
    for ospf in &mut model.routing_mut().ospf_processes {
        map_in_place(&mut ospf.vrf, map);
    }
    for ospfv3 in &mut model.routing_mut().ospfv3_processes {
        map_in_place(&mut ospfv3.vrf, map);
    }
    for isis in &mut model.routing_mut().isis_processes {
        map_in_place(&mut isis.vrf, map);
    }
    for eigrp in &mut model.routing_mut().eigrp_processes {
        map_in_place(&mut eigrp.vrf, map);
    }
    for rip in &mut model.routing_mut().rip_processes {
        map_in_place(&mut rip.vrf, map);
    }
    for track in model.routing_mut().track_objects.values_mut() {
        if let TrackKind::IpRouteReachability { vrf, .. } = &mut track.kind {
            map_opt_name(vrf, map);
        }
    }
    if let Some(mc) = model.routing_mut().multicast.as_deref_mut() {
        rekey_btree_map(&mut mc.vrfs, map);
    }
    if let Some(sec) = model.security.as_mut().map(Arc::make_mut) {
        for rule in &mut sec.nat_rules {
            map_opt_name(&mut rule.vrf, map);
        }
    }
    if let Some(ov) = model.overlays.as_deref_mut() {
        for vni in ov.vxlan_vnis.values_mut() {
            map_opt_name(&mut vni.vrf, map);
        }
        for pbr in ov.pbr_policies.values_mut() {
            for entry in &mut pbr.entries {
                map_opt_name(&mut entry.set_next_vrf, map);
                for nh in &mut entry.next_hops {
                    map_opt_name(&mut nh.vrf, map);
                }
            }
        }
    }
    if let Some(svc) = model.services.as_mut() {
        for vs in Arc::make_mut(svc).virtual_servers.values_mut() {
            map_in_place(&mut vs.vrf, map);
        }
    }
    if !model.policy.route_conditions.is_empty()
        || model
            .policy
            .route_policies
            .values()
            .any(|rp| rp.statements.iter().any(|s| !s.match_instances.is_empty()))
    {
        let policy = Arc::make_mut(&mut model.policy);
        for cond in policy.route_conditions.values_mut() {
            map_in_place(&mut Arc::make_mut(cond).vrf, map);
        }
        for rp in policy.route_policies.values_mut() {
            for stmt in &mut Arc::make_mut(rp).statements {
                map_vec(&mut stmt.match_instances, map);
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
            for (vrf, _) in &mut ssh.vrf_overrides {
                map_in_place(vrf, map);
            }
        }
        for vty in &mut mgmt.access.vty_lines {
            map_opt_name(&mut vty.vrf, map);
        }
        if let Some(con) = mgmt.access.console.as_mut() {
            map_opt_name(&mut con.vrf, map);
        }
        for api in &mut mgmt.access.apis {
            map_opt_name(&mut api.vrf, map);
        }
        for host in &mut mgmt.observability.syslog_hosts {
            map_opt_name(&mut host.vrf, map);
        }
        map_opt_name(&mut mgmt.observability.snmp.vrf, map);
        for trap in &mut mgmt.observability.snmp.trap_hosts {
            map_opt_name(&mut trap.vrf, map);
        }
        for exp in &mut mgmt.observability.flow_exporters {
            map_opt_name(&mut exp.vrf, map);
        }
        for sub in &mut mgmt.observability.telemetry_subscriptions {
            map_opt_name(&mut sub.vrf, map);
        }
        if let Some(pki) = mgmt.pki.as_deref_mut() {
            for tp in &mut pki.trustpoints {
                map_opt_name(&mut tp.ocsp_vrf, map);
            }
        }
    }

    rewrite_dormant_structures(model, StructureKind::Vrf, map);
}

/// Verifies that every IPv4 ACL, IPv6 ACL, and VRF referenced by `model.management` exists on `model`.
fn validate_management_references(model: &NeutralConfig) -> Vec<(String, String, String)> {
    let Some(mgmt) = model.management.as_deref() else {
        return Vec::new();
    };
    let defined_v4_acls: BTreeSet<&str> = model
        .ipv4_acls_or_empty()
        .keys()
        .map(AsRef::as_ref)
        .collect();
    let defined_v6_acls: BTreeSet<&str> = model
        .ipv6_acls_or_empty()
        .keys()
        .map(AsRef::as_ref)
        .collect();
    let defined_vrfs: BTreeSet<&str> = model.vrfs.keys().map(String::as_str).collect();
    let mut issues = Vec::new();

    let check_v4_acl =
        |acl: &Option<String>, ctx: &str, out: &mut Vec<(String, String, String)>| {
            if let Some(name) = acl
                && !defined_v4_acls.contains(name.as_str())
            {
                out.push(("ipv4_acl".to_string(), name.clone(), ctx.to_string()));
            }
        };
    let check_v6_acl =
        |acl: &Option<String>, ctx: &str, out: &mut Vec<(String, String, String)>| {
            if let Some(name) = acl
                && !defined_v6_acls.contains(name.as_str())
            {
                out.push(("ipv6_acl".to_string(), name.clone(), ctx.to_string()));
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
        check_v4_acl(&ssh.acl_ipv4, "ssh", &mut issues);
        check_v6_acl(&ssh.acl_ipv6, "ssh", &mut issues);
        check_vrf(&ssh.vrf, "ssh", &mut issues);
    }
    for vty in &mgmt.access.vty_lines {
        let ctx = format!("line {}", vty.name);
        check_v4_acl(&vty.acl_in_v4, &ctx, &mut issues);
        check_v6_acl(&vty.acl_in_v6, &ctx, &mut issues);
        check_vrf(&vty.vrf, &ctx, &mut issues);
    }
    if let Some(ref con) = mgmt.access.console {
        let ctx = format!("line {}", con.name);
        check_v4_acl(&con.acl_in_v4, &ctx, &mut issues);
        check_v6_acl(&con.acl_in_v6, &ctx, &mut issues);
        check_vrf(&con.vrf, &ctx, &mut issues);
    }
    for api in &mgmt.access.apis {
        check_v4_acl(&api.acl, api.kind.as_str(), &mut issues);
        check_vrf(&api.vrf, api.kind.as_str(), &mut issues);
    }
    for grp in &mgmt.observability.snmp.v3_groups {
        check_v4_acl(&grp.acl, &format!("snmp_group {}", grp.name), &mut issues);
    }
    for user in &mgmt.observability.snmp.v3_users {
        check_v4_acl(
            &user.acl,
            &format!("snmp_user {}", user.username),
            &mut issues,
        );
    }
    check_v4_acl(&mgmt.copp.host_protect_acl_v4, "copp", &mut issues);
    check_v6_acl(&mgmt.copp.host_protect_acl_v6, "copp", &mut issues);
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
