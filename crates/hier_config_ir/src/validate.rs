//! Cross-field semantic validation for [`NeutralConfig`].
//!
//! Runs a single deterministic pass over all Ring 1 IR domains and integrates
//! [`StructureGraph::from_model`] undefined-reference detection so programmatic
//! Rust, Python, and JSON/YAML callers can catch invalid semantic states before
//! rendering or dataplane compilation.

use crate::interface::SwitchportMode;
use crate::primitives::{Ipv4Prefix, Ipv6Prefix};
use crate::qos::QosMatchCriterion;
use crate::schema::{DEFAULT_VRF, NeutralConfig};
use crate::structure_graph::StructureGraph;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Severity level of an [`IrDiagnostic`] emitted by [`NeutralConfig::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    /// Hard semantic contradiction or out-of-range value.
    Error,
    /// Non-fatal hygiene issue such as an undefined structure reference.
    Warning,
}

/// Structured, path-qualified semantic validation diagnostic for [`NeutralConfig`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct IrDiagnostic {
    /// Severity (`error` or `warning`).
    pub severity: DiagnosticSeverity,
    /// Stable machine-readable diagnostic code (e.g. `"invalid_vlan_id"`).
    pub code: &'static str,
    /// Dot/bracket-qualified IR path pointing at the offending element.
    pub path: String,
    /// Human-readable explanation of the semantic violation.
    pub message: String,
}

impl IrDiagnostic {
    fn error(code: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: DiagnosticSeverity::Error,
            code,
            path: path.into(),
            message: message.into(),
        }
    }

    fn warning(code: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: DiagnosticSeverity::Warning,
            code,
            path: path.into(),
            message: message.into(),
        }
    }
}

const fn is_valid_vlan_id(vlan_id: u16) -> bool {
    vlan_id >= 1 && vlan_id <= 4094
}

const fn is_valid_dscp(dscp: u8) -> bool {
    dscp <= 63
}

const fn ipv4_prefixes_overlap(a: Ipv4Prefix, b: Ipv4Prefix) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

const fn ipv6_prefixes_overlap(a: Ipv6Prefix, b: Ipv6Prefix) -> bool {
    a.contains(b.network()) || b.contains(a.network())
}

fn validate_acl_lines_dscp<'a>(
    domain_path: &str,
    acl_name: &str,
    lines: impl Iterator<Item = &'a [u8]>,
    diags: &mut Vec<IrDiagnostic>,
) {
    for (idx, dscps) in lines.enumerate() {
        for &dscp in dscps {
            if !is_valid_dscp(dscp) {
                diags.push(IrDiagnostic::error(
                    "invalid_dscp",
                    format!("{domain_path}.{acl_name}.lines[{idx}].dscps"),
                    format!("DSCP value {dscp} exceeds maximum 63"),
                ));
            }
        }
    }
}

impl NeutralConfig {
    /// Validates cross-field semantic invariants across all Ring 1 IR domains
    /// and returns a deterministically ordered list of [`IrDiagnostic`]s.
    ///
    /// Checks performed:
    /// - VLAN IDs in `1..=4094` (`switching.vlans`, interface `access_vlan`, `native_vlan`, `voice_vlan`)
    /// - DSCP values in `0..=63` (IPv4/IPv6 ACLs, `QoS` class-maps)
    /// - L2/L3 conflicts (L2 switchport mode combined with L3 IPv4/IPv6 addresses)
    /// - Interface `bundle_id` self-references and missing target interfaces
    /// - Circular `unnumbered_donor` chains
    /// - Overlapping IPv4/IPv6 interface subnets within the same VRF
    /// - BGP neighbors missing `remote_as` (neither inline nor inherited from a `peer_group`)
    /// - OSPF areas configured as both `stub` and `nssa`
    /// - Undefined structure references via [`StructureGraph::from_model`]
    #[must_use]
    pub fn validate(&self) -> Vec<IrDiagnostic> {
        let mut diags = Vec::new();
        self.validate_vlans(&mut diags);
        self.validate_dscp(&mut diags);
        self.validate_interfaces(&mut diags);
        self.validate_overlapping_subnets(&mut diags);
        self.validate_routing(&mut diags);
        self.validate_mpls(&mut diags);
        self.validate_structure_references(&mut diags);
        diags.sort();
        diags.dedup();
        diags
    }

    fn validate_vlans(&self, diags: &mut Vec<IrDiagnostic>) {
        if let Some(switching) = self.switching.as_deref() {
            for (&key, vlan) in &switching.vlans {
                if !is_valid_vlan_id(key) {
                    diags.push(IrDiagnostic::error(
                        "invalid_vlan_id",
                        format!("switching.vlans[{key}]"),
                        format!("VLAN ID {key} is outside the valid IEEE 802.1Q range 1..=4094"),
                    ));
                } else if !is_valid_vlan_id(vlan.id) {
                    diags.push(IrDiagnostic::error(
                        "invalid_vlan_id",
                        format!("switching.vlans[{key}].id"),
                        format!(
                            "VLAN ID {} is outside the valid IEEE 802.1Q range 1..=4094",
                            vlan.id
                        ),
                    ));
                }
            }
        }

        for (name, iface) in &self.interfaces {
            if let Some(l2) = iface.l2.as_deref() {
                if let Some(vid) = l2.access_vlan {
                    if !is_valid_vlan_id(vid) {
                        diags.push(IrDiagnostic::error(
                            "invalid_vlan_id",
                            format!("interfaces.{name}.l2.access_vlan"),
                            format!("access VLAN {vid} is outside the valid range 1..=4094"),
                        ));
                    } else if self
                        .switching
                        .as_deref()
                        .and_then(|sw| sw.vlans.get(&vid))
                        .is_some_and(|v| v.active == Some(false))
                    {
                        diags.push(IrDiagnostic::warning(
                            "suspended_vlan_assigned",
                            format!("interfaces.{name}.l2.access_vlan"),
                            format!(
                                "interface '{name}' assigns suspended VLAN {vid} as access_vlan"
                            ),
                        ));
                    }
                }
                if let Some(vid) = l2.native_vlan {
                    if !is_valid_vlan_id(vid) {
                        diags.push(IrDiagnostic::error(
                            "invalid_vlan_id",
                            format!("interfaces.{name}.l2.native_vlan"),
                            format!("native VLAN {vid} is outside the valid range 1..=4094"),
                        ));
                    } else if self
                        .switching
                        .as_deref()
                        .and_then(|sw| sw.vlans.get(&vid))
                        .is_some_and(|v| v.active == Some(false))
                    {
                        diags.push(IrDiagnostic::warning(
                            "suspended_vlan_assigned",
                            format!("interfaces.{name}.l2.native_vlan"),
                            format!(
                                "interface '{name}' assigns suspended VLAN {vid} as native_vlan"
                            ),
                        ));
                    }
                }
            }
            if let Some(svc) = iface.services.as_deref()
                && let Some(vid) = svc.voice_vlan
                && !is_valid_vlan_id(vid)
            {
                diags.push(IrDiagnostic::error(
                    "invalid_vlan_id",
                    format!("interfaces.{name}.services.voice_vlan"),
                    format!("voice VLAN {vid} is outside the valid range 1..=4094"),
                ));
            }
        }
    }

    fn validate_dscp(&self, diags: &mut Vec<IrDiagnostic>) {
        if let Some(security) = self.security.as_deref() {
            for (acl_name, acl) in &security.ipv4_acls {
                validate_acl_lines_dscp(
                    "security.ipv4_acls",
                    acl_name,
                    acl.lines.iter().map(|l| l.dscps.as_slice()),
                    diags,
                );
            }
            for (acl_name, acl) in &security.ipv6_acls {
                validate_acl_lines_dscp(
                    "security.ipv6_acls",
                    acl_name,
                    acl.lines.iter().map(|l| l.dscps.as_slice()),
                    diags,
                );
            }
        }

        if let Some(services) = self.services.as_deref() {
            for (cmap_name, cmap) in &services.qos_class_maps {
                for (idx, clause) in cmap.clauses.iter().enumerate() {
                    if let QosMatchCriterion::Dscp(vals) = &clause.criterion {
                        for &dscp in vals {
                            if !is_valid_dscp(dscp) {
                                diags.push(IrDiagnostic::error(
                                    "invalid_dscp",
                                    format!(
                                        "services.qos_class_maps.{cmap_name}.clauses[{idx}].criterion"
                                    ),
                                    format!("DSCP value {dscp} exceeds maximum 63"),
                                ));
                            }
                        }
                    }
                }
            }
            for (pmap_name, pmap) in &services.qos_policy_maps {
                for (idx, cls) in pmap.classes.iter().enumerate() {
                    if let Some(dscp) = cls.set_dscp
                        && !is_valid_dscp(dscp)
                    {
                        diags.push(IrDiagnostic::error(
                            "invalid_dscp",
                            format!("services.qos_policy_maps.{pmap_name}.classes[{idx}].set_dscp"),
                            format!("DSCP value {dscp} exceeds maximum 63"),
                        ));
                    }
                    if let Some(cos) = cls.set_cos
                        && cos > 7
                    {
                        diags.push(IrDiagnostic::error(
                            "invalid_cos",
                            format!("services.qos_policy_maps.{pmap_name}.classes[{idx}].set_cos"),
                            format!("CoS value {cos} exceeds maximum 7"),
                        ));
                    }
                }
            }
        }
    }

    fn validate_interfaces(&self, diags: &mut Vec<IrDiagnostic>) {
        for (name, iface) in &self.interfaces {
            // L2/L3 conflict: switchport mode Access/Trunk/Dot1qTunnel with L3 IP addresses.
            if let (Some(l2), Some(l3)) = (iface.l2.as_deref(), iface.l3.as_deref())
                && matches!(
                    l2.mode,
                    Some(
                        SwitchportMode::Access
                            | SwitchportMode::Trunk
                            | SwitchportMode::Dot1qTunnel
                    )
                )
                && (!l3.ipv4_addresses.is_empty() || !l3.ipv6_addresses.is_empty())
            {
                diags.push(IrDiagnostic::error(
                    "l2_l3_conflict",
                    format!("interfaces.{name}"),
                    format!(
                        "interface '{name}' combines L2 switchport mode {:?} with L3 IP addresses",
                        l2.mode
                    ),
                ));
            }

            // Bundle ID self-reference, missing target, L3 IP conflict, and MTU mismatch.
            if let Some(bundle_id) = iface.bundle_id.as_deref() {
                if bundle_id == name {
                    diags.push(IrDiagnostic::error(
                        "self_bundle_id",
                        format!("interfaces.{name}.bundle_id"),
                        format!("interface '{name}' cannot reference itself as bundle_id"),
                    ));
                } else if let Some(parent) = self.interfaces.get(bundle_id) {
                    if let (Some(m_mtu), Some(p_mtu)) = (iface.mtu, parent.mtu)
                        && m_mtu != p_mtu
                    {
                        diags.push(IrDiagnostic::warning(
                            "lag_member_mtu_mismatch",
                            format!("interfaces.{name}.mtu"),
                            format!(
                                "LAG member '{name}' MTU {m_mtu} differs from parent '{bundle_id}' MTU {p_mtu}"
                            ),
                        ));
                    }
                } else {
                    diags.push(IrDiagnostic::error(
                        "missing_bundle_id",
                        format!("interfaces.{name}.bundle_id"),
                        format!(
                            "interface '{name}' references undefined bundle interface '{bundle_id}'"
                        ),
                    ));
                }
                if iface.l3.as_deref().is_some_and(|l3| {
                    !l3.ipv4_addresses.is_empty() || !l3.ipv6_addresses.is_empty()
                }) {
                    diags.push(IrDiagnostic::error(
                        "lag_member_has_l3_address",
                        format!("interfaces.{name}.l3"),
                        format!(
                            "LAG member '{name}' (bundle '{bundle_id}') cannot configure L3 IP addresses directly"
                        ),
                    ));
                }
            }

            // Circular unnumbered_donor detection.
            if let Some(first_donor) = iface
                .l3
                .as_deref()
                .and_then(|l3| l3.unnumbered_donor.as_deref())
            {
                let mut visited = BTreeSet::new();
                visited.insert(name.as_str());
                let mut current = Some(first_donor);
                while let Some(donor) = current {
                    if !visited.insert(donor) {
                        diags.push(IrDiagnostic::error(
                            "circular_unnumbered_donor",
                            format!("interfaces.{name}.l3.unnumbered_donor"),
                            format!(
                                "interface '{name}' has a circular unnumbered_donor chain involving '{donor}'"
                            ),
                        ));
                        break;
                    }
                    current = self
                        .interfaces
                        .get(donor)
                        .and_then(|d| d.l3.as_deref())
                        .and_then(|l3| l3.unnumbered_donor.as_deref());
                }
            }
        }
    }

    fn validate_overlapping_subnets(&self, diags: &mut Vec<IrDiagnostic>) {
        let mut v4_by_vrf: BTreeMap<&str, Vec<(&str, bool, Ipv4Prefix)>> = BTreeMap::new();
        let mut v6_by_vrf: BTreeMap<&str, Vec<(&str, bool, Ipv6Prefix)>> = BTreeMap::new();

        for (name, iface) in &self.interfaces {
            let Some(l3) = iface.l3.as_deref() else {
                continue;
            };
            let vrf = l3.vrf.as_deref().unwrap_or(DEFAULT_VRF);
            let enabled = iface.is_enabled();
            for &prefix in &l3.ipv4_addresses {
                v4_by_vrf
                    .entry(vrf)
                    .or_default()
                    .push((name.as_str(), enabled, prefix));
            }
            for &prefix in &l3.ipv6_addresses {
                v6_by_vrf
                    .entry(vrf)
                    .or_default()
                    .push((name.as_str(), enabled, prefix));
            }
        }

        for (vrf, entries) in &v4_by_vrf {
            for (i, &(if_a, en_a, p_a)) in entries.iter().enumerate() {
                for &(if_b, en_b, p_b) in entries.iter().skip(i + 1) {
                    if if_a != if_b && ipv4_prefixes_overlap(p_a, p_b) {
                        let path = format!("interfaces.{if_a}.l3.ipv4_addresses");
                        let msg = format!(
                            "IPv4 subnet {p_a} on '{if_a}' overlaps with {p_b} on '{if_b}' in VRF '{vrf}'"
                        );
                        if en_a && en_b {
                            diags.push(IrDiagnostic::error("overlapping_subnet", path, msg));
                        } else {
                            diags.push(IrDiagnostic::warning(
                                "overlapping_subnet_shutdown",
                                path,
                                msg,
                            ));
                        }
                    }
                }
            }
        }

        for (vrf, entries) in &v6_by_vrf {
            for (i, &(if_a, en_a, p_a)) in entries.iter().enumerate() {
                for &(if_b, en_b, p_b) in entries.iter().skip(i + 1) {
                    if if_a != if_b && ipv6_prefixes_overlap(p_a, p_b) {
                        let path = format!("interfaces.{if_a}.l3.ipv6_addresses");
                        let msg = format!(
                            "IPv6 subnet {p_a} on '{if_a}' overlaps with {p_b} on '{if_b}' in VRF '{vrf}'"
                        );
                        if en_a && en_b {
                            diags.push(IrDiagnostic::error("overlapping_subnet", path, msg));
                        } else {
                            diags.push(IrDiagnostic::warning(
                                "overlapping_subnet_shutdown",
                                path,
                                msg,
                            ));
                        }
                    }
                }
            }
        }
    }

    fn validate_routing(&self, diags: &mut Vec<IrDiagnostic>) {
        for (idx, bgp) in self.routing.bgp_processes.iter().enumerate() {
            for (peer_ip, nbr) in &bgp.neighbors {
                let has_inline_as = nbr.remote_as.is_some_and(|asn| asn != 0);
                let has_group_as = nbr.peer_group.as_deref().is_some_and(|pg_name| {
                    bgp.peer_groups
                        .get(pg_name)
                        .is_some_and(|pg| pg.remote_as.is_some_and(|asn| asn != 0))
                });
                if !has_inline_as && !has_group_as {
                    diags.push(IrDiagnostic::error(
                        "bgp_neighbor_missing_remote_as",
                        format!("routing.bgp_processes[{idx}].neighbors[{peer_ip}]"),
                        format!(
                            "BGP neighbor {peer_ip} has no valid remote_as and no peer_group supplying one"
                        ),
                    ));
                }
            }
        }

        for (idx, ospf) in self.routing.ospf_processes.iter().enumerate() {
            for (&area_id, area) in &ospf.areas {
                if area.stub && area.nssa {
                    diags.push(IrDiagnostic::error(
                        "ospf_area_stub_nssa_conflict",
                        format!("routing.ospf_processes[{idx}].areas[{area_id}]"),
                        format!(
                            "OSPF area {area_id} in process '{}' cannot be both stub and nssa",
                            ospf.process_id
                        ),
                    ));
                }
            }
        }
    }

    fn validate_mpls(&self, diags: &mut Vec<IrDiagnostic>) {
        const MIN_MPLS_LABEL: u32 = 16;
        const MAX_MPLS_LABEL: u32 = 1_048_575;

        let check_block = |block: crate::mpls::LabelBlock,
                           path: String,
                           label: &str,
                           out: &mut Vec<IrDiagnostic>| {
            if block.start < MIN_MPLS_LABEL || block.end > MAX_MPLS_LABEL || block.start > block.end
            {
                out.push(IrDiagnostic::error(
                    "invalid_mpls_label_block",
                    path,
                    format!(
                        "{label} label block {}..={} is invalid (must satisfy 16 <= start <= end <= 1048575)",
                        block.start, block.end
                    ),
                ));
            }
        };

        if let Some(mpls) = self.overlays.as_deref().and_then(|o| o.mpls.as_deref()) {
            if let Some(srgb) = mpls.srgb {
                check_block(srgb, "overlays.mpls.srgb".to_string(), "SRGB", diags);
            }
            if let Some(srlb) = mpls.srlb {
                check_block(srlb, "overlays.mpls.srlb".to_string(), "SRLB", diags);
            }
            if let (Some(srgb), Some(srlb)) = (mpls.srgb, mpls.srlb)
                && srgb.start <= srlb.end
                && srlb.start <= srgb.end
            {
                diags.push(IrDiagnostic::error(
                    "overlapping_srgb_srlb",
                    "overlays.mpls",
                    format!(
                        "MPLS SRGB ({}..={}) overlaps with SRLB ({}..={})",
                        srgb.start, srgb.end, srlb.start, srlb.end
                    ),
                ));
            }
        }

        for (idx, ospf) in self.routing.ospf_processes.iter().enumerate() {
            if let Some(srgb) = ospf.srgb {
                check_block(
                    srgb,
                    format!("routing.ospf_processes[{idx}].srgb"),
                    "OSPF SRGB",
                    diags,
                );
            }
        }
        for (idx, isis) in self.routing.isis_processes.iter().enumerate() {
            if let Some(srgb) = isis.srgb {
                check_block(
                    srgb,
                    format!("routing.isis_processes[{idx}].srgb"),
                    "IS-IS SRGB",
                    diags,
                );
            }
        }
    }

    fn validate_structure_references(&self, diags: &mut Vec<IrDiagnostic>) {
        let graph = StructureGraph::from_model(self);
        for sref in graph.undefined_references() {
            diags.push(IrDiagnostic::warning(
                "undefined_reference",
                sref.context.clone(),
                format!(
                    "undefined {:?} reference '{}'",
                    sref.target.kind, sref.target.name
                ),
            ));
        }
    }
}
