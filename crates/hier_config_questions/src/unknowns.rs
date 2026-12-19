//! Unknowns Ledger & Epistemic Verdicts over [`NetworkSnapshot`] residual trees.
//!
//! Every [`hier_config_ir::NeutralDeviceConfig`] preserves unmodeled vendor CLI
//! lines verbatim inside its [`hier_config_ir::ResidualConfig`]. This module
//! inspects those residual trees across a whole snapshot, a selected device set,
//! or the exact devices and interfaces traversed by concrete [`Trace`]s, and
//! classifies each unmodeled command into an actionable [`EpistemicVerdict`]:
//!
//! - [`EpistemicVerdict::Proven`]: Zero affecting or critical unmodeled
//!   residual commands exist on any device/interface in the evaluated scope.
//! - [`EpistemicVerdict::Conditional`]: The modeled answer holds under modeled
//!   semantics, accompanied by the exact list of affecting unmodeled commands
//!   touching the scope.
//! - [`EpistemicVerdict::Unverifiable`]: One or more critical unmodeled
//!   forwarding or routing protocols (e.g., MPLS/LDP, PIM multicast, LISP,
//!   Segment Routing) appear in the evaluated scope, preventing a sound proof.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hier_config_dataplane::{Trace, TraceHopStep};
use hier_config_ir::redact_lineage;
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use crate::answer::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue};

/// Epistemic confidence level attached to a verification answer.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum EpistemicVerdict {
    /// Zero affecting or critical unmodeled residual commands in scope.
    #[default]
    Proven,
    /// Answer holds under modeled semantics; affecting residual commands exist in scope.
    Conditional,
    /// A critical unmodeled routing/forwarding construct prevents a sound verdict.
    Unverifiable,
}

impl EpistemicVerdict {
    /// Canonical lowercase string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Conditional => "conditional",
            Self::Unverifiable => "unverifiable",
        }
    }
}

impl fmt::Display for EpistemicVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Functional category assigned to an unmodeled residual command lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidualCategory {
    /// Unmodeled routing protocol, route-map, or redistribution directive.
    RoutingProtocol,
    /// Unmodeled ACL, firewall rule, security zone, or inspection directive.
    AclOrFirewall,
    /// Unmodeled NAT or policy-based routing (PBR) directive.
    NatOrPbr,
    /// Unmodeled interface, VLAN, STP, LAG, or VRF directive.
    InterfaceOrL2,
    /// Unmodeled `QoS`, policing, shaping, or traffic-control directive.
    QosOrTrafficControl,
    /// Management, logging, AAA, NTP, banner, or cosmetic system directive.
    SystemOrManagement,
    /// Any other unrecognized directive (treated conservatively as affecting).
    Other,
}

impl ResidualCategory {
    /// Canonical lowercase string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoutingProtocol => "routing_protocol",
            Self::AclOrFirewall => "acl_or_firewall",
            Self::NatOrPbr => "nat_or_pbr",
            Self::InterfaceOrL2 => "interface_or_l2",
            Self::QosOrTrafficControl => "qos_or_traffic_control",
            Self::SystemOrManagement => "system_or_management",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for ResidualCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Impact severity of an unmodeled residual command on reachability/routing proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidualImpact {
    /// Purely management/cosmetic; does not affect forwarding or downgrade `Proven`.
    Benign,
    /// Could alter forwarding, filtering, or metrics; downgrades `Proven` to `Conditional`.
    Affecting,
    /// Unmodeled control/dataplane mechanism (e.g. MPLS, PIM, LISP); downgrades to `Unverifiable`.
    Critical,
}

impl ResidualImpact {
    /// Canonical lowercase string label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Benign => "benign",
            Self::Affecting => "affecting",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for ResidualImpact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single secret-redacted unmodeled residual command recorded in an [`UnknownsLedger`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UnknownEntry {
    /// Device hostname owning this residual command.
    pub device: String,
    /// Platform name (e.g. `"CISCO_IOS"`, `"ARISTA_EOS"`).
    pub platform: String,
    /// Secret-redacted ancestor-to-leaf command lineage.
    pub lineage: Vec<String>,
    /// Functional classification of the residual command.
    pub category: ResidualCategory,
    /// Impact severity on verification soundness.
    pub impact: ResidualImpact,
    /// Interface name if the command is scoped to a specific interface stanza.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

/// Epistemic ledger summarizing unmodeled vendor commands within a query scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownsLedger {
    /// Overall epistemic verdict for the evaluated scope.
    pub verdict: EpistemicVerdict,
    /// Sorted list of devices included in the evaluated scope.
    pub scope_devices: Vec<String>,
    /// Secret-redacted unmodeled entries in deterministic order.
    pub entries: Vec<UnknownEntry>,
    /// Number of benign (management/cosmetic) residual entries in scope.
    pub benign_count: usize,
    /// Number of affecting residual entries in scope.
    pub affecting_count: usize,
    /// Number of critical residual entries in scope.
    pub critical_count: usize,
}

impl UnknownsLedger {
    /// Builds an [`UnknownsLedger`] covering every device in `snapshot`.
    #[must_use]
    pub fn for_snapshot(snapshot: &NetworkSnapshot) -> Self {
        let devices: BTreeSet<String> = snapshot.devices().keys().cloned().collect();
        Self::build(snapshot, &devices, None, false)
    }

    /// Builds an [`UnknownsLedger`] scoped to a single `device` in `snapshot`.
    #[must_use]
    pub fn from_device(snapshot: &NetworkSnapshot, device: &str) -> Self {
        let mut devices = BTreeSet::new();
        devices.insert(device.to_owned());
        Self::build(snapshot, &devices, None, false)
    }

    /// Builds an [`UnknownsLedger`] scoped to a specific set of `devices` in `snapshot`.
    #[must_use]
    pub fn for_devices(snapshot: &NetworkSnapshot, devices: &BTreeSet<String>) -> Self {
        Self::build(snapshot, devices, None, false)
    }

    /// Returns concise human-readable reasons for all non-benign (`Affecting` or
    /// `Critical`) entries in this ledger that caused a downgrade from
    /// [`EpistemicVerdict::Proven`].
    #[must_use]
    pub fn triggering_reasons(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| e.impact != ResidualImpact::Benign)
            .map(|e| format!("{} ({}): {}", e.device, e.impact, e.lineage.join(" > ")))
            .collect()
    }

    /// Builds a path-scoped [`UnknownsLedger`] from the devices and interfaces
    /// traversed by `traces`.
    ///
    /// Device-global residual commands on any traversed device are always
    /// included; interface-scoped residual commands are included only when they
    /// belong to an interface traversed in `traces`.
    #[must_use]
    pub fn for_traces(snapshot: &NetworkSnapshot, traces: &[Trace]) -> Self {
        let mut devices: BTreeSet<String> = BTreeSet::new();
        let mut device_ifaces: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for trace in traces {
            for hop in &trace.hops {
                devices.insert(hop.node.clone());
                device_ifaces.entry(hop.node.clone()).or_default();
                for step in &hop.steps {
                    match step {
                        TraceHopStep::EnteredInterface { interface } => {
                            device_ifaces
                                .entry(hop.node.clone())
                                .or_default()
                                .insert(interface.to_ascii_lowercase());
                        }
                        TraceHopStep::Transmitted {
                            egress_iface,
                            next_hop_node,
                            next_hop_iface,
                        } => {
                            device_ifaces
                                .entry(hop.node.clone())
                                .or_default()
                                .insert(egress_iface.to_ascii_lowercase());
                            devices.insert(next_hop_node.clone());
                            device_ifaces
                                .entry(next_hop_node.clone())
                                .or_default()
                                .insert(next_hop_iface.to_ascii_lowercase());
                        }
                        TraceHopStep::DeliveredToSubnet { egress_iface }
                        | TraceHopStep::ExitsNetwork { egress_iface }
                        | TraceHopStep::NeighborUnreachable { egress_iface, .. } => {
                            device_ifaces
                                .entry(hop.node.clone())
                                .or_default()
                                .insert(egress_iface.to_ascii_lowercase());
                        }
                        TraceHopStep::TransparentNfvBridge {
                            ingress_iface,
                            egress_iface,
                            ..
                        } => {
                            let set = device_ifaces.entry(hop.node.clone()).or_default();
                            set.insert(ingress_iface.to_ascii_lowercase());
                            set.insert(egress_iface.to_ascii_lowercase());
                        }
                        _ => {}
                    }
                }
            }
        }

        Self::build(snapshot, &devices, Some(&device_ifaces), false)
    }

    fn build(
        snapshot: &NetworkSnapshot,
        devices: &BTreeSet<String>,
        traversed_ifaces: Option<&BTreeMap<String, BTreeSet<String>>>,
        include_dormant: bool,
    ) -> Self {
        let mut entries = Vec::new();
        let mut benign_count = 0usize;
        let mut affecting_count = 0usize;
        let mut critical_count = 0usize;

        for device_name in devices {
            let Some(dev) = snapshot.device(device_name) else {
                continue;
            };
            let platform = dev
                .residual
                .source_platform
                .map_or_else(|| "GENERIC".to_string(), |p| p.as_str().to_string());

            for node_id in dev.residual.tree.descendants(dev.residual.tree.root) {
                if !dev
                    .residual
                    .tree
                    .get(node_id)
                    .is_some_and(hier_config_core::Node::is_leaf)
                {
                    continue;
                }
                if !include_dormant && dev.residual.is_dormant_lineage(node_id) {
                    continue;
                }
                let raw_lineage = dev.residual.tree.path(node_id);
                let redacted = redact_lineage(&raw_lineage);
                let (category, impact, iface) = classify_residual_lineage(&redacted);

                // When scoped to concrete traces, skip interface-specific residuals
                // belonging to unrelated interfaces on the device.
                if let (Some(iface_map), Some(entry_iface)) = (traversed_ifaces, iface.as_deref()) {
                    let lower_iface = entry_iface.to_ascii_lowercase();
                    let matches_traversed = iface_map
                        .get(device_name)
                        .is_some_and(|set| set.is_empty() || set.contains(&lower_iface));
                    if !matches_traversed {
                        continue;
                    }
                }

                match impact {
                    ResidualImpact::Benign => benign_count += 1,
                    ResidualImpact::Affecting => affecting_count += 1,
                    ResidualImpact::Critical => critical_count += 1,
                }

                entries.push(UnknownEntry {
                    device: device_name.clone(),
                    platform: platform.clone(),
                    lineage: redacted,
                    category,
                    impact,
                    interface: iface,
                });
            }

            // Record runtime-dependent firewall policy unknowns: unresolved FQDN
            // object-groups, unresolved ISDB services, and L7 webfilter profiles.
            let runtime_unknowns =
                collect_policy_runtime_unknowns(&dev.neutral, snapshot.resolutions());
            for lineage in runtime_unknowns {
                affecting_count += 1;
                entries.push(UnknownEntry {
                    device: device_name.clone(),
                    platform: platform.clone(),
                    lineage,
                    category: ResidualCategory::AclOrFirewall,
                    impact: ResidualImpact::Affecting,
                    interface: None,
                });
            }
        }

        let verdict = if critical_count > 0 {
            EpistemicVerdict::Unverifiable
        } else if affecting_count > 0 {
            EpistemicVerdict::Conditional
        } else {
            EpistemicVerdict::Proven
        };

        Self {
            verdict,
            scope_devices: devices.iter().cloned().collect(),
            entries,
            benign_count,
            affecting_count,
            critical_count,
        }
    }

    /// Renders this ledger as a deterministic [`AnswerTable`].
    #[must_use]
    pub fn to_answer_table(&self) -> AnswerTable {
        let mut table = AnswerTable::new(
            "unknownsLedger",
            vec![
                AnswerColumn::new("Verdict", AnswerColumnType::String),
                AnswerColumn::new("Device", AnswerColumnType::String),
                AnswerColumn::new("Platform", AnswerColumnType::String),
                AnswerColumn::new("Category", AnswerColumnType::String),
                AnswerColumn::new("Impact", AnswerColumnType::String),
                AnswerColumn::new("Interface", AnswerColumnType::String),
                AnswerColumn::new("Lineage", AnswerColumnType::String),
            ],
        );

        for entry in &self.entries {
            let mut row = AnswerRow::new();
            row.insert("Verdict", AnswerValue::from(self.verdict.as_str()));
            row.insert("Device", AnswerValue::from(entry.device.as_str()));
            row.insert("Platform", AnswerValue::from(entry.platform.as_str()));
            row.insert("Category", AnswerValue::from(entry.category.as_str()));
            row.insert("Impact", AnswerValue::from(entry.impact.as_str()));
            row.insert(
                "Interface",
                entry
                    .interface
                    .as_deref()
                    .map_or(AnswerValue::Null, AnswerValue::from),
            );
            row.insert("Lineage", AnswerValue::from(entry.lineage.join(" > ")));
            table.push_row(row);
        }

        table
    }
}

/// Computes the worst-case [`EpistemicVerdict`] and triggering non-benign
/// residual reasons across `devices` in `snapshot`.
#[must_use]
pub fn epistemic_verdict_for_devices(
    snapshot: &NetworkSnapshot,
    devices: &BTreeSet<String>,
) -> (EpistemicVerdict, Vec<String>) {
    let mut worst = EpistemicVerdict::Proven;
    let mut reasons = Vec::new();
    for device in devices {
        let ledger = UnknownsLedger::from_device(snapshot, device);
        if ledger.verdict > worst {
            worst = ledger.verdict;
        }
        reasons.extend(ledger.triggering_reasons());
    }
    (worst, reasons)
}

/// Computes the path-scoped [`EpistemicVerdict`] and triggering non-benign
/// residual reasons across the devices and interfaces traversed by `traces`.
#[must_use]
pub fn epistemic_verdict_for_traces(
    snapshot: &NetworkSnapshot,
    traces: &[Trace],
) -> (EpistemicVerdict, Vec<String>) {
    let ledger = UnknownsLedger::for_traces(snapshot, traces);
    let reasons = ledger.triggering_reasons();
    (ledger.verdict, reasons)
}

/// Aggregated fleet-wide unknown pattern ranked by blast radius (affected device count).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedUnknown {
    /// Platform name.
    pub platform: String,
    /// Functional category.
    pub category: ResidualCategory,
    /// Impact severity.
    pub impact: ResidualImpact,
    /// Normalized command pattern (literals like IPs and integers normalized).
    pub normalized_pattern: String,
    /// Sorted list of affected device hostnames.
    pub affected_devices: Vec<String>,
    /// Number of distinct devices affected.
    pub device_count: usize,
    /// Total leaf occurrences across all affected devices.
    pub occurrence_count: usize,
}

/// Question that returns the [`UnknownsLedger`] table for a snapshot or subset of nodes.
#[derive(Debug, Clone, Default)]
pub struct UnknownsLedgerQuestion {
    nodes: Option<BTreeSet<String>>,
    include_dormant: bool,
}

impl UnknownsLedgerQuestion {
    /// Creates a new [`UnknownsLedgerQuestion`] covering all snapshot devices.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: None,
            include_dormant: false,
        }
    }

    /// Restricts the ledger to the specified device names.
    #[must_use]
    pub fn with_nodes(mut self, nodes: impl IntoIterator<Item = String>) -> Self {
        self.nodes = Some(nodes.into_iter().collect());
        self
    }

    /// Controls whether dormant residual subtrees (intentionally unapplied or
    /// disabled policy/object definitions recorded in
    /// [`hier_config_ir::ResidualConfig::dormant_roots`]) are included in the
    /// ledger. Defaults to `false`.
    #[must_use]
    pub const fn with_include_dormant(mut self, include: bool) -> Self {
        self.include_dormant = include;
        self
    }

    /// Evaluates and returns the structured [`UnknownsLedger`].
    #[must_use]
    pub fn evaluate(&self, snapshot: &NetworkSnapshot) -> UnknownsLedger {
        if let Some(devices) = &self.nodes {
            UnknownsLedger::build(snapshot, devices, None, self.include_dormant)
        } else {
            let devices: BTreeSet<String> = snapshot.devices().keys().cloned().collect();
            UnknownsLedger::build(snapshot, &devices, None, self.include_dormant)
        }
    }

    /// Executes the question and returns a tabular [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        self.evaluate(snapshot).to_answer_table()
    }
}

/// Fleet-wide prioritization question ranking unmodeled residual patterns by
/// impact severity and affected device count.
#[derive(Debug, Clone, Copy, Default)]
pub struct FleetUnknownsSummaryQuestion {
    include_benign: bool,
}

impl FleetUnknownsSummaryQuestion {
    /// Creates a new [`FleetUnknownsSummaryQuestion`] excluding benign management lines.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            include_benign: false,
        }
    }

    /// Includes benign management/cosmetic residual lines when `include` is `true`.
    #[must_use]
    pub const fn with_include_benign(mut self, include: bool) -> Self {
        self.include_benign = include;
        self
    }

    /// Computes and ranks aggregated unmodeled residual patterns across `snapshot`.
    #[must_use]
    pub fn rank(&self, snapshot: &NetworkSnapshot) -> Vec<RankedUnknown> {
        type GroupKey = (String, ResidualCategory, ResidualImpact, String);
        type GroupAcc = (BTreeSet<String>, usize);

        let ledger = UnknownsLedger::for_snapshot(snapshot);
        let mut grouped: BTreeMap<GroupKey, GroupAcc> = BTreeMap::new();

        for entry in &ledger.entries {
            if !self.include_benign && entry.impact == ResidualImpact::Benign {
                continue;
            }
            let pattern = normalize_lineage_pattern(&entry.lineage);
            let key = (
                entry.platform.clone(),
                entry.category,
                entry.impact,
                pattern,
            );
            let acc = grouped.entry(key).or_default();
            acc.0.insert(entry.device.clone());
            acc.1 += 1;
        }

        let mut ranked: Vec<RankedUnknown> = grouped
            .into_iter()
            .map(
                |((platform, category, impact, normalized_pattern), (devices, occurrences))| {
                    let device_count = devices.len();
                    RankedUnknown {
                        platform,
                        category,
                        impact,
                        normalized_pattern,
                        affected_devices: devices.into_iter().collect(),
                        device_count,
                        occurrence_count: occurrences,
                    }
                },
            )
            .collect();

        // Sort highest impact first, then most affected devices, then most occurrences.
        ranked.sort_by(|a, b| {
            b.impact
                .cmp(&a.impact)
                .then_with(|| b.device_count.cmp(&a.device_count))
                .then_with(|| b.occurrence_count.cmp(&a.occurrence_count))
                .then_with(|| a.platform.cmp(&b.platform))
                .then_with(|| a.normalized_pattern.cmp(&b.normalized_pattern))
        });

        ranked
    }

    /// Executes the fleet summary question as a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let mut table = AnswerTable::new(
            "fleetUnknownsSummary",
            vec![
                AnswerColumn::new("Platform", AnswerColumnType::String),
                AnswerColumn::new("Category", AnswerColumnType::String),
                AnswerColumn::new("Impact", AnswerColumnType::String),
                AnswerColumn::new("DeviceCount", AnswerColumnType::Integer),
                AnswerColumn::new("OccurrenceCount", AnswerColumnType::Integer),
                AnswerColumn::new("AffectedDevices", AnswerColumnType::List),
                AnswerColumn::new("Pattern", AnswerColumnType::String),
            ],
        );

        for item in self.rank(snapshot) {
            let mut row = AnswerRow::new();
            row.insert("Platform", AnswerValue::from(item.platform.as_str()));
            row.insert("Category", AnswerValue::from(item.category.as_str()));
            row.insert("Impact", AnswerValue::from(item.impact.as_str()));
            row.insert("DeviceCount", AnswerValue::UInt(item.device_count as u64));
            row.insert(
                "OccurrenceCount",
                AnswerValue::UInt(item.occurrence_count as u64),
            );
            row.insert(
                "AffectedDevices",
                AnswerValue::List(
                    item.affected_devices
                        .into_iter()
                        .map(AnswerValue::from)
                        .collect(),
                ),
            );
            row.insert(
                "Pattern",
                AnswerValue::from(item.normalized_pattern.as_str()),
            );
            table.push_row(row);
        }

        table
    }
}

fn collect_unresolved_group_fqdns<'a>(
    model: &'a hier_config_ir::NeutralConfig,
    group_name: &'a str,
    resolutions: &hier_config_topology::RuntimeResolutions,
    visiting: &mut BTreeSet<&'a str>,
    out: &mut BTreeSet<Vec<String>>,
) {
    if !visiting.insert(group_name) {
        return;
    }
    if let Some(group) = model
        .security
        .as_deref()
        .and_then(|s| s.network_object_groups.get(group_name))
    {
        for fqdn in &group.fqdns {
            if resolutions.resolve_fqdn(fqdn).is_none() {
                out.insert(vec![
                    "unresolved_fqdn".to_string(),
                    group_name.to_string(),
                    fqdn.clone(),
                ]);
            }
        }
        for nested in &group.nested_groups {
            collect_unresolved_group_fqdns(model, nested, resolutions, visiting, out);
        }
    }
    visiting.remove(group_name);
}

fn collect_policy_runtime_unknowns(
    model: &hier_config_ir::NeutralConfig,
    resolutions: &hier_config_topology::RuntimeResolutions,
) -> Vec<Vec<String>> {
    let mut out: BTreeSet<Vec<String>> = BTreeSet::new();
    for rule in model.zone_policies() {
        if !rule.enabled {
            continue;
        }
        for group_name in rule
            .src_object_groups
            .iter()
            .chain(rule.dst_object_groups.iter())
        {
            let mut visiting = BTreeSet::new();
            collect_unresolved_group_fqdns(model, group_name, resolutions, &mut visiting, &mut out);
        }
        for svc in &rule.internet_services {
            if resolutions.resolve_isdb(svc).is_none() {
                out.insert(vec![
                    "unresolved_isdb".to_string(),
                    rule.name.clone(),
                    svc.to_string(),
                ]);
            }
        }
        if rule.action == hier_config_ir::AclAction::Permit
            && let Some(profile) = &rule.webfilter_profile
        {
            out.insert(vec![
                "l7_webfilter_profile".to_string(),
                rule.name.clone(),
                profile.clone(),
            ]);
        }
    }
    for acl in model.ipv4_acls_or_empty().values() {
        for line in &acl.lines {
            for group_name in line
                .src_object_group
                .iter()
                .chain(line.dst_object_group.iter())
            {
                let mut visiting = BTreeSet::new();
                collect_unresolved_group_fqdns(
                    model,
                    group_name,
                    resolutions,
                    &mut visiting,
                    &mut out,
                );
            }
        }
    }
    for acl in model.ipv6_acls_or_empty().values() {
        for line in &acl.lines {
            for group_name in line
                .src_object_group
                .iter()
                .chain(line.dst_object_group.iter())
            {
                let mut visiting = BTreeSet::new();
                collect_unresolved_group_fqdns(
                    model,
                    group_name,
                    resolutions,
                    &mut visiting,
                    &mut out,
                );
            }
        }
    }
    out.into_iter().collect()
}

/// Classifies a single residual command lineage into `(category, impact, interface)`.
#[must_use]
pub fn classify_residual_lineage(
    lineage: &[String],
) -> (ResidualCategory, ResidualImpact, Option<String>) {
    let iface = extract_interface_from_lineage(lineage);
    let joined_lower = lineage
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" > ");
    let first_lower = lineage
        .first()
        .map_or_default(|s| s.trim().to_ascii_lowercase());
    let leaf_lower = lineage
        .last()
        .map_or_default(|s| s.trim().to_ascii_lowercase());

    // 1. Critical unmodeled control-plane / dataplane protocols (Unverifiable).
    if is_critical_unmodeled(&first_lower, &leaf_lower, &joined_lower) {
        return (
            ResidualCategory::RoutingProtocol,
            ResidualImpact::Critical,
            iface,
        );
    }

    // 2. Benign management / cosmetic commands (keeps Proven verdict intact).
    if is_benign_management(&first_lower, &leaf_lower) {
        return (
            ResidualCategory::SystemOrManagement,
            ResidualImpact::Benign,
            iface,
        );
    }

    // 3. Affecting categories (downgrades Proven -> Conditional).
    if is_nat_or_pbr(&first_lower, &leaf_lower, &joined_lower) {
        return (ResidualCategory::NatOrPbr, ResidualImpact::Affecting, iface);
    }
    if is_acl_or_firewall(&first_lower, &leaf_lower, &joined_lower) {
        return (
            ResidualCategory::AclOrFirewall,
            ResidualImpact::Affecting,
            iface,
        );
    }
    if is_routing_protocol(&first_lower, &leaf_lower, &joined_lower) {
        return (
            ResidualCategory::RoutingProtocol,
            ResidualImpact::Affecting,
            iface,
        );
    }
    if is_qos(&first_lower, &leaf_lower, &joined_lower) {
        return (
            ResidualCategory::QosOrTrafficControl,
            ResidualImpact::Affecting,
            iface,
        );
    }
    if iface.is_some() || is_interface_or_l2(&first_lower, &leaf_lower) {
        return (
            ResidualCategory::InterfaceOrL2,
            ResidualImpact::Affecting,
            iface,
        );
    }

    // Fail-closed: any unrecognized residual directive is conservatively Affecting.
    (ResidualCategory::Other, ResidualImpact::Affecting, iface)
}

fn extract_interface_from_lineage(lineage: &[String]) -> Option<String> {
    for segment in lineage {
        let trimmed = segment.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("interface ") {
            let offset = trimmed.len() - rest.len();
            let name = trimmed[offset..].split_whitespace().next()?;
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
        if let Some(rest) = lower.strip_prefix("set interfaces ") {
            let offset = trimmed.len() - rest.len();
            let name = trimmed[offset..].split_whitespace().next()?;
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn is_critical_unmodeled(first: &str, leaf: &str, joined: &str) -> bool {
    const CRITICAL_PREFIXES: &[&str] = &[
        "router pim",
        "router igmp",
        "router mld",
        "router msdp",
        "ip pim",
        "ipv6 pim",
        "ip msdp",
        "ip multicast-routing",
        "ipv6 multicast-routing",
        "mpls mldp",
        "bier",
        "mdt ",
        "mpls ip",
        "mpls ldp",
        "router ldp",
        "router rsvp",
        "segment-routing",
        "protocols mpls",
        "protocols ldp",
        "protocols rsvp",
        "protocols pim",
        "protocols igmp",
        "protocols mld",
        "protocols mvpn",
        "provider-tunnel",
        "set protocols mpls",
        "set protocols ldp",
        "set protocols rsvp",
        "set protocols pim",
        "set protocols igmp",
        "set protocols mld",
        "set protocols mvpn",
        "router lisp",
        "ip nhrp",
        "router nhrp",
        "ip wccp",
        "crypto gdoi",
    ];
    CRITICAL_PREFIXES
        .iter()
        .any(|p| first.starts_with(p) || leaf.starts_with(p) || joined.contains(p))
}

fn is_benign_management(first: &str, leaf: &str) -> bool {
    const BENIGN_TOP_PREFIXES: &[&str] = &[
        "hostname ",
        "banner ",
        "logging ",
        "ntp ",
        "clock ",
        "snmp-server",
        "aaa ",
        "username ",
        "enable ",
        "line con",
        "line vty",
        "line aux",
        "service timestamps",
        "service password-encryption",
        "no service pad",
        "version ",
        "boot ",
        "alias ",
        "archive",
        "kron ",
        "scheduler ",
        "ip domain",
        "ip name-server",
        "ip ssh",
        "ip http",
        "ip scp",
        "crypto pki",
        "management api",
        "management ssh",
        "management console",
        "daemon ",
        "transceiver ",
        "errdisable ",
        "lldp ",
        "cdp ",
        "udld ",
        "prompt ",
        "system host-name",
        "system login",
        "system syslog",
        "system ntp",
        "system services",
        "set system host-name",
        "set system login",
        "set system syslog",
        "set system ntp",
        "set system services",
        "config system global",
        "config system admin",
        "config system dns",
        "config system ntp",
    ];

    const BENIGN_LEAF_PREFIXES: &[&str] = &[
        "description ",
        "logging ",
        "snmp ",
        "cdp ",
        "lldp ",
        "load-interval ",
        "carrier-delay ",
        "dampening",
    ];
    const BENIGN_LEAF_EXACT: &[&str] = &["description", "end", "!"];

    // Leaf-level cosmetic/logging directives inside otherwise-modeled stanzas.
    if BENIGN_LEAF_EXACT.contains(&leaf) || BENIGN_LEAF_PREFIXES.iter().any(|p| leaf.starts_with(p))
    {
        return true;
    }

    BENIGN_TOP_PREFIXES
        .iter()
        .any(|p| first.starts_with(p) || leaf.starts_with(p))
}

fn is_nat_or_pbr(first: &str, leaf: &str, joined: &str) -> bool {
    first.starts_with("ip nat")
        || leaf.starts_with("ip nat")
        || leaf.starts_with("ip policy route-map")
        || first.starts_with("security nat")
        || first.starts_with("set security nat")
        || joined.contains("policy-based-routing")
}

fn is_acl_or_firewall(first: &str, leaf: &str, joined: &str) -> bool {
    first.starts_with("access-list")
        || first.starts_with("ip access-list")
        || first.starts_with("ipv6 access-list")
        || first.starts_with("mac access-list")
        || first.starts_with("firewall")
        || first.starts_with("set firewall")
        || first.starts_with("security policies")
        || first.starts_with("set security policies")
        || first.starts_with("zone-pair")
        || first.starts_with("policy-map type inspect")
        || first.starts_with("config firewall")
        || leaf.starts_with("ip access-group")
        || leaf.starts_with("ipv6 traffic-filter")
        || joined.contains("object-group")
}

fn is_routing_protocol(first: &str, leaf: &str, joined: &str) -> bool {
    first.starts_with("router ")
        || first.starts_with("protocols ")
        || first.starts_with("set protocols ")
        || first.starts_with("route-map")
        || first.starts_with("policy-options")
        || first.starts_with("set policy-options")
        || first.starts_with("ip route")
        || first.starts_with("ipv6 route")
        || first.starts_with("ip prefix-list")
        || first.starts_with("ipv6 prefix-list")
        || first.starts_with("ip community-list")
        || first.starts_with("ip as-path")
        || leaf.starts_with("ip ospf")
        || leaf.starts_with("ip router isis")
        || leaf.starts_with("isis ")
        || joined.contains("redistribute ")
}

fn is_qos(first: &str, leaf: &str, joined: &str) -> bool {
    first.starts_with("policy-map")
        || first.starts_with("class-map")
        || first.starts_with("mls qos")
        || first.starts_with("qos ")
        || first.starts_with("class-of-service")
        || first.starts_with("set class-of-service")
        || leaf.starts_with("service-policy")
        || leaf.starts_with("bandwidth ")
        || leaf.starts_with("priority ")
        || leaf.starts_with("shape ")
        || leaf.starts_with("police ")
        || joined.contains("dscp")
}

fn is_interface_or_l2(first: &str, leaf: &str) -> bool {
    first.starts_with("interface ")
        || first.starts_with("interfaces ")
        || first.starts_with("set interfaces ")
        || first.starts_with("vlan ")
        || first.starts_with("spanning-tree")
        || first.starts_with("vrf ")
        || first.starts_with("ip vrf ")
        || first.starts_with("routing-instances")
        || first.starts_with("set routing-instances")
        || leaf.starts_with("switchport")
        || leaf.starts_with("channel-group")
        || leaf.starts_with("standby ")
        || leaf.starts_with("vrrp ")
}

/// Normalizes device-specific literals (IPv4/CIDR tokens and pure integers) so
/// fleet-wide aggregation groups structurally identical unmodeled commands.
fn normalize_lineage_pattern(lineage: &[String]) -> String {
    lineage
        .iter()
        .map(|seg| {
            seg.split_whitespace()
                .map(|tok| {
                    if tok.parse::<std::net::Ipv4Addr>().is_ok() {
                        "<IP>"
                    } else if tok.contains('/')
                        && tok.split_once('/').is_some_and(|(ip, plen)| {
                            ip.parse::<std::net::Ipv4Addr>().is_ok() && plen.parse::<u8>().is_ok()
                        })
                    {
                        "<CIDR>"
                    } else if tok.chars().all(|c| c.is_ascii_digit()) {
                        "<N>"
                    } else {
                        tok
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join(" > ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_codecs::lower_tree;
    use hier_config_core::{Platform, Tree};
    use hier_config_dataplane::{Dataplane, Flow, StartLocation, TcpFlags, TracerouteEngine};
    use std::net::{IpAddr, Ipv4Addr};

    fn snapshot_from_ios(configs: &[(&str, &str)]) -> NetworkSnapshot {
        let mut snap = NetworkSnapshot::new();
        for (name, cfg) in configs {
            let tree = Tree::from_str(Platform::CiscoIos, cfg).expect("parse ios");
            let dev = lower_tree(&tree).expect("lower ios");
            snap = snap.with_device((*name).to_string(), dev);
        }
        snap
    }

    #[test]
    fn benign_management_residuals_keep_verdict_proven() {
        let snap = snapshot_from_ios(&[(
            "r1",
            concat!(
                "hostname r1\n",
                "cdp run\n",
                "lldp timer 30\n",
                "ntp server 192.0.2.10\n",
                "logging host 192.0.2.20\n",
                "interface GigabitEthernet0/0\n",
                " description Uplink to core\n",
                " ip address 192.0.2.1 255.255.255.0\n",
                " no shutdown\n",
            ),
        )]);

        let ledger = UnknownsLedger::for_snapshot(&snap);
        assert_eq!(
            ledger.verdict,
            EpistemicVerdict::Proven,
            "{:?}",
            ledger.entries
        );
        assert_eq!(ledger.affecting_count, 0);
        assert_eq!(ledger.critical_count, 0);
        assert!(ledger.benign_count >= 2);
    }

    #[test]
    fn affecting_residual_downgrades_verdict_to_conditional() {
        let snap = snapshot_from_ios(&[(
            "r1",
            concat!(
                "hostname r1\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.1 255.255.255.0\n",
                " shape average 100000000\n",
                " no shutdown\n",
            ),
        )]);

        let ledger = UnknownsLedger::for_snapshot(&snap);
        assert_eq!(ledger.verdict, EpistemicVerdict::Conditional);
        assert!(ledger.affecting_count >= 1);
        assert_eq!(ledger.critical_count, 0);
        assert!(
            ledger
                .entries
                .iter()
                .any(|e| e.category == ResidualCategory::QosOrTrafficControl
                    && e.interface.as_deref() == Some("GigabitEthernet0/0"))
        );
    }

    #[test]
    fn critical_unmodeled_protocol_downgrades_verdict_to_unverifiable() {
        let snap = snapshot_from_ios(&[(
            "r1",
            concat!(
                "hostname r1\n",
                "ip wccp 61\n",
                "interface GigabitEthernet0/0\n",
                " ip address 192.0.2.1 255.255.255.0\n",
                " ip nhrp network-id 1\n",
                " no shutdown\n",
            ),
        )]);

        let ledger = UnknownsLedger::for_snapshot(&snap);
        assert_eq!(ledger.verdict, EpistemicVerdict::Unverifiable);
        assert!(ledger.critical_count >= 1);
    }

    #[test]
    fn trace_scoped_ledger_filters_unrelated_interfaces() {
        let snap = snapshot_from_ios(&[
            (
                "r1",
                concat!(
                    "hostname r1\n",
                    "interface GigabitEthernet0/0\n",
                    " ip address 192.0.2.1 255.255.255.252\n",
                    " no shutdown\n",
                    "interface GigabitEthernet0/1\n",
                    " ip address 198.51.100.1 255.255.255.252\n",
                    " shape average 100000000\n",
                    " no shutdown\n",
                    "ip route 203.0.113.0 255.255.255.0 192.0.2.2\n",
                ),
            ),
            (
                "r2",
                concat!(
                    "hostname r2\n",
                    "interface GigabitEthernet0/0\n",
                    " ip address 192.0.2.2 255.255.255.252\n",
                    " no shutdown\n",
                    "interface Loopback0\n",
                    " ip address 203.0.113.1 255.255.255.255\n",
                ),
            ),
        ]);

        let dp = Dataplane::from_snapshot(&snap);
        let engine = TracerouteEngine::new(&dp);
        let flow = Flow {
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            ip_protocol: 1,
            src_port: 0,
            dst_port: 0,
            icmp_type: 8,
            icmp_code: 0,
            tcp_flags: TcpFlags::default(),
        };
        let traces = engine.trace(&StartLocation::node_vrf("r1", "default"), flow);
        assert!(!traces.is_empty(), "expected at least one trace");

        // Whole-snapshot ledger sees GigabitEthernet0/1's QoS residual -> Conditional.
        let full_ledger = UnknownsLedger::for_snapshot(&snap);
        assert_eq!(full_ledger.verdict, EpistemicVerdict::Conditional);

        // Path-scoped ledger only inspects traversed interfaces (Gi0/0) -> Proven!
        let path_ledger = UnknownsLedger::for_traces(&snap, &traces);
        assert_eq!(path_ledger.verdict, EpistemicVerdict::Proven);
        assert_eq!(path_ledger.affecting_count, 0);
    }

    #[test]
    fn fleet_unknowns_summary_ranks_by_impact_and_device_count() {
        let snap = snapshot_from_ios(&[
            (
                "r1",
                concat!(
                    "hostname r1\n",
                    "interface GigabitEthernet0/0\n",
                    " ip address 192.0.2.1 255.255.255.0\n",
                    " shape average 100000000\n",
                    " no shutdown\n",
                ),
            ),
            (
                "r2",
                concat!(
                    "hostname r2\n",
                    "interface GigabitEthernet0/0\n",
                    " ip address 192.0.2.2 255.255.255.0\n",
                    " shape average 100000000\n",
                    " no shutdown\n",
                ),
            ),
            (
                "r3",
                concat!(
                    "hostname r3\n",
                    "ip wccp 61\n",
                    "interface GigabitEthernet0/0\n",
                    " ip address 192.0.2.3 255.255.255.0\n",
                    " no shutdown\n",
                ),
            ),
        ]);

        let ranked = FleetUnknownsSummaryQuestion::new().rank(&snap);
        assert!(ranked.len() >= 2);
        // Critical multicast ranks above Affecting QoS even with fewer devices.
        assert_eq!(ranked[0].impact, ResidualImpact::Critical);
        assert_eq!(ranked[0].device_count, 1);
        assert_eq!(ranked[1].impact, ResidualImpact::Affecting);
        assert_eq!(ranked[1].device_count, 2);

        let table = FleetUnknownsSummaryQuestion::new().execute(&snap);
        assert_eq!(table.question(), "fleetUnknownsSummary");
        assert!(table.rows().len() >= 2);
    }
}
