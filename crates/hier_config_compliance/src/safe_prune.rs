//! Automated Dead-Config & Technical-Debt Decommissioner (`Safe Prune`).
//!
//! Combines structural dead-code discovery ([`StructureGraph`]), symbolic
//! shadowed-rule detection ([`FilterLineReachabilityQuestion`]), dormant orphan
//! VLAN/SVI detection, ephemeral candidate synthesis (`hier_config_codecs`),
//! exact behavioral equivalence proofs ([`DifferentialReachabilityQuestion`],
//! [`DifferentialRoutesQuestion`], and BGP RIB parity), and minimal vendor CLI
//! remediation + rollback generation (`hier_config_core::WorkflowRemediation`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hier_config_codecs::render_tree;
use hier_config_core::{Platform, WorkflowRemediation};
use hier_config_dataplane::Dataplane;
use hier_config_ir::{
    DEFAULT_VRF, DeviceConfig, NeutralConfig, RenderMode, StaticRouteNextHop, StructureGraph,
    StructureId, StructureKind,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use hier_config_questions_core::answer::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
};
use hier_config_questions_core::batfish_questions::{BgpRibQuestion, DifferentialRoutesQuestion};
use hier_config_questions_core::questions::{
    DifferentialReachabilityQuestion, FilterLineReachabilityQuestion, QuestionError,
};

/// Maximum fixed-point iterations for transitive unused-structure discovery.
const MAX_TRANSITIVE_PRUNE_ITERATIONS: usize = 8;

/// Category of dead configuration targeted by `Safe Prune`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PruneCategory {
    /// Unreferenced named structures across all 16 referenceable kinds (plus unused non-default VRFs).
    UnusedStructures,
    /// Shadowed or independently unmatchable IPv4/IPv6 ACL rules detected via BDD analysis.
    ShadowedRules,
    /// Dormant administratively-down orphan VLANs and SVIs with no active members or control-plane bindings.
    OrphanVlans,
}

impl PruneCategory {
    /// Returns all supported prune categories in deterministic order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::UnusedStructures,
            Self::ShadowedRules,
            Self::OrphanVlans,
        ]
    }

    /// Parses a category slug (case-insensitive, accepting both `snake_case` and `kebab-case`).
    #[must_use]
    pub fn parse_loose(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "unused_structures" | "unused_structure" | "unused" => Some(Self::UnusedStructures),
            "shadowed_rules" | "shadowed_rule" | "shadowed" => Some(Self::ShadowedRules),
            "orphan_vlans" | "orphan_vlan" | "vlans" => Some(Self::OrphanVlans),
            _ => None,
        }
    }

    /// Canonical `snake_case` slug for tabular and CLI output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnusedStructures => "unused_structures",
            Self::ShadowedRules => "shadowed_rules",
            Self::OrphanVlans => "orphan_vlans",
        }
    }
}

/// Specific dead-config item identified for safe pruning.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PruneCandidateKind {
    /// Unreferenced named structure (ACL, prefix-list, route-map, community-list, VRF, etc.).
    UnusedStructure {
        /// Structure kind from [`StructureGraph`].
        structure_kind: StructureKind,
        /// Canonical structure name.
        name: String,
    },
    /// Shadowed or independently unmatchable ACL rule.
    ShadowedFilterLine {
        /// Name of the IPv4 or IPv6 ACL containing the unreachable rule.
        filter_name: String,
        /// Address family (`"ipv4"` or `"ipv6"`).
        address_family: String,
        /// Zero-based line index within the ACL.
        line_index: usize,
        /// Human-readable line name / summary.
        line_name: String,
        /// Earlier lines that shadow this rule.
        blocking_lines: Vec<String>,
        /// True when the line matches no packet even in isolation.
        independently_unmatchable: bool,
    },
    /// Dormant administratively-down orphan VLAN and/or SVI.
    OrphanVlan {
        /// IEEE 802.1Q VLAN ID.
        vlan_id: u16,
        /// Optional administratively-down SVI interface name (e.g. `Vlan999`, `irb.999`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        svi_interface: Option<String>,
    },
}

/// A single candidate dead-configuration item discovered on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneCandidate {
    /// Canonical device hostname.
    pub node: String,
    /// High-level prune category.
    pub category: PruneCategory,
    /// Specific item details.
    pub detail: PruneCandidateKind,
    /// Estimated hardware TCAM / configuration lines reclaimed by removing this item.
    pub estimated_tcam_lines: usize,
    /// Human-readable justification for flagging this candidate.
    pub reason: String,
}

/// Configuration options controlling candidate discovery and proof evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafePruneOptions {
    /// Optional device name or glob filter (empty matches all devices in the snapshot).
    #[serde(default)]
    pub node_patterns: Vec<String>,
    /// Optional prune category filter (empty enables all categories).
    #[serde(default)]
    pub categories: Vec<PruneCategory>,
    /// Optional BDD node budget override for filter-reachability and differential-reachability proofs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bdd_nodes: Option<usize>,
    /// When `true` (default), if a batch prune on a device produces a behavioral delta,
    /// evaluate each candidate individually so safe items can still be emitted while
    /// unsafe items are withheld and reported.
    #[serde(default = "default_true")]
    pub fallback_per_candidate: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for SafePruneOptions {
    fn default() -> Self {
        Self {
            node_patterns: Vec::new(),
            categories: Vec::new(),
            max_bdd_nodes: None,
            fallback_per_candidate: true,
        }
    }
}

/// Summary of a single differential reachability change between baseline and candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityDeltaSummary {
    /// Start device/host where the witness flow originated.
    pub start_node: String,
    /// Optional ingress interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingress_interface: Option<String>,
    /// Disposition in the baseline snapshot.
    pub reference_disposition: String,
    /// Disposition in the candidate pruned snapshot.
    pub candidate_disposition: String,
    /// Concrete witness flow description.
    pub sample_flow: String,
}

/// Summary of a single main-RIB / FIB route difference between baseline and candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDeltaSummary {
    /// Device hostname.
    pub node: String,
    /// VRF name.
    pub vrf: String,
    /// IP prefix.
    pub network: String,
    /// Presence classification (`ONLY_IN_SNAPSHOT`, `ONLY_IN_REFERENCE`, `CHANGED`).
    pub entry_presence: String,
    /// Protocol in the baseline snapshot.
    pub reference_protocol: String,
    /// Protocol in the candidate snapshot.
    pub candidate_protocol: String,
}

/// Summary of a single BGP Loc-RIB difference between baseline and candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BgpRibDeltaSummary {
    /// Device hostname.
    pub node: String,
    /// VRF name.
    pub vrf: String,
    /// IP prefix.
    pub network: String,
    /// Nature of the BGP RIB delta (`ADDED`, `REMOVED`, or `MODIFIED`).
    pub change: String,
}

/// Result of the exact behavioral equivalence proof between baseline and candidate snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PruneSafetyVerdict {
    /// Proven exact behavioral equivalence (`differential_reachability == ∅`,
    /// `differential_routes == ∅`, and BGP RIB parity).
    ProvenSafe,
    /// Prune rejected because removing the candidate(s) altered forwarding or routing behavior.
    RejectedBehavioralDelta {
        /// Witness flows whose reachability changed.
        reachability_deltas: Vec<ReachabilityDeltaSummary>,
        /// Main-RIB / FIB routes that were added, removed, or modified.
        route_deltas: Vec<RouteDeltaSummary>,
        /// BGP Loc-RIB entries that were added, removed, or modified.
        bgp_rib_deltas: Vec<BgpRibDeltaSummary>,
    },
}

impl PruneSafetyVerdict {
    /// Returns `true` iff this verdict is [`Self::ProvenSafe`].
    #[must_use]
    pub const fn is_safe(&self) -> bool {
        matches!(self, Self::ProvenSafe)
    }

    /// Canonical status string (`"proven_safe"` or `"rejected_behavioral_delta"`).
    #[must_use]
    pub const fn status_str(&self) -> &'static str {
        match self {
            Self::ProvenSafe => "proven_safe",
            Self::RejectedBehavioralDelta { .. } => "rejected_behavioral_delta",
        }
    }
}

/// A candidate that was withheld because pruning it caused a behavioral delta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedPruneCandidate {
    /// The withheld prune candidate.
    pub candidate: PruneCandidate,
    /// The behavioral delta verdict explaining why it was rejected.
    pub verdict: PruneSafetyVerdict,
}

/// Quantitative proof evidence recorded for each device prune plan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneProofEvidence {
    /// Number of differential reachability deltas observed for the emitted plan (`0` for `ProvenSafe`).
    pub reachability_delta_count: usize,
    /// Number of differential main-RIB route deltas observed (`0` for `ProvenSafe`).
    pub route_delta_count: usize,
    /// Number of BGP Loc-RIB deltas observed (`0` for `ProvenSafe`).
    pub bgp_rib_delta_count: usize,
    /// Devices in the Cone of Influence verified for behavioral parity.
    pub cone_of_influence_nodes: Vec<String>,
}

/// Output of synthesizing an ephemeral pruned device configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SynthesizedPrune {
    /// Cloned device configuration with candidate dead items removed from `neutral`
    /// and `residual` preserved untouched.
    pub device: DeviceConfig,
    /// Rendered candidate vendor CLI text (empty if the platform has no registered codec).
    pub rendered_config: String,
    /// Target platform used for rendering.
    pub platform: Platform,
    /// Minimal vendor CLI remediation lines (`running -> pruned`), if codec rendering succeeded.
    pub remediation_lines: Vec<String>,
    /// Minimal vendor CLI rollback lines (`pruned -> running`), if codec rendering succeeded.
    pub rollback_lines: Vec<String>,
}

/// Per-device Safe Prune plan including verdict, proof evidence, and minimal remediation/rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePrunePlan {
    /// Canonical device hostname.
    pub node: String,
    /// Vendor platform slug (e.g. `"cisco_ios"`, `"arista_eos"`, `"juniper_junos"`).
    pub platform: String,
    /// Safety verdict for the emitted prune plan on this device.
    pub verdict: PruneSafetyVerdict,
    /// Candidates proven safe and included in the emitted remediation.
    pub proven_safe_candidates: Vec<PruneCandidate>,
    /// Candidates withheld because pruning them introduced a behavioral delta.
    pub rejected_candidates: Vec<RejectedPruneCandidate>,
    /// Count of unused named structures pruned.
    pub pruned_objects_count: usize,
    /// Count of shadowed/unreachable filter rules pruned.
    pub shadowed_rules_pruned: usize,
    /// Count of orphan VLANs/SVIs pruned.
    pub orphan_vlans_pruned: usize,
    /// Total estimated hardware TCAM / config lines reclaimed.
    pub tcam_lines_reclaimed: usize,
    /// Rendered candidate vendor configuration after pruning.
    pub rendered_candidate_config: String,
    /// Minimal vendor CLI remediation commands (`running -> pruned`).
    pub remediation_lines: Vec<String>,
    /// Exact vendor CLI rollback commands (`pruned -> running`).
    pub rollback_lines: Vec<String>,
    /// Formal behavioral parity evidence.
    pub proof_evidence: PruneProofEvidence,
}

/// Complete fleet-wide Safe Prune report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafePruneReport {
    /// Per-device prune plans sorted deterministically by hostname.
    pub devices: Vec<DevicePrunePlan>,
    /// Total dead-config candidates discovered across all matching devices.
    pub total_candidates_discovered: usize,
    /// Total candidates proven behaviorally safe and included in remediations.
    pub total_proven_safe: usize,
    /// Total candidates rejected due to behavioral deltas.
    pub total_rejected: usize,
    /// Total estimated TCAM / config lines reclaimed across all `ProvenSafe` plans.
    pub total_tcam_lines_reclaimed: usize,
    /// Fleet-level verdict (`ProvenSafe` when no emitted plan failed proof; otherwise first failure).
    pub overall_verdict: PruneSafetyVerdict,
}

/// Question wrapper exposing `Safe Prune` through the standard verification question catalog.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SafePruneQuestion {
    /// Execution options (node filter, category filter, BDD budget, fallback behavior).
    pub options: SafePruneOptions,
}

impl SafePruneQuestion {
    /// Creates a new [`SafePruneQuestion`] with default options.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Restricts analysis to devices matching `nodes` (exact names or `*`/`?` globs).
    #[must_use]
    pub fn with_nodes(mut self, nodes: Vec<String>) -> Self {
        self.options.node_patterns = nodes;
        self
    }

    /// Restricts analysis to the specified [`PruneCategory`] variants.
    #[must_use]
    pub fn with_categories(mut self, categories: Vec<PruneCategory>) -> Self {
        self.options.categories = categories;
        self
    }

    /// Overrides the BDD node budget used for reachability proofs.
    #[must_use]
    pub const fn with_max_bdd_nodes(mut self, max_bdd_nodes: usize) -> Self {
        self.options.max_bdd_nodes = Some(max_bdd_nodes);
        self
    }

    /// Controls whether batch proof failures fall back to per-candidate bisection.
    #[must_use]
    pub const fn with_fallback_per_candidate(mut self, enabled: bool) -> Self {
        self.options.fallback_per_candidate = enabled;
        self
    }

    /// Executes the full Safe Prune loop and returns the structured [`SafePruneReport`].
    ///
    /// # Errors
    /// Returns [`QuestionError`] if BDD analysis or codec rendering fails.
    pub fn execute_report(
        &self,
        snapshot: &NetworkSnapshot,
    ) -> Result<SafePruneReport, QuestionError> {
        run_safe_prune(snapshot, &self.options)
    }

    /// Executes Safe Prune and formats the result as a deterministic [`AnswerTable`].
    ///
    /// # Errors
    /// Returns [`QuestionError`] if BDD analysis or codec rendering fails.
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> Result<AnswerTable, QuestionError> {
        let report = self.execute_report(snapshot)?;
        Ok(report_to_answer_table(&report))
    }
}

/// Converts a [`SafePruneReport`] into a deterministic [`AnswerTable`] suitable for
/// `hcfg query safe_prune`, REST `/questions`, and MCP responses.
#[must_use]
pub fn report_to_answer_table(report: &SafePruneReport) -> AnswerTable {
    let columns = vec![
        AnswerColumn::new("node", AnswerColumnType::String),
        AnswerColumn::new("platform", AnswerColumnType::String),
        AnswerColumn::new("verdict", AnswerColumnType::String),
        AnswerColumn::new("category", AnswerColumnType::String),
        AnswerColumn::new("target", AnswerColumnType::String),
        AnswerColumn::new("tcam_lines", AnswerColumnType::Integer),
        AnswerColumn::new("reason", AnswerColumnType::String),
        AnswerColumn::new("remediation_line_count", AnswerColumnType::Integer),
        AnswerColumn::new("rollback_line_count", AnswerColumnType::Integer),
    ];

    let mut rows = Vec::new();
    for plan in &report.devices {
        let rem_count = i64::try_from(plan.remediation_lines.len()).unwrap_or(i64::MAX);
        let rb_count = i64::try_from(plan.rollback_lines.len()).unwrap_or(i64::MAX);
        for cand in &plan.proven_safe_candidates {
            let mut row = AnswerRow::new();
            row.insert("node", AnswerValue::String(plan.node.clone()));
            row.insert("platform", AnswerValue::String(plan.platform.clone()));
            row.insert("verdict", AnswerValue::String("proven_safe".to_string()));
            row.insert(
                "category",
                AnswerValue::String(cand.category.as_str().to_string()),
            );
            row.insert(
                "target",
                AnswerValue::String(format_candidate_target(&cand.detail)),
            );
            row.insert(
                "tcam_lines",
                AnswerValue::Int(i64::try_from(cand.estimated_tcam_lines).unwrap_or(i64::MAX)),
            );
            row.insert("reason", AnswerValue::String(cand.reason.clone()));
            row.insert("remediation_line_count", AnswerValue::Int(rem_count));
            row.insert("rollback_line_count", AnswerValue::Int(rb_count));
            rows.push(row);
        }
        for rej in &plan.rejected_candidates {
            let mut row = AnswerRow::new();
            row.insert("node", AnswerValue::String(plan.node.clone()));
            row.insert("platform", AnswerValue::String(plan.platform.clone()));
            row.insert(
                "verdict",
                AnswerValue::String(rej.verdict.status_str().to_string()),
            );
            row.insert(
                "category",
                AnswerValue::String(rej.candidate.category.as_str().to_string()),
            );
            row.insert(
                "target",
                AnswerValue::String(format_candidate_target(&rej.candidate.detail)),
            );
            row.insert(
                "tcam_lines",
                AnswerValue::Int(
                    i64::try_from(rej.candidate.estimated_tcam_lines).unwrap_or(i64::MAX),
                ),
            );
            row.insert("reason", AnswerValue::String(rej.candidate.reason.clone()));
            row.insert("remediation_line_count", AnswerValue::Int(0));
            row.insert("rollback_line_count", AnswerValue::Int(0));
            rows.push(row);
        }
    }

    AnswerTable::new("safe_prune", columns).with_rows(rows)
}

/// Formats a compact human-readable label for a [`PruneCandidateKind`].
#[must_use]
pub fn format_candidate_target(detail: &PruneCandidateKind) -> String {
    match detail {
        PruneCandidateKind::UnusedStructure {
            structure_kind,
            name,
        } => format!("{}:{}", structure_kind_slug(*structure_kind), name),
        PruneCandidateKind::ShadowedFilterLine {
            filter_name,
            address_family,
            line_index,
            line_name,
            ..
        } => format!("{address_family}:{filter_name}[{line_index}] ({line_name})"),
        PruneCandidateKind::OrphanVlan {
            vlan_id,
            svi_interface,
        } => match svi_interface {
            Some(svi) => format!("vlan:{vlan_id} ({svi})"),
            None => format!("vlan:{vlan_id}"),
        },
    }
}

/// Discovers dead-configuration candidates across devices matching `options`.
///
/// # Errors
/// Returns [`QuestionError`] if symbolic filter-line reachability exceeds its BDD budget.
pub fn discover_prune_candidates(
    snapshot: &NetworkSnapshot,
    options: &SafePruneOptions,
) -> Result<Vec<PruneCandidate>, QuestionError> {
    let target_nodes = select_target_nodes(snapshot, &options.node_patterns);
    if target_nodes.is_empty() {
        return Ok(Vec::new());
    }

    let enabled_categories: BTreeSet<PruneCategory> = if options.categories.is_empty() {
        PruneCategory::all().iter().copied().collect()
    } else {
        options.categories.iter().copied().collect()
    };

    let mut candidates = Vec::new();
    let mut unused_acls: BTreeSet<(String, String, String)> = BTreeSet::new();

    if enabled_categories.contains(&PruneCategory::UnusedStructures) {
        for node in &target_nodes {
            let Some(device) = snapshot.device(node) else {
                continue;
            };
            let discovered = discover_unused_structures_for_device(node, device);
            for cand in discovered {
                if let PruneCandidateKind::UnusedStructure {
                    structure_kind,
                    ref name,
                } = cand.detail
                {
                    match structure_kind {
                        StructureKind::Ipv4Acl => {
                            unused_acls.insert((node.clone(), "ipv4".to_string(), name.clone()));
                        }
                        StructureKind::Ipv6Acl => {
                            unused_acls.insert((node.clone(), "ipv6".to_string(), name.clone()));
                        }
                        _ => {}
                    }
                }
                candidates.push(cand);
            }
        }
    }

    if enabled_categories.contains(&PruneCategory::ShadowedRules) {
        discover_shadowed_rules(
            snapshot,
            &target_nodes,
            options.max_bdd_nodes,
            &unused_acls,
            &mut candidates,
        )?;
    }

    if enabled_categories.contains(&PruneCategory::OrphanVlans) {
        for node in &target_nodes {
            let Some(device) = snapshot.device(node) else {
                continue;
            };
            candidates.extend(discover_orphan_vlans_for_device(node, device));
        }
    }

    candidates
        .sort_by(|a, b| (&a.node, a.category, &a.detail).cmp(&(&b.node, b.category, &b.detail)));

    Ok(candidates)
}

/// Clones `device`, removes `candidates` from its [`NeutralConfig`] while preserving
/// [`DeviceConfig::residual`] untouched, renders the candidate vendor CLI via
/// `hier_config_codecs`, and computes minimal `WorkflowRemediation` remediation and
/// rollback scripts via `hier_config_core`.
///
/// # Errors
/// Returns [`QuestionError::InvalidParameter`] if codec rendering or remediation
/// synthesis fails for a supported platform.
pub fn synthesize_pruned_config(
    device: &DeviceConfig,
    candidates: &[PruneCandidate],
    platform: Platform,
) -> Result<SynthesizedPrune, QuestionError> {
    let mut pruned = device.clone();
    apply_candidates_to_neutral(&mut pruned.neutral, candidates);

    let (rendered_config, remediation_lines, rollback_lines) =
        render_and_diff_trees(device, &pruned, platform)?;

    Ok(SynthesizedPrune {
        device: pruned,
        rendered_config,
        platform,
        remediation_lines,
        rollback_lines,
    })
}

/// Proves exact behavioral equivalence between `baseline` and an ephemeral `candidate`
/// snapshot by verifying:
/// 1. `differential_reachability == ∅`
/// 2. `differential_routes == ∅` (FIB / main-RIB parity)
/// 3. BGP Loc-RIB parity across all `(node, vrf)` pairs
///
/// Returns [`PruneSafetyVerdict::ProvenSafe`] strictly when all three delta sets are empty.
///
/// # Errors
/// Returns [`QuestionError`] if symbolic differential reachability exceeds its BDD budget.
pub fn verify_safe_prune(
    baseline: &NetworkSnapshot,
    candidate: &NetworkSnapshot,
    max_bdd_nodes: Option<usize>,
) -> Result<PruneSafetyVerdict, QuestionError> {
    let base_dp = Dataplane::from_snapshot_lazy(baseline);
    let cand_dp = Dataplane::from_snapshot_lazy(candidate);

    let mut diff_reach_q = DifferentialReachabilityQuestion::default();
    if let Some(budget) = max_bdd_nodes {
        diff_reach_q = diff_reach_q.with_max_bdd_nodes(budget);
    }
    let reach_table = diff_reach_q.execute(&base_dp, &cand_dp)?;
    let reachability_deltas = extract_reachability_deltas(&reach_table);

    let route_table = DifferentialRoutesQuestion::new().execute(&cand_dp, &base_dp);
    let route_deltas = extract_route_deltas(&route_table);

    let bgp_rib_deltas = compute_bgp_rib_deltas(&base_dp, &cand_dp);

    if reachability_deltas.is_empty() && route_deltas.is_empty() && bgp_rib_deltas.is_empty() {
        Ok(PruneSafetyVerdict::ProvenSafe)
    } else {
        Ok(PruneSafetyVerdict::RejectedBehavioralDelta {
            reachability_deltas,
            route_deltas,
            bgp_rib_deltas,
        })
    }
}

/// Runs the complete end-to-end Safe Prune synthesis + proof + remediation loop.
///
/// Never mutates `snapshot`; all candidate evaluations execute on ephemeral cloned
/// snapshots.
///
/// # Errors
/// Returns [`QuestionError`] if candidate discovery, proof evaluation, or rendering fails.
pub fn run_safe_prune(
    snapshot: &NetworkSnapshot,
    options: &SafePruneOptions,
) -> Result<SafePruneReport, QuestionError> {
    let all_candidates = discover_prune_candidates(snapshot, options)?;
    let mut by_node: BTreeMap<String, Vec<PruneCandidate>> = BTreeMap::new();
    for cand in all_candidates {
        by_node.entry(cand.node.clone()).or_default().push(cand);
    }

    let mut device_plans = Vec::new();
    let mut total_candidates_discovered = 0usize;
    let mut total_proven_safe = 0usize;
    let mut total_rejected = 0usize;
    let mut total_tcam_lines_reclaimed = 0usize;
    let mut overall_verdict = PruneSafetyVerdict::ProvenSafe;

    for (node, candidates) in by_node {
        let Some(base_device) = snapshot.device(&node) else {
            continue;
        };
        total_candidates_discovered = total_candidates_discovered.saturating_add(candidates.len());
        let platform = resolve_device_platform(snapshot, &node, base_device);
        let coi_nodes = compute_cone_of_influence(snapshot, &node);

        // First attempt batch prune of all candidates on this device.
        let batch_synth = synthesize_pruned_config(base_device, &candidates, platform)?;
        let batch_snapshot = build_ephemeral_snapshot(snapshot, &node, batch_synth.device.clone());
        let batch_verdict = verify_safe_prune(snapshot, &batch_snapshot, options.max_bdd_nodes)?;

        let plan = if batch_verdict.is_safe() {
            build_device_plan(
                &node,
                platform,
                PruneSafetyVerdict::ProvenSafe,
                candidates,
                Vec::new(),
                &batch_synth,
                coi_nodes,
            )
        } else if options.fallback_per_candidate {
            evaluate_candidates_individually(
                snapshot,
                &node,
                base_device,
                platform,
                &candidates,
                options.max_bdd_nodes,
                coi_nodes,
            )?
        } else {
            let rejected = candidates
                .into_iter()
                .map(|c| RejectedPruneCandidate {
                    candidate: c,
                    verdict: batch_verdict.clone(),
                })
                .collect();
            let empty_synth = synthesize_pruned_config(base_device, &[], platform)?;
            build_device_plan(
                &node,
                platform,
                batch_verdict,
                Vec::new(),
                rejected,
                &empty_synth,
                coi_nodes,
            )
        };

        total_proven_safe = total_proven_safe.saturating_add(plan.proven_safe_candidates.len());
        total_rejected = total_rejected.saturating_add(plan.rejected_candidates.len());
        if plan.verdict.is_safe() {
            total_tcam_lines_reclaimed =
                total_tcam_lines_reclaimed.saturating_add(plan.tcam_lines_reclaimed);
        } else if overall_verdict.is_safe() {
            overall_verdict = plan.verdict.clone();
        }
        device_plans.push(plan);
    }

    Ok(SafePruneReport {
        devices: device_plans,
        total_candidates_discovered,
        total_proven_safe,
        total_rejected,
        total_tcam_lines_reclaimed,
        overall_verdict,
    })
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn evaluate_candidates_individually(
    snapshot: &NetworkSnapshot,
    node: &str,
    base_device: &DeviceConfig,
    platform: Platform,
    candidates: &[PruneCandidate],
    max_bdd_nodes: Option<usize>,
    coi_nodes: Vec<String>,
) -> Result<DevicePrunePlan, QuestionError> {
    let mut safe_candidates = Vec::new();
    let mut rejected_candidates = Vec::new();

    for cand in candidates {
        let single_synth =
            synthesize_pruned_config(base_device, std::slice::from_ref(cand), platform)?;
        let single_snap = build_ephemeral_snapshot(snapshot, node, single_synth.device);
        let verdict = verify_safe_prune(snapshot, &single_snap, max_bdd_nodes)?;
        if verdict.is_safe() {
            safe_candidates.push(cand.clone());
        } else {
            rejected_candidates.push(RejectedPruneCandidate {
                candidate: cand.clone(),
                verdict,
            });
        }
    }

    if safe_candidates.is_empty() {
        let first_failure = rejected_candidates
            .first()
            .map_or(PruneSafetyVerdict::ProvenSafe, |r| r.verdict.clone());
        let empty_synth = synthesize_pruned_config(base_device, &[], platform)?;
        return Ok(build_device_plan(
            node,
            platform,
            first_failure,
            Vec::new(),
            rejected_candidates,
            &empty_synth,
            coi_nodes,
        ));
    }

    // Re-verify the combined safe subset to guard against multi-candidate interaction effects.
    let combined_synth = synthesize_pruned_config(base_device, &safe_candidates, platform)?;
    let combined_snap = build_ephemeral_snapshot(snapshot, node, combined_synth.device.clone());
    let combined_verdict = verify_safe_prune(snapshot, &combined_snap, max_bdd_nodes)?;

    if combined_verdict.is_safe() {
        Ok(build_device_plan(
            node,
            platform,
            PruneSafetyVerdict::ProvenSafe,
            safe_candidates,
            rejected_candidates,
            &combined_synth,
            coi_nodes,
        ))
    } else {
        for cand in safe_candidates {
            rejected_candidates.push(RejectedPruneCandidate {
                candidate: cand,
                verdict: combined_verdict.clone(),
            });
        }
        let empty_synth = synthesize_pruned_config(base_device, &[], platform)?;
        Ok(build_device_plan(
            node,
            platform,
            combined_verdict,
            Vec::new(),
            rejected_candidates,
            &empty_synth,
            coi_nodes,
        ))
    }
}

fn build_device_plan(
    node: &str,
    platform: Platform,
    verdict: PruneSafetyVerdict,
    proven_safe_candidates: Vec<PruneCandidate>,
    rejected_candidates: Vec<RejectedPruneCandidate>,
    synth: &SynthesizedPrune,
    cone_of_influence_nodes: Vec<String>,
) -> DevicePrunePlan {
    let mut pruned_objects_count = 0usize;
    let mut shadowed_rules_pruned = 0usize;
    let mut orphan_vlans_pruned = 0usize;
    let mut tcam_lines_reclaimed = 0usize;

    for cand in &proven_safe_candidates {
        match cand.category {
            PruneCategory::UnusedStructures => {
                pruned_objects_count = pruned_objects_count.saturating_add(1);
            }
            PruneCategory::ShadowedRules => {
                shadowed_rules_pruned = shadowed_rules_pruned.saturating_add(1);
            }
            PruneCategory::OrphanVlans => {
                orphan_vlans_pruned = orphan_vlans_pruned.saturating_add(1);
            }
        }
        tcam_lines_reclaimed = tcam_lines_reclaimed.saturating_add(cand.estimated_tcam_lines);
    }

    let proof_evidence = match &verdict {
        PruneSafetyVerdict::ProvenSafe => PruneProofEvidence {
            reachability_delta_count: 0,
            route_delta_count: 0,
            bgp_rib_delta_count: 0,
            cone_of_influence_nodes,
        },
        PruneSafetyVerdict::RejectedBehavioralDelta {
            reachability_deltas,
            route_deltas,
            bgp_rib_deltas,
        } => PruneProofEvidence {
            reachability_delta_count: reachability_deltas.len(),
            route_delta_count: route_deltas.len(),
            bgp_rib_delta_count: bgp_rib_deltas.len(),
            cone_of_influence_nodes,
        },
    };

    let (remediation_lines, rollback_lines) = if verdict.is_safe() {
        (
            synth.remediation_lines.clone(),
            synth.rollback_lines.clone(),
        )
    } else {
        (Vec::new(), Vec::new())
    };

    DevicePrunePlan {
        node: node.to_string(),
        platform: platform.as_str().to_string(),
        verdict,
        proven_safe_candidates,
        rejected_candidates,
        pruned_objects_count,
        shadowed_rules_pruned,
        orphan_vlans_pruned,
        tcam_lines_reclaimed,
        rendered_candidate_config: synth.rendered_config.clone(),
        remediation_lines,
        rollback_lines,
        proof_evidence,
    }
}

fn build_ephemeral_snapshot(
    baseline: &NetworkSnapshot,
    node: &str,
    pruned_device: DeviceConfig,
) -> NetworkSnapshot {
    let mut candidate = baseline.clone();
    candidate.insert_devices([(node.to_string(), pruned_device)]);
    candidate
}

pub(crate) fn resolve_device_platform(
    snapshot: &NetworkSnapshot,
    node: &str,
    device: &DeviceConfig,
) -> Platform {
    if let Some(p) = device.residual.source_platform
        && p != Platform::Generic
    {
        return p;
    }
    if let Some(src) = snapshot.device_source(node)
        && src.platform != Platform::Generic
    {
        return src.platform;
    }
    if device.residual.tree.driver.platform != Platform::Generic {
        return device.residual.tree.driver.platform;
    }
    Platform::CiscoIos
}

fn compute_cone_of_influence(snapshot: &NetworkSnapshot, node: &str) -> Vec<String> {
    let mut coi = BTreeSet::new();
    coi.insert(node.to_string());
    let topo = snapshot.synthesize();
    for edge in topo.layer3.edges() {
        if edge.node1.node == node {
            coi.insert(edge.node2.node.clone());
        } else if edge.node2.node == node {
            coi.insert(edge.node1.node.clone());
        }
    }
    coi.into_iter().collect()
}

pub(crate) fn render_and_diff_trees(
    running_device: &DeviceConfig,
    pruned_device: &DeviceConfig,
    platform: Platform,
) -> Result<(String, Vec<String>, Vec<String>), QuestionError> {
    let running_render = match render_tree(running_device, platform, RenderMode::Strict) {
        Ok(out) => out,
        Err(hier_config_ir::RenderError::UnsupportedPlatform(_)) => {
            return Ok((String::new(), Vec::new(), Vec::new()));
        }
        Err(err) => {
            return Err(QuestionError::InvalidParameter(format!(
                "failed to render baseline config for platform '{}': {err}",
                platform.as_str()
            )));
        }
    };

    let pruned_render = match render_tree(pruned_device, platform, RenderMode::Strict) {
        Ok(out) => out,
        Err(hier_config_ir::RenderError::UnsupportedPlatform(_)) => {
            return Ok((String::new(), Vec::new(), Vec::new()));
        }
        Err(err) => {
            return Err(QuestionError::InvalidParameter(format!(
                "failed to render pruned config for platform '{}': {err}",
                platform.as_str()
            )));
        }
    };

    let rendered_config = pruned_render
        .tree
        .lines(pruned_render.tree.root, false)
        .join("\n");

    let wf = WorkflowRemediation::new(running_render.tree, pruned_render.tree).map_err(|err| {
        QuestionError::InvalidParameter(format!(
            "failed to compute WorkflowRemediation for platform '{}': {err}",
            platform.as_str()
        ))
    })?;

    let rem_tree = wf.remediation_config().map_err(|err| {
        QuestionError::InvalidParameter(format!("failed to emit remediation config: {err}"))
    })?;
    let rb_tree = wf.rollback_config().map_err(|err| {
        QuestionError::InvalidParameter(format!("failed to emit rollback config: {err}"))
    })?;

    let remediation_lines = rem_tree.lines(rem_tree.root, false);
    let rollback_lines = rb_tree.lines(rb_tree.root, false);

    Ok((rendered_config, remediation_lines, rollback_lines))
}

fn discover_unused_structures_for_device(node: &str, device: &DeviceConfig) -> Vec<PruneCandidate> {
    let mut working = device.clone();
    let mut seen: BTreeSet<StructureId> = BTreeSet::new();
    let mut out = Vec::new();

    for iteration in 0..MAX_TRANSITIVE_PRUNE_ITERATIONS {
        let graph = StructureGraph::from_device(&working);
        let mut unused = graph.unused_structures(working.neutral.dormant_structures.as_deref());

        // Also detect unreferenced non-default VRFs that have no interfaces, routing processes,
        // static routes, or VXLAN VNI bindings.
        let referenced: BTreeSet<&StructureId> =
            graph.references.iter().map(|r| &r.target).collect();
        for vrf_name in working.neutral.vrfs.keys() {
            if vrf_name == DEFAULT_VRF {
                continue;
            }
            let id = StructureId::new(StructureKind::Vrf, vrf_name.as_str());
            if !referenced.contains(&id)
                && !is_vrf_referenced_in_neutral(&working.neutral, vrf_name)
            {
                unused.insert(id);
            }
        }

        let mut newly_found = Vec::new();
        for id in unused {
            if seen.insert(id.clone()) {
                newly_found.push(id);
            }
        }

        if newly_found.is_empty() {
            break;
        }

        for id in newly_found {
            let tcam_lines = estimate_structure_tcam_lines(&working.neutral, &id);
            let reason = if iteration == 0 {
                format!(
                    "unreferenced {} '{}' detected by StructureGraph",
                    structure_kind_slug(id.kind),
                    id.name
                )
            } else {
                format!(
                    "transitively unreferenced {} '{}' after pruning dead parent structures",
                    structure_kind_slug(id.kind),
                    id.name
                )
            };
            remove_structure_from_neutral(&mut working.neutral, &id);
            out.push(PruneCandidate {
                node: node.to_string(),
                category: PruneCategory::UnusedStructures,
                detail: PruneCandidateKind::UnusedStructure {
                    structure_kind: id.kind,
                    name: id.name,
                },
                estimated_tcam_lines: tcam_lines,
                reason,
            });
        }
    }

    out
}

fn is_vrf_referenced_in_neutral(neutral: &NeutralConfig, vrf_name: &str) -> bool {
    if neutral
        .interfaces
        .values()
        .any(|iface| iface.l3.as_deref().and_then(|l3| l3.vrf.as_deref()) == Some(vrf_name))
    {
        return true;
    }
    if neutral
        .routing
        .static_routes
        .iter()
        .any(|r| r.vrf == vrf_name)
    {
        return true;
    }
    if neutral
        .routing
        .bgp_processes
        .iter()
        .any(|b| b.vrf == vrf_name)
    {
        return true;
    }
    if neutral
        .routing
        .ospf_processes
        .iter()
        .any(|o| o.vrf == vrf_name)
    {
        return true;
    }
    if let Some(overlays) = neutral.overlays.as_deref()
        && overlays
            .vxlan_vnis
            .values()
            .any(|v| v.vrf.as_deref() == Some(vrf_name))
    {
        return true;
    }
    false
}

struct VlanMembershipIndex {
    active_member_vlans: BTreeSet<u16>,
    any_member_vlans: BTreeSet<u16>,
    svi_by_vlan: BTreeMap<u16, String>,
    vxlan_vlans: BTreeSet<u16>,
}

fn collect_vlan_membership(neutral: &NeutralConfig) -> VlanMembershipIndex {
    let mut idx = VlanMembershipIndex {
        active_member_vlans: BTreeSet::new(),
        any_member_vlans: BTreeSet::new(),
        svi_by_vlan: BTreeMap::new(),
        vxlan_vlans: BTreeSet::new(),
    };

    for (iface_name, iface) in &neutral.interfaces {
        if let Some(vid) = parse_svi_vlan_id(iface_name) {
            idx.svi_by_vlan
                .entry(vid)
                .or_insert_with(|| iface_name.clone());
        }
        let is_up = iface.is_enabled();
        let mut record_vlan = |v: u16| {
            idx.any_member_vlans.insert(v);
            if is_up {
                idx.active_member_vlans.insert(v);
            }
        };
        if let Some(l2) = iface.l2.as_deref() {
            if let Some(v) = l2.access_vlan {
                record_vlan(v);
            }
            if let Some(v) = l2.native_vlan {
                record_vlan(v);
            }
        }
        if let Some(voice_v) = iface.services.as_deref().and_then(|s| s.voice_vlan) {
            record_vlan(voice_v);
        }
    }

    if let Some(overlays) = neutral.overlays.as_deref() {
        for vni in overlays.vxlan_vnis.values() {
            if let Some(vid) = vni.vlan {
                idx.vxlan_vlans.insert(vid);
            }
        }
    }

    idx
}

fn discover_shadowed_rules(
    snapshot: &NetworkSnapshot,
    target_nodes: &[String],
    max_bdd_nodes: Option<usize>,
    unused_acls: &BTreeSet<(String, String, String)>,
    candidates: &mut Vec<PruneCandidate>,
) -> Result<(), QuestionError> {
    let mut flr = FilterLineReachabilityQuestion::new().with_nodes(target_nodes.to_vec());
    if let Some(budget) = max_bdd_nodes {
        flr = flr.with_max_bdd_nodes(budget);
    }
    let table = flr.execute(snapshot)?;
    for row in table.rows() {
        let Some(node) = row_str(row, "node") else {
            continue;
        };
        let Some(filter_name) = row_str(row, "filter_name") else {
            continue;
        };
        let Some(address_family) = row_str(row, "address_family") else {
            continue;
        };
        if address_family != "ipv4" && address_family != "ipv6" {
            continue;
        }
        if unused_acls.contains(&(
            node.to_string(),
            address_family.to_string(),
            filter_name.to_string(),
        )) {
            continue;
        }
        let Some(line_idx_i64) = row_int(row, "unreachable_line_index") else {
            continue;
        };
        let Ok(line_index) = usize::try_from(line_idx_i64) else {
            continue;
        };
        let line_name = row_str(row, "unreachable_line_name")
            .unwrap_or_default()
            .to_string();
        let blocking_lines = row_str_list(row, "blocking_lines");
        let independently_unmatchable = row_bool(row, "independently_unmatchable").unwrap_or(false);

        let reason = if independently_unmatchable {
            format!(
                "ACL '{filter_name}' line {line_index} ({line_name}) is independently unmatchable"
            )
        } else {
            format!(
                "ACL '{filter_name}' line {line_index} ({line_name}) is shadowed by earlier line(s): {}",
                blocking_lines.join(", ")
            )
        };

        candidates.push(PruneCandidate {
            node: node.to_string(),
            category: PruneCategory::ShadowedRules,
            detail: PruneCandidateKind::ShadowedFilterLine {
                filter_name: filter_name.to_string(),
                address_family: address_family.to_string(),
                line_index,
                line_name,
                blocking_lines,
                independently_unmatchable,
            },
            estimated_tcam_lines: 1,
            reason,
        });
    }
    Ok(())
}

fn discover_orphan_vlans_for_device(node: &str, device: &DeviceConfig) -> Vec<PruneCandidate> {
    let neutral = &device.neutral;
    let graph = StructureGraph::from_device(device);
    let referenced_ifaces: BTreeSet<&str> = graph
        .references
        .iter()
        .filter(|r| r.target.kind == StructureKind::Interface)
        .map(|r| r.target.name.as_str())
        .collect();

    let membership = collect_vlan_membership(neutral);

    let mut candidate_vlans: BTreeSet<u16> = BTreeSet::new();
    if let Some(sw) = neutral.switching.as_deref() {
        candidate_vlans.extend(sw.vlans.keys().copied());
    }
    candidate_vlans.extend(membership.svi_by_vlan.keys().copied());

    let mut out = Vec::new();
    for vid in candidate_vlans {
        if vid == 1
            || membership.active_member_vlans.contains(&vid)
            || membership.vxlan_vlans.contains(&vid)
        {
            continue;
        }
        let on_active_trunk = neutral.interfaces.values().any(|iface| {
            iface.is_enabled()
                && iface
                    .l2
                    .as_deref()
                    .is_some_and(|l2| l2.allowed_vlans.contains(&vid))
        });
        if on_active_trunk {
            continue;
        }

        if let Some(cand) =
            evaluate_orphan_vlan_candidate(node, neutral, vid, &membership, &referenced_ifaces)
        {
            out.push(cand);
        }
    }

    out
}

fn evaluate_orphan_vlan_candidate(
    node: &str,
    neutral: &NeutralConfig,
    vid: u16,
    membership: &VlanMembershipIndex,
    referenced_ifaces: &BTreeSet<&str>,
) -> Option<PruneCandidate> {
    if let Some(svi_name) = membership.svi_by_vlan.get(&vid) {
        let svi = neutral.interfaces.get(svi_name)?;
        if svi.is_enabled()
            || referenced_ifaces.contains(svi_name.as_str())
            || svi_has_control_plane_bindings(neutral, svi_name, svi)
        {
            return None;
        }
        let vlan_exists = neutral
            .switching
            .as_deref()
            .is_some_and(|sw| sw.vlans.contains_key(&vid));
        return Some(PruneCandidate {
            node: node.to_string(),
            category: PruneCategory::OrphanVlans,
            detail: PruneCandidateKind::OrphanVlan {
                vlan_id: vid,
                svi_interface: Some(svi_name.clone()),
            },
            estimated_tcam_lines: if vlan_exists { 2 } else { 1 },
            reason: format!(
                "administratively-down orphan SVI '{svi_name}' / VLAN {vid} with no active member ports or control-plane references"
            ),
        });
    }

    let vlan = neutral
        .switching
        .as_deref()
        .and_then(|sw| sw.vlans.get(&vid))?;
    let on_any_trunk = neutral.interfaces.values().any(|iface| {
        iface
            .l2
            .as_deref()
            .is_some_and(|l2| l2.allowed_vlans.contains(&vid))
    });
    let is_admin_down = vlan.active == Some(false);
    let has_zero_members = !membership.any_member_vlans.contains(&vid) && !on_any_trunk;
    if is_admin_down || has_zero_members {
        return Some(PruneCandidate {
            node: node.to_string(),
            category: PruneCategory::OrphanVlans,
            detail: PruneCandidateKind::OrphanVlan {
                vlan_id: vid,
                svi_interface: None,
            },
            estimated_tcam_lines: 1,
            reason: format!(
                "dormant orphan VLAN {vid} with no active member ports, SVI, or VXLAN binding"
            ),
        });
    }
    None
}

fn svi_has_control_plane_bindings(
    neutral: &NeutralConfig,
    svi_name: &str,
    svi: &hier_config_ir::InterfaceConfig,
) -> bool {
    if let Some(proto) = svi.protocols.as_deref()
        && (!proto.fhrp_groups.is_empty()
            || proto.isis.is_some()
            || proto.eigrp.is_some()
            || proto.ospfv3.is_some()
            || proto.mpls.is_some()
            || proto.bfd.is_some())
    {
        return true;
    }
    if let Some(svc) = svi.services.as_deref()
        && !svc.dhcp_helpers.is_empty()
    {
        return true;
    }
    if neutral
        .routing
        .static_routes
        .iter()
        .any(|r| match &r.next_hop {
            StaticRouteNextHop::Interface { interface }
            | StaticRouteNextHop::InterfaceAndIp { interface, .. } => interface == svi_name,
            _ => false,
        })
    {
        return true;
    }
    if neutral.routing.bgp_processes.iter().any(|bgp| {
        bgp.neighbors
            .values()
            .any(|n| n.update_source.as_deref() == Some(svi_name))
    }) {
        return true;
    }
    false
}

fn parse_svi_vlan_id(ifname: &str) -> Option<u16> {
    let lower = ifname.to_ascii_lowercase();
    let suffix = lower
        .strip_prefix("irb.")
        .or_else(|| lower.strip_prefix("vlan."))
        .or_else(|| lower.strip_prefix("vlanif"))
        .or_else(|| lower.strip_prefix("vlan"))?;
    suffix.parse::<u16>().ok()
}

fn apply_candidates_to_neutral(neutral: &mut NeutralConfig, candidates: &[PruneCandidate]) {
    let mut shadowed_v4: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut shadowed_v6: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for cand in candidates {
        match &cand.detail {
            PruneCandidateKind::UnusedStructure {
                structure_kind,
                name,
            } => {
                let id = StructureId::new(*structure_kind, name.as_str());
                remove_structure_from_neutral(neutral, &id);
            }
            PruneCandidateKind::ShadowedFilterLine {
                filter_name,
                address_family,
                line_index,
                ..
            } => {
                if address_family == "ipv4" {
                    shadowed_v4
                        .entry(filter_name.clone())
                        .or_default()
                        .push(*line_index);
                } else if address_family == "ipv6" {
                    shadowed_v6
                        .entry(filter_name.clone())
                        .or_default()
                        .push(*line_index);
                }
            }
            PruneCandidateKind::OrphanVlan {
                vlan_id,
                svi_interface,
            } => {
                if let Some(sw) = neutral.switching.as_mut() {
                    Arc::make_mut(sw).vlans.remove(vlan_id);
                }
                if let Some(svi) = svi_interface {
                    neutral.interfaces.remove(svi);
                }
            }
        }
    }

    if let Some(sec) = neutral.security.as_mut().map(Arc::make_mut) {
        prune_shadowed_acl_lines(sec, shadowed_v4, shadowed_v6);
    }
}

fn prune_shadowed_acl_lines(
    sec: &mut hier_config_ir::SecurityConfig,
    shadowed_v4: BTreeMap<String, Vec<usize>>,
    shadowed_v6: BTreeMap<String, Vec<usize>>,
) {
    for (acl_name, mut indices) in shadowed_v4 {
        indices.sort_unstable();
        indices.dedup();
        if let Some(arc_acl) = sec.ipv4_acls.get_mut(&acl_name) {
            let acl = Arc::make_mut(arc_acl);
            for idx in indices.into_iter().rev() {
                if idx < acl.lines.len() {
                    acl.lines.remove(idx);
                }
            }
        }
    }
    for (acl_name, mut indices) in shadowed_v6 {
        indices.sort_unstable();
        indices.dedup();
        if let Some(arc_acl) = sec.ipv6_acls.get_mut(&acl_name) {
            let acl = Arc::make_mut(arc_acl);
            for idx in indices.into_iter().rev() {
                if idx < acl.lines.len() {
                    acl.lines.remove(idx);
                }
            }
        }
    }
}

fn remove_structure_from_neutral(neutral: &mut NeutralConfig, id: &StructureId) {
    if let Some(dormant) = neutral.dormant_structures.as_deref_mut() {
        dormant.remove(id);
    }
    match id.kind {
        StructureKind::Ipv4Acl => {
            if let Some(sec) = neutral.security.as_mut().map(Arc::make_mut) {
                sec.ipv4_acls.remove(&id.name);
            }
        }
        StructureKind::Ipv6Acl => {
            if let Some(sec) = neutral.security.as_mut().map(Arc::make_mut) {
                sec.ipv6_acls.remove(&id.name);
            }
        }
        StructureKind::PrefixList => {
            Arc::make_mut(&mut neutral.policy)
                .prefix_lists
                .remove(&id.name);
        }
        StructureKind::RoutePolicy => {
            Arc::make_mut(&mut neutral.policy)
                .route_policies
                .remove(&id.name);
        }
        StructureKind::CommunityList => {
            Arc::make_mut(&mut neutral.policy)
                .community_lists
                .remove(&id.name);
        }
        StructureKind::AsPathAccessList => {
            Arc::make_mut(&mut neutral.policy)
                .as_path_lists
                .remove(&id.name);
        }
        StructureKind::RouteCondition => {
            Arc::make_mut(&mut neutral.policy)
                .route_conditions
                .remove(&id.name);
        }
        StructureKind::NetworkObjectGroup => {
            if let Some(sec) = neutral.security.as_mut().map(Arc::make_mut) {
                sec.network_object_groups.remove(&id.name);
            }
        }
        StructureKind::ServiceObjectGroup => {
            if let Some(sec) = neutral.security.as_mut().map(Arc::make_mut) {
                sec.service_object_groups.remove(&id.name);
                sec.application_groups.remove(&id.name);
            }
        }
        StructureKind::NatPool => {
            if let Some(sec) = neutral.security.as_mut().map(Arc::make_mut) {
                sec.nat_pools.remove(&id.name);
            }
        }
        StructureKind::PbrPolicy => {
            if let Some(overlays) = neutral.overlays.as_deref_mut() {
                overlays.pbr_policies.remove(&id.name);
            }
        }
        StructureKind::LbPool => {
            if let Some(svc) = neutral.services.as_mut() {
                Arc::make_mut(svc).lb_pools.remove(&id.name);
            }
        }
        StructureKind::NacUserRole => {
            if let Some(svc) = neutral.services.as_mut() {
                Arc::make_mut(svc).nac_user_roles.remove(&id.name);
            }
        }
        StructureKind::QosClassMap => {
            if let Some(svc) = neutral.services.as_mut() {
                Arc::make_mut(svc).qos_class_maps.remove(&id.name);
            }
        }
        StructureKind::QosPolicyMap => {
            if let Some(svc) = neutral.services.as_mut() {
                Arc::make_mut(svc).qos_policy_maps.remove(&id.name);
            }
        }
        StructureKind::BfdProfile => {
            neutral.routing_mut().bfd_profiles.remove(&id.name);
        }
        StructureKind::Vrf if id.name != DEFAULT_VRF => {
            neutral.vrfs.remove(&id.name);
        }
        StructureKind::Vrf
        | StructureKind::Vlan
        | StructureKind::Interface
        | StructureKind::SecurityZone
        | StructureKind::FirewallPolicy
        | StructureKind::VirtualServer => {}
    }
}

fn estimate_structure_tcam_lines(neutral: &NeutralConfig, id: &StructureId) -> usize {
    let raw = match id.kind {
        StructureKind::Ipv4Acl => neutral
            .security
            .as_deref()
            .and_then(|s| s.ipv4_acls.get(&id.name))
            .map_or(1, |a| a.lines.len()),
        StructureKind::Ipv6Acl => neutral
            .security
            .as_deref()
            .and_then(|s| s.ipv6_acls.get(&id.name))
            .map_or(1, |a| a.lines.len()),
        StructureKind::PrefixList => neutral
            .policy
            .prefix_lists
            .get(&id.name)
            .map_or(1, |p| p.entries.len()),
        StructureKind::RoutePolicy => neutral
            .policy
            .route_policies
            .get(&id.name)
            .map_or(1, |p| p.statements.len()),
        StructureKind::CommunityList => neutral
            .policy
            .community_lists
            .get(&id.name)
            .map_or(1, |c| c.entries.len()),
        StructureKind::AsPathAccessList => neutral
            .policy
            .as_path_lists
            .get(&id.name)
            .map_or(1, |a| a.entries.len()),
        StructureKind::NetworkObjectGroup => neutral
            .security
            .as_deref()
            .and_then(|s| s.network_object_groups.get(&id.name))
            .map_or(1, |g| {
                g.prefix_count()
                    + g.ipv6_prefixes().len()
                    + g.fqdns().len()
                    + g.nested_groups().len()
            }),
        StructureKind::ServiceObjectGroup => neutral
            .security
            .as_deref()
            .and_then(|s| s.service_object_groups.get(&id.name))
            .map_or(1, |g| g.entries.len()),
        _ => 1,
    };
    raw.max(1)
}

fn extract_reachability_deltas(table: &AnswerTable) -> Vec<ReachabilityDeltaSummary> {
    table
        .rows()
        .iter()
        .map(|row| ReachabilityDeltaSummary {
            start_node: row_str(row, "start_node").unwrap_or_default().to_string(),
            ingress_interface: row_str(row, "ingress_interface")
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
            reference_disposition: row_str(row, "reference_disposition")
                .unwrap_or_default()
                .to_string(),
            candidate_disposition: row_str(row, "candidate_disposition")
                .unwrap_or_default()
                .to_string(),
            sample_flow: row_str(row, "sample_flow")
                .or_else(|| row_str(row, "flow"))
                .unwrap_or_default()
                .to_string(),
        })
        .collect()
}

fn extract_route_deltas(table: &AnswerTable) -> Vec<RouteDeltaSummary> {
    table
        .rows()
        .iter()
        .map(|row| RouteDeltaSummary {
            node: row_str(row, "node").unwrap_or_default().to_string(),
            vrf: row_str(row, "vrf").unwrap_or_default().to_string(),
            network: row_str(row, "network").unwrap_or_default().to_string(),
            entry_presence: row_str(row, "entry_presence")
                .unwrap_or_default()
                .to_string(),
            reference_protocol: row_str(row, "reference_protocol")
                .unwrap_or_default()
                .to_string(),
            candidate_protocol: row_str(row, "snapshot_protocol")
                .unwrap_or_default()
                .to_string(),
        })
        .collect()
}

fn compute_bgp_rib_deltas(base_dp: &Dataplane, cand_dp: &Dataplane) -> Vec<BgpRibDeltaSummary> {
    let base_table = BgpRibQuestion::new().execute(base_dp);
    let cand_table = BgpRibQuestion::new().execute(cand_dp);

    let base_map = index_bgp_rib_rows(&base_table);
    let cand_map = index_bgp_rib_rows(&cand_table);

    let mut deltas = Vec::new();
    for (key, base_sig) in &base_map {
        match cand_map.get(key) {
            None => deltas.push(BgpRibDeltaSummary {
                node: key.0.clone(),
                vrf: key.1.clone(),
                network: key.2.clone(),
                change: "REMOVED".to_string(),
            }),
            Some(cand_sig) if cand_sig != base_sig => deltas.push(BgpRibDeltaSummary {
                node: key.0.clone(),
                vrf: key.1.clone(),
                network: key.2.clone(),
                change: "MODIFIED".to_string(),
            }),
            Some(_) => {}
        }
    }
    for key in cand_map.keys() {
        if !base_map.contains_key(key) {
            deltas.push(BgpRibDeltaSummary {
                node: key.0.clone(),
                vrf: key.1.clone(),
                network: key.2.clone(),
                change: "ADDED".to_string(),
            });
        }
    }
    deltas
}

fn index_bgp_rib_rows(table: &AnswerTable) -> BTreeMap<(String, String, String), BTreeSet<String>> {
    let mut map: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
    for row in table.rows() {
        let node = row_str(row, "node").unwrap_or_default().to_string();
        let vrf = row_str(row, "vrf").unwrap_or_default().to_string();
        let network = row_str(row, "network").unwrap_or_default().to_string();
        let sig = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            row_str(row, "status").unwrap_or_default(),
            row_bool(row, "best_path").unwrap_or(false),
            row_str(row, "protocol").unwrap_or_default(),
            row_str(row, "next_hop_ip").unwrap_or_default(),
            row_int(row, "weight").unwrap_or_default(),
            row_int(row, "local_preference").unwrap_or_default(),
            row_str_list(row, "as_path").join(","),
            row_str(row, "origin_type").unwrap_or_default(),
            row_int(row, "med").unwrap_or_default(),
            row_str_list(row, "communities").join(","),
        );
        map.entry((node, vrf, network)).or_default().insert(sig);
    }
    map
}

fn select_target_nodes(snapshot: &NetworkSnapshot, patterns: &[String]) -> Vec<String> {
    if patterns.is_empty() {
        return snapshot.devices().keys().cloned().collect();
    }
    snapshot
        .devices()
        .keys()
        .filter(|node| patterns.iter().any(|pat| glob_matches(pat, node)))
        .cloned()
        .collect()
}

fn glob_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

const fn structure_kind_slug(kind: StructureKind) -> &'static str {
    match kind {
        StructureKind::Ipv4Acl => "ipv4_acl",
        StructureKind::Ipv6Acl => "ipv6_acl",
        StructureKind::PrefixList => "prefix_list",
        StructureKind::RoutePolicy => "route_policy",
        StructureKind::Vrf => "vrf",
        StructureKind::Vlan => "vlan",
        StructureKind::Interface => "interface",
        StructureKind::NetworkObjectGroup => "network_object_group",
        StructureKind::ServiceObjectGroup => "service_object_group",
        StructureKind::CommunityList => "community_list",
        StructureKind::AsPathAccessList => "as_path_access_list",
        StructureKind::NatPool => "nat_pool",
        StructureKind::PbrPolicy => "pbr_policy",
        StructureKind::LbPool => "lb_pool",
        StructureKind::NacUserRole => "nac_user_role",
        StructureKind::RouteCondition => "route_condition",
        StructureKind::QosClassMap => "qos_class_map",
        StructureKind::QosPolicyMap => "qos_policy_map",
        StructureKind::BfdProfile => "bfd_profile",
        StructureKind::SecurityZone => "security_zone",
        StructureKind::FirewallPolicy => "firewall_policy",
        StructureKind::VirtualServer => "virtual_server",
    }
}

fn row_str<'a>(row: &'a AnswerRow, col: &str) -> Option<&'a str> {
    match row.get(col) {
        Some(AnswerValue::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn row_int(row: &AnswerRow, col: &str) -> Option<i64> {
    match row.get(col) {
        Some(AnswerValue::Int(i)) => Some(*i),
        Some(AnswerValue::UInt(u)) => i64::try_from(*u).ok(),
        _ => None,
    }
}

fn row_bool(row: &AnswerRow, col: &str) -> Option<bool> {
    match row.get(col) {
        Some(AnswerValue::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn row_str_list(row: &AnswerRow, col: &str) -> Vec<String> {
    match row.get(col) {
        Some(AnswerValue::List(items)) => items
            .iter()
            .filter_map(|v| match v {
                AnswerValue::String(s) => Some(s.clone()),
                AnswerValue::Int(i) => Some(i.to_string()),
                AnswerValue::UInt(u) => Some(u.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_category_parse_loose_handles_variants() {
        assert_eq!(
            PruneCategory::parse_loose("unused_structures"),
            Some(PruneCategory::UnusedStructures)
        );
        assert_eq!(
            PruneCategory::parse_loose("shadowed-rules"),
            Some(PruneCategory::ShadowedRules)
        );
        assert_eq!(
            PruneCategory::parse_loose("ORPHAN_VLANS"),
            Some(PruneCategory::OrphanVlans)
        );
        assert_eq!(PruneCategory::parse_loose("unknown"), None);
    }

    #[test]
    fn glob_matches_supports_star_and_question() {
        assert!(glob_matches("leaf-*", "leaf-01"));
        assert!(glob_matches("r?", "r1"));
        assert!(!glob_matches("r?", "r10"));
        assert!(glob_matches("*", "anything"));
    }

    #[test]
    fn parse_svi_vlan_id_handles_common_vendors() {
        assert_eq!(parse_svi_vlan_id("Vlan100"), Some(100));
        assert_eq!(parse_svi_vlan_id("irb.200"), Some(200));
        assert_eq!(parse_svi_vlan_id("Vlanif300"), Some(300));
        assert_eq!(parse_svi_vlan_id("GigabitEthernet0/0"), None);
    }
}
