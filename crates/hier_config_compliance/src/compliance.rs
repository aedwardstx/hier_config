//! Semantic Compliance Workflows over `hier_config_core` and `NeutralDeviceConfig`.
//!
//! Composes `hier_config_core` (`Tree`, `WorkflowRemediation`, `remediation()`, `future()`,
//! rollback, and tag filtering) with `hier_config_codecs` + `hier_config_ir`
//! (`NeutralDeviceConfig`, `SemanticDiff`, `StructureGraph`, `ResidualConfig`) without
//! modifying `hier_config_core`.
//!
//! Provides:
//! - **Phase 1 — Compliance Diamond** ([`SemanticCompliancePlan::analyze`]):
//!   computes `change_delta` (`running -> future`), `convergence_gap` (`future -> intended`),
//!   `rollback_drift` (`running -> post_rollback`), `residual_delta`, [`EpistemicVerdict`],
//!   and [`ComplianceRiskTier`].
//! - **Phase 2 — Tag Confinement & Multi-Vendor Reporter**:
//!   [`TagConfinementContract`] + [`SemanticCompliancePlan::verify_tag_confinement`] and
//!   [`SemanticRemediationReporter::aggregate`] for vendor-agnostic fleet rollups.
//! - **Phase 3 — Stepwise Intermediate Trajectory (`S_0..S_k`)**:
//!   partitions remediation into ordered top-level stanzas `r_1..r_k`, folds
//!   `S_i = S_{i-1}.future(r_i)`, and evaluates [`StructureGraph`] undefined references
//!   plus transient ACL/VTY/BGP deletion windows on every intermediate state.
//! - **Phase 5 — Automated Safe Reordering** ([`SemanticCompliancePlan::suggest_safe_reordering`]):
//!   topologically reorders object-creation stanzas ahead of attachments and object-deletion
//!   stanzas after detachments, re-verifying the reordered trajectory `S'_0..S'_k`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hier_config_codecs::lower_tree;
use hier_config_core::remediation::{config_to_get_to, future_with_report};
use hier_config_core::{
    NodeId, Platform, TagRule, Tree, TreeError, WorkflowError, WorkflowRemediation,
};
use hier_config_ir::{
    ChangeKind, NeutralDeviceConfig, ResidualConfig, SemanticDiff, StructureGraph, StructureId,
    StructureKind, redact_lineage,
};
use serde::{Deserialize, Serialize};

use hier_config_questions_core::answer::{
    AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue,
};
use hier_config_questions_core::unknowns::{
    EpistemicVerdict, ResidualImpact, classify_residual_lineage,
};

/// Errors returned by semantic compliance analysis.
#[derive(Debug)]
pub enum ComplianceError {
    /// Underlying `hier_config_core::Tree` parse/remediation/future error.
    Tree(TreeError),
    /// Underlying `hier_config_core::WorkflowRemediation` error.
    Workflow(WorkflowError),
    /// Codec lowering error when converting a `Tree` into `NeutralDeviceConfig`.
    Lower(hier_config_ir::LowerError),
    /// Unrecognized platform identifier string.
    InvalidPlatform(String),
}

impl fmt::Display for ComplianceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tree(err) => write!(f, "tree error: {err}"),
            Self::Workflow(err) => write!(f, "workflow error: {err}"),
            Self::Lower(err) => write!(f, "codec lowering error: {err}"),
            Self::InvalidPlatform(raw) => write!(f, "unknown platform '{raw}'"),
        }
    }
}

impl std::error::Error for ComplianceError {}

impl From<TreeError> for ComplianceError {
    fn from(err: TreeError) -> Self {
        Self::Tree(err)
    }
}

impl From<WorkflowError> for ComplianceError {
    fn from(err: WorkflowError) -> Self {
        Self::Workflow(err)
    }
}

impl From<hier_config_ir::LowerError> for ComplianceError {
    fn from(err: hier_config_ir::LowerError) -> Self {
        Self::Lower(err)
    }
}

/// Parses a vendor platform identifier (canonical name, `snake_case`, kebab-case, or alias).
///
/// # Errors
/// Returns [`ComplianceError::InvalidPlatform`] when `raw` does not match a supported [`Platform`].
pub fn parse_compliance_platform(raw: &str) -> Result<Platform, ComplianceError> {
    let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
    match normalized.as_str() {
        "arista_eos" | "eos" | "arista" => Ok(Platform::AristaEos),
        "aruba_aoscx" | "aoscx" | "aruba" => Ok(Platform::ArubaAoscx),
        "cisco_ios" | "ios" | "iosxe" | "cisco_iosxe" => Ok(Platform::CiscoIos),
        "cisco_nxos" | "nxos" => Ok(Platform::CiscoNxos),
        "cisco_xr" | "iosxr" | "xr" | "cisco_iosxr" => Ok(Platform::CiscoXr),
        "fortinet_fortios" | "fortios" | "fortigate" => Ok(Platform::FortinetFortios),
        "generic" => Ok(Platform::Generic),
        "hp_comware5" | "comware5" | "comware" => Ok(Platform::HpComware5),
        "hp_procurve" | "procurve" => Ok(Platform::HpProcurve),
        "huawei_vrp" | "vrp" | "huawei" => Ok(Platform::HuaweiVrp),
        "juniper_junos" | "junos" | "juniper" => Ok(Platform::JuniperJunos),
        "nokia_srl" | "srl" | "srlinux" => Ok(Platform::NokiaSrl),
        "ruckus_fastiron" | "fastiron" | "ruckus" => Ok(Platform::RuckusFastiron),
        "vyos" => Ok(Platform::Vyos),
        _ => Err(ComplianceError::InvalidPlatform(raw.to_string())),
    }
}

/// Returns the canonical `snake_case` platform slug.
#[must_use]
pub const fn compliance_platform_slug(platform: Platform) -> &'static str {
    match platform {
        Platform::AristaEos => "arista_eos",
        Platform::ArubaAoscx => "aruba_aoscx",
        Platform::CiscoIos => "cisco_ios",
        Platform::CiscoNxos => "cisco_nxos",
        Platform::CiscoXr => "cisco_xr",
        Platform::FortinetFortios => "fortinet_fortios",
        Platform::Generic => "generic",
        Platform::HpComware5 => "hp_comware5",
        Platform::HpProcurve => "hp_procurve",
        Platform::HuaweiVrp => "huawei_vrp",
        Platform::JuniperJunos => "juniper_junos",
        Platform::NokiaSrl => "nokia_srl",
        Platform::RuckusFastiron => "ruckus_fastiron",
        Platform::Vyos => "vyos",
    }
}

/// Structured change risk tier derived from `change_delta` and `residual_delta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceRiskTier {
    /// Zero modeled semantic diff and zero non-cosmetic residual diff.
    Tier0SyntacticNoOp,
    /// Diff confined to `system` (identity/descriptions) and `management` (NTP/syslog/SNMP/etc.).
    Tier1ManagementCosmetic,
    /// Diff touches `policy`, `security`, or `services` (ACLs, route-maps, NAT, zone policies).
    Tier2PolicySecurity,
    /// Diff touches `interfaces`, `vrfs`, `routing`, `switching`, or `overlays`.
    Tier3ControlPlaneForwarding,
    /// Non-cosmetic unmodeled residual lines were added or removed by the remediation.
    Tier4UnmodeledResidual,
}

impl ComplianceRiskTier {
    /// Returns the canonical snake-case tier label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tier0SyntacticNoOp => "tier0_syntactic_no_op",
            Self::Tier1ManagementCosmetic => "tier1_management_cosmetic",
            Self::Tier2PolicySecurity => "tier2_policy_security",
            Self::Tier3ControlPlaneForwarding => "tier3_control_plane_forwarding",
            Self::Tier4UnmodeledResidual => "tier4_unmodeled_residual",
        }
    }
}

/// Symmetric diff between `running.residual` and `future.residual` leaf lineages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualDiff {
    /// Secret-redacted residual lineages present in `future` but absent in `running`.
    #[serde(default)]
    pub added_lineages: Vec<Vec<String>>,
    /// Secret-redacted residual lineages present in `running` but absent in `future`.
    #[serde(default)]
    pub removed_lineages: Vec<Vec<String>>,
    /// Touched lineages classified as [`ResidualImpact::Affecting`].
    #[serde(default)]
    pub affecting_lineages: Vec<Vec<String>>,
    /// Touched lineages classified as [`ResidualImpact::Critical`].
    #[serde(default)]
    pub critical_lineages: Vec<Vec<String>>,
}

impl ResidualDiff {
    /// Computes the residual delta between `before` and `after`.
    #[must_use]
    pub fn compute(before: &ResidualConfig, after: &ResidualConfig) -> Self {
        let before_set = collect_redacted_leaf_lineages(before);
        let after_set = collect_redacted_leaf_lineages(after);

        let added_lineages: Vec<Vec<String>> = after_set.difference(&before_set).cloned().collect();
        let removed_lineages: Vec<Vec<String>> =
            before_set.difference(&after_set).cloned().collect();

        let mut affecting_lineages = Vec::new();
        let mut critical_lineages = Vec::new();

        for lineage in added_lineages.iter().chain(removed_lineages.iter()) {
            let (_, impact, _) = classify_residual_lineage(lineage);
            match impact {
                ResidualImpact::Benign => {}
                ResidualImpact::Affecting => affecting_lineages.push(lineage.clone()),
                ResidualImpact::Critical => critical_lineages.push(lineage.clone()),
            }
        }

        Self {
            added_lineages,
            removed_lineages,
            affecting_lineages,
            critical_lineages,
        }
    }

    /// Returns `true` when zero residual lineages were added or removed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.added_lineages.is_empty() && self.removed_lineages.is_empty()
    }

    /// Returns `true` when any affecting or critical unmodeled residual line changed.
    #[must_use]
    pub const fn has_non_cosmetic_changes(&self) -> bool {
        !self.affecting_lineages.is_empty() || !self.critical_lineages.is_empty()
    }

    /// Derives the [`EpistemicVerdict`] for the remediation based on touched residuals.
    #[must_use]
    pub const fn epistemic_verdict(&self) -> EpistemicVerdict {
        if !self.critical_lineages.is_empty() {
            EpistemicVerdict::Unverifiable
        } else if !self.affecting_lineages.is_empty() {
            EpistemicVerdict::Conditional
        } else {
            EpistemicVerdict::Proven
        }
    }
}

/// Classifies the [`ComplianceRiskTier`] from `change_delta` and `residual_delta`.
#[must_use]
pub fn classify_risk_tier(
    change_delta: &SemanticDiff,
    residual_delta: &ResidualDiff,
) -> ComplianceRiskTier {
    if residual_delta.has_non_cosmetic_changes() {
        return ComplianceRiskTier::Tier4UnmodeledResidual;
    }
    if change_delta.is_empty() {
        return ComplianceRiskTier::Tier0SyntacticNoOp;
    }

    let mut highest = ComplianceRiskTier::Tier1ManagementCosmetic;
    for entry in &change_delta.entries {
        let tier = match entry.domain.as_str() {
            "interfaces" | "vrfs" | "routing" | "switching" | "overlays" => {
                ComplianceRiskTier::Tier3ControlPlaneForwarding
            }
            "policy" | "security" | "services" => ComplianceRiskTier::Tier2PolicySecurity,
            _ => ComplianceRiskTier::Tier1ManagementCosmetic,
        };
        if tier > highest {
            highest = tier;
        }
    }
    highest
}

/// Serializable undefined-reference finding observed at an intermediate state `S_i`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TransientUndefinedRef {
    /// Structure category (`ipv4_acl`, `route_policy`, `prefix_list`, `vrf`, etc.).
    pub kind: StructureKind,
    /// Name of the undefined structure.
    pub name: String,
    /// Context where the reference occurs (e.g. `interface GigabitEthernet0/1 ingress_ipv4_acl`).
    pub context: String,
    /// Optional CLI line text referencing the structure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_text: Option<String>,
}

/// Report for a single intermediate state `S_i = S_{i-1}.future(r_i)` along the trajectory.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntermediateStepReport {
    /// 1-based step index (`1..=k`).
    pub step_index: usize,
    /// Ordered CLI lines belonging to remediation stanza `r_i`.
    pub cli_stanza: Vec<String>,
    /// Sorted list of `NeutralConfig` domains mutated by `r_i`.
    pub mutated_domains: Vec<String>,
    /// Undefined structure references present in `S_i`.
    pub undefined_references: Vec<TransientUndefinedRef>,
    /// Transient invariant violations (undefined refs, ACL/VTY/BGP deletion windows).
    pub violated_invariants: Vec<String>,
}

impl IntermediateStepReport {
    /// Returns `true` when this step exhibits any transient hazard.
    #[must_use]
    pub const fn has_hazards(&self) -> bool {
        !self.undefined_references.is_empty() || !self.violated_invariants.is_empty()
    }
}

/// Result of Phase 5 topological stanza reordering and trajectory re-verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeReorderingPlan {
    /// Total transient hazards observed in the original trajectory `S_0..S_k`.
    pub original_hazard_count: usize,
    /// Total transient hazards remaining in the reordered trajectory `S'_0..S'_k`.
    pub reordered_hazard_count: usize,
    /// Reordered execution stanzas `r'_1..r'_k`.
    pub reordered_stanzas: Vec<Vec<String>>,
    /// Flattened CLI lines of the reordered remediation.
    pub reordered_lines: Vec<String>,
    /// Re-verified intermediate step reports for `S'_0..S'_k`.
    pub reordered_steps: Vec<IntermediateStepReport>,
    /// `true` when the reordered trajectory eliminates all transient hazards.
    pub hazards_eliminated: bool,
}

/// Domain confinement contract for a tag-filtered remediation sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagConfinementContract {
    /// Logical tag name being verified (e.g. `"ntp"`, `"snmp"`, `"acl"`).
    pub tag: String,
    /// If non-empty, every mutated `NeutralConfig` domain must belong to this set.
    #[serde(default)]
    pub allowed_domains: BTreeSet<String>,
    /// Any mutated `NeutralConfig` domain in this set triggers a violation.
    #[serde(default)]
    pub forbidden_domains: BTreeSet<String>,
}

/// Single violation reported by [`SemanticCompliancePlan::verify_tag_confinement`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagConfinementViolation {
    /// Tag name from the contract.
    pub tag: String,
    /// Mutated `NeutralConfig` domain that violated confinement.
    pub domain: String,
    /// Canonical dotted path within `NeutralConfig`.
    pub path: String,
    /// Kind of semantic mutation (`added`, `removed`, `modified`).
    pub change_kind: ChangeKind,
    /// Human-readable violation explanation.
    pub reason: String,
}

/// Result of verifying a [`TagConfinementContract`] against a [`SemanticCompliancePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagConfinementReport {
    /// Tag name from the contract.
    pub tag: String,
    /// `true` when zero confinement violations occurred.
    pub passed: bool,
    /// Distinct `NeutralConfig` domains mutated by the remediation.
    pub mutated_domains: BTreeSet<String>,
    /// Structured list of confinement violations (empty when `passed == true`).
    pub violations: Vec<TagConfinementViolation>,
}

/// Optional configuration for [`SemanticCompliancePlan::analyze_with_options`].
#[derive(Debug, Clone)]
pub struct ComplianceAnalyzeOptions {
    /// Optional `hier_config_core` tag rules applied to remediation before tag filtering.
    pub tag_rules: Vec<TagRule>,
    /// Optional list of tags to include when filtering remediation.
    pub include_tags: Vec<String>,
    /// Optional list of tags to exclude when filtering remediation.
    pub exclude_tags: Vec<String>,
    /// Compute the stepwise intermediate trajectory `S_0..S_k`.
    pub stepwise: bool,
    /// Attempt topological safe reordering when `S_0..S_k` exhibits hazards.
    pub reorder: bool,
    /// Prune empty parent branches when projecting `future()` states (default `true`).
    pub prune_empty_branches: bool,
}

impl Default for ComplianceAnalyzeOptions {
    fn default() -> Self {
        Self {
            tag_rules: Vec::new(),
            include_tags: Vec::new(),
            exclude_tags: Vec::new(),
            stepwise: false,
            reorder: false,
            prune_empty_branches: true,
        }
    }
}

/// Complete Semantic Compliance Plan spanning the Compliance Diamond (`running`,
/// `future`, `intended`, `post_rollback`), epistemic residual audit, risk classification,
/// and optional stepwise trajectory / safe reordering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticCompliancePlan {
    /// Vendor platform used for parsing, remediation, and codec lowering.
    pub platform: Platform,
    /// Minimal CLI remediation lines from `hier_config_core`.
    pub remediation_lines: Vec<String>,
    /// Minimal CLI rollback lines (`future.remediation(running)`).
    pub rollback_lines: Vec<String>,

    /// Modeled `running` configuration (`S_0`).
    pub running: NeutralDeviceConfig,
    /// Modeled `future` configuration (`S_k = running.future(remediation)`).
    pub future: NeutralDeviceConfig,
    /// Modeled `intended` target configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intended: Option<NeutralDeviceConfig>,
    /// Modeled `post_rollback` configuration (`future.future(rollback)`).
    pub post_rollback: NeutralDeviceConfig,

    /// Actual remediation impact: `semantic_diff(running, future)`.
    pub change_delta: SemanticDiff,
    /// Remaining drift after remediation: `semantic_diff(future, intended)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub convergence_gap: Option<SemanticDiff>,
    /// Rollback fidelity proof: `semantic_diff(running, post_rollback)`.
    pub rollback_drift: SemanticDiff,

    /// Unmodeled residual lines touched by the remediation (`running.residual` vs `future.residual`).
    pub residual_delta: ResidualDiff,
    /// Epistemic confidence verdict (`proven`, `conditional`, `unverifiable`).
    pub epistemic_verdict: EpistemicVerdict,
    /// Structured change risk tier (`tier0..tier4`).
    pub risk_tier: ComplianceRiskTier,

    /// Optional stepwise intermediate trajectory `S_0 -> S_1 -> ... -> S_k`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intermediate_steps: Vec<IntermediateStepReport>,
    /// Optional safe reordering result when requested or invoked via [`Self::suggest_safe_reordering`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_reordering: Option<SafeReorderingPlan>,

    /// Retained running config text for on-demand stepwise trajectory & safe reordering.
    #[serde(skip)]
    running_text: String,
    /// Retained remediation stanzas for on-demand stepwise trajectory & safe reordering.
    #[serde(skip)]
    remediation_stanzas: Vec<Vec<String>>,
    /// Retained `prune_empty_branches` setting.
    #[serde(skip)]
    prune_empty_branches: bool,
}

impl SemanticCompliancePlan {
    /// Computes the Compliance Diamond for `(running_text, intended_text, platform)`
    /// with optional `include_tags` and `exclude_tags` filters.
    ///
    /// # Errors
    /// Returns [`ComplianceError`] if parsing, remediation, `future()`, or codec lowering fails.
    pub fn analyze(
        running_text: &str,
        intended_text: &str,
        platform: Platform,
        include_tags: Option<&[&str]>,
        exclude_tags: Option<&[&str]>,
    ) -> Result<Self, ComplianceError> {
        let opts = ComplianceAnalyzeOptions {
            include_tags: include_tags
                .map_or_default(|tags| tags.iter().map(|t| (*t).to_string()).collect()),
            exclude_tags: exclude_tags
                .map_or_default(|tags| tags.iter().map(|t| (*t).to_string()).collect()),
            ..ComplianceAnalyzeOptions::default()
        };
        Self::analyze_with_options(running_text, intended_text, platform, &opts)
    }

    /// Computes the Compliance Diamond with full [`ComplianceAnalyzeOptions`]
    /// (tag rules, tag filters, stepwise trajectory, and safe reordering).
    ///
    /// # Errors
    /// Returns [`ComplianceError`] if parsing, remediation, `future()`, or codec lowering fails.
    pub fn analyze_with_options(
        running_text: &str,
        intended_text: &str,
        platform: Platform,
        opts: &ComplianceAnalyzeOptions,
    ) -> Result<Self, ComplianceError> {
        let running_tree = Tree::from_str(platform, running_text)?;
        let intended_tree = Tree::from_str(platform, intended_text)?;

        let mut workflow = WorkflowRemediation::new(running_tree.clone(), intended_tree.clone())?;
        if !opts.tag_rules.is_empty() {
            workflow.apply_remediation_tag_rules(&opts.tag_rules)?;
        }

        let rem_tree = if opts.include_tags.is_empty() && opts.exclude_tags.is_empty() {
            workflow.remediation_config()?.clone()
        } else {
            let inc_refs: Vec<&str> = opts.include_tags.iter().map(String::as_str).collect();
            let exc_refs: Vec<&str> = opts.exclude_tags.iter().map(String::as_str).collect();
            let filtered_text = workflow.remediation_text(&inc_refs, &exc_refs)?;
            let mut filtered_tree = Tree::from_str(platform, &filtered_text)?;
            filtered_tree.set_order_weight();
            filtered_tree
        };

        let remediation_lines = rem_tree.lines(rem_tree.root, false);
        let remediation_stanzas = partition_tree_stanzas(&rem_tree);

        let future_tree = apply_future(&running_tree, &rem_tree, opts.prune_empty_branches)?;
        let mut rollback_tree = config_to_get_to(&future_tree, &running_tree)?;
        rollback_tree.set_order_weight();
        let rollback_lines = rollback_tree.lines(rollback_tree.root, false);
        let post_rollback_tree =
            apply_future(&future_tree, &rollback_tree, opts.prune_empty_branches)?;

        let running = lower_canonicalized(&running_tree)?;
        let future = lower_canonicalized(&future_tree)?;
        let intended = lower_canonicalized(&intended_tree)?;
        let post_rollback = lower_canonicalized(&post_rollback_tree)?;

        let change_delta = running.neutral.semantic_diff(&future.neutral);
        let convergence_gap = Some(future.neutral.semantic_diff(&intended.neutral));
        let rollback_drift = running.neutral.semantic_diff(&post_rollback.neutral);
        let residual_delta = ResidualDiff::compute(&running.residual, &future.residual);
        let epistemic_verdict = residual_delta.epistemic_verdict();
        let risk_tier = classify_risk_tier(&change_delta, &residual_delta);

        let mut plan = Self {
            platform,
            remediation_lines,
            rollback_lines,
            running,
            future,
            intended: Some(intended),
            post_rollback,
            change_delta,
            convergence_gap,
            rollback_drift,
            residual_delta,
            epistemic_verdict,
            risk_tier,
            intermediate_steps: Vec::new(),
            safe_reordering: None,
            running_text: running_text.to_string(),
            remediation_stanzas,
            prune_empty_branches: opts.prune_empty_branches,
        };

        if opts.stepwise || opts.reorder {
            plan.intermediate_steps = evaluate_stanza_trajectory(
                &running_tree,
                &plan.running,
                &plan.future,
                &plan.remediation_stanzas,
                opts.prune_empty_branches,
            )?;
        }

        if opts.reorder {
            let reordering = plan.suggest_safe_reordering()?;
            plan.safe_reordering = Some(reordering);
        }

        Ok(plan)
    }

    /// Evaluates the stepwise intermediate trajectory `S_0 -> S_1 -> ... -> S_k`
    /// over the plan's ordered remediation stanzas.
    ///
    /// # Errors
    /// Returns [`ComplianceError`] if re-parsing or folding any intermediate state fails.
    pub fn analyze_stepwise_trajectory(
        &self,
    ) -> Result<Vec<IntermediateStepReport>, ComplianceError> {
        let running_tree = Tree::from_str(self.platform, &self.running_text)?;
        evaluate_stanza_trajectory(
            &running_tree,
            &self.running,
            &self.future,
            &self.remediation_stanzas,
            self.prune_empty_branches,
        )
    }

    /// Evaluates a custom ordered sequence of remediation stanzas against `S_0` (`running`).
    ///
    /// # Errors
    /// Returns [`ComplianceError`] if parsing, `future()`, or lowering fails for any stanza.
    pub fn evaluate_custom_stanzas(
        &self,
        stanzas: &[Vec<String>],
    ) -> Result<Vec<IntermediateStepReport>, ComplianceError> {
        let running_tree = Tree::from_str(self.platform, &self.running_text)?;
        evaluate_stanza_trajectory(
            &running_tree,
            &self.running,
            &self.future,
            stanzas,
            self.prune_empty_branches,
        )
    }

    /// Phase 2: Verifies that `self.change_delta` obeys a [`TagConfinementContract`].
    #[must_use]
    pub fn verify_tag_confinement(
        &self,
        contract: &TagConfinementContract,
    ) -> TagConfinementReport {
        let mut mutated_domains = BTreeSet::new();
        let mut violations = Vec::new();

        for entry in &self.change_delta.entries {
            mutated_domains.insert(entry.domain.clone());
            if contract.forbidden_domains.contains(&entry.domain) {
                violations.push(TagConfinementViolation {
                    tag: contract.tag.clone(),
                    domain: entry.domain.clone(),
                    path: entry.path.clone(),
                    change_kind: entry.change_kind,
                    reason: format!(
                        "domain '{}' is explicitly forbidden for tag '{}'",
                        entry.domain, contract.tag
                    ),
                });
            } else if !contract.allowed_domains.is_empty()
                && !contract.allowed_domains.contains(&entry.domain)
            {
                violations.push(TagConfinementViolation {
                    tag: contract.tag.clone(),
                    domain: entry.domain.clone(),
                    path: entry.path.clone(),
                    change_kind: entry.change_kind,
                    reason: format!(
                        "domain '{}' is outside allowed domains for tag '{}'",
                        entry.domain, contract.tag
                    ),
                });
            }
        }

        TagConfinementReport {
            tag: contract.tag.clone(),
            passed: violations.is_empty(),
            mutated_domains,
            violations,
        }
    }

    /// Phase 5: Topologically reorders remediation stanzas so named-object creation precedes
    /// attachment and obsolete-object deletion follows detachment, then re-verifies the
    /// reordered trajectory `S'_0..S'_k`.
    ///
    /// # Errors
    /// Returns [`ComplianceError`] if re-verifying the original or reordered trajectory fails.
    pub fn suggest_safe_reordering(&self) -> Result<SafeReorderingPlan, ComplianceError> {
        let running_tree = Tree::from_str(self.platform, &self.running_text)?;
        let original_steps = if self.intermediate_steps.is_empty() {
            evaluate_stanza_trajectory(
                &running_tree,
                &self.running,
                &self.future,
                &self.remediation_stanzas,
                self.prune_empty_branches,
            )?
        } else {
            self.intermediate_steps.clone()
        };

        let original_hazard_count = count_trajectory_hazards(&original_steps);
        let reordered_stanzas = reorder_stanzas_safely(&self.remediation_stanzas);
        let reordered_lines: Vec<String> = reordered_stanzas
            .iter()
            .flat_map(|s| s.iter().cloned())
            .collect();

        let reordered_steps = evaluate_stanza_trajectory(
            &running_tree,
            &self.running,
            &self.future,
            &reordered_stanzas,
            self.prune_empty_branches,
        )?;
        let reordered_hazard_count = count_trajectory_hazards(&reordered_steps);

        Ok(SafeReorderingPlan {
            original_hazard_count,
            reordered_hazard_count,
            reordered_stanzas,
            reordered_lines,
            reordered_steps,
            hazards_eliminated: reordered_hazard_count == 0,
        })
    }

    /// Returns the sorted set of distinct `NeutralConfig` domains mutated by `change_delta`.
    #[must_use]
    pub fn mutated_domains(&self) -> BTreeSet<String> {
        self.change_delta
            .entries
            .iter()
            .map(|e| e.domain.clone())
            .collect()
    }

    /// Formats a concise tabular summary of this compliance plan as an [`AnswerTable`].
    #[must_use]
    pub fn to_answer_table(&self, device: &str) -> AnswerTable {
        let mut table = AnswerTable::new(
            "semantic_compliance",
            vec![
                AnswerColumn::new("Device", AnswerColumnType::String),
                AnswerColumn::new("Platform", AnswerColumnType::String),
                AnswerColumn::new("Risk_Tier", AnswerColumnType::String),
                AnswerColumn::new("Epistemic_Verdict", AnswerColumnType::String),
                AnswerColumn::new("Change_Entries", AnswerColumnType::Integer),
                AnswerColumn::new("Mutated_Domains", AnswerColumnType::String),
                AnswerColumn::new("Convergence_Gap", AnswerColumnType::Integer),
                AnswerColumn::new("Rollback_Drift", AnswerColumnType::Integer),
                AnswerColumn::new("Residual_Changes", AnswerColumnType::Integer),
                AnswerColumn::new("Stepwise_Hazards", AnswerColumnType::Integer),
            ],
        );

        let domains: Vec<String> = self.mutated_domains().into_iter().collect();
        let conv_gap = self.convergence_gap.as_ref().map_or(0, SemanticDiff::len);
        let residual_changes =
            self.residual_delta.added_lineages.len() + self.residual_delta.removed_lineages.len();
        let hazards = count_trajectory_hazards(&self.intermediate_steps);

        let mut row = AnswerRow::new();
        row.insert("Device", AnswerValue::String(device.to_string()));
        row.insert(
            "Platform",
            AnswerValue::String(compliance_platform_slug(self.platform).to_string()),
        );
        row.insert(
            "Risk_Tier",
            AnswerValue::String(self.risk_tier.as_str().to_string()),
        );
        row.insert(
            "Epistemic_Verdict",
            AnswerValue::String(self.epistemic_verdict.as_str().to_string()),
        );
        row.insert(
            "Change_Entries",
            AnswerValue::UInt(u64::try_from(self.change_delta.len()).unwrap_or(u64::MAX)),
        );
        row.insert("Mutated_Domains", AnswerValue::String(domains.join(", ")));
        row.insert(
            "Convergence_Gap",
            AnswerValue::UInt(u64::try_from(conv_gap).unwrap_or(u64::MAX)),
        );
        row.insert(
            "Rollback_Drift",
            AnswerValue::UInt(u64::try_from(self.rollback_drift.len()).unwrap_or(u64::MAX)),
        );
        row.insert(
            "Residual_Changes",
            AnswerValue::UInt(u64::try_from(residual_changes).unwrap_or(u64::MAX)),
        );
        row.insert(
            "Stepwise_Hazards",
            AnswerValue::UInt(u64::try_from(hazards).unwrap_or(u64::MAX)),
        );
        table.push_row(row);
        table
    }
}

/// Per-domain vendor-agnostic drift summary produced by [`SemanticRemediationReporter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainDriftSummary {
    /// `NeutralConfig` domain name (e.g. `"management"`, `"routing"`, `"security"`).
    pub domain: String,
    /// Number of distinct devices with drift in this domain.
    pub device_count: usize,
    /// Total semantic diff entries across all devices in this domain.
    pub entry_count: usize,
    /// Sorted set of vendor platforms exhibiting drift in this domain.
    pub platforms: BTreeSet<String>,
    /// Sorted set of device names exhibiting drift in this domain.
    pub devices: BTreeSet<String>,
    /// Deterministic sample of mutated neutral paths (up to 10).
    pub sample_paths: Vec<String>,
}

/// Multi-vendor fleet compliance rollup produced by [`SemanticRemediationReporter::aggregate`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetComplianceReport {
    /// Total number of evaluated devices.
    pub total_devices: usize,
    /// Number of devices with zero semantic diff and zero non-cosmetic residual diff.
    pub compliant_devices: usize,
    /// Number of devices with non-empty semantic or non-cosmetic residual drift.
    pub drifted_devices: usize,
    /// Vendor-agnostic drift rollups grouped by `NeutralConfig` domain.
    pub domain_rollups: Vec<DomainDriftSummary>,
    /// Device counts per [`ComplianceRiskTier`] snake-case key.
    pub risk_tier_counts: BTreeMap<String, usize>,
    /// Device counts per [`EpistemicVerdict`] snake-case key.
    pub epistemic_verdict_counts: BTreeMap<String, usize>,
    /// Devices where `rollback_drift` is non-empty (rollback fidelity failure).
    pub rollback_fidelity_failures: Vec<String>,
    /// Devices where `convergence_gap` is non-empty.
    pub convergence_gap_devices: Vec<String>,
}

impl FleetComplianceReport {
    /// Renders the domain rollups as a deterministic [`AnswerTable`].
    #[must_use]
    pub fn to_answer_table(&self) -> AnswerTable {
        let mut table = AnswerTable::new(
            "fleet_semantic_compliance",
            vec![
                AnswerColumn::new("Domain", AnswerColumnType::String),
                AnswerColumn::new("Device_Count", AnswerColumnType::Integer),
                AnswerColumn::new("Entry_Count", AnswerColumnType::Integer),
                AnswerColumn::new("Platforms", AnswerColumnType::String),
                AnswerColumn::new("Devices", AnswerColumnType::String),
                AnswerColumn::new("Sample_Paths", AnswerColumnType::String),
            ],
        );

        for rollup in &self.domain_rollups {
            let platforms: Vec<&str> = rollup.platforms.iter().map(String::as_str).collect();
            let devices: Vec<&str> = rollup.devices.iter().map(String::as_str).collect();
            let mut row = AnswerRow::new();
            row.insert("Domain", AnswerValue::String(rollup.domain.clone()));
            row.insert(
                "Device_Count",
                AnswerValue::UInt(u64::try_from(rollup.device_count).unwrap_or(u64::MAX)),
            );
            row.insert(
                "Entry_Count",
                AnswerValue::UInt(u64::try_from(rollup.entry_count).unwrap_or(u64::MAX)),
            );
            row.insert("Platforms", AnswerValue::String(platforms.join(", ")));
            row.insert("Devices", AnswerValue::String(devices.join(", ")));
            row.insert(
                "Sample_Paths",
                AnswerValue::String(rollup.sample_paths.join(", ")),
            );
            table.push_row(row);
        }
        table
    }
}

/// Phase 2: Vendor-agnostic multi-device semantic remediation aggregator.
#[derive(Debug, Default, Clone, Copy)]
pub struct SemanticRemediationReporter;

impl SemanticRemediationReporter {
    /// Aggregates `(device, platform, plan)` tuples into a vendor-agnostic [`FleetComplianceReport`].
    #[must_use]
    pub fn aggregate(
        entries: &[(String, Platform, SemanticCompliancePlan)],
    ) -> FleetComplianceReport {
        #[derive(Default)]
        struct DomainAcc {
            entry_count: usize,
            platforms: BTreeSet<String>,
            devices: BTreeSet<String>,
            paths: BTreeSet<String>,
        }

        let mut domain_map: BTreeMap<String, DomainAcc> = BTreeMap::new();
        let mut risk_tier_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut epistemic_verdict_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut rollback_fidelity_failures = Vec::new();
        let mut convergence_gap_devices = Vec::new();
        let mut compliant_devices = 0usize;
        let mut drifted_devices = 0usize;

        for (device, platform, plan) in entries {
            let platform_name = compliance_platform_slug(*platform).to_string();
            *risk_tier_counts
                .entry(plan.risk_tier.as_str().to_string())
                .or_insert(0) += 1;
            *epistemic_verdict_counts
                .entry(plan.epistemic_verdict.as_str().to_string())
                .or_insert(0) += 1;

            if plan.change_delta.is_empty() && !plan.residual_delta.has_non_cosmetic_changes() {
                compliant_devices += 1;
            } else {
                drifted_devices += 1;
            }

            if !plan.rollback_drift.is_empty() {
                rollback_fidelity_failures.push(device.clone());
            }
            if plan
                .convergence_gap
                .as_ref()
                .is_some_and(|gap| !gap.is_empty())
            {
                convergence_gap_devices.push(device.clone());
            }

            for diff_entry in &plan.change_delta.entries {
                let acc = domain_map.entry(diff_entry.domain.clone()).or_default();
                acc.entry_count += 1;
                acc.platforms.insert(platform_name.clone());
                acc.devices.insert(device.clone());
                acc.paths.insert(diff_entry.path.clone());
            }
        }

        rollback_fidelity_failures.sort();
        convergence_gap_devices.sort();

        let domain_rollups = domain_map
            .into_iter()
            .map(|(domain, acc)| DomainDriftSummary {
                domain,
                device_count: acc.devices.len(),
                entry_count: acc.entry_count,
                platforms: acc.platforms,
                devices: acc.devices,
                sample_paths: acc.paths.into_iter().take(10).collect(),
            })
            .collect();

        FleetComplianceReport {
            total_devices: entries.len(),
            compliant_devices,
            drifted_devices,
            domain_rollups,
            risk_tier_counts,
            epistemic_verdict_counts,
            rollback_fidelity_failures,
            convergence_gap_devices,
        }
    }
}

/// Applies `patch` onto `source` via `hier_config_core::remediation::future_with_report`.
///
/// For `set`/`delete` platforms (where `driver.declaration_prefix` is non-empty, e.g. Junos,
/// `VyOS`, Nokia SRL), resolves any `delete <path>` lines that `future_with_report` could not
/// pair with `set <path>` directly, keeping `hier_config_core` unmodified.
fn apply_future(
    source: &Tree,
    patch: &Tree,
    prune_empty_branches: bool,
) -> Result<Tree, ComplianceError> {
    let (projected, report) = future_with_report(source, patch, prune_empty_branches)?;
    let decl_prefix = source.driver.declaration_prefix.as_str();
    if decl_prefix.is_empty() || report.unresolved_negations.is_empty() {
        return Ok(projected);
    }

    let mut lines_to_remove: BTreeSet<String> = BTreeSet::new();
    for neg_id in &report.unresolved_negations {
        if let Some(neg_node) = projected.get(*neg_id) {
            let neg_text = neg_node.text.trim();
            let stripped = source.driver.text_without_negation(neg_text);
            let positive = format!("{decl_prefix}{stripped}");
            lines_to_remove.insert(neg_text.to_string());
            lines_to_remove.insert(positive);
        }
    }

    let filtered: Vec<String> = projected
        .lines(projected.root, false)
        .into_iter()
        .filter(|line| !lines_to_remove.contains(line.trim()))
        .collect();

    Ok(Tree::from_str(
        source.driver.platform,
        &filtered.join("\n"),
    )?)
}

/// Lowers `tree` into a [`NeutralDeviceConfig`] and canonically sorts order-independent
/// management vectors (`ntp_servers`, `dns_servers`, `syslog_targets`) so `hier_config_core::future()`
/// sibling insertion order never creates spurious semantic diff noise.
fn lower_canonicalized(tree: &Tree) -> Result<NeutralDeviceConfig, ComplianceError> {
    let mut dev = lower_tree(tree)?;
    if let Some(mgmt) = dev.neutral.management.as_mut() {
        let m = std::sync::Arc::make_mut(mgmt);
        m.time_and_naming.ntp_servers.sort_by(|a, b| {
            (&a.address, &a.vrf, &a.source_iface).cmp(&(&b.address, &b.vrf, &b.source_iface))
        });
        m.time_and_naming.dns_servers.sort_by(|a, b| {
            (&a.address, &a.vrf, &a.source_iface).cmp(&(&b.address, &b.vrf, &b.source_iface))
        });
        m.observability
            .syslog_hosts
            .sort_by(|a, b| (&a.host, &a.vrf, &a.port).cmp(&(&b.host, &b.vrf, &b.port)));
    }
    Ok(dev)
}

/// Extracts all secret-redacted ancestor-to-leaf lineages from a [`ResidualConfig`].
fn collect_redacted_leaf_lineages(residual: &ResidualConfig) -> BTreeSet<Vec<String>> {
    let mut set = BTreeSet::new();
    let tree = &residual.tree;
    for node_id in tree.descendants(tree.root) {
        let Some(node) = tree.get(node_id) else {
            continue;
        };
        if !node.is_leaf() {
            continue;
        }
        let mut raw_lineage = Vec::new();
        let mut cur: Option<NodeId> = Some(node_id);
        while let Some(id) = cur {
            if id == tree.root {
                break;
            }
            if let Some(n) = tree.get(id) {
                raw_lineage.push(n.text.trim().to_string());
                cur = n.parent;
            } else {
                break;
            }
        }
        raw_lineage.reverse();
        if !raw_lineage.is_empty() {
            set.insert(redact_lineage(&raw_lineage));
        }
    }
    set
}

/// Partitions a remediation [`Tree`] into ordered top-level execution stanzas `r_1..r_k`.
#[must_use]
pub fn partition_tree_stanzas(tree: &Tree) -> Vec<Vec<String>> {
    tree.sorted_children(tree.root)
        .into_iter()
        .map(|child_id| tree.lines(child_id, false))
        .filter(|lines| !lines.is_empty())
        .collect()
}

/// Counts total hazards (undefined references + violated invariants) across all steps.
#[must_use]
pub fn count_trajectory_hazards(steps: &[IntermediateStepReport]) -> usize {
    steps
        .iter()
        .map(|s| s.undefined_references.len() + s.violated_invariants.len())
        .sum()
}

/// Evaluates `S_0 -> S_1 -> ... -> S_k` over an ordered slice of CLI stanzas.
fn evaluate_stanza_trajectory(
    running_tree: &Tree,
    running_dev: &NeutralDeviceConfig,
    final_future_dev: &NeutralDeviceConfig,
    stanzas: &[Vec<String>],
    prune_empty_branches: bool,
) -> Result<Vec<IntermediateStepReport>, ComplianceError> {
    let platform = running_tree.driver.platform;
    let initial_undef_targets: BTreeSet<StructureId> = StructureGraph::from_device(running_dev)
        .undefined_references()
        .into_iter()
        .map(|r| r.target.clone())
        .collect();

    let mut prev_tree = running_tree.clone();
    let mut prev_dev = running_dev.clone();
    let mut reports = Vec::with_capacity(stanzas.len());

    for (idx, stanza) in stanzas.iter().enumerate() {
        let stanza_text = stanza.join("\n");
        let step_tree = Tree::from_str(platform, &stanza_text)?;
        let next_tree = apply_future(&prev_tree, &step_tree, prune_empty_branches)?;
        let next_dev = lower_canonicalized(&next_tree)?;

        let step_diff = prev_dev.neutral.semantic_diff(&next_dev.neutral);
        let mutated_domains: Vec<String> = step_diff
            .entries
            .iter()
            .map(|e| e.domain.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let graph = StructureGraph::from_device(&next_dev);
        let undefined_references: Vec<TransientUndefinedRef> = graph
            .undefined_references()
            .into_iter()
            .map(|r| TransientUndefinedRef {
                kind: r.target.kind,
                name: r.target.name.clone(),
                context: r.context.clone(),
                line_text: r.line_text.clone(),
            })
            .collect();

        let mut violated_invariants = Vec::new();
        for uref in &undefined_references {
            let sid = StructureId::new(uref.kind, &uref.name);
            if !initial_undef_targets.contains(&sid) {
                violated_invariants.push(format!(
                    "transient undefined reference: {:?} '{}' in {}",
                    uref.kind, uref.name, uref.context
                ));
            }
        }

        detect_transient_deletion_windows(
            running_dev,
            &prev_dev,
            &next_dev,
            final_future_dev,
            &mut violated_invariants,
        );

        reports.push(IntermediateStepReport {
            step_index: idx + 1,
            cli_stanza: stanza.clone(),
            mutated_domains,
            undefined_references,
            violated_invariants,
        });

        prev_tree = next_tree;
        prev_dev = next_dev;
    }

    Ok(reports)
}

/// Detects transient ACL, VTY/management, and BGP neighbor/policy deletion windows on `S_i`.
fn detect_transient_deletion_windows(
    initial: &NeutralDeviceConfig,
    prev: &NeutralDeviceConfig,
    curr: &NeutralDeviceConfig,
    final_future: &NeutralDeviceConfig,
    violations: &mut Vec<String>,
) {
    // 1. Transient IPv4/IPv6 ACL deletion window (present in S_0/prev and S_k, missing in S_i).
    let prev_v4_acls = collect_ipv4_acl_names(prev);
    let curr_v4_acls = collect_ipv4_acl_names(curr);
    let final_v4_acls = collect_ipv4_acl_names(final_future);
    for acl in &prev_v4_acls {
        if !curr_v4_acls.contains(acl) && final_v4_acls.contains(acl) {
            violations.push(format!(
                "transient ACL deletion window: IPv4 ACL '{acl}' removed mid-transition before recreation"
            ));
        }
    }

    let prev_v6_acls = collect_ipv6_acl_names(prev);
    let curr_v6_acls = collect_ipv6_acl_names(curr);
    let final_v6_acls = collect_ipv6_acl_names(final_future);
    for acl in &prev_v6_acls {
        if !curr_v6_acls.contains(acl) && final_v6_acls.contains(acl) {
            violations.push(format!(
                "transient ACL deletion window: IPv6 ACL '{acl}' removed mid-transition before recreation"
            ));
        }
    }

    // 2. Transient VTY access-class / management lockout window.
    let init_vty_acls = collect_vty_access_filters(initial);
    let curr_vty_acls = collect_vty_access_filters(curr);
    let final_vty_acls = collect_vty_access_filters(final_future);
    for filter in &init_vty_acls {
        if !curr_vty_acls.contains(filter) && final_vty_acls.contains(filter) {
            violations.push(format!(
                "transient VTY management filter window: access-class '{filter}' absent mid-transition"
            ));
        }
    }

    // 3. Transient BGP neighbor deletion window (present in prev and S_k, absent in S_i).
    let prev_bgp = collect_bgp_neighbor_keys(prev);
    let curr_bgp = collect_bgp_neighbor_keys(curr);
    let final_bgp = collect_bgp_neighbor_keys(final_future);
    for nbr in &prev_bgp {
        if !curr_bgp.contains(nbr) && final_bgp.contains(nbr) {
            violations.push(format!(
                "transient BGP deletion window: neighbor '{nbr}' removed mid-transition before recreation"
            ));
        }
    }
}

fn collect_ipv4_acl_names(dev: &NeutralDeviceConfig) -> BTreeSet<String> {
    dev.neutral
        .security
        .as_deref()
        .map_or_default(|sec| sec.ipv4_acls.keys().map(ToString::to_string).collect())
}

fn collect_ipv6_acl_names(dev: &NeutralDeviceConfig) -> BTreeSet<String> {
    dev.neutral
        .security
        .as_deref()
        .map_or_default(|sec| sec.ipv6_acls.keys().map(ToString::to_string).collect())
}

fn collect_vty_access_filters(dev: &NeutralDeviceConfig) -> BTreeSet<String> {
    let mgmt = dev.neutral.effective_management();
    let mut out = BTreeSet::new();
    for line in &mgmt.access.vty_lines {
        if let Some(acl) = &line.acl_in_v4 {
            out.insert(acl.clone());
        }
        if let Some(acl) = &line.acl_in_v6 {
            out.insert(acl.clone());
        }
    }
    out
}

fn collect_bgp_neighbor_keys(dev: &NeutralDeviceConfig) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for proc in &dev.neutral.routing.bgp_processes {
        for peer_ip in proc.neighbors.keys() {
            out.insert(format!("{}:{}:{}", proc.vrf, proc.local_as, peer_ip));
        }
    }
    out
}

/// Phase 5 topological stanza classifier:
/// `(phase, sub_priority)` where:
/// - Phase 0 = named-object definitions (VRFs/VLANs -> prefix/community/object-groups -> ACLs -> route-maps/policies)
/// - Phase 1 = attachments, interfaces, routing processes, management, and general updates
/// - Phase 2 = named-object deletions (`no ...` / `delete ...`) in reverse dependency order
fn stanza_order_key(stanza: &[String]) -> (u8, u8) {
    let head = stanza
        .first()
        .map_or_default(|s| s.trim().to_ascii_lowercase());

    let is_delete = head.starts_with("no ") || head.starts_with("delete ");
    let body = head
        .strip_prefix("no ")
        .or_else(|| head.strip_prefix("delete "))
        .or_else(|| head.strip_prefix("set "))
        .unwrap_or(&head);

    if let Some(obj_rank) = named_object_rank(body) {
        if is_delete {
            // Reverse dependency order for deletions: route-maps before ACLs/prefix-lists before VRFs.
            (2, 10_u8.saturating_sub(obj_rank))
        } else {
            (0, obj_rank)
        }
    } else {
        (1, 0)
    }
}

/// Returns dependency creation rank for named-object definition stanzas.
fn named_object_rank(body: &str) -> Option<u8> {
    if body.starts_with("vrf ")
        || body.starts_with("ip vrf ")
        || body.starts_with("routing-instances ")
        || body.starts_with("vlan ")
        || body.starts_with("vlans ")
    {
        Some(0)
    } else if body.starts_with("object-group ")
        || body.starts_with("ip prefix-list ")
        || body.starts_with("ipv6 prefix-list ")
        || body.starts_with("prefix-set ")
        || body.starts_with("ip community-list ")
        || body.starts_with("ip extcommunity-list ")
        || body.starts_with("ip as-path access-list ")
        || body.starts_with("policy-options prefix-list ")
        || body.starts_with("policy-options community ")
    {
        Some(1)
    } else if body.starts_with("ip access-list ")
        || body.starts_with("ipv6 access-list ")
        || body.starts_with("access-list ")
        || body.starts_with("mac access-list ")
        || body.starts_with("firewall family ")
        || body.starts_with("firewall filter ")
    {
        Some(2)
    } else if body.starts_with("route-map ")
        || body.starts_with("route-policy ")
        || body.starts_with("policy-options policy-statement ")
        || body.starts_with("class-map ")
        || body.starts_with("policy-map ")
    {
        Some(3)
    } else {
        None
    }
}

/// Stably reorders `stanzas` by [`stanza_order_key`] so definitions precede attachments
/// and deletions follow detachments.
#[must_use]
pub fn reorder_stanzas_safely(stanzas: &[Vec<String>]) -> Vec<Vec<String>> {
    let mut indexed: Vec<(usize, &Vec<String>)> = stanzas.iter().enumerate().collect();
    indexed.sort_by_key(|(orig_idx, stanza)| (stanza_order_key(stanza), *orig_idx));
    indexed.into_iter().map(|(_, s)| s.clone()).collect()
}
