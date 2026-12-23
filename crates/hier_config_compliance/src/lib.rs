//! Semantic compliance workflows and safe dead-config pruning for `hier_config`.

#![forbid(unsafe_code)]

pub mod compliance;
pub mod safe_prune;
pub mod segmentation;

pub use compliance::{
    ComplianceAnalyzeOptions, ComplianceError, ComplianceRiskTier, DomainDriftSummary,
    FleetComplianceReport, IntermediateStepReport, ResidualDiff, SafeReorderingPlan,
    SemanticCompliancePlan, SemanticRemediationReporter, TagConfinementContract,
    TagConfinementReport, TagConfinementViolation, TransientUndefinedRef, classify_risk_tier,
    compliance_platform_slug, count_trajectory_hazards, parse_compliance_platform,
    partition_tree_stanzas, reorder_stanzas_safely,
};
pub use safe_prune::{
    BgpRibDeltaSummary, DevicePrunePlan, PruneCandidate, PruneCandidateKind, PruneCategory,
    PruneProofEvidence, PruneSafetyVerdict, ReachabilityDeltaSummary, RejectedPruneCandidate,
    RouteDeltaSummary, SafePruneOptions, SafePruneQuestion, SafePruneReport, SynthesizedPrune,
    discover_prune_candidates, format_candidate_target, report_to_answer_table, run_safe_prune,
    synthesize_pruned_config, verify_safe_prune,
};
