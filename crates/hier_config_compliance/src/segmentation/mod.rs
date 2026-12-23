//! PCI DSS v4.0.1 / Purdue (ISA/IEC 62443) segmentation verification (roadmap 2.11).
//!
//! The engine consumes a declarative [`ZoneConduitPolicy`] (zones, conduits, and
//! their business justification) plus a [`NetworkSnapshot`] and produces a
//! [`SegmentationReport`]:
//!
//! * symbolic, per-family isolation proofs for every ordered zone pair, with
//!   concrete counterexamples ([`isolation`]),
//! * optional `N-1` failover proofs (PCI DSS 11.4.5 under device/link failure),
//! * boundary control checks: stateful inspection of conduits, stateless
//!   `established` masquerades, shared Layer-2 domains, anti-spoofing, deny
//!   logging and dual-homed hosts ([`controls`]),
//! * conduit ledger hygiene (justification, review cadence, TTL, breadth,
//!   cleartext) and Purdue conduit-legality laws ([`ledger`], [`purdue`]).
//!
//! The PCI scope classifier, Scope-Reduction Optimizer, prune pack and signed
//! evidence bundle build on the same report ([`scope`], [`prune`], [`evidence`]).

use std::collections::BTreeSet;
use std::fmt;
use std::fmt::Write as _;

use hier_config_dataplane::Dataplane;
use hier_config_topology::NetworkSnapshot;

mod catalog;
mod controls;
mod evidence;
mod isolation;
mod ledger;
mod policy;
mod prune;
mod purdue;
mod report;
mod resolve;
mod scope;
mod tables;

pub use catalog::{SegmentationCheck, Severity};
pub use evidence::{
    DeviceDigest, EVIDENCE_SCHEMA, EVIDENCE_SIGNATURE_ALG, EvidenceBundle, EvidencePayload,
    EvidenceSignature, EvidenceVerification, build_evidence_bundle, verify_evidence_bundle,
};
pub use policy::{
    Conduit, ConduitKind, DEFAULT_REVIEW_INTERVAL_DAYS, InterZoneDefault, PROTO_ICMP, PROTO_ICMPV6,
    PROTO_SCTP, PROTO_TCP, PROTO_UDP, PolicyError, PurdueLevel, SecurityLevel, Service,
    ZONE_POLICY_SCHEMA_VERSION, Zone, ZoneConduitPolicy, ZoneKind, format_epoch_day, parse_date,
    today_epoch_day,
};
pub use prune::{DeviceSegmentationPrune, PrunedAclLine, SegmentationPrunePack, build_prune_pack};
pub use report::{
    AddressFamily, FlowSummary, LeakWitness, PairProof, ProofStatus, SegmentationFinding,
    SegmentationReport, ZoneSummary, findings_to_answer_table,
};
pub use resolve::{Attachment, ResolvedZone, ZoneResolution, glob_match, resolve_zones};
pub use scope::{
    PciScopeReport, ScopeAsset, ScopeAssetKind, ScopeReductionCandidate, ScopeTier, run_pci_scope,
};
pub use tables::{
    SegmentationRequest, assert_segmentation_compliant, candidates_to_answer_table,
    proofs_to_answer_table, prune_pack_to_answer_table, scope_to_answer_table,
};

use isolation::{PairOutcome, ProofContext};

/// Errors raised by the segmentation engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentationError {
    /// Invalid policy.
    Policy(PolicyError),
    /// Symbolic analysis failure (BDD budget, header encoding).
    Analysis(String),
}

impl fmt::Display for SegmentationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(e) => write!(f, "invalid zone/conduit policy: {e}"),
            Self::Analysis(e) => write!(f, "segmentation analysis failed: {e}"),
        }
    }
}

impl std::error::Error for SegmentationError {}

impl From<PolicyError> for SegmentationError {
    fn from(e: PolicyError) -> Self {
        Self::Policy(e)
    }
}

/// Default cap on `N-1` failure scenarios.
pub const DEFAULT_MAX_FAILURE_SCENARIOS: usize = 32;

/// Options for [`run_segmentation_audit`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SegmentationOptions {
    /// Evaluation date override (`YYYY-MM-DD`); defaults to policy `as_of` or today.
    pub as_of: Option<String>,
    /// Restrict to these checks (empty = all).
    pub checks: Vec<SegmentationCheck>,
    /// Run `N-1` failover isolation proofs.
    pub failover: bool,
    /// Cap on `N-1` scenarios (default [`DEFAULT_MAX_FAILURE_SCENARIOS`]).
    pub max_failure_scenarios: Option<usize>,
    /// Drop findings below this severity.
    pub min_severity: Severity,
}

impl SegmentationOptions {
    fn wants(&self, check: SegmentationCheck) -> bool {
        self.checks.is_empty() || self.checks.contains(&check)
    }

    fn wants_any(&self, checks: &[SegmentationCheck]) -> bool {
        checks.iter().any(|c| self.wants(*c))
    }
}

fn zone_summary(zone: &Zone, resolved: &ResolvedZone) -> ZoneSummary {
    let mut prefixes: Vec<String> = resolved.v4.iter().map(ToString::to_string).collect();
    prefixes.extend(resolved.v6.iter().map(ToString::to_string));
    ZoneSummary {
        id: zone.id.clone(),
        kind: zone.kind.as_str().to_string(),
        purdue_level: zone.effective_level().map(|l| l.label().to_string()),
        cell_id: zone.cell_id.clone(),
        prefixes,
        attachments: resolved
            .attachments
            .iter()
            .map(|(d, i)| format!("{d}:{i}"))
            .collect(),
        hosts: resolved.hosts.iter().map(|(h, _)| h.clone()).collect(),
        devices: resolved.devices.iter().cloned().collect(),
    }
}

const ISOLATION_CHECKS: &[SegmentationCheck] = &[
    SegmentationCheck::ZoneIsolation,
    SegmentationCheck::PciInboundContagion,
    SegmentationCheck::PciOutboundEgress,
    SegmentationCheck::PciUntrustedToCde,
    SegmentationCheck::PciWirelessToCde,
    SegmentationCheck::PurdueLevelSkip,
    SegmentationCheck::PurdueCellBreach,
    SegmentationCheck::PurdueSisExposure,
    SegmentationCheck::PurdueIiotInbound,
    SegmentationCheck::ConduitExpired,
];

/// Ordered zone pairs requiring isolation proofs.
fn required_pairs(policy: &ZoneConduitPolicy) -> Vec<(&Zone, &Zone)> {
    let mut out = Vec::new();
    for src in &policy.zones {
        for dst in &policy.zones {
            if isolation::pair_required(policy, src, dst) {
                out.push((src, dst));
            }
        }
    }
    out
}

fn prove_all(
    dp: &Dataplane,
    ctx: &ProofContext<'_>,
    pairs: &[(&Zone, &Zone)],
) -> Result<Vec<PairOutcome>, SegmentationError> {
    let mut out = Vec::new();
    for (src, dst) in pairs {
        let (Some(rs), Some(rd)) = (ctx.resolution.zone(&src.id), ctx.resolution.zone(&dst.id))
        else {
            continue;
        };
        for family in [AddressFamily::Ipv4, AddressFamily::Ipv6] {
            out.push(isolation::prove_pair(dp, ctx, rs, rd, family)?);
        }
    }
    Ok(out)
}

fn leak_findings(
    ctx: &ProofContext<'_>,
    outcome: &PairOutcome,
    scenario: Option<&str>,
) -> Vec<SegmentationFinding> {
    let policy = ctx.policy;
    let (Some(src), Some(dst)) = (
        policy.zone(&outcome.proof.src_zone),
        policy.zone(&outcome.proof.dst_zone),
    ) else {
        return Vec::new();
    };
    let base_check = classify_or_failover(src, dst, scenario);
    outcome
        .witnesses
        .iter()
        .map(|(witness, flow)| {
            let expired = isolation::inactive_conduit_for(ctx, &src.id, &dst.id, flow);
            let check = if scenario.is_none() && expired.is_some() {
                SegmentationCheck::ConduitExpired
            } else {
                base_check
            };
            let detail = leak_detail(src, dst, witness, expired, scenario);
            let mut f = SegmentationFinding::new(check, detail)
                .with_zones(&src.id, &dst.id)
                .with_family(outcome.proof.family)
                .with_witness(witness.clone());
            if let Some(c) = expired {
                f = f.with_conduit(&c.id);
            }
            if let Some(s) = scenario {
                f = f.with_scenario(s);
            }
            f
        })
        .collect()
}

fn classify_or_failover(src: &Zone, dst: &Zone, scenario: Option<&str>) -> SegmentationCheck {
    if scenario.is_some() {
        SegmentationCheck::FailoverIsolation
    } else {
        isolation::classify_pair(src, dst)
    }
}

fn leak_detail(
    src: &Zone,
    dst: &Zone,
    witness: &LeakWitness,
    expired: Option<&Conduit>,
    scenario: Option<&str>,
) -> String {
    let flow = &witness.flow;
    let mut msg = format!(
        "{} → {} not isolated: proto {} {}:{} → {}:{} from {} reaches {} via [{}]",
        src.id,
        dst.id,
        flow.ip_protocol,
        flow.src_ip,
        flow.src_port,
        flow.dst_ip,
        flow.dst_port,
        witness.start,
        witness.disposition,
        witness.path.join(" → ")
    );
    if let Some(c) = expired {
        let _ = write!(
            msg,
            "; matches conduit '{}' which is disabled or past approved_until",
            c.id
        );
    }
    if let Some(s) = scenario {
        let _ = write!(msg, "; only under failure scenario {s}");
    }
    msg
}

/// `N-1` failure scenarios: every device, then every Layer-3 adjacency (capped).
/// `(label, failed nodes, failed peer links)`.
type FailureScenario = (String, BTreeSet<String>, BTreeSet<(String, String)>);

fn failure_scenarios(dp: &Dataplane, cap: usize) -> Vec<FailureScenario> {
    let mut out = Vec::new();
    for name in dp.snapshot().devices().keys() {
        out.push((
            format!("device:{name}"),
            BTreeSet::from([name.clone()]),
            BTreeSet::new(),
        ));
    }
    let links: BTreeSet<(String, String)> = dp
        .topology()
        .layer3
        .edges_iter()
        .map(|e| {
            let (a, b) = (e.node1.node.clone(), e.node2.node.clone());
            if a <= b { (a, b) } else { (b, a) }
        })
        .filter(|(a, b)| a != b)
        .collect();
    for (a, b) in links {
        out.push((
            format!("link:{a}--{b}"),
            BTreeSet::new(),
            BTreeSet::from([(a, b)]),
        ));
    }
    out.truncate(cap);
    out
}

/// PCI DSS 11.4.5 under single failures: re-proves every baseline-isolated pair.
fn failover_findings(
    dp: &Dataplane,
    ctx: &ProofContext<'_>,
    baseline: &[PairOutcome],
    cap: usize,
) -> Result<(usize, Vec<SegmentationFinding>), SegmentationError> {
    let scenarios = failure_scenarios(dp, cap);
    let mut out = Vec::new();
    for (label, nodes, edges) in &scenarios {
        let failed = dp.with_failure_overlay(nodes, edges);
        for outcome in baseline
            .iter()
            .filter(|o| o.proof.status == ProofStatus::Isolated)
        {
            let (Some(rs), Some(rd)) = (
                ctx.resolution.zone(&outcome.proof.src_zone),
                ctx.resolution.zone(&outcome.proof.dst_zone),
            ) else {
                continue;
            };
            let mut again = isolation::prove_pair(&failed, ctx, rs, rd, outcome.proof.family)?;
            again.witnesses.truncate(1);
            out.extend(leak_findings(ctx, &again, Some(label)));
        }
    }
    Ok((scenarios.len(), out))
}

fn control_findings(
    snapshot: &NetworkSnapshot,
    dp: &Dataplane,
    ctx: &ProofContext<'_>,
    options: &SegmentationOptions,
) -> Result<Vec<SegmentationFinding>, SegmentationError> {
    let mut out = Vec::new();
    if options.wants(SegmentationCheck::ConduitStateless) {
        out.extend(controls::conduit_stateless(dp, ctx)?);
    }
    if options.wants_any(&[
        SegmentationCheck::StatelessEstablished,
        SegmentationCheck::BoundaryDenyLogging,
    ]) {
        out.extend(controls::acl_boundary_checks(snapshot, ctx));
    }
    if options.wants(SegmentationCheck::AntiSpoofingMissing) {
        out.extend(controls::anti_spoofing(snapshot, ctx));
    }
    if options.wants(SegmentationCheck::SharedL2Domain) {
        out.extend(controls::shared_l2(&controls::shared_domains(
            snapshot,
            ctx.resolution,
        )));
    }
    if options.wants(SegmentationCheck::DualHomedHost) {
        out.extend(controls::dual_homed(snapshot, ctx));
    }
    out.extend(ledger::conduit_ledger(ctx));
    out.extend(ledger::zone_hygiene(snapshot, ctx));
    out.extend(purdue::conduit_laws(ctx));
    Ok(out)
}

/// Devices with an attachment in a CDE zone (CDE systems and their boundary NSCs).
fn cde_touching_devices(ctx: &ProofContext<'_>) -> BTreeSet<String> {
    ctx.policy
        .zones
        .iter()
        .filter(|z| z.is_cde())
        .filter_map(|z| ctx.resolution.zone(&z.id))
        .flat_map(|r| r.devices.iter().cloned())
        .collect()
}

/// Runs the full segmentation audit.
///
/// # Errors
/// Returns [`SegmentationError::Policy`] for an invalid policy or
/// [`SegmentationError::Analysis`] on BDD budget/encoding failures.
pub fn run_segmentation_audit(
    snapshot: &NetworkSnapshot,
    policy: &ZoneConduitPolicy,
    options: &SegmentationOptions,
) -> Result<SegmentationReport, SegmentationError> {
    policy.validate()?;
    let day = policy.evaluation_day(options.as_of.as_deref())?;
    let resolution = resolve_zones(snapshot, policy);
    let dp = Dataplane::from_snapshot(snapshot);
    let ctx = ProofContext::new(policy, &resolution, day);

    let mut report = SegmentationReport {
        as_of: format_epoch_day(day),
        frameworks: policy.frameworks.clone(),
        zones: policy
            .zones
            .iter()
            .filter_map(|z| resolution.zone(&z.id).map(|r| zone_summary(z, r)))
            .collect(),
        ..SegmentationReport::default()
    };

    let pairs = required_pairs(policy);
    let run_proofs =
        options.wants_any(ISOLATION_CHECKS) || options.wants(SegmentationCheck::FailoverIsolation);
    let baseline = if run_proofs {
        prove_all(&dp, &ctx, &pairs)?
    } else {
        Vec::new()
    };
    {
        for outcome in &baseline {
            report.findings.extend(leak_findings(&ctx, outcome, None));
        }
        report.proofs = baseline.iter().map(|o| o.proof.clone()).collect();
    }
    if options.failover && options.wants(SegmentationCheck::FailoverIsolation) {
        let cap = options
            .max_failure_scenarios
            .unwrap_or(DEFAULT_MAX_FAILURE_SCENARIOS);
        let (count, findings) = failover_findings(&dp, &ctx, &baseline, cap)?;
        report.failure_scenarios_evaluated = count;
        report.findings.extend(findings);
    }
    report
        .findings
        .extend(control_findings(snapshot, &dp, &ctx, options)?);
    let in_scope = cde_touching_devices(&ctx);
    if options.wants(SegmentationCheck::SecurityServicePlacement) {
        report
            .findings
            .extend(ledger::service_placement(snapshot, &ctx, &in_scope));
    }
    if options.wants(SegmentationCheck::InScopeHardening) {
        report
            .findings
            .extend(ledger::in_scope_hardening(snapshot, &in_scope));
    }
    dedupe_expired(&mut report.findings);

    report
        .findings
        .retain(|f| options.wants(f.check) && f.severity >= options.min_severity);
    report.sort();
    Ok(report)
}

/// Drops the ledger-level `conduit_expired` note when a leak-level finding already
/// proves the same expired conduit is still permitted.
fn dedupe_expired(findings: &mut Vec<SegmentationFinding>) {
    let proven: BTreeSet<String> = findings
        .iter()
        .filter(|f| f.check == SegmentationCheck::ConduitExpired && f.witness.is_some())
        .filter_map(|f| f.conduit.clone())
        .collect();
    findings.retain(|f| {
        !(f.check == SegmentationCheck::ConduitExpired
            && f.witness.is_none()
            && f.conduit.as_ref().is_some_and(|c| proven.contains(c)))
    });
}
