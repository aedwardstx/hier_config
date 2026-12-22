//! Privacy-safe structural residual anonymizer, fleet Pareto clusterer, and
//! synthetic reproducer bundle exporter (`Wave 1.7 — diag-to-PR`).
//!
//! Clusters unmodeled [`hier_config_ir::ResidualConfig`] subtrees across a
//! [`NetworkSnapshot`] into anonymized AST grammar skeletons with **zero**
//! customer IP addresses, hostnames, descriptions, or credential material
//! (including `$HC_HMAC$`/`$HC_ENC$` tokens), scores each cluster by
//! `epistemic_weight * affected_devices * line_count`, and emits non-confidential
//! synthetic vendor CLI snippets plus `testdata/scenarios/native/` JSON
//! reproducer skeletons for rapid codec-gap closure.

use hier_config_questions_core::{answer_columns, answer_row};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use hier_config_core::Platform;
use hier_config_credentials::{
    CredentialService, ENC_TOKEN_PREFIX, HMAC_TOKEN_PREFIX, PLAIN_REDACTED_MARKER, VAULT_REF_PREFIX,
};
use hier_config_ir::redact_secret_line;
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use hier_config_questions_core::answer::AnswerTable;
use hier_config_questions_core::unknowns::{
    EpistemicVerdict, ResidualCategory, ResidualImpact, classify_residual_lineage,
};

/// Default number of top Pareto-ranked residual clusters exported in a bundle.
pub const DEFAULT_RESIDUAL_BUNDLE_TOP_N: usize = 25;

/// Schema version stamped on every exported [`ResidualAgentBundle`].
pub const RESIDUAL_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Four-tier epistemic severity used for Pareto impact scoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidualSeverity {
    /// Cosmetic or management-only residual (`weight = 1`).
    Low,
    /// Interface, L2, `QoS`, or general affecting residual (`weight = 2`).
    Medium,
    /// Routing, ACL/firewall, NAT, or PBR affecting residual (`weight = 5`).
    High,
    /// Critical unmodeled control/dataplane mechanism (`weight = 10`).
    Critical,
}

impl ResidualSeverity {
    /// Maps an `UnknownsLedger` `(impact, category)` pair to a four-tier severity.
    #[must_use]
    pub const fn from_ledger_classification(
        impact: ResidualImpact,
        category: ResidualCategory,
    ) -> Self {
        match impact {
            ResidualImpact::Critical => Self::Critical,
            ResidualImpact::Affecting => match category {
                ResidualCategory::RoutingProtocol
                | ResidualCategory::AclOrFirewall
                | ResidualCategory::NatOrPbr => Self::High,
                ResidualCategory::InterfaceOrL2
                | ResidualCategory::QosOrTrafficControl
                | ResidualCategory::SystemOrManagement
                | ResidualCategory::Other => Self::Medium,
            },
            ResidualImpact::Benign => Self::Low,
        }
    }

    /// Returns the epistemic Pareto weight (`Critical=10`, `High=5`, `Medium=2`, `Low=1`).
    #[must_use]
    pub const fn epistemic_weight(self) -> u64 {
        match self {
            Self::Critical => 10,
            Self::High => 5,
            Self::Medium => 2,
            Self::Low => 1,
        }
    }

    /// Stable lowercase string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Privacy self-audit verdict attached to every [`ResidualAgentBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundlePrivacyAudit {
    /// `true` when zero leaks were detected across the entire exported bundle.
    pub passed: bool,
    /// Human-readable violation details (empty when `passed == true`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<String>,
    /// Number of raw secrets detected by `CredentialService::scan_raw_secrets`.
    pub raw_secrets_found: usize,
    /// Number of `$HC_HMAC$`/`$HC_ENC$`/`$HC_REF$` tokens detected.
    pub placeholder_tokens_found: usize,
    /// Number of original customer device hostname leaks detected.
    pub hostname_leaks_found: usize,
    /// Number of non-documentation IPv4/IPv6 address leaks detected.
    pub ip_leaks_found: usize,
}

/// Epistemic impact rollup across all matched clusters in a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpistemicImpactSummary {
    /// Worst-case epistemic verdict implied by the snapshot's residuals.
    pub worst_verdict: EpistemicVerdict,
    /// Count of `Critical` severity clusters.
    pub critical_clusters: usize,
    /// Count of `High` severity clusters.
    pub high_clusters: usize,
    /// Count of `Medium` severity clusters.
    pub medium_clusters: usize,
    /// Count of `Low` severity clusters.
    pub low_clusters: usize,
    /// Sum of `impact_score` across all matched clusters.
    pub total_impact_score: u64,
}

/// Per-platform residual statistics inside a [`ResidualAgentBundle`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformResidualStats {
    /// Number of unique anonymized grammar clusters on this platform.
    pub cluster_count: usize,
    /// Number of distinct devices on this platform with residuals.
    pub affected_devices: usize,
    /// Total residual lines on this platform.
    pub residual_lines: usize,
    /// Cumulative Pareto impact score on this platform.
    pub total_impact_score: u64,
}

/// Optional server diagnostics overlay (recent `residual_hotspot` and
/// `slow_request` counts) attached when server diagnostics capture is active.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualDiagnosticsOverlay {
    /// Whether server diagnostics capture is currently active.
    pub diagnostics_enabled: bool,
    /// Recent `residual_hotspot` diagnostic events associated with this snapshot.
    pub residual_hotspot_count: usize,
    /// Recent `slow_request` diagnostic events associated with this snapshot.
    pub slow_request_count: usize,
    /// Total diagnostic events recorded for this snapshot in the active ring buffer.
    pub total_snapshot_events: usize,
    /// Deduplication fingerprints for recent `residual_hotspot` / `slow_request` events.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_fingerprints: Vec<String>,
}

/// Single Pareto-ranked anonymized residual grammar cluster with synthetic reproducer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualGrammarCluster {
    /// 1-based Pareto rank (1 = highest `impact_score`).
    pub rank: usize,
    /// Deterministic stable identifier (`<platform>:<16-hex>`).
    pub cluster_id: String,
    /// Platform name (e.g. `"CISCO_IOS"`, `"ARISTA_EOS"`, `"JUNIPER_JUNOS"`).
    pub platform: String,
    /// Functional category from `UnknownsLedger`.
    pub category: ResidualCategory,
    /// Epistemic impact tier from `UnknownsLedger`.
    pub impact: ResidualImpact,
    /// Four-tier severity used for scoring (`Critical=10`, `High=5`, `Medium=2`, `Low=1`).
    pub severity: ResidualSeverity,
    /// Epistemic weight multiplier for this cluster.
    pub epistemic_weight: u64,
    /// Count of distinct fleet devices containing this grammar skeleton (hostnames omitted).
    pub affected_devices: usize,
    /// Total subtree occurrences across all affected devices.
    pub occurrence_count: usize,
    /// Total residual line count across all occurrences (`occurrence_count * skeleton_lines.len()`).
    pub line_count: usize,
    /// Pareto priority score (`epistemic_weight * affected_devices * line_count`).
    pub impact_score: u64,
    /// Anonymized multi-line vendor CLI grammar skeleton preserving exact indentation.
    pub skeleton: String,
    /// Individual anonymized skeleton lines preserving indentation.
    pub skeleton_lines: Vec<String>,
    /// Non-confidential synthetic vendor CLI snippet (RFC 5737 / RFC 3849 / RFC 6996).
    pub synthetic_cli: String,
    /// Non-confidential `testdata/scenarios/native/` `schema_version: 1` JSON skeleton.
    pub synthetic_scenario: serde_json::Value,
}

/// Privacy-safe structural residual & diagnostic agent handoff bundle (`diag-to-PR`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResidualAgentBundle {
    /// Bundle schema version (`1`).
    pub schema_version: u32,
    /// Total devices scanned in the snapshot (matching `platform_filter` if set).
    pub total_devices_scanned: usize,
    /// Number of devices with at least one non-dormant residual subtree.
    pub devices_with_residuals: usize,
    /// Total non-dormant residual lines across all scanned devices.
    pub total_residual_lines: usize,
    /// Total unique `(platform, skeleton)` clusters discovered before `top_n` truncation.
    pub total_clusters: usize,
    /// Maximum number of clusters requested (`top_n`).
    pub top_n: usize,
    /// Optional platform filter applied when building this bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_filter: Option<String>,
    /// Hard privacy self-audit result verifying zero leaks.
    pub privacy_audit: BundlePrivacyAudit,
    /// Fleet-wide epistemic impact rollup.
    pub epistemic_summary: EpistemicImpactSummary,
    /// Per-platform residual statistics.
    pub platform_breakdown: BTreeMap<String, PlatformResidualStats>,
    /// Top-`N` Pareto-ranked anonymized residual grammar clusters.
    pub clusters: Vec<ResidualGrammarCluster>,
    /// Optional server diagnostics overlay when diagnostics capture is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics_overlay: Option<ResidualDiagnosticsOverlay>,
}

/// Question that builds and exports a [`ResidualAgentBundle`] or tabular [`AnswerTable`].
#[derive(Debug, Clone)]
pub struct ResidualAgentBundleQuestion {
    top_n: usize,
    platform: Option<String>,
    include_low: bool,
}

impl Default for ResidualAgentBundleQuestion {
    fn default() -> Self {
        Self::new()
    }
}

impl ResidualAgentBundleQuestion {
    /// Creates a new [`ResidualAgentBundleQuestion`] with default `top_n = 25`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            top_n: DEFAULT_RESIDUAL_BUNDLE_TOP_N,
            platform: None,
            include_low: true,
        }
    }

    /// Limits the exported clusters to the top `top_n` Pareto-ranked skeletons.
    #[must_use]
    pub const fn with_top_n(mut self, top_n: usize) -> Self {
        self.top_n = top_n;
        self
    }

    /// Restricts clustering to a single platform name (case-insensitive).
    #[must_use]
    pub fn with_platform(mut self, platform: impl Into<String>) -> Self {
        let trimmed = platform.into().trim().to_string();
        if trimmed.is_empty() {
            self.platform = None;
        } else {
            self.platform = Some(trimmed);
        }
        self
    }

    /// Controls whether `Low` (benign/cosmetic) residual clusters are included (default `true`).
    #[must_use]
    pub const fn with_include_low(mut self, include_low: bool) -> Self {
        self.include_low = include_low;
        self
    }

    /// Evaluates the question and returns the full privacy-audited [`ResidualAgentBundle`].
    #[must_use]
    pub fn evaluate(&self, snapshot: &NetworkSnapshot) -> ResidualAgentBundle {
        build_residual_agent_bundle_inner(
            snapshot,
            self.top_n,
            self.platform.as_deref(),
            self.include_low,
        )
    }

    /// Executes the question and returns a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let bundle = self.evaluate(snapshot);
        bundle_to_answer_table(&bundle)
    }
}

/// Builds a privacy-audited [`ResidualAgentBundle`] across `snapshot`.
#[must_use]
pub fn build_residual_agent_bundle(
    snapshot: &NetworkSnapshot,
    top_n: usize,
    platform_filter: Option<&str>,
) -> ResidualAgentBundle {
    build_residual_agent_bundle_inner(snapshot, top_n, platform_filter, true)
}

/// Renders a [`ResidualAgentBundle`] as a standard tabular [`AnswerTable`].
#[must_use]
pub fn bundle_to_answer_table(bundle: &ResidualAgentBundle) -> AnswerTable {
    let rows = bundle
        .clusters
        .iter()
        .map(|cluster| {
            answer_row! {
                "Rank" => cluster.rank as u64,
                "ClusterId" => cluster.cluster_id.as_str(),
                "Platform" => cluster.platform.as_str(),
                "Category" => cluster.category.as_str(),
                "Severity" => cluster.severity.as_str(),
                "EpistemicWeight" => cluster.epistemic_weight,
                "AffectedDevices" => cluster.affected_devices as u64,
                "OccurrenceCount" => cluster.occurrence_count as u64,
                "LineCount" => cluster.line_count as u64,
                "ImpactScore" => cluster.impact_score,
                "Skeleton" => cluster.skeleton.as_str(),
                "SyntheticCli" => cluster.synthetic_cli.as_str(),
            }
        })
        .collect();

    AnswerTable::new(
        "residualAgentBundle",
        answer_columns! {
            "Rank": Int,
            "ClusterId": Str,
            "Platform": Str,
            "Category": Str,
            "Severity": Str,
            "EpistemicWeight": Int,
            "AffectedDevices": Int,
            "OccurrenceCount": Int,
            "LineCount": Int,
            "ImpactScore": Int,
            "Skeleton": Str,
            "SyntheticCli": Str,
        },
    )
    .with_rows(rows)
}

/// Anonymizes a single vendor CLI residual line while preserving exact leading
/// indentation and vendor CLI keywords.
///
/// Pipeline:
/// 1. Plain credential redaction via `hier_config_credentials` +
///    `hier_config_ir::redact_secret_line` and scrubbing of any `$HC_HMAC$`,
///    `$HC_ENC$`, `$HC_REF$`, or `$HC_REDACTED$` tokens.
/// 2. Scrubbing of free-form payload directives (`description`, `remark`,
///    `banner`, `hostname`, `comment`, `contact`, `location`).
/// 3. Replacement of quoted strings (`<STR>`), IPv4/IPv6 addresses & CIDRs
///    (`<IPV4>`, `<IPV6>`, `<CIDR4>`, `<CIDR6>`), MAC addresses (`<MAC>`),
///    known device hostnames (`<DEVICE>`), long hex/base64 blobs
///    (`<HEX>`/`<B64>`), and numeric identifiers/ASNs (`<INT>`).
#[must_use]
pub fn anonymize_residual_line(
    line: &str,
    platform: Option<Platform>,
    known_hostnames: &BTreeSet<String>,
) -> String {
    let indent_len = line.len() - line.trim_start().len();
    let indent = &line[..indent_len];
    let trimmed = line[indent_len..].trim_end();
    if trimmed.is_empty() {
        return String::new();
    }

    // 1. Plain credential redaction (no secret material or $HC_HMAC$/$HC_ENC$ survives).
    let cred_svc = CredentialService::new_plain();
    let plat = platform.unwrap_or(Platform::Generic);
    let step1 = cred_svc.redact_plain(plat, trimmed).redacted_text;
    let step2 = redact_secret_line(&step1);
    let step3 = scrub_placeholder_tokens(&step2);

    // 2. Payload-consuming directives (preserve exact vendor keywords).
    if let Some(handled) = anonymize_directive_payload(&step3) {
        return format!("{indent}{handled}");
    }

    // 3. Replace quoted string literals inline with <STR> (preserving <REDACTED>).
    let step4 = replace_quoted_strings(&step3);

    // 4. Token-level anonymization preserving vendor CLI keywords.
    let lower_hostnames: Vec<String> = known_hostnames
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();

    let mut out_tokens: Vec<String> = Vec::new();
    let mut prev_secret_keyword = false;
    let mut prev_prev_secret_keyword = false;

    for raw_token in step4.split_whitespace() {
        let (leading_punct, core, trailing_punct) = split_token_punctuation(raw_token);
        if core.is_empty() {
            out_tokens.push(raw_token.to_string());
            continue;
        }

        let core_lower = core.to_ascii_lowercase();

        // Catch any secret value following a secret-introducing keyword if the
        // vendor extractor didn't already replace it.
        if (prev_secret_keyword && !is_secret_modifier_keyword(&core_lower))
            || (prev_prev_secret_keyword && !is_secret_modifier_keyword(&core_lower))
        {
            if is_already_placeholder(core) {
                out_tokens.push(format!("{leading_punct}{core}{trailing_punct}"));
            } else {
                out_tokens.push(format!(
                    "{leading_punct}{PLAIN_REDACTED_MARKER}{trailing_punct}"
                ));
            }
            prev_secret_keyword = false;
            prev_prev_secret_keyword = false;
            continue;
        }

        let replaced = anonymize_single_token(core, &core_lower, &lower_hostnames);
        out_tokens.push(format!("{leading_punct}{replaced}{trailing_punct}"));

        if is_secret_introducing_keyword(&core_lower) {
            prev_secret_keyword = true;
            prev_prev_secret_keyword = false;
        } else if prev_secret_keyword && is_secret_modifier_keyword(&core_lower) {
            prev_secret_keyword = false;
            prev_prev_secret_keyword = true;
        } else {
            prev_secret_keyword = false;
            prev_prev_secret_keyword = false;
        }
    }

    format!("{indent}{}", out_tokens.join(" "))
}

/// Anonymizes a multi-line residual subtree, preserving exact indentation hierarchy.
#[must_use]
pub fn anonymize_residual_subtree(
    lines: &[String],
    platform: Option<Platform>,
    known_hostnames: &BTreeSet<String>,
) -> Vec<String> {
    lines
        .iter()
        .map(|line| anonymize_residual_line(line, platform, known_hostnames))
        .collect()
}

/// Hard privacy self-audit for an exported [`ResidualAgentBundle`].
///
/// Verifies that the bundle contains:
/// - Zero original device hostnames (from `original_hostnames`).
/// - Zero raw IPv4/IPv6 literals in anonymized skeletons, and only RFC 5737 /
///   RFC 3849 documentation ranges in synthetic reproducers.
/// - Zero `$HC_HMAC$`, `$HC_ENC$`, or `$HC_REF$` tokens anywhere in the bundle.
/// - Zero raw secrets reported by `CredentialService::scan_raw_secrets`.
///
/// # Errors
///
/// Returns `Err(violations)` listing every detected privacy violation.
pub fn verify_bundle_privacy(
    bundle: &ResidualAgentBundle,
    original_hostnames: &BTreeSet<String>,
) -> Result<(), Vec<String>> {
    let audit = run_privacy_audit(bundle, original_hostnames);
    if audit.passed {
        Ok(())
    } else {
        Err(audit.violations)
    }
}

fn run_privacy_audit(
    bundle: &ResidualAgentBundle,
    original_hostnames: &BTreeSet<String>,
) -> BundlePrivacyAudit {
    let mut violations: Vec<String> = Vec::new();
    let mut raw_secrets_found = 0usize;
    let mut placeholder_tokens_found = 0usize;
    let mut hostname_leaks_found = 0usize;
    let mut ip_leaks_found = 0usize;

    let cred_svc = CredentialService::new_plain();
    let lower_hostnames: Vec<String> = original_hostnames
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();

    // 1. Check entire serialized JSON for forbidden credential token prefixes.
    if let Ok(serialized) = serde_json::to_string(bundle) {
        for prefix in [HMAC_TOKEN_PREFIX, ENC_TOKEN_PREFIX, VAULT_REF_PREFIX] {
            if serialized.contains(prefix) {
                placeholder_tokens_found += 1;
                violations.push(format!(
                    "bundle contains forbidden credential token prefix '{prefix}'"
                ));
            }
        }
    }

    // 2. Inspect every cluster's skeleton, synthetic CLI, and synthetic scenario.
    for cluster in &bundle.clusters {
        let plat = parse_platform(&cluster.platform).unwrap_or(Platform::Generic);

        // 2a. Raw secret scan on skeleton and synthetic CLI (both platform and Generic).
        for (label, text) in [
            ("skeleton", cluster.skeleton.as_str()),
            ("synthetic_cli", cluster.synthetic_cli.as_str()),
        ] {
            for scan_plat in [plat, Platform::Generic] {
                let report = cred_svc.scan_raw_secrets(scan_plat, text);
                if !report.clean {
                    raw_secrets_found += report.raw_secret_count;
                    violations.push(format!(
                        "cluster {} {label} failed raw-secret scan ({} findings on {:?})",
                        cluster.cluster_id, report.raw_secret_count, scan_plat
                    ));
                    break;
                }
            }
        }

        // 2b. Zero IPv4/IPv6 literals of ANY kind in anonymized skeleton.
        let skel_ips = find_ip_literals(&cluster.skeleton, false);
        if !skel_ips.is_empty() {
            ip_leaks_found += skel_ips.len();
            violations.push(format!(
                "cluster {} skeleton contains raw IP literal(s): {}",
                cluster.cluster_id,
                skel_ips.join(", ")
            ));
        }

        // 2c. Only RFC 5737 / RFC 3849 doc IPs allowed in synthetic CLI & scenario.
        let synth_ips = find_ip_literals(&cluster.synthetic_cli, true);
        if !synth_ips.is_empty() {
            ip_leaks_found += synth_ips.len();
            violations.push(format!(
                "cluster {} synthetic_cli contains non-doc IP literal(s): {}",
                cluster.cluster_id,
                synth_ips.join(", ")
            ));
        }
        if let Ok(scen_text) = serde_json::to_string(&cluster.synthetic_scenario) {
            let scen_ips = find_ip_literals(&scen_text, true);
            if !scen_ips.is_empty() {
                ip_leaks_found += scen_ips.len();
                violations.push(format!(
                    "cluster {} synthetic_scenario contains non-doc IP literal(s): {}",
                    cluster.cluster_id,
                    scen_ips.join(", ")
                ));
            }
            for leaked in find_hostname_leaks(&scen_text, &lower_hostnames) {
                hostname_leaks_found += 1;
                violations.push(format!(
                    "cluster {} synthetic_scenario leaked original hostname '{leaked}'",
                    cluster.cluster_id
                ));
            }
        }

        // 2d. Original device hostname leak check in skeleton and synthetic CLI.
        for (label, text) in [
            ("skeleton", cluster.skeleton.as_str()),
            ("synthetic_cli", cluster.synthetic_cli.as_str()),
        ] {
            for leaked in find_hostname_leaks(text, &lower_hostnames) {
                hostname_leaks_found += 1;
                violations.push(format!(
                    "cluster {} {label} leaked original hostname '{leaked}'",
                    cluster.cluster_id
                ));
            }
        }
    }

    BundlePrivacyAudit {
        passed: violations.is_empty(),
        violations,
        raw_secrets_found,
        placeholder_tokens_found,
        hostname_leaks_found,
        ip_leaks_found,
    }
}

struct ClusterAcc {
    category: ResidualCategory,
    impact: ResidualImpact,
    severity: ResidualSeverity,
    skeleton_lines: Vec<String>,
    devices: BTreeSet<String>,
    occurrence_count: usize,
    line_count: usize,
}

#[allow(clippy::too_many_lines)]
fn build_residual_agent_bundle_inner(
    snapshot: &NetworkSnapshot,
    top_n: usize,
    platform_filter: Option<&str>,
    include_low: bool,
) -> ResidualAgentBundle {
    let all_hostnames: BTreeSet<String> = snapshot.devices().keys().cloned().collect();
    let filter_upper = platform_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_uppercase);

    let mut total_devices_scanned = 0usize;
    let mut devices_with_residuals = 0usize;
    let mut total_residual_lines = 0usize;
    let mut worst_verdict = EpistemicVerdict::Proven;

    // Keyed by (platform_name, skeleton_text)
    let mut grouped: BTreeMap<(String, String), ClusterAcc> = BTreeMap::new();
    let mut platform_devices: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut platform_lines: BTreeMap<String, usize> = BTreeMap::new();

    for (device_name, dev) in snapshot.devices() {
        let platform_opt = dev.residual.source_platform;
        let platform_name =
            platform_opt.map_or_else(|| "GENERIC".to_string(), |p| p.as_str().to_string());

        if let Some(ref want) = filter_upper
            && platform_name.to_ascii_uppercase() != *want
        {
            continue;
        }

        total_devices_scanned += 1;

        let subtrees = extract_residual_subtrees(&dev.residual, platform_opt, &all_hostnames);
        if subtrees.is_empty() {
            continue;
        }

        let mut device_had_kept_cluster = false;
        for subtree in subtrees {
            if !include_low && subtree.severity == ResidualSeverity::Low {
                continue;
            }
            device_had_kept_cluster = true;
            let subtree_line_count = subtree.skeleton_lines.len();
            total_residual_lines += subtree_line_count;

            match subtree.impact {
                ResidualImpact::Critical => worst_verdict = EpistemicVerdict::Unverifiable,
                ResidualImpact::Affecting if worst_verdict < EpistemicVerdict::Conditional => {
                    worst_verdict = EpistemicVerdict::Conditional;
                }
                ResidualImpact::Affecting | ResidualImpact::Benign => {}
            }

            platform_devices
                .entry(platform_name.clone())
                .or_default()
                .insert(device_name.clone());
            *platform_lines.entry(platform_name.clone()).or_insert(0) += subtree_line_count;

            let skeleton = subtree.skeleton_lines.join("\n");
            let key = (platform_name.clone(), skeleton);
            grouped
                .entry(key)
                .and_modify(|acc| {
                    if subtree.severity > acc.severity {
                        acc.severity = subtree.severity;
                        acc.impact = subtree.impact;
                        acc.category = subtree.category;
                    }
                    acc.devices.insert(device_name.clone());
                    acc.occurrence_count += 1;
                    acc.line_count += subtree_line_count;
                })
                .or_insert_with(|| {
                    let mut devices = BTreeSet::new();
                    devices.insert(device_name.clone());
                    ClusterAcc {
                        category: subtree.category,
                        impact: subtree.impact,
                        severity: subtree.severity,
                        skeleton_lines: subtree.skeleton_lines,
                        devices,
                        occurrence_count: 1,
                        line_count: subtree_line_count,
                    }
                });
        }

        if device_had_kept_cluster {
            devices_with_residuals += 1;
        }
    }

    let mut all_clusters = finalize_ranked_clusters(grouped);

    let (epistemic_summary, platform_breakdown) = summarize_clusters(
        &all_clusters,
        worst_verdict,
        &platform_devices,
        &platform_lines,
    );

    let total_clusters = all_clusters.len();
    all_clusters.truncate(top_n);
    for (idx, cluster) in all_clusters.iter_mut().enumerate() {
        cluster.rank = idx + 1;
    }

    let mut bundle = ResidualAgentBundle {
        schema_version: RESIDUAL_BUNDLE_SCHEMA_VERSION,
        total_devices_scanned,
        devices_with_residuals,
        total_residual_lines,
        total_clusters,
        top_n,
        platform_filter: filter_upper,
        privacy_audit: BundlePrivacyAudit {
            passed: true,
            violations: Vec::new(),
            raw_secrets_found: 0,
            placeholder_tokens_found: 0,
            hostname_leaks_found: 0,
            ip_leaks_found: 0,
        },
        epistemic_summary,
        platform_breakdown,
        clusters: all_clusters,
        diagnostics_overlay: None,
    };

    bundle.privacy_audit = run_privacy_audit(&bundle, &all_hostnames);
    bundle
}

fn finalize_ranked_clusters(
    grouped: BTreeMap<(String, String), ClusterAcc>,
) -> Vec<ResidualGrammarCluster> {
    let mut all_clusters: Vec<ResidualGrammarCluster> = grouped
        .into_iter()
        .map(|((platform, skeleton), acc)| {
            let affected_devices = acc.devices.len();
            let epistemic_weight = acc.severity.epistemic_weight();
            let impact_score = epistemic_weight
                .saturating_mul(affected_devices as u64)
                .saturating_mul(acc.line_count as u64);
            let cluster_id = format!(
                "{}:{:016x}",
                platform.to_ascii_lowercase(),
                fnv1a_64(&format!("{platform}\n{skeleton}"))
            );
            let synthetic_cli = synthesize_cli_from_skeleton(&skeleton);
            let synthetic_scenario =
                synthesize_scenario_json(&cluster_id, &platform, &synthetic_cli);

            ResidualGrammarCluster {
                rank: 0,
                cluster_id,
                platform,
                category: acc.category,
                impact: acc.impact,
                severity: acc.severity,
                epistemic_weight,
                affected_devices,
                occurrence_count: acc.occurrence_count,
                line_count: acc.line_count,
                impact_score,
                skeleton,
                skeleton_lines: acc.skeleton_lines,
                synthetic_cli,
                synthetic_scenario,
            }
        })
        .collect();

    all_clusters.sort_by(|a, b| {
        b.impact_score
            .cmp(&a.impact_score)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| b.affected_devices.cmp(&a.affected_devices))
            .then_with(|| b.line_count.cmp(&a.line_count))
            .then_with(|| a.platform.cmp(&b.platform))
            .then_with(|| a.skeleton.cmp(&b.skeleton))
    });
    all_clusters
}

fn summarize_clusters(
    clusters: &[ResidualGrammarCluster],
    worst_verdict: EpistemicVerdict,
    platform_devices: &BTreeMap<String, BTreeSet<String>>,
    platform_lines: &BTreeMap<String, usize>,
) -> (
    EpistemicImpactSummary,
    BTreeMap<String, PlatformResidualStats>,
) {
    let mut critical_clusters = 0usize;
    let mut high_clusters = 0usize;
    let mut medium_clusters = 0usize;
    let mut low_clusters = 0usize;
    let mut total_impact_score = 0u64;
    let mut platform_breakdown: BTreeMap<String, PlatformResidualStats> = BTreeMap::new();

    for cluster in clusters {
        match cluster.severity {
            ResidualSeverity::Critical => critical_clusters += 1,
            ResidualSeverity::High => high_clusters += 1,
            ResidualSeverity::Medium => medium_clusters += 1,
            ResidualSeverity::Low => low_clusters += 1,
        }
        total_impact_score = total_impact_score.saturating_add(cluster.impact_score);
        let stats = platform_breakdown
            .entry(cluster.platform.clone())
            .or_default();
        stats.cluster_count += 1;
        stats.total_impact_score = stats
            .total_impact_score
            .saturating_add(cluster.impact_score);
    }

    for (plat, stats) in &mut platform_breakdown {
        stats.affected_devices = platform_devices.get(plat).map_or(0, BTreeSet::len);
        stats.residual_lines = platform_lines.get(plat).copied().unwrap_or(0);
    }

    (
        EpistemicImpactSummary {
            worst_verdict,
            critical_clusters,
            high_clusters,
            medium_clusters,
            low_clusters,
            total_impact_score,
        },
        platform_breakdown,
    )
}

struct ExtractedSubtree {
    skeleton_lines: Vec<String>,
    category: ResidualCategory,
    impact: ResidualImpact,
    severity: ResidualSeverity,
}

fn extract_residual_subtrees(
    residual: &hier_config_ir::ResidualConfig,
    platform: Option<Platform>,
    known_hostnames: &BTreeSet<String>,
) -> Vec<ExtractedSubtree> {
    let mut out = Vec::new();
    let Some(root_node) = residual.tree.get(residual.tree.root) else {
        return out;
    };

    for top_id in root_node.children.iter() {
        if residual.is_dormant_lineage(top_id) {
            continue;
        }
        let mut raw_lines: Vec<String> = Vec::new();
        let mut best_severity = ResidualSeverity::Low;
        let mut best_impact = ResidualImpact::Benign;
        let mut best_category = ResidualCategory::SystemOrManagement;
        let mut leaf_count = 0usize;

        collect_subtree_nodes(
            residual,
            top_id,
            0,
            &mut raw_lines,
            &mut leaf_count,
            &mut best_severity,
            &mut best_impact,
            &mut best_category,
        );

        if leaf_count == 0 || raw_lines.is_empty() {
            continue;
        }

        let skeleton_lines = anonymize_residual_subtree(&raw_lines, platform, known_hostnames);
        out.push(ExtractedSubtree {
            skeleton_lines,
            category: best_category,
            impact: best_impact,
            severity: best_severity,
        });
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn collect_subtree_nodes(
    residual: &hier_config_ir::ResidualConfig,
    node_id: hier_config_core::NodeId,
    depth: usize,
    raw_lines: &mut Vec<String>,
    leaf_count: &mut usize,
    best_severity: &mut ResidualSeverity,
    best_impact: &mut ResidualImpact,
    best_category: &mut ResidualCategory,
) {
    if residual.is_dormant_lineage(node_id) {
        return;
    }
    let Some(node) = residual.tree.get(node_id) else {
        return;
    };

    let indent = "  ".repeat(depth);
    raw_lines.push(format!("{indent}{}", node.text));

    if node.is_leaf() {
        *leaf_count += 1;
        let lineage = residual.tree.path(node_id);
        let (cat, imp, _) = classify_residual_lineage(&lineage);
        let sev = ResidualSeverity::from_ledger_classification(imp, cat);
        if sev > *best_severity || (*leaf_count == 1) {
            *best_severity = sev;
            *best_impact = imp;
            *best_category = cat;
        }
    } else {
        for child_id in node.children.iter() {
            collect_subtree_nodes(
                residual,
                child_id,
                depth + 1,
                raw_lines,
                leaf_count,
                best_severity,
                best_impact,
                best_category,
            );
        }
    }
}

fn scrub_placeholder_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let rest = &input[i..];
        if rest.starts_with(HMAC_TOKEN_PREFIX)
            || rest.starts_with(ENC_TOKEN_PREFIX)
            || rest.starts_with(VAULT_REF_PREFIX)
            || rest.starts_with("$HC_REDACTED$")
        {
            out.push_str(PLAIN_REDACTED_MARKER);
            while i < bytes.len()
                && !bytes[i].is_ascii_whitespace()
                && bytes[i] != b'"'
                && bytes[i] != b'\''
                && bytes[i] != b';'
            {
                i += 1;
            }
        } else {
            let ch = rest.chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn anonymize_directive_payload(trimmed: &str) -> Option<String> {
    let lower = trimmed.to_ascii_lowercase();

    // Hostname directives -> preserve keyword prefix + <DEVICE>
    for pfx in [
        "set system host-name ",
        "set hostname ",
        "host-name ",
        "hostname ",
        "sysname ",
    ] {
        if lower.starts_with(pfx) {
            let kw = trimmed[..pfx.len()].trim_end();
            let trailing = if trimmed.ends_with(';') { ";" } else { "" };
            return Some(format!("{kw} <DEVICE>{trailing}"));
        }
    }

    // Banner directives -> preserve `banner <kind>` + <STR>
    if lower.starts_with("banner ") {
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 3
            && parts[1]
                .chars()
                .all(|c| c.is_ascii_alphabetic() || c == '-')
        {
            return Some(format!("{} {} <STR>", parts[0], parts[1]));
        }
        return Some(format!("{} <STR>", parts[0]));
    }

    // Free-form text payload directives -> preserve keyword prefix + <STR>
    for pfx in [
        "description ",
        "remark ",
        "comment ",
        "set comments ",
        "set comment ",
        "set alias ",
        "set description ",
        "snmp-server location ",
        "snmp-server contact ",
        "location ",
        "contact ",
    ] {
        if lower.starts_with(pfx) {
            let kw = trimmed[..pfx.len()].trim_end();
            let trailing = if trimmed.ends_with(';') { ";" } else { "" };
            return Some(format!("{kw} <STR>{trailing}"));
        }
    }

    None
}

fn replace_quoted_strings(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' || ch == '\'' {
            let quote = ch;
            let start = i + 1;
            let mut end = start;
            while end < chars.len() {
                if chars[end] == '\\' && end + 1 < chars.len() {
                    end += 2;
                    continue;
                }
                if chars[end] == quote {
                    break;
                }
                end += 1;
            }
            if end < chars.len() {
                let inner: String = chars[start..end].iter().collect();
                if inner == PLAIN_REDACTED_MARKER {
                    out.push_str(PLAIN_REDACTED_MARKER);
                } else {
                    out.push_str("<STR>");
                }
                i = end + 1;
                continue;
            }
        }
        out.push(ch);
        i += 1;
    }

    out
}

fn split_token_punctuation(token: &str) -> (&str, &str, &str) {
    let mut start = 0usize;
    let mut end = token.len();
    let bytes = token.as_bytes();

    while start < end && matches!(bytes[start], b'(' | b'[' | b'{') {
        start += 1;
    }
    while end > start && matches!(bytes[end - 1], b';' | b',' | b')' | b']' | b'}') {
        end -= 1;
    }

    (&token[..start], &token[start..end], &token[end..])
}

fn is_already_placeholder(token: &str) -> bool {
    matches!(
        token,
        "<REDACTED>"
            | "<IPV4>"
            | "<IPV6>"
            | "<CIDR4>"
            | "<CIDR6>"
            | "<MAC>"
            | "<DEVICE>"
            | "<STR>"
            | "<HEX>"
            | "<B64>"
            | "<INT>"
    )
}

fn is_secret_introducing_keyword(lower: &str) -> bool {
    matches!(
        lower,
        "password"
            | "secret"
            | "community"
            | "pre-shared-key"
            | "preshared-key"
            | "shared-secret"
            | "authentication-key"
            | "auth-key"
            | "md5-key"
            | "key-string"
            | "passphrase"
            | "psksecret"
            | "private-key"
            | "key"
    )
}

fn is_secret_modifier_keyword(lower: &str) -> bool {
    matches!(
        lower,
        "0" | "5"
            | "6"
            | "7"
            | "8"
            | "9"
            | "md5"
            | "sha"
            | "sha1"
            | "sha256"
            | "sha512"
            | "aes"
            | "des"
            | "3des"
            | "encrypted"
            | "plaintext"
            | "ciphertext"
            | "clear"
            | "ascii-text"
            | "hex"
            | "enc"
            | "chain"
            | "type"
            | "ro"
            | "rw"
            | "view"
            | "group"
    )
}

fn anonymize_single_token(core: &str, core_lower: &str, lower_hostnames: &[String]) -> String {
    if is_already_placeholder(core) {
        return core.to_string();
    }

    // Check exact or FQDN hostname match first.
    for host in lower_hostnames {
        if core_lower == *host || core_lower.starts_with(&format!("{host}.")) {
            return "<DEVICE>".to_string();
        }
    }

    // IPv4 CIDR (a.b.c.d/len)
    if let Some((ip_part, prefix_part)) = core.split_once('/') {
        if ip_part.parse::<Ipv4Addr>().is_ok()
            && prefix_part.parse::<u8>().is_ok_and(|len| len <= 32)
        {
            return "<CIDR4>".to_string();
        }
        if ip_part.contains(':')
            && ip_part.parse::<Ipv6Addr>().is_ok()
            && prefix_part.parse::<u8>().is_ok_and(|len| len <= 128)
        {
            return "<CIDR6>".to_string();
        }
    }

    // IPv4 address
    if core.parse::<Ipv4Addr>().is_ok() {
        return "<IPV4>".to_string();
    }

    // MAC address (colon, hyphen, or Cisco dotted)
    if is_mac_address(core) {
        return "<MAC>".to_string();
    }

    // IPv6 address (with optional %zone)
    let v6_candidate = core.split('%').next().unwrap_or(core);
    if v6_candidate.contains(':') && v6_candidate.parse::<Ipv6Addr>().is_ok() {
        return "<IPV6>".to_string();
    }

    // BGP community / RD / RT (<ipv4>:<int> or <int>:<int>)
    if let Some((left, right)) = core.split_once(':') {
        if left.parse::<Ipv4Addr>().is_ok() && is_pure_digits(right) {
            return "<IPV4>:<INT>".to_string();
        }
        if is_pure_digits(left) && is_pure_digits(right) {
            return "<INT>:<INT>".to_string();
        }
    }

    // Pure integer (ASNs, VLAN IDs, metrics, timers, ports, sequence numbers)
    if is_pure_digits(core) {
        return "<INT>".to_string();
    }

    // Numeric range (<int>-<int>, e.g., VLAN ranges or port ranges)
    if let Some((left, right)) = core.split_once('-')
        && is_pure_digits(left)
        && is_pure_digits(right)
    {
        return "<INT>-<INT>".to_string();
    }

    // Long hex blob (0x... >= 8 hex chars or pure hex >= 16 chars)
    if is_long_hex_blob(core) {
        return "<HEX>".to_string();
    }

    // Long base64 blob (>= 20 chars with digits or +/=)
    if is_long_base64_blob(core) {
        return "<B64>".to_string();
    }

    // Embedded hostname substring scrubbing (for hostnames >= 3 chars).
    let mut scrubbed = core.to_string();
    for host in lower_hostnames {
        if host.len() >= 3 && scrubbed.to_ascii_lowercase().contains(host.as_str()) {
            scrubbed = replace_case_insensitive(&scrubbed, host, "<DEVICE>");
        }
    }
    if scrubbed != core {
        return scrubbed;
    }

    // Interface-name numeric slot/port normalization (preserves vendor prefix).
    if let Some(norm_iface) = normalize_interface_token(core) {
        return norm_iface;
    }

    core.to_string()
}

fn is_pure_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_mac_address(s: &str) -> bool {
    // aa:bb:cc:dd:ee:ff or aa-bb-cc-dd-ee-ff
    if s.len() == 17 {
        let sep = s.as_bytes()[2];
        if (sep == b':' || sep == b'-')
            && s.split(sep as char)
                .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
            && s.split(sep as char).count() == 6
        {
            return true;
        }
    }
    // Cisco dotted MAC: aabb.ccdd.eeff
    s.len() == 14
        && s.split('.').count() == 3
        && s.split('.')
            .all(|part| part.len() == 4 && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_long_hex_blob(s: &str) -> bool {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return hex.len() >= 8 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    if s.len() >= 16 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let has_digit = s.bytes().any(|b| b.is_ascii_digit());
        let has_alpha = s.bytes().any(|b| b.is_ascii_alphabetic());
        return has_digit && has_alpha;
    }
    false
}

fn is_long_base64_blob(s: &str) -> bool {
    if s.len() < 20 {
        return false;
    }
    // Exclude normal hyphenated or dotted CLI keywords (e.g. "maximum-prefix-limit").
    if s.contains('-') || s.contains('.') || s.contains(':') || s.contains('_') {
        return false;
    }
    let all_b64 = s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if !all_b64 {
        return false;
    }
    let has_digit_or_sym = s
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'='));
    let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
    has_digit_or_sym && (has_upper || has_lower)
}

fn normalize_interface_token(token: &str) -> Option<String> {
    const IFACE_PREFIXES: &[&str] = &[
        "gigabitethernet",
        "tengigabitethernet",
        "twentyfivegige",
        "fortygigabitethernet",
        "hundredgige",
        "fastethernet",
        "ethernet",
        "loopback",
        "vlan",
        "port-channel",
        "bundle-ether",
        "tunnel",
        "management",
        "mgmt",
        "ge-",
        "xe-",
        "et-",
        "ae",
        "lo",
        "irb.",
        "port",
    ];

    let lower = token.to_ascii_lowercase();
    let has_digit = token.bytes().any(|b| b.is_ascii_digit());
    if !has_digit {
        return None;
    }

    let matches_prefix = IFACE_PREFIXES.iter().any(|pfx| {
        lower.starts_with(pfx)
            && lower[pfx.len()..]
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_digit())
    });

    if !matches_prefix {
        return None;
    }

    let mut out = String::with_capacity(token.len() + 8);
    let mut in_digits = false;
    for ch in token.chars() {
        if ch.is_ascii_digit() {
            if !in_digits {
                out.push_str("<INT>");
                in_digits = true;
            }
        } else {
            in_digits = false;
            out.push(ch);
        }
    }
    Some(out)
}

fn replace_case_insensitive(haystack: &str, needle_lower: &str, replacement: &str) -> String {
    if needle_lower.is_empty() {
        return haystack.to_string();
    }
    let hay_lower = haystack.to_ascii_lowercase();
    let mut out = String::with_capacity(haystack.len());
    let mut cursor = 0usize;
    while let Some(pos) = hay_lower[cursor..].find(needle_lower) {
        let abs = cursor + pos;
        out.push_str(&haystack[cursor..abs]);
        out.push_str(replacement);
        cursor = abs + needle_lower.len();
    }
    out.push_str(&haystack[cursor..]);
    out
}

fn synthesize_cli_from_skeleton(skeleton: &str) -> String {
    let mut ipv4_octet = 1u8;
    let mut ipv6_host = 1u16;
    let mut out_lines: Vec<String> = Vec::new();

    for line in skeleton.lines() {
        let indent_len = line.len() - line.trim_start().len();
        let indent = &line[..indent_len];
        let body = &line[indent_len..];
        let mut tokens: Vec<String> = Vec::new();
        let mut prev_lower = String::new();

        for tok in body.split_whitespace() {
            let rendered = synthesize_cli_token(tok, &prev_lower, &mut ipv4_octet, &mut ipv6_host);
            prev_lower = tok.to_ascii_lowercase();
            tokens.push(rendered);
        }

        out_lines.push(format!("{indent}{}", tokens.join(" ")));
    }

    out_lines.join("\n")
}

fn synthesize_cli_token(
    tok: &str,
    prev_lower: &str,
    ipv4_octet: &mut u8,
    ipv6_host: &mut u16,
) -> String {
    let mut s = tok
        .replace("<MAC>", "00:00:5e:00:53:01")
        .replace("<DEVICE>", "synth-rtr-1")
        .replace("<STR>", "synthetic-label")
        .replace("<HEX>", "deadbeef00000001")
        .replace("<B64>", "c3ludGhldGljLXRva2Vu");

    if s.contains("<CIDR4>") {
        let rep = format!("192.0.2.{ipv4_octet}/30");
        *ipv4_octet = if *ipv4_octet >= 250 {
            1
        } else {
            *ipv4_octet + 4
        };
        s = s.replace("<CIDR4>", &rep);
    }
    if s.contains("<IPV4>") {
        let rep = format!("192.0.2.{ipv4_octet}");
        *ipv4_octet = if *ipv4_octet >= 254 {
            1
        } else {
            *ipv4_octet + 1
        };
        s = s.replace("<IPV4>", &rep);
    }
    if s.contains("<CIDR6>") {
        let rep = format!("2001:db8:{ipv6_host}::/64");
        *ipv6_host = ipv6_host.saturating_add(1);
        s = s.replace("<CIDR6>", &rep);
    }
    if s.contains("<IPV6>") {
        let rep = format!("2001:db8::{ipv6_host}");
        *ipv6_host = ipv6_host.saturating_add(1);
        s = s.replace("<IPV6>", &rep);
    }
    if s.contains("<INT>") {
        let is_asn_ctx = matches!(
            prev_lower,
            "bgp"
                | "remote-as"
                | "local-as"
                | "autonomous-system"
                | "as"
                | "peer-as"
                | "confederation"
        );
        let int_val = if is_asn_ctx {
            "65001"
        } else if s.contains('/') || s.starts_with("ge-") || s.starts_with("xe-") {
            "1"
        } else {
            "10"
        };
        s = s.replace("<INT>", int_val);
    }
    s
}

fn synthesize_scenario_json(
    cluster_id: &str,
    platform: &str,
    synthetic_cli: &str,
) -> serde_json::Value {
    let scenario_name = format!(
        "synthetic_residual_{}",
        cluster_id.replace([':', '-', ' '], "_")
    );
    serde_json::json!({
        "schema_version": 1,
        "name": scenario_name,
        "description": format!("Synthetic non-confidential reproducer skeleton for residual cluster {cluster_id} on {platform}."),
        "provenance": {
            "source": "synthetic_residual_bundle",
            "license": "Apache-2.0"
        },
        "devices": [
            {
                "name": "synth-rtr-1",
                "platform": platform,
                "config": format!("hostname synth-rtr-1\n{synthetic_cli}\n")
            }
        ],
        "layer1_edges": [],
        "checks": [
            {
                "question": "unknowns_ledger",
                "params": {},
                "expect": {
                    "row_count": 0
                }
            }
        ]
    })
}

fn find_ip_literals(text: &str, allow_rfc_doc_ranges: bool) -> Vec<String> {
    let mut leaks = Vec::new();
    for raw in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
            )
    }) {
        if raw.is_empty() {
            continue;
        }
        let candidate = raw.split('/').next().unwrap_or(raw);
        let candidate = candidate.split('%').next().unwrap_or(candidate);

        if let Ok(v4) = candidate.parse::<Ipv4Addr>() {
            if !(allow_rfc_doc_ranges && is_rfc5737_doc_v4(v4)) {
                leaks.push(raw.to_string());
            }
            continue;
        }

        // Also check <ipv4>:<int>
        if let Some((left, right)) = candidate.split_once(':')
            && let Ok(v4) = left.parse::<Ipv4Addr>()
            && is_pure_digits(right)
        {
            if !(allow_rfc_doc_ranges && is_rfc5737_doc_v4(v4)) {
                leaks.push(raw.to_string());
            }
            continue;
        }

        if candidate.contains(':')
            && let Ok(v6) = candidate.parse::<Ipv6Addr>()
            && !(allow_rfc_doc_ranges && is_rfc3849_doc_v6(v6))
        {
            leaks.push(raw.to_string());
        }
    }
    leaks
}

const fn is_rfc5737_doc_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
}

const fn is_rfc3849_doc_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    segs[0] == 0x2001 && segs[1] == 0x0db8
}

fn find_hostname_leaks(text: &str, lower_hostnames: &[String]) -> Vec<String> {
    let mut leaked = Vec::new();
    let lower_text = text.to_ascii_lowercase();
    let tokens: BTreeSet<&str> = lower_text
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.')
        .filter(|t| !t.is_empty())
        .collect();

    for host in lower_hostnames {
        let found = if host.len() >= 3 {
            tokens
                .iter()
                .any(|t| *t == host || t.contains(host.as_str()))
        } else {
            tokens.contains(host.as_str())
        };
        if found {
            leaked.push(host.clone());
        }
    }
    leaked
}

fn parse_platform(name: &str) -> Option<Platform> {
    match name.to_ascii_uppercase().as_str() {
        "ARISTA_EOS" => Some(Platform::AristaEos),
        "ARUBA_AOSCX" => Some(Platform::ArubaAoscx),
        "CISCO_IOS" => Some(Platform::CiscoIos),
        "CISCO_NXOS" => Some(Platform::CiscoNxos),
        "CISCO_XR" => Some(Platform::CiscoXr),
        "FORTINET_FORTIOS" => Some(Platform::FortinetFortios),
        "GENERIC" => Some(Platform::Generic),
        "HP_COMWARE5" => Some(Platform::HpComware5),
        "HP_PROCURVE" => Some(Platform::HpProcurve),
        "HUAWEI_VRP" => Some(Platform::HuaweiVrp),
        "JUNIPER_JUNOS" => Some(Platform::JuniperJunos),
        "NOKIA_SRL" => Some(Platform::NokiaSrl),
        "RUCKUS_FASTIRON" => Some(Platform::RuckusFastiron),
        "VYOS" => Some(Platform::Vyos),
        _ => None,
    }
}

fn fnv1a_64(input: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use hier_config_codecs::lower_tree;
    use hier_config_core::Tree;
    use hier_config_topology::NetworkSnapshot;

    fn snapshot_from_configs(items: &[(&str, Platform, &str)]) -> NetworkSnapshot {
        items
            .iter()
            .fold(NetworkSnapshot::new(), |snap, &(name, platform, cfg)| {
                let tree = Tree::from_str(platform, cfg).expect("config should parse cleanly");
                let model = lower_tree(&tree).expect("config should lower cleanly");
                snap.with_device(name, model)
            })
    }

    #[test]
    fn anonymizes_ips_cidrs_macs_hostnames_strings_blobs_and_secrets() {
        let mut hosts = BTreeSet::new();
        hosts.insert("core-rtr-01".to_string());

        let line1 = "  neighbor 10.20.30.40 remote-as 65123 password SuperSecretBgpPass!";
        let anon1 = anonymize_residual_line(line1, Some(Platform::CiscoIos), &hosts);
        assert!(anon1.starts_with("  neighbor <IPV4> remote-as <INT> password <REDACTED>"));
        assert!(!anon1.contains("10.20.30.40"));
        assert!(!anon1.contains("65123"));
        assert!(!anon1.contains("SuperSecretBgpPass"));

        let line2 = "  description Uplink to core-rtr-01 circuit #9988";
        let anon2 = anonymize_residual_line(line2, Some(Platform::CiscoIos), &hosts);
        assert_eq!(anon2, "  description <STR>");

        let line3 = "  ip route 172.16.10.0/24 2001:db8:abcd::1/64 aa:bb:cc:dd:ee:ff";
        let anon3 = anonymize_residual_line(line3, Some(Platform::CiscoIos), &hosts);
        assert_eq!(anon3, "  ip route <CIDR4> <CIDR6> <MAC>");

        let line4 = "  set peer-key $HC_HMAC$v1:0123456789abcdef0123456789abcdef";
        let anon4 = anonymize_residual_line(line4, Some(Platform::FortinetFortios), &hosts);
        assert!(!anon4.contains("$HC_HMAC$"));
        assert!(anon4.contains("<REDACTED>"));

        let line5 = "  custom-tlv 0xdeadbeef12345678 AbCdEfGhIjKlMnOpQrStUvWxYz012345==";
        let anon5 = anonymize_residual_line(line5, Some(Platform::Generic), &hosts);
        assert!(anon5.contains("<HEX>"), "got: {anon5}");
        assert!(anon5.contains("<B64>"), "got: {anon5}");

        let line6 = "  peer-group core-rtr-01-peers";
        let anon6 = anonymize_residual_line(line6, Some(Platform::AristaEos), &hosts);
        assert!(!anon6.to_ascii_lowercase().contains("core-rtr-01"));
        assert!(anon6.contains("<DEVICE>"));
    }

    #[test]
    fn preserves_subtree_indentation_hierarchy() {
        let hosts = BTreeSet::from(["edge-nyc-1".to_string()]);
        let lines = vec![
            "router lisp".to_string(),
            "  locator-set EDGE-NYC-1".to_string(),
            "    10.50.60.1 priority 10 weight 100".to_string(),
        ];
        let anon = anonymize_residual_subtree(&lines, Some(Platform::CiscoIos), &hosts);
        assert_eq!(
            anon,
            vec![
                "router lisp",
                "  locator-set <DEVICE>",
                "    <IPV4> priority <INT> weight <INT>",
            ]
        );
    }

    fn sample_multi_vendor_snapshot() -> NetworkSnapshot {
        let ios_a = "\
hostname prod-nyc-ios-01
snmp-server community CorpSecretSNMP RO
router lisp
  locator-set PROD-NYC-IOS-01
    10.99.1.1 priority 1 weight 100
ip wccp 61 redirect-list 101
";
        let ios_b = "\
hostname prod-sfo-ios-02
snmp-server community CorpSecretSNMP RO
router lisp
  locator-set PROD-SFO-IOS-02
    10.99.2.1 priority 1 weight 100
ip wccp 61 redirect-list 102
";
        let eos_a = "\
hostname prod-dal-eos-01
custom-telemetry-profile prod-dal-eos-01
  endpoint 10.88.1.5
  description Acme Corp Secret Datacenter Telemetry
";
        let junos_a = "\
set system host-name prod-lon-junos-01
set protocols lisp map-server 10.77.1.1 key SuperSecretJunosKey
";
        let fortios_a = "\
config system global
    set hostname prod-fra-fgt-01
    set alias \"Frankfurt Secret Firewall\"
end
config system custom-feature
    set remote-ip 10.66.1.1
    set token $HC_HMAC$v1:abcdef0123456789abcdef0123456789
end
";

        snapshot_from_configs(&[
            ("prod-nyc-ios-01", Platform::CiscoIos, ios_a),
            ("prod-sfo-ios-02", Platform::CiscoIos, ios_b),
            ("prod-dal-eos-01", Platform::AristaEos, eos_a),
            ("prod-lon-junos-01", Platform::JuniperJunos, junos_a),
            ("prod-fra-fgt-01", Platform::FortinetFortios, fortios_a),
        ])
    }

    fn assert_no_forbidden_strings(json_str: &str) {
        for forbidden in [
            "prod-nyc-ios-01",
            "prod-sfo-ios-02",
            "prod-dal-eos-01",
            "prod-lon-junos-01",
            "prod-fra-fgt-01",
            "10.99.1.1",
            "10.99.2.1",
            "10.88.1.5",
            "10.77.1.1",
            "10.66.1.1",
            "CorpSecretSNMP",
            "SuperSecretJunosKey",
            "Acme Corp Secret Datacenter",
            "Frankfurt Secret Firewall",
            "$HC_HMAC$",
            "$HC_ENC$",
        ] {
            assert!(
                !json_str.contains(forbidden),
                "exported bundle leaked forbidden string '{forbidden}'"
            );
        }
    }

    #[test]
    fn multi_vendor_clustering_pareto_ranking_and_strict_privacy_audit() {
        let snap = sample_multi_vendor_snapshot();
        let bundle = build_residual_agent_bundle(&snap, 25, None);
        assert_eq!(bundle.schema_version, 1);
        assert_eq!(bundle.total_devices_scanned, 5);
        assert!(
            bundle.privacy_audit.passed,
            "violations: {:?}",
            bundle.privacy_audit.violations
        );
        assert!(!bundle.clusters.is_empty());

        let original_hosts: BTreeSet<String> = snap.devices().keys().cloned().collect();
        verify_bundle_privacy(&bundle, &original_hosts).expect("bundle must pass privacy audit");
        assert_no_forbidden_strings(&serde_json::to_string(&bundle).expect("bundle serializes"));

        assert_pareto_and_reproducers(&bundle);

        let eos_only = ResidualAgentBundleQuestion::new()
            .with_platform("arista_eos")
            .with_top_n(5)
            .evaluate(&snap);
        assert_eq!(eos_only.total_devices_scanned, 1);
        assert!(!eos_only.clusters.is_empty());
        assert!(
            eos_only
                .clusters
                .iter()
                .all(|c| c.platform.eq_ignore_ascii_case("ARISTA_EOS"))
        );

        let table = ResidualAgentBundleQuestion::new().execute(&snap);
        assert_eq!(table.question(), "residualAgentBundle");
        assert_eq!(table.rows().len(), bundle.clusters.len());
    }

    fn assert_pareto_and_reproducers(bundle: &ResidualAgentBundle) {
        let first = &bundle.clusters[0];
        assert_eq!(first.severity, ResidualSeverity::Critical);
        assert_eq!(first.epistemic_weight, 10);
        assert_eq!(first.affected_devices, 2);
        assert_eq!(
            first.impact_score,
            first.epistemic_weight * (first.affected_devices as u64) * (first.line_count as u64)
        );
        for pair in bundle.clusters.windows(2) {
            assert!(pair[0].impact_score >= pair[1].impact_score);
        }
        for cluster in &bundle.clusters {
            assert_eq!(cluster.synthetic_scenario["schema_version"], 1);
            assert_eq!(
                cluster.synthetic_scenario["devices"][0]["name"],
                "synth-rtr-1"
            );
            assert_eq!(
                cluster.synthetic_scenario["devices"][0]["platform"],
                cluster.platform
            );
        }
    }

    #[test]
    fn privacy_audit_catches_injected_leaks() {
        let mut bundle = ResidualAgentBundle {
            schema_version: 1,
            total_devices_scanned: 1,
            devices_with_residuals: 1,
            total_residual_lines: 1,
            total_clusters: 1,
            top_n: 10,
            platform_filter: None,
            privacy_audit: BundlePrivacyAudit {
                passed: true,
                violations: Vec::new(),
                raw_secrets_found: 0,
                placeholder_tokens_found: 0,
                hostname_leaks_found: 0,
                ip_leaks_found: 0,
            },
            epistemic_summary: EpistemicImpactSummary {
                worst_verdict: EpistemicVerdict::Conditional,
                critical_clusters: 0,
                high_clusters: 1,
                medium_clusters: 0,
                low_clusters: 0,
                total_impact_score: 5,
            },
            platform_breakdown: BTreeMap::new(),
            clusters: vec![ResidualGrammarCluster {
                rank: 1,
                cluster_id: "cisco_ios:0000000000000001".to_string(),
                platform: "CISCO_IOS".to_string(),
                category: ResidualCategory::RoutingProtocol,
                impact: ResidualImpact::Affecting,
                severity: ResidualSeverity::High,
                epistemic_weight: 5,
                affected_devices: 1,
                occurrence_count: 1,
                line_count: 1,
                impact_score: 5,
                skeleton: "neighbor 10.1.2.3 password leaked-secret $HC_HMAC$v1:0123456789abcdef0123456789abcdef".to_string(),
                skeleton_lines: vec!["neighbor 10.1.2.3 password leaked-secret".to_string()],
                synthetic_cli: "hostname secret-corp-rtr".to_string(),
                synthetic_scenario: serde_json::json!({}),
            }],
            diagnostics_overlay: None,
        };
        let hosts = BTreeSet::from(["secret-corp-rtr".to_string()]);
        let err = verify_bundle_privacy(&bundle, &hosts)
            .expect_err("audit must reject raw IP, secret, hostname, and $HC_HMAC$ leaks");
        assert!(err.len() >= 3, "expected multiple violations, got: {err:?}");

        // Clean bundle passes.
        bundle.clusters[0].skeleton = "neighbor <IPV4> password <REDACTED>".to_string();
        bundle.clusters[0].skeleton_lines = vec!["neighbor <IPV4> password <REDACTED>".to_string()];
        bundle.clusters[0].synthetic_cli = "neighbor 192.0.2.1 password <REDACTED>".to_string();
        verify_bundle_privacy(&bundle, &hosts).expect("clean bundle should pass");
    }
}
