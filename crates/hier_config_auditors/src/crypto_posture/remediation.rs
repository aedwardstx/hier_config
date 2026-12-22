//! Peer-coordinated cryptographic remediation and rollback synthesis.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hier_config_core::Platform;
use hier_config_ir::NeutralDeviceConfig;
use hier_config_questions_core::answer::{AnswerTable, AnswerValue};
use hier_config_questions_core::{answer_columns, answer_row};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use crate::resiliency_security::FindingSeverity;

use super::audit::{
    collect_ipsec_endpoints, detect_weak_vpn_ciphers, detect_weak_vpn_hashes, tokenize_lower,
};
use super::remediation_protocols::{
    synthesize_fhrp_plans, synthesize_management_plans, synthesize_pki_plans,
    synthesize_routing_plans,
};
use super::{
    CryptoComplianceProfile, CryptoFinding, CryptoFindingKind, collect_device_cli_lineages,
};

// ===========================================================================
// 5. Peer-Coordinated Cryptographic Remediation & Rollback Synthesis
// ===========================================================================

/// Target vendor CLI syntax dialect for synthesized cryptographic remediation
/// and rollback scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoRemediationDialect {
    /// Cisco IOS / IOS-XE.
    CiscoIos,
    /// Cisco NX-OS.
    CiscoNxos,
    /// Arista EOS.
    AristaEos,
    /// Juniper Junos (`set` / `delete` commands).
    JuniperJunos,
    /// Cisco IOS-XR.
    CiscoXr,
    /// Fortinet `FortiOS` (`config` / `edit` / `set` / `unset` / `end`).
    FortinetFortios,
    /// Palo Alto Networks PAN-OS (`set` / `delete` CLI).
    PanOs,
    /// Structured vendor-neutral fallback for other dialects.
    Generic,
}

impl CryptoRemediationDialect {
    /// Canonical lowercase dialect identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CiscoIos => "cisco_ios",
            Self::CiscoNxos => "cisco_nxos",
            Self::AristaEos => "arista_eos",
            Self::JuniperJunos => "juniper_junos",
            Self::CiscoXr => "cisco_xr",
            Self::FortinetFortios => "fortinet_fortios",
            Self::PanOs => "pan_os",
            Self::Generic => "generic",
        }
    }

    /// Maps a [`Platform`] to the corresponding [`CryptoRemediationDialect`].
    #[must_use]
    pub const fn from_platform(platform: Platform) -> Self {
        match platform {
            Platform::CiscoIos => Self::CiscoIos,
            Platform::CiscoNxos => Self::CiscoNxos,
            Platform::AristaEos => Self::AristaEos,
            Platform::JuniperJunos => Self::JuniperJunos,
            Platform::CiscoXr => Self::CiscoXr,
            Platform::FortinetFortios => Self::FortinetFortios,
            Platform::ArubaAoscx
            | Platform::Generic
            | Platform::HpComware5
            | Platform::HpProcurve
            | Platform::HuaweiVrp
            | Platform::NokiaSrl
            | Platform::RuckusFastiron
            | Platform::Vyos => Self::Generic,
        }
    }
}

impl fmt::Display for CryptoRemediationDialect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Detects the best vendor CLI dialect for `dev` from its residual platform tag
/// and residual / raw configuration syntax signatures.
#[must_use]
pub fn detect_device_dialect(dev: &NeutralDeviceConfig) -> CryptoRemediationDialect {
    if let Some(platform) = dev.residual.source_platform {
        let mapped = CryptoRemediationDialect::from_platform(platform);
        if mapped != CryptoRemediationDialect::Generic {
            return mapped;
        }
    }

    let mut samples: Vec<String> = dev
        .residual
        .leaf_lineages()
        .into_iter()
        .map(|l| l.join(" ").to_ascii_lowercase())
        .collect();
    if let Some(raw) = dev
        .provenance
        .as_deref()
        .and_then(|p| p.raw_config.as_deref())
    {
        for line in raw.lines().take(64) {
            samples.push(line.trim().to_ascii_lowercase());
        }
    }

    for line in &samples {
        if line.starts_with("set network ike ")
            || line.starts_with("set network tunnel ")
            || line.starts_with("set deviceconfig ")
            || line.starts_with("set network profiles ")
            || line.contains("pan-os")
        {
            return CryptoRemediationDialect::PanOs;
        }
        if line.starts_with("set security ike ")
            || line.starts_with("set system services ")
            || line.starts_with("set protocols ")
        {
            return CryptoRemediationDialect::JuniperJunos;
        }
        if line.starts_with("config vpn ipsec ") || line.starts_with("config system global") {
            return CryptoRemediationDialect::FortinetFortios;
        }
        if line.starts_with("ssh server v2")
            || line.starts_with("router bgp ") && line.contains("neighbor-group")
        {
            return CryptoRemediationDialect::CiscoXr;
        }
        if line.starts_with("management api http-commands")
            || line.starts_with("management security")
        {
            return CryptoRemediationDialect::AristaEos;
        }
        if line.starts_with("feature ssh") || line.starts_with("feature telnet") {
            return CryptoRemediationDialect::CiscoNxos;
        }
        if line.starts_with("crypto isakmp ")
            || line.starts_with("crypto ikev2 ")
            || line.starts_with("crypto ipsec transform-set ")
            || line.starts_with("ip ssh version")
        {
            return CryptoRemediationDialect::CiscoIos;
        }
    }

    CryptoRemediationDialect::Generic
}

/// Coordination scope of a [`CryptoUpgradePlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoPlanCoordination {
    /// Local device hardening that does not require synchronizing a remote peer.
    SingleDevice,
    /// Multi-device synchronized transition across tunnel, link, routing, or FHRP peers.
    PeerCoordinated,
}

impl CryptoPlanCoordination {
    /// Canonical lowercase coordination identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleDevice => "single_device",
            Self::PeerCoordinated => "peer_coordinated",
        }
    }
}

/// Per-device forward remediation and inverse rollback CLI commands for one stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoDeviceStageCommands {
    /// Target device hostname.
    pub node: String,
    /// Synthesized vendor CLI dialect.
    pub dialect: CryptoRemediationDialect,
    /// Ordered CLI commands to apply this stage on `node`.
    pub remediation_commands: Vec<String>,
    /// Ordered CLI commands to cleanly invert this stage on `node`.
    pub rollback_commands: Vec<String>,
}

impl CryptoDeviceStageCommands {
    /// Renders `remediation_commands` as a newline-delimited CLI block.
    #[must_use]
    pub fn remediation_cli(&self) -> String {
        self.remediation_commands.join("\n")
    }

    /// Renders `rollback_commands` as a newline-delimited CLI block.
    #[must_use]
    pub fn rollback_cli(&self) -> String {
        self.rollback_commands.join("\n")
    }
}

/// Single ordered transition stage within a [`CryptoUpgradePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoRemediationStage {
    /// 1-based stage execution order (`1`, `2`, `3`, ...).
    pub stage_number: u8,
    /// Concise operator-facing stage summary.
    pub title: String,
    /// Explanation of why this stage is sequenced here (e.g., hitless coexistence).
    pub rationale: String,
    /// Operational verification check to confirm before advancing to the next stage.
    pub verification_check: String,
    /// Per-device CLI commands to execute during this stage.
    pub device_commands: Vec<CryptoDeviceStageCommands>,
}

/// Per-device CLI commands within a reverse-ordered [`CryptoRollbackStage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoDeviceRollbackCommands {
    /// Target device hostname.
    pub node: String,
    /// Synthesized vendor CLI dialect.
    pub dialect: CryptoRemediationDialect,
    /// Ordered CLI commands to invert the corresponding forward stage on `node`.
    pub commands: Vec<String>,
}

impl CryptoDeviceRollbackCommands {
    /// Renders `commands` as a newline-delimited CLI block.
    #[must_use]
    pub fn cli(&self) -> String {
        self.commands.join("\n")
    }
}

/// Single step in the reverse-ordered rollback sequence of a [`CryptoUpgradePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoRollbackStage {
    /// 1-based rollback execution step (`1` inverts the final forward stage).
    pub rollback_step: u8,
    /// Forward [`CryptoRemediationStage::stage_number`] inverted by this step.
    pub inverts_stage: u8,
    /// Human-readable rollback step title.
    pub title: String,
    /// Per-device rollback CLI commands.
    pub device_commands: Vec<CryptoDeviceRollbackCommands>,
}

/// Coordinated single-device or multi-peer cryptographic upgrade and rollback plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoUpgradePlan {
    /// Deterministic unique plan identifier (e.g. `"vpn-peer:r1:Tunnel0<->r2:Tunnel0"`).
    pub plan_id: String,
    /// Human-readable plan title.
    pub title: String,
    /// Cryptographic domain (`"vpn"`, `"management"`, `"routing"`, `"fhrp"`, or `"pki"`).
    pub domain: String,
    /// Single-device vs. peer-coordinated execution mode.
    pub coordination: CryptoPlanCoordination,
    /// Sorted list of participating device hostnames.
    pub nodes: Vec<String>,
    /// Sorted unique finding kinds addressed by this plan.
    pub finding_kinds: Vec<CryptoFindingKind>,
    /// Sorted unique scoped resources addressed by this plan.
    pub resources: Vec<String>,
    /// Highest severity among findings grouped into this plan.
    pub max_severity: FindingSeverity,
    /// Union of compliance profiles satisfied by completing this plan.
    pub compliance_profiles: Vec<CryptoComplianceProfile>,
    /// `true` when staged coexistence avoids dropping live tunnels/sessions mid-upgrade.
    pub hitless: bool,
    /// Ordered forward transition stages (`1..=N`).
    pub stages: Vec<CryptoRemediationStage>,
    /// Reverse-ordered rollback stages (`N..=1`) that cleanly invert `stages`.
    pub rollback_stages: Vec<CryptoRollbackStage>,
}

impl CryptoUpgradePlan {
    /// Returns all forward remediation CLI lines for `node` across `stages`, in order.
    #[must_use]
    pub fn remediation_lines_for_node(&self, node: &str) -> Vec<String> {
        let mut lines = Vec::new();
        for stage in &self.stages {
            for dev in &stage.device_commands {
                if dev.node == node {
                    lines.extend(dev.remediation_commands.iter().cloned());
                }
            }
        }
        lines
    }

    /// Returns all reverse-ordered rollback CLI lines for `node` across `rollback_stages`.
    #[must_use]
    pub fn rollback_lines_for_node(&self, node: &str) -> Vec<String> {
        let mut lines = Vec::new();
        for stage in &self.rollback_stages {
            for dev in &stage.device_commands {
                if dev.node == node {
                    lines.extend(dev.commands.iter().cloned());
                }
            }
        }
        lines
    }

    /// Renders a complete multi-stage forward remediation script for `node`.
    #[must_use]
    pub fn remediation_script_for_node(&self, node: &str) -> String {
        self.remediation_lines_for_node(node).join("\n")
    }

    /// Renders a complete reverse-ordered rollback script for `node`.
    #[must_use]
    pub fn rollback_script_for_node(&self, node: &str) -> String {
        self.rollback_lines_for_node(node).join("\n")
    }
}

/// Complete fleet-wide cryptographic remediation and rollback synthesis output.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoRemediationPlan {
    /// Deterministically ordered upgrade plans (peer-coordinated and single-device).
    pub plans: Vec<CryptoUpgradePlan>,
    /// Total number of synthesized upgrade plans.
    pub total_plans: usize,
    /// Number of multi-device peer-coordinated plans.
    pub peer_coordinated_plans: usize,
    /// Number of single-device hardening/rotation plans.
    pub single_device_plans: usize,
    /// Sorted list of all devices touched by at least one plan.
    pub affected_nodes: Vec<String>,
    /// Aggregated forward remediation CLI commands per device across all plans.
    pub per_node_remediation: BTreeMap<String, Vec<String>>,
    /// Aggregated reverse-ordered rollback CLI commands per device across all plans.
    pub per_node_rollback: BTreeMap<String, Vec<String>>,
}

impl CryptoRemediationPlan {
    /// Returns `true` when zero upgrade plans were synthesized.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.plans.is_empty()
    }

    /// Finds the first synthesized plan addressing `finding`, if any.
    #[must_use]
    pub fn find_plan_for_finding(&self, finding: &CryptoFinding) -> Option<&CryptoUpgradePlan> {
        self.plans.iter().find(|p| {
            p.domain == finding.domain
                && p.nodes.iter().any(|n| n == &finding.node)
                && p.finding_kinds.contains(&finding.kind)
                && (p.resources.is_empty()
                    || p.resources.iter().any(|r| r == &finding.resource)
                    || p.coordination == CryptoPlanCoordination::PeerCoordinated)
        })
    }

    /// Formats this [`CryptoRemediationPlan`] as a deterministic [`AnswerTable`].
    #[must_use]
    pub fn to_answer_table(&self) -> AnswerTable {
        let mut table = AnswerTable::new(
            "crypto_remediation_plan",
            answer_columns! {
                "plan_id": Str,
                "title": Str,
                "domain": Str,
                "coordination": Str,
                "nodes": List,
                "max_severity": Str,
                "hitless": Bool,
                "stage_count": Int,
                "finding_kinds": List,
                "compliance_profiles": List,
                "stages": List,
                "rollback_stages": List,
            },
        );
        for plan in &self.plans {
            let nodes_val: Vec<AnswerValue> = plan
                .nodes
                .iter()
                .map(|n| AnswerValue::String(n.clone()))
                .collect();
            let kinds_val: Vec<AnswerValue> = plan
                .finding_kinds
                .iter()
                .map(|k| AnswerValue::String(k.as_str().to_string()))
                .collect();
            let profiles_val: Vec<AnswerValue> = plan
                .compliance_profiles
                .iter()
                .map(|p| AnswerValue::String(p.as_str().to_string()))
                .collect();
            let stages_val: Vec<AnswerValue> = plan
                .stages
                .iter()
                .map(remediation_stage_to_answer_value)
                .collect();
            let rollback_val: Vec<AnswerValue> = plan
                .rollback_stages
                .iter()
                .map(rollback_stage_to_answer_value)
                .collect();

            table.push_row(answer_row! {
                "plan_id" => plan.plan_id.clone(),
                "title" => plan.title.clone(),
                "domain" => plan.domain.clone(),
                "coordination" => plan.coordination.as_str(),
                "nodes" => AnswerValue::List(nodes_val),
                "max_severity" => plan.max_severity.as_str(),
                "hitless" => plan.hitless,
                "stage_count" => u64::try_from(plan.stages.len()).unwrap_or(0),
                "finding_kinds" => AnswerValue::List(kinds_val),
                "compliance_profiles" => AnswerValue::List(profiles_val),
                "stages" => AnswerValue::List(stages_val),
                "rollback_stages" => AnswerValue::List(rollback_val),
            });
        }
        table
    }
}

fn remediation_stage_to_answer_value(stage: &CryptoRemediationStage) -> AnswerValue {
    let mut map = BTreeMap::new();
    map.insert(
        "stage_number".to_string(),
        AnswerValue::UInt(u64::from(stage.stage_number)),
    );
    map.insert(
        "title".to_string(),
        AnswerValue::String(stage.title.clone()),
    );
    map.insert(
        "rationale".to_string(),
        AnswerValue::String(stage.rationale.clone()),
    );
    map.insert(
        "verification_check".to_string(),
        AnswerValue::String(stage.verification_check.clone()),
    );
    let devices: Vec<AnswerValue> = stage
        .device_commands
        .iter()
        .map(|d| {
            let mut dm = BTreeMap::new();
            dm.insert("node".to_string(), AnswerValue::String(d.node.clone()));
            dm.insert(
                "dialect".to_string(),
                AnswerValue::String(d.dialect.as_str().to_string()),
            );
            dm.insert(
                "remediation_commands".to_string(),
                AnswerValue::List(
                    d.remediation_commands
                        .iter()
                        .map(|c| AnswerValue::String(c.clone()))
                        .collect(),
                ),
            );
            dm.insert(
                "rollback_commands".to_string(),
                AnswerValue::List(
                    d.rollback_commands
                        .iter()
                        .map(|c| AnswerValue::String(c.clone()))
                        .collect(),
                ),
            );
            AnswerValue::Map(dm)
        })
        .collect();
    map.insert("device_commands".to_string(), AnswerValue::List(devices));
    AnswerValue::Map(map)
}

fn rollback_stage_to_answer_value(stage: &CryptoRollbackStage) -> AnswerValue {
    let mut map = BTreeMap::new();
    map.insert(
        "rollback_step".to_string(),
        AnswerValue::UInt(u64::from(stage.rollback_step)),
    );
    map.insert(
        "inverts_stage".to_string(),
        AnswerValue::UInt(u64::from(stage.inverts_stage)),
    );
    map.insert(
        "title".to_string(),
        AnswerValue::String(stage.title.clone()),
    );
    let devices: Vec<AnswerValue> = stage
        .device_commands
        .iter()
        .map(|d| {
            let mut dm = BTreeMap::new();
            dm.insert("node".to_string(), AnswerValue::String(d.node.clone()));
            dm.insert(
                "dialect".to_string(),
                AnswerValue::String(d.dialect.as_str().to_string()),
            );
            dm.insert(
                "commands".to_string(),
                AnswerValue::List(
                    d.commands
                        .iter()
                        .map(|c| AnswerValue::String(c.clone()))
                        .collect(),
                ),
            );
            AnswerValue::Map(dm)
        })
        .collect();
    map.insert("device_commands".to_string(), AnswerValue::List(devices));
    AnswerValue::Map(map)
}

/// Combined structured output of [`CryptoPostureQuestion::execute_result`],
/// pairing all cryptographic hygiene findings with their synthesized
/// peer-coordinated and single-device upgrade & rollback plans.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoPostureResult {
    /// Deterministically sorted and deduplicated cryptographic hygiene findings.
    pub findings: Vec<CryptoFinding>,
    /// Synthesized multi-stage upgrade and reverse-ordered rollback plans.
    pub remediation_plan: CryptoRemediationPlan,
}

pub(super) fn build_rollback_stages(stages: &[CryptoRemediationStage]) -> Vec<CryptoRollbackStage> {
    stages
        .iter()
        .rev()
        .enumerate()
        .map(|(idx, stage)| {
            let step = u8::try_from(idx + 1).unwrap_or(u8::MAX);
            let device_commands = stage
                .device_commands
                .iter()
                .map(|dc| CryptoDeviceRollbackCommands {
                    node: dc.node.clone(),
                    dialect: dc.dialect,
                    commands: dc.rollback_commands.clone(),
                })
                .collect();
            CryptoRollbackStage {
                rollback_step: step,
                inverts_stage: stage.stage_number,
                title: format!(
                    "Rollback step {step} (inverts Stage {}): {}",
                    stage.stage_number, stage.title
                ),
                device_commands,
            }
        })
        .collect()
}

pub(super) fn summarize_findings_meta(
    findings: &[&CryptoFinding],
) -> (
    Vec<CryptoFindingKind>,
    Vec<String>,
    FindingSeverity,
    Vec<CryptoComplianceProfile>,
) {
    let mut kinds = BTreeSet::new();
    let mut resources = BTreeSet::new();
    let mut profiles = BTreeSet::new();
    let mut max_sev = FindingSeverity::Low;
    for f in findings {
        kinds.insert(f.kind);
        resources.insert(f.resource.clone());
        profiles.extend(f.compliance_profiles.iter().copied());
        if (f.severity as u8) < (max_sev as u8) {
            max_sev = f.severity;
        }
    }
    (
        kinds.into_iter().collect(),
        resources.into_iter().collect(),
        max_sev,
        profiles.into_iter().collect(),
    )
}

pub(super) fn device_dialect(snapshot: &NetworkSnapshot, node: &str) -> CryptoRemediationDialect {
    snapshot
        .device(node)
        .map_or(CryptoRemediationDialect::Generic, detect_device_dialect)
}

/// Synthesizes coordinated single-device and peer-paired cryptographic upgrade
/// and reverse-ordered rollback plans from `findings` and `snapshot`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn synthesize_crypto_remediation_plan(
    snapshot: &NetworkSnapshot,
    findings: &[CryptoFinding],
) -> CryptoRemediationPlan {
    if findings.is_empty() {
        return CryptoRemediationPlan::default();
    }

    let mut plans = Vec::new();
    let mut covered_vpn_nodes: BTreeSet<String> = BTreeSet::new();

    // 1. Peer-coordinated VPN / IKE / IPsec tunnel upgrades
    synthesize_vpn_plans(snapshot, findings, &mut covered_vpn_nodes, &mut plans);

    // 2. MACsec cipher upgrades (peer-coordinated when multiple nodes flagged)
    synthesize_macsec_plans(snapshot, findings, &mut plans);

    // 3. Peer-coordinated routing authentication upgrades (BGP TCP-AO, OSPF/IS-IS/EIGRP SHA-256)
    synthesize_routing_plans(snapshot, findings, &mut plans);

    // 4. Peer-coordinated FHRP authentication upgrades (HSRP/VRRP SHA-256 key-chain)
    synthesize_fhrp_plans(snapshot, findings, &mut plans);

    // 5. Single-device management plane hardening (SSH, Telnet/HTTP, SNMP, TLS)
    synthesize_management_plans(snapshot, findings, &mut plans);

    // 6. Single-device X.509 certificate rotation plans
    synthesize_pki_plans(snapshot, findings, &mut plans);

    plans.sort_by(|a, b| {
        (a.max_severity as u8)
            .cmp(&(b.max_severity as u8))
            .then_with(|| a.plan_id.cmp(&b.plan_id))
    });

    let mut affected_nodes_set = BTreeSet::new();
    let mut per_node_remediation: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut per_node_rollback: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for plan in &plans {
        for node in &plan.nodes {
            affected_nodes_set.insert(node.clone());
            let rem = plan.remediation_lines_for_node(node);
            if !rem.is_empty() {
                per_node_remediation
                    .entry(node.clone())
                    .or_default()
                    .extend(rem);
            }
        }
    }
    // Reverse plan order for fleet-wide rollback aggregation so the last applied
    // plan is rolled back first.
    for plan in plans.iter().rev() {
        for node in &plan.nodes {
            let rb = plan.rollback_lines_for_node(node);
            if !rb.is_empty() {
                per_node_rollback
                    .entry(node.clone())
                    .or_default()
                    .extend(rb);
            }
        }
    }

    let total_plans = plans.len();
    let peer_coordinated_plans = plans
        .iter()
        .filter(|p| p.coordination == CryptoPlanCoordination::PeerCoordinated)
        .count();
    let single_device_plans = total_plans - peer_coordinated_plans;

    CryptoRemediationPlan {
        plans,
        total_plans,
        peer_coordinated_plans,
        single_device_plans,
        affected_nodes: affected_nodes_set.into_iter().collect(),
        per_node_remediation,
        per_node_rollback,
    }
}

const fn is_vpn_ipsec_finding(kind: CryptoFindingKind) -> bool {
    matches!(
        kind,
        CryptoFindingKind::IkeV1Enabled
            | CryptoFindingKind::WeakVpnCipher
            | CryptoFindingKind::WeakVpnHash
            | CryptoFindingKind::WeakDhGroup
            | CryptoFindingKind::AsymmetricVpnTransform
    )
}

#[derive(Debug, Default)]
struct LegacyVpnContext {
    isakmp_policies: Vec<String>,
    transform_sets: Vec<String>,
    profile: Option<String>,
}

fn collect_legacy_vpn_context(
    snapshot: &NetworkSnapshot,
    node: &str,
    profile_hint: Option<&str>,
) -> LegacyVpnContext {
    let mut ctx = LegacyVpnContext {
        profile: profile_hint.map(ToString::to_string),
        ..LegacyVpnContext::default()
    };
    let Some(dev) = snapshot.device(node) else {
        return ctx;
    };
    let mut seen_isakmp = BTreeSet::new();
    let mut seen_ts = BTreeSet::new();
    for lineage in collect_device_cli_lineages(dev) {
        let header = lineage.first().map_or("", String::as_str).trim();
        let lower = header.to_ascii_lowercase();
        if lower.starts_with("crypto isakmp policy ") && seen_isakmp.insert(header.to_string()) {
            ctx.isakmp_policies.push(header.to_string());
        } else if lower.starts_with("crypto ipsec transform-set ") {
            let tokens = tokenize_lower(&lineage.join(" "));
            let is_weak = !detect_weak_vpn_ciphers(&tokens).is_empty()
                || !detect_weak_vpn_hashes(&tokens).is_empty();
            if is_weak && seen_ts.insert(header.to_string()) {
                ctx.transform_sets.push(header.to_string());
            }
        }
    }
    ctx
}

#[allow(clippy::too_many_lines)]
fn synthesize_vpn_plans(
    snapshot: &NetworkSnapshot,
    findings: &[CryptoFinding],
    covered_vpn_nodes: &mut BTreeSet<String>,
    out: &mut Vec<CryptoUpgradePlan>,
) {
    let vpn_findings: Vec<&CryptoFinding> = findings
        .iter()
        .filter(|f| f.domain == "vpn" && is_vpn_ipsec_finding(f.kind))
        .collect();
    if vpn_findings.is_empty() {
        return;
    }

    let endpoints = collect_ipsec_endpoints(snapshot);
    let mut paired_keys: BTreeSet<(String, String, String, String)> = BTreeSet::new();

    for a in &endpoints {
        for b in &endpoints {
            if a.node == b.node || a.source_ip != b.dest_ip || a.dest_ip != b.source_ip {
                continue;
            }
            let (left, right) = if (a.node, a.iface) <= (b.node, b.iface) {
                (a, b)
            } else {
                (b, a)
            };
            let pair_key = (
                left.node.to_string(),
                left.iface.to_string(),
                right.node.to_string(),
                right.iface.to_string(),
            );
            if !paired_keys.insert(pair_key) {
                continue;
            }

            let pair_findings: Vec<&CryptoFinding> = vpn_findings
                .iter()
                .copied()
                .filter(|f| f.node == left.node || f.node == right.node)
                .collect();
            if pair_findings.is_empty() {
                continue;
            }

            covered_vpn_nodes.insert(left.node.to_string());
            covered_vpn_nodes.insert(right.node.to_string());

            let left_dialect = device_dialect(snapshot, left.node);
            let right_dialect = device_dialect(snapshot, right.node);
            let left_ctx = collect_legacy_vpn_context(snapshot, left.node, left.profile);
            let right_ctx = collect_legacy_vpn_context(snapshot, right.node, right.profile);

            let (l_s1_rem, l_s1_rb) = vpn_stage1_add_strong(left_dialect, left.iface);
            let (r_s1_rem, r_s1_rb) = vpn_stage1_add_strong(right_dialect, right.iface);

            let (l_s2_rem, l_s2_rb) =
                vpn_stage2_cutover(left_dialect, left.iface, left_ctx.profile.as_deref());
            let (r_s2_rem, r_s2_rb) =
                vpn_stage2_cutover(right_dialect, right.iface, right_ctx.profile.as_deref());

            let (l_s3_rem, l_s3_rb) = vpn_stage3_remove_legacy(left_dialect, &left_ctx);
            let (r_s3_rem, r_s3_rb) = vpn_stage3_remove_legacy(right_dialect, &right_ctx);

            let mut stages = vec![
                CryptoRemediationStage {
                    stage_number: 1,
                    title: "Add strong IKEv2 / AES-256-GCM / SHA-384 / DH-20 proposal alongside legacy on both peers".to_string(),
                    rationale: "Coexistence staging introduces strong IKEv2 and ESP AES-256-GCM proposals on both tunnel peers without tearing down the active legacy SA.".to_string(),
                    verification_check: format!(
                        "Verify HCFG_IKEV2_PROP and HCFG_IPSEC_TS are staged on {} and {} while existing tunnel {}<->{} remains UP",
                        left.node, right.node, left.iface, right.iface
                    ),
                    device_commands: vec![
                        CryptoDeviceStageCommands {
                            node: left.node.to_string(),
                            dialect: left_dialect,
                            remediation_commands: l_s1_rem,
                            rollback_commands: l_s1_rb,
                        },
                        CryptoDeviceStageCommands {
                            node: right.node.to_string(),
                            dialect: right_dialect,
                            remediation_commands: r_s1_rem,
                            rollback_commands: r_s1_rb,
                        },
                    ],
                },
                CryptoRemediationStage {
                    stage_number: 2,
                    title: "Cutover tunnel interfaces to strong IKEv2 / AES-256-GCM profile on both peers".to_string(),
                    rationale: "Rebinding both reciprocal tunnel endpoints together transitions negotiation to IKEv2 + AES-256-GCM + PFS DH-20 while retaining legacy definitions for instant rollback.".to_string(),
                    verification_check: format!(
                        "Verify IKEv2 SA and ESP AES-256-GCM security associations are ACTIVE between {}[{}] and {}[{}]",
                        left.node, left.iface, right.node, right.iface
                    ),
                    device_commands: vec![
                        CryptoDeviceStageCommands {
                            node: left.node.to_string(),
                            dialect: left_dialect,
                            remediation_commands: l_s2_rem,
                            rollback_commands: l_s2_rb,
                        },
                        CryptoDeviceStageCommands {
                            node: right.node.to_string(),
                            dialect: right_dialect,
                            remediation_commands: r_s2_rem,
                            rollback_commands: r_s2_rb,
                        },
                    ],
                },
            ];

            let mut s3_devices = Vec::new();
            if !l_s3_rem.is_empty() {
                s3_devices.push(CryptoDeviceStageCommands {
                    node: left.node.to_string(),
                    dialect: left_dialect,
                    remediation_commands: l_s3_rem,
                    rollback_commands: l_s3_rb,
                });
            }
            if !r_s3_rem.is_empty() {
                s3_devices.push(CryptoDeviceStageCommands {
                    node: right.node.to_string(),
                    dialect: right_dialect,
                    remediation_commands: r_s3_rem,
                    rollback_commands: r_s3_rb,
                });
            }
            if !s3_devices.is_empty() {
                stages.push(CryptoRemediationStage {
                    stage_number: 3,
                    title: "Remove weak legacy IKEv1 / DES / 3DES / MD5 / SHA-1 / weak DH proposals"
                        .to_string(),
                    rationale: "Decommissions legacy weak proposals only after strong IKEv2 SAs are verified UP, preventing downgrade attacks.".to_string(),
                    verification_check: format!(
                        "Verify zero IKEv1/weak SAs remain and tunnel {}[{}]<->{}[{}] passes traffic cleanly",
                        left.node, left.iface, right.node, right.iface
                    ),
                    device_commands: s3_devices,
                });
            }

            let rollback_stages = build_rollback_stages(&stages);
            let (finding_kinds, resources, max_severity, compliance_profiles) =
                summarize_findings_meta(&pair_findings);
            let mut nodes = vec![left.node.to_string(), right.node.to_string()];
            nodes.sort();
            nodes.dedup();

            out.push(CryptoUpgradePlan {
                plan_id: format!(
                    "vpn-peer:{}:{}<->{}:{}",
                    left.node, left.iface, right.node, right.iface
                ),
                title: format!(
                    "Peer-coordinated IKEv2/IPsec upgrade for {}[{}] <-> {}[{}]",
                    left.node, left.iface, right.node, right.iface
                ),
                domain: "vpn".to_string(),
                coordination: CryptoPlanCoordination::PeerCoordinated,
                nodes,
                finding_kinds,
                resources,
                max_severity,
                compliance_profiles,
                hitless: true,
                stages,
                rollback_stages,
            });
        }
    }

    // Standalone VPN findings on devices without a modeled reciprocal peer
    let mut by_node: BTreeMap<String, Vec<&CryptoFinding>> = BTreeMap::new();
    for f in vpn_findings {
        if !covered_vpn_nodes.contains(&f.node) {
            by_node.entry(f.node.clone()).or_default().push(f);
        }
    }
    for (node, node_findings) in by_node {
        let dialect = device_dialect(snapshot, &node);
        let ctx = collect_legacy_vpn_context(snapshot, &node, None);
        let iface = "Tunnel0";
        let (s1_rem, s1_rb) = vpn_stage1_add_strong(dialect, iface);
        let (s2_rem, s2_rb) = vpn_stage2_cutover(dialect, iface, ctx.profile.as_deref());
        let (s3_rem, s3_rb) = vpn_stage3_remove_legacy(dialect, &ctx);

        let mut stages = vec![
            CryptoRemediationStage {
                stage_number: 1,
                title: "Add strong IKEv2 / AES-256-GCM proposal alongside legacy".to_string(),
                rationale: "Stages strong IKEv2/IPsec proposals alongside existing config so remote peer can match before cutover.".to_string(),
                verification_check: format!("Verify HCFG_IKEV2_PROP and HCFG_IPSEC_TS are configured on {node}"),
                device_commands: vec![CryptoDeviceStageCommands {
                    node: node.clone(),
                    dialect,
                    remediation_commands: s1_rem,
                    rollback_commands: s1_rb,
                }],
            },
            CryptoRemediationStage {
                stage_number: 2,
                title: "Cutover tunnel protection to strong IKEv2 / AES-256-GCM profile".to_string(),
                rationale: "Switches local endpoint to strong IKEv2/IPsec profile once remote peer has staged matching proposal.".to_string(),
                verification_check: format!("Verify IKEv2 SA and AES-256-GCM ESP SA are UP on {node}"),
                device_commands: vec![CryptoDeviceStageCommands {
                    node: node.clone(),
                    dialect,
                    remediation_commands: s2_rem,
                    rollback_commands: s2_rb,
                }],
            },
        ];
        if !s3_rem.is_empty() {
            stages.push(CryptoRemediationStage {
                stage_number: 3,
                title: "Remove legacy IKEv1 / weak IPsec transform-set proposals".to_string(),
                rationale: "Removes deprecated proposals after confirming strong SA stability."
                    .to_string(),
                verification_check: format!(
                    "Verify no legacy IKEv1/weak transforms remain on {node}"
                ),
                device_commands: vec![CryptoDeviceStageCommands {
                    node: node.clone(),
                    dialect,
                    remediation_commands: s3_rem,
                    rollback_commands: s3_rb,
                }],
            });
        }

        let rollback_stages = build_rollback_stages(&stages);
        let (finding_kinds, resources, max_severity, compliance_profiles) =
            summarize_findings_meta(&node_findings);
        out.push(CryptoUpgradePlan {
            plan_id: format!("vpn:{node}:ipsec-upgrade"),
            title: format!("Staged IKEv2/IPsec cryptographic upgrade on {node}"),
            domain: "vpn".to_string(),
            coordination: CryptoPlanCoordination::SingleDevice,
            nodes: vec![node],
            finding_kinds,
            resources,
            max_severity,
            compliance_profiles,
            hitless: true,
            stages,
            rollback_stages,
        });
    }
}

#[allow(clippy::too_many_lines)]
fn vpn_stage1_add_strong(
    dialect: CryptoRemediationDialect,
    iface: &str,
) -> (Vec<String>, Vec<String>) {
    match dialect {
        CryptoRemediationDialect::CiscoIos | CryptoRemediationDialect::CiscoNxos => (
            vec![
                "crypto ikev2 proposal HCFG_IKEV2_PROP".to_string(),
                "  encryption aes-gcm-256".to_string(),
                "  prf sha384".to_string(),
                "  group 20".to_string(),
                "crypto ikev2 policy HCFG_IKEV2_POL".to_string(),
                "  proposal HCFG_IKEV2_PROP".to_string(),
                "crypto ipsec transform-set HCFG_IPSEC_TS esp-gcm 256".to_string(),
                "crypto ipsec profile HCFG_MODERN_IPSEC".to_string(),
                "  set transform-set HCFG_IPSEC_TS".to_string(),
                "  set pfs group20".to_string(),
            ],
            vec![
                "no crypto ipsec profile HCFG_MODERN_IPSEC".to_string(),
                "no crypto ipsec transform-set HCFG_IPSEC_TS".to_string(),
                "no crypto ikev2 policy HCFG_IKEV2_POL".to_string(),
                "no crypto ikev2 proposal HCFG_IKEV2_PROP".to_string(),
            ],
        ),
        CryptoRemediationDialect::CiscoXr => (
            vec![
                "crypto ikev2 proposal HCFG_IKEV2_PROP".to_string(),
                "  encryption aes-gcm-256".to_string(),
                "  prf sha384".to_string(),
                "  group 20".to_string(),
                "crypto ipsec transform-set HCFG_IPSEC_TS".to_string(),
                "  transform esp-aes-gcm-256".to_string(),
                "crypto ipsec profile HCFG_MODERN_IPSEC".to_string(),
                "  set transform-set HCFG_IPSEC_TS".to_string(),
                "  set pfs group20".to_string(),
            ],
            vec![
                "no crypto ipsec profile HCFG_MODERN_IPSEC".to_string(),
                "no crypto ipsec transform-set HCFG_IPSEC_TS".to_string(),
                "no crypto ikev2 proposal HCFG_IKEV2_PROP".to_string(),
            ],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                "ip security".to_string(),
                "  ike policy HCFG_IKEV2_POL".to_string(),
                "    ike-lifetime 8".to_string(),
                "    encryption aes256".to_string(),
                "    integrity sha256".to_string(),
                "    dh-group 20".to_string(),
                "  sa policy HCFG_SA_POL".to_string(),
                "    esp encryption aes256gcm256".to_string(),
                "    pfs dh-group 20".to_string(),
                "  profile HCFG_MODERN_IPSEC".to_string(),
                "    ike-policy HCFG_IKEV2_POL".to_string(),
                "    sa-policy HCFG_SA_POL".to_string(),
            ],
            vec![
                "ip security".to_string(),
                "  no profile HCFG_MODERN_IPSEC".to_string(),
                "  no sa policy HCFG_SA_POL".to_string(),
                "  no ike policy HCFG_IKEV2_POL".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![
                "set security ike proposal HCFG_IKEV2_PROP authentication-method pre-shared-keys".to_string(),
                "set security ike proposal HCFG_IKEV2_PROP dh-group group20".to_string(),
                "set security ike proposal HCFG_IKEV2_PROP encryption-algorithm aes-256-gcm".to_string(),
                "set security ike policy HCFG_IKEV2_POL proposals HCFG_IKEV2_PROP".to_string(),
                "set security ipsec proposal HCFG_IPSEC_PROP protocol esp".to_string(),
                "set security ipsec proposal HCFG_IPSEC_PROP encryption-algorithm aes-256-gcm".to_string(),
                "set security ipsec policy HCFG_MODERN_IPSEC perfect-forward-secrecy keys group20".to_string(),
                "set security ipsec policy HCFG_MODERN_IPSEC proposals HCFG_IPSEC_PROP".to_string(),
            ],
            vec![
                "delete security ipsec policy HCFG_MODERN_IPSEC".to_string(),
                "delete security ipsec proposal HCFG_IPSEC_PROP".to_string(),
                "delete security ike policy HCFG_IKEV2_POL".to_string(),
                "delete security ike proposal HCFG_IKEV2_PROP".to_string(),
            ],
        ),
        CryptoRemediationDialect::FortinetFortios => (
            vec![
                "config vpn ipsec phase1-interface".to_string(),
                format!("  edit \"{iface}\""),
                "    set ike-version 2".to_string(),
                "    set proposal aes256gcm-prfsha384 aes256-sha256".to_string(),
                "    set dhgrp 20 14".to_string(),
                "  next".to_string(),
                "end".to_string(),
            ],
            vec![
                "config vpn ipsec phase1-interface".to_string(),
                format!("  edit \"{iface}\""),
                "    unset proposal".to_string(),
                "    unset dhgrp".to_string(),
                "  next".to_string(),
                "end".to_string(),
            ],
        ),
        CryptoRemediationDialect::PanOs => (
            vec![
                "set network ike crypto-profiles ike-crypto-profiles HCFG_IKEV2_PROP encryption aes-256-cbc".to_string(),
                "set network ike crypto-profiles ike-crypto-profiles HCFG_IKEV2_PROP hash sha384".to_string(),
                "set network ike crypto-profiles ike-crypto-profiles HCFG_IKEV2_PROP dh-group group20".to_string(),
                "set network ike crypto-profiles ipsec-crypto-profiles HCFG_MODERN_IPSEC esp encryption aes-256-gcm".to_string(),
                "set network ike crypto-profiles ipsec-crypto-profiles HCFG_MODERN_IPSEC dh-group group20".to_string(),
            ],
            vec![
                "delete network ike crypto-profiles ipsec-crypto-profiles HCFG_MODERN_IPSEC".to_string(),
                "delete network ike crypto-profiles ike-crypto-profiles HCFG_IKEV2_PROP".to_string(),
            ],
        ),
        CryptoRemediationDialect::Generic => (
            vec![
                "add ikev2 proposal HCFG_IKEV2_PROP encryption aes-256-gcm hash sha384 dh-group 20"
                    .to_string(),
                "add ipsec profile HCFG_MODERN_IPSEC cipher aes-256-gcm pfs dh-group 20"
                    .to_string(),
            ],
            vec![
                "remove ipsec profile HCFG_MODERN_IPSEC".to_string(),
                "remove ikev2 proposal HCFG_IKEV2_PROP".to_string(),
            ],
        ),
    }
}

fn vpn_stage2_cutover(
    dialect: CryptoRemediationDialect,
    iface: &str,
    legacy_profile: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let prior = legacy_profile.unwrap_or("LEGACY_PROF");
    match dialect {
        CryptoRemediationDialect::CiscoIos
        | CryptoRemediationDialect::CiscoNxos
        | CryptoRemediationDialect::CiscoXr => (
            vec![
                format!("interface {iface}"),
                "  tunnel protection ipsec profile HCFG_MODERN_IPSEC".to_string(),
            ],
            vec![
                format!("interface {iface}"),
                format!("  tunnel protection ipsec profile {prior}"),
            ],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                format!("interface {iface}"),
                "  tunnel ipsec profile HCFG_MODERN_IPSEC".to_string(),
            ],
            vec![
                format!("interface {iface}"),
                format!("  tunnel ipsec profile {prior}"),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![
                format!("set security ike gateway {iface} version v2-only"),
                format!("set security ike gateway {iface} ike-policy HCFG_IKEV2_POL"),
                format!("set security ipsec vpn {iface} ike ipsec-policy HCFG_MODERN_IPSEC"),
            ],
            vec![
                format!("set security ipsec vpn {iface} ike ipsec-policy {prior}"),
                format!("delete security ike gateway {iface} version v2-only"),
            ],
        ),
        CryptoRemediationDialect::FortinetFortios => (
            vec![
                "config vpn ipsec phase2-interface".to_string(),
                format!("  edit \"{iface}_p2\""),
                "    set proposal aes256gcm".to_string(),
                "    set pfs enable".to_string(),
                "    set dhgrp 20".to_string(),
                "  next".to_string(),
                "end".to_string(),
            ],
            vec![
                "config vpn ipsec phase2-interface".to_string(),
                format!("  edit \"{iface}_p2\""),
                "    unset proposal".to_string(),
                "    unset dhgrp".to_string(),
                "  next".to_string(),
                "end".to_string(),
            ],
        ),
        CryptoRemediationDialect::PanOs => (
            vec![
                format!("set network ike gateway {iface} protocol version ikev2"),
                format!(
                    "set network ike gateway {iface} protocol ikev2 ike-crypto-profile HCFG_IKEV2_PROP"
                ),
                format!(
                    "set network tunnel ipsec {iface} auto-key ipsec-crypto-profile HCFG_MODERN_IPSEC"
                ),
            ],
            vec![
                format!("set network tunnel ipsec {iface} auto-key ipsec-crypto-profile {prior}"),
                format!("set network ike gateway {iface} protocol version ikev2-preferred"),
            ],
        ),
        CryptoRemediationDialect::Generic => (
            vec![format!(
                "bind tunnel {iface} ipsec-profile HCFG_MODERN_IPSEC ike-version 2"
            )],
            vec![format!("bind tunnel {iface} ipsec-profile {prior}")],
        ),
    }
}

fn vpn_stage3_remove_legacy(
    dialect: CryptoRemediationDialect,
    ctx: &LegacyVpnContext,
) -> (Vec<String>, Vec<String>) {
    let mut rem = Vec::new();
    let mut rb = Vec::new();

    match dialect {
        CryptoRemediationDialect::CiscoIos
        | CryptoRemediationDialect::CiscoNxos
        | CryptoRemediationDialect::CiscoXr => {
            for pol in &ctx.isakmp_policies {
                rem.push(format!("no {pol}"));
                rb.push(pol.clone());
            }
            for ts in &ctx.transform_sets {
                let header_only = ts.split_whitespace().take(4).collect::<Vec<_>>().join(" ");
                rem.push(format!("no {header_only}"));
                rb.push(ts.clone());
            }
        }
        CryptoRemediationDialect::AristaEos => {
            if let Some(prior) = &ctx.profile {
                rem.push("ip security".to_string());
                rem.push(format!("  no profile {prior}"));
                rb.push("ip security".to_string());
                rb.push(format!("  profile {prior}"));
            }
        }
        CryptoRemediationDialect::JuniperJunos => {
            if let Some(prior) = &ctx.profile {
                rem.push(format!("delete security ipsec policy {prior}"));
                rb.push(format!("set security ipsec policy {prior}"));
            }
        }
        CryptoRemediationDialect::FortinetFortios => {
            if !ctx.isakmp_policies.is_empty() || !ctx.transform_sets.is_empty() {
                rem.push("config vpn ipsec phase1-interface".to_string());
                rem.push("  set proposal aes256gcm-prfsha384".to_string());
                rem.push("  set dhgrp 20".to_string());
                rem.push("end".to_string());
                rb.push("config vpn ipsec phase1-interface".to_string());
                rb.push("  set proposal aes256gcm-prfsha384 aes256-sha256".to_string());
                rb.push("  set dhgrp 20 14".to_string());
                rb.push("end".to_string());
            }
        }
        CryptoRemediationDialect::PanOs => {
            if let Some(prior) = &ctx.profile {
                rem.push(format!(
                    "delete network ike crypto-profiles ipsec-crypto-profiles {prior}"
                ));
                rb.push(format!(
                    "set network ike crypto-profiles ipsec-crypto-profiles {prior}"
                ));
            }
        }
        CryptoRemediationDialect::Generic => {
            for pol in &ctx.isakmp_policies {
                rem.push(format!("remove {pol}"));
                rb.push(format!("restore {pol}"));
            }
            for ts in &ctx.transform_sets {
                rem.push(format!("remove {ts}"));
                rb.push(format!("restore {ts}"));
            }
        }
    }

    (rem, rb)
}

fn synthesize_macsec_plans(
    snapshot: &NetworkSnapshot,
    findings: &[CryptoFinding],
    out: &mut Vec<CryptoUpgradePlan>,
) {
    let macsec: Vec<&CryptoFinding> = findings
        .iter()
        .filter(|f| f.kind == CryptoFindingKind::WeakMacsecCipher)
        .collect();
    if macsec.is_empty() {
        return;
    }

    let mut nodes: Vec<String> = macsec
        .iter()
        .map(|f| f.node.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    nodes.sort();
    let coordination = if nodes.len() >= 2 {
        CryptoPlanCoordination::PeerCoordinated
    } else {
        CryptoPlanCoordination::SingleDevice
    };

    let mut s1_devs = Vec::new();
    let mut s2_devs = Vec::new();
    for node in &nodes {
        let dialect = device_dialect(snapshot, node);
        let (s1_rem, s1_rb) = macsec_stage1_add_strong(dialect);
        let (s2_rem, s2_rb) = macsec_stage2_activate(dialect);
        s1_devs.push(CryptoDeviceStageCommands {
            node: node.clone(),
            dialect,
            remediation_commands: s1_rem,
            rollback_commands: s1_rb,
        });
        s2_devs.push(CryptoDeviceStageCommands {
            node: node.clone(),
            dialect,
            remediation_commands: s2_rem,
            rollback_commands: s2_rb,
        });
    }

    let stages = vec![
        CryptoRemediationStage {
            stage_number: 1,
            title: "Stage GCM-AES-256 MACsec / MKA policy on participating peer(s)".to_string(),
            rationale: "Introduces a 256-bit GCM-AES MACsec policy with confidentiality offset 0 prior to link cutover.".to_string(),
            verification_check: "Verify HCFG_MACSEC_256 policy is defined on all peer switchports".to_string(),
            device_commands: s1_devs,
        },
        CryptoRemediationStage {
            stage_number: 2,
            title: "Cutover MACsec cipher suite to GCM-AES-256 with must-secure".to_string(),
            rationale: "Activates 256-bit MACsec encryption synchronously across peers to prevent MKA session mismatch.".to_string(),
            verification_check: "Verify MKA sessions are Secured with GCM-AES-256 and zero decryption errors".to_string(),
            device_commands: s2_devs,
        },
    ];
    let rollback_stages = build_rollback_stages(&stages);
    let (finding_kinds, resources, max_severity, compliance_profiles) =
        summarize_findings_meta(&macsec);

    let plan_id = if coordination == CryptoPlanCoordination::PeerCoordinated {
        format!("macsec-peer:{}", nodes.join("<->"))
    } else {
        format!("macsec:{}:cipher-upgrade", nodes[0])
    };

    out.push(CryptoUpgradePlan {
        plan_id,
        title: format!("MACsec GCM-AES-256 cipher upgrade ({})", nodes.join(", ")),
        domain: "vpn".to_string(),
        coordination,
        nodes,
        finding_kinds,
        resources,
        max_severity,
        compliance_profiles,
        hitless: true,
        stages,
        rollback_stages,
    });
}

fn macsec_stage1_add_strong(dialect: CryptoRemediationDialect) -> (Vec<String>, Vec<String>) {
    match dialect {
        CryptoRemediationDialect::CiscoIos | CryptoRemediationDialect::CiscoXr => (
            vec![
                "mka policy HCFG_MACSEC_256".to_string(),
                "  macsec-cipher-suite gcm-aes-256".to_string(),
                "  confidentiality-offset 0".to_string(),
            ],
            vec!["no mka policy HCFG_MACSEC_256".to_string()],
        ),
        CryptoRemediationDialect::CiscoNxos => (
            vec![
                "macsec policy HCFG_MACSEC_256".to_string(),
                "  cipher-suite GCM-AES-256".to_string(),
                "  security-policy must-secure".to_string(),
            ],
            vec!["no macsec policy HCFG_MACSEC_256".to_string()],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                "mac security".to_string(),
                "  profile HCFG_MACSEC_256".to_string(),
                "    cipher aes256-gcm".to_string(),
            ],
            vec![
                "mac security".to_string(),
                "  no profile HCFG_MACSEC_256".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![
                "set security macsec connectivity-association HCFG_MACSEC_256 cipher-suite gcm-aes-256".to_string(),
                "set security macsec connectivity-association HCFG_MACSEC_256 security-mode static-cak".to_string(),
            ],
            vec!["delete security macsec connectivity-association HCFG_MACSEC_256".to_string()],
        ),
        CryptoRemediationDialect::FortinetFortios
        | CryptoRemediationDialect::PanOs
        | CryptoRemediationDialect::Generic => (
            vec!["add macsec policy HCFG_MACSEC_256 cipher gcm-aes-256 offset 0".to_string()],
            vec!["remove macsec policy HCFG_MACSEC_256".to_string()],
        ),
    }
}

fn macsec_stage2_activate(dialect: CryptoRemediationDialect) -> (Vec<String>, Vec<String>) {
    match dialect {
        CryptoRemediationDialect::CiscoIos | CryptoRemediationDialect::CiscoXr => (
            vec![
                "mka policy HCFG_MACSEC_256".to_string(),
                "  include-icv-indicator".to_string(),
            ],
            vec![
                "mka policy HCFG_MACSEC_256".to_string(),
                "  no include-icv-indicator".to_string(),
            ],
        ),
        CryptoRemediationDialect::CiscoNxos => (
            vec![
                "macsec policy HCFG_MACSEC_256".to_string(),
                "  conf-offset CONF-OFFSET-0".to_string(),
            ],
            vec![
                "macsec policy HCFG_MACSEC_256".to_string(),
                "  no conf-offset".to_string(),
            ],
        ),
        CryptoRemediationDialect::AristaEos => (
            vec![
                "mac security".to_string(),
                "  profile HCFG_MACSEC_256".to_string(),
                "    replay protection window 0".to_string(),
            ],
            vec![
                "mac security".to_string(),
                "  profile HCFG_MACSEC_256".to_string(),
                "    no replay protection".to_string(),
            ],
        ),
        CryptoRemediationDialect::JuniperJunos => (
            vec![
                "set security macsec connectivity-association HCFG_MACSEC_256 offset 0".to_string(),
            ],
            vec![
                "delete security macsec connectivity-association HCFG_MACSEC_256 offset"
                    .to_string(),
            ],
        ),
        CryptoRemediationDialect::FortinetFortios
        | CryptoRemediationDialect::PanOs
        | CryptoRemediationDialect::Generic => (
            vec!["activate macsec policy HCFG_MACSEC_256 mode must-secure".to_string()],
            vec!["deactivate macsec policy HCFG_MACSEC_256".to_string()],
        ),
    }
}
