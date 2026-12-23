//! Segmentation report model and [`AnswerTable`] conversion.

use std::collections::BTreeMap;

use hier_config_questions_core::{AnswerColumn, AnswerColumnType, AnswerTable, AnswerValue};
use hier_config_symbolic::Flow;
use serde::{Deserialize, Serialize};

use super::catalog::{SegmentationCheck, Severity};

/// Address family of a proof or finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressFamily {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

impl AddressFamily {
    /// Stable identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

/// Concrete packet header of a counterexample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSummary {
    /// Source IP.
    pub src_ip: String,
    /// Destination IP.
    pub dst_ip: String,
    /// IP protocol number.
    pub ip_protocol: u8,
    /// Source L4 port.
    pub src_port: u16,
    /// Destination L4 port.
    pub dst_port: u16,
    /// ICMP type.
    pub icmp_type: u8,
    /// TCP flags byte.
    pub tcp_flags: u8,
}

impl From<Flow> for FlowSummary {
    fn from(flow: Flow) -> Self {
        Self {
            src_ip: flow.src_ip.to_string(),
            dst_ip: flow.dst_ip.to_string(),
            ip_protocol: flow.ip_protocol,
            src_port: flow.src_port,
            dst_port: flow.dst_port,
            icmp_type: flow.icmp_type,
            tcp_flags: flow.tcp_flags.bits(),
        }
    }
}

impl FlowSummary {
    fn to_answer_value(&self) -> AnswerValue {
        let mut map = BTreeMap::new();
        map.insert(
            "src_ip".to_string(),
            AnswerValue::from(self.src_ip.as_str()),
        );
        map.insert(
            "dst_ip".to_string(),
            AnswerValue::from(self.dst_ip.as_str()),
        );
        map.insert(
            "ip_protocol".to_string(),
            AnswerValue::from(self.ip_protocol),
        );
        map.insert("src_port".to_string(), AnswerValue::from(self.src_port));
        map.insert("dst_port".to_string(), AnswerValue::from(self.dst_port));
        map.insert("icmp_type".to_string(), AnswerValue::from(self.icmp_type));
        map.insert("tcp_flags".to_string(), AnswerValue::from(self.tcp_flags));
        AnswerValue::Map(map)
    }
}

/// Concrete counterexample proving a leak.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeakWitness {
    /// Start location label (`node[vrf]` or `node:interface`).
    pub start: String,
    /// Reaching disposition.
    pub disposition: String,
    /// Concrete packet header.
    pub flow: FlowSummary,
    /// Hop node sequence of the confirming trace.
    pub path: Vec<String>,
}

impl LeakWitness {
    fn to_answer_value(&self) -> AnswerValue {
        let mut map = BTreeMap::new();
        map.insert("start".to_string(), AnswerValue::from(self.start.as_str()));
        map.insert(
            "disposition".to_string(),
            AnswerValue::from(self.disposition.as_str()),
        );
        map.insert("flow".to_string(), self.flow.to_answer_value());
        map.insert(
            "path".to_string(),
            AnswerValue::List(
                self.path
                    .iter()
                    .map(|n| AnswerValue::from(n.as_str()))
                    .collect(),
            ),
        );
        AnswerValue::Map(map)
    }
}

/// One segmentation finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentationFinding {
    /// Check that raised the finding.
    pub check: SegmentationCheck,
    /// Severity.
    pub severity: Severity,
    /// Source zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_zone: Option<String>,
    /// Destination zone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_zone: Option<String>,
    /// Conduit id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conduit: Option<String>,
    /// Device.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// Interface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Address family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<AddressFamily>,
    /// `N-1` failure scenario label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario: Option<String>,
    /// Human-readable explanation.
    pub detail: String,
    /// Counterexample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<LeakWitness>,
    /// Framework references.
    pub references: Vec<String>,
}

impl SegmentationFinding {
    /// Creates a finding with the check's default severity and references.
    pub fn new(check: SegmentationCheck, detail: impl Into<String>) -> Self {
        Self {
            check,
            severity: check.default_severity(),
            src_zone: None,
            dst_zone: None,
            conduit: None,
            device: None,
            interface: None,
            family: None,
            scenario: None,
            detail: detail.into(),
            witness: None,
            references: check.references().iter().map(ToString::to_string).collect(),
        }
    }

    /// Sets the zone pair.
    #[must_use]
    pub fn with_zones(mut self, src: &str, dst: &str) -> Self {
        self.src_zone = Some(src.to_string());
        self.dst_zone = Some(dst.to_string());
        self
    }

    /// Sets the source zone only.
    #[must_use]
    pub fn with_zone(mut self, zone: &str) -> Self {
        self.src_zone = Some(zone.to_string());
        self
    }

    /// Sets the conduit id.
    #[must_use]
    pub fn with_conduit(mut self, conduit: &str) -> Self {
        self.conduit = Some(conduit.to_string());
        self
    }

    /// Sets the device/interface location.
    #[must_use]
    pub fn at(mut self, device: &str, interface: Option<&str>) -> Self {
        self.device = Some(device.to_string());
        self.interface = interface.map(ToString::to_string);
        self
    }

    /// Overrides the severity.
    #[must_use]
    pub const fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    /// Sets the address family.
    #[must_use]
    pub const fn with_family(mut self, family: AddressFamily) -> Self {
        self.family = Some(family);
        self
    }

    /// Sets the `N-1` scenario label.
    #[must_use]
    pub fn with_scenario(mut self, scenario: impl Into<String>) -> Self {
        self.scenario = Some(scenario.into());
        self
    }

    /// Attaches a counterexample.
    #[must_use]
    pub fn with_witness(mut self, witness: LeakWitness) -> Self {
        self.witness = Some(witness);
        self
    }
}

/// Isolation proof status for one ordered zone pair and family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofStatus {
    /// Proven: no unauthorized flow reaches the destination zone.
    Isolated,
    /// Counterexample found.
    Leak,
    /// Not provable: the source zone has no attachment interfaces or hosts.
    Unprovable,
    /// Vacuously isolated: one side declares no prefixes in this address family.
    Vacuous,
    /// Not required by the policy default (`regulated_only`).
    NotRequired,
}

impl ProofStatus {
    /// Stable identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Isolated => "isolated",
            Self::Leak => "leak",
            Self::Unprovable => "unprovable",
            Self::Vacuous => "vacuous",
            Self::NotRequired => "not_required",
        }
    }
}

/// Isolation proof result for one ordered zone pair and family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairProof {
    /// Source zone.
    pub src_zone: String,
    /// Destination zone.
    pub dst_zone: String,
    /// Address family.
    pub family: AddressFamily,
    /// Status.
    pub status: ProofStatus,
    /// Number of start locations evaluated.
    pub start_count: usize,
    /// Number of counterexamples found (capped).
    pub witness_count: usize,
}

/// Resolved zone summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneSummary {
    /// Zone id.
    pub id: String,
    /// Zone kind.
    pub kind: String,
    /// Effective Purdue level label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purdue_level: Option<String>,
    /// Cell id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cell_id: Option<String>,
    /// Resolved prefixes.
    pub prefixes: Vec<String>,
    /// Attachments as `device:interface`.
    pub attachments: Vec<String>,
    /// Hosts.
    pub hosts: Vec<String>,
    /// Devices.
    pub devices: Vec<String>,
}

/// Full segmentation audit report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentationReport {
    /// Evaluation date (`YYYY-MM-DD`).
    pub as_of: String,
    /// Frameworks declared by the policy.
    pub frameworks: Vec<String>,
    /// Resolved zones.
    pub zones: Vec<ZoneSummary>,
    /// Isolation proofs.
    pub proofs: Vec<PairProof>,
    /// Findings sorted by severity (descending), then check id.
    pub findings: Vec<SegmentationFinding>,
    /// `N-1` failure scenarios evaluated.
    pub failure_scenarios_evaluated: usize,
}

impl SegmentationReport {
    /// `true` when no finding at or above `min_severity` exists.
    pub fn is_compliant(&self, min_severity: Severity) -> bool {
        !self.findings.iter().any(|f| f.severity >= min_severity)
    }

    /// Sorts findings deterministically.
    pub fn sort(&mut self) {
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.check.id().cmp(b.check.id()))
                .then_with(|| a.src_zone.cmp(&b.src_zone))
                .then_with(|| a.dst_zone.cmp(&b.dst_zone))
                .then_with(|| a.conduit.cmp(&b.conduit))
                .then_with(|| a.device.cmp(&b.device))
                .then_with(|| a.interface.cmp(&b.interface))
                .then_with(|| a.family.cmp(&b.family))
                .then_with(|| a.scenario.cmp(&b.scenario))
                .then_with(|| a.detail.cmp(&b.detail))
        });
    }

    /// Finding counts per check id.
    pub fn counts_by_check(&self) -> BTreeMap<&'static str, usize> {
        let mut out = BTreeMap::new();
        for f in &self.findings {
            *out.entry(f.check.id()).or_insert(0) += 1;
        }
        out
    }
}

fn opt_str(value: Option<&str>) -> AnswerValue {
    value.map_or(AnswerValue::Null, AnswerValue::from)
}

/// Converts findings into a deterministic [`AnswerTable`].
#[must_use]
pub fn findings_to_answer_table(report: &SegmentationReport) -> AnswerTable {
    let columns = vec![
        AnswerColumn::new("check", AnswerColumnType::String),
        AnswerColumn::new("severity", AnswerColumnType::String),
        AnswerColumn::new("src_zone", AnswerColumnType::String),
        AnswerColumn::new("dst_zone", AnswerColumnType::String),
        AnswerColumn::new("conduit", AnswerColumnType::String),
        AnswerColumn::new("device", AnswerColumnType::String),
        AnswerColumn::new("interface", AnswerColumnType::String),
        AnswerColumn::new("family", AnswerColumnType::String),
        AnswerColumn::new("scenario", AnswerColumnType::String),
        AnswerColumn::new("detail", AnswerColumnType::String),
        AnswerColumn::new("references", AnswerColumnType::List),
        AnswerColumn::new("witness", AnswerColumnType::Object),
    ];
    let rows = report
        .findings
        .iter()
        .map(|f| {
            let mut row = hier_config_questions_core::AnswerRow::new();
            row.insert("check", AnswerValue::from(f.check.id()));
            row.insert("severity", AnswerValue::from(f.severity.as_str()));
            row.insert("src_zone", opt_str(f.src_zone.as_deref()));
            row.insert("dst_zone", opt_str(f.dst_zone.as_deref()));
            row.insert("conduit", opt_str(f.conduit.as_deref()));
            row.insert("device", opt_str(f.device.as_deref()));
            row.insert("interface", opt_str(f.interface.as_deref()));
            row.insert("family", opt_str(f.family.map(AddressFamily::as_str)));
            row.insert("scenario", opt_str(f.scenario.as_deref()));
            row.insert("detail", AnswerValue::from(f.detail.as_str()));
            row.insert(
                "references",
                AnswerValue::List(
                    f.references
                        .iter()
                        .map(|r| AnswerValue::from(r.as_str()))
                        .collect(),
                ),
            );
            row.insert(
                "witness",
                f.witness
                    .as_ref()
                    .map_or(AnswerValue::Null, LeakWitness::to_answer_value),
            );
            row
        })
        .collect();
    AnswerTable::new("segmentation_audit", columns).with_rows(rows)
}
