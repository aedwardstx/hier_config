//! Fleet-wide cryptographic posture, weak-cipher, routing/FHRP authentication,
//! and embedded X.509 PEM certificate lifetime auditor (`Crypto Hygiene`).
//!
//! Audits modeled [`hier_config_ir::NeutralConfig`] domains alongside unmodeled
//! residual vendor CLI stanzas across a [`NetworkSnapshot`]:
//!
//! - **VPN / IKE / `IPsec` / `MACsec`:** flags `IKEv1`, weak ciphers (`DES`, `3DES`,
//!   `RC4`, `NULL`), weak hashes (`MD5`, `SHA-1`), weak DH groups (`1`, `2`, `5`,
//!   `14`), weak/cleartext `MACsec` policies, and asymmetric IKE/`IPsec` transform
//!   or DH group mismatches between reciprocal tunnel peers.
//! - **Management Plane:** flags `SSHv1`, weak SSH ciphers/KEX/MAC/hostkey
//!   algorithms, `Telnet` and cleartext HTTP listeners, `SNMPv1`/`SNMPv2c`,
//!   `SNMPv3` using `MD5`, `SHA-1`, `DES`, `noAuthNoPriv`, or `authNoPriv`, and
//!   deprecated TLS/SSL profiles.
//! - **Routing & FHRP Authentication:** flags missing or weak (`MD5`/cleartext)
//!   authentication on BGP (`MD5` vs. `TCP-AO`), OSPF, IS-IS, EIGRP, and
//!   HSRP/VRRP.
//! - **Embedded X.509 PEM Certificates (pure Rust, zero external crates):**
//!   decodes `-----BEGIN CERTIFICATE-----` blocks via pure-Rust Base64 and a
//!   minimal ASN.1 DER `TBSCertificate` parser extracting `subject`,
//!   `not_before`, `not_after`, `signature_algorithm` OID, and public key
//!   type/bit-length to flag expired certs, soon-expiring certs, `MD5`/`SHA-1`
//!   signatures, and `< 2048`-bit RSA keys.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use hier_config_ir::NeutralDeviceConfig;
use hier_config_questions_core::answer::{AnswerTable, AnswerValue};
use hier_config_questions_core::assertions::AssertionResult;
use hier_config_questions_core::{
    answer_columns, answer_row, impl_question_builders, impl_str_enum,
};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use crate::resiliency_security::FindingSeverity;

mod audit;
mod remediation;
mod remediation_protocols;
#[cfg(test)]
mod tests;
mod x509;

pub use remediation::{
    CryptoDeviceRollbackCommands, CryptoDeviceStageCommands, CryptoPlanCoordination,
    CryptoPostureResult, CryptoRemediationDialect, CryptoRemediationPlan, CryptoRemediationStage,
    CryptoRollbackStage, CryptoUpgradePlan, detect_device_dialect,
    synthesize_crypto_remediation_plan,
};
pub use x509::{ParsedX509Cert, X509PublicKeyType, parse_x509_der, parse_x509_pem_certificates};

use audit::{
    DeviceVpnCrypto, audit_management_device, audit_routing_and_fhrp_device, audit_vpn_device,
    audit_vpn_peer_symmetry, parse_device_vpn_crypto,
};
use x509::audit_pki_certificates_device;

/// Default certificate expiration warning horizon in days.
pub const DEFAULT_CERT_EXPIRY_WARNING_DAYS: u64 = 30;

const SECS_PER_DAY: i64 = 86_400;

/// Regulatory or cryptographic compliance profile mapped to findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CryptoComplianceProfile {
    /// Payment Card Industry Data Security Standard v4.0.
    #[serde(rename = "PCI-DSS-4.0")]
    PciDss4,
    /// EU Network and Information Security Directive 2 (NIS2).
    #[serde(rename = "NIS2")]
    Nis2,
    /// NIST FIPS 140-3 approved cryptographic module / algorithm baseline.
    #[serde(rename = "FIPS-140-3")]
    Fips140_3,
    /// NSA Commercial National Security Algorithm Suite 2.0 / Post-Quantum readiness.
    #[serde(rename = "CNSA-2.0-PQC")]
    Cnsa2Pqc,
}

impl CryptoComplianceProfile {
    /// Canonical compliance profile identifier string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PciDss4 => "PCI-DSS-4.0",
            Self::Nis2 => "NIS2",
            Self::Fips140_3 => "FIPS-140-3",
            Self::Cnsa2Pqc => "CNSA-2.0-PQC",
        }
    }

    /// Parses a compliance profile name case-insensitively, accepting canonical
    /// hyphenated names, `snake_case` aliases, and short forms.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let norm: String = raw
            .trim()
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        match norm.as_str() {
            "pcidss40" | "pcidss4" | "pcidss" | "pci" => Some(Self::PciDss4),
            "nis2" => Some(Self::Nis2),
            "fips1403" | "fips140" | "fips" => Some(Self::Fips140_3),
            "cnsa20pqc" | "cnsa2pqc" | "cnsa20" | "cnsa2" | "cnsa" | "pqc" => Some(Self::Cnsa2Pqc),
            _ => None,
        }
    }
}

impl fmt::Display for CryptoComplianceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const ALL_PROFILES: [CryptoComplianceProfile; 4] = [
    CryptoComplianceProfile::PciDss4,
    CryptoComplianceProfile::Nis2,
    CryptoComplianceProfile::Fips140_3,
    CryptoComplianceProfile::Cnsa2Pqc,
];

const MODERN_CRYPTO_PROFILES: [CryptoComplianceProfile; 3] = [
    CryptoComplianceProfile::Nis2,
    CryptoComplianceProfile::Fips140_3,
    CryptoComplianceProfile::Cnsa2Pqc,
];

/// Classification of cryptographic hygiene findings emitted by [`CryptoPostureQuestion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoFindingKind {
    /// Legacy `IKEv1` / ISAKMP key exchange is enabled.
    IkeV1Enabled,
    /// Weak or null VPN encryption cipher (`DES`, `3DES`, `RC4`, `NULL`).
    WeakVpnCipher,
    /// Weak VPN integrity/hash algorithm (`MD5`, `SHA-1`).
    WeakVpnHash,
    /// Weak Diffie-Hellman group (`1`, `2`, `5`, `14`).
    WeakDhGroup,
    /// Reciprocal `IPsec` tunnel peers have mismatched transforms, hashes, DH groups, or IKE versions.
    AsymmetricVpnTransform,
    /// Weak or unencrypted `MACsec` / MKA cipher suite.
    WeakMacsecCipher,
    /// Legacy `SSHv1` daemon is enabled.
    SshV1Enabled,
    /// Weak SSH cipher, KEX, MAC, or hostkey algorithm is configured.
    WeakSshAlgorithm,
    /// Cleartext management plane protocol (`Telnet` or unencrypted `HTTP`) is enabled.
    CleartextManagementProtocol,
    /// Legacy `SNMPv1` or `SNMPv2c` community or trap host is configured.
    WeakSnmpVersion,
    /// `SNMPv3` group or USM user uses `noAuthNoPriv`, `authNoPriv`, `MD5`, `SHA-1`, or `DES`/`3DES`.
    WeakSnmpV3Crypto,
    /// Deprecated TLS/SSL version (`SSLv3`, `TLS 1.0`, `TLS 1.1`) or weak cipher list.
    WeakTlsConfig,
    /// Routing protocol adjacency/process (`BGP`, `OSPF`, `IS-IS`, `EIGRP`) lacks authentication.
    MissingRoutingAuth,
    /// Routing protocol uses weak/cleartext (`MD5`/plaintext) authentication instead of `TCP-AO`/`HMAC-SHA-256`.
    WeakRoutingAuth,
    /// First-Hop Redundancy Protocol (`HSRP`/`VRRP`) group lacks authentication.
    MissingFhrpAuth,
    /// First-Hop Redundancy Protocol (`HSRP`/`VRRP`) group uses cleartext or `MD5` authentication.
    WeakFhrpAuth,
    /// Embedded X.509 certificate has already expired (`not_after <= reference_epoch`).
    ExpiredCertificate,
    /// Embedded X.509 certificate expires within `cert_expiry_warning_days`.
    ExpiringCertificate,
    /// Embedded X.509 certificate is signed with a deprecated hash (`MD2`, `MD5`, `SHA-1`).
    WeakCertificateSignature,
    /// Embedded X.509 certificate uses a weak public key (`< 2048`-bit RSA).
    WeakCertificateKey,
}

impl_str_enum!(CryptoFindingKind {
    IkeV1Enabled => "ikev1_enabled",
    WeakVpnCipher => "weak_vpn_cipher",
    WeakVpnHash => "weak_vpn_hash",
    WeakDhGroup => "weak_dh_group",
    AsymmetricVpnTransform => "asymmetric_vpn_transform",
    WeakMacsecCipher => "weak_macsec_cipher",
    SshV1Enabled => "ssh_v1_enabled",
    WeakSshAlgorithm => "weak_ssh_algorithm",
    CleartextManagementProtocol => "cleartext_management_protocol",
    WeakSnmpVersion => "weak_snmp_version",
    WeakSnmpV3Crypto => "weak_snmp_v3_crypto",
    WeakTlsConfig => "weak_tls_config",
    MissingRoutingAuth => "missing_routing_auth",
    WeakRoutingAuth => "weak_routing_auth",
    MissingFhrpAuth => "missing_fhrp_auth",
    WeakFhrpAuth => "weak_fhrp_auth",
    ExpiredCertificate => "expired_certificate",
    ExpiringCertificate => "expiring_certificate",
    WeakCertificateSignature => "weak_certificate_signature",
    WeakCertificateKey => "weak_certificate_key",
});

/// Single cryptographic hygiene finding emitted by [`CryptoPostureQuestion`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CryptoFinding {
    /// Device hostname where the finding was detected.
    pub node: String,
    /// Audited domain (`"vpn"`, `"management"`, `"routing"`, `"fhrp"`, or `"pki"`).
    pub domain: String,
    /// Scoped resource identifier (e.g. `"Tunnel0"`, `"ssh"`, `"bgp:10.0.0.2"`, `"cert:CN=edge"`).
    pub resource: String,
    /// Finding classification.
    pub kind: CryptoFindingKind,
    /// Severity ranking.
    pub severity: FindingSeverity,
    /// Human-readable diagnostic explanation.
    pub detail: String,
    /// Compliance profiles violated by this finding.
    pub compliance_profiles: Vec<CryptoComplianceProfile>,
    /// Concise, actionable remediation hint.
    pub remediation: String,
}

/// Fleet-wide cryptographic posture, weak-cipher, routing/FHRP authentication,
/// and X.509 certificate lifetime auditor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoPostureQuestion {
    /// Optional device name filter (empty audits all devices in the snapshot).
    pub nodes: Vec<String>,
    /// Optional compliance profile filter (empty returns findings for all profiles).
    pub profiles: Vec<CryptoComplianceProfile>,
    /// Warning horizon in days before X.509 certificate expiration (default: `30`).
    pub cert_expiry_warning_days: u64,
    /// Optional fixed Unix epoch timestamp in seconds for deterministic certificate
    /// lifetime evaluation (`None` uses wall-clock UTC time).
    pub reference_epoch_secs: Option<i64>,
    /// Optional minimum severity threshold (e.g. `Some(FindingSeverity::High)` keeps
    /// only `Critical` and `High` findings).
    pub min_severity: Option<FindingSeverity>,
    /// When `true`, attaches synthesized remediation plan IDs and per-node
    /// remediation/rollback CLI stanzas to each row of [`Self::execute`].
    pub include_remediation: bool,
}

impl Default for CryptoPostureQuestion {
    fn default() -> Self {
        Self {
            nodes: Vec::new(),
            profiles: Vec::new(),
            cert_expiry_warning_days: DEFAULT_CERT_EXPIRY_WARNING_DAYS,
            reference_epoch_secs: None,
            min_severity: None,
            include_remediation: false,
        }
    }
}

impl_question_builders!(CryptoPostureQuestion {
    new_default,
    set nodes: Vec<String> => with_nodes,
    set profiles: Vec<CryptoComplianceProfile> => with_profiles,
    const_set cert_expiry_warning_days: u64 => with_cert_expiry_warning_days,
    const_some reference_epoch_secs: i64 => with_reference_epoch_secs,
    const_some min_severity: FindingSeverity => with_min_severity,
    const_set include_remediation: bool => with_include_remediation,
});

impl CryptoPostureQuestion {
    /// Evaluates cryptographic posture across `snapshot`, returning deterministically
    /// sorted and deduplicated [`CryptoFinding`] records.
    #[must_use]
    pub fn execute_findings(&self, snapshot: &NetworkSnapshot) -> Vec<CryptoFinding> {
        let now_epoch = self.reference_epoch_secs.unwrap_or_else(current_unix_epoch);
        let mut raw_findings = Vec::new();
        let mut vpn_summaries: BTreeMap<String, DeviceVpnCrypto> = BTreeMap::new();

        for (node_name, dev) in snapshot.devices() {
            let lineages = collect_device_cli_lineages(dev);
            let vpn_summary = parse_device_vpn_crypto(&lineages);
            vpn_summaries.insert(node_name.clone(), vpn_summary);
        }

        for (node_name, dev) in
            hier_config_questions_core::dsl::filtered_devices(snapshot, &self.nodes)
        {
            let lineages = collect_device_cli_lineages(dev);
            audit_vpn_device(node_name, &lineages, &mut raw_findings);
            audit_management_device(node_name, dev, &mut raw_findings);
            audit_routing_and_fhrp_device(node_name, dev, &lineages, &mut raw_findings);
            audit_pki_certificates_device(
                node_name,
                dev,
                now_epoch,
                self.cert_expiry_warning_days,
                &mut raw_findings,
            );
        }

        audit_vpn_peer_symmetry(snapshot, &self.nodes, &vpn_summaries, &mut raw_findings);

        let mut filtered: Vec<CryptoFinding> = raw_findings
            .into_iter()
            .filter(|f| self.matches_filters(f))
            .collect();
        filtered.sort();
        filtered.dedup();
        filtered
    }

    /// Evaluates cryptographic posture across `snapshot` and synthesizes
    /// coordinated multi-stage remediation and reverse-ordered rollback plans.
    #[must_use]
    pub fn execute_result(&self, snapshot: &NetworkSnapshot) -> CryptoPostureResult {
        let findings = self.execute_findings(snapshot);
        let remediation_plan = synthesize_crypto_remediation_plan(snapshot, &findings);
        CryptoPostureResult {
            findings,
            remediation_plan,
        }
    }

    /// Evaluates cryptographic posture across `snapshot` and returns only the
    /// synthesized [`CryptoRemediationPlan`].
    #[must_use]
    pub fn execute_remediation_plan(&self, snapshot: &NetworkSnapshot) -> CryptoRemediationPlan {
        self.execute_result(snapshot).remediation_plan
    }

    /// Evaluates cryptographic posture across `snapshot` and formats the synthesized
    /// peer-coordinated & single-device remediation plans as a deterministic [`AnswerTable`].
    #[must_use]
    pub fn execute_remediation_table(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let plan = self.execute_remediation_plan(snapshot);
        plan.to_answer_table()
    }

    /// Evaluates cryptographic posture across `snapshot` and formats the result
    /// as a deterministic [`AnswerTable`].
    ///
    /// When [`Self::include_remediation`] is `true`, each row additionally includes
    /// `plan_id`, `remediation_commands`, and `rollback_commands` from the
    /// synthesized [`CryptoRemediationPlan`].
    #[must_use]
    pub fn execute(&self, snapshot: &NetworkSnapshot) -> AnswerTable {
        let findings = self.execute_findings(snapshot);
        if !self.include_remediation {
            let mut table = AnswerTable::new(
                "crypto_posture",
                answer_columns! {
                    "node": Str,
                    "domain": Str,
                    "resource": Str,
                    "finding_kind": Str,
                    "severity": Str,
                    "detail": Str,
                    "compliance_profiles": List,
                    "remediation": Str,
                },
            );
            for f in findings {
                let profiles_list: Vec<AnswerValue> = f
                    .compliance_profiles
                    .iter()
                    .map(|p| AnswerValue::String(p.as_str().to_string()))
                    .collect();
                table.push_row(answer_row! {
                    "node" => f.node,
                    "domain" => f.domain,
                    "resource" => f.resource,
                    "finding_kind" => f.kind.as_str(),
                    "severity" => f.severity.as_str(),
                    "detail" => f.detail,
                    "compliance_profiles" => AnswerValue::List(profiles_list),
                    "remediation" => f.remediation,
                });
            }
            return table;
        }

        let plan = synthesize_crypto_remediation_plan(snapshot, &findings);
        let mut table = AnswerTable::new(
            "crypto_posture",
            answer_columns! {
                "node": Str,
                "domain": Str,
                "resource": Str,
                "finding_kind": Str,
                "severity": Str,
                "detail": Str,
                "compliance_profiles": List,
                "remediation": Str,
                "plan_id": Str,
                "remediation_commands": List,
                "rollback_commands": List,
            },
        );
        for f in findings {
            let matched = plan.find_plan_for_finding(&f);
            let plan_id = matched.map_or_else(String::new, |p| p.plan_id.clone());
            let rem_cmds: Vec<AnswerValue> = matched
                .map_or_default(|p| p.remediation_lines_for_node(&f.node))
                .into_iter()
                .map(AnswerValue::String)
                .collect();
            let rb_cmds: Vec<AnswerValue> = matched
                .map_or_default(|p| p.rollback_lines_for_node(&f.node))
                .into_iter()
                .map(AnswerValue::String)
                .collect();
            let profiles_list: Vec<AnswerValue> = f
                .compliance_profiles
                .iter()
                .map(|p| AnswerValue::String(p.as_str().to_string()))
                .collect();
            table.push_row(answer_row! {
                "node" => f.node,
                "domain" => f.domain,
                "resource" => f.resource,
                "finding_kind" => f.kind.as_str(),
                "severity" => f.severity.as_str(),
                "detail" => f.detail,
                "compliance_profiles" => AnswerValue::List(profiles_list),
                "remediation" => f.remediation,
                "plan_id" => plan_id,
                "remediation_commands" => AnswerValue::List(rem_cmds),
                "rollback_commands" => AnswerValue::List(rb_cmds),
            });
        }
        table
    }

    fn matches_filters(&self, finding: &CryptoFinding) -> bool {
        if let Some(min_sev) = self.min_severity
            && !severity_meets_min(finding.severity, min_sev)
        {
            return false;
        }
        self.profiles.is_empty()
            || finding
                .compliance_profiles
                .iter()
                .any(|p| self.profiles.contains(p))
    }
}

/// Asserts that a `crypto_posture` [`AnswerTable`] contains zero cryptographic
/// hygiene findings.
#[must_use]
pub fn assert_crypto_posture_clean(table: &AnswerTable) -> AssertionResult {
    if table.is_empty() {
        AssertionResult::pass(
            "assert_crypto_posture_clean",
            "cryptographic posture is clean (0 findings)",
        )
    } else {
        AssertionResult::fail(
            "assert_crypto_posture_clean",
            format!(
                "cryptographic posture audit reported {} finding(s)",
                table.len()
            ),
            table.rows().to_vec(),
        )
    }
}

/// Returns `true` when `severity` is at least as severe as `min_severity`.
///
/// Note that [`FindingSeverity`] orders `Critical < High < Medium < Low`.
#[must_use]
pub const fn severity_meets_min(severity: FindingSeverity, min_severity: FindingSeverity) -> bool {
    severity as u8 <= min_severity as u8
}

/// Collects CLI command lineages from both Ring 3 (`residual`) and Ring 2
/// (`vendor_ext.stanzas`), ensuring lowered vendor stanzas such as
/// `crypto isakmp policy`, `crypto ipsec profile`, and `crypto pki` are audited.
fn collect_device_cli_lineages(dev: &NeutralDeviceConfig) -> Vec<Vec<String>> {
    let mut lineages = dev.residual.leaf_lineages();
    if let Some(ext) = dev.vendor_ext.as_deref() {
        for (header, lines) in &ext.data().stanzas {
            if lines.is_empty() {
                lineages.push(vec![header.clone()]);
            } else {
                for line in lines {
                    lineages.push(vec![header.clone(), line.trim().to_string()]);
                }
            }
        }
    }
    lineages
}

fn current_unix_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    out: &mut Vec<CryptoFinding>,
    node: &str,
    domain: &str,
    resource: impl Into<String>,
    kind: CryptoFindingKind,
    severity: FindingSeverity,
    detail: impl Into<String>,
    profiles: &[CryptoComplianceProfile],
    remediation: impl Into<String>,
) {
    out.push(CryptoFinding {
        node: node.to_string(),
        domain: domain.to_string(),
        resource: resource.into(),
        kind,
        severity,
        detail: detail.into(),
        compliance_profiles: profiles.to_vec(),
        remediation: remediation.into(),
    });
}
