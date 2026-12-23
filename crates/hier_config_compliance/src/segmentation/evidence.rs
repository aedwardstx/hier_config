//! Tamper-evident segmentation evidence bundles (PCI DSS v4.0.1 Req 11.4.5 /
//! 12.5.2 annual-scoping artefacts).
//!
//! A bundle binds the audit report and PCI scope report to SHA-256 digests of
//! the policy and every device model in the snapshot. The canonical JSON of the
//! payload is digested and optionally signed with HMAC-SHA-256 under a
//! [`KeyMaterial`] so an assessor can detect any post-hoc edit.

use hier_config_credentials::{KeyMaterial, hmac_sha256_hex, sha256_hex, verify_hmac_sha256_hex};
use hier_config_topology::NetworkSnapshot;
use serde::{Deserialize, Serialize};

use super::report::SegmentationReport;
use super::scope::PciScopeReport;
use super::{SegmentationError, ZoneConduitPolicy};

/// Evidence-bundle schema identifier.
pub const EVIDENCE_SCHEMA: &str = "hier_config.segmentation_evidence/v1";
/// Signature algorithm identifier.
pub const EVIDENCE_SIGNATURE_ALG: &str = "hmac-sha256";
const SIGNING_CONTEXT: &[u8] = b"segmentation-evidence:v1";

/// SHA-256 digest of one device model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDigest {
    /// Device name.
    pub device: String,
    /// SHA-256 of the canonical JSON device model.
    pub sha256: String,
}

/// Signed content of an evidence bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidencePayload {
    /// Schema identifier ([`EVIDENCE_SCHEMA`]).
    pub schema: String,
    /// Evaluation date.
    pub as_of: String,
    /// SHA-256 of the canonical JSON policy.
    pub policy_sha256: String,
    /// SHA-256 over the ordered device digests.
    pub snapshot_sha256: String,
    /// Per-device digests.
    pub devices: Vec<DeviceDigest>,
    /// Segmentation audit report.
    pub report: SegmentationReport,
    /// PCI scope report.
    pub scope: PciScopeReport,
}

/// Detached signature over [`EvidencePayload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSignature {
    /// Algorithm ([`EVIDENCE_SIGNATURE_ALG`]).
    pub alg: String,
    /// Caller-supplied key identifier.
    pub key_id: String,
    /// Lower-case hex tag.
    pub value: String,
}

/// Evidence bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    /// Signed payload.
    pub payload: EvidencePayload,
    /// SHA-256 of the canonical JSON payload.
    pub payload_sha256: String,
    /// Optional HMAC signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<EvidenceSignature>,
}

/// Result of [`verify_evidence_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceVerification {
    /// Payload digest matches its content.
    pub digest_valid: bool,
    /// Signature status: `Some(true/false)` when verified with a key, `None` when
    /// the bundle is unsigned or no key was supplied.
    pub signature_valid: Option<bool>,
}

impl EvidenceVerification {
    /// `true` when the digest is valid and no supplied signature check failed.
    pub const fn is_valid(self) -> bool {
        self.digest_valid && !matches!(self.signature_valid, Some(false))
    }
}

fn canonical<T: Serialize>(value: &T) -> Result<Vec<u8>, SegmentationError> {
    serde_json::to_vec(value).map_err(|e| SegmentationError::Analysis(format!("serialize: {e}")))
}

/// Builds an evidence bundle; signs it when `key` is supplied.
///
/// # Errors
/// Returns [`SegmentationError`] when serialization fails.
pub fn build_evidence_bundle(
    snapshot: &NetworkSnapshot,
    policy: &ZoneConduitPolicy,
    report: SegmentationReport,
    scope: PciScopeReport,
    key: Option<(&str, &KeyMaterial)>,
) -> Result<EvidenceBundle, SegmentationError> {
    let mut names: Vec<&String> = snapshot.devices().keys().collect();
    names.sort();
    let mut devices = Vec::with_capacity(names.len());
    let mut rollup = String::new();
    for name in names {
        let Some(device) = snapshot.devices().get(name) else {
            continue;
        };
        let digest = sha256_hex(&canonical(device)?);
        rollup.push_str(name);
        rollup.push('=');
        rollup.push_str(&digest);
        rollup.push('\n');
        devices.push(DeviceDigest {
            device: name.clone(),
            sha256: digest,
        });
    }
    let payload = EvidencePayload {
        schema: EVIDENCE_SCHEMA.to_string(),
        as_of: report.as_of.clone(),
        policy_sha256: sha256_hex(&canonical(policy)?),
        snapshot_sha256: sha256_hex(rollup.as_bytes()),
        devices,
        report,
        scope,
    };
    let bytes = canonical(&payload)?;
    let signature = key.map(|(key_id, km)| EvidenceSignature {
        alg: EVIDENCE_SIGNATURE_ALG.to_string(),
        key_id: key_id.to_string(),
        value: hmac_sha256_hex(km, SIGNING_CONTEXT, &bytes),
    });
    Ok(EvidenceBundle {
        payload_sha256: sha256_hex(&bytes),
        payload,
        signature,
    })
}

/// Verifies the payload digest and, when `key` is supplied, the HMAC signature.
///
/// # Errors
/// Returns [`SegmentationError`] when the payload cannot be serialized.
pub fn verify_evidence_bundle(
    bundle: &EvidenceBundle,
    key: Option<&KeyMaterial>,
) -> Result<EvidenceVerification, SegmentationError> {
    let bytes = canonical(&bundle.payload)?;
    let digest_valid = sha256_hex(&bytes) == bundle.payload_sha256;
    let signature_valid = match (&bundle.signature, key) {
        (Some(sig), Some(km)) => Some(
            sig.alg == EVIDENCE_SIGNATURE_ALG
                && verify_hmac_sha256_hex(km, SIGNING_CONTEXT, &bytes, &sig.value),
        ),
        (None, Some(_)) => Some(false),
        _ => None,
    };
    Ok(EvidenceVerification {
        digest_valid,
        signature_valid,
    })
}
