//! `PyO3` bindings for local offline credential scanning, `$HC_HMAC$` redaction,
//! `$HC_ENC$` AEAD encryption/decryption, and deploy-guard validation.
//!
//! Strictly local/offline via [`LocalKeyedProvider`]; no external KMS or network
//! I/O is performed.

use std::collections::BTreeMap;
use std::sync::Arc;

use hier_config_core::Platform;
use hier_config_credentials::{
    CredentialService, CryptoError, KeyMaterial, Keyring, LocalKeyedProvider,
    PLAIN_REDACTED_MARKER, PlaceholderKind, SecretCategory, SecretEncoding, SecretFinding,
    validate_deployable,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyString};
use serde::Serialize;

use crate::errors::CredentialDeployError;

const DEFAULT_PASSPHRASE_SALT: &[u8] = b"hier_config_py";

#[derive(Serialize)]
struct ScanFindingJson {
    line: usize,
    start: usize,
    end: usize,
    kind: SecretCategory,
    vendor_syntax: SecretEncoding,
    masked_preview: String,
}

#[derive(Serialize)]
struct PlaceholderMatchJson {
    line: usize,
    start: usize,
    end: usize,
    kind: PlaceholderKind,
}

#[derive(Serialize)]
struct ScanReportJson {
    clean: bool,
    deployable: bool,
    raw_secret_count: usize,
    placeholder_count: usize,
    findings: Vec<ScanFindingJson>,
    placeholders: Vec<PlaceholderMatchJson>,
    category_counts: BTreeMap<SecretCategory, usize>,
    redaction_policy_version: String,
}

fn parse_platform_arg(platform_str: &str) -> PyResult<Platform> {
    platform_str
        .parse::<Platform>()
        .map_err(|err| PyValueError::new_err(format!("unknown platform '{platform_str}': {err}")))
}

fn crypto_err_to_py(err: CryptoError) -> PyErr {
    PyValueError::new_err(err.to_string())
}

enum ParsedKeyId {
    Version(u32),
    Label(String),
}

fn parse_key_id(key_id: Option<&Bound<'_, PyAny>>) -> PyResult<ParsedKeyId> {
    let Some(obj) = key_id else {
        return Ok(ParsedKeyId::Version(1));
    };
    if obj.is_none() {
        return Ok(ParsedKeyId::Version(1));
    }
    if obj.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err("key_id must be int, str, or None"));
    }
    if let Ok(value) = obj.extract::<i64>() {
        let version = u32::try_from(value)
            .ok()
            .filter(|&v| v >= 1)
            .ok_or_else(|| PyValueError::new_err("key_id must be an integer >= 1"))?;
        return Ok(ParsedKeyId::Version(version));
    }
    if let Ok(py_str) = obj.cast::<PyString>() {
        let raw = py_str.to_str()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PyValueError::new_err("key_id must not be empty"));
        }
        let numeric = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        if !numeric.is_empty() && numeric.bytes().all(|b| b.is_ascii_digit()) {
            let version = numeric
                .parse::<u32>()
                .ok()
                .filter(|&v| v >= 1)
                .ok_or_else(|| PyValueError::new_err("key_id version must be >= 1"))?;
            return Ok(ParsedKeyId::Version(version));
        }
        return Ok(ParsedKeyId::Label(trimmed.to_owned()));
    }
    Err(PyTypeError::new_err("key_id must be int, str, or None"))
}

fn build_keyed_service(
    key: &Bound<'_, PyAny>,
    key_id: Option<&Bound<'_, PyAny>>,
) -> PyResult<CredentialService> {
    let parsed_id = parse_key_id(key_id)?;

    let (version, key_material) = if let Ok(py_bytes) = key.cast::<PyBytes>() {
        let bytes = py_bytes.as_bytes();
        if bytes.is_empty() {
            return Err(PyValueError::new_err("credential key must not be empty"));
        }
        match parsed_id {
            ParsedKeyId::Version(v) => {
                let km = if let Ok(exact) = <[u8; 32]>::try_from(bytes) {
                    KeyMaterial::from_bytes(exact)
                } else {
                    KeyMaterial::derive_from_passphrase(bytes, DEFAULT_PASSPHRASE_SALT)
                };
                (v, km)
            }
            ParsedKeyId::Label(label) => {
                let salt = format!("hier_config_py:key_id:{label}");
                (
                    1,
                    KeyMaterial::derive_from_passphrase(bytes, salt.as_bytes()),
                )
            }
        }
    } else if let Ok(py_str) = key.cast::<PyString>() {
        let raw = py_str.to_str()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(PyValueError::new_err("credential key must not be empty"));
        }
        match parsed_id {
            ParsedKeyId::Version(v) => {
                let km = KeyMaterial::from_hex(trimmed).unwrap_or_else(|_| {
                    KeyMaterial::derive_from_passphrase(trimmed.as_bytes(), DEFAULT_PASSPHRASE_SALT)
                });
                (v, km)
            }
            ParsedKeyId::Label(label) => {
                let salt = format!("hier_config_py:key_id:{label}");
                (
                    1,
                    KeyMaterial::derive_from_passphrase(trimmed.as_bytes(), salt.as_bytes()),
                )
            }
        }
    } else {
        return Err(PyTypeError::new_err("credential key must be str or bytes"));
    };

    let keyring = Keyring::new(version, key_material).map_err(crypto_err_to_py)?;
    let provider = Arc::new(LocalKeyedProvider::new(keyring));
    Ok(CredentialService::with_provider(provider))
}

/// Builds a safe single-line masked preview for the line containing `finding`.
///
/// Every detected secret span intersecting that line is replaced with
/// `<REDACTED>` so multi-secret lines (e.g. `SNMPv3` auth + priv) never leak
/// adjacent credentials.
fn build_masked_preview(
    text: &str,
    finding: &SecretFinding,
    all_findings: &[SecretFinding],
) -> String {
    let line_start = text[..finding.start].rfind('\n').map_or(0, |idx| idx + 1);
    let line_end = text[finding.start..]
        .find('\n')
        .map_or(text.len(), |rel| finding.start + rel);
    let trimmed_end = if line_end > line_start && text.as_bytes()[line_end - 1] == b'\r' {
        line_end - 1
    } else {
        line_end
    };

    let mut out = String::with_capacity(trimmed_end.saturating_sub(line_start));
    let mut cursor = line_start;
    for span in all_findings {
        if span.end <= line_start || span.start >= trimmed_end {
            continue;
        }
        let clamp_start = span.start.max(line_start);
        let clamp_end = span.end.min(trimmed_end);
        if clamp_start >= cursor {
            out.push_str(&text[cursor..clamp_start]);
            out.push_str(PLAIN_REDACTED_MARKER);
            cursor = clamp_end;
        }
    }
    if cursor <= trimmed_end {
        out.push_str(&text[cursor..trimmed_end]);
    }
    out
}

/// Scans configuration text for unredacted raw secrets and placeholder tokens,
/// returning a JSON-encoded scan report with safe masked previews.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[gen_stub(override_return_type(type_repr="str", imports=()))]
pub(crate) fn credentials_scan_json(
    #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    #[gen_stub(override_type(type_repr="str", imports=()))] platform: &str,
) -> PyResult<String> {
    let platform = parse_platform_arg(platform)?;
    let report = CredentialService::new_plain().scan_raw_secrets(platform, text);
    let findings = report
        .findings
        .iter()
        .map(|finding| ScanFindingJson {
            line: finding.line_number,
            start: finding.start,
            end: finding.end,
            kind: finding.category,
            vendor_syntax: finding.encoding,
            masked_preview: build_masked_preview(text, finding, &report.findings),
        })
        .collect();
    let placeholders = report
        .placeholders
        .into_iter()
        .map(|item| PlaceholderMatchJson {
            line: item.line_number,
            start: item.start,
            end: item.end,
            kind: item.kind,
        })
        .collect();
    let payload = ScanReportJson {
        clean: report.clean,
        deployable: report.deployable,
        raw_secret_count: report.raw_secret_count,
        placeholder_count: report.placeholder_count,
        findings,
        placeholders,
        category_counts: report.category_counts,
        redaction_policy_version: report.redaction_policy_version,
    };
    serde_json::to_string(&payload)
        .map_err(|err| PyValueError::new_err(format!("failed to serialize scan report: {err}")))
}

/// Redacts detected secrets using equality-preserving keyed `$HC_HMAC$` tokens
/// and returns a JSON-encoded redaction result.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[pyo3(signature = (text, platform, key, key_id = None))]
#[gen_stub(override_return_type(type_repr="str", imports=()))]
pub(crate) fn credentials_redact_hmac_json(
    #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    #[gen_stub(override_type(type_repr="str", imports=()))] platform: &str,
    #[gen_stub(override_type(type_repr="str | bytes", imports=()))] key: &Bound<'_, PyAny>,
    #[gen_stub(override_type(type_repr="int | str | None", imports=()))] key_id: Option<
        &Bound<'_, PyAny>,
    >,
) -> PyResult<String> {
    let platform = parse_platform_arg(platform)?;
    let service = build_keyed_service(key, key_id)?;
    let result = service
        .redact_hmac(platform, text)
        .map_err(crypto_err_to_py)?;
    serde_json::to_string(&result).map_err(|err| {
        PyValueError::new_err(format!("failed to serialize redaction result: {err}"))
    })
}

/// Redacts detected secrets using static `<REDACTED>` placeholders (no key required)
/// and returns a JSON-encoded redaction result.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[gen_stub(override_return_type(type_repr="str", imports=()))]
pub(crate) fn credentials_redact_plain_json(
    #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    #[gen_stub(override_type(type_repr="str", imports=()))] platform: &str,
) -> PyResult<String> {
    let platform = parse_platform_arg(platform)?;
    let result = CredentialService::new_plain().redact_plain(platform, text);
    serde_json::to_string(&result).map_err(|err| {
        PyValueError::new_err(format!("failed to serialize redaction result: {err}"))
    })
}

/// Encrypts detected secrets using reversible `$HC_ENC$` ChaCha20-HMAC AEAD
/// tokens and returns a JSON-encoded encryption result.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[pyo3(signature = (text, platform, key, key_id = None))]
#[gen_stub(override_return_type(type_repr="str", imports=()))]
pub(crate) fn credentials_encrypt_json(
    #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    #[gen_stub(override_type(type_repr="str", imports=()))] platform: &str,
    #[gen_stub(override_type(type_repr="str | bytes", imports=()))] key: &Bound<'_, PyAny>,
    #[gen_stub(override_type(type_repr="int | str | None", imports=()))] key_id: Option<
        &Bound<'_, PyAny>,
    >,
) -> PyResult<String> {
    let platform = parse_platform_arg(platform)?;
    let service = build_keyed_service(key, key_id)?;
    let result = service.encrypt(platform, text).map_err(crypto_err_to_py)?;
    serde_json::to_string(&result).map_err(|err| {
        PyValueError::new_err(format!("failed to serialize encryption result: {err}"))
    })
}

/// Decrypts `$HC_ENC$` tokens back to plaintext using the provided local key
/// and returns a JSON-encoded decryption result.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[pyo3(signature = (text, key, key_id = None))]
#[gen_stub(override_return_type(type_repr="str", imports=()))]
pub(crate) fn credentials_decrypt_json(
    #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
    #[gen_stub(override_type(type_repr="str | bytes", imports=()))] key: &Bound<'_, PyAny>,
    #[gen_stub(override_type(type_repr="int | str | None", imports=()))] key_id: Option<
        &Bound<'_, PyAny>,
    >,
) -> PyResult<String> {
    let service = build_keyed_service(key, key_id)?;
    let result = service.decrypt(text).map_err(crypto_err_to_py)?;
    serde_json::to_string(&result).map_err(|err| {
        PyValueError::new_err(format!("failed to serialize decryption result: {err}"))
    })
}

/// Fails closed with `CredentialDeployError` if any credential placeholder
/// (`$HC_HMAC$`, `$HC_ENC$`, `$HC_REF$`, `<REDACTED>`, `$HC_REDACTED$`) remains.
#[pyo3_stub_gen::derive::gen_stub_pyfunction(module = "hier_config._hier_config_rust")]
#[pyfunction]
#[gen_stub(override_return_type(type_repr="None", imports=()))]
pub(crate) fn credentials_validate_deployable(
    #[gen_stub(override_type(type_repr="str", imports=()))] text: &str,
) -> PyResult<()> {
    validate_deployable(text).map_err(|err| CredentialDeployError::new_err(err.to_string()))
}

/// Registers credential hygiene functions and exception on `_hier_config_rust`.
pub(crate) fn register(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "CredentialDeployError",
        m.py().get_type::<CredentialDeployError>(),
    )?;
    m.add_function(wrap_pyfunction!(credentials_scan_json, m)?)?;
    m.add_function(wrap_pyfunction!(credentials_redact_hmac_json, m)?)?;
    m.add_function(wrap_pyfunction!(credentials_redact_plain_json, m)?)?;
    m.add_function(wrap_pyfunction!(credentials_encrypt_json, m)?)?;
    m.add_function(wrap_pyfunction!(credentials_decrypt_json, m)?)?;
    m.add_function(wrap_pyfunction!(credentials_validate_deployable, m)?)?;
    Ok(())
}
