//! REST & MCP DTOs and handlers for the Credential Redaction, Scanning &
//! Authenticated Encryption service (`POST /api/v1/credentials/*` and
//! read-only MCP `scan_credentials`).
//!
//! Security invariants:
//! - Request/response types containing raw or decrypted configuration text
//!   implement custom [`fmt::Debug`] that redacts those fields so credentials
//!   never leak into server logs or diagnostic bundles.
//! - Keyed HMAC, encryption, and decryption are strictly key-gated: when no
//!   keyring is configured on [`crate::registry::AppState`], they fail closed
//!   with `403 Forbidden`.
//! - `encrypt` requires [`Capability::Mutate`] and `decrypt` requires
//!   [`Capability::Admin`], so both are automatically disabled in `--read-only`
//!   mode.
//! - MCP exposes ONLY read-only `scan_credentials` (never decryption).

use std::collections::BTreeMap;
use std::fmt;

use hier_config_codecs::detect_platform_from_text;
use hier_config_core::Platform;
use hier_config_credentials::{
    CredentialService, CryptoError, PLAIN_REDACTED_MARKER, PlaceholderKind, SecretCategory,
    SecretEncoding,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "openapi")]
use utoipa::ToSchema;

use crate::error::ServerError;
use crate::inventory::parse_inventory_platform;
use crate::principal::{Capability, Principal};

/// Redaction mode for `POST /api/v1/credentials/redact`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RedactMode {
    /// Static fail-closed `<REDACTED>` marker (zero key material required).
    #[default]
    Plain,
    /// Equality-preserving keyed `$HC_HMAC$v<N>:<hex>` tokenization (requires keyring).
    Hmac,
}

/// Request body for `POST /api/v1/credentials/redact`.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RedactRequest {
    /// Optional platform identifier (e.g. `"cisco_ios"`, `"juniper_junos"`).
    /// Auto-detected from `config_text` when omitted.
    #[serde(default)]
    pub platform: Option<String>,
    /// Raw device configuration text to redact.
    pub config_text: String,
    /// Redaction mode (`"plain"` default, or `"hmac"` when a keyring is configured).
    #[serde(default)]
    pub mode: RedactMode,
}

impl fmt::Debug for RedactRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedactRequest")
            .field("platform", &self.platform)
            .field("config_text", &PLAIN_REDACTED_MARKER)
            .field("mode", &self.mode)
            .finish()
    }
}

/// Response body for `POST /api/v1/credentials/redact`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RedactResponse {
    /// Redacted configuration text.
    pub redacted_text: String,
    /// Total number of secret spans replaced.
    pub secrets_redacted: usize,
    /// Breakdown of redacted secrets by category name.
    pub category_counts: BTreeMap<String, usize>,
    /// Canonical redaction policy version.
    pub redaction_policy_version: String,
    /// Key version used for `$HC_HMAC$v<N>:...` tokens (`None` in plain mode).
    pub key_version: Option<u32>,
    /// Mode applied (`plain` or `hmac`).
    pub mode: RedactMode,
    /// Effective platform name used during extraction.
    pub platform: String,
}

/// Request body for `POST /api/v1/credentials/scan`.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ScanCredentialsRequest {
    /// Optional platform identifier (auto-detected when omitted).
    #[serde(default)]
    pub platform: Option<String>,
    /// Configuration text to scan for raw secrets and placeholder tokens.
    pub config_text: String,
}

impl fmt::Debug for ScanCredentialsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanCredentialsRequest")
            .field("platform", &self.platform)
            .field("config_text", &PLAIN_REDACTED_MARKER)
            .finish()
    }
}

/// Single unredacted secret finding DTO (never includes the secret value).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct SecretFindingDto {
    /// 1-based line number.
    pub line_number: usize,
    /// Inclusive UTF-8 byte offset.
    pub start: usize,
    /// Exclusive UTF-8 byte offset.
    pub end: usize,
    /// Credential category (`local_and_aaa`, `routing_and_fhrp`, `vpn_and_crypto`, `management_and_telemetry`).
    pub category: String,
    /// Observed syntactic encoding (`cleartext`, `cisco_type7`, `junos_type9`, `vendor_hash`, `base64_or_pem`, `unknown`).
    pub encoding: String,
}

/// Single placeholder match DTO for deployability gating.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct PlaceholderMatchDto {
    /// 1-based line number.
    pub line_number: usize,
    /// Inclusive UTF-8 byte offset.
    pub start: usize,
    /// Exclusive UTF-8 byte offset.
    pub end: usize,
    /// Placeholder kind (`hmac`, `encrypted`, `redacted`, `vault_ref`).
    pub kind: String,
}

/// Response body for `POST /api/v1/credentials/scan` and MCP `scan_credentials`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ScanCredentialsResponse {
    /// `true` when zero unredacted raw secrets were detected.
    pub clean: bool,
    /// `true` when zero credential placeholders remain (safe to push to a device).
    pub deployable: bool,
    /// Count of unredacted raw secrets.
    pub raw_secret_count: usize,
    /// Count of credential placeholder tokens.
    pub placeholder_count: usize,
    /// Exact locations of unredacted raw secrets (values omitted).
    pub findings: Vec<SecretFindingDto>,
    /// Exact locations of placeholder tokens blocking deployment.
    pub placeholders: Vec<PlaceholderMatchDto>,
    /// Breakdown of raw secret findings by category.
    pub category_counts: BTreeMap<String, usize>,
    /// Canonical redaction policy version.
    pub redaction_policy_version: String,
    /// Effective platform name used during scanning.
    pub platform: String,
}

/// Request body for `POST /api/v1/credentials/encrypt`.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct EncryptCredentialsRequest {
    /// Optional platform identifier (auto-detected when omitted).
    #[serde(default)]
    pub platform: Option<String>,
    /// Raw configuration text whose secrets will be encrypted into `$HC_ENC$` tokens.
    pub config_text: String,
}

impl fmt::Debug for EncryptCredentialsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptCredentialsRequest")
            .field("platform", &self.platform)
            .field("config_text", &PLAIN_REDACTED_MARKER)
            .finish()
    }
}

/// Response body for `POST /api/v1/credentials/encrypt`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct EncryptCredentialsResponse {
    /// Configuration text with secrets replaced by `$HC_ENC$v<N>:...` tokens.
    pub encrypted_text: String,
    /// Total number of secret spans encrypted.
    pub secrets_encrypted: usize,
    /// Breakdown of encrypted secrets by category.
    pub category_counts: BTreeMap<String, usize>,
    /// Canonical redaction policy version.
    pub redaction_policy_version: String,
    /// Keyring version used to seal ciphertexts.
    pub key_version: u32,
    /// Effective platform name used during extraction.
    pub platform: String,
}

/// Request body for `POST /api/v1/credentials/decrypt`.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct DecryptCredentialsRequest {
    /// Configuration text containing `$HC_ENC$v<N>:...` tokens to hydrate.
    pub config_text: String,
}

impl fmt::Debug for DecryptCredentialsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptCredentialsRequest")
            .field("config_text", &PLAIN_REDACTED_MARKER)
            .finish()
    }
}

/// Response body for `POST /api/v1/credentials/decrypt`.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct DecryptCredentialsResponse {
    /// Hydrated configuration text with `$HC_ENC$` tokens decrypted.
    pub decrypted_text: String,
    /// Number of `$HC_ENC$` tokens decrypted.
    pub secrets_decrypted: usize,
}

impl fmt::Debug for DecryptCredentialsResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptCredentialsResponse")
            .field("decrypted_text", &PLAIN_REDACTED_MARKER)
            .field("secrets_decrypted", &self.secrets_decrypted)
            .finish()
    }
}

/// Executes credential redaction (`plain` or key-gated `hmac`).
///
/// # Errors
///
/// Returns [`ServerError::Forbidden`] if insufficient capability or if `hmac`
/// mode is requested without a configured keyring, or [`ServerError::BadRequest`]
/// if `platform` is unrecognized.
pub fn redact_credentials(
    svc: &CredentialService,
    principal: &Principal,
    req: &RedactRequest,
) -> Result<RedactResponse, ServerError> {
    principal.require(Capability::ReadOnly)?;
    let platform = resolve_platform(req.platform.as_deref(), &req.config_text)?;
    let result = match req.mode {
        RedactMode::Plain => svc.redact_plain(platform, &req.config_text),
        RedactMode::Hmac => svc
            .redact_hmac(platform, &req.config_text)
            .map_err(map_crypto_error)?,
    };
    Ok(RedactResponse {
        redacted_text: result.redacted_text,
        secrets_redacted: result.secrets_redacted,
        category_counts: format_category_counts(&result.category_counts),
        redaction_policy_version: result.redaction_policy_version,
        key_version: result.key_version,
        mode: req.mode,
        platform: platform_name(platform).to_string(),
    })
}

/// Executes read-only raw-secret and placeholder scanning.
///
/// # Errors
///
/// Returns [`ServerError::Forbidden`] if insufficient capability or
/// [`ServerError::BadRequest`] if `platform` is unrecognized.
pub fn scan_credentials(
    svc: &CredentialService,
    principal: &Principal,
    req: &ScanCredentialsRequest,
) -> Result<ScanCredentialsResponse, ServerError> {
    principal.require(Capability::ReadOnly)?;
    let platform = resolve_platform(req.platform.as_deref(), &req.config_text)?;
    let report = svc.scan_raw_secrets(platform, &req.config_text);
    Ok(ScanCredentialsResponse {
        clean: report.clean,
        deployable: report.deployable,
        raw_secret_count: report.raw_secret_count,
        placeholder_count: report.placeholder_count,
        findings: report
            .findings
            .into_iter()
            .map(|f| SecretFindingDto {
                line_number: f.line_number,
                start: f.start,
                end: f.end,
                category: category_name(f.category).to_string(),
                encoding: encoding_name(f.encoding).to_string(),
            })
            .collect(),
        placeholders: report
            .placeholders
            .into_iter()
            .map(|p| PlaceholderMatchDto {
                line_number: p.line_number,
                start: p.start,
                end: p.end,
                kind: placeholder_kind_name(p.kind).to_string(),
            })
            .collect(),
        category_counts: format_category_counts(&report.category_counts),
        redaction_policy_version: report.redaction_policy_version,
        platform: platform_name(platform).to_string(),
    })
}

/// Executes key-gated AEAD encryption of raw credentials (`Capability::Mutate` required).
///
/// # Errors
///
/// Returns [`ServerError::Forbidden`] in read-only mode or when no keyring is configured.
pub fn encrypt_credentials(
    svc: &CredentialService,
    principal: &Principal,
    req: &EncryptCredentialsRequest,
) -> Result<EncryptCredentialsResponse, ServerError> {
    principal.require(Capability::Mutate)?;
    if !svc.has_provider() {
        return Err(ServerError::Forbidden(
            "credential encryption is disabled: no keyring configured on server".to_string(),
        ));
    }
    let platform = resolve_platform(req.platform.as_deref(), &req.config_text)?;
    let result = svc
        .encrypt(platform, &req.config_text)
        .map_err(map_crypto_error)?;
    Ok(EncryptCredentialsResponse {
        encrypted_text: result.encrypted_text,
        secrets_encrypted: result.secrets_encrypted,
        category_counts: format_category_counts(&result.category_counts),
        redaction_policy_version: result.redaction_policy_version,
        key_version: result.key_version,
        platform: platform_name(platform).to_string(),
    })
}

/// Executes key-gated AEAD decryption of `$HC_ENC$` tokens (`Capability::Admin` required).
///
/// # Errors
///
/// Returns [`ServerError::Forbidden`] in read-only mode or when no keyring is
/// configured, or [`ServerError::BadRequest`] on authentication/tamper failure.
pub fn decrypt_credentials(
    svc: &CredentialService,
    principal: &Principal,
    req: &DecryptCredentialsRequest,
) -> Result<DecryptCredentialsResponse, ServerError> {
    principal.require(Capability::Admin)?;
    if !svc.has_provider() {
        return Err(ServerError::Forbidden(
            "credential decryption is disabled: no keyring configured on server".to_string(),
        ));
    }
    let result = svc.decrypt(&req.config_text).map_err(map_crypto_error)?;
    Ok(DecryptCredentialsResponse {
        decrypted_text: result.decrypted_text,
        secrets_decrypted: result.secrets_decrypted,
    })
}

fn resolve_platform(platform: Option<&str>, config_text: &str) -> Result<Platform, ServerError> {
    match platform.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => parse_inventory_platform(raw)
            .ok_or_else(|| ServerError::BadRequest(format!("unknown platform '{raw}'"))),
        None => Ok(detect_platform_from_text(config_text)),
    }
}

fn map_crypto_error(err: CryptoError) -> ServerError {
    match err {
        CryptoError::ProviderUnavailable(_) => ServerError::Forbidden(err.to_string()),
        CryptoError::UnknownKeyVersion(_)
        | CryptoError::InvalidKeyMaterial(_)
        | CryptoError::InvalidCiphertext
        | CryptoError::AuthenticationFailed => ServerError::BadRequest(err.to_string()),
        CryptoError::RandomGenerationFailed => ServerError::Internal(err.to_string()),
    }
}

fn format_category_counts(counts: &BTreeMap<SecretCategory, usize>) -> BTreeMap<String, usize> {
    counts
        .iter()
        .map(|(&cat, &count)| (category_name(cat).to_string(), count))
        .collect()
}

const fn category_name(cat: SecretCategory) -> &'static str {
    match cat {
        SecretCategory::LocalAndAaa => "local_and_aaa",
        SecretCategory::RoutingAndFhrp => "routing_and_fhrp",
        SecretCategory::VpnAndCrypto => "vpn_and_crypto",
        SecretCategory::ManagementAndTelemetry => "management_and_telemetry",
    }
}

const fn encoding_name(enc: SecretEncoding) -> &'static str {
    match enc {
        SecretEncoding::Cleartext => "cleartext",
        SecretEncoding::CiscoType7 => "cisco_type7",
        SecretEncoding::JunosType9 => "junos_type9",
        SecretEncoding::VendorHash => "vendor_hash",
        SecretEncoding::Base64OrPem => "base64_or_pem",
        SecretEncoding::Unknown => "unknown",
    }
}

const fn placeholder_kind_name(kind: PlaceholderKind) -> &'static str {
    match kind {
        PlaceholderKind::Hmac => "hmac",
        PlaceholderKind::Encrypted => "encrypted",
        PlaceholderKind::Redacted => "redacted",
        PlaceholderKind::VaultRef => "vault_ref",
    }
}

const fn platform_name(platform: Platform) -> &'static str {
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
