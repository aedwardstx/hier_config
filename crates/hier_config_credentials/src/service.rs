//! High-level [`CredentialService`] orchestrating vendor-aware secret
//! extraction, reversible normalization, batched keyed HMAC redaction,
//! reversible AEAD encryption/decryption, pre-commit raw-secret scanning,
//! deployability gating, and non-disclosing [`SecretRegistry`] registration.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use hier_config_core::Platform;
use serde::{Deserialize, Serialize};

use super::crypto::{CryptoError, SecretCryptoProvider};
use super::extractor::{SecretCategory, SecretSpan, extract_secret_spans};
use super::normalizer::{SecretEncoding, normalize_secret};
use super::registry::SecretRegistry;
use super::tokens::{
    PLAIN_REDACTED_MARKER, PlaceholderDeployError, PlaceholderMatch, REDACTION_POLICY_VERSION,
    find_enc_token_spans, find_placeholders, validate_deployable,
};

/// Result of [`CredentialService::redact_hmac`] or [`CredentialService::redact_plain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionResult {
    /// Configuration text with all detected raw secrets replaced.
    pub redacted_text: String,
    /// Total number of secret spans replaced.
    pub secrets_redacted: usize,
    /// Breakdown of redacted spans by [`SecretCategory`].
    pub category_counts: BTreeMap<SecretCategory, usize>,
    /// Policy version stamped onto this redaction run.
    pub redaction_policy_version: String,
    /// Key version used when emitting `$HC_HMAC$v<N>:...` tokens (`None` for plain mode).
    pub key_version: Option<u32>,
}

/// Result of [`CredentialService::encrypt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionResult {
    /// Configuration text with raw secrets replaced by `$HC_ENC$v<N>:...` tokens.
    pub encrypted_text: String,
    /// Total number of secret spans encrypted.
    pub secrets_encrypted: usize,
    /// Breakdown of encrypted spans by [`SecretCategory`].
    pub category_counts: BTreeMap<SecretCategory, usize>,
    /// Policy version stamped onto this encryption run.
    pub redaction_policy_version: String,
    /// Keyring version used to seal the ciphertexts.
    pub key_version: u32,
}

/// Result of [`CredentialService::decrypt`].
///
/// Custom [`fmt::Debug`] redacts `decrypted_text` so hydrated configurations
/// never leak into debug logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptionResult {
    /// Hydrated configuration text with `$HC_ENC$` tokens replaced by plaintext.
    pub decrypted_text: String,
    /// Total number of `$HC_ENC$` tokens decrypted.
    pub secrets_decrypted: usize,
}

impl fmt::Debug for DecryptionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecryptionResult")
            .field("decrypted_text", &PLAIN_REDACTED_MARKER)
            .field("secrets_decrypted", &self.secrets_decrypted)
            .finish()
    }
}

/// Single unredacted secret finding emitted by [`CredentialService::scan_raw_secrets`].
///
/// Intentionally omits the raw secret value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    /// 1-based line number of the unredacted secret.
    pub line_number: usize,
    /// Inclusive UTF-8 byte offset.
    pub start: usize,
    /// Exclusive UTF-8 byte offset.
    pub end: usize,
    /// Semantic credential category.
    pub category: SecretCategory,
    /// Observed syntactic encoding.
    pub encoding: SecretEncoding,
}

impl From<SecretSpan> for SecretFinding {
    fn from(span: SecretSpan) -> Self {
        Self {
            line_number: span.line_number,
            start: span.start,
            end: span.end,
            category: span.category,
            encoding: span.encoding,
        }
    }
}

/// Pre-commit / ingestion scanner and deployability report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScanReport {
    /// `true` when zero unredacted raw secrets were detected.
    pub clean: bool,
    /// `true` when zero credential placeholders were detected (safe to push to a device).
    pub deployable: bool,
    /// Total count of unredacted raw secrets detected.
    pub raw_secret_count: usize,
    /// Total count of placeholder tokens detected (`$HC_HMAC$`, `$HC_ENC$`, `$HC_REF$`, `<REDACTED>`).
    pub placeholder_count: usize,
    /// Exact line/offset findings for all unredacted raw secrets.
    pub findings: Vec<SecretFinding>,
    /// Exact line/offset matches for all placeholder tokens.
    pub placeholders: Vec<PlaceholderMatch>,
    /// Breakdown of raw secret findings by [`SecretCategory`].
    pub category_counts: BTreeMap<SecretCategory, usize>,
    /// Policy version applied during this scan.
    pub redaction_policy_version: String,
}

/// High-level credential redaction, encryption, scanning, and deploy-guard service.
#[derive(Debug, Clone)]
pub struct CredentialService {
    provider: Option<Arc<dyn SecretCryptoProvider>>,
    registry: Arc<SecretRegistry>,
}

impl CredentialService {
    /// Creates a zero-key [`CredentialService`] supporting plain redaction,
    /// raw-secret scanning, and deploy-guard checks.
    ///
    /// Keyed operations (`redact_hmac`, `encrypt`, `decrypt`) fail closed with
    /// [`CryptoError::ProviderUnavailable`].
    pub fn new_plain() -> Self {
        Self {
            provider: None,
            registry: Arc::new(SecretRegistry::new()),
        }
    }

    /// Creates a [`CredentialService`] backed by `provider` and a fresh [`SecretRegistry`].
    pub fn with_provider(provider: Arc<dyn SecretCryptoProvider>) -> Self {
        Self {
            provider: Some(provider),
            registry: Arc::new(SecretRegistry::new()),
        }
    }

    /// Creates a [`CredentialService`] backed by `provider` and a shared [`SecretRegistry`].
    pub fn with_provider_and_registry(
        provider: Arc<dyn SecretCryptoProvider>,
        registry: Arc<SecretRegistry>,
    ) -> Self {
        Self {
            provider: Some(provider),
            registry,
        }
    }

    /// Returns `true` when a keyed [`SecretCryptoProvider`] is configured.
    pub const fn has_provider(&self) -> bool {
        self.provider.is_some()
    }

    /// Returns a reference to the shared non-disclosing [`SecretRegistry`].
    pub const fn registry(&self) -> &Arc<SecretRegistry> {
        &self.registry
    }

    /// Redacts all detected raw secrets in `config_text` using equality-preserving
    /// keyed `$HC_HMAC$v<N>:<hex>` tokens.
    ///
    /// Reversible vendor encodings (Cisco Type-7, Junos `$9$`) are normalized to
    /// canonical cleartext bytes before hashing so re-salted backups yield
    /// identical tokens. Unique secrets are deduplicated and hashed in a single
    /// batched call; if zero secrets are found, the crypto provider is skipped.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::ProviderUnavailable`] when no keyed provider is
    /// configured (failing closed—never degrading to unsalted hashing), or
    /// propagates provider errors.
    pub fn redact_hmac(
        &self,
        platform: Platform,
        config_text: &str,
    ) -> Result<RedactionResult, CryptoError> {
        let provider = self
            .provider
            .as_deref()
            .ok_or(CryptoError::ProviderUnavailable(
                "keyed HMAC redaction requires a configured SecretCryptoProvider",
            ))?;
        let spans = extract_secret_spans(platform, config_text);
        if spans.is_empty() {
            return Ok(RedactionResult {
                redacted_text: config_text.to_string(),
                secrets_redacted: 0,
                category_counts: BTreeMap::new(),
                redaction_policy_version: REDACTION_POLICY_VERSION.to_string(),
                key_version: Some(provider.current_key_version()),
            });
        }

        // Normalize and deduplicate canonical secrets before a single batched HMAC call.
        let mut unique_canonical: Vec<Vec<u8>> = Vec::new();
        let mut index_by_bytes: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut span_to_unique: Vec<usize> = Vec::with_capacity(spans.len());

        for span in &spans {
            let raw = &config_text[span.start..span.end];
            let canonical = normalize_secret(raw, span.encoding);
            let idx = if let Some(&existing) = index_by_bytes.get(&canonical) {
                existing
            } else {
                let next = unique_canonical.len();
                index_by_bytes.insert(canonical.clone(), next);
                unique_canonical.push(canonical);
                next
            };
            span_to_unique.push(idx);
        }

        let refs: Vec<&[u8]> = unique_canonical.iter().map(Vec::as_slice).collect();
        let tokens = provider.hmac_batch(&refs)?;

        let mut replacements: Vec<(usize, usize, &str)> = Vec::with_capacity(spans.len());
        let mut category_counts: BTreeMap<SecretCategory, usize> = BTreeMap::new();
        for (span, &uniq_idx) in spans.iter().zip(span_to_unique.iter()) {
            *category_counts.entry(span.category).or_insert(0) += 1;
            replacements.push((span.start, span.end, tokens[uniq_idx].as_str()));
        }

        let redacted_text = apply_replacements(config_text, &replacements);
        Ok(RedactionResult {
            redacted_text,
            secrets_redacted: spans.len(),
            category_counts,
            redaction_policy_version: REDACTION_POLICY_VERSION.to_string(),
            key_version: Some(provider.current_key_version()),
        })
    }

    /// Redacts all detected raw secrets in `config_text` using the static
    /// fail-closed `<REDACTED>` marker (zero key material required).
    pub fn redact_plain(&self, platform: Platform, config_text: &str) -> RedactionResult {
        let spans = extract_secret_spans(platform, config_text);
        if spans.is_empty() {
            return RedactionResult {
                redacted_text: config_text.to_string(),
                secrets_redacted: 0,
                category_counts: BTreeMap::new(),
                redaction_policy_version: REDACTION_POLICY_VERSION.to_string(),
                key_version: None,
            };
        }

        let mut replacements: Vec<(usize, usize, &str)> = Vec::with_capacity(spans.len());
        let mut category_counts: BTreeMap<SecretCategory, usize> = BTreeMap::new();
        for span in &spans {
            *category_counts.entry(span.category).or_insert(0) += 1;
            replacements.push((span.start, span.end, PLAIN_REDACTED_MARKER));
        }

        let redacted_text = apply_replacements(config_text, &replacements);
        RedactionResult {
            redacted_text,
            secrets_redacted: spans.len(),
            category_counts,
            redaction_policy_version: REDACTION_POLICY_VERSION.to_string(),
            key_version: None,
        }
    }

    /// Encrypts all detected raw secrets in `config_text` into reversible AEAD
    /// `$HC_ENC$v<N>:<b64url_nonce>:<b64url_ct_tag>` tokens.
    ///
    /// Already-encrypted or redacted tokens are left untouched (idempotent).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::ProviderUnavailable`] when no keyed provider is
    /// configured, or propagates provider errors.
    pub fn encrypt(
        &self,
        platform: Platform,
        config_text: &str,
    ) -> Result<EncryptionResult, CryptoError> {
        let provider = self
            .provider
            .as_deref()
            .ok_or(CryptoError::ProviderUnavailable(
                "credential encryption requires a configured SecretCryptoProvider",
            ))?;
        let spans = extract_secret_spans(platform, config_text);
        if spans.is_empty() {
            return Ok(EncryptionResult {
                encrypted_text: config_text.to_string(),
                secrets_encrypted: 0,
                category_counts: BTreeMap::new(),
                redaction_policy_version: REDACTION_POLICY_VERSION.to_string(),
                key_version: provider.current_key_version(),
            });
        }

        let plaintexts: Vec<&[u8]> = spans
            .iter()
            .map(|s| &config_text.as_bytes()[s.start..s.end])
            .collect();
        let tokens = provider.encrypt_batch(&plaintexts)?;

        let mut replacements: Vec<(usize, usize, &str)> = Vec::with_capacity(spans.len());
        let mut category_counts: BTreeMap<SecretCategory, usize> = BTreeMap::new();
        for (span, token) in spans.iter().zip(tokens.iter()) {
            *category_counts.entry(span.category).or_insert(0) += 1;
            replacements.push((span.start, span.end, token.as_str()));
        }

        let encrypted_text = apply_replacements(config_text, &replacements);
        Ok(EncryptionResult {
            encrypted_text,
            secrets_encrypted: spans.len(),
            category_counts,
            redaction_policy_version: REDACTION_POLICY_VERSION.to_string(),
            key_version: provider.current_key_version(),
        })
    }

    /// Decrypts all `$HC_ENC$v<N>:...` tokens in `config_text` using the
    /// configured keyring (supporting key rotation across versions) and
    /// registers every decrypted plaintext into the non-disclosing
    /// [`SecretRegistry`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::ProviderUnavailable`] when no keyed provider is
    /// configured, [`CryptoError::AuthenticationFailed`] on tampering or wrong
    /// key, [`CryptoError::UnknownKeyVersion`] if the token's key version is
    /// absent, or [`CryptoError::InvalidCiphertext`] if malformed or non-UTF-8.
    pub fn decrypt(&self, config_text: &str) -> Result<DecryptionResult, CryptoError> {
        let provider = self
            .provider
            .as_deref()
            .ok_or(CryptoError::ProviderUnavailable(
                "credential decryption requires a configured SecretCryptoProvider",
            ))?;
        let token_spans = find_enc_token_spans(config_text);
        if token_spans.is_empty() {
            return Ok(DecryptionResult {
                decrypted_text: config_text.to_string(),
                secrets_decrypted: 0,
            });
        }

        let tokens: Vec<&str> = token_spans
            .iter()
            .map(|&(s, e)| &config_text[s..e])
            .collect();
        let plaintexts_bytes = provider.decrypt_batch(&tokens)?;

        let mut plaintexts: Vec<String> = Vec::with_capacity(plaintexts_bytes.len());
        for bytes in plaintexts_bytes {
            let text = String::from_utf8(bytes).map_err(|_| CryptoError::InvalidCiphertext)?;
            plaintexts.push(text);
        }

        self.registry.register_many(plaintexts.iter().cloned());

        let replacements: Vec<(usize, usize, &str)> = token_spans
            .iter()
            .zip(plaintexts.iter())
            .map(|(&(s, e), pt)| (s, e, pt.as_str()))
            .collect();
        let decrypted_text = apply_replacements(config_text, &replacements);

        Ok(DecryptionResult {
            decrypted_text,
            secrets_decrypted: token_spans.len(),
        })
    }

    /// Scans `config_text` for any unredacted raw secrets or leftover
    /// placeholders (pre-commit / ingestion gate).
    pub fn scan_raw_secrets(&self, platform: Platform, config_text: &str) -> SecretScanReport {
        let spans = extract_secret_spans(platform, config_text);
        let placeholders = find_placeholders(config_text);

        let mut category_counts: BTreeMap<SecretCategory, usize> = BTreeMap::new();
        for span in &spans {
            *category_counts.entry(span.category).or_insert(0) += 1;
        }
        let findings: Vec<SecretFinding> = spans.into_iter().map(SecretFinding::from).collect();
        let raw_secret_count = findings.len();
        let placeholder_count = placeholders.len();

        SecretScanReport {
            clean: raw_secret_count == 0,
            deployable: placeholder_count == 0,
            raw_secret_count,
            placeholder_count,
            findings,
            placeholders,
            category_counts,
            redaction_policy_version: REDACTION_POLICY_VERSION.to_string(),
        }
    }

    /// Hard deploy/push guard: rejects any configuration containing credential
    /// placeholders (`$HC_HMAC$`, `$HC_ENC$`, `$HC_REF$`, `<REDACTED>`,
    /// `$HC_REDACTED$`).
    ///
    /// # Errors
    ///
    /// Returns [`PlaceholderDeployError`] if any placeholder token is present.
    pub fn validate_deployable(&self, config_text: &str) -> Result<(), PlaceholderDeployError> {
        validate_deployable(config_text)
    }
}

impl Default for CredentialService {
    fn default() -> Self {
        Self::new_plain()
    }
}

fn apply_replacements(original: &str, replacements: &[(usize, usize, &str)]) -> String {
    let mut out = String::with_capacity(original.len());
    let mut cursor = 0usize;
    for &(start, end, replacement) in replacements {
        if start >= cursor && end <= original.len() {
            out.push_str(&original[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        }
    }
    out.push_str(&original[cursor..]);
    out
}
