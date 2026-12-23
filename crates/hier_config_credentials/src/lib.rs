//! Credential Redaction, Keyed Tokenization, Authenticated Encryption, and
//! Pre-Commit / Deploy-Guard Service.
//!
//! Provides:
//! - [`tokens`]: Non-overlapping placeholder token grammars (`$HC_HMAC$`,
//!   `$HC_ENC$`, `$HC_REF$`, `<REDACTED>`), `is_placeholder()`, and the
//!   `validate_deployable()` hard push guard.
//! - [`normalizer`]: Pure-Rust Cisco Type-7 and Juniper Junos `$9$` reversible
//!   obfuscation decoders for salt-invariant keyed HMAC normalization.
//! - [`extractor`]: Multi-vendor hybrid lineage + grammar secret span extractor
//!   across all 14 supported [`hier_config_core::Platform`] variants.
//! - [`crypto`]: Pluggable [`SecretCryptoProvider`] trait and pure-Rust
//!   [`LocalKeyedProvider`] with keyed HMAC-SHA256, `ChaCha20` + HMAC-SHA256
//!   Encrypt-then-MAC AEAD, and versioned [`Keyring`] rotation.
//! - [`registry`]: Thread-safe, versioned, non-disclosing [`SecretRegistry`].
//! - [`service`]: High-level [`CredentialService`] facade.

#![forbid(unsafe_code)]

pub mod crypto;
pub mod extractor;
pub mod normalizer;
pub mod registry;
pub mod service;
pub mod tokens;

pub use crypto::{
    CryptoError, KeyMaterial, Keyring, LocalKeyedProvider, SecretCryptoProvider, hmac_sha256_hex,
    sha256_hex, verify_hmac_sha256_hex,
};
pub use extractor::{SecretCategory, SecretSpan, extract_secret_spans};
pub use normalizer::{
    SecretEncoding, decode_cisco_type7, decode_junos_type9, encode_cisco_type7, encode_junos_type9,
    normalize_secret,
};
pub use registry::SecretRegistry;
pub use service::{
    CredentialService, DecryptionResult, EncryptionResult, RedactionResult, SecretFinding,
    SecretScanReport,
};
pub use tokens::{
    ALT_REDACTED_MARKER, ENC_TOKEN_PREFIX, HMAC_TOKEN_PREFIX, PLAIN_REDACTED_MARKER,
    ParsedEncToken, ParsedHmacToken, PlaceholderDeployError, PlaceholderKind, PlaceholderMatch,
    REDACTION_POLICY_VERSION, VAULT_REF_PREFIX, find_placeholders, format_enc_token,
    format_hmac_token, is_placeholder, parse_enc_token, parse_hmac_token, validate_deployable,
};
