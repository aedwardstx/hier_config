//! Canonical non-overlapping credential placeholder token grammars and hard
//! deploy/push guard.
//!
//! All placeholder formats are mutually non-overlapping and self-identifying so
//! repeated redaction, encryption, and scanning passes remain strictly
//! idempotent:
//! - Keyed equality-preserving HMAC: `$HC_HMAC$v<N>:<hex>` (plus legacy
//!   `$HC_HMAC$<hex>` compatibility)
//! - Reversible AEAD encrypted segment:
//!   `$HC_ENC$v<N>:<b64url_nonce>:<b64url_ct_tag>`
//! - Plain fail-closed marker: `<REDACTED>` or `$HC_REDACTED$`
//! - External vault reference: `$HC_REF$<path>|<version>[<key>]`

use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Canonical policy version stamped onto every redaction and scan output.
pub const REDACTION_POLICY_VERSION: &str = "1.0.0";

/// Prefix for equality-preserving keyed HMAC tokens.
pub const HMAC_TOKEN_PREFIX: &str = "$HC_HMAC$";

/// Prefix for reversible AEAD-encrypted credential tokens.
pub const ENC_TOKEN_PREFIX: &str = "$HC_ENC$";

/// Primary fail-closed plain redaction marker.
pub const PLAIN_REDACTED_MARKER: &str = "<REDACTED>";

/// Alternate token-style plain redaction marker.
pub const ALT_REDACTED_MARKER: &str = "$HC_REDACTED$";

/// Prefix for external vault reference tokens.
pub const VAULT_REF_PREFIX: &str = "$HC_REF$";

/// Classification of a detected credential placeholder token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaceholderKind {
    /// Equality-preserving keyed HMAC token (`$HC_HMAC$...`).
    Hmac,
    /// Reversible AEAD-encrypted segment (`$HC_ENC$...`).
    Encrypted,
    /// Static fail-closed redaction marker (`<REDACTED>` / `$HC_REDACTED$`).
    Redacted,
    /// External vault reference (`$HC_REF$...`).
    VaultRef,
}

/// Parsed fields of a `$HC_HMAC$` token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedHmacToken {
    /// Key version (`Some(N)` for `$HC_HMAC$v<N>:<hex>`, `None` for legacy `$HC_HMAC$<hex>`).
    pub key_version: Option<u32>,
    /// Lowercase hexadecimal digest payload.
    pub digest_hex: String,
}

/// Parsed fields of a `$HC_ENC$` token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedEncToken {
    /// Keyring version used to seal this ciphertext.
    pub key_version: u32,
    /// Unpadded URL-safe Base64-encoded 12-byte nonce.
    pub nonce_b64: String,
    /// Unpadded URL-safe Base64-encoded `ciphertext || auth_tag`.
    pub ciphertext_tag_b64: String,
}

/// Byte-span location of a placeholder token discovered in configuration text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceholderMatch {
    /// 1-based line number where the placeholder starts.
    pub line_number: usize,
    /// Inclusive UTF-8 byte offset in the input text.
    pub start: usize,
    /// Exclusive UTF-8 byte offset in the input text.
    pub end: usize,
    /// Kind of placeholder token matched.
    pub kind: PlaceholderKind,
}

/// Hard deploy/push guard error returned when a configuration still contains
/// credential placeholders that must never be pushed to a live network device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceholderDeployError {
    /// All placeholder occurrences blocking deployment.
    pub matches: Vec<PlaceholderMatch>,
}

impl fmt::Display for PlaceholderDeployError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "deployment blocked: configuration contains {} credential placeholder(s)",
            self.matches.len()
        )?;
        if let Some(first) = self.matches.first() {
            write!(f, " (first {:?} on line {})", first.kind, first.line_number)?;
        }
        Ok(())
    }
}

impl std::error::Error for PlaceholderDeployError {}

static PLACEHOLDER_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\$HC_HMAC\$(?:v[1-9][0-9]*:[0-9a-fA-F]{16,64}|[0-9a-fA-F]{16,64})|\$HC_ENC\$v[1-9][0-9]*:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+|\$HC_REF\$[^\s\x22';]+|\$HC_REDACTED\$|<REDACTED>",
    )
    .expect("canonical placeholder regex must compile")
});

static ENC_TOKEN_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$HC_ENC\$v[1-9][0-9]*:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+")
        .expect("canonical encrypted token regex must compile")
});

/// Formats a versioned keyed HMAC token as `$HC_HMAC$v<version>:<lowercase_hex>`.
pub fn format_hmac_token(key_version: u32, digest_bytes: &[u8]) -> String {
    let mut out = String::with_capacity(16 + digest_bytes.len() * 2);
    out.push_str(HMAC_TOKEN_PREFIX);
    out.push('v');
    out.push_str(&key_version.to_string());
    out.push(':');
    for &byte in digest_bytes {
        use fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parses a `$HC_HMAC$` token (versioned `$HC_HMAC$v<N>:<hex>` or legacy `$HC_HMAC$<hex>`).
pub fn parse_hmac_token(token: &str) -> Option<ParsedHmacToken> {
    let body = token.strip_prefix(HMAC_TOKEN_PREFIX)?;
    if let Some(rest) = body.strip_prefix('v') {
        let (ver_str, hex) = rest.split_once(':')?;
        let key_version = ver_str.parse::<u32>().ok().filter(|&v| v > 0)?;
        if is_valid_hex_digest(hex) {
            return Some(ParsedHmacToken {
                key_version: Some(key_version),
                digest_hex: hex.to_ascii_lowercase(),
            });
        }
        return None;
    }
    if is_valid_hex_digest(body) {
        return Some(ParsedHmacToken {
            key_version: None,
            digest_hex: body.to_ascii_lowercase(),
        });
    }
    None
}

/// Formats a versioned AEAD encrypted token as
/// `$HC_ENC$v<version>:<nonce_b64>:<ciphertext_tag_b64>`.
pub fn format_enc_token(key_version: u32, nonce_b64: &str, ciphertext_tag_b64: &str) -> String {
    format!("{ENC_TOKEN_PREFIX}v{key_version}:{nonce_b64}:{ciphertext_tag_b64}")
}

/// Parses a `$HC_ENC$v<N>:<b64url_nonce>:<b64url_ct_tag>` token.
pub fn parse_enc_token(token: &str) -> Option<ParsedEncToken> {
    let body = token.strip_prefix(ENC_TOKEN_PREFIX)?;
    let rest = body.strip_prefix('v')?;
    let (ver_str, after_ver) = rest.split_once(':')?;
    let key_version = ver_str.parse::<u32>().ok().filter(|&v| v > 0)?;
    let (nonce_b64, ciphertext_tag_b64) = after_ver.split_once(':')?;
    if nonce_b64.is_empty()
        || ciphertext_tag_b64.is_empty()
        || ciphertext_tag_b64.contains(':')
        || !is_valid_b64url(nonce_b64)
        || !is_valid_b64url(ciphertext_tag_b64)
    {
        return None;
    }
    Some(ParsedEncToken {
        key_version,
        nonce_b64: nonce_b64.to_string(),
        ciphertext_tag_b64: ciphertext_tag_b64.to_string(),
    })
}

/// Returns `true` if `value` (after trimming optional surrounding whitespace or
/// quotes) is a canonical credential placeholder token.
pub fn is_placeholder(value: &str) -> bool {
    let trimmed = value.trim().trim_matches('"').trim_matches('\'');
    if trimmed == PLAIN_REDACTED_MARKER || trimmed == ALT_REDACTED_MARKER {
        return true;
    }
    if parse_hmac_token(trimmed).is_some() || parse_enc_token(trimmed).is_some() {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix(VAULT_REF_PREFIX) {
        return !rest.is_empty() && !rest.chars().any(char::is_whitespace);
    }
    false
}

/// Finds all canonical credential placeholder tokens in `config_text`.
pub fn find_placeholders(config_text: &str) -> Vec<PlaceholderMatch> {
    let line_starts = compute_line_starts(config_text);
    PLACEHOLDER_REGEX
        .find_iter(config_text)
        .map(|m| {
            let text = m.as_str();
            let kind = if text.starts_with(HMAC_TOKEN_PREFIX) {
                PlaceholderKind::Hmac
            } else if text.starts_with(ENC_TOKEN_PREFIX) {
                PlaceholderKind::Encrypted
            } else if text.starts_with(VAULT_REF_PREFIX) {
                PlaceholderKind::VaultRef
            } else {
                PlaceholderKind::Redacted
            };
            PlaceholderMatch {
                line_number: line_number_for_offset(&line_starts, m.start()),
                start: m.start(),
                end: m.end(),
                kind,
            }
        })
        .collect()
}

/// Finds all `$HC_ENC$v<N>:...` byte spans `(start, end)` in `config_text`.
pub(crate) fn find_enc_token_spans(config_text: &str) -> Vec<(usize, usize)> {
    ENC_TOKEN_REGEX
        .find_iter(config_text)
        .map(|m| (m.start(), m.end()))
        .collect()
}

/// Hard deploy/push guard: rejects any configuration containing `$HC_HMAC$`,
/// `$HC_ENC$`, `$HC_REF$`, `<REDACTED>`, or `$HC_REDACTED$` placeholders.
///
/// # Errors
///
/// Returns [`PlaceholderDeployError`] listing every placeholder location when
/// the configuration is not safe to push to a live device.
pub fn validate_deployable(config_text: &str) -> Result<(), PlaceholderDeployError> {
    let matches = find_placeholders(config_text);
    if matches.is_empty() {
        Ok(())
    } else {
        Err(PlaceholderDeployError { matches })
    }
}

fn is_valid_hex_digest(s: &str) -> bool {
    (16..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_b64url(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(crate) fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

pub(crate) fn line_number_for_offset(line_starts: &[usize], offset: usize) -> usize {
    match line_starts.binary_search(&offset) {
        Ok(idx) => idx + 1,
        Err(idx) => idx,
    }
}
