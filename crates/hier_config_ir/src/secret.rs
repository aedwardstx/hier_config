//! Secret redaction wrapper and residual-line secret scrubbing.
//!
//! [`SecretValue`] ensures modeled credentials (such as BGP MD5 keys or SNMP
//! communities) are redacted in [`fmt::Debug`], [`fmt::Display`], error
//! payloads, and default `serde` serialization unless explicitly revealed via
//! [`SecretValue::reveal`] or [`serialize_with_secrets`].

use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cell::Cell;
use std::fmt;
use std::sync::LazyLock;

/// Canonical placeholder emitted when secret material is redacted.
pub const REDACTION_PLACEHOLDER: &str = "<REDACTED>";

thread_local! {
    static INCLUDE_SECRETS_IN_SERDE: Cell<bool> = const { Cell::new(false) };
}

struct SecretSerdeGuard {
    previous: bool,
}

impl Drop for SecretSerdeGuard {
    fn drop(&mut self) {
        INCLUDE_SECRETS_IN_SERDE.with(|flag| flag.set(self.previous));
    }
}

/// Runs `f` with `serde` secret serialization controlled by `include_secrets`.
///
/// By default, [`SecretValue`] serializes as [`REDACTION_PLACEHOLDER`]. Pass
/// `include_secrets = true` only when exporting configuration snapshots to an
/// authorized sink. The previous thread-local setting is always restored on
/// exit, including across panics.
pub fn serialize_with_secrets<F, R>(include_secrets: bool, f: F) -> R
where
    F: FnOnce() -> R,
{
    let previous = INCLUDE_SECRETS_IN_SERDE.with(|flag| {
        let prev = flag.get();
        flag.set(include_secrets);
        prev
    });
    let _guard = SecretSerdeGuard { previous };
    f()
}

/// A sensitive configuration string (password, hash, community, or key).
///
/// Redacts its cleartext value in [`fmt::Debug`], [`fmt::Display`], and default
/// [`Serialize`] output. Call [`Self::reveal`] (or wrap serialization in
/// [`serialize_with_secrets`]) to access the raw value explicitly.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SecretValue {
    value: String,
}

impl SecretValue {
    /// Wraps a sensitive string in a [`SecretValue`].
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
        }
    }

    /// Explicitly reveals the underlying cleartext secret.
    pub fn reveal(&self) -> &str {
        &self.value
    }

    /// Consumes the wrapper and returns the underlying cleartext string.
    pub fn into_inner(self) -> String {
        self.value
    }

    /// Returns `true` if the underlying secret string is empty.
    pub const fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    /// Returns the byte length of the underlying secret string.
    pub const fn len(&self) -> usize {
        self.value.len()
    }
}

impl From<String> for SecretValue {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretValue {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretValue({REDACTION_PLACEHOLDER})")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTION_PLACEHOLDER)
    }
}

impl Serialize for SecretValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let reveal = INCLUDE_SECRETS_IN_SERDE.with(Cell::get);
        if reveal {
            serializer.serialize_str(&self.value)
        } else {
            serializer.serialize_str(REDACTION_PLACEHOLDER)
        }
    }
}

impl<'de> Deserialize<'de> for SecretValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::new(raw))
    }
}

struct RedactionRule {
    regex: Regex,
    replacement: &'static str,
}

static SECRET_REDACTION_RULES: LazyLock<Vec<RedactionRule>> = LazyLock::new(|| {
    let specs: &[(&str, &str)] = &[
        // Junos / quoted secret fields first so quoted strings containing spaces
        // are redacted as a single unit before unquoted token matching runs.
        (
            r#"(?i)(\b(?:secret|password|encrypted-password|authentication-key|pre-shared-key|community)\s+)"[^"]+""#,
            r#"${1}"<REDACTED>""#,
        ),
        // Cisco/Arista/NX-OS/XR: `enable secret [level N] [0|5|7|8|9] <hash>`,
        // `username <user> secret [0|5|7|8|9] <hash>`, `password [0|5|7|8|9] <val>`,
        // `key-string [0|7] <val>`, `pre-shared-key [0|6|7] <val>`, `key [0|7] <val>`.
        (
            r#"(?i)(\b(?:enable\s+secret|secret|password|encrypted-password|key-string|pre-shared-key|authentication-key|md5|tacacs-server\s+key|radius-server\s+key|key)\s+(?:(?:level\s+\d+\s+)?[0-9]\s+)?)([^"\s]\S*)"#,
            "${1}<REDACTED>",
        ),
        // SNMP community strings: `snmp-server community <community> [RO|RW ...]`
        // and Junos `snmp community <community> ...`.
        (
            r#"(?i)(\bsnmp(?:-server)?\s+community\s+)([^"\s]\S*)"#,
            "${1}<REDACTED>",
        ),
    ];

    specs
        .iter()
        .map(|(pattern, replacement)| RedactionRule {
            regex: Regex::new(pattern).expect("built-in secret redaction regex must compile"),
            replacement,
        })
        .collect()
});

/// Redacts known vendor secret-bearing tokens from a single configuration line.
///
/// Used when formatting unmodeled residual summaries in error payloads so
/// password hashes, SNMP communities, and BGP/VPN keys are never echoed in logs.
pub fn redact_secret_line(line: &str) -> String {
    let mut current = line.to_string();
    for rule in SECRET_REDACTION_RULES.iter() {
        let replaced = rule.regex.replace_all(&current, rule.replacement);
        if let std::borrow::Cow::Owned(next) = replaced {
            current = next;
        }
    }
    current
}

/// Redacts every line in a configuration lineage path.
pub fn redact_lineage(lineage: &[String]) -> Vec<String> {
    lineage
        .iter()
        .map(|line| redact_secret_line(line))
        .collect()
}
