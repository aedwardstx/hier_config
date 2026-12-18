//! Vendor-independent semantic diffing for [`NeutralConfig`].
//!
//! Compares two [`NeutralConfig`] values across all 10 semantic domains and
//! produces deterministic, path-qualified [`SemanticDiffEntry`] records with
//! [`crate::SecretValue`] fields redacted by default.

use crate::schema::NeutralConfig;
use crate::secret::serialize_with_secrets;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// Classification of a single semantic delta between two [`NeutralConfig`] values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Field or entry was added in the target configuration.
    Added,
    /// Field or entry was removed from the baseline configuration.
    Removed,
    /// Field or entry exists in both configurations with different values.
    Modified,
}

impl ChangeKind {
    /// Returns the canonical snake-case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
        }
    }
}

/// A single structured semantic delta between two [`NeutralConfig`] instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticDiffEntry {
    /// Top-level domain name (`"system"`, `"vrfs"`, `"interfaces"`, `"routing"`, `"policy"`,
    /// `"switching"`, `"security"`, `"overlays"`, `"services"`, `"management"`, `"custom"`, `"secrets"`).
    pub domain: String,
    /// Dotted canonical path within the configuration (e.g. `"interfaces.Ethernet1.mtu"`).
    pub path: String,
    /// Whether the path was added, removed, or modified.
    pub change_kind: ChangeKind,
    /// Baseline JSON value (`None` for [`ChangeKind::Added`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Value>,
    /// Target JSON value (`None` for [`ChangeKind::Removed`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Value>,
}

/// Structured result of [`NeutralConfig::semantic_diff`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SemanticDiff {
    /// Deterministically sorted list of semantic differences.
    #[serde(default)]
    pub entries: Vec<SemanticDiffEntry>,
}

impl SemanticDiff {
    /// Returns `true` when there are no semantic differences.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the number of semantic differences.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns all entries belonging to a specific top-level domain.
    #[must_use]
    pub fn by_domain(&self, domain: &str) -> Vec<&SemanticDiffEntry> {
        self.entries.iter().filter(|e| e.domain == domain).collect()
    }
}

/// Transient/bookkeeping fields excluded from pure semantic diffing so cross-vendor
/// lowered configs expressing identical intent produce an empty diff.
const IGNORED_TOP_LEVEL_FIELDS: &[&str] = &[
    "defined_structures",
    "structure_references",
    "dormant_structures",
];

fn diff_values(
    domain: &str,
    path: &str,
    before: Option<&Value>,
    after: Option<&Value>,
    out: &mut Vec<SemanticDiffEntry>,
) {
    match (before, after) {
        (None, None) => {}
        (None, Some(a)) => {
            if is_empty_container(a) {
                return;
            }
            out.push(SemanticDiffEntry {
                domain: domain.to_string(),
                path: path.to_string(),
                change_kind: ChangeKind::Added,
                before: None,
                after: Some(a.clone()),
            });
        }
        (Some(b), None) => {
            if is_empty_container(b) {
                return;
            }
            out.push(SemanticDiffEntry {
                domain: domain.to_string(),
                path: path.to_string(),
                change_kind: ChangeKind::Removed,
                before: Some(b.clone()),
                after: None,
            });
        }
        (Some(b), Some(a)) => {
            if b == a {
                return;
            }
            if let (Value::Object(bm), Value::Object(am)) = (b, a) {
                let mut keys: BTreeSet<&str> = BTreeSet::new();
                for k in bm.keys() {
                    keys.insert(k.as_str());
                }
                for k in am.keys() {
                    keys.insert(k.as_str());
                }
                for k in keys {
                    let child_path = if path.is_empty() {
                        k.to_string()
                    } else {
                        format!("{path}.{k}")
                    };
                    diff_values(domain, &child_path, bm.get(k), am.get(k), out);
                }
            } else {
                out.push(SemanticDiffEntry {
                    domain: domain.to_string(),
                    path: path.to_string(),
                    change_kind: ChangeKind::Modified,
                    before: Some(b.clone()),
                    after: Some(a.clone()),
                });
            }
        }
    }
}

fn is_empty_container(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Object(m) => m.is_empty(),
        Value::Array(a) => a.is_empty(),
        _ => false,
    }
}

impl NeutralConfig {
    /// Computes a deterministic, vendor-independent [`SemanticDiff`] from `self` to `target`.
    ///
    /// [`crate::SecretValue`] fields are redacted (`"<REDACTED>"`) by default.
    #[must_use]
    pub fn semantic_diff(&self, target: &Self) -> SemanticDiff {
        self.semantic_diff_with_options(target, false)
    }

    /// Computes a [`SemanticDiff`] from `self` to `target`, optionally including cleartext secrets.
    #[must_use]
    pub fn semantic_diff_with_options(&self, target: &Self, include_secrets: bool) -> SemanticDiff {
        let (before_val, after_val) = serialize_with_secrets(include_secrets, || {
            (
                serde_json::to_value(self).unwrap_or(Value::Null),
                serde_json::to_value(target).unwrap_or(Value::Null),
            )
        });

        let mut entries = Vec::new();
        if let (Value::Object(bm), Value::Object(am)) = (&before_val, &after_val) {
            let mut domains: BTreeSet<&str> = BTreeSet::new();
            for k in bm.keys() {
                domains.insert(k.as_str());
            }
            for k in am.keys() {
                domains.insert(k.as_str());
            }
            for domain in domains {
                if IGNORED_TOP_LEVEL_FIELDS.contains(&domain) {
                    continue;
                }
                diff_values(domain, domain, bm.get(domain), am.get(domain), &mut entries);
            }
        }
        SemanticDiff { entries }
    }
}
