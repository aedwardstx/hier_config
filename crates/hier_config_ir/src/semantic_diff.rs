//! Vendor-independent semantic diffing for [`NeutralConfig`].
//!
//! Compares two [`NeutralConfig`] values across all 10 semantic domains and
//! produces deterministic, path-qualified [`SemanticDiffEntry`] records with
//! [`crate::SecretValue`] fields redacted by default.

use crate::schema::NeutralConfig;
use crate::secret::serialize_with_secrets;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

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

/// Extracts a natural identity key for elements of known `Vec`-backed collections
/// so `semantic_diff` emits per-element deltas instead of monolithic array replacements.
fn array_element_key(path: &str, elem: &Value) -> Option<String> {
    let obj = elem.as_object()?;
    let leaf = path.rsplit('.').next().unwrap_or(path);
    match leaf {
        "bgp_processes" => {
            let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
            let asn = obj.get("local_as")?.as_u64()?;
            Some(format!("{vrf}:{asn}"))
        }
        "ospf_processes" | "ospfv3_processes" => {
            let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
            let pid = obj.get("process_id")?.as_str()?;
            Some(format!("{vrf}:{pid}"))
        }
        "isis_processes" => {
            let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
            let tag = obj.get("tag")?.as_str()?;
            Some(format!("{vrf}:{tag}"))
        }
        "eigrp_processes" => {
            let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
            let asn = obj.get("asn")?.as_u64()?;
            Some(format!("{vrf}:{asn}"))
        }
        "rip_processes" => {
            let vrf = obj.get("vrf").and_then(Value::as_str).unwrap_or("default");
            Some(vrf.to_string())
        }
        "fhrp_groups" => {
            let proto = obj.get("protocol")?.as_str()?;
            let gid = obj.get("group_id")?.as_u64()?;
            Some(format!("{proto}:{gid}"))
        }
        "neighbors" => obj.get("peer_ip").and_then(Value::as_str).map(String::from),
        "lines" | "statements" | "entries" => obj
            .get("sequence")
            .and_then(Value::as_u64)
            .map(|seq| seq.to_string()),
        "rsvp_p2mp_tunnels" => obj.get("name").and_then(Value::as_str).map(String::from),
        "sr_p2mp_policies" => obj
            .get("tree_id")
            .and_then(Value::as_u64)
            .map(|id| id.to_string()),
        _ => None,
    }
}

fn index_keyed_array<'a>(path: &str, arr: &'a [Value]) -> Option<BTreeMap<String, &'a Value>> {
    let mut map = BTreeMap::new();
    for item in arr {
        let key = array_element_key(path, item)?;
        if map.insert(key, item).is_some() {
            // Duplicate natural key: fall back to whole-array diff.
            return None;
        }
    }
    Some(map)
}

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
            } else if let (Value::Array(ba), Value::Array(aa)) = (b, a)
                && let (Some(bm), Some(am)) =
                    (index_keyed_array(path, ba), index_keyed_array(path, aa))
            {
                let mut keys: BTreeSet<&str> = BTreeSet::new();
                for k in bm.keys() {
                    keys.insert(k.as_str());
                }
                for k in am.keys() {
                    keys.insert(k.as_str());
                }
                for k in keys {
                    let child_path = format!("{path}[{k}]");
                    diff_values(
                        domain,
                        &child_path,
                        bm.get(k).copied(),
                        am.get(k).copied(),
                        out,
                    );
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

fn diff_domain<T: Serialize + PartialEq>(
    domain: &str,
    before: &T,
    after: &T,
    before_empty: bool,
    after_empty: bool,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    if before == after {
        return;
    }
    let (bv, av) = serialize_with_secrets(include_secrets, || {
        (
            (!before_empty).then(|| serde_json::to_value(before).unwrap_or(Value::Null)),
            (!after_empty).then(|| serde_json::to_value(after).unwrap_or(Value::Null)),
        )
    });
    diff_values(domain, domain, bv.as_ref(), av.as_ref(), out);
}

fn diff_opt_domain<T: Serialize + PartialEq>(
    domain: &str,
    before: Option<&T>,
    after: Option<&T>,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    if before == after {
        return;
    }
    let (bv, av) = serialize_with_secrets(include_secrets, || {
        (
            before.map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
            after.map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
        )
    });
    diff_values(domain, domain, bv.as_ref(), av.as_ref(), out);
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
    ///
    /// Uses `Arc::ptr_eq` and structural `==` fast paths to skip unchanged domains
    /// without JSON serialization.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn semantic_diff_with_options(&self, target: &Self, include_secrets: bool) -> SemanticDiff {
        let mut entries = Vec::new();

        // Domains processed in deterministic lexicographical order matching BTreeSet order:
        // custom, interfaces, management, overlays, policy, routing, secrets, security,
        // services, switching, system, vrfs
        diff_opt_domain(
            "custom",
            self.custom.as_deref(),
            target.custom.as_deref(),
            include_secrets,
            &mut entries,
        );
        if self.interfaces != target.interfaces {
            let mut keys: BTreeSet<&str> = BTreeSet::new();
            for k in self.interfaces.keys() {
                keys.insert(k.as_str());
            }
            for k in target.interfaces.keys() {
                keys.insert(k.as_str());
            }
            for k in keys {
                let bi = self.interfaces.get(k);
                let ai = target.interfaces.get(k);
                if bi == ai {
                    continue;
                }
                let path = format!("interfaces.{k}");
                let (bv, av) = serialize_with_secrets(include_secrets, || {
                    (
                        bi.map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
                        ai.map(|v| serde_json::to_value(v).unwrap_or(Value::Null)),
                    )
                });
                diff_values("interfaces", &path, bv.as_ref(), av.as_ref(), &mut entries);
            }
        }
        let mgmt_same = match (&self.management, &target.management) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b) || a == b,
            _ => false,
        };
        if !mgmt_same {
            diff_opt_domain(
                "management",
                self.management.as_deref(),
                target.management.as_deref(),
                include_secrets,
                &mut entries,
            );
        }
        diff_opt_domain(
            "overlays",
            self.overlays.as_deref(),
            target.overlays.as_deref(),
            include_secrets,
            &mut entries,
        );
        if !Arc::ptr_eq(&self.policy, &target.policy) {
            diff_domain(
                "policy",
                self.policy.as_ref(),
                target.policy.as_ref(),
                self.policy.is_empty(),
                target.policy.is_empty(),
                include_secrets,
                &mut entries,
            );
        }
        diff_domain(
            "routing",
            self.routing.as_ref(),
            target.routing.as_ref(),
            self.routing.is_empty(),
            target.routing.is_empty(),
            include_secrets,
            &mut entries,
        );
        diff_opt_domain(
            "secrets",
            self.secrets.as_deref(),
            target.secrets.as_deref(),
            include_secrets,
            &mut entries,
        );
        diff_opt_domain(
            "security",
            self.security.as_deref(),
            target.security.as_deref(),
            include_secrets,
            &mut entries,
        );
        diff_opt_domain(
            "services",
            self.services.as_deref(),
            target.services.as_deref(),
            include_secrets,
            &mut entries,
        );
        diff_opt_domain(
            "switching",
            self.switching.as_deref(),
            target.switching.as_deref(),
            include_secrets,
            &mut entries,
        );
        diff_domain(
            "system",
            &self.system,
            &target.system,
            self.system.is_empty(),
            target.system.is_empty(),
            include_secrets,
            &mut entries,
        );
        diff_domain(
            "vrfs",
            &self.vrfs,
            &target.vrfs,
            self.vrfs.is_empty(),
            target.vrfs.is_empty(),
            include_secrets,
            &mut entries,
        );

        SemanticDiff { entries }
    }
}
