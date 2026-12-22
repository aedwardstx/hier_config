//! Vendor-independent semantic diffing for [`NeutralConfig`].
//!
//! Compares two [`NeutralConfig`] values across all 10 semantic domains and
//! produces deterministic, path-qualified [`SemanticDiffEntry`] records with
//! [`crate::SecretValue`] fields redacted by default.

use crate::catalog::CatalogMap;
use crate::routing::{PolicyCatalog, RoutingConfig};
use crate::schema::NeutralConfig;
use crate::secret::serialize_with_secrets;
use crate::security::SecurityConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::cmp::Ordering;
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

fn union_keys<'a>(
    a: impl IntoIterator<Item = &'a str>,
    b: impl IntoIterator<Item = &'a str>,
) -> BTreeSet<&'a str> {
    a.into_iter().chain(b).collect()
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
                for k in union_keys(bm.keys().map(String::as_str), am.keys().map(String::as_str)) {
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
                for k in union_keys(bm.keys().map(String::as_str), am.keys().map(String::as_str)) {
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

fn to_json_value<T: Serialize>(value: &T) -> Value {
    let v = serde_json::to_value(value).unwrap_or(Value::Null);
    #[cfg(test)]
    test_metrics::record_value(&v);
    v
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
            (!before_empty).then(|| to_json_value(before)),
            (!after_empty).then(|| to_json_value(after)),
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
    diff_opt_domain_at(domain, domain, before, after, include_secrets, out);
}

fn diff_opt_domain_at<T: Serialize + PartialEq>(
    domain: &str,
    path: &str,
    before: Option<&T>,
    after: Option<&T>,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    if before == after {
        return;
    }
    let (bv, av) = serialize_with_secrets(include_secrets, || {
        (before.map(to_json_value), after.map(to_json_value))
    });
    diff_values(domain, path, bv.as_ref(), av.as_ref(), out);
}

fn diff_pair_at<T: Serialize>(
    domain: &str,
    path: &str,
    before: &T,
    after: &T,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    let (bv, av) = serialize_with_secrets(include_secrets, || {
        (to_json_value(before), to_json_value(after))
    });
    diff_values(domain, path, Some(&bv), Some(&av), out);
}

fn diff_single_at<T: Serialize>(
    domain: &str,
    path: &str,
    before: Option<&T>,
    after: Option<&T>,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    let (bv, av) = serialize_with_secrets(include_secrets, || {
        (before.map(to_json_value), after.map(to_json_value))
    });
    diff_values(domain, path, bv.as_ref(), av.as_ref(), out);
}

/// Per-key structural diffing for keyed maps (`CatalogMap<V>`, `BTreeMap<String, V>`,
/// `BTreeMap<u32, V>`) with `Arc::ptr_eq` and `==` short-circuiting so unchanged entries
/// never incur `serde_json::to_value` serialization.
trait KeyedMapDiff {
    fn diff_map(
        &self,
        other: &Self,
        domain: &str,
        path: &str,
        include_secrets: bool,
        out: &mut Vec<SemanticDiffEntry>,
    );
}

impl<V: Serialize + PartialEq> KeyedMapDiff for CatalogMap<V> {
    fn diff_map(
        &self,
        other: &Self,
        domain: &str,
        path: &str,
        include_secrets: bool,
        out: &mut Vec<SemanticDiffEntry>,
    ) {
        if self.is_empty() && other.is_empty() {
            return;
        }
        if self.is_empty() {
            diff_single_at(domain, path, None, Some(other), include_secrets, out);
            return;
        }
        if other.is_empty() {
            diff_single_at(domain, path, Some(self), None, include_secrets, out);
            return;
        }
        if let (Some(base_a), Some(base_b)) = (self.base_arc(), other.base_arc())
            && Arc::ptr_eq(base_a, base_b)
            && self.override_count() == 0
            && other.override_count() == 0
        {
            return;
        }

        let mut bi = self.iter().peekable();
        let mut ai = other.iter().peekable();
        loop {
            match (bi.peek(), ai.peek()) {
                (Some(&(bk, bv)), Some(&(ak, av))) => match bk.as_ref().cmp(ak.as_ref()) {
                    Ordering::Less => {
                        bi.next();
                        diff_single_at(
                            domain,
                            &format!("{path}.{bk}"),
                            Some(bv.as_ref()),
                            None,
                            include_secrets,
                            out,
                        );
                    }
                    Ordering::Greater => {
                        ai.next();
                        diff_single_at(
                            domain,
                            &format!("{path}.{ak}"),
                            None,
                            Some(av.as_ref()),
                            include_secrets,
                            out,
                        );
                    }
                    Ordering::Equal => {
                        bi.next();
                        ai.next();
                        if Arc::ptr_eq(bv, av) || bv == av {
                            continue;
                        }
                        diff_pair_at(
                            domain,
                            &format!("{path}.{bk}"),
                            bv.as_ref(),
                            av.as_ref(),
                            include_secrets,
                            out,
                        );
                    }
                },
                (Some(&(bk, bv)), None) => {
                    bi.next();
                    diff_single_at(
                        domain,
                        &format!("{path}.{bk}"),
                        Some(bv.as_ref()),
                        None,
                        include_secrets,
                        out,
                    );
                }
                (None, Some(&(ak, av))) => {
                    ai.next();
                    diff_single_at(
                        domain,
                        &format!("{path}.{ak}"),
                        None,
                        Some(av.as_ref()),
                        include_secrets,
                        out,
                    );
                }
                (None, None) => break,
            }
        }
    }
}

impl<V: Serialize + PartialEq> KeyedMapDiff for BTreeMap<String, V> {
    fn diff_map(
        &self,
        other: &Self,
        domain: &str,
        path: &str,
        include_secrets: bool,
        out: &mut Vec<SemanticDiffEntry>,
    ) {
        if self.is_empty() && other.is_empty() {
            return;
        }
        if self.is_empty() {
            diff_single_at(domain, path, None, Some(other), include_secrets, out);
            return;
        }
        if other.is_empty() {
            diff_single_at(domain, path, Some(self), None, include_secrets, out);
            return;
        }

        let mut bi = self.iter().peekable();
        let mut ai = other.iter().peekable();
        loop {
            match (bi.peek(), ai.peek()) {
                (Some(&(bk, bv)), Some(&(ak, av))) => match bk.cmp(ak) {
                    Ordering::Less => {
                        bi.next();
                        diff_single_at(
                            domain,
                            &format!("{path}.{bk}"),
                            Some(bv),
                            None,
                            include_secrets,
                            out,
                        );
                    }
                    Ordering::Greater => {
                        ai.next();
                        diff_single_at(
                            domain,
                            &format!("{path}.{ak}"),
                            None,
                            Some(av),
                            include_secrets,
                            out,
                        );
                    }
                    Ordering::Equal => {
                        bi.next();
                        ai.next();
                        if bv == av {
                            continue;
                        }
                        diff_pair_at(
                            domain,
                            &format!("{path}.{bk}"),
                            bv,
                            av,
                            include_secrets,
                            out,
                        );
                    }
                },
                (Some(&(bk, bv)), None) => {
                    bi.next();
                    diff_single_at(
                        domain,
                        &format!("{path}.{bk}"),
                        Some(bv),
                        None,
                        include_secrets,
                        out,
                    );
                }
                (None, Some(&(ak, av))) => {
                    ai.next();
                    diff_single_at(
                        domain,
                        &format!("{path}.{ak}"),
                        None,
                        Some(av),
                        include_secrets,
                        out,
                    );
                }
                (None, None) => break,
            }
        }
    }
}

impl<V: Serialize + PartialEq> KeyedMapDiff for BTreeMap<u32, V> {
    fn diff_map(
        &self,
        other: &Self,
        domain: &str,
        path: &str,
        include_secrets: bool,
        out: &mut Vec<SemanticDiffEntry>,
    ) {
        if self.is_empty() && other.is_empty() {
            return;
        }
        if self.is_empty() {
            diff_single_at(domain, path, None, Some(other), include_secrets, out);
            return;
        }
        if other.is_empty() {
            diff_single_at(domain, path, Some(self), None, include_secrets, out);
            return;
        }
        if self == other {
            return;
        }

        // JSON object keys are sorted lexicographically by their decimal string
        // representation ("1", "10", "2"), matching `serde_json::Map` order.
        let mut merged: BTreeMap<String, (Option<&V>, Option<&V>)> = BTreeMap::new();
        for (k, v) in self {
            merged.entry(k.to_string()).or_default().0 = Some(v);
        }
        for (k, v) in other {
            merged.entry(k.to_string()).or_default().1 = Some(v);
        }
        for (k_str, (b_opt, a_opt)) in merged {
            match (b_opt, a_opt) {
                (Some(bv), Some(av)) if bv == av => {}
                (Some(bv), Some(av)) => {
                    diff_pair_at(
                        domain,
                        &format!("{path}.{k_str}"),
                        bv,
                        av,
                        include_secrets,
                        out,
                    );
                }
                (b, a) => {
                    diff_single_at(
                        domain,
                        &format!("{path}.{k_str}"),
                        b,
                        a,
                        include_secrets,
                        out,
                    );
                }
            }
        }
    }
}

fn diff_keyed_map<M: KeyedMapDiff>(
    domain: &str,
    path: &str,
    before: &M,
    after: &M,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    before.diff_map(after, domain, path, include_secrets, out);
}

fn index_slice_by_key<T>(
    items: &[T],
    key_fn: impl Fn(&T) -> String,
) -> Option<BTreeMap<String, &T>> {
    let mut map = BTreeMap::new();
    for item in items {
        if map.insert(key_fn(item), item).is_some() {
            return None;
        }
    }
    Some(map)
}

fn diff_keyed_vec<T: Serialize + PartialEq>(
    domain: &str,
    path: &str,
    before: &[T],
    after: &[T],
    key_fn: impl Fn(&T) -> String,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    if before.is_empty() && after.is_empty() {
        return;
    }
    if before.is_empty() {
        diff_single_at(domain, path, None, Some(&after), include_secrets, out);
        return;
    }
    if after.is_empty() {
        diff_single_at(domain, path, Some(&before), None, include_secrets, out);
        return;
    }
    if before == after {
        return;
    }

    let (Some(bm), Some(am)) = (
        index_slice_by_key(before, &key_fn),
        index_slice_by_key(after, &key_fn),
    ) else {
        // Duplicate natural key: fall back to whole-array diff, matching `index_keyed_array`.
        diff_pair_at(domain, path, &before, &after, include_secrets, out);
        return;
    };

    let mut bi = bm.iter().peekable();
    let mut ai = am.iter().peekable();
    loop {
        match (bi.peek(), ai.peek()) {
            (Some(&(bk, &bv)), Some(&(ak, &av))) => match bk.cmp(ak) {
                Ordering::Less => {
                    bi.next();
                    diff_single_at(
                        domain,
                        &format!("{path}[{bk}]"),
                        Some(bv),
                        None,
                        include_secrets,
                        out,
                    );
                }
                Ordering::Greater => {
                    ai.next();
                    diff_single_at(
                        domain,
                        &format!("{path}[{ak}]"),
                        None,
                        Some(av),
                        include_secrets,
                        out,
                    );
                }
                Ordering::Equal => {
                    bi.next();
                    ai.next();
                    if bv == av {
                        continue;
                    }
                    diff_pair_at(
                        domain,
                        &format!("{path}[{bk}]"),
                        bv,
                        av,
                        include_secrets,
                        out,
                    );
                }
            },
            (Some(&(bk, &bv)), None) => {
                bi.next();
                diff_single_at(
                    domain,
                    &format!("{path}[{bk}]"),
                    Some(bv),
                    None,
                    include_secrets,
                    out,
                );
            }
            (None, Some(&(ak, &av))) => {
                ai.next();
                diff_single_at(
                    domain,
                    &format!("{path}[{ak}]"),
                    None,
                    Some(av),
                    include_secrets,
                    out,
                );
            }
            (None, None) => break,
        }
    }
}

fn diff_vec_field<T: Serialize + PartialEq>(
    domain: &str,
    path: &str,
    before: &[T],
    after: &[T],
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    if before.is_empty() && after.is_empty() {
        return;
    }
    if before == after {
        return;
    }
    let (bv, av) = serialize_with_secrets(include_secrets, || {
        (
            (!before.is_empty()).then(|| to_json_value(&before)),
            (!after.is_empty()).then(|| to_json_value(&after)),
        )
    });
    diff_values(domain, path, bv.as_ref(), av.as_ref(), out);
}

fn diff_arc_vec_field<T: Serialize + PartialEq>(
    domain: &str,
    path: &str,
    before: &[Arc<T>],
    after: &[Arc<T>],
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    if before.is_empty() && after.is_empty() {
        return;
    }
    if before.len() == after.len()
        && before
            .iter()
            .zip(after.iter())
            .all(|(a, b)| Arc::ptr_eq(a, b) || a == b)
    {
        return;
    }
    let (bv, av) = serialize_with_secrets(include_secrets, || {
        (
            (!before.is_empty()).then(|| to_json_value(&before)),
            (!after.is_empty()).then(|| to_json_value(&after)),
        )
    });
    diff_values(domain, path, bv.as_ref(), av.as_ref(), out);
}

fn diff_policy_catalog(
    before: &Arc<PolicyCatalog>,
    after: &Arc<PolicyCatalog>,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    if Arc::ptr_eq(before, after) {
        return;
    }
    let before_empty = before.is_empty();
    let after_empty = after.is_empty();
    if before_empty && after_empty {
        return;
    }
    if before_empty || after_empty {
        diff_domain(
            "policy",
            before.as_ref(),
            after.as_ref(),
            before_empty,
            after_empty,
            include_secrets,
            out,
        );
        return;
    }

    // Fields processed in deterministic lexicographical order matching JSON key order.
    diff_keyed_map(
        "policy",
        "policy.as_path_lists",
        &before.as_path_lists,
        &after.as_path_lists,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "policy",
        "policy.community_lists",
        &before.community_lists,
        &after.community_lists,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "policy",
        "policy.prefix_lists",
        &before.prefix_lists,
        &after.prefix_lists,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "policy",
        "policy.route_conditions",
        &before.route_conditions,
        &after.route_conditions,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "policy",
        "policy.route_policies",
        &before.route_policies,
        &after.route_policies,
        include_secrets,
        out,
    );
}

#[allow(clippy::too_many_lines)]
fn diff_routing_config(
    before: &RoutingConfig,
    after: &RoutingConfig,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    let before_empty = before.is_empty();
    let after_empty = after.is_empty();
    if before_empty && after_empty {
        return;
    }
    if before_empty || after_empty {
        diff_domain(
            "routing",
            before,
            after,
            before_empty,
            after_empty,
            include_secrets,
            out,
        );
        return;
    }

    // Fields processed in deterministic lexicographical order matching JSON key order.
    diff_keyed_map(
        "routing",
        "routing.bfd_profiles",
        &before.bfd_profiles,
        &after.bfd_profiles,
        include_secrets,
        out,
    );
    diff_keyed_vec(
        "routing",
        "routing.bgp_processes",
        &before.bgp_processes,
        &after.bgp_processes,
        |p| format!("{}:{}", p.vrf, p.local_as),
        include_secrets,
        out,
    );
    diff_keyed_vec(
        "routing",
        "routing.eigrp_processes",
        &before.eigrp_processes,
        &after.eigrp_processes,
        |p| format!("{}:{}", p.vrf, p.asn),
        include_secrets,
        out,
    );
    diff_keyed_vec(
        "routing",
        "routing.isis_processes",
        &before.isis_processes,
        &after.isis_processes,
        |p| format!("{}:{}", p.vrf, p.tag),
        include_secrets,
        out,
    );
    diff_opt_domain_at(
        "routing",
        "routing.multicast",
        before.multicast.as_deref(),
        after.multicast.as_deref(),
        include_secrets,
        out,
    );
    diff_keyed_vec(
        "routing",
        "routing.ospf_processes",
        &before.ospf_processes,
        &after.ospf_processes,
        |p| format!("{}:{}", p.vrf, p.process_id),
        include_secrets,
        out,
    );
    diff_keyed_vec(
        "routing",
        "routing.ospfv3_processes",
        &before.ospfv3_processes,
        &after.ospfv3_processes,
        |p| format!("{}:{}", p.vrf, p.process_id),
        include_secrets,
        out,
    );
    diff_keyed_vec(
        "routing",
        "routing.rip_processes",
        &before.rip_processes,
        &after.rip_processes,
        |p| p.vrf.clone(),
        include_secrets,
        out,
    );
    diff_vec_field(
        "routing",
        "routing.static_routes",
        &before.static_routes,
        &after.static_routes,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "routing",
        "routing.track_objects",
        &before.track_objects,
        &after.track_objects,
        include_secrets,
        out,
    );
}

#[allow(clippy::too_many_lines)]
fn diff_security_config(
    before: Option<&SecurityConfig>,
    after: Option<&SecurityConfig>,
    include_secrets: bool,
    out: &mut Vec<SemanticDiffEntry>,
) {
    let (Some(b), Some(a)) = (before, after) else {
        diff_opt_domain("security", before, after, include_secrets, out);
        return;
    };
    if b.is_empty() && a.is_empty() {
        return;
    }

    // Fields processed in deterministic lexicographical order matching JSON key order.
    diff_keyed_map(
        "security",
        "security.application_groups",
        &b.application_groups,
        &a.application_groups,
        include_secrets,
        out,
    );
    if b.firewall_sessions != a.firewall_sessions {
        let (bv, av) = serialize_with_secrets(include_secrets, || {
            (
                (!b.firewall_sessions.is_default()).then(|| to_json_value(&b.firewall_sessions)),
                (!a.firewall_sessions.is_default()).then(|| to_json_value(&a.firewall_sessions)),
            )
        });
        diff_values(
            "security",
            "security.firewall_sessions",
            bv.as_ref(),
            av.as_ref(),
            out,
        );
    }
    diff_keyed_map(
        "security",
        "security.ipv4_acls",
        &b.ipv4_acls,
        &a.ipv4_acls,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "security",
        "security.ipv6_acls",
        &b.ipv6_acls,
        &a.ipv6_acls,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "security",
        "security.l2_acls",
        &b.l2_acls,
        &a.l2_acls,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "security",
        "security.nat_pools",
        &b.nat_pools,
        &a.nat_pools,
        include_secrets,
        out,
    );
    diff_vec_field(
        "security",
        "security.nat_rules",
        &b.nat_rules,
        &a.nat_rules,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "security",
        "security.network_object_groups",
        &b.network_object_groups,
        &a.network_object_groups,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "security",
        "security.security_zones",
        &b.security_zones,
        &a.security_zones,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "security",
        "security.service_object_groups",
        &b.service_object_groups,
        &a.service_object_groups,
        include_secrets,
        out,
    );
    diff_keyed_map(
        "security",
        "security.webfilter_profiles",
        &b.webfilter_profiles,
        &a.webfilter_profiles,
        include_secrets,
        out,
    );
    diff_arc_vec_field(
        "security",
        "security.zone_policies",
        &b.zone_policies,
        &a.zone_policies,
        include_secrets,
        out,
    );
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
            for k in union_keys(
                self.interfaces.keys().map(String::as_str),
                target.interfaces.keys().map(String::as_str),
            ) {
                diff_opt_domain_at(
                    "interfaces",
                    &format!("interfaces.{k}"),
                    self.interfaces.get(k),
                    target.interfaces.get(k),
                    include_secrets,
                    &mut entries,
                );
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
        diff_policy_catalog(&self.policy, &target.policy, include_secrets, &mut entries);
        diff_routing_config(
            self.routing.as_ref(),
            target.routing.as_ref(),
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
        diff_security_config(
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

#[cfg(test)]
mod test_metrics {
    use serde_json::Value;
    use std::cell::Cell;

    thread_local! {
        static CALLS: Cell<usize> = const { Cell::new(0) };
        static NODES: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn reset() {
        CALLS.with(|c| c.set(0));
        NODES.with(|n| n.set(0));
    }

    pub(super) fn counts() -> (usize, usize) {
        (CALLS.with(Cell::get), NODES.with(Cell::get))
    }

    fn count_nodes(v: &Value) -> usize {
        match v {
            Value::Array(arr) => 1 + arr.iter().map(count_nodes).sum::<usize>(),
            Value::Object(map) => 1 + map.values().map(count_nodes).sum::<usize>(),
            _ => 1,
        }
    }

    pub(super) fn record_value(v: &Value) {
        CALLS.with(|c| c.set(c.get() + 1));
        NODES.with(|n| n.set(n.get() + count_nodes(v)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::CatalogMap;
    use crate::policy_fwd::NetworkObjectGroup;
    use crate::primitives::{IpPrefix, Ipv4Prefix};
    use crate::routing::BgpProcess;
    use crate::schema::{AclAction, AclLine, IpAccessList, PrefixList, PrefixListEntry};
    use std::net::Ipv4Addr;

    fn make_prefix_list(name: &str, octet: u8) -> PrefixList {
        PrefixList {
            name: name.to_string(),
            entries: vec![PrefixListEntry {
                sequence: Some(10),
                action: AclAction::Permit,
                prefix: IpPrefix::V4(
                    Ipv4Prefix::new(Ipv4Addr::new(10, octet, 0, 0), 16).expect("valid prefix"),
                ),
                min_prefix_len: Some(24),
                max_prefix_len: Some(24),
            }],
        }
    }

    fn make_acl(name: &str, octet: u8) -> IpAccessList {
        let mut line = AclLine::new(AclAction::Permit);
        line.sequence = Some(10);
        line.src_prefix =
            Some(Ipv4Prefix::new(Ipv4Addr::new(10, octet, 0, 0), 16).expect("valid prefix"));
        IpAccessList {
            name: name.to_string(),
            lines: vec![line],
        }
    }

    fn make_net_group(name: &str, octet: u8) -> NetworkObjectGroup {
        NetworkObjectGroup {
            name: name.to_string(),
            prefixes: vec![
                Ipv4Prefix::new(Ipv4Addr::new(172, 16, octet, 0), 24).expect("valid prefix"),
            ],
            ..NetworkObjectGroup::default()
        }
    }

    #[test]
    fn policy_catalog_ptr_eq_zero_serialization_and_single_key_avoids_full_domain_serialization() {
        let mut base = NeutralConfig::default();
        for i in 0u8..60 {
            let name = format!("PL_{i:03}");
            base.policy_mut()
                .prefix_lists
                .insert_val(name.clone(), make_prefix_list(&name, i));
        }

        // Exact Arc::ptr_eq on PolicyCatalog -> 0 serialization calls.
        let shared = base.clone();
        assert!(Arc::ptr_eq(&base.policy, &shared.policy));
        test_metrics::reset();
        let diff_same = base.semantic_diff(&shared);
        let (same_calls, same_nodes) = test_metrics::counts();
        assert!(diff_same.is_empty());
        assert_eq!((same_calls, same_nodes), (0, 0));

        // Modify a single prefix list out of 60 -> must NOT serialize the other 59.
        let mut modified = base.clone();
        modified
            .policy_mut()
            .prefix_lists
            .insert_val("PL_030", make_prefix_list("PL_030", 250));
        test_metrics::reset();
        let diff = base.semantic_diff(&modified);
        let (mod_calls, mod_nodes) = test_metrics::counts();
        assert_eq!(diff.len(), 1);
        assert_eq!(
            diff.entries[0].path,
            "policy.prefix_lists.PL_030.entries[10].prefix"
        );
        assert_eq!(
            mod_calls, 2,
            "only before/after of the single modified entry should serialize"
        );
        assert!(
            mod_nodes < 50,
            "expected single-entry JSON serialization (< 50 nodes), got {mod_nodes} nodes"
        );
    }

    #[test]
    fn security_config_single_acl_and_catalog_overlay_avoid_full_domain_serialization() {
        let mut base = NeutralConfig::default();
        let mut cohort_base = BTreeMap::new();
        for i in 0u8..60 {
            let acl_name = format!("ACL_{i:03}");
            base.security_mut()
                .ipv4_acls
                .insert_val(acl_name.clone(), make_acl(&acl_name, i));
            let grp_name = format!("GRP_{i:03}");
            cohort_base.insert(
                Arc::<str>::from(grp_name.as_str()),
                Arc::new(make_net_group(&grp_name, i)),
            );
        }
        let shared_base = Arc::new(cohort_base);
        base.security_mut().network_object_groups =
            CatalogMap::from_overlay(Arc::clone(&shared_base), BTreeMap::new());

        // Modify 1 ACL only; CatalogMap overlay shares identical base_arc with 0 overrides.
        let mut mod_acl = base.clone();
        mod_acl
            .security_mut()
            .ipv4_acls
            .insert_val("ACL_015", make_acl("ACL_015", 200));
        test_metrics::reset();
        let diff_acl = base.semantic_diff(&mod_acl);
        let (acl_calls, acl_nodes) = test_metrics::counts();
        assert_eq!(diff_acl.len(), 1);
        assert_eq!(
            diff_acl.entries[0].path,
            "security.ipv4_acls.ACL_015.lines[10].src_prefix"
        );
        assert_eq!(acl_calls, 2);
        assert!(
            acl_nodes < 60,
            "expected single ACL JSON serialization (< 60 nodes), got {acl_nodes} nodes"
        );

        // Modify 1 CatalogMap overlay entry only; remaining 59 entries share Arc::ptr_eq.
        let mut mod_grp = base.clone();
        mod_grp
            .security_mut()
            .network_object_groups
            .insert("GRP_042", Arc::new(make_net_group("GRP_042", 201)));
        test_metrics::reset();
        let diff_grp = base.semantic_diff(&mod_grp);
        let (grp_calls, grp_nodes) = test_metrics::counts();
        assert_eq!(diff_grp.len(), 1);
        assert_eq!(
            diff_grp.entries[0].path,
            "security.network_object_groups.GRP_042.prefixes"
        );
        assert_eq!(grp_calls, 2);
        assert!(
            grp_nodes < 40,
            "expected single CatalogMap entry serialization (< 40 nodes), got {grp_nodes} nodes"
        );
    }

    #[test]
    fn routing_config_single_bgp_process_avoids_full_domain_serialization() {
        let mut base = NeutralConfig::default();
        for i in 0u32..20 {
            let mut bgp = BgpProcess::new(65000 + i);
            bgp.router_id = Some(Ipv4Addr::new(10, 0, 0, u8::try_from(i + 1).unwrap_or(1)));
            base.routing_mut().bgp_processes.push(bgp);
        }

        let mut modified = base.clone();
        modified.routing_mut().bgp_processes[7].router_id = Some(Ipv4Addr::new(192, 0, 2, 7));

        test_metrics::reset();
        let diff = base.semantic_diff(&modified);
        let (calls, nodes) = test_metrics::counts();
        assert_eq!(diff.len(), 1);
        assert_eq!(
            diff.entries[0].path,
            "routing.bgp_processes[default:65007].router_id"
        );
        assert_eq!(calls, 2);
        assert!(
            nodes < 40,
            "expected single BGP process serialization (< 40 nodes), got {nodes} nodes"
        );
    }

    #[derive(Debug)]
    struct CountingEntry {
        id: u32,
        eq_calls: Arc<std::sync::atomic::AtomicUsize>,
        ser_calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl PartialEq for CountingEntry {
        fn eq(&self, other: &Self) -> bool {
            self.eq_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.id == other.id
        }
    }

    impl Serialize for CountingEntry {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.ser_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.id.serialize(serializer)
        }
    }

    type CountingBaseMap = Arc<BTreeMap<Arc<str>, Arc<CountingEntry>>>;
    type SharedCounter = Arc<std::sync::atomic::AtomicUsize>;

    fn build_counting_base() -> (CountingBaseMap, SharedCounter, SharedCounter) {
        let eq_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ser_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut raw_base = BTreeMap::new();
        for i in 0u32..200 {
            let key: Arc<str> = Arc::from(format!("K_{i:03}"));
            raw_base.insert(
                key,
                Arc::new(CountingEntry {
                    id: i,
                    eq_calls: Arc::clone(&eq_calls),
                    ser_calls: Arc::clone(&ser_calls),
                }),
            );
        }
        (Arc::new(raw_base), eq_calls, ser_calls)
    }

    #[test]
    fn catalog_map_overlay_ptr_eq_skips_eq_and_serialize_for_shared_entries() {
        use std::sync::atomic::Ordering as AtomicOrdering;

        let (shared_base, eq_calls, ser_calls) = build_counting_base();

        // 1. Two overlays sharing the exact same base_arc with 0 overrides -> O(1), 0 eq, 0 ser.
        let m1 = CatalogMap::from_overlay(Arc::clone(&shared_base), BTreeMap::new());
        let m2 = CatalogMap::from_overlay(Arc::clone(&shared_base), BTreeMap::new());
        let mut out = Vec::new();
        diff_keyed_map("security", "security.test_map", &m1, &m2, false, &mut out);
        assert!(out.is_empty());
        assert_eq!(eq_calls.load(AtomicOrdering::Relaxed), 0);
        assert_eq!(ser_calls.load(AtomicOrdering::Relaxed), 0);

        // 2. Override 1 entry out of 200 -> 199 shared entries skipped via Arc::ptr_eq.
        let mut m3 = CatalogMap::from_overlay(Arc::clone(&shared_base), BTreeMap::new());
        m3.insert(
            "K_100",
            Arc::new(CountingEntry {
                id: 9999,
                eq_calls: Arc::clone(&eq_calls),
                ser_calls: Arc::clone(&ser_calls),
            }),
        );
        diff_keyed_map("security", "security.test_map", &m1, &m3, false, &mut out);
        assert_eq!(
            (
                out.len(),
                out[0].path.as_str(),
                out[0].change_kind,
                eq_calls.load(AtomicOrdering::Relaxed),
                ser_calls.load(AtomicOrdering::Relaxed),
            ),
            (1, "security.test_map.K_100", ChangeKind::Modified, 1, 2)
        );
    }

    #[test]
    fn catalog_map_overlay_add_and_remove_serialize_only_changed_keys() {
        use std::sync::atomic::Ordering as AtomicOrdering;

        let (shared_base, eq_calls, ser_calls) = build_counting_base();
        let m1 = CatalogMap::from_overlay(Arc::clone(&shared_base), BTreeMap::new());
        let mut m4 = CatalogMap::from_overlay(Arc::clone(&shared_base), BTreeMap::new());
        m4.remove("K_050");
        m4.insert(
            "K_NEW",
            Arc::new(CountingEntry {
                id: 7777,
                eq_calls: Arc::clone(&eq_calls),
                ser_calls: Arc::clone(&ser_calls),
            }),
        );
        let mut out = Vec::new();
        diff_keyed_map("security", "security.test_map", &m1, &m4, false, &mut out);
        assert_eq!(
            (
                out.len(),
                out[0].path.as_str(),
                out[0].change_kind,
                out[1].path.as_str(),
                out[1].change_kind,
                eq_calls.load(AtomicOrdering::Relaxed),
                ser_calls.load(AtomicOrdering::Relaxed),
            ),
            (
                2,
                "security.test_map.K_050",
                ChangeKind::Removed,
                "security.test_map.K_NEW",
                ChangeKind::Added,
                0,
                2,
            )
        );
    }
}
