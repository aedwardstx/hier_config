//! Generic two-snapshot comparison of [`AnswerTable`]s (Batfish `TableDiff` parity).
//!
//! Rows are joined on their key columns. Joined rows are reported only when a
//! [`ColumnRole::Value`] column differs; [`ColumnRole::Info`] columns are carried
//! for context but never compared. Keys present in only one snapshot are
//! reported unless [`TableDiffOptions::include_one_table_keys`] is `false`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{AnswerColumn, AnswerColumnType, AnswerRow, AnswerTable, AnswerValue, ColumnRole};

/// Column that records whether a key was found in one or both snapshots.
pub const KEY_PRESENCE_COLUMN: &str = "key_presence";
const CHANGED_COLUMN: &str = "changed";
const AMBIGUOUS_KEY_COLUMN: &str = "ambiguous_key";
const CANDIDATE_PREFIX: &str = "candidate_";
const REFERENCE_PREFIX: &str = "reference_";

/// Column names treated as keys when a table declares no [`ColumnRole::Key`] column.
const IDENTIFIER_COLUMNS: &[&str] = &[
    "acl",
    "area",
    "as_path",
    "device",
    "dst_ip",
    "filter",
    "filter_name",
    "flow",
    "hostname",
    "interface",
    "ip",
    "line_index",
    "local_interface",
    "local_ip",
    "name",
    "neighbor",
    "network",
    "next_hop",
    "next_hop_interface",
    "next_hop_ip",
    "node",
    "peer",
    "policy",
    "policy_name",
    "prefix",
    "protocol",
    "remote_interface",
    "remote_ip",
    "remote_node",
    "src_ip",
    "start_location",
    "structure_name",
    "structure_type",
    "vlan",
    "vni",
    "vrf",
    "zone",
];

/// Whether a key appears in one or both snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyPresence {
    /// Key present in both snapshots.
    Both,
    /// Key present only in the candidate snapshot.
    OnlyCandidate,
    /// Key present only in the reference snapshot.
    OnlyReference,
}

impl KeyPresence {
    /// Stable string form written to the [`KEY_PRESENCE_COLUMN`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::OnlyCandidate => "only_candidate",
            Self::OnlyReference => "only_reference",
        }
    }
}

/// Options controlling [`diff_tables`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TableDiffOptions {
    /// Report keys found in only one snapshot (full outer join). `false` keeps
    /// only keys present in both snapshots (inner join).
    pub include_one_table_keys: bool,
    /// Also report joined rows whose values are equal, with `changed = false`.
    pub include_unchanged: bool,
    /// Overrides the key columns resolved by [`resolve_key_columns`].
    pub key_columns: Option<Vec<String>>,
    /// Extra columns to carry for context without comparing them.
    pub info_columns: Vec<String>,
}

impl Default for TableDiffOptions {
    fn default() -> Self {
        Self {
            include_one_table_keys: true,
            include_unchanged: false,
            key_columns: None,
            info_columns: Vec::new(),
        }
    }
}

/// Resolves key column names for `columns`.
///
/// Declared [`ColumnRole::Key`] columns win. Otherwise columns whose lowercase
/// name is a known identifier are used. If neither applies, every column is a
/// key, so the diff reports which whole rows were added or removed.
#[must_use]
pub fn resolve_key_columns(columns: &[AnswerColumn]) -> Vec<String> {
    let declared: Vec<String> = columns
        .iter()
        .filter(|c| c.role == ColumnRole::Key)
        .map(|c| c.name.clone())
        .collect();
    if !declared.is_empty() {
        return declared;
    }
    let inferred: Vec<String> = columns
        .iter()
        .filter(|c| {
            IDENTIFIER_COLUMNS
                .binary_search(&c.name.to_ascii_lowercase().as_str())
                .is_ok()
        })
        .map(|c| c.name.clone())
        .collect();
    if inferred.is_empty() {
        columns.iter().map(|c| c.name.clone()).collect()
    } else {
        inferred
    }
}

fn merged_columns(reference: &AnswerTable, candidate: &AnswerTable) -> Vec<AnswerColumn> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for col in candidate.columns().iter().chain(reference.columns()) {
        if seen.insert(col.name.clone()) {
            out.push(col.clone());
        }
    }
    out
}

fn cell(row: &AnswerRow, column: &str) -> AnswerValue {
    row.get(column).cloned().unwrap_or(AnswerValue::Null)
}

type KeyedRows = BTreeMap<Vec<AnswerValue>, Vec<AnswerRow>>;

fn index_rows(table: &AnswerTable, keys: &[String]) -> KeyedRows {
    let mut out: KeyedRows = BTreeMap::new();
    for row in table.iter_cow() {
        let key = keys.iter().map(|k| cell(&row, k)).collect();
        out.entry(key).or_default().push(row.into_owned());
    }
    out
}

struct DiffLayout {
    keys: Vec<String>,
    compared: Vec<String>,
    carried: Vec<String>,
}

impl DiffLayout {
    fn new(columns: &[AnswerColumn], options: &TableDiffOptions) -> Self {
        let keys = options
            .key_columns
            .clone()
            .unwrap_or_else(|| resolve_key_columns(columns));
        let mut compared = Vec::new();
        let mut carried = Vec::new();
        for col in columns.iter().filter(|c| !keys.contains(&c.name)) {
            if col.role == ColumnRole::Info || options.info_columns.contains(&col.name) {
                carried.push(col.name.clone());
            } else {
                compared.push(col.name.clone());
            }
        }
        Self {
            keys,
            compared,
            carried,
        }
    }

    fn values_differ(&self, reference: &AnswerRow, candidate: &AnswerRow) -> bool {
        self.compared
            .iter()
            .any(|c| cell(reference, c) != cell(candidate, c))
    }

    fn schema(
        &self,
        columns: &[AnswerColumn],
        options: &TableDiffOptions,
        ambiguous: bool,
    ) -> Vec<AnswerColumn> {
        let by_name: BTreeMap<&str, &AnswerColumn> =
            columns.iter().map(|c| (c.name.as_str(), c)).collect();
        let mut out = Vec::new();
        for key in &self.keys {
            let ty = by_name
                .get(key.as_str())
                .map_or(AnswerColumnType::String, |c| c.column_type);
            out.push(AnswerColumn::new(key.clone(), ty).with_role(ColumnRole::Key));
        }
        out.push(AnswerColumn::new(
            KEY_PRESENCE_COLUMN,
            AnswerColumnType::String,
        ));
        if options.include_unchanged {
            out.push(AnswerColumn::new(CHANGED_COLUMN, AnswerColumnType::Boolean));
        }
        if ambiguous {
            out.push(AnswerColumn::new(
                AMBIGUOUS_KEY_COLUMN,
                AnswerColumnType::Boolean,
            ));
        }
        for (name, role) in self
            .compared
            .iter()
            .map(|n| (n, ColumnRole::Value))
            .chain(self.carried.iter().map(|n| (n, ColumnRole::Info)))
        {
            let ty = by_name
                .get(name.as_str())
                .map_or(AnswerColumnType::String, |c| c.column_type);
            for prefix in [CANDIDATE_PREFIX, REFERENCE_PREFIX] {
                out.push(AnswerColumn::new(format!("{prefix}{name}"), ty).with_role(role));
            }
        }
        out
    }

    /// Pushes compared rows for a key found in both snapshots; returns whether
    /// the key was ambiguous and produced output.
    fn push_joined(
        &self,
        key: &[AnswerValue],
        refs: &[AnswerRow],
        cands: &[AnswerRow],
        options: &TableDiffOptions,
        out: &mut Vec<AnswerRow>,
    ) -> bool {
        let ambiguous = refs.len() > 1 || cands.len() > 1;
        let mut emitted = false;
        for r in refs {
            for c in cands {
                let changed = self.values_differ(r, c);
                if !changed && !options.include_unchanged {
                    continue;
                }
                let mut row = self.row(key, KeyPresence::Both, Some(r), Some(c));
                if options.include_unchanged {
                    row.insert(CHANGED_COLUMN, changed);
                }
                if ambiguous {
                    row.insert(AMBIGUOUS_KEY_COLUMN, true);
                }
                emitted = true;
                out.push(row);
            }
        }
        ambiguous && emitted
    }

    fn row(
        &self,
        key: &[AnswerValue],
        presence: KeyPresence,
        reference: Option<&AnswerRow>,
        candidate: Option<&AnswerRow>,
    ) -> AnswerRow {
        let mut row = AnswerRow::new();
        for (name, value) in self.keys.iter().zip(key) {
            row.insert(name.clone(), value.clone());
        }
        row.insert(KEY_PRESENCE_COLUMN, presence.as_str());
        for name in self.compared.iter().chain(&self.carried) {
            let cand = candidate.map_or(AnswerValue::Null, |r| cell(r, name));
            let refv = reference.map_or(AnswerValue::Null, |r| cell(r, name));
            row.insert(format!("{CANDIDATE_PREFIX}{name}"), cand);
            row.insert(format!("{REFERENCE_PREFIX}{name}"), refv);
        }
        row
    }
}

/// Compares `reference` and `candidate` answers for the same question.
///
/// Output columns are the key columns, [`KEY_PRESENCE_COLUMN`], then a
/// `candidate_<col>` / `reference_<col>` pair for every other column. When a
/// key repeats, every reference/candidate pair is compared (Batfish parity) and
/// an `ambiguous_key` column flags those rows. With
/// [`TableDiffOptions::include_unchanged`], a `changed` column is added.
#[must_use]
pub fn diff_tables(
    reference: &AnswerTable,
    candidate: &AnswerTable,
    options: &TableDiffOptions,
) -> AnswerTable {
    let columns = merged_columns(reference, candidate);
    let layout = DiffLayout::new(&columns, options);
    let ref_rows = index_rows(reference, &layout.keys);
    let cand_rows = index_rows(candidate, &layout.keys);
    let all_keys: BTreeSet<&Vec<AnswerValue>> = ref_rows.keys().chain(cand_rows.keys()).collect();

    let mut rows = Vec::new();
    let mut any_ambiguous = false;
    for key in all_keys {
        match (ref_rows.get(key), cand_rows.get(key)) {
            (Some(refs), Some(cands)) => {
                any_ambiguous |= layout.push_joined(key, refs, cands, options, &mut rows);
            }
            (Some(refs), None) if options.include_one_table_keys => {
                for r in refs {
                    rows.push(layout.row(key, KeyPresence::OnlyReference, Some(r), None));
                }
            }
            (None, Some(cands)) if options.include_one_table_keys => {
                for c in cands {
                    rows.push(layout.row(key, KeyPresence::OnlyCandidate, None, Some(c)));
                }
            }
            _ => {}
        }
    }
    if any_ambiguous {
        for row in &mut rows {
            if row.get(AMBIGUOUS_KEY_COLUMN).is_none() {
                row.insert(AMBIGUOUS_KEY_COLUMN, false);
            }
        }
    }
    if options.include_unchanged {
        for row in &mut rows {
            if row.get(CHANGED_COLUMN).is_none() {
                row.insert(CHANGED_COLUMN, true);
            }
        }
    }
    let schema = layout.schema(&columns, options, any_ambiguous);
    AnswerTable::new(candidate.question(), schema).with_rows(rows)
}

/// Partial row pattern: a row matches when every listed column equals its value.
pub type RowMatcher = BTreeMap<String, AnswerValue>;

/// Removes rows matching any of `exclusions` (Batfish question `exclusions`).
#[must_use]
pub fn exclude_rows(table: &AnswerTable, exclusions: &[RowMatcher]) -> AnswerTable {
    if exclusions.is_empty() {
        return table.clone();
    }
    let rows = table
        .iter_cow()
        .filter(|row| {
            !exclusions
                .iter()
                .any(|m| m.iter().all(|(k, v)| row.get(k) == Some(v)))
        })
        .map(std::borrow::Cow::into_owned)
        .collect();
    AnswerTable::new(table.question(), table.columns().to_vec()).with_rows(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(rows: &[(&str, &str, u64, &str)]) -> AnswerTable {
        let cols = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("interface", AnswerColumnType::String),
            AnswerColumn::new("mtu", AnswerColumnType::Integer),
            AnswerColumn::new("description", AnswerColumnType::String).with_role(ColumnRole::Info),
        ];
        let rows = rows
            .iter()
            .map(|(n, i, m, d)| {
                AnswerRow::new()
                    .with_value("node", *n)
                    .with_value("interface", *i)
                    .with_value("mtu", *m)
                    .with_value("description", *d)
            })
            .collect();
        AnswerTable::new("interface_mtu", cols).with_rows(rows)
    }

    fn presence(t: &AnswerTable) -> Vec<(String, String)> {
        t.iter_cow()
            .map(|r| {
                (
                    r.get("interface")
                        .map_or_else(String::new, ToString::to_string),
                    r.get(KEY_PRESENCE_COLUMN)
                        .map_or_else(String::new, ToString::to_string),
                )
            })
            .collect()
    }

    #[test]
    fn identifier_columns_are_sorted_for_binary_search() {
        assert!(IDENTIFIER_COLUMNS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn diff_reports_changes_and_one_sided_keys_and_drops_unchanged() {
        let reference = table(&[
            ("r1", "e0", 1500, "a"),
            ("r1", "e1", 1500, "a"),
            ("r1", "e2", 1500, "a"),
        ]);
        let candidate = table(&[
            ("r1", "e0", 9000, "a"),
            ("r1", "e1", 1500, "changed"),
            ("r1", "e3", 1500, "a"),
        ]);
        let diff = diff_tables(&reference, &candidate, &TableDiffOptions::default());
        assert_eq!(
            presence(&diff),
            vec![
                ("e0".into(), "both".into()),
                ("e2".into(), "only_reference".into()),
                ("e3".into(), "only_candidate".into()),
            ]
        );
        let first = diff.iter_cow().next().map(std::borrow::Cow::into_owned);
        let first = first.as_ref();
        assert_eq!(
            first.and_then(|r| r.get("candidate_mtu")),
            Some(&AnswerValue::UInt(9000))
        );
        assert_eq!(
            first.and_then(|r| r.get("reference_mtu")),
            Some(&AnswerValue::UInt(1500))
        );
        let roles: Vec<(&str, ColumnRole)> = diff
            .columns()
            .iter()
            .map(|c| (c.name.as_str(), c.role))
            .collect();
        assert!(roles.contains(&("node", ColumnRole::Key)));
        assert!(roles.contains(&("candidate_description", ColumnRole::Info)));
    }

    #[test]
    fn inner_join_and_include_unchanged_options() {
        let reference = table(&[("r1", "e0", 1500, "a"), ("r1", "e2", 1500, "a")]);
        let candidate = table(&[("r1", "e0", 1500, "a"), ("r1", "e3", 1500, "a")]);
        let opts = TableDiffOptions {
            include_one_table_keys: false,
            include_unchanged: true,
            ..TableDiffOptions::default()
        };
        let diff = diff_tables(&reference, &candidate, &opts);
        assert_eq!(presence(&diff), vec![("e0".into(), "both".into())]);
        let row = diff.iter_cow().next().map(std::borrow::Cow::into_owned);
        assert_eq!(
            row.and_then(|r| r.get("changed").cloned()),
            Some(AnswerValue::Bool(false))
        );
    }

    #[test]
    fn duplicate_keys_compare_every_pair_and_are_flagged() {
        let reference = table(&[("r1", "e0", 1500, "a"), ("r1", "e0", 1600, "a")]);
        let candidate = table(&[("r1", "e0", 1500, "a")]);
        let diff = diff_tables(&reference, &candidate, &TableDiffOptions::default());
        assert_eq!(diff.len(), 1);
        let row = diff.iter_cow().next().map(std::borrow::Cow::into_owned);
        assert_eq!(
            row.and_then(|r| r.get("ambiguous_key").cloned()),
            Some(AnswerValue::Bool(true))
        );
    }

    #[test]
    fn key_resolution_prefers_declared_then_identifiers_then_all() {
        let declared = [
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("rule", AnswerColumnType::String).with_role(ColumnRole::Key),
        ];
        assert_eq!(resolve_key_columns(&declared), vec!["rule".to_string()]);
        let inferred = [
            AnswerColumn::new("Node", AnswerColumnType::String),
            AnswerColumn::new("metric", AnswerColumnType::Integer),
        ];
        assert_eq!(resolve_key_columns(&inferred), vec!["Node".to_string()]);
        let none = [AnswerColumn::new("metric", AnswerColumnType::Integer)];
        assert_eq!(resolve_key_columns(&none), vec!["metric".to_string()]);
    }

    #[test]
    fn key_override_and_exclusions() {
        let reference = table(&[("r1", "e0", 1500, "a")]);
        let candidate = table(&[("r2", "e0", 1500, "a")]);
        let opts = TableDiffOptions {
            key_columns: Some(vec!["interface".into()]),
            ..TableDiffOptions::default()
        };
        let diff = diff_tables(&reference, &candidate, &opts);
        assert_eq!(presence(&diff), vec![("e0".into(), "both".into())]);
        let excl: RowMatcher = [("interface".to_string(), AnswerValue::from("e0"))].into();
        assert!(exclude_rows(&diff, &[excl]).is_empty());
    }

    #[test]
    fn value_role_is_not_serialized() {
        let json = serde_json::to_string(&AnswerColumn::new("x", AnswerColumnType::String));
        assert_eq!(
            json.ok().as_deref(),
            Some(r#"{"name":"x","column_type":"string"}"#)
        );
        let key = AnswerColumn::new("x", AnswerColumnType::String).with_role(ColumnRole::Key);
        let back: Option<AnswerColumn> = serde_json::to_string(&key)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok());
        assert_eq!(back, Some(key));
    }
}
