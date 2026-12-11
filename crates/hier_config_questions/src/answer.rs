//! Deterministic tabular answer schema (`AnswerTable`, `AnswerColumn`,
//! `AnswerRow`, `AnswerValue`) with canonical sorting and `serde_json`
//! serialization.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Column data type in an [`AnswerTable`] schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnswerColumnType {
    /// UTF-8 string value.
    String,
    /// Signed or unsigned integer value.
    Integer,
    /// Boolean flag.
    Boolean,
    /// Ordered list of nested [`AnswerValue`] items.
    List,
    /// Structured key-value map of nested [`AnswerValue`] entries.
    Object,
}

/// Column definition in an [`AnswerTable`] schema.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AnswerColumn {
    /// Canonical column name.
    pub name: String,
    /// Expected column value type.
    pub column_type: AnswerColumnType,
    /// Optional human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl AnswerColumn {
    /// Creates a new [`AnswerColumn`] with the given name and type.
    pub fn new(name: impl Into<String>, column_type: AnswerColumnType) -> Self {
        Self {
            name: name.into(),
            column_type,
            description: None,
        }
    }

    /// Attaches a human-readable description to this column.
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// Typed, totally ordered cell value inside an [`AnswerRow`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AnswerValue {
    /// Null / absent value.
    Null,
    /// Boolean value.
    Bool(bool),
    /// Unsigned 64-bit integer value.
    UInt(u64),
    /// Signed 64-bit integer value.
    Int(i64),
    /// UTF-8 string value.
    String(String),
    /// Ordered list of nested values.
    List(Vec<Self>),
    /// Deterministically ordered map of string keys to nested values.
    Map(BTreeMap<String, Self>),
}

impl AnswerValue {
    /// Returns `true` if this value is [`AnswerValue::Null`].
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Returns the inner boolean if this value is [`AnswerValue::Bool`].
    pub const fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(v) => Some(v),
            _ => None,
        }
    }

    /// Returns the inner `u64` if this value is [`AnswerValue::UInt`], or a non-negative `Int`.
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::UInt(v) => Some(v),
            Self::Int(v) => u64::try_from(v).ok(),
            _ => None,
        }
    }

    /// Returns the inner `i64` if this value is [`AnswerValue::Int`], or a `UInt` that fits in `i64`.
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Int(v) => Some(v),
            Self::UInt(v) => i64::try_from(v).ok(),
            _ => None,
        }
    }

    /// Returns the inner string slice if this value is [`AnswerValue::String`].
    pub const fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the inner slice if this value is [`AnswerValue::List`].
    pub const fn as_list(&self) -> Option<&[Self]> {
        match self {
            Self::List(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the inner map if this value is [`AnswerValue::Map`].
    pub const fn as_map(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }
}

impl fmt::Display for AnswerValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("null"),
            Self::Bool(v) => write!(f, "{v}"),
            Self::UInt(v) => write!(f, "{v}"),
            Self::Int(v) => write!(f, "{v}"),
            Self::String(s) => f.write_str(s),
            Self::List(items) => {
                f.write_str("[")?;
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{item}")?;
                }
                f.write_str("]")
            }
            Self::Map(map) => {
                f.write_str("{")?;
                for (idx, (k, v)) in map.iter().enumerate() {
                    if idx > 0 {
                        f.write_str(", ")?;
                    }
                    write!(f, "{k}: {v}")?;
                }
                f.write_str("}")
            }
        }
    }
}

impl From<bool> for AnswerValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<u8> for AnswerValue {
    fn from(value: u8) -> Self {
        Self::UInt(u64::from(value))
    }
}

impl From<u16> for AnswerValue {
    fn from(value: u16) -> Self {
        Self::UInt(u64::from(value))
    }
}

impl From<u32> for AnswerValue {
    fn from(value: u32) -> Self {
        Self::UInt(u64::from(value))
    }
}

impl From<u64> for AnswerValue {
    fn from(value: u64) -> Self {
        Self::UInt(value)
    }
}

impl From<usize> for AnswerValue {
    fn from(value: usize) -> Self {
        Self::UInt(u64::try_from(value).unwrap_or(u64::MAX))
    }
}

impl From<i64> for AnswerValue {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<String> for AnswerValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for AnswerValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_string())
    }
}

impl<T: Into<Self>> From<Option<T>> for AnswerValue {
    fn from(value: Option<T>) -> Self {
        match value {
            Some(v) => v.into(),
            None => Self::Null,
        }
    }
}

impl From<Vec<Self>> for AnswerValue {
    fn from(value: Vec<Self>) -> Self {
        Self::List(value)
    }
}

impl From<BTreeMap<String, Self>> for AnswerValue {
    fn from(value: BTreeMap<String, Self>) -> Self {
        Self::Map(value)
    }
}

/// Single row in an [`AnswerTable`], keyed by column name.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AnswerRow {
    values: BTreeMap<String, AnswerValue>,
}

impl AnswerRow {
    /// Creates an empty [`AnswerRow`].
    pub const fn new() -> Self {
        Self {
            values: BTreeMap::new(),
        }
    }

    /// Inserts a `(column, value)` pair into this row.
    pub fn insert(&mut self, column: impl Into<String>, value: impl Into<AnswerValue>) {
        self.values.insert(column.into(), value.into());
    }

    /// Builder-style insertion of a `(column, value)` pair.
    #[must_use]
    pub fn with_value(mut self, column: impl Into<String>, value: impl Into<AnswerValue>) -> Self {
        self.insert(column, value);
        self
    }

    /// Looks up the value for `column`, if present.
    pub fn get(&self, column: &str) -> Option<&AnswerValue> {
        self.values.get(column)
    }

    /// Returns the underlying ordered map of column values.
    pub const fn values(&self) -> &BTreeMap<String, AnswerValue> {
        &self.values
    }

    /// Returns the number of populated columns in this row.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` if this row has no populated columns.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Deterministic tabular result returned by every Batfish-analogous question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnswerTable {
    question: String,
    columns: Vec<AnswerColumn>,
    rows: Vec<AnswerRow>,
}

impl AnswerTable {
    /// Creates an empty [`AnswerTable`] for `question` with the given column schema.
    pub fn new(question: impl Into<String>, columns: Vec<AnswerColumn>) -> Self {
        Self {
            question: question.into(),
            columns,
            rows: Vec::new(),
        }
    }

    /// Populates rows and canonically sorts them according to column order.
    #[must_use]
    pub fn with_rows(mut self, rows: Vec<AnswerRow>) -> Self {
        self.rows = rows;
        self.sort_rows();
        self
    }

    /// Appends a single row without re-sorting; call [`Self::sort_rows`] afterwards if needed.
    pub fn push_row(&mut self, row: AnswerRow) {
        self.rows.push(row);
    }

    /// Canonically sorts all rows by declared column order, breaking ties via
    /// full [`AnswerRow`] lexicographical ordering.
    pub fn sort_rows(&mut self) {
        let col_names: Vec<String> = self.columns.iter().map(|c| c.name.clone()).collect();
        self.rows.sort_by(|a, b| {
            for col in &col_names {
                let ord = a.get(col).cmp(&b.get(col));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            a.cmp(b)
        });
    }

    /// Returns the question name that produced this table.
    pub fn question(&self) -> &str {
        &self.question
    }

    /// Returns the ordered column schema.
    pub fn columns(&self) -> &[AnswerColumn] {
        &self.columns
    }

    /// Returns the deterministically sorted rows.
    pub fn rows(&self) -> &[AnswerRow] {
        &self.rows
    }

    /// Returns the number of rows in this table.
    pub const fn len(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` if this table contains no rows.
    pub const fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Serializes this [`AnswerTable`] to pretty-printed JSON.
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if JSON serialization fails.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Converts this [`AnswerTable`] to a [`serde_json::Value`].
    ///
    /// # Errors
    /// Returns [`serde_json::Error`] if JSON value conversion fails.
    pub fn to_json_value(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::to_value(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answer_table_sorts_deterministically_by_schema_columns() {
        let cols = vec![
            AnswerColumn::new("node", AnswerColumnType::String).with_description("Device name"),
            AnswerColumn::new("metric", AnswerColumnType::Integer),
            AnswerColumn::new("active", AnswerColumnType::Boolean),
        ];

        let row_b = AnswerRow::new()
            .with_value("node", "r2")
            .with_value("metric", 10_u32)
            .with_value("active", true);
        let row_a2 = AnswerRow::new()
            .with_value("node", "r1")
            .with_value("metric", 20_u32)
            .with_value("active", false);
        let row_a1 = AnswerRow::new()
            .with_value("node", "r1")
            .with_value("metric", 5_u32)
            .with_value("active", true);

        let table = AnswerTable::new("routes", cols).with_rows(vec![row_b, row_a2, row_a1]);
        assert_eq!(table.question(), "routes");
        assert_eq!(table.columns().len(), 3);
        assert_eq!(table.len(), 3);
        assert!(!table.is_empty());

        let nodes: Vec<Option<&str>> = table
            .rows()
            .iter()
            .map(|r| r.get("node").and_then(AnswerValue::as_str))
            .collect();
        let metrics: Vec<Option<u64>> = table
            .rows()
            .iter()
            .map(|r| r.get("metric").and_then(AnswerValue::as_u64))
            .collect();
        assert_eq!(nodes, vec![Some("r1"), Some("r1"), Some("r2")]);
        assert_eq!(metrics, vec![Some(5), Some(20), Some(10)]);

        let json = table.to_json().expect("serialize");
        let parsed: AnswerTable = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, table);
        assert!(table.to_json_value().is_ok());
    }

    #[test]
    fn answer_value_accessors_and_display() {
        assert!(AnswerValue::Null.is_null());
        assert_eq!(AnswerValue::Null.to_string(), "null");
        assert_eq!(AnswerValue::from(true).as_bool(), Some(true));
        assert_eq!(AnswerValue::from(true).to_string(), "true");
        assert_eq!(AnswerValue::from(42_u8).as_u64(), Some(42));
        assert_eq!(AnswerValue::from(42_u16).as_i64(), Some(42));
        assert_eq!(AnswerValue::from(-7_i64).as_i64(), Some(-7));
        assert_eq!(AnswerValue::from(-7_i64).as_u64(), None);
        assert_eq!(AnswerValue::from(-7_i64).to_string(), "-7");
        assert_eq!(AnswerValue::from("abc").as_str(), Some("abc"));

        let list = AnswerValue::from(vec![AnswerValue::from(1_u32), AnswerValue::from("two")]);
        assert_eq!(list.as_list().map(<[AnswerValue]>::len), Some(2));
        assert_eq!(list.to_string(), "[1, two]");

        let mut map = BTreeMap::new();
        map.insert("a".to_string(), AnswerValue::from(1_u64));
        map.insert("b".to_string(), AnswerValue::from(false));
        let map_val = AnswerValue::from(map);
        assert_eq!(map_val.as_map().map(BTreeMap::len), Some(2));
        assert_eq!(map_val.to_string(), "{a: 1, b: false}");
    }
}
