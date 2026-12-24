//! Deterministic tabular answer schema (`AnswerTable`, `AnswerColumn`,
//! `AnswerRow`, `AnswerValue`) with canonical sorting and `serde_json`
//! serialization.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock};

use serde::ser::{SerializeMap, SerializeSeq, SerializeStruct};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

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

/// Role of a column when two [`AnswerTable`]s are compared by [`diff_tables`].
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ColumnRole {
    /// Identifies a row; rows from both snapshots are joined on all key columns.
    Key,
    /// Compared between snapshots; a joined row is reported only when a value differs.
    #[default]
    Value,
    /// Carried into the diff for context but never compared.
    Info,
}

impl ColumnRole {
    #[allow(clippy::trivially_copy_pass_by_ref)]
    fn is_value(&self) -> bool {
        *self == Self::Value
    }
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
    /// Role of this column when comparing two snapshots.
    #[serde(default, skip_serializing_if = "ColumnRole::is_value")]
    pub role: ColumnRole,
}

impl AnswerColumn {
    /// Creates a new [`AnswerColumn`] with the given name and type.
    pub fn new(name: impl Into<String>, column_type: AnswerColumnType) -> Self {
        Self {
            name: name.into(),
            column_type,
            description: None,
            role: ColumnRole::Value,
        }
    }

    /// Sets the [`ColumnRole`] used when comparing snapshots.
    #[must_use]
    pub const fn with_role(mut self, role: ColumnRole) -> Self {
        self.role = role;
        self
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

macro_rules! impl_answer_value_from {
    ( $( $ty:ty => |$v:ident| $body:expr ),* $(,)? ) => {
        $(
            impl From<$ty> for AnswerValue {
                fn from($v: $ty) -> Self {
                    $body
                }
            }
        )*
    };
}

impl_answer_value_from! {
    bool => |v| Self::Bool(v),
    u8 => |v| Self::UInt(u64::from(v)),
    u16 => |v| Self::UInt(u64::from(v)),
    u32 => |v| Self::UInt(u64::from(v)),
    u64 => |v| Self::UInt(v),
    usize => |v| Self::UInt(u64::try_from(v).unwrap_or(u64::MAX)),
    i64 => |v| Self::Int(v),
    String => |v| Self::String(v),
    &str => |v| Self::String(v.to_string()),
    Vec<Self> => |v| Self::List(v),
    BTreeMap<String, Self> => |v| Self::Map(v),
}

impl<T: Into<Self>> From<Option<T>> for AnswerValue {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

/// Shared, canonically sorted column-name list for schema-backed [`AnswerRow`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowSchema {
    columns: Box<[Cow<'static, str>]>,
}

impl RowSchema {
    /// Creates a [`RowSchema`] from column names that are already sorted and deduplicated.
    #[must_use]
    pub fn from_sorted_static(columns: &'static [&'static str]) -> Arc<Self> {
        debug_assert!(columns.windows(2).all(|w| w[0] < w[1]));
        Arc::new(Self {
            columns: columns.iter().map(|&s| Cow::Borrowed(s)).collect(),
        })
    }

    /// Returns the sorted column names in this schema.
    #[must_use]
    pub fn columns(&self) -> &[Cow<'static, str>] {
        &self.columns
    }

    /// Returns the positional column index for `column`, if present.
    #[inline]
    #[must_use]
    pub fn index_of(&self, column: &str) -> Option<usize> {
        self.columns
            .binary_search_by(|c| c.as_ref().cmp(column))
            .ok()
    }
}

/// Compiled positional plan mapping a fixed list of static column names to a
/// canonically sorted [`RowSchema`] for zero-allocation schema-backed row construction.
#[derive(Debug)]
pub struct StaticRowPlan {
    schema: Arc<RowSchema>,
    slot_to_col: Box<[usize]>,
}

impl StaticRowPlan {
    /// Builds a [`StaticRowPlan`] for a fixed list of `&'static str` column names.
    #[must_use]
    pub fn from_static_keys(keys: &'static [&'static str]) -> Self {
        let mut sorted: Vec<&'static str> = keys.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let schema = Arc::new(RowSchema {
            columns: sorted.iter().map(|&s| Cow::Borrowed(s)).collect(),
        });
        let slot_to_col: Box<[usize]> = keys
            .iter()
            .map(|&k| schema.index_of(k).unwrap_or(0))
            .collect();
        Self {
            schema,
            slot_to_col,
        }
    }

    /// Returns the shared [`RowSchema`] for this plan.
    #[must_use]
    pub const fn schema(&self) -> &Arc<RowSchema> {
        &self.schema
    }

    /// Builds a schema-backed [`AnswerRow`] from values aligned with the original `keys` slice.
    #[must_use]
    pub fn build_row<const N: usize>(&self, values: [AnswerValue; N]) -> AnswerRow {
        debug_assert_eq!(N, self.slot_to_col.len());
        let mut ordered = vec![AnswerValue::Null; self.schema.columns.len()].into_boxed_slice();
        for (slot, val) in values.into_iter().enumerate() {
            ordered[self.slot_to_col[slot]] = val;
        }
        AnswerRow::from_schema_values(Arc::clone(&self.schema), ordered)
    }
}

mod columnar;
mod diff;
mod row;
mod table;
#[cfg(test)]
mod tests;

pub use columnar::ColumnarTable;
pub(crate) use columnar::{ColumnIndices, ColumnarColumn};
pub use diff::{
    KEY_PRESENCE_COLUMN, KeyPresence, RowMatcher, TableDiffOptions, diff_tables, exclude_rows,
    resolve_key_columns,
};
pub use row::{AnswerRow, AnswerRowValues};
pub use table::{AnswerTable, AnswerTableIter, LazyTableSegmentProvider};
