//! Deterministic tabular answer schema (`AnswerTable`, `AnswerColumn`,
//! `AnswerRow`, `AnswerValue`) with canonical sorting and `serde_json`
//! serialization.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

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

/// Shared, canonically sorted column-name list for schema-backed [`AnswerRow`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RowSchema {
    columns: Box<[Cow<'static, str>]>,
}

impl RowSchema {
    /// Creates a [`RowSchema`] from column names that are already sorted and deduplicated.
    pub(crate) fn from_sorted_static(columns: &'static [&'static str]) -> Arc<Self> {
        debug_assert!(columns.windows(2).all(|w| w[0] < w[1]));
        Arc::new(Self {
            columns: columns.iter().map(|&s| Cow::Borrowed(s)).collect(),
        })
    }

    #[inline]
    pub(crate) fn index_of(&self, column: &str) -> Option<usize> {
        self.columns
            .binary_search_by(|c| c.as_ref().cmp(column))
            .ok()
    }
}

/// Compact dictionary-encoded column index vector, automatically sized to the
/// smallest unsigned integer width that fits the column's value pool.
#[derive(Debug, Clone)]
pub(crate) enum ColumnIndices {
    U8(Vec<u8>),
    U16(Vec<u16>),
    U32(Vec<u32>),
}

impl ColumnIndices {
    pub(crate) fn with_capacity_for_pool(row_cap: usize, pool_len: usize) -> Self {
        if pool_len <= usize::from(u8::MAX) + 1 {
            Self::U8(Vec::with_capacity(row_cap))
        } else if pool_len <= usize::from(u16::MAX) + 1 {
            Self::U16(Vec::with_capacity(row_cap))
        } else {
            Self::U32(Vec::with_capacity(row_cap))
        }
    }

    #[cfg(test)]
    pub(crate) fn from_u32_vec(indices: Vec<u32>, pool_len: usize) -> Self {
        if pool_len <= usize::from(u8::MAX) + 1 {
            Self::U8(
                indices
                    .into_iter()
                    .map(|i| u8::try_from(i).unwrap_or(u8::MAX))
                    .collect(),
            )
        } else if pool_len <= usize::from(u16::MAX) + 1 {
            Self::U16(
                indices
                    .into_iter()
                    .map(|i| u16::try_from(i).unwrap_or(u16::MAX))
                    .collect(),
            )
        } else {
            Self::U32(indices)
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, idx: u32) {
        match self {
            Self::U8(v) => {
                if let Ok(narrow) = u8::try_from(idx) {
                    v.push(narrow);
                } else if let Ok(mid) = u16::try_from(idx) {
                    let mut widened: Vec<u16> = Vec::with_capacity(v.len() + 1);
                    widened.extend(v.iter().map(|&x| u16::from(x)));
                    widened.push(mid);
                    *self = Self::U16(widened);
                } else {
                    let mut widened: Vec<u32> = Vec::with_capacity(v.len() + 1);
                    widened.extend(v.iter().map(|&x| u32::from(x)));
                    widened.push(idx);
                    *self = Self::U32(widened);
                }
            }
            Self::U16(v) => {
                if let Ok(mid) = u16::try_from(idx) {
                    v.push(mid);
                } else {
                    let mut widened: Vec<u32> = Vec::with_capacity(v.len() + 1);
                    widened.extend(v.iter().map(|&x| u32::from(x)));
                    widened.push(idx);
                    *self = Self::U32(widened);
                }
            }
            Self::U32(v) => v.push(idx),
        }
    }

    #[inline]
    pub(crate) const fn len(&self) -> usize {
        match self {
            Self::U8(v) => v.len(),
            Self::U16(v) => v.len(),
            Self::U32(v) => v.len(),
        }
    }

    #[inline]
    pub(crate) fn get(&self, row_idx: usize) -> usize {
        match self {
            Self::U8(v) => usize::from(v[row_idx]),
            Self::U16(v) => usize::from(v[row_idx]),
            Self::U32(v) => v[row_idx] as usize,
        }
    }

    pub(crate) fn permute(&self, order: &[usize]) -> Self {
        match self {
            Self::U8(v) => Self::U8(order.iter().map(|&i| v[i]).collect()),
            Self::U16(v) => Self::U16(order.iter().map(|&i| v[i]).collect()),
            Self::U32(v) => Self::U32(order.iter().map(|&i| v[i]).collect()),
        }
    }
}

/// Single dictionary-encoded column inside a [`ColumnarTable`].
#[derive(Debug, Clone)]
pub(crate) struct ColumnarColumn {
    pool: Vec<AnswerValue>,
    indices: ColumnIndices,
}

impl ColumnarColumn {
    pub(crate) const fn new(pool: Vec<AnswerValue>, indices: ColumnIndices) -> Self {
        Self { pool, indices }
    }

    #[cfg(test)]
    pub(crate) fn from_u32(pool: Vec<AnswerValue>, indices: Vec<u32>) -> Self {
        let pool_len = pool.len();
        Self {
            pool,
            indices: ColumnIndices::from_u32_vec(indices, pool_len),
        }
    }

    #[inline]
    pub(crate) const fn len(&self) -> usize {
        self.indices.len()
    }

    #[inline]
    pub(crate) fn index_at(&self, row_idx: usize) -> usize {
        self.indices.get(row_idx)
    }

    #[inline]
    pub(crate) fn value_at(&self, row_idx: usize) -> &AnswerValue {
        &self.pool[self.indices.get(row_idx)]
    }

    pub(crate) fn permute_in_place(&mut self, order: &[usize]) {
        self.indices = self.indices.permute(order);
    }
}

/// True columnar storage backing large [`AnswerTable`]s without allocating a
/// `Vec<AnswerRow>` wrapper per row.
#[derive(Debug, Clone)]
pub(crate) struct ColumnarTable {
    schema: Arc<RowSchema>,
    row_count: usize,
    columns: Box<[ColumnarColumn]>,
}

impl ColumnarTable {
    pub(crate) fn new(
        schema: Arc<RowSchema>,
        row_count: usize,
        columns: Box<[ColumnarColumn]>,
    ) -> Arc<Self> {
        debug_assert_eq!(schema.columns.len(), columns.len());
        debug_assert!(columns.iter().all(|c| c.len() == row_count));
        Arc::new(Self {
            schema,
            row_count,
            columns,
        })
    }

    #[inline]
    pub(crate) fn cell_value(&self, row_idx: usize, col_idx: usize) -> &AnswerValue {
        self.columns[col_idx].value_at(row_idx)
    }

    #[inline]
    pub(crate) fn cell_index(&self, row_idx: usize, col_idx: usize) -> usize {
        self.columns[col_idx].index_at(row_idx)
    }

    fn cmp_rows(&self, a: usize, b: usize, declared_indices: &[Option<usize>]) -> Ordering {
        if a == b {
            return Ordering::Equal;
        }
        for &opt_idx in declared_indices {
            if let Some(col_idx) = opt_idx {
                let ia = self.cell_index(a, col_idx);
                let ib = self.cell_index(b, col_idx);
                if ia != ib {
                    let ord = self.columns[col_idx].pool[ia].cmp(&self.columns[col_idx].pool[ib]);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
            }
        }
        for col in &self.columns {
            let ia = col.index_at(a);
            let ib = col.index_at(b);
            if ia != ib {
                let ord = col.pool[ia].cmp(&col.pool[ib]);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
        Ordering::Equal
    }
}

/// Compact, immutable row block sharing a single [`RowSchema`], interned
/// [`AnswerValue`] pool, and flat `u32` cell-index buffer across many rows.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct FlatRowBlock {
    schema: Arc<RowSchema>,
    stride: usize,
    pool: Vec<AnswerValue>,
    cells: Vec<u32>,
}

#[cfg(test)]
impl FlatRowBlock {
    /// Creates a new [`FlatRowBlock`] backed by `schema`, `pool`, and flat `cells`.
    pub(crate) fn new(
        schema: Arc<RowSchema>,
        pool: Vec<AnswerValue>,
        cells: Vec<u32>,
    ) -> Arc<Self> {
        let stride = schema.columns.len();
        debug_assert!(stride > 0 && cells.len().is_multiple_of(stride));
        Arc::new(Self {
            schema,
            stride,
            pool,
            cells,
        })
    }

    #[inline]
    fn row_cells(&self, offset: usize) -> &[u32] {
        &self.cells[offset..offset + self.stride]
    }

    #[inline]
    fn cell_value(&self, offset: usize, col_idx: usize) -> &AnswerValue {
        &self.pool[self.cells[offset + col_idx] as usize]
    }
}

#[derive(Debug, Clone)]
enum RowStorage {
    Entries(Vec<(Cow<'static, str>, AnswerValue)>),
    Schema {
        schema: Arc<RowSchema>,
        values: Box<[AnswerValue]>,
    },
    #[cfg(test)]
    Flat {
        block: Arc<FlatRowBlock>,
        offset: usize,
    },
    Columnar {
        table: Arc<ColumnarTable>,
        row_idx: usize,
    },
}

/// Borrowed iterator over `(column_name, value)` pairs of an [`AnswerRow`] in
/// canonical sorted column-name order.
#[derive(Debug, Clone)]
pub struct AnswerRowValues<'a> {
    inner: AnswerRowValuesInner<'a>,
}

#[derive(Debug, Clone)]
enum AnswerRowValuesInner<'a> {
    Entries(std::slice::Iter<'a, (Cow<'static, str>, AnswerValue)>),
    Schema(
        std::iter::Zip<std::slice::Iter<'a, Cow<'static, str>>, std::slice::Iter<'a, AnswerValue>>,
    ),
    #[cfg(test)]
    Flat {
        columns: std::slice::Iter<'a, Cow<'static, str>>,
        cells: std::slice::Iter<'a, u32>,
        pool: &'a [AnswerValue],
    },
    Columnar {
        table: &'a ColumnarTable,
        row_idx: usize,
        col_idx: usize,
    },
}

impl<'a> Iterator for AnswerRowValues<'a> {
    type Item = (&'a str, &'a AnswerValue);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            AnswerRowValuesInner::Entries(it) => it.next().map(|(k, v)| (k.as_ref(), v)),
            AnswerRowValuesInner::Schema(it) => it.next().map(|(k, v)| (k.as_ref(), v)),
            #[cfg(test)]
            AnswerRowValuesInner::Flat {
                columns,
                cells,
                pool,
            } => {
                let col = columns.next()?;
                let &idx = cells.next()?;
                Some((col.as_ref(), &pool[idx as usize]))
            }
            AnswerRowValuesInner::Columnar {
                table,
                row_idx,
                col_idx,
            } => {
                if *col_idx >= table.columns.len() {
                    return None;
                }
                let col = table.schema.columns[*col_idx].as_ref();
                let val = table.cell_value(*row_idx, *col_idx);
                *col_idx += 1;
                Some((col, val))
            }
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.inner {
            AnswerRowValuesInner::Entries(it) => it.size_hint(),
            AnswerRowValuesInner::Schema(it) => it.size_hint(),
            #[cfg(test)]
            AnswerRowValuesInner::Flat { cells, .. } => cells.size_hint(),
            AnswerRowValuesInner::Columnar { table, col_idx, .. } => {
                let rem = table.columns.len().saturating_sub(*col_idx);
                (rem, Some(rem))
            }
        }
    }
}

impl ExactSizeIterator for AnswerRowValues<'_> {}

struct RowValuesMapSerializer<'a>(&'a AnswerRow);

impl Serialize for RowValuesMapSerializer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (k, v) in self.0.values() {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

/// Single row in an [`AnswerTable`], keyed by column name.
#[derive(Debug, Clone)]
pub struct AnswerRow {
    storage: RowStorage,
}

impl Default for AnswerRow {
    fn default() -> Self {
        Self::new()
    }
}

impl PartialEq for AnswerRow {
    fn eq(&self, other: &Self) -> bool {
        match (&self.storage, &other.storage) {
            (
                RowStorage::Schema {
                    schema: sa,
                    values: va,
                },
                RowStorage::Schema {
                    schema: sb,
                    values: vb,
                },
            ) if Arc::ptr_eq(sa, sb) => return va == vb,
            #[cfg(test)]
            (
                RowStorage::Flat {
                    block: ba,
                    offset: oa,
                },
                RowStorage::Flat {
                    block: bb,
                    offset: ob,
                },
            ) if Arc::ptr_eq(&ba.schema, &bb.schema) => {
                let same_block = Arc::ptr_eq(ba, bb);
                if same_block && oa == ob {
                    return true;
                }
                let ca = ba.row_cells(*oa);
                let cb = bb.row_cells(*ob);
                return ca.iter().zip(cb.iter()).all(|(&ia, &ib)| {
                    (same_block && ia == ib) || ba.pool[ia as usize] == bb.pool[ib as usize]
                });
            }
            (
                RowStorage::Columnar {
                    table: ta,
                    row_idx: ra,
                },
                RowStorage::Columnar {
                    table: tb,
                    row_idx: rb,
                },
            ) if Arc::ptr_eq(&ta.schema, &tb.schema) => {
                let same_table = Arc::ptr_eq(ta, tb);
                if same_table && ra == rb {
                    return true;
                }
                return ta.columns.iter().zip(tb.columns.iter()).all(|(ca, cb)| {
                    let ia = ca.index_at(*ra);
                    let ib = cb.index_at(*rb);
                    (same_table && ia == ib) || ca.pool[ia] == cb.pool[ib]
                });
            }
            _ => {}
        }
        self.len() == other.len() && self.values().eq(other.values())
    }
}

impl Eq for AnswerRow {}

impl PartialOrd for AnswerRow {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AnswerRow {
    fn cmp(&self, other: &Self) -> Ordering {
        match (&self.storage, &other.storage) {
            (
                RowStorage::Schema {
                    schema: sa,
                    values: va,
                },
                RowStorage::Schema {
                    schema: sb,
                    values: vb,
                },
            ) if Arc::ptr_eq(sa, sb) => return va.cmp(vb),
            #[cfg(test)]
            (
                RowStorage::Flat {
                    block: ba,
                    offset: oa,
                },
                RowStorage::Flat {
                    block: bb,
                    offset: ob,
                },
            ) if Arc::ptr_eq(&ba.schema, &bb.schema) => {
                let same_block = Arc::ptr_eq(ba, bb);
                if same_block && oa == ob {
                    return Ordering::Equal;
                }
                for (&ia, &ib) in ba.row_cells(*oa).iter().zip(bb.row_cells(*ob).iter()) {
                    if same_block && ia == ib {
                        continue;
                    }
                    let ord = ba.pool[ia as usize].cmp(&bb.pool[ib as usize]);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                return Ordering::Equal;
            }
            (
                RowStorage::Columnar {
                    table: ta,
                    row_idx: ra,
                },
                RowStorage::Columnar {
                    table: tb,
                    row_idx: rb,
                },
            ) if Arc::ptr_eq(&ta.schema, &tb.schema) => {
                let same_table = Arc::ptr_eq(ta, tb);
                if same_table && ra == rb {
                    return Ordering::Equal;
                }
                for (ca, cb) in ta.columns.iter().zip(tb.columns.iter()) {
                    let ia = ca.index_at(*ra);
                    let ib = cb.index_at(*rb);
                    if same_table && ia == ib {
                        continue;
                    }
                    let ord = ca.pool[ia].cmp(&cb.pool[ib]);
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
                return Ordering::Equal;
            }
            _ => {}
        }
        self.values().cmp(other.values())
    }
}

impl Hash for AnswerRow {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.len().hash(state);
        for (k, v) in self.values() {
            k.hash(state);
            v.hash(state);
        }
    }
}

impl Serialize for AnswerRow {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("AnswerRow", 1)?;
        s.serialize_field("values", &RowValuesMapSerializer(self))?;
        s.end()
    }
}

impl<'de> Deserialize<'de> for AnswerRow {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct AnswerRowWire {
            values: BTreeMap<String, AnswerValue>,
        }
        let wire = AnswerRowWire::deserialize(deserializer)?;
        let entries = wire
            .values
            .into_iter()
            .map(|(k, v)| (Cow::Owned(k), v))
            .collect();
        Ok(Self {
            storage: RowStorage::Entries(entries),
        })
    }
}

impl AnswerRow {
    /// Creates an empty [`AnswerRow`].
    pub const fn new() -> Self {
        Self {
            storage: RowStorage::Entries(Vec::new()),
        }
    }

    /// Creates a compact schema-backed [`AnswerRow`] whose values align 1-to-1 with `schema`.
    #[cfg(test)]
    pub(crate) fn from_schema_values(schema: Arc<RowSchema>, values: Box<[AnswerValue]>) -> Self {
        debug_assert_eq!(schema.columns.len(), values.len());
        Self {
            storage: RowStorage::Schema { schema, values },
        }
    }

    /// Creates a zero-allocation flat-block [`AnswerRow`] pointing to `offset` inside `block`.
    #[cfg(test)]
    #[inline]
    pub(crate) const fn from_flat(block: Arc<FlatRowBlock>, offset: usize) -> Self {
        Self {
            storage: RowStorage::Flat { block, offset },
        }
    }

    /// Creates a zero-allocation columnar [`AnswerRow`] pointing to `row_idx` inside `table`.
    #[inline]
    pub(crate) const fn from_columnar(table: Arc<ColumnarTable>, row_idx: usize) -> Self {
        Self {
            storage: RowStorage::Columnar { table, row_idx },
        }
    }

    /// Returns the schema reference if this row uses a shared [`RowSchema`].
    #[inline]
    fn shared_schema(&self) -> Option<&Arc<RowSchema>> {
        match &self.storage {
            RowStorage::Schema { schema, .. } => Some(schema),
            #[cfg(test)]
            RowStorage::Flat { block, .. } => Some(&block.schema),
            RowStorage::Columnar { table, .. } => Some(&table.schema),
            RowStorage::Entries(_) => None,
        }
    }

    /// Returns the value at `col_idx` if this row uses `schema`.
    #[inline]
    fn schema_col_value(&self, schema: &Arc<RowSchema>, col_idx: usize) -> Option<&AnswerValue> {
        match &self.storage {
            RowStorage::Schema { schema: s, values } if Arc::ptr_eq(s, schema) => {
                values.get(col_idx)
            }
            #[cfg(test)]
            RowStorage::Flat { block, offset } if Arc::ptr_eq(&block.schema, schema) => {
                Some(block.cell_value(*offset, col_idx))
            }
            RowStorage::Columnar { table, row_idx } if Arc::ptr_eq(&table.schema, schema) => {
                Some(table.cell_value(*row_idx, col_idx))
            }
            _ => None,
        }
    }

    /// Inserts a `(column, value)` pair into this row.
    pub fn insert(&mut self, column: impl Into<String>, value: impl Into<AnswerValue>) {
        let key = column.into();
        let val = value.into();
        let entries = match &mut self.storage {
            RowStorage::Entries(entries) => entries,
            RowStorage::Schema { schema, values } => {
                if let Some(idx) = schema.index_of(&key) {
                    values[idx] = val;
                    return;
                }
                let converted: Vec<(Cow<'static, str>, AnswerValue)> = schema
                    .columns
                    .iter()
                    .cloned()
                    .zip(std::mem::take(values).into_vec())
                    .collect();
                self.storage = RowStorage::Entries(converted);
                match &mut self.storage {
                    RowStorage::Entries(entries) => entries,
                    _ => unreachable!(),
                }
            }
            #[cfg(test)]
            RowStorage::Flat { block, offset } => {
                let off = *offset;
                if let Some(idx) = block.schema.index_of(&key) {
                    let mut vals: Vec<AnswerValue> = block
                        .row_cells(off)
                        .iter()
                        .map(|&id| block.pool[id as usize].clone())
                        .collect();
                    vals[idx] = val;
                    self.storage = RowStorage::Schema {
                        schema: Arc::clone(&block.schema),
                        values: vals.into_boxed_slice(),
                    };
                    return;
                }
                let converted: Vec<(Cow<'static, str>, AnswerValue)> = block
                    .schema
                    .columns
                    .iter()
                    .cloned()
                    .zip(
                        block
                            .row_cells(off)
                            .iter()
                            .map(|&id| block.pool[id as usize].clone()),
                    )
                    .collect();
                self.storage = RowStorage::Entries(converted);
                match &mut self.storage {
                    RowStorage::Entries(entries) => entries,
                    _ => unreachable!(),
                }
            }
            RowStorage::Columnar { table, row_idx } => {
                let r = *row_idx;
                if let Some(idx) = table.schema.index_of(&key) {
                    let mut vals: Vec<AnswerValue> = table
                        .columns
                        .iter()
                        .map(|c| c.value_at(r).clone())
                        .collect();
                    vals[idx] = val;
                    self.storage = RowStorage::Schema {
                        schema: Arc::clone(&table.schema),
                        values: vals.into_boxed_slice(),
                    };
                    return;
                }
                let converted: Vec<(Cow<'static, str>, AnswerValue)> = table
                    .schema
                    .columns
                    .iter()
                    .cloned()
                    .zip(table.columns.iter().map(|c| c.value_at(r).clone()))
                    .collect();
                self.storage = RowStorage::Entries(converted);
                match &mut self.storage {
                    RowStorage::Entries(entries) => entries,
                    _ => unreachable!(),
                }
            }
        };
        match entries.binary_search_by(|(k, _)| k.as_ref().cmp(key.as_str())) {
            Ok(idx) => entries[idx].1 = val,
            Err(idx) => entries.insert(idx, (Cow::Owned(key), val)),
        }
    }

    /// Builder-style insertion of a `(column, value)` pair.
    #[must_use]
    pub fn with_value(mut self, column: impl Into<String>, value: impl Into<AnswerValue>) -> Self {
        self.insert(column, value);
        self
    }

    /// Looks up the value for `column`, if present.
    pub fn get(&self, column: &str) -> Option<&AnswerValue> {
        match &self.storage {
            RowStorage::Entries(entries) => entries
                .binary_search_by(|(k, _)| k.as_ref().cmp(column))
                .ok()
                .map(|idx| &entries[idx].1),
            RowStorage::Schema { schema, values } => {
                schema.index_of(column).map(|idx| &values[idx])
            }
            #[cfg(test)]
            RowStorage::Flat { block, offset } => block
                .schema
                .index_of(column)
                .map(|idx| block.cell_value(*offset, idx)),
            RowStorage::Columnar { table, row_idx } => table
                .schema
                .index_of(column)
                .map(|idx| table.cell_value(*row_idx, idx)),
        }
    }

    /// Returns an iterator over `(column, value)` pairs in canonical sorted column-name order.
    pub fn values(&self) -> AnswerRowValues<'_> {
        let inner = match &self.storage {
            RowStorage::Entries(entries) => AnswerRowValuesInner::Entries(entries.iter()),
            RowStorage::Schema { schema, values } => {
                AnswerRowValuesInner::Schema(schema.columns.iter().zip(values.iter()))
            }
            #[cfg(test)]
            RowStorage::Flat { block, offset } => AnswerRowValuesInner::Flat {
                columns: block.schema.columns.iter(),
                cells: block.row_cells(*offset).iter(),
                pool: &block.pool,
            },
            RowStorage::Columnar { table, row_idx } => AnswerRowValuesInner::Columnar {
                table,
                row_idx: *row_idx,
                col_idx: 0,
            },
        };
        AnswerRowValues { inner }
    }

    /// Returns the number of populated columns in this row.
    pub fn len(&self) -> usize {
        match &self.storage {
            RowStorage::Entries(entries) => entries.len(),
            RowStorage::Schema { values, .. } => values.len(),
            #[cfg(test)]
            RowStorage::Flat { block, .. } => block.stride,
            RowStorage::Columnar { table, .. } => table.columns.len(),
        }
    }

    /// Returns `true` if this row has no populated columns.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug)]
enum TableStorage {
    Rows(Vec<AnswerRow>),
    Columnar {
        table: Arc<ColumnarTable>,
        row_count: usize,
        materialized: OnceLock<Vec<AnswerRow>>,
    },
}

impl Clone for TableStorage {
    fn clone(&self) -> Self {
        match self {
            Self::Rows(rows) => Self::Rows(rows.clone()),
            Self::Columnar {
                table, row_count, ..
            } => Self::Columnar {
                table: Arc::clone(table),
                row_count: *row_count,
                materialized: OnceLock::new(),
            },
        }
    }
}

struct ColumnarRowValuesMapSerializer<'a> {
    table: &'a ColumnarTable,
    row_idx: usize,
}

impl Serialize for ColumnarRowValuesMapSerializer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.table.columns.len()))?;
        for (col_idx, col_name) in self.table.schema.columns.iter().enumerate() {
            map.serialize_entry(
                col_name.as_ref(),
                self.table.cell_value(self.row_idx, col_idx),
            )?;
        }
        map.end()
    }
}

struct ColumnarRowSerializer<'a> {
    table: &'a ColumnarTable,
    row_idx: usize,
}

impl Serialize for ColumnarRowSerializer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("AnswerRow", 1)?;
        s.serialize_field(
            "values",
            &ColumnarRowValuesMapSerializer {
                table: self.table,
                row_idx: self.row_idx,
            },
        )?;
        s.end()
    }
}

struct ColumnarRowsSeqSerializer<'a> {
    table: &'a ColumnarTable,
    row_count: usize,
}

impl Serialize for ColumnarRowsSeqSerializer<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.row_count))?;
        for row_idx in 0..self.row_count {
            seq.serialize_element(&ColumnarRowSerializer {
                table: self.table,
                row_idx,
            })?;
        }
        seq.end()
    }
}

/// Streaming iterator over rows of an [`AnswerTable`] without materializing a
/// `Vec<AnswerRow>` for columnar tables.
#[derive(Debug)]
pub struct AnswerTableIter<'a> {
    inner: AnswerTableIterInner<'a>,
}

#[derive(Debug)]
enum AnswerTableIterInner<'a> {
    Rows(std::slice::Iter<'a, AnswerRow>),
    Columnar {
        table: &'a Arc<ColumnarTable>,
        next_idx: usize,
        row_count: usize,
    },
}

impl<'a> Iterator for AnswerTableIter<'a> {
    type Item = Cow<'a, AnswerRow>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            AnswerTableIterInner::Rows(it) => it.next().map(Cow::Borrowed),
            AnswerTableIterInner::Columnar {
                table,
                next_idx,
                row_count,
            } => {
                if *next_idx >= *row_count {
                    return None;
                }
                let idx = *next_idx;
                *next_idx += 1;
                Some(Cow::Owned(AnswerRow::from_columnar(Arc::clone(table), idx)))
            }
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.inner {
            AnswerTableIterInner::Rows(it) => it.size_hint(),
            AnswerTableIterInner::Columnar {
                next_idx,
                row_count,
                ..
            } => {
                let rem = row_count.saturating_sub(*next_idx);
                (rem, Some(rem))
            }
        }
    }
}

impl ExactSizeIterator for AnswerTableIter<'_> {}

impl<'a> IntoIterator for &'a AnswerTable {
    type Item = Cow<'a, AnswerRow>;
    type IntoIter = AnswerTableIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Deterministic tabular result returned by every Batfish-analogous question.
#[derive(Debug, Clone)]
pub struct AnswerTable {
    question: String,
    columns: Vec<AnswerColumn>,
    storage: TableStorage,
}

impl PartialEq for AnswerTable {
    fn eq(&self, other: &Self) -> bool {
        if self.question != other.question
            || self.columns != other.columns
            || self.len() != other.len()
        {
            return false;
        }
        match (&self.storage, &other.storage) {
            (TableStorage::Rows(a), TableStorage::Rows(b)) => a == b,
            (
                TableStorage::Columnar {
                    table: ta,
                    row_count: na,
                    ..
                },
                TableStorage::Columnar {
                    table: tb,
                    row_count: nb,
                    ..
                },
            ) => {
                if na != nb {
                    return false;
                }
                if Arc::ptr_eq(ta, tb) {
                    return true;
                }
                if Arc::ptr_eq(&ta.schema, &tb.schema) {
                    return (0..*na).all(|r| {
                        ta.columns
                            .iter()
                            .zip(tb.columns.iter())
                            .all(|(ca, cb)| ca.value_at(r) == cb.value_at(r))
                    });
                }
                self.iter().eq(other.iter())
            }
            _ => self.iter().eq(other.iter()),
        }
    }
}

impl Eq for AnswerTable {}

impl Serialize for AnswerTable {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("AnswerTable", 3)?;
        s.serialize_field("question", &self.question)?;
        s.serialize_field("columns", &self.columns)?;
        match &self.storage {
            TableStorage::Rows(rows) => s.serialize_field("rows", rows)?,
            TableStorage::Columnar {
                table, row_count, ..
            } => s.serialize_field(
                "rows",
                &ColumnarRowsSeqSerializer {
                    table,
                    row_count: *row_count,
                },
            )?,
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for AnswerTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct AnswerTableWire {
            question: String,
            columns: Vec<AnswerColumn>,
            rows: Vec<AnswerRow>,
        }
        let wire = AnswerTableWire::deserialize(deserializer)?;
        Ok(Self {
            question: wire.question,
            columns: wire.columns,
            storage: TableStorage::Rows(wire.rows),
        })
    }
}

impl AnswerTable {
    /// Creates an empty [`AnswerTable`] for `question` with the given column schema.
    pub fn new(question: impl Into<String>, columns: Vec<AnswerColumn>) -> Self {
        Self {
            question: question.into(),
            columns,
            storage: TableStorage::Rows(Vec::new()),
        }
    }

    /// Populates rows and canonically sorts them according to column order.
    #[must_use]
    pub fn with_rows(mut self, rows: Vec<AnswerRow>) -> Self {
        self.storage = TableStorage::Rows(rows);
        self.sort_rows();
        self
    }

    /// Populates rows that are already canonically sorted according to column order.
    #[must_use]
    pub(crate) fn from_sorted_rows(
        question: impl Into<String>,
        columns: Vec<AnswerColumn>,
        rows: Vec<AnswerRow>,
    ) -> Self {
        Self {
            question: question.into(),
            columns,
            storage: TableStorage::Rows(rows),
        }
    }

    /// Constructs a columnar-backed [`AnswerTable`] with zero `Vec<AnswerRow>` allocation.
    #[must_use]
    pub(crate) fn from_columnar(
        question: impl Into<String>,
        columns: Vec<AnswerColumn>,
        table: Arc<ColumnarTable>,
    ) -> Self {
        let row_count = table.row_count;
        Self {
            question: question.into(),
            columns,
            storage: TableStorage::Columnar {
                table,
                row_count,
                materialized: OnceLock::new(),
            },
        }
    }

    /// Appends a single row without re-sorting; call [`Self::sort_rows`] afterwards if needed.
    pub fn push_row(&mut self, row: AnswerRow) {
        match &mut self.storage {
            TableStorage::Rows(rows) => rows.push(row),
            TableStorage::Columnar {
                table, row_count, ..
            } => {
                let mut rows: Vec<AnswerRow> = Vec::with_capacity(*row_count + 1);
                for i in 0..*row_count {
                    rows.push(AnswerRow::from_columnar(Arc::clone(table), i));
                }
                rows.push(row);
                self.storage = TableStorage::Rows(rows);
            }
        }
    }

    /// Truncates this table to at most `limit` rows.
    pub fn truncate_rows(&mut self, limit: usize) {
        match &mut self.storage {
            TableStorage::Rows(rows) => rows.truncate(limit),
            TableStorage::Columnar {
                row_count,
                materialized,
                ..
            } => {
                if limit < *row_count {
                    *row_count = limit;
                    let _ = materialized.take();
                }
            }
        }
    }

    /// Canonically sorts all rows by declared column order, breaking ties via
    /// full [`AnswerRow`] lexicographical ordering.
    pub fn sort_rows(&mut self) {
        let columns = &self.columns;
        match &mut self.storage {
            TableStorage::Rows(rows) => {
                if rows.len() <= 1 {
                    return;
                }
                if let Some(schema) = rows.first().and_then(AnswerRow::shared_schema)
                    && rows
                        .iter()
                        .all(|r| r.shared_schema().is_some_and(|s| Arc::ptr_eq(s, schema)))
                {
                    let schema = Arc::clone(schema);
                    let col_indices: Vec<Option<usize>> =
                        columns.iter().map(|c| schema.index_of(&c.name)).collect();
                    rows.sort_by(|a, b| {
                        for &idx in &col_indices {
                            if let Some(i) = idx {
                                let ord = a
                                    .schema_col_value(&schema, i)
                                    .cmp(&b.schema_col_value(&schema, i));
                                if ord != Ordering::Equal {
                                    return ord;
                                }
                            }
                        }
                        a.cmp(b)
                    });
                    return;
                }
                rows.sort_by(|a, b| {
                    for col in columns {
                        let ord = a.get(&col.name).cmp(&b.get(&col.name));
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    a.cmp(b)
                });
            }
            TableStorage::Columnar {
                table,
                row_count,
                materialized,
            } => {
                let n = *row_count;
                if n <= 1 {
                    return;
                }
                let col_indices: Vec<Option<usize>> = columns
                    .iter()
                    .map(|c| table.schema.index_of(&c.name))
                    .collect();
                let already_sorted =
                    (0..n - 1).all(|i| table.cmp_rows(i, i + 1, &col_indices) != Ordering::Greater);
                if already_sorted {
                    return;
                }
                let mut order: Vec<usize> = (0..n).collect();
                order.sort_by(|&a, &b| table.cmp_rows(a, b, &col_indices));
                let mutable = Arc::make_mut(table);
                for col in &mut mutable.columns {
                    col.permute_in_place(&order);
                }
                mutable.row_count = n;
                let _ = materialized.take();
            }
        }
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
    ///
    /// For columnar-backed tables, this lazily materializes a lightweight
    /// `Vec<AnswerRow>` handle slice on first call. Prefer [`Self::iter`],
    /// [`Self::row_at`], [`Self::len`], or [`Self::to_json`] to avoid
    /// materializing `Vec<AnswerRow>` on multi-million-row tables.
    pub fn rows(&self) -> &[AnswerRow] {
        match &self.storage {
            TableStorage::Rows(rows) => rows,
            TableStorage::Columnar {
                table,
                row_count,
                materialized,
            } => materialized.get_or_init(|| {
                (0..*row_count)
                    .map(|i| AnswerRow::from_columnar(Arc::clone(table), i))
                    .collect()
            }),
        }
    }

    /// Returns the row at `index` without materializing a `Vec<AnswerRow>`.
    #[must_use]
    pub fn row_at(&self, index: usize) -> Option<AnswerRow> {
        match &self.storage {
            TableStorage::Rows(rows) => rows.get(index).cloned(),
            TableStorage::Columnar {
                table, row_count, ..
            } => (index < *row_count).then(|| AnswerRow::from_columnar(Arc::clone(table), index)),
        }
    }

    /// Returns a streaming iterator over rows without materializing a `Vec<AnswerRow>`.
    pub fn iter(&self) -> AnswerTableIter<'_> {
        let inner = match &self.storage {
            TableStorage::Rows(rows) => AnswerTableIterInner::Rows(rows.iter()),
            TableStorage::Columnar {
                table, row_count, ..
            } => AnswerTableIterInner::Columnar {
                table,
                next_idx: 0,
                row_count: *row_count,
            },
        };
        AnswerTableIter { inner }
    }

    /// Returns `true` if a columnar table has materialized its `Vec<AnswerRow>` cache.
    #[cfg(test)]
    pub(crate) fn is_materialized(&self) -> bool {
        match &self.storage {
            TableStorage::Rows(_) => true,
            TableStorage::Columnar { materialized, .. } => materialized.get().is_some(),
        }
    }

    /// Returns the number of rows in this table.
    pub const fn len(&self) -> usize {
        match &self.storage {
            TableStorage::Rows(rows) => rows.len(),
            TableStorage::Columnar { row_count, .. } => *row_count,
        }
    }

    /// Returns `true` if this table contains no rows.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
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

    #[test]
    fn schema_backed_rows_match_entry_rows_across_eq_ord_serde_and_mutation() {
        let schema = RowSchema::from_sorted_static(&["active", "metric", "node"]);
        let mut s_row = AnswerRow::from_schema_values(
            Arc::clone(&schema),
            Box::new([
                AnswerValue::from(true),
                AnswerValue::from(5_u32),
                AnswerValue::from("r1"),
            ]),
        );
        let e_row = AnswerRow::new()
            .with_value("node", "r1")
            .with_value("metric", 5_u32)
            .with_value("active", true);

        assert_eq!(s_row, e_row);
        assert_eq!(s_row.cmp(&e_row), Ordering::Equal);
        assert_eq!(s_row.len(), 3);
        assert!(!s_row.is_empty());
        assert_eq!(s_row.get("node").and_then(AnswerValue::as_str), Some("r1"));
        assert_eq!(s_row.get("missing"), None);

        let cols = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("metric", AnswerColumnType::Integer),
            AnswerColumn::new("active", AnswerColumnType::Boolean),
        ];
        let s_row_b = AnswerRow::from_schema_values(
            Arc::clone(&schema),
            Box::new([
                AnswerValue::from(false),
                AnswerValue::from(1_u32),
                AnswerValue::from("r2"),
            ]),
        );
        let table = AnswerTable::new("test", cols).with_rows(vec![s_row_b, s_row.clone()]);
        assert_eq!(
            table.rows()[0].get("node").and_then(AnswerValue::as_str),
            Some("r1")
        );
        let json = table.to_json().expect("serialize schema rows");
        let parsed: AnswerTable = serde_json::from_str(&json).expect("deserialize schema rows");
        assert_eq!(parsed, table);

        // In-place update on existing schema column and copy-on-write on new column.
        s_row.insert("metric", 9_u32);
        assert_eq!(s_row.get("metric").and_then(AnswerValue::as_u64), Some(9));
        s_row.insert("extra", "val");
        assert_eq!(s_row.len(), 4);
        assert_eq!(
            s_row.get("extra").and_then(AnswerValue::as_str),
            Some("val")
        );
    }

    #[test]
    fn flat_block_rows_match_entry_rows_across_eq_ord_serde_and_mutation() {
        let schema = RowSchema::from_sorted_static(&["active", "metric", "node"]);
        let pool = vec![
            AnswerValue::from(true),
            AnswerValue::from(5_u32),
            AnswerValue::from("r1"),
            AnswerValue::from(false),
            AnswerValue::from(1_u32),
            AnswerValue::from("r2"),
        ];
        let cells = vec![0, 1, 2, 3, 4, 5];
        let block = FlatRowBlock::new(Arc::clone(&schema), pool, cells);

        let mut f_row_a = AnswerRow::from_flat(Arc::clone(&block), 0);
        let f_row_b = AnswerRow::from_flat(Arc::clone(&block), 3);
        let e_row_a = AnswerRow::new()
            .with_value("node", "r1")
            .with_value("metric", 5_u32)
            .with_value("active", true);

        assert_eq!(f_row_a, e_row_a);
        assert_eq!(f_row_a.cmp(&e_row_a), Ordering::Equal);
        assert_eq!(f_row_a.cmp(&f_row_a), Ordering::Equal);
        assert_ne!(f_row_a, f_row_b);
        assert_eq!(f_row_a.len(), 3);
        assert!(!f_row_a.is_empty());
        assert_eq!(
            f_row_a.get("node").and_then(AnswerValue::as_str),
            Some("r1")
        );
        assert_eq!(f_row_a.get("missing"), None);

        let cols = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("metric", AnswerColumnType::Integer),
            AnswerColumn::new("active", AnswerColumnType::Boolean),
        ];
        let table = AnswerTable::new("test", cols).with_rows(vec![f_row_b, f_row_a.clone()]);
        assert_eq!(
            table.rows()[0].get("node").and_then(AnswerValue::as_str),
            Some("r1")
        );
        assert_eq!(
            table.rows()[1].get("node").and_then(AnswerValue::as_str),
            Some("r2")
        );
        let json = table.to_json().expect("serialize flat rows");
        let parsed: AnswerTable = serde_json::from_str(&json).expect("deserialize flat rows");
        assert_eq!(parsed, table);

        // Copy-on-write mutation on existing schema column and on new column.
        f_row_a.insert("metric", 9_u32);
        assert_eq!(f_row_a.get("metric").and_then(AnswerValue::as_u64), Some(9));
        let mut f_row_extra = AnswerRow::from_flat(Arc::clone(&block), 0);
        f_row_extra.insert("extra", "val");
        assert_eq!(f_row_extra.len(), 4);
        assert_eq!(
            f_row_extra.get("extra").and_then(AnswerValue::as_str),
            Some("val")
        );
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn columnar_table_avoids_materializing_rows_until_slice_requested() {
        let schema = RowSchema::from_sorted_static(&["active", "metric", "node"]);
        let cols = vec![
            AnswerColumn::new("node", AnswerColumnType::String),
            AnswerColumn::new("metric", AnswerColumnType::Integer),
            AnswerColumn::new("active", AnswerColumnType::Boolean),
        ];

        // Deliberately unsorted input: row 0 is r2, row 1 is r1.
        let col_active = ColumnarColumn::from_u32(
            vec![AnswerValue::from(false), AnswerValue::from(true)],
            vec![0, 1],
        );
        let col_metric = ColumnarColumn::from_u32(
            vec![AnswerValue::from(10_u32), AnswerValue::from(5_u32)],
            vec![0, 1],
        );
        let col_node = ColumnarColumn::from_u32(
            vec![AnswerValue::from("r2"), AnswerValue::from("r1")],
            vec![0, 1],
        );
        let columnar = ColumnarTable::new(
            Arc::clone(&schema),
            2,
            Box::new([col_active, col_metric, col_node]),
        );

        let mut table = AnswerTable::from_columnar("test_col", cols, columnar);
        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());
        assert!(!table.is_materialized());

        // Sorting, iterating, indexing, equality, and JSON export must NOT materialize Vec<AnswerRow>.
        table.sort_rows();
        assert!(!table.is_materialized());
        assert_eq!(
            table.row_at(0).and_then(|r| r.get("node").cloned()),
            Some(AnswerValue::from("r1"))
        );
        assert_eq!(
            table.row_at(1).and_then(|r| r.get("node").cloned()),
            Some(AnswerValue::from("r2"))
        );
        assert!(table.row_at(2).is_none());

        let iter_nodes: Vec<String> = table
            .iter()
            .filter_map(|r| {
                r.get("node")
                    .and_then(AnswerValue::as_str)
                    .map(str::to_owned)
            })
            .collect();
        assert_eq!(iter_nodes, vec!["r1", "r2"]);
        assert!(!table.is_materialized());

        let json = table.to_json().expect("serialize columnar table");
        assert!(!table.is_materialized());
        let parsed: AnswerTable = serde_json::from_str(&json).expect("deserialize columnar table");
        assert_eq!(parsed, table);
        assert!(!table.is_materialized());

        // Truncate without materializing.
        let mut truncated = table.clone();
        truncated.truncate_rows(1);
        assert_eq!(truncated.len(), 1);
        assert!(!truncated.is_materialized());
        assert_eq!(
            truncated.row_at(0).and_then(|r| r.get("node").cloned()),
            Some(AnswerValue::from("r1"))
        );

        // Calling `.rows()` lazily materializes the slice.
        assert_eq!(table.rows().len(), 2);
        assert!(table.is_materialized());
        assert_eq!(
            table.rows()[0].get("node").and_then(AnswerValue::as_str),
            Some("r1")
        );

        // ColumnIndices widening U8 -> U16 -> U32.
        let mut idx = ColumnIndices::with_capacity_for_pool(4, 2);
        idx.push(0);
        idx.push(255);
        idx.push(256);
        idx.push(70_000);
        assert_eq!(idx.len(), 4);
        assert_eq!(idx.get(0), 0);
        assert_eq!(idx.get(1), 255);
        assert_eq!(idx.get(2), 256);
        assert_eq!(idx.get(3), 70_000);
    }
}
