#[cfg(test)]
use super::columnar::FlatRowBlock;
#[allow(clippy::wildcard_imports)]
use super::*;

#[derive(Debug, Clone)]
pub(super) enum RowStorage {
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

pub(super) struct RowValuesMapSerializer<'a>(&'a AnswerRow);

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
    pub(super) storage: RowStorage,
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
                if Arc::ptr_eq(ta, tb) {
                    if ra == rb {
                        return true;
                    }
                    return ta.columns.iter().all(|c| c.eq_values(*ra, *rb));
                }
                return ta
                    .columns
                    .iter()
                    .zip(tb.columns.iter())
                    .all(|(ca, cb)| ca.value_at(*ra) == cb.value_at(*rb));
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
                if Arc::ptr_eq(ta, tb) {
                    if ra == rb {
                        return Ordering::Equal;
                    }
                    for col in &ta.columns {
                        let ord = col.cmp_values(*ra, *rb);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    return Ordering::Equal;
                }
                for (ca, cb) in ta.columns.iter().zip(tb.columns.iter()) {
                    let ord = ca.value_at(*ra).cmp(cb.value_at(*rb));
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
    #[must_use]
    pub fn from_schema_values(schema: Arc<RowSchema>, values: Box<[AnswerValue]>) -> Self {
        debug_assert_eq!(schema.columns.len(), values.len());
        Self {
            storage: RowStorage::Schema { schema, values },
        }
    }

    /// Creates an [`AnswerRow`] from static `(&'static str, AnswerValue)` pairs without
    /// allocating owned `String` column keys or performing quadratic `Vec::insert` shifts.
    #[must_use]
    pub fn from_static_pairs(pairs: impl IntoIterator<Item = (&'static str, AnswerValue)>) -> Self {
        let mut entries: Vec<(Cow<'static, str>, AnswerValue)> = pairs
            .into_iter()
            .map(|(k, v)| (Cow::Borrowed(k), v))
            .collect();
        entries.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
        // Deduplicate keeping the last value for each key (matching repeated `.insert()`).
        let mut write = 0usize;
        for read in 0..entries.len() {
            if write > 0 && entries[write - 1].0.as_ref() == entries[read].0.as_ref() {
                entries[write - 1].1 = std::mem::replace(&mut entries[read].1, AnswerValue::Null);
            } else {
                if write != read {
                    entries.swap(write, read);
                }
                write += 1;
            }
        }
        entries.truncate(write);
        Self {
            storage: RowStorage::Entries(entries),
        }
    }

    /// Returns `true` if this row uses compact schema-backed positional storage.
    #[inline]
    #[must_use]
    pub const fn is_schema_backed(&self) -> bool {
        matches!(self.storage, RowStorage::Schema { .. })
    }

    #[cfg(test)]
    pub(crate) fn has_only_borrowed_keys(&self) -> bool {
        match &self.storage {
            RowStorage::Entries(entries) => {
                entries.iter().all(|(k, _)| matches!(k, Cow::Borrowed(_)))
            }
            RowStorage::Schema { schema, .. } => {
                schema.columns.iter().all(|k| matches!(k, Cow::Borrowed(_)))
            }
            RowStorage::Flat { block, .. } => block
                .schema
                .columns
                .iter()
                .all(|k| matches!(k, Cow::Borrowed(_))),
            RowStorage::Columnar { table, .. } => table
                .schema
                .columns
                .iter()
                .all(|k| matches!(k, Cow::Borrowed(_))),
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
    pub(crate) fn shared_schema(&self) -> Option<&Arc<RowSchema>> {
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
    pub(crate) fn schema_col_value(
        &self,
        schema: &Arc<RowSchema>,
        col_idx: usize,
    ) -> Option<&AnswerValue> {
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
        self.insert_cow(Cow::Owned(column.into()), value.into());
    }

    /// Inserts a static `(&'static str, value)` pair into this row without allocating
    /// an owned `String` for the column key.
    pub fn insert_static(&mut self, column: &'static str, value: impl Into<AnswerValue>) {
        self.insert_cow(Cow::Borrowed(column), value.into());
    }

    fn insert_cow(&mut self, key: Cow<'static, str>, val: AnswerValue) {
        let converted: Option<Vec<(Cow<'static, str>, AnswerValue)>> = match &mut self.storage {
            RowStorage::Entries(_) => None,
            RowStorage::Schema { schema, values } => {
                if let Some(idx) = schema.index_of(key.as_ref()) {
                    values[idx] = val;
                    return;
                }
                Some(
                    schema
                        .columns
                        .iter()
                        .cloned()
                        .zip(std::mem::take(values).into_vec())
                        .collect(),
                )
            }
            #[cfg(test)]
            RowStorage::Flat { block, offset } => {
                let vals: Vec<AnswerValue> = block
                    .row_cells(*offset)
                    .iter()
                    .map(|&id| block.pool[id as usize].clone())
                    .collect();
                if let Some(idx) = block.schema.index_of(key.as_ref()) {
                    let mut vals = vals;
                    vals[idx] = val;
                    self.storage = RowStorage::Schema {
                        schema: Arc::clone(&block.schema),
                        values: vals.into_boxed_slice(),
                    };
                    return;
                }
                Some(block.schema.columns.iter().cloned().zip(vals).collect())
            }
            RowStorage::Columnar { table, row_idx } => {
                let r = *row_idx;
                let vals: Vec<AnswerValue> = table
                    .columns
                    .iter()
                    .map(|c| c.value_at(r).clone())
                    .collect();
                if let Some(idx) = table.schema.index_of(key.as_ref()) {
                    let mut vals = vals;
                    vals[idx] = val;
                    self.storage = RowStorage::Schema {
                        schema: Arc::clone(&table.schema),
                        values: vals.into_boxed_slice(),
                    };
                    return;
                }
                Some(table.schema.columns.iter().cloned().zip(vals).collect())
            }
        };
        if let Some(entries) = converted {
            self.storage = RowStorage::Entries(entries);
        }
        let RowStorage::Entries(entries) = &mut self.storage else {
            unreachable!();
        };
        match entries.binary_search_by(|(k, _)| k.as_ref().cmp(key.as_ref())) {
            Ok(idx) => entries[idx].1 = val,
            Err(idx) => entries.insert(idx, (key, val)),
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
