#[allow(clippy::wildcard_imports)]
use super::*;

/// Lazy provider that materializes individual [`ColumnarTable`] chunks on demand
/// for a lazy-segmented [`AnswerTable`].
pub trait LazyTableSegmentProvider: Send + Sync + fmt::Debug {
    /// Returns the total number of chunks available from this provider.
    fn chunk_count(&self) -> usize;

    /// Builds and returns the [`ColumnarTable`] for `chunk_idx`.
    fn build_chunk(&self, chunk_idx: usize) -> Arc<ColumnarTable>;

    /// Optional fast path returning a single [`AnswerRow`] at `local_idx` inside
    /// `chunk_idx` without materializing the full chunk.
    fn row_at(&self, _chunk_idx: usize, _local_idx: usize) -> Option<AnswerRow> {
        None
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
    SegmentedColumnar {
        chunks: Vec<Arc<ColumnarTable>>,
        /// Strictly increasing exclusive cumulative row end offsets per chunk.
        chunk_ends: Vec<usize>,
        row_count: usize,
        materialized: OnceLock<Vec<AnswerRow>>,
    },
    LazySegmented {
        provider: Arc<dyn LazyTableSegmentProvider>,
        /// Strictly increasing exclusive cumulative row end offsets per chunk.
        chunk_ends: Vec<usize>,
        row_count: usize,
        last_chunk: Mutex<Option<(usize, Arc<ColumnarTable>)>>,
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
            Self::SegmentedColumnar {
                chunks,
                chunk_ends,
                row_count,
                ..
            } => Self::SegmentedColumnar {
                chunks: chunks.clone(),
                chunk_ends: chunk_ends.clone(),
                row_count: *row_count,
                materialized: OnceLock::new(),
            },
            Self::LazySegmented {
                provider,
                chunk_ends,
                row_count,
                ..
            } => Self::LazySegmented {
                provider: Arc::clone(provider),
                chunk_ends: chunk_ends.clone(),
                row_count: *row_count,
                last_chunk: Mutex::new(None),
                materialized: OnceLock::new(),
            },
        }
    }
}

fn truncate_chunk_ends(chunk_ends: &mut Vec<usize>, limit: usize) -> usize {
    if limit == 0 {
        chunk_ends.clear();
        return 0;
    }
    let keep = (chunk_ends.partition_point(|&end| end < limit) + 1).min(chunk_ends.len());
    chunk_ends.truncate(keep);
    if let Some(last_end) = chunk_ends.last_mut() {
        *last_end = (*last_end).min(limit);
    }
    keep
}

fn locate_chunk_row(
    chunk_ends: &[usize],
    row_count: usize,
    index: usize,
) -> Option<(usize, usize)> {
    if index >= row_count {
        return None;
    }
    let chunk_idx = chunk_ends.partition_point(|&end| end <= index);
    let chunk_start = if chunk_idx == 0 {
        0
    } else {
        chunk_ends[chunk_idx - 1]
    };
    Some((chunk_idx, index - chunk_start))
}

fn lazy_get_chunk(
    provider: &Arc<dyn LazyTableSegmentProvider>,
    last_chunk: &Mutex<Option<(usize, Arc<ColumnarTable>)>>,
    chunk_idx: usize,
) -> Arc<ColumnarTable> {
    {
        let guard = last_chunk
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((cached_idx, table)) = guard.as_ref()
            && *cached_idx == chunk_idx
        {
            return Arc::clone(table);
        }
    }
    let built = provider.build_chunk(chunk_idx);
    let mut guard = last_chunk
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Some((chunk_idx, Arc::clone(&built)));
    built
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

fn materialize_chunks(
    chunk_count: usize,
    row_count: usize,
    capacity: usize,
    get_chunk: impl Fn(usize) -> Arc<ColumnarTable>,
) -> Vec<AnswerRow> {
    let mut rows = Vec::with_capacity(capacity);
    let mut emitted = 0usize;
    for chunk_idx in 0..chunk_count {
        if emitted >= row_count {
            break;
        }
        let chunk = get_chunk(chunk_idx);
        let take = chunk.row_count.min(row_count.saturating_sub(emitted));
        for i in 0..take {
            rows.push(AnswerRow::from_columnar(Arc::clone(&chunk), i));
        }
        emitted += take;
    }
    rows
}

fn is_chunks_sorted(
    chunk_count: usize,
    row_count: usize,
    columns: &[AnswerColumn],
    get_chunk: impl Fn(usize) -> Arc<ColumnarTable>,
) -> bool {
    let mut emitted = 0usize;
    let mut prev_tail: Option<(Arc<ColumnarTable>, usize, Vec<Option<usize>>)> = None;
    for chunk_idx in 0..chunk_count {
        if emitted >= row_count {
            break;
        }
        let chunk = get_chunk(chunk_idx);
        let take = chunk.row_count.min(row_count.saturating_sub(emitted));
        if take == 0 {
            continue;
        }
        let col_indices: Vec<Option<usize>> = columns
            .iter()
            .map(|c| chunk.schema.index_of(&c.name))
            .collect();
        if let Some((ref prev_chunk, prev_row, ref prev_cols)) = prev_tail
            && prev_chunk.cmp_cross_table_rows(prev_row, &chunk, 0, prev_cols) == Ordering::Greater
        {
            return false;
        }
        if !(0..take - 1).all(|i| chunk.cmp_rows(i, i + 1, &col_indices) != Ordering::Greater) {
            return false;
        }
        prev_tail = Some((chunk, take - 1, col_indices));
        emitted += take;
    }
    true
}

struct ChunkedColumnarRowsSeqSerializer<F> {
    chunk_count: usize,
    row_count: usize,
    get_chunk: F,
}

impl<F: Fn(usize) -> Arc<ColumnarTable>> Serialize for ChunkedColumnarRowsSeqSerializer<F> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.row_count))?;
        let mut emitted = 0usize;
        for chunk_idx in 0..self.chunk_count {
            if emitted >= self.row_count {
                break;
            }
            let chunk = (self.get_chunk)(chunk_idx);
            let take = chunk.row_count.min(self.row_count.saturating_sub(emitted));
            for row_idx in 0..take {
                seq.serialize_element(&ColumnarRowSerializer {
                    table: &chunk,
                    row_idx,
                })?;
            }
            emitted += take;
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
    SegmentedColumnar {
        chunks: &'a [Arc<ColumnarTable>],
        chunk_idx: usize,
        local_idx: usize,
        remaining: usize,
    },
    LazySegmented {
        provider: &'a Arc<dyn LazyTableSegmentProvider>,
        chunk_count: usize,
        chunk_idx: usize,
        current_chunk: Option<Arc<ColumnarTable>>,
        local_idx: usize,
        remaining: usize,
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
            AnswerTableIterInner::SegmentedColumnar {
                chunks,
                chunk_idx,
                local_idx,
                remaining,
            } => {
                if *remaining == 0 {
                    return None;
                }
                while *chunk_idx < chunks.len() && *local_idx >= chunks[*chunk_idx].row_count {
                    *chunk_idx += 1;
                    *local_idx = 0;
                }
                let table = chunks.get(*chunk_idx)?;
                let idx = *local_idx;
                *local_idx += 1;
                *remaining -= 1;
                Some(Cow::Owned(AnswerRow::from_columnar(Arc::clone(table), idx)))
            }
            AnswerTableIterInner::LazySegmented {
                provider,
                chunk_count,
                chunk_idx,
                current_chunk,
                local_idx,
                remaining,
            } => {
                if *remaining == 0 {
                    *current_chunk = None;
                    return None;
                }
                loop {
                    if let Some(table) = current_chunk.as_ref() {
                        if *local_idx < table.row_count {
                            let idx = *local_idx;
                            *local_idx += 1;
                            *remaining -= 1;
                            return Some(Cow::Owned(AnswerRow::from_columnar(
                                Arc::clone(table),
                                idx,
                            )));
                        }
                        *chunk_idx += 1;
                        *local_idx = 0;
                        *current_chunk = None;
                    }
                    if *chunk_idx >= *chunk_count {
                        return None;
                    }
                    *current_chunk = Some(provider.build_chunk(*chunk_idx));
                }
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
            AnswerTableIterInner::SegmentedColumnar { remaining, .. }
            | AnswerTableIterInner::LazySegmented { remaining, .. } => {
                (*remaining, Some(*remaining))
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
            (
                TableStorage::SegmentedColumnar {
                    chunks: ca,
                    row_count: na,
                    ..
                },
                TableStorage::SegmentedColumnar {
                    chunks: cb,
                    row_count: nb,
                    ..
                },
            ) if na == nb
                && ca.len() == cb.len()
                && ca.iter().zip(cb.iter()).all(|(a, b)| Arc::ptr_eq(a, b)) =>
            {
                true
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
            TableStorage::SegmentedColumnar {
                chunks, row_count, ..
            } => s.serialize_field(
                "rows",
                &ChunkedColumnarRowsSeqSerializer {
                    chunk_count: chunks.len(),
                    row_count: *row_count,
                    get_chunk: |i| Arc::clone(&chunks[i]),
                },
            )?,
            TableStorage::LazySegmented {
                provider,
                chunk_ends,
                row_count,
                ..
            } => s.serialize_field(
                "rows",
                &ChunkedColumnarRowsSeqSerializer {
                    chunk_count: chunk_ends.len().min(provider.chunk_count()),
                    row_count: *row_count,
                    get_chunk: |i| provider.build_chunk(i),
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
    #[doc(hidden)]
    pub fn from_sorted_rows(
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

    /// Constructs a zero-copy segmented columnar [`AnswerTable`] from multiple
    /// ordered [`ColumnarTable`] chunks without merging or copying their data.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn from_columnar_chunks(
        question: impl Into<String>,
        columns: Vec<AnswerColumn>,
        chunks: Vec<Arc<ColumnarTable>>,
    ) -> Self {
        let mut non_empty: Vec<Arc<ColumnarTable>> =
            chunks.into_iter().filter(|c| c.row_count > 0).collect();
        if non_empty.is_empty() {
            return Self::from_sorted_rows(question, columns, Vec::new());
        }
        if non_empty.len() == 1 {
            let table = non_empty.swap_remove(0);
            return Self::from_columnar(question, columns, table);
        }
        let mut chunk_ends = Vec::with_capacity(non_empty.len());
        let mut total_rows = 0usize;
        for chunk in &non_empty {
            total_rows += chunk.row_count;
            chunk_ends.push(total_rows);
        }
        Self {
            question: question.into(),
            columns,
            storage: TableStorage::SegmentedColumnar {
                chunks: non_empty,
                chunk_ends,
                row_count: total_rows,
                materialized: OnceLock::new(),
            },
        }
    }

    /// Attaches a lazy chunk-backed columnar storage provider to this [`AnswerTable`].
    ///
    /// Chunks are materialized on demand (at most one active chunk at a time during
    /// iteration or serialization) without allocating per-row or full-table columnar buffers.
    #[must_use]
    pub fn with_lazy_segmented_columnar(
        mut self,
        provider: Arc<dyn LazyTableSegmentProvider>,
        chunk_ends: Vec<usize>,
        row_count: usize,
    ) -> Self {
        debug_assert!(chunk_ends.len() <= provider.chunk_count());
        debug_assert!(chunk_ends.windows(2).all(|w| w[0] < w[1]));
        debug_assert!(chunk_ends.last().is_none_or(|&last| row_count <= last));
        if row_count == 0 || chunk_ends.is_empty() {
            self.storage = TableStorage::Rows(Vec::new());
        } else {
            self.storage = TableStorage::LazySegmented {
                provider,
                chunk_ends,
                row_count,
                last_chunk: Mutex::new(None),
                materialized: OnceLock::new(),
            };
        }
        self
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
            TableStorage::SegmentedColumnar {
                chunks, row_count, ..
            } => {
                let mut rows = materialize_chunks(chunks.len(), *row_count, *row_count + 1, |i| {
                    Arc::clone(&chunks[i])
                });
                rows.push(row);
                self.storage = TableStorage::Rows(rows);
            }
            TableStorage::LazySegmented {
                provider,
                chunk_ends,
                row_count,
                ..
            } => {
                let chunk_count = chunk_ends.len().min(provider.chunk_count());
                let mut rows = materialize_chunks(chunk_count, *row_count, *row_count + 1, |i| {
                    provider.build_chunk(i)
                });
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
            TableStorage::SegmentedColumnar {
                chunks,
                chunk_ends,
                row_count,
                materialized,
            } => {
                if limit < *row_count {
                    *row_count = limit;
                    let keep = truncate_chunk_ends(chunk_ends, limit);
                    chunks.truncate(keep);
                    let _ = materialized.take();
                }
            }
            TableStorage::LazySegmented {
                chunk_ends,
                row_count,
                last_chunk,
                materialized,
                ..
            } => {
                if limit < *row_count {
                    *row_count = limit;
                    let _ = truncate_chunk_ends(chunk_ends, limit);
                    let guard = last_chunk
                        .get_mut()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard
                        .as_ref()
                        .is_some_and(|(idx, _)| *idx >= chunk_ends.len())
                    {
                        *guard = None;
                    }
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
            TableStorage::SegmentedColumnar {
                chunks, row_count, ..
            } => {
                let n = *row_count;
                if n <= 1 || is_chunks_sorted(chunks.len(), n, columns, |i| Arc::clone(&chunks[i]))
                {
                    return;
                }
                let rows = materialize_chunks(chunks.len(), n, n, |i| Arc::clone(&chunks[i]));
                self.storage = TableStorage::Rows(rows);
                self.sort_rows();
            }
            TableStorage::LazySegmented {
                provider,
                chunk_ends,
                row_count,
                ..
            } => {
                let n = *row_count;
                let chunk_count = chunk_ends.len().min(provider.chunk_count());
                if n <= 1 || is_chunks_sorted(chunk_count, n, columns, |i| provider.build_chunk(i))
                {
                    return;
                }
                let rows = materialize_chunks(chunk_count, n, n, |i| provider.build_chunk(i));
                self.storage = TableStorage::Rows(rows);
                self.sort_rows();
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
            TableStorage::SegmentedColumnar {
                chunks,
                row_count,
                materialized,
                ..
            } => materialized.get_or_init(|| {
                materialize_chunks(chunks.len(), *row_count, *row_count, |i| {
                    Arc::clone(&chunks[i])
                })
            }),
            TableStorage::LazySegmented {
                provider,
                chunk_ends,
                row_count,
                materialized,
                ..
            } => materialized.get_or_init(|| {
                let chunk_count = chunk_ends.len().min(provider.chunk_count());
                materialize_chunks(chunk_count, *row_count, *row_count, |i| {
                    provider.build_chunk(i)
                })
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
            TableStorage::SegmentedColumnar {
                chunks,
                chunk_ends,
                row_count,
                ..
            } => {
                let (chunk_idx, local_idx) = locate_chunk_row(chunk_ends, *row_count, index)?;
                Some(AnswerRow::from_columnar(
                    Arc::clone(&chunks[chunk_idx]),
                    local_idx,
                ))
            }
            TableStorage::LazySegmented {
                provider,
                chunk_ends,
                row_count,
                last_chunk,
                ..
            } => {
                let (chunk_idx, local_idx) = locate_chunk_row(chunk_ends, *row_count, index)?;
                if let Ok(guard) = last_chunk.lock()
                    && let Some((cached_idx, ref cached_chunk)) = *guard
                    && cached_idx == chunk_idx
                {
                    return Some(AnswerRow::from_columnar(
                        Arc::clone(cached_chunk),
                        local_idx,
                    ));
                }
                if local_idx == 0
                    && let Some(row) = provider.row_at(chunk_idx, local_idx)
                {
                    return Some(row);
                }
                let chunk = lazy_get_chunk(provider, last_chunk, chunk_idx);
                Some(AnswerRow::from_columnar(chunk, local_idx))
            }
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
            TableStorage::SegmentedColumnar {
                chunks, row_count, ..
            } => AnswerTableIterInner::SegmentedColumnar {
                chunks,
                chunk_idx: 0,
                local_idx: 0,
                remaining: *row_count,
            },
            TableStorage::LazySegmented {
                provider,
                chunk_ends,
                row_count,
                ..
            } => AnswerTableIterInner::LazySegmented {
                provider,
                chunk_count: chunk_ends.len().min(provider.chunk_count()),
                chunk_idx: 0,
                current_chunk: None,
                local_idx: 0,
                remaining: *row_count,
            },
        };
        AnswerTableIter { inner }
    }

    /// Alias for [`Self::iter`] yielding `Cow<'_, AnswerRow>` without materializing
    /// columnar or lazy-segmented tables.
    pub fn iter_cow(&self) -> AnswerTableIter<'_> {
        self.iter()
    }

    /// Returns a streaming iterator over at most `limit` rows starting at `offset`,
    /// without materializing `Vec<AnswerRow>` or building unrequested lazy chunks.
    pub fn slice_iter(&self, offset: usize, limit: usize) -> AnswerTableIter<'_> {
        let total = self.len();
        if offset >= total || limit == 0 {
            return AnswerTableIter {
                inner: AnswerTableIterInner::Rows([].iter()),
            };
        }
        let count = limit.min(total - offset);
        let inner = match &self.storage {
            TableStorage::Rows(rows) => {
                AnswerTableIterInner::Rows(rows[offset..offset + count].iter())
            }
            TableStorage::Columnar { table, .. } => AnswerTableIterInner::Columnar {
                table,
                next_idx: offset,
                row_count: offset + count,
            },
            TableStorage::SegmentedColumnar {
                chunks,
                chunk_ends,
                row_count,
                ..
            } => {
                let Some((chunk_idx, local_idx)) = locate_chunk_row(chunk_ends, *row_count, offset)
                else {
                    return AnswerTableIter {
                        inner: AnswerTableIterInner::Rows([].iter()),
                    };
                };
                AnswerTableIterInner::SegmentedColumnar {
                    chunks,
                    chunk_idx,
                    local_idx,
                    remaining: count,
                }
            }
            TableStorage::LazySegmented {
                provider,
                chunk_ends,
                row_count,
                ..
            } => {
                let Some((chunk_idx, local_idx)) = locate_chunk_row(chunk_ends, *row_count, offset)
                else {
                    return AnswerTableIter {
                        inner: AnswerTableIterInner::Rows([].iter()),
                    };
                };
                AnswerTableIterInner::LazySegmented {
                    provider,
                    chunk_count: chunk_ends.len().min(provider.chunk_count()),
                    chunk_idx,
                    current_chunk: None,
                    local_idx,
                    remaining: count,
                }
            }
        };
        AnswerTableIter { inner }
    }

    /// Returns the underlying [`ColumnarTable`] and active row count if this table
    /// is backed by a single columnar buffer.
    #[allow(dead_code)]
    pub(crate) const fn columnar_table(&self) -> Option<(&Arc<ColumnarTable>, usize)> {
        match &self.storage {
            TableStorage::Columnar {
                table, row_count, ..
            } => Some((table, *row_count)),
            _ => None,
        }
    }

    /// Returns `true` if this table currently holds a materialized `Vec<AnswerRow>`
    /// (always `true` for row-backed tables; `false` for columnar / segmented tables
    /// until [`Self::rows`] has been called).
    #[must_use]
    pub fn has_materialized_rows(&self) -> bool {
        match &self.storage {
            TableStorage::Rows(_) => true,
            TableStorage::Columnar { materialized, .. }
            | TableStorage::SegmentedColumnar { materialized, .. }
            | TableStorage::LazySegmented { materialized, .. } => materialized.get().is_some(),
        }
    }

    /// Returns `true` if a columnar table has materialized its `Vec<AnswerRow>` cache.
    #[cfg(test)]
    pub(crate) fn is_materialized(&self) -> bool {
        self.has_materialized_rows()
    }

    /// Returns the number of rows in this table.
    pub const fn len(&self) -> usize {
        match &self.storage {
            TableStorage::Rows(rows) => rows.len(),
            TableStorage::Columnar { row_count, .. }
            | TableStorage::SegmentedColumnar { row_count, .. }
            | TableStorage::LazySegmented { row_count, .. } => *row_count,
        }
    }

    /// Returns `true` if this table contains no rows.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `Ok(())` when this table contains zero rows, or an error
    /// summarizing the row count otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`crate::questions::QuestionError::InvalidParameter`] when non-empty.
    pub fn ensure_empty(&self) -> Result<(), crate::questions::QuestionError> {
        if !self.is_empty() {
            return Err(crate::questions::QuestionError::InvalidParameter(format!(
                "expected 0 rows in '{}' table, found {}",
                self.question,
                self.len()
            )));
        }
        Ok(())
    }

    /// Alias for [`AnswerTable::ensure_empty`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::questions::QuestionError::InvalidParameter`] when non-empty.
    pub fn assert_empty(&self) -> Result<(), crate::questions::QuestionError> {
        self.ensure_empty()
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
