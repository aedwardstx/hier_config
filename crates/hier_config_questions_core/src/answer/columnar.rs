#[allow(clippy::wildcard_imports)]
use super::*;

/// Compact dictionary-encoded column index vector, automatically sized to the
/// smallest unsigned integer width that fits the column's value pool.
#[derive(Debug, Clone)]
pub(crate) enum ColumnIndices {
    U8(Vec<u8>),
    U16(Vec<u16>),
    U32(Vec<u32>),
}

impl ColumnIndices {
    #[cfg(test)]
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
                    let mut widened: Vec<u16> = Vec::with_capacity(v.capacity().max(v.len() + 1));
                    widened.extend(v.iter().map(|&x| u16::from(x)));
                    widened.push(mid);
                    *self = Self::U16(widened);
                } else {
                    let mut widened: Vec<u32> = Vec::with_capacity(v.capacity().max(v.len() + 1));
                    widened.extend(v.iter().map(|&x| u32::from(x)));
                    widened.push(idx);
                    *self = Self::U32(widened);
                }
            }
            Self::U16(v) => {
                if let Ok(mid) = u16::try_from(idx) {
                    v.push(mid);
                } else {
                    let mut widened: Vec<u32> = Vec::with_capacity(v.capacity().max(v.len() + 1));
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

/// Encoding backing a single column inside a [`ColumnarTable`].
#[derive(Debug, Clone)]
enum ColumnData {
    /// Dictionary-encoded column backed by a value pool and compact index vector.
    Dictionary {
        pool: Vec<AnswerValue>,
        indices: ColumnIndices,
    },
    /// Constant column repeating a single [`AnswerValue`] `len` times.
    Constant { value: AnswerValue, len: usize },
    /// Run-length encoded column storing strictly increasing exclusive run end
    /// offsets (`ends`) and per-run [`AnswerValue`]s (`values`) for `O(log R)`
    /// random access via binary search.
    Rle {
        ends: Vec<usize>,
        values: Vec<AnswerValue>,
    },
}

/// Single encoded column inside a [`ColumnarTable`].
#[derive(Debug, Clone)]
pub(crate) struct ColumnarColumn {
    data: ColumnData,
}

#[inline]
fn rle_run_index(ends: &[usize], row_idx: usize) -> usize {
    ends.partition_point(|&end| end <= row_idx)
}

impl ColumnarColumn {
    pub(crate) fn new(mut pool: Vec<AnswerValue>, indices: ColumnIndices) -> Self {
        if let ColumnIndices::U32(ref raw) = indices
            && raw.len() >= 16
        {
            if hier_config_simd::is_all_equal_u32_simd(raw) {
                let first = raw[0] as usize;
                let value = pool.swap_remove(first);
                return Self::constant(value, raw.len());
            }
            let max_runs = raw.len() / 8;
            let mut ends = Vec::new();
            let mut run_ids = Vec::new();
            let mut pos = 0usize;
            while pos < raw.len() && ends.len() <= max_runs {
                let end = hier_config_simd::rle_run_end_u32_simd(raw, pos);
                run_ids.push(raw[pos]);
                ends.push(end);
                pos = end;
            }
            if pos == raw.len() && ends.len() <= max_runs {
                let values = run_ids
                    .into_iter()
                    .map(|id| pool[id as usize].clone())
                    .collect();
                return Self::rle(ends, values);
            }
        }
        Self {
            data: ColumnData::Dictionary { pool, indices },
        }
    }

    /// Creates a constant column repeating `value` for `len` rows in `O(1)` memory.
    pub(crate) const fn constant(value: AnswerValue, len: usize) -> Self {
        Self {
            data: ColumnData::Constant { value, len },
        }
    }

    /// Creates a run-length encoded column from strictly increasing exclusive run
    /// end offsets `ends` and corresponding run `values`.
    pub(crate) fn rle(ends: Vec<usize>, values: Vec<AnswerValue>) -> Self {
        debug_assert_eq!(ends.len(), values.len());
        debug_assert!(ends.first().is_none_or(|&e| e > 0));
        debug_assert!(ends.windows(2).all(|w| w[0] < w[1]));
        Self {
            data: ColumnData::Rle { ends, values },
        }
    }

    #[cfg(test)]
    pub(crate) fn from_u32(pool: Vec<AnswerValue>, indices: Vec<u32>) -> Self {
        let pool_len = pool.len();
        Self {
            data: ColumnData::Dictionary {
                pool,
                indices: ColumnIndices::from_u32_vec(indices, pool_len),
            },
        }
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        match &self.data {
            ColumnData::Dictionary { indices, .. } => indices.len(),
            ColumnData::Constant { len, .. } => *len,
            ColumnData::Rle { ends, .. } => ends.last().copied().unwrap_or(0),
        }
    }

    #[inline]
    pub(crate) fn value_at(&self, row_idx: usize) -> &AnswerValue {
        match &self.data {
            ColumnData::Dictionary { pool, indices } => &pool[indices.get(row_idx)],
            ColumnData::Constant { value, .. } => value,
            ColumnData::Rle { ends, values } => &values[rle_run_index(ends, row_idx)],
        }
    }

    #[inline]
    pub(crate) fn eq_values(&self, a: usize, b: usize) -> bool {
        match &self.data {
            ColumnData::Constant { .. } => true,
            ColumnData::Dictionary { pool, indices } => {
                let ia = indices.get(a);
                let ib = indices.get(b);
                ia == ib || pool[ia] == pool[ib]
            }
            ColumnData::Rle { ends, values } => {
                let ra = rle_run_index(ends, a);
                let rb = rle_run_index(ends, b);
                ra == rb || values[ra] == values[rb]
            }
        }
    }

    #[inline]
    pub(crate) fn cmp_values(&self, a: usize, b: usize) -> Ordering {
        match &self.data {
            ColumnData::Constant { .. } => Ordering::Equal,
            ColumnData::Dictionary { pool, indices } => {
                let ia = indices.get(a);
                let ib = indices.get(b);
                if ia == ib {
                    Ordering::Equal
                } else {
                    pool[ia].cmp(&pool[ib])
                }
            }
            ColumnData::Rle { ends, values } => {
                let ra = rle_run_index(ends, a);
                let rb = rle_run_index(ends, b);
                if ra == rb {
                    Ordering::Equal
                } else {
                    values[ra].cmp(&values[rb])
                }
            }
        }
    }

    pub(crate) fn permute_in_place(&mut self, order: &[usize]) {
        match &mut self.data {
            ColumnData::Dictionary { indices, .. } => {
                *indices = indices.permute(order);
            }
            ColumnData::Constant { len, .. } => {
                *len = order.len();
            }
            ColumnData::Rle { ends, values } => {
                let mut new_ends: Vec<usize> = Vec::new();
                let mut new_values: Vec<AnswerValue> = Vec::new();
                for (pos, &src_row) in order.iter().enumerate() {
                    let val = &values[rle_run_index(ends, src_row)];
                    if new_values.last() == Some(val) {
                        if let Some(last_end) = new_ends.last_mut() {
                            *last_end = pos + 1;
                        }
                    } else {
                        new_ends.push(pos + 1);
                        new_values.push(val.clone());
                    }
                }
                *ends = new_ends;
                *values = new_values;
            }
        }
    }

    pub(crate) fn filter_by_indices(&self, kept: &[usize]) -> Self {
        match &self.data {
            ColumnData::Constant { value, .. } => Self::constant(value.clone(), kept.len()),
            ColumnData::Dictionary { pool, indices } => Self {
                data: ColumnData::Dictionary {
                    pool: pool.clone(),
                    indices: indices.permute(kept),
                },
            },
            ColumnData::Rle { ends, values } => {
                let mut new_ends: Vec<usize> = Vec::new();
                let mut new_values: Vec<AnswerValue> = Vec::new();
                let mut run_idx = 0usize;
                for (pos, &src_row) in kept.iter().enumerate() {
                    while run_idx < ends.len() && ends[run_idx] <= src_row {
                        run_idx += 1;
                    }
                    let val = &values[run_idx];
                    if new_values.last() == Some(val) {
                        if let Some(last_end) = new_ends.last_mut() {
                            *last_end = pos + 1;
                        }
                    } else {
                        new_ends.push(pos + 1);
                        new_values.push(val.clone());
                    }
                }
                Self::rle(new_ends, new_values)
            }
        }
    }
}

/// True columnar storage backing large [`AnswerTable`]s without allocating a
/// `Vec<AnswerRow>` wrapper per row.
#[derive(Debug, Clone)]
pub struct ColumnarTable {
    pub(super) schema: Arc<RowSchema>,
    pub(super) row_count: usize,
    pub(super) columns: Box<[ColumnarColumn]>,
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

    /// Returns a new [`ColumnarTable`] containing only the rows where `keep[i]` is `true`,
    /// preserving columnar encodings without materializing `Vec<AnswerRow>`.
    #[must_use]
    pub fn filter_by_mask(&self, keep: &[bool]) -> Self {
        let kept: Vec<usize> = (0..self.row_count)
            .filter(|&i| keep.get(i).copied().unwrap_or(false))
            .collect();
        let columns: Box<[ColumnarColumn]> = self
            .columns
            .iter()
            .map(|c| c.filter_by_indices(&kept))
            .collect();
        Self {
            schema: Arc::clone(&self.schema),
            row_count: kept.len(),
            columns,
        }
    }

    pub(super) fn cmp_rows(
        &self,
        a: usize,
        b: usize,
        declared_indices: &[Option<usize>],
    ) -> Ordering {
        if a == b {
            return Ordering::Equal;
        }
        for &opt_idx in declared_indices {
            if let Some(col_idx) = opt_idx {
                let ord = self.columns[col_idx].cmp_values(a, b);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
        for col in &self.columns {
            let ord = col.cmp_values(a, b);
            if ord != Ordering::Equal {
                return ord;
            }
        }
        Ordering::Equal
    }

    pub(super) fn cmp_cross_table_rows(
        &self,
        row_a: usize,
        other: &Self,
        row_b: usize,
        declared_indices: &[Option<usize>],
    ) -> Ordering {
        if Arc::ptr_eq(&self.schema, &other.schema) {
            for &opt_idx in declared_indices {
                if let Some(col_idx) = opt_idx {
                    let ord = self
                        .cell_value(row_a, col_idx)
                        .cmp(other.cell_value(row_b, col_idx));
                    if ord != Ordering::Equal {
                        return ord;
                    }
                }
            }
            for (ca, cb) in self.columns.iter().zip(other.columns.iter()) {
                let ord = ca.value_at(row_a).cmp(cb.value_at(row_b));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            return Ordering::Equal;
        }
        for &opt_idx in declared_indices {
            if let Some(col_idx) = opt_idx {
                let col_name = self.schema.columns[col_idx].as_ref();
                let va = Some(self.cell_value(row_a, col_idx));
                let vb = other
                    .schema
                    .index_of(col_name)
                    .map(|idx| other.cell_value(row_b, idx));
                let ord = va.cmp(&vb);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
        let it_a = self
            .schema
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| (c.as_ref(), self.cell_value(row_a, i)));
        let it_b = other
            .schema
            .columns
            .iter()
            .enumerate()
            .map(|(i, c)| (c.as_ref(), other.cell_value(row_b, i)));
        it_a.cmp(it_b)
    }
}

/// Compact, immutable row block sharing a single [`RowSchema`], interned
/// [`AnswerValue`] pool, and flat `u32` cell-index buffer across many rows.
#[cfg(test)]
#[derive(Debug)]
pub(crate) struct FlatRowBlock {
    pub(super) schema: Arc<RowSchema>,
    pub(super) stride: usize,
    pub(super) pool: Vec<AnswerValue>,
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
    pub(super) fn row_cells(&self, offset: usize) -> &[u32] {
        &self.cells[offset..offset + self.stride]
    }

    #[inline]
    pub(super) fn cell_value(&self, offset: usize, col_idx: usize) -> &AnswerValue {
        &self.pool[self.cells[offset + col_idx] as usize]
    }
}
