//! Chunked 16-bit Roaring-style [`HybridBitSet`] for sparse and dense sets over
//! million-prefix DFZ destination equivalence classes (`DecId`) and policy atomic
//! predicates (`AtomId`).
//!
//! Bit indices (`0..=u32::MAX`) are partitioned into `2^16`-bit chunks keyed by
//! `high: u16` (`idx >> 16`). Each non-empty chunk uses the most compact safe
//! representation:
//! - [`Chunk::Array`]: sorted `Vec<u16>` for sparse chunks (`<= 512` bits).
//! - [`Chunk::Runs`]: sorted, non-adjacent inclusive `(lo, hi)` intervals for
//!   contiguous ranges (such as `HybridBitSet::all(n)`).
//! - [`Chunk::Bitmap`]: heap-allocated `Box<[u64; 1024]>` (`8 KiB`) for dense
//!   scattered chunks.

use std::cmp::Ordering;
use std::hash::{Hash, Hasher};

/// Maximum number of elements stored in [`Chunk::Array`] before promoting to [`Chunk::Bitmap`].
const ARRAY_MAX_LEN: usize = 512;

/// Maximum number of runs stored in [`Chunk::Runs`] before promoting to [`Chunk::Bitmap`].
const RUNS_MAX_LEN: usize = 2048;

/// Number of `u64` words in a single `2^16`-bit [`Chunk::Bitmap`].
const BITMAP_WORDS: usize = 1024;

/// Single non-empty `2^16`-bit container inside a [`HybridBitSet`].
#[derive(Debug, Clone)]
pub enum Chunk {
    /// Sorted, deduplicated 16-bit offsets (`len <= 512`).
    Array(Vec<u16>),
    /// Sorted, non-overlapping, non-adjacent inclusive `(lo, hi)` ranges.
    Runs(Vec<(u16, u16)>),
    /// Dense 65,536-bit bitmap (`1024 × u64`).
    Bitmap(Box<[u64; BITMAP_WORDS]>),
}

impl PartialEq for Chunk {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Array(a), Self::Array(b)) => a == b,
            (Self::Runs(a), Self::Runs(b)) => a == b,
            (Self::Bitmap(a), Self::Bitmap(b)) => a == b,
            _ => self.count_ones() == other.count_ones() && self.iter_ones().eq(other.iter_ones()),
        }
    }
}

impl Eq for Chunk {}

impl Hash for Chunk {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Hash canonical maximal `(lo, hi)` runs so equal bitsets always produce
        // identical hashes regardless of internal container representation.
        match self {
            Self::Runs(runs) => {
                runs.len().hash(state);
                for &(lo, hi) in runs {
                    lo.hash(state);
                    hi.hash(state);
                }
            }
            Self::Array(arr) => {
                let mut run_count = 0usize;
                let mut prev: Option<u16> = None;
                for &v in arr {
                    if prev.is_none_or(|p| p.checked_add(1) != Some(v)) {
                        run_count += 1;
                    }
                    prev = Some(v);
                }
                run_count.hash(state);
                let mut cur_run: Option<(u16, u16)> = None;
                for &v in arr {
                    match cur_run {
                        Some((lo, hi)) if hi.checked_add(1) == Some(v) => {
                            cur_run = Some((lo, v));
                        }
                        Some((lo, hi)) => {
                            lo.hash(state);
                            hi.hash(state);
                            cur_run = Some((v, v));
                        }
                        None => cur_run = Some((v, v)),
                    }
                }
                if let Some((lo, hi)) = cur_run {
                    lo.hash(state);
                    hi.hash(state);
                }
            }
            Self::Bitmap(bits) => {
                let runs = bitmap_to_runs(bits);
                runs.len().hash(state);
                for (lo, hi) in runs {
                    lo.hash(state);
                    hi.hash(state);
                }
            }
        }
    }
}

impl Chunk {
    fn contains(&self, lo: u16) -> bool {
        match self {
            Self::Array(arr) => arr.binary_search(&lo).is_ok(),
            Self::Runs(runs) => {
                let idx = runs.partition_point(|&(_, hi)| hi < lo);
                idx < runs.len() && runs[idx].0 <= lo
            }
            Self::Bitmap(bits) => ((bits[usize::from(lo >> 6)] >> (lo & 63)) & 1) != 0,
        }
    }

    fn set(&mut self, lo: u16) {
        match self {
            Self::Array(arr) => {
                if let Err(pos) = arr.binary_search(&lo) {
                    arr.insert(pos, lo);
                    if arr.len() > ARRAY_MAX_LEN {
                        let bits = array_to_bitmap(arr);
                        *self = Self::Bitmap(bits);
                    }
                }
            }
            Self::Runs(runs) => {
                insert_into_runs(runs, lo);
                if runs.len() > RUNS_MAX_LEN {
                    let bits = runs_to_bitmap(runs);
                    *self = Self::Bitmap(bits);
                }
            }
            Self::Bitmap(bits) => {
                bits[usize::from(lo >> 6)] |= 1u64 << (lo & 63);
            }
        }
    }

    fn count_ones(&self) -> usize {
        match self {
            Self::Array(arr) => arr.len(),
            Self::Runs(runs) => runs.iter().map(|&(lo, hi)| usize::from(hi - lo) + 1).sum(),
            Self::Bitmap(bits) => hier_config_simd::bitmap_popcnt_simd(bits),
        }
    }

    fn first_one(&self) -> Option<u16> {
        match self {
            Self::Array(arr) => arr.first().copied(),
            Self::Runs(runs) => runs.first().map(|&(lo, _)| lo),
            Self::Bitmap(bits) => hier_config_simd::bitmap_first_nonzero_simd(bits).map(|wi| {
                #[allow(clippy::cast_possible_truncation)]
                let bit = (wi * 64 + bits[wi].trailing_zeros() as usize) as u16;
                bit
            }),
        }
    }

    fn iter_ones(&self) -> ChunkIter<'_> {
        match self {
            Self::Array(arr) => ChunkIter::Array(arr.iter()),
            Self::Runs(runs) => ChunkIter::Runs {
                runs,
                idx: 0,
                cur: runs.first().map_or(0, |&(lo, _)| u32::from(lo)),
            },
            Self::Bitmap(bits) => ChunkIter::Bitmap {
                words: bits,
                word_idx: 0,
                rem: bits[0],
            },
        }
    }

    const fn heap_bytes(&self) -> usize {
        match self {
            Self::Array(arr) => arr.capacity() * size_of::<u16>(),
            Self::Runs(runs) => runs.capacity() * size_of::<(u16, u16)>(),
            Self::Bitmap(_) => size_of::<[u64; BITMAP_WORDS]>(),
        }
    }

    fn low64_mask(&self) -> u64 {
        match self {
            Self::Array(arr) => {
                let mut mask = 0u64;
                for &v in arr {
                    if v >= 64 {
                        break;
                    }
                    mask |= 1u64 << v;
                }
                mask
            }
            Self::Runs(runs) => {
                let mut mask = 0u64;
                for &(lo, hi) in runs {
                    if lo >= 64 {
                        break;
                    }
                    mask |= u64_range_mask(lo, hi.min(63));
                }
                mask
            }
            Self::Bitmap(bits) => bits[0],
        }
    }

    fn try_into_inline64(&self) -> Option<u64> {
        match self {
            Self::Array(arr) => arr
                .last()
                .is_none_or(|&v| v < 64)
                .then(|| self.low64_mask()),
            Self::Runs(runs) => runs
                .last()
                .is_none_or(|&(_, hi)| hi < 64)
                .then(|| self.low64_mask()),
            Self::Bitmap(bits) => bits[1..].iter().all(|&w| w == 0).then_some(bits[0]),
        }
    }

    fn or_low64(&mut self, mut mask: u64) {
        if mask == 0 {
            return;
        }
        if let Self::Bitmap(bits) = self {
            bits[0] |= mask;
            return;
        }
        while mask != 0 {
            #[allow(clippy::cast_possible_truncation)]
            let bit = mask.trailing_zeros() as u16;
            mask &= mask - 1;
            self.set(bit);
        }
    }
}

const fn u64_range_mask(lo: u16, hi: u16) -> u64 {
    let width = (hi - lo) + 1;
    if width == 64 {
        u64::MAX
    } else {
        ((1u64 << width) - 1) << lo
    }
}

fn u64_runs(bits: u64) -> ([(u16, u16); 32], usize) {
    let mut runs = [(0u16, 0u16); 32];
    let mut count = 0usize;
    let mut rem = bits;
    while rem != 0 {
        #[allow(clippy::cast_possible_truncation)]
        let lo = rem.trailing_zeros() as u16;
        let shifted = rem >> lo;
        #[allow(clippy::cast_possible_truncation)]
        let len = shifted.trailing_ones() as u16;
        let hi = lo + len - 1;
        runs[count] = (lo, hi);
        count += 1;
        if u32::from(hi) + 1 >= 64 {
            break;
        }
        rem &= !(((1u64 << len) - 1) << lo);
    }
    (runs, count)
}

fn hash_u64_runs<H: Hasher>(bits: u64, state: &mut H) {
    let (runs, count) = u64_runs(bits);
    count.hash(state);
    for &(lo, hi) in &runs[..count] {
        lo.hash(state);
        hi.hash(state);
    }
}

fn inline64_to_chunk(mut bits: u64) -> Chunk {
    let mut arr = Vec::with_capacity(bits.count_ones() as usize);
    while bits != 0 {
        #[allow(clippy::cast_possible_truncation)]
        let bit = bits.trailing_zeros() as u16;
        bits &= bits - 1;
        arr.push(bit);
    }
    Chunk::Array(arr)
}

enum ChunkIter<'a> {
    Array(std::slice::Iter<'a, u16>),
    Runs {
        runs: &'a [(u16, u16)],
        idx: usize,
        cur: u32,
    },
    Bitmap {
        words: &'a [u64; BITMAP_WORDS],
        word_idx: usize,
        rem: u64,
    },
}

impl Iterator for ChunkIter<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        match self {
            Self::Array(it) => it.next().copied(),
            Self::Runs { runs, idx, cur } => {
                if *idx >= runs.len() {
                    return None;
                }
                #[allow(clippy::cast_possible_truncation)]
                let out = *cur as u16;
                if *cur >= u32::from(runs[*idx].1) {
                    *idx += 1;
                    if *idx < runs.len() {
                        *cur = u32::from(runs[*idx].0);
                    }
                } else {
                    *cur += 1;
                }
                Some(out)
            }
            Self::Bitmap {
                words,
                word_idx,
                rem,
            } => {
                while *rem == 0 {
                    *word_idx += 1;
                    if *word_idx >= BITMAP_WORDS {
                        return None;
                    }
                    *rem = words[*word_idx];
                }
                let tz = rem.trailing_zeros() as usize;
                *rem &= *rem - 1;
                #[allow(clippy::cast_possible_truncation)]
                let bit = (*word_idx * 64 + tz) as u16;
                Some(bit)
            }
        }
    }
}

enum HybridBitSetIter<'a> {
    Inline64(u64),
    Single {
        base: usize,
        iter: ChunkIter<'a>,
    },
    Multi {
        chunks: &'a [(u16, Chunk)],
        idx: usize,
        cur_base: usize,
        cur_iter: Option<ChunkIter<'a>>,
    },
}

impl Iterator for HybridBitSetIter<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match self {
            Self::Inline64(rem) => {
                if *rem == 0 {
                    return None;
                }
                let tz = rem.trailing_zeros() as usize;
                *rem &= *rem - 1;
                Some(tz)
            }
            Self::Single { base, iter } => iter.next().map(|lo| *base | usize::from(lo)),
            Self::Multi {
                chunks,
                idx,
                cur_base,
                cur_iter,
            } => loop {
                if let Some(it) = cur_iter.as_mut()
                    && let Some(lo) = it.next()
                {
                    return Some(*cur_base | usize::from(lo));
                }
                if *idx >= chunks.len() {
                    return None;
                }
                let (high, chunk) = &chunks[*idx];
                *idx += 1;
                *cur_base = usize::from(*high) << 16;
                *cur_iter = Some(chunk.iter_ones());
            },
        }
    }
}

/// Chunked 16-bit Roaring-style bitset supporting up to `2^32` bits with automatic
/// zero-allocation `Inline64`, single-chunk `Single`, and multi-chunk `Multi`
/// representation tiers.
#[derive(Debug, Clone)]
pub enum HybridBitSet {
    /// Zero-allocation inline bitset covering bits `0..64` (empty set is `Inline64(0)`).
    Inline64(u64),
    /// Single non-empty `2^16`-bit chunk with no outer directory allocation.
    Single(u16, Chunk),
    /// Multi-chunk directory sorted by ascending 16-bit high key (`len >= 2`).
    Multi(Vec<(u16, Chunk)>),
}

impl Default for HybridBitSet {
    fn default() -> Self {
        Self::Inline64(0)
    }
}

impl PartialEq for HybridBitSet {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Inline64(a), Self::Inline64(b)) => a == b,
            (Self::Single(ha, ca), Self::Single(hb, cb)) => ha == hb && ca == cb,
            (Self::Multi(a), Self::Multi(b)) => a == b,
            _ => self.count_ones() == other.count_ones() && self.iter_ones().eq(other.iter_ones()),
        }
    }
}

impl Eq for HybridBitSet {}

impl Hash for HybridBitSet {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Inline64(0) => 0usize.hash(state),
            Self::Inline64(bits) => {
                1usize.hash(state);
                0u16.hash(state);
                hash_u64_runs(*bits, state);
            }
            Self::Single(high, chunk) => {
                1usize.hash(state);
                high.hash(state);
                chunk.hash(state);
            }
            Self::Multi(chunks) => {
                chunks.len().hash(state);
                for (high, chunk) in chunks {
                    high.hash(state);
                    chunk.hash(state);
                }
            }
        }
    }
}

impl HybridBitSet {
    /// Creates an empty bitset (zero heap allocation).
    pub const fn empty(_num_bits: usize) -> Self {
        Self::Inline64(0)
    }

    fn from_single(high: u16, chunk: Chunk) -> Self {
        if high == 0
            && let Some(mask) = chunk.try_into_inline64()
        {
            return Self::Inline64(mask);
        }
        Self::Single(high, chunk)
    }

    fn from_chunks(mut chunks: Vec<(u16, Chunk)>) -> Self {
        match chunks.len() {
            0 => Self::Inline64(0),
            1 => {
                let (high, chunk) = chunks.pop().unwrap_or_else(|| unreachable!());
                Self::from_single(high, chunk)
            }
            _ => Self::Multi(chunks),
        }
    }

    /// Creates a bitset containing the inclusive range `[lo_inclusive..=hi_inclusive]`
    /// in `O(1)` using [`Self::Inline64`] or [`Chunk::Runs`].
    ///
    /// Returns an empty bitset if `lo_inclusive > hi_inclusive`.
    ///
    /// # Panics
    /// Panics if `hi_inclusive > u32::MAX as usize`.
    pub fn from_range(lo_inclusive: usize, hi_inclusive: usize) -> Self {
        if lo_inclusive > hi_inclusive {
            return Self::Inline64(0);
        }
        assert!(
            u32::try_from(hi_inclusive).is_ok(),
            "HybridBitSet bit index exceeds u32::MAX"
        );
        if hi_inclusive < 64 {
            #[allow(clippy::cast_possible_truncation)]
            return Self::Inline64(u64_range_mask(lo_inclusive as u16, hi_inclusive as u16));
        }
        #[allow(clippy::cast_possible_truncation)]
        let start_hi = (lo_inclusive >> 16) as u16;
        #[allow(clippy::cast_possible_truncation)]
        let end_hi = (hi_inclusive >> 16) as u16;
        #[allow(clippy::cast_possible_truncation)]
        let start_lo = (lo_inclusive & 0xFFFF) as u16;
        #[allow(clippy::cast_possible_truncation)]
        let end_lo = (hi_inclusive & 0xFFFF) as u16;

        if start_hi == end_hi {
            return Self::Single(start_hi, Chunk::Runs(vec![(start_lo, end_lo)]));
        }

        let mut chunks = Vec::with_capacity(usize::from(end_hi - start_hi) + 1);
        chunks.push((start_hi, Chunk::Runs(vec![(start_lo, u16::MAX)])));
        for hi in (start_hi + 1)..end_hi {
            chunks.push((hi, Chunk::Runs(vec![(0, u16::MAX)])));
        }
        chunks.push((end_hi, Chunk::Runs(vec![(0, end_lo)])));
        Self::Multi(chunks)
    }

    /// Creates a bitset with bits `0..num_bits` all set using [`Self::Inline64`] or
    /// compact [`Chunk::Runs`] containers.
    ///
    /// # Panics
    /// Panics if `num_bits > (u32::MAX as usize) + 1`.
    pub fn all(num_bits: usize) -> Self {
        if num_bits == 0 {
            return Self::Inline64(0);
        }
        assert!(
            num_bits <= (u32::MAX as usize) + 1,
            "HybridBitSet supports at most 2^32 bits"
        );
        Self::from_range(0, num_bits - 1)
    }

    /// Sets bit `idx`.
    ///
    /// # Panics
    /// Panics if `idx > u32::MAX as usize`.
    pub fn set(&mut self, idx: usize) {
        let high = u16::try_from(idx >> 16).expect("HybridBitSet bit index exceeds u32::MAX");
        #[allow(clippy::cast_possible_truncation)]
        let lo = (idx & 0xFFFF) as u16;
        match self {
            Self::Inline64(bits) => {
                if idx < 64 {
                    *bits |= 1u64 << idx;
                } else if *bits == 0 {
                    *self = Self::Single(high, Chunk::Array(vec![lo]));
                } else if high == 0 {
                    let mut chunk = inline64_to_chunk(*bits);
                    chunk.set(lo);
                    *self = Self::Single(0, chunk);
                } else {
                    *self = Self::Multi(vec![
                        (0, inline64_to_chunk(*bits)),
                        (high, Chunk::Array(vec![lo])),
                    ]);
                }
            }
            Self::Single(cur_hi, cur_chunk) => match high.cmp(cur_hi) {
                Ordering::Equal => cur_chunk.set(lo),
                Ordering::Less => {
                    let existing_hi = *cur_hi;
                    let existing = std::mem::replace(cur_chunk, Chunk::Array(Vec::new()));
                    *self = Self::Multi(vec![
                        (high, Chunk::Array(vec![lo])),
                        (existing_hi, existing),
                    ]);
                }
                Ordering::Greater => {
                    let existing_hi = *cur_hi;
                    let existing = std::mem::replace(cur_chunk, Chunk::Array(Vec::new()));
                    *self = Self::Multi(vec![
                        (existing_hi, existing),
                        (high, Chunk::Array(vec![lo])),
                    ]);
                }
            },
            Self::Multi(chunks) => match chunks.binary_search_by_key(&high, |&(k, _)| k) {
                Ok(pos) => chunks[pos].1.set(lo),
                Err(pos) => chunks.insert(pos, (high, Chunk::Array(vec![lo]))),
            },
        }
    }

    /// Returns `true` if bit `idx` is set.
    pub fn contains(&self, idx: usize) -> bool {
        match self {
            Self::Inline64(bits) => idx < 64 && ((*bits >> idx) & 1) != 0,
            Self::Single(high, chunk) => {
                let Ok(hi) = u16::try_from(idx >> 16) else {
                    return false;
                };
                #[allow(clippy::cast_possible_truncation)]
                let lo = (idx & 0xFFFF) as u16;
                hi == *high && chunk.contains(lo)
            }
            Self::Multi(chunks) => {
                let Ok(high) = u16::try_from(idx >> 16) else {
                    return false;
                };
                #[allow(clippy::cast_possible_truncation)]
                let lo = (idx & 0xFFFF) as u16;
                chunks
                    .binary_search_by_key(&high, |&(k, _)| k)
                    .is_ok_and(|pos| chunks[pos].1.contains(lo))
            }
        }
    }

    /// Returns `true` if no bits are set.
    pub const fn is_empty(&self) -> bool {
        match self {
            Self::Inline64(bits) => *bits == 0,
            Self::Single(_, _) => false,
            Self::Multi(chunks) => chunks.is_empty(),
        }
    }

    /// Returns the number of set bits.
    pub fn count_ones(&self) -> usize {
        match self {
            Self::Inline64(bits) => bits.count_ones() as usize,
            Self::Single(_, chunk) => chunk.count_ones(),
            Self::Multi(chunks) => chunks.iter().map(|(_, c)| c.count_ones()).sum(),
        }
    }

    /// Returns the lowest set bit index, if any.
    pub fn first_one(&self) -> Option<usize> {
        match self {
            Self::Inline64(bits) => (*bits != 0).then(|| bits.trailing_zeros() as usize),
            Self::Single(high, chunk) => {
                let lo = chunk.first_one()?;
                Some((usize::from(*high) << 16) | usize::from(lo))
            }
            Self::Multi(chunks) => {
                let (high, chunk) = chunks.first()?;
                let lo = chunk.first_one()?;
                Some((usize::from(*high) << 16) | usize::from(lo))
            }
        }
    }

    /// Iterates over all set bit indices in ascending order.
    pub fn iter_ones(&self) -> impl Iterator<Item = usize> + '_ {
        match self {
            Self::Inline64(bits) => HybridBitSetIter::Inline64(*bits),
            Self::Single(high, chunk) => HybridBitSetIter::Single {
                base: usize::from(*high) << 16,
                iter: chunk.iter_ones(),
            },
            Self::Multi(chunks) => HybridBitSetIter::Multi {
                chunks,
                idx: 0,
                cur_base: 0,
                cur_iter: None,
            },
        }
    }

    fn merge_chunk_slices(
        lhs: &[(u16, Chunk)],
        rhs: &[(u16, Chunk)],
        keep_left: bool,
        keep_right: bool,
        combine: impl Fn(&Chunk, &Chunk) -> Option<Chunk>,
    ) -> Self {
        let cap = if keep_left || keep_right {
            lhs.len().max(rhs.len())
        } else {
            0
        };
        let mut out = Vec::with_capacity(cap);
        let (mut i, mut j) = (0usize, 0usize);
        while i < lhs.len() && j < rhs.len() {
            let (ka, ca) = &lhs[i];
            let (kb, cb) = &rhs[j];
            match ka.cmp(kb) {
                Ordering::Less => {
                    if keep_left {
                        out.push((*ka, ca.clone()));
                    }
                    i += 1;
                }
                Ordering::Greater => {
                    if keep_right {
                        out.push((*kb, cb.clone()));
                    }
                    j += 1;
                }
                Ordering::Equal => {
                    if let Some(c) = combine(ca, cb) {
                        out.push((*ka, c));
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        if keep_left {
            out.extend_from_slice(&lhs[i..]);
        }
        if keep_right {
            out.extend_from_slice(&rhs[j..]);
        }
        Self::from_chunks(out)
    }

    /// Returns `self & other`.
    #[must_use]
    pub fn and(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Inline64(a), Self::Inline64(b)) => Self::Inline64(a & b),
            (Self::Inline64(0), _) | (_, Self::Inline64(0)) => Self::Inline64(0),
            (Self::Inline64(a), Self::Single(0, c)) | (Self::Single(0, c), Self::Inline64(a)) => {
                Self::Inline64(a & c.low64_mask())
            }
            (Self::Inline64(_), Self::Single(_, _)) | (Self::Single(_, _), Self::Inline64(_)) => {
                Self::Inline64(0)
            }
            (Self::Inline64(a), Self::Multi(chunks)) | (Self::Multi(chunks), Self::Inline64(a)) => {
                if let Some((0, c)) = chunks.first() {
                    Self::Inline64(a & c.low64_mask())
                } else {
                    Self::Inline64(0)
                }
            }
            (Self::Single(ha, ca), Self::Single(hb, cb)) => {
                if ha == hb {
                    chunk_and(ca, cb).map_or(Self::Inline64(0), |c| Self::from_single(*ha, c))
                } else {
                    Self::Inline64(0)
                }
            }
            (Self::Single(h, c), Self::Multi(chunks))
            | (Self::Multi(chunks), Self::Single(h, c)) => chunks
                .binary_search_by_key(h, |&(k, _)| k)
                .ok()
                .and_then(|pos| chunk_and(c, &chunks[pos].1))
                .map_or(Self::Inline64(0), |out| Self::from_single(*h, out)),
            (Self::Multi(lhs), Self::Multi(rhs)) => {
                Self::merge_chunk_slices(lhs, rhs, false, false, chunk_and)
            }
        }
    }

    /// Returns `self | other`.
    #[must_use]
    pub fn or(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Inline64(a), Self::Inline64(b)) => Self::Inline64(a | b),
            (Self::Inline64(0), x) | (x, Self::Inline64(0)) => x.clone(),
            (Self::Inline64(a), Self::Single(0, c)) | (Self::Single(0, c), Self::Inline64(a)) => {
                let mut out = c.clone();
                out.or_low64(*a);
                Self::from_single(0, out)
            }
            (Self::Inline64(a), Self::Single(h, c)) | (Self::Single(h, c), Self::Inline64(a)) => {
                Self::Multi(vec![(0, inline64_to_chunk(*a)), (*h, c.clone())])
            }
            (Self::Inline64(a), Self::Multi(chunks)) | (Self::Multi(chunks), Self::Inline64(a)) => {
                let mut out = chunks.clone();
                if let Some((0, c)) = out.first_mut() {
                    c.or_low64(*a);
                } else {
                    out.insert(0, (0, inline64_to_chunk(*a)));
                }
                Self::from_chunks(out)
            }
            (Self::Single(ha, ca), Self::Single(hb, cb)) => match ha.cmp(hb) {
                Ordering::Equal => Self::from_single(*ha, chunk_or(ca, cb)),
                Ordering::Less => Self::Multi(vec![(*ha, ca.clone()), (*hb, cb.clone())]),
                Ordering::Greater => Self::Multi(vec![(*hb, cb.clone()), (*ha, ca.clone())]),
            },
            (Self::Single(h, c), Self::Multi(chunks))
            | (Self::Multi(chunks), Self::Single(h, c)) => {
                let mut out = chunks.clone();
                match out.binary_search_by_key(h, |&(k, _)| k) {
                    Ok(pos) => chunk_union_with(&mut out[pos].1, c),
                    Err(pos) => out.insert(pos, (*h, c.clone())),
                }
                Self::from_chunks(out)
            }
            (Self::Multi(lhs), Self::Multi(rhs)) => {
                Self::merge_chunk_slices(lhs, rhs, true, true, |a, b| Some(chunk_or(a, b)))
            }
        }
    }

    /// Returns `self & !other`.
    #[must_use]
    pub fn diff(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Inline64(a), Self::Inline64(b)) => Self::Inline64(a & !b),
            (Self::Inline64(0), _) => Self::Inline64(0),
            (x, Self::Inline64(0)) => x.clone(),
            (Self::Inline64(a), Self::Single(0, c)) => Self::Inline64(a & !c.low64_mask()),
            (Self::Inline64(a), Self::Single(_, _)) => Self::Inline64(*a),
            (Self::Inline64(a), Self::Multi(chunks)) => {
                if let Some((0, c)) = chunks.first() {
                    Self::Inline64(a & !c.low64_mask())
                } else {
                    Self::Inline64(*a)
                }
            }
            (Self::Single(0, c), Self::Inline64(b)) => chunk_diff(c, &inline64_to_chunk(*b))
                .map_or(Self::Inline64(0), |ch| Self::from_single(0, ch)),
            (Self::Single(h, c), Self::Inline64(_)) => Self::Single(*h, c.clone()),
            (Self::Single(ha, ca), Self::Single(hb, cb)) => {
                if ha == hb {
                    chunk_diff(ca, cb).map_or(Self::Inline64(0), |c| Self::from_single(*ha, c))
                } else {
                    Self::Single(*ha, ca.clone())
                }
            }
            (Self::Single(h, c), Self::Multi(chunks)) => {
                if let Ok(pos) = chunks.binary_search_by_key(h, |&(k, _)| k) {
                    chunk_diff(c, &chunks[pos].1)
                        .map_or(Self::Inline64(0), |ch| Self::from_single(*h, ch))
                } else {
                    Self::Single(*h, c.clone())
                }
            }
            (Self::Multi(chunks), Self::Inline64(b)) => {
                let mut out = chunks.clone();
                if let Some((0, c)) = out.first_mut() {
                    if let Some(ch) = chunk_diff(c, &inline64_to_chunk(*b)) {
                        *c = ch;
                    } else {
                        out.remove(0);
                    }
                }
                Self::from_chunks(out)
            }
            (Self::Multi(chunks), Self::Single(h, c)) => {
                let mut out = chunks.clone();
                if let Ok(pos) = out.binary_search_by_key(h, |&(k, _)| k) {
                    if let Some(ch) = chunk_diff(&out[pos].1, c) {
                        out[pos].1 = ch;
                    } else {
                        out.remove(pos);
                    }
                }
                Self::from_chunks(out)
            }
            (Self::Multi(lhs), Self::Multi(rhs)) => {
                Self::merge_chunk_slices(lhs, rhs, true, false, chunk_diff)
            }
        }
    }

    /// In-place `self |= other`.
    pub fn union_with(&mut self, other: &Self) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            *self = other.clone();
            return;
        }
        match (self, other) {
            (Self::Inline64(a), Self::Inline64(b)) => *a |= *b,
            (Self::Single(0, ca), Self::Inline64(b)) => ca.or_low64(*b),
            (Self::Single(ha, ca), Self::Single(hb, cb)) if ha == hb => {
                chunk_union_with(ca, cb);
            }
            (Self::Multi(chunks), Self::Inline64(b)) => {
                if let Some((0, c)) = chunks.first_mut() {
                    c.or_low64(*b);
                } else {
                    chunks.insert(0, (0, inline64_to_chunk(*b)));
                }
            }
            (Self::Multi(chunks), Self::Single(h, c)) => {
                match chunks.binary_search_by_key(h, |&(k, _)| k) {
                    Ok(pos) => chunk_union_with(&mut chunks[pos].1, c),
                    Err(pos) => chunks.insert(pos, (*h, c.clone())),
                }
            }
            (Self::Multi(lhs_vec), Self::Multi(rhs)) => {
                let lhs = std::mem::take(lhs_vec);
                let mut out = Vec::with_capacity(lhs.len().max(rhs.len()));
                let mut lhs_iter = lhs.into_iter().peekable();
                let mut j = 0usize;
                while let Some(&(ka, _)) = lhs_iter.peek() {
                    if j >= rhs.len() {
                        out.extend(lhs_iter);
                        break;
                    }
                    let (kb, cb) = &rhs[j];
                    match ka.cmp(kb) {
                        Ordering::Less => {
                            if let Some(entry) = lhs_iter.next() {
                                out.push(entry);
                            }
                        }
                        Ordering::Greater => {
                            out.push((*kb, cb.clone()));
                            j += 1;
                        }
                        Ordering::Equal => {
                            if let Some((key, mut ca)) = lhs_iter.next() {
                                chunk_union_with(&mut ca, cb);
                                out.push((key, ca));
                            }
                            j += 1;
                        }
                    }
                }
                while j < rhs.len() {
                    out.push(rhs[j].clone());
                    j += 1;
                }
                *lhs_vec = out;
            }
            (dst, src) => {
                *dst = dst.or(src);
            }
        }
    }

    /// Returns `true` if `self` and `other` share at least one set bit.
    pub fn intersects(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Inline64(a), Self::Inline64(b)) => (a & b) != 0,
            (Self::Inline64(0), _) | (_, Self::Inline64(0)) => false,
            (Self::Inline64(w), Self::Single(0, chunk))
            | (Self::Single(0, chunk), Self::Inline64(w)) => {
                let mut bits = *w;
                while bits != 0 {
                    #[allow(clippy::cast_possible_truncation)]
                    let b = bits.trailing_zeros() as u16;
                    if chunk.contains(b) {
                        return true;
                    }
                    bits &= bits - 1;
                }
                false
            }
            (Self::Inline64(_), Self::Single(_, _)) | (Self::Single(_, _), Self::Inline64(_)) => {
                false
            }
            (Self::Single(ka, ca), Self::Single(kb, cb)) => ka == kb && chunk_and(ca, cb).is_some(),
            _ => !self.and(other).is_empty(),
        }
    }

    /// Returns total heap bytes owned by this bitset (chunk directory plus all container payloads).
    pub fn heap_bytes(&self) -> usize {
        match self {
            Self::Inline64(_) => 0,
            Self::Single(_, chunk) => chunk.heap_bytes(),
            Self::Multi(chunks) => {
                let dir = chunks.capacity() * size_of::<(u16, Chunk)>();
                let payload: usize = chunks.iter().map(|(_, c)| c.heap_bytes()).sum();
                dir + payload
            }
        }
    }
}

fn zero_bitmap() -> Box<[u64; BITMAP_WORDS]> {
    vec![0u64; BITMAP_WORDS]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

fn array_to_bitmap(arr: &[u16]) -> Box<[u64; BITMAP_WORDS]> {
    let mut bits = zero_bitmap();
    for &lo in arr {
        bits[usize::from(lo >> 6)] |= 1u64 << (lo & 63);
    }
    bits
}

fn apply_run_in_bitmap<const SET: bool>(bits: &mut [u64; BITMAP_WORDS], lo: u16, hi: u16) {
    let w_lo = usize::from(lo >> 6);
    let w_hi = usize::from(hi >> 6);
    let b_lo = lo & 63;
    let b_hi = hi & 63;
    let lo_mask = u64::MAX << b_lo;
    let hi_mask = if b_hi == 63 {
        u64::MAX
    } else {
        (1u64 << (b_hi + 1)) - 1
    };
    if w_lo == w_hi {
        let mask = lo_mask & hi_mask;
        if SET {
            bits[w_lo] |= mask;
        } else {
            bits[w_lo] &= !mask;
        }
    } else if SET {
        bits[w_lo] |= lo_mask;
        bits[(w_lo + 1)..w_hi].fill(u64::MAX);
        bits[w_hi] |= hi_mask;
    } else {
        bits[w_lo] &= !lo_mask;
        bits[(w_lo + 1)..w_hi].fill(0);
        bits[w_hi] &= !hi_mask;
    }
}

fn set_run_in_bitmap(bits: &mut [u64; BITMAP_WORDS], lo: u16, hi: u16) {
    apply_run_in_bitmap::<true>(bits, lo, hi);
}

fn clear_run_in_bitmap(bits: &mut [u64; BITMAP_WORDS], lo: u16, hi: u16) {
    apply_run_in_bitmap::<false>(bits, lo, hi);
}

fn runs_to_bitmap(runs: &[(u16, u16)]) -> Box<[u64; BITMAP_WORDS]> {
    let mut bits = zero_bitmap();
    for &(lo, hi) in runs {
        set_run_in_bitmap(&mut bits, lo, hi);
    }
    bits
}

fn bitmap_to_runs(bits: &[u64; BITMAP_WORDS]) -> Vec<(u16, u16)> {
    let mut runs = Vec::new();
    let mut cur: Option<(u16, u16)> = None;
    for (wi, &word) in bits.iter().enumerate() {
        if word == 0 {
            if let Some(r) = cur.take() {
                runs.push(r);
            }
            continue;
        }
        let base = wi * 64;
        if word == u64::MAX {
            #[allow(clippy::cast_possible_truncation)]
            let lo = base as u16;
            #[allow(clippy::cast_possible_truncation)]
            let hi = (base + 63) as u16;
            match cur {
                Some((rlo, rhi)) if rhi.checked_add(1) == Some(lo) => cur = Some((rlo, hi)),
                Some(r) => {
                    runs.push(r);
                    cur = Some((lo, hi));
                }
                None => cur = Some((lo, hi)),
            }
            continue;
        }
        let mut rem = word;
        while rem != 0 {
            let tz = rem.trailing_zeros() as usize;
            rem &= rem - 1;
            #[allow(clippy::cast_possible_truncation)]
            let v = (base + tz) as u16;
            match cur {
                Some((rlo, rhi)) if rhi.checked_add(1) == Some(v) => cur = Some((rlo, v)),
                Some(r) => {
                    runs.push(r);
                    cur = Some((v, v));
                }
                None => cur = Some((v, v)),
            }
        }
    }
    if let Some(r) = cur {
        runs.push(r);
    }
    runs
}

fn finalize_bitmap(bits: Box<[u64; BITMAP_WORDS]>) -> Option<Chunk> {
    let ones = hier_config_simd::bitmap_popcnt_simd(&bits);
    if ones == 0 {
        return None;
    }
    if ones <= ARRAY_MAX_LEN {
        let mut arr = Vec::with_capacity(ones);
        for (wi, &word) in bits.iter().enumerate() {
            let mut rem = word;
            let base = wi * 64;
            while rem != 0 {
                let tz = rem.trailing_zeros() as usize;
                rem &= rem - 1;
                #[allow(clippy::cast_possible_truncation)]
                arr.push((base + tz) as u16);
            }
        }
        return Some(Chunk::Array(arr));
    }
    Some(Chunk::Bitmap(bits))
}

fn insert_into_runs(runs: &mut Vec<(u16, u16)>, lo: u16) {
    let idx = runs.partition_point(|&(_, hi)| hi < lo);
    if idx < runs.len() && runs[idx].0 <= lo {
        return;
    }
    let merge_prev = idx > 0 && runs[idx - 1].1.checked_add(1) == Some(lo);
    let merge_next = idx < runs.len() && lo.checked_add(1) == Some(runs[idx].0);
    match (merge_prev, merge_next) {
        (true, true) => {
            let next_hi = runs[idx].1;
            runs[idx - 1].1 = next_hi;
            runs.remove(idx);
        }
        (true, false) => {
            runs[idx - 1].1 = lo;
        }
        (false, true) => {
            runs[idx].0 = lo;
        }
        (false, false) => {
            runs.insert(idx, (lo, lo));
        }
    }
}

fn push_merged_run(out: &mut Vec<(u16, u16)>, lo: u16, hi: u16) {
    if let Some(last) = out.last_mut()
        && (lo <= last.1 || last.1.checked_add(1) == Some(lo))
    {
        if hi > last.1 {
            last.1 = hi;
        }
        return;
    }
    out.push((lo, hi));
}

fn chunk_and(lhs: &Chunk, rhs: &Chunk) -> Option<Chunk> {
    match (lhs, rhs) {
        (Chunk::Array(arr_a), Chunk::Array(arr_b)) => {
            let mut out = Vec::new();
            hier_config_simd::array_intersect_u16_simd(arr_a, arr_b, &mut out);
            (!out.is_empty()).then_some(Chunk::Array(out))
        }
        (Chunk::Array(arr), other) | (other, Chunk::Array(arr)) => {
            let out: Vec<u16> = arr
                .iter()
                .copied()
                .filter(|&val| other.contains(val))
                .collect();
            (!out.is_empty()).then_some(Chunk::Array(out))
        }
        (Chunk::Runs(runs_a), Chunk::Runs(runs_b)) => {
            let mut out = Vec::new();
            let mut idx_a = 0usize;
            let mut idx_b = 0usize;
            while idx_a < runs_a.len() && idx_b < runs_b.len() {
                let (xlo, xhi) = runs_a[idx_a];
                let (ylo, yhi) = runs_b[idx_b];
                let lo = xlo.max(ylo);
                let hi = xhi.min(yhi);
                if lo <= hi {
                    out.push((lo, hi));
                }
                if xhi <= yhi {
                    idx_a += 1;
                }
                if yhi <= xhi {
                    idx_b += 1;
                }
            }
            (!out.is_empty()).then_some(Chunk::Runs(out))
        }
        (Chunk::Bitmap(bits_a), Chunk::Bitmap(bits_b)) => {
            let mut bits = zero_bitmap();
            if !hier_config_simd::bitmap_and_simd(bits_a, bits_b, &mut bits) {
                return None;
            }
            finalize_bitmap(bits)
        }
        (Chunk::Runs(runs), Chunk::Bitmap(bitmap)) | (Chunk::Bitmap(bitmap), Chunk::Runs(runs)) => {
            let runs_bits = runs_to_bitmap(runs);
            let mut out = zero_bitmap();
            if !hier_config_simd::bitmap_and_simd(&runs_bits, bitmap, &mut out) {
                return None;
            }
            finalize_bitmap(out)
        }
    }
}

fn chunk_or(lhs: &Chunk, rhs: &Chunk) -> Chunk {
    match (lhs, rhs) {
        (Chunk::Array(arr_a), Chunk::Array(arr_b)) => {
            let mut out = Vec::with_capacity(arr_a.len() + arr_b.len());
            hier_config_simd::array_union_u16_simd(arr_a, arr_b, &mut out);
            if out.len() > ARRAY_MAX_LEN {
                Chunk::Bitmap(array_to_bitmap(&out))
            } else {
                Chunk::Array(out)
            }
        }
        (Chunk::Runs(runs_a), Chunk::Runs(runs_b)) => {
            let mut out = Vec::with_capacity(runs_a.len() + runs_b.len());
            let mut idx_a = 0usize;
            let mut idx_b = 0usize;
            while idx_a < runs_a.len() && idx_b < runs_b.len() {
                if runs_a[idx_a].0 <= runs_b[idx_b].0 {
                    push_merged_run(&mut out, runs_a[idx_a].0, runs_a[idx_a].1);
                    idx_a += 1;
                } else {
                    push_merged_run(&mut out, runs_b[idx_b].0, runs_b[idx_b].1);
                    idx_b += 1;
                }
            }
            for &(lo, hi) in &runs_a[idx_a..] {
                push_merged_run(&mut out, lo, hi);
            }
            for &(lo, hi) in &runs_b[idx_b..] {
                push_merged_run(&mut out, lo, hi);
            }
            if out.len() > RUNS_MAX_LEN {
                Chunk::Bitmap(runs_to_bitmap(&out))
            } else {
                Chunk::Runs(out)
            }
        }
        (Chunk::Bitmap(bits_a), Chunk::Bitmap(bits_b)) => {
            let mut bits = zero_bitmap();
            hier_config_simd::bitmap_or_simd(bits_a, bits_b, &mut bits);
            Chunk::Bitmap(bits)
        }
        (Chunk::Bitmap(bitmap), Chunk::Array(arr)) | (Chunk::Array(arr), Chunk::Bitmap(bitmap)) => {
            let mut bits = bitmap.clone();
            for &lo in arr {
                bits[usize::from(lo >> 6)] |= 1u64 << (lo & 63);
            }
            Chunk::Bitmap(bits)
        }
        (Chunk::Bitmap(bitmap), Chunk::Runs(runs)) | (Chunk::Runs(runs), Chunk::Bitmap(bitmap)) => {
            let mut bits = bitmap.clone();
            for &(lo, hi) in runs {
                set_run_in_bitmap(&mut bits, lo, hi);
            }
            Chunk::Bitmap(bits)
        }
        (Chunk::Runs(runs), Chunk::Array(arr)) | (Chunk::Array(arr), Chunk::Runs(runs)) => {
            let mut out = Chunk::Runs(runs.clone());
            for &lo in arr {
                out.set(lo);
            }
            out
        }
    }
}

fn chunk_union_with(dst: &mut Chunk, src: &Chunk) {
    match (dst, src) {
        (Chunk::Bitmap(dst_bits), Chunk::Bitmap(src_bits)) => {
            hier_config_simd::bitmap_union_with_simd(dst_bits, src_bits);
        }
        (Chunk::Bitmap(dst_bits), Chunk::Array(arr)) => {
            for &lo in arr {
                dst_bits[usize::from(lo >> 6)] |= 1u64 << (lo & 63);
            }
        }
        (Chunk::Bitmap(dst_bits), Chunk::Runs(runs)) => {
            for &(lo, hi) in runs {
                set_run_in_bitmap(dst_bits, lo, hi);
            }
        }
        (dst_chunk, src_chunk) => {
            *dst_chunk = chunk_or(dst_chunk, src_chunk);
        }
    }
}

fn diff_runs_by<T: Copy>(
    runs: &[(u16, u16)],
    sub: &[T],
    bounds: impl Fn(T) -> (u16, u16),
    promote_bitmap: bool,
) -> Option<Chunk> {
    let mut out = Vec::new();
    let mut idx_b = 0usize;
    for &(xlo, xhi) in runs {
        let mut cur = u32::from(xlo);
        let end = u32::from(xhi);
        while idx_b < sub.len() && u32::from(bounds(sub[idx_b]).1) < cur {
            idx_b += 1;
        }
        let mut scan = idx_b;
        while scan < sub.len() && u32::from(bounds(sub[scan]).0) <= end {
            let (blo, bhi) = bounds(sub[scan]);
            let ylo = u32::from(blo);
            let yhi = u32::from(bhi);
            if ylo > cur {
                #[allow(clippy::cast_possible_truncation)]
                out.push((cur as u16, (ylo - 1) as u16));
            }
            cur = yhi + 1;
            if cur > end {
                break;
            }
            scan += 1;
        }
        if cur <= end {
            #[allow(clippy::cast_possible_truncation)]
            out.push((cur as u16, end as u16));
        }
    }
    if out.is_empty() {
        None
    } else if promote_bitmap && out.len() > RUNS_MAX_LEN {
        finalize_bitmap(runs_to_bitmap(&out))
    } else {
        Some(Chunk::Runs(out))
    }
}

fn chunk_diff(lhs: &Chunk, rhs: &Chunk) -> Option<Chunk> {
    match (lhs, rhs) {
        (Chunk::Array(arr_a), Chunk::Array(arr_b)) => {
            let mut out = Vec::with_capacity(arr_a.len());
            hier_config_simd::array_diff_u16_simd(arr_a, arr_b, &mut out);
            (!out.is_empty()).then_some(Chunk::Array(out))
        }
        (Chunk::Array(arr), other) => {
            let out: Vec<u16> = arr
                .iter()
                .copied()
                .filter(|&val| !other.contains(val))
                .collect();
            (!out.is_empty()).then_some(Chunk::Array(out))
        }
        (Chunk::Runs(runs_a), Chunk::Runs(runs_b)) => diff_runs_by(runs_a, runs_b, |r| r, false),
        (Chunk::Runs(runs), Chunk::Array(arr)) => diff_runs_by(runs, arr, |v| (v, v), true),
        (Chunk::Bitmap(bits_a), Chunk::Bitmap(bits_b)) => {
            let mut bits = zero_bitmap();
            if !hier_config_simd::bitmap_diff_simd(bits_a, bits_b, &mut bits) {
                return None;
            }
            finalize_bitmap(bits)
        }
        (Chunk::Bitmap(bitmap), Chunk::Array(arr)) => {
            let mut bits = bitmap.clone();
            for &lo in arr {
                bits[usize::from(lo >> 6)] &= !(1u64 << (lo & 63));
            }
            finalize_bitmap(bits)
        }
        (Chunk::Bitmap(bitmap), Chunk::Runs(runs)) => {
            let mut bits = bitmap.clone();
            for &(lo, hi) in runs {
                clear_run_in_bitmap(&mut bits, lo, hi);
            }
            finalize_bitmap(bits)
        }
        (Chunk::Runs(runs), Chunk::Bitmap(bitmap)) => {
            let runs_bits = runs_to_bitmap(runs);
            let mut out = zero_bitmap();
            if !hier_config_simd::bitmap_diff_simd(&runs_bits, bitmap, &mut out) {
                return None;
            }
            finalize_bitmap(out)
        }
    }
}
