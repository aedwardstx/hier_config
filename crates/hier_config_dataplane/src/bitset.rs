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
            Self::Bitmap(bits) => bits.iter().map(|w| w.count_ones() as usize).sum(),
        }
    }

    fn first_one(&self) -> Option<u16> {
        match self {
            Self::Array(arr) => arr.first().copied(),
            Self::Runs(runs) => runs.first().map(|&(lo, _)| lo),
            Self::Bitmap(bits) => {
                for (wi, &w) in bits.iter().enumerate() {
                    if w != 0 {
                        #[allow(clippy::cast_possible_truncation)]
                        let bit = (wi * 64 + w.trailing_zeros() as usize) as u16;
                        return Some(bit);
                    }
                }
                None
            }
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

/// Chunked 16-bit Roaring-style bitset supporting up to `2^32` bits with automatic
/// `Array` / `Runs` / `Bitmap` container selection.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct HybridBitSet {
    chunks: Vec<(u16, Chunk)>,
}

impl HybridBitSet {
    /// Creates an empty bitset (reserving no heap storage for `num_bits`).
    pub const fn empty(_num_bits: usize) -> Self {
        Self { chunks: Vec::new() }
    }

    /// Creates a bitset with bits `0..num_bits` all set using compact [`Chunk::Runs`] containers.
    ///
    /// # Panics
    /// Panics if `num_bits > (u32::MAX as usize) + 1`.
    pub fn all(num_bits: usize) -> Self {
        if num_bits == 0 {
            return Self::empty(0);
        }
        let full_chunks = num_bits >> 16;
        let rem = num_bits & 0xFFFF;
        let total = full_chunks + usize::from(rem != 0);
        let mut chunks = Vec::with_capacity(total);
        for hi in 0..full_chunks {
            let key = u16::try_from(hi).expect("HybridBitSet supports at most 2^32 bits");
            chunks.push((key, Chunk::Runs(vec![(0, u16::MAX)])));
        }
        if rem != 0 {
            let key = u16::try_from(full_chunks).expect("HybridBitSet supports at most 2^32 bits");
            #[allow(clippy::cast_possible_truncation)]
            let last = (rem - 1) as u16;
            chunks.push((key, Chunk::Runs(vec![(0, last)])));
        }
        Self { chunks }
    }

    /// Sets bit `idx`.
    ///
    /// # Panics
    /// Panics if `idx > u32::MAX as usize`.
    pub fn set(&mut self, idx: usize) {
        let high = u16::try_from(idx >> 16).expect("HybridBitSet bit index exceeds u32::MAX");
        #[allow(clippy::cast_possible_truncation)]
        let lo = (idx & 0xFFFF) as u16;
        match self.chunks.binary_search_by_key(&high, |&(k, _)| k) {
            Ok(pos) => self.chunks[pos].1.set(lo),
            Err(pos) => {
                if self.chunks.is_empty() {
                    self.chunks.reserve_exact(1);
                }
                self.chunks.insert(pos, (high, Chunk::Array(vec![lo])));
            }
        }
    }

    /// Returns `true` if bit `idx` is set.
    pub fn contains(&self, idx: usize) -> bool {
        let Ok(high) = u16::try_from(idx >> 16) else {
            return false;
        };
        #[allow(clippy::cast_possible_truncation)]
        let lo = (idx & 0xFFFF) as u16;
        self.chunks
            .binary_search_by_key(&high, |&(k, _)| k)
            .is_ok_and(|pos| self.chunks[pos].1.contains(lo))
    }

    /// Returns `true` if no bits are set.
    pub const fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Returns the number of set bits.
    pub fn count_ones(&self) -> usize {
        self.chunks.iter().map(|(_, c)| c.count_ones()).sum()
    }

    /// Returns the lowest set bit index, if any.
    pub fn first_one(&self) -> Option<usize> {
        let (high, chunk) = self.chunks.first()?;
        let lo = chunk.first_one()?;
        Some((usize::from(*high) << 16) | usize::from(lo))
    }

    /// Iterates over all set bit indices in ascending order.
    pub fn iter_ones(&self) -> impl Iterator<Item = usize> + '_ {
        self.chunks.iter().flat_map(|(high, chunk)| {
            let base = usize::from(*high) << 16;
            chunk.iter_ones().map(move |lo| base | usize::from(lo))
        })
    }

    /// Returns `self & other`.
    #[must_use]
    pub fn and(&self, other: &Self) -> Self {
        let mut out = Vec::new();
        let mut i = 0usize;
        let mut j = 0usize;
        while i < self.chunks.len() && j < other.chunks.len() {
            let (ka, ca) = &self.chunks[i];
            let (kb, cb) = &other.chunks[j];
            match ka.cmp(kb) {
                Ordering::Less => i += 1,
                Ordering::Greater => j += 1,
                Ordering::Equal => {
                    if let Some(c) = chunk_and(ca, cb) {
                        out.push((*ka, c));
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        Self { chunks: out }
    }

    /// Returns `self | other`.
    #[must_use]
    pub fn or(&self, other: &Self) -> Self {
        let mut out = Vec::with_capacity(self.chunks.len().max(other.chunks.len()));
        let mut i = 0usize;
        let mut j = 0usize;
        while i < self.chunks.len() && j < other.chunks.len() {
            let (ka, ca) = &self.chunks[i];
            let (kb, cb) = &other.chunks[j];
            match ka.cmp(kb) {
                Ordering::Less => {
                    out.push((*ka, ca.clone()));
                    i += 1;
                }
                Ordering::Greater => {
                    out.push((*kb, cb.clone()));
                    j += 1;
                }
                Ordering::Equal => {
                    out.push((*ka, chunk_or(ca, cb)));
                    i += 1;
                    j += 1;
                }
            }
        }
        while i < self.chunks.len() {
            out.push(self.chunks[i].clone());
            i += 1;
        }
        while j < other.chunks.len() {
            out.push(other.chunks[j].clone());
            j += 1;
        }
        Self { chunks: out }
    }

    /// Returns `self & !other`.
    #[must_use]
    pub fn diff(&self, other: &Self) -> Self {
        let mut out = Vec::with_capacity(self.chunks.len());
        let mut i = 0usize;
        let mut j = 0usize;
        while i < self.chunks.len() && j < other.chunks.len() {
            let (ka, ca) = &self.chunks[i];
            let (kb, cb) = &other.chunks[j];
            match ka.cmp(kb) {
                Ordering::Less => {
                    out.push((*ka, ca.clone()));
                    i += 1;
                }
                Ordering::Greater => j += 1,
                Ordering::Equal => {
                    if let Some(c) = chunk_diff(ca, cb) {
                        out.push((*ka, c));
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        while i < self.chunks.len() {
            out.push(self.chunks[i].clone());
            i += 1;
        }
        Self { chunks: out }
    }

    /// In-place `self |= other`.
    pub fn union_with(&mut self, other: &Self) {
        if other.is_empty() {
            return;
        }
        if self.is_empty() {
            self.chunks.clone_from(&other.chunks);
            return;
        }
        let lhs = std::mem::take(&mut self.chunks);
        let mut out = Vec::with_capacity(lhs.len().max(other.chunks.len()));
        let mut lhs_iter = lhs.into_iter().peekable();
        let mut j = 0usize;
        while let Some(&(ka, _)) = lhs_iter.peek() {
            if j >= other.chunks.len() {
                out.extend(lhs_iter);
                break;
            }
            let (kb, cb) = &other.chunks[j];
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
        while j < other.chunks.len() {
            out.push(other.chunks[j].clone());
            j += 1;
        }
        self.chunks = out;
    }

    /// Returns total heap bytes owned by this bitset (chunk directory plus all container payloads).
    pub fn heap_bytes(&self) -> usize {
        let dir = self.chunks.capacity() * size_of::<(u16, Chunk)>();
        let payload: usize = self.chunks.iter().map(|(_, c)| c.heap_bytes()).sum();
        dir + payload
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

fn set_run_in_bitmap(bits: &mut [u64; BITMAP_WORDS], lo: u16, hi: u16) {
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
        bits[w_lo] |= lo_mask & hi_mask;
    } else {
        bits[w_lo] |= lo_mask;
        for word in &mut bits[(w_lo + 1)..w_hi] {
            *word = u64::MAX;
        }
        bits[w_hi] |= hi_mask;
    }
}

fn clear_run_in_bitmap(bits: &mut [u64; BITMAP_WORDS], lo: u16, hi: u16) {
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
        bits[w_lo] &= !(lo_mask & hi_mask);
    } else {
        bits[w_lo] &= !lo_mask;
        for word in &mut bits[(w_lo + 1)..w_hi] {
            *word = 0;
        }
        bits[w_hi] &= !hi_mask;
    }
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
    let ones: usize = bits.iter().map(|w| w.count_ones() as usize).sum();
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
            let mut bits = runs_to_bitmap(runs);
            for wi in 0..BITMAP_WORDS {
                bits[wi] &= bitmap[wi];
            }
            finalize_bitmap(bits)
        }
    }
}

fn chunk_or(lhs: &Chunk, rhs: &Chunk) -> Chunk {
    match (lhs, rhs) {
        (Chunk::Array(arr_a), Chunk::Array(arr_b)) => {
            let mut out = Vec::with_capacity(arr_a.len() + arr_b.len());
            let mut idx_a = 0usize;
            let mut idx_b = 0usize;
            while idx_a < arr_a.len() && idx_b < arr_b.len() {
                match arr_a[idx_a].cmp(&arr_b[idx_b]) {
                    Ordering::Less => {
                        out.push(arr_a[idx_a]);
                        idx_a += 1;
                    }
                    Ordering::Greater => {
                        out.push(arr_b[idx_b]);
                        idx_b += 1;
                    }
                    Ordering::Equal => {
                        out.push(arr_a[idx_a]);
                        idx_a += 1;
                        idx_b += 1;
                    }
                }
            }
            out.extend_from_slice(&arr_a[idx_a..]);
            out.extend_from_slice(&arr_b[idx_b..]);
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

fn diff_runs_by_runs(runs_a: &[(u16, u16)], runs_b: &[(u16, u16)]) -> Option<Chunk> {
    let mut out = Vec::new();
    let mut idx_b = 0usize;
    for &(xlo, xhi) in runs_a {
        let mut cur = u32::from(xlo);
        let end = u32::from(xhi);
        while idx_b < runs_b.len() && u32::from(runs_b[idx_b].1) < cur {
            idx_b += 1;
        }
        let mut scan = idx_b;
        while scan < runs_b.len() && u32::from(runs_b[scan].0) <= end {
            let ylo = u32::from(runs_b[scan].0);
            let yhi = u32::from(runs_b[scan].1);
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
    (!out.is_empty()).then_some(Chunk::Runs(out))
}

fn diff_runs_by_array(runs: &[(u16, u16)], arr: &[u16]) -> Option<Chunk> {
    let mut out = Vec::new();
    let mut idx_b = 0usize;
    for &(xlo, xhi) in runs {
        let mut cur = u32::from(xlo);
        let end = u32::from(xhi);
        while idx_b < arr.len() && u32::from(arr[idx_b]) < cur {
            idx_b += 1;
        }
        let mut scan = idx_b;
        while scan < arr.len() && u32::from(arr[scan]) <= end {
            let val = u32::from(arr[scan]);
            if val > cur {
                #[allow(clippy::cast_possible_truncation)]
                out.push((cur as u16, (val - 1) as u16));
            }
            cur = val + 1;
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
    } else if out.len() > RUNS_MAX_LEN {
        finalize_bitmap(runs_to_bitmap(&out))
    } else {
        Some(Chunk::Runs(out))
    }
}

fn chunk_diff(lhs: &Chunk, rhs: &Chunk) -> Option<Chunk> {
    match (lhs, rhs) {
        (Chunk::Array(arr), other) => {
            let out: Vec<u16> = arr
                .iter()
                .copied()
                .filter(|&val| !other.contains(val))
                .collect();
            (!out.is_empty()).then_some(Chunk::Array(out))
        }
        (Chunk::Runs(runs_a), Chunk::Runs(runs_b)) => diff_runs_by_runs(runs_a, runs_b),
        (Chunk::Runs(runs), Chunk::Array(arr)) => diff_runs_by_array(runs, arr),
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
            let mut bits = runs_to_bitmap(runs);
            for wi in 0..BITMAP_WORDS {
                bits[wi] &= !bitmap[wi];
            }
            finalize_bitmap(bits)
        }
    }
}
