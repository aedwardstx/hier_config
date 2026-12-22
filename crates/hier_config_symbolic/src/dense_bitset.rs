//! Zero-dependency dense bitset (`Box<[u64]>`) for `O(1)` dirty-ordinal tracking.
//!
//! Designed for hot control-plane protocol loops (`IsisTables`, `EigrpTables`,
//! `RipTables`, and `DirtyProtocolTracker`) where `(node, vrf)` pairs are mapped
//! to dense `0..N` integer ordinals.

/// Compact zero-dependency dense bitset backed by `Box<[u64]>`.
///
/// Supports `O(1)` `insert`, `remove`, `contains`, and `clear`, plus fast
/// `u64::trailing_zeros` word-level iteration over set bit ordinals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenseBitSet {
    words: Box<[u64]>,
    bit_len: usize,
}

#[allow(dead_code)]
impl DenseBitSet {
    /// Creates an empty bitset capable of holding bit indices `0..num_bits`.
    #[must_use]
    pub fn new(num_bits: usize) -> Self {
        let num_words = num_bits.div_ceil(64);
        Self {
            words: vec![0u64; num_words].into_boxed_slice(),
            bit_len: num_bits,
        }
    }

    /// Creates a bitset with all bits in `0..num_bits` initially set.
    #[must_use]
    pub fn with_all_set(num_bits: usize) -> Self {
        let num_words = num_bits.div_ceil(64);
        let mut words = vec![u64::MAX; num_words].into_boxed_slice();
        let rem = num_bits & 63;
        if rem != 0
            && let Some(last) = words.last_mut()
        {
            *last = (1u64 << rem) - 1;
        }
        Self {
            words,
            bit_len: num_bits,
        }
    }

    /// Sets `bit` in `O(1)`. Returns `true` if `bit` was newly set, `false` if already
    /// set or out of bounds (`bit >= self.capacity()`).
    #[inline]
    pub fn insert(&mut self, bit: usize) -> bool {
        if bit >= self.bit_len {
            return false;
        }
        let word = &mut self.words[bit >> 6];
        let mask = 1u64 << (bit & 63);
        let was_set = (*word & mask) != 0;
        *word |= mask;
        !was_set
    }

    /// Clears `bit` in `O(1)`. Returns `true` if `bit` was previously set.
    #[inline]
    pub fn remove(&mut self, bit: usize) -> bool {
        if bit >= self.bit_len {
            return false;
        }
        let word = &mut self.words[bit >> 6];
        let mask = 1u64 << (bit & 63);
        let was_set = (*word & mask) != 0;
        *word &= !mask;
        was_set
    }

    /// Returns `true` if `bit` is set (`O(1)`). Out-of-bounds indices return `false`.
    #[inline]
    #[must_use]
    pub fn contains(&self, bit: usize) -> bool {
        if bit >= self.bit_len {
            return false;
        }
        (self.words[bit >> 6] & (1u64 << (bit & 63))) != 0
    }

    /// Resets all bits to `0` without deallocating backing storage.
    #[inline]
    pub fn clear(&mut self) {
        self.words.fill(0);
    }

    /// Returns `true` when no bits are set.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    /// Returns the number of set bits.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.words.iter().map(|&w| w.count_ones() as usize).sum()
    }

    /// Returns the total bit capacity (`num_bits` passed at construction).
    #[inline]
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.bit_len
    }

    /// Sets every bit present in `other` (ignoring bits beyond `self.capacity()`).
    pub fn union_with(&mut self, other: &Self) {
        let shared_words = self.words.len().min(other.words.len());
        for (dst, &src) in self.words[..shared_words]
            .iter_mut()
            .zip(&other.words[..shared_words])
        {
            *dst |= src;
        }
        let rem = self.bit_len & 63;
        if rem != 0
            && let Some(last) = self.words.last_mut()
        {
            *last &= (1u64 << rem) - 1;
        }
    }

    /// Returns an ascending iterator over all set bit indices using `u64::trailing_zeros`.
    #[inline]
    #[must_use]
    #[allow(clippy::iter_without_into_iter)]
    pub fn iter(&self) -> DenseBitSetIter<'_> {
        let first_word = self.words.first().copied().unwrap_or(0);
        DenseBitSetIter {
            words: &self.words,
            word_idx: 0,
            current_word: first_word,
        }
    }

    /// Invokes `f` for every set bit in ascending order and clears the bitset in place.
    pub fn drain_into(&mut self, mut f: impl FnMut(usize)) {
        for (word_idx, word_slot) in self.words.iter_mut().enumerate() {
            let mut word = *word_slot;
            if word == 0 {
                continue;
            }
            *word_slot = 0;
            let base = word_idx << 6;
            while word != 0 {
                let tz = word.trailing_zeros() as usize;
                f(base + tz);
                word &= word - 1;
            }
        }
    }
}

/// Ascending iterator over set bit indices in a [`DenseBitSet`].
#[derive(Debug, Clone)]
pub struct DenseBitSetIter<'a> {
    words: &'a [u64],
    word_idx: usize,
    current_word: u64,
}

impl Iterator for DenseBitSetIter<'_> {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<usize> {
        while self.current_word == 0 {
            self.word_idx += 1;
            if self.word_idx >= self.words.len() {
                return None;
            }
            self.current_word = self.words[self.word_idx];
        }
        let tz = self.current_word.trailing_zeros() as usize;
        self.current_word &= self.current_word - 1;
        Some((self.word_idx << 6) + tz)
    }
}

#[cfg(test)]
mod tests {
    use super::DenseBitSet;

    #[test]
    fn dense_bitset_insert_contains_and_word_boundaries() {
        let mut bs = DenseBitSet::new(130);
        assert_eq!(bs.capacity(), 130);
        assert!(bs.is_empty());
        assert_eq!(bs.len(), 0);
        assert!(bs.iter().next().is_none());

        // Word-boundary indices: 0, 63, 64, 65, 127, 128, 129.
        let inserted: Vec<bool> = [64usize, 0, 127, 63, 65, 128, 129]
            .into_iter()
            .map(|bit| bs.insert(bit))
            .collect();
        assert_eq!(inserted, vec![true; 7]);
        assert!(!bs.insert(64));
        assert!(bs.contains(64));
        assert!(!bs.insert(130));
        assert!(!bs.contains(130));
        assert_eq!(
            bs.iter().collect::<Vec<_>>(),
            vec![0, 63, 64, 65, 127, 128, 129]
        );
    }

    #[test]
    fn dense_bitset_remove_and_clear() {
        let mut bs = DenseBitSet::new(130);
        for bit in [0usize, 63, 64, 65, 127, 128, 129] {
            bs.insert(bit);
        }
        assert!(!bs.remove(130));
        assert!(bs.remove(64));
        assert!(!bs.remove(64));
        assert!(!bs.contains(64));
        assert_eq!(bs.len(), 6);
        assert_eq!(
            bs.iter().collect::<Vec<_>>(),
            vec![0, 63, 65, 127, 128, 129]
        );

        bs.clear();
        assert!(bs.is_empty());
        assert_eq!(bs.len(), 0);
        assert!(bs.iter().next().is_none());
    }

    #[test]
    fn dense_bitset_with_all_set_masks_trailing_bits_and_drains() {
        let mut bs = DenseBitSet::with_all_set(67);
        assert_eq!(bs.len(), 67);
        assert!(bs.contains(0));
        assert!(bs.contains(63));
        assert!(bs.contains(66));
        assert!(!bs.contains(67));
        assert!(!bs.contains(127));

        let mut drained = Vec::new();
        bs.drain_into(|b| drained.push(b));
        assert_eq!(drained, (0..67).collect::<Vec<_>>());
        assert!(bs.is_empty());

        // Exact multiple of 64 and zero-length edge cases.
        let exact = DenseBitSet::with_all_set(64);
        assert_eq!(exact.len(), 64);
        assert_eq!(
            exact.iter().collect::<Vec<_>>(),
            (0..64).collect::<Vec<_>>()
        );

        let zero = DenseBitSet::with_all_set(0);
        assert!(zero.is_empty());
        assert_eq!(zero.len(), 0);
        assert!(zero.iter().next().is_none());
    }

    #[test]
    fn dense_bitset_union_with_clamps_to_receiver_capacity() {
        let mut a = DenseBitSet::new(66);
        a.insert(1);
        a.insert(64);

        let mut b = DenseBitSet::new(130);
        b.insert(63);
        b.insert(65);
        b.insert(66);
        b.insert(129);

        a.union_with(&b);
        assert_eq!(a.iter().collect::<Vec<_>>(), vec![1, 63, 64, 65]);
        assert!(!a.contains(66));
    }
}
