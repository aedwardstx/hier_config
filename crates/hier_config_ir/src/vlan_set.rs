//! Compact, sorted 802.1Q VLAN ID set (`0..=4095`) with inline small-set
//! storage and a fixed 512-byte bitmap representation for wide trunks.

use std::collections::BTreeSet;
use std::fmt;
use std::hash::{Hash, Hasher};

use serde::de::{SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

const INLINE_CAP: usize = 4;
const BITMAP_WORDS: usize = 64;
const MAX_VLAN_ID: u16 = 4095;

#[derive(Clone)]
enum VlanSetRepr {
    /// Up to 4 sorted, unique VLAN IDs stored inline with zero heap allocation.
    Inline { len: u8, items: [u16; INLINE_CAP] },
    /// Fixed 512-byte 4,096-bit bitmap covering all 12-bit 802.1Q VLAN IDs (`0..=4095`).
    Bitmap {
        len: u16,
        words: Box<[u64; BITMAP_WORDS]>,
    },
}

/// Compact sorted set of 802.1Q VLAN IDs (`0..=4095`).
///
/// Stores up to 4 VLAN IDs inline with zero heap allocations and promotes to a
/// fixed 512-byte bitmap for wide trunks (`5..=4096` VLANs), avoiding `BTreeSet`
/// node overhead on high-port-density switch fleets.
#[derive(Clone)]
pub struct VlanSet(VlanSetRepr);

impl Default for VlanSet {
    fn default() -> Self {
        Self::new()
    }
}

impl VlanSet {
    /// Creates an empty [`VlanSet`] with zero heap allocation.
    #[must_use]
    pub const fn new() -> Self {
        Self(VlanSetRepr::Inline {
            len: 0,
            items: [0; INLINE_CAP],
        })
    }

    /// Returns `true` when no VLAN IDs are present.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the number of VLAN IDs stored in this set.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        match &self.0 {
            VlanSetRepr::Inline { len, .. } => *len as usize,
            VlanSetRepr::Bitmap { len, .. } => *len as usize,
        }
    }

    /// Returns `true` if `vlan` is in this set.
    #[inline]
    #[must_use]
    pub fn contains(&self, vlan: &u16) -> bool {
        let v = *vlan;
        if v > MAX_VLAN_ID {
            return false;
        }
        match &self.0 {
            VlanSetRepr::Inline { len, items } => {
                items[..usize::from(*len)].binary_search(&v).is_ok()
            }
            VlanSetRepr::Bitmap { words, .. } => {
                let word = usize::from(v >> 6);
                let bit = u32::from(v & 63);
                (words[word] & (1u64 << bit)) != 0
            }
        }
    }

    /// Inserts `vlan` into this set, returning `true` if it was not already present.
    ///
    /// Out-of-range values (`> 4095`) are ignored and return `false`.
    pub fn insert(&mut self, vlan: u16) -> bool {
        if vlan > MAX_VLAN_ID {
            return false;
        }
        match &mut self.0 {
            VlanSetRepr::Inline { len, items } => {
                let n = usize::from(*len);
                match items[..n].binary_search(&vlan) {
                    Ok(_) => false,
                    Err(pos) if n < INLINE_CAP => {
                        items.copy_within(pos..n, pos + 1);
                        items[pos] = vlan;
                        *len += 1;
                        true
                    }
                    Err(_) => {
                        let mut words = Box::new([0u64; BITMAP_WORDS]);
                        for &existing in &items[..n] {
                            words[usize::from(existing >> 6)] |= 1u64 << u32::from(existing & 63);
                        }
                        words[usize::from(vlan >> 6)] |= 1u64 << u32::from(vlan & 63);
                        self.0 = VlanSetRepr::Bitmap {
                            len: u16::from(*len) + 1,
                            words,
                        };
                        true
                    }
                }
            }
            VlanSetRepr::Bitmap { len, words } => {
                let word = usize::from(vlan >> 6);
                let mask = 1u64 << u32::from(vlan & 63);
                if (words[word] & mask) != 0 {
                    return false;
                }
                words[word] |= mask;
                *len += 1;
                true
            }
        }
    }

    /// Removes `vlan` from this set, returning `true` if it was present.
    pub fn remove(&mut self, vlan: &u16) -> bool {
        let v = *vlan;
        if v > MAX_VLAN_ID {
            return false;
        }
        match &mut self.0 {
            VlanSetRepr::Inline { len, items } => {
                let n = usize::from(*len);
                let Ok(pos) = items[..n].binary_search(&v) else {
                    return false;
                };
                items.copy_within((pos + 1)..n, pos);
                items[n - 1] = 0;
                *len -= 1;
            }
            VlanSetRepr::Bitmap { len, words } => {
                let word = usize::from(v >> 6);
                let mask = 1u64 << u32::from(v & 63);
                if (words[word] & mask) == 0 {
                    return false;
                }
                words[word] &= !mask;
                *len -= 1;
                if *len == 0 {
                    self.0 = VlanSetRepr::Inline {
                        len: 0,
                        items: [0; INLINE_CAP],
                    };
                }
            }
        }
        true
    }

    /// Clears all VLAN IDs and releases any heap-allocated bitmap.
    pub fn clear(&mut self) {
        self.0 = VlanSetRepr::Inline {
            len: 0,
            items: [0; INLINE_CAP],
        };
    }

    /// Returns a sorted iterator over all VLAN IDs in this set.
    #[must_use]
    pub fn iter(&self) -> VlanSetIter<'_> {
        match &self.0 {
            VlanSetRepr::Inline { len, items } => VlanSetIter(VlanSetIterInner::Inline {
                slice: &items[..usize::from(*len)],
                idx: 0,
            }),
            VlanSetRepr::Bitmap { words, .. } => VlanSetIter(VlanSetIterInner::Bitmap {
                words: words.as_slice(),
                word_idx: 0,
                current_word: words[0],
            }),
        }
    }

    /// Converts this set into a standard [`BTreeSet<u16>`].
    #[must_use]
    pub fn to_btree_set(&self) -> BTreeSet<u16> {
        self.iter().collect()
    }
}

enum VlanSetIterInner<'a> {
    Inline {
        slice: &'a [u16],
        idx: usize,
    },
    Bitmap {
        words: &'a [u64],
        word_idx: usize,
        current_word: u64,
    },
}

/// Borrowing iterator yielding sorted VLAN IDs (`u16`) from a [`VlanSet`].
pub struct VlanSetIter<'a>(VlanSetIterInner<'a>);

impl fmt::Debug for VlanSetIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlanSetIter").finish_non_exhaustive()
    }
}

impl Iterator for VlanSetIter<'_> {
    type Item = u16;

    fn next(&mut self) -> Option<u16> {
        match &mut self.0 {
            VlanSetIterInner::Inline { slice, idx } => {
                let &v = slice.get(*idx)?;
                *idx += 1;
                Some(v)
            }
            VlanSetIterInner::Bitmap {
                words,
                word_idx,
                current_word,
            } => {
                while *current_word == 0 {
                    *word_idx += 1;
                    if *word_idx >= words.len() {
                        return None;
                    }
                    *current_word = words[*word_idx];
                }
                let tz = current_word.trailing_zeros();
                *current_word &= *current_word - 1;
                let vlan = (*word_idx << 6) + tz as usize;
                u16::try_from(vlan).ok()
            }
        }
    }
}

impl std::iter::FusedIterator for VlanSetIter<'_> {}

impl<'a> IntoIterator for &'a VlanSet {
    type Item = u16;
    type IntoIter = VlanSetIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl IntoIterator for VlanSet {
    type Item = u16;
    type IntoIter = std::vec::IntoIter<u16>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter().collect::<Vec<_>>().into_iter()
    }
}

impl FromIterator<u16> for VlanSet {
    fn from_iter<T: IntoIterator<Item = u16>>(iter: T) -> Self {
        let mut set = Self::new();
        for v in iter {
            set.insert(v);
        }
        set
    }
}

impl Extend<u16> for VlanSet {
    fn extend<T: IntoIterator<Item = u16>>(&mut self, iter: T) {
        for v in iter {
            self.insert(v);
        }
    }
}

impl From<BTreeSet<u16>> for VlanSet {
    fn from(set: BTreeSet<u16>) -> Self {
        set.into_iter().collect()
    }
}

impl<const N: usize> From<[u16; N]> for VlanSet {
    fn from(arr: [u16; N]) -> Self {
        arr.into_iter().collect()
    }
}

impl fmt::Debug for VlanSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl PartialEq for VlanSet {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for VlanSet {}

impl PartialEq<BTreeSet<u16>> for VlanSet {
    fn eq(&self, other: &BTreeSet<u16>) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter().copied())
    }
}

impl PartialEq<VlanSet> for BTreeSet<u16> {
    fn eq(&self, other: &VlanSet) -> bool {
        other == self
    }
}

impl Hash for VlanSet {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.len().hash(state);
        for v in self {
            v.hash(state);
        }
    }
}

impl Serialize for VlanSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut seq = serializer.serialize_seq(Some(self.len()))?;
        for v in self {
            seq.serialize_element(&v)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for VlanSet {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct VlanSetVisitor;

        impl<'de> Visitor<'de> for VlanSetVisitor {
            type Value = VlanSet;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a sequence of 802.1Q VLAN IDs")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut set = VlanSet::new();
                while let Some(v) = seq.next_element::<u16>()? {
                    set.insert(v);
                }
                Ok(set)
            }
        }

        deserializer.deserialize_seq(VlanSetVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_insert_and_equality() {
        let mut vs = VlanSet::new();
        assert!(vs.is_empty());
        assert!(vs.insert(20));
        assert!(vs.insert(10));
        assert!(!vs.insert(10));
        assert!(vs.insert(40));
        assert!(vs.insert(30));
        assert_eq!(vs.len(), 4);
        assert_eq!(vs, BTreeSet::from([10, 20, 30, 40]));
    }

    #[test]
    fn bitmap_promotion_serde_and_removal() {
        let mut vs = VlanSet::from([10, 20, 30, 40]);
        assert!(vs.insert(50));
        assert_eq!(vs.len(), 5);
        assert!(vs.contains(&50));
        assert!(!vs.contains(&99));
        assert!(!vs.insert(5000));
        assert!(!vs.contains(&5000));

        let json = serde_json::to_string(&vs).expect("serialize");
        assert_eq!(json, "[10,20,30,40,50]");
        let back: VlanSet = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, vs);

        assert!(vs.remove(&30));
        assert!(!vs.remove(&30));
        assert_eq!(vs, BTreeSet::from([10, 20, 40, 50]));
        vs.clear();
        assert!(vs.is_empty());
    }
}
